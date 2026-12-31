// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compact 3-node Fabric, Zone-3 Vault & Isolation E2E Simulator (`mycelium simulate-cathedral`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use mycelium_caps::{CapChainProof, CapControlLog, CapGrant, RIGHT_READ, derive_resource_id};
use mycelium_crypto::{CryptoSubstrate, PeerId, Suite01Frodo1344SlhSha2, Suite03MlKem1024MlDsa87, SuiteId};
use mycelium_data::{
    AttrTag, EDGE_GROUP, REL_LATTICE_LWW_HLC, RelEdgeRef, RelWireFact, ScopePolicy,
    SpacetimeCapsule, SpacetimeRelStore, SpacetimeScope, SymbiosomeContract, SymbiosomeLedger,
};
use mycelium_dht::epoch_from_unix_secs;
use mycelium_netstack::{
    CorruptedDeliveryEvidence, MAX_PEER_TCP_GAPS, MYCBAO11_HEADER_LEN, NetstackSlabPool,
    SeptalPoreController, SeptalState, TurgorRuptureReason, decode_mycbao11_verified,
    encode_mycbao11_validated,
};
use mycelium_trust::{BAO_MANIFEST_SIG_CTX, BAO_RECEIPT_SIG_CTX, DampCert, SignedBaoManifest, SignedDeliveryReceipt};
use mycelium_ui::{SovereignUiRuntime, WindowLabel};
use mycelium_vault::{seal_envelope_to_inbox, verify_ecvrf_audit_response};
use mycelium_wasm::{AppletHost, AppletTurnResources, SignedAppletBundle, StaticKeyLookup, compute_wasm_bao_root};

use crate::bench::{build_wasm_guest, derive_seed_64, unique_temp_dir};
use crate::error::NodeError;
use crate::lifecycle::Zone3AutonomicDuty;
use crate::node::{DEFAULT_CLI_ARGON2_PROFILE, MyceliumDeviceAs};

/// Structured verification summary emitted by [`run_cathedral_e2e_simulation`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FabricSimReport {
    pub elapsed_ms: f64,
    pub mesh_3node_paired: bool,
    pub mesh_multihop_delivered: bool,
    pub zone3_locked_inbox_spooled: usize,
    pub zone3_ecvrf_audit_verified: bool,
    pub zone3_unlocked_inbox_drained_matches: bool,
    pub woronin_reversible_reclaimed_frames: usize,
    pub woronin_permanent_plug_triggered: bool,
    pub wasm_fuel_consumed: u64,
    pub wasm_unauthorized_blocked: bool,
}

impl FabricSimReport {
    /// Format a clear, human-readable verification report.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!(
            "=== MYCELIUM FABRIC E2E REPORT ({:.2} ms) ===\n\
             1. 3-Node Mesh (A<->B<->C) : paired={}, multihop_delivered={}\n\
             2. Zone-3 Locked Device-AS  : spooled={}, ecvrf={}, drained={}\n\
             3. Woronin & Wasm Sandbox   : rev_plug={}f, perm_plug={}, wasm_fuel={}, unauth_blk={}",
            self.elapsed_ms, self.mesh_3node_paired, self.mesh_multihop_delivered,
            self.zone3_locked_inbox_spooled, self.zone3_ecvrf_audit_verified,
            self.zone3_unlocked_inbox_drained_matches, self.woronin_reversible_reclaimed_frames,
            self.woronin_permanent_plug_triggered, self.wasm_fuel_consumed, self.wasm_unauthorized_blocked,
        )
    }
}

fn ensure(cond: bool, msg: &str) -> Result<(), NodeError> {
    if cond { Ok(()) } else { Err(NodeError::SimulationInvariant(msg.into())) }
}

async fn pair_bidirectional(a: &SovereignUiRuntime, b: &SovereignUiRuntime) -> Result<(), NodeError> {
    let (_, uri) = a.live_mesh().mint_pair_ticket().await?;
    let (ap, bp, ar, br) = (
        a.transport().local_peer_id(),
        b.transport().local_peer_id(),
        a.local_root_id().await,
        b.local_root_id().await,
    );
    let (ar_hex, br_hex) = (hex::encode(ar), hex::encode(br));
    let conn = b.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": uri })).await?;
    if conn["status"] == json!("invite_sent") {
        let inv_t0 = Instant::now();
        let mut accepted = false;
        while inv_t0.elapsed() < Duration::from_secs(5) {
            let _ = a.trigger_consensus_pulse().await;
            let _ = b.trigger_consensus_pulse().await;
            let st = a.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await?;
            let has_inbound = st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter().any(|i| i["rootId"] == br_hex && i["direction"] == "inbound")
            });
            if has_inbound {
                a.dispatch_ipc(WindowLabel::MainShell, "friend_invite_accept", json!({ "rootId": br_hex })).await?;
                accepted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        ensure(accepted, "3-node friend invite acceptance timed out")?;
    }
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(10) {
        let _ = a.trigger_consensus_pulse().await;
        let _ = b.trigger_consensus_pulse().await;
        if a.has_peer_root_in_live_peers(&bp, &br).await && b.has_peer_root_in_live_peers(&ap, &ar).await {
            let st_a = a.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await?;
            let st_b = b.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({})).await?;
            if st_a["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == br_hex && p["isFriend"] == json!(true)))
                && st_b["peers"]
                    .as_object()
                    .is_some_and(|m| m.values().any(|p| p["rootId"] == ar_hex && p["isFriend"] == json!(true)))
            {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    Err(NodeError::SimulationInvariant("3-node pairing timed out".into()))
}

/// Execute the compact 3-node fabric, Zone-3 vault, Woronin plug, and Wasm sandbox simulation.
pub async fn run_cathedral_e2e_simulation() -> Result<FabricSimReport, NodeError> {
    let sim_start = Instant::now();
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(1_700_050_000);
    let sim_dir = unique_temp_dir("fabric-e2e");
    std::fs::create_dir_all(&sim_dir)?;
    let res = run_fabric_inner(&sim_dir, now_s, sim_start).await;
    let _ = std::fs::remove_dir_all(&sim_dir);
    res
}

async fn run_fabric_inner(sim_dir: &Path, now_s: u64, sim_start: Instant) -> Result<FabricSimReport, NodeError> {
    // 1. Live 3-node SovereignUiRuntime pairing & multi-hop capsule delivery (Alice <-> Bob <-> Carol)
    let alice_rt = SovereignUiRuntime::new_in_dir_with_options(sim_dir.join("ui-a"), "127.0.0.1:0", "@alice.myc").await?;
    let bob_rt = SovereignUiRuntime::new_in_dir_with_options(sim_dir.join("ui-b"), "127.0.0.1:0", "@bob.myc").await?;
    let carol_rt = SovereignUiRuntime::new_in_dir_with_options(sim_dir.join("ui-c"), "127.0.0.1:0", "@carol.myc").await?;
    for rt in [&alice_rt, &bob_rt, &carol_rt] {
        let _ = rt.dispatch_ipc(WindowLabel::MainShell, "mesh_update_endpoints", json!({ "relayAddrs": [] })).await?;
    }
    pair_bidirectional(&alice_rt, &bob_rt).await?;
    pair_bidirectional(&bob_rt, &carol_rt).await?;
    let post = alice_rt.dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "Fabric 2-hop post", "ring": "RING_FOAF" })).await?;
    let post_id = post["post"]["id"].as_str().unwrap_or_default().to_string();
    let mut mesh_multihop_delivered = false;
    let wait_t0 = Instant::now();
    while wait_t0.elapsed() < Duration::from_secs(12) {
        for rt in [&alice_rt, &bob_rt, &carol_rt] { let _ = rt.trigger_consensus_pulse().await; }
        let st: Value = carol_rt.dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "tab": "all" })).await?;
        if st["posts"].as_array().is_some_and(|arr| arr.iter().any(|p| p["id"] == post_id)) {
            mesh_multihop_delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    ensure(mesh_multihop_delivered, "Alice->Bob->Carol multi-hop capsule delivery failed")?;

    // 2. Zone-3 MyceliumDeviceAs locked SealedInbox spooling, ECVRF audit, and unlock drain
    let mut dev = MyceliumDeviceAs::init(sim_dir.join("dev-a"), b"fabric-pw", DEFAULT_CLI_ARGON2_PROFILE).await?;
    let inbox_ek = dev.public_inbox_kem_ek().ok_or_else(|| NodeError::SimulationInvariant("missing inbox ek".into()))?.to_vec();
    let (bob_vk, bob_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&derive_seed_64(b"fabric-bob-sig"))?;
    let (bob_pid, bob_vrf) = (PeerId::from_device_vk(&bob_vk), mycelium_crypto::EcvrfKeypair::from_device_master_seed(b"fabric-bob-ecvrf-seed-32-bytes!!"));
    let (cid, epoch_h, shard) = (*blake3::hash(b"fabric-contract").as_bytes(), epoch_from_unix_secs(now_s), b"symbiosome-shard-bytes".repeat(64));
    let bao_root = dev.store_symbiosome_shard(cid, &shard, None)?;
    let mut ledger = SymbiosomeLedger::new(bob_pid);
    let sec = dev.unlocked_secrets().ok_or_else(|| NodeError::SimulationInvariant("missing secrets".into()))?;
    ledger.register_contract(SymbiosomeContract::create_signed(
        cid, 1, bob_pid, SuiteId::MlKem1024MlDsa87.as_byte(), bob_vk.clone(), &bob_sk, *bob_vrf.public_key(),
        dev.peer_id(), SuiteId::MlKem1024MlDsa87.as_byte(), dev.identity().device_suite03_vk.clone(), sec.device_suite03_sk(),
        bao_root, shard.len() as u64, epoch_h, epoch_h + 100,
    )?)?;
    dev.lock_on_screen_off()?;
    let secret_msg = b"Zone-3 locked message";
    dev.spool_inbound_while_locked(&seal_envelope_to_inbox(&inbox_ek, secret_msg)?)?;
    dev.run_zone3_autonomic_tick(Zone3AutonomicDuty::SealedInboxSpooler, now_s + 1)?;
    let zone3_locked_inbox_spooled = dev.spooled_inbox_count()?;
    let pi_audit = ledger.issue_audit_challenge(&bob_vrf, epoch_h, &cid)?;
    let audit_resp = dev.answer_ecvrf_audit(bob_vrf.public_key(), epoch_h, &cid, &pi_audit)?;
    let zone3_ecvrf_audit_verified = !verify_ecvrf_audit_response(bob_vrf.public_key(), &pi_audit, &bao_root, &audit_resp)?.is_empty();
    let drained = dev.unlock(b"fabric-pw", DEFAULT_CLI_ARGON2_PROFILE)?;
    let zone3_unlocked_inbox_drained_matches = drained == vec![secret_msg.to_vec()];
    ensure(zone3_locked_inbox_spooled == 1 && zone3_ecvrf_audit_verified && zone3_unlocked_inbox_drained_matches, "Zone-3 lifecycle failed")?;

    // 3. SeptalPoreController Woronin reversible/permanent plug isolation & AppletHost Wasm sandboxing
    let slab_pool = NetstackSlabPool::new();
    for _ in 0..8 { let f = slab_pool.try_acquire_for_peer(bob_pid)?; slab_pool.pin_frame_for_peer(bob_pid, f); }
    let mut rev_septum = SeptalPoreController::with_slab_pool(bob_pid, slab_pool.clone());
    rev_septum.set_tcp_gaps(MAX_PEER_TCP_GAPS)?;
    let (mut t_ms, mut woronin_reversible_reclaimed_frames) = (1_000u64, 0usize);
    while matches!(rev_septum.state(), SeptalState::Open) { woronin_reversible_reclaimed_frames += rev_septum.tick_100ms(t_ms, 80 * 1024, 0).reclaimed_frames; t_ms += 100; }
    ensure(matches!(rev_septum.state(), SeptalState::ReversiblePlug { .. }) && slab_pool.in_use_frames() == 0, "Woronin reversible plug failed")?;

    let blob: Vec<u8> = (0..40_960u32).map(|i| (i % 251) as u8).collect();
    let (b_root, _) = encode_mycbao11_validated(&blob, None)?;
    let (_, mut bad_wire) = encode_mycbao11_validated(&blob, Some((16_384, 32_768)))?;
    let proof_slice = bad_wire[MYCBAO11_HEADER_LEN..].to_vec();
    let last_idx = bad_wire.len() - 10;
    bad_wire[last_idx] ^= 0xFF;
    let mut bad_chunk = blob[16_384..32_768].to_vec();
    bad_chunk[42] ^= 0xFF;
    let bad_b3 = *blake3::hash(&bad_chunk).as_bytes();
    let ev = CorruptedDeliveryEvidence {
        accused_peer_id: bob_pid, accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), accused_sig_vk: bob_vk.clone(),
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), owner_sig_vk: bob_vk.clone(),
        signed_bao_manifest: SignedBaoManifest { bao_root: b_root, total_len: blob.len() as u64, owner_sig: Suite03MlKem1024MlDsa87.sig_sign(&bob_sk, &mycelium_trust::bao_manifest_sign_bytes(&b_root, blob.len() as u64), BAO_MANIFEST_SIG_CTX)? },
        signed_delivery_receipt: SignedDeliveryReceipt { bao_root: b_root, chunk_group_index: 1, delivered_chunk_blake3: bad_b3, accused_sig: Suite03MlKem1024MlDsa87.sig_sign(&bob_sk, &mycelium_trust::bao_receipt_sign_bytes(&b_root, 1, &bad_b3), BAO_RECEIPT_SIG_CTX)? },
        delivered_chunk_bytes: bad_chunk, encoded_bao_slice_proof: proof_slice,
    };
    let mut perm_septum = SeptalPoreController::new(bob_pid);
    let woronin_permanent_plug_triggered = matches!(
        decode_mycbao11_verified(&mut perm_septum, &b_root, &bad_wire, Some((16_384, 32_768)), Some(ev)),
        Err(mycelium_netstack::NetstackError::BaoIntegrityFailure { damp_cert: Some(c), .. }) if matches!(*c, DampCert::CorruptedBaoDelivery { .. })
    ) && matches!(perm_septum.state(), SeptalState::PermanentPlug { reason: TurgorRuptureReason::BaoIntegrityFailure });
    ensure(woronin_permanent_plug_triggered, "Woronin permanent plug failed")?;

    let host = AppletHost::new()?;
    let (avk, ask) = Suite01Frodo1344SlhSha2.sig_keygen(&derive_seed_64(b"fabric-wasm-sig"))?;
    let wasm = build_wasm_guest("rel_read_attr", &[wasm_encoder::ValType::I32; 4], &[wasm_encoder::Instruction::I32Const(1024), wasm_encoder::Instruction::I32Const(2), wasm_encoder::Instruction::I32Const(2048), wasm_encoder::Instruction::I32Const(4096)], 1024, b"42");
    let wroot = compute_wasm_bao_root(&wasm);
    let caps = "applet_id = \"org.mycelium.fabric-reader\"\nname = \"Reader\"\nversion = \"0.1.0\"\nmemory_mib = 16\nallowed_rel_attrs = [\"42\"]\nallowed_bao_roots_hex = []\nallowed_gossip_subtopics = []\nallow_ui_viewmodel_diff = false\n".to_string();
    let _ = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(caps, wasm, avk, &ask)?).await?;
    let (owner_root, res_id) = (*blake3::hash(&bob_vk).as_bytes(), derive_resource_id(&[0xAA; 32], &[0xBB; 32]));
    let mut cap_log = CapControlLog::new(res_id, owner_root);
    let grant = CapGrant::issue_root(res_id, owner_root, owner_root, RIGHT_READ, 1, 0, now_s + 3600, SuiteId::MlKem1024MlDsa87.as_byte(), &bob_sk)?;
    let lookup: StaticKeyLookup = Arc::new(move |id| (*id == owner_root).then(|| (SuiteId::MlKem1024MlDsa87.as_byte(), bob_vk.clone())));
    cap_log.append_grant(grant.clone(), &*lookup, now_s)?;
    let entity_id = *blake3::hash(b"fabric-6nf-entity").as_bytes();
    let rel_fact = RelWireFact::new_cbor(
        AttrTag(42),
        entity_id,
        1,
        vec![RelEdgeRef { kind: EDGE_GROUP, target: res_id }],
        &"fabric-myr5-6nf".to_string(),
    )?;
    let myr5_wire = rel_fact.encode_wire()?;
    ensure(myr5_wire.starts_with(b"MYR5"), "MYR5 wire magic missing")?;
    let capsule = SpacetimeCapsule::new_live(
        SpacetimeScope::system_control(&owner_root),
        entity_id,
        [0u8; 16],
        now_s * 1_000,
        0,
        false,
        owner_root,
        bob_pid.0,
        [0u8; 32],
        myr5_wire,
        [0u8; 56],
    )
    .with_policy(ScopePolicy::AuthorContacts1Hop);
    let decoded_fact = RelWireFact::decode_wire(&capsule.encrypted_payload)?;
    let mut rel_store = SpacetimeRelStore::new();
    rel_store.register_attr(AttrTag(42), REL_LATTICE_LWW_HLC);
    let apply = rel_store.apply_record(res_id, entity_id, owner_root, now_s * 1_000, 0, false, 1, Some(decoded_fact));
    ensure(apply.accepted && rel_store.len_live() == 1, "6NF SpacetimeRelStore apply failed")?;
    let res_ok = host.invoke_turn(&wroot, "run", AppletTurnResources { cap_proof: CapChainProof::new(res_id, owner_root, vec![grant]), cap_log: Arc::new(cap_log), key_lookup: Arc::clone(&lookup), now_unix_s: now_s, room_doc: Some(Arc::new(Mutex::new(rel_store))), blob_store: None, blob_handles: HashMap::new() })?;
    let unauth_wasm = build_wasm_guest("rel_read_attr", &[wasm_encoder::ValType::I32; 4], &[wasm_encoder::Instruction::I32Const(1024), wasm_encoder::Instruction::I32Const(2), wasm_encoder::Instruction::I32Const(2048), wasm_encoder::Instruction::I32Const(4096)], 1024, b"99");
    let u_root = compute_wasm_bao_root(&unauth_wasm);
    let (avk2, ask2) = Suite01Frodo1344SlhSha2.sig_keygen(&derive_seed_64(b"fabric-wasm-sig2"))?;
    let caps2 = "applet_id = \"org.mycelium.fabric-bad\"\nname = \"Bad\"\nversion = \"0.1.0\"\nmemory_mib = 16\nallowed_rel_attrs = [\"42\"]\nallowed_bao_roots_hex = []\nallowed_gossip_subtopics = []\nallow_ui_viewmodel_diff = false\n".to_string();
    let _ = host.verify_and_precompile_aot(&SignedAppletBundle::sign_with_suite01(caps2, unauth_wasm, avk2, &ask2)?).await?;
    let wasm_unauthorized_blocked = host.invoke_turn(&u_root, "run", AppletTurnResources { cap_proof: CapChainProof::new(res_id, owner_root, vec![]), cap_log: Arc::new(CapControlLog::new(res_id, owner_root)), key_lookup: lookup, now_unix_s: now_s, room_doc: None, blob_store: None, blob_handles: HashMap::new() }).is_err();
    ensure(res_ok.return_code > 0 && res_ok.fuel_consumed > 0 && wasm_unauthorized_blocked, "Wasm sandbox check failed")?;

    Ok(FabricSimReport {
        elapsed_ms: sim_start.elapsed().as_secs_f64() * 1_000.0, mesh_3node_paired: true, mesh_multihop_delivered,
        zone3_locked_inbox_spooled, zone3_ecvrf_audit_verified, zone3_unlocked_inbox_drained_matches,
        woronin_reversible_reclaimed_frames, woronin_permanent_plug_triggered, wasm_fuel_consumed: res_ok.fuel_consumed, wasm_unauthorized_blocked,
    })
}
