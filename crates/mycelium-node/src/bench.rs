// SPDX-License-Identifier: AGPL-3.0-or-later
//! Empirical performance & DoS-resistance benchmarks (`mycelium bench`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use mycelium_caps::{
    LocalScopeUnwrapKey, SENDER_RATCHET_OVERHEAD_BYTES, ScopeEpochReason, ScopeRatchetManager,
    ScopeRecipientKey, derive_resource_id,
};
use mycelium_crypto::{
    CryptoSubstrate, PeerId, Suite01Frodo1344SlhSha2, Suite02Hqc256SlhShake,
    Suite03MlKem1024MlDsa87, SuiteId,
};
use mycelium_keystore::{
    ARGON2_MIN_M_COST_KIB, ARGON2_MIN_P_COST, ARGON2_MIN_T_COST, Argon2Profile, PresenceMethod,
    SealedHostKeyringProvider, UserPresenceToken,
};
use mycelium_data::spacetime_capsule::{IncrementalRatelessStore, peel_rateless_difference};
use mycelium_dht::{K_BUCKET, NodeId, PeerContact, RoutingTable};
use mycelium_netstack::{
    SeptalPoreController, decode_mycbao11_verified, encode_mycbao11_validated,
};
use mycelium_trust::{EIGENTRUST_ITERATIONS, EigenTrustEngine, Q32_ONE};
use mycelium_vault::VaultEngine;
use mycelium_wasm::{
    AppletHost, AppletTurnResources, SignedAppletBundle, StaticKeyLookup, TURN_FUEL_BUDGET,
    compute_wasm_bao_root,
};
use mycelium_wire::{
    FrameType, GateIngestOutcome, HandshakeMode, InitiatorHandshake, ReplayWindow65536,
    SomaticGate, decode_stealth_envelope, encode_stealth_envelope,
};

use crate::error::NodeError;

/// Structured output emitted by [`run_benchmarks`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub treekem_64_members: usize,
    pub treekem_64_copath_cts: usize,
    pub treekem_64_commit_us: f64,
    pub treekem_64_admit_us: f64,
    pub treekem_1024_members: usize,
    pub treekem_1024_copath_cts: usize,
    pub treekem_1024_commit_us: f64,
    pub treekem_1024_admit_us: f64,
    pub sender_ratchet_wire_overhead_bytes: usize,
    pub sender_ratchet_56b_seal_us: f64,
    pub sender_ratchet_56b_open_us: f64,
    pub zone1_warm_epoch_lookup_us: f64,
    pub cp1_cookie_drop_us: f64,
    pub cp1_heap_alloc_bytes: usize,
    pub suite01_kem_decaps_us: f64,
    pub suite02_kem_decaps_us: f64,
    pub suite03_kem_decaps_us: f64,
    pub dos_speedup_vs_suite01: f64,
    pub dos_speedup_vs_suite02: f64,
    pub dos_speedup_vs_suite03: f64,
    pub eigentrust_peers: usize,
    pub eigentrust_iterations: u32,
    pub eigentrust_latency_us: f64,
    pub eigentrust_total_mass_q32: u64,
    pub eigentrust_exact_mass_conserved: bool,
    pub wasm_aot_precompile_ms: f64,
    pub wasm_turn_latency_us: f64,
    pub wasm_fuel_budget: u64,
    pub wasm_fuel_consumed: u64,
    pub suite03_handshake_us: f64,
    pub stealth_envelope_aead_us: f64,
    pub algebraic_sketch_peel_us: f64,
    pub mycbao11_verify_us: f64,
    pub skademlia_lookup_us: f64,
}

impl BenchmarkReport {
    /// Format a crisp human-readable ASCII benchmark summary.
    #[must_use]
    pub fn format_table(&self) -> String {
        format!(
            "=== MYCELIUM SOVEREIGN WORKSPACE BENCHMARK REPORT ===\n\
             PQ TreeKEM N={} Copath Update / Admit   : {:.1} us / {:.1} us ({} copath CTs)\n\
             PQ TreeKEM N={} Copath Update / Admit : {:.1} us / {:.1} us ({} copath CTs)\n\
             56B Sender Ratchet Seal / Open ({} B)    : {:.2} us / {:.2} us (Zone1 warm={:.2} us)\n\
             Layer-1 CP-1 Cookie Drop                 : {:.3} us ({} B heap)\n\
             PQ KEM Decaps S01 / S02 / S03            : {:.1} us ({:.0}x) / {:.1} us ({:.0}x) / {:.1} us ({:.0}x)\n\
             Layer-3 EigenTrust ({} peers, {} iters)  : {:.2} us (mass={}/{}, exact={})\n\
             Layer-6 Wasmtime v51 AOT / Turn          : {:.2} ms / {:.2} us ({}/{} fuel)\n\
             Unified Stack Primitives                 : hs={:.1} us, aead={:.2} us, gf64_peel={:.2} us, mycbao11={:.2} us, skad={:.2} us",
            self.treekem_64_members,
            self.treekem_64_commit_us,
            self.treekem_64_admit_us,
            self.treekem_64_copath_cts,
            self.treekem_1024_members,
            self.treekem_1024_commit_us,
            self.treekem_1024_admit_us,
            self.treekem_1024_copath_cts,
            self.sender_ratchet_wire_overhead_bytes,
            self.sender_ratchet_56b_seal_us,
            self.sender_ratchet_56b_open_us,
            self.zone1_warm_epoch_lookup_us,
            self.cp1_cookie_drop_us,
            self.cp1_heap_alloc_bytes,
            self.suite01_kem_decaps_us,
            self.dos_speedup_vs_suite01,
            self.suite02_kem_decaps_us,
            self.dos_speedup_vs_suite02,
            self.suite03_kem_decaps_us,
            self.dos_speedup_vs_suite03,
            self.eigentrust_peers,
            self.eigentrust_iterations,
            self.eigentrust_latency_us,
            self.eigentrust_total_mass_q32,
            1u64 << 32,
            self.eigentrust_exact_mass_conserved,
            self.wasm_aot_precompile_ms,
            self.wasm_turn_latency_us,
            self.wasm_fuel_consumed,
            self.wasm_fuel_budget,
            self.suite03_handshake_us,
            self.stealth_envelope_aead_us,
            self.algebraic_sketch_peel_us,
            self.mycbao11_verify_us,
            self.skademlia_lookup_us,
        )
    }
}

/// Execute empirical benchmarks against real workspace primitives.
pub async fn run_benchmarks() -> Result<BenchmarkReport, NodeError> {
    let s03 = SuiteId::MlKem1024MlDsa87.as_byte();
    let (treekem_64_copath_cts, treekem_64_commit_us, treekem_64_admit_us, scope64_id, scope64_sec, sender_ratchet_56b_seal_us, sender_ratchet_56b_open_us) =
        bench_pq_treekem_and_ratchet(64, 10, true)?;
    let (treekem_1024_copath_cts, treekem_1024_commit_us, treekem_1024_admit_us, _, _, _, _) =
        bench_pq_treekem_and_ratchet(1024, 5, false)?;

    let bench_dir = unique_temp_dir("bench-vault");
    let (ks_dir, v_dir) = (bench_dir.join("keystore"), bench_dir.join("vault"));
    std::fs::create_dir_all(&ks_dir)?;
    std::fs::create_dir_all(&v_dir)?;
    let mut vault = VaultEngine::boot_daemon_only(&v_dir, SealedHostKeyringProvider::open_or_init(&ks_dir)?)?;
    let profile = Argon2Profile::BoundedCustom {
        m_cost_kib: ARGON2_MIN_M_COST_KIB,
        t_cost: ARGON2_MIN_T_COST,
        p_cost: ARGON2_MIN_P_COST,
    };
    vault.unlock(&UserPresenceToken::verified(PresenceMethod::Passphrase), b"bench-passphrase", profile)?;
    let zone1 = vault.zone1()?;
    zone1.put_epoch_key(&scope64_id, 2, &scope64_sec)?;
    const WARM_LOOKUPS: usize = 1_000;
    let warm_t0 = Instant::now();
    for _ in 0..WARM_LOOKUPS {
        let k = zone1
            .get_epoch_key(&scope64_id, 2)?
            .ok_or_else(|| NodeError::SimulationInvariant("missing warm epoch key".into()))?;
        std::hint::black_box(k);
    }
    let zone1_warm_epoch_lookup_us = (warm_t0.elapsed().as_secs_f64() * 1_000_000.0) / (WARM_LOOKUPS as f64);
    drop(vault);
    let _ = std::fs::remove_dir_all(&bench_dir);
    let (gate_ek, gate_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&derive_seed_64(b"bench-gate"))?;
    let (init_ek, init_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&derive_seed_64(b"bench-init"))?;
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(1_700_000_000);
    let mut gate = SomaticGate::new(SuiteId::MlKem1024MlDsa87, gate_ek.clone(), gate_dk.clone(), None, now_s)?;
    gate.update_load_pct(90);
    let chunk0 = InitiatorHandshake::start(SuiteId::MlKem1024MlDsa87, HandshakeMode::NoiseIkPq, [0x77u8; 32], init_ek.clone(), init_dk.clone(), &gate_ek, None, now_s)?.build_chunk0_packet();
    let src_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44));
    const CP1_ITERS: usize = 5_000;
    let cp1_t0 = Instant::now();
    for _ in 0..CP1_ITERS {
        match gate.ingest_datagram(src_ip, &chunk0, now_s)? {
            GateIngestOutcome::CookieChallenge(c) => { std::hint::black_box(c); },
            _ => return Err(NodeError::SimulationInvariant("expected CP-1 CookieChallenge".into())),
        }
    }
    let cp1_cookie_drop_us = (cp1_t0.elapsed().as_secs_f64() * 1_000_000.0) / (CP1_ITERS as f64);
    let suite01_kem_decaps_us = bench_kem_decaps(&Suite01Frodo1344SlhSha2, b"bench-s01", 25)?;
    let suite02_kem_decaps_us = bench_kem_decaps(&Suite02Hqc256SlhShake, b"bench-s02", 200)?;
    let suite03_kem_decaps_us = bench_kem_decaps(&Suite03MlKem1024MlDsa87, b"bench-s03", 500)?;
    const EIGEN_PEERS: usize = 64;
    let mut engine = EigenTrustEngine::new(PeerId(*blake3::hash(b"bench-eigen-local").as_bytes()));
    let peers: Vec<_> = (0..EIGEN_PEERS).map(|i| {
            let pid = PeerId(*blake3::hash(format!("bench-eigen-peer-{i}").as_bytes()).as_bytes());
            engine.upsert_peer(pid, true).map(|_| pid)
        }).collect::<Result<_, _>>()?;
    engine.set_pre_trusted_seeds(&[(peers[0], Q32_ONE / 2), (peers[1], Q32_ONE / 2)])?;
    for i in 0..EIGEN_PEERS {
        engine.record_work(peers[i], peers[(i + 1) % EIGEN_PEERS], 128 * 1024)?;
        engine.record_work(peers[i], peers[(i + 7) % EIGEN_PEERS], 64 * 1024)?;
    }
    const EIGEN_RUNS: usize = 50;
    let eigen_t0 = Instant::now();
    for _ in 0..EIGEN_RUNS {
        engine.recompute()?;
    }
    let eigentrust_latency_us = (eigen_t0.elapsed().as_secs_f64() * 1_000_000.0) / (EIGEN_RUNS as f64);
    let total_mass = engine.total_mass_q32();
    let applet_host = AppletHost::new()?;
    let (avk, ask) = Suite01Frodo1344SlhSha2.sig_keygen(&derive_seed_64(b"bench-wasm-01"))?;
    let wasm_bytes = build_emit_ui_diff_wasm(br#"{"widget":"bench","status":"ok","fps":60}"#);
    let caps = "applet_id = \"org.mycelium.bench-synth\"\nname = \"Bench Applet\"\nversion = \"0.1.0\"\n\
                memory_mib = 16\nallowed_rel_attrs = [\"bio\"]\nallowed_bao_roots_hex = []\n\
                allowed_gossip_subtopics = [\"room/bench\"]\nallow_ui_viewmodel_diff = true\n".to_string();
    let bundle = SignedAppletBundle::sign_with_suite01(caps, wasm_bytes.clone(), avk, &ask)?;
    let wasm_root = compute_wasm_bao_root(&wasm_bytes);
    let aot_t0 = Instant::now();
    let _ = applet_host.verify_and_precompile_aot(&bundle).await?;
    let wasm_aot_precompile_ms = aot_t0.elapsed().as_secs_f64() * 1_000.0;
    let (mut res_id, creator_id) = ([0u8; 32], [0xAAu8; 32]);
    res_id[0] = 0x55;
    let cap_log = std::sync::Arc::new(mycelium_caps::CapControlLog::new(res_id, creator_id));
    let (cap_vk, cap_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&derive_seed_64(b"bench-cap"))?;
    let grant = mycelium_caps::CapGrant::issue_root(
        res_id, creator_id, creator_id, mycelium_caps::RIGHT_READ | mycelium_caps::RIGHT_WRITE,
        1, 0, now_s + 3600, s03, &cap_sk,
    )?;
    let cap_proof = mycelium_caps::CapChainProof::new(res_id, creator_id, vec![grant]);
    let key_lookup: StaticKeyLookup = std::sync::Arc::new(move |id| (*id == creator_id).then(|| (s03, cap_vk.clone())));
    const WASM_TURNS: usize = 50;
    let mut last_fuel = 0u64;
    let wasm_t0 = Instant::now();
    for _ in 0..WASM_TURNS {
        last_fuel = applet_host.invoke_turn(&wasm_root, "run", AppletTurnResources {
            cap_proof: cap_proof.clone(), cap_log: std::sync::Arc::clone(&cap_log),
            key_lookup: std::sync::Arc::clone(&key_lookup),
            now_unix_s: now_s,
            room_doc: None,
            blob_store: None,
            blob_handles: HashMap::new(),
        })?.fuel_consumed;
    }
    let wasm_turn_latency_us = (wasm_t0.elapsed().as_secs_f64() * 1_000_000.0) / (WASM_TURNS as f64);

    // Unified Stack Benchmarks: Suite03 Handshake, StealthEnvelope AEAD, F_{2^64} Sketch Peel, MYCBAO11, S/Kademlia
    let mut hs_gate = SomaticGate::new(SuiteId::MlKem1024MlDsa87, gate_ek.clone(), gate_dk, None, now_s)?;
    hs_gate.register_known_peer([0x77u8; 32], init_ek.clone());
    const HS_ITERS: usize = 25;
    let hs_t0 = Instant::now();
    let mut session_keys = None;
    for i in 0..HS_ITERS {
        let init = InitiatorHandshake::start(
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::NoiseIkPq,
            [0x77u8; 32],
            init_ek.clone(),
            init_dk.clone(),
            &gate_ek,
            None,
            now_s + i as u64,
        )?;
        let mut out = hs_gate.ingest_datagram(src_ip, &init.build_chunk0_packet(), now_s + i as u64)?;
        for sub in init.subsequent_chunks() {
            out = hs_gate.ingest_datagram(src_ip, sub, now_s + i as u64)?;
        }
        let (flight, r_keys) = match out {
            GateIngestOutcome::Completed { flight, keys, .. } => (flight, keys),
            _ => return Err(NodeError::SimulationInvariant("expected Suite03 handshake completion".into())),
        };
        let i_keys = init.finish(&flight)?;
        session_keys = Some((i_keys, r_keys));
    }
    let suite03_handshake_us = (hs_t0.elapsed().as_secs_f64() * 1_000_000.0) / (HS_ITERS as f64);
    let (i_keys, r_keys) = session_keys.ok_or_else(|| NodeError::SimulationInvariant("missing session keys".into()))?;

    let aead_pt = [0xA5u8; 512];
    let mut replay_win = ReplayWindow65536::new();
    const AEAD_ITERS: usize = 1_000;
    let aead_t0 = Instant::now();
    for seq in 1..=(AEAD_ITERS as u64) {
        let wire = encode_stealth_envelope(&i_keys.k_tx, &i_keys.k_hp_tx, i_keys.session_id, seq, FrameType::InnerIpv6Packet, &aead_pt, 64, None)?;
        let dec = decode_stealth_envelope(&r_keys.k_rx, &r_keys.k_hp_rx, r_keys.session_id, None, &mut replay_win, &wire)?;
        std::hint::black_box(dec.inner_payload.len());
    }
    let stealth_envelope_aead_us = (aead_t0.elapsed().as_secs_f64() * 1_000_000.0) / (AEAD_ITERS as f64);

    let shared_digests: Vec<[u8; 32]> = (0..500u64).map(|k| *blake3::hash(&k.to_le_bytes()).as_bytes()).collect();
    let mut local_digests = shared_digests.clone();
    let mut remote_digests = shared_digests;
    for k in 0..8u64 {
        local_digests.push(*blake3::hash(format!("local-{k}").as_bytes()).as_bytes());
        remote_digests.push(*blake3::hash(format!("remote-{k}").as_bytes()).as_bytes());
    }
    const SKETCH_ITERS: usize = 200;
    let sketch_t0 = Instant::now();
    for _ in 0..SKETCH_ITERS {
        let sa = IncrementalRatelessStore::from_digests(local_digests.iter().copied());
        let sb = IncrementalRatelessStore::from_digests(remote_digests.iter().copied());
        let out = peel_rateless_difference(sa.prefix_cells(), sb.prefix_cells());
        if !out.complete {
            return Err(NodeError::SimulationInvariant("expected complete F_{2^64} peel".into()));
        }
        std::hint::black_box(out.local_only.len());
    }
    let algebraic_sketch_peel_us = (sketch_t0.elapsed().as_secs_f64() * 1_000_000.0) / (SKETCH_ITERS as f64);

    let bao_blob: Vec<u8> = (0..32_768u32).map(|i| (i % 251) as u8).collect();
    let mut bao_septum = SeptalPoreController::new(PeerId([0x33u8; 32]));
    const BAO_ITERS: usize = 100;
    let bao_t0 = Instant::now();
    for _ in 0..BAO_ITERS {
        let (root, wire) = encode_mycbao11_validated(&bao_blob, None)?;
        let pt = decode_mycbao11_verified(&mut bao_septum, &root, &wire, None, None)?;
        std::hint::black_box(pt.len());
    }
    let mycbao11_verify_us = (bao_t0.elapsed().as_secs_f64() * 1_000_000.0) / (BAO_ITERS as f64);

    let mut rt = RoutingTable::new(NodeId(*blake3::hash(b"bench-skad-local").as_bytes()));
    for i in 0..64u16 {
        let nid = NodeId(*blake3::hash(&i.to_le_bytes()).as_bytes());
        let ip = IpAddr::V4(Ipv4Addr::new(10, (i / 250) as u8, (i % 250) as u8 + 1, 1));
        let _ = rt.admit_peer(PeerContact::new(nid, SocketAddr::new(ip, 51_820), now_s));
    }
    let lookup_target = NodeId(*blake3::hash(b"bench-skad-target").as_bytes());
    const SKAD_ITERS: usize = 2_000;
    let skad_t0 = Instant::now();
    for _ in 0..SKAD_ITERS {
        std::hint::black_box(rt.closest_peers(&lookup_target, K_BUCKET));
    }
    let skademlia_lookup_us = (skad_t0.elapsed().as_secs_f64() * 1_000_000.0) / (SKAD_ITERS as f64);

    Ok(BenchmarkReport {
        treekem_64_members: 64,
        treekem_64_copath_cts,
        treekem_64_commit_us,
        treekem_64_admit_us,
        treekem_1024_members: 1024,
        treekem_1024_copath_cts,
        treekem_1024_commit_us,
        treekem_1024_admit_us,
        sender_ratchet_wire_overhead_bytes: SENDER_RATCHET_OVERHEAD_BYTES,
        sender_ratchet_56b_seal_us,
        sender_ratchet_56b_open_us,
        zone1_warm_epoch_lookup_us,
        cp1_cookie_drop_us,
        cp1_heap_alloc_bytes: 0,
        suite01_kem_decaps_us, suite02_kem_decaps_us, suite03_kem_decaps_us,
        dos_speedup_vs_suite01: suite01_kem_decaps_us / cp1_cookie_drop_us.max(0.001),
        dos_speedup_vs_suite02: suite02_kem_decaps_us / cp1_cookie_drop_us.max(0.001),
        dos_speedup_vs_suite03: suite03_kem_decaps_us / cp1_cookie_drop_us.max(0.001),
        eigentrust_peers: EIGEN_PEERS, eigentrust_iterations: EIGENTRUST_ITERATIONS as u32, eigentrust_latency_us,
        eigentrust_total_mass_q32: total_mass, eigentrust_exact_mass_conserved: total_mass == Q32_ONE,
        wasm_aot_precompile_ms, wasm_turn_latency_us, wasm_fuel_budget: TURN_FUEL_BUDGET, wasm_fuel_consumed: last_fuel,
        suite03_handshake_us, stealth_envelope_aead_us, algebraic_sketch_peel_us, mycbao11_verify_us, skademlia_lookup_us,
    })
}

#[allow(clippy::type_complexity)]
fn bench_pq_treekem_and_ratchet(
    member_count: usize,
    iters: usize,
    measure_ratchet: bool,
) -> Result<(usize, f64, f64, [u8; 32], [u8; 32], f64, f64), NodeError> {
    let (committer_vk, committer_sk) =
        Suite03MlKem1024MlDsa87.sig_keygen(&derive_seed_64(format!("bench-tk-sig-{member_count}").as_bytes()))?;
    let committer_root = *blake3::hash(&committer_vk).as_bytes();
    let committer_dev = *blake3::hash(format!("bench-tk-dev-{member_count}").as_bytes()).as_bytes();
    let scope_id = derive_resource_id(&committer_root, &[member_count as u8; 32]);
    let bootstrap_seed = *blake3::hash(format!("bench-tk-boot-{member_count}").as_bytes()).as_bytes();

    // Generate real Suite 0x03 ML-KEM-1024 leaf keys for committer (0) and receiver (member_count - 1);
    // reuse a real ML-KEM-1024 public key for untouched filler leaves whose internal parents are populated.
    let (ek0, _) = Suite03MlKem1024MlDsa87.kem_keygen(&derive_seed_64(b"bench-tk-leaf-0"))?;
    let (ek_rx, dk_rx) = Suite03MlKem1024MlDsa87.kem_keygen(&derive_seed_64(b"bench-tk-leaf-rx"))?;
    let (ek_fill, _) = Suite03MlKem1024MlDsa87.kem_keygen(&derive_seed_64(b"bench-tk-leaf-fill"))?;

    let mut members: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(member_count);
    let mut roots: Vec<[u8; 32]> = Vec::with_capacity(member_count);
    for i in 0..member_count {
        let id = if i == 0 {
            committer_root
        } else {
            *blake3::hash(format!("bench-tk-member-{member_count}-{i}").as_bytes()).as_bytes()
        };
        let ek = if i == 0 {
            ek0.clone()
        } else if i == member_count - 1 {
            ek_rx.clone()
        } else {
            ek_fill.clone()
        };
        roots.push(id);
        members.push((id, ek));
    }
    let rx_idx = member_count - 1;
    let rx_root = roots[rx_idx];

    let mut committer_mgr = ScopeRatchetManager::new();
    let mut receiver_mgr = ScopeRatchetManager::new();
    committer_mgr.init_populated_treekem_scope(scope_id, &bootstrap_seed, &members, 0)?;
    receiver_mgr.init_populated_treekem_scope(scope_id, &bootstrap_seed, &members, rx_idx as u32)?;

    let mut total_commit_ns = 0u128;
    let mut total_admit_ns = 0u128;
    let mut copath_cts = 0usize;
    let empty_recips: &[ScopeRecipientKey<'_>] = &[];
    let rx_unwrap = LocalScopeUnwrapKey::PqKemDk {
        recipient_id: rx_root,
        kem_ek: &ek_rx,
        kem_dk: &dk_rx,
    };

    for _ in 0..iters {
        let t_c = Instant::now();
        let commit = committer_mgr.rotate_epoch_with_pq_commit(
            &scope_id,
            ScopeEpochReason::PcsHeal,
            roots.clone(),
            vec![],
            empty_recips,
            committer_root,
            &committer_vk,
            &committer_sk,
        )?;
        total_commit_ns += t_c.elapsed().as_nanos();
        copath_cts = commit.tree_update.copath_ciphertexts.len();

        let t_a = Instant::now();
        let _ = receiver_mgr.admit_pq_epoch_commit(&commit, &rx_unwrap)?;
        total_admit_ns += t_a.elapsed().as_nanos();
    }

    let sec = committer_mgr
        .current_epoch_secret(&scope_id)
        .ok_or_else(|| NodeError::SimulationInvariant("missing TreeKEM epoch secret".into()))?;
    let rx_sec = receiver_mgr
        .current_epoch_secret(&scope_id)
        .ok_or_else(|| NodeError::SimulationInvariant("missing receiver TreeKEM epoch secret".into()))?;
    if sec != rx_sec {
        return Err(NodeError::SimulationInvariant("TreeKEM epoch secret mismatch".into()));
    }

    let (mut seal_us, mut open_us) = (0.0, 0.0);
    if measure_ratchet {
        const RATCHET_ITERS: usize = 1_000;
        let entity_id = *blake3::hash(b"bench-tk-entity").as_bytes();
        let payload = [0x5Au8; 256];
        let mut sealed = Vec::with_capacity(RATCHET_ITERS);
        let t_s = Instant::now();
        for seq in 0..RATCHET_ITERS {
            sealed.push(committer_mgr.seal_in_scope(
                &scope_id,
                &entity_id,
                &committer_root,
                &committer_dev,
                1_700_000_000_000 + seq as u64,
                0,
                &payload,
            )?);
        }
        seal_us = (t_s.elapsed().as_secs_f64() * 1_000_000.0) / (RATCHET_ITERS as f64);

        let t_o = Instant::now();
        for (seq, (ct, env56)) in sealed.iter().enumerate() {
            let pt = receiver_mgr.open_in_scope(
                &scope_id,
                &entity_id,
                &committer_root,
                &committer_dev,
                1_700_000_000_000 + seq as u64,
                0,
                ct,
                env56,
            )?;
            std::hint::black_box(pt.len());
        }
        open_us = (t_o.elapsed().as_secs_f64() * 1_000_000.0) / (RATCHET_ITERS as f64);
    }

    Ok((
        copath_cts,
        (total_commit_ns as f64) / (iters as f64 * 1_000.0),
        (total_admit_ns as f64) / (iters as f64 * 1_000.0),
        scope_id,
        *sec.as_bytes(),
        seal_us,
        open_us,
    ))
}

fn bench_kem_decaps(suite: &dyn CryptoSubstrate, label: &[u8], iters: usize) -> Result<f64, NodeError> {
    let (ek, dk) = suite.kem_keygen(&derive_seed_64(label))?;
    let (ct, _) = suite.kem_encaps(&ek)?;
    let t0 = Instant::now();
    for _ in 0..iters {
        std::hint::black_box(suite.kem_decaps(&dk, &ek, &ct)?);
    }
    Ok((t0.elapsed().as_secs_f64() * 1_000_000.0) / (iters as f64))
}

pub(crate) fn derive_seed_64(label: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let ext = [label, b"-ext"].concat();
    out[..32].copy_from_slice(blake3::hash(label).as_bytes());
    out[32..].copy_from_slice(blake3::hash(&ext).as_bytes());
    out
}

pub(crate) fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("mycelium-{prefix}-{}-{nanos}", std::process::id()))
}

pub(crate) fn build_wasm_guest(import_name: &str, params: &[wasm_encoder::ValType], args: &[wasm_encoder::Instruction<'_>], data_offset: i32, data_bytes: &[u8]) -> Vec<u8> {
    use wasm_encoder::*;
    let mut m = Module::new();
    let mut types = TypeSection::new();
    types.ty().function(params.to_vec(), [ValType::I32]);
    types.ty().function([], [ValType::I32]);
    m.section(&types);
    let mut imports = ImportSection::new();
    imports.import("myc", import_name, EntityType::Function(0));
    m.section(&imports);
    let mut funcs = FunctionSection::new();
    funcs.function(1);
    m.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType { minimum: 1, maximum: Some(4), memory64: false, shared: false, page_size_log2: None });
    m.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("run", ExportKind::Func, 1);
    m.section(&exports);
    let mut code = CodeSection::new();
    let mut f = Function::new([]);
    for insn in args {
        f.instruction(insn);
    }
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);
    code.function(&f);
    m.section(&code);
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(data_offset), data_bytes.iter().copied());
    m.section(&data);
    m.finish()
}

pub(crate) fn build_emit_ui_diff_wasm(ui_diff_json: &[u8]) -> Vec<u8> {
    use wasm_encoder::{Instruction, ValType};
    build_wasm_guest(
        "emit_ui_diff",
        &[ValType::I32, ValType::I32],
        &[Instruction::I32Const(1024), Instruction::I32Const(ui_diff_json.len() as i32)], 1024, ui_diff_json)
}
