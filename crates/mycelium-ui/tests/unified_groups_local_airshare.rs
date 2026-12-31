// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! Unified Groups, Local Proximity Island & AirShare End-to-End Integration Suite:
//!
//! 1. **Network-of-Trust Groups (PQ TreeKEM + WoT Vouch + Branch Eviction)**:
//!    - Multi-node live mesh group creation (`member_vouched`), WoT vouch delegation
//!      (`Alice -> Bob -> Carol`), `myc://group/v1/...` invite mint & redeem,
//!      PQ TreeKEM group post, `grp:<64-hex>` group chat, Group Event with O(1)
//!      audience inheritance + Tier-1 `Going` venue reveal, and single-commit
//!      voucher branch eviction (`evictSubtree: true`) revoking Bob + Carol's subtree
//!      with strict Post-Compromise Security (PCS) against non-members and evicted nodes.
//!
//! 2. **`Local` Proximity Island & Always-On Civic Blind Relay**:
//!    - Opted-out civic relay node materializes `0` `Local` tuples and fires `0`
//!      `notification_dispatch` events while blindly storing/relaying bounded
//!      `ScopePolicy::ProximityBlindCustody` over BLE/LAN.
//!    - Unconditional WAN egress non-leakage (`WanOverlay` blocked; `BleProximity`,
//!      `WifiProximity`, `LanMulticast` allowed).
//!    - Opt-in pseudonymous `bLSAG` + `RLN` posting (`LocalPseudonymSeal`),
//!      author-only edit & delete enforcement (same author across distinct decoy rings
//!      succeeds; different author rejected even with permissive hook), 1-tap
//!      `PseudonymPrincipalId` block silencing abuser across different decoy rings,
//!      and RLN `K+1` flood slash (`LocalFloodSlash` verified + spammer dropped at ingress).
//!
//! 3. **`AirShare` + Unified `MYCBAO11` `BaoTransferEngine`**:
//!    - 5-minute (`300 s`) ephemeral receive window with zero `@handle` / `RootId` leakage.
//!    - `myc://airshare/v1/...` QR URI roundtrip + SAS binding tamper rejection.
//!    - Multi-chunk `16 KiB` verified Bao transfer (`> 4` chunk groups) with bit-flipped
//!      chunk rejection, `missing_chunk_indices` / `BaoChunkRangeRequest` exact resumption,
//!      and byte-exact finalization.
//!    - `Suite 0x03` KEM offer + AEAD accept with sealed `EphemeralHotspot` credentials
//!      (zero plaintext SSID/passphrase leak on the wire) + zero `SelfPeerEdge` / contacts created.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_caps::HardwarePostureTier;
use mycelium_crypto::composite_sig::{
    mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
};
use mycelium_crypto::pseudonym::{
    EpochDay, RLN_DEFAULT_BURST_THRESHOLD, RlnBurstWindow, recover_rln_secret_from_shares,
    seal_local_pseudonym, verify_flood_slash, verify_local_pseudonym_seal,
};
use mycelium_crypto::{SuiteId, substrate_for_suite};
use mycelium_data::{
    LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST, LINK_MEDIUM_WAN_OVERLAY,
    LINK_MEDIUM_WIFI_PROXIMITY, ScopePolicy, SpacetimeCapsule, authorize_capsule_link_egress,
};
use mycelium_ui::cap_isolation::{
    WindowLabel, enforce_window_command_capability, is_window_command_authorized,
};
use mycelium_ui::fabric::authz::{
    AuthorizationGate, AuthorizedTransition, VerifiedAuthor, VerifiedRecord,
};
use mycelium_ui::fabric::mesh::MeshSpacetimeBackend;
use mycelium_ui::fabric::port::{FabricRecord, PutRecordRequest, SpacetimeBackend};
use mycelium_ui::fabric::transfer::{
    AIRSHARE_QR_URI_PREFIX, AirShareAcceptEnvelope, AirShareBearerHint, AirShareOfferEnvelope,
    AirShareSessionManager, AirShareWindowTtlSecs, BaoOfferDescriptor, BaoTransferEngine,
    DEFAULT_AIRSHARE_WINDOW_TTL_SECS, MAX_COMPACT_AIRSHARE_QR_URI_BYTES,
    MYCBAO11_CHUNK_GROUP_BYTES, TransferId, select_best_bearer_ladder, verify_fetched_kem_ek,
};
use mycelium_ui::fabric::types::{
    BlobPlaintext, CapsuleDigest, ConductanceQ16, CustodyAckTracking, DeviceId, EndpointSpec,
    EntityId, FabricHandle, HlcInstant, HlcLogical, HlcPhysicalMs, KeyImage32, LocalBoardOptIn,
    MimeType, OpaqueRecordPayload, PairModeKind, ParentFold, PersistMode, ProximityConductanceQ16,
    RecordEditKind, RootId, ScopeId, VaultDirPath,
};
use mycelium_ui::NodeLifecycleManager;
use mycelium_ui::transport::{
    LinkMedium, LivePairTicket, MeshSyncFrame, authorize_sync_frame_egress_for_medium,
};
use mycelium_ui::runtime::SovereignUiRuntime;
use serde_json::{Value, json};
use tokio::sync::broadcast;

static GROUPS_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(tag: &str) -> Self {
        let seq = GROUPS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp").join(format!(
            "myc-groups-e2e-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp groups e2e dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn pulse_all(nodes: &[&SovereignUiRuntime]) {
    for n in nodes {
        let _ = n.trigger_consensus_pulse().await;
    }
}

async fn wait_until_pulsing<F, Fut>(
    timeout_ms: u64,
    label: &str,
    nodes: &[&SovereignUiRuntime],
    mut pred: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    let mut iter = 0u64;
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms waiting for `{label}` (iters={iter})"
        );
        iter += 1;
        if iter % 15 == 0 {
            pulse_all(nodes).await;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}

async fn boot_node(dir: &TempTestDir, handle: &str) -> SovereignUiRuntime {
    let node = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir.path(),
        "127.0.0.1:0",
        handle,
    ))
    .await
    .expect("boot SovereignUiRuntime");
    node.dispatch_ipc(
        WindowLabel::MainShell,
        "mesh_update_endpoints",
        json!({ "relayAddrs": [] }),
    )
    .await
    .expect("clear default relays for isolated loopback test");
    node
}

async fn pair_direct(a: &SovereignUiRuntime, b: &SovereignUiRuntime) {
    let minted = a
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("mint pair ticket");
    let uri = minted["uri"].as_str().expect("ticket uri").to_string();
    let a_pid = a.transport().local_peer_id();
    let b_pid = b.transport().local_peer_id();
    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    let a_rid_hex = hex::encode(a_rid);
    let b_rid_hex = hex::encode(b_rid);

    let conn = b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": uri }),
        )
        .await
        .expect("pair_ticket_connect");
    if conn["status"] == json!("invite_sent") {
        wait_until_pulsing(8_000, "a receives inbound friend invite", &[a, b], || async {
            let st = a
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == b_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": b_rid_hex }),
            )
            .await
            .expect("a friend_invite_accept");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until_pulsing(12_000, "direct peer handshake + standing friend binding", &[a, b], || async {
        let ac = a.transport().connected_peers().await;
        let bc = b.transport().connected_peers().await;
        let a_sees_b = ac.iter().any(|p| p.peer_id == b_pid)
            && a.has_peer_root_in_live_peers(&b_pid, &b_rid).await;
        let b_sees_a = bc.iter().any(|p| p.peer_id == a_pid)
            && b.has_peer_root_in_live_peers(&a_pid, &a_rid).await;
        if !(a_sees_b && b_sees_a) {
            return false;
        }
        let st_a = a
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let st_b = b
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        st_a["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|p| p["rootId"] == b_rid_hex && p["isFriend"] == json!(true)))
            && st_b["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == a_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;
    pulse_all(&[a, b]).await;
}

async fn accept_inbound_group_induction(
    inductor: &SovereignUiRuntime,
    candidate: &SovereignUiRuntime,
    group_id: &str,
) {
    wait_until_pulsing(
        12_000,
        "candidate receives inbound pendingGroupInductions entry",
        &[inductor, candidate],
        || async {
            let st = candidate
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingGroupInductions"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["groupId"] == group_id && i["direction"] == "inbound")
            })
        },
    )
    .await;
    let st = candidate
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    let ind_id = st["pendingGroupInductions"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|i| i["groupId"] == group_id && i["direction"] == "inbound")
        })
        .and_then(|i| i["inductionId"].as_str())
        .expect("inbound inductionId")
        .to_string();
    let acc = candidate
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_induction_accept",
            json!({ "inductionId": ind_id }),
        )
        .await
        .expect("candidate accepts group induction");
    assert_eq!(acc["status"], json!("accepted"));
    let cand_rid = mycelium_ui::fabric::types::RootId::from_raw_bytes(candidate.local_root_id().await);
    let (_, gscope) = mycelium_ui::domain::social_schema::derive_group_scope(&format!("grp:{group_id}"));
    let typed_gscope = mycelium_ui::fabric::types::ScopeId::from_raw_bytes(gscope);
    wait_until_pulsing(
        12_000,
        "inductor admits candidate into group TreeKEM ratchet and syncs GroupAnchor",
        &[inductor, candidate],
        || async {
            let auth = candidate
                .backend()
                .is_root_authorized_in_scope(typed_gscope, cand_rid)
                .await;
            if !auth {
                return false;
            }
            let st = candidate
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["groups"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|g| g["id"] == group_id))
        },
    )
    .await;
}

fn suite03_ed25519_pair(seed_byte: u8) -> ([u8; 32], [u8; 32]) {
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite03");
    let seed = [seed_byte; 64];
    let (_vk, sk) = sub.sig_keygen(&seed).expect("suite03 sig keygen");
    let (ed_sk, ed_vk) =
        mldsa87_ed25519_extract_ed25519_keypair(sk.as_slice()).expect("extract ed25519 keypair");
    (*ed_sk, ed_vk)
}

fn suite03_ed25519_vk(seed_byte: u8) -> [u8; 32] {
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite03");
    let seed = [seed_byte; 64];
    let (vk, _sk) = sub.sig_keygen(&seed).expect("suite03 sig keygen");
    mldsa87_ed25519_extract_ed25519_vk(&vk).expect("extract ed25519 vk")
}

fn make_pseudo_stored_record(
    author_root: RootId,
    hlc_ms: u64,
    is_tombstone: bool,
    is_edited: bool,
    payload: &[u8],
) -> FabricRecord {
    FabricRecord {
        scope_id: ScopeId::from_raw_bytes([0x4C; 32]),
        entity_id: EntityId::from_raw_bytes([0x5E; 32]),
        parent_fold: ParentFold::zero(),
        hlc: HlcInstant::new(HlcPhysicalMs::new(hlc_ms), HlcLogical::new(0)),
        is_edited,
        is_tombstone,
        author_root_id: author_root,
        sender_device_id: DeviceId::from_raw_bytes(*author_root.as_bytes()),
        policy: ScopePolicy::ProximityIsland,
        payload: OpaqueRecordPayload::from_vec(payload.to_vec()),
    }
}

fn drain_notification_dispatches(rx: &mut broadcast::Receiver<String>) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(raw) = rx.try_recv() {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if v.get("type").and_then(Value::as_str) == Some("notification_dispatch") {
                out.push(v);
            }
        }
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ============================================================================
// E2E Pillar 1: Network-of-Trust Groups (PQ TreeKEM + WoT Vouch + Branch Evict)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_network_of_trust_groups_treekem_posts_chat_event_and_subtree_eviction() {
    let dir_a = TempTestDir::new("grp-alice");
    let dir_b = TempTestDir::new("grp-bob");
    let dir_c = TempTestDir::new("grp-carol");
    let dir_d = TempTestDir::new("grp-dave");

    let alice = boot_node(&dir_a, "grp_alice").await;
    let bob = boot_node(&dir_b, "grp_bob").await;
    let carol = boot_node(&dir_c, "grp_carol").await;
    let dave = boot_node(&dir_d, "grp_dave").await;

    // Pair full clique among Alice, Bob, Carol + pair outsider Dave with Alice so
    // non-member confidentiality is proved over a live connected peer link.
    pair_direct(&alice, &bob).await;
    pair_direct(&bob, &carol).await;
    pair_direct(&alice, &carol).await;
    pair_direct(&alice, &dave).await;

    let bob_hex = hex::encode(bob.local_root_id().await);
    let carol_hex = hex::encode(carol.local_root_id().await);

    // 1. Capability isolation gate: VaultAdmin is strictly denied all Group, Check-in & Pair-Invite IPCs.
    for cmd in [
        "group_create",
        "group_update",
        "group_member_induct",
        "group_induction_accept",
        "group_induction_decline",
        "group_member_remove",
        "group_role_update",
        "group_leave",
        "gathering_checkin_qr",
        "gathering_checkin_scan",
        "pair_ticket_rotate",
        "friend_invite_accept",
        "friend_invite_decline",
    ] {
        assert!(is_window_command_authorized(WindowLabel::MainShell, cmd));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, cmd));
        assert!(enforce_window_command_capability(WindowLabel::VaultAdmin, cmd).is_err());
        assert!(
            alice
                .dispatch_ipc(WindowLabel::VaultAdmin, cmd, json!({}))
                .await
                .is_err(),
            "VaultAdmin must be denied `{cmd}`"
        );
    }

    // 2. Alice creates a `member_vouched` chat-enabled group sending pending inductions to Bob & Carol
    //    (zero grace period: founder starts alone until candidates accept!).
    let created = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Cascadia Mycology Circle",
                "description": "Field notes, foraging rides & equipment share",
                "joinPolicy": "member_vouched",
                "maxDelegationDepth": 2,
                "chatEnabled": true,
                "memberRoots": [bob_hex, carol_hex]
            }),
        )
        .await
        .expect("alice group_create");
    assert_eq!(created["ok"], json!(true));
    let gid = created["group"]["id"]
        .as_str()
        .expect("group id")
        .to_string();
    let ch_id = created["group"]["channelId"]
        .as_str()
        .expect("group channelId")
        .to_string();
    assert!(ch_id.starts_with("grp:"));
    assert_eq!(created["group"]["myRole"], json!("founder"));
    assert_eq!(created["group"]["memberCount"], json!(1));
    assert_eq!(created["pendingInductionIds"].as_array().unwrap().len(), 2);

    // Retired shareable group-invite URI commands MUST be rejected as unknown commands,
    // and uninducted peer Dave sees zero groups!
    assert!(
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "group_invite_mint",
                json!({ "groupId": gid, "maxRedemptions": 3, "ttlSecs": 3600 }),
            )
            .await
            .is_err(),
        "retired `group_invite_mint` must be rejected"
    );
    assert!(
        dave.dispatch_ipc(
            WindowLabel::MainShell,
            "group_invite_redeem",
            json!({ "uri": "myc://group/v1/retired" }),
        )
        .await
        .is_err(),
        "retired `group_invite_redeem` must be rejected"
    );
    let dave_pre = dave
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    assert!(
        dave_pre["groups"].as_array().unwrap().is_empty(),
        "uninducted peer Dave must see zero groups"
    );

    // Bob and Carol accept their pending group inductions -> Alice reconciles and admits both!
    pulse_all(&[&alice, &bob, &carol]).await;
    accept_inbound_group_induction(&alice, &bob, &gid).await;
    accept_inbound_group_induction(&alice, &carol, &gid).await;

    // Wait for Alice, Bob, and Carol to converge on the 3-member PQ TreeKEM group.
    pulse_all(&[&alice, &bob, &carol]).await;
    wait_until_pulsing(
        15_000,
        "Alice, Bob, and Carol converge on 3-member group",
        &[&alice, &bob, &carol],
        || async {
            let a_init = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let b_init = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let c_init = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            [&a_init, &b_init, &c_init].iter().all(|init| {
                init["groups"]
                    .as_array()
                    .and_then(|gs| gs.iter().find(|g| g["id"] == gid))
                    .is_some_and(|g| g["memberCount"] == json!(3))
            })
        },
    )
    .await;

    // 4. PQ TreeKEM Group Post: Alice publishes into `groupId` -> Bob & Carol see it; Dave sees 0!
    let group_post_body = "Chanterelles are fruiting along Ridge Trail — bring mesh baskets!";
    let gp = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": group_post_body, "groupId": gid }),
        )
        .await
        .expect("alice group feed_publish");
    assert_eq!(gp["ok"], json!(true));
    assert_eq!(gp["post"]["groupId"], json!(gid));

    pulse_all(&[&alice, &bob, &carol, &dave]).await;
    wait_until_pulsing(
        15_000,
        "Bob and Carol receive PQ TreeKEM group post",
        &[&alice, &bob, &carol],
        || async {
            let b_grp = bob
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "feed_list",
                    json!({ "scope": "group", "groupId": gid }),
                )
                .await
                .unwrap();
            let c_grp = carol
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "feed_list",
                    json!({ "scope": "group", "groupId": gid }),
                )
                .await
                .unwrap();
            let b_ok = b_grp["posts"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["body"] == group_post_body));
            let c_ok = c_grp["posts"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["body"] == group_post_body));
            b_ok && c_ok
        },
    )
    .await;

    // Group posts also surface in `friends` feed for members, and NEVER leak to non-member Dave.
    let carol_friends = carol
        .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "friends" }))
        .await
        .unwrap();
    assert!(
        carol_friends["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["body"] == group_post_body && p["groupId"] == gid)
    );
    let dave_friends = dave
        .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "friends" }))
        .await
        .unwrap();
    assert!(
        !dave_friends["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["body"] == group_post_body),
        "non-member Dave must NEVER decrypt or view group posts"
    );

    // 5. Group Chat (`grp:<64-hex>`): Carol sends a message -> Alice & Bob receive it; Dave does not.
    let chat_text = "I have two extra field guides for Sunday!";
    let sent_chat = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": ch_id, "body": chat_text }),
        )
        .await
        .expect("carol group chat_send");
    assert_eq!(sent_chat["ok"], json!(true));

    pulse_all(&[&alice, &bob, &carol, &dave]).await;
    wait_until_pulsing(
        15_000,
        "Alice and Bob receive group chat message",
        &[&alice, &bob, &carol],
        || async {
            let a_init = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let b_init = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let has_msg = |init: &Value| {
                init["chatMessages"]
                    .as_array()
                    .is_some_and(|ms| {
                        ms.iter()
                            .any(|m| m["channel"] == ch_id && m["body"] == chat_text)
                    })
            };
            has_msg(&a_init) && has_msg(&b_init)
        },
    )
    .await;
    let dave_init = dave
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    assert!(
        !dave_init["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == ch_id),
        "non-member Dave must have zero messages for group channel"
    );

    // 6. Group Event with O(1) audience inheritance + Tier-1 `Going` exact venue reveal!
    let secret_venue = "42 Cedar Hollow Barn, Gate Code #8831";
    let gev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "Autumn Foray & Spore Print Workshop",
                "publicAreaHint": "Cedar Hollow Foothills",
                "exactVenueAddress": secret_venue,
                "parentGroupId": gid
            }),
        )
        .await
        .expect("alice group gathering_create");
    assert_eq!(gev["ok"], json!(true));
    let event_id = gev["gathering"]["eventId"]
        .as_str()
        .expect("eventId")
        .to_string();
    assert_eq!(gev["gathering"]["parentGroupId"], json!(gid));

    // Bob and Carol inherit the Tier-0 event in O(1) via Group TreeKEM WITHOUT seeing exact venue yet.
    pulse_all(&[&alice, &bob, &carol]).await;
    wait_until_pulsing(
        15_000,
        "Bob and Carol inherit Group Event Tier-0 card",
        &[&alice, &bob, &carol],
        || async {
            let b_init = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let c_init = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let sees_ev = |init: &Value| {
                init["gatherings"].as_array().is_some_and(|gs| {
                    gs.iter()
                        .any(|g| g["eventId"] == event_id && g["parentGroupId"] == gid)
                })
            };
            sees_ev(&b_init) && sees_ev(&c_init)
        },
    )
    .await;

    // Verify Tier-1 venue is strictly concealed for Bob & Carol prior to Going RSVP.
    for member_node in [&bob, &carol] {
        let init = member_node
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let ev = init["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["eventId"] == event_id)
            .expect("inherited group event");
        assert_eq!(
            ev["venueUnlocked"],
            json!(false),
            "Tier-1 venueUnlocked must be false before Going RSVP"
        );
        assert!(
            ev["revealedVenue"].is_null(),
            "Tier-1 revealedVenue must be concealed before Going RSVP"
        );
    }

    // Bob RSVPs `going` -> Alice reconciles Tier-1 venue reveal -> Bob unlocks revealedVenue!
    let rsvp = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": event_id, "status": "going" }),
        )
        .await
        .expect("bob RSVP going");
    assert_eq!(rsvp["ok"], json!(true));

    pulse_all(&[&bob, &alice]).await;
    wait_until_pulsing(
        18_000,
        "Bob unlocks Tier-1 revealedVenue after Going RSVP",
        &[&alice, &bob],
        || async {
            // Trigger host state projection/reconciliation on Alice as Bob's RSVP arrives.
            let _ = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await;
            let b_init = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            b_init["gatherings"].as_array().is_some_and(|gs| {
                gs.iter().any(|g| {
                    g["eventId"] == event_id
                        && g["venueUnlocked"] == json!(true)
                        && g["revealedVenue"].as_str() == Some(secret_venue)
                })
            })
        },
    )
    .await;

    // Carol did NOT RSVP Going, so Tier-1 venue address stays strictly hidden from Carol.
    let carol_init_after_bob_rsvp = carol
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    let carol_ev = carol_init_after_bob_rsvp["gatherings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["eventId"] == event_id)
        .expect("carol sees group event");
    assert_eq!(carol_ev["venueUnlocked"], json!(false));
    assert!(
        carol_ev["revealedVenue"].is_null(),
        "Non-Going member Carol must NOT unlock Tier-1 revealedVenue"
    );

    // 7. 2-Hop Web-of-Trust Induction (`Alice -> Bob -> Carol`) + Single-Commit Voucher Branch Eviction:
    //    Alice creates a `member_vouched` group inducting Bob, Bob accepts, Bob inducts Carol
    //    (`group_member_induct`), Carol accepts, and then Alice evicts Bob with `evictSubtree: true`
    //    -> SINGLE TreeKEM commit revoking BOTH Bob AND Carol!
    let created_vouch = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Vouch Subtree Circle",
                "description": "Tests Alice -> Bob -> Carol WoT delegation + branch eviction",
                "joinPolicy": "member_vouched",
                "maxDelegationDepth": 2,
                "chatEnabled": true,
                "memberRoots": [bob_hex]
            }),
        )
        .await
        .expect("alice creates vouch subtree group");
    let vouch_gid = created_vouch["group"]["id"]
        .as_str()
        .expect("vouch_gid")
        .to_string();

    pulse_all(&[&alice, &bob]).await;
    accept_inbound_group_induction(&alice, &bob, &vouch_gid).await;
    pulse_all(&[&alice, &bob]).await;
    wait_until_pulsing(12_000, "Bob syncs vouch subtree group", &[&alice, &bob], || async {
        let a_init = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let b_init = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        a_init["groups"]
            .as_array()
            .and_then(|gs| gs.iter().find(|g| g["id"] == vouch_gid))
            .is_some_and(|g| g["memberCount"] == json!(2))
            && b_init["groups"]
                .as_array()
                .and_then(|gs| gs.iter().find(|g| g["id"] == vouch_gid))
                .is_some_and(|g| g["memberCount"] == json!(2))
    })
    .await;

    // Bob inducts Carol (`Alice -> Bob -> Carol`) -> Carol accepts!
    let bob_vouch = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_member_induct",
            json!({
                "groupId": vouch_gid,
                "memberRootId": carol_hex,
                "role": "member"
            }),
        )
        .await
        .expect("bob inducts carol");
    assert_eq!(bob_vouch["ok"], json!(true));
    assert_eq!(bob_vouch["status"], json!("induction_sent"));

    pulse_all(&[&bob, &carol]).await;
    accept_inbound_group_induction(&bob, &carol, &vouch_gid).await;

    // Wait for Alice to receive Bob's inducted admission of Carol (`vouched_by_root = Bob`).
    pulse_all(&[&alice, &bob, &carol]).await;
    wait_until_pulsing(
        15_000,
        "Alice receives Bob's induction of Carol",
        &[&alice, &bob, &carol],
        || async {
            let a_init = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            a_init["groups"].as_array().is_some_and(|gs| {
                gs.iter().any(|g| {
                    g["id"] == vouch_gid
                        && g["members"]
                            .as_array()
                            .is_some_and(|ms| ms.iter().any(|m| m["rootId"] == carol_hex))
                })
            })
        },
    )
    .await;

    // Wait for Carol (newly vouched by Bob) to immediately see `vouch_gid` and all 3 members
    // WITHOUT Alice having to call `group_update`!
    pulse_all(&[&alice, &bob, &carol]).await;
    wait_until_pulsing(
        15_000,
        "Carol receives Bob-vouched group card and full member roster",
        &[&alice, &bob, &carol],
        || async {
            let c_init = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            c_init["groups"].as_array().is_some_and(|gs| {
                gs.iter().any(|g| {
                    g["id"] == vouch_gid
                        && g["members"].as_array().is_some_and(|ms| ms.len() >= 3)
                })
            })
        },
    )
    .await;

    // Verify Alice's group view reflects `Alice -> Bob -> Carol` (`vouchedBy == bob_hex` for Carol),
    // then Alice directly removes Bob with `evictSubtree: true` (without any prior `group_update`)
    // -> SINGLE PQ TreeKEM epoch commit revoking BOTH Bob AND Carol!
    let evicted = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_member_remove",
            json!({
                "groupId": vouch_gid,
                "memberRootId": bob_hex,
                "evictSubtree": true
            }),
        )
        .await
        .expect("alice subtree eviction of Bob");
    assert_eq!(evicted["ok"], json!(true));
    let evicted_roots: BTreeSet<String> = evicted["evictedRoots"]
        .as_array()
        .expect("evictedRoots array")
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect();
    assert!(
        evicted_roots.contains(&bob_hex),
        "evictedRoots must include Bob: {evicted_roots:?}"
    );
    assert!(
        evicted_roots.contains(&carol_hex),
        "evictedRoots must cascade to Carol (vouched by Bob): {evicted_roots:?}"
    );
    assert_eq!(
        evicted["group"]["memberCount"],
        json!(1),
        "only Founder Alice should remain after subtree eviction"
    );

    // 8. Post-Compromise Security (PCS) check: post-eviction group post published by Alice
    //    under the rotated TreeKEM epoch MUST NOT be readable by evicted Bob or Carol!
    let post_evict_secret = "Post-eviction PCS secret post #9981 — revoked subtree cannot decrypt";
    let gp_pcs = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": post_evict_secret, "ring": "RING_FRIENDS", "groupId": vouch_gid }),
        )
        .await
        .expect("alice post-eviction group publish");
    assert_eq!(gp_pcs["ok"], json!(true));

    let alice_init_after_pcs = alice
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("alice initial_state after PCS group post");
    let alice_posts = alice_init_after_pcs["posts"]
        .as_array()
        .expect("alice initial_state posts array");
    assert_eq!(
        alice_posts[0]["body"],
        json!(post_evict_secret),
        "PCS group post must appear at index 0 of Alice initial_state posts"
    );
    assert_eq!(alice_posts[0]["isTopLevel"], json!(true));
    assert_eq!(alice_posts[0]["isFromMe"], json!(true));
    assert_eq!(alice_posts[0]["showInFollowing"], json!(true));
    assert_eq!(alice_posts[0]["showInFriends"], json!(true));
    assert_eq!(alice_posts[0]["isLocal"], json!(false));
    assert_eq!(alice_posts[0]["isDeleted"], json!(false));

    // Pulse mesh multiple times and give revoked peers ample opportunity to receive any leaked frame.
    for _ in 0..5 {
        pulse_all(&[&alice, &bob, &carol]).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    for (name, revoked_node) in [("Bob", &bob), ("Carol", &carol)] {
        let feed = revoked_node
            .dispatch_ipc(
                WindowLabel::MainShell,
                "feed_list",
                json!({ "scope": "group", "groupId": vouch_gid }),
            )
            .await
            .unwrap();
        assert!(
            !feed["posts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["body"] == post_evict_secret),
            "Evicted member {name} MUST NOT decrypt post-eviction TreeKEM group post!"
        );
    }
}

// ============================================================================
// E2E Pillar 2: `Local` Proximity Island & Always-On Civic Blind Relay
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_local_proximity_island_civic_blind_relay_blsag_rln_block_and_slash() {
    // --- Part A: Always-On Civic Blind Relay on Opted-Out Node + WAN Non-Leakage ---
    let dir_pub = TempTestDir::new("local-pub");
    let dir_civic = TempTestDir::new("local-civic-optout");
    let dir_sub = TempTestDir::new("local-sub-optin");
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("endpoint");

    let pub_node = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(dir_pub.path().to_path_buf()),
        &ep,
        &FabricHandle::normalize("@local_pub.myc").unwrap(),
    )
    .await
    .expect("open publisher mesh backend");
    let civic_node = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(dir_civic.path().to_path_buf()),
        &ep,
        &FabricHandle::normalize("@local_civic.myc").unwrap(),
    )
    .await
    .expect("open opted-out civic relay backend");
    let sub_node = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(dir_sub.path().to_path_buf()),
        &ep,
        &FabricHandle::normalize("@local_sub.myc").unwrap(),
    )
    .await
    .expect("open opted-in subscriber backend");

    // Default posture: every node boots OPTED IN to `Local`.
    assert!(pub_node.local_board_opted_in().await.is_opted_in());
    assert!(civic_node.local_board_opted_in().await.is_opted_in());
    assert!(sub_node.local_board_opted_in().await.is_opted_in());

    // Keep publisher and subscriber OPTED IN; explicitly opt civic_node OUT to test blind custody relay!
    civic_node.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
    assert!(!civic_node.local_board_opted_in().await.is_opted_in());

    // Connect publisher <-> civic_node (opted-out relay) <-> sub_node over loopback LAN proximity.
    let (t_pub, _) = pub_node.mint_pair_ticket().await.expect("pub ticket");
    civic_node
        .connect_pair_ticket(&t_pub, PairModeKind::StandingContact)
        .await
        .expect("civic connects to pub");
    let (t_sub, _) = sub_node.mint_pair_ticket().await.expect("sub ticket");
    civic_node
        .connect_pair_ticket(&t_sub, PairModeKind::StandingContact)
        .await
        .expect("civic connects to sub");

    // Wait for mutual sessions + root bindings to settle.
    let pub_pid = pub_node.local_peer_id();
    let civic_pid = civic_node.local_peer_id();
    let pub_rid = pub_node.local_root_id().await;
    let civic_rid = civic_node.local_root_id().await;
    let pair_start = std::time::Instant::now();
    while pair_start.elapsed() < Duration::from_secs(10) {
        if pub_node.has_peer_root_in_live_peers(civic_pid, civic_rid).await
            && civic_node.has_peer_root_in_live_peers(pub_pid, pub_rid).await
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }

    // Publisher commits a `ScopePolicy::ProximityIsland` capsule.
    let local_scope = ScopeId::from_raw_bytes(*blake3::hash(b"mycelium-local-island-scope").as_bytes());
    let local_eid = EntityId::from_raw_bytes(*blake3::hash(b"local-civic-relay-post-1").as_bytes());
    let local_payload = b"MYR5-proximity-civic-relay-payload".to_vec();

    pub_node
        .put_record(PutRecordRequest {
            scope_id: local_scope,
            entity_id: local_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ProximityIsland,
            payload: OpaqueRecordPayload::from_vec(local_payload.clone()),
            custody_targets: vec![civic_rid],
            extra_direct_peers: vec![civic_rid],
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .expect("publish ProximityIsland capsule");

    // Allow sync delivery to opted-out civic_node.
    let start = std::time::Instant::now();
    let mut civic_stored_blind = false;
    while start.elapsed() < Duration::from_secs(8) {
        let _ = pub_node.trigger_reconciliation_pulse().await;
        let _ = civic_node.trigger_reconciliation_pulse().await;
        let blind_custody = civic_node.custodian_capsules_snapshot().await;
        if blind_custody
            .iter()
            .any(|c| c.header.entity_id == *local_eid.as_bytes())
        {
            civic_stored_blind = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        civic_stored_blind,
        "opted-out civic relay node MUST blindly custody ProximityBlindCustody capsule"
    );

    // Crucial invariant: opted-out civic_node materializes ZERO `Local` plaintext tuples!
    assert!(
        civic_node.get_record(local_scope, local_eid).await.is_none(),
        "opted-out civic relay MUST materialize 0 Local tuples"
    );
    let civic_records = civic_node.list_records().await;
    assert!(
        !civic_records.iter().any(|r| r.policy.is_proximity_only()),
        "opted-out civic relay MUST NOT materialize any proximity-only record into its local record store"
    );
    let civic_blind = civic_node.custodian_capsules_snapshot().await;
    let stored_blind_cap = civic_blind
        .iter()
        .find(|c| c.header.entity_id == *local_eid.as_bytes())
        .expect("blind custody capsule present");
    assert_eq!(
        stored_blind_cap.policy,
        ScopePolicy::ProximityBlindCustody,
        "civic relay MUST downgrade unmaterialized ProximityIsland to ProximityBlindCustody"
    );

    // Unconditional WAN non-leakage across every proximity policy and link medium.
    for policy in [ScopePolicy::ProximityIsland, ScopePolicy::ProximityBlindCustody] {
        assert!(!authorize_capsule_link_egress(&policy, LINK_MEDIUM_WAN_OVERLAY));
        assert!(authorize_capsule_link_egress(&policy, LINK_MEDIUM_BLE_PROXIMITY));
        assert!(authorize_capsule_link_egress(&policy, LINK_MEDIUM_WIFI_PROXIMITY));
        assert!(authorize_capsule_link_egress(&policy, LINK_MEDIUM_LAN_MULTICAST));

        let mut cap = SpacetimeCapsule::new_live(
            *local_scope.as_bytes(),
            *local_eid.as_bytes(),
            [0u8; 16],
            1_750_000_000_000,
            1,
            false,
            [0x11; 32],
            [0x11; 32],
            [0x22; 32],
            local_payload.clone(),
            [0x33; 56],
        );
        cap.policy = policy;
        let frame = MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap));
        assert!(!authorize_sync_frame_egress_for_medium(&frame, LinkMedium::WanOverlay));
        assert!(authorize_sync_frame_egress_for_medium(&frame, LinkMedium::BleProximity(7)));
        assert!(authorize_sync_frame_egress_for_medium(&frame, LinkMedium::WifiProximity(9)));
        assert!(authorize_sync_frame_egress_for_medium(&frame, LinkMedium::LanMulticast));
    }

    // --- Part B: Full SovereignUiRuntime Opted-Out 0-Notification + Opt-In bLSAG Post + 1-Tap Block ---
    let dir_rt_a = TempTestDir::new("local-rt-a");
    let dir_rt_b = TempTestDir::new("local-rt-b");
    let rt_poster = boot_node(&dir_rt_a, "local_poster").await;
    let rt_optout = boot_node(&dir_rt_b, "local_optout").await;
    pair_direct(&rt_poster, &rt_optout).await;

    // Both nodes boot OPTED IN by default; explicitly opt rt_optout OUT to verify 0-materialization & 0-notifications!
    for rt in [&rt_poster, &rt_optout] {
        let init = rt
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .expect("initial_state");
        assert_eq!(init["localBoardOptedIn"], json!(true));
        assert_eq!(init["localDefaultPseudonymous"], json!(true));
    }
    let prefs_off = rt_optout
        .dispatch_ipc(
            WindowLabel::MainShell,
            "local_board_prefs_update",
            json!({ "localBoardOptedIn": false }),
        )
        .await
        .expect("opt out rt_optout");
    assert_eq!(prefs_off["localBoardOptedIn"], json!(false));
    let mut optout_events = rt_optout.subscribe_events();
    let _ = drain_notification_dispatches(&mut optout_events);

    // Publish pseudonymous bLSAG+RLN Local post on rt_poster.
    let lp1 = rt_poster
        .dispatch_ipc(
            WindowLabel::MainShell,
            "local_post_publish",
            json!({ "body": "Free rosemary cuttings by the footbridge!" }),
        )
        .await
        .expect("publish pseudonymous local post");
    assert_eq!(lp1["ok"], json!(true));
    assert_eq!(lp1["isPseudonymous"], json!(true));
    let poster_principal_hex = lp1["pseudonymPrincipalId"]
        .as_str()
        .expect("pseudonymPrincipalId")
        .to_string();
    assert!(
        lp1["post"]["authorName"]
            .as_str()
            .is_some_and(|s| s.starts_with("Nearby neighbor · "))
    );

    // Sync mesh and verify opted-out rt_optout materializes 0 Local posts AND fires 0 notifications!
    for _ in 0..4 {
        pulse_all(&[&rt_poster, &rt_optout]).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let optout_local = rt_optout
        .dispatch_ipc(WindowLabel::MainShell, "feed_list", json!({ "scope": "local" }))
        .await
        .unwrap();
    assert_eq!(
        optout_local["posts"].as_array().unwrap().len(),
        0,
        "opted-out node must materialize 0 Local posts"
    );
    let optout_notifs = drain_notification_dispatches(&mut optout_events);
    assert!(
        optout_notifs.is_empty(),
        "opted-out node must fire 0 notifications for Local proximity traffic, got {optout_notifs:?}"
    );

    // --- Part C: bLSAG Cross-Ring Linkability, Author-Only Delete, 1-Tap Block, & RLN K+1 Flood Slash ---
    let (abuser_sk, abuser_vk) = suite03_ed25519_pair(0x11);
    let (other_sk, other_vk) = suite03_ed25519_pair(0x22);
    let decoy_1 = suite03_ed25519_vk(0x31);
    let decoy_2 = suite03_ed25519_vk(0x32);
    let decoy_3 = suite03_ed25519_vk(0x33);
    let decoy_4 = suite03_ed25519_vk(0x34);

    let epoch = EpochDay(20_612);
    let burst_window = RlnBurstWindow(420);
    let ring_alpha = vec![abuser_vk, decoy_1, decoy_2];
    let ring_beta = vec![decoy_3, decoy_4, abuser_vk];
    let ring_other = vec![decoy_1, other_vk, decoy_3];
    let trusts = vec![
        ProximityConductanceQ16::new(45_000),
        ProximityConductanceQ16::new(30_000),
        ProximityConductanceQ16::new(55_000),
    ];

    let d1 = CapsuleDigest::from_raw_bytes(*blake3::hash(b"local-abuser-post-1").as_bytes());
    let seal_ring_alpha = seal_local_pseudonym(
        &abuser_sk,
        ring_alpha.clone(),
        0,
        epoch,
        burst_window,
        RLN_DEFAULT_BURST_THRESHOLD,
        b"entity-local-1",
        d1.as_bytes(),
    )
    .expect("seal post 1 in ring_alpha");
    assert!(verify_local_pseudonym_seal(&seal_ring_alpha, d1.as_bytes()).is_ok());

    let d2 = CapsuleDigest::from_raw_bytes(*blake3::hash(b"local-abuser-post-2").as_bytes());
    let seal_ring_beta = seal_local_pseudonym(
        &abuser_sk,
        ring_beta.clone(),
        2,
        epoch,
        burst_window,
        RLN_DEFAULT_BURST_THRESHOLD,
        b"entity-local-2",
        d2.as_bytes(),
    )
    .expect("seal post 2 in completely different decoy ring_beta");
    assert!(verify_local_pseudonym_seal(&seal_ring_beta, d2.as_bytes()).is_ok());

    // Same signer across DIFFERENT decoy rings produces the EXACT same PseudonymPrincipalId!
    let abuser_principal = seal_ring_alpha.principal_id();
    assert_eq!(
        abuser_principal,
        seal_ring_beta.principal_id(),
        "bLSAG key_image must link the same abuser across different decoy rings in the same epoch"
    );

    // Author-only delete enforced:
    //   1) Abuser's own genesis post is admitted.
    //   2) Different author (`other`) CANNOT delete abuser's post!
    //   3) Original author (even from different decoy ring `ring_beta` in same epoch!) CAN delete!
    let empty_blocked = BTreeSet::new();
    let empty_slashed = BTreeMap::new();
    let local_observer_root = RootId::from_raw_bytes([0x09; 32]);
    let abuser_root = RootId::from_raw_bytes(abuser_principal.0);

    let auth_a1 = VerifiedAuthor::from_verified_pseudonym(
        &seal_ring_alpha,
        d1,
        &trusts,
        &empty_blocked,
        &empty_slashed,
    )
    .expect("verify abuser author in ring_alpha");
    let rec_v1 = make_pseudo_stored_record(abuser_root, 10_000, false, false, b"local-abuser-post-1");
    let vr_v1 = VerifiedRecord::from_verified_pseudonym(auth_a1, rec_v1.clone()).expect("vr v1");
    assert!(matches!(
        AuthorizationGate::authorize(None, vr_v1, None, &local_observer_root),
        Ok(AuthorizedTransition::AdmitNew(_))
    ));

    // Different author attempts tombstone hijack -> strictly DENIED!
    let d_other = CapsuleDigest::from_raw_bytes(*blake3::hash(b"other-hijack-delete").as_bytes());
    let seal_other = seal_local_pseudonym(
        &other_sk,
        ring_other,
        1,
        epoch,
        burst_window,
        RLN_DEFAULT_BURST_THRESHOLD,
        b"entity-local-1",
        d_other.as_bytes(),
    )
    .expect("seal other author");
    let auth_other = VerifiedAuthor::from_verified_pseudonym(
        &seal_other,
        d_other,
        &trusts,
        &empty_blocked,
        &empty_slashed,
    )
    .expect("verify other author");
    let other_root = RootId::from_raw_bytes(seal_other.principal_id().0);
    let hijack_tomb = make_pseudo_stored_record(other_root, 10_500, true, false, b"");
    let vr_hijack = VerifiedRecord::from_verified_pseudonym(auth_other, hijack_tomb).expect("vr hijack");
    assert!(
        AuthorizationGate::authorize(Some(&rec_v1), vr_hijack, None, &local_observer_root).is_err(),
        "non-author MUST NOT be allowed to delete another pseudonym's Local post"
    );

    // Original author deletes using `seal_ring_beta` (different decoy ring, same principal) -> ALLOWED!
    let auth_a2 = VerifiedAuthor::from_verified_pseudonym(
        &seal_ring_beta,
        d2,
        &trusts,
        &empty_blocked,
        &empty_slashed,
    )
    .expect("verify abuser author in ring_beta");
    let own_tomb = make_pseudo_stored_record(abuser_root, 11_000, true, false, b"");
    let vr_own_tomb = VerifiedRecord::from_verified_pseudonym(auth_a2, own_tomb).expect("vr own tomb");
    assert!(matches!(
        AuthorizationGate::authorize(Some(&rec_v1), vr_own_tomb, None, &local_observer_root),
        Ok(AuthorizedTransition::SupersedeExisting(_))
    ));

    // 1-tap `PseudonymPrincipalId` block silences abuser across DIFFERENT decoy rings!
    let mut blocked_set = BTreeSet::new();
    blocked_set.insert(abuser_principal);
    assert!(
        VerifiedAuthor::from_verified_pseudonym(
            &seal_ring_beta,
            d2,
            &trusts,
            &blocked_set,
            &empty_slashed,
        )
        .is_err(),
        "1-tap PseudonymPrincipalId block must silence abuser even when switching to a brand-new decoy ring"
    );
    // Also verify backend 1-tap block persistence + enforcement on `sub_node` and IPC `local_actor_block_purge`!
    sub_node.block_pseudonym_principal(abuser_principal).await;
    assert!(sub_node.is_pseudonym_blocked(abuser_principal).await);
    assert!(
        sub_node
            .verify_local_pseudonym_author(&seal_ring_beta, d2, &trusts)
            .await
            .is_err(),
        "MeshSpacetimeBackend must reject blocked PseudonymPrincipalId across different decoy rings"
    );
    let purged = rt_poster
        .dispatch_ipc(
            WindowLabel::MainShell,
            "local_actor_block_purge",
            json!({ "principalId": poster_principal_hex }),
        )
        .await
        .expect("1-tap IPC block & purge");
    assert_eq!(purged["ok"], json!(true));
    assert_eq!(purged["purgedCount"], json!(1));

    // RLN K+1 Flood Slash: publishing K+1 (6) posts inside the same 10-min burst window
    // reconstructs the spammer's RLN secret via Lagrange interpolation, emits a verifiable
    // `LocalFloodSlash`, and drops the spammer unconditionally at ingress!
    let (spam_sk, spam_vk) = suite03_ed25519_pair(0x55);
    let spam_ring = vec![decoy_1, spam_vk, decoy_4];
    let spam_window = RlnBurstWindow(777);
    let mut collected_shares = Vec::new();
    let mut slash_proof = None;

    for i in 0..=(RLN_DEFAULT_BURST_THRESHOLD as usize) {
        let msg = format!("spam-flood-post-{i}");
        let digest = CapsuleDigest::from_raw_bytes(*blake3::hash(msg.as_bytes()).as_bytes());
        let eid_bytes = format!("spam-eid-{i}");
        let seal = seal_local_pseudonym(
            &spam_sk,
            spam_ring.clone(),
            1,
            epoch,
            spam_window,
            RLN_DEFAULT_BURST_THRESHOLD,
            eid_bytes.as_bytes(),
            digest.as_bytes(),
        )
        .expect("seal spam post");
        assert!(verify_local_pseudonym_seal(&seal, digest.as_bytes()).is_ok());
        collected_shares.push(seal.rln_share.clone());

        let got_slash = sub_node
            .record_rln_share_and_check_slash(
                KeyImage32::from_raw_bytes(seal.key_image),
                seal.rln_share.clone(),
            )
            .await;
        if i < RLN_DEFAULT_BURST_THRESHOLD as usize {
            assert!(
                got_slash.is_none(),
                "first K={} posts within burst window must NOT slash (i={i})",
                RLN_DEFAULT_BURST_THRESHOLD
            );
        } else {
            let slash = got_slash.expect("K+1 post in same burst window MUST emit LocalFloodSlash");
            assert!(verify_flood_slash(&slash), "LocalFloodSlash proof must verify");
            slash_proof = Some((seal, digest, slash));
        }
    }

    let (spam_seal, spam_digest, slash) = slash_proof.expect("slash emitted");
    // Independent cryptographic verification via `recover_rln_secret_from_shares`.
    let recovered = recover_rln_secret_from_shares(&collected_shares, spam_seal.key_image)
        .expect("recover_rln_secret_from_shares ok")
        .expect("Lagrange recovery must reconstruct spammer RLN secret at K+1 shares");
    assert_eq!(recovered.recovered_a0, slash.recovered_a0);

    // Spammer is now dropped at ingress on `sub_node` for any further post in the slashed burst window,
    // even when switching to a brand-new decoy ring!
    let next_digest = CapsuleDigest::from_raw_bytes(*blake3::hash(b"post-slash-attempt").as_bytes());
    let next_seal = seal_local_pseudonym(
        &spam_sk,
        vec![decoy_2, spam_vk, decoy_3],
        1,
        epoch,
        spam_window,
        RLN_DEFAULT_BURST_THRESHOLD,
        b"spam-eid-post-slash",
        next_digest.as_bytes(),
    )
    .expect("seal post-slash attempt");
    assert!(
        sub_node
            .verify_local_pseudonym_author(&next_seal, next_digest, &trusts)
            .await
            .is_err(),
        "slashed spammer MUST be unconditionally dropped at ingress in the slashed burst window"
    );
    let mut slashed_map = BTreeMap::new();
    slashed_map.insert(
        (KeyImage32::from_raw_bytes(spam_seal.key_image), slash.burst_window),
        slash,
    );
    assert!(
        VerifiedAuthor::from_verified_pseudonym(
            &spam_seal,
            spam_digest,
            &trusts,
            &empty_blocked,
            &slashed_map,
        )
        .is_err(),
        "AuthorizationGate author verification must reject slashed key_image"
    );
    let _ = ConductanceQ16::new(30_000);
}

// ============================================================================
// E2E Pillar 3: `AirShare` + Unified `MYCBAO11` `BaoTransferEngine`
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_airshare_ephemeral_window_qr_bao_resumption_hotspot_and_zero_friends() {
    let dir_tx = TempTestDir::new("airshare-tx");
    let dir_rx = TempTestDir::new("airshare-rx");
    let sender_rt = boot_node(&dir_tx, "airshare_sender_canary_44").await;
    let receiver_rt = boot_node(&dir_rx, "airshare_receiver_canary_88").await;

    let rx_handle = receiver_rt.local_handle().await;
    let rx_root_bytes = receiver_rt.local_root_id().await;
    let rx_root_hex = hex::encode(rx_root_bytes);

    // 1. Capability isolation: all 8 AirShare IPCs are MainShell-only.
    for cmd in [
        "airshare_receive_start",
        "airshare_receive_stop",
        "airshare_offer_create",
        "airshare_offer_receive",
        "airshare_offer_accept",
        "airshare_offer_decline",
        "airshare_status",
        "airshare_item_export",
    ] {
        assert!(is_window_command_authorized(WindowLabel::MainShell, cmd));
        assert!(!is_window_command_authorized(WindowLabel::VaultAdmin, cmd));
        assert!(
            receiver_rt
                .dispatch_ipc(WindowLabel::VaultAdmin, cmd, json!({}))
                .await
                .is_err()
        );
    }

    // 2. Open 5-minute (`300 s`) ephemeral receive window via IPC -> zero `@handle` or `RootId` leaked!
    let started = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_receive_start",
            json!({
                "ttlSecs": DEFAULT_AIRSHARE_WINDOW_TTL_SECS,
                "bearerHints": [
                    { "kind": "wifi_aware_nan", "serviceIdHex": "a1b2c3d4e5f6" },
                    { "kind": "lan_udp", "addr": "192.168.42.19:42819" }
                ]
            }),
        )
        .await
        .expect("airshare_receive_start");
    assert_eq!(started["ok"], json!(true));
    assert_eq!(started["active"], json!(true));
    let qr_uri = started["qrUri"].as_str().expect("qrUri").to_string();
    let sas_code = started["sasCode"].as_str().expect("sasCode").to_string();
    assert!(qr_uri.starts_with(AIRSHARE_QR_URI_PREFIX));
    assert!(qr_uri.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
    assert!(
        mycelium_ui::encode_qr_matrix_with_ec(qr_uri.as_bytes(), mycelium_ui::EcLevel::M).is_ok(),
        "compact AirShare QR URI ({} B) must fit scannable QR matrix at EcLevel::M",
        qr_uri.len()
    );
    assert!(!qr_uri.contains(&rx_handle));
    assert!(!qr_uri.contains(&rx_root_hex));
    assert!(!sas_code.contains(&rx_handle));

    // QR URI roundtrip & SAS / ek_pin integrity verification.
    let decoded_adv = mycelium_ui::fabric::transfer::decode_airshare_qr_uri(&qr_uri)
        .expect("decode AirShare QR URI");
    assert!(decoded_adv.ephemeral_kem_ek.is_empty());
    assert_ne!(decoded_adv.ek_pin, [0u8; 32]);
    assert_eq!(decoded_adv.sas_code.as_str(), sas_code);
    assert_eq!(
        decoded_adv.expires_unix_s - decoded_adv.opened_unix_s,
        DEFAULT_AIRSHARE_WINDOW_TTL_SECS
    );
    let mut tampered_adv = decoded_adv.clone();
    tampered_adv.ek_pin[0] ^= 0xFF;
    let tampered_uri = mycelium_ui::fabric::transfer::encode_airshare_qr_uri(&tampered_adv);
    assert!(
        mycelium_ui::fabric::transfer::decode_airshare_qr_uri(&tampered_uri).is_err(),
        "tampered ek_pin must fail SAS binding verification"
    );

    // 3. Multi-chunk `16 KiB` verified Bao transfer (`72 KiB` = 5 chunk groups!)
    //    with corrupted chunk rejection & exact chunk-level resumption via `BaoTransferEngine`.
    let blob_len = MYCBAO11_CHUNK_GROUP_BYTES * 4 + 6_789; // 72,325 bytes -> 5 chunks
    let mut large_blob = vec![0u8; blob_len];
    for (idx, b) in large_blob.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(131).wrapping_add(17)) ^ (idx >> 5)) as u8;
    }

    let sender_engine = BaoTransferEngine::new();
    let receiver_engine = BaoTransferEngine::new();
    let tid = TransferId::generate().expect("generate transfer id");
    let cid = *blake3::hash(&large_blob).as_bytes();
    let k_media = *blake3::hash(b"airshare-ephemeral-media-key").as_bytes();

    let (offer_item, slices) = sender_engine
        .slice_blob_to_chunks_with_meta(
            tid,
            cid,
            &large_blob,
            k_media,
            "image/webp",
            "field-panorama.webp",
        )
        .expect("slice 72 KiB blob into 16 KiB MYCBAO11 chunks");
    assert_eq!(slices.len(), 5, "72 KiB encrypted blob must span 5 16-KiB Bao chunks");

    // 4. Full Suite 0x03 KEM offer + AEAD accept with sealed `EphemeralHotspot` credentials!
    let now_s = 1_760_000_000u64;
    let mut rx_mgr = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(300));
    let mut tx_mgr = AirShareSessionManager::new();
    let adv = rx_mgr.open_receive_window_with_bearers(
        now_s,
        vec![AirShareBearerHint::LanUdp {
            addr: "192.168.50.10:42819".into(),
        }],
    );
    let adv_uri = mycelium_ui::fabric::transfer::encode_airshare_qr_uri(&adv);
    assert!(adv_uri.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
    assert!(
        mycelium_ui::encode_qr_matrix_with_ec(adv_uri.as_bytes(), mycelium_ui::EcLevel::M).is_ok()
    );
    let mut parsed_adv =
        mycelium_ui::fabric::transfer::decode_airshare_qr_uri(&adv_uri).expect("QR roundtrip");
    assert!(parsed_adv.ephemeral_kem_ek.is_empty());
    assert_eq!(parsed_adv.session_id, adv.session_id);
    assert_eq!(parsed_adv.ek_pin, adv.ek_pin);
    assert_eq!(parsed_adv.sas_code, adv.sas_code);
    assert_eq!(parsed_adv.bearer_hints, adv.bearer_hints);
    assert!(verify_fetched_kem_ek(&parsed_adv.ek_pin, &adv.ephemeral_kem_ek));
    let mut forged_ek = adv.ephemeral_kem_ek.clone();
    forged_ek[17] ^= 0xA5;
    assert!(!verify_fetched_kem_ek(&parsed_adv.ek_pin, &forged_ek));
    parsed_adv.ephemeral_kem_ek = adv.ephemeral_kem_ek.clone();

    // Bearer ladder prefers LanUdp > WifiAwareNan > EphemeralHotspot > BleL2cap.
    let chosen_bearer = select_best_bearer_ladder(
        &[
            AirShareBearerHint::BleL2cap { psm: 0x0080, ble_id: 1 },
            AirShareBearerHint::WifiAwareNan { service_id: [0x11; 6] },
        ],
        &[
            AirShareBearerHint::WifiAwareNan { service_id: [0x11; 6] },
            AirShareBearerHint::BleL2cap { psm: 0x0080, ble_id: 1 },
        ],
    );
    assert!(matches!(chosen_bearer, AirShareBearerHint::WifiAwareNan { .. }));

    let offer_env: AirShareOfferEnvelope = tx_mgr
        .create_offer(
            &parsed_adv,
            vec![offer_item.clone()],
            vec![AirShareBearerHint::BleL2cap { psm: 0x0081, ble_id: 2 }],
            now_s + 10,
        )
        .expect("Suite 0x03 KEM create_offer");
    let pending = rx_mgr
        .receive_offer(&offer_env, now_s + 12)
        .expect("Suite 0x03 KEM receive_offer");
    assert_eq!(pending.sas_code, adv.sas_code);
    assert_eq!(pending.item_count, 1);
    assert_eq!(pending.total_bytes, large_blob.len() as u64);

    // Receiver accepts with sealed `EphemeralHotspot` credentials; verify ZERO plaintext leakage!
    let hotspot_ssid = "MYC-HOTSPOT-7749";
    let hotspot_pass = "UltraSecretEphemeralPassphrase99!";
    let hotspot_hint = AirShareBearerHint::EphemeralHotspot {
        ssid: hotspot_ssid.into(),
        passphrase: hotspot_pass.into(),
        gateway_addr: "192.168.49.1:42819".into(),
    };
    let accept_env: AirShareAcceptEnvelope = rx_mgr
        .accept_offer(pending.transfer_id, Some(hotspot_hint.clone()))
        .expect("accept_offer with sealed EphemeralHotspot");
    let mut accept_cbor = Vec::new();
    ciborium::into_writer(&accept_env, &mut accept_cbor).expect("CBOR encode accept envelope");
    assert!(
        !contains_subslice(&accept_cbor, hotspot_ssid.as_bytes()),
        "EphemeralHotspot SSID MUST be AEAD-sealed, never plaintext on wire"
    );
    assert!(
        !contains_subslice(&accept_cbor, hotspot_pass.as_bytes()),
        "EphemeralHotspot passphrase MUST be AEAD-sealed, never plaintext on wire"
    );

    // Sender decrypts accept envelope and recovers exact hotspot credentials!
    let opened_accept = tx_mgr
        .open_accept_envelope(&accept_env)
        .expect("sender open_accept_envelope");
    assert!(opened_accept.accepted);
    assert_eq!(opened_accept.upgraded_bearer, Some(hotspot_hint));

    // Expired receive window (`now_s + 301`) rejects late offers!
    assert!(
        rx_mgr.receive_offer(&offer_env, now_s + 301).is_err(),
        "5-minute ephemeral window MUST reject offers after expiry"
    );

    // Register transfer in receiver BaoTransferEngine, simulate drop + corrupted chunk + exact resumption!
    receiver_engine
        .begin_inbound_transfer(BaoOfferDescriptor {
            transfer_id: tid,
            items: vec![offer_item.clone()],
        })
        .expect("begin_inbound_transfer");

    // Deliver chunks 0, 2, 4 out of order.
    for idx in [0usize, 2, 4] {
        let prog = receiver_engine
            .ingest_verified_chunk(&slices[idx])
            .expect("ingest valid chunk");
        assert!(!prog.completed);
    }

    // Attempt to inject a CORRUPTED chunk 1 (1-bit flip in ciphertext) -> MUST be rejected!
    let mut bad_chunk_1 = slices[1].clone();
    bad_chunk_1.ciphertext_chunk[37] ^= 0x01;
    assert!(
        receiver_engine.ingest_verified_chunk(&bad_chunk_1).is_err(),
        "corrupted 16 KiB Bao chunk MUST fail Merkle proof verification immediately"
    );

    // Attempt to inject a chunk with CORRUPTED outboard proof -> MUST be rejected!
    let mut bad_proof_3 = slices[3].clone();
    if let Some(first) = bad_proof_3.outboard_proof.first_mut() {
        *first ^= 0x80;
    }
    assert!(
        receiver_engine.ingest_verified_chunk(&bad_proof_3).is_err(),
        "corrupted Bao outboard proof MUST be rejected"
    );

    // Exact resumption: missing_chunk_indices & build_range_request report ONLY [1, 3]!
    assert_eq!(receiver_engine.missing_chunk_indices(tid, cid), vec![1, 3]);
    let resume_req = receiver_engine.build_range_request(tid, cid);
    assert_eq!(resume_req.missing_chunks, vec![1, 3]);
    assert!(
        receiver_engine.finalize_verified_item(tid, cid).is_err(),
        "incomplete Bao transfer must refuse finalization"
    );

    // Re-transmit ONLY the missing chunks [1, 3] -> completes with byte-exact plaintext!
    for idx in resume_req.missing_chunks {
        let _ = receiver_engine
            .ingest_verified_chunk(&slices[idx as usize])
            .expect("ingest resumed chunk");
    }
    assert!(receiver_engine.missing_chunk_indices(tid, cid).is_empty());
    let recovered_blob = receiver_engine
        .finalize_verified_item(tid, cid)
        .expect("finalize verified 72 KiB Bao transfer");
    assert_eq!(
        recovered_blob, large_blob,
        "finalized Bao transfer must match original 72 KiB plaintext byte-for-byte"
    );

    // 5. Complete IPC offer -> receive -> accept flow between sender_rt & receiver_rt and prove
    //    ZERO `SelfPeerEdge` / zero standing contacts created on EITHER node!
    let ipc_offer = sender_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_create",
            json!({
                "receiverQrUri": qr_uri,
                "items": [{
                    "titleHint": "field-panorama.webp",
                    "mime": "image/webp",
                    "dataBase64": BASE64_STANDARD.encode(&large_blob[..4096]),
                }],
                "bearerHints": [{ "kind": "lan_udp", "addr": "192.168.42.99:42819" }]
            }),
        )
        .await
        .expect("IPC airshare_offer_create");
    assert_eq!(ipc_offer["ok"], json!(true));
    assert_eq!(ipc_offer["sasCode"], json!(sas_code));
    let ipc_tid = ipc_offer["transferId"].as_str().expect("transferId").to_string();

    let ipc_recv = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_receive",
            json!({ "envelopeBase64": ipc_offer["envelopeBase64"] }),
        )
        .await
        .expect("IPC airshare_offer_receive");
    assert_eq!(ipc_recv["ok"], json!(true));
    assert_eq!(ipc_recv["offer"]["sasCode"], json!(sas_code));

    let ipc_accept = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_accept",
            json!({
                "transferId": ipc_tid,
                "upgradedBearer": {
                    "kind": "ephemeral_hotspot",
                    "ssid": hotspot_ssid,
                    "passphrase": hotspot_pass,
                    "gatewayAddr": "192.168.49.1:42819"
                }
            }),
        )
        .await
        .expect("IPC airshare_offer_accept");
    assert_eq!(ipc_accept["ok"], json!(true));
    assert_eq!(ipc_accept["accepted"], json!(true));

    // Verify ZERO forced friendships / ZERO `SelfPeerEdge` / ZERO standing contacts on both nodes!
    for (label, rt) in [("sender", &sender_rt), ("receiver", &receiver_rt)] {
        let init = rt
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .expect("initial_state");
        assert!(
            init["connectedPeers"].as_array().unwrap().is_empty(),
            "AirShare MUST create zero connectedPeers on {label}"
        );
        assert!(
            init["peers"].as_object().unwrap().is_empty(),
            "AirShare MUST create zero standing peers / SelfPeerEdge on {label}"
        );
        assert!(
            init["conversations"].as_array().unwrap().is_empty(),
            "AirShare MUST create zero DM conversations on {label}"
        );
    }

    // Stop receive window cleanly.
    let stopped = receiver_rt
        .dispatch_ipc(WindowLabel::MainShell, "airshare_receive_stop", json!({}))
        .await
        .expect("airshare_receive_stop");
    assert_eq!(stopped["active"], json!(false));

    // Touch typed helpers cleanly to ensure CAS BlobPlaintext / MimeType compile & roundtrip.
    let _ = (
        BlobPlaintext::from_slice(&large_blob[..32]),
        MimeType::try_from_str("image/webp").expect("valid mime"),
        PersistMode::Immediate,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_airshare_live_lan_discovery_100kib_multichunk_export_and_quiescence() {
    let dir_tx = TempTestDir::new("airshare-lan-tx");
    let dir_rx = TempTestDir::new("airshare-lan-rx");
    let sender_rt = boot_node(&dir_tx, "airshare_lan_sender").await;
    let receiver_rt = boot_node(&dir_rx, "airshare_lan_receiver").await;

    // Attach both nodes to a shared VirtualLanBus simulating a local Wi-Fi / LAN multicast domain.
    let lan_bus = mycelium_ui::transport::VirtualLanBus::new();
    sender_rt.live_mesh().attach_virtual_lan_bus(std::sync::Arc::clone(&lan_bus)).await;
    receiver_rt.live_mesh().attach_virtual_lan_bus(std::sync::Arc::clone(&lan_bus)).await;

    // 1. Receiver opens AirShare window -> compact QR (< 380 B, EcLevel::M scannable!) + immediate AEAD LAN beacon!
    let started = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_receive_start",
            json!({ "ttlSecs": 300 }),
        )
        .await
        .expect("airshare_receive_start");
    assert_eq!(started["ok"], json!(true));
    let qr_uri = started["qrUri"].as_str().expect("qrUri").to_string();
    let expected_sid = started["sessionId"].as_str().expect("sessionId").to_string();
    let expected_sas = started["sasCode"].as_str().expect("sasCode").to_string();
    assert!(
        qr_uri.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES,
        "QR URI length {} exceeded {} B",
        qr_uri.len(),
        MAX_COMPACT_AIRSHARE_QR_URI_BYTES
    );
    assert!(
        mycelium_ui::encode_qr_matrix_with_ec(qr_uri.as_bytes(), mycelium_ui::EcLevel::M).is_ok(),
        "AirShare QR URI must encode cleanly into a Version 9..14 QR matrix at EcLevel::M"
    );

    // 2. Sender automatically discovers Receiver via AEAD-cloaked LAN beacon in `nearbyReceivers`
    //    (and Receiver's own `nearbyReceivers` strictly excludes its own active window).
    wait_until_pulsing(4_000, "sender discovers nearby AirShare receiver", &[], || async {
        let st = sender_rt
            .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
            .await
            .expect("sender airshare_status");
        st["nearbyReceivers"]
            .as_array()
            .and_then(|arr| arr.iter().find(|r| r["sessionId"].as_str() == Some(expected_sid.as_str())))
            .is_some()
    })
    .await;
    let discovered_qr_uri = {
        let st_tx = sender_rt
            .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
            .await
            .unwrap();
        let hit = st_tx["nearbyReceivers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["sessionId"] == json!(expected_sid))
            .expect("discovered nearby receiver");
        assert_eq!(hit["sasCode"], json!(expected_sas));
        let uri = hit["qrUri"].as_str().unwrap().to_string();
        assert!(
            mycelium_ui::encode_qr_matrix_with_ec(uri.as_bytes(), mycelium_ui::EcLevel::M).is_ok()
        );

        let st_rx = receiver_rt
            .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
            .await
            .unwrap();
        assert!(
            st_rx["nearbyReceivers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["sessionId"] != json!(expected_sid)),
            "Receiver must never list its own active window in nearbyReceivers"
        );
        uri
    };

    // 3. Sender sends a 100 KiB (`102,400 B`, 7 MYCBAO11 16-KiB chunks!) binary file + a text/plain note
    //    using the compact discovered QR (`FetchKemKey` -> `verify_fetched_kem_ek` -> `OfferEnvelope`).
    let binary_len = 100 * 1024; // 102,400 B -> 7 encrypted 16 KiB MYCBAO11 chunks!
    let mut binary_payload = vec![0u8; binary_len];
    for (i, b) in binary_payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(173).wrapping_add(29)) ^ (i >> 7)) as u8;
    }
    let note_text = "Field coordinates: 30.2672 N, 97.7431 W — zero-contact AirShare drop.";

    let offered = sender_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_create",
            json!({
                "receiverQrUri": discovered_qr_uri,
                "items": [
                    {
                        "titleHint": "telemetry-100k.bin",
                        "mime": "application/octet-stream",
                        "dataBase64": BASE64_STANDARD.encode(&binary_payload),
                    },
                    {
                        "titleHint": "coordinates.txt",
                        "mime": "text/plain",
                        "dataBase64": BASE64_STANDARD.encode(note_text.as_bytes()),
                    }
                ]
            }),
        )
        .await
        .expect("airshare_offer_create over live LAN UDP");
    assert_eq!(offered["ok"], json!(true));
    assert_eq!(offered["sasCode"], json!(expected_sas));
    assert_eq!(offered["itemCount"], json!(2));
    assert_eq!(offered["chunkCount"], json!(8)); // 7 chunks (100 KiB) + 1 chunk (note)
    let transfer_id = offered["transferId"].as_str().unwrap().to_string();
    let bin_cid = offered["items"][0]["cid"].as_str().unwrap().to_string();
    let note_cid = offered["items"][1]["cid"].as_str().unwrap().to_string();

    // 4. Receiver AUTOMATICALLY receives pendingOffers over live UDP (zero manual airshare_offer_receive!)
    wait_until_pulsing(4_000, "receiver auto-receives live UDP pendingOffers", &[], || async {
        let st = receiver_rt
            .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
            .await
            .unwrap();
        st["pendingOffers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|o| o["transferId"] == json!(transfer_id)))
    })
    .await;

    // 5. Receiver calls `airshare_offer_accept` -> all 8 verified Bao chunks stream automatically
    //    to `completed == true` on BOTH Sender AND Receiver!
    let accepted = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_accept",
            json!({ "transferId": transfer_id }),
        )
        .await
        .expect("airshare_offer_accept");
    assert_eq!(accepted["ok"], json!(true));
    assert_eq!(accepted["progress"]["totalChunks"], json!(8));

    wait_until_pulsing(
        6_000,
        "100 KiB multi-chunk transfer completed on BOTH Sender and Receiver",
        &[],
        || async {
            let rx_st = receiver_rt
                .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
                .await
                .unwrap();
            let tx_st = sender_rt
                .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
                .await
                .unwrap();
            let rx_done = rx_st["activeTransfers"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter().any(|t| {
                        t["transferId"] == json!(transfer_id)
                            && t["completed"] == json!(true)
                            && t["receivedChunks"] == json!(8)
                    })
                });
            let tx_done = tx_st["activeTransfers"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter().any(|t| {
                        t["transferId"] == json!(transfer_id)
                            && t["completed"] == json!(true)
                            && t["receivedChunks"] == json!(8)
                    })
                });
            rx_done && tx_done
        },
    )
    .await;

    // 6. Verify `completedItems` metadata + `airshare_item_export` byte-for-byte 100 KiB binary + text note!
    let rx_final_st = receiver_rt
        .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
        .await
        .unwrap();
    let completed_items = rx_final_st["completedItems"].as_array().unwrap();
    assert_eq!(completed_items.len(), 2);
    let note_meta = completed_items
        .iter()
        .find(|i| i["cid"] == json!(note_cid))
        .expect("completed text note metadata");
    assert_eq!(note_meta["textPreview"], json!(note_text));

    let exported_bin = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_item_export",
            json!({ "transferId": transfer_id, "cid": bin_cid }),
        )
        .await
        .expect("export 100 KiB binary item");
    assert_eq!(exported_bin["ok"], json!(true));
    assert_eq!(exported_bin["byteLen"], json!(binary_len));
    assert!(exported_bin["textUtf8"].is_null());
    let exported_bin_bytes = BASE64_STANDARD
        .decode(exported_bin["dataBase64"].as_str().unwrap())
        .expect("decode exported base64");
    assert_eq!(exported_bin_bytes, binary_payload);

    let exported_note = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_item_export",
            json!({ "transferId": transfer_id, "cid": note_cid }),
        )
        .await
        .expect("export text note item");
    assert_eq!(exported_note["ok"], json!(true));
    assert_eq!(exported_note["textUtf8"], json!(note_text));

    // 7. Stop receive window -> 0 contacts, 0 conversations, and 0 background beacon emissions!
    let stopped = receiver_rt
        .dispatch_ipc(WindowLabel::MainShell, "airshare_receive_stop", json!({}))
        .await
        .expect("airshare_receive_stop");
    assert_eq!(stopped["active"], json!(false));

    for (label, rt) in [("sender", &sender_rt), ("receiver", &receiver_rt)] {
        let init = rt
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(
            init["connectedPeers"].as_array().unwrap().is_empty(),
            "zero connectedPeers on {label}"
        );
        assert!(
            init["peers"].as_object().unwrap().is_empty(),
            "zero contacts / SelfPeerEdge on {label}"
        );
        assert!(
            init["conversations"].as_array().unwrap().is_empty(),
            "zero conversations on {label}"
        );
    }

    // Verify idle quiescence after `airshare_receive_stop`: attach a fresh passive listener to the LAN bus
    // and confirm zero AirShare LAN beacons arrive across a 3-second quiet window (`> 2.5 s` beacon period).
    let dir_probe = TempTestDir::new("airshare-lan-quiet-probe");
    let probe_rt = boot_node(&dir_probe, "airshare_lan_quiet_probe").await;
    probe_rt
        .live_mesh()
        .attach_virtual_lan_bus(std::sync::Arc::clone(&lan_bus))
        .await;
    let _ = probe_rt
        .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2_800)).await;
    let probe_st = probe_rt
        .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
        .await
        .unwrap();
    assert!(
        probe_st["nearbyReceivers"].as_array().unwrap().is_empty(),
        "stopped AirShare receiver MUST emit 0 pkt/s (zero beacons observed across 2.8 s)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_airshare_isolated_nat_keyed_home_relay_only_100kib_multichunk_zero_friends() {
    let dir_relay = TempTestDir::new("airshare-relay");
    let dir_tx = TempTestDir::new("airshare-nat-tx");
    let dir_rx = TempTestDir::new("airshare-nat-rx");

    // 1. Boot blind keyed Home Relay (`#TestKey`) in server mode.
    let relay_secret = "TestKey";
    let relay_rt = Box::pin(SovereignUiRuntime::new_relay_in_dir(
        dir_relay.path().to_path_buf(),
        "127.0.0.1:0",
        "@blind-relay.myc",
    ))
    .await
    .expect("boot headless keyed Home Relay");
    relay_rt.live_mesh().set_relay_server_mode(true);
    relay_rt
        .live_mesh()
        .set_required_inbound_relay_key(Some(relay_secret));
    let relay_spec = format!("127.0.0.1:{}#{relay_secret}", relay_rt.udp_listen_addr().port());

    // 2. Boot Sender and Receiver behind isolated strict NATs (ZERO direct UDP route allowed!).
    let sender_rt = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir_tx.path(),
        "127.0.0.1:0",
        "isolated_nat_sender",
    ))
    .await
    .expect("boot isolated NAT sender");
    let receiver_rt = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir_rx.path(),
        "127.0.0.1:0",
        "isolated_nat_receiver",
    ))
    .await
    .expect("boot isolated NAT receiver");

    for node in [&sender_rt, &receiver_rt] {
        node.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .expect("configure keyed Home Relay");
        node.live_mesh()
            .set_simulate_strict_nat_drop_unsolicited(true)
            .await;
        node.live_mesh().ensure_relay_registered_now().await;
    }

    // 3. Receiver opens AirShare window; strip any direct `LanUdp` hint from the scanned QR URI
    //    so the QR carries STRICTLY `RelayBridge { spec: relay_spec }` (0 direct IP/port!).
    let started = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_receive_start",
            json!({ "ttlSecs": 300 }),
        )
        .await
        .expect("receiver airshare_receive_start");
    let raw_qr = started["qrUri"].as_str().unwrap();
    let expected_sas = started["sasCode"].as_str().unwrap().to_string();
    let mut relay_only_adv =
        mycelium_ui::fabric::transfer::decode_airshare_qr_uri(raw_qr).expect("decode receiver QR");
    relay_only_adv.bearer_hints = vec![AirShareBearerHint::RelayBridge {
        spec: relay_spec.clone(),
    }];
    let relay_only_qr = mycelium_ui::fabric::transfer::encode_airshare_qr_uri(&relay_only_adv);
    assert!(relay_only_qr.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
    assert!(
        mycelium_ui::encode_qr_matrix_with_ec(
            relay_only_qr.as_bytes(),
            mycelium_ui::EcLevel::M
        )
        .is_ok(),
        "relay-only compact AirShare QR must encode at EcLevel::M"
    );

    // 4. Sender scans relay-only QR and sends a 100 KiB (`102,400 B`, 7 MYCBAO11 chunks!) payload
    //    strictly via the blind `#TestKey` Home Relay (`FetchKemKey` -> `OfferEnvelope`).
    let payload_len = 100 * 1024;
    let mut payload_100k = vec![0u8; payload_len];
    for (idx, byte) in payload_100k.iter_mut().enumerate() {
        *byte = ((idx.wrapping_mul(97).wrapping_add(53)) ^ (idx >> 6)) as u8;
    }
    let offered = sender_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_create",
            json!({
                "receiverQrUri": relay_only_qr,
                "items": [{
                    "titleHint": "relay-nat-100k.dat",
                    "mime": "application/octet-stream",
                    "dataBase64": BASE64_STANDARD.encode(&payload_100k),
                }]
            }),
        )
        .await
        .expect("airshare_offer_create strictly through keyed Home Relay");
    assert_eq!(offered["ok"], json!(true));
    assert_eq!(offered["sasCode"], json!(expected_sas));
    assert_eq!(offered["chunkCount"], json!(7));
    let transfer_id = offered["transferId"].as_str().unwrap().to_string();
    let item_cid = offered["items"][0]["cid"].as_str().unwrap().to_string();

    // 5. Receiver automatically receives `pendingOffers` via Home Relay and calls `airshare_offer_accept`.
    wait_until_pulsing(
        5_000,
        "isolated-NAT receiver gets AirShare offer via keyed Home Relay",
        &[],
        || async {
            let st = receiver_rt
                .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
                .await
                .unwrap();
            st["pendingOffers"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|o| o["transferId"] == json!(transfer_id)))
        },
    )
    .await;

    let accepted = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_offer_accept",
            json!({ "transferId": transfer_id }),
        )
        .await
        .expect("receiver airshare_offer_accept via Home Relay");
    assert_eq!(accepted["ok"], json!(true));
    assert_eq!(accepted["progress"]["totalChunks"], json!(7));

    // 6. All 7 verified 16 KiB MYCBAO11 chunks stream through the blind `#TestKey` Home Relay
    //    to `completed == true` on BOTH Sender and Receiver!
    wait_until_pulsing(
        10_000,
        "100 KiB multi-chunk transfer completes strictly via keyed Home Relay",
        &[],
        || async {
            let rx_st = receiver_rt
                .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
                .await
                .unwrap();
            let tx_st = sender_rt
                .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
                .await
                .unwrap();
            let rx_done = rx_st["activeTransfers"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter().any(|t| {
                        t["transferId"] == json!(transfer_id)
                            && t["completed"] == json!(true)
                            && t["receivedChunks"] == json!(7)
                    })
                });
            let tx_done = tx_st["activeTransfers"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter().any(|t| {
                        t["transferId"] == json!(transfer_id)
                            && t["completed"] == json!(true)
                            && t["receivedChunks"] == json!(7)
                    })
                });
            rx_done && tx_done
        },
    )
    .await;

    let exported = receiver_rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_item_export",
            json!({ "transferId": transfer_id, "cid": item_cid }),
        )
        .await
        .expect("airshare_item_export 100 KiB relayed file");
    assert_eq!(exported["ok"], json!(true));
    assert_eq!(exported["byteLen"], json!(payload_len));
    let recovered_bytes = BASE64_STANDARD
        .decode(exported["dataBase64"].as_str().unwrap())
        .expect("decode relayed base64");
    assert_eq!(recovered_bytes, payload_100k);

    let _ = receiver_rt
        .dispatch_ipc(WindowLabel::MainShell, "airshare_receive_stop", json!({}))
        .await
        .expect("airshare_receive_stop");

    // 7. Confirm 0 friends / 0 contacts / 0 conversations on Sender, Receiver, and blind Home Relay!
    for (label, rt) in [
        ("sender", &sender_rt),
        ("receiver", &receiver_rt),
        ("relay", &relay_rt),
    ] {
        let init = rt
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(
            init["connectedPeers"].as_array().unwrap().is_empty(),
            "zero connectedPeers on {label}"
        );
        assert!(
            init["peers"].as_object().unwrap().is_empty(),
            "zero standing peers / SelfPeerEdge on {label}"
        );
        assert!(
            init["conversations"].as_array().unwrap().is_empty(),
            "zero conversations on {label}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_v103_friend_invite_quarantine_rotate_display_name_events_checkin_group_induction_and_backup() {
    let dir_a = TempTestDir::new("v103-alice");
    let dir_b = TempTestDir::new("v103-bob");
    let dir_c = TempTestDir::new("v103-carol");
    let dir_e = TempTestDir::new("v103-eve");
    let dir_restore = TempTestDir::new("v103-restore");

    let alice = boot_node(&dir_a, "@alice.myc").await;
    let bob = boot_node(&dir_b, "@bob.myc").await;
    let carol = boot_node(&dir_c, "@carol.myc").await;
    let eve = boot_node(&dir_e, "@eve.myc").await;

    for (node, handle, dn) in [
        (&alice, "@alice.myc", "Alice Wonderland"),
        (&bob, "@bob.myc", "Bob Builder"),
        (&carol, "@carol.myc", "Carol Outsider"),
        (&eve, "@eve.myc", "Eve Intruder"),
    ] {
        node.dispatch_ipc(
            WindowLabel::MainShell,
            "profile_update",
            json!({ "handle": handle, "displayName": dn }),
        )
        .await
        .expect("profile_update");
    }

    let alice_hex = hex::encode(alice.local_root_id().await);
    let bob_hex = hex::encode(bob.local_root_id().await);
    let carol_hex = hex::encode(carol.local_root_id().await);
    let eve_hex = hex::encode(eve.local_root_id().await);

    // -----------------------------------------------------------------------
    // 1. Display Name & Friend Invite Quarantine + Rotate Code
    // -----------------------------------------------------------------------
    let minted_v1 = alice
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("alice pair_ticket_mint");
    let old_uri = minted_v1["uri"].as_str().expect("old uri").to_string();
    let old_ticket = LivePairTicket::decode_uri(&old_uri).expect("decode old ticket");
    assert_eq!(
        old_ticket.display_name, "Alice Wonderland",
        "minted invite ticket must carry Alice's display name"
    );

    // Rotate Alice's standing invite code -> old ticket URI must fail Stage 1!
    let rotated_v1 = alice
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_rotate", json!({}))
        .await
        .expect("alice pair_ticket_rotate");
    assert_eq!(rotated_v1["ok"], json!(true));
    assert_eq!(rotated_v1["status"], json!("rotated"));
    assert_eq!(rotated_v1["displayName"], json!("Alice Wonderland"));
    let new_uri = rotated_v1["uri"].as_str().expect("new uri").to_string();
    assert_ne!(new_uri, old_uri);
    assert_eq!(
        LivePairTicket::decode_uri(&new_uri).unwrap().display_name,
        "Alice Wonderland"
    );

    assert!(
        eve.dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": old_uri }),
        )
        .await
        .is_err(),
        "rotated-out invite ticket URI MUST fail pair_ticket_connect at Stage 1"
    );

    // Eve connects with Alice's new ticket -> Alice declines Eve (severs & blocks request).
    let eve_conn = eve
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": new_uri }),
        )
        .await
        .expect("eve pair_ticket_connect");
    assert_eq!(eve_conn["status"], json!("invite_sent"));
    wait_until_pulsing(
        8_000,
        "Alice sees inbound friend invite from Eve with display name",
        &[&alice, &eve],
        || async {
            let st = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter().any(|i| {
                    i["rootId"] == eve_hex
                        && i["direction"] == "inbound"
                        && i["displayName"] == "Eve Intruder"
                })
            })
        },
    )
    .await;
    let dec = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_invite_decline",
            json!({ "rootId": eve_hex }),
        )
        .await
        .expect("alice declines eve");
    assert_eq!(dec["ok"], json!(true));
    let alice_after_decline = alice
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    assert!(
        !alice_after_decline["pendingFriendInvites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["rootId"] == eve_hex),
        "declined Eve must leave pendingFriendInvites"
    );
    assert!(
        alice_after_decline["peers"]
            .as_object()
            .is_none_or(|m| !m.values().any(|p| p["rootId"] == eve_hex && p["isFriend"] == json!(true))),
        "declined Eve must NEVER be a standing friend"
    );

    // Bob connects with Alice's new ticket -> quarantined until Alice explicitly accepts!
    let bob_conn = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": new_uri }),
        )
        .await
        .expect("bob pair_ticket_connect");
    assert_eq!(bob_conn["status"], json!("invite_sent"));

    wait_until_pulsing(
        8_000,
        "Alice receives quarantined inbound friend invite from Bob Builder",
        &[&alice, &bob],
        || async {
            let st = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == bob_hex && i["direction"] == "inbound")
            })
        },
    )
    .await;

    let alice_pre_accept = alice
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    let bob_invite = alice_pre_accept["pendingFriendInvites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["rootId"] == bob_hex && i["direction"] == "inbound")
        .expect("bob inbound invite");
    assert_eq!(
        bob_invite["displayName"],
        json!("Bob Builder"),
        "inbound invite must display First Last name, never @hex"
    );
    assert!(
        !bob_invite["displayName"].as_str().unwrap().starts_with('@'),
        "inbound invite displayName must never be a @handle/@hex fallback"
    );
    let standing_friend_count = alice_pre_accept["peers"]
        .as_object()
        .unwrap()
        .values()
        .filter(|p| p["isFriend"] == json!(true))
        .count();
    assert_eq!(
        standing_friend_count, 0,
        "Alice must have 0 standing friends while Bob's invite is quarantined"
    );

    // Alice publishes a friends-only post while Bob is quarantined -> MUST NOT replicate to Bob!
    let friends_post = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Friends-only quarantine gate post", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("alice publishes friends-only post");
    let friends_post_id = friends_post["post"]["id"].as_str().unwrap().to_string();
    for _ in 0..4 {
        pulse_all(&[&alice, &bob]).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let bob_pre_accept = bob
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    assert!(
        !bob_pre_accept["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == friends_post_id),
        "quarantined Bob MUST NOT receive Alice's friends-only post before acceptance"
    );

    // Alice accepts Bob -> both promote to standing friends & friends-only post replicates!
    let bob_acc = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_invite_accept",
            json!({ "rootId": bob_hex }),
        )
        .await
        .expect("alice accepts bob");
    assert_eq!(bob_acc["status"], json!("accepted"));
    wait_until_pulsing(
        12_000,
        "Alice and Bob promote to standing friends and replicate friends-only post",
        &[&alice, &bob],
        || async {
            let sa = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            sa["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == bob_hex && p["isFriend"] == json!(true)))
                && sb["peers"]
                    .as_object()
                    .is_some_and(|m| m.values().any(|p| p["rootId"] == alice_hex && p["isFriend"] == json!(true)))
                && sb["posts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["id"] == friends_post_id)
        },
    )
    .await;

    // Rotating Alice's invite code again MUST keep standing friend Bob connected & exchanging DMs!
    let rotated_v2 = alice
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_rotate", json!({}))
        .await
        .expect("alice second pair_ticket_rotate");
    assert_eq!(rotated_v2["status"], json!("rotated"));
    let dm_after_rotate = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": bob_hex, "body": "Still connected after code rotation!" }),
        )
        .await
        .expect("alice sends DM to bob after code rotation");
    let dm_id = dm_after_rotate["message"]["id"].as_str().unwrap().to_string();
    wait_until_pulsing(
        10_000,
        "Bob receives Alice's DM after Alice rotates invite code",
        &[&alice, &bob],
        || async {
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            sb["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == alice_hex && p["isFriend"] == json!(true)))
                && sb["chatMessages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == dm_id)
        },
    )
    .await;

    // Pair Alice <-> Carol as standing friends so Carol can test uninvited check-in rejection.
    pair_direct(&alice, &carol).await;

    // -----------------------------------------------------------------------
    // 2. Party of One Event & Physical Venue QR Check-In
    // -----------------------------------------------------------------------
    let solo_ev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "Party of One Stargazing",
                "publicAreaHint": "Backyard Deck",
                "exactVenueAddress": "1 Solo Way",
                "invitees": []
            }),
        )
        .await
        .expect("alice creates party-of-one event");
    let solo_ev_id = solo_ev["gathering"]["eventId"].as_str().unwrap().to_string();
    for _ in 0..4 {
        pulse_all(&[&alice, &bob, &carol]).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let bob_after_solo = bob
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    assert!(
        bob_after_solo["gatherings"].as_array().unwrap().is_empty(),
        "standing friend Bob MUST receive 0 events for Alice's party-of-one event"
    );

    let checkin_ev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "Venue Check-In Meetup",
                "publicAreaHint": "Downtown Atrium",
                "exactVenueAddress": "100 Atrium Way",
                "checkinEnabled": true,
                "invitees": [{ "rootId": bob_hex, "canInvite": false }]
            }),
        )
        .await
        .expect("alice creates check-in event");
    let checkin_ev_id = checkin_ev["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    wait_until_pulsing(
        10_000,
        "Bob receives Alice's check-in event",
        &[&alice, &bob],
        || async {
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            sb["gatherings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["eventId"] == checkin_ev_id)
        },
    )
    .await;

    // Non-host Bob cannot mint venue QR.
    assert!(
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_checkin_qr",
            json!({ "eventId": checkin_ev_id }),
        )
        .await
        .is_err(),
        "only event host may mint venue check-in QR"
    );

    // Host Alice mints venue check-in QR -> gets `myc://checkin/v1/...` + SVG.
    let qr_res = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_checkin_qr",
            json!({ "eventId": checkin_ev_id }),
        )
        .await
        .expect("alice mints venue check-in QR");
    let checkin_uri = qr_res["uri"].as_str().expect("checkin uri").to_string();
    assert!(
        checkin_uri.starts_with("myc://checkin/v1/"),
        "unexpected check-in URI prefix: {checkin_uri}"
    );
    assert!(
        qr_res["qrSvg"].as_str().unwrap_or_default().contains("<svg"),
        "venue check-in QR must render SVG"
    );

    // Host Alice cannot check in as guest; uninvited Carol cannot check in!
    assert!(
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_checkin_scan",
                json!({ "uri": checkin_uri }),
            )
            .await
            .is_err(),
        "host Alice MUST NOT check in as a guest"
    );
    assert!(
        carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_checkin_scan",
                json!({ "uri": checkin_uri }),
            )
            .await
            .is_err(),
        "uninvited Carol MUST NOT check in to Alice's event"
    );

    // Invited Bob scans Alice's venue QR -> succeeds and converges on both Alice & Bob!
    let bob_scan = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_checkin_scan",
            json!({ "uri": checkin_uri }),
        )
        .await
        .expect("invited Bob scans venue check-in QR");
    assert_eq!(bob_scan["ok"], json!(true));
    wait_until_pulsing(
        12_000,
        "Alice and Bob project checkedInCount == 1 with Bob Builder",
        &[&alice, &bob],
        || async {
            let sa = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            [&sa, &sb].iter().all(|st| {
                st["gatherings"]
                    .as_array()
                    .and_then(|gs| gs.iter().find(|g| g["eventId"] == checkin_ev_id))
                    .is_some_and(|g| {
                        g["checkedInCount"] == json!(1)
                            && g["checkedInAttendees"]
                                .as_array()
                                .and_then(|a| a.first())
                                .is_some_and(|att| att["displayName"] == json!("Bob Builder"))
                    })
            })
        },
    )
    .await;

    // -----------------------------------------------------------------------
    // 3. Zero-Grace-Period Group Induction & Group Events with Late-Joiner Auto-Invite
    // -----------------------------------------------------------------------
    let hike_grp = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Hiking Crew",
                "description": "Alpine weekend hikes",
                "joinPolicy": "member_vouched",
                "chatEnabled": true
            }),
        )
        .await
        .expect("alice creates Hiking Crew");
    let hike_gid = hike_grp["group"]["id"].as_str().unwrap().to_string();
    let hike_ch_id = hike_grp["group"]["channelId"].as_str().unwrap().to_string();
    assert_eq!(hike_grp["group"]["memberCount"], json!(1));

    let hike_ind = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_member_induct",
            json!({ "groupId": hike_gid, "memberRootId": bob_hex, "note": "Join Hiking Crew!" }),
        )
        .await
        .expect("alice inducts bob into Hiking Crew");
    assert_eq!(hike_ind["status"], json!("induction_sent"));
    let hike_ind_id = hike_ind["inductionId"].as_str().unwrap().to_string();

    // Wait for Bob to see the pending induction BEFORE Alice posts group content & group event.
    wait_until_pulsing(
        10_000,
        "Bob sees pending Hiking Crew induction",
        &[&alice, &bob],
        || async {
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            sb["pendingGroupInductions"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["inductionId"] == hike_ind_id && i["direction"] == "inbound")
            })
        },
    )
    .await;

    // While Bob's induction is PENDING (zero grace period!), Alice posts a group message
    // and creates a Group Event with check-in enabled.
    let pre_join_chat = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": hike_ch_id, "body": "Pre-acceptance group secret!" }),
        )
        .await
        .expect("alice posts group message while bob pending");
    assert_eq!(pre_join_chat["ok"], json!(true));

    let hike_ev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "Summit Sunrise Hike",
                "publicAreaHint": "North Trailhead",
                "exactVenueAddress": "Mile 7 Switchback",
                "parentGroupId": hike_gid,
                "checkinEnabled": true
            }),
        )
        .await
        .expect("alice creates group event");
    let hike_ev_id = hike_ev["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        hike_ev["gathering"]["canInvite"],
        json!(false),
        "Group Events must project canInvite == false even for host"
    );
    // Group Event invite mutation MUST be rejected even for Alice!
    assert!(
        alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_invite",
                json!({
                    "eventId": hike_ev_id,
                    "invitees": [{ "rootId": carol_hex, "canInvite": true }]
                }),
            )
            .await
            .is_err(),
        "gathering_invite on a Group Event must be rejected even for host"
    );

    for _ in 0..4 {
        pulse_all(&[&alice, &bob]).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let bob_while_pending = bob
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .unwrap();
    assert!(
        !bob_while_pending["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == hike_gid),
        "pending candidate Bob MUST NOT be in Hiking Crew yet (zero grace period)"
    );
    assert!(
        !bob_while_pending["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == hike_ch_id),
        "pending candidate Bob MUST see 0 Hiking Crew messages (zero grace period)"
    );
    assert!(
        !bob_while_pending["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == hike_ev_id),
        "pending candidate Bob MUST see 0 Hiking Crew group events (zero grace period)"
    );

    // Bob accepts induction -> immediately receives Hiking Crew AND auto-receives the pre-existing Group Event!
    let bob_hike_acc = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_induction_accept",
            json!({ "inductionId": hike_ind_id }),
        )
        .await
        .expect("bob accepts Hiking Crew induction");
    assert_eq!(bob_hike_acc["status"], json!("accepted"));

    wait_until_pulsing(
        15_000,
        "Late-joiner Bob receives Hiking Crew and pre-existing Group Event",
        &[&alice, &bob],
        || async {
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let has_grp = sb["groups"]
                .as_array()
                .and_then(|gs| gs.iter().find(|g| g["id"] == hike_gid))
                .is_some_and(|g| g["memberCount"] == json!(2));
            let has_ev = sb["gatherings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["eventId"] == hike_ev_id && g["parentGroupId"] == hike_gid);
            has_grp && has_ev
        },
    )
    .await;

    // Late-joiner Bob RSVPs `going` and checks in to the Group Event!
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "gathering_rsvp",
        json!({ "eventId": hike_ev_id, "status": "going" }),
    )
    .await
    .expect("late-joiner bob RSVP going on group event");
    let hike_qr = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_checkin_qr",
            json!({ "eventId": hike_ev_id }),
        )
        .await
        .expect("alice mints group event check-in QR");
    let hike_qr_uri = hike_qr["uri"].as_str().unwrap().to_string();
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "gathering_checkin_scan",
        json!({ "uri": hike_qr_uri }),
    )
    .await
    .expect("late-joiner bob checks in to group event");

    wait_until_pulsing(
        12_000,
        "Group Event reflects late-joiner Bob's going RSVP and venue check-in",
        &[&alice, &bob],
        || async {
            let sa = alice
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let sb = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let bob_ok = sb["gatherings"]
                .as_array()
                .and_then(|gs| gs.iter().find(|g| g["eventId"] == hike_ev_id))
                .is_some_and(|g| g["myRsvp"] == json!("going") && g["checkedInCount"] == json!(1));
            let alice_ok = sa["gatherings"]
                .as_array()
                .and_then(|gs| gs.iter().find(|g| g["eventId"] == hike_ev_id))
                .is_some_and(|g| g["checkedInCount"] == json!(1));
            bob_ok && alice_ok
        },
    )
    .await;

    // -----------------------------------------------------------------------
    // 4. Portable Encrypted Account Backup Export & Import (`MYCBAK01`)
    // -----------------------------------------------------------------------
    let exported = alice
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "account_backup_export",
            json!({ "passphrase": "correct-horse-battery" }),
        )
        .await
        .expect("alice exports MYCBAK01 portable backup");
    assert_eq!(exported["ok"], json!(true));
    assert_eq!(exported["status"], json!("exported"));
    assert_eq!(exported["rootId"], json!(alice_hex));
    assert_eq!(exported["displayName"], json!("Alice Wonderland"));
    let backup_b64 = exported["backupBase64"]
        .as_str()
        .expect("backupBase64")
        .to_string();
    let backup_raw = BASE64_STANDARD
        .decode(&backup_b64)
        .expect("decode backupBase64");
    assert!(
        backup_raw.starts_with(b"MYCBAK01"),
        "portable backup archive must start with MYCBAK01 magic"
    );

    let mgr = NodeLifecycleManager::open_dir(
        dir_restore.path(),
        "127.0.0.1:0",
        HardwarePostureTier::UnattestedSoftware,
    )
    .await
    .expect("open unconfigured lifecycle manager");
    assert!(!mgr.is_active().await);
    assert_eq!(
        std::fs::read_dir(dir_restore.path()).unwrap().count(),
        0,
        "unconfigured lifecycle dir must start with 0 files"
    );

    // Wrong passphrase fails closed in RAM and leaves 0 files on disk!
    assert!(
        mgr.dispatch_ipc(
            WindowLabel::VaultAdmin,
            "account_backup_import",
            json!({
                "passphrase": "wrong-horse-battery",
                "backupBase64": backup_b64,
                "relayAddrs": []
            }),
        )
        .await
        .is_err(),
        "wrong passphrase MUST fail closed"
    );
    assert!(!mgr.is_active().await);
    assert_eq!(
        std::fs::read_dir(dir_restore.path()).unwrap().count(),
        0,
        "failed backup import MUST leave 0 files on disk"
    );

    // Correct passphrase transitions Unconfigured -> Active and restores full sovereign state!
    let imported = mgr
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "account_backup_import",
            json!({
                "passphrase": "correct-horse-battery",
                "backupBase64": backup_b64,
                "relayAddrs": []
            }),
        )
        .await
        .expect("correct passphrase imports MYCBAK01 backup");
    assert_eq!(imported["ok"], json!(true));
    assert_eq!(imported["status"], json!("imported"));
    assert_eq!(imported["state"], json!("active"));
    assert_eq!(imported["rootId"], json!(alice_hex));
    assert_eq!(imported["displayName"], json!("Alice Wonderland"));
    assert!(mgr.is_active().await);

    let restored_st = mgr
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("restored initial_state");
    assert_eq!(restored_st["localRootId"], json!(alice_hex));
    assert_eq!(
        restored_st["localProfile"]["displayName"],
        json!("Alice Wonderland")
    );
    assert!(
        restored_st["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == friends_post_id),
        "restored account must preserve Alice's posts"
    );
    assert!(
        restored_st["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm_id),
        "restored account must preserve Alice's DMs"
    );
    assert!(
        restored_st["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == hike_gid && g["title"] == json!("Hiking Crew")),
        "restored account must preserve Alice's Hiking Crew group"
    );
    let restored_ev_ids: BTreeSet<&str> = restored_st["gatherings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["eventId"].as_str())
        .collect();
    assert!(
        restored_ev_ids.contains(solo_ev_id.as_str())
            && restored_ev_ids.contains(checkin_ev_id.as_str())
            && restored_ev_ids.contains(hike_ev_id.as_str()),
        "restored account must preserve all of Alice's events; got {restored_ev_ids:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_non_host_member_vouch_propagates_preexisting_group_event_to_late_joiner() {
    let dir_a = TempTestDir::new("vouch-ev-alice");
    let dir_b = TempTestDir::new("vouch-ev-bob");
    let dir_c = TempTestDir::new("vouch-ev-carol");

    let alice = boot_node(&dir_a, "alice").await;
    let bob = boot_node(&dir_b, "bob").await;
    let carol = boot_node(&dir_c, "carol").await;

    let alice_hex = hex::encode(alice.local_root_id().await);
    let bob_hex = hex::encode(bob.local_root_id().await);
    let carol_hex = hex::encode(carol.local_root_id().await);

    // Pair Alice <-> Bob and Bob <-> Carol (Bob is the sole vouching bridge to Carol).
    pair_direct(&alice, &bob).await;
    pair_direct(&bob, &carol).await;
    pulse_all(&[&alice, &bob, &carol]).await;

    // 1. Alice creates a `member_vouched` group and inducts Bob.
    let created = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_create",
            json!({
                "title": "Mycology Guild",
                "description": "Late-joiner group event re-key test",
                "joinPolicy": "member_vouched",
                "maxDelegationDepth": 2,
                "chatEnabled": true,
                "memberRoots": [bob_hex]
            }),
        )
        .await
        .expect("alice group_create");
    let gid = created["group"]["id"].as_str().expect("gid").to_string();

    pulse_all(&[&alice, &bob]).await;
    accept_inbound_group_induction(&alice, &bob, &gid).await;
    pulse_all(&[&alice, &bob]).await;
    wait_until_pulsing(15_000, "Alice and Bob converge on 2-member group", &[&alice, &bob], || async {
        let a_init = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let b_init = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        [&a_init, &b_init].iter().all(|init| {
            init["groups"]
                .as_array()
                .and_then(|gs| gs.iter().find(|g| g["id"] == gid))
                .is_some_and(|g| g["memberCount"] == json!(2))
        })
    })
    .await;

    // 2. Alice creates a Group Event BEFORE Carol joins -> Bob receives it.
    let gev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "Pre-Existing Moss Foray",
                "publicAreaHint": "Moss Ridge",
                "exactVenueAddress": "77 Pine Trailhead",
                "parentGroupId": gid
            }),
        )
        .await
        .expect("alice gathering_create");
    let event_id = gev["gathering"]["eventId"].as_str().expect("eventId").to_string();

    pulse_all(&[&alice, &bob]).await;
    wait_until_pulsing(15_000, "Bob receives Alice's Group Event", &[&alice, &bob], || async {
        let b_init = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        b_init["gatherings"].as_array().is_some_and(|gs| {
            gs.iter()
                .any(|g| g["eventId"] == event_id && g["parentGroupId"] == gid)
        })
    })
    .await;

    // 3. Non-host Bob vouches/inducts Carol -> Carol accepts -> Bob re-keys the Group Event
    //    onto the new PQ TreeKEM epoch -> Carol MUST receive Alice's pre-existing Group Event!
    let bob_vouch = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "group_member_induct",
            json!({
                "groupId": gid,
                "memberRootId": carol_hex,
                "role": "member"
            }),
        )
        .await
        .expect("bob inducts carol");
    assert_eq!(bob_vouch["ok"], json!(true));

    pulse_all(&[&bob, &carol]).await;
    accept_inbound_group_induction(&bob, &carol, &gid).await;
    pulse_all(&[&alice, &bob, &carol]).await;

    wait_until_pulsing(
        18_000,
        "Carol receives Alice's pre-existing Group Event via Bob's epoch re-key",
        &[&alice, &bob, &carol],
        || async {
            let c_init = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            c_init["gatherings"].as_array().is_some_and(|gs| {
                gs.iter().any(|g| {
                    g["eventId"] == event_id
                        && g["parentGroupId"] == gid
                        && g["title"] == json!("Pre-Existing Moss Foray")
                        && g["hostRootId"] == json!(alice_hex)
                        && g["venueUnlocked"] == json!(false)
                })
            })
        },
    )
    .await;

    // 4. Non-host Bob STILL cannot mutate OR delete Alice's Group Event after re-keying it!
    let bob_edit = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_edit",
            json!({ "eventId": event_id, "title": "Hijacked by Bob" }),
        )
        .await;
    assert!(bob_edit.is_err(), "non-host Bob must NOT edit Alice's Group Event");

    let bob_del = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_delete",
            json!({ "eventId": event_id }),
        )
        .await;
    assert!(bob_del.is_err(), "non-host Bob must NOT delete Alice's Group Event");

    // 5. Host Alice CAN still edit her Group Event -> Carol receives the update!
    let alice_edit = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_edit",
            json!({ "eventId": event_id, "title": "Moss Foray (Confirmed)" }),
        )
        .await
        .expect("host Alice can still edit after Bob's re-key");
    assert_eq!(alice_edit["ok"], json!(true));

    pulse_all(&[&alice, &bob, &carol]).await;
    wait_until_pulsing(
        15_000,
        "Bob and Carol receive Alice's post-rekey Group Event edit",
        &[&alice, &bob, &carol],
        || async {
            let b_init = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let c_init = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let sees_upd = |init: &Value| {
                init["gatherings"].as_array().is_some_and(|gs| {
                    gs.iter().any(|g| {
                        g["eventId"] == event_id && g["title"] == json!("Moss Foray (Confirmed)")
                    })
                })
            };
            sees_upd(&b_init) && sees_upd(&c_init)
        },
    )
    .await;

    // 6. Host Alice CAN still delete her Group Event -> Bob and Carol observe deletion!
    let alice_del = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_delete",
            json!({ "eventId": event_id }),
        )
        .await
        .expect("host Alice can still delete after Bob's re-key");
    assert_eq!(alice_del["ok"], json!(true));

    pulse_all(&[&alice, &bob, &carol]).await;
    wait_until_pulsing(
        15_000,
        "Bob and Carol observe Alice's Group Event deletion",
        &[&alice, &bob, &carol],
        || async {
            let b_init = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let c_init = carol
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .unwrap();
            let gone = |init: &Value| {
                init["gatherings"]
                    .as_array()
                    .is_some_and(|gs| !gs.iter().any(|g| g["eventId"] == event_id))
            };
            gone(&b_init) && gone(&c_init)
        },
    )
    .await;
}
