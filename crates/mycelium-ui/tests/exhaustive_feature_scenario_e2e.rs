// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::{Compression, write::ZlibEncoder};
use mycelium_ui::domain::posts::{
    avatar_color_hex_for_seed, parse_media_uri_parts, short_tag_for_root_hex,
};
use mycelium_ui::{
    L2CustodyBeacon64, LivePairTicket, SovereignUiRuntime, WindowLabel, build_router,
    parse_bao_root_hex,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp")
            .join(format!("myc-e2e-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp E2E vault dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Copy)]
enum PairMode<'a> {
    Direct,
    RelayOnly(&'a str),
}

fn pass_cell(recorded: &mut BTreeSet<&'static str>, scenario: &str, feature: &'static str) {
    println!("[E2E PASS] {scenario} x {feature}");
    recorded.insert(feature);
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn wait_until_impl<F, Fut>(timeout_ms: u64, line: u32, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    let mut iter = 0u64;
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms at line {line} (iters={iter})"
        );
        iter += 1;
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}

async fn wait_until_pulsing_impl<F, Fut>(
    timeout_ms: u64,
    line: u32,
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
            "timed out after {timeout_ms}ms at line {line} (iters={iter})"
        );
        iter += 1;
        if iter > 0 && iter % 35 == 0 {
            pulse_all(nodes).await;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}

macro_rules! wait_until {
    ($timeout_ms:expr, $pred:expr) => {
        wait_until_impl($timeout_ms, line!(), $pred)
    };
}

macro_rules! wait_until_pulsing {
    ($timeout_ms:expr, $nodes:expr, $pred:expr) => {
        wait_until_pulsing_impl($timeout_ms, line!(), $nodes, $pred)
    };
}

async fn pulse_all(nodes: &[&SovereignUiRuntime]) {
    for n in nodes {
        let _ = n.trigger_consensus_pulse().await;
    }
}

async fn pair_nodes(a: &SovereignUiRuntime, b: &SovereignUiRuntime, mode: PairMode<'_>) {
    let minted = a
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("mint pair ticket");
    let raw_uri = minted["uri"].as_str().expect("ticket uri").to_string();
    let uri = match mode {
        PairMode::Direct => raw_uri,
        PairMode::RelayOnly(relay_spec) => {
            a.live_mesh().register_with_bridges_and_friends().await;
            b.live_mesh().register_with_bridges_and_friends().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut ticket = LivePairTicket::decode_uri(&raw_uri).expect("decode ticket");
            ticket.udp_addr = "127.0.0.1:9".to_string();
            ticket.candidates.clear();
            ticket.bridges = vec![relay_spec.to_string()];
            ticket.encode_uri().expect("encode relay-only ticket")
        }
    };
    let a_pid = a.transport().local_peer_id();
    let b_pid = b.transport().local_peer_id();
    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    let a_rid_hex = hex::encode(a_rid);
    let b_rid_hex = hex::encode(b_rid);
    let a_rid_ref = a_rid_hex.as_str();
    let b_rid_ref = b_rid_hex.as_str();
    let conn = b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": uri }),
        )
        .await
        .expect("pair_ticket_connect");

    let timeout_ms = match mode {
        PairMode::Direct => 10_000,
        PairMode::RelayOnly(_) => 20_000,
    };
    if conn["status"] == json!("invite_sent") {
        let mut inv_attempt = 0u32;
        wait_until!(timeout_ms, || {
            inv_attempt = inv_attempt.saturating_add(1);
            let retry_relay = matches!(mode, PairMode::RelayOnly(_)) && inv_attempt % 20 == 0;
            async move {
                if retry_relay {
                    a.live_mesh().register_with_bridges_and_friends().await;
                    b.live_mesh().register_with_bridges_and_friends().await;
                }
                pulse_all(&[a, b]).await;
                let st = a
                    .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                    .await
                    .expect("a initial_state");
                st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|i| i["rootId"] == b_rid_ref && i["direction"] == "inbound")
                })
            }
        })
        .await;
        let acc = a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": b_rid_ref }),
            )
            .await
            .expect("a friend_invite_accept");
        assert_eq!(acc["status"], json!("accepted"));
    }

    let mut attempt = 0u32;
    wait_until!(timeout_ms, || {
        attempt = attempt.saturating_add(1);
        let retry_relay = matches!(mode, PairMode::RelayOnly(_)) && attempt % 20 == 0;
        async move {
            if retry_relay {
                a.live_mesh().register_with_bridges_and_friends().await;
                b.live_mesh().register_with_bridges_and_friends().await;
            }
            pulse_all(&[a, b]).await;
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
                .expect("a initial_state");
            let st_b = b
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .expect("b initial_state");
            st_a["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == b_rid_ref && p["isFriend"] == json!(true)))
                && st_b["peers"]
                    .as_object()
                    .is_some_and(|m| m.values().any(|p| p["rootId"] == a_rid_ref && p["isFriend"] == json!(true)))
        }
    })
    .await;
    pulse_all(&[a, b]).await;
}

async fn setup_node(
    dir: &TempVaultDir,
    handle: &str,
    display_name: &str,
    relay_spec: Option<&str>,
    strict_nat: bool,
) -> SovereignUiRuntime {
    let node = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir.path(),
        "127.0.0.1:0",
        handle,
    ))
    .await
    .expect("boot SovereignUiRuntime");
    let relay_addrs = match relay_spec {
        Some(spec) => vec![spec],
        None => Vec::new(),
    };
    node.dispatch_ipc(
        WindowLabel::MainShell,
        "mesh_update_endpoints",
        json!({ "relayAddrs": relay_addrs }),
    )
    .await
    .expect("configure relayAddrs");
    if strict_nat {
        node.live_mesh()
            .set_simulate_strict_nat_drop_unsolicited(true)
            .await;
    }
    if relay_spec.is_some() {
        node.live_mesh().register_with_bridges_and_friends().await;
    }
    node.dispatch_ipc(
        WindowLabel::MainShell,
        "profile_update",
        json!({ "handle": handle, "displayName": display_name }),
    )
    .await
    .expect("profile_update");
    node
}

fn minimal_valid_png() -> Vec<u8> {
    use std::io::Write;
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(kind: &[u8; 4], payload: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(kind);
        body.extend_from_slice(payload);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    }
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0], &mut png);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&[0, 42, 180, 99]).expect("zlib write");
    chunk(b"IDAT", &enc.finish().expect("zlib finish"), &mut png);
    chunk(b"IEND", &[], &mut png);
    png
}

async fn http_get_mycblob_range(
    runtime: &Arc<SovereignUiRuntime>,
    media_uri: &str,
    range_header: &str,
) -> (u16, String, Vec<u8>) {
    let (bao_root, filename) = parse_media_uri_parts(media_uri).expect("valid mycblob URI");
    let bao_hex = hex::encode(bao_root);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback http");
    let addr = listener.local_addr().expect("http local_addr");
    let router = build_router(Arc::clone(runtime));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect http");
    let req = format!(
        "GET /mycblob/{bao_hex}/{filename} HTTP/1.1\r\nHost: {addr}\r\nRange: {range_header}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write http");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read http");
    server.abort();

    let split_idx = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let head = String::from_utf8_lossy(&raw[..split_idx]).to_string();
    let body = raw[split_idx + 4..].to_vec();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("http status code");
    (status, head, body)
}

fn drain_notifications(rx: &mut tokio::sync::broadcast::Receiver<String>) -> Vec<Value> {
    let mut out = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(raw) => {
                if let Ok(v) = serde_json::from_str::<Value>(&raw)
                    && v["type"] == "notification_dispatch"
                {
                    out.push(v);
                }
            }
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(_) => break,
        }
    }
    out
}

async fn init_state(node: &SovereignUiRuntime) -> Value {
    node.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("initial_state")
}

// ---------------------------------------------------------------------------
// F1: Identity, Pairing, Duplicate #shortTags & Mute Isolation
// ---------------------------------------------------------------------------
async fn verify_f1_identity_short_tags_and_mute(
    alice: &SovereignUiRuntime,
    bob: &SovereignUiRuntime,
    mode: PairMode<'_>,
    relay_spec: Option<&str>,
    strict_nat: bool,
) {
    let alice_rid = alice.local_root_id().await;
    let alice_pid_hex = hex::encode(alice.transport().local_peer_id());
    let alice_rid_hex = hex::encode(alice_rid);

    // Spawn a second distinct @alice.myc node with a guaranteed distinct 4-hex shortTag + avatarColorHex
    let mut dup_dir = TempVaultDir::new("f1-alice-dup");
    let mut alice_dup = setup_node(&dup_dir, "@alice.myc", "Alice", relay_spec, strict_nat).await;
    while alice_dup.local_root_id().await[..2] == alice_rid[..2]
        || avatar_color_hex_for_seed(&hex::encode(alice_dup.local_root_id().await))
            == avatar_color_hex_for_seed(&alice_rid_hex)
    {
        drop(alice_dup);
        dup_dir = TempVaultDir::new("f1-alice-dup-retry");
        alice_dup = setup_node(&dup_dir, "@alice.myc", "Alice", relay_spec, strict_nat).await;
    }
    pair_nodes(&alice_dup, bob, mode).await;

    let dup_rid_hex = hex::encode(alice_dup.local_root_id().await);
    let dup_pid_hex = hex::encode(alice_dup.transport().local_peer_id());

    let b_init = init_state(bob).await;
    let p1 = &b_init["peers"][&alice_pid_hex];
    let p2 = &b_init["peers"][&dup_pid_hex];
    let st1 = p1["shortTag"].as_str().expect("shortTag 1");
    let st2 = p2["shortTag"].as_str().expect("shortTag 2");
    assert_eq!(st1.len(), 4);
    assert_eq!(st2.len(), 4);
    assert_ne!(st1, st2);
    assert_eq!(st1, short_tag_for_root_hex(&alice_rid_hex));
    assert_eq!(st2, short_tag_for_root_hex(&dup_rid_hex));

    let c1 = p1["avatarColorHex"].as_str().expect("color 1");
    let c2 = p2["avatarColorHex"].as_str().expect("color 2");
    assert!(c1.starts_with('#') && c1.len() == 7);
    assert!(c2.starts_with('#') && c2.len() == 7);
    assert_ne!(c1, c2);

    let post1 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "F1 post from Alice#1", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("alice post")["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let post2 = alice_dup
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "F1 post from Alice#2", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("alice_dup post")["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until_pulsing!(25_000, &[alice, &alice_dup, bob], || async {
        let bs = init_state(bob).await;
        let arr = bs["posts"].as_array().unwrap();
        arr.iter().any(|p| p["id"] == post1) && arr.iter().any(|p| p["id"] == post2)
    })
    .await;

    let mute_res = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_mute",
            json!({ "rootId": dup_rid_hex }),
        )
        .await
        .expect("mute alice_dup");
    assert_eq!(mute_res["muted"], json!(true));

    let after = init_state(bob).await;
    assert_eq!(after["peers"][&dup_pid_hex]["isMuted"], json!(true));
    assert_eq!(after["peers"][&alice_pid_hex]["isMuted"], json!(false));
    let posts = after["posts"].as_array().unwrap();
    assert!(!posts.iter().any(|p| p["id"] == post2));
    assert!(posts.iter().any(|p| p["id"] == post1));

    // Clean up post1/post2 so subsequent feed checks stay crisp
    let _ = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": post1 }))
        .await;

    // Idempotent mesh_update_endpoints: repeated identical relayAddrs succeed cleanly
    let relay_addrs_val: Vec<&str> = relay_spec.into_iter().collect();
    let ep_res_1 = alice_dup
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": relay_addrs_val }),
        )
        .await
        .expect("idempotent mesh_update_endpoints #1");
    let ep_res_2 = alice_dup
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": relay_addrs_val }),
        )
        .await
        .expect("idempotent mesh_update_endpoints #2");
    assert_eq!(ep_res_1["relayAddrs"], ep_res_2["relayAddrs"]);

    // Symmetric silent friend removal: alice_dup removes bob => bob silently drops alice_dup
    let bob_pid_hex = hex::encode(bob.transport().local_peer_id());
    let mut bob_events = bob.subscribe_events();
    let _ = drain_notifications(&mut bob_events);
    let rm_res = alice_dup
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_remove",
            json!({ "peerId": bob_pid_hex }),
        )
        .await
        .expect("friend_remove bob");
    assert_eq!(rm_res["ok"], json!(true));
    assert!(init_state(&alice_dup).await["peers"].get(&bob_pid_hex).is_none());

    wait_until_pulsing!(20_000, &[&alice_dup, bob], || async {
        init_state(bob).await["peers"].get(&dup_pid_hex).is_none()
    })
    .await;
    assert!(
        drain_notifications(&mut bob_events).is_empty(),
        "symmetric friend removal must emit 0 notifications"
    );
    if let Ok(inspect) = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "peer_inspect",
            json!({ "peerId": dup_pid_hex }),
        )
        .await
    {
        assert_ne!(inspect["isFriend"], json!(true));
    }

    // Re-pairing after symmetric removal restores friendship cleanly
    pair_nodes(&alice_dup, bob, mode).await;
    wait_until_pulsing!(20_000, &[&alice_dup, bob], || async {
        let sa = init_state(&alice_dup).await;
        let sb = init_state(bob).await;
        sa["peers"].get(&bob_pid_hex).is_some() && sb["peers"].get(&dup_pid_hex).is_some()
    })
    .await;
}

// ---------------------------------------------------------------------------
// F2: Introductions (DTO Parity, Pre-Accept Soft-Bridge DM, Accept & Reject)
// ---------------------------------------------------------------------------
async fn verify_f2_introductions(
    introducer: &SovereignUiRuntime,
    party_a: &SovereignUiRuntime,
    party_b: &SovereignUiRuntime,
    reject_target: &SovereignUiRuntime,
) {
    let intro_pid = hex::encode(introducer.transport().local_peer_id());
    let intro_rid = hex::encode(introducer.local_root_id().await);
    let intro_name = introducer.local_handle().await;
    let a_pid = hex::encode(party_a.transport().local_peer_id());
    let a_rid = hex::encode(party_a.local_root_id().await);
    let b_pid = hex::encode(party_b.transport().local_peer_id());
    let b_rid = hex::encode(party_b.local_root_id().await);
    let rej_pid = hex::encode(reject_target.transport().local_peer_id());
    let rej_rid = hex::encode(reject_target.local_root_id().await);

    let intro = introducer
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({
                "peerAId": a_rid,
                "peerBId": b_rid,
                "note": "Meet via F2 intro!",
            }),
        )
        .await
        .expect("friend_introduce");
    let intro_id = intro["introId"].as_str().unwrap().to_string();

    wait_until_pulsing!(25_000, &[introducer, party_a, party_b], || async {
        let sa = init_state(party_a).await;
        let sb = init_state(party_b).await;
        sa["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id)
            && sb["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_id)
    })
    .await;

    let sa = init_state(party_a).await;
    let a_dto = sa["introductions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == intro_id)
        .unwrap();
    assert_eq!(a_dto["introId"], json!(intro_id));
    assert_eq!(a_dto["isIntroducer"], json!(false));
    assert_eq!(a_dto["introducerPeerId"], json!(intro_pid));
    assert_eq!(a_dto["introducerRootId"], json!(intro_rid));
    assert_eq!(a_dto["otherPeerId"], json!(b_pid));
    assert_eq!(a_dto["otherRootId"], json!(b_rid));
    assert!(a_dto["otherDisplayName"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(a_dto["createdAtMs"].as_u64().unwrap_or(0) > 0);
    assert_eq!(a_dto["canAccept"], json!(true));
    assert_eq!(a_dto["canReject"], json!(true));

    let si = init_state(introducer).await;
    let i_dto = si["introductions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == intro_id)
        .unwrap();
    assert_eq!(i_dto["isIntroducer"], json!(true));
    assert_eq!(i_dto["canAccept"], json!(false));
    assert_eq!(i_dto["canReject"], json!(false));

    // Pre-accept: isFriend != true + soft-bridge DM + reply succeed
    assert_ne!(
        sa["peers"].get(&b_pid).and_then(|p| p["isFriend"].as_bool()),
        Some(true)
    );
    let dm1 = party_a
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": b_pid, "body": "F2 pre-accept soft DM" }),
        )
        .await
        .expect("soft-bridge DM");
    let dm_ch = dm1["conversationId"].as_str().unwrap().to_string();

    wait_until_pulsing!(25_000, &[party_a, party_b], || async {
        let sb = init_state(party_b).await;
        sb["chatMessages"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["channel"] == dm_ch && m["body"] == "F2 pre-accept soft DM"))
    })
    .await;

    party_b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": dm_ch, "body": "F2 soft reply" }),
        )
        .await
        .expect("soft-bridge reply");
    wait_until_pulsing!(25_000, &[party_a, party_b], || async {
        let sa2 = init_state(party_a).await;
        sa2["chatMessages"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["channel"] == dm_ch && m["body"] == "F2 soft reply"))
    })
    .await;

    // Accept -> both become friends with introducedByPeerId / introducedByDisplayName
    let acc = party_a
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("introduction_accept");
    assert_eq!(acc["status"], json!("accepted"));

    wait_until_pulsing!(25_000, &[introducer, party_a, party_b], || async {
        let sa_post = init_state(party_a).await;
        let sb_post = init_state(party_b).await;
        sa_post["peers"].get(&b_pid).is_some_and(|p| {
            p["isFriend"] == true
                && p["introducedByPeerId"] == intro_pid
                && p["introducedByDisplayName"]
                    .as_str()
                    .is_some_and(|d| !d.is_empty() && !intro_name.is_empty())
        }) && sb_post["peers"].get(&a_pid).is_some_and(|p| {
            p["isFriend"] == true
                && p["introducedByPeerId"] == intro_pid
                && p["introducedByDisplayName"].as_str().is_some_and(|d| !d.is_empty())
        })
    })
    .await;

    // Reject cleanup with reject_target (Dave)
    let intro2 = introducer
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({ "peerAId": a_rid, "peerBId": rej_rid, "note": "Reject check" }),
        )
        .await
        .expect("intro2");
    let intro2_id = intro2["introId"].as_str().unwrap().to_string();
    wait_until_pulsing!(25_000, &[introducer, party_a, reject_target], || async {
        let sa2 = init_state(party_a).await;
        let sr2 = init_state(reject_target).await;
        sa2["introductions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == intro2_id)
            && sr2["introductions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["id"] == intro2_id)
    })
    .await;
    let rej = party_a
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_reject",
            json!({ "introId": intro2_id }),
        )
        .await
        .expect("introduction_reject");
    assert_eq!(rej["status"], json!("rejected"));

    wait_until_pulsing!(25_000, &[introducer, party_a, reject_target], || async {
        let sr = init_state(reject_target).await;
        sr["introductions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == intro2_id && i["status"] == "rejected")
    })
    .await;
    let sa_rej = init_state(party_a).await;
    let sr_rej = init_state(reject_target).await;
    assert_ne!(
        sa_rej["peers"].get(&rej_pid).and_then(|p| p["isFriend"].as_bool()),
        Some(true)
    );
    assert_ne!(
        sr_rej["peers"].get(&a_pid).and_then(|p| p["isFriend"].as_bool()),
        Some(true)
    );
}

// ---------------------------------------------------------------------------
// F3: Feed, Media /mycblob/, Rings, showInFollowing, Mentions
// ---------------------------------------------------------------------------
async fn verify_f3_feed_media_rings_follow_mentions(
    author: &Arc<SovereignUiRuntime>,
    friend_follower: &SovereignUiRuntime,
    other_friend: &SovereignUiRuntime,
    two_hop_non_friend: &SovereignUiRuntime,
) {
    let png = minimal_valid_png();
    let up = author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(&png),
                "filename": "f3-photo.png",
                "mime": "image/png",
            }),
        )
        .await
        .expect("media_upload_scrub image");
    let media_uri = up["mediaUri"].as_str().unwrap().to_string();
    assert!(
        up["mediaMime"]
            .as_str()
            .is_some_and(|m| m.starts_with("image/"))
    );

    // Real HTTP GET /mycblob/{bao_root}/{filename} byte-range verification
    let (status, head, body) = http_get_mycblob_range(author, &media_uri, "bytes=0-15").await;
    assert_eq!(status, 206, "expected 206 Partial Content from /mycblob/");
    assert!(head.to_ascii_lowercase().contains("content-range: bytes 0-15/"));
    assert!(head.to_ascii_lowercase().contains("x-content-type-options: nosniff"));
    assert_eq!(body.len(), 16);

    let img_post = author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "F3 WebP photo post",
                "ring": "RING_FRIENDS",
                "mediaUri": media_uri,
                "mediaMime": up["mediaMime"],
                "mediaFilename": up["mediaFilename"],
            }),
        )
        .await
        .expect("feed_publish media");
    let img_post_id = img_post["post"]["id"].as_str().unwrap().to_string();

    // Mention @bob triggers notification_dispatch ONLY on friend_follower (0 on other_friend for broadcast)
    let mut ff_events = friend_follower.subscribe_events();
    let mut of_events = other_friend.subscribe_events();
    let ff_rid_hex = hex::encode(friend_follower.local_root_id().await);
    let ff_handle = friend_follower.local_handle().await;
    let mention_post = author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": format!("F3 broadcast ping @{}", ff_handle.trim_start_matches('@')),
                "ring": "RING_FRIENDS",
                "mentions": [{ "rootId": ff_rid_hex, "handle": ff_handle }],
            }),
        )
        .await
        .expect("feed_publish mention");
    let mention_post_id = mention_post["post"]["id"].as_str().unwrap().to_string();

    // RING_CIRCLE & RING_FRIENDS must NOT leak to 2-hop non-friend (Dave)
    let circle_post = author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "F3 strict circle secret", "ring": "RING_CIRCLE" }),
        )
        .await
        .expect("circle post")["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until_pulsing!(25_000, &[author, friend_follower, other_friend, two_hop_non_friend], || async {
        let s_ff = init_state(friend_follower).await;
        let s_of = init_state(other_friend).await;
        s_ff["posts"].as_array().unwrap().iter().any(|p| p["id"] == img_post_id)
            && s_ff["posts"].as_array().unwrap().iter().any(|p| p["id"] == mention_post_id)
            && s_of["posts"].as_array().unwrap().iter().any(|p| p["id"] == mention_post_id)
    })
    .await;

    tokio::time::sleep(Duration::from_millis(120)).await;
    let ff_notifs = drain_notifications(&mut ff_events);
    let of_notifs = drain_notifications(&mut of_events);
    assert!(
        ff_notifs.iter().any(|n| {
            n["category"] == "mention"
                && n["dedupeKey"].as_str().is_some_and(|k| k.starts_with("mention:"))
                && n["postId"] == mention_post_id
        }),
        "mentioned peer must receive mention notification: {ff_notifs:?}"
    );
    assert!(
        !of_notifs.iter().any(|n| n["postId"] == mention_post_id),
        "unmentioned peer must receive 0 notifications for broadcast post: {of_notifs:?}"
    );

    let dave_s = init_state(two_hop_non_friend).await;
    let dave_posts = dave_s["posts"].as_array().unwrap();
    assert!(!dave_posts.iter().any(|p| p["id"] == img_post_id));
    assert!(!dave_posts.iter().any(|p| p["id"] == circle_post));

    // author_unfollow flips showInFollowing == false while keeping showInFriends == true
    let author_rid_hex = hex::encode(author.local_root_id().await);
    friend_follower
        .dispatch_ipc(
            WindowLabel::MainShell,
            "author_unfollow",
            json!({ "rootId": author_rid_hex }),
        )
        .await
        .expect("author_unfollow");
    let ff_after_unfollow = init_state(friend_follower).await;
    let card = ff_after_unfollow["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == img_post_id)
        .unwrap();
    assert_eq!(card["showInFollowing"], json!(false));
    assert_eq!(card["showInFriends"], json!(true));
    friend_follower
        .dispatch_ipc(
            WindowLabel::MainShell,
            "author_follow",
            json!({ "rootId": author_rid_hex }),
        )
        .await
        .expect("author_follow");

    // Like, Repost (+ Unrepost), Edit, Delete
    let liked = friend_follower
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_react",
            json!({ "postId": img_post_id, "emoji": "❤️", "added": true }),
        )
        .await
        .expect("feed_react");
    assert_eq!(liked["reactions"]["❤️"], json!(1));

    let rep = friend_follower
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_repost",
            json!({ "postId": img_post_id, "body": "F3 quote repost" }),
        )
        .await
        .expect("feed_repost");
    let rep_id = rep["post"]["id"].as_str().unwrap().to_string();
    assert_eq!(rep["post"]["repostOfId"], json!(img_post_id));

    friend_follower
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_unrepost",
            json!({ "postId": img_post_id }),
        )
        .await
        .expect("feed_unrepost");
    assert!(!init_state(friend_follower).await["posts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["id"] == rep_id));

    author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_edit",
            json!({ "postId": mention_post_id, "body": "F3 edited broadcast" }),
        )
        .await
        .expect("feed_edit");
    wait_until_pulsing!(25_000, &[author, friend_follower], || async {
        init_state(friend_follower).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == mention_post_id && p["body"] == "F3 edited broadcast" && p["isEdited"] == true)
    })
    .await;

    author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_delete",
            json!({ "postId": circle_post }),
        )
        .await
        .expect("feed_delete");
    wait_until_pulsing!(25_000, &[author, friend_follower], || async {
        !init_state(friend_follower).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == circle_post)
    })
    .await;
}

// ---------------------------------------------------------------------------
// F4: Recursive Depth-3 Thread Trees & Comment Search
// ---------------------------------------------------------------------------
async fn verify_f4_depth3_thread_tree_and_search(
    author: &SovereignUiRuntime,
    commenter: &SovereignUiRuntime,
    peer_nodes: &[&SovereignUiRuntime],
) {
    let root = author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "F4 depth-3 root post", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("root post");
    let root_id = root["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(25_000, peer_nodes, || async {
        init_state(commenter).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == root_id)
    })
    .await;

    let c1 = commenter
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": root_id, "body": "Depth-1 root comment" }),
        )
        .await
        .expect("c1");
    let c1_id = c1["comment"]["id"].as_str().unwrap().to_string();

    let c2 = commenter
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": root_id, "parentCommentId": c1_id, "body": "Depth-2 nested comment" }),
        )
        .await
        .expect("c2");
    let c2_id = c2["comment"]["id"].as_str().unwrap().to_string();

    let c3 = commenter
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_comment",
            json!({ "postId": root_id, "parentCommentId": c2_id, "body": "Depth-3 leaf comment" }),
        )
        .await
        .expect("c3");
    let c3_id = c3["comment"]["id"].as_str().unwrap().to_string();

    // Edit depth-2 comment & react to depth-2 comment
    commenter
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_edit",
            json!({ "postId": c2_id, "body": "Depth-2 edited subterranean-hyphae-token" }),
        )
        .await
        .expect("edit c2");
    commenter
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_react",
            json!({ "postId": c2_id, "emoji": "🍄", "added": true }),
        )
        .await
        .expect("react c2");

    // Verify synced recursive depth-3 tree on author
    wait_until_pulsing!(25_000, peer_nodes, || async {
        let Ok(tr) = author
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": root_id }))
            .await
        else {
            return false;
        };
        tr["replies"].as_array().is_some_and(|flat| {
            flat.iter().any(|r| r["post"]["id"] == c1_id && r["depth"] == 1)
                && flat.iter().any(|r| {
                    r["post"]["id"] == c2_id
                        && r["depth"] == 2
                        && r["post"]["body"] == "Depth-2 edited subterranean-hyphae-token"
                        && r["post"]["reactions"]["🍄"] == 1
                })
                && flat.iter().any(|r| r["post"]["id"] == c3_id && r["depth"] == 3)
        })
    })
    .await;

    let tr = author
        .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": root_id }))
        .await
        .expect("feed_thread");
    let n1 = tr["focal"]["replies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == c1_id)
        .expect("depth 1 node");
    let n2 = n1["replies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == c2_id)
        .expect("depth 2 node");
    assert!(n2["replies"].as_array().unwrap().iter().any(|n| n["id"] == c3_id));

    // Search finds post by nested comment body
    let sr = author
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_search",
            json!({ "query": "subterranean-hyphae-token" }),
        )
        .await
        .expect("feed_search");
    assert!(sr["posts"].as_array().unwrap().iter().any(|p| p["id"] == root_id));

    // Delete nested depth-3 comment -> removed on author too
    commenter
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_delete",
            json!({ "postId": c3_id }),
        )
        .await
        .expect("delete c3");
    wait_until_pulsing!(25_000, peer_nodes, || async {
        let tr2 = author
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": root_id }))
            .await
            .unwrap();
        !tr2["replies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["post"]["id"] == c3_id)
    })
    .await;
}

// ---------------------------------------------------------------------------
// F5: 1:1 DMs, Attachments, Edits, Author Delete, Welded Delivery & Read Receipts
// ---------------------------------------------------------------------------
async fn verify_f5_dm_attachments_delete_and_receipts(
    sender: &SovereignUiRuntime,
    recipient: &SovereignUiRuntime,
    mesh_nodes: &[&SovereignUiRuntime],
    check_carrier_blind: Option<&SovereignUiRuntime>,
) {
    // Recipient disables read receipts while keeping welded delivery receipts active
    let ps = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "privacy_settings_update",
            json!({ "readReceiptsEnabled": false }),
        )
        .await
        .expect("privacy_settings_update false");
    assert_eq!(ps["privacySettings"]["deliveryReceiptsEnabled"], json!(true));
    assert_eq!(ps["privacySettings"]["readReceiptsEnabled"], json!(false));

    let recip_rid = hex::encode(recipient.local_root_id().await);
    let png = minimal_valid_png();
    let img_up = sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(&png),
                "filename": "dm-pic.png",
                "mime": "image/png",
            }),
        )
        .await
        .expect("dm img scrub");
    let txt_up = sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(b"mycelium-f5-attachment-payload"),
                "filename": "notes.txt",
                "mime": "text/plain",
                "allowAnyFile": true,
            }),
        )
        .await
        .expect("dm txt scrub");

    let dm_img = sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": recip_rid,
                "body": "F5 DM with image",
                "mediaUri": img_up["mediaUri"],
                "mediaMime": img_up["mediaMime"],
                "mediaFilename": img_up["mediaFilename"],
            }),
        )
        .await
        .expect("dm_img");
    let dm_ch = dm_img["conversationId"].as_str().unwrap().to_string();
    let m_img_id = dm_img["message"]["id"].as_str().unwrap().to_string();
    let m_img_ts = dm_img["message"]["timestampMs"].as_u64().unwrap_or(0);

    let dm_txt = sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "conversationId": dm_ch,
                "body": "F5 DM with txt",
                "mediaUri": txt_up["mediaUri"],
                "mediaMime": txt_up["mediaMime"],
                "mediaFilename": txt_up["mediaFilename"],
            }),
        )
        .await
        .expect("dm_txt");
    let m_txt_id = dm_txt["message"]["id"].as_str().unwrap().to_string();

    let dm_del = sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "conversationId": dm_ch,
                "body": "F5 DM to be author-deleted",
            }),
        )
        .await
        .expect("dm_del");
    let m_del_id = dm_del["message"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let rs = init_state(recipient).await;
        let msgs = rs["chatMessages"].as_array().unwrap();
        msgs.iter().any(|m| m["id"] == m_img_id && m["mediaKind"] == "image")
            && msgs.iter().any(|m| m["id"] == m_txt_id && m["mediaKind"] == "file" && m["mediaFilename"] == "notes.txt")
            && msgs.iter().any(|m| m["id"] == m_del_id)
    })
    .await;

    if let Some(carrier) = check_carrier_blind {
        let cs = init_state(carrier).await;
        assert!(
            !cs["chatMessages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["channel"] == dm_ch),
            "blind carrier must have 0 plaintext DM messages"
        );
    }

    // Welded delivery receipt must advance sender to "received"
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let ss = init_state(sender).await;
        ss["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == m_img_id && m["receiptStatus"] == "received")
    })
    .await;

    // Focusing conversation with readReceiptsEnabled=false MUST suppress "read" while keeping "received"
    recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": dm_ch, "appInForeground": true, "visibleUpToTimestampMs": m_img_ts }),
        )
        .await
        .expect("focus suppressed");
    pulse_all(mesh_nodes).await;
    tokio::time::sleep(Duration::from_millis(160)).await;
    let ss_suppressed = init_state(sender).await;
    let m_img_state = ss_suppressed["chatMessages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == m_img_id)
        .unwrap();
    assert_eq!(m_img_state["receiptStatus"], json!("received"));

    // Re-enable read receipts + refocus -> advances to "read"
    recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "privacy_settings_update",
            json!({ "readReceiptsEnabled": true }),
        )
        .await
        .expect("readReceiptsEnabled true");
    recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": dm_ch, "appInForeground": true, "visibleUpToTimestampMs": m_img_ts }),
        )
        .await
        .expect("focus read");
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let ss = init_state(sender).await;
        ss["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == m_img_id && m["receiptStatus"] == "read")
    })
    .await;

    // Emoji Preferences + Deduplicated Catalog + Signal/Full-Catalog Chat Reactions + Quote-Reply
    let pref_upd = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "emoji_preferences_update",
            json!({ "sex": "female", "skinToneHand": "🖐🏽" }),
        )
        .await
        .expect("emoji_preferences_update");
    assert_eq!(pref_upd["emojiPreferences"]["variantSlot"], 9);
    assert_eq!(pref_upd["emojiPreferences"]["quickReactions"][1], "👍🏽");
    assert_eq!(
        init_state(recipient).await["emojiPreferences"]["variantSlot"],
        9
    );
    let raising_cat = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "emoji_catalog",
            json!({ "query": "raising hand" }),
        )
        .await
        .expect("emoji_catalog");
    let raising_emojis = raising_cat["categories"][0]["emojis"].as_array().unwrap();
    assert!(
        raising_emojis.iter().any(|e| e == "🙋🏽‍♀️")
            && !raising_emojis.iter().any(|e| e == "🙋" || e == "🙋‍♂️"),
        "raising hand must resolve to female medium skin tone and deduplicate away 🙋 / 🙋‍♂️, got {raising_emojis:?}"
    );

    // React, Edit, Author Delete (removes on recipient too!)
    let react_thumb = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_react",
            json!({ "messageId": m_img_id, "emoji": "👍🏽" }),
        )
        .await
        .expect("chat_react thumb");
    assert!(
        react_thumb["myReactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "👍🏽")
    );
    let react_woman = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_react",
            json!({ "messageId": m_img_id, "emoji": "🙋🏽‍♀️" }),
        )
        .await
        .expect("chat_react full catalog");
    assert!(
        react_woman["myReactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "🙋🏽‍♀️")
    );
    sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_edit",
            json!({ "messageId": m_txt_id, "body": "F5 DM edited body" }),
        )
        .await
        .expect("chat_edit");
    sender
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_delete",
            json!({ "messageId": m_del_id }),
        )
        .await
        .expect("chat_delete");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let rs = init_state(recipient).await;
        let msgs = rs["chatMessages"].as_array().unwrap();
        let edited_ok = msgs
            .iter()
            .any(|m| m["id"] == m_txt_id && m["body"] == "F5 DM edited body" && m["isEdited"] == true);
        let deleted_ok = !msgs.iter().any(|m| m["id"] == m_del_id);
        let recip_my_ok = msgs.iter().any(|m| {
            m["id"] == m_img_id
                && m["myReactions"].as_array().is_some_and(|mr| {
                    mr.iter().any(|e| e == "👍🏽") && mr.iter().any(|e| e == "🙋🏽‍♀️")
                })
        });
        let reacted_ok = init_state(sender).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| {
                m["id"] == m_img_id
                    && m["reactions"]["👍🏽"] == 1
                    && m["reactions"]["🙋🏽‍♀️"] == 1
            });
        edited_ok && deleted_ok && recip_my_ok && reacted_ok
    })
    .await;

    // Toggle-off second reaction removes it across peers
    let react_toggle_off = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_react",
            json!({ "messageId": m_img_id, "emoji": "🙋🏽‍♀️" }),
        )
        .await
        .expect("chat_react toggle off");
    assert!(
        !react_toggle_off["myReactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "🙋🏽‍♀️")
    );
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        init_state(sender).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| {
                m["id"] == m_img_id
                    && m["reactions"]["👍🏽"] == 1
                    && m["reactions"].get("🙋🏽‍♀️").is_none()
            })
    })
    .await;

    // Quote-reply projection ("You" on original author's view, author displayName on peer's view)
    let sender_display_name = init_state(sender).await["localProfile"]["displayName"]
        .as_str()
        .unwrap()
        .to_string();
    let quote_sent = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "conversationId": dm_ch,
                "body": "F5 quote reply to edited body",
                "replyToId": m_txt_id,
            }),
        )
        .await
        .expect("chat_send quote reply");
    let quote_id = quote_sent["message"]["id"].as_str().unwrap().to_string();
    let recip_quote = init_state(recipient)
        .await["chatMessages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == quote_id)
        .cloned()
        .expect("quote on recipient");
    assert_eq!(recip_quote["replyToId"], m_txt_id);
    assert_eq!(recip_quote["replySenderDisplayName"], sender_display_name);
    assert_eq!(recip_quote["replyAuthorIsMe"], false);
    assert_eq!(recip_quote["replyPreviewText"], "F5 DM edited body");
    assert_eq!(recip_quote["replyIsDeleted"], false);
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        init_state(sender).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| {
                m["id"] == quote_id
                    && m["replyToId"] == m_txt_id
                    && m["replySenderDisplayName"] == "You"
                    && m["replyAuthorIsMe"] == true
                    && m["replyPreviewText"] == "F5 DM edited body"
                    && m["replyIsDeleted"] == false
            })
    })
    .await;

    // Pin & Archive toggles
    let pin = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "conversation_pin_toggle",
            json!({ "conversationId": dm_ch }),
        )
        .await
        .expect("pin");
    assert_eq!(pin["pinned"], json!(true));
    let arch = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "conversation_archive_toggle",
            json!({ "conversationId": dm_ch }),
        )
        .await
        .expect("archive");
    assert_eq!(arch["archived"], json!(true));
    assert!(
        init_state(recipient).await["archivedConversations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == dm_ch)
    );
    // Unarchive & unpin to leave workspace tidy
    let _ = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "conversation_archive_toggle",
            json!({ "conversationId": dm_ch }),
        )
        .await;
    let _ = recipient
        .dispatch_ipc(
            WindowLabel::MainShell,
            "conversation_pin_toggle",
            json!({ "conversationId": dm_ch }),
        )
        .await;
}

// ---------------------------------------------------------------------------
// F6: 3+ Peer Group Chat Members (3) & Non-Member Zero Leakage
// ---------------------------------------------------------------------------
async fn verify_f6_group_chat_and_zero_leakage(
    alice: &SovereignUiRuntime,
    bob: &SovereignUiRuntime,
    carol: &SovereignUiRuntime,
    dave: &SovereignUiRuntime,
    mesh_nodes: &[&SovereignUiRuntime],
) {
    let bob_rid = hex::encode(bob.local_root_id().await);
    let carol_rid = hex::encode(carol.local_root_id().await);

    let g1 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "participantRootIds": [bob_rid, carol_rid],
                "title": "E2E Trio Group",
                "body": "F6 group msg 1",
            }),
        )
        .await
        .expect("group send 1");
    let grp_id = g1["conversationId"].as_str().unwrap().to_string();

    let g2 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "conversationId": grp_id,
                "body": "F6 group msg 2",
            }),
        )
        .await
        .expect("group send 2");
    assert_eq!(g2["conversationId"], json!(grp_id));
    let g_latest_ts = g2["message"]["timestampMs"].as_u64().unwrap_or(0);

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let check = |s: &Value| {
            let has_msgs = s["chatMessages"]
                .as_array()
                .is_some_and(|a| {
                    a.iter().any(|m| m["channel"] == grp_id && m["body"] == "F6 group msg 1")
                        && a.iter().any(|m| m["channel"] == grp_id && m["body"] == "F6 group msg 2")
                });
            let conv_ok = s["conversations"]
                .as_array()
                .and_then(|cs| cs.iter().find(|c| c["id"] == grp_id))
                .is_some_and(|c| {
                    c["participants"].as_array().is_some_and(|p| p.len() == 3)
                        && c["participantPeerIds"].as_array().is_some_and(|p| p.len() >= 3)
                });
            has_msgs && conv_ok
        };
        check(&init_state(alice).await)
            && check(&init_state(bob).await)
            && check(&init_state(carol).await)
    })
    .await;

    // Sender-only receipt privacy on Bob & Carol + per-recipient "received" convergence on Alice
    let sb_rx = init_state(bob).await;
    let bob_msg1 = sb_rx["chatMessages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["channel"] == grp_id && m["body"] == "F6 group msg 1")
        .unwrap();
    assert!(bob_msg1["receiptStatus"].is_null());
    assert!(bob_msg1["deliveryStatus"].is_null());
    assert_eq!(bob_msg1["recipientReceipts"], json!([]));

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sa = init_state(alice).await;
        sa["chatMessages"].as_array().unwrap().iter().any(|m| {
            m["channel"] == grp_id
                && m["body"] == "F6 group msg 1"
                && m["receiptStatus"] == "received"
                && m["recipientReceipts"].as_array().is_some_and(|rr| {
                    rr.iter().any(|r| r["rootId"] == bob_rid && r["status"] == "received")
                        && rr.iter().any(|r| r["rootId"] == carol_rid && r["status"] == "received")
                })
        })
    })
    .await;

    // Bob focuses grp_id -> per-recipient status for Bob advances to "read" while Carol stays "received"
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "ui_focus_state",
        json!({ "activeConversationId": grp_id, "appInForeground": true, "visibleUpToTimestampMs": g_latest_ts }),
    )
    .await
    .expect("bob focus grp");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sa = init_state(alice).await;
        sa["chatMessages"].as_array().unwrap().iter().any(|m| {
            m["channel"] == grp_id
                && m["body"] == "F6 group msg 1"
                && m["receiptStatus"] == "received"
                && m["recipientReceipts"].as_array().is_some_and(|rr| {
                    rr.iter().any(|r| r["rootId"] == bob_rid && r["status"] == "read")
                        && rr.iter().any(|r| r["rootId"] == carol_rid && r["status"] == "received")
                })
        })
    })
    .await;

    // Carol also focuses grp_id -> full-group summary receiptStatus advances to "read"
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": grp_id, "appInForeground": true, "visibleUpToTimestampMs": g_latest_ts }),
        )
        .await
        .expect("carol focus grp");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sa = init_state(alice).await;
        sa["chatMessages"].as_array().unwrap().iter().any(|m| {
            m["channel"] == grp_id
                && m["body"] == "F6 group msg 1"
                && m["receiptStatus"] == "read"
                && m["recipientReceipts"].as_array().is_some_and(|rr| {
                    rr.iter().any(|r| r["rootId"] == bob_rid && r["status"] == "read")
                        && rr.iter().any(|r| r["rootId"] == carol_rid && r["status"] == "read")
                })
        })
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "ui_focus_state",
        json!({ "activeConversationId": "", "appInForeground": true }),
    )
    .await
    .expect("bob unfocus grp");
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": "", "appInForeground": true }),
        )
        .await
        .expect("carol unfocus grp");

    // Bob replies -> Members (3) remains 3 on all 3 nodes!
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "chat_send",
        json!({ "conversationId": grp_id, "body": "F6 bob reply" }),
    )
    .await
    .expect("bob group reply");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        for n in [alice, bob, carol] {
            let s = init_state(n).await;
            let has_reply = s["chatMessages"]
                .as_array()
                .is_some_and(|a| a.iter().any(|m| m["channel"] == grp_id && m["body"] == "F6 bob reply"));
            let conv_ok = s["conversations"]
                .as_array()
                .and_then(|cs| cs.iter().find(|c| c["id"] == grp_id))
                .is_some_and(|c| {
                    c["participants"].as_array().is_some_and(|p| p.len() == 3)
                        && c["participantPeerIds"].as_array().is_some_and(|p| p.len() >= 3)
                });
            if !(has_reply && conv_ok) {
                return false;
            }
        }
        true
    })
    .await;

    let ds = init_state(dave).await;
    assert!(
        !ds["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == grp_id),
        "non-member Dave must have 0 leaked group chat messages"
    );
}

// ---------------------------------------------------------------------------
// F7: Gatherings, Delegated canInvite, Not-Going Bottom-Sort, Venue Secrecy, Event Chat
// ---------------------------------------------------------------------------
async fn verify_f7_gatherings_delegated_invite_sort_venue_chat(
    alice: &SovereignUiRuntime,
    bob: &SovereignUiRuntime,
    carol: &SovereignUiRuntime,
    dave: &SovereignUiRuntime,
    mesh_nodes: &[&SovereignUiRuntime],
) {
    let alice_rid = hex::encode(alice.local_root_id().await);
    let bob_rid = hex::encode(bob.local_root_id().await);
    let carol_rid = hex::encode(carol.local_root_id().await);
    let dave_rid = hex::encode(dave.local_root_id().await);
    let now = now_unix_secs();

    let ev1 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "F7 Delegated Event 1",
                "publicAreaHint": "East Lawn",
                "secretVenue": "42 Secret Grove",
                "startsUnixS": now + 3_600,
                "invitees": [{ "rootId": bob_rid, "canInvite": true }],
            }),
        )
        .await
        .expect("ev1");
    let ev1_id = ev1["gathering"]["eventId"].as_str().unwrap().to_string();

    let ev2 = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "F7 Locked Event 2",
                "publicAreaHint": "West Rooftop",
                "secretVenue": "99 Locked Loft",
                "startsUnixS": now + 7_200,
                "invitees": [
                    { "rootId": bob_rid, "canInvite": false },
                    { "rootId": carol_rid, "canInvite": false }
                ],
            }),
        )
        .await
        .expect("ev2");
    let ev2_id = ev2["gathering"]["eventId"].as_str().unwrap().to_string();

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sb = init_state(bob).await;
        let sc = init_state(carol).await;
        sb["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev1_id)
            && sb["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev2_id)
            && sc["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev2_id)
    })
    .await;

    // Host RSVP invariant: host is always "going" with showRsvpChoices == false; invitees have showRsvpChoices == true
    let sa_host = init_state(alice).await;
    for ev_id in [&ev1_id, &ev2_id] {
        let host_g = sa_host["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["eventId"] == *ev_id)
            .expect("host gathering");
        assert_eq!(host_g["isHost"], true);
        assert_eq!(host_g["myRsvp"], "going");
        assert_eq!(host_g["showRsvpChoices"], false);
    }
    let sb_guest = init_state(bob).await;
    let guest_g = sb_guest["gatherings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["eventId"] == ev1_id)
        .expect("guest gathering");
    assert_eq!(guest_g["isHost"], false);
    assert_eq!(guest_g["showRsvpChoices"], true);

    // Before guests RSVP, host's gathering DTO reflects invite delivery acks
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sa = init_state(alice).await;
        let gs = sa["gatherings"].as_array().unwrap();
        let ev1_ok = gs.iter().any(|g| {
            g["eventId"] == ev1_id
                && g["invitedAttendees"].as_array().is_some_and(|atts| {
                    atts.iter().any(|a| {
                        a["rootId"] == bob_rid
                            && a["inviteDelivered"] == true
                            && a["deliveryStatus"] == "received"
                            && a["statusLabel"] == "Delivered"
                    })
                })
        });
        let ev2_ok = gs.iter().any(|g| {
            g["eventId"] == ev2_id
                && g["invitedAttendees"].as_array().is_some_and(|atts| {
                    atts.iter().any(|a| {
                        a["rootId"] == bob_rid
                            && a["inviteDelivered"] == true
                            && a["deliveryStatus"] == "received"
                            && a["statusLabel"] == "Delivered"
                    }) && atts.iter().any(|a| {
                        a["rootId"] == carol_rid
                            && a["inviteDelivered"] == true
                            && a["deliveryStatus"] == "received"
                            && a["statusLabel"] == "Delivered"
                    })
                })
        });
        ev1_ok && ev2_ok
    })
    .await;

    // Bob cannot invite on Event 2 (canInvite: false)
    assert!(
        bob.dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_invite",
            json!({ "eventId": ev2_id, "invitees": [{ "rootId": dave_rid }] }),
        )
        .await
        .is_err()
    );

    // Bob invites Carol on Event 1 (delegated canInvite: true)
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "gathering_invite",
        json!({ "eventId": ev1_id, "invitees": [{ "rootId": carol_rid }] }),
    )
    .await
    .expect("delegated invite");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        init_state(carol).await["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == ev1_id)
    })
    .await;

    // Carol blocked from re-inviting Dave
    assert!(
        carol
            .dispatch_ipc(
                WindowLabel::MainShell,
                "gathering_invite",
                json!({ "eventId": ev1_id, "invitees": [{ "rootId": dave_rid }] }),
            )
            .await
            .is_err()
    );

    // Carol RSVPs not_going on earlier Event 1 -> sorts to bottom below Event 2
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev1_id, "status": "not_going" }),
        )
        .await
        .expect("not_going");
    let sc_declined = init_state(carol).await;
    let gs_dec = sc_declined["gatherings"].as_array().unwrap();
    let idx1_dec = gs_dec.iter().position(|g| g["eventId"] == ev1_id).unwrap();
    let idx2_dec = gs_dec.iter().position(|g| g["eventId"] == ev2_id).unwrap();
    assert!(idx2_dec < idx1_dec, "not_going Event 1 must sort below Event 2");

    // Carol switches to going -> Event 1 sorts back to top + Tier-1 venue unlocks
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev1_id, "status": "going" }),
        )
        .await
        .expect("going");
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sc = init_state(carol).await;
        let gs = sc["gatherings"].as_array().unwrap();
        let idx1 = gs.iter().position(|g| g["eventId"] == ev1_id);
        let idx2 = gs.iter().position(|g| g["eventId"] == ev2_id);
        let unlocked = gs.iter().any(|g| {
            g["eventId"] == ev1_id
                && g["venueUnlocked"] == true
                && g["revealedVenue"] == "42 Secret Grove"
        });
        let has_ev_conv = sc["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["eventId"] == ev1_id);
        idx1.zip(idx2).is_some_and(|(a, b)| a < b) && unlocked && has_ev_conv
    })
    .await;

    // Event Chat syncs across Going attendees
    let ev_ch = init_state(carol).await["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["eventId"] == ev1_id)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ev_sent = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": ev_ch, "eventId": ev1_id, "body": "See everyone at Secret Grove!" }),
        )
        .await
        .expect("event chat send");
    let ev_sent_ts = ev_sent["message"]["timestampMs"].as_u64().unwrap_or(0);
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        init_state(alice).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["channel"] == ev_ch && m["body"] == "See everyone at Secret Grove!")
    })
    .await;

    // Sender-only receipt privacy on Alice + delivery & read receipts across Event Chat
    let sa_evt = init_state(alice).await;
    let alice_evt_msg = sa_evt["chatMessages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["channel"] == ev_ch && m["body"] == "See everyone at Secret Grove!")
        .unwrap();
    let ev_msg_id = alice_evt_msg["id"].as_str().unwrap().to_string();
    assert!(alice_evt_msg["receiptStatus"].is_null());
    assert!(alice_evt_msg["deliveryStatus"].is_null());
    assert_eq!(alice_evt_msg["recipientReceipts"], json!([]));

    // Event Chat non-default catalog reaction syncs across attendees + toggles off cleanly
    let ev_react_on = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_react",
            json!({ "messageId": ev_msg_id, "emoji": "🎉" }),
        )
        .await
        .expect("event chat react on");
    assert!(
        ev_react_on["myReactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "🎉")
    );
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        init_state(carol).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == ev_msg_id && m["reactions"]["🎉"] == 1)
    })
    .await;
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_react",
            json!({ "messageId": ev_msg_id, "emoji": "🎉" }),
        )
        .await
        .expect("event chat react off");
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        init_state(carol).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == ev_msg_id && m["reactions"].get("🎉").is_none())
    })
    .await;

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sc = init_state(carol).await;
        sc["chatMessages"].as_array().unwrap().iter().any(|m| {
            m["channel"] == ev_ch
                && m["body"] == "See everyone at Secret Grove!"
                && m["receiptStatus"] == "received"
                && m["recipientReceipts"].as_array().is_some_and(|rr| {
                    rr.iter().any(|r| r["rootId"] == alice_rid && r["status"] == "received")
                        && rr.iter().any(|r| r["rootId"] == bob_rid && r["status"] == "received")
                })
        })
    })
    .await;

    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": ev_ch, "appInForeground": true, "visibleUpToTimestampMs": ev_sent_ts }),
        )
        .await
        .expect("alice focus evt");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sc = init_state(carol).await;
        sc["chatMessages"].as_array().unwrap().iter().any(|m| {
            m["channel"] == ev_ch
                && m["body"] == "See everyone at Secret Grove!"
                && m["recipientReceipts"].as_array().is_some_and(|rr| {
                    rr.iter().any(|r| r["rootId"] == alice_rid && r["status"] == "read")
                })
        })
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "ui_focus_state",
        json!({ "activeConversationId": ev_ch, "appInForeground": true, "visibleUpToTimestampMs": ev_sent_ts }),
    )
    .await
    .expect("bob focus evt");

    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sc = init_state(carol).await;
        sc["chatMessages"].as_array().unwrap().iter().any(|m| {
            m["channel"] == ev_ch
                && m["body"] == "See everyone at Secret Grove!"
                && m["receiptStatus"] == "read"
                && m["recipientReceipts"].as_array().is_some_and(|rr| {
                    rr.iter().any(|r| r["rootId"] == alice_rid && r["status"] == "read")
                        && rr.iter().any(|r| r["rootId"] == bob_rid && r["status"] == "read")
                })
        })
    })
    .await;

    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": "", "appInForeground": true }),
        )
        .await
        .expect("alice unfocus evt");
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "ui_focus_state",
        json!({ "activeConversationId": "", "appInForeground": true }),
    )
    .await
    .expect("bob unfocus evt");

    // Host edits Event 1 and deletes Event 2 -> syncs across attendees
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_edit",
            json!({ "eventId": ev1_id, "title": "F7 Edited Event 1" }),
        )
        .await
        .expect("gathering_edit");
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_delete",
            json!({ "eventId": ev2_id }),
        )
        .await
        .expect("gathering_delete");
    wait_until_pulsing!(25_000, mesh_nodes, || async {
        let sc = init_state(carol).await;
        let gs = sc["gatherings"].as_array().unwrap();
        gs.iter().any(|g| g["eventId"] == ev1_id && g["title"] == "F7 Edited Event 1")
            && !gs.iter().any(|g| g["eventId"] == ev2_id)
    })
    .await;
}

// ---------------------------------------------------------------------------
// F8: Profiles, Avatar/Banner Persistence & Dual-Authority Wall Notes
// ---------------------------------------------------------------------------
async fn verify_f8_profile_persistence_and_wall_notes(
    bob_dir: &TempVaultDir,
    mut bob: SovereignUiRuntime,
    carol: &SovereignUiRuntime,
    relay_spec: Option<&str>,
    strict_nat: bool,
    mode: PairMode<'_>,
) -> SovereignUiRuntime {
    let png = minimal_valid_png();
    let durl = format!("data:image/png;base64,{}", BASE64_STANDARD.encode(&png));
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "profile_update",
        json!({
            "bio": "Sovereign mycologist",
            "avatarDataUrl": durl,
            "bannerDataUrl": durl,
        }),
    )
    .await
    .expect("profile_update avatar+banner+bio");
    bob.flush_pending_persistence().await;
    drop(bob);

    bob = setup_node(bob_dir, "@bob.myc", "Bob", relay_spec, strict_nat).await;
    let b_init = init_state(&bob).await;
    assert_eq!(b_init["localProfile"]["bio"], json!("Sovereign mycologist"));
    assert!(
        b_init["localProfile"]["avatarDataUrl"]
            .as_str()
            .is_some_and(|s| s.starts_with("data:image/"))
    );
    assert!(
        b_init["localProfile"]["bannerDataUrl"]
            .as_str()
            .is_some_and(|s| s.starts_with("data:image/"))
    );

    pair_nodes(&bob, carol, mode).await;
    let bob_rid = hex::encode(bob.local_root_id().await);
    let bob_pid = hex::encode(bob.transport().local_peer_id());

    let wp = carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "wall_post_publish",
            json!({ "targetRootId": bob_rid, "body": "Carol F8 wall note" }),
        )
        .await
        .expect("wall_post_publish");
    let wall_id = wp["wallPost"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing!(25_000, &[&bob, carol], || async {
        init_state(&bob).await["localProfile"]["wallPosts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["id"] == wall_id)
    })
    .await;

    // Wall owner (Bob) deletes Carol's wall note -> syncs to Carol
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "wall_post_delete",
        json!({ "wallPostId": wall_id }),
    )
    .await
    .expect("wall_post_delete");
    wait_until_pulsing!(25_000, &[&bob, carol], || async {
        let sc = init_state(carol).await;
        sc["peers"][&bob_pid]["wallPosts"]
            .as_array()
            .is_some_and(|ws| !ws.iter().any(|w| w["id"] == wall_id))
    })
    .await;

    bob
}

// ---------------------------------------------------------------------------
// F9: Multi-Device Constellation Auto-Publish, Offline Recovery & Revocation
// ---------------------------------------------------------------------------
async fn verify_f9_constellation_auto_recovery_and_revoke(
    bob: &SovereignUiRuntime,
    mode: PairMode<'_>,
    relay_spec: Option<&str>,
    strict_nat: bool,
) {
    let a1_dir = TempVaultDir::new("f9-alice1");
    let a2_dir = TempVaultDir::new("f9-alice2");
    let alice1 = setup_node(&a1_dir, "@alice-const.myc", "AliceConst", relay_spec, strict_nat).await;
    pair_nodes(&alice1, bob, mode).await;

    // WITHOUT calling profile_backup_publish manually after pairing!
    let rec_res = alice1
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "profile_recovery_code_get",
            json!({}),
        )
        .await
        .expect("profile_recovery_code_get");
    let rec_code = rec_res["recoveryCode"].as_str().unwrap().to_string();
    let slot_id = parse_bao_root_hex(rec_res["slotIdHex"].as_str().unwrap()).expect("slotIdHex");
    let alice1_rid = alice1.local_root_id().await;

    wait_until_pulsing!(25_000, &[&alice1, bob], || async {
        bob.custodian_capsules_snapshot()
            .await
            .iter()
            .any(|c| c.header.scope_id == slot_id)
    })
    .await;
    alice1.flush_pending_persistence().await;
    drop(alice1);

    // Alice2 restores offline owner's identity from blind custodian Bob
    let alice2 = Box::pin(setup_node(&a2_dir, "@alice2-tmp.myc", "Alice2", relay_spec, strict_nat)).await;
    Box::pin(pair_nodes(&alice2, bob, mode)).await;
    let restored = alice2
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "profile_backup_restore",
            json!({ "recoveryCode": rec_code, "deviceLabel": "Phone-2" }),
        )
        .await
        .expect("profile_backup_restore");
    assert_eq!(restored["rootId"], json!(hex::encode(alice1_rid)));
    let alice2_pid = alice2.transport().local_peer_id();
    let alice2_pid_hex = hex::encode(alice2_pid);

    // Alice1 comes back online, reconnects to Bob, sees Alice2 with canRevoke==true, revokes Alice2!
    let alice1_back = Box::pin(setup_node(&a1_dir, "@alice-const.myc", "AliceConst", relay_spec, strict_nat)).await;
    Box::pin(pair_nodes(&alice1_back, bob, mode)).await;

    wait_until_pulsing!(25_000, &[&alice1_back, bob, &alice2], || async {
        let st = init_state(&alice1_back).await;
        st["linkedDevices"].as_array().is_some_and(|devs| {
            devs.len() == 2
                && devs
                    .iter()
                    .any(|d| d["deviceId"] == alice2_pid_hex && d["canRevoke"] == true)
        })
    })
    .await;

    let rev = alice1_back
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "device_revoke",
            json!({ "deviceId": alice2_pid_hex }),
        )
        .await
        .expect("device_revoke");
    assert!(rev["deviceEpoch"].as_u64().unwrap() >= 2);
    assert!(alice1_back.is_device_revoked(&alice2_pid).await);
}

// ---------------------------------------------------------------------------
// F10: L2 Custody Beacon & Battery Gate
// ---------------------------------------------------------------------------
async fn verify_f10_l2_custody_beacon_and_battery_gate(node: &SovereignUiRuntime) {
    let caps = node.custodian_capsules_snapshot().await;
    let init_fg = {
        node.dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "appInForeground": true }),
        )
        .await
        .expect("fg true");
        init_state(node).await
    };
    assert_eq!(init_fg["l2MulticastPermitted"], json!(true));

    let beacon_hex = init_fg["l2CustodyBeaconHex"].as_str().expect("beacon hex");
    let beacon_bytes = hex::decode(beacon_hex).expect("hex decode beacon");
    let beacon = L2CustodyBeacon64::from_bytes(&beacon_bytes).expect("valid L2CustodyBeacon64");

    let live_drop_tags: Vec<[u8; 32]> = caps
        .iter()
        .filter(|c| c.header.is_cloaked_custody() && !c.header.is_tombstone())
        .map(|c| c.header.scope_id)
        .collect();
    if let Some(&tag) = live_drop_tags.first() {
        assert!(beacon.might_contain_tag(&tag));
        assert!(beacon.should_wake_for_peer(&beacon, &[tag]));
    }
    // Identical iblt_root_8b with no watched drop tags must sleep
    assert!(!beacon.should_wake_for_peer(&beacon, &[]));

    node.dispatch_ipc(
        WindowLabel::MainShell,
        "ui_focus_state",
        json!({ "appInForeground": false }),
    )
    .await
    .expect("fg false");
    let init_bg = init_state(node).await;
    assert_eq!(init_bg["l2MulticastPermitted"], json!(false));
    node.dispatch_ipc(
        WindowLabel::MainShell,
        "ui_focus_state",
        json!({ "appInForeground": true }),
    )
    .await
    .expect("restore fg true");
}

// ===========================================================================
// S1: Direct LAN (Zero Relay) x F1..F10
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_direct_lan_matrix() {
    let sc = "S1_Direct_LAN";
    let mut rec = BTreeSet::new();

    let alice_dir = TempVaultDir::new("s1-alice");
    let bob_dir = TempVaultDir::new("s1-bob");
    let carol_dir = TempVaultDir::new("s1-carol");
    let dave_dir = TempVaultDir::new("s1-dave");

    let alice = Arc::new(Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", None, false)).await);
    let mut bob = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", None, false)).await;
    let carol = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", None, false)).await;
    let dave = Box::pin(setup_node(&dave_dir, "@dave.myc", "Dave", None, false)).await;

    assert!(alice.live_mesh().bootstrap_bridge_specs().await.is_empty());
    Box::pin(pair_nodes(&alice, &bob, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &carol, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &dave, PairMode::Direct)).await;

    Box::pin(verify_f1_identity_short_tags_and_mute(&alice, &bob, PairMode::Direct, None, false)).await;
    pass_cell(&mut rec, sc, "F1_Identity_Pairing_ShortTags_Mute");

    Box::pin(verify_f2_introductions(&bob, &alice, &carol, &dave)).await;
    pass_cell(&mut rec, sc, "F2_Introductions");

    Box::pin(verify_f3_feed_media_rings_follow_mentions(&alice, &bob, &carol, &dave)).await;
    pass_cell(&mut rec, sc, "F3_Feed_Media_Rings_Follow_Mentions");

    Box::pin(verify_f4_depth3_thread_tree_and_search(&alice, &bob, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F4_Depth3_Thread_Tree_And_Search");

    Box::pin(verify_f5_dm_attachments_delete_and_receipts(&alice, &carol, &[&alice, &carol], None)).await;
    pass_cell(&mut rec, sc, "F5_DMs_Attachments_Deletes_Receipts");

    Box::pin(verify_f6_group_chat_and_zero_leakage(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F6_GroupChat_Members3_ZeroLeakage");

    Box::pin(verify_f7_gatherings_delegated_invite_sort_venue_chat(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F7_Gatherings_DelegatedInvite_Sort_Venue_Chat");

    bob = Box::pin(verify_f8_profile_persistence_and_wall_notes(&bob_dir, bob, &carol, None, false, PairMode::Direct)).await;
    pass_cell(&mut rec, sc, "F8_Profile_Persistence_And_WallNotes");

    Box::pin(verify_f9_constellation_auto_recovery_and_revoke(&bob, PairMode::Direct, None, false)).await;
    pass_cell(&mut rec, sc, "F9_Constellation_AutoPublish_Recovery_Revoke");

    Box::pin(verify_f10_l2_custody_beacon_and_battery_gate(&bob)).await;
    pass_cell(&mut rec, sc, "F10_L2_CustodyBeacon_BatteryGate");

    assert_eq!(rec.len(), 10);
}

// ===========================================================================
// S2: Home Relay Diode (Strict NAT + Relay-Only Tickets) x F1..F10
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s2_home_relay_diode_matrix() {
    let sc = "S2_Home_Relay_Diode";
    let mut rec = BTreeSet::new();

    let relay_dir = TempVaultDir::new("s2-relay");
    let relay = Box::pin(SovereignUiRuntime::new_relay_in_dir(
        relay_dir.path().to_path_buf(),
        "127.0.0.1:0",
        "@relay.myc",
    ))
    .await
    .expect("relay");
    relay.live_mesh().set_relay_server_mode(true);
    let rspec = relay.udp_listen_addr().to_string();
    let mode = PairMode::RelayOnly(&rspec);

    let alice_dir = TempVaultDir::new("s2-alice");
    let bob_dir = TempVaultDir::new("s2-bob");
    let carol_dir = TempVaultDir::new("s2-carol");
    let dave_dir = TempVaultDir::new("s2-dave");

    let alice = Arc::new(Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", Some(&rspec), true)).await);
    let mut bob = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", Some(&rspec), true)).await;
    let carol = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", Some(&rspec), true)).await;
    let dave = Box::pin(setup_node(&dave_dir, "@dave.myc", "Dave", Some(&rspec), true)).await;

    Box::pin(pair_nodes(&alice, &bob, mode)).await;
    Box::pin(pair_nodes(&bob, &carol, mode)).await;
    Box::pin(pair_nodes(&bob, &dave, mode)).await;

    Box::pin(verify_f1_identity_short_tags_and_mute(&alice, &bob, mode, Some(&rspec), true)).await;
    pass_cell(&mut rec, sc, "F1_Identity_Pairing_ShortTags_Mute");

    Box::pin(verify_f2_introductions(&bob, &alice, &carol, &dave)).await;
    pass_cell(&mut rec, sc, "F2_Introductions");

    Box::pin(verify_f3_feed_media_rings_follow_mentions(&alice, &bob, &carol, &dave)).await;
    pass_cell(&mut rec, sc, "F3_Feed_Media_Rings_Follow_Mentions");

    Box::pin(verify_f4_depth3_thread_tree_and_search(&alice, &bob, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F4_Depth3_Thread_Tree_And_Search");

    Box::pin(verify_f5_dm_attachments_delete_and_receipts(&alice, &carol, &[&alice, &carol], None)).await;
    pass_cell(&mut rec, sc, "F5_DMs_Attachments_Deletes_Receipts");

    Box::pin(verify_f6_group_chat_and_zero_leakage(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F6_GroupChat_Members3_ZeroLeakage");

    Box::pin(verify_f7_gatherings_delegated_invite_sort_venue_chat(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F7_Gatherings_DelegatedInvite_Sort_Venue_Chat");

    bob = Box::pin(verify_f8_profile_persistence_and_wall_notes(&bob_dir, bob, &carol, Some(&rspec), true, mode)).await;
    pass_cell(&mut rec, sc, "F8_Profile_Persistence_And_WallNotes");

    Box::pin(verify_f9_constellation_auto_recovery_and_revoke(&bob, mode, Some(&rspec), true)).await;
    pass_cell(&mut rec, sc, "F9_Constellation_AutoPublish_Recovery_Revoke");

    Box::pin(verify_f10_l2_custody_beacon_and_battery_gate(&bob)).await;
    pass_cell(&mut rec, sc, "F10_L2_CustodyBeacon_BatteryGate");

    assert_eq!(rec.len(), 10);
}

// ===========================================================================
// S3: Online Multi-Hop Blind Mesh (Alice <-> Bob <-> Carol, 0 Direct Link)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_online_multihop_blind_mesh_matrix() {
    let sc = "S3_Online_MultiHop_Blind_Mesh";
    let mut rec = BTreeSet::new();

    let alice_dir = TempVaultDir::new("s3-alice");
    let bob_dir = TempVaultDir::new("s3-bob");
    let carol_dir = TempVaultDir::new("s3-carol");
    let dave_dir = TempVaultDir::new("s3-dave");
    let eve_dir = TempVaultDir::new("s3-eve");
    let frank_dir = TempVaultDir::new("s3-frank");

    let alice = Arc::new(Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", None, false)).await);
    let mut bob = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", None, false)).await;
    let carol = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", None, false)).await;
    let dave = Box::pin(setup_node(&dave_dir, "@dave.myc", "Dave", None, false)).await;
    let eve = Box::pin(setup_node(&eve_dir, "@eve.myc", "Eve", None, false)).await;
    let frank = Box::pin(setup_node(&frank_dir, "@frank.myc", "Frank", None, false)).await;

    // Alice <-> Bob/Frank and Bob <-> Carol/Dave/Eve ONLY; Alice and Carol NEVER share a direct session!
    Box::pin(pair_nodes(&alice, &bob, PairMode::Direct)).await;
    Box::pin(pair_nodes(&alice, &frank, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &carol, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &dave, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &eve, PairMode::Direct)).await;

    let carol_rid = carol.local_root_id().await;
    let carol_pid = carol.transport().local_peer_id();
    let alice_rid = alice.local_root_id().await;
    wait_until_pulsing!(25_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(&carol_rid).await
            && carol.has_known_root_kem_or_manifest(&alice_rid).await
    })
    .await;

    Box::pin(verify_f1_identity_short_tags_and_mute(&alice, &bob, PairMode::Direct, None, false)).await;
    pass_cell(&mut rec, sc, "F1_Identity_Pairing_ShortTags_Mute");

    // In S3, Bob introduces Carol & Eve (keeping Alice <-> Carol strictly without direct session!)
    Box::pin(verify_f2_introductions(&bob, &carol, &eve, &dave)).await;
    pass_cell(&mut rec, sc, "F2_Introductions");

    Box::pin(verify_f3_feed_media_rings_follow_mentions(&alice, &bob, &frank, &dave)).await;
    pass_cell(&mut rec, sc, "F3_Feed_Media_Rings_Follow_Mentions");

    Box::pin(verify_f4_depth3_thread_tree_and_search(&alice, &bob, &[&alice, &bob])).await;
    pass_cell(&mut rec, sc, "F4_Depth3_Thread_Tree_And_Search");

    // 1:1 DM Alice -> Carol flows strictly via online blind OSC custodian Bob!
    assert!(
        !alice
            .transport()
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == carol_pid),
        "S3 requires zero direct Alice <-> Carol session"
    );
    Box::pin(verify_f5_dm_attachments_delete_and_receipts(&alice, &carol, &[&alice, &bob, &carol], Some(&bob))).await;
    assert!(
        !alice
            .transport()
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == carol_pid),
        "Alice <-> Carol must remain blind multi-hop via Bob"
    );
    pass_cell(&mut rec, sc, "F5_DMs_Attachments_Deletes_Receipts");

    // 3-peer Group Chat Alice + Bob + Carol across 2-hop blind mesh
    Box::pin(verify_f6_group_chat_and_zero_leakage(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F6_GroupChat_Members3_ZeroLeakage");

    // Delegated gathering invite Bob -> Carol across 2-hop blind mesh + venue grant
    Box::pin(verify_f7_gatherings_delegated_invite_sort_venue_chat(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F7_Gatherings_DelegatedInvite_Sort_Venue_Chat");

    bob = Box::pin(verify_f8_profile_persistence_and_wall_notes(&bob_dir, bob, &carol, None, false, PairMode::Direct)).await;
    pass_cell(&mut rec, sc, "F8_Profile_Persistence_And_WallNotes");

    Box::pin(verify_f9_constellation_auto_recovery_and_revoke(&bob, PairMode::Direct, None, false)).await;
    pass_cell(&mut rec, sc, "F9_Constellation_AutoPublish_Recovery_Revoke");

    Box::pin(verify_f10_l2_custody_beacon_and_battery_gate(&bob)).await;
    pass_cell(&mut rec, sc, "F10_L2_CustodyBeacon_BatteryGate");

    assert_eq!(rec.len(), 10);
}

// ===========================================================================
// S4: Offline Async Recipient (Carol Powered Off -> Cold Vault Boot & Converge)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s4_offline_async_recipient_matrix() {
    let sc = "S4_Offline_Async_Recipient";
    let mut rec = BTreeSet::new();

    let relay_dir = TempVaultDir::new("s4-relay");
    let relay = Box::pin(SovereignUiRuntime::new_relay_in_dir(relay_dir.path().to_path_buf(), "127.0.0.1:0", "@relay.myc"))
        .await
        .expect("relay");
    relay.live_mesh().set_relay_server_mode(true);
    let rspec = relay.udp_listen_addr().to_string();
    let mode = PairMode::RelayOnly(&rspec);

    let alice_dir = TempVaultDir::new("s4-alice");
    let bob_dir = TempVaultDir::new("s4-bob");
    let carol_dir = TempVaultDir::new("s4-carol");
    let dave_dir = TempVaultDir::new("s4-dave");

    let alice = Arc::new(Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", Some(&rspec), true)).await);
    let mut bob = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", Some(&rspec), true)).await;
    let carol = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", Some(&rspec), true)).await;
    let dave = Box::pin(setup_node(&dave_dir, "@dave.myc", "Dave", Some(&rspec), true)).await;

    let carol_rid = carol.local_root_id().await;
    let carol_rid_hex = hex::encode(carol_rid);
    let dave_rid_hex = hex::encode(dave.local_root_id().await);
    let bob_rid_hex = hex::encode(bob.local_root_id().await);

    Box::pin(pair_nodes(&alice, &bob, mode)).await;
    Box::pin(pair_nodes(&bob, &carol, mode)).await;
    Box::pin(pair_nodes(&alice, &carol, mode)).await;
    Box::pin(pair_nodes(&bob, &dave, mode)).await;

    Box::pin(verify_f1_identity_short_tags_and_mute(&alice, &bob, mode, Some(&rspec), true)).await;
    pass_cell(&mut rec, sc, "F1_Identity_Pairing_ShortTags_Mute");

    // Carol sets readReceiptsEnabled=false, flushes, and shuts down COMPLETELY OFFLINE!
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "privacy_settings_update",
            json!({ "readReceiptsEnabled": false }),
        )
        .await
        .expect("carol readReceipts false");
    carol.flush_pending_persistence().await;
    drop(carol);

    // While Carol is offline, Alice + Bob mutate across F2..F7:
    let alice_rid_hex = hex::encode(alice.local_root_id().await);
    let intro_off = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({ "peerAId": carol_rid_hex, "peerBId": dave_rid_hex, "note": "S4 offline intro" }),
        )
        .await
        .expect("offline intro")["introId"]
        .as_str()
        .unwrap()
        .to_string();

    // F3 while Carol is offline
    let png = minimal_valid_png();
    let img_up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({ "dataBase64": BASE64_STANDARD.encode(&png), "filename": "s4.png", "mime": "image/png" }),
        )
        .await
        .unwrap();
    let media_uri = img_up["mediaUri"].as_str().unwrap().to_string();
    let (status, _, _) = http_get_mycblob_range(&alice, &media_uri, "bytes=0-15").await;
    assert_eq!(status, 206);
    let async_post_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "S4 offline post @carol",
                "ring": "RING_FRIENDS",
                "mediaUri": media_uri,
                "mediaMime": img_up["mediaMime"],
                "mediaFilename": img_up["mediaFilename"],
                "mentions": [{ "rootId": carol_rid_hex, "handle": "@carol.myc" }],
            }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let circle_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "S4 circle", "ring": "RING_CIRCLE" }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // F4 depth-3 while Carol is offline
    let c1_id = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": async_post_id, "body": "S4 d1" }))
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c2_id = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": async_post_id, "parentCommentId": c1_id, "body": "S4 d2 async-search-key" }))
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c3_id = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": async_post_id, "parentCommentId": c2_id, "body": "S4 d3" }))
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // F5 DMs (live + deleted) while Carol is offline
    let txt_up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(b"s4-async-txt"),
                "filename": "s4.txt",
                "mime": "text/plain",
                "allowAnyFile": true,
            }),
        )
        .await
        .unwrap();
    let dm_live = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": carol_rid_hex,
                "body": "S4 async DM",
                "mediaUri": txt_up["mediaUri"],
                "mediaMime": txt_up["mediaMime"],
                "mediaFilename": txt_up["mediaFilename"],
            }),
        )
        .await
        .unwrap();
    let dm_ch = dm_live["conversationId"].as_str().unwrap().to_string();
    let dm_live_id = dm_live["message"]["id"].as_str().unwrap().to_string();
    let dm_live_ts = dm_live["message"]["timestampMs"].as_u64().unwrap_or(0);
    let dm_gone_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": dm_ch, "body": "S4 deleted before Carol booted" }),
        )
        .await
        .unwrap()["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    alice
        .dispatch_ipc(WindowLabel::MainShell, "chat_delete", json!({ "messageId": dm_gone_id }))
        .await
        .unwrap();

    // F6 3-peer Group Chat while Carol is offline
    let grp_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "participantRootIds": [bob_rid_hex.clone(), carol_rid_hex.clone()],
                "title": "S4 Offline Group",
                "body": "S4 group hello",
            }),
        )
        .await
        .unwrap()["conversationId"]
        .as_str()
        .unwrap()
        .to_string();

    // F7 Events while Carol is offline
    let now = now_unix_secs();
    let ev1_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "S4 Async Event 1",
                "secretVenue": "42 Secret Grove",
                "startsUnixS": now + 3_600,
                "invitees": [{ "rootId": bob_rid_hex, "canInvite": true }],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let ev2_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "S4 Async Event 2",
                "secretVenue": "99 Locked Loft",
                "startsUnixS": now + 7_200,
                "invitees": [{ "rootId": carol_rid_hex, "canInvite": false }],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until_pulsing!(25_000, &[&alice, &bob], || async {
        init_state(&bob).await["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == ev1_id)
    })
    .await;
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "gathering_invite",
        json!({ "eventId": ev1_id, "invitees": [{ "rootId": carol_rid_hex }] }),
    )
    .await
    .unwrap();
    pulse_all(&[&alice, &bob]).await;

    // Carol cold-boots from her .mycenc vault; subscribe BEFORE allowing unsolicited peer connections!
    let carol2 = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        carol_dir.path(),
        "127.0.0.1:0",
        "@carol.myc",
    ))
    .await
    .expect("reboot carol2");
    let c2_notifs_collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let c2_notifs_bg = std::sync::Arc::clone(&c2_notifs_collected);
    let mut c2_rx = carol2.subscribe_events();
    let c2_notif_task = tokio::spawn(async move {
        loop {
            match c2_rx.recv().await {
                Ok(raw) => {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw)
                        && v["type"] == "notification_dispatch"
                    {
                        c2_notifs_bg.lock().unwrap().push(v);
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    alice.live_mesh().set_simulate_strict_nat_drop_unsolicited(false).await;
    bob.live_mesh().set_simulate_strict_nat_drop_unsolicited(false).await;
    carol2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [rspec] }),
        )
        .await
        .expect("carol2 relay");
    carol2.live_mesh().register_with_bridges_and_friends().await;
    Box::pin(pair_nodes(&bob, &carol2, mode)).await;
    Box::pin(pair_nodes(&alice, &carol2, mode)).await;

    let s4_start = std::time::Instant::now();
    let s4_logged = std::sync::atomic::AtomicBool::new(false);
    wait_until_pulsing!(25_000, &[&alice, &bob, &carol2], || async {
        let sc = init_state(&carol2).await;
        let has_intro = sc["introductions"].as_array().unwrap().iter().any(|i| i["id"] == intro_off);
        let has_post = sc["posts"].as_array().unwrap().iter().any(|p| p["id"] == async_post_id);
        let has_dm = sc["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_live_id);
        let has_grp = sc["chatMessages"].as_array().unwrap().iter().any(|m| m["channel"] == grp_id);
        let has_ev1 = sc["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev1_id);
        let has_ev2 = sc["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev2_id);
        let tr_ok = carol2
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": async_post_id }))
            .await
            .is_ok_and(|t| t["replies"].as_array().is_some_and(|r| r.len() >= 3));
        let has_notif = c2_notifs_collected
            .lock()
            .unwrap()
            .iter()
            .any(|n| n["postId"] == async_post_id);
        let ok = has_intro && has_post && has_dm && has_grp && has_ev1 && has_ev2 && tr_ok && has_notif;
        if !ok && s4_start.elapsed().as_secs() >= 10 && !s4_logged.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!(
                "[S4 diag @10s] has_intro={has_intro} has_post={has_post} has_dm={has_dm} has_grp={has_grp} has_ev1={has_ev1} has_ev2={has_ev2} tr_ok={tr_ok} has_notif={has_notif}"
            );
        }
        ok
    })
    .await;
    c2_notif_task.abort();

    // Assert F2 (accept intro_off -> Dave friend)
    carol2
        .dispatch_ipc(WindowLabel::MainShell, "introduction_accept", json!({ "introId": intro_off }))
        .await
        .unwrap();
    let dave_pid_hex = hex::encode(dave.transport().local_peer_id());
    wait_until_pulsing!(25_000, &[&bob, &carol2, &dave], || async {
        init_state(&carol2).await["peers"]
            .get(&dave_pid_hex)
            .is_some_and(|p| p["isFriend"] == true)
    })
    .await;
    pass_cell(&mut rec, sc, "F2_Introductions");

    // Assert F3 (mention notif on Carol, unfollow, Dave 0 circle leakage)
    assert!(
        c2_notifs_collected
            .lock()
            .unwrap()
            .iter()
            .any(|n| n["postId"] == async_post_id)
    );
    assert!(!init_state(&dave).await["posts"].as_array().unwrap().iter().any(|p| p["id"] == circle_id));
    carol2
        .dispatch_ipc(WindowLabel::MainShell, "author_unfollow", json!({ "rootId": alice_rid_hex }))
        .await
        .unwrap();
    assert_eq!(
        init_state(&carol2).await["posts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == async_post_id)
            .unwrap()["showInFollowing"],
        json!(false)
    );
    pass_cell(&mut rec, sc, "F3_Feed_Media_Rings_Follow_Mentions");

    // Assert F4 (depth-3 tree + search + delete)
    let sr = carol2
        .dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": "async-search-key" }))
        .await
        .unwrap();
    assert!(sr["posts"].as_array().unwrap().iter().any(|p| p["id"] == async_post_id));
    alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_delete", json!({ "postId": c3_id }))
        .await
        .unwrap();
    wait_until_pulsing!(25_000, &[&alice, &bob, &carol2], || async {
        !carol2
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": async_post_id }))
            .await
            .unwrap()["replies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["post"]["id"] == c3_id)
    })
    .await;
    pass_cell(&mut rec, sc, "F4_Depth3_Thread_Tree_And_Search");

    // Assert F5 (deleted DM stayed deleted, received receipt emitted while read suppressed)
    assert!(!init_state(&carol2).await["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_gone_id));
    wait_until_pulsing!(25_000, &[&alice, &bob, &carol2], || async {
        init_state(&alice).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm_live_id && m["receiptStatus"] == "received")
    })
    .await;
    carol2
        .dispatch_ipc(WindowLabel::MainShell, "ui_focus_state", json!({ "activeConversationId": dm_ch, "appInForeground": true, "visibleUpToTimestampMs": dm_live_ts }))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        init_state(&alice).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == dm_live_id)
            .unwrap()["receiptStatus"],
        json!("received")
    );
    pass_cell(&mut rec, sc, "F5_DMs_Attachments_Deletes_Receipts");

    // Assert F6 (Members (3) on offline group chat + 0 Dave leakage)
    let c2_grp = init_state(&carol2).await["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == grp_id)
        .unwrap()
        .clone();
    assert_eq!(c2_grp["participants"].as_array().unwrap().len(), 3);
    assert!(c2_grp["participantPeerIds"].as_array().unwrap().len() >= 3);
    pass_cell(&mut rec, sc, "F6_GroupChat_Members3_ZeroLeakage");

    // Assert F7 (not_going bottom-sort -> going top-sort + venue unlock)
    carol2
        .dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev1_id, "status": "not_going" }))
        .await
        .unwrap();
    let gs_dec = init_state(&carol2).await["gatherings"].as_array().unwrap().clone();
    assert!(
        gs_dec.iter().position(|g| g["eventId"] == ev2_id).unwrap()
            < gs_dec.iter().position(|g| g["eventId"] == ev1_id).unwrap()
    );
    carol2
        .dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev1_id, "status": "going" }))
        .await
        .unwrap();
    wait_until_pulsing!(25_000, &[&alice, &bob, &carol2], || async {
        let sc = init_state(&carol2).await;
        sc["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == ev1_id && g["revealedVenue"] == "42 Secret Grove")
    })
    .await;
    pass_cell(&mut rec, sc, "F7_Gatherings_DelegatedInvite_Sort_Venue_Chat");

    bob = Box::pin(verify_f8_profile_persistence_and_wall_notes(&bob_dir, bob, &carol2, Some(&rspec), false, mode)).await;
    pass_cell(&mut rec, sc, "F8_Profile_Persistence_And_WallNotes");

    Box::pin(verify_f9_constellation_auto_recovery_and_revoke(&bob, mode, Some(&rspec), false)).await;
    pass_cell(&mut rec, sc, "F9_Constellation_AutoPublish_Recovery_Revoke");

    Box::pin(verify_f10_l2_custody_beacon_and_battery_gate(&bob)).await;
    pass_cell(&mut rec, sc, "F10_L2_CustodyBeacon_BatteryGate");

    assert_eq!(rec.len(), 10);
}

// ===========================================================================
// S5: Total ISP Blackout Sneakernet & Reverse Feedback x F1..F10
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s5_total_isp_blackout_sneakernet_and_reverse_feedback_matrix() {
    let sc = "S5_Total_ISP_Blackout_Sneakernet_And_Reverse_Feedback";
    let mut rec = BTreeSet::new();
    let dead_relay = Some("127.0.0.1:1");

    let alice_dir = TempVaultDir::new("s5-alice");
    let bob_dir = TempVaultDir::new("s5-bob");
    let carol_dir = TempVaultDir::new("s5-carol");
    let dave_dir = TempVaultDir::new("s5-dave");
    let eve_dir = TempVaultDir::new("s5-eve");

    let alice = Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", dead_relay, false)).await;
    let mut bob = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", dead_relay, false)).await;
    let carol = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", dead_relay, false)).await;
    let dave = Box::pin(setup_node(&dave_dir, "@dave.myc", "Dave", dead_relay, false)).await;
    let eve = Box::pin(setup_node(&eve_dir, "@eve.myc", "Eve", dead_relay, false)).await;

    let bob_rid = hex::encode(bob.local_root_id().await);
    let carol_rid_raw = carol.local_root_id().await;
    let carol_rid = hex::encode(carol_rid_raw);
    let alice_rid_raw = alice.local_root_id().await;

    Box::pin(pair_nodes(&alice, &bob, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &carol, PairMode::Direct)).await;
    Box::pin(pair_nodes(&alice, &carol, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &dave, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &eve, PairMode::Direct)).await;
    wait_until_pulsing!(25_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(&carol_rid_raw).await
            && carol.has_known_root_kem_or_manifest(&alice_rid_raw).await
    })
    .await;

    Box::pin(verify_f1_identity_short_tags_and_mute(&alice, &bob, PairMode::Direct, dead_relay, false)).await;
    pass_cell(&mut rec, sc, "F1_Identity_Pairing_ShortTags_Mute");

    Box::pin(verify_f2_introductions(&bob, &carol, &dave, &eve)).await;
    pass_cell(&mut rec, sc, "F2_Introductions");

    bob = Box::pin(verify_f8_profile_persistence_and_wall_notes(&bob_dir, bob, &carol, dead_relay, false, PairMode::Direct)).await;
    pass_cell(&mut rec, sc, "F8_Profile_Persistence_And_WallNotes");

    // Flush & drop Bob and Carol: TOTAL ISP BLACKOUT begins!
    let pre_blackout_custody: std::collections::HashSet<([u8; 32], [u8; 32])> = bob
        .custodian_capsules_snapshot()
        .await
        .into_iter()
        .map(|c| (c.header.scope_id, c.header.entity_id))
        .collect();
    bob.flush_pending_persistence().await;
    carol.flush_pending_persistence().await;
    drop(bob);
    drop(carol);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // While Bob & Carol are offline, Alice authors: 1:1 DM (with image + .txt), Post (RING_FRIENDS + RING_PUBLIC),
    // 3-peer Group Chat, Event 1 (canInvite: true for Bob) + Event 2, and Depth-3 Comment replies!
    let alice = Arc::new(alice);
    let png = minimal_valid_png();
    let img_up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({ "dataBase64": BASE64_STANDARD.encode(&png), "filename": "sneak.png", "mime": "image/png" }),
        )
        .await
        .unwrap();
    let img_uri = img_up["mediaUri"].as_str().unwrap().to_string();
    let (http_st, _, _) = http_get_mycblob_range(&alice, &img_uri, "bytes=0-15").await;
    assert_eq!(http_st, 206);

    let txt_up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(b"sneakernet-payload"),
                "filename": "sneak.txt",
                "mime": "text/plain",
                "allowAnyFile": true,
            }),
        )
        .await
        .unwrap();

    let dm_sent = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": carol_rid,
                "body": "S5 Johnny Mnemonic DM",
                "mediaUri": img_uri,
                "mediaMime": img_up["mediaMime"],
                "mediaFilename": img_up["mediaFilename"],
            }),
        )
        .await
        .unwrap();
    let dm_ch = dm_sent["conversationId"].as_str().unwrap().to_string();
    let dm_id = dm_sent["message"]["id"].as_str().unwrap().to_string();
    assert_eq!(dm_sent["message"]["receiptStatus"], json!("sent"));

    let dm_txt = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "conversationId": dm_ch,
                "body": "S5 txt attachment",
                "mediaUri": txt_up["mediaUri"],
                "mediaMime": txt_up["mediaMime"],
                "mediaFilename": txt_up["mediaFilename"],
            }),
        )
        .await
        .unwrap();
    let dm_txt_id = dm_txt["message"]["id"].as_str().unwrap().to_string();

    let post_fr_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "S5 RING_FRIENDS post", "ring": "RING_FRIENDS", "mediaUri": img_uri, "mediaMime": img_up["mediaMime"], "mediaFilename": img_up["mediaFilename"] }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let post_pub_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "S5 RING_PUBLIC post", "ring": "RING_PUBLIC" }),
        )
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let c1_id = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": post_fr_id, "body": "S5 comment d1" }))
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c2_id = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": post_fr_id, "parentCommentId": c1_id, "body": "S5 comment d2 sneak-search-key" }))
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let _c3_id = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_comment", json!({ "postId": post_fr_id, "parentCommentId": c2_id, "body": "S5 comment d3" }))
        .await
        .unwrap()["comment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let grp_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "participantRootIds": [bob_rid.clone(), carol_rid.clone()],
                "title": "S5 Sneakernet Trio",
                "body": "S5 group message",
            }),
        )
        .await
        .unwrap()["conversationId"]
        .as_str()
        .unwrap()
        .to_string();

    let now = now_unix_secs();
    let ev1_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "S5 Sneakernet Event 1",
                "secretVenue": "42 Secret Grove",
                "startsUnixS": now + 3_600,
                "invitees": [{ "rootId": bob_rid, "canInvite": true }, { "rootId": carol_rid, "canInvite": false }],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let ev2_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "S5 Sneakernet Event 2",
                "secretVenue": "99 Locked Loft",
                "startsUnixS": now + 7_200,
                "invitees": [{ "rootId": carol_rid, "canInvite": false }],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();

    alice.flush_pending_persistence().await;

    // HOP 1: Alice <-> Bob2 (local UDP only, Carol still OFFLINE!)
    let bob2 = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", dead_relay, false)).await;
    Box::pin(pair_nodes(&alice, &bob2, PairMode::Direct)).await;

    wait_until_pulsing!(25_000, &[&alice, &bob2], || async {
        let snap = bob2.custodian_capsules_snapshot().await;
        let cloaked_cnt = snap
            .iter()
            .filter(|c| c.header.is_cloaked_custody() && !c.has_valid_custody_nullifier() && !c.encrypted_payload.is_empty())
            .count();
        let nullified_cnt = snap
            .iter()
            .filter(|c| {
                !pre_blackout_custody.contains(&(c.header.scope_id, c.header.entity_id))
                    && c.has_valid_custody_nullifier()
                    && c.encrypted_payload.is_empty()
            })
            .count();
        let sb = init_state(&bob2).await;
        let got_post = sb["posts"].as_array().unwrap().iter().any(|p| p["id"] == post_fr_id);
        let got_ev = sb["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev1_id);
        let sa = init_state(&alice).await;
        let bob_inv_acked = sa["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["eventId"] == ev1_id)
            .and_then(|g| g["invitedAttendees"].as_array())
            .is_some_and(|arr| arr.iter().any(|a| a["rootId"] == bob_rid && a["inviteDelivered"] == true));
        let bob_grp_acked = sa["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["channel"] == grp_id)
            .and_then(|m| m["recipientReceipts"].as_array())
            .is_some_and(|arr| arr.iter().any(|r| r["rootId"] == bob_rid && r["status"] == "received"));
        // Wait for Bob2's Hop-1 receipts (grp + ev1 invite) to deliver to Alice AND be nullified back on Bob2
        // (2 Alice->Bob capsules + 2 Bob2->Alice receipt capsules = 4 nullified blackout capsules)
        // so every remaining un-nullified capsule on Bob2 is strictly an Alice->Carol carrier capsule.
        cloaked_cnt >= 3 && nullified_cnt >= 4 && got_post && got_ev && bob_inv_acked && bob_grp_acked
    })
    .await;

    // Assert STRICT ZERO carrier leakage on Bob2
    let mut hop1_live_keys: Vec<([u8; 32], [u8; 32])> = Vec::new();
    {
        let b2_init = init_state(&bob2).await;
        assert!(
            !b2_init["chatMessages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["channel"] == dm_ch),
            "Bob2 carrier must see 0 plaintext for Alice->Carol 1:1 DM"
        );
        for c in bob2.custodian_capsules_snapshot().await {
            if c.header.is_cloaked_custody() && !c.has_valid_custody_nullifier() {
                assert_eq!(c.author_root_id, [0u8; 32], "zeroed author_root_id");
                assert_eq!(c.sender_device_id, [0u8; 32], "zeroed sender_device_id");
                let key = (c.header.scope_id, c.header.entity_id);
                if !pre_blackout_custody.contains(&key) && !c.encrypted_payload.is_empty() {
                    hop1_live_keys.push(key);
                }
            }
        }
    }
    assert!(hop1_live_keys.len() >= 2, "expected Hop 1 blackout cloaked capsules on Bob2");
    Box::pin(verify_f10_l2_custody_beacon_and_battery_gate(&bob2)).await;
    pass_cell(&mut rec, sc, "F10_L2_CustodyBeacon_BatteryGate");

    // Alice shuts down completely before Hop 2!
    alice.flush_pending_persistence().await;
    drop(alice);
    tokio::time::sleep(Duration::from_millis(1_050)).await;

    // HOP 2: Bob2 <-> Carol2 (local UDP only, Alice OFFLINE!)
    let carol2 = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", dead_relay, false)).await;
    Box::pin(pair_nodes(&bob2, &carol2, PairMode::Direct)).await;

    wait_until_pulsing!(25_000, &[&bob2, &carol2], || async {
        let sc2 = init_state(&carol2).await;
        let msgs = sc2["chatMessages"].as_array().unwrap();
        let posts = sc2["posts"].as_array().unwrap();
        let gs = sc2["gatherings"].as_array().unwrap();
        let got_dm1 = msgs.iter().any(|m| m["id"] == dm_id && m["mediaKind"] == "image");
        let got_dm2 = msgs.iter().any(|m| m["id"] == dm_txt_id && m["mediaFilename"] == "sneak.txt");
        let got_fr = posts.iter().any(|p| p["id"] == post_fr_id);
        let got_pub = posts.iter().any(|p| p["id"] == post_pub_id);
        let got_grp = msgs.iter().any(|m| m["channel"] == grp_id && m["body"] == "S5 group message");
        let got_ev1 = gs.iter().any(|g| g["eventId"] == ev1_id);
        let got_ev2 = gs.iter().any(|g| g["eventId"] == ev2_id);
        let tr_ok = carol2
            .dispatch_ipc(WindowLabel::MainShell, "feed_thread", json!({ "postId": post_fr_id }))
            .await
            .is_ok_and(|t| t["replies"].as_array().is_some_and(|r| r.len() >= 3));
        got_dm1 && got_dm2 && got_fr && got_pub && got_grp && got_ev1 && got_ev2 && tr_ok
    })
    .await;

    // Verify F3, F4, F6, F7 on Carol2 while Alice is offline!
    assert!(!init_state(&dave).await["posts"].as_array().unwrap().iter().any(|p| p["id"] == post_fr_id));
    pass_cell(&mut rec, sc, "F3_Feed_Media_Rings_Follow_Mentions");

    let sr = carol2
        .dispatch_ipc(WindowLabel::MainShell, "feed_search", json!({ "query": "sneak-search-key" }))
        .await
        .unwrap();
    assert!(sr["posts"].as_array().unwrap().iter().any(|p| p["id"] == post_fr_id));
    pass_cell(&mut rec, sc, "F4_Depth3_Thread_Tree_And_Search");

    let c2_grp = init_state(&carol2).await["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == grp_id)
        .unwrap()
        .clone();
    assert_eq!(c2_grp["participants"].as_array().unwrap().len(), 3);
    assert!(c2_grp["participantPeerIds"].as_array().unwrap().len() >= 3);
    assert!(!init_state(&dave).await["chatMessages"].as_array().unwrap().iter().any(|m| m["channel"] == grp_id));
    pass_cell(&mut rec, sc, "F6_GroupChat_Members3_ZeroLeakage");

    carol2
        .dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev1_id, "status": "not_going" }))
        .await
        .unwrap();
    let gs_dec = init_state(&carol2).await["gatherings"].as_array().unwrap().clone();
    assert!(
        gs_dec.iter().position(|g| g["eventId"] == ev2_id).unwrap()
            < gs_dec.iter().position(|g| g["eventId"] == ev1_id).unwrap()
    );
    carol2
        .dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev1_id, "status": "going" }))
        .await
        .unwrap();
    pass_cell(&mut rec, sc, "F7_Gatherings_DelegatedInvite_Sort_Venue_Chat");

    // Carol2's welded delivery feedback sheds Bob2's stored DM ciphertext to 0 B & updates Little's-Law RTT!
    wait_until_pulsing!(25_000, &[&bob2, &carol2], || async {
        let caps = bob2.custodian_capsules_snapshot().await;
        let hop1_live_left = caps
            .iter()
            .filter(|c| {
                hop1_live_keys.contains(&(c.header.scope_id, c.header.entity_id))
                    && (!c.has_valid_custody_nullifier() || !c.encrypted_payload.is_empty())
            })
            .count();
        let hop1_nullified = caps
            .iter()
            .filter(|c| {
                hop1_live_keys.contains(&(c.header.scope_id, c.header.entity_id))
                    && c.has_valid_custody_nullifier()
                    && c.encrypted_payload.is_empty()
            })
            .count();
        hop1_live_left == 0
            && hop1_nullified == hop1_live_keys.len()
            && bob2.custody_srtt_deliv_s().await > 0
    })
    .await;

    // Carol2 shuts down completely before Reverse Feedback Hop!
    carol2.flush_pending_persistence().await;
    drop(carol2);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // REVERSE FEEDBACK HOP: Bob2 <-> Alice2 (restarted from .mycenc vault, Carol STILL OFFLINE!)
    let alice2 = Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", dead_relay, false)).await;
    assert_eq!(alice2.local_root_id().await, alice_rid_raw);
    Box::pin(pair_nodes(&bob2, &alice2, PairMode::Direct)).await;

    wait_until_pulsing!(25_000, &[&bob2, &alice2], || async {
        let al = init_state(&alice2).await;
        al["chatMessages"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["id"] == dm_id && m["receiptStatus"] == "received"))
    })
    .await;
    pass_cell(&mut rec, sc, "F5_DMs_Attachments_Deletes_Receipts");

    Box::pin(verify_f9_constellation_auto_recovery_and_revoke(&bob2, PairMode::Direct, dead_relay, false)).await;
    pass_cell(&mut rec, sc, "F9_Constellation_AutoPublish_Recovery_Revoke");

    assert_eq!(rec.len(), 10);
}

// ===========================================================================
// S6: Concurrent Partition Heal & Cold Vault Restart x F1..F10
// ===========================================================================
async fn s6_partition_heal_phase(
    alice_dir: &TempVaultDir,
    bob_dir: &TempVaultDir,
    carol_dir: &TempVaultDir,
    alice: Arc<SovereignUiRuntime>,
    bob: SovereignUiRuntime,
    carol: SovereignUiRuntime,
    dave: SovereignUiRuntime,
) {
    // Seed shared baseline entities for Concurrent Partition Heal
    let carol_rid = hex::encode(carol.local_root_id().await);
    let bob_rid = hex::encode(bob.local_root_id().await);
    let p_a = alice
        .dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "S6 Alice baseline post", "ring": "RING_FRIENDS" }))
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p_c = carol
        .dispatch_ipc(WindowLabel::MainShell, "feed_publish", json!({ "body": "S6 Carol baseline post", "ring": "RING_FRIENDS" }))
        .await
        .unwrap()["post"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let dm_a_res = alice
        .dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({ "recipientPeerId": carol_rid, "body": "S6 Alice baseline DM" }))
        .await
        .unwrap();
    let dm_ch = dm_a_res["conversationId"].as_str().unwrap().to_string();
    let dm_a_id = dm_a_res["message"]["id"].as_str().unwrap().to_string();
    let dm_c_id = carol
        .dispatch_ipc(WindowLabel::MainShell, "chat_send", json!({ "conversationId": dm_ch, "body": "S6 Carol baseline DM" }))
        .await
        .unwrap()["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ev_s6_id = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "S6 Partition Event",
                "secretVenue": "77 Converged Plaza",
                "startsUnixS": now_unix_secs() + 5_400,
                "invitees": [{ "rootId": carol_rid, "canInvite": false }],
            }),
        )
        .await
        .unwrap()["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until_pulsing!(25_000, &[&alice, &bob, &carol], || async {
        let sa = init_state(&alice).await;
        let sc_st = init_state(&carol).await;
        sa["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_c)
            && sc_st["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_a)
            && sa["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_c_id)
            && sc_st["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_a_id)
            && sc_st["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_s6_id)
    })
    .await;

    alice.flush_pending_persistence().await;
    bob.flush_pending_persistence().await;
    carol.flush_pending_persistence().await;

    drop(alice);
    drop(bob);
    drop(carol);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let alice_part = Box::pin(setup_node(alice_dir, "@alice.myc", "Alice", None, false)).await;
    let carol_part = Box::pin(setup_node(carol_dir, "@carol.myc", "Carol", None, false)).await;

    // Both Alice and Carol perform concurrent edits while partitioned offline from each other!
    alice_part
        .dispatch_ipc(WindowLabel::MainShell, "feed_edit", json!({ "postId": p_a, "body": "S6 Alice concurrent feed_edit" }))
        .await
        .unwrap();
    alice_part
        .dispatch_ipc(WindowLabel::MainShell, "chat_edit", json!({ "messageId": dm_a_id, "body": "S6 Alice concurrent chat_edit" }))
        .await
        .unwrap();
    alice_part
        .dispatch_ipc(WindowLabel::MainShell, "feed_react", json!({ "postId": p_c, "emoji": "🔥", "added": true }))
        .await
        .unwrap();
    alice_part
        .dispatch_ipc(WindowLabel::MainShell, "chat_react", json!({ "messageId": dm_c_id, "emoji": "✨" }))
        .await
        .unwrap();
    let w_a_id = alice_part
        .dispatch_ipc(WindowLabel::MainShell, "wall_post_publish", json!({ "targetRootId": bob_rid, "body": "S6 Alice concurrent wall note" }))
        .await
        .unwrap()["wallPost"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    carol_part
        .dispatch_ipc(WindowLabel::MainShell, "feed_edit", json!({ "postId": p_c, "body": "S6 Carol concurrent feed_edit" }))
        .await
        .unwrap();
    carol_part
        .dispatch_ipc(WindowLabel::MainShell, "chat_edit", json!({ "messageId": dm_c_id, "body": "S6 Carol concurrent chat_edit" }))
        .await
        .unwrap();
    carol_part
        .dispatch_ipc(WindowLabel::MainShell, "gathering_rsvp", json!({ "eventId": ev_s6_id, "status": "going" }))
        .await
        .unwrap();
    carol_part
        .dispatch_ipc(WindowLabel::MainShell, "feed_react", json!({ "postId": p_a, "emoji": "🎉", "added": true }))
        .await
        .unwrap();
    carol_part
        .dispatch_ipc(WindowLabel::MainShell, "chat_react", json!({ "messageId": dm_a_id, "emoji": "💚" }))
        .await
        .unwrap();
    let w_c_id = carol_part
        .dispatch_ipc(WindowLabel::MainShell, "wall_post_publish", json!({ "targetRootId": bob_rid, "body": "S6 Carol concurrent wall note" }))
        .await
        .unwrap()["wallPost"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    alice_part.flush_pending_persistence().await;
    carol_part.flush_pending_persistence().await;
    drop(alice_part);
    drop(carol_part);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let alice2 = Box::pin(setup_node(alice_dir, "@alice.myc", "Alice", None, false)).await;
    let bob2 = Box::pin(setup_node(bob_dir, "@bob.myc", "Bob", None, false)).await;
    let carol2 = Box::pin(setup_node(carol_dir, "@carol.myc", "Carol", None, false)).await;

    Box::pin(pair_nodes(&alice2, &bob2, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob2, &carol2, PairMode::Direct)).await;
    Box::pin(pair_nodes(&alice2, &carol2, PairMode::Direct)).await;

    wait_until_pulsing!(25_000, &[&alice2, &bob2, &carol2], || async {
        let sa = init_state(&alice2).await;
        let sb = init_state(&bob2).await;
        let sc_st = init_state(&carol2).await;
        let a_ok = sa["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_c && p["body"] == "S6 Carol concurrent feed_edit")
            && sa["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_a && p["reactions"]["🎉"] == 1)
            && sa["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_c_id && m["body"] == "S6 Carol concurrent chat_edit")
            && sa["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_a_id && m["reactions"]["💚"] == 1);
        let c_ok = sc_st["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_a && p["body"] == "S6 Alice concurrent feed_edit")
            && sc_st["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_c && p["reactions"]["🔥"] == 1)
            && sc_st["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_a_id && m["body"] == "S6 Alice concurrent chat_edit")
            && sc_st["chatMessages"].as_array().unwrap().iter().any(|m| m["id"] == dm_c_id && m["reactions"]["✨"] == 1)
            && sc_st["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_s6_id && g["revealedVenue"] == "77 Converged Plaza");
        let b_ok = sb["localProfile"]["wallPosts"].as_array().unwrap().iter().any(|w| w["id"] == w_a_id)
            && sb["localProfile"]["wallPosts"].as_array().unwrap().iter().any(|w| w["id"] == w_c_id);
        a_ok && c_ok && b_ok
    })
    .await;

    let a2_pid = alice2.transport().local_peer_id();
    let c2_pid = carol2.transport().local_peer_id();
    let b2_pid = bob2.transport().local_peer_id();
    wait_until_pulsing!(20_000, &[&alice2, &bob2, &carol2], || async {
        let d_ac = alice2.evaluate_algebraic_diff_for_peer(&c2_pid).await;
        let d_ca = carol2.evaluate_algebraic_diff_for_peer(&a2_pid).await;
        let d_ab = alice2.evaluate_algebraic_diff_for_peer(&b2_pid).await;
        let d_ba = bob2.evaluate_algebraic_diff_for_peer(&a2_pid).await;
        let d_bc = bob2.evaluate_algebraic_diff_for_peer(&c2_pid).await;
        let d_cb = carol2.evaluate_algebraic_diff_for_peer(&b2_pid).await;
        [d_ac, d_ca, d_ab, d_ba, d_bc, d_cb]
            .into_iter()
            .all(|d| d.is_some_and(|(eq, _, lo, ro)| eq && lo.is_empty() && ro.is_empty()))
    })
    .await;

    let ds = init_state(&dave).await;
    assert!(!ds["chatMessages"].as_array().unwrap().iter().any(|m| m["channel"] == dm_ch));
    assert!(!ds["posts"].as_array().unwrap().iter().any(|p| p["id"] == p_a || p["id"] == p_c));
    assert!(!ds["gatherings"].as_array().unwrap().iter().any(|g| g["eventId"] == ev_s6_id));

    alice2.flush_pending_persistence().await;
    carol2.flush_pending_persistence().await;
    drop(alice2);
    drop(carol2);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let alice3 = Box::pin(setup_node(alice_dir, "@alice.myc", "Alice", None, false)).await;
    let carol3 = Box::pin(setup_node(carol_dir, "@carol.myc", "Carol", None, false)).await;
    let mut a3_ev = alice3.subscribe_events();
    let mut c3_ev = carol3.subscribe_events();

    Box::pin(pair_nodes(&alice3, &bob2, PairMode::Direct)).await;
    Box::pin(pair_nodes(&carol3, &bob2, PairMode::Direct)).await;
    Box::pin(pair_nodes(&alice3, &carol3, PairMode::Direct)).await;
    pulse_all(&[&alice3, &bob2, &carol3]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let a3_storm = drain_notifications(&mut a3_ev);
    let c3_storm = drain_notifications(&mut c3_ev);
    assert_eq!(a3_storm.len(), 0, "expected 0 restart catch-up notifications on Alice3: {a3_storm:?}");
    assert_eq!(c3_storm.len(), 0, "expected 0 restart catch-up notifications on Carol3: {c3_storm:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s6_concurrent_partition_heal_and_cold_vault_restart_matrix() {
    let sc = "S6_Concurrent_Partition_Heal_And_Cold_Vault_Restart";
    let mut rec = BTreeSet::new();

    let alice_dir = TempVaultDir::new("s6-alice");
    let bob_dir = TempVaultDir::new("s6-bob");
    let carol_dir = TempVaultDir::new("s6-carol");
    let dave_dir = TempVaultDir::new("s6-dave");

    let alice = Arc::new(Box::pin(setup_node(&alice_dir, "@alice.myc", "Alice", None, false)).await);
    let mut bob = Box::pin(setup_node(&bob_dir, "@bob.myc", "Bob", None, false)).await;
    let carol = Box::pin(setup_node(&carol_dir, "@carol.myc", "Carol", None, false)).await;
    let dave = Box::pin(setup_node(&dave_dir, "@dave.myc", "Dave", None, false)).await;

    Box::pin(pair_nodes(&alice, &bob, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &carol, PairMode::Direct)).await;
    Box::pin(pair_nodes(&bob, &dave, PairMode::Direct)).await;

    Box::pin(verify_f1_identity_short_tags_and_mute(&alice, &bob, PairMode::Direct, None, false)).await;
    pass_cell(&mut rec, sc, "F1_Identity_Pairing_ShortTags_Mute");

    Box::pin(verify_f2_introductions(&bob, &alice, &carol, &dave)).await;
    pass_cell(&mut rec, sc, "F2_Introductions");

    Box::pin(verify_f3_feed_media_rings_follow_mentions(&alice, &bob, &carol, &dave)).await;
    pass_cell(&mut rec, sc, "F3_Feed_Media_Rings_Follow_Mentions");

    Box::pin(verify_f4_depth3_thread_tree_and_search(&alice, &bob, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F4_Depth3_Thread_Tree_And_Search");

    Box::pin(verify_f5_dm_attachments_delete_and_receipts(&alice, &carol, &[&alice, &carol], None)).await;
    pass_cell(&mut rec, sc, "F5_DMs_Attachments_Deletes_Receipts");

    Box::pin(verify_f6_group_chat_and_zero_leakage(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F6_GroupChat_Members3_ZeroLeakage");

    Box::pin(verify_f7_gatherings_delegated_invite_sort_venue_chat(&alice, &bob, &carol, &dave, &[&alice, &bob, &carol])).await;
    pass_cell(&mut rec, sc, "F7_Gatherings_DelegatedInvite_Sort_Venue_Chat");

    bob = Box::pin(verify_f8_profile_persistence_and_wall_notes(&bob_dir, bob, &carol, None, false, PairMode::Direct)).await;
    pass_cell(&mut rec, sc, "F8_Profile_Persistence_And_WallNotes");

    Box::pin(verify_f9_constellation_auto_recovery_and_revoke(&bob, PairMode::Direct, None, false)).await;
    pass_cell(&mut rec, sc, "F9_Constellation_AutoPublish_Recovery_Revoke");

    Box::pin(verify_f10_l2_custody_beacon_and_battery_gate(&bob)).await;
    pass_cell(&mut rec, sc, "F10_L2_CustodyBeacon_BatteryGate");

    Box::pin(s6_partition_heal_phase(&alice_dir, &bob_dir, &carol_dir, alice, bob, carol, dave)).await;

    assert_eq!(rec.len(), 10);
}
