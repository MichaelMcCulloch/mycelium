// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments)]
//! Wire Packet Sniffer, IEEE `.pcap` Exporter, Statistical Randomness/Leak Analyzer,
//! and CPU Profiler Workload across 6 High-Signal Mycelium Network Topologies.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_crypto::{SuiteId, substrate_for_suite};
use mycelium_data::SpacetimeCapsule;
use mycelium_ui::transport::{
    InboundMeshEvent, MeshSyncFrame, relay_auth_drop_counts, seal_whitened_wire_frame,
    unwrap_quic_mimic_datagram,
};
use mycelium_ui::net_chaos::{
    CapturedL4Proto, CapturedWirePacket, ChaosNetworkRouter, FirewallPolicy, LinkImpairment,
    NatMode, SplitMix64, VlanConfig, VlanId, write_pcap_raw_ip,
};
use mycelium_ui::{
    LiveMeshEngine, LivePairTicket, SignedDhtAuthorRecord, SovereignUiRuntime, WindowLabel,
    dht_key_for_handle,
};
use mycelium_wire::{HandshakeMode, InitiatorHandshake};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

fn default_out_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("prof_network_sniffer")
}
const RELAY_SECRET: &str = "SniffBaselineRelaySecret99";

static VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(out_dir: &Path, tag: &str) -> Self {
        let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = out_dir
            .join(".sniffer_vaults")
            .join(format!("myc-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp vault dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CliArgs {
    out_dir: PathBuf,
    loops: usize,
    skip_idle_soak: bool,
    ci_gate: bool,
}

fn parse_args() -> CliArgs {
    let mut out_dir = default_out_dir();
    let mut loops = 1usize;
    let mut skip_idle_soak = false;
    let mut ci_gate = false;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                if let Some(v) = args.get(i + 1) {
                    out_dir = PathBuf::from(v);
                    i += 2;
                    continue;
                }
            }
            "--loops" => {
                if let Some(v) = args.get(i + 1) {
                    loops = v.parse::<usize>().unwrap_or(1).max(1);
                    i += 2;
                    continue;
                }
            }
            "--skip-idle-soak" => {
                skip_idle_soak = true;
            }
            "--ci-gate" => {
                ci_gate = true;
            }
            _ => {}
        }
        i += 1;
    }

    CliArgs {
        out_dir,
        loops,
        skip_idle_soak,
        ci_gate,
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_760_000_000_000, |d| d.as_millis() as u64)
}

fn now_unix_secs() -> u64 {
    current_unix_ms() / 1000
}

fn minimal_valid_png() -> Vec<u8> {
    use flate2::{Compression, write::ZlibEncoder};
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
    enc.write_all(&[0, 42, 180, 99]).unwrap();
    chunk(b"IDAT", &enc.finish().unwrap(), &mut png);
    chunk(b"IEND", &[], &mut png);
    png
}

fn make_incompressible_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut prng = SplitMix64::new(seed ^ 0xA5A5_5A5A_1234_5678);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let word = prng.next_u64().to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&word[..take]);
    }
    out
}

fn sig_keypair_for_seed(seed_byte: u8) -> (Vec<u8>, Zeroizing<Vec<u8>>, [u8; 32]) {
    let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
    let (vk, sk) = sub03.sig_keygen(&[seed_byte; 64]).expect("sig keygen");
    let root_id = *blake3::hash(&vk).as_bytes();
    (vk, sk, root_id)
}

fn make_capsule_frame(tag: u8, author_pid: [u8; 32], payload: &[u8]) -> MeshSyncFrame {
    MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(SpacetimeCapsule::new_live(
        [tag; 32],
        [tag.wrapping_add(1); 32],
        [tag; 16],
        current_unix_ms(),
        u32::from(tag),
        false,
        author_pid,
        author_pid,
        [tag.wrapping_add(2); 32],
        payload.to_vec(),
        [tag.wrapping_add(3); 56],
    )))
}

async fn recv_capsule_payload(
    rx: &mut mpsc::UnboundedReceiver<InboundMeshEvent>,
    expected: &[u8],
    timeout_ms: u64,
    ctx: &str,
) {
    tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        while let Some(ev) = rx.recv().await {
            if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                && let MeshSyncFrame::SpacetimeCapsuleFrame(ref cap) = *frame
                && cap.encrypted_payload == expected
            {
                return;
            }
        }
        panic!("channel closed while waiting for capsule ({ctx})");
    })
    .await
    .unwrap_or_else(|_| panic!("timeout waiting for capsule ({ctx})"));
}

async fn wait_until<F, Fut>(timeout_ms: u64, context: &str, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while !pred().await {
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout_ms}ms waiting for: {context}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_until_pulsing<F, Fut>(
    timeout_ms: u64,
    context: &str,
    nodes: &[&SovereignUiRuntime],
    mut pred: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut iter = 0u64;
    while !pred().await {
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout_ms}ms waiting for: {context}"
        );
        iter += 1;
        if iter % 10 == 0 {
            for n in nodes {
                let _ = n.trigger_consensus_pulse().await;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn pulse_all(nodes: &[&SovereignUiRuntime]) {
    for n in nodes {
        let _ = n.trigger_consensus_pulse().await;
    }
}

async fn init_state(node: &SovereignUiRuntime) -> Value {
    node.dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("initial_state")
}

async fn boot_runtime_on_chaos(
    dir: &Path,
    handle: &str,
    display_name: &str,
    bio: &str,
    router: &Arc<ChaosNetworkRouter>,
    vlan: VlanId,
    vip: Ipv4Addr,
    nat_mode: NatMode,
    relay_spec: Option<&str>,
    strict_nat: bool,
) -> (SovereignUiRuntime, SocketAddr) {
    let rt = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir,
        "127.0.0.1:0",
        handle,
    ))
    .await
    .expect("boot SovereignUiRuntime");

    let vnic = router
        .attach_node(rt.live_mesh().local_addr(), vlan, vip, nat_mode, false)
        .await
        .expect("attach runtime to ChaosNetworkRouter");
    rt.live_mesh().set_external_local_ips(vec![vnic.ip()]).await;

    let relay_addrs = relay_spec.map(|s| vec![s]).unwrap_or_default();
    rt.dispatch_ipc(
        WindowLabel::MainShell,
        "mesh_update_endpoints",
        json!({ "relayAddrs": relay_addrs }),
    )
    .await
    .expect("mesh_update_endpoints");

    if strict_nat {
        rt.live_mesh()
            .set_simulate_strict_nat_drop_unsolicited(true)
            .await;
    }
    if relay_spec.is_some() {
        rt.live_mesh().register_with_bridges_and_friends().await;
    }
    rt.dispatch_ipc(
        WindowLabel::MainShell,
        "profile_update",
        json!({ "handle": handle, "displayName": display_name, "bio": bio }),
    )
    .await
    .expect("profile_update");

    (rt, vnic)
}

async fn pair_runtimes_via_chaos(
    a: &SovereignUiRuntime,
    b: &SovereignUiRuntime,
    b_vnic: SocketAddr,
    relay_spec: Option<&str>,
) {
    if relay_spec.is_some() {
        a.live_mesh().register_with_bridges_and_friends().await;
        b.live_mesh().register_with_bridges_and_friends().await;
    }
    let minted = b
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("mint pair ticket");
    let raw_uri = minted["uri"].as_str().expect("uri").to_string();
    let mut ticket = LivePairTicket::decode_uri(&raw_uri).expect("decode ticket");
    ticket.udp_addr = b_vnic.to_string();
    ticket.candidates = vec![b_vnic.to_string()];
    if let Some(rspec) = relay_spec {
        ticket.bridges = vec![rspec.to_string()];
    }
    let uri = ticket.encode_uri().expect("encode ticket");
    let a_pid = a.transport().local_peer_id();
    let b_pid = b.transport().local_peer_id();
    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    let a_rid_hex = hex::encode(a_rid);
    let b_rid_hex = hex::encode(b_rid);
    let conn = a
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": uri }),
        )
        .await
        .expect("pair_ticket_connect");
    if conn["status"] == json!("invite_sent") {
        wait_until_pulsing(8_000, "friend_invite_inbound", &[a, b], || async {
            let st = b
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .expect("b initial_state");
            st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == a_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = b
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": a_rid_hex }),
            )
            .await
            .expect("friend_invite_accept");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until_pulsing(15_000, "pair_runtimes_via_chaos", &[a, b], || async {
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
            .is_some_and(|m| m.values().any(|p| p["rootId"] == b_rid_hex && p["isFriend"] == json!(true)))
            && st_b["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == a_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;
    pulse_all(&[a, b]).await;
}

async fn bind_engine_on_chaos(
    seed_byte: u8,
    bind_addr: &str,
    handle: &str,
    router: &Arc<ChaosNetworkRouter>,
    vlan: VlanId,
    vip: Ipv4Addr,
    nat_mode: NatMode,
    is_bridge: bool,
) -> (
    Arc<LiveMeshEngine>,
    mpsc::UnboundedReceiver<InboundMeshEvent>,
    SocketAddr,
) {
    let (vk, sk, _) = sig_keypair_for_seed(seed_byte);
    let (eng, rx) = LiveMeshEngine::bind(bind_addr, [seed_byte; 32], handle.to_string(), vk, sk)
        .await
        .expect("bind LiveMeshEngine");
    let local = eng.local_addr();
    let attach_addr = match local {
        SocketAddr::V4(_) => local,
        SocketAddr::V6(v6) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v6.port()),
    };
    let vnic = router
        .attach_node(attach_addr, vlan, vip, nat_mode, is_bridge)
        .await
        .expect("attach LiveMeshEngine to ChaosNetworkRouter");
    eng.set_external_local_ips(vec![vnic.ip()]).await;
    (eng, rx, vnic)
}

async fn pair_engines_via_chaos(
    a: &Arc<LiveMeshEngine>,
    b: &Arc<LiveMeshEngine>,
    b_vnic: SocketAddr,
    relay_spec: Option<&str>,
) {
    let (mut ticket_b, _) = b.mint_pair_ticket().await.expect("mint engine ticket");
    ticket_b.udp_addr = b_vnic.to_string();
    ticket_b.candidates = vec![b_vnic.to_string()];
    if let Some(rspec) = relay_spec {
        ticket_b.bridges = vec![rspec.to_string()];
    }
    a.connect_with_ticket(&ticket_b)
        .await
        .expect("connect_with_ticket");
    let a_pid = a.local_peer_id();
    let b_pid = b.local_peer_id();
    wait_until(8_000, "pair_engines_via_chaos", || async {
        a.connected_peers().await.iter().any(|p| p.peer_id == b_pid)
            && b.connected_peers().await.iter().any(|p| p.peer_id == a_pid)
    })
    .await;
}

// ===========================================================================
// Net 1: LAN Clique + Full Social Features + Dual-Stack UdpTxRouter
// ===========================================================================

struct ConvergedNet1 {
    router: Arc<ChaosNetworkRouter>,
    _dirs: Vec<TempVaultDir>,
    nodes: Vec<SovereignUiRuntime>,
    packets: Vec<CapturedWirePacket>,
}

async fn run_net1_lan_clique(out_dir: &Path, capture_packets: bool) -> ConvergedNet1 {
    let router = ChaosNetworkRouter::new(0x1111_0001);
    router.set_sniffer_enabled(capture_packets);
    let vlan = VlanId(10);
    router.configure_vlan(
        vlan,
        VlanConfig {
            ap_client_isolation: false,
        },
    );

    let dirs = vec![
        TempVaultDir::new(out_dir, "n1-alice"),
        TempVaultDir::new(out_dir, "n1-bob"),
        TempVaultDir::new(out_dir, "n1-carol"),
        TempVaultDir::new(out_dir, "n1-dave"),
    ];

    let (alice, a_vnic) = boot_runtime_on_chaos(
        dirs[0].path(),
        "@alice.myc",
        "Alice",
        "Alice sovereign bio",
        &router,
        vlan,
        Ipv4Addr::new(127, 10, 10, 1),
        NatMode::None,
        None,
        false,
    )
    .await;
    let (bob, b_vnic) = boot_runtime_on_chaos(
        dirs[1].path(),
        "@bob.myc",
        "Bob",
        "Bob sovereign bio",
        &router,
        vlan,
        Ipv4Addr::new(127, 10, 10, 2),
        NatMode::None,
        None,
        false,
    )
    .await;
    let (carol, c_vnic) = boot_runtime_on_chaos(
        dirs[2].path(),
        "@carol.myc",
        "Carol",
        "Carol sovereign bio",
        &router,
        vlan,
        Ipv4Addr::new(127, 10, 10, 3),
        NatMode::None,
        None,
        false,
    )
    .await;
    let (dave, d_vnic) = boot_runtime_on_chaos(
        dirs[3].path(),
        "@dave.myc",
        "Dave",
        "Dave sovereign bio",
        &router,
        vlan,
        Ipv4Addr::new(127, 10, 10, 4),
        NatMode::None,
        None,
        false,
    )
    .await;

    let lan_bus = router.vlan_lan_bus(vlan);
    for rt in [&alice, &bob, &carol, &dave] {
        rt.live_mesh()
            .attach_virtual_lan_bus(Arc::clone(&lan_bus))
            .await;
    }

    // 4-node clique (all 6 edges)
    pair_runtimes_via_chaos(&alice, &bob, b_vnic, None).await;
    pair_runtimes_via_chaos(&alice, &carol, c_vnic, None).await;
    pair_runtimes_via_chaos(&alice, &dave, d_vnic, None).await;
    pair_runtimes_via_chaos(&bob, &carol, c_vnic, None).await;
    pair_runtimes_via_chaos(&bob, &dave, d_vnic, None).await;
    pair_runtimes_via_chaos(&carol, &dave, d_vnic, None).await;
    let _ = a_vnic;

    let mesh_refs = [&alice, &bob, &carol, &dave];
    alice.live_mesh().announce_presence_on_lan().await;

    // Profile handle rename + display name / bio update sync (exercises 6NF IdentityHandle projection)
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "profile_update",
            json!({
                "handle": "@alice-prof.myc",
                "displayName": "Alice Updated",
                "bio": "Updated sovereign bio on LAN"
            }),
        )
        .await
        .expect("profile update");

    // Public + Friends media posts, CAS deduplicated DM forward, reaction, quote-repost
    let png = minimal_valid_png();
    let up_img = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(&png),
                "filename": "lan_photo.png",
                "mime": "image/png",
            }),
        )
        .await
        .expect("upload net1 png");
    let img_uri = up_img["mediaUri"].as_str().unwrap().to_string();

    let pub_post = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({
                "body": "Net1 public announcement with photo",
                "ring": "RING_PUBLIC",
                "mediaUri": img_uri,
                "mediaMime": up_img["mediaMime"],
                "mediaFilename": up_img["mediaFilename"],
            }),
        )
        .await
        .expect("pub post");
    let pub_id = pub_post["post"]["id"].as_str().unwrap().to_string();

    let fr_post = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Net1 friends-only update", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("friends post");
    let fr_id = fr_post["post"]["id"].as_str().unwrap().to_string();

    // Forward the exact same CAS mediaUri via 1:1 DM to Bob (exercises CAS deduplication)
    let bob_rid_fwd = hex::encode(bob.local_root_id().await);
    let fwd_dm = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": bob_rid_fwd,
                "body": "Forwarding the LAN photo via CAS",
                "mediaUri": img_uri,
                "mediaMime": up_img["mediaMime"],
                "mediaFilename": up_img["mediaFilename"],
            }),
        )
        .await
        .expect("forward media dm");
    let fwd_dm_id = fwd_dm["message"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing(15_000, "net1 posts + forwarded media dm visible on Bob", &mesh_refs, || async {
        let sb = init_state(&bob).await;
        let posts = sb["posts"].as_array().unwrap();
        let msgs = sb["chatMessages"].as_array().unwrap();
        posts.iter().any(|p| p["id"] == pub_id)
            && posts.iter().any(|p| p["id"] == fr_id)
            && msgs.iter().any(|m| m["id"] == fwd_dm_id)
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "feed_react",
        json!({ "postId": fr_id, "emoji": "❤️" }),
    )
    .await
    .expect("feed_react");
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "feed_repost",
        json!({ "postId": pub_id, "body": "Net1 quote repost from Bob", "ring": "RING_FRIENDS" }),
    )
    .await
    .expect("feed_repost");

    // 3-member group chat + reaction + quote-reply
    let bob_rid = hex::encode(bob.local_root_id().await);
    let carol_rid = hex::encode(carol.local_root_id().await);
    let alice_rid = hex::encode(alice.local_root_id().await);
    let grp = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "participantRootIds": [bob_rid, carol_rid],
                "title": "LAN Trio",
                "body": "Hello LAN Trio",
            }),
        )
        .await
        .expect("group chat send");
    let grp_ch = grp["conversationId"].as_str().unwrap().to_string();
    let grp_msg_id = grp["message"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing(15_000, "net1 group chat delivered", &mesh_refs, || async {
        let sb = init_state(&bob).await;
        let sc = init_state(&carol).await;
        sb["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == grp_msg_id)
            && sc["chatMessages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == grp_msg_id)
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "chat_react",
        json!({ "messageId": grp_msg_id, "emoji": "👍" }),
    )
    .await
    .expect("chat_react");
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "conversationId": grp_ch,
                "replyToId": grp_msg_id,
                "body": "Carol quote reply in group",
            }),
        )
        .await
        .expect("group quote reply");

    // Gathering creation + RSVP going + Tier-1 venue unlock + event chat + delivery/read receipts
    let ev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "LAN Convergence",
                "publicAreaHint": "East Lawn",
                "secretVenue": "42 Secret Conservatory",
                "startsUnixS": now_unix_secs() + 3_600,
                "invitees": [
                    { "rootId": bob_rid, "canInvite": true },
                    { "rootId": carol_rid, "canInvite": false }
                ],
            }),
        )
        .await
        .expect("gathering_create");
    let ev_id = ev["gathering"]["eventId"].as_str().unwrap().to_string();

    wait_until_pulsing(15_000, "net1 gathering received", &mesh_refs, || async {
        init_state(&bob).await["gatherings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["eventId"] == ev_id)
            && init_state(&carol).await["gatherings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["eventId"] == ev_id)
    })
    .await;

    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "gathering_rsvp",
        json!({ "eventId": ev_id, "status": "going" }),
    )
    .await
    .expect("bob rsvp going");
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_rsvp",
            json!({ "eventId": ev_id, "status": "going" }),
        )
        .await
        .expect("carol rsvp going");

    wait_until_pulsing(15_000, "net1 venue unlocked for bob & carol", &mesh_refs, || async {
        let sb = init_state(&bob).await;
        let sc = init_state(&carol).await;
        let unlocked_b = sb["gatherings"].as_array().unwrap().iter().any(|g| {
            g["eventId"] == ev_id
                && g["venueUnlocked"] == true
                && g["revealedVenue"] == "42 Secret Conservatory"
        });
        let unlocked_c = sc["gatherings"].as_array().unwrap().iter().any(|g| {
            g["eventId"] == ev_id
                && g["venueUnlocked"] == true
                && g["revealedVenue"] == "42 Secret Conservatory"
        });
        let has_ev_conv = sb["conversations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["eventId"] == ev_id)
            && sc["conversations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["eventId"] == ev_id);
        unlocked_b && unlocked_c && has_ev_conv
    })
    .await;

    let ev_ch = init_state(&bob).await["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["eventId"] == ev_id)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ev_msg = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "conversationId": ev_ch, "eventId": ev_id, "body": "On my way to Conservatory!" }),
        )
        .await
        .expect("event chat send");
    let ev_msg_id = ev_msg["message"]["id"].as_str().unwrap().to_string();
    let ev_msg_ts = ev_msg["message"]["timestampMs"].as_u64().unwrap_or(0);

    wait_until_pulsing(15_000, "net1 event chat delivered to alice & carol", &mesh_refs, || async {
        init_state(&alice).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == ev_msg_id)
            && init_state(&carol).await["chatMessages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["id"] == ev_msg_id)
    })
    .await;

    // Trigger read receipt by focusing event conversation on Alice & Carol
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": ev_ch, "appInForeground": true, "visibleUpToTimestampMs": ev_msg_ts }),
        )
        .await
        .expect("alice focus event chat");
    carol
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": ev_ch, "appInForeground": true, "visibleUpToTimestampMs": ev_msg_ts }),
        )
        .await
        .expect("carol focus event chat");

    wait_until_pulsing(15_000, "net1 read receipt on bob", &mesh_refs, || async {
        init_state(&bob).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == ev_msg_id && m["receiptStatus"] == "read")
    })
    .await;

    // Profile wall note
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "wall_post_publish",
        json!({ "targetRootId": alice_rid, "body": "Thanks for hosting on LAN!" }),
    )
    .await
    .expect("wall_post_publish");

    wait_until_pulsing(15_000, "net1 wall note synced to alice", &mesh_refs, || async {
        init_state(&alice).await["localProfile"]["wallPosts"]
            .as_array()
            .is_some_and(|w| w.iter().any(|x| x["body"] == "Thanks for hosting on LAN!"))
    })
    .await;

    // Sub-phase: dual-stack `[::]:0` LiveMeshEngines exercising `UdpTxRouter` IPv4-mapped path
    let (ds_a, _rx_dsa, _dsa_vnic) = bind_engine_on_chaos(
        0xD1,
        "[::]:0",
        "@ds-a.myc",
        &router,
        vlan,
        Ipv4Addr::new(127, 10, 10, 21),
        NatMode::None,
        false,
    )
    .await;
    let (ds_b, mut rx_dsb, dsb_vnic) = bind_engine_on_chaos(
        0xD2,
        "[::]:0",
        "@ds-b.myc",
        &router,
        vlan,
        Ipv4Addr::new(127, 10, 10, 22),
        NatMode::None,
        false,
    )
    .await;
    pair_engines_via_chaos(&ds_a, &ds_b, dsb_vnic, None).await;
    let ds_msg = b"Dual-stack UdpTxRouter IPv6->mapped-IPv4 payload".to_vec();
    ds_a.send_frame_to(
        ds_b.local_peer_id(),
        &make_capsule_frame(0xD5, ds_a.local_peer_id(), &ds_msg),
    )
    .await
    .expect("ds_a send");
    recv_capsule_payload(&mut rx_dsb, &ds_msg, 6_000, "net1 dual-stack").await;
    drop(ds_a);
    drop(ds_b);

    let packets = router.captured_packets();
    ConvergedNet1 {
        router,
        _dirs: dirs,
        nodes: vec![alice, bob, carol, dave],
        packets,
    }
}

// ===========================================================================
// Net 2: Relay + Diode + PortRestricted/SymmetricCgnat + SomaticGate Cookie + Friend Remove
// ===========================================================================

async fn run_net2_relay_diode_nat(out_dir: &Path) -> Vec<CapturedWirePacket> {
    let router = ChaosNetworkRouter::new(0x2222_0002);
    router.set_sniffer_enabled(true);
    let (v_relay, v_a, v_b, v_q1, v_q2) =
        (VlanId(1), VlanId(10), VlanId(20), VlanId(30), VlanId(31));
    router.set_firewall_rule(v_a, v_b, FirewallPolicy::StatefulDropUnsolicited);
    router.set_firewall_rule(v_b, v_a, FirewallPolicy::StatefulDropUnsolicited);

    let (relay, _rx_r, relay_vnic) = bind_engine_on_chaos(
        0x21,
        "127.0.0.1:0",
        "@n2-relay.myc",
        &router,
        v_relay,
        Ipv4Addr::new(127, 20, 1, 1),
        NatMode::None,
        true,
    )
    .await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(RELAY_SECRET));
    let relay_spec = format!("{relay_vnic}#{RELAY_SECRET}");

    let d_a = TempVaultDir::new(out_dir, "n2-alice");
    let d_b = TempVaultDir::new(out_dir, "n2-bob");

    let (alice, _a_vnic) = boot_runtime_on_chaos(
        d_a.path(),
        "@n2-alice.myc",
        "Net2 Alice",
        "PortRestrictedCone",
        &router,
        v_a,
        Ipv4Addr::new(127, 20, 10, 2),
        NatMode::PortRestrictedCone {
            wan_ip: Ipv4Addr::new(127, 21, 10, 2),
        },
        Some(&relay_spec),
        true,
    )
    .await;
    let (bob, b_vnic) = boot_runtime_on_chaos(
        d_b.path(),
        "@n2-bob.myc",
        "Net2 Bob",
        "SymmetricCgnat",
        &router,
        v_b,
        Ipv4Addr::new(127, 20, 20, 2),
        NatMode::SymmetricCgnat {
            wan_ip: Ipv4Addr::new(127, 21, 20, 2),
        },
        Some(&relay_spec),
        true,
    )
    .await;

    alice.live_mesh().ensure_relay_registered_now().await;
    bob.live_mesh().ensure_relay_registered_now().await;

    pair_runtimes_via_chaos(&alice, &bob, b_vnic, Some(&relay_spec)).await;

    let bob_rid = hex::encode(bob.local_root_id().await);
    let dm = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": bob_rid, "body": "Relayed across PortRestrictedCone & SymmetricCgnat" }),
        )
        .await
        .expect("n2 dm");
    let dm_id = dm["message"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing(15_000, "net2 relayed DM delivered", &[&alice, &bob], || async {
        init_state(&bob).await["chatMessages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == dm_id)
    })
    .await;

    // Symmetric friend_remove dissolve + re-pair
    pulse_all(&[&alice, &bob]).await;
    let bob_pid_hex = hex::encode(bob.transport().local_peer_id());
    let alice_pid_hex = hex::encode(alice.transport().local_peer_id());
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_remove",
            json!({ "peerId": bob_pid_hex }),
        )
        .await
        .expect("friend_remove bob");

    wait_until_pulsing(25_000, "net2 symmetric dissolve", &[&alice, &bob], || async {
        init_state(&bob).await["peers"].get(&alice_pid_hex).is_none()
    })
    .await;

    pair_runtimes_via_chaos(&alice, &bob, b_vnic, Some(&relay_spec)).await;

    // Trigger SomaticGate CookieChallenge64B over LiveMeshEngine socket under ring load >= 25%
    let (gate_resp, mut rx_gate, gate_resp_vnic) = bind_engine_on_chaos(
        0x25,
        "127.0.0.1:0",
        "@gate-resp.myc",
        &router,
        v_q1,
        Ipv4Addr::new(127, 20, 30, 2),
        NatMode::None,
        false,
    )
    .await;
    let (gate_init, _rx_gi, _gate_init_vnic) = bind_engine_on_chaos(
        0x26,
        "127.0.0.1:0",
        "@gate-init.myc",
        &router,
        v_q2,
        Ipv4Addr::new(127, 20, 31, 2),
        NatMode::None,
        false,
    )
    .await;

    let flood_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind flood sock");
    let resp_ek = gate_resp.local_static_kem_ek();
    let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite03");
    let (dummy_ek, dummy_dk) = sub03.kem_keygen(&[0x77u8; 64]).expect("dummy kem");
    let now_s = now_unix_secs();
    for idx in 0u8..76 {
        let mut fake_pid = [0x90u8; 32];
        fake_pid[0] = idx;
        if let Ok(hs) = InitiatorHandshake::start(
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::XxPqCohortInvite,
            fake_pid,
            dummy_ek.clone(),
            dummy_dk.clone(),
            &resp_ek,
            None,
            now_s,
        ) && let Ok(wire) = seal_whitened_wire_frame(0x02, &hs.build_chunk0_packet())
        {
            let _ = flood_sock.send_to(&wire, gate_resp_vnic).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Now gate_init pairs with gate_resp under load (receives CookieChallenge64B, solves puzzle, retries Chunk 0)
    // and also runs a quic_mimic burst.
    gate_init.set_quic_mimic_enabled(true);
    gate_resp.set_quic_mimic_enabled(true);
    pair_engines_via_chaos(&gate_init, &gate_resp, gate_resp_vnic, None).await;
    let q_msg = b"Post-CookieChallenge QUIC-mimic frame".to_vec();
    gate_init
        .send_frame_to(
            gate_resp.local_peer_id(),
            &make_capsule_frame(0x2A, gate_init.local_peer_id(), &q_msg),
        )
        .await
        .expect("quic mimic send");
    recv_capsule_payload(&mut rx_gate, &q_msg, 6_000, "net2 gate+quic").await;

    router.captured_packets()
}

// ===========================================================================
// Net 3: Lossy WAN (12% drop, 25ms+10ms) + 96 KiB Incompressible Media + ARQ
// ===========================================================================

async fn run_net3_lossy_wan_media_arq(out_dir: &Path) -> Vec<CapturedWirePacket> {
    let router = ChaosNetworkRouter::new(0x3333_0003);
    router.set_sniffer_enabled(true);
    let v_a = VlanId(101);
    let v_b = VlanId(102);
    let lossy = LinkImpairment {
        one_way_latency_ms: 25,
        jitter_ms: 10,
        drop_rate_ppm: 120_000,
    };
    router.set_link_impairment(v_a, v_b, lossy);
    router.set_link_impairment(v_b, v_a, lossy);

    let d_a = TempVaultDir::new(out_dir, "n3-alice");
    let d_b = TempVaultDir::new(out_dir, "n3-bob");
    let (alice, _) = boot_runtime_on_chaos(
        d_a.path(),
        "@n3-alice.myc",
        "Lossy Alice",
        "WAN 12% loss",
        &router,
        v_a,
        Ipv4Addr::new(127, 30, 101, 2),
        NatMode::None,
        None,
        false,
    )
    .await;
    let (bob, b_vnic) = boot_runtime_on_chaos(
        d_b.path(),
        "@n3-bob.myc",
        "Lossy Bob",
        "WAN 12% loss",
        &router,
        v_b,
        Ipv4Addr::new(127, 30, 102, 2),
        NatMode::None,
        None,
        false,
    )
    .await;

    pair_runtimes_via_chaos(&alice, &bob, b_vnic, None).await;

    // 96 KiB incompressible media attachment
    let media_96k = make_incompressible_payload(0x96_0001, 96 * 1024);
    let up = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "media_upload_scrub",
            json!({
                "dataBase64": BASE64_STANDARD.encode(&media_96k),
                "filename": "lossy_96k.bin",
                "mime": "application/octet-stream",
                "allowAnyFile": true,
            }),
        )
        .await
        .expect("upload 96k blob");
    let media_uri = up["mediaUri"].as_str().unwrap().to_string();

    let bob_rid = hex::encode(bob.local_root_id().await);
    let dm_media = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({
                "recipientPeerId": bob_rid,
                "body": "96 KiB incompressible attachment over 12% packet loss",
                "mediaUri": media_uri,
                "mediaMime": up["mediaMime"],
                "mediaFilename": up["mediaFilename"],
            }),
        )
        .await
        .expect("send 96k dm");
    let dm_media_id = dm_media["message"]["id"].as_str().unwrap().to_string();
    let dm_ch = dm_media["conversationId"].as_str().unwrap().to_string();

    // Multi-message burst to exercise selective ARQ & concurrent chunked transfers
    let mut burst_ids = Vec::new();
    for i in 0..8 {
        let m = alice
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "conversationId": dm_ch,
                    "body": format!("Lossy burst message #{i}"),
                }),
            )
            .await
            .expect("burst dm");
        burst_ids.push(m["message"]["id"].as_str().unwrap().to_string());
    }

    let post_res = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "feed_publish",
            json!({ "body": "Lossy WAN feed post", "ring": "RING_FRIENDS" }),
        )
        .await
        .expect("lossy post");
    let post_id = post_res["post"]["id"].as_str().unwrap().to_string();

    wait_until_pulsing(60_000, "net3 lossy media+burst+post delivered", &[&alice, &bob], || {
        let bob = &bob;
        let media_uri = &media_uri;
        let dm_media_id = &dm_media_id;
        let burst_ids = &burst_ids;
        let post_id = &post_id;
        async move {
            let sb = init_state(bob).await;
            let msgs = sb["chatMessages"].as_array().unwrap();
            let posts = sb["posts"].as_array().unwrap();
            let got_media_msg = msgs.iter().find(|m| m["id"] == *dm_media_id);
            let got_media = got_media_msg.is_some();
            let got_burst = burst_ids
                .iter()
                .all(|id| msgs.iter().any(|m| m["id"] == *id));
            let got_post = posts.iter().any(|p| p["id"] == *post_id);
            let bob_uri = got_media_msg
                .and_then(|m| m["mediaUri"].as_str())
                .unwrap_or(media_uri)
                .to_string();
            let blob_ok = bob
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "mycblob_range_read",
                    json!({ "uri": bob_uri, "range": "bytes=0-31" }),
                )
                .await
                .is_ok();
            got_media && got_burst && got_post && blob_ok
        }
    })
    .await;

    let stats = router.stats();
    assert!(
        stats.wan_loss_drops > 0,
        "expected Net 3 12% loss to drop packets, got {stats:?}"
    );
    router.captured_packets()
}

// ===========================================================================
// Net 4: Multi-Hop Oblivious Spacetime Custodianship (Alice -> Bob -> Offline Carol)
// ===========================================================================

async fn run_net4_multihop_osc_custody(out_dir: &Path) -> Vec<CapturedWirePacket> {
    let router = ChaosNetworkRouter::new(0x4444_0004);
    router.set_sniffer_enabled(true);
    let vlan = VlanId(10);

    let d_a = TempVaultDir::new(out_dir, "n4-alice");
    let d_b = TempVaultDir::new(out_dir, "n4-bob");
    let d_c = TempVaultDir::new(out_dir, "n4-carol");

    let (alice, _) = boot_runtime_on_chaos(
        d_a.path(),
        "@n4-alice.myc",
        "OSC Alice",
        "Sender",
        &router,
        vlan,
        Ipv4Addr::new(127, 40, 10, 1),
        NatMode::None,
        None,
        false,
    )
    .await;
    let (bob, b_vnic) = boot_runtime_on_chaos(
        d_b.path(),
        "@n4-bob.myc",
        "OSC Bob",
        "Blind Custodian",
        &router,
        vlan,
        Ipv4Addr::new(127, 40, 10, 2),
        NatMode::None,
        None,
        false,
    )
    .await;
    let (carol, c_vnic) = boot_runtime_on_chaos(
        d_c.path(),
        "@n4-carol.myc",
        "OSC Carol",
        "Offline Recipient",
        &router,
        vlan,
        Ipv4Addr::new(127, 40, 10, 3),
        NatMode::None,
        None,
        false,
    )
    .await;

    let carol_rid = carol.local_root_id().await;
    let carol_rid_hex = hex::encode(carol_rid);

    // Pair Alice <-> Bob and Bob <-> Carol ONLY
    pair_runtimes_via_chaos(&alice, &bob, b_vnic, None).await;
    pair_runtimes_via_chaos(&bob, &carol, c_vnic, None).await;

    wait_until_pulsing(15_000, "net4 alice knows carol KEM", &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(&carol_rid).await
    })
    .await;

    // Carol goes offline
    carol.flush_pending_persistence().await;
    drop(carol);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let sent_dm = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": carol_rid_hex, "body": "OSC blind custodian DM for offline Carol" }),
        )
        .await
        .expect("n4 dm");
    let dm_id = sent_dm["message"]["id"].as_str().unwrap().to_string();

    let created_ev = alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "gathering_create",
            json!({
                "title": "OSC Midnight Convergence",
                "publicAreaHint": "Sector 7",
                "startsUnixS": now_unix_secs() + 10_800,
                "invitedRoots": [carol_rid_hex],
            }),
        )
        .await
        .expect("n4 gathering");
    let ev_id = created_ev["gathering"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();

    // Hop 1: Alice <-> Bob: Bob ingests cloaked dyadic custody capsules + L2CustodyBeacon64
    wait_until_pulsing(20_000, "net4 bob ingests cloaked custody", &[&alice, &bob], || async {
        bob.custodian_capsules_snapshot()
            .await
            .iter()
            .filter(|c| {
                c.header.is_cloaked_custody()
                    && !c.has_valid_custody_nullifier()
                    && !c.encrypted_payload.is_empty()
            })
            .count()
            >= 2
    })
    .await;

    let b_init = init_state(&bob).await;
    assert_eq!(b_init["l2CustodyBeaconHex"].as_str().unwrap().len(), 128);

    // Alice goes offline; Carol comes online
    alice.flush_pending_persistence().await;
    drop(alice);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (carol2, _) = boot_runtime_on_chaos(
        d_c.path(),
        "@n4-carol.myc",
        "OSC Carol",
        "Reconnected Recipient",
        &router,
        vlan,
        Ipv4Addr::new(127, 40, 10, 4),
        NatMode::None,
        None,
        false,
    )
    .await;
    pair_runtimes_via_chaos(&carol2, &bob, b_vnic, None).await;

    wait_until_pulsing(25_000, "net4 carol2 receives custody DM & gathering", &[&bob, &carol2], || async {
        let cs = init_state(&carol2).await;
        let got_dm = cs["chatMessages"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["id"] == dm_id));
        let got_ev = cs["gatherings"]
            .as_array()
            .is_some_and(|a| a.iter().any(|g| g["eventId"] == ev_id));
        got_dm && got_ev
    })
    .await;

    // Reverse Hop: Carol goes offline, Alice comes online and receives delivery receipt via Bob
    carol2.flush_pending_persistence().await;
    drop(carol2);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (alice2, _) = boot_runtime_on_chaos(
        d_a.path(),
        "@n4-alice.myc",
        "OSC Alice",
        "Reconnected Sender",
        &router,
        vlan,
        Ipv4Addr::new(127, 40, 10, 5),
        NatMode::None,
        None,
        false,
    )
    .await;
    pair_runtimes_via_chaos(&alice2, &bob, b_vnic, None).await;

    wait_until_pulsing(20_000, "net4 alice2 receives delivery receipt", &[&bob, &alice2], || async {
        init_state(&alice2).await["chatMessages"]
            .as_array()
            .is_some_and(|a| {
                a.iter()
                    .any(|m| m["id"] == dm_id && m["receiptStatus"] == "received")
            })
    })
    .await;

    router.captured_packets()
}

// ===========================================================================
// Net 5: S/Kademlia DHT (WIRE_DHT_RPC) + Shadow-TCP Loopback Proxy
// ===========================================================================

async fn spawn_tcp_sniffer_proxy(
    router: Arc<ChaosNetworkRouter>,
    upstream: SocketAddr,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp sniffer proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((client, client_addr)) = listener.accept().await else {
                break;
            };
            let Ok(server) = TcpStream::connect(upstream).await else {
                continue;
            };
            let r_c2s = Arc::clone(&router);
            let r_s2c = Arc::clone(&router);
            let (mut cr, mut cw) = client.into_split();
            let (mut sr, mut sw) = server.into_split();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match cr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            r_c2s.record_captured_tcp_chunk(
                                client_addr,
                                upstream,
                                buf[..n].to_vec(),
                            );
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match sr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            r_s2c.record_captured_tcp_chunk(
                                upstream,
                                client_addr,
                                buf[..n].to_vec(),
                            );
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (proxy_addr, handle)
}

async fn run_net5_shadow_tcp_and_dht() -> Vec<CapturedWirePacket> {
    let router = ChaosNetworkRouter::new(0x5555_0005);
    router.set_sniffer_enabled(true);
    let vlan_dht = VlanId(10);

    // Part A: 4-node S/Kademlia DHT iterative lookup over ChaosNetworkRouter (WIRE_DHT_RPC)
    let mut dht_nodes = Vec::with_capacity(4);
    let mut dht_vnics = Vec::with_capacity(4);
    for idx in 0..4u8 {
        let (eng, _rx, vnic) = bind_engine_on_chaos(
            0x50 + idx,
            "127.0.0.1:0",
            &format!("@dht-n{idx}.myc"),
            &router,
            vlan_dht,
            Ipv4Addr::new(127, 50, 10, 10 + idx),
            NatMode::None,
            false,
        )
        .await;
        dht_nodes.push(eng);
        dht_vnics.push(vnic);
    }

    // Wire N2 <-> N3 first; N3 publishes record so only N2 & N3 hold it initially
    pair_engines_via_chaos(&dht_nodes[2], &dht_nodes[3], dht_vnics[3], None).await;
    let (auth_vk, auth_sk, auth_root) = sig_keypair_for_seed(0x5E);
    let now_ms = dht_nodes[3].mesh_spacetime_now_ms();
    let rec = SignedDhtAuthorRecord::sign(
        auth_root,
        dht_nodes[3].local_peer_id(),
        "@dht-author.myc".into(),
        "DHT Author".into(),
        "Sniffed S/Kademlia DHT Bio".into(),
        None,
        None,
        dht_nodes[3].local_static_kem_ek(),
        auth_vk,
        vec![dht_vnics[3].to_string()],
        Vec::new(),
        Vec::new(),
        now_ms,
        1,
        &auth_sk,
    )
    .expect("sign dht record");
    dht_nodes[3]
        .dht_publish_author_record(rec)
        .await
        .expect("dht publish");
    let h_key = dht_key_for_handle("@dht-author.myc");
    wait_until(5_000, "N2 receives DhtStoreAuthor", || async {
        dht_nodes[2].dht_get_author_local(&h_key).is_some()
    })
    .await;

    // Wire N0 <-> N1 <-> N2 and perform iterative lookup from N0
    for i in 0..2usize {
        pair_engines_via_chaos(&dht_nodes[i], &dht_nodes[i + 1], dht_vnics[i + 1], None).await;
        let _ = dht_nodes[i]
            .send_frame_to(
                dht_nodes[i + 1].local_peer_id(),
                &MeshSyncFrame::DhtFindNode {
                    target: dht_nodes[i + 1].local_peer_id(),
                },
            )
            .await;
        let _ = dht_nodes[i + 1]
            .send_frame_to(
                dht_nodes[i].local_peer_id(),
                &MeshSyncFrame::DhtFindNode {
                    target: dht_nodes[i].local_peer_id(),
                },
            )
            .await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    let found = dht_nodes[0]
        .dht_query_author(h_key)
        .await
        .expect("N0 iterative dht_query_author");
    assert!(found.verify());

    // Part B: UDP-blackholed Shadow-TCP through tokio TcpListener sniffer proxy
    let (v_tcp_r, v_tcp_a, v_tcp_b) = (VlanId(50), VlanId(51), VlanId(52));
    router.set_firewall_rule(v_tcp_a, v_tcp_b, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_tcp_b, v_tcp_a, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_tcp_a, v_tcp_r, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_tcp_b, v_tcp_r, FirewallPolicy::DropAll);

    let (tcp_relay, _rx_tr, _tr_vnic) = bind_engine_on_chaos(
        0x5A,
        "127.0.0.1:0",
        "@tcp-relay.myc",
        &router,
        v_tcp_r,
        Ipv4Addr::new(127, 50, 50, 1),
        NatMode::None,
        true,
    )
    .await;
    tcp_relay.set_relay_server_mode(true);
    let real_tcp_relay = tcp_relay
        .bind_shadow_tcp_fallback("127.0.0.1:0")
        .await
        .expect("bind shadow tcp relay");
    let (proxy_tcp_relay, h_proxy_r) =
        spawn_tcp_sniffer_proxy(Arc::clone(&router), real_tcp_relay).await;

    let (tcp_alice, mut rx_ta, _ta_vnic) = bind_engine_on_chaos(
        0x5B,
        "127.0.0.1:0",
        "@tcp-alice.myc",
        &router,
        v_tcp_a,
        Ipv4Addr::new(127, 50, 51, 2),
        NatMode::None,
        false,
    )
    .await;
    let (tcp_bob, mut rx_tb, tb_vnic) = bind_engine_on_chaos(
        0x5C,
        "127.0.0.1:0",
        "@tcp-bob.myc",
        &router,
        v_tcp_b,
        Ipv4Addr::new(127, 50, 52, 2),
        NatMode::None,
        false,
    )
    .await;

    tcp_alice.add_shadow_tcp_bridge(proxy_tcp_relay).await;
    tcp_bob.add_shadow_tcp_bridge(proxy_tcp_relay).await;
    let real_tcp_bob = tcp_bob
        .bind_shadow_tcp_fallback("127.0.0.1:0")
        .await
        .expect("bind shadow tcp bob");
    let (proxy_tcp_bob, h_proxy_b) =
        spawn_tcp_sniffer_proxy(Arc::clone(&router), real_tcp_bob).await;
    tcp_alice.add_shadow_tcp_bridge(proxy_tcp_bob).await;

    let (mut ticket_tb, _) = tcp_bob.mint_pair_ticket().await.expect("mint tcp bob");
    ticket_tb.udp_addr = tb_vnic.to_string();
    ticket_tb.candidates.clear();
    ticket_tb.bridges = vec![proxy_tcp_bob.to_string()];
    tcp_alice
        .connect_with_ticket(&ticket_tb)
        .await
        .expect("connect over shadow_tcp");

    let small_tcp = b"TLS 1.3 ApplicationData shadow_tcp small frame".to_vec();
    let large_tcp = make_incompressible_payload(0x57C9, 68 * 1024);
    tcp_alice
        .send_frame_to(
            tcp_bob.local_peer_id(),
            &make_capsule_frame(0x51, tcp_alice.local_peer_id(), &small_tcp),
        )
        .await
        .expect("send small shadow tcp");
    tcp_alice
        .send_frame_to(
            tcp_bob.local_peer_id(),
            &make_capsule_frame(0x52, tcp_alice.local_peer_id(), &large_tcp),
        )
        .await
        .expect("send 68k shadow tcp");
    recv_capsule_payload(&mut rx_tb, &small_tcp, 10_000, "net5 small tcp").await;
    recv_capsule_payload(&mut rx_tb, &large_tcp, 12_000, "net5 68k tcp").await;

    let rev_tcp = b"Reverse Shadow-TCP reply via relay proxy".to_vec();
    tcp_bob
        .send_frame_to(
            tcp_alice.local_peer_id(),
            &make_capsule_frame(0x53, tcp_bob.local_peer_id(), &rev_tcp),
        )
        .await
        .expect("send rev shadow tcp");
    recv_capsule_payload(&mut rx_ta, &rev_tcp, 8_000, "net5 rev tcp").await;

    h_proxy_r.abort();
    h_proxy_b.abort();
    router.captured_packets()
}

// ===========================================================================
// Net 6: 5.0s Idle Soak + /proc/self/stat CPU Tick Measurement
// ===========================================================================

#[derive(Clone, Debug, Serialize)]
struct IdleSoakMetrics {
    duration_s: f64,
    idle_packets: usize,
    idle_packets_per_sec: f64,
    idle_cpu_ticks: u64,
    clk_tck_hz: u64,
    idle_cpu_ms: f64,
}

fn read_clk_tck_hz() -> u64 {
    if let Ok(bytes) = fs::read("/proc/self/auxv") {
        // 64-bit ELF auxv entries are (u64 type, u64 val); AT_CLKTCK = 17.
        for chunk in bytes.chunks_exact(16) {
            let a_type = u64::from_ne_bytes(chunk[0..8].try_into().unwrap());
            let a_val = u64::from_ne_bytes(chunk[8..16].try_into().unwrap());
            if a_type == 17 && a_val > 0 {
                return a_val;
            }
            if a_type == 0 {
                break;
            }
        }
    }
    100
}

fn read_proc_self_cpu_ticks() -> u64 {
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(end_comm) = stat.rfind(')') else {
        return 0;
    };
    let rest = stat[end_comm + 1..].trim_start();
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    // fields[0] is field 3 (state); utime is field 14 (idx 11), stime is field 15 (idx 12).
    let utime = fields
        .get(11)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    utime.saturating_add(stime)
}

async fn run_net6_idle_soak(net1: ConvergedNet1) -> (Vec<CapturedWirePacket>, IdleSoakMetrics) {
    tokio::time::sleep(Duration::from_millis(2_800)).await;
    net1.router.clear_captured_packets();
    net1.router.set_sniffer_enabled(true);

    let clk_tck_hz = read_clk_tck_hz();
    let t0_ticks = read_proc_self_cpu_ticks();
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let elapsed_s = t0.elapsed().as_secs_f64();
    let t1_ticks = read_proc_self_cpu_ticks();

    let pkts = net1.router.captured_packets();
    let delta_ticks = t1_ticks.saturating_sub(t0_ticks);
    let idle_cpu_ms = (delta_ticks as f64) * 1000.0 / (clk_tck_hz as f64);
    let idle_packets = pkts.len();
    let idle_packets_per_sec = (idle_packets as f64) / elapsed_s.max(0.001);

    drop(net1.nodes);
    (
        pkts,
        IdleSoakMetrics {
            duration_s: elapsed_s,
            idle_packets,
            idle_packets_per_sec,
            idle_cpu_ticks: delta_ticks,
            clk_tck_hz,
            idle_cpu_ms,
        },
    )
}

// ===========================================================================
// Statistical Wire-Randomness & Protocol-Leak Analyzer
// ===========================================================================

#[derive(Clone, Debug, Serialize)]
struct OffsetStat {
    offset: usize,
    sample_count: usize,
    chi_square_df255: f64,
    entropy_bits: f64,
}

#[derive(Clone, Debug, Serialize)]
struct NetworkWireStats {
    name: String,
    packet_count: usize,
    udp_packets: usize,
    tcp_packets: usize,
    self_loop_packets: usize,
    distinct_tcp_payload_lengths: usize,
    total_payload_bytes: usize,
    exact_duplicate_packets: usize,
    shannon_entropy_bits_per_byte: f64,
    global_chi_square_df255: f64,
    worst_offset_idx: usize,
    worst_offset_chi_square: f64,
    worst_offset_entropy: f64,
    per_offset_stats: Vec<OffsetStat>,
    lag1_serial_correlation: f64,
    monobit_ones_ratio: f64,
    ascii_runs_ge_6_count: usize,
    ascii_runs_ge_6_samples: Vec<String>,
    known_protocol_leaks: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize)]
struct CpuProfileMetrics {
    build_profile: String,
    wall_ms: f64,
    cpu_ms: f64,
    cpu_ticks: u64,
    clk_tck_hz: u64,
    total_packets: usize,
    total_payload_bytes: usize,
    mb_per_cpu_sec: f64,
    net7_replay_drops: u64,
    total_self_loop_packets: usize,
    per_network_wall_ms: BTreeMap<String, f64>,
    per_network_cpu_ms: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, Serialize)]
struct SnifferReport {
    cpu_profile: CpuProfileMetrics,
    networks: Vec<NetworkWireStats>,
    combined: NetworkWireStats,
    combined_udp_only: NetworkWireStats,
    idle_soak: Option<IdleSoakMetrics>,
}

fn entropy_and_chi2(counts: &[u64; 256], total: u64) -> (f64, f64) {
    if total == 0 {
        return (0.0, 0.0);
    }
    let n = total as f64;
    let expected = n / 256.0;
    let mut entropy = 0.0f64;
    let mut chi2 = 0.0f64;
    for &c in counts {
        let cf = c as f64;
        if c > 0 {
            let p = cf / n;
            entropy -= p * p.log2();
        }
        let diff = cf - expected;
        chi2 += (diff * diff) / expected;
    }
    (entropy, chi2)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

fn analyze_packets(name: &str, packets: &[CapturedWirePacket]) -> NetworkWireStats {
    let mut udp_packets = 0usize;
    let mut tcp_packets = 0usize;
    let mut self_loop_packets = 0usize;
    let mut tcp_lengths: HashSet<usize> = HashSet::new();
    let mut total_payload_bytes = 0usize;
    let mut seen: HashSet<(u8, &[u8])> = HashSet::with_capacity(packets.len());
    let mut exact_duplicate_packets = 0usize;

    let mut global_counts = [0u64; 256];
    let mut offset_counts = vec![[0u64; 256]; 32];
    let mut offset_totals = [0u64; 32];
    let mut ones_count = 0u64;

    // Lag-1 Pearson correlation accumulators across intra-packet adjacent byte pairs
    let mut pair_count = 0u64;
    let mut sum_x = 0.0f64;
    let mut sum_y = 0.0f64;
    let mut sum_x2 = 0.0f64;
    let mut sum_y2 = 0.0f64;
    let mut sum_xy = 0.0f64;

    let mut ascii_runs_ge_6_count = 0usize;
    let mut ascii_runs_ge_6_samples = Vec::new();

    let leak_needles: [(&str, &[u8]); 20] = [
        ("SC", b"SC"),
        ("MYZ9", b"MYZ9"),
        ("MYC6", b"MYC6"),
        ("MYR5", b"MYR5"),
        ("MYCW", b"MYCW"),
        ("MYWH", b"MYWH"),
        ("MYCB", b"MYCB"),
        ("MYC", b"MYC"),
        ("peer_id", b"peer_id"),
        ("addr", b"addr"),
        ("transfer_id", b"transfer_id"),
        ("missing_indices", b"missing_indices"),
        ("session_id", b"session_id"),
        ("SyncAck", b"SyncAck"),
        ("SyncNack", b"SyncNack"),
        ("Rendezvous", b"Rendezvous"),
        ("alice", b"alice"),
        ("bob", b"bob"),
        ("carol", b"carol"),
        ("dave", b"dave"),
    ];
    let mut known_protocol_leaks: BTreeMap<String, usize> = leak_needles
        .iter()
        .map(|(k, _)| ((*k).to_string(), 0usize))
        .collect();

    for pkt in packets {
        let proto_tag = match pkt.proto {
            CapturedL4Proto::Udp => {
                udp_packets += 1;
                17u8
            }
            CapturedL4Proto::Tcp => {
                tcp_packets += 1;
                if !pkt.payload.is_empty() {
                    tcp_lengths.insert(pkt.payload.len());
                }
                6u8
            }
        };
        if pkt.src == pkt.dst {
            self_loop_packets += 1;
        }
        if !seen.insert((proto_tag, pkt.payload.as_slice())) {
            exact_duplicate_packets += 1;
        }
        total_payload_bytes += pkt.payload.len();

        for (idx, &b) in pkt.payload.iter().enumerate() {
            global_counts[usize::from(b)] += 1;
            ones_count += u64::from(b.count_ones());
            if idx < 32 {
                offset_counts[idx][usize::from(b)] += 1;
                offset_totals[idx] += 1;
            }
        }

        for w in pkt.payload.windows(2) {
            let x = f64::from(w[0]);
            let y = f64::from(w[1]);
            pair_count += 1;
            sum_x += x;
            sum_y += y;
            sum_x2 += x * x;
            sum_y2 += y * y;
            sum_xy += x * y;
        }

        // Scan printable ASCII runs >= 6
        let mut run_start: Option<usize> = None;
        for (idx, &b) in pkt.payload.iter().enumerate() {
            let is_ascii = (0x20..=0x7E).contains(&b);
            if is_ascii {
                if run_start.is_none() {
                    run_start = Some(idx);
                }
            } else if let Some(s) = run_start.take()
                && idx - s >= 6
            {
                ascii_runs_ge_6_count += 1;
                if ascii_runs_ge_6_samples.len() < 10 {
                    ascii_runs_ge_6_samples
                        .push(String::from_utf8_lossy(&pkt.payload[s..idx]).into_owned());
                }
            }
        }
        if let Some(s) = run_start
            && pkt.payload.len() - s >= 6
        {
            ascii_runs_ge_6_count += 1;
            if ascii_runs_ge_6_samples.len() < 10 {
                ascii_runs_ge_6_samples
                    .push(String::from_utf8_lossy(&pkt.payload[s..]).into_owned());
            }
        }

        for (label, needle) in &leak_needles {
            let c = count_subslice(&pkt.payload, needle);
            if c > 0
                && let Some(entry) = known_protocol_leaks.get_mut(*label)
            {
                *entry += c;
            }
        }
    }

    let (shannon_entropy_bits_per_byte, global_chi_square_df255) =
        entropy_and_chi2(&global_counts, total_payload_bytes as u64);

    let mut per_offset_stats = Vec::with_capacity(32);
    let mut worst_offset_idx = 0usize;
    let mut worst_offset_chi_square = -1.0f64;
    let mut worst_offset_entropy = 8.0f64;
    for idx in 0..32usize {
        let tot = offset_totals[idx];
        let (ent, chi2) = entropy_and_chi2(&offset_counts[idx], tot);
        if tot > 0 && chi2 > worst_offset_chi_square {
            worst_offset_chi_square = chi2;
            worst_offset_idx = idx;
            worst_offset_entropy = ent;
        }
        per_offset_stats.push(OffsetStat {
            offset: idx,
            sample_count: tot as usize,
            chi_square_df255: chi2,
            entropy_bits: ent,
        });
    }
    if worst_offset_chi_square < 0.0 {
        worst_offset_chi_square = 0.0;
        worst_offset_entropy = 0.0;
    }

    let lag1_serial_correlation = if pair_count > 1 {
        let n = pair_count as f64;
        let num = n * sum_xy - sum_x * sum_y;
        let den_x = n * sum_x2 - sum_x * sum_x;
        let den_y = n * sum_y2 - sum_y * sum_y;
        let den = (den_x * den_y).sqrt();
        if den > 0.0 { num / den } else { 0.0 }
    } else {
        0.0
    };

    let monobit_ones_ratio = if total_payload_bytes > 0 {
        (ones_count as f64) / ((total_payload_bytes as f64) * 8.0)
    } else {
        0.0
    };

    NetworkWireStats {
        name: name.to_string(),
        packet_count: packets.len(),
        udp_packets,
        tcp_packets,
        self_loop_packets,
        distinct_tcp_payload_lengths: tcp_lengths.len(),
        total_payload_bytes,
        exact_duplicate_packets,
        shannon_entropy_bits_per_byte,
        global_chi_square_df255,
        worst_offset_idx,
        worst_offset_chi_square,
        worst_offset_entropy,
        per_offset_stats,
        lag1_serial_correlation,
        monobit_ones_ratio,
        ascii_runs_ge_6_count,
        ascii_runs_ge_6_samples,
        known_protocol_leaks,
    }
}

fn render_markdown_report(report: &SnifferReport) -> String {
    let mut md = String::new();
    md.push_str("# Mycelium Wire Sniffer & Baseline Entropy/Leak Report\n\n");
    md.push_str("| Network | Packets (UDP/TCP) | Payload Bytes | Exact Dupes | Shannon H (bits/B) | Global Chi2 (df=255) | Worst Offset (idx: chi2 / H) | Lag-1 Corr | Monobit 1s | ASCII Runs >=6 | Total Known Leaks |\n");
    md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");

    let all_rows = report
        .networks
        .iter()
        .chain(std::iter::once(&report.combined))
        .chain(std::iter::once(&report.combined_udp_only));
    for s in all_rows {
        let leak_sum: usize = s.known_protocol_leaks.values().sum();
        md.push_str(&format!(
            "| {} | {} ({}/{}) | {} | {} | {:.4} | {:.1} | #{}: {:.1} / {:.3} | {:.4} | {:.4} | {} | {} |\n",
            s.name,
            s.packet_count,
            s.udp_packets,
            s.tcp_packets,
            s.total_payload_bytes,
            s.exact_duplicate_packets,
            s.shannon_entropy_bits_per_byte,
            s.global_chi_square_df255,
            s.worst_offset_idx,
            s.worst_offset_chi_square,
            s.worst_offset_entropy,
            s.lag1_serial_correlation,
            s.monobit_ones_ratio,
            s.ascii_runs_ge_6_count,
            leak_sum
        ));
    }

    if let Some(ref idle) = report.idle_soak {
        md.push_str("\n## Net 6 Idle Soak\n\n");
        md.push_str(&format!(
            "- Duration: `{:.3} s`\n- Idle packets: `{}` (`{:.2} pkt/s`)\n- Idle CPU ticks: `{}` (`{:.2} ms` @ `{} Hz`)\n",
            idle.duration_s,
            idle.idle_packets,
            idle.idle_packets_per_sec,
            idle.idle_cpu_ticks,
            idle.idle_cpu_ms,
            idle.clk_tck_hz
        ));
    }

    let cp = &report.cpu_profile;
    md.push_str("\n## Build Profile, CPU & Self-Loop Summary\n\n");
    md.push_str(&format!(
        "- Build profile: `{}`\n- Total wall time: `{:.1} ms`\n- Total process CPU: `{:.1} ms` (`{}` ticks @ `{} Hz`, `{:.2} MiB/CPU-s`)\n- Total self-loop packets (all 7 nets): `{}`\n- Net 7 keyed-relay replay drops: `{}`\n\n",
        cp.build_profile,
        cp.wall_ms,
        cp.cpu_ms,
        cp.cpu_ticks,
        cp.clk_tck_hz,
        cp.mb_per_cpu_sec,
        cp.total_self_loop_packets,
        cp.net7_replay_drops,
    ));
    md.push_str("| Network | Wall (ms) | CPU (ms) | Self-Loops | Distinct TCP Lengths |\n|---|---:|---:|---:|---:|\n");
    for s in &report.networks {
        let w = cp.per_network_wall_ms.get(&s.name).copied().unwrap_or(0.0);
        let c = cp.per_network_cpu_ms.get(&s.name).copied().unwrap_or(0.0);
        md.push_str(&format!(
            "| {} | {:.1} | {:.1} | {} | {} |\n",
            s.name, w, c, s.self_loop_packets, s.distinct_tcp_payload_lengths
        ));
    }

    md.push_str("\n## Known Protocol Substring Leaks & ASCII Run Samples\n\n");
    for s in report
        .networks
        .iter()
        .chain(std::iter::once(&report.combined))
        .chain(std::iter::once(&report.combined_udp_only))
    {
        let non_zero_leaks: Vec<String> = s
            .known_protocol_leaks
            .iter()
            .filter(|(_, v)| **v > 0)
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        md.push_str(&format!("### {}\n", s.name));
        if non_zero_leaks.is_empty() {
            md.push_str("- Known protocol leaks: none\n");
        } else {
            md.push_str(&format!(
                "- Known protocol leaks: {}\n",
                non_zero_leaks.join(", ")
            ));
        }
        if s.ascii_runs_ge_6_samples.is_empty() {
            md.push_str("- ASCII runs >= 6 samples: none\n\n");
        } else {
            md.push_str(&format!(
                "- ASCII runs >= 6 samples: `{:?}`\n\n",
                s.ascii_runs_ge_6_samples
            ));
        }
    }
    md
}

async fn run_net7_multislot_keyed_relay() -> (Vec<CapturedWirePacket>, u64, usize) {
    let before_replay = relay_auth_drop_counts().replay;
    let (r_vk, r_sk, _) = sig_keypair_for_seed(0x71);
    let (relay, _rx_r) = LiveMeshEngine::bind("0.0.0.0:0", [0x71; 32], "@n7-relay.myc".into(), r_vk, r_sk)
        .await
        .expect("bind net7 keyed relay");
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(RELAY_SECRET));
    let real_relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay.local_addr().port());

    let proxy_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind net7 udp proxy"));
    let proxy_addr = proxy_sock.local_addr().expect("net7 proxy addr");
    let captured = Arc::new(std::sync::Mutex::new(Vec::<CapturedWirePacket>::new()));
    let client_map = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::<SocketAddr, (Arc<UdpSocket>, SocketAddr)>::new()));
    let proxy_loop_sock = Arc::clone(&proxy_sock);
    let captured_c = Arc::clone(&captured);
    let client_map_c = Arc::clone(&client_map);
    let proxy_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, src)) = proxy_loop_sock.recv_from(&mut buf).await {
            let payload = buf[..n].to_vec();
            captured_c.lock().unwrap().push(CapturedWirePacket {
                timestamp_us: current_unix_ms() * 1000,
                proto: CapturedL4Proto::Udp,
                src,
                dst: real_relay_addr,
                payload: payload.clone(),
            });
            let (fwd, _) = {
                let mut m = client_map_c.lock().await;
                m.entry(src).or_insert_with(|| {
                    let std_s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind relay client leg");
                    std_s.set_nonblocking(true).expect("nonblocking");
                    let ts = Arc::new(UdpSocket::from_std(std_s).expect("tokio udp"));
                    let ts_r = Arc::clone(&ts);
                    let ret_sock = Arc::clone(&proxy_loop_sock);
                    let cap_r = Arc::clone(&captured_c);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 2048];
                        while let Ok((rn, rsrc)) = ts_r.recv_from(&mut rbuf).await {
                            if rsrc != real_relay_addr {
                                continue;
                            }
                            cap_r.lock().unwrap().push(CapturedWirePacket {
                                timestamp_us: current_unix_ms() * 1000,
                                proto: CapturedL4Proto::Udp,
                                src: rsrc,
                                dst: src,
                                payload: rbuf[..rn].to_vec(),
                            });
                            let _ = ret_sock.send_to(&rbuf[..rn], src).await;
                        }
                    });
                    (ts, src)
                }).clone()
            };
            let _ = fwd.send_to(&payload, real_relay_addr).await;
        }
    });

    let relay_spec = format!("{proxy_addr}#{RELAY_SECRET}");
    let (a_vk, a_sk, _) = sig_keypair_for_seed(0x72);
    let (alice, _rx_a) = LiveMeshEngine::bind("0.0.0.0:0", [0x72; 32], "@n7-alice.myc".into(), a_vk, a_sk)
        .await
        .expect("bind net7 alice");
    let (b_vk, b_sk, _) = sig_keypair_for_seed(0x73);
    let (bob, mut rx_b) = LiveMeshEngine::bind("0.0.0.0:0", [0x73; 32], "@n7-bob.myc".into(), b_vk, b_sk)
        .await
        .expect("bind net7 bob");

    alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    bob.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    // Also attempt recording each node's own local endpoint as a friend bridge (must be filtered!).
    alice.record_friend_bridges(bob.local_peer_id(), vec![format!("127.0.0.1:{}", alice.local_addr().port())]).await;
    alice.ensure_relay_registered_now().await;
    bob.ensure_relay_registered_now().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint net7 bob");
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    ticket_b.udp_addr = blackhole.local_addr().unwrap().to_string();
    drop(blackhole);
    ticket_b.candidates.clear();
    ticket_b.bridges = vec![relay_spec];
    alice.connect_with_ticket(&ticket_b).await.expect("net7 connect via multi-slot keyed relay");
    let msg = b"multi-slot keyed-relay fresh tok24 verification payload".to_vec();
    alice
        .send_frame_to(bob.local_peer_id(), &make_capsule_frame(0x74, alice.local_peer_id(), &msg))
        .await
        .expect("net7 send frame");
    recv_capsule_payload(&mut rx_b, &msg, 6_000, "net7 multi-slot keyed relay").await;

    proxy_task.abort();
    let pkts = captured.lock().unwrap().clone();
    let self_loops = pkts.iter().filter(|p| p.src == p.dst).count();
    let replay_delta = relay.relay_auth_replay_drops();
    let _ = before_replay;
    assert_eq!(self_loops, 0, "net7 must emit 0 self-loop packets");
    assert_eq!(replay_delta, 0, "net7 must incur 0 relay-auth reason=replay drops");
    (pkts, replay_delta, self_loops)
}

fn enforce_ci_gates(report: &SnifferReport) -> Result<(), Vec<String>> {
    let mut failures = Vec::new();
    if cfg!(debug_assertions) {
        failures.push(
            "CI profiling gate must run under --release (opt-level=3, lto=fat), not debug"
                .to_string(),
        );
    }
    if report.cpu_profile.total_self_loop_packets > 0 {
        failures.push(format!(
            "self-loop packet regression: {} self-loop packets detected across networks",
            report.cpu_profile.total_self_loop_packets
        ));
    }
    if report.cpu_profile.net7_replay_drops > 0 {
        failures.push(format!(
            "multi-slot keyed-relay replay regression: {} reason=replay drops",
            report.cpu_profile.net7_replay_drops
        ));
    }
    let udp = &report.combined_udp_only;
    if udp.packet_count < 5_000 {
        failures.push(format!(
            "insufficient UDP sample size for entropy check: {} < 5000",
            udp.packet_count
        ));
    }
    if udp.shannon_entropy_bits_per_byte < 7.99 {
        failures.push(format!(
            "UDP Shannon entropy below 7.99: {:.4}",
            udp.shannon_entropy_bits_per_byte
        ));
    }
    if udp.global_chi_square_df255 > 400.0 {
        failures.push(format!(
            "UDP global byte Chi2 above 400.0 (df=255): {:.1}",
            udp.global_chi_square_df255
        ));
    }
    if udp.worst_offset_chi_square > 500.0 {
        failures.push(format!(
            "UDP worst byte-offset Chi2 above 500.0: offset #{} = {:.1}",
            udp.worst_offset_idx, udp.worst_offset_chi_square
        ));
    }
    if udp.lag1_serial_correlation.abs() > 0.015 {
        failures.push(format!(
            "UDP lag-1 serial correlation outside +/-0.015: {:.4}",
            udp.lag1_serial_correlation
        ));
    }
    if (udp.monobit_ones_ratio - 0.5).abs() > 0.005 {
        failures.push(format!(
            "UDP monobit ones ratio outside 0.500+/-0.005: {:.4}",
            udp.monobit_ones_ratio
        ));
    }
    let dup_ratio = if udp.packet_count > 0 {
        (udp.exact_duplicate_packets as f64) / (udp.packet_count as f64)
    } else {
        0.0
    };
    if dup_ratio > 0.01 {
        failures.push(format!(
            "UDP exact duplicate ratio above 1.0%: {}/{} ({:.2}%)",
            udp.exact_duplicate_packets,
            udp.packet_count,
            dup_ratio * 100.0
        ));
    }
    for (needle, &count) in &udp.known_protocol_leaks {
        // 4-byte needles have an expected ~0.0045 accidental collisions per ~20 MiB
        // of H=8.0000 uniform ciphertext (~3.6% flake rate across 8 four-byte needles);
        // a real wire header leak repeats across many packets, so require count >= 2 for
        // 4-byte needles (Poisson FP ~1e-5) while keeping count >= 1 for >=5-byte needles.
        let min_leak_count = if needle.len() == 4 { 2 } else { 1 };
        if needle.len() >= 4 && count >= min_leak_count {
            failures.push(format!(
                "known >=4-byte protocol signature leak on UDP wire: {needle}={count}"
            ));
        }
    }
    for net in &report.networks {
        if (net.name == "net4_multihop_osc_custody" || net.name == "net5_shadow_tcp_and_dht")
            && net.exact_duplicate_packets > 5
        {
            failures.push(format!(
                "{} exact duplicate regression: {} > 5",
                net.name, net.exact_duplicate_packets
            ));
        }
        if net.name == "net5_shadow_tcp_and_dht" && net.distinct_tcp_payload_lengths < 50 {
            failures.push(format!(
                "net5 ShadowTCP record length diversity regression: {} < 50 distinct lengths",
                net.distinct_tcp_payload_lengths
            ));
        }
    }
    if let Some(ref idle) = report.idle_soak {
        if idle.idle_packets_per_sec > 2.0 {
            failures.push(format!(
                "net6 idle soak packet rate regression: {:.2} pkt/s > 2.0",
                idle.idle_packets_per_sec
            ));
        }
        if idle.idle_cpu_ms > 250.0 {
            failures.push(format!(
                "net6 idle soak CPU regression: {:.1} ms > 250.0 ms",
                idle.idle_cpu_ms
            ));
        }
    }
    if report.cpu_profile.cpu_ms > 60_000.0 {
        failures.push(format!(
            "release profile CPU budget exceeded: {:.1} ms > 60000.0 ms",
            report.cpu_profile.cpu_ms
        ));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args = parse_args();
    fs::create_dir_all(&args.out_dir).expect("create out_dir");

    let clk_tck_hz = read_clk_tck_hz();
    let total_t0 = Instant::now();
    let total_cpu_t0 = read_proc_self_cpu_ticks();
    let mut per_network_wall_ms: BTreeMap<String, f64> = BTreeMap::new();
    let mut per_network_cpu_ms: BTreeMap<String, f64> = BTreeMap::new();

    let mut net1_all = Vec::new();
    let mut net2_all = Vec::new();
    let mut net3_all = Vec::new();
    let mut net4_all = Vec::new();
    let mut net5_all = Vec::new();
    let mut net6_all = Vec::new();
    let mut net7_all = Vec::new();
    let mut net7_replay_drops = 0u64;
    let mut net7_self_loops = 0usize;
    let mut idle_soak_metrics = None;

    for loop_idx in 0..args.loops {
        let is_last = loop_idx + 1 == args.loops;
        eprintln!("[sniffer] loop {}/{} starting...", loop_idx + 1, args.loops);

        let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
        let net1 = run_net1_lan_clique(&args.out_dir, true).await;
        *per_network_wall_ms.entry("net1_lan_clique".into()).or_default() +=
            t0.elapsed().as_secs_f64() * 1000.0;
        *per_network_cpu_ms.entry("net1_lan_clique".into()).or_default() +=
            (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0 / (clk_tck_hz as f64);
        eprintln!("[sniffer] net1_lan_clique captured {} pkts", net1.packets.len());
        net1_all.extend(net1.packets.clone());

        if is_last && !args.skip_idle_soak {
            let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
            let (n6_pkts, metrics) = run_net6_idle_soak(net1).await;
            *per_network_wall_ms.entry("net6_idle_soak".into()).or_default() +=
                t0.elapsed().as_secs_f64() * 1000.0;
            *per_network_cpu_ms.entry("net6_idle_soak".into()).or_default() +=
                (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0
                    / (clk_tck_hz as f64);
            eprintln!("[sniffer] net6_idle_soak captured {} pkts", n6_pkts.len());
            net6_all.extend(n6_pkts);
            idle_soak_metrics = Some(metrics);
        } else {
            drop(net1);
        }

        let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
        let n2 = run_net2_relay_diode_nat(&args.out_dir).await;
        *per_network_wall_ms.entry("net2_relay_diode_nat".into()).or_default() +=
            t0.elapsed().as_secs_f64() * 1000.0;
        *per_network_cpu_ms.entry("net2_relay_diode_nat".into()).or_default() +=
            (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0 / (clk_tck_hz as f64);
        eprintln!("[sniffer] net2_relay_diode_nat captured {} pkts", n2.len());
        net2_all.extend(n2);

        let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
        let n3 = run_net3_lossy_wan_media_arq(&args.out_dir).await;
        *per_network_wall_ms
            .entry("net3_lossy_wan_media_arq".into())
            .or_default() += t0.elapsed().as_secs_f64() * 1000.0;
        *per_network_cpu_ms
            .entry("net3_lossy_wan_media_arq".into())
            .or_default() += (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0
            / (clk_tck_hz as f64);
        eprintln!("[sniffer] net3_lossy_wan_media_arq captured {} pkts", n3.len());
        net3_all.extend(n3);

        let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
        let n4 = run_net4_multihop_osc_custody(&args.out_dir).await;
        *per_network_wall_ms
            .entry("net4_multihop_osc_custody".into())
            .or_default() += t0.elapsed().as_secs_f64() * 1000.0;
        *per_network_cpu_ms
            .entry("net4_multihop_osc_custody".into())
            .or_default() += (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0
            / (clk_tck_hz as f64);
        eprintln!("[sniffer] net4_multihop_osc_custody captured {} pkts", n4.len());
        net4_all.extend(n4);

        let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
        let n5 = run_net5_shadow_tcp_and_dht().await;
        *per_network_wall_ms
            .entry("net5_shadow_tcp_and_dht".into())
            .or_default() += t0.elapsed().as_secs_f64() * 1000.0;
        *per_network_cpu_ms
            .entry("net5_shadow_tcp_and_dht".into())
            .or_default() += (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0
            / (clk_tck_hz as f64);
        eprintln!("[sniffer] net5_shadow_tcp_and_dht captured {} pkts", n5.len());
        net5_all.extend(n5);

        let (t0, c0) = (Instant::now(), read_proc_self_cpu_ticks());
        let (n7, n7_replays, n7_loops) = run_net7_multislot_keyed_relay().await;
        *per_network_wall_ms
            .entry("net7_multislot_keyed_relay".into())
            .or_default() += t0.elapsed().as_secs_f64() * 1000.0;
        *per_network_cpu_ms
            .entry("net7_multislot_keyed_relay".into())
            .or_default() += (read_proc_self_cpu_ticks().saturating_sub(c0) as f64) * 1000.0
            / (clk_tck_hz as f64);
        eprintln!(
            "[sniffer] net7_multislot_keyed_relay captured {} pkts (replay_drops={n7_replays}, self_loops={n7_loops})",
            n7.len()
        );
        net7_all.extend(n7);
        net7_replay_drops += n7_replays;
        net7_self_loops += n7_loops;
    }

    let total_wall_ms = total_t0.elapsed().as_secs_f64() * 1000.0;
    let total_cpu_ticks = read_proc_self_cpu_ticks().saturating_sub(total_cpu_t0);
    let total_cpu_ms = (total_cpu_ticks as f64) * 1000.0 / (clk_tck_hz as f64);

    let pcap_sets: [(&str, &Vec<CapturedWirePacket>); 7] = [
        ("net1_lan_clique", &net1_all),
        ("net2_relay_diode_nat", &net2_all),
        ("net3_lossy_wan_media_arq", &net3_all),
        ("net4_multihop_osc_custody", &net4_all),
        ("net5_shadow_tcp_and_dht", &net5_all),
        ("net6_idle_soak", &net6_all),
        ("net7_multislot_keyed_relay", &net7_all),
    ];

    let mut network_stats = Vec::with_capacity(7);
    let mut combined_pkts = Vec::new();
    for (name, pkts) in &pcap_sets {
        let pcap_path = args.out_dir.join(format!("{name}.pcap"));
        write_pcap_raw_ip(&pcap_path, pkts).expect("write pcap");
        network_stats.push(analyze_packets(name, pkts));
        combined_pkts.extend(pkts.iter().cloned());
    }

    let combined = analyze_packets("combined", &combined_pkts);
    let combined_udp_pkts: Vec<CapturedWirePacket> = combined_pkts
        .iter()
        .filter(|p| p.proto == CapturedL4Proto::Udp)
        .cloned()
        .collect();
    let combined_udp_only = analyze_packets("combined_udp_only", &combined_udp_pkts);
    let net2_quic_mimic_count = net2_all
        .iter()
        .filter(|p| {
            p.proto == CapturedL4Proto::Udp
                && unwrap_quic_mimic_datagram(&p.payload).len() < p.payload.len()
        })
        .count();
    let net2_native_udp_count = net2_all
        .iter()
        .filter(|p| p.proto == CapturedL4Proto::Udp)
        .count()
        .saturating_sub(net2_quic_mimic_count);
    eprintln!(
        "[sniffer] net2_relay_diode_nat framing: quic_mimic={net2_quic_mimic_count}, native_whitened={net2_native_udp_count}"
    );
    let mb_per_cpu_sec = if total_cpu_ms > 0.0 {
        (combined.total_payload_bytes as f64 / (1024.0 * 1024.0)) / (total_cpu_ms / 1000.0)
    } else {
        0.0
    };
    let cpu_profile = CpuProfileMetrics {
        build_profile: if cfg!(debug_assertions) {
            "debug".to_string()
        } else {
            "release (opt-level=3, lto=fat)".to_string()
        },
        wall_ms: total_wall_ms,
        cpu_ms: total_cpu_ms,
        cpu_ticks: total_cpu_ticks,
        clk_tck_hz,
        total_packets: combined.packet_count,
        total_payload_bytes: combined.total_payload_bytes,
        mb_per_cpu_sec,
        net7_replay_drops,
        total_self_loop_packets: combined.self_loop_packets,
        per_network_wall_ms,
        per_network_cpu_ms,
    };
    let report = SnifferReport {
        cpu_profile,
        networks: network_stats,
        combined,
        combined_udp_only,
        idle_soak: idle_soak_metrics,
    };

    let json_path = args.out_dir.join("sniffer_report.json");
    let md_path = args.out_dir.join("sniffer_report.md");
    fs::write(
        &json_path,
        serde_json::to_string_pretty(&report).expect("serialize report"),
    )
    .expect("write sniffer_report.json");
    let md = render_markdown_report(&report);
    fs::write(&md_path, &md).expect("write sniffer_report.md");

    let _ = fs::remove_dir_all(args.out_dir.join(".sniffer_vaults"));
    println!("{md}");
    eprintln!(
        "[sniffer] net7_multislot_keyed_relay summary: replay_drops={net7_replay_drops}, self_loops={net7_self_loops}"
    );
    eprintln!(
        "[sniffer] wrote reports & 7 pcaps to {}",
        args.out_dir.display()
    );
    if args.ci_gate {
        match enforce_ci_gates(&report) {
            Ok(()) => {
                eprintln!("[sniffer] CI release profiling gate PASSED (all entropy, self-loop, replay, idle-soak, and CPU invariants met).");
            }
            Err(failures) => {
                for f in &failures {
                    eprintln!("[sniffer] CI GATE FAILURE: {f}");
                }
                std::process::exit(1);
            }
        }
    }
}
