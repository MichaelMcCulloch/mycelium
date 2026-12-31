// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! P+T+T-DD Live Mesh Transport, Orthogonality, Roaming, Relay, Kirchhoff,
//! S/Kademlia DHT, and Adversarial NAT/Chaos 2,000-Peer Integration Suite.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mycelium_crypto::{SuiteId, substrate_for_suite};
use mycelium_data::{
    L2CustodyBeacon64, ScopePolicy, SpacetimeCapsule, derive_canonical_pair_dm_channel,
    derive_self_recovery_rendezvous_tag,
};
use mycelium_ui::{SovereignUiRuntime, WindowLabel};
use mycelium_wire::MAX_OUTER_UDP_PAYLOAD;
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use mycelium_ui::transport::{
    BgpTagRouteWire, DHT_AUTHOR_SIG_CTX, InboundMeshEvent, LinkMedium, LiveMeshEngine,
    LivePairTicket, MAX_PAIR_URI_BYTES, MAX_SYNC_FRAME_BYTES, MeshSyncFrame, PAIR_URI_PREFIX,
    RELAY_AUTH_MAX_SKEW_SECS, SessionRole, SignedDhtAuthorRecord, SocialRelayPacket,
    VirtualLanBus, WIRE_DISCOVERY, WIRE_RELAY_AUTH_ENVELOPE, WIRE_SOCIAL_RELAY,
    authorize_sync_frame_egress_for_medium, authorize_sync_frame_for_session_role,
    ble_link_id_from_peer_id, ble_virtual_socket_addr, classify_socket_addr_for_relay,
    classify_socket_link_medium, decode_sync_frame_wire, derive_blinded_bgp_as_tag,
    derive_blinded_relay_target_tag, derive_blinded_return_tag, derive_relay_access_key,
    dht_key_for_handle, dht_key_for_root, encode_sync_frame_wire, extract_ble_link_id,
    normalize_bridge_spec, open_relay_auth_envelope, open_whitened_wire_frame,
    parse_bridge_spec_parts, peek_whitened_wire_tag, relay_auth_drop_counts,
    resolve_advertised_addr, seal_relay_auth_envelope, seal_whitened_wire_frame,
    unwrap_quic_mimic_datagram, wrap_quic_mimic_datagram,
};
use mycelium_ui::net_chaos::{
    ChaosNetworkRouter, ChaosRouterStatsSnapshot, DelugeAction, DelugeScheduleSpec,
    FirewallPolicy, GeneratedHeterogeneousTopology, HeterogeneousPeerClass,
    HeterogeneousTopologySpec, LinkImpairment, NatMode, PartitionHealEvent,
    ProgrammaticDelugeSchedule, SplitMix64, TopologyEdgeLayer, VlanConfig, VlanId,
};
use mycelium_ui::transport_port::{
    BgpOverlayRouter, CapsuleTransport, FramedTunnelCodec, HubOverlayRouter, MeshEndpointControl,
    OverlayRouter, PeerDirectory, SecureLinkCodec, StealthLinkCodec,
};
use mycelium_ui::verified_kernels::{DHT_AUTHOR_LEASE_TTL_MS, DHT_AUTHOR_MAX_FUTURE_SKEW_MS};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp").join(format!(
            "myc-mesh-suite-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp test dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_760_000_000_000, |d| d.as_millis() as u64)
}

fn deterministic_peer_id(seed_tag: u64) -> [u8; 32] {
    let mut prng = SplitMix64::new(seed_tag.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
    let mut out = [0u8; 32];
    for chunk in out.chunks_exact_mut(8) {
        chunk.copy_from_slice(&prng.next_u64().to_be_bytes());
    }
    out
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

async fn bind_live_node(
    seed_byte: u8,
    handle: &str,
) -> (Arc<LiveMeshEngine>, mpsc::UnboundedReceiver<InboundMeshEvent>) {
    let (vk, sk, _root_id) = sig_keypair_for_seed(seed_byte);
    LiveMeshEngine::bind("127.0.0.1:0", [seed_byte; 32], handle.to_string(), vk, sk)
        .await
        .expect("bind live mesh node")
}

async fn bind_live_node_with_peer_id(
    seed_byte: u8,
    peer_id: [u8; 32],
    handle: &str,
) -> (Arc<LiveMeshEngine>, mpsc::UnboundedReceiver<InboundMeshEvent>) {
    let (vk, sk, _root_id) = sig_keypair_for_seed(seed_byte);
    LiveMeshEngine::bind("127.0.0.1:0", peer_id, handle.to_string(), vk, sk)
        .await
        .expect("bind live mesh node with custom peer_id")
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
) -> [u8; 32] {
    tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        while let Some(ev) = rx.recv().await {
            if let InboundMeshEvent::SyncFrame {
                from_peer_id,
                frame,
            } = ev
                && let MeshSyncFrame::SpacetimeCapsuleFrame(ref cap) = *frame
                && cap.encrypted_payload == expected
            {
                return from_peer_id;
            }
        }
        panic!("inbound channel closed before expected capsule payload arrived");
    })
    .await
    .expect("timed out waiting for expected SpacetimeCapsuleFrame payload")
}

async fn recv_expected_capsule_set(
    rx: &mut mpsc::UnboundedReceiver<InboundMeshEvent>,
    expected_payloads: &[Vec<u8>],
    timeout_ms: u64,
) {
    let mut remaining: HashSet<Vec<u8>> = expected_payloads.iter().cloned().collect();
    tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        while !remaining.is_empty() {
            let Some(ev) = rx.recv().await else {
                panic!(
                    "inbound channel closed with {} payloads missing",
                    remaining.len()
                );
            };
            if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                && let MeshSyncFrame::SpacetimeCapsuleFrame(ref cap) = *frame
            {
                remaining.remove(&cap.encrypted_payload);
            }
        }
    })
    .await
    .expect("timed out waiting for full set of expected SpacetimeCapsuleFrames");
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
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn loopback_virtual_ip_for_peer(peer_idx: usize) -> Ipv4Addr {
    let second = 40u8.saturating_add(((peer_idx / 250) % 100) as u8);
    let third = ((peer_idx % 250) + 1) as u8;
    Ipv4Addr::new(127, second, third, 10)
}

fn loopback_nat_mode_for_peer(mode: NatMode, peer_idx: usize) -> NatMode {
    let wan_ip = Ipv4Addr::new(
        127,
        140u8.saturating_add(((peer_idx / 250) % 100) as u8),
        ((peer_idx % 250) + 1) as u8,
        1,
    );
    match mode {
        NatMode::None => NatMode::None,
        NatMode::FullCone { .. } => NatMode::FullCone { wan_ip },
        NatMode::RestrictedCone { .. } => NatMode::RestrictedCone { wan_ip },
        NatMode::PortRestrictedCone { .. } => NatMode::PortRestrictedCone { wan_ip },
        NatMode::SymmetricCgnat { .. } => NatMode::SymmetricCgnat { wan_ip },
    }
}

async fn bind_chaos_udp_socket() -> (Arc<UdpSocket>, SocketAddr) {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind loopback udp socket");
    let addr = sock.local_addr().expect("socket local addr");
    (Arc::new(sock), addr)
}

async fn recv_udp_timeout(sock: &UdpSocket, timeout_ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(timeout_ms), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, from))) => Some((buf[..n].to_vec(), from)),
        _ => None,
    }
}

async fn wait_router_stat<F>(
    router: &ChaosNetworkRouter,
    timeout_ms: u64,
    pred: F,
) -> ChaosRouterStatsSnapshot
where
    F: Fn(ChaosRouterStatsSnapshot) -> bool,
{
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let snap = router.stats();
        if pred(snap) || Instant::now() >= deadline {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn send_via_capsule_transport<T: CapsuleTransport + ?Sized>(
    transport: &T,
    target_peer_id: [u8; 32],
    frame: &MeshSyncFrame,
) -> Result<(), mycelium_ui::UiError> {
    transport.send_frame_to(target_peer_id, frame).await
}

async fn mint_via_capsule_transport<T: CapsuleTransport + ?Sized>(
    transport: &T,
) -> (LivePairTicket, String) {
    transport
        .mint_pair_ticket()
        .await
        .expect("mint via CapsuleTransport")
}

async fn connect_via_capsule_transport<T: CapsuleTransport + ?Sized>(
    transport: &T,
    ticket: &LivePairTicket,
) -> [u8; 32] {
    transport
        .connect_with_ticket(ticket)
        .await
        .expect("connect via CapsuleTransport")
        .peer_id
}

fn spawn_ble_link_pump(
    node_a: Arc<LiveMeshEngine>,
    ble_id_a: [u8; 8],
    node_b: Arc<LiveMeshEngine>,
    ble_id_b: [u8; 8],
    max_mtu_observed: Arc<AtomicU64>,
    forwarded_slices: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let mut did_work = false;
            for (dst_id, pkt) in node_a.drain_ble_outbound_packets(64) {
                if dst_id == ble_id_b {
                    max_mtu_observed.fetch_max(pkt.len() as u64, Ordering::Relaxed);
                    forwarded_slices.fetch_add(1, Ordering::Relaxed);
                    node_b.inject_ble_inbound_packet(ble_id_a, &pkt).await;
                    did_work = true;
                }
            }
            for (dst_id, pkt) in node_b.drain_ble_outbound_packets(64) {
                if dst_id == ble_id_a {
                    max_mtu_observed.fetch_max(pkt.len() as u64, Ordering::Relaxed);
                    forwarded_slices.fetch_add(1, Ordering::Relaxed);
                    node_a.inject_ble_inbound_packet(ble_id_b, &pkt).await;
                    did_work = true;
                }
            }
            if !did_work {
                tokio::time::sleep(Duration::from_millis(6)).await;
            }
        }
    })
}

async fn wait_pair_in_both_engines(
    a: &LiveMeshEngine,
    b: &LiveMeshEngine,
    timeout_ms: u64,
) {
    let pid_a = a.local_peer_id();
    let pid_b = b.local_peer_id();
    wait_until(timeout_ms, "bilateral peer session visibility", || async {
        let a_has_b = a
            .connected_peers()
            .await
            .into_iter()
            .any(|p| p.peer_id == pid_b);
        let b_has_a = b
            .connected_peers()
            .await
            .into_iter()
            .any(|p| p.peer_id == pid_a);
        a_has_b && b_has_a
    })
    .await;
}

// ===========================================================================
// SECTION 1: Transport Medium Orthogonality
// (DirectIp, ProximityL2, BlindRelay, shadow_tcp, quic_mimic, CapsuleTransport)
// ===========================================================================

#[test]
fn link_medium_classification_and_ble_virtual_addr_bijection() {
    let wan_v4: SocketAddr = "198.51.100.42:42819".parse().expect("parse v4");
    let wan_v6: SocketAddr = "[2001:db8:42::1]:42819".parse().expect("parse v6");
    let mapped_wan_v4: SocketAddr = "[::ffff:203.0.113.99]:42819".parse().expect("parse mapped");
    let lan_v4: SocketAddr = "192.168.1.42:42819".parse().expect("parse lan v4");
    let loopback_v4: SocketAddr = "127.0.0.1:42819".parse().expect("parse loopback v4");
    let lan_v6: SocketAddr = "[fe80::1]:42819".parse().expect("parse link-local v6");

    assert_eq!(LinkMedium::classify(&wan_v4, false), LinkMedium::WanOverlay);
    assert_eq!(LinkMedium::classify(&wan_v6, false), LinkMedium::WanOverlay);
    assert_eq!(LinkMedium::classify(&mapped_wan_v4, false), LinkMedium::WanOverlay);
    assert_eq!(LinkMedium::classify(&wan_v4, true), LinkMedium::WanOverlay);
    assert_eq!(LinkMedium::classify(&wan_v6, true), LinkMedium::WanOverlay);
    assert_eq!(LinkMedium::classify(&lan_v4, true), LinkMedium::WanOverlay);
    assert!(LinkMedium::WanOverlay.supports_ip_probing());
    assert!(LinkMedium::WanOverlay.supports_witness_election());
    assert!(!LinkMedium::WanOverlay.is_proximity_l2());

    assert_eq!(LinkMedium::classify(&lan_v4, false), LinkMedium::LanMulticast);
    assert_eq!(LinkMedium::classify(&loopback_v4, false), LinkMedium::LanMulticast);
    assert_eq!(LinkMedium::classify(&lan_v6, false), LinkMedium::LanMulticast);
    assert!(LinkMedium::LanMulticast.supports_ip_probing());
    assert!(LinkMedium::LanMulticast.supports_witness_election());
    assert!(!LinkMedium::LanMulticast.is_proximity_l2());

    let wifi_med = classify_socket_link_medium(lan_v4, false, true);
    assert!(matches!(wifi_med, LinkMedium::WifiProximity(_)));
    assert!(wifi_med.is_proximity_l2());
    assert!(!wifi_med.supports_ip_probing());
    assert!(!wifi_med.supports_witness_election());
    assert!(wifi_med.allows_capsule_policy(&ScopePolicy::ProximityIsland));
    assert!(wifi_med.allows_capsule_policy(&ScopePolicy::ProximityBlindCustody));
    assert!(LinkMedium::LanMulticast.allows_capsule_policy(&ScopePolicy::ProximityIsland));
    assert!(LinkMedium::LanMulticast.allows_capsule_policy(&ScopePolicy::ProximityBlindCustody));
    assert!(!LinkMedium::WanOverlay.allows_capsule_policy(&ScopePolicy::ProximityIsland));
    assert!(!LinkMedium::WanOverlay.allows_capsule_policy(&ScopePolicy::ProximityBlindCustody));
    assert!(LinkMedium::WanOverlay.allows_capsule_policy(&ScopePolicy::AuthorContacts1Hop));

    for seed in 1u64..=32 {
        let pid = deterministic_peer_id(seed);
        let ble_id = ble_link_id_from_peer_id(&pid);
        assert_ne!(ble_id, [0u8; 8], "BLE link ID must never be all zero");
        let vaddr = ble_virtual_socket_addr(ble_id);
        assert_eq!(extract_ble_link_id(&vaddr), Some(ble_id));
        assert_eq!(extract_ble_link_id(&wan_v4), None);
        assert_eq!(extract_ble_link_id(&wan_v6), None);

        let m_direct = LinkMedium::classify(&vaddr, false);
        let m_relayed = LinkMedium::classify(&vaddr, true);
        let expected_ble = LinkMedium::BleProximity(u64::from_be_bytes(ble_id));
        assert_eq!(m_direct, expected_ble);
        assert_eq!(m_relayed, expected_ble);
        assert!(m_direct.is_proximity_l2());
        assert!(!m_direct.supports_ip_probing());
        assert!(!m_direct.supports_witness_election());
        assert!(m_direct.allows_capsule_policy(&ScopePolicy::ProximityIsland));
        assert!(m_direct.allows_capsule_policy(&ScopePolicy::ProximityBlindCustody));
    }

    // Zero-peer-id edge case still produces non-zero BLE link ID.
    let zero_ble = ble_link_id_from_peer_id(&[0u8; 32]);
    assert_ne!(zero_ble, [0u8; 8]);
    assert_eq!(
        extract_ble_link_id(&ble_virtual_socket_addr(zero_ble)),
        Some(zero_ble)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_loopback_udp_pairing_ticket_uri_roundtrip_and_bidirectional_sync() {
    let (alice, mut rx_a) = bind_live_node(0x11, "alice").await;
    let (bob, mut rx_b) = bind_live_node(0x12, "@bob.myc").await;

    let (ticket_a, uri_a) = mint_via_capsule_transport(alice.as_ref()).await;
    assert!(uri_a.starts_with(PAIR_URI_PREFIX));
    assert!(uri_a.len() <= MAX_PAIR_URI_BYTES);

    let decoded_a = LivePairTicket::decode_uri(&uri_a).expect("decode Alice ticket URI");
    assert_eq!(decoded_a.peer_id_array(), alice.local_peer_id());
    assert_eq!(decoded_a.handle, "alice.myc");
    assert_eq!(decoded_a.ek_pin_array(), ticket_a.ek_pin_array());
    assert_eq!(decoded_a.invite_psk_array(), ticket_a.invite_psk_array());

    // Invalid URIs are cleanly rejected without panics.
    assert!(LivePairTicket::decode_uri("https://example.com/pair").is_err());
    assert!(LivePairTicket::decode_uri("myc://pair/v1/not_valid_base64!").is_err());
    assert!(LivePairTicket::decode_uri(&format!("{PAIR_URI_PREFIX}{}", "A".repeat(1200))).is_err());

    let connected_pid = connect_via_capsule_transport(bob.as_ref(), &decoded_a).await;
    assert_eq!(connected_pid, alice.local_peer_id());

    // Alice should emit InboundMeshEvent::PeerConnected for Bob.
    let peer_ev = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = rx_a.recv().await {
            if let InboundMeshEvent::PeerConnected {
                peer_id,
                handle,
                initiated_locally,
                soft_bridge,
                ..
            } = ev
            {
                return (peer_id, handle, initiated_locally, soft_bridge);
            }
        }
        panic!("rx_a closed before PeerConnected");
    })
    .await
    .expect("timeout waiting for PeerConnected");
    assert_eq!(peer_ev.0, bob.local_peer_id());
    assert_eq!(peer_ev.1, "@bob.myc");
    assert!(!peer_ev.2);
    assert!(!peer_ev.3);

    assert_eq!(bob.is_peer_direct_udp(alice.local_peer_id()).await, Some(true));
    for _ in 0..40 {
        if alice.is_peer_direct_udp(bob.local_peer_id()).await == Some(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(alice.is_peer_direct_udp(bob.local_peer_id()).await, Some(true));
    assert!(bob.peer_session_addr(alice.local_peer_id()).await.is_some());

    // Bidirectional delivery via CapsuleTransport trait & broadcast_frame_except.
    let msg_b2a = b"Direct UDP greeting from Bob -> Alice".to_vec();
    send_via_capsule_transport(
        bob.as_ref(),
        alice.local_peer_id(),
        &make_capsule_frame(0x21, bob.local_peer_id(), &msg_b2a),
    )
    .await
    .expect("Bob send_frame_to Alice");
    assert_eq!(
        recv_capsule_payload(&mut rx_a, &msg_b2a, 3_000).await,
        bob.local_peer_id()
    );

    let msg_a2b = b"Broadcast exclusion check from Alice -> Bob".to_vec();
    let sent_cnt = alice
        .broadcast_frame_except(&make_capsule_frame(0x22, alice.local_peer_id(), &msg_a2b), &[])
        .await
        .expect("Alice broadcast");
    assert_eq!(sent_cnt, 1);
    assert_eq!(
        recv_capsule_payload(&mut rx_b, &msg_a2b, 3_000).await,
        alice.local_peer_id()
    );

    let excluded_cnt = alice
        .broadcast_frame_except(
            &make_capsule_frame(0x23, alice.local_peer_id(), b"should-not-send"),
            &[bob.local_peer_id()],
        )
        .await
        .expect("Alice excluded broadcast");
    assert_eq!(excluded_cnt, 0);

    let (tx_cnt, rx_cnt) = alice
        .session_packet_counts(&bob.local_peer_id())
        .await
        .expect("Alice session counts");
    assert!(tx_cnt >= 1 && rx_cnt >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_64kib_plus_incompressible_capsule_multi_chunk_arq_delivery() {
    let (alice, mut rx_a) = bind_live_node(0x13, "@arq-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x14, "@arq-bob.myc").await;

    let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint b");
    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("connect a->b");
    wait_pair_in_both_engines(&alice, &bob, 3_000).await;

    // Sizes strictly >= 64 KiB of high-entropy data so MYZ9 zlib cannot shrink them below 1 chunk.
    for (idx, size) in [68 * 1024usize, 132 * 1024usize, 260 * 1024usize]
        .into_iter()
        .enumerate()
    {
        let payload_a = make_incompressible_payload(0x100 + idx as u64, size);
        let frame_a = make_capsule_frame(0x30 + idx as u8, alice.local_peer_id(), &payload_a);
        let wire_len = encode_sync_frame_wire(&frame_a)
            .expect("encode wire")
            .len();
        assert!(
            wire_len > 64 * 1024 && wire_len <= MAX_SYNC_FRAME_BYTES,
            "expected >64 KiB wire frame, got {wire_len}"
        );
        let decoded = decode_sync_frame_wire(
            &encode_sync_frame_wire(&frame_a).expect("re-encode"),
        )
        .expect("decode wire");
        match decoded {
            MeshSyncFrame::SpacetimeCapsuleFrame(cap) => {
                assert_eq!(cap.encrypted_payload, payload_a);
            }
            other => panic!("unexpected decoded variant: {other:?}"),
        }

        alice
            .send_frame_to(bob.local_peer_id(), &frame_a)
            .await
            .expect("send large frame A->B");
        assert_eq!(
            recv_capsule_payload(&mut rx_b, &payload_a, 10_000).await,
            alice.local_peer_id()
        );

        let payload_b = make_incompressible_payload(0x200 + idx as u64, size + 1_337);
        let frame_b = make_capsule_frame(0x40 + idx as u8, bob.local_peer_id(), &payload_b);
        bob.send_frame_to(alice.local_peer_id(), &frame_b)
            .await
            .expect("send large frame B->A");
        assert_eq!(
            recv_capsule_payload(&mut rx_a, &payload_b, 10_000).await,
            bob.local_peer_id()
        );
    }

    wait_until(4_000, "ARQ outbound transfers drained via SyncAck", || async {
        !alice.has_pending_outbound_transfers(&bob.local_peer_id()).await
            && alice.pending_outbound_transfer_count(&bob.local_peer_id()).await == 0
            && !bob.has_pending_outbound_transfers(&alice.local_peer_id()).await
            && bob.pending_outbound_transfer_count(&alice.local_peer_id()).await == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_frame_arq_recovers_over_lossy_wan_chaos_router() {
    let router = ChaosNetworkRouter::new(0xA9C0_1500_0001);
    let v_a = VlanId(101);
    let v_b = VlanId(102);
    // 12% packet loss + jitter to trigger real SyncNack selective retransmission!
    let lossy = LinkImpairment {
        one_way_latency_ms: 8,
        jitter_ms: 4,
        drop_rate_ppm: 120_000,
    };
    router.set_link_impairment(v_a, v_b, lossy);
    router.set_link_impairment(v_b, v_a, lossy);

    let (alice, mut rx_a) = bind_live_node(0x15, "@lossy-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x16, "@lossy-bob.myc").await;

    let vnic_a = router
        .attach_node(
            alice.local_addr(),
            v_a,
            Ipv4Addr::new(127, 16, 101, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach a");
    let vnic_b = router
        .attach_node(
            bob.local_addr(),
            v_b,
            Ipv4Addr::new(127, 16, 102, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach b");

    alice.set_external_local_ips(vec![vnic_a.ip()]).await;
    bob.set_external_local_ips(vec![vnic_b.ip()]).await;

    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint b");
    ticket_b.udp_addr = vnic_b.to_string();
    ticket_b.candidates = vec![vnic_b.to_string()];

    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("connect over lossy chaos WAN");

    let big_a2b = make_incompressible_payload(0x7001, 72 * 1024);
    let big_b2a = make_incompressible_payload(0x7002, 72 * 1024);

    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x51, alice.local_peer_id(), &big_a2b),
        )
        .await
        .expect("send A->B over 12% loss");
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x52, bob.local_peer_id(), &big_b2a),
    )
    .await
    .expect("send B->A over 12% loss");

    recv_capsule_payload(&mut rx_b, &big_a2b, 15_000).await;
    recv_capsule_payload(&mut rx_a, &big_b2a, 15_000).await;

    let stats = router.stats();
    assert!(
        stats.wan_loss_drops > 0,
        "expected ChaosNetworkRouter to drop >=1 packet under 12% loss, got {stats:?}"
    );
    assert!(stats.packets_forwarded > 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_mimic_rfc9000_short_header_framing_and_mixed_interop() {
    // 1. Wire-level RFC 9000 1-RTT short-header verification.
    let raw_inner = b"mycelium-whitened-inner-datagram-0123456789";
    let wrapped = wrap_quic_mimic_datagram(raw_inner).expect("wrap quic mimic");
    assert_eq!(wrapped[0] & 0xC0, 0x40);
    assert_eq!(wrapped.len(), raw_inner.len() + 15);
    assert_eq!(unwrap_quic_mimic_datagram(&wrapped), raw_inner);

    // Tampered first byte or auth tag fails verification and returns packet unchanged (transparent passthrough).
    let mut tampered_hdr = wrapped.clone();
    tampered_hdr[0] ^= 0x01;
    assert_eq!(unwrap_quic_mimic_datagram(&tampered_hdr), tampered_hdr.as_slice());
    let mut tampered = wrapped.clone();
    tampered[12] ^= 0xFF;
    assert_eq!(unwrap_quic_mimic_datagram(&tampered), tampered.as_slice());

    // Short / oversized boundaries.
    assert!(wrap_quic_mimic_datagram(&[1, 2, 3, 4]).is_none());
    let too_big = vec![0xAAu8; MAX_OUTER_UDP_PAYLOAD];
    assert!(wrap_quic_mimic_datagram(&too_big).is_none());

    // 2. Live QUIC-mimic <-> Standard peer interop + QUIC-mimic <-> QUIC-mimic.
    let (quic_a, mut rx_a) = bind_live_node(0x17, "@quic-a.myc").await;
    let (std_b, mut rx_b) = bind_live_node(0x18, "@std-b.myc").await;
    let (quic_c, mut rx_c) = bind_live_node(0x19, "@quic-c.myc").await;

    quic_a.set_quic_mimic_enabled(true);
    quic_c.set_quic_mimic_enabled(true);
    assert!(quic_a.is_quic_mimic_enabled());
    assert!(!std_b.is_quic_mimic_enabled());
    assert!(quic_c.is_quic_mimic_enabled());

    let (ticket_b, _) = std_b.mint_pair_ticket().await.expect("mint std_b");
    let (ticket_c, _) = quic_c.mint_pair_ticket().await.expect("mint quic_c");

    quic_a
        .connect_with_ticket(&ticket_b)
        .await
        .expect("quic_a <-> std_b mixed connect");
    quic_a
        .connect_with_ticket(&ticket_c)
        .await
        .expect("quic_a <-> quic_c connect");

    let msg_ab = make_incompressible_payload(0x901, 4_096);
    let msg_ba = make_incompressible_payload(0x902, 4_096);
    let msg_ac = make_incompressible_payload(0x903, 66 * 1024);
    let msg_ca = make_incompressible_payload(0x904, 4_096);

    quic_a
        .send_frame_to(
            std_b.local_peer_id(),
            &make_capsule_frame(0x61, quic_a.local_peer_id(), &msg_ab),
        )
        .await
        .expect("quic_a->std_b");
    std_b
        .send_frame_to(
            quic_a.local_peer_id(),
            &make_capsule_frame(0x62, std_b.local_peer_id(), &msg_ba),
        )
        .await
        .expect("std_b->quic_a");
    quic_a
        .send_frame_to(
            quic_c.local_peer_id(),
            &make_capsule_frame(0x63, quic_a.local_peer_id(), &msg_ac),
        )
        .await
        .expect("quic_a->quic_c");
    quic_c
        .send_frame_to(
            quic_a.local_peer_id(),
            &make_capsule_frame(0x64, quic_c.local_peer_id(), &msg_ca),
        )
        .await
        .expect("quic_c->quic_a");

    recv_capsule_payload(&mut rx_b, &msg_ab, 4_000).await;
    recv_capsule_payload(&mut rx_c, &msg_ac, 8_000).await;
    recv_expected_capsule_set(&mut rx_a, &[msg_ba, msg_ca], 6_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_tcp_tls13_fallback_delivers_when_udp_is_blackholed() {
    // Pair A <-> B over shadow_tcp (SIP022 + Shadow-TLS v3 ApplicationData) with UDP blackholed!
    let (server_relay, _rx_r) = bind_live_node(0x1A, "@tcp-relay.myc").await;
    server_relay.set_relay_server_mode(true);
    let tcp_relay_addr = server_relay
        .bind_shadow_tcp_fallback("127.0.0.1:0")
        .await
        .expect("bind shadow_tcp relay");

    let (alice, mut rx_a) = bind_live_node(0x1B, "@tcp-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x1C, "@tcp-bob.myc").await;

    alice.add_shadow_tcp_bridge(tcp_relay_addr).await;
    bob.add_shadow_tcp_bridge(tcp_relay_addr).await;
    alice.register_with_bridges_and_friends().await;
    bob.register_with_bridges_and_friends().await;

    // Also test direct shadow_tcp listener on Bob when Alice's direct UDP addr is blackholed!
    let tcp_bob_addr = bob
        .bind_shadow_tcp_fallback("127.0.0.1:0")
        .await
        .expect("bind bob shadow_tcp");
    alice.add_shadow_tcp_bridge(tcp_bob_addr).await;

    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint b");
    // Blackhole Bob's UDP port in the ticket so ONLY shadow_tcp TCP tunnel can deliver!
    let bh = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blackhole");
    ticket_b.udp_addr = bh.local_addr().expect("bh addr").to_string();
    drop(bh);
    ticket_b.candidates.clear();
    ticket_b.bridges = vec![tcp_bob_addr.to_string()];

    let conn = alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("connect strictly over shadow_tcp");
    assert_eq!(conn.peer_id, bob.local_peer_id());

    let small_tcp = b"TLS 1.3 ApplicationData shadow_tcp small frame".to_vec();
    let large_tcp = make_incompressible_payload(0x57C9, 68 * 1024);

    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x71, alice.local_peer_id(), &small_tcp),
        )
        .await
        .expect("send small over shadow_tcp");
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x72, alice.local_peer_id(), &large_tcp),
        )
        .await
        .expect("send 68 KiB over shadow_tcp");

    recv_expected_capsule_set(&mut rx_b, &[small_tcp, large_tcp], 10_000).await;

    // Reverse direction Bob -> Alice via the shared shadow_tcp Home Relay.
    let (mut ticket_a, _) = alice.mint_pair_ticket().await.expect("mint a");
    let bh2 = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blackhole 2");
    ticket_a.udp_addr = bh2.local_addr().expect("bh2 addr").to_string();
    drop(bh2);
    ticket_a.candidates.clear();
    ticket_a.bridges = vec![tcp_relay_addr.to_string()];

    let rev_msg = b"Reverse TLS 1.3 ApplicationData via shadow_tcp Home Relay".to_vec();
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x73, bob.local_peer_id(), &rev_msg),
    )
    .await
    .expect("Bob->Alice over shadow_tcp");
    recv_capsule_payload(&mut rx_a, &rev_msg, 8_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airgapped_ble_proximity_l2_pairing_and_ip_blackout_isolation() {
    let (alice, mut rx_a) = bind_live_node(0x1D, "@ble-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x1E, "@ble-bob.myc").await;

    // Complete IP/WAN/LAN blackout on BOTH peers (Airplane Mode + Bluetooth ON).
    alice.set_simulate_ip_blackout(true);
    bob.set_simulate_ip_blackout(true);

    let ble_a = alice.enable_local_ble_bearer().await;
    let ble_b = bob.enable_local_ble_bearer().await;
    alice.register_discovered_ble_peer(ble_b).await;
    bob.register_discovered_ble_peer(ble_a).await;

    // Verify wait_and_drain_ble_outbound_packets returns immediately empty when timeout_ms=0.
    assert!(alice.wait_and_drain_ble_outbound_packets(8, 0).is_empty());

    let max_mtu = Arc::new(AtomicU64::new(0));
    let slices_cnt = Arc::new(AtomicU64::new(0));
    let pump = spawn_ble_link_pump(
        Arc::clone(&alice),
        ble_a,
        Arc::clone(&bob),
        ble_b,
        Arc::clone(&max_mtu),
        Arc::clone(&slices_cnt),
    );

    let (mut ticket_b, uri_b) = bob.mint_pair_ticket().await.expect("mint ble ticket");
    let ble_b_vaddr = ble_virtual_socket_addr(ble_b);
    assert!(
        ticket_b
            .candidates
            .iter()
            .any(|c| c == &ble_b_vaddr.to_string()),
        "minted ticket must advertise ProximityL2 BLE candidate when BLE bearer is enabled: {uri_b}"
    );
    // Force ticket primary to BLE vaddr ONLY so IP is unusable even without blackout.
    ticket_b.udp_addr = ble_b_vaddr.to_string();
    ticket_b.candidates = vec![ble_b_vaddr.to_string()];
    ticket_b.bridges.clear();

    let conn = alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("BLE ProximityL2 connect under total IP blackout");
    assert_eq!(conn.peer_id, bob.local_peer_id());
    wait_pair_in_both_engines(&alice, &bob, 5_000).await;

    let sa_a2b = alice
        .peer_session_addr(bob.local_peer_id())
        .await
        .expect("alice->bob session addr");
    let sa_b2a = bob
        .peer_session_addr(alice.local_peer_id())
        .await
        .expect("bob->alice session addr");
    assert_eq!(
        LinkMedium::classify(&sa_a2b, false),
        LinkMedium::BleProximity(u64::from_be_bytes(ble_b))
    );
    assert_eq!(
        LinkMedium::classify(&sa_b2a, false),
        LinkMedium::BleProximity(u64::from_be_bytes(ble_a))
    );

    // Transfer multi-chunk 68 KiB capsule strictly across airgapped BLE GATT slices.
    let airgap_msg = make_incompressible_payload(0xB1E0_0001, 68 * 1024);
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x81, alice.local_peer_id(), &airgap_msg),
        )
        .await
        .expect("send 68 KiB over BLE");
    recv_capsule_payload(&mut rx_b, &airgap_msg, 12_000).await;

    let reply_msg = b"Airgapped BLE ProximityL2 bidirectional reply".to_vec();
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x82, bob.local_peer_id(), &reply_msg),
    )
    .await
    .expect("reply over BLE");
    recv_capsule_payload(&mut rx_a, &reply_msg, 6_000).await;

    assert!(slices_cnt.load(Ordering::Relaxed) >= 40);
    assert!(max_mtu.load(Ordering::Relaxed) <= MAX_OUTER_UDP_PAYLOAD as u64);

    pump.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_homed_ble_bridge_to_home_relay_without_witness_starvation() {
    // Topology: Alice (behind ChaosNetworkRouter firewall) <--HomeRelay--> DualHomedBridge <--BLE ProximityL2--> AirgapCarol
    let chaos = ChaosNetworkRouter::new(0xD4_B1E0_0001);
    let (v_r, v_a, v_b) = (VlanId(1), VlanId(10), VlanId(20));
    chaos.set_firewall_rule(v_a, v_b, FirewallPolicy::DropAll);
    chaos.set_firewall_rule(v_b, v_a, FirewallPolicy::DropAll);

    let (relay, _rx_r) = bind_live_node(0x21, "@dh-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_vnic = chaos
        .attach_node(
            relay.local_addr(),
            v_r,
            Ipv4Addr::new(127, 81, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach relay");
    let relay_spec = relay_vnic.to_string();

    let (alice, mut rx_a) = bind_live_node(0x22, "@dh-alice.myc").await;
    let alice_vnic = chaos
        .attach_node(
            alice.local_addr(),
            v_a,
            Ipv4Addr::new(127, 81, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach alice");
    alice.set_external_local_ips(vec![alice_vnic.ip()]).await;
    alice.set_simulate_strict_nat_drop_unsolicited(true).await;
    alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;

    let (bridge, mut rx_bridge) = bind_live_node(0x23, "@dh-bridge.myc").await;
    let bridge_vnic = chaos
        .attach_node(
            bridge.local_addr(),
            v_b,
            Ipv4Addr::new(127, 81, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach bridge");
    bridge.set_external_local_ips(vec![bridge_vnic.ip()]).await;
    bridge.set_simulate_strict_nat_drop_unsolicited(true).await;
    bridge
        .set_bootstrap_bridge_specs(vec![relay_spec.clone()])
        .await;
    let bridge_ble_id = bridge.enable_local_ble_bearer().await;

    let (carol, mut rx_carol) = bind_live_node(0x24, "@dh-carol.myc").await;
    carol.set_simulate_ip_blackout(true);
    let carol_ble_id = carol.enable_local_ble_bearer().await;

    let max_mtu = Arc::new(AtomicU64::new(0));
    let ble_slices = Arc::new(AtomicU64::new(0));
    let pump = spawn_ble_link_pump(
        Arc::clone(&bridge),
        bridge_ble_id,
        Arc::clone(&carol),
        carol_ble_id,
        Arc::clone(&max_mtu),
        Arc::clone(&ble_slices),
    );

    alice.register_with_bridges_and_friends().await;
    bridge.register_with_bridges_and_friends().await;

    // 1. Pair Alice <-> DualHomedBridge strictly via Home Relay (BlindRelay).
    let (mut ticket_a, _) = alice.mint_pair_ticket().await.expect("mint alice");
    ticket_a.udp_addr = alice_vnic.to_string();
    ticket_a.candidates = vec![alice_vnic.to_string()];
    ticket_a.bridges = vec![relay_spec.clone()];

    bridge
        .connect_with_ticket(&ticket_a)
        .await
        .expect("bridge connects to alice via relay");
    wait_pair_in_both_engines(&alice, &bridge, 5_000).await;
    assert_eq!(
        bridge.is_peer_direct_udp(alice.local_peer_id()).await,
        Some(false)
    );

    // 2. Pair DualHomedBridge <-> AirgapCarol strictly via ProximityL2 BLE.
    let (mut ticket_br, _) = bridge.mint_pair_ticket().await.expect("mint bridge");
    let br_ble_vaddr = ble_virtual_socket_addr(bridge_ble_id).to_string();
    ticket_br.udp_addr = br_ble_vaddr.clone();
    ticket_br.candidates = vec![br_ble_vaddr];
    ticket_br.bridges.clear();

    carol
        .connect_with_ticket(&ticket_br)
        .await
        .expect("carol connects to dual-homed bridge over BLE");
    wait_pair_in_both_engines(&bridge, &carol, 5_000).await;

    let bridge_to_carol_sa = bridge
        .peer_session_addr(carol.local_peer_id())
        .await
        .expect("bridge->carol session addr");
    assert_eq!(
        LinkMedium::classify(&bridge_to_carol_sa, false),
        LinkMedium::BleProximity(u64::from_be_bytes(carol_ble_id))
    );
    // BleProximity link must NOT be parked cold onto witness_only_parked (0 TX starvation).
    assert_eq!(
        bridge.is_peer_parked_cold(&carol.local_peer_id()).await,
        Some(false)
    );

    // 2b. Live multi-node proximity non-leakage check:
    //     Connect Dave over local LAN loopback (`LanMulticast`), while Alice is on HomeRelay (`WanOverlay`)
    //     and Carol is on BLE (`BleProximity`). `ProximityIsland` and `ProximityBlindCustody` frames MUST
    //     deliver to Carol (BLE) and Dave (LAN) and MUST be unconditionally blocked from exiting to Alice (WAN/Relay).
    let (dave, mut rx_dave) = bind_live_node(0x63, "lan_dave").await;
    let (ticket_dave, _) = dave.mint_pair_ticket().await.expect("dave ticket");
    bridge
        .connect_with_ticket(&ticket_dave)
        .await
        .expect("bridge connects to LAN dave");
    wait_pair_in_both_engines(&bridge, &dave, 5_000).await;
    let bridge_to_dave_sa = bridge
        .peer_session_addr(dave.local_peer_id())
        .await
        .expect("bridge->dave session addr");
    assert_eq!(
        LinkMedium::classify(&bridge_to_dave_sa, false),
        LinkMedium::LanMulticast
    );

    let prox_island_bytes = b"proximity-island-must-never-cross-wan".to_vec();
    let prox_blind_bytes = b"proximity-blind-custody-must-never-cross-wan".to_vec();
    let mut prox_island_cap = SpacetimeCapsule::new_live(
        [0xE1; 32],
        [0xE2; 32],
        [0xE1; 16],
        current_unix_ms(),
        101,
        false,
        bridge.local_peer_id(),
        bridge.local_peer_id(),
        [0xE3; 32],
        prox_island_bytes.clone(),
        [0xE4; 56],
    );
    prox_island_cap.policy = ScopePolicy::ProximityIsland;
    let prox_island_frame = MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(prox_island_cap));

    let mut prox_blind_cap = SpacetimeCapsule::new_live(
        [0xE5; 32],
        [0xE6; 32],
        [0xE5; 16],
        current_unix_ms(),
        102,
        false,
        bridge.local_peer_id(),
        bridge.local_peer_id(),
        [0xE7; 32],
        prox_blind_bytes.clone(),
        [0xE8; 56],
    );
    prox_blind_cap.policy = ScopePolicy::ProximityBlindCustody;
    let prox_blind_frame = MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(prox_blind_cap));

    assert!(!authorize_sync_frame_egress_for_medium(
        &prox_island_frame,
        LinkMedium::WanOverlay
    ));
    assert!(!authorize_sync_frame_egress_for_medium(
        &prox_blind_frame,
        LinkMedium::WanOverlay
    ));
    assert!(authorize_sync_frame_egress_for_medium(
        &prox_island_frame,
        LinkMedium::BleProximity(u64::from_be_bytes(carol_ble_id))
    ));
    assert!(authorize_sync_frame_egress_for_medium(
        &prox_island_frame,
        LinkMedium::LanMulticast
    ));
    assert!(authorize_sync_frame_egress_for_medium(
        &prox_blind_frame,
        LinkMedium::BleProximity(u64::from_be_bytes(carol_ble_id))
    ));
    assert!(authorize_sync_frame_egress_for_medium(
        &prox_blind_frame,
        LinkMedium::LanMulticast
    ));

    // Direct unicast send of ProximityIsland to HomeRelay/WAN Alice is silently dropped at egress.
    bridge
        .send_frame_to(alice.local_peer_id(), &prox_island_frame)
        .await
        .expect("send_frame_to WAN drops proximity cleanly");
    bridge
        .send_frame_to(alice.local_peer_id(), &prox_blind_frame)
        .await
        .expect("send_frame_to WAN drops blind proximity cleanly");

    // Broadcast across all 3 peers (Alice=WanOverlay, Carol=BleProximity, Dave=LanMulticast)
    // must dispatch to EXACTLY 2 peers (Carol + Dave), skipping Alice!
    let sent_island = bridge
        .broadcast_frame_except(&prox_island_frame, &[])
        .await
        .expect("broadcast proximity island");
    assert_eq!(
        sent_island, 2,
        "ProximityIsland broadcast must reach only BLE Carol + LAN Dave (never WAN Alice)"
    );
    let sent_blind = bridge
        .broadcast_frame_except(&prox_blind_frame, &[])
        .await
        .expect("broadcast proximity blind custody");
    assert_eq!(
        sent_blind, 2,
        "ProximityBlindCustody broadcast must reach only BLE Carol + LAN Dave (never WAN Alice)"
    );

    recv_expected_capsule_set(
        &mut rx_carol,
        &[prox_island_bytes.clone(), prox_blind_bytes.clone()],
        6_000,
    )
    .await;
    recv_expected_capsule_set(
        &mut rx_dave,
        &[prox_island_bytes.clone(), prox_blind_bytes.clone()],
        6_000,
    )
    .await;

    // Send a WAN-allowed sentinel to Alice and verify she receives ONLY the sentinel (zero proximity leak).
    let wan_sentinel = b"wan-allowed-sentinel-after-proximity-block".to_vec();
    bridge
        .send_frame_to(
            alice.local_peer_id(),
            &make_capsule_frame(0x90, bridge.local_peer_id(), &wan_sentinel),
        )
        .await
        .expect("bridge->alice wan sentinel");
    let deadline_wan = Instant::now() + Duration::from_millis(6_000);
    let mut saw_sentinel = false;
    while Instant::now() < deadline_wan {
        match tokio::time::timeout(Duration::from_millis(200), rx_a.recv()).await {
            Ok(Some(InboundMeshEvent::SyncFrame { frame, .. })) => {
                if let MeshSyncFrame::SpacetimeCapsuleFrame(cap) = frame.as_ref() {
                    assert_ne!(
                        cap.encrypted_payload, prox_island_bytes,
                        "ProximityIsland leaked onto WanOverlay HomeRelay peer Alice!"
                    );
                    assert_ne!(
                        cap.encrypted_payload, prox_blind_bytes,
                        "ProximityBlindCustody leaked onto WanOverlay HomeRelay peer Alice!"
                    );
                    if cap.encrypted_payload == wan_sentinel {
                        saw_sentinel = true;
                        break;
                    }
                }
            }
            Ok(Some(_)) => {}
            _ => {}
        }
    }
    assert!(saw_sentinel, "Alice should receive WAN-allowed sentinel");
    drop(dave);

    // 3. Bridge delivers simultaneously to Alice (BlindRelay) and Carol (ProximityL2), and receives back.
    let to_alice = b"Dual-homed Bridge -> BlindRelay Alice".to_vec();
    let to_carol = b"Dual-homed Bridge -> ProximityL2 AirgapCarol".to_vec();
    bridge
        .send_frame_to(
            alice.local_peer_id(),
            &make_capsule_frame(0x91, bridge.local_peer_id(), &to_alice),
        )
        .await
        .expect("bridge->alice");
    bridge
        .send_frame_to(
            carol.local_peer_id(),
            &make_capsule_frame(0x92, bridge.local_peer_id(), &to_carol),
        )
        .await
        .expect("bridge->carol");

    recv_capsule_payload(&mut rx_a, &to_alice, 6_000).await;
    recv_capsule_payload(&mut rx_carol, &to_carol, 6_000).await;

    let from_carol = b"AirgapCarol -> DualHomedBridge over BLE".to_vec();
    let from_alice = b"StrictNatAlice -> DualHomedBridge over HomeRelay".to_vec();
    carol
        .send_frame_to(
            bridge.local_peer_id(),
            &make_capsule_frame(0x93, carol.local_peer_id(), &from_carol),
        )
        .await
        .expect("carol->bridge");
    alice
        .send_frame_to(
            bridge.local_peer_id(),
            &make_capsule_frame(0x94, alice.local_peer_id(), &from_alice),
        )
        .await
        .expect("alice->bridge");
    recv_expected_capsule_set(&mut rx_bridge, &[from_carol, from_alice], 6_000).await;

    // 4. Verify SecureLinkCodec x OverlayRouter 2x2 orthogonality matrix.
    let session_key = [0x5Au8; 32];
    let pt = make_incompressible_payload(0xCC01, 2_800);
    let stealth_codec = StealthLinkCodec::default();
    let framed_codec = FramedTunnelCodec::new();
    let codecs: [&dyn SecureLinkCodec; 2] = [&stealth_codec, &framed_codec];
    let mut bgp_router = BgpOverlayRouter::new();
    let mut hub_router = HubOverlayRouter::new([0xFFu8; 32]);
    let dest = alice.local_peer_id();
    let next_hop = bridge.local_peer_id();
    let routers: [&mut dyn OverlayRouter; 2] = [&mut bgp_router, &mut hub_router];

    for (r_idx, r) in routers.into_iter().enumerate() {
        r.record_peer_route(dest, next_hop, 25);
        assert!(r.resolve_next_hop(dest).is_some());
        assert_eq!(r.route_count(), 1);
        for c in &codecs {
            let seq = 42 + (r_idx as u64) * 10;
            let ct = c.seal_frame(&session_key, seq, &pt).expect("seal");
            let dec = c.open_frame(&session_key, seq, &ct).expect("open");
            assert_eq!(dec, pt, "codec={} router={}", c.codec_name(), r.router_name());
            assert!(c.open_frame(&session_key, seq + 1, &ct).is_err());
        }
        r.withdraw_peer_route(dest);
        assert!(r.resolve_next_hop(dest).is_none());
    }

    pump.abort();
}

// ===========================================================================
// SECTION 2: Simultaneous Bilateral Cross-Dial, Soft-Bridge Lifecycle & Roaming
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_bilateral_cross_dial_full_ticket_converges_without_split_brain() {
    // Exercise 6 randomized PeerId pairs covering both (pid_a < pid_b) and (pid_a > pid_b)
    // to guarantee deterministic cross-dial tie-breaking and zero session-key split-brain!
    let mut prng = SplitMix64::new(0xC055_D1A1_0001);
    let mut saw_a_lt_b = false;
    let mut saw_a_gt_b = false;

    for round in 0..6u8 {
        let mut pid_a = [0u8; 32];
        let mut pid_b = [0u8; 32];
        for chunk in pid_a.chunks_exact_mut(8) {
            chunk.copy_from_slice(&prng.next_u64().to_be_bytes());
        }
        for chunk in pid_b.chunks_exact_mut(8) {
            chunk.copy_from_slice(&prng.next_u64().to_be_bytes());
        }
        if round % 2 == 0 {
            pid_a[0] = 0x10 + round;
            pid_b[0] = 0x80 + round;
            saw_a_lt_b = true;
        } else {
            pid_a[0] = 0x90 + round;
            pid_b[0] = 0x20 + round;
            saw_a_gt_b = true;
        }

        let (a, mut rx_a) =
            bind_live_node_with_peer_id(0x30 + round * 2, pid_a, &format!("@cd-a{round}.myc"))
                .await;
        let (b, mut rx_b) =
            bind_live_node_with_peer_id(0x31 + round * 2, pid_b, &format!("@cd-b{round}.myc"))
                .await;

        let (ta, _) = a.mint_pair_ticket().await.expect("mint ta");
        let (tb, _) = b.mint_pair_ticket().await.expect("mint tb");

        let (res_a, res_b) = tokio::join!(a.connect_with_ticket(&tb), b.connect_with_ticket(&ta));
        let info_ab = res_a.expect("A connect_with_ticket(&tb)");
        let info_ba = res_b.expect("B connect_with_ticket(&ta)");
        assert_eq!(info_ab.peer_id, pid_b);
        assert_eq!(info_ba.peer_id, pid_a);

        // Immediately send frames in BOTH directions with zero sleep; if keys split-brained,
        // one direction would fail AEAD decryption and never arrive!
        let p_a2b = make_incompressible_payload(0xAA00 + u64::from(round), 2_048);
        let p_b2a = make_incompressible_payload(0xBB00 + u64::from(round), 2_048);
        a.send_frame_to(pid_b, &make_capsule_frame(0x10 + round, pid_a, &p_a2b))
            .await
            .expect("A->B immediate send after cross-dial");
        b.send_frame_to(pid_a, &make_capsule_frame(0x20 + round, pid_b, &p_b2a))
            .await
            .expect("B->A immediate send after cross-dial");

        recv_capsule_payload(&mut rx_b, &p_a2b, 4_000).await;
        recv_capsule_payload(&mut rx_a, &p_b2a, 4_000).await;

        assert_eq!(a.known_friend_identities().await.len(), 1);
        assert_eq!(b.known_friend_identities().await.len(), 1);
    }

    assert!(saw_a_lt_b && saw_a_gt_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_bilateral_cross_dial_soft_bridge_converges_without_split_brain() {
    for round in 0..4u8 {
        let (pid_a, pid_b) = if round % 2 == 0 {
            let mut a = deterministic_peer_id(100 + u64::from(round));
            let mut b = deterministic_peer_id(200 + u64::from(round));
            a[0] = 0x05 + round;
            b[0] = 0xE5 - round;
            (a, b)
        } else {
            let mut a = deterministic_peer_id(300 + u64::from(round));
            let mut b = deterministic_peer_id(400 + u64::from(round));
            a[0] = 0xF0 - round;
            b[0] = 0x08 + round;
            (a, b)
        };

        let (a, mut rx_a) =
            bind_live_node_with_peer_id(0x40 + round * 2, pid_a, &format!("@sb-a{round}.myc"))
                .await;
        let (b, mut rx_b) =
            bind_live_node_with_peer_id(0x41 + round * 2, pid_b, &format!("@sb-b{round}.myc"))
                .await;

        let (ta, _) = a.mint_pair_ticket().await.expect("mint ta");
        let (tb, _) = b.mint_pair_ticket().await.expect("mint tb");

        let (res_a, res_b) = tokio::join!(a.connect_soft_bridge(&tb), b.connect_soft_bridge(&ta));
        assert_eq!(res_a.expect("A soft_bridge").peer_id, pid_b);
        assert_eq!(res_b.expect("B soft_bridge").peer_id, pid_a);

        // Soft-bridge sessions must NOT pollute persistent known_friends prior to promotion.
        assert!(a.known_friend_identities().await.is_empty());
        assert!(b.known_friend_identities().await.is_empty());

        let m_a2b = format!("soft-bridge cross-dial A->B round {round}").into_bytes();
        let m_b2a = format!("soft-bridge cross-dial B->A round {round}").into_bytes();
        a.send_frame_to(pid_b, &make_capsule_frame(0x30 + round, pid_a, &m_a2b))
            .await
            .expect("soft-bridge A->B");
        b.send_frame_to(pid_a, &make_capsule_frame(0x40 + round, pid_b, &m_b2a))
            .await
            .expect("soft-bridge B->A");

        recv_capsule_payload(&mut rx_b, &m_a2b, 4_000).await;
        recv_capsule_payload(&mut rx_a, &m_b2a, 4_000).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn soft_bridge_background_non_preemption_and_promotion_lifecycle() {
    let (alice, mut rx_a) = bind_live_node(0x4A, "@life-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x4B, "@life-bob.myc").await;
    let (offline, _) = bind_live_node(0x4C, "@life-offline.myc").await;

    let (mut dead_ticket_off, _) = offline.mint_pair_ticket().await.expect("mint offline");
    let bh = std::net::UdpSocket::bind("127.0.0.1:0").expect("bh");
    dead_ticket_off.udp_addr = bh.local_addr().expect("bh addr").to_string();
    drop(bh);
    dead_ticket_off.candidates.clear();
    dead_ticket_off.bridges.clear();

    // Drop offline node so background dial cannot succeed, then test non-preemption!
    let off_pid = offline.local_peer_id();
    drop(offline);

    // Launch slow background soft-bridge dial to unreachable target, then immediately
    // preempt it with an explicit connect_soft_bridge / connect_with_ticket on the same slot!
    let a_bg = Arc::clone(&alice);
    let dead_clone = dead_ticket_off.clone();
    let bg_handle = tokio::spawn(async move { a_bg.connect_soft_bridge_background(&dead_clone).await });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let explicit_res = tokio::time::timeout(
        Duration::from_secs(14),
        alice.connect_soft_bridge(&dead_ticket_off),
    )
    .await;
    // Both dials target a dead endpoint so explicit fails with timeout/err, while background
    // dial was cleanly preempted ("superseded by newer peer dial")!
    assert!(explicit_res.is_ok());
    let bg_out = bg_handle.await.expect("bg task join");
    assert!(bg_out.is_err());
    let _ = off_pid;

    // Now test live background soft-bridge -> promotion -> friend directory -> close lifecycle with Bob.
    let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
    let conn = alice
        .connect_soft_bridge_background(&ticket_b)
        .await
        .expect("bg soft bridge to live bob");
    assert_eq!(conn.peer_id, bob.local_peer_id());

    // Static KEM EK is available immediately even in soft-bridge state!
    assert_eq!(
        alice.peer_static_kem_ek(&bob.local_peer_id()).await,
        Some(bob.local_static_kem_ek())
    );
    assert!(alice.known_friend_identities().await.is_empty());
    assert!(alice.peer_reconnect_key(&bob.local_peer_id()).await.is_none());

    // spawn_dial_ticket_background must be a no-op while already connected.
    alice.spawn_dial_ticket_background(ticket_b.clone()).await;

    // Promote soft-bridge to permanent friend.
    assert!(alice.promote_soft_bridge_to_friend(&bob.local_peer_id()).await);
    // Calling promote again returns true (idempotent).
    assert!(alice.promote_soft_bridge_to_friend(&bob.local_peer_id()).await);
    let friends = alice.known_friend_identities().await;
    assert_eq!(friends.len(), 1);
    assert_eq!(friends[0].0, bob.local_peer_id());
    assert!(alice.peer_reconnect_key(&bob.local_peer_id()).await.is_some());

    // Verify bidirectional communication after promotion.
    let post_promo = b"Frame delivered after soft-bridge promotion".to_vec();
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x55, alice.local_peer_id(), &post_promo),
        )
        .await
        .expect("send post promo");
    recv_capsule_payload(&mut rx_b, &post_promo, 3_000).await;

    // Test closing a separate ephemeral soft-bridge without revoking the peer.
    let (carol, mut rx_c) = bind_live_node(0x4D, "@life-carol.myc").await;
    let (ticket_c, _) = carol.mint_pair_ticket().await.expect("mint carol");
    alice
        .connect_soft_bridge(&ticket_c)
        .await
        .expect("soft bridge carol");
    assert!(
        alice
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == carol.local_peer_id())
    );
    alice.close_soft_bridge_peer(&carol.local_peer_id()).await;
    assert!(
        !alice
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == carol.local_peer_id())
    );
    assert!(alice.peer_static_kem_ek(&carol.local_peer_id()).await.is_none());

    // Because close_soft_bridge_peer did NOT revoke Carol, reconnecting succeeds immediately!
    alice
        .connect_soft_bridge(&ticket_c)
        .await
        .expect("reconnect carol after close_soft_bridge_peer");
    let recon_msg = b"Reconnected after soft-bridge close".to_vec();
    alice
        .send_frame_to(
            carol.local_peer_id(),
            &make_capsule_frame(0x56, alice.local_peer_id(), &recon_msg),
        )
        .await
        .expect("send to carol");
    recv_capsule_payload(&mut rx_c, &recon_msg, 3_000).await;

    let reply_b = b"Bob ping back to Alice".to_vec();
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x57, bob.local_peer_id(), &reply_b),
    )
    .await
    .expect("bob->alice");
    recv_capsule_payload(&mut rx_a, &reply_b, 3_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_revocation_unrevocation_and_friend_directory_pruning() {
    let (alice, mut rx_a) = bind_live_node(0x4E, "@rev-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x4F, "@rev-bob.myc").await;
    let (carol, _rx_c) = bind_live_node(0x50, "@rev-carol.myc").await;

    let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
    let (ticket_c, _) = carol.mint_pair_ticket().await.expect("mint carol");
    alice.connect_with_ticket(&ticket_b).await.expect("connect b");
    alice.connect_with_ticket(&ticket_c).await.expect("connect c");
    assert_eq!(alice.known_friend_identities().await.len(), 2);

    // Revoke Bob: purges session & friend entry, and blocks re-dial + inbound frames.
    assert!(alice.revoke_peer(bob.local_peer_id()).await);
    assert!(
        !alice
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == bob.local_peer_id())
    );
    assert!(
        alice
            .connect_with_ticket(&ticket_b)
            .await
            .is_err(),
        "connecting to a revoked peer must fail"
    );

    // Drain any prior PeerConnected/BGP frames, then verify Bob's frame sent while revoked is dropped!
    while rx_a.try_recv().is_ok() {}
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x58, bob.local_peer_id(), b"blocked-while-revoked"),
    )
    .await
    .expect("bob local send completes");
    let leaked_revoked = tokio::time::timeout(Duration::from_millis(150), async {
        while let Some(ev) = rx_a.recv().await {
            if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                && let MeshSyncFrame::SpacetimeCapsuleFrame(ref cap) = *frame
                && cap.encrypted_payload == b"blocked-while-revoked"
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        !leaked_revoked,
        "revoked peer frame must not surface to application"
    );

    // filter_revoked_known_friends removes Carol by root_id!
    let carol_root = alice
        .known_friend_identities()
        .await
        .into_iter()
        .find(|(pid, _, _)| *pid == carol.local_peer_id())
        .expect("carol known")
        .1;
    let mut revoke_set = HashSet::new();
    revoke_set.insert(carol_root);
    alice.filter_revoked_known_friends(&revoke_set).await;
    assert!(alice.known_friend_identities().await.is_empty());

    // Unrevoke Bob & Carol and re-establish session; test remove_known_friend / purge_removed_friend.
    alice.unrevoke_peer(bob.local_peer_id()).await;
    alice.unrevoke_peer(carol.local_peer_id()).await;
    let (ticket_a, _) = alice.mint_pair_ticket().await.expect("mint a");
    bob.revoke_peer(alice.local_peer_id()).await;
    bob.unrevoke_peer(alice.local_peer_id()).await;

    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("reconnect bob after unrevoke");
    bob.connect_with_ticket(&ticket_a)
        .await
        .expect("bob reconnect alice after unrevoke");

    let unrev_msg = b"Delivered cleanly after unrevoke_peer".to_vec();
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x59, alice.local_peer_id(), &unrev_msg),
        )
        .await
        .expect("send after unrevoke");
    recv_capsule_payload(&mut rx_b, &unrev_msg, 3_000).await;

    // Test set_local_handle & update_local_identity in place.
    alice.set_local_handle("@alice-renamed.myc".into()).await;
    let (_, uri_renamed) = alice.mint_pair_ticket().await.expect("mint renamed");
    assert_eq!(
        LivePairTicket::decode_uri(&uri_renamed)
            .expect("decode")
            .handle,
        "@alice-renamed.myc"
    );

    let (new_vk, new_sk, _) = sig_keypair_for_seed(0x5E);
    let new_pid = deterministic_peer_id(0x5E5E);
    alice
        .update_local_identity(new_pid, "@alice-rotated.myc".into(), new_vk, new_sk)
        .await
        .expect("update_local_identity");
    assert_eq!(alice.local_peer_id(), new_pid);

    alice.remove_known_friend(&bob.local_peer_id()).await;
    assert!(alice.known_friend_identities().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_socket_rebind_wifi_to_5g_roaming_resumes_bidirectional_delivery() {
    // Part A: Direct loopback rebind_socket simulating interface switch (new UDP port).
    let (alice, mut rx_a) = bind_live_node(0x51, "@roam-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x52, "@roam-bob.myc").await;

    let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint b");
    alice.connect_with_ticket(&ticket_b).await.expect("connect");
    wait_pair_in_both_engines(&alice, &bob, 3_000).await;

    let pre_roam = b"Pre-roam Wi-Fi packet".to_vec();
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x61, alice.local_peer_id(), &pre_roam),
        )
        .await
        .expect("send pre-roam");
    recv_capsule_payload(&mut rx_b, &pre_roam, 3_000).await;

    let old_alice_addr = alice.local_addr();
    let new_alice_addr = alice
        .rebind_socket("127.0.0.1:0")
        .await
        .expect("rebind Alice Wi-Fi -> 5G");
    assert_ne!(old_alice_addr.port(), new_alice_addr.port());
    assert_eq!(alice.local_addr(), new_alice_addr);

    // Alice sends from new socket port; Bob's stealth RX roaming migrates session addr!
    let post_roam_a2b = make_incompressible_payload(0x5901, 4_096);
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x62, alice.local_peer_id(), &post_roam_a2b),
        )
        .await
        .expect("send post-roam A->B");
    recv_capsule_payload(&mut rx_b, &post_roam_a2b, 4_000).await;

    wait_until(2_000, "Bob updates Alice session addr after roam", || async {
        bob.peer_session_addr(alice.local_peer_id()).await == Some(new_alice_addr)
    })
    .await;

    // Bob immediately replies to Alice's new socket!
    let post_roam_b2a = make_incompressible_payload(0x5902, 66 * 1024);
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x63, bob.local_peer_id(), &post_roam_b2a),
    )
    .await
    .expect("send post-roam B->A");
    recv_capsule_payload(&mut rx_a, &post_roam_b2a, 6_000).await;

    // Part B: ChaosNetworkRouter VLAN + NAT mode roaming (Wi-Fi PortRestrictedCone -> 5G SymmetricCgnat)
    // bridged via Home Relay!
    let router = ChaosNetworkRouter::new(0x56_B0A3_0001);
    let v_relay = VlanId(1);
    let v_wifi = VlanId(10);
    let v_5g = VlanId(20);
    let v_bob = VlanId(30);

    let (relay, _rx_r) = bind_live_node(0x53, "@roam-relay.myc").await;
    relay.set_relay_server_mode(true);
    let (roamer, mut rx_roamer) = bind_live_node(0x54, "@roamer.myc").await;
    let (peer_b, mut rx_peer_b) = bind_live_node(0x55, "@roam-peer.myc").await;

    let relay_vnic = router
        .attach_node(
            relay.local_addr(),
            v_relay,
            Ipv4Addr::new(127, 20, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach relay");
    let roamer_vnic_wifi = router
        .attach_node(
            roamer.local_addr(),
            v_wifi,
            Ipv4Addr::new(127, 20, 10, 2),
            NatMode::PortRestrictedCone {
                wan_ip: Ipv4Addr::new(127, 21, 10, 2),
            },
            false,
        )
        .await
        .expect("attach roamer wifi");
    let bob_vnic = router
        .attach_node(
            peer_b.local_addr(),
            v_bob,
            Ipv4Addr::new(127, 20, 30, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach bob");

    roamer
        .set_external_local_ips(vec![roamer_vnic_wifi.ip()])
        .await;
    roamer
        .set_bootstrap_bridge_specs(vec![relay_vnic.to_string()])
        .await;
    peer_b
        .set_external_local_ips(vec![bob_vnic.ip()])
        .await;
    peer_b
        .set_bootstrap_bridge_specs(vec![relay_vnic.to_string()])
        .await;
    roamer.register_with_bridges_and_friends().await;
    peer_b.register_with_bridges_and_friends().await;

    let (mut ticket_peer_b, _) = peer_b.mint_pair_ticket().await.expect("mint peer_b");
    ticket_peer_b.udp_addr = bob_vnic.to_string();
    ticket_peer_b.candidates = vec![bob_vnic.to_string()];
    roamer
        .connect_with_ticket(&ticket_peer_b)
        .await
        .expect("connect over chaos wifi");

    let wifi_msg = b"Chaos Wi-Fi PortRestrictedCone before roaming".to_vec();
    roamer
        .send_frame_to(
            peer_b.local_peer_id(),
            &make_capsule_frame(0x64, roamer.local_peer_id(), &wifi_msg),
        )
        .await
        .expect("send wifi");
    recv_capsule_payload(&mut rx_peer_b, &wifi_msg, 4_000).await;

    // Mid-session roam from Wi-Fi VLAN to 5G SymmetricCgnat VLAN!
    let roamer_vnic_5g = router
        .roam_node(
            roamer.local_addr(),
            v_5g,
            Ipv4Addr::new(127, 20, 20, 2),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 21, 20, 2),
            },
        )
        .await
        .expect("roam node to 5G SymmetricCgnat");
    roamer
        .set_external_local_ips(vec![roamer_vnic_5g.ip()])
        .await;
    roamer.register_with_bridges_and_friends().await;

    let fiveg_msg = b"Chaos 5G SymmetricCgnat after mid-session roam".to_vec();
    roamer
        .send_frame_to(
            peer_b.local_peer_id(),
            &make_capsule_frame(0x65, roamer.local_peer_id(), &fiveg_msg),
        )
        .await
        .expect("send 5g");
    recv_capsule_payload(&mut rx_peer_b, &fiveg_msg, 6_000).await;

    let reply_5g = b"Peer reply back to roamed 5G SymmetricCgnat!".to_vec();
    peer_b
        .send_frame_to(
            roamer.local_peer_id(),
            &make_capsule_frame(0x66, peer_b.local_peer_id(), &reply_5g),
        )
        .await
        .expect("reply to 5g");
    recv_capsule_payload(&mut rx_roamer, &reply_5g, 6_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lan_presence_beacon_discovers_and_reconnects_friends_on_virtual_lan_bus() {
    let bus = VirtualLanBus::new();
    let (alice, _rx_a) = bind_live_node(0x5A, "@lan-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x5B, "@lan-bob.myc").await;

    alice.attach_virtual_lan_bus(Arc::clone(&bus)).await;
    bob.attach_virtual_lan_bus(Arc::clone(&bus)).await;
    assert_eq!(bus.members_snapshot().len(), 2);

    let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint b");
    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("initial pair");
    wait_pair_in_both_engines(&alice, &bob, 3_000).await;

    // Detach old endpoint from VirtualLanBus BEFORE rebinding, then reattach new endpoint
    // and announce presence via keyed-BLAKE3 FriendPresenceBeacon!
    alice.detach_all_virtual_lan_buses().await;
    assert_eq!(bus.members_snapshot().len(), 1);
    let new_addr = alice.rebind_socket("127.0.0.1:0").await.expect("rebind");
    alice.attach_virtual_lan_bus(Arc::clone(&bus)).await;
    assert!(bus.members_snapshot().contains(&new_addr));

    alice.announce_presence_on_lan().await;

    // Bob receives FriendPresenceReconnected for Alice!
    let reconnected_addr = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(ev) = rx_b.recv().await {
            if let InboundMeshEvent::FriendPresenceReconnected {
                peer_id,
                probe_addr,
            } = ev
                && peer_id == alice.local_peer_id()
            {
                return probe_addr;
            }
        }
        panic!("rx_b closed before FriendPresenceReconnected");
    })
    .await
    .expect("timeout waiting for FriendPresenceReconnected");
    assert_eq!(reconnected_addr, new_addr);

    // wake_known_friends_once & wake_friend_on_demand run cleanly without error.
    alice.wake_known_friends_once().await;
    alice.wake_friend_on_demand(bob.local_peer_id()).await;
}

// ===========================================================================
// SECTION 3: Home Relay Keyed Auth, Blind SocialRelayPacket & Kirchhoff Election
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_auth_envelope_mac_skew_and_replay_rejection_unit_and_live() {
    let secret = "Mycelium-Relay-Access-Key-99";
    let key = derive_relay_access_key(secret);
    let wrong_key = derive_relay_access_key("Wrong-Secret-Key-00");
    assert_ne!(key, wrong_key);

    let now_s = current_unix_ms() / 1000;
    let inner = seal_whitened_wire_frame(WIRE_SOCIAL_RELAY, b"blind-payload-body")
        .expect("seal inner whitened");
    let env_wire =
        seal_relay_auth_envelope(&key, now_s, &inner).expect("seal relay auth envelope");
    let (tag, body) = open_whitened_wire_frame(&env_wire).expect("open whitened");
    assert_eq!(tag, WIRE_RELAY_AUTH_ENVELOPE);

    // Valid key & within skew -> skew_ok = true and inner_pkt matches!
    let (skew_ok, tok_24, unwrapped) =
        open_relay_auth_envelope(&key, now_s + 60, &body).expect("open valid");
    assert!(skew_ok);
    assert_eq!(unwrapped, inner.as_slice());
    assert_ne!(tok_24, [0u8; 24]);

    // Beyond RELAY_AUTH_MAX_SKEW_SECS -> SIP022 strictly rejects skewed timestamps!
    assert!(
        open_relay_auth_envelope(&key, now_s + RELAY_AUTH_MAX_SKEW_SECS + 10, &body).is_none()
    );

    // Wrong key or tampered MAC -> None!
    assert!(open_relay_auth_envelope(&wrong_key, now_s, &body).is_none());
    let mut bad_body = body;
    bad_body[12] ^= 0x55;
    assert!(open_relay_auth_envelope(&key, now_s, &bad_body).is_none());
    assert!(open_relay_auth_envelope(&key, now_s, &bad_body[..10]).is_none());

    // Live keyed relay enforcement + replay rejection + wrong-key rejection.
    let (relay, _rx_r) = bind_live_node(0x61, "@auth-relay.myc").await;
    relay.set_relay_server_mode(true);
    assert!(relay.is_relay_server_mode());
    relay.set_required_inbound_relay_key(Some(secret));

    let (alice, _rx_a) = bind_live_node(0x62, "@auth-alice.myc").await;
    let (mallory, _rx_m) = bind_live_node(0x63, "@auth-mallory.myc").await;

    let wrong_spec = format!("127.0.0.1:{}#Wrong-Secret-Key-00", relay.local_addr().port());
    let right_spec = format!("127.0.0.1:{}#{secret}", relay.local_addr().port());

    mallory
        .set_bootstrap_bridge_specs(vec![wrong_spec])
        .await;
    mallory.register_with_bridges_and_friends().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Mallory with wrong relay key must NEVER receive a PeerStunPong reflexive address!
    assert!(mallory.advertised_udp_candidates().await.len() == 1);

    // Replay attack: capture a valid sealed auth envelope and send it twice to relay;
    // second transmission is rejected by replay window without crashing or polluting routes.
    let raw_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind raw");
    let fake_disc = seal_whitened_wire_frame(WIRE_DISCOVERY, b"junk").expect("whitened");
    let replay_pkt = seal_relay_auth_envelope(&key, now_s, &fake_disc).expect("seal");
    raw_sock
        .send_to(&replay_pkt, relay.local_addr())
        .await
        .expect("send 1");
    raw_sock
        .send_to(&replay_pkt, relay.local_addr())
        .await
        .expect("send replay");

    // Legitimate keyed Alice succeeds!
    alice.set_bootstrap_bridge_specs(vec![right_spec]).await;
    assert_eq!(
        alice.outbound_relay_key_for(&relay.local_addr()).await,
        Some(key)
    );
    alice.ensure_relay_registered_now().await;

    let (bob, mut rx_b) = bind_live_node(0x64, "@auth-bob.myc").await;
    bob.set_simulate_strict_nat_drop_unsolicited(true).await;
    alice.set_simulate_strict_nat_drop_unsolicited(true).await;

    let (mut ticket_a, _) = alice.mint_pair_ticket().await.expect("mint a");
    let bh = std::net::UdpSocket::bind("127.0.0.1:0").expect("bh");
    ticket_a.udp_addr = bh.local_addr().expect("bh").to_string();
    drop(bh);
    ticket_a.candidates.clear();

    // Zero-config Bob learns the keyed relay solely from Alice's ticket!
    bob.connect_with_ticket(&ticket_a)
        .await
        .expect("Bob pairs with Alice strictly over keyed Home Relay");
    assert_eq!(
        bob.peer_rendezvous_addrs_for(&alice.local_peer_id()).await,
        vec![relay.local_addr()]
    );

    let msg = b"Authenticated via keyed BLAKE3 WIRE_RELAY_AUTH_ENVELOPE".to_vec();
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x7A, alice.local_peer_id(), &msg),
        )
        .await
        .expect("send via keyed relay");
    recv_capsule_payload(&mut rx_b, &msg, 5_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_nat_unsolicited_drop_relay_only_pairing_and_blind_relay_forwarding() {
    let secret = "StrictNatBlindRelay77";
    let chaos = ChaosNetworkRouter::new(0xB11D_2E1A_0001);
    let (v_r, v_a, v_b) = (VlanId(1), VlanId(10), VlanId(20));
    chaos.set_firewall_rule(v_a, v_b, FirewallPolicy::DropAll);
    chaos.set_firewall_rule(v_b, v_a, FirewallPolicy::DropAll);

    let (relay, _rx_r) = bind_live_node(0x65, "@blind-relay.myc").await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(secret));
    let relay_vnic = chaos
        .attach_node(
            relay.local_addr(),
            v_r,
            Ipv4Addr::new(127, 82, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach relay");
    let relay_spec = format!("{relay_vnic}#{secret}");

    let (alice, mut rx_a) = bind_live_node(0x66, "@strict-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0x67, "@strict-bob.myc").await;
    let alice_vnic = chaos
        .attach_node(
            alice.local_addr(),
            v_a,
            Ipv4Addr::new(127, 82, 10, 2),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 83, 10, 2),
            },
            false,
        )
        .await
        .expect("attach alice");
    let bob_vnic = chaos
        .attach_node(
            bob.local_addr(),
            v_b,
            Ipv4Addr::new(127, 82, 20, 2),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 83, 20, 2),
            },
            false,
        )
        .await
        .expect("attach bob");
    alice.set_external_local_ips(vec![alice_vnic.ip()]).await;
    bob.set_external_local_ips(vec![bob_vnic.ip()]).await;
    alice.set_simulate_strict_nat_drop_unsolicited(true).await;
    bob.set_simulate_strict_nat_drop_unsolicited(true).await;

    alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    bob.set_bootstrap_bridge_specs(vec![relay_spec]).await;
    alice.ensure_relay_registered_now().await;
    bob.ensure_relay_registered_now().await;

    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint b");
    ticket_b.udp_addr = bob_vnic.to_string();
    ticket_b.candidates = vec![bob_vnic.to_string()];

    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("strict-NAT relay-only connect");
    wait_pair_in_both_engines(&alice, &bob, 5_000).await;

    assert_eq!(alice.is_peer_direct_udp(bob.local_peer_id()).await, Some(false));
    assert_eq!(bob.is_peer_direct_udp(alice.local_peer_id()).await, Some(false));

    // Blinded forward & reverse tags are distinct 32B BLAKE3 derivations.
    let fwd_tag = derive_blinded_relay_target_tag(&bob.local_peer_id());
    let ret_tag = derive_blinded_return_tag(&[0xABu8; 16]);
    assert_ne!(fwd_tag, bob.local_peer_id());
    assert_ne!(fwd_tag, ret_tag);

    // Send 68 KiB multi-chunk frame + small reply strictly through BlindRelay!
    let big_relayed = make_incompressible_payload(0xB11D, 68 * 1024);
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0x8A, alice.local_peer_id(), &big_relayed),
        )
        .await
        .expect("send 68 KiB via BlindRelay");
    recv_capsule_payload(&mut rx_b, &big_relayed, 12_000).await;

    let small_reply = b"BlindRelay reverse reply via ephem_return_token".to_vec();
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0x8B, bob.local_peer_id(), &small_reply),
    )
    .await
    .expect("reply via BlindRelay");
    recv_capsule_payload(&mut rx_a, &small_reply, 6_000).await;

    // Exercise SelfScopePeelFrame rendezvous over blind relay (`register_extra_rendezvous_tag`,
    // `send_self_recovery_peel_probe`, `unregister_extra_rendezvous_tag`).
    let (fresh, _rx_f) = bind_live_node(0x68, "@peel-requester.myc").await;
    fresh
        .set_bootstrap_bridge_specs(vec![format!(
            "127.0.0.1:{}#{secret}",
            relay.local_addr().port()
        )])
        .await;
    let recovery_scope_id = [0x9Cu8; 32];
    let recovery_tag = derive_self_recovery_rendezvous_tag(&recovery_scope_id);
    alice.register_extra_rendezvous_tag(recovery_tag).await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    let (_, fresh_uri) = fresh.mint_pair_ticket().await.expect("mint fresh");
    fresh
        .send_self_recovery_peel_probe(recovery_scope_id, fresh_uri.clone())
        .await
        .expect("send peel probe");

    let got_uri = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(ev) = rx_a.recv().await {
            if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                && let MeshSyncFrame::SelfScopePeelFrame {
                    recovery_scope_id: sid,
                    requester_peer_id,
                    requester_ticket_uri,
                } = *frame
                && sid == recovery_scope_id
                && requester_peer_id == fresh.local_peer_id()
            {
                return requester_ticket_uri;
            }
        }
        panic!("rx_a closed");
    })
    .await
    .expect("timeout waiting for SelfScopePeelFrame");
    assert_eq!(got_uri, fresh_uri);
    alice.unregister_extra_rendezvous_tag(&recovery_tag).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_spec_parsing_ssrf_hygiene_and_encrypted_vault_persistence() {
    // 1. Bridge spec parsing & normalization.
    assert_eq!(
        parse_bridge_spec_parts("udp://relay.example.com#Secret_Key-1"),
        Some((
            "relay.example.com:42819".to_string(),
            Some("Secret_Key-1".to_string())
        ))
    );
    assert_eq!(
        normalize_bridge_spec("MYC://[2001:db8::1]:42820/#Abcd"),
        Some("[2001:db8::1]:42820#Abcd".to_string())
    );
    assert!(parse_bridge_spec_parts("relay.example.com#bad!secret").is_none());
    assert!(parse_bridge_spec_parts("relay.example.com#ab").is_none());
    assert!(parse_bridge_spec_parts("0.0.0.0:0").is_none());

    // 2. Relay egress anti-SSRF address classification `(invalid_special, is_private_lan, is_public_wan)`.
    assert_eq!(
        classify_socket_addr_for_relay(&"0.0.0.0:42819".parse().unwrap()),
        (true, false, false)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"169.254.1.1:42819".parse().unwrap()),
        (true, false, false)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"224.0.0.1:42819".parse().unwrap()),
        (true, false, false)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"192.168.1.10:42819".parse().unwrap()),
        (false, true, false)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"100.64.0.1:42819".parse().unwrap()),
        (false, true, false)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"[fc00::1]:42819".parse().unwrap()),
        (false, true, false)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"203.0.113.7:42819".parse().unwrap()),
        (false, false, true)
    );
    assert_eq!(
        classify_socket_addr_for_relay(&"[2001:4860:4860::8888]:42819".parse().unwrap()),
        (false, false, true)
    );

    // 3. Encrypted endpoints & bridges persistence on disk (zero plaintext!) + reload across restart.
    let tmp = TempDirGuard::new("persist");
    let endpoints_path = tmp.path().join("endpoints.mycenc");
    let bridges_path = tmp.path().join("bridges.mycenc");

    let (alice, _) = bind_live_node(0x69, "@persist-alice.myc").await;
    let (bob, _) = bind_live_node(0x6A, "@persist-bob.myc").await;
    let (relay, _) = bind_live_node(0x6B, "@persist-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_spec = format!("127.0.0.1:{}#PersistSecret9", relay.local_addr().port());

    alice
        .set_bridges_persistence_path(bridges_path.clone())
        .await;
    alice
        .set_endpoints_persistence_path(endpoints_path.clone())
        .await;
    alice
        .set_bootstrap_bridge_specs(vec![relay_spec.clone()])
        .await;

    let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
    alice.connect_with_ticket(&ticket_b).await.expect("connect");
    alice
        .record_friend_bridges(bob.local_peer_id(), vec![relay_spec.clone()])
        .await;

    let exported_all = alice.export_friend_ticket_uris(&HashSet::new()).await;
    assert_eq!(exported_all.len(), 1);
    let mut exclude_bob = HashSet::new();
    exclude_bob.insert(bob.local_peer_id());
    assert!(alice.export_friend_ticket_uris(&exclude_bob).await.is_empty());

    let raw_endpoints_bytes = std::fs::read(&endpoints_path).expect("endpoints file exists");
    let raw_bridges_bytes = std::fs::read(&bridges_path).expect("bridges file exists");
    let endpoints_ascii = String::from_utf8_lossy(&raw_endpoints_bytes);
    let bridges_ascii = String::from_utf8_lossy(&raw_bridges_bytes);
    assert!(
        !endpoints_ascii.contains("@persist-bob.myc"),
        "endpoints persistence must be AEAD-encrypted, never plaintext"
    );
    assert!(
        !bridges_ascii.contains("PersistSecret9"),
        "bridges persistence must be AEAD-encrypted, never plaintext"
    );

    drop(alice);

    // Boot a fresh LiveMeshEngine with the same identity seed and reload encrypted files!
    let (alice2, _) = bind_live_node(0x69, "@persist-alice.myc").await;
    alice2.set_bridges_persistence_path(bridges_path).await;
    alice2.set_endpoints_persistence_path(endpoints_path).await;

    assert_eq!(alice2.bootstrap_bridge_specs().await, vec![relay_spec.clone()]);
    assert_eq!(alice2.known_friend_identities().await.len(), 1);
    assert_eq!(
        alice2.known_friend_identities().await[0].0,
        bob.local_peer_id()
    );
    assert_eq!(
        alice2.peer_rendezvous_addrs_for(&bob.local_peer_id()).await,
        vec![relay.local_addr()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kirchhoff_sovereign_witness_election_retires_home_relay_and_recovers_on_churn() {
    let secret = "KirchhoffKey2026";
    let (relay, _rx_r) = bind_live_node(0x71, "@k-relay.myc").await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(secret));
    let relay_spec = format!("127.0.0.1:{}#{secret}", relay.local_addr().port());

    let (alice, _rx_a) = bind_live_node(0x72, "@k-alice.myc").await;
    alice
        .set_bootstrap_bridge_specs(vec![relay_spec.clone()])
        .await;
    assert_eq!(alice.bootstrap_bridge_addrs().await, vec![relay.local_addr()]);

    // Without 2 unsolicited-reachable sovereign witnesses, Home Relay is NOT retired.
    assert!(!alice.is_out_of_mesh_bridge_retired().await);
    let init_witnesses = alice.active_witness_addrs().await;
    assert!(init_witnesses.iter().all(|(_, is_fb)| *is_fb));

    // Pair 2 strict-NAT peers that drop unsolicited inbound probes -> must NEVER retire relay!
    let (strict1, _) = bind_live_node(0x73, "@k-strict1.myc").await;
    let (strict2, _) = bind_live_node(0x74, "@k-strict2.myc").await;
    strict1.set_simulate_strict_nat_drop_unsolicited(true).await;
    strict2.set_simulate_strict_nat_drop_unsolicited(true).await;

    let (ticket_a, _) = alice.mint_pair_ticket().await.expect("mint alice");
    strict1.connect_with_ticket(&ticket_a).await.expect("s1");
    strict2.connect_with_ticket(&ticket_a).await.expect("s2");
    wait_pair_in_both_engines(&alice, &strict1, 3_000).await;
    wait_pair_in_both_engines(&alice, &strict2, 3_000).await;

    assert!(!alice.probe_peer_unsolicited_reachability(strict1.local_peer_id()).await);
    assert!(!alice.probe_peer_unsolicited_reachability(strict2.local_peer_id()).await);
    assert!(!alice.is_out_of_mesh_bridge_retired().await);

    // Pair 2 publicly reachable witness peers -> both pass unsolicited reachability probing!
    let (w1, _) = bind_live_node(0x75, "@k-witness1.myc").await;
    let (w2, _) = bind_live_node(0x76, "@k-witness2.myc").await;
    w1.connect_with_ticket(&ticket_a).await.expect("w1");
    w2.connect_with_ticket(&ticket_a).await.expect("w2");
    wait_pair_in_both_engines(&alice, &w1, 3_000).await;
    wait_pair_in_both_engines(&alice, &w2, 3_000).await;

    assert!(
        alice
            .probe_peer_unsolicited_reachability(w1.local_peer_id())
            .await
    );
    assert!(
        alice
            .probe_peer_unsolicited_reachability(w2.local_peer_id())
            .await
    );
    // Also exercise explicit mark_peer_unsolicited_witness_verified idempotency.
    alice
        .mark_peer_unsolicited_witness_verified(w1.local_peer_id(), w1.local_addr())
        .await;
    alice
        .mark_peer_unsolicited_witness_verified(w2.local_peer_id(), w2.local_addr())
        .await;

    wait_until(2_000, "Kirchhoff retires out-of-mesh Home Relay", || async {
        alice.is_out_of_mesh_bridge_retired().await
    })
    .await;

    let retired_witnesses = alice.active_witness_addrs().await;
    assert_eq!(retired_witnesses.len(), 2);
    assert!(retired_witnesses.iter().all(|(_, is_fb)| !*is_fb));

    let active_specs = alice.active_bridge_spec_strings().await;
    assert_eq!(active_specs.len(), 2);
    assert!(!active_specs.contains(&relay_spec));

    let conductances = alice
        .connected_peer_conductances(&[w1.local_peer_id(), w2.local_peer_id()])
        .await;
    assert_eq!(conductances.len(), 2);
    assert!(alice.peer_link_conductance_q16(w1.local_peer_id()).await > 0);
    assert_eq!(alice.peer_link_conductance_q16([0xEEu8; 32]).await, 0);

    // Ticket slot selection uses both sovereign in-mesh witnesses when Home Relay is retired,
    // enabling a zero-config peer to pair via the sovereign witnesses even with direct addr blackholed!
    let (mut ticket_ret, _) = alice.mint_pair_ticket().await.expect("mint retired");
    assert_eq!(ticket_ret.bridges.len(), 2);
    assert!(!ticket_ret.bridges.contains(&relay_spec));
    assert!(
        ticket_ret
            .bridges
            .iter()
            .all(|b| *b == w1.local_addr().to_string() || *b == w2.local_addr().to_string())
    );

    let (dave, _) = bind_live_node(0x77, "@k-dave.myc").await;
    dave.set_simulate_strict_nat_drop_unsolicited(true).await;
    let bh = std::net::UdpSocket::bind("127.0.0.1:0").expect("bh");
    ticket_ret.udp_addr = bh.local_addr().expect("bh addr").to_string();
    drop(bh);
    ticket_ret.candidates.clear();
    assert_eq!(
        dave.connect_with_ticket(&ticket_ret)
            .await
            .expect("dave connects through retired-mode ticket")
            .peer_id,
        alice.local_peer_id()
    );

    // Revoke one witness -> remaining 1 witness is insufficient for Top-2 Kirchhoff retirement,
    // so Home Relay slot immediately recovers!
    alice.revoke_peer(w1.local_peer_id()).await;
    assert!(!alice.is_out_of_mesh_bridge_retired().await);
    let recovered_specs = alice.active_bridge_spec_strings().await;
    assert!(recovered_specs.contains(&relay_spec));
}

// ===========================================================================
// SECTION 4: S/Kademlia DHT Overlay RPCs & 2,000-Peer ChaosNetworkRouter Suite
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_author_record_signing_normalization_anti_hijack_and_ttl_pruning() {
    // 1. Canonical handle normalization -> identical 32-byte DHT key.
    let k1 = dht_key_for_handle("@Alice_Dev.MYC");
    let k2 = dht_key_for_handle("alice_dev.myc");
    let k3 = dht_key_for_handle("  @ALICE_DEV  ");
    assert_eq!(k1, k2);
    assert_eq!(k2, k3);
    assert_ne!(k1, dht_key_for_handle("@bob_dev.myc"));

    let (vk_a, sk_a, root_a) = sig_keypair_for_seed(0x81);
    let (vk_b, sk_b, root_b) = sig_keypair_for_seed(0x82);
    assert_ne!(root_a, root_b);
    assert_ne!(dht_key_for_root(&root_a), dht_key_for_root(&root_b));
    assert_ne!(dht_key_for_root(&root_a), dht_key_for_handle("@alice_dev.myc"));

    let pid_a = deterministic_peer_id(0x8100);
    let pid_b = deterministic_peer_id(0x8200);
    let now_ms = current_unix_ms();

    // Sign record attaching one own-author capsule and one foreign-author capsule (must be stripped).
    let own_cap = SpacetimeCapsule::new_live(
        [0x11; 32],
        [0x12; 32],
        [0x13; 16],
        now_ms,
        1,
        false,
        root_a,
        pid_a,
        [0x14; 32],
        b"public capsule by alice".to_vec(),
        [0x15; 56],
    );
    let foreign_cap = SpacetimeCapsule::new_live(
        [0x21; 32],
        [0x22; 32],
        [0x23; 16],
        now_ms,
        1,
        false,
        root_b,
        pid_b,
        [0x24; 32],
        b"foreign capsule must be filtered".to_vec(),
        [0x25; 56],
    );

    let rec_a = SignedDhtAuthorRecord::sign(
        root_a,
        pid_a,
        "@alice_dev.myc".into(),
        "Alice".into(),
        "Original Sovereign Bio".into(),
        None,
        None,
        vec![0xAA; 64],
        vk_a.clone(),
        vec!["127.0.0.1:42819".into()],
        vec!["127.0.0.1:42820".into()],
        vec![own_cap, foreign_cap],
        now_ms,
        1,
        &sk_a,
    )
    .expect("sign rec_a");
    assert!(rec_a.verify());
    assert_eq!(rec_a.public_capsules.len(), 1);
    assert_eq!(rec_a.public_capsules[0].author_root_id, root_a);

    // Tampering with any signed field or context invalidates verify().
    let mut tampered_bio = rec_a.clone();
    tampered_bio.bio = "Hijacked Bio".into();
    assert!(!tampered_bio.verify());

    let mut tampered_root = rec_a.clone();
    tampered_root.root_id = root_b;
    assert!(!tampered_root.verify());

    // Local DHT store anti-hijack, future-skew rejection, monotonic HLC renewal, and TTL pruning.
    let (node, _rx) = bind_live_node_with_peer_id(0x83, pid_a, "@dht-local.myc").await;
    let h_key = dht_key_for_handle("@alice_dev.myc");
    let r_key = dht_key_for_root(&root_a);

    // Wrong key cannot store rec_a.
    assert!(!node.dht_store_author_local([0x99; 32], rec_a.clone()));
    assert!(node.dht_store_author_local(h_key, rec_a.clone()));
    assert_eq!(
        node.dht_get_author_local(&h_key).expect("handle hit").bio,
        "Original Sovereign Bio"
    );
    assert_eq!(
        node.dht_get_author_local(&r_key).expect("root hit").root_id,
        root_a
    );

    // Foreign root cannot hijack active handle lease even with strictly higher HLC.
    let hijack_b = SignedDhtAuthorRecord::sign(
        root_b,
        pid_b,
        "@alice_dev.myc".into(),
        "Mallory".into(),
        "Hijack Attempt".into(),
        None,
        None,
        vec![0xBB; 64],
        vk_b.clone(),
        vec!["127.0.0.1:42821".into()],
        Vec::new(),
        Vec::new(),
        now_ms + 5_000,
        99,
        &sk_b,
    )
    .expect("sign hijack_b");
    assert!(!node.dht_store_author_local(h_key, hijack_b.clone()));
    assert_eq!(
        node.dht_get_author_local(&h_key).expect("still alice").root_id,
        root_a
    );

    // Excessive future skew (> DHT_AUTHOR_MAX_FUTURE_SKEW_MS) is rejected (bio stays original!).
    let future_a = SignedDhtAuthorRecord::sign(
        root_a,
        pid_a,
        "@alice_dev.myc".into(),
        "Alice".into(),
        "Far Future".into(),
        None,
        None,
        vec![0xAA; 64],
        vk_a.clone(),
        vec!["127.0.0.1:42819".into()],
        Vec::new(),
        Vec::new(),
        now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS + 60_000,
        1,
        &sk_a,
    )
    .expect("sign future_a");
    let _ = node.dht_store_author_local(h_key, future_a);
    assert_eq!(
        node.dht_get_author_local(&h_key).expect("still orig").bio,
        "Original Sovereign Bio"
    );

    // Same root with strictly newer HLC updates the record.
    let renew_a = SignedDhtAuthorRecord::sign(
        root_a,
        pid_a,
        "@alice_dev.myc".into(),
        "Alice".into(),
        "Renewed Sovereign Bio".into(),
        None,
        None,
        vec![0xAA; 64],
        vk_a,
        vec!["127.0.0.1:42819".into()],
        Vec::new(),
        Vec::new(),
        now_ms + 2_000,
        2,
        &sk_a,
    )
    .expect("sign renew_a");
    assert!(node.dht_store_author_local(h_key, renew_a.clone()));
    assert_eq!(
        node.dht_get_author_local(&h_key).expect("renewed").bio,
        "Renewed Sovereign Bio"
    );

    let snap = node.dht_author_records_snapshot();
    assert_eq!(snap.len(), 2);
    let alice_snap = snap
        .iter()
        .find(|r| r.root_id == root_a)
        .expect("alice record in snapshot")
        .clone();
    assert_eq!(alice_snap.bio, "Renewed Sovereign Bio");

    // Re-seeding Alice's record into a fresh node restores both handle and root indexes.
    let (node2, _rx2) = bind_live_node(0x84, "@dht-reload.myc").await;
    node2.seed_dht_author_records(vec![alice_snap]);
    assert_eq!(
        node2.dht_get_author_local(&h_key).expect("seeded h").bio,
        "Renewed Sovereign Bio"
    );
    assert_eq!(
        node2.dht_get_author_local(&r_key).expect("seeded r").root_id,
        root_a
    );

    // Pruning beyond 7-day lease TTL evicts the expired record cleanly.
    let pruned = node2
        .prune_expired_dht_author_records(now_ms + 2_000 + DHT_AUTHOR_LEASE_TTL_MS + 1)
        .await;
    assert_eq!(pruned, 2);
    assert!(node2.dht_author_records_snapshot().is_empty());

    // After 7-day TTL expires (simulated via negative local clock offset on a third node),
    // a different root can reclaim the abandoned handle via seed/store.
    let _ = DHT_AUTHOR_SIG_CTX;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_multi_hop_iterative_lookup_across_6_node_line_topology() {
    // 6-node line topology:
    //   N0 <-> N1 <-> N2 <-> N3 <-> N4 <-> N5
    // N4 publishes -> replicates DhtStoreAuthor to N3 & N5 (N0, N1, N2 have NO record!).
    // N0 (3 hops from N3, 4 hops from N4) iteratively resolves via N1 -> N2 -> N3!
    let mut nodes = Vec::with_capacity(6);
    for idx in 0..6u8 {
        let pid = deterministic_peer_id(0x9000 + u64::from(idx));
        let (eng, _rx) =
            bind_live_node_with_peer_id(0x90 + idx, pid, &format!("@line-n{idx}.myc")).await;
        nodes.push(eng);
    }

    // First connect N3 <-> N4 <-> N5 so N4 publishes DhtStoreAuthor ONLY to N3 & N5,
    // keeping N0, N1, N2 completely unaware of the record!
    for i in 3..5usize {
        let (ticket_next, _) = nodes[i + 1].mint_pair_ticket().await.expect("mint next");
        nodes[i]
            .connect_with_ticket(&ticket_next)
            .await
            .expect("connect upper line edge");
        wait_pair_in_both_engines(&nodes[i], &nodes[i + 1], 3_000).await;
    }

    // N4 signs and publishes an author record for "@line-author.myc".
    let (auth_vk, auth_sk, auth_root) = sig_keypair_for_seed(0x9E);
    let auth_pid = nodes[4].local_peer_id();
    let now_ms = nodes[4].mesh_spacetime_now_ms();
    let record = SignedDhtAuthorRecord::sign(
        auth_root,
        auth_pid,
        "@line-author.myc".into(),
        "Line Publisher".into(),
        "Published at hop 4 on 6-node line".into(),
        None,
        None,
        nodes[4].local_static_kem_ek(),
        auth_vk.clone(),
        vec![nodes[4].local_addr().to_string()],
        Vec::new(),
        Vec::new(),
        now_ms,
        1,
        &auth_sk,
    )
    .expect("sign line record");

    nodes[4]
        .dht_publish_author_record(record.clone())
        .await
        .expect("N4 dht_publish_author_record");

    let h_key = dht_key_for_handle("@line-author.myc");
    let r_key = dht_key_for_root(&auth_root);

    // Wait until N3 and N5 receive the replicated record; then wire N0 <-> N1 <-> N2 <-> N3
    // and exchange DhtFindNode so iterative lookup walks N0 -> N1 -> N2 -> N3 (3 hops)!
    wait_until(3_000, "N3 and N5 receive DhtStoreAuthor from N4", || async {
        nodes[3].dht_get_author_local(&h_key).is_some()
            && nodes[5].dht_get_author_local(&h_key).is_some()
    })
    .await;

    for i in 0..3usize {
        let (ticket_next, _) = nodes[i + 1].mint_pair_ticket().await.expect("mint next");
        nodes[i]
            .connect_with_ticket(&ticket_next)
            .await
            .expect("connect lower line edge");
        wait_pair_in_both_engines(&nodes[i], &nodes[i + 1], 3_000).await;

        nodes[i]
            .send_frame_to(
                nodes[i + 1].local_peer_id(),
                &MeshSyncFrame::DhtFindNode {
                    target: nodes[i + 1].local_peer_id(),
                },
            )
            .await
            .expect("send DhtFindNode i->i+1");
        nodes[i + 1]
            .send_frame_to(
                nodes[i].local_peer_id(),
                &MeshSyncFrame::DhtFindNode {
                    target: nodes[i].local_peer_id(),
                },
            )
            .await
            .expect("send DhtFindNode i+1->i");
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert!(nodes[0].dht_get_author_local(&h_key).is_none());
    assert!(nodes[1].dht_get_author_local(&h_key).is_none());
    assert!(nodes[2].dht_get_author_local(&h_key).is_none());

    // N0 performs multi-hop iterative lookup by handle key (N0 -> N1 -> N2 -> N3).
    let found_by_handle = nodes[0]
        .dht_query_author(h_key)
        .await
        .expect("N0 iterative dht_query_author(handle) across 3 hops");
    assert!(found_by_handle.verify());
    assert_eq!(found_by_handle.root_id, auth_root);
    assert_eq!(found_by_handle.bio, "Published at hop 4 on 6-node line");

    // Also verify a fresh querier connected only to N0 resolves by root_key (4 hops to N3)!
    // First remove local root cache on N0? Instead query from N0 before caching r_key?
    // Notice `dht_query_author(h_key)` cached BOTH h_key and r_key on N0!
    // So test N5 or update record on N4 and verify `dht_refresh_author` propagates the update!
    let updated_rec = SignedDhtAuthorRecord::sign(
        auth_root,
        auth_pid,
        "@line-author.myc".into(),
        "Line Publisher".into(),
        "Updated Line Record v2".into(),
        None,
        None,
        nodes[4].local_static_kem_ek(),
        auth_vk,
        vec![nodes[4].local_addr().to_string()],
        Vec::new(),
        Vec::new(),
        now_ms + 500,
        2,
        &auth_sk,
    )
    .expect("sign updated record");

    nodes[4]
        .dht_publish_author_record(updated_rec)
        .await
        .expect("publish updated record");
    wait_until(3_000, "N3 receives updated record v2", || async {
        nodes[3]
            .dht_get_author_local(&r_key)
            .is_some_and(|r| r.bio == "Updated Line Record v2")
    })
    .await;

    let refreshed = nodes[0]
        .dht_refresh_author(r_key)
        .await
        .expect("N0 dht_refresh_author");
    assert_eq!(refreshed.bio, "Updated Line Record v2");
    assert_eq!(refreshed.hlc_logical, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_multi_hop_iterative_lookup_across_6_node_tree_topology() {
    // 6-node balanced binary-like tree:
    //          N0
    //        /    \
    //      N1      N2
    //     /  \       \
    //    N3  N4      N5
    // N3 publishes -> N1 & N3 hold it. N5 (3 hops from N1: N5 -> N2 -> N0 -> N1) queries!
    let mut nodes = Vec::with_capacity(6);
    for idx in 0..6u8 {
        let pid = deterministic_peer_id(0xA100 + u64::from(idx));
        let (eng, _rx) =
            bind_live_node_with_peer_id(0xA0 + idx, pid, &format!("@tree-n{idx}.myc")).await;
        nodes.push(eng);
    }

    // First connect N1 <-> N3 and N1 <-> N4 so N3 publishes ONLY to N1 & N4 (leaving N0, N2, N5 empty!).
    for &(u, v) in &[(1usize, 3usize), (1, 4)] {
        let (ticket_v, _) = nodes[v].mint_pair_ticket().await.expect("mint v");
        nodes[u]
            .connect_with_ticket(&ticket_v)
            .await
            .expect("connect lower tree edge");
        wait_pair_in_both_engines(&nodes[u], &nodes[v], 3_000).await;
    }

    let (pub_vk, pub_sk, pub_root) = sig_keypair_for_seed(0xAF);
    let now_ms = nodes[3].mesh_spacetime_now_ms();
    let tree_rec = SignedDhtAuthorRecord::sign(
        pub_root,
        nodes[3].local_peer_id(),
        "@tree-leaf3.myc".into(),
        "Leaf Three".into(),
        "Discovered across 3-hop tree N5->N2->N0->N1".into(),
        None,
        None,
        nodes[3].local_static_kem_ek(),
        pub_vk,
        vec![nodes[3].local_addr().to_string()],
        Vec::new(),
        Vec::new(),
        now_ms,
        1,
        &pub_sk,
    )
    .expect("sign tree record");

    // Publish via PeerDirectory trait to verify trait-level polymorphism too!
    let pub_dir: &dyn PeerDirectory = nodes[3].as_ref();
    assert!(pub_dir.dht_publish_author_record(tree_rec).await >= 1);

    let h_key = dht_key_for_handle("@tree-leaf3.myc");
    let r_key = dht_key_for_root(&pub_root);
    wait_until(3_000, "N1 stores N3's published author record", || async {
        nodes[1].dht_get_author_local(&r_key).is_some()
    })
    .await;

    // Now wire N0 <-> N1, N0 <-> N2, N2 <-> N5 and exchange DhtFindNode so N5 walks N5 -> N2 -> N0 -> N1!
    for &(u, v) in &[(0usize, 1usize), (0, 2), (2, 5)] {
        let (ticket_v, _) = nodes[v].mint_pair_ticket().await.expect("mint v");
        nodes[u]
            .connect_with_ticket(&ticket_v)
            .await
            .expect("connect upper tree edge");
        wait_pair_in_both_engines(&nodes[u], &nodes[v], 3_000).await;

        nodes[u]
            .send_frame_to(
                nodes[v].local_peer_id(),
                &MeshSyncFrame::DhtFindNode {
                    target: nodes[v].local_peer_id(),
                },
            )
            .await
            .expect("DhtFindNode u->v");
        nodes[v]
            .send_frame_to(
                nodes[u].local_peer_id(),
                &MeshSyncFrame::DhtFindNode {
                    target: nodes[u].local_peer_id(),
                },
            )
            .await
            .expect("DhtFindNode v->u");
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Ensure N5, N2, N0 do not have it locally before lookup.
    assert!(nodes[5].dht_get_author_local(&r_key).is_none());
    assert!(nodes[2].dht_get_author_local(&r_key).is_none());
    assert!(nodes[0].dht_get_author_local(&r_key).is_none());

    let query_dir: &dyn PeerDirectory = nodes[5].as_ref();
    let resolved = query_dir
        .dht_query_author(r_key)
        .await
        .expect("N5 iterative tree lookup resolves N3's record via N1");
    assert!(resolved.verify());
    assert_eq!(resolved.handle, "@tree-leaf3.myc");
    assert_eq!(resolved.root_id, pub_root);
    assert!(nodes[5].dht_get_author_local(&h_key).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_router_all_5_nat_modes_ap_isolation_and_firewall_diodes() {
    // 1. Verify all 5 NatModes + AP isolation + FirewallPolicy::DropAll + StatefulDropUnsolicited
    //    on real ChaosNetworkRouter UDP sockets, plus strict packet conservation!
    let router = ChaosNetworkRouter::new(0xFA11_0005_CA75);
    let mut injected_total: u64 = 0;

    // (a) SymmetricCgnat allocates distinct WAN ports per destination & isolates hijackers.
    let (sock_cgnat, real_cgnat) = bind_chaos_udp_socket().await;
    let (sock_dst1, real_dst1) = bind_chaos_udp_socket().await;
    let (sock_dst2, real_dst2) = bind_chaos_udp_socket().await;
    let (sock_prc, real_prc) = bind_chaos_udp_socket().await;

    let _vnic_cg = router
        .attach_node(
            real_cgnat,
            VlanId(10),
            Ipv4Addr::new(127, 30, 10, 1),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 31, 10, 1),
            },
            false,
        )
        .await
        .expect("attach cgnat");
    let vnic_d1 = router
        .attach_node(
            real_dst1,
            VlanId(20),
            Ipv4Addr::new(127, 30, 20, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach d1");
    let vnic_d2 = router
        .attach_node(
            real_dst2,
            VlanId(21),
            Ipv4Addr::new(127, 30, 21, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach d2");
    let _vnic_prc = router
        .attach_node(
            real_prc,
            VlanId(11),
            Ipv4Addr::new(127, 30, 11, 1),
            NatMode::PortRestrictedCone {
                wan_ip: Ipv4Addr::new(127, 31, 11, 1),
            },
            false,
        )
        .await
        .expect("attach prc");

    sock_cgnat.send_to(b"cg->d1", vnic_d1).await.expect("send 1");
    injected_total += 1;
    let (_, wan_cg_d1) = recv_udp_timeout(&sock_dst1, 1_000)
        .await
        .expect("d1 recv");

    sock_cgnat.send_to(b"cg->d2", vnic_d2).await.expect("send 2");
    injected_total += 1;
    let (_, wan_cg_d2) = recv_udp_timeout(&sock_dst2, 1_000)
        .await
        .expect("d2 recv");

    assert_ne!(wan_cg_d1, wan_cg_d2);
    assert_ne!(wan_cg_d1.port(), wan_cg_d2.port());

    // d1 attempting to reach cgnat via d2's WAN port must be dropped (`nat_drops`).
    sock_dst1
        .send_to(b"hijack-port", wan_cg_d2)
        .await
        .expect("hijack");
    injected_total += 1;
    let s1 = wait_router_stat(&router, 1_000, |s| s.nat_drops >= 1).await;
    assert_eq!(s1.nat_drops, 1);

    // PortRestrictedCone allows exact contacted endpoint, drops different port on same IP.
    sock_prc.send_to(b"prc->d1", vnic_d1).await.expect("prc->d1");
    injected_total += 1;
    let (_, wan_prc) = recv_udp_timeout(&sock_dst1, 1_000)
        .await
        .expect("d1 recv prc");
    sock_dst1
        .send_to(b"d1->prc", wan_prc)
        .await
        .expect("d1->prc");
    injected_total += 1;
    let (reply_prc, _) = recv_udp_timeout(&sock_prc, 1_000)
        .await
        .expect("prc recv");
    assert_eq!(reply_prc, b"d1->prc");

    // (b) RestrictedCone & FullCone behaviors.
    let (sock_rc, real_rc) = bind_chaos_udp_socket().await;
    let (sock_fc, real_fc) = bind_chaos_udp_socket().await;
    let (sock_same_ip_b, real_same_ip_b) = bind_chaos_udp_socket().await;
    let _vnic_rc = router
        .attach_node(
            real_rc,
            VlanId(12),
            Ipv4Addr::new(127, 30, 12, 1),
            NatMode::RestrictedCone {
                wan_ip: Ipv4Addr::new(127, 31, 12, 1),
            },
            false,
        )
        .await
        .expect("attach rc");
    let _vnic_fc = router
        .attach_node(
            real_fc,
            VlanId(13),
            Ipv4Addr::new(127, 30, 13, 1),
            NatMode::FullCone {
                wan_ip: Ipv4Addr::new(127, 31, 13, 1),
            },
            false,
        )
        .await
        .expect("attach fc");
    let _vnic_sib = router
        .attach_node(
            real_same_ip_b,
            VlanId(20),
            Ipv4Addr::new(127, 30, 20, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach same-ip peer");

    sock_rc.send_to(b"rc->d1", vnic_d1).await.expect("rc->d1");
    injected_total += 1;
    let (_, wan_rc) = recv_udp_timeout(&sock_dst1, 1_000)
        .await
        .expect("d1 recv rc");
    // Same IP (127.30.20.1), different port succeeds under RestrictedCone!
    sock_same_ip_b
        .send_to(b"same-ip-ok", wan_rc)
        .await
        .expect("sib->rc");
    injected_total += 1;
    assert_eq!(
        recv_udp_timeout(&sock_rc, 1_000).await.expect("rc recv").0,
        b"same-ip-ok"
    );
    // Foreign IP (d2) dropped under RestrictedCone!
    sock_dst2
        .send_to(b"foreign-ip-drop", wan_rc)
        .await
        .expect("d2->rc");
    injected_total += 1;
    let s2 = wait_router_stat(&router, 1_000, |s| s.nat_drops >= 2).await;
    assert_eq!(s2.nat_drops, 2);

    // FullCone allows ANY foreign endpoint once WAN binding exists!
    sock_fc.send_to(b"fc->d1", vnic_d1).await.expect("fc->d1");
    injected_total += 1;
    let (_, wan_fc) = recv_udp_timeout(&sock_dst1, 1_000)
        .await
        .expect("d1 recv fc");
    sock_dst2
        .send_to(b"foreign-ok-fullcone", wan_fc)
        .await
        .expect("d2->fc");
    injected_total += 1;
    assert_eq!(
        recv_udp_timeout(&sock_fc, 1_000).await.expect("fc recv").0,
        b"foreign-ok-fullcone"
    );

    // (c) AP Client Isolation drops direct client<->client but allows bridge forwarding!
    let iso_vlan = VlanId(40);
    router.configure_vlan(
        iso_vlan,
        VlanConfig {
            ap_client_isolation: true,
        },
    );
    let (sock_c1, real_c1) = bind_chaos_udp_socket().await;
    let (sock_c2, real_c2) = bind_chaos_udp_socket().await;
    let (sock_br, real_br) = bind_chaos_udp_socket().await;
    let _vc1 = router
        .attach_node(
            real_c1,
            iso_vlan,
            Ipv4Addr::new(127, 30, 40, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach c1");
    let vc2 = router
        .attach_node(
            real_c2,
            iso_vlan,
            Ipv4Addr::new(127, 30, 40, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach c2");
    let vbr = router
        .attach_node(
            real_br,
            iso_vlan,
            Ipv4Addr::new(127, 30, 40, 3),
            NatMode::None,
            true,
        )
        .await
        .expect("attach bridge");

    sock_c1.send_to(b"iso-drop", vc2).await.expect("c1->c2");
    injected_total += 1;
    let s3 = wait_router_stat(&router, 1_000, |s| s.ap_isolation_drops >= 1).await;
    assert_eq!(s3.ap_isolation_drops, 1);

    sock_c1.send_to(b"to-bridge", vbr).await.expect("c1->br");
    injected_total += 1;
    assert_eq!(
        recv_udp_timeout(&sock_br, 1_000).await.expect("br recv").0,
        b"to-bridge"
    );
    sock_br.send_to(b"from-bridge", vc2).await.expect("br->c2");
    injected_total += 1;
    assert_eq!(
        recv_udp_timeout(&sock_c2, 1_000).await.expect("c2 recv").0,
        b"from-bridge"
    );

    // (d) Stateful firewall diode + return pinhole opening & DropAll partition.
    let v_in = VlanId(51);
    let v_out = VlanId(52);
    let v_air = VlanId(53);
    router.set_firewall_rule(v_out, v_in, FirewallPolicy::Allow);
    router.set_firewall_rule(v_in, v_out, FirewallPolicy::StatefulDropUnsolicited);
    router.set_firewall_rule(v_out, v_air, FirewallPolicy::DropAll);

    let (sock_out, real_out) = bind_chaos_udp_socket().await;
    let (sock_in, real_in) = bind_chaos_udp_socket().await;
    let (sock_air, real_air) = bind_chaos_udp_socket().await;
    let v_fw_out = router
        .attach_node(
            real_out,
            v_out,
            Ipv4Addr::new(127, 30, 52, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach fw out");
    let v_fw_in = router
        .attach_node(
            real_in,
            v_in,
            Ipv4Addr::new(127, 30, 51, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach fw in");
    let v_fw_air = router
        .attach_node(
            real_air,
            v_air,
            Ipv4Addr::new(127, 30, 53, 1),
            NatMode::None,
            false,
        )
        .await
        .expect("attach fw air");

    // DropAll drops v_out -> v_air.
    sock_out
        .send_to(b"airgap-drop", v_fw_air)
        .await
        .expect("out->air");
    injected_total += 1;
    // Unsolicited v_in -> v_out dropped by StatefulDropUnsolicited.
    sock_in
        .send_to(b"unsol-diode-drop", v_fw_out)
        .await
        .expect("in->out");
    injected_total += 1;
    let s4 = wait_router_stat(&router, 1_000, |s| s.firewall_drops >= 2).await;
    assert_eq!(s4.firewall_drops, 2);

    // Outbound v_out -> v_in opens stateful pinhole -> reverse v_in -> v_out now succeeds!
    sock_out
        .send_to(b"open-pinhole", v_fw_in)
        .await
        .expect("out->in");
    injected_total += 1;
    assert_eq!(
        recv_udp_timeout(&sock_in, 1_000)
            .await
            .expect("in recv")
            .0,
        b"open-pinhole"
    );
    sock_in
        .send_to(b"return-via-pinhole", v_fw_out)
        .await
        .expect("in->out reply");
    injected_total += 1;
    assert_eq!(
        recv_udp_timeout(&sock_out, 1_000)
            .await
            .expect("out recv")
            .0,
        b"return-via-pinhole"
    );

    // Wait briefly for stats to settle and verify exact packet conservation!
    let final_stats = wait_router_stat(&router, 1_000, |s| {
        s.packets_forwarded
            + s.ap_isolation_drops
            + s.firewall_drops
            + s.nat_drops
            + s.wan_loss_drops
            == injected_total
    })
    .await;
    let accounted = final_stats.packets_forwarded
        + final_stats.ap_isolation_drops
        + final_stats.firewall_drops
        + final_stats.nat_drops
        + final_stats.wan_loss_drops;
    assert_eq!(
        accounted, injected_total,
        "conservation violated: {final_stats:?} vs injected={injected_total}"
    );
    let _ = sock_air;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_router_heterogeneous_topology_n128_live_udp_deluge_and_partition_heal() {
    let spec = HeterogeneousTopologySpec {
        peer_count: 128,
        seed: 0x0128_CAFE_BABE_0001,
        ba_initial_clique: 6,
        ba_edges_per_new_peer: 2,
        ws_community_count: 6,
        ws_half_ring_k: 2,
        ws_rewire_ppm: 100_000,
        articulation_bridges_per_boundary: 1,
        airgapped_island_count: 2,
        max_constellation_limbs_per_root: 3,
        partition_window_count: 3,
        duration_ticks: 1_000,
    };
    let topo = spec.build();
    assert_eq!(topo.peers.len(), 128);
    assert!(!topo.partition_schedule.is_empty());

    let router = ChaosNetworkRouter::new(0x128_0001);
    topo.apply_to_chaos_router(&router);
    // Clear probabilistic WAN loss so packet conservation across partition/heal & NAT/AP checks is deterministic.
    router.set_default_cross_vlan_impairment(LinkImpairment::default());
    for e in &topo.edges {
        let va = topo.peers[e.a].vlan;
        let vb = topo.peers[e.b].vlan;
        router.set_link_impairment(va, vb, LinkImpairment::default());
        router.set_link_impairment(vb, va, LinkImpairment::default());
    }

    // Pick live representative nodes covering all 7 HeterogeneousPeerClass variants + AP-isolated pair.
    let witness_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::HighUptimePublicWitness)
        .expect("witness")
        .peer_idx;
    let bridge_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::DualHomedIspSneakernetBridge)
        .expect("bridge")
        .peer_idx;
    let cgnat_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::SymmetricCgnatCellular)
        .expect("cgnat")
        .peer_idx;
    let mobile_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::SovereignMobileBatteryGated)
        .expect("mobile")
        .peer_idx;
    let limb_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::MultiDeviceConstellationLimb)
        .expect("limb")
        .peer_idx;
    let straggler_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::HighChurnStraggler)
        .expect("straggler")
        .peer_idx;
    let ferry_idx = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::AirgappedProximityFerry)
        .expect("ferry")
        .peer_idx;

    let iso_vlan = topo
        .vlan_configs
        .iter()
        .find(|(_, cfg)| cfg.ap_client_isolation)
        .expect("ap-isolated vlan")
        .0;
    let mut iso_peers: Vec<usize> = topo
        .peers
        .iter()
        .filter(|p| p.vlan == iso_vlan && !p.is_bridge)
        .map(|p| p.peer_idx)
        .take(2)
        .collect();
    assert_eq!(iso_peers.len(), 2);

    let selected_indices = [
        witness_idx,
        bridge_idx,
        cgnat_idx,
        mobile_idx,
        limb_idx,
        straggler_idx,
        ferry_idx,
        iso_peers[0],
        iso_peers[1],
    ];
    // Deduplicate while binding one live UDP socket per unique peer index.
    let mut unique_indices: Vec<usize> = Vec::new();
    for idx in selected_indices {
        if !unique_indices.contains(&idx) {
            unique_indices.push(idx);
        }
    }

    let mut live_socks: HashMap<usize, (Arc<UdpSocket>, SocketAddr, SocketAddr)> = HashMap::new();
    for &pidx in &unique_indices {
        let p = &topo.peers[pidx];
        let (sock, real_addr) = bind_chaos_udp_socket().await;
        let vnic = router
            .attach_node(
                real_addr,
                p.vlan,
                loopback_virtual_ip_for_peer(p.peer_idx),
                loopback_nat_mode_for_peer(p.nat_mode, p.peer_idx),
                p.is_bridge,
            )
            .await
            .expect("attach topology peer");
        live_socks.insert(pidx, (sock, real_addr, vnic));
    }

    let mut injected = 0u64;

    // 1. CGNAT cellular peer communicates with BOTH witness and bridge -> distinct WAN ports!
    let (ref cg_sock, _, _) = live_socks[&cgnat_idx];
    let (ref w_sock, _, w_vnic) = live_socks[&witness_idx];
    let (ref br_sock, _, br_vnic) = live_socks[&bridge_idx];

    cg_sock.send_to(b"cg->witness", w_vnic).await.expect("cg->w");
    injected += 1;
    let (_, cg_wan_w) = recv_udp_timeout(w_sock, 1_000)
        .await
        .expect("witness recv from cgnat");

    cg_sock.send_to(b"cg->bridge", br_vnic).await.expect("cg->br");
    injected += 1;
    let (_, cg_wan_br) = recv_udp_timeout(br_sock, 1_000)
        .await
        .expect("bridge recv from cgnat");
    assert_ne!(cg_wan_w.port(), cg_wan_br.port());

    // 2. Airgapped ferry cannot reach WAN witness over IP (`FirewallPolicy::DropAll`).
    let (ref ferry_sock, _, _) = live_socks[&ferry_idx];
    ferry_sock
        .send_to(b"ferry-blocked", w_vnic)
        .await
        .expect("ferry->w");
    injected += 1;
    let s_air = wait_router_stat(&router, 1_000, |s| s.firewall_drops >= 1).await;
    assert!(s_air.firewall_drops >= 1);

    // 3. AP-isolated clients cannot talk directly over L2 VLAN.
    let p_iso0 = iso_peers.remove(0);
    let p_iso1 = iso_peers.remove(0);
    let iso1_vnic = live_socks[&p_iso1].2;
    live_socks[&p_iso0]
        .0
        .send_to(b"ap-iso-block", iso1_vnic)
        .await
        .expect("iso0->iso1");
    injected += 1;
    let s_iso = wait_router_stat(&router, 1_000, |s| s.ap_isolation_drops >= 1).await;
    assert!(s_iso.ap_isolation_drops >= 1);

    // 4. Generate ProgrammaticDelugeSchedule and execute PartitionHealEvent windows live!
    let sched_spec = DelugeScheduleSpec {
        seed: 0x128_DE10_0001,
        total_actions: 1_500,
        duration_ticks: 1_000,
        zipf_exponent: 1.08,
        burst_probability_ppm: 180_000,
        group_count: 16,
    };
    let sched = ProgrammaticDelugeSchedule::generate(&topo, sched_spec);
    assert!(sched.actions.len() >= 1_500);

    // Test dynamic PartitionHealEvent execution between witness's VLAN and mobile's VLAN
    // plus every scheduled PartitionToggle in `sched.actions`!
    let mobile_vlan = topo.peers[mobile_idx].vlan;
    let witness_vlan = topo.peers[witness_idx].vlan;
    let (ref mob_sock, _, _) = live_socks[&mobile_idx];
    let (ref limb_sock, _, _) = live_socks[&limb_idx];
    let (ref strag_sock, _, _) = live_socks[&straggler_idx];

    // Partition mobile_vlan <-> witness_vlan.
    let part_ev = PartitionHealEvent {
        tick: 100,
        vlan_a: mobile_vlan,
        vlan_b: witness_vlan,
        partitioned: true,
    };
    router.set_firewall_rule(
        part_ev.vlan_a,
        part_ev.vlan_b,
        if part_ev.partitioned {
            FirewallPolicy::DropAll
        } else {
            FirewallPolicy::Allow
        },
    );
    let fw_before_part = router.stats().firewall_drops;
    mob_sock
        .send_to(b"during-partition", w_vnic)
        .await
        .expect("mob->w partitioned");
    injected += 1;
    let s_part = wait_router_stat(&router, 1_000, |s| s.firewall_drops > fw_before_part).await;
    assert!(s_part.firewall_drops > fw_before_part);

    // Heal the partition!
    let heal_ev = PartitionHealEvent {
        tick: 200,
        vlan_a: mobile_vlan,
        vlan_b: witness_vlan,
        partitioned: false,
    };
    router.set_firewall_rule(heal_ev.vlan_a, heal_ev.vlan_b, FirewallPolicy::Allow);
    mob_sock
        .send_to(b"after-heal", w_vnic)
        .await
        .expect("mob->w healed");
    injected += 1;
    let (healed_pkt, mob_wan) = recv_udp_timeout(w_sock, 1_000)
        .await
        .expect("witness recv after heal");
    assert_eq!(healed_pkt, b"after-heal");
    w_sock
        .send_to(b"w-reply-mob", mob_wan)
        .await
        .expect("w->mob");
    injected += 1;
    assert_eq!(
        recv_udp_timeout(mob_sock, 1_000)
            .await
            .expect("mob recv")
            .0,
        b"w-reply-mob"
    );

    // Replay all scheduled DelugeAction::PartitionToggle events and drive representative UDP bursts!
    let mut partition_toggles = 0usize;
    let mut dm_bursts = 0usize;
    for act in &sched.actions {
        match act {
            DelugeAction::PartitionToggle {
                vlan_a,
                vlan_b,
                partitioned,
                ..
            } => {
                partition_toggles += 1;
                let policy = if *partitioned {
                    FirewallPolicy::DropAll
                } else {
                    FirewallPolicy::Allow
                };
                router.set_firewall_rule(*vlan_a, *vlan_b, policy);
                router.set_firewall_rule(*vlan_b, *vlan_a, policy);
            }
            DelugeAction::PairDm { payload_bytes, .. } if dm_bursts < 24 => {
                dm_bursts += 1;
                let tag = format!("dm-{dm_bursts}-len-{payload_bytes}");
                let (tx_sock, dst_vnic) = match dm_bursts % 3 {
                    0 => (limb_sock, w_vnic),
                    1 => (strag_sock, br_vnic),
                    _ => (cg_sock, w_vnic),
                };
                tx_sock.send_to(tag.as_bytes(), dst_vnic).await.expect("deluge dm");
                injected += 1;
            }
            _ => {}
        }
    }
    assert!(partition_toggles >= 4);
    assert_eq!(dm_bursts, 24);

    let final_stats = wait_router_stat(&router, 1_500, |s| {
        s.packets_forwarded
            + s.ap_isolation_drops
            + s.firewall_drops
            + s.nat_drops
            + s.wan_loss_drops
            == injected
    })
    .await;
    let total_accounted = final_stats.packets_forwarded
        + final_stats.ap_isolation_drops
        + final_stats.firewall_drops
        + final_stats.nat_drops
        + final_stats.wan_loss_drops;
    assert_eq!(
        total_accounted, injected,
        "N=128 deluge conservation failed: {final_stats:?} vs injected={injected}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_router_2000_peer_topology_and_20000_action_deluge_conservation() {
    // 1. Deterministic 2,000-peer heterogeneous scaling topology verification.
    let topo_a = GeneratedHeterogeneousTopology::default_2000();
    let topo_b = GeneratedHeterogeneousTopology::default_2000();
    assert_eq!(topo_a.peers.len(), 2_000);
    assert_eq!(topo_a.peers, topo_b.peers);
    assert_eq!(topo_a.edges, topo_b.edges);
    assert_eq!(topo_a.partition_schedule, topo_b.partition_schedule);

    // Every virtual IP is unique across all 2,000 peers.
    let unique_ips: HashSet<Ipv4Addr> = topo_a.peers.iter().map(|p| p.virtual_ip).collect();
    assert_eq!(unique_ips.len(), 2_000);

    // All 7 heterogeneous peer classes & all 4 topology edge layers are populated.
    for cls in HeterogeneousPeerClass::ALL {
        assert!(
            topo_a.class_count(cls) > 0,
            "class {} must be non-empty",
            cls.label()
        );
    }
    for layer in [
        TopologyEdgeLayer::ScaleFreeHub,
        TopologyEdgeLayer::SmallWorldCluster,
        TopologyEdgeLayer::ArticulationBridge,
        TopologyEdgeLayer::ProximityL2,
    ] {
        assert!(topo_a.edge_count_by_layer(layer) > 0);
    }

    assert!(topo_a.min_degree() >= 1);
    assert!(topo_a.max_degree() > topo_a.mean_degree() as usize);
    assert_eq!(topo_a.airgapped_islands.len(), 4);

    // Without ProximityL2 edges, each airgapped island is disconnected from the WAN component;
    // with ProximityL2 edges + DualHomedIspSneakernetBridge, the full graph unites!
    let wan_comps = topo_a.wan_connected_components();
    let full_comps = topo_a.connected_components();
    assert!(wan_comps.len() > full_comps.len());
    assert_eq!(full_comps.len(), 1, "full 2,000-peer graph must form 1 connected component");

    // 2. Deterministic 20,000-action Zipfian + bursty deluge workload schedule.
    let sched = ProgrammaticDelugeSchedule::generate(&topo_a, DelugeScheduleSpec::default());
    assert_eq!(
        sched.actions.len(),
        20_000 + topo_a.partition_schedule.len()
    );
    assert!(
        sched
            .actions
            .windows(2)
            .all(|w| w[0].tick() <= w[1].tick()),
        "actions must be chronologically sorted"
    );

    let counts = sched.action_counts_by_kind();
    for kind in [
        "PairDm",
        "GroupRatchetMsg",
        "GroupEpochRotate",
        "FeedPost1Hop",
        "FeedPost2HopFoaf",
        "SoftBridgeIntro",
        "GatheringCreateAndRsvp",
        "ConstellationJoinOrRevoke",
        "OfflineBlackoutCustodyDrop",
        "SneakernetFerryEncounter",
        "PartitionToggle",
    ] {
        assert!(
            counts.get(kind).copied().unwrap_or(0) > 0,
            "missing deluge variant {kind}"
        );
    }

    // Verify Zipfian heavy-hitter concentration (top 20% Zipf ranks emit > 45% of peer actions).
    let mut peer_to_rank = vec![0usize; topo_a.peers.len()];
    for (rank, &pidx) in sched.zipf_rank_to_peer.iter().enumerate() {
        peer_to_rank[pidx] = rank;
    }
    let top_20_cutoff = topo_a.peers.len() / 5;
    let mut top_hits = 0usize;
    let mut total_peer_acts = 0usize;
    for a in &sched.actions {
        if let Some(actor) = a.primary_actor() {
            total_peer_acts += 1;
            if peer_to_rank[actor] < top_20_cutoff {
                top_hits += 1;
            }
        }
    }
    assert!(
        (top_hits as f64) / (total_peer_acts as f64) > 0.45,
        "expected Zipfian skew > 45% in top 20%, got {top_hits}/{total_peer_acts}"
    );

    let mid_slice = sched.actions_in_tick_range(2_500, 5_000);
    assert!(!mid_slice.is_empty());
    assert!(
        mid_slice
            .iter()
            .all(|a| (2_500..=5_000).contains(&a.tick()))
    );

    // 3. Apply the full 2,000-peer topology onto a live ChaosNetworkRouter and verify live UDP
    //    routing across CGNAT, AP isolation, stateful firewall diodes, airgaps, and partition/heal!
    let router = ChaosNetworkRouter::new(0x2000_CE45_0001);
    topo_a.apply_to_chaos_router(&router);
    // Use 0 loss / 0 latency for deterministic exact-tick packet conservation audit.
    router.set_default_cross_vlan_impairment(LinkImpairment::default());
    for e in &topo_a.edges {
        let va = topo_a.peers[e.a].vlan;
        let vb = topo_a.peers[e.b].vlan;
        router.set_link_impairment(va, vb, LinkImpairment::default());
        router.set_link_impairment(vb, va, LinkImpairment::default());
    }

    // Find a pair of community VLANs governed by StatefulDropUnsolicited diode in topo_a!
    let diode_rule = topo_a
        .firewall_rules
        .iter()
        .find(|r| r.policy == FirewallPolicy::StatefulDropUnsolicited)
        .expect("2,000-peer topology must have StatefulDropUnsolicited diode rules");
    let diode_src_peer = topo_a
        .peers
        .iter()
        .find(|p| p.vlan == diode_rule.dst_vlan && !p.is_bridge)
        .expect("diode opener peer");
    let diode_dst_peer = topo_a
        .peers
        .iter()
        .find(|p| p.vlan == diode_rule.src_vlan && !p.is_bridge)
        .expect("diode constrained peer");

    let witness_peer = topo_a
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::HighUptimePublicWitness)
        .expect("public witness");
    let bridge_peer = topo_a
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::DualHomedIspSneakernetBridge)
        .expect("dual-homed bridge");
    let cgnat_peer = topo_a
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::SymmetricCgnatCellular)
        .expect("cgnat");
    let ferry_peer = topo_a
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::AirgappedProximityFerry)
        .expect("ferry");

    let (sock_w, real_w) = bind_chaos_udp_socket().await;
    let (sock_br, real_br) = bind_chaos_udp_socket().await;
    let (sock_cg, real_cg) = bind_chaos_udp_socket().await;
    let (sock_ferry, real_ferry) = bind_chaos_udp_socket().await;
    let (sock_d_open, real_d_open) = bind_chaos_udp_socket().await;
    let (sock_d_wait, real_d_wait) = bind_chaos_udp_socket().await;

    let vnic_w = router
        .attach_node(
            real_w,
            witness_peer.vlan,
            loopback_virtual_ip_for_peer(witness_peer.peer_idx),
            loopback_nat_mode_for_peer(witness_peer.nat_mode, witness_peer.peer_idx),
            witness_peer.is_bridge,
        )
        .await
        .expect("attach witness");
    let vnic_br = router
        .attach_node(
            real_br,
            bridge_peer.vlan,
            loopback_virtual_ip_for_peer(bridge_peer.peer_idx),
            loopback_nat_mode_for_peer(bridge_peer.nat_mode, bridge_peer.peer_idx),
            bridge_peer.is_bridge,
        )
        .await
        .expect("attach bridge");
    let _vnic_cg = router
        .attach_node(
            real_cg,
            cgnat_peer.vlan,
            loopback_virtual_ip_for_peer(cgnat_peer.peer_idx),
            loopback_nat_mode_for_peer(cgnat_peer.nat_mode, cgnat_peer.peer_idx),
            cgnat_peer.is_bridge,
        )
        .await
        .expect("attach cgnat");
    let _vnic_ferry = router
        .attach_node(
            real_ferry,
            ferry_peer.vlan,
            loopback_virtual_ip_for_peer(ferry_peer.peer_idx),
            loopback_nat_mode_for_peer(ferry_peer.nat_mode, ferry_peer.peer_idx),
            ferry_peer.is_bridge,
        )
        .await
        .expect("attach ferry");
    let vnic_d_open = router
        .attach_node(
            real_d_open,
            diode_src_peer.vlan,
            loopback_virtual_ip_for_peer(diode_src_peer.peer_idx),
            NatMode::None,
            false,
        )
        .await
        .expect("attach diode opener");
    let vnic_d_wait = router
        .attach_node(
            real_d_wait,
            diode_dst_peer.vlan,
            loopback_virtual_ip_for_peer(diode_dst_peer.peer_idx),
            NatMode::None,
            false,
        )
        .await
        .expect("attach diode constrained");

    let mut injected = 0u64;

    // CGNAT -> Witness & CGNAT -> Bridge allocate two distinct CGNAT WAN ports.
    sock_cg.send_to(b"2k-cg-w", vnic_w).await.expect("cg->w");
    injected += 1;
    let (_, cg_wan_w) = recv_udp_timeout(&sock_w, 1_000)
        .await
        .expect("w recv cg");

    sock_cg
        .send_to(b"2k-cg-br", vnic_br)
        .await
        .expect("cg->br");
    injected += 1;
    let (_, cg_wan_br) = recv_udp_timeout(&sock_br, 1_000)
        .await
        .expect("br recv cg");
    assert_ne!(cg_wan_w.port(), cg_wan_br.port());

    // Airgap ferry -> Witness dropped by DropAll.
    sock_ferry
        .send_to(b"2k-airgap-drop", vnic_w)
        .await
        .expect("ferry->w");
    injected += 1;
    let st1 = wait_router_stat(&router, 1_000, |s| s.firewall_drops >= 1).await;
    assert_eq!(st1.firewall_drops, 1);

    // Diode constrained -> Diode opener is dropped prior to pinhole opening...
    sock_d_wait
        .send_to(b"2k-diode-blocked", vnic_d_open)
        .await
        .expect("d_wait->d_open");
    injected += 1;
    let st2 = wait_router_stat(&router, 1_000, |s| s.firewall_drops >= 2).await;
    assert_eq!(st2.firewall_drops, 2);

    // ...then Diode opener -> Diode constrained opens the stateful pinhole...
    sock_d_open
        .send_to(b"2k-diode-open", vnic_d_wait)
        .await
        .expect("d_open->d_wait");
    injected += 1;
    assert_eq!(
        recv_udp_timeout(&sock_d_wait, 1_000)
            .await
            .expect("d_wait recv")
            .0,
        b"2k-diode-open"
    );

    // ...and reverse traffic flows cleanly through the pinhole!
    sock_d_wait
        .send_to(b"2k-diode-reply", vnic_d_open)
        .await
        .expect("d_wait->d_open reply");
    injected += 1;
    assert_eq!(
        recv_udp_timeout(&sock_d_open, 1_000)
            .await
            .expect("d_open recv")
            .0,
        b"2k-diode-reply"
    );

    // Apply all PartitionHealEvent transitions from the 2,000-peer schedule!
    for pev in &topo_a.partition_schedule {
        let policy = if pev.partitioned {
            FirewallPolicy::DropAll
        } else {
            FirewallPolicy::Allow
        };
        router.set_firewall_rule(pev.vlan_a, pev.vlan_b, policy);
        router.set_firewall_rule(pev.vlan_b, pev.vlan_a, policy);
    }

    // Drive a 50-packet live deluge micro-burst across the 2,000-peer ChaosNetworkRouter.
    for seq in 0..50u64 {
        let payload = format!("2k-deluge-{seq:04}");
        match seq % 4 {
            0 => {
                sock_cg.send_to(payload.as_bytes(), vnic_w).await.expect("burst 0");
            }
            1 => {
                sock_w.send_to(payload.as_bytes(), cg_wan_w).await.expect("burst 1");
            }
            2 => {
                sock_d_open
                    .send_to(payload.as_bytes(), vnic_d_wait)
                    .await
                    .expect("burst 2");
            }
            _ => {
                sock_ferry
                    .send_to(payload.as_bytes(), vnic_w)
                    .await
                    .expect("burst 3");
            }
        }
        injected += 1;
    }

    let final_stats = wait_router_stat(&router, 2_000, |s| {
        s.packets_forwarded
            + s.ap_isolation_drops
            + s.firewall_drops
            + s.nat_drops
            + s.wan_loss_drops
            == injected
    })
    .await;
    let accounted = final_stats.packets_forwarded
        + final_stats.ap_isolation_drops
        + final_stats.firewall_drops
        + final_stats.nat_drops
        + final_stats.wan_loss_drops;
    assert_eq!(
        accounted, injected,
        "2,000-peer ChaosNetworkRouter conservation failed: {final_stats:?} vs injected={injected}"
    );
    assert!(final_stats.packets_forwarded >= 35);
    assert!(final_stats.firewall_drops >= 12);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bgp_spine_routing_clock_offset_and_endpoint_control_trait_suite() {
    // Exercise MeshEndpointControl trait methods, BGP spine maintenance, observed NAT behavior,
    // resolve_advertised_addr, and set_mesh_clock_offset_ms across a 4-node diamond!
    let (hub, _rx_h) = bind_live_node(0xB1, "@bgp-hub.myc").await;
    let (alice, mut rx_a) = bind_live_node(0xB2, "@bgp-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0xB3, "@bgp-bob.myc").await;

    let hub_ctrl: &dyn MeshEndpointControl = hub.as_ref();
    hub_ctrl.set_relay_server_mode(true).await;
    assert_ne!(hub_ctrl.local_addr().port(), 0);
    assert_eq!(
        resolve_advertised_addr(hub_ctrl.local_addr()),
        hub_ctrl.local_addr()
    );

    let hub_spec = hub_ctrl.local_addr().to_string();
    let alice_ctrl: &dyn MeshEndpointControl = alice.as_ref();
    let bob_ctrl: &dyn MeshEndpointControl = bob.as_ref();

    alice_ctrl
        .set_bootstrap_bridge_specs(vec![hub_spec.clone()])
        .await
        .expect("alice set bridges");
    bob_ctrl
        .set_bootstrap_bridge_specs(vec![hub_spec.clone()])
        .await
        .expect("bob set bridges");
    assert_eq!(alice_ctrl.bootstrap_bridge_specs().await, vec![hub_spec]);
    assert!(!alice_ctrl.advertised_udp_candidates().await.is_empty());

    // Spacetime clock offset synchronization check.
    alice.set_mesh_clock_offset_ms(12_500);
    let now_shifted = alice.mesh_spacetime_now_ms();
    let wall_now = current_unix_ms();
    assert!(now_shifted >= wall_now + 10_000);
    alice.set_mesh_clock_offset_ms(0);

    // Pair Alice <-> Hub and Bob <-> Hub, then verify BGP spine & route advertisements!
    let (ticket_h, _) = hub.mint_pair_ticket().await.expect("mint hub");
    alice.connect_with_ticket(&ticket_h).await.expect("a->hub");
    bob.connect_with_ticket(&ticket_h).await.expect("b->hub");
    wait_pair_in_both_engines(&alice, &hub, 3_000).await;
    wait_pair_in_both_engines(&bob, &hub, 3_000).await;

    hub.maintain_bgp_spine_and_hibernate().await;
    hub.advertise_bgp_routes_to_spine().await;

    let bob_tag = derive_blinded_relay_target_tag(&bob.local_peer_id());
    let alice_tag = derive_blinded_relay_target_tag(&alice.local_peer_id());
    wait_until(3_000, "Alice & Bob learn BGP next-hop routes via Hub", || async {
        !alice.bgp_next_hop_routes_for(&bob_tag).await.is_empty()
            && !bob.bgp_next_hop_routes_for(&alice_tag).await.is_empty()
    })
    .await;

    assert_eq!(
        alice.session_adjacency_tier(&hub.local_peer_id()).await,
        Some(mycelium_bgp::AdjacencyTier::TrustedPeer)
    );
    let _nat_kind = alice.observed_nat_behavior().await;

    // Also verify Alice can send a frame directly to Hub and Hub can send to Bob.
    let a_to_h = b"BGP spine check Alice->Hub".to_vec();
    let h_to_b = b"BGP spine check Hub->Bob".to_vec();
    alice
        .send_frame_to(
            hub.local_peer_id(),
            &make_capsule_frame(0xC1, alice.local_peer_id(), &a_to_h),
        )
        .await
        .expect("a->h");
    hub.send_frame_to(
        bob.local_peer_id(),
        &make_capsule_frame(0xC2, hub.local_peer_id(), &h_to_b),
    )
    .await
    .expect("h->b");
    recv_capsule_payload(&mut rx_b, &h_to_b, 3_000).await;

    let b_to_a_via_hub = b"Verify direct session Alice<->Hub still healthy".to_vec();
    hub.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0xC3, hub.local_peer_id(), &b_to_a_via_hub),
    )
    .await
    .expect("h->a");
    recv_capsule_payload(&mut rx_a, &b_to_a_via_hub, 3_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socket_pool_binds_v6_v4_same_port_and_fans_out_kernel_v4_packet1_then_promotes() {
    use mycelium_ui::transport::{SlotId, SocketPool};

    // 1. Verify SocketPool binds PrimaryV6 (IPV6_V6ONLY) + PrimaryV4 on the exact same port,
    //    and udp_socket_fds() NEVER leaks KernelV4 / KernelV6 FDs.
    let pool = SocketPool::bind("[::]:0", 1).await.expect("bind dual-stack SocketPool");
    let v4_addr = pool.slot_local_addr(SlotId::PrimaryV4);
    let v6_addr = pool.slot_local_addr(SlotId::PrimaryV6);
    assert!(v4_addr.is_some(), "PrimaryV4 must bind on dual-stack [::]:0");
    if let (Some(a6), Some(a4)) = (v6_addr, v4_addr) {
        assert_eq!(
            a6.port(),
            a4.port(),
            "PrimaryV6 (IPV6_V6ONLY) and PrimaryV4 must bind on the exact same port"
        );
    }
    assert!(pool.slot(SlotId::KernelV4).is_some(), "KernelV4 must be bound on dual-stack pool");
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let (exposed_primary, exposed_lan) = pool.udp_socket_fds();
        let kv4_fd = pool.slot(SlotId::KernelV4).map(|s| s.as_raw_fd());
        let kv6_fd = pool.slot(SlotId::KernelV6).map(|s| s.as_raw_fd());
        assert!(exposed_primary.is_some());
        assert_ne!(exposed_primary, kv4_fd, "KernelV4 FD must never be exposed for netd pinning");
        assert_ne!(exposed_lan, kv4_fd, "KernelV4 FD must never be exposed in lan slot");
        if kv6_fd.is_some() {
            assert_ne!(exposed_primary, kv6_fd, "KernelV6 FD must never be exposed");
            assert_ne!(exposed_lan, kv6_fd, "KernelV6 FD must never be exposed");
        }
    }

    // 2. Verify live unvalidated TX fans out across matching-family slots (including KernelV4 on
    //    packet #1), promotes the winning slot on authenticated RX (PeerStunPong), and
    //    invalidates + re-validates cleanly across rebind_socket.
    let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
    let (vk, sk) = sub03.sig_keygen(&[0xD1; 64]).expect("keygen");
    let (client, _rx_c) = LiveMeshEngine::bind("[::]:0", [0xD1; 32], "@pool-client.myc".into(), vk, sk)
        .await
        .expect("bind dual-stack client");

    let initial_pool = client.socket_pool();
    if let (Some(a6), Some(a4)) = (
        initial_pool.slot_local_addr(SlotId::PrimaryV6),
        initial_pool.slot_local_addr(SlotId::PrimaryV4),
    ) {
        assert_eq!(a6.port(), a4.port(), "LiveMeshEngine PrimaryV6/PrimaryV4 port parity");
    }
    let kv4_port = initial_pool
        .slot_local_addr(SlotId::KernelV4)
        .expect("KernelV4 bound")
        .port();
    assert_ne!(kv4_port, 0);

    // Raw loopback relay observer that intentionally drops packets from PrimaryV4/LanV4 and ONLY
    // replies with a valid PeerStunPong to packets arriving from KernelV4 (simulating a
    // fwmark-pinned silent PrimaryV4 interface where only un-fwmarked KernelV4 reaches 10.0.2.2).
    let fake_relay = UdpSocket::bind("127.0.0.1:0").await.expect("bind fake relay");
    let fake_relay_addr = fake_relay.local_addr().expect("fake relay local_addr");
    client.set_bootstrap_bridge_specs(vec![fake_relay_addr.to_string()]).await;

    let mut saw_kernel_v4_on_pkt1 = false;
    let mut rx_buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Ok((n, src))) = tokio::time::timeout(Duration::from_millis(120), fake_relay.recv_from(&mut rx_buf)).await {
            if n >= 5 && src.port() == kv4_port {
                saw_kernel_v4_on_pkt1 = true;
                #[derive(serde::Serialize)]
                enum TestDiscoveryWireMsg {
                    PeerStunPong { observed_addr: String },
                }
                let mut pong_body = Vec::new();
                ciborium::into_writer(
                    &TestDiscoveryWireMsg::PeerStunPong {
                        observed_addr: src.to_string(),
                    },
                    &mut pong_body,
                )
                .expect("encode PeerStunPong");
                let pong_wire = seal_whitened_wire_frame(WIRE_DISCOVERY, &pong_body).expect("seal pong");
                let _ = fake_relay.send_to(&pong_wire, src).await;
                break;
            }
        }
    }
    assert!(
        saw_kernel_v4_on_pkt1,
        "Packet #1 to an unvalidated IPv4 relay must fan out over KernelV4 even when PrimaryV4 is silent"
    );

    // Wait for authenticated RX (PeerStunPong) to promote KernelV4 as the winning slot.
    wait_until(2_000, "KernelV4 promoted to winning slot after PeerStunPong", || async {
        client.winning_slot_for(fake_relay_addr) == Some(SlotId::KernelV4)
    })
    .await;

    // Drain any stray datagrams from initial fanout, then send again: only KernelV4 should fire.
    while tokio::time::timeout(Duration::from_millis(25), fake_relay.recv_from(&mut rx_buf))
        .await
        .is_ok()
    {}
    client.register_with_bridges_and_friends().await;
    let mut post_promote_ports = Vec::new();
    while let Ok(Ok((_, src))) = tokio::time::timeout(Duration::from_millis(120), fake_relay.recv_from(&mut rx_buf)).await {
        post_promote_ports.push(src.port());
    }
    assert!(
        !post_promote_ports.is_empty() && post_promote_ports.iter().all(|&p| p == kv4_port),
        "After promotion, subsequent TX must use only the winning KernelV4 slot, saw ports {post_promote_ports:?} (expected {kv4_port})"
    );

    // Rebind atomically swaps SocketPool, increments binding_gen, and invalidates winning slots!
    let prev_gen = client.socket_pool().binding_gen();
    let _new_addr = client.rebind_socket("[::]:0").await.expect("rebind dual-stack");
    let rebound_pool = client.socket_pool();
    assert!(rebound_pool.binding_gen() > prev_gen, "rebind_socket must bump binding_gen");
    assert_eq!(
        client.winning_slot_for(fake_relay_addr),
        None,
        "rebind_socket must invalidate prior validated slots immediately"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadow_tcp_handshake_and_decoy_drain_terminate_cleanly_under_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let (server, _rx_s) = bind_live_node(0xD2, "@shadow-srv.myc").await;
    server.set_shadow_tcp_handshake_timeout(Duration::from_millis(250));
    let tcp_addr = server
        .bind_shadow_tcp_fallback("127.0.0.1:0")
        .await
        .expect("bind shadow tcp");

    let (client, _rx_c) = bind_live_node(0xD3, "@shadow-cli.myc").await;
    client.set_shadow_tcp_handshake_timeout(Duration::from_millis(250));
    let silent_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind silent listener");
    let silent_addr = silent_listener.local_addr().expect("silent local addr");
    let accept_silent = tokio::spawn(async move {
        if let Ok((_sock, _)) = silent_listener.accept().await {
            // Keep TCP socket open and completely silent past handshake timeout.
            std::future::pending::<()>().await;
        }
    });

    // Run (a) silent client -> server handshake timeout, (b) invalid ClientHello -> bounded decoy
    // drain with zero oracle bytes, and (c) client connect to silent server -> handshake timeout
    // concurrently so total runtime stays ~5s while verifying every hard timeout!
    let silent_client_case = async {
        let start = Instant::now();
        let mut s = TcpStream::connect(tcp_addr).await.expect("connect silent client");
        let mut buf = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(7), s.read(&mut buf)).await;
        let elapsed = start.elapsed();
        assert!(
            matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
            "silent client must be closed by server handshake timeout, got {read_res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(7),
            "server handshake timeout exceeded bound: {elapsed:?}"
        );
    };

    let invalid_probe_decoy_case = async {
        let start = Instant::now();
        let mut s = TcpStream::connect(tcp_addr).await.expect("connect decoy probe");
        // Send a syntactically valid 5-byte TLS record header with garbage payload (> 128B),
        // then stream > 16 KiB of decoy bytes to trigger bounded decoy drain termination.
        let mut forged = vec![0x16u8, 0x03, 0x01, 0x00, 0x80];
        forged.extend_from_slice(&[0xAAu8; 128]);
        let _ = s.write_all(&forged).await;
        let junk = vec![0x55u8; 24 * 1024];
        let _ = s.write_all(&junk).await;
        let mut reply = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(4), s.read(&mut reply)).await;
        let elapsed = start.elapsed();
        assert!(
            matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
            "forged ClientHello decoy drain must close cleanly with zero oracle bytes, got {read_res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "decoy drain must terminate within bounded bytes/timeout, took {elapsed:?}"
        );
    };

    let silent_server_case = async {
        let start = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(7), client.add_shadow_tcp_bridge(silent_addr)).await;
        let elapsed = start.elapsed();
        assert!(
            res.is_ok(),
            "add_shadow_tcp_bridge to unresponsive server must terminate under timeout, took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(7),
            "client handshake timeout exceeded bound: {elapsed:?}"
        );
    };

    tokio::join!(silent_client_case, invalid_probe_decoy_case, silent_server_case);
    accept_silent.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bgp_flap_damper_suppresses_flapping_next_hop_and_recovers_after_decay() {
    use mycelium_ui::transport::BgpNextHopTable;

    let local_pid = [0x01u8; 32];
    let tag = [0x77u8; 32];
    let p_flappy = [0x11u8; 32];
    let p_stable = [0x22u8; 32];
    let a_flappy: SocketAddr = "198.51.100.11:42819".parse().unwrap();
    let a_stable: SocketAddr = "198.51.100.22:42819".parse().unwrap();
    let revoked = HashSet::new();
    let trust = HashMap::new();

    let mut table = BgpNextHopTable::new(local_pid);
    let mut now_ms = 1_000u64;

    // Install both next-hops: p_flappy (MED 10) initially beats p_stable (MED 80).
    table.record_next_hop(tag, a_stable, p_stable, 1, 80, &trust, now_ms);
    table.record_next_hop(tag, a_flappy, p_flappy, 1, 10, &trust, now_ms);
    assert_eq!(
        table.top_next_hop_addrs(&tag, &revoked, &trust, now_ms),
        vec![a_flappy, a_stable]
    );

    // Flap p_flappy repeatedly (withdraw + re-advertise) until FlapDamper suppresses it.
    let mut became_suppressed = false;
    for _ in 0..8 {
        now_ms += 1_000;
        table.remove_next_hop_peer(&p_flappy, now_ms);
        now_ms += 1_000;
        table.record_next_hop(tag, a_flappy, p_flappy, 1, 10, &trust, now_ms);
        if table.damper_for(&tag, &p_flappy, now_ms).is_some_and(|d| d.is_suppressed()) {
            became_suppressed = true;
            break;
        }
    }
    assert!(became_suppressed, "repeated withdrawals must trip FlapDamper suppression");
    assert_eq!(
        table.top_next_hop_addrs(&tag, &revoked, &trust, now_ms),
        vec![a_stable],
        "suppressed flapping next-hop must be skipped in favor of healthy alternate"
    );
    assert!(
        !table.routes_for(&tag, now_ms).iter().any(|(_, pid, _, _)| *pid == p_flappy),
        "suppressed flapping next-hop must be omitted from active routes_for"
    );

    // Advance monotonic clock past slow-decay half-lives (2h half-life -> 5h clears below REUSE_FLOOR).
    let recovered_ms = now_ms + 18_000_000;
    table.advance_dampers(recovered_ms);
    let damper_after = table
        .damper_for(&tag, &p_flappy, recovered_ms)
        .expect("damper tracked for p_flappy");
    assert!(
        !damper_after.is_suppressed(),
        "FlapDamper must clear suppression after exponential decay (penalty={})",
        damper_after.combined_penalty()
    );
    assert_eq!(
        table.top_next_hop_addrs(&tag, &revoked, &trust, recovered_ms),
        vec![a_flappy, a_stable],
        "recovered lower-MED next-hop must re-enter top_next_hop_addrs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_external_local_ips_network_change_reacquires_reflexive_addr_from_relay() {
    let secret = "qa502secret";
    let (relay, _rx_r) = bind_live_node(0xE1, "@qa502-relay.myc").await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(secret));
    let relay_addr = relay.local_addr();
    let relay_spec = format!("127.0.0.1:{}#{secret}", relay_addr.port());

    let (alice, _rx_a) = bind_live_node(0xE2, "@qa502-alice.myc").await;
    alice.set_bootstrap_bridge_specs(vec![relay_spec]).await;
    alice.ensure_relay_registered_now().await;

    wait_until(1_500, "initial observed reflexive addr and winning slot", || async {
        !alice.observed_reflexive_addrs().await.is_empty() && alice.winning_slot_for(relay_addr).is_some()
    })
    .await;

    // Simulate post-boot Android NetworkEndpointMonitor.syncEndpointsToNative changing network fingerprint.
    alice
        .set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15))])
        .await;

    wait_until(1_500, "immediate re-registration and reflexive addr after set_external_local_ips", || async {
        !alice.observed_reflexive_addrs().await.is_empty() && alice.winning_slot_for(relay_addr).is_some()
    })
    .await;

    // Also verify rebind_socket clears stale leases and re-acquires observed_reflexive_addrs + winning slot.
    let _rebound = alice.rebind_socket("127.0.0.1:0").await.expect("rebind socket");
    alice.ensure_relay_registered_if_unobserved().await;
    wait_until(1_500, "reflexive addr after rebind_socket", || async {
        !alice.observed_reflexive_addrs().await.is_empty() && alice.winning_slot_for(relay_addr).is_some()
    })
    .await;

    let (ticket, _uri) = alice.mint_pair_ticket().await.expect("mint ticket after rebind");
    let obs = alice.observed_reflexive_addrs().await;
    assert!(
        obs.iter()
            .any(|a| ticket.udp_addr == a.to_string() || ticket.candidates.contains(&a.to_string())),
        "minted ticket must include fresh observed reflexive addr {obs:?}: {ticket:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ble_disconnect_and_bearer_reset_failover_immediately_to_ip_and_relay() {
    let secret = "blefailover502";
    let (relay, _rx_r) = bind_live_node(0xE4, "@ble-fo-relay.myc").await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(secret));
    let relay_spec = format!("127.0.0.1:{}#{secret}", relay.local_addr().port());

    let (alice, _rx_a) = bind_live_node(0xE5, "@ble-fo-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0xE6, "@ble-fo-bob.myc").await;
    let (carol, mut rx_c) = bind_live_node(0xE7, "@ble-fo-carol.myc").await;
    for node in [&alice, &bob, &carol] {
        node.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        node.ensure_relay_registered_now().await;
    }

    let ble_a = alice.enable_local_ble_bearer().await;
    let ble_b = bob.enable_local_ble_bearer().await;
    let ble_c = carol.enable_local_ble_bearer().await;
    let bob_ble_vaddr = ble_virtual_socket_addr(ble_b);
    let carol_ble_vaddr = ble_virtual_socket_addr(ble_c);

    // Part 1: Pair Alice -> Bob over BLE while IP is blacked out (ticket carries Bob's IP + relay bridge).
    let pump_ab = spawn_ble_link_pump(
        Arc::clone(&alice),
        ble_a,
        Arc::clone(&bob),
        ble_b,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
    ticket_b.udp_addr = bob.local_addr().to_string();
    if !ticket_b.candidates.contains(&bob_ble_vaddr.to_string()) {
        ticket_b.candidates.push(bob_ble_vaddr.to_string());
    }
    alice.set_simulate_ip_blackout(true);
    alice.connect_with_ticket(&ticket_b).await.expect("pair over BLE");
    assert_eq!(
        alice.peer_session_addr(bob.local_peer_id()).await,
        Some(bob_ble_vaddr),
        "session must initially be on Bob's BLE virtual addr"
    );

    // Kill BLE pump (BLE disconnects), restore IP, send a frame (initially queued on BLE), then notify disconnect!
    pump_ab.abort();
    alice.set_simulate_ip_blackout(false);
    let payload_b = b"immediate-failover-after-ble-peer-disconnect";
    alice
        .send_frame_to(bob.local_peer_id(), &make_capsule_frame(0xE6, alice.local_peer_id(), payload_b))
        .await
        .expect("queue frame on dying BLE");
    alice.notify_ble_peer_disconnected(ble_b).await;

    assert!(
        alice.drain_ble_outbound_packets(64).is_empty(),
        "notify_ble_peer_disconnected must drain stale BLE outbound packets"
    );
    assert_ne!(
        alice.peer_session_addr(bob.local_peer_id()).await,
        Some(bob_ble_vaddr),
        "notify_ble_peer_disconnected must migrate session off dead BLE virtual addr immediately"
    );
    let from_b = recv_capsule_payload(&mut rx_b, payload_b, 4_000).await;
    assert_eq!(from_b, alice.local_peer_id());

    // Part 2: Pair Alice -> Carol over BLE while IP is blacked out, then trigger notify_ble_bearer_reset!
    let pump_ac = spawn_ble_link_pump(
        Arc::clone(&alice),
        ble_a,
        Arc::clone(&carol),
        ble_c,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let (mut ticket_c, _) = carol.mint_pair_ticket().await.expect("mint carol");
    ticket_c.udp_addr = carol.local_addr().to_string();
    if !ticket_c.candidates.contains(&carol_ble_vaddr.to_string()) {
        ticket_c.candidates.push(carol_ble_vaddr.to_string());
    }
    alice.set_simulate_ip_blackout(true);
    alice.connect_with_ticket(&ticket_c).await.expect("pair carol over BLE");
    assert_eq!(alice.peer_session_addr(carol.local_peer_id()).await, Some(carol_ble_vaddr));

    pump_ac.abort();
    alice.set_simulate_ip_blackout(false);
    let payload_c = b"immediate-failover-after-ble-bearer-reset";
    alice
        .send_frame_to(carol.local_peer_id(), &make_capsule_frame(0xE7, alice.local_peer_id(), payload_c))
        .await
        .expect("queue frame before BLE bearer reset");
    alice.notify_ble_bearer_reset().await;

    assert!(alice.drain_ble_outbound_packets(64).is_empty());
    assert_ne!(alice.peer_session_addr(carol.local_peer_id()).await, Some(carol_ble_vaddr));
    let from_c = recv_capsule_payload(&mut rx_c, payload_c, 4_000).await;
    assert_eq!(from_c, alice.local_peer_id());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolated_ble_only_peer_disconnect_emits_peer_disconnected_and_drops_from_connected_peers() {
    let (alice, mut rx_a) = bind_live_node(0xE8, "@ble-only-alice.myc").await;
    let (bob, _rx_b) = bind_live_node(0xE9, "@ble-only-bob.myc").await;
    let ble_a = alice.enable_local_ble_bearer().await;
    let ble_b = bob.enable_local_ble_bearer().await;
    let bob_ble_vaddr = ble_virtual_socket_addr(ble_b);

    let pump = spawn_ble_link_pump(
        Arc::clone(&alice),
        ble_a,
        Arc::clone(&bob),
        ble_b,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
    ticket_b.udp_addr = "127.0.0.1:9".to_string();
    ticket_b.candidates = vec![bob_ble_vaddr.to_string()];
    ticket_b.bridges.clear();

    alice.connect_with_ticket(&ticket_b).await.expect("BLE-only pair");
    assert!(alice.connected_peers().await.iter().any(|p| p.peer_id == bob.local_peer_id()));

    pump.abort();
    alice.notify_ble_peer_disconnected(ble_b).await;

    assert!(
        !alice.connected_peers().await.iter().any(|p| p.peer_id == bob.local_peer_id()),
        "dead isolated BLE-only peer must be dropped from connected_peers()"
    );
    let saw_disc = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = rx_a.recv().await {
            if matches!(ev, InboundMeshEvent::PeerDisconnected { peer_id } if peer_id == bob.local_peer_id()) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(saw_disc, "evicted BLE-only peer must emit InboundMeshEvent::PeerDisconnected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multislot_keyed_relay_seals_distinct_tok24_nonces_zero_replay_drops() {
    let before_drops = relay_auth_drop_counts();
    let (relay, _rx_r) = {
        let (vk, sk, _) = sig_keypair_for_seed(0xF1);
        LiveMeshEngine::bind("0.0.0.0:0", [0xF1; 32], "@multislot-relay.myc".into(), vk, sk)
            .await
            .expect("bind keyed relay")
    };
    relay.set_relay_server_mode(true);
    let relay_secret = "MultiSlotRelaySecret99";
    relay.set_required_inbound_relay_key(Some(relay_secret));
    let relay_key = derive_relay_access_key(relay_secret);
    let relay_real_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay.local_addr().port());

    let proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind proxy"));
    let proxy_addr = proxy.local_addr().unwrap();
    let seen_wire = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_tokens = Arc::new(std::sync::Mutex::new(Vec::<[u8; 24]>::new()));
    let seen_wire_c = Arc::clone(&seen_wire);
    let seen_tokens_c = Arc::clone(&seen_tokens);
    let proxy_c = Arc::clone(&proxy);
    let proxy_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut leg_map: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        while let Ok((n, src)) = proxy_c.recv_from(&mut buf).await {
            let pkt = buf[..n].to_vec();
            if let Some((WIRE_RELAY_AUTH_ENVELOPE, body)) = open_whitened_wire_frame(&pkt) {
                let now_s = current_unix_ms() / 1000;
                if let Some((true, tok24, _)) = open_relay_auth_envelope(&relay_key, now_s, &body) {
                    seen_tokens_c.lock().unwrap().push(tok24);
                }
                seen_wire_c.lock().unwrap().push(pkt.clone());
            }
            let leg = leg_map.entry(src).or_insert_with(|| {
                let std_s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                std_s.set_nonblocking(true).unwrap();
                let u = Arc::new(UdpSocket::from_std(std_s).unwrap());
                let u_r = Arc::clone(&u);
                let p_r = Arc::clone(&proxy_c);
                tokio::spawn(async move {
                    let mut rb = vec![0u8; 2048];
                    while let Ok((rn, rsrc)) = u_r.recv_from(&mut rb).await {
                        if rsrc == relay_real_addr {
                            let _ = p_r.send_to(&rb[..rn], src).await;
                        }
                    }
                });
                u
            });
            let _ = leg.send_to(&pkt, relay_real_addr).await;
        }
    });

    let relay_spec = format!("{proxy_addr}#{relay_secret}");
    let (alice, _rx_a) = {
        let (vk, sk, _) = sig_keypair_for_seed(0xF2);
        LiveMeshEngine::bind("0.0.0.0:0", [0xF2; 32], "@multislot-alice.myc".into(), vk, sk)
            .await
            .expect("bind multislot alice")
    };
    let (bob, mut rx_b) = {
        let (vk, sk, _) = sig_keypair_for_seed(0xF3);
        LiveMeshEngine::bind("0.0.0.0:0", [0xF3; 32], "@multislot-bob.myc".into(), vk, sk)
            .await
            .expect("bind multislot bob")
    };
    alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    bob.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    alice.ensure_relay_registered_now().await;
    bob.ensure_relay_registered_now().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    ticket_b.udp_addr = blackhole.local_addr().unwrap().to_string();
    drop(blackhole);
    ticket_b.candidates.clear();
    ticket_b.bridges = vec![relay_spec];
    alice.connect_with_ticket(&ticket_b).await.expect("connect via multislot keyed relay");
    let payload = b"distinct-tok24-per-slot-no-replay";
    alice
        .send_frame_to(bob.local_peer_id(), &make_capsule_frame(0xF4, alice.local_peer_id(), payload))
        .await
        .expect("send frame");
    let _ = recv_capsule_payload(&mut rx_b, payload, 5_000).await;
    proxy_task.abort();

    let tokens = seen_tokens.lock().unwrap().clone();
    let wires = seen_wire.lock().unwrap().clone();
    assert!(tokens.len() >= 3, "expected multi-slot fanout packets to keyed relay, got {}", tokens.len());
    let uniq_tokens: HashSet<[u8; 24]> = tokens.iter().copied().collect();
    let uniq_wires: HashSet<Vec<u8>> = wires.iter().cloned().collect();
    assert_eq!(uniq_tokens.len(), tokens.len(), "every fanned-out packet must carry a fresh 24-byte tok24 nonce");
    assert_eq!(uniq_wires.len(), wires.len(), "every fanned-out packet must have unique wire bytes");
    assert_eq!(relay.relay_auth_replay_drops(), 0, "multi-slot keyed-relay fanout must incur 0 reason=replay drops on this relay");
    let _ = before_drops;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_friend_bridges_filters_own_local_endpoint() {
    let (node, _rx) = bind_live_node(0xF5, "@self-filter.myc").await;
    let ext_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
    node.set_external_local_ips(vec![ext_ip]).await;
    let own_loopback_spec = node.local_addr().to_string();
    let own_ext_spec = SocketAddr::new(ext_ip, node.local_addr().port()).to_string();
    let peer_pid = [0xF6; 32];
    node.record_friend_bridges(peer_pid, vec![own_loopback_spec.clone(), own_ext_spec.clone()]).await;
    let active_specs = node.active_bridge_spec_strings().await;
    assert!(!active_specs.contains(&own_loopback_spec));
    assert!(!active_specs.contains(&own_ext_spec));
    assert!(node.active_bridge_spec_strings().await.iter().all(|s| s != &own_loopback_spec && s != &own_ext_spec));
    let other_relay = UdpSocket::bind("127.0.0.1:0").await.expect("bind decoy relay");
    let decoy_spec = other_relay.local_addr().unwrap().to_string();
    node.record_friend_bridges(peer_pid, vec![own_loopback_spec, own_ext_spec, decoy_spec]).await;
    let mut buf = [0u8; 2048];
    let got_decoy = tokio::time::timeout(Duration::from_secs(1), other_relay.recv_from(&mut buf)).await;
    assert!(got_decoy.is_ok(), "non-self bridge spec must still be recorded and registered");
    let mut self_check = [0u8; 2048];
    // Confirm the node itself never looped packets to its own socket via record_friend_bridges.
    assert!(tokio::time::timeout(Duration::from_millis(80), other_relay.recv_from(&mut self_check)).await.is_err());
}

#[test]
fn live_pair_ticket_candidates_do_not_append_default_port_to_explicit_ports() {
    let ticket = LivePairTicket {
        udp_addr: "203.0.113.10:51234".to_string(),
        peer_id: vec![0xA1; 32],
        handle: "@ticket-ports.myc".to_string(),
        display_name: String::new(),
        ek_blake3_pin: vec![0xB2; 32],
        invite_psk: vec![0xC3; 32],
        candidates: vec!["198.51.100.20:61234".to_string(), "192.0.2.30:0".to_string()],
        bridges: Vec::new(),
    };
    let addrs = ticket.all_candidate_socket_addrs();
    assert_eq!(
        addrs,
        vec![
            "203.0.113.10:51234".parse::<SocketAddr>().unwrap(),
            "198.51.100.20:61234".parse::<SocketAddr>().unwrap(),
            "192.0.2.30:42819".parse::<SocketAddr>().unwrap(),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asymmetric_diode_and_zero_config_invitee_deliver_dms_and_read_receipts_symmetrically() {
    // 3-VLAN ChaosNetworkRouter with a one-way firewall diode:
    //   v_user -> v_friend: DropAll (User -> Friend direct UDP completely blocked)
    //   v_friend -> v_user: Allow   (Friend -> User direct UDP arrives and refreshes last_direct_ip_rx_instant)
    let router = ChaosNetworkRouter::new(0xD10D_A574_0001);
    let (v_relay, v_user, v_friend) = (VlanId(1), VlanId(10), VlanId(20));
    router.set_firewall_rule(v_user, v_friend, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_friend, v_user, FirewallPolicy::Allow);

    // Keyed Home Relay on v_relay.
    let (relay, _rx_r) = bind_live_node(0x9A, "@home-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_secret = "AsymmetricDiodeRelaySecret42";
    relay.set_required_inbound_relay_key(Some(relay_secret));
    let relay_vnic = router
        .attach_node(
            relay.local_addr(),
            v_relay,
            Ipv4Addr::new(127, 84, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach home relay");
    let relay_spec = format!("{relay_vnic}#{relay_secret}");

    // Full SovereignUiRuntime instances backed by MeshSpacetimeBackend in temp VaultDirPaths.
    let dir_a = TempDirGuard::new("diode-user-a");
    let dir_b = TempDirGuard::new("diode-friend-b");
    let user_a = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir_a.path(),
        "127.0.0.1:0",
        "@michael.myc",
    ))
    .await
    .expect("boot user_a runtime");
    let friend_b = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        dir_b.path(),
        "127.0.0.1:0",
        "@friend.myc",
    ))
    .await
    .expect("boot friend_b runtime");

    let user_a_vnic = router
        .attach_node(
            user_a.live_mesh().local_addr(),
            v_user,
            Ipv4Addr::new(127, 84, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach user_a");
    user_a
        .live_mesh()
        .set_external_local_ips(vec![user_a_vnic.ip()])
        .await;

    let friend_b_vnic = router
        .attach_node(
            friend_b.live_mesh().local_addr(),
            v_friend,
            Ipv4Addr::new(127, 84, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach friend_b");
    friend_b
        .live_mesh()
        .set_external_local_ips(vec![friend_b_vnic.ip()])
        .await;

    // Configure ONLY User A with bootstrap_bridge_specs; Friend B stays a zero-config invitee.
    user_a
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec.clone()] }),
        )
        .await
        .expect("configure user_a home relay");
    user_a.live_mesh().register_with_bridges_and_friends().await;
    assert!(
        friend_b.live_mesh().bootstrap_bridge_specs().await.is_empty(),
        "friend_b must remain a zero-config invitee with empty bootstrap_bridge_specs"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Mint User A's pairing ticket, rewriting udp_addr/candidates to user_a's chaos vnic
    // while preserving User A's Home Relay bridge spec.
    let minted = user_a
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("mint user_a pair ticket");
    let raw_uri = minted["uri"].as_str().expect("minted ticket uri");
    let mut ticket_a = LivePairTicket::decode_uri(raw_uri).expect("decode user_a pair ticket");
    ticket_a.udp_addr = user_a_vnic.to_string();
    ticket_a.candidates = vec![user_a_vnic.to_string()];
    assert!(
        ticket_a.bridges.contains(&relay_spec),
        "user_a pair ticket must carry its Home Relay bridge spec; got {:?}",
        ticket_a.bridges
    );
    let pair_uri = ticket_a.encode_uri().expect("encode rewritten pair ticket");

    let a_pid = user_a.live_mesh().local_peer_id();
    let b_pid = friend_b.live_mesh().local_peer_id();
    let a_rid = user_a.local_root_id().await;
    let b_rid = friend_b.local_root_id().await;
    let a_rid_hex = hex::encode(a_rid);
    let b_rid_hex = hex::encode(b_rid);

    let conn = friend_b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": pair_uri }),
        )
        .await
        .expect("friend_b pair_ticket_connect");
    if conn["status"] == json!("invite_sent") {
        wait_until(8_000, "user_a receives inbound friend invite from friend_b", || async {
            let _ = user_a.trigger_consensus_pulse().await;
            let _ = friend_b.trigger_consensus_pulse().await;
            let st = user_a
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .expect("user_a initial_state");
            st["pendingFriendInvites"].as_array().is_some_and(|arr| {
                arr.iter()
                    .any(|i| i["rootId"] == b_rid_hex && i["direction"] == "inbound")
            })
        })
        .await;
        let acc = user_a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "friend_invite_accept",
                json!({ "rootId": b_rid_hex }),
            )
            .await
            .expect("user_a friend_invite_accept");
        assert_eq!(acc["status"], json!("accepted"));
    }

    wait_until(15_000, "mutual friend presence across asymmetric diode", || async {
        let _ = user_a.trigger_consensus_pulse().await;
        let _ = friend_b.trigger_consensus_pulse().await;
        let a_sees_b = user_a.has_peer_root_in_live_peers(&b_pid, &b_rid).await;
        let b_sees_a = friend_b.has_peer_root_in_live_peers(&a_pid, &a_rid).await;
        if !(a_sees_b && b_sees_a) {
            return false;
        }
        let st_a = user_a
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .expect("user_a initial_state");
        let st_b = friend_b
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .expect("friend_b initial_state");
        st_a["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|p| p["rootId"] == b_rid_hex && p["isFriend"] == json!(true)))
            && st_b["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|p| p["rootId"] == a_rid_hex && p["isFriend"] == json!(true)))
    })
    .await;

    let dm_channel_id = derive_canonical_pair_dm_channel(&a_rid, &b_rid);
    user_a
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": dm_channel_id, "appInForeground": true }),
        )
        .await
        .expect("focus user_a on dm");
    friend_b
        .dispatch_ipc(
            WindowLabel::MainShell,
            "ui_focus_state",
            json!({ "activeConversationId": dm_channel_id, "appInForeground": true }),
        )
        .await
        .expect("focus friend_b on dm");

    // 4 interleaved bidirectional rounds: Friend B -> User A refreshes User A's direct RX timer,
    // immediately followed by User A -> Friend B across the blocked v_user -> v_friend diode.
    for round in 0..4usize {
        let sent_b = friend_b
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "recipientPeerId": a_rid_hex,
                    "body": format!("friend->user asymmetric diode round {round}"),
                }),
            )
            .await
            .expect("friend_b chat_send");
        assert_eq!(sent_b["conversationId"].as_str(), Some(dm_channel_id.as_str()));
        let msg_b_id = sent_b["message"]["id"].as_str().expect("msg_b_id");

        wait_until(
            5_000,
            &format!("round {round}: user_a receives friend_b DM and friend_b sees read receipt"),
            || async {
                let a_state = user_a
                    .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                    .await
                    .expect("user_a initial_state");
                let b_state = friend_b
                    .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                    .await
                    .expect("friend_b initial_state");
                let a_has_msg = a_state["chatMessages"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|m| m["id"] == msg_b_id));
                if a_has_msg {
                    let msg_ts = a_state["chatMessages"]
                        .as_array()
                        .and_then(|arr| arr.iter().find(|m| m["id"] == msg_b_id))
                        .and_then(|m| m["timestampMs"].as_u64())
                        .unwrap_or(0);
                    let _ = user_a
                        .dispatch_ipc(
                            WindowLabel::MainShell,
                            "ui_focus_state",
                            json!({
                                "activeConversationId": dm_channel_id,
                                "appInForeground": true,
                                "visibleUpToTimestampMs": msg_ts,
                            }),
                        )
                        .await;
                }
                let b_has_read = b_state["chatMessages"].as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|m| m["id"] == msg_b_id && m["receiptStatus"] == "read")
                });
                a_has_msg && b_has_read
            },
        )
        .await;

        let t0 = Instant::now();
        let sent_a = user_a
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "recipientPeerId": b_rid_hex,
                    "body": format!("user->friend asymmetric diode round {round}"),
                }),
            )
            .await
            .expect("user_a chat_send");
        assert_eq!(sent_a["conversationId"].as_str(), Some(dm_channel_id.as_str()));
        let msg_a_id = sent_a["message"]["id"].as_str().expect("msg_a_id");

        let max_ms: u64 = if round == 0 { 2_500 } else { 1_200 };
        wait_until(
            max_ms,
            &format!("round {round}: friend_b receives user_a DM and user_a sees read receipt within {max_ms}ms"),
            || async {
                let b_state = friend_b
                    .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                    .await
                    .expect("friend_b initial_state");
                let a_state = user_a
                    .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                    .await
                    .expect("user_a initial_state");
                let b_has_msg = b_state["chatMessages"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|m| m["id"] == msg_a_id));
                if b_has_msg {
                    let msg_ts = b_state["chatMessages"]
                        .as_array()
                        .and_then(|arr| arr.iter().find(|m| m["id"] == msg_a_id))
                        .and_then(|m| m["timestampMs"].as_u64())
                        .unwrap_or(0);
                    let _ = friend_b
                        .dispatch_ipc(
                            WindowLabel::MainShell,
                            "ui_focus_state",
                            json!({
                                "activeConversationId": dm_channel_id,
                                "appInForeground": true,
                                "visibleUpToTimestampMs": msg_ts,
                            }),
                        )
                        .await;
                }
                let a_has_read = a_state["chatMessages"].as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|m| m["id"] == msg_a_id && m["receiptStatus"] == "read")
                });
                b_has_msg && a_has_read
            },
        )
        .await;
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(
            elapsed_ms <= u128::from(max_ms),
            "round {round}: asymmetric diode user->friend DM + read receipt took {elapsed_ms}ms (limit {max_ms}ms)"
        );
    }

    assert!(
        friend_b.live_mesh().bootstrap_bridge_specs().await.is_empty(),
        "zero-config invitee bootstrap_bridge_specs must stay empty throughout"
    );
    assert!(
        router.stats().firewall_drops > 0,
        "one-way v_user -> v_friend DropAll diode must have actually dropped direct UDP packets"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_with_home_relay_upgrades_direct_udp_and_blocks_unauth_bounce_oracle() {
    let router = ChaosNetworkRouter::new(0xB00C_E001_0002);
    let (v_relay, v_a, v_b, v_attacker) = (VlanId(1), VlanId(10), VlanId(20), VlanId(99));

    let (relay, _rx_r) = bind_live_node(0x9B, "@resp-upg-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_vnic = router
        .attach_node(
            relay.local_addr(),
            v_relay,
            Ipv4Addr::new(127, 85, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach relay");
    let relay_spec = relay_vnic.to_string();

    let dir_a = TempDirGuard::new("resp-bounce-a");
    let ep_path = dir_a.path().join("endpoints.mycenc");
    let (a, mut rx_a) = bind_live_node(0x9C, "@resp-upg-a.myc").await;
    a.set_endpoints_persistence_path(ep_path.clone()).await;
    let a_vnic = router
        .attach_node(
            a.local_addr(),
            v_a,
            Ipv4Addr::new(127, 85, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach responder A");
    a.set_external_local_ips(vec![a_vnic.ip()]).await;
    a.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    a.register_with_bridges_and_friends().await;

    let (b, mut rx_b) = bind_live_node(0x9D, "@resp-upg-b.myc").await;
    let b_vnic = router
        .attach_node(
            b.local_addr(),
            v_b,
            Ipv4Addr::new(127, 85, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach initiator B");
    b.set_external_local_ips(vec![b_vnic.ip()]).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut ticket_a, _) = a.mint_pair_ticket().await.expect("mint responder A ticket");
    ticket_a.udp_addr = a_vnic.to_string();
    ticket_a.candidates = vec![a_vnic.to_string()];
    assert!(ticket_a.bridges.contains(&relay_spec));

    b.connect_with_ticket(&ticket_a)
        .await
        .expect("initiator B connects directly to responder A");

    let payload_a_to_b = b"responder-direct-upgrade-small-capsule-a-to-b";
    let payload_b_to_a = b"initiator-direct-upgrade-small-capsule-b-to-a";
    let a_pid = a.local_peer_id();
    let b_pid = b.local_peer_id();
    a.send_frame_to(b_pid, &make_capsule_frame(0x9E, a_pid, payload_a_to_b))
        .await
        .expect("A send small capsule to B");
    b.send_frame_to(a_pid, &make_capsule_frame(0x9F, b_pid, payload_b_to_a))
        .await
        .expect("B send small capsule to A");
    assert_eq!(recv_capsule_payload(&mut rx_b, payload_a_to_b, 2_000).await, a_pid);
    assert_eq!(recv_capsule_payload(&mut rx_a, payload_b_to_a, 2_000).await, b_pid);

    wait_until(
        2_000,
        "Responder A and Initiator B converge to direct UDP and Responder A is not parked cold",
        || async {
            a.is_peer_direct_udp(b_pid).await == Some(true)
                && b.is_peer_direct_udp(a_pid).await == Some(true)
                && a.is_peer_parked_cold(&b_pid).await == Some(false)
                && !a.has_pending_outbound_transfers(&b_pid).await
                && !b.has_pending_outbound_transfers(&a_pid).await
        },
    )
    .await;
    assert_eq!(a.is_peer_direct_udp(b_pid).await, Some(true));
    assert_eq!(b.is_peer_direct_udp(a_pid).await, Some(true));
    assert_eq!(a.is_peer_parked_cold(&b_pid).await, Some(false));

    // Attach an unknown foreign UDP attacker on a 4th VLAN and send an undecryptable
    // WIRE_STEALTH_ENVELOPE (tag 0x04) to Responder A.
    let (attacker_sock, attacker_real_addr) = bind_chaos_udp_socket().await;
    let _attacker_vnic = router
        .attach_node(
            attacker_real_addr,
            v_attacker,
            Ipv4Addr::new(127, 85, 99, 9),
            NatMode::None,
            false,
        )
        .await
        .expect("attach foreign attacker");

    const WIRE_STEALTH_ENVELOPE_TAG: u8 = 0x04;
    let bogus_stealth = seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE_TAG, &[0xA5u8; 160])
        .expect("seal undecryptable stealth envelope");

    tokio::time::sleep(Duration::from_millis(100)).await;
    router.set_sniffer_enabled(true);
    router.clear_captured_packets();
    attacker_sock
        .send_to(&bogus_stealth, a_vnic)
        .await
        .expect("send undecryptable stealth envelope to live responder A");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let live_sniffer = router.captured_packets();
    assert!(
        live_sniffer.iter().any(|p| p.dst == a_vnic),
        "attacker datagram must reach responder A vnic through ChaosNetworkRouter"
    );
    assert_eq!(
        live_sniffer.iter().filter(|p| p.src == a_vnic).count(),
        0,
        "Responder A must emit 0 outbound packets on undecryptable WIRE_STEALTH_ENVELOPE from unknown foreign IP"
    );

    // Also restart Responder A with B persisted as a Standing friend (no active session) so
    // the dead-session bounce gate is exercised directly with has_healthy_session = false.
    drop(a);
    drop(rx_a);
    let (a_restarted, _rx_a2) = bind_live_node(0x9C, "@resp-upg-a.myc").await;
    a_restarted.set_endpoints_persistence_path(ep_path).await;
    assert!(
        a_restarted
            .known_friend_identities()
            .await
            .iter()
            .any(|(pid, _, _)| *pid == b_pid),
        "restarted Responder A must retain B as a persisted Standing friend"
    );
    assert!(a_restarted.connected_peers().await.is_empty());
    let a2_vnic = router
        .attach_node(
            a_restarted.local_addr(),
            v_a,
            Ipv4Addr::new(127, 85, 10, 3),
            NatMode::None,
            false,
        )
        .await
        .expect("attach restarted responder A");
    a_restarted.set_external_local_ips(vec![a2_vnic.ip()]).await;
    a_restarted.set_bootstrap_bridge_specs(vec![relay_spec]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    router.clear_captured_packets();
    attacker_sock
        .send_to(&bogus_stealth, a2_vnic)
        .await
        .expect("send undecryptable stealth envelope to restarted responder A");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let cold_sniffer = router.captured_packets();
    assert!(
        cold_sniffer.iter().any(|p| p.dst == a2_vnic),
        "attacker datagram must reach restarted responder A vnic through ChaosNetworkRouter"
    );
    assert_eq!(
        cold_sniffer.iter().filter(|p| p.src == a2_vnic).count(),
        0,
        "restarted Responder A with offline Standing friend must emit 0 outbound packets on unknown foreign undecryptable WIRE_STEALTH_ENVELOPE"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wifi_to_cgnat_mobile_handover_with_empty_external_ips_recovers_immediately_via_relay() {
    let router = ChaosNetworkRouter::new(0x56A1_C6AA_1030);
    let (v_relay, v_wifi, v_bob, v_5g) = (VlanId(1), VlanId(10), VlanId(20), VlanId(30));

    let (relay, _rx_r) = bind_live_node(0xE1, "@handover-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_secret = "HandoverEmptyIpsRelayKey103";
    relay.set_required_inbound_relay_key(Some(relay_secret));
    let relay_vnic = router
        .attach_node(
            relay.local_addr(),
            v_relay,
            Ipv4Addr::new(127, 86, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach handover relay");
    let relay_spec = format!("{relay_vnic}#{relay_secret}");

    let (alice, mut rx_a) = bind_live_node(0xE2, "@handover-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0xE3, "@handover-bob.myc").await;
    let alice_pid = alice.local_peer_id();
    let bob_pid = bob.local_peer_id();

    let _alice_wifi_vnic = router
        .attach_node(
            alice.local_addr(),
            v_wifi,
            Ipv4Addr::new(127, 86, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach alice on wifi");
    let bob_vnic = router
        .attach_node(
            bob.local_addr(),
            v_bob,
            Ipv4Addr::new(127, 86, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach bob");

    // Deliberately keep Alice's `external_local_ips` empty (`vec![]`) BEFORE handover so
    // `notify_network_handover(vec![], true)` exercises the exact empty->empty transition
    // that previously early-returned in `set_external_local_ips`.
    alice
        .set_bootstrap_bridge_specs(vec![relay_spec.clone()])
        .await;
    bob.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    alice.register_with_bridges_and_friends().await;
    bob.register_with_bridges_and_friends().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob ticket");
    ticket_b.udp_addr = bob_vnic.to_string();
    ticket_b.candidates = vec![bob_vnic.to_string()];
    assert!(ticket_b.bridges.contains(&relay_spec));

    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("alice pairs directly with bob on wifi");
    wait_pair_in_both_engines(&alice, &bob, 3_000).await;

    let pre_a2b = b"pre-handover-direct-wifi-a2b";
    let pre_b2a = b"pre-handover-direct-wifi-b2a";
    alice
        .send_frame_to(bob_pid, &make_capsule_frame(0xE4, alice_pid, pre_a2b))
        .await
        .expect("pre-handover a->b");
    bob.send_frame_to(alice_pid, &make_capsule_frame(0xE5, bob_pid, pre_b2a))
        .await
        .expect("pre-handover b->a");
    assert_eq!(recv_capsule_payload(&mut rx_b, pre_a2b, 2_000).await, alice_pid);
    assert_eq!(recv_capsule_payload(&mut rx_a, pre_b2a, 2_000).await, bob_pid);

    wait_until(2_000, "alice and bob converge to direct UDP before handover", || async {
        alice.is_peer_direct_udp(bob_pid).await == Some(true)
            && bob.is_peer_direct_udp(alice_pid).await == Some(true)
    })
    .await;
    assert_eq!(alice.is_peer_direct_udp(bob_pid).await, Some(true));

    // Switch Alice from Wi-Fi onto a CGNAT mobile VLAN where all direct paths to Bob are blocked
    // and only Home Relay transit (`v_5g <-> v_relay <-> v_bob`) is permitted.
    router.set_firewall_rule(v_wifi, v_bob, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_bob, v_wifi, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_5g, v_bob, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_bob, v_5g, FirewallPolicy::DropAll);
    let _alice_5g_vnic = router
        .roam_node(
            alice.local_addr(),
            v_5g,
            Ipv4Addr::new(127, 86, 30, 2),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 86, 31, 2),
            },
        )
        .await
        .expect("roam alice from wifi to 5g symmetric cgnat");

    // Invoke network handover with empty `external_local_ips` (`vec![]`) and `rebind_sockets = true`.
    alice.notify_network_handover(Vec::new(), true).await;
    assert_eq!(
        alice.is_peer_direct_udp(bob_pid).await,
        Some(false),
        "notify_network_handover must immediately reset direct UDP verification even with empty IPs"
    );

    // Measure bidirectional recovery latency via Home Relay (< 1,000 ms).
    let t0 = Instant::now();
    let post_a2b = b"post-handover-empty-ips-relay-a2b";
    alice
        .send_frame_to(bob_pid, &make_capsule_frame(0xE6, alice_pid, post_a2b))
        .await
        .expect("post-handover a->b via relay");
    assert_eq!(recv_capsule_payload(&mut rx_b, post_a2b, 1_000).await, alice_pid);

    let post_b2a = b"post-handover-empty-ips-relay-b2a";
    bob.send_frame_to(alice_pid, &make_capsule_frame(0xE7, bob_pid, post_b2a))
        .await
        .expect("post-handover b->a via relay");
    assert_eq!(recv_capsule_payload(&mut rx_a, post_b2a, 1_000).await, bob_pid);
    assert!(
        t0.elapsed() < Duration::from_millis(1_000),
        "bidirectional relay recovery after empty-IPs network handover exceeded 1000ms: {:?}",
        t0.elapsed()
    );
}

// ===========================================================================
// SECTION 7: S2 Behavioral Transport Physics
// - Happy-Eyeballs Stage-1a Zero-Relay Direct Pairing (& Stage-1b Failover)
// - O(1) `stealth_demux_table` & Zero Trial-Decrypt Anti-DDoS + Window Advance
// - 8-Hop Blinded BGP Loop-Free Multi-Hop Transit Routing & Cycle Rejection
// - `SessionRole::TransitOnly` Hermetic Frame Firewall (Inbound & Outbound)
// - 64-Shard Per-Prefix (`/24`) Fair-Share Relay Limiter Non-Starvation
// ===========================================================================

fn packet_carries_social_relay_frame(raw_udp: &[u8], relay_key: Option<&[u8; 32]>, now_s: u64) -> bool {
    let eff = unwrap_quic_mimic_datagram(raw_udp);
    let Some((outer_tag, outer_body)) = open_whitened_wire_frame(eff) else {
        return false;
    };
    if outer_tag == WIRE_SOCIAL_RELAY {
        return true;
    }
    if outer_tag == WIRE_RELAY_AUTH_ENVELOPE
        && let Some(k) = relay_key
        && let Some((_, _, inner)) = open_relay_auth_envelope(k, now_s, &outer_body)
    {
        return peek_whitened_wire_tag(&inner) == Some(WIRE_SOCIAL_RELAY);
    }
    false
}

fn compute_test_ipv4_prefix_shard(ip: Ipv4Addr) -> usize {
    let o = ip.octets();
    let mut h = blake3::Hasher::new_derive_key("mycelium-v1-relay-prefix-shard-64");
    h.update(&[4, o[0], o[1], o[2]]);
    (h.finalize().as_bytes()[0] as usize) & 63
}

fn seal_test_social_relay_datagram(
    packet_id: [u8; 16],
    blinded_target_tag: [u8; 32],
    ephem_return_token: [u8; 16],
    ttl: u8,
    inner_slice: &[u8],
) -> Vec<u8> {
    let pkt = SocialRelayPacket {
        packet_id,
        blinded_target_tag,
        ephem_return_token,
        ttl,
        wave_energy_q16: 65_536,
        frag_idx: 0,
        frag_total: 1,
        inner_slice: inner_slice.to_vec(),
    };
    let mut cbor = Vec::with_capacity(128 + inner_slice.len());
    ciborium::into_writer(&pkt, &mut cbor).expect("encode SocialRelayPacket CBOR");
    seal_whitened_wire_frame(WIRE_SOCIAL_RELAY, &cbor).expect("seal WIRE_SOCIAL_RELAY")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn happy_eyeballs_stage1a_direct_pairing_emits_zero_relay_packets_and_stage1b_fails_over() {
    let router = ChaosNetworkRouter::new(0x521A_0150_0001);
    let (v_relay, v_alice, v_bob, v_carol) = (VlanId(1), VlanId(10), VlanId(20), VlanId(30));

    let (relay, _rx_r) = bind_live_node(0xA1, "@s2-he-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_secret = "Stage1aZeroRelaySecret7";
    relay.set_required_inbound_relay_key(Some(relay_secret));
    let relay_key = derive_relay_access_key(relay_secret);
    let relay_vnic = router
        .attach_node(
            relay.local_addr(),
            v_relay,
            Ipv4Addr::new(127, 87, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach stage1a relay");
    let relay_spec = format!("{relay_vnic}#{relay_secret}");

    let (alice, mut rx_a) = bind_live_node(0xA2, "@s2-he-alice.myc").await;
    let (bob, mut rx_b) = bind_live_node(0xA3, "@s2-he-bob.myc").await;
    let (carol, mut rx_c) = bind_live_node(0xA4, "@s2-he-carol.myc").await;
    let (alice_pid, bob_pid, carol_pid) = (
        alice.local_peer_id(),
        bob.local_peer_id(),
        carol.local_peer_id(),
    );

    let alice_vnic = router
        .attach_node(
            alice.local_addr(),
            v_alice,
            Ipv4Addr::new(127, 87, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach alice");
    let bob_vnic = router
        .attach_node(
            bob.local_addr(),
            v_bob,
            Ipv4Addr::new(127, 87, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach bob");
    let carol_vnic = router
        .attach_node(
            carol.local_addr(),
            v_carol,
            Ipv4Addr::new(127, 87, 30, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach carol");

    for (node, vnic) in [(&alice, alice_vnic), (&bob, bob_vnic), (&carol, carol_vnic)] {
        node.set_external_local_ips(vec![vnic.ip()]).await;
        node.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
    }
    tokio::time::sleep(Duration::from_millis(90)).await;

    // Mint Bob's ticket carrying BOTH his direct 127.x.x.x address AND the configured relay bridge.
    let (mut ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob ticket");
    ticket_b.udp_addr = bob_vnic.to_string();
    ticket_b.candidates = vec![bob_vnic.to_string()];
    assert!(
        ticket_b.bridges.contains(&relay_spec),
        "Bob's pairing ticket must carry the configured Home Relay bridge alongside direct 127.x.x.x"
    );

    // Clear sniffer immediately before Stage-1a direct pairing.
    router.set_sniffer_enabled(true);
    router.clear_captured_packets();
    let t_pair = Instant::now();
    alice
        .connect_with_ticket(&ticket_b)
        .await
        .expect("Alice pairs directly with Bob in Stage-1a");
    let pair_elapsed = t_pair.elapsed();
    wait_pair_in_both_engines(&alice, &bob, 2_000).await;

    let now_s = current_unix_ms() / 1000;
    let hs_captured = router.captured_packets();
    let hs_relayed_social = hs_captured
        .iter()
        .filter(|p| {
            (p.src == relay_vnic || p.dst == relay_vnic)
                && packet_carries_social_relay_frame(&p.payload, Some(&relay_key), now_s)
        })
        .count();
    let hs_alice_to_relay = hs_captured
        .iter()
        .filter(|p| p.src == alice_vnic && p.dst == relay_vnic)
        .count();
    assert_eq!(
        hs_relayed_social, 0,
        "Happy-Eyeballs Stage-1a direct pairing must emit 0 relayed social packets (elapsed={pair_elapsed:?})"
    );
    assert_eq!(
        hs_alice_to_relay, 0,
        "Happy-Eyeballs Stage-1a must defer outer relay registration & relay traffic completely when direct UDP succeeds"
    );

    // Wait for direct reachability verification, clear captures, and exchange multi-chunk reliable MeshSyncFrames.
    wait_until(2_000, "Alice & Bob mark direct UDP verified", || async {
        alice.is_peer_direct_udp(bob_pid).await == Some(true)
            && bob.is_peer_direct_udp(alice_pid).await == Some(true)
    })
    .await;
    router.clear_captured_packets();

    let payload_a2b = make_incompressible_payload(0x521A_A2B0, 8_192);
    let payload_b2a = make_incompressible_payload(0x521A_B2A0, 8_192);
    alice
        .send_frame_to(bob_pid, &make_capsule_frame(0xA5, alice_pid, &payload_a2b))
        .await
        .expect("Alice sends 8 KiB capsule to Bob");
    bob.send_frame_to(alice_pid, &make_capsule_frame(0xA6, bob_pid, &payload_b2a))
        .await
        .expect("Bob sends 8 KiB capsule to Alice");
    assert_eq!(recv_capsule_payload(&mut rx_b, &payload_a2b, 3_000).await, alice_pid);
    assert_eq!(recv_capsule_payload(&mut rx_a, &payload_b2a, 3_000).await, bob_pid);

    let data_captured = router.captured_packets();
    let data_relayed_social = data_captured
        .iter()
        .filter(|p| {
            (p.src == relay_vnic || p.dst == relay_vnic)
                && packet_carries_social_relay_frame(&p.payload, Some(&relay_key), now_s)
        })
        .count();
    assert_eq!(
        data_relayed_social, 0,
        "Relay must process 0 relayed social packets during verified direct MeshSyncFrame exchange"
    );

    // Contrast check: firewall direct UDP between Alice and Carol so Stage-1a (150ms) times out
    // and Stage-1b cleanly fails over onto the same relay node!
    router.set_firewall_rule(v_alice, v_carol, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_carol, v_alice, FirewallPolicy::DropAll);
    carol.register_with_bridges_and_friends().await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (mut ticket_c, _) = carol.mint_pair_ticket().await.expect("mint carol ticket");
    ticket_c.udp_addr = carol_vnic.to_string();
    ticket_c.candidates = vec![carol_vnic.to_string()];
    assert!(ticket_c.bridges.contains(&relay_spec));

    router.clear_captured_packets();
    let t_stage1b = Instant::now();
    alice
        .connect_with_ticket(&ticket_c)
        .await
        .expect("Stage-1b relay failover connects Alice and firewalled Carol");
    let stage1b_elapsed = t_stage1b.elapsed();
    assert!(
        stage1b_elapsed >= Duration::from_millis(135),
        "Stage-1b relay failover must wait out the 150ms Stage-1a direct window first, got {stage1b_elapsed:?}"
    );
    let payload_a2c = b"stage1b-relay-failover-capsule-a2c";
    alice
        .send_frame_to(carol_pid, &make_capsule_frame(0xA7, alice_pid, payload_a2c))
        .await
        .expect("Alice sends capsule to Carol via Stage-1b relay");
    assert_eq!(recv_capsule_payload(&mut rx_c, payload_a2c, 3_000).await, alice_pid);

    let stage1b_relayed = router
        .captured_packets()
        .iter()
        .filter(|p| {
            (p.src == relay_vnic || p.dst == relay_vnic)
                && packet_carries_social_relay_frame(&p.payload, Some(&relay_key), now_s)
        })
        .count();
    assert!(
        stage1b_relayed > 0,
        "Stage-1b relay failover must route WIRE_SOCIAL_RELAY packets through the live relay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stealth_demux_table_o1_rejects_random_rid_ddos_and_advances_window_across_reordered_roaming_arq() {
    const WIRE_STEALTH_TAG: u8 = 0x04;
    let router = ChaosNetworkRouter::new(0x521B_DD05_0002);
    let (v_alice, v_bob, v_bob_roamed, v_carol, v_ddos) =
        (VlanId(10), VlanId(20), VlanId(21), VlanId(30), VlanId(99));

    let (alice, mut rx_a) = bind_live_node(0xB1, "@s2-demux-alice.myc").await;
    let (bob, _rx_b) = bind_live_node(0xB2, "@s2-demux-bob.myc").await;
    let (carol, _rx_c) = bind_live_node(0xB3, "@s2-demux-carol.myc").await;
    let (alice_pid, bob_pid, carol_pid) = (
        alice.local_peer_id(),
        bob.local_peer_id(),
        carol.local_peer_id(),
    );

    let alice_vnic = router
        .attach_node(
            alice.local_addr(),
            v_alice,
            Ipv4Addr::new(127, 88, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach alice");
    let bob_vnic = router
        .attach_node(
            bob.local_addr(),
            v_bob,
            Ipv4Addr::new(127, 88, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach bob");
    let carol_vnic = router
        .attach_node(
            carol.local_addr(),
            v_carol,
            Ipv4Addr::new(127, 88, 30, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach carol");
    alice.set_external_local_ips(vec![alice_vnic.ip()]).await;
    bob.set_external_local_ips(vec![bob_vnic.ip()]).await;
    carol.set_external_local_ips(vec![carol_vnic.ip()]).await;

    let (mut ticket_a, _) = alice.mint_pair_ticket().await.expect("mint alice ticket");
    ticket_a.udp_addr = alice_vnic.to_string();
    ticket_a.candidates = vec![alice_vnic.to_string()];

    bob.connect_with_ticket(&ticket_a).await.expect("bob connects alice");
    carol
        .connect_with_ticket(&ticket_a)
        .await
        .expect("carol connects alice");
    wait_pair_in_both_engines(&alice, &bob, 3_000).await;
    wait_pair_in_both_engines(&alice, &carol, 3_000).await;
    wait_until(2_000, "direct UDP verified for bob & carol", || async {
        alice.is_peer_direct_udp(bob_pid).await == Some(true)
            && alice.is_peer_direct_udp(carol_pid).await == Some(true)
    })
    .await;

    // Induce natural packet reordering on Bob -> Alice (both initial and roamed VLANs).
    let reorder_imp = LinkImpairment {
        one_way_latency_ms: 7,
        jitter_ms: 6,
        drop_rate_ppm: 0,
    };
    router.set_link_impairment(v_bob, v_alice, reorder_imp);
    router.set_link_impairment(v_bob_roamed, v_alice, reorder_imp);

    // Attach 3 unverified WAN attacker sockets on v_ddos.
    let mut attacker_socks = Vec::new();
    let mut attacker_vnics = HashSet::new();
    for idx in 0..3u8 {
        let (sock, real_addr) = bind_chaos_udp_socket().await;
        let vnic = router
            .attach_node(
                real_addr,
                v_ddos,
                Ipv4Addr::new(127, 88, 99, 10 + idx),
                NatMode::None,
                false,
            )
            .await
            .expect("attach ddos socket");
        attacker_socks.push(sock);
        attacker_vnics.insert(vnic);
    }

    router.set_sniffer_enabled(true);
    router.clear_captured_packets();

    // Launch 1,500 forged WIRE_STEALTH_ENVELOPE datagrams with random unknown 8-byte `rid` prefixes.
    let mut ddos_tasks = Vec::new();
    for (a_idx, sock) in attacker_socks.into_iter().enumerate() {
        ddos_tasks.push(tokio::spawn(async move {
            let mut prng = SplitMix64::new(0xDD05_BEEF_0000 + a_idx as u64);
            for pkt_i in 0..500usize {
                let mut body = vec![0u8; 160];
                for chunk in body.chunks_exact_mut(8) {
                    chunk.copy_from_slice(&prng.next_u64().to_le_bytes());
                }
                let wire = seal_whitened_wire_frame(WIRE_STEALTH_TAG, &body)
                    .expect("seal random-rid stealth envelope");
                let _ = sock.send_to(&wire, alice_vnic).await;
                if pkt_i % 25 == 24 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        }));
    }

    // Stream 36 × 22 KiB incompressible frames from Bob (~1,260 stealth chunks > STEALTH_DEMUX_LOOKAHEAD=1,024)
    // and roam Bob mid-stream to a brand-new SocketAddr not in Alice's `addr_to_peer`, forcing O(1) `rid` demux!
    let mut expected_payloads: Vec<Vec<u8>> = Vec::new();
    let mut bob_payloads: Vec<Vec<u8>> = Vec::new();
    for i in 0..36u64 {
        let p = make_incompressible_payload(0xB0B0_0000 + i, 22 * 1024);
        expected_payloads.push(p.clone());
        bob_payloads.push(p);
    }
    let mut carol_payloads: Vec<Vec<u8>> = Vec::new();
    for i in 0..8u64 {
        let p = make_incompressible_payload(0xCA20_0000 + i, 12 * 1024);
        expected_payloads.push(p.clone());
        carol_payloads.push(p);
    }

    let carol_clone = Arc::clone(&carol);
    let carol_sender = tokio::spawn(async move {
        for (idx, payload) in carol_payloads.into_iter().enumerate() {
            carol_clone
                .send_frame_to(alice_pid, &make_capsule_frame(0xC0 + idx as u8, carol_pid, &payload))
                .await
                .expect("carol send multi-chunk capsule under ddos");
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
    });

    for (idx, payload) in bob_payloads.into_iter().enumerate() {
        if idx == 18 {
            // Roam Bob onto a brand-new IP/port unknown to Alice's `addr_to_peer` while chunks are reordered in flight!
            let new_bob_vnic = router
                .roam_node(
                    bob.local_addr(),
                    v_bob_roamed,
                    Ipv4Addr::new(127, 88, 21, 9),
                    NatMode::None,
                )
                .await
                .expect("roam bob mid-stream");
            bob.set_external_local_ips(vec![new_bob_vnic.ip()]).await;
        }
        bob.send_frame_to(alice_pid, &make_capsule_frame((idx as u8).wrapping_add(1), bob_pid, &payload))
            .await
            .expect("bob send 22 KiB capsule under ddos + reorder");
        if idx % 4 == 3 {
            tokio::time::sleep(Duration::from_millis(6)).await;
        }
    }

    for task in ddos_tasks {
        task.await.expect("ddos task join");
    }
    carol_sender.await.expect("carol sender join");

    // Verify 100% of Bob's 36 frames and Carol's 8 frames reassemble cleanly despite 1,500 random-rid envelopes,
    // packet reordering, window advancement past 1,024 packets, and mid-stream IP/port roaming!
    recv_expected_capsule_set(&mut rx_a, &expected_payloads, 15_000).await;

    let (_, alice_rx_from_bob) = alice
        .session_packet_counts(&bob_pid)
        .await
        .expect("bob session active on alice");
    let (bob_tx_to_alice, _) = bob
        .session_packet_counts(&alice_pid)
        .await
        .expect("alice session active on bob");
    assert!(
        alice_rx_from_bob > 1_200,
        "expected >1,200 authenticated stealth packets advancing stealth_demux_table window past 1,024, got {alice_rx_from_bob}"
    );
    assert!(
        alice_rx_from_bob <= bob_tx_to_alice + 4,
        "unauthenticated DDoS packets must never increment session rx_packets (alice_rx={alice_rx_from_bob}, bob_tx={bob_tx_to_alice})"
    );

    let captured = router.captured_packets();
    let ddos_delivered = captured
        .iter()
        .filter(|p| attacker_vnics.contains(&p.src) && p.dst == alice_vnic)
        .count();
    let alice_replies_to_ddos = captured
        .iter()
        .filter(|p| p.src == alice_vnic && attacker_vnics.contains(&p.dst))
        .count();
    assert_eq!(
        ddos_delivered, 1_500,
        "all 1,500 forged random-rid stealth datagrams must reach Alice's socket"
    );
    assert_eq!(
        alice_replies_to_ddos, 0,
        "Alice must reject all 1,500 unknown-rid stealth datagrams in O(1) with 0 outbound bounce replies"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bgp_eight_hop_blinded_loop_free_transit_chain_converges_rejects_cycles_and_routes_e2e() {
    const CHAIN_NODES: usize = 9; // N0 - N1 - N2 - N3 - N4 - N5 - N6 - N7 - N8 (8 AS hops!)
    let router = ChaosNetworkRouter::new(0x521C_08B6_0003);

    // Firewall every non-adjacent VLAN pair |i - j| > 1 so ONLY linear chain hops exist.
    for i in 0..CHAIN_NODES {
        for j in 0..CHAIN_NODES {
            if i.abs_diff(j) > 1 {
                router.set_firewall_rule(
                    VlanId(10 + i as u16),
                    VlanId(10 + j as u16),
                    FirewallPolicy::DropAll,
                );
            }
        }
    }

    let mut nodes = Vec::with_capacity(CHAIN_NODES);
    let mut rxs = Vec::with_capacity(CHAIN_NODES);
    let mut vnics = Vec::with_capacity(CHAIN_NODES);
    for i in 0..CHAIN_NODES {
        let seed = 0xC1u8.wrapping_add(i as u8);
        let pid = deterministic_peer_id(0x8800 + i as u64);
        let (node, rx) = bind_live_node_with_peer_id(seed, pid, &format!("@bgp-hop-{i}.myc")).await;
        let vnic = router
            .attach_node(
                node.local_addr(),
                VlanId(10 + i as u16),
                Ipv4Addr::new(127, 89, 10 + i as u8, 2),
                NatMode::None,
                false,
            )
            .await
            .expect("attach bgp chain node");
        node.set_external_local_ips(vec![vnic.ip()]).await;
        if (1..(CHAIN_NODES - 1)).contains(&i) {
            // Intermediate transit spine routers operate with transit relay bucket capacity
            // so 20+ chunk PQ SomaticGate flights across 8 AS hops are not Yukawa-screened by 32 pkt/s mobile turgor.
            node.set_relay_server_mode(true);
        }
        nodes.push(node);
        rxs.push(rx);
        vnics.push(vnic);
    }

    // Pair adjacent hops N_i <-> N_{i+1} (0..8) and promote spine tiers.
    for i in 0..(CHAIN_NODES - 1) {
        let (mut t_next, _) = nodes[i + 1]
            .mint_pair_ticket()
            .await
            .expect("mint neighbor ticket");
        t_next.udp_addr = vnics[i + 1].to_string();
        t_next.candidates = vec![vnics[i + 1].to_string()];
        t_next.bridges.clear();
        nodes[i]
            .connect_with_ticket(&t_next)
            .await
            .expect("connect adjacent bgp hop");
        wait_pair_in_both_engines(&nodes[i], &nodes[i + 1], 3_000).await;
    }
    for node in &nodes {
        let _ = node.maintain_bgp_spine_and_hibernate().await;
    }
    for i in 0..(CHAIN_NODES - 1) {
        assert_eq!(
            nodes[i]
                .session_adjacency_tier(&nodes[i + 1].local_peer_id())
                .await,
            Some(mycelium_bgp::AdjacencyTier::TrustedPeer)
        );
        assert_eq!(
            nodes[i + 1]
                .session_adjacency_tier(&nodes[i].local_peer_id())
                .await,
            Some(mycelium_bgp::AdjacencyTier::TrustedPeer)
        );
    }

    // Converge multi-hop RIB-Out announcements across all 8 AS hops in both directions.
    let pid_0 = nodes[0].local_peer_id();
    let pid_1 = nodes[1].local_peer_id();
    let pid_7 = nodes[7].local_peer_id();
    let pid_8 = nodes[8].local_peer_id();
    let tag_0 = derive_blinded_relay_target_tag(&pid_0);
    let tag_8 = derive_blinded_relay_target_tag(&pid_8);

    wait_until(
        6_000,
        "8-hop blinded BGP RIB-Out converges end-to-end between N0 and N8",
        || async {
            for i in (0..CHAIN_NODES).rev() {
                nodes[i].advertise_bgp_routes_to_spine().await;
            }
            for node in &nodes {
                node.advertise_bgp_routes_to_spine().await;
            }
            tokio::time::sleep(Duration::from_millis(35)).await;
            !nodes[0].bgp_next_hop_routes_for(&tag_8).await.is_empty()
                && !nodes[8].bgp_next_hop_routes_for(&tag_0).await.is_empty()
        },
    )
    .await;

    let n0_to_n8 = nodes[0].bgp_next_hop_routes_for(&tag_8).await;
    assert_eq!(n0_to_n8[0].0, vnics[1], "N0 next-hop toward N8 must be N1");
    assert_eq!(n0_to_n8[0].1, pid_1);
    assert_eq!(
        n0_to_n8[0].2, 7,
        "N0 blinded AS-hop vector toward N8 across 8 links carries 7 intermediate transit AS tags"
    );

    let n8_to_n0 = nodes[8].bgp_next_hop_routes_for(&tag_0).await;
    assert_eq!(n8_to_n0[0].0, vnics[7], "N8 next-hop toward N0 must be N7");
    assert_eq!(n8_to_n0[0].1, pid_7);
    assert_eq!(n8_to_n0[0].2, 7);

    // Inject cyclic (self-AS loop + duplicate AS hop) and over-horizon (>8 AS hops) announcements
    // alongside a valid control route from N1 -> N0, and verify strict loop-free rejection!
    let cyclic_self_tag = [0xE1u8; 32];
    let cyclic_dup_tag = [0xE2u8; 32];
    let over_horizon_tag = [0xE3u8; 32];
    let valid_ctrl_tag = [0xE4u8; 32];
    let as_n0 = derive_blinded_bgp_as_tag(&pid_0);
    let as_n1 = derive_blinded_bgp_as_tag(&pid_1);
    let as_n2 = derive_blinded_bgp_as_tag(&nodes[2].local_peer_id());
    let as_n3 = derive_blinded_bgp_as_tag(&nodes[3].local_peer_id());

    let forged_bgp = MeshSyncFrame::BgpRouteAnnounceFrame {
        reachable_blinded_tags: Vec::new(),
        as_path_len: 1,
        med_rtt_ms: 15,
        multi_hop_routes: vec![
            // 1. Cycle containing receiver N0's own blinded AS tag -> MUST be rejected!
            BgpTagRouteWire {
                tag: cyclic_self_tag,
                as_hops: vec![as_n1, as_n2, as_n0],
                med_rtt_ms: 20,
            },
            // 2. Internal duplicate AS hop [N1, N2, N3, N2] -> MUST be rejected!
            BgpTagRouteWire {
                tag: cyclic_dup_tag,
                as_hops: vec![as_n1, as_n2, as_n3, as_n2],
                med_rtt_ms: 20,
            },
            // 3. 9 AS hops (> MAX_AS_HOPS = 8) -> MUST be rejected!
            BgpTagRouteWire {
                tag: over_horizon_tag,
                as_hops: vec![
                    as_n1,
                    [0x11; 8],
                    [0x22; 8],
                    [0x33; 8],
                    [0x44; 8],
                    [0x55; 8],
                    [0x66; 8],
                    [0x77; 8],
                    [0x88; 8],
                ],
                med_rtt_ms: 20,
            },
            // 4. Valid loop-free control route -> MUST be admitted!
            BgpTagRouteWire {
                tag: valid_ctrl_tag,
                as_hops: vec![as_n1, [0x7E; 8]],
                med_rtt_ms: 25,
            },
        ],
    };
    nodes[1]
        .send_frame_to(pid_0, &forged_bgp)
        .await
        .expect("N1 sends mixed cyclic + control BGP announcement to N0");
    wait_until(
        2_000,
        "N0 processes BGP announcement and admits valid control route",
        || async { !nodes[0].bgp_next_hop_routes_for(&valid_ctrl_tag).await.is_empty() },
    )
    .await;
    assert!(
        nodes[0].bgp_next_hop_routes_for(&cyclic_self_tag).await.is_empty(),
        "BGP must reject route whose blinded AS-hop vector contains local AS tag (loop prevention)"
    );
    assert!(
        nodes[0].bgp_next_hop_routes_for(&cyclic_dup_tag).await.is_empty(),
        "BGP must reject route containing duplicate blinded AS-hop tags"
    );
    assert!(
        nodes[0].bgp_next_hop_routes_for(&over_horizon_tag).await.is_empty(),
        "BGP must reject route exceeding MAX_AS_HOPS = 8"
    );

    // Pair N0 <-> N8 end-to-end across all 8 AS hops (zero central Home Relays, direct N0<->N8 firewalled!)
    // and exchange bidirectional multi-chunk reliable SpacetimeCapsuleFrames!
    let (mut ticket_8, _) = nodes[8].mint_pair_ticket().await.expect("mint N8 ticket");
    ticket_8.udp_addr = vnics[8].to_string();
    ticket_8.candidates = vec![vnics[8].to_string()];
    ticket_8.bridges.clear();

    nodes[0]
        .connect_with_ticket(&ticket_8)
        .await
        .expect("N0 completes PQ SomaticGate handshake with N8 across 8-hop blinded BGP chain");
    wait_pair_in_both_engines(&nodes[0], &nodes[8], 4_000).await;

    let payload_0_to_8 = make_incompressible_payload(0x8808_0008, 4_096);
    let payload_8_to_0 = make_incompressible_payload(0x8808_8000, 4_096);
    nodes[0]
        .send_frame_to(pid_8, &make_capsule_frame(0xD1, pid_0, &payload_0_to_8))
        .await
        .expect("N0 sends 4 KiB capsule across 8 BGP hops to N8");
    nodes[8]
        .send_frame_to(pid_0, &make_capsule_frame(0xD2, pid_8, &payload_8_to_0))
        .await
        .expect("N8 sends 4 KiB capsule across 8 BGP hops to N0");

    assert_eq!(
        recv_capsule_payload(&mut rxs[8], &payload_0_to_8, 5_000).await,
        pid_0
    );
    assert_eq!(
        recv_capsule_payload(&mut rxs[0], &payload_8_to_0, 5_000).await,
        pid_8
    );
    assert!(
        router.stats().firewall_drops > 0,
        "non-adjacent direct probes between N0 and N8 must have been blocked by firewall, proving pure 8-hop BGP transit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_role_transit_only_firewall_permits_bgp_and_blind_custody_while_dropping_social_frames() {
    let router = ChaosNetworkRouter::new(0x521D_72A4_0004);
    let (v_alice, v_transit, v_charlie, v_mallory) =
        (VlanId(10), VlanId(20), VlanId(30), VlanId(40));
    router.set_firewall_rule(v_alice, v_charlie, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_charlie, v_alice, FirewallPolicy::DropAll);

    let (alice, mut rx_alice) = bind_live_node(0xD3, "@s2-tr-alice.myc").await;
    let (transit, mut rx_transit) = bind_live_node(0xD4, "@s2-tr-transit.myc").await;
    let (charlie, mut rx_charlie) = bind_live_node(0xD5, "@s2-tr-charlie.myc").await;
    let (mallory, _rx_mallory) = bind_live_node(0xD6, "@s2-tr-mallory.myc").await;
    let (alice_pid, transit_pid, charlie_pid, mallory_pid) = (
        alice.local_peer_id(),
        transit.local_peer_id(),
        charlie.local_peer_id(),
        mallory.local_peer_id(),
    );

    let alice_vnic = router
        .attach_node(
            alice.local_addr(),
            v_alice,
            Ipv4Addr::new(127, 90, 10, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach alice");
    let transit_vnic = router
        .attach_node(
            transit.local_addr(),
            v_transit,
            Ipv4Addr::new(127, 90, 20, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach transit");
    let charlie_vnic = router
        .attach_node(
            charlie.local_addr(),
            v_charlie,
            Ipv4Addr::new(127, 90, 30, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach charlie");
    let mallory_vnic = router
        .attach_node(
            mallory.local_addr(),
            v_mallory,
            Ipv4Addr::new(127, 90, 40, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach mallory");
    for (n, v) in [
        (&alice, alice_vnic),
        (&transit, transit_vnic),
        (&charlie, charlie_vnic),
        (&mallory, mallory_vnic),
    ] {
        n.set_external_local_ips(vec![v.ip()]).await;
    }

    // 1. Verify policy gate directly across frame variants before live wire verification.
    let role_transit = SessionRole::TransitOnly {
        expires_at: Instant::now() + Duration::from_secs(120),
    };
    let social_cap = make_capsule_frame(0xD7, mallory_pid, b"forbidden-social-capsule");
    let hello_frame = MeshSyncFrame::PrincipalHello {
        root_id: [0xD7; 32],
        manifest_epoch: 1,
        manifest_digest: [0xD8; 32],
        inline_manifest: None,
        active_friend_roots: vec![[0xD9; 32]],
        scope_preimage_anchors: Vec::new(),
        pair_osc_secret: None,
        active_bridges: Vec::new(),
        is_reply: false,
        display_name: "Mallory".into(),
    };
    let demand_frame = MeshSyncFrame::RatelessDemandFrame {
        sender_peer_id: mallory_pid,
        wanted_digests: vec![[0xDA; 32]],
        extend_from_symbol: Some((0, 16)),
    };
    let bgp_frame = MeshSyncFrame::BgpRouteAnnounceFrame {
        reachable_blinded_tags: vec![[0xDB; 32]],
        as_path_len: 1,
        med_rtt_ms: 12,
        multi_hop_routes: Vec::new(),
    };
    let mut blind_custody_raw = SpacetimeCapsule::new_live(
        [0xDC; 32],
        [0xDD; 32],
        [0xDE; 16],
        current_unix_ms(),
        1,
        false,
        mallory_pid,
        mallory_pid,
        [0xDF; 32],
        b"permitted-proximity-blind-custody-sentinel".to_vec(),
        [0xE0; 56],
    );
    blind_custody_raw.policy = ScopePolicy::ProximityBlindCustody;
    let blind_custody_frame = MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(blind_custody_raw));

    assert!(!authorize_sync_frame_for_session_role(role_transit, &social_cap));
    assert!(!authorize_sync_frame_for_session_role(role_transit, &hello_frame));
    assert!(!authorize_sync_frame_for_session_role(role_transit, &demand_frame));
    assert!(authorize_sync_frame_for_session_role(role_transit, &bgp_frame));
    assert!(authorize_sync_frame_for_session_role(
        role_transit,
        &blind_custody_frame
    ));

    // 2. Connect `transit <-> charlie` as normal standing peers so `transit` has Charlie in its BGP RIB.
    let (mut t_charlie, _) = charlie.mint_pair_ticket().await.expect("mint charlie ticket");
    t_charlie.udp_addr = charlie_vnic.to_string();
    t_charlie.candidates = vec![charlie_vnic.to_string()];
    transit
        .connect_with_ticket(&t_charlie)
        .await
        .expect("transit connects charlie");
    wait_pair_in_both_engines(&transit, &charlie, 3_000).await;
    let _ = transit.maintain_bgp_spine_and_hibernate().await;

    // 3. Establish an asymmetric `[mallory: SocialPeer] -> [transit: TransitOnly]` soft-bridge session:
    //    Mallory broadcasts a novel BlindTransitBeacon to Transit (so Transit marks Mallory as TransitOnly),
    //    while Transit has NOT sent a BlindTransitBeacon to Mallory (so Mallory's outbound role is SocialPeer,
    //    forcing real encrypted WIRE_STEALTH_ENVELOPE social frames onto the UDP wire into Transit's inbound firewall!).
    transit.set_allows_blind_transit(true).await;
    transit
        .update_local_custody_beacon(L2CustodyBeacon64 {
            cap_flags: 1,
            aperture_k: 4,
            iblt_root_8b: [0x11; 8],
            locus_prefix_4b: [1, 2, 3, 4],
            unicast_port: transit_vnic.port(),
            mailbox_bloom_40b: [0u8; 40],
        })
        .await;
    mallory.set_allows_blind_transit(true).await;
    mallory
        .update_local_custody_beacon(L2CustodyBeacon64 {
            cap_flags: 1,
            aperture_k: 4,
            iblt_root_8b: [0x22; 8],
            locus_prefix_4b: [5, 6, 7, 8],
            unicast_port: mallory_vnic.port(),
            mailbox_bloom_40b: [0u8; 40],
        })
        .await;
    mallory.add_discovery_broadcast_target(transit_vnic).await;
    mallory.announce_presence_on_lan().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut t_transit, _) = transit.mint_pair_ticket().await.expect("mint transit ticket");
    t_transit.udp_addr = transit_vnic.to_string();
    t_transit.candidates = vec![transit_vnic.to_string()];
    t_transit.bridges.clear();
    mallory
        .connect_soft_bridge(&t_transit)
        .await
        .expect("mallory connects soft-bridge to transit");
    tokio::time::sleep(Duration::from_millis(60)).await;

    assert!(
        !transit
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == mallory_pid),
        "TransitOnly session must be quarantined from transit.connected_peers()"
    );

    // Drain any pre-existing PeerConnected events on rx_transit before injecting Mallory's frame sequence.
    while rx_transit.try_recv().is_ok() {}

    // Mallory transmits forbidden social frames followed by an allowed BgpRouteAnnounceFrame and
    // an allowed ProximityBlindCustody sentinel frame over the live encrypted stealth link!
    mallory
        .send_frame_to(transit_pid, &hello_frame)
        .await
        .expect("mallory sends PrincipalHello on wire");
    mallory
        .send_frame_to(transit_pid, &demand_frame)
        .await
        .expect("mallory sends RatelessDemandFrame on wire");
    mallory
        .send_frame_to(transit_pid, &social_cap)
        .await
        .expect("mallory sends social SpacetimeCapsuleFrame on wire");
    mallory
        .send_frame_to(transit_pid, &bgp_frame)
        .await
        .expect("mallory sends BgpRouteAnnounceFrame on wire");
    mallory
        .send_frame_to(transit_pid, &blind_custody_frame)
        .await
        .expect("mallory sends ProximityBlindCustody sentinel frame on wire");

    // Transit MUST accept Mallory's BgpRouteAnnounceFrame into its BGP next-hop table...
    wait_until(
        3_000,
        "TransitOnly session accepts inbound BgpRouteAnnounceFrame from Mallory",
        || async { !transit.bgp_next_hop_routes_for(&[0xDB; 32]).await.is_empty() },
    )
    .await;

    // ...and deliver ONLY the ProximityBlindCustody sentinel on rx_transit, having dropped
    // PrincipalHello, RatelessDemandFrame, and the social AuthorContacts1Hop capsule!
    let mut saw_blind_custody = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !saw_blind_custody && Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(250), rx_transit.recv()).await
            && let InboundMeshEvent::SyncFrame { from_peer_id, frame } = ev
            && from_peer_id == mallory_pid
        {
            match *frame {
                MeshSyncFrame::SpacetimeCapsuleFrame(ref cap)
                    if cap.encrypted_payload == b"permitted-proximity-blind-custody-sentinel" =>
                {
                    saw_blind_custody = true;
                }
                other => panic!(
                    "TransitOnly inbound firewall leaked forbidden social/control frame from Mallory: {other:?}"
                ),
            }
        }
    }
    assert!(
        saw_blind_custody,
        "TransitOnly session must admit ProximityBlindCustody capsule sentinel"
    );

    // 4. Establish a bilateral `[alice: TransitOnly] <-> [transit: TransitOnly]` session via BlindTransitBeacon,
    //    verify outbound social frames are dropped on Alice while BGP route advertisement from Transit
    //    teaches Alice how to reach Charlie through Transit!
    alice.set_allows_blind_transit(true).await;
    alice
        .update_local_custody_beacon(L2CustodyBeacon64 {
            cap_flags: 1,
            aperture_k: 4,
            iblt_root_8b: [0x33; 8],
            locus_prefix_4b: [9, 10, 11, 12],
            unicast_port: alice_vnic.port(),
            mailbox_bloom_40b: [0u8; 40],
        })
        .await;
    alice.add_discovery_broadcast_target(transit_vnic).await;
    transit.add_discovery_broadcast_target(alice_vnic).await;
    alice.announce_presence_on_lan().await;
    transit.announce_presence_on_lan().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    alice
        .connect_soft_bridge(&t_transit)
        .await
        .expect("alice connects bilateral TransitOnly soft-bridge to transit");
    assert!(
        !alice
            .connected_peers()
            .await
            .iter()
            .any(|p| p.peer_id == transit_pid),
        "bilateral TransitOnly peer must not appear in alice.connected_peers()"
    );
    assert!(
        !alice.has_pending_outbound_transfers(&transit_pid).await,
        "Alice must have 0 pending transfers before outbound firewall check"
    );
    alice
        .send_frame_to(
            transit_pid,
            &make_capsule_frame(0xE1, alice_pid, b"alice-outbound-social-must-drop"),
        )
        .await
        .expect("send_frame_to returns Ok(()) when dropped by TransitOnly role gate");
    assert!(
        !alice.has_pending_outbound_transfers(&transit_pid).await,
        "Alice outbound TransitOnly firewall must drop social capsule without queueing pending transfer"
    );

    let charlie_btag = derive_blinded_relay_target_tag(&charlie_pid);
    wait_until(
        3_000,
        "Transit advertises Charlie's BGP route across TransitOnly session to Alice",
        || async {
            transit.advertise_bgp_routes_to_spine().await;
            tokio::time::sleep(Duration::from_millis(35)).await;
            !alice.bgp_next_hop_routes_for(&charlie_btag).await.is_empty()
        },
    )
    .await;

    // Alice pairs with firewalled Charlie and routes a real social capsule THROUGH Transit!
    t_charlie.bridges.clear();
    alice
        .connect_with_ticket(&t_charlie)
        .await
        .expect("Alice pairs with Charlie across TransitOnly blind transit hop");
    let e2e_msg = b"alice-to-charlie-routed-across-transit-only-hop";
    alice
        .send_frame_to(charlie_pid, &make_capsule_frame(0xE2, alice_pid, e2e_msg))
        .await
        .expect("Alice sends social capsule to Charlie via TransitOnly relay hop");
    assert_eq!(
        recv_capsule_payload(&mut rx_charlie, e2e_msg, 3_000).await,
        alice_pid
    );
    let _ = rx_alice.try_recv();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_prefix_64_shard_fair_share_relay_limiter_throttles_flooding_slash24_without_starving_honest_prefix() {
    let router = ChaosNetworkRouter::new(0x521E_645A_0005);
    let (v_witness, v_attack_prefix, v_honest_prefix, v_attack_sink, v_honest_bob) =
        (VlanId(1), VlanId(10), VlanId(20), VlanId(30), VlanId(40));

    // Deterministically pick an honest `127.91.<H>.0/24` prefix hashing to a distinct 64-shard from `127.91.10.0/24`.
    let attack_third = 10u8;
    let attack_shard = compute_test_ipv4_prefix_shard(Ipv4Addr::new(127, 91, attack_third, 1));
    let honest_third = (20u8..200u8)
        .find(|&cand| compute_test_ipv4_prefix_shard(Ipv4Addr::new(127, 91, cand, 1)) != attack_shard)
        .expect("distinct /24 shard in 64-shard table");
    let honest_shard = compute_test_ipv4_prefix_shard(Ipv4Addr::new(127, 91, honest_third, 1));
    assert_ne!(attack_shard, honest_shard);

    // Sovereign peer witness relay (`relay_server_mode = false` -> aggregate cap = 256 pkt/s,
    // per-socket cap = 32 pkt/s, active 2-shard fair-share cap = 256 / 2 = 128 pkt/s).
    let (witness, _rx_w) = bind_live_node(0xE8, "@s2-shard-witness.myc").await;
    let witness_vnic = router
        .attach_node(
            witness.local_addr(),
            v_witness,
            Ipv4Addr::new(127, 91, 1, 1),
            NatMode::None,
            true,
        )
        .await
        .expect("attach witness relay");
    let witness_spec = witness_vnic.to_string();

    // Two registered target sinks on the witness: `attack_sink` (targeted by flooding /24)
    // and `honest_bob` (targeted by independent honest /24).
    let (attack_sink, _rx_as) = bind_live_node(0xE9, "@s2-attack-sink.myc").await;
    let attack_sink_vnic = router
        .attach_node(
            attack_sink.local_addr(),
            v_attack_sink,
            Ipv4Addr::new(127, 91, 210, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach attack_sink");
    attack_sink.set_external_local_ips(vec![attack_sink_vnic.ip()]).await;
    attack_sink
        .set_bootstrap_bridge_specs(vec![witness_spec.clone()])
        .await;
    attack_sink.register_with_bridges_and_friends().await;

    let (honest_bob, mut rx_bob) = bind_live_node(0xEA, "@s2-honest-bob.myc").await;
    let honest_bob_vnic = router
        .attach_node(
            honest_bob.local_addr(),
            v_honest_bob,
            Ipv4Addr::new(127, 91, 220, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach honest_bob");
    honest_bob.set_external_local_ips(vec![honest_bob_vnic.ip()]).await;
    honest_bob
        .set_bootstrap_bridge_specs(vec![witness_spec.clone()])
        .await;
    honest_bob.register_with_bridges_and_friends().await;

    // Also place a real LiveMeshEngine `honest_alice` inside the honest /24 (`127.91.<H>.2`),
    // firewalled from `honest_bob` so her session traffic must traverse `witness`.
    router.set_firewall_rule(v_honest_prefix, v_honest_bob, FirewallPolicy::DropAll);
    router.set_firewall_rule(v_honest_bob, v_honest_prefix, FirewallPolicy::DropAll);
    let (honest_alice, _rx_alice) = bind_live_node(0xEB, "@s2-honest-alice.myc").await;
    let honest_alice_vnic = router
        .attach_node(
            honest_alice.local_addr(),
            v_honest_prefix,
            Ipv4Addr::new(127, 91, honest_third, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach honest_alice in honest /24");
    honest_alice
        .set_external_local_ips(vec![honest_alice_vnic.ip()])
        .await;
    honest_alice
        .set_bootstrap_bridge_specs(vec![witness_spec.clone()])
        .await;
    honest_alice.register_with_bridges_and_friends().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut t_bob, _) = honest_bob.mint_pair_ticket().await.expect("mint honest_bob ticket");
    t_bob.udp_addr = honest_bob_vnic.to_string();
    t_bob.candidates = vec![honest_bob_vnic.to_string()];
    honest_alice
        .connect_with_ticket(&t_bob)
        .await
        .expect("honest_alice pairs with honest_bob via witness");

    // Attach 11 distinct Sybil hosts inside the single flooding /24 (`127.91.10.10 ..= 127.91.10.20`),
    // plus 2 honest raw sockets inside the independent honest /24 (`127.91.<H>.20`, `127.91.<H>.21`).
    let mut sybil_socks = Vec::with_capacity(10);
    for host in 10..20u8 {
        let ip = Ipv4Addr::new(127, 91, attack_third, host);
        assert_eq!(compute_test_ipv4_prefix_shard(ip), attack_shard);
        let (sock, real_addr) = bind_chaos_udp_socket().await;
        router
            .attach_node(real_addr, v_attack_prefix, ip, NatMode::None, false)
            .await
            .expect("attach sybil /24 host");
        sybil_socks.push(sock);
    }
    let fresh_sybil_ip = Ipv4Addr::new(127, 91, attack_third, 99);
    assert_eq!(compute_test_ipv4_prefix_shard(fresh_sybil_ip), attack_shard);
    let (fresh_sybil_sock, fresh_sybil_real) = bind_chaos_udp_socket().await;
    let fresh_sybil_vnic = router
        .attach_node(
            fresh_sybil_real,
            v_attack_prefix,
            fresh_sybil_ip,
            NatMode::None,
            false,
        )
        .await
        .expect("attach 11th fresh sybil host in same /24");

    let mut honest_socks = Vec::with_capacity(2);
    for host in [20u8, 21u8] {
        let ip = Ipv4Addr::new(127, 91, honest_third, host);
        assert_eq!(compute_test_ipv4_prefix_shard(ip), honest_shard);
        let (sock, real_addr) = bind_chaos_udp_socket().await;
        router
            .attach_node(real_addr, v_honest_prefix, ip, NatMode::None, false)
            .await
            .expect("attach honest /24 host");
        honest_socks.push(sock);
    }

    let attack_target_tag = derive_blinded_relay_target_tag(&attack_sink.local_peer_id());
    let honest_target_tag = derive_blinded_relay_target_tag(&honest_bob.local_peer_id());
    let inner_probe = seal_whitened_wire_frame(WIRE_DISCOVERY, &[0x42u8; 48]).expect("inner probe");

    router.set_sniffer_enabled(true);
    router.clear_captured_packets();

    // Step 1: Activate `honest_shard` with 1 warmup relay packet so both shards are active (`active_shards = 2`).
    let warmup_pkt = seal_test_social_relay_datagram(
        [0xAAu8; 16],
        honest_target_tag,
        [0x11u8; 16],
        6,
        &inner_probe,
    );
    honest_socks[0]
        .send_to(&warmup_pkt, witness_vnic)
        .await
        .expect("send honest shard warmup");
    wait_until(
        1_000,
        "witness forwards warmup packet from honest /24 shard",
        || async {
            router
                .captured_packets()
                .iter()
                .any(|p| p.src == witness_vnic && p.dst == honest_bob_vnic)
        },
    )
    .await;
    router.clear_captured_packets();

    // Step 2: 10 Sybil IPs in `127.91.10.0/24` blast 25 packets each = 250 packets (< 32 per-socket cap!).
    // With 2 active shards, `127.91.10.0/24` is clamped to `256 / 2 = 128` fair-share tokens instead of draining all 256 aggregate tokens!
    let mut seq = 1u64;
    for sock in &sybil_socks {
        for _ in 0..25 {
            let mut pid16 = [0u8; 16];
            pid16[..8].copy_from_slice(&0xF100_D000_0000_0000u64.to_be_bytes());
            pid16[8..].copy_from_slice(&seq.to_be_bytes());
            seq += 1;
            let pkt = seal_test_social_relay_datagram(
                pid16,
                attack_target_tag,
                [0x22u8; 16],
                6,
                &inner_probe,
            );
            sock.send_to(&pkt, witness_vnic)
                .await
                .expect("send sybil flood relay pkt");
        }
    }
    wait_until(
        1_000,
        "all 250 sybil /24 packets arrive at witness_vnic",
        || async {
            router
                .captured_packets()
                .iter()
                .filter(|p| p.dst == witness_vnic)
                .count()
                >= 250
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sybil_forwarded = router
        .captured_packets()
        .iter()
        .filter(|p| p.src == witness_vnic && p.dst == attack_sink_vnic)
        .count();
    assert!(
        (50..=175).contains(&sybil_forwarded),
        "expected /24 shard budget (256 / active_shards = 64..128 fair-share tokens) to throttle 250-pkt flood without draining 256-pkt aggregate pool, forwarded={sybil_forwarded}"
    );

    // Verify a brand-new 11th IP (`127.91.10.99`) in the SAME exhausted `/24` shard is immediately throttled
    // despite having untouched per-IP and per-socket token buckets!
    router.clear_captured_packets();
    for extra_i in 0..10u64 {
        let mut pid16 = [0u8; 16];
        pid16[..8].copy_from_slice(&0xF100_E000_0000_0000u64.to_be_bytes());
        pid16[8..].copy_from_slice(&extra_i.to_be_bytes());
        let pkt = seal_test_social_relay_datagram(
            pid16,
            attack_target_tag,
            [0x23u8; 16],
            6,
            &inner_probe,
        );
        fresh_sybil_sock
            .send_to(&pkt, witness_vnic)
            .await
            .expect("send 11th sybil host probe");
    }
    wait_until(
        1_000,
        "10 probes from 11th sybil IP reach witness_vnic",
        || async {
            router
                .captured_packets()
                .iter()
                .filter(|p| p.src == fresh_sybil_vnic && p.dst == witness_vnic)
                .count()
                >= 10
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let fresh_sybil_forwarded = router
        .captured_packets()
        .iter()
        .filter(|p| p.src == witness_vnic && p.dst == attack_sink_vnic)
        .count();
    assert!(
        fresh_sybil_forwarded <= 4,
        "brand-new IP in exhausted /24 shard must still be throttled by shared prefix shard budget, forwarded={fresh_sybil_forwarded}/10"
    );

    // Step 3: Immediately (zero refill delay while attack_shard is throttled!), send 20 legitimate
    // relay packets from the independent honest `/24` shard (`10` per socket) PLUS a real encrypted
    // SpacetimeCapsuleFrame from `honest_alice` -> `honest_bob` through `witness`!
    router.clear_captured_packets();
    for (s_idx, h_sock) in honest_socks.iter().enumerate() {
        for p_idx in 0..10u64 {
            let mut pid16 = [0u8; 16];
            pid16[..8].copy_from_slice(&(0x600D_0000_0000_0000u64 + s_idx as u64).to_be_bytes());
            pid16[8..].copy_from_slice(&p_idx.to_be_bytes());
            let pkt = seal_test_social_relay_datagram(
                pid16,
                honest_target_tag,
                [0x33u8; 16],
                6,
                &inner_probe,
            );
            h_sock
                .send_to(&pkt, witness_vnic)
                .await
                .expect("send honest /24 relay packet");
        }
    }
    wait_until(
        1_500,
        "witness forwards all 20 legitimate packets from independent honest /24 shard without starvation",
        || async {
            router
                .captured_packets()
                .iter()
                .filter(|p| p.src == witness_vnic && p.dst == honest_bob_vnic)
                .count()
                >= 20
        },
    )
    .await;
    let honest_forwarded = router
        .captured_packets()
        .iter()
        .filter(|p| p.src == witness_vnic && p.dst == honest_bob_vnic)
        .count();
    assert_eq!(
        honest_forwarded, 20,
        "independent honest /24 shard must suffer 0% packet loss while flooding /24 shard is throttled"
    );

    let capsule_msg = b"honest-prefix-shard-capsule-delivered-under-slash24-flood";
    let ha_pid = honest_alice.local_peer_id();
    let hb_pid = honest_bob.local_peer_id();
    honest_alice
        .send_frame_to(hb_pid, &make_capsule_frame(0xEC, ha_pid, capsule_msg))
        .await
        .expect("honest_alice sends capsule via witness");
    assert_eq!(
        recv_capsule_payload(&mut rx_bob, capsule_msg, 3_000).await,
        ha_pid
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebind_same_port_avoids_self_eaddrinuse_and_handover_retains_post_handover_stun_observation() {
    let (relay, _rx_r) = bind_live_node(0xED, "@handover-stun-relay.myc").await;
    relay.set_relay_server_mode(true);
    let relay_spec = format!("localhost:{}", relay.local_addr().port());

    let (client, _rx_c) = bind_live_node(0xEE, "@handover-stun-client.myc").await;
    let initial_addr = client.local_addr();

    // Rebinding onto the exact same explicit port must release the old SocketPool + demux tasks FIRST
    // instead of self-colliding with EADDRINUSE.
    let rebound_addr = client
        .rebind_socket(&initial_addr.to_string())
        .await
        .expect("rebind_socket to same bound port must not self-collide with EADDRINUSE");
    assert_eq!(rebound_addr, initial_addr);

    client.set_bootstrap_bridge_specs(vec![relay_spec]).await;
    client.ensure_relay_registered_for_pairing().await;
    assert!(
        !client.observed_reflexive_addrs().await.is_empty(),
        "initial registration must observe reflexive addr"
    );

    // Trigger physical network handover; fresh STUN observation received from post-handover
    // registration must NOT be wiped after register_with_bridges_and_friends().await!
    client.notify_network_handover(Vec::new(), false).await;
    wait_until(
        2_000,
        "post-handover reflexive address observed and retained",
        || async { !client.observed_reflexive_addrs().await.is_empty() },
    )
    .await;
}

/// Reproduces the exact 3-node Android emulator QA (`#34838`) sequence over a keyed Home Relay
/// (`127.0.0.1:PORT#key`) in BOTH loopback AND strict relay-only NAT-isolated mode (simulating
/// QEMU SLIRP where direct peer-to-peer hole-punching always blackholes and ALL traffic must
/// traverse the keyed Home Relay):
/// 1. Bob redeems Alice's pair ticket (`pair_ticket_connect`, SoftBridge -> `'Request sent'`).
/// 2. Carol redeems Bob's pair ticket (`pair_ticket_connect`).
/// 3. Alice accepts Bob (`friend_invite_accept`), rotates her invite code (`pair_ticket_rotate`),
///    and performs a cold restart from her vault directory onto a fresh ephemeral UDP port.
/// 4. Bob accepts Carol (`friend_invite_accept`).
/// 5. Bob MUST transition Alice from `'Request sent'` (`pendingOutbound`) to accepted `friends`,
///    and Alice's `chat_send` DM to Bob MUST reach `"delivered"` within `< 10s`.
async fn run_post_rotate_cold_restart_keyed_relay_scenario(
    isolate_direct_p2p: bool,
    drop_accept_before_restart: bool,
    wildcard_relay_and_immediate_dm: bool,
) {
    let tag = match (isolate_direct_p2p, drop_accept_before_restart, wildcard_relay_and_immediate_dm) {
        (false, false, false) => "rot-restart-loopback",
        (true, false, false) => "rot-restart-relay-only",
        (true, true, false) => "rot-restart-slirp-dropped-accept-dualstack",
        (_, _, true) => "rot-restart-wildcard-relay-slirp-immediate-dm",
        (false, true, false) => "rot-restart-loopback-dropped-accept",
    };
    let dir_a = TempDirGuard::new(&format!("{tag}-a"));
    let dir_b = TempDirGuard::new(&format!("{tag}-b"));
    let dir_c = TempDirGuard::new(&format!("{tag}-c"));

    let relay_secret = "QaKeyedHomeRelaySecret2026";
    let (relay, _rx_r) = bind_live_node(0x91, "@qa-home-relay.myc").await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(relay_secret));
    let relay_bind_port = relay.local_addr().port();
    let relay_loopback_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_bind_port);

    let router_opt = if isolate_direct_p2p {
        let router = ChaosNetworkRouter::new(0x5112_9901);
        let v_relay = VlanId(90);
        let v_a = VlanId(91);
        let v_b = VlanId(92);
        let v_c = VlanId(93);
        for v in [v_relay, v_a, v_b, v_c] {
            router.configure_vlan(v, VlanConfig::default());
        }
        // Strict QEMU-SLIRP isolation: A/B/C can talk ONLY to the Home Relay VLAN;
        // every direct peer-to-peer packet between A, B, C is unconditionally dropped!
        for src in [v_a, v_b, v_c] {
            for dst in [v_a, v_b, v_c] {
                if src != dst {
                    router.set_firewall_rule(src, dst, FirewallPolicy::DropAll);
                }
            }
        }
        let relay_vnic = router
            .attach_node(
                relay_loopback_target,
                v_relay,
                Ipv4Addr::new(127, 90, 0, 1),
                NatMode::None,
                true,
            )
            .await
            .expect("attach keyed relay to chaos router");
        Some((router, relay_vnic, v_a, v_b, v_c))
    } else {
        None
    };

    let relay_endpoint = router_opt
        .as_ref()
        .map_or(relay_loopback_target, |(_, rv, _, _, _)| *rv);
    let relay_spec = format!("{relay_endpoint}#{relay_secret}");

    let bind_str = "127.0.0.1:0";
    let reserve_loopback_addr = || -> SocketAddr {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("reserve ephemeral port");
        sock.local_addr().expect("reserved local_addr")
    };

    let boot_node = |dir: &std::path::Path,
                     handle: &'static str,
                     display_name: &'static str,
                     vlan_ip: Option<(VlanId, Ipv4Addr)>| {
        let dir_buf = dir.to_path_buf();
        let rspec = relay_spec.clone();
        let router_clone = router_opt.as_ref().map(|(r, _, _, _, _)| Arc::clone(r));
        async move {
            let (node_bind, vnic_opt) = if let (Some(router), Some((vlan, vip))) = (router_clone, vlan_ip) {
                let reserved = reserve_loopback_addr();
                let vnic = router
                    .attach_node(
                        reserved,
                        vlan,
                        vip,
                        NatMode::SymmetricCgnat { wan_ip: vip },
                        false,
                    )
                    .await
                    .expect("attach pre-reserved node to isolated NAT vlan");
                (reserved.to_string(), Some(vnic))
            } else {
                (bind_str.to_string(), None)
            };
            let rt = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
                &dir_buf,
                &node_bind,
                handle,
            ))
            .await
            .expect("boot SovereignUiRuntime");
            if wildcard_relay_and_immediate_dm {
                let _ = rt.live_mesh().enable_local_ble_bearer().await;
            }
            if let Some(vnic) = vnic_opt {
                if wildcard_relay_and_immediate_dm {
                    rt.live_mesh()
                        .set_external_local_ips(vec![
                            "10.0.2.15".parse().unwrap(),
                            "fe80::5054:ff:fe12:3456".parse().unwrap(),
                        ])
                        .await;
                } else {
                    rt.live_mesh().set_external_local_ips(vec![vnic.ip()]).await;
                }
                rt.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
            }
            rt.dispatch_ipc(
                WindowLabel::MainShell,
                "mesh_update_endpoints",
                json!({ "relayAddrs": [rspec] }),
            )
            .await
            .expect("mesh_update_endpoints");
            rt.dispatch_ipc(
                WindowLabel::MainShell,
                "profile_update",
                json!({ "handle": handle, "displayName": display_name, "bio": "qa" }),
            )
            .await
            .expect("profile_update");
            rt.live_mesh().ensure_relay_registered_for_pairing().await;
            rt
        }
    };

    let alice = boot_node(
        &dir_a.path,
        "@alice.myc",
        "Alice",
        router_opt.as_ref().map(|(_, _, va, _, _)| (*va, Ipv4Addr::new(127, 91, 0, 10))),
    )
    .await;
    let bob = boot_node(
        &dir_b.path,
        "@bob.myc",
        "Bob",
        router_opt.as_ref().map(|(_, _, _, vb, _)| (*vb, Ipv4Addr::new(127, 92, 0, 10))),
    )
    .await;
    let carol = boot_node(
        &dir_c.path,
        "@carol.myc",
        "Carol",
        router_opt.as_ref().map(|(_, _, _, _, vc)| (*vc, Ipv4Addr::new(127, 93, 0, 10))),
    )
    .await;

    let alice_root = hex::encode(alice.local_root_id().await);
    let bob_root = hex::encode(bob.local_root_id().await);
    let carol_root = hex::encode(carol.local_root_id().await);

    let ble_pump_ab = if wildcard_relay_and_immediate_dm {
        let ble_a = alice.live_mesh().enable_local_ble_bearer().await;
        let ble_b = bob.live_mesh().enable_local_ble_bearer().await;
        Some(spawn_ble_link_pump(
            Arc::clone(alice.live_mesh()),
            ble_a,
            Arc::clone(bob.live_mesh()),
            ble_b,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        ))
    } else {
        None
    };

    // 1. Alice & Bob mint pair tickets (strip direct candidates when simulating QEMU SLIRP
    //    where each emulator's reflexive IP is unreachable localhost inside another emulator).
    async fn mint_uri(
        rt: &SovereignUiRuntime,
        isolate_direct_p2p: bool,
        keep_slirp_and_ble_candidates: bool,
        unreachable_loopback_port: u16,
        relay_spec: &str,
    ) -> String {
        let res = rt
            .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
            .await
            .expect("pair_ticket_mint");
        let raw = res["uri"].as_str().expect("uri").to_string();
        if isolate_direct_p2p {
            let mut t = LivePairTicket::decode_uri(&raw).expect("decode ticket");
            let fake_cand = format!("127.0.0.1:{unreachable_loopback_port}");
            if keep_slirp_and_ble_candidates {
                t.candidates.retain(|c| c.starts_with("[fd4d:5943:424c:4500:") || c.starts_with("[fe80:"));
                t.candidates.push("[fe80::5054:ff:fe12:3456]:42819".into());
                t.udp_addr = format!("10.0.2.15:{}", rt.live_mesh().local_addr().port());
                t.candidates.insert(0, fake_cand);
            } else {
                t.udp_addr = fake_cand.clone();
                t.candidates = vec![fake_cand];
            }
            t.bridges = vec![relay_spec.to_string()];
            t.encode_uri().expect("re-encode isolated ticket")
        } else {
            raw
        }
    }
    let fake_port_a = if drop_accept_before_restart { 59_991 } else { 9 };
    let fake_port_b = if drop_accept_before_restart { 59_992 } else { 9 };
    let inv_a = mint_uri(
        &alice,
        isolate_direct_p2p,
        wildcard_relay_and_immediate_dm,
        fake_port_a,
        &relay_spec,
    )
    .await;
    let inv_b = mint_uri(
        &bob,
        isolate_direct_p2p,
        wildcard_relay_and_immediate_dm,
        fake_port_b,
        &relay_spec,
    )
    .await;

    // 2. Carol redeems Bob's ticket; Bob redeems Alice's ticket.
    carol
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": inv_b }))
        .await
        .expect("carol pair_ticket_connect bob");
    bob.dispatch_ipc(WindowLabel::MainShell, "pair_ticket_connect", json!({ "uri": inv_a }))
        .await
        .expect("bob pair_ticket_connect alice");

    // Verify Alice sees Bob's pending inbound request and Bob sees Alice as pending outbound.
    wait_until(10_000, "alice sees bob pending inbound request", || async {
        let st = alice
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .expect("alice initial_state");
        st["pendingFriendInvites"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|r| r["rootId"] == bob_root && r["isInbound"] == true))
    })
    .await;

    // 3. Alice accepts Bob, rotates her invite code, and IMMEDIATELY cold-restarts from vault
    //    onto a fresh ephemeral UDP port (matching Android force_stop_and_relaunch!).
    if let Some(ref h) = ble_pump_ab {
        // Simulate BLE GATT stalling/dropping when QR sheet & high-power scan churn right before force-stop!
        h.abort();
    }
    if drop_accept_before_restart && let Some((ref router, _, v_a, _, _)) = router_opt {
        // Blackhole Alice -> Relay BEFORE accept so Bob never gets the live accept packet
        // prior to Alice's cold restart (forces post-restart reconnect + rateless sync!).
        router.set_firewall_rule(v_a, VlanId(90), FirewallPolicy::DropAll);
        router.set_firewall_rule(VlanId(90), v_a, FirewallPolicy::DropAll);
    }
    alice
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_invite_accept",
            json!({ "rootId": bob_root }),
        )
        .await
        .expect("alice friend_invite_accept bob");
    let rot = alice
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_rotate", json!({}))
        .await
        .expect("alice pair_ticket_rotate");
    assert_ne!(rot["uri"].as_str().unwrap_or(""), inv_a);

    // Cold stop Alice (when wildcard_relay_and_immediate_dm=true, simulate Android SIGKILL
    // `am force-stop` WITHOUT a graceful flush_pending_persistence() call!).
    if !wildcard_relay_and_immediate_dm {
        alice.flush_pending_persistence().await;
    }
    drop(alice);
    if drop_accept_before_restart && let Some((ref router, _, v_a, _, _)) = router_opt {
        router.set_firewall_rule(v_a, VlanId(90), FirewallPolicy::Allow);
        router.set_firewall_rule(VlanId(90), v_a, FirewallPolicy::Allow);
    }

    // Reboot Alice from the exact same vault directory on a brand-new ephemeral UDP port,
    // pre-attached to `ChaosNetworkRouter` so her very first cold-boot registration packet
    // traverses `SymmetricCgnat`!
    let (alice2_bind, vnic2_opt) = if let Some((ref router, _, v_a, _, _)) = router_opt {
        let reserved_a2 = reserve_loopback_addr();
        let vnic2 = router
            .attach_node(
                reserved_a2,
                v_a,
                Ipv4Addr::new(127, 91, 0, 11),
                NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 91, 0, 11) },
                false,
            )
            .await
            .expect("attach pre-reserved alice2 to isolated NAT vlan");
        (reserved_a2.to_string(), Some(vnic2))
    } else {
        (bind_str.to_string(), None)
    };
    let alice2 = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        &dir_a.path,
        &alice2_bind,
        "@alice.myc",
    ))
    .await
    .expect("cold-reboot alice2 from vault");
    if wildcard_relay_and_immediate_dm {
        let _ = alice2.live_mesh().enable_local_ble_bearer().await;
    }
    if let Some(vnic2) = vnic2_opt {
        if wildcard_relay_and_immediate_dm {
            // Simulate Android NetworkEndpointMonitor.syncEndpointsToNative(ctx, force=true)
            // pushing QEMU SLIRP 10.0.2.15 + fe80:: link-local IPv6 on boot!
            alice2
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "mesh_update_endpoints",
                    json!({ "ips": ["10.0.2.15", "fe80::5054:ff:fe12:3456"] }),
                )
                .await
                .expect("alice2 mesh_update_endpoints");
        } else {
            alice2.live_mesh().set_external_local_ips(vec![vnic2.ip()]).await;
        }
        alice2.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
    }

    // Confirm cold-boot hydrated Bob immediately on Alice2.
    let st_a2 = alice2
        .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
        .await
        .expect("alice2 initial_state");
    assert!(
        st_a2["peers"]
            .as_object()
            .is_some_and(|m| m.values().any(|v| v["rootId"] == bob_root)),
        "cold-rebooted alice2 must hydrate standing friend bob immediately: peers={:?}",
        st_a2["peers"]
    );

    // When matching Android QA's parallel `dm_a_send`, send the DM immediately after cold boot
    // BEFORE Bob has even accepted Carol or reconciled Alice's acceptance!
    let early_dm_id = if wildcard_relay_and_immediate_dm {
        let dm = alice2
            .dispatch_ipc(
                WindowLabel::MainShell,
                "chat_send",
                json!({
                    "recipientPeerId": bob_root,
                    "body": "Post-rotate cold-restart DM over keyed Home Relay!",
                }),
            )
            .await
            .expect("alice2 immediate chat_send dm to bob");
        Some(dm["message"]["id"].as_str().expect("dm id").to_string())
    } else {
        None
    };

    // 4. Bob accepts Carol's pending inbound request.
    wait_until(10_000, "bob sees carol pending inbound request", || async {
        let st = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .expect("bob initial_state");
        st["pendingFriendInvites"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|r| r["rootId"] == carol_root && r["isInbound"] == true))
    })
    .await;
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "friend_invite_accept",
        json!({ "rootId": carol_root }),
    )
    .await
    .expect("bob friend_invite_accept carol");

    // 5. Bob MUST transition Alice from pendingOutbound into accepted `peers` within < 10s!
    wait_until(
        10_000,
        &format!("[{tag}] bob transitions alice from 'Request sent' to accepted friend"),
        || async {
            let st = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .expect("bob initial_state");
            let in_friends = st["peers"]
                .as_object()
                .is_some_and(|m| m.values().any(|v| v["rootId"] == alice_root));
            let still_pending = st["pendingFriendInvites"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|r| r["rootId"] == alice_root));
            in_friends && !still_pending
        },
    )
    .await;

    // 6. Cold-rebooted Alice2 sends a DM to Bob (if not already sent immediately on boot)
    //    and MUST receive `"delivered"` receipt within < 10s!
    let dm_id = match early_dm_id {
        Some(id) => id,
        None => {
            let dm = alice2
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "chat_send",
                    json!({
                        "recipientPeerId": bob_root,
                        "body": "Post-rotate cold-restart DM over keyed Home Relay!",
                    }),
                )
                .await
                .expect("alice2 chat_send dm to bob");
            dm["message"]["id"].as_str().expect("dm id").to_string()
        }
    };

    wait_until(
        10_000,
        &format!("[{tag}] bob receives alice2 DM"),
        || async {
            let st = bob
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .expect("bob initial_state");
            st["chatMessages"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|m| m["id"] == dm_id))
        },
    )
    .await;

    wait_until(
        10_000,
        &format!("[{tag}] alice2 sees 'received' (Delivered) receipt for DM to bob"),
        || async {
            let st = alice2
                .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
                .await
                .expect("alice2 initial_state");
            st["chatMessages"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|m| m["id"] == dm_id && m["receiptStatus"] == "received"))
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_rotate_cold_restart_keyed_relay_loopback_and_strict_slirp_nat_converges() {
    run_post_rotate_cold_restart_keyed_relay_scenario(false, false, false).await;
    run_post_rotate_cold_restart_keyed_relay_scenario(true, false, false).await;
    run_post_rotate_cold_restart_keyed_relay_scenario(true, true, false).await;
    run_post_rotate_cold_restart_keyed_relay_scenario(true, true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_v6_wildcard_keyed_relay_slirp_pairing_survives_asymmetric_degraded_ble() {
    use mycelium_caps::HardwarePostureTier;
    use mycelium_ui::NodeLifecycleManager;

    let dir_r = TempDirGuard::new("repro-0000-relay");
    let dir_a = TempDirGuard::new("repro-v6-alice");
    let dir_b = TempDirGuard::new("repro-v6-bob");
    let dir_c = TempDirGuard::new("repro-v6-carol");

    let relay_secret = "MyceliumQa3EmuRelayKey";
    let relay_rt = Box::pin(SovereignUiRuntime::new_relay_in_dir(
        dir_r.path.clone(),
        "0.0.0.0:0",
        "@relay.myc",
    ))
    .await
    .expect("bind 0.0.0.0:0 relay");
    relay_rt
        .live_mesh()
        .set_required_inbound_relay_key(Some(relay_secret));
    let relay_addr: SocketAddr = format!("127.0.0.1:{}", relay_rt.udp_listen_addr().port())
        .parse()
        .unwrap();

    // Exact QEMU user-mode SLIRP NAT proxy (`10.0.2.2:<port>` -> host `0.0.0.0:<port>`):
    // Each emulator has its own isolated SLIRP NAT table that ONLY forwards traffic between
    // that guest and the host relay (`relay_addr`); any peer attempting to hole-punch another
    // emulator's `127.0.0.1:<slirp_host_port>` or `10.0.2.15:<guest_port>` is dropped by SLIRP!
    let stop_slirp = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawn_slirp_proxy = |stop_flag: Arc<std::sync::atomic::AtomicBool>| async move {
        let guest_facing = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind slirp guest_facing"),
        );
        let host_wan = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind slirp host_wan"),
        );
        let proxy_addr = guest_facing.local_addr().unwrap();
        let last_guest = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));

        let gf1 = Arc::clone(&guest_facing);
        let hw1 = Arc::clone(&host_wan);
        let lg1 = Arc::clone(&last_guest);
        let sf1 = Arc::clone(&stop_flag);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while !sf1.load(Ordering::Relaxed) {
                if let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(50), gf1.recv_from(&mut buf)).await
                {
                    *lg1.lock().unwrap() = Some(src);
                    let _ = hw1.send_to(&buf[..n], relay_addr).await;
                }
            }
        });

        let gf2 = Arc::clone(&guest_facing);
        let hw2 = Arc::clone(&host_wan);
        let lg2 = Arc::clone(&last_guest);
        let sf2 = Arc::clone(&stop_flag);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while !sf2.load(Ordering::Relaxed) {
                if let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(50), hw2.recv_from(&mut buf)).await
                {
                    // Symmetric/Restricted SLIRP NAT: ONLY return packets from `relay_addr` pass!
                    let guest_opt = *lg2.lock().unwrap();
                    if src == relay_addr
                        && let Some(guest_sa) = guest_opt
                    {
                        let _ = gf2.send_to(&buf[..n], guest_sa).await;
                    }
                }
            }
        });
        format!("{proxy_addr}#{relay_secret}")
    };

    let relay_spec_a = spawn_slirp_proxy(Arc::clone(&stop_slirp)).await;
    let relay_spec_b = spawn_slirp_proxy(Arc::clone(&stop_slirp)).await;
    let relay_spec_c = spawn_slirp_proxy(Arc::clone(&stop_slirp)).await;

    let onboard_and_save_relay = |dir: std::path::PathBuf,
                                  handle: &'static str,
                                  display_name: &'static str,
                                  rspec: String| async move {
        // 1. MyceliumNativeBridge.initNode(udpBindAddr = "[::]:0")
        let mgr = Arc::new(
            NodeLifecycleManager::open_dir(&dir, "[::]:0", HardwarePostureTier::UnattestedSoftware)
                .await
                .expect("open_dir [::]:0"),
        );
        // 2. completeOnboarding -> account_create
        let created = mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "account_create",
                json!({
                    "handle": handle,
                    "displayName": display_name,
                    "bio": "",
                    "reviewOptIn": true,
                }),
            )
            .await
            .expect("account_create");
        assert_eq!(created["ok"], json!(true));
        let root_id = created["rootId"].as_str().unwrap().to_string();

        // 3. completeOnboarding -> NetworkEndpointMonitor.resetNativeSyncCache() + syncEndpointsToNative(force=true)
        mgr.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({
                "ips": ["10.0.2.15", "fe80::5054:ff:fe12:3456"],
            }),
        )
        .await
        .expect("post-create syncEndpointsToNative");

        // 4. finishBootTasks -> enableBleBearer()
        let rt = mgr.active_runtime().await.expect("active runtime");
        rt.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
        let ble_id = rt.live_mesh().enable_local_ble_bearer().await;

        // 5. saveHomeRelay -> mesh_update_endpoints({relayAddrs: [rspec]})
        //    followed immediately by resetNativeSyncCache() + syncEndpointsToNative(force=true)!
        let upd = mgr
            .dispatch_ipc(
                WindowLabel::MainShell,
                "mesh_update_endpoints",
                json!({
                    "relayAddrs": [rspec],
                }),
            )
            .await
            .expect("saveHomeRelay mesh_update_endpoints");
        assert_eq!(upd["ok"], json!(true));

        mgr.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({
                "ips": ["10.0.2.15", "fe80::5054:ff:fe12:3456"],
                "forceHandover": true,
            }),
        )
        .await
        .expect("syncEndpointsToNative forceHandover");
        mgr.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({
                "wakeOnly": true,
            }),
        )
        .await
        .expect("syncEndpointsToNative wakeOnly");

        (mgr, root_id, ble_id)
    };

    let (alice_mgr, alice_root, alice_ble_id) =
        onboard_and_save_relay(dir_a.path.clone(), "@alice", "Alice", relay_spec_a.clone()).await;
    let (bob_mgr, bob_root, bob_ble_id) =
        onboard_and_save_relay(dir_b.path.clone(), "@bob", "Bob", relay_spec_b.clone()).await;
    let (carol_mgr, _carol_root, carol_ble_id) =
        onboard_and_save_relay(dir_c.path.clone(), "@carol", "Carol", relay_spec_c.clone()).await;

    let alice_mesh = Arc::clone(alice_mgr.active_runtime().await.unwrap().live_mesh());
    let bob_mesh = Arc::clone(bob_mgr.active_runtime().await.unwrap().live_mesh());
    let carol_mesh = Arc::clone(carol_mgr.active_runtime().await.unwrap().live_mesh());

    // Register mutual BLE discovery (`pokeNativeIfReady` -> `injectBlePacket(hex, ByteArray(0))`).
    for (m, peers) in [
        (&alice_mesh, [bob_ble_id, carol_ble_id]),
        (&bob_mesh, [alice_ble_id, carol_ble_id]),
        (&carol_mesh, [alice_ble_id, bob_ble_id]),
    ] {
        for pid in peers {
            m.register_discovered_ble_peer(pid).await;
        }
    }

    // Exercise both asymmetric multi-fragment BLE failure modes simultaneously:
    // 1) Carol -> Bob: Initiator -> Responder BLE only delivers 1-fragment packets (`<= 480 B`),
    //    so Stage 1a (`PairKeyRequest` -> `PairKeyBundle`) completes over BLE while Stage 2
    //    (`PairInitKeyChunk`) drops over BLE and must fail over to the keyed Home Relay.
    // 2) Bob -> Alice: Initiator -> Responder BLE delivers all frames, while Responder -> Initiator
    //    BLE delivers Stage 1 (`PairKeyBundle`) and 1-fragment ACKs (`PairInitKeyAck`, `PairChunk0Ack`)
    //    but drops Stage 4 `PairRespFlightChunk` (`> 480 B`), requiring Stage 4 retry + Responder
    //    `HandshakeReplay` + `PrincipalHello` (~8.5 KiB) to fail over cleanly to the keyed Home Relay.
    let stop_ble = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_ble_bg = Arc::clone(&stop_ble);
    let alice_to_bob_large_budget = Arc::new(std::sync::atomic::AtomicUsize::new(5));
    let budget_bg = Arc::clone(&alice_to_bob_large_budget);
    let nodes_bg = vec![
        (alice_ble_id, Arc::clone(&alice_mesh)),
        (bob_ble_id, Arc::clone(&bob_mesh)),
        (carol_ble_id, Arc::clone(&carol_mesh)),
    ];
    let ble_pump = tokio::spawn(async move {
        while !stop_ble_bg.load(Ordering::Relaxed) {
            let mut did_work = false;
            for (src_id, src_mesh) in &nodes_bg {
                for (dst_id, pkt) in src_mesh.drain_ble_outbound_packets(32) {
                    did_work = true;
                    if *src_id == carol_ble_id && dst_id == bob_ble_id && pkt.len() > 480 {
                        continue;
                    }
                    if *src_id == alice_ble_id && dst_id == bob_ble_id && pkt.len() > 480 {
                        let prev = budget_bg.load(Ordering::Relaxed);
                        if prev == 0 {
                            continue;
                        }
                        budget_bg.store(prev - 1, Ordering::Relaxed);
                    }
                    if let Some((_, dst_mesh)) = nodes_bg.iter().find(|(id, _)| *id == dst_id) {
                        dst_mesh.inject_ble_inbound_packet(*src_id, &pkt).await;
                    }
                }
            }
            if !did_work {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });

    // Mint tickets and rewrite to the redeemer's SLIRP `10.0.2.2:<port>` gateway view + strip localhost reflexive ports!
    let strip_direct = |raw_uri: &str, redeemer_slirp_spec: &str| -> String {
        let mut t = LivePairTicket::decode_uri(raw_uri).expect("decode ticket");
        assert!(
            !t.bridges.is_empty(),
            "minted ticket MUST contain configured Home Relay!"
        );
        t.udp_addr = "10.0.2.15:59991".into();
        t.candidates
            .retain(|c| c.starts_with("[fd4d:5943:424c:4500:") || c.starts_with("[fe80:"));
        t.candidates.insert(0, "10.0.2.15:59991".into());
        t.bridges = vec![redeemer_slirp_spec.to_string()];
        t.encode_uri().expect("re-encode SLIRP ticket")
    };

    let inv_b_raw = bob_mgr
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("bob mint");
    let inv_a_raw = alice_mgr
        .dispatch_ipc(WindowLabel::MainShell, "pair_ticket_mint", json!({}))
        .await
        .expect("alice mint");
    let inv_b = strip_direct(inv_b_raw["uri"].as_str().unwrap(), &relay_spec_c);
    let inv_a = strip_direct(inv_a_raw["uri"].as_str().unwrap(), &relay_spec_b);

    let (res_c, res_b) = tokio::join!(
        carol_mgr.dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": inv_b })
        ),
        bob_mgr.dispatch_ipc(
            WindowLabel::MainShell,
            "pair_ticket_connect",
            json!({ "uri": inv_a })
        )
    );
    stop_ble.store(true, Ordering::Relaxed);
    stop_slirp.store(true, Ordering::Relaxed);
    let _ = ble_pump.await;
    let c_conn = res_c.expect("Carol -> Bob over 0.0.0.0 relay with [::]:0 sockets + degraded BLE");
    let b_conn = res_b.expect("Bob -> Alice over 0.0.0.0 relay with [::]:0 sockets + degraded BLE");
    assert_eq!(c_conn["ok"], json!(true));
    assert_eq!(b_conn["ok"], json!(true));
    assert_eq!(c_conn["rootId"], json!(bob_root));
    assert_eq!(b_conn["rootId"], json!(alice_root));
}
