// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! Deterministic CI Regression Test: Wire Randomness, Zero-Leak Framing,
//! All-8-Outer-Tag Coverage (`0x01..=0x07, 0x09`; ARQ rides inside `0x04`), `.pcap` Integrity, and Converged Idle Silence.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mycelium_crypto::{SuiteId, substrate_for_suite};
use mycelium_data::SpacetimeCapsule;
use mycelium_ui::transport::{
    InboundMeshEvent, MeshSyncFrame, WIRE_DHT_RPC, WIRE_DISCOVERY, WIRE_RELAY_AUTH_ENVELOPE,
    WIRE_SOCIAL_RELAY, derive_relay_access_key, dht_key_for_handle,
    open_relay_auth_envelope, open_whitened_wire_frame, peek_whitened_wire_tag,
    seal_whitened_wire_frame,
};
use mycelium_ui::net_chaos::{
    CapturedL4Proto, CapturedWirePacket, ChaosNetworkRouter, FirewallPolicy, LinkImpairment,
    NatMode, SplitMix64, VlanId, write_pcap_raw_ip,
};
use mycelium_ui::{LiveMeshEngine, SignedDhtAuthorRecord};
use mycelium_wire::{HandshakeMode, InitiatorHandshake};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const RELAY_SECRET: &str = "WireEntropyRegressionRelayKey42";
const TAG_PAIR_CTRL: u8 = 0x01;
const TAG_SOMATIC_CHUNK: u8 = 0x02;
const TAG_COOKIE_CHALLENGE: u8 = 0x03;
const TAG_STEALTH_ENVELOPE: u8 = 0x04;

static PCAP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempPcapGuard {
    path: std::path::PathBuf,
}

impl TempPcapGuard {
    fn new(tag: &str) -> Self {
        let seq = PCAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "myc-wire-entropy-{tag}-{}-{seq}.pcap",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPcapGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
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
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn bind_engine_on_chaos(
    seed_byte: u8,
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
    let (eng, rx) =
        LiveMeshEngine::bind("127.0.0.1:0", [seed_byte; 32], handle.to_string(), vk, sk)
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
        .expect("attach node to ChaosNetworkRouter");
    eng.set_external_local_ips(vec![vnic.ip()]).await;
    (eng, rx, vnic)
}

async fn pair_engines_via_chaos(
    a: &Arc<LiveMeshEngine>,
    b: &Arc<LiveMeshEngine>,
    b_vnic: SocketAddr,
    relay_spec: Option<&str>,
) {
    let (mut ticket_b, _) = b.mint_pair_ticket().await.expect("mint pair ticket");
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

fn validate_pcap_raw_ip(path: &Path, expected_packets: usize) {
    let raw = fs::read(path).expect("read written pcap");
    assert!(raw.len() >= 24, "pcap shorter than 24-byte global header");
    assert_eq!(
        u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        0xa1b2_c3d4,
        "pcap magic mismatch"
    );
    assert_eq!(u16::from_le_bytes(raw[4..6].try_into().unwrap()), 2);
    assert_eq!(u16::from_le_bytes(raw[6..8].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 65535);
    assert_eq!(
        u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        101,
        "expected LINKTYPE_RAW=101"
    );

    let mut pos = 24usize;
    let mut count = 0usize;
    while pos < raw.len() {
        assert!(pos + 16 <= raw.len(), "truncated pcap record header");
        let incl_len = u32::from_le_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let orig_len = u32::from_le_bytes(raw[pos + 12..pos + 16].try_into().unwrap()) as usize;
        assert_eq!(incl_len, orig_len, "pcap packet unexpectedly truncated");
        pos += 16;
        assert!(pos + incl_len <= raw.len(), "truncated pcap packet body");
        let ip_pkt = &raw[pos..pos + incl_len];
        assert!(!ip_pkt.is_empty(), "empty raw IP frame in pcap");
        let version = ip_pkt[0] >> 4;
        assert!(
            version == 4 || version == 6,
            "invalid IP version nibble {version} in pcap"
        );
        let l4_proto = if version == 4 {
            assert!(ip_pkt.len() >= 28, "truncated IPv4+UDP header");
            ip_pkt[9]
        } else {
            assert!(ip_pkt.len() >= 48, "truncated IPv6+UDP header");
            ip_pkt[6]
        };
        assert_eq!(l4_proto, 17, "expected UDP (17) in regression capture");
        pos += incl_len;
        count += 1;
    }
    assert_eq!(pos, raw.len(), "trailing bytes in pcap");
    assert_eq!(count, expected_packets, "pcap packet count mismatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_entropy_zero_leak_all_9_tags_and_idle_silence() {
    let t_start = Instant::now();
    let router = ChaosNetworkRouter::new(0xC1A7_E901);
    router.set_sniffer_enabled(true);

    let v_relay = VlanId(1);
    let v_alice = VlanId(10);
    let v_bob = VlanId(20);
    let v_arq_a = VlanId(30);
    let v_arq_b = VlanId(31);
    let v_gate_r = VlanId(40);
    let v_gate_i = VlanId(41);
    let v_bulk = VlanId(50);

    router.set_firewall_rule(v_alice, v_bob, FirewallPolicy::StatefulDropUnsolicited);
    router.set_firewall_rule(v_bob, v_alice, FirewallPolicy::StatefulDropUnsolicited);

    let lossy = LinkImpairment {
        one_way_latency_ms: 8,
        jitter_ms: 3,
        drop_rate_ppm: 180_000,
    };
    router.set_link_impairment(v_arq_a, v_arq_b, lossy);
    router.set_link_impairment(v_arq_b, v_arq_a, lossy);

    // 1. Authenticated Home Relay + NAT'd Alice & Bob (tags 0x01, 0x02, 0x04, 0x05, 0x06, 0x07).
    let (relay, _rx_r, relay_vnic) = bind_engine_on_chaos(
        0x11,
        "@relay.myc",
        &router,
        v_relay,
        Ipv4Addr::new(127, 60, 1, 1),
        NatMode::None,
        true,
    )
    .await;
    relay.set_relay_server_mode(true);
    relay.set_required_inbound_relay_key(Some(RELAY_SECRET));
    let relay_spec = format!("{relay_vnic}#{RELAY_SECRET}");

    let (alice, mut rx_a, _a_vnic) = bind_engine_on_chaos(
        0x12,
        "@alice.myc",
        &router,
        v_alice,
        Ipv4Addr::new(127, 60, 10, 2),
        NatMode::PortRestrictedCone {
            wan_ip: Ipv4Addr::new(127, 61, 10, 2),
        },
        false,
    )
    .await;
    let (bob, mut rx_b, b_vnic) = bind_engine_on_chaos(
        0x13,
        "@bob.myc",
        &router,
        v_bob,
        Ipv4Addr::new(127, 60, 20, 2),
        NatMode::SymmetricCgnat {
            wan_ip: Ipv4Addr::new(127, 61, 20, 2),
        },
        false,
    )
    .await;
    alice
        .set_bootstrap_bridge_specs(vec![relay_spec.clone()])
        .await;
    bob.set_bootstrap_bridge_specs(vec![relay_spec.clone()])
        .await;
    alice.ensure_relay_registered_now().await;
    bob.ensure_relay_registered_now().await;
    let stun_started = Instant::now();

    pair_engines_via_chaos(&alice, &bob, b_vnic, Some(&relay_spec)).await;
    let relay_msg = make_incompressible_payload(0x1122, 4 * 1024);
    let relay_reply = make_incompressible_payload(0x3344, 2 * 1024);
    alice
        .send_frame_to(
            bob.local_peer_id(),
            &make_capsule_frame(0xA1, alice.local_peer_id(), &relay_msg),
        )
        .await
        .expect("alice->bob relayed send");
    recv_capsule_payload(&mut rx_b, &relay_msg, 6_000, "alice->bob relayed").await;
    bob.send_frame_to(
        alice.local_peer_id(),
        &make_capsule_frame(0xA2, bob.local_peer_id(), &relay_reply),
    )
    .await
    .expect("bob->alice relayed send");
    recv_capsule_payload(&mut rx_a, &relay_reply, 6_000, "bob->alice relayed").await;

    // 2. Clean direct pair hosting S/Kademlia DHT (tag 0x09) + bulk native frames (N >= 1500)
    // so byte-offset 0..31 entropy has negligible Miller-Madow bias. Set up gate_resp early so
    // any one-shot 2.5s NAT-assure timer triggered by add_bootstrap_bridge_addr ticks in parallel.
    let (gate_resp, _rx_gr, gate_resp_vnic) = bind_engine_on_chaos(
        0x31,
        "@gate-resp.myc",
        &router,
        v_gate_r,
        Ipv4Addr::new(127, 60, 40, 2),
        NatMode::None,
        false,
    )
    .await;
    let (gate_init, _rx_gi, _gi_vnic) = bind_engine_on_chaos(
        0x32,
        "@gate-init.myc",
        &router,
        v_gate_i,
        Ipv4Addr::new(127, 60, 41, 2),
        NatMode::None,
        false,
    )
    .await;
    let (bulk_a, _rx_ba, _ba_vnic) = bind_engine_on_chaos(
        0x41,
        "@dht-alpha.myc",
        &router,
        v_bulk,
        Ipv4Addr::new(127, 60, 50, 2),
        NatMode::None,
        false,
    )
    .await;
    let (bulk_b, mut rx_bb, bb_vnic) = bind_engine_on_chaos(
        0x42,
        "@dht-bravo.myc",
        &router,
        v_bulk,
        Ipv4Addr::new(127, 60, 50, 3),
        NatMode::None,
        false,
    )
    .await;
    pair_engines_via_chaos(&bulk_a, &bulk_b, bb_vnic, None).await;
    bulk_b.add_bootstrap_bridge_addr(gate_resp_vnic).await;
    bulk_a.add_bootstrap_bridge_addr(gate_resp_vnic).await;
    let settle_origin = stun_started.max(Instant::now());

    let (auth_vk, auth_sk, auth_root) = sig_keypair_for_seed(0x5E);
    let rec = SignedDhtAuthorRecord::sign(
        auth_root,
        bulk_b.local_peer_id(),
        "@dht-author.myc".into(),
        "DHT Author".into(),
        "Entropy regression DHT bio".into(),
        None,
        None,
        bulk_b.local_static_kem_ek(),
        auth_vk,
        vec![bb_vnic.to_string()],
        Vec::new(),
        Vec::new(),
        bulk_b.mesh_spacetime_now_ms(),
        1,
        &auth_sk,
    )
    .expect("sign dht record");
    bulk_b
        .dht_publish_author_record(rec)
        .await
        .expect("dht publish");
    let h_key = dht_key_for_handle("@dht-author.myc");
    wait_until(4_000, "gate_resp receives DhtStoreAuthor via WIRE_DHT_RPC", || async {
        gate_resp.dht_get_author_local(&h_key).is_some()
    })
    .await;
    let found = bulk_a
        .dht_refresh_author(h_key)
        .await
        .expect("dht_refresh_author");
    assert!(found.verify());

    // 3. Lossy WAN ARQ pair (exercises selective ARQ inside 0x04 FrameType::SyncArqControl).
    let (arq_a, _rx_aa, _aa_vnic) = bind_engine_on_chaos(
        0x21,
        "@carol.myc",
        &router,
        v_arq_a,
        Ipv4Addr::new(127, 60, 30, 2),
        NatMode::None,
        false,
    )
    .await;
    let (arq_b, mut rx_ab, ab_vnic) = bind_engine_on_chaos(
        0x22,
        "@dave.myc",
        &router,
        v_arq_b,
        Ipv4Addr::new(127, 60, 31, 2),
        NatMode::None,
        false,
    )
    .await;
    pair_engines_via_chaos(&arq_a, &arq_b, ab_vnic, None).await;
    for i in 0u8..2 {
        let blob = make_incompressible_payload(0x96_0000 + u64::from(i), 96 * 1024);
        arq_a
            .send_frame_to(
                arq_b.local_peer_id(),
                &make_capsule_frame(0xB0 + i, arq_a.local_peer_id(), &blob),
            )
            .await
            .expect("lossy arq send");
        recv_capsule_payload(&mut rx_ab, &blob, 10_000, "lossy arq recv").await;
    }
    assert!(
        router.stats().wan_loss_drops > 0,
        "expected deterministic 18% WAN loss drops to trigger ARQ"
    );

    // 4. SomaticGate CookieChallenge64B (tag 0x03) with native random-noise framing (no quic_mimic).
    let flood_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind flood sock");
    let flood_real = flood_sock.local_addr().expect("flood local addr");
    let _flood_vnic = router
        .attach_node(
            flood_real,
            VlanId(42),
            Ipv4Addr::new(127, 60, 42, 2),
            NatMode::None,
            false,
        )
        .await
        .expect("attach flood sock");
    let resp_ek = gate_resp.local_static_kem_ek();
    let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite03");
    let (dummy_ek, dummy_dk) = sub03.kem_keygen(&[0x77u8; 64]).expect("dummy kem");
    let now_s = now_unix_secs();
    for idx in 0u8..96 {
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
        ) && let Ok(wire) = seal_whitened_wire_frame(TAG_SOMATIC_CHUNK, &hs.build_chunk0_packet())
        {
            let _ = flood_sock.send_to(&wire, gate_resp_vnic).await;
        }
        if idx % 16 == 15 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    // Deterministically wait until SomaticGate engages CookieChallenge64B (tag 0x03).
    let mut fbuf = [0u8; 2048];
    tokio::time::timeout(Duration::from_millis(2_500), async {
        loop {
            let (n, _) = flood_sock.recv_from(&mut fbuf).await.expect("flood recv");
            if peek_whitened_wire_tag(&fbuf[..n]) == Some(TAG_COOKIE_CHALLENGE) {
                break;
            }
        }
    })
    .await
    .expect("timeout waiting for SomaticGate CookieChallenge64B (0x03)");
    pair_engines_via_chaos(&gate_init, &gate_resp, gate_resp_vnic, None).await;
    drop(flood_sock);

    // Send 12 x 128 KiB incompressible capsules to push native UDP sample count well past 1,500.
    let mut last_bulk = Vec::new();
    for i in 0u8..12 {
        let blob = make_incompressible_payload(0xB01C_0000 + u64::from(i), 128 * 1024);
        bulk_a
            .send_frame_to(
                bulk_b.local_peer_id(),
                &make_capsule_frame(0xC0 + i, bulk_a.local_peer_id(), &blob),
            )
            .await
            .expect("bulk send");
        last_bulk = blob;
    }
    recv_capsule_payload(&mut rx_bb, &last_bulk, 10_000, "bulk final recv").await;

    let captured: Vec<CapturedWirePacket> = router.captured_packets();
    assert!(
        captured.len() >= 1_500,
        "expected >= 1500 native UDP packets for unbiased offset entropy, got {}",
        captured.len()
    );
    assert!(
        captured.iter().all(|p| p.proto == CapturedL4Proto::Udp),
        "expected pure UDP capture"
    );

    // 5. Write & validate IEEE .pcap (LINKTYPE_RAW = 101).
    let pcap_guard = TempPcapGuard::new("all9");
    write_pcap_raw_ip(pcap_guard.path(), &captured).expect("write_pcap_raw_ip");
    validate_pcap_raw_ip(pcap_guard.path(), captured.len());

    // 6. Verify all 8 active outer wire tags (0x01..=0x07, 0x09) were genuinely emitted and whitened
    //    (SyncArqControl now rides inside WIRE_STEALTH_ENVELOPE 0x04 with full ReplayWindow65536).
    let relay_key = derive_relay_access_key(RELAY_SECRET);
    let check_s = now_unix_secs();
    let mut seen_tags: BTreeSet<u8> = BTreeSet::new();
    for pkt in &captured {
        if let Some(outer_tag) = peek_whitened_wire_tag(&pkt.payload) {
            seen_tags.insert(outer_tag);
            if outer_tag == WIRE_RELAY_AUTH_ENVELOPE
                && let Some((_, body)) = open_whitened_wire_frame(&pkt.payload)
                && let Some((_is_resp, _nonce, inner_pkt)) =
                    open_relay_auth_envelope(&relay_key, check_s, &body)
                && let Some(inner_tag) = peek_whitened_wire_tag(&inner_pkt)
            {
                seen_tags.insert(inner_tag);
            }
        }
    }
    for expected_tag in [
        TAG_PAIR_CTRL,
        TAG_SOMATIC_CHUNK,
        TAG_COOKIE_CHALLENGE,
        TAG_STEALTH_ENVELOPE,
        WIRE_DISCOVERY,
        WIRE_SOCIAL_RELAY,
        WIRE_RELAY_AUTH_ENVELOPE,
        WIRE_DHT_RPC,
    ] {
        assert!(
            seen_tags.contains(&expected_tag),
            "missing wire tag 0x{expected_tag:02x} in captured traffic; seen={seen_tags:?}"
        );
    }

    // 7. Statistical randomness & zero-leak assertions across every captured UDP packet.
    let mut total_bytes = 0u64;
    let mut global_counts = [0u64; 256];
    let mut offset_counts = vec![[0u64; 256]; 32];
    let mut offset_totals = [0u64; 32];
    let mut ones_count = 0u64;
    let mut pair_count = 0u64;
    let mut sum_x = 0.0f64;
    let mut sum_y = 0.0f64;
    let mut sum_x2 = 0.0f64;
    let mut sum_y2 = 0.0f64;
    let mut sum_xy = 0.0f64;

    // >= 4-byte protocol/CBOR/magic/handle needles have negligible random false-positive rate
    // across ~2 MiB (< 5e-4) and must be strictly 0.
    let strict_zero_needles: [&[u8]; 23] = [
        b"MYZ9",
        b"MYC6",
        b"MYR5",
        b"MYCW",
        b"MYWH",
        b"MYCB",
        b"peer_id",
        b"addr",
        b"transfer_id",
        b"missing_indices",
        b"session_id",
        b"SyncAck",
        b"SyncNack",
        b"Rendezvous",
        b"HolePunch",
        b"PeerStun",
        b"observed_addr",
        b"blinded_target_tag",
        b"auth_digest",
        b"alice",
        b"carol",
        b"dave",
        b"relay",
    ];
    // Short 2-3 byte needles occur randomly at p = 2^(-8*len) in uniform CSPRNG noise;
    // enforce a strict 6-sigma Poisson ceiling so real magic leaks fail while pure noise never flakes.
    let short_needles: [(&str, &[u8]); 3] = [("SC", b"SC"), ("MYC", b"MYC"), ("bob", b"bob")];
    let mut short_hits = [0usize; 3];

    for pkt in &captured {
        for &needle in &strict_zero_needles {
            assert_eq!(
                count_subslice(&pkt.payload, needle),
                0,
                "protocol/handle leak {:?} detected on wire ({}B pkt)",
                String::from_utf8_lossy(needle),
                pkt.payload.len()
            );
        }
        for (idx, (_, needle)) in short_needles.iter().enumerate() {
            short_hits[idx] += count_subslice(&pkt.payload, needle);
        }

        total_bytes += pkt.payload.len() as u64;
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
    }

    for (idx, (label, needle)) in short_needles.iter().enumerate() {
        let expected = (total_bytes as f64) / (256.0f64.powi(needle.len() as i32));
        let ceiling = (expected + 6.0 * expected.sqrt()).ceil() as usize + 2;
        assert!(
            short_hits[idx] <= ceiling,
            "short needle {label:?} exceeded uniform noise ceiling: hits={}, expected={expected:.2}, ceiling={ceiling}",
            short_hits[idx]
        );
    }

    let (shannon_h, global_chi2) = entropy_and_chi2(&global_counts, total_bytes);
    let monobit = (ones_count as f64) / ((total_bytes as f64) * 8.0);
    let lag1 = {
        let n = pair_count as f64;
        let num = n * sum_xy - sum_x * sum_y;
        let den = ((n * sum_x2 - sum_x * sum_x) * (n * sum_y2 - sum_y * sum_y)).sqrt();
        if den > 0.0 { num / den } else { 0.0 }
    };

    assert!(
        shannon_h >= 7.98,
        "global UDP Shannon entropy too low: {shannon_h:.5} bits/B"
    );
    assert!(
        (0.49..=0.51).contains(&monobit),
        "global UDP monobit ones ratio out of [0.49, 0.51]: {monobit:.5}"
    );
    assert!(
        lag1.abs() < 0.02,
        "global UDP lag-1 serial correlation too high: {lag1:.5}"
    );
    assert!(
        global_chi2 <= 360.0,
        "global UDP Pearson chi2 (df=255) exceeded 360.0: {global_chi2:.2}"
    );

    for offset in 0..32usize {
        assert!(
            offset_totals[offset] >= 1_500,
            "insufficient samples at offset {offset}: {}",
            offset_totals[offset]
        );
        let (off_h, off_chi2) = entropy_and_chi2(&offset_counts[offset], offset_totals[offset]);
        assert!(
            off_h >= 7.80,
            "offset #{offset} entropy too low: {off_h:.4} bits/B (chi2={off_chi2:.1}, n={})",
            offset_totals[offset]
        );
    }

    // 8. Converged idle soak: wait past every node's one-shot 2.5s NAT assure timer, clear, then verify 0 pkts.
    let settle_target = settle_origin + Duration::from_millis(2_650);
    let now = Instant::now();
    if settle_target > now {
        tokio::time::sleep(settle_target - now).await;
    } else {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    router.clear_captured_packets();
    tokio::time::sleep(Duration::from_millis(900)).await;
    let idle_pkts = router.captured_packets();
    if !idle_pkts.is_empty() {
        for p in &idle_pkts {
            let ot = peek_whitened_wire_tag(&p.payload);
            eprintln!("[idle-diag] {} -> {} len={} outer_tag={ot:?}", p.src, p.dst, p.payload.len());
        }
    }
    assert!(
        idle_pkts.is_empty(),
        "expected 0 steady-state idle packets after convergence, captured {}",
        idle_pkts.len()
    );

    eprintln!(
        "[wire_entropy_and_zero_leak] pkts={} bytes={} H={shannon_h:.5} chi2={global_chi2:.1} monobit={monobit:.5} lag1={lag1:.5} tags={} elapsed={:.2}s",
        captured.len(),
        total_bytes,
        seen_tags.len(),
        t_start.elapsed().as_secs_f64()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airshare_receive_advertisement_contains_zero_handle_or_root_id_leakage() {
    use mycelium_ui::cap_isolation::WindowLabel;
    use mycelium_ui::fabric::transfer::{
        AIRSHARE_QR_URI_PREFIX, AirShareBearerHint, AirShareSessionManager,
    };
    use mycelium_ui::runtime::SovereignUiRuntime;
    use serde_json::json;

    let rt = SovereignUiRuntime::new_temp("secret_canary_handle_9917")
        .await
        .expect("boot runtime for AirShare zero-leak test");
    let unique_handle = rt.local_handle().await;
    let unique_handle_bare = unique_handle.trim_start_matches('@').trim_end_matches(".myc");
    let root_id_bytes = rt.local_root_id().await;
    let root_id_hex = hex::encode(root_id_bytes);

    // 1. Start ephemeral receive window via MainShell IPC and inspect QR URI + JSON response.
    let res = rt
        .dispatch_ipc(
            WindowLabel::MainShell,
            "airshare_receive_start",
            json!({
                "ttlSecs": 300,
                "bearerHints": [
                    { "kind": "lan_udp", "addr": "192.168.10.22:42819" }
                ]
            }),
        )
        .await
        .expect("airshare_receive_start");
    assert_eq!(res["ok"], json!(true));
    let qr_uri = res["qrUri"]
        .as_str()
        .expect("qrUri string in airshare_receive_start response");
    assert!(qr_uri.starts_with(AIRSHARE_QR_URI_PREFIX));
    assert!(qr_uri.len() <= mycelium_ui::fabric::transfer::MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
    assert!(
        mycelium_ui::encode_qr_matrix_with_ec(qr_uri.as_bytes(), mycelium_ui::EcLevel::M).is_ok(),
        "AirShare QR URI ({} B) must encode at EcLevel::M",
        qr_uri.len()
    );

    let decoded = mycelium_ui::fabric::transfer::decode_airshare_qr_uri(qr_uri)
        .expect("decode AirShare QR URI");
    let mut adv_cbor = Vec::new();
    ciborium::into_writer(&decoded, &mut adv_cbor).expect("CBOR encode AirShare advertisement");
    let adv_json = serde_json::to_string(&decoded).expect("JSON encode AirShare advertisement");
    let resp_json = serde_json::to_string(&res).expect("JSON encode IPC response");

    for (label, haystack) in [
        ("qr_uri", qr_uri.as_bytes()),
        ("adv_cbor", adv_cbor.as_slice()),
        ("adv_json", adv_json.as_bytes()),
        ("ipc_resp", resp_json.as_bytes()),
    ] {
        for forbidden in [
            unique_handle.as_bytes(),
            unique_handle_bare.as_bytes(),
            format!("@{unique_handle_bare}").as_bytes(),
            format!("{unique_handle_bare}.myc").as_bytes(),
            root_id_hex.as_bytes(),
            root_id_bytes.as_slice(),
            &root_id_bytes[..8],
        ] {
            assert_eq!(
                count_subslice(haystack, forbidden),
                0,
                "AirShare {label} leaked sovereign identity material ({:?})",
                String::from_utf8_lossy(forbidden)
            );
        }
    }

    // 2. Also verify standalone AirShareSessionManager ephemeral KEM keys rotate across windows
    //    and never embed standing identity metadata.
    let mut mgr = AirShareSessionManager::new();
    let adv1 = mgr.open_receive_window_with_bearers(
        1_750_000_000,
        vec![AirShareBearerHint::LanUdp {
            addr: "10.0.0.5:42819".into(),
        }],
    );
    let adv2 = mgr.open_receive_window_with_bearers(
        1_750_000_010,
        vec![AirShareBearerHint::LanUdp {
            addr: "10.0.0.5:42819".into(),
        }],
    );
    assert_ne!(adv1.session_id, adv2.session_id);
    assert_ne!(adv1.ephemeral_kem_ek, adv2.ephemeral_kem_ek);
    assert_eq!(adv1.expires_unix_s - adv1.opened_unix_s, 300);

    let uri1 = mycelium_ui::fabric::transfer::encode_airshare_qr_uri(&adv1);
    assert!(uri1.len() <= mycelium_ui::fabric::transfer::MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
    assert!(
        mycelium_ui::encode_qr_matrix_with_ec(uri1.as_bytes(), mycelium_ui::EcLevel::M).is_ok()
    );
    let decoded1 =
        mycelium_ui::fabric::transfer::decode_airshare_qr_uri(&uri1).expect("roundtrip");
    assert!(decoded1.ephemeral_kem_ek.is_empty());
    assert_eq!(decoded1.session_id, adv1.session_id);
    assert_eq!(decoded1.ek_pin, adv1.ek_pin);
    assert_eq!(decoded1.sas_code, adv1.sas_code);
    assert_eq!(decoded1.bearer_hints, adv1.bearer_hints);
}
