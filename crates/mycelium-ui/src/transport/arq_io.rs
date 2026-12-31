// SPDX-License-Identifier: AGPL-3.0-or-later
//! Transport framing, Stealth/QUIC/AmneziaWG/SIP022 cloaking, ARQ sessions,
//! BLE proximity queue, ShadowTCP handshake, orthogonal `socket2` [`SocketPool`],
//! and [`mycelium_nat::SansIoPathValidator`]-backed [`UdpTxRouter`].
//!
//! Imports ONLY from `super::endpoints` in the strictly acyclic transport DAG:
//! `endpoints -> arq_io -> handshake -> relay_bgp -> mod`.
use super::endpoints::{
    DEFAULT_DISCOVERY_UDP_PORT, DEFAULT_MYCELIUM_UDP_PORT, DISCOVERY_MULTICAST_V4, DISCOVERY_MULTICAST_V6, FifoMap, FifoSet,
    MAX_SYNC_FRAME_BYTES, MAX_SYNC_FRAME_DECOMPRESSED_BYTES, SignedDhtAuthorRecord, WireDhtContact, classify_socket_addr_for_relay,
    derive_blinded_relay_target_tag, derive_relay_access_key, extract_ble_link_id, fill_random_bytes, is_dummy_or_unusable_direct_addr,
    is_link_local_unicast_socket_addr, is_own_local_socket_endpoint_in_pool, is_self_relay_endpoint, is_unscoped_ipv6_link_local,
    raw_unix_ms, serde_fixed_bytes, spacetime_s_from_atomic, unmap_socket_addr, }; use crate::constellation::{SignedDeviceManifest, compress_myz9_zeroizing, decompress_myz9_zeroizing};
use crate::error::UiError; use crate::verified_kernels::{
    INITIAL_WAVE_ENERGY_Q16, MAX_OUTER_UDP_MTU_BYTES, MAX_ROUTED_RELAY_TTL, aimd_cwnd_step_kernel,
    authorize_pre_decompression_wire_frame, authorize_relay_egress_target, authorize_roaming_addr_migration,
    authorize_world_relay_ingress, bearer_profile_for_medium_kernel, bounded_cache_evict_count, update_jacobson_karels_rtt, };
use crate::verified_transport_fsm::{
    COOKIE_CHALLENGE_MAX_WIRE_BYTES, FRAME_CLASS_LEASE_REGISTER, FRAME_CLASS_SOCIAL_RELAY, MAX_PERMIT_WIRE_BYTES,
    PATH_PHASE_OPTIMISTIC_DIRECT, PATH_PHASE_PARKED_COLD, PATH_PHASE_RELAY_PINNED, PATH_PHASE_VERIFIED_DIRECT, PEER_ROLE_SOCIAL,
    PEER_ROLE_TRANSIT_ONLY, RELAY_STAGE_TARGET_EPHEMERAL_VIA, RELAY_STAGE_TARGET_FALLBACK_BRIDGE, VerifiedDirectPromotionGrant,
    VerifiedEmitPermit, VerifiedTransportMachine, admit_timed_window_and_slot_pin_fsm, clamp_permit_wire_bytes,
    classify_relayed_rx_self_direct_fsm, decide_egress_direct_and_relay_stage_fsm, evaluate_arq_timeout_and_direct_health_fsm,
    evaluate_transit_role_and_peering_fsm, };
use mycelium_crypto::{derive_rendezvous_slot_keypair, keyed_mac, sign_rendezvous_register_proof}; use mycelium_data::{
    L2CustodyBeacon64, LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST, LINK_MEDIUM_WAN_OVERLAY, LINK_MEDIUM_WIFI_PROXIMITY,
    ScopePolicy, authorize_capsule_link_egress, };
use mycelium_nat::{DEFAULT_SLOT_VALIDATION_TTL_MS, MAX_ACCEPTABLE_PROBE_RTT_MS, PathProbeAction, SansIoPathValidator, SlotPathKey};
use mycelium_trust::hyphal_conductance_q16;
use mycelium_wire::quic_mimic::{QUIC_1RTT_SHORT_HDR_LEN, QuicUnwrapOutcome, unwrap_quic_1rtt_outcome, wrap_quic_1rtt_short_header};
use mycelium_wire::shadow_tcp::{
    SIP022_HEADER_TYPE_CLIENT, SIP022_HEADER_TYPE_SERVER, ShadowTlsHandshakeCarrier, Sip022ReadHalf, Sip022WriteHalf, TLS_CONTENT_CCS,
    TLS_CONTENT_HANDSHAKE, TLS_MAX_RECORD_PAYLOAD, TLS_RECORD_VERSION, read_sip022_peer_header_or_drain,
    write_sip022_initial_flight_writer, };
use mycelium_wire::verified_wire::{SIP022_DECOY_DRAIN_TIMEOUT_MS, sip022_decoy_drain_next_read_len, sip022_decoy_drain_step};
use mycelium_wire::{
    AMNEZIA_MAX_JUNK_PREFIX, AMNEZIA_WIRE_MIN_OVERHEAD, DEFAULT_AMNEZIA_OPEN_MESH_KEY, FrameType, MAX_OUTER_UDP_PAYLOAD, ReplayWindow65536,
    SIP022_PSK_UDP_MIN_OVERHEAD, TransportSessionKeys, WireError, compute_wire_quantum_padded_len, encode_stealth_envelope,
    open_amnezia_wire_frame, open_sip022_psk_datagram, peek_amnezia_wire_tag, quantum_align_pad_len, seal_amnezia_wire_frame,
    seal_sip022_psk_datagram, }; use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, VecDeque}; use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex, RwLock as StdRwLock}; use std::time::{Duration, Instant};
use subtle::ConstantTimeEq; use tokio::io::{AsyncReadExt, AsyncWriteExt}; use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc; use zeroize::Zeroizing;
/// Minimum outer overhead for a `WIRE_RELAY_AUTH_ENVELOPE` wrapping a `SIP022` PSK UDP datagram
/// inside an AmneziaWG-style frame (`49 B + 9 B = 58 B`).
pub const RELAY_AUTH_MIN_OVERHEAD_BYTES: usize = SIP022_PSK_UDP_MIN_OVERHEAD + AMNEZIA_WIRE_MIN_OVERHEAD;
/// Maximum `SIP022` random padding requested inside a `WIRE_RELAY_AUTH_ENVELOPE`.
pub(crate) const RELAY_AUTH_MAX_SIP022_PAD: usize = 15;
/// Maximum permitted timestamp skew (`±5` minutes) for [`WIRE_RELAY_AUTH_ENVELOPE`].
pub const RELAY_AUTH_MAX_SKEW_SECS: u64 = 300;
/// Maximum plaintext slice per `ChunkedSyncPacket` (`640 B`).
pub(crate) const MAX_SYNC_CHUNK_SLICE: usize = 640;
/// Maximum number of `ChunkedSyncPacket` fragments per `MeshSyncFrame` (`ceil(16 MiB / 640 B)`).
pub(crate) const MAX_SYNC_CHUNKS: usize = MAX_SYNC_FRAME_BYTES.div_ceil(MAX_SYNC_CHUNK_SLICE);
/// Quantum traffic-analysis block padding alignment (`128 B`) for wire envelopes.
pub(crate) const STEALTH_QUANTUM_PAD_BLOCK: u8 = 128;
/// Maximum quantum-padded CBOR body length (`1,120 B`) fitting inside relay + SIP022 outer MTU.
const MAX_QUANTUM_CBOR_BODY_BYTES: usize = 1_120;
/// Maximum slice per pre-handshake key-exchange UDP chunk.
pub(crate) const MAX_PAIR_CHUNK_SLICE: usize = 880;
/// Maximum inner datagram slice inside a `SocialRelayPacket`.
pub(crate) const MAX_RELAY_INNER_SLICE: usize = 1_120;
/// Maximum active `SocketAddr` slots retained per blinded rendezvous routing tag.
pub(crate) const MAX_RENDEZVOUS_SLOTS_PER_TAG: usize = 4; pub(crate) const WIRE_PAIR_CTRL: u8 = 0x01;
pub(crate) const WIRE_SOMATIC_CHUNK: u8 = 0x02; pub(crate) const WIRE_COOKIE_CHALLENGE: u8 = 0x03;
pub(crate) const WIRE_STEALTH_ENVELOPE: u8 = 0x04;
/// LAN / Offline-Hotspot Broadcast & Peer-STUN / Hole-Punch Discovery wire tag (`0x05`).
pub const WIRE_DISCOVERY: u8 = 0x05;
/// Metadata-Blinded Zero-Knowledge Multi-Hop Social Relay wire tag (`0x06`).
pub const WIRE_SOCIAL_RELAY: u8 = 0x06;
/// `SIP022` stateless PSK UDP AEAD relay authentication envelope (`0x07`).
pub const WIRE_RELAY_AUTH_ENVELOPE: u8 = 0x07;
/// Ephemeral Zero-Relationship AirShare AEAD-cloaked proximity & relay wire tag (`0x08`).
pub const WIRE_AIRSHARE: u8 = 0x08;
/// S/Kademlia DHT Author Directory & Node Lookup RPC wire tag (`0x09`).
pub const WIRE_DHT_RPC: u8 = 0x09; const QUIC_SHORT_HEADER_TAG_PSK: [u8; 32] = *b"mycelium-quic-v1-short-hdr-cover";
const SHADOW_TLS_COVER_SNI: &str = "edge.example.com"; pub(crate) const MAX_OUTBOUND_TRANSFER_CACHE_PER_PEER: usize = 256;
pub(crate) const MAX_INFLIGHT_TRANSFERS_PER_PEER: usize = 24;
pub(crate) const MAX_RELAY_AUTH_REPLAY_SHARDS: usize = 64;
pub(crate) const MAX_RELAY_AUTH_REPLAY_PER_SHARD: usize = 256;
pub(crate) const MAX_RELAY_AUTH_REPLAY_ENTRIES: usize = MAX_RELAY_AUTH_REPLAY_SHARDS * MAX_RELAY_AUTH_REPLAY_PER_SHARD;
pub(crate) const MAX_SELF_OUTBOUND_RELAY_KEYS: usize = 2_048;
pub(crate) const MAX_PEER_OUTBOUND_RELAY_KEYS: usize = 2_048;
pub(crate) const MAX_BLE_OUTBOUND_QUEUE: usize = 256; pub(crate) const MAX_PENDING_PEERS: usize = 256;
pub(crate) static DHT_RPC_ID_SEQ: AtomicU64 = AtomicU64::new(1); pub(crate) static SESSION_GEN_SEQ: AtomicU64 = AtomicU64::new(1);
pub(crate) static FRAME_UID_SEQ: AtomicU64 = AtomicU64::new(1);
pub(crate) static NEXT_SHADOW_TCP_CONN_ID: AtomicU64 = AtomicU64::new(1);
pub(crate) fn default_shadow_tcp_carrier_psk() -> [u8; 32] {
    blake3::derive_key("mycelium-v1-shadow-tcp-carrier-psk", b"mycelium-mesh-carrier-v1") }
/// Wrap an inner whitened UDP datagram in an authentic RFC 9001 Section 5.4.3 AES-128-ECB
/// protected QUIC 1-RTT short header when it fits within `MAX_OUTER_UDP_PAYLOAD`.
#[must_use] pub fn wrap_quic_mimic_datagram(inner: &[u8]) -> Option<Vec<u8>> {
    if inner.len() + QUIC_1RTT_SHORT_HDR_LEN > MAX_OUTER_UDP_PAYLOAD.min(MAX_OUTER_UDP_MTU_BYTES) { return None; }
    wrap_quic_1rtt_short_header(&QUIC_SHORT_HEADER_TAG_PSK, inner) }
/// Unwrap and authenticate an RFC 9001 1-RTT QUIC short header into a closed [`QuicUnwrapOutcome`],
/// cleanly distinguishing `QuicShort`, `RawPassthrough`, and `AuthFailed`.
#[must_use] pub fn unwrap_quic_mimic_outcome(pkt: &[u8]) -> QuicUnwrapOutcome<'_> {
    unwrap_quic_1rtt_outcome(&QUIC_SHORT_HEADER_TAG_PSK, pkt)
}
/// Transparently strip and verify the RFC 9001 1-RTT QUIC short header if valid,
/// otherwise return `pkt` unchanged for external packet inspection callers.
#[must_use] pub fn unwrap_quic_mimic_datagram(pkt: &[u8]) -> &[u8] {
    match unwrap_quic_mimic_outcome(pkt) {
        QuicUnwrapOutcome::QuicShort(_) => &pkt[QUIC_1RTT_SHORT_HDR_LEN..],
        QuicUnwrapOutcome::RawPassthrough(raw) => raw,
        QuicUnwrapOutcome::AuthFailed => pkt,
    }
}
/// Seal a raw wire tag and payload using canonical AmneziaWG `S1..S4` junk-prefix framing
/// (`mycelium_wire::seal_amnezia_wire_frame`) under `DEFAULT_AMNEZIA_OPEN_MESH_KEY`.
pub fn seal_whitened_wire_frame(raw_tag: u8, payload: &[u8]) -> Result<Vec<u8>, UiError> {
    seal_amnezia_wire_frame(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, raw_tag, AMNEZIA_MAX_JUNK_PREFIX, payload)
        .map_err(|e| UiError::LiveMesh(format!("seal amnezia wire frame failed: {e}"))) }
/// Seal a stateless pre-gate `WIRE_COOKIE_CHALLENGE` reply with bounded junk prefix (`0..=6 B`)
/// so the outer UDP datagram is strictly `<= COOKIE_CHALLENGE_MAX_WIRE_BYTES` (`96 B`, `< 0.1x` for `>= 1,200 B`).
pub fn seal_whitened_cookie_challenge(payload: &[u8]) -> Result<Vec<u8>, UiError> {
    let min_len = payload.len().saturating_add(AMNEZIA_WIRE_MIN_OVERHEAD);
    if min_len > usize::from(COOKIE_CHALLENGE_MAX_WIRE_BYTES) {
        return Err(UiError::LiveMesh(format!(
            "cookie challenge payload ({} B) exceeds {} B wire ceiling",
            payload.len(),
            COOKIE_CHALLENGE_MAX_WIRE_BYTES
        )));
    }
    let max_junk = (usize::from(COOKIE_CHALLENGE_MAX_WIRE_BYTES) - min_len).min(usize::from(AMNEZIA_MAX_JUNK_PREFIX)) as u8;
    seal_amnezia_wire_frame(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, WIRE_COOKIE_CHALLENGE, max_junk, payload)
        .map_err(|e| UiError::LiveMesh(format!("seal amnezia cookie challenge failed: {e}")))
}
/// Peek only the raw wire tag of an AmneziaWG obfuscated UDP frame in `O(1)` without heap allocation.
#[must_use] pub fn peek_whitened_wire_tag(pkt: &[u8]) -> Option<u8> {
    peek_amnezia_wire_tag(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, pkt).filter(|&tag| tag != 0) }
/// Unmask an AmneziaWG obfuscated UDP outer frame into `(raw_tag, payload)`.
#[must_use] pub fn open_whitened_wire_frame(pkt: &[u8]) -> Option<(u8, Vec<u8>)> {
    let (tag, body) = open_amnezia_wire_frame(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, pkt).ok()?; (tag != 0).then_some((tag, body)) }
/// Re-seal an existing AmneziaWG whitened frame with a fresh salt and random junk prefix.
pub(crate) fn rewrap_whitened_wire_frame(wire: &[u8]) -> Vec<u8> {
    open_whitened_wire_frame(wire).and_then(|(tag, body)| seal_whitened_wire_frame(tag, &body).ok()).unwrap_or_else(|| wire.to_vec())
} fn pad_cbor_to_128b_quantum(cbor: &mut Vec<u8>, max_body: usize) -> Result<(), UiError> { let eff_max = max_body.max(cbor.len());
    let padded_len = compute_wire_quantum_padded_len(cbor.len(), usize::from(STEALTH_QUANTUM_PAD_BLOCK), eff_max);
    if padded_len > cbor.len() { let orig_len = cbor.len(); cbor.resize(padded_len, 0u8);
        fill_random_bytes(&mut cbor[orig_len..padded_len])?; } Ok(()) }
/// 4-way physical-bearer link medium classification for emergent multi-bearer bridging
/// and Verus-proven proximity WAN non-leakage enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum LinkMedium {
    /// BLE GATT / L2CAP proximity bearer (`fd4d:5943:424c:4500::/64`).
    BleProximity(u64),
    /// Wi-Fi Aware NAN / Multipeer AWDL / Ephemeral Hotspot direct proximity interface.
    WifiProximity(u64),
    /// Local LAN / RFC1918 / link-local / multicast (`239.255.77.89:42820` / `ff02::4d59:4345:42820`).
    LanMulticast,
    /// Public IP direct WAN UDP or blind Home Relay overlay.
    WanOverlay, } impl LinkMedium {
    /// Return the Verus-verified `mycelium_data` link egress tag (`1..=4`).
    #[must_use] pub const fn egress_tag(&self) -> u8 { match self { Self::BleProximity(_) => LINK_MEDIUM_BLE_PROXIMITY,
            Self::WifiProximity(_) => LINK_MEDIUM_WIFI_PROXIMITY, Self::LanMulticast => LINK_MEDIUM_LAN_MULTICAST,
            Self::WanOverlay => LINK_MEDIUM_WAN_OVERLAY, } }
    /// Classify a peer endpoint `addr` and relay state into its canonical 4-way [`LinkMedium`].
    #[must_use] pub fn classify(addr: &SocketAddr, is_relayed: bool) -> Self { classify_socket_link_medium(*addr, is_relayed, false)
    }
    /// Returns `true` iff this link traverses a local L2 proximity bearer (`BleProximity` or `WifiProximity`).
    #[must_use] pub const fn is_proximity_l2(self) -> bool { matches!(self, Self::BleProximity(_) | Self::WifiProximity(_)) }
    /// Returns `true` iff direct IPv4/IPv6 unsolicited reachability probing is meaningful on this link.
    #[must_use] pub const fn supports_ip_probing(self) -> bool { matches!(self, Self::LanMulticast | Self::WanOverlay) }
    /// Returns `true` iff this endpoint may participate in sovereign blind-witness election.
    #[must_use] pub const fn supports_witness_election(self) -> bool { matches!(self, Self::LanMulticast | Self::WanOverlay) }
    /// Evaluate Verus-proven [`authorize_capsule_link_egress`] for `policy` over this physical bearer.
    #[must_use] pub const fn allows_capsule_policy(self, policy: &ScopePolicy) -> bool {
        authorize_capsule_link_egress(policy, self.egress_tag()) } }
/// Physical-bearer congestion, PTO, and keepalive profile backed by
/// Verus-verified [`bearer_profile_for_medium_kernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BearerProfile { pub initial_cwnd_chunks: usize, pub max_cwnd_chunks: usize,
    pub initial_pto_ms: u64, pub keepalive_secs: u64, } impl BearerProfile { #[must_use]
    pub fn for_medium(medium: LinkMedium, relayed: bool) -> Self {
        let vp = bearer_profile_for_medium_kernel(medium.egress_tag(), relayed); Self { initial_cwnd_chunks: vp.initial_cwnd_chunks,
            max_cwnd_chunks: vp.max_cwnd_chunks, initial_pto_ms: vp.initial_pto_ms, keepalive_secs: vp.keepalive_secs, } } }
/// Explicit 3-state direct UDP reachability state on [`PeerSession`] (sole path authority).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectPathState {
    Relayed { parked_cold: bool },
    OptimisticDirect { first_opened_at: Instant },
    VerifiedDirect,
}
impl DirectPathState {
    #[inline]
    #[must_use]
    pub(crate) const fn is_direct_verified(&self) -> bool {
        matches!(self, Self::VerifiedDirect)
    }
    #[inline]
    #[must_use]
    pub(crate) const fn is_parked_cold(&self) -> bool {
        matches!(self, Self::Relayed { parked_cold: true })
    }
    #[must_use]
    pub const fn kernel_tag(self) -> u8 {
        match self {
            Self::Relayed { parked_cold: false } => PATH_PHASE_RELAY_PINNED,
            Self::Relayed { parked_cold: true } => PATH_PHASE_PARKED_COLD,
            Self::OptimisticDirect { .. } => PATH_PHASE_OPTIMISTIC_DIRECT,
            Self::VerifiedDirect => PATH_PHASE_VERIFIED_DIRECT,
        }
    }
    #[must_use]
    pub fn elapsed_ms(self, now: Instant) -> u64 {
        match self {
            Self::OptimisticDirect { first_opened_at } => {
                now.saturating_duration_since(first_opened_at).as_millis() as u64
            }
            Self::Relayed { .. } | Self::VerifiedDirect => 0,
        }
    }
}
/// Unified direct reachability & DCUtR hole-punch probing state on [`PeerSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    Idle,
    Dcutr {
        target: SocketAddr,
        attempts: u8,
        last_sent: Option<Instant>,
    },
    Unsolicited {
        attempts: u8,
        last_sent: Option<Instant>,
    },
}
/// Drain-aware lifecycle of an active [`PeerSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionLifecycle {
    Open,
    ClosingWhenDrained,
}
impl SessionLifecycle {
    #[inline]
    #[must_use]
    pub const fn is_closing(self) -> bool {
        matches!(self, Self::ClosingWhenDrained)
    }
}
/// Transport session role quarantining opportunistic blind proximity transit sessions
/// from standing/ephemeral social replication via [`authorize_session_role_frame_kernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SessionRole { SocialPeer, TransitOnly { expires_at: Instant }, }
impl SessionRole { #[must_use] pub const fn is_transit_only(self) -> bool { matches!(self, Self::TransitOnly { .. }) } }
fn wifi_proximity_link_id(addr: &SocketAddr) -> u64 { let norm = unmap_socket_addr(*addr);
    let derived = blake3::derive_key("mycelium-wifi-proximity-link-id", norm.to_string().as_bytes());
    u64::from_be_bytes([derived[0], derived[1], derived[2], derived[3], derived[4], derived[5], derived[6], derived[7]]) }
/// Classify a socket address and bearer flags into its canonical 4-way [`LinkMedium`].
#[must_use] pub fn classify_socket_link_medium(addr: SocketAddr, is_relayed: bool, is_wifi_direct: bool) -> LinkMedium {
    if let Some(ble_id) = extract_ble_link_id(&addr) { return LinkMedium::BleProximity(u64::from_be_bytes(ble_id)); }
    if is_relayed { return LinkMedium::WanOverlay; }
    if is_wifi_direct { return LinkMedium::WifiProximity(wifi_proximity_link_id(&addr)); } let norm = unmap_socket_addr(addr);
    match norm.ip() { IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
                LinkMedium::LanMulticast } else { LinkMedium::WanOverlay } } IpAddr::V6(v6) => { let segs = v6.segments();
            if v6.is_loopback() || v6.is_multicast() || (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xfe00) == 0xfc00 {
                LinkMedium::LanMulticast } else { LinkMedium::WanOverlay } } } }
/// Enforce Verus-verified [`authorize_capsule_link_egress`] at the transport egress boundary.
#[must_use] pub fn authorize_sync_frame_egress_for_medium(frame: &MeshSyncFrame, medium: LinkMedium) -> bool { match frame {
        MeshSyncFrame::SpacetimeCapsuleFrame(cap) => authorize_capsule_link_egress(&cap.policy, medium.egress_tag()), _ => true, } }
/// Enforce Verus-verified [`evaluate_transit_role_and_peering_fsm`] on inbound/outbound
/// [`MeshSyncFrame`]s so [`SessionRole::TransitOnly`] links never exchange social frames.
#[must_use] pub fn authorize_sync_frame_for_session_role(role: SessionRole, frame: &MeshSyncFrame) -> bool {
    let role_tag = if role.is_transit_only() { PEER_ROLE_TRANSIT_ONLY } else { PEER_ROLE_SOCIAL };
    let is_bgp_or_dht = matches!( frame, MeshSyncFrame::BgpRouteAnnounceFrame { .. }
            | MeshSyncFrame::DhtFindNode { .. } | MeshSyncFrame::DhtNodesReply { .. } | MeshSyncFrame::DhtStoreAuthor { .. }
            | MeshSyncFrame::DhtGetAuthor { .. } | MeshSyncFrame::DhtAuthorReply { .. } ); let is_proximity_custody = matches!(
        frame, MeshSyncFrame::SpacetimeCapsuleFrame(cap) if matches!( cap.policy,
                ScopePolicy::ProximityBlindCustody | ScopePolicy::BlindCustody ) );
    evaluate_transit_role_and_peering_fsm(role_tag, false, is_bgp_or_dht, is_proximity_custody, false, 0, 0, false).0 }
/// Returns `true` iff `frame` carries a proximity-only capsule (`ProximityIsland` or
/// `ProximityBlindCustody`) that MUST never leave local proximity bearers onto `WanOverlay`.
#[must_use] pub fn is_proximity_only_sync_frame(frame: &MeshSyncFrame) -> bool {
    !authorize_sync_frame_egress_for_medium(frame, LinkMedium::WanOverlay) }
/// Conservatively classify the egress [`LinkMedium`] of an active [`PeerSession`],
/// returning [`LinkMedium::WanOverlay`] whenever traffic may traverse a relay or public WAN socket.
#[must_use]
pub fn classify_session_egress_medium(sess: &PeerSession, override_addr: Option<SocketAddr>, is_wifi_direct: bool) -> LinkMedium {
    let dst = override_addr.unwrap_or(sess.addr); let is_ble = extract_ble_link_id(&dst).is_some(); let is_relayed = !is_ble
        && override_addr.is_none() && (sess.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == unmap_socket_addr(dst))
            || (!sess.is_direct_verified() && sess.relay_via.is_some()) || sess.is_parked_cold());
    classify_socket_link_medium(dst, is_relayed, is_wifi_direct) }
/// Derive the canonical rolling 128-bit sketch digest from an [`L2CustodyBeacon64`]
/// (`iblt_root_8b` in bytes `0..8` || `BLAKE3(mailbox_bloom_40b)[0..8]` in bytes `8..16`).
#[must_use] pub fn l2_beacon_rolling_digest_128(beacon: &L2CustodyBeacon64) -> [u8; 16] {
    let bloom_digest = blake3::derive_key("mycelium-l2-beacon-bloom-digest", &beacon.mailbox_bloom_40b); let mut out = [0u8; 16];
    out[..8].copy_from_slice(&beacon.iblt_root_8b); out[8..16].copy_from_slice(&bloom_digest[..8]); out }
/// Idle-sleep proximity battery hygiene gate backed by [`L2CustodyBeacon64`].
#[must_use] pub fn should_open_proximity_sync_for_beacon(local_sketch_digest: [u8; 16], remote_beacon: &L2CustodyBeacon64) -> bool {
    let remote_digest = l2_beacon_rolling_digest_128(remote_beacon); !bool::from(local_sketch_digest.ct_eq(&remote_digest)) }
/// Extended beacon wakeup gate that also opens sync if any watched custody drop tag hits
/// the remote beacon's 320-bit mailbox Bloom filter.
#[must_use] pub fn should_open_proximity_sync_for_beacon_with_watched_tags(
    local_sketch_digest: [u8; 16], remote_beacon: &L2CustodyBeacon64, watched_tags: &[[u8; 32]], ) -> bool {
    should_open_proximity_sync_for_beacon(local_sketch_digest, remote_beacon)
        || watched_tags.iter().any(|t| remote_beacon.might_contain_tag(t)) }
/// Seal `inner_pkt` inside a stateless `SIP022` PSK UDP AEAD datagram wrapped in an AmneziaWG
/// outer frame (`WIRE_RELAY_AUTH_ENVELOPE`), clamping random padding to fit `MAX_OUTER_UDP_PAYLOAD`.
#[must_use] pub fn seal_relay_auth_envelope(relay_key: &[u8; 32], now_unix_s: u64, inner_pkt: &[u8]) -> Option<Vec<u8>> {
    let min_total = inner_pkt.len().checked_add(RELAY_AUTH_MIN_OVERHEAD_BYTES)?;
    let avail_pad = MAX_OUTER_UDP_PAYLOAD.checked_sub(min_total)?; let max_pad = avail_pad.min(RELAY_AUTH_MAX_SIP022_PAD) as u8;
    let ct = seal_sip022_psk_datagram(relay_key, now_unix_s, max_pad, inner_pkt).ok()?;
    seal_whitened_wire_frame(WIRE_RELAY_AUTH_ENVELOPE, &ct).ok() }
pub(crate) type RelayAuthOpenedEnvelope = (bool, u64, [u8; 24], Vec<u8>); pub(crate) fn open_relay_auth_envelope_classified(
    relay_key: &[u8; 32], now_unix_s: u64, body: &[u8], ) -> Result<RelayAuthOpenedEnvelope, &'static str> {
    if body.len() < SIP022_PSK_UDP_MIN_OVERHEAD { return Err("too_short"); }
    let token_24b: [u8; 24] = body[..24].try_into().map_err(|_| "too_short")?;
    match open_sip022_psk_datagram(relay_key, now_unix_s, RELAY_AUTH_MAX_SKEW_SECS, body) {
        Ok((pkt_ts_s, inner_pkt)) => Ok((true, pkt_ts_s, token_24b, inner_pkt)),
        Err(WireError::ClockSkewOutOfRange) => Err("clock_skew"), Err(WireError::AeadAuthFailed) => Err("mac_mismatch"),
        Err(_) => Err("malformed"), } }
/// Verify, decrypt, and timestamp-check a `SIP022` [`WIRE_RELAY_AUTH_ENVELOPE`] body.
#[must_use]
pub fn open_relay_auth_envelope(relay_key: &[u8; 32], now_unix_s: u64, body: &[u8]) -> Option<(bool, [u8; 24], Vec<u8>)> {
    open_relay_auth_envelope_classified(relay_key, now_unix_s, body).ok().map(|(skew_ok, _ts, tok, inner)| (skew_ok, tok, inner)) }
pub(crate) fn classify_dst_for_relay(addr: &SocketAddr, relay_server_mode: bool, allow_loopback: bool) -> (bool, bool, bool) {
    let (mut invalid_special, mut is_private_lan, is_public_wan) = classify_socket_addr_for_relay(addr);
    let norm = unmap_socket_addr(*addr);
    if relay_server_mode {
        if LinkMedium::classify(&norm, false).is_proximity_l2() {
            invalid_special = true;
        }
        if norm.ip().is_loopback() && !allow_loopback {
            invalid_special = true;
        }
    } else if is_link_local_unicast_socket_addr(&norm) {
        invalid_special = false;
        is_private_lan = true;
    }
    (invalid_special, is_private_lan, is_public_wan)
} pub(crate) fn relay_egress_ok(
    relay_auth: &RelayAuthContext, relay_mode: bool, allow_loopback: bool, src_is_public_wan: bool, local_port: u16, dst: &SocketAddr,
) -> bool { let norm = unmap_socket_addr(*dst); let d_auth = relay_auth.is_endpoint_authenticated(dst);
    let is_self_loopback = relay_mode && local_port != 0 && norm.ip().is_loopback() && norm.port() == local_port;
    let (mut d_inv, d_priv, _) = classify_dst_for_relay(dst, relay_mode, allow_loopback || (d_auth && !is_self_loopback));
    if is_self_loopback { d_inv = true; } authorize_relay_egress_target(relay_mode, d_inv, src_is_public_wan, d_priv, d_auth) }
/// Blinded multi-hop BGP tag route carried inside [`MeshSyncFrame::BgpRouteAnnounceFrame`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct BgpTagRouteWire { #[serde(with = "serde_fixed_bytes")]
    pub tag: [u8; 32], pub as_hops: Vec<[u8; 8]>, pub med_rtt_ms: u32, }
/// CBOR-serialized mesh synchronization frames carried inside Stealth Envelopes.
///
/// Open forward-compatible wire union: unrecognized future variants decode losslessly
/// into [`MeshSyncFrame::Unknown`] instead of aborting session deserialization.
#[derive(Clone, Debug)] #[allow(clippy::large_enum_variant)] pub enum MeshSyncFrame { PrincipalHello { root_id: [u8; 32],
        manifest_epoch: u64, manifest_digest: [u8; 32], inline_manifest: Option<SignedDeviceManifest>,
        active_friend_roots: Vec<[u8; 32]>,
        /// `(scope_id, epoch_tag, preimage_anchor_24)` anchors for this device's active scopes.
        scope_preimage_anchors: Vec<([u8; 32], [u8; 8], [u8; 24])>, pair_osc_secret: Option<Vec<u8>>, active_bridges: Vec<String>,
        is_reply: bool, display_name: String, }, WantManifest { root_id: [u8; 32], expected_epoch: u64, expected_digest: [u8; 32],
    }, SpacetimeSyncFrame { sender_peer_id: [u8; 32], profile_revision: u64, backup_revision: u64, hlc_physical_ms: u64,
        hlc_logical: u32, radar_tx_ms: u64, radar_echo_peer_tx_ms: u64, radar_echo_hold_ms: u64, start_symbol: u32,
        rateless_cells: Vec<(i32, [u8; 32], u64)>, }, RatelessDemandFrame { sender_peer_id: [u8; 32], wanted_digests: Vec<[u8; 32]>,
        extend_from_symbol: Option<(u32, u16)>, }, SpacetimeCapsuleFrame(Box<mycelium_data::SpacetimeCapsule>), SelfScopePeelFrame {
        recovery_scope_id: [u8; 32], requester_peer_id: [u8; 32], requester_ticket_uri: String, }, BgpRouteAnnounceFrame {
        reachable_blinded_tags: Vec<[u8; 32]>, as_path_len: u8, med_rtt_ms: u32, multi_hop_routes: Vec<BgpTagRouteWire>, },
    ApkChunkRequestFrame { version_code: u64, apk_bao_root: [u8; 32], chunk_group_index: u64, }, ApkChunkResponseFrame {
        version_code: u64, apk_bao_root: [u8; 32], chunk_group_index: u64, bao_slice: Vec<u8>, }, DhtFindNode { target: [u8; 32], },
    DhtNodesReply { target: [u8; 32], closest: Vec<WireDhtContact>, }, DhtStoreAuthor { key: [u8; 32],
        record: Box<SignedDhtAuthorRecord>, }, DhtGetAuthor { key: [u8; 32], }, DhtAuthorReply { key: [u8; 32],
        record: Option<Box<SignedDhtAuthorRecord>>, closest: Vec<WireDhtContact>, },
    /// Lossless forward-compatibility carrier for future wire frame variants.
    Unknown { raw_cbor: Vec<u8>, }, } #[derive(Serialize)] #[allow(clippy::large_enum_variant)] enum KnownMeshSyncFrameRef<'a> {
    PrincipalHello { root_id: &'a [u8; 32], manifest_epoch: u64, manifest_digest: &'a [u8; 32],
        inline_manifest: &'a Option<SignedDeviceManifest>, active_friend_roots: &'a Vec<[u8; 32]>,
        scope_preimage_anchors: &'a Vec<([u8; 32], [u8; 8], [u8; 24])>, #[serde(default, with = "serde_bytes")]
        pair_osc_secret: &'a Option<Vec<u8>>, active_bridges: &'a Vec<String>, is_reply: bool,
        #[serde(default, skip_serializing_if = "str::is_empty")] display_name: &'a str, }, WantManifest { root_id: &'a [u8; 32],
        expected_epoch: u64, expected_digest: &'a [u8; 32], }, SpacetimeSyncFrame { sender_peer_id: &'a [u8; 32],
        profile_revision: u64, backup_revision: u64, hlc_physical_ms: u64, hlc_logical: u32, radar_tx_ms: u64,
        radar_echo_peer_tx_ms: u64, radar_echo_hold_ms: u64, start_symbol: u32, rateless_cells: &'a Vec<(i32, [u8; 32], u64)>, },
    RatelessDemandFrame { sender_peer_id: &'a [u8; 32], wanted_digests: &'a Vec<[u8; 32]>,
        extend_from_symbol: &'a Option<(u32, u16)>, }, SpacetimeCapsuleFrame(&'a mycelium_data::SpacetimeCapsule),
    SelfScopePeelFrame { recovery_scope_id: &'a [u8; 32], requester_peer_id: &'a [u8; 32], requester_ticket_uri: &'a str, },
    BgpRouteAnnounceFrame { #[serde(default)] reachable_blinded_tags: &'a Vec<[u8; 32]>, #[serde(default)] as_path_len: u8,
        #[serde(default)] med_rtt_ms: u32, #[serde(default, skip_serializing_if = "Vec::is_empty")]
        multi_hop_routes: &'a Vec<BgpTagRouteWire>, }, ApkChunkRequestFrame { version_code: u64, apk_bao_root: &'a [u8; 32],
        chunk_group_index: u64, }, ApkChunkResponseFrame { version_code: u64, apk_bao_root: &'a [u8; 32], chunk_group_index: u64,
        #[serde(with = "serde_bytes")] bao_slice: &'a [u8], }, DhtFindNode { target: &'a [u8; 32], }, DhtNodesReply {
        target: &'a [u8; 32], closest: &'a Vec<WireDhtContact>, }, DhtStoreAuthor { key: &'a [u8; 32],
        record: &'a SignedDhtAuthorRecord, }, DhtGetAuthor { key: &'a [u8; 32], }, DhtAuthorReply { key: &'a [u8; 32],
        record: &'a Option<Box<SignedDhtAuthorRecord>>, closest: &'a Vec<WireDhtContact>, }, } #[derive(Deserialize)]
#[allow(clippy::large_enum_variant)] enum KnownMeshSyncFrameOwned { PrincipalHello { root_id: [u8; 32], manifest_epoch: u64,
        manifest_digest: [u8; 32], inline_manifest: Option<SignedDeviceManifest>, active_friend_roots: Vec<[u8; 32]>,
        scope_preimage_anchors: Vec<([u8; 32], [u8; 8], [u8; 24])>, #[serde(default, with = "serde_bytes")]
        pair_osc_secret: Option<Vec<u8>>, active_bridges: Vec<String>, is_reply: bool, #[serde(default)] display_name: String, },
    WantManifest { root_id: [u8; 32], expected_epoch: u64, expected_digest: [u8; 32], }, SpacetimeSyncFrame {
        sender_peer_id: [u8; 32], profile_revision: u64, backup_revision: u64, hlc_physical_ms: u64, hlc_logical: u32,
        radar_tx_ms: u64, radar_echo_peer_tx_ms: u64, radar_echo_hold_ms: u64, start_symbol: u32,
        rateless_cells: Vec<(i32, [u8; 32], u64)>, }, RatelessDemandFrame { sender_peer_id: [u8; 32], wanted_digests: Vec<[u8; 32]>,
        extend_from_symbol: Option<(u32, u16)>, }, SpacetimeCapsuleFrame(Box<mycelium_data::SpacetimeCapsule>), SelfScopePeelFrame {
        recovery_scope_id: [u8; 32], requester_peer_id: [u8; 32], requester_ticket_uri: String, }, BgpRouteAnnounceFrame {
        #[serde(default)] reachable_blinded_tags: Vec<[u8; 32]>, #[serde(default)] as_path_len: u8, #[serde(default)]
        med_rtt_ms: u32, #[serde(default)] multi_hop_routes: Vec<BgpTagRouteWire>, }, ApkChunkRequestFrame { version_code: u64,
        apk_bao_root: [u8; 32], chunk_group_index: u64, }, ApkChunkResponseFrame { version_code: u64, apk_bao_root: [u8; 32],
        chunk_group_index: u64, #[serde(with = "serde_bytes")] bao_slice: Vec<u8>, }, DhtFindNode { target: [u8; 32], },
    DhtNodesReply { target: [u8; 32], closest: Vec<WireDhtContact>, }, DhtStoreAuthor { key: [u8; 32],
        record: Box<SignedDhtAuthorRecord>, }, DhtGetAuthor { key: [u8; 32], }, DhtAuthorReply { key: [u8; 32],
        record: Option<Box<SignedDhtAuthorRecord>>, closest: Vec<WireDhtContact>, }, }
impl From<KnownMeshSyncFrameOwned> for MeshSyncFrame { fn from(k: KnownMeshSyncFrameOwned) -> Self { match k {
            KnownMeshSyncFrameOwned::PrincipalHello { root_id, manifest_epoch, manifest_digest, inline_manifest,
                active_friend_roots, scope_preimage_anchors, pair_osc_secret, active_bridges, is_reply, display_name,
            } => Self::PrincipalHello { root_id, manifest_epoch, manifest_digest, inline_manifest, active_friend_roots,
                scope_preimage_anchors, pair_osc_secret, active_bridges, is_reply, display_name, },
            KnownMeshSyncFrameOwned::WantManifest { root_id, expected_epoch, expected_digest } => {
                Self::WantManifest { root_id, expected_epoch, expected_digest } } KnownMeshSyncFrameOwned::SpacetimeSyncFrame {
                sender_peer_id, profile_revision, backup_revision, hlc_physical_ms, hlc_logical, radar_tx_ms, radar_echo_peer_tx_ms,
                radar_echo_hold_ms, start_symbol, rateless_cells, } => Self::SpacetimeSyncFrame { sender_peer_id, profile_revision,
                backup_revision, hlc_physical_ms, hlc_logical, radar_tx_ms, radar_echo_peer_tx_ms, radar_echo_hold_ms, start_symbol,
                rateless_cells, },
            KnownMeshSyncFrameOwned::RatelessDemandFrame { sender_peer_id, wanted_digests, extend_from_symbol } => {
                Self::RatelessDemandFrame { sender_peer_id, wanted_digests, extend_from_symbol } }
            KnownMeshSyncFrameOwned::SpacetimeCapsuleFrame(cap) => Self::SpacetimeCapsuleFrame(cap),
            KnownMeshSyncFrameOwned::SelfScopePeelFrame { recovery_scope_id, requester_peer_id, requester_ticket_uri } => {
                Self::SelfScopePeelFrame { recovery_scope_id, requester_peer_id, requester_ticket_uri } }
            KnownMeshSyncFrameOwned::BgpRouteAnnounceFrame { reachable_blinded_tags, as_path_len, med_rtt_ms, multi_hop_routes } => {
                Self::BgpRouteAnnounceFrame { reachable_blinded_tags, as_path_len, med_rtt_ms, multi_hop_routes } }
            KnownMeshSyncFrameOwned::ApkChunkRequestFrame { version_code, apk_bao_root, chunk_group_index } => {
                Self::ApkChunkRequestFrame { version_code, apk_bao_root, chunk_group_index } }
            KnownMeshSyncFrameOwned::ApkChunkResponseFrame { version_code, apk_bao_root, chunk_group_index, bao_slice } => {
                Self::ApkChunkResponseFrame { version_code, apk_bao_root, chunk_group_index, bao_slice } }
            KnownMeshSyncFrameOwned::DhtFindNode { target } => Self::DhtFindNode { target },
            KnownMeshSyncFrameOwned::DhtNodesReply { target, closest } => Self::DhtNodesReply { target, closest },
            KnownMeshSyncFrameOwned::DhtStoreAuthor { key, record } => Self::DhtStoreAuthor { key, record },
            KnownMeshSyncFrameOwned::DhtGetAuthor { key } => Self::DhtGetAuthor { key },
            KnownMeshSyncFrameOwned::DhtAuthorReply { key, record, closest } => Self::DhtAuthorReply { key, record, closest }, } } }
impl Serialize for MeshSyncFrame { fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let borrowed = match self { Self::PrincipalHello { root_id, manifest_epoch, manifest_digest, inline_manifest,
                active_friend_roots, scope_preimage_anchors, pair_osc_secret, active_bridges, is_reply, display_name,
            } => KnownMeshSyncFrameRef::PrincipalHello { root_id, manifest_epoch: *manifest_epoch, manifest_digest, inline_manifest,
                active_friend_roots, scope_preimage_anchors, pair_osc_secret, active_bridges, is_reply: *is_reply, display_name, },
            Self::WantManifest { root_id, expected_epoch, expected_digest } => {
                KnownMeshSyncFrameRef::WantManifest { root_id, expected_epoch: *expected_epoch, expected_digest } }
            Self::SpacetimeSyncFrame { sender_peer_id, profile_revision, backup_revision, hlc_physical_ms, hlc_logical, radar_tx_ms,
                radar_echo_peer_tx_ms, radar_echo_hold_ms, start_symbol, rateless_cells,
            } => KnownMeshSyncFrameRef::SpacetimeSyncFrame { sender_peer_id, profile_revision: *profile_revision,
                backup_revision: *backup_revision, hlc_physical_ms: *hlc_physical_ms, hlc_logical: *hlc_logical,
                radar_tx_ms: *radar_tx_ms, radar_echo_peer_tx_ms: *radar_echo_peer_tx_ms, radar_echo_hold_ms: *radar_echo_hold_ms,
                start_symbol: *start_symbol, rateless_cells, },
            Self::RatelessDemandFrame { sender_peer_id, wanted_digests, extend_from_symbol } => {
                KnownMeshSyncFrameRef::RatelessDemandFrame { sender_peer_id, wanted_digests, extend_from_symbol } }
            Self::SpacetimeCapsuleFrame(cap) => KnownMeshSyncFrameRef::SpacetimeCapsuleFrame(cap),
            Self::SelfScopePeelFrame { recovery_scope_id, requester_peer_id, requester_ticket_uri } => {
                KnownMeshSyncFrameRef::SelfScopePeelFrame { recovery_scope_id, requester_peer_id, requester_ticket_uri } }
            Self::BgpRouteAnnounceFrame { reachable_blinded_tags, as_path_len, med_rtt_ms, multi_hop_routes } => {
                KnownMeshSyncFrameRef::BgpRouteAnnounceFrame { reachable_blinded_tags, as_path_len: *as_path_len,
                    med_rtt_ms: *med_rtt_ms, multi_hop_routes, } }
            Self::ApkChunkRequestFrame { version_code, apk_bao_root, chunk_group_index } => KnownMeshSyncFrameRef::ApkChunkRequestFrame {
                version_code: *version_code, apk_bao_root, chunk_group_index: *chunk_group_index, },
            Self::ApkChunkResponseFrame { version_code, apk_bao_root, chunk_group_index, bao_slice } => {
                KnownMeshSyncFrameRef::ApkChunkResponseFrame { version_code: *version_code, apk_bao_root,
                    chunk_group_index: *chunk_group_index, bao_slice, } }
            Self::DhtFindNode { target } => KnownMeshSyncFrameRef::DhtFindNode { target },
            Self::DhtNodesReply { target, closest } => KnownMeshSyncFrameRef::DhtNodesReply { target, closest },
            Self::DhtStoreAuthor { key, record } => KnownMeshSyncFrameRef::DhtStoreAuthor { key, record },
            Self::DhtGetAuthor { key } => KnownMeshSyncFrameRef::DhtGetAuthor { key },
            Self::DhtAuthorReply { key, record, closest } => KnownMeshSyncFrameRef::DhtAuthorReply { key, record, closest },
            Self::Unknown { raw_cbor } => {
                let val: ciborium::Value = ciborium::from_reader(raw_cbor.as_slice()).map_err(serde::ser::Error::custom)?;
                return val.serialize(serializer); } }; borrowed.serialize(serializer) } }
impl<'de> Deserialize<'de> for MeshSyncFrame { fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?; match val.deserialized::<KnownMeshSyncFrameOwned>() {
            Ok(known) => Ok(Self::from(known)), Err(_) => { let mut raw_cbor = Vec::new();
                ciborium::into_writer(&val, &mut raw_cbor).map_err(serde::de::Error::custom)?; Ok(Self::Unknown { raw_cbor }) } } }
}
/// Inbound events emitted by `LiveMeshEngine` to the fabric sync processor.
#[derive(Debug)] pub enum InboundMeshEvent { PeerConnected { peer_id: [u8; 32], handle: String, display_name: String,
        sig_vk: Vec<u8>, udp_addr: String, initiated_locally: bool, soft_bridge: bool, }, PeerDisconnected { peer_id: [u8; 32], },
    FriendPresenceReconnected { peer_id: [u8; 32], probe_addr: SocketAddr, }, SyncFrame { from_peer_id: [u8; 32],
        frame: Box<MeshSyncFrame>, }, } const fn default_wave_energy_q16() -> u32 { INITIAL_WAVE_ENERGY_Q16 }
/// Metadata-Blinded Zero-Knowledge Multi-Hop Social Relay packet (`WIRE_SOCIAL_RELAY = 0x06`).
#[derive(Clone, Debug, Serialize, Deserialize)] pub struct SocialRelayPacket { #[serde(with = "serde_fixed_bytes")]
    pub packet_id: [u8; 16], #[serde(with = "serde_fixed_bytes")] pub blinded_target_tag: [u8; 32],
    #[serde(with = "serde_fixed_bytes")] pub ephem_return_token: [u8; 16], pub ttl: u8,
    #[serde(default = "default_wave_energy_q16")] pub wave_energy_q16: u32, pub frag_idx: u16, pub frag_total: u16,
    #[serde(with = "serde_bytes")] pub inner_slice: Vec<u8>, } #[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct DhtRpcWireChunk { pub rpc_id: u64, pub chunk_idx: u16, pub total_chunks: u16, #[serde(with = "serde_bytes")]
    pub data: Vec<u8>, } #[derive(Clone, Debug, Serialize, Deserialize)] pub(crate) enum DiscoveryWireMsg { FriendPresenceBeacon {
        beacon_nonce: [u8; 16], friend_tags: Vec<[u8; 8]>, #[serde(default, skip_serializing_if = "Option::is_none")]
        advertised_addr: Option<String>, }, RendezvousRegister { blinded_target_tag: [u8; 32], timestamp_s: u64, reflect_req: bool,
        #[serde(default, with = "serde_fixed_bytes")] auth_digest: [u8; 32],
        #[serde(default, with = "serde_fixed_bytes")] slot_vk: [u8; 32], #[serde(default, with = "serde_fixed_bytes")]
        sig_r: [u8; 32], #[serde(default, with = "serde_fixed_bytes")] sig_s: [u8; 32], }, PeerStunPong { observed_addr: String, },
    HolePunchPing { punch_nonce: [u8; 16], }, HolePunchPong { punch_nonce: [u8; 16],
        #[serde(default, skip_serializing_if = "Option::is_none")] observed_addr: Option<String>,
        #[serde(default, with = "serde_fixed_bytes")] responder_proof: [u8; 16], }, UnsolicitedReachabilityProbe {
        probe_nonce: [u8; 16], }, UnsolicitedReachabilityPong { probe_nonce: [u8; 16],
        #[serde(default, skip_serializing_if = "Option::is_none")] observed_addr: Option<String>,
        #[serde(default, with = "serde_fixed_bytes")] responder_proof: [u8; 16], }, BlindTransitBeacon { peer_id: [u8; 32],
        custody_beacon: L2CustodyBeacon64, advertised_port: u16, }, } #[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum SyncArqMsg { SyncAck { session_id: u64, transfer_id: u64, }, SyncNack { session_id: u64, transfer_id: u64,
        missing_indices: Vec<u16>, }, Ping { session_id: u64, seq: u64, }, Pong { session_id: u64, seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")] observed_addr: Option<String>, }, }
#[derive(Clone, Debug, Serialize, Deserialize)] pub(crate) struct ChunkedSyncPacket { pub transfer_id: u64, pub chunk_idx: u16,
    pub total_chunks: u16, pub total_len: u32, #[serde(with = "serde_bytes")] pub blake3_digest: Vec<u8>,
    #[serde(with = "serde_bytes")] pub slice: Vec<u8>, } pub(crate) struct ChunkCollector { pub total_chunks: u16,
    pub chunks: Vec<Option<Vec<u8>>>, pub received: u16, } impl ChunkCollector { pub fn new(total_chunks: u16) -> Self {
        Self { total_chunks, chunks: vec![None; usize::from(total_chunks)], received: 0 } }
    pub fn insert(&mut self, idx: u16, data: Vec<u8>) -> Option<Vec<u8>> { let i = usize::from(idx); if i >= self.chunks.len() {
            return None; }
        if self.chunks[i].is_none() { self.chunks[i] = Some(data); self.received += 1; }
        if self.received == self.total_chunks { let mut full = Vec::new(); for part in self.chunks.iter().flatten() {
                full.extend_from_slice(part); } Some(full) } else { None } } } pub(crate) struct SyncTransferCollector {
    pub total_chunks: u16, pub total_len: usize, pub blake3_digest: [u8; 32], pub chunks: Vec<Option<Vec<u8>>>, pub received: u16,
    pub lowest_missing_idx: usize, pub last_progress: Instant, pub last_nack_sent: Option<Instant>, pub nack_attempts: u8, }
impl SyncTransferCollector { pub fn new(total_chunks: u16, total_len: usize, blake3_digest: [u8; 32]) -> Self { Self { total_chunks,
            total_len, blake3_digest, chunks: vec![None; usize::from(total_chunks)], received: 0, lowest_missing_idx: 0,
            last_progress: Instant::now(), last_nack_sent: None, nack_attempts: 0, } }
    pub fn insert(&mut self, idx: u16, data: Vec<u8>) -> Result<Option<Vec<u8>>, UiError> { let i = usize::from(idx);
        if i >= self.chunks.len() { return Err(UiError::LiveMesh("sync chunk index out of range".into())); }
        if self.chunks[i].is_none() { self.chunks[i] = Some(data); self.received += 1; self.last_progress = Instant::now();
            if i == self.lowest_missing_idx { self.nack_attempts = 0;
                while self.lowest_missing_idx < self.chunks.len() && self.chunks[self.lowest_missing_idx].is_some() {
                    self.lowest_missing_idx += 1; } } }
        if self.received == self.total_chunks { let mut full = Vec::with_capacity(self.total_len);
            for part in self.chunks.iter().flatten() { full.extend_from_slice(part); }
            if full.len() != self.total_len { return Err(UiError::LiveMesh("sync transfer length mismatch".into())); }
            let actual = *blake3::hash(&full).as_bytes(); if !bool::from(actual.ct_eq(&self.blake3_digest)) {
                return Err(UiError::LiveMesh("sync transfer BLAKE3 digest mismatch".into())); } Ok(Some(full)) } else { Ok(None) } }
    pub fn missing_indices(&self, limit: usize) -> Vec<u16> {
        self.chunks.iter().enumerate().filter_map(|(idx, slot)| slot.is_none().then_some(idx as u16)).take(limit).collect() } }
pub(crate) struct CachedOutboundTransfer { pub transfer_id: u64, pub chunk_cbors: Vec<Vec<u8>>, pub next_unsent_chunk: usize,
    pub last_tx: Instant, pub sent_via_relay: bool, pub tx_attempts: u8, } #[derive(Clone, Debug)] pub(crate) struct PendingWireFrame {
    pub frame_uid: u64, pub compressed_payload: Arc<Vec<u8>>, pub queued_at: Instant, pub last_tx_at: Option<Instant>,
    pub active_session_gen: u64, pub active_transfer_id: u64, pub tx_attempts: u8, pub via_relay_sent: bool,
    pub drop_on_disconnect: bool, pub proximity_only: bool, } #[derive(Clone, Copy, Debug)] pub(crate) struct RendezvousEntry {
    pub addr: SocketAddr, pub updated_at: Instant, pub is_direct_registration: bool, pub slot_vk: [u8; 32],
    pub last_timestamp_s: u64, } #[derive(Clone, Copy, Debug)] pub(crate) struct RelayedHopCtx { pub via_addr: SocketAddr,
    pub reply_blinded_tag: [u8; 32], pub local_ephem_return_token: [u8; 16], }
pub(crate) type PermittedDatagram = (SocketAddr, Vec<u8>, VerifiedEmitPermit);
#[derive(Debug)]
pub(crate) struct DcutrProbeTrigger {
    pub target_addr: SocketAddr,
    pub probe_nonce: [u8; 16],
    pub delay_ms: u64,
    pub permit: VerifiedEmitPermit,
}
/// Active Post-Quantum Stealth Envelope session state for a connected peer.
pub struct PeerSession {
    pub(crate) session_gen: u64,
    pub(crate) next_transfer_id: u64,
    pub(crate) next_ping_seq: u64,
    pub(crate) srtt_ms: u64,
    pub(crate) rttvar_ms: u64,
    pub(crate) pto_ms: u64,
    pub(crate) cwnd_chunks: usize,
    pub(crate) ssthresh_chunks: usize,
    pub(crate) max_cwnd_chunks: usize,
    pub(crate) keepalive_secs: u64,
    pub(crate) direct_path_state: DirectPathState,
    pub(crate) probe_state: ProbeState,
    pub(crate) lifecycle: SessionLifecycle,
    pub(crate) role: SessionRole,
    pub(crate) last_ping_sent: Option<(u64, Instant, bool)>,
    pub(crate) peer_id: [u8; 32],
    pub(crate) handle: String,
    pub(crate) display_name: String,
    pub(crate) sig_vk: Vec<u8>,
    pub(crate) addr: SocketAddr,
    pub(crate) relay_via: Option<SocketAddr>,
    pub(crate) relay_blinded_target: [u8; 32],
    pub(crate) local_ephem_return_token: [u8; 16],
    pub(crate) initiated_locally: bool,
    pub(crate) unsolicited_inbound_verified: bool,
    pub(crate) availability_ewma_q16: u32,
    pub(crate) connected_since: Instant,
    pub(crate) diurnal_override_q16: Option<u32>,
    pub(crate) last_direct_probe_at: Option<Instant>,
    pub(crate) expected_probe_nonce: Option<([u8; 16], SocketAddr, Instant)>,
    pub(crate) recent_probe_nonces: VecDeque<([u8; 16], SocketAddr, Instant)>,
    pub(crate) keys: TransportSessionKeys,
    pub(crate) rx_replay: ReplayWindow65536,
    pub(crate) rx_packets: u64,
    pub(crate) tx_counter: u64,
    pub(crate) last_rx_instant: Instant,
    pub(crate) last_ip_rx_instant: Option<Instant>,
    pub(crate) last_direct_ip_rx_instant: Option<Instant>,
    pub(crate) last_direct_outbound_ok_instant: Option<Instant>,
    pub(crate) last_relayed_rx_instant: Option<Instant>,
    pub(crate) last_outbound_acked_instant: Instant,
    pub(crate) ble_fallback_addr: Option<SocketAddr>,
    pub(crate) ip_fallback_addr: Option<SocketAddr>,
    pub(crate) last_delivery_failed: bool,
    pub(crate) inbound_transfers: HashMap<u64, SyncTransferCollector>,
    pub(crate) completed_inbound_transfers: VecDeque<u64>,
    pub(crate) outbound_transfers: VecDeque<CachedOutboundTransfer>,
    pub adjacency_tier: mycelium_bgp::AdjacencyTier,
    pub last_app_traffic_instant: Instant,
    pub(crate) remote_static_kem_ek: Vec<u8>,
}
impl PeerSession {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer_id: [u8; 32], handle: String, sig_vk: Vec<u8>, addr: SocketAddr, relay_via: Option<SocketAddr>,
        relay_blinded_target: [u8; 32], local_ephem_return_token: [u8; 16], direct_verified: bool, initiated_locally: bool,
        _should_probe_unsolicited: bool, keys: TransportSessionKeys, is_ble: bool, direct_ip_rx: bool, relayed: bool,
        adjacency_tier: mycelium_bgp::AdjacencyTier, now: Instant,
    ) -> Self {
        let eff_relayed = relayed && !direct_verified && !is_ble;
        let medium = classify_socket_link_medium(addr, eff_relayed, false);
        let prof = BearerProfile::for_medium(medium, eff_relayed);
        let direct_path_state = if (direct_verified || direct_ip_rx) && !is_ble {
            DirectPathState::OptimisticDirect { first_opened_at: now }
        } else {
            DirectPathState::Relayed { parked_cold: false }
        };
        Self {
            session_gen: SESSION_GEN_SEQ.fetch_add(1, Ordering::Relaxed),
            next_transfer_id: 1,
            next_ping_seq: 1,
            srtt_ms: 0,
            rttvar_ms: 0,
            pto_ms: prof.initial_pto_ms,
            cwnd_chunks: prof.initial_cwnd_chunks,
            ssthresh_chunks: prof.max_cwnd_chunks,
            max_cwnd_chunks: prof.max_cwnd_chunks,
            keepalive_secs: prof.keepalive_secs,
            direct_path_state,
            probe_state: ProbeState::Idle,
            lifecycle: SessionLifecycle::Open,
            role: SessionRole::SocialPeer,
            last_ping_sent: None,
            peer_id,
            handle,
            display_name: String::new(),
            sig_vk,
            addr,
            relay_via,
            relay_blinded_target,
            local_ephem_return_token,
            initiated_locally,
            unsolicited_inbound_verified: false,
            availability_ewma_q16: 49_152,
            connected_since: now,
            diurnal_override_q16: None,
            last_direct_probe_at: None,
            expected_probe_nonce: None,
            recent_probe_nonces: VecDeque::new(),
            keys,
            rx_replay: ReplayWindow65536::new(),
            rx_packets: 0,
            tx_counter: 0,
            last_rx_instant: now,
            last_ip_rx_instant: (!is_ble).then_some(now),
            last_direct_ip_rx_instant: (!is_ble && direct_ip_rx).then_some(now),
            last_direct_outbound_ok_instant: (direct_verified && !is_ble).then_some(now),
            last_relayed_rx_instant: relayed.then_some(now),
            last_outbound_acked_instant: now,
            ble_fallback_addr: is_ble.then_some(addr),
            ip_fallback_addr: (!is_ble && !is_dummy_or_unusable_direct_addr(&addr)).then_some(addr),
            last_delivery_failed: false,
            inbound_transfers: HashMap::new(),
            completed_inbound_transfers: VecDeque::new(),
            outbound_transfers: VecDeque::new(),
            adjacency_tier,
            last_app_traffic_instant: now,
            remote_static_kem_ek: Vec::new(),
        }
    }
    #[inline]
    #[must_use]
    pub(crate) const fn is_direct_verified(&self) -> bool {
        self.direct_path_state.is_direct_verified()
    }
    #[inline]
    #[must_use]
    pub(crate) const fn is_parked_cold(&self) -> bool {
        self.direct_path_state.is_parked_cold()
    }
    #[inline]
    #[must_use]
    pub(crate) const fn is_dcutr_active(&self) -> bool {
        matches!(self.probe_state, ProbeState::Dcutr { .. })
    }
    pub(crate) fn park_cold(&mut self) {
        self.direct_path_state = DirectPathState::Relayed { parked_cold: true };
        self.probe_state = ProbeState::Idle;
        self.expected_probe_nonce = None;
        self.recent_probe_nonces.clear();
    }
    pub(crate) fn unpark_cold(&mut self) {
        if matches!(self.direct_path_state, DirectPathState::Relayed { parked_cold: true }) {
            self.direct_path_state = DirectPathState::Relayed { parked_cold: false };
        }
    }
    pub(crate) fn downgrade_to_relayed(&mut self, parked_cold: bool) {
        self.direct_path_state = DirectPathState::Relayed { parked_cold };
    }
    pub(crate) fn enter_optimistic_direct(&mut self, now: Instant) {
        match self.direct_path_state {
            DirectPathState::VerifiedDirect | DirectPathState::OptimisticDirect { .. } => {}
            DirectPathState::Relayed { .. } => {
                self.direct_path_state = DirectPathState::OptimisticDirect { first_opened_at: now };
            }
        }
    }
    pub(crate) fn alloc_transfer_id(&mut self) -> u64 {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        id
    }
    pub(crate) fn alloc_ping_seq(&mut self) -> u64 {
        let seq = self.next_ping_seq;
        self.next_ping_seq = self.next_ping_seq.wrapping_add(1).max(1);
        seq
    }
    pub(crate) fn record_rtt_sample_ms(&mut self, sample_ms: u64) {
        let (srtt, rttvar, pto) = update_jacobson_karels_rtt(self.srtt_ms, self.rttvar_ms, sample_ms);
        self.srtt_ms = srtt;
        self.rttvar_ms = rttvar;
        self.pto_ms = pto;
    }
    pub(crate) fn promote_to_verified_direct(&mut self, grant: VerifiedDirectPromotionGrant) -> bool {
        if !grant.consume_for_peer(&self.peer_id) || is_dummy_or_unusable_direct_addr(&self.addr) {
            return false;
        }
        self.direct_path_state = DirectPathState::VerifiedDirect;
        if self.is_dcutr_active() {
            self.probe_state = ProbeState::Idle;
        }
        let medium = classify_socket_link_medium(self.addr, false, false);
        let prof = BearerProfile::for_medium(medium, false);
        self.max_cwnd_chunks = prof.max_cwnd_chunks;
        self.keepalive_secs = prof.keepalive_secs;
        if self.cwnd_chunks < prof.initial_cwnd_chunks {
            self.cwnd_chunks = prof.initial_cwnd_chunks;
        }
        true
    }
    pub(crate) fn on_arq_ack(&mut self, acked_chunks: usize) {
        let (cwnd, ssthresh) =
            aimd_cwnd_step_kernel(self.cwnd_chunks, self.ssthresh_chunks, self.max_cwnd_chunks, acked_chunks.max(1), false);
        self.cwnd_chunks = cwnd;
        self.ssthresh_chunks = ssthresh;
    }
    pub(crate) fn on_arq_loss(&mut self) {
        let (cwnd, ssthresh) = aimd_cwnd_step_kernel(self.cwnd_chunks, self.ssthresh_chunks, self.max_cwnd_chunks, 0, true);
        self.cwnd_chunks = cwnd;
        self.ssthresh_chunks = ssthresh;
    }
    pub(crate) fn record_probe_nonce(&mut self, nonce: [u8; 16], dst: SocketAddr, now: Instant) {
        self.expected_probe_nonce = Some((nonce, dst, now));
        if self.recent_probe_nonces.len() >= 4 {
            self.recent_probe_nonces.pop_front();
        }
        self.recent_probe_nonces.push_back((nonce, dst, now));
    }
    pub(crate) fn clear_probe_nonces(&mut self) {
        self.expected_probe_nonce = None;
        self.recent_probe_nonces.clear();
    }
    pub(crate) fn reset_direct_probe_state(&mut self) {
        self.direct_path_state = DirectPathState::Relayed { parked_cold: false };
        self.probe_state = ProbeState::Idle;
        self.unsolicited_inbound_verified = false;
        self.last_direct_probe_at = None;
        self.last_direct_outbound_ok_instant = None;
        self.last_ping_sent = None;
        for t in &mut self.outbound_transfers {
            t.sent_via_relay = true;
        }
        self.clear_probe_nonces();
    }
    pub(crate) fn reset_direct_probe_state_for_roam(&mut self, same_host_ip: bool) {
        let prev_optimistic = match self.direct_path_state {
            DirectPathState::OptimisticDirect { first_opened_at } => Some(first_opened_at),
            DirectPathState::Relayed { .. } | DirectPathState::VerifiedDirect => None,
        };
        if same_host_ip {
            let saved = std::mem::take(&mut self.recent_probe_nonces);
            self.reset_direct_probe_state();
            self.recent_probe_nonces = saved;
        } else {
            self.reset_direct_probe_state();
        }
        if let Some(first_opened_at) = prev_optimistic {
            self.direct_path_state = DirectPathState::OptimisticDirect { first_opened_at };
        }
    }
}
/// Sharded time-bounded replay filter (`64 × 256 = 16,384` slots) backed by
/// [`relay_auth_monotone_replay_admit_kernel`] without cross-client clock-floor poisoning.
struct TimeBoundedReplayFilter {
    shards: Vec<StdMutex<FifoMap<[u8; 24], u64>>>,
}
impl TimeBoundedReplayFilter {
    fn new(total_cap: usize) -> Self {
        let per_shard = total_cap.div_ceil(MAX_RELAY_AUTH_REPLAY_SHARDS).max(1);
        let shards = (0..MAX_RELAY_AUTH_REPLAY_SHARDS)
            .map(|_| StdMutex::new(FifoMap::new(per_shard)))
            .collect();
        Self { shards }
    }
    #[inline]
    fn shard_idx(token: &[u8; 24]) -> usize {
        (usize::from(token[0]) ^ usize::from(token[8]).rotate_left(2) ^ usize::from(token[16]).rotate_left(4))
            & (MAX_RELAY_AUTH_REPLAY_SHARDS - 1)
    }
    fn check_and_record_admissible(&self, now_s: u64, pkt_ts_s: u64, token: &[u8; 24]) -> (bool, bool) {
        let Ok(mut shard) = self.shards[Self::shard_idx(token)].lock() else {
            return (false, true);
        };
        let already_seen = shard.contains_key(token);
        let admissible =
            admit_timed_window_and_slot_pin_fsm(now_s, pkt_ts_s, RELAY_AUTH_MAX_SKEW_SECS, 0, already_seen, false, true);
        if admissible {
            if shard.len() >= shard.capacity_limit() {
                shard.retain(|_, ts| now_s.abs_diff(*ts) <= RELAY_AUTH_MAX_SKEW_SECS);
            }
            shard.insert(*token, pkt_ts_s);
        }
        (admissible, already_seen)
    }
}
/// Zero-PII, lock-free per-instance blind Home Relay telemetry counters (`O(1)` atomic reads,
/// strictly bounded cardinality, zero IP addresses, zero `PeerId`s, zero blinded tag hex labels).
#[derive(Debug, Default)]
pub struct RelayTelemetry {
    pub udp_rx_packets_total: AtomicU64,
    pub udp_rx_bytes_total: AtomicU64,
    pub udp_rx_errors_total: AtomicU64,
    pub udp_tx_packets_total: AtomicU64,
    pub udp_tx_bytes_total: AtomicU64,
    pub udp_tx_errors_total: AtomicU64,
    pub udp_authenticated_packets_total: AtomicU64,
    pub auth_drops_replay: AtomicU64,
    pub auth_drops_missing_auth_envelope: AtomicU64,
    pub auth_drops_mac_mismatch: AtomicU64,
    pub auth_drops_clock_skew: AtomicU64,
    pub auth_drops_inner_frame_invalid: AtomicU64,
    pub auth_drops_nested_relay_auth: AtomicU64,
    pub auth_drops_malformed: AtomicU64,
    pub social_packets_forwarded: AtomicU64,
    pub social_packets_absorbed_no_route: AtomicU64,
    pub social_packets_absorbed_rate_or_ttl: AtomicU64,
    pub social_packets_delivered_local: AtomicU64,
    pub social_packets_dropped_invalid: AtomicU64,
    pub rendezvous_registrations_admitted: AtomicU64,
    pub rendezvous_registrations_rejected: AtomicU64,
    pub stun_pongs_total: AtomicU64,
    pub active_rendezvous_tags: AtomicU64,
}

impl RelayTelemetry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn record_udp_rx(&self, bytes: u64) {
        self.udp_rx_packets_total.fetch_add(1, Ordering::Relaxed);
        self.udp_rx_bytes_total.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_udp_rx_error(&self) {
        self.udp_rx_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_udp_tx(&self, bytes: u64) {
        self.udp_tx_packets_total.fetch_add(1, Ordering::Relaxed);
        self.udp_tx_bytes_total.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_udp_tx_error(&self) {
        self.udp_tx_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_udp_authenticated(&self) {
        self.udp_authenticated_packets_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_auth_drop(&self, reason: &str) {
        let counter = match reason {
            "replay" => &self.auth_drops_replay,
            "missing_auth_envelope" => &self.auth_drops_missing_auth_envelope,
            "mac_mismatch" => &self.auth_drops_mac_mismatch,
            "clock_skew" => &self.auth_drops_clock_skew,
            "inner_frame_invalid" => &self.auth_drops_inner_frame_invalid,
            "nested_relay_auth" => &self.auth_drops_nested_relay_auth,
            _ => &self.auth_drops_malformed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_social_forwarded(&self) {
        self.social_packets_forwarded.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_social_absorbed_no_route(&self) {
        self.social_packets_absorbed_no_route.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_social_absorbed_rate_or_ttl(&self) {
        self.social_packets_absorbed_rate_or_ttl.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_social_delivered_local(&self) {
        self.social_packets_delivered_local.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_social_dropped_invalid(&self) {
        self.social_packets_dropped_invalid.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_rendezvous_admitted(&self) {
        self.rendezvous_registrations_admitted.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_rendezvous_rejected(&self) {
        self.rendezvous_registrations_rejected.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_stun_pong(&self) {
        self.stun_pongs_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn set_active_rendezvous_tags(&self, active: u64) {
        self.active_rendezvous_tags.store(active, Ordering::Relaxed);
    }

    /// Render zero-PII Prometheus text exposition format (`text/plain; version=0.0.4`).
    #[must_use]
    pub fn render_prometheus_metrics(
        &self,
        stealth_hmac_enabled: bool,
        udp_ready: bool,
        uptime_secs: u64,
    ) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(2_560);
        let ready_v = u8::from(udp_ready);
        let hmac_v = u8::from(stealth_hmac_enabled);
        let _ = writeln!(
            out,
            "# HELP mycelium_relay_udp_socket_ready Whether the blind Home Relay UDP socket is bound to a non-zero port.\n\
             # TYPE mycelium_relay_udp_socket_ready gauge\n\
             mycelium_relay_udp_socket_ready {ready_v}\n\
             # HELP mycelium_relay_stealth_hmac_enabled Whether SIP022 outer relay HMAC authentication is enforced.\n\
             # TYPE mycelium_relay_stealth_hmac_enabled gauge\n\
             mycelium_relay_stealth_hmac_enabled {hmac_v}\n\
             # HELP mycelium_relay_uptime_seconds Seconds since the blind Home Relay process started.\n\
             # TYPE mycelium_relay_uptime_seconds gauge\n\
             mycelium_relay_uptime_seconds {uptime_secs}\n\
             # HELP mycelium_relay_active_rendezvous_tags Current number of active blinded rendezvous route tags.\n\
             # TYPE mycelium_relay_active_rendezvous_tags gauge\n\
             mycelium_relay_active_rendezvous_tags {}\n\
             # HELP mycelium_relay_udp_rx_packets_total Total outer UDP datagrams received by the relay socket pool.\n\
             # TYPE mycelium_relay_udp_rx_packets_total counter\n\
             mycelium_relay_udp_rx_packets_total {}\n\
             # HELP mycelium_relay_udp_rx_bytes_total Total outer UDP bytes received by the relay socket pool.\n\
             # TYPE mycelium_relay_udp_rx_bytes_total counter\n\
             mycelium_relay_udp_rx_bytes_total {}\n\
             # HELP mycelium_relay_udp_rx_errors_total Total UDP socket recv_from errors observed.\n\
             # TYPE mycelium_relay_udp_rx_errors_total counter\n\
             mycelium_relay_udp_rx_errors_total {}\n\
             # HELP mycelium_relay_udp_tx_packets_total Total outer UDP datagrams transmitted by the relay socket pool.\n\
             # TYPE mycelium_relay_udp_tx_packets_total counter\n\
             mycelium_relay_udp_tx_packets_total {}\n\
             # HELP mycelium_relay_udp_tx_bytes_total Total outer UDP bytes transmitted by the relay socket pool.\n\
             # TYPE mycelium_relay_udp_tx_bytes_total counter\n\
             mycelium_relay_udp_tx_bytes_total {}\n\
             # HELP mycelium_relay_udp_tx_errors_total Total UDP socket send_to errors observed.\n\
             # TYPE mycelium_relay_udp_tx_errors_total counter\n\
             mycelium_relay_udp_tx_errors_total {}\n\
             # HELP mycelium_relay_udp_authenticated_packets_total Total outer SIP022 relay-auth envelopes verified and unwrapped.\n\
             # TYPE mycelium_relay_udp_authenticated_packets_total counter\n\
             mycelium_relay_udp_authenticated_packets_total {}\n\
             # HELP mycelium_relay_auth_drops_total Total packets silently dropped by the outer relay-auth gate by fixed reason.\n\
             # TYPE mycelium_relay_auth_drops_total counter\n\
             mycelium_relay_auth_drops_total{{reason=\"replay\"}} {}\n\
             mycelium_relay_auth_drops_total{{reason=\"missing_auth_envelope\"}} {}\n\
             mycelium_relay_auth_drops_total{{reason=\"mac_mismatch\"}} {}\n\
             mycelium_relay_auth_drops_total{{reason=\"clock_skew\"}} {}\n\
             mycelium_relay_auth_drops_total{{reason=\"inner_frame_invalid\"}} {}\n\
             mycelium_relay_auth_drops_total{{reason=\"nested_relay_auth\"}} {}\n\
             mycelium_relay_auth_drops_total{{reason=\"malformed\"}} {}\n\
             # HELP mycelium_relay_social_packets_total Total blind SocialRelayPacket frames processed by fixed outcome.\n\
             # TYPE mycelium_relay_social_packets_total counter\n\
             mycelium_relay_social_packets_total{{outcome=\"forwarded\"}} {}\n\
             mycelium_relay_social_packets_total{{outcome=\"absorbed_no_route\"}} {}\n\
             mycelium_relay_social_packets_total{{outcome=\"absorbed_rate_or_ttl\"}} {}\n\
             mycelium_relay_social_packets_total{{outcome=\"delivered_local\"}} {}\n\
             mycelium_relay_social_packets_total{{outcome=\"dropped_invalid\"}} {}\n\
             # HELP mycelium_relay_rendezvous_registrations_total Total RendezvousRegister frames processed by fixed outcome.\n\
             # TYPE mycelium_relay_rendezvous_registrations_total counter\n\
             mycelium_relay_rendezvous_registrations_total{{outcome=\"admitted\"}} {}\n\
             mycelium_relay_rendezvous_registrations_total{{outcome=\"rejected\"}} {}\n\
             # HELP mycelium_relay_stun_pongs_total Total PeerStunPong reflection datagrams emitted.\n\
             # TYPE mycelium_relay_stun_pongs_total counter\n\
             mycelium_relay_stun_pongs_total {}",
            self.active_rendezvous_tags.load(Ordering::Relaxed),
            self.udp_rx_packets_total.load(Ordering::Relaxed),
            self.udp_rx_bytes_total.load(Ordering::Relaxed),
            self.udp_rx_errors_total.load(Ordering::Relaxed),
            self.udp_tx_packets_total.load(Ordering::Relaxed),
            self.udp_tx_bytes_total.load(Ordering::Relaxed),
            self.udp_tx_errors_total.load(Ordering::Relaxed),
            self.udp_authenticated_packets_total.load(Ordering::Relaxed),
            self.auth_drops_replay.load(Ordering::Relaxed),
            self.auth_drops_missing_auth_envelope.load(Ordering::Relaxed),
            self.auth_drops_mac_mismatch.load(Ordering::Relaxed),
            self.auth_drops_clock_skew.load(Ordering::Relaxed),
            self.auth_drops_inner_frame_invalid.load(Ordering::Relaxed),
            self.auth_drops_nested_relay_auth.load(Ordering::Relaxed),
            self.auth_drops_malformed.load(Ordering::Relaxed),
            self.social_packets_forwarded.load(Ordering::Relaxed),
            self.social_packets_absorbed_no_route.load(Ordering::Relaxed),
            self.social_packets_absorbed_rate_or_ttl.load(Ordering::Relaxed),
            self.social_packets_delivered_local.load(Ordering::Relaxed),
            self.social_packets_dropped_invalid.load(Ordering::Relaxed),
            self.rendezvous_registrations_admitted.load(Ordering::Relaxed),
            self.rendezvous_registrations_rejected.load(Ordering::Relaxed),
            self.stun_pongs_total.load(Ordering::Relaxed),
        );
        out
    }
}

#[derive(Clone)] pub(crate) struct RelayAuthContext { relay_server_mode: Arc<AtomicBool>,
    required_inbound_relay_key: Arc<StdRwLock<Option<[u8; 32]>>>, self_outbound_keys: Arc<StdRwLock<FifoMap<SocketAddr, [u8; 32]>>>,
    peer_outbound_keys: Arc<StdRwLock<FifoMap<SocketAddr, [u8; 32]>>>, relay_replay_window: Arc<TimeBoundedReplayFilter>,
    authenticated_relay_endpoints: Arc<StdRwLock<FifoSet<SocketAddr>>>, local_bind_is_loopback: Arc<AtomicBool>,
    replay_drops: Arc<AtomicU64>, telemetry: Arc<RelayTelemetry>, } impl RelayAuthContext { pub fn new(local_bind_is_loopback: bool) -> Self { Self {
            relay_server_mode: Arc::new(AtomicBool::new(false)), required_inbound_relay_key: Arc::new(StdRwLock::new(None)),
            self_outbound_keys: Arc::new(StdRwLock::new(FifoMap::new(MAX_SELF_OUTBOUND_RELAY_KEYS))),
            peer_outbound_keys: Arc::new(StdRwLock::new(FifoMap::new(MAX_PEER_OUTBOUND_RELAY_KEYS))),
            relay_replay_window: Arc::new(TimeBoundedReplayFilter::new(MAX_RELAY_AUTH_REPLAY_ENTRIES)),
            authenticated_relay_endpoints: Arc::new(StdRwLock::new(FifoSet::new(MAX_RELAY_AUTH_REPLAY_ENTRIES))),
            local_bind_is_loopback: Arc::new(AtomicBool::new(local_bind_is_loopback)), replay_drops: Arc::new(AtomicU64::new(0)),
            telemetry: Arc::new(RelayTelemetry::new()), }
    } #[inline] #[must_use] pub fn telemetry(&self) -> &Arc<RelayTelemetry> { &self.telemetry }
    pub fn record_replay_drop(&self) { self.replay_drops.fetch_add(1, Ordering::Relaxed); } #[must_use]
    pub fn replay_drops(&self) -> u64 { self.replay_drops.load(Ordering::Relaxed) } pub fn is_relay_server_mode(&self) -> bool {
        self.relay_server_mode.load(Ordering::Relaxed) } pub fn set_relay_server_mode(&self, enabled: bool) {
        self.relay_server_mode.store(enabled, Ordering::Relaxed); } pub fn local_bind_is_loopback(&self) -> bool {
        self.local_bind_is_loopback.load(Ordering::Relaxed) } pub fn set_local_bind_is_loopback(&self, is_loopback: bool) {
        self.local_bind_is_loopback.store(is_loopback, Ordering::Relaxed); }
    pub fn required_inbound_key(&self) -> Option<[u8; 32]> { self.required_inbound_relay_key.read().ok().and_then(|g| *g) }
    pub fn set_required_inbound_key(&self, secret: Option<&str>) {
        let derived = secret.map(str::trim).filter(|s| !s.is_empty()).map(derive_relay_access_key);
        if let Ok(mut w) = self.required_inbound_relay_key.write() { *w = derived; } }
    pub fn outbound_key_for(&self, dst: &SocketAddr) -> Option<[u8; 32]> { let norm = unmap_socket_addr(*dst);
        if let Some(k) = self.self_outbound_keys.read().ok().and_then(|g| g.get(&norm).copied()) { return Some(k); }
        self.peer_outbound_keys.read().ok().and_then(|g| g.get(&norm).copied()) }
    pub fn set_outbound_keys(&self, keys: HashMap<SocketAddr, [u8; 32]>) { if let Ok(mut w) = self.self_outbound_keys.write() {
            w.clear(); for (addr, key) in keys { w.insert(unmap_socket_addr(addr), key); } } } pub fn merge_self_outbound_keys(&self, extra: HashMap<SocketAddr, [u8; 32]>) { if extra.is_empty() { return; }
        if let Ok(mut w) = self.self_outbound_keys.write() { for (addr, key) in extra { w.insert(unmap_socket_addr(addr), key); } }
    } pub fn merge_outbound_keys(&self, extra: HashMap<SocketAddr, [u8; 32]>) { if extra.is_empty() { return; }
        if let Ok(mut w) = self.peer_outbound_keys.write() { for (addr, key) in extra { w.insert(unmap_socket_addr(addr), key); } }
    } pub fn try_open_with_outbound_keys_classified( &self, src_addr: SocketAddr, now_s: u64, body: &[u8],
    ) -> Result<RelayAuthOpenedEnvelope, &'static str> { let norm = unmap_socket_addr(src_addr);
        let (mut saw_key, mut last_err) = (false, "no_outbound_key");
        let mut try_key = |key: &[u8; 32]| -> Option<RelayAuthOpenedEnvelope> { saw_key = true;
            match open_relay_auth_envelope_classified(key, now_s, body) { Ok(res) => Some(res), Err(reason) => {
                    if reason == "clock_skew" || last_err != "clock_skew" { last_err = reason; } None } } };
        if let Ok(g) = self.self_outbound_keys.read() && let Some(key) = g.get(&norm)
            && let Some(res) = try_key(key) { return Ok(res); }
        if let Ok(g) = self.peer_outbound_keys.read() && let Some(key) = g.get(&norm)
            && let Some(res) = try_key(key) { return Ok(res); }
        if let Ok(g) = self.self_outbound_keys.read()
            && let Some(res) = g.values().find_map(&mut try_key) { return Ok(res); }
        if let Ok(g) = self.peer_outbound_keys.read()
            && let Some(res) = g.values().find_map(&mut try_key) { return Ok(res); }
        Err(if saw_key { last_err } else { "no_outbound_key" }) }
    pub fn check_and_record_replay_admissible(&self, now_s: u64, pkt_ts_s: u64, token: &[u8; 24]) -> (bool, bool) {
        self.relay_replay_window.check_and_record_admissible(now_s, pkt_ts_s, token)
    }
    pub fn is_endpoint_authenticated(&self, addr: &SocketAddr) -> bool { let norm = unmap_socket_addr(*addr);
        self.authenticated_relay_endpoints.read().is_ok_and(|g| g.contains(&norm)) }
    pub fn record_authenticated_endpoint(&self, addr: SocketAddr) { if let Ok(mut g) = self.authenticated_relay_endpoints.write() {
            g.insert(unmap_socket_addr(addr)); } } }
/// Per-reason `WIRE_RELAY_AUTH_ENVELOPE` drop counters (isolated so LAN noise never inflates replay counts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct RelayAuthDropCounts { pub replay: u64,
    pub missing_auth_envelope: u64, pub mac_mismatch: u64, pub clock_skew: u64, pub other: u64, }
const RELAY_DROP_REASON_BUCKETS: usize = 5; static RELAY_AUTH_DROP_COUNTS: [AtomicU64; RELAY_DROP_REASON_BUCKETS] =
    [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
fn relay_drop_reason_bucket(reason: &str) -> usize { match reason { "replay" => 0, "missing_auth_envelope" => 1,
        "mac_mismatch" => 2, "clock_skew" => 3, _ => 4, } }
/// Snapshot the current per-reason relay-auth drop counters.
#[must_use] pub fn relay_auth_drop_counts() -> RelayAuthDropCounts { RelayAuthDropCounts {
        replay: RELAY_AUTH_DROP_COUNTS[0].load(Ordering::Relaxed),
        missing_auth_envelope: RELAY_AUTH_DROP_COUNTS[1].load(Ordering::Relaxed),
        mac_mismatch: RELAY_AUTH_DROP_COUNTS[2].load(Ordering::Relaxed),
        clock_skew: RELAY_AUTH_DROP_COUNTS[3].load(Ordering::Relaxed), other: RELAY_AUTH_DROP_COUNTS[4].load(Ordering::Relaxed), } }
pub(crate) fn log_relay_auth_drop_rate_limited(relay_auth: &RelayAuthContext, _src_addr: SocketAddr, reason: &'static str) {
    let bucket = relay_drop_reason_bucket(reason);
    RELAY_AUTH_DROP_COUNTS[bucket].fetch_add(1, Ordering::Relaxed);
    relay_auth.telemetry().record_auth_drop(reason);
}
pub(crate) fn finish_relay_auth_unwrap(
    relay_auth: &RelayAuthContext, src_addr: SocketAddr, now_s: u64, pkt_ts_s: u64, has_mac: bool, skew_ok: bool, tok24: [u8; 24],
    inner_pkt: &[u8],
) -> Option<(u8, Vec<u8>)> {
    let within_skew = skew_ok && now_s.abs_diff(pkt_ts_s) <= RELAY_AUTH_MAX_SKEW_SECS;
    if !authorize_world_relay_ingress(true, has_mac, within_skew, false) {
        if has_mac && !within_skew {
            log_relay_auth_drop_rate_limited(relay_auth, src_addr, "clock_skew");
        }
        return None;
    }
    let Some((inner_tag, inner_body)) = open_whitened_wire_frame(inner_pkt) else {
        log_relay_auth_drop_rate_limited(relay_auth, src_addr, "inner_frame_invalid");
        return None;
    };
    if inner_tag == WIRE_RELAY_AUTH_ENVELOPE {
        log_relay_auth_drop_rate_limited(relay_auth, src_addr, "nested_relay_auth");
        return None;
    }
    let (admissible, already_seen) = relay_auth.check_and_record_replay_admissible(now_s, pkt_ts_s, &tok24);
    let eff_skew_ok = within_skew && (admissible || already_seen);
    let is_replay = has_mac && already_seen;
    if !authorize_world_relay_ingress(true, has_mac, eff_skew_ok, is_replay) {
        if is_replay {
            relay_auth.record_replay_drop();
            log_relay_auth_drop_rate_limited(relay_auth, src_addr, "replay");
        } else if has_mac && !eff_skew_ok {
            log_relay_auth_drop_rate_limited(relay_auth, src_addr, "clock_skew");
        }
        return None;
    }
    relay_auth.record_authenticated_endpoint(src_addr);
    relay_auth.telemetry().record_udp_authenticated();
    Some((inner_tag, inner_body))
} pub(crate) const SHADOW_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub(crate) const DEFAULT_SHADOW_TCP_HANDSHAKE_TIMEOUT_MS: u64 = 5_000; pub(crate) const MAX_SHADOW_TCP_CONNS: usize = 64;
const MAX_TRACKED_PATH_VALIDATORS: usize = 512;
/// Tagged UDP socket slot identifiers in [`SocketPool`].
#[repr(u8)] #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)] pub enum SlotId { PrimaryV6 = 0, PrimaryV4 = 1,
    LanV4 = 2, KernelV4 = 3, KernelV6 = 4, } impl SlotId { pub const COUNT: usize = 5; #[inline] #[must_use]
    pub const fn as_u8(self) -> u8 { self as u8 } #[inline] #[must_use] pub const fn from_u8(id: u8) -> Option<Self> { match id {
            0 => Some(Self::PrimaryV6), 1 => Some(Self::PrimaryV4), 2 => Some(Self::LanV4), 3 => Some(Self::KernelV4),
            4 => Some(Self::KernelV6), _ => None, } } #[inline] #[must_use] pub const fn is_v4(self) -> bool {
        matches!(self, Self::PrimaryV4 | Self::LanV4 | Self::KernelV4) } #[inline] #[must_use] pub const fn is_v6(self) -> bool {
        matches!(self, Self::PrimaryV6 | Self::KernelV6) } }
fn bind_socket2_udp(addr: SocketAddr, only_v6: bool, broadcast: bool) -> std::io::Result<UdpSocket> { let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4, SocketAddr::V6(_) => socket2::Domain::IPV6, };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024); let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    if only_v6 && addr.is_ipv6() { sock.set_only_v6(true)?; }
    if broadcast && addr.is_ipv4() { let _ = sock.set_broadcast(true); } sock.set_nonblocking(true)?;
    sock.bind(&socket2::SockAddr::from(addr))?; let std_sock: std::net::UdpSocket = sock.into(); UdpSocket::from_std(std_sock) }
pub(crate) fn bind_multicast_discovery_udp() -> std::io::Result<UdpSocket> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_DISCOVERY_UDP_PORT);
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let _ = sock.set_reuse_port(true); let _ = sock.set_broadcast(true); sock.set_nonblocking(true)?;
    sock.bind(&socket2::SockAddr::from(addr))?; let _ = sock.set_multicast_loop_v4(true);
    let _ = sock.join_multicast_v4(&DISCOVERY_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
    let std_sock: std::net::UdpSocket = sock.into(); UdpSocket::from_std(std_sock) }
pub(crate) fn bind_multicast_discovery_udp_v6() -> std::io::Result<UdpSocket> {
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_DISCOVERY_UDP_PORT);
    let sock = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_only_v6(true); let _ = sock.set_reuse_address(true);
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let _ = sock.set_reuse_port(true); sock.set_nonblocking(true)?; sock.bind(&socket2::SockAddr::from(addr))?;
    let _ = sock.set_multicast_loop_v6(true); let _ = sock.join_multicast_v6(&DISCOVERY_MULTICAST_V6, 0);
    let std_sock: std::net::UdpSocket = sock.into(); UdpSocket::from_std(std_sock) }
fn is_private_or_lan_v4(v4: &Ipv4Addr) -> bool {
    v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast() || v4.octets()[3] == 255 }
/// Orthogonal multi-interface `socket2` UDP socket pool with strict family separation (`IPV6_V6ONLY`).
#[derive(Clone)] pub struct SocketPool { slots: [Option<Arc<UdpSocket>>; SlotId::COUNT],
    local_addrs: [Option<SocketAddr>; SlotId::COUNT], primary_local_addr: SocketAddr, binding_gen: u64, } impl SocketPool {
    /// Construct a [`SocketPool`] from explicit slot sockets (used by tests and internal builders).
    #[must_use]
    pub fn from_slots(slots: [Option<Arc<UdpSocket>>; SlotId::COUNT], primary_local_addr: SocketAddr, binding_gen: u64) -> Self {
        let mut local_addrs = [None; SlotId::COUNT]; for (idx, s_opt) in slots.iter().enumerate() {
            local_addrs[idx] = s_opt.as_ref().and_then(|s| s.local_addr().ok()); }
        Self { slots, local_addrs, primary_local_addr, binding_gen } }
    /// Bind an orthogonal dual-stack or single-family `socket2` [`SocketPool`] at `binding_gen`.
    pub async fn bind(bind_addr: &str, binding_gen: u64) -> Result<Self, UiError> { let trimmed = bind_addr.trim();
        let mut slots: [Option<Arc<UdpSocket>>; SlotId::COUNT] = Default::default();
        let set_slot = |arr: &mut [Option<Arc<UdpSocket>>; SlotId::COUNT], id: SlotId, s: UdpSocket| {
            arr[usize::from(id.as_u8())] = Some(Arc::new(s)); };
        let bind_aux = |arr: &mut [Option<Arc<UdpSocket>>; SlotId::COUNT], lan: bool, kv4: bool, kv6: bool| {
            for (enabled, id, ip, only_v6, bcast) in [ (lan, SlotId::LanV4, IpAddr::V4(Ipv4Addr::UNSPECIFIED), false, true),
                (kv4, SlotId::KernelV4, IpAddr::V4(Ipv4Addr::UNSPECIFIED), false, true),
                (kv6, SlotId::KernelV6, IpAddr::V6(Ipv6Addr::UNSPECIFIED), true, false), ] {
                if enabled && let Ok(s) = bind_socket2_udp(SocketAddr::new(ip, 0), only_v6, bcast) { set_slot(arr, id, s); } } };
        let bind_dual_pair = |port: u16| -> Option<(UdpSocket, UdpSocket)> {
            let v6 = bind_socket2_udp(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port), true, false).ok()?;
            let actual_port = v6.local_addr().ok()?.port();
            let v4 = bind_socket2_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), actual_port), false, true).ok()?;
            Some((v6, v4)) }; let primary_local_addr: SocketAddr; if trimmed == "0.0.0.0:0" || trimmed == "[::]:0" {
            let pair = bind_dual_pair(DEFAULT_MYCELIUM_UDP_PORT).or_else(|| (0..4).find_map(|_| bind_dual_pair(0)));
            if let Some((v6, v4)) = pair { primary_local_addr = v6.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV6, v6);
                set_slot(&mut slots, SlotId::PrimaryV4, v4); } else if let Ok(v4) =
                bind_socket2_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_MYCELIUM_UDP_PORT), false, true)
                    .or_else(|_| bind_socket2_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), false, true)) {
                primary_local_addr = v4.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV4, v4); } else {
                let v6 = bind_socket2_udp(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0), true, false)?;
                primary_local_addr = v6.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV6, v6); }
            bind_aux(&mut slots, true, true, true); } else { let parsed_addr = match trimmed.parse::<SocketAddr>() { Ok(sa) => sa,
                Err(_) => tokio::net::lookup_host(trimmed) .await? .next()
                    .ok_or_else(|| UiError::LiveMesh(format!("could not resolve UDP bind address `{trimmed}`")))?, };
            match parsed_addr { SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                    if let Ok(p6) = bind_socket2_udp(SocketAddr::V6(v6), true, false) { let actual_port = p6.local_addr()?.port();
                        primary_local_addr = p6.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV6, p6);
                        if let Ok(p4) = bind_socket2_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), actual_port), false, true) {
                            set_slot(&mut slots, SlotId::PrimaryV4, p4); } } else {
                        let p4 = bind_socket2_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6.port()), false, true)?;
                        primary_local_addr = p4.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV4, p4); }
                    bind_aux(&mut slots, true, true, true); } SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                    let p4 = bind_socket2_udp(SocketAddr::V4(v4), false, true)?; let actual_port = p4.local_addr()?.port();
                    primary_local_addr = p4.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV4, p4);
                    if let Ok(p6) = bind_socket2_udp(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), actual_port), true, false) {
                        set_slot(&mut slots, SlotId::PrimaryV6, p6); } bind_aux(&mut slots, true, true, true); }
                SocketAddr::V4(v4) => { let p4 = bind_socket2_udp(SocketAddr::V4(v4), false, true)?;
                    primary_local_addr = p4.local_addr()?; set_slot(&mut slots, SlotId::PrimaryV4, p4);
                    bind_aux(&mut slots, false, !v4.ip().is_loopback(), !v4.ip().is_loopback()); } SocketAddr::V6(v6) => {
                    let p6 = bind_socket2_udp(SocketAddr::V6(v6), true, false)?; primary_local_addr = p6.local_addr()?;
                    set_slot(&mut slots, SlotId::PrimaryV6, p6); bind_aux(&mut slots, false, true, !v6.ip().is_loopback()); } } }
        Ok(Self::from_slots(slots, primary_local_addr, binding_gen)) }
    /// Return a cloned [`SocketPool`] stamped with `binding_gen` (for lockstep network-epoch advances).
    #[must_use]
    pub fn with_binding_gen(&self, binding_gen: u64) -> Self {
        let mut out = self.clone();
        out.binding_gen = binding_gen;
        out
    }
    #[inline] #[must_use]
    pub const fn binding_gen(&self) -> u64 { self.binding_gen } #[inline] #[must_use]
    pub const fn primary_local_addr(&self) -> SocketAddr { self.primary_local_addr } #[inline] #[must_use]
    pub fn slot(&self, id: SlotId) -> Option<&Arc<UdpSocket>> { self.slots[usize::from(id.as_u8())].as_ref() } #[inline] #[must_use]
    pub fn slot_local_addr(&self, id: SlotId) -> Option<SocketAddr> { self.local_addrs[usize::from(id.as_u8())] } #[must_use]
    pub fn bound_slots(&self) -> Vec<(SlotId, Arc<UdpSocket>)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| Some((SlotId::from_u8(i as u8)?, Arc::clone(s.as_ref()?)))).collect() }
    #[must_use] pub fn all_local_addrs(&self) -> Vec<SocketAddr> { self.local_addrs.iter().copied().flatten().collect() }
    /// Return safe raw Unix FDs `(PrimaryV4_or_V6_fd, LanV4_fd)` — NEVER exposes `KernelV4`/`KernelV6`.
    #[cfg(unix)]
    #[must_use] pub fn udp_socket_fds(&self) -> (Option<i32>, Option<i32>) { use std::os::fd::AsRawFd;
        let primary_fd = self.slot(SlotId::PrimaryV4).or_else(|| self.slot(SlotId::PrimaryV6)).map(|s| s.as_raw_fd());
        let lan_v4_fd = self.slot(SlotId::LanV4).map(|s| s.as_raw_fd()); (primary_fd, lan_v4_fd) }
    #[cfg(not(unix))]
    #[must_use] pub fn udp_socket_fds(&self) -> (Option<i32>, Option<i32>) { (None, None) }
    /// Return all safe bindable raw Unix FDs `(PrimaryV4_fd, PrimaryV6_fd, LanV4_fd)` —
    /// NEVER exposes `KernelV4`/`KernelV6`.
    #[cfg(unix)]
    #[must_use] pub fn udp_socket_fds_all_bindable(&self) -> (Option<i32>, Option<i32>, Option<i32>) { use std::os::fd::AsRawFd; (
            self.slot(SlotId::PrimaryV4).map(|s| s.as_raw_fd()), self.slot(SlotId::PrimaryV6).map(|s| s.as_raw_fd()),
            self.slot(SlotId::LanV4).map(|s| s.as_raw_fd()), ) }
    #[cfg(not(unix))]
    #[must_use] pub fn udp_socket_fds_all_bindable(&self) -> (Option<i32>, Option<i32>, Option<i32>) { (None, None, None) }
    /// Return matching-family candidate slot IDs for `dst` (strict IPv4 -> IPv4, IPv6 -> IPv6).
    /// Multicast and IPv4 broadcast targets select at most 1 LAN-capable slot (`LanV4` fallback
    /// `PrimaryV4` for IPv4; `PrimaryV6` for IPv6) rather than multi-slot fanout.
    #[must_use] pub fn candidate_slot_ids_for(&self, dst: SocketAddr, relay_mode: bool) -> Vec<u8> {
        let norm = unmap_socket_addr(dst);
        let is_mcast_bcast = is_multicast_or_broadcast_addr(&norm);
        let mut out = Vec::with_capacity(3);
        if is_mcast_bcast {
            match norm {
                SocketAddr::V4(_) => {
                    if !relay_mode && self.slot(SlotId::LanV4).is_some() {
                        out.push(SlotId::LanV4.as_u8());
                    } else if self.slot(SlotId::PrimaryV4).is_some() {
                        out.push(SlotId::PrimaryV4.as_u8());
                    } else if self.slot(SlotId::LanV4).is_some() {
                        out.push(SlotId::LanV4.as_u8());
                    } else if self.slot(SlotId::KernelV4).is_some() {
                        out.push(SlotId::KernelV4.as_u8());
                    }
                }
                SocketAddr::V6(_) => {
                    if self.slot(SlotId::PrimaryV6).is_some() {
                        out.push(SlotId::PrimaryV6.as_u8());
                    } else if self.slot(SlotId::KernelV6).is_some() {
                        out.push(SlotId::KernelV6.as_u8());
                    }
                }
            }
        } else {
            match norm {
                SocketAddr::V4(v4) => {
                    if self.slot(SlotId::PrimaryV4).is_some() { out.push(SlotId::PrimaryV4.as_u8()); }
                    if self.slot(SlotId::LanV4).is_some()
                        && (self.slot(SlotId::PrimaryV4).is_none() || (!relay_mode && is_private_or_lan_v4(v4.ip()))) {
                        out.push(SlotId::LanV4.as_u8()); }
                    if self.slot(SlotId::KernelV4).is_some() { out.push(SlotId::KernelV4.as_u8()); }
                }
                SocketAddr::V6(_) => {
                    if self.slot(SlotId::PrimaryV6).is_some() { out.push(SlotId::PrimaryV6.as_u8()); }
                    if self.slot(SlotId::KernelV6).is_some() { out.push(SlotId::KernelV6.as_u8()); }
                }
            }
        }
        let max_slots = crate::verified_transport_fsm::bound_udp_fanout_slots_kernel(is_mcast_bcast, out.len());
        out.truncate(max_slots);
        out } }
#[inline]
#[must_use]
pub(crate) fn is_multicast_or_broadcast_addr(addr: &SocketAddr) -> bool {
    let norm = unmap_socket_addr(*addr);
    norm.ip().is_multicast()
        || matches!(norm.ip(), IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[3] == 255)
}
struct PathValidatorTable { binding_gen: u64, validators: FifoMap<SocketAddr, SansIoPathValidator>, } impl PathValidatorTable {
    fn get_or_insert(&mut self, norm: SocketAddr) -> &mut SansIoPathValidator { let bgen = self.binding_gen;
        self.validators.get_or_insert_with(norm, || SansIoPathValidator::pinned_relay(bgen, 50)) }
    fn winning_slot_locked(&self, norm: SocketAddr) -> Option<SlotId> { let v = self.validators.get(&norm)?;
        let win = v.winning_path()?;
        v.telemetry(win).filter(|t| t.validated_gen() == Some(self.binding_gen)).and_then(|_| SlotId::from_u8(win.slot_id)) } }
/// Thread-safe registry of per-remote [`SansIoPathValidator`] state machines driving
/// multi-slot packet #1 fanout, authenticated RX slot promotion, and network-change invalidation.
#[derive(Clone)] pub(crate) struct PathValidatorRegistry { origin: Instant, inner: Arc<StdMutex<PathValidatorTable>>, }
impl PathValidatorRegistry { #[must_use] pub fn new(binding_gen: u64) -> Self { Self { origin: Instant::now(),
            inner: Arc::new(StdMutex::new(PathValidatorTable { binding_gen, validators: FifoMap::new(MAX_TRACKED_PATH_VALIDATORS) })),
        } } #[inline] #[must_use] pub fn now_ms(&self) -> u64 { self.origin.elapsed().as_millis() as u64 }
    pub fn select_send_slots(&self, available_slots: &[u8], remote: SocketAddr, pto_ms: u64) -> Vec<u8> {
        if available_slots.is_empty() { return Vec::new(); } let (norm, now_ms) = (unmap_socket_addr(remote), self.now_ms());
        let Ok(mut g) = self.inner.lock() else { return available_slots.to_vec(); }; let validator = g.get_or_insert(norm);
        validator.register_slot_candidates(available_slots, norm);
        let selected = validator.select_send_slots(available_slots, norm, now_ms, pto_ms);
        selected.iter().for_each(|&slot_id| validator.record_tx_attempt(slot_id, norm, now_ms)); selected }
    pub fn record_authenticated_rx(&self, slot_id: SlotId, remote: SocketAddr, rtt_override_ms: Option<u64>) {
        let (norm, now_ms) = (unmap_socket_addr(remote), self.now_ms()); let Ok(mut g) = self.inner.lock() else { return; };
        let validator = g.get_or_insert(norm); let rtt_ms = rtt_override_ms .unwrap_or_else(|| {
                validator.telemetry(SlotPathKey::new(slot_id.as_u8(), norm)).and_then(|t| t.last_tx_ms).map_or(25, |tx| {
                    let delta = now_ms.saturating_sub(tx); if delta <= 5_000 { delta.max(1) } else { 25 } }) })
            .min(MAX_ACCEPTABLE_PROBE_RTT_MS); let _ = validator.record_authenticated_rx(slot_id.as_u8(), norm, rtt_ms, now_ms); }
    #[must_use] pub fn current_binding_gen(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.binding_gen) }
    pub fn invalidate_all_on_network_change(&self, new_binding_gen: u64) { if let Ok(mut g) = self.inner.lock() {
            g.binding_gen = new_binding_gen; g.validators.values_mut().for_each(|v| {
                let _ = v.invalidate_on_network_change(new_binding_gen); }); } }
    pub fn record_send_failure(&self, slot_id: u8, remote: SocketAddr) { let norm = unmap_socket_addr(remote);
        if let Ok(mut g) = self.inner.lock() && let Some(v) = g.validators.get_mut(&norm) {
            let _ = v.record_send_failure(slot_id, norm); } } pub fn invalidate_remote(&self, remote: SocketAddr) {
        let norm = unmap_socket_addr(remote); if let Ok(mut g) = self.inner.lock() && let Some(v) = g.validators.get_mut(&norm) {
            let _ = v.invalidate_remote(norm); } } pub fn invalidate_targets(&self, targets: &[SocketAddr]) {
        if let Ok(mut g) = self.inner.lock() { for &target in targets { g.validators.remove(&unmap_socket_addr(target)); } } }
    #[must_use] pub fn winning_slot_for(&self, remote: SocketAddr) -> Option<SlotId> {
        self.inner.lock().ok().and_then(|g| g.winning_slot_locked(unmap_socket_addr(remote))) } #[must_use]
    pub fn unvalidated_targets(&self, targets: &[SocketAddr]) -> Vec<SocketAddr> { let Ok(g) = self.inner.lock() else {
            return targets.to_vec(); };
        targets.iter().copied().filter(|a| g.winning_slot_locked(unmap_socket_addr(*a)).is_none()).collect() }
    pub fn next_probe_action( &self, available_slots: &[u8], remote: SocketAddr, hard_deadline_ms: u64, reset_budget: bool,
    ) -> Option<PathProbeAction> { if available_slots.is_empty() { return None; }
        let (norm, now_ms) = (unmap_socket_addr(remote), self.now_ms()); let mut g = self.inner.lock().ok()?;
        let validator = g.get_or_insert(norm); validator.register_slot_candidates(available_slots, norm); if reset_budget {
            validator.reset_probe_budget(); } validator.next_probe_action(now_ms, hard_deadline_ms) } }
pub(crate) type BleOutboundQueue = Arc<StdMutex<VecDeque<([u8; 8], Vec<u8>)>>>;
pub(crate) type ShadowTcpTxMap = Arc<StdRwLock<FifoMap<SocketAddr, (u64, mpsc::UnboundedSender<Vec<u8>>)>>>; #[derive(Clone)]
pub(crate) struct UdpTxRouter { pub socket_pool: Arc<StdRwLock<Arc<SocketPool>>>, pub path_validators: PathValidatorRegistry,
    pub ble_outbound_queue: BleOutboundQueue, pub ble_outbound_cv: Arc<Condvar>, pub relay_auth: RelayAuthContext,
    pub mesh_clock_offset_ms: Arc<AtomicI64>, pub quic_mimic_enabled: Arc<AtomicBool>, pub ip_blackout_enabled: Arc<AtomicBool>,
    pub shadow_tcp_tx: ShadowTcpTxMap, pub external_local_ips: Arc<StdRwLock<Vec<IpAddr>>>,
    pub rvz_master_secret: Arc<StdRwLock<[u8; 32]>>, } type PreparedUdpWire = (SocketAddr, bool, Option<[u8; 32]>, Vec<u8>);
impl UdpTxRouter { pub fn rvz_master_secret_snapshot(&self) -> [u8; 32] { self.rvz_master_secret.read().map_or([0u8; 32], |g| *g) }
    fn push_ble_packet(&self, ble_id: [u8; 8], bytes: &[u8]) { if let Ok(mut q) = self.ble_outbound_queue.lock() {
            while q.len() >= MAX_BLE_OUTBOUND_QUEUE { q.pop_front(); } q.push_back((ble_id, bytes.to_vec()));
            self.ble_outbound_cv.notify_all(); } }
    fn shadow_tcp_sender(&self, dst: &SocketAddr) -> Option<(u64, mpsc::UnboundedSender<Vec<u8>>)> { let norm = unmap_socket_addr(*dst);
        self.shadow_tcp_tx.read().ok().and_then(|g| g.get(&norm).cloned()) }
    fn finalize_udp_slot_bytes(&self, inner: &[u8], relay_wrap_key: Option<&[u8; 32]>, rewrap_if_unkeyed: bool) -> Option<Vec<u8>> {
        let pre_quic = if let Some(k) = relay_wrap_key {
            seal_relay_auth_envelope(k, spacetime_s_from_atomic(&self.mesh_clock_offset_ms), inner)? } else if rewrap_if_unkeyed {
            rewrap_whitened_wire_frame(inner) } else { inner.to_vec() }; Some(if self.quic_mimic_enabled.load(Ordering::Relaxed) {
            wrap_quic_mimic_datagram(&pre_quic).unwrap_or(pre_quic) } else { pre_quic }) }
    fn prepare_udp_wire_bytes(&self, bytes: &[u8], dst: SocketAddr, pool: &SocketPool) -> Option<PreparedUdpWire> {
        if bytes.len() > MAX_OUTER_UDP_PAYLOAD { return None; } let relay_mode = self.relay_auth.is_relay_server_mode();
        if let LinkMedium::BleProximity(ble_id_u64) = LinkMedium::classify(&dst, false) { if !relay_mode {
                self.push_ble_packet(ble_id_u64.to_be_bytes(), bytes); } return None; }
        if self.ip_blackout_enabled.load(Ordering::Relaxed) { return None; } let norm_dst = unmap_socket_addr(dst);
        let local_addrs = pool.all_local_addrs();
        let is_self_dst = local_addrs.iter().any(|&la| is_self_relay_endpoint(&norm_dst, la))
            || self.external_local_ips.read().is_ok_and(|ext| is_own_local_socket_endpoint_in_pool(&norm_dst, &local_addrs, &ext));
        if is_self_dst { return None; } let allow_loopback = self.relay_auth.local_bind_is_loopback();
        let dst_authed = self.relay_auth.is_endpoint_authenticated(&norm_dst);
        let (dst_inv, dst_priv_lan, _) = classify_dst_for_relay(&norm_dst, relay_mode, allow_loopback || dst_authed);
        let eff_dst_inv = if relay_mode {
            dst_inv
        } else {
            let is_unusable_ip = match norm_dst.ip() {
                IpAddr::V4(v4) => v4.is_unspecified() || v4.octets()[0] == 0,
                IpAddr::V6(v6) => v6.is_unspecified(),
            };
            norm_dst.port() == 0
                || is_unusable_ip
                || is_unscoped_ipv6_link_local(&norm_dst)
                || (dst_inv && !is_link_local_unicast_socket_addr(&norm_dst))
        };
        let src_assumed_wan = relay_mode && !allow_loopback && self.relay_auth.required_inbound_key().is_some();
        if !authorize_relay_egress_target(relay_mode, eff_dst_inv, src_assumed_wan, dst_priv_lan, dst_authed) { return None; }
        let wrap_key_opt = self
            .relay_auth
            .outbound_key_for(&norm_dst)
            .or_else(|| (!relay_mode).then(|| self.relay_auth.required_inbound_key()).flatten());
        let relay_wrap_key = wrap_key_opt.filter(|_| peek_whitened_wire_tag(bytes).is_none_or(|t| t != WIRE_RELAY_AUTH_ENVELOPE));
        if relay_wrap_key.is_some() && bytes.len() + RELAY_AUTH_MIN_OVERHEAD_BYTES > MAX_OUTER_UDP_PAYLOAD { return None; }
        if let Some((conn_id, tcp_tx)) = self.shadow_tcp_sender(&norm_dst) { let sealed_tcp = if let Some(k) = relay_wrap_key {
                seal_relay_auth_envelope(&k, spacetime_s_from_atomic(&self.mesh_clock_offset_ms), bytes)? } else { bytes.to_vec() };
            if tcp_tx.send(sealed_tcp).is_err()
                && let Ok(mut w) = self.shadow_tcp_tx.write()
                && w.get(&norm_dst).is_some_and(|(id, _)| *id == conn_id)
            {
                w.remove(&norm_dst);
            }
            return None;
        } Some((norm_dst, relay_mode, relay_wrap_key, bytes.to_vec())) } async fn try_send_slots(
        &self, pool: &SocketPool, inner: &[u8], relay_wrap_key: Option<&[u8; 32]>, dst: SocketAddr, slots: impl IntoIterator<Item = u8>,
        rewrap_first_unkeyed: bool, ) -> (bool, Option<std::io::Error>) {
        let (mut any_ok, mut last_err, mut slot_idx) = (false, None, 0usize); for raw_slot in slots {
            if let Some(slot_id) = SlotId::from_u8(raw_slot) && let Some(sock) = pool.slot(slot_id) {
                let rewrap = rewrap_first_unkeyed || slot_idx > 0; slot_idx += 1;
                let Some(wire_bytes) = self.finalize_udp_slot_bytes(inner, relay_wrap_key, rewrap) else { continue; };
                match sock.send_to(&wire_bytes, dst).await {
                    Ok(sent) => {
                        self.relay_auth.telemetry().record_udp_tx(sent as u64);
                        any_ok = true;
                    }
                    Err(e) => {
                        self.relay_auth.telemetry().record_udp_tx_error();
                        self.path_validators.record_send_failure(raw_slot, dst);
                        last_err = Some(e);
                    }
                } } } (any_ok, last_err) }
    pub async fn send_permitted(&self, permit: VerifiedEmitPermit, bytes: &[u8], dst: SocketAddr) {
        let Some(pool) = self.socket_pool.read().ok().map(|g| Arc::clone(&g)) else { return; };
        let max_b = clamp_permit_wire_bytes(permit.max_wire_bytes());
        let p_gen = permit.binding_gen();
        let _p_cls = permit.frame_class();
        if p_gen != pool.binding_gen()
            || bytes.len() > usize::from(max_b)
            || !permit.consume_for_send(bytes.len(), pool.binding_gen())
        {
            return;
        }
        let Some((norm_dst, relay_mode, relay_wrap_key, inner)) = self.prepare_udp_wire_bytes(bytes, dst, &pool) else { return; };
        let candidates = pool.candidate_slot_ids_for(norm_dst, relay_mode); if candidates.is_empty() { return; }
        let is_mcast_bcast = is_multicast_or_broadcast_addr(&norm_dst);
        let selected = if is_mcast_bcast {
            let cap = crate::verified_transport_fsm::bound_udp_fanout_slots_kernel(true, candidates.len());
            candidates.iter().take(cap).copied().collect()
        } else {
            self.path_validators.select_send_slots(&candidates, norm_dst, DEFAULT_SLOT_VALIDATION_TTL_MS)
        };
        let (mut any_ok, mut last_err) =
            self.try_send_slots(&pool, &inner, relay_wrap_key.as_ref(), norm_dst, selected.iter().copied(), false).await;
        if !any_ok && selected.len() < candidates.len() { let (fb_ok, fb_err) = self .try_send_slots( &pool, &inner,
                    relay_wrap_key.as_ref(), norm_dst, candidates.iter().copied().filter(|s| !selected.contains(s)), true, ) .await;
            any_ok = fb_ok; if fb_err.is_some() { last_err = fb_err; } }
        if !any_ok && let Some(err) = last_err { log_udp_send_err_rate_limited(norm_dst, &err, None); } }
    pub async fn send_slot_permitted(&self, permit: VerifiedEmitPermit, slot_id: SlotId, bytes: &[u8], dst: SocketAddr) -> bool {
        let Some(pool) = self.socket_pool.read().ok().map(|g| Arc::clone(&g)) else { return false; };
        let max_b = clamp_permit_wire_bytes(permit.max_wire_bytes());
        let p_gen = permit.binding_gen();
        let _p_cls = permit.frame_class();
        if p_gen != pool.binding_gen()
            || bytes.len() > usize::from(max_b)
            || !permit.consume_for_send(bytes.len(), pool.binding_gen())
        {
            return false;
        }
        let Some((norm_dst, _relay_mode, relay_wrap_key, inner)) = self.prepare_udp_wire_bytes(bytes, dst, &pool) else {
            return false; }; let family_ok = match norm_dst { SocketAddr::V4(_) => slot_id.is_v4(),
            SocketAddr::V6(_) => slot_id.is_v6(), }; if !family_ok { return false; } let Some(sock) = pool.slot(slot_id) else {
            return false; }; let Some(wire_bytes) = self.finalize_udp_slot_bytes(&inner, relay_wrap_key.as_ref(), false) else {
            return false; }; match sock.send_to(&wire_bytes, norm_dst).await {
            Ok(sent) => {
                self.relay_auth.telemetry().record_udp_tx(sent as u64);
                true
            }
            Err(e) => {
                self.relay_auth.telemetry().record_udp_tx_error();
                self.path_validators.record_send_failure(slot_id.as_u8(), norm_dst);
                log_udp_send_err_rate_limited(norm_dst, &e, None);
                false
            }
        } } }
fn log_udp_send_err_rate_limited(_dst: SocketAddr, primary_err: &std::io::Error, lan_err: Option<&std::io::Error>) {
    static LAST_LOG_SECS: AtomicU64 = AtomicU64::new(0); static ERR_COUNT: AtomicU64 = AtomicU64::new(0);
    let count = ERR_COUNT.fetch_add(1, Ordering::Relaxed) + 1; let now_s = raw_unix_ms() / 1000;
    let prev = LAST_LOG_SECS.load(Ordering::Relaxed);
    if now_s.saturating_sub(prev) >= 5 && LAST_LOG_SECS.compare_exchange(prev, now_s, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        match lan_err { Some(le) => eprintln!("[mycelium-udp] send_to failed (count={count}): primary={primary_err}; lan={le}"),
            None => eprintln!("[mycelium-udp] send_to failed (count={count}): primary={primary_err}"), } } }
pub(crate) fn log_udp_recv_err_rate_limited(slot_id: Option<SlotId>, err: &std::io::Error, count: u64) {
    static LAST_LOG_SECS: AtomicU64 = AtomicU64::new(0); let now_s = raw_unix_ms() / 1000;
    let prev = LAST_LOG_SECS.load(Ordering::Relaxed);
    if now_s.saturating_sub(prev) >= 5 && LAST_LOG_SECS.compare_exchange(prev, now_s, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        eprintln!("[mycelium-udp] recv_from({slot_id:?}) error (count={count}): {err}"); } }
/// Encode a [`MeshSyncFrame`] into Level-9 `MYZ9`-compressed CBOR bytes bounded by
/// `MAX_SYNC_FRAME_DECOMPRESSED_BYTES` (`32 MiB`) before compression and `MAX_SYNC_FRAME_BYTES` (`16 MiB`) on the wire.
pub fn encode_sync_frame_wire(frame: &MeshSyncFrame) -> Result<Vec<u8>, UiError> { let mut raw_cbor = Zeroizing::new(Vec::new());
    ciborium::into_writer(frame, &mut *raw_cbor).map_err(|e| UiError::LiveMesh(format!("encode MeshSyncFrame CBOR: {e}")))?;
    let compressed = compress_myz9_zeroizing(&raw_cbor, MAX_SYNC_FRAME_DECOMPRESSED_BYTES)?;
    if compressed.len() > MAX_SYNC_FRAME_BYTES { return Err(UiError::LiveMesh("MeshSyncFrame exceeds 16 MiB ceiling".into())); }
    Ok(compressed.to_vec()) }
/// Decode an AEAD-authenticated, reassembled `MeshSyncFrame` wire payload.
pub fn decode_sync_frame_wire(wire: &[u8]) -> Result<MeshSyncFrame, UiError> {
    if !authorize_pre_decompression_wire_frame(true, wire.len(), MAX_SYNC_FRAME_BYTES) {
        return Err(UiError::LiveMesh("pre-decompression wire frame gate rejected empty or oversized payload".into())); }
    let decompressed = decompress_myz9_zeroizing(wire, MAX_SYNC_FRAME_DECOMPRESSED_BYTES)?;
    ciborium::from_reader(decompressed.as_slice()).map_err(|e| UiError::LiveMesh(format!("decode MeshSyncFrame CBOR: {e}"))) }
pub(crate) fn encode_dht_rpc_chunks(frame: &MeshSyncFrame) -> Option<Vec<Vec<u8>>> { let raw = encode_sync_frame_wire(frame).ok()?;
    let slices: Vec<&[u8]> = if raw.is_empty() { vec![&[]] } else { raw.chunks(MAX_SYNC_CHUNK_SLICE).collect() };
    let total_chunks = slices.len(); if total_chunks > usize::from(u16::MAX) { return None; }
    let rpc_id = DHT_RPC_ID_SEQ.fetch_add(1, Ordering::Relaxed); let mut out = Vec::with_capacity(total_chunks);
    for (idx, slice) in slices.into_iter().enumerate() {
        let chunk = DhtRpcWireChunk { rpc_id, chunk_idx: idx as u16, total_chunks: total_chunks as u16, data: slice.to_vec() };
        let mut cbor = Vec::with_capacity(slice.len() + 128); ciborium::into_writer(&chunk, &mut cbor).ok()?;
        pad_cbor_to_128b_quantum(&mut cbor, 1_024).ok()?; let pkt = seal_whitened_wire_frame(WIRE_DHT_RPC, &cbor).ok()?;
        out.push(pkt); } Some(out) } pub(crate) fn encode_discovery_bytes(msg: &DiscoveryWireMsg) -> Option<Vec<u8>> {
    let mut cbor = Vec::with_capacity(256); ciborium::into_writer(msg, &mut cbor).ok()?;
    pad_cbor_to_128b_quantum(&mut cbor, MAX_QUANTUM_CBOR_BODY_BYTES).ok()?; seal_whitened_wire_frame(WIRE_DISCOVERY, &cbor).ok() }
pub(crate) fn encode_social_relay_bytes(msg: &SocialRelayPacket) -> Option<Vec<u8>> {
    let mut cbor = Vec::with_capacity(128 + msg.inner_slice.len()); ciborium::into_writer(msg, &mut cbor).ok()?;
    pad_cbor_to_128b_quantum(&mut cbor, MAX_QUANTUM_CBOR_BODY_BYTES).ok()?; seal_whitened_wire_frame(WIRE_SOCIAL_RELAY, &cbor).ok()
} pub(crate) fn wrap_in_social_relay_packets( blinded_target_tag: [u8; 32], ephem_return_token: [u8; 16], ttl: u8, inner_pkt: &[u8],
) -> Vec<Vec<u8>> { let mut packet_id = [0u8; 16]; if fill_random_bytes(&mut packet_id).is_err() { return Vec::new(); }
    let encode_with_slice_cap = |slice_cap: usize| -> Option<Vec<Vec<u8>>> {
        let slices: Vec<&[u8]> = if inner_pkt.is_empty() { vec![&[]] } else { inner_pkt.chunks(slice_cap).collect() };
        let frag_total = slices.len() as u16; let mut out = Vec::with_capacity(slices.len());
        for (idx, slice) in slices.into_iter().enumerate() { let rel = SocialRelayPacket { packet_id, blinded_target_tag,
                ephem_return_token, ttl, wave_energy_q16: INITIAL_WAVE_ENERGY_Q16, frag_idx: idx as u16, frag_total,
                inner_slice: slice.to_vec(), }; let w = encode_social_relay_bytes(&rel)?;
            if w.len() + RELAY_AUTH_MIN_OVERHEAD_BYTES + RELAY_AUTH_MAX_SIP022_PAD > MAX_OUTER_UDP_PAYLOAD { return None; }
            out.push(w); } Some(out) };
    encode_with_slice_cap(MAX_RELAY_INNER_SLICE).or_else(|| encode_with_slice_cap(960)).unwrap_or_default() }
pub(crate) fn compute_legacy_rendezvous_auth_digest(
    blinded_target_tag: &[u8; 32],
    timestamp_s: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(blinded_target_tag);
    hasher.update(&timestamp_s.to_le_bytes());
    *hasher.finalize().as_bytes()
}
pub fn build_rendezvous_register_wire(
    rvz_master_secret: &[u8; 32], blinded_target_tag: [u8; 32], timestamp_s: u64, reflect_req: bool, ) -> Option<Vec<u8>> {
    let auth_digest = compute_legacy_rendezvous_auth_digest(&blinded_target_tag, timestamp_s);
    let (slot_seed, slot_vk) = derive_rendezvous_slot_keypair(rvz_master_secret, &blinded_target_tag);
    let (sig_r, sig_s) = sign_rendezvous_register_proof(&slot_seed, &blinded_target_tag, timestamp_s, reflect_req);
    encode_discovery_bytes(&DiscoveryWireMsg::RendezvousRegister {
        blinded_target_tag,
        timestamp_s,
        reflect_req,
        auth_digest,
        slot_vk,
        sig_r,
        sig_s,
    })
}
#[must_use] pub fn decode_discovery_stun_pong(inner_body: &[u8]) -> Option<String> {
    match ciborium::from_reader::<DiscoveryWireMsg, _>(inner_body).ok()? {
        DiscoveryWireMsg::PeerStunPong { observed_addr } => Some(observed_addr),
        _ => None,
    }
} pub(crate) fn mint_command_permit_batch(
    fsm: &mut VerifiedTransportMachine,
    mut replenish_peer: Option<[u8; 32]>,
    total_permits: usize,
    max_wire_bytes: u16,
    frame_class: u8,
) -> Vec<VerifiedEmitPermit> {
    if total_permits == 0 {
        if replenish_peer.is_some() {
            let _ = fsm.step_authenticated_or_command_emit(replenish_peer, 0, max_wire_bytes, frame_class);
        }
        return Vec::new();
    }
    let mut out = Vec::with_capacity(total_permits);
    while out.len() < total_permits {
        let chunk = (total_permits - out.len()).min(256);
        let batch = fsm.step_authenticated_or_command_emit(replenish_peer.take(), chunk, max_wire_bytes, frame_class);
        if batch.is_empty() {
            break;
        }
        out.extend(batch);
    }
    out
}

pub(crate) fn pair_dgrams_with_command_permits(
    fsm: &mut VerifiedTransportMachine,
    replenish_peer: Option<[u8; 32]>,
    dgrams: Vec<(SocketAddr, Vec<u8>)>,
    frame_class: u8,
) -> Vec<PermittedDatagram> {
    let permits = mint_command_permit_batch(fsm, replenish_peer, dgrams.len(), MAX_PERMIT_WIRE_BYTES, frame_class);
    dgrams
        .into_iter()
        .zip(permits)
        .map(|((dst, bytes), permit)| (dst, bytes, permit))
        .collect()
}

pub(crate) async fn send_rendezvous_register_tag(
    router: &UdpTxRouter,
    blinded_target_tag: [u8; 32],
    reflect_req: bool,
    targets: &[SocketAddr],
    permits: &mut Vec<VerifiedEmitPermit>,
) {
    if targets.is_empty() || permits.is_empty() {
        return;
    }
    let ts = spacetime_s_from_atomic(&router.mesh_clock_offset_ms);
    let master = router.rvz_master_secret_snapshot();
    let Some(wire) = build_rendezvous_register_wire(&master, blinded_target_tag, ts, reflect_req) else {
        return;
    };
    for (idx, &dst) in targets.iter().enumerate() {
        let Some(permit) = permits.pop() else {
            break;
        };
        if idx == 0 {
            router.send_permitted(permit, &wire, dst).await;
        } else {
            let fresh = rewrap_whitened_wire_frame(&wire);
            router.send_permitted(permit, &fresh, dst).await;
        }
    }
}
pub(crate) async fn send_rendezvous_register_with_extras(
    local_pid: [u8; 32],
    router: &UdpTxRouter,
    targets: &[SocketAddr],
    extra_tags: &[[u8; 32]],
    permits: &mut Vec<VerifiedEmitPermit>,
) {
    let _ = FRAME_CLASS_LEASE_REGISTER;
    send_rendezvous_register_tag(router, derive_blinded_relay_target_tag(&local_pid), true, targets, permits).await;
    for &extra_tag in extra_tags {
        send_rendezvous_register_tag(router, extra_tag, false, targets, permits).await;
    }
}
pub(crate) fn spawn_dcutr_probe_trigger(router: UdpTxRouter, trig: DcutrProbeTrigger) {
    tokio::spawn(async move {
        if trig.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(trig.delay_ms)).await;
        }
        if let Some(wire) = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe {
            probe_nonce: trig.probe_nonce,
        }) {
            router.send_permitted(trig.permit, &wire, trig.target_addr).await;
        }
    });
}
/// Paces large multi-chunk UDP bursts (>12 datagrams) so 128 KiB dyadic PQ bundles
/// (~205 datagrams ≈ 225 KiB) yield to the reactor without overflowing OS `SO_RCVBUF` (~212 KiB),
/// while keeping <=12-chunk messages completely unthrottled (0 µs delay).
pub(crate) async fn send_dgrams_throttled(router: &UdpTxRouter, dgrams: Vec<PermittedDatagram>) {
    let total = dgrams.len();
    for (idx, (addr, dgram, permit)) in dgrams.into_iter().enumerate() {
        router.send_permitted(permit, &dgram, addr).await;
        if total > 12 && (idx + 1) % 6 == 0 {
            tokio::time::sleep(Duration::from_micros(600)).await;
        }
    }
}
pub(crate) async fn blast_wire_and_relay(
    router: &UdpTxRouter,
    targets: &[SocketAddr],
    relay: Option<(SocketAddr, [u8; 32], [u8; 16])>,
    wire: &[u8],
    permits: &mut Vec<VerifiedEmitPermit>,
) {
    let _ = FRAME_CLASS_SOCIAL_RELAY;
    if let Some((via, target_tag, ret_tok)) = relay {
        for rpkt in wrap_in_social_relay_packets(target_tag, ret_tok, MAX_ROUTED_RELAY_TTL, wire) {
            let Some(permit) = permits.pop() else {
                return;
            };
            router.send_permitted(permit, &rpkt, via).await;
        }
    }
    for (idx, &paddr) in targets.iter().enumerate() {
        let Some(permit) = permits.pop() else {
            return;
        };
        if idx == 0 {
            router.send_permitted(permit, wire, paddr).await;
        } else {
            let fresh = rewrap_whitened_wire_frame(wire);
            router.send_permitted(permit, &fresh, paddr).await;
        }
    }
}
pub(crate) fn select_punch_targets(candidates: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut selected: Vec<SocketAddr> = candidates.iter().copied().filter(|c| !is_dummy_or_unusable_direct_addr(c)).take(4).collect();
    for &c in candidates { if LinkMedium::classify(&c, false).is_proximity_l2() && !selected.contains(&c) { selected.push(c); } }
    selected } pub(crate) fn session_osmotic_potential(sess: &PeerSession) -> u64 {
    let conductance = hyphal_conductance_q16(sess.rx_packets, sess.tx_counter).max(1);
    let direct_bonus: u64 = if sess.is_direct_verified() { 16_384 } else { 0 };
    let idle_decay: u64 = sess.last_rx_instant.elapsed().as_secs().saturating_mul(16);
    conductance.saturating_add(direct_bonus).saturating_sub(idle_decay) }
pub(crate) fn is_stale_ble_only_session(sess: &PeerSession, now: Instant) -> bool {
    LinkMedium::classify(&sess.addr, false).is_proximity_l2() && sess.relay_via.is_none() && sess.ip_fallback_addr.is_none()
        && now.saturating_duration_since(sess.last_rx_instant) > Duration::from_secs(4) }
pub(crate) fn session_has_direct_or_relay_path(sess: &PeerSession) -> bool { if is_stale_ble_only_session(sess, Instant::now()) {
        return false; } sess.relay_via.is_some() || sess.ip_fallback_addr.is_some_and(|a| !is_dummy_or_unusable_direct_addr(&a))
        || !is_dummy_or_unusable_direct_addr(&sess.addr) }
pub(crate) fn is_healthy_live_session(sess: &PeerSession, now: Instant) -> bool {
    if sess.lifecycle.is_closing() || sess.last_delivery_failed || sess.adjacency_tier == mycelium_bgp::AdjacencyTier::EphemeralDirect {
        return false;
    }
    if let SessionRole::TransitOnly { expires_at } = sess.role && now >= expires_at { return false; }
    if sess.is_parked_cold() && session_has_direct_or_relay_path(sess) { return true; }
    if is_stale_ble_only_session(sess, now) { return false; }
    now.saturating_duration_since(sess.last_rx_instant) <= Duration::from_secs(135)
        || now.saturating_duration_since(sess.last_outbound_acked_instant) <= Duration::from_secs(135) }
pub(crate) fn oldest_unacked_outbound_at(sess: &PeerSession) -> Option<Instant> {
    sess.outbound_transfers.iter().map(|t| t.last_tx).min() }
pub(crate) fn maybe_downgrade_stale_direct_verification(sess: &mut PeerSession) { let now = Instant::now();
    let oldest = oldest_unacked_outbound_at(sess);
    let oldest_age_ms = oldest.map_or(0, |t| now.saturating_duration_since(t).as_millis() as u64);
    let since_ok_ms = sess.last_direct_outbound_ok_instant.map_or(u64::MAX, |t| now.saturating_duration_since(t).as_millis() as u64);
    if evaluate_arq_timeout_and_direct_health_fsm(
        sess.is_direct_verified(),
        oldest.is_some(),
        oldest_age_ms,
        since_ok_ms,
        sess.pto_ms,
        0,
        0,
    )
    .0
    {
        sess.downgrade_to_relayed(false); } }
pub(crate) fn maybe_enqueue_direct_reachability_probe(sess: &mut PeerSession, dst: SocketAddr, outbound: &mut Vec<(SocketAddr, Vec<u8>)>) {
    if sess.is_direct_verified() || !LinkMedium::classify(&dst, false).supports_ip_probing() || is_dummy_or_unusable_direct_addr(&dst) {
        return; } let now = Instant::now();
    if sess.last_direct_probe_at.is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(3)) { return; }
    let mut probe_nonce = [0u8; 16]; if fill_random_bytes(&mut probe_nonce).is_err() { return; }
    if let Some(probe_wire) = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe { probe_nonce }) {
        sess.last_direct_probe_at = Some(now); sess.record_probe_nonce(probe_nonce, dst, now); outbound.push((dst, probe_wire)); } }
pub(crate) fn wrap_stealth_chunk_cbor(sess: &mut PeerSession, chunk_cbor: &[u8]) -> Result<Vec<u8>, UiError> { let next_ctr =
        sess.tx_counter.checked_add(1).ok_or_else(|| UiError::LiveMesh("session tx_counter exhausted; rekey required".into()))?;
    let pad_len = quantum_align_pad_len(chunk_cbor.len(), usize::from(STEALTH_QUANTUM_PAD_BLOCK));
    let env = encode_stealth_envelope( &sess.keys.k_tx, &sess.keys.k_hp_tx, sess.keys.session_id, next_ctr, FrameType::AppSyncChunk,
        chunk_cbor, pad_len, None, )?; sess.tx_counter = next_ctr; seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE, &env) }
pub(crate) fn wrap_stealth_sync_arq(sess: &mut PeerSession, msg: &SyncArqMsg) -> Option<Vec<u8>> {
    let mut cbor = Zeroizing::new(Vec::with_capacity(96)); ciborium::into_writer(msg, &mut *cbor).ok()?;
    let next_ctr = sess.tx_counter.checked_add(1)?;
    let pad_len = quantum_align_pad_len(cbor.len(), usize::from(STEALTH_QUANTUM_PAD_BLOCK)); let env = encode_stealth_envelope(
        &sess.keys.k_tx, &sess.keys.k_hp_tx, sess.keys.session_id, next_ctr, FrameType::SyncArqControl, &cbor, pad_len, None, )
    .ok()?; sess.tx_counter = next_ctr; seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE, &env).ok() }
#[allow(clippy::too_many_arguments)] pub(crate) fn emit_session_wire_with_relay_fallback(
    sess: &PeerSession, wire: Vec<u8>, override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
    force_canonical_relay_tag: bool, force_relay_dual_send: bool, allow_unverified_direct: bool, out: &mut Vec<(SocketAddr, Vec<u8>)>,
) -> bool { emit_session_wire_with_policy_and_attempt( sess, wire, override_addr, fallback_bridge, force_canonical_relay_tag,
        force_relay_dual_send, allow_unverified_direct, false, 0, out, ) } #[allow(clippy::too_many_arguments)]
pub(crate) fn emit_session_wire_with_policy(
    sess: &PeerSession, wire: Vec<u8>, override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
    force_canonical_relay_tag: bool, force_relay_dual_send: bool, allow_unverified_direct: bool, proximity_only: bool,
    out: &mut Vec<(SocketAddr, Vec<u8>)>, ) -> bool { emit_session_wire_with_policy_and_attempt( sess, wire, override_addr,
        fallback_bridge, force_canonical_relay_tag, force_relay_dual_send, allow_unverified_direct, proximity_only, 0, out, ) }
#[allow(clippy::too_many_arguments)] pub(crate) fn emit_session_wire_with_policy_and_attempt(
    sess: &PeerSession, wire: Vec<u8>, override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
    force_canonical_relay_tag: bool, force_relay_dual_send: bool, allow_unverified_direct: bool, proximity_only: bool, tx_attempts: u32,
    out: &mut Vec<(SocketAddr, Vec<u8>)>, ) -> bool { let primary_dst = override_addr.unwrap_or(sess.addr);
    let primary_medium = classify_socket_link_medium(primary_dst, false, false); if proximity_only {
        if authorize_capsule_link_egress(&ScopePolicy::ProximityIsland, primary_medium.egress_tag())
            && !is_dummy_or_unusable_direct_addr(&primary_dst) { out.push((primary_dst, wire)); } return false; }
    let now = Instant::now(); let is_ble_link = primary_medium.is_proximity_l2();
    let ble_rx_stale = is_ble_link && now.saturating_duration_since(sess.last_rx_instant) > Duration::from_secs(4);
    let ip_fallback = (is_ble_link && ble_rx_stale && override_addr.is_none()) .then_some(sess.ip_fallback_addr) .flatten()
        .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(a));
    let norm_primary = unmap_socket_addr(primary_dst);
    let clean_fallback = fallback_bridge.filter(|fb| {
        crate::verified_transport_fsm::authorize_egress_fallback_bridge_fsm(unmap_socket_addr(*fb) == norm_primary)
    });
    let relay_hop = if is_ble_link && !force_relay_dual_send && !ble_rx_stale { None } else { sess.relay_via.or(clean_fallback) };
    let has_verified_session_relay = sess.relay_via.is_some()
        && sess.last_relayed_rx_instant.is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(25));
    let witness_only_parked = !is_ble_link && force_relay_dual_send && (sess.is_parked_cold() || sess.is_dcutr_active())
        && override_addr.is_none() && (is_dummy_or_unusable_direct_addr(&primary_dst) || tx_attempts == 0)
        && (has_verified_session_relay || relay_hop.is_some());
    let eff_path_state = sess.direct_path_state;
    let norm_via_opt = relay_hop.map(unmap_socket_addr);
    let via_matches_session_relay = norm_via_opt.is_some_and(|norm_via| {
        sess.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm_via)
    });
    let last_relayed_rx_fresh = sess
        .last_relayed_rx_instant
        .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(25));
    let distinct_fb = norm_via_opt.and_then(|norm_via| clean_fallback.filter(|fb| unmap_socket_addr(*fb) != norm_via));
    let (direct_state_allows, target_stage, use_canonical_relay_tag) = decide_egress_direct_and_relay_stage_fsm(
        eff_path_state.kernel_tag(),
        tx_attempts,
        eff_path_state.elapsed_ms(now),
        sess.pto_ms,
        via_matches_session_relay,
        last_relayed_rx_fresh,
        distinct_fb.is_some() && !witness_only_parked,
        force_canonical_relay_tag,
    );
    let should_emit_relay = relay_hop.is_some()
        && (witness_only_parked
            || force_relay_dual_send
            || ble_rx_stale
            || !sess.is_direct_verified()
            || oldest_unacked_outbound_at(sess)
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_millis(sess.pto_ms)));
    let resolved_relay_plan = relay_hop.filter(|_| should_emit_relay).map(|via| {
        let target_tag = if use_canonical_relay_tag {
            derive_blinded_relay_target_tag(&sess.peer_id)
        } else {
            sess.relay_blinded_target
        };
        let target_addr = match target_stage {
            RELAY_STAGE_TARGET_EPHEMERAL_VIA => via,
            RELAY_STAGE_TARGET_FALLBACK_BRIDGE => distinct_fb.unwrap_or(via),
            _ => via,
        };
        (target_addr, target_tag)
    });
    let primary_is_relay_hop = relay_hop.is_some_and(|rv| unmap_socket_addr(rv) == unmap_socket_addr(primary_dst));
    let skip_unverified_direct = primary_is_relay_hop
        || (!is_ble_link && !allow_unverified_direct && sess.relay_via.is_some() && !direct_state_allows && override_addr.is_none());
    if let Some(ip_fb) = ip_fallback { out.push((ip_fb, wire.clone()));
    } else if !witness_only_parked && !skip_unverified_direct && !is_dummy_or_unusable_direct_addr(&primary_dst) {
        out.push((primary_dst, wire.clone())); }
    let mut sent_via_relay = false;
    if let Some((target_addr, target_tag)) = resolved_relay_plan {
        let pkts = wrap_in_social_relay_packets(target_tag, sess.local_ephem_return_token, MAX_ROUTED_RELAY_TTL, &wire);
        if !pkts.is_empty() { sent_via_relay = true; }
        for rpkt in pkts { out.push((target_addr, rpkt)); }
    }
    sent_via_relay }
pub(crate) fn encode_wire_bytes_into_stealth_datagrams_with_tid_and_policy(
    sess: &mut PeerSession, transfer_id: u64, payload: &[u8], override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
    force_relay_dual_send: bool, proximity_only: bool, ) -> Result<Vec<(SocketAddr, Vec<u8>)>, UiError> {
    maybe_downgrade_stale_direct_verification(sess); let blake3_digest = blake3::hash(payload).as_bytes().to_vec();
    let total_len = payload.len() as u32; let total_chunks = payload.len().div_ceil(MAX_SYNC_CHUNK_SLICE).max(1) as u16;
    let mut out = Vec::with_capacity(usize::from(total_chunks));
    let slices: Vec<&[u8]> = if payload.is_empty() { vec![&[]] } else { payload.chunks(MAX_SYNC_CHUNK_SLICE).collect() };
    let mut cached_cbors = Vec::with_capacity(slices.len()); let mut any_sent_via_relay = false; let emitted_count = slices.len();
    for (idx, slice) in slices.into_iter().enumerate() { let pkt = ChunkedSyncPacket { transfer_id, chunk_idx: idx as u16,
            total_chunks, total_len, blake3_digest: blake3_digest.clone(), slice: slice.to_vec(), };
        let mut chunk_cbor = Vec::with_capacity(slice.len() + 96);
        ciborium::into_writer(&pkt, &mut chunk_cbor).map_err(|e| UiError::LiveMesh(format!("encode ChunkedSyncPacket: {e}")))?;
        cached_cbors.push(chunk_cbor.clone()); let wire = wrap_stealth_chunk_cbor(sess, &chunk_cbor)?;
        any_sent_via_relay |= emit_session_wire_with_policy( sess, wire, override_addr, fallback_bridge, false,
            force_relay_dual_send, true, proximity_only, &mut out, ); }
    let evict = bounded_cache_evict_count(sess.outbound_transfers.len(), 1, MAX_OUTBOUND_TRANSFER_CACHE_PER_PEER);
    for _ in 0..evict { sess.outbound_transfers.pop_front(); } sess.outbound_transfers.push_back(CachedOutboundTransfer {
        transfer_id, chunk_cbors: cached_cbors, next_unsent_chunk: emitted_count, last_tx: Instant::now(),
        sent_via_relay: any_sent_via_relay, tx_attempts: 0, }); Ok(out) } pub(crate) fn encode_wire_bytes_into_stealth_datagrams_with_tid(
    sess: &mut PeerSession, transfer_id: u64, payload: &[u8], override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
    force_relay_dual_send: bool, ) -> Result<Vec<(SocketAddr, Vec<u8>)>, UiError> {
    encode_wire_bytes_into_stealth_datagrams_with_tid_and_policy( sess, transfer_id, payload, override_addr, fallback_bridge,
        force_relay_dual_send, false, ) } pub(crate) fn encode_wire_bytes_into_stealth_datagrams(
    sess: &mut PeerSession, payload: &[u8], override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
) -> Result<Vec<(SocketAddr, Vec<u8>)>, UiError> { let transfer_id = sess.alloc_transfer_id();
    encode_wire_bytes_into_stealth_datagrams_with_tid(sess, transfer_id, payload, override_addr, fallback_bridge, false) }
pub(crate) fn session_should_preserve_ip_over_ble(sess: &PeerSession) -> bool {
    !LinkMedium::classify(&sess.addr, false).is_proximity_l2()
        && (sess.relay_via.is_some() || sess.last_ip_rx_instant.is_some_and(|t| t.elapsed() <= Duration::from_secs(12))) }
pub(crate) fn apply_stealth_rx_roaming(
    sess: &mut PeerSession, pid: [u8; 32], is_revoked: bool, src_addr: SocketAddr, src_is_ble: bool, is_direct_udp: bool,
    relayed_ctx: Option<RelayedHopCtx>,
) -> Option<(Option<SocketAddr>, Option<SocketAddr>)> {
    let now_rx = Instant::now();
    sess.last_rx_instant = now_rx;
    sess.last_delivery_failed = false;
    sess.rx_packets = sess.rx_packets.saturating_add(1);
    sess.availability_ewma_q16 = ((u64::from(sess.availability_ewma_q16) * 7 + 65_536) / 8) as u32;
    if src_is_ble {
        sess.ble_fallback_addr = Some(src_addr);
        let should_use_ble = !session_should_preserve_ip_over_ble(sess);
        if should_use_ble && authorize_roaming_addr_migration(is_revoked, true, true) {
            let old_addr = sess.addr;
            if !LinkMedium::classify(&old_addr, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(&old_addr) {
                sess.ip_fallback_addr = Some(old_addr);
            }
            sess.addr = src_addr;
            if old_addr != src_addr {
                sess.unsolicited_inbound_verified = false;
                sess.probe_state = ProbeState::Idle;
                return Some((Some(old_addr), Some(src_addr)));
            }
            return Some((None, Some(src_addr)));
        }
    } else if is_direct_udp && authorize_roaming_addr_migration(is_revoked, true, true) {
        sess.unpark_cold();
        sess.last_ip_rx_instant = Some(now_rx);
        sess.last_direct_ip_rx_instant = Some(now_rx);
        if !is_dummy_or_unusable_direct_addr(&src_addr) {
            sess.ip_fallback_addr = Some(src_addr);
        }
        let old_addr = sess.addr;
        sess.addr = src_addr;
        if old_addr != src_addr {
            let same_host_ip = unmap_socket_addr(old_addr).ip() == unmap_socket_addr(src_addr).ip();
            sess.reset_direct_probe_state_for_roam(same_host_ip);
            sess.enter_optimistic_direct(now_rx);
            return Some((Some(old_addr), Some(src_addr)));
        }
        sess.enter_optimistic_direct(now_rx);
        return Some((None, Some(src_addr)));
    } else if let Some(rctx) = relayed_ctx {
        let norm_via = unmap_socket_addr(rctx.via_addr);
        let matches_current_relay_via = sess.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm_via);
        let matches_peer_direct_ip = sess.ip_fallback_addr.is_some_and(|ip| unmap_socket_addr(ip) == norm_via)
            || (!LinkMedium::classify(&sess.addr, false).is_proximity_l2()
                && unmap_socket_addr(sess.addr) == norm_via);
        let is_self_direct_peer =
            classify_relayed_rx_self_direct_fsm(matches_current_relay_via, matches_peer_direct_ip);
        sess.last_ip_rx_instant = Some(now_rx);
        if is_self_direct_peer {
            sess.unpark_cold();
            sess.last_direct_ip_rx_instant = Some(now_rx);
            sess.enter_optimistic_direct(now_rx);
        } else {
            sess.last_relayed_rx_instant = Some(now_rx);
            sess.relay_via = Some(rctx.via_addr);
            sess.relay_blinded_target = rctx.reply_blinded_tag;
            if sess.last_direct_ip_rx_instant.is_none_or(|t| t.elapsed() > Duration::from_secs(6)) {
                let keep_parked = sess.is_parked_cold();
                sess.downgrade_to_relayed(keep_parked);
            }
            if LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                let old_addr = sess.addr;
                sess.addr = rctx.via_addr;
                sess.downgrade_to_relayed(false);
                if old_addr != rctx.via_addr {
                    sess.probe_state = ProbeState::Idle;
                    return Some((Some(old_addr), None));
                }
            }
        }
    }
    let _ = pid;
    None
}
pub(crate) fn update_arq_rx_path(
    sess: &mut PeerSession, pid: [u8; 32], src_addr: SocketAddr, is_direct_udp: bool, relayed_ctx: Option<RelayedHopCtx>,
    outbound: &mut Vec<(SocketAddr, Vec<u8>)>,
) -> Option<([u8; 32], SocketAddr, Option<SocketAddr>)> {
    let now = Instant::now();
    sess.last_rx_instant = now;
    sess.last_delivery_failed = false;
    sess.last_outbound_acked_instant = now;
    sess.availability_ewma_q16 = ((u64::from(sess.availability_ewma_q16) * 7 + 65_536) / 8) as u32;
    if let Some(rctx) = relayed_ctx {
        let norm_via = unmap_socket_addr(rctx.via_addr);
        let matches_current_relay_via = sess.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm_via);
        let matches_peer_direct_ip = sess.ip_fallback_addr.is_some_and(|ip| unmap_socket_addr(ip) == norm_via)
            || (!LinkMedium::classify(&sess.addr, false).is_proximity_l2()
                && unmap_socket_addr(sess.addr) == norm_via);
        let is_self_direct_peer =
            classify_relayed_rx_self_direct_fsm(matches_current_relay_via, matches_peer_direct_ip);
        sess.last_ip_rx_instant = Some(now);
        if is_self_direct_peer {
            sess.last_direct_ip_rx_instant = Some(now);
            sess.last_direct_outbound_ok_instant = Some(now);
        } else {
            sess.last_relayed_rx_instant = Some(now);
            sess.relay_via = Some(rctx.via_addr);
            sess.relay_blinded_target = rctx.reply_blinded_tag;
            if LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                let old_addr = sess.addr;
                sess.addr = rctx.via_addr;
                sess.downgrade_to_relayed(false);
                if old_addr != rctx.via_addr {
                    sess.probe_state = ProbeState::Idle;
                    return Some((pid, old_addr, None));
                }
            }
        }
    } else if is_direct_udp {
        if sess.is_parked_cold() && !sess.is_dcutr_active() {
            return None;
        }
        sess.last_ip_rx_instant = Some(now);
        sess.last_direct_ip_rx_instant = Some(now);
        if !LinkMedium::classify(&src_addr, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(&src_addr) {
            sess.ip_fallback_addr = Some(src_addr);
        }
        let old_addr = sess.addr;
        sess.addr = src_addr;
        sess.unpark_cold();
        if old_addr != src_addr {
            let same_host_ip = unmap_socket_addr(old_addr).ip() == unmap_socket_addr(src_addr).ip();
            sess.reset_direct_probe_state_for_roam(same_host_ip);
            sess.enter_optimistic_direct(now);
            maybe_enqueue_direct_reachability_probe(sess, src_addr, outbound);
            return Some((pid, old_addr, Some(src_addr)));
        }
        sess.enter_optimistic_direct(now);
        maybe_enqueue_direct_reachability_probe(sess, src_addr, outbound);
    }
    None
} pub(crate) fn emit_session_sync_ack(
    sess: &mut PeerSession, transfer_id: u64, fallback_bridge: Option<SocketAddr>, outbound: &mut Vec<(SocketAddr, Vec<u8>)>, ) {
    let sid = sess.keys.session_id;
    if let Some(ack_w) = wrap_stealth_sync_arq(sess, &SyncArqMsg::SyncAck { session_id: sid, transfer_id }) {
        let _ = emit_session_wire_with_relay_fallback(sess, ack_w, None, fallback_bridge, false, false, true, outbound); } }
async fn drain_decoy_until_eof<R: tokio::io::AsyncRead + Unpin>(reader: &mut R, max_wait: Duration) -> usize {
    let mut sink = [0u8; 2_048]; let mut drained = 0usize;
    let drain_cap = Duration::from_millis(SIP022_DECOY_DRAIN_TIMEOUT_MS).min(max_wait);
    let deadline = tokio::time::Instant::now() + drain_cap; loop {
        let read_cap = sip022_decoy_drain_next_read_len(drained, sink.len()); if read_cap == 0 { break; }
        let (read_bytes, timed_out) = if tokio::time::Instant::now() >= deadline { (0, true) } else {
            match tokio::time::timeout_at(deadline, reader.read(&mut sink[..read_cap])).await { Ok(Ok(n)) => (n, false),
                Ok(Err(_)) => (0, false), Err(_) => (0, true), } };
        let (next_drained, should_continue) = sip022_decoy_drain_step(drained, read_bytes, timed_out); drained = next_drained;
        if !should_continue { break; } } drained }
async fn read_tls_record_exact(reader: &mut tokio::net::tcp::OwnedReadHalf, handshake_timeout: Duration) -> Result<(u8, Vec<u8>), UiError> {
    tokio::time::timeout(handshake_timeout, async { let mut hdr = [0u8; 5];
        reader.read_exact(&mut hdr).await.map_err(|e| UiError::LiveMesh(format!("shadow_tcp read TLS hdr failed: {e}")))?;
        if hdr[1..3] != TLS_RECORD_VERSION { return Err(UiError::LiveMesh("shadow_tcp invalid TLS record version".into())); }
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]])); if len == 0 || len > TLS_MAX_RECORD_PAYLOAD {
            return Err(UiError::LiveMesh("shadow_tcp TLS record length out of range".into())); } let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await.map_err(|e| UiError::LiveMesh(format!("shadow_tcp read TLS body failed: {e}")))?;
        let mut full = Vec::with_capacity(5 + len); full.extend_from_slice(&hdr); full.extend_from_slice(&body); Ok((hdr[0], full))
    }) .await .map_err(|_| UiError::LiveMesh("shadow_tcp read TLS record timed out".into()))? }
fn random_sip022_padding_len() -> Result<usize, UiError> { let mut b = [0u8; 1]; fill_random_bytes(&mut b)?;
    Ok(16 + (usize::from(b[0]) % 113)) }
pub(crate) async fn shadow_tcp_handshake_client(
    stream: TcpStream, psk: [u8; 32], now_s: u64, handshake_timeout: Duration,
) -> Result<(Sip022WriteHalf, Sip022ReadHalf, tokio::net::tcp::OwnedReadHalf, tokio::net::tcp::OwnedWriteHalf), UiError> {
    tokio::time::timeout(handshake_timeout, async {
        let _ = stream.set_nodelay(true);
        let (mut tcp_r, mut tcp_w) = stream.into_split();
        let ch = ShadowTlsHandshakeCarrier::build_client_hello_record(SHADOW_TLS_COVER_SNI, &psk)
            .map_err(|e| UiError::LiveMesh(format!("shadow_tcp build ClientHello failed: {e}")))?;
        tcp_w.write_all(&ch).await.map_err(|e| UiError::LiveMesh(format!("shadow_tcp write ClientHello failed: {e}")))?;
        tcp_w.flush().await.map_err(|e| UiError::LiveMesh(format!("shadow_tcp flush ClientHello failed: {e}")))?;
        let (sh_ct, sh_rec) = read_tls_record_exact(&mut tcp_r, handshake_timeout).await?;
        if sh_ct != TLS_CONTENT_HANDSHAKE || sh_rec.len() < 5 + 4 + 2 + 32 || sh_rec[5] != 0x02 || ch.len() < 76 {
            return Err(UiError::LiveMesh("shadow_tcp invalid ServerHello carrier".into()));
        }
        let mut tag_in = [0u8; 64];
        tag_in[..32].copy_from_slice(&ch[11..43]);
        tag_in[32..64].copy_from_slice(&ch[44..76]);
        let expected_mac = keyed_mac(&psk, &tag_in);
        if !bool::from(sh_rec[27..43].ct_eq(&expected_mac[..16])) {
            return Err(UiError::LiveMesh("shadow_tcp ServerHello MAC mismatch".into()));
        }
        let (ccs_ct, _) = read_tls_record_exact(&mut tcp_r, handshake_timeout).await?;
        if ccs_ct != TLS_CONTENT_CCS {
            return Err(UiError::LiveMesh("shadow_tcp missing ChangeCipherSpec carrier".into()));
        }
        let pad_len = random_sip022_padding_len()?;
        let sip_w = write_sip022_initial_flight_writer(&mut tcp_w, &psk, SIP022_HEADER_TYPE_CLIENT, now_s, b"myc-shadow-tcp", pad_len)
            .await
            .map_err(|e| UiError::LiveMesh(format!("shadow_tcp client initial flight failed: {e}")))?;
        let peer_hdr = read_sip022_peer_header_or_drain(&mut tcp_r, &mut tcp_w, &psk, SIP022_HEADER_TYPE_SERVER, now_s)
            .await
            .map_err(|e| UiError::LiveMesh(format!("shadow_tcp server header failed: {e}")))?;
        let (sip_r, _) = peer_hdr.into_read_half();
        Ok((sip_w, sip_r, tcp_r, tcp_w))
    })
    .await
    .map_err(|_| UiError::LiveMesh("shadow_tcp client handshake timed out".into()))?
}
pub(crate) async fn shadow_tcp_handshake_server(
    stream: TcpStream, psk: [u8; 32], now_s: u64, handshake_timeout: Duration,
) -> Result<(Sip022WriteHalf, Sip022ReadHalf, tokio::net::tcp::OwnedReadHalf, tokio::net::tcp::OwnedWriteHalf), UiError> {
    tokio::time::timeout(handshake_timeout, async {
        let _ = stream.set_nodelay(true);
        let (mut tcp_r, mut tcp_w) = stream.into_split();
        let (ch_ct, ch_rec) = read_tls_record_exact(&mut tcp_r, handshake_timeout).await?;
        if ch_ct != TLS_CONTENT_HANDSHAKE || ShadowTlsHandshakeCarrier::verify_client_hello_record(&ch_rec, &psk).is_err() {
            let _ = tcp_w.shutdown().await;
            let _ = drain_decoy_until_eof(&mut tcp_r, handshake_timeout).await;
            return Err(UiError::LiveMesh("shadow_tcp ClientHello verification failed".into()));
        }
        let sh_ccs = ShadowTlsHandshakeCarrier::build_server_hello_and_ccs(&ch_rec, &psk)
            .map_err(|e| UiError::LiveMesh(format!("shadow_tcp build ServerHello failed: {e}")))?;
        tcp_w.write_all(&sh_ccs).await.map_err(|e| UiError::LiveMesh(format!("shadow_tcp write ServerHello failed: {e}")))?;
        tcp_w.flush().await.map_err(|e| UiError::LiveMesh(format!("shadow_tcp flush ServerHello failed: {e}")))?;
        let peer_hdr = read_sip022_peer_header_or_drain(&mut tcp_r, &mut tcp_w, &psk, SIP022_HEADER_TYPE_CLIENT, now_s)
            .await
            .map_err(|e| UiError::LiveMesh(format!("shadow_tcp client header failed: {e}")))?;
        let (sip_r, _) = peer_hdr.into_read_half();
        let pad_len = random_sip022_padding_len()?;
        let sip_w = write_sip022_initial_flight_writer(&mut tcp_w, &psk, SIP022_HEADER_TYPE_SERVER, now_s, b"myc-shadow-tcp", pad_len)
            .await
            .map_err(|e| UiError::LiveMesh(format!("shadow_tcp server initial flight failed: {e}")))?;
        Ok((sip_w, sip_r, tcp_r, tcp_w))
    })
    .await
    .map_err(|_| UiError::LiveMesh("shadow_tcp server handshake timed out".into()))?
}

#[cfg(test)]
mod tests {
    use super::super::endpoints::ble_virtual_socket_addr;
    use super::*;
    use mycelium_crypto::{SuiteId, substrate_for_suite};
    use mycelium_wire::shadow_tcp::SIP022_MAX_TIMESTAMP_SKEW_SECS;
    use mycelium_wire::{CookieChallenge64B, decode_stealth_envelope};
    use std::collections::HashSet;

    #[test]
    fn link_medium_classifies_direct_proximity_and_relay_consistently() {
        let lan_v4: SocketAddr = "192.168.1.42:42819".parse().unwrap();
        let mcast_v4: SocketAddr = "239.255.77.89:42820".parse().unwrap();
        let mcast_v6: SocketAddr = "[ff02::4d59:4345]:42820".parse().unwrap();
        let wan_v4: SocketAddr = "203.0.113.10:42819".parse().unwrap();
        let wan_v6: SocketAddr = "[2001:db8::1]:42819".parse().unwrap();
        let link_local_v6: SocketAddr = "[fe80::1]:42819".parse().unwrap();
        let ble_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let ble_u64 = u64::from_be_bytes(ble_id);
        let ble_addr = ble_virtual_socket_addr(ble_id);

        assert_eq!(LinkMedium::classify(&lan_v4, false), LinkMedium::LanMulticast);
        assert_eq!(LinkMedium::classify(&mcast_v4, false), LinkMedium::LanMulticast);
        assert_eq!(LinkMedium::classify(&mcast_v6, false), LinkMedium::LanMulticast);
        assert_eq!(LinkMedium::classify(&link_local_v6, false), LinkMedium::LanMulticast);
        assert_eq!(LinkMedium::classify(&wan_v4, false), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&wan_v6, false), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&lan_v4, true), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&ble_addr, false), LinkMedium::BleProximity(ble_u64));
        assert_eq!(LinkMedium::classify(&ble_addr, true), LinkMedium::BleProximity(ble_u64));
        let wifi_med = classify_socket_link_medium(lan_v4, false, true);
        assert!(matches!(wifi_med, LinkMedium::WifiProximity(_)));

        assert_eq!(LinkMedium::BleProximity(ble_u64).egress_tag(), LINK_MEDIUM_BLE_PROXIMITY);
        assert_eq!(wifi_med.egress_tag(), LINK_MEDIUM_WIFI_PROXIMITY);
        assert_eq!(LinkMedium::LanMulticast.egress_tag(), LINK_MEDIUM_LAN_MULTICAST);
        assert_eq!(LinkMedium::WanOverlay.egress_tag(), LINK_MEDIUM_WAN_OVERLAY);

        for pol in [ScopePolicy::ProximityIsland, ScopePolicy::ProximityBlindCustody] {
            assert!(LinkMedium::BleProximity(ble_u64).allows_capsule_policy(&pol));
            assert!(wifi_med.allows_capsule_policy(&pol));
            assert!(LinkMedium::LanMulticast.allows_capsule_policy(&pol));
            assert!(!LinkMedium::WanOverlay.allows_capsule_policy(&pol));
        }
        assert!(LinkMedium::WanOverlay.allows_capsule_policy(&ScopePolicy::AuthorContacts1Hop));
        assert!(LinkMedium::WanOverlay.allows_capsule_policy(&ScopePolicy::BlindCustody));

        assert!(LinkMedium::LanMulticast.supports_ip_probing());
        assert!(LinkMedium::LanMulticast.supports_witness_election());
        assert!(!LinkMedium::LanMulticast.is_proximity_l2());
        assert!(LinkMedium::BleProximity(ble_u64).is_proximity_l2());
        assert!(!LinkMedium::BleProximity(ble_u64).supports_ip_probing());
        assert!(!LinkMedium::BleProximity(ble_u64).supports_witness_election());
        assert!(wifi_med.is_proximity_l2());
        assert!(!wifi_med.supports_ip_probing());
        assert!(!wifi_med.supports_witness_election());
        assert!(!LinkMedium::WanOverlay.is_proximity_l2());

        let mut beacon = L2CustodyBeacon64 {
            cap_flags: 0x07,
            aperture_k: 4,
            iblt_root_8b: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18],
            locus_prefix_4b: [1, 2, 3, 4],
            unicast_port: 42_819,
            mailbox_bloom_40b: [0u8; 40],
        };
        let local_digest = l2_beacon_rolling_digest_128(&beacon);
        assert!(!should_open_proximity_sync_for_beacon(local_digest, &beacon));
        let mut same_sketch_other_peer = beacon;
        same_sketch_other_peer.unicast_port = 55_555;
        same_sketch_other_peer.locus_prefix_4b = [9, 8, 7, 6];
        assert!(!should_open_proximity_sync_for_beacon(local_digest, &same_sketch_other_peer));
        beacon.iblt_root_8b[0] ^= 0x01;
        assert!(should_open_proximity_sync_for_beacon(local_digest, &beacon));
        beacon.iblt_root_8b[0] ^= 0x01;
        beacon.insert_tag_hint(&[0x55u8; 32]);
        assert!(should_open_proximity_sync_for_beacon(local_digest, &beacon));
    }

    #[test]
    fn open_mesh_sync_frame_preserves_unknown_future_cbor_and_session_role_quarantine() {
        let mut future_cbor = Vec::new();
        let future_val = ciborium::Value::Map(vec![(
            ciborium::Value::Text("FutureQuantumFrameV9".into()),
            ciborium::Value::Array(vec![ciborium::Value::Integer(777.into()), ciborium::Value::Bytes(vec![1, 2, 3, 4])]),
        )]);
        ciborium::into_writer(&future_val, &mut future_cbor).expect("encode future cbor");
        let compressed = compress_myz9_zeroizing(&future_cbor, MAX_SYNC_FRAME_DECOMPRESSED_BYTES).expect("compress future cbor");
        let decoded = decode_sync_frame_wire(&compressed).expect("open enum decodes unknown");
        assert!(matches!(decoded, MeshSyncFrame::Unknown { .. }));
        let reencoded = encode_sync_frame_wire(&decoded).expect("reencode unknown");
        let roundtripped = decode_sync_frame_wire(&reencoded).expect("roundtrip unknown");
        if let (MeshSyncFrame::Unknown { raw_cbor: a }, MeshSyncFrame::Unknown { raw_cbor: b }) = (&decoded, &roundtripped) {
            assert_eq!(a, b);
        } else {
            panic!("expected Unknown variant");
        }

        let transit_role = SessionRole::TransitOnly { expires_at: Instant::now() + Duration::from_secs(60) };
        assert!(!authorize_sync_frame_for_session_role(
            transit_role,
            &MeshSyncFrame::WantManifest { root_id: [1; 32], expected_epoch: 1, expected_digest: [2; 32] }
        ));
        assert!(authorize_sync_frame_for_session_role(transit_role, &MeshSyncFrame::DhtGetAuthor { key: [3; 32] }));
        assert!(authorize_sync_frame_for_session_role(
            SessionRole::SocialPeer,
            &MeshSyncFrame::WantManifest { root_id: [1; 32], expected_epoch: 1, expected_digest: [2; 32] }
        ));
    }

    #[test]
    fn sharded_time_bounded_replay_filter_isolates_clients_from_clock_floor_poisoning() {
        let filter = TimeBoundedReplayFilter::new(MAX_RELAY_AUTH_REPLAY_ENTRIES);
        assert_eq!(filter.shards.len(), 64);
        assert_eq!(filter.shards[0].lock().unwrap().capacity_limit(), 256);
        let now_s = 1_760_000_100;

        // One fast-clock client flooding an entire shard at +295s MUST NOT poison slightly lagging clients (-20s).
        for i in 0..300u16 {
            let mut tok = [0u8; 24];
            tok[0] = 0xAA;
            tok[8] = 0x55;
            tok[16] = 0x33;
            tok[1..3].copy_from_slice(&i.to_le_bytes());
            assert_eq!(filter.check_and_record_admissible(now_s, now_s + 295, &tok), (true, false));
        }

        // Exact 24-byte token replay within the shard is rejected.
        let mut recent_tok = [0u8; 24];
        recent_tok[0] = 0xAA;
        recent_tok[8] = 0x55;
        recent_tok[16] = 0x33;
        recent_tok[1..3].copy_from_slice(&299u16.to_le_bytes());
        assert_eq!(filter.check_and_record_admissible(now_s, now_s + 295, &recent_tok), (false, true));

        // A slightly lagging honest client (-20s) landing in the SAME shard is still admitted!
        let mut lagging_tok = [0u8; 24];
        lagging_tok[0] = 0xAA;
        lagging_tok[8] = 0x55;
        lagging_tok[16] = 0x33;
        lagging_tok[4] = 0x99;
        assert_eq!(filter.check_and_record_admissible(now_s, now_s - 20, &lagging_tok), (true, false));

        // Out-of-skew (> 300s) is rejected cleanly as clock skew (not replay) and NOT recorded.
        let mut skew_tok = [0u8; 24];
        skew_tok[4] = 0x77;
        assert_eq!(filter.check_and_record_admissible(now_s, now_s - 301, &skew_tok), (false, false));
        assert_eq!(filter.check_and_record_admissible(now_s, now_s + 301, &skew_tok), (false, false));
    }

    #[test]
    fn amnezia_frames_stealth_arq_relay_mtu_and_collector_lowest_missing_contracts() {
        let payload = b"0123456789abcdef_plaintext_marker_SC";
        let mut saw_distinct_lens = HashSet::new();
        for raw_tag in WIRE_PAIR_CTRL..=WIRE_DHT_RPC {
            let mut prev_wire: Option<Vec<u8>> = None;
            for _ in 0..8 {
                let wire = seal_whitened_wire_frame(raw_tag, payload).expect("seal whitened");
                assert!(wire.len() >= payload.len() + AMNEZIA_WIRE_MIN_OVERHEAD);
                assert!(wire.len() <= payload.len() + AMNEZIA_WIRE_MIN_OVERHEAD + usize::from(AMNEZIA_MAX_JUNK_PREFIX));
                assert!(!wire.windows(payload.len()).any(|w| w == payload));
                if let Some(prev) = &prev_wire {
                    assert_ne!(&wire, prev);
                }
                assert_eq!(peek_whitened_wire_tag(&wire), Some(raw_tag));
                let (got_tag, got_body) = open_whitened_wire_frame(&wire).expect("open whitened");
                assert_eq!(got_tag, raw_tag);
                assert_eq!(got_body, payload);
                saw_distinct_lens.insert(wire.len());
                prev_wire = Some(wire);
            }
        }
        assert!(saw_distinct_lens.len() >= 2, "expected randomized 0..=15B padding jitter");
        let max_fit = vec![0x5Au8; MAX_OUTER_UDP_PAYLOAD - AMNEZIA_WIRE_MIN_OVERHEAD];
        let max_wire = seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE, &max_fit).expect("exact MTU fit");
        assert_eq!(max_wire.len(), MAX_OUTER_UDP_PAYLOAD);
        assert_eq!(open_whitened_wire_frame(&max_wire).expect("open max").1, max_fit);
        assert!(seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE, &vec![0u8; max_fit.len() + 1]).is_err());
        assert_eq!(peek_whitened_wire_tag(&[0u8; 8]), None);
        assert_eq!(open_whitened_wire_frame(&[0u8; 8]), None);

        // Verify 128B quantum padding on Discovery, DhtRpc, and SocialRelay bodies.
        let disc_wire = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPing { punch_nonce: [7; 16] }).expect("encode discovery");
        let (_, disc_body) = open_whitened_wire_frame(&disc_wire).expect("open discovery");
        assert_eq!(disc_body.len() % 128, 0);
        let dec_disc: DiscoveryWireMsg = ciborium::from_reader(disc_body.as_slice()).expect("decode padded discovery");
        assert!(matches!(dec_disc, DiscoveryWireMsg::HolePunchPing { .. }));

        let tx_keys = TransportSessionKeys {
            session_id: 0x0102_0304_0506_0708,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        let rx_keys = TransportSessionKeys {
            session_id: tx_keys.session_id,
            k_tx: tx_keys.k_rx,
            k_rx: tx_keys.k_tx,
            k_hp_tx: tx_keys.k_hp_rx,
            k_hp_rx: tx_keys.k_hp_tx,
        };
        let other_keys = TransportSessionKeys { session_id: 0x9999, ..rx_keys.clone() };
        let mut tx_sess = PeerSession::new(
            [0x11; 32],
            "@tx.myc".into(),
            Vec::new(),
            "127.0.0.1:42819".parse().unwrap(),
            None,
            [0x22; 32],
            [0x33; 16],
            true,
            true,
            false,
            tx_keys,
            false,
            true,
            false,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            Instant::now(),
        );
        let msg = SyncArqMsg::SyncNack { session_id: tx_sess.keys.session_id, transfer_id: 77, missing_indices: vec![1, 3, 5] };
        let wire = wrap_stealth_sync_arq(&mut tx_sess, &msg).expect("wrap arq stealth");
        let (tag, body) = open_whitened_wire_frame(&wire).expect("open arq whitened");
        assert_eq!(tag, WIRE_STEALTH_ENVELOPE);
        assert!(
            decode_stealth_envelope(
                &other_keys.k_rx,
                &other_keys.k_hp_rx,
                other_keys.session_id,
                None,
                &mut ReplayWindow65536::new(),
                &body
            )
            .is_err()
        );
        let mut tampered = body.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            decode_stealth_envelope(&rx_keys.k_rx, &rx_keys.k_hp_rx, rx_keys.session_id, None, &mut ReplayWindow65536::new(), &tampered)
                .is_err()
        );
        let mut rw = ReplayWindow65536::new();
        let dec =
            decode_stealth_envelope(&rx_keys.k_rx, &rx_keys.k_hp_rx, rx_keys.session_id, None, &mut rw, &body).expect("decode arq stealth");
        assert_eq!(dec.frame_type, FrameType::SyncArqControl);
        assert!(decode_stealth_envelope(&rx_keys.k_rx, &rx_keys.k_hp_rx, rx_keys.session_id, None, &mut rw, &body).is_err());
        match ciborium::from_reader::<SyncArqMsg, _>(dec.inner_payload.as_slice()).expect("decode cbor") {
            SyncArqMsg::SyncNack { session_id, transfer_id, missing_indices } => {
                assert_eq!(session_id, tx_sess.keys.session_id);
                assert_eq!(transfer_id, 77);
                assert_eq!(missing_indices, vec![1, 3, 5]);
            }
            other => panic!("unexpected SyncArqMsg variant: {other:?}"),
        }

        let chunk_pkt = ChunkedSyncPacket {
            transfer_id: 9_999,
            chunk_idx: 0,
            total_chunks: 10,
            total_len: (MAX_SYNC_CHUNK_SLICE * 10) as u32,
            blake3_digest: vec![0xAB; 32],
            slice: vec![0xCD; MAX_SYNC_CHUNK_SLICE],
        };
        let mut chunk_cbor = Vec::new();
        ciborium::into_writer(&chunk_pkt, &mut chunk_cbor).expect("encode max chunk");
        let stealth_wire = wrap_stealth_chunk_cbor(&mut tx_sess, &chunk_cbor).expect("wrap stealth chunk");
        let relay_key = derive_relay_access_key("mtu-test-relay-key");
        let now_s = 1_760_000_000u64;
        for _ in 0..16 {
            let relay_pkts = wrap_in_social_relay_packets([0x44; 32], [0x55; 16], MAX_ROUTED_RELAY_TTL, &stealth_wire);
            assert_eq!(relay_pkts.len(), 1);
            let authed = seal_relay_auth_envelope(&relay_key, now_s, &relay_pkts[0]).expect("seal relay auth");
            assert!(authed.len() <= mycelium_wire::INNER_IPV6_MTU);
            let (otag, obody) = open_whitened_wire_frame(&authed).expect("open outer");
            assert_eq!(otag, WIRE_RELAY_AUTH_ENVELOPE);
            let (skew_ok, _, inner_rel) = open_relay_auth_envelope(&relay_key, now_s, &obody).expect("open sip022");
            assert!(skew_ok);
            assert_eq!(inner_rel, relay_pkts[0]);
            let (rtag, rbody) = open_whitened_wire_frame(&inner_rel).expect("open social relay");
            assert_eq!(rtag, WIRE_SOCIAL_RELAY);
            assert!(rbody.len() % 128 == 0 || rbody.len() == MAX_QUANTUM_CBOR_BODY_BYTES);
            let rel_dec: SocialRelayPacket = ciborium::from_reader(rbody.as_slice()).expect("decode SocialRelayPacket");
            assert_eq!(rel_dec.frag_total, 1);
            assert_eq!(rel_dec.inner_slice, stealth_wire);
        }

        let sub03_c = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (ek_right, _) = sub03_c.kem_keygen(&[0xD1; 64]).unwrap();
        let (ek_wrong, _) = sub03_c.kem_keygen(&[0xD2; 64]).unwrap();
        let ch = CookieChallenge64B { handshake_id: 0xDEAD_BEEF, c_load: 7, somatic_cookie: [0x9A; 32] };
        let sealed_ch = ch.seal_cookie_reply(&ek_right, &[]).expect("seal cookie reply");
        assert!(CookieChallenge64B::open_cookie_reply(&sealed_ch, &ek_wrong, &[]).is_err());
        assert_eq!(CookieChallenge64B::open_cookie_reply(&sealed_ch, &ek_right, &[]).unwrap(), ch);

        let mut full = Vec::new();
        full.extend_from_slice(b"aaa");
        full.extend_from_slice(b"bbb");
        full.extend_from_slice(b"ccc");
        let digest = *blake3::hash(&full).as_bytes();
        let mut col = SyncTransferCollector::new(3, full.len(), digest);
        assert!(col.insert(0, b"aaa".to_vec()).unwrap().is_none());
        assert_eq!(col.lowest_missing_idx, 1);
        col.nack_attempts = 3;
        assert!(col.insert(2, b"ccc".to_vec()).unwrap().is_none());
        assert_eq!(col.lowest_missing_idx, 1);
        assert_eq!(col.nack_attempts, 3);
        let done = col.insert(1, b"bbb".to_vec()).unwrap().expect("reassembled");
        assert_eq!(col.lowest_missing_idx, 3);
        assert_eq!(col.nack_attempts, 0);
        assert_eq!(done, full);

        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub03.sig_keygen(&[0xC7u8; 64]).unwrap();
        let root_id = *blake3::hash(&vk).as_bytes();
        let rec = SignedDhtAuthorRecord::sign(
            root_id,
            [0xC7; 32],
            "@cache.myc".into(),
            "Cache".into(),
            "bio".into(),
            None,
            None,
            vec![0x11; 32],
            vk,
            vec!["127.0.0.1:42819".into()],
            Vec::new(),
            Vec::new(),
            1_750_000_000_000,
            1,
            &sk,
        )
        .unwrap();
        assert!(rec.verify());
        assert!(rec.verify());
        let mut bad_rec = rec;
        bad_rec.bio = "tampered".into();
        assert!(!bad_rec.verify());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn udp_tx_router_socket_pool_routes_by_family_and_promotes_winning_slot() {
        let relay_rx = UdpSocket::bind("127.0.0.1:0").await.expect("bind relay_rx");
        let relay_addr = relay_rx.local_addr().unwrap();
        let lan_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind lan_v4"));
        let relay_key = derive_relay_access_key("keyed-secret-relay");
        let relay_auth = RelayAuthContext::new(true);
        let mut out_keys = HashMap::new();
        out_keys.insert(relay_addr, relay_key);
        relay_auth.set_outbound_keys(out_keys);
        let payload = seal_whitened_wire_frame(WIRE_DISCOVERY, b"ping-secret-relay").unwrap();

        let mut fsm = VerifiedTransportMachine::new(1, 0, crate::verified_transport_fsm::MIN_NAT_LEASE_HORIZON_MS);
        let mint_one = |m: &mut VerifiedTransportMachine| -> VerifiedEmitPermit {
            m.step_authenticated_or_command_emit(
                None,
                1,
                MAX_PERMIT_WIRE_BYTES,
                crate::verified_transport_fsm::FRAME_CLASS_DISCOVERY_OR_PROBE,
            )
            .pop()
            .expect("mint permit")
        };

        if let Ok(primary_v6_lo) = UdpSocket::bind("[::1]:0").await {
            let p6_addr = primary_v6_lo.local_addr().unwrap();
            let pool_v6_plus_lan =
                Arc::new(SocketPool::from_slots([Some(Arc::new(primary_v6_lo)), None, Some(Arc::clone(&lan_v4)), None, None], p6_addr, 1));
            let router_v6_plus_lan = UdpTxRouter {
                socket_pool: Arc::new(StdRwLock::new(pool_v6_plus_lan)),
                path_validators: PathValidatorRegistry::new(1),
                ble_outbound_queue: Arc::new(StdMutex::new(VecDeque::new())),
                ble_outbound_cv: Arc::new(Condvar::new()),
                relay_auth: relay_auth.clone(),
                mesh_clock_offset_ms: Arc::new(AtomicI64::new(0)),
                quic_mimic_enabled: Arc::new(AtomicBool::new(false)),
                ip_blackout_enabled: Arc::new(AtomicBool::new(false)),
                shadow_tcp_tx: Arc::new(StdRwLock::new(FifoMap::new(MAX_SHADOW_TCP_CONNS))),
                external_local_ips: Arc::new(StdRwLock::new(Vec::new())),
                rvz_master_secret: Arc::new(StdRwLock::new([0x77; 32])),
            };
            router_v6_plus_lan.send_permitted(mint_one(&mut fsm), &payload, relay_addr).await;
            let mut buf = [0u8; 2048];
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), relay_rx.recv_from(&mut buf))
                .await
                .expect("lan_v4 delivers")
                .expect("recv_from");
            assert_eq!(src, lan_v4.local_addr().unwrap());
            let (outer_tag, outer_body) = open_whitened_wire_frame(&buf[..n]).expect("open outer frame");
            assert_eq!(outer_tag, WIRE_RELAY_AUTH_ENVELOPE);
            let now_s = raw_unix_ms() / 1000;
            let (_, inner) = open_sip022_psk_datagram(&relay_key, now_s, SIP022_MAX_TIMESTAMP_SKEW_SECS, &outer_body).expect("open sip022");
            assert_eq!(inner, payload);
            assert!(tokio::time::timeout(Duration::from_millis(80), relay_rx.recv_from(&mut buf)).await.is_err());
        }

        let primary_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind primary_v4"));
        let primary_v4_addr = primary_v4.local_addr().unwrap();
        let kernel_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind kernel_v4"));
        let kernel_v4_addr = kernel_v4.local_addr().unwrap();
        let pool_dual_v4 = Arc::new(SocketPool::from_slots(
            [None, Some(Arc::clone(&primary_v4)), None, Some(Arc::clone(&kernel_v4)), None],
            primary_v4_addr,
            1,
        ));
        let validators = PathValidatorRegistry::new(1);
        let router = UdpTxRouter {
            socket_pool: Arc::new(StdRwLock::new(Arc::clone(&pool_dual_v4))),
            path_validators: validators.clone(),
            ble_outbound_queue: Arc::new(StdMutex::new(VecDeque::new())),
            ble_outbound_cv: Arc::new(Condvar::new()),
            relay_auth,
            mesh_clock_offset_ms: Arc::new(AtomicI64::new(0)),
            quic_mimic_enabled: Arc::new(AtomicBool::new(false)),
            ip_blackout_enabled: Arc::new(AtomicBool::new(false)),
            shadow_tcp_tx: Arc::new(StdRwLock::new(FifoMap::new(MAX_SHADOW_TCP_CONNS))),
            external_local_ips: Arc::new(StdRwLock::new(Vec::new())),
            rvz_master_secret: Arc::new(StdRwLock::new([0x77; 32])),
        };

        router.send_permitted(mint_one(&mut fsm), &payload, relay_addr).await;
        let mut buf = [0u8; 2048];
        let mut seen_srcs = Vec::new();
        let mut seen_tokens = HashSet::new();
        let mut seen_wires = HashSet::new();
        let now_s = raw_unix_ms() / 1000;
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(1), relay_rx.recv_from(&mut buf)).await.unwrap().unwrap();
            let raw = buf[..n].to_vec();
            seen_wires.insert(raw.clone());
            let (outer_tag, outer_body) = open_whitened_wire_frame(&raw).expect("open outer frame");
            assert_eq!(outer_tag, WIRE_RELAY_AUTH_ENVELOPE);
            let (skew_ok, tok24, inner) = open_relay_auth_envelope(&relay_key, now_s, &outer_body).expect("open sip022");
            assert!(skew_ok);
            assert_eq!(inner, payload);
            seen_tokens.insert(tok24);
            seen_srcs.push(src);
        }
        assert!(seen_srcs.contains(&primary_v4_addr));
        assert!(seen_srcs.contains(&kernel_v4_addr));
        assert_eq!(seen_tokens.len(), 2, "each fanned-out slot must carry a distinct tok24 nonce");
        assert_eq!(seen_wires.len(), 2, "each fanned-out slot must carry distinct wire bytes");

        validators.record_authenticated_rx(SlotId::KernelV4, relay_addr, Some(12));
        assert_eq!(validators.winning_slot_for(relay_addr), Some(SlotId::KernelV4));
        router.send_permitted(mint_one(&mut fsm), &payload, relay_addr).await;
        let (_n, src_win) = tokio::time::timeout(Duration::from_secs(1), relay_rx.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(src_win, kernel_v4_addr);
        assert!(tokio::time::timeout(Duration::from_millis(80), relay_rx.recv_from(&mut buf)).await.is_err());

        // Stale binding_gen permit MUST be dropped silently after pool rotation!
        let stale_gen1_permit = mint_one(&mut fsm);
        *router.socket_pool.write().unwrap() = Arc::new(pool_dual_v4.with_binding_gen(2));
        validators.invalidate_all_on_network_change(2);
        assert_eq!(validators.winning_slot_for(relay_addr), None);
        router.send_permitted(stale_gen1_permit, &payload, relay_addr).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(60), relay_rx.recv_from(&mut buf)).await.is_err(),
            "stale binding_gen permit must never transmit"
        );
        // Oversized payload > permit.max_wire_bytes() MUST also be dropped!
        assert_eq!(fsm.step_network_handover(2, 10), 2);
        let tiny_permit = fsm
            .step_authenticated_or_command_emit(
                None,
                1,
                8,
                crate::verified_transport_fsm::FRAME_CLASS_DISCOVERY_OR_PROBE,
            )
            .pop()
            .unwrap();
        router.send_permitted(tiny_permit, &payload, relay_addr).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(60), relay_rx.recv_from(&mut buf)).await.is_err(),
            "oversized payload exceeding VerifiedEmitPermit::max_wire_bytes must be dropped"
        );

        router.send_permitted(mint_one(&mut fsm), &payload, relay_addr).await;
        let mut after_handoff_srcs = Vec::new();
        for _ in 0..2 {
            let (_n, src) = tokio::time::timeout(Duration::from_secs(1), relay_rx.recv_from(&mut buf)).await.unwrap().unwrap();
            after_handoff_srcs.push(src);
        }
        assert!(after_handoff_srcs.contains(&primary_v4_addr));
        assert!(after_handoff_srcs.contains(&kernel_v4_addr));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socket_pool_udp_socket_fds_all_bindable_exposes_primary_v4_v6_and_lan_only() {
        use std::os::fd::AsRawFd;
        let pool = SocketPool::bind("0.0.0.0:0", 1).await.expect("bind wildcard socket pool");
        let (v4, v6, lan) = pool.udp_socket_fds_all_bindable();
        assert_eq!(v4, pool.slot(SlotId::PrimaryV4).map(|s| s.as_raw_fd()));
        assert_eq!(v6, pool.slot(SlotId::PrimaryV6).map(|s| s.as_raw_fd()));
        assert_eq!(lan, pool.slot(SlotId::LanV4).map(|s| s.as_raw_fd()));
        if let Some(kv4) = pool.slot(SlotId::KernelV4).map(|s| s.as_raw_fd()) {
            assert_ne!(v4, Some(kv4));
            assert_ne!(v6, Some(kv4));
            assert_ne!(lan, Some(kv4));
        }
        if let Some(kv6) = pool.slot(SlotId::KernelV6).map(|s| s.as_raw_fd()) {
            assert_ne!(v4, Some(kv6));
            assert_ne!(v6, Some(kv6));
            assert_ne!(lan, Some(kv6));
        }
    }

    #[test]
    fn sm01_peer_session_closed_fsm_preserves_optimistic_deadline_and_monotonic_ping_seq() {
        let now = Instant::now();
        let peer_id = [0x41u8; 32];
        let relay_addr: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let direct_a: SocketAddr = "203.0.113.50:51000".parse().unwrap();
        let direct_b: SocketAddr = "203.0.113.50:51001".parse().unwrap();
        let mut sess = PeerSession::new(
            peer_id,
            "@sm01.myc".into(),
            Vec::new(),
            relay_addr,
            Some(relay_addr),
            [0x11; 32],
            [0x22; 16],
            false,
            false,
            false,
            TransportSessionKeys {
                session_id: 77,
                k_tx: [1; 32],
                k_rx: [2; 32],
                k_hp_tx: [3; 32],
                k_hp_rx: [4; 32],
            },
            true,
            false,
            false,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            now,
        );
        assert_eq!(sess.direct_path_state, DirectPathState::Relayed { parked_cold: false });
        assert_eq!(sess.probe_state, ProbeState::Idle);
        assert_eq!(sess.lifecycle, SessionLifecycle::Open);

        // Dedicated monotonic ping sequence advances without mutating `next_transfer_id`.
        let tid_before = sess.next_transfer_id;
        assert_eq!(sess.alloc_ping_seq(), 1);
        assert_eq!(sess.alloc_ping_seq(), 2);
        assert_eq!(sess.next_transfer_id, tid_before);

        // First unverified direct packet opens `OptimisticDirect { first_opened_at }`; subsequent
        // unverified packets MUST preserve `first_opened_at` instead of resetting the deadline.
        let _ = apply_stealth_rx_roaming(&mut sess, peer_id, false, direct_a, false, true, None);
        let first_ts = match sess.direct_path_state {
            DirectPathState::OptimisticDirect { first_opened_at } => first_opened_at,
            other => panic!("expected OptimisticDirect, got {other:?}"),
        };
        std::thread::sleep(Duration::from_millis(5));
        let mut out = Vec::new();
        let _ = update_arq_rx_path(&mut sess, peer_id, direct_b, true, None, &mut out);
        assert_eq!(
            sess.direct_path_state,
            DirectPathState::OptimisticDirect { first_opened_at: first_ts },
            "subsequent unverified packets must not reset OptimisticDirect first_opened_at"
        );

        // Arming DCUtR and resetting probe state cleanly returns to Relayed + ProbeState::Idle.
        sess.probe_state = ProbeState::Dcutr { target: direct_b, attempts: 2, last_sent: Some(now) };
        assert!(sess.is_dcutr_active());
        sess.reset_direct_probe_state();
        assert_eq!(sess.probe_state, ProbeState::Idle);
        assert!(!sess.is_direct_verified());
        assert!(!sess.is_parked_cold());
    }

    #[test]
    fn sm08_concurrent_relay_auth_replay_filter_admits_token_at_most_once() {
        let ctx = Arc::new(RelayAuthContext::new(false));
        ctx.set_required_inbound_key(Some("sm08-atomic-replay-secret"));
        let relay_addr: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let now_s = 1_750_000_000u64;
        let tok_fixed = [0xA5u8; 24];

        // 1. Malformed (< 5B) or nested `WIRE_RELAY_AUTH_ENVELOPE` inner frame must fail BEFORE burning `tok_fixed`.
        assert!(
            finish_relay_auth_unwrap(
                &ctx,
                relay_addr,
                now_s,
                now_s,
                true,
                true,
                tok_fixed,
                b"bad",
            )
            .is_none()
        );
        let nested_auth =
            seal_whitened_wire_frame(WIRE_RELAY_AUTH_ENVELOPE, b"nested-relay-auth").unwrap();
        assert!(
            finish_relay_auth_unwrap(
                &ctx,
                relay_addr,
                now_s,
                now_s,
                true,
                true,
                tok_fixed,
                &nested_auth,
            )
            .is_none()
        );

        // 2. Race 8 OS threads attempting `finish_relay_auth_unwrap` on the exact same `tok_fixed`!
        let good_inner = Arc::new(
            seal_whitened_wire_frame(WIRE_PAIR_CTRL, b"authenticated-payload")
                .expect("seal inner whitened"),
        );
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let admitted = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&ctx);
            let inner = Arc::clone(&good_inner);
            let b = Arc::clone(&barrier);
            let a = Arc::clone(&admitted);
            handles.push(std::thread::spawn(move || {
                b.wait();
                if let Some((tag, body)) = finish_relay_auth_unwrap(
                    &c,
                    relay_addr,
                    now_s,
                    now_s,
                    true,
                    true,
                    tok_fixed,
                    &inner,
                ) {
                    assert_eq!(tag, WIRE_PAIR_CTRL);
                    assert_eq!(body, b"authenticated-payload");
                    a.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for h in handles {
            h.join().expect("join racer");
        }
        assert_eq!(
            admitted.load(Ordering::SeqCst),
            1,
            "atomic check_and_record_admissible must admit duplicate multi-socket packet exactly once"
        );
    }

    #[test]
    fn sm36_unwrap_quic_mimic_outcome_distinguishes_short_passthrough_and_auth_failed() {
        let inner = [0xABu8; 48];
        let wrapped = super::wrap_quic_mimic_datagram(&inner).expect("wrap quic 1rtt");
        match unwrap_quic_mimic_outcome(&wrapped) {
            QuicUnwrapOutcome::QuicShort(body) => assert_eq!(body, inner),
            other => panic!("expected QuicShort, got {other:?}"),
        }
        // Flipping a bit in the 4-byte keyed short-header authenticator must yield `AuthFailed`.
        let mut tampered = wrapped;
        tampered[12] ^= 0x01;
        assert!(matches!(unwrap_quic_mimic_outcome(&tampered), QuicUnwrapOutcome::AuthFailed));

        // Non-short-header datagram (`(pkt[0] & 0xC0) != 0x40`) must yield `RawPassthrough`.
        let mut raw = [0x11u8; 48];
        raw[0] = 0x80;
        assert!(matches!(unwrap_quic_mimic_outcome(&raw), QuicUnwrapOutcome::RawPassthrough(_)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn arq_path_invalidation_protects_home_relay_validator_slot_and_udp_multicast_fanout_stays_single_slot() {
        use crate::verified_transport_fsm::{
            FRAME_CLASS_DISCOVERY_OR_PROBE, MIN_NAT_LEASE_HORIZON_MS,
            authorize_arq_path_invalidation_kernel, bound_udp_fanout_slots_kernel,
        };

        // 1. Exhaustive check on `authorize_arq_path_invalidation_kernel(tx_attempts, any_acked, target_is_relay)`:
        //    - An end-to-end offline peer's ARQ timeout (`target_is_relay == true` when `sess.addr == relay_via`)
        //      MUST NEVER invalidate a healthy Home Relay's `SansIoPathValidator` slot (`(false, false)` for all attempts!).
        //    - If `any_acked == true`, never invalidate (`(false, false)`).
        //    - For a direct non-relay peer (`target_is_relay == false, any_acked == false`):
        //      `0..=1` attempts -> `(false, false)`; `2..=4` attempts -> `(true, false)`; `>= 5` attempts -> `(true, true)`.
        for attempts in 0..=10u8 {
            assert_eq!(
                authorize_arq_path_invalidation_kernel(attempts, false, true),
                (false, false),
                "Home Relay validator slot must never be invalidated by peer ARQ timeout at attempt {attempts}"
            );
            assert_eq!(
                authorize_arq_path_invalidation_kernel(attempts, true, false),
                (false, false)
            );
            assert_eq!(
                authorize_arq_path_invalidation_kernel(attempts, true, true),
                (false, false)
            );
            let (inv_dst, inv_all) = authorize_arq_path_invalidation_kernel(attempts, false, false);
            assert_eq!(inv_dst, attempts >= 3);
            assert!(!inv_all);
        }

        // Verify `PathValidatorRegistry` preserves the Home Relay's winning slot across peer ARQ timeouts!
        let relay_addr: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let direct_peer_addr: SocketAddr = "203.0.113.88:51820".parse().unwrap();
        let validators = PathValidatorRegistry::new(1);
        validators.record_authenticated_rx(SlotId::KernelV4, relay_addr, Some(18));
        validators.record_authenticated_rx(SlotId::PrimaryV4, direct_peer_addr, Some(22));
        assert_eq!(validators.winning_slot_for(relay_addr), Some(SlotId::KernelV4));
        assert_eq!(validators.winning_slot_for(direct_peer_addr), Some(SlotId::PrimaryV4));

        // Simulate 4 unacked ARQ attempts against both a relayed peer (`target_is_relay = true`)
        // and a direct peer (`target_is_relay = false`):
        if authorize_arq_path_invalidation_kernel(4, false, true).0 {
            validators.record_send_failure(SlotId::KernelV4.as_u8(), relay_addr);
        }
        if authorize_arq_path_invalidation_kernel(4, false, false).0 {
            validators.invalidate_remote(direct_peer_addr);
        }
        assert_eq!(
            validators.winning_slot_for(relay_addr),
            Some(SlotId::KernelV4),
            "Home Relay winning slot must survive offline peer ARQ timeout"
        );
        assert_eq!(validators.winning_slot_for(direct_peer_addr), None);

        // 2. `bound_udp_fanout_slots_kernel` & live multi-slot `UdpTxRouter`:
        //    Multicast/broadcast fanout is strictly bounded to `<= 1` socket slot (`3x -> 1x` LAN amplification elimination!),
        //    whereas unvalidated unicast probes fan out across all matching family slots!
        assert_eq!(bound_udp_fanout_slots_kernel(true, 0), 0);
        for cand_len in 1..=5usize {
            assert_eq!(bound_udp_fanout_slots_kernel(true, cand_len), 1);
            assert_eq!(bound_udp_fanout_slots_kernel(false, cand_len), cand_len);
        }
        assert!(is_multicast_or_broadcast_addr(&SocketAddr::new(
            IpAddr::V4(DISCOVERY_MULTICAST_V4),
            DEFAULT_DISCOVERY_UDP_PORT,
        )));
        assert!(is_multicast_or_broadcast_addr(&SocketAddr::new(
            IpAddr::V6(DISCOVERY_MULTICAST_V6),
            DEFAULT_DISCOVERY_UDP_PORT,
        )));
        assert!(is_multicast_or_broadcast_addr(&"192.168.1.255:42820".parse().unwrap()));
        assert!(is_multicast_or_broadcast_addr(&"255.255.255.255:42820".parse().unwrap()));
        assert!(!is_multicast_or_broadcast_addr(&"127.0.0.1:42820".parse().unwrap()));

        // Verify a 3-slot IPv4 pool (`PrimaryV4`, `LanV4`, `KernelV4`) selects 3 slots for unvalidated
        // unicast, then collapses to 1 slot once `LanV4` records authenticated RX!
        let s_p4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let s_l4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let s_k4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p4_addr = s_p4.local_addr().unwrap();
        let pool = Arc::new(SocketPool::from_slots(
            [None, Some(s_p4), Some(s_l4), Some(s_k4), None],
            p4_addr,
            1,
        ));
        let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();
        let router = UdpTxRouter {
            socket_pool: Arc::new(StdRwLock::new(pool)),
            path_validators: PathValidatorRegistry::new(1),
            ble_outbound_queue: Arc::new(StdMutex::new(VecDeque::new())),
            ble_outbound_cv: Arc::new(Condvar::new()),
            relay_auth: RelayAuthContext::new(false),
            mesh_clock_offset_ms: Arc::new(AtomicI64::new(0)),
            quic_mimic_enabled: Arc::new(AtomicBool::new(false)),
            ip_blackout_enabled: Arc::new(AtomicBool::new(false)),
            shadow_tcp_tx: Arc::new(StdRwLock::new(FifoMap::new(MAX_SHADOW_TCP_CONNS))),
            external_local_ips: Arc::new(StdRwLock::new(Vec::new())),
            rvz_master_secret: Arc::new(StdRwLock::new([0x44; 32])),
        };
        let mut fsm = VerifiedTransportMachine::new(1, 0, MIN_NAT_LEASE_HORIZON_MS);
        let p1 = fsm
            .step_authenticated_or_command_emit(
                None,
                1,
                MAX_PERMIT_WIRE_BYTES,
                FRAME_CLASS_DISCOVERY_OR_PROBE,
            )
            .pop()
            .unwrap();
        let wire = seal_whitened_wire_frame(WIRE_DISCOVERY, b"slot-check").unwrap();
        router.send_permitted(p1, &wire, rx_addr).await;
        let mut buf = [0u8; 512];
        let mut count = 0usize;
        while tokio::time::timeout(Duration::from_millis(60), rx_sock.recv_from(&mut buf))
            .await
            .is_ok()
        {
            count += 1;
        }
        assert_eq!(count, 3, "unvalidated 3-slot V4 pool must probe all 3 candidate V4 slots");

        // Under `ip_blackout_enabled == true`, non-BLE IP sends are suppressed fail-closed!
        router.ip_blackout_enabled.store(true, Ordering::SeqCst);
        let p_blackout = fsm
            .step_authenticated_or_command_emit(
                None,
                1,
                MAX_PERMIT_WIRE_BYTES,
                FRAME_CLASS_DISCOVERY_OR_PROBE,
            )
            .pop()
            .unwrap();
        router.send_permitted(p_blackout, &wire, rx_addr).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(60), rx_sock.recv_from(&mut buf))
                .await
                .is_err(),
            "ip_blackout_enabled must suppress all IP UDP transmissions"
        );
    }

    #[test]
    fn egress_direct_and_staged_1x_relay_failover_eliminates_2x_relay_amplification_and_prevents_proximity_wan_leak() {
        use crate::verified_transport_fsm::{
            MIN_NAT_LEASE_HORIZON_MS, PEER_ROLE_SOCIAL, VerifiedCryptoProof,
            VerifiedDirectPongWitness,
        };

        let now = Instant::now();
        let peer_id = [0x61u8; 32];
        let direct_addr: SocketAddr = "203.0.113.45:51820".parse().unwrap();
        let ephem_relay: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let fallback_relay: SocketAddr = "198.51.100.20:42819".parse().unwrap();
        let ble_addr = ble_virtual_socket_addr([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);

        let keys = TransportSessionKeys {
            session_id: 0x5152,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        let mut sess = PeerSession::new(
            peer_id,
            "@staged.myc".into(),
            Vec::new(),
            direct_addr,
            Some(ephem_relay),
            [0xAA; 32],
            [0xBB; 16],
            false,
            true,
            false,
            keys.clone(),
            false,
            false,
            true,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            now,
        );
        sess.last_relayed_rx_instant = Some(now);
        let sample_wire = seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE, &[0x77; 160]).unwrap();

        // 1. `ProximityIsland` / `proximity_only == true` WAN Non-Leakage Invariant:
        //    - Over `WanOverlay` (`direct_addr` + `ephem_relay` + `fallback_relay`), `emit_session_wire_with_policy_and_attempt`
        //      MUST emit ZERO packets (`out.is_empty()`, never touching WAN direct or any Home Relay!).
        //    - Over `BleProximity` (`ble_addr`), `proximity_only == true` emits strictly 1 packet to `ble_addr` and 0 to relays!
        let mut out = Vec::new();
        let sent_rel = emit_session_wire_with_policy_and_attempt(
            &sess,
            sample_wire.clone(),
            None,
            Some(fallback_relay),
            false,
            true,
            true,
            true, // proximity_only!
            0,
            &mut out,
        );
        assert!(!sent_rel);
        assert!(
            out.is_empty(),
            "proximity_only frame must NEVER egress over WanOverlay or Home Relays"
        );

        let sent_rel_ble = emit_session_wire_with_policy_and_attempt(
            &sess,
            sample_wire.clone(),
            Some(ble_addr),
            Some(fallback_relay),
            false,
            true,
            true,
            true, // proximity_only over BLE override!
            0,
            &mut out,
        );
        assert!(!sent_rel_ble);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, ble_addr);
        out.clear();

        // 2. Staged 1x Relay Failover (`OptimisticDirect` / `Relayed`):
        //    - At `OptimisticDirect` `tx_attempts == 0` within PTO window: emits `1` direct packet + `1` relay packet
        //      to `ephem_relay` (NEVER blasting both `ephem_relay` and `fallback_relay` simultaneously!).
        //    - At `tx_attempts == 1`: skips unverified direct, emits strictly `1` relay packet to `fallback_relay`!
        //    - At `tx_attempts == 2`: skips unverified direct, alternates back to `ephem_relay`!
        sess.enter_optimistic_direct(Instant::now());
        let _ = emit_session_wire_with_policy_and_attempt(
            &sess,
            sample_wire.clone(),
            None,
            Some(fallback_relay),
            false,
            false,
            false,
            false,
            0,
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, direct_addr);
        assert_eq!(out[1].0, ephem_relay);
        out.clear();

        let _ = emit_session_wire_with_policy_and_attempt(
            &sess,
            sample_wire.clone(),
            None,
            Some(fallback_relay),
            false,
            false,
            false,
            false,
            1,
            &mut out,
        );
        assert_eq!(out.len(), 1, "attempt 1 must skip unverified direct and send strictly 1x relay");
        assert_eq!(out[0].0, fallback_relay, "odd retry attempt must alternate to distinct fallback_relay");
        out.clear();

        let _ = emit_session_wire_with_policy_and_attempt(
            &sess,
            sample_wire.clone(),
            None,
            Some(fallback_relay),
            false,
            false,
            false,
            false,
            2,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, ephem_relay, "even retry attempt must alternate back to ephem_relay");
        out.clear();

        // 3. `VerifiedDirect` + One-Way Firewall Diode Auto-Downgrade:
        //    - Once promoted via a `VerifiedDirectPromotionGrant`, normal sends (`force_relay_dual_send == false`)
        //      emit strictly `1` direct UDP datagram and `0` relay packets!
        //    - If an outbound transfer sits unacked past `>= 2 * PTO` without recent direct ack (`>= 4 * PTO`),
        //      `maybe_downgrade_stale_direct_verification` automatically demotes the session back to `Relayed`!
        let mut fsm = VerifiedTransportMachine::new(1, 0, MIN_NAT_LEASE_HORIZON_MS);
        let nonce = [0x91u8; 16];
        assert!(
            fsm.step_upsert_peer_slot(peer_id, PEER_ROLE_SOCIAL, false)
                < crate::verified_transport_fsm::MAX_ACTIVE_SESSIONS
        );
        assert!(fsm.step_arm_direct_probe_nonce(&peer_id, nonce));
        let proof = VerifiedCryptoProof::try_mint(peer_id, peer_id, nonce, true).unwrap();
        let witness = VerifiedDirectPongWitness::try_mint(proof, PEER_ROLE_SOCIAL, false, 1).unwrap();
        let grant = fsm.step_promote_verified_direct(&peer_id, witness).unwrap();
        assert!(sess.promote_to_verified_direct(grant));
        assert!(sess.is_direct_verified());

        let sent_rel_vd = emit_session_wire_with_policy_and_attempt(
            &sess,
            sample_wire.clone(),
            None,
            Some(fallback_relay),
            false,
            false,
            false,
            false,
            0,
            &mut out,
        );
        assert!(!sent_rel_vd);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, direct_addr);
        out.clear();

        // Age an unacked transfer past `4 * pto_ms` -> `maybe_downgrade_stale_direct_verification` demotes to `Relayed`!
        sess.pto_ms = 200;
        let stale_past = Instant::now() - Duration::from_millis(1_500);
        sess.last_direct_outbound_ok_instant = Some(stale_past);
        sess.outbound_transfers.push_back(CachedOutboundTransfer {
            transfer_id: 1,
            chunk_cbors: vec![vec![1, 2, 3]],
            next_unsent_chunk: 1,
            last_tx: stale_past,
            sent_via_relay: false,
            tx_attempts: 0,
        });
        maybe_downgrade_stale_direct_verification(&mut sess);
        assert!(
            !sess.is_direct_verified(),
            "stalled unacked outbound past 2*PTO without direct ack must downgrade VerifiedDirect to Relayed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shadow_tcp_tls13_sip022_loopback_handshake_exchanges_frames_and_rejects_wrong_psk_probe() {
        use tokio::net::TcpListener;

        let good_psk = [0x6Au8; 32];
        let wrong_psk = [0x9Bu8; 32];
        let now_s = 1_760_100_000u64;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback TCP");
        let listen_addr = listener.local_addr().unwrap();

        // 1. Authentic ShadowTLS 1.3 + SIP022 2022-blake3-chacha20-poly1305 session over loopback TCP!
        let server_task = tokio::spawn(async move {
            let (srv_stream, _) = listener.accept().await.expect("accept 1");
            let (mut srv_w, mut srv_r, mut tcp_r, mut tcp_w) =
                shadow_tcp_handshake_server(srv_stream, good_psk, now_s, Duration::from_secs(3))
                    .await
                    .expect("server handshake ok");
            let rx_frame = srv_r.read_record(&mut tcp_r).await.expect("server read record");
            assert_eq!(rx_frame, b"client-stealth-payload");
            srv_w
                .write_record(&mut tcp_w, b"server-stealth-reply")
                .await
                .expect("server write record");
            // Second accept: active prober with wrong PSK -> server MUST fail closed cleanly!
            let (probe_stream, _) = listener.accept().await.expect("accept 2");
            let probe_res =
                shadow_tcp_handshake_server(probe_stream, good_psk, now_s, Duration::from_millis(600)).await;
            assert!(probe_res.is_err(), "wrong-PSK ShadowTCP prober must be rejected");
        });

        let cli_stream = TcpStream::connect(listen_addr).await.expect("connect 1");
        let (mut cli_w, mut cli_r, mut cli_tcp_r, mut cli_tcp_w) =
            shadow_tcp_handshake_client(cli_stream, good_psk, now_s, Duration::from_secs(3))
                .await
                .expect("client handshake ok");
        cli_w
            .write_record(&mut cli_tcp_w, b"client-stealth-payload")
            .await
            .expect("client write record");
        let srv_reply = cli_r.read_record(&mut cli_tcp_r).await.expect("client read reply");
        assert_eq!(srv_reply, b"server-stealth-reply");

        // Wrong-PSK client handshake fails closed without completing!
        let bad_cli_stream = TcpStream::connect(listen_addr).await.expect("connect 2");
        assert!(
            shadow_tcp_handshake_client(bad_cli_stream, wrong_psk, now_s, Duration::from_millis(600))
                .await
                .is_err()
        );
        server_task.await.expect("join server task");
    }

    #[test]
    fn stealth_roaming_preserves_active_ip_over_ble_blocks_revoked_migration_and_sync_frame_wire_guards_bounds() {
        let now = Instant::now();
        let pid = [0x88u8; 32];
        let ip_addr: SocketAddr = "203.0.113.10:42819".parse().unwrap();
        let new_ip_addr: SocketAddr = "203.0.113.11:55111".parse().unwrap();
        let relay_addr: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let ble_addr = ble_virtual_socket_addr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11]);

        let mut sess = PeerSession::new(
            pid,
            "@roam.myc".into(),
            Vec::new(),
            ip_addr,
            Some(relay_addr),
            [0x11; 32],
            [0x22; 16],
            true,
            true,
            false,
            TransportSessionKeys {
                session_id: 0x1234,
                k_tx: [1; 32],
                k_rx: [2; 32],
                k_hp_tx: [3; 32],
                k_hp_rx: [4; 32],
            },
            false,
            true,
            true,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            now,
        );
        sess.last_ip_rx_instant = Some(now);

        // 1. Receiving a BLE proximity packet while an IP + relay path is healthy MUST record
        //    `ble_fallback_addr = Some(ble_addr)` WITHOUT clobbering high-throughput `sess.addr == ip_addr`!
        let mig_ble = apply_stealth_rx_roaming(&mut sess, pid, false, ble_addr, true, false, None);
        assert!(mig_ble.is_none());
        assert_eq!(sess.addr, ip_addr);
        assert_eq!(sess.ble_fallback_addr, Some(ble_addr));

        // 2. Revoked peer (`is_revoked == true`) MUST NOT migrate `sess.addr` (`authorize_roaming_addr_migration == false`)!
        let mig_revoked =
            apply_stealth_rx_roaming(&mut sess, pid, true, new_ip_addr, false, true, None);
        assert!(mig_revoked.is_none());
        assert_eq!(sess.addr, ip_addr);

        // 3. Non-revoked direct IP roam updates `sess.addr`, saves `ip_fallback_addr`, and enters `OptimisticDirect`!
        let mig_ok =
            apply_stealth_rx_roaming(&mut sess, pid, false, new_ip_addr, false, true, None);
        assert_eq!(mig_ok, Some((Some(ip_addr), Some(new_ip_addr))));
        assert_eq!(sess.addr, new_ip_addr);
        assert_eq!(sess.ip_fallback_addr, Some(new_ip_addr));
        assert!(matches!(
            sess.direct_path_state,
            DirectPathState::OptimisticDirect { .. }
        ));

        // 4. `encode_sync_frame_wire` / `decode_sync_frame_wire` MYZ9 roundtrip & empty/corrupt pre-decompression rejection!
        assert!(decode_sync_frame_wire(&[]).is_err(), "empty wire payload must fail pre-decompression gate");
        assert!(decode_sync_frame_wire(b"NOT_MYZ9_GARBAGE").is_err());
        let ping_frame = MeshSyncFrame::DhtFindNode { target: [0x5A; 32] };
        let encoded = encode_sync_frame_wire(&ping_frame).expect("encode MYZ9 sync frame");
        assert!(encoded.starts_with(b"MYZ9"));
        let decoded = decode_sync_frame_wire(&encoded).expect("decode MYZ9 sync frame");
        assert!(matches!(decoded, MeshSyncFrame::DhtFindNode { target } if target == [0x5A; 32]));
    }

    #[test]
    fn self_direct_relayed_ctx_never_poisons_relay_via_and_canonical_tag_retries_alternate_relays() {
        let now = Instant::now();
        let pid = [0x92u8; 32];
        let direct_addr: SocketAddr = "203.0.113.88:42819".parse().unwrap();
        let ephem_relay: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let fallback_relay: SocketAddr = "198.51.100.20:42819".parse().unwrap();
        let keys = TransportSessionKeys {
            session_id: 0xABCD,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };

        // 1. A 0-hop `RelayedHopCtx` arriving directly from the peer's own direct IP (`via_addr == direct_addr`)
        //    must NEVER poison `sess.relay_via = Some(direct_addr)` or downgrade `VerifiedDirect` to `Relayed`.
        let mut direct_sess = PeerSession::new(
            pid,
            "@direct.myc".into(),
            Vec::new(),
            direct_addr,
            None,
            [0x11; 32],
            [0x22; 16],
            true,
            true,
            false,
            keys.clone(),
            false,
            true,
            false,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            now,
        );
        let mut fsm = crate::verified_transport_fsm::VerifiedTransportMachine::new(
            1,
            0,
            crate::verified_transport_fsm::MIN_NAT_LEASE_HORIZON_MS,
        );
        let nonce = [0x42u8; 16];
        let _ = fsm.step_upsert_peer_slot(
            pid,
            crate::verified_transport_fsm::PEER_ROLE_SOCIAL,
            false,
        );
        assert!(fsm.step_arm_direct_probe_nonce(&pid, nonce));
        let proof = crate::verified_transport_fsm::VerifiedCryptoProof::try_mint(pid, pid, nonce, true).unwrap();
        let witness = crate::verified_transport_fsm::VerifiedDirectPongWitness::try_mint(
            proof,
            crate::verified_transport_fsm::PEER_ROLE_SOCIAL,
            false,
            1,
        )
        .unwrap();
        assert!(direct_sess.promote_to_verified_direct(fsm.step_promote_verified_direct(&pid, witness).unwrap()));
        let self_rctx = RelayedHopCtx {
            via_addr: direct_addr,
            reply_blinded_tag: [0x77; 32],
            local_ephem_return_token: [0x22; 16],
        };
        let _ = apply_stealth_rx_roaming(&mut direct_sess, pid, false, direct_addr, false, false, Some(self_rctx));
        assert!(direct_sess.relay_via.is_none(), "peer's own direct IP must never poison relay_via");
        assert!(direct_sess.is_direct_verified(), "0-hop self-direct envelope must preserve VerifiedDirect");
        let mut arq_out = Vec::new();
        let _ = update_arq_rx_path(&mut direct_sess, pid, direct_addr, false, Some(self_rctx), &mut arq_out);
        assert!(direct_sess.relay_via.is_none());

        // 2. When `force_canonical_relay_tag == true` across ARQ retries (`tx_attempts >= 1`),
        //    `emit_session_wire_with_policy_and_attempt` must still alternate between `fallback_relay`
        //    (odd attempts) and `ephem_relay` (even attempts, using `canonical_tag`), never blackholing
        //    exclusively into a dead `fallback_relay`.
        let mut rel_sess = PeerSession::new(
            pid,
            "@rel.myc".into(),
            Vec::new(),
            ephem_relay,
            Some(ephem_relay),
            [0xAA; 32],
            [0xBB; 16],
            false,
            true,
            false,
            keys,
            false,
            false,
            true,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            now,
        );
        rel_sess.last_relayed_rx_instant = Some(now);
        let sample_wire = seal_whitened_wire_frame(WIRE_STEALTH_ENVELOPE, &[0x55; 160]).unwrap();
        let mut out1 = Vec::new();
        let _ = emit_session_wire_with_policy_and_attempt(
            &rel_sess,
            sample_wire.clone(),
            None,
            Some(fallback_relay),
            true,
            true,
            true,
            false,
            1,
            &mut out1,
        );
        assert_eq!(out1.len(), 1);
        assert_eq!(out1[0].0, fallback_relay);

        let mut out2 = Vec::new();
        let _ = emit_session_wire_with_policy_and_attempt(
            &rel_sess,
            sample_wire,
            None,
            Some(fallback_relay),
            true,
            true,
            true,
            false,
            2,
            &mut out2,
        );
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0].0, ephem_relay, "even canonical-tag retry must alternate back to live session relay_via");

        // VerifiedDirect session with irreflexive `fallback_bridge == Some(direct_addr)` MUST NEVER blackhole direct send!
        let direct_addr: SocketAddr = "127.169.10.5:42819".parse().unwrap();
        let vdirect_sess = PeerSession::new(
            pid,
            "@vdirect-irrefl.myc".into(),
            Vec::new(),
            direct_addr,
            None,
            derive_blinded_relay_target_tag(&pid),
            [0x99; 16],
            true,
            true,
            false,
            TransportSessionKeys {
                session_id: 0x4242,
                k_tx: [1; 32],
                k_rx: [2; 32],
                k_hp_tx: [3; 32],
                k_hp_rx: [4; 32],
            },
            false,
            true,
            false,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            Instant::now(),
        );
        let mut out_vdirect = Vec::new();
        let sent_rel = emit_session_wire_with_policy(
            &vdirect_sess,
            vec![0xAB; 64],
            None,
            Some(direct_addr),
            false,
            false,
            true,
            false,
            &mut out_vdirect,
        );
        assert!(!sent_rel);
        assert_eq!(out_vdirect.len(), 1, "VerifiedDirect session must never blackhole when fallback_bridge == sess.addr");
        assert_eq!(out_vdirect[0].0, direct_addr);
    }
}
