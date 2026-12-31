// SPDX-License-Identifier: AGPL-3.0-or-later
//! SomaticGate 4-stage fixed-size whitened handshake (`H = 7.99995`), `MeshEngineState`,
//! pairing ticket minting, `connect_with_ticket` dialer (using the single
//! [`PeerEndpointTable::select_dial_bridges`] merge site), and inbound `WIRE_PAIR_CTRL` /
//! `WIRE_SOMATIC_CHUNK` / `WIRE_COOKIE_CHALLENGE` handlers.
//!
//! Imports ONLY from `super::endpoints` and `super::arq_io` in the strictly acyclic transport DAG:
//! `endpoints -> arq_io -> handshake -> relay_bgp -> mod`.
use super::arq_io::{
    ChunkCollector, DiscoveryWireMsg, FRAME_UID_SEQ, InboundMeshEvent, LinkMedium, MAX_PAIR_CHUNK_SLICE, MAX_PENDING_PEERS,
    MAX_RENDEZVOUS_SLOTS_PER_TAG, PeerSession, PendingWireFrame, PermittedDatagram, ProbeState, RelayAuthContext, RelayedHopCtx,
    RendezvousEntry, SessionLifecycle, SessionRole, UdpTxRouter, WIRE_PAIR_CTRL, WIRE_SOMATIC_CHUNK, blast_wire_and_relay,
    encode_discovery_bytes, mint_command_permit_batch, pair_dgrams_with_command_permits, relay_egress_ok,
    rewrap_whitened_wire_frame, seal_whitened_cookie_challenge, seal_whitened_wire_frame, select_punch_targets,
    send_rendezvous_register_tag, session_osmotic_potential, session_should_preserve_ip_over_ble, wrap_in_social_relay_packets, }; use super::endpoints::{
    BGP_REDUNDANCY_PER_BUCKET, ConnectedPeerInfo, DEFAULT_DISCOVERY_UDP_PORT, DEFAULT_EPHEMERAL_BRIDGE_LEASE_SECS,
    DEFAULT_MYCELIUM_UDP_PORT, DISCOVERY_MULTICAST_V4, DISCOVERY_MULTICAST_V6, FifoMap, FifoSet, LinkLease, LivePairTicket,
    LocalIdentitySnapshot, MAX_BRIDGE_SPECS, MAX_PENDING_FRAMES_PER_PEER, MAX_RESOLVED_IPS_PER_HOST,
    PeerEndpointEntry, PeerEndpointTable, PeerTrustEntry, VirtualLanBus,
    ble_link_id_from_peer_id, ble_virtual_socket_addr, compute_reachability_pong_proof, derive_blinded_relay_target_tag,
    derive_blinded_return_tag, derive_friend_reconnect_key, derive_pair_wire_cloak_key, discover_local_interface_ips,
    fill_random_bytes, is_dummy_or_unusable_direct_addr, is_own_local_socket_endpoint_in_pool, is_unscoped_ipv6_link_local,
    normalize_bridge_spec_list, resolve_advertised_addr,
    resolve_bridge_specs_with_keys, sanitize_wire_display_name, spacetime_s_from_atomic, unmap_socket_addr, };
use crate::error::UiError; use crate::verified_kernels::{
    MAX_ACTIVE_SESSIONS, MAX_RELAY_BURST_PKTS, MAX_RELAY_PER_IP_SERVER_PKTS_PER_SEC, MAX_RELAY_PKTS_PER_SEC, MAX_ROUTED_RELAY_TTL,
    bounded_cache_evict_count, classify_inbound_pair_lease_mode, compute_bootstrap_relay_shortfall,
    compute_prefix_fair_share_rate_kernel, decide_bilateral_cross_dial_session_install, effective_relay_aggregate_cap_pps,
    effective_relay_bucket_table_cap, effective_relay_source_cap_pps, effective_rendezvous_route_cap, scaled_token_bucket_refill,
    token_bucket_step_exec, };
use crate::verified_transport_fsm::{
    FRAME_CLASS_DISCOVERY_OR_PROBE, FRAME_CLASS_HANDSHAKE, FRAME_CLASS_LEASE_REGISTER, MAX_PERMIT_WIRE_BYTES,
    MIN_NAT_LEASE_HORIZON_MS, PEER_ROLE_RELAY_INFRA, PEER_ROLE_SOCIAL, PEER_ROLE_TRANSIT_ONLY, TransportBgpRouteRank,
    VerifiedCryptoProof, VerifiedDirectPongWitness, VerifiedEmitPermit, VerifiedTransportMachine, bytes16_eq, bytes32_eq,
    evaluate_pair_auth_and_stage1a_fsm, transport_bgp_route_strictly_better, }; use mycelium_bgp::{
    FlapDamper, FlapEventKind, LOCAL_PREF_DIRECT_WAN_UDP, LOCAL_PREF_PEER_DERP, compute_tie_hash,
    verified_bgp::bgp_hop_vector_loop_free_kernel, };
use mycelium_crypto::{PeerId, SuiteId, keyed_mac}; use mycelium_data::L2CustodyBeacon64;
use mycelium_nat::{AdaptiveNatHorizonTable, DCUTR_SYMMETRIC_COOLDOWN_SECS, MIN_PROBE_SPACING_MS, NAT_HORIZON_MAX_SECS, StunObservation};
use mycelium_wire::shadow_tcp::SIP022_MAX_TIMESTAMP_SKEW_SECS; use mycelium_wire::{
    CookieChallenge64B, GateIngestOutcome, HandshakeMode, InitiatorHandshake, ResponderFlight, SIP022_PSK_UDP_MIN_OVERHEAD, SomaticGate,
    WireError, derive_stealth_demux_rid, open_sip022_psk_datagram, seal_sip022_psk_datagram, }; use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque}; use std::net::{IpAddr, Ipv4Addr, SocketAddr}; use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering}; use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant}; use subtle::ConstantTimeEq; use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
pub(crate) const EXPLICIT_BOOTSTRAP_RENEW_INTERVAL_SECS: u64 = 14;
pub(crate) const HANDSHAKE_HAPPY_EYEBALLS_STAGE1A_MS: u64 = 150; pub(crate) const HANDSHAKE_STAGE_RETRY_MS: u64 = 220;
pub(crate) const HANDSHAKE_STAGE_TIMEOUT_SECS: u64 = 12; pub(crate) const MAX_SEEN_RELAY_FRAGS: usize = 4_096;
pub(crate) const MAX_LOCAL_RETURN_TOKENS: usize = 256; pub(crate) const MAX_EPHEMERAL_RETURN_ROUTES: usize = 4_096;
pub(crate) const MAX_PENDING_HOLE_PUNCH_NONCES: usize = 512; pub(crate) const MAX_VERIFIED_PUNCH_ADDRS: usize = 2_048;
pub(crate) const MAX_NEIGHBOR_FLUX_ENTRIES: usize = 2_048; pub(crate) const MAX_PENDING_HANDSHAKE_COLLECTORS: usize = 256;
pub(crate) const MAX_BGP_NEXT_HOP_TAGS: usize = 4_096;
pub(crate) const MAX_BGP_FLAP_DAMPERS: usize = MAX_BGP_NEXT_HOP_TAGS * BGP_REDUNDANCY_PER_BUCKET;
pub(crate) const MAX_BGP_ANNOUNCED_TAGS: usize = 256; pub(crate) const RELAY_PREFIX_SHARD_COUNT: usize = 64;
pub(crate) const PENDING_PEER_META_TTL: Duration = Duration::from_secs(60);
pub(crate) const PENDING_BLIND_TRANSIT_TTL: Duration = Duration::from_secs(60);
pub(crate) const MAX_INVITE_PSKS: usize = 64;
pub(crate) const MAX_ACTIVE_DIAL_PSKS: usize = 64;
pub(crate) const MAX_EXTRA_RENDEZVOUS_TAGS: usize = 32;
pub(crate) const MAX_ADDR_TO_PEER: usize = 512;
pub(crate) const MAX_STEALTH_DEMUX_RIDS: usize = 32_768;
pub(crate) const MAX_PEER_DEMUX_SESSIONS: usize = 256;
pub(crate) const MAX_REVOKED_PEERS: usize = 4_096;
pub(crate) const MAX_DEAD_SESSION_BOUNCE: usize = 512;
pub(crate) const MAX_LOCAL_BOUND_ADDRS: usize = 16;
pub(crate) const MAX_BOOTSTRAP_BRIDGE_ADDRS: usize = 64;
pub(crate) const MAX_BOOTSTRAP_BRIDGE_SPECS: usize = 16;
pub(crate) const MAX_RESOLVED_BOOTSTRAP_HOSTS: usize = 16;
pub(crate) const MAX_PEER_RENDEZVOUS_PEERS: usize = 1_024;
pub(crate) const MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER: usize = 8;
pub(crate) const MAX_DISCOVERY_TARGETS: usize = 128;
pub(crate) const MAX_VIRTUAL_LAN_BUSES: usize = 16;
pub(crate) const MAX_WAKE_DIAL_BACKOFF: usize = 256;
pub(crate) const MAX_HANDSHAKE_WAITERS: usize = 256;
pub(crate) const MAX_PROBE_WAITERS_PER_PEER: usize = 8;
pub(crate) const MAX_PEER_DIAL_LOCKS: usize = 256;
pub(crate) const MAX_WITNESS_LEASE_TIMESTAMPS: usize = 64;
pub(crate) const MAX_PENDING_WITNESS_PROBES: usize = 64;
pub(crate) const MAX_ASSURED_NAT_TARGETS: usize = 512;
pub(crate) const MAX_PENDING_NAT_ASSURE: usize = 16;
pub(crate) const MAX_VERIFIED_PEER_WITNESSES: usize = 256;
pub(crate) const MAX_DCUTR_SYMMETRIC_COOLDOWNS: usize = 512;
pub(crate) const MAX_PEER_TRUST_PLANE: usize = 4_096;
pub(crate) static WAITER_GEN_SEQ: AtomicU64 = AtomicU64::new(1);
#[inline]
pub(crate) fn alloc_waiter_gen() -> u64 {
    WAITER_GEN_SEQ.fetch_add(1, Ordering::Relaxed)
}
const STEALTH_DEMUX_LOOKBACK: u64 = 32; const STEALTH_DEMUX_LOOKAHEAD: u64 = 95;
/// Derive an 8-byte blinded AS-hop tag from a 32-byte `PeerId` for loop-free multi-hop BGP vectors.
#[must_use] pub fn derive_blinded_bgp_as_tag(peer_id: &[u8; 32]) -> [u8; 8] {
    let d = blake3::derive_key("mycelium-v1-bgp-blinded-as-hop-tag", peer_id); [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]] }
fn relay_prefix_shard_index(ip: IpAddr) -> usize { let mut h = blake3::Hasher::new_derive_key("mycelium-v1-relay-prefix-shard-64");
    match ip { IpAddr::V4(v4) => { let o = v4.octets(); h.update(&[4, o[0], o[1], o[2]]); } IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() { let o = v4.octets(); h.update(&[4, o[0], o[1], o[2]]); } else {
                let b = v6.octets(); h.update(&[6]); h.update(&b[..6]); } } }
    (h.finalize().as_bytes()[0] as usize) & (RELAY_PREFIX_SHARD_COUNT - 1) }
/// Pure bilateral cross-dial tie-breaker shared by initiator and responder session-install paths.
#[must_use] pub(crate) fn should_yield_cross_dial(
    same_addr: bool, existing_initiated_locally: bool, candidate_is_local_initiator: bool, local_is_lower_peer_id: bool,
    within_cross_dial_window: bool, ) -> bool {
    let is_simultaneous_cross_dial = existing_initiated_locally != candidate_is_local_initiator;
    !decide_bilateral_cross_dial_session_install( local_is_lower_peer_id, true, existing_initiated_locally,
        candidate_is_local_initiator, same_addr, within_cross_dial_window, is_simultaneous_cross_dial, ) }
/// Encrypted pre-handshake control message (`SIP022` PSK UDP AEAD under `derive_pair_wire_cloak_key`).
#[derive(Clone, Debug, Serialize, Deserialize)] pub(crate) enum PairControlMsg { PairKeyRequest { #[serde(with = "serde_bytes")]
        req_nonce: Vec<u8>, #[serde(with = "serde_bytes")] init_peer_id: Vec<u8>, #[serde(with = "serde_bytes")] psk_mac: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")] target_peer_id: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")] init_punch_addrs: Vec<String>, }, PairKeyChunk {
        #[serde(with = "serde_bytes")] req_nonce: Vec<u8>, chunk_idx: u16, total_chunks: u16, #[serde(with = "serde_bytes")]
        data: Vec<u8>, }, PairInitKeyChunk { #[serde(with = "serde_bytes")] req_nonce: Vec<u8>, chunk_idx: u16, total_chunks: u16,
        #[serde(with = "serde_bytes")] data: Vec<u8>, }, PairInitKeyAck { #[serde(with = "serde_bytes")] req_nonce: Vec<u8>, },
    PairChunk0Ack { handshake_id: u64, }, PairRespFlightChunk { handshake_id: u64, chunk_idx: u16, total_chunks: u16,
        #[serde(with = "serde_bytes")] data: Vec<u8>, }, } #[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PairKeyBundle { #[serde(with = "serde_bytes")] pub req_nonce: Vec<u8>, #[serde(with = "serde_bytes")]
    pub peer_id: Vec<u8>, pub handle: String, #[serde(default, skip_serializing_if = "String::is_empty")] pub display_name: String,
    pub suite_id: u8, #[serde(with = "serde_bytes")] pub static_kem_ek: Vec<u8>, #[serde(with = "serde_bytes")] pub sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")] pub mac: Vec<u8>, #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resp_punch_addrs: Vec<String>, } #[derive(Clone, Debug, Serialize, Deserialize)] pub(crate) struct PairInitKeyBundle {
    #[serde(with = "serde_bytes")] pub req_nonce: Vec<u8>, #[serde(with = "serde_bytes")] pub peer_id: Vec<u8>, pub handle: String,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub display_name: String, #[serde(with = "serde_bytes")]
    pub static_kem_ek: Vec<u8>, #[serde(with = "serde_bytes")] pub sig_vk: Vec<u8>, #[serde(with = "serde_bytes")] pub mac: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub init_punch_addrs: Vec<String>, #[serde(default)]
    pub soft_bridge: bool, } #[derive(Clone, Debug, Serialize, Deserialize)] pub(crate) struct WireResponderFlight {
    pub handshake_id: u64, pub suite_byte: u8, pub mode_byte: u8, #[serde(with = "serde_bytes")] pub ct_ephem: Vec<u8>,
    #[serde(default, with = "serde_bytes")] pub ct_resp_static: Option<Vec<u8>>, #[serde(default, with = "serde_bytes")]
    pub encrypted_composite_sig: Option<Vec<u8>>, #[serde(with = "serde_bytes")] pub resp_confirm_tag: Vec<u8>, }
impl WireResponderFlight { pub fn from_flight(f: &ResponderFlight) -> Self { Self { handshake_id: f.handshake_id(),
            suite_byte: f.suite().as_byte(), mode_byte: f.mode() as u8, ct_ephem: f.ct_ephem().to_vec(),
            ct_resp_static: f.ct_resp_static().map(<[u8]>::to_vec), encrypted_composite_sig: f.encrypted_composite_sig().map(<[u8]>::to_vec),
            resp_confirm_tag: f.resp_confirm_tag().to_vec(), } } pub fn into_flight(self) -> Result<ResponderFlight, UiError> {
        let suite = SuiteId::from_byte(self.suite_byte)?; let mode = HandshakeMode::try_from(self.mode_byte)?;
        let tag: [u8; 32] = self.resp_confirm_tag.try_into().map_err(|_| UiError::LiveMesh("invalid resp_confirm_tag len".into()))?;
        Ok(ResponderFlight::from_wire_parts(self.handshake_id, suite, mode, self.ct_ephem, self.ct_resp_static, self.encrypted_composite_sig, tag)?) }
} #[derive(Clone, Copy)] pub(crate) enum Chunk0Outcome { Ack, Challenge(CookieChallenge64B), } #[derive(Clone)]
pub(crate) struct PendingPeerMeta {
    pub handle: String, pub display_name: String, pub static_kem_ek: Vec<u8>, pub sig_vk: Vec<u8>, pub invite_psk: [u8; 32],
    pub matched_psk: [u8; 32], pub punch_addrs: Vec<SocketAddr>, pub soft_bridge: bool, pub recorded_at: Instant, } pub(crate) struct ReceivedBundleMeta {
    pub bundle: PairKeyBundle, pub responder_addr: SocketAddr, pub relayed_via: Option<SocketAddr>,
    pub relayed_return_tag: Option<[u8; 32]>, } pub(crate) struct PeerDialSlot { pub explicit_gen: AtomicU64,
    pub in_flight: AtomicUsize, pub mutex: AsyncMutex<()>, } impl PeerDialSlot { pub fn new() -> Self {
        Self { explicit_gen: AtomicU64::new(0), in_flight: AtomicUsize::new(0), mutex: AsyncMutex::new(()) } } }
pub(crate) struct PeerDialInflightGuard { slot: Arc<PeerDialSlot>, } impl PeerDialInflightGuard {
    pub fn acquire(slot: Arc<PeerDialSlot>) -> Self { slot.in_flight.fetch_add(1, Ordering::AcqRel); Self { slot } } }
impl Drop for PeerDialInflightGuard { fn drop(&mut self) { self.slot.in_flight.fetch_sub(1, Ordering::AcqRel); } }
pub(crate) fn acquire_peer_dial_slot(
    peer_dial_locks: &StdMutex<HashMap<[u8; 32], Arc<PeerDialSlot>>>,
    target_peer_id: [u8; 32],
) -> Result<Arc<PeerDialSlot>, UiError> {
    let mut m = peer_dial_locks
        .lock()
        .map_err(|_| UiError::LiveMesh("peer_dial_locks poisoned".into()))?;
    if let Some(existing) = m.get(&target_peer_id) {
        return Ok(Arc::clone(existing));
    }
    if m.len() >= MAX_PEER_DIAL_LOCKS {
        m.retain(|_, slot| !(Arc::strong_count(slot) == 1 && slot.in_flight.load(Ordering::Acquire) == 0));
    }
    if m.len() >= MAX_PEER_DIAL_LOCKS {
        return Err(UiError::LiveMesh("concurrent peer dial lock table at capacity (256)".into()));
    }
    let slot = Arc::new(PeerDialSlot::new());
    m.insert(target_peer_id, Arc::clone(&slot));
    Ok(slot)
}
/// Typed BGP next-hop route record carrying blinded AS-hop vectors for loop-free multi-hop routing.
#[derive(Clone, Debug, PartialEq, Eq)] pub struct BgpNextHopRecord { pub next_hop_addr: SocketAddr, pub next_hop_peer_id: [u8; 32],
    pub as_path_len: u8, pub med_rtt_ms: u32, pub as_hops: Vec<[u8; 8]>, } impl BgpNextHopRecord { #[must_use]
    pub const fn as_tuple(&self) -> (SocketAddr, [u8; 32], u8, u32) {
        (self.next_hop_addr, self.next_hop_peer_id, self.as_path_len, self.med_rtt_ms) } }
/// Bounded BGP next-hop route table backed by [`mycelium_bgp::FlapDamper`] hysteresis,
/// Verus-verified [`bgp_hop_vector_loop_free_kernel`], and Law-IV quantized 5-tuple
/// [`transport_bgp_route_strictly_better`] strict weak order.
#[derive(Clone, Debug)] pub struct BgpNextHopTable { local_peer_id: [u8; 32], local_as_tag: [u8; 8],
    entries: FifoMap<[u8; 32], Vec<BgpNextHopRecord>>, dampers: FifoMap<([u8; 32], [u8; 32]), FlapDamper>, } impl BgpNextHopTable {
    #[must_use] pub fn new(local_peer_id: [u8; 32]) -> Self { Self { local_peer_id,
            local_as_tag: derive_blinded_bgp_as_tag(&local_peer_id), entries: FifoMap::new(MAX_BGP_NEXT_HOP_TAGS),
            dampers: FifoMap::new(MAX_BGP_FLAP_DAMPERS), } }
    fn eval_damper(&self, blinded_tag: [u8; 32], next_hop_pid: [u8; 32], now_ms: u64) -> (bool, u64) {
        match self.dampers.get(&(blinded_tag, next_hop_pid)).copied() { Some(mut d) => { d.advance_time_ms(now_ms);
                (d.is_suppressed(), d.combined_penalty()) } None => (false, 0), } }
    fn route_rank(
        local_peer_id: [u8; 32], entry: &BgpNextHopRecord, trust_plane: &HashMap<[u8; 32], PeerTrustEntry>, flap_penalty: u64,
    ) -> TransportBgpRouteRank {
        let trust = trust_plane.get(&entry.next_hop_peer_id).copied().unwrap_or_default();
        let tw = if trust.holds_relay_cap && !trust.is_bad { trust.transit_weight_q32 } else { 0 };
        let local_pref = if trust.holds_relay_cap && !trust.is_bad { LOCAL_PREF_DIRECT_WAN_UDP } else { LOCAL_PREF_PEER_DERP };
        let eff_med = entry.med_rtt_ms.saturating_sub((u64::from(tw) >> 24) as u32);
        let th = compute_tie_hash(&PeerId(local_peer_id), &PeerId(entry.next_hop_peer_id));
        let tie_key = u64::from_be_bytes([th[0], th[1], th[2], th[3], th[4], th[5], th[6], th[7]]);
        TransportBgpRouteRank {
            local_pref,
            as_hops: entry.as_path_len,
            med_rtt_ms: eff_med,
            flap_penalty,
            tie_key,
        }
    }
    #[inline]
    fn compare_ranks(a: TransportBgpRouteRank, b: TransportBgpRouteRank) -> std::cmp::Ordering {
        if transport_bgp_route_strictly_better(a, b) {
            std::cmp::Ordering::Less
        } else if transport_bgp_route_strictly_better(b, a) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    }
    pub fn record_next_hop(
        &mut self, blinded_tag: [u8; 32], next_hop_addr: SocketAddr, next_hop_pid: [u8; 32], hops: u8, med_rtt_ms: u32,
        trust_plane: &HashMap<[u8; 32], PeerTrustEntry>, now_ms: u64, ) -> bool {
        let as_hops = vec![derive_blinded_bgp_as_tag(&next_hop_pid)];
        self.record_next_hop_with_path(blinded_tag, next_hop_addr, next_hop_pid, hops, med_rtt_ms, as_hops, trust_plane, now_ms) }
    #[allow(clippy::too_many_arguments)] pub fn record_next_hop_with_path(
        &mut self, blinded_tag: [u8; 32], next_hop_addr: SocketAddr, next_hop_pid: [u8; 32], hops: u8, med_rtt_ms: u32,
        as_hops: Vec<[u8; 8]>, trust_plane: &HashMap<[u8; 32], PeerTrustEntry>, now_ms: u64, ) -> bool {
        let med_rtt_ms = (med_rtt_ms / 16) * 16;
        let eff_hops = hops.max(as_hops.len().min(usize::from(u8::MAX)) as u8);
        let contains_local = next_hop_pid == self.local_peer_id || as_hops.contains(&self.local_as_tag);
        let has_dup = (0..as_hops.len()).any(|i| as_hops[i + 1..].contains(&as_hops[i]));
        if !bgp_hop_vector_loop_free_kernel(eff_hops, contains_local, has_dup) || usize::from(eff_hops) > mycelium_bgp::MAX_AS_HOPS
            || trust_plane.get(&next_hop_pid).is_some_and(|e| e.is_bad) { return false; }
        if let Some(d) = self.dampers.get_mut(&(blinded_tag, next_hop_pid)) { d.advance_time_ms(now_ms); }
        let prev_best = self.entries.get(&blinded_tag).and_then(|v| v.first()).map(|r| (r.next_hop_peer_id, r.next_hop_addr, r.as_path_len, r.as_hops.clone()));
        let local_pid = self.local_peer_id; let mut current = self.entries.get(&blinded_tag).cloned().unwrap_or_default();
        current.retain(|rec| rec.next_hop_peer_id != next_hop_pid && !trust_plane.get(&rec.next_hop_peer_id).is_some_and(|e| e.is_bad));
        current.push(BgpNextHopRecord { next_hop_addr, next_hop_peer_id: next_hop_pid, as_path_len: eff_hops, med_rtt_ms, as_hops });
        let dampers = &self.dampers; current.sort_by(|a, b| {
            let eval = |pid: [u8; 32]| match dampers.get(&(blinded_tag, pid)).copied() { Some(mut d) => { d.advance_time_ms(now_ms);
                    (d.is_suppressed(), d.combined_penalty()) } None => (false, 0), }; let (sup_a, pen_a) = eval(a.next_hop_peer_id);
            let (sup_b, pen_b) = eval(b.next_hop_peer_id); let key_a = Self::route_rank(local_pid, a, trust_plane, pen_a);
            let key_b = Self::route_rank(local_pid, b, trust_plane, pen_b);
            sup_a.cmp(&sup_b).then_with(|| Self::compare_ranks(key_a, key_b)) });
        current.truncate(BGP_REDUNDANCY_PER_BUCKET);
        let changed = prev_best != current.first().map(|r| (r.next_hop_peer_id, r.next_hop_addr, r.as_path_len, r.as_hops.clone()));
        self.entries.insert(blinded_tag, current); changed }
    pub fn remove_next_hop_peer(&mut self, next_hop_pid: &[u8; 32], now_ms: u64) { let mut withdrawn_tags = Vec::new();
        self.entries.retain(|&btag, records| { let before = records.len();
            records.retain(|rec| &rec.next_hop_peer_id != next_hop_pid); if records.len() != before { withdrawn_tags.push(btag); }
            !records.is_empty() }); for btag in withdrawn_tags {
            let damper = self.dampers.get_or_insert_with((btag, *next_hop_pid), FlapDamper::new); damper.advance_time_ms(now_ms);
            damper.record_event(now_ms, FlapEventKind::Withdrawal); } } pub fn advance_dampers(&mut self, now_ms: u64) {
        for damper in self.dampers.values_mut() { damper.advance_time_ms(now_ms); } } #[must_use] pub fn top_next_hop_addrs(
        &self, blinded_tag: &[u8; 32], revoked_peers: &HashSet<[u8; 32]>, trust_plane: &HashMap<[u8; 32], PeerTrustEntry>, now_ms: u64,
    ) -> Vec<SocketAddr> { self.entries .get(blinded_tag) .map(|entries| {
                let mut live: Vec<(&BgpNextHopRecord, TransportBgpRouteRank)> = entries .iter() .filter_map(|e| {
                        if revoked_peers.contains(&e.next_hop_peer_id) || trust_plane.get(&e.next_hop_peer_id).is_some_and(|t| t.is_bad) {
                            return None; } let (suppressed, penalty) = self.eval_damper(*blinded_tag, e.next_hop_peer_id, now_ms);
                        if suppressed { return None; } Some((e, Self::route_rank(self.local_peer_id, e, trust_plane, penalty))) })
                    .collect(); live.sort_by(|(_, ka), (_, kb)| Self::compare_ranks(*ka, *kb));
                live.into_iter().map(|(e, _)| e.next_hop_addr).take(BGP_REDUNDANCY_PER_BUCKET).collect() }) .unwrap_or_default() }
    #[must_use] pub fn route_records_for(&self, blinded_tag: &[u8; 32], now_ms: u64) -> Vec<BgpNextHopRecord> { self.entries
            .get(blinded_tag)
            .map(|entries| entries.iter().filter(|e| !self.eval_damper(*blinded_tag, e.next_hop_peer_id, now_ms).0).cloned().collect())
            .unwrap_or_default() } #[must_use] pub fn all_active_route_records(
        &self, revoked_peers: &HashSet<[u8; 32]>, trust_plane: &HashMap<[u8; 32], PeerTrustEntry>, now_ms: u64,
    ) -> Vec<([u8; 32], BgpNextHopRecord)> { let mut out = Vec::new(); for (&btag, entries) in self.entries.iter() {
            let mut best_opt: Option<(&BgpNextHopRecord, TransportBgpRouteRank)> = None; for e in entries {
                if revoked_peers.contains(&e.next_hop_peer_id) || trust_plane.get(&e.next_hop_peer_id).is_some_and(|t| t.is_bad) {
                    continue; } let (suppressed, penalty) = self.eval_damper(btag, e.next_hop_peer_id, now_ms); if suppressed {
                    continue; } let sk = Self::route_rank(self.local_peer_id, e, trust_plane, penalty);
                let replace = match &best_opt { None => true, Some((_, best_sk)) => transport_bgp_route_strictly_better(sk, *best_sk),
                }; if replace { best_opt = Some((e, sk)); } }
            if let Some((best, _)) = best_opt { out.push((btag, best.clone())); } } out } #[must_use]
    pub fn routes_for(&self, blinded_tag: &[u8; 32], now_ms: u64) -> Vec<(SocketAddr, [u8; 32], u8, u32)> {
        self.route_records_for(blinded_tag, now_ms).into_iter().map(|r| r.as_tuple()).collect() } #[must_use]
    pub fn damper_for(&self, blinded_tag: &[u8; 32], next_hop_pid: &[u8; 32], now_ms: u64) -> Option<FlapDamper> {
        let mut d = self.dampers.get(&(*blinded_tag, *next_hop_pid)).copied()?; d.advance_time_ms(now_ms); Some(d) } #[must_use]
    pub fn damper_count(&self) -> usize { self.dampers.len() } }

#[derive(Copy, Clone, Debug)]
pub(crate) struct RelayedReplyRoute {
    pub via_addr: SocketAddr,
    pub reply_blinded_tag: [u8; 32],
}

impl RelayedReplyRoute {
    #[inline]
    #[must_use]
    pub fn from_ctx(ctx: Option<RelayedHopCtx>) -> Option<Self> {
        ctx.map(|r| Self {
            via_addr: r.via_addr,
            reply_blinded_tag: r.reply_blinded_tag,
        })
    }
}

pub(crate) type InitAckWaiterEntry = (u64, oneshot::Sender<Option<RelayedReplyRoute>>);
pub(crate) type Chunk0WaiterEntry = (u64, oneshot::Sender<(Chunk0Outcome, Option<RelayedReplyRoute>)>, Vec<u8>);
pub(crate) type FlightWaiterEntry = (u64, oneshot::Sender<(WireResponderFlight, Option<RelayedReplyRoute>)>);

pub(crate) struct MeshEngineState {
    pub transport_fsm: VerifiedTransportMachine,
    pub gate: SomaticGate,
    pub relay_auth: RelayAuthContext,
    pub persist_key: [u8; 32],
    pub rvz_master_secret: [u8; 32],
    pub standing_invite_psk: [u8; 32],
    pub quarantine_shareable_invites: bool,
    pub allows_blind_transit: bool,
    pub local_custody_beacon: L2CustodyBeacon64,
    pub invite_psks: HashMap<[u8; 32], u64>,
    pub active_dial_psks: VecDeque<[u8; 32]>,
    pub active_dial_psk_counts: HashMap<[u8; 32], usize>,
    pub responder_ephem_return_token: [u8; 16],
    pub local_return_tags: FifoSet<[u8; 32]>,
    pub extra_rendezvous_tags: FifoSet<[u8; 32]>,
    pub pending_init_key_chunks: FifoMap<[u8; 16], ChunkCollector>,
    pub completed_init_nonces: VecDeque<([u8; 16], [u8; 32], [u8; 32])>,
    pub acked_chunk0_ids: VecDeque<(u64, [u8; 32])>,
    pub cached_resp_flights: VecDeque<(u64, [u8; 32], Vec<Vec<u8>>)>,
    pub hs_to_psk: FifoMap<u64, [u8; 32]>,
    pub pending_peer_meta: FifoMap<[u8; 32], PendingPeerMeta>,
    pub sessions: HashMap<[u8; 32], PeerSession>,
    pub addr_to_peer: FifoMap<SocketAddr, [u8; 32]>,
    pub stealth_demux_table: HashMap<[u8; 8], [u8; 32]>,
    pub peer_demux_rids: HashMap<[u8; 32], (u64, Vec<[u8; 8]>)>,
    pub revoked_peers: FifoSet<[u8; 32]>,
    pub endpoints: PeerEndpointTable,
    pub last_dead_session_bounce: FifoMap<[u8; 32], Instant>,
    pub local_bound_addr: SocketAddr,
    pub local_bound_addrs: Vec<SocketAddr>,
    pub engine_origin: Instant,
    pub external_local_ips: Vec<IpAddr>,
    pub observed_reflexive_addrs: VecDeque<SocketAddr>,
    pub stun_observations: Vec<StunObservation>,
    pub pending_hole_punch_nonces: FifoMap<([u8; 16], SocketAddr), ([u8; 32], Instant)>,
    pub verified_direct_punch_addrs: FifoSet<SocketAddr>,
    pub bootstrap_bridge_addrs: Vec<SocketAddr>,
    pub bootstrap_bridge_specs: Vec<String>,
    pub resolved_bootstrap_hostnames: HashMap<String, (Vec<SocketAddr>, u64)>,
    pub peer_rendezvous_addrs: FifoMap<[u8; 32], Vec<SocketAddr>>,
    pub bridges_persist_path: Option<PathBuf>,
    pub simulate_strict_nat_unsolicited_drop: bool,
    pub ble_bearer_enabled: bool,
    pub discovery_targets: Vec<SocketAddr>,
    pub virtual_lan_buses: Vec<Arc<VirtualLanBus>>,
    pub rendezvous_routes: HashMap<[u8; 32], Vec<RendezvousEntry>>,
    pub rendezvous_routes_order: VecDeque<[u8; 32]>,
    pub ephemeral_return_routes: FifoMap<[u8; 32], (SocketAddr, Instant, bool)>,
    pub bgp_routes: BgpNextHopTable,
    pub pending_peer_frames: FifoMap<[u8; 32], VecDeque<PendingWireFrame>>,
    pub wake_dial_backoff: FifoMap<[u8; 32], (u32, Instant)>,
    pub bgp_announce_dirty: Arc<AtomicBool>,
    pub arq_notify: Arc<Notify>,
    pub keepalive_notify: Arc<Notify>,
    pub relay_reassembly: FifoMap<[u8; 16], (ChunkCollector, Instant)>,
    pub seen_relay_frags: FifoSet<([u8; 16], u16)>,
    pub neighbor_flux: FifoMap<SocketAddr, (u64, u64)>,
    pub relay_agg_tokens: u32,
    pub relay_agg_last_refill: Instant,
    pub relay_agg_last_cap: u32,
    pub relay_prefix_shards: [(u32, Instant, Instant); RELAY_PREFIX_SHARD_COUNT],
    pub relay_source_tokens: FifoMap<SocketAddr, (u32, Instant)>,
    pub relay_ip_tokens: FifoMap<IpAddr, (u32, Instant)>,
    pub key_bundle_collectors: FifoMap<[u8; 16], ChunkCollector>,
    pub key_bundle_waiters: FifoMap<[u8; 16], (u64, oneshot::Sender<ReceivedBundleMeta>)>,
    pub init_ack_waiters: FifoMap<[u8; 16], InitAckWaiterEntry>,
    pub chunk0_waiters: FifoMap<u64, Chunk0WaiterEntry>,
    pub flight_collectors: FifoMap<u64, ChunkCollector>,
    pub flight_waiters: FifoMap<u64, FlightWaiterEntry>,
    pub unsolicited_probe_waiters: FifoMap<[u8; 32], Vec<(u64, oneshot::Sender<bool>)>>,
    pub dht_rpc_collectors: FifoMap<(SocketAddr, u64), (ChunkCollector, Instant)>,
    pub nat_horizons: AdaptiveNatHorizonTable,
    pub current_network_fingerprint: u64,
    pub last_stun_net_fp: u64,
    pub witness_lease_timestamps: FifoMap<SocketAddr, Instant>,
    pub pending_witness_renewal_probes: FifoMap<SocketAddr, Instant>,
    pub assured_nat_targets: FifoSet<SocketAddr>,
    pub pending_nat_assure: Vec<(SocketAddr, Vec<u8>, Instant)>,
    pub verified_peer_witnesses: FifoMap<[u8; 32], SocketAddr>,
    pub pending_blind_transit_peers: FifoMap<[u8; 32], Instant>,
    pub dcutr_symmetric_cooldowns: FifoMap<(u64, [u8; 32]), Instant>,
    pub peer_trust_plane: FifoMap<[u8; 32], PeerTrustEntry>,
}

impl MeshEngineState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        initial_binding_gen: u64,
        local_peer_id: [u8; 32],
        gate: SomaticGate,
        relay_auth: RelayAuthContext,
        persist_key: [u8; 32],
        rvz_master_secret: [u8; 32],
        standing_invite_psk: [u8; 32],
        responder_ephem_return_token: [u8; 16],
        local_addr: SocketAddr,
        mut local_bound_addrs: Vec<SocketAddr>,
        now_init: Instant,
        net_fp: u64,
        bgp_announce_dirty: Arc<AtomicBool>,
        arq_notify: Arc<Notify>,
        keepalive_notify: Arc<Notify>,
    ) -> Self {
        local_bound_addrs.truncate(MAX_LOCAL_BOUND_ADDRS);
        let relay_mode = relay_auth.is_relay_server_mode();
        let initial_agg_cap = effective_relay_aggregate_cap_pps(relay_mode);
        let relay_bucket_cap = effective_relay_bucket_table_cap(relay_mode);
        let old_shard_ts = now_init.checked_sub(Duration::from_secs(10)).unwrap_or(now_init);
        let mut invite_psks = HashMap::with_capacity(MAX_INVITE_PSKS);
        invite_psks.insert(standing_invite_psk, u64::MAX);
        Self {
            transport_fsm: VerifiedTransportMachine::new(initial_binding_gen, 0, MIN_NAT_LEASE_HORIZON_MS),
            gate,
            relay_auth,
            persist_key,
            rvz_master_secret,
            standing_invite_psk,
            quarantine_shareable_invites: false,
            allows_blind_transit: false,
            local_custody_beacon: L2CustodyBeacon64 {
                cap_flags: 0,
                aperture_k: 4,
                iblt_root_8b: [0u8; 8],
                locus_prefix_4b: [0u8; 4],
                unicast_port: local_addr.port(),
                mailbox_bloom_40b: [0u8; 40],
            },
            invite_psks,
            active_dial_psks: VecDeque::with_capacity(MAX_ACTIVE_DIAL_PSKS),
            active_dial_psk_counts: HashMap::with_capacity(MAX_ACTIVE_DIAL_PSKS),
            responder_ephem_return_token,
            local_return_tags: FifoSet::new(MAX_LOCAL_RETURN_TOKENS),
            extra_rendezvous_tags: FifoSet::new(MAX_EXTRA_RENDEZVOUS_TAGS),
            pending_init_key_chunks: FifoMap::new(MAX_PENDING_HANDSHAKE_COLLECTORS),
            completed_init_nonces: VecDeque::new(),
            acked_chunk0_ids: VecDeque::new(),
            cached_resp_flights: VecDeque::new(),
            hs_to_psk: FifoMap::new(MAX_PENDING_PEERS),
            pending_peer_meta: FifoMap::new(MAX_PENDING_PEERS),
            sessions: HashMap::new(),
            addr_to_peer: FifoMap::new(MAX_ADDR_TO_PEER),
            stealth_demux_table: HashMap::new(),
            peer_demux_rids: HashMap::new(),
            revoked_peers: FifoSet::new(MAX_REVOKED_PEERS),
            endpoints: PeerEndpointTable::new(),
            last_dead_session_bounce: FifoMap::new(MAX_DEAD_SESSION_BOUNCE),
            local_bound_addr: local_addr,
            local_bound_addrs,
            engine_origin: now_init,
            external_local_ips: Vec::new(),
            observed_reflexive_addrs: VecDeque::new(),
            stun_observations: Vec::new(),
            pending_hole_punch_nonces: FifoMap::new(MAX_PENDING_HOLE_PUNCH_NONCES),
            verified_direct_punch_addrs: FifoSet::new(MAX_VERIFIED_PUNCH_ADDRS),
            bootstrap_bridge_addrs: Vec::new(),
            bootstrap_bridge_specs: Vec::new(),
            resolved_bootstrap_hostnames: HashMap::new(),
            peer_rendezvous_addrs: FifoMap::new(MAX_PEER_RENDEZVOUS_PEERS),
            bridges_persist_path: None,
            simulate_strict_nat_unsolicited_drop: false,
            ble_bearer_enabled: false,
            discovery_targets: Vec::new(),
            virtual_lan_buses: Vec::new(),
            rendezvous_routes: HashMap::new(),
            rendezvous_routes_order: VecDeque::new(),
            ephemeral_return_routes: FifoMap::new(MAX_EPHEMERAL_RETURN_ROUTES),
            bgp_routes: BgpNextHopTable::new(local_peer_id),
            pending_peer_frames: FifoMap::new(MAX_PENDING_PEERS),
            wake_dial_backoff: FifoMap::new(MAX_WAKE_DIAL_BACKOFF),
            bgp_announce_dirty,
            arq_notify,
            keepalive_notify,
            relay_reassembly: FifoMap::new(MAX_SEEN_RELAY_FRAGS),
            seen_relay_frags: FifoSet::new(MAX_SEEN_RELAY_FRAGS),
            neighbor_flux: FifoMap::new(MAX_NEIGHBOR_FLUX_ENTRIES),
            relay_agg_tokens: initial_agg_cap,
            relay_agg_last_refill: now_init,
            relay_agg_last_cap: initial_agg_cap,
            relay_prefix_shards: [(initial_agg_cap, now_init, old_shard_ts); RELAY_PREFIX_SHARD_COUNT],
            relay_source_tokens: FifoMap::new(relay_bucket_cap),
            relay_ip_tokens: FifoMap::new(relay_bucket_cap),
            key_bundle_collectors: FifoMap::new(MAX_PENDING_HANDSHAKE_COLLECTORS),
            key_bundle_waiters: FifoMap::new(MAX_HANDSHAKE_WAITERS),
            init_ack_waiters: FifoMap::new(MAX_HANDSHAKE_WAITERS),
            chunk0_waiters: FifoMap::new(MAX_HANDSHAKE_WAITERS),
            flight_collectors: FifoMap::new(MAX_PENDING_HANDSHAKE_COLLECTORS),
            flight_waiters: FifoMap::new(MAX_HANDSHAKE_WAITERS),
            unsolicited_probe_waiters: FifoMap::new(MAX_HANDSHAKE_WAITERS),
            dht_rpc_collectors: FifoMap::new(MAX_PENDING_HANDSHAKE_COLLECTORS),
            nat_horizons: AdaptiveNatHorizonTable::new(),
            current_network_fingerprint: net_fp,
            last_stun_net_fp: net_fp,
            witness_lease_timestamps: FifoMap::new(MAX_WITNESS_LEASE_TIMESTAMPS),
            pending_witness_renewal_probes: FifoMap::new(MAX_PENDING_WITNESS_PROBES),
            assured_nat_targets: FifoSet::new(MAX_ASSURED_NAT_TARGETS),
            pending_nat_assure: Vec::new(),
            verified_peer_witnesses: FifoMap::new(MAX_VERIFIED_PEER_WITNESSES),
            pending_blind_transit_peers: FifoMap::new(MAX_PENDING_PEERS),
            dcutr_symmetric_cooldowns: FifoMap::new(MAX_DCUTR_SYMMETRIC_COOLDOWNS),
            peer_trust_plane: FifoMap::new(MAX_PEER_TRUST_PLANE),
        }
    }

    /// Bounded invite PSK insertion (`<= 64`), permanently pinning `standing_invite_psk`
    /// and evicting the earliest-expiry non-standing PSK when at capacity.
    pub fn insert_invite_psk(&mut self, psk: [u8; 32], expires_unix_s: u64) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.invite_psks.entry(psk) {
            e.insert(expires_unix_s);
            return;
        }
        while self.invite_psks.len() >= MAX_INVITE_PSKS {
            let standing = self.standing_invite_psk;
            let Some(victim) = self
                .invite_psks
                .iter()
                .filter(|&(k, _)| !bytes32_eq(k, &standing))
                .min_by_key(|&(_, &exp)| exp)
                .map(|(k, _)| *k)
            else {
                return;
            };
            self.invite_psks.remove(&victim);
        }
        self.invite_psks.insert(psk, expires_unix_s);
    }

    #[must_use]
    pub fn is_pair_psk_active(&self, psk: &[u8; 32], now_s: u64) -> bool {
        self.invite_psks.get(psk).is_some_and(|&exp| now_s <= exp)
            || self
                .endpoints
                .all_entries()
                .any(|ep| bytes32_eq(&ep.reconnect_key, psk) && !ep.lease.is_expired(now_s))
    }

    pub fn insert_addr_to_peer(&mut self, addr: SocketAddr, peer_id: [u8; 32]) {
        let sess_via = self.sessions.get(&peer_id).and_then(|s| s.relay_via);
        if self.is_dedicated_or_target_relay(&peer_id, sess_via.as_slice(), &addr)
            || is_dummy_or_unusable_direct_addr(&addr)
        {
            return;
        }
        if self.addr_to_peer.len() >= MAX_ADDR_TO_PEER && !self.addr_to_peer.contains_key(&addr) {
            let live_sessions = &self.sessions;
            self.addr_to_peer.retain(|_, pid| live_sessions.contains_key(pid));
        }
        self.addr_to_peer.insert(addr, peer_id);
    }

    pub fn upsert_peer_rendezvous_addrs(&mut self, peer_id: [u8; 32], addrs: Vec<SocketAddr>) {
        let mut clean: Vec<SocketAddr> = Vec::with_capacity(addrs.len().min(MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER));
        for a in addrs {
            let norm = unmap_socket_addr(a);
            if !self.is_own_local_endpoint(&norm) && !clean.contains(&norm) {
                clean.push(norm);
                if clean.len() >= MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER {
                    break;
                }
            }
        }
        if !clean.is_empty() {
            self.peer_rendezvous_addrs.insert(peer_id, clean);
        }
    }

    pub fn set_bootstrap_bridges_bounded(&mut self, specs: Vec<String>, addrs: Vec<SocketAddr>) {
        let mut clean_specs = normalize_bridge_spec_list(specs);
        clean_specs.truncate(MAX_BOOTSTRAP_BRIDGE_SPECS.min(MAX_BRIDGE_SPECS));
        let mut clean_addrs = Vec::with_capacity(addrs.len().min(MAX_BOOTSTRAP_BRIDGE_ADDRS));
        for a in addrs {
            let norm = unmap_socket_addr(a);
            if !clean_addrs.contains(&norm) {
                clean_addrs.push(norm);
                if clean_addrs.len() >= MAX_BOOTSTRAP_BRIDGE_ADDRS {
                    break;
                }
            }
        }
        self.bootstrap_bridge_specs = clean_specs;
        self.bootstrap_bridge_addrs = clean_addrs;
    }

    pub fn set_resolved_bootstrap_hostname(&mut self, spec: String, mut addrs: Vec<SocketAddr>, now_unix_s: u64) {
        addrs.truncate(MAX_RESOLVED_IPS_PER_HOST);
        if !self.resolved_bootstrap_hostnames.contains_key(&spec)
            && self.resolved_bootstrap_hostnames.len() >= MAX_RESOLVED_BOOTSTRAP_HOSTS
        {
            let active_specs = &self.bootstrap_bridge_specs;
            self.resolved_bootstrap_hostnames.retain(|k, _| active_specs.contains(k));
            if self.resolved_bootstrap_hostnames.len() >= MAX_RESOLVED_BOOTSTRAP_HOSTS
                && let Some(oldest_key) = self
                    .resolved_bootstrap_hostnames
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
            {
                self.resolved_bootstrap_hostnames.remove(&oldest_key);
            }
        }
        self.resolved_bootstrap_hostnames.insert(spec, (addrs, now_unix_s));
    }

    pub fn register_probe_waiter(&mut self, peer_id: [u8; 32], waiter_gen: u64, tx: oneshot::Sender<bool>) {
        let list = self.unsolicited_probe_waiters.get_or_insert_with(peer_id, Vec::new);
        list.retain(|(_, w)| !w.is_closed());
        while list.len() >= MAX_PROBE_WAITERS_PER_PEER {
            list.remove(0);
        }
        list.push((waiter_gen, tx));
    }

    pub fn promote_session_verified_direct_with_witness(
        &mut self,
        peer_id: [u8; 32],
        expected_nonce: [u8; 16],
        rx_nonce: [u8; 16],
        src_addr: SocketAddr,
        is_relayed_rx: bool,
        crypto_tag_valid: bool,
    ) -> bool {
        if !bytes16_eq(&expected_nonce, &rx_nonce) {
            return false;
        }
        let norm_src = unmap_socket_addr(src_addr);
        let src_is_session_relay = self
            .sessions
            .get(&peer_id)
            .and_then(|s| s.relay_via)
            .is_some_and(|rv| unmap_socket_addr(rv) == norm_src);
        let endpoint_role = if src_is_session_relay || self.is_dedicated_or_target_relay(&peer_id, &[], &norm_src) {
            PEER_ROLE_RELAY_INFRA
        } else if self.sessions.get(&peer_id).is_some_and(|s| s.role.is_transit_only()) {
            PEER_ROLE_TRANSIT_ONLY
        } else {
            PEER_ROLE_SOCIAL
        };
        let bgen = self.transport_fsm.current_binding_gen();
        if !self.transport_fsm.step_arm_direct_probe_nonce(&peer_id, expected_nonce) {
            return false;
        }
        let Some(proof) = VerifiedCryptoProof::try_mint(peer_id, peer_id, rx_nonce, crypto_tag_valid) else {
            return false;
        };
        let Some(witness) = VerifiedDirectPongWitness::try_mint(proof, endpoint_role, is_relayed_rx, bgen) else {
            return false;
        };
        let Some(grant) = self.transport_fsm.step_promote_verified_direct(&peer_id, witness) else {
            return false;
        };
        self.sessions
            .get_mut(&peer_id)
            .is_some_and(|sess| sess.promote_to_verified_direct(grant))
    }
    pub fn remove_addr_to_peer_if_owner(&mut self, old_addr: SocketAddr, peer_id: &[u8; 32]) {
        if self.addr_to_peer.get(&old_addr) == Some(peer_id) {
            self.addr_to_peer.remove(&old_addr);
        }
        let norm = unmap_socket_addr(old_addr);
        if norm != old_addr && self.addr_to_peer.get(&norm) == Some(peer_id) {
            self.addr_to_peer.remove(&norm);
        }
    }
    pub fn reset_network_epoch_caches_locked(&mut self, new_fp: u64) {
        self.current_network_fingerprint = new_fp;
        self.last_stun_net_fp = new_fp;
        self.observed_reflexive_addrs.clear();
        self.stun_observations.clear();
        self.assured_nat_targets.clear();
        self.pending_nat_assure.clear();
        self.pending_witness_renewal_probes.clear();
        self.dcutr_symmetric_cooldowns.clear();
        self.witness_lease_timestamps.clear();
        self.verified_peer_witnesses.clear();
        self.verified_direct_punch_addrs.clear();
        self.wake_dial_backoff.clear();
    }
    #[inline]
    #[must_use]
    pub fn wake_dial_backoff_duration(failures: u32) -> Duration {
        Duration::from_secs(crate::verified_transport_fsm::compute_wake_dial_cooldown_secs_kernel(failures))
    }
    #[must_use]
    pub fn is_wake_dial_backed_off(&self, peer_id: &[u8; 32], now: Instant) -> bool {
        self.wake_dial_backoff
            .get(peer_id)
            .is_some_and(|&(failures, next_retry_at)| {
                failures >= crate::verified_transport_fsm::WAKE_DIAL_MAX_ATTEMPTS || now < next_retry_at
            })
    }
    #[must_use]
    pub fn evaluate_offline_wake_dial(
        &self,
        peer_id: [u8; 32],
        now: Instant,
        dial_inflight: bool,
    ) -> (bool, bool, u32) {
        let has_live_session = self.sessions.contains_key(&peer_id);
        let oldest_age_secs = self
            .pending_peer_frames
            .get(&peer_id)
            .and_then(|q| q.front())
            .map_or(0, |f| now.saturating_duration_since(f.queued_at).as_secs());
        let (attempts_used, cooldown_secs, elapsed_secs) =
            if let Some(&(failures, next_retry_at)) = self.wake_dial_backoff.get(&peer_id) {
                let cd = crate::verified_transport_fsm::compute_wake_dial_cooldown_secs_kernel(failures);
                let el = if now >= next_retry_at {
                    cd
                } else {
                    cd.saturating_sub(next_retry_at.saturating_duration_since(now).as_secs().max(1))
                };
                (failures, cd, el)
            } else {
                (0, 0, 0)
            };
        crate::verified_transport_fsm::step_offline_wake_dial_kernel(
            has_live_session,
            oldest_age_secs,
            crate::verified_kernels::ARQ_MAX_AGE_SECS,
            dial_inflight,
            attempts_used,
            crate::verified_transport_fsm::WAKE_DIAL_MAX_ATTEMPTS,
            elapsed_secs,
            cooldown_secs,
        )
    }
    pub fn record_wake_dial_failure(&mut self, peer_id: [u8; 32], now: Instant) -> Duration {
        let has_queued_app = self
            .pending_peer_frames
            .get(&peer_id)
            .is_some_and(|q| q.iter().any(|f| !f.drop_on_disconnect));
        if self.sessions.contains_key(&peer_id)
            || self.revoked_peers.contains(&peer_id)
            || !has_queued_app
        {
            self.wake_dial_backoff.remove(&peer_id);
            return Duration::ZERO;
        }
        let prev_attempts = self.wake_dial_backoff.get(&peer_id).map_or(0, |&(f, _)| f);
        let (_, _, next_attempts) = crate::verified_transport_fsm::step_offline_wake_dial_kernel(
            false,
            0,
            crate::verified_kernels::ARQ_MAX_AGE_SECS,
            false,
            prev_attempts,
            crate::verified_transport_fsm::WAKE_DIAL_MAX_ATTEMPTS,
            u64::MAX,
            0,
        );
        let failures = next_attempts.max(prev_attempts.saturating_add(1).min(crate::verified_transport_fsm::WAKE_DIAL_MAX_ATTEMPTS));
        let delay = Self::wake_dial_backoff_duration(failures);
        self.wake_dial_backoff.insert(peer_id, (failures, now + delay));
        delay
    }
    pub fn clear_wake_dial_backoff(&mut self, peer_id: &[u8; 32]) {
        self.wake_dial_backoff.remove(peer_id);
    }
    #[must_use]
    pub fn can_admit_candidate_relay_for_peer(
        &self,
        target_peer_id: &[u8; 32],
        addr: &SocketAddr,
        extra_direct_candidates: &[SocketAddr],
    ) -> bool {
        let norm = unmap_socket_addr(*addr);
        let is_own = self.is_own_local_endpoint(&norm);
        let is_auth_or_bootstrap = self.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm)
            || self.relay_auth.outbound_key_for(&norm).is_some()
            || self.relay_auth.is_endpoint_authenticated(&norm);
        let matches_direct = self
            .verified_peer_witnesses
            .get(target_peer_id)
            .is_some_and(|w| unmap_socket_addr(*w) == norm)
            || self.endpoints.get(target_peer_id).is_some_and(|ep| {
                ep.last_direct_addr
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .is_some_and(|a| unmap_socket_addr(a) == norm)
            })
            || (self.addr_to_peer.get(&norm) == Some(target_peer_id)
                && self
                    .sessions
                    .get(target_peer_id)
                    .is_some_and(|s| s.relay_via.is_none_or(|rv| unmap_socket_addr(rv) != norm)))
            || extra_direct_candidates
                .iter()
                .any(|d| unmap_socket_addr(*d) == norm);
        crate::verified_transport_fsm::authorize_candidate_relay_endpoint_fsm(
            is_own,
            is_auth_or_bootstrap,
            matches_direct,
        )
    }
    #[must_use]
    pub fn is_dedicated_or_target_relay(
        &self,
        target_peer_id: &[u8; 32],
        extra_relays: &[SocketAddr],
        addr: &SocketAddr,
    ) -> bool {
        let norm = unmap_socket_addr(*addr);
        let is_dedicated_or_extra = self
            .bootstrap_bridge_addrs
            .iter()
            .any(|b| unmap_socket_addr(*b) == norm)
            || extra_relays.iter().any(|b| unmap_socket_addr(*b) == norm)
            || self.relay_auth.outbound_key_for(&norm).is_some()
            || self.relay_auth.is_endpoint_authenticated(&norm);
        let in_target_admitted_rendezvous =
            self.can_admit_candidate_relay_for_peer(target_peer_id, &norm, &[])
                && self
                    .peer_rendezvous_addrs
                    .get(target_peer_id)
                    .is_some_and(|v| v.iter().any(|b| unmap_socket_addr(*b) == norm));
        crate::verified_transport_fsm::classify_peer_authenticated_relay_endpoint_fsm(
            is_dedicated_or_extra,
            in_target_admitted_rendezvous,
        )
    }
    #[must_use]
    pub fn is_known_relay_endpoint(&self, addr: &SocketAddr) -> bool {
        self.is_known_relay_for_peer(None, &[], addr)
    }
    #[must_use]
    pub fn is_known_relay_for_peer(
        &self,
        target_peer_id: Option<&[u8; 32]>,
        extra_relays: &[SocketAddr],
        addr: &SocketAddr,
    ) -> bool {
        let norm = unmap_socket_addr(*addr);
        if self.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm)
            || extra_relays.iter().any(|b| unmap_socket_addr(*b) == norm)
            || self.relay_auth.outbound_key_for(&norm).is_some()
            || self.relay_auth.is_endpoint_authenticated(&norm)
        {
            return true;
        }
        if let Some(tpid) = target_peer_id {
            if self
                .peer_rendezvous_addrs
                .get(tpid)
                .is_some_and(|v| v.iter().any(|b| unmap_socket_addr(*b) == norm))
            {
                return true;
            }
            let is_target_direct = self
                .verified_peer_witnesses
                .get(tpid)
                .is_some_and(|w| unmap_socket_addr(*w) == norm)
                || self.endpoints.get(tpid).is_some_and(|ep| {
                    ep.last_direct_addr
                        .as_deref()
                        .and_then(|s| s.parse::<SocketAddr>().ok())
                        .is_some_and(|a| unmap_socket_addr(a) == norm)
                })
                || (self.addr_to_peer.get(&norm) == Some(tpid)
                    && self
                        .sessions
                        .get(tpid)
                        .is_some_and(|s| s.relay_via.is_none_or(|rv| unmap_socket_addr(rv) != norm)));
            if is_target_direct {
                return false;
            }
        }
        self.peer_rendezvous_addrs
            .values()
            .flatten()
            .any(|b| unmap_socket_addr(*b) == norm)
    }
    pub fn sync_active_rendezvous_tags_gauge(&self) {
        self.relay_auth
            .telemetry()
            .set_active_rendezvous_tags(self.rendezvous_routes.len() as u64);
    }
    pub fn prune_expired_rendezvous_routes(&mut self) {
        let route_ttl = Duration::from_secs(NAT_HORIZON_MAX_SECS.saturating_add(60));
        self.rendezvous_routes.retain(|_, slots| {
            slots.retain(|e| e.updated_at.elapsed() < route_ttl);
            !slots.is_empty()
        });
        self.rendezvous_routes_order
            .retain(|t| self.rendezvous_routes.contains_key(t));
        self.sync_active_rendezvous_tags_gauge();
    }
    pub fn record_pending_blind_transit_peer(&mut self, peer_id: [u8; 32], now: Instant) {
        self.pending_blind_transit_peers
            .retain(|_, ts| now.saturating_duration_since(*ts) < PENDING_BLIND_TRANSIT_TTL);
        self.pending_blind_transit_peers.insert(peer_id, now);
    }
    pub fn take_fresh_pending_blind_transit_peer(&mut self, peer_id: &[u8; 32], now: Instant) -> bool {
        self.pending_blind_transit_peers
            .retain(|_, ts| now.saturating_duration_since(*ts) < PENDING_BLIND_TRANSIT_TTL);
        self.pending_blind_transit_peers.remove(peer_id).is_some()
    }
    pub fn cleanup_req_nonce_waiters_if_gen(&mut self, nonce: &[u8; 16], waiter_gen: u64) {
        if self.key_bundle_waiters.get(nonce).is_some_and(|(g, _)| *g == waiter_gen) {
            self.key_bundle_waiters.remove(nonce);
            self.remove_key_bundle_collector(nonce);
        }
        if self.init_ack_waiters.get(nonce).is_some_and(|(g, _)| *g == waiter_gen) {
            self.init_ack_waiters.remove(nonce);
        }
    }
    pub fn cleanup_handshake_waiters_if_gen(&mut self, hs_id: u64, waiter_gen: u64) {
        if self.chunk0_waiters.get(&hs_id).is_some_and(|(g, _, _)| *g == waiter_gen) {
            self.chunk0_waiters.remove(&hs_id);
        }
        if self.flight_waiters.get(&hs_id).is_some_and(|(g, _)| *g == waiter_gen) {
            self.flight_waiters.remove(&hs_id);
            self.remove_flight_collector(&hs_id);
        }
    }
    pub fn cleanup_probe_waiter_if_gen(&mut self, peer_id: &[u8; 32], waiter_gen: u64) {
        if let Some(v) = self.unsolicited_probe_waiters.get_mut(peer_id) {
            v.retain(|(g, tx)| *g != waiter_gen && !tx.is_closed());
            if v.is_empty() {
                self.unsolicited_probe_waiters.remove(peer_id);
            }
        }
    }
    pub fn record_observed_reflexive_addr(&mut self, responder_ip: Option<IpAddr>, obs: SocketAddr) {
        let obs = unmap_socket_addr(obs); if obs.ip().is_unspecified() || obs.port() == 0 { return; }
        if obs.ip().is_loopback() && responder_ip.is_some_and(|rip| !rip.is_loopback()) { return; }
        if !self.observed_reflexive_addrs.contains(&obs) { if self.observed_reflexive_addrs.len() >= 4 {
                self.observed_reflexive_addrs.pop_front(); } self.observed_reflexive_addrs.push_back(obs); }
        if let Some(rip) = responder_ip { self.stun_observations.retain(|o| o.responder_ip != rip);
            if self.stun_observations.len() >= 32 { self.stun_observations.remove(0); }
            self.stun_observations.push(StunObservation { responder_ip: rip, reflexive_addr: obs }); } }
    fn clear_peer_stealth_demux_rids(&mut self, peer_id: &[u8; 32]) {
        if let Some((_, rids)) = self.peer_demux_rids.remove(peer_id) { for rid in rids {
                if self.stealth_demux_table.get(&rid) == Some(peer_id) { self.stealth_demux_table.remove(&rid); } } } }
    pub fn refresh_session_stealth_demux_window(&mut self, peer_id: [u8; 32], center_counter: u64) {
        let Some(k_hp_rx) = self.sessions.get(&peer_id).map(|s| s.keys.k_hp_rx) else { return; };
        self.clear_peer_stealth_demux_rids(&peer_id);
        if self.peer_demux_rids.len() >= MAX_PEER_DEMUX_SESSIONS {
            let stale_pids: Vec<[u8; 32]> = self
                .peer_demux_rids
                .keys()
                .copied()
                .filter(|p| !self.sessions.contains_key(p))
                .collect();
            for sp in stale_pids {
                self.clear_peer_stealth_demux_rids(&sp);
            }
            if self.peer_demux_rids.len() >= MAX_PEER_DEMUX_SESSIONS
                && let Some(victim) = self.peer_demux_rids.keys().next().copied()
            {
                self.clear_peer_stealth_demux_rids(&victim);
            }
        }
        let lo = center_counter.saturating_sub(STEALTH_DEMUX_LOOKBACK).max(1);
        let hi = center_counter
            .saturating_add(STEALTH_DEMUX_LOOKAHEAD)
            .min(lo.saturating_add(STEALTH_DEMUX_LOOKBACK + STEALTH_DEMUX_LOOKAHEAD));
        let cap = (hi - lo + 1) as usize;
        if self.stealth_demux_table.len().saturating_add(cap) > MAX_STEALTH_DEMUX_RIDS {
            let live = &self.sessions;
            self.stealth_demux_table.retain(|_, pid| live.contains_key(pid));
        }
        let mut rids = Vec::with_capacity(cap);
        for ctr in lo..=hi {
            if self.stealth_demux_table.len() >= MAX_STEALTH_DEMUX_RIDS {
                break;
            }
            let rid = derive_stealth_demux_rid(&k_hp_rx, ctr);
            self.stealth_demux_table.insert(rid, peer_id);
            rids.push(rid);
        }
        self.peer_demux_rids.insert(peer_id, (hi, rids)); }
    pub fn maybe_advance_session_stealth_demux_window(&mut self, peer_id: [u8; 32], observed_counter: u64) {
        let cur_hi = self.peer_demux_rids.get(&peer_id).map(|(hi, _)| *hi);
        let cur_center = cur_hi.map_or(0, |hi| hi.saturating_sub(STEALTH_DEMUX_LOOKAHEAD)); if observed_counter < cur_center {
            return; }
        if cur_hi.is_none_or(|hi| observed_counter.saturating_add(STEALTH_DEMUX_LOOKAHEAD / 2) >= hi) {
            self.refresh_session_stealth_demux_window(peer_id, observed_counter); } }
    pub fn get_or_insert_dht_rpc_collector(&mut self, key: (SocketAddr, u64), total_chunks: u16) -> &mut ChunkCollector {
        self.dht_rpc_collectors.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(15));
        &mut self.dht_rpc_collectors.get_or_insert_with(key, || (ChunkCollector::new(total_chunks), Instant::now())).0 }
    pub fn remove_dht_rpc_collector(&mut self, key: &(SocketAddr, u64)) { self.dht_rpc_collectors.remove(key); }
    pub fn record_pending_hole_punch_nonce(
        &mut self,
        nonce: [u8; 16],
        target: SocketAddr,
        expected_peer_id: [u8; 32],
    ) {
        self.pending_hole_punch_nonces
            .insert((nonce, unmap_socket_addr(target)), (expected_peer_id, Instant::now()));
    }
    pub fn verify_pending_hole_punch_nonce(
        &mut self,
        rx_nonce: &[u8; 16],
        src_addr: SocketAddr,
        responder_proof: &[u8; 16],
    ) -> Option<[u8; 32]> {
        let now = Instant::now();
        let norm_src = unmap_socket_addr(src_addr);
        self.pending_hole_punch_nonces
            .retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= Duration::from_secs(15));
        self.pending_hole_punch_nonces
            .iter()
            .find_map(|((k_nonce, k_addr), (expected_pid, _))| {
                (*k_addr == norm_src
                    && bool::from(k_nonce.ct_eq(rx_nonce))
                    && bool::from(
                        responder_proof
                            .ct_eq(&compute_reachability_pong_proof(expected_pid, rx_nonce)),
                    ))
                .then_some(*expected_pid)
            })
    }
    pub fn record_verified_punch_addr(&mut self, addr: SocketAddr) {
        self.verified_direct_punch_addrs.insert(unmap_socket_addr(addr)); }
    pub fn bump_neighbor_flux_in(&mut self, addr: SocketAddr) { let entry = self.neighbor_flux.get_or_insert_with(addr, || (1, 1));
        entry.0 = entry.0.saturating_add(1); } pub fn bump_neighbor_flux_out(&mut self, addr: SocketAddr) {
        let entry = self.neighbor_flux.get_or_insert_with(addr, || (1, 1)); entry.1 = entry.1.saturating_add(1); }
    pub fn get_or_insert_pending_init_collector(&mut self, key: [u8; 16], total_chunks: u16) -> &mut ChunkCollector {
        self.pending_init_key_chunks.get_or_insert_with(key, || ChunkCollector::new(total_chunks)) }
    pub fn remove_pending_init_collector(&mut self, key: &[u8; 16]) { self.pending_init_key_chunks.remove(key); }
    pub fn get_or_insert_key_bundle_collector(&mut self, key: [u8; 16], total_chunks: u16) -> &mut ChunkCollector {
        self.key_bundle_collectors.get_or_insert_with(key, || ChunkCollector::new(total_chunks)) }
    pub fn remove_key_bundle_collector(&mut self, key: &[u8; 16]) { self.key_bundle_collectors.remove(key); }
    pub fn get_or_insert_flight_collector(&mut self, key: u64, total_chunks: u16) -> &mut ChunkCollector {
        self.flight_collectors.get_or_insert_with(key, || ChunkCollector::new(total_chunks)) }
    pub fn remove_flight_collector(&mut self, key: &u64) { self.flight_collectors.remove(key); }
    pub fn get_or_insert_relay_reassembly(&mut self, key: [u8; 16], total_chunks: u16) -> &mut ChunkCollector {
        self.relay_reassembly.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(15));
        &mut self.relay_reassembly.get_or_insert_with(key, || (ChunkCollector::new(total_chunks), Instant::now())).0 }
    pub fn remove_relay_reassembly(&mut self, key: &[u8; 16]) { self.relay_reassembly.remove(key); }
    pub fn insert_bounded_hs_to_psk(&mut self, hs_id: u64, psk: [u8; 32]) { self.hs_to_psk.insert(hs_id, psk); }
    pub fn acquire_active_dial_psk(&mut self, psk: [u8; 32]) {
        *self.active_dial_psk_counts.entry(psk).or_insert(0) += 1;
        if !self.active_dial_psks.contains(&psk) {
            if self.active_dial_psks.len() >= 64
                && let Some(evicted) = self.active_dial_psks.pop_front()
            {
                self.active_dial_psk_counts.remove(&evicted);
            }
            self.active_dial_psks.push_back(psk);
        }
    }
    pub fn release_active_dial_psk(&mut self, psk: &[u8; 32]) {
        let should_remove = match self.active_dial_psk_counts.get_mut(psk) {
            Some(cnt) if *cnt > 1 => {
                *cnt -= 1;
                false
            }
            _ => true,
        };
        if should_remove {
            self.active_dial_psk_counts.remove(psk);
            self.active_dial_psks.retain(|p| p != psk);
        }
    }
    pub fn insert_bounded_pending_peer_meta(&mut self, pid: [u8; 32], meta: PendingPeerMeta) {
        self.pending_peer_meta.retain(|_, m| m.recorded_at.elapsed() < PENDING_PEER_META_TTL);
        self.pending_peer_meta.insert(pid, meta);
    }
    pub fn get_fresh_pending_peer_meta(&mut self, pid: &[u8; 32]) -> Option<PendingPeerMeta> {
        self.pending_peer_meta.retain(|_, m| m.recorded_at.elapsed() < PENDING_PEER_META_TTL);
        self.pending_peer_meta.get(pid).cloned()
    }
    pub fn register_local_return_token(&mut self, token: [u8; 16]) {
        self.local_return_tags.insert(derive_blinded_return_tag(&token)); }
    pub fn record_ephemeral_return_route(&mut self, reply_blinded_tag: [u8; 32], addr: SocketAddr, is_first_hop: bool) {
        let now = Instant::now();
        let norm_addr = unmap_socket_addr(addr);
        if !is_first_hop
            && let Some(&(existing_addr, existing_ts, true)) = self.ephemeral_return_routes.get(&reply_blinded_tag)
            && existing_addr != norm_addr
            && now.saturating_duration_since(existing_ts) < Duration::from_secs(30)
        {
            return;
        }
        self.ephemeral_return_routes.insert(reply_blinded_tag, (norm_addr, now, is_first_hop));
    } fn refill_scaled_bucket(
        tokens: &mut u32, last_refill: &mut Instant, rate_pps: u32, burst_cap: u32, use_32pps_step: bool, now: Instant, ) {
        if rate_pps == 0 || burst_cap == 0 { return; }
        if *tokens >= burst_cap { *tokens = burst_cap; *last_refill = now; return; }
        let elapsed_us = now.saturating_duration_since(*last_refill).as_micros() as u64;
        if use_32pps_step && elapsed_us >= 1_000_000 && rate_pps == MAX_RELAY_PKTS_PER_SEC && burst_cap == MAX_RELAY_BURST_PKTS as u32 {
            let (_, next) = token_bucket_step_exec(u64::from(*tokens), 0); *tokens = next as u32; *last_refill = now; return; }
        let next = scaled_token_bucket_refill(*tokens, elapsed_us, rate_pps, burst_cap); if next > *tokens {
            let added = next - *tokens; *tokens = next; if next >= burst_cap { *last_refill = now; } else {
                let advance_us = ((u128::from(added) * 1_000_000u128) / u128::from(rate_pps)) as u64;
                *last_refill += Duration::from_micros(advance_us); } } }
    pub fn available_relay_tokens_for(&mut self, src_addr: SocketAddr, relay_server_mode: bool, now: Instant) -> (u32, u32, u32) {
        let agg_cap = effective_relay_aggregate_cap_pps(relay_server_mode); if self.relay_agg_last_cap != agg_cap {
            self.relay_agg_tokens = agg_cap; self.relay_agg_last_cap = agg_cap; self.relay_agg_last_refill = now;
            let inactive_ts = now.checked_sub(Duration::from_secs(10)).unwrap_or(now);
            self.relay_prefix_shards = [(agg_cap, now, inactive_ts); RELAY_PREFIX_SHARD_COUNT]; }
        Self::refill_scaled_bucket(&mut self.relay_agg_tokens, &mut self.relay_agg_last_refill, agg_cap, agg_cap, false, now);
        let agg_tok = self.relay_agg_tokens;
        let table_cap = effective_relay_bucket_table_cap(relay_server_mode);
        if self.relay_ip_tokens.capacity_limit() != table_cap {
            self.relay_ip_tokens.set_capacity_limit(table_cap);
        }
        if self.relay_source_tokens.capacity_limit() != table_cap {
            self.relay_source_tokens.set_capacity_limit(table_cap);
        }
        let ip_cap = if relay_server_mode { MAX_RELAY_PER_IP_SERVER_PKTS_PER_SEC } else { agg_cap };
        let shard_idx = relay_prefix_shard_index(src_addr.ip()); let active_shards = self .relay_prefix_shards .iter() .enumerate()
            .filter(|&(idx, &(_, _, last_active))| idx == shard_idx || now.saturating_duration_since(last_active) <= Duration::from_secs(2))
            .count() .max(1) as u32; let max_prefix_cap = if relay_server_mode { (agg_cap / 2).max(ip_cap) } else { agg_cap };
        let prefix_cap = compute_prefix_fair_share_rate_kernel(agg_cap, active_shards, max_prefix_cap); let prefix_tok = {
            let (tok, refill_at, _) = &mut self.relay_prefix_shards[shard_idx];
            Self::refill_scaled_bucket(tok, refill_at, prefix_cap, prefix_cap, false, now); *tok }; let ip_tok = {
            let (tok, refill_at) = self.relay_ip_tokens.get_or_insert_with(src_addr.ip(), || (ip_cap, now));
            Self::refill_scaled_bucket(tok, refill_at, ip_cap, ip_cap, false, now); *tok };
        let src_cap = effective_relay_source_cap_pps(relay_server_mode); let src_tok = {
            let (tok, refill_at) = self.relay_source_tokens.get_or_insert_with(src_addr, || (src_cap, now));
            Self::refill_scaled_bucket(tok, refill_at, src_cap, src_cap, !relay_server_mode, now); *tok };
        (agg_tok.min(prefix_tok).min(ip_tok).min(src_tok), src_tok, agg_tok) }
    pub fn consume_relay_token_for(&mut self, src_addr: SocketAddr) { let now = Instant::now();
        self.relay_agg_tokens = self.relay_agg_tokens.saturating_sub(1); let shard_idx = relay_prefix_shard_index(src_addr.ip());
        self.relay_prefix_shards[shard_idx].0 = self.relay_prefix_shards[shard_idx].0.saturating_sub(1);
        self.relay_prefix_shards[shard_idx].2 = now; if let Some((tok, _)) = self.relay_ip_tokens.get_mut(&src_addr.ip()) {
            *tok = tok.saturating_sub(1); }
        if let Some((tok, _)) = self.relay_source_tokens.get_mut(&src_addr) { *tok = tok.saturating_sub(1); } }
    pub fn record_seen_relay_frag(&mut self, key: ([u8; 16], u16)) { self.seen_relay_frags.insert(key); }
    pub fn record_blinded_route(&mut self, blinded_tag: [u8; 32], addr: SocketAddr, is_direct_registration: bool, relay_server_mode: bool) {
        self.record_blinded_route_with_slot(blinded_tag, addr, is_direct_registration, relay_server_mode, [0u8; 32], 0); }
    pub fn record_blinded_route_with_slot(
        &mut self, blinded_tag: [u8; 32], addr: SocketAddr, is_direct_registration: bool, relay_server_mode: bool, slot_vk: [u8; 32],
        timestamp_s: u64, ) { let route_ttl = Duration::from_secs(NAT_HORIZON_MAX_SECS.saturating_add(60));
        if !is_direct_registration && self .rendezvous_routes .get(&blinded_tag)
                .is_some_and(|entries| entries.iter().any(|e| e.is_direct_registration && e.updated_at.elapsed() < route_ttl)) {
            return; } let cap = effective_rendezvous_route_cap(relay_server_mode);
        if !self.rendezvous_routes.contains_key(&blinded_tag) {
            let mut evict = bounded_cache_evict_count(self.rendezvous_routes.len(), 1, cap); while evict > 0 {
                let Some(old_tag) = self.rendezvous_routes_order.pop_front() else { break; };
                if self.rendezvous_routes.remove(&old_tag).is_some() { evict -= 1; } }
            self.rendezvous_routes_order.push_back(blinded_tag); if self.rendezvous_routes_order.len() > cap.saturating_mul(2) {
                self.rendezvous_routes_order.retain(|t| self.rendezvous_routes.contains_key(t)); } }
        let slots = self.rendezvous_routes.entry(blinded_tag).or_default(); slots.retain(|e| e.updated_at.elapsed() < route_ttl);
        if is_direct_registration { slots.retain(|e| e.is_direct_registration); } slots.retain(|e| e.addr != addr); slots.insert( 0,
            RendezvousEntry { addr, updated_at: Instant::now(), is_direct_registration, slot_vk, last_timestamp_s: timestamp_s }, );
        slots.truncate(MAX_RENDEZVOUS_SLOTS_PER_TAG);
        self.sync_active_rendezvous_tags_gauge(); }
    pub fn insert_bounded_session(&mut self, peer_id: [u8; 32], mut sess: PeerSession) {
        self.wake_dial_backoff.remove(&peer_id);
        if let Some(old_sess) = self.sessions.remove(&peer_id) {
            self.clear_peer_stealth_demux_rids(&peer_id);
            let old_ip_fb = old_sess.ip_fallback_addr.or_else(|| {
                (!LinkMedium::classify(&old_sess.addr, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(&old_sess.addr))
                    .then_some(old_sess.addr)
            });
            if !old_sess.lifecycle.is_closing()
                && LinkMedium::classify(&sess.addr, false).is_proximity_l2()
                && session_should_preserve_ip_over_ble(&old_sess)
            {
                sess.ble_fallback_addr = Some(sess.addr);
                sess.addr = old_sess.addr;
                sess.relay_via = old_sess.relay_via;
                sess.ip_fallback_addr = old_ip_fb;
                sess.relay_blinded_target = old_sess.relay_blinded_target;
                sess.direct_path_state = old_sess.direct_path_state;
                sess.last_ip_rx_instant = old_sess.last_ip_rx_instant;
                sess.last_direct_ip_rx_instant = old_sess.last_direct_ip_rx_instant;
                sess.last_relayed_rx_instant = old_sess.last_relayed_rx_instant;
            } else if !old_sess.lifecycle.is_closing() && LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                if sess.ip_fallback_addr.is_none() {
                    sess.ip_fallback_addr = old_ip_fb;
                }
                if sess.relay_via.is_none() {
                    sess.relay_via = old_sess.relay_via;
                }
            }
            if old_sess.addr != sess.addr {
                self.remove_addr_to_peer_if_owner(old_sess.addr, &peer_id);
            }
            if let Some(pq) = self.pending_peer_frames.get_mut(&peer_id) {
                for pwf in pq.iter_mut() {
                    pwf.active_session_gen = 0;
                    pwf.active_transfer_id = 0;
                    pwf.last_tx_at = None;
                }
            }
        } else {
            let evict = bounded_cache_evict_count(self.sessions.len(), 1, MAX_ACTIVE_SESSIONS);
            for _ in 0..evict {
                if let Some(victim_pid) =
                    self.sessions.iter().min_by_key(|(_, s)| (session_osmotic_potential(s), s.last_rx_instant)).map(|(pid, _)| *pid)
                    && let Some(removed) = self.sessions.remove(&victim_pid)
                {
                    self.clear_peer_stealth_demux_rids(&victim_pid);
                    self.verified_peer_witnesses.remove(&victim_pid);
                    self.remove_addr_to_peer_if_owner(removed.addr, &victim_pid);
                    let _ = self.transport_fsm.step_remove_peer_slot(&victim_pid);
                }
            }
        }
        if sess.ip_fallback_addr.is_none() && LinkMedium::classify(&sess.addr, false).is_proximity_l2() && let Some(ep_ip) = self
                .endpoints .get(&peer_id) .and_then(|e| e.last_direct_addr.as_deref()) .and_then(|s| s.parse::<SocketAddr>().ok())
                .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(a)) {
            sess.ip_fallback_addr = Some(ep_ip); }
        if let Some(pq) = self.pending_peer_frames.get_mut(&peer_id) {
            for pwf in pq.iter_mut() {
                pwf.active_session_gen = 0;
                pwf.active_transfer_id = 0;
                pwf.last_tx_at = None;
            }
        }
        let is_ble_proximity = LinkMedium::classify(&sess.addr, false).is_proximity_l2() && !sess.is_parked_cold();
        let sess_addr = sess.addr;
        let sess_id = sess.keys.session_id;
        let addr_is_relay = sess
            .relay_via
            .is_some_and(|rv| unmap_socket_addr(rv) == unmap_socket_addr(sess_addr))
            || self.is_dedicated_or_target_relay(&peer_id, &[], &sess_addr);
        if !addr_is_relay {
            self.insert_addr_to_peer(sess_addr, peer_id);
        }
        let role_tag = if sess.role.is_transit_only() { PEER_ROLE_TRANSIT_ONLY } else { PEER_ROLE_SOCIAL };
        let opt_direct = matches!(sess.direct_path_state, super::arq_io::DirectPathState::OptimisticDirect { .. }) && !addr_is_relay;
        let _ = self.transport_fsm.step_upsert_peer_slot(peer_id, role_tag, opt_direct);
        self.sessions.insert(peer_id, sess);
        if is_ble_proximity && !addr_is_relay {
            let mut n16 = [0u8; 16];
            n16[..8].copy_from_slice(&sess_id.to_be_bytes());
            n16[8..].copy_from_slice(&peer_id[..8]);
            let _ = self.promote_session_verified_direct_with_witness(peer_id, n16, n16, sess_addr, false, true);
        }
        self.refresh_session_stealth_demux_window(peer_id, 1); self.arq_notify.notify_one();
        self.keepalive_notify.notify_one(); } pub fn persist_endpoints_sync(&self) { self.endpoints.persist_sync(&self.persist_key);
    } pub fn upsert_endpoint(&mut self, entry: PeerEndpointEntry) {
        let pid = entry.peer_id;
        let is_standing = entry.lease.is_standing();
        self.insert_invite_psk(entry.reconnect_key, u64::MAX);
        self.endpoints.upsert(entry, &self.persist_key);
        if is_standing && self.transport_fsm.active_slot_count() < MAX_ACTIVE_SESSIONS {
            let _ = self.transport_fsm.step_upsert_peer_slot(pid, PEER_ROLE_SOCIAL, false);
        }
    } pub fn promote_endpoint_to_standing(
        &mut self, peer_id: &[u8; 32], new_reconnect_key: Option<[u8; 32]>, new_bridges: &[String], ) -> bool {
        if let Some(rk) = self.endpoints.promote_to_standing(peer_id, new_reconnect_key, new_bridges, &self.persist_key) {
            self.insert_invite_psk(rk, u64::MAX); if let Some(sess) = self.sessions.get_mut(peer_id) {
                sess.role = SessionRole::SocialPeer; }
            let _ = self.transport_fsm.step_upsert_peer_slot(*peer_id, PEER_ROLE_SOCIAL, false);
            true } else { false } }
    pub fn prune_expired_endpoints(&mut self, now_unix_s: u64) -> usize {
        let removed = self.endpoints.prune_expired(now_unix_s, &self.persist_key); for e in &removed {
            if !bytes32_eq(&e.reconnect_key, &self.standing_invite_psk) {
                self.invite_psks.remove(&e.reconnect_key);
            } } removed.len() }
    pub fn remove_session_entry(&mut self, peer_id: &[u8; 32]) -> Option<PeerSession> { self.clear_peer_stealth_demux_rids(peer_id);
        self.verified_peer_witnesses.remove(peer_id);
        let removed = self.sessions.remove(peer_id);
        if let Some(ref sess) = removed {
            self.remove_addr_to_peer_if_owner(sess.addr, peer_id);
        }
        self.addr_to_peer.retain(|_, pid| pid != peer_id); removed } pub fn monotonic_now_ms(&self) -> u64 {
        self.engine_origin.elapsed().as_millis() as u64 } pub fn is_own_local_endpoint(&self, addr: &SocketAddr) -> bool {
        if self.local_bound_addrs.is_empty() {
            is_own_local_socket_endpoint_in_pool(addr, &[self.local_bound_addr], &self.external_local_ips) } else {
            is_own_local_socket_endpoint_in_pool(addr, &self.local_bound_addrs, &self.external_local_ips) } }
    pub fn peer_is_trust_bad(&self, peer_id: &[u8; 32]) -> bool { self.peer_trust_plane.get(peer_id).is_some_and(|e| e.is_bad) }
    pub fn peer_trust_entry_or_default(&self, peer_id: &[u8; 32]) -> PeerTrustEntry {
        self.peer_trust_plane.get(peer_id).copied().unwrap_or_default() }
    #[cfg(test)]
    pub fn record_bgp_next_hop(
        &mut self, blinded_tag: [u8; 32], next_hop_addr: SocketAddr, next_hop_pid: [u8; 32], hops: u8, med_rtt_ms: u32, ) {
        self.record_bgp_next_hop_with_path(blinded_tag, next_hop_addr, next_hop_pid, hops, med_rtt_ms, Vec::new()); }
    pub fn record_bgp_next_hop_with_path(
        &mut self, blinded_tag: [u8; 32], next_hop_addr: SocketAddr, next_hop_pid: [u8; 32], hops: u8, med_rtt_ms: u32,
        as_hops: Vec<[u8; 8]>, ) -> bool { let now_ms = self.monotonic_now_ms(); self.bgp_routes.record_next_hop_with_path( blinded_tag,
            next_hop_addr, next_hop_pid, hops, med_rtt_ms, as_hops, self.peer_trust_plane.as_hash_map(), now_ms, ) }
    pub fn remove_bgp_next_hop_peer(&mut self, next_hop_pid: &[u8; 32]) { let now_ms = self.monotonic_now_ms();
        self.bgp_routes.remove_next_hop_peer(next_hop_pid, now_ms); }
    pub fn top_bgp_next_hop_addrs(&self, blinded_tag: &[u8; 32]) -> Vec<SocketAddr> { let now_ms = self.monotonic_now_ms();
        self.bgp_routes.top_next_hop_addrs(blinded_tag, self.revoked_peers.as_hash_set(), self.peer_trust_plane.as_hash_map(), now_ms) }
    pub fn bgp_next_hop_routes_for(&self, blinded_tag: &[u8; 32]) -> Vec<(SocketAddr, [u8; 32], u8, u32)> {
        self.bgp_routes.routes_for(blinded_tag, self.monotonic_now_ms()) }
    pub fn purge_peer_state_outcome(&mut self, peer_id: [u8; 32]) -> (bool, bool) {
        self.revoked_peers.insert(peer_id);
        let _ = self.transport_fsm.step_remove_peer_slot(&peer_id);
        self.peer_rendezvous_addrs.remove(&peer_id);
        self.pending_peer_frames.remove(&peer_id);
        self.wake_dial_backoff.remove(&peer_id);
        if let Some(sess) = self.sessions.get_mut(&peer_id) {
            sess.outbound_transfers.clear();
            sess.lifecycle = SessionLifecycle::Open;
        }
        self.dissolve_peer_state_outcome(peer_id)
    }
    pub fn disconnect_peer_session_immediate(&mut self, peer_id: [u8; 32]) -> bool {
        self.pending_peer_frames.remove(&peer_id);
        self.wake_dial_backoff.remove(&peer_id);
        self.last_dead_session_bounce.insert(peer_id, Instant::now());
        let _ = self.transport_fsm.step_autonomous_failure_or_timeout(&peer_id, true);
        if self
            .endpoints
            .get(&peer_id)
            .is_some_and(|ep| ep.root_id.is_none())
            && let Some(ep) = self.endpoints.remove(&peer_id, &self.persist_key)
        {
            if !bytes32_eq(&ep.reconnect_key, &self.standing_invite_psk) {
                self.invite_psks.remove(&ep.reconnect_key);
            }
            let _ = self.transport_fsm.step_remove_peer_slot(&peer_id);
        }
        self.remove_bgp_next_hop_peer(&peer_id);
        let removed = self.remove_session_entry(&peer_id);
        if let Some(ref sess) = removed {
            self.remove_addr_to_peer_if_owner(sess.addr, &peer_id);
        }
        removed.is_some()
    }
    pub fn dissolve_peer_state_outcome(&mut self, peer_id: [u8; 32]) -> (bool, bool) {
        self.verified_peer_witnesses.remove(&peer_id);
        self.pending_peer_meta.remove(&peer_id);
        self.wake_dial_backoff.remove(&peer_id);
        self.dcutr_symmetric_cooldowns.retain(|&(_, pid), _| pid != peer_id);
        self.remove_bgp_next_hop_peer(&peer_id);
        if let Some(ep) = self.endpoints.remove(&peer_id, &self.persist_key)
            && !bytes32_eq(&ep.reconnect_key, &self.standing_invite_psk)
        {
            self.invite_psks.remove(&ep.reconnect_key);
        }
        self.rendezvous_routes.remove(&derive_blinded_relay_target_tag(&peer_id));
        self.sync_active_rendezvous_tags_gauge();
        if let Some(pq) = self.pending_peer_frames.get_mut(&peer_id) {
            pq.retain(|f| !f.drop_on_disconnect);
            if pq.is_empty() {
                self.pending_peer_frames.remove(&peer_id);
            }
        }
        let retained_tids: HashSet<u64> = self
            .pending_peer_frames
            .get(&peer_id)
            .map(|q| q.iter().filter(|f| f.active_transfer_id != 0).map(|f| f.active_transfer_id).collect())
            .unwrap_or_default();
        let has_pending_pq = !retained_tids.is_empty() || self.pending_peer_frames.get(&peer_id).is_some_and(|q| !q.is_empty());
        if let Some(sess) = self.sessions.get_mut(&peer_id) {
            sess.outbound_transfers.retain(|t| retained_tids.contains(&t.transfer_id));
            if !sess.outbound_transfers.is_empty() || has_pending_pq {
                sess.lifecycle = SessionLifecycle::ClosingWhenDrained;
                sess.inbound_transfers.clear();
                self.arq_notify.notify_one();
                return (true, false);
            }
        }
        self.peer_rendezvous_addrs.remove(&peer_id);
        self.pending_peer_frames.remove(&peer_id);
        let _ = self.transport_fsm.step_remove_peer_slot(&peer_id);
        let closed_now = self.remove_session_entry(&peer_id).is_some();
        (closed_now, closed_now)
    }
    pub fn is_dcutr_cooldown_active(&mut self, peer_id: [u8; 32], now: Instant) -> bool { let fp = self.current_network_fingerprint;
        if let Some(&started_at) = self.dcutr_symmetric_cooldowns.get(&(fp, peer_id)) {
            if now.saturating_duration_since(started_at) < Duration::from_secs(DCUTR_SYMMETRIC_COOLDOWN_SECS) { return true; }
            self.dcutr_symmetric_cooldowns.remove(&(fp, peer_id)); } false } pub fn queue_pending_peer_frame_with_egress_policy(
        &mut self, target_pid: [u8; 32], wire_payload: Arc<Vec<u8>>, drop_on_disconnect: bool, proximity_only: bool, ) -> u64 {
        if !drop_on_disconnect && !self.revoked_peers.contains(&target_pid) {
            let _ = self.transport_fsm.step_upsert_peer_slot(target_pid, PEER_ROLE_SOCIAL, false);
        }
        let q = self.pending_peer_frames.get_or_insert_with(target_pid, VecDeque::new);
        if q.len() >= MAX_PENDING_FRAMES_PER_PEER {
            q.pop_front(); }
        let now_q = Instant::now();
        let frame_uid = FRAME_UID_SEQ.fetch_add(1, Ordering::Relaxed); q.push_back(PendingWireFrame {
            frame_uid, compressed_payload: wire_payload, queued_at: now_q, last_tx_at: None, active_session_gen: 0,
            active_transfer_id: 0, tx_attempts: 0, via_relay_sent: false, drop_on_disconnect, proximity_only, });
        self.arq_notify.notify_one();
        if !drop_on_disconnect && !self.sessions.contains_key(&target_pid) && !self.is_wake_dial_backed_off(&target_pid, now_q) {
            self.keepalive_notify.notify_one();
        }
        frame_uid } pub fn queue_pending_peer_frame_with_policy(
        &mut self, target_pid: [u8; 32], wire_payload: Arc<Vec<u8>>, drop_on_disconnect: bool, ) -> u64 {
        self.queue_pending_peer_frame_with_egress_policy(target_pid, wire_payload, drop_on_disconnect, false) }
    #[cfg(test)]
    pub fn queue_pending_peer_frame(&mut self, target_pid: [u8; 32], wire_payload: Arc<Vec<u8>>) -> u64 {
        self.queue_pending_peer_frame_with_egress_policy(target_pid, wire_payload, false, false) } }
pub(crate) fn pair_req_mac(psk: &[u8; 32], req_nonce: &[u8], init_peer_id: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(20 + req_nonce.len() + init_peer_id.len()); msg.extend_from_slice(b"mycelium-pair-req-v1");
    msg.extend_from_slice(req_nonce); msg.extend_from_slice(init_peer_id); keyed_mac(psk, &msg) }
fn pair_key_mac(domain: &[u8; 21], psk: &[u8; 32], req_nonce: &[u8], peer_id: &[u8], ek: &[u8], vk: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(21 + req_nonce.len() + peer_id.len() + ek.len() + vk.len()); msg.extend_from_slice(domain);
    msg.extend_from_slice(req_nonce); msg.extend_from_slice(peer_id); msg.extend_from_slice(ek); msg.extend_from_slice(vk);
    keyed_mac(psk, &msg) }
pub(crate) fn pair_resp_mac(psk: &[u8; 32], req_nonce: &[u8], peer_id: &[u8], ek: &[u8], vk: &[u8]) -> [u8; 32] {
    pair_key_mac(b"mycelium-pair-resp-v1", psk, req_nonce, peer_id, ek, vk) }
pub(crate) fn pair_init_mac(psk: &[u8; 32], req_nonce: &[u8], peer_id: &[u8], ek: &[u8], vk: &[u8]) -> [u8; 32] {
    pair_key_mac(b"mycelium-pair-init-v1", psk, req_nonce, peer_id, ek, vk) }
pub(crate) fn encode_cloaked_pair_ctrl_bytes(invite_psk: &[u8; 32], msg: &PairControlMsg, now_s: u64) -> Option<Vec<u8>> {
    let mut cbor = zeroize::Zeroizing::new(Vec::with_capacity(256)); ciborium::into_writer(msg, &mut *cbor).ok()?;
    let cloak_key = zeroize::Zeroizing::new(derive_pair_wire_cloak_key(invite_psk));
    let payload = seal_sip022_psk_datagram(&cloak_key, now_s, 15, &cbor).ok()?;
    seal_whitened_wire_frame(WIRE_PAIR_CTRL, &payload).ok() }
pub(crate) fn decode_cloaked_pair_ctrl_bytes(st: &MeshEngineState, body: &[u8], now_s: u64) -> Option<([u8; 32], PairControlMsg)> {
    if body.len() < SIP022_PSK_UDP_MIN_OVERHEAD { return None; }
    for &psk in &st.active_dial_psks {
        let cloak_key = zeroize::Zeroizing::new(derive_pair_wire_cloak_key(&psk));
        if let Ok((_, plain)) = open_sip022_psk_datagram(&cloak_key, now_s, SIP022_MAX_TIMESTAMP_SKEW_SECS, body)
            && let Ok(msg) = ciborium::from_reader::<PairControlMsg, _>(plain.as_slice()) { return Some((psk, msg)); } }
    for (&psk, &exp) in &st.invite_psks {
        if now_s > exp || st.active_dial_psks.contains(&psk) { continue; }
        let cloak_key = zeroize::Zeroizing::new(derive_pair_wire_cloak_key(&psk));
        if let Ok((_, plain)) = open_sip022_psk_datagram(&cloak_key, now_s, SIP022_MAX_TIMESTAMP_SKEW_SECS, body)
            && let Ok(msg) = ciborium::from_reader::<PairControlMsg, _>(plain.as_slice()) { return Some((psk, msg)); } }
    for ep in st.endpoints.all_entries() {
        let psk = ep.reconnect_key;
        if ep.lease.is_expired(now_s) || st.invite_psks.contains_key(&psk) || st.active_dial_psks.contains(&psk) {
            continue;
        }
        let cloak_key = zeroize::Zeroizing::new(derive_pair_wire_cloak_key(&psk));
        if let Ok((_, plain)) = open_sip022_psk_datagram(&cloak_key, now_s, SIP022_MAX_TIMESTAMP_SKEW_SECS, body)
            && let Ok(msg) = ciborium::from_reader::<PairControlMsg, _>(plain.as_slice())
        {
            return Some((psk, msg));
        }
    }
    None
}
pub(crate) fn push_reply_dual_path(
    outbound: &mut Vec<(SocketAddr, Vec<u8>)>, direct_dst: SocketAddr, extra_punch_dsts: &[SocketAddr], relayed_ctx: Option<RelayedHopCtx>,
    wire: Vec<u8>, ) { for &p in extra_punch_dsts.iter().take(2) { outbound.push((p, wire.clone())); }
    if let Some(rctx) = relayed_ctx {
        for rpkt in wrap_in_social_relay_packets(rctx.reply_blinded_tag, rctx.local_ephem_return_token, MAX_ROUTED_RELAY_TTL, &wire) {
            outbound.push((rctx.via_addr, rpkt)); } } else if !extra_punch_dsts.contains(&direct_dst) {
        outbound.push((direct_dst, wire)); } }
pub(crate) fn collect_responder_punch_addrs_locked(st: &MeshEngineState, local_port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for &obs in &st.observed_reflexive_addrs {
        if LinkMedium::classify(&obs, false).supports_ip_probing()
            && !is_unscoped_ipv6_link_local(&obs)
            && !st.is_known_relay_endpoint(&obs)
        {
            let s = obs.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    for &ip in &st.external_local_ips {
        let sa = SocketAddr::new(ip, local_port);
        if LinkMedium::classify(&sa, false).supports_ip_probing()
            && !is_unscoped_ipv6_link_local(&sa)
            && !st.is_known_relay_endpoint(&sa)
        {
            let s = sa.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out.truncate(4);
    out
}
pub(crate) fn collect_lan_broadcast_targets_locked(st: &MeshEngineState, local_raw: SocketAddr, my_ep: SocketAddr) -> Vec<SocketAddr> {
    let mut out = Vec::new(); for bus in &st.virtual_lan_buses { for member in bus.members_snapshot() {
            if member != local_raw && member != my_ep && !out.contains(&member) { out.push(member); } } }
    for &t in &st.discovery_targets { if t != local_raw && t != my_ep && !out.contains(&t) { out.push(t); } }
    if local_raw.ip().is_unspecified() {
        let mcast_v4 = SocketAddr::new(IpAddr::V4(DISCOVERY_MULTICAST_V4), DEFAULT_DISCOVERY_UDP_PORT);
        if !out.contains(&mcast_v4) { out.push(mcast_v4); }
        let has_v6 = local_raw.is_ipv6() || st.local_bound_addrs.iter().any(SocketAddr::is_ipv6); if has_v6 {
            let mcast_v6 = SocketAddr::new(IpAddr::V6(DISCOVERY_MULTICAST_V6), DEFAULT_DISCOVERY_UDP_PORT);
            if !out.contains(&mcast_v6) { out.push(mcast_v6); } } for ip in &st.external_local_ips { if let IpAddr::V4(v4) = ip {
                let o = v4.octets(); let bcast24 = Ipv4Addr::new(o[0], o[1], o[2], 255);
                for port in [DEFAULT_MYCELIUM_UDP_PORT, DEFAULT_DISCOVERY_UDP_PORT] {
                    let sa = SocketAddr::new(IpAddr::V4(bcast24), port); if !out.contains(&sa) { out.push(sa); } } } } } out }
pub(crate) async fn best_local_endpoint_from_state(base: SocketAddr, mesh_state: &AsyncMutex<MeshEngineState>) -> SocketAddr {
    let port = base.port(); let ext_first = mesh_state.lock().await.external_local_ips.first().copied();
    if let Some(ext_ip) = ext_first { return SocketAddr::new(ext_ip, port); } resolve_advertised_addr(base) }
pub(crate) async fn ranked_candidate_endpoints_from_state(
    base: SocketAddr, local_pid: [u8; 32], mesh_state: &AsyncMutex<MeshEngineState>, ) -> (SocketAddr, Vec<String>) {
    let port = base.port(); let (ext_ips, reflexive_addrs, ble_enabled) = { let st = mesh_state.lock().await;
        (st.external_local_ips.clone(), st.observed_reflexive_addrs.iter().copied().collect::<Vec<_>>(), st.ble_bearer_enabled) };
    let has_ext_ips = !ext_ips.is_empty(); let mut ordered: Vec<SocketAddr> = Vec::new(); for ip in ext_ips {
        let sa = SocketAddr::new(ip, port);
        if !is_unscoped_ipv6_link_local(&sa) && !ordered.contains(&sa) { ordered.push(sa); } } for sa in reflexive_addrs {
        if !is_unscoped_ipv6_link_local(&sa) && !ordered.contains(&sa) { ordered.push(sa); } }
    if !base.ip().is_unspecified() {
        if !(has_ext_ips && base.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
            && !is_unscoped_ipv6_link_local(&base)
            && !ordered.contains(&base)
        {
            ordered.push(base);
        }
    } else { for ip in discover_local_interface_ips() { if has_ext_ips && ip.is_loopback() { continue;
            } let sa = SocketAddr::new(ip, port); if !is_unscoped_ipv6_link_local(&sa) && !ordered.contains(&sa) { ordered.push(sa); } } }
    if ordered.is_empty() { ordered.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)); }
    let ble_sa_opt = if ble_enabled { let ble_sa = ble_virtual_socket_addr(ble_link_id_from_peer_id(&local_pid));
        if !ordered.contains(&ble_sa) { ordered.push(ble_sa); } Some(ble_sa.to_string()) } else { None }; let primary = ordered[0];
    let mut extras: Vec<String> = ordered.into_iter().skip(1).take(3).map(|sa| sa.to_string()).collect();
    if let Some(ble_str) = ble_sa_opt && !extras.contains(&ble_str) && primary.to_string() != ble_str { if extras.len() < 3 {
            extras.push(ble_str); } else { extras[2] = ble_str; } } (primary, extras) }
pub(crate) async fn collect_local_punch_strings_from_state(
    base: SocketAddr, local_pid: [u8; 32], mesh_state: &AsyncMutex<MeshEngineState>, ) -> Vec<String> {
    let (primary, extras) = ranked_candidate_endpoints_from_state(base, local_pid, mesh_state).await;
    let mut out = Vec::with_capacity(1 + extras.len() + 4);
    let st = mesh_state.lock().await;
    let push_ip_punch = |out: &mut Vec<String>, sa: SocketAddr| {
        if LinkMedium::classify(&sa, false).supports_ip_probing()
            && !is_unscoped_ipv6_link_local(&sa)
            && !st.is_known_relay_endpoint(&sa)
        {
            let s = sa.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    };
    for &obs in &st.observed_reflexive_addrs {
        push_ip_punch(&mut out, obs);
    }
    push_ip_punch(&mut out, primary);
    for e in extras {
        if let Ok(sa) = e.parse::<SocketAddr>() {
            push_ip_punch(&mut out, sa);
        }
    }
    drop(st);
    out.truncate(6);
    out
}
/// Mint a permanent 1-to-Many standing `myc://pair/v1/...` ticket (`<= 440 B`).
pub(crate) async fn mint_pair_ticket(
    identity: &StdRwLock<LocalIdentitySnapshot>, mesh_state: &AsyncMutex<MeshEngineState>, local_raw: SocketAddr, bridges: Vec<String>,
) -> Result<(LivePairTicket, String), UiError> { let (local_pid, local_handle, local_display_name, ek_pin, standing_psk) = {
        let id = identity.read().map_err(|_| UiError::LiveMesh("identity lock poisoned".into()))?;
        (id.peer_id, id.handle.clone(), id.display_name.clone(), *blake3::hash(&id.static_kem_ek).as_bytes(), id.standing_invite_psk)
    }; { mesh_state.lock().await.insert_invite_psk(standing_psk, u64::MAX); }
    let (primary, raw_candidates) = ranked_candidate_endpoints_from_state(local_raw, local_pid, mesh_state).await;
    let ticket = LivePairTicket { udp_addr: primary.to_string(), peer_id: local_pid.to_vec(), handle: local_handle,
        display_name: local_display_name, ek_blake3_pin: ek_pin.to_vec(), invite_psk: standing_psk.to_vec(),
        candidates: raw_candidates.into_iter().take(3).collect(), bridges, }; ticket.encode_uri_trimmed() }
struct ReqNonceWaitersGuard {
    mesh_state: Arc<AsyncMutex<MeshEngineState>>,
    req_nonce: [u8; 16],
    waiter_gen: u64,
    active: bool,
}
impl ReqNonceWaitersGuard {
    fn new(mesh_state: Arc<AsyncMutex<MeshEngineState>>, req_nonce: [u8; 16], waiter_gen: u64) -> Self {
        Self { mesh_state, req_nonce, waiter_gen, active: true }
    }
    fn disarm(&mut self) {
        self.active = false;
    }
}
impl Drop for ReqNonceWaitersGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let nonce = self.req_nonce;
        let wgen = self.waiter_gen;
        if let Ok(mut st) = self.mesh_state.try_lock() {
            st.cleanup_req_nonce_waiters_if_gen(&nonce, wgen);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let ms = Arc::clone(&self.mesh_state);
            handle.spawn(async move {
                ms.lock().await.cleanup_req_nonce_waiters_if_gen(&nonce, wgen);
            });
        }
    }
}
struct HandshakeWaitersGuard {
    mesh_state: Arc<AsyncMutex<MeshEngineState>>,
    hs_id: u64,
    waiter_gen: u64,
    active: bool,
}
impl HandshakeWaitersGuard {
    fn new(mesh_state: Arc<AsyncMutex<MeshEngineState>>, hs_id: u64, waiter_gen: u64) -> Self {
        Self { mesh_state, hs_id, waiter_gen, active: true }
    }
    fn disarm(&mut self) {
        self.active = false;
    }
}
impl Drop for HandshakeWaitersGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let hs_id = self.hs_id;
        let wgen = self.waiter_gen;
        if let Ok(mut st) = self.mesh_state.try_lock() {
            st.cleanup_handshake_waiters_if_gen(hs_id, wgen);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let ms = Arc::clone(&self.mesh_state);
            handle.spawn(async move {
                ms.lock().await.cleanup_handshake_waiters_if_gen(hs_id, wgen);
            });
        }
    }
}
struct ActiveDialPskGuard { mesh_state: Arc<AsyncMutex<MeshEngineState>>, psk: [u8; 32], active: bool, }
impl ActiveDialPskGuard {
    fn new(mesh_state: Arc<AsyncMutex<MeshEngineState>>, psk: [u8; 32]) -> Self {
        Self { mesh_state, psk, active: true }
    }
    fn disarm(&mut self) {
        self.active = false;
    }
}
impl Drop for ActiveDialPskGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let psk = self.psk;
        if let Ok(mut st) = self.mesh_state.try_lock() {
            st.release_active_dial_psk(&psk);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let ms = Arc::clone(&self.mesh_state);
            handle.spawn(async move {
                ms.lock().await.release_active_dial_psk(&psk);
            });
        }
    }
}
pub(crate) struct ConnectTicketOutcome { pub info: ConnectedPeerInfo, pub newly_installed: bool, pub final_addr: SocketAddr,
    pub should_probe_unsolicited: bool, }
#[allow(clippy::too_many_arguments)]
fn check_concurrent_cross_dial_winner(
    st: &mut MeshEngineState,
    target_peer_id: [u8; 32],
    local_pid: [u8; 32],
    cand_addr: SocketAddr,
    dial_started_at: Instant,
    is_soft_bridge: bool,
    ticket_rk: Option<[u8; 32]>,
    clean_peer_bridges: &[String],
) -> Option<ConnectTicketOutcome> {
    if st.revoked_peers.contains(&target_peer_id) {
        return None;
    }
    let known_root_id = st.endpoints.get(&target_peer_id).and_then(|e| e.root_id);
    let winner_info = st
        .sessions
        .get(&target_peer_id)
        .filter(|sess| !sess.lifecycle.is_closing())
        .and_then(|sess| {
            let within_window = sess.connected_since >= dial_started_at
                || (sess.rx_packets == 0 && sess.connected_since.elapsed() < Duration::from_secs(4));
            should_yield_cross_dial(
                sess.addr == cand_addr,
                sess.initiated_locally,
                true,
                local_pid < target_peer_id,
                within_window,
            )
            .then(|| ConnectedPeerInfo {
                peer_id: sess.peer_id,
                handle: sess.handle.clone(),
                display_name: sess.display_name.clone(),
                sig_vk: sess.sig_vk.clone(),
                udp_addr: sess.addr.to_string(),
                root_id: known_root_id,
            })
        })?;
    if !is_soft_bridge {
        let _ = st.promote_endpoint_to_standing(&target_peer_id, ticket_rk, clean_peer_bridges);
    }
    Some(ConnectTicketOutcome {
        info: winner_info,
        newly_installed: false,
        final_addr: cand_addr,
        should_probe_unsolicited: false,
    })
}
fn collect_stage_fallback_relays_locked(
    st: &MeshEngineState,
    target_peer_id: [u8; 32],
    blinded_target_tag: &[u8; 32],
    dial_bridge_addrs: &[SocketAddr],
    exclude_direct_candidates: &[SocketAddr],
    is_explicit: bool,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let can_relay = |a: &SocketAddr| {
        st.can_admit_candidate_relay_for_peer(&target_peer_id, a, exclude_direct_candidates)
    };
    let bgp = st
        .top_bgp_next_hop_addrs(blinded_target_tag)
        .into_iter()
        .filter(|a| can_relay(a))
        .collect::<Vec<_>>();
    let mut relays: Vec<SocketAddr> = Vec::new();
    if let Some(peer_addrs) = st.peer_rendezvous_addrs.get(&target_peer_id) {
        for &a in peer_addrs {
            if can_relay(&a) && !bgp.contains(&a) && !relays.contains(&a) {
                relays.push(a);
            }
        }
    }
    for &a in dial_bridge_addrs {
        if can_relay(&a) && !bgp.contains(&a) && !relays.contains(&a) {
            relays.push(a);
        }
    }
    let sovereign_witness_count = st
        .verified_peer_witnesses
        .keys()
        .filter(|pid| !st.revoked_peers.contains(*pid))
        .count();
    if compute_bootstrap_relay_shortfall(sovereign_witness_count, 2) > 0 {
        for &a in &st.bootstrap_bridge_addrs {
            if !st.is_own_local_endpoint(&a) && !bgp.contains(&a) && !relays.contains(&a) {
                relays.push(a);
            }
        }
    }
    if is_explicit {
        for s in st.sessions.values() {
            if s.peer_id != target_peer_id
                && !st.revoked_peers.contains(&s.peer_id)
                && s.adjacency_tier == mycelium_bgp::AdjacencyTier::TrustedPeer
                && !s.role.is_transit_only()
                && !LinkMedium::classify(&s.addr, false).is_proximity_l2()
                && can_relay(&s.addr)
                && !bgp.contains(&s.addr)
                && !relays.contains(&s.addr)
            {
                relays.push(s.addr);
            }
        }
    }
    (bgp, relays)
}

pub(super) async fn ensure_dial_relays_registered(
    local_pid: [u8; 32],
    mesh_state: &Arc<AsyncMutex<MeshEngineState>>,
    router: &UdpTxRouter,
    dial_bridge_addrs: &[SocketAddr],
    did_relay_reg: &mut bool,
) {
    if *did_relay_reg {
        return;
    }
    *did_relay_reg = true;
    let (reg_targets, extra_tags, mut reg_permits) = {
        let now_inst = Instant::now();
        let mut st = mesh_state.lock().await;
        let sovereign_count = st
            .verified_peer_witnesses
            .keys()
            .filter(|pid| !st.revoked_peers.contains(*pid))
            .count();
        let mut targets: Vec<SocketAddr> = Vec::new();
        for &a in dial_bridge_addrs {
            let n = unmap_socket_addr(a);
            let (has_lease, elapsed_s) = st
                .witness_lease_timestamps
                .get(&n)
                .map_or((false, 0), |ts| (true, now_inst.saturating_duration_since(*ts).as_secs()));
            let should_emit = crate::verified_transport_fsm::should_emit_relay_lease_register_kernel(
                st.is_own_local_endpoint(&n),
                has_lease,
                elapsed_s,
                EXPLICIT_BOOTSTRAP_RENEW_INTERVAL_SECS,
            );
            if should_emit && !targets.contains(&n) {
                targets.push(n);
            }
        }
        if compute_bootstrap_relay_shortfall(sovereign_count, 2) > 0 {
            for &a in &st.bootstrap_bridge_addrs {
                let n = unmap_socket_addr(a);
                let (has_lease, elapsed_s) = st
                    .witness_lease_timestamps
                    .get(&n)
                    .map_or((false, 0), |ts| (true, now_inst.saturating_duration_since(*ts).as_secs()));
                let should_emit = crate::verified_transport_fsm::should_emit_relay_lease_register_kernel(
                    st.is_own_local_endpoint(&n),
                    has_lease,
                    elapsed_s,
                    EXPLICIT_BOOTSTRAP_RENEW_INTERVAL_SECS,
                );
                if should_emit && !targets.contains(&n) {
                    targets.push(n);
                }
            }
        }
        for &a in &targets {
            st.witness_lease_timestamps.insert(a, now_inst);
        }
        let extra = st.extra_rendezvous_tags.iter().copied().collect::<Vec<_>>();
        let needed = targets.len().saturating_mul(1 + extra.len());
        let permits = mint_command_permit_batch(
            &mut st.transport_fsm,
            None,
            needed,
            MAX_PERMIT_WIRE_BYTES,
            FRAME_CLASS_LEASE_REGISTER,
        );
        (targets, extra, permits)
    };
    if !reg_targets.is_empty() {
        send_rendezvous_register_tag(
            router,
            derive_blinded_relay_target_tag(&local_pid),
            true,
            &reg_targets,
            &mut reg_permits,
        )
        .await;
        for et in extra_tags {
            send_rendezvous_register_tag(router, et, false, &reg_targets, &mut reg_permits).await;
        }
        for _ in 0..8 {
            if !mesh_state.lock().await.observed_reflexive_addrs.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
}

fn mint_handshake_stage_permits(
    st: &mut MeshEngineState,
    target_peer_id: [u8; 32],
    is_authenticated_milestone_attempt0: bool,
    count: usize,
) -> Vec<VerifiedEmitPermit> {
    if count == 0 {
        return Vec::new();
    }
    if is_authenticated_milestone_attempt0 {
        let _ = st.transport_fsm.step_upsert_peer_slot(target_peer_id, PEER_ROLE_SOCIAL, false);
        mint_command_permit_batch(
            &mut st.transport_fsm,
            Some(target_peer_id),
            count,
            MAX_PERMIT_WIRE_BYTES,
            FRAME_CLASS_HANDSHAKE,
        )
    } else {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(p) = st
                .transport_fsm
                .step_autonomous_handshake_retry(&target_peer_id, MAX_PERMIT_WIRE_BYTES)
            else {
                break;
            };
            out.push(p);
        }
        out
    }
}

#[allow(clippy::too_many_arguments)] pub(crate) async fn connect_with_ticket(
    identity: &StdRwLock<LocalIdentitySnapshot>, mesh_state: &Arc<AsyncMutex<MeshEngineState>>,
    peer_dial_locks: &StdMutex<HashMap<[u8; 32], Arc<PeerDialSlot>>>, router: &UdpTxRouter,
    inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>, local_raw: SocketAddr, ticket: &LivePairTicket,
) -> Result<ConnectTicketOutcome, UiError> {
    connect_with_ticket_inner(identity, mesh_state, peer_dial_locks, router, inbound_tx, local_raw, ticket, true, false).await }
#[allow(clippy::too_many_arguments)] pub(crate) async fn connect_with_ticket_inner(
    identity: &StdRwLock<LocalIdentitySnapshot>, mesh_state: &Arc<AsyncMutex<MeshEngineState>>,
    peer_dial_locks: &StdMutex<HashMap<[u8; 32], Arc<PeerDialSlot>>>, router: &UdpTxRouter,
    inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>, local_raw: SocketAddr, ticket: &LivePairTicket, is_explicit: bool,
    is_soft_bridge: bool, ) -> Result<ConnectTicketOutcome, UiError> {
    let (local_pid, local_handle, local_display_name, local_ek, local_dk, local_vk) = {
        let id = identity.read().map_err(|_| UiError::LiveMesh("identity lock poisoned".into()))?;
        (id.peer_id, id.handle.clone(), id.display_name.clone(), id.static_kem_ek.clone(), id.static_kem_dk.clone(), id.sig_vk.clone())
    }; let target_peer_id = ticket.peer_id_array(); if target_peer_id == local_pid {
        return Err(UiError::InvalidIpcRequest("cannot pair with self".into())); }
    let dial_slot = acquire_peer_dial_slot(peer_dial_locks, target_peer_id)?;
    let _slot_inflight_guard = PeerDialInflightGuard::acquire(Arc::clone(&dial_slot));
    let my_explicit_gen = if is_explicit {
        dial_slot.explicit_gen.fetch_add(1, Ordering::AcqRel) + 1
    } else {
        dial_slot.explicit_gen.load(Ordering::Acquire)
    };
    let is_preempted = || dial_slot.explicit_gen.load(Ordering::Acquire) != my_explicit_gen;
    let _dial_guard = dial_slot.mutex.lock().await; if is_preempted() {
        return Err(UiError::LiveMesh("superseded by newer peer dial".into())); } let dial_started_at = Instant::now();
    let _: SocketAddr = ticket.udp_addr.parse().map_err(|e| UiError::InvalidIpcRequest(format!("invalid ticket udp_addr: {e}")))?;
    let (ext_ips, bound_addrs) = { let st = mesh_state.lock().await;
        let addrs = if st.local_bound_addrs.is_empty() { vec![local_raw] } else { st.local_bound_addrs.clone() };
        (st.external_local_ips.clone(), addrs) }; let candidate_addrs: Vec<SocketAddr> = ticket .all_candidate_socket_addrs()
        .into_iter()
        .filter(|a| !is_own_local_socket_endpoint_in_pool(a, &bound_addrs, &ext_ips) && !is_unscoped_ipv6_link_local(a))
        .collect();
    let mut usable_candidates: Vec<SocketAddr> = candidate_addrs.iter().copied().filter(|a| !is_dummy_or_unusable_direct_addr(a)).collect();
    // Canonical sovereign-first bridge merge without poisoning target's peer_rendezvous_addrs
    // with local bootstrap_bridge_specs.
    let (clean_peer_bridges, merged_dial_bridges) = { let st = mesh_state.lock().await;
        let stored_peer_bridges = st.endpoints.get(&target_peer_id).map(|e| e.peer_bridges.as_slice()).unwrap_or(&[]);
        let ticket_clean = normalize_bridge_spec_list(ticket.bridges.clone());
        let peer_merged = PeerEndpointTable::select_dial_bridges(stored_peer_bridges, &ticket_clean, &[], &[]);
        let witness_specs: Vec<String> = st .verified_peer_witnesses .iter() .filter(|(pid, _)| !st.revoked_peers.contains(*pid))
            .map(|(_, addr)| addr.to_string()) .collect(); let dial_merged =
            PeerEndpointTable::select_dial_bridges(&st.bootstrap_bridge_specs, &peer_merged, &st.bootstrap_bridge_addrs, &witness_specs);
        (peer_merged, dial_merged) }; let ticket_rk = (ticket.invite_psk.len() == 32).then(|| ticket.invite_psk_array()); {
        let mut st = mesh_state.lock().await;
        if st.revoked_peers.contains(&target_peer_id) {
            return Err(UiError::LiveMesh("target peer has been revoked".into()));
        }
        if st.sessions.get(&target_peer_id).is_some_and(|s| s.lifecycle.is_closing()) {
            if let Some(pq) = st.pending_peer_frames.get_mut(&target_peer_id) {
                for pwf in pq.iter_mut() {
                    pwf.active_session_gen = 0;
                    pwf.active_transfer_id = 0;
                    pwf.last_tx_at = None;
                }
            }
            let _ = st.remove_session_entry(&target_peer_id);
        }
        let known_root_id = st.endpoints.get(&target_peer_id).and_then(|e| e.root_id);
        let existing_info = st.sessions.get(&target_peer_id).and_then(|sess| { (!sess.lifecycle.is_closing()
                && sess.last_rx_instant.elapsed() < Duration::from_secs(5)
                && (usable_candidates.is_empty() || usable_candidates.contains(&sess.addr))) .then(|| ConnectedPeerInfo {
                peer_id: sess.peer_id, handle: sess.handle.clone(), display_name: sess.display_name.clone(),
                sig_vk: sess.sig_vk.clone(), udp_addr: sess.addr.to_string(), root_id: known_root_id, }) });
        if let Some(info) = existing_info { if !is_soft_bridge {
                let _ = st.promote_endpoint_to_standing(&target_peer_id, ticket_rk, &clean_peer_bridges); }
            return Ok(ConnectTicketOutcome { info, newly_installed: false, final_addr: local_raw, should_probe_unsolicited: false });
        } } let ek_pin = ticket.ek_pin_array(); let invite_psk = ticket.invite_psk_array();
    let blinded_target_tag = derive_blinded_relay_target_tag(&target_peer_id);
    let is_revoked = {
        let mut st = mesh_state.lock().await;
        if is_explicit && !st.revoked_peers.contains(&target_peer_id) {
            let _ = st.transport_fsm.step_upsert_peer_slot(target_peer_id, PEER_ROLE_SOCIAL, false);
        }
        st.revoked_peers.contains(&target_peer_id)
    };
    if !evaluate_pair_auth_and_stage1a_fsm(false, is_revoked, true, true, 0, false).0 {
        return Err(UiError::LiveMesh("target peer has been revoked".into())); }
    // Resolve ONLY peer-owned bridges into `peer_rendezvous_addrs[target_peer_id]` (never local bootstrap_bridge_specs!).
    let mut dial_bridge_addrs = Vec::new(); if !merged_dial_bridges.is_empty() {
        let (peer_only_addrs, peer_only_keys) = if clean_peer_bridges.is_empty() { (Vec::new(), HashMap::new()) } else {
            resolve_bridge_specs_with_keys(&clean_peer_bridges).await };
        let (resolved_addrs, resolved_keys) = resolve_bridge_specs_with_keys(&merged_dial_bridges).await;
        dial_bridge_addrs = resolved_addrs; let mut st = mesh_state.lock().await; st.relay_auth.merge_outbound_keys(peer_only_keys);
        st.relay_auth.merge_outbound_keys(resolved_keys);
        let filtered_peer_only: Vec<SocketAddr> = peer_only_addrs
            .into_iter()
            .filter(|a| st.can_admit_candidate_relay_for_peer(&target_peer_id, a, &[]))
            .collect();
        st.upsert_peer_rendezvous_addrs(target_peer_id, filtered_peer_only);
        if let Some(ep) = st.endpoints.get_mut(&target_peer_id) && !clean_peer_bridges.is_empty()
            && ep.peer_bridges != clean_peer_bridges { ep.peer_bridges = clean_peer_bridges.clone(); st.persist_endpoints_sync(); }
    }
    {
        let st = mesh_state.lock().await;
        usable_candidates.retain(|a| !st.is_dedicated_or_target_relay(&target_peer_id, &dial_bridge_addrs, a));
    }
    let my_ep = best_local_endpoint_from_state(local_raw, mesh_state).await; let mut req_nonce = [0u8; 16];
    fill_random_bytes(&mut req_nonce)?; let mut dial_return_token = [0u8; 16]; fill_random_bytes(&mut dial_return_token)?;
    let (tx_bundle, mut rx_bundle) = oneshot::channel(); let (tx_init_ack, mut rx_init_ack) = oneshot::channel();
    let req_waiter_gen = alloc_waiter_gen();
    {
        let mut st = mesh_state.lock().await; st.register_local_return_token(dial_return_token);
        st.acquire_active_dial_psk(invite_psk);
        st.key_bundle_waiters.insert(req_nonce, (req_waiter_gen, tx_bundle));
        st.init_ack_waiters.insert(req_nonce, (req_waiter_gen, tx_init_ack)); }
    let mut dial_psk_guard = ActiveDialPskGuard::new(Arc::clone(mesh_state), invite_psk);
    let mut req_waiters_guard = ReqNonceWaitersGuard::new(Arc::clone(mesh_state), req_nonce, req_waiter_gen);
    let req_mac = pair_req_mac(&invite_psk, &req_nonce, &local_pid); let stage1_deadline =
        Instant::now() + if is_explicit { Duration::from_secs(HANDSHAKE_STAGE_TIMEOUT_SECS) } else { Duration::from_millis(7_000) };
    let stage1_retry_ms = if is_explicit { HANDSHAKE_STAGE_RETRY_MS } else { 550 }; let mut stage1_attempt = 0u32;
    let mut did_relay_reg = false; let bundle_meta = loop { if is_preempted() { let mut st = mesh_state.lock().await;
            st.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen);
            return Err(UiError::LiveMesh("superseded by newer peer dial".into())); }
        { let mut st = mesh_state.lock().await;
            if st.revoked_peers.contains(&target_peer_id) {
                st.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen);
                return Err(UiError::LiveMesh("target peer has been revoked".into()));
            }
            let known_root_id = st.endpoints.get(&target_peer_id).and_then(|e| e.root_id);
            if let Some(info) = st.sessions.get(&target_peer_id).and_then(|sess| {
                (!sess.lifecycle.is_closing() && sess.connected_since >= dial_started_at).then(|| ConnectedPeerInfo {
                    peer_id: sess.peer_id, handle: sess.handle.clone(), display_name: sess.display_name.clone(),
                    sig_vk: sess.sig_vk.clone(), udp_addr: sess.addr.to_string(), root_id: known_root_id, }) }) {
                st.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen); if !is_soft_bridge {
                    let _ = st.promote_endpoint_to_standing(&target_peer_id, ticket_rk, &clean_peer_bridges); }
                return Ok(ConnectTicketOutcome { info, newly_installed: false, final_addr: local_raw, should_probe_unsolicited: false });
            } } let (lan_targets, bgp_hops, relay_hops) = { let st = mesh_state.lock().await;
            let lan = collect_lan_broadcast_targets_locked(&st, local_raw, my_ep);
            let (bgp, relays) = collect_stage_fallback_relays_locked(
                &st, target_peer_id, &blinded_target_tag, &dial_bridge_addrs, &usable_candidates, is_explicit,
            );
            (lan, bgp, relays) };
        let has_direct_or_lan_or_bgp = !usable_candidates.is_empty() || !lan_targets.is_empty() || !bgp_hops.is_empty();
        let (_, stage1a_direct_only) = evaluate_pair_auth_and_stage1a_fsm(
            false,
            false,
            true,
            true,
            stage1_attempt.min(u32::from(u8::MAX)) as u8,
            has_direct_or_lan_or_bgp,
        );
        // Defer outer relay registration strictly to Stage 1b so Stage 1a emits 0 relay packets!
        if !stage1a_direct_only {
            ensure_dial_relays_registered(local_pid, mesh_state, router, &dial_bridge_addrs, &mut did_relay_reg).await;
        }
        let init_punch_addrs = collect_local_punch_strings_from_state(local_raw, local_pid, mesh_state).await;
        let ctrl_req = PairControlMsg::PairKeyRequest { req_nonce: req_nonce.to_vec(), init_peer_id: local_pid.to_vec(),
            psk_mac: req_mac.to_vec(), target_peer_id: Some(target_peer_id.to_vec()), init_punch_addrs, };
        let now_ctrl_s = spacetime_s_from_atomic(&router.mesh_clock_offset_ms);
        let ctrl_req_wire = encode_cloaked_pair_ctrl_bytes(&invite_psk, &ctrl_req, now_ctrl_s)
            .ok_or_else(|| UiError::LiveMesh("encode cloaked PairKeyRequest failed".into()))?;
        let mut stage1_dgrams: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        if !stage1a_direct_only && !relay_hops.is_empty() {
            for r_dst in relay_hops {
                for rpkt in wrap_in_social_relay_packets(blinded_target_tag, dial_return_token, MAX_ROUTED_RELAY_TTL, &ctrl_req_wire) {
                    stage1_dgrams.push((r_dst, rpkt));
                }
            }
        }
        for r_dst in &bgp_hops {
            for rpkt in wrap_in_social_relay_packets(blinded_target_tag, dial_return_token, MAX_ROUTED_RELAY_TTL, &ctrl_req_wire) {
                stage1_dgrams.push((*r_dst, rpkt));
            }
        }
        for &dst in &usable_candidates {
            if stage1_dgrams.is_empty() {
                stage1_dgrams.push((dst, ctrl_req_wire.clone()));
            } else if let Some(fresh_wire) = encode_cloaked_pair_ctrl_bytes(&invite_psk, &ctrl_req, now_ctrl_s) {
                stage1_dgrams.push((dst, fresh_wire));
            }
        }
        for dst in lan_targets {
            if !usable_candidates.contains(&dst) {
                if stage1_dgrams.is_empty() {
                    stage1_dgrams.push((dst, ctrl_req_wire.clone()));
                } else if let Some(fresh_wire) = encode_cloaked_pair_ctrl_bytes(&invite_psk, &ctrl_req, now_ctrl_s) {
                    stage1_dgrams.push((dst, fresh_wire));
                }
            }
        }
        let stage1_permits = {
            let mut st = mesh_state.lock().await;
            mint_handshake_stage_permits(&mut st, target_peer_id, is_explicit && stage1_attempt == 0, stage1_dgrams.len())
        };
        for ((dst, pkt), permit) in stage1_dgrams.into_iter().zip(stage1_permits) {
            router.send_permitted(permit, &pkt, dst).await;
        }
        if Instant::now() >= stage1_deadline { let mut st = mesh_state.lock().await;
            st.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen);
            return Err(UiError::LiveMesh("timed out awaiting PairKeyBundle over UDP / Discovery / SocialRelay".into())); }
        let cur_retry_ms = if stage1a_direct_only { HANDSHAKE_HAPPY_EYEBALLS_STAGE1A_MS } else {
            stage1_retry_ms.saturating_mul(1u64 << stage1_attempt.saturating_sub(1).min(2)).min(1_200) };
        stage1_attempt = stage1_attempt.saturating_add(1);
        match tokio::time::timeout(Duration::from_millis(cur_retry_ms), &mut rx_bundle).await { Ok(Ok(b)) => break b,
            Ok(Err(_)) => return Err(UiError::LiveMesh("PairKeyBundle channel dropped".into())), Err(_) => continue, } };
    let bundle = bundle_meta.bundle;
    let mut active_relay_via = bundle_meta.relayed_via.filter(|via| {
        !usable_candidates.iter().any(|c| unmap_socket_addr(*c) == unmap_socket_addr(*via))
    });
    let mut active_relay_target_tag = bundle_meta.relayed_return_tag.unwrap_or(blinded_target_tag);
    let mut known_relay_exclusions = dial_bridge_addrs.clone();
    if let Some(via) = active_relay_via && !known_relay_exclusions.contains(&via) {
        known_relay_exclusions.push(via);
    }
    let resp_punch_candidates: Vec<SocketAddr> = {
        let st = mesh_state.lock().await;
        let mut cands = Vec::new();
        if active_relay_via.is_none()
            && !is_own_local_socket_endpoint_in_pool(&bundle_meta.responder_addr, &bound_addrs, &ext_ips)
            && !is_unscoped_ipv6_link_local(&bundle_meta.responder_addr)
            && !st.is_dedicated_or_target_relay(&target_peer_id, &known_relay_exclusions, &bundle_meta.responder_addr)
        {
            cands.push(bundle_meta.responder_addr);
        }
        for s in &bundle.resp_punch_addrs {
            if let Ok(sa) = s.parse::<SocketAddr>()
                && !is_dummy_or_unusable_direct_addr(&sa)
                && LinkMedium::classify(&sa, false).supports_ip_probing()
                && !is_unscoped_ipv6_link_local(&sa)
                && !is_own_local_socket_endpoint_in_pool(&sa, &bound_addrs, &ext_ips)
                && !st.is_known_relay_for_peer(Some(&target_peer_id), &known_relay_exclusions, &sa)
                && !cands.contains(&sa)
            {
                cands.push(sa);
            }
        }
        for sa in &candidate_addrs {
            let excluded_relay = if active_relay_via.is_some() {
                st.is_known_relay_for_peer(Some(&target_peer_id), &known_relay_exclusions, sa)
            } else {
                st.is_dedicated_or_target_relay(&target_peer_id, &known_relay_exclusions, sa)
            };
            if !is_dummy_or_unusable_direct_addr(sa)
                && (active_relay_via.is_none() || LinkMedium::classify(sa, false).supports_ip_probing())
                && !is_unscoped_ipv6_link_local(sa)
                && !is_own_local_socket_endpoint_in_pool(sa, &bound_addrs, &ext_ips)
                && !excluded_relay
                && !cands.contains(sa)
            {
                cands.push(*sa);
            }
        }
        cands
    };
    let mut active_remote_addr = resp_punch_candidates.first().copied().unwrap_or(bundle_meta.responder_addr);
    if bundle.peer_id.as_slice() != target_peer_id { return Err(UiError::LiveMesh("remote peer_id mismatch against ticket".into()));
    } let actual_ek_pin = *blake3::hash(&bundle.static_kem_ek).as_bytes();
    let ek_pin_matches = bool::from(actual_ek_pin.ct_eq(&ek_pin));
    let expected_resp_mac = pair_resp_mac(&invite_psk, &req_nonce, &target_peer_id, &bundle.static_kem_ek, &bundle.sig_vk);
    let resp_mac_valid = bundle.mac.len() == 32 && bool::from(bundle.mac.ct_eq(&expected_resp_mac));
    let self_pair = target_peer_id == local_pid; let revoked_now = mesh_state.lock().await.revoked_peers.contains(&target_peer_id);
    if !evaluate_pair_auth_and_stage1a_fsm(self_pair, revoked_now, ek_pin_matches, resp_mac_valid, 0, false).0 { if !ek_pin_matches {
            return Err(UiError::LiveMesh("BLAKE3(static_kem_ek) pin mismatch (possible MITM)".into())); }
        return Err(UiError::LiveMesh("standing invite_psk authorization failed on PairKeyBundle".into())); }
    if active_relay_via.is_some() {
        let mut pnonce = [0u8; 16];
        let _ = fill_random_bytes(&mut pnonce);
        if let Some(ping) = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPing { punch_nonce: pnonce }) {
            let punch_permits = {
                let mut st = mesh_state.lock().await;
                let _ = st.transport_fsm.step_upsert_peer_slot(target_peer_id, PEER_ROLE_SOCIAL, false);
                for &paddr in &resp_punch_candidates {
                    st.record_pending_hole_punch_nonce(pnonce, paddr, target_peer_id);
                }
                mint_command_permit_batch(
                    &mut st.transport_fsm,
                    Some(target_peer_id),
                    resp_punch_candidates.len(),
                    MAX_PERMIT_WIRE_BYTES,
                    FRAME_CLASS_DISCOVERY_OR_PROBE,
                )
            };
            for (idx, (&paddr, permit)) in resp_punch_candidates.iter().zip(punch_permits).enumerate() {
                if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(MIN_PROBE_SPACING_MS)).await;
                }
                let pkt = if idx == 0 { ping.clone() } else { rewrap_whitened_wire_frame(&ping) };
                router.send_permitted(permit, &pkt, paddr).await;
            }
        }
    }
    let init_mac = pair_init_mac(&invite_psk, &req_nonce, &local_pid, &local_ek, &local_vk);
    let init_punch_addrs = collect_local_punch_strings_from_state(local_raw, local_pid, mesh_state).await;
    let init_bundle = PairInitKeyBundle { req_nonce: req_nonce.to_vec(), peer_id: local_pid.to_vec(), handle: local_handle,
        display_name: sanitize_wire_display_name(&local_display_name, 128), static_kem_ek: local_ek.clone(),
        sig_vk: local_vk.clone(), mac: init_mac.to_vec(), init_punch_addrs, soft_bridge: is_soft_bridge, };
    let mut init_cbor = Vec::new();
    ciborium::into_writer(&init_bundle, &mut init_cbor).map_err(|e| UiError::LiveMesh(format!("encode PairInitKeyBundle: {e}")))?;
    let total_init_chunks = init_cbor.len().div_ceil(MAX_PAIR_CHUNK_SLICE).max(1) as u16;
    let init_chunk_msgs: Vec<PairControlMsg> = init_cbor .chunks(MAX_PAIR_CHUNK_SLICE) .enumerate()
        .map(|(idx, chunk)| PairControlMsg::PairInitKeyChunk { req_nonce: req_nonce.to_vec(), chunk_idx: idx as u16,
            total_chunks: total_init_chunks, data: chunk.to_vec(), }) .collect();
    let stage2_deadline = Instant::now() + Duration::from_secs(HANDSHAKE_STAGE_TIMEOUT_SECS);
    let stage2_retry_ms = if active_relay_via.is_some() { 380 } else { HANDSHAKE_STAGE_RETRY_MS }; let mut stage2_attempt = 0usize;
    loop { if is_preempted() { mesh_state.lock().await.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen);
            return Err(UiError::LiveMesh("superseded by newer peer dial".into())); } let verified_direct_opt = {
            let mut st = mesh_state.lock().await;
            if st.revoked_peers.contains(&target_peer_id) {
                st.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen);
                return Err(UiError::LiveMesh("target peer has been revoked".into()));
            }
            let vd = resp_punch_candidates.iter().find(|a| st.verified_direct_punch_addrs.contains(&unmap_socket_addr(**a))).copied();
            if let Some(won) = check_concurrent_cross_dial_winner(
                &mut st, target_peer_id, local_pid, vd.unwrap_or(active_remote_addr), dial_started_at, is_soft_bridge, ticket_rk, &clean_peer_bridges,
            ) { return Ok(won); }
            vd };
        if let Some(vd) = verified_direct_opt { active_remote_addr = vd; }
        let attempt_idx = stage2_attempt;
        let expand_s2_failover = crate::verified_transport_fsm::should_expand_mid_handshake_relay_failover_fsm(
            verified_direct_opt.is_some(),
            attempt_idx.min(u32::MAX as usize) as u32,
        );
        if expand_s2_failover {
            ensure_dial_relays_registered(local_pid, mesh_state, router, &dial_bridge_addrs, &mut did_relay_reg).await;
        }
        let stage2_relays: Vec<(SocketAddr, [u8; 32])> = if verified_direct_opt.is_some() {
            Vec::new()
        } else {
            let mut rels = Vec::new();
            if let Some(via) = active_relay_via {
                rels.push((via, active_relay_target_tag));
            }
            if expand_s2_failover {
                let st = mesh_state.lock().await;
                let (bgp, relays) = collect_stage_fallback_relays_locked(
                    &st, target_peer_id, &blinded_target_tag, &dial_bridge_addrs, &resp_punch_candidates, is_explicit,
                );
                for a in bgp.into_iter().chain(relays) {
                    if !rels.iter().any(|(existing, _)| unmap_socket_addr(*existing) == unmap_socket_addr(a)) {
                        rels.push((a, blinded_target_tag));
                    }
                }
            }
            rels
        };
        let stage2_targets = select_punch_targets(&resp_punch_candidates); let n_init = init_chunk_msgs.len().max(1);
        let rot = stage2_attempt % n_init; stage2_attempt = stage2_attempt.wrapping_add(1);
        let mut stage2_dgrams: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        for offset in 0..init_chunk_msgs.len() {
            let msg = &init_chunk_msgs[(rot + offset) % n_init];
            if let Some(wire) = encode_cloaked_pair_ctrl_bytes(&invite_psk, msg, spacetime_s_from_atomic(&router.mesh_clock_offset_ms)) {
                for &(via, rtag) in &stage2_relays {
                    for rpkt in wrap_in_social_relay_packets(rtag, dial_return_token, MAX_ROUTED_RELAY_TTL, &wire) {
                        stage2_dgrams.push((via, rpkt));
                    }
                }
                for &paddr in &stage2_targets {
                    stage2_dgrams.push((paddr, wire.clone()));
                }
            }
        }
        let stage2_permits = {
            let mut st = mesh_state.lock().await;
            mint_handshake_stage_permits(&mut st, target_peer_id, attempt_idx == 0, stage2_dgrams.len())
        };
        for ((dst, pkt), permit) in stage2_dgrams.into_iter().zip(stage2_permits) {
            router.send_permitted(permit, &pkt, dst).await;
        }
        if Instant::now() >= stage2_deadline { mesh_state.lock().await.cleanup_req_nonce_waiters_if_gen(&req_nonce, req_waiter_gen);
            return Err(UiError::LiveMesh("timed out awaiting PairInitKeyAck".into())); }
        match tokio::time::timeout(Duration::from_millis(stage2_retry_ms), &mut rx_init_ack).await {
            Ok(Ok(rel_opt)) => {
                if let Some(rel) = rel_opt
                    && !resp_punch_candidates.iter().any(|c| unmap_socket_addr(*c) == unmap_socket_addr(rel.via_addr))
                {
                    active_relay_via = Some(rel.via_addr);
                    active_relay_target_tag = rel.reply_blinded_tag;
                    if !known_relay_exclusions.contains(&rel.via_addr) {
                        known_relay_exclusions.push(rel.via_addr);
                    }
                }
                break;
            }
            Ok(Err(_)) => return Err(UiError::LiveMesh("PairInitKeyAck channel dropped".into())), Err(_) => continue, } }
    req_waiters_guard.disarm(); let mut last_hs_err = "timed out awaiting ResponderFlight";
    let mut completed_hs_opt: Option<(InitiatorHandshake, WireResponderFlight)> = None; for _hs_attempt in 0..3 {
        let mut init_hs_opt = Some(InitiatorHandshake::start( SuiteId::MlKem1024MlDsa87, HandshakeMode::NoiseIkPq, local_pid,
            local_ek.clone(), local_dk.clone(), &bundle.static_kem_ek, Some(bundle.sig_vk.clone()),
            spacetime_s_from_atomic(&router.mesh_clock_offset_ms), )?);
        let hs_id = init_hs_opt.as_ref().expect("init_hs present").handshake_id();
        let hs_waiter_gen = alloc_waiter_gen();
        let (tx_chunk0, mut rx_chunk0) = oneshot::channel(); let (tx_flight, mut rx_flight) = oneshot::channel(); {
            let mut st = mesh_state.lock().await;
            st.chunk0_waiters.insert(hs_id, (hs_waiter_gen, tx_chunk0, bundle.static_kem_ek.clone()));
            st.flight_waiters.insert(hs_id, (hs_waiter_gen, tx_flight)); }
        let mut hs_waiters_guard = HandshakeWaitersGuard::new(Arc::clone(mesh_state), hs_id, hs_waiter_gen);
        let mut active_chunk0_pkt = init_hs_opt.as_ref().expect("init_hs present").build_chunk0_packet();
        let stage3_deadline = Instant::now() + Duration::from_millis(4_500);
        let stage3_retry_ms = if active_relay_via.is_some() { 380 } else { HANDSHAKE_STAGE_RETRY_MS }; let mut stage3_attempt = 0u32;
        let mut stage3_milestone_fresh = _hs_attempt == 0;
        let mut stage3_ok = false; loop { if is_preempted() { return Err(UiError::LiveMesh("superseded by newer peer dial".into()));
            } let verified_direct_opt = { let mut st = mesh_state.lock().await;
                if st.revoked_peers.contains(&target_peer_id) {
                    return Err(UiError::LiveMesh("target peer has been revoked".into()));
                }
                let vd = resp_punch_candidates.iter().find(|a| st.verified_direct_punch_addrs.contains(&unmap_socket_addr(**a))).copied();
                if let Some(won) = check_concurrent_cross_dial_winner(
                    &mut st, target_peer_id, local_pid, vd.unwrap_or(active_remote_addr), dial_started_at, is_soft_bridge, ticket_rk, &clean_peer_bridges,
                ) { return Ok(won); }
                vd };
            if let Some(vd) = verified_direct_opt { active_remote_addr = vd; }
            let expand_s3_failover = crate::verified_transport_fsm::should_expand_mid_handshake_relay_failover_fsm(
                verified_direct_opt.is_some(),
                stage3_attempt,
            );
            if expand_s3_failover {
                ensure_dial_relays_registered(local_pid, mesh_state, router, &dial_bridge_addrs, &mut did_relay_reg).await;
            }
            let stage3_relays: Vec<(SocketAddr, [u8; 32], [u8; 16])> = if verified_direct_opt.is_some() {
                Vec::new()
            } else {
                let mut rels = Vec::new();
                if let Some(via) = active_relay_via {
                    rels.push((via, active_relay_target_tag, dial_return_token));
                }
                if expand_s3_failover {
                    let st = mesh_state.lock().await;
                    let (bgp, relays) = collect_stage_fallback_relays_locked(
                        &st, target_peer_id, &blinded_target_tag, &dial_bridge_addrs, &resp_punch_candidates, is_explicit,
                    );
                    for a in bgp.into_iter().chain(relays) {
                        if !rels.iter().any(|(existing, _, _)| unmap_socket_addr(*existing) == unmap_socket_addr(a)) {
                            rels.push((a, blinded_target_tag, dial_return_token));
                        }
                    }
                }
                rels
            };
            let pkt0 = seal_whitened_wire_frame(WIRE_SOMATIC_CHUNK, &active_chunk0_pkt)?;
            let stage3_targets = select_punch_targets(&resp_punch_candidates);
            let s3_permit_count = stage3_targets.len().saturating_add(stage3_relays.len().saturating_mul(2));
            let mut s3_permits = {
                let mut st = mesh_state.lock().await;
                mint_handshake_stage_permits(&mut st, target_peer_id, stage3_milestone_fresh, s3_permit_count)
            };
            stage3_milestone_fresh = false;
            blast_wire_and_relay(router, &stage3_targets, stage3_relays.first().copied(), &pkt0, &mut s3_permits).await;
            for &extra_rel in stage3_relays.iter().skip(1) {
                blast_wire_and_relay(router, &[], Some(extra_rel), &pkt0, &mut s3_permits).await;
            }
            if Instant::now() >= stage3_deadline { last_hs_err = "timed out awaiting SomaticGate Chunk 0"; break; }
            let cur_retry_ms = stage3_retry_ms.saturating_mul(1u64 << stage3_attempt.min(1)).min(800);
            stage3_attempt = stage3_attempt.saturating_add(1);
            match tokio::time::timeout(Duration::from_millis(cur_retry_ms), &mut rx_chunk0).await {
                Ok(Ok((Chunk0Outcome::Ack, rel_opt))) => {
                    if let Some(rel) = rel_opt
                        && !resp_punch_candidates.iter().any(|c| unmap_socket_addr(*c) == unmap_socket_addr(rel.via_addr))
                    {
                        active_relay_via = Some(rel.via_addr);
                        active_relay_target_tag = rel.reply_blinded_tag;
                        if !known_relay_exclusions.contains(&rel.via_addr) {
                            known_relay_exclusions.push(rel.via_addr);
                        }
                    }
                    stage3_ok = true; break;
                }
                Ok(Ok((Chunk0Outcome::Challenge(challenge), rel_opt))) => {
                    if let Some(rel) = rel_opt
                        && !resp_punch_candidates.iter().any(|c| unmap_socket_addr(*c) == unmap_socket_addr(rel.via_addr))
                    {
                        active_relay_via = Some(rel.via_addr);
                        active_relay_target_tag = rel.reply_blinded_tag;
                        if !known_relay_exclusions.contains(&rel.via_addr) {
                            known_relay_exclusions.push(rel.via_addr);
                        }
                    }
                    let Some(mut hs_cur) = init_hs_opt.take() else { break; }; active_chunk0_pkt = if challenge.c_load > 8 {
                        let Ok((hs_back, pkt)) = tokio::task::spawn_blocking(move || {
                            let pkt = hs_cur.retry_chunk0_with_challenge(&challenge); (hs_cur, pkt) }) .await else {
                            last_hs_err = "cookie puzzle worker failed"; break; }; init_hs_opt = Some(hs_back); pkt } else {
                        let pkt = hs_cur.retry_chunk0_with_challenge(&challenge); init_hs_opt = Some(hs_cur); pkt };
                    stage3_milestone_fresh = true;
                    let (tx_next, rx_next) = oneshot::channel(); rx_chunk0 = rx_next;
                    mesh_state.lock().await.chunk0_waiters.insert(hs_id, (hs_waiter_gen, tx_next, bundle.static_kem_ek.clone())); } Ok(Err(_)) => {
                    last_hs_err = "Chunk 0 waiter dropped"; break; } Err(_) => {} } } let Some(init_hs) = init_hs_opt else {
            continue; }; if !stage3_ok { continue; } let sub_raws: Vec<Vec<u8>> = init_hs.subsequent_chunks().to_vec();
        let stage4_deadline = Instant::now() + Duration::from_millis(4_500);
        let stage4_retry_ms = if active_relay_via.is_some() { 420 } else { HANDSHAKE_STAGE_RETRY_MS };
        let mut stage4_attempt = 0usize; let flight_opt = loop { if is_preempted() {
                return Err(UiError::LiveMesh("superseded by newer peer dial".into())); } let verified_direct_opt = {
                let mut st = mesh_state.lock().await;
                if st.revoked_peers.contains(&target_peer_id) {
                    return Err(UiError::LiveMesh("target peer has been revoked".into()));
                }
                let vd = resp_punch_candidates.iter().find(|a| st.verified_direct_punch_addrs.contains(&unmap_socket_addr(**a))).copied();
                if let Some(won) = check_concurrent_cross_dial_winner(
                    &mut st, target_peer_id, local_pid, vd.unwrap_or(active_remote_addr), dial_started_at, is_soft_bridge, ticket_rk, &clean_peer_bridges,
                ) { return Ok(won); }
                vd };
            if let Some(vd) = verified_direct_opt { active_remote_addr = vd; }
            let attempt_idx = stage4_attempt;
            let expand_s4_failover = crate::verified_transport_fsm::should_expand_mid_handshake_relay_failover_fsm(
                verified_direct_opt.is_some(),
                attempt_idx.min(u32::MAX as usize) as u32,
            );
            if expand_s4_failover {
                ensure_dial_relays_registered(local_pid, mesh_state, router, &dial_bridge_addrs, &mut did_relay_reg).await;
            }
            let stage4_relays: Vec<(SocketAddr, [u8; 32], [u8; 16])> = if verified_direct_opt.is_some() {
                Vec::new()
            } else {
                let mut rels = Vec::new();
                if let Some(via) = active_relay_via {
                    rels.push((via, active_relay_target_tag, dial_return_token));
                }
                if expand_s4_failover {
                    let st = mesh_state.lock().await;
                    let (bgp, relays) = collect_stage_fallback_relays_locked(
                        &st, target_peer_id, &blinded_target_tag, &dial_bridge_addrs, &resp_punch_candidates, is_explicit,
                    );
                    for a in bgp.into_iter().chain(relays) {
                        if !rels.iter().any(|(existing, _, _)| unmap_socket_addr(*existing) == unmap_socket_addr(a)) {
                            rels.push((a, blinded_target_tag, dial_return_token));
                        }
                    }
                }
                rels
            };
            let stage4_targets = select_punch_targets(&resp_punch_candidates);
            let chunks_this_pass = sub_raws.len().saturating_add(usize::from(attempt_idx >= 1));
            let per_chunk_fanout = stage4_targets.len().saturating_add(stage4_relays.len().saturating_mul(2));
            let mut s4_permits = {
                let mut st = mesh_state.lock().await;
                mint_handshake_stage_permits(
                    &mut st,
                    target_peer_id,
                    attempt_idx == 0,
                    chunks_this_pass.saturating_mul(per_chunk_fanout),
                )
            };
            if attempt_idx >= 1 {
                let w0 = seal_whitened_wire_frame(WIRE_SOMATIC_CHUNK, &active_chunk0_pkt)?;
                blast_wire_and_relay(router, &stage4_targets, stage4_relays.first().copied(), &w0, &mut s4_permits).await;
                for &extra_rel in stage4_relays.iter().skip(1) {
                    blast_wire_and_relay(router, &[], Some(extra_rel), &w0, &mut s4_permits).await;
                }
            } let n_sub = sub_raws.len().max(1);
            let rot = stage4_attempt % n_sub; stage4_attempt = stage4_attempt.wrapping_add(1); for offset in 0..sub_raws.len() {
                let pkt = seal_whitened_wire_frame(WIRE_SOMATIC_CHUNK, &sub_raws[(rot + offset) % n_sub])?;
                blast_wire_and_relay(router, &stage4_targets, stage4_relays.first().copied(), &pkt, &mut s4_permits).await;
                for &extra_rel in stage4_relays.iter().skip(1) {
                    blast_wire_and_relay(router, &[], Some(extra_rel), &pkt, &mut s4_permits).await;
                }
            }
            if Instant::now() >= stage4_deadline { last_hs_err = "timed out awaiting ResponderFlight"; break None; }
            match tokio::time::timeout(Duration::from_millis(stage4_retry_ms), &mut rx_flight).await {
                Ok(Ok((wf, rel_opt))) => {
                    if let Some(rel) = rel_opt
                        && !resp_punch_candidates.iter().any(|c| unmap_socket_addr(*c) == unmap_socket_addr(rel.via_addr))
                    {
                        active_relay_via = Some(rel.via_addr);
                        active_relay_target_tag = rel.reply_blinded_tag;
                        if !known_relay_exclusions.contains(&rel.via_addr) {
                            known_relay_exclusions.push(rel.via_addr);
                        }
                    }
                    break Some(wf);
                }
                Ok(Err(_)) => { last_hs_err = "ResponderFlight waiter dropped"; break None; } Err(_) => {} } };
        if let Some(wf) = flight_opt { hs_waiters_guard.disarm(); completed_hs_opt = Some((init_hs, wf)); break; } }
    let Some((init_hs, wire_flight)) = completed_hs_opt else { return Err(UiError::LiveMesh(last_hs_err.into())); };
    let resp_flight = wire_flight.into_flight()?; let keys = init_hs.finish(&resp_flight)?;
    if active_relay_via.is_none()
        && !dial_bridge_addrs.is_empty()
        && LinkMedium::classify(&active_remote_addr, false).is_proximity_l2()
    {
        ensure_dial_relays_registered(local_pid, mesh_state, router, &dial_bridge_addrs, &mut did_relay_reg).await;
    }
    let reconnect_key = derive_friend_reconnect_key(&local_pid, &target_peer_id, &keys);
    let now_s = spacetime_s_from_atomic(&router.mesh_clock_offset_ms); let lease = if is_soft_bridge {
        LinkLease::EphemeralBridge { expires_unix_s: now_s.saturating_add(DEFAULT_EPHEMERAL_BRIDGE_LEASE_SECS) } } else {
        LinkLease::Standing }; let (final_addr, direct_verified, should_probe_unsolicited, peer_display_name, known_root_id) = {
        let mut st = mesh_state.lock().await;
        if st.revoked_peers.contains(&target_peer_id) {
            st.release_active_dial_psk(&invite_psk);
            dial_psk_guard.disarm();
            return Err(UiError::LiveMesh("target peer has been revoked".into()));
        }
        let punched_direct =
            resp_punch_candidates.iter().find(|a| st.verified_direct_punch_addrs.contains(&unmap_socket_addr(**a))).copied();
        let final_addr = if let Some(pd) = punched_direct {
            pd
        } else if let Some(via) = active_relay_via
            && LinkMedium::classify(&active_remote_addr, false).is_proximity_l2()
        {
            resp_punch_candidates
                .iter()
                .copied()
                .find(|a| !LinkMedium::classify(a, false).is_proximity_l2())
                .unwrap_or(via)
        } else {
            active_remote_addr
        };
        let final_is_relay = active_relay_via.is_some_and(|rv| unmap_socket_addr(rv) == unmap_socket_addr(final_addr))
            || st.is_dedicated_or_target_relay(&target_peer_id, &known_relay_exclusions, &final_addr);
        let direct_ok = (active_relay_via.is_none() || punched_direct.is_some())
            && !final_is_relay
            && !is_dummy_or_unusable_direct_addr(&final_addr);
        let final_medium = LinkMedium::classify(&final_addr, false);
        let should_probe = direct_ok && final_medium.supports_ip_probing(); let now = Instant::now();
        let prev_ep = st.endpoints.get(&target_peer_id); let known_root_id = prev_ep.and_then(|e| e.root_id);
        let stored_bridges = if !clean_peer_bridges.is_empty() { clean_peer_bridges.clone() } else {
            prev_ep.map(|e| e.peer_bridges.clone()).unwrap_or_default() };
        let prev_direct_addr = prev_ep.and_then(|e| e.last_direct_addr.clone()); let next_direct_addr =
            if direct_ok && final_medium.supports_ip_probing() { Some(final_addr.to_string()) } else { prev_direct_addr };
        let peer_display_name = if !bundle.display_name.trim().is_empty() { sanitize_wire_display_name(&bundle.display_name, 128)
        } else { sanitize_wire_display_name(&ticket.display_name, 128) };
        let existing_winner = st.sessions.get(&target_peer_id).filter(|sess| !sess.lifecycle.is_closing()).and_then(|sess| {
            let within_window = sess.connected_since >= dial_started_at
                || (sess.rx_packets == 0 && sess.connected_since.elapsed() < Duration::from_secs(4));
            should_yield_cross_dial(sess.addr == final_addr, sess.initiated_locally, true, local_pid < target_peer_id, within_window).then(
                || ConnectedPeerInfo { peer_id: sess.peer_id, handle: sess.handle.clone(), display_name: sess.display_name.clone(),
                    sig_vk: sess.sig_vk.clone(), udp_addr: sess.addr.to_string(), root_id: known_root_id, }, ) });
        let ep_entry = PeerEndpointEntry { peer_id: target_peer_id, root_id: known_root_id, handle: bundle.handle.clone(),
            display_name: peer_display_name.clone(), sig_vk: bundle.sig_vk.clone(), static_kem_ek: bundle.static_kem_ek.clone(),
            reconnect_key, peer_bridges: stored_bridges, last_direct_addr: next_direct_addr, lease, added_unix_s: now_s, };
        if let Some(winner_info) = existing_winner {
            st.release_active_dial_psk(&invite_psk);
            dial_psk_guard.disarm();
            if !is_soft_bridge && !st.promote_endpoint_to_standing(&target_peer_id, None, &ep_entry.peer_bridges) {
                st.upsert_endpoint(ep_entry); }
            return Ok(ConnectTicketOutcome { info: winner_info, newly_installed: false, final_addr, should_probe_unsolicited: false });
        } st.upsert_endpoint(ep_entry); let is_ble = final_medium.is_proximity_l2();
        let relay_mode = router.relay_auth.is_relay_server_mode();
        if !is_dummy_or_unusable_direct_addr(&final_addr) && !final_is_relay {
            st.record_blinded_route(derive_blinded_relay_target_tag(&target_peer_id), final_addr, false, relay_mode);
        }
        let mut new_sess = PeerSession::new( target_peer_id, bundle.handle.clone(), bundle.sig_vk.clone(), final_addr,
            active_relay_via, active_relay_target_tag, dial_return_token, direct_ok, true,
            should_probe, keys, is_ble, direct_ok, active_relay_via.is_some(), mycelium_bgp::AdjacencyTier::EphemeralDirect, now, );
        new_sess.display_name = peer_display_name.clone(); new_sess.remote_static_kem_ek = bundle.static_kem_ek;
        if is_soft_bridge && st.take_fresh_pending_blind_transit_peer(&target_peer_id, now) {
            new_sess.role = SessionRole::TransitOnly { expires_at: now + Duration::from_secs(300) }; }
        st.insert_bounded_session(target_peer_id, new_sess);
        let promoted_direct = direct_ok
            && st.promote_session_verified_direct_with_witness(
                target_peer_id,
                req_nonce,
                req_nonce,
                final_addr,
                final_is_relay,
                true,
            );
        st.release_active_dial_psk(&invite_psk);
        dial_psk_guard.disarm();
        let info = ConnectedPeerInfo { peer_id: target_peer_id, handle: bundle.handle.clone(), display_name: peer_display_name.clone(),
            sig_vk: bundle.sig_vk.clone(), udp_addr: final_addr.to_string(), root_id: known_root_id, };
        let _ = inbound_tx.send(InboundMeshEvent::PeerConnected { peer_id: info.peer_id, handle: info.handle,
            display_name: info.display_name, sig_vk: info.sig_vk, udp_addr: info.udp_addr,
            initiated_locally: true, soft_bridge: is_soft_bridge, });
        (final_addr, promoted_direct, should_probe, peer_display_name, known_root_id)
    }; if !direct_verified { let mut pnonce = [0u8; 16]; let _ = fill_random_bytes(&mut pnonce);
        if let Some(ping) = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPing { punch_nonce: pnonce }) {
            let punch_targets = select_punch_targets(&resp_punch_candidates);
            let punch_permits = {
                let mut st = mesh_state.lock().await;
                for &paddr in &punch_targets { st.record_pending_hole_punch_nonce(pnonce, paddr, target_peer_id); }
                mint_command_permit_batch(
                    &mut st.transport_fsm,
                    Some(target_peer_id),
                    punch_targets.len(),
                    MAX_PERMIT_WIRE_BYTES,
                    FRAME_CLASS_DISCOVERY_OR_PROBE,
                )
            };
            for (idx, (&paddr, permit)) in punch_targets.iter().zip(punch_permits).enumerate() { if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(MIN_PROBE_SPACING_MS)).await; }
                let pkt = if idx == 0 { ping.clone() } else { rewrap_whitened_wire_frame(&ping) };
                router.send_permitted(permit, &pkt, paddr).await; } }
    } let info = ConnectedPeerInfo { peer_id: target_peer_id, handle: bundle.handle, display_name: peer_display_name,
        sig_vk: bundle.sig_vk, udp_addr: final_addr.to_string(), root_id: known_root_id, };
    Ok(ConnectTicketOutcome { info, newly_installed: true, final_addr, should_probe_unsolicited }) }
#[allow(clippy::too_many_arguments)] pub(crate) fn build_pair_key_response_chunks(
    st: &MeshEngineState, matched_psk: [u8; 32], req_nonce: &[u8], init_peer_id: &[u8], psk_mac: &[u8], target_peer_id: Option<&[u8]>,
    local_peer_id: [u8; 32], local_port: u16, local_handle: &str, local_display_name: &str, local_ek: &[u8], local_vk: &[u8], now_s: u64,
) -> Vec<Vec<u8>> { if req_nonce.len() != 16 || init_peer_id.len() != 32 || psk_mac.len() != 32 { return Vec::new(); }
    if let Some(tpid) = target_peer_id && tpid.len() == 32 && tpid != local_peer_id.as_slice() { return Vec::new(); }
    let mut pid = [0u8; 32]; pid.copy_from_slice(init_peer_id); let self_pair = pid == local_peer_id;
    let is_revoked = st.revoked_peers.contains(&pid);
    let psk_active = st.is_pair_psk_active(&matched_psk, now_s);
    let expected = pair_req_mac(&matched_psk, req_nonce, init_peer_id);
    let psk_mac_valid = psk_active && bool::from(expected.ct_eq(psk_mac));
    if !evaluate_pair_auth_and_stage1a_fsm(self_pair, is_revoked, true, psk_mac_valid, 0, false).0 { return Vec::new(); }
    let mac = pair_resp_mac(&matched_psk, req_nonce, &local_peer_id, local_ek, local_vk);
    let resp_punch_addrs = collect_responder_punch_addrs_locked(st, local_port); let bundle = PairKeyBundle {
        req_nonce: req_nonce.to_vec(), peer_id: local_peer_id.to_vec(), handle: local_handle.to_string(),
        display_name: sanitize_wire_display_name(local_display_name, 128), suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        static_kem_ek: local_ek.to_vec(), sig_vk: local_vk.to_vec(), mac: mac.to_vec(), resp_punch_addrs, };
    let mut cbor = Vec::new(); if ciborium::into_writer(&bundle, &mut cbor).is_err() { return Vec::new(); }
    let total_chunks = cbor.len().div_ceil(MAX_PAIR_CHUNK_SLICE).max(1) as u16; cbor.chunks(MAX_PAIR_CHUNK_SLICE) .enumerate()
        .filter_map(|(idx, chunk)| { encode_cloaked_pair_ctrl_bytes( &matched_psk,
                &PairControlMsg::PairKeyChunk { req_nonce: req_nonce.to_vec(), chunk_idx: idx as u16, total_chunks, data: chunk.to_vec() },
                now_s, ) }) .collect() } #[allow(clippy::too_many_arguments)] pub(crate) fn handle_wire_pair_ctrl(
    st: &mut MeshEngineState, relay_auth: &RelayAuthContext, relay_mode: bool, allow_loopback: bool, src_is_public_wan: bool,
    src_addr: SocketAddr, body: &[u8], local_peer_id: [u8; 32], local_port: u16, local_handle: &str, local_display_name: &str,
    local_ek: &[u8], local_vk: &[u8], spacetime_now_s: u64, relayed_ctx: Option<RelayedHopCtx>, outbound: &mut Vec<PermittedDatagram>,
) -> bool {
    let Some((matched_psk, msg)) = decode_cloaked_pair_ctrl_bytes(st, body, spacetime_now_s) else {
        let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
        return false;
    };
    let mut raw_out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    let mut authed_peer_opt: Option<[u8; 32]> = None;
    let mut replay_peer_opt: Option<[u8; 32]> = None;
    match msg { PairControlMsg::PairKeyRequest { req_nonce, init_peer_id, psk_mac, target_peer_id, init_punch_addrs } => {
            let init_pid_opt = <[u8; 32]>::try_from(init_peer_id.as_slice()).ok();
            let via_slice: Vec<SocketAddr> = relayed_ctx.map(|r| vec![r.via_addr]).unwrap_or_default();
            let parsed_punch: Vec<SocketAddr> = init_punch_addrs .iter() .filter_map(|s| s.parse::<SocketAddr>().ok())
                .filter(|a| LinkMedium::classify(a, false).supports_ip_probing() && !is_unscoped_ipv6_link_local(a))
                .filter(|a| !st.is_own_local_endpoint(a) && !st.is_known_relay_for_peer(init_pid_opt.as_ref(), &via_slice, a))
                .filter(|a| relay_egress_ok(relay_auth, relay_mode, allow_loopback, src_is_public_wan, local_port, a)) .collect();
            let chunks = build_pair_key_response_chunks( st, matched_psk, &req_nonce, &init_peer_id, &psk_mac,
                target_peer_id.as_deref(), local_peer_id, local_port, local_handle, local_display_name, local_ek, local_vk,
                spacetime_now_s, );
            if !chunks.is_empty() && let Some(init_pid) = init_pid_opt {
                authed_peer_opt = Some(init_pid);
                let _ = st.transport_fsm.step_upsert_peer_slot(init_pid, PEER_ROLE_SOCIAL, false);
                st.clear_wake_dial_backoff(&init_pid);
                if relayed_ctx.is_some() {
                    let mut pnonce = [0u8; 16];
                    let _ = fill_random_bytes(&mut pnonce);
                    if let Some(ping) = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPing { punch_nonce: pnonce }) {
                        for &paddr in parsed_punch.iter().take(2) {
                            st.record_pending_hole_punch_nonce(pnonce, paddr, init_pid);
                            raw_out.push((paddr, ping.clone()));
                        }
                    }
                }
            }
            let extra_dsts = if relayed_ctx.is_some() { parsed_punch.as_slice() } else { &[] }; for w in chunks {
                push_reply_dual_path(&mut raw_out, src_addr, extra_dsts, relayed_ctx, w); } }
        PairControlMsg::PairKeyChunk { req_nonce, chunk_idx, total_chunks, data } => {
            if req_nonce.len() != 16 || total_chunks == 0 || total_chunks > 32 { return true; } let mut nonce_arr = [0u8; 16];
            nonce_arr.copy_from_slice(&req_nonce); let collector = st.get_or_insert_key_bundle_collector(nonce_arr, total_chunks);
            if let Some(full) = collector.insert(chunk_idx, data) { st.remove_key_bundle_collector(&nonce_arr);
                if let Ok(bundle) = ciborium::from_reader::<PairKeyBundle, _>(full.as_slice())
                    && let Some((_, tx)) = st.key_bundle_waiters.remove(&nonce_arr) { let _ = tx.send(ReceivedBundleMeta { bundle,
                        responder_addr: src_addr, relayed_via: relayed_ctx.map(|r| r.via_addr),
                        relayed_return_tag: relayed_ctx.map(|r| r.reply_blinded_tag), }); } } }
        PairControlMsg::PairInitKeyChunk { req_nonce, chunk_idx, total_chunks, data } => {
            if req_nonce.len() != 16 || total_chunks == 0 || total_chunks > 32 { return true; } let mut nonce_arr = [0u8; 16];
            nonce_arr.copy_from_slice(&req_nonce);
            if let Some((_, init_pid, psk)) = st.completed_init_nonces.iter().find(|(n, _, _)| *n == nonce_arr).copied() {
                if !st.revoked_peers.contains(&init_pid)
                    && let Some(w) = encode_cloaked_pair_ctrl_bytes(&psk, &PairControlMsg::PairInitKeyAck { req_nonce }, spacetime_now_s)
                {
                    replay_peer_opt = Some(init_pid);
                    push_reply_dual_path(&mut raw_out, src_addr, &[], relayed_ctx, w);
                }
            } else {
                let collector = st.get_or_insert_pending_init_collector(nonce_arr, total_chunks);
                if let Some(full) = collector.insert(chunk_idx, data) { st.remove_pending_init_collector(&nonce_arr);
                    if let Ok(bundle) = ciborium::from_reader::<PairInitKeyBundle, _>(full.as_slice()) {
                        if bundle.peer_id.len() != 32 || bundle.mac.len() != 32 { return true; } let mut pid = [0u8; 32];
                        pid.copy_from_slice(&bundle.peer_id); let self_pair = pid == local_peer_id;
                        let is_revoked = st.revoked_peers.contains(&pid);
                        let psk_active = st.is_pair_psk_active(&matched_psk, spacetime_now_s);
                        let exp_mac = pair_init_mac(&matched_psk, &bundle.req_nonce, &bundle.peer_id, &bundle.static_kem_ek, &bundle.sig_vk);
                        let mac_ok = psk_active && bool::from(exp_mac.ct_eq(&bundle.mac));
                        if evaluate_pair_auth_and_stage1a_fsm(self_pair, is_revoked, true, mac_ok, 0, false).0 {
                            authed_peer_opt = Some(pid);
                            let _ = st.transport_fsm.step_upsert_peer_slot(pid, PEER_ROLE_SOCIAL, false);
                            st.clear_wake_dial_backoff(&pid);
                            let via_slice: Vec<SocketAddr> = relayed_ctx.map(|r| vec![r.via_addr]).unwrap_or_default();
                            let punch_addrs: Vec<SocketAddr> = bundle .init_punch_addrs .iter()
                                .filter_map(|s| s.parse::<SocketAddr>().ok())
                                .filter(|a| LinkMedium::classify(a, false).supports_ip_probing() && !is_unscoped_ipv6_link_local(a))
                                .filter(|a| !st.is_own_local_endpoint(a) && !st.is_known_relay_for_peer(Some(&pid), &via_slice, a))
                                .filter(|a| relay_egress_ok(relay_auth, relay_mode, allow_loopback, src_is_public_wan, local_port, a))
                                .collect(); st.gate.register_known_peer(pid, bundle.static_kem_ek.clone());
                            st.insert_bounded_pending_peer_meta( pid, PendingPeerMeta { handle: bundle.handle,
                                    display_name: sanitize_wire_display_name(&bundle.display_name, 128),
                                    static_kem_ek: bundle.static_kem_ek, sig_vk: bundle.sig_vk, invite_psk: matched_psk, matched_psk,
                                    punch_addrs: punch_addrs.clone(), soft_bridge: bundle.soft_bridge, recorded_at: Instant::now(), }, );
                            if st.completed_init_nonces.len() >= 128 { st.completed_init_nonces.pop_front(); }
                            st.completed_init_nonces.push_back((nonce_arr, pid, matched_psk));
                            if let Some(w) = encode_cloaked_pair_ctrl_bytes( &matched_psk,
                                &PairControlMsg::PairInitKeyAck { req_nonce: bundle.req_nonce }, spacetime_now_s, ) {
                                let extra = if relayed_ctx.is_some() { punch_addrs.as_slice() } else { &[] };
                                push_reply_dual_path(&mut raw_out, src_addr, extra, relayed_ctx, w); } } } }
            } }
        PairControlMsg::PairInitKeyAck { req_nonce } => { if req_nonce.len() == 16 { let mut nonce_arr = [0u8; 16];
                nonce_arr.copy_from_slice(&req_nonce); if let Some((_, tx)) = st.init_ack_waiters.remove(&nonce_arr) {
                    let _ = tx.send(RelayedReplyRoute::from_ctx(relayed_ctx)); } } } PairControlMsg::PairChunk0Ack { handshake_id } => {
            if let Some((_, tx, _)) = st.chunk0_waiters.remove(&handshake_id) {
                let _ = tx.send((Chunk0Outcome::Ack, RelayedReplyRoute::from_ctx(relayed_ctx)));
            } }
        PairControlMsg::PairRespFlightChunk { handshake_id, chunk_idx, total_chunks, data } => {
            if total_chunks == 0 || total_chunks > 32 { return true; }
            let collector = st.get_or_insert_flight_collector(handshake_id, total_chunks);
            if let Some(full) = collector.insert(chunk_idx, data) { st.remove_flight_collector(&handshake_id);
                if let Ok(flight) = ciborium::from_reader::<WireResponderFlight, _>(full.as_slice())
                    && let Some((_, tx)) = st.flight_waiters.remove(&handshake_id) {
                    let _ = tx.send((flight, RelayedReplyRoute::from_ctx(relayed_ctx)));
                } } } }
    if !raw_out.is_empty() {
        if let Some(rpid) = replay_peer_opt {
            for (dst, pkt) in raw_out {
                let Some(permit) = st.transport_fsm.step_autonomous_handshake_retry(&rpid, MAX_PERMIT_WIRE_BYTES) else {
                    break;
                };
                outbound.push((dst, pkt, permit));
            }
        } else {
            outbound.extend(pair_dgrams_with_command_permits(
                &mut st.transport_fsm,
                authed_peer_opt,
                raw_out,
                FRAME_CLASS_HANDSHAKE,
            ));
        }
    }
    true }
pub(crate) struct SomaticChunkCompleted { pub peer_id: [u8; 32], pub handle: String, pub display_name: String, pub sig_vk: Vec<u8>,
    pub best_peer_addr: SocketAddr, pub is_soft_bridge: bool, }
#[allow(clippy::too_many_arguments)] pub(crate) fn handle_wire_somatic_chunk(
    st: &mut MeshEngineState, relay_mode: bool, src_addr: SocketAddr, body: &[u8], local_peer_id: [u8; 32], local_ek: &[u8],
    spacetime_now_s: u64, relayed_ctx: Option<RelayedHopCtx>, outbound: &mut Vec<PermittedDatagram>,
) -> (Option<SomaticChunkCompleted>, bool) {
    let default_psk = st.standing_invite_psk;
    match st.gate.ingest_datagram_with_context(src_addr.ip(), body, spacetime_now_s, relayed_ctx.is_some()) {
        Ok(GateIngestOutcome::CookieChallenge(ch)) => {
            if let Some(permit) = st.transport_fsm.step_stateless_cookie_pre_gate_rx(body.len(), relayed_ctx.is_some())
                && let Ok(ch_bytes) = ch.seal_cookie_reply(local_ek, &[])
                && let Ok(wire) = seal_whitened_cookie_challenge(&ch_bytes)
            {
                outbound.push((src_addr, wire, permit));
            }
            (None, true)
        }
        Ok(GateIngestOutcome::AwaitingMoreChunks { handshake_id, init_peer_id, received, .. }) => {
            if st.revoked_peers.contains(&init_peer_id) {
                let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                return (None, false);
            }
            if received == 1 {
                let _ = st.transport_fsm.step_upsert_peer_slot(init_peer_id, PEER_ROLE_SOCIAL, false);
                // O(1) lookup via `init_peer_id` extracted directly from SomaticGate Chunk 0 (`257x -> 1x`).
                let fresh_meta = st.get_fresh_pending_peer_meta(&init_peer_id);
                let (ack_psk, punch_addrs) = fresh_meta
                    .map_or_else(|| (st.hs_to_psk.get(&handshake_id).copied().unwrap_or(default_psk), Vec::new()),
                        |m| (st.hs_to_psk.get(&handshake_id).copied().unwrap_or(m.invite_psk), m.punch_addrs));
                st.insert_bounded_hs_to_psk(handshake_id, ack_psk);
                if !st.acked_chunk0_ids.iter().any(|(id, _)| *id == handshake_id) { if st.acked_chunk0_ids.len() >= 64 {
                        st.acked_chunk0_ids.pop_front(); } st.acked_chunk0_ids.push_back((handshake_id, ack_psk)); }
                let extra = if relayed_ctx.is_some() { punch_addrs.as_slice() } else { &[] };
                let mut raw_out = Vec::new();
                if let Some(w) = encode_cloaked_pair_ctrl_bytes(&ack_psk, &PairControlMsg::PairChunk0Ack { handshake_id }, spacetime_now_s)
                { push_reply_dual_path(&mut raw_out, src_addr, extra, relayed_ctx, w); }
                outbound.extend(pair_dgrams_with_command_permits(
                    &mut st.transport_fsm,
                    Some(init_peer_id),
                    raw_out,
                    FRAME_CLASS_HANDSHAKE,
                ));
            } (None, true) }
        Ok(GateIngestOutcome::Completed { flight, keys, init_peer_id }) => { if st.revoked_peers.contains(&init_peer_id) {
                let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                return (None, false); }
            let _ = st.transport_fsm.step_upsert_peer_slot(init_peer_id, PEER_ROLE_SOCIAL, false);
            // Retain `pending_peer_meta` across Stage-3/4 retries so lost `PairRespFlightChunk`s
            // never lose `invite_psk`, `handle`, `display_name`, `static_kem_ek`, `sig_vk`, or `soft_bridge`.
            let meta = st.get_fresh_pending_peer_meta(&init_peer_id);
            let already_standing = st.endpoints.is_standing(&init_peer_id);
            let matched_standing_psk = meta.as_ref().is_some_and(|m| m.matched_psk == st.standing_invite_psk);
            let init_req_soft = meta.as_ref().is_some_and(|m| m.soft_bridge); let is_soft_bridge =
                classify_inbound_pair_lease_mode(already_standing, st.quarantine_shareable_invites, matched_standing_psk, init_req_soft);
            let psk_for_flight = meta.as_ref().map_or(default_psk, |m| m.invite_psk);
            let hs_id = flight.handshake_id();
            st.insert_bounded_hs_to_psk(hs_id, psk_for_flight);
            let punch_addrs = meta.as_ref().map(|m| m.punch_addrs.clone()).unwrap_or_default();
            let handle = meta.as_ref().map_or_else(|| format!("@{}", hex::encode(&init_peer_id[..4])), |m| m.handle.clone());
            let display_name = meta.as_ref().map(|m| m.display_name.clone()).unwrap_or_default();
            let remote_ek = meta.as_ref().map(|m| m.static_kem_ek.clone()).unwrap_or_default();
            let meta_recorded_at = meta.as_ref().map(|m| m.recorded_at);
            let sig_vk = meta.map(|m| m.sig_vk).unwrap_or_default(); let wire_flight = WireResponderFlight::from_flight(&flight);
            let mut cbor = Vec::new(); let mut flight_wires = Vec::new();
            if ciborium::into_writer(&wire_flight, &mut cbor).is_ok() {
                let total_chunks = cbor.len().div_ceil(MAX_PAIR_CHUNK_SLICE).max(1) as u16;
                for (idx, chunk) in cbor.chunks(MAX_PAIR_CHUNK_SLICE).enumerate() { if let Some(w) = encode_cloaked_pair_ctrl_bytes(
                        &psk_for_flight, &PairControlMsg::PairRespFlightChunk { handshake_id: hs_id,
                            chunk_idx: idx as u16, total_chunks, data: chunk.to_vec(), }, spacetime_now_s, ) { flight_wires.push(w);
                    } } }
            if st.cached_resp_flights.len() >= 64 { st.cached_resp_flights.pop_front(); }
            st.cached_resp_flights.push_back((hs_id, init_peer_id, flight_wires.clone()));
            let extra = if relayed_ctx.is_some() { punch_addrs.as_slice() } else { &[] };
            let mut raw_flight_out = Vec::new();
            for w in flight_wires {
                push_reply_dual_path(&mut raw_flight_out, src_addr, extra, relayed_ctx, w);
            }
            outbound.extend(pair_dgrams_with_command_permits(
                &mut st.transport_fsm,
                Some(init_peer_id),
                raw_flight_out,
                FRAME_CLASS_HANDSHAKE,
            ));
            let reconnect_key = derive_friend_reconnect_key(&local_peer_id, &init_peer_id, &keys);
            let relay_via = relayed_ctx.map(|r| r.via_addr).filter(|via| {
                st.is_known_relay_endpoint(via)
                    || st.can_admit_candidate_relay_for_peer(&init_peer_id, via, &punch_addrs)
            });
            let direct_pair_rx = relay_via.is_none()
                && relayed_ctx.is_none()
                && !st.is_dedicated_or_target_relay(&init_peer_id, &[], &src_addr);
            let best_peer_addr = if direct_pair_rx { src_addr } else { punch_addrs .iter()
                    .find(|a| st.verified_direct_punch_addrs.contains(&unmap_socket_addr(**a))) .copied()
                    .or_else(|| punch_addrs.first().copied()) .unwrap_or(src_addr) };
            let is_ble = LinkMedium::classify(&best_peer_addr, false).is_proximity_l2(); if !remote_ek.is_empty() {
                let prev_ep = st.endpoints.get(&init_peer_id); let prev_root_id = prev_ep.and_then(|e| e.root_id);
                let prev_bridges = prev_ep.map(|e| e.peer_bridges.clone()).unwrap_or_default();
                let prev_direct_addr = prev_ep.and_then(|e| e.last_direct_addr.clone());
                let next_direct_addr = if direct_pair_rx && !is_ble { Some(best_peer_addr.to_string()) } else { prev_direct_addr };
                let lease = if is_soft_bridge {
                    LinkLease::EphemeralBridge { expires_unix_s: spacetime_now_s.saturating_add(DEFAULT_EPHEMERAL_BRIDGE_LEASE_SECS) }
                } else { LinkLease::Standing }; st.upsert_endpoint(PeerEndpointEntry { peer_id: init_peer_id, root_id: prev_root_id,
                    handle: handle.clone(), display_name: display_name.clone(), sig_vk: sig_vk.clone(),
                    static_kem_ek: remote_ek.clone(), reconnect_key, peer_bridges: prev_bridges, last_direct_addr: next_direct_addr,
                    lease, added_unix_s: spacetime_now_s, }); }
            let relay_blinded_target = relayed_ctx.map_or_else(|| derive_blinded_relay_target_tag(&init_peer_id), |r| r.reply_blinded_tag);
            let should_probe_unsolicited = direct_pair_rx && !is_ble; let now_inst = Instant::now();
            let best_is_relay = relay_via.is_some_and(|rv| unmap_socket_addr(rv) == unmap_socket_addr(best_peer_addr))
                || st.is_dedicated_or_target_relay(&init_peer_id, relay_via.as_slice(), &best_peer_addr);
            if !is_dummy_or_unusable_direct_addr(&best_peer_addr) && !best_is_relay {
                st.record_blinded_route(derive_blinded_relay_target_tag(&init_peer_id), best_peer_addr, false, relay_mode);
            }
            let local_initiator_wins = st.sessions.get(&init_peer_id).is_some_and(|sess| {
                let peer_restarted_after_rx = sess.rx_packets > 0
                    && meta_recorded_at.is_some_and(|rec| rec >= sess.connected_since && rec >= sess.last_rx_instant);
                !sess.lifecycle.is_closing()
                    && should_yield_cross_dial( sess.addr == best_peer_addr, sess.initiated_locally, false,
                        local_peer_id < init_peer_id, !peer_restarted_after_rx && sess.connected_since.elapsed() < Duration::from_secs(4), ) });
            if !local_initiator_wins { let mut resp_sess_ret_tok = [0u8; 16];
                if fill_random_bytes(&mut resp_sess_ret_tok).is_err() { resp_sess_ret_tok = st.responder_ephem_return_token; }
                st.register_local_return_token(resp_sess_ret_tok); let mut resp_sess = PeerSession::new( init_peer_id,
                    handle.clone(), sig_vk.clone(), best_peer_addr, relay_via, relay_blinded_target, resp_sess_ret_tok, false,
                    false, should_probe_unsolicited, *keys, is_ble, direct_pair_rx, relayed_ctx.is_some(),
                    mycelium_bgp::AdjacencyTier::EphemeralDirect, now_inst, ); resp_sess.display_name = display_name.clone();
                resp_sess.remote_static_kem_ek = remote_ek;
                if is_soft_bridge && st.take_fresh_pending_blind_transit_peer(&init_peer_id, now_inst) {
                    resp_sess.role = SessionRole::TransitOnly { expires_at: now_inst + Duration::from_secs(300) }; }
                let mut pending_t0_probe: Option<([u8; 16], Vec<u8>)> = None;
                // Fire immediate t = 0 ms UnsolicitedReachabilityProbe on direct responder accept!
                if should_probe_unsolicited && !best_is_relay
                    && LinkMedium::classify(&best_peer_addr, false).supports_ip_probing()
                    && !is_dummy_or_unusable_direct_addr(&best_peer_addr)
                {
                    let mut probe_nonce = [0u8; 16];
                    if fill_random_bytes(&mut probe_nonce).is_ok()
                        && let Some(probe_wire) = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe { probe_nonce })
                    {
                        resp_sess.record_probe_nonce(probe_nonce, best_peer_addr, now_inst);
                        resp_sess.probe_state = ProbeState::Unsolicited { attempts: 1, last_sent: Some(now_inst) };
                        pending_t0_probe = Some((probe_nonce, probe_wire));
                    }
                }
                st.insert_bounded_session(init_peer_id, resp_sess);
                if let Some((probe_nonce, probe_wire)) = pending_t0_probe
                    && let Some(probe_permit) = st
                        .transport_fsm
                        .step_autonomous_probe_emit(&init_peer_id, probe_nonce, MAX_PERMIT_WIRE_BYTES)
                {
                    outbound.push((best_peer_addr, probe_wire, probe_permit));
                }
                return ( Some(SomaticChunkCompleted { peer_id: init_peer_id, handle, display_name, sig_vk, best_peer_addr,
                        is_soft_bridge, }), true, ); } (None, true) }
        Err(WireError::HandshakeReplay { handshake_id: hs_id, init_peer_id }) => {
            if st.revoked_peers.contains(&init_peer_id) {
                let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                return (None, false);
            }
            let fresh_meta = st.get_fresh_pending_peer_meta(&init_peer_id);
            let punch_addrs = fresh_meta.as_ref().map(|m| m.punch_addrs.clone()).unwrap_or_default();
            let extra = if relayed_ctx.is_some() { punch_addrs.as_slice() } else { &[] };
            let mut raw_replay_out = Vec::new();
            let mut budget_pid = init_peer_id;
            if let Some((_, matched_pid, cached)) = st.cached_resp_flights.iter().find(|(id, _, _)| *id == hs_id).cloned() {
                if st.revoked_peers.contains(&matched_pid) {
                    let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                    return (None, false);
                }
                budget_pid = matched_pid;
                if let Some(rctx) = relayed_ctx {
                    let mut migrated_old_ble = None;
                    if let Some(sess) = st.sessions.get_mut(&matched_pid) {
                        if sess.relay_via.is_none() || LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                            sess.relay_via = Some(rctx.via_addr);
                            sess.relay_blinded_target = rctx.reply_blinded_tag;
                            sess.last_relayed_rx_instant = Some(Instant::now());
                        }
                        if LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                            let old_addr = sess.addr;
                            sess.addr = rctx.via_addr;
                            sess.downgrade_to_relayed(false);
                            sess.probe_state = ProbeState::Idle;
                            let _ = st.transport_fsm.step_downgrade_or_park_path(&matched_pid, false);
                            if old_addr != rctx.via_addr {
                                migrated_old_ble = Some(old_addr);
                            }
                        }
                    }
                    if let Some(old_addr) = migrated_old_ble {
                        st.remove_addr_to_peer_if_owner(old_addr, &matched_pid);
                        st.insert_addr_to_peer(unmap_socket_addr(rctx.via_addr), matched_pid);
                        st.arq_notify.notify_one();
                    }
                }
                for w in cached {
                    push_reply_dual_path(&mut raw_replay_out, src_addr, extra, relayed_ctx, w);
                }
            } else {
                // O(1) Chunk-0 replay Ack lookup (`257x -> 1x`).
                let rpsk = st .hs_to_psk .get(&hs_id) .copied()
                    .or_else(|| st.acked_chunk0_ids.iter().find(|(id, _)| *id == hs_id).map(|(_, p)| *p))
                    .or_else(|| fresh_meta.map(|m| m.invite_psk)) .unwrap_or(default_psk);
                if let Some(w) =
                    encode_cloaked_pair_ctrl_bytes(&rpsk, &PairControlMsg::PairChunk0Ack { handshake_id: hs_id }, spacetime_now_s) {
                    push_reply_dual_path(&mut raw_replay_out, src_addr, extra, relayed_ctx, w);
                }
            }
            for (dst, pkt) in raw_replay_out {
                let Some(permit) = st
                    .transport_fsm
                    .step_autonomous_handshake_retry(&budget_pid, MAX_PERMIT_WIRE_BYTES)
                else {
                    break;
                };
                outbound.push((dst, pkt, permit));
            }
            (None, false)
        }
        Err(WireError::UnknownHandshakeId) | Err(_) => {
            let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
            (None, false)
        }
    }
} pub(crate) fn handle_wire_cookie_challenge(
    st: &mut MeshEngineState, body: &[u8], relayed_ctx: Option<RelayedHopCtx>,
) -> bool {
    let matched = st.chunk0_waiters.iter().find_map(|(&hs_id, (_, _, target_ek))| {
        CookieChallenge64B::open_cookie_reply(body, target_ek, &[]).ok().filter(|ch| ch.handshake_id == hs_id) });
    if let Some(ch) = matched && let Some((_, tx, _)) = st.chunk0_waiters.remove(&ch.handshake_id) {
        let _ = tx.send((Chunk0Outcome::Challenge(ch), RelayedReplyRoute::from_ctx(relayed_ctx)));
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bilateral_cross_dial_symmetry_across_all_four_orders_and_edge_cases() {
        for mask in 0u8..32 {
            let same_addr = (mask & 1) != 0;
            let existing_local = (mask & 2) != 0;
            let candidate_local = (mask & 4) != 0;
            let local_is_lower = (mask & 8) != 0;
            let within_window = (mask & 16) != 0;
            let expected = same_addr && within_window && (existing_local != candidate_local) && (existing_local == local_is_lower);
            assert_eq!(
                should_yield_cross_dial(same_addr, existing_local, candidate_local, local_is_lower, within_window),
                expected,
                "mismatch at mask={mask:#04x}"
            );
        }
        let run_order = |l_first_is_kl: bool, h_first_is_kl: bool| -> (bool, bool) {
            let mut l_session_is_kl = l_first_is_kl;
            let l_second_is_kl = !l_first_is_kl;
            if !should_yield_cross_dial(true, l_session_is_kl, l_second_is_kl, true, true) {
                l_session_is_kl = l_second_is_kl;
            }
            let mut h_session_is_kl = h_first_is_kl;
            let h_second_is_kl = !h_first_is_kl;
            if !should_yield_cross_dial(true, !h_session_is_kl, !h_second_is_kl, false, true) {
                h_session_is_kl = h_second_is_kl;
            }
            (l_session_is_kl, h_session_is_kl)
        };
        for (l_first, h_first) in [(true, true), (false, false), (true, false), (false, true)] {
            assert_eq!(run_order(l_first, h_first), (true, true));
        }
        assert!(!should_yield_cross_dial(true, false, false, true, true));
        assert!(!should_yield_cross_dial(true, true, true, false, true));
        assert!(!should_yield_cross_dial(false, true, false, true, true));
        assert!(!should_yield_cross_dial(false, false, true, false, true));
        assert!(!should_yield_cross_dial(true, true, false, true, false));
        assert!(!should_yield_cross_dial(true, false, true, false, false));
    }

    #[test]
    fn bgp_next_hop_table_rejects_loops_and_duplicates_up_to_8_as_hops() {
        let local_pid = [0x01; 32];
        let p2 = [0x02; 32];
        let p3 = [0x03; 32];
        let tag = [0xAA; 32];
        let addr: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let trust = HashMap::new();
        let mut table = BgpNextHopTable::new(local_pid);

        // Valid 3-hop loop-free path is admitted.
        let valid_path = vec![derive_blinded_bgp_as_tag(&p2), derive_blinded_bgp_as_tag(&p3), [0x99; 8]];
        table.record_next_hop_with_path(tag, addr, p2, 3, 25, valid_path, &trust, 1_000);
        assert_eq!(table.route_records_for(&tag, 1_000).len(), 1);

        // Path containing local AS tag (loop!) is rejected.
        let loop_tag = [0xBB; 32];
        let loop_path = vec![derive_blinded_bgp_as_tag(&p2), derive_blinded_bgp_as_tag(&local_pid)];
        table.record_next_hop_with_path(loop_tag, addr, p2, 2, 15, loop_path, &trust, 1_000);
        assert!(table.route_records_for(&loop_tag, 1_000).is_empty());

        // Path containing duplicate AS hops is rejected.
        let dup_tag = [0xCC; 32];
        let dup_path = vec![derive_blinded_bgp_as_tag(&p2), derive_blinded_bgp_as_tag(&p2)];
        table.record_next_hop_with_path(dup_tag, addr, p2, 2, 15, dup_path, &trust, 1_000);
        assert!(table.route_records_for(&dup_tag, 1_000).is_empty());
    }

    #[test]
    fn bgp_next_hop_table_equal_cost_reannouncement_is_idempotent() {
        let local_pid = [0x01; 32];
        let p2 = [0x02; 32];
        let p3 = [0x03; 32];
        let tag = [0xDD; 32];
        let a2: SocketAddr = "198.51.100.2:42819".parse().unwrap();
        let a3: SocketAddr = "198.51.100.3:42819".parse().unwrap();
        let trust = HashMap::new();
        let mut table = BgpNextHopTable::new(local_pid);

        let _ = table.record_next_hop_with_path(tag, a2, p2, 2, 0, vec![derive_blinded_bgp_as_tag(&p2)], &trust, 1_000);
        let _ = table.record_next_hop_with_path(tag, a3, p3, 2, 0, vec![derive_blinded_bgp_as_tag(&p3)], &trust, 1_010);
        let first_winner = table.route_records_for(&tag, 1_020)[0].next_hop_peer_id;

        // Repeatedly re-announcing equal-cost next hops in any order MUST NEVER swap the
        // best route or return `changed = true` (prevents 100k+ pkt/s BGP route oscillation).
        for step in 0..16u64 {
            let c2 = table.record_next_hop_with_path(tag, a2, p2, 2, 0, vec![derive_blinded_bgp_as_tag(&p2)], &trust, 1_030 + step * 10);
            let c3 = table.record_next_hop_with_path(tag, a3, p3, 2, 0, vec![derive_blinded_bgp_as_tag(&p3)], &trust, 1_035 + step * 10);
            assert!(!c2, "re-announcing equal-cost peer p2 must be idempotent");
            assert!(!c3, "re-announcing equal-cost peer p3 must be idempotent");
            assert_eq!(table.route_records_for(&tag, 1_040 + step * 10)[0].next_hop_peer_id, first_winner);
        }
    }

    #[tokio::test]
    async fn cloaked_pair_ctrl_rejects_wrong_or_expired_psk_and_preserves_egress_policy() {
        use super::super::LiveMeshEngine;
        use super::super::arq_io::open_whitened_wire_frame;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        let now_s = 1_750_000_000u64;
        let good_psk = [0x42u8; 32];
        let wrong_psk = [0x99u8; 32];
        let msg = PairControlMsg::PairChunk0Ack { handshake_id: 0xDEAD_BEEF_CAFE_0001 };
        let frame = encode_cloaked_pair_ctrl_bytes(&good_psk, &msg, now_s).expect("encode pair ctrl");
        let (tag, body) = open_whitened_wire_frame(&frame).expect("open whitened frame");
        assert_eq!(tag, WIRE_PAIR_CTRL);

        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x51u8; 64]).expect("keygen");
        let (engine, _rx) =
            LiveMeshEngine::bind("127.0.0.1:0", [0x51u8; 32], "hs-test.myc".into(), vk, sk).await.expect("bind ephemeral loopback engine");
        let mut st = engine.mesh_state.lock().await;
        st.standing_invite_psk = [0x11u8; 32];
        st.active_dial_psks.push_back(wrong_psk);
        assert!(decode_cloaked_pair_ctrl_bytes(&st, &body, now_s).is_none());

        st.insert_invite_psk(good_psk, now_s - 1);
        assert!(decode_cloaked_pair_ctrl_bytes(&st, &body, now_s).is_none());

        st.insert_invite_psk(good_psk, now_s + 60);
        let (matched_psk, decoded) = decode_cloaked_pair_ctrl_bytes(&st, &body, now_s).expect("decode valid invite psk");
        assert_eq!(matched_psk, good_psk);
        assert!(matches!(decoded, PairControlMsg::PairChunk0Ack { handshake_id: 0xDEAD_BEEF_CAFE_0001 }));

        let target_pid = [0x77u8; 32];
        let uid = st.queue_pending_peer_frame_with_egress_policy(target_pid, Arc::new(vec![1, 2, 3, 4]), true, true);
        let queued = st.pending_peer_frames.get(&target_pid).unwrap().front().unwrap();
        assert_eq!(queued.frame_uid, uid);
        assert!(queued.drop_on_disconnect);
        assert!(queued.proximity_only);
    }

    #[test]
    fn classify_inbound_pair_lease_mode_exhaustive_16_state_truth_table() {
        for mask in 0u8..16 {
            let already_standing = (mask & 1) != 0;
            let quarantine = (mask & 2) != 0;
            let matched_standing_psk = (mask & 4) != 0;
            let init_req_soft = (mask & 8) != 0;
            let got = classify_inbound_pair_lease_mode(already_standing, quarantine, matched_standing_psk, init_req_soft);
            let expected = !already_standing && ((quarantine && matched_standing_psk) || init_req_soft);
            assert_eq!(got, expected, "mismatch for mask={mask:04b}");
            if already_standing {
                assert!(!got, "existing standing endpoint must never downgrade to soft_bridge");
            }
        }
    }

    #[test]
    fn pair_key_bundles_cbor_roundtrip_with_display_name_and_empty_omission() {
        let resp_bundle = PairKeyBundle {
            req_nonce: vec![0x11; 16],
            peer_id: vec![0x22; 32],
            handle: "@alice.myc".into(),
            display_name: "Alice Responder".into(),
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            static_kem_ek: vec![0x33; 64],
            sig_vk: vec![0x44; 64],
            mac: vec![0x55; 32],
            resp_punch_addrs: vec!["198.51.100.1:42819".into()],
        };
        let mut resp_cbor = Vec::new();
        ciborium::into_writer(&resp_bundle, &mut resp_cbor).expect("encode PairKeyBundle");
        let resp_dec: PairKeyBundle = ciborium::from_reader(resp_cbor.as_slice()).expect("decode PairKeyBundle");
        assert_eq!(resp_dec.display_name, "Alice Responder");
        assert_eq!(resp_dec.handle, "@alice.myc");

        let init_bundle = PairInitKeyBundle {
            req_nonce: vec![0x11; 16],
            peer_id: vec![0x66; 32],
            handle: "@bob.myc".into(),
            display_name: "Bob Initiator".into(),
            static_kem_ek: vec![0x77; 64],
            sig_vk: vec![0x88; 64],
            mac: vec![0x99; 32],
            init_punch_addrs: Vec::new(),
            soft_bridge: true,
        };
        let mut init_cbor = Vec::new();
        ciborium::into_writer(&init_bundle, &mut init_cbor).expect("encode PairInitKeyBundle");
        let init_dec: PairInitKeyBundle = ciborium::from_reader(init_cbor.as_slice()).expect("decode PairInitKeyBundle");
        assert_eq!(init_dec.display_name, "Bob Initiator");
        assert!(init_dec.soft_bridge);
    }

    #[tokio::test]
    async fn ip_relayed_punch_addrs_exclude_ble_proximity_and_unscoped_ipv6_link_local() {
        use super::super::LiveMeshEngine;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        let pid = [0x61u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x61u8; 64]).expect("keygen");
        let (engine, _rx) =
            LiveMeshEngine::bind("127.0.0.1:0", pid, "ble-slirp.myc".into(), vk, sk).await.expect("bind");
        let _ble_id = engine.enable_local_ble_bearer().await;
        engine
            .set_external_local_ips(vec![
                "10.0.2.15".parse().unwrap(),
                "fe80::5054:ff:fe12:3456".parse().unwrap(),
                "fd4d:5943:424c:4500::99".parse().unwrap(),
            ])
            .await;

        // 1. set_external_local_ips strips unscoped fe80:: and BLE virtual prefix while keeping 10.0.2.15.
        {
            let st = engine.mesh_state.lock().await;
            assert_eq!(st.external_local_ips, vec!["10.0.2.15".parse::<IpAddr>().unwrap()]);
        }

        // 2. Pair tickets still advertise the BLE virtual address for direct L2 BLE pairing,
        //    while UDP hole-punch lists strictly exclude BLE virtual and unscoped fe80:: addresses!
        let local_raw = engine.local_addr();
        let (primary, extras) = ranked_candidate_endpoints_from_state(local_raw, pid, &engine.mesh_state).await;
        assert_eq!(primary.ip(), "10.0.2.15".parse::<IpAddr>().unwrap());
        assert!(
            extras.iter().any(|c| c.starts_with("[fd4d:5943:424c:4500:")),
            "LivePairTicket candidates must retain BLE virtual endpoint for offline L2 pairing"
        );

        let punch = collect_local_punch_strings_from_state(local_raw, pid, &engine.mesh_state).await;
        assert!(
            punch.iter().all(|p| !p.starts_with("[fd4d:5943:424c:4500:") && !p.starts_with("[fe80:")),
            "UDP punch strings must never include BLE virtual or unscoped fe80:: addresses: {punch:?}"
        );
        {
            let mut st = engine.mesh_state.lock().await;
            st.observed_reflexive_addrs.push_back(ble_virtual_socket_addr([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]));
            st.observed_reflexive_addrs.push_back("[fe80::1234]:42819".parse().unwrap());
            let resp_punch = collect_responder_punch_addrs_locked(&st, local_raw.port());
            assert!(
                resp_punch.iter().all(|p| !p.starts_with("[fd4d:5943:424c:4500:") && !p.starts_with("[fe80:")),
                "Responder punch strings must never include BLE virtual or unscoped fe80:: addresses: {resp_punch:?}"
            );
        }
    }

    #[tokio::test]
    async fn post_restart_inbound_handshake_within_4s_installs_after_prior_rx() {
        use super::super::LiveMeshEngine;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_wire::TransportSessionKeys;

        // Bob has lower PeerId (0x10 < 0x90) so Bob wins true simultaneous cross-dials,
        // but MUST accept Alice's rebooted re-handshake (< 4s) once the prior session had rx_packets > 0!
        let bob_pid = [0x10u8; 32];
        let alice_pid = [0x90u8; 32];
        let (bob_vk, bob_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x10u8; 64]).expect("bob sig");
        let (bob, _rx_b) =
            LiveMeshEngine::bind("127.0.0.1:0", bob_pid, "bob.myc".into(), bob_vk, bob_sk).await.expect("bind bob");
        let bob_ek = bob.identity.read().unwrap().static_kem_ek.clone();
        let bob_sig_vk = bob.identity.read().unwrap().sig_vk.clone();

        let (alice_vk, _alice_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x90u8; 64]).expect("alice sig");
        let (alice_ek, alice_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x91u8; 64]).expect("alice kem");
        let relay_addr: SocketAddr = "198.51.100.200:42819".parse().unwrap();
        let rctx = RelayedHopCtx {
            via_addr: relay_addr,
            reply_blinded_tag: derive_blinded_relay_target_tag(&alice_pid),
            local_ephem_return_token: [0x33u8; 16],
        };
        let old_session_id = 0x1111_2222_3333_4444u64;
        let old_keys = TransportSessionKeys {
            session_id: old_session_id,
            k_tx: [0xAA; 32],
            k_rx: [0xBB; 32],
            k_hp_tx: [0xCC; 32],
            k_hp_rx: [0xDD; 32],
        };
        let now_inst = Instant::now();
        {
            let mut st = bob.mesh_state.lock().await;
            st.gate.register_known_peer(alice_pid, alice_ek.clone());
            let mut prior_sess = PeerSession::new(
                alice_pid,
                "@alice.myc".into(),
                alice_vk.clone(),
                relay_addr,
                Some(relay_addr),
                rctx.reply_blinded_tag,
                [0x44u8; 16],
                false,
                true, // initiated_locally == true on Bob!
                false,
                old_keys,
                false,
                false,
                true,
                mycelium_bgp::AdjacencyTier::EphemeralDirect,
                now_inst,
            );
            prior_sess.rx_packets = 2;
            prior_sess.last_rx_instant = now_inst;
            st.insert_bounded_session(alice_pid, prior_sess);

            // Rebooted Alice sends PairInitKeyBundle AFTER prior_sess.last_rx_instant (< 4s!).
            let psk = st.standing_invite_psk;
            st.insert_bounded_pending_peer_meta(
                alice_pid,
                PendingPeerMeta {
                    handle: "@alice.myc".into(),
                    display_name: "Alice".into(),
                    static_kem_ek: alice_ek.clone(),
                    sig_vk: alice_vk.clone(),
                    invite_psk: psk,
                    matched_psk: psk,
                    punch_addrs: Vec::new(),
                    soft_bridge: true,
                    recorded_at: Instant::now(),
                },
            );
        }

        let now_s = 1_750_000_100u64;
        let hs = InitiatorHandshake::start(
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::NoiseIkPq,
            alice_pid,
            alice_ek,
            alice_dk,
            &bob_ek,
            Some(bob_sig_vk),
            now_s,
        )
        .expect("start rebooted alice hs");

        let mut st = bob.mesh_state.lock().await;
        let mut out = Vec::new();
        let _ = handle_wire_somatic_chunk(
            &mut st,
            false,
            relay_addr,
            &hs.build_chunk0_packet(),
            bob_pid,
            &bob_ek,
            now_s,
            Some(rctx),
            &mut out,
        );
        let mut completed = None;
        for sub in hs.subsequent_chunks() {
            let (comp, _) = handle_wire_somatic_chunk(
                &mut st,
                false,
                relay_addr,
                sub,
                bob_pid,
                &bob_ek,
                now_s,
                Some(rctx),
                &mut out,
            );
            if comp.is_some() {
                completed = comp;
            }
        }
        assert!(completed.is_some(), "Bob must install rebooted Alice's new session within < 4s");
        assert_ne!(
            st.sessions.get(&alice_pid).unwrap().keys.session_id,
            old_session_id,
            "Bob must replace dead pre-reboot session keys with rebooted Alice's new session keys"
        );
    }

    #[tokio::test]
    async fn unknown_handshake_id_and_unauthenticated_pair_probes_emit_zero_packets_and_zero_delta_potential() {
        use super::super::LiveMeshEngine;
        use super::super::arq_io::open_whitened_wire_frame;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        let resp_pid = [0x21u8; 32];
        let attacker_pid = [0xE1u8; 32];
        let revoked_pid = [0xE2u8; 32];
        let (resp_vk, resp_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x21u8; 64]).unwrap();
        let (resp, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            resp_pid,
            "zero-amp.myc".into(),
            resp_vk,
            resp_sk,
        )
        .await
        .unwrap();
        let resp_ek = resp.identity.read().unwrap().static_kem_ek.clone();
        let resp_sig_vk = resp.identity.read().unwrap().sig_vk.clone();
        let resp_port = resp.local_addr().port();

        let (att_vk, _att_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0xE1u8; 64]).unwrap();
        let (att_ek, att_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0xE3u8; 64]).unwrap();
        let (rev_vk, _rev_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0xE2u8; 64]).unwrap();
        let (rev_ek, rev_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0xE4u8; 64]).unwrap();

        let now_s = 1_760_000_500u64;
        let unknown_hs = InitiatorHandshake::start(
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::NoiseIkPq,
            attacker_pid,
            att_ek.clone(),
            att_dk,
            &resp_ek,
            Some(resp_sig_vk.clone()),
            now_s,
        )
        .unwrap();
        let revoked_hs = InitiatorHandshake::start(
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::NoiseIkPq,
            revoked_pid,
            rev_ek.clone(),
            rev_dk,
            &resp_ek,
            Some(resp_sig_vk.clone()),
            now_s,
        )
        .unwrap();

        let probe_src: SocketAddr = "203.0.113.99:54321".parse().unwrap();
        let relay_auth = resp.relay_auth.clone();
        let mut st = resp.mesh_state.lock().await;
        st.revoked_peers.insert(revoked_pid);
        st.gate.register_known_peer(revoked_pid, rev_ek.clone());
        let phi_before = st.transport_fsm.current_potential();
        let slots_before = st.transport_fsm.active_slot_count();
        let mut outbound: Vec<PermittedDatagram> = Vec::new();

        // 1. UnknownHandshakeId: delivering subsequent SomaticGate chunks (1..N) whose Chunk 0
        //    was never admitted MUST return `(None, false)`, emit 0 packets, and add 0 ΔΦ!
        for sub_chunk in unknown_hs.subsequent_chunks() {
            let (comp, ok) = handle_wire_somatic_chunk(
                &mut st,
                false,
                probe_src,
                sub_chunk,
                resp_pid,
                &resp_ek,
                now_s,
                None,
                &mut outbound,
            );
            assert!(comp.is_none());
            assert!(!ok);
            assert!(outbound.is_empty(), "UnknownHandshakeId chunk must emit 0 datagrams");
            assert_eq!(st.transport_fsm.current_potential(), phi_before);
        }

        // 2. Truncated, zero-length, and bit-corrupted Chunk 0 payloads MUST emit 0 packets and 0 ΔΦ!
        for bad_len in [0usize, 1, 16, 63, 139] {
            let bogus = vec![0xA5u8; bad_len];
            let (comp, ok) = handle_wire_somatic_chunk(
                &mut st,
                false,
                probe_src,
                &bogus,
                resp_pid,
                &resp_ek,
                now_s,
                None,
                &mut outbound,
            );
            assert!(comp.is_none() && !ok);
            assert!(outbound.is_empty());
            assert_eq!(st.transport_fsm.current_potential(), phi_before);
        }
        let mut corrupted_chunk0 = unknown_hs.build_chunk0_packet();
        let last_idx = corrupted_chunk0.len() - 1;
        corrupted_chunk0[last_idx] ^= 0xFF;
        let (comp_corrupt, ok_corrupt) = handle_wire_somatic_chunk(
            &mut st,
            false,
            probe_src,
            &corrupted_chunk0,
            resp_pid,
            &resp_ek,
            now_s,
            None,
            &mut outbound,
        );
        assert!(comp_corrupt.is_none() && !ok_corrupt);
        assert!(outbound.is_empty());
        assert_eq!(st.transport_fsm.current_potential(), phi_before);

        // 3. Cryptographically well-formed Chunk 0 and full flight from a REVOKED peer MUST emit
        //    0 packets, install 0 sessions, allocate 0 peer FSM slots, and add 0 ΔΦ!
        let rev_c0 = revoked_hs.build_chunk0_packet();
        let (comp_rev0, ok_rev0) = handle_wire_somatic_chunk(
            &mut st,
            false,
            probe_src,
            &rev_c0,
            resp_pid,
            &resp_ek,
            now_s,
            None,
            &mut outbound,
        );
        assert!(comp_rev0.is_none() && !ok_rev0);
        assert!(outbound.is_empty(), "revoked peer Chunk 0 must emit 0 datagrams");
        for sub in revoked_hs.subsequent_chunks() {
            let (comp_sub, ok_sub) = handle_wire_somatic_chunk(
                &mut st,
                false,
                probe_src,
                sub,
                resp_pid,
                &resp_ek,
                now_s,
                None,
                &mut outbound,
            );
            assert!(comp_sub.is_none() && !ok_sub);
            assert!(outbound.is_empty(), "revoked peer completion/chunk must emit 0 datagrams");
        }
        // Replaying Chunk 0 from a revoked peer (`WireError::HandshakeReplay`) must ALSO emit 0 packets!
        let (comp_rep, ok_rep) = handle_wire_somatic_chunk(
            &mut st,
            false,
            probe_src,
            &rev_c0,
            resp_pid,
            &resp_ek,
            now_s,
            None,
            &mut outbound,
        );
        assert!(comp_rep.is_none() && !ok_rep);
        assert!(outbound.is_empty());
        assert!(!st.sessions.contains_key(&revoked_pid));
        assert_eq!(st.transport_fsm.active_slot_count(), slots_before);
        assert_eq!(st.transport_fsm.current_potential(), phi_before);

        // 4. Unauthenticated / forged / self-pair / wrong-target / revoked `WIRE_PAIR_CTRL` frames
        //    and unsolicited acks/chunks for unknown waiters emit 0 packets and 0 ΔΦ!
        let standing_psk = st.standing_invite_psk;
        let wrong_psk = [0x77u8; 32];
        let req_nonce = [0x33u8; 16];

        // 4a. Wrong PSK cloak key -> fails `decode_cloaked_pair_ctrl_bytes`, emits 0 packets.
        let wrong_psk_req = PairControlMsg::PairKeyRequest {
            req_nonce: req_nonce.to_vec(),
            init_peer_id: attacker_pid.to_vec(),
            psk_mac: pair_req_mac(&wrong_psk, &req_nonce, &attacker_pid).to_vec(),
            target_peer_id: Some(resp_pid.to_vec()),
            init_punch_addrs: Vec::new(),
        };
        let (_, wrong_body) = open_whitened_wire_frame(
            &encode_cloaked_pair_ctrl_bytes(&wrong_psk, &wrong_psk_req, now_s).unwrap(),
        )
        .unwrap();
        assert!(!handle_wire_pair_ctrl(
            &mut st,
            &relay_auth,
            false,
            true,
            true,
            probe_src,
            &wrong_body,
            resp_pid,
            resp_port,
            "@zero-amp.myc",
            "Zero Amp",
            &resp_ek,
            &resp_sig_vk,
            now_s,
            None,
            &mut outbound,
        ));
        assert!(outbound.is_empty());
        assert_eq!(st.transport_fsm.current_potential(), phi_before);

        // 4b. Matching standing PSK cloak, but forged `psk_mac`, self-pair (`init == local`),
        //     wrong `target_peer_id`, revoked `init_peer_id`, or unknown `PairChunk0Ack`/`PairInitKeyAck`!
        let rejected_pair_msgs = vec![
            PairControlMsg::PairKeyRequest {
                req_nonce: req_nonce.to_vec(),
                init_peer_id: attacker_pid.to_vec(),
                psk_mac: vec![0x00; 32], // forged MAC
                target_peer_id: Some(resp_pid.to_vec()),
                init_punch_addrs: Vec::new(),
            },
            PairControlMsg::PairKeyRequest {
                req_nonce: req_nonce.to_vec(),
                init_peer_id: resp_pid.to_vec(), // self-pair reflection attempt
                psk_mac: pair_req_mac(&standing_psk, &req_nonce, &resp_pid).to_vec(),
                target_peer_id: Some(resp_pid.to_vec()),
                init_punch_addrs: Vec::new(),
            },
            PairControlMsg::PairKeyRequest {
                req_nonce: req_nonce.to_vec(),
                init_peer_id: attacker_pid.to_vec(),
                psk_mac: pair_req_mac(&standing_psk, &req_nonce, &attacker_pid).to_vec(),
                target_peer_id: Some([0x99u8; 32].to_vec()), // wrong target_peer_id
                init_punch_addrs: Vec::new(),
            },
            PairControlMsg::PairKeyRequest {
                req_nonce: req_nonce.to_vec(),
                init_peer_id: revoked_pid.to_vec(), // revoked peer
                psk_mac: pair_req_mac(&standing_psk, &req_nonce, &revoked_pid).to_vec(),
                target_peer_id: Some(resp_pid.to_vec()),
                init_punch_addrs: Vec::new(),
            },
            PairControlMsg::PairInitKeyAck {
                req_nonce: [0xFE; 16].to_vec(),
            },
            PairControlMsg::PairChunk0Ack {
                handshake_id: 0xCAFE_BABE_9999_0001,
            },
        ];
        for msg in &rejected_pair_msgs {
            let (_, body) = open_whitened_wire_frame(
                &encode_cloaked_pair_ctrl_bytes(&standing_psk, msg, now_s).unwrap(),
            )
            .unwrap();
            let _ = handle_wire_pair_ctrl(
                &mut st,
                &relay_auth,
                false,
                true,
                true,
                probe_src,
                &body,
                resp_pid,
                resp_port,
                "@zero-amp.myc",
                "Zero Amp",
                &resp_ek,
                &resp_sig_vk,
                now_s,
                None,
                &mut outbound,
            );
            assert!(outbound.is_empty(), "rejected/unknown PairControlMsg {msg:?} must emit 0 packets");
            assert_eq!(st.transport_fsm.current_potential(), phi_before);
        }

        // 5. Forged `PairInitKeyBundle` (bad MAC or revoked peer) and unknown `CookieChallenge` emit 0 packets!
        let bad_init_bundle = PairInitKeyBundle {
            req_nonce: req_nonce.to_vec(),
            peer_id: attacker_pid.to_vec(),
            handle: "@att.myc".into(),
            display_name: "Attacker".into(),
            static_kem_ek: att_ek,
            sig_vk: att_vk,
            mac: vec![0xFF; 32],
            init_punch_addrs: Vec::new(),
            soft_bridge: false,
        };
        let mut bad_init_cbor = Vec::new();
        ciborium::into_writer(&bad_init_bundle, &mut bad_init_cbor).unwrap();
        let bad_init_msg = PairControlMsg::PairInitKeyChunk {
            req_nonce: req_nonce.to_vec(),
            chunk_idx: 0,
            total_chunks: 4,
            data: bad_init_cbor[..bad_init_cbor.len().min(512)].to_vec(),
        };
        let (_, bad_init_body) = open_whitened_wire_frame(
            &encode_cloaked_pair_ctrl_bytes(&standing_psk, &bad_init_msg, now_s).unwrap(),
        )
        .unwrap();
        let _ = handle_wire_pair_ctrl(
            &mut st,
            &relay_auth,
            false,
            true,
            true,
            probe_src,
            &bad_init_body,
            resp_pid,
            resp_port,
            "@zero-amp.myc",
            "Zero Amp",
            &resp_ek,
            &resp_sig_vk,
            now_s,
            None,
            &mut outbound,
        );
        assert!(outbound.is_empty());
        assert!(!handle_wire_cookie_challenge(&mut st, &[0x42; 80], None));
        assert_eq!(st.transport_fsm.current_potential(), phi_before);
        let _ = rev_vk;
    }

    #[tokio::test]
    async fn stateless_cookie_challenge_stays_within_96b_wire_budget_sublinear_ratio_and_suppresses_relayed() {
        use super::super::LiveMeshEngine;
        use super::super::arq_io::open_whitened_wire_frame;
        use crate::verified_transport_fsm::{
            COOKIE_CHALLENGE_MAX_WIRE_BYTES, COOKIE_SUBLINEAR_REF_INPUT_BYTES,
            FRAME_CLASS_COOKIE_CHALLENGE, MIN_COOKIE_PREGATE_INPUT_BYTES,
        };
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        // 1. Direct FSM contract verification on `step_stateless_cookie_pre_gate_rx`:
        let mut fsm = VerifiedTransportMachine::new(3, 1_000, MIN_NAT_LEASE_HORIZON_MS);
        let _ = fsm.step_upsert_peer_slot([0x11; 32], PEER_ROLE_SOCIAL, false);
        let baseline_phi = fsm.current_potential();
        assert_eq!(COOKIE_CHALLENGE_MAX_WIRE_BYTES, 96);

        // Short datagrams (< 140 B) and ANY relayed datagram MUST return `None` with 0 ΔΦ!
        for short_len in [0usize, 64, 139] {
            assert!(fsm.step_stateless_cookie_pre_gate_rx(short_len, false).is_none());
            assert_eq!(fsm.current_potential(), baseline_phi);
        }
        for relayed_len in [MIN_COOKIE_PREGATE_INPUT_BYTES, COOKIE_SUBLINEAR_REF_INPUT_BYTES, 1_372] {
            assert!(
                fsm.step_stateless_cookie_pre_gate_rx(relayed_len, true).is_none(),
                "relayed Chunk 0 must NEVER emit a stateless cookie challenge back toward a relay"
            );
            assert_eq!(fsm.current_potential(), baseline_phi);
        }

        // Direct unauthenticated Chunk 0 (`>= 1,200 B`) mints a single `<= 96 B` permit (`< 0.1x` input)
        // bound to `current_binding_gen` with `0 ΔΦ`!
        let permit = fsm
            .step_stateless_cookie_pre_gate_rx(COOKIE_SUBLINEAR_REF_INPUT_BYTES, false)
            .expect("mint cookie challenge permit on direct >= 140 B input");
        assert_eq!(fsm.current_potential(), baseline_phi, "cookie pre-gate must add 0 Lyapunov energy");
        assert_eq!(permit.max_wire_bytes(), COOKIE_CHALLENGE_MAX_WIRE_BYTES);
        assert_eq!(permit.binding_gen(), 3);
        assert_eq!(permit.frame_class(), FRAME_CLASS_COOKIE_CHALLENGE);
        assert!(10 * usize::from(permit.max_wire_bytes()) < COOKIE_SUBLINEAR_REF_INPUT_BYTES);

        // 2. End-to-end wire encoding + `handle_wire_cookie_challenge` verification:
        //    Actual whitened `WIRE_COOKIE_CHALLENGE` packet fits inside the 96-byte linear permit
        //    (`consume_for_send(wire.len(), 3) == true`) AND wakes the matching `chunk0_waiters` slot!
        let resp_pid = [0x31u8; 32];
        let (resp_vk, resp_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x31u8; 64]).unwrap();
        let (resp, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            resp_pid,
            "cookie-gate.myc".into(),
            resp_vk,
            resp_sk,
        )
        .await
        .unwrap();
        let resp_ek = resp.identity.read().unwrap().static_kem_ek.clone();
        let resp_sig_vk = resp.identity.read().unwrap().sig_vk.clone();

        let (init_ek, init_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x32u8; 64]).unwrap();
        let now_s = 1_760_010_000u64;
        let init_hs = InitiatorHandshake::start(
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::NoiseIkPq,
            [0x32u8; 32],
            init_ek,
            init_dk,
            &resp_ek,
            Some(resp_sig_vk),
            now_s,
        )
        .unwrap();
        let chunk0_pkt = init_hs.build_chunk0_packet();
        assert!(
            chunk0_pkt.len() >= MIN_COOKIE_PREGATE_INPUT_BYTES,
            "SomaticGate PQ Chunk 0 ({} B) must exceed {} B cookie pre-gate floor",
            chunk0_pkt.len(),
            MIN_COOKIE_PREGATE_INPUT_BYTES
        );

        let hs_id = init_hs.handshake_id();
        let raw_challenge = CookieChallenge64B {
            handshake_id: hs_id,
            c_load: 19,
            somatic_cookie: [0xC5; 32],
        };
        let sealed_cookie = raw_challenge.seal_cookie_reply(&resp_ek, &[]).expect("seal 64B cookie reply");
        let whitened_cookie_wire =
            seal_whitened_cookie_challenge(&sealed_cookie).expect("seal whitened WIRE_COOKIE_CHALLENGE");
        assert!(
            whitened_cookie_wire.len() <= usize::from(COOKIE_CHALLENGE_MAX_WIRE_BYTES),
            "whitened WIRE_COOKIE_CHALLENGE ({} B) exceeded 96 B budget!",
            whitened_cookie_wire.len()
        );
        assert!(
            10 * whitened_cookie_wire.len() < chunk0_pkt.len(),
            "CookieChallenge wire len {} B must be < 0.1x of Chunk 0 len {} B",
            whitened_cookie_wire.len(),
            chunk0_pkt.len()
        );
        assert!(
            permit.consume_for_send(whitened_cookie_wire.len(), 3),
            "96B linear VerifiedEmitPermit must authorize actual whitened CookieChallenge datagram"
        );

        let (_, inner_cookie_body) = open_whitened_wire_frame(&whitened_cookie_wire).expect("open whitened cookie");
        let (tx_c0, rx_c0) = oneshot::channel();
        {
            let mut st = resp.mesh_state.lock().await;
            st.chunk0_waiters.insert(hs_id, (alloc_waiter_gen(), tx_c0, resp_ek.clone()));
            assert!(handle_wire_cookie_challenge(&mut st, &inner_cookie_body, None));
            assert!(!st.chunk0_waiters.contains_key(&hs_id));
        }
        let (outcome, rel_route) = rx_c0.await.expect("receive Chunk0Outcome::Challenge");
        assert!(rel_route.is_none());
        match outcome {
            Chunk0Outcome::Challenge(got) => assert_eq!(got, raw_challenge),
            Chunk0Outcome::Ack => panic!("expected Chunk0Outcome::Challenge"),
        }
    }

    #[tokio::test]
    async fn offline_wake_dial_exponential_backoff_dead_session_bounce_and_aged_frame_quiescence() {
        use super::super::LiveMeshEngine;
        use super::super::relay_bgp::prune_expired_disconnected_pending_frames_locked;
        use crate::verified_kernels::ARQ_MAX_AGE_SECS;
        use crate::verified_transport_fsm::{
            WAKE_DIAL_BASE_COOLDOWN_SECS, WAKE_DIAL_MAX_ATTEMPTS, WAKE_DIAL_MAX_COOLDOWN_SECS,
        };
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_wire::TransportSessionKeys;

        // 1. Exact exponential backoff schedule: 0 -> 15 -> 30 -> 60 -> 120 -> 120 ...
        assert_eq!(MeshEngineState::wake_dial_backoff_duration(0), Duration::ZERO);
        assert_eq!(
            MeshEngineState::wake_dial_backoff_duration(1),
            Duration::from_secs(WAKE_DIAL_BASE_COOLDOWN_SECS)
        );
        assert_eq!(MeshEngineState::wake_dial_backoff_duration(2), Duration::from_secs(30));
        assert_eq!(MeshEngineState::wake_dial_backoff_duration(3), Duration::from_secs(60));
        for f in 4..=16u32 {
            assert_eq!(
                MeshEngineState::wake_dial_backoff_duration(f),
                Duration::from_secs(WAKE_DIAL_MAX_COOLDOWN_SECS)
            );
        }

        let local_pid = [0x41u8; 32];
        let offline_pid = [0x42u8; 32];
        let aged_pid = [0x43u8; 32];
        let bounce_pid = [0x44u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x41u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            local_pid,
            "wake-backoff.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();

        let mut st = engine.mesh_state.lock().await;
        let t0 = Instant::now();

        // 2. Queue an application frame (`drop_on_disconnect = false`) for `offline_pid` and walk
        //    through all `WAKE_DIAL_MAX_ATTEMPTS` (8) consecutive dial failures:
        //    - During each cooldown window `[now, now + delay)`, `is_wake_dial_backed_off == true` and `should_dial == false`.
        //    - At `now + delay`, `should_dial == true` until `failures == WAKE_DIAL_MAX_ATTEMPTS` (`8`).
        //    - Once `failures == 8`, the peer enters permanent wake-dial quiescence (`should_dial == false` even 1 hour later!).
        let _ = st.queue_pending_peer_frame_with_policy(offline_pid, Arc::new(vec![0xAB; 64]), false);
        let (exp0, dial0, next0) = st.evaluate_offline_wake_dial(offline_pid, t0, false);
        assert!(!exp0 && dial0 && next0 == 1);
        // If a dial is already in flight (`dial_inflight == true`), never spawn a duplicate concurrent dial!
        let (_, dial_inflight, _) = st.evaluate_offline_wake_dial(offline_pid, t0, true);
        assert!(!dial_inflight);

        let mut sim_now = t0;
        for attempt in 1..=WAKE_DIAL_MAX_ATTEMPTS {
            let delay = st.record_wake_dial_failure(offline_pid, sim_now);
            let expected_delay = MeshEngineState::wake_dial_backoff_duration(attempt);
            assert_eq!(delay, expected_delay);
            assert!(st.is_wake_dial_backed_off(&offline_pid, sim_now + Duration::from_secs(1)));
            let (_, dial_early, _) =
                st.evaluate_offline_wake_dial(offline_pid, sim_now + Duration::from_secs(1), false);
            assert!(!dial_early, "must not re-dial before exponential cooldown expires on attempt {attempt}");

            sim_now += delay;
            if let Some(q) = st.pending_peer_frames.get_mut(&offline_pid)
                && let Some(front) = q.front_mut()
            {
                front.queued_at = sim_now;
            }
            let (exp_after, dial_after, next_att) =
                st.evaluate_offline_wake_dial(offline_pid, sim_now, false);
            assert!(!exp_after);
            if attempt < WAKE_DIAL_MAX_ATTEMPTS {
                assert!(dial_after, "cooldown elapsed at attempt {attempt} (< 8) must allow next retry");
                assert_eq!(next_att, attempt + 1);
            } else {
                assert!(
                    !dial_after,
                    "after WAKE_DIAL_MAX_ATTEMPTS ({WAKE_DIAL_MAX_ATTEMPTS}) failures, peer must stay quiescent"
                );
                assert!(st.is_wake_dial_backed_off(&offline_pid, sim_now + Duration::from_secs(3_600)));
            }
        }

        // Authentic session establishment (`insert_bounded_session`) or `clear_wake_dial_backoff` resets backoff!
        st.clear_wake_dial_backoff(&offline_pid);
        assert!(!st.is_wake_dial_backed_off(&offline_pid, sim_now));

        // 3. Aged offline frames (`age_secs >= ARQ_MAX_AGE_SECS = 120s`) MUST expire (`expire_pending == true`,
        //    `should_dial == false`) and be pruned cleanly without emitting any wake dial!
        let _ = st.queue_pending_peer_frame_with_policy(aged_pid, Arc::new(vec![0xCD; 64]), false);
        let after_max_age = sim_now + Duration::from_secs(ARQ_MAX_AGE_SECS + 1);
        let (exp_aged, dial_aged, _) = st.evaluate_offline_wake_dial(aged_pid, after_max_age, false);
        assert!(exp_aged && !dial_aged, "aged offline queue must expire without triggering wake dial");
        let pruned = prune_expired_disconnected_pending_frames_locked(&mut st, after_max_age);
        assert!(pruned >= 2);
        assert!(!st.pending_peer_frames.contains_key(&aged_pid));

        // 4. Dead-session bounce handling:
        //    - When `disconnect_peer_session_immediate` tears down a bounced dead session, it records
        //      `last_dead_session_bounce`, drains the peer's autonomous FSM retry/probe budgets (`ΔΦ <= 0`),
        //      and clears stale `drop_on_disconnect` frames.
        //    - If a new app frame queues for a disconnected peer and dials fail, backoff persists across
        //      queue updates until an authentic session or beacon arrives!
        let bounce_sess = PeerSession::new(
            bounce_pid,
            "@bounce.myc".into(),
            Vec::new(),
            "198.51.100.77:42819".parse().unwrap(),
            None,
            [0x11; 32],
            [0x22; 16],
            false,
            true,
            false,
            TransportSessionKeys {
                session_id: 0x7788,
                k_tx: [1; 32],
                k_rx: [2; 32],
                k_hp_tx: [3; 32],
                k_hp_rx: [4; 32],
            },
            false,
            false,
            false,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            t0,
        );
        st.insert_bounded_session(bounce_pid, bounce_sess);
        let phi_with_live_sess = st.transport_fsm.current_potential();
        assert!(st.disconnect_peer_session_immediate(bounce_pid));
        assert!(st.last_dead_session_bounce.contains_key(&bounce_pid));
        assert!(
            st.transport_fsm.current_potential() <= phi_with_live_sess,
            "dead-session bounce teardown must never increase Lyapunov potential"
        );

        let base_bounce = Instant::now();
        let _ = st.queue_pending_peer_frame_with_policy(bounce_pid, Arc::new(vec![0xEF; 48]), false);
        let d1 = st.record_wake_dial_failure(bounce_pid, base_bounce);
        assert_eq!(d1, Duration::from_secs(15));
        // Queuing another pending frame while backed off MUST preserve the existing backoff window!
        let _ = st.queue_pending_peer_frame_with_policy(bounce_pid, Arc::new(vec![0xFE; 48]), false);
        assert!(st.is_wake_dial_backed_off(&bounce_pid, base_bounce + Duration::from_secs(5)));
        let (_, should_dial_during_bounce_cd, _) =
            st.evaluate_offline_wake_dial(bounce_pid, base_bounce + Duration::from_secs(5), false);
        assert!(!should_dial_during_bounce_cd);
    }

    #[tokio::test]
    async fn verified_direct_promotion_grant_excludes_all_relay_roles_relayed_rx_and_stale_binding_generations() {
        use super::super::LiveMeshEngine;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_wire::TransportSessionKeys;

        // 1. Direct linear witness algebra tests:
        //    - `VerifiedCryptoProof::try_mint` fails closed on `!tag_valid` or `expected_peer != verified_peer`.
        //    - `VerifiedDirectPongWitness::try_mint` fails closed on `PEER_ROLE_RELAY_INFRA`, `is_relayed_rx == true`, or `binding_gen == 0`.
        let peer_a = [0x51u8; 32];
        let peer_b = [0x52u8; 32];
        let nonce = [0xA7u8; 16];
        assert!(VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, false).is_none());
        assert!(VerifiedCryptoProof::try_mint(peer_a, peer_b, nonce, true).is_none());

        let p_relay = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        assert!(
            VerifiedDirectPongWitness::try_mint(p_relay, PEER_ROLE_RELAY_INFRA, false, 1).is_none(),
            "PEER_ROLE_RELAY_INFRA must never mint a VerifiedDirectPongWitness"
        );
        let p_relayed_rx = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        assert!(
            VerifiedDirectPongWitness::try_mint(p_relayed_rx, PEER_ROLE_SOCIAL, true, 1).is_none(),
            "relayed Pong RX must never mint a VerifiedDirectPongWitness"
        );
        let p_zero_gen = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        assert!(VerifiedDirectPongWitness::try_mint(p_zero_gen, PEER_ROLE_SOCIAL, false, 0).is_none());

        // Stale `binding_gen` witness minted before `step_network_handover` MUST be rejected by `step_promote_verified_direct`!
        let mut fsm = VerifiedTransportMachine::new(1, 0, MIN_NAT_LEASE_HORIZON_MS);
        assert!(
            fsm.step_upsert_peer_slot(peer_a, PEER_ROLE_SOCIAL, false)
                < crate::verified_transport_fsm::MAX_ACTIVE_SESSIONS
        );
        assert!(fsm.step_arm_direct_probe_nonce(&peer_a, nonce));
        let p_gen1 = VerifiedCryptoProof::try_mint(peer_a, peer_a, nonce, true).unwrap();
        let w_gen1 = VerifiedDirectPongWitness::try_mint(p_gen1, PEER_ROLE_SOCIAL, false, 1).unwrap();
        assert_eq!(fsm.step_network_handover(2, 50), 2);
        assert!(fsm.step_arm_direct_probe_nonce(&peer_a, nonce));
        assert!(
            fsm.step_promote_verified_direct(&peer_a, w_gen1).is_none(),
            "witness from pre-handover binding_gen=1 must fail closed after handover to binding_gen=2"
        );

        // 2. Full `MeshEngineState::promote_session_verified_direct_with_witness` integration check:
        let local_pid = [0x61u8; 32];
        let social_pid = [0x62u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x61u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            local_pid,
            "direct-witness.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();

        let session_relay_addr: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let bootstrap_relay_addr: SocketAddr = "198.51.100.11:42819".parse().unwrap();
        let peer_rvz_relay_addr: SocketAddr = "198.51.100.12:42819".parse().unwrap();
        let clean_direct_addr: SocketAddr = "203.0.113.44:51820".parse().unwrap();

        let mut st = engine.mesh_state.lock().await;
        st.set_bootstrap_bridges_bounded(
            vec![bootstrap_relay_addr.to_string()],
            vec![bootstrap_relay_addr],
        );
        st.upsert_peer_rendezvous_addrs(social_pid, vec![peer_rvz_relay_addr]);

        let sess = PeerSession::new(
            social_pid,
            "@social.myc".into(),
            Vec::new(),
            session_relay_addr,
            Some(session_relay_addr),
            derive_blinded_relay_target_tag(&social_pid),
            [0x33; 16],
            false,
            true,
            false,
            TransportSessionKeys {
                session_id: 0x9911,
                k_tx: [1; 32],
                k_rx: [2; 32],
                k_hp_tx: [3; 32],
                k_hp_rx: [4; 32],
            },
            false,
            false,
            true,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            Instant::now(),
        );
        st.insert_bounded_session(social_pid, sess);
        assert!(!st.sessions[&social_pid].is_direct_verified());

        // Every relay address (`session_relay_addr`, `bootstrap_relay_addr`, `peer_rvz_relay_addr`),
        // relayed RX (`is_relayed_rx = true`), wrong nonce, or invalid crypto tag MUST fail closed!
        for relay_cand in [session_relay_addr, bootstrap_relay_addr, peer_rvz_relay_addr] {
            assert!(
                !st.promote_session_verified_direct_with_witness(
                    social_pid, nonce, nonce, relay_cand, false, true,
                ),
                "relay endpoint {relay_cand} must never promote to VerifiedDirect"
            );
            assert!(!st.sessions[&social_pid].is_direct_verified());
        }
        assert!(!st.promote_session_verified_direct_with_witness(
            social_pid,
            nonce,
            nonce,
            clean_direct_addr,
            true, // relayed RX!
            true,
        ));
        assert!(!st.promote_session_verified_direct_with_witness(
            social_pid,
            nonce,
            [0xBB; 16], // wrong rx_nonce!
            clean_direct_addr,
            false,
            true,
        ));
        assert!(!st.promote_session_verified_direct_with_witness(
            social_pid,
            nonce,
            nonce,
            clean_direct_addr,
            false,
            false, // invalid crypto tag!
        ));
        assert!(!st.sessions[&social_pid].is_direct_verified());

        // Authentic direct UDP Pong from `clean_direct_addr` succeeds and promotes the session!
        assert!(st.promote_session_verified_direct_with_witness(
            social_pid,
            nonce,
            nonce,
            clean_direct_addr,
            false,
            true,
        ));
        assert!(st.sessions[&social_pid].is_direct_verified());
    }

    #[test]
    fn bgp_next_hop_table_quantized_5tuple_strict_weak_order_flap_damping_and_bad_trust_filtering() {
        // 1. Algebraic strict weak order checks (irreflexivity, asymmetry, transitivity) across a
        //    representative grid of `TransportBgpRouteRank` 5-tuples!
        let sample_ranks = [
            TransportBgpRouteRank {
                local_pref: LOCAL_PREF_DIRECT_WAN_UDP,
                as_hops: 1,
                med_rtt_ms: 16,
                flap_penalty: 0,
                tie_key: 10,
            },
            TransportBgpRouteRank {
                local_pref: LOCAL_PREF_DIRECT_WAN_UDP,
                as_hops: 1,
                med_rtt_ms: 16,
                flap_penalty: 0,
                tie_key: 20,
            },
            TransportBgpRouteRank {
                local_pref: LOCAL_PREF_DIRECT_WAN_UDP,
                as_hops: 1,
                med_rtt_ms: 16,
                flap_penalty: 500,
                tie_key: 1,
            },
            TransportBgpRouteRank {
                local_pref: LOCAL_PREF_DIRECT_WAN_UDP,
                as_hops: 1,
                med_rtt_ms: 32,
                flap_penalty: 0,
                tie_key: 1,
            },
            TransportBgpRouteRank {
                local_pref: LOCAL_PREF_DIRECT_WAN_UDP,
                as_hops: 2,
                med_rtt_ms: 0,
                flap_penalty: 0,
                tie_key: 1,
            },
            TransportBgpRouteRank {
                local_pref: LOCAL_PREF_PEER_DERP,
                as_hops: 1,
                med_rtt_ms: 0,
                flap_penalty: 0,
                tie_key: 1,
            },
        ];
        for (i, &ra) in sample_ranks.iter().enumerate() {
            assert!(
                !transport_bgp_route_strictly_better(ra, ra),
                "strict weak order must be irreflexive at index {i}"
            );
            for (j, &rb) in sample_ranks.iter().enumerate() {
                if i < j {
                    assert!(
                        transport_bgp_route_strictly_better(ra, rb),
                        "expected rank[{i}] < rank[{j}]"
                    );
                    assert!(
                        !transport_bgp_route_strictly_better(rb, ra),
                        "strict weak order must be asymmetric for ({i}, {j})"
                    );
                }
                for &rc in &sample_ranks {
                    if transport_bgp_route_strictly_better(ra, rb)
                        && transport_bgp_route_strictly_better(rb, rc)
                    {
                        assert!(
                            transport_bgp_route_strictly_better(ra, rc),
                            "strict weak order must be transitive"
                        );
                    }
                }
            }
        }

        // 2. 16ms MED RTT quantization prevents micro-jitter route flapping (`17..=31 ms` all quantize to `16 ms`),
        //    `holds_relay_cap` beats non-relay peers (`LOCAL_PREF_DIRECT_WAN_UDP > LOCAL_PREF_PEER_DERP`),
        //    `is_bad` / `revoked_peers` are immediately excluded, and repeated withdrawals trigger `FlapDamper` suppression!
        let local_pid = [0x01u8; 32];
        let p_cap = [0x02u8; 32];
        let p_nocap = [0x03u8; 32];
        let p_bad = [0x04u8; 32];
        let tag = [0xABu8; 32];
        let a_cap: SocketAddr = "198.51.100.2:42819".parse().unwrap();
        let a_nocap: SocketAddr = "198.51.100.3:42819".parse().unwrap();
        let a_bad: SocketAddr = "198.51.100.4:42819".parse().unwrap();

        let mut trust = HashMap::new();
        trust.insert(
            p_cap,
            PeerTrustEntry {
                holds_relay_cap: true,
                is_bad: false,
                transit_weight_q32: 0,
            },
        );
        trust.insert(
            p_nocap,
            PeerTrustEntry {
                holds_relay_cap: false,
                is_bad: false,
                transit_weight_q32: 0,
            },
        );
        trust.insert(
            p_bad,
            PeerTrustEntry {
                holds_relay_cap: true,
                is_bad: true,
                transit_weight_q32: u32::MAX,
            },
        );

        let mut table = BgpNextHopTable::new(local_pid);
        // `is_bad == true` peer is rejected fail-closed!
        assert!(!table.record_next_hop(tag, a_bad, p_bad, 1, 5, &trust, 1_000));
        assert!(table.route_records_for(&tag, 1_000).is_empty());

        // `p_cap` (with 48ms RTT, 2 hops) beats `p_nocap` (with 16ms RTT, 1 hop) due to higher `local_pref`!
        let _ = table.record_next_hop(tag, a_nocap, p_nocap, 1, 16, &trust, 1_000);
        let _ = table.record_next_hop(tag, a_cap, p_cap, 2, 48, &trust, 1_010);
        let empty_rev = HashSet::new();
        assert_eq!(table.top_next_hop_addrs(&tag, &empty_rev, &trust, 1_020)[0], a_cap);

        // Micro-jitter within the same 16ms bucket (`48ms -> 63ms`, both `(rtt / 16) * 16 == 48ms`) does not change best route!
        assert!(!table.record_next_hop(tag, a_cap, p_cap, 2, 63, &trust, 1_030));
        assert_eq!(table.route_records_for(&tag, 1_030)[0].med_rtt_ms, 48);

        // Revoking `p_cap` immediately hides `a_cap` from `top_next_hop_addrs` and `all_active_route_records`,
        // failing over cleanly to `a_nocap`!
        let mut rev = HashSet::new();
        rev.insert(p_cap);
        assert_eq!(table.top_next_hop_addrs(&tag, &rev, &trust, 1_040), vec![a_nocap]);
        assert_eq!(table.all_active_route_records(&rev, &trust, 1_040)[0].1.next_hop_addr, a_nocap);

        // Repeatedly flapping `p_cap` (`remove_next_hop_peer` + `record_next_hop`) accumulates `FlapDamper` penalty
        // until `p_cap` is damped/suppressed, allowing stable `a_nocap` to carry traffic without oscillation!
        let mut t_ms = 2_000u64;
        for _ in 0..12 {
            table.remove_next_hop_peer(&p_cap, t_ms);
            t_ms += 50;
            let _ = table.record_next_hop(tag, a_cap, p_cap, 2, 48, &trust, t_ms);
            t_ms += 50;
        }
        let damper = table.damper_for(&tag, &p_cap, t_ms).expect("flap damper recorded");
        assert!(damper.combined_penalty() > 0);
        if damper.is_suppressed() {
            assert_eq!(
                table.top_next_hop_addrs(&tag, &empty_rev, &trust, t_ms),
                vec![a_nocap],
                "suppressed flapping route must be excluded from active next-hop selection"
            );
        }
    }

    #[tokio::test]
    async fn peer_witness_in_other_friend_rendezvous_does_not_poison_direct_promotion_while_own_relays_fail_closed() {
        use super::super::LiveMeshEngine;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_wire::TransportSessionKeys;

        let carol_pid = [0x73u8; 32];
        let alice_pid = [0x71u8; 32];
        let dave_pid = [0x74u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x73u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            carol_pid,
            "carol-clique.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();

        let dave_direct_addr: SocketAddr = "127.10.10.4:34209".parse().unwrap();
        let dave_own_rvz_addr: SocketAddr = "198.51.100.44:42819".parse().unwrap();
        let boot_relay_addr: SocketAddr = "198.51.100.1:42819".parse().unwrap();

        let mut st = engine.mesh_state.lock().await;
        st.set_bootstrap_bridges_bounded(
            vec![boot_relay_addr.to_string()],
            vec![boot_relay_addr],
        );
        // Alice advertises Dave's direct LAN endpoint as one of Alice's active Kirchhoff witnesses.
        st.upsert_peer_rendezvous_addrs(alice_pid, vec![dave_direct_addr]);
        // Dave advertises `dave_own_rvz_addr` as Dave's own rendezvous bridge.
        st.upsert_peer_rendezvous_addrs(dave_pid, vec![dave_own_rvz_addr]);

        assert!(
            !st.is_dedicated_or_target_relay(&dave_pid, &[], &dave_direct_addr),
            "Dave appearing as Alice's in-mesh witness must not classify Dave's own endpoint as a relay for Dave"
        );
        assert!(
            st.is_dedicated_or_target_relay(&dave_pid, &[], &dave_own_rvz_addr),
            "Dave's own rendezvous bridge must remain classified as a relay for Dave"
        );
        assert!(
            st.is_dedicated_or_target_relay(&dave_pid, &[], &boot_relay_addr),
            "bootstrap bridge must remain classified as a relay for all peers"
        );

        let dave_sess = PeerSession::new(
            dave_pid,
            "@dave.myc".into(),
            Vec::new(),
            dave_direct_addr,
            None,
            derive_blinded_relay_target_tag(&dave_pid),
            [0x44; 16],
            true,
            true,
            true,
            TransportSessionKeys {
                session_id: 0x7401,
                k_tx: [5; 32],
                k_rx: [6; 32],
                k_hp_tx: [7; 32],
                k_hp_rx: [8; 32],
            },
            false,
            true,
            false,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            Instant::now(),
        );
        st.insert_bounded_session(dave_pid, dave_sess);
        assert_eq!(st.addr_to_peer.get(&dave_direct_addr), Some(&dave_pid));

        let nonce = [0xA7u8; 16];
        assert!(
            !st.promote_session_verified_direct_with_witness(
                dave_pid,
                nonce,
                nonce,
                dave_own_rvz_addr,
                false,
                true,
            ),
            "Dave's own rendezvous bridge must fail closed on VerifiedDirect promotion"
        );
        assert!(
            st.promote_session_verified_direct_with_witness(
                dave_pid,
                nonce,
                nonce,
                dave_direct_addr,
                false,
                true,
            ),
            "Dave's authentic direct LAN endpoint must promote to VerifiedDirect despite being Alice's witness"
        );
        assert!(st.sessions[&dave_pid].is_direct_verified());
    }
}
