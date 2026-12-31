// SPDX-License-Identifier: AGPL-3.0-or-later
//! S/Kademlia DHT overlay, multi-slot Home Relay rendezvous (`MAX_RENDEZVOUS_SLOTS_PER_TAG = 4`),
//! metadata-blinded social relay forwarding, valley-free multi-hop BGP next-hop & spine selection,
//! Kirchhoff blind witness election & dual-plane conductance, ARQ scheduler, and inbound
//! `WIRE_DISCOVERY` / `WIRE_SOCIAL_RELAY` / `WIRE_DHT_RPC` handlers.
//!
//! Imports ONLY from `super::endpoints`, `super::arq_io`, and `super::handshake` in the
//! strictly acyclic transport DAG: `endpoints -> arq_io -> handshake -> relay_bgp -> mod`.
use super::airshare_wire::AirShareWireMux; use super::arq_io::{
    BgpTagRouteWire, DcutrProbeTrigger, DhtRpcWireChunk, DiscoveryWireMsg, InboundMeshEvent, LinkMedium, MAX_INFLIGHT_TRANSFERS_PER_PEER,
    MAX_RELAY_INNER_SLICE, MAX_RENDEZVOUS_SLOTS_PER_TAG, MeshSyncFrame, PathValidatorRegistry, PeerSession, PendingWireFrame,
    PermittedDatagram, ProbeState, RelayAuthContext, RelayedHopCtx, SlotId, SocialRelayPacket, SyncArqMsg, UdpTxRouter,
    build_rendezvous_register_wire, classify_session_egress_medium, compute_legacy_rendezvous_auth_digest, decode_sync_frame_wire,
    emit_session_wire_with_policy_and_attempt, emit_session_wire_with_relay_fallback, encode_dht_rpc_chunks, encode_discovery_bytes,
    encode_social_relay_bytes, encode_sync_frame_wire, encode_wire_bytes_into_stealth_datagrams,
    encode_wire_bytes_into_stealth_datagrams_with_tid_and_policy, is_healthy_live_session, l2_beacon_rolling_digest_128,
    maybe_downgrade_stale_direct_verification, mint_command_permit_batch, pair_dgrams_with_command_permits, relay_egress_ok,
    send_rendezvous_register_with_extras, session_has_direct_or_relay_path, should_open_proximity_sync_for_beacon, wrap_stealth_chunk_cbor,
    wrap_stealth_sync_arq, }; use super::endpoints::{
    FifoMap, LivePairTicket, MAX_DHT_AUTHOR_RECORDS, PeerEndpointEntry, PeerEndpointTable, PeerTrustEntry, SignedDhtAuthorRecord,
    WireDhtContact, build_endpoint_reconnect_ticket, classify_socket_addr_for_relay, compute_reachability_pong_proof,
    derive_blinded_relay_target_tag, derive_blinded_return_tag, dht_key_for_handle, dht_key_for_root, extract_ble_link_id,
    fill_random_bytes, is_dummy_or_unusable_direct_addr,
    is_own_local_socket_endpoint_in_pool, parse_bridge_spec_parts, peer_lattice_coord_u64, raw_unix_ms, spacetime_s_from_atomic,
    unmap_socket_addr, xor_dist_hi64, };
use super::handshake::{
    MAX_BGP_ANNOUNCED_TAGS, MAX_DISCOVERY_TARGETS, MAX_PENDING_NAT_ASSURE, MeshEngineState, alloc_waiter_gen,
    derive_blinded_bgp_as_tag, push_reply_dual_path,
};
use crate::error::UiError; use crate::verified_kernels::{
    ARQ_MAX_AGE_SECS, KIRCHHOFF_MAX_CONDUCTANCE_Q16, MAX_BLIND_RELAY_FANOUT, MAX_BLIND_RELAY_TTL, MAX_ROUTED_RELAY_TTL,
    MIN_DIURNAL_PERSISTENCE_Q16, NAT_ASSURE_STREAM_DELAY_MS, OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16,
    authorize_myz9_wire_frame_2mib, authorize_social_relay_forward, compute_arq_retry_backoff_ms, compute_bootstrap_relay_shortfall,
    compute_social_relay_plan, compute_yukawa_congestion_rho, decide_dht_author_lease_supersede, effective_relay_aggregate_cap_pps,
    effective_relay_source_cap_pps, evaluate_relay_hop_gate, is_dht_author_lease_live, lyapunov_xor_step_descends,
    mycorrhizal_conductance_q16, select_arq_retransmit_chunk_count, select_prefix_trie_bgp_indices, witness_anchor_conductance_q16,
    yukawa_wave_relay_step_q16, };
use crate::verified_transport_fsm::{
    FRAME_CLASS_DHT_OR_AIRSHARE, FRAME_CLASS_DISCOVERY_OR_PROBE, FRAME_CLASS_SOCIAL_RELAY, FRAME_CLASS_STEALTH_OR_ARQ,
    MAX_PERMIT_WIRE_BYTES, MAX_WITNESS_LEASE_SLOTS, PEER_ROLE_SOCIAL, VerifiedEmitPermit, VerifiedWakeDialPermit,
    admit_timed_window_and_slot_pin_fsm, clamp_lease_horizon_ms, evaluate_arq_timeout_and_direct_health_fsm,
    evaluate_stun_pong_horizon_and_assure_fsm, evaluate_transit_role_and_peering_fsm, };
use mycelium_bgp::verified_bgp::bgp_hop_vector_loop_free_kernel; use mycelium_crypto::verify_rendezvous_register_proof;
use mycelium_data::{ScopePolicy, authorize_capsule_link_egress}; use mycelium_dht::{
    BandwidthLimiter as DhtBandwidthLimiter, K_BUCKET as DHT_K_BUCKET, NodeId as DhtNodeId, PeerContact as DhtPeerContact,
    RoutingTable as DhtRoutingTable, }; use mycelium_nat::{
    DEFAULT_PATH_PROBE_INTERVAL_MS, DIRECT_SESSION_IDLE_PARK_SECS, NAT_HORIZON_MAX_SECS, TransportRouteDecision, WitnessCandidate,
    coalesce_due_witness_leases, coalesce_opportunistic_on_radio_wake, compute_dcutr_synchronized_delay_ms, decide_rrc_crossover_route,
    elect_sovereign_blind_witnesses, should_park_idle_direct_session, }; use mycelium_trust::{dual_plane_relay_conductance_q16, hyphal_conductance_q16};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque}; use std::net::SocketAddr; use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant}; use subtle::ConstantTimeEq; use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
pub(crate) const RENDEZVOUS_REGISTER_MAX_SKEW_SECS: u64 = 120;
pub(crate) const MAX_DHT_RPC_CHUNKS: u16 = 2_048;
pub(crate) const MAX_DHT_KNOWN_CONTACTS: usize = 512;
pub(crate) const MAX_DHT_AUTHOR_WAITER_KEYS: usize = 64;
pub(crate) const MAX_DHT_AUTHOR_WAITERS_PER_KEY: usize = 8;
type DhtAuthorWaiterTx = mpsc::UnboundedSender<(Option<SignedDhtAuthorRecord>, Vec<WireDhtContact>)>;
type DhtAuthorWaiterMap = FifoMap<[u8; 32], Vec<DhtAuthorWaiterTx>>;
pub(crate) struct DhtOverlayState {
    pub routing_table: DhtRoutingTable,
    pub bandwidth_limiter: DhtBandwidthLimiter,
    pub author_records: BTreeMap<[u8; 32], SignedDhtAuthorRecord>,
    pub known_contacts: FifoMap<[u8; 32], WireDhtContact>,
    pub author_waiters: DhtAuthorWaiterMap,
    pub airshare_mux: Arc<AirShareWireMux>,
}
impl DhtOverlayState {
    pub fn new(local_peer_id: [u8; 32]) -> Self {
        Self {
            routing_table: DhtRoutingTable::new(DhtNodeId(local_peer_id)),
            bandwidth_limiter: DhtBandwidthLimiter::new(raw_unix_ms()),
            author_records: BTreeMap::new(),
            known_contacts: FifoMap::new(MAX_DHT_KNOWN_CONTACTS),
            author_waiters: FifoMap::new(MAX_DHT_AUTHOR_WAITER_KEYS),
            airshare_mux: Arc::new(AirShareWireMux::new()),
        }
    }
    pub fn register_author_waiter(&mut self, key: [u8; 32], tx: DhtAuthorWaiterTx) {
        let list = self.author_waiters.get_or_insert_with(key, Vec::new);
        list.retain(|w| !w.is_closed());
        while list.len() >= MAX_DHT_AUTHOR_WAITERS_PER_KEY {
            list.remove(0);
        }
        list.push(tx);
    }
    pub fn prune_closed_author_waiters(&mut self, key: &[u8; 32]) {
        if let Some(list) = self.author_waiters.get_mut(key) {
            list.retain(|w| !w.is_closed());
            if list.is_empty() {
                self.author_waiters.remove(key);
            }
        }
    }
    pub fn admit_contact(&mut self, mut contact: WireDhtContact, observed_addr: Option<SocketAddr>, now_s: u64) {
        if contact.node_id == self.routing_table.local_id().0 || contact.peer_id == self.routing_table.local_id().0 { return; }
        let addr_opt = contact .udp_addr .parse::<SocketAddr>() .ok() .map(unmap_socket_addr)
            .filter(|a| !is_dummy_or_unusable_direct_addr(a))
            .or_else(|| observed_addr.map(unmap_socket_addr).filter(|a| !is_dummy_or_unusable_direct_addr(a)));
        if let Some(sa) = addr_opt {
            contact.udp_addr = sa.to_string();
            let routing_sa = if sa.ip().is_loopback() && sa.port() != 0 {
                let p = sa.port();
                SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, (p >> 8) as u8, (p & 0xFF) as u8, 1)),
                    p,
                )
            } else {
                sa
            };
            let _ = self.routing_table.admit_peer(DhtPeerContact::new(DhtNodeId(contact.node_id), routing_sa, now_s)); }
        self.known_contacts.insert(contact.node_id, contact); }
    pub fn prune_expired_author_records(&mut self, now_ms: u64) -> usize { let before = self.author_records.len();
        self.author_records.retain(|_, rec| is_dht_author_lease_live(rec.hlc_physical_ms, now_ms));
        before - self.author_records.len() }
    pub fn lookup_author_by_key(&self, key: &[u8; 32], now_ms: u64) -> Option<SignedDhtAuthorRecord> {
        self.author_records.get(key).filter(|rec| is_dht_author_lease_live(rec.hlc_physical_ms, now_ms)).cloned() }
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn lookup_author_by_handle(&self, handle: &str, now_ms: u64) -> Option<SignedDhtAuthorRecord> {
        self.lookup_author_by_key(&dht_key_for_handle(handle), now_ms) }
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn lookup_author_by_root(&self, root_id: &[u8; 32], now_ms: u64) -> Option<SignedDhtAuthorRecord> {
        self.lookup_author_by_key(&dht_key_for_root(root_id), now_ms) }
    pub fn store_author_record(&mut self, record: SignedDhtAuthorRecord, now_ms: u64) -> bool {
        let _ = self.prune_expired_author_records(now_ms); let sig_valid = record.verify();
        if !sig_valid || !is_dht_author_lease_live(record.hlc_physical_ms, now_ms) { return false; }
        let handle_key = dht_key_for_handle(&record.handle); let root_key = dht_key_for_root(&record.root_id);
        let in_ms = record.hlc_physical_ms; let in_log = record.hlc_logical;
        if let Some(cur_root) = self.author_records.get(&root_key) && cur_root.root_id == record.root_id
            && (in_ms, in_log) < (cur_root.hlc_physical_ms, cur_root.hlc_logical) { return false; }
        let (h_has, h_same, h_ms, h_log) = match self.author_records.get(&handle_key) {
            Some(cur) => (true, cur.root_id == record.root_id, cur.hlc_physical_ms, cur.hlc_logical), None => (false, false, 0, 0),
        };
        let admit_handle = decide_dht_author_lease_supersede(sig_valid, true, now_ms, h_has, h_same, h_ms, h_log, in_ms, in_log) == 1u8;
        let (r_has, r_same, r_ms, r_log) = match self.author_records.get(&root_key) {
            Some(cur) => (true, cur.root_id == record.root_id, cur.hlc_physical_ms, cur.hlc_logical), None => (false, false, 0, 0),
        };
        let admit_root = decide_dht_author_lease_supersede(sig_valid, true, now_ms, r_has, r_same, r_ms, r_log, in_ms, in_log) == 1u8;
        if !admit_handle && !admit_root { return false; }
        if admit_root && let Some(old_hk) = self.author_records.get(&root_key).map(|prev| dht_key_for_handle(&prev.handle))
            && old_hk != handle_key && self.author_records.get(&old_hk).is_some_and(|e| e.root_id == record.root_id) {
            self.author_records.remove(&old_hk); }
        let evict_if_full = |map: &mut BTreeMap<[u8; 32], SignedDhtAuthorRecord>, k: &[u8; 32]| { if !map.contains_key(k)
                && map.len() >= MAX_DHT_AUTHOR_RECORDS
                && let Some(oldest_key) = map.iter().min_by_key(|(_, r)| (r.hlc_physical_ms, r.hlc_logical)).map(|(ek, _)| *ek) {
                map.remove(&oldest_key); } }; if admit_handle { evict_if_full(&mut self.author_records, &handle_key);
            self.author_records.insert(handle_key, record.clone()); }
        if admit_root { evict_if_full(&mut self.author_records, &root_key); self.author_records.insert(root_key, record.clone()); }
        if let Some(first_addr) = record.udp_candidates.first() { self.admit_contact( WireDhtContact { node_id: record.peer_id,
                    peer_id: record.peer_id, kem_ek: record.kem_ek.clone(), udp_addr: first_addr.clone(),
                    bridges: record.active_bridges.clone(), }, None, record.hlc_physical_ms / 1000, ); } true }
    pub fn closest_contacts(&self, target: &[u8; 32], limit: usize) -> Vec<WireDhtContact> {
        let tgt = DhtNodeId(*target);
        let mut out: Vec<WireDhtContact> = Vec::new();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        for pc in self.routing_table.closest_peers(&tgt, limit) {
            if seen.insert(pc.node_id.0) {
                let extra = self.known_contacts.get(&pc.node_id.0);
                let udp_addr = if pc.addr.ip().is_loopback() {
                    extra
                        .map(|c| c.udp_addr.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| pc.addr.to_string())
                } else {
                    pc.addr.to_string()
                };
                out.push(WireDhtContact {
                    node_id: pc.node_id.0,
                    peer_id: extra.map_or(pc.node_id.0, |c| c.peer_id),
                    kem_ek: extra.map(|c| c.kem_ek.clone()).unwrap_or_default(),
                    udp_addr,
                    bridges: extra.map(|c| c.bridges.clone()).unwrap_or_default(),
                });
            }
        }
        out
    }
    pub fn notify_author_waiters(&mut self, key: [u8; 32], record: Option<SignedDhtAuthorRecord>, closest: Vec<WireDhtContact>) {
        if let Some(waiters) = self.author_waiters.get_mut(&key) {
            waiters.retain(|tx| tx.send((record.clone(), closest.clone())).is_ok()); if waiters.is_empty() {
                self.author_waiters.remove(&key); } } } } pub(crate) fn handle_inbound_dht_frame(
    dht_state: &Arc<StdMutex<DhtOverlayState>>, frame: &MeshSyncFrame, src_addr: SocketAddr, sender_pid_opt: Option<[u8; 32]>,
    local_peer_id: [u8; 32], now_ms: u64, ) -> Option<MeshSyncFrame> { let now_s = now_ms / 1000;
    let Ok(mut d) = dht_state.lock() else { return None; }; if let Some(pid) = sender_pid_opt.filter(|p| *p != local_peer_id) {
        d.admit_contact( WireDhtContact { node_id: pid, peer_id: pid, kem_ek: Vec::new(),
                udp_addr: unmap_socket_addr(src_addr).to_string(), bridges: Vec::new(), }, Some(src_addr), now_s, ); } match frame {
        MeshSyncFrame::DhtFindNode { target } => { if d.bandwidth_limiter.try_consume(256, now_ms).is_err() { return None; }
            Some(MeshSyncFrame::DhtNodesReply { target: *target, closest: d.closest_contacts(target, DHT_K_BUCKET) }) }
        MeshSyncFrame::DhtNodesReply { closest, .. } => { for c in closest { d.admit_contact(c.clone(), None, now_s); } None }
        MeshSyncFrame::DhtStoreAuthor { key, record } => { let rec = (**record).clone();
            if (*key == dht_key_for_handle(&rec.handle) || *key == dht_key_for_root(&rec.root_id))
                && d.store_author_record(rec.clone(), now_ms)
                && d.lookup_author_by_key(key, now_ms).is_some_and(|r| r.root_id == rec.root_id) {
                d.notify_author_waiters(*key, Some(rec), Vec::new()); } None } MeshSyncFrame::DhtGetAuthor { key } => {
            let _ = d.prune_expired_author_records(now_ms); let rec_opt = d.lookup_author_by_key(key, now_ms).map(Box::new);
            let charge = if rec_opt.is_some() { 1_024 } else { 256 }; if d.bandwidth_limiter.try_consume(charge, now_ms).is_err() {
                return None; }
            Some(MeshSyncFrame::DhtAuthorReply { key: *key, record: rec_opt, closest: d.closest_contacts(key, DHT_K_BUCKET) }) }
        MeshSyncFrame::DhtAuthorReply { key, record, closest } => { for c in closest { d.admit_contact(c.clone(), None, now_s); }
            let mut stored_rec = None; if let Some(rec) = record { let r = (**rec).clone(); if r.verify()
                    && is_dht_author_lease_live(r.hlc_physical_ms, now_ms)
                    && (*key == dht_key_for_handle(&r.handle) || *key == dht_key_for_root(&r.root_id)) {
                    let _ = d.store_author_record(r, now_ms); stored_rec = d.lookup_author_by_key(key, now_ms); } }
            d.notify_author_waiters(*key, stored_rec, closest.clone()); None } _ => None, } }
fn candidate_has_reachability(ep: &PeerEndpointEntry, live_sessions: &HashMap<[u8; 32], PeerSession>) -> bool {
    !ep.peer_bridges.is_empty() || ep .last_direct_addr .as_deref() .and_then(|s| s.parse::<SocketAddr>().ok())
            .is_some_and(|sa| !is_dummy_or_unusable_direct_addr(&sa))
        || live_sessions.get(&ep.peer_id).is_some_and(|s| s.is_direct_verified() || s.relay_via.is_some()) }
/// Pure, deterministic self-centered binary-trie prefix-splitting BGP spine selector.
#[must_use] pub fn select_bgp_spine_peer_ids(
    local_pid: &[u8; 32], candidates: &[PeerEndpointEntry], live_sessions: &HashMap<[u8; 32], PeerSession>, ) -> HashSet<[u8; 32]> {
    select_bgp_spine_peer_ids_with_trust(local_pid, candidates, live_sessions, &HashMap::new()) }
/// Trust-weighted variant of [`select_bgp_spine_peer_ids`], excluding `Standing::Bad`
/// peers and incorporating `dual_plane_relay_conductance_q16` into prefix-trie scores.
#[must_use] pub fn select_bgp_spine_peer_ids_with_trust(
    local_pid: &[u8; 32], candidates: &[PeerEndpointEntry], live_sessions: &HashMap<[u8; 32], PeerSession>,
    peer_trust_plane: &HashMap<[u8; 32], PeerTrustEntry>, ) -> HashSet<[u8; 32]> {
    let mut seen_pids: HashSet<[u8; 32]> = HashSet::new(); let non_self: Vec<&PeerEndpointEntry> = candidates .iter() .filter(|ep| {
            ep.peer_id != *local_pid && ep.lease.is_standing() && !peer_trust_plane.get(&ep.peer_id).is_some_and(|e| e.is_bad)
                && seen_pids.insert(ep.peer_id) }) .collect(); let local_coord = peer_lattice_coord_u64(local_pid);
    let now = Instant::now(); let coords_and_scores: Vec<(u64, u64)> = non_self .iter() .map(|ep| {
            let coord = peer_lattice_coord_u64(&ep.peer_id);
            let healthy = live_sessions.get(&ep.peer_id).is_some_and(|s| is_healthy_live_session(s, now));
            let reach = candidate_has_reachability(ep, live_sessions);
            let g_q16 = live_sessions.get(&ep.peer_id).map_or(32_768u64, |s| hyphal_conductance_q16(s.rx_packets, s.tx_counter).max(1));
            let trust = peer_trust_plane.get(&ep.peer_id).copied().unwrap_or_default();
            let dual_g_q16 = dual_plane_relay_conductance_q16(trust.holds_relay_cap, trust.is_bad, trust.transit_weight_q32, g_q16);
            let score = (u64::from(healthy) << 40) | (u64::from(reach) << 32) | dual_g_q16; (coord, score) }) .collect();
    select_prefix_trie_bgp_indices(local_coord, &coords_and_scores).into_iter().map(|idx| non_self[idx].peer_id).collect() }
pub(crate) fn classify_adjacency_tier_locked( st: &MeshEngineState, local_pid: &[u8; 32], peer_id: &[u8; 32],
) -> mycelium_bgp::AdjacencyTier { let candidates: Vec<PeerEndpointEntry> = st.endpoints.standing_entries().cloned().collect();
    let spine_ids = select_bgp_spine_peer_ids_with_trust(local_pid, &candidates, &st.sessions, st.peer_trust_plane.as_hash_map());
    if spine_ids.contains(peer_id) { mycelium_bgp::AdjacencyTier::TrustedPeer } else { mycelium_bgp::AdjacencyTier::EphemeralDirect }
} fn effective_session_availability_q16(sess: &PeerSession) -> u32 { let idle_secs = sess.last_rx_instant.elapsed().as_secs();
    let steps = (idle_secs.saturating_sub(15) / 15).min(16);
    let init = u64::from(sess.availability_ewma_q16.min(KIRCHHOFF_MAX_CONDUCTANCE_Q16));
    let avail = (0..steps).fold(init, |acc, _| (acc * 3) / 4); avail as u32 }
fn session_diurnal_persistence_q16(sess: &PeerSession) -> u32 { if let Some(ov) = sess.diurnal_override_q16 {
        return ov.clamp(MIN_DIURNAL_PERSISTENCE_Q16, KIRCHHOFF_MAX_CONDUCTANCE_Q16); }
    let uptime_secs = sess.connected_since.elapsed().as_secs();
    let raw = 16_384u64 + ((uptime_secs.min(86_400) * u64::from(KIRCHHOFF_MAX_CONDUCTANCE_Q16 - 16_384)) / 86_400u64);
    (raw as u32).clamp(MIN_DIURNAL_PERSISTENCE_Q16, KIRCHHOFF_MAX_CONDUCTANCE_Q16) }
fn peer_network_prefix_bucket(addr: &SocketAddr) -> [u8; 6] { match unmap_socket_addr(*addr) { SocketAddr::V4(v4) => {
            let o = v4.ip().octets(); if v4.ip().is_loopback() { let p = v4.port();
                [4, o[0], o[1], o[2], (p >> 8) as u8, (p & 0xFF) as u8] } else { [4, o[0], o[1], 0, 0, 0] } }
        SocketAddr::V6(v6) => { let segs = v6.ip().segments(); if v6.ip().is_loopback() { let p = v6.port();
                [6, (segs[0] >> 8) as u8, (segs[0] & 0xFF) as u8, (segs[7] & 0xFF) as u8, (p >> 8) as u8, (p & 0xFF) as u8] } else {
                [6, (segs[0] >> 8) as u8, (segs[0] & 0xFF) as u8, (segs[1] >> 8) as u8, (segs[1] & 0xFF) as u8, 0] } } } }
#[derive(Clone, Debug, PartialEq, Eq)] pub(crate) enum KirchhoffSelectedAnchor {
    InMeshPeer { peer_id: [u8; 32], addr: SocketAddr, conductance_q16: u32 },
    OutOfMeshRelay { spec: String, addr: SocketAddr, conductance_q16: u32 }, } impl KirchhoffSelectedAnchor {
    pub fn conductance_q16(&self) -> u32 { match self {
            Self::InMeshPeer { conductance_q16, .. } | Self::OutOfMeshRelay { conductance_q16, .. } => *conductance_q16, } }
    pub fn is_in_mesh(&self) -> bool { matches!(self, Self::InMeshPeer { .. }) } pub fn addr(&self) -> SocketAddr { match self {
            Self::InMeshPeer { addr, .. } | Self::OutOfMeshRelay { addr, .. } => *addr, } } }
pub(crate) fn matching_bridge_spec_for_addr(st: &MeshEngineState, idx: usize, addr: SocketAddr) -> String {
    let norm = unmap_socket_addr(addr);
    for spec in &st.bootstrap_bridge_specs {
        if let Some((hp, _)) = parse_bridge_spec_parts(spec)
            && let Ok(sa) = hp.parse::<SocketAddr>()
            && unmap_socket_addr(sa) == norm
        {
            return spec.clone();
        }
        if st.resolved_bootstrap_hostnames.get(spec).is_some_and(|(addrs, _)| addrs.iter().any(|a| unmap_socket_addr(*a) == norm)) {
            return spec.clone();
        }
    }
    if let Some(spec) = st.bootstrap_bridge_specs.get(idx) { return spec.clone(); }
    if let Some(spec) = st.bootstrap_bridge_specs.first() { return spec.clone(); } addr.to_string() }
pub(crate) fn select_in_mesh_kirchhoff_witnesses_locked(st: &MeshEngineState) -> Vec<KirchhoffSelectedAnchor> {
    let mut prefix_counts: HashMap<[u8; 6], u32> = HashMap::new(); for s in st.sessions.values() { if s.role.is_transit_only() {
            continue; } let trust = st.peer_trust_entry_or_default(&s.peer_id); if !st.revoked_peers.contains(&s.peer_id)
            && !trust.is_bad && trust.holds_relay_cap && s.unsolicited_inbound_verified
            && LinkMedium::classify(&s.addr, false).supports_witness_election() {
            let entry = prefix_counts.entry(peer_network_prefix_bucket(&s.addr)).or_insert(0); *entry = entry.saturating_add(1); } }
    let mut candidates: Vec<KirchhoffSelectedAnchor> = st .sessions .values() .filter_map(|s| {
            if s.role.is_transit_only() || st.revoked_peers.contains(&s.peer_id) { return None; }
            let trust = st.peer_trust_entry_or_default(&s.peer_id); if trust.is_bad || !trust.holds_relay_cap { return None; }
            let eligible = s.unsolicited_inbound_verified && LinkMedium::classify(&s.addr, false).supports_witness_election();
            let prefix_count = prefix_counts.get(&peer_network_prefix_bucket(&s.addr)).copied().unwrap_or(0);
            let base_g = witness_anchor_conductance_q16( eligible, effective_session_availability_q16(s),
                session_diurnal_persistence_q16(s), prefix_count, ); if base_g == 0 { return None; }
            let dual_g = dual_plane_relay_conductance_q16(trust.holds_relay_cap, trust.is_bad, trust.transit_weight_q32, u64::from(base_g));
            (dual_g > 0).then(|| KirchhoffSelectedAnchor::InMeshPeer { peer_id: s.peer_id, addr: s.addr,
                conductance_q16: dual_g.min(u64::from(u32::MAX)) as u32, }) }) .collect();
    candidates.sort_by(|a, b| b.conductance_q16().cmp(&a.conductance_q16()).then_with(|| a.addr().to_string().cmp(&b.addr().to_string())));
    candidates } pub(crate) fn select_top_kirchhoff_anchors_locked(st: &MeshEngineState) -> Vec<KirchhoffSelectedAnchor> {
    let mut candidates = select_in_mesh_kirchhoff_witnesses_locked(st);
    let sovereign_above_floor = candidates.iter().filter(|a| a.conductance_q16() >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16).count();
    if compute_bootstrap_relay_shortfall(sovereign_above_floor, 2) > 0 {
        for (idx, &addr) in st.bootstrap_bridge_addrs.iter().enumerate() { let spec = matching_bridge_spec_for_addr(st, idx, addr);
            candidates.push(KirchhoffSelectedAnchor::OutOfMeshRelay { spec, addr,
                conductance_q16: OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16, }); } } candidates.sort_by(|a, b| { b.conductance_q16()
            .cmp(&a.conductance_q16()) .then_with(|| b.is_in_mesh().cmp(&a.is_in_mesh()))
            .then_with(|| a.addr().to_string().cmp(&b.addr().to_string())) }); candidates.truncate(2); candidates }
fn witness_lease_id(addr: SocketAddr) -> [u8; 32] {
    blake3::derive_key("mycelium-witness-lease-id", unmap_socket_addr(addr).to_string().as_bytes()) }
pub(crate) fn elect_active_witness_candidates_locked(st: &MeshEngineState) -> Vec<WitnessCandidate> {
    let mut candidates = Vec::new(); for (&pid, &w_addr) in &st.verified_peer_witnesses { if st.revoked_peers.contains(&pid) {
            continue; } let trust = st.peer_trust_entry_or_default(&pid); if trust.is_bad || !trust.holds_relay_cap { continue; }
        let norm_addr = unmap_socket_addr(w_addr);
        if !LinkMedium::classify(&norm_addr, false).supports_witness_election() || is_dummy_or_unusable_direct_addr(&norm_addr) {
            continue; } let (hyphal_q16, rtt_ms) = if let Some(sess) = st.sessions.get(&pid) { if sess.role.is_transit_only()
                || !sess.unsolicited_inbound_verified
                || (!sess.is_parked_cold() && sess.last_rx_instant.elapsed() > Duration::from_secs(135)) { continue; }
            let (fin, fout) = st.neighbor_flux.get(&sess.addr).copied().unwrap_or((1, 1));
            let base_h = (hyphal_conductance_q16(fin, fout) as u32).max(1);
            let g = base_h.saturating_add(if sess.is_direct_verified() { 16_384 } else { 0 }).min(65_536);
            let rtt = if sess.srtt_ms > 0 { sess.srtt_ms as u32 } else { 10 }; (u64::from(g), rtt) } else { (49_152u64, 20u32) };
        let dual_g = dual_plane_relay_conductance_q16(trust.holds_relay_cap, trust.is_bad, trust.transit_weight_q32, hyphal_q16);
        if dual_g == 0 { continue; } candidates.push(WitnessCandidate { peer_id: pid, addr: norm_addr,
            unsolicited_inbound_verified: true, is_bootstrap_fallback: false,
            conductance_q16: dual_g.min(u64::from(u32::MAX)) as u32, rtt_ms, }); }
    let sovereign_count = candidates.iter().filter(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified).count();
    let shortfall = compute_bootstrap_relay_shortfall(sovereign_count, 2); if shortfall > 0 {
        for &baddr in &st.bootstrap_bridge_addrs { let norm = unmap_socket_addr(baddr);
            let pid = blake3::derive_key("mycelium-bootstrap-witness-id", norm.to_string().as_bytes());
            candidates.push(WitnessCandidate { peer_id: pid, addr: norm, unsolicited_inbound_verified: true,
                is_bootstrap_fallback: true, conductance_q16: OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16, rtt_ms: 50, }); } }
    let elected = elect_sovereign_blind_witnesses(&candidates, 2);
    debug_assert!(elected.iter().filter(|c| c.is_bootstrap_fallback).count() <= shortfall); elected }
pub(crate) fn sovereign_witnesses_above_relay_floor_count(
    st: &MeshEngineState,
    elected: &[WitnessCandidate],
) -> usize {
    elected
        .iter()
        .filter(|c| {
            !c.is_bootstrap_fallback
                && c.unsolicited_inbound_verified
                && !st.revoked_peers.contains(&c.peer_id)
                && c.conductance_q16 >= OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16
        })
        .count()
}
pub(crate) fn should_register_explicit_bootstrap_bridges_locked(
    st: &MeshEngineState,
    elected: &[WitnessCandidate],
) -> bool {
    !st.bootstrap_bridge_addrs.is_empty()
        && (compute_bootstrap_relay_shortfall(
            sovereign_witnesses_above_relay_floor_count(st, elected),
            2,
        ) > 0
            || !st.extra_rendezvous_tags.is_empty())
}
pub(crate) fn dcutr_probe_target_addr(st: &MeshEngineState, peer_id: &[u8; 32]) -> Option<SocketAddr> {
    let is_relay_addr = |sa: &SocketAddr| { let norm = unmap_socket_addr(*sa);
        st.sessions.get(peer_id).is_some_and(|s| s.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm))
            || st.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm)
            || st.peer_rendezvous_addrs.get(peer_id).is_some_and(|v| v.iter().any(|b| unmap_socket_addr(*b) == norm)) };
    if let Some(sess) = st.sessions.get(peer_id) && !is_dummy_or_unusable_direct_addr(&sess.addr)
        && !st.is_own_local_endpoint(&sess.addr) && !is_relay_addr(&sess.addr)
        && LinkMedium::classify(&sess.addr, false).supports_ip_probing() { return Some(sess.addr); }
    st.endpoints.get(peer_id).and_then(|e| e.last_direct_addr.as_deref()).and_then(|s| s.parse::<SocketAddr>().ok()).filter(|sa| {
        !is_dummy_or_unusable_direct_addr(sa) && !st.is_own_local_endpoint(sa) && !is_relay_addr(sa)
            && LinkMedium::classify(sa, false).supports_ip_probing() }) }
fn peer_direct_addrs_locked(st: &MeshEngineState, peer_id: &[u8; 32]) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let sess_direct = st.sessions.get(peer_id).and_then(|s| { let norm_s = unmap_socket_addr(s.addr);
        let is_relayed_addr = s.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm_s);
        (!is_relayed_addr && !LinkMedium::classify(&norm_s, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(&norm_s))
            .then_some(norm_s) }); let ep_direct = st .endpoints .get(peer_id) .and_then(|e| e.last_direct_addr.as_deref())
        .and_then(|s| s.parse::<SocketAddr>().ok()) .map(unmap_socket_addr)
        .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(a));
    (sess_direct, ep_direct) }
/// Sovereign-first fallback bridge resolver:
/// `bgp_routes -> in-mesh peer_rendezvous -> sovereign witnesses -> out-of-mesh peer_rendezvous -> shortfall-gated bootstrap_bridge_addrs`.
pub(crate) fn resolve_fallback_bridge_locked(st: &MeshEngineState, peer_id: &[u8; 32]) -> Option<SocketAddr> {
    let (sess_direct, ep_direct) = peer_direct_addrs_locked(st, peer_id); let is_valid = |a: &SocketAddr| -> bool {
        let norm = unmap_socket_addr(*a); !st.is_own_local_endpoint(&norm) && sess_direct != Some(norm) && ep_direct != Some(norm)
    }; let btag = derive_blinded_relay_target_tag(peer_id);
    if let Some(bgp_hop) = st.top_bgp_next_hop_addrs(&btag).into_iter().find(is_valid) { return Some(bgp_hop); }
    let in_mesh_addrs: HashSet<SocketAddr> = st .sessions .values() .filter(|s| !st.revoked_peers.contains(&s.peer_id))
        .map(|s| unmap_socket_addr(s.addr))
        .chain(st.verified_peer_witnesses.iter().filter(|(pid, _)| !st.revoked_peers.contains(*pid)).map(|(_, a)| unmap_socket_addr(*a)))
        .collect(); if let Some(in_mesh_rvz) = st .peer_rendezvous_addrs .get(peer_id)
        .and_then(|v| v.iter().copied().find(|a| is_valid(a) && in_mesh_addrs.contains(&unmap_socket_addr(*a)))) {
        return Some(in_mesh_rvz); } let elected = elect_active_witness_candidates_locked(st);
    let sovereign_count = elected.iter().filter(|w| !w.is_bootstrap_fallback && w.unsolicited_inbound_verified).count();
    if let Some(out_mesh_rvz) = st.peer_rendezvous_addrs.get(peer_id).and_then(|v| v.iter().copied().find(is_valid)) {
        return Some(out_mesh_rvz); }
    if compute_bootstrap_relay_shortfall(sovereign_count, 2) > 0 { return st.bootstrap_bridge_addrs.iter().copied().find(is_valid);
    } None } pub(crate) fn active_relay_addrs_locked(st: &MeshEngineState) -> HashSet<SocketAddr> { let mut active = HashSet::new();
    for sess in st.sessions.values() { if let Some(r) = sess.relay_via { active.insert(unmap_socket_addr(r)); }
        if sess.is_direct_verified() { active.insert(unmap_socket_addr(sess.addr)); } } active }
pub(crate) fn build_wake_ticket_locked(st: &MeshEngineState, ep: &PeerEndpointEntry) -> LivePairTicket {
    let witness_specs: Vec<String> =
        elect_active_witness_candidates_locked(st).into_iter().filter(|c| !c.is_bootstrap_fallback).map(|c| c.addr.to_string()).collect();
    let mut ticket = build_endpoint_reconnect_ticket(ep, Vec::new(), None); ticket.bridges =
        PeerEndpointTable::select_dial_bridges(&st.bootstrap_bridge_specs, &ep.peer_bridges, &st.bootstrap_bridge_addrs, &witness_specs);
    ticket } pub(crate) fn evict_dead_sessions_locked(st: &mut MeshEngineState, now: Instant) -> Vec<[u8; 32]> {
    let mut dead_pids = Vec::new(); for (&pid, sess) in &st.sessions {
        if let super::arq_io::SessionRole::TransitOnly { expires_at } = sess.role && now >= expires_at { dead_pids.push(pid);
            continue; } let idle = now.saturating_duration_since(sess.last_rx_instant);
        let silent_too_long = idle > Duration::from_secs(135); let stalled_tx = idle > Duration::from_secs(20)
            && (sess.last_delivery_failed || st.pending_peer_frames.get(&pid).is_some_and(|pq| pq.iter().any(|f| f.tx_attempts >= 8)));
        let dead_ble_only = LinkMedium::classify(&sess.addr, false).is_proximity_l2() && sess.relay_via.is_none()
            && sess.ip_fallback_addr.is_none() && idle > Duration::from_secs(20); if sess.is_parked_cold()
            && sess.adjacency_tier == mycelium_bgp::AdjacencyTier::TrustedPeer && session_has_direct_or_relay_path(sess)
            && !stalled_tx && !dead_ble_only { continue; }
        if silent_too_long || stalled_tx || dead_ble_only { dead_pids.push(pid); } } for &pid in &dead_pids {
        let _ = st.transport_fsm.step_autonomous_failure_or_timeout(&pid, true);
        st.verified_peer_witnesses.remove(&pid);
        st.remove_session_entry(&pid); if let Some(pq) = st.pending_peer_frames.get_mut(&pid) {
            pq.retain(|f| !f.drop_on_disconnect); if pq.is_empty() { st.pending_peer_frames.remove(&pid); } }
        st.remove_bgp_next_hop_peer(&pid); } dead_pids }
fn active_tracked_inflight_count(sess: &PeerSession, pending_q: Option<&VecDeque<PendingWireFrame>>) -> usize {
    let sgen = sess.session_gen; let Some(pq) = pending_q else { return 0; }; sess.outbound_transfers .iter()
        .filter(|t| pq.iter().any(|f| f.active_session_gen == sgen && f.active_transfer_id == t.transfer_id)) .count() }
#[inline]
fn is_arq_attempt_actively_blocking_park(tx_attempts: u32) -> bool {
    evaluate_arq_timeout_and_direct_health_fsm(false, false, 0, 0, 100, tx_attempts, 0).2
}
pub(crate) fn dispatch_pending_frame_uid_for_session(
    st: &mut MeshEngineState, peer_id: [u8; 32], frame_uid: u64, override_addr: Option<SocketAddr>, fallback_bridge: Option<SocketAddr>,
    out: &mut Vec<PermittedDatagram>, ) -> Result<Option<DcutrProbeTrigger>, UiError> { let now = Instant::now();
    let cooldown_active = st.is_dcutr_cooldown_active(peer_id, now); let probe_target_opt = dcutr_probe_target_addr(st, &peer_id);
    let queued_bytes: usize = st.pending_peer_frames.get(&peer_id).map_or(0, |q| q.iter().map(|f| f.compressed_payload.len()).sum());
    let is_app_frame = st .pending_peer_frames .get(&peer_id) .and_then(|q| q.iter().find(|f| f.frame_uid == frame_uid))
        .is_some_and(|f| !f.drop_on_disconnect);
    let tracked_inflight = st.sessions.get(&peer_id).map_or(0, |s| active_tracked_inflight_count(s, st.pending_peer_frames.get(&peer_id)));
    let MeshEngineState { transport_fsm, sessions, pending_peer_frames, .. } = &mut *st;
    let Some(sess) = sessions.get_mut(&peer_id) else { return Ok(None); }; let inflight_cap =
        if sess.relay_via.is_some() && !sess.is_direct_verified() { if is_app_frame { 12 } else { 4 } } else { MAX_INFLIGHT_TRANSFERS_PER_PEER };
    if override_addr.is_none() && tracked_inflight >= inflight_cap { return Ok(None); }
    let Some(q) = pending_peer_frames.get_mut(&peer_id) else { return Ok(None); };
    let Some(pwf) = q.iter_mut().find(|f| f.frame_uid == frame_uid) else { return Ok(None); };
    let proximity_only = pwf.proximity_only; if proximity_only {
        let egress_medium = classify_session_egress_medium(sess, override_addr, false);
        if !authorize_capsule_link_egress(&ScopePolicy::ProximityIsland, egress_medium.egress_tag()) { return Ok(None); } }
    let eff_fallback_bridge = if proximity_only { None } else { fallback_bridge };
    let effective_queued_bytes = queued_bytes.max(pwf.compressed_payload.len());
    let is_ble_link = LinkMedium::classify(&sess.addr, false).is_proximity_l2();
    let ble_rx_stale = is_ble_link && sess.last_rx_instant.elapsed() > Duration::from_secs(4);
    let has_verified_session_relay = sess.relay_via.is_some()
        && sess.last_relayed_rx_instant.is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(25));
    let has_witness_route = !proximity_only && !is_ble_link && (has_verified_session_relay
            || ((sess.is_parked_cold() || is_dummy_or_unusable_direct_addr(&sess.addr)) && sess.relay_via.or(eff_fallback_bridge).is_some()));
    let has_warm_direct = is_ble_link || (!sess.is_parked_cold() && sess.is_direct_verified());
    let route = decide_rrc_crossover_route(effective_queued_bytes, has_warm_direct, has_witness_route, cooldown_active);
    let mut probe_trigger: Option<DcutrProbeTrigger> = None;
    let force_relay = if proximity_only { false } else { match route {
            TransportRouteDecision::UseWarmDirect => {
                sess.unpark_cold();
                if is_ble_link { ble_rx_stale && sess.relay_via.or(eff_fallback_bridge).is_some() } else { false }
            }
            TransportRouteDecision::WitnessSimplex05Rtt => true,
            TransportRouteDecision::WitnessPlusDcutrUpgrade => {
                if let Some(probe_dst) = probe_target_opt {
                    sess.downgrade_to_relayed(false);
                    let _ = transport_fsm.step_downgrade_or_park_path(&peer_id, false);
                    let already_dcutr = matches!(sess.probe_state, ProbeState::Dcutr { attempts, .. } if attempts > 0);
                    if !already_dcutr {
                        let mut probe_nonce = [0u8; 16];
                        if fill_random_bytes(&mut probe_nonce).is_ok()
                            && let Some(permit) = transport_fsm.step_autonomous_probe_emit(
                                &peer_id,
                                probe_nonce,
                                MAX_PERMIT_WIRE_BYTES,
                            )
                        {
                            sess.record_probe_nonce(probe_nonce, probe_dst, now);
                            sess.probe_state = ProbeState::Dcutr { target: probe_dst, attempts: 1, last_sent: Some(now) };
                            probe_trigger = Some(DcutrProbeTrigger {
                                target_addr: probe_dst,
                                probe_nonce,
                                delay_ms: compute_dcutr_synchronized_delay_ms(sess.srtt_ms),
                                permit,
                            });
                        } else {
                            sess.probe_state = ProbeState::Dcutr { target: probe_dst, attempts: 0, last_sent: None };
                        }
                    } else if let ProbeState::Dcutr { attempts, last_sent, .. } = sess.probe_state {
                        sess.probe_state = ProbeState::Dcutr { target: probe_dst, attempts, last_sent };
                    }
                }
                true
            }
            TransportRouteDecision::ColdDirectDial => {
                sess.unpark_cold();
                false
            }
        } }; let tid = sess.alloc_transfer_id();
    let dgrams = encode_wire_bytes_into_stealth_datagrams_with_tid_and_policy( sess, tid, &pwf.compressed_payload, override_addr,
        eff_fallback_bridge, force_relay, proximity_only, )?; pwf.active_session_gen = sess.session_gen;
    pwf.active_transfer_id = tid; pwf.last_tx_at = Some(now); pwf.tx_attempts = 0; pwf.via_relay_sent = force_relay;
    out.extend(pair_dgrams_with_command_permits(transport_fsm, None, dgrams, FRAME_CLASS_STEALTH_OR_ARQ));
    Ok(probe_trigger) } pub(crate) fn dispatch_pending_frames_for_session(
    st: &mut MeshEngineState, peer_id: [u8; 32], fallback_bridge: Option<SocketAddr>, out: &mut Vec<PermittedDatagram>, ) {
    let Some(sess_gen) = st.sessions.get(&peer_id).map(|s| s.session_gen) else { return; }; let uids: Vec<u64> = st
        .pending_peer_frames .get(&peer_id)
        .map(|q| q.iter().filter(|f| f.active_session_gen != sess_gen || f.active_transfer_id == 0).map(|f| f.frame_uid).collect())
        .unwrap_or_default(); let mut need_arq_wake = false; for uid in uids { if st.sessions.get(&peer_id).is_some_and(|s| {
            let cap = if s.relay_via.is_some() && !s.is_direct_verified() { 12 } else { MAX_INFLIGHT_TRANSFERS_PER_PEER };
            active_tracked_inflight_count(s, st.pending_peer_frames.get(&peer_id)) >= cap }) { break; }
        if let Some(sess) = st.sessions.get_mut(&peer_id) { sess.last_app_traffic_instant = Instant::now(); }
        if let Ok(Some(trig)) = dispatch_pending_frame_uid_for_session(st, peer_id, uid, None, fallback_bridge, out) {
            if trig.delay_ms == 0 { if let Some(wire) =
                    encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe { probe_nonce: trig.probe_nonce }) {
                    out.push((trig.target_addr, wire, trig.permit)); } } else { need_arq_wake = true; } } }
    if need_arq_wake { st.arq_notify.notify_one(); } } pub(crate) fn prune_expired_disconnected_pending_frames_locked(
    st: &mut MeshEngineState,
    now: Instant,
) -> usize {
    let mut dropped = 0usize;
    let mut empty_pids = Vec::new();
    for (&pid, pq) in st.pending_peer_frames.iter_mut() {
        if st.revoked_peers.contains(&pid) {
            dropped = dropped.saturating_add(pq.len());
            pq.clear();
            empty_pids.push(pid);
            continue;
        }
        if !st.sessions.contains_key(&pid) {
            let before = pq.len();
            pq.retain(|pwf| {
                let age_secs = now.saturating_duration_since(pwf.queued_at).as_secs();
                let (expire, _, _) = crate::verified_transport_fsm::step_offline_wake_dial_kernel(
                    false,
                    age_secs,
                    ARQ_MAX_AGE_SECS,
                    true,
                    0,
                    crate::verified_transport_fsm::WAKE_DIAL_MAX_ATTEMPTS,
                    0,
                    0,
                );
                !expire
            });
            dropped = dropped.saturating_add(before.saturating_sub(pq.len()));
            if pq.is_empty() {
                empty_pids.push(pid);
            }
        }
    }
    for pid in empty_pids {
        st.pending_peer_frames.remove(&pid);
        st.wake_dial_backoff.remove(&pid);
    }
    st.wake_dial_backoff.retain(|pid, _| {
        !st.sessions.contains_key(pid)
            && !st.revoked_peers.contains(pid)
            && st
                .pending_peer_frames
                .get(pid)
                .is_some_and(|q| q.iter().any(|f| !f.drop_on_disconnect))
    });
    dropped
}
pub(crate) fn park_idle_sessions_and_collect_keepalives_locked(
    st: &mut MeshEngineState, now: Instant, park_threshold_secs: u64, ) -> Vec<PermittedDatagram> {
    let _ = prune_expired_disconnected_pending_frames_locked(st, now);
    let elected = elect_active_witness_candidates_locked(st);
    let sovereign_count = elected.iter().filter(|w| !w.is_bootstrap_fallback && w.unsolicited_inbound_verified).count();
    let allow_bootstrap_fb = compute_bootstrap_relay_shortfall(sovereign_count, 2) > 0; let bgp_now_ms = st.monotonic_now_ms();
    let MeshEngineState { transport_fsm, sessions, revoked_peers, peer_rendezvous_addrs, bootstrap_bridge_addrs, bgp_routes,
        pending_peer_frames, peer_trust_plane, .. } = &mut *st;
    let default_fallback = allow_bootstrap_fb.then(|| bootstrap_bridge_addrs.first().copied()).flatten();
    let mut pings = Vec::new(); let max_arq_age = Duration::from_secs(ARQ_MAX_AGE_SECS); for (pid, sess) in sessions.iter_mut() {
        if revoked_peers.contains(pid) { continue; } let sgen = sess.session_gen; let pq_opt = pending_peer_frames.get(pid);
        sess.outbound_transfers.retain(|t| now.saturating_duration_since(t.last_tx) < max_arq_age); let active_pending =
            pq_opt.map_or(0, |q| q.iter().filter(|f| is_arq_attempt_actively_blocking_park(u32::from(f.tx_attempts))).count());
        let active_outbound = sess .outbound_transfers .iter() .filter(|t| { !pq_opt.is_some_and(|q| { q.iter().any(|f| {
                        f.active_session_gen == sgen && f.active_transfer_id == t.transfer_id
                            && !is_arq_attempt_actively_blocking_park(u32::from(f.tx_attempts)) }) }) }) .count();
        let active_transfers_for_peer = active_outbound + sess.inbound_transfers.len() + active_pending;
        let idle_secs = now.saturating_duration_since(sess.last_rx_instant).as_secs();
        let unsol_attempts = match sess.probe_state {
            ProbeState::Unsolicited { attempts, .. } => attempts,
            ProbeState::Idle | ProbeState::Dcutr { .. } => 0,
        };
        let pending_unsolicited_probe = sess.expected_probe_nonce.is_some() || sess.is_dcutr_active()
            || (!sess.unsolicited_inbound_verified && sess.is_direct_verified()
                && LinkMedium::classify(&sess.addr, false).supports_ip_probing() && unsol_attempts < 3);
        let eval_idle_secs = if idle_secs >= park_threshold_secs { idle_secs.max(DIRECT_SESSION_IDLE_PARK_SECS) } else { 0 };
        let should_park = should_park_idle_direct_session(eval_idle_secs, active_transfers_for_peer);
        if should_park && !pending_unsolicited_probe {
            sess.park_cold();
            let _ = transport_fsm.step_downgrade_or_park_path(pid, true);
            continue;
        }
        if sess.is_parked_cold() { continue; } let ka_threshold = Duration::from_secs(sess.keepalive_secs.max(15));
        if now.saturating_duration_since(sess.last_rx_instant) >= ka_threshold { let btag = derive_blinded_relay_target_tag(pid);
            let norm_sess_addr = unmap_socket_addr(sess.addr);
            let fallback_bridge = bgp_routes
                .top_next_hop_addrs(&btag, revoked_peers.as_hash_set(), peer_trust_plane.as_hash_map(), bgp_now_ms)
                .into_iter()
                .find(|a| unmap_socket_addr(*a) != norm_sess_addr)
                .or_else(|| {
                    peer_rendezvous_addrs
                        .get(pid)
                        .and_then(|v| v.iter().copied().find(|a| unmap_socket_addr(*a) != norm_sess_addr))
                })
                .or_else(|| default_fallback.filter(|a| unmap_socket_addr(*a) != norm_sess_addr));
            let seq = sess.alloc_ping_seq(); let sid = sess.keys.session_id;
            if let Some(w) = wrap_stealth_sync_arq(sess, &SyncArqMsg::Ping { session_id: sid, seq }) {
                let mut peer_pings = Vec::new();
                let via_relay = emit_session_wire_with_relay_fallback(sess, w, None, fallback_bridge, false, false, true, &mut peer_pings);
                let permits = transport_fsm.step_autonomous_arq_retry(pid, peer_pings.len(), MAX_PERMIT_WIRE_BYTES);
                if !permits.is_empty() {
                    let sent_direct_only = !via_relay && !LinkMedium::classify(&sess.addr, false).is_proximity_l2();
                    sess.last_ping_sent = Some((seq, now, sent_direct_only));
                    pings.extend(peer_pings.into_iter().zip(permits).map(|((d, b), p)| (d, b, p)));
                }
            } } } pings }
pub(crate) async fn collect_sync_arq_packets_with_validators(
    mesh_state: &AsyncMutex<MeshEngineState>, inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>,
    path_validators: Option<&PathValidatorRegistry>, ) -> Vec<PermittedDatagram> { let mut outbound: Vec<PermittedDatagram> = Vec::new();
    let now = Instant::now(); let mut st = mesh_state.lock().await;
    let mut disconnected_pids = evict_dead_sessions_locked(&mut st, now); let mut expired_dead_pids: Vec<[u8; 32]> = Vec::new();
    let _ = prune_expired_disconnected_pending_frames_locked(&mut st, now);
    let elected = elect_active_witness_candidates_locked(&st);
    let sovereign_count = elected.iter().filter(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified).count();
    let allow_bootstrap_fb = compute_bootstrap_relay_shortfall(sovereign_count, 2) > 0;
    let in_mesh_addrs: HashSet<SocketAddr> = st .sessions .values() .filter(|s| !st.revoked_peers.contains(&s.peer_id))
        .map(|s| unmap_socket_addr(s.addr))
        .chain(st.verified_peer_witnesses.iter().filter(|(pid, _)| !st.revoked_peers.contains(*pid)).map(|(_, a)| unmap_socket_addr(*a)))
        .collect(); let bgp_now_ms = st.monotonic_now_ms();
    let own_bound_addrs = if st.local_bound_addrs.is_empty() { vec![st.local_bound_addr] } else { st.local_bound_addrs.clone() };
    let own_ext_ips = st.external_local_ips.clone(); let MeshEngineState { transport_fsm, sessions, endpoints, revoked_peers,
        peer_rendezvous_addrs, bootstrap_bridge_addrs, bgp_routes, pending_peer_frames, peer_trust_plane, .. } = &mut *st;
    let is_own = |a: &SocketAddr| is_own_local_socket_endpoint_in_pool(a, &own_bound_addrs, &own_ext_ips);
    for (pid, sess) in sessions.iter_mut() { if revoked_peers.contains(pid) { continue; }
        let was_direct = sess.is_direct_verified();
        maybe_downgrade_stale_direct_verification(sess);
        if was_direct && !sess.is_direct_verified() {
            let _ = transport_fsm.step_downgrade_or_park_path(pid, false);
        }
        let norm_s = unmap_socket_addr(sess.addr);
        let sess_direct = (sess.relay_via.is_none_or(|rv| unmap_socket_addr(rv) != norm_s)
            && !LinkMedium::classify(&norm_s, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(&norm_s))
        .then_some(norm_s); let ep_direct = endpoints .get(pid) .and_then(|e| e.last_direct_addr.as_deref())
            .and_then(|s| s.parse::<SocketAddr>().ok()) .map(unmap_socket_addr)
            .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(a));
        let is_valid_relay = |a: &SocketAddr| -> bool { let n = unmap_socket_addr(*a);
            !is_own(&n) && sess_direct != Some(n) && ep_direct != Some(n) }; let btag = derive_blinded_relay_target_tag(pid);
        // De-inverted fallback bridge priority: bgp_routes -> in-mesh peer_rendezvous -> out-of-mesh peer_rendezvous -> shortfall-gated bootstrap_bridge_addrs.
        let fallback_bridge = bgp_routes
            .top_next_hop_addrs(&btag, revoked_peers.as_hash_set(), peer_trust_plane.as_hash_map(), bgp_now_ms)
            .into_iter()
            .find(is_valid_relay) .or_else(|| { peer_rendezvous_addrs .get(pid)
                    .and_then(|v| v.iter().copied().find(|a| is_valid_relay(a) && in_mesh_addrs.contains(&unmap_socket_addr(*a))))
            })
            .or_else(|| peer_rendezvous_addrs.get(pid).and_then(|v| v.iter().copied().find(is_valid_relay)))
            .or_else(|| allow_bootstrap_fb.then(|| bootstrap_bridge_addrs.iter().copied().find(is_valid_relay)).flatten());
        sess.inbound_transfers.retain(|_, collector| { let stalled = now.saturating_duration_since(collector.last_progress);
            stalled < Duration::from_secs(ARQ_MAX_AGE_SECS) && !(collector.nack_attempts >= 10 && stalled >= Duration::from_millis(15_000))
        }); let is_relayed_only = sess.relay_via.is_some() && !sess.is_direct_verified();
        let effective_pto = if is_relayed_only { sess.pto_ms.max(150) } else { sess.pto_ms };
        let max_nack_indices = if is_relayed_only { 24 } else { 64 };
        let inflight_cap = if is_relayed_only { 12 } else { MAX_INFLIGHT_TRANSFERS_PER_PEER }; let mut pending_nacks = Vec::new();
        let sid = sess.keys.session_id; for (&tid, collector) in &mut sess.inbound_transfers {
            let stalled_ms = now.saturating_duration_since(collector.last_progress).as_millis() as u64;
            let since_last_nack = collector.last_nack_sent.map_or(u64::MAX, |t| now.saturating_duration_since(t).as_millis() as u64);
            let nack_backoff_ms = effective_pto.saturating_mul(1u64 << u32::from(collector.nack_attempts.min(4)));
            if stalled_ms >= effective_pto && since_last_nack >= nack_backoff_ms {
                let missing = collector.missing_indices(max_nack_indices); if !missing.is_empty() {
                    let allow_unverified_direct = collector.nack_attempts >= 2; collector.last_nack_sent = Some(now);
                    collector.nack_attempts = collector.nack_attempts.saturating_add(1);
                    pending_nacks.push((tid, missing, allow_unverified_direct)); } } }
        let mut nacks_to_send = Vec::with_capacity(pending_nacks.len());
        for (tid, missing, allow_unverified_direct) in pending_nacks { if let Some(w) =
                wrap_stealth_sync_arq(sess, &SyncArqMsg::SyncNack { session_id: sid, transfer_id: tid, missing_indices: missing }) {
                nacks_to_send.push((w, allow_unverified_direct)); } }
        let mut raw_retry_dgrams: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut raw_initial_dgrams: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        for (w, allow_unverified_direct) in nacks_to_send { let _ =
                emit_session_wire_with_relay_fallback(sess, w, None, fallback_bridge, true, false, allow_unverified_direct, &mut raw_retry_dgrams);
        } let mut expired_uids = Vec::new(); let mut expired_tids = Vec::new();
        let mut retransmit_cbors: Vec<(u64, Vec<u8>, bool, bool, u32)> = Vec::new(); let mut saw_loss_timeout = false;
        if let Some(pq) = pending_peer_frames.get_mut(pid) {
            let mut tracked_inflight = active_tracked_inflight_count(sess, Some(pq)); for pwf in pq.iter_mut() {
                if pwf.proximity_only { let egress_medium = classify_session_egress_medium(sess, None, false);
                    if !authorize_capsule_link_egress(&ScopePolicy::ProximityIsland, egress_medium.egress_tag()) {
                        expired_uids.push(pwf.frame_uid); if pwf.active_transfer_id != 0 {
                            expired_tids.push(pwf.active_transfer_id); } continue; } }
                if pwf.active_session_gen != sess.session_gen {
                    let pwf_cap = if is_relayed_only && pwf.drop_on_disconnect { 4 } else { inflight_cap };
                    if tracked_inflight >= pwf_cap { continue; } let tid = sess.alloc_transfer_id();
                    let is_ble_link = LinkMedium::classify(&sess.addr, false).is_proximity_l2();
                    let ble_rx_stale = is_ble_link && sess.last_rx_instant.elapsed() > Duration::from_secs(4);
                    let eff_fb = if pwf.proximity_only { None } else { fallback_bridge }; let force_relay = if pwf.proximity_only {
                        false } else if is_ble_link { ble_rx_stale && sess.relay_via.or(eff_fb).is_some() } else {
                        !sess.is_direct_verified() }; if let Ok(dgrams) = encode_wire_bytes_into_stealth_datagrams_with_tid_and_policy(
                        sess, tid, &pwf.compressed_payload, None, eff_fb, force_relay, pwf.proximity_only, ) {
                        let is_first_ever = pwf.tx_attempts == 0;
                        pwf.active_session_gen = sess.session_gen; pwf.active_transfer_id = tid; pwf.last_tx_at = Some(now);
                        pwf.tx_attempts = 0; pwf.via_relay_sent = force_relay; tracked_inflight += 1;
                        if is_first_ever {
                            raw_initial_dgrams.extend(dgrams);
                        } else {
                            raw_retry_dgrams.extend(dgrams);
                        }
                    }
                    continue; }
                // Stream next cwnd_chunks window for large transfers before treating as loss timeout!
                if let Some(cached) = sess.outbound_transfers.iter_mut().find(|t| t.transfer_id == pwf.active_transfer_id)
                    && cached.next_unsent_chunk < cached.chunk_cbors.len() {
                    let is_ble_link = LinkMedium::classify(&sess.addr, false).is_proximity_l2();
                    let min_stream_cwnd = if sess.direct_path_state.is_direct_verified() && !is_ble_link { 16 } else { 2 };
                    let step = sess.cwnd_chunks.max(min_stream_cwnd);
                    let end = (cached.next_unsent_chunk + step).min(cached.chunk_cbors.len());
                    for idx in cached.next_unsent_chunk..end { retransmit_cbors.push(( cached.transfer_id,
                            cached.chunk_cbors[idx].clone(), pwf.via_relay_sent, pwf.proximity_only, 0, )); }
                    cached.next_unsent_chunk = end; cached.last_tx = now; pwf.last_tx_at = Some(now); continue; }
                let jitter_seed = (pwf.frame_uid as u8) ^ pid[0];
                let backoff_ms = compute_arq_retry_backoff_ms(sess.pto_ms, u32::from(pwf.tx_attempts), jitter_seed);
                let age_ms = pwf.last_tx_at.map_or(u64::MAX, |t| now.saturating_duration_since(t).as_millis() as u64);
                if age_ms < backoff_ms { continue; }
                let should_expire = evaluate_arq_timeout_and_direct_health_fsm(
                    false,
                    false,
                    0,
                    0,
                    sess.pto_ms,
                    u32::from(pwf.tx_attempts),
                    pwf.queued_at.elapsed().as_secs(),
                )
                .1;
                if should_expire {
                    let _ = transport_fsm.step_autonomous_failure_or_timeout(pid, false);
                    expired_uids.push(pwf.frame_uid); if pwf.active_transfer_id != 0 { expired_tids.push(pwf.active_transfer_id); }
                    continue; } saw_loss_timeout = true; pwf.tx_attempts = pwf.tx_attempts.saturating_add(1);
                pwf.last_tx_at = Some(now); let attempt_u32 = u32::from(pwf.tx_attempts);
                let is_ble_link = LinkMedium::classify(&sess.addr, false).is_proximity_l2();
                let ble_rx_stale = is_ble_link && sess.last_rx_instant.elapsed() > Duration::from_secs(4); let direct_stale =
                    !is_ble_link && sess.last_direct_ip_rx_instant.is_none_or(|t| t.elapsed() > Duration::from_millis(sess.pto_ms * 4));
                let eff_fb = if pwf.proximity_only { None } else { fallback_bridge };
                let force_relay_dual_send = if pwf.proximity_only { false } else if is_ble_link {
                    (pwf.tx_attempts >= 1 || ble_rx_stale) && sess.relay_via.or(eff_fb).is_some() } else {
                    pwf.tx_attempts >= 1 || !sess.is_direct_verified() || direct_stale }; if force_relay_dual_send {
                    pwf.via_relay_sent = true; }
                if let Some(validators) = path_validators {
                    let addr_is_relay = sess.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm_s)
                        || bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm_s)
                        || peer_rendezvous_addrs
                            .get(pid)
                            .is_some_and(|v| v.iter().any(|b| unmap_socket_addr(*b) == norm_s));
                    let (invalidate_direct_peer, _invalidate_relay_via) =
                        crate::verified_transport_fsm::authorize_arq_path_invalidation_kernel(
                            pwf.tx_attempts,
                            is_ble_link,
                            addr_is_relay,
                        );
                    if invalidate_direct_peer {
                        validators.invalidate_remote(sess.addr);
                    }
                }
                let min_retransmit_cwnd = if sess.is_direct_verified() && !is_ble_link { 16 } else { 2 };
                let cwnd_cap = sess.cwnd_chunks.max(min_retransmit_cwnd);
                if let Some(cached) = sess.outbound_transfers.iter_mut().find(|t| t.transfer_id == pwf.active_transfer_id) {
                    cached.last_tx = now; let total = cached.chunk_cbors.len(); let tid = cached.transfer_id;
                    let count = select_arq_retransmit_chunk_count(total, attempt_u32, sess.direct_path_state.is_direct_verified()).min(cwnd_cap);
                    if count == 1 { let idx = usize::from(pwf.tx_attempts).saturating_sub(1) % total; retransmit_cbors.push(( tid,
                            cached.chunk_cbors[idx].clone(), force_relay_dual_send, pwf.proximity_only, attempt_u32, ));
                    } else if count == 2 && total > 2 && pwf.tx_attempts == 1 {
                        retransmit_cbors.push((tid, cached.chunk_cbors[0].clone(), force_relay_dual_send, pwf.proximity_only, attempt_u32));
                        retransmit_cbors.push(( tid, cached.chunk_cbors[total - 1].clone(), force_relay_dual_send,
                            pwf.proximity_only, attempt_u32, )); } else if count > 0 {
                        let start = (usize::from(pwf.tx_attempts).saturating_sub(1) * count) % total; for offset in 0..count {
                            let idx = (start + offset) % total; retransmit_cbors.push(( tid, cached.chunk_cbors[idx].clone(),
                                force_relay_dual_send, pwf.proximity_only, attempt_u32, )); } } } else {
                    let tid = sess.alloc_transfer_id();
                    if let Ok(dgrams) = encode_wire_bytes_into_stealth_datagrams_with_tid_and_policy( sess, tid,
                        &pwf.compressed_payload, None, eff_fb, force_relay_dual_send, pwf.proximity_only, ) {
                        pwf.active_transfer_id = tid; raw_retry_dgrams.extend(dgrams); } } }
            if !expired_uids.is_empty() { pq.retain(|f| !expired_uids.contains(&f.frame_uid)); sess.last_delivery_failed = true;
                if now.saturating_duration_since(sess.last_rx_instant) > Duration::from_secs(20) { expired_dead_pids.push(*pid); } }
            if !expired_tids.is_empty() { sess.outbound_transfers.retain(|t| !expired_tids.contains(&t.transfer_id)); } }
        if saw_loss_timeout { sess.on_arq_loss(); }
        if pending_peer_frames.get(pid).is_some_and(VecDeque::is_empty) { pending_peer_frames.remove(pid); }
        let sess_pto_ms = sess.pto_ms;
        let sess_is_direct_verified = sess.is_direct_verified();
        let sess_has_relay_hop = sess.relay_via.or(fallback_bridge).is_some();
        let untracked_ttl_ms = (sess_pto_ms.saturating_mul(8)).clamp(1_500, 2_200);
        let sgen = sess.session_gen;
        let is_ble_untracked = LinkMedium::classify(&sess.addr, false).is_proximity_l2();
        let untracked_cwnd_cap = sess
            .cwnd_chunks
            .max(if sess_is_direct_verified && !is_ble_untracked { 16 } else { 2 });
        let untracked_direct_stale = !is_ble_untracked
            && sess
                .last_direct_ip_rx_instant
                .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_millis(sess_pto_ms * 4));
        let active_pq = pending_peer_frames.get(pid);
        sess.outbound_transfers.retain_mut(|t| {
            let is_tracked = active_pq
                .is_some_and(|q| q.iter().any(|f| f.active_session_gen == sgen && f.active_transfer_id == t.transfer_id));
            if is_tracked {
                return true;
            }
            let elapsed_ms = now.saturating_duration_since(t.last_tx).as_millis() as u64;
            let jitter_seed = (t.transfer_id as u8) ^ pid[0];
            let backoff_ms = compute_arq_retry_backoff_ms(sess_pto_ms, u32::from(t.tx_attempts), jitter_seed);
            let (action, next_attempts) = crate::verified_transport_fsm::step_untracked_outbound_pto_fsm(
                t.tx_attempts,
                elapsed_ms,
                backoff_ms,
                untracked_ttl_ms,
            );
            if action == crate::verified_transport_fsm::UNTRACKED_ARQ_EVICT {
                return false;
            }
            if action == crate::verified_transport_fsm::UNTRACKED_ARQ_RETRANSMIT && !t.chunk_cbors.is_empty() {
                t.tx_attempts = next_attempts;
                t.last_tx = now;
                let attempt_u32 = u32::from(next_attempts);
                let force_dual = if is_ble_untracked {
                    sess_has_relay_hop
                } else {
                    attempt_u32 >= 1 || !sess_is_direct_verified || untracked_direct_stale
                };
                let total = t.chunk_cbors.len();
                let count = select_arq_retransmit_chunk_count(total, attempt_u32, sess_is_direct_verified)
                    .min(untracked_cwnd_cap);
                let start = (usize::from(next_attempts).saturating_sub(1) * count.max(1)) % total;
                for offset in 0..count {
                    let idx = (start + offset) % total;
                    retransmit_cbors.push((t.transfer_id, t.chunk_cbors[idx].clone(), force_dual, false, attempt_u32));
                }
            }
            true
        });
        for (tid, cbor, force_relay_dual_send, prox_only, attempt_u32) in retransmit_cbors {
            if let Ok(wire) = wrap_stealth_chunk_cbor(sess, &cbor) { let eff_fb = if prox_only { None } else { fallback_bridge };
                let dst_vec = if attempt_u32 == 0 { &mut raw_initial_dgrams } else { &mut raw_retry_dgrams };
                let via_relay = emit_session_wire_with_policy_and_attempt( sess, wire, None, eff_fb, attempt_u32 > 0,
                    force_relay_dual_send && !prox_only, true, prox_only, attempt_u32, dst_vec, );
                if via_relay && let Some(cached) = sess.outbound_transfers.iter_mut().find(|t| t.transfer_id == tid) {
                    cached.sent_via_relay = true; } } } let has_active_arq_for_peer = pending_peer_frames .get(pid)
            .is_some_and(|q| q.iter().any(|f| is_arq_attempt_actively_blocking_park(u32::from(f.tx_attempts))))
            || !sess.inbound_transfers.is_empty(); let ping_due = !sess.is_parked_cold() && has_active_arq_for_peer
            && sess.last_ping_sent.is_none_or(|(_, t, _)| now.saturating_duration_since(t) >= Duration::from_secs(10))
            && now.saturating_duration_since(sess.last_rx_instant) >= Duration::from_secs(5); if ping_due {
            let seq = sess.alloc_ping_seq(); let sid = sess.keys.session_id;
            if let Some(w) = wrap_stealth_sync_arq(sess, &SyncArqMsg::Ping { session_id: sid, seq }) {
                let mut ping_dgrams = Vec::new();
                let via_relay = emit_session_wire_with_relay_fallback(sess, w, None, fallback_bridge, false, false, true, &mut ping_dgrams);
                let ping_permits = transport_fsm.step_autonomous_arq_retry(pid, ping_dgrams.len(), MAX_PERMIT_WIRE_BYTES);
                if !ping_permits.is_empty() {
                    let sent_direct_only = !via_relay && !LinkMedium::classify(&sess.addr, false).is_proximity_l2();
                    sess.last_ping_sent = Some((seq, now, sent_direct_only));
                    outbound.extend(ping_dgrams.into_iter().zip(ping_permits).map(|((d, b), p)| (d, b, p)));
                }
            } }
        if !raw_initial_dgrams.is_empty() {
            outbound.extend(pair_dgrams_with_command_permits(
                transport_fsm,
                None,
                raw_initial_dgrams,
                FRAME_CLASS_STEALTH_OR_ARQ,
            ));
        }
        if !raw_retry_dgrams.is_empty() {
            let retry_permits = transport_fsm.step_autonomous_arq_retry(pid, raw_retry_dgrams.len(), MAX_PERMIT_WIRE_BYTES);
            outbound.extend(raw_retry_dgrams.into_iter().zip(retry_permits).map(|((d, b), p)| (d, b, p)));
        }
    } for pid in expired_dead_pids {
        let _ = st.transport_fsm.step_autonomous_failure_or_timeout(&pid, true);
        if st.remove_session_entry(&pid).is_some() { if let Some(pq) = st.pending_peer_frames.get_mut(&pid) {
                pq.retain(|f| !f.drop_on_disconnect); if pq.is_empty() { st.pending_peer_frames.remove(&pid); } }
            st.remove_bgp_next_hop_peer(&pid); if !disconnected_pids.contains(&pid) { disconnected_pids.push(pid); } } }
    let drained_dissolved: Vec<[u8; 32]> = st .sessions .iter() .filter_map(|(&pid, sess)| { (sess.lifecycle.is_closing()
                && sess.outbound_transfers.is_empty() && !st.pending_peer_frames.get(&pid).is_some_and(|q| !q.is_empty()))
            .then_some(pid) }) .collect();
    for pid in drained_dissolved {
        st.peer_rendezvous_addrs.remove(&pid);
        st.pending_peer_frames.remove(&pid);
        st.verified_peer_witnesses.remove(&pid);
        st.remove_bgp_next_hop_peer(&pid);
        if st.remove_session_entry(&pid).is_some() && !disconnected_pids.contains(&pid) {
            disconnected_pids.push(pid);
        }
    }
    drop(st); for peer_id in disconnected_pids {
        let _ = inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id }); } outbound }
pub(crate) fn collect_due_witness_lease_targets_locked( st: &mut MeshEngineState, now: Instant, opportunistic_only: bool,
) -> Vec<SocketAddr> { const MONO_EPOCH_S: u64 = 1_000_000_000; let elected = elect_active_witness_candidates_locked(st);
    if elected.is_empty() { return Vec::new(); } let horizon_secs = st.nat_horizons.horizon_for(st.current_network_fingerprint);
    let mut id_to_addr: HashMap<[u8; 32], SocketAddr> = HashMap::with_capacity(elected.len());
    let mut leases: Vec<([u8; 32], u64)> = Vec::with_capacity(elected.len()); for cand in elected {
        let lid = witness_lease_id(cand.addr); if let std::collections::hash_map::Entry::Vacant(e) = id_to_addr.entry(lid) {
            e.insert(cand.addr); let last_renewed = st .witness_lease_timestamps .get(&cand.addr)
                .map_or(0, |t| MONO_EPOCH_S.saturating_sub(now.saturating_duration_since(*t).as_secs()));
            leases.push((lid, last_renewed)); } } let due_ids = if opportunistic_only {
        coalesce_opportunistic_on_radio_wake(MONO_EPOCH_S, horizon_secs, &leases) } else {
        coalesce_due_witness_leases(MONO_EPOCH_S, horizon_secs, &leases) }; if due_ids.is_empty() { return Vec::new(); }
    let mut targets = Vec::with_capacity(due_ids.len()); for id in due_ids { if let Some(&addr) = id_to_addr.get(&id) {
            let prev_ts = st.witness_lease_timestamps.insert(addr, now); if let Some(prev) = prev_ts {
                st.pending_witness_renewal_probes.insert(addr, prev); } targets.push(addr); } } targets }
fn mint_periodic_lease_permits_locked(
    st: &mut MeshEngineState,
    targets: &[SocketAddr],
    extra_tags: &[[u8; 32]],
    max_due_elapsed_ms: u64,
) -> Vec<VerifiedEmitPermit> {
    let horizon_s = st.nat_horizons.recommended_keepalive_secs(st.current_network_fingerprint);
    let horizon_ms = clamp_lease_horizon_ms(horizon_s.saturating_mul(1_000));
    let _ = st.transport_fsm.step_update_lease_horizon(horizon_ms);
    let mut slot_ids: Vec<u64> = Vec::with_capacity(MAX_WITNESS_LEASE_SLOTS);
    for (t_idx, &addr) in targets.iter().enumerate() {
        let lid = witness_lease_id(addr);
        let base_id = u64::from_be_bytes([lid[0], lid[1], lid[2], lid[3], lid[4], lid[5], lid[6], lid[7]])
            ^ ((t_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        slot_ids.push(base_id.max(1));
        for (e_idx, et) in extra_tags.iter().enumerate() {
            if slot_ids.len() >= MAX_WITNESS_LEASE_SLOTS {
                break;
            }
            let eid = u64::from_be_bytes([et[0], et[1], et[2], et[3], et[4], et[5], et[6], et[7]])
                ^ base_id.rotate_left(((e_idx & 31) + 1) as u32);
            slot_ids.push(eid.max(1));
        }
        if slot_ids.len() >= MAX_WITNESS_LEASE_SLOTS {
            break;
        }
    }
    let _ = st.transport_fsm.step_sync_witness_leases(&slot_ids);
    let _ = (
        st.transport_fsm.active_lease_count(),
        st.transport_fsm.lease_horizon_ms(),
        st.transport_fsm.current_potential(),
    );
    let wall_ms = st.monotonic_now_ms();
    let next_h = st.transport_fsm.next_lease_horizon_ms();
    let synth_ms = if max_due_elapsed_ms >= horizon_ms {
        next_h.max(wall_ms)
    } else {
        wall_ms
    };
    st.transport_fsm.step_timer_tick(synth_ms)
}

#[cfg(test)]
pub(crate) async fn maintain_coalesced_witness_leases(
    local_pid: [u8; 32], mesh_state: &AsyncMutex<MeshEngineState>, router: &UdpTxRouter, ) -> usize { let now = Instant::now();
    let (bridge_targets, extra_tags, mut permits) = { let mut st = mesh_state.lock().await;
        let horizon_ms = clamp_lease_horizon_ms(
            st.nat_horizons.recommended_keepalive_secs(st.current_network_fingerprint).saturating_mul(1_000),
        );
        let targets = collect_due_witness_lease_targets_locked(&mut st, now, false);
        if targets.is_empty() {
            let _ = st.transport_fsm.step_sync_witness_leases(&[]);
            return 0;
        }
        let extra = st.extra_rendezvous_tags.iter().copied().collect::<Vec<_>>();
        let permits = mint_periodic_lease_permits_locked(&mut st, &targets, &extra, horizon_ms);
        (targets, extra, permits) };
    if permits.is_empty() { return 0; }
    send_rendezvous_register_with_extras(local_pid, router, &bridge_targets, &extra_tags, &mut permits).await;
    bridge_targets.len() }

#[cfg(test)]
pub(crate) async fn maintain_explicit_bootstrap_bridge_leases(
    local_pid: [u8; 32], mesh_state: &AsyncMutex<MeshEngineState>, router: &UdpTxRouter, ) -> usize { let now = Instant::now();
    let (bridge_targets, extra_tags, mut permits) = { let mut st = mesh_state.lock().await;
        let elected = elect_active_witness_candidates_locked(&st);
        let shortfall_above_floor = compute_bootstrap_relay_shortfall(
            sovereign_witnesses_above_relay_floor_count(&st, &elected),
            2,
        );
        let addrs: Vec<SocketAddr> = if should_register_explicit_bootstrap_bridges_locked(&st, &elected) {
            st.bootstrap_bridge_addrs.iter().copied().map(unmap_socket_addr).filter(|norm| !st.is_own_local_endpoint(norm)).collect()
        } else if st.bootstrap_bridge_addrs.is_empty() && shortfall_above_floor > 0 {
            st.peer_rendezvous_addrs .iter() .filter(|(pid, _)| !st.revoked_peers.contains(*pid))
                .flat_map(|(_, v)| v.iter().copied()) .map(unmap_socket_addr) .filter(|norm| !st.is_own_local_endpoint(norm))
                .collect()
        } else {
            return 0;
        };
        if addrs.is_empty() { return 0; }
        let horizon_secs = st.nat_horizons.recommended_keepalive_secs(st.current_network_fingerprint);
        let mut due = Vec::new();
        let mut max_due_elapsed_ms = 0u64;
        for norm in addrs {
            if due.contains(&norm) { continue; }
            let (has_lease, elapsed_s, elapsed_ms) = st
                .witness_lease_timestamps
                .get(&norm)
                .map_or((false, 0, u64::MAX), |t| {
                    let d = now.saturating_duration_since(*t);
                    (true, d.as_secs(), d.as_millis() as u64)
                });
            let is_due = crate::verified_transport_fsm::should_emit_relay_lease_register_kernel(
                st.is_own_local_endpoint(&norm),
                has_lease,
                elapsed_s,
                horizon_secs,
            );
            if is_due {
                max_due_elapsed_ms = max_due_elapsed_ms.max(elapsed_ms);
                let prev_ts = st.witness_lease_timestamps.insert(norm, now);
                if let Some(prev) = prev_ts {
                    st.pending_witness_renewal_probes.insert(norm, prev);
                }
                due.push(norm);
            }
        }
        if due.is_empty() { return 0; }
        let extra = st.extra_rendezvous_tags.iter().copied().collect::<Vec<_>>();
        let permits = mint_periodic_lease_permits_locked(&mut st, &due, &extra, max_due_elapsed_ms);
        (due, extra, permits) };
    if permits.is_empty() { return 0; }
    send_rendezvous_register_with_extras(local_pid, router, &bridge_targets, &extra_tags, &mut permits).await;
    bridge_targets.len() }

pub(crate) async fn maintain_periodic_witness_and_bootstrap_leases(
    local_pid: [u8; 32],
    mesh_state: &AsyncMutex<MeshEngineState>,
    router: &UdpTxRouter,
) -> usize {
    let now = Instant::now();
    let (bridge_targets, extra_tags, mut permits) = {
        let mut st = mesh_state.lock().await;
        let horizon_secs = st.nat_horizons.recommended_keepalive_secs(st.current_network_fingerprint);
        let horizon_ms = clamp_lease_horizon_ms(horizon_secs.saturating_mul(1_000));
        let mut due = collect_due_witness_lease_targets_locked(&mut st, now, false);
        let mut max_due_elapsed_ms = if due.is_empty() { 0 } else { horizon_ms };
        let elected = elect_active_witness_candidates_locked(&st);
        let shortfall_above_floor = compute_bootstrap_relay_shortfall(
            sovereign_witnesses_above_relay_floor_count(&st, &elected),
            2,
        );
        let addrs: Vec<SocketAddr> = if should_register_explicit_bootstrap_bridges_locked(&st, &elected) {
            st.bootstrap_bridge_addrs
                .iter()
                .copied()
                .map(unmap_socket_addr)
                .filter(|norm| !st.is_own_local_endpoint(norm))
                .collect()
        } else if st.bootstrap_bridge_addrs.is_empty() && shortfall_above_floor > 0 {
            st.peer_rendezvous_addrs
                .iter()
                .filter(|(pid, _)| !st.revoked_peers.contains(*pid))
                .flat_map(|(_, v)| v.iter().copied())
                .map(unmap_socket_addr)
                .filter(|norm| !st.is_own_local_endpoint(norm))
                .collect()
        } else {
            Vec::new()
        };
        for norm in addrs {
            if due.contains(&norm) {
                continue;
            }
            let (has_lease, elapsed_s, elapsed_ms) = st
                .witness_lease_timestamps
                .get(&norm)
                .map_or((false, 0, u64::MAX), |t| {
                    let d = now.saturating_duration_since(*t);
                    (true, d.as_secs(), d.as_millis() as u64)
                });
            if crate::verified_transport_fsm::should_emit_relay_lease_register_kernel(
                st.is_own_local_endpoint(&norm),
                has_lease,
                elapsed_s,
                horizon_secs,
            ) {
                max_due_elapsed_ms = max_due_elapsed_ms.max(elapsed_ms);
                let prev_ts = st.witness_lease_timestamps.insert(norm, now);
                if let Some(prev) = prev_ts {
                    st.pending_witness_renewal_probes.insert(norm, prev);
                }
                due.push(norm);
            }
        }
        if due.is_empty() {
            return 0;
        }
        let extra = st.extra_rendezvous_tags.iter().copied().collect::<Vec<_>>();
        let permits = mint_periodic_lease_permits_locked(&mut st, &due, &extra, max_due_elapsed_ms);
        (due, extra, permits)
    };
    if permits.is_empty() {
        return 0;
    }
    send_rendezvous_register_with_extras(local_pid, router, &bridge_targets, &extra_tags, &mut permits).await;
    bridge_targets.len()
}

pub(crate) async fn send_rendezvous_register_if_configured(
    local_pid: [u8; 32], mesh_state: &AsyncMutex<MeshEngineState>, router: &UdpTxRouter, ) { let now = Instant::now();
    let (bridge_targets, extra_tags, mut permits) = { let mut st = mesh_state.lock().await;
        let elected = elect_active_witness_candidates_locked(&st);
        let register_explicit = should_register_explicit_bootstrap_bridges_locked(&st, &elected);
        let shortfall_above_floor = compute_bootstrap_relay_shortfall(
            sovereign_witnesses_above_relay_floor_count(&st, &elected),
            2,
        );
        let mut targets: Vec<SocketAddr> = elected
            .into_iter()
            .map(|c| c.addr)
            .filter(|norm| !st.is_own_local_endpoint(norm))
            .collect();
        if register_explicit {
            for &baddr in &st.bootstrap_bridge_addrs {
                let norm = unmap_socket_addr(baddr);
                if !st.is_own_local_endpoint(&norm) && !targets.contains(&norm) {
                    targets.push(norm);
                }
            }
        }
        if shortfall_above_floor > 0
            && targets.is_empty()
            && st.bootstrap_bridge_addrs.is_empty()
            && st.verified_peer_witnesses.is_empty()
        {
            for (pid, addrs) in &st.peer_rendezvous_addrs {
                if st.revoked_peers.contains(pid) {
                    continue;
                }
                for &addr in addrs {
                    let norm = unmap_socket_addr(addr);
                    if !st.is_own_local_endpoint(&norm) && !targets.contains(&norm) {
                        targets.push(norm);
                    }
                }
            }
        }
        if targets.is_empty() { return; }
        targets.truncate(MAX_WITNESS_LEASE_SLOTS);
        for &addr in &targets { st.witness_lease_timestamps.insert(addr, now); }
        let extra = st.extra_rendezvous_tags.iter().copied().collect::<Vec<_>>();
        let needed = targets.len().saturating_mul(1 + extra.len());
        let permits = mint_command_permit_batch(
            &mut st.transport_fsm,
            None,
            needed,
            MAX_PERMIT_WIRE_BYTES,
            crate::verified_transport_fsm::FRAME_CLASS_LEASE_REGISTER,
        );
        (targets, extra, permits) };
    send_rendezvous_register_with_extras(local_pid, router, &bridge_targets, &extra_tags, &mut permits).await; }
pub(crate) async fn advertise_bgp_routes_to_spine_inner(
    mesh_state: &AsyncMutex<MeshEngineState>, local_pid: [u8; 32], router: &UdpTxRouter, ) {
    let datagrams: Vec<PermittedDatagram> = { let mut st = mesh_state.lock().await;
        let local_as_tag = derive_blinded_bgp_as_tag(&local_pid); let peer_routes: Vec<([u8; 32], SocketAddr)> = st .sessions
            .iter() .filter(|&(&pid, _)| !st.revoked_peers.contains(&pid) && pid != local_pid) .map(|(&pid, sess)| {
                let route_addr = if is_dummy_or_unusable_direct_addr(&sess.addr) { sess.relay_via.unwrap_or(sess.addr) } else { sess.addr };
                (pid, route_addr) }) .collect(); let relay_mode = st.relay_auth.is_relay_server_mode();
        let mut active_peers: Vec<([u8; 32], SocketAddr)> = Vec::with_capacity(peer_routes.len());
        for (pid, route_addr) in peer_routes {
            if !is_dummy_or_unusable_direct_addr(&route_addr) && extract_ble_link_id(&route_addr).is_none() {
                st.record_blinded_route(derive_blinded_relay_target_tag(&pid), route_addr, false, relay_mode);
            }
            active_peers.push((pid, route_addr)); } let now_ms = st.monotonic_now_ms();
        let learned_routes = st
            .bgp_routes
            .all_active_route_records(st.revoked_peers.as_hash_set(), st.peer_trust_plane.as_hash_map(), now_ms);
        if active_peers.is_empty() && learned_routes.is_empty() { return; }
        let standing_candidates: Vec<PeerEndpointEntry> = st.endpoints.standing_entries().cloned().collect();
        let refreshed_spine_ids =
            select_bgp_spine_peer_ids_with_trust(&local_pid, &standing_candidates, &st.sessions, st.peer_trust_plane.as_hash_map());
        for (&pid, sess) in st.sessions.iter_mut() {
            if !sess.role.is_transit_only() {
                sess.adjacency_tier = if refreshed_spine_ids.contains(&pid) {
                    mycelium_bgp::AdjacencyTier::TrustedPeer
                } else {
                    mycelium_bgp::AdjacencyTier::EphemeralDirect
                };
            }
        }
        let elected = elect_active_witness_candidates_locked(&st);
        let sovereign_count = elected.iter().filter(|w| !w.is_bootstrap_fallback && w.unsolicited_inbound_verified).count();
        let allow_bootstrap_fb = compute_bootstrap_relay_shortfall(sovereign_count, 2) > 0;
        let sovereign_witness_addrs: Vec<SocketAddr> = elected
            .into_iter()
            .filter(|w| !w.is_bootstrap_fallback)
            .map(|w| unmap_socket_addr(w.addr))
            .collect();
        let MeshEngineState { transport_fsm, sessions, revoked_peers, peer_rendezvous_addrs, bootstrap_bridge_addrs, arq_notify, .. } = &mut *st;
        let mut out = Vec::new(); let spine_pids: Vec<[u8; 32]> = sessions .iter() .filter(|&(&pid, sess)| {
                !revoked_peers.contains(&pid) && pid != local_pid
                    && (sess.adjacency_tier == mycelium_bgp::AdjacencyTier::TrustedPeer || sess.role.is_transit_only()) })
            .map(|(&pid, _)| pid) .collect(); for target_pid in spine_pids {
            let target_btag = derive_blinded_relay_target_tag(&target_pid);
            let target_as_tag = derive_blinded_bgp_as_tag(&target_pid); let tags_for_peer: Vec<[u8; 32]> = active_peers .iter()
                .filter(|(pid, _)| *pid != target_pid) .map(|(pid, _)| derive_blinded_relay_target_tag(pid))
                .take(MAX_BGP_ANNOUNCED_TAGS) .collect(); let Some(sess) = sessions.get_mut(&target_pid) else { continue; };
            let raw_srtt_ms = if sess.srtt_ms > 0 { sess.srtt_ms as u32 } else if sess.is_direct_verified() { 10 } else { 50 };
            let srtt_ms = (raw_srtt_ms / 16) * 16;
            let med_rtt_ms = mycelium_bgp::compute_med(srtt_ms, 0, false);
            let multi_hop_routes: Vec<BgpTagRouteWire> = learned_routes .iter() .filter_map(|(btag, rec)| { if *btag == target_btag
                        || rec.next_hop_peer_id == target_pid || tags_for_peer.contains(btag)
                        || usize::from(rec.as_path_len) >= mycelium_bgp::MAX_AS_HOPS || rec.as_hops.contains(&target_as_tag)
                        || rec.as_hops.contains(&local_as_tag) { return None; }
                    let mut next_hops = Vec::with_capacity(1 + rec.as_hops.len()); next_hops.push(local_as_tag);
                    next_hops.extend_from_slice(&rec.as_hops); if next_hops.len() > mycelium_bgp::MAX_AS_HOPS { return None; }
                    let has_dup = (0..next_hops.len()).any(|i| next_hops[i + 1..].contains(&next_hops[i]));
                    if !bgp_hop_vector_loop_free_kernel(next_hops.len() as u8, false, has_dup) { return None; }
                    Some(BgpTagRouteWire { tag: *btag, as_hops: next_hops, med_rtt_ms: rec.med_rtt_ms.saturating_add(med_rtt_ms) })
                }) .take(MAX_BGP_ANNOUNCED_TAGS) .collect(); if tags_for_peer.is_empty() && multi_hop_routes.is_empty() { continue;
            } let frame = MeshSyncFrame::BgpRouteAnnounceFrame { reachable_blinded_tags: tags_for_peer, as_path_len: 1, med_rtt_ms,
                multi_hop_routes, }; let Ok(wire_payload) = encode_sync_frame_wire(&frame) else { continue; };
            let norm_target_addr = unmap_socket_addr(sess.addr);
            let fallback_bridge = peer_rendezvous_addrs
                .get(&target_pid)
                .and_then(|v| v.iter().copied().find(|a| unmap_socket_addr(*a) != norm_target_addr))
                .or_else(|| sovereign_witness_addrs.iter().copied().find(|a| *a != norm_target_addr))
                .or_else(|| {
                    allow_bootstrap_fb
                        .then(|| bootstrap_bridge_addrs.iter().copied().find(|a| unmap_socket_addr(*a) != norm_target_addr))
                        .flatten()
                });
            if let Ok(dgrams) = encode_wire_bytes_into_stealth_datagrams(sess, &wire_payload, None, fallback_bridge) {
                out.extend(dgrams); } }
        if !out.is_empty() {
            arq_notify.notify_one();
        }
        pair_dgrams_with_command_permits(transport_fsm, None, out, FRAME_CLASS_STEALTH_OR_ARQ)
    };
    for (dst, dgram, permit) in datagrams { router.send_permitted(permit, &dgram, dst).await; } }
pub(crate) async fn maintain_bgp_spine_and_hibernate_inner(
    mesh_state: &AsyncMutex<MeshEngineState>, local_pid: [u8; 32], router: &UdpTxRouter,
    inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>, advertise_routes: bool, ) -> usize {
    let now_s = spacetime_s_from_atomic(&router.mesh_clock_offset_ms); let (hibernated, disconnected_pids) = {
        let mut st = mesh_state.lock().await; let now = Instant::now(); let mut evicted = evict_dead_sessions_locked(&mut st, now);
        let _ = prune_expired_disconnected_pending_frames_locked(&mut st, now);
        st.prune_expired_rendezvous_routes();
        let _ = st.prune_expired_endpoints(now_s);
        let candidates: Vec<PeerEndpointEntry> = st.endpoints.standing_entries().cloned().collect();
        let spine_ids = select_bgp_spine_peer_ids_with_trust(&local_pid, &candidates, &st.sessions, st.peer_trust_plane.as_hash_map());
        let idle_cutoff = Duration::from_secs(mycelium_bgp::EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS); let mut to_hibernate = Vec::new();
        let MeshEngineState { sessions, pending_peer_frames, .. } = &mut *st; for (&pid, sess) in sessions.iter_mut() {
            if !sess.role.is_transit_only() { sess.adjacency_tier = if spine_ids.contains(&pid) {
                    mycelium_bgp::AdjacencyTier::TrustedPeer } else { mycelium_bgp::AdjacencyTier::EphemeralDirect }; }
            let has_pending = pending_peer_frames.get(&pid).is_some_and(|q| !q.is_empty());
            if sess.adjacency_tier == mycelium_bgp::AdjacencyTier::EphemeralDirect && !sess.role.is_transit_only()
                && sess.outbound_transfers.is_empty() && !has_pending && sess.last_app_traffic_instant.elapsed() >= idle_cutoff {
                to_hibernate.push(pid); } } let count = to_hibernate.len(); for pid in to_hibernate {
            st.verified_peer_witnesses.remove(&pid);
            if st.remove_session_entry(&pid).is_some() && !evicted.contains(&pid) { evicted.push(pid); } } (count, evicted) };
    for peer_id in disconnected_pids { let _ = inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id }); }
    if advertise_routes { advertise_bgp_routes_to_spine_inner(mesh_state, local_pid, router).await; } hibernated }
struct ProbeWaiterCleanupGuard {
    mesh_state: Arc<AsyncMutex<MeshEngineState>>,
    peer_id: [u8; 32],
    waiter_gen: u64,
    active: bool,
}
impl Drop for ProbeWaiterCleanupGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let pid = self.peer_id;
        let wgen = self.waiter_gen;
        if let Ok(mut st) = self.mesh_state.try_lock() {
            st.cleanup_probe_waiter_if_gen(&pid, wgen);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let ms = Arc::clone(&self.mesh_state);
            handle.spawn(async move {
                ms.lock().await.cleanup_probe_waiter_if_gen(&pid, wgen);
            });
        }
    }
}
/// Unified direct/unsolicited reachability prober running strictly through [`SocketPool`] +
/// [`mycelium_nat::SansIoPathValidator`] (`next_probe_action`, bounded `MAX_PATH_PROBES`,
/// verified nonce + responder proof, and a hard `600 ms` deadline — zero ephemeral sockets).
pub(crate) async fn probe_unsolicited_inbound_once(
    target_peer_id: [u8; 32], target_addr: SocketAddr, expected_binding_gen: u64,
    mesh_state: Arc<AsyncMutex<MeshEngineState>>, router: UdpTxRouter,
) -> bool { let target = unmap_socket_addr(target_addr);
    if !LinkMedium::classify(&target, false).supports_ip_probing()
        || router.path_validators.current_binding_gen() != expected_binding_gen { return false; }
    let mut probe_nonce = [0u8; 16]; if fill_random_bytes(&mut probe_nonce).is_err() { return false; }
    let Some(wire) = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe { probe_nonce }) else { return false; };
    let waiter_gen = alloc_waiter_gen();
    let (tx_wait, mut rx_wait) = oneshot::channel::<bool>(); { let mut st = mesh_state.lock().await;
        if router.path_validators.current_binding_gen() != expected_binding_gen
            || st.revoked_peers.contains(&target_peer_id) || st.is_own_local_endpoint(&target) { return false; }
        let Some(sess) = st.sessions.get_mut(&target_peer_id) else { return false; };
        if !(sess.is_direct_verified() || sess.relay_via.is_none()) { return false; }
        sess.record_probe_nonce(probe_nonce, target, Instant::now());
        st.register_probe_waiter(target_peer_id, waiter_gen, tx_wait); }
    let mut guard = ProbeWaiterCleanupGuard {
        mesh_state: Arc::clone(&mesh_state),
        peer_id: target_peer_id,
        waiter_gen,
        active: true,
    };
    let candidates = router .socket_pool .read() .ok()
        .map(|pool| pool.candidate_slot_ids_for(target, router.relay_auth.is_relay_server_mode())) .unwrap_or_default();
    if candidates.is_empty() { return false; }
    let hard_deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    if let Some(win_slot) = router.path_validators.winning_slot_for(target) {
        if router.path_validators.current_binding_gen() != expected_binding_gen { return false; }
        let permit_opt = {
            let mut st = mesh_state.lock().await;
            st.transport_fsm.step_autonomous_probe_emit(&target_peer_id, probe_nonce, MAX_PERMIT_WIRE_BYTES)
        };
        if let Some(permit) = permit_opt {
            let _ = router.send_slot_permitted(permit, win_slot, &wire, target).await;
        }
        return match tokio::time::timeout_at(hard_deadline, &mut rx_wait).await {
            Ok(Ok(ok)) => { guard.active = false; ok }
            _ => false,
        };
    }
    let hard_deadline_ms = router.path_validators.now_ms().saturating_add(600); let mut first_round = true; loop {
        if router.path_validators.current_binding_gen() != expected_binding_gen { return false; }
        if let Some(action) = router.path_validators.next_probe_action(&candidates, target, hard_deadline_ms, first_round) {
            first_round = false; if let Some(slot_id) = SlotId::from_u8(action.path.slot_id) {
                let permit_opt = {
                    let mut st = mesh_state.lock().await;
                    st.transport_fsm.step_autonomous_probe_emit(&target_peer_id, probe_nonce, MAX_PERMIT_WIRE_BYTES)
                };
                if let Some(permit) = permit_opt {
                    let _ = router.send_slot_permitted(permit, slot_id, &wire, target).await;
                }
            } }
        let rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now()); if rem.is_zero() { return false; }
        let step = rem.min(Duration::from_millis(DEFAULT_PATH_PROBE_INTERVAL_MS));
        match tokio::time::timeout(step, &mut rx_wait).await { Ok(Ok(ok)) => { guard.active = false; return ok; }
            Ok(Err(_)) => return false, Err(_) => { if tokio::time::Instant::now() >= hard_deadline { return false; } } } } }
pub(crate) fn push_rate_limited_discovery(
    st: &mut MeshEngineState, relay_mode: bool, outbound: &mut Vec<PermittedDatagram>, dst: SocketAddr, msg: &DiscoveryWireMsg,
) {
    if st.available_relay_tokens_for(dst, relay_mode, Instant::now()).0 > 0
        && let Some(pkt) = encode_discovery_bytes(msg)
        && let Some(permit) = st
            .transport_fsm
            .step_authenticated_or_command_emit(None, 1, MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DISCOVERY_OR_PROBE)
            .pop()
    {
        st.consume_relay_token_for(dst);
        outbound.push((dst, pkt, permit));
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_wire_discovery(
    st: &mut MeshEngineState, inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>, relay_mode: bool, relay_egress_allowed: bool,
    src_inv: bool, src_addr: SocketAddr, body: &[u8], local_peer_id: [u8; 32], _local_port: u16, spacetime_now_s: u64,
    relayed_ctx: Option<RelayedHopCtx>, outbound: &mut Vec<PermittedDatagram>,
    wake_tickets: &mut Vec<(LivePairTicket, VerifiedWakeDialPermit)>,
) -> bool {
    let Ok(dmsg) = ciborium::from_reader::<DiscoveryWireMsg, _>(body) else {
        let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
        return false;
    };
    let mut authenticated_rx = false; match dmsg {
        DiscoveryWireMsg::FriendPresenceBeacon { beacon_nonce, friend_tags, advertised_addr } => { let probe_addr = advertised_addr
                .as_deref() .and_then(|s| s.parse::<SocketAddr>().ok()) .filter(|a| !st.is_own_local_endpoint(a))
                .unwrap_or(src_addr); if st.is_own_local_endpoint(&probe_addr) { return false; }
            let matched: Vec<PeerEndpointEntry> = st .endpoints .standing_entries() .filter(|ep| {
                    if st.revoked_peers.contains(&ep.peer_id) || ep.peer_id == local_peer_id { return false; }
                    let expected_full = blake3::keyed_hash(&ep.reconnect_key, &beacon_nonce); let mut expected8 = [0u8; 8];
                    expected8.copy_from_slice(&expected_full.as_bytes()[..8]);
                    friend_tags.iter().any(|tag| bool::from(tag.ct_eq(&expected8))) }) .cloned() .collect();
            authenticated_rx = !matched.is_empty(); let witness_specs: Vec<String> = elect_active_witness_candidates_locked(st)
                .into_iter() .filter(|c| !c.is_bootstrap_fallback) .map(|c| c.addr.to_string()) .collect(); for ep in matched {
                st.clear_wake_dial_backoff(&ep.peer_id);
                let needs_rehandshake = if let Some(sess) = st.sessions.get(&ep.peer_id) {
                    let _ = inbound_tx.send(InboundMeshEvent::FriendPresenceReconnected { peer_id: ep.peer_id, probe_addr });
                    probe_addr != sess.addr || sess.last_rx_instant.elapsed() > Duration::from_secs(4) } else { true };
                if needs_rehandshake && !wake_tickets.iter().any(|(w, _)| w.peer_id_array() == ep.peer_id) {
                    let mut t = build_endpoint_reconnect_ticket(&ep, Vec::new(), Some(probe_addr.to_string()));
                    t.bridges = PeerEndpointTable::select_dial_bridges( &st.bootstrap_bridge_specs, &ep.peer_bridges,
                        &st.bootstrap_bridge_addrs, &witness_specs, );
                    let wpermit = st.transport_fsm.step_explicit_wake_dial(ep.peer_id);
                    wake_tickets.push((t, wpermit)); } } }
        DiscoveryWireMsg::RendezvousRegister { blinded_target_tag, timestamp_s, reflect_req, auth_digest, slot_vk, sig_r, sig_s } => {
            if blinded_target_tag == derive_blinded_relay_target_tag(&local_peer_id) {
                st.relay_auth.telemetry().record_rendezvous_rejected();
                return false;
            }
            let route_ttl = Duration::from_secs(NAT_HORIZON_MAX_SECS.saturating_add(60));
            let (pinned_last_ts_s, same_slot_vk, slot_lease_active) = st .rendezvous_routes .get(&blinded_target_tag)
                .and_then(|entries| {
                    entries.iter().find(|e| e.is_direct_registration && e.updated_at.elapsed() < route_ttl && e.slot_vk != [0u8; 32])
                }) .map_or((0, true, false), |pinned| (pinned.last_timestamp_s, bool::from(pinned.slot_vk.ct_eq(&slot_vk)), true));
            let (admit, effective_slot_vk) = if slot_vk != [0u8; 32] {
                let pop_ok = verify_rendezvous_register_proof(&slot_vk, &blinded_target_tag, timestamp_s, reflect_req, &sig_r, &sig_s);
                let window_ok = admit_timed_window_and_slot_pin_fsm(
                    spacetime_now_s,
                    timestamp_s,
                    RENDEZVOUS_REGISTER_MAX_SKEW_SECS,
                    pinned_last_ts_s,
                    false,
                    slot_lease_active,
                    same_slot_vk,
                );
                (pop_ok && window_ok && relay_egress_allowed, slot_vk)
            } else {
                let skew_ok = timestamp_s.abs_diff(spacetime_now_s) <= RENDEZVOUS_REGISTER_MAX_SKEW_SECS;
                let digest_ok = bool::from(
                    auth_digest.ct_eq(&compute_legacy_rendezvous_auth_digest(&blinded_target_tag, timestamp_s)),
                );
                (!slot_lease_active && skew_ok && digest_ok && relay_egress_allowed, [0u8; 32])
            };
            if admit {
                authenticated_rx = true;
                st.relay_auth.telemetry().record_rendezvous_admitted();
                st.record_blinded_route_with_slot(blinded_target_tag, src_addr, true, relay_mode, effective_slot_vk, timestamp_s);
                st.bump_neighbor_flux_in(src_addr);
                if reflect_req {
                    let before_len = outbound.len();
                    push_rate_limited_discovery(
                        st,
                        relay_mode,
                        outbound,
                        src_addr,
                        &DiscoveryWireMsg::PeerStunPong { observed_addr: src_addr.to_string() },
                    );
                    if outbound.len() > before_len {
                        st.relay_auth.telemetry().record_stun_pong();
                    }
                }
            } else {
                let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                st.relay_auth.telemetry().record_rendezvous_rejected();
            }
        }
        DiscoveryWireMsg::PeerStunPong { observed_addr } => { let norm_src = unmap_socket_addr(src_addr);
            let expected_responder = st.witness_lease_timestamps.contains_key(&norm_src)
                || st.pending_witness_renewal_probes.contains_key(&norm_src)
                || st.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm_src)
                || st.verified_peer_witnesses.values().any(|w| unmap_socket_addr(*w) == norm_src)
                || st.addr_to_peer.contains_key(&norm_src); if !expected_responder { return false; }
            if let Ok(obs) = observed_addr.parse::<SocketAddr>() { authenticated_rx = true; let norm_obs = unmap_socket_addr(obs);
                let net_fp = st.current_network_fingerprint; if st.last_stun_net_fp != net_fp { st.last_stun_net_fp = net_fp;
                    st.assured_nat_targets.clear(); st.pending_nat_assure.clear(); st.pending_witness_renewal_probes.clear(); }
                let prev_obs =
                    st.stun_observations.iter().find(|o| o.responder_ip == norm_src.ip()).map(|o| unmap_socket_addr(o.reflexive_addr));
                let has_prior_obs = prev_obs.is_some(); let port_changed = prev_obs.is_some_and(|p| p != norm_obs);
                let prev_probe = st.pending_witness_renewal_probes.remove(&norm_src);
                let elapsed_s = prev_probe.map_or(0, |p| p.elapsed().as_secs()); let cur_h = st.nat_horizons.horizon_for(net_fp);
                let already_assured = st.assured_nat_targets.contains(&norm_src);
                let (advance_horizon, send_assure) = evaluate_stun_pong_horizon_and_assure_fsm(
                    has_prior_obs,
                    port_changed,
                    prev_probe.is_some(),
                    elapsed_s,
                    cur_h,
                    already_assured,
                );
                if port_changed { st.nat_horizons.observe_binding_drop(net_fp);
                } else if advance_horizon {
                    st.nat_horizons.observe_clean_renewal(net_fp); }
                let _ = st.transport_fsm.step_update_lease_horizon(
                    st.nat_horizons.recommended_keepalive_secs(net_fp).saturating_mul(1_000),
                );
                if send_assure { st.assured_nat_targets.insert(norm_src);
                    let rvz_master = st.rvz_master_secret; if let Some(pkt) =
                        build_rendezvous_register_wire(&rvz_master, derive_blinded_relay_target_tag(&local_peer_id), spacetime_now_s, false)
                    { st.pending_nat_assure.retain(|(a, _, _)| *a != src_addr); if st.pending_nat_assure.len() < MAX_PENDING_NAT_ASSURE {
                            st.pending_nat_assure.push((src_addr, pkt, Instant::now() + Duration::from_millis(NAT_ASSURE_STREAM_DELAY_MS)));
                            st.arq_notify.notify_one(); } } } st.record_observed_reflexive_addr(Some(norm_src.ip()), norm_obs); } }
        DiscoveryWireMsg::HolePunchPing { punch_nonce } => {
            if crate::verified_transport_fsm::authorize_hole_punch_reply_kernel(
                relay_mode,
                st.simulate_strict_nat_unsolicited_drop,
                relay_egress_allowed,
            ) {
                let norm_src = unmap_socket_addr(src_addr);
                push_rate_limited_discovery(
                    st,
                    relay_mode,
                    outbound,
                    src_addr,
                    &DiscoveryWireMsg::HolePunchPong {
                        punch_nonce,
                        observed_addr: Some(norm_src.to_string()),
                        responder_proof: compute_reachability_pong_proof(&local_peer_id, &punch_nonce),
                    },
                );
            }
        }
        DiscoveryWireMsg::HolePunchPong { punch_nonce, observed_addr, responder_proof } => {
            let proof_matches_self =
                bool::from(responder_proof.ct_eq(&compute_reachability_pong_proof(&local_peer_id, &punch_nonce)));
            let matched_target_pid =
                st.verify_pending_hole_punch_nonce(&punch_nonce, src_addr, &responder_proof);
            let src_is_relay = match matched_target_pid {
                Some(ref pid) => {
                    let sess_via = st.sessions.get(pid).and_then(|s| s.relay_via);
                    st.is_dedicated_or_target_relay(pid, sess_via.as_slice(), &src_addr)
                }
                None => st.is_known_relay_endpoint(&src_addr),
            };
            if !crate::verified_transport_fsm::authorize_hole_punch_direct_promotion_kernel(
                relay_mode || relayed_ctx.is_some(),
                src_inv,
                src_is_relay,
                proof_matches_self,
                matched_target_pid.is_some(),
            ) {
                let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                return false;
            }
            st.record_verified_punch_addr(src_addr);
            authenticated_rx = true;
            if let Some(obs) = observed_addr.and_then(|s| s.parse::<SocketAddr>().ok()) {
                st.record_observed_reflexive_addr(Some(unmap_socket_addr(src_addr).ip()), obs);
            }
        }
        DiscoveryWireMsg::UnsolicitedReachabilityProbe { probe_nonce } => {
            if !st.simulate_strict_nat_unsolicited_drop && relay_egress_allowed { push_rate_limited_discovery( st, relay_mode,
                    outbound, src_addr, &DiscoveryWireMsg::UnsolicitedReachabilityPong { probe_nonce,
                        observed_addr: Some(unmap_socket_addr(src_addr).to_string()),
                        responder_proof: compute_reachability_pong_proof(&local_peer_id, &probe_nonce), }, ); } }
        DiscoveryWireMsg::UnsolicitedReachabilityPong { probe_nonce, observed_addr, responder_proof } => {
            if bool::from(responder_proof.ct_eq(&compute_reachability_pong_proof(&local_peer_id, &probe_nonce))) { return false; }
            let norm_src = unmap_socket_addr(src_addr);
            if relayed_ctx.is_none()
                && LinkMedium::classify(&norm_src, false).supports_ip_probing()
            {
                let now = Instant::now();
                let mut matched_candidate: Option<([u8; 32], [u8; 16], Instant)> = None;
                for (&pid, sess) in &st.sessions {
                    if st.revoked_peers.contains(&pid) {
                        continue;
                    }
                    let matched_nonce_and_time = sess
                        .expected_probe_nonce
                        .into_iter()
                        .chain(sess.recent_probe_nonces.iter().copied())
                        .find_map(|(expected_nonce, expected_addr, sent_at)| {
                            (bool::from(expected_nonce.ct_eq(&probe_nonce))
                                && now.saturating_duration_since(sent_at) <= Duration::from_secs(10)
                                && norm_src == unmap_socket_addr(expected_addr))
                            .then_some((expected_nonce, sent_at))
                        });
                    if let Some((expected_nonce, sent_at)) = matched_nonce_and_time {
                        let expected_proof = compute_reachability_pong_proof(&pid, &probe_nonce);
                        if bool::from(responder_proof.ct_eq(&expected_proof)) {
                            matched_candidate = Some((pid, expected_nonce, sent_at));
                            break;
                        }
                    }
                }
                if let Some((pid, _, _)) = matched_candidate {
                    let sess_via = st.sessions.get(&pid).and_then(|s| s.relay_via);
                    if st.is_dedicated_or_target_relay(&pid, sess_via.as_slice(), &norm_src) {
                        matched_candidate = None;
                    }
                }
                let mut addr_migration: Option<([u8; 32], SocketAddr, SocketAddr)> = None;
                let mut verified_peer: Option<([u8; 32], SocketAddr)> = None;
                if let Some((pid, expected_nonce, sent_at)) = matched_candidate {
                    if let Some(sess) = st.sessions.get_mut(&pid)
                        && unmap_socket_addr(sess.addr) != norm_src
                    {
                        addr_migration = Some((pid, sess.addr, norm_src));
                        sess.addr = norm_src;
                    }
                    if st.promote_session_verified_direct_with_witness(pid, expected_nonce, probe_nonce, norm_src, false, true)
                        && let Some(sess) = st.sessions.get_mut(&pid)
                    {
                        sess.unsolicited_inbound_verified = true;
                        sess.last_delivery_failed = false;
                        sess.probe_state = ProbeState::Idle;
                        sess.clear_probe_nonces();
                        sess.last_ip_rx_instant = Some(now);
                        sess.last_direct_ip_rx_instant = Some(now);
                        sess.last_direct_outbound_ok_instant = Some(now);
                        if !is_dummy_or_unusable_direct_addr(&norm_src) {
                            sess.ip_fallback_addr = Some(norm_src);
                        }
                        sess.record_rtt_sample_ms(now.saturating_duration_since(sent_at).as_millis() as u64);
                        verified_peer = Some((pid, norm_src));
                    }
                }
                if let Some((pid, old_addr, new_addr)) = addr_migration {
                    st.remove_addr_to_peer_if_owner(old_addr, &pid);
                    st.insert_addr_to_peer(new_addr, pid);
                }
                if let Some((vpid, vaddr)) = verified_peer {
                    authenticated_rx = true;
                    if let Some(obs) = observed_addr.and_then(|s| s.parse::<SocketAddr>().ok()) {
                        st.record_observed_reflexive_addr(Some(norm_src.ip()), obs);
                    }
                    if let Some(waiters) = st.unsolicited_probe_waiters.remove(&vpid) {
                        for (_, tx) in waiters {
                            let _ = tx.send(true);
                        }
                    }
                    if !is_dummy_or_unusable_direct_addr(&vaddr)
                        && !classify_socket_addr_for_relay(&vaddr).0
                        && (!classify_socket_addr_for_relay(&vaddr).1 || vaddr.ip().is_loopback())
                    {
                        st.verified_peer_witnesses.insert(vpid, vaddr);
                        if !classify_socket_addr_for_relay(&vaddr).2 {
                            let _ = st.witness_lease_timestamps.get_or_insert_with(vaddr, Instant::now);
                        }
                    }
                    let fp = st.current_network_fingerprint;
                    st.dcutr_symmetric_cooldowns.remove(&(fp, vpid));
                    st.arq_notify.notify_one();
                }
            } }
        DiscoveryWireMsg::BlindTransitBeacon { peer_id, custody_beacon, advertised_port } => {
            if peer_id == local_peer_id || st.revoked_peers.contains(&peer_id) || st.sessions.contains_key(&peer_id) { return false;
            } let active_transit_count = st.sessions.values().filter(|s| s.role.is_transit_only()).count();
            let sovereign_spine_count = st .sessions .values()
                .filter(|s| !s.role.is_transit_only() && s.adjacency_tier == mycelium_bgp::AdjacencyTier::TrustedPeer) .count();
            let local_digest = l2_beacon_rolling_digest_128(&st.local_custody_beacon);
            let novel_beacon = should_open_proximity_sync_for_beacon(local_digest, &custody_beacon);
            if evaluate_transit_role_and_peering_fsm(
                PEER_ROLE_SOCIAL,
                false,
                false,
                false,
                st.allows_blind_transit,
                active_transit_count,
                sovereign_spine_count,
                novel_beacon,
            )
            .1
            { st.record_pending_blind_transit_peer(peer_id, Instant::now()); let peer_addr = if advertised_port != 0 {
                    SocketAddr::new(unmap_socket_addr(src_addr).ip(), advertised_port) } else { unmap_socket_addr(src_addr) };
                if !st.is_own_local_endpoint(&peer_addr) && !is_dummy_or_unusable_direct_addr(&peer_addr)
                    && !st.discovery_targets.contains(&peer_addr) { if st.discovery_targets.len() >= MAX_DISCOVERY_TARGETS {
                        st.discovery_targets.remove(0); } st.discovery_targets.push(peer_addr); } } } } authenticated_rx }
/// Outcome returned by [`handle_wire_social_relay`] to `transport/mod.rs` so inner unwrapped
/// packets dispatch without creating an import cycle back into `mod.rs`.
pub(crate) enum RelayHandleOutcome { Handled, UnwrappedInner(RelayedHopCtx, Vec<u8>), } #[allow(clippy::too_many_arguments)]
pub(crate) fn handle_wire_social_relay(
    st: &mut MeshEngineState, relay_auth: &RelayAuthContext, relay_mode: bool, allow_loopback: bool, src_is_public_wan: bool,
    src_inv: bool, relay_egress_allowed: bool, src_addr: SocketAddr, body: &[u8], local_peer_id: [u8; 32], local_port: u16,
    outbound: &mut Vec<PermittedDatagram>, ) -> RelayHandleOutcome {
    let src_addr = unmap_socket_addr(src_addr);
    let Ok(rel) = ciborium::from_reader::<SocialRelayPacket, _>(body) else {
        let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
        relay_auth.telemetry().record_social_dropped_invalid();
        return RelayHandleOutcome::Handled;
    };
    if rel.frag_total == 0 || rel.frag_total > 16 || rel.frag_idx >= rel.frag_total || rel.inner_slice.len() > MAX_RELAY_INNER_SLICE {
        let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
        relay_auth.telemetry().record_social_dropped_invalid();
        return RelayHandleOutcome::Handled;
    }
    if relay_mode && src_inv {
        let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
        relay_auth.telemetry().record_social_dropped_invalid();
        return RelayHandleOutcome::Handled;
    }
    let my_blind_tag = derive_blinded_relay_target_tag(&local_peer_id);
    let reply_blinded_tag = derive_blinded_return_tag(&rel.ephem_return_token);
    let sender_revoked = st.addr_to_peer.get(&src_addr).is_some_and(|pid| st.revoked_peers.contains(pid));
    if sender_revoked {
        relay_auth.telemetry().record_social_dropped_invalid();
        return RelayHandleOutcome::Handled;
    }
    let frag_key = (rel.packet_id, rel.frag_idx);
    let already_seen = st.seen_relay_frags.contains(&frag_key);
    // Segregate transit `reply_blinded_tag`s into `ephemeral_return_routes` so they never evict
    // or pollute authenticated `rendezvous_routes`!
    if relay_egress_allowed {
        st.record_ephemeral_return_route(reply_blinded_tag, src_addr, rel.ttl >= MAX_ROUTED_RELAY_TTL);
    }
    st.bump_neighbor_flux_in(src_addr);
    let is_for_us = rel.blinded_target_tag == my_blind_tag
        || rel.blinded_target_tag == derive_blinded_return_tag(&st.responder_ephem_return_token)
        || st.local_return_tags.contains(&rel.blinded_target_tag) || st.extra_rendezvous_tags.contains(&rel.blinded_target_tag);
    if is_for_us {
        relay_auth.telemetry().record_social_delivered_local();
        if already_seen { return RelayHandleOutcome::Handled; } st.record_seen_relay_frag(frag_key);
        let resp_ret_tok = st.responder_ephem_return_token;
        let rctx = RelayedHopCtx { via_addr: src_addr, reply_blinded_tag, local_ephem_return_token: resp_ret_tok };
        if rel.frag_total == 1 { return RelayHandleOutcome::UnwrappedInner(rctx, rel.inner_slice); }
        let collector = st.get_or_insert_relay_reassembly(rel.packet_id, rel.frag_total);
        if let Some(full_inner) = collector.insert(rel.frag_idx, rel.inner_slice) { st.remove_relay_reassembly(&rel.packet_id);
            return RelayHandleOutcome::UnwrappedInner(rctx, full_inner); } return RelayHandleOutcome::Handled; }
    let (eff_tokens, src_tokens, agg_tokens) = st.available_relay_tokens_for(src_addr, relay_mode, Instant::now());
    let is_allowed_egress =
        |dst: &SocketAddr| -> bool { relay_egress_ok(relay_auth, relay_mode, allow_loopback, src_is_public_wan, local_port, dst) };
    let session_match_dst = st.sessions.values().find_map(|s| { if !st.revoked_peers.contains(&s.peer_id)
            && !st.peer_is_trust_bad(&s.peer_id) && derive_blinded_relay_target_tag(&s.peer_id) == rel.blinded_target_tag
            && unmap_socket_addr(s.addr) != src_addr && is_allowed_egress(&s.addr) { Some(unmap_socket_addr(s.addr)) } else { None } });
    let route_ttl = Duration::from_secs(NAT_HORIZON_MAX_SECS.saturating_add(60));
    let mut known_route_dsts: Vec<SocketAddr> = Vec::new(); if let Some(sdst) = session_match_dst { known_route_dsts.push(sdst); }
    if let Some(&(ephem_dst, ephem_ts, _)) = st.ephemeral_return_routes.get(&rel.blinded_target_tag) && unmap_socket_addr(ephem_dst) != src_addr
        && ephem_ts.elapsed() < route_ttl && !st.addr_to_peer.get(&ephem_dst).is_some_and(|p| st.peer_is_trust_bad(p))
        && is_allowed_egress(&ephem_dst) && !known_route_dsts.contains(&ephem_dst) { known_route_dsts.push(ephem_dst); }
    if let Some(entries) = st.rendezvous_routes.get(&rel.blinded_target_tag) { for e in entries { let norm_e = unmap_socket_addr(e.addr);
            if norm_e != src_addr
                && e.updated_at.elapsed() < route_ttl && !st.addr_to_peer.get(&norm_e).is_some_and(|p| st.peer_is_trust_bad(p))
                && is_allowed_egress(&norm_e) && !known_route_dsts.contains(&norm_e) { known_route_dsts.push(norm_e);
                if known_route_dsts.len() >= MAX_RENDEZVOUS_SLOTS_PER_TAG { break; } } } }
    for bgp_dst in st.top_bgp_next_hop_addrs(&rel.blinded_target_tag) {
        let norm_bgp = unmap_socket_addr(bgp_dst);
        if norm_bgp != src_addr && is_allowed_egress(&norm_bgp) && !known_route_dsts.contains(&norm_bgp) {
            known_route_dsts.push(norm_bgp); if known_route_dsts.len() >= MAX_RENDEZVOUS_SLOTS_PER_TAG { break; } } }
    let has_known_route = !known_route_dsts.is_empty();
    let max_ttl_for_mode = if has_known_route { MAX_ROUTED_RELAY_TTL } else { MAX_BLIND_RELAY_TTL };
    let clamped_ttl = rel.ttl.min(max_ttl_for_mode); let mut candidates: Vec<([u8; 32], SocketAddr)> = Vec::new();
    if has_known_route { for kdst in known_route_dsts { candidates.push((rel.blinded_target_tag, kdst)); } } else {
        let mut seen_addrs: HashSet<SocketAddr> = HashSet::new(); let mut sovereign_sessions = 0usize;
        for (&npid, sess) in &st.sessions { let trust = st.peer_trust_entry_or_default(&npid);
            if !st.revoked_peers.contains(&npid) && !trust.is_bad && trust.holds_relay_cap {
                if sess.unsolicited_inbound_verified && !sess.role.is_transit_only() {
                    sovereign_sessions = sovereign_sessions.saturating_add(1); }
                let norm_sa = unmap_socket_addr(sess.addr);
                if norm_sa != src_addr && is_allowed_egress(&norm_sa) && seen_addrs.insert(norm_sa) {
                    candidates.push((derive_blinded_relay_target_tag(&npid), norm_sa)); } } }
        if !relay_mode { for (&btag, entries) in &st.rendezvous_routes { for entry in entries { let raddr = unmap_socket_addr(entry.addr);
                    if raddr != src_addr && entry.updated_at.elapsed() < route_ttl
                        && !st.addr_to_peer.get(&raddr).is_some_and(|p| st.peer_is_trust_bad(p)) && is_allowed_egress(&raddr)
                        && seen_addrs.insert(raddr) { candidates.push((btag, raddr)); } } } }
        if compute_bootstrap_relay_shortfall(sovereign_sessions, 2) > 0 { for &baddr in &st.bootstrap_bridge_addrs {
                let norm_b = unmap_socket_addr(baddr);
                if norm_b != src_addr && is_allowed_egress(&norm_b) && seen_addrs.insert(norm_b) {
                    candidates.push((*blake3::hash(norm_b.to_string().as_bytes()).as_bytes(), norm_b)); } } } }
    let had_candidates = !candidates.is_empty();
    let outbound_before = outbound.len();
    let (hop_allow, hop_next_ttl_u64) = evaluate_relay_hop_gate(already_seen, u64::from(clamped_ttl));
    let (planned_fanout, next_ttl) =
        compute_social_relay_plan(has_known_route, candidates.len(), clamped_ttl, eff_tokens, already_seen, sender_revoked);
    let ttl_gate = authorize_social_relay_forward(clamped_ttl, max_ttl_for_mode, already_seen, sender_revoked);
    if hop_allow && u64::from(next_ttl) == hop_next_ttl_u64 && planned_fanout > 0 && ttl_gate == Some(next_ttl) {
        // Obey verified `planned_fanout = 1` on known routes (`4x -> 1x` single-hop precision).
        let actual_fanout = if has_known_route { planned_fanout.min(1).min(eff_tokens as usize) } else {
            planned_fanout.min(eff_tokens as usize).min(MAX_BLIND_RELAY_FANOUT) }; if actual_fanout > 0 {
            st.record_seen_relay_frag(frag_key); if !has_known_route && candidates.len() > 1 {
                let local_xor = xor_dist_hi64(&my_blind_tag, &rel.blinded_target_tag);
                candidates.sort_by(|(btag_a, addr_a), (btag_b, addr_b)| { let score = |btag: &[u8; 32], addr: &SocketAddr| {
                        let nxor = xor_dist_hi64(btag, &rel.blinded_target_tag);
                        let descends = lyapunov_xor_step_descends(local_xor, nxor);
                        let (fin, fout) = st.neighbor_flux.get(addr).copied().unwrap_or((1, 1));
                        let hyphal_q16 = mycorrhizal_conductance_q16(fin, fout);
                        let g_q16 = st.addr_to_peer.get(addr).map_or(u64::from(hyphal_q16), |pid| {
                            let t = st.peer_trust_entry_or_default(pid);
                            dual_plane_relay_conductance_q16(t.holds_relay_cap, t.is_bad, t.transit_weight_q32, u64::from(hyphal_q16))
                        }); (descends, g_q16, nxor) }; let (desc_a, g_a, xor_a) = score(btag_a, addr_a);
                    let (desc_b, g_b, xor_b) = score(btag_b, addr_b);
                    desc_b.cmp(&desc_a).then_with(|| g_b.cmp(&g_a)).then_with(|| xor_a.cmp(&xor_b)) }); }
            let src_rho = compute_yukawa_congestion_rho(src_tokens, effective_relay_source_cap_pps(relay_mode));
            let agg_rho = compute_yukawa_congestion_rho(agg_tokens, effective_relay_aggregate_cap_pps(relay_mode));
            let transit_pkts_per_sec = src_rho.max(agg_rho);
            let selected: Vec<SocketAddr> = candidates.into_iter().take(actual_fanout).map(|(_, addr)| addr).collect();
            let split_degree = selected.len(); for dst_addr in selected {
                let (fin, fout) = st.neighbor_flux.get(&dst_addr).copied().unwrap_or((1, 1));
                let link_conductance_q16 = if has_known_route { 65_536 } else { mycorrhizal_conductance_q16(fin, fout) };
                let next_energy_q16 =
                    yukawa_wave_relay_step_q16(rel.wave_energy_q16, link_conductance_q16, split_degree, transit_pkts_per_sec);
                if next_energy_q16 == 0 { continue; } let mut fwd_rel = rel.clone(); fwd_rel.ttl = next_ttl;
                fwd_rel.wave_energy_q16 = next_energy_q16;
                if let Some(fwd_wire) = encode_social_relay_bytes(&fwd_rel)
                    && let Some(permit) = st
                        .transport_fsm
                        .step_authenticated_or_command_emit(None, 1, MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_SOCIAL_RELAY)
                        .pop()
                {
                    st.consume_relay_token_for(src_addr); st.bump_neighbor_flux_out(dst_addr); outbound.push((dst_addr, fwd_wire, permit));
                } } } }
    if outbound.len() > outbound_before {
        relay_auth.telemetry().record_social_forwarded();
    } else if !had_candidates {
        relay_auth.telemetry().record_social_absorbed_no_route();
    } else {
        relay_auth.telemetry().record_social_absorbed_rate_or_ttl();
    }
    RelayHandleOutcome::Handled } #[allow(clippy::too_many_arguments)] pub(crate) async fn handle_wire_dht_rpc(
    mesh_state: &AsyncMutex<MeshEngineState>, dht_state: &Arc<StdMutex<DhtOverlayState>>,
    inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>, relay_egress_allowed: bool, src_addr: SocketAddr, body: &[u8],
    local_peer_id: [u8; 32], spacetime_now_ms: u64, relayed_ctx: Option<RelayedHopCtx>, outbound: &mut Vec<PermittedDatagram>,
) { if !relay_egress_allowed { return; } let Ok(chunk) = ciborium::from_reader::<DhtRpcWireChunk, _>(body) else { return; };
    if chunk.total_chunks == 0 || chunk.total_chunks > MAX_DHT_RPC_CHUNKS || chunk.chunk_idx >= chunk.total_chunks { return; }
    let assembled_wire = if chunk.total_chunks == 1 && chunk.chunk_idx == 0 { Some(chunk.data) } else {
        let mut st = mesh_state.lock().await; let key = (src_addr, chunk.rpc_id);
        let collector = st.get_or_insert_dht_rpc_collector(key, chunk.total_chunks);
        if collector.total_chunks != chunk.total_chunks {
            st.remove_dht_rpc_collector(&key);
            return;
        }
        let done = collector.insert(chunk.chunk_idx, chunk.data); if done.is_some() { st.remove_dht_rpc_collector(&key); } done };
    let Some(full_wire) = assembled_wire else { return; };
    let dec = authorize_myz9_wire_frame_2mib(full_wire.len() as u64, true, full_wire.starts_with(b"MYZ9"), full_wire.len() as u64);
    if !dec.frame_authorized { return; }
    if let Ok(frame) = decode_sync_frame_wire(&full_wire) { if matches!( frame, MeshSyncFrame::DhtFindNode { .. }
                | MeshSyncFrame::DhtNodesReply { .. } | MeshSyncFrame::DhtStoreAuthor { .. } | MeshSyncFrame::DhtGetAuthor { .. }
                | MeshSyncFrame::DhtAuthorReply { .. } ) {
            if let Some(reply_frame) = handle_inbound_dht_frame(dht_state, &frame, src_addr, None, local_peer_id, spacetime_now_ms)
                && let Some(chunks) = encode_dht_rpc_chunks(&reply_frame)
            {
                let mut raw_out = Vec::new();
                for pkt in chunks {
                    push_reply_dual_path(&mut raw_out, src_addr, &[], relayed_ctx, pkt);
                }
                let mut st = mesh_state.lock().await;
                outbound.extend(pair_dgrams_with_command_permits(
                    &mut st.transport_fsm,
                    None,
                    raw_out,
                    FRAME_CLASS_DHT_OR_AIRSHARE,
                ));
            }
        } else if let MeshSyncFrame::SelfScopePeelFrame { recovery_scope_id, requester_peer_id, ref requester_ticket_uri } = frame
            && requester_peer_id != local_peer_id
            && LivePairTicket::decode_uri(requester_ticket_uri).is_ok_and(|t| t.peer_id_array() == requester_peer_id) {
            let blind_tag = mycelium_data::derive_self_recovery_rendezvous_tag(&recovery_scope_id); let held = {
                let st = mesh_state.lock().await; st.extra_rendezvous_tags.contains(&blind_tag)
                    && mycelium_data::verify_self_recovery_tag_preimage(&blind_tag, &recovery_scope_id) }; if held {
                let _ = inbound_tx.send(InboundMeshEvent::SyncFrame { from_peer_id: requester_peer_id, frame: Box::new(frame) }); }
        } } }

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use mycelium_crypto::{SuiteId, substrate_for_suite};

    pub(in crate::transport) async fn collect_sync_arq_packets(
        mesh_state: &AsyncMutex<MeshEngineState>, inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>,
    ) -> Vec<PermittedDatagram> {
        collect_sync_arq_packets_with_validators(mesh_state, inbound_tx, None).await
    }

    #[test]
    fn dht_author_lease_blocks_hijack_rejects_future_skew_and_reclaims_after_7_days() {
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
        let (vk_a, sk_a) = sub03.sig_keygen(&[0xD1u8; 64]).expect("keygen A");
        let root_a = *blake3::hash(&vk_a).as_bytes();
        let (vk_b, sk_b) = sub03.sig_keygen(&[0xD2u8; 64]).expect("keygen B");
        let root_b = *blake3::hash(&vk_b).as_bytes();
        assert_ne!(root_a, root_b);
        let t0 = 1_750_000_000_000u64;
        let rec_a = SignedDhtAuthorRecord::sign(
            root_a,
            [0xA1; 32],
            "@testers9.myc".into(),
            "Alice".into(),
            "orig".into(),
            None,
            None,
            vec![0x11; 32],
            vk_a.clone(),
            vec!["127.0.0.1:42819".into()],
            Vec::new(),
            Vec::new(),
            t0,
            1,
            &sk_a,
        )
        .expect("sign A");
        let mut dht = DhtOverlayState::new([0x99; 32]);
        assert!(dht.store_author_record(rec_a, t0 + 1_000));
        assert_eq!(dht.lookup_author_by_handle("@testers9.myc", t0 + 1_000).unwrap().root_id, root_a);
        assert_eq!(dht.lookup_author_by_root(&root_a, t0 + 1_000).unwrap().root_id, root_a);
        let hijack_b = SignedDhtAuthorRecord::sign(
            root_b,
            [0xB1; 32],
            "@testers9.myc".into(),
            "Mallory".into(),
            "hijack".into(),
            None,
            None,
            vec![0x22; 32],
            vk_b.clone(),
            vec!["127.0.0.1:42820".into()],
            Vec::new(),
            Vec::new(),
            t0 + 2_000,
            1,
            &sk_b,
        )
        .expect("sign hijack B");
        let _ = dht.store_author_record(hijack_b, t0 + 2_500);
        assert_eq!(dht.lookup_author_by_handle("@testers9.myc", t0 + 2_500).unwrap().root_id, root_a);
        let future_a = SignedDhtAuthorRecord::sign(
            root_a,
            [0xA1; 32],
            "@testers9.myc".into(),
            "Alice".into(),
            "future".into(),
            None,
            None,
            vec![0x11; 32],
            vk_a.clone(),
            vec!["127.0.0.1:42819".into()],
            Vec::new(),
            Vec::new(),
            t0 + crate::verified_kernels::DHT_AUTHOR_MAX_FUTURE_SKEW_MS + 10_000,
            1,
            &sk_a,
        )
        .expect("sign future A");
        assert!(!dht.store_author_record(future_a, t0 + 2_500));
        let renew_a = SignedDhtAuthorRecord::sign(
            root_a,
            [0xA1; 32],
            "@testers9.myc".into(),
            "Alice".into(),
            "renewed".into(),
            None,
            None,
            vec![0x11; 32],
            vk_a,
            vec!["127.0.0.1:42819".into()],
            Vec::new(),
            Vec::new(),
            t0 + 3_000,
            2,
            &sk_a,
        )
        .expect("sign renew A");
        assert!(dht.store_author_record(renew_a.clone(), t0 + 3_000));
        assert_eq!(dht.lookup_author_by_handle("@testers9.myc", t0 + 3_000).unwrap().bio, "renewed");
        assert!(!dht.store_author_record(renew_a, t0 + 3_000));
        let after_ttl = t0 + 3_000 + crate::verified_kernels::DHT_AUTHOR_LEASE_TTL_MS;
        assert!(dht.lookup_author_by_handle("@testers9.myc", after_ttl).is_none());
        assert!(dht.lookup_author_by_root(&root_a, after_ttl).is_none());
        assert!(dht.prune_expired_author_records(after_ttl) >= 2);
        let reclaim_b = SignedDhtAuthorRecord::sign(
            root_b,
            [0xB1; 32],
            "@testers9.myc".into(),
            "NewOwner".into(),
            "reclaimed".into(),
            None,
            None,
            vec![0x22; 32],
            vk_b,
            vec!["127.0.0.1:42820".into()],
            Vec::new(),
            Vec::new(),
            after_ttl,
            1,
            &sk_b,
        )
        .expect("sign reclaim B");
        assert!(dht.store_author_record(reclaim_b, after_ttl));
        assert_eq!(dht.lookup_author_by_handle("@testers9.myc", after_ttl).unwrap().root_id, root_b);
    }

    #[test]
    fn sm37_dht_closest_contacts_never_bypasses_skademlia_subnet_eclipse_cap() {
        let local_pid = [0x10u8; 32];
        let mut dht = DhtOverlayState::new(local_pid);
        // Flood 20 distinct contacts across multiple XOR buckets all sharing one `/24` subnet `198.51.100.0/24`.
        for idx in 1..=20u8 {
            let mut pid = [0x50u8; 32];
            pid[0] = if idx % 2 == 0 { 0x90 } else { 0x50 };
            pid[31] = idx;
            let udp_addr = format!("198.51.100.{idx}:42819");
            dht.admit_contact(
                WireDhtContact {
                    node_id: pid,
                    peer_id: pid,
                    kem_ek: vec![idx; 32],
                    udp_addr,
                    bridges: Vec::new(),
                },
                None,
                1_750_000_000,
            );
        }
        assert_eq!(dht.known_contacts.len(), 20);
        let target = [0x50u8; 32];
        let closest = dht.closest_contacts(&target, 20);
        assert!(
            (1..=mycelium_dht::MAX_PREFIX_GLOBAL).contains(&closest.len()),
            "closest_contacts returned {} contacts from one /24, bypassing S/Kademlia global /24 subnet cap ({})",
            closest.len(),
            mycelium_dht::MAX_PREFIX_GLOBAL,
        );
    }

    #[tokio::test]
    async fn blind_home_relay_suppresses_hole_punch_pong_and_rejects_relayed_or_hairpin_direct_promotion() {
        use super::super::LiveMeshEngine;
        use super::super::arq_io::open_whitened_wire_frame;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        // 1. Exhaustive 8-state truth table on `authorize_hole_punch_reply_kernel` and live `handle_wire_discovery`:
        //    A blind Home Relay (`relay_mode == true`) or strict-NAT simulation or disallowed egress MUST NEVER
        //    reply to `HolePunchPing` with `HolePunchPong` (preventing initiators from promoting a relay IP as direct!).
        let local_pid = [0x71u8; 32];
        let peer_pid = [0x72u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x71u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            local_pid,
            "relay-hp.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let ping_src: SocketAddr = "203.0.113.55:42819".parse().unwrap();
        let punch_nonce = [0x88u8; 16];
        let ping_wire = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPing { punch_nonce }).unwrap();
        let (_, ping_body) = open_whitened_wire_frame(&ping_wire).unwrap();

        let mut st = engine.mesh_state.lock().await;
        for mask in 0..8u8 {
            let relay_mode = (mask & 1) != 0;
            let strict_nat_drop = (mask & 2) != 0;
            let egress_allowed = (mask & 4) != 0;
            st.simulate_strict_nat_unsolicited_drop = strict_nat_drop;
            let mut outbound = Vec::new();
            let mut wakes = Vec::new();
            let _ = handle_wire_discovery(
                &mut st,
                &inbound_tx,
                relay_mode,
                egress_allowed,
                false,
                ping_src,
                &ping_body,
                local_pid,
                42_819,
                1_760_020_000,
                None,
                &mut outbound,
                &mut wakes,
            );
            let expected_reply = !relay_mode && !strict_nat_drop && egress_allowed;
            assert_eq!(
                !outbound.is_empty(),
                expected_reply,
                "HolePunchPing reply mismatch for relay_mode={relay_mode}, strict_nat={strict_nat_drop}, egress={egress_allowed}"
            );
            if expected_reply {
                let (_, reply_body) = open_whitened_wire_frame(&outbound[0].1).unwrap();
                let dec: DiscoveryWireMsg = ciborium::from_reader(reply_body.as_slice()).unwrap();
                match dec {
                    DiscoveryWireMsg::HolePunchPong {
                        punch_nonce: got_n,
                        responder_proof,
                        ..
                    } => {
                        assert_eq!(got_n, punch_nonce);
                        assert_eq!(
                            responder_proof,
                            compute_reachability_pong_proof(&local_pid, &punch_nonce)
                        );
                    }
                    other => panic!("expected HolePunchPong, got {other:?}"),
                }
            }
        }
        st.simulate_strict_nat_unsolicited_drop = false;

        // 2. `HolePunchPong` direct promotion gate (`authorize_hole_punch_direct_promotion_kernel`):
        //    Must reject:
        //    - relayed `HolePunchPong` (`relayed_ctx.is_some()`)
        //    - `relay_mode == true`
        //    - `src_inv == true`
        //    - known relay source IP (`st.is_known_relay_endpoint(&src_addr)`)
        //    - hairpin self-proof (`responder_proof == compute_reachability_pong_proof(&local_peer_id, ...)`)
        //    - forged / unrecorded nonce proof (`!proof_matches_target`)
        let known_relay_addr: SocketAddr = "198.51.100.200:42819".parse().unwrap();
        let peer_direct_addr: SocketAddr = "203.0.113.77:51820".parse().unwrap();
        st.set_bootstrap_bridges_bounded(
            vec![known_relay_addr.to_string()],
            vec![known_relay_addr],
        );
        st.record_pending_hole_punch_nonce(punch_nonce, peer_direct_addr, peer_pid);
        st.record_pending_hole_punch_nonce(punch_nonce, known_relay_addr, peer_pid);

        let valid_target_proof = compute_reachability_pong_proof(&peer_pid, &punch_nonce);
        let hairpin_self_proof = compute_reachability_pong_proof(&local_pid, &punch_nonce);
        let forged_proof = [0xEEu8; 16];

        let make_pong_body = |proof: [u8; 16]| -> Vec<u8> {
            let w = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPong {
                punch_nonce,
                observed_addr: Some("198.51.100.5:42819".into()),
                responder_proof: proof,
            })
            .unwrap();
            open_whitened_wire_frame(&w).unwrap().1
        };

        let valid_body = make_pong_body(valid_target_proof);
        let hairpin_body = make_pong_body(hairpin_self_proof);
        let forged_body = make_pong_body(forged_proof);
        let rctx = RelayedHopCtx {
            via_addr: known_relay_addr,
            reply_blinded_tag: [0x44; 32],
            local_ephem_return_token: [0x55; 16],
        };

        let mut out = Vec::new();
        let mut wakes = Vec::new();
        // Relayed RX -> rejected!
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            false,
            true,
            false,
            peer_direct_addr,
            &valid_body,
            local_pid,
            42_819,
            1_760_020_010,
            Some(rctx),
            &mut out,
            &mut wakes,
        ));
        // Relay server mode -> rejected!
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            peer_direct_addr,
            &valid_body,
            local_pid,
            42_819,
            1_760_020_010,
            None,
            &mut out,
            &mut wakes,
        ));
        // Invalid source IP (`src_inv == true`) -> rejected!
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            false,
            true,
            true,
            peer_direct_addr,
            &valid_body,
            local_pid,
            42_819,
            1_760_020_010,
            None,
            &mut out,
            &mut wakes,
        ));
        // Known relay endpoint -> rejected even if nonce was recorded!
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            false,
            true,
            false,
            known_relay_addr,
            &valid_body,
            local_pid,
            42_819,
            1_760_020_010,
            None,
            &mut out,
            &mut wakes,
        ));
        assert!(!st.verified_direct_punch_addrs.contains(&known_relay_addr));
        // Self-proof hairpin reflection -> rejected!
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            false,
            true,
            false,
            peer_direct_addr,
            &hairpin_body,
            local_pid,
            42_819,
            1_760_020_010,
            None,
            &mut out,
            &mut wakes,
        ));
        // Forged proof -> rejected!
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            false,
            true,
            false,
            peer_direct_addr,
            &forged_body,
            local_pid,
            42_819,
            1_760_020_010,
            None,
            &mut out,
            &mut wakes,
        ));
        assert!(!st.verified_direct_punch_addrs.contains(&peer_direct_addr));

        // Authentic direct UDP `HolePunchPong` from non-relay `peer_direct_addr` with exact target proof -> admitted!
        assert!(handle_wire_discovery(
            &mut st,
            &inbound_tx,
            false,
            true,
            false,
            peer_direct_addr,
            &valid_body,
            local_pid,
            42_819,
            1_760_020_010,
            None,
            &mut out,
            &mut wakes,
        ));
        assert!(st.verified_direct_punch_addrs.contains(&peer_direct_addr));
    }

    #[tokio::test]
    async fn rendezvous_register_enforces_ed25519_slot_pinning_anti_hijack_and_protects_direct_route_from_transitive_overwrite() {
        use super::super::LiveMeshEngine;
        use super::super::arq_io::open_whitened_wire_frame;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        let relay_pid = [0x81u8; 32];
        let alice_pid = [0x82u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x81u8; 64]).unwrap();
        let (relay_engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            relay_pid,
            "home-relay.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();

        let alice_master = [0xA9u8; 32];
        let mallory_master = [0xB8u8; 32];
        let alice_tag = derive_blinded_relay_target_tag(&alice_pid);
        let self_tag = derive_blinded_relay_target_tag(&relay_pid);
        let alice_addr: SocketAddr = "203.0.113.10:50001".parse().unwrap();
        let mallory_addr: SocketAddr = "198.51.100.66:60006".parse().unwrap();
        let transitive_bgp_addr: SocketAddr = "198.51.100.99:42819".parse().unwrap();
        let now_s = 1_760_050_000u64;

        let mut st = relay_engine.mesh_state.lock().await;
        let mut outbound = Vec::new();
        let mut wakes = Vec::new();

        // 1. Registering the relay's OWN blinded tag MUST be rejected!
        let self_wire = build_rendezvous_register_wire(&alice_master, self_tag, now_s, true).unwrap();
        let (_, self_body) = open_whitened_wire_frame(&self_wire).unwrap();
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            alice_addr,
            &self_body,
            relay_pid,
            42_819,
            now_s,
            None,
            &mut outbound,
            &mut wakes,
        ));
        assert!(outbound.is_empty());

        // 2. Out-of-window timestamp skew (`now_s + RENDEZVOUS_REGISTER_MAX_SKEW_SECS + 10`) MUST fail closed!
        let skewed_wire = build_rendezvous_register_wire(
            &alice_master,
            alice_tag,
            now_s + RENDEZVOUS_REGISTER_MAX_SKEW_SECS + 10,
            true,
        )
        .unwrap();
        let (_, skewed_body) = open_whitened_wire_frame(&skewed_wire).unwrap();
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            alice_addr,
            &skewed_body,
            relay_pid,
            42_819,
            now_s,
            None,
            &mut outbound,
            &mut wakes,
        ));
        assert!(outbound.is_empty());

        // 3. Authentic Ed25519 slot-key PoP registration succeeds, pins `slot_vk` on `alice_tag`,
        //    marks `is_direct_registration = true`, and reflects `PeerStunPong`!
        let good_wire = build_rendezvous_register_wire(&alice_master, alice_tag, now_s, true).unwrap();
        let (_, good_body) = open_whitened_wire_frame(&good_wire).unwrap();
        assert!(handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            alice_addr,
            &good_body,
            relay_pid,
            42_819,
            now_s,
            None,
            &mut outbound,
            &mut wakes,
        ));
        assert_eq!(outbound.len(), 1, "reflect_req=true must emit 1 PeerStunPong");
        outbound.clear();
        assert_eq!(st.rendezvous_routes[&alice_tag].len(), 1);
        assert_eq!(st.rendezvous_routes[&alice_tag][0].addr, alice_addr);
        assert!(st.rendezvous_routes[&alice_tag][0].is_direct_registration);

        // 4. Anti-hijack & anti-downgrade while Alice's pinned `slot_vk` lease is active:
        //    - Mallory signing for `alice_tag` with `mallory_master` (`different slot_vk`) at `now_s + 5` -> REJECTED!
        //    - Legacy `slot_vk == [0; 32]` downgrade at `now_s + 5` -> REJECTED!
        //    - Stale timestamp replay (`now_s - 5 < last_timestamp_s`) with Alice's own key -> REJECTED!
        let hijack_wire = build_rendezvous_register_wire(&mallory_master, alice_tag, now_s + 5, false).unwrap();
        let (_, hijack_body) = open_whitened_wire_frame(&hijack_wire).unwrap();
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            mallory_addr,
            &hijack_body,
            relay_pid,
            42_819,
            now_s + 5,
            None,
            &mut outbound,
            &mut wakes,
        ));

        let legacy_downgrade = encode_discovery_bytes(&DiscoveryWireMsg::RendezvousRegister {
            blinded_target_tag: alice_tag,
            timestamp_s: now_s + 5,
            reflect_req: false,
            auth_digest: compute_legacy_rendezvous_auth_digest(&alice_tag, now_s + 5),
            slot_vk: [0u8; 32],
            sig_r: [0u8; 32],
            sig_s: [0u8; 32],
        })
        .unwrap();
        let (_, legacy_body) = open_whitened_wire_frame(&legacy_downgrade).unwrap();
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            mallory_addr,
            &legacy_body,
            relay_pid,
            42_819,
            now_s + 5,
            None,
            &mut outbound,
            &mut wakes,
        ));

        let stale_alice_wire = build_rendezvous_register_wire(&alice_master, alice_tag, now_s - 5, false).unwrap();
        let (_, stale_alice_body) = open_whitened_wire_frame(&stale_alice_wire).unwrap();
        assert!(!handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            alice_addr,
            &stale_alice_body,
            relay_pid,
            42_819,
            now_s,
            None,
            &mut outbound,
            &mut wakes,
        ));
        assert_eq!(st.rendezvous_routes[&alice_tag][0].addr, alice_addr);

        // 5. AGENTS.md Home Relay Route Protection Law:
        //    Transitive non-direct route advertisements (`is_direct_registration == false`) MUST NEVER
        //    overwrite or prepend ahead of a live direct `RendezvousRegister` route!
        st.record_blinded_route(alice_tag, transitive_bgp_addr, false, true);
        assert_eq!(
            st.rendezvous_routes[&alice_tag].len(),
            1,
            "transitive route must not overwrite or pollute active direct RendezvousRegister slot"
        );
        assert_eq!(st.rendezvous_routes[&alice_tag][0].addr, alice_addr);

        // Whereas Alice roaming to a new NAT port (`alice_roamed_addr`) with her pinned `alice_master`
        // at `now_s + 10` updates her direct registration slot cleanly!
        let alice_roamed_addr: SocketAddr = "203.0.113.10:50099".parse().unwrap();
        let roam_wire = build_rendezvous_register_wire(&alice_master, alice_tag, now_s + 10, false).unwrap();
        let (_, roam_body) = open_whitened_wire_frame(&roam_wire).unwrap();
        assert!(handle_wire_discovery(
            &mut st,
            &inbound_tx,
            true,
            true,
            false,
            alice_roamed_addr,
            &roam_body,
            relay_pid,
            42_819,
            now_s + 10,
            None,
            &mut outbound,
            &mut wakes,
        ));
        assert_eq!(st.rendezvous_routes[&alice_tag][0].addr, alice_roamed_addr);
    }

    #[tokio::test]
    async fn social_relay_segregates_ephemeral_return_routes_enforces_1x_known_route_fanout_and_yukawa_wave_contraction() {
        use super::super::LiveMeshEngine;
        use super::super::arq_io::open_whitened_wire_frame;
        use crate::verified_kernels::INITIAL_WAVE_ENERGY_Q16;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

        let relay_pid = [0x91u8; 32];
        let target_pid = [0x92u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x91u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            relay_pid,
            "wave-relay.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();
        let relay_auth = engine.relay_auth.clone();
        let mut st = engine.mesh_state.lock().await;

        let sender_addr: SocketAddr = "203.0.113.11:42819".parse().unwrap();
        let attacker_second_hop: SocketAddr = "198.51.100.222:42819".parse().unwrap();
        let dst_slot_1: SocketAddr = "203.0.113.21:42819".parse().unwrap();
        let dst_slot_2: SocketAddr = "203.0.113.22:42819".parse().unwrap();
        let target_tag = derive_blinded_relay_target_tag(&target_pid);

        // Install 2 rendezvous slots on `target_tag` so we can verify `actual_fanout == 1` (`4x -> 1x` known-route precision!).
        st.record_blinded_route(target_tag, dst_slot_2, true, true);
        st.record_blinded_route(target_tag, dst_slot_1, true, true);
        let initial_rvz_count = st.rendezvous_routes.len();

        // 1. Invalid `SocialRelayPacket` headers (`frag_total == 0`, `frag_total > 16`, `frag_idx >= frag_total`,
        //    oversized `inner_slice`, or `relay_mode && src_inv`) drop silently with `0` outbound packets!
        let mut outbound = Vec::new();
        for bad_pkt in [
            SocialRelayPacket {
                packet_id: [1; 16],
                blinded_target_tag: target_tag,
                ephem_return_token: [2; 16],
                ttl: 3,
                wave_energy_q16: INITIAL_WAVE_ENERGY_Q16,
                frag_idx: 0,
                frag_total: 0,
                inner_slice: vec![0xAA; 32],
            },
            SocialRelayPacket {
                packet_id: [2; 16],
                blinded_target_tag: target_tag,
                ephem_return_token: [2; 16],
                ttl: 3,
                wave_energy_q16: INITIAL_WAVE_ENERGY_Q16,
                frag_idx: 0,
                frag_total: 17,
                inner_slice: vec![0xAA; 32],
            },
            SocialRelayPacket {
                packet_id: [3; 16],
                blinded_target_tag: target_tag,
                ephem_return_token: [2; 16],
                ttl: 3,
                wave_energy_q16: INITIAL_WAVE_ENERGY_Q16,
                frag_idx: 2,
                frag_total: 2,
                inner_slice: vec![0xAA; 32],
            },
        ] {
            let mut cbor = Vec::new();
            ciborium::into_writer(&bad_pkt, &mut cbor).unwrap();
            let outcome = handle_wire_social_relay(
                &mut st,
                &relay_auth,
                true,
                true,
                true,
                false,
                true,
                sender_addr,
                &cbor,
                relay_pid,
                42_819,
                &mut outbound,
            );
            assert!(matches!(outcome, RelayHandleOutcome::Handled));
            assert!(outbound.is_empty());
        }

        // 2. Valid known-route transit packet (`ttl = MAX_ROUTED_RELAY_TTL`):
        //    - Segregates `reply_blinded_tag` into `ephemeral_return_routes` WITHOUT adding to `rendezvous_routes`!
        //    - Protects first-hop (`is_first_hop = true`) return route from overwrite by a transitive hop (`ttl = 1`).
        //    - Forwards to AT MOST `1` next hop (`actual_fanout == 1`) with `next_ttl == ttl - 1` and contracted `wave_energy_q16`!
        //    - Duplicate replay of `(packet_id, frag_idx)` is absorbed with `0` packets (`seen_relay_frags`).
        let ret_token = [0x7Au8; 16];
        let reply_tag = derive_blinded_return_tag(&ret_token);
        let valid_rel = SocialRelayPacket {
            packet_id: [0x55; 16],
            blinded_target_tag: target_tag,
            ephem_return_token: ret_token,
            ttl: MAX_ROUTED_RELAY_TTL,
            wave_energy_q16: INITIAL_WAVE_ENERGY_Q16,
            frag_idx: 0,
            frag_total: 1,
            inner_slice: vec![0x42; 128],
        };
        let mut valid_cbor = Vec::new();
        ciborium::into_writer(&valid_rel, &mut valid_cbor).unwrap();

        let out1 = handle_wire_social_relay(
            &mut st,
            &relay_auth,
            true,
            true,
            true,
            false,
            true,
            sender_addr,
            &valid_cbor,
            relay_pid,
            42_819,
            &mut outbound,
        );
        assert!(matches!(out1, RelayHandleOutcome::Handled));
        assert_eq!(outbound.len(), 1, "known route must forward with 1x single-hop precision");
        assert_eq!(outbound[0].0, dst_slot_1);
        assert_eq!(
            st.rendezvous_routes.len(),
            initial_rvz_count,
            "transit return tags must never pollute authenticated rendezvous_routes"
        );
        assert_eq!(st.ephemeral_return_routes.get(&reply_tag).map(|e| (e.0, e.2)), Some((sender_addr, true)));

        // Transitive second-hop packet carrying the same `ret_token` with `ttl = 1 < MAX_ROUTED_RELAY_TTL`
        // MUST NOT overwrite the pinned first-hop `sender_addr` within 30s!
        st.record_ephemeral_return_route(reply_tag, attacker_second_hop, false);
        assert_eq!(st.ephemeral_return_routes.get(&reply_tag).map(|e| e.0), Some(sender_addr));

        // Inspect forwarded packet: `ttl == MAX_ROUTED_RELAY_TTL - 1` and `wave_energy_q16 <= (3 * INITIAL) / 4`.
        let (_, fwd_body) = open_whitened_wire_frame(&outbound[0].1).unwrap();
        let fwd_dec: SocialRelayPacket = ciborium::from_reader(fwd_body.as_slice()).unwrap();
        assert_eq!(fwd_dec.ttl, MAX_ROUTED_RELAY_TTL - 1);
        assert!(
            u64::from(fwd_dec.wave_energy_q16) * 4 <= u64::from(INITIAL_WAVE_ENERGY_Q16) * 3,
            "Yukawa 3/4 subcritical contraction violated: {} -> {}",
            INITIAL_WAVE_ENERGY_Q16,
            fwd_dec.wave_energy_q16
        );
        outbound.clear();

        // Duplicate replay of exact same `(packet_id, frag_idx)` -> absorbed (`0` packets)!
        let _ = handle_wire_social_relay(
            &mut st,
            &relay_auth,
            true,
            true,
            true,
            false,
            true,
            sender_addr,
            &valid_cbor,
            relay_pid,
            42_819,
            &mut outbound,
        );
        assert!(outbound.is_empty(), "duplicate SocialRelayPacket fragment must be absorbed");

        // 3. Multi-fragment local delivery (`2` fragments targeting `my_blind_tag`) reassembles cleanly
        //    and suppresses any late duplicate fragment!
        let my_tag = derive_blinded_relay_target_tag(&relay_pid);
        let f0 = SocialRelayPacket {
            packet_id: [0x99; 16],
            blinded_target_tag: my_tag,
            ephem_return_token: [0x33; 16],
            ttl: 2,
            wave_energy_q16: INITIAL_WAVE_ENERGY_Q16,
            frag_idx: 0,
            frag_total: 2,
            inner_slice: b"hello-".to_vec(),
        };
        let f1 = SocialRelayPacket {
            frag_idx: 1,
            inner_slice: b"mycelium".to_vec(),
            ..f0.clone()
        };
        let mut c0 = Vec::new();
        let mut c1 = Vec::new();
        ciborium::into_writer(&f0, &mut c0).unwrap();
        ciborium::into_writer(&f1, &mut c1).unwrap();
        assert!(matches!(
            handle_wire_social_relay(
                &mut st,
                &relay_auth,
                false,
                true,
                true,
                false,
                true,
                sender_addr,
                &c0,
                relay_pid,
                42_819,
                &mut outbound,
            ),
            RelayHandleOutcome::Handled
        ));
        match handle_wire_social_relay(
            &mut st,
            &relay_auth,
            false,
            true,
            true,
            false,
            true,
            sender_addr,
            &c1,
            relay_pid,
            42_819,
            &mut outbound,
        ) {
            RelayHandleOutcome::UnwrappedInner(rctx, full) => {
                assert_eq!(rctx.via_addr, sender_addr);
                assert_eq!(full, b"hello-mycelium");
            }
            RelayHandleOutcome::Handled => panic!("expected reassembled UnwrappedInner"),
        }
    }

    #[tokio::test]
    async fn kirchhoff_witness_election_and_prefix_trie_spine_self_obviate_bootstrap_relays_and_gate_extra_tags() {
        use super::super::LiveMeshEngine;
        use super::super::endpoints::LinkLease;
        use crate::verified_transport_fsm::authorize_extra_rendezvous_tag_kind_kernel;
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_wire::TransportSessionKeys;

        // 1. O(1) extra rendezvous tag admissibility (`authorize_extra_rendezvous_tag_kind_kernel`):
        //    Only self-recovery (`1` tag) and active ephemeral AirShare (`<= 1` tag) are admitted;
        //    OSC custody drops (`is_osc_custody_drop == true`) are strictly excluded even if other flags are set!
        assert!(authorize_extra_rendezvous_tag_kind_kernel(true, false, false));
        assert!(authorize_extra_rendezvous_tag_kind_kernel(false, true, false));
        assert!(!authorize_extra_rendezvous_tag_kind_kernel(false, false, false));
        for &(rec, air) in &[(false, false), (true, false), (false, true), (true, true)] {
            assert!(
                !authorize_extra_rendezvous_tag_kind_kernel(rec, air, true),
                "OSC custody drop must NEVER register in extra_rendezvous_tags"
            );
        }

        // 2. Self-centered prefix-trie BGP spine & Kirchhoff witness election self-obviation:
        let local_pid = [0x10u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x10u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            local_pid,
            "kirchhoff.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();

        let bootstrap_relay: SocketAddr = "198.51.100.250:42819".parse().unwrap();
        let mut st = engine.mesh_state.lock().await;
        st.set_bootstrap_bridges_bounded(
            vec!["198.51.100.250:42819".into()],
            vec![bootstrap_relay],
        );

        // With 0 sovereign in-mesh witnesses, `elect_active_witness_candidates_locked` and
        // `select_top_kirchhoff_anchors_locked` include the bootstrap relay to cover the 2-witness shortfall!
        let elected_empty = elect_active_witness_candidates_locked(&st);
        assert_eq!(elected_empty.len(), 1);
        assert!(elected_empty[0].is_bootstrap_fallback);
        assert!(should_register_explicit_bootstrap_bridges_locked(&st, &elected_empty));
        let anchors_empty = select_top_kirchhoff_anchors_locked(&st);
        assert_eq!(anchors_empty.len(), 1);
        assert!(!anchors_empty[0].is_in_mesh());

        // Now install 3 verified direct sovereign social peers on distinct `/16` public prefixes,
        // plus 1 `is_bad == true` peer that MUST be excluded from both BGP spine and witness election!
        let now_inst = Instant::now();
        let sovereign_peers: [([u8; 32], SocketAddr); 3] = [
            ([0x91u8; 32], "203.0.113.11:42819".parse().unwrap()),
            ([0x51u8; 32], "198.18.0.22:42819".parse().unwrap()),
            ([0xD1u8; 32], "192.0.2.33:42819".parse().unwrap()),
        ];
        let bad_pid = [0xEEu8; 32];
        let bad_addr: SocketAddr = "192.0.2.99:42819".parse().unwrap();

        let mut ep_candidates = Vec::new();
        for (idx, &(pid, addr)) in sovereign_peers.iter().enumerate() {
            let mut sess = PeerSession::new(
                pid,
                format!("@sov{idx}.myc"),
                Vec::new(),
                addr,
                None,
                derive_blinded_relay_target_tag(&pid),
                [idx as u8 + 1; 16],
                true,
                true,
                false,
                TransportSessionKeys {
                    session_id: 0x3000 + idx as u64,
                    k_tx: [1; 32],
                    k_rx: [2; 32],
                    k_hp_tx: [3; 32],
                    k_hp_rx: [4; 32],
                },
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                now_inst,
            );
            sess.rx_packets = 64;
            sess.tx_counter = 64;
            sess.availability_ewma_q16 = 65_536;
            sess.diurnal_override_q16 = Some(65_536);
            sess.unsolicited_inbound_verified = true;
            let nonce = [0x40 + idx as u8; 16];
            st.insert_bounded_session(pid, sess);
            assert!(st.promote_session_verified_direct_with_witness(
                pid, nonce, nonce, addr, false, true
            ));
            st.verified_peer_witnesses.insert(pid, addr);
            st.neighbor_flux.insert(addr, (64, 64));
            st.peer_trust_plane.insert(
                pid,
                PeerTrustEntry {
                    holds_relay_cap: true,
                    is_bad: false,
                    transit_weight_q32: u32::MAX,
                },
            );
            ep_candidates.push(PeerEndpointEntry {
                peer_id: pid,
                root_id: Some(pid),
                handle: format!("@sov{idx}.myc"),
                display_name: format!("Sov {idx}"),
                sig_vk: vec![idx as u8; 32],
                static_kem_ek: vec![idx as u8; 32],
                reconnect_key: [idx as u8 + 10; 32],
                peer_bridges: Vec::new(),
                last_direct_addr: Some(addr.to_string()),
                lease: LinkLease::Standing,
                added_unix_s: 1_760_000_000,
            });
        }
        st.peer_trust_plane.insert(
            bad_pid,
            PeerTrustEntry {
                holds_relay_cap: true,
                is_bad: true,
                transit_weight_q32: u32::MAX,
            },
        );
        ep_candidates.push(PeerEndpointEntry {
            peer_id: bad_pid,
            root_id: Some(bad_pid),
            handle: "@bad.myc".into(),
            display_name: "Bad".into(),
            sig_vk: vec![0xEE; 32],
            static_kem_ek: vec![0xEE; 32],
            reconnect_key: [0xEE; 32],
            peer_bridges: Vec::new(),
            last_direct_addr: Some(bad_addr.to_string()),
            lease: LinkLease::Standing,
            added_unix_s: 1_760_000_000,
        });

        // Self-centered binary-trie BGP spine retains all 3 small-clique sovereign peers (never evicting
        // peers that happen to share XOR bucket 0!) while strictly excluding `bad_pid`!
        let spine = select_bgp_spine_peer_ids_with_trust(
            &local_pid,
            &ep_candidates,
            &st.sessions,
            st.peer_trust_plane.as_hash_map(),
        );
        assert_eq!(spine.len(), 3);
        assert!(!spine.contains(&bad_pid));

        // With >= 2 sovereign verified witnesses above `OUT_OF_MESH_RELAY_FLOOR_CONDUCTANCE_Q16`:
        // - Bootstrap relay shortfall drops to 0 (`!c.is_bootstrap_fallback` for all elected witnesses)
        // - `select_top_kirchhoff_anchors_locked` selects strictly `InMeshPeer` anchors
        // - `should_register_explicit_bootstrap_bridges_locked` becomes `false` (central relay self-obviation!)
        // - `resolve_fallback_bridge_locked` returns `None` for an unknown peer instead of leaking traffic to bootstrap!
        let elected_full = elect_active_witness_candidates_locked(&st);
        assert_eq!(elected_full.len(), 2);
        assert!(elected_full.iter().all(|w| !w.is_bootstrap_fallback));
        assert!(!should_register_explicit_bootstrap_bridges_locked(&st, &elected_full));
        let anchors_full = select_top_kirchhoff_anchors_locked(&st);
        assert_eq!(anchors_full.len(), 2);
        assert!(anchors_full.iter().all(KirchhoffSelectedAnchor::is_in_mesh));
        assert_eq!(resolve_fallback_bridge_locked(&st, &[0xF9; 32]), None);

        // Adding a self-recovery rendezvous tag re-enables bootstrap registration strictly for recovery reachability.
        st.extra_rendezvous_tags.insert([0xC7; 32]);
        assert!(should_register_explicit_bootstrap_bridges_locked(&st, &elected_full));
    }

    #[tokio::test]
    async fn untracked_outbound_pto_retransmit_eviction_and_irreflexive_bgp_witness_egress() {
        use super::super::{LinkLease, LiveMeshEngine};
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_wire::TransportSessionKeys;

        let local_pid = [0x31u8; 32];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x31u8; 64]).unwrap();
        let (engine, _rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            local_pid,
            "bgp-witness-pto.myc".into(),
            vk,
            sk,
        )
        .await
        .unwrap();
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();

        // Bind a second local UDP socket representing a VerifiedDirect sovereign witness (`alice_pid`)
        // AND install a second leaf session (`leaf_pid`) so `advertise_bgp_routes_to_spine_inner`
        // has a multi-hop BGP route to advertise to `alice_pid` even when `alice_addr` is simultaneously
        // the node's sole elected sovereign Kirchhoff witness (`sovereign_witness_addrs[0] == alice_addr`)!
        let alice_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alice_addr = alice_sock.local_addr().unwrap();
        let alice_pid = [0xA1u8; 32];
        let leaf_pid = [0xC3u8; 32];
        let leaf_addr: SocketAddr = "127.0.0.1:49991".parse().unwrap();
        let now_inst = Instant::now();

        {
            let mut st = engine.mesh_state.lock().await;
            let mut alice_sess = PeerSession::new(
                alice_pid,
                "@alice.myc".into(),
                Vec::new(),
                alice_addr,
                None,
                derive_blinded_relay_target_tag(&alice_pid),
                [0x11; 16],
                true,
                true,
                false,
                TransportSessionKeys {
                    session_id: 0x7101,
                    k_tx: [1; 32],
                    k_rx: [2; 32],
                    k_hp_tx: [3; 32],
                    k_hp_rx: [4; 32],
                },
                false,
                true,
                false,
                // Start as `EphemeralDirect` to prove `advertise_bgp_routes_to_spine_inner` refreshes `TrustedPeer` tier!
                mycelium_bgp::AdjacencyTier::EphemeralDirect,
                now_inst,
            );
            alice_sess.rx_packets = 64;
            alice_sess.tx_counter = 64;
            alice_sess.availability_ewma_q16 = 65_536;
            alice_sess.diurnal_override_q16 = Some(65_536);
            alice_sess.unsolicited_inbound_verified = true;
            alice_sess.pto_ms = 200;
            st.insert_bounded_session(alice_pid, alice_sess);
            let nonce = [0x55; 16];
            assert!(st.promote_session_verified_direct_with_witness(
                alice_pid, nonce, nonce, alice_addr, false, true
            ));
            st.verified_peer_witnesses.insert(alice_pid, alice_addr);
            st.neighbor_flux.insert(alice_addr, (64, 64));
            st.peer_trust_plane.insert(
                alice_pid,
                PeerTrustEntry {
                    holds_relay_cap: true,
                    is_bad: false,
                    transit_weight_q32: u32::MAX,
                },
            );
            st.endpoints.insert_in_memory(PeerEndpointEntry {
                peer_id: alice_pid,
                root_id: Some(alice_pid),
                handle: "@alice.myc".into(),
                display_name: "Alice".into(),
                sig_vk: vec![0xA1; 32],
                static_kem_ek: vec![0xA1; 32],
                reconnect_key: [0xA2; 32],
                peer_bridges: Vec::new(),
                last_direct_addr: Some(alice_addr.to_string()),
                lease: LinkLease::Standing,
                added_unix_s: 1_760_000_000,
            });

            let leaf_sess = PeerSession::new(
                leaf_pid,
                "@leaf.myc".into(),
                Vec::new(),
                leaf_addr,
                None,
                derive_blinded_relay_target_tag(&leaf_pid),
                [0x22; 16],
                true,
                true,
                false,
                TransportSessionKeys {
                    session_id: 0x7102,
                    k_tx: [5; 32],
                    k_rx: [6; 32],
                    k_hp_tx: [7; 32],
                    k_hp_rx: [8; 32],
                },
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::EphemeralDirect,
                now_inst,
            );
            st.insert_bounded_session(leaf_pid, leaf_sess);
        }

        // 1. `advertise_bgp_routes_to_spine_inner` must refresh `alice_pid` to `TrustedPeer`, exclude `alice_addr`
        //    from its own `fallback_bridge` (`authorize_egress_fallback_bridge_fsm`), and deliver a physical UDP
        //    `BgpRouteAnnounceFrame` datagram to `alice_sock` (never blackholing into `dgrams = []`)!
        advertise_bgp_routes_to_spine_inner(&engine.mesh_state, local_pid, &engine.tx_router()).await;
        let mut recv_buf = [0u8; 2048];
        let (n_rx, _) = tokio::time::timeout(Duration::from_millis(500), alice_sock.recv_from(&mut recv_buf))
            .await
            .expect("alice_sock must receive BGP route announcement without self-witness blackhole")
            .unwrap();
        assert!(n_rx > 32);

        // 2. Verify untracked `CachedOutboundTransfer` recorded by `advertise_bgp_routes_to_spine_inner`
        //    performs bounded PTO retransmissions (`MAX_UNTRACKED_OUTBOUND_PTO_RETRIES == 2`) via
        //    `collect_sync_arq_packets` and is then deterministically evicted for `0.00 pkt/s` quiescence!
        {
            let mut st = engine.mesh_state.lock().await;
            let sess = st.sessions.get_mut(&alice_pid).expect("alice session");
            assert_eq!(sess.adjacency_tier, mycelium_bgp::AdjacencyTier::TrustedPeer);
            assert_eq!(sess.outbound_transfers.len(), 1);
            assert_eq!(sess.outbound_transfers[0].tx_attempts, 0);
            sess.outbound_transfers[0].last_tx = Instant::now().checked_sub(Duration::from_millis(600)).unwrap();
        }
        let pto_1 = collect_sync_arq_packets(&engine.mesh_state, &inbound_tx).await;
        assert!(!pto_1.is_empty(), "first untracked PTO must emit retransmission datagram");
        {
            let mut st = engine.mesh_state.lock().await;
            let sess = st.sessions.get_mut(&alice_pid).expect("alice session");
            assert_eq!(sess.outbound_transfers[0].tx_attempts, 1);
            sess.outbound_transfers[0].last_tx = Instant::now().checked_sub(Duration::from_millis(1_000)).unwrap();
        }
        let pto_2 = collect_sync_arq_packets(&engine.mesh_state, &inbound_tx).await;
        assert!(!pto_2.is_empty(), "second untracked PTO must emit retransmission datagram");
        {
            let mut st = engine.mesh_state.lock().await;
            let sess = st.sessions.get_mut(&alice_pid).expect("alice session");
            assert_eq!(
                sess.outbound_transfers[0].tx_attempts,
                crate::verified_transport_fsm::MAX_UNTRACKED_OUTBOUND_PTO_RETRIES
            );
            sess.outbound_transfers[0].last_tx = Instant::now().checked_sub(Duration::from_millis(1_500)).unwrap();
        }
        let pto_evict = collect_sync_arq_packets(&engine.mesh_state, &inbound_tx).await;
        assert!(pto_evict.is_empty(), "after MAX_UNTRACKED_OUTBOUND_PTO_RETRIES, transfer must evict cleanly");
        {
            let st = engine.mesh_state.lock().await;
            assert!(
                st.sessions.get(&alice_pid).unwrap().outbound_transfers.is_empty(),
                "evicted untracked transfer must leave outbound_transfers empty for 0.00 pkt/s quiescence"
            );
        }
    }
}
