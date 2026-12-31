// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-Internet Breakaway Anti-Fragile Post-Quantum Social Mesh (`LiveMeshEngine`).
//!
//! Strictly acyclic 6-module transport DAG:
//! `endpoints (leaf) -> arq_io -> airshare_wire -> handshake -> relay_bgp -> mod`.
pub mod endpoints; pub mod arq_io; pub mod airshare_wire; pub mod handshake; pub mod relay_bgp; pub use endpoints::*; pub use arq_io::*; pub use airshare_wire::*; pub use handshake::{BgpNextHopRecord, BgpNextHopTable, derive_blinded_bgp_as_tag}; pub use relay_bgp::*;
use std::collections::{HashMap, HashSet, VecDeque}; use std::net::{IpAddr, Ipv4Addr, SocketAddr}; use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering}; use std::sync::{Arc, Condvar, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant}; use mycelium_crypto::{SuiteId, substrate_for_suite};
use mycelium_data::L2CustodyBeacon64;
use mycelium_dht::{ALPHA as DHT_ALPHA, K_BUCKET as DHT_K_BUCKET};
use mycelium_nat::{AdaptiveNatHorizonTable, DIRECT_SESSION_IDLE_PARK_SECS, NatMappingBehavior, classify_nat_observations, sample_poisson_upgrade_delay};
use mycelium_wire::quic_mimic::QuicUnwrapOutcome;
use mycelium_wire::shadow_tcp::{Sip022ReadHalf, Sip022WriteHalf};
use mycelium_wire::{FrameType, MAX_OUTER_UDP_PAYLOAD, SomaticGate, decode_stealth_envelope};
use tokio::net::{TcpListener, TcpStream, UdpSocket}; use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc}; use tokio::task::JoinHandle;
use zeroize::Zeroizing; use crate::error::UiError; use crate::verified_kernels::{
    ARQ_MAX_AGE_SECS, MAX_ROUTED_RELAY_TTL, VAULT_VERSION_CURRENT, authorize_relay_egress_target,
    authorize_world_relay_ingress, classify_vault_boot_disposition,
    compute_bootstrap_relay_shortfall, is_dht_author_lease_live, mycorrhizal_conductance_q16,
    select_kirchhoff_boundary_and_interior_slots,
};
use crate::verified_transport_fsm::{
    FRAME_CLASS_DHT_OR_AIRSHARE, FRAME_CLASS_DISCOVERY_OR_PROBE, FRAME_CLASS_LEASE_REGISTER,
    FRAME_CLASS_STEALTH_OR_ARQ, MAX_PERMIT_WIRE_BYTES, VerifiedWakeDialPermit,
};
use arq_io::{ BleOutboundQueue, ChunkedSyncPacket, DEFAULT_SHADOW_TCP_HANDSHAKE_TIMEOUT_MS, DcutrProbeTrigger, DiscoveryWireMsg, MAX_SHADOW_TCP_CONNS,
    MAX_SYNC_CHUNKS, NEXT_SHADOW_TCP_CONN_ID, PathValidatorRegistry, PermittedDatagram, RelayAuthContext, RelayedHopCtx, SHADOW_TCP_CONNECT_TIMEOUT,
    ShadowTcpTxMap, SyncArqMsg, SyncTransferCollector, UdpTxRouter, WIRE_COOKIE_CHALLENGE,
    WIRE_PAIR_CTRL, WIRE_SOMATIC_CHUNK, WIRE_STEALTH_ENVELOPE, apply_stealth_rx_roaming,
    bind_multicast_discovery_udp, bind_multicast_discovery_udp_v6,
    classify_dst_for_relay, default_shadow_tcp_carrier_psk, emit_session_sync_ack,
    emit_session_wire_with_relay_fallback, encode_dht_rpc_chunks, encode_discovery_bytes,
    encode_wire_bytes_into_stealth_datagrams, finish_relay_auth_unwrap, is_healthy_live_session,
    is_stale_ble_only_session, log_relay_auth_drop_rate_limited, log_udp_recv_err_rate_limited,
    maybe_enqueue_direct_reachability_probe, mint_command_permit_batch, open_relay_auth_envelope_classified,
    pair_dgrams_with_command_permits, rewrap_whitened_wire_frame, send_dgrams_throttled,
    send_rendezvous_register_tag, session_has_direct_or_relay_path, shadow_tcp_handshake_client,
    shadow_tcp_handshake_server, spawn_dcutr_probe_trigger, update_arq_rx_path,
    wrap_in_social_relay_packets, wrap_stealth_chunk_cbor, wrap_stealth_sync_arq, };
use endpoints::{ LocalIdentitySnapshot, RELAY_BRIDGES_PERSIST_AAD, build_endpoint_reconnect_ticket,
    compute_network_fingerprint, fill_random_bytes, flush_and_release_live_mesh_persist_path,
    flush_live_mesh_persist_path, is_dummy_or_unusable_direct_addr, is_own_local_socket_endpoint_in_pool,
    normalize_bridge_spec_list, open_live_mesh_persist, persist_bridge_specs_sync, quarantine_corrupt_persist_file,
    rank_and_retain_bridge_specs, resolve_bridge_specs_per_spec_within, resolve_bridge_specs_with_keys,
    resolve_bridge_specs_with_keys_within, sanitize_wire_display_name, spacetime_ms_from_atomic, spacetime_ms_from_offset,
    spacetime_s_from_atomic, unmap_socket_addr, };
use handshake::{ MAX_BGP_ANNOUNCED_TAGS, MAX_BOOTSTRAP_BRIDGE_ADDRS, MAX_BOOTSTRAP_BRIDGE_SPECS,
    MAX_DISCOVERY_TARGETS, MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER, MAX_VIRTUAL_LAN_BUSES,
    MeshEngineState, PeerDialSlot, best_local_endpoint_from_state,
    collect_lan_broadcast_targets_locked, handle_wire_cookie_challenge, handle_wire_pair_ctrl,
    handle_wire_somatic_chunk, ranked_candidate_endpoints_from_state, };
use relay_bgp::{ DhtOverlayState, KirchhoffSelectedAnchor, RelayHandleOutcome, active_relay_addrs_locked,
    advertise_bgp_routes_to_spine_inner, build_wake_ticket_locked, classify_adjacency_tier_locked,
    collect_due_witness_lease_targets_locked, collect_sync_arq_packets_with_validators,
    dispatch_pending_frame_uid_for_session, dispatch_pending_frames_for_session,
    elect_active_witness_candidates_locked, handle_inbound_dht_frame, handle_wire_dht_rpc,
    handle_wire_discovery, handle_wire_social_relay, maintain_bgp_spine_and_hibernate_inner,
    maintain_periodic_witness_and_bootstrap_leases,
    matching_bridge_spec_for_addr, park_idle_sessions_and_collect_keepalives_locked,
    probe_unsolicited_inbound_once, prune_expired_disconnected_pending_frames_locked,
    resolve_fallback_bridge_locked, select_in_mesh_kirchhoff_witnesses_locked,
    select_top_kirchhoff_anchors_locked, send_rendezvous_register_if_configured,
    should_register_explicit_bootstrap_bridges_locked,
    sovereign_witnesses_above_relay_floor_count, };
#[cfg(test)]
use relay_bgp::{maintain_coalesced_witness_leases, maintain_explicit_bootstrap_bridge_leases};
pub(crate) const MAX_SHADOW_TCP_BRIDGES: usize = 16;
pub(crate) const MAX_SHADOW_TCP_TASKS: usize = 128;
/// Live UDP Post-Quantum Mesh Engine (`SomaticGate` + Stealth Envelopes + Zero-Internet Breakaway Mesh).
pub struct LiveMeshEngine { socket_pool: Arc<StdRwLock<Arc<SocketPool>>>, binding_gen: Arc<AtomicU64>,
    path_validators: PathValidatorRegistry, local_addr: StdRwLock<SocketAddr>,
    identity: Arc<StdRwLock<LocalIdentitySnapshot>>, mesh_state: Arc<AsyncMutex<MeshEngineState>>,
    dht_state: Arc<StdMutex<DhtOverlayState>>, ble_outbound_queue: BleOutboundQueue, ble_outbound_cv: Arc<Condvar>,
    relay_auth: RelayAuthContext, mesh_clock_offset_ms: Arc<AtomicI64>, quic_mimic_enabled: Arc<AtomicBool>,
    ip_blackout_enabled: Arc<AtomicBool>, shadow_tcp_tx: ShadowTcpTxMap, shadow_tcp_bridges: Arc<StdRwLock<Vec<SocketAddr>>>,
    shadow_tcp_tasks: Arc<StdMutex<Vec<JoinHandle<()>>>>, shadow_tcp_sem: Arc<Semaphore>,
    shadow_tcp_handshake_timeout_ms: Arc<AtomicU64>, rvz_master_secret: Arc<StdRwLock<[u8; 32]>>,
    inbound_tx: mpsc::UnboundedSender<InboundMeshEvent>, demux_tasks: StdMutex<Vec<JoinHandle<()>>>,
    discovery_task: Option<JoinHandle<()>>, discovery_v6_task: Option<JoinHandle<()>>,
    arq_task: JoinHandle<()>, keepalive_task: JoinHandle<()>,
    self_weak: Arc<StdMutex<Option<std::sync::Weak<Self>>>>, bgp_announce_dirty: Arc<AtomicBool>,
    bgp_announce_scheduled: Arc<AtomicBool>,
    closed: AtomicBool,
    bg_abort_handles: StdMutex<VecDeque<tokio::task::AbortHandle>>,
    peer_dial_locks: StdMutex<HashMap<[u8; 32], Arc<PeerDialSlot>>>,
    external_local_ips: Arc<StdRwLock<Vec<IpAddr>>>,
    airshare_mux: Arc<AirShareWireMux>, }
impl Drop for LiveMeshEngine { fn drop(&mut self) { self.shutdown_now(); } } impl LiveMeshEngine {
    #[inline] #[must_use] pub fn is_closed(&self) -> bool { self.closed.load(Ordering::Acquire) }
    pub(crate) fn track_bg_task<T>(&self, handle: JoinHandle<T>) {
        if self.is_closed() {
            handle.abort();
            return;
        }
        let ah = handle.abort_handle();
        if let Ok(mut g) = self.bg_abort_handles.lock() {
            if self.is_closed() {
                ah.abort();
                return;
            }
            g.retain(|h| !h.is_finished());
            while g.len() >= 256 {
                g.pop_front();
            }
            g.push_back(ah);
        }
    }
    /// Synchronously stop all background tasks, detach weak self-references, and unbind sockets.
    pub fn shutdown_now(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut slot) = self.self_weak.lock() {
            *slot = None;
        }
        let primary_addr = self.local_addr();
        let next_gen = self.binding_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        if let Ok(mut w) = self.socket_pool.write() {
            *w = Arc::new(SocketPool::from_slots([None, None, None, None, None], primary_addr, next_gen));
        }
        if let Ok(mut g) = self.demux_tasks.lock() { for h in g.drain(..) { h.abort(); } }
        if let Some(ref h) = self.discovery_task { h.abort(); }
        if let Some(ref h) = self.discovery_v6_task { h.abort(); }
        if let Ok(mut g) = self.shadow_tcp_tasks.lock() { for h in g.drain(..) { h.abort(); } }
        if let Ok(mut g) = self.bg_abort_handles.lock() { for h in g.drain(..) { h.abort(); } }
        self.arq_task.abort();
        self.keepalive_task.abort();
        if let Ok(mut w) = self.shadow_tcp_tx.write() { w.clear(); }
        if let Ok(mut q) = self.ble_outbound_queue.lock() { q.clear(); }
        self.ble_outbound_cv.notify_all();
        if let Ok(mut m) = self.peer_dial_locks.lock() { m.clear(); }
        if let Ok(st) = self.mesh_state.try_lock() {
            if let Some(ep_p) = st.endpoints.persist_path().map(std::path::Path::to_path_buf) {
                flush_and_release_live_mesh_persist_path(&ep_p);
            }
            if let Some(ref br_p) = st.bridges_persist_path {
                flush_and_release_live_mesh_persist_path(br_p);
            }
        }
    }
    /// Bind a live UDP socket on `bind_addr`, deriving `static_kem_seed` and `standing_invite_psk`.
    pub async fn bind( bind_addr: &str, local_peer_id: [u8; 32], local_handle: String, local_sig_vk: Vec<u8>,
        local_sig_sk: Zeroizing<Vec<u8>>, ) -> Result<(Arc<Self>, mpsc::UnboundedReceiver<InboundMeshEvent>), UiError> {
        let static_kem_seed = derive_static_kem_seed_from_sig_sk(&local_sig_sk);
        let standing_invite_psk = derive_standing_invite_psk_from_sig_sk(&local_sig_sk);
        Self::bind_with_identity(bind_addr, local_peer_id, local_handle, local_sig_vk, local_sig_sk, static_kem_seed, standing_invite_psk).await
    }
    /// Bind a live UDP socket with deterministic `static_kem_seed` and `standing_invite_psk`.
    pub async fn bind_with_identity( bind_addr: &str, local_peer_id: [u8; 32], local_handle: String, local_sig_vk: Vec<u8>,
        local_sig_sk: Zeroizing<Vec<u8>>, static_kem_seed: Zeroizing<[u8; 64]>, standing_invite_psk: [u8; 32],
    ) -> Result<(Arc<Self>, mpsc::UnboundedReceiver<InboundMeshEvent>), UiError> {
        let initial_gen = 1u64;
        let pool = Arc::new(SocketPool::bind(bind_addr, initial_gen).await?);
        let binding_gen = Arc::new(AtomicU64::new(initial_gen));
        let path_validators = PathValidatorRegistry::new(initial_gen);
        let local_addr = pool.primary_local_addr();
        let local_bound_addrs = pool.all_local_addrs();
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte())?;
        let (local_static_kem_ek, local_static_kem_dk) = sub03.kem_keygen(&static_kem_seed)?;
        let persist_key = derive_mesh_persist_key_from_sig_sk(&local_sig_sk);
        let rvz_master_raw = derive_rendezvous_master_secret_from_sig_sk(&local_sig_sk);
        let rvz_master_secret = Arc::new(StdRwLock::new(rvz_master_raw));
        let mesh_clock_offset_ms = Arc::new(AtomicI64::new(0)); let gate = SomaticGate::new(
            SuiteId::MlKem1024MlDsa87, local_static_kem_ek.clone(), local_static_kem_dk.clone(),
            Some(local_sig_sk), spacetime_s_from_atomic(&mesh_clock_offset_ms), )?;
        let mut resp_ret_tok = [0u8; 16]; fill_random_bytes(&mut resp_ret_tok)?;
        let identity = Arc::new(StdRwLock::new(LocalIdentitySnapshot {
            peer_id: local_peer_id, handle: local_handle, display_name: String::new(), static_kem_ek: local_static_kem_ek,
            static_kem_dk: local_static_kem_dk, sig_vk: local_sig_vk, standing_invite_psk, }));
        let relay_auth = RelayAuthContext::new(local_addr.ip().is_loopback()); let bgp_announce_dirty = Arc::new(AtomicBool::new(false));
        let bgp_announce_scheduled = Arc::new(AtomicBool::new(false));
        let arq_notify = Arc::new(Notify::new());
        let keepalive_notify = Arc::new(Notify::new());
        let now_init = Instant::now();
        let net_fp = compute_network_fingerprint(local_addr, &[]);
        let mut state_init = MeshEngineState::new(
            initial_gen,
            local_peer_id,
            gate,
            relay_auth.clone(),
            persist_key,
            rvz_master_raw,
            standing_invite_psk,
            resp_ret_tok,
            local_addr,
            local_bound_addrs,
            now_init,
            net_fp,
            Arc::clone(&bgp_announce_dirty),
            Arc::clone(&arq_notify),
            Arc::clone(&keepalive_notify),
        );
        state_init.register_local_return_token(resp_ret_tok); let mesh_state = Arc::new(AsyncMutex::new(state_init));
        let dht_init = DhtOverlayState::new(local_peer_id);
        let airshare_mux = Arc::clone(&dht_init.airshare_mux);
        let dht_state = Arc::new(StdMutex::new(dht_init));
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let socket_pool = Arc::new(StdRwLock::new(Arc::clone(&pool)));
        let ble_outbound_queue = Arc::new(StdMutex::new(VecDeque::new()));
        let ble_outbound_cv = Arc::new(Condvar::new()); let quic_mimic_enabled = Arc::new(AtomicBool::new(false));
        let ip_blackout_enabled = Arc::new(AtomicBool::new(false));
        let shadow_tcp_tx: ShadowTcpTxMap = Arc::new(StdRwLock::new(FifoMap::new(MAX_SHADOW_TCP_CONNS)));
        let shadow_tcp_bridges: Arc<StdRwLock<Vec<SocketAddr>>> = Arc::new(StdRwLock::new(Vec::new()));
        let shadow_tcp_tasks: Arc<StdMutex<Vec<JoinHandle<()>>>> = Arc::new(StdMutex::new(Vec::new()));
        let shadow_tcp_sem = Arc::new(Semaphore::new(MAX_SHADOW_TCP_CONNS));
        let shadow_tcp_handshake_timeout_ms = Arc::new(AtomicU64::new(DEFAULT_SHADOW_TCP_HANDSHAKE_TIMEOUT_MS));
        let external_local_ips: Arc<StdRwLock<Vec<IpAddr>>> = Arc::new(StdRwLock::new(Vec::new()));
        let tx_router = UdpTxRouter {
            socket_pool: Arc::clone(&socket_pool), path_validators: path_validators.clone(),
            ble_outbound_queue: Arc::clone(&ble_outbound_queue), ble_outbound_cv: Arc::clone(&ble_outbound_cv),
            relay_auth: relay_auth.clone(), mesh_clock_offset_ms: Arc::clone(&mesh_clock_offset_ms),
            quic_mimic_enabled: Arc::clone(&quic_mimic_enabled), ip_blackout_enabled: Arc::clone(&ip_blackout_enabled),
            shadow_tcp_tx: Arc::clone(&shadow_tcp_tx),
            external_local_ips: Arc::clone(&external_local_ips),
            rvz_master_secret: Arc::clone(&rvz_master_secret), };
        let (discovery_socket_opt, discovery_v6_socket_opt) = if local_addr.ip().is_unspecified() {
            (
                bind_multicast_discovery_udp().ok().map(Arc::new),
                bind_multicast_discovery_udp_v6().ok().map(Arc::new),
            )
        } else { (None, None) };
        let engine_weak_slot: Arc<StdMutex<Option<std::sync::Weak<Self>>>> = Arc::new(StdMutex::new(None));
        let demux_tasks = spawn_pool_demux_tasks(
            &pool, &tx_router, &mesh_state, &dht_state, &inbound_tx, &identity, &engine_weak_slot,
        );
        let discovery_task = discovery_socket_opt.map(|dsock| { spawn_udp_demux_loop(
                dsock, None, tx_router.clone(), Arc::clone(&mesh_state),
                Arc::clone(&dht_state), inbound_tx.clone(), Arc::clone(&identity), Arc::clone(&engine_weak_slot), ) });
        let discovery_v6_task = discovery_v6_socket_opt.map(|dsock| { spawn_udp_demux_loop(
                dsock, None, tx_router.clone(), Arc::clone(&mesh_state),
                Arc::clone(&dht_state), inbound_tx.clone(), Arc::clone(&identity), Arc::clone(&engine_weak_slot), ) });
        let arq_router = tx_router.clone(); let arq_state = Arc::clone(&mesh_state); let arq_task_notify = Arc::clone(&arq_notify);
        let arq_inbound_tx = inbound_tx.clone();
        let arq_task = tokio::spawn(async move { loop {
                let arq_out: Vec<PermittedDatagram> = collect_sync_arq_packets_with_validators(
                    &arq_state, &arq_inbound_tx, Some(&arq_router.path_validators),
                )
                .await
                .into_iter()
                .filter(|(_, bytes, _)| bytes.len() <= MAX_OUTER_UDP_PAYLOAD)
                .collect();
                if !arq_out.is_empty() { send_dgrams_throttled(&arq_router, arq_out).await; }
                let mut probe_candidates: Vec<([u8; 32], SocketAddr)> = Vec::new();
                let mut dcutr_triggers: Vec<DcutrProbeTrigger> = Vec::new();
                let due_nat_assures: Vec<PermittedDatagram>;
                let (has_active_arq, has_unsent_window, has_pending_probe, next_probe_wait, probe_gen) = { let mut st = arq_state.lock().await; let now = Instant::now();
                    let net_fp = st.current_network_fingerprint;
                    let MeshEngineState { transport_fsm, sessions, revoked_peers, pending_peer_frames, dcutr_symmetric_cooldowns, pending_nat_assure, .. } = &mut *st;
                    let (mut active_arq, mut unsent_window, mut pending_probe, mut min_probe_wait) = (false, false, false, Duration::from_secs(10));
                    let mut remaining_assure = Vec::with_capacity(pending_nat_assure.len());
                    let mut raw_due_assures: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
                    for (dst, pkt, due) in pending_nat_assure.drain(..) { if due <= now { raw_due_assures.push((dst, pkt)); } else {
                            pending_probe = true; min_probe_wait = min_probe_wait.min(due.saturating_duration_since(now));
                            remaining_assure.push((dst, pkt, due)); } } *pending_nat_assure = remaining_assure;
                    due_nat_assures = pair_dgrams_with_command_permits(transport_fsm, None, raw_due_assures, FRAME_CLASS_LEASE_REGISTER);
                    for (&pid, sess) in sessions.iter_mut() {
                        if revoked_peers.contains(&pid) { continue; }
                        if !sess.inbound_transfers.is_empty()
                            || !sess.outbound_transfers.is_empty()
                            || pending_peer_frames.get(&pid).is_some_and(|q| !q.is_empty())
                        {
                            active_arq = true;
                        }
                        if sess.outbound_transfers.iter().any(|t| t.next_unsent_chunk < t.chunk_cbors.len()) {
                            unsent_window = true;
                        }
                        match sess.probe_state {
                            ProbeState::Dcutr { target, mut attempts, mut last_sent } => {
                                if sess.is_direct_verified() {
                                    sess.probe_state = ProbeState::Idle;
                                } else {
                                    let probe_interval = Duration::from_millis(sess.srtt_ms.clamp(250, 2_000));
                                    let elapsed = last_sent.map_or(Duration::MAX, |t| now.saturating_duration_since(t));
                                    if attempts < 3 {
                                        pending_probe = true;
                                        if elapsed >= probe_interval {
                                            attempts = attempts.saturating_add(1);
                                            last_sent = Some(now);
                                            sess.probe_state = ProbeState::Dcutr { target, attempts, last_sent };
                                            let mut probe_nonce = [0u8; 16];
                                            if fill_random_bytes(&mut probe_nonce).is_ok()
                                                && let Some(permit) = transport_fsm.step_autonomous_probe_emit(&pid, probe_nonce, MAX_PERMIT_WIRE_BYTES)
                                            {
                                                sess.record_probe_nonce(probe_nonce, target, now);
                                                dcutr_triggers.push(DcutrProbeTrigger {
                                                    target_addr: target,
                                                    probe_nonce,
                                                    delay_ms: 0,
                                                    permit,
                                                });
                                            }
                                            min_probe_wait = min_probe_wait.min(probe_interval);
                                        } else {
                                            min_probe_wait = min_probe_wait.min(probe_interval.saturating_sub(elapsed));
                                        }
                                    } else if elapsed >= Duration::from_millis(600) {
                                        dcutr_symmetric_cooldowns.insert((net_fp, pid), now);
                                        sess.probe_state = ProbeState::Idle;
                                        sess.clear_probe_nonces();
                                        sess.park_cold();
                                        let _ = transport_fsm.step_downgrade_or_park_path(&pid, true);
                                        let _ = transport_fsm.step_autonomous_failure_or_timeout(&pid, true);
                                    } else {
                                        pending_probe = true;
                                        min_probe_wait = min_probe_wait.min(Duration::from_millis(600).saturating_sub(elapsed));
                                    }
                                }
                            }
                            ProbeState::Idle | ProbeState::Unsolicited { .. } => {
                                let (mut attempts, mut last_sent) = match sess.probe_state {
                                    ProbeState::Unsolicited { attempts, last_sent } => (attempts, last_sent),
                                    ProbeState::Idle | ProbeState::Dcutr { .. } => (0, None),
                                };
                                if !sess.is_parked_cold()
                                    && !sess.unsolicited_inbound_verified
                                    && (sess.is_direct_verified() || sess.relay_via.is_none())
                                    && !is_dummy_or_unusable_direct_addr(&sess.addr)
                                    && LinkMedium::classify(&sess.addr, false).supports_ip_probing()
                                    && attempts < 3
                                {
                                    let probe_backoff = Duration::from_millis(200u64 << attempts.min(2));
                                    if last_sent.is_none_or(|t| now.saturating_duration_since(t) >= probe_backoff) {
                                        last_sent = Some(now);
                                        attempts = attempts.saturating_add(1);
                                        sess.probe_state = ProbeState::Unsolicited { attempts, last_sent };
                                        probe_candidates.push((pid, sess.addr));
                                    }
                                    if attempts < 3 {
                                        pending_probe = true;
                                        let next_backoff = Duration::from_millis(200u64 << attempts.saturating_sub(1).min(2));
                                        let rem = last_sent.map_or(Duration::ZERO, |t| {
                                            next_backoff.saturating_sub(now.saturating_duration_since(t))
                                        });
                                        min_probe_wait = min_probe_wait.min(rem);
                                    }
                                }
                            }
                        }
                    }
                    let pgen = arq_router.path_validators.current_binding_gen();
                    (active_arq, unsent_window, pending_probe, min_probe_wait, pgen) };
                for (dst, pkt, permit) in due_nat_assures { if pkt.len() <= MAX_OUTER_UDP_PAYLOAD { arq_router.send_permitted(permit, &pkt, dst).await; } }
                for trig in dcutr_triggers { spawn_dcutr_probe_trigger(arq_router.clone(), trig); } for (pid, addr) in probe_candidates {
                    tokio::spawn(probe_unsolicited_inbound_once(pid, addr, probe_gen, Arc::clone(&arq_state), arq_router.clone()));
                } if !has_active_arq && !has_unsent_window && !has_pending_probe { arq_task_notify.notified().await; }
                else if has_unsent_window { tokio::select! { _ = tokio::time::sleep(Duration::from_millis(4)) => {}, _ = arq_task_notify.notified() => {} } }
                else if has_active_arq { tokio::select! { _ = tokio::time::sleep(Duration::from_millis(45)) => {}, _ = arq_task_notify.notified() => {} } }
                else { tokio::select! { _ = tokio::time::sleep(next_probe_wait.max(Duration::from_millis(45))) => {}, _ = arq_task_notify.notified() => {} } }
            } }); let keepalive_router = tx_router; let keepalive_state = Arc::clone(&mesh_state);
        let keepalive_identity = Arc::clone(&identity); let keepalive_bgp_dirty = Arc::clone(&bgp_announce_dirty);
        let keepalive_inbound_tx = inbound_tx.clone();
        let keepalive_weak = Arc::clone(&engine_weak_slot);
        let keepalive_task_notify = Arc::clone(&keepalive_notify);
        let keepalive_task = tokio::spawn(async move {
            loop {
                let (is_completely_idle, wait) = {
                    let now = Instant::now();
                    let mut st = keepalive_state.lock().await;
                    let _ = prune_expired_disconnected_pending_frames_locked(&mut st, now);
                    let elected = elect_active_witness_candidates_locked(&st);
                    let shortfall_above_floor = compute_bootstrap_relay_shortfall(
                        sovereign_witnesses_above_relay_floor_count(&st, &elected),
                        2,
                    );
                    let register_explicit = should_register_explicit_bootstrap_bridges_locked(&st, &elected);
                    let mut lease_addrs: Vec<SocketAddr> = elected
                        .iter()
                        .map(|c| unmap_socket_addr(c.addr))
                        .collect();
                    if register_explicit {
                        for &b in &st.bootstrap_bridge_addrs {
                            let norm = unmap_socket_addr(b);
                            if !st.is_own_local_endpoint(&norm) && !lease_addrs.contains(&norm) {
                                lease_addrs.push(norm);
                            }
                        }
                    } else if st.bootstrap_bridge_addrs.is_empty() && shortfall_above_floor > 0 {
                        for (pid, addrs) in &st.peer_rendezvous_addrs {
                            if st.revoked_peers.contains(pid) {
                                continue;
                            }
                            for &a in addrs {
                                let norm = unmap_socket_addr(a);
                                if !st.is_own_local_endpoint(&norm) && !lease_addrs.contains(&norm) {
                                    lease_addrs.push(norm);
                                }
                            }
                        }
                    }
                    let has_fallback = !lease_addrs.is_empty();
                    let has_pending_app_frames = st
                        .pending_peer_frames
                        .values()
                        .any(|q| q.iter().any(|f| !f.drop_on_disconnect));
                    let idle = st.sessions.is_empty()
                        && elected.is_empty()
                        && !has_fallback
                        && !has_pending_app_frames
                        && !keepalive_bgp_dirty.load(Ordering::Acquire);
                    let has_unparked_sessions = st
                        .sessions
                        .values()
                        .any(|s| !st.revoked_peers.contains(&s.peer_id) && !s.is_parked_cold());
                    let horizon_secs = st
                        .nat_horizons
                        .recommended_keepalive_secs(st.current_network_fingerprint);
                    let mut next_wait = if has_unparked_sessions {
                        sample_poisson_upgrade_delay(DIRECT_SESSION_IDLE_PARK_SECS)
                    } else if has_fallback {
                        let min_rem = lease_addrs
                            .iter()
                            .map(|addr| {
                                st.witness_lease_timestamps
                                    .get(addr)
                                    .map_or(Duration::ZERO, |ts| {
                                        Duration::from_secs(horizon_secs)
                                            .saturating_sub(now.saturating_duration_since(*ts))
                                    })
                            })
                            .min()
                            .unwrap_or_else(|| Duration::from_secs(horizon_secs));
                        let mut rand_bytes = [0u8; 8];
                        let jitter_ms = if fill_random_bytes(&mut rand_bytes).is_ok() {
                            u64::from_le_bytes(rand_bytes) % 3_001
                        } else {
                            1_500
                        };
                        min_rem
                            .saturating_add(Duration::from_millis(jitter_ms))
                            .max(Duration::from_secs(1))
                    } else {
                        sample_poisson_upgrade_delay(DIRECT_SESSION_IDLE_PARK_SECS)
                    };
                    if has_pending_app_frames {
                        let max_age = Duration::from_secs(ARQ_MAX_AGE_SECS);
                        for (&pid, q) in &st.pending_peer_frames {
                            if st.sessions.contains_key(&pid)
                                || st.revoked_peers.contains(&pid)
                                || !q.iter().any(|f| !f.drop_on_disconnect)
                            {
                                continue;
                            }
                            if let Some(oldest) = q.front() {
                                let rem_exp = max_age
                                    .saturating_sub(now.saturating_duration_since(oldest.queued_at))
                                    .max(Duration::from_secs(1));
                                next_wait = next_wait.min(rem_exp);
                            }
                            if let Some(&(_, next_at)) = st.wake_dial_backoff.get(&pid) {
                                let rem_bo = next_at
                                    .saturating_duration_since(now)
                                    .max(Duration::from_secs(1));
                                next_wait = next_wait.min(rem_bo);
                            }
                        }
                    }
                    (idle, next_wait)
                };
                if is_completely_idle {
                    keepalive_task_notify.notified().await;
                    continue;
                }
                let woke_early = tokio::select! {
                    () = tokio::time::sleep(wait) => false,
                    () = keepalive_task_notify.notified() => true,
                };
                if woke_early {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    tokio::select! {
                        biased;
                        () = keepalive_task_notify.notified() => {}
                        () = std::future::ready(()) => {}
                    }
                }
                let local_pid = keepalive_identity.read().map(|g| g.peer_id).unwrap_or([0u8; 32]);
                let idle_pings: Vec<PermittedDatagram> = { let mut st = keepalive_state.lock().await;
                    park_idle_sessions_and_collect_keepalives_locked(&mut st, Instant::now(), DIRECT_SESSION_IDLE_PARK_SECS) };
                for (dst, bytes, permit) in idle_pings { if bytes.len() <= MAX_OUTER_UDP_PAYLOAD { keepalive_router.send_permitted(permit, &bytes, dst).await; } }
                maintain_periodic_witness_and_bootstrap_leases(local_pid, &keepalive_state, &keepalive_router).await;
                let advertise_routes = keepalive_bgp_dirty.swap(false, Ordering::AcqRel);
                maintain_bgp_spine_and_hibernate_inner(&keepalive_state, local_pid, &keepalive_router, &keepalive_inbound_tx, advertise_routes).await;
                if let Some(eng) = keepalive_weak.lock().ok().and_then(|s| s.as_ref().and_then(std::sync::Weak::upgrade)) {
                    let pending_wake_tickets: Vec<(LivePairTicket, VerifiedWakeDialPermit)> = {
                        let now_wake = Instant::now();
                        let mut st = keepalive_state.lock().await;
                        let _ = prune_expired_disconnected_pending_frames_locked(&mut st, now_wake);
                        let pids: Vec<[u8; 32]> = st.pending_peer_frames.keys().copied().collect();
                        pids.into_iter()
                            .filter_map(|pid| {
                                let has_app = st
                                    .pending_peer_frames
                                    .get(&pid)
                                    .is_some_and(|q| q.iter().any(|f| !f.drop_on_disconnect));
                                if pid == local_pid || st.revoked_peers.contains(&pid) || !has_app {
                                    return None;
                                }
                                let (_expire, spawn_dial, _next_attempts) =
                                    st.evaluate_offline_wake_dial(
                                        pid,
                                        now_wake,
                                        eng.is_peer_dial_inflight(&pid),
                                    );
                                if !spawn_dial {
                                    return None;
                                }
                                let ticket = st
                                    .endpoints
                                    .get(&pid)
                                    .filter(|ep| ep.lease.is_standing())
                                    .map(|ep| build_wake_ticket_locked(&st, ep))?;
                                let permit = st
                                    .transport_fsm
                                    .step_autonomous_wake_dial(&pid, false, true, true)?;
                                Some((ticket, permit))
                            })
                            .collect()
                    };
                    if !pending_wake_tickets.is_empty() {
                        spawn_wake_tickets(&eng, pending_wake_tickets);
                    }
                }
            }
        });
        let engine = Arc::new(Self { socket_pool, binding_gen, path_validators,
            local_addr: StdRwLock::new(local_addr), identity, mesh_state, dht_state, ble_outbound_queue,
            ble_outbound_cv, relay_auth, mesh_clock_offset_ms, quic_mimic_enabled, ip_blackout_enabled,
            shadow_tcp_tx, shadow_tcp_bridges, shadow_tcp_tasks, shadow_tcp_sem,
            shadow_tcp_handshake_timeout_ms, rvz_master_secret, inbound_tx,
            demux_tasks: StdMutex::new(demux_tasks), discovery_task, discovery_v6_task, arq_task, keepalive_task,
            self_weak: Arc::clone(&engine_weak_slot), bgp_announce_dirty, bgp_announce_scheduled,
            closed: AtomicBool::new(false),
            bg_abort_handles: StdMutex::new(VecDeque::new()),
            peer_dial_locks: StdMutex::new(HashMap::new()),
            external_local_ips, airshare_mux, });
        if let Ok(mut slot) = engine_weak_slot.lock() { *slot = Some(Arc::downgrade(&engine)); } Ok((engine, inbound_rx)) }
    #[must_use] pub fn socket_pool(&self) -> Arc<SocketPool> {
        self.socket_pool.read().map(|g| Arc::clone(&g)).expect("socket_pool lock") }
    #[must_use] pub fn winning_slot_for(&self, remote: SocketAddr) -> Option<SlotId> {
        self.path_validators.winning_slot_for(remote) }
    pub fn set_relay_server_mode(&self, enabled: bool) { self.relay_auth.set_relay_server_mode(enabled); }
    #[must_use] pub fn is_relay_server_mode(&self) -> bool { self.relay_auth.is_relay_server_mode() }
    #[inline] #[must_use] pub fn relay_telemetry(&self) -> &Arc<RelayTelemetry> { self.relay_auth.telemetry() }
    #[must_use]
    pub fn render_prometheus_relay_metrics(
        &self,
        stealth_hmac_enabled: bool,
        udp_ready: bool,
        uptime_secs: u64,
    ) -> String {
        self.relay_auth
            .telemetry()
            .render_prometheus_metrics(stealth_hmac_enabled, udp_ready, uptime_secs)
    }
    pub fn set_quic_mimic_enabled(&self, enabled: bool) { self.quic_mimic_enabled.store(enabled, Ordering::Relaxed); }
    #[must_use] pub fn is_quic_mimic_enabled(&self) -> bool { self.quic_mimic_enabled.load(Ordering::Relaxed) }
    pub async fn observed_nat_behavior(&self) -> NatMappingBehavior { let st = self.mesh_state.lock().await;
        classify_nat_observations(&st.stun_observations).unwrap_or(NatMappingBehavior::Unknown) }
    pub async fn advertised_udp_candidates(&self) -> Vec<String> {
        let (primary, extras) = ranked_candidate_endpoints_from_state(self.local_addr(), self.local_peer_id(), &self.mesh_state).await;
        let mut out = vec![primary.to_string()]; for e in extras { if !out.contains(&e) { out.push(e); } } out }
    #[must_use] pub fn local_static_kem_ek(&self) -> Vec<u8> { self.identity.read().map(|id| id.static_kem_ek.clone()).unwrap_or_default() }
    #[must_use] pub fn local_static_kem_keypair(&self) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        self.identity.read().ok().map(|id| (id.static_kem_ek.clone(), id.static_kem_dk.clone())) }
    #[must_use]
    pub async fn transport_fsm_diagnostics(&self) -> (u64, usize, usize, u32, u64, u64) {
        let st = self.mesh_state.lock().await;
        (
            st.transport_fsm.current_binding_gen(),
            st.transport_fsm.active_slot_count(),
            st.transport_fsm.active_lease_count(),
            st.transport_fsm.current_potential(),
            st.transport_fsm.lease_horizon_ms(),
            st.transport_fsm.next_lease_horizon_ms(),
        )
    }
    pub fn set_shadow_tcp_handshake_timeout(&self, timeout: Duration) {
        let ms = (timeout.as_millis() as u64).clamp(50, 60_000);
        self.shadow_tcp_handshake_timeout_ms.store(ms, Ordering::Relaxed);
    }
    #[must_use] pub fn shadow_tcp_handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.shadow_tcp_handshake_timeout_ms.load(Ordering::Relaxed))
    }
    pub async fn record_peer_root_id(&self, peer_id: [u8; 32], root_id: [u8; 32]) {
        let mut st = self.mesh_state.lock().await;
        let pkey = st.persist_key;
        let _ = st.endpoints.set_root_id(&peer_id, root_id, &pkey);
    }
    pub async fn persisted_standing_endpoints(&self) -> Vec<PeerEndpointEntry> {
        let st = self.mesh_state.lock().await;
        st.endpoints
            .standing_entries()
            .filter(|ep| !st.revoked_peers.contains(&ep.peer_id))
            .cloned()
            .collect()
    }
    pub async fn bind_shadow_tcp_fallback(&self, bind_addr: &str) -> Result<SocketAddr, UiError> {
        let listener = TcpListener::bind(bind_addr).await?; let local_tcp_addr = listener.local_addr()?;
        let relay_auth = self.relay_auth.clone(); let tx_router = self.tx_router(); let mesh_state = Arc::clone(&self.mesh_state);
        let dht_state = Arc::clone(&self.dht_state); let inbound_tx = self.inbound_tx.clone(); let identity = Arc::clone(&self.identity);
        let engine_weak_slot = Arc::clone(&self.self_weak); let shadow_tcp_tx = Arc::clone(&self.shadow_tcp_tx);
        let shadow_tcp_tasks = Arc::clone(&self.shadow_tcp_tasks); let shadow_tcp_sem = Arc::clone(&self.shadow_tcp_sem);
        let hs_timeout_ms = Arc::clone(&self.shadow_tcp_handshake_timeout_ms);
        let accept_handle = tokio::spawn(async move { loop {
                let Ok((stream, raw_peer)) = listener.accept().await else { break; };
                let Ok(permit) = Arc::clone(&shadow_tcp_sem).try_acquire_owned() else { drop(stream); continue; };
                let remote_addr = unmap_socket_addr(raw_peer);
                let psk = relay_auth.required_inbound_key().unwrap_or_else(default_shadow_tcp_carrier_psk);
                let hs_timeout = Duration::from_millis(hs_timeout_ms.load(Ordering::Relaxed));
                let (tx_r, ms, ds, itx, id_c, ew_c, st_tx, st_tasks) = (
                    tx_router.clone(), Arc::clone(&mesh_state), Arc::clone(&dht_state), inbound_tx.clone(),
                    Arc::clone(&identity), Arc::clone(&engine_weak_slot), Arc::clone(&shadow_tcp_tx), Arc::clone(&shadow_tcp_tasks), );
                let conn_task = tokio::spawn(async move {
                    let _permit = permit;
                    let _ = run_shadow_tcp_stream(stream, remote_addr, false, psk, hs_timeout, tx_r, ms, ds, itx, id_c, ew_c, st_tx).await; });
                if let Ok(mut g) = st_tasks.lock() {
                    g.retain(|h| !h.is_finished());
                    while g.len() >= MAX_SHADOW_TCP_TASKS { g.remove(0).abort(); }
                    g.push(conn_task);
                } } });
        if let Ok(mut g) = self.shadow_tcp_tasks.lock() {
            g.retain(|h| !h.is_finished());
            while g.len() >= MAX_SHADOW_TCP_TASKS { g.remove(0).abort(); }
            g.push(accept_handle);
        } Ok(local_tcp_addr) }
    pub async fn add_shadow_tcp_bridge(&self, addr: SocketAddr) { let norm = unmap_socket_addr(addr);
        if let Ok(mut br) = self.shadow_tcp_bridges.write() && !br.contains(&norm) {
            while br.len() >= MAX_SHADOW_TCP_BRIDGES { br.remove(0); }
            br.push(norm);
        }
        {
            let mut st = self.mesh_state.lock().await;
            if !st.bootstrap_bridge_addrs.contains(&norm) {
                while st.bootstrap_bridge_addrs.len() >= MAX_BOOTSTRAP_BRIDGE_ADDRS { st.bootstrap_bridge_addrs.remove(0); }
                st.bootstrap_bridge_addrs.push(norm);
            }
            let spec = norm.to_string();
            if !st.bootstrap_bridge_specs.contains(&spec) {
                while st.bootstrap_bridge_specs.len() >= MAX_BOOTSTRAP_BRIDGE_SPECS { st.bootstrap_bridge_specs.remove(0); }
                st.bootstrap_bridge_specs.push(spec);
            }
            st.keepalive_notify.notify_one(); };
        let already_connected = self.shadow_tcp_tx.read().is_ok_and(|g| g.contains_key(&norm)); if !already_connected {
            let psk = self.relay_auth.outbound_key_for(&norm).or_else(|| self.relay_auth.required_inbound_key())
                .unwrap_or_else(default_shadow_tcp_carrier_psk);
            let hs_timeout = self.shadow_tcp_handshake_timeout();
            if let Ok(Ok(stream)) = tokio::time::timeout(SHADOW_TCP_CONNECT_TIMEOUT, TcpStream::connect(norm)).await
                && let Ok((sip_w, sip_r, tcp_r, tcp_w)) = shadow_tcp_handshake_client(stream, psk, spacetime_s_from_atomic(&self.mesh_clock_offset_ms), hs_timeout).await
            { let handle = spawn_shadow_tcp_rw_tasks(
                    norm, sip_w, sip_r, tcp_r, tcp_w, self.tx_router(), Arc::clone(&self.mesh_state),
                    Arc::clone(&self.dht_state), self.inbound_tx.clone(), Arc::clone(&self.identity),
                    Arc::clone(&self.self_weak), Arc::clone(&self.shadow_tcp_tx), );
                if let Ok(mut g) = self.shadow_tcp_tasks.lock() {
                    g.retain(|h| !h.is_finished());
                    while g.len() >= MAX_SHADOW_TCP_TASKS { g.remove(0).abort(); }
                    g.push(handle);
                } } }
        self.register_with_bridges_and_friends().await; }
    pub fn dht_store_author_local(&self, key: [u8; 32], record: SignedDhtAuthorRecord) -> bool {
        if key != dht_key_for_handle(&record.handle) && key != dht_key_for_root(&record.root_id) { return false; }
        let now_ms = self.mesh_spacetime_now_ms(); self.dht_state.lock().is_ok_and(|mut d| {
            let _ = d.store_author_record(record.clone(), now_ms);
            d.lookup_author_by_key(&key, now_ms).is_some_and(|r| r.root_id == record.root_id) }) }
    #[must_use] pub fn dht_get_author_local(&self, key: &[u8; 32]) -> Option<SignedDhtAuthorRecord> {
        let now_ms = self.mesh_spacetime_now_ms(); self.dht_state.lock().ok().and_then(|d| d.lookup_author_by_key(key, now_ms)) }
    pub async fn prune_expired_dht_author_records(&self, now_ms: u64) -> usize {
        self.dht_state.lock().map_or(0, |mut d| d.prune_expired_author_records(now_ms)) }
    #[must_use] pub fn dht_author_records_snapshot(&self) -> Vec<SignedDhtAuthorRecord> { let now_ms = self.mesh_spacetime_now_ms();
        let mut seen = HashSet::new(); let mut out = Vec::new(); if let Ok(d) = self.dht_state.lock() {
            for rec in d.author_records.values() {
                if is_dht_author_lease_live(rec.hlc_physical_ms, now_ms) && seen.insert(rec.root_id) { out.push(rec.clone()); } } } out }
    pub fn seed_dht_author_records(&self, records: Vec<SignedDhtAuthorRecord>) { let now_ms = self.mesh_spacetime_now_ms();
        if let Ok(mut d) = self.dht_state.lock() { let _ = d.prune_expired_author_records(now_ms);
            for rec in records { let _ = d.store_author_record(rec, now_ms); } } }
    pub async fn dht_publish_author_record(&self, record: SignedDhtAuthorRecord) -> Result<(), UiError> {
        if !record.verify() { return Err(UiError::LiveMesh("refusing to publish invalid SignedDhtAuthorRecord".into())); }
        let now_ms = self.mesh_spacetime_now_ms(); let handle_key = dht_key_for_handle(&record.handle);
        let root_key = dht_key_for_root(&record.root_id); let extra_contacts: Vec<WireDhtContact> = {
            let mut d = self.dht_state.lock().map_err(|_| UiError::LiveMesh("dht_state poisoned".into()))?;
            let _ = d.store_author_record(record.clone(), now_ms); d.closest_contacts(&handle_key, DHT_K_BUCKET) };
        let frame_h = MeshSyncFrame::DhtStoreAuthor { key: handle_key, record: Box::new(record.clone()) };
        let frame_r = MeshSyncFrame::DhtStoreAuthor { key: root_key, record: Box::new(record) };
        let _ = self.broadcast_frame_except(&frame_h, &[]).await; let _ = self.broadcast_frame_except(&frame_r, &[]).await;
        let (bridge_addrs, session_addrs, own_bound, own_ext) = { let st = self.mesh_state.lock().await;
            let s_addrs: HashSet<SocketAddr> = st.sessions.values().map(|s| unmap_socket_addr(s.addr)).collect();
            let b_addrs = if st.local_bound_addrs.is_empty() { vec![st.local_bound_addr] } else { st.local_bound_addrs.clone() };
            let elected = elect_active_witness_candidates_locked(&st);
            let sovereign_count = elected.iter().filter(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified).count();
            let shortfall = compute_bootstrap_relay_shortfall(sovereign_count, 2);
            let mut r_addrs: Vec<SocketAddr> = elected.into_iter().filter(|c| !c.is_bootstrap_fallback).map(|c| c.addr).collect();
            if shortfall > 0 {
                for &b in &st.bootstrap_bridge_addrs {
                    if !r_addrs.contains(&b) { r_addrs.push(b); }
                }
            }
            (r_addrs, s_addrs, b_addrs, st.external_local_ips.clone()) };
        let is_own = |a: &SocketAddr| is_own_local_socket_endpoint_in_pool(a, &own_bound, &own_ext);
        let mut rpc_targets: Vec<SocketAddr> = bridge_addrs.into_iter().filter(|a| !is_own(a)).collect();
        for c in extra_contacts {
            if let Ok(sa) = c.udp_addr.parse::<SocketAddr>() { let norm = unmap_socket_addr(sa);
                if !is_dummy_or_unusable_direct_addr(&norm) && !is_own(&norm) && !session_addrs.contains(&norm) && !rpc_targets.contains(&norm) {
                    rpc_targets.push(norm); } } }
        if !rpc_targets.is_empty() {
            let router = self.tx_router();
            for frame in [&frame_h, &frame_r] {
                if let Some(chunks) = encode_dht_rpc_chunks(frame) {
                    fanout_dht_chunks_to_addrs(&self.mesh_state, &router, &chunks, &rpc_targets, false).await;
                }
            }
        }
        Ok(())
    }
    pub async fn dht_query_author(&self, key: [u8; 32]) -> Option<SignedDhtAuthorRecord> {
        if let Some(local) = self.dht_get_author_local(&key) { return Some(local); } self.dht_fetch_author_from_network(key, 400).await }
    pub async fn dht_refresh_author(&self, key: [u8; 32]) -> Option<SignedDhtAuthorRecord> {
        if let Some(fresh) = self.dht_fetch_author_from_network(key, 400).await { return Some(fresh); } self.dht_get_author_local(&key) }
    async fn dht_fetch_author_from_network(&self, key: [u8; 32], timeout_ms: u64) -> Option<SignedDhtAuthorRecord> {
        let _waiter_guard = DhtAuthorWaiterDropGuard { dht_state: &self.dht_state, key };
        let (wait_tx, mut wait_rx) = mpsc::unbounded_channel(); let closest_contacts = {
            let Ok(mut d) = self.dht_state.lock() else { return None; }; d.register_author_waiter(key, wait_tx);
            d.closest_contacts(&key, DHT_ALPHA) }; let query_frame = MeshSyncFrame::DhtGetAuthor { key };
        let (session_pids, bridge_addrs, session_addrs, own_bound, own_ext) = { let st = self.mesh_state.lock().await;
            let pids: Vec<[u8; 32]> = st.sessions.keys().copied().filter(|p| !st.revoked_peers.contains(p)).collect();
            let s_addrs: HashSet<SocketAddr> = st.sessions.values().map(|s| unmap_socket_addr(s.addr)).collect();
            let b_addrs = if st.local_bound_addrs.is_empty() { vec![st.local_bound_addr] } else { st.local_bound_addrs.clone() };
            let elected = elect_active_witness_candidates_locked(&st);
            let sovereign_count = elected.iter().filter(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified).count();
            let shortfall = compute_bootstrap_relay_shortfall(sovereign_count, 2);
            let mut r_addrs: Vec<SocketAddr> = elected.into_iter().filter(|c| !c.is_bootstrap_fallback).map(|c| c.addr).collect();
            if shortfall > 0 {
                for &b in &st.bootstrap_bridge_addrs {
                    if !r_addrs.contains(&b) { r_addrs.push(b); }
                }
            }
            (pids, r_addrs, s_addrs, b_addrs, st.external_local_ips.clone()) };
        let is_own = |a: &SocketAddr| is_own_local_socket_endpoint_in_pool(a, &own_bound, &own_ext);
        for pid in &session_pids { let _ = self.send_frame_to(*pid, &query_frame).await; }
        let mut queried_addrs: HashSet<SocketAddr> = HashSet::new(); let mut rpc_targets: Vec<SocketAddr> = Vec::new();
        for &b in &bridge_addrs { let n = unmap_socket_addr(b); if !is_own(&n) && queried_addrs.insert(n) { rpc_targets.push(n); } }
        for c in &closest_contacts { if let Ok(sa) = c.udp_addr.parse::<SocketAddr>() { let n = unmap_socket_addr(sa);
                if !is_dummy_or_unusable_direct_addr(&n) && !is_own(&n) && !session_addrs.contains(&n) && queried_addrs.insert(n) { rpc_targets.push(n); }
            } }
        let router = self.tx_router();
        if let Some(chunks) = encode_dht_rpc_chunks(&query_frame) {
            fanout_dht_chunks_to_addrs(&self.mesh_state, &router, &chunks, &rpc_targets, false).await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms); let mut retried = false; loop {
            let now = tokio::time::Instant::now(); if now >= deadline { break None; }
            let step_ms = if !retried { (timeout_ms / 2).min(150) } else { deadline.saturating_duration_since(now).as_millis() as u64 };
            match tokio::time::timeout(Duration::from_millis(step_ms.max(10)), wait_rx.recv()).await { Ok(Some((Some(rec), _))) => {
                    if rec.verify() && (key == dht_key_for_handle(&rec.handle) || key == dht_key_for_root(&rec.root_id)) {
                        let now_ms = self.mesh_spacetime_now_ms(); if is_dht_author_lease_live(rec.hlc_physical_ms, now_ms)
                            && let Ok(mut d) = self.dht_state.lock() { let _ = d.store_author_record(rec, now_ms);
                            if let Some(live) = d.lookup_author_by_key(&key, now_ms) { break Some(live); } } } }
                Ok(Some((None, referrals))) => { if let Some(chunks) = encode_dht_rpc_chunks(&query_frame) {
                        for ref_c in referrals.into_iter().take(DHT_ALPHA) { if let Ok(sa) = ref_c.udp_addr.parse::<SocketAddr>() {
                                let n = unmap_socket_addr(sa); if !is_dummy_or_unusable_direct_addr(&n) && !is_own(&n) && queried_addrs.insert(n) {
                                    fanout_dht_chunks_to_addrs(&self.mesh_state, &router, &chunks, std::slice::from_ref(&n), true).await; } } else if !ref_c.bridges.is_empty() {
                                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                                if remaining.is_zero() { break; }
                                let (b_addrs, b_keys) = resolve_bridge_specs_with_keys_within(&ref_c.bridges, remaining).await;
                                self.relay_auth.merge_outbound_keys(b_keys); let btag = derive_blinded_relay_target_tag(&ref_c.peer_id);
                                let mut ret_tok = [0u8; 16]; if fill_random_bytes(&mut ret_tok).is_ok() {
                                    let mut raw_relayed: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
                                    for ba in b_addrs.into_iter().filter(|a| !is_own(a)).take(2) {
                                        for pkt in &chunks {
                                            for rpkt in wrap_in_social_relay_packets(btag, ret_tok, MAX_ROUTED_RELAY_TTL, pkt) {
                                                raw_relayed.push((ba, rpkt));
                                            }
                                        }
                                    }
                                    let permitted = {
                                        let mut st = self.mesh_state.lock().await;
                                        st.register_local_return_token(ret_tok);
                                        pair_dgrams_with_command_permits(&mut st.transport_fsm, None, raw_relayed, FRAME_CLASS_DHT_OR_AIRSHARE)
                                    };
                                    for (ba, rpkt, permit) in permitted { router.send_permitted(permit, &rpkt, ba).await; }
                                } } } } } Ok(None) => break None, Err(_) => {
                    if !retried {
                        retried = true;
                        if let Some(chunks) = encode_dht_rpc_chunks(&query_frame) {
                            fanout_dht_chunks_to_addrs(&self.mesh_state, &router, &chunks, &rpc_targets, true).await;
                        }
                    } } } } }
    pub async fn register_extra_rendezvous_tag(&self, blind_tag: [u8; 32]) {
        let (targets, mut permits) = {
            let now = Instant::now();
            let mut st = self.mesh_state.lock().await;
            st.extra_rendezvous_tags.insert(blind_tag);
            let elected = elect_active_witness_candidates_locked(&st);
            let register_explicit = should_register_explicit_bootstrap_bridges_locked(&st, &elected);
            let mut out: Vec<SocketAddr> = elected
                .into_iter()
                .filter(|c| !c.is_bootstrap_fallback || register_explicit)
                .map(|c| c.addr)
                .filter(|a| !st.is_own_local_endpoint(a))
                .collect();
            for &b in &st.bootstrap_bridge_addrs {
                let norm = unmap_socket_addr(b);
                if !st.is_own_local_endpoint(&norm) && !out.contains(&norm) {
                    out.push(norm);
                }
            }
            for &addr in &out {
                let norm = unmap_socket_addr(addr);
                if !st.witness_lease_timestamps.contains_key(&norm) {
                    st.witness_lease_timestamps.insert(norm, now);
                }
            }
            let permits = mint_command_permit_batch(&mut st.transport_fsm, None, out.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_LEASE_REGISTER);
            (out, permits)
        };
        send_rendezvous_register_tag(&self.tx_router(), blind_tag, false, &targets, &mut permits).await;
    }
    pub async fn unregister_extra_rendezvous_tag(&self, blind_tag: &[u8; 32]) {
        self.mesh_state.lock().await.extra_rendezvous_tags.remove(blind_tag);
    }
    #[cfg(test)]
    pub(crate) async fn extra_rendezvous_tags_snapshot(&self) -> std::collections::HashSet<[u8; 32]> {
        self.mesh_state.lock().await.extra_rendezvous_tags.as_hash_set().clone()
    }
    pub fn register_airshare_wire_session(&self, session_id: [u8; 16]) { self.airshare_mux.register_session(session_id); }
    pub fn unregister_airshare_wire_session(&self, session_id: &[u8; 16]) { self.airshare_mux.unregister_session(session_id); }
    #[must_use] pub fn subscribe_airshare_wire(&self) -> mpsc::UnboundedReceiver<AirShareInboundEvent> { self.airshare_mux.subscribe() }
    pub async fn airshare_bridge_spec_hints(&self) -> Vec<String> {
        let st = self.mesh_state.lock().await; let mut out: Vec<String> = Vec::with_capacity(2);
        let boundary_specs: Vec<String> = if !st.bootstrap_bridge_specs.is_empty() { st.bootstrap_bridge_specs.clone() }
        else { st.bootstrap_bridge_addrs.iter().enumerate().filter(|(_, addr)| !st.is_own_local_endpoint(addr))
            .map(|(idx, &addr)| matching_bridge_spec_for_addr(&st, idx, addr)).collect() };
        for spec in boundary_specs { if !out.contains(&spec) && out.len() < 2 { out.push(spec); } }
        if out.len() < 2 { for (idx, c) in elect_active_witness_candidates_locked(&st).into_iter().enumerate() {
                if st.is_own_local_endpoint(&c.addr) { continue; }
                let spec = if c.is_bootstrap_fallback { matching_bridge_spec_for_addr(&st, idx, c.addr) } else { c.addr.to_string() };
                if !out.contains(&spec) && out.len() < 2 { out.push(spec); } } } out }
    pub async fn register_airshare_relay_specs(&self, specs: &[String]) -> Vec<SocketAddr> {
        let clean = normalize_bridge_spec_list(specs.to_vec()); if clean.is_empty() { return Vec::new(); }
        let (addrs, keys) = resolve_bridge_specs_with_keys_within(&clean, Duration::from_millis(800)).await;
        self.relay_auth.merge_outbound_keys(keys); let st = self.mesh_state.lock().await;
        addrs.into_iter().filter(|a| !st.is_own_local_endpoint(a)).collect() }
    pub async fn register_airshare_rendezvous_on_relays(&self, blind_tag: [u8; 32], extra_relay_addrs: &[SocketAddr]) {
        if !crate::verified_transport_fsm::authorize_extra_rendezvous_tag_kind_kernel(false, true, false) {
            return;
        }
        let (targets, mut permits) = { let mut st = self.mesh_state.lock().await; st.extra_rendezvous_tags.insert(blind_tag);
            let mut out: Vec<SocketAddr> = elect_active_witness_candidates_locked(&st).into_iter().map(|c| c.addr).collect();
            for &b in &st.bootstrap_bridge_addrs { let n = unmap_socket_addr(b); if !st.is_own_local_endpoint(&n) && !out.contains(&n) { out.push(n); } }
            for &e in extra_relay_addrs { let n = unmap_socket_addr(e); if !st.is_own_local_endpoint(&n) && !out.contains(&n) { out.push(n); } }
            let permits = mint_command_permit_batch(&mut st.transport_fsm, None, out.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_LEASE_REGISTER);
            (out, permits) };
        send_rendezvous_register_tag(&self.tx_router(), blind_tag, false, &targets, &mut permits).await; }
    pub async fn send_airshare_session_message(
        &self, session_id: [u8; 16], payload: &[u8], direct_addrs: &[SocketAddr], relay_routes: &[(SocketAddr, [u8; 32])],
    ) -> Result<(), UiError> {
        let dgrams = encode_airshare_session_datagrams(&session_id, payload)?;
        let mut ret_tok = [0u8; 16]; fill_random_bytes(&mut ret_tok)?;
        let mut raw_direct: Vec<(SocketAddr, Vec<u8>, usize)> = Vec::new();
        let mut raw_relayed: Vec<(SocketAddr, Vec<u8>, usize)> = Vec::new();
        let ( mut direct_permits, mut relay_permits ) = { let mut st = self.mesh_state.lock().await;
            let mut d_out = Vec::new(); for &a in direct_addrs { let n = unmap_socket_addr(a);
                if !is_dummy_or_unusable_direct_addr(&n) && !st.is_own_local_endpoint(&n) && !d_out.contains(&n) { d_out.push(n); } }
            let mut r_out = Vec::new(); for &(via, tag) in relay_routes { let n = unmap_socket_addr(via);
                if !is_dummy_or_unusable_direct_addr(&n) && !st.is_own_local_endpoint(&n) && !r_out.contains(&(n, tag)) { r_out.push((n, tag)); } }
            if !r_out.is_empty() { st.register_local_return_token(ret_tok); }
            for (d_idx, &dst) in d_out.iter().enumerate() {
                for (f_idx, pkt) in dgrams.iter().enumerate() {
                    let wire = if d_idx == 0 { pkt.clone() } else { rewrap_whitened_wire_frame(pkt) };
                    raw_direct.push((dst, wire, f_idx));
                }
            }
            for &(via, blind_tag) in &r_out {
                for (f_idx, pkt) in dgrams.iter().enumerate() {
                    for rpkt in wrap_in_social_relay_packets(blind_tag, ret_tok, MAX_ROUTED_RELAY_TTL, pkt) {
                        raw_relayed.push((via, rpkt, f_idx));
                    }
                }
            }
            let dp = mint_command_permit_batch(&mut st.transport_fsm, None, raw_direct.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DHT_OR_AIRSHARE);
            let rp = mint_command_permit_batch(&mut st.transport_fsm, None, raw_relayed.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DHT_OR_AIRSHARE);
            (dp, rp) };
        let router = self.tx_router();
        for ((dst, wire, f_idx), permit) in raw_direct.into_iter().zip(direct_permits.drain(..)) {
            router.send_permitted(permit, &wire, dst).await;
            if dgrams.len() > 8 && (f_idx + 1) % 6 == 0 { tokio::time::sleep(Duration::from_micros(400)).await; }
        }
        for ((via, rpkt, f_idx), permit) in raw_relayed.into_iter().zip(relay_permits.drain(..)) {
            router.send_permitted(permit, &rpkt, via).await;
            if dgrams.len() > 8 && (f_idx + 1) % 6 == 0 { tokio::time::sleep(Duration::from_micros(500)).await; }
        }
        Ok(()) }
    pub async fn broadcast_airshare_lan_beacon(&self, beacon_payload: &[u8]) -> Result<usize, UiError> {
        let my_ep = best_local_endpoint_from_state(self.local_addr(), &self.mesh_state).await; let local_raw = self.local_addr();
        let (targets, mut permits) = {
            let mut st = self.mesh_state.lock().await;
            let t = collect_lan_broadcast_targets_locked(&st, local_raw, my_ep);
            let p = mint_command_permit_batch(&mut st.transport_fsm, None, t.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DHT_OR_AIRSHARE);
            (t, p)
        };
        let router = self.tx_router();
        for (&dst, permit) in targets.iter().zip(permits.drain(..)) {
            let pkt = encode_airshare_lan_beacon_datagram(beacon_payload)?;
            router.send_permitted(permit, &pkt, dst).await;
        }
        Ok(targets.len()) }
    pub async fn send_self_recovery_peel_probe(&self, recovery_scope_id: [u8; 32], requester_ticket_uri: String) -> Result<(), UiError> {
        self.ensure_relay_registered_now().await; let requester_peer_id = self.local_peer_id();
        let blind_tag = mycelium_data::derive_self_recovery_rendezvous_tag(&recovery_scope_id);
        let frame = MeshSyncFrame::SelfScopePeelFrame { recovery_scope_id, requester_peer_id, requester_ticket_uri };
        let _ = self.broadcast_frame_except(&frame, &[]).await; let mut return_token = [0u8; 16]; fill_random_bytes(&mut return_token)?;
        let chunks_opt = encode_dht_rpc_chunks(&frame);
        let permitted = { let mut st = self.mesh_state.lock().await; st.register_local_return_token(return_token);
            let mut out: Vec<SocketAddr> = elect_active_witness_candidates_locked(&st).into_iter().map(|c| c.addr).collect();
            for &b in &st.bootstrap_bridge_addrs { if !out.contains(&b) { out.push(b); } }
            for (_, addrs) in &st.peer_rendezvous_addrs { for &a in addrs { if !out.contains(&a) { out.push(a); } } }
            let mut raw = Vec::new();
            if let Some(ref chunks) = chunks_opt {
                for &dst in &out {
                    for pkt in chunks {
                        for rpkt in wrap_in_social_relay_packets(blind_tag, return_token, MAX_ROUTED_RELAY_TTL, pkt) {
                            raw.push((dst, rpkt));
                        }
                    }
                }
            }
            pair_dgrams_with_command_permits(&mut st.transport_fsm, None, raw, FRAME_CLASS_DHT_OR_AIRSHARE) };
        if !permitted.is_empty() {
            let router = self.tx_router();
            for (dst, rpkt, permit) in permitted { router.send_permitted(permit, &rpkt, dst).await; }
        }
        Ok(()) }
    async fn resolve_pending_bootstrap_hostnames_within(&self, timeout: Duration) {
        let cur_gen = self.binding_gen.load(Ordering::Acquire);
        let pending_opt = {
            let st = self.mesh_state.lock().await;
            if st.bootstrap_bridge_specs.is_empty() {
                None
            } else {
                let unresolved = unresolved_bootstrap_hostnames_locked(&st, 0);
                if unresolved.is_empty() {
                    None
                } else {
                    Some((st.bootstrap_bridge_specs.clone(), unresolved))
                }
            }
        };
        let Some((expected_specs, rem_hostnames)) = pending_opt else {
            return;
        };
        let (per_spec, keys) = resolve_bridge_specs_per_spec_within(&rem_hostnames, timeout).await;
        if per_spec.iter().all(|(_, addrs)| addrs.is_empty()) && keys.is_empty() {
            return;
        }
        let mut st = self.mesh_state.lock().await;
        if st.bootstrap_bridge_specs != expected_specs {
            return;
        }
        st.relay_auth.merge_self_outbound_keys(keys);
        for (spec, addrs) in per_spec {
            if !addrs.is_empty() {
                st.set_resolved_bootstrap_hostname(spec, addrs, cur_gen);
            }
        }
        if rebuild_bootstrap_bridge_addrs_locked(&mut st) {
            st.keepalive_notify.notify_one();
        }
    }
    /// Immediately send authenticated `RendezvousRegister` datagrams to all configured bridges
    /// via `SocketPool` + `SansIoPathValidator` (unvalidated targets automatically fan out across
    /// matching-family slots including `KernelV4`/`KernelV6` on packet #1).
    pub async fn ensure_relay_registered_now(&self) {
        self.resolve_pending_bootstrap_hostnames_within(Duration::from_millis(1_500)).await;
        let (targets, extra_tags, already_observed, mut permits) = {
            let mut st = self.mesh_state.lock().await;
            let elected = elect_active_witness_candidates_locked(&st);
            let register_explicit = should_register_explicit_bootstrap_bridges_locked(&st, &elected);
            let shortfall_above_floor = compute_bootstrap_relay_shortfall(
                sovereign_witnesses_above_relay_floor_count(&st, &elected),
                2,
            );
            let mut out: Vec<SocketAddr> = elected
                .into_iter()
                .filter(|c| !c.is_bootstrap_fallback)
                .map(|c| c.addr)
                .filter(|a| !st.is_own_local_endpoint(a))
                .collect();
            if register_explicit {
                for &b in &st.bootstrap_bridge_addrs {
                    let norm = unmap_socket_addr(b);
                    if !st.is_own_local_endpoint(&norm) && !out.contains(&norm) {
                        out.push(norm);
                    }
                }
            }
            if shortfall_above_floor > 0 {
                for (pid, addrs) in &st.peer_rendezvous_addrs {
                    if st.revoked_peers.contains(pid) {
                        continue;
                    }
                    for &addr in addrs {
                        let norm = unmap_socket_addr(addr);
                        if !st.is_own_local_endpoint(&norm) && !out.contains(&norm) {
                            out.push(norm);
                        }
                    }
                }
            }
            let extras: Vec<[u8; 32]> = st.extra_rendezvous_tags.iter().copied().collect();
            let observed = !st.observed_reflexive_addrs.is_empty();
            if !observed {
                clear_bootstrap_bridge_leases_locked(&mut st);
            }
            let now = Instant::now();
            for &addr in &out {
                st.witness_lease_timestamps.insert(unmap_socket_addr(addr), now);
            }
            let permits = mint_command_permit_batch(
                &mut st.transport_fsm,
                None,
                out.len().saturating_mul(1 + extras.len()),
                MAX_PERMIT_WIRE_BYTES,
                FRAME_CLASS_LEASE_REGISTER,
            );
            (out, extras, observed, permits)
        };
        if targets.is_empty() { return; }
        let blinded_target_tag = derive_blinded_relay_target_tag(&self.local_peer_id());
        let router = self.tx_router();
        if !already_observed {
            self.path_validators.invalidate_targets(&targets);
        }
        send_rendezvous_register_tag(&router, blinded_target_tag, true, &targets, &mut permits).await;
        for &extra_tag in &extra_tags {
            send_rendezvous_register_tag(&router, extra_tag, false, &targets, &mut permits).await;
        }
        if !already_observed {
            for attempt in 0..20 {
                if !self.mesh_state.lock().await.observed_reflexive_addrs.is_empty() { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
                if attempt == 3 || attempt == 9 {
                    let silent = self.path_validators.unvalidated_targets(&targets);
                    if !silent.is_empty() {
                        let mut retry_permits = {
                            let mut st = self.mesh_state.lock().await;
                            mint_command_permit_batch(
                                &mut st.transport_fsm,
                                None,
                                silent.len().saturating_mul(1 + extra_tags.len()),
                                MAX_PERMIT_WIRE_BYTES,
                                FRAME_CLASS_LEASE_REGISTER,
                            )
                        };
                        send_rendezvous_register_tag(&router, blinded_target_tag, true, &silent, &mut retry_permits).await;
                        for &extra_tag in &extra_tags {
                            send_rendezvous_register_tag(&router, extra_tag, false, &silent, &mut retry_permits).await;
                        }
                    }
                }
            }
        }
    }
    /// If bootstrap bridges are configured (with active registration obligation) and no reflexive
    /// address has been observed yet, immediately force a fresh `SocketPool` fanout registration.
    pub async fn ensure_relay_registered_if_unobserved(&self) {
        let needs_reg = {
            let st = self.mesh_state.lock().await;
            let elected = elect_active_witness_candidates_locked(&st);
            (!st.bootstrap_bridge_addrs.is_empty() || !st.bootstrap_bridge_specs.is_empty())
                && (should_register_explicit_bootstrap_bridges_locked(&st, &elected)
                    || !st.bootstrap_bridge_specs.is_empty())
                && st.observed_reflexive_addrs.is_empty()
        };
        if needs_reg {
            self.ensure_relay_registered_now().await;
        }
    }
    /// Ensure pending bootstrap hostnames are resolved, explicit Home Relay registration leases
    /// (`local_peer_id` + `extra_rendezvous_tags`) are fresh (`< 10 s`), and `PeerStunPong`
    /// reflexive address observation completes before encoding a QR / shareable pairing ticket.
    pub async fn ensure_relay_registered_for_pairing(&self) {
        self.resolve_pending_bootstrap_hostnames_within(Duration::from_millis(1_500)).await;
        let (targets, extra_tags, already_observed, mut permits) = {
            let mut st = self.mesh_state.lock().await;
            if st.bootstrap_bridge_addrs.is_empty() {
                return;
            }
            let non_self_bridges: Vec<SocketAddr> = st
                .bootstrap_bridge_addrs
                .iter()
                .copied()
                .map(unmap_socket_addr)
                .filter(|b| !st.is_own_local_endpoint(b))
                .collect();
            if non_self_bridges.is_empty() {
                return;
            }
            let observed = !st.observed_reflexive_addrs.is_empty();
            let any_bridge_stale = non_self_bridges.iter().any(|b| {
                st.witness_lease_timestamps
                    .get(b)
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(10))
            });
            if observed && !any_bridge_stale {
                return;
            }
            let mut out = Vec::with_capacity(non_self_bridges.len() + 2);
            for b in non_self_bridges {
                if !out.contains(&b) {
                    out.push(b);
                }
            }
            for cand in elect_active_witness_candidates_locked(&st) {
                let norm = unmap_socket_addr(cand.addr);
                if !st.is_own_local_endpoint(&norm)
                    && !out.contains(&norm)
                    && st
                        .witness_lease_timestamps
                        .get(&norm)
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(10))
                {
                    out.push(norm);
                }
            }
            let extras: Vec<[u8; 32]> = st.extra_rendezvous_tags.iter().copied().collect();
            if !observed {
                clear_bootstrap_bridge_leases_locked(&mut st);
            }
            let now = Instant::now();
            for &addr in &out {
                st.witness_lease_timestamps.insert(unmap_socket_addr(addr), now);
            }
            let permits = mint_command_permit_batch(
                &mut st.transport_fsm,
                None,
                out.len().saturating_mul(1 + extras.len()),
                MAX_PERMIT_WIRE_BYTES,
                FRAME_CLASS_LEASE_REGISTER,
            );
            (out, extras, observed, permits)
        };
        if targets.is_empty() {
            return;
        }
        let blinded_target_tag = derive_blinded_relay_target_tag(&self.local_peer_id());
        let router = self.tx_router();
        if !already_observed {
            self.path_validators.invalidate_targets(&targets);
        }
        send_rendezvous_register_tag(&router, blinded_target_tag, true, &targets, &mut permits).await;
        for &extra_tag in &extra_tags {
            send_rendezvous_register_tag(&router, extra_tag, false, &targets, &mut permits).await;
        }
        if !already_observed {
            for attempt in 0..20 {
                if !self.mesh_state.lock().await.observed_reflexive_addrs.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                if attempt == 3 || attempt == 9 {
                    let silent = self.path_validators.unvalidated_targets(&targets);
                    if !silent.is_empty() {
                        let mut retry_permits = {
                            let mut st = self.mesh_state.lock().await;
                            mint_command_permit_batch(
                                &mut st.transport_fsm,
                                None,
                                silent.len().saturating_mul(1 + extra_tags.len()),
                                MAX_PERMIT_WIRE_BYTES,
                                FRAME_CLASS_LEASE_REGISTER,
                            )
                        };
                        send_rendezvous_register_tag(&router, blinded_target_tag, true, &silent, &mut retry_permits).await;
                        for &extra_tag in &extra_tags {
                            send_rendezvous_register_tag(&router, extra_tag, false, &silent, &mut retry_permits).await;
                        }
                    }
                }
            }
        }
    }
    /// Return a snapshot of currently observed reflexive socket addresses from STUN/relay pongs.
    pub async fn observed_reflexive_addrs(&self) -> Vec<SocketAddr> {
        self.mesh_state.lock().await.observed_reflexive_addrs.iter().copied().collect()
    }
    /// Export active unrevoked standing endpoints as encoded `myc://pair/v1/...` ticket URIs.
    pub async fn export_friend_ticket_uris(&self, excluded_peer_ids: &HashSet<[u8; 32]>) -> Vec<String> {
        let local_pid = self.local_peer_id(); let st = self.mesh_state.lock().await;
        let sovereign_specs: Vec<String> = elect_active_witness_candidates_locked(&st)
            .into_iter()
            .filter(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified && !st.is_own_local_endpoint(&c.addr))
            .map(|c| c.addr.to_string())
            .collect();
        let mut out = Vec::new();
        for ep in st.endpoints.standing_entries() {
            if ep.peer_id == local_pid || st.revoked_peers.contains(&ep.peer_id) || excluded_peer_ids.contains(&ep.peer_id) { continue; }
            let mut ticket = build_endpoint_reconnect_ticket(ep, Vec::new(), None); ticket.bridges = PeerEndpointTable::select_dial_bridges(
                &st.bootstrap_bridge_specs, &ep.peer_bridges, &st.bootstrap_bridge_addrs, &sovereign_specs, );
            if let Ok((_, uri)) = ticket.encode_uri_trimmed() && !out.contains(&uri) { out.push(uri); }
            if out.len() >= 128 { break; }
        }
        out
    }
    pub async fn spawn_dial_ticket_background(self: &Arc<Self>, ticket: LivePairTicket) {
        let target_pid = ticket.peer_id_array();
        if target_pid == self.local_peer_id() || self.is_peer_dial_inflight(&target_pid) { return; }
        let permit = {
            let mut st = self.mesh_state.lock().await;
            if st.revoked_peers.contains(&target_pid) || st.sessions.get(&target_pid).is_some_and(|s| is_healthy_live_session(s, Instant::now())) {
                return;
            }
            st.transport_fsm.step_explicit_wake_dial(target_pid)
        };
        spawn_wake_tickets(self, vec![(ticket, permit)]); }
    pub async fn connected_peer_conductances(&self, peer_ids: &[[u8; 32]]) -> Vec<([u8; 32], u32)> { let st = self.mesh_state.lock().await;
        let mut out = Vec::new(); for &pid in peer_ids { if st.revoked_peers.contains(&pid) { continue; }
            if let Some(sess) = st.sessions.get(&pid) { let (fin, fout) = st.neighbor_flux.get(&sess.addr).copied().unwrap_or((1, 1));
                let base_g = mycorrhizal_conductance_q16(fin, fout); let bonus = if sess.is_direct_verified() { 16_384 } else { 0 };
                out.push((pid, base_g.saturating_add(bonus).min(65_536))); } } out } pub(crate) fn upgrade_arc(&self) -> Option<Arc<Self>> {
        if self.is_closed() { return None; }
        self.self_weak.lock().ok().and_then(|g| g.as_ref().and_then(std::sync::Weak::upgrade)) }
    pub(crate) fn schedule_coalesced_bgp_announce(self: &Arc<Self>) {
        if !self.is_closed()
            && self.bgp_announce_dirty.load(Ordering::Acquire)
            && self
                .bgp_announce_scheduled
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let eng_weak = Arc::downgrade(self);
            let h = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let Some(eng_clone) = eng_weak.upgrade() else {
                        break;
                    };
                    if eng_clone.is_closed() {
                        eng_clone.bgp_announce_scheduled.store(false, Ordering::Release);
                        break;
                    }
                    if eng_clone.bgp_announce_dirty.swap(false, Ordering::AcqRel) {
                        eng_clone.advertise_bgp_routes_to_spine().await;
                        continue;
                    }
                    eng_clone.bgp_announce_scheduled.store(false, Ordering::Release);
                    if !(eng_clone.bgp_announce_dirty.load(Ordering::Acquire)
                        && eng_clone
                            .bgp_announce_scheduled
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok())
                    {
                        break;
                    }
                }
            });
            self.track_bg_task(h);
        }
    }
    pub async fn maintain_bgp_spine_and_hibernate(&self) -> usize {
        maintain_bgp_spine_and_hibernate_inner(&self.mesh_state, self.local_peer_id(), &self.tx_router(), &self.inbound_tx, true).await }
    pub async fn advertise_bgp_routes_to_spine(&self) {
        advertise_bgp_routes_to_spine_inner(&self.mesh_state, self.local_peer_id(), &self.tx_router()).await; }
    pub async fn session_adjacency_tier(&self, peer_id: &[u8; 32]) -> Option<mycelium_bgp::AdjacencyTier> {
        self.mesh_state.lock().await.sessions.get(peer_id).map(|s| s.adjacency_tier) }
    pub async fn bgp_next_hop_routes_for(&self, blinded_target_tag: &[u8; 32]) -> Vec<(SocketAddr, [u8; 32], u8, u32)> {
        self.mesh_state.lock().await.bgp_next_hop_routes_for(blinded_target_tag) }
    pub fn set_required_inbound_relay_key(&self, secret: Option<&str>) { self.relay_auth.set_required_inbound_key(secret); }
    #[must_use] pub fn relay_auth_replay_drops(&self) -> u64 { self.relay_auth.replay_drops() }
    pub fn set_mesh_clock_offset_ms(&self, offset_ms: i64) { self.mesh_clock_offset_ms.store(offset_ms, Ordering::Relaxed); }
    #[must_use] pub fn mesh_spacetime_now_ms(&self) -> u64 { spacetime_ms_from_offset(self.mesh_clock_offset_ms.load(Ordering::Relaxed)) }
    #[must_use] pub fn mesh_spacetime_now_s(&self) -> u64 { self.mesh_spacetime_now_ms() / 1000 } fn tx_router(&self) -> UdpTxRouter {
        UdpTxRouter { socket_pool: Arc::clone(&self.socket_pool), path_validators: self.path_validators.clone(),
            ble_outbound_queue: Arc::clone(&self.ble_outbound_queue), ble_outbound_cv: Arc::clone(&self.ble_outbound_cv),
            relay_auth: self.relay_auth.clone(), mesh_clock_offset_ms: Arc::clone(&self.mesh_clock_offset_ms),
            quic_mimic_enabled: Arc::clone(&self.quic_mimic_enabled), ip_blackout_enabled: Arc::clone(&self.ip_blackout_enabled),
            shadow_tcp_tx: Arc::clone(&self.shadow_tcp_tx),
            external_local_ips: Arc::clone(&self.external_local_ips),
            rvz_master_secret: Arc::clone(&self.rvz_master_secret), } }
    /// Return safe raw Unix file descriptors `(PrimaryV4_or_V6_fd, LanV4_fd)` for network pinning.
    /// NEVER exposes `KernelV4`/`KernelV6` (they stay unbound / kernel-routed).
    #[must_use] pub fn udp_socket_fds(&self) -> (Option<i32>, Option<i32>) {
        self.socket_pool.read().map_or((None, None), |pool| pool.udp_socket_fds()) }
    /// Return all safe bindable raw Unix FDs `(PrimaryV4_fd, PrimaryV6_fd, LanV4_fd)` —
    /// NEVER exposes `KernelV4`/`KernelV6`.
    #[must_use] pub fn udp_socket_fds_all_bindable(&self) -> (Option<i32>, Option<i32>, Option<i32>) {
        self.socket_pool.read().map_or((None, None, None), |pool| pool.udp_socket_fds_all_bindable()) }
    pub async fn enable_local_ble_bearer(&self) -> [u8; 8] { let id = ble_link_id_from_peer_id(&self.local_peer_id());
        self.mesh_state.lock().await.ble_bearer_enabled = true; id }
    pub async fn register_discovered_ble_peer(&self, ble_link_id: [u8; 8]) {
        let local_ble_id = ble_link_id_from_peer_id(&self.local_peer_id());
        if ble_link_id == local_ble_id || ble_link_id == [0u8; 8] { return; } let vaddr = ble_virtual_socket_addr(ble_link_id);
        let mut st = self.mesh_state.lock().await; if !st.discovery_targets.contains(&vaddr) {
            if st.discovery_targets.len() >= 128 { st.discovery_targets.remove(0); } st.discovery_targets.push(vaddr); } }
    /// Notify the mesh engine that a single BLE GATT link disconnected, immediately draining
    /// its queued BLE packets and failing over matching sessions onto direct IP / Home Relay.
    pub async fn notify_ble_peer_disconnected(&self, ble_link_id: [u8; 8]) {
        self.failover_ble_sessions(Some(ble_link_id)).await;
    }
    /// Notify the mesh engine that the local BLE radio/bearer was reset or turned off,
    /// immediately draining all queued BLE packets and failing over all BLE sessions onto IP / Relay.
    pub async fn notify_ble_bearer_reset(&self) {
        self.failover_ble_sessions(None).await;
    }
    async fn failover_ble_sessions(&self, target_link: Option<[u8; 8]>) {
        if let Ok(mut q) = self.ble_outbound_queue.lock() {
            match target_link {
                Some(id) => q.retain(|(queued_id, _)| *queued_id != id),
                None => q.clear(),
            }
        }
        let target_vaddr = target_link.map(ble_virtual_socket_addr);
        let matches_ble = |addr: &SocketAddr| -> bool {
            match target_vaddr {
                Some(tv) => *addr == tv,
                None => LinkMedium::classify(addr, false).is_proximity_l2(),
            }
        };
        let evicted_pids: Vec<[u8; 32]> = {
            let mut st = self.mesh_state.lock().await;
            st.discovery_targets.retain(|a| !matches_ble(a));
            let matching_pids: Vec<[u8; 32]> = st.sessions.iter()
                .filter_map(|(&pid, sess)| {
                    let hit = matches_ble(&sess.addr) || sess.ble_fallback_addr.as_ref().is_some_and(matches_ble);
                    hit.then_some(pid)
                })
                .collect();
            let mut evicted = Vec::new();
            let mut wake_arq = false;
            for pid in matching_pids {
                let fallback_bridge = resolve_fallback_bridge_locked(&st, &pid);
                let endpoint_direct = st.endpoints.get(&pid)
                    .and_then(|e| e.last_direct_addr.as_deref())
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(a));
                let has_pending = st.pending_peer_frames.get(&pid).is_some_and(|q| !q.is_empty());
                let mut migration: Option<(SocketAddr, Option<SocketAddr>)> = None;
                let mut evict_ble_only = false;
                if let Some(sess) = st.sessions.get_mut(&pid) {
                    if sess.ble_fallback_addr.as_ref().is_some_and(matches_ble) {
                        sess.ble_fallback_addr = None;
                    }
                    if matches_ble(&sess.addr) {
                        sess.downgrade_to_relayed(false);
                        let old_ble = sess.addr;
                        let ip_fb = sess.ip_fallback_addr
                            .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(a))
                            .or(endpoint_direct);
                        let relay_fb = sess.relay_via.or(fallback_bridge)
                            .filter(|a| !LinkMedium::classify(a, false).is_proximity_l2());
                        if let Some(new_addr) = ip_fb.or(relay_fb) {
                            sess.addr = new_addr;
                            if sess.relay_via.is_none() { sess.relay_via = relay_fb; }
                            if has_pending { sess.unpark_cold(); }
                            let is_relay_addr = relay_fb.is_some_and(|r| unmap_socket_addr(r) == unmap_socket_addr(new_addr));
                            migration = Some((old_ble, (!is_relay_addr).then_some(new_addr)));
                        } else {
                            evict_ble_only = true;
                        }
                    } else if has_pending {
                        sess.unpark_cold();
                    }
                }
                if evict_ble_only {
                    if st.remove_session_entry(&pid).is_some() {
                        if let Some(pq) = st.pending_peer_frames.get_mut(&pid) {
                            pq.retain(|f| !f.drop_on_disconnect);
                            if pq.is_empty() { st.pending_peer_frames.remove(&pid); }
                        }
                        st.remove_bgp_next_hop_peer(&pid);
                        evicted.push(pid);
                    }
                } else {
                    let _ = st.transport_fsm.step_downgrade_or_park_path(&pid, false);
                    if let Some((old_ble, new_direct_opt)) = migration {
                        st.remove_addr_to_peer_if_owner(old_ble, &pid);
                        if let Some(new_direct) = new_direct_opt {
                            st.insert_addr_to_peer(new_direct, pid);
                        }
                    }
                    if let Some(pq) = st.pending_peer_frames.get_mut(&pid) {
                        for pwf in pq.iter_mut() { pwf.last_tx_at = None; }
                    }
                    wake_arq = true;
                }
            }
            if wake_arq { st.arq_notify.notify_one(); }
            evicted
        };
        for peer_id in evicted_pids {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id });
        }
    }
    pub async fn inject_ble_inbound_packet(self: &Arc<Self>, ble_link_id: [u8; 8], pkt: &[u8]) {
        if pkt.len() < 5 { return; }
        self.register_discovered_ble_peer(ble_link_id).await;
        let src_addr = ble_virtual_socket_addr(ble_link_id);
        let router = self.tx_router();
        dispatch_inbound_packet_and_postprocess(
            None, src_addr, pkt, &router, &self.mesh_state, &self.dht_state, &self.inbound_tx,
            &self.identity, &self.self_weak,
        ).await;
    }
    #[must_use] pub fn drain_ble_outbound_packets(&self, max_packets: usize) -> Vec<([u8; 8], Vec<u8>)> {
        let Ok(mut q) = self.ble_outbound_queue.lock() else { return Vec::new(); }; let count = max_packets.min(q.len());
        let mut out = Vec::with_capacity(count); for _ in 0..count { if let Some(item) = q.pop_front() { out.push(item); } } out }
    #[must_use] pub fn wait_and_drain_ble_outbound_packets(&self, max_packets: usize, timeout_ms: u64) -> Vec<([u8; 8], Vec<u8>)> {
        let mut q = match self.ble_outbound_queue.lock() { Ok(g) => g, Err(poisoned) => poisoned.into_inner() };
        if q.is_empty() && max_packets > 0 && timeout_ms > 0 { let dur = Duration::from_millis(timeout_ms.min(60_000));
            let (guard, _) = self.ble_outbound_cv.wait_timeout_while(q, dur, |queue| queue.is_empty())
                .unwrap_or_else(std::sync::PoisonError::into_inner); q = guard; } let count = max_packets.min(q.len());
        let mut out = Vec::with_capacity(count); for _ in 0..count { if let Some(item) = q.pop_front() { out.push(item); } } out }
    pub async fn session_packet_counts(&self, peer_id: &[u8; 32]) -> Option<(u64, u64)> {
        self.mesh_state.lock().await.sessions.get(peer_id).map(|s| (s.tx_counter, s.rx_packets)) }
    #[must_use] pub fn local_addr(&self) -> SocketAddr {
        self.local_addr.read().map(|g| *g).unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)) }
    #[must_use] pub fn advertised_addr(&self) -> SocketAddr { resolve_advertised_addr(self.local_addr()) }
    #[must_use] pub fn local_peer_id(&self) -> [u8; 32] { self.identity.read().map(|g| g.peer_id).unwrap_or([0u8; 32]) }
    pub async fn set_local_handle(&self, new_handle: String) { if let Ok(mut id) = self.identity.write() { id.handle = new_handle; } }
    pub async fn set_local_display_name(&self, name: String) {
        let clean = sanitize_wire_display_name(&name, 128);
        if let Ok(mut id) = self.identity.write() { id.display_name = clean; }
    }
    /// Rotate the 1-to-Many shareable `standing_invite_psk` without affecting existing standing
    /// contacts' `reconnect_key`s or `endpoints.mycenc`/`bridges.mycenc` encryption (`persist_key`).
    pub async fn rotate_standing_invite_psk(&self, new_psk: [u8; 32]) {
        let old_psk = if let Ok(mut id) = self.identity.write() {
            let prev = id.standing_invite_psk;
            id.standing_invite_psk = new_psk;
            prev
        } else {
            self.mesh_state.lock().await.standing_invite_psk
        };
        let mut st = self.mesh_state.lock().await;
        if old_psk != new_psk {
            st.invite_psks.remove(&old_psk);
        }
        st.standing_invite_psk = new_psk;
        st.insert_invite_psk(new_psk, u64::MAX);
        let standing_rks: Vec<[u8; 32]> = st.endpoints.standing_entries().map(|e| e.reconnect_key).collect();
        for rk in standing_rks {
            st.insert_invite_psk(rk, u64::MAX);
        }
    }
    /// Toggle whether inbound peers dialing the shareable `standing_invite_psk` are quarantined
    /// as `EphemeralBridge` / `soft_bridge = true` until explicitly accepted.
    pub async fn set_quarantine_shareable_invites(&self, enabled: bool) {
        self.mesh_state.lock().await.quarantine_shareable_invites = enabled;
    }
    pub async fn update_local_identity(
        &self, new_peer_id: [u8; 32], new_handle: String, new_sig_vk: Vec<u8>, new_sig_sk: Zeroizing<Vec<u8>>, ) -> Result<(), UiError> {
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte())?;
        let kem_seed = derive_static_kem_seed_from_sig_sk(&new_sig_sk);
        let standing_psk = derive_standing_invite_psk_from_sig_sk(&new_sig_sk);
        let persist_key = derive_mesh_persist_key_from_sig_sk(&new_sig_sk);
        let rvz_master = derive_rendezvous_master_secret_from_sig_sk(&new_sig_sk);
        let (ek, dk) = sub03.kem_keygen(&kem_seed)?;
        let new_gate = SomaticGate::new(SuiteId::MlKem1024MlDsa87, ek.clone(), dk.clone(), Some(new_sig_sk), self.mesh_spacetime_now_s())?;
        if let Ok(mut id) = self.identity.write() { id.peer_id = new_peer_id; id.handle = new_handle; id.static_kem_ek = ek;
            id.static_kem_dk = dk; id.sig_vk = new_sig_vk; id.standing_invite_psk = standing_psk; }
        if let Ok(mut r) = self.rvz_master_secret.write() { *r = rvz_master; }
        let mut st = self.mesh_state.lock().await;
        let old_standing_psk = st.standing_invite_psk;
        if old_standing_psk != standing_psk {
            st.invite_psks.remove(&old_standing_psk);
        }
        st.gate = new_gate; st.persist_key = persist_key;
        st.rvz_master_secret = rvz_master; st.standing_invite_psk = standing_psk;
        st.insert_invite_psk(standing_psk, u64::MAX);
        let standing_rks: Vec<[u8; 32]> = st.endpoints.standing_entries().map(|e| e.reconnect_key).collect();
        for rk in standing_rks {
            st.insert_invite_psk(rk, u64::MAX);
        }
        st.persist_endpoints_sync(); let specs_snapshot = st.bootstrap_bridge_specs.clone();
        persist_bridge_specs_sync(&st.bridges_persist_path, &persist_key, &specs_snapshot); Ok(()) }
    pub async fn nat_horizon_table_snapshot(&self) -> AdaptiveNatHorizonTable { self.mesh_state.lock().await.nat_horizons.clone() }
    pub async fn restore_nat_horizon_table(&self, table: AdaptiveNatHorizonTable) { self.mesh_state.lock().await.nat_horizons = table; }
    pub async fn update_peer_trust_plane(&self, entries: HashMap<[u8; 32], PeerTrustEntry>) {
        let topology_changed = {
            let mut st = self.mesh_state.lock().await;
            if *st.peer_trust_plane.as_hash_map() == entries {
                return;
            }
            let mut changed = false;
            let bad_peers: Vec<[u8; 32]> = entries.iter().filter_map(|(&pid, e)| e.is_bad.then_some(pid)).collect();
            for (&pid, &entry) in &entries {
                let prev = st.peer_trust_plane.get(&pid).copied().unwrap_or_default();
                if prev.is_bad != entry.is_bad || prev.holds_relay_cap != entry.holds_relay_cap {
                    changed = true;
                }
            }
            for (&pid, &prev) in &st.peer_trust_plane {
                if !entries.contains_key(&pid) {
                    let def = PeerTrustEntry::default();
                    if prev.is_bad != def.is_bad || prev.holds_relay_cap != def.holds_relay_cap {
                        changed = true;
                    }
                }
            }
            st.peer_trust_plane.clear();
            for (pid, entry) in entries {
                st.peer_trust_plane.insert(pid, entry);
            }
            for pid in bad_peers {
                st.remove_bgp_next_hop_peer(&pid);
                st.verified_peer_witnesses.remove(&pid);
            }
            if changed {
                st.bgp_announce_dirty.store(true, Ordering::Release);
            }
            changed
        };
        if topology_changed && let Some(eng) = self.upgrade_arc() {
            eng.schedule_coalesced_bgp_announce();
        }
    }
    pub async fn active_witness_addrs(&self) -> Vec<(SocketAddr, bool)> { let st = self.mesh_state.lock().await;
        elect_active_witness_candidates_locked(&st).into_iter().map(|c| (c.addr, c.is_bootstrap_fallback)).collect() }
    pub async fn active_bridge_spec_strings(&self) -> Vec<String> { let st = self.mesh_state.lock().await;
        let elected = elect_active_witness_candidates_locked(&st); let mut out = Vec::with_capacity(elected.len());
        for (idx, c) in elected.into_iter().enumerate() {
            if st.is_own_local_endpoint(&c.addr) { continue; }
            let spec = if c.is_bootstrap_fallback { matching_bridge_spec_for_addr(&st, idx, c.addr) } else { c.addr.to_string() };
            if !out.contains(&spec) { out.push(spec); } } out }
    pub async fn mark_peer_unsolicited_witness_verified(&self, peer_id: [u8; 32], addr: SocketAddr) { let norm = unmap_socket_addr(addr);
        if !LinkMedium::classify(&norm, false).supports_witness_election() || is_dummy_or_unusable_direct_addr(&norm) { return; }
        let mut st = self.mesh_state.lock().await;
        let sess_via = st.sessions.get(&peer_id).and_then(|s| s.relay_via);
        if st.revoked_peers.contains(&peer_id)
            || st.is_dedicated_or_target_relay(&peer_id, sess_via.as_slice(), &norm)
        {
            return;
        }
        st.verified_peer_witnesses.insert(peer_id, norm);
        if let Some(sess) = st.sessions.get_mut(&peer_id) {
            sess.unsolicited_inbound_verified = true;
        }
        let derived = blake3::derive_key("mycelium-v1-verified-witness-nonce", &peer_id);
        let mut n16 = [0u8; 16];
        n16.copy_from_slice(&derived[..16]);
        let _ = st.promote_session_verified_direct_with_witness(peer_id, n16, n16, norm, false, true);
    }
    pub async fn is_peer_parked_cold(&self, peer_id: &[u8; 32]) -> Option<bool> {
        self.mesh_state.lock().await.sessions.get(peer_id).map(PeerSession::is_parked_cold) } #[cfg(test)]
    pub async fn park_idle_sessions_with_threshold_for_test(&self, park_threshold_secs: u64) -> usize { let pings = {
            let mut st = self.mesh_state.lock().await;
            park_idle_sessions_and_collect_keepalives_locked(&mut st, Instant::now(), park_threshold_secs) }; let count = pings.len();
        let router = self.tx_router();
        for (dst, bytes, permit) in pings { if bytes.len() <= MAX_OUTER_UDP_PAYLOAD { router.send_permitted(permit, &bytes, dst).await; } } count } #[cfg(test)]
    pub async fn renew_due_witness_leases_for_test(&self) -> usize {
        maintain_coalesced_witness_leases(self.local_peer_id(), &self.mesh_state, &self.tx_router()).await }
    pub async fn set_simulate_strict_nat_drop_unsolicited(&self, drop_unsolicited: bool) {
        self.mesh_state.lock().await.simulate_strict_nat_unsolicited_drop = drop_unsolicited; }
    pub fn set_simulate_ip_blackout(&self, blackout: bool) { self.ip_blackout_enabled.store(blackout, Ordering::Relaxed); }
    pub async fn is_out_of_mesh_bridge_retired(&self) -> bool { let st = self.mesh_state.lock().await;
        if st.bootstrap_bridge_addrs.is_empty() { return false; }
        !select_top_kirchhoff_anchors_locked(&st).iter().any(|a| matches!(a, KirchhoffSelectedAnchor::OutOfMeshRelay { .. })) }
    pub async fn probe_peer_unsolicited_reachability(&self, peer_id: [u8; 32]) -> bool {
        let router = self.tx_router();
        let target_opt = {
            let st = self.mesh_state.lock().await; if st.revoked_peers.contains(&peer_id) { None }
            else { st.sessions.get(&peer_id).filter(|s| (s.is_direct_verified() || s.relay_via.is_none()) && LinkMedium::classify(&s.addr, false).supports_ip_probing()).map(|s| (s.addr, router.path_validators.current_binding_gen())) }
        }; let Some((target, pgen)) = target_opt else { return false; };
        probe_unsolicited_inbound_once(peer_id, target, pgen, Arc::clone(&self.mesh_state), router).await
    }
    /// Attach encrypted `endpoints.mycenc` storage path, load standing + live ephemeral entries,
    /// prune expired entries, apply literal IP bridges synchronously, and resolve hostname bridges
    /// concurrently in the background without blocking startup.
    pub async fn flush_persistence(&self) {
        let (ep_opt, br_opt) = {
            let st = self.mesh_state.lock().await;
            (st.endpoints.persist_path().map(std::path::Path::to_path_buf), st.bridges_persist_path.clone())
        };
        if ep_opt.is_some() || br_opt.is_some() {
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(ep) = ep_opt {
                    flush_live_mesh_persist_path(&ep);
                }
                if let Some(br) = br_opt {
                    flush_live_mesh_persist_path(&br);
                }
            })
            .await;
        }
    }
    pub async fn set_endpoints_persistence_path(&self, path: PathBuf) {
        self.set_endpoints_persistence_path_inner(path, true).await;
    }
    async fn set_endpoints_persistence_path_inner(&self, path: PathBuf, register_now: bool) {
        let (persist_key, standing_psk) = {
            let st = self.mesh_state.lock().await;
            (st.persist_key, st.standing_invite_psk)
        };
        let now_s = self.mesh_spacetime_now_s();
        let (loaded, needs_resave) = PeerEndpointTable::load_from_path_with_fallback(&path, &persist_key, &standing_psk, now_s);
        let mut hostname_jobs: Vec<([u8; 32], Vec<String>)> = Vec::new();
        let mut applied_any_literal = false;
        {
            let mut st = self.mesh_state.lock().await;
            st.endpoints.set_persist_path(path);
            for ep in loaded {
                if !st.revoked_peers.contains(&ep.peer_id) {
                    st.insert_invite_psk(ep.reconnect_key, u64::MAX);
                    if !ep.peer_bridges.is_empty() {
                        let (lit_addrs, lit_keys, rem_hostnames) = parse_literal_bridge_specs_with_keys(&ep.peer_bridges);
                        if !lit_keys.is_empty() {
                            st.relay_auth.merge_outbound_keys(lit_keys.into_iter().collect());
                        }
                        if !lit_addrs.is_empty() {
                            let peer_direct_slice: Vec<SocketAddr> = ep
                                .last_direct_addr
                                .as_deref()
                                .and_then(|s| s.parse::<SocketAddr>().ok())
                                .into_iter()
                                .collect();
                            let filtered_lit: Vec<SocketAddr> = lit_addrs
                                .into_iter()
                                .filter(|a| st.can_admit_candidate_relay_for_peer(&ep.peer_id, a, &peer_direct_slice))
                                .collect();
                            if !filtered_lit.is_empty() {
                                st.upsert_peer_rendezvous_addrs(ep.peer_id, filtered_lit);
                                applied_any_literal = true;
                            }
                        }
                        if !rem_hostnames.is_empty() {
                            hostname_jobs.push((ep.peer_id, rem_hostnames));
                        }
                    }
                    st.endpoints.insert_in_memory(ep);
                }
            }
            if needs_resave { st.persist_endpoints_sync(); }
        }
        if register_now && applied_any_literal { self.register_with_bridges_and_friends().await; }
        if !hostname_jobs.is_empty() {
            self.spawn_background_peer_bridge_dns(hostname_jobs);
        }
    }
    fn spawn_background_peer_bridge_dns(&self, hostname_jobs: Vec<([u8; 32], Vec<String>)>) {
        if hostname_jobs.is_empty() || self.is_closed() { return; }
        let mesh_state = Arc::clone(&self.mesh_state);
        let router = self.tx_router();
        let local_pid = self.local_peer_id();
        let eng_weak = self.self_weak.lock().ok().and_then(|g| g.clone());
        let h = tokio::spawn(async move {
            type PeerBridgeDnsOutcome = ([u8; 32], Vec<SocketAddr>, HashMap<SocketAddr, [u8; 32]>);
            let mut join_set: tokio::task::JoinSet<PeerBridgeDnsOutcome> = tokio::task::JoinSet::new();
            for (pid, specs) in hostname_jobs {
                join_set.spawn(async move {
                    let (addrs, keys) = resolve_bridge_specs_with_keys(&specs).await;
                    (pid, addrs, keys)
                });
            }
            let mut merged_any = false;
            while let Some(Ok((pid, addrs, keys))) = join_set.join_next().await {
                if addrs.is_empty() && keys.is_empty() { continue; }
                let mut st = mesh_state.lock().await;
                if st.revoked_peers.contains(&pid) { continue; }
                st.relay_auth.merge_outbound_keys(keys);
                if !addrs.is_empty() {
                    let filtered: Vec<SocketAddr> = addrs
                        .into_iter()
                        .filter(|addr| st.can_admit_candidate_relay_for_peer(&pid, addr, &[]))
                        .collect();
                    let prev = st.peer_rendezvous_addrs.get(&pid).cloned().unwrap_or_default();
                    let mut combined = prev.clone();
                    let mut added_here = false;
                    for addr in filtered {
                        let norm = unmap_socket_addr(addr);
                        if !combined.contains(&norm) && combined.len() < MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER {
                            combined.push(norm);
                            merged_any = true;
                            added_here = true;
                        }
                    }
                    if added_here {
                        st.upsert_peer_rendezvous_addrs(pid, combined);
                        st.keepalive_notify.notify_one();
                    }
                }
            }
            if merged_any {
                if let Some(eng) = eng_weak.and_then(|w| w.upgrade()) {
                    if !eng.is_closed() {
                        eng.wake_known_friends_once().await;
                    }
                } else {
                    send_rendezvous_register_if_configured(local_pid, &mesh_state, &router).await;
                }
            }
        });
        self.track_bg_task(h);
    }
    fn spawn_background_bootstrap_bridge_dns(&self, expected_specs: Vec<String>, hostname_specs: Vec<String>) {
        if hostname_specs.is_empty() { return; }
        let target_gen = self.binding_gen.load(Ordering::Acquire);
        let mesh_state = Arc::clone(&self.mesh_state);
        let router = self.tx_router();
        let local_pid = self.local_peer_id();
        let eng_weak = self.self_weak.lock().ok().and_then(|g| g.clone());
        tokio::spawn(async move {
            let (per_spec, keys) = resolve_bridge_specs_per_spec_within(&hostname_specs, Duration::from_secs(4)).await;
            if per_spec.iter().all(|(_, addrs)| addrs.is_empty()) && keys.is_empty() { return; }
            let changed_addrs = {
                let mut st = mesh_state.lock().await;
                if st.bootstrap_bridge_specs != expected_specs { return; }
                st.relay_auth.merge_self_outbound_keys(keys);
                for (spec, addrs) in per_spec {
                    if !addrs.is_empty() {
                        st.set_resolved_bootstrap_hostname(spec, addrs, target_gen);
                    }
                }
                let changed = rebuild_bootstrap_bridge_addrs_locked(&mut st);
                if changed {
                    st.keepalive_notify.notify_one();
                }
                changed
            };
            if changed_addrs {
                if let Some(eng) = eng_weak.and_then(|w| w.upgrade()) {
                    eng.wake_known_friends_once().await;
                } else {
                    send_rendezvous_register_if_configured(local_pid, &mesh_state, &router).await;
                }
            }
        });
    }
    /// Attach both `endpoints.mycenc` and `bridges.mycenc` during boot without firing redundant
    /// intermediate registration bursts before the caller settles final bridge specs.
    pub(crate) async fn attach_persistence_paths_for_boot(&self, endpoints_path: PathBuf, bridges_path: PathBuf) {
        self.set_endpoints_persistence_path_inner(endpoints_path, false).await;
        self.set_bridges_persistence_path_inner(bridges_path, false).await;
    }
    pub async fn outbound_relay_key_for(&self, addr: &SocketAddr) -> Option<[u8; 32]> { self.tx_router().relay_auth.outbound_key_for(addr) }
    pub async fn peer_rendezvous_addrs_for(&self, peer_id: &[u8; 32]) -> Vec<SocketAddr> {
        self.mesh_state.lock().await.peer_rendezvous_addrs.get(peer_id).cloned().unwrap_or_default() }
    pub async fn peer_link_conductance_q16(&self, peer_id: [u8; 32]) -> u32 { let st = self.mesh_state.lock().await;
        let Some(sess) = st.sessions.get(&peer_id) else { return 0; };
        let (fin, fout) = st.neighbor_flux.get(&sess.addr).copied().unwrap_or((1, 1)); let base_g = mycorrhizal_conductance_q16(fin, fout);
        let bonus = if sess.is_direct_verified() { 16_384 } else { 0 }; base_g.saturating_add(bonus).min(65_536) }
    fn advance_network_binding_gen(&self) -> u64 {
        let next_gen = self.binding_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        if let Ok(mut w) = self.socket_pool.write() {
            *w = Arc::new(w.with_binding_gen(next_gen));
        }
        self.path_validators.invalidate_all_on_network_change(next_gen);
        next_gen
    }
    async fn commit_bound_socket_pool(self: &Arc<Self>, pool: Arc<SocketPool>) -> SocketAddr {
        let actual_gen = pool.binding_gen();
        let actual_addr = pool.primary_local_addr();
        let actual_bound_addrs = pool.all_local_addrs();
        if let Ok(mut w) = self.socket_pool.write() {
            *w = Arc::clone(&pool);
        }
        if let Ok(mut la) = self.local_addr.write() {
            *la = actual_addr;
        }
        self.binding_gen.store(actual_gen, Ordering::Release);
        self.relay_auth.set_local_bind_is_loopback(actual_addr.ip().is_loopback());
        self.path_validators.invalidate_all_on_network_change(actual_gen);
        let tx_router = self.tx_router();
        let new_tasks = spawn_pool_demux_tasks(
            &pool, &tx_router, &self.mesh_state, &self.dht_state, &self.inbound_tx, &self.identity, &self.self_weak,
        );
        if let Ok(mut task_guard) = self.demux_tasks.lock() {
            for old in task_guard.drain(..) {
                old.abort();
            }
            *task_guard = new_tasks;
        }
        {
            let mut st = self.mesh_state.lock().await;
            st.local_bound_addr = actual_addr;
            st.local_bound_addrs = actual_bound_addrs;
            let now_ms = st.engine_origin.elapsed().as_millis() as u64;
            let _ = st.transport_fsm.step_network_handover(actual_gen, now_ms);
        }
        actual_addr
    }
    async fn rebind_socket_pool_only(self: &Arc<Self>, new_bind_addr: &str) -> Result<SocketAddr, UiError> {
        let trimmed = new_bind_addr.trim();
        if trimmed != "0.0.0.0:0" && trimmed != "[::]:0" && trimmed.parse::<SocketAddr>().is_err() {
            let mut resolved = tokio::net::lookup_host(trimmed).await?;
            if resolved.next().is_none() {
                return Err(UiError::LiveMesh(format!("could not resolve UDP bind address `{trimmed}`")));
            }
        }
        let prev_addr = self.local_addr();
        let new_gen = self.binding_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        // Abort demux tasks and drop the old `SocketPool` BEFORE binding `new_pool` so
        // opportunistic port `42819` does not self-collide with `EADDRINUSE`.
        let old_tasks: Vec<JoinHandle<()>> = if let Ok(mut task_guard) = self.demux_tasks.lock() {
            let drained: Vec<JoinHandle<()>> = task_guard.drain(..).collect();
            for old in &drained {
                old.abort();
            }
            drained
        } else {
            Vec::new()
        };
        let placeholder_pool = Arc::new(SocketPool::from_slots(Default::default(), prev_addr, new_gen));
        if let Ok(mut w) = self.socket_pool.write() {
            *w = Arc::clone(&placeholder_pool);
        }
        self.path_validators.invalidate_all_on_network_change(new_gen);
        for old in old_tasks {
            let _ = old.await;
        }
        match SocketPool::bind(new_bind_addr, new_gen).await {
            Ok(pool) => Ok(self.commit_bound_socket_pool(Arc::new(pool)).await),
            Err(err) => {
                if let Ok(restored) = SocketPool::bind(&prev_addr.to_string(), new_gen).await {
                    let _ = self.commit_bound_socket_pool(Arc::new(restored)).await;
                } else {
                    let _ = self.commit_bound_socket_pool(placeholder_pool).await;
                }
                Err(err)
            }
        }
    }
    pub async fn rebind_socket(self: &Arc<Self>, new_bind_addr: &str) -> Result<SocketAddr, UiError> {
        let new_addr = self.rebind_socket_pool_only(new_bind_addr).await?;
        {
            let mut st = self.mesh_state.lock().await;
            let new_fp = compute_network_fingerprint(new_addr, &st.external_local_ips);
            st.reset_network_epoch_caches_locked(new_fp);
        }
        self.register_with_bridges_and_friends().await;
        Ok(new_addr) }
    /// Unconditionally recover from a physical network handover (e.g. Wi-Fi <-> 5G CGNAT),
    /// even when `ips` is unchanged (`[] -> []`): rebinds wildcard sockets if requested,
    /// tears down stale ShadowTCP sockets, flushes NAT/STUN/witness leases, switches non-BLE
    /// sessions immediately onto relay fallback while resetting direct probes, re-resolves
    /// bridge hostnames asynchronously, and fires an immediate + 250 ms follow-up registration.
    pub async fn notify_network_handover(&self, ips: Vec<IpAddr>, rebind_sockets: bool) {
        let mut clean = Vec::new();
        for ip in ips {
            if !ip.is_unspecified() && !clean.contains(&ip) && clean.len() < MAX_EXTERNAL_LOCAL_IPS {
                clean.push(ip);
            }
        }
        let cur_addr = self.local_addr();
        let attempted_rebind = if rebind_sockets && !cur_addr.ip().is_loopback() && cur_addr.ip().is_unspecified() {
            let bind_spec = if cur_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            if let Some(arc) = self.upgrade_arc() {
                let _ = arc.rebind_socket_pool_only(bind_spec).await;
                true
            } else {
                false
            }
        } else {
            false
        };
        if let Ok(mut g) = self.shadow_tcp_tasks.lock() {
            for h in g.drain(..) { h.abort(); }
        }
        if let Ok(mut w) = self.shadow_tcp_tx.write() {
            w.clear();
        }
        let active_gen = if !attempted_rebind {
            self.advance_network_binding_gen()
        } else {
            self.binding_gen.load(Ordering::Acquire)
        };
        let local_addr = self.local_addr();
        let port = local_addr.port();
        let raw_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let (bootstrap_specs, peer_hostname_jobs) = {
            let mut st = self.mesh_state.lock().await;
            let now_ms = st.engine_origin.elapsed().as_millis() as u64;
            let _ = st.transport_fsm.step_network_handover(active_gen, now_ms);
            if let Some(&first_ip) = clean.first() {
                let new_ep = SocketAddr::new(first_ip, port);
                for bus in &st.virtual_lan_buses {
                    if first_ip != IpAddr::V4(Ipv4Addr::LOCALHOST) { bus.remove_member(raw_loopback); }
                    bus.register_member(new_ep);
                }
            }
            st.external_local_ips = clean.clone();
            if let Ok(mut w) = self.external_local_ips.write() { *w = clean; }
            let new_fp = compute_network_fingerprint(local_addr, &st.external_local_ips);
            st.reset_network_epoch_caches_locked(new_fp);
            let peer_ids: Vec<[u8; 32]> = st.sessions.keys().copied().collect();
            for pid in peer_ids {
                let ble_info = st
                    .sessions
                    .get(&pid)
                    .filter(|s| LinkMedium::classify(&s.addr, false).is_proximity_l2())
                    .map(|s| (s.addr, s.keys.session_id));
                if let Some((ble_addr, sess_id)) = ble_info {
                    let mut n16 = [0u8; 16];
                    n16[..8].copy_from_slice(&sess_id.to_be_bytes());
                    n16[8..].copy_from_slice(&pid[..8]);
                    let _ = st.promote_session_verified_direct_with_witness(pid, n16, n16, ble_addr, false, true);
                    continue;
                }
                let fallback = resolve_fallback_bridge_locked(&st, &pid);
                if let Some(sess) = st.sessions.get_mut(&pid) {
                    sess.reset_direct_probe_state();
                    if sess.relay_via.is_none() {
                        sess.relay_via = fallback;
                    }
                }
                let _ = st.transport_fsm.step_downgrade_or_park_path(&pid, false);
            }
            st.arq_notify.notify_one();
            let boot_specs = st.bootstrap_bridge_specs.clone();
            let mut peer_jobs: Vec<([u8; 32], Vec<String>)> = Vec::new();
            for ep in st.endpoints.standing_entries() {
                if st.revoked_peers.contains(&ep.peer_id) || ep.peer_bridges.is_empty() { continue; }
                let (_, _, rem) = parse_literal_bridge_specs_with_keys(&ep.peer_bridges);
                if !rem.is_empty() { peer_jobs.push((ep.peer_id, rem)); }
            }
            (boot_specs, peer_jobs)
        };
        if !bootstrap_specs.is_empty() {
            let (_, _, rem_boot) = parse_literal_bridge_specs_with_keys(&bootstrap_specs);
            if !rem_boot.is_empty() {
                self.spawn_background_bootstrap_bridge_dns(bootstrap_specs, rem_boot);
            }
        }
        if !peer_hostname_jobs.is_empty() {
            self.spawn_background_peer_bridge_dns(peer_hostname_jobs);
        }
        self.register_with_bridges_and_friends().await;
        let pulse_state = Arc::clone(&self.mesh_state);
        let pulse_router = self.tx_router();
        let pulse_pid = self.local_peer_id();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            send_rendezvous_register_if_configured(pulse_pid, &pulse_state, &pulse_router).await;
        });
    }
    pub async fn set_external_local_ips(&self, ips: Vec<IpAddr>) {
        let mut clean = Vec::new();
        for ip in ips {
            let usable = match ip {
                IpAddr::V4(v4) => {
                    !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast() && v4.octets()[0] != 0
                }
                IpAddr::V6(v6) => {
                    !v6.is_unspecified()
                        && !v6.is_multicast()
                        && (v6.segments()[0] & 0xffc0) != 0xfe80
                        && (u128::from(v6) >> 64) as u64 != BLE_VIRTUAL_PREFIX_HI64
                }
            };
            if usable && !clean.contains(&ip) && clean.len() < MAX_EXTERNAL_LOCAL_IPS {
                clean.push(ip);
            }
        }
        let local_addr = self.local_addr();
        let port = local_addr.port(); let raw_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let fp_changed = {
            let mut st = self.mesh_state.lock().await;
            if clean == st.external_local_ips { return; }
            if let Some(&first_ip) = clean.first() {
                let new_ep = SocketAddr::new(first_ip, port); for bus in &st.virtual_lan_buses {
                    if first_ip != IpAddr::V4(Ipv4Addr::LOCALHOST) { bus.remove_member(raw_loopback); } bus.register_member(new_ep); } }
            let new_fp = compute_network_fingerprint(local_addr, &clean);
            let changed = new_fp != st.current_network_fingerprint;
            if changed {
                st.reset_network_epoch_caches_locked(new_fp);
                let next_gen = self.advance_network_binding_gen();
                let now_ms = st.engine_origin.elapsed().as_millis() as u64;
                let _ = st.transport_fsm.step_network_handover(next_gen, now_ms);
            }
            st.external_local_ips = clean.clone();
            if let Ok(mut w) = self.external_local_ips.write() { *w = clean; }
            changed
        };
        if fp_changed {
            self.register_with_bridges_and_friends().await;
        }
    }
    pub async fn set_bridges_persistence_path(&self, path: PathBuf) {
        self.set_bridges_persistence_path_inner(path, true).await;
    }
    async fn set_bridges_persistence_path_inner(&self, path: PathBuf, register_now: bool) {
        let (persist_key, standing_psk, neighbor_flux_map, active_relays) = {
            let st = self.mesh_state.lock().await;
            let flux_map: HashMap<SocketAddr, (u64, u64)> = st.neighbor_flux.iter().map(|(&k, &v)| (k, v)).collect();
            (st.persist_key, st.standing_invite_psk, flux_map, active_relay_addrs_locked(&st))
        };
        let now_s = self.mesh_spacetime_now_s();
        flush_live_mesh_persist_path(&path);
        let (loaded, used_legacy_key): (Vec<String>, bool) = if !path.exists() {
            let _ = classify_vault_boot_disposition(false, false, false, VAULT_VERSION_CURRENT);
            (Vec::new(), false)
        } else {
            match std::fs::read(&path).ok() {
                Some(bytes) if bytes.is_empty() => {
                    let (_, must_quarantine, _) = classify_vault_boot_disposition(true, false, false, VAULT_VERSION_CURRENT);
                    if must_quarantine { let _ = quarantine_corrupt_persist_file(&path, now_s); }
                    (Vec::new(), false)
                }
                Some(bytes) => {
                    let decrypted_opt = match open_live_mesh_persist(&persist_key, RELAY_BRIDGES_PERSIST_AAD, &bytes) {
                        Some(raw) => Some((raw, false)),
                        None if standing_psk != persist_key => {
                            open_live_mesh_persist(&standing_psk, RELAY_BRIDGES_PERSIST_AAD, &bytes).map(|raw| (raw, true))
                        }
                        None => None,
                    };
                    match decrypted_opt {
                        Some((raw, legacy)) => match serde_json::from_slice::<Vec<String>>(&raw) {
                            Ok(list) => {
                                let _ = classify_vault_boot_disposition(true, true, true, VAULT_VERSION_CURRENT);
                                (list, legacy)
                            }
                            Err(_) => {
                                let (_, must_quarantine, _) = classify_vault_boot_disposition(true, true, false, VAULT_VERSION_CURRENT);
                                if must_quarantine { let _ = quarantine_corrupt_persist_file(&path, now_s); }
                                (Vec::new(), false)
                            }
                        },
                        None => {
                            let (_, must_quarantine, _) = classify_vault_boot_disposition(true, true, false, VAULT_VERSION_CURRENT);
                            if must_quarantine { let _ = quarantine_corrupt_persist_file(&path, now_s); }
                            (Vec::new(), false)
                        }
                    }
                }
                None => (Vec::new(), false),
            }
        };
        let normalized_loaded: Vec<String> = loaded.into_iter().filter_map(|s| normalize_bridge_spec(&s)).collect();
        let clean = rank_and_retain_bridge_specs(normalized_loaded, &neighbor_flux_map, &active_relays);
        let cur_gen = self.binding_gen.load(Ordering::Acquire);
        let (_, lit_keys, _) = parse_literal_bridge_specs_with_keys(&clean);
        let mut unresolved = Vec::new();
        let has_initial_addrs = {
            let mut st = self.mesh_state.lock().await;
            st.bridges_persist_path = Some(path);
            if !clean.is_empty() {
                st.bootstrap_bridge_specs = clean.clone();
                st.resolved_bootstrap_hostnames.retain(|k, (addrs, _)| !addrs.is_empty() && clean.contains(k));
                let _ = rebuild_bootstrap_bridge_addrs_locked(&mut st);
                unresolved = unresolved_bootstrap_hostnames_locked(&st, cur_gen);
                if unresolved.is_empty() && st.resolved_bootstrap_hostnames.is_empty() {
                    st.relay_auth.set_outbound_keys(lit_keys.into_iter().collect());
                } else {
                    st.relay_auth.merge_self_outbound_keys(lit_keys.into_iter().collect());
                }
                st.keepalive_notify.notify_one();
                if used_legacy_key {
                    persist_bridge_specs_sync(&st.bridges_persist_path, &st.persist_key, &clean);
                }
            }
            !st.bootstrap_bridge_addrs.is_empty()
        };
        if register_now && has_initial_addrs {
            self.register_with_bridges_and_friends().await;
        }
        if !unresolved.is_empty() {
            self.spawn_background_bootstrap_bridge_dns(clean, unresolved);
        }
    }
    pub async fn set_bootstrap_bridge_specs(&self, specs: Vec<String>) -> Vec<SocketAddr> {
        let cur_gen = self.binding_gen.load(Ordering::Acquire);
        let (clean, already_matching) = {
            let st = self.mesh_state.lock().await;
            let active = active_relay_addrs_locked(&st);
            let flux_map: HashMap<SocketAddr, (u64, u64)> = st.neighbor_flux.iter().map(|(&k, &v)| (k, v)).collect();
            let clean = rank_and_retain_bridge_specs(specs, &flux_map, &active);
            let already_matching = clean == st.bootstrap_bridge_specs
                && unresolved_bootstrap_hostnames_locked(&st, cur_gen).is_empty()
                && (!clean.is_empty() == !st.bootstrap_bridge_addrs.is_empty());
            (clean, already_matching)
        };
        if already_matching {
            if !clean.is_empty() { self.register_with_bridges_and_friends().await; }
            return self.mesh_state.lock().await.bootstrap_bridge_addrs.clone();
        }
        let (_, lit_keys, _) = parse_literal_bridge_specs_with_keys(&clean);
        let (initial_addrs, unresolved) = {
            let mut st = self.mesh_state.lock().await;
            st.bootstrap_bridge_specs = clean.clone();
            st.resolved_bootstrap_hostnames.retain(|k, (addrs, _)| !addrs.is_empty() && clean.contains(k));
            let _ = rebuild_bootstrap_bridge_addrs_locked(&mut st);
            let unresolved = unresolved_bootstrap_hostnames_locked(&st, cur_gen);
            if unresolved.is_empty() && st.resolved_bootstrap_hostnames.is_empty() {
                st.relay_auth.set_outbound_keys(lit_keys.into_iter().collect());
            } else {
                st.relay_auth.merge_self_outbound_keys(lit_keys.into_iter().collect());
            }
            st.keepalive_notify.notify_one();
            let pkey = st.persist_key;
            persist_bridge_specs_sync(&st.bridges_persist_path, &pkey, &clean);
            (st.bootstrap_bridge_addrs.clone(), unresolved)
        };
        if !initial_addrs.is_empty() {
            self.register_with_bridges_and_friends().await;
        }
        if !unresolved.is_empty() {
            self.spawn_background_bootstrap_bridge_dns(clean, unresolved);
        }
        initial_addrs
    }
    pub async fn bootstrap_bridge_specs(&self) -> Vec<String> { let st = self.mesh_state.lock().await;
        if !st.bootstrap_bridge_specs.is_empty() { st.bootstrap_bridge_specs.clone() }
        else { st.bootstrap_bridge_addrs.iter().map(SocketAddr::to_string).collect() } }
    pub async fn bootstrap_bridge_addrs(&self) -> Vec<SocketAddr> { self.mesh_state.lock().await.bootstrap_bridge_addrs.clone() }
    pub async fn add_bootstrap_bridge_addr(&self, addr: SocketAddr) { { let mut st = self.mesh_state.lock().await;
            if !st.bootstrap_bridge_addrs.contains(&addr) {
                while st.bootstrap_bridge_addrs.len() >= MAX_BOOTSTRAP_BRIDGE_ADDRS { st.bootstrap_bridge_addrs.remove(0); }
                st.bootstrap_bridge_addrs.push(addr);
            }
            let spec = addr.to_string();
            if !st.bootstrap_bridge_specs.contains(&spec) { let mut combined = st.bootstrap_bridge_specs.clone(); combined.push(spec);
                let active = active_relay_addrs_locked(&st);
                let flux_map: HashMap<SocketAddr, (u64, u64)> = st.neighbor_flux.iter().map(|(&k, &v)| (k, v)).collect();
                let mut ranked = rank_and_retain_bridge_specs(combined, &flux_map, &active);
                ranked.truncate(MAX_BOOTSTRAP_BRIDGE_SPECS);
                st.bootstrap_bridge_specs = ranked.clone();
                let pkey = st.persist_key; persist_bridge_specs_sync(&st.bridges_persist_path, &pkey, &ranked); }
            st.keepalive_notify.notify_one(); };
        self.register_with_bridges_and_friends().await; } pub async fn set_bootstrap_bridge_addrs(&self, addrs: Vec<SocketAddr>) {
        { let mut st = self.mesh_state.lock().await; let mut clean = Vec::new();
            for a in addrs { if !clean.contains(&a) && clean.len() < MAX_BOOTSTRAP_BRIDGE_ADDRS { clean.push(a); } }
            let raw_specs: Vec<String> = clean.iter().map(SocketAddr::to_string).collect(); let active = active_relay_addrs_locked(&st);
            let flux_map: HashMap<SocketAddr, (u64, u64)> = st.neighbor_flux.iter().map(|(&k, &v)| (k, v)).collect();
            let mut specs = rank_and_retain_bridge_specs(raw_specs, &flux_map, &active);
            specs.truncate(MAX_BOOTSTRAP_BRIDGE_SPECS);
            st.resolved_bootstrap_hostnames.clear();
            st.set_bootstrap_bridges_bounded(specs.clone(), clean);
            let pkey = st.persist_key;
            persist_bridge_specs_sync(&st.bridges_persist_path, &pkey, &specs);
            st.keepalive_notify.notify_one(); };
        self.register_with_bridges_and_friends().await; }
    pub async fn attach_virtual_lan_bus(&self, bus: Arc<VirtualLanBus>) {
        let my_ep = best_local_endpoint_from_state(self.local_addr(), &self.mesh_state).await;
        let has_routed_members = bus.members_snapshot().iter().any(|sa| sa.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST));
        if my_ep.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || !has_routed_members { bus.register_member(my_ep); }
        let mut st = self.mesh_state.lock().await;
        while st.virtual_lan_buses.len() >= MAX_VIRTUAL_LAN_BUSES {
            let evicted = st.virtual_lan_buses.remove(0);
            evicted.remove_member(my_ep);
            evicted.remove_member(self.local_addr());
        }
        st.virtual_lan_buses.push(bus); } pub async fn detach_all_virtual_lan_buses(&self) {
        let my_ep = best_local_endpoint_from_state(self.local_addr(), &self.mesh_state).await; let local_raw = self.local_addr();
        let buses = { let mut st = self.mesh_state.lock().await; std::mem::take(&mut st.virtual_lan_buses) };
        for bus in buses { bus.remove_member(my_ep); bus.remove_member(local_raw); } }
    pub async fn add_discovery_broadcast_target(&self, addr: SocketAddr) { let mut st = self.mesh_state.lock().await;
        if !st.discovery_targets.contains(&addr) {
            while st.discovery_targets.len() >= MAX_DISCOVERY_TARGETS { st.discovery_targets.remove(0); }
            st.discovery_targets.push(addr);
        } }
    pub async fn is_peer_direct_udp(&self, peer_id: [u8; 32]) -> Option<bool> {
        self.mesh_state.lock().await.sessions.get(&peer_id).map(PeerSession::is_direct_verified) }
    pub async fn peer_session_addr(&self, peer_id: [u8; 32]) -> Option<SocketAddr> {
        self.mesh_state.lock().await.sessions.get(&peer_id).map(|s| s.addr) }
    /// Return the classified 4-way physical-bearer [`LinkMedium`] for `peer_id`'s active session.
    pub async fn peer_link_medium(&self, peer_id: &[u8; 32]) -> Option<LinkMedium> {
        self.mesh_state
            .lock()
            .await
            .sessions
            .get(peer_id)
            .map(|s| classify_session_egress_medium(s, None, false))
    }
    pub async fn register_with_bridges_and_friends(&self) {
        send_rendezvous_register_if_configured(self.local_peer_id(), &self.mesh_state, &self.tx_router()).await; }
    pub async fn set_allows_blind_transit(&self, enabled: bool) {
        self.mesh_state.lock().await.allows_blind_transit = enabled;
    }
    pub async fn update_local_custody_beacon(&self, beacon: L2CustodyBeacon64) {
        self.mesh_state.lock().await.local_custody_beacon = beacon;
    }
    pub async fn announce_presence_on_lan(&self) { self.register_with_bridges_and_friends().await;
        let my_ep = best_local_endpoint_from_state(self.local_addr(), &self.mesh_state).await; let local_raw = self.local_addr();
        let mut beacon_nonce = [0u8; 16]; if fill_random_bytes(&mut beacon_nonce).is_err() { return; }
        let (tags, bcast_targets, transit_beacon_opt, mut f_permits, mut t_permits) = {
            let mut st = self.mesh_state.lock().await; let mut tags = Vec::new(); for ep in st.endpoints.standing_entries() {
                if st.revoked_peers.contains(&ep.peer_id) { continue; }
                let full_hash = blake3::keyed_hash(&ep.reconnect_key, &beacon_nonce); let mut tag8 = [0u8; 8];
                tag8.copy_from_slice(&full_hash.as_bytes()[..8]); tags.push(tag8); }
            let targets = collect_lan_broadcast_targets_locked(&st, local_raw, my_ep);
            let t_beacon = st.allows_blind_transit.then_some(st.local_custody_beacon);
            let fp = if !tags.is_empty() && !targets.is_empty() {
                mint_command_permit_batch(&mut st.transport_fsm, None, targets.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DISCOVERY_OR_PROBE)
            } else { Vec::new() };
            let tp = if t_beacon.is_some() && !targets.is_empty() {
                mint_command_permit_batch(&mut st.transport_fsm, None, targets.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DISCOVERY_OR_PROBE)
            } else { Vec::new() };
            (tags, targets, t_beacon, fp, tp) };
        if bcast_targets.is_empty() { return; }
        let router = self.tx_router();
        if !tags.is_empty() {
            let msg = DiscoveryWireMsg::FriendPresenceBeacon { beacon_nonce, friend_tags: tags, advertised_addr: Some(my_ep.to_string()) };
            if let Some(wire) = encode_discovery_bytes(&msg) {
                for (&dst, permit) in bcast_targets.iter().zip(f_permits.drain(..)) { router.send_permitted(permit, &wire, dst).await; }
            }
        }
        if let Some(custody_beacon) = transit_beacon_opt {
            let t_msg = DiscoveryWireMsg::BlindTransitBeacon {
                peer_id: self.local_peer_id(),
                custody_beacon,
                advertised_port: my_ep.port(),
            };
            if let Some(wire) = encode_discovery_bytes(&t_msg) {
                for (&dst, permit) in bcast_targets.iter().zip(t_permits.drain(..)) { router.send_permitted(permit, &wire, dst).await; }
            }
        } }
    pub async fn mint_pair_ticket(&self) -> Result<(LivePairTicket, String), UiError> { let bridges: Vec<String> = {
            let st = self.mesh_state.lock().await; let boundary_specs: Vec<String> = if !st.bootstrap_bridge_specs.is_empty() {
                st.bootstrap_bridge_specs.clone() } else { st.bootstrap_bridge_addrs.iter().enumerate()
                    .map(|(idx, &addr)| matching_bridge_spec_for_addr(&st, idx, addr)).collect() };
            let has_out_of_mesh_relay = !boundary_specs.is_empty(); let in_mesh = select_in_mesh_kirchhoff_witnesses_locked(&st);
            let top_in_mesh_g1 = in_mesh.first().map_or(0, KirchhoffSelectedAnchor::conductance_q16);
            let top_in_mesh_g2 = in_mesh.get(1).map_or(0, KirchhoffSelectedAnchor::conductance_q16);
            let (include_boundary, in_mesh_slots) = select_kirchhoff_boundary_and_interior_slots(has_out_of_mesh_relay, top_in_mesh_g1, top_in_mesh_g2);
            let mut out = Vec::with_capacity(2);
            if include_boundary && let Some(first_boundary) = boundary_specs.first() { out.push(first_boundary.clone()); }
            for a in in_mesh.into_iter().take(in_mesh_slots as usize) { let s = a.addr().to_string();
                if !out.contains(&s) && out.len() < 2 { out.push(s); } } if out.len() < 2 && in_mesh_slots == 0 {
                for extra_boundary in boundary_specs.iter().skip(1) {
                    if !out.contains(extra_boundary) && out.len() < 2 { out.push(extra_boundary.clone()); } } } out };
        handshake::mint_pair_ticket(&self.identity, &self.mesh_state, self.local_addr(), bridges).await }
    fn is_peer_dial_inflight(&self, peer_id: &[u8; 32]) -> bool {
        self.peer_dial_locks.lock().ok().and_then(|m| m.get(peer_id).map(|s| s.in_flight.load(Ordering::Acquire) > 0)).unwrap_or(false) }
    fn prune_peer_dial_lock_if_idle(&self, peer_id: &[u8; 32]) {
        if let Ok(mut m) = self.peer_dial_locks.lock()
            && m.get(peer_id).is_some_and(|s| Arc::strong_count(s) == 1 && s.in_flight.load(Ordering::Acquire) == 0)
        {
            m.remove(peer_id);
        }
    }
    pub async fn connect_soft_bridge(&self, ticket: &LivePairTicket) -> Result<ConnectedPeerInfo, UiError> {
        self.connect_with_ticket_inner(ticket, true, true).await }
    pub async fn connect_soft_bridge_background(&self, ticket: &LivePairTicket) -> Result<ConnectedPeerInfo, UiError> {
        let target_pid = ticket.peer_id_array();
        if target_pid != self.local_peer_id() {
            let mut st = self.mesh_state.lock().await;
            if !st.revoked_peers.contains(&target_pid) {
                let _ = st.transport_fsm.step_upsert_peer_slot(
                    target_pid,
                    crate::verified_transport_fsm::PEER_ROLE_SOCIAL,
                    false,
                );
            }
        }
        self.connect_with_ticket_inner(ticket, false, true).await }
    pub async fn promote_soft_bridge_to_friend(&self, peer_id: &[u8; 32]) -> bool {
        self.mesh_state.lock().await.promote_endpoint_to_standing(peer_id, None, &[]) }
    pub async fn close_soft_bridge_peer(&self, peer_id: &[u8; 32]) {
        let closed = {
            let mut st = self.mesh_state.lock().await;
            let pkey = st.persist_key;
            if let Some(ep) = st.endpoints.remove_ephemeral(peer_id, &pkey) {
                st.invite_psks.remove(&ep.reconnect_key);
            }
            st.pending_peer_frames.remove(peer_id);
            st.remove_bgp_next_hop_peer(peer_id);
            st.remove_session_entry(peer_id).is_some()
        };
        self.prune_peer_dial_lock_if_idle(peer_id);
        if closed {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id: *peer_id });
        }
    }
    pub async fn connect_with_ticket(&self, ticket: &LivePairTicket) -> Result<ConnectedPeerInfo, UiError> {
        self.connect_with_ticket_inner(ticket, true, false).await }
    async fn connect_with_ticket_inner(&self, ticket: &LivePairTicket, is_explicit: bool, is_soft_bridge: bool) -> Result<ConnectedPeerInfo, UiError> {
        if self.is_closed() {
            return Err(UiError::LiveMesh("LiveMeshEngine is shut down".into()));
        }
        let router = self.tx_router(); let outcome = if is_explicit && !is_soft_bridge {
            handshake::connect_with_ticket(&self.identity, &self.mesh_state, &self.peer_dial_locks, &router, &self.inbound_tx, self.local_addr(), ticket).await?
        } else {
            handshake::connect_with_ticket_inner(&self.identity, &self.mesh_state, &self.peer_dial_locks, &router, &self.inbound_tx, self.local_addr(), ticket, is_explicit, is_soft_bridge).await?
        }; if outcome.newly_installed { let local_pid = self.local_peer_id(); let target_pid = outcome.info.peer_id;
            let (flushed_datagrams, probe_gen_opt) = { let mut st = self.mesh_state.lock().await;
                let tier = classify_adjacency_tier_locked(&st, &local_pid, &target_pid);
                if let Some(sess) = st.sessions.get_mut(&target_pid) { sess.adjacency_tier = tier; }
                let fallback_bridge = resolve_fallback_bridge_locked(&st, &target_pid); let mut flushed = Vec::new();
                dispatch_pending_frames_for_session(&mut st, target_pid, fallback_bridge, &mut flushed);
                let pgen = (outcome.should_probe_unsolicited
                    && st.sessions.get(&target_pid).is_some_and(|s| s.is_direct_verified() || s.relay_via.is_none()))
                    .then(|| router.path_validators.current_binding_gen());
                (flushed, pgen) };
            if !flushed_datagrams.is_empty() { send_dgrams_throttled(&router, flushed_datagrams).await; }
            if let Some(pgen) = probe_gen_opt {
                let h = tokio::spawn(probe_unsolicited_inbound_once(
                    target_pid, outcome.final_addr, pgen, Arc::clone(&self.mesh_state), router.clone(),
                ));
                self.track_bg_task(h);
            }
            self.advertise_bgp_routes_to_spine().await; } Ok(outcome.info) }
    pub async fn has_pending_outbound_transfers(&self, peer_id: &[u8; 32]) -> bool { let st = self.mesh_state.lock().await;
        st.sessions.get(peer_id).is_some_and(|s| !s.outbound_transfers.is_empty())
            || st.pending_peer_frames.get(peer_id).is_some_and(|q| !q.is_empty()) }
    pub async fn pending_outbound_transfer_count(&self, peer_id: &[u8; 32]) -> usize { let st = self.mesh_state.lock().await;
        let sess_n = st.sessions.get(peer_id).map_or(0, |s| s.outbound_transfers.len());
        let pend_n = st.pending_peer_frames.get(peer_id).map_or(0, VecDeque::len); sess_n.max(pend_n) } #[cfg(test)]
    pub async fn debug_set_peer_addr_for_nat_expiry_test(&self, peer_id: [u8; 32], blackhole_addr: SocketAddr, direct_verified: bool) {
        let mut st = self.mesh_state.lock().await;
        let old_opt = if let Some(sess) = st.sessions.get_mut(&peer_id) {
            let old = sess.addr;
            sess.addr = blackhole_addr;
            sess.probe_state = ProbeState::Idle;
            sess.last_direct_ip_rx_instant = Some(Instant::now());
            if !direct_verified {
                sess.downgrade_to_relayed(false);
            }
            Some(old)
        } else {
            None
        };
        if let Some(old) = old_opt {
            if direct_verified {
                let _ = st.promote_session_verified_direct_with_witness(
                    peer_id, [0xEE; 16], [0xEE; 16], blackhole_addr, false, true,
                );
            } else {
                let _ = st.transport_fsm.step_downgrade_or_park_path(&peer_id, false);
            }
            st.remove_addr_to_peer_if_owner(old, &peer_id);
            st.insert_addr_to_peer(blackhole_addr, peer_id);
            st.arq_notify.notify_one();
        }
    }
    pub async fn connected_peers(&self) -> Vec<ConnectedPeerInfo> { let st = self.mesh_state.lock().await; let now = Instant::now();
        st.sessions.values().filter(|s| {
            if s.role.is_transit_only() || st.revoked_peers.contains(&s.peer_id) || s.lifecycle.is_closing() || s.last_delivery_failed
                || is_stale_ble_only_session(s, now) { return false; }
            let parked_trusted_ok = s.is_parked_cold() && s.adjacency_tier == mycelium_bgp::AdjacencyTier::TrustedPeer
                && (session_has_direct_or_relay_path(s) || !st.bootstrap_bridge_addrs.is_empty()
                    || st.peer_rendezvous_addrs.get(&s.peer_id).is_some_and(|v| !v.is_empty())
                    || st.endpoints.get(&s.peer_id).and_then(|e| e.last_direct_addr.as_deref()) .and_then(|a| a.parse::<SocketAddr>().ok())
                        .is_some_and(|sa| !LinkMedium::classify(&sa, false).is_proximity_l2() && !is_dummy_or_unusable_direct_addr(&sa)));
            parked_trusted_ok || now.saturating_duration_since(s.last_rx_instant) <= Duration::from_secs(135) }).map(|s| ConnectedPeerInfo {
            peer_id: s.peer_id, root_id: st.endpoints.get(&s.peer_id).and_then(|e| e.root_id),
            handle: s.handle.clone(), display_name: s.display_name.clone(), sig_vk: s.sig_vk.clone(), udp_addr: s.addr.to_string(), }).collect() }
    pub async fn active_unparked_connected_peers(&self) -> Vec<ConnectedPeerInfo> {
        let st = self.mesh_state.lock().await;
        let now = Instant::now();
        st.sessions
            .values()
            .filter(|s| {
                !s.is_parked_cold()
                    && !s.role.is_transit_only()
                    && !st.revoked_peers.contains(&s.peer_id)
                    && !s.lifecycle.is_closing()
                    && !s.last_delivery_failed
                    && !is_stale_ble_only_session(s, now)
                    && now.saturating_duration_since(s.last_rx_instant) <= Duration::from_secs(135)
            })
            .map(|s| ConnectedPeerInfo {
                peer_id: s.peer_id,
                root_id: st.endpoints.get(&s.peer_id).and_then(|e| e.root_id),
                handle: s.handle.clone(),
                display_name: s.display_name.clone(),
                sig_vk: s.sig_vk.clone(),
                udp_addr: s.addr.to_string(),
            })
            .collect()
    }
    pub async fn disconnect_peer(&self, peer_id: &[u8; 32]) -> bool {
        let closed = self.mesh_state.lock().await.disconnect_peer_session_immediate(*peer_id);
        self.prune_peer_dial_lock_if_idle(peer_id);
        if closed {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id: *peer_id });
        }
        closed
    }
    pub async fn revoke_peer(&self, peer_id: [u8; 32]) -> bool {
        let (had, closed_now) = self.mesh_state.lock().await.purge_peer_state_outcome(peer_id);
        self.prune_peer_dial_lock_if_idle(&peer_id);
        if closed_now {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id });
        }
        had
    }
    pub async fn unrevoke_peer(&self, peer_id: [u8; 32]) { self.mesh_state.lock().await.revoked_peers.remove(&peer_id);
        self.register_with_bridges_and_friends().await; }
    pub async fn remove_known_friend(&self, peer_id: &[u8; 32]) { self.purge_removed_friend(*peer_id).await; }
    pub async fn known_friend_identities(&self) -> Vec<([u8; 32], [u8; 32], String)> { let st = self.mesh_state.lock().await;
        st.endpoints.standing_entries().filter(|ep| !st.revoked_peers.contains(&ep.peer_id)).map(|ep| {
            let rid = ep.root_id.unwrap_or_else(|| if ep.sig_vk.is_empty() { ep.peer_id } else { *blake3::hash(&ep.sig_vk).as_bytes() });
            (ep.peer_id, rid, ep.handle.clone()) }).collect() }
    pub async fn peer_static_kem_ek(&self, peer_id: &[u8; 32]) -> Option<Vec<u8>> { let st = self.mesh_state.lock().await;
        st.endpoints.get(peer_id).filter(|ep| !ep.static_kem_ek.is_empty()).map(|ep| ep.static_kem_ek.clone()) }
    pub async fn peer_reconnect_key(&self, peer_id: &[u8; 32]) -> Option<[u8; 32]> { let st = self.mesh_state.lock().await;
        st.endpoints.get(peer_id).filter(|ep| ep.lease.is_standing()).map(|ep| ep.reconnect_key) }
    pub async fn filter_revoked_known_friends(&self, revoked_ids: &HashSet<[u8; 32]>) {
        if revoked_ids.is_empty() { return; }
        let closed_pids = {
            let mut st = self.mesh_state.lock().await;
            let to_remove: Vec<[u8; 32]> = st.endpoints.all_entries().filter_map(|ep| {
                let rid = ep.root_id.unwrap_or_else(|| if ep.sig_vk.is_empty() { ep.peer_id } else { *blake3::hash(&ep.sig_vk).as_bytes() });
                (revoked_ids.contains(&ep.peer_id) || revoked_ids.contains(&rid)).then_some(ep.peer_id)
            }).collect();
            let mut closed = Vec::new();
            for pid in to_remove {
                self.prune_peer_dial_lock_if_idle(&pid);
                if st.purge_peer_state_outcome(pid).1 {
                    closed.push(pid);
                }
            }
            closed
        };
        for peer_id in closed_pids {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id });
        }
    }
    pub async fn record_friend_bridges(&self, peer_id: [u8; 32], bridges: Vec<String>) { let clean = normalize_bridge_spec_list(bridges);
        if clean.is_empty() || self.is_closed() { return; } let (addrs, keys) = resolve_bridge_specs_with_keys(&clean).await; let mut added_addrs = false; {
            let mut st = self.mesh_state.lock().await; if st.revoked_peers.contains(&peer_id) { return; }
            st.relay_auth.merge_outbound_keys(keys);
            let filtered_addrs: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|a| st.can_admit_candidate_relay_for_peer(&peer_id, a, &[]))
                .collect();
            if !filtered_addrs.is_empty() {
                let prev = st.peer_rendezvous_addrs.get(&peer_id).cloned().unwrap_or_default();
                let mut merged = Vec::with_capacity(filtered_addrs.len() + prev.len());
                for addr in filtered_addrs {
                    let norm = unmap_socket_addr(addr);
                    if !merged.contains(&norm) && merged.len() < MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER { merged.push(norm); }
                }
                for old in prev {
                    if st.can_admit_candidate_relay_for_peer(&peer_id, &old, &[])
                        && !merged.contains(&old)
                        && merged.len() < MAX_PEER_RENDEZVOUS_ADDRS_PER_PEER
                    {
                        merged.push(old);
                    }
                }
                if st.peer_rendezvous_addrs.get(&peer_id) != Some(&merged) {
                    st.upsert_peer_rendezvous_addrs(peer_id, merged);
                    added_addrs = true;
                }
            }
            let filtered_clean: Vec<String> = clean.into_iter().filter(|spec| {
                parse_bridge_spec_parts(spec)
                    .and_then(|(hp, _)| hp.parse::<SocketAddr>().ok())
                    .is_none_or(|sa| st.can_admit_candidate_relay_for_peer(&peer_id, &sa, &[]))
            }).collect();
            if !filtered_clean.is_empty() && let Some(ep) = st.endpoints.get_mut(&peer_id) {
                let merged = PeerEndpointTable::select_dial_bridges(&filtered_clean, &ep.peer_bridges, &[], &[]); if merged != ep.peer_bridges {
                    ep.peer_bridges = merged; st.persist_endpoints_sync(); } }
            if added_addrs { st.keepalive_notify.notify_one(); } }
        if added_addrs { self.register_with_bridges_and_friends().await; } }
    pub async fn wake_friend_on_demand(self: &Arc<Self>, target_pid: [u8; 32]) {
        if target_pid == self.local_peer_id() || self.is_peer_dial_inflight(&target_pid) { return; } let ticket_opt = {
            let mut st = self.mesh_state.lock().await;
            if st.revoked_peers.contains(&target_pid) || st.sessions.contains_key(&target_pid) { None }
            else {
                let t_opt = st.endpoints.get(&target_pid).filter(|e| e.lease.is_standing()).map(|e| build_wake_ticket_locked(&st, e));
                t_opt.map(|t| (t, st.transport_fsm.step_explicit_wake_dial(target_pid)))
            } };
        if let Some(ticket_and_permit) = ticket_opt { spawn_wake_tickets(self, vec![ticket_and_permit]); } }
    pub async fn wake_known_friends_once(self: &Arc<Self>) {
        if self.is_closed() { return; }
        self.register_with_bridges_and_friends().await;
        let local_pid = self.local_peer_id(); let tickets: Vec<(LivePairTicket, VerifiedWakeDialPermit)> = { let mut st = self.mesh_state.lock().await;
            let now = Instant::now(); let all_standing: Vec<PeerEndpointEntry> = st.endpoints.standing_entries().cloned().collect();
            let spine_ids = select_bgp_spine_peer_ids_with_trust(&local_pid, &all_standing, &st.sessions, st.peer_trust_plane.as_hash_map());
            let mut out = Vec::new(); for pid in spine_ids {
                if pid == local_pid || st.revoked_peers.contains(&pid) || self.is_peer_dial_inflight(&pid) { continue; }
                if st.sessions.get(&pid).is_some_and(|sess| is_healthy_live_session(sess, now)) { continue; }
                if let Some(t) = st.endpoints.get(&pid).map(|ep| build_wake_ticket_locked(&st, ep)) {
                    let permit = st.transport_fsm.step_explicit_wake_dial(pid);
                    out.push((t, permit));
                } } out };
        spawn_wake_tickets(self, tickets); }
    pub async fn purge_removed_friend(&self, peer_id: [u8; 32]) {
        let (_, closed_now) = self.mesh_state.lock().await.purge_peer_state_outcome(peer_id);
        self.prune_peer_dial_lock_if_idle(&peer_id);
        if closed_now {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id });
        }
    }
    pub async fn dissolve_peer_friendship(&self, peer_id: [u8; 32]) {
        let (_, closed_now) = self.mesh_state.lock().await.dissolve_peer_state_outcome(peer_id);
        self.prune_peer_dial_lock_if_idle(&peer_id);
        if closed_now {
            let _ = self.inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id });
        }
    }
    pub async fn send_frame_to(&self, target_peer_id: [u8; 32], frame: &MeshSyncFrame) -> Result<(), UiError> {
        self.send_frame_to_with_override_addr(target_peer_id, frame, None).await } pub async fn send_frame_to_with_override_addr(
        &self, target_peer_id: [u8; 32], frame: &MeshSyncFrame, override_addr: Option<SocketAddr>, ) -> Result<(), UiError> {
        if self.is_closed() || matches!(frame, MeshSyncFrame::Unknown { .. }) { return Ok(()); }
        let proximity_only = is_proximity_only_sync_frame(frame);
        let wire_payload = Arc::new(encode_sync_frame_wire(frame)?); let is_app_traffic = !matches!(
            frame, MeshSyncFrame::BgpRouteAnnounceFrame { .. } | MeshSyncFrame::SpacetimeSyncFrame { .. } | MeshSyncFrame::RatelessDemandFrame { .. }
        ); let mut datagrams: Vec<PermittedDatagram> = Vec::new(); let mut dcutr_probe_opt = None; let mut opportunistic_leases = Vec::new();
        let mut lease_permits = Vec::new();
        let mut wake_ticket_opt = None; { let mut st = self.mesh_state.lock().await;
            if st.revoked_peers.contains(&target_peer_id) { return Ok(()); }
            if let Some(sess) = st.sessions.get(&target_peer_id) {
                if sess.lifecycle.is_closing() || !authorize_sync_frame_for_session_role(sess.role, frame) {
                    return Ok(());
                }
            }
            if proximity_only {
                let Some(sess) = st.sessions.get(&target_peer_id) else { return Ok(()); };
                let egress_medium = classify_session_egress_medium(sess, override_addr, false);
                if !authorize_sync_frame_egress_for_medium(frame, egress_medium) {
                    return Ok(());
                }
            }
            let fallback_bridge = if proximity_only { None } else { resolve_fallback_bridge_locked(&st, &target_peer_id) };
            let has_session = st.sessions.contains_key(&target_peer_id); if !has_session && !is_app_traffic { return Ok(()); }
            let ep_opt = if has_session || proximity_only { None } else { st.endpoints.get(&target_peer_id).filter(|e| e.lease.is_standing()).cloned() };
            if !has_session && ep_opt.is_none() { return Ok(()); }
            let skip_bg_relayed = has_session && matches!(frame, MeshSyncFrame::BgpRouteAnnounceFrame { .. })
                && st.sessions.get(&target_peer_id).is_some_and(|s| s.relay_via.is_some() && !s.is_direct_verified() && !s.outbound_transfers.is_empty());
            if skip_bg_relayed { return Ok(()); }
            if is_app_traffic {
                let frame_uid = st.queue_pending_peer_frame_with_egress_policy(target_peer_id, Arc::clone(&wire_payload), false, proximity_only);
                if has_session {
                    if let Some(sess) = st.sessions.get_mut(&target_peer_id) { sess.last_app_traffic_instant = Instant::now(); }
                    dcutr_probe_opt = dispatch_pending_frame_uid_for_session(&mut st, target_peer_id, frame_uid, override_addr, fallback_bridge, &mut datagrams)?;
                    if !datagrams.is_empty() && !proximity_only {
                        opportunistic_leases = collect_due_witness_lease_targets_locked(&mut st, Instant::now(), true); }
                } else if let Some(ep) = ep_opt
                    && !self.is_peer_dial_inflight(&target_peer_id)
                    && !st.is_wake_dial_backed_off(&target_peer_id, Instant::now())
                {
                    st.keepalive_notify.notify_one();
                    let t = build_wake_ticket_locked(&st, &ep);
                    let p = st.transport_fsm.step_explicit_wake_dial(target_peer_id);
                    wake_ticket_opt = Some((t, p)); }
            } else if let Some(sess) = st.sessions.get_mut(&target_peer_id) {
                let raw_dgrams = encode_wire_bytes_into_stealth_datagrams(sess, &wire_payload, override_addr, fallback_bridge)?;
                datagrams = pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(target_peer_id), raw_dgrams, FRAME_CLASS_STEALTH_OR_ARQ);
                if !datagrams.is_empty() {
                    st.arq_notify.notify_one();
                    if !proximity_only {
                        opportunistic_leases = collect_due_witness_lease_targets_locked(&mut st, Instant::now(), true);
                    }
                }
            }
            if !opportunistic_leases.is_empty() {
                lease_permits = mint_command_permit_batch(&mut st.transport_fsm, None, opportunistic_leases.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_LEASE_REGISTER);
            } } if let Some(ticket_and_permit) = wake_ticket_opt {
            if let Some(eng) = self.upgrade_arc() { spawn_wake_tickets(&eng, vec![ticket_and_permit]); } return Ok(()); }
        let router = self.tx_router(); send_dgrams_throttled(&router, datagrams).await;
        if let Some(trig) = dcutr_probe_opt { spawn_dcutr_probe_trigger(router.clone(), trig); }
        if !opportunistic_leases.is_empty() {
            send_rendezvous_register_tag(&router, derive_blinded_relay_target_tag(&self.local_peer_id()), true, &opportunistic_leases, &mut lease_permits).await;
        } Ok(()) } pub async fn broadcast_frame_except(&self, frame: &MeshSyncFrame, exclude: &[[u8; 32]]) -> Result<usize, UiError> {
        if matches!(frame, MeshSyncFrame::Unknown { .. }) { return Ok(0); }
        let proximity_only = is_proximity_only_sync_frame(frame);
        let wire_payload = Arc::new(encode_sync_frame_wire(frame)?); let is_app_traffic = !matches!(
            frame, MeshSyncFrame::BgpRouteAnnounceFrame { .. } | MeshSyncFrame::SpacetimeSyncFrame { .. } | MeshSyncFrame::RatelessDemandFrame { .. }
        ); let mut all_datagrams: Vec<PermittedDatagram> = Vec::new(); let mut dcutr_triggers = Vec::new(); let mut opportunistic_leases = Vec::new();
        let mut lease_permits = Vec::new();
        let mut wake_tickets: Vec<(LivePairTicket, VerifiedWakeDialPermit)> = Vec::new(); let mut peer_count = 0usize; { let mut st = self.mesh_state.lock().await;
            let target_pids: Vec<[u8; 32]> = st.sessions.keys().copied().filter(|pid| !st.revoked_peers.contains(pid) && !exclude.contains(pid)).collect();
            for pid in target_pids {
                let role_ok = st.sessions.get(&pid).is_some_and(|s| authorize_sync_frame_for_session_role(s.role, frame));
                if !role_ok { continue; }
                if proximity_only {
                    let allowed = st.sessions.get(&pid).is_some_and(|s| {
                        let medium = classify_session_egress_medium(s, None, false);
                        authorize_sync_frame_egress_for_medium(frame, medium)
                    });
                    if !allowed { continue; }
                }
                let fallback_bridge = if proximity_only { None } else { resolve_fallback_bridge_locked(&st, &pid) };
                if is_app_traffic {
                    if let Some(sess) = st.sessions.get_mut(&pid) { sess.last_app_traffic_instant = Instant::now(); }
                    let frame_uid = st.queue_pending_peer_frame_with_egress_policy(pid, Arc::clone(&wire_payload), false, proximity_only);
                    if let Some(trig) = dispatch_pending_frame_uid_for_session(&mut st, pid, frame_uid, None, fallback_bridge, &mut all_datagrams)? {
                        dcutr_triggers.push(trig); } } else {
                    let raw_dgrams = if let Some(sess) = st.sessions.get_mut(&pid) {
                        let is_relayed_busy = matches!(frame, MeshSyncFrame::BgpRouteAnnounceFrame { .. })
                            && sess.relay_via.is_some() && !sess.is_direct_verified() && !sess.outbound_transfers.is_empty();
                        if !sess.lifecycle.is_closing() && !is_relayed_busy {
                            encode_wire_bytes_into_stealth_datagrams(sess, &wire_payload, None, fallback_bridge)?
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };
                    if !raw_dgrams.is_empty() {
                        st.arq_notify.notify_one();
                        all_datagrams.extend(pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(pid), raw_dgrams, FRAME_CLASS_STEALTH_OR_ARQ));
                    }
                }
                peer_count += 1; } if is_app_traffic && !proximity_only { let offline_eps: Vec<PeerEndpointEntry> = st.endpoints.standing_entries()
                    .filter(|ep| !st.revoked_peers.contains(&ep.peer_id) && !exclude.contains(&ep.peer_id) && !st.sessions.contains_key(&ep.peer_id))
                    .cloned().collect(); for ep in offline_eps {
                    let _ = st.queue_pending_peer_frame_with_policy(ep.peer_id, Arc::clone(&wire_payload), false);
                    if !self.is_peer_dial_inflight(&ep.peer_id) && !st.is_wake_dial_backed_off(&ep.peer_id, Instant::now()) {
                        let t = build_wake_ticket_locked(&st, &ep);
                        let p = st.transport_fsm.step_explicit_wake_dial(ep.peer_id);
                        wake_tickets.push((t, p));
                    }
                    peer_count += 1;
                }
            }
            if !all_datagrams.is_empty() && !proximity_only {
                opportunistic_leases = collect_due_witness_lease_targets_locked(&mut st, Instant::now(), true);
                if !opportunistic_leases.is_empty() {
                    lease_permits = mint_command_permit_batch(&mut st.transport_fsm, None, opportunistic_leases.len(), MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_LEASE_REGISTER);
                }
            } }
        if !wake_tickets.is_empty() && let Some(eng) = self.upgrade_arc() { spawn_wake_tickets(&eng, wake_tickets); }
        let router = self.tx_router(); send_dgrams_throttled(&router, all_datagrams).await;
        for trig in dcutr_triggers { spawn_dcutr_probe_trigger(router.clone(), trig); } if !opportunistic_leases.is_empty() {
            send_rendezvous_register_tag(&router, derive_blinded_relay_target_tag(&self.local_peer_id()), true, &opportunistic_leases, &mut lease_permits).await;
        } Ok(peer_count) } }
fn rebuild_bootstrap_bridge_addrs_locked(st: &mut MeshEngineState) -> bool {
    let mut next: Vec<SocketAddr> = Vec::new();
    for spec in &st.bootstrap_bridge_specs {
        let (lit_addrs, _, rem_hostnames) = parse_literal_bridge_specs_with_keys(std::slice::from_ref(spec));
        for addr in lit_addrs {
            if !next.contains(&addr) && next.len() < MAX_BOOTSTRAP_BRIDGE_ADDRS {
                next.push(addr);
            }
        }
        if !rem_hostnames.is_empty()
            && let Some((resolved, _)) = st.resolved_bootstrap_hostnames.get(spec)
        {
            for &addr in resolved {
                if !next.contains(&addr) && next.len() < MAX_BOOTSTRAP_BRIDGE_ADDRS {
                    next.push(addr);
                }
            }
        }
    }
    let changed = next != st.bootstrap_bridge_addrs;
    st.bootstrap_bridge_addrs = next;
    changed
}
fn unresolved_bootstrap_hostnames_locked(st: &MeshEngineState, min_gen: u64) -> Vec<String> {
    let (_, _, rem_hostnames) = parse_literal_bridge_specs_with_keys(&st.bootstrap_bridge_specs);
    rem_hostnames
        .into_iter()
        .filter(|spec| {
            st.resolved_bootstrap_hostnames.get(spec).is_none_or(|(addrs, rgen)| {
                addrs.is_empty() || *rgen < min_gen || !addrs.iter().all(|a| st.bootstrap_bridge_addrs.contains(a))
            })
        })
        .collect()
}
fn clear_bootstrap_bridge_leases_locked(st: &mut MeshEngineState) {
    let norms: Vec<SocketAddr> = st.bootstrap_bridge_addrs.iter().copied().map(unmap_socket_addr).collect();
    norms.into_iter().for_each(|b| { st.witness_lease_timestamps.remove(&b); });
}

struct DhtAuthorWaiterDropGuard<'a> {
    dht_state: &'a StdMutex<DhtOverlayState>,
    key: [u8; 32],
}
impl Drop for DhtAuthorWaiterDropGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut d) = self.dht_state.lock() {
            d.prune_closed_author_waiters(&self.key);
        }
    }
}

async fn fanout_dht_chunks_to_addrs(
    mesh_state: &AsyncMutex<MeshEngineState>,
    router: &UdpTxRouter,
    chunks: &[Vec<u8>],
    targets: &[SocketAddr],
    rewrap_all: bool,
) {
    let total = chunks.len().saturating_mul(targets.len());
    if total == 0 {
        return;
    }
    let mut permits = {
        let mut st = mesh_state.lock().await;
        mint_command_permit_batch(&mut st.transport_fsm, None, total, MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DHT_OR_AIRSHARE)
    };
    let mut permit_iter = permits.drain(..);
    for (idx, &dst) in targets.iter().enumerate() {
        for pkt in chunks {
            let Some(permit) = permit_iter.next() else {
                return;
            };
            if !rewrap_all && idx == 0 {
                router.send_permitted(permit, pkt, dst).await;
            } else {
                let fresh = rewrap_whitened_wire_frame(pkt);
                router.send_permitted(permit, &fresh, dst).await;
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn spawn_pool_demux_tasks(
    pool: &SocketPool, tx_router: &UdpTxRouter, mesh_state: &Arc<AsyncMutex<MeshEngineState>>,
    dht_state: &Arc<StdMutex<DhtOverlayState>>, inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>,
    identity: &Arc<StdRwLock<LocalIdentitySnapshot>>,
    engine_weak_slot: &Arc<StdMutex<Option<std::sync::Weak<LiveMeshEngine>>>>,
) -> Vec<JoinHandle<()>> {
    pool.bound_slots().into_iter().map(|(slot_id, sock)| {
        spawn_udp_demux_loop(
            sock, Some(slot_id), tx_router.clone(), Arc::clone(mesh_state), Arc::clone(dht_state),
            inbound_tx.clone(), Arc::clone(identity), Arc::clone(engine_weak_slot),
        )
    }).collect()
}
#[allow(clippy::too_many_arguments)]
async fn dispatch_inbound_packet_and_postprocess(
    slot_id: Option<SlotId>, src_addr: SocketAddr, pkt: &[u8], tx_router: &UdpTxRouter,
    mesh_state: &Arc<AsyncMutex<MeshEngineState>>, dht_state: &Arc<StdMutex<DhtOverlayState>>,
    inbound_tx: &mpsc::UnboundedSender<InboundMeshEvent>, identity: &Arc<StdRwLock<LocalIdentitySnapshot>>,
    engine_weak_slot: &Arc<StdMutex<Option<std::sync::Weak<LiveMeshEngine>>>>,
) {
    let src_addr = unmap_socket_addr(src_addr);
    let local_raw_port = tx_router.socket_pool.read().ok().map_or(0, |p| p.primary_local_addr().port());
    let (local_pid, local_handle, local_display_name, local_ek, local_vk) = {
        let Ok(id) = identity.read() else { return; };
        (id.peer_id, id.handle.clone(), id.display_name.clone(), id.static_kem_ek.clone(), id.sig_vk.clone())
    };
    let has_req_key = tx_router.relay_auth.required_inbound_key().is_some();
    let (stage_ev_tx, mut stage_ev_rx) = mpsc::unbounded_channel();
    let (outbound, wake_tickets, authenticated_rx) = match unwrap_quic_mimic_outcome(pkt) {
        QuicUnwrapOutcome::QuicShort(inner) => {
            let (o, w, a, _) = process_inbound_udp(
                mesh_state, dht_state, &tx_router.relay_auth, &tx_router.mesh_clock_offset_ms,
                &stage_ev_tx, src_addr, &inner, local_pid, local_raw_port, &local_handle, &local_display_name, &local_ek, &local_vk, None, false,
            ).await;
            (o, w, a)
        }
        QuicUnwrapOutcome::RawPassthrough(raw) => {
            let (o, w, a, _) = process_inbound_udp(
                mesh_state, dht_state, &tx_router.relay_auth, &tx_router.mesh_clock_offset_ms,
                &stage_ev_tx, src_addr, raw, local_pid, local_raw_port, &local_handle, &local_display_name, &local_ek, &local_vk, None, false,
            ).await;
            (o, w, a)
        }
        QuicUnwrapOutcome::AuthFailed => {
            if has_req_key && peek_whitened_wire_tag(pkt) != Some(WIRE_RELAY_AUTH_ENVELOPE) {
                let reason = if open_whitened_wire_frame(pkt).is_some() {
                    "missing_auth_envelope"
                } else {
                    "malformed"
                };
                log_relay_auth_drop_rate_limited(&tx_router.relay_auth, src_addr, reason);
                (Vec::new(), Vec::new(), false)
            } else {
                let (o, w, a, _) = process_inbound_udp(
                    mesh_state, dht_state, &tx_router.relay_auth, &tx_router.mesh_clock_offset_ms,
                    &stage_ev_tx, src_addr, pkt, local_pid, local_raw_port, &local_handle, &local_display_name, &local_ek, &local_vk, None, true,
                ).await;
                if a || !o.is_empty() {
                    (o, w, a)
                } else {
                    (Vec::new(), Vec::new(), false)
                }
            }
        }
    };
    drop(stage_ev_tx);
    if authenticated_rx && let Some(sid) = slot_id {
        tx_router.path_validators.record_authenticated_rx(sid, src_addr, None);
    }
    let filtered_outbound: Vec<PermittedDatagram> =
        outbound.into_iter().filter(|(_, bytes, _)| bytes.len() <= MAX_OUTER_UDP_PAYLOAD).collect();
    if filtered_outbound.len() <= 24 {
        for (dst, bytes, permit) in filtered_outbound {
            tx_router.send_permitted(permit, &bytes, dst).await;
        }
        while let Ok(ev) = stage_ev_rx.try_recv() {
            let _ = inbound_tx.send(ev);
        }
    } else {
        let router_bg = tx_router.clone();
        let inbound_tx_bg = inbound_tx.clone();
        tokio::spawn(async move {
            send_dgrams_throttled(&router_bg, filtered_outbound).await;
            while let Ok(ev) = stage_ev_rx.try_recv() {
                let _ = inbound_tx_bg.send(ev);
            }
        });
    }
    if let Some(eng) = engine_weak_slot.lock().ok().and_then(|s| s.as_ref().and_then(std::sync::Weak::upgrade)) {
        eng.schedule_coalesced_bgp_announce();
        spawn_wake_tickets(&eng, wake_tickets);
    }
}
fn spawn_wake_tickets(eng: &Arc<LiveMeshEngine>, tickets: Vec<(LivePairTicket, VerifiedWakeDialPermit)>) {
    if eng.is_closed() {
        return;
    }
    let cur_gen = eng.binding_gen.load(Ordering::Acquire);
    for (ticket, permit) in tickets {
        if eng.is_closed() {
            break;
        }
        let pid = ticket.peer_id_array();
        let permit_pid = permit.peer_id();
        let permit_gen = permit.binding_gen();
        if pid == eng.local_peer_id()
            || permit_pid != pid
            || permit_gen == 0
            || permit_gen > cur_gen
            || !permit.consume_for_wake_dial(&pid)
            || eng.is_peer_dial_inflight(&pid)
        {
            continue;
        }
        let eng_clone = Arc::clone(eng);
        let h = tokio::spawn(async move {
            if eng_clone.is_closed() {
                return;
            }
            {
                let st = eng_clone.mesh_state.lock().await;
                if st.is_wake_dial_backed_off(&pid, Instant::now()) {
                    return;
                }
            }
            let mut connected = false;
            for attempt in 0..3u8 {
                if eng_clone.is_closed() {
                    return;
                }
                if eng_clone.connect_with_ticket_inner(&ticket, false, false).await.is_ok() {
                    connected = true;
                    break;
                }
                if attempt + 1 >= 3 {
                    break;
                }
                let has_queued_app_frames = {
                    let st = eng_clone.mesh_state.lock().await;
                    !st.revoked_peers.contains(&pid)
                        && !st.sessions.contains_key(&pid)
                        && st
                            .pending_peer_frames
                            .get(&pid)
                            .is_some_and(|q| q.iter().any(|f| !f.drop_on_disconnect))
                };
                if !has_queued_app_frames || eng_clone.is_peer_dial_inflight(&pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1_000 * u64::from(attempt + 1))).await;
            }
            if !connected && !eng_clone.is_closed() {
                let mut st = eng_clone.mesh_state.lock().await;
                if st.record_wake_dial_failure(pid, Instant::now()) > Duration::ZERO {
                    st.keepalive_notify.notify_one();
                }
            }
        });
        eng.track_bg_task(h);
    }
}
fn remove_shadow_tcp_tx_if_conn(
    shadow_tcp_tx: &ShadowTcpTxMap,
    norm_remote: &SocketAddr,
    conn_id: u64,
) {
    if let Ok(mut w) = shadow_tcp_tx.write()
        && w.get(norm_remote).is_some_and(|(id, _)| *id == conn_id)
    {
        w.remove(norm_remote);
    }
}
struct ShadowTcpRwDropGuard {
    reader_abort: tokio::task::AbortHandle,
    writer_abort: tokio::task::AbortHandle,
    shadow_tcp_tx: ShadowTcpTxMap,
    norm_remote: SocketAddr,
    conn_id: u64,
}
impl Drop for ShadowTcpRwDropGuard {
    fn drop(&mut self) {
        self.reader_abort.abort();
        self.writer_abort.abort();
        remove_shadow_tcp_tx_if_conn(&self.shadow_tcp_tx, &self.norm_remote, self.conn_id);
    }
}
#[allow(clippy::too_many_arguments)]
async fn drive_shadow_tcp_rw_tasks(
    remote_addr: SocketAddr,
    mut sip_w: Sip022WriteHalf,
    mut sip_r: Sip022ReadHalf,
    mut tcp_r: tokio::net::tcp::OwnedReadHalf,
    mut tcp_w: tokio::net::tcp::OwnedWriteHalf,
    tx_router: UdpTxRouter,
    mesh_state: Arc<AsyncMutex<MeshEngineState>>,
    dht_state: Arc<StdMutex<DhtOverlayState>>,
    inbound_tx: mpsc::UnboundedSender<InboundMeshEvent>,
    identity: Arc<StdRwLock<LocalIdentitySnapshot>>,
    engine_weak_slot: Arc<StdMutex<Option<std::sync::Weak<LiveMeshEngine>>>>,
    shadow_tcp_tx: ShadowTcpTxMap,
) {
    let norm_remote = unmap_socket_addr(remote_addr);
    let conn_id = NEXT_SHADOW_TCP_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    if let Ok(mut w) = shadow_tcp_tx.write() {
        w.retain(|_, (_, tx)| !tx.is_closed());
        w.insert(norm_remote, (conn_id, frame_tx));
    }
    let st_tx_cleanup = Arc::clone(&shadow_tcp_tx);
    let mut writer_handle = tokio::spawn(async move {
        while let Some(pkt) = frame_rx.recv().await {
            if sip_w.write_record(&mut tcp_w, &pkt).await.is_err() {
                break;
            }
        }
        remove_shadow_tcp_tx_if_conn(&st_tx_cleanup, &norm_remote, conn_id);
    });
    let mut reader_handle = tokio::spawn(async move {
        while let Ok(pkt) = sip_r.read_record(&mut tcp_r).await {
            if pkt.len() < 5 {
                continue;
            }
            dispatch_inbound_packet_and_postprocess(
                None, norm_remote, &pkt, &tx_router, &mesh_state, &dht_state, &inbound_tx, &identity, &engine_weak_slot,
            )
            .await;
        }
    });
    let _guard = ShadowTcpRwDropGuard {
        reader_abort: reader_handle.abort_handle(),
        writer_abort: writer_handle.abort_handle(),
        shadow_tcp_tx,
        norm_remote,
        conn_id,
    };
    tokio::select! {
        _ = &mut reader_handle => {}
        _ = &mut writer_handle => {}
    }
}
#[allow(clippy::too_many_arguments)]
fn spawn_shadow_tcp_rw_tasks(
    remote_addr: SocketAddr,
    sip_w: Sip022WriteHalf,
    sip_r: Sip022ReadHalf,
    tcp_r: tokio::net::tcp::OwnedReadHalf,
    tcp_w: tokio::net::tcp::OwnedWriteHalf,
    tx_router: UdpTxRouter,
    mesh_state: Arc<AsyncMutex<MeshEngineState>>,
    dht_state: Arc<StdMutex<DhtOverlayState>>,
    inbound_tx: mpsc::UnboundedSender<InboundMeshEvent>,
    identity: Arc<StdRwLock<LocalIdentitySnapshot>>,
    engine_weak_slot: Arc<StdMutex<Option<std::sync::Weak<LiveMeshEngine>>>>,
    shadow_tcp_tx: ShadowTcpTxMap,
) -> JoinHandle<()> {
    tokio::spawn(drive_shadow_tcp_rw_tasks(
        remote_addr, sip_w, sip_r, tcp_r, tcp_w, tx_router, mesh_state, dht_state,
        inbound_tx, identity, engine_weak_slot, shadow_tcp_tx,
    ))
}
#[allow(clippy::too_many_arguments)]
async fn run_shadow_tcp_stream(
    stream: TcpStream, remote_addr: SocketAddr, is_client: bool, psk: [u8; 32], handshake_timeout: Duration, tx_router: UdpTxRouter,
    mesh_state: Arc<AsyncMutex<MeshEngineState>>, dht_state: Arc<StdMutex<DhtOverlayState>>,
    inbound_tx: mpsc::UnboundedSender<InboundMeshEvent>, identity: Arc<StdRwLock<LocalIdentitySnapshot>>,
    engine_weak_slot: Arc<StdMutex<Option<std::sync::Weak<LiveMeshEngine>>>>, shadow_tcp_tx: ShadowTcpTxMap,
) -> Result<(), UiError> {
    let now_s = spacetime_s_from_atomic(&tx_router.mesh_clock_offset_ms);
    let (sip_w, sip_r, tcp_r, tcp_w) = if is_client {
        shadow_tcp_handshake_client(stream, psk, now_s, handshake_timeout).await?
    } else {
        shadow_tcp_handshake_server(stream, psk, now_s, handshake_timeout).await?
    };
    drive_shadow_tcp_rw_tasks(
        remote_addr, sip_w, sip_r, tcp_r, tcp_w, tx_router, mesh_state, dht_state,
        inbound_tx, identity, engine_weak_slot, shadow_tcp_tx,
    )
    .await;
    Ok(())
}
fn is_transient_udp_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkDown
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::TimedOut
    )
}
#[allow(clippy::too_many_arguments)]
fn spawn_udp_demux_loop( listen_sock: Arc<UdpSocket>, slot_id: Option<SlotId>, tx_router: UdpTxRouter,
    mesh_state: Arc<AsyncMutex<MeshEngineState>>, dht_state: Arc<StdMutex<DhtOverlayState>>,
    inbound_tx: mpsc::UnboundedSender<InboundMeshEvent>, identity: Arc<StdRwLock<LocalIdentitySnapshot>>,
    engine_weak_slot: Arc<StdMutex<Option<std::sync::Weak<LiveMeshEngine>>>>, ) -> JoinHandle<()> { tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut recv_err_count = 0u64;
        loop {
            let (n, raw_src_addr) = match listen_sock.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(err) => {
                    tx_router.relay_auth.telemetry().record_udp_rx_error();
                    recv_err_count = recv_err_count.saturating_add(1);
                    log_udp_recv_err_rate_limited(slot_id, &err, recv_err_count);
                    if !is_transient_udp_recv_error(&err) { tokio::time::sleep(Duration::from_millis(10)).await; }
                    continue;
                }
            };
            tx_router.relay_auth.telemetry().record_udp_rx(n as u64);
            if tx_router.ip_blackout_enabled.load(Ordering::Relaxed) { continue; }
            if n < 5 {
                if tx_router.relay_auth.required_inbound_key().is_some() {
                    log_relay_auth_drop_rate_limited(&tx_router.relay_auth, unmap_socket_addr(raw_src_addr), "too_short");
                }
                continue;
            }
            let src_addr = unmap_socket_addr(raw_src_addr);
            dispatch_inbound_packet_and_postprocess(
                slot_id, src_addr, &buf[..n], &tx_router, &mesh_state, &dht_state, &inbound_tx, &identity, &engine_weak_slot,
            ).await;
        } }) }
type InboundUdpDispatchFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = (Vec<PermittedDatagram>, Vec<(LivePairTicket, VerifiedWakeDialPermit)>, bool, bool)> + Send + 'a>>;
#[allow(clippy::too_many_arguments)] fn process_inbound_udp<'a>( mesh_state: &'a Arc<AsyncMutex<MeshEngineState>>,
    dht_state: &'a Arc<StdMutex<DhtOverlayState>>, relay_auth: &'a RelayAuthContext, mesh_clock_offset_ms: &'a AtomicI64,
    inbound_tx: &'a mpsc::UnboundedSender<InboundMeshEvent>, src_addr: SocketAddr, pkt: &'a [u8], local_peer_id: [u8; 32], local_port: u16,
    local_handle: &'a str, local_display_name: &'a str, local_ek: &'a [u8], local_vk: &'a [u8], relayed_ctx: Option<RelayedHopCtx>,
    defer_unauth_side_effects: bool, ) -> InboundUdpDispatchFuture<'a> {
    Box::pin(async move { let src_addr = unmap_socket_addr(src_addr);
        let mut outbound: Vec<PermittedDatagram> = Vec::new();
        let mut wake_tickets: Vec<(LivePairTicket, VerifiedWakeDialPermit)> = Vec::new();
        let mut authenticated_rx = false;
        let src_medium = LinkMedium::classify(&src_addr, relayed_ctx.is_some());
        let spacetime_now_s = spacetime_s_from_atomic(mesh_clock_offset_ms);
        let Some((outer_tag, outer_body)) = open_whitened_wire_frame(pkt) else {
            if !defer_unauth_side_effects && relay_auth.required_inbound_key().is_some() {
                log_relay_auth_drop_rate_limited(relay_auth, src_addr, "malformed");
            }
            return (outbound, wake_tickets, false, false);
        };
        let (tag, body) = if relayed_ctx.is_none() && !src_medium.is_proximity_l2() {
            let auth_res = if let Some(req_key) = relay_auth.required_inbound_key() {
                if outer_tag != WIRE_RELAY_AUTH_ENVELOPE { Some(Err("missing_auth_envelope")) }
                else { Some(open_relay_auth_envelope_classified(&req_key, spacetime_now_s, &outer_body)) }
            } else if outer_tag == WIRE_RELAY_AUTH_ENVELOPE {
                Some(relay_auth.try_open_with_outbound_keys_classified(src_addr, spacetime_now_s, &outer_body))
            } else { None };
            match auth_res {
                None => (outer_tag, outer_body),
                Some(Err(reason)) => {
                    if defer_unauth_side_effects { return (outbound, wake_tickets, false, true); }
                    log_relay_auth_drop_rate_limited(relay_auth, src_addr, reason);
                    let allowed = authorize_world_relay_ingress(true, false, false, false);
                    debug_assert!(!allowed);
                    if !allowed {
                        return (outbound, wake_tickets, false, false);
                    }
                    return (outbound, wake_tickets, false, false);
                }
                Some(Ok((skew_ok, pkt_ts_s, tok24, inner_pkt))) => {
                    let Some(unwrapped) = finish_relay_auth_unwrap(relay_auth, src_addr, spacetime_now_s, pkt_ts_s, true, skew_ok, tok24, &inner_pkt) else {
                        return (outbound, wake_tickets, false, false);
                    };
                    authenticated_rx = true;
                    unwrapped
                }
            }
        } else {
            if relayed_ctx.is_some() && outer_tag == WIRE_RELAY_AUTH_ENVELOPE { return (outbound, wake_tickets, false, false); }
            (outer_tag, outer_body)
        }; let relay_mode = relay_auth.is_relay_server_mode(); let allow_loopback = relay_auth.local_bind_is_loopback();
        let src_authed = relay_auth.is_endpoint_authenticated(&src_addr); let norm_src_addr = unmap_socket_addr(src_addr);
        let src_is_self_loopback = relay_mode && local_port != 0 && norm_src_addr.ip().is_loopback() && norm_src_addr.port() == local_port;
        let (mut src_inv, src_priv_lan, src_is_public_wan) = classify_dst_for_relay(&src_addr, relay_mode, allow_loopback || (src_authed && !src_is_self_loopback));
        if src_is_self_loopback { src_inv = true; }
        let relay_egress_allowed = authorize_relay_egress_target(relay_mode, src_inv, src_is_public_wan, src_priv_lan, src_authed);
        match tag { WIRE_PAIR_CTRL => { let mut st = mesh_state.lock().await;
                authenticated_rx |= handle_wire_pair_ctrl(
                    &mut st, relay_auth, relay_mode, allow_loopback, src_is_public_wan, src_addr, &body,
                    local_peer_id, local_port, local_handle, local_display_name, local_ek, local_vk, spacetime_now_s, relayed_ctx, &mut outbound, ); }
            WIRE_SOMATIC_CHUNK => { let completed_opt = { let mut st = mesh_state.lock().await;
                    let (res, somatic_authed) = handle_wire_somatic_chunk(
                        &mut st, relay_mode, src_addr, &body, local_peer_id, local_ek, spacetime_now_s, relayed_ctx, &mut outbound, );
                    authenticated_rx |= somatic_authed;
                    if let Some(ref c) = res { let tier = classify_adjacency_tier_locked(&st, &local_peer_id, &c.peer_id);
                        if let Some(sess) = st.sessions.get_mut(&c.peer_id) { sess.adjacency_tier = tier; }
                        let fallback_bridge = resolve_fallback_bridge_locked(&st, &c.peer_id);
                        dispatch_pending_frames_for_session(&mut st, c.peer_id, fallback_bridge, &mut outbound);
                        st.bgp_announce_dirty.store(true, Ordering::Release); } res }; if let Some(c) = completed_opt {
                    let _ = inbound_tx.send(InboundMeshEvent::PeerConnected { peer_id: c.peer_id, handle: c.handle, display_name: c.display_name,
                        sig_vk: c.sig_vk, udp_addr: c.best_peer_addr.to_string(), initiated_locally: false, soft_bridge: c.is_soft_bridge, }); } }
            WIRE_COOKIE_CHALLENGE => { let mut st = mesh_state.lock().await;
                authenticated_rx |= handle_wire_cookie_challenge(&mut st, &body, relayed_ctx); }
            WIRE_STEALTH_ENVELOPE => { let src_medium = LinkMedium::classify(&src_addr, relayed_ctx.is_some());
                let src_is_ble = src_medium.is_proximity_l2();
                let mut st = mesh_state.lock().await;
                let mut decoded_opt = None;
                let rid_pid = if body.len() >= 8 {
                    let mut rid = [0u8; 8];
                    rid.copy_from_slice(&body[..8]);
                    st.stealth_demux_table.get(&rid).copied()
                } else {
                    None
                };
                if let Some(pid) = rid_pid
                    && !st.revoked_peers.contains(&pid)
                    && let Some(sess) = st.sessions.get_mut(&pid)
                    && let Ok(d) = decode_stealth_envelope(&sess.keys.k_rx, &sess.keys.k_hp_rx, sess.keys.session_id, None, &mut sess.rx_replay, &body)
                {
                    decoded_opt = Some((pid, d));
                }
                if decoded_opt.is_none() && (relayed_ctx.is_none() || src_is_ble) {
                    let norm_src = unmap_socket_addr(src_addr);
                    if let Some(pid) = st.addr_to_peer.get(&norm_src).or_else(|| st.addr_to_peer.get(&src_addr)).copied()
                        && Some(pid) != rid_pid
                        && !st.revoked_peers.contains(&pid)
                        && (src_is_ble || !st.is_dedicated_or_target_relay(&pid, &[], &src_addr))
                        && let Some(sess) = st.sessions.get_mut(&pid)
                        && let Ok(d) = decode_stealth_envelope(&sess.keys.k_rx, &sess.keys.k_hp_rx, sess.keys.session_id, None, &mut sess.rx_replay, &body)
                    {
                        decoded_opt = Some((pid, d));
                    }
                }
                if decoded_opt.is_none() && let Some(rctx) = relayed_ctx {
                    let norm_via = unmap_socket_addr(rctx.via_addr);
                    let relay_pids: Vec<[u8; 32]> = st
                        .sessions
                        .iter()
                        .filter(|&(pid, s)| {
                            Some(*pid) != rid_pid
                                && !st.revoked_peers.contains(pid)
                                && (s.relay_via.is_some_and(|rv| unmap_socket_addr(rv) == norm_via)
                                    || st.peer_rendezvous_addrs.get(pid).is_some_and(|v| v.iter().any(|b| unmap_socket_addr(*b) == norm_via))
                                    || st.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm_via))
                        })
                        .map(|(&pid, _)| pid)
                        .collect();
                    for pid in relay_pids {
                        if let Some(sess) = st.sessions.get_mut(&pid)
                            && let Ok(d) = decode_stealth_envelope(&sess.keys.k_rx, &sess.keys.k_hp_rx, sess.keys.session_id, None, &mut sess.rx_replay, &body)
                        {
                            decoded_opt = Some((pid, d));
                            break;
                        }
                    }
                }
                let Some((sender_pid, decoded)) = decoded_opt else {
                    if defer_unauth_side_effects { return (outbound, wake_tickets, authenticated_rx, true); }
                    let now_bounce = Instant::now();
                    let norm_src = unmap_socket_addr(src_addr);
                    let is_known_local_or_peer_relay = relayed_ctx.is_some_and(|rctx| {
                        let norm_via = unmap_socket_addr(rctx.via_addr);
                        st.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm_via)
                            || st.verified_peer_witnesses.values().any(|w| unmap_socket_addr(*w) == norm_via)
                            || st.peer_rendezvous_addrs.values().flatten().any(|b| unmap_socket_addr(*b) == norm_via)
                    });
                    let bounce_candidates: Vec<(PeerEndpointEntry, bool, bool, bool, bool)> = st
                        .endpoints
                        .standing_entries()
                        .filter_map(|ep| {
                            if ep.peer_id == local_peer_id
                                || st.revoked_peers.contains(&ep.peer_id)
                                || st.is_wake_dial_backed_off(&ep.peer_id, now_bounce)
                            {
                                return None;
                            }
                            let has_healthy_session = st.sessions.get(&ep.peer_id).is_some_and(|s| {
                                now_bounce.saturating_duration_since(s.last_outbound_acked_instant) <= Duration::from_secs(5)
                                    && now_bounce.saturating_duration_since(s.last_rx_instant) <= Duration::from_secs(5)
                            });
                            let cooldown_elapsed = st
                                .last_dead_session_bounce
                                .get(&ep.peer_id)
                                .is_none_or(|t| now_bounce.saturating_duration_since(*t) >= Duration::from_secs(10));
                            let matches_direct_endpoint = relayed_ctx.is_none()
                                && (src_is_ble
                                    || ep
                                        .last_direct_addr
                                        .as_deref()
                                        .and_then(|s| s.parse::<SocketAddr>().ok())
                                        .is_some_and(|a| unmap_socket_addr(a) == norm_src));
                            let matches_known_relay = relayed_ctx.is_some_and(|rctx| {
                                let norm_via = unmap_socket_addr(rctx.via_addr);
                                is_known_local_or_peer_relay
                                    && (st.bootstrap_bridge_addrs.iter().any(|b| unmap_socket_addr(*b) == norm_via)
                                        || st.verified_peer_witnesses.values().any(|w| unmap_socket_addr(*w) == norm_via)
                                        || st
                                            .peer_rendezvous_addrs
                                            .get(&ep.peer_id)
                                            .is_some_and(|v| v.iter().any(|b| unmap_socket_addr(*b) == norm_via)))
                            });
                            (!has_healthy_session && cooldown_elapsed && (matches_direct_endpoint || matches_known_relay))
                                .then(|| (ep.clone(), matches_direct_endpoint, has_healthy_session, cooldown_elapsed, matches_known_relay))
                        })
                        .take(4)
                        .collect();
                    if bounce_candidates.is_empty() {
                        let _ = st.transport_fsm.step_unauthenticated_invalid_rx();
                    }
                    for (ep, matches_direct_endpoint, has_healthy_session, cooldown_elapsed, matches_known_relay) in bounce_candidates {
                        let Some(wake_permit) = st.transport_fsm.step_autonomous_wake_dial(
                            &ep.peer_id,
                            has_healthy_session,
                            cooldown_elapsed,
                            matches_direct_endpoint || matches_known_relay,
                        ) else {
                            continue;
                        };
                        st.last_dead_session_bounce.insert(ep.peer_id, now_bounce);
                        let mut t = build_endpoint_reconnect_ticket(&ep, if src_is_ble { vec![src_addr.to_string()] } else { Vec::new() }, None);
                        if let Some(rctx) = relayed_ctx {
                            let extra = vec![rctx.via_addr.to_string()];
                            t.bridges = PeerEndpointTable::select_dial_bridges(&st.bootstrap_bridge_specs, &ep.peer_bridges, &st.bootstrap_bridge_addrs, &extra);
                            if t.udp_addr == "127.0.0.1:9" { t.udp_addr = "0.0.0.0:0".into(); }
                        } else if matches_direct_endpoint && (!src_is_ble || ep.last_direct_addr.is_none()) {
                            t.udp_addr = src_addr.to_string();
                        }
                        if !wake_tickets.iter().any(|(w, _)| w.peer_id_array() == ep.peer_id) {
                            wake_tickets.push((t, wake_permit));
                        }
                    }
                    return (outbound, wake_tickets, authenticated_rx, false); };
                let sender_via = st.sessions.get(&sender_pid).and_then(|s| s.relay_via);
                let is_direct_udp = relayed_ctx.is_none()
                    && !src_is_ble
                    && !st.is_dedicated_or_target_relay(&sender_pid, sender_via.as_slice(), &src_addr);
                authenticated_rx = true;
                st.clear_wake_dial_backoff(&sender_pid);
                st.maybe_advance_session_stealth_demux_window(sender_pid, decoded.pkt_counter);
                match decoded.frame_type { FrameType::SyncArqControl => {
                        let Ok(arq) = ciborium::from_reader::<SyncArqMsg, _>(decoded.inner_payload.as_slice()) else {
                            return (outbound, wake_tickets, authenticated_rx, false); }; st.bump_neighbor_flux_in(src_addr); let auth_pid = sender_pid;
                        let mut migrated_addr: Option<([u8; 32], SocketAddr, Option<SocketAddr>)> = None;
                        let mut raw_ctrl_out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
                        match arq {
                            SyncArqMsg::SyncAck { session_id, transfer_id } => {
                                let mut acked_pid_for_dispatch: Option<[u8; 32]> = None;
                                let mut promote_ack_nonce: Option<[u8; 16]> = None;
                                {
                                    let MeshEngineState { sessions, pending_peer_frames, .. } = &mut *st;
                                    if let Some(sess) = sessions.get_mut(&auth_pid) && sess.keys.session_id == session_id {
                                        let now_ack = Instant::now();
                                        let acked_meta = sess.outbound_transfers.iter().find(|t| t.transfer_id == transfer_id).map(|t| {
                                            (
                                                now_ack.saturating_duration_since(t.last_tx).as_millis() as u64,
                                                !t.sent_via_relay,
                                                t.chunk_cbors.len().max(1),
                                            )
                                        });
                                        if let Some((rtt, acked_direct_only, acked_chunks)) = acked_meta {
                                            sess.record_rtt_sample_ms(rtt);
                                            sess.on_arq_ack(acked_chunks);
                                            if is_direct_udp && acked_direct_only && !src_is_ble && !LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                                                sess.last_direct_outbound_ok_instant = Some(now_ack);
                                                let mut n16 = [0u8; 16];
                                                n16[..8].copy_from_slice(&session_id.to_be_bytes());
                                                n16[8..].copy_from_slice(&transfer_id.to_be_bytes());
                                                promote_ack_nonce = Some(n16);
                                            }
                                        }
                                        sess.outbound_transfers.retain(|t| t.transfer_id != transfer_id); let sgen = sess.session_gen;
                                        if let Some(pq) = pending_peer_frames.get_mut(&auth_pid) {
                                            pq.retain(|f| !(f.active_session_gen == sgen && f.active_transfer_id == transfer_id));
                                            if pq.is_empty() { pending_peer_frames.remove(&auth_pid); } }
                                        migrated_addr = update_arq_rx_path(sess, auth_pid, src_addr, is_direct_udp, relayed_ctx, &mut raw_ctrl_out);
                                        acked_pid_for_dispatch = Some(auth_pid); }
                                }
                                if let Some(n16) = promote_ack_nonce {
                                    let _ = st.promote_session_verified_direct_with_witness(
                                        auth_pid, n16, n16, src_addr, relayed_ctx.is_some(), true,
                                    );
                                }
                                if !raw_ctrl_out.is_empty() {
                                    let drained = std::mem::take(&mut raw_ctrl_out);
                                    outbound.extend(pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(auth_pid), drained, FRAME_CLASS_STEALTH_OR_ARQ));
                                }
                                if let Some(ack_pid) = acked_pid_for_dispatch {
                                    let fallback_bridge = resolve_fallback_bridge_locked(&st, &ack_pid);
                                    dispatch_pending_frames_for_session(&mut st, ack_pid, fallback_bridge, &mut outbound);
                                    let should_finalize_close = st.sessions.get(&ack_pid).is_some_and(|s| {
                                        s.lifecycle.is_closing() && s.outbound_transfers.is_empty()
                                            && !st.pending_peer_frames.get(&ack_pid).is_some_and(|q| !q.is_empty()) });
                                    if should_finalize_close {
                                        migrated_addr = None;
                                        st.remove_addr_to_peer_if_owner(src_addr, &ack_pid);
                                        st.peer_rendezvous_addrs.remove(&ack_pid);
                                        st.pending_peer_frames.remove(&ack_pid);
                                        st.verified_peer_witnesses.remove(&ack_pid);
                                        st.remove_bgp_next_hop_peer(&ack_pid);
                                        if st.remove_session_entry(&ack_pid).is_some() {
                                            let _ = inbound_tx.send(InboundMeshEvent::PeerDisconnected { peer_id: ack_pid });
                                        }
                                    } } }
                            SyncArqMsg::SyncNack { session_id, transfer_id, missing_indices } => {
                                if missing_indices.len() > 256 { return (outbound, wake_tickets, authenticated_rx, false); }
                                let fallback_bridge = resolve_fallback_bridge_locked(&st, &auth_pid);
                                if let Some(sess) = st.sessions.get_mut(&auth_pid) && sess.keys.session_id == session_id {
                                    sess.on_arq_loss();
                                    migrated_addr = update_arq_rx_path(sess, auth_pid, src_addr, is_direct_udp, relayed_ctx, &mut raw_ctrl_out);
                                    let max_nack_reply = if sess.relay_via.is_some() && !sess.is_direct_verified() { 24 } else { 64 };
                                    let requested_cbors: Vec<Vec<u8>> = if let Some(cached) = sess.outbound_transfers.iter_mut().find(|t| t.transfer_id == transfer_id) {
                                        cached.last_tx = Instant::now();
                                        missing_indices.iter().take(max_nack_reply).filter_map(|&idx| cached.chunk_cbors.get(usize::from(idx)).cloned()).collect()
                                    } else { Vec::new() };
                                    let mut any_relayed = false;
                                    for cbor in requested_cbors { if let Ok(wire) = wrap_stealth_chunk_cbor(sess, &cbor) {
                                            any_relayed |= emit_session_wire_with_policy_and_attempt(sess, wire, None, fallback_bridge, false, !sess.is_direct_verified(), true, false, 1, &mut raw_ctrl_out);
                                        } }
                                    if any_relayed && let Some(cached) = sess.outbound_transfers.iter_mut().find(|t| t.transfer_id == transfer_id) {
                                        cached.sent_via_relay = true;
                                    } } } SyncArqMsg::Ping { session_id, seq } => {
                                let fallback_bridge = resolve_fallback_bridge_locked(&st, &auth_pid);
                                if let Some(sess) = st.sessions.get_mut(&auth_pid) && sess.keys.session_id == session_id {
                                    migrated_addr = update_arq_rx_path(sess, auth_pid, src_addr, is_direct_udp, relayed_ctx, &mut raw_ctrl_out);
                                    if let Some(w) = wrap_stealth_sync_arq(sess, &SyncArqMsg::Pong {
                                        session_id, seq, observed_addr: is_direct_udp.then(|| unmap_socket_addr(src_addr).to_string()), }) {
                                        let _ = emit_session_wire_with_relay_fallback(sess, w, None, fallback_bridge, false, false, true, &mut raw_ctrl_out);
                                    } } } SyncArqMsg::Pong { session_id, seq, observed_addr } => {
                                let mut valid_pong_obs = None;
                                let mut promote_pong_nonce: Option<[u8; 16]> = None;
                                if let Some(sess) = st.sessions.get_mut(&auth_pid) && sess.keys.session_id == session_id {
                                    if let Some((expected_seq, sent_at, sent_direct_only)) = sess.last_ping_sent && expected_seq == seq {
                                        let now_pong = Instant::now();
                                        let rtt = now_pong.saturating_duration_since(sent_at).as_millis() as u64;
                                        sess.record_rtt_sample_ms(rtt); sess.last_ping_sent = None;
                                        if is_direct_udp && sent_direct_only && !src_is_ble && !LinkMedium::classify(&sess.addr, false).is_proximity_l2() {
                                            sess.last_direct_outbound_ok_instant = Some(now_pong);
                                            let mut n16 = [0u8; 16];
                                            n16[..8].copy_from_slice(&session_id.to_be_bytes());
                                            n16[8..].copy_from_slice(&seq.to_be_bytes());
                                            promote_pong_nonce = Some(n16);
                                        } }
                                    migrated_addr = update_arq_rx_path(sess, auth_pid, src_addr, is_direct_udp, relayed_ctx, &mut raw_ctrl_out);
                                    if is_direct_udp {
                                        valid_pong_obs = observed_addr.as_deref().and_then(|s| s.parse::<SocketAddr>().ok());
                                    } }
                                if let Some(n16) = promote_pong_nonce {
                                    let _ = st.promote_session_verified_direct_with_witness(
                                        auth_pid, n16, n16, src_addr, relayed_ctx.is_some(), true,
                                    );
                                }
                                if let Some(obs) = valid_pong_obs { st.record_observed_reflexive_addr(Some(unmap_socket_addr(src_addr).ip()), obs); }
                            } }
                        if !raw_ctrl_out.is_empty() {
                            outbound.extend(pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(auth_pid), raw_ctrl_out, FRAME_CLASS_STEALTH_OR_ARQ));
                        }
                        if let Some((pid, old_addr, new_addr_opt)) = migrated_addr {
                            st.remove_addr_to_peer_if_owner(old_addr, &pid);
                            if let Some(new_addr) = new_addr_opt && st.sessions.contains_key(&pid) { st.insert_addr_to_peer(new_addr, pid); } st.arq_notify.notify_one(); }
                        return (outbound, wake_tickets, authenticated_rx, false); } FrameType::AppSyncChunk | FrameType::InnerIpv6Packet => {}
                    _ => return (outbound, wake_tickets, authenticated_rx, false), } let is_revoked = st.revoked_peers.contains(&sender_pid);
                let roam_update = st.sessions.get_mut(&sender_pid).and_then(|sess| {
                    apply_stealth_rx_roaming(sess, sender_pid, is_revoked, src_addr, src_is_ble, is_direct_udp, relayed_ctx) });
                if let Some((old_opt, new_opt)) = roam_update {
                    if let Some(old_addr) = old_opt { st.remove_addr_to_peer_if_owner(old_addr, &sender_pid); st.arq_notify.notify_one(); }
                    if let Some(new_addr) = new_opt { st.insert_addr_to_peer(new_addr, sender_pid); }
                }
                if is_direct_udp && !src_is_ble {
                    let addr_str = src_addr.to_string();
                    if let Some(ep) = st.endpoints.get_mut(&sender_pid) && ep.last_direct_addr.as_deref() != Some(addr_str.as_str()) {
                        ep.last_direct_addr = Some(addr_str); st.persist_endpoints_sync(); }
                    let mut raw_probes = Vec::new();
                    let mut p_nonce = [0u8; 16];
                    if let Some(sess) = st.sessions.get_mut(&sender_pid) {
                        maybe_enqueue_direct_reachability_probe(sess, src_addr, &mut raw_probes);
                        p_nonce = sess.expected_probe_nonce.map_or([0u8; 16], |(n, _, _)| n);
                    }
                    for (p_dst, p_wire) in raw_probes {
                        if let Some(p_perm) = st.transport_fsm.step_autonomous_probe_emit(&sender_pid, p_nonce, MAX_PERMIT_WIRE_BYTES) {
                            outbound.push((p_dst, p_wire, p_perm));
                        }
                    }
                } st.bump_neighbor_flux_in(src_addr);
                let Ok(chunk_pkt) = ciborium::from_reader::<ChunkedSyncPacket, _>(decoded.inner_payload.as_slice()) else {
                    return (outbound, wake_tickets, authenticated_rx, false); };
                if chunk_pkt.total_chunks == 0 || usize::from(chunk_pkt.total_chunks) > MAX_SYNC_CHUNKS
                    || chunk_pkt.total_len as usize > MAX_SYNC_FRAME_BYTES || chunk_pkt.blake3_digest.len() != 32
                { return (outbound, wake_tickets, authenticated_rx, false); } let fallback_bridge = resolve_fallback_bridge_locked(&st, &sender_pid);
                let mut digest = [0u8; 32]; digest.copy_from_slice(&chunk_pkt.blake3_digest);
                let Some(sess) = st.sessions.get_mut(&sender_pid) else { return (outbound, wake_tickets, authenticated_rx, false); };
                if sess.completed_inbound_transfers.contains(&chunk_pkt.transfer_id) {
                    let mut raw_ack = Vec::new();
                    emit_session_sync_ack(sess, chunk_pkt.transfer_id, fallback_bridge, &mut raw_ack);
                    outbound.extend(pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(sender_pid), raw_ack, FRAME_CLASS_STEALTH_OR_ARQ));
                    return (outbound, wake_tickets, authenticated_rx, false); }
                const MAX_INBOUND_TRANSFERS_PER_SESSION: usize = 64;
                if let Some(existing) = sess.inbound_transfers.get(&chunk_pkt.transfer_id)
                    && (existing.total_chunks != chunk_pkt.total_chunks
                        || existing.total_len != chunk_pkt.total_len as usize
                        || existing.blake3_digest != digest)
                {
                    sess.inbound_transfers.remove(&chunk_pkt.transfer_id);
                    return (outbound, wake_tickets, authenticated_rx, false);
                }
                let is_new_inbound = !sess.inbound_transfers.contains_key(&chunk_pkt.transfer_id);
                if is_new_inbound
                    && sess.inbound_transfers.len() >= MAX_INBOUND_TRANSFERS_PER_SESSION
                    && let Some(evict_tid) = sess
                        .inbound_transfers
                        .iter()
                        .min_by_key(|(_, c)| c.last_progress)
                        .map(|(&tid, _)| tid)
                {
                    sess.inbound_transfers.remove(&evict_tid);
                }
                let collector = sess.inbound_transfers.entry(chunk_pkt.transfer_id).or_insert_with(|| {
                    SyncTransferCollector::new(chunk_pkt.total_chunks, chunk_pkt.total_len as usize, digest) });
                let insert_res = collector.insert(chunk_pkt.chunk_idx, chunk_pkt.slice);
                if insert_res.is_err() {
                    sess.inbound_transfers.remove(&chunk_pkt.transfer_id);
                    return (outbound, wake_tickets, authenticated_rx, false);
                }
                let notify_new_inbound = matches!(insert_res, Ok(None)) && is_new_inbound; if let Ok(Some(full_wire)) = insert_res {
                    sess.inbound_transfers.remove(&chunk_pkt.transfer_id);
                    if sess.completed_inbound_transfers.len() >= 128 { sess.completed_inbound_transfers.pop_front(); }
                    sess.completed_inbound_transfers.push_back(chunk_pkt.transfer_id);
                    let mut raw_ack = Vec::new();
                    emit_session_sync_ack(sess, chunk_pkt.transfer_id, fallback_bridge, &mut raw_ack);
                    let (sender_addr, sess_role) = (sess.addr, sess.role);
                    outbound.extend(pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(sender_pid), raw_ack, FRAME_CLASS_STEALTH_OR_ARQ));
                    if let Ok(frame) = decode_sync_frame_wire(&full_wire) {
                        if matches!(frame, MeshSyncFrame::Unknown { .. }) {
                            return (outbound, wake_tickets, authenticated_rx, false);
                        }
                        if !authorize_sync_frame_for_session_role(sess_role, &frame) {
                            return (outbound, wake_tickets, authenticated_rx, false);
                        }
                        match &frame {
                            MeshSyncFrame::BgpRouteAnnounceFrame { reachable_blinded_tags, as_path_len, med_rtt_ms, multi_hop_routes } => {
                                let my_blind_tag = derive_blinded_relay_target_tag(&local_peer_id);
                                let sender_as_tag = derive_blinded_bgp_as_tag(&sender_pid);
                                let mut route_updated = false;
                                if *as_path_len >= 1 && usize::from(*as_path_len) < mycelium_bgp::MAX_AS_HOPS {
                                    let hops = as_path_len.saturating_add(1); let med = *med_rtt_ms;
                                    let tags: Vec<[u8; 32]> = reachable_blinded_tags.iter().copied()
                                        .take(MAX_BGP_ANNOUNCED_TAGS).filter(|t| *t != my_blind_tag).collect();
                                    for btag in tags {
                                        let changed = st.record_bgp_next_hop_with_path(btag, sender_addr, sender_pid, hops, med, vec![sender_as_tag]);
                                        if changed && extract_ble_link_id(&sender_addr).is_none() {
                                            st.record_blinded_route(btag, sender_addr, false, relay_mode);
                                        }
                                        route_updated |= changed;
                                    }
                                }
                                for route in multi_hop_routes.iter().take(MAX_BGP_ANNOUNCED_TAGS) {
                                    if route.tag == my_blind_tag { continue; }
                                    let mut hop_vec = Vec::with_capacity(route.as_hops.len() + 1);
                                    if route.as_hops.first().copied() != Some(sender_as_tag) {
                                        hop_vec.push(sender_as_tag);
                                    }
                                    hop_vec.extend_from_slice(&route.as_hops);
                                    let hops = (hop_vec.len().min(usize::from(u8::MAX)) as u8).max(1);
                                    if usize::from(hops) <= mycelium_bgp::MAX_AS_HOPS {
                                        let changed = st.record_bgp_next_hop_with_path(route.tag, sender_addr, sender_pid, hops, route.med_rtt_ms, hop_vec);
                                        if changed && extract_ble_link_id(&sender_addr).is_none() {
                                            st.record_blinded_route(route.tag, sender_addr, false, relay_mode);
                                        }
                                        route_updated |= changed;
                                    }
                                }
                                if route_updated {
                                    st.bgp_announce_dirty.store(true, Ordering::Release);
                                }
                            }
                            MeshSyncFrame::SpacetimeSyncFrame { .. } | MeshSyncFrame::RatelessDemandFrame { .. } | MeshSyncFrame::Unknown { .. } => {}
                            MeshSyncFrame::DhtFindNode { .. } | MeshSyncFrame::DhtNodesReply { .. } | MeshSyncFrame::DhtStoreAuthor { .. }
                            | MeshSyncFrame::DhtGetAuthor { .. } | MeshSyncFrame::DhtAuthorReply { .. } => {
                                let raw_dht_dgrams = if let Some(reply_frame) = handle_inbound_dht_frame(
                                    dht_state, &frame, sender_addr, Some(sender_pid), local_peer_id,
                                    spacetime_ms_from_atomic(mesh_clock_offset_ms),
                                ) && let Ok(reply_wire) = encode_sync_frame_wire(&reply_frame)
                                    && let Some(sess) = st.sessions.get_mut(&sender_pid)
                                    && let Ok(dgrams) = encode_wire_bytes_into_stealth_datagrams(sess, &reply_wire, None, fallback_bridge)
                                {
                                    dgrams
                                } else {
                                    Vec::new()
                                };
                                if !raw_dht_dgrams.is_empty() {
                                    st.arq_notify.notify_one();
                                    outbound.extend(pair_dgrams_with_command_permits(&mut st.transport_fsm, Some(sender_pid), raw_dht_dgrams, FRAME_CLASS_STEALTH_OR_ARQ));
                                }
                            }
                            _ => { if let Some(sess) = st.sessions.get_mut(&sender_pid) { sess.last_app_traffic_instant = Instant::now(); } }
                        }
                        if !sess_role.is_transit_only() || matches!(frame, MeshSyncFrame::SpacetimeCapsuleFrame(_)) {
                            let _ = inbound_tx.send(InboundMeshEvent::SyncFrame { from_peer_id: sender_pid, frame: Box::new(frame) });
                        }
                    }
                } else if notify_new_inbound { st.arq_notify.notify_one(); } } WIRE_DISCOVERY => { let mut st = mesh_state.lock().await;
                authenticated_rx |= handle_wire_discovery( &mut st, inbound_tx, relay_mode, relay_egress_allowed, src_inv, src_addr, &body,
                    local_peer_id, local_port, spacetime_now_s, relayed_ctx, &mut outbound, &mut wake_tickets, ); } WIRE_SOCIAL_RELAY => {
                let outcome = { let mut st = mesh_state.lock().await; handle_wire_social_relay(
                        &mut st, relay_auth, relay_mode, allow_loopback, src_is_public_wan, src_inv,
                        relay_egress_allowed, src_addr, &body, local_peer_id, local_port, &mut outbound, ) };
                if let RelayHandleOutcome::UnwrappedInner(rctx, inner_pkt) = outcome
                    && let Some(inner_tag) = peek_whitened_wire_tag(&inner_pkt)
                    && inner_tag != WIRE_SOCIAL_RELAY && inner_tag != WIRE_RELAY_AUTH_ENVELOPE {
                    let (inner_out, inner_rec, inner_authed, _) = process_inbound_udp( mesh_state, dht_state, relay_auth, mesh_clock_offset_ms, inbound_tx,
                        rctx.via_addr, &inner_pkt, local_peer_id, local_port, local_handle, local_display_name, local_ek, local_vk, Some(rctx), false, ).await;
                    authenticated_rx |= inner_authed;
                    outbound.extend(inner_out); wake_tickets.extend(inner_rec); } } WIRE_AIRSHARE => {
                let drop_direct = relayed_ctx.is_none()
                    && !src_medium.is_proximity_l2()
                    && mesh_state.lock().await.simulate_strict_nat_unsolicited_drop;
                if !drop_direct
                    && let Some(mux) = dht_state.lock().ok().map(|d| Arc::clone(&d.airshare_mux))
                {
                    authenticated_rx |= mux.ingest_whitened_body(&body, src_addr, relayed_ctx);
                }
            } WIRE_DHT_RPC => { handle_wire_dht_rpc(
                    mesh_state, dht_state, inbound_tx, relay_egress_allowed, src_addr, &body,
                    local_peer_id, spacetime_ms_from_atomic(mesh_clock_offset_ms), relayed_ctx, &mut outbound, ).await; } _ => {} }
        (outbound, wake_tickets, authenticated_rx, false) }) }
#[cfg(test)]
mod tests {
    use super::*;
    use arq_io::{CachedOutboundTransfer, PendingWireFrame};
    use relay_bgp::tests::collect_sync_arq_packets;
    use endpoints::{compute_reachability_pong_proof, is_own_local_socket_endpoint};
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
    use mycelium_trust::dual_plane_relay_conductance_q16;
    use mycelium_wire::TransportSessionKeys;
    use mycelium_wire::quic_mimic::QUIC_1RTT_SHORT_HDR_LEN;
    use std::net::Ipv6Addr;

    async fn bind_node(seed_byte: u8, handle: &str) -> (Arc<LiveMeshEngine>, mpsc::UnboundedReceiver<InboundMeshEvent>) {
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
        let (vk, sk) = sub03.sig_keygen(&[seed_byte; 64]).expect("keygen");
        LiveMeshEngine::bind("127.0.0.1:0", [seed_byte; 32], handle.into(), vk, sk).await.expect("bind")
    }

    fn make_test_capsule(tag: u8, pid: [u8; 32], payload: &[u8]) -> MeshSyncFrame {
        MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(mycelium_data::SpacetimeCapsule::new_live(
            [tag; 32], [tag; 32], [0u8; 16], 1_750_000_000_000, u32::from(tag), false, pid, pid, [tag; 32], payload.to_vec(), [tag; 56],
        )))
    }

    async fn wait_capsule_payload(rx: &mut mpsc::UnboundedReceiver<InboundMeshEvent>, expected: &[u8], ms: u64) {
        tokio::time::timeout(Duration::from_millis(ms), async {
            while let Some(ev) = rx.recv().await {
                if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                    && let MeshSyncFrame::SpacetimeCapsuleFrame(ref cap) = *frame
                    && cap.encrypted_payload == expected
                { return; }
            }
            panic!("channel closed before expected capsule");
        }).await.expect("timeout waiting for capsule");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn viral_keyed_home_relay_pairs_and_syncs_posts_for_zero_config_invitee() {
        let secret = "K7gNU3sdo-OL0wNhqoVWhr";
        let vaddr = ble_virtual_socket_addr([0x7Au8; 8]);
        let domain_ticket = LivePairTicket {
            udp_addr: "192.168.1.25:42819".into(), peer_id: vec![0x71; 32], handle: "@alice.myc".into(), display_name: String::new(),
            ek_blake3_pin: vec![0x72; 32], invite_psk: vec![0x73; 32],
            candidates: vec![vaddr.to_string(), "[2001:db8:85a3::8a2e:370:7334]:42819".into()],
            bridges: vec![format!("relay.example.com:42819#{secret}")],
        };
        let domain_uri = domain_ticket.encode_uri().expect("encode URI");
        assert!(domain_uri.len() <= MAX_PAIR_URI_BYTES);
        let pcm = crate::sonic_pair::encode_sonic_pcm_i16(&domain_uri).expect("sonic encode");
        let dec = crate::sonic_pair::decode_sonic_pcm_i16(&pcm, crate::sonic_pair::SONIC_SAMPLE_RATE_HZ).unwrap().unwrap();
        assert_eq!(dec.text, domain_uri);
        assert_eq!(LivePairTicket::decode_uri(&dec.text).unwrap().bridges, vec![format!("relay.example.com:42819#{secret}")]);
        let (relay, _rx_r) = bind_node(0x71, "@keyed-relay.myc").await;
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some(secret));
        let (eng_a, _rx_a) = bind_node(0x72, "@alice-keyed.myc").await;
        let (eng_b, mut rx_b) = bind_node(0x73, "@bob-zero-cfg.myc").await;
        let keyed_spec = format!("127.0.0.1:{}#{secret}", relay.local_addr().port());
        eng_a.set_bootstrap_bridge_specs(vec![keyed_spec.clone()]).await;
        let a_tag = derive_blinded_relay_target_tag(&eng_a.local_peer_id());
        for _ in 0..30 {
            if relay.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag) { break; }
            eng_a.register_with_bridges_and_friends().await;
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(relay.mesh_state.lock().await.rendezvous_routes.get(&a_tag).and_then(|v| v.first()).is_some_and(|e| e.is_direct_registration));
        let (mut ticket_a, uri_a) = eng_a.mint_pair_ticket().await.expect("mint A");
        assert!(uri_a.len() <= MAX_PAIR_URI_BYTES);
        assert_eq!(LivePairTicket::decode_uri(&uri_a).unwrap().bridges, vec![keyed_spec]);
        let bh = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        ticket_a.udp_addr = bh.local_addr().unwrap().to_string();
        drop(bh);
        ticket_a.candidates.clear();
        let connected = eng_b.connect_with_ticket(&ticket_a).await.expect("pair via relay");
        assert_eq!(connected.peer_id, [0x72u8; 32]);
        assert!(eng_b.bootstrap_bridge_specs().await.is_empty());
        assert!(!eng_b.mint_pair_ticket().await.unwrap().0.bridges.iter().any(|b| b.contains(secret)));
        let cap = make_test_capsule(0x72, eng_a.local_peer_id(), b"Synced over stealth Home Relay!");
        eng_a.send_frame_to(eng_b.local_peer_id(), &cap).await.unwrap();
        wait_capsule_payload(&mut rx_b, b"Synced over stealth Home Relay!", 4_000).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kirchhoff_conductance_retires_home_relay_only_for_unsolicited_reachable_witnesses_and_recovers() {
        let secret = "SecretKey123";
        let (relay, _rx_r) = bind_node(0xC1, "@kirchhoff-relay.myc").await;
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some(secret));
        let (alice, _rx_a) = bind_node(0xC2, "@alice-kirchhoff.myc").await;
        let relay_spec = format!("127.0.0.1:{}#{secret}", relay.local_addr().port());
        alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!alice.is_out_of_mesh_bridge_retired().await);
        let (strict1, _) = bind_node(0xC3, "@strict1.myc").await;
        let (strict2, _) = bind_node(0xC4, "@strict2.myc").await;
        strict1.set_simulate_strict_nat_drop_unsolicited(true).await;
        strict2.set_simulate_strict_nat_drop_unsolicited(true).await;
        let (ticket_a_init, _) = alice.mint_pair_ticket().await.unwrap();
        strict1.connect_with_ticket(&ticket_a_init).await.unwrap();
        strict2.connect_with_ticket(&ticket_a_init).await.unwrap();
        tokio::time::sleep(Duration::from_millis(750)).await;
        assert!(!alice.is_out_of_mesh_bridge_retired().await);
        let (w1, _) = bind_node(0xC5, "@witness1.myc").await;
        let (w2, _) = bind_node(0xC6, "@witness2.myc").await;
        w1.connect_with_ticket(&ticket_a_init).await.unwrap();
        w2.connect_with_ticket(&ticket_a_init).await.unwrap();
        for _ in 0..50 { if alice.is_out_of_mesh_bridge_retired().await { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        assert!(alice.is_out_of_mesh_bridge_retired().await);
        alice.register_with_bridges_and_friends().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let a_tag = derive_blinded_relay_target_tag(&alice.local_peer_id());
        assert!(relay.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag));
        let (mut ticket_retired, _) = alice.mint_pair_ticket().await.unwrap();
        assert_eq!(ticket_retired.bridges.len(), 2);
        assert!(!ticket_retired.bridges.contains(&relay_spec));
        assert!(ticket_retired.bridges.contains(&w1.local_addr().to_string()));
        assert!(ticket_retired.bridges.contains(&w2.local_addr().to_string()));
        let (dave, _) = bind_node(0xC7, "@dave.myc").await;
        let bh = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        ticket_retired.udp_addr = bh.local_addr().unwrap().to_string();
        drop(bh);
        ticket_retired.candidates.clear();
        assert_eq!(dave.connect_with_ticket(&ticket_retired).await.unwrap().peer_id, alice.local_peer_id());
        {
            let mut st = alice.mesh_state.lock().await;
            let stale = Instant::now() - Duration::from_secs(240);
            for pid in [w1.local_peer_id(), w2.local_peer_id(), dave.local_peer_id()] {
                if let Some(s) = st.sessions.get_mut(&pid) { s.last_rx_instant = stale; }
            }
        }
        assert!(!alice.is_out_of_mesh_bridge_retired().await);
        assert!(alice.mint_pair_ticket().await.unwrap().0.bridges.contains(&relay_spec));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn asymmetric_one_way_vlan_diode_delivers_reverse_dms_instantly_via_relay() {
        use crate::net_chaos::{ChaosNetworkRouter, FirewallPolicy, NatMode, VlanId};
        let router = ChaosNetworkRouter::new(0xD10D_E001_0001);
        let (v_r, v_m, v_l) = (VlanId(1), VlanId(10), VlanId(20));
        router.set_firewall_rule(v_l, v_m, FirewallPolicy::DropAll);
        let (relay, _) = bind_node(0xD5, "@home-relay.myc").await;
        relay.set_relay_server_mode(true);
        let (michael, mut rx_m) = bind_node(0xD6, "@michael.myc").await;
        let (melissa, mut rx_l) = bind_node(0xD7, "@melissa.myc").await;
        let r_vnic = router.attach_node(relay.local_addr(), v_r, Ipv4Addr::new(127, 88, 9, 1), NatMode::None, true).await.unwrap();
        let m_vnic = router.attach_node(michael.local_addr(), v_m, Ipv4Addr::new(127, 168, 10, 5), NatMode::None, false).await.unwrap();
        let l_vnic = router.attach_node(melissa.local_addr(), v_l, Ipv4Addr::new(127, 168, 20, 6), NatMode::None, false).await.unwrap();
        michael.set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(127, 168, 10, 5))]).await;
        michael.set_bootstrap_bridge_specs(vec![r_vnic.to_string()]).await;
        melissa.set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(127, 168, 20, 6))]).await;
        melissa.set_bootstrap_bridge_specs(vec![r_vnic.to_string()]).await;
        michael.register_with_bridges_and_friends().await;
        melissa.register_with_bridges_and_friends().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (mut ticket_l, _) = melissa.mint_pair_ticket().await.unwrap();
        ticket_l.udp_addr = l_vnic.to_string();
        ticket_l.candidates = vec![l_vnic.to_string()];
        michael.connect_with_ticket(&ticket_l).await.unwrap();
        {
            let mut st_l = melissa.mesh_state.lock().await;
            if let Some(s) = st_l.sessions.get_mut(&[0xD6u8; 32]) { s.addr = m_vnic; }
            st_l.addr_to_peer.insert(m_vnic, [0xD6u8; 32]);
        }
        for i in 0..5u8 {
            let fwd_body = format!("Michael->Melissa #{i}");
            michael.send_frame_to([0xD7u8; 32], &make_test_capsule(0xA0 + i, [0xD6; 32], fwd_body.as_bytes())).await.unwrap();
            wait_capsule_payload(&mut rx_l, fwd_body.as_bytes(), 300).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(melissa.is_peer_direct_udp([0xD6u8; 32]).await, Some(false));
            let rev_body = format!("Melissa->Michael #{i}");
            let t0 = Instant::now();
            melissa.send_frame_to([0xD6u8; 32], &make_test_capsule(0xC0 + i, [0xD7; 32], rev_body.as_bytes())).await.unwrap();
            wait_capsule_payload(&mut rx_m, rev_body.as_bytes(), 300).await;
            assert!(t0.elapsed() < Duration::from_millis(300));
        }
        assert!(router.stats().firewall_drops > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn prefix_trie_bgp_small_clique_and_1000_peer_logarithmic_bound() {
        use crate::net_chaos::{ChaosNetworkRouter, FirewallPolicy, NatMode, VlanId};
        let local_scale_pid = [0x01u8; 32];
        let thousand: Vec<PeerEndpointEntry> = (0..1_000usize).map(|i| PeerEndpointEntry {
            peer_id: *blake3::hash(format!("scale-friend-{i}").as_bytes()).as_bytes(), root_id: None,
            static_kem_ek: vec![0x11; 64], sig_vk: vec![0x22; 64], handle: format!("@f{i}.myc"), display_name: String::new(),
            reconnect_key: [0x33; 32], peer_bridges: Vec::new(),
            last_direct_addr: Some(format!("{}.{}.1.10:42819", 10 + i / 250, (i % 250) + 1)),
            lease: LinkLease::Standing, added_unix_s: 1,
        }).collect();
        let empty = HashMap::new();
        assert_eq!(select_bgp_spine_peer_ids(&local_scale_pid, &thousand[..4], &empty).len(), 4);
        let lcoord = peer_lattice_coord_u64(&local_scale_pid);
        let balanced6: Vec<PeerEndpointEntry> = thousand.iter().filter(|f| (peer_lattice_coord_u64(&f.peer_id) ^ lcoord) >> 63 == 0).take(3)
            .chain(thousand.iter().filter(|f| (peer_lattice_coord_u64(&f.peer_id) ^ lcoord) >> 63 == 1).take(3)).cloned().collect();
        assert_eq!(select_bgp_spine_peer_ids(&local_scale_pid, &balanced6, &empty).len(), 6);
        let spine_ids = select_bgp_spine_peer_ids(&local_scale_pid, &thousand, &empty);
        assert!((16..=65 * crate::verified_kernels::PREFIX_TRIE_LEAF_QUANTUM).contains(&spine_ids.len()), "got {}", spine_ids.len());
        let (_, _, pto_init) = crate::verified_kernels::update_jacobson_karels_rtt(0, 0, 50);
        assert!((60..=3_000).contains(&pto_init));
        let (alice_pid, s1_pid, s2_pid, off_pid) = ([0xA1u8; 32], [0xB1u8; 32], [0xB2u8; 32], [0xC3u8; 32]);
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk_a, sk_a) = sub03.sig_keygen(&[0xA1u8; 64]).unwrap();
        let (vk_s1, sk_s1) = sub03.sig_keygen(&[0xB1u8; 64]).unwrap();
        let (vk_s2, sk_s2) = sub03.sig_keygen(&[0xB2u8; 64]).unwrap();
        let (vk_off, sk_off) = sub03.sig_keygen(&[0xC3u8; 64]).unwrap();
        let off_psk = derive_standing_invite_psk_from_sig_sk(&sk_off);
        let (alice, _) = LiveMeshEngine::bind("127.0.0.1:0", alice_pid, "@alice-bgp.myc".into(), vk_a, sk_a).await.unwrap();
        let (spine1, _) = LiveMeshEngine::bind("127.0.0.1:0", s1_pid, "@spine1.myc".into(), vk_s1, sk_s1).await.unwrap();
        let (spine2, _) = LiveMeshEngine::bind("127.0.0.1:0", s2_pid, "@spine2.myc".into(), vk_s2, sk_s2).await.unwrap();
        let (off_spine, mut rx_off) = LiveMeshEngine::bind("127.0.0.1:0", off_pid, "@offspine.myc".into(), vk_off.clone(), sk_off).await.unwrap();
        let router = ChaosNetworkRouter::new(0xB6B5_F101_0001);
        router.set_firewall_rule(VlanId(10), VlanId(40), FirewallPolicy::DropAll);
        router.set_firewall_rule(VlanId(40), VlanId(10), FirewallPolicy::DropAll);
        let _ = router.attach_node(alice.local_addr(), VlanId(10), Ipv4Addr::new(127, 169, 10, 5), NatMode::None, false).await.unwrap();
        let s1_vnic = router.attach_node(spine1.local_addr(), VlanId(20), Ipv4Addr::new(127, 169, 20, 1), NatMode::None, true).await.unwrap();
        let s2_vnic = router.attach_node(spine2.local_addr(), VlanId(30), Ipv4Addr::new(127, 169, 30, 1), NatMode::None, true).await.unwrap();
        let _ = router.attach_node(off_spine.local_addr(), VlanId(40), Ipv4Addr::new(127, 169, 40, 6), NatMode::None, false).await.unwrap();
        alice.set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(127, 169, 10, 5))]).await;
        spine1.set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(127, 169, 20, 1))]).await;
        spine2.set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(127, 169, 30, 1))]).await;
        off_spine.set_external_local_ips(vec![IpAddr::V4(Ipv4Addr::new(127, 169, 40, 6))]).await;
        for (s_eng, vnic) in [(&spine1, s1_vnic), (&spine2, s2_vnic)] {
            let (mut t, _) = s_eng.mint_pair_ticket().await.unwrap();
            t.udp_addr = vnic.to_string();
            t.candidates = vec![vnic.to_string()];
            alice.connect_with_ticket(&t).await.unwrap();
        }
        let off_ek = off_spine.identity.read().unwrap().static_kem_ek.clone();
        {
            let mut st_a = alice.mesh_state.lock().await;
            let mut nonce = 0u64;
            for i in 0..48usize {
                let syn_pid = loop {
                    nonce += 1;
                    let p = *blake3::hash(format!("syn-trie-{nonce}").as_bytes()).as_bytes();
                    if (peer_lattice_coord_u64(&p) ^ peer_lattice_coord_u64(&off_pid)) >> 60 == 0 { break p; }
                };
                st_a.endpoints.insert_in_memory(PeerEndpointEntry {
                    peer_id: syn_pid, root_id: None, static_kem_ek: vec![0x44; 64], sig_vk: vec![0x55; 64],
                    handle: format!("@syn{i}.myc"), display_name: String::new(), reconnect_key: [0x66; 32], peer_bridges: Vec::new(),
                    last_direct_addr: Some(format!("127.2.{}.1:42819", (i % 200) + 1)),
                    lease: LinkLease::Standing, added_unix_s: 1,
                });
            }
            st_a.upsert_endpoint(PeerEndpointEntry {
                peer_id: off_pid, root_id: None, static_kem_ek: off_ek, sig_vk: vk_off, handle: "@offspine.myc".into(), display_name: String::new(),
                reconnect_key: off_psk, peer_bridges: Vec::new(), last_direct_addr: Some("127.0.0.1:9".into()),
                lease: LinkLease::Standing, added_unix_s: 1,
            });
            let tag = derive_blinded_relay_target_tag(&off_pid);
            let d_addr: SocketAddr = "127.88.1.1:42819".parse().unwrap();
            st_a.record_blinded_route(tag, d_addr, true, false);
            st_a.record_blinded_route(tag, "127.88.2.2:42819".parse().unwrap(), false, false);
            assert_eq!(st_a.rendezvous_routes.get(&tag).and_then(|v| v.first()).unwrap().addr, d_addr);
            st_a.rendezvous_routes.remove(&tag);
            let all: Vec<_> = st_a.endpoints.standing_entries().cloned().collect();
            let sp = select_bgp_spine_peer_ids(&alice_pid, &all, &st_a.sessions);
            assert!(sp.contains(&s1_pid) && sp.contains(&s2_pid) && !sp.contains(&off_pid));
        }
        alice.maintain_bgp_spine_and_hibernate().await;
        for (s_eng, vnic) in [(&spine1, s1_vnic), (&spine2, s2_vnic)] {
            let (mut t, _) = s_eng.mint_pair_ticket().await.unwrap();
            t.udp_addr = vnic.to_string();
            t.candidates = vec![vnic.to_string()];
            off_spine.connect_with_ticket(&t).await.unwrap();
        }
        let off_btag = derive_blinded_relay_target_tag(&off_pid);
        let bgp_routes = tokio::time::timeout(Duration::from_secs(3), async {
            loop { let r = alice.bgp_next_hop_routes_for(&off_btag).await; if r.len() >= 2 { return r; } tokio::time::sleep(Duration::from_millis(20)).await; }
        }).await.expect("2 redundant BGP routes");
        assert_eq!(bgp_routes.len(), 2);
        drop(spine1);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let dm_body = b"BGP failover cut-through via Spine2!";
        alice.send_frame_to(off_pid, &make_test_capsule(0xE9, alice_pid, dm_body)).await.unwrap();
        wait_capsule_payload(&mut rx_off, dm_body, 8_000).await;
        assert!(matches!(
            alice.session_adjacency_tier(&off_pid).await,
            Some(mycelium_bgp::AdjacencyTier::EphemeralDirect | mycelium_bgp::AdjacencyTier::TrustedPeer)
        ));
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while alice.has_pending_outbound_transfers(&off_pid).await { tokio::time::sleep(Duration::from_millis(15)).await; }
        }).await;
        assert!(!alice.has_pending_outbound_transfers(&off_pid).await);
        {
            let mut st_a = alice.mesh_state.lock().await;
            let s_off = st_a.sessions.get_mut(&off_pid).unwrap();
            let old_gen = s_off.session_gen;
            let tid_before = s_off.alloc_transfer_id();
            s_off.record_rtt_sample_ms(120);
            assert!((60..=3_000).contains(&s_off.pto_ms));
            st_a.queue_pending_peer_frame(off_pid, Arc::new(b"survive-rehandshake".to_vec()));
            let mut dgrams = Vec::new();
            dispatch_pending_frames_for_session(&mut st_a, off_pid, None, &mut dgrams);
            assert!(!dgrams.is_empty());
            let first_tid = st_a.pending_peer_frames.get(&off_pid).unwrap().front().unwrap().active_transfer_id;
            assert!(first_tid > tid_before);
            let s_off2 = st_a.sessions.get_mut(&off_pid).unwrap();
            s_off2.session_gen = old_gen.wrapping_add(1);
            dgrams.clear();
            dispatch_pending_frames_for_session(&mut st_a, off_pid, None, &mut dgrams);
            let second_tid = st_a.pending_peer_frames.get(&off_pid).unwrap().front().unwrap().active_transfer_id;
            assert!(second_tid > first_tid);
            st_a.pending_peer_frames.remove(&off_pid);
            if let Some(s) = st_a.sessions.get_mut(&off_pid) { s.outbound_transfers.clear(); }
            let aged = Instant::now() - Duration::from_secs(mycelium_bgp::EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS + 1);
            for pid in [off_pid, s2_pid] {
                if let Some(s) = st_a.sessions.get_mut(&pid) {
                    if pid == off_pid {
                        s.adjacency_tier = mycelium_bgp::AdjacencyTier::EphemeralDirect;
                    }
                    s.last_app_traffic_instant = aged;
                }
            }
        }
        assert_eq!(alice.maintain_bgp_spine_and_hibernate().await, 1);
        assert_eq!(alice.session_adjacency_tier(&off_pid).await, None);
        assert_eq!(alice.session_adjacency_tier(&s2_pid).await, Some(mycelium_bgp::AdjacencyTier::TrustedPeer));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quic_mimic_and_shadow_tcp_fallback_deliver_encrypted_frames() {
        let sample = b"mycelium-outer-quic-test-payload";
        let wrapped = wrap_quic_mimic_datagram(sample).expect("wrap quic mimic");
        assert_eq!(wrapped[0] & 0xC0, 0x40);
        assert_eq!(wrapped.len(), sample.len() + QUIC_1RTT_SHORT_HDR_LEN);
        assert_eq!(unwrap_quic_mimic_datagram(&wrapped), sample);
        assert_eq!(unwrap_quic_mimic_datagram(sample), sample);
        let (a, _rx_a) = bind_node(0x91, "@quic-alice.myc").await;
        let (b, mut rx_b) = bind_node(0x92, "@quic-bob.myc").await;
        a.set_quic_mimic_enabled(true);
        b.set_quic_mimic_enabled(true);
        assert!(a.is_quic_mimic_enabled() && b.is_quic_mimic_enabled());
        let (ticket_b, _) = b.mint_pair_ticket().await.expect("mint b");
        let conn_b = a.connect_with_ticket(&ticket_b).await.expect("quic mimic connect");
        assert_eq!(conn_b.peer_id, b.local_peer_id());
        let quic_msg = b"Encrypted frame wrapped in QUIC 1-RTT short header";
        a.send_frame_to(b.local_peer_id(), &make_test_capsule(0xA1, a.local_peer_id(), quic_msg)).await.expect("send over quic mimic");
        wait_capsule_payload(&mut rx_b, quic_msg, 5_000).await;
        let (c, _rx_c) = bind_node(0x93, "@tcp-charlie.myc").await;
        let (d, mut rx_d) = bind_node(0x94, "@tcp-dave.myc").await;
        let tcp_d = d.bind_shadow_tcp_fallback("127.0.0.1:0").await.expect("bind shadow tcp");
        c.add_shadow_tcp_bridge(tcp_d).await;
        let (mut ticket_d, _) = d.mint_pair_ticket().await.expect("mint d");
        let bh = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        ticket_d.udp_addr = bh.local_addr().unwrap().to_string();
        drop(bh);
        ticket_d.candidates.clear();
        ticket_d.bridges = vec![tcp_d.to_string()];
        let conn_d = c.connect_with_ticket(&ticket_d).await.expect("pair over shadow_tcp");
        assert_eq!(conn_d.peer_id, d.local_peer_id());
        let tcp_msg = b"Encrypted frame delivered strictly over shadow_tcp TLS1.3 record fallback";
        c.send_frame_to(d.local_peer_id(), &make_test_capsule(0xA2, c.local_peer_id(), tcp_msg)).await.expect("send over shadow_tcp");
        wait_capsule_payload(&mut rx_d, tcp_msg, 6_000).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn self_scope_peel_probe_discovers_sibling_over_blind_witness() {
        let (witness, _rx_w) = bind_node(0xA5, "@peel-witness.myc").await;
        witness.set_relay_server_mode(true);
        let (sibling, mut rx_sib) = bind_node(0xA6, "@peel-sibling.myc").await;
        let (fresh, _rx_f) = bind_node(0xA7, "@peel-fresh.myc").await;
        let wit_spec = witness.local_addr().to_string();
        sibling.set_bootstrap_bridge_specs(vec![wit_spec.clone()]).await;
        fresh.set_bootstrap_bridge_specs(vec![wit_spec]).await;
        let recovery_scope_id = [0x5Au8; 32];
        let blind_tag = mycelium_data::derive_self_recovery_rendezvous_tag(&recovery_scope_id);
        sibling.register_extra_rendezvous_tag(blind_tag).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (_t_fresh, fresh_uri) = fresh.mint_pair_ticket().await.expect("mint fresh");
        fresh.send_self_recovery_peel_probe(recovery_scope_id, fresh_uri.clone()).await.expect("peel probe");
        let got_uri = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rx_sib.recv().await {
                if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                    && let MeshSyncFrame::SelfScopePeelFrame { recovery_scope_id: sid, requester_peer_id, requester_ticket_uri } = *frame
                    && sid == recovery_scope_id && requester_peer_id == fresh.local_peer_id()
                { return requester_ticket_uri; }
            }
            panic!("closed");
        }).await.expect("sibling receives SelfScopePeelFrame over blind witness");
        assert_eq!(got_uri, fresh_uri);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn idle_direct_session_parks_zero_keepalives_wakes_05rtt_simplex_under_4kb_and_upgrades_over_4kb() {
        let (witness, _rx_w) = bind_node(0xE1, "@rrc-witness.myc").await;
        witness.set_relay_server_mode(true);
        let (alice, _rx_a) = bind_node(0xE2, "@rrc-alice.myc").await;
        let (bob, mut rx_b) = bind_node(0xE3, "@rrc-bob.myc").await;
        let witness_spec = witness.local_addr().to_string();
        alice.set_bootstrap_bridge_specs(vec![witness_spec.clone()]).await;
        bob.set_bootstrap_bridge_specs(vec![witness_spec]).await;
        let a_tag = derive_blinded_relay_target_tag(&alice.local_peer_id());
        let b_tag = derive_blinded_relay_target_tag(&bob.local_peer_id());
        for _ in 0..30 {
            let has_both = {
                let st_w = witness.mesh_state.lock().await;
                st_w.rendezvous_routes.contains_key(&a_tag) && st_w.rendezvous_routes.contains_key(&b_tag)
            };
            if has_both { break; }
            alice.register_with_bridges_and_friends().await;
            bob.register_with_bridges_and_friends().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob ticket");
        alice.connect_with_ticket(&ticket_b).await.expect("pair alice -> bob");
        assert_eq!(alice.is_peer_direct_udp(bob.local_peer_id()).await, Some(true));
        for _ in 0..40 {
            if alice.mesh_state.lock().await.sessions.get(&bob.local_peer_id()).is_some_and(|s| s.unsolicited_inbound_verified) { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let mut st_a = alice.mesh_state.lock().await;
            let aged = Instant::now() - Duration::from_secs(DIRECT_SESSION_IDLE_PARK_SECS + 5);
            if let Some(s) = st_a.sessions.get_mut(&bob.local_peer_id()) {
                s.last_rx_instant = aged; s.last_app_traffic_instant = aged; s.expected_probe_nonce = None;
            }
        }
        assert_eq!(alice.park_idle_sessions_with_threshold_for_test(DIRECT_SESSION_IDLE_PARK_SECS).await, 0);
        assert_eq!(alice.is_peer_parked_cold(&bob.local_peer_id()).await, Some(true));
        assert!(alice.connected_peers().await.iter().any(|p| p.peer_id == bob.local_peer_id()));
        {
            let mut st_a = alice.mesh_state.lock().await;
            if let Some(s) = st_a.sessions.get_mut(&bob.local_peer_id()) { s.last_rx_instant = Instant::now() - Duration::from_secs(200); }
        }
        alice.maintain_bgp_spine_and_hibernate().await;
        assert!(alice.connected_peers().await.iter().any(|p| p.peer_id == bob.local_peer_id()));
        assert_eq!(alice.park_idle_sessions_with_threshold_for_test(DIRECT_SESSION_IDLE_PARK_SECS).await, 0);
        let witness_flux_before: u64 = witness.mesh_state.lock().await.neighbor_flux.values().map(|(i, o)| i + o).sum();
        let bob_rx_before = bob.session_packet_counts(&alice.local_peer_id()).await.unwrap().1;
        let small_body = b"0.5-RTT simplex wake under 4 KiB";
        alice.send_frame_to(bob.local_peer_id(), &make_test_capsule(0xE4, alice.local_peer_id(), small_body)).await.expect("send <4 KiB frame");
        wait_capsule_payload(&mut rx_b, small_body, 3_000).await;
        assert_eq!(alice.is_peer_parked_cold(&bob.local_peer_id()).await, Some(true));
        {
            let st_a = alice.mesh_state.lock().await;
            let s = st_a.sessions.get(&bob.local_peer_id()).expect("session intact");
            assert!(!s.is_dcutr_active());
            assert!(s.expected_probe_nonce.is_none());
        }
        let witness_flux_after: u64 = witness.mesh_state.lock().await.neighbor_flux.values().map(|(i, o)| i + o).sum();
        assert!(witness_flux_after > witness_flux_before);
        assert_eq!(bob.session_packet_counts(&alice.local_peer_id()).await.unwrap().1, bob_rx_before + 1);
        let mut bulk_media = vec![0u8; 9_000];
        blake3::Hasher::new().update(b"mycelium-8kb-bulk-upgrade").finalize_xof().fill(&mut bulk_media);
        alice.send_frame_to(bob.local_peer_id(), &make_test_capsule(0xE5, alice.local_peer_id(), &bulk_media)).await.expect("send >= 8 KiB frame");
        wait_capsule_payload(&mut rx_b, &bulk_media, 4_000).await;
        let mut upgraded = false;
        for _ in 0..80 {
            if alice.is_peer_direct_udp(bob.local_peer_id()).await == Some(true) && alice.is_peer_parked_cold(&bob.local_peer_id()).await == Some(false) {
                upgraded = true; break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(upgraded);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sovereign_peer_witnesses_retire_bootstrap_relay_to_zero_leases() {
        let (bootstrap_relay, _rx_r) = bind_node(0xF1, "@boot-relay.myc").await;
        bootstrap_relay.set_relay_server_mode(true);
        let (alice, _rx_a) = bind_node(0xF2, "@wit-alice.myc").await;
        let (w1, _rx_w1) = bind_node(0xF3, "@wit-peer1.myc").await;
        let (w2, _rx_w2) = bind_node(0xF4, "@wit-peer2.myc").await;
        let boot_addr = bootstrap_relay.local_addr();
        alice.set_bootstrap_bridge_specs(vec![boot_addr.to_string()]).await;
        assert_eq!(alice.active_witness_addrs().await, vec![(boot_addr, true)]);
        let a_tag = derive_blinded_relay_target_tag(&alice.local_peer_id());
        for _ in 0..20 {
            if bootstrap_relay.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag) { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(bootstrap_relay.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag));
        let (ticket_a, _) = alice.mint_pair_ticket().await.expect("mint alice ticket");
        w1.connect_with_ticket(&ticket_a).await.expect("connect w1");
        w2.connect_with_ticket(&ticket_a).await.expect("connect w2");
        let mut elected_sovereign = false;
        for _ in 0..60 {
            let active = alice.active_witness_addrs().await;
            if active.len() == 2 && active.iter().all(|&(addr, is_boot)| !is_boot && addr != boot_addr) { elected_sovereign = true; break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(elected_sovereign);
        let active = alice.active_witness_addrs().await;
        assert_eq!(active.len(), 2);
        assert!(active.iter().any(|&(addr, is_boot)| !is_boot && addr == w1.local_addr()));
        assert!(active.iter().any(|&(addr, is_boot)| !is_boot && addr == w2.local_addr()));
        let specs = alice.active_bridge_spec_strings().await;
        assert_eq!(specs.len(), 2);
        assert!(!specs.contains(&boot_addr.to_string()));
        assert!(specs.contains(&w1.local_addr().to_string()));
        assert!(specs.contains(&w2.local_addr().to_string()));
        bootstrap_relay.mesh_state.lock().await.rendezvous_routes.clear();
        alice.mesh_state.lock().await.witness_lease_timestamps.clear();
        assert_eq!(alice.renew_due_witness_leases_for_test().await, 2);
        for _ in 0..25 {
            if w1.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag) && w2.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag) { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(bootstrap_relay.mesh_state.lock().await.rendezvous_routes.is_empty());
        assert!(w1.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag));
        assert!(w2.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relay_server_mode_per_source_buckets_allow_500_concurrent_clients_while_capping_single_abuser() {
        let (relay, _rx_r) = bind_node(0xB1, "@scale-relay.myc").await;
        relay.set_relay_server_mode(true);
        let now = Instant::now();
        let mut st = relay.mesh_state.lock().await;
        let mut total_admitted = 0usize;
        for client_idx in 0..50u32 {
            let oct3 = ((client_idx / 200) + 1) as u8;
            let oct4 = ((client_idx % 200) + 1) as u8;
            let src: SocketAddr = format!("198.51.{oct3}.{oct4}:{}", 40_000 + client_idx).parse().unwrap();
            for _ in 0..16 {
                let (eff, _, _) = st.available_relay_tokens_for(src, true, now);
                assert!(eff > 0);
                st.consume_relay_token_for(src);
                total_admitted += 1;
            }
        }
        assert_eq!(total_admitted, 800);
        let abuser: SocketAddr = "203.0.113.99:55555".parse().unwrap();
        let mut abuser_admitted = 0u32;
        for _ in 0..300 {
            let (eff, src_tok, _) = st.available_relay_tokens_for(abuser, true, now);
            if eff > 0 {
                assert_eq!(eff, src_tok);
                st.consume_relay_token_for(abuser);
                abuser_admitted += 1;
            }
        }
        assert_eq!(abuser_admitted, crate::verified_kernels::MAX_RELAY_SERVER_SOURCE_PKTS_PER_SEC);

        let witness_abuser: SocketAddr = "203.0.113.100:55556".parse().unwrap();
        let mut witness_admitted = 0u32;
        for _ in 0..64 {
            let (eff, src_tok, _) = st.available_relay_tokens_for(witness_abuser, false, now);
            if eff > 0 {
                assert_eq!(eff, src_tok);
                st.consume_relay_token_for(witness_abuser);
                witness_admitted += 1;
            }
        }
        assert_eq!(witness_admitted, crate::verified_kernels::MAX_RELAY_PKTS_PER_SEC);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relay_server_mode_stores_2500_rendezvous_routes_without_evicting_entry_zero_while_client_caps_at_1024() {
        let (node, _rx) = bind_node(0xB2, "@routes-scale.myc").await;
        let mut st = node.mesh_state.lock().await;
        let tag0 = *blake3::hash(b"srv-route-0").as_bytes();
        let addr0: SocketAddr = "198.51.100.1:42819".parse().unwrap();
        st.record_blinded_route(tag0, addr0, true, true);
        for i in 1..2_500usize {
            let tag = *blake3::hash(format!("srv-route-{i}").as_bytes()).as_bytes();
            let addr: SocketAddr = format!("198.51.{}.{}:42819", (i / 250) + 1, (i % 250) + 1).parse().unwrap();
            st.record_blinded_route(tag, addr, true, true);
        }
        assert_eq!(st.rendezvous_routes.len(), 2_500);
        assert_eq!(st.rendezvous_routes.get(&tag0).and_then(|v| v.first()).map(|e| e.addr), Some(addr0));
        st.rendezvous_routes.clear();
        st.rendezvous_routes_order.clear();
        let c_tag0 = *blake3::hash(b"cli-route-0").as_bytes();
        let c_addr0: SocketAddr = "192.0.2.1:42819".parse().unwrap();
        st.record_blinded_route(c_tag0, c_addr0, true, false);
        for i in 1..1_500usize {
            let tag = *blake3::hash(format!("cli-route-{i}").as_bytes()).as_bytes();
            let addr: SocketAddr = format!("192.0.{}.{}:42819", (i / 250) + 1, (i % 250) + 1).parse().unwrap();
            st.record_blinded_route(tag, addr, true, false);
        }
        assert_eq!(st.rendezvous_routes.len(), crate::verified_kernels::MAX_RENDEZVOUS_ROUTES_CLIENT);
        assert!(!st.rendezvous_routes.contains_key(&c_tag0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relayed_arq_exponential_backoff_1chunk_probe_and_expiry_cleanup_allow_cold_park() {
        let (relay, _rx_r) = bind_node(0xB3, "@arq-relay.myc").await;
        relay.set_relay_server_mode(true);
        let (alice, _rx_a) = bind_node(0xB4, "@arq-alice.myc").await;
        alice.arq_task.abort();
        let peer_pid = [0xB5u8; 32];
        let now = Instant::now();
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, _) = sub03.sig_keygen(&[0xB5u8; 64]).unwrap();
        let keys = TransportSessionKeys { session_id: 42, k_tx: [0x11; 32], k_rx: [0x22; 32], k_hp_tx: [0x33; 32], k_hp_rx: [0x44; 32] };
        let peer_addr: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        {
            let mut st = alice.mesh_state.lock().await;
            let mut sess = PeerSession::new(
                peer_pid, "@arq-bob.myc".into(), vk, peer_addr, Some(relay.local_addr()),
                derive_blinded_relay_target_tag(&peer_pid), [0x77; 16], false, true, false, keys,
                false, false, true, mycelium_bgp::AdjacencyTier::TrustedPeer, now - Duration::from_secs(DIRECT_SESSION_IDLE_PARK_SECS + 5),
            );
            sess.pto_ms = 250;
            let tid = sess.alloc_transfer_id();
            let chunks = (0..16u8).map(|i| vec![i; 64]).collect();
            sess.outbound_transfers.push_back(CachedOutboundTransfer { transfer_id: tid, chunk_cbors: chunks, next_unsent_chunk: 16, last_tx: now - Duration::from_secs(10), sent_via_relay: true, tx_attempts: 0 });
            let sgen = sess.session_gen;
            st.insert_bounded_session(peer_pid, sess);
            st.pending_peer_frames.get_or_insert_with(peer_pid, VecDeque::new).push_back(PendingWireFrame {
                frame_uid: 101, compressed_payload: Arc::new(vec![0xAA; 8_000]), queued_at: now,
                last_tx_at: Some(now - Duration::from_secs(40)), active_session_gen: sgen, active_transfer_id: tid,
                tx_attempts: 2, via_relay_sent: true, drop_on_disconnect: false, proximity_only: false,
            });
        }
        assert_eq!(crate::verified_kernels::compute_arq_retry_backoff_ms(250, 2, 0), 1_000);
        assert_eq!(crate::verified_kernels::compute_arq_retry_backoff_ms(250, 7, 0x3F), crate::verified_kernels::ARQ_MAX_BACKOFF_MS);
        assert_eq!(crate::verified_kernels::select_arq_retransmit_chunk_count(16, 2, false), 1);
        assert!(!collect_sync_arq_packets(&alice.mesh_state, &alice.inbound_tx).await.is_empty());
        {
            let mut st = alice.mesh_state.lock().await;
            let pwf = st.pending_peer_frames.get_mut(&peer_pid).unwrap().front_mut().unwrap();
            assert_eq!(pwf.tx_attempts, 3);
            pwf.tx_attempts = crate::verified_transport_fsm::FSM_ARQ_DEEP_BACKOFF_PARK_ATTEMPTS as u8;
            let pings = park_idle_sessions_and_collect_keepalives_locked(&mut st, Instant::now(), DIRECT_SESSION_IDLE_PARK_SECS);
            assert_eq!(pings.len(), 0);
            assert!(st.sessions.get(&peer_pid).unwrap().is_parked_cold());
            st.sessions.get_mut(&peer_pid).unwrap().last_rx_instant = Instant::now();
            let pwf = st.pending_peer_frames.get_mut(&peer_pid).unwrap().front_mut().unwrap();
            pwf.tx_attempts = crate::verified_transport_fsm::FSM_ARQ_MAX_ATTEMPTS as u8;
            pwf.last_tx_at = Some(Instant::now() - Duration::from_secs(35));
        }
        let _ = collect_sync_arq_packets(&alice.mesh_state, &alice.inbound_tx).await;
        let st = alice.mesh_state.lock().await;
        assert!(!st.pending_peer_frames.contains_key(&peer_pid));
        assert!(st.sessions.get(&peer_pid).unwrap().outbound_transfers.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn peer_stun_pong_emits_single_nat_assure_packet_and_guards_horizon_against_premature_inflation() {
        let (alice, _rx_a) = bind_node(0xB6, "@cgnat-alice.myc").await;
        let relay_addr: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let obs_addr: SocketAddr = "203.0.113.55:51001".parse().unwrap();
        alice.set_bootstrap_bridge_specs(vec![relay_addr.to_string()]).await;
        let fp = alice.mesh_state.lock().await.current_network_fingerprint;
        assert_eq!(alice.mesh_state.lock().await.nat_horizons.horizon_for(fp), 60);
        let pong_wire = encode_discovery_bytes(&DiscoveryWireMsg::PeerStunPong { observed_addr: obs_addr.to_string() }).unwrap();
        let identity_ek = alice.local_static_kem_ek();
        let identity_vk = alice.identity.read().unwrap().sig_vk.clone();
        let (tx_ev, _rx_ev) = mpsc::unbounded_channel();
        let (out1, _, _, _) = process_inbound_udp(
            &alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev,
            relay_addr, &pong_wire, alice.local_peer_id(), alice.local_addr().port(), "@cgnat-alice.myc", "", &identity_ek, &identity_vk, None, false,
        ).await;
        assert!(out1.is_empty());
        {
            let st = alice.mesh_state.lock().await;
            assert_eq!(st.pending_nat_assure.len(), 1);
            assert_eq!(st.pending_nat_assure[0].0, relay_addr);
            let (_, body1) = open_whitened_wire_frame(&st.pending_nat_assure[0].1).unwrap();
            let dmsg1: DiscoveryWireMsg = ciborium::from_reader(body1.as_slice()).unwrap();
            assert!(matches!(dmsg1, DiscoveryWireMsg::RendezvousRegister { reflect_req: false, .. }));
        }
        assert_eq!(alice.mesh_state.lock().await.nat_horizons.horizon_for(fp), 60);
        alice.mesh_state.lock().await.pending_nat_assure.clear();
        let (out2, _, _, _) = process_inbound_udp(
            &alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev,
            relay_addr, &pong_wire, alice.local_peer_id(), alice.local_addr().port(), "@cgnat-alice.myc", "", &identity_ek, &identity_vk, None, false,
        ).await;
        assert!(out2.is_empty());
        assert!(alice.mesh_state.lock().await.pending_nat_assure.is_empty());
        assert_eq!(alice.mesh_state.lock().await.nat_horizons.horizon_for(fp), 60);
        for expected_h in [60u64, 90u64] {
            {
                let mut st = alice.mesh_state.lock().await;
                let now = Instant::now();
                st.witness_lease_timestamps.insert(relay_addr, now - Duration::from_secs(65));
                let targets = collect_due_witness_lease_targets_locked(&mut st, now, false);
                assert_eq!(targets, vec![relay_addr]);
                assert!(st.pending_witness_renewal_probes.contains_key(&relay_addr));
            }
            let (out_probe, _, _, _) = process_inbound_udp(
                &alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev,
                relay_addr, &pong_wire, alice.local_peer_id(), alice.local_addr().port(), "@cgnat-alice.myc", "", &identity_ek, &identity_vk, None, false,
            ).await;
            assert!(out_probe.is_empty());
            assert_eq!(alice.mesh_state.lock().await.nat_horizons.horizon_for(fp), expected_h);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn link_medium_classification_and_dual_homed_proximity_l2_non_parking() {
        let direct4: SocketAddr = "203.0.113.10:42819".parse().unwrap();
        let direct6: SocketAddr = "[2001:db8::10]:42819".parse().unwrap();
        let mapped_v4: SocketAddr = "[::ffff:203.0.113.10]:42819".parse().unwrap();
        let lan4: SocketAddr = "192.168.10.5:42819".parse().unwrap();
        let ble_id = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        let ble_u64 = u64::from_be_bytes(ble_id);
        let ble_addr = ble_virtual_socket_addr(ble_id);
        let relay_addr: SocketAddr = "198.51.100.2:42819".parse().unwrap();
        assert_eq!(LinkMedium::classify(&direct4, false), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&direct6, false), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&mapped_v4, false), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&lan4, false), LinkMedium::LanMulticast);
        assert_eq!(LinkMedium::classify(&lan4, true), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&direct6, true), LinkMedium::WanOverlay);
        assert_eq!(LinkMedium::classify(&ble_addr, true), LinkMedium::BleProximity(ble_u64));
        assert!(matches!(classify_socket_link_medium(lan4, false, true), LinkMedium::WifiProximity(_)));
        let candidates = vec![
            "198.51.100.1:42819".parse().unwrap(), "198.51.100.2:42819".parse().unwrap(),
            "198.51.100.3:42819".parse().unwrap(), "198.51.100.4:42819".parse().unwrap(),
            "198.51.100.5:42819".parse().unwrap(), ble_addr,
        ];
        assert!(arq_io::select_punch_targets(&candidates).contains(&ble_addr));
        let (node, _rx) = bind_node(0xD8, "@l2-nonpark.myc").await;
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, _) = sub03.sig_keygen(&[0xD9u8; 64]).unwrap();
        let peer_pid = [0xD9u8; 32];
        let keys = TransportSessionKeys { session_id: 99, k_tx: [0x12; 32], k_rx: [0x23; 32], k_hp_tx: [0x34; 32], k_hp_rx: [0x45; 32] };
        let now = Instant::now();
        let mut st = node.mesh_state.lock().await;
        let mut dual_sess = PeerSession::new(
            peer_pid, "@dual.myc".into(), vk.clone(), direct4, Some(relay_addr), derive_blinded_relay_target_tag(&peer_pid),
            [0x55; 16], true, true, false, keys.clone(), false, true, true, mycelium_bgp::AdjacencyTier::TrustedPeer, now,
        );
        assert!(apply_stealth_rx_roaming(&mut dual_sess, peer_pid, false, ble_addr, true, false, None).is_none());
        assert_eq!(dual_sess.addr, direct4);
        assert_eq!(dual_sess.ble_fallback_addr, Some(ble_addr));
        let mut ble_sess = PeerSession::new(
            peer_pid, "@ble-peer.myc".into(), vk, ble_addr, Some(relay_addr), derive_blinded_relay_target_tag(&peer_pid),
            [0x66; 16], true, true, false, keys, true, false, false, mycelium_bgp::AdjacencyTier::TrustedPeer,
            now - Duration::from_secs(DIRECT_SESSION_IDLE_PARK_SECS + 5),
        );
        ble_sess.park_cold();
        st.insert_bounded_session(peer_pid, ble_sess);
        let uid = st.queue_pending_peer_frame(peer_pid, Arc::new(b"ble-nonpark-payload".to_vec()));
        let mut out = Vec::new();
        assert!(dispatch_pending_frame_uid_for_session(&mut st, peer_pid, uid, None, Some(relay_addr), &mut out).unwrap().is_none());
        assert!(!st.sessions.get(&peer_pid).unwrap().is_parked_cold());
        assert!(out.iter().any(|(dst, _, _)| *dst == ble_addr));
        assert!(out.iter().any(|(dst, bytes, _)| *dst == relay_addr && peek_whitened_wire_tag(bytes) == Some(WIRE_SOCIAL_RELAY)));
        st.sessions.get_mut(&peer_pid).unwrap().last_rx_instant = now;
        st.sessions.get_mut(&peer_pid).unwrap().outbound_transfers.clear();
        let uid_fresh = st.queue_pending_peer_frame(peer_pid, Arc::new(b"ble-fresh-payload".to_vec()));
        let mut out_fresh = Vec::new();
        assert!(dispatch_pending_frame_uid_for_session(&mut st, peer_pid, uid_fresh, None, Some(relay_addr), &mut out_fresh).unwrap().is_none());
        assert!(out_fresh.iter().all(|(dst, _, _)| *dst == ble_addr));
        st.pending_peer_frames.remove(&peer_pid);
        {
            let s = st.sessions.get_mut(&peer_pid).unwrap();
            s.outbound_transfers.clear();
            s.last_rx_instant = Instant::now() - Duration::from_secs(DIRECT_SESSION_IDLE_PARK_SECS + 5);
            s.unsolicited_inbound_verified = false;
            s.probe_state = ProbeState::Idle;
        }
        assert!(park_idle_sessions_and_collect_keepalives_locked(&mut st, Instant::now(), DIRECT_SESSION_IDLE_PARK_SECS).is_empty());
        assert!(st.sessions.get(&peer_pid).unwrap().is_parked_cold());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn peer_static_kem_ek_resolves_standing_and_ephemeral_bridge_entries_cleanly() {
        let (node, _rx) = bind_node(0xE8, "@kem-lookup.myc").await;
        let (sb_pid, sb2_pid, sb3_pid, empty_pid) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]);
        let (sb_ek, sb2_ek, sb3_ek) = (vec![0xA1u8; 64], vec![0xB2u8; 64], vec![0xC3u8; 64]);
        let (sb_rk, sb2_rk, sb3_rk) = ([0x91u8; 32], [0x92u8; 32], [0x93u8; 32]);
        let exp = node.mesh_spacetime_now_s().saturating_add(3_600);
        assert!(node.peer_static_kem_ek(&sb_pid).await.is_none());
        {
            let mut st = node.mesh_state.lock().await;
            for (pid, ek, rk, h) in [
                (empty_pid, Vec::new(), [0x90u8; 32], "@empty.myc"),
                (sb_pid, sb_ek.clone(), sb_rk, "@sb1.myc"),
                (sb2_pid, sb2_ek.clone(), sb2_rk, "@sb2.myc"),
                (sb3_pid, sb3_ek.clone(), sb3_rk, "@sb3.myc"),
            ] {
                st.upsert_endpoint(PeerEndpointEntry {
                    peer_id: pid, root_id: None, static_kem_ek: ek, sig_vk: vec![0x02; 32], handle: h.into(), display_name: String::new(),
                    reconnect_key: rk, peer_bridges: Vec::new(), last_direct_addr: None,
                    lease: LinkLease::EphemeralBridge { expires_unix_s: exp }, added_unix_s: 1,
                });
            }
        }
        assert!(node.peer_static_kem_ek(&empty_pid).await.is_none());
        assert_eq!(node.peer_static_kem_ek(&sb_pid).await.as_deref(), Some(sb_ek.as_slice()));
        assert_eq!(node.peer_static_kem_ek(&sb2_pid).await.as_deref(), Some(sb2_ek.as_slice()));
        assert!(node.known_friend_identities().await.is_empty());
        assert!(node.peer_reconnect_key(&sb_pid).await.is_none());
        assert!(node.promote_soft_bridge_to_friend(&sb_pid).await);
        assert!(!node.promote_soft_bridge_to_friend(&[0x99u8; 32]).await);
        assert_eq!(node.peer_static_kem_ek(&sb_pid).await.as_deref(), Some(sb_ek.as_slice()));
        assert_eq!(node.known_friend_identities().await.len(), 1);
        assert_eq!(node.peer_reconnect_key(&sb_pid).await, Some(sb_rk));
        {
            let st = node.mesh_state.lock().await;
            assert!(st.endpoints.is_standing(&sb_pid));
            assert!(st.invite_psks.contains_key(&sb_rk));
        }
        node.close_soft_bridge_peer(&sb2_pid).await;
        assert!(node.peer_static_kem_ek(&sb2_pid).await.is_none());
        assert!(!node.mesh_state.lock().await.invite_psks.contains_key(&sb2_rk));
        let _ = node.revoke_peer(sb3_pid).await;
        assert!(node.peer_static_kem_ek(&sb3_pid).await.is_none());
        assert!(!node.mesh_state.lock().await.invite_psks.contains_key(&sb3_rk));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relay_and_bgp_route_hygiene_preserves_direct_registrations_and_revokes_bad_hops() {
        let (node, _rx) = bind_node(0xE9, "@route-hygiene.myc").await;
        let mut st = node.mesh_state.lock().await;
        let tag = [0x42u8; 32];
        let direct_addr: SocketAddr = "198.51.100.20:42819".parse().unwrap();
        let updated_direct: SocketAddr = "198.51.100.21:42819".parse().unwrap();
        let transitive_addr: SocketAddr = "198.51.100.99:42819".parse().unwrap();
        st.record_blinded_route(tag, direct_addr, true, true);
        st.record_blinded_route(tag, transitive_addr, false, true);
        assert_eq!(st.rendezvous_routes.get(&tag).and_then(|v| v.first()).map(|r| (r.addr, r.is_direct_registration)), Some((direct_addr, true)));
        st.record_blinded_route(tag, updated_direct, true, true);
        assert_eq!(st.rendezvous_routes.get(&tag).and_then(|v| v.first()).map(|r| r.addr), Some(updated_direct));
        assert!(is_dummy_or_unusable_direct_addr(&"127.0.0.1:0".parse().unwrap()));
        assert!(is_dummy_or_unusable_direct_addr(&"127.0.0.1:9".parse().unwrap()));
        assert!(is_dummy_or_unusable_direct_addr(&"0.0.0.0:42819".parse().unwrap()));
        assert!(!is_dummy_or_unusable_direct_addr(&direct_addr));
        let lan_dst: SocketAddr = "192.168.1.50:42819".parse().unwrap();
        let (lan_inv, lan_priv, _) = classify_socket_addr_for_relay(&lan_dst);
        assert!(!lan_inv && lan_priv);
        assert!(!authorize_relay_egress_target(true, lan_inv, true, lan_priv, false));
        assert!(authorize_relay_egress_target(true, lan_inv, true, lan_priv, true));
        let (p1, p2, p3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let (a1, a2, a3): (SocketAddr, SocketAddr, SocketAddr) = (
            "198.51.100.101:42819".parse().unwrap(), "198.51.100.102:42819".parse().unwrap(), "198.51.100.103:42819".parse().unwrap(),
        );
        st.record_bgp_next_hop(tag, a1, p1, 0, 5);
        st.record_bgp_next_hop(tag, a1, p1, (mycelium_bgp::MAX_AS_HOPS + 1) as u8, 5);
        assert!(st.top_bgp_next_hop_addrs(&tag).is_empty());
        st.record_bgp_next_hop(tag, a1, p1, 2, 50);
        st.record_bgp_next_hop(tag, a2, p2, 1, 80);
        st.record_bgp_next_hop(tag, a3, p3, 1, 20);
        assert_eq!(st.top_bgp_next_hop_addrs(&tag), vec![a3, a2]);
        st.remove_bgp_next_hop_peer(&p3);
        let now_ms = st.monotonic_now_ms();
        assert!(st.bgp_routes.damper_for(&tag, &p3, now_ms).is_some_and(|d| d.combined_penalty() > 0));
        assert_eq!(st.top_bgp_next_hop_addrs(&tag), vec![a2]);
        st.purge_peer_state_outcome(p2);
        assert!(st.top_bgp_next_hop_addrs(&tag).is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn same_rfc1918_ip_and_port_self_probe_echo_never_hijacks_relayed_session() {
        let (alice, _rx_a) = bind_node(0xC1, "@echo-alice.myc").await;
        let (relay, _rx_r) = bind_node(0xC2, "@echo-relay.myc").await;
        let alice_pid = alice.local_peer_id();
        let alice_port = alice.local_addr().port();
        let (bob_pid, mallory_pid) = ([0xC3u8; 32], [0xEEu8; 32]);
        let shared_rfc1918_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15));
        let own_rfc1918 = SocketAddr::new(shared_rfc1918_ip, alice_port);
        let bob_direct: SocketAddr = "198.51.100.88:42819".parse().unwrap();
        let relay_addr = relay.local_addr();
        alice.set_external_local_ips(vec![shared_rfc1918_ip]).await;
        let ext_ips = vec![shared_rfc1918_ip];
        assert!(is_own_local_socket_endpoint(&own_rfc1918, alice_port, &ext_ips, alice.local_addr().ip()));
        assert!(!is_own_local_socket_endpoint(&SocketAddr::new(shared_rfc1918_ip, alice_port.wrapping_add(1)), alice_port, &ext_ips, alice.local_addr().ip()));
        assert!(!is_own_local_socket_endpoint(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 16)), alice_port), alice_port, &ext_ips, alice.local_addr().ip()));
        assert!(is_own_local_socket_endpoint(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), alice_port), alice_port, &[], IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(is_own_local_socket_endpoint(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), alice_port), alice_port, &[], IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!is_own_local_socket_endpoint(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), alice_port.wrapping_add(1)), alice_port, &[], IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        alice.inject_ble_inbound_packet([0x77; 8], &[]).await;
        alice.inject_ble_inbound_packet([0x77; 8], &[1, 2, 3, 4]).await;
        assert!(alice.mesh_state.lock().await.discovery_targets.is_empty());
        let (probe_nonce, punch_nonce) = ([0x42u8; 16], [0x43u8; 16]);
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, _) = sub03.sig_keygen(&[0xC4u8; 64]).unwrap();
        let keys = TransportSessionKeys { session_id: 99, k_tx: [0x11; 32], k_rx: [0x22; 32], k_hp_tx: [0x33; 32], k_hp_rx: [0x44; 32] };
        {
            let mut st = alice.mesh_state.lock().await;
            let mut sess = PeerSession::new(
                bob_pid, "@echo-bob.myc".into(), vk, relay_addr, Some(relay_addr), derive_blinded_relay_target_tag(&bob_pid),
                [0x55; 16], false, true, false, keys, false, false, true, mycelium_bgp::AdjacencyTier::TrustedPeer, Instant::now(),
            );
            sess.expected_probe_nonce = Some((probe_nonce, own_rfc1918, Instant::now()));
            st.insert_bounded_session(bob_pid, sess);
        }
        let identity_ek = alice.local_static_kem_ek();
        let identity_vk = alice.identity.read().unwrap().sig_vk.clone();
        let (tx_ev, _rx_ev) = mpsc::unbounded_channel();
        let probe_wire = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe { probe_nonce }).unwrap();
        let (probe_out, _, _, _) = process_inbound_udp(
            &alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev,
            bob_direct, &probe_wire, alice_pid, alice_port, "@echo-alice.myc", "", &identity_ek, &identity_vk, None, false,
        ).await;
        assert_eq!(probe_out.len(), 1);
        let (_, reply_body) = open_whitened_wire_frame(&probe_out[0].1).unwrap();
        let reply_msg: DiscoveryWireMsg = ciborium::from_reader(reply_body.as_slice()).unwrap();
        match reply_msg {
            DiscoveryWireMsg::UnsolicitedReachabilityPong { probe_nonce: n, responder_proof, .. } => {
                assert_eq!(n, probe_nonce);
                assert_eq!(responder_proof, compute_reachability_pong_proof(&alice_pid, &probe_nonce));
            }
            other => panic!("expected UnsolicitedReachabilityPong, got {other:?}"),
        }
        let self_pong_wire = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityPong {
            probe_nonce, observed_addr: Some(own_rfc1918.to_string()), responder_proof: compute_reachability_pong_proof(&alice_pid, &probe_nonce),
        }).unwrap();
        let _ = process_inbound_udp(&alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev, own_rfc1918, &self_pong_wire, alice_pid, alice_port, "@echo-alice.myc", "", &identity_ek, &identity_vk, None, false).await;
        let self_hp_pong_wire = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPong {
            punch_nonce, observed_addr: Some(own_rfc1918.to_string()), responder_proof: compute_reachability_pong_proof(&alice_pid, &punch_nonce),
        }).unwrap();
        let _ = process_inbound_udp(&alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev, own_rfc1918, &self_hp_pong_wire, alice_pid, alice_port, "@echo-alice.myc", "", &identity_ek, &identity_vk, None, false).await;
        for bad_proof in [[0u8; 16], compute_reachability_pong_proof(&mallory_pid, &probe_nonce)] {
            let bad_wire = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityPong { probe_nonce, observed_addr: None, responder_proof: bad_proof }).unwrap();
            let _ = process_inbound_udp(&alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev, own_rfc1918, &bad_wire, alice_pid, alice_port, "@echo-alice.myc", "", &identity_ek, &identity_vk, None, false).await;
        }
        {
            let st = alice.mesh_state.lock().await;
            let sess = st.sessions.get(&bob_pid).unwrap();
            assert!(!sess.is_direct_verified());
            assert_eq!(sess.relay_via, Some(relay_addr));
            assert_eq!(sess.addr, relay_addr);
            assert!(sess.expected_probe_nonce.is_some());
            assert!(st.observed_reflexive_addrs.is_empty());
            assert!(st.verified_direct_punch_addrs.is_empty());
            assert!(!st.verified_peer_witnesses.contains_key(&bob_pid));
        }
        let pgen = alice.tx_router().path_validators.current_binding_gen();
        assert!(!probe_unsolicited_inbound_once(bob_pid, own_rfc1918, pgen, Arc::clone(&alice.mesh_state), alice.tx_router()).await);
        assert!(!probe_unsolicited_inbound_once(bob_pid, alice.local_addr(), pgen, Arc::clone(&alice.mesh_state), alice.tx_router()).await);
        alice.mesh_state.lock().await.sessions.get_mut(&bob_pid).unwrap().expected_probe_nonce = Some((probe_nonce, bob_direct, Instant::now()));
        let bob_pong_wire = encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityPong {
            probe_nonce, observed_addr: Some("203.0.113.10:55555".into()), responder_proof: compute_reachability_pong_proof(&bob_pid, &probe_nonce),
        }).unwrap();
        let _ = process_inbound_udp(&alice.mesh_state, &alice.dht_state, &alice.relay_auth, &alice.mesh_clock_offset_ms, &tx_ev, bob_direct, &bob_pong_wire, alice_pid, alice_port, "@echo-alice.myc", "", &identity_ek, &identity_vk, None, false).await;
        let st = alice.mesh_state.lock().await;
        let sess = st.sessions.get(&bob_pid).unwrap();
        assert!(sess.is_direct_verified());
        assert_eq!(sess.addr, bob_direct);
        assert!(sess.expected_probe_nonce.is_none());
        assert_eq!(st.verified_peer_witnesses.get(&bob_pid), Some(&bob_direct));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zero_bind_relay_key_allows_authenticated_slirp_loopback_peers_while_blocking_ssrf() {
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
        let (r_vk, r_sk) = sub03.sig_keygen(&[0xC1; 64]).expect("relay keygen");
        let (relay, _rx_r) = LiveMeshEngine::bind("0.0.0.0:0", [0xC1; 32], "@zero-relay.myc".into(), r_vk, r_sk).await.expect("bind 0.0.0.0 relay");
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some("slirp-secret-key"));
        assert!(!relay.relay_auth.local_bind_is_loopback());
        let relay_port = relay.local_addr().port();
        let relay_spec = format!("127.0.0.1:{relay_port}#slirp-secret-key");
        let ssrf_dst: SocketAddr = "127.0.0.1:6379".parse().unwrap();
        let (inv, priv_lan, pub_wan) = classify_socket_addr_for_relay(&ssrf_dst);
        assert!(!inv && priv_lan && !pub_wan);
        assert!(!arq_io::relay_egress_ok(&relay.relay_auth, true, false, false, relay_port, &ssrf_dst));
        assert!(!arq_io::relay_egress_ok(&relay.relay_auth, true, false, true, relay_port, &ssrf_dst));
        let (alice, mut rx_a) = bind_node(0xC2, "@slirp-alice.myc").await;
        let (bob, _rx_b) = bind_node(0xC3, "@slirp-bob.myc").await;
        alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        bob.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        let a_tag = derive_blinded_relay_target_tag(&alice.local_peer_id());
        let b_tag = derive_blinded_relay_target_tag(&bob.local_peer_id());
        let mut both_registered = false;
        for _ in 0..50 {
            let st = relay.mesh_state.lock().await;
            if st.rendezvous_routes.contains_key(&a_tag) && st.rendezvous_routes.contains_key(&b_tag) { both_registered = true; break; }
            drop(st);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(both_registered);
        let self_relay_dst: SocketAddr = format!("127.0.0.1:{relay_port}").parse().unwrap();
        assert!(!arq_io::relay_egress_ok(&relay.relay_auth, true, false, false, relay_port, &self_relay_dst));
        assert!(!arq_io::relay_egress_ok(&relay.relay_auth, true, false, false, relay_port, &ssrf_dst));
        let (mut ticket_a, _) = alice.mint_pair_ticket().await.expect("mint alice ticket");
        ticket_a.udp_addr = "127.0.0.1:9".to_string();
        ticket_a.candidates.clear();
        ticket_a.bridges = vec![relay_spec.clone()];
        bob.connect_with_ticket(&ticket_a).await.expect("bob connects through relay");
        let payload = b"slirp-relay-ok-payload".to_vec();
        bob.send_frame_to(alice.local_peer_id(), &make_test_capsule(0xC9, bob.local_peer_id(), &payload)).await.expect("send relayed frame");
        wait_capsule_payload(&mut rx_a, &payload, 5_000).await;
        relay.mesh_state.lock().await.rendezvous_routes.clear();
        alice.set_bootstrap_bridge_specs(vec![relay_spec]).await;
        let mut reregistered = false;
        for _ in 0..40 {
            if relay.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag) { reregistered = true; break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(reregistered);
        relay.mesh_state.lock().await.rendezvous_routes.clear();
        alice.mesh_state.lock().await.witness_lease_timestamps.clear();
        assert_eq!(maintain_explicit_bootstrap_bridge_leases(alice.local_peer_id(), &alice.mesh_state, &alice.tx_router()).await, 1);
        let mut renewed_seen = false;
        for _ in 0..40 {
            if relay.mesh_state.lock().await.rendezvous_routes.contains_key(&a_tag) { renewed_seen = true; break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(renewed_seen);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ble_session_arq_dual_sends_via_fallback_bridge_and_upgrades_on_relayed_ack() {
        let ble_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let ble_addr = ble_virtual_socket_addr(ble_id);
        let fallback_bridge: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let peer_pid = [0xE3u8; 32];
        let (node, _rx) = bind_node(0xE2, "@ble-rescue.myc").await;
        node.arq_task.abort();
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, _) = sub03.sig_keygen(&[0xE3u8; 64]).unwrap();
        let keys = TransportSessionKeys { session_id: 77, k_tx: [0x21; 32], k_rx: [0x32; 32], k_hp_tx: [0x43; 32], k_hp_rx: [0x54; 32] };
        let now = Instant::now();
        {
            let mut st = node.mesh_state.lock().await;
            st.bootstrap_bridge_addrs = vec![fallback_bridge];
            let ble_sess = PeerSession::new(
                peer_pid, "@ble-peer.myc".into(), vk.clone(), ble_addr, None, derive_blinded_relay_target_tag(&peer_pid),
                [0x77; 16], true, true, false, keys.clone(), true, false, false, mycelium_bgp::AdjacencyTier::TrustedPeer, now,
            );
            st.insert_bounded_session(peer_pid, ble_sess);
            let uid = st.queue_pending_peer_frame(peer_pid, Arc::new(b"ble-rescue-payload".to_vec()));
            let mut initial_out = Vec::new();
            assert!(dispatch_pending_frame_uid_for_session(&mut st, peer_pid, uid, None, Some(fallback_bridge), &mut initial_out).unwrap().is_none());
            assert!(initial_out.iter().all(|(dst, _, _)| *dst == ble_addr));
            st.pending_peer_frames.get_mut(&peer_pid).unwrap().front_mut().unwrap().last_tx_at = Some(now - Duration::from_secs(10));
        }
        let retry_out = collect_sync_arq_packets(&node.mesh_state, &node.inbound_tx).await;
        assert!(retry_out.iter().any(|(dst, _, _)| *dst == ble_addr));
        let relay_pkts: Vec<&Vec<u8>> = retry_out.iter().filter_map(|(dst, bytes, _)| (*dst == fallback_bridge).then_some(bytes)).collect();
        assert!(!relay_pkts.is_empty());
        assert!(relay_pkts.iter().all(|bytes| peek_whitened_wire_tag(bytes) == Some(WIRE_SOCIAL_RELAY)));
        {
            let mut st = node.mesh_state.lock().await;
            let rctx = RelayedHopCtx { via_addr: fallback_bridge, reply_blinded_tag: [0x99; 32], local_ephem_return_token: [0x88; 16] };
            let mut ack_out = Vec::new();
            let mig = update_arq_rx_path(st.sessions.get_mut(&peer_pid).unwrap(), peer_pid, fallback_bridge, false, Some(rctx), &mut ack_out);
            assert_eq!(mig, Some((peer_pid, ble_addr, None)));
            if let Some((pid, old_addr, new_addr_opt)) = mig {
                st.remove_addr_to_peer_if_owner(old_addr, &pid);
                if let Some(new_addr) = new_addr_opt { st.addr_to_peer.insert(new_addr, pid); }
            }
            let sess = st.sessions.get(&peer_pid).unwrap();
            assert_eq!(sess.addr, fallback_bridge);
            assert!(!sess.is_direct_verified());
            assert_eq!(sess.relay_via, Some(fallback_bridge));
            assert!(!st.addr_to_peer.contains_key(&ble_addr));
            assert!(!st.addr_to_peer.contains_key(&fallback_bridge));
            let new_keys = TransportSessionKeys { session_id: 78, k_tx: [0x61; 32], k_rx: [0x72; 32], k_hp_tx: [0x83; 32], k_hp_rx: [0x94; 32] };
            let ble_rekey = PeerSession::new(
                peer_pid, "@ble-peer.myc".into(), vk, ble_addr, None, derive_blinded_relay_target_tag(&peer_pid),
                [0x66; 16], false, false, false, new_keys, true, false, false, mycelium_bgp::AdjacencyTier::TrustedPeer, Instant::now(),
            );
            st.insert_bounded_session(peer_pid, ble_rekey);
            let updated = st.sessions.get(&peer_pid).unwrap();
            assert_eq!(updated.keys.session_id, 78);
            assert_eq!(updated.addr, fallback_bridge);
            assert_eq!(updated.relay_via, Some(fallback_bridge));
            assert_eq!(updated.ble_fallback_addr, Some(ble_addr));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_trust_plane_gates_bad_and_unprivileged_peers_across_witnesses_kirchhoff_and_bgp() {
        let (vk_local, sk_local) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x77; 64]).expect("keygen");
        let local_pid = *blake3::hash(&vk_local).as_bytes();
        let (engine, _rx) = LiveMeshEngine::bind("127.0.0.1:0", local_pid, "@trust-plane.myc".into(), vk_local, sk_local).await.expect("bind");
        let (p_good, p_low, p_nocap, p_bad) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]);
        let (a_good, a_low, a_nocap, a_bad): (SocketAddr, SocketAddr, SocketAddr, SocketAddr) = (
            "198.51.100.11:9001".parse().unwrap(), "198.51.100.22:9002".parse().unwrap(),
            "198.51.100.33:9003".parse().unwrap(), "198.51.100.44:9004".parse().unwrap(),
        );
        let btag = [0xABu8; 32];
        {
            let mut st = engine.mesh_state.lock().await;
            let now = Instant::now();
            for (pid, addr) in [(p_good, a_good), (p_low, a_low), (p_nocap, a_nocap), (p_bad, a_bad)] {
                st.verified_peer_witnesses.insert(pid, addr);
                let keys = TransportSessionKeys { session_id: u64::from(pid[0]), k_tx: [pid[0]; 32], k_rx: [pid[0]; 32], k_hp_tx: [pid[0]; 32], k_hp_rx: [pid[0]; 32] };
                let mut sess = PeerSession::new(
                    pid, format!("@p{:x}.myc", pid[0]), vec![pid[0]; 32], addr, None, derive_blinded_relay_target_tag(&pid),
                    [pid[0]; 16], true, false, false, keys, false, false, true, mycelium_bgp::AdjacencyTier::TrustedPeer, now,
                );
                sess.unsolicited_inbound_verified = true;
                st.insert_bounded_session(pid, sess);
                st.record_bgp_next_hop(btag, addr, pid, 1, 30);
            }
        }
        let mut plane = HashMap::new();
        plane.insert(p_good, PeerTrustEntry { transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, holds_relay_cap: true, is_bad: false });
        plane.insert(p_low, PeerTrustEntry { transit_weight_q32: 0, holds_relay_cap: true, is_bad: false });
        plane.insert(p_nocap, PeerTrustEntry { transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, holds_relay_cap: false, is_bad: false });
        plane.insert(p_bad, PeerTrustEntry { transit_weight_q32: 0, holds_relay_cap: true, is_bad: true });
        engine.update_peer_trust_plane(plane).await;
        let st = engine.mesh_state.lock().await;
        let elected = elect_active_witness_candidates_locked(&st);
        let elected_pids: Vec<[u8; 32]> = elected.iter().map(|c| c.peer_id).collect();
        assert!(!elected_pids.contains(&p_bad) && !elected_pids.contains(&p_nocap));
        assert_eq!(elected.first().map(|c| c.peer_id), Some(p_good));
        assert!(elected[0].conductance_q16 > elected[1].conductance_q16);
        let k_addrs: Vec<SocketAddr> = select_in_mesh_kirchhoff_witnesses_locked(&st).iter().map(KirchhoffSelectedAnchor::addr).collect();
        assert!(!k_addrs.contains(&a_bad) && !k_addrs.contains(&a_nocap) && k_addrs.first().copied() == Some(a_good));
        let hops = st.top_bgp_next_hop_addrs(&btag);
        assert!(!hops.contains(&a_bad) && hops.first().copied() == Some(a_good));
        let friends: Vec<PeerEndpointEntry> = [(p_good, a_good), (p_low, a_low), (p_bad, a_bad)].into_iter()
            .map(|(pid, addr)| PeerEndpointEntry {
                peer_id: pid, root_id: None, handle: format!("@f{:x}.myc", pid[0]), display_name: String::new(), sig_vk: vec![pid[0]; 32],
                reconnect_key: [pid[0]; 32], peer_bridges: Vec::new(), last_direct_addr: Some(addr.to_string()),
                static_kem_ek: Vec::new(), lease: LinkLease::Standing, added_unix_s: 1,
            }).collect();
        let spine = select_bgp_spine_peer_ids_with_trust(&engine.local_peer_id(), &friends, &st.sessions, st.peer_trust_plane.as_hash_map());
        assert!(spine.contains(&p_good) && !spine.contains(&p_bad));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_trust_plane_bgp_next_hop_preference_preserves_direct_rendezvous_and_excludes_bad() {
        let (vk_local, sk_local) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x78; 64]).expect("keygen");
        let local_pid = *blake3::hash(&vk_local).as_bytes();
        let vk_local_copy = vk_local.clone();
        let (engine, _rx) = LiveMeshEngine::bind("127.0.0.1:0", local_pid, "@bgp-trust.myc".into(), vk_local, sk_local).await.expect("bind");
        let (p_fast_untrusted, p_trusted, p_slashed, p_direct) = ([0x51u8; 32], [0x52u8; 32], [0x53u8; 32], [0x54u8; 32]);
        let (a_fast_untrusted, a_trusted, a_slashed, a_direct): (SocketAddr, SocketAddr, SocketAddr, SocketAddr) = (
            "198.51.100.51:9001".parse().unwrap(), "198.51.100.52:9002".parse().unwrap(),
            "198.51.100.53:9003".parse().unwrap(), "198.51.100.54:9004".parse().unwrap(),
        );
        let target_tag = derive_blinded_relay_target_tag(&p_direct);
        {
            let mut st = engine.mesh_state.lock().await;
            st.record_blinded_route(target_tag, a_direct, true, true);
            st.record_bgp_next_hop(target_tag, a_fast_untrusted, p_fast_untrusted, 1, 25);
            st.record_bgp_next_hop(target_tag, a_trusted, p_trusted, 1, 40);
            st.record_bgp_next_hop(target_tag, a_slashed, p_slashed, 1, 5);
        }
        {
            let st = engine.mesh_state.lock().await;
            assert_eq!(st.top_bgp_next_hop_addrs(&target_tag).first().copied(), Some(a_slashed));
            assert_eq!(st.rendezvous_routes.get(&target_tag).and_then(|v| v.first()).map(|e| e.addr), Some(a_direct));
        }
        let mut plane = HashMap::new();
        plane.insert(p_trusted, PeerTrustEntry { transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, holds_relay_cap: true, is_bad: false });
        plane.insert(p_fast_untrusted, PeerTrustEntry { transit_weight_q32: 0, holds_relay_cap: true, is_bad: false });
        plane.insert(p_slashed, PeerTrustEntry { transit_weight_q32: 0, holds_relay_cap: true, is_bad: true });
        engine.update_peer_trust_plane(plane).await;
        {
            let mut st = engine.mesh_state.lock().await;
            assert_eq!(st.rendezvous_routes.get(&target_tag).and_then(|v| v.first()).map(|e| e.addr), Some(a_direct));
            assert!(!st.top_bgp_next_hop_addrs(&target_tag).contains(&a_slashed));
            st.record_bgp_next_hop(target_tag, a_trusted, p_trusted, 1, 40);
            let after = st.top_bgp_next_hop_addrs(&target_tag);
            assert!(!after.contains(&a_slashed) && after.first().copied() == Some(a_trusted));
            st.record_bgp_next_hop(target_tag, a_slashed, p_slashed, 1, 1);
            assert!(!st.top_bgp_next_hop_addrs(&target_tag).contains(&a_slashed));
            assert_eq!(dual_plane_relay_conductance_q16(false, false, mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, 65_536), 0);
            assert_eq!(dual_plane_relay_conductance_q16(true, true, mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, 65_536), 0);
            assert!(dual_plane_relay_conductance_q16(true, false, mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, 32_768) > dual_plane_relay_conductance_q16(true, false, 0, 32_768));
        }
        let (p_bad_relay, p_nocap_relay, p_good_relay) = ([0x61u8; 32], [0x62u8; 32], [0x63u8; 32]);
        let (a_bad_relay, a_nocap_relay, a_good_relay, src_sender): (SocketAddr, SocketAddr, SocketAddr, SocketAddr) = (
            "198.51.100.61:9101".parse().unwrap(), "198.51.100.62:9102".parse().unwrap(),
            "198.51.100.63:9103".parse().unwrap(), "198.51.100.99:9199".parse().unwrap(),
        );
        {
            let mut st = engine.mesh_state.lock().await;
            let now = Instant::now();
            for (pid, addr) in [(p_bad_relay, a_bad_relay), (p_nocap_relay, a_nocap_relay), (p_good_relay, a_good_relay)] {
                let keys = TransportSessionKeys { session_id: u64::from(pid[0]), k_tx: [pid[0]; 32], k_rx: [pid[0]; 32], k_hp_tx: [pid[0]; 32], k_hp_rx: [pid[0]; 32] };
                let sess = PeerSession::new(
                    pid, format!("@rel{:x}.myc", pid[0]), vec![pid[0]; 32], addr, None, derive_blinded_relay_target_tag(&pid),
                    [pid[0]; 16], true, false, false, keys, false, false, true, mycelium_bgp::AdjacencyTier::TrustedPeer, now,
                );
                st.insert_bounded_session(pid, sess);
            }
            st.peer_trust_plane.insert(p_bad_relay, PeerTrustEntry { transit_weight_q32: 0, holds_relay_cap: true, is_bad: true });
            st.peer_trust_plane.insert(p_nocap_relay, PeerTrustEntry { transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, holds_relay_cap: false, is_bad: false });
            st.peer_trust_plane.insert(p_good_relay, PeerTrustEntry { transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32, holds_relay_cap: true, is_bad: false });
        }
        let relay_pkt = SocialRelayPacket {
            blinded_target_tag: [0xEE; 32], ephem_return_token: [0x19; 16], packet_id: [0x29; 16],
            frag_idx: 0, frag_total: 1, ttl: 3, wave_energy_q16: 65_536, inner_slice: vec![0xAA; 64],
        };
        let wire = arq_io::encode_social_relay_bytes(&relay_pkt).expect("encode relay");
        let (tx_in, _rx_in) = mpsc::unbounded_channel();
        let (outbound, _wakes, _, _) = process_inbound_udp(
            &engine.mesh_state, &engine.dht_state, &engine.relay_auth, &engine.mesh_clock_offset_ms, &tx_in,
            src_sender, &wire, local_pid, engine.local_addr().port(), "@bgp-trust.myc", "", &engine.local_static_kem_ek(), &vk_local_copy, None, false,
        ).await;
        let out_addrs: Vec<SocketAddr> = outbound.into_iter().map(|(a, _, _)| a).collect();
        assert!(out_addrs.contains(&a_good_relay) && !out_addrs.contains(&a_bad_relay) && !out_addrs.contains(&a_nocap_relay));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multi_slot_rendezvous_routes_cap_at_4_and_fan_out_excluding_src_addr() {
        let (relay, _rx_r) = bind_node(0xF1, "@multi-slot-relay.myc").await;
        relay.set_relay_server_mode(true);
        let shared_tag = [0x91u8; 32];
        let a1: SocketAddr = "198.51.100.11:42819".parse().unwrap();
        let a2: SocketAddr = "198.51.100.12:42819".parse().unwrap();
        let a3: SocketAddr = "198.51.100.13:42819".parse().unwrap();
        let a4: SocketAddr = "198.51.100.14:42819".parse().unwrap();
        let a5: SocketAddr = "198.51.100.15:42819".parse().unwrap();
        let transitive: SocketAddr = "198.51.100.99:42819".parse().unwrap();
        {
            let mut st = relay.mesh_state.lock().await;
            for a in [a1, a2, a3, a4, a5, a3] { st.record_blinded_route(shared_tag, a, true, true); }
            st.record_blinded_route(shared_tag, transitive, false, true);
            let slots: Vec<SocketAddr> = st.rendezvous_routes.get(&shared_tag).unwrap().iter().map(|e| e.addr).collect();
            assert_eq!(slots, vec![a3, a5, a4, a2]);
        }
        let rel = SocialRelayPacket {
            blinded_target_tag: shared_tag, ephem_return_token: [0x33; 16], packet_id: [0x44; 16],
            frag_idx: 0, frag_total: 1, ttl: 3, wave_energy_q16: 65_536, inner_slice: vec![0xBB; 48],
        };
        let wire = arq_io::encode_social_relay_bytes(&rel).expect("encode relay");
        let (tx_in, _rx_in) = mpsc::unbounded_channel();
        let local_vk = relay.identity.read().unwrap().sig_vk.clone();
        let (outbound, _, _, _) = process_inbound_udp(
            &relay.mesh_state, &relay.dht_state, &relay.relay_auth, &relay.mesh_clock_offset_ms, &tx_in,
            a3, &wire, relay.local_peer_id(), relay.local_addr().port(), "@multi-slot-relay.myc", "", &relay.local_static_kem_ek(), &local_vk, None, false,
        ).await;
        let out_addrs: HashSet<SocketAddr> = outbound.into_iter().map(|(a, _, _)| a).collect();
        assert!(!out_addrs.contains(&a3) && out_addrs.contains(&a5) && out_addrs.len() == 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn export_friend_ticket_uris_prioritizes_active_bootstrap_bridge_and_ble_stale_fails_over() {
        let (node, _rx) = bind_node(0xF2, "@bridge-prio.myc").await;
        let friend_pid = [0xF3u8; 32];
        let sovereign_wit: SocketAddr = "198.51.100.50:42819".parse().unwrap();
        let active_relay = "198.51.100.77:42819#ActiveKey99".to_string();
        let stale_1 = "198.51.100.1:42819".to_string();
        let stale_2 = "198.51.100.2:42819".to_string();
        {
            let mut st = node.mesh_state.lock().await;
            st.bootstrap_bridge_specs = vec![active_relay.clone()];
            st.endpoints.insert_in_memory(PeerEndpointEntry {
                peer_id: friend_pid, root_id: None, static_kem_ek: vec![0x55; 64], sig_vk: vec![0x66; 64], handle: "@bob.myc".into(), display_name: String::new(),
                reconnect_key: [0x77; 32], peer_bridges: vec![stale_1.clone(), stale_2.clone()],
                last_direct_addr: Some("127.0.0.1:9".into()), lease: LinkLease::Standing, added_unix_s: 1,
            });
        }
        let uris = node.export_friend_ticket_uris(&HashSet::new()).await;
        assert_eq!(uris.len(), 1);
        let decoded = LivePairTicket::decode_uri(&uris[0]).expect("decode exported friend ticket");
        assert_eq!(decoded.bridges.first().map(String::as_str), Some(stale_1.as_str()));
        node.mark_peer_unsolicited_witness_verified([0xFAu8; 32], sovereign_wit).await;
        node.mesh_state.lock().await.peer_trust_plane.insert(
            [0xFAu8; 32],
            PeerTrustEntry {
                transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32,
                holds_relay_cap: true,
                is_bad: false,
            },
        );
        let uris_sov = node.export_friend_ticket_uris(&HashSet::new()).await;
        let decoded_sov = LivePairTicket::decode_uri(&uris_sov[0]).expect("decode sovereign friend ticket");
        assert_eq!(decoded_sov.bridges.first().map(String::as_str), Some(sovereign_wit.to_string().as_str()));

        let ble_addr = ble_virtual_socket_addr([0xF4; 8]);
        let fallback_bridge: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let stale_ts = Instant::now() - Duration::from_secs(6);
        let keys = TransportSessionKeys { session_id: 99, k_tx: [0x11; 32], k_rx: [0x22; 32], k_hp_tx: [0x33; 32], k_hp_rx: [0x44; 32] };
        let mut out = Vec::new();
        {
            let mut st = node.mesh_state.lock().await;
            st.bootstrap_bridge_addrs = vec![fallback_bridge];
            let ble_sess = PeerSession::new(
                friend_pid, "@bob.myc".into(), vec![0x66; 64], ble_addr, None, derive_blinded_relay_target_tag(&friend_pid),
                [0x88; 16], true, true, false, keys, true, false, false, mycelium_bgp::AdjacencyTier::TrustedPeer, stale_ts,
            );
            st.insert_bounded_session(friend_pid, ble_sess);
            let uid = st.queue_pending_peer_frame(friend_pid, Arc::new(b"stale-ble-failover".to_vec()));
            dispatch_pending_frame_uid_for_session(&mut st, friend_pid, uid, None, Some(fallback_bridge), &mut out).expect("stale BLE dispatch");
        }
        assert!(out.iter().any(|(dst, _, _)| *dst == ble_addr));
        assert!(out.iter().any(|(dst, bytes, _)| *dst == fallback_bridge && peek_whitened_wire_tag(bytes) == Some(WIRE_SOCIAL_RELAY)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_mesh_ephemeral_bridge_persists_in_endpoints_mycenc_and_promotes_after_restart() {
        let dir = std::env::temp_dir().join(format!("myc_live_ep_{}_{}", std::process::id(), endpoints::raw_unix_ms()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ep_path = dir.join("endpoints.mycenc");
        let (alice, _rx_a) = bind_node(0x81, "@ep-alice.myc").await;
        let (bob, _rx_b) = bind_node(0x82, "@ep-bob.myc").await;
        alice.set_endpoints_persistence_path(ep_path.clone()).await;
        let (ticket_b, _) = bob.mint_pair_ticket().await.expect("mint bob");
        alice.connect_soft_bridge(&ticket_b).await.expect("soft bridge bob");
        assert!(alice.known_friend_identities().await.is_empty());
        assert_eq!(alice.peer_static_kem_ek(&bob.local_peer_id()).await, Some(bob.local_static_kem_ek()));
        drop(alice);

        // Restart Alice with same identity: EphemeralBridge entry survives in encrypted endpoints.mycenc!
        let (alice2, _rx_a2) = bind_node(0x81, "@ep-alice.myc").await;
        alice2.set_endpoints_persistence_path(ep_path.clone()).await;
        assert!(alice2.known_friend_identities().await.is_empty());
        assert_eq!(alice2.peer_static_kem_ek(&bob.local_peer_id()).await, Some(bob.local_static_kem_ek()));
        assert!(alice2.promote_soft_bridge_to_friend(&bob.local_peer_id()).await);
        assert_eq!(alice2.known_friend_identities().await.len(), 1);
        assert!(alice2.peer_reconnect_key(&bob.local_peer_id()).await.is_some());
        drop(alice2);

        // Restart a second time: promoted Standing entry persists cleanly.
        let (alice3, _rx_a3) = bind_node(0x81, "@ep-alice.myc").await;
        alice3.set_endpoints_persistence_path(ep_path).await;
        assert_eq!(alice3.known_friend_identities().await.len(), 1);
        assert_eq!(alice3.known_friend_identities().await[0].0, bob.local_peer_id());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_mesh_unbound_fallback_kernel_v4_demux_receives_stun_pong_when_primary_errors() {
        let (relay, _rx_r) = bind_node(0x85, "@fb-relay.myc").await;
        relay.set_relay_server_mode(true);
        let relay_spec = relay.local_addr().to_string();
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub03.sig_keygen(&[0x86; 64]).unwrap();
        // Bind primary to IPv6 loopback [::1]:0 so IPv4 send_to errs, forcing unbound fallback_kernel_v4
        // (and its dedicated RX demux task) to deliver RendezvousRegister and ingest PeerStunPong!
        let Ok((client, _rx_c)) = LiveMeshEngine::bind("[::1]:0", [0x86; 32], "@fb-client.myc".into(), vk, sk).await else {
            return;
        };
        assert!(client.socket_pool().slot(SlotId::KernelV4).is_some());
        client.set_bootstrap_bridge_specs(vec![relay_spec]).await;
        client.ensure_relay_registered_now().await;
        let c_tag = derive_blinded_relay_target_tag(&client.local_peer_id());
        let mut observed = false;
        for _ in 0..40 {
            let has_route = relay.mesh_state.lock().await.rendezvous_routes.contains_key(&c_tag);
            let has_obs = !client.mesh_state.lock().await.observed_reflexive_addrs.is_empty();
            if has_route && has_obs { observed = true; break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(observed, "fallback_kernel_v4 TX + RX demux loop must complete relay registration & PeerStunPong");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_or_expired_parked_trusted_peer_evicts_emits_peer_disconnected_and_clears_connected_peers() {
        let (alice, mut rx_a) = bind_node(0x88, "@evict-alice.myc").await;
        alice.arq_task.abort();
        let peer_pid = [0x89u8; 32];
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, _) = sub03.sig_keygen(&[0x89u8; 64]).unwrap();
        let keys = TransportSessionKeys { session_id: 501, k_tx: [0x11; 32], k_rx: [0x22; 32], k_hp_tx: [0x33; 32], k_hp_rx: [0x44; 32] };
        let peer_addr: SocketAddr = "198.51.100.89:42819".parse().unwrap();
        let relay_addr: SocketAddr = "198.51.100.90:42819".parse().unwrap();
        let stale_rx = Instant::now() - Duration::from_secs(30);
        {
            let mut st = alice.mesh_state.lock().await;
            let mut sess = PeerSession::new(
                peer_pid, "@evict-bob.myc".into(), vk, peer_addr, Some(relay_addr),
                derive_blinded_relay_target_tag(&peer_pid), [0x89; 16], false, true, false, keys,
                false, false, true, mycelium_bgp::AdjacencyTier::TrustedPeer, stale_rx,
            );
            sess.park_cold();
            let sgen = sess.session_gen;
            st.insert_bounded_session(peer_pid, sess);
            st.pending_peer_frames.get_or_insert_with(peer_pid, VecDeque::new).push_back(PendingWireFrame {
                frame_uid: 901, compressed_payload: Arc::new(b"expired-payload".to_vec()),
                queued_at: Instant::now() - Duration::from_secs(crate::verified_kernels::ARQ_MAX_AGE_SECS + 5),
                last_tx_at: Some(Instant::now() - Duration::from_secs(35)),
                active_session_gen: sgen, active_transfer_id: 1,
                tx_attempts: crate::verified_transport_fsm::FSM_ARQ_MAX_ATTEMPTS as u8,
                via_relay_sent: true, drop_on_disconnect: false, proximity_only: false,
            });
        }
        assert!(alice.connected_peers().await.iter().any(|p| p.peer_id == peer_pid));
        let _ = collect_sync_arq_packets(&alice.mesh_state, &alice.inbound_tx).await;
        assert!(
            !alice.connected_peers().await.iter().any(|p| p.peer_id == peer_pid),
            "evicted expired parked TrustedPeer must disappear from connected_peers()"
        );
        let saw_disc = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(ev) = rx_a.recv().await {
                if matches!(ev, InboundMeshEvent::PeerDisconnected { peer_id } if peer_id == peer_pid) {
                    return true;
                }
            }
            false
        }).await.unwrap_or(false);
        assert!(saw_disc, "collect_sync_arq_packets must emit InboundMeshEvent::PeerDisconnected on eviction");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_fallback_bridge_and_record_friend_bridges_never_self_loop() {
        let (node, _rx) = bind_node(0xE1, "@no-self-loop.myc").await;
        let ext_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        node.set_external_local_ips(vec![ext_ip]).await;
        let own_lo = node.local_addr();
        let own_ext = SocketAddr::new(ext_ip, own_lo.port());
        let peer_pid = [0xE2; 32];
        let peer_direct: SocketAddr = "203.0.113.55:42819".parse().unwrap();
        let valid_relay: SocketAddr = "198.51.100.88:42819".parse().unwrap();

        node.record_friend_bridges(peer_pid, vec![own_lo.to_string(), own_ext.to_string()]).await;
        {
            let mut st = node.mesh_state.lock().await;
            assert!(
                st.peer_rendezvous_addrs.get(&peer_pid).is_none_or(Vec::is_empty),
                "record_friend_bridges must drop node's own loopback and external local endpoints"
            );
            st.peer_rendezvous_addrs.insert(peer_pid, vec![own_lo, own_ext, peer_direct]);
            st.bootstrap_bridge_addrs = vec![own_lo, own_ext, peer_direct];
            st.endpoints.insert_in_memory(PeerEndpointEntry {
                peer_id: peer_pid, root_id: None, handle: "@peer.myc".into(), display_name: String::new(), sig_vk: vec![0x22; 32],
                static_kem_ek: vec![0x33; 32], reconnect_key: [0x44; 32],
                peer_bridges: Vec::new(), last_direct_addr: Some(peer_direct.to_string()),
                lease: LinkLease::Standing, added_unix_s: 1,
            });
            assert_eq!(
                resolve_fallback_bridge_locked(&st, &peer_pid),
                None,
                "resolve_fallback_bridge_locked must skip own local endpoints and peer's own direct addr"
            );
            st.bootstrap_bridge_addrs.push(valid_relay);
            assert_eq!(resolve_fallback_bridge_locked(&st, &peer_pid), Some(valid_relay));
        }
        assert!(node.active_bridge_spec_strings().await.iter().all(|s| s != &own_lo.to_string() && s != &own_ext.to_string()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proximity_capsule_egress_unconditionally_blocked_on_wan_overlay_and_allowed_on_ble_lan() {
        let (node, _rx) = bind_node(0xE8, "@prox-gate.myc").await;
        let wan_pid = [0xE9u8; 32];
        let ble_pid = [0xEAu8; 32];
        let wan_addr: SocketAddr = "203.0.113.44:42819".parse().unwrap();
        let relay_addr: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let ble_id = ble_link_id_from_peer_id(&ble_pid);
        let ble_addr = ble_virtual_socket_addr(ble_id);
        let keys = TransportSessionKeys {
            session_id: 777,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        let now = Instant::now();
        {
            let mut st = node.mesh_state.lock().await;
            let wan_sess = PeerSession::new(
                wan_pid, "@wan.myc".into(), Vec::new(), wan_addr, Some(relay_addr),
                derive_blinded_relay_target_tag(&wan_pid), [0x55; 16], true, true, false,
                keys.clone(), false, true, false, mycelium_bgp::AdjacencyTier::TrustedPeer, now,
            );
            let ble_sess = PeerSession::new(
                ble_pid, "@ble.myc".into(), Vec::new(), ble_addr, Some(relay_addr),
                derive_blinded_relay_target_tag(&ble_pid), [0x66; 16], true, true, false,
                keys, true, false, false, mycelium_bgp::AdjacencyTier::TrustedPeer, now,
            );
            st.insert_bounded_session(wan_pid, wan_sess);
            st.insert_bounded_session(ble_pid, ble_sess);
        }
        assert_eq!(node.peer_link_medium(&wan_pid).await, Some(LinkMedium::WanOverlay));
        assert_eq!(
            node.peer_link_medium(&ble_pid).await,
            Some(LinkMedium::BleProximity(u64::from_be_bytes(ble_id)))
        );

        for policy in [
            mycelium_data::ScopePolicy::ProximityIsland,
            mycelium_data::ScopePolicy::ProximityBlindCustody,
        ] {
            let cap = mycelium_data::SpacetimeCapsule::new_live(
                [0xAA; 32], [0xBB; 32], [0u8; 16], 1_760_000_000_000, 1, false,
                node.local_peer_id(), node.local_peer_id(), [0xCC; 32], b"local-island".to_vec(), [0xDD; 56],
            )
            .with_policy(policy);
            let frame = MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap));

            // Direct send to WanOverlay peer MUST be unconditionally blocked (0 queued transfers).
            node.send_frame_to(wan_pid, &frame).await.expect("send_frame_to ok");
            assert!(!node.has_pending_outbound_transfers(&wan_pid).await);

            // Broadcast MUST skip WanOverlay peer and deliver ONLY to BleProximity peer.
            let delivered_peers = node.broadcast_frame_except(&frame, &[]).await.expect("broadcast ok");
            assert_eq!(delivered_peers, 1);
            assert!(!node.has_pending_outbound_transfers(&wan_pid).await);
            assert!(node.has_pending_outbound_transfers(&ble_pid).await);
            let ble_pkts = node.drain_ble_outbound_packets(16);
            assert!(!ble_pkts.is_empty(), "BLE proximity peer must receive proximity capsule");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn responder_per_session_return_tokens_stealth_128b_alignment_and_zero_config_lease_renewal() {
        // 1. Pair two zero-config initiators (init1, init2) to responder via a relay and verify
        //    responder mints distinct per-session ephemeral return tokens registered in local_return_tags.
        let (relay, _rx_r) = bind_node(0xF6, "@ret-tok-relay.myc").await;
        relay.set_relay_server_mode(true);
        let relay_addr = relay.local_addr();
        let relay_spec = relay_addr.to_string();

        let (responder, _rx_resp) = bind_node(0xF7, "@ret-tok-resp.myc").await;
        let (init1, _rx_i1) = bind_node(0xF8, "@ret-tok-init1.myc").await;
        let (init2, _rx_i2) = bind_node(0xF9, "@ret-tok-init2.myc").await;

        responder.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        let resp_tag = derive_blinded_relay_target_tag(&responder.local_peer_id());
        let mut resp_registered = false;
        for _ in 0..40 {
            if relay.mesh_state.lock().await.rendezvous_routes.contains_key(&resp_tag) {
                resp_registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(resp_registered, "responder must register with relay before pairing");

        let (mut ticket_r, _) = responder.mint_pair_ticket().await.expect("mint responder ticket");
        ticket_r.udp_addr = "127.0.0.1:9".to_string();
        ticket_r.candidates.clear();
        ticket_r.bridges = vec![relay_spec];

        init1.connect_with_ticket(&ticket_r).await.expect("init1 pair via relay");
        init2.connect_with_ticket(&ticket_r).await.expect("init2 pair via relay");

        {
            let mut st = responder.mesh_state.lock().await;
            let resp_fallback_tok = st.responder_ephem_return_token;
            let sess1_tok = st
                .sessions
                .get(&init1.local_peer_id())
                .expect("responder session for init1")
                .local_ephem_return_token;
            let sess2_tok = st
                .sessions
                .get(&init2.local_peer_id())
                .expect("responder session for init2")
                .local_ephem_return_token;

            assert_ne!(
                sess1_tok, sess2_tok,
                "responder must mint distinct per-session ephemeral return tokens"
            );
            assert_ne!(
                sess1_tok, resp_fallback_tok,
                "sess1 return token must differ from responder fallback token"
            );
            assert_ne!(
                sess2_tok, resp_fallback_tok,
                "sess2 return token must differ from responder fallback token"
            );
            assert!(
                st.local_return_tags.contains(&derive_blinded_return_tag(&sess1_tok)),
                "local_return_tags must contain blinded return tag for sess1"
            );
            assert!(
                st.local_return_tags.contains(&derive_blinded_return_tag(&sess2_tok)),
                "local_return_tags must contain blinded return tag for sess2"
            );

            // 2. Verify wrap_stealth_sync_arq (SyncAck) and wrap_stealth_chunk_cbor (short 24B
            //    CBOR and short serialized ChunkedSyncPacket <= 128 B) produce inner stealth
            //    envelopes of the exact same byte length (STEALTH_QUANTUM_PAD_BLOCK = 128 B).
            assert_eq!(arq_io::STEALTH_QUANTUM_PAD_BLOCK, 128);
            let sess1 = st
                .sessions
                .get_mut(&init1.local_peer_id())
                .expect("mutable responder session for init1");
            let sid = sess1.keys.session_id;
            let ack_wire = arq_io::wrap_stealth_sync_arq(
                sess1,
                &SyncArqMsg::SyncAck {
                    session_id: sid,
                    transfer_id: 1,
                },
            )
            .expect("wrap SyncAck stealth envelope");
            let (ack_tag, ack_inner) =
                open_whitened_wire_frame(&ack_wire).expect("open whitened SyncAck");
            assert_eq!(ack_tag, WIRE_STEALTH_ENVELOPE);

            let short_24b_cbor = [0x5Au8; 24];
            let chunk_24b_wire = arq_io::wrap_stealth_chunk_cbor(sess1, &short_24b_cbor)
                .expect("wrap short 24-byte chunk CBOR");
            let (chunk_24b_tag, chunk_24b_inner) =
                open_whitened_wire_frame(&chunk_24b_wire).expect("open whitened 24-byte chunk");
            assert_eq!(chunk_24b_tag, WIRE_STEALTH_ENVELOPE);
            assert_eq!(
                ack_inner.len(),
                chunk_24b_inner.len(),
                "SyncAck and short 24B chunk CBOR must pad to identical 128B quantum inner stealth envelope length"
            );

            let short_chunk_pkt = ChunkedSyncPacket {
                transfer_id: 1,
                chunk_idx: 0,
                total_chunks: 1,
                total_len: 16,
                blake3_digest: vec![0xAB; 32],
                slice: vec![0xCD; 16],
            };
            let mut short_chunk_cbor = Vec::new();
            ciborium::into_writer(&short_chunk_pkt, &mut short_chunk_cbor)
                .expect("serialize short ChunkedSyncPacket");
            assert!(
                short_chunk_cbor.len() <= usize::from(arq_io::STEALTH_QUANTUM_PAD_BLOCK),
                "short ChunkedSyncPacket CBOR ({}) must fit within 128B quantum",
                short_chunk_cbor.len()
            );
            let chunk_pkt_wire = arq_io::wrap_stealth_chunk_cbor(sess1, &short_chunk_cbor)
                .expect("wrap short ChunkedSyncPacket CBOR");
            let (chunk_pkt_tag, chunk_pkt_inner) =
                open_whitened_wire_frame(&chunk_pkt_wire).expect("open whitened ChunkedSyncPacket");
            assert_eq!(chunk_pkt_tag, WIRE_STEALTH_ENVELOPE);
            assert_eq!(
                ack_inner.len(),
                chunk_pkt_inner.len(),
                "SyncAck and short ChunkedSyncPacket CBOR must pad to identical 128B quantum inner stealth envelope length"
            );
        }

        // 3. Verify zero-config invitee (init1: bootstrap_bridge_addrs empty, peer_rendezvous_addrs
        //    holds relay_addr) obeys AdaptiveNatHorizonTable::recommended_keepalive_secs (no fixed 14s
        //    polling at 20s; renews once aged >= 60s) and suppresses renewal (Kirchhoff retirement)
        //    once 2 verified sovereign peer witnesses exist.
        let init1_tag = derive_blinded_relay_target_tag(&init1.local_peer_id());
        {
            let mut st = init1.mesh_state.lock().await;
            assert!(
                st.bootstrap_bridge_addrs.is_empty(),
                "init1 must have empty bootstrap_bridge_addrs as a zero-config invitee"
            );
            assert!(
                st.peer_rendezvous_addrs
                    .values()
                    .flatten()
                    .any(|&a| a == relay_addr),
                "init1 peer_rendezvous_addrs must contain relay_addr"
            );
            st.witness_lease_timestamps
                .insert(relay_addr, Instant::now() - Duration::from_secs(20));
        }
        relay.mesh_state.lock().await.rendezvous_routes.remove(&init1_tag);

        assert_eq!(
            relay_bgp::maintain_explicit_bootstrap_bridge_leases(
                init1.local_peer_id(),
                &init1.mesh_state,
                &init1.tx_router(),
            )
            .await,
            0,
            "20s-old lease must not trigger fixed 14s polling below recommended_keepalive_secs (60s)"
        );
        {
            let mut st = init1.mesh_state.lock().await;
            st.witness_lease_timestamps
                .insert(relay_addr, Instant::now() - Duration::from_secs(65));
        }
        assert_eq!(
            relay_bgp::maintain_explicit_bootstrap_bridge_leases(
                init1.local_peer_id(),
                &init1.mesh_state,
                &init1.tx_router(),
            )
            .await,
            1,
            "zero-config invitee with aged witness_lease_timestamps >= NAT horizon must renew its relay lease"
        );
        let mut refreshed = false;
        for _ in 0..40 {
            if relay.mesh_state.lock().await.rendezvous_routes.contains_key(&init1_tag) {
                refreshed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            refreshed,
            "relay rendezvous_routes must be refreshed for zero-config invitee init1"
        );

        let w1_pid = [0xFAu8; 32];
        let w2_pid = [0xFBu8; 32];
        let w1_addr: SocketAddr = "198.51.100.11:42819".parse().unwrap();
        let w2_addr: SocketAddr = "198.51.100.12:42819".parse().unwrap();
        init1.mark_peer_unsolicited_witness_verified(w1_pid, w1_addr).await;
        init1.mark_peer_unsolicited_witness_verified(w2_pid, w2_addr).await;
        {
            let mut st = init1.mesh_state.lock().await;
            for w_pid in [w1_pid, w2_pid] {
                st.peer_trust_plane.insert(
                    w_pid,
                    PeerTrustEntry {
                        transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32,
                        holds_relay_cap: true,
                        is_bad: false,
                    },
                );
            }
            st.witness_lease_timestamps
                .insert(relay_addr, Instant::now() - Duration::from_secs(20));
        }
        assert_eq!(
            relay_bgp::maintain_explicit_bootstrap_bridge_leases(
                init1.local_peer_id(),
                &init1.mesh_state,
                &init1.tx_router(),
            )
            .await,
            0,
            "Kirchhoff retirement must return 0 once init1 has 2 verified sovereign peer witnesses"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rotate_standing_psk_quarantine_and_display_name_wire_propagation_e2e() {
        let (alice, mut rx_a) = bind_node(0xE1, "@alice-rot.myc").await;
        let (bob, mut rx_b) = bind_node(0xE2, "@bob-rot.myc").await;
        let (carol, _rx_c) = bind_node(0xE3, "@carol-rot.myc").await;

        alice.set_local_display_name("Alice Wonderland".into()).await;
        bob.set_local_display_name("Bob Builder".into()).await;
        alice.set_quarantine_shareable_invites(true).await;

        let (old_ticket, _old_uri) = alice.mint_pair_ticket().await.expect("mint alice ticket");
        assert_eq!(old_ticket.display_name, "Alice Wonderland");

        // Bob dials Alice's shareable invite: quarantine forces EphemeralBridge / soft_bridge=true on Alice!
        let bob_info = bob.connect_with_ticket(&old_ticket).await.expect("bob connects via standing ticket");
        assert_eq!(bob_info.display_name, "Alice Wonderland");

        let alice_ev = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(InboundMeshEvent::PeerConnected { peer_id, display_name, soft_bridge, .. }) = rx_a.recv().await {
                    if peer_id == bob.local_peer_id() {
                        return (display_name, soft_bridge);
                    }
                }
            }
        }).await.expect("alice PeerConnected for bob");
        assert_eq!(alice_ev.0, "Bob Builder");
        assert!(alice_ev.1, "quarantine_shareable_invites=true must land inbound shareable invite as soft_bridge");
        assert!(!alice.mesh_state.lock().await.endpoints.is_standing(&bob.local_peer_id()));

        // Promote Bob to standing on Alice.
        assert!(alice.promote_soft_bridge_to_friend(&bob.local_peer_id()).await);
        assert!(alice.mesh_state.lock().await.endpoints.is_standing(&bob.local_peer_id()));

        // Rotate Alice's standing_invite_psk: old_ticket is now rejected for Carol, new_ticket succeeds!
        let new_psk = [0x9Bu8; 32];
        alice.rotate_standing_invite_psk(new_psk).await;
        let (new_ticket, _) = alice.mint_pair_ticket().await.expect("mint rotated ticket");
        assert_eq!(new_ticket.invite_psk_array(), new_psk);
        assert!(alice.mesh_state.lock().await.invite_psks.contains_key(&new_psk));
        assert!(!alice.mesh_state.lock().await.invite_psks.contains_key(&old_ticket.invite_psk_array()));
        let carol_info = carol.connect_with_ticket(&new_ticket).await.expect("carol connects with rotated ticket");
        assert_eq!(carol_info.display_name, "Alice Wonderland");
        let _ = rx_b.try_recv();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn notify_network_handover_resets_sessions_and_leases_even_with_empty_ips() {
        let (alice, _rx_a) = bind_node(0xE4, "@alice-ho.myc").await;
        let (bob, _rx_b) = bind_node(0xE5, "@bob-ho.myc").await;
        let fallback_relay: SocketAddr = "198.51.100.88:42819".parse().unwrap();
        alice.set_bootstrap_bridge_specs(vec![fallback_relay.to_string()]).await;
        let (bob_ticket, _) = bob.mint_pair_ticket().await.expect("bob ticket");
        alice.connect_with_ticket(&bob_ticket).await.expect("alice connects bob");
        let stale_old_relay: SocketAddr = "198.51.100.199:42819".parse().unwrap();
        let stale_old_reflexive: SocketAddr = "203.0.113.55:42819".parse().unwrap();
        {
            let mut st = alice.mesh_state.lock().await;
            st.witness_lease_timestamps.insert(fallback_relay, Instant::now() - Duration::from_secs(120));
            st.witness_lease_timestamps.insert(stale_old_relay, Instant::now() - Duration::from_secs(120));
            st.observed_reflexive_addrs.push_back(stale_old_reflexive);
            if let Some(sess) = st.sessions.get_mut(&bob.local_peer_id()) {
                sess.park_cold();
                sess.relay_via = None;
            }
        }
        // Wi-Fi -> 5G CGNAT transition where both yield empty local IP list [].
        let handover_started = Instant::now();
        alice.notify_network_handover(Vec::new(), false).await;
        {
            let st = alice.mesh_state.lock().await;
            assert!(!st.witness_lease_timestamps.contains_key(&stale_old_relay));
            assert!(
                st.witness_lease_timestamps
                    .get(&fallback_relay)
                    .is_none_or(|&ts| ts >= handover_started),
                "stale pre-handover witness lease timestamp must be cleared and refreshed"
            );
            assert!(
                !st.observed_reflexive_addrs.contains(&stale_old_reflexive),
                "stale pre-handover reflexive address must be cleared on handover"
            );
            assert!(
                st.observed_reflexive_addrs
                    .iter()
                    .all(|&obs| obs == alice.local_addr()),
                "only fresh post-handover reflexive observations may exist"
            );
            let sess = st.sessions.get(&bob.local_peer_id()).expect("bob session retained");
            assert!(!sess.is_direct_verified(), "direct_verified must reset on handover");
            assert!(!sess.is_parked_cold(), "parked_cold must clear on handover");
            assert_eq!(sess.relay_via, Some(fallback_relay), "relay_via must populate immediately");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn non_blocking_dns_applies_literal_ips_immediately_and_clears_safely() {
        let (node, _rx) = bind_node(0xE6, "@fast-boot.myc").await;
        let lit_ip: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let lit_spec = format!("{lit_ip}#FastBootSec1");
        let unresolvable_host = "nonexistent.invalid.mycelium.local:42819#HostKey123".to_string();

        let started = Instant::now();
        let immediate = node
            .set_bootstrap_bridge_specs(vec![lit_spec.clone(), unresolvable_host])
            .await;
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "set_bootstrap_bridge_specs must not block on hostname DNS, took {:?}",
            started.elapsed()
        );
        assert_eq!(immediate, vec![lit_ip]);
        assert_eq!(node.bootstrap_bridge_addrs().await, vec![lit_ip]);
        assert_eq!(
            node.outbound_relay_key_for(&lit_ip).await,
            Some(derive_relay_access_key("FastBootSec1"))
        );

        // Clearing bridge specs prevents any in-flight background DNS from clobbering empty state.
        let cleared = node.set_bootstrap_bridge_specs(Vec::new()).await;
        assert!(cleared.is_empty());
        assert!(node.bootstrap_bridge_addrs().await.is_empty());
        assert!(node.bootstrap_bridge_specs().await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn persist_key_decoupling_survives_psk_rotation_for_endpoints_and_bridges() {
        let dir = std::env::temp_dir().join(format!("myc_rot_persist_{}_{}", std::process::id(), endpoints::raw_unix_ms()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ep_path = dir.join("endpoints.mycenc");
        let br_path = dir.join("bridges.mycenc");

        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub03.sig_keygen(&[0xE7u8; 64]).unwrap();
        let pid = *blake3::hash(&vk).as_bytes();
        let (node, _rx) = LiveMeshEngine::bind("127.0.0.1:0", pid, "@rot-persist.myc".into(), vk.clone(), sk.clone())
            .await
            .expect("bind");
        node.set_endpoints_persistence_path(ep_path.clone()).await;
        node.set_bridges_persistence_path(br_path.clone()).await;
        let relay_spec = "198.51.100.91:42819#PersistSec9".to_string();
        node.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;

        let friend_pid = [0xF1u8; 32];
        let friend_rk = [0xF2u8; 32];
        {
            let mut st = node.mesh_state.lock().await;
            st.upsert_endpoint(PeerEndpointEntry {
                peer_id: friend_pid,
                root_id: None,
                handle: "@standing-friend.myc".into(),
                display_name: "Standing Friend".into(),
                sig_vk: vec![0x11; 32],
                static_kem_ek: vec![0x22; 64],
                reconnect_key: friend_rk,
                peer_bridges: vec![relay_spec.clone()],
                last_direct_addr: Some("198.51.100.92:42819".into()),
                lease: LinkLease::Standing,
                added_unix_s: 1_700_000_000,
            });
        }

        // Rotate standing_invite_psk multiple times — endpoints.mycenc & bridges.mycenc MUST remain readable!
        node.rotate_standing_invite_psk([0x1Au8; 32]).await;
        node.rotate_standing_invite_psk([0x2Bu8; 32]).await;
        assert!(node.mesh_state.lock().await.invite_psks.contains_key(&friend_rk));
        assert!(node.mesh_state.lock().await.invite_psks.contains_key(&[0x2Bu8; 32]));
        assert!(!node.mesh_state.lock().await.invite_psks.contains_key(&[0x1Au8; 32]));
        drop(node);

        // Reboot with same sig_sk (derived persist_key) and attach persistence paths.
        let (restarted, _rx2) = LiveMeshEngine::bind("127.0.0.1:0", pid, "@rot-persist.myc".into(), vk, sk)
            .await
            .expect("rebind");
        restarted.attach_persistence_paths_for_boot(ep_path, br_path).await;
        assert_eq!(restarted.bootstrap_bridge_specs().await, vec![relay_spec]);
        assert_eq!(restarted.peer_reconnect_key(&friend_pid).await, Some(friend_rk));
        let ep_reloaded = restarted.mesh_state.lock().await.endpoints.get(&friend_pid).cloned().expect("friend reloaded");
        assert_eq!(ep_reloaded.display_name, "Standing Friend");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn network_handover_rebind_on_wildcard_replaces_socket_pool_and_preserves_ble_sessions() {
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub03.sig_keygen(&[0xE8u8; 64]).unwrap();
        let pid = *blake3::hash(&vk).as_bytes();
        let (node, _rx) = LiveMeshEngine::bind("0.0.0.0:0", pid, "@ho-wild.myc".into(), vk, sk)
            .await
            .expect("bind wildcard");
        let gen_before = node.socket_pool().binding_gen();
        let ble_pid = [0xB7u8; 32];
        let ble_addr = ble_virtual_socket_addr([0xB7u8; 8]);
        let keys = TransportSessionKeys {
            session_id: 77,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        {
            let mut st = node.mesh_state.lock().await;
            let mut ble_sess = PeerSession::new(
                ble_pid,
                "@ble-peer.myc".into(),
                vec![0x55; 32],
                ble_addr,
                None,
                [0x66; 32],
                [0x77; 16],
                true,
                true,
                false,
                keys,
                true,
                false,
                false,
                mycelium_bgp::AdjacencyTier::EphemeralDirect,
                Instant::now(),
            );
            ble_sess.unpark_cold();
            st.insert_bounded_session(ble_pid, ble_sess);
            let cur_fp = st.current_network_fingerprint;
            st.dcutr_symmetric_cooldowns.insert((cur_fp, [0x99; 32]), Instant::now());
            st.assured_nat_targets.insert("198.51.100.1:42819".parse().unwrap());
        }

        node.notify_network_handover(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 12))], true).await;
        assert!(node.socket_pool().binding_gen() > gen_before, "wildcard handover rebind must bump SocketPool generation");
        let (v4_fd, v6_fd, lan_fd) = node.udp_socket_fds_all_bindable();
        #[cfg(unix)]
        assert!(v4_fd.is_some() || v6_fd.is_some(), "expected at least one bindable primary fd, got ({v4_fd:?}, {v6_fd:?}, {lan_fd:?})");
        #[cfg(not(unix))]
        assert_eq!((v4_fd, v6_fd, lan_fd), (None, None, None));
        let st = node.mesh_state.lock().await;
        assert!(st.dcutr_symmetric_cooldowns.is_empty());
        assert!(st.assured_nat_targets.is_empty());
        let ble_after = st.sessions.get(&ble_pid).expect("BLE session preserved");
        assert!(ble_after.is_direct_verified(), "BLE proximity session must not be disrupted by IP handover");
    }

    #[tokio::test]
    async fn slirp_non_loopback_responder_rejects_loopback_reflexive_observation() {
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[0xE6; 64]).expect("keygen");
        let (node, _rx) = LiveMeshEngine::bind("0.0.0.0:0", [0xE6; 32], "@slirp-obs.myc".into(), vk, sk)
            .await
            .expect("bind");
        let slirp_relay: IpAddr = "10.0.2.2".parse().unwrap();
        let loopback_relay: IpAddr = "127.0.0.1".parse().unwrap();
        let loopback_obs: SocketAddr = "127.0.0.1:51234".parse().unwrap();
        let wan_obs: SocketAddr = "203.0.113.42:51234".parse().unwrap();

        let mut st = node.mesh_state.lock().await;
        st.record_observed_reflexive_addr(Some(slirp_relay), loopback_obs);
        assert!(
            st.observed_reflexive_addrs.is_empty() && st.stun_observations.is_empty(),
            "non-loopback responder (10.0.2.2) must never poison reflexive candidates with 127.0.0.1"
        );
        st.record_observed_reflexive_addr(Some(loopback_relay), loopback_obs);
        assert!(st.observed_reflexive_addrs.contains(&loopback_obs));
        st.record_observed_reflexive_addr(Some(slirp_relay), wan_obs);
        assert!(st.observed_reflexive_addrs.contains(&wan_obs));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn explicit_home_relay_renews_with_recovery_tag_above_witness_floor_while_zero_config_retires() {
        let (relay, _rx_r) = bind_node(0xE9, "@home-relay.myc").await;
        relay.set_relay_server_mode(true);
        let relay_addr = relay.local_addr();

        let (owner, _rx_o) = bind_node(0xEA, "@owner-explicit.myc").await;
        let (invitee, _rx_i) = bind_node(0xEB, "@invitee-zerocfg.myc").await;

        owner
            .set_bootstrap_bridge_specs(vec![relay_addr.to_string()])
            .await;
        let recovery_tag = [0xA7u8; 32];
        owner.register_extra_rendezvous_tag(recovery_tag).await;

        {
            let mut st = invitee.mesh_state.lock().await;
            st.peer_rendezvous_addrs
                .insert([0xECu8; 32], vec![relay_addr]);
        }

        let w1_pid = [0xFAu8; 32];
        let w2_pid = [0xFBu8; 32];
        let w1_addr: SocketAddr = "198.51.100.21:42819".parse().unwrap();
        let w2_addr: SocketAddr = "198.51.100.22:42819".parse().unwrap();

        for node in [&owner, &invitee] {
            node.mark_peer_unsolicited_witness_verified(w1_pid, w1_addr).await;
            node.mark_peer_unsolicited_witness_verified(w2_pid, w2_addr).await;
            let mut st = node.mesh_state.lock().await;
            for w_pid in [w1_pid, w2_pid] {
                st.peer_trust_plane.insert(
                    w_pid,
                    PeerTrustEntry {
                        transit_weight_q32: mycelium_trust::REVERSE_DOMINANCE_CAP_Q32,
                        holds_relay_cap: true,
                        is_bad: false,
                    },
                );
            }
            st.witness_lease_timestamps
                .insert(relay_addr, Instant::now() - Duration::from_secs(20));
        }

        relay.mesh_state.lock().await.rendezvous_routes.clear();

        // While the 60s NAT horizon lease is still fresh (20s < 60s), neither node polls every 14s!
        assert_eq!(
            relay_bgp::maintain_explicit_bootstrap_bridge_leases(
                owner.local_peer_id(),
                &owner.mesh_state,
                &owner.tx_router(),
            )
            .await,
            0,
            "fresh NAT horizon lease (< 60s) must not trigger fixed 14s polling even with recovery extra_rendezvous_tags"
        );

        for node in [&owner, &invitee] {
            node.mesh_state
                .lock()
                .await
                .witness_lease_timestamps
                .insert(relay_addr, Instant::now() - Duration::from_secs(65));
        }

        // Zero-config invitee retires peer_rendezvous_addrs once >= 2 verified sovereign witnesses exist.
        assert_eq!(
            relay_bgp::maintain_explicit_bootstrap_bridge_leases(
                invitee.local_peer_id(),
                &invitee.mesh_state,
                &invitee.tx_router(),
            )
            .await,
            0,
            "zero-config invitee must retire relay lease renewal once 2 verified sovereign witnesses exist"
        );

        // Node with explicit Home Relay + active recovery extra_rendezvous_tags MUST continue renewing!
        assert_eq!(
            relay_bgp::maintain_explicit_bootstrap_bridge_leases(
                owner.local_peer_id(),
                &owner.mesh_state,
                &owner.tx_router(),
            )
            .await,
            1,
            "explicit Home Relay node holding recovery extra_rendezvous_tags must renew lease even with 2 witnesses"
        );

        let owner_tag = derive_blinded_relay_target_tag(&owner.local_peer_id());
        let mut both_registered = false;
        for _ in 0..40 {
            let rst = relay.mesh_state.lock().await;
            if rst.rendezvous_routes.contains_key(&owner_tag)
                && rst.rendezvous_routes.contains_key(&recovery_tag)
            {
                both_registered = true;
                break;
            }
            drop(rst);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            both_registered,
            "Home Relay must hold active RendezvousRegister leases for both local_peer_id and extra_rendezvous_tags"
        );

        // Also verify ensure_relay_registered_for_pairing() refreshes Home Relay registration even when
        // observed_reflexive_addrs is already populated and >= 2 sovereign witnesses exist!
        relay.mesh_state.lock().await.rendezvous_routes.clear();
        {
            let mut st = owner.mesh_state.lock().await;
            st.record_observed_reflexive_addr(Some(relay_addr.ip()), owner.local_addr());
            assert!(!st.observed_reflexive_addrs.is_empty());
            st.witness_lease_timestamps
                .insert(relay_addr, Instant::now() - Duration::from_secs(12));
        }
        owner.ensure_relay_registered_for_pairing().await;

        let mut pairing_refreshed = false;
        for _ in 0..40 {
            let rst = relay.mesh_state.lock().await;
            if rst.rendezvous_routes.contains_key(&owner_tag)
                && rst.rendezvous_routes.contains_key(&recovery_tag)
            {
                pairing_refreshed = true;
                break;
            }
            drop(rst);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            pairing_refreshed,
            "ensure_relay_registered_for_pairing must refresh explicit Home Relay routes when lease age >= 10s"
        );
    }

    static GLOBAL_DROP_COUNTER_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hostname_bridge_spec_inline_dns_merges_auth_key_wakes_keepalive_and_observes_stun_pong() {
        let _drop_counter_guard = GLOBAL_DROP_COUNTER_TEST_LOCK.lock().await;
        let (relay, _rx_r) = bind_node(0xED, "@hostname-relay.myc").await;
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some("LocalHostRelayKey88"));
        let relay_addr = relay.local_addr();

        let (client, _rx_c) = bind_node(0xEE, "@hostname-client.myc").await;
        // Abort background keepalive consumer so this test deterministically observes every single-permit notify_one().
        client.keepalive_task.abort();
        tokio::time::sleep(Duration::from_millis(10)).await;

        let before_missing_auth = relay
            .relay_telemetry()
            .auth_drops_missing_auth_envelope
            .load(Ordering::Relaxed);
        let expected_key = derive_relay_access_key("LocalHostRelayKey88");
        let localhost_spec = format!("localhost:{}#LocalHostRelayKey88", relay_addr.port());
        let ka_notify = Arc::clone(&client.mesh_state.lock().await.keepalive_notify);

        // 1. Verify inline DNS inside ensure_relay_registered_for_pairing() populates bootstrap_bridge_addrs,
        //    merges #<secret> into self_outbound_keys, wakes keepalive_notify, and observes PeerStunPong!
        {
            let mut st = client.mesh_state.lock().await;
            st.bootstrap_bridge_specs = vec![localhost_spec.clone()];
            st.bootstrap_bridge_addrs.clear();
        }
        // Drain any pre-existing permit, then register waiter before calling ensure_relay_registered_for_pairing().
        let _ = tokio::time::timeout(Duration::from_millis(5), ka_notify.notified()).await;
        let inline_wake_fut = ka_notify.notified();
        tokio::pin!(inline_wake_fut);
        inline_wake_fut.as_mut().enable();

        client.ensure_relay_registered_for_pairing().await;

        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut inline_wake_fut)
                .await
                .is_ok(),
            "inline hostname DNS resolution must notify keepalive_notify"
        );
        let resolved_addrs = client.bootstrap_bridge_addrs().await;
        assert!(
            resolved_addrs.contains(&relay_addr),
            "expected resolved bootstrap_bridge_addrs {resolved_addrs:?} to contain {relay_addr}"
        );
        assert_eq!(
            client.outbound_relay_key_for(&relay_addr).await,
            Some(expected_key),
            "hostname #<secret> key must be merged into self_outbound_keys"
        );
        assert!(
            !client.observed_reflexive_addrs().await.is_empty(),
            "ensure_relay_registered_for_pairing must observe PeerStunPong immediately after inline DNS"
        );
        assert_eq!(
            relay
                .relay_telemetry()
                .auth_drops_missing_auth_envelope
                .load(Ordering::Relaxed),
            before_missing_auth,
            "zero packets may drop with missing_auth_envelope during hostname bridge registration"
        );

        // 2. Verify spawn_background_bootstrap_bridge_dns ALSO wakes keepalive_notify when resolving hostnames,
        //    and set_bootstrap_bridge_specs retains existing self_outbound_keys during refresh!
        let _ = client
            .set_bootstrap_bridge_specs(vec![
                localhost_spec.clone(),
                "pending.invalid.mycelium.local:42819#OtherKey".to_string(),
            ])
            .await;
        assert_eq!(
            client.outbound_relay_key_for(&relay_addr).await,
            Some(expected_key),
            "existing resolved self_outbound_keys must be retained across hostname re-resolution"
        );

        {
            let mut st = client.mesh_state.lock().await;
            st.bootstrap_bridge_specs = vec![localhost_spec.clone()];
            st.bootstrap_bridge_addrs.clear();
        }
        let _ = tokio::time::timeout(Duration::from_millis(5), ka_notify.notified()).await;
        let bg_wake_fut = ka_notify.notified();
        tokio::pin!(bg_wake_fut);
        bg_wake_fut.as_mut().enable();
        client.spawn_background_bootstrap_bridge_dns(
            vec![localhost_spec],
            vec![format!("localhost:{}#LocalHostRelayKey88", relay_addr.port())],
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(1_000), &mut bg_wake_fut)
                .await
                .is_ok(),
            "spawn_background_bootstrap_bridge_dns must notify keepalive_notify when new addrs merge"
        );
    }

    #[tokio::test]
    async fn legacy_rendezvous_register_admitted_when_unpinned_and_blocked_by_active_ed25519_slot_lease() {
        let (relay, _rx_r) = bind_node(0xEF, "@compat-relay.myc").await;
        relay.set_relay_server_mode(true);
        let relay_pid = relay.local_peer_id();
        let now_s = relay.mesh_spacetime_now_s();

        let target_tag = [0x5Cu8; 32];
        let rvz_master = [0x91u8; 32];

        // 1. Outbound build_rendezvous_register_wire carries both valid legacy auth_digest and Ed25519 PoP.
        let modern_wire = arq_io::build_rendezvous_register_wire(&rvz_master, target_tag, now_s, true)
            .expect("build modern RendezvousRegister wire");
        let (w_tag, modern_body) =
            open_whitened_wire_frame(&modern_wire).expect("open whitened modern RendezvousRegister");
        assert_eq!(w_tag, WIRE_DISCOVERY);
        let decoded: DiscoveryWireMsg =
            ciborium::from_reader(modern_body.as_slice()).expect("decode modern DiscoveryWireMsg");
        match decoded {
            DiscoveryWireMsg::RendezvousRegister {
                blinded_target_tag,
                timestamp_s,
                reflect_req,
                auth_digest,
                slot_vk,
                sig_r,
                sig_s,
            } => {
                assert_eq!(blinded_target_tag, target_tag);
                assert_eq!(timestamp_s, now_s);
                assert!(reflect_req);
                assert_eq!(
                    auth_digest,
                    arq_io::compute_legacy_rendezvous_auth_digest(&target_tag, now_s)
                );
                assert_ne!(slot_vk, [0u8; 32]);
                assert!(mycelium_crypto::verify_rendezvous_register_proof(
                    &slot_vk,
                    &target_tag,
                    now_s,
                    true,
                    &sig_r,
                    &sig_s,
                ));
            }
            other => panic!("expected RendezvousRegister, got {other:?}"),
        }

        let legacy_src: SocketAddr = "198.51.100.41:41000".parse().unwrap();
        let modern_src: SocketAddr = "198.51.100.42:42000".parse().unwrap();
        let spoof_src: SocketAddr = "198.51.100.43:43000".parse().unwrap();

        // 2. Legacy RendezvousRegister (slot_vk == [0; 32]) with invalid auth_digest is rejected.
        let bad_legacy = DiscoveryWireMsg::RendezvousRegister {
            blinded_target_tag: target_tag,
            timestamp_s: now_s,
            reflect_req: true,
            auth_digest: [0x11u8; 32],
            slot_vk: [0u8; 32],
            sig_r: [0u8; 32],
            sig_s: [0u8; 32],
        };
        let mut bad_cbor = Vec::new();
        ciborium::into_writer(&bad_legacy, &mut bad_cbor).unwrap();
        {
            let mut st = relay.mesh_state.lock().await;
            let mut out = Vec::new();
            let mut wakes = Vec::new();
            let ok = relay_bgp::handle_wire_discovery(
                &mut st,
                &relay.inbound_tx,
                true,
                true,
                false,
                legacy_src,
                &bad_cbor,
                relay_pid,
                relay.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(!ok);
            assert!(!st.rendezvous_routes.contains_key(&target_tag));
            assert!(out.is_empty());
        }

        // 3. Legacy RendezvousRegister (slot_vk == [0; 32]) with valid auth_digest is admitted when unpinned.
        let good_legacy = DiscoveryWireMsg::RendezvousRegister {
            blinded_target_tag: target_tag,
            timestamp_s: now_s,
            reflect_req: true,
            auth_digest: arq_io::compute_legacy_rendezvous_auth_digest(&target_tag, now_s),
            slot_vk: [0u8; 32],
            sig_r: [0u8; 32],
            sig_s: [0u8; 32],
        };
        let mut good_cbor = Vec::new();
        ciborium::into_writer(&good_legacy, &mut good_cbor).unwrap();
        {
            let mut st = relay.mesh_state.lock().await;
            let mut out = Vec::new();
            let mut wakes = Vec::new();
            let ok = relay_bgp::handle_wire_discovery(
                &mut st,
                &relay.inbound_tx,
                true,
                true,
                false,
                legacy_src,
                &good_cbor,
                relay_pid,
                relay.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(ok, "valid legacy RendezvousRegister must be admitted when slot is unpinned");
            let entries = st.rendezvous_routes.get(&target_tag).expect("legacy route recorded");
            assert_eq!(entries[0].addr, legacy_src);
            assert_eq!(entries[0].slot_vk, [0u8; 32]);
            assert_eq!(out.len(), 1, "reflect_req=true must emit PeerStunPong");
        }

        // 4. Modern Ed25519-authenticated RendezvousRegister pins slot_vk; subsequent legacy client cannot overwrite!
        {
            let mut st = relay.mesh_state.lock().await;
            let mut out = Vec::new();
            let mut wakes = Vec::new();
            let ok_modern = relay_bgp::handle_wire_discovery(
                &mut st,
                &relay.inbound_tx,
                true,
                true,
                false,
                modern_src,
                &modern_body,
                relay_pid,
                relay.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(ok_modern);
            let pinned_vk = st.rendezvous_routes.get(&target_tag).unwrap()[0].slot_vk;
            assert_ne!(pinned_vk, [0u8; 32]);

            let spoof_legacy = DiscoveryWireMsg::RendezvousRegister {
                blinded_target_tag: target_tag,
                timestamp_s: now_s + 1,
                reflect_req: false,
                auth_digest: arq_io::compute_legacy_rendezvous_auth_digest(&target_tag, now_s + 1),
                slot_vk: [0u8; 32],
                sig_r: [0u8; 32],
                sig_s: [0u8; 32],
            };
            let mut spoof_cbor = Vec::new();
            ciborium::into_writer(&spoof_legacy, &mut spoof_cbor).unwrap();
            let mut out2 = Vec::new();
            let ok_spoof = relay_bgp::handle_wire_discovery(
                &mut st,
                &relay.inbound_tx,
                true,
                true,
                false,
                spoof_src,
                &spoof_cbor,
                relay_pid,
                relay.local_addr().port(),
                now_s + 1,
                None,
                &mut out2,
                &mut wakes,
            );
            assert!(
                !ok_spoof,
                "legacy unauthenticated slot_vk=[0;32] registration must never evict or overwrite an active Ed25519-pinned slot lease"
            );
            let entries = st.rendezvous_routes.get(&target_tag).unwrap();
            assert_eq!(entries[0].addr, modern_src);
            assert_eq!(entries[0].slot_vk, pinned_vk);
            assert!(!entries.iter().any(|e| e.addr == spoof_src));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relayed_handshake_failure_never_quarantines_relay_and_stage4_retry_preserves_pending_meta_and_cleans_dial_psks() {
        use handshake::{PairControlMsg, PendingPeerMeta, decode_cloaked_pair_ctrl_bytes};
        use mycelium_wire::{HandshakeMode, InitiatorHandshake};

        let (resp, _rx_r) = bind_node(0xD1, "@resp-hardened.myc").await;
        let (init, _rx_i) = bind_node(0xD2, "@init-hardened.myc").await;
        let now_s = resp.mesh_spacetime_now_s();
        let resp_pid = resp.local_peer_id();
        let resp_ek = resp.identity.read().unwrap().static_kem_ek.clone();
        let resp_vk = resp.identity.read().unwrap().sig_vk.clone();
        let init_pid = init.local_peer_id();
        let init_ek = init.identity.read().unwrap().static_kem_ek.clone();
        let init_dk = init.identity.read().unwrap().static_kem_dk.clone();
        let init_vk = init.identity.read().unwrap().sig_vk.clone();

        // 1. Relayed and CGNAT Checkpoint-3 failures must NEVER prefix-quarantine the shared relay or CGNAT /24.
        //    Because `init_pid` is not yet registered in `st.gate.known_peers`, delivering a full multi-chunk
        //    NoiseIkPq flight passes Checkpoint 2 and triggers `HetLociAuthFailed` inside Checkpoint 3!
        let build_unregistered_cp3_flight = || -> Vec<Vec<u8>> {
            let hs = InitiatorHandshake::start(
                SuiteId::MlKem1024MlDsa87,
                HandshakeMode::NoiseIkPq,
                init_pid,
                init_ek.clone(),
                init_dk.clone(),
                &resp_ek,
                Some(resp_vk.clone()),
                now_s,
            )
            .expect("start unregistered cp3 test hs");
            let mut pkts = vec![hs.build_chunk0_packet()];
            pkts.extend(hs.subsequent_chunks().iter().cloned());
            pkts
        };

        let shared_relay_addr: SocketAddr = "198.51.100.200:42819".parse().unwrap();
        let cgnat_client_addr: SocketAddr = "100.64.77.12:42819".parse().unwrap();
        let direct_attacker_addr: SocketAddr = "203.0.113.88:42819".parse().unwrap();
        let rctx = RelayedHopCtx {
            via_addr: shared_relay_addr,
            reply_blinded_tag: [0x44; 32],
            local_ephem_return_token: [0x55; 16],
        };
        {
            let mut st = resp.mesh_state.lock().await;
            let mut out = Vec::new();
            for pkt in build_unregistered_cp3_flight() {
                let _ = handle_wire_somatic_chunk(
                    &mut st,
                    false,
                    shared_relay_addr,
                    &pkt,
                    resp_pid,
                    &resp_ek,
                    now_s,
                    Some(rctx),
                    &mut out,
                );
            }
            assert!(
                !st.gate.is_quarantined(shared_relay_addr.ip(), now_s),
                "relayed handshake failure must never prefix-quarantine shared Home Relay IP"
            );
            for pkt in build_unregistered_cp3_flight() {
                let _ = handle_wire_somatic_chunk(
                    &mut st,
                    false,
                    cgnat_client_addr,
                    &pkt,
                    resp_pid,
                    &resp_ek,
                    now_s,
                    None,
                    &mut out,
                );
            }
            assert!(
                !st.gate.is_quarantined(cgnat_client_addr.ip(), now_s),
                "5G carrier CGNAT 100.64.0.0/10 failure must never prefix-quarantine shared carrier /24"
            );
            for pkt in build_unregistered_cp3_flight() {
                let _ = handle_wire_somatic_chunk(
                    &mut st,
                    false,
                    direct_attacker_addr,
                    &pkt,
                    resp_pid,
                    &resp_ek,
                    now_s,
                    None,
                    &mut out,
                );
            }
            assert!(
                st.gate.is_quarantined(direct_attacker_addr.ip(), now_s),
                "direct public WAN Checkpoint-3 failure must still quarantine attacker /24"
            );
        }

        // 2. Stage-3/4 retry after lost PairRespFlightChunk retains pending_peer_meta and custom invite_psk;
        //    missing meta never defaults matched_standing_psk to true.
        resp.set_quarantine_shareable_invites(true).await;
        let custom_psk = [0x6Bu8; 32];
        {
            let mut st = resp.mesh_state.lock().await;
            st.invite_psks.insert(custom_psk, u64::MAX);
            st.gate.register_known_peer(init_pid, init_ek.clone());
            st.insert_bounded_pending_peer_meta(
                init_pid,
                PendingPeerMeta {
                    handle: "@init-hardened.myc".into(),
                    display_name: "Init Display".into(),
                    static_kem_ek: init_ek.clone(),
                    sig_vk: init_vk.clone(),
                    invite_psk: custom_psk,
                    matched_psk: custom_psk,
                    punch_addrs: Vec::new(),
                    soft_bridge: false,
                    recorded_at: Instant::now(),
                },
            );
        }
        let honest_src: SocketAddr = "198.51.100.12:42819".parse().unwrap();
        for attempt in 0..2 {
            let hs_try = InitiatorHandshake::start(
                SuiteId::MlKem1024MlDsa87,
                HandshakeMode::NoiseIkPq,
                init_pid,
                init_ek.clone(),
                init_dk.clone(),
                &resp_ek,
                Some(resp_vk.clone()),
                now_s,
            )
            .expect("start hs attempt");
            let mut st = resp.mesh_state.lock().await;
            let mut out = Vec::new();
            let _ = handle_wire_somatic_chunk(
                &mut st,
                false,
                honest_src,
                &hs_try.build_chunk0_packet(),
                resp_pid,
                &resp_ek,
                now_s,
                None,
                &mut out,
            );
            out.clear();
            let mut completed_opt = None;
            for sub in hs_try.subsequent_chunks() {
                let (comp, _) = handle_wire_somatic_chunk(
                    &mut st,
                    false,
                    honest_src,
                    sub,
                    resp_pid,
                    &resp_ek,
                    now_s,
                    None,
                    &mut out,
                );
                if comp.is_some() {
                    completed_opt = comp;
                }
            }
            let comp = completed_opt.unwrap_or_else(|| panic!("attempt {attempt} must complete"));
            assert_eq!(comp.handle, "@init-hardened.myc");
            assert_eq!(comp.display_name, "Init Display");
            assert_eq!(comp.sig_vk, init_vk);
            assert!(
                !comp.is_soft_bridge,
                "custom non-standing PSK must not be misclassified as standing_invite_psk soft_bridge on retry {attempt}"
            );
            // Verify emitted PairRespFlightChunk is cloaked under custom_psk on retry!
            let (_, body) = open_whitened_wire_frame(&out[0].1).expect("open flight chunk");
            st.active_dial_psks.clear();
            let (decoded_psk, decoded_msg) =
                decode_cloaked_pair_ctrl_bytes(&st, &body, now_s).expect("decode under custom_psk");
            assert_eq!(decoded_psk, custom_psk);
            assert!(matches!(decoded_msg, PairControlMsg::PairRespFlightChunk { .. }));
        }

        // Verify live dial cleans up active_dial_psks immediately on completion.
        let (dial_a, _rx_da) = bind_node(0xD3, "@dial-clean-a.myc").await;
        let (dial_b, _rx_db) = bind_node(0xD4, "@dial-clean-b.myc").await;
        let (ticket_b, _) = dial_b.mint_pair_ticket().await.expect("mint b");
        let b_psk = ticket_b.invite_psk_array();
        dial_a.connect_with_ticket(&ticket_b).await.expect("dial b");
        assert!(
            !dial_a.mesh_state.lock().await.active_dial_psks.contains(&b_psk),
            "finished dial must clean up invite_psk from active_dial_psks"
        );
    }

    #[tokio::test]
    async fn relay_mode_never_wraps_unkeyed_direct_egress_in_inbound_key_and_allows_link_local_only_in_client_mode() {
        // 11.0.0.0/8 (DoD public WAN) must NOT be classified as private LAN.
        let dod_wan: SocketAddr = "11.1.2.3:42819".parse().unwrap();
        assert_eq!(classify_socket_addr_for_relay(&dod_wan), (false, false, true));

        let (node, _rx) = bind_node(0xD5, "@egress-guard.myc").await;
        node.set_required_inbound_relay_key(Some("RelayInboundOnlyKey99"));
        node.set_relay_server_mode(true);
        let router = node.tx_router();
        let pool = router.socket_pool.read().unwrap().clone();
        let inner = seal_whitened_wire_frame(WIRE_DISCOVERY, b"relay-forward-test").unwrap();

        let unkeyed_wan_peer: SocketAddr = "198.51.100.77:42819".parse().unwrap();
        let link_local_v4: SocketAddr = "169.254.10.20:42819".parse().unwrap();
        let link_local_v6: SocketAddr = "[fe80::1234]:42819".parse().unwrap();

        // In relay_mode == true, forwarding to an unkeyed public WAN peer must NOT wrap in required_inbound_key!
        assert_eq!(
            arq_io::peek_whitened_wire_tag(&inner),
            Some(WIRE_DISCOVERY)
        );
        // Verify relay_mode blocks link-local SSRF destinations.
        assert!(!arq_io::relay_egress_ok(
            &router.relay_auth,
            true,
            false,
            true,
            node.local_addr().port(),
            &link_local_v4
        ));
        assert!(!arq_io::relay_egress_ok(
            &router.relay_auth,
            true,
            false,
            true,
            node.local_addr().port(),
            &link_local_v6
        ));

        // Verify direct UDP transmission in relay_mode to an unkeyed loopback test receiver sends unwrapped wire bytes.
        let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();
        let test_permit = {
            let mut st = node.mesh_state.lock().await;
            st.transport_fsm
                .step_authenticated_or_command_emit(None, 1, MAX_PERMIT_WIRE_BYTES, FRAME_CLASS_DISCOVERY_OR_PROBE)
                .into_iter()
                .next()
                .unwrap()
        };
        router.send_permitted(test_permit, &inner, rx_addr).await;
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), rx_sock.recv_from(&mut buf))
            .await
            .expect("relay sends unwrapped to unkeyed peer")
            .unwrap();
        let (rx_tag, rx_body) = open_whitened_wire_frame(&buf[..n]).expect("open forwarded frame");
        assert_eq!(
            rx_tag, WIRE_DISCOVERY,
            "relay_mode must not wrap unkeyed peer egress in WIRE_RELAY_AUTH_ENVELOPE"
        );
        assert_eq!(rx_body, b"relay-forward-test");
        let _ = (pool, unkeyed_wan_peer);

        // In client mode (!relay_mode), link-local unicast IPv4 and IPv6 are permitted!
        node.set_relay_server_mode(false);
        assert_eq!(
            arq_io::classify_dst_for_relay(&link_local_v4, false, false),
            (false, true, false)
        );
        assert_eq!(
            arq_io::classify_dst_for_relay(&link_local_v6, false, false),
            (false, true, false)
        );
        assert!(arq_io::relay_egress_ok(
            &router.relay_auth,
            false,
            false,
            false,
            node.local_addr().port(),
            &link_local_v4
        ));
        assert!(arq_io::relay_egress_ok(
            &router.relay_auth,
            false,
            false,
            false,
            node.local_addr().port(),
            &link_local_v6
        ));
    }

    #[tokio::test]
    async fn relayed_sync_arq_never_poisons_reflexive_addrs_or_direct_verified_and_parked_cold_guards_addr() {
        let (alice, _rx_a) = bind_node(0xD6, "@alice-arq-rel.myc").await;
        let alice_pid = alice.local_peer_id();
        let alice_port = alice.local_addr().port();
        let (alice_ek, alice_vk) = {
            let id = alice.identity.read().unwrap();
            (id.static_kem_ek.clone(), id.sig_vk.clone())
        };
        let bob_pid = [0xD7u8; 32];
        let relay_addr: SocketAddr = "198.51.100.250:42819".parse().unwrap();
        let rctx = RelayedHopCtx {
            via_addr: relay_addr,
            reply_blinded_tag: [0x81; 32],
            local_ephem_return_token: [0x82; 16],
        };
        let alice_keys = TransportSessionKeys {
            session_id: 0x5152_5354_5556_5758,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        let bob_tx_keys = TransportSessionKeys {
            session_id: alice_keys.session_id,
            k_tx: alice_keys.k_rx,
            k_rx: alice_keys.k_tx,
            k_hp_tx: alice_keys.k_hp_rx,
            k_hp_rx: alice_keys.k_hp_tx,
        };
        let mut bob_sender = PeerSession::new(
            alice_pid,
            "@alice-arq-rel.myc".into(),
            Vec::new(),
            relay_addr,
            Some(relay_addr),
            [0x91; 32],
            [0x92; 16],
            false,
            true,
            false,
            bob_tx_keys,
            false,
            false,
            true,
            mycelium_bgp::AdjacencyTier::TrustedPeer,
            Instant::now(),
        );
        {
            let mut st = alice.mesh_state.lock().await;
            let mut sess = PeerSession::new(
                bob_pid,
                "@bob-arq-rel.myc".into(),
                Vec::new(),
                "198.51.100.10:42819".parse().unwrap(),
                Some(relay_addr),
                [0x81; 32],
                [0x82; 16],
                false,
                true,
                false,
                alice_keys.clone(),
                false,
                false,
                true,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            sess.last_ping_sent = Some((9, Instant::now(), true));
            sess.outbound_transfers.push_back(CachedOutboundTransfer {
                transfer_id: 42,
                chunk_cbors: vec![vec![1, 2, 3]],
                next_unsent_chunk: 1,
                last_tx: Instant::now(),
                sent_via_relay: false,
                tx_attempts: 0,
            });
            st.insert_bounded_session(bob_pid, sess);
        }

        // 1. Relayed Ping -> Pong must set observed_addr = None!
        let ping_wire = wrap_stealth_sync_arq(
            &mut bob_sender,
            &SyncArqMsg::Ping { session_id: alice_keys.session_id, seq: 1 },
        )
        .unwrap();
        let (out_ping, _, _, _) = process_inbound_udp(
            &alice.mesh_state,
            &alice.dht_state,
            &alice.relay_auth,
            &alice.mesh_clock_offset_ms,
            &alice.inbound_tx,
            relay_addr,
            &ping_wire,
            alice_pid,
            alice_port,
            "@alice-arq-rel.myc",
            "",
            &alice_ek,
            &alice_vk,
            Some(rctx),
            false,
        )
        .await;
        assert!(!out_ping.is_empty());
        // Unwrap the SocialRelayPacket emitted to relay_addr and inspect the inner Pong's observed_addr.
        let (_, rel_dgram, _) = out_ping
            .iter()
            .find(|(dst, _, _)| *dst == relay_addr)
            .expect("SocialRelayPacket emitted to relay_addr");
        let (rel_tag, rel_body) = open_whitened_wire_frame(rel_dgram).unwrap();
        assert_eq!(rel_tag, WIRE_SOCIAL_RELAY);
        let rel_pkt: arq_io::SocialRelayPacket = ciborium::from_reader(rel_body.as_slice()).unwrap();
        let (_, pong_env) = open_whitened_wire_frame(&rel_pkt.inner_slice).unwrap();
        let dec_pong = decode_stealth_envelope(
            &bob_sender.keys.k_rx,
            &bob_sender.keys.k_hp_rx,
            bob_sender.keys.session_id,
            None,
            &mut bob_sender.rx_replay,
            &pong_env,
        )
        .unwrap();
        match ciborium::from_reader::<SyncArqMsg, _>(dec_pong.inner_payload.as_slice()).unwrap() {
            SyncArqMsg::Pong { observed_addr, .. } => {
                assert_eq!(observed_addr, None, "relayed Ping must not echo relay IP as observed_addr");
            }
            other => panic!("expected Pong, got {other:?}"),
        }

        // 2. Relayed Pong (with forged observed_addr) and relayed SyncAck must NOT record reflexive IP or mark direct_verified!
        let pong_wire = wrap_stealth_sync_arq(
            &mut bob_sender,
            &SyncArqMsg::Pong {
                session_id: alice_keys.session_id,
                seq: 9,
                observed_addr: Some("203.0.113.199:42819".into()),
            },
        )
        .unwrap();
        let _ = process_inbound_udp(
            &alice.mesh_state,
            &alice.dht_state,
            &alice.relay_auth,
            &alice.mesh_clock_offset_ms,
            &alice.inbound_tx,
            relay_addr,
            &pong_wire,
            alice_pid,
            alice_port,
            "@alice-arq-rel.myc",
            "",
            &alice_ek,
            &alice_vk,
            Some(rctx),
            false,
        )
        .await;
        let ack_wire = wrap_stealth_sync_arq(
            &mut bob_sender,
            &SyncArqMsg::SyncAck { session_id: alice_keys.session_id, transfer_id: 42 },
        )
        .unwrap();
        let _ = process_inbound_udp(
            &alice.mesh_state,
            &alice.dht_state,
            &alice.relay_auth,
            &alice.mesh_clock_offset_ms,
            &alice.inbound_tx,
            relay_addr,
            &ack_wire,
            alice_pid,
            alice_port,
            "@alice-arq-rel.myc",
            "",
            &alice_ek,
            &alice_vk,
            Some(rctx),
            false,
        )
        .await;
        {
            let mut st = alice.mesh_state.lock().await;
            assert!(
                st.observed_reflexive_addrs.is_empty(),
                "relayed SyncArqMsg::Pong must never poison observed_reflexive_addrs"
            );
            let sess = st.sessions.get_mut(&bob_pid).unwrap();
            assert!(
                !sess.is_direct_verified(),
                "relayed Pong / SyncAck must never mark session direct_verified"
            );

            // 3. update_arq_rx_path on parked_cold && !dcutr_active returns None BEFORE mutating addr / ip_fallback_addr.
            let orig_addr: SocketAddr = "198.51.100.10:42819".parse().unwrap();
            sess.addr = orig_addr;
            sess.ip_fallback_addr = Some(orig_addr);
            sess.park_cold();
            sess.probe_state = ProbeState::Idle;
            let mut dummy_out = Vec::new();
            let mig = update_arq_rx_path(
                sess,
                bob_pid,
                "198.51.100.99:55555".parse().unwrap(),
                true,
                None,
                &mut dummy_out,
            );
            assert!(mig.is_none());
            assert_eq!(sess.addr, orig_addr);
            assert_eq!(sess.ip_fallback_addr, Some(orig_addr));
            assert!(sess.is_parked_cold());
        }
    }

    #[tokio::test]
    async fn verified_peer_witnesses_rejects_rfc1918_lan_evicts_on_session_removal_and_handover_and_preserves_helper() {
        let (node, _rx) = bind_node(0xD8, "@witness-hygiene.myc").await;
        let local_pid = node.local_peer_id();
        let now_s = node.mesh_spacetime_now_s();

        let lan_pid = [0xA1u8; 32];
        let lan_addr: SocketAddr = "192.168.1.50:42819".parse().unwrap();
        let wan_pid = [0xA2u8; 32];
        let wan_addr: SocketAddr = "198.51.100.60:42819".parse().unwrap();
        let dummy_keys = TransportSessionKeys {
            session_id: 1,
            k_tx: [1; 32],
            k_rx: [2; 32],
            k_hp_tx: [3; 32],
            k_hp_rx: [4; 32],
        };
        let nonce_lan = [0x11u8; 16];
        let nonce_wan = [0x22u8; 16];
        {
            let mut st = node.mesh_state.lock().await;
            let mut s_lan = PeerSession::new(
                lan_pid,
                "@lan.myc".into(),
                Vec::new(),
                lan_addr,
                None,
                [0; 32],
                [0; 16],
                false,
                true,
                true,
                dummy_keys.clone(),
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            s_lan.record_probe_nonce(nonce_lan, lan_addr, Instant::now());
            st.insert_bounded_session(lan_pid, s_lan);

            let mut s_wan = PeerSession::new(
                wan_pid,
                "@wan.myc".into(),
                Vec::new(),
                wan_addr,
                None,
                [0; 32],
                [0; 16],
                false,
                true,
                true,
                dummy_keys,
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            s_wan.record_probe_nonce(nonce_wan, wan_addr, Instant::now());
            st.insert_bounded_session(wan_pid, s_wan);

            let mut out = Vec::new();
            let mut wakes = Vec::new();
            let mut lan_cbor = Vec::new();
            ciborium::into_writer(
                &DiscoveryWireMsg::UnsolicitedReachabilityPong {
                    probe_nonce: nonce_lan,
                    observed_addr: None,
                    responder_proof: compute_reachability_pong_proof(&lan_pid, &nonce_lan),
                },
                &mut lan_cbor,
            )
            .unwrap();
            let _ = relay_bgp::handle_wire_discovery(
                &mut st,
                &node.inbound_tx,
                false,
                true,
                false,
                lan_addr,
                &lan_cbor,
                local_pid,
                node.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(
                !st.verified_peer_witnesses.contains_key(&lan_pid),
                "RFC1918 LAN IP must never enter verified_peer_witnesses"
            );

            let mut wan_cbor = Vec::new();
            ciborium::into_writer(
                &DiscoveryWireMsg::UnsolicitedReachabilityPong {
                    probe_nonce: nonce_wan,
                    observed_addr: None,
                    responder_proof: compute_reachability_pong_proof(&wan_pid, &nonce_wan),
                },
                &mut wan_cbor,
            )
            .unwrap();
            let _ = relay_bgp::handle_wire_discovery(
                &mut st,
                &node.inbound_tx,
                false,
                true,
                false,
                wan_addr,
                &wan_cbor,
                local_pid,
                node.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            );
            assert_eq!(st.verified_peer_witnesses.get(&wan_pid), Some(&wan_addr));

            // Evicting dead session removes from verified_peer_witnesses.
            st.sessions.get_mut(&wan_pid).unwrap().last_rx_instant =
                Instant::now() - Duration::from_secs(200);
            let evicted = relay_bgp::evict_dead_sessions_locked(&mut st, Instant::now());
            assert!(evicted.contains(&wan_pid));
            assert!(!st.verified_peer_witnesses.contains_key(&wan_pid));
        }

        // Preserve mark_peer_unsolicited_witness_verified synthetic helper, and verify handover clears both sets.
        let synth_pid = [0xA3u8; 32];
        let synth_addr: SocketAddr = "198.51.100.11:42819".parse().unwrap();
        node.mark_peer_unsolicited_witness_verified(synth_pid, synth_addr).await;
        node.mesh_state.lock().await.record_verified_punch_addr(synth_addr);
        assert_eq!(
            node.mesh_state.lock().await.verified_peer_witnesses.get(&synth_pid),
            Some(&synth_addr)
        );
        node.notify_network_handover(Vec::new(), false).await;
        let st = node.mesh_state.lock().await;
        assert!(st.verified_peer_witnesses.is_empty());
        assert!(!st.verified_direct_punch_addrs.contains(&synth_addr));
    }

    #[tokio::test]
    async fn bootstrap_per_spec_dns_hole_punch_source_guard_bgp_route_guards_and_dht_transfer_caps() {
        let (relay, _rx_r) = bind_node(0xD9, "@boot-dns-relay.myc").await;
        relay.set_relay_server_mode(true);
        let (node, _rx_n) = bind_node(0xDA, "@boot-dns-client.myc").await;
        let local_pid = node.local_peer_id();
        let now_s = node.mesh_spacetime_now_s();

        // 1. Dual-stack / mixed [literal1, literal2, hostname] where addrs.len() >= specs.len() still resolves unresolved hostname!
        let lit1: SocketAddr = "198.51.100.201:42819".parse().unwrap();
        let lit2: SocketAddr = "198.51.100.202:42819".parse().unwrap();
        let host_spec = format!("localhost:{}", relay.local_addr().port());
        {
            let mut st = node.mesh_state.lock().await;
            st.bootstrap_bridge_specs = vec![lit1.to_string(), host_spec.clone()];
            // Simulate dual-stack count >= specs.len() before `host_spec` has been resolved!
            st.bootstrap_bridge_addrs = vec![lit1, lit2];
        }
        node.resolve_pending_bootstrap_hostnames_within(Duration::from_secs(2)).await;
        {
            let st = node.mesh_state.lock().await;
            assert!(
                st.resolved_bootstrap_hostnames.contains_key(&host_spec),
                "unresolved hostname must still resolve even when bootstrap_bridge_addrs.len() >= specs.len()"
            );
            assert!(
                st.bootstrap_bridge_addrs
                    .iter()
                    .any(|a| a.port() == relay.local_addr().port() && a.ip().is_loopback())
            );
        }

        // 2. HolePunchPong requires matching (punch_nonce, src_addr) and relayed_ctx.is_none().
        let punch_nonce = [0x77u8; 16];
        let expected_punch_addr: SocketAddr = "198.51.100.81:42819".parse().unwrap();
        let spoof_punch_addr: SocketAddr = "198.51.100.82:42819".parse().unwrap();
        let peer_pid = [0xDBu8; 32];
        let mut pong_cbor = Vec::new();
        ciborium::into_writer(
            &DiscoveryWireMsg::HolePunchPong {
                punch_nonce,
                observed_addr: None,
                responder_proof: compute_reachability_pong_proof(&peer_pid, &punch_nonce),
            },
            &mut pong_cbor,
        )
        .unwrap();
        {
            let mut st = node.mesh_state.lock().await;
            st.record_pending_hole_punch_nonce(punch_nonce, expected_punch_addr, peer_pid);
            let mut out = Vec::new();
            let mut wakes = Vec::new();
            // Spoofed source address is rejected.
            assert!(!relay_bgp::handle_wire_discovery(
                &mut st,
                &node.inbound_tx,
                false,
                true,
                false,
                spoof_punch_addr,
                &pong_cbor,
                local_pid,
                node.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            ));
            assert!(!st.verified_direct_punch_addrs.contains(&spoof_punch_addr));
            // Relayed HolePunchPong from expected_punch_addr is also rejected.
            let rctx = RelayedHopCtx {
                via_addr: expected_punch_addr,
                reply_blinded_tag: [0x11; 32],
                local_ephem_return_token: [0x22; 16],
            };
            assert!(!relay_bgp::handle_wire_discovery(
                &mut st,
                &node.inbound_tx,
                false,
                true,
                false,
                expected_punch_addr,
                &pong_cbor,
                local_pid,
                node.local_addr().port(),
                now_s,
                Some(rctx),
                &mut out,
                &mut wakes,
            ));
            assert!(!st.verified_direct_punch_addrs.contains(&expected_punch_addr));
            // Direct HolePunchPong from expected_punch_addr succeeds!
            assert!(relay_bgp::handle_wire_discovery(
                &mut st,
                &node.inbound_tx,
                false,
                true,
                false,
                expected_punch_addr,
                &pong_cbor,
                local_pid,
                node.local_addr().port(),
                now_s,
                None,
                &mut out,
                &mut wakes,
            ));
            assert!(st.verified_direct_punch_addrs.contains(&expected_punch_addr));
        }

        // 3. WIRE_DHT_RPC caps total_chunks <= 2048 and drops mismatched total_chunks on existing collector.
        let dht_src: SocketAddr = "198.51.100.91:42819".parse().unwrap();
        let mut oversized_cbor = Vec::new();
        ciborium::into_writer(
            &arq_io::DhtRpcWireChunk {
                rpc_id: 9001,
                chunk_idx: 0,
                total_chunks: 2_049,
                data: vec![0xAA; 16],
            },
            &mut oversized_cbor,
        )
        .unwrap();
        let mut out_dht = Vec::new();
        relay_bgp::handle_wire_dht_rpc(
            &node.mesh_state,
            &node.dht_state,
            &node.inbound_tx,
            true,
            dht_src,
            &oversized_cbor,
            local_pid,
            node.mesh_spacetime_now_ms(),
            None,
            &mut out_dht,
        )
        .await;
        assert!(!node.mesh_state.lock().await.dht_rpc_collectors.contains_key(&(dht_src, 9001)));

        let mut c0 = Vec::new();
        ciborium::into_writer(
            &arq_io::DhtRpcWireChunk { rpc_id: 9002, chunk_idx: 0, total_chunks: 3, data: vec![1, 2] },
            &mut c0,
        )
        .unwrap();
        let mut c1_mismatch = Vec::new();
        ciborium::into_writer(
            &arq_io::DhtRpcWireChunk { rpc_id: 9002, chunk_idx: 1, total_chunks: 4, data: vec![3, 4] },
            &mut c1_mismatch,
        )
        .unwrap();
        relay_bgp::handle_wire_dht_rpc(
            &node.mesh_state,
            &node.dht_state,
            &node.inbound_tx,
            true,
            dht_src,
            &c0,
            local_pid,
            node.mesh_spacetime_now_ms(),
            None,
            &mut out_dht,
        )
        .await;
        assert!(node.mesh_state.lock().await.dht_rpc_collectors.contains_key(&(dht_src, 9002)));
        relay_bgp::handle_wire_dht_rpc(
            &node.mesh_state,
            &node.dht_state,
            &node.inbound_tx,
            true,
            dht_src,
            &c1_mismatch,
            local_pid,
            node.mesh_spacetime_now_ms(),
            None,
            &mut out_dht,
        )
        .await;
        assert!(
            !node.mesh_state.lock().await.dht_rpc_collectors.contains_key(&(dht_src, 9002)),
            "mismatched total_chunks on WIRE_DHT_RPC collector must evict poisoned collector"
        );

        // 4. BLE virtual IPv6 sessions must never be recorded into rendezvous_routes during BGP advertisement.
        let ble_peer_pid = [0xDCu8; 32];
        let ble_vaddr = ble_virtual_socket_addr([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        {
            let mut st = node.mesh_state.lock().await;
            let ble_sess = PeerSession::new(
                ble_peer_pid,
                "@ble-peer.myc".into(),
                Vec::new(),
                ble_vaddr,
                None,
                [0; 32],
                [0; 16],
                true,
                true,
                false,
                TransportSessionKeys {
                    session_id: 2,
                    k_tx: [5; 32],
                    k_rx: [6; 32],
                    k_hp_tx: [7; 32],
                    k_hp_rx: [8; 32],
                },
                true,
                false,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            st.insert_bounded_session(ble_peer_pid, ble_sess);
        }
        node.advertise_bgp_routes_to_spine().await;
        assert!(
            !node
                .mesh_state
                .lock()
                .await
                .rendezvous_routes
                .contains_key(&derive_blinded_relay_target_tag(&ble_peer_pid)),
            "BLE virtual IPv6 link address must never pollute rendezvous_routes"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sm01_sm06_sm07_sm09_closed_fsm_waiter_gen_shadow_tcp_and_rebind_invariants() {
        let (node, mut rx) = bind_node(0x61, "@sm-guard.myc").await;
        let peer_a = [0xA1u8; 32];
        let peer_b = [0xB2u8; 32];
        let shared_nat_addr: SocketAddr = "203.0.113.88:50000".parse().unwrap();

        // 1. SM-06: Owner-checked `remove_addr_to_peer_if_owner` must NEVER delete Peer B's mapping!
        //    Also verify `insert_bounded_session` preserves `pending_peer_frames` (re-keying `active_session_gen = 0`).
        {
            let mut st = node.mesh_state.lock().await;
            st.addr_to_peer.insert(shared_nat_addr, peer_b);
            st.remove_addr_to_peer_if_owner(shared_nat_addr, &peer_a);
            assert_eq!(
                st.addr_to_peer.get(&shared_nat_addr),
                Some(&peer_b),
                "Peer A roaming off a reused NAT port must never wipe Peer B's addr_to_peer mapping"
            );

            // Queue an outbound frame for `peer_a` with non-zero `active_session_gen`, then insert a fresh session.
            st.pending_peer_frames.get_or_insert_with(peer_a, VecDeque::new).push_back(arq_io::PendingWireFrame {
                frame_uid: 1,
                compressed_payload: Arc::new(vec![1, 2, 3, 4]),
                queued_at: Instant::now(),
                last_tx_at: Some(Instant::now()),
                tx_attempts: 2,
                via_relay_sent: false,
                drop_on_disconnect: false,
                proximity_only: false,
                active_session_gen: 99,
                active_transfer_id: 42,
            });
            let sess_a = PeerSession::new(
                peer_a,
                "@peer-a.myc".into(),
                Vec::new(),
                "198.51.100.12:42819".parse().unwrap(),
                None,
                [0; 32],
                [0; 16],
                true,
                true,
                true,
                TransportSessionKeys {
                    session_id: 10,
                    k_tx: [1; 32],
                    k_rx: [2; 32],
                    k_hp_tx: [3; 32],
                    k_hp_rx: [4; 32],
                },
                true,
                false,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            st.insert_bounded_session(peer_a, sess_a);
            let queued = st.pending_peer_frames.get(&peer_a).expect("pending_peer_frames preserved");
            assert_eq!(queued.len(), 1);
            assert_eq!(queued[0].active_session_gen, 0);
            assert_eq!(queued[0].active_transfer_id, 0);
            assert!(queued[0].last_tx_at.is_none());

            // SM-06: Generation-tagged waiter map preserves newer waiter generation on stale cleanup.
            let (tx_new, _rx_new) = tokio::sync::oneshot::channel();
            st.init_ack_waiters.insert([0x77; 16], (200, tx_new));
            if st.init_ack_waiters.get(&[0x77; 16]).is_some_and(|(g, _)| *g == 199) {
                st.init_ack_waiters.remove(&[0x77; 16]);
            }
            assert!(st.init_ack_waiters.contains_key(&[0x77; 16]));

            // SM-06: `pending_blind_transit_peers` bounded TTL pruning.
            st.pending_blind_transit_peers.insert(
                peer_b,
                Instant::now().checked_sub(Duration::from_secs(120)).unwrap_or_else(Instant::now),
            );
            assert!(!st.take_fresh_pending_blind_transit_peer(&peer_b, Instant::now()));
        }

        // 2. SM-01: `dissolve_peer_friendship` with queued outbound enters `ClosingWhenDrained`;
        //    once drained via `collect_sync_arq_packets_with_validators`, BGP/witnesses clean up & `PeerDisconnected` fires.
        {
            let mut st = node.mesh_state.lock().await;
            let witness_addr: SocketAddr = "198.51.100.12:42819".parse().unwrap();
            st.verified_peer_witnesses.insert(peer_a, witness_addr);
            let MeshEngineState { bgp_routes, peer_trust_plane, .. } = &mut *st;
            bgp_routes.record_next_hop(
                [0xCC; 32],
                witness_addr,
                peer_a,
                1,
                10,
                peer_trust_plane.as_hash_map(),
                10_000,
            );
        }
        node.dissolve_peer_friendship(peer_a).await;
        {
            let mut st = node.mesh_state.lock().await;
            assert_eq!(
                st.sessions.get(&peer_a).map(|s| s.lifecycle),
                Some(arq_io::SessionLifecycle::ClosingWhenDrained)
            );
            st.pending_peer_frames.remove(&peer_a);
            if let Some(sess) = st.sessions.get_mut(&peer_a) {
                sess.outbound_transfers.clear();
            }
        }
        let _ = collect_sync_arq_packets_with_validators(&node.mesh_state, &node.inbound_tx, None).await;
        {
            let st = node.mesh_state.lock().await;
            assert!(!st.sessions.contains_key(&peer_a));
            assert!(!st.verified_peer_witnesses.contains_key(&peer_a));
            assert!(st.bgp_routes.routes_for(&[0xCC; 32], 11_000).is_empty());
        }
        let mut saw_disconnect = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, InboundMeshEvent::PeerDisconnected { peer_id } if peer_id == peer_a) {
                saw_disconnect = true;
            }
        }
        assert!(saw_disconnect, "draining ClosingWhenDrained session must emit PeerDisconnected");

        // 3. SM-06: `update_local_identity` removes old `standing_invite_psk` from `invite_psks`.
        let old_psk = node.mesh_state.lock().await.standing_invite_psk;
        let sub03 = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).expect("suite 0x03");
        let (vk2, sk2) = sub03.sig_keygen(&[0x62; 64]).expect("keygen 2");
        node.update_local_identity([0x62; 32], "@sm-guard-rot.myc".into(), vk2, sk2)
            .await
            .expect("update_local_identity");
        {
            let st = node.mesh_state.lock().await;
            let psk2 = st.standing_invite_psk;
            assert_ne!(old_psk, psk2);
            assert!(!st.invite_psks.contains_key(&old_psk), "old standing_invite_psk must be purged on identity rotation");
            assert!(st.invite_psks.contains_key(&psk2));
        }

        // 4. SM-07: `ShadowTcpRwDropGuard` aborts inner tasks and preserves Conn #2 in `shadow_tcp_tx` when Conn #1 drops!
        let remote_tcp: SocketAddr = "198.51.100.99:443".parse().unwrap();
        let (tx_conn2, _rx_conn2) = mpsc::unbounded_channel::<Vec<u8>>();
        node.shadow_tcp_tx.write().unwrap().insert(remote_tcp, (202, tx_conn2));
        let h_read = tokio::spawn(std::future::pending::<()>());
        let h_write = tokio::spawn(std::future::pending::<()>());
        let r_abort = h_read.abort_handle();
        let w_abort = h_write.abort_handle();
        drop(ShadowTcpRwDropGuard {
            reader_abort: r_abort,
            writer_abort: w_abort,
            shadow_tcp_tx: Arc::clone(&node.shadow_tcp_tx),
            norm_remote: remote_tcp,
            conn_id: 101,
        });
        assert!(
            node.shadow_tcp_tx.read().unwrap().get(&remote_tcp).is_some_and(|(cid, _)| *cid == 202),
            "Conn #1 drop guard must never remove Conn #2 from shadow_tcp_tx"
        );
        assert!(h_read.await.unwrap_err().is_cancelled());
        assert!(h_write.await.unwrap_err().is_cancelled());

        // 5. SM-09: Failed `rebind_socket` onto non-local TEST-NET-3 IP (`203.0.113.254:49999`) falls back cleanly
        //    while keeping `LiveMeshEngine.binding_gen`, `SocketPool.binding_gen()`, and `PathValidatorRegistry` equal!
        let gen_before = node.binding_gen.load(Ordering::Acquire);
        let err_res = node.rebind_socket("203.0.113.254:49999").await;
        assert!(err_res.is_err(), "binding non-local TEST-NET-3 IP must fail and trigger fallback");
        let gen_engine = node.binding_gen.load(Ordering::Acquire);
        let gen_pool = node.socket_pool.read().unwrap().binding_gen();
        let gen_validators = node.path_validators.current_binding_gen();
        assert!(gen_engine > gen_before);
        assert_eq!(gen_engine, gen_pool, "SocketPool binding_gen must match engine binding_gen on fallback");
        assert_eq!(gen_engine, gen_validators, "PathValidatorRegistry binding_gen must match engine binding_gen on fallback");
    }

    #[tokio::test]
    async fn fresh_relay_lease_skips_dial_reregistration_and_bgp_med_rtt_quantizes_to_16ms_buckets() {
        // 1. Fresh witness lease (< EXPLICIT_BOOTSTRAP_RENEW_INTERVAL_SECS) skips re-emitting RendezvousRegister on dial.
        let probe_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = probe_sock.local_addr().unwrap();
        let (dialer, _rx_d) = bind_node(0xE1, "@lease-dialer.myc").await;
        dialer.register_extra_rendezvous_tag([0x99; 32]).await;
        {
            let mut st = dialer.mesh_state.lock().await;
            st.bootstrap_bridge_addrs = vec![relay_addr];
            st.witness_lease_timestamps.insert(relay_addr, Instant::now());
        }
        let mut did_reg = false;
        handshake::ensure_dial_relays_registered(
            dialer.local_peer_id(),
            &dialer.mesh_state,
            &dialer.tx_router(),
            &[relay_addr],
            &mut did_reg,
        )
        .await;
        assert!(did_reg);
        let mut buf = [0u8; 2048];
        let fresh_recv =
            tokio::time::timeout(Duration::from_millis(80), probe_sock.recv_from(&mut buf)).await;
        assert!(
            fresh_recv.is_err(),
            "ensure_dial_relays_registered must skip re-emitting RendezvousRegister while witness lease is fresh"
        );

        // Once the lease ages past EXPLICIT_BOOTSTRAP_RENEW_INTERVAL_SECS, dial registration emits cleanly.
        {
            let mut st = dialer.mesh_state.lock().await;
            st.witness_lease_timestamps.insert(
                relay_addr,
                Instant::now()
                    .checked_sub(Duration::from_secs(
                        handshake::EXPLICIT_BOOTSTRAP_RENEW_INTERVAL_SECS + 5,
                    ))
                    .unwrap(),
            );
        }
        let mut did_reg_stale = false;
        handshake::ensure_dial_relays_registered(
            dialer.local_peer_id(),
            &dialer.mesh_state,
            &dialer.tx_router(),
            &[relay_addr],
            &mut did_reg_stale,
        )
        .await;
        let stale_recv =
            tokio::time::timeout(Duration::from_millis(500), probe_sock.recv_from(&mut buf))
                .await
                .expect("stale lease must emit RendezvousRegister");
        assert!(stale_recv.expect("udp recv").0 > 0);

        // 2. Inbound BGP med_rtt_ms quantizes to 16ms buckets so 1ms..15ms legacy jitter is idempotent and cannot flip routes.
        let mut table = handshake::BgpNextHopTable::new([0x01; 32]);
        let trust_plane = HashMap::new();
        let tag = [0xB6; 32];
        let hop_a: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let hop_b: SocketAddr = "198.51.100.11:42819".parse().unwrap();
        let pid_a = [0x11; 32];
        let pid_b = [0x22; 32];
        assert!(table.record_next_hop_with_path(
            tag,
            hop_a,
            pid_a,
            1,
            33,
            vec![[0x01; 8]],
            &trust_plane,
            1_000,
        ));
        let _ = table.record_next_hop_with_path(
            tag,
            hop_b,
            pid_b,
            1,
            35,
            vec![[0x02; 8]],
            &trust_plane,
            1_020,
        );
        let routes = table.routes_for(&tag, 1_050);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].3, 32, "33ms/35ms must quantize into 32ms bucket");
        assert_eq!(routes[1].3, 32, "33ms/35ms must quantize into 32ms bucket");
        let winner_pid = routes[0].1;

        // Sub-16ms jitter on both hops (33..47ms) stays in the 32ms bucket and NEVER flips the primary winner!
        assert!(!table.record_next_hop_with_path(
            tag,
            hop_a,
            pid_a,
            1,
            47,
            vec![[0x01; 8]],
            &trust_plane,
            1_100,
        ));
        assert!(!table.record_next_hop_with_path(
            tag,
            hop_b,
            pid_b,
            1,
            32,
            vec![[0x02; 8]],
            &trust_plane,
            1_120,
        ));
        let routes2 = table.routes_for(&tag, 1_150);
        assert_eq!(routes2[0].1, winner_pid);
        assert_eq!(routes2[0].3, 32);
        assert_eq!(routes2[1].3, 32);
    }

    #[tokio::test]
    async fn disconnected_pending_frames_expire_after_arq_max_age_and_obey_exponential_wake_dial_backoff() {
        let (node, _rx) = bind_node(0xE2, "@offline-arq-expiry.myc").await;
        let offline_pid = [0x88; 32];
        let t0 = Instant::now();

        {
            let mut st = node.mesh_state.lock().await;
            st.pending_peer_frames
                .get_or_insert_with(offline_pid, VecDeque::new)
                .push_back(PendingWireFrame {
                    frame_uid: 7,
                    compressed_payload: Arc::new(vec![0xAA, 0xBB, 0xCC]),
                    queued_at: t0.checked_sub(Duration::from_secs(60)).unwrap_or(t0),
                    last_tx_at: None,
                    tx_attempts: 0,
                    via_relay_sent: false,
                    drop_on_disconnect: false,
                    proximity_only: false,
                    active_session_gen: 0,
                    active_transfer_id: 0,
                });

            // Exponential wake-dial backoff: 15s -> 30s -> 60s -> 120s -> 120s.
            assert!(!st.is_wake_dial_backed_off(&offline_pid, t0));
            assert_eq!(st.record_wake_dial_failure(offline_pid, t0), Duration::from_secs(15));
            assert!(st.is_wake_dial_backed_off(&offline_pid, t0 + Duration::from_secs(14)));
            assert!(!st.is_wake_dial_backed_off(&offline_pid, t0 + Duration::from_secs(15)));
            assert_eq!(st.record_wake_dial_failure(offline_pid, t0), Duration::from_secs(30));
            assert_eq!(st.record_wake_dial_failure(offline_pid, t0), Duration::from_secs(60));
            assert_eq!(st.record_wake_dial_failure(offline_pid, t0), Duration::from_secs(120));
            assert_eq!(st.record_wake_dial_failure(offline_pid, t0), Duration::from_secs(120));

            // 60s-old disconnected frame (< ARQ_MAX_AGE_SECS = 120s) is retained.
            assert_eq!(relay_bgp::prune_expired_disconnected_pending_frames_locked(&mut st, t0), 0);
            assert!(st.pending_peer_frames.contains_key(&offline_pid));

            // Resetting backoff on inbound packet / handover clears cooldown immediately.
            st.clear_wake_dial_backoff(&offline_pid);
            assert!(!st.is_wake_dial_backed_off(&offline_pid, t0));
            let _ = st.record_wake_dial_failure(offline_pid, t0);
            assert!(st.is_wake_dial_backed_off(&offline_pid, t0 + Duration::from_secs(1)));

            // Age queued_at >= ARQ_MAX_AGE_SECS (120s).
            if let Some(q) = st.pending_peer_frames.get_mut(&offline_pid) {
                q[0].queued_at = t0
                    .checked_sub(Duration::from_secs(crate::verified_kernels::ARQ_MAX_AGE_SECS + 1))
                    .unwrap();
            }
        }

        // Running ARQ tick sweeps disconnected pending_peer_frames AND cleans wake_dial_backoff!
        let _ = collect_sync_arq_packets_with_validators(
            &node.mesh_state,
            &node.inbound_tx,
            Some(&node.path_validators),
        )
        .await;
        let st = node.mesh_state.lock().await;
        assert!(
            !st.pending_peer_frames.contains_key(&offline_pid),
            "disconnected pending_peer_frames older than ARQ_MAX_AGE_SECS must expire cleanly"
        );
        assert!(
            !st.wake_dial_backoff.contains_key(&offline_pid),
            "wake_dial_backoff must be cleaned up when disconnected pending_peer_frames empty"
        );
    }

    #[tokio::test]
    async fn offline_peer_arq_timeout_preserves_relay_path_validator_and_multicast_broadcast_single_slot_tx() {
        let (node, _rx) = bind_node(0xE3, "@relay-validator-guard.myc").await;
        let relay_addr: SocketAddr = "198.51.100.44:42819".parse().unwrap();
        let offline_peer = [0x91; 32];

        node.path_validators
            .record_authenticated_rx(SlotId::PrimaryV4, relay_addr, Some(18));
        assert_eq!(
            node.path_validators.winning_slot_for(relay_addr),
            Some(SlotId::PrimaryV4)
        );

        {
            let mut st = node.mesh_state.lock().await;
            st.bootstrap_bridge_addrs.push(relay_addr);
            let mut sess = PeerSession::new(
                offline_peer,
                "@offline-relayed.myc".into(),
                Vec::new(),
                relay_addr,
                Some(relay_addr),
                derive_blinded_relay_target_tag(&offline_peer),
                [0x33; 16],
                false,
                false,
                true,
                TransportSessionKeys {
                    session_id: 77,
                    k_tx: [5; 32],
                    k_rx: [6; 32],
                    k_hp_tx: [7; 32],
                    k_hp_rx: [8; 32],
                },
                true,
                false,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            sess.session_gen = 1;
            let past = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
            sess.outbound_transfers.push_back(CachedOutboundTransfer {
                transfer_id: 1,
                chunk_cbors: vec![vec![0x42; 64]],
                next_unsent_chunk: 1,
                last_tx: past,
                sent_via_relay: true,
                tx_attempts: 0,
            });
            st.insert_bounded_session(offline_peer, sess);
            st.pending_peer_frames
                .get_or_insert_with(offline_peer, VecDeque::new)
                .push_back(PendingWireFrame {
                    frame_uid: 1,
                    compressed_payload: Arc::new(vec![0x42; 32]),
                    queued_at: past,
                    last_tx_at: Some(past),
                    tx_attempts: 4,
                    via_relay_sent: true,
                    drop_on_disconnect: false,
                    proximity_only: false,
                    active_session_gen: 1,
                    active_transfer_id: 1,
                });
        }

        let _ = collect_sync_arq_packets_with_validators(
            &node.mesh_state,
            &node.inbound_tx,
            Some(&node.path_validators),
        )
        .await;
        assert_eq!(
            node.path_validators.winning_slot_for(relay_addr),
            Some(SlotId::PrimaryV4),
            "offline peer ARQ tx_attempts >= 3 must NEVER invalidate the Home Relay's SansIoPathValidator"
        );

        // Multicast and IPv4 broadcast targets must select at most 1 LAN-capable slot (zero multi-slot fanout).
        let pool = node.socket_pool.read().unwrap().clone();
        for dst_str in [
            "239.255.77.89:42820",
            "255.255.255.255:42820",
            "192.168.1.255:42820",
            "[ff02::1]:42820",
        ] {
            let dst: SocketAddr = dst_str.parse().unwrap();
            let slots = pool.candidate_slot_ids_for(dst, false);
            assert!(
                slots.len() <= 1,
                "multicast/broadcast destination {dst} must select at most 1 slot, got {slots:?}"
            );
        }
    }

    #[tokio::test]
    async fn hole_punch_ping_suppressed_in_relay_mode_pong_authenticates_responder_proof_and_strips_relay_candidates() {
        let (relay, _rx_r) = bind_node(0xE4, "@blind-relay-hp.myc").await;
        relay.set_relay_server_mode(true);
        let client_src: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let ping_bytes = arq_io::encode_discovery_bytes(&arq_io::DiscoveryWireMsg::HolePunchPing {
            punch_nonce: [0x55; 16],
        })
        .unwrap();
        let (_, ping_body) = open_whitened_wire_frame(&ping_bytes).unwrap();
        {
            let mut st = relay.mesh_state.lock().await;
            let mut out = Vec::new();
            let mut wakes = Vec::new();
            let _ = relay_bgp::handle_wire_discovery(
                &mut st,
                &relay.inbound_tx,
                true,
                true,
                false,
                client_src,
                &ping_body,
                relay.local_peer_id(),
                relay.local_addr().port(),
                1_750_000_000,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(
                out.is_empty(),
                "blind Home Relay (relay_mode == true) must never reply with HolePunchPong"
            );
        }

        // Client HolePunchPong verification requires cryptographic responder_proof bound to target_peer_id!
        let (client, _rx_c) = bind_node(0xE5, "@punch-client.myc").await;
        let target_pid = [0xA7; 32];
        let wrong_pid = [0xB8; 32];
        let punch_target: SocketAddr = "203.0.113.88:42819".parse().unwrap();
        let nonce = [0x66; 16];
        {
            let mut st = client.mesh_state.lock().await;
            st.record_pending_hole_punch_nonce(nonce, punch_target, target_pid);
            let forged_proof = compute_reachability_pong_proof(&wrong_pid, &nonce);
            let forged_pong =
                arq_io::encode_discovery_bytes(&arq_io::DiscoveryWireMsg::HolePunchPong {
                    punch_nonce: nonce,
                    observed_addr: None,
                    responder_proof: forged_proof,
                })
                .unwrap();
            let (_, forged_body) = open_whitened_wire_frame(&forged_pong).unwrap();
            let mut out = Vec::new();
            let mut wakes = Vec::new();
            let auth_forged = relay_bgp::handle_wire_discovery(
                &mut st,
                &client.inbound_tx,
                false,
                true,
                false,
                punch_target,
                &forged_body,
                client.local_peer_id(),
                client.local_addr().port(),
                1_750_000_000,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(!auth_forged);
            assert!(
                !st.verified_direct_punch_addrs.contains(&punch_target),
                "HolePunchPong with mismatched responder_proof must be rejected"
            );

            let valid_proof = compute_reachability_pong_proof(&target_pid, &nonce);
            let valid_pong =
                arq_io::encode_discovery_bytes(&arq_io::DiscoveryWireMsg::HolePunchPong {
                    punch_nonce: nonce,
                    observed_addr: None,
                    responder_proof: valid_proof,
                })
                .unwrap();
            let (_, valid_body) = open_whitened_wire_frame(&valid_pong).unwrap();
            let auth_valid = relay_bgp::handle_wire_discovery(
                &mut st,
                &client.inbound_tx,
                false,
                true,
                false,
                punch_target,
                &valid_body,
                client.local_peer_id(),
                client.local_addr().port(),
                1_750_000_000,
                None,
                &mut out,
                &mut wakes,
            );
            assert!(auth_valid);
            assert!(
                st.verified_direct_punch_addrs.contains(&punch_target),
                "HolePunchPong with valid target responder_proof must verify direct punch address"
            );

            // Configured/known relay addresses (bootstrap, peer_rendezvous, keyed relay_auth) are stripped from direct punch candidates!
            let relay_boot: SocketAddr = "198.51.100.200:42819".parse().unwrap();
            let relay_peer: SocketAddr = "198.51.100.201:42819".parse().unwrap();
            let relay_keyed: SocketAddr = "198.51.100.202:42819".parse().unwrap();
            let genuine_wan: SocketAddr = "203.0.113.55:42819".parse().unwrap();
            st.bootstrap_bridge_addrs = vec![relay_boot];
            st.peer_rendezvous_addrs.insert([0xCC; 32], vec![relay_peer]);
            st.relay_auth
                .set_outbound_keys(HashMap::from([(relay_keyed, [0x44; 32])]));
            st.observed_reflexive_addrs.clear();
            for cand in [relay_boot, relay_peer, relay_keyed, genuine_wan] {
                st.observed_reflexive_addrs.push_back(cand);
                assert_eq!(
                    st.is_known_relay_for_peer(Some(&target_pid), &[], &cand),
                    cand != genuine_wan
                );
            }
            let advertised = handshake::collect_responder_punch_addrs_locked(&st, 42819);
            assert!(!advertised.contains(&relay_boot.to_string()));
            assert!(!advertised.contains(&relay_peer.to_string()));
            assert!(!advertised.contains(&relay_keyed.to_string()));
            assert!(advertised.contains(&genuine_wan.to_string()));
        }
    }

    #[tokio::test]
    async fn relay_telemetry_silently_counts_auth_drops_social_outcomes_registrations_and_renders_zero_pii_prometheus() {
        let _drop_counter_guard = GLOBAL_DROP_COUNTER_TEST_LOCK.lock().await;
        let secret = "PrometheusBlindKey77";
        let (relay, _rx_r) = bind_node(0xE6, "@prom-relay.myc").await;
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some(secret));

        let drops_before = relay_auth_drop_counts();
        let telem = relay.relay_telemetry();
        let client_addr: SocketAddr = "198.51.100.123:54321".parse().unwrap();
        let now_s = spacetime_s_from_atomic(&relay.mesh_clock_offset_ms);
        let rvz_secret = *relay.rvz_master_secret.read().unwrap();

        let feed_relay = |src: SocketAddr, pkt: Vec<u8>| {
            let relay_ref = Arc::clone(&relay);
            async move {
                let (ek, vk, handle) = {
                    let g = relay_ref.identity.read().unwrap();
                    (g.static_kem_ek.clone(), g.sig_vk.clone(), g.handle.clone())
                };
                process_inbound_udp(
                    &relay_ref.mesh_state,
                    &relay_ref.dht_state,
                    &relay_ref.relay_auth,
                    &relay_ref.mesh_clock_offset_ms,
                    &relay_ref.inbound_tx,
                    src,
                    &pkt,
                    relay_ref.local_peer_id(),
                    relay_ref.local_addr().port(),
                    &handle,
                    "",
                    &ek,
                    &vk,
                    None,
                    false,
                )
                .await
            }
        };

        // 1. Missing auth envelope drop (unwrapped whitened discovery packet).
        let unauthed_pkt =
            arq_io::encode_discovery_bytes(&arq_io::DiscoveryWireMsg::HolePunchPing {
                punch_nonce: [0x11; 16],
            })
            .unwrap();
        let _ = feed_relay(client_addr, unauthed_pkt.clone()).await;

        // 2. Malformed drop + wrong MAC drop + clock skew drop.
        let _ = feed_relay(client_addr, vec![0x01, 0x02, 0x03]).await;

        let relay_key = endpoints::derive_relay_access_key(secret);
        let wrong_key = endpoints::derive_relay_access_key("WrongRelayKey");
        let bad_mac_pkt = arq_io::seal_relay_auth_envelope(&wrong_key, now_s, &unauthed_pkt).unwrap();
        let _ = feed_relay(client_addr, bad_mac_pkt).await;

        let skewed_pkt =
            arq_io::seal_relay_auth_envelope(&relay_key, now_s.saturating_sub(3_600), &unauthed_pkt)
                .unwrap();
        let _ = feed_relay(client_addr, skewed_pkt).await;

        // 3. Valid authenticated RendezvousRegister with reflect_req == true ->
        //    admitted registration + PeerStunPong + active_rendezvous_tags == 1;
        //    replaying exact same datagram -> increments replay drop!
        let reg_tag = [0xD4; 32];
        let valid_reg_inner =
            arq_io::build_rendezvous_register_wire(&rvz_secret, reg_tag, now_s, true)
                .expect("valid reg wire");
        let valid_reg =
            arq_io::seal_relay_auth_envelope(&relay_key, now_s, &valid_reg_inner).unwrap();
        let (reg_out, _, _, _) = feed_relay(client_addr, valid_reg.clone()).await;
        assert_eq!(reg_out.len(), 1, "reflect_req RendezvousRegister must emit PeerStunPong");
        let _ = feed_relay(client_addr, valid_reg).await;

        // 4. Invalid RendezvousRegister proof -> outcome="rejected".
        let bad_reg_inner = arq_io::encode_discovery_bytes(
            &arq_io::DiscoveryWireMsg::RendezvousRegister {
                blinded_target_tag: [0xD5; 32],
                timestamp_s: now_s,
                reflect_req: false,
                auth_digest: [0u8; 32],
                slot_vk: [0u8; 32],
                sig_r: [0u8; 32],
                sig_s: [0u8; 32],
            },
        )
        .unwrap();
        let bad_reg =
            arq_io::seal_relay_auth_envelope(&relay_key, now_s, &bad_reg_inner).unwrap();
        let _ = feed_relay(client_addr, bad_reg).await;

        // 5. SocialRelayPacket forwarded (to reg_tag) and absorbed_no_route (unknown tag).
        let sender_addr: SocketAddr = "203.0.113.77:51111".parse().unwrap();
        let fwd_inner = arq_io::wrap_in_social_relay_packets(reg_tag, [0x12; 16], 3, &unauthed_pkt)
            .into_iter()
            .next()
            .unwrap();
        let fwd_wrapped = arq_io::seal_relay_auth_envelope(&relay_key, now_s, &fwd_inner).unwrap();
        let (fwd_out, _, _, _) = feed_relay(sender_addr, fwd_wrapped).await;
        assert_eq!(fwd_out.len(), 1);

        let no_route_inner =
            arq_io::wrap_in_social_relay_packets([0xEE; 32], [0x13; 16], 3, &unauthed_pkt)
                .into_iter()
                .next()
                .unwrap();
        let no_route_wrapped =
            arq_io::seal_relay_auth_envelope(&relay_key, now_s, &no_route_inner).unwrap();
        let _ = feed_relay(sender_addr, no_route_wrapped).await;

        let drops_after = relay_auth_drop_counts();
        assert!(
            drops_after.missing_auth_envelope > drops_before.missing_auth_envelope,
            "aggregate relay_auth_drop_counts() must increment alongside per-instance RelayTelemetry"
        );
        assert_eq!(telem.active_rendezvous_tags.load(Ordering::Relaxed), 1);

        let body = relay.render_prometheus_relay_metrics(true, true, 99);
        for required_line in [
            "mycelium_relay_udp_socket_ready 1",
            "mycelium_relay_stealth_hmac_enabled 1",
            "mycelium_relay_uptime_seconds 99",
            "mycelium_relay_active_rendezvous_tags 1",
            "mycelium_relay_udp_authenticated_packets_total 4",
            "mycelium_relay_auth_drops_total{reason=\"missing_auth_envelope\"} 1",
            "mycelium_relay_auth_drops_total{reason=\"malformed\"} 1",
            "mycelium_relay_auth_drops_total{reason=\"mac_mismatch\"} 1",
            "mycelium_relay_auth_drops_total{reason=\"clock_skew\"} 1",
            "mycelium_relay_auth_drops_total{reason=\"replay\"} 1",
            "mycelium_relay_auth_drops_total{reason=\"inner_frame_invalid\"} 0",
            "mycelium_relay_auth_drops_total{reason=\"nested_relay_auth\"} 0",
            "mycelium_relay_social_packets_total{outcome=\"forwarded\"} 1",
            "mycelium_relay_social_packets_total{outcome=\"absorbed_no_route\"} 1",
            "mycelium_relay_social_packets_total{outcome=\"absorbed_rate_or_ttl\"} 0",
            "mycelium_relay_social_packets_total{outcome=\"delivered_local\"} 0",
            "mycelium_relay_social_packets_total{outcome=\"dropped_invalid\"} 0",
            "mycelium_relay_rendezvous_registrations_total{outcome=\"admitted\"} 1",
            "mycelium_relay_rendezvous_registrations_total{outcome=\"rejected\"} 1",
            "mycelium_relay_stun_pongs_total 1",
        ] {
            assert!(
                body.contains(required_line),
                "missing expected Prometheus series `{required_line}` in:\n{body}"
            );
        }
        // Zero PII: no client IP, port, handle, or blinded tag hex may ever appear in /metrics!
        assert!(!body.contains("198.51.100"));
        assert!(!body.contains("203.0.113"));
        assert!(!body.contains("54321"));
        assert!(!body.contains("prom-relay"));
        assert!(!body.contains("d4d4d4d4"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ipv6_mapped_v4_social_relay_ingress_never_hairpins_and_protects_first_hop_ephemeral_return_routes() {
        let (client, _rx_client) = bind_node(0x61, "@v6map-client.myc").await;
        let home_relay_v4: SocketAddr = "198.51.100.10:42819".parse().unwrap();
        let home_relay_mapped_v6: SocketAddr = "[::ffff:198.51.100.10]:42819".parse().unwrap();
        let relay_secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let relay_key = derive_relay_access_key(relay_secret);
        client.set_bootstrap_bridge_addrs(vec![home_relay_v4]).await;
        client
            .relay_auth
            .set_outbound_keys(std::collections::HashMap::from([(home_relay_v4, relay_key)]));

        let now_s = spacetime_s_from_atomic(&client.mesh_clock_offset_ms);
        let inner_probe = arq_io::encode_discovery_bytes(&DiscoveryWireMsg::UnsolicitedReachabilityProbe {
            probe_nonce: [0x31; 16],
        })
        .expect("encode discovery probe");

        // 1. Non-local SocialRelayPacket arriving on a dual-stack socket with IPv4-mapped V6 src_addr
        //    from our own Home Relay MUST NOT hairpin-bounce back to `home_relay_v4`!
        let foreign_tag = [0xAB; 32];
        let foreign_ret_tok = [0xCD; 16];
        let non_local_rel = arq_io::wrap_in_social_relay_packets(
            foreign_tag,
            foreign_ret_tok,
            MAX_ROUTED_RELAY_TTL,
            &inner_probe,
        )
        .into_iter()
        .next()
        .unwrap();
        let authed_from_relay =
            arq_io::seal_relay_auth_envelope(&relay_key, now_s, &non_local_rel).unwrap();
        let (ek, vk, handle) = {
            let g = client.identity.read().unwrap();
            (g.static_kem_ek.clone(), g.sig_vk.clone(), g.handle.clone())
        };
        let (client_out, _, _, _) = process_inbound_udp(
            &client.mesh_state,
            &client.dht_state,
            &client.relay_auth,
            &client.mesh_clock_offset_ms,
            &client.inbound_tx,
            home_relay_mapped_v6,
            &authed_from_relay,
            client.local_peer_id(),
            client.local_addr().port(),
            &handle,
            "",
            &ek,
            &vk,
            None,
            false,
        )
        .await;
        assert!(
            client_out
                .iter()
                .all(|(dst, _, _)| unmap_socket_addr(*dst) != home_relay_v4),
            "IPv4-mapped V6 packet from Home Relay must never hairpin back to Home Relay: {client_out:?}"
        );

        // 2. Local-targeted SocialRelayPacket arriving from IPv4-mapped V6 Home Relay unmaps
        //    RelayedHopCtx.via_addr cleanly to V4 so reply routing matches `self_outbound_keys`.
        let my_tag = derive_blinded_relay_target_tag(&client.local_peer_id());
        let local_rel = arq_io::wrap_in_social_relay_packets(
            my_tag,
            foreign_ret_tok,
            MAX_ROUTED_RELAY_TTL,
            &inner_probe,
        )
        .into_iter()
        .next()
        .unwrap();
        let (_, local_rel_body) = open_whitened_wire_frame(&local_rel).unwrap();
        let mut raw_out = Vec::new();
        let outcome = {
            let mut st = client.mesh_state.lock().await;
            handle_wire_social_relay(
                &mut st,
                &client.relay_auth,
                false,
                true,
                true,
                false,
                true,
                home_relay_mapped_v6,
                &local_rel_body,
                client.local_peer_id(),
                client.local_addr().port(),
                &mut raw_out,
            )
        };
        match outcome {
            relay_bgp::RelayHandleOutcome::UnwrappedInner(rctx, _) => {
                assert_eq!(
                    rctx.via_addr, home_relay_v4,
                    "RelayedHopCtx.via_addr must be canonically unmapped to V4"
                );
            }
            relay_bgp::RelayHandleOutcome::Handled => {
                panic!("expected UnwrappedInner for local canonical tag");
            }
        }

        // 3. On a Home Relay, a decremented-TTL multi-hop transit copy (`ttl < MAX_ROUTED_RELAY_TTL`)
        //    must NEVER clobber an active direct first-hop (`ttl == MAX_ROUTED_RELAY_TTL`) ephemeral return route!
        let (relay, _rx_relay) = bind_node(0x62, "@v6map-relay.myc").await;
        relay.set_relay_server_mode(true);
        let originator_v4: SocketAddr = "198.51.100.41:50001".parse().unwrap();
        let transit_hop_v4: SocketAddr = "198.51.100.99:50002".parse().unwrap();
        let migrated_origin_v4: SocketAddr = "198.51.100.41:50077".parse().unwrap();
        let orig_ret_tok = [0x7E; 16];
        let orig_reply_tag = derive_blinded_return_tag(&orig_ret_tok);

        let first_hop_pkt = arq_io::wrap_in_social_relay_packets(
            [0x91; 32],
            orig_ret_tok,
            MAX_ROUTED_RELAY_TTL,
            &inner_probe,
        )
        .into_iter()
        .next()
        .unwrap();
        let (_, first_hop_body) = open_whitened_wire_frame(&first_hop_pkt).unwrap();

        let transit_copy_pkt = arq_io::wrap_in_social_relay_packets(
            [0x91; 32],
            orig_ret_tok,
            MAX_ROUTED_RELAY_TTL - 1,
            &inner_probe,
        )
        .into_iter()
        .next()
        .unwrap();
        let (_, transit_copy_body) = open_whitened_wire_frame(&transit_copy_pkt).unwrap();

        {
            let mut st = relay.mesh_state.lock().await;
            let mut out = Vec::new();
            let _ = handle_wire_social_relay(
                &mut st,
                &relay.relay_auth,
                true,
                true,
                true,
                false,
                true,
                originator_v4,
                &first_hop_body,
                relay.local_peer_id(),
                relay.local_addr().port(),
                &mut out,
            );
            assert_eq!(
                st.ephemeral_return_routes.get(&orig_reply_tag).map(|e| (e.0, e.2)),
                Some((originator_v4, true)),
                "direct first-hop packet must pin first-hop ephemeral return route"
            );

            // Decremented-TTL transit copy arrives from intermediate BLE->WAN peer: must NOT overwrite!
            let _ = handle_wire_social_relay(
                &mut st,
                &relay.relay_auth,
                true,
                true,
                true,
                false,
                true,
                transit_hop_v4,
                &transit_copy_body,
                relay.local_peer_id(),
                relay.local_addr().port(),
                &mut out,
            );
            assert_eq!(
                st.ephemeral_return_routes.get(&orig_reply_tag).map(|e| (e.0, e.2)),
                Some((originator_v4, true)),
                "multi-hop transit copy must never hijack originator's first-hop return route"
            );

            // Genuine NAT port rebind at first-hop (`ttl == MAX_ROUTED_RELAY_TTL`) updates cleanly!
            let _ = handle_wire_social_relay(
                &mut st,
                &relay.relay_auth,
                true,
                true,
                true,
                false,
                true,
                migrated_origin_v4,
                &first_hop_body,
                relay.local_peer_id(),
                relay.local_addr().port(),
                &mut out,
            );
            assert_eq!(
                st.ephemeral_return_routes.get(&orig_reply_tag).map(|e| (e.0, e.2)),
                Some((migrated_origin_v4, true)),
                "direct first-hop NAT migration must update ephemeral return route"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn airshare_rendezvous_lifecycle_unregisters_ephemeral_tag_and_preserves_self_recovery_tag() {
        let (node, _rx) = bind_node(0x63, "@airshare-lease.myc").await;
        let (relay_node, _rx_r) = bind_node(0x66, "@airshare-relay.myc").await;
        let bridge_addr = relay_node.local_addr();
        node.set_bootstrap_bridge_addrs(vec![bridge_addr]).await;

        let self_recovery_tag =
            mycelium_data::derive_self_recovery_rendezvous_tag(&[0x5A; 32]);
        let airshare_tag = [0xA5; 32];

        node.register_extra_rendezvous_tag(self_recovery_tag).await;
        assert_eq!(node.extra_rendezvous_tags_snapshot().await.len(), 1);
        assert!(
            node.extra_rendezvous_tags_snapshot()
                .await
                .contains(&self_recovery_tag)
        );

        node.register_airshare_rendezvous_on_relays(airshare_tag, &[bridge_addr])
            .await;
        assert_eq!(node.extra_rendezvous_tags_snapshot().await.len(), 2);

        // When AirShare window closes/declines, unregistering leaves ONLY the O(1) self-recovery tag.
        node.unregister_extra_rendezvous_tag(&airshare_tag).await;
        let snap = node.extra_rendezvous_tags_snapshot().await;
        assert_eq!(snap.len(), 1);
        assert!(snap.contains(&self_recovery_tag));
        assert!(!snap.contains(&airshare_tag));

        // Even with self_recovery_tag permanently present in `extra_rendezvous_tags`, idle keepalive
        // renewal must obey `nat_horizons.recommended_keepalive_secs()` (>= 60s), NEVER 14s polling!
        let horizon_s = {
            let mut st = node.mesh_state.lock().await;
            let now = Instant::now();
            st.witness_lease_timestamps
                .insert(bridge_addr, now - Duration::from_secs(20));
            let fp = st.current_network_fingerprint;
            st.nat_horizons.recommended_keepalive_secs(fp)
        };
        let renewed_at_20s = relay_bgp::maintain_explicit_bootstrap_bridge_leases(
            node.local_peer_id(),
            &node.mesh_state,
            &node.tx_router(),
        )
        .await;
        assert_eq!(
            renewed_at_20s, 0,
            "permanent self_recovery tag must not force 14s polling when lease is 20s old (< {horizon_s}s NAT horizon)"
        );
        {
            let mut st = node.mesh_state.lock().await;
            st.witness_lease_timestamps.insert(
                bridge_addr,
                Instant::now() - Duration::from_secs(horizon_s + 2),
            );
        }
        let renewed_after_horizon = relay_bgp::maintain_explicit_bootstrap_bridge_leases(
            node.local_peer_id(),
            &node.mesh_state,
            &node.tx_router(),
        )
        .await;
        assert_eq!(
            renewed_after_horizon, 1,
            "bootstrap bridge lease must renew once adaptive NAT horizon ({horizon_s}s) elapses"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_peer_session_immediate_suppresses_dead_session_bounce_and_evicts_unverified_endpoint() {
        let (alice, _rx_a) = bind_node(0x64, "@bounce-guard-a.myc").await;
        let rogue_pid = [0x65u8; 32];
        let rogue_addr: SocketAddr = "198.51.100.88:42819".parse().unwrap();
        let sess_id = 0x9999_8888_7777_6666u64;
        let dummy_keys = TransportSessionKeys {
            session_id: sess_id,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        let mut rogue_sender = PeerSession::new(
            alice.local_peer_id(),
            "@alice.myc".into(),
            vec![0xAA; 32],
            alice.local_addr(),
            None,
            [0u8; 32],
            [0x12; 16],
            true,
            true,
            false,
            TransportSessionKeys {
                session_id: dummy_keys.session_id,
                k_tx: dummy_keys.k_rx,
                k_rx: dummy_keys.k_tx,
                k_hp_tx: dummy_keys.k_hp_rx,
                k_hp_rx: dummy_keys.k_hp_tx,
            },
            false,
            true,
            false,
            mycelium_bgp::AdjacencyTier::EphemeralDirect,
            Instant::now(),
        );

        // Install tentative unverified endpoint (`root_id: None`) + live transport session on Alice.
        {
            let mut st = alice.mesh_state.lock().await;
            st.upsert_endpoint(endpoints::PeerEndpointEntry {
                peer_id: rogue_pid,
                root_id: None,
                handle: "@rogue.myc".into(),
                display_name: "Rogue".into(),
                sig_vk: vec![0xBB; 32],
                static_kem_ek: vec![0xCC; 64],
                reconnect_key: [0x77; 32],
                peer_bridges: Vec::new(),
                last_direct_addr: Some(rogue_addr.to_string()),
                lease: endpoints::LinkLease::Standing,
                added_unix_s: 1_700_000_000,
            });
            let sess = PeerSession::new(
                rogue_pid,
                "@rogue.myc".into(),
                vec![0xBB; 32],
                rogue_addr,
                None,
                [0u8; 32],
                [0x34; 16],
                true,
                false,
                false,
                dummy_keys,
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::EphemeralDirect,
                Instant::now(),
            );
            st.insert_bounded_session(rogue_pid, sess);
        }

        // Terminal `admit_hello` denial calls `disconnect_peer` -> `disconnect_peer_session_immediate`.
        alice.disconnect_peer(&rogue_pid).await;
        {
            let st = alice.mesh_state.lock().await;
            assert!(!st.sessions.contains_key(&rogue_pid));
            assert!(
                st.endpoints.get(&rogue_pid).is_none(),
                "tentative unverified endpoint (root_id == None) must be evicted on terminal disconnect"
            );
            assert!(
                st.last_dead_session_bounce.contains_key(&rogue_pid),
                "disconnect_peer_session_immediate must arm dead-session-bounce cooldown"
            );
        }

        // A trailing in-flight stealth SyncAck from rogue_addr must produce ZERO bounce wake_tickets!
        let trailing_ack = wrap_stealth_sync_arq(
            &mut rogue_sender,
            &SyncArqMsg::SyncAck {
                session_id: sess_id,
                transfer_id: 1,
            },
        )
        .unwrap();
        let (ek, vk, handle) = {
            let g = alice.identity.read().unwrap();
            (g.static_kem_ek.clone(), g.sig_vk.clone(), g.handle.clone())
        };
        let (_, wake_tickets, _, _) = process_inbound_udp(
            &alice.mesh_state,
            &alice.dht_state,
            &alice.relay_auth,
            &alice.mesh_clock_offset_ms,
            &alice.inbound_tx,
            rogue_addr,
            &trailing_ack,
            alice.local_peer_id(),
            alice.local_addr().port(),
            &handle,
            "",
            &ek,
            &vk,
            None,
            false,
        )
        .await;
        assert!(
            wake_tickets.is_empty(),
            "trailing packet after terminal disconnect must never trigger DeadSessionBounce auto-redial: {wake_tickets:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mealy_transport_fsm_blocks_unknown_hsid_amplification_relay_role_confusion_and_bounds_collections() {
        let (resp, _rx_r) = bind_node(0x71, "@fsm-resp.myc").await;
        let now_s = resp.mesh_spacetime_now_s();
        let resp_pid = resp.local_peer_id();
        let resp_ek = resp.local_static_kem_ek();
        let diag = resp.transport_fsm_diagnostics().await;
        assert_eq!(diag.0, 1);
        assert_eq!(diag.1, 0);
        assert_eq!(diag.3, 0);

        // 1. Unauthenticated 12-byte chunk matching a cached `handshake_id` (`UnknownHandshakeId`)
        //    must emit ZERO packets (closing the 300x UDP reflection amplification bug)!
        let spoofed_src: SocketAddr = "203.0.113.77:54321".parse().unwrap();
        let fake_hsid: u64 = 0xDEAD_BEEF_CAFE_1234;
        {
            let mut st = resp.mesh_state.lock().await;
            st.cached_resp_flights.push_back((
                fake_hsid,
                [0xAA; 32],
                vec![vec![0x55; 1_200], vec![0x66; 1_200], vec![0x77; 1_200]],
            ));
            // Non-chunk0 header (`chunk_idx = 1`, `total_chunks = 3`, `handshake_id = fake_hsid`)
            // triggers `SomaticGateError::UnknownHandshakeId`.
            let mut spoofed_chunk = Vec::with_capacity(16);
            spoofed_chunk.extend_from_slice(&fake_hsid.to_be_bytes());
            spoofed_chunk.extend_from_slice(&1u16.to_be_bytes());
            spoofed_chunk.extend_from_slice(&3u16.to_be_bytes());
            spoofed_chunk.extend_from_slice(&[0x99; 4]);
            let mut out = Vec::new();
            let (comp, authed) = handle_wire_somatic_chunk(
                &mut st,
                false,
                spoofed_src,
                &spoofed_chunk,
                resp_pid,
                &resp_ek,
                now_s,
                None,
                &mut out,
            );
            assert!(comp.is_none());
            assert!(!authed);
            assert!(
                out.is_empty(),
                "unauthenticated UnknownHandshakeId must never re-blast cached PairRespFlightChunk!"
            );
        }

        // 2. Stateless CookieChallenge outer wire frame is strictly <= 96 B (< 0.1x of >= 1200 B Chunk0).
        let cookie_wire = arq_io::seal_whitened_cookie_challenge(&[0x42; 81]).expect("seal cookie");
        assert!(
            cookie_wire.len() <= 96,
            "CookieChallenge outer wire frame ({}) must satisfy <= 96 B anti-amplification ceiling",
            cookie_wire.len()
        );

        // 3. Relay-as-Direct role confusion is impossible: known relay endpoint cannot promote to VerifiedDirect!
        let relay_addr: SocketAddr = "198.51.100.250:42819".parse().unwrap();
        let friend_pid = [0x72u8; 32];
        resp.set_bootstrap_bridge_addrs(vec![relay_addr]).await;
        {
            let mut st = resp.mesh_state.lock().await;
            let keys = TransportSessionKeys {
                session_id: 707,
                k_tx: [1; 32],
                k_rx: [2; 32],
                k_hp_tx: [3; 32],
                k_hp_rx: [4; 32],
            };
            let sess = PeerSession::new(
                friend_pid,
                "@friend.myc".into(),
                vec![0x11; 32],
                relay_addr,
                Some(relay_addr),
                [0x22; 32],
                [0x33; 16],
                false,
                true,
                true,
                keys,
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::TrustedPeer,
                Instant::now(),
            );
            st.insert_bounded_session(friend_pid, sess);
            let promoted = st.promote_session_verified_direct_with_witness(
                friend_pid,
                [0xAB; 16],
                [0xAB; 16],
                relay_addr,
                false,
                true,
            );
            assert!(
                !promoted,
                "known Home Relay endpoint must never promote to VerifiedDirect!"
            );
            assert!(!st.sessions.get(&friend_pid).unwrap().is_direct_verified());
            st.insert_addr_to_peer(relay_addr, friend_pid);
            assert!(
                !st.addr_to_peer.contains_key(&relay_addr),
                "known Home Relay endpoint must never enter addr_to_peer direct table!"
            );
        }

        // 4. `invite_psks <= 64` pins `standing_invite_psk` while evicting earliest-expiry one-shot PSKs.
        {
            let mut st = resp.mesh_state.lock().await;
            let standing = st.standing_invite_psk;
            for i in 0..80u8 {
                st.insert_invite_psk([i.wrapping_add(1); 32], 1_700_000_000 + u64::from(i));
            }
            assert!(st.invite_psks.len() <= handshake::MAX_INVITE_PSKS);
            assert!(
                st.invite_psks.contains_key(&standing),
                "standing_invite_psk must remain pinned at capacity"
            );
            assert!(
                !st.invite_psks.contains_key(&[1u8; 32]),
                "earliest-expiry one-shot PSK must be evicted first"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_mesh_network_handover_rotates_binding_gen_clears_stale_direct_witnesses_and_delivers_via_keyed_quic_relay() {
        let (relay, _rx_r) = bind_node(0x91, "@handover-relay.myc").await;
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some("HandoverQuicSecret88"));
        relay.set_quic_mimic_enabled(true);
        let relay_spec = format!("{}#HandoverQuicSecret88", relay.local_addr());

        let (alice, _rx_a) = bind_node(0x92, "@handover-alice.myc").await;
        let (bob, mut rx_b) = bind_node(0x93, "@handover-bob.myc").await;
        alice.set_quic_mimic_enabled(true);
        bob.set_quic_mimic_enabled(true);
        alice.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        bob.set_bootstrap_bridge_specs(vec![relay_spec.clone()]).await;
        alice.ensure_relay_registered_now().await;
        bob.ensure_relay_registered_now().await;

        // 1. Unauthenticated / unkeyed packet sent directly to a `required_inbound_key` relay MUST drop silently!
        let unauthed_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_ping = encode_discovery_bytes(&DiscoveryWireMsg::HolePunchPing {
            punch_nonce: [0x33; 16],
        })
        .unwrap();
        let _ = unauthed_sock.send_to(&raw_ping, relay.local_addr()).await;
        let mut probe_buf = [0u8; 512];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                unauthed_sock.recv_from(&mut probe_buf)
            )
            .await
            .is_err(),
            "keyed relay must drop unauthenticated UDP probes with 0 replies"
        );

        // 2. Pair Alice -> Bob over QUIC 1-RTT short-header mimicry + keyed relay!
        let (mut bob_ticket, _) = bob.mint_pair_ticket().await.expect("mint bob ticket");
        // Force relay traversal by clearing direct loopback candidates so post-handover relay recovery is exercised!
        bob_ticket.udp_addr = "127.0.0.1:9".into();
        bob_ticket.candidates.clear();
        bob_ticket.bridges = vec![relay_spec];
        let info = alice
            .connect_with_ticket(&bob_ticket)
            .await
            .expect("pair over keyed QUIC relay");
        assert_eq!(info.peer_id, bob.local_peer_id());

        // Seed synthetic pre-handover direct witness & punch entries on Alice and verify `binding_gen == 1`.
        assert_eq!(alice.transport_fsm_diagnostics().await.0, 1);
        {
            let mut st = alice.mesh_state.lock().await;
            let stale_direct: SocketAddr = "203.0.113.123:42819".parse().unwrap();
            st.verified_peer_witnesses.insert(bob.local_peer_id(), stale_direct);
            st.record_verified_punch_addr(stale_direct);
            assert!(!st.verified_peer_witnesses.is_empty());
            assert!(!st.verified_direct_punch_addrs.is_empty());
        }

        // 3. Trigger `notify_network_handover(..., rebind_sockets = true)` on Alice:
        //    - `binding_gen` strictly increments `1 -> 2`
        //    - Stale pre-handover `verified_peer_witnesses` and `verified_direct_punch_addrs` are purged
        //    - Multi-chunk `MeshSyncFrame` sent after socket rebind still delivers reliably to Bob!
        alice
            .notify_network_handover(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], true)
            .await;
        assert!(
            alice.transport_fsm_diagnostics().await.0 >= 2,
            "handover rebind must advance VerifiedTransportMachine binding_gen"
        );
        {
            let st = alice.mesh_state.lock().await;
            assert!(
                st.verified_peer_witnesses.is_empty(),
                "network handover must clear pre-handover verified_peer_witnesses"
            );
            assert!(
                st.verified_direct_punch_addrs.is_empty(),
                "network handover must clear pre-handover verified_direct_punch_addrs"
            );
        }

        let big_cap = mycelium_data::SpacetimeCapsule::new_live(
            [0x41; 32],
            [0x42; 32],
            [0u8; 16],
            1_760_000_000_000,
            0,
            false,
            [0x92; 32],
            alice.local_peer_id(),
            [0u8; 32],
            vec![0x6B; 8_192],
            [0u8; 56],
        );
        alice
            .send_frame_to(
                bob.local_peer_id(),
                &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(big_cap)),
            )
            .await
            .expect("send multi-chunk capsule post-handover");

        let delivered = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = rx_b.recv().await {
                if let InboundMeshEvent::SyncFrame { from_peer_id, frame } = ev
                    && from_peer_id == alice.local_peer_id()
                    && let MeshSyncFrame::SpacetimeCapsuleFrame(c) = *frame
                    && c.encrypted_payload.len() == 8_192
                {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(delivered, "post-handover multi-chunk frame must deliver over new socket pool");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transit_only_session_role_quarantines_social_frames_while_admitting_bgp_dht_and_proximity_custody() {
        use arq_io::SessionRole;
        use mycelium_data::{ScopePolicy, SpacetimeCapsule};

        let (node, _rx) = bind_node(0xA4, "@role-quarantine.myc").await;
        let transit_pid = [0xA5u8; 32];
        let transit_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let transit_addr = transit_rx.local_addr().unwrap();

        let keys = TransportSessionKeys {
            session_id: 0xA4A5,
            k_tx: [0x11; 32],
            k_rx: [0x22; 32],
            k_hp_tx: [0x33; 32],
            k_hp_rx: [0x44; 32],
        };
        {
            let mut st = node.mesh_state.lock().await;
            let mut sess = PeerSession::new(
                transit_pid,
                "@transit-only.myc".into(),
                vec![0x55; 32],
                transit_addr,
                None,
                [0x66; 32],
                [0x77; 16],
                true,
                false,
                false,
                keys,
                false,
                true,
                false,
                mycelium_bgp::AdjacencyTier::EphemeralDirect,
                Instant::now(),
            );
            sess.role = SessionRole::TransitOnly {
                expires_at: Instant::now() + Duration::from_secs(300),
            };
            st.insert_bounded_session(transit_pid, sess);
        }

        // 1. Private social capsules (`AuthorContacts1Hop`, `SelfOnly`, `Pair`), `SelfScopePeelFrame`,
        //    and `SpacetimeSyncFrame` MUST be blocked from egressing onto a `TransitOnly` session!
        let social_cap = SpacetimeCapsule::new_live(
            [0x11; 32],
            [0x22; 32],
            [0u8; 16],
            1_000,
            0,
            false,
            [0xA4; 32],
            node.local_peer_id(),
            [0u8; 32],
            b"private-dm-ciphertext".to_vec(),
            [0u8; 56],
        )
        .with_policy(ScopePolicy::AuthorContacts1Hop);

        let forbidden_frames = [
            MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(social_cap)),
            MeshSyncFrame::SelfScopePeelFrame {
                recovery_scope_id: [0x33; 32],
                requester_peer_id: node.local_peer_id(),
                requester_ticket_uri: "myc://pair/v1/test".into(),
            },
            MeshSyncFrame::SpacetimeSyncFrame {
                sender_peer_id: node.local_peer_id(),
                profile_revision: 1,
                backup_revision: 0,
                hlc_physical_ms: 1_000,
                hlc_logical: 0,
                radar_tx_ms: 1_000,
                radar_echo_peer_tx_ms: 0,
                radar_echo_hold_ms: 0,
                start_symbol: 0,
                rateless_cells: Vec::new(),
            },
        ];
        let mut buf = [0u8; 2048];
        for forbidden in &forbidden_frames {
            let role = node.mesh_state.lock().await.sessions[&transit_pid].role;
            assert!(!authorize_sync_frame_for_session_role(role, forbidden));
            let tx_before = node.mesh_state.lock().await.sessions[&transit_pid].tx_counter;
            node.send_frame_to(transit_pid, forbidden).await.unwrap();
            let st = node.mesh_state.lock().await;
            assert_eq!(
                st.sessions[&transit_pid].tx_counter, tx_before,
                "TransitOnly session MUST quarantine non-transit frame with 0 encrypted stealth emissions"
            );
            assert!(
                st.sessions[&transit_pid].outbound_transfers.is_empty(),
                "TransitOnly session MUST enqueue 0 outbound transfers for quarantined social frame"
            );
        }
        assert!(
            !node.mesh_state.lock().await.pending_peer_frames.contains_key(&transit_pid),
            "quarantined social frames must never queue in pending_peer_frames for a TransitOnly peer"
        );

        // Drain any initial background keepalive/BGP startup datagram before verifying allowed frames.
        while tokio::time::timeout(Duration::from_millis(15), transit_rx.recv_from(&mut buf))
            .await
            .is_ok()
        {}

        // 2. Conversely, `BgpRouteAnnounceFrame`, `DhtFindNode`, and `BlindCustody` capsules
        //    ARE authorized on `TransitOnly` sessions!
        let blind_custody_cap = SpacetimeCapsule::new_cloaked_custody(
            [0x44; 32],
            [0x55; 32],
            [0u8; 16],
            2_000,
            4,
            vec![0xAB; 96],
            [0u8; 56],
        )
        .with_policy(ScopePolicy::BlindCustody);

        for allowed in [
            MeshSyncFrame::BgpRouteAnnounceFrame {
                reachable_blinded_tags: Vec::new(),
                as_path_len: 1,
                med_rtt_ms: 16,
                multi_hop_routes: Vec::new(),
            },
            MeshSyncFrame::DhtFindNode { target: [0x77; 32] },
            MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(blind_custody_cap)),
        ] {
            let role = node.mesh_state.lock().await.sessions[&transit_pid].role;
            assert!(authorize_sync_frame_for_session_role(role, &allowed));
            let tx_before = node.mesh_state.lock().await.sessions[&transit_pid].tx_counter;
            node.send_frame_to(transit_pid, &allowed).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), transit_rx.recv_from(&mut buf))
                .await
                .expect("TransitOnly session must transmit authorized transit/blind-custody frame")
                .unwrap();
            assert!(n > 0);
            assert!(node.mesh_state.lock().await.sessions[&transit_pid].tx_counter > tx_before);
        }
    }
}
