// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use http::StatusCode;
use mycelium_data::spacetime_capsule::{
    CAPSULE_FLAG_CLOAKED_CUSTODY, CAPSULE_FLAG_CUSTODY_NULLIFIER, CAPSULE_FLAG_TOMBSTONE,
    IncrementalRatelessStore, rateless_symbol_maps_digest,
};
use mycelium_data::verified_frontier_data::{
    CAPSULE_JOIN_ACCEPT_REMOTE, CAPSULE_JOIN_KEEP_LOCAL, MAX_PROPER_TIME_OFFSET_MS,
    MAX_RADAR_RTT_MS, RATELESS_INITIAL_PREFIX_CELLS, decide_capsule_lattice_join,
    einstein_poincare_radar_sample, entangled_hlc_observe_remote, entangled_hlc_tick_send,
    hlc_causal_tick_and_observe, rateless_harmonic_density_params, retained_capsule_payload_bytes,
    verified_sketch_indices, verify_capsule_join_commutativity_step,
    verify_spacetime_header_well_formed,
};
use mycelium_data::{ScopePolicy, peel_rateless_difference};
use mycelium_ui::UiError;
use mycelium_ui::fabric::client_server::{ClientServerSpacetimeBackend, SpacetimeHubServer};
use mycelium_ui::fabric::mesh::MeshSpacetimeBackend;
use mycelium_ui::fabric::*;
use mycelium_ui::transport::{
    ConnectedPeerInfo, InboundMeshEvent, LiveMeshEngine, LivePairTicket, MeshSyncFrame,
    SignedDhtAuthorRecord, dht_key_for_handle, dht_key_for_root,
};
use mycelium_ui::transport_port::{
    BoxFuture, CapsuleTransport, FrameTransport, MeshEndpointControl, PeerDirectory,
};
use mycelium_ui::verified_kernels::{
    MAX_ROUTED_RELAY_TTL, NOTIF_KIND_BROADCAST_POST, NOTIF_KIND_CHAT_REACTION,
    NOTIF_KIND_DIRECT_MESSAGE, NOTIF_KIND_EVENT_ADDRESS_UNLOCKED, NOTIF_KIND_EVENT_INVITE,
    NOTIF_KIND_EVENT_MESSAGE, NOTIF_KIND_EVENT_RSVP, NOTIF_KIND_EVENT_UPDATE,
    NOTIF_KIND_FRIEND_INTRODUCTION, NOTIF_KIND_GROUP_MESSAGE, NOTIF_KIND_MENTION,
    NOTIF_KIND_NEW_FRIEND, NOTIF_KIND_POST_REACTION, NOTIF_KIND_POST_REPLY,
    NOTIF_KIND_POST_REPOST_OR_QUOTE, NOTIF_KIND_WALL_NOTE,
    OSC_CUSTODY_MODE_KEM_BUNDLED, OSC_CUSTODY_MODE_SYMMETRIC, OsmoticSlotObject,
    PREFIX_TRIE_LEAF_QUANTUM, PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS, PREFIX_TRIE_MAX_DEPTH,
    PREFIX_TRIE_MAX_K_PER_PREFIX, RECEIPT_STATE_READ, RECEIPT_STATE_RECEIVED, RECEIPT_STATE_SENT,
    RSVP_DEADLINE_MODE_ABSOLUTE, RSVP_DEADLINE_MODE_NONE, RSVP_DEADLINE_MODE_RELATIVE,
    RSVP_STATUS_GOING, RSVP_STATUS_MAYBE, RSVP_STATUS_NOT_GOING, adaptive_clique_erasure_k_and_fanout,
    admit_authenticated_capsule_seam, authorize_apk_install_scalar,
    authorize_apk_update_release_kernel, authorize_gathering_invite_mutation,
    authorize_gathering_update, authorize_l2_multicast_impulse, authorize_social_relay_forward,
    bound_prefix_trie_active_neighbors,
    classify_message_receipt_state, compute_cumulative_rateless_demand_window,
    compute_littles_law_retention_s, compute_quiescent_sync_action, compute_social_relay_plan,
    compute_yukawa_congestion_rho, decide_bilateral_cross_dial_session_install,
    decide_constellation_manifest_epoch, decide_osc_secret_adoption_and_mode,
    decide_transactional_apk_migration, decay_closeness_q16, deposit_closeness_impulse_q16,
    effective_rsvp_status, evaluate_relay_hop_gate, evaluate_unique_target_notification,
    gathering_stack_tier, gibbs_binding_energy_exec, gibbs_lattice_affinity_binding_energy,
    is_apk_equivocation_pair_kernel, is_emergent_close_friend_q16, is_rsvp_transition_allowed,
    lyapunov_xor_step_descends, mycorrhizal_conductance_q16, peers_are_4axis_disjoint_raw,
    resolve_rsvp_deadline_ms, select_cloaked_dyadic_tier_bytes,
    select_kirchhoff_boundary_and_interior_slots, select_prefix_trie_bgp_indices,
    should_emit_receipt_advance, split_spray_and_focus_quota, token_bucket_step_exec,
    update_jacobson_karels_rtt, verify_custody_nullifier_transition,
    verify_device_root_binding_gate, verify_littles_law_memory_bound,
    verify_spray_focus_traffic_bound, witness_anchor_conductance_q16, yukawa_wave_relay_step_q16,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

// ============================================================================
// Section 1: Deterministic PRNG, NVMe Vaults, InMemoryTransportHub & DualEngineHarness
// ============================================================================

static PARITY_VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug)]
struct DeterministicRng(u64);

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        assert!(bound > 0);
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }
}

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let seq = PARITY_VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp").join(format!(
            "myc-parity-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create /var/tmp parity vault dir");
        Self { path }
    }

    fn vault_dir(&self) -> VaultDirPath {
        VaultDirPath::from_path(&self.path)
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn wait_until_line<F, Fut>(timeout_ms: u64, line: u32, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms at line {line} waiting for parity condition"
        );
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
}

macro_rules! wait_until {
    ($timeout_ms:expr, $pred:expr) => {
        wait_until_line($timeout_ms, line!(), $pred)
    };
}

async fn wait_until_pulsing_line<F, Fut>(
    timeout_ms: u64,
    line: u32,
    nodes: &[&Arc<dyn SpacetimeBackend>],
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
            "timed out after {timeout_ms}ms at line {line} waiting for pulsing condition (iters={iter})"
        );
        iter += 1;
        if iter == 1 || iter % 4 == 0 {
            for node in nodes {
                let _ = node.trigger_reconciliation_pulse().await;
            }
        }
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
}

macro_rules! wait_until_pulsing {
    ($timeout_ms:expr, $nodes:expr, $pred:expr) => {
        wait_until_pulsing_line($timeout_ms, line!(), $nodes, $pred)
    };
}

fn clone_sync_frame_via_cbor(frame: &MeshSyncFrame) -> MeshSyncFrame {
    let mut buf = Vec::with_capacity(256);
    ciborium::into_writer(frame, &mut buf).expect("encode MeshSyncFrame");
    ciborium::from_reader(buf.as_slice()).expect("decode MeshSyncFrame")
}

#[derive(Clone)]
struct InMemoryNodeRecord {
    peer_id: [u8; 32],
    handle: String,
    kem_ek: Vec<u8>,
    sig_vk: Vec<u8>,
    addr: SocketAddr,
    inbound_tx: mpsc::Sender<InboundMeshEvent>,
    connected: BTreeMap<[u8; 32], ConnectedPeerInfo>,
    revoked_peers: BTreeSet<[u8; 32]>,
    bootstrap_bridges: Vec<String>,
    active_bridges: Vec<String>,
    friend_bridges: BTreeMap<[u8; 32], Vec<String>>,
    extra_rendezvous_tags: BTreeSet<[u8; 32]>,
    relay_server_mode: bool,
}

#[derive(Default)]
struct InMemoryHubState {
    next_port: u16,
    nodes: BTreeMap<[u8; 32], InMemoryNodeRecord>,
    blocked_edges: BTreeSet<([u8; 32], [u8; 32])>,
    dht_records: BTreeMap<[u8; 32], SignedDhtAuthorRecord>,
    drop_every_n: Option<u64>,
    tx_counter: u64,
    hold_outbound: bool,
    held_queue: Vec<([u8; 32], [u8; 32], MeshSyncFrame)>,
    frames_sent: u64,
    frames_delivered: u64,
    frames_dropped: u64,
}

/// Deterministic in-memory `CapsuleTransport` hub supporting instant mesh delivery,
/// symmetric/asymmetric network partitions, packet drop injection, and out-of-order replay.
struct InMemoryTransportHub {
    state: StdMutex<InMemoryHubState>,
}

impl InMemoryTransportHub {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(InMemoryHubState {
                next_port: 41_000,
                ..InMemoryHubState::default()
            }),
        })
    }

    fn allocate_addr(&self) -> SocketAddr {
        let mut st = self.state.lock().expect("hub lock");
        let port = st.next_port;
        st.next_port = st.next_port.saturating_add(1);
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn register_node(
        &self,
        peer_id: [u8; 32],
        handle: String,
        kem_ek: Vec<u8>,
        sig_vk: Vec<u8>,
        addr: SocketAddr,
        inbound_tx: mpsc::Sender<InboundMeshEvent>,
    ) {
        let mut st = self.state.lock().expect("hub lock");
        st.nodes.insert(
            peer_id,
            InMemoryNodeRecord {
                peer_id,
                handle,
                kem_ek,
                sig_vk,
                addr,
                inbound_tx,
                connected: BTreeMap::new(),
                revoked_peers: BTreeSet::new(),
                bootstrap_bridges: Vec::new(),
                active_bridges: Vec::new(),
                friend_bridges: BTreeMap::new(),
                extra_rendezvous_tags: BTreeSet::new(),
                relay_server_mode: false,
            },
        );
    }

    fn unregister_node(&self, peer_id: [u8; 32]) {
        let mut st = self.state.lock().expect("hub lock");
        st.nodes.remove(&peer_id);
        for node in st.nodes.values_mut() {
            node.connected.remove(&peer_id);
        }
    }

    fn partition_islands(&self, island_a: &[[u8; 32]], island_b: &[[u8; 32]]) {
        let mut st = self.state.lock().expect("hub lock");
        for &a in island_a {
            for &b in island_b {
                st.blocked_edges.insert((a, b));
                st.blocked_edges.insert((b, a));
            }
        }
    }

    fn heal_all(&self) {
        let mut st = self.state.lock().expect("hub lock");
        st.blocked_edges.clear();
    }

    fn set_drop_every_n(&self, n: Option<u64>) {
        let mut st = self.state.lock().expect("hub lock");
        st.drop_every_n = n;
    }

    fn set_hold_outbound(&self, hold: bool) {
        let mut st = self.state.lock().expect("hub lock");
        st.hold_outbound = hold;
    }

    fn flush_held_frames(&self, reverse_order: bool) -> usize {
        let items = {
            let mut st = self.state.lock().expect("hub lock");
            let mut q = std::mem::take(&mut st.held_queue);
            if reverse_order {
                q.reverse();
            }
            q
        };
        let mut delivered = 0usize;
        for (from, to, frame) in items {
            if self.deliver_direct(from, to, frame) {
                delivered += 1;
            }
        }
        delivered
    }

    fn deliver_direct(&self, from: [u8; 32], to: [u8; 32], frame: MeshSyncFrame) -> bool {
        let tx_opt = {
            let mut st = self.state.lock().expect("hub lock");
            st.frames_sent += 1;
            if st.blocked_edges.contains(&(from, to)) {
                st.frames_dropped += 1;
                return false;
            }
            if st.nodes.get(&to).is_some_and(|n| n.revoked_peers.contains(&from)) {
                st.frames_dropped += 1;
                return false;
            }
            if let Some(n) = st.drop_every_n {
                st.tx_counter += 1;
                if n > 0 && st.tx_counter % n == 0 {
                    st.frames_dropped += 1;
                    return false;
                }
            }
            if st.hold_outbound {
                st.held_queue.push((from, to, frame));
                return false;
            }
            let tx = st.nodes.get(&to).map(|n| n.inbound_tx.clone());
            if tx.is_some() {
                st.frames_delivered += 1;
            }
            tx
        };
        if let Some(tx) = tx_opt {
            let _ = tx.try_send(InboundMeshEvent::SyncFrame {
                from_peer_id: from,
                frame: Box::new(frame),
            });
            true
        } else {
            false
        }
    }

    fn stats(&self) -> (u64, u64, u64) {
        let st = self.state.lock().expect("hub lock");
        (st.frames_sent, st.frames_delivered, st.frames_dropped)
    }

    fn inject_sync_frame(&self, from: [u8; 32], to: [u8; 32], frame: MeshSyncFrame) -> bool {
        let tx_opt = {
            let st = self.state.lock().expect("hub lock");
            st.nodes.get(&to).map(|n| n.inbound_tx.clone())
        };
        if let Some(tx) = tx_opt {
            tx.try_send(InboundMeshEvent::SyncFrame {
                from_peer_id: from,
                frame: Box::new(frame),
            })
            .is_ok()
        } else {
            false
        }
    }
}

struct InMemoryNodeTransport {
    hub: Arc<InMemoryTransportHub>,
    peer_id: [u8; 32],
    kem_ek: Vec<u8>,
    kem_dk: Zeroizing<Vec<u8>>,
    addr: SocketAddr,
    clock_offset_ms: AtomicI64,
    closed: AtomicBool,
}

impl InMemoryNodeTransport {
    fn new(
        hub: Arc<InMemoryTransportHub>,
        peer_id: [u8; 32],
        kem_ek: Vec<u8>,
        kem_dk: Zeroizing<Vec<u8>>,
        addr: SocketAddr,
    ) -> Arc<Self> {
        Arc::new(Self {
            hub,
            peer_id,
            kem_ek,
            kem_dk,
            addr,
            clock_offset_ms: AtomicI64::new(0),
            closed: AtomicBool::new(false),
        })
    }
}

impl FrameTransport for InMemoryNodeTransport {
    fn local_peer_id(&self) -> [u8; 32] {
        self.peer_id
    }

    fn local_static_kem_ek(&self) -> Vec<u8> {
        self.kem_ek.clone()
    }

    fn local_static_kem_keypair(&self) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Some((self.kem_ek.clone(), self.kem_dk.clone()))
    }

    fn peer_static_kem_ek<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            let st = self.hub.state.lock().expect("hub lock");
            st.nodes.get(peer_id).map(|n| n.kem_ek.clone())
        })
    }

    fn connected_peers(&self) -> BoxFuture<'_, Vec<ConnectedPeerInfo>> {
        Box::pin(async move {
            let st = self.hub.state.lock().expect("hub lock");
            let mut out = Vec::new();
            if let Some(me) = st.nodes.get(&self.peer_id) {
                for (pid, info) in &me.connected {
                    if !st.blocked_edges.contains(&(self.peer_id, *pid))
                        && !me.revoked_peers.contains(pid)
                    {
                        out.push(info.clone());
                    }
                }
            }
            out
        })
    }

    fn send_frame_to<'a>(
        &'a self,
        target_peer_id: [u8; 32],
        frame: &'a MeshSyncFrame,
    ) -> BoxFuture<'a, Result<(), UiError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(UiError::LiveMesh("transport closed".into()));
            }
            let cloned = clone_sync_frame_via_cbor(frame);
            let _ = self.hub.deliver_direct(self.peer_id, target_peer_id, cloned);
            Ok(())
        })
    }

    fn broadcast_frame_except<'a>(
        &'a self,
        frame: &'a MeshSyncFrame,
        exclude: &'a [[u8; 32]],
    ) -> BoxFuture<'a, Result<usize, UiError>> {
        Box::pin(async move {
            let targets: Vec<[u8; 32]> = {
                let st = self.hub.state.lock().expect("hub lock");
                st.nodes
                    .get(&self.peer_id)
                    .map(|me| {
                        me.connected
                            .keys()
                            .copied()
                            .filter(|pid| !exclude.contains(pid))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let mut count = 0usize;
            for pid in targets {
                if self
                    .hub
                    .deliver_direct(self.peer_id, pid, clone_sync_frame_via_cbor(frame))
                {
                    count += 1;
                }
            }
            Ok(count)
        })
    }

    fn connect_with_ticket<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        self.connect_with_mode(ticket, false)
    }

    fn connect_soft_bridge<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        self.connect_with_mode(ticket, true)
    }

    fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, String), UiError>> {
        Box::pin(async move {
            let st = self.hub.state.lock().expect("hub lock");
            let me = st
                .nodes
                .get(&self.peer_id)
                .ok_or_else(|| UiError::LiveMesh("node not registered in hub".into()))?;
            let ticket = LivePairTicket {
                udp_addr: me.addr.to_string(),
                peer_id: me.peer_id.to_vec(),
                handle: me.handle.clone(),
                display_name: String::new(),
                ek_blake3_pin: blake3::hash(&me.kem_ek).as_bytes().to_vec(),
                invite_psk: vec![0x7Au8; 32],
                candidates: Vec::new(),
                bridges: me.active_bridges.clone(),
            };
            let uri = ticket.encode_uri()?;
            Ok((ticket, uri))
        })
    }

    fn disconnect_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let tx_self = {
                let mut st = self.hub.state.lock().expect("hub lock");
                st.nodes
                    .get_mut(&self.peer_id)
                    .and_then(|me| me.connected.remove(&peer_id).map(|_| me.inbound_tx.clone()))
            };
            if let Some(tx) = tx_self {
                let _ = tx.try_send(InboundMeshEvent::PeerDisconnected { peer_id });
            }
        })
    }

    fn revoke_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(me) = st.nodes.get_mut(&self.peer_id) {
                me.revoked_peers.insert(peer_id);
                me.connected.remove(&peer_id);
            }
        })
    }

    fn remove_known_friend(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(me) = st.nodes.get_mut(&self.peer_id) {
                me.connected.remove(&peer_id);
            }
        })
    }

    fn set_local_handle(&self, handle: String) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(me) = st.nodes.get_mut(&self.peer_id) {
                me.handle = handle;
            }
        })
    }

    fn set_mesh_clock_offset_ms(&self, offset_ms: i64) {
        self.clock_offset_ms.store(offset_ms, Ordering::Relaxed);
    }

    fn wake_known_friends_once(&self) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            let peers = self.connected_peers().await;
            let tx_self = {
                let st = self.hub.state.lock().expect("hub lock");
                st.nodes.get(&self.peer_id).map(|n| n.inbound_tx.clone())
            };
            if let Some(tx) = tx_self {
                for p in &peers {
                    let _ = tx.try_send(InboundMeshEvent::FriendPresenceReconnected {
                        peer_id: p.peer_id,
                        probe_addr: p.udp_addr.parse().unwrap_or(self.addr),
                    });
                }
            }
            peers.len()
        })
    }
}

impl InMemoryNodeTransport {
    fn connect_with_mode<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
        soft_bridge: bool,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        Box::pin(async move {
            let target_pid = ticket.peer_id_array();
            if target_pid == self.peer_id {
                return Err(UiError::InvalidIpcRequest("cannot dial self".into()));
            }
            let (local_info, target_info, local_tx, target_tx) = {
                let mut st = self.hub.state.lock().expect("hub lock");
                if st.blocked_edges.contains(&(self.peer_id, target_pid))
                    || st.blocked_edges.contains(&(target_pid, self.peer_id))
                {
                    return Err(UiError::LiveMesh("network edge partitioned".into()));
                }
                let me = st
                    .nodes
                    .get(&self.peer_id)
                    .ok_or_else(|| UiError::LiveMesh("local node missing".into()))?
                    .clone();
                let target = st
                    .nodes
                    .get(&target_pid)
                    .ok_or_else(|| UiError::LiveMesh("target node offline".into()))?
                    .clone();
                if target.revoked_peers.contains(&self.peer_id) {
                    return Err(UiError::LiveMesh("peer revoked".into()));
                }
                let expected_pin = blake3::hash(&target.kem_ek);
                if expected_pin.as_bytes() != ticket.ek_pin_array().as_slice() {
                    return Err(UiError::LiveMesh("ticket KEM pin mismatch".into()));
                }
                let info_for_me = ConnectedPeerInfo {
                    peer_id: target.peer_id,
                    root_id: None,
                    handle: target.handle.clone(),
                    display_name: String::new(),
                    sig_vk: target.sig_vk.clone(),
                    udp_addr: target.addr.to_string(),
                };
                let info_for_target = ConnectedPeerInfo {
                    peer_id: me.peer_id,
                    root_id: None,
                    handle: me.handle.clone(),
                    display_name: String::new(),
                    sig_vk: me.sig_vk.clone(),
                    udp_addr: me.addr.to_string(),
                };
                if let Some(m) = st.nodes.get_mut(&self.peer_id) {
                    m.revoked_peers.remove(&target_pid);
                    m.connected.insert(target_pid, info_for_me.clone());
                }
                if let Some(t) = st.nodes.get_mut(&target_pid) {
                    t.revoked_peers.remove(&self.peer_id);
                    t.connected.insert(self.peer_id, info_for_target.clone());
                }
                (info_for_me, info_for_target, me.inbound_tx, target.inbound_tx)
            };
            let _ = local_tx
                .send(InboundMeshEvent::PeerConnected {
                    peer_id: local_info.peer_id,
                    handle: local_info.handle.clone(),
                    display_name: local_info.display_name.clone(),
                    sig_vk: local_info.sig_vk.clone(),
                    udp_addr: local_info.udp_addr.clone(),
                    initiated_locally: true,
                    soft_bridge,
                })
                .await;
            let _ = target_tx
                .send(InboundMeshEvent::PeerConnected {
                    peer_id: target_info.peer_id,
                    handle: target_info.handle,
                    display_name: target_info.display_name,
                    sig_vk: target_info.sig_vk,
                    udp_addr: target_info.udp_addr,
                    initiated_locally: false,
                    soft_bridge,
                })
                .await;
            Ok(local_info)
        })
    }
}

impl PeerDirectory for InMemoryNodeTransport {
    fn dht_query_author(&self, key: [u8; 32]) -> BoxFuture<'_, Option<SignedDhtAuthorRecord>> {
        Box::pin(async move {
            let st = self.hub.state.lock().expect("hub lock");
            st.dht_records.get(&key).cloned()
        })
    }

    fn dht_publish_author_record(&self, rec: SignedDhtAuthorRecord) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            let r_key = dht_key_for_root(&rec.root_id);
            let h_key = dht_key_for_handle(&rec.handle);
            st.dht_records.insert(r_key, rec.clone());
            st.dht_records.insert(h_key, rec);
            st.nodes.len().saturating_sub(1).max(1)
        })
    }

    fn seed_dht_author_records(&self, records: Vec<SignedDhtAuthorRecord>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            for rec in records {
                st.dht_records
                    .insert(dht_key_for_root(&rec.root_id), rec.clone());
                st.dht_records
                    .insert(dht_key_for_handle(&rec.handle), rec);
            }
        })
    }
}

impl MeshEndpointControl for InMemoryNodeTransport {
    fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    fn advertised_addr(&self) -> SocketAddr {
        self.addr
    }

    fn advertised_udp_candidates(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move { vec![self.addr.to_string()] })
    }

    fn bootstrap_bridge_specs(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move {
            let st = self.hub.state.lock().expect("hub lock");
            st.nodes
                .get(&self.peer_id)
                .map(|n| n.bootstrap_bridges.clone())
                .unwrap_or_default()
        })
    }

    fn set_bootstrap_bridge_specs(&self, specs: Vec<String>) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(n) = st.nodes.get_mut(&self.peer_id) {
                n.bootstrap_bridges = specs;
            }
            Ok(())
        })
    }

    fn active_bridge_spec_strings(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move {
            let st = self.hub.state.lock().expect("hub lock");
            st.nodes
                .get(&self.peer_id)
                .map(|n| n.active_bridges.clone())
                .unwrap_or_default()
        })
    }

    fn record_friend_bridges(
        &self,
        peer_id: [u8; 32],
        bridges: Vec<String>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(n) = st.nodes.get_mut(&self.peer_id) {
                n.friend_bridges.insert(peer_id, bridges);
            }
        })
    }

    fn register_extra_rendezvous_tag(&self, tag: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(n) = st.nodes.get_mut(&self.peer_id) {
                n.extra_rendezvous_tags.insert(tag);
            }
        })
    }

    fn set_relay_server_mode(&self, enabled: bool) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.hub.state.lock().expect("hub lock");
            if let Some(n) = st.nodes.get_mut(&self.peer_id) {
                n.relay_server_mode = enabled;
            }
        })
    }
}

async fn spawn_mesh_node_in_hub(
    hub: &Arc<InMemoryTransportHub>,
    vault_dir: &VaultDirPath,
    handle: &FabricHandle,
) -> Arc<MeshSpacetimeBackend> {
    // Bootstrap the encrypted key files once via loopback so device_id == blake3(device_sig_vk)
    // and kem_pair is a genuine Suite03 ML-KEM-1024 pair, then attach our deterministic in-memory transport.
    let (peer_id, sig_vk, kem_pair) = {
        let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("loopback ep");
        let tmp = MeshSpacetimeBackend::new_in_dir_with_options(vault_dir, &ep, handle)
            .await
            .expect("bootstrap vault keys");
        let snap = tmp.identity_snapshot().await;
        let kem = tmp.local_kem_pair_opt().await.expect("local kem pair");
        tmp.flush_pending_persistence().await;
        (snap.local_peer_id, snap.local_device_sig_vk, kem)
    };
    open_mesh_node_in_hub_with_keys(hub, vault_dir, handle, peer_id, sig_vk, kem_pair).await
}

async fn open_mesh_node_in_hub_with_keys(
    hub: &Arc<InMemoryTransportHub>,
    vault_dir: &VaultDirPath,
    handle: &FabricHandle,
    peer_id: DeviceId,
    sig_vk: MlDsaVerifyingKey,
    kem_pair: (MlKemEncapsKey, MlKemDecapsKey),
) -> Arc<MeshSpacetimeBackend> {
    let addr = hub.allocate_addr();
    let (inbound_tx, inbound_rx) = mpsc::channel(4096);
    hub.register_node(
        *peer_id.as_bytes(),
        handle.as_str().to_string(),
        kem_pair.0.as_bytes().to_vec(),
        sig_vk.as_bytes().to_vec(),
        addr,
        inbound_tx,
    );
    let transport: Arc<dyn CapsuleTransport> = InMemoryNodeTransport::new(
        Arc::clone(hub),
        *peer_id.as_bytes(),
        kem_pair.0.as_bytes().to_vec(),
        Zeroizing::new(kem_pair.1.as_bytes().to_vec()),
        addr,
    );
    MeshSpacetimeBackend::new_with_transport(
        vault_dir,
        handle,
        transport,
        inbound_rx,
        Some(kem_pair),
    )
    .await
    .expect("open MeshSpacetimeBackend over InMemoryTransportHub")
}

// ============================================================================
// Dual-Engine Differential Equivalence Harness (Mesh vs ClientServer)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum NodeRole {
    Alice = 0,
    Bob = 1,
    Carol = 2,
    Dave = 3,
}

impl NodeRole {
    const ALL: [Self; 4] = [Self::Alice, Self::Bob, Self::Carol, Self::Dave];

    const fn index(self) -> usize {
        self as usize
    }

    const fn default_handle(self) -> &'static str {
        match self {
            Self::Alice => "@alice-parity.myc",
            Self::Bob => "@bob-parity.myc",
            Self::Carol => "@carol-parity.myc",
            Self::Dave => "@dave-parity.myc",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum LogicalScope {
    SelfRoot(NodeRole),
    Pair(NodeRole, NodeRole),
    Feed(NodeRole, u8),
    ExplicitGroup(u64, u8),
}

impl LogicalScope {
    fn canonical(self) -> Self {
        match self {
            Self::Pair(a, b) if a > b => Self::Pair(b, a),
            other => other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedRecord {
    scope_tag: String,
    entity_id: EntityId,
    parent_fold: ParentFold,
    is_tombstone: bool,
    is_edited: bool,
    author_role: Option<NodeRole>,
    policy_kind: u8,
    payload: OpaqueRecordPayload,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedContact {
    role: Option<NodeRole>,
    mode: PairModeKind,
    revocation: RevocationStatus,
    device_count: DeviceCount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NormalizedIdentity {
    role: NodeRole,
    handle: FabricHandle,
    display_name: DisplayName,
    bio: ProfileBio,
    profile_revision: ProfileRevision,
    backup_revision: BackupRevision,
    vault_status: VaultLockStatus,
    spooled_inbox_count: RecordCount,
}

fn policy_kind_code(policy: &ScopePolicy) -> u8 {
    match policy {
        ScopePolicy::SelfOnly => 0,
        ScopePolicy::Pair(_, _) => 1,
        ScopePolicy::CloseContacts => 2,
        ScopePolicy::AuthorContacts1Hop => 3,
        ScopePolicy::Contacts2HopFoaf => 4,
        ScopePolicy::ContactsOrSoftBridge => 5,
        ScopePolicy::ExplicitRatchetMembers => 6,
        ScopePolicy::ExplicitRoots(_) => 7,
        ScopePolicy::SystemControl => 8,
        ScopePolicy::BlindCustody => 9,
        ScopePolicy::ProximityIsland => 10,
        ScopePolicy::ProximityBlindCustody => 11,
        ScopePolicy::Unknown { .. } => 12,
    }
}

fn entity_for_label(label: &str) -> EntityId {
    EntityId::from_raw_bytes(*blake3::hash(label.as_bytes()).as_bytes())
}

struct DualEngineHarness {
    mesh_hub: Arc<InMemoryTransportHub>,
    mesh_dirs: [TempVaultDir; 4],
    mesh_nodes: [Arc<MeshSpacetimeBackend>; 4],
    mesh_keys: [(DeviceId, MlDsaVerifyingKey, (MlKemEncapsKey, MlKemDecapsKey)); 4],
    mesh_trace: Arc<FabricTraceSink>,
    mesh_roots: [RootId; 4],

    cs_hub: Arc<SpacetimeHubServer>,
    cs_dirs: [TempVaultDir; 4],
    cs_nodes: [Arc<ClientServerSpacetimeBackend>; 4],
    cs_trace: Arc<FabricTraceSink>,
    cs_roots: [RootId; 4],

    tracked_scopes: Vec<LogicalScope>,
    tracked_entities: Vec<(LogicalScope, EntityId)>,
    tracked_namespaces: Vec<StateNamespace>,
    tracked_custody_entities: Vec<(NodeRole, EntityId)>,
}

impl DualEngineHarness {
    async fn new(tag: &str) -> Self {
        let mesh_hub = InMemoryTransportHub::new();
        let cs_hub = SpacetimeHubServer::new();
        let mesh_trace = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
        let cs_trace = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));

        let mesh_dirs = [
            TempVaultDir::new(&format!("{tag}-m-a")),
            TempVaultDir::new(&format!("{tag}-m-b")),
            TempVaultDir::new(&format!("{tag}-m-c")),
            TempVaultDir::new(&format!("{tag}-m-d")),
        ];
        let cs_dirs = [
            TempVaultDir::new(&format!("{tag}-c-a")),
            TempVaultDir::new(&format!("{tag}-c-b")),
            TempVaultDir::new(&format!("{tag}-c-c")),
            TempVaultDir::new(&format!("{tag}-c-d")),
        ];

        let mut mesh_vec = Vec::with_capacity(4);
        let mut mesh_keys_vec = Vec::with_capacity(4);
        let mut mesh_roots = [RootId::zero(); 4];
        let mut cs_vec = Vec::with_capacity(4);
        let mut cs_roots = [RootId::zero(); 4];

        for role in NodeRole::ALL {
            let idx = role.index();
            let handle = FabricHandle::normalize(role.default_handle()).expect("valid handle");
            let m = spawn_mesh_node_in_hub(&mesh_hub, &mesh_dirs[idx].vault_dir(), &handle).await;
            m.attach_trace_sink(Some(Arc::clone(&mesh_trace)));
            let snap = m.identity_snapshot().await;
            let kem = m.local_kem_pair_opt().await.expect("kem");
            mesh_roots[idx] = snap.local_root_id;
            mesh_keys_vec.push((snap.local_peer_id, snap.local_device_sig_vk, kem));
            mesh_vec.push(m);

            let c = ClientServerSpacetimeBackend::connect_in_dir(
                Arc::clone(&cs_hub),
                &cs_dirs[idx].vault_dir(),
                &handle,
            )
            .expect("connect cs");
            c.attach_trace_sink(Some(Arc::clone(&cs_trace)));
            cs_roots[idx] = c.local_root_id().await;
            cs_vec.push(c);
        }

        let mesh_nodes: [Arc<MeshSpacetimeBackend>; 4] =
            mesh_vec.try_into().unwrap_or_else(|_| panic!("4 mesh nodes"));
        let mesh_keys: [(DeviceId, MlDsaVerifyingKey, (MlKemEncapsKey, MlKemDecapsKey)); 4] =
            mesh_keys_vec
                .try_into()
                .unwrap_or_else(|_| panic!("4 mesh keys"));
        let cs_nodes: [Arc<ClientServerSpacetimeBackend>; 4] =
            cs_vec.try_into().unwrap_or_else(|_| panic!("4 cs nodes"));

        Self {
            mesh_hub,
            mesh_dirs,
            mesh_nodes,
            mesh_keys,
            mesh_trace,
            mesh_roots,
            cs_hub,
            cs_dirs,
            cs_nodes,
            cs_trace,
            cs_roots,
            tracked_scopes: vec![
                LogicalScope::SelfRoot(NodeRole::Alice),
                LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob),
                LogicalScope::Pair(NodeRole::Bob, NodeRole::Carol),
                LogicalScope::Pair(NodeRole::Carol, NodeRole::Dave),
            ],
            tracked_entities: Vec::new(),
            tracked_namespaces: Vec::new(),
            tracked_custody_entities: Vec::new(),
        }
    }

    fn mesh_backend(&self, role: NodeRole) -> Arc<dyn SpacetimeBackend> {
        self.mesh_nodes[role.index()].clone()
    }

    fn cs_backend(&self, role: NodeRole) -> Arc<dyn SpacetimeBackend> {
        self.cs_nodes[role.index()].clone()
    }

    fn all_mesh_backends(&self) -> [&Arc<MeshSpacetimeBackend>; 4] {
        [
            &self.mesh_nodes[0],
            &self.mesh_nodes[1],
            &self.mesh_nodes[2],
            &self.mesh_nodes[3],
        ]
    }

    fn resolve_mesh_scope(&self, scope: LogicalScope) -> ScopeId {
        match scope.canonical() {
            LogicalScope::SelfRoot(r) => ScopeId::self_root(self.mesh_roots[r.index()]),
            LogicalScope::Pair(a, b) => {
                ScopeId::pair(self.mesh_roots[a.index()], self.mesh_roots[b.index()])
            }
            LogicalScope::Feed(author, ring) => {
                ScopeId::feed(self.mesh_roots[author.index()], FeedRing::new(ring))
            }
            LogicalScope::ExplicitGroup(tag, tier) => {
                let mut h = blake3::Hasher::new_derive_key("parity-group-scope-v1");
                h.update(&tag.to_le_bytes());
                ScopeId::group(
                    CapsuleDigest::from_raw_bytes(*h.finalize().as_bytes()),
                    ScopeTier::new(tier),
                )
            }
        }
    }

    fn resolve_cs_scope(&self, scope: LogicalScope) -> ScopeId {
        match scope.canonical() {
            LogicalScope::SelfRoot(r) => ScopeId::self_root(self.cs_roots[r.index()]),
            LogicalScope::Pair(a, b) => {
                ScopeId::pair(self.cs_roots[a.index()], self.cs_roots[b.index()])
            }
            LogicalScope::Feed(author, ring) => {
                ScopeId::feed(self.cs_roots[author.index()], FeedRing::new(ring))
            }
            LogicalScope::ExplicitGroup(tag, tier) => {
                let mut h = blake3::Hasher::new_derive_key("parity-group-scope-v1");
                h.update(&tag.to_le_bytes());
                ScopeId::group(
                    CapsuleDigest::from_raw_bytes(*h.finalize().as_bytes()),
                    ScopeTier::new(tier),
                )
            }
        }
    }

    fn resolve_mesh_policy(&self, scope: LogicalScope, base: ScopePolicy) -> ScopePolicy {
        match (scope.canonical(), base) {
            (LogicalScope::Pair(a, b), ScopePolicy::Pair(_, _)) => ScopePolicy::Pair(
                *self.mesh_roots[a.index()].as_bytes(),
                *self.mesh_roots[b.index()].as_bytes(),
            ),
            (_, other) => other,
        }
    }

    fn resolve_cs_policy(&self, scope: LogicalScope, base: ScopePolicy) -> ScopePolicy {
        match (scope.canonical(), base) {
            (LogicalScope::Pair(a, b), ScopePolicy::Pair(_, _)) => ScopePolicy::Pair(
                *self.cs_roots[a.index()].as_bytes(),
                *self.cs_roots[b.index()].as_bytes(),
            ),
            (_, other) => other,
        }
    }

    fn map_mesh_root(&self, root: RootId) -> Option<NodeRole> {
        NodeRole::ALL
            .into_iter()
            .find(|&r| self.mesh_roots[r.index()] == root)
    }

    fn map_cs_root(&self, root: RootId) -> Option<NodeRole> {
        NodeRole::ALL
            .into_iter()
            .find(|&r| self.cs_roots[r.index()] == root)
    }

    fn map_mesh_scope_label(&self, sid: ScopeId) -> String {
        for &ls in &self.tracked_scopes {
            if self.resolve_mesh_scope(ls) == sid {
                return format!("{:?}", ls.canonical());
            }
        }
        for r in NodeRole::ALL {
            if ScopeId::self_root(self.mesh_roots[r.index()]) == sid {
                return format!("SelfRoot({r:?})");
            }
            for r2 in NodeRole::ALL {
                if ScopeId::pair(self.mesh_roots[r.index()], self.mesh_roots[r2.index()]) == sid {
                    return format!("{:?}", LogicalScope::Pair(r, r2).canonical());
                }
            }
            for ring in [0x01u8, 0x02, 0x03, 0x10, 0x20] {
                if ScopeId::feed(self.mesh_roots[r.index()], FeedRing::new(ring)) == sid {
                    return format!("Feed({r:?}, {ring})");
                }
            }
        }
        format!("UnknownScope({})", sid.to_hex())
    }

    fn map_cs_scope_label(&self, sid: ScopeId) -> String {
        for &ls in &self.tracked_scopes {
            if self.resolve_cs_scope(ls) == sid {
                return format!("{:?}", ls.canonical());
            }
        }
        for r in NodeRole::ALL {
            if ScopeId::self_root(self.cs_roots[r.index()]) == sid {
                return format!("SelfRoot({r:?})");
            }
            for r2 in NodeRole::ALL {
                if ScopeId::pair(self.cs_roots[r.index()], self.cs_roots[r2.index()]) == sid {
                    return format!("{:?}", LogicalScope::Pair(r, r2).canonical());
                }
            }
            for ring in [0x01u8, 0x02, 0x03, 0x10, 0x20] {
                if ScopeId::feed(self.cs_roots[r.index()], FeedRing::new(ring)) == sid {
                    return format!("Feed({r:?}, {ring})");
                }
            }
        }
        format!("UnknownScope({})", sid.to_hex())
    }

    fn track_scope(&mut self, scope: LogicalScope) {
        let canon = scope.canonical();
        if !self.tracked_scopes.contains(&canon) {
            self.tracked_scopes.push(canon);
        }
    }

    fn track_entity(&mut self, scope: LogicalScope, eid: EntityId) {
        self.track_scope(scope);
        let key = (scope.canonical(), eid);
        if !self.tracked_entities.contains(&key) {
            self.tracked_entities.push(key);
        }
    }

    async fn pair_nodes(&self, a: NodeRole, b: NodeRole, mode: PairModeKind) {
        let ma = self.mesh_backend(a);
        let mb = self.mesh_backend(b);
        let (m_ticket, _) = mb.mint_pair_ticket().await.expect("mint mesh ticket");
        ma.connect_pair_ticket(&m_ticket, mode)
            .await
            .expect("connect mesh ticket");
        let a_mrid = ma.local_root_id().await;
        let b_mrid = mb.local_root_id().await;
        wait_until!(4_000, || async {
            let ap = ma.presence_snapshot().await;
            let bp = mb.presence_snapshot().await;
            ap.contains_key(&b_mrid)
                && bp.contains_key(&a_mrid)
                && ma.has_known_root_kem_or_manifest(b_mrid).await
                && mb.has_known_root_kem_or_manifest(a_mrid).await
        })
        .await;

        let ca = self.cs_backend(a);
        let cb = self.cs_backend(b);
        let (c_ticket, _) = cb.mint_pair_ticket().await.expect("mint cs ticket");
        ca.connect_pair_ticket(&c_ticket, mode)
            .await
            .expect("connect cs ticket");

        self.pulse_all().await;
    }

    async fn pulse_all(&self) {
        for _ in 0..3 {
            for role in NodeRole::ALL {
                let _ = self.mesh_nodes[role.index()]
                    .trigger_reconciliation_pulse()
                    .await;
                let _ = self.cs_nodes[role.index()]
                    .trigger_reconciliation_pulse()
                    .await;
            }
            tokio::task::yield_now().await;
        }
    }

    async fn put_record(
        &mut self,
        author: NodeRole,
        scope: LogicalScope,
        entity_id: EntityId,
        parent_fold: ParentFold,
        edit_kind: RecordEditKind,
        policy: ScopePolicy,
        payload: &[u8],
        custody_targets: &[NodeRole],
        custody_ack: CustodyAckTracking,
    ) {
        let (m_res, c_res) = self
            .try_put_record(
                author,
                scope,
                entity_id,
                parent_fold,
                edit_kind,
                policy,
                payload,
                custody_targets,
                custody_ack,
            )
            .await;
        m_res.expect("mesh put_record ok");
        c_res.expect("cs put_record ok");
    }

    async fn try_put_record(
        &mut self,
        author: NodeRole,
        scope: LogicalScope,
        entity_id: EntityId,
        parent_fold: ParentFold,
        edit_kind: RecordEditKind,
        policy: ScopePolicy,
        payload: &[u8],
        custody_targets: &[NodeRole],
        custody_ack: CustodyAckTracking,
    ) -> (Result<FabricRecord, UiError>, Result<FabricRecord, UiError>) {
        self.track_entity(scope, entity_id);
        if custody_ack.is_tracked() && !self.tracked_custody_entities.contains(&(author, entity_id)) {
            self.tracked_custody_entities.push((author, entity_id));
        }

        let m_scope = self.resolve_mesh_scope(scope);
        let m_policy = self.resolve_mesh_policy(scope, policy.clone());
        let m_targets: Vec<RootId> = custody_targets
            .iter()
            .map(|r| self.mesh_roots[r.index()])
            .collect();
        let m_res = self.mesh_nodes[author.index()]
            .put_record(PutRecordRequest {
                scope_id: m_scope,
                entity_id,
                parent_fold,
                edit_kind,
                policy: m_policy,
                payload: OpaqueRecordPayload::from_slice(payload),
                custody_targets: m_targets,
                extra_direct_peers: Vec::new(),
                custody_ack,
            })
            .await;

        let c_scope = self.resolve_cs_scope(scope);
        let c_policy = self.resolve_cs_policy(scope, policy);
        let c_targets: Vec<RootId> = custody_targets
            .iter()
            .map(|r| self.cs_roots[r.index()])
            .collect();
        let c_res = self.cs_nodes[author.index()]
            .put_record(PutRecordRequest {
                scope_id: c_scope,
                entity_id,
                parent_fold,
                edit_kind,
                policy: c_policy,
                payload: OpaqueRecordPayload::from_slice(payload),
                custody_targets: c_targets,
                extra_direct_peers: Vec::new(),
                custody_ack,
            })
            .await;

        assert_eq!(
            m_res.is_ok(),
            c_res.is_ok(),
            "put_record ok/err divergence: mesh={m_res:?}, cs={c_res:?}"
        );
        self.pulse_all().await;
        (m_res, c_res)
    }

    async fn delete_record(
        &mut self,
        author: NodeRole,
        scope: LogicalScope,
        entity_id: EntityId,
        parent_fold: ParentFold,
        policy: ScopePolicy,
        custody_targets: &[NodeRole],
    ) {
        self.track_entity(scope, entity_id);
        let m_scope = self.resolve_mesh_scope(scope);
        let m_policy = self.resolve_mesh_policy(scope, policy.clone());
        let m_targets: Vec<RootId> = custody_targets
            .iter()
            .map(|r| self.mesh_roots[r.index()])
            .collect();
        let m_res = self.mesh_nodes[author.index()]
            .delete_record(m_scope, entity_id, parent_fold, m_policy, m_targets)
            .await;

        let c_scope = self.resolve_cs_scope(scope);
        let c_policy = self.resolve_cs_policy(scope, policy);
        let c_targets: Vec<RootId> = custody_targets
            .iter()
            .map(|r| self.cs_roots[r.index()])
            .collect();
        let c_res = self.cs_nodes[author.index()]
            .delete_record(c_scope, entity_id, parent_fold, c_policy, c_targets)
            .await;

        assert_eq!(m_res.is_ok(), c_res.is_ok(), "delete_record divergence");
        self.pulse_all().await;
    }

    async fn purge_local_records(
        &self,
        actor: NodeRole,
        keys: &[(LogicalScope, EntityId)],
        exclude: &[EntityId],
    ) {
        let m_keys: Vec<(ScopeId, EntityId)> = keys
            .iter()
            .map(|&(s, e)| (self.resolve_mesh_scope(s), e))
            .collect();
        let c_keys: Vec<(ScopeId, EntityId)> = keys
            .iter()
            .map(|&(s, e)| (self.resolve_cs_scope(s), e))
            .collect();
        self.mesh_nodes[actor.index()]
            .purge_local_records(m_keys, exclude.to_vec())
            .await;
        self.cs_nodes[actor.index()]
            .purge_local_records(c_keys, exclude.to_vec())
            .await;
    }

    async fn update_profile(&self, role: NodeRole, meta: LocalProfileMetadata) {
        let m_rev = self.mesh_nodes[role.index()]
            .update_local_profile_metadata(meta.clone())
            .await
            .expect("mesh profile update");
        let c_rev = self.cs_nodes[role.index()]
            .update_local_profile_metadata(meta)
            .await
            .expect("cs profile update");
        assert_eq!(m_rev, c_rev, "profile revision parity for {role:?}");
        self.pulse_all().await;
    }

    async fn update_contact_policy(
        &self,
        actor: NodeRole,
        close: &[NodeRole],
        soft_bridge: &[NodeRole],
        blocked: &[NodeRole],
        revoked: &[NodeRole],
    ) {
        // Settle any in-flight async Mesh UDP catch-up from prior `pair_nodes` / `put_record`
        // operations so policy transitions apply at the exact same causal frontier as the
        // synchronous in-memory `ClientServerSpacetimeBackend`.
        self.wait_for_records_converged(6_000).await;
        let m_policy = ContactPolicyState {
            close_contact_roots: close.iter().map(|r| self.mesh_roots[r.index()]).collect(),
            soft_bridge_roots: soft_bridge
                .iter()
                .map(|r| self.mesh_roots[r.index()])
                .collect(),
            blocked_roots: blocked.iter().map(|r| self.mesh_roots[r.index()]).collect(),
            revoked_roots: revoked.iter().map(|r| self.mesh_roots[r.index()]).collect(),
        };
        let c_policy = ContactPolicyState {
            close_contact_roots: close.iter().map(|r| self.cs_roots[r.index()]).collect(),
            soft_bridge_roots: soft_bridge
                .iter()
                .map(|r| self.cs_roots[r.index()])
                .collect(),
            blocked_roots: blocked.iter().map(|r| self.cs_roots[r.index()]).collect(),
            revoked_roots: revoked.iter().map(|r| self.cs_roots[r.index()]).collect(),
        };
        self.mesh_nodes[actor.index()]
            .update_contact_policy(m_policy)
            .await;
        self.cs_nodes[actor.index()]
            .update_contact_policy(c_policy)
            .await;
        self.pulse_all().await;
    }

    async fn ensure_explicit_group(
        &mut self,
        leader: NodeRole,
        group_tag: u64,
        tier: u8,
        members: &[NodeRole],
        newly_revoked: &[NodeRole],
    ) -> ExplicitScopeChanged {
        let scope = LogicalScope::ExplicitGroup(group_tag, tier);
        self.track_scope(scope);
        let m_scope = self.resolve_mesh_scope(scope);
        let c_scope = self.resolve_cs_scope(scope);

        let m_members: Vec<RootId> = members.iter().map(|r| self.mesh_roots[r.index()]).collect();
        let m_revoked: Vec<RootId> = newly_revoked
            .iter()
            .map(|r| self.mesh_roots[r.index()])
            .collect();
        let m_changed = self.mesh_nodes[leader.index()]
            .ensure_explicit_ratchet_scope(m_scope, m_members, m_revoked)
            .await
            .expect("mesh explicit group");

        let c_members: Vec<RootId> = members.iter().map(|r| self.cs_roots[r.index()]).collect();
        let c_revoked: Vec<RootId> = newly_revoked
            .iter()
            .map(|r| self.cs_roots[r.index()])
            .collect();
        let c_changed = self.cs_nodes[leader.index()]
            .ensure_explicit_ratchet_scope(c_scope, c_members, c_revoked)
            .await
            .expect("cs explicit group");

        assert_eq!(
            m_changed, c_changed,
            "ensure_explicit_ratchet_scope change parity"
        );
        self.pulse_all().await;
        m_changed
    }

    async fn save_app_state(&mut self, role: NodeRole, ns: &StateNamespace, raw: &[u8]) {
        if !self.tracked_namespaces.contains(ns) {
            self.tracked_namespaces.push(ns.clone());
        }
        let pt = AppStatePlaintext::from_slice(raw);
        self.mesh_nodes[role.index()]
            .save_app_state(ns, &pt)
            .await
            .expect("mesh save_app_state");
        self.cs_nodes[role.index()]
            .save_app_state(ns, &pt)
            .await
            .expect("cs save_app_state");
    }

    async fn vault_lock(&self, role: NodeRole) {
        self.mesh_nodes[role.index()]
            .vault_lock()
            .await
            .expect("mesh vault_lock");
        self.cs_nodes[role.index()]
            .vault_lock()
            .await
            .expect("cs vault_lock");
    }

    async fn spool_blind(&self, role: NodeRole, raw: &[u8]) -> (RecordCount, RecordCount) {
        let payload = OpaqueRecordPayload::from_slice(raw);
        let m_cnt = self.mesh_nodes[role.index()]
            .spool_sealed_inbox_for_test(&payload)
            .await
            .expect("mesh spool");
        let c_cnt = self.cs_nodes[role.index()]
            .spool_sealed_inbox_for_test(&payload)
            .await
            .expect("cs spool");
        assert_eq!(m_cnt, c_cnt, "spooled count parity for {role:?}");
        (m_cnt, c_cnt)
    }

    async fn vault_unlock(&self, role: NodeRole, pass: &VaultPassphrase) {
        let (m_cnt, m_items) = self.mesh_nodes[role.index()]
            .vault_unlock(pass)
            .await
            .expect("mesh vault_unlock");
        let (c_cnt, c_items) = self.cs_nodes[role.index()]
            .vault_unlock(pass)
            .await
            .expect("cs vault_unlock");
        assert_eq!(m_cnt, c_cnt, "vault_unlock drained count parity");
        assert_eq!(m_items, c_items, "vault_unlock drained payloads parity");
    }

    async fn restart_node(&mut self, role: NodeRole) {
        let idx = role.index();
        self.mesh_nodes[idx].flush_pending_persistence().await;
        let old_pid = self.mesh_keys[idx].0;
        self.mesh_hub.unregister_node(*old_pid.as_bytes());
        let handle = self.mesh_nodes[idx].local_handle().await;
        let (pid, sig_vk, kem) = self.mesh_keys[idx].clone();
        // Replace with a fresh node pointing to the exact same persistent vault_dir.
        let dummy = {
            let new_m = open_mesh_node_in_hub_with_keys(
                &self.mesh_hub,
                &self.mesh_dirs[idx].vault_dir(),
                &handle,
                pid,
                sig_vk,
                kem,
            )
            .await;
            new_m.attach_trace_sink(Some(Arc::clone(&self.mesh_trace)));
            std::mem::replace(&mut self.mesh_nodes[idx], new_m)
        };
        drop(dummy);

        let cs_handle = self.cs_nodes[idx].local_handle().await;
        let new_c = ClientServerSpacetimeBackend::connect_in_dir(
            Arc::clone(&self.cs_hub),
            &self.cs_dirs[idx].vault_dir(),
            &cs_handle,
        )
        .expect("reopen cs node in dir");
        new_c.attach_trace_sink(Some(Arc::clone(&self.cs_trace)));
        let old_c = std::mem::replace(&mut self.cs_nodes[idx], new_c);
        drop(old_c);

        // Wake known friends on mesh so live transport edges re-establish.
        if let Some(t) = self.mesh_nodes[idx].transport_opt() {
            let _ = t.wake_known_friends_once().await;
        }
        // Re-link any active pairs in hub if peers are still registered.
        self.pulse_all().await;
    }

    async fn normalize_mesh_identity(&self, role: NodeRole) -> NormalizedIdentity {
        let snap = self.mesh_nodes[role.index()].identity_snapshot().await;
        NormalizedIdentity {
            role,
            handle: snap.handle,
            display_name: snap.display_name,
            bio: snap.bio,
            profile_revision: snap.profile_revision,
            backup_revision: snap.backup_revision,
            vault_status: snap.vault_status,
            spooled_inbox_count: snap.spooled_inbox_count,
        }
    }

    async fn normalize_cs_identity(&self, role: NodeRole) -> NormalizedIdentity {
        let snap = self.cs_nodes[role.index()].identity_snapshot().await;
        NormalizedIdentity {
            role,
            handle: snap.handle,
            display_name: snap.display_name,
            bio: snap.bio,
            profile_revision: snap.profile_revision,
            backup_revision: snap.backup_revision,
            vault_status: snap.vault_status,
            spooled_inbox_count: snap.spooled_inbox_count,
        }
    }

    async fn normalize_mesh_contacts(&self, role: NodeRole) -> Vec<NormalizedContact> {
        let mut out: Vec<NormalizedContact> = self.mesh_nodes[role.index()]
            .presence_snapshot()
            .await
            .into_values()
            .map(|p| NormalizedContact {
                role: self.map_mesh_root(p.root_id),
                mode: p.mode,
                revocation: p.revocation,
                device_count: p.active_device_count,
            })
            .collect();
        out.sort();
        out
    }

    async fn normalize_cs_contacts(&self, role: NodeRole) -> Vec<NormalizedContact> {
        let mut out: Vec<NormalizedContact> = self.cs_nodes[role.index()]
            .presence_snapshot()
            .await
            .into_values()
            .map(|p| NormalizedContact {
                role: self.map_cs_root(p.root_id),
                mode: p.mode,
                revocation: p.revocation,
                device_count: p.active_device_count,
            })
            .collect();
        out.sort();
        out
    }

    async fn normalize_mesh_records(&self, role: NodeRole) -> Vec<NormalizedRecord> {
        let mut out: Vec<NormalizedRecord> = self.mesh_nodes[role.index()]
            .list_records()
            .await
            .into_iter()
            .map(|r| {
                assert_ne!(r.policy, ScopePolicy::SystemControl);
                NormalizedRecord {
                    scope_tag: self.map_mesh_scope_label(r.scope_id),
                    entity_id: r.entity_id,
                    parent_fold: r.parent_fold,
                    is_tombstone: r.is_tombstone,
                    is_edited: r.is_edited,
                    author_role: self.map_mesh_root(r.author_root_id),
                    policy_kind: policy_kind_code(&r.policy),
                    payload: r.payload,
                }
            })
            .collect();
        out.sort();
        out
    }

    async fn normalize_cs_records(&self, role: NodeRole) -> Vec<NormalizedRecord> {
        let mut out: Vec<NormalizedRecord> = self.cs_nodes[role.index()]
            .list_records()
            .await
            .into_iter()
            .map(|r| {
                assert_ne!(r.policy, ScopePolicy::SystemControl);
                NormalizedRecord {
                    scope_tag: self.map_cs_scope_label(r.scope_id),
                    entity_id: r.entity_id,
                    parent_fold: r.parent_fold,
                    is_tombstone: r.is_tombstone,
                    is_edited: r.is_edited,
                    author_role: self.map_cs_root(r.author_root_id),
                    policy_kind: policy_kind_code(&r.policy),
                    payload: r.payload,
                }
            })
            .collect();
        out.sort();
        out
    }

    async fn wait_for_records_converged(&self, timeout_ms: u64) {
        let mesh_refs = self.all_mesh_backends();
        let mesh_dyn: Vec<Arc<dyn SpacetimeBackend>> = mesh_refs
            .iter()
            .map(|m| (*m).clone() as Arc<dyn SpacetimeBackend>)
            .collect();
        let mesh_slices: Vec<&Arc<dyn SpacetimeBackend>> = mesh_dyn.iter().collect();
        let start = std::time::Instant::now();
        let mut iter = 0u64;
        loop {
            let mut all_match = true;
            for role in NodeRole::ALL {
                let mr = self.normalize_mesh_records(role).await;
                let cr = self.normalize_cs_records(role).await;
                if mr != cr {
                    all_match = false;
                    if start.elapsed().as_millis() >= u128::from(timeout_ms) {
                        assert_eq!(
                            mr, cr,
                            "records did not converge for {role:?} after {timeout_ms}ms"
                        );
                    }
                    break;
                }
            }
            if all_match {
                return;
            }
            iter += 1;
            if iter == 1 || iter % 4 == 0 {
                for node in &mesh_slices {
                    let _ = node.trigger_reconciliation_pulse().await;
                }
            }
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
    }

    async fn assert_full_equivalence(&self, context: &str) {
        self.wait_for_records_converged(6_000).await;

        for role in NodeRole::ALL {
            let mi = self.normalize_mesh_identity(role).await;
            let ci = self.normalize_cs_identity(role).await;
            assert_eq!(mi, ci, "[{context}] identity parity failed for {role:?}");

            let mc = self.normalize_mesh_contacts(role).await;
            let cc = self.normalize_cs_contacts(role).await;
            assert_eq!(mc, cc, "[{context}] contacts parity failed for {role:?}");

            let mr = self.normalize_mesh_records(role).await;
            let cr = self.normalize_cs_records(role).await;
            assert_eq!(mr, cr, "[{context}] list_records parity failed for {role:?}");

            for &(lscope, eid) in &self.tracked_entities {
                let m_rec = self.mesh_nodes[role.index()]
                    .get_record(self.resolve_mesh_scope(lscope), eid)
                    .await;
                let c_rec = self.cs_nodes[role.index()]
                    .get_record(self.resolve_cs_scope(lscope), eid)
                    .await;
                assert_eq!(
                    m_rec.as_ref().map(|r| (
                        r.is_tombstone,
                        r.is_edited,
                        r.payload.clone(),
                        self.map_mesh_root(r.author_root_id)
                    )),
                    c_rec.as_ref().map(|r| (
                        r.is_tombstone,
                        r.is_edited,
                        r.payload.clone(),
                        self.map_cs_root(r.author_root_id)
                    )),
                    "[{context}] get_record parity failed for {role:?} @ {lscope:?}"
                );
            }

            for ns in &self.tracked_namespaces {
                let m_app = self.mesh_nodes[role.index()]
                    .load_app_state(ns)
                    .await
                    .expect("mesh load_app_state");
                let c_app = self.cs_nodes[role.index()]
                    .load_app_state(ns)
                    .await
                    .expect("cs load_app_state");
                assert_eq!(
                    m_app, c_app,
                    "[{context}] load_app_state parity failed for {role:?} ns={}",
                    ns.as_str()
                );
            }

            for &(cust_author, eid) in &self.tracked_custody_entities {
                if cust_author == role {
                    let m_ack = self.mesh_nodes[role.index()].is_custody_acked(eid).await;
                    let c_ack = self.cs_nodes[role.index()].is_custody_acked(eid).await;
                    assert_eq!(
                        m_ack, c_ack,
                        "[{context}] is_custody_acked parity failed for {role:?}"
                    );
                }
            }
        }

        // Verify CBOR + JSONL trace export roundtrip and 0 audit violations on both engines.
        let m_snap = self.mesh_trace.snapshot();
        let m_cbor = to_cbor_bytes(&m_snap).expect("mesh export_cbor");
        let m_decoded = FabricTraceSink::import_cbor(&m_cbor).expect("mesh import_cbor");
        let m_jsonl = to_jsonl_bytes(&m_snap).expect("mesh export_jsonl");
        let m_jsonl_decoded = FabricTraceSink::import_jsonl(&m_jsonl).expect("mesh import_jsonl");
        assert_eq!(m_decoded, m_snap);
        assert_eq!(m_jsonl_decoded, m_snap);
        let m_report = replay_and_audit_trace(&m_snap).expect("mesh replay_and_audit_trace");
        assert!(
            m_report.is_clean(),
            "[{context}] mesh trace violations: {:?}",
            m_report.violations
        );

        let c_snap = self.cs_trace.snapshot();
        let c_cbor = to_cbor_bytes(&c_snap).expect("cs export_cbor");
        let c_decoded = FabricTraceSink::import_cbor(&c_cbor).expect("cs import_cbor");
        let c_jsonl = to_jsonl_bytes(&c_snap).expect("cs export_jsonl");
        let c_jsonl_decoded = FabricTraceSink::import_jsonl(&c_jsonl).expect("cs import_jsonl");
        assert_eq!(c_decoded, c_snap);
        assert_eq!(c_jsonl_decoded, c_snap);
        let c_report = replay_and_audit_trace(&c_snap).expect("cs replay_and_audit_trace");
        assert!(
            c_report.is_clean(),
            "[{context}] cs trace violations: {:?}",
            c_report.violations
        );
    }
}

// ============================================================================
// Section 2: Differential State-Machine Equivalence (Mesh vs ClientServer)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_pair_close_foaf_and_crdt_lifecycle_equivalence() {
    let mut h = DualEngineHarness::new("diff-pair-crdt").await;

    // Pair 3-node line topology: Alice <-> Bob <-> Carol (Dave remains unpaired for isolation check).
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Bob, NodeRole::Carol, PairModeKind::StandingContact)
        .await;

    h.assert_full_equivalence("initial_line_pair").await;

    // 1. SelfOnly record stays strictly on Alice.
    let self_eid = entity_for_label("diff-self-only-1");
    h.put_record(
        NodeRole::Alice,
        LogicalScope::SelfRoot(NodeRole::Alice),
        self_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::SelfOnly,
        b"alice-private-diary-entry",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("self_only_write").await;

    // 2. Pair(Alice, Bob) replicates only to Alice & Bob.
    let dm_ab_eid = entity_for_label("diff-dm-ab-1");
    h.put_record(
        NodeRole::Alice,
        LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob),
        dm_ab_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"dm-hello-bob",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("pair_ab_genesis").await;

    // 3. CloseContacts denied until Bob is elevated into Alice's close_contact_roots.
    let close_scope = LogicalScope::Feed(NodeRole::Alice, 0x10);
    let close_denied_eid = entity_for_label("diff-close-denied");
    h.put_record(
        NodeRole::Alice,
        close_scope,
        close_denied_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::CloseContacts,
        b"not-close-yet",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("close_contacts_before_elevation").await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(close_scope), close_denied_eid)
            .await
            .is_none()
    );

    h.update_contact_policy(NodeRole::Alice, &[NodeRole::Bob], &[], &[], &[])
        .await;
    let close_allowed_eid = entity_for_label("diff-close-allowed");
    h.put_record(
        NodeRole::Alice,
        close_scope,
        close_allowed_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::CloseContacts,
        b"inner-circle-secret",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("close_contacts_after_elevation").await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(close_scope), close_allowed_eid)
            .await
            .is_some()
    );
    assert!(
        h.mesh_nodes[NodeRole::Carol.index()]
            .get_record(h.resolve_mesh_scope(close_scope), close_allowed_eid)
            .await
            .is_none()
    );

    // 4. Contacts2HopFoaf reaches Carol (2 hops) but NOT Dave (3 hops).
    let foaf_scope = LogicalScope::Feed(NodeRole::Alice, 0x02);
    let foaf_eid = entity_for_label("diff-foaf-post-1");
    h.put_record(
        NodeRole::Alice,
        foaf_scope,
        foaf_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Contacts2HopFoaf,
        b"foaf-v1-genesis",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("foaf_v1_genesis").await;
    assert!(
        h.mesh_nodes[NodeRole::Carol.index()]
            .get_record(h.resolve_mesh_scope(foaf_scope), foaf_eid)
            .await
            .is_some()
    );
    assert!(
        h.mesh_nodes[NodeRole::Dave.index()]
            .get_record(h.resolve_mesh_scope(foaf_scope), foaf_eid)
            .await
            .is_none()
    );

    // 5. Out-of-order / skewed causal edit parity + edit + tombstone + edit-after-tombstone rejection.
    h.mesh_nodes[NodeRole::Alice.index()]
        .set_simulated_clock_skew_ms(ClockSkewMs::new(5_000))
        .await;
    h.cs_nodes[NodeRole::Alice.index()]
        .set_simulated_clock_skew_ms(ClockSkewMs::new(5_000))
        .await;
    h.put_record(
        NodeRole::Alice,
        foaf_scope,
        foaf_eid,
        ParentFold::zero(),
        RecordEditKind::Edit,
        ScopePolicy::Contacts2HopFoaf,
        b"foaf-v2-edited",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("foaf_v2_edited").await;

    // Tombstone dominates live edits on both engines.
    h.delete_record(
        NodeRole::Alice,
        foaf_scope,
        foaf_eid,
        ParentFold::zero(),
        ScopePolicy::Contacts2HopFoaf,
        &[],
    )
    .await;
    h.assert_full_equivalence("foaf_tombstoned").await;

    // Attempting an edit after tombstone must fail closed identically on both engines.
    let (m_post_tomb, c_post_tomb) = h
        .try_put_record(
            NodeRole::Alice,
            foaf_scope,
            foaf_eid,
            ParentFold::zero(),
            RecordEditKind::Edit,
            ScopePolicy::Contacts2HopFoaf,
            b"resurrection-attempt",
            &[],
            CustodyAckTracking::Untracked,
        )
        .await;
    assert!(m_post_tomb.is_err() && c_post_tomb.is_err());

    // 6. Local purge on Bob prevents re-ingestion across pulses and external ingest.
    h.purge_local_records(NodeRole::Bob, &[(close_scope, close_allowed_eid)], &[])
        .await;
    h.pulse_all().await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(close_scope), close_allowed_eid)
            .await
            .is_none()
    );
    assert!(
        h.cs_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_cs_scope(close_scope), close_allowed_eid)
            .await
            .is_none()
    );
    h.assert_full_equivalence("final_after_purge").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_contact_lifecycle_soft_bridge_block_and_revocation_equivalence() {
    let mut h = DualEngineHarness::new("diff-contact-life").await;

    // 1. SoftBridge pairing between Alice and Bob.
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::SoftBridge)
        .await;
    h.assert_full_equivalence("soft_bridge_paired").await;

    // Verify SoftBridge does NOT receive AuthorContacts1Hop records, but DOES receive ContactsOrSoftBridge.
    let scope_1hop = LogicalScope::Feed(NodeRole::Alice, 0x03);
    let eid_1hop = entity_for_label("contact-life-1hop");
    h.put_record(
        NodeRole::Alice,
        scope_1hop,
        eid_1hop,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"standing-only-item",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;

    let scope_sb = LogicalScope::Feed(NodeRole::Alice, 0x05);
    let eid_sb = entity_for_label("contact-life-softbridge");
    h.put_record(
        NodeRole::Alice,
        scope_sb,
        eid_sb,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::ContactsOrSoftBridge,
        b"soft-bridge-visible",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("soft_bridge_filtering").await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(scope_1hop), eid_1hop)
            .await
            .is_none()
    );
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(scope_sb), eid_sb)
            .await
            .is_some()
    );

    // 2. Promote SoftBridge -> StandingContact by connecting with StandingContact mode.
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    let eid_1hop_after = entity_for_label("contact-life-1hop-after-promo");
    h.put_record(
        NodeRole::Alice,
        scope_1hop,
        eid_1hop_after,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"now-standing-visible",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("promoted_standing_contact").await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(scope_1hop), eid_1hop_after)
            .await
            .is_some()
    );

    // 3. Elevate Bob to CloseContacts, then block Bob via ContactPolicyState.
    h.update_contact_policy(NodeRole::Alice, &[NodeRole::Bob], &[], &[], &[])
        .await;
    h.assert_full_equivalence("close_contact_elevated").await;

    h.update_contact_policy(NodeRole::Alice, &[], &[], &[NodeRole::Bob], &[])
        .await;
    let bob_pair_scope = LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob);
    let bob_blocked_eid = entity_for_label("bob-while-blocked");
    h.put_record(
        NodeRole::Bob,
        bob_pair_scope,
        bob_blocked_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"blocked-bob-msg",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("while_bob_blocked").await;
    assert!(
        h.mesh_nodes[NodeRole::Alice.index()]
            .get_record(h.resolve_mesh_scope(bob_pair_scope), bob_blocked_eid)
            .await
            .is_none()
    );

    // 4. Unblock Bob and verify new messages flow again.
    h.update_contact_policy(NodeRole::Alice, &[NodeRole::Bob], &[], &[], &[])
        .await;
    let bob_unblocked_eid = entity_for_label("bob-after-unblock");
    h.put_record(
        NodeRole::Bob,
        bob_pair_scope,
        bob_unblocked_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"unblocked-bob-msg",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("after_bob_unblocked").await;
    assert!(
        h.mesh_nodes[NodeRole::Alice.index()]
            .get_record(h.resolve_mesh_scope(bob_pair_scope), bob_unblocked_eid)
            .await
            .is_some()
    );

    // 5. Revoke Carol (after pairing Alice <-> Carol), verify RevocationStatus::Revoked parity
    //    and confirm revoked peer's records fail closed on both engines.
    h.pair_nodes(NodeRole::Alice, NodeRole::Carol, PairModeKind::StandingContact)
        .await;
    h.update_contact_policy(
        NodeRole::Alice,
        &[NodeRole::Bob],
        &[],
        &[],
        &[NodeRole::Carol],
    )
    .await;
    h.assert_full_equivalence("carol_revoked").await;
    let carol_pair = LogicalScope::Pair(NodeRole::Alice, NodeRole::Carol);
    let carol_rev_eid = entity_for_label("carol-while-revoked");
    h.put_record(
        NodeRole::Carol,
        carol_pair,
        carol_rev_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"revoked-carol-rejected",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("carol_revoked_post_write").await;
    assert!(
        h.mesh_nodes[NodeRole::Alice.index()]
            .get_record(h.resolve_mesh_scope(carol_pair), carol_rev_eid)
            .await
            .is_none()
    );
    assert!(
        h.cs_nodes[NodeRole::Alice.index()]
            .get_record(h.resolve_cs_scope(carol_pair), carol_rev_eid)
            .await
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_explicit_ratchet_group_lifecycle_and_pcs_heal_equivalence() {
    let mut h = DualEngineHarness::new("diff-explicit-grp").await;

    // Connect star topology from Alice so Alice can wrap ScopeEpochCommits to all members.
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Carol, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Dave, PairModeKind::StandingContact)
        .await;

    // 1. 2-member genesis group: {Alice, Bob}.
    let grp_pair_scope = LogicalScope::ExplicitGroup(0xABCD_1230, 1);
    let ch1 = h
        .ensure_explicit_group(
            NodeRole::Alice,
            0xABCD_1230,
            1,
            &[NodeRole::Alice, NodeRole::Bob],
            &[],
        )
        .await;
    assert_eq!(ch1, ExplicitScopeChanged::RotatedOrUpdated);
    // Idempotent re-call returns Unchanged on both engines.
    let ch1_dup = h
        .ensure_explicit_group(
            NodeRole::Alice,
            0xABCD_1230,
            1,
            &[NodeRole::Alice, NodeRole::Bob],
            &[],
        )
        .await;
    assert_eq!(ch1_dup, ExplicitScopeChanged::Unchanged);

    let msg_ep1 = entity_for_label("grp-msg-epoch-1");
    h.put_record(
        NodeRole::Alice,
        grp_pair_scope,
        msg_ep1,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::ExplicitRatchetMembers,
        b"epoch-1-alice-bob",
        &[NodeRole::Bob],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("explicit_epoch1_genesis").await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(grp_pair_scope), msg_ep1)
            .await
            .is_some()
    );
    assert!(
        h.mesh_nodes[NodeRole::Carol.index()]
            .get_record(h.resolve_mesh_scope(grp_pair_scope), msg_ep1)
            .await
            .is_none()
    );

    // 2. 4-member explicit ratchet group lifecycle: {Alice, Bob, Carol, Dave}.
    let grp_scope = LogicalScope::ExplicitGroup(0xABCD_1234, 1);
    let ch2 = h
        .ensure_explicit_group(
            NodeRole::Alice,
            0xABCD_1234,
            1,
            &[
                NodeRole::Alice,
                NodeRole::Bob,
                NodeRole::Carol,
                NodeRole::Dave,
            ],
            &[],
        )
        .await;
    assert_eq!(ch2, ExplicitScopeChanged::RotatedOrUpdated);

    let msg_ep2 = entity_for_label("grp-msg-epoch-2");
    h.put_record(
        NodeRole::Alice,
        grp_scope,
        msg_ep2,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::ExplicitRatchetMembers,
        b"epoch-2-all-four-members",
        &[NodeRole::Bob, NodeRole::Carol, NodeRole::Dave],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("explicit_epoch2_all_4").await;
    for r in NodeRole::ALL {
        assert!(
            h.mesh_nodes[r.index()]
                .get_record(h.resolve_mesh_scope(grp_scope), msg_ep2)
                .await
                .is_some(),
            "{r:?} must receive epoch-2 message"
        );
    }

    // 3. Remove Bob -> PCS epoch heal ({Alice, Carol, Dave}, newly_revoked = [Bob]).
    let ch3 = h
        .ensure_explicit_group(
            NodeRole::Alice,
            0xABCD_1234,
            1,
            &[NodeRole::Alice, NodeRole::Carol, NodeRole::Dave],
            &[NodeRole::Bob],
        )
        .await;
    assert_eq!(ch3, ExplicitScopeChanged::RotatedOrUpdated);

    assert!(
        !h.mesh_nodes[NodeRole::Alice.index()]
            .is_root_authorized_in_scope(
                h.resolve_mesh_scope(grp_scope),
                h.mesh_roots[NodeRole::Bob.index()]
            )
            .await
    );
    assert!(
        !h.cs_nodes[NodeRole::Alice.index()]
            .is_root_authorized_in_scope(
                h.resolve_cs_scope(grp_scope),
                h.cs_roots[NodeRole::Bob.index()]
            )
            .await
    );

    let msg_ep3 = entity_for_label("grp-msg-epoch-3-post-bob-removal");
    h.put_record(
        NodeRole::Alice,
        grp_scope,
        msg_ep3,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::ExplicitRatchetMembers,
        b"epoch-3-pcs-healed-no-bob",
        &[NodeRole::Carol, NodeRole::Dave],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("explicit_epoch3_after_bob_removal")
        .await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(grp_scope), msg_ep3)
            .await
            .is_none(),
        "removed Bob must fail closed on epoch 3"
    );
    assert!(
        h.cs_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_cs_scope(grp_scope), msg_ep3)
            .await
            .is_none()
    );
    assert!(
        h.mesh_nodes[NodeRole::Carol.index()]
            .get_record(h.resolve_mesh_scope(grp_scope), msg_ep3)
            .await
            .is_some()
    );
    assert!(
        h.mesh_nodes[NodeRole::Dave.index()]
            .get_record(h.resolve_mesh_scope(grp_scope), msg_ep3)
            .await
            .is_some()
    );

    // 4. Remove Carol -> only {Alice, Dave} read epoch 4.
    let ch4 = h
        .ensure_explicit_group(
            NodeRole::Alice,
            0xABCD_1234,
            1,
            &[NodeRole::Alice, NodeRole::Dave],
            &[NodeRole::Carol],
        )
        .await;
    assert_eq!(ch4, ExplicitScopeChanged::RotatedOrUpdated);
    let msg_ep4 = entity_for_label("grp-msg-epoch-4-only-alice-dave");
    h.put_record(
        NodeRole::Alice,
        grp_scope,
        msg_ep4,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::ExplicitRatchetMembers,
        b"epoch-4-alice-dave-only",
        &[NodeRole::Dave],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("explicit_epoch4_after_carol_removal")
        .await;
    assert!(
        h.mesh_nodes[NodeRole::Carol.index()]
            .get_record(h.resolve_mesh_scope(grp_scope), msg_ep4)
            .await
            .is_none()
    );
    assert!(
        h.mesh_nodes[NodeRole::Dave.index()]
            .get_record(h.resolve_mesh_scope(grp_scope), msg_ep4)
            .await
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_vault_lock_blind_spool_app_state_blobs_dht_and_crash_restart_equivalence() {
    let mut h = DualEngineHarness::new("diff-vault-restart").await;

    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Bob, NodeRole::Carol, PairModeKind::StandingContact)
        .await;

    // 1. Encrypted app-state persistence across multiple namespaces.
    let ns_prefs = StateNamespace::try_from_str("parity.prefs.v1").expect("ns");
    let ns_drafts = StateNamespace::try_from_str("parity.drafts.v1").expect("ns2");
    h.save_app_state(NodeRole::Alice, &ns_prefs, br#"{"density":"compact","lang":"en"}"#)
        .await;
    h.save_app_state(NodeRole::Alice, &ns_drafts, b"draft-note-xyz")
        .await;

    // 2. Blob storage & HTTP byte-range streaming parity.
    let blob_data = BlobPlaintext::from_slice(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-mycelium-blob");
    let fname = AssetFilename::try_from_str("diagram.webp").expect("fname");
    let mime = MimeType::try_from_str("image/webp").expect("mime");

    let m_uri = h.mesh_nodes[NodeRole::Alice.index()]
        .put_blob(&fname, &mime, &blob_data)
        .expect("mesh put_blob");
    let c_uri = h.cs_nodes[NodeRole::Alice.index()]
        .put_blob(&fname, &mime, &blob_data)
        .expect("cs put_blob");
    let (m_bao, m_fname) = m_uri.parts();
    let (c_bao, c_fname) = c_uri.parts();
    assert_eq!(m_fname, c_fname);

    for range_spec in [None, Some("bytes=0-9"), Some("bytes=10-25"), Some("bytes=40-")] {
        let rh = HttpRangeHeader::try_from_opt(range_spec).expect("range");
        let mr = h.mesh_nodes[NodeRole::Alice.index()]
            .serve_blob_range(m_bao, &m_fname, &rh)
            .expect("mesh serve_blob_range");
        let cr = h.cs_nodes[NodeRole::Alice.index()]
            .serve_blob_range(c_bao, &c_fname, &rh)
            .expect("cs serve_blob_range");
        assert_eq!(mr.status, cr.status);
        assert_eq!(mr.body, cr.body);
        assert_eq!(mr.content_range, cr.content_range);
    }
    let bad_range = HttpRangeHeader::try_from_str("bytes=9999-10050").expect("bad range");
    let m_err = h.mesh_nodes[NodeRole::Alice.index()]
        .serve_blob_range(m_bao, &m_fname, &bad_range);
    let c_err = h.cs_nodes[NodeRole::Alice.index()]
        .serve_blob_range(c_bao, &c_fname, &bad_range);
    assert_eq!(m_err.is_err(), c_err.is_err());

    // 3. Profile metadata update + DHT publish & lookup parity.
    h.update_profile(
        NodeRole::Alice,
        LocalProfileMetadata {
            handle: Some(FabricHandle::normalize("@alice-parity.myc").unwrap()),
            display_name: DisplayName::try_from_str("Alice Parity").unwrap(),
            bio: ProfileBio::try_from_str("Differential Equivalence Author").unwrap(),
            ..Default::default()
        },
    )
    .await;
    h.mesh_nodes[NodeRole::Alice.index()]
        .dht_publish_author_record(Vec::new())
        .await;
    h.cs_nodes[NodeRole::Alice.index()]
        .dht_publish_author_record(Vec::new())
        .await;

    let m_dht = h.mesh_nodes[NodeRole::Bob.index()]
        .dht_lookup_author_record(&AuthorDirectoryQuery::ByRoot(
            h.mesh_roots[NodeRole::Alice.index()],
        ))
        .await
        .expect("mesh dht lookup")
        .expect("mesh author record present");
    let c_dht = h.cs_nodes[NodeRole::Bob.index()]
        .dht_lookup_author_record(&AuthorDirectoryQuery::ByRoot(
            h.cs_roots[NodeRole::Alice.index()],
        ))
        .await
        .expect("cs dht lookup")
        .expect("cs author record present");
    assert_eq!(m_dht.handle, c_dht.handle);
    assert_eq!(m_dht.display_name, c_dht.display_name);
    assert_eq!(m_dht.bio, c_dht.bio);

    // 4. Write records before vault lock & restart.
    let dm_eid = entity_for_label("vault-restart-dm-1");
    h.put_record(
        NodeRole::Alice,
        LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob),
        dm_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"persist-across-crash-restart",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;

    // 5. Zone-3 vault_lock -> blind spooling -> vault_unlock drain parity.
    let pass = VaultPassphrase::from_str_slice("correct-horse-battery-staple-2026");
    h.vault_unlock(NodeRole::Bob, &pass).await;
    assert_eq!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .identity_snapshot()
            .await
            .vault_status,
        VaultLockStatus::Unlocked
    );
    h.vault_lock(NodeRole::Bob).await;
    assert_eq!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .identity_snapshot()
            .await
            .vault_status,
        VaultLockStatus::Locked
    );
    assert_eq!(
        h.cs_nodes[NodeRole::Bob.index()]
            .identity_snapshot()
            .await
            .vault_status,
        VaultLockStatus::Locked
    );

    h.spool_blind(NodeRole::Bob, b"blind-spooled-msg-alpha")
        .await;
    h.spool_blind(NodeRole::Bob, b"blind-spooled-msg-beta")
        .await;
    h.assert_full_equivalence("while_bob_vault_locked_with_spooled")
        .await;

    h.vault_unlock(NodeRole::Bob, &pass).await;
    h.assert_full_equivalence("after_bob_vault_unlock_drain")
        .await;

    // 6. Crash-restart re-hydration parity on Alice!
    h.restart_node(NodeRole::Alice).await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.assert_full_equivalence("after_alice_crash_restart")
        .await;

    // Post-restart writes continue syncing identically on both engines.
    let post_restart_eid = entity_for_label("post-restart-dm-2");
    h.put_record(
        NodeRole::Alice,
        LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob),
        post_restart_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"after-alice-rehydrated",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("post_restart_live_write").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_prng_seeded_randomized_command_fuzz_equivalence() {
    let mut h = DualEngineHarness::new("diff-prng-fuzz").await;
    let mut rng = DeterministicRng::new(0x5EED_CAFE_2026_1221);

    // Connect a fully paired 4-node mesh so every Pair(author, peer) has direct parity.
    for i in 0..4 {
        for j in (i + 1)..4 {
            h.pair_nodes(NodeRole::ALL[i], NodeRole::ALL[j], PairModeKind::StandingContact)
                .await;
        }
    }

    h.ensure_explicit_group(
        NodeRole::Alice,
        0x7777,
        1,
        &[NodeRole::Alice, NodeRole::Bob, NodeRole::Carol],
        &[],
    )
    .await;

    let mut live_entities: Vec<(NodeRole, LogicalScope, EntityId, ScopePolicy)> = Vec::new();
    let mut tombstoned_entities: HashSet<EntityId> = HashSet::new();

    for step in 0..56usize {
        let choice = rng.next_usize(10);
        match choice {
            0..=3 => {
                // Genesis write on a randomly chosen scope.
                let author = NodeRole::ALL[rng.next_usize(4)];
                let (scope, policy) = match rng.next_usize(5) {
                    0 => (
                        LogicalScope::SelfRoot(author),
                        ScopePolicy::SelfOnly,
                    ),
                    1 => {
                        let peer = NodeRole::ALL[(author.index() + 1) % 4];
                        (
                            LogicalScope::Pair(author, peer),
                            ScopePolicy::Pair([0; 32], [0; 32]),
                        )
                    }
                    2 => (
                        LogicalScope::Feed(author, 0x01),
                        ScopePolicy::AuthorContacts1Hop,
                    ),
                    3 => (
                        LogicalScope::Feed(author, 0x02),
                        ScopePolicy::Contacts2HopFoaf,
                    ),
                    _ => {
                        if author == NodeRole::Dave {
                            (
                                LogicalScope::Feed(author, 0x02),
                                ScopePolicy::Contacts2HopFoaf,
                            )
                        } else {
                            (
                                LogicalScope::ExplicitGroup(0x7777, 1),
                                ScopePolicy::ExplicitRatchetMembers,
                            )
                        }
                    }
                };
                let eid = entity_for_label(&format!("fuzz-ent-{step}-{}", rng.next_u64()));
                let payload = format!("payload-step-{step}-v1");
                let (mr, cr) = h
                    .try_put_record(
                        author,
                        scope,
                        eid,
                        ParentFold::zero(),
                        RecordEditKind::Genesis,
                        policy.clone(),
                        payload.as_bytes(),
                        &[],
                        CustodyAckTracking::Untracked,
                    )
                    .await;
                if mr.is_ok() && cr.is_ok() {
                    live_entities.push((author, scope, eid, policy));
                }
            }
            4..=5 if !live_entities.is_empty() => {
                // Causal edit of an existing live entity.
                let idx = rng.next_usize(live_entities.len());
                let (author, scope, eid, ref policy) = live_entities[idx];
                let policy = policy.clone();
                if !tombstoned_entities.contains(&eid) {
                    let payload = format!("payload-step-{step}-edited");
                    let _ = h
                        .try_put_record(
                            author,
                            scope,
                            eid,
                            ParentFold::zero(),
                            RecordEditKind::Edit,
                            policy,
                            payload.as_bytes(),
                            &[],
                            CustodyAckTracking::Untracked,
                        )
                        .await;
                }
            }
            6 if !live_entities.is_empty() => {
                // Tombstone an existing entity.
                let idx = rng.next_usize(live_entities.len());
                let (author, scope, eid, ref policy) = live_entities[idx];
                let policy = policy.clone();
                if tombstoned_entities.insert(eid) {
                    h.delete_record(
                        author,
                        scope,
                        eid,
                        ParentFold::zero(),
                        policy,
                        &[],
                    )
                    .await;
                }
            }
            7 => {
                // Profile metadata mutation.
                let actor = NodeRole::ALL[rng.next_usize(4)];
                let bio = format!("Bio at step {step} r={}", rng.next_u64() & 0xFFFF);
                h.update_profile(
                    actor,
                    LocalProfileMetadata {
                        handle: None,
                        display_name: DisplayName::try_from_str(&format!("{actor:?} #{step}"))
                            .unwrap(),
                        bio: ProfileBio::try_from_str(&bio).unwrap(),
                        ..Default::default()
                    },
                )
                .await;
            }
            8 => {
                // App state update.
                let actor = NodeRole::ALL[rng.next_usize(4)];
                let ns = StateNamespace::try_from_str(&format!("fuzz.ns.{}", step % 3)).unwrap();
                let val = rng.next_bytes(24);
                h.save_app_state(actor, &ns, &val).await;
            }
            _ => {
                // Close contact policy toggle.
                let actor = NodeRole::ALL[rng.next_usize(4)];
                let close_target = NodeRole::ALL[(actor.index() + 1) % 4];
                if rng.next_bool() {
                    h.update_contact_policy(actor, &[close_target], &[], &[], &[])
                        .await;
                } else {
                    h.update_contact_policy(actor, &[], &[], &[], &[]).await;
                }
            }
        }

        if step % 14 == 13 {
            h.assert_full_equivalence(&format!("prng_checkpoint_{step}"))
                .await;
        }
    }

    h.assert_full_equivalence("prng_fuzz_final").await;
}

// ============================================================================
// Section 3: Exhaustive Verified-Kernel & Cryptographic Seam Conformance Matrix
// ============================================================================

#[test]
fn verified_kernel_spacetime_header_hlc_and_lattice_join_matrix() {
    // 1. Exhaustive 256-flag x 8-bool x 4-length matrix for verify_spacetime_header_well_formed.
    let max_len = 4096usize;
    let mut valid_cases = 0usize;
    for flags in 0u8..=u8::MAX {
        for is_tombstone in [false, true] {
            for is_cloaked in [false, true] {
                for is_nullifier in [false, true] {
                    for payload_len in [0usize, 1, max_len, max_len + 1] {
                        let ok = verify_spacetime_header_well_formed(
                            u32::from(flags),
                            is_tombstone,
                            is_cloaked,
                            is_nullifier,
                            payload_len,
                            max_len,
                        );
                        let expected = ((u32::from(flags) & CAPSULE_FLAG_TOMBSTONE) != 0) == is_tombstone
                            && ((u32::from(flags) & CAPSULE_FLAG_CLOAKED_CUSTODY) != 0) == is_cloaked
                            && ((u32::from(flags) & CAPSULE_FLAG_CUSTODY_NULLIFIER) != 0) == is_nullifier
                            && (!is_nullifier || (is_cloaked && is_tombstone))
                            && (!is_tombstone || payload_len == 0)
                            && payload_len <= max_len;
                        assert_eq!(
                            ok, expected,
                            "header mismatch flags={flags:#04x} tomb={is_tombstone} cloak={is_cloaked} null={is_nullifier} len={payload_len}"
                        );
                        if ok {
                            valid_cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(valid_cases > 0);

    // 2. HLC causal tick & observe boundary matrix (forward jump, equal wall, regression, saturation).
    let wall_cases = [0u64, 1, 100, 1000, u64::MAX - 5, u64::MAX];
    let log_cases = [0u32, 1, 5, u32::MAX - 1, u32::MAX];
    for &l_ms in &wall_cases {
        for &l_log in &log_cases {
            for &w_ms in &[0u64, 50, 100, 2000, u64::MAX] {
                for &r_ms in &[0u64, 100, 500, u64::MAX] {
                    for &r_log in &[0u32, 3, u32::MAX] {
                        for is_remote in [false, true] {
                            let (n_ms, n_log) = hlc_causal_tick_and_observe(
                                l_ms, l_log, w_ms, r_ms, r_log, is_remote,
                            );
                            assert!(n_ms >= l_ms);
                            assert!(n_ms >= w_ms);
                            if is_remote {
                                assert!(n_ms >= r_ms);
                                assert!(n_ms > r_ms || (n_ms == r_ms && n_log >= r_log));
                            }
                            assert!(n_ms > l_ms || (n_ms == l_ms && n_log >= l_log));
                            if l_ms < u64::MAX || l_log < u32::MAX {
                                assert!(n_ms > l_ms || (n_ms == l_ms && n_log > l_log));
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Entangled HLC + Einstein-Poincare radar samples.
    assert_eq!(entangled_hlc_tick_send(1000, 7, 900), (1000, 8));
    assert_eq!(entangled_hlc_tick_send(1000, 7, 1500), (1500, 0));
    assert_eq!(entangled_hlc_tick_send(1000, u32::MAX, 1000), (1001, 0));

    let obs = entangled_hlc_observe_remote(1000, 2, 5000, 9, 1000, 300_000);
    assert_eq!(obs, (5000, 10));
    let obs_clamped = entangled_hlc_observe_remote(1000, 2, 999_999_999, 9, 1000, 300_000);
    assert_eq!(obs_clamped, (301_000, 1));

    // Radar sample valid + out-of-range + clamping checks.
    let valid_radar = einstein_poincare_radar_sample(1000, 1060, 10, 1020);
    assert!(matches!(valid_radar, Some((theta, rtt)) if rtt == 10 && theta == 45));
    let clamped_radar = einstein_poincare_radar_sample(1000, 1_000_000, 0, 1010);
    assert_eq!(clamped_radar, Some((MAX_PROPER_TIME_OFFSET_MS, 10)));
    assert_eq!(
        einstein_poincare_radar_sample(1000, 1050, 20, 1000 + 20 + MAX_RADAR_RTT_MS + 1),
        None
    );
    assert_eq!(einstein_poincare_radar_sample(1000, 1050, 50, 1020), None);
    assert_eq!(einstein_poincare_radar_sample(1000, 5, 10, 1020), None);

    // 4. Algebraic commutativity, idempotence, and total-order antisymmetry for capsule joins.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct CapTuple {
        nullifier: bool,
        tombstone: bool,
        ms: u64,
        log: u32,
        tb: u64,
    }
    let samples = [
        CapTuple { nullifier: false, tombstone: false, ms: 100, log: 0, tb: 10 },
        CapTuple { nullifier: false, tombstone: false, ms: 100, log: 0, tb: 20 },
        CapTuple { nullifier: false, tombstone: false, ms: 100, log: 1, tb: 5 },
        CapTuple { nullifier: false, tombstone: false, ms: 200, log: 0, tb: 1 },
        CapTuple { nullifier: false, tombstone: true, ms: 50, log: 0, tb: 1 },
        CapTuple { nullifier: false, tombstone: true, ms: 150, log: 2, tb: 99 },
        CapTuple { nullifier: true, tombstone: true, ms: 1, log: 0, tb: 0 },
        CapTuple { nullifier: true, tombstone: true, ms: 999, log: 5, tb: 42 },
    ];
    let join = |a: CapTuple, b: CapTuple| -> CapTuple {
        let dec = verify_capsule_join_commutativity_step(
            a.nullifier, a.tombstone, a.ms, a.log, a.tb,
            b.nullifier, b.tombstone, b.ms, b.log, b.tb,
        );
        if dec == CAPSULE_JOIN_ACCEPT_REMOTE { b } else { a }
    };
    for &a in &samples {
        assert_eq!(join(a, a), a, "idempotence failed");
        for &b in &samples {
            assert_eq!(join(a, b), join(b, a), "commutativity failed for {a:?} vs {b:?}");
            for &c in &samples {
                assert_eq!(
                    join(join(a, b), c),
                    join(a, join(b, c)),
                    "associativity failed"
                );
            }
        }
    }
    // Verify decide_capsule_lattice_join matches missing-local and tombstone dominance rules.
    assert_eq!(
        decide_capsule_lattice_join(false, false, 999, 9, 99, false, 1, 0, 0),
        CAPSULE_JOIN_ACCEPT_REMOTE
    );
    assert_eq!(
        decide_capsule_lattice_join(true, true, 1, 0, 0, false, 999, 99, 999),
        CAPSULE_JOIN_KEEP_LOCAL
    );

    // 5. Verified sketch indices & harmonic density & retained bytes.
    for b0 in [0u8, 17, 63, 255] {
        for b1 in [0u8, 62, 127, 254] {
            for b2 in [0u8, 31, 61, 253] {
                let (i0, i1, i2) = verified_sketch_indices(b0, b1, b2);
                assert!(i0 < 64 && i1 < 64 && i2 < 64);
                assert!(i0 != i1 && i0 != i2 && i1 != i2);
            }
        }
    }
    assert_eq!(retained_capsule_payload_bytes(true, 9999), 0);
    assert_eq!(retained_capsule_payload_bytes(false, 9999), 9999);
    assert_eq!(rateless_harmonic_density_params(0), (1, 1));
    assert_eq!(rateless_harmonic_density_params(10), (4, 14));
}

#[test]
fn verified_kernel_bilateral_cross_dial_osc_seam_and_capsule_admission_matrix() {
    // 1. Exhaustive 2^7 = 128 truth table for decide_bilateral_cross_dial_session_install.
    for mask in 0u8..128u8 {
        let local_pid_lt_remote = (mask & 1) != 0;
        let has_existing = (mask & 2) != 0;
        let existing_out = (mask & 4) != 0;
        let incoming_out = (mask & 8) != 0;
        let same_addr = (mask & 16) != 0;
        let within_win = (mask & 32) != 0;
        let simultaneous = (mask & 64) != 0;

        let install = decide_bilateral_cross_dial_session_install(
            local_pid_lt_remote,
            has_existing,
            existing_out,
            incoming_out,
            same_addr,
            within_win,
            simultaneous,
        );
        if !has_existing || !same_addr || !within_win || !simultaneous {
            assert!(install, "non-simultaneous / restart / fresh must install");
        }
    }

    // Verify antisymmetric convergence: both pid_lo and pid_hi always select K_lo under BOTH arrival orders!
    for first_out_at_lo in [true, false] {
        let second_out_at_lo = !first_out_at_lo;
        let lo_installs_second = decide_bilateral_cross_dial_session_install(
            true, true, first_out_at_lo, second_out_at_lo, true, true, true,
        );
        let lo_winner_is_outbound = if lo_installs_second {
            second_out_at_lo
        } else {
            first_out_at_lo
        };
        assert!(lo_winner_is_outbound, "pid_lo must converge to K_lo (outbound at lo)");

        let first_out_at_hi = !first_out_at_lo;
        let second_out_at_hi = !second_out_at_lo;
        let hi_installs_second = decide_bilateral_cross_dial_session_install(
            false, true, first_out_at_hi, second_out_at_hi, true, true, true,
        );
        let hi_winner_is_outbound = if hi_installs_second {
            second_out_at_hi
        } else {
            first_out_at_hi
        };
        assert!(!hi_winner_is_outbound, "pid_hi must converge to K_lo (inbound at hi)");
    }

    // 2. Exhaustive 2^4 = 16 truth table for decide_osc_secret_adoption_and_mode.
    for mask in 0u8..16u8 {
        let target_confirmed = (mask & 1) != 0;
        let has_outbound_secret = (mask & 2) != 0;
        let received_kem = (mask & 4) != 0;
        let already_confirmed = (mask & 8) != 0;

        let (mode, adopt) = decide_osc_secret_adoption_and_mode(
            target_confirmed,
            has_outbound_secret,
            received_kem,
            already_confirmed,
        );
        if target_confirmed && has_outbound_secret {
            assert_eq!(mode, OSC_CUSTODY_MODE_SYMMETRIC);
        } else {
            assert_eq!(mode, OSC_CUSTODY_MODE_KEM_BUNDLED);
        }
        assert_eq!(adopt, received_kem && !already_confirmed);
        if already_confirmed {
            assert!(!adopt, "confirmed OSC peer must never be overwritten by unconfirmed KEM secret");
        }
    }

    // 3. Exhaustive 2^6 = 64 truth table for admit_authenticated_capsule_seam.
    let mut admitted_count = 0usize;
    for mask in 0u8..64u8 {
        let sender_blocked = (mask & 1) != 0;
        let author_blocked = (mask & 2) != 0;
        let sender_eq_author = (mask & 4) != 0;
        let entity_purged = (mask & 8) != 0;
        let aead_valid = (mask & 16) != 0;
        let hook_accepted = (mask & 32) != 0;

        let admit = admit_authenticated_capsule_seam(
            sender_blocked,
            author_blocked,
            sender_eq_author,
            entity_purged,
            aead_valid,
            hook_accepted,
        );
        let expected = !sender_blocked
            && !author_blocked
            && sender_eq_author
            && !entity_purged
            && aead_valid
            && hook_accepted;
        assert_eq!(admit, expected, "64-row truth table failure at mask={mask:#04x}");
        if admit {
            admitted_count += 1;
        }
    }
    assert_eq!(admitted_count, 1, "exactly 1 of 64 truth-table rows may admit");
}

#[test]
fn verified_kernel_quiescence_rateless_demand_and_prefix_trie_bounds() {
    // 1. Quiescent silence planner & escalation curve.
    for prev in [0usize, 1, 64, 128, 256, 512, 1024] {
        for max_sym in [0usize, 32, 64, 512, 2048] {
            let q = compute_quiescent_sync_action(true, 0, 0, prev, max_sym);
            assert_eq!(q, (0, 0), "quiescent state must emit (0, 0) silence");
        }
    }
    assert_eq!(compute_quiescent_sync_action(true, 7, 0, 64, 512), (0, 7));
    assert_eq!(compute_quiescent_sync_action(true, 0, 5, 64, 512), (0, 0));
    assert_eq!(compute_quiescent_sync_action(false, 3, 2, 0, 512), (64, 0));
    assert_eq!(compute_quiescent_sync_action(false, 3, 2, 64, 512), (64, 0));
    assert_eq!(compute_quiescent_sync_action(false, 3, 2, 128, 512), (128, 0));
    assert_eq!(compute_quiescent_sync_action(false, 3, 2, 256, 512), (256, 0));
    assert_eq!(compute_quiescent_sync_action(false, 3, 2, 512, 512), (0, 0));

    // 2. Cumulative 0..N rateless demand window monotonicity & wire byte bound.
    for max_cells in [1usize, 64, 512, 1024] {
        let mut prev = 0usize;
        for step in [0usize, 1, 32, 64, 256] {
            let (start, next, wire_bytes) =
                compute_cumulative_rateless_demand_window(prev, max_cells, step, 44);
            assert_eq!(start, 0);
            assert!(next <= max_cells);
            if prev < max_cells {
                assert!(next > prev);
            }
            assert_eq!(wire_bytes, (next as u128) * 44u128);
            assert!(wire_bytes <= (max_cells as u128) * 44u128);
            prev = next;
        }
        let (start_sat, next_sat, _) =
            compute_cumulative_rateless_demand_window(max_cells, max_cells, 64, 44);
        assert_eq!((start_sat, next_sat), (0, max_cells));
    }

    // 3. Prefix-trie active neighbor degree bound up to u64::MAX.
    for &n_peers in &[0u64, 1, 4, 64, 128, 129, 2_000, 1_000_000_000, u64::MAX] {
        for &depth in &[0u8, 1, 8, 32, 64, 128, 255] {
            for &k in &[0u8, 1, 2, 3, 255] {
                let active = bound_prefix_trie_active_neighbors(n_peers, depth, k);
                assert!(active <= PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS);
                assert!(active <= n_peers);
                if depth <= PREFIX_TRIE_MAX_DEPTH && k <= PREFIX_TRIE_MAX_K_PER_PREFIX {
                    assert!(active <= u64::from(depth) * u64::from(k));
                }
            }
        }
    }

    // 4. Self-centered prefix-trie BGP selector covers distant + close prefix leaves without bucket-0 collapse.
    let self_coord = 0xAAAA_AAAA_AAAA_AAAAu64;
    let mut rng = DeterministicRng::new(0xB6B6_1234_5678_9ABC);
    let coords_and_scores: Vec<(u64, u64)> = (0..128)
        .map(|i| {
            let coord = if i < 64 {
                self_coord ^ (1u64 << (63 - (i % 64)))
            } else {
                rng.next_u64()
            };
            (coord, rng.next_u64() % 10_000)
        })
        .collect();
    let selected = select_prefix_trie_bgp_indices(self_coord, &coords_and_scores);
    assert!(!selected.is_empty());
    let uniq: BTreeSet<usize> = selected.iter().copied().collect();
    assert_eq!(uniq.len(), selected.len(), "selected BGP indices must be unique");
    assert!(selected.len() <= 128);
    assert!(
        selected.iter().any(|&idx| (coords_and_scores[idx].0 ^ self_coord).leading_zeros() >= 8),
        "must preserve near-prefix leaves as well as far-prefix leaves"
    );
    const {
        assert!(PREFIX_TRIE_LEAF_QUANTUM == 4);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_kernel_kirchhoff_spray_littles_law_dyadic_and_live_bridge_retirement() {
    // 1. Kirchhoff boundary & interior slot matrix (all 8 boolean combinations).
    for has_relay in [false, true] {
        for g1 in [0u32, 42] {
            for g2 in [0u32, 99] {
                let (keep_relay, interior_slots) =
                    select_kirchhoff_boundary_and_interior_slots(has_relay, g1, g2);
                assert_eq!(keep_relay, has_relay);
                assert!(interior_slots <= 2);
                if has_relay {
                    assert!(interior_slots <= 1);
                    assert_eq!(interior_slots, u8::from(g1 > 0));
                } else if g2 > 0 {
                    assert_eq!(interior_slots, 2);
                } else if g1 > 0 {
                    assert_eq!(interior_slots, 1);
                } else {
                    assert_eq!(interior_slots, 0);
                }
            }
        }
    }

    // 2. LiveMeshEngine::is_out_of_mesh_bridge_retired live test over fast loopback.
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let d_relay = TempVaultDir::new("k-relay");
    let d_alice = TempVaultDir::new("k-alice");
    let d_w1 = TempVaultDir::new("k-w1");
    let d_w2 = TempVaultDir::new("k-w2");
    let relay_b = MeshSpacetimeBackend::new_relay_in_dir(
        &d_relay.vault_dir(),
        &ep,
        &FabricHandle::normalize("@kirchhoff-relay.myc").unwrap(),
    )
    .await
    .expect("bind relay");
    let relay_spec = relay_b.live_mesh_opt().unwrap().local_addr().to_string();

    let alice_b = MeshSpacetimeBackend::new_in_dir_with_options(
        &d_alice.vault_dir(),
        &ep,
        &FabricHandle::normalize("@kirchhoff-alice.myc").unwrap(),
    )
    .await
    .expect("bind alice");
    let alice: &Arc<LiveMeshEngine> = alice_b.live_mesh_opt().unwrap();
    let _ = alice.set_bootstrap_bridge_specs(vec![relay_spec]).await;
    assert!(!alice.is_out_of_mesh_bridge_retired().await);

    let w1_b = MeshSpacetimeBackend::new_in_dir_with_options(
        &d_w1.vault_dir(),
        &ep,
        &FabricHandle::normalize("@kirchhoff-w1.myc").unwrap(),
    )
    .await
    .expect("bind w1");
    let w2_b = MeshSpacetimeBackend::new_in_dir_with_options(
        &d_w2.vault_dir(),
        &ep,
        &FabricHandle::normalize("@kirchhoff-w2.myc").unwrap(),
    )
    .await
    .expect("bind w2");
    let w1 = w1_b.live_mesh_opt().unwrap();
    let w2 = w2_b.live_mesh_opt().unwrap();
    let (t1, _) = w1.mint_pair_ticket().await.expect("t1");
    let (t2, _) = w2.mint_pair_ticket().await.expect("t2");
    alice.connect_with_ticket(&t1).await.expect("pair w1");
    alice.connect_with_ticket(&t2).await.expect("pair w2");
    assert!(alice.probe_peer_unsolicited_reachability(w1.local_peer_id()).await);
    assert!(alice.probe_peer_unsolicited_reachability(w2.local_peer_id()).await);
    alice
        .mark_peer_unsolicited_witness_verified(w1.local_peer_id(), w1.local_addr())
        .await;
    alice
        .mark_peer_unsolicited_witness_verified(w2.local_peer_id(), w2.local_addr())
        .await;
    wait_until!(2_000, || async {
        alice.is_out_of_mesh_bridge_retired().await
    })
    .await;
    alice.revoke_peer(w1.local_peer_id()).await;
    assert!(!alice.is_out_of_mesh_bridge_retired().await);

    // 3. Exhaustive Spray-and-Focus quota conservation across all quota 0..=255.
    fn count_splits(q: u8) -> u64 {
        if q <= 1 {
            0
        } else {
            let (keep, give) = verify_spray_focus_traffic_bound(q, true);
            1 + count_splits(keep) + count_splits(give)
        }
    }
    for quota in 0u8..=u8::MAX {
        for trusted in [false, true] {
            let s1 = split_spray_and_focus_quota(quota, trusted);
            let s2 = verify_spray_focus_traffic_bound(quota, trusted);
            assert_eq!(s1, s2);
            assert_eq!(u16::from(s1.0) + u16::from(s1.1), u16::from(quota));
            if quota > 1 {
                assert!(s1.0 >= 1 && s1.0 < quota);
                assert!(s1.1 >= 1 && s1.1 < quota);
            } else if quota == 1 {
                assert_eq!(s1, if trusted { (0, 1) } else { (1, 0) });
            } else {
                assert_eq!(s1, (0, 0));
            }
        }
        if quota >= 1 {
            assert_eq!(count_splits(quota), u64::from(quota - 1));
        } else {
            assert_eq!(count_splits(0), 0);
        }
    }

    // 4. Little's-Law retention & memory boundedness matrix.
    let cases = [
        (0u64, 0u64, 1_000_000_000u64, 0u64),
        (100, 50, 10_000_000_000, 1_000),
        (7_200, 600, 100_000, 500),
        (u64::MAX, u64::MAX, 20_000_000, 10_000),
        (3_600, 0, 0, 100),
    ];
    for (srtt, rttvar, free_disk, burden) in cases {
        let r = compute_littles_law_retention_s(srtt, rttvar, free_disk, burden);
        let (r2, steady) = verify_littles_law_memory_bound(srtt, rttvar, free_disk, burden);
        assert_eq!(r, r2);
        assert!(r >= 60);
        assert_eq!(steady, u128::from(burden) * u128::from(r));
        if r > 60 {
            assert!(steady <= u128::from(free_disk / 20));
        }
    }

    // 5. Exhaustive custody nullifier transition (2^3 = 8) & L2 multicast impulse gate.
    for mask in 0u8..8u8 {
        let is_cloaked = (mask & 1) != 0;
        let already_nullified = (mask & 2) != 0;
        let preimage_ok = (mask & 4) != 0;
        let accept =
            verify_custody_nullifier_transition(is_cloaked, already_nullified, preimage_ok);
        assert_eq!(accept, is_cloaked && !already_nullified && preimage_ok);
    }
    assert!(authorize_l2_multicast_impulse(true, 0));
    assert!(authorize_l2_multicast_impulse(false, 1));
    assert!(!authorize_l2_multicast_impulse(false, 0));

    // 6. Cloaked dyadic tier padding boundaries.
    let dyadic_cases = [
        (0usize, 512usize),
        (1, 512),
        (512, 512),
        (513, 2_048),
        (2_048, 2_048),
        (2_049, 8_192),
        (8_192, 8_192),
        (8_193, 32_768),
        (32_768, 32_768),
        (32_769, 131_072),
        (131_072, 131_072),
        (131_073, 196_608),
        (196_608, 196_608),
        (196_609, 262_144),
        (1 << 30, 1 << 30),
        ((1 << 30) + 1, (1 << 30) + 1),
    ];
    for (raw, expected) in dyadic_cases {
        let padded = select_cloaked_dyadic_tier_bytes(raw);
        assert_eq!(padded, expected, "dyadic mismatch for raw={raw}");
        assert!(padded >= raw);
        assert!(padded >= 512);
    }
}

#[test]
fn verified_kernel_relay_routing_rate_limiter_and_receipt_state_matrix() {
    // 1. Social relay forwarding & hop gate + token bucket conservation.
    for ttl in 0u8..=6u8 {
        for seen in [false, true] {
            for revoked in [false, true] {
                let next = authorize_social_relay_forward(ttl, MAX_ROUTED_RELAY_TTL, seen, revoked);
                if ttl == 0 || ttl > MAX_ROUTED_RELAY_TTL || seen || revoked {
                    assert_eq!(next, None);
                } else {
                    assert_eq!(next, Some(ttl - 1));
                }
            }
        }
    }
    assert_eq!(evaluate_relay_hop_gate(true, 3), (false, 0));
    assert_eq!(evaluate_relay_hop_gate(false, 0), (false, 0));
    assert_eq!(evaluate_relay_hop_gate(false, 4), (true, 3));

    for tokens in [0u64, 1, 8, 32] {
        for offered in [0u64, 1, 5, 64] {
            let (forwarded, rem) = token_bucket_step_exec(tokens, offered);
            let spendable = tokens + 32;
            assert!(forwarded <= offered);
            assert!(forwarded <= spendable);
            assert!(rem <= 32);
            assert!(forwarded + rem <= spendable);
        }
    }

    let plan = compute_social_relay_plan(false, 3, 4, 10, false, false);
    assert_eq!(plan, (3, 1));
    let plan_routed = compute_social_relay_plan(true, 3, 4, 10, false, false);
    assert_eq!(plan_routed, (1, 3));

    // 2. Yukawa wave propagation & congestion ratio.
    let next_energy = yukawa_wave_relay_step_q16(65_536, 32_768, 2, 0);
    assert!(next_energy > 0 && next_energy < 65_536);
    assert_eq!(yukawa_wave_relay_step_q16(512, 32_768, 2, 0), 0);
    assert_eq!(compute_yukawa_congestion_rho(0, 200), 32);
    assert_eq!(compute_yukawa_congestion_rho(200, 200), 0);
    assert!(compute_yukawa_congestion_rho(100, 200) <= 32);

    // 3. Receipt state lattice (Sent -> Received -> Read monotonic).
    assert_eq!(
        classify_message_receipt_state(100, 110, false, 0, false, 0, true),
        (RECEIPT_STATE_SENT, 110)
    );
    assert_eq!(
        classify_message_receipt_state(100, 110, true, 120, false, 0, true),
        (RECEIPT_STATE_RECEIVED, 120)
    );
    assert_eq!(
        classify_message_receipt_state(100, 110, true, 120, true, 150, true),
        (RECEIPT_STATE_READ, 150)
    );
    assert_eq!(
        classify_message_receipt_state(100, 110, true, 120, true, 150, false),
        (RECEIPT_STATE_RECEIVED, 120)
    );

    for prev in [100u64, 200u64] {
        for cand in [100u64, 200u64, 300u64] {
            assert_eq!(should_emit_receipt_advance(true, prev, cand), cand > prev);
            assert!(!should_emit_receipt_advance(false, prev, cand));
        }
    }

    // 4. Unique-target notification policy gate (broadcasts suppressed; chat 0..=3 focus-suppressed; 4..=14 allowed).
    for kind in [
        NOTIF_KIND_DIRECT_MESSAGE,
        NOTIF_KIND_GROUP_MESSAGE,
        NOTIF_KIND_EVENT_MESSAGE,
        NOTIF_KIND_CHAT_REACTION,
        NOTIF_KIND_EVENT_INVITE,
        NOTIF_KIND_EVENT_UPDATE,
        NOTIF_KIND_EVENT_RSVP,
        NOTIF_KIND_EVENT_ADDRESS_UNLOCKED,
        NOTIF_KIND_POST_REPLY,
        NOTIF_KIND_MENTION,
        NOTIF_KIND_WALL_NOTE,
        NOTIF_KIND_POST_REACTION,
        NOTIF_KIND_POST_REPOST_OR_QUOTE,
        NOTIF_KIND_FRIEND_INTRODUCTION,
        NOTIF_KIND_NEW_FRIEND,
        NOTIF_KIND_BROADCAST_POST,
    ] {
        let allowed_normal = evaluate_unique_target_notification(kind, false, false, false, false, true);
        let expected_kind = kind < NOTIF_KIND_BROADCAST_POST;
        assert_eq!(allowed_normal, expected_kind);
        assert!(!evaluate_unique_target_notification(kind, true, false, false, false, true));
        assert!(!evaluate_unique_target_notification(kind, false, true, false, false, true));
        assert!(!evaluate_unique_target_notification(kind, false, false, true, false, true));
        assert_eq!(
            evaluate_unique_target_notification(kind, false, false, false, true, true),
            (NOTIF_KIND_EVENT_INVITE..NOTIF_KIND_BROADCAST_POST).contains(&kind)
        );
        assert!(!evaluate_unique_target_notification(kind, false, false, false, false, false));
    }
    assert!(!evaluate_unique_target_notification(
        NOTIF_KIND_DIRECT_MESSAGE,
        false,
        false,
        false,
        true,
        true
    ));
    assert!(!evaluate_unique_target_notification(
        NOTIF_KIND_CHAT_REACTION,
        false,
        false,
        false,
        true,
        true
    ));
    assert!(evaluate_unique_target_notification(
        NOTIF_KIND_WALL_NOTE,
        false,
        false,
        false,
        true,
        true
    ));

    // 5. Jacobson-Karels RTT estimator bounds.
    let (srtt1, rttvar1, pto1) = update_jacobson_karels_rtt(0, 0, 120);
    assert_eq!(srtt1, 120);
    assert_eq!(rttvar1, 60);
    assert_eq!(pto1, 360);
    let (srtt2, rttvar2, pto2) = update_jacobson_karels_rtt(srtt1, rttvar1, 40);
    assert!(srtt2 < srtt1);
    assert!(pto2 >= srtt2 + 4 * rttvar2);
}

#[test]
fn verified_kernel_apk_quorum_constellation_and_gathering_matrix() {
    // 1. 4-axis disjointness + APK quorum & equivocation gates.
    let a = [0x11u8; 32];
    let b = [0x22u8; 32];
    let c = [0x33u8; 32];
    let d = [0x44u8; 32];
    let e = [0x55u8; 32];
    let f = [0x66u8; 32];
    let ip_a = [0x0Au8; 8];
    let ip_b = [0x0Bu8; 8];
    assert!(peers_are_4axis_disjoint_raw(&a, &b, &c, &ip_a, &d, &e, &f, &ip_b));
    assert!(!peers_are_4axis_disjoint_raw(&a, &b, &c, &ip_a, &a, &e, &f, &ip_b));
    assert!(!peers_are_4axis_disjoint_raw(&a, &b, &c, &ip_a, &d, &e, &f, &ip_a));

    assert!(authorize_apk_install_scalar(9, 10, 2, true, true, false, true));
    assert!(!authorize_apk_install_scalar(9, 10, 2, true, true, false, false));
    assert!(!authorize_apk_install_scalar(9, 10, 2, false, true, false, true));

    assert!(authorize_apk_update_release_kernel(
        9, 9, 10, 2, true, true, false, true, 1024, true, true
    ));
    assert!(!authorize_apk_update_release_kernel(
        9, 9, 10, 1, true, true, false, true, 1024, true, true
    ));
    assert!(!authorize_apk_update_release_kernel(
        10, 10, 9, 2, true, true, false, true, 1024, true, true
    ));
    assert!(is_apk_equivocation_pair_kernel(true, true, true, true, true, false));
    assert!(!is_apk_equivocation_pair_kernel(true, true, true, true, false, false));
    assert_eq!(decide_transactional_apk_migration(true, true), 1);
    assert_eq!(decide_transactional_apk_migration(true, false), 2);
    assert_eq!(decide_transactional_apk_migration(false, true), 0);

    // 2. Constellation epoch & device-root binding gate.
    assert_eq!(decide_constellation_manifest_epoch(3, 4, true, true, 2), 1);
    assert_eq!(decide_constellation_manifest_epoch(3, 3, true, true, 2), 0);
    assert_eq!(decide_constellation_manifest_epoch(3, 4, false, true, 2), 0);
    assert!(verify_device_root_binding_gate(true, true, true, false, true));
    assert!(!verify_device_root_binding_gate(true, true, true, true, true));

    // 3. Gathering tiers, invite gates, RSVP deadlines & transitions.
    assert_eq!(gathering_stack_tier(false, false, RSVP_STATUS_GOING), 0);
    assert_eq!(gathering_stack_tier(false, false, RSVP_STATUS_NOT_GOING), 1);
    assert_eq!(gathering_stack_tier(true, false, RSVP_STATUS_GOING), 2);

    assert!(authorize_gathering_invite_mutation(false, true, false, false));
    assert!(authorize_gathering_invite_mutation(false, false, true, false));
    assert!(!authorize_gathering_invite_mutation(false, false, false, false));

    assert!(authorize_gathering_update(true, false, true, true, true, true));
    assert!(authorize_gathering_update(false, true, true, true, true, true));
    assert!(!authorize_gathering_update(false, true, false, true, true, true));

    assert_eq!(resolve_rsvp_deadline_ms(1_000, RSVP_DEADLINE_MODE_NONE, 300, 0), None);
    assert_eq!(
        resolve_rsvp_deadline_ms(1_000, RSVP_DEADLINE_MODE_RELATIVE, 300, 0),
        Some(700_000)
    );
    assert_eq!(
        resolve_rsvp_deadline_ms(1_000, RSVP_DEADLINE_MODE_ABSOLUTE, 0, 500),
        Some(500_000)
    );

    assert!(is_rsvp_transition_allowed(
        false, false, RSVP_STATUS_MAYBE, 100, Some(200)
    ));
    assert!(!is_rsvp_transition_allowed(
        false, false, RSVP_STATUS_MAYBE, 201, Some(200)
    ));
    assert!(is_rsvp_transition_allowed(
        false, false, RSVP_STATUS_NOT_GOING, 201, Some(200)
    ));
    assert_eq!(
        effective_rsvp_status(false, RSVP_STATUS_MAYBE, 150, Some(200), 250),
        RSVP_STATUS_NOT_GOING
    );
}

#[test]
fn verified_kernel_closeness_conductance_and_iblt_peel_algebra() {
    // 1. Closeness decay, impulse deposit, and emergent threshold.
    let s0 = deposit_closeness_impulse_q16(0, 65_536, true);
    assert_eq!(s0, 65_536);
    let s_unrecip = deposit_closeness_impulse_q16(0, 65_536, false);
    assert_eq!(s_unrecip, 4_096);
    let decayed = decay_closeness_q16(s0, 30 * 86_400);
    assert!(decayed > 0 && decayed < s0);
    assert!(is_emergent_close_friend_q16(131_072, 200_000, 3));
    assert!(!is_emergent_close_friend_q16(0, 200_000, 3));

    // 2. Conductance, Lyapunov XOR descent, Gibbs potential & erasure fanout.
    let g_good = mycorrhizal_conductance_q16(10, 10);
    let g_zero = mycorrhizal_conductance_q16(0, 10);
    assert!(g_good > g_zero);
    assert!(witness_anchor_conductance_q16(true, 65_536, 65_536, 1) > 0);
    assert_eq!(witness_anchor_conductance_q16(false, 65_536, 65_536, 1), 0);
    assert!(lyapunov_xor_step_descends(100, 99));
    assert!(!lyapunov_xor_step_descends(99, 100));

    let slot_friend = OsmoticSlotObject {
        object_id: 1,
        has_recovery_counterpart: true,
        trust_q16: 65_536,
        age_epochs: 1,
    };
    let slot_stranger = OsmoticSlotObject {
        object_id: 2,
        has_recovery_counterpart: false,
        trust_q16: 0,
        age_epochs: 50,
    };
    assert!(gibbs_binding_energy_exec(&slot_friend) > gibbs_binding_energy_exec(&slot_stranger));
    assert!(
        gibbs_lattice_affinity_binding_energy(true, true, 65_536, 1, 20, 1)
            > gibbs_lattice_affinity_binding_energy(false, false, 0, 0, 0, 20)
    );
    let (k_erasure, fanout) = adaptive_clique_erasure_k_and_fanout(12);
    assert!(k_erasure >= 1 && fanout >= 1);

    // 3. IncrementalRatelessStore & peel_rateless_difference across 0, 1, 7, 31, 64, 95 differences.
    let mut rng = DeterministicRng::new(0x1B17_4242_9988_7766);
    let shared: Vec<[u8; 32]> = (0..40)
        .map(|i| *blake3::hash(format!("shared-{i}").as_bytes()).as_bytes())
        .collect();
    for diff_cnt in [0usize, 1, 7, 31, 64, 95] {
        let mut store_a = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let mut store_b = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let mut expected_a_only = BTreeSet::new();
        let mut expected_b_only = BTreeSet::new();
        for j in 0..diff_cnt {
            let da = *blake3::hash(format!("only-a-{diff_cnt}-{j}-{}", rng.next_u64()).as_bytes())
                .as_bytes();
            let db = *blake3::hash(format!("only-b-{diff_cnt}-{j}-{}", rng.next_u64()).as_bytes())
                .as_bytes();
            if j % 2 == 0 {
                store_a.insert(da);
                expected_a_only.insert(da);
            } else {
                store_b.insert(db);
                expected_b_only.insert(db);
            }
        }
        let mut syms = RATELESS_INITIAL_PREFIX_CELLS;
        let peel = loop {
            let sa = store_a.encode_symbols(0, syms);
            let sb = store_b.encode_symbols(0, syms);
            let res = peel_rateless_difference(&sa, &sb);
            if res.complete || syms >= 1024 {
                break res;
            }
            syms *= 2;
        };
        assert!(peel.complete, "peel did not complete for diff_cnt={diff_cnt}");
        assert_eq!(
            peel.local_only.into_iter().collect::<BTreeSet<_>>(),
            expected_a_only
        );
        assert_eq!(
            peel.remote_only.into_iter().collect::<BTreeSet<_>>(),
            expected_b_only
        );
    }
    assert!(rateless_symbol_maps_digest(0, &shared[0]));
}

// ============================================================================
// Section 4: Partition-Heal, Churn, Out-of-Order Commit Replay, Chaos & Multi-App Isolation
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partition_heal_4node_island_divergence_crdt_convergence_and_trace_audit() {
    let hub = InMemoryTransportHub::new();
    let trace_sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
    let dirs = [
        TempVaultDir::new("part-a"),
        TempVaultDir::new("part-b"),
        TempVaultDir::new("part-c"),
        TempVaultDir::new("part-d"),
    ];
    let handles = [
        FabricHandle::normalize("@part-alice.myc").unwrap(),
        FabricHandle::normalize("@part-bob.myc").unwrap(),
        FabricHandle::normalize("@part-carol.myc").unwrap(),
        FabricHandle::normalize("@part-dave.myc").unwrap(),
    ];

    let mut nodes_vec = Vec::with_capacity(4);
    for i in 0..4 {
        let n = spawn_mesh_node_in_hub(&hub, &dirs[i].vault_dir(), &handles[i]).await;
        n.attach_trace_sink(Some(Arc::clone(&trace_sink)));
        nodes_vec.push(n);
    }
    let [alice, bob, carol, dave]: [Arc<MeshSpacetimeBackend>; 4] =
        nodes_vec.try_into().unwrap_or_else(|_| panic!("4 nodes"));

    let pair_edge = |a: Arc<MeshSpacetimeBackend>, b: Arc<MeshSpacetimeBackend>| async move {
        let (t, _) = b.mint_pair_ticket().await.unwrap();
        a.connect_pair_ticket(&t, PairModeKind::StandingContact)
            .await
            .unwrap();
        let a_rid = a.local_root_id().await;
        let b_rid = b.local_root_id().await;
        wait_until!(4_000, || async {
            a.has_known_root_kem_or_manifest(b_rid).await
                && b.has_known_root_kem_or_manifest(a_rid).await
        })
        .await;
    };

    pair_edge(Arc::clone(&alice), Arc::clone(&bob)).await;
    pair_edge(Arc::clone(&bob), Arc::clone(&carol)).await;
    pair_edge(Arc::clone(&carol), Arc::clone(&dave)).await;
    pair_edge(Arc::clone(&alice), Arc::clone(&carol)).await;
    pair_edge(Arc::clone(&bob), Arc::clone(&dave)).await;

    let a_pid = *alice.local_peer_id().as_bytes();
    let b_pid = *bob.local_peer_id().as_bytes();
    let c_pid = *carol.local_peer_id().as_bytes();
    let d_pid = *dave.local_peer_id().as_bytes();
    let a_rid = alice.local_root_id().await;
    let b_rid = bob.local_root_id().await;
    let c_rid = carol.local_root_id().await;

    // Partition mesh into two isolated islands: {Alice, Bob} and {Carol, Dave}.
    hub.partition_islands(&[a_pid, b_pid], &[c_pid, d_pid]);

    let alice_foaf = ScopeId::feed(a_rid, FeedRing::new(0x02));
    let carol_foaf = ScopeId::feed(c_rid, FeedRing::new(0x02));
    let a_eid1 = entity_for_label("island1-post-1");
    let a_eid2 = entity_for_label("island1-post-2-to-delete");
    let c_eid1 = entity_for_label("island2-post-1");
    let c_eid2 = entity_for_label("island2-post-2-edited");

    // Island 1 writes, edits, tombstones, and stores a blob + explicit group.
    alice
        .put_record(PutRecordRequest {
            scope_id: alice_foaf,
            entity_id: a_eid1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"island1-v1"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    alice
        .put_record(PutRecordRequest {
            scope_id: alice_foaf,
            entity_id: a_eid2,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"island1-ephemeral"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    alice
        .delete_record(
            alice_foaf,
            a_eid2,
            ParentFold::zero(),
            ScopePolicy::Contacts2HopFoaf,
            Vec::new(),
        )
        .await
        .unwrap();
    let blob_uri = alice
        .put_blob(
            &AssetFilename::try_from_str("island1.webp").unwrap(),
            &MimeType::try_from_str("image/webp").unwrap(),
            &BlobPlaintext::from_slice(b"island1-blob-bytes-12345"),
        )
        .unwrap();
    let (blob_root, blob_name) = blob_uri.parts();
    assert_eq!(
        alice
            .serve_blob_range(blob_root, &blob_name, &HttpRangeHeader::none())
            .unwrap()
            .status,
        StatusCode::OK
    );

    let grp_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"partition-grp").as_bytes()),
        ScopeTier::new(1),
    );
    alice
        .ensure_explicit_ratchet_scope(grp_scope, vec![a_rid, b_rid, c_rid], Vec::new())
        .await
        .unwrap();
    let grp_eid = entity_for_label("island1-grp-msg");
    alice
        .put_record(PutRecordRequest {
            scope_id: grp_scope,
            entity_id: grp_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"grp-during-partition"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();

    // Island 2 writes and edits independently while partitioned.
    carol
        .put_record(PutRecordRequest {
            scope_id: carol_foaf,
            entity_id: c_eid1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"island2-c1"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    carol
        .put_record(PutRecordRequest {
            scope_id: carol_foaf,
            entity_id: c_eid2,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"island2-c2-v1"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    carol
        .put_record(PutRecordRequest {
            scope_id: carol_foaf,
            entity_id: c_eid2,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"island2-c2-v2-edited"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();

    let dyn_nodes: Vec<Arc<dyn SpacetimeBackend>> = vec![
        alice.clone(),
        bob.clone(),
        carol.clone(),
        dave.clone(),
    ];
    let node_refs: Vec<&Arc<dyn SpacetimeBackend>> = dyn_nodes.iter().collect();

    // Intra-island convergence succeeds while cross-island stays isolated.
    wait_until_pulsing!(4_000, &node_refs, || async {
        bob.get_record(alice_foaf, a_eid1).await.is_some()
            && bob
                .get_record(alice_foaf, a_eid2)
                .await
                .is_some_and(|r| r.is_tombstone)
            && bob.get_record(grp_scope, grp_eid).await.is_some()
            && dave
                .get_record(carol_foaf, c_eid2)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"island2-c2-v2-edited")
    })
    .await;
    assert!(carol.get_record(alice_foaf, a_eid1).await.is_none());
    assert!(alice.get_record(carol_foaf, c_eid1).await.is_none());

    // Heal partition and verify 100% CRDT + explicit ratchet convergence across all 4 nodes.
    hub.heal_all();
    wait_until_pulsing!(6_000, &node_refs, || async {
        carol.get_record(alice_foaf, a_eid1).await.is_some()
            && dave.get_record(alice_foaf, a_eid1).await.is_some()
            && carol
                .get_record(alice_foaf, a_eid2)
                .await
                .is_some_and(|r| r.is_tombstone)
            && dave
                .get_record(alice_foaf, a_eid2)
                .await
                .is_some_and(|r| r.is_tombstone)
            && carol.get_record(grp_scope, grp_eid).await.is_some()
            && alice.get_record(carol_foaf, c_eid1).await.is_some()
            && bob.get_record(carol_foaf, c_eid1).await.is_some()
            && alice
                .get_record(carol_foaf, c_eid2)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"island2-c2-v2-edited")
            && bob
                .get_record(carol_foaf, c_eid2)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"island2-c2-v2-edited")
    })
    .await;

    let trace_snap = trace_sink.snapshot();
    let cbor = to_cbor_bytes(&trace_snap).expect("export trace cbor");
    let decoded_cbor = FabricTraceSink::import_cbor(&cbor).expect("import trace cbor");
    let jsonl = to_jsonl_bytes(&trace_snap).expect("export trace jsonl");
    let decoded_jsonl = FabricTraceSink::import_jsonl(&jsonl).expect("import trace jsonl");
    assert_eq!(decoded_cbor, trace_snap);
    assert_eq!(decoded_jsonl, trace_snap);
    let report = replay_and_audit_trace(&trace_snap).expect("audit trace");
    assert!(
        report.is_clean(),
        "expected 0 violations after partition heal, got: {:?}",
        report.violations
    );
    assert_eq!(report.observer_count.get(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn churn_node_disconnect_rejoin_offline_catchup_and_quiescent_silence() {
    let hub = InMemoryTransportHub::new();
    let trace_sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
    let dirs = [
        TempVaultDir::new("churn-a"),
        TempVaultDir::new("churn-b"),
        TempVaultDir::new("churn-c"),
        TempVaultDir::new("churn-d"),
    ];
    let handles = [
        FabricHandle::normalize("@churn-a.myc").unwrap(),
        FabricHandle::normalize("@churn-b.myc").unwrap(),
        FabricHandle::normalize("@churn-c.myc").unwrap(),
        FabricHandle::normalize("@churn-d.myc").unwrap(),
    ];

    let alice = spawn_mesh_node_in_hub(&hub, &dirs[0].vault_dir(), &handles[0]).await;
    let bob = spawn_mesh_node_in_hub(&hub, &dirs[1].vault_dir(), &handles[1]).await;
    let carol = spawn_mesh_node_in_hub(&hub, &dirs[2].vault_dir(), &handles[2]).await;
    let dave = spawn_mesh_node_in_hub(&hub, &dirs[3].vault_dir(), &handles[3]).await;
    for n in [&alice, &bob, &carol, &dave] {
        n.attach_trace_sink(Some(Arc::clone(&trace_sink)));
    }

    let (tb, _) = bob.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&tb, PairModeKind::StandingContact)
        .await
        .unwrap();
    let (tc, _) = carol.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&tc, PairModeKind::StandingContact)
        .await
        .unwrap();
    let (td, _) = dave.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&td, PairModeKind::StandingContact)
        .await
        .unwrap();

    let a_rid = alice.local_root_id().await;
    let d_snap = dave.identity_snapshot().await;
    let d_kem = dave.local_kem_pair_opt().await.unwrap();
    wait_until!(4_000, || async {
        alice.has_known_root_kem_or_manifest(d_snap.local_root_id).await
    })
    .await;

    // Take Dave offline (churn disconnect).
    dave.flush_pending_persistence().await;
    hub.unregister_node(*d_snap.local_peer_id.as_bytes());
    drop(dave);

    // While Dave is offline, Alice publishes 12 records, edits 2, tombstones 2.
    let scope = ScopeId::feed(a_rid, FeedRing::new(0x01));
    let mut live_eids = Vec::new();
    let mut tomb_eids = Vec::new();
    for i in 0..12usize {
        let eid = entity_for_label(&format!("churn-rec-{i}"));
        alice
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::AuthorContacts1Hop,
                payload: OpaqueRecordPayload::from_slice(format!("churn-msg-{i}").as_bytes()),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        if i < 2 {
            alice
                .put_record(PutRecordRequest {
                    scope_id: scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: OpaqueRecordPayload::from_slice(
                        format!("churn-msg-{i}-edited").as_bytes(),
                    ),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .unwrap();
            live_eids.push((eid, format!("churn-msg-{i}-edited")));
        } else if i < 4 {
            alice
                .delete_record(
                    scope,
                    eid,
                    ParentFold::zero(),
                    ScopePolicy::AuthorContacts1Hop,
                    Vec::new(),
                )
                .await
                .unwrap();
            tomb_eids.push(eid);
        } else {
            live_eids.push((eid, format!("churn-msg-{i}")));
        }
    }

    // Rejoin Dave from persistent vault and re-pair with Alice.
    let dave_rejoined = open_mesh_node_in_hub_with_keys(
        &hub,
        &dirs[3].vault_dir(),
        &handles[3],
        d_snap.local_peer_id,
        d_snap.local_device_sig_vk,
        d_kem,
    )
    .await;
    dave_rejoined.attach_trace_sink(Some(Arc::clone(&trace_sink)));
    let (ta, _) = alice.mint_pair_ticket().await.unwrap();
    dave_rejoined
        .connect_pair_ticket(&ta, PairModeKind::StandingContact)
        .await
        .unwrap();

    let dyn_nodes: Vec<Arc<dyn SpacetimeBackend>> =
        vec![alice.clone(), bob.clone(), carol.clone(), dave_rejoined.clone()];
    let node_refs: Vec<&Arc<dyn SpacetimeBackend>> = dyn_nodes.iter().collect();

    wait_until_pulsing!(6_000, &node_refs, || async {
        for (eid, expected) in &live_eids {
            let Some(rec) = dave_rejoined.get_record(scope, *eid).await else {
                return false;
            };
            if rec.payload.as_bytes() != expected.as_bytes() {
                return false;
            }
        }
        for &eid in &tomb_eids {
            let Some(rec) = dave_rejoined.get_record(scope, eid).await else {
                return false;
            };
            if !rec.is_tombstone {
                return false;
            }
        }
        true
    })
    .await;

    // Trigger additional reconciliation pulses and confirm quiescent silence (0 violations, clean peel).
    let _ = alice.trigger_reconciliation_pulse().await;
    let _ = dave_rejoined.trigger_reconciliation_pulse().await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    let _ = alice.trigger_reconciliation_pulse().await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    let diff = alice
        .evaluate_algebraic_diff_for_peer(dave_rejoined.local_peer_id())
        .await
        .expect("algebraic diff");
    assert!(diff.0 && diff.1.get() > 0 && diff.2.is_empty() && diff.3.is_empty());

    let events = trace_sink.snapshot();
    let report = replay_and_audit_trace(&events).expect("audit");
    assert!(
        report.is_clean(),
        "churn trace violations: {:?}",
        report.violations
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_order_scope_epoch_commit_buffering_and_multi_epoch_replay() {
    let hub = InMemoryTransportHub::new();
    let trace_sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
    let dir_a = TempVaultDir::new("ooo-a");
    let dir_b = TempVaultDir::new("ooo-b");
    let dir_c = TempVaultDir::new("ooo-c");

    let alice = spawn_mesh_node_in_hub(
        &hub,
        &dir_a.vault_dir(),
        &FabricHandle::normalize("@ooo-alice.myc").unwrap(),
    )
    .await;
    let bob = spawn_mesh_node_in_hub(
        &hub,
        &dir_b.vault_dir(),
        &FabricHandle::normalize("@ooo-bob.myc").unwrap(),
    )
    .await;
    let carol = spawn_mesh_node_in_hub(
        &hub,
        &dir_c.vault_dir(),
        &FabricHandle::normalize("@ooo-carol.myc").unwrap(),
    )
    .await;
    alice.attach_trace_sink(Some(Arc::clone(&trace_sink)));
    bob.attach_trace_sink(Some(Arc::clone(&trace_sink)));
    carol.attach_trace_sink(Some(Arc::clone(&trace_sink)));

    let (tb, _) = bob.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&tb, PairModeKind::StandingContact)
        .await
        .unwrap();
    let (tc, _) = carol.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&tc, PairModeKind::StandingContact)
        .await
        .unwrap();

    let a_rid = alice.local_root_id().await;
    let b_rid = bob.local_root_id().await;
    let c_rid = carol.local_root_id().await;
    wait_until!(4_000, || async {
        alice.has_known_root_kem_or_manifest(b_rid).await
            && alice.has_known_root_kem_or_manifest(c_rid).await
    })
    .await;

    let explicit_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes(*blake3::hash(b"ooo-explicit-scope").as_bytes()),
        ScopeTier::new(1),
    );
    let eid1 = entity_for_label("ooo-epoch1-msg");
    let eid2 = entity_for_label("ooo-epoch2-msg");

    // Hold outbound frames so we can invert arrival order: data capsule BEFORE ScopeEpochCommit!
    hub.set_hold_outbound(true);
    alice
        .ensure_explicit_ratchet_scope(explicit_scope, vec![a_rid, b_rid], Vec::new())
        .await
        .unwrap();
    alice
        .put_record(PutRecordRequest {
            scope_id: explicit_scope,
            entity_id: eid1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"arrived-before-epoch1-commit"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    hub.set_hold_outbound(false);

    // Flush in REVERSE order so Bob receives SpacetimeCapsuleFrame BEFORE ScopeEpochCommit!
    let flushed = hub.flush_held_frames(true);
    assert!(flushed >= 2);
    wait_until!(4_000, || async {
        bob.get_record(explicit_scope, eid1)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"arrived-before-epoch1-commit")
    })
    .await;
    assert!(carol.get_record(explicit_scope, eid1).await.is_none());

    // Now Epoch 2 (adding Carol) also delivered out-of-order!
    hub.set_hold_outbound(true);
    alice
        .ensure_explicit_ratchet_scope(explicit_scope, vec![a_rid, b_rid, c_rid], Vec::new())
        .await
        .unwrap();
    alice
        .put_record(PutRecordRequest {
            scope_id: explicit_scope,
            entity_id: eid2,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"arrived-before-epoch2-commit"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    hub.set_hold_outbound(false);
    let flushed2 = hub.flush_held_frames(true);
    assert!(flushed2 >= 2);

    wait_until!(4_000, || async {
        bob.get_record(explicit_scope, eid2)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"arrived-before-epoch2-commit")
            && carol
                .get_record(explicit_scope, eid2)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"arrived-before-epoch2-commit")
    })
    .await;

    let report = replay_and_audit_trace(&trace_sink.snapshot()).expect("trace audit");
    assert!(report.is_clean(), "ooo violations: {:?}", report.violations);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_corrupt_frame_duplicate_replay_and_unauthorized_writer_rejection() {
    let mut h = DualEngineHarness::new("adv-reject").await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;

    let pair_scope = LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob);
    let eid = entity_for_label("adv-legit-1");
    h.put_record(
        NodeRole::Alice,
        pair_scope,
        eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"authentic-payload",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.assert_full_equivalence("adv_before_attacks").await;

    // 1. Corrupt ciphertext, tampered author_root_id, mismatched sender_device_id, and forged SystemControl
    //    must fail closed on BOTH Mesh and ClientServer!
    let m_cap = h.mesh_nodes[NodeRole::Alice.index()]
        .get_capsule(h.resolve_mesh_scope(pair_scope), eid)
        .await
        .expect("mesh capsule");
    let c_cap = h.cs_nodes[NodeRole::Alice.index()]
        .get_capsule(h.resolve_cs_scope(pair_scope), eid)
        .await
        .expect("cs capsule");

    for (label, mut m_tamper, mut c_tamper) in [
        ("corrupt_ciphertext", m_cap.clone(), c_cap.clone()),
        ("forged_author_root", m_cap.clone(), c_cap.clone()),
        ("mismatched_sender_dev", m_cap.clone(), c_cap.clone()),
        ("forged_sys_ctrl", m_cap.clone(), c_cap.clone()),
    ] {
        match label {
            "corrupt_ciphertext" => {
                if let Some(b) = m_tamper.encrypted_payload.first_mut() {
                    *b ^= 0xFF;
                }
                if let Some(b) = c_tamper.encrypted_payload.first_mut() {
                    *b ^= 0xFF;
                }
            }
            "forged_author_root" => {
                m_tamper.author_root_id[0] ^= 0x55;
                c_tamper.author_root_id[0] ^= 0x55;
            }
            "mismatched_sender_dev" => {
                m_tamper.sender_device_id[0] ^= 0xAA;
                c_tamper.sender_device_id[0] ^= 0xAA;
            }
            _ => {
                m_tamper = m_tamper.with_policy(ScopePolicy::SystemControl);
                c_tamper = c_tamper.with_policy(ScopePolicy::SystemControl);
            }
        }
        let m_out = h.mesh_nodes[NodeRole::Bob.index()]
            .ingest_external_capsule(m_tamper)
            .await;
        let c_out = h.cs_nodes[NodeRole::Bob.index()]
            .ingest_external_capsule(c_tamper)
            .await;
        assert!(
            !matches!(m_out, Ok(Some(_))),
            "mesh failed to reject {label}: {m_out:?}"
        );
        assert!(
            !matches!(c_out, Ok(Some(_))),
            "cs failed to reject {label}: {c_out:?}"
        );
    }

    // 2. Inject a corrupt SyncFrame directly over InMemoryTransportHub -> Bob rejects cleanly.
    let mut bad_wire_cap = m_cap.clone();
    bad_wire_cap.header.entity_id = *entity_for_label("adv-wire-bad").as_bytes();
    bad_wire_cap.auth_envelope_56[0] ^= 0xFF;
    let alice_pid = *h.mesh_nodes[NodeRole::Alice.index()]
        .local_peer_id()
        .as_bytes();
    let bob_pid = *h.mesh_nodes[NodeRole::Bob.index()]
        .local_peer_id()
        .as_bytes();
    assert!(h.mesh_hub.inject_sync_frame(
        alice_pid,
        bob_pid,
        MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(bad_wire_cap)),
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(
                h.resolve_mesh_scope(pair_scope),
                entity_for_label("adv-wire-bad")
            )
            .await
            .is_none()
    );

    // 3. Duplicate replay of already-admitted and tombstoned capsules is idempotent.
    let _ = h.mesh_nodes[NodeRole::Bob.index()]
        .ingest_external_capsule(m_cap.clone())
        .await;
    let _ = h.cs_nodes[NodeRole::Bob.index()]
        .ingest_external_capsule(c_cap.clone())
        .await;
    h.delete_record(
        NodeRole::Alice,
        pair_scope,
        eid,
        ParentFold::zero(),
        ScopePolicy::Pair([0; 32], [0; 32]),
        &[],
    )
    .await;
    h.assert_full_equivalence("adv_after_delete").await;
    let _ = h.mesh_nodes[NodeRole::Bob.index()]
        .ingest_external_capsule(m_cap)
        .await;
    let _ = h.cs_nodes[NodeRole::Bob.index()]
        .ingest_external_capsule(c_cap)
        .await;
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(pair_scope), eid)
            .await
            .is_some_and(|r| r.is_tombstone)
    );

    // 4. Unauthorized writer: Carol (unpaired & unauthorized) cannot write into Alice's SelfOnly
    //    or into an ungranted ExplicitRatchetMembers scope on either engine!
    let unauth_scope = LogicalScope::ExplicitGroup(0xDEAD_BEEF, 1);
    let (m_unauth, c_unauth) = h
        .try_put_record(
            NodeRole::Carol,
            unauth_scope,
            entity_for_label("unauth-explicit"),
            ParentFold::zero(),
            RecordEditKind::Genesis,
            ScopePolicy::ExplicitRatchetMembers,
            b"unauthorized",
            &[],
            CustodyAckTracking::Untracked,
        )
        .await;
    assert!(m_unauth.is_err() && c_unauth.is_err());

    // SystemControl write via put_record is forbidden on both engines.
    let (m_sys, c_sys) = h
        .try_put_record(
            NodeRole::Alice,
            LogicalScope::SelfRoot(NodeRole::Alice),
            entity_for_label("forbidden-sysctrl"),
            ParentFold::zero(),
            RecordEditKind::Genesis,
            ScopePolicy::SystemControl,
            b"sys",
            &[],
            CustodyAckTracking::Untracked,
        )
        .await;
    assert!(m_sys.is_err() && c_sys.is_err());

    h.assert_full_equivalence("adv_final").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_app_isolation_and_custom_admission_hook_parity() {
    struct PrefixTaggedAppHook {
        notes_scope_mesh: ScopeId,
        notes_scope_cs: ScopeId,
        ledger_scope_mesh: ScopeId,
        ledger_scope_cs: ScopeId,
    }

    impl RecordAdmissionHook for PrefixTaggedAppHook {
        fn validate_inbound(
            &self,
            existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            if let Some(cur) = existing {
                if cur.author_root_id != incoming.author_root_id {
                    return RecordAdmissionDecision::Reject;
                }
            }
            if incoming.is_tombstone {
                return RecordAdmissionDecision::Accept;
            }
            let raw = incoming.payload.as_bytes();
            if incoming.scope_id == self.notes_scope_mesh || incoming.scope_id == self.notes_scope_cs {
                if raw.starts_with(b"NOTE:") {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                }
            } else if incoming.scope_id == self.ledger_scope_mesh
                || incoming.scope_id == self.ledger_scope_cs
            {
                if raw.starts_with(b"LDGR:") {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                }
            } else {
                RecordAdmissionDecision::Accept
            }
        }
    }

    let mut h = DualEngineHarness::new("multi-app").await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;

    let notes_scope = LogicalScope::Feed(NodeRole::Alice, 0x20);
    let ledger_scope = LogicalScope::ExplicitGroup(0x3030, 1);
    h.track_scope(notes_scope);
    h.track_scope(ledger_scope);

    let hook = Arc::new(PrefixTaggedAppHook {
        notes_scope_mesh: h.resolve_mesh_scope(notes_scope),
        notes_scope_cs: h.resolve_cs_scope(notes_scope),
        ledger_scope_mesh: h.resolve_mesh_scope(ledger_scope),
        ledger_scope_cs: h.resolve_cs_scope(ledger_scope),
    }) as Arc<dyn RecordAdmissionHook>;

    for r in NodeRole::ALL {
        h.mesh_nodes[r.index()]
            .set_record_admission_hook(Arc::clone(&hook))
            .await;
        h.cs_nodes[r.index()]
            .set_record_admission_hook(Arc::clone(&hook))
            .await;
    }

    h.ensure_explicit_group(
        NodeRole::Alice,
        0x3030,
        1,
        &[NodeRole::Alice, NodeRole::Bob],
        &[],
    )
    .await;

    // Valid records for both apps replicate identically.
    let note_eid = entity_for_label("app1-note-1");
    let ledger_eid = entity_for_label("app2-ledger-1");
    h.put_record(
        NodeRole::Alice,
        notes_scope,
        note_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"NOTE:first-shared-note",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.put_record(
        NodeRole::Alice,
        ledger_scope,
        ledger_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::ExplicitRatchetMembers,
        b"LDGR:tx-001:+100",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;

    // Cross-app mismatched record written by honest Alice is rejected locally on BOTH engines;
    // even if a compromised Alice strips her local hook to emit it, Bob rejects it on BOTH engines!
    let bad_cross_eid = entity_for_label("app1-bad-cross-tag");
    let (m_local_rej, c_local_rej) = h
        .try_put_record(
            NodeRole::Alice,
            notes_scope,
            bad_cross_eid,
            ParentFold::zero(),
            RecordEditKind::Genesis,
            ScopePolicy::AuthorContacts1Hop,
            b"LDGR:wrong-app-in-notes",
            &[],
            CustodyAckTracking::Untracked,
        )
        .await;
    assert!(
        m_local_rej.is_err() && c_local_rej.is_err(),
        "both Mesh and CS Alice must reject mismatched payload locally via AuthorizationGate"
    );

    struct CompromisedAcceptAllHook;
    impl RecordAdmissionHook for CompromisedAcceptAllHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            _incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            RecordAdmissionDecision::Accept
        }
    }
    let bypass_hook = Arc::new(CompromisedAcceptAllHook) as Arc<dyn RecordAdmissionHook>;
    h.mesh_nodes[NodeRole::Alice.index()]
        .set_record_admission_hook(Arc::clone(&bypass_hook))
        .await;
    h.cs_nodes[NodeRole::Alice.index()]
        .set_record_admission_hook(bypass_hook)
        .await;
    h.put_record(
        NodeRole::Alice,
        notes_scope,
        bad_cross_eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::AuthorContacts1Hop,
        b"LDGR:wrong-app-in-notes",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;
    h.mesh_nodes[NodeRole::Alice.index()]
        .set_record_admission_hook(Arc::clone(&hook))
        .await;
    h.cs_nodes[NodeRole::Alice.index()]
        .set_record_admission_hook(Arc::clone(&hook))
        .await;
    h.pulse_all().await;

    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(notes_scope), bad_cross_eid)
            .await
            .is_none(),
        "Bob mesh must reject mismatched app payload via RecordAdmissionHook"
    );
    assert!(
        h.cs_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_cs_scope(notes_scope), bad_cross_eid)
            .await
            .is_none(),
        "Bob cs must reject mismatched app payload via RecordAdmissionHook"
    );

    // Purge Alice's rejected local copy so list_records parity holds cleanly across all 4 nodes.
    h.purge_local_records(NodeRole::Alice, &[(notes_scope, bad_cross_eid)], &[])
        .await;

    // Isolated app-state namespaces remain independent.
    let ns_notes = StateNamespace::try_from_str("app.notes.v1").unwrap();
    let ns_ledger = StateNamespace::try_from_str("app.ledger.v1").unwrap();
    h.save_app_state(NodeRole::Bob, &ns_notes, b"notes-index-v1")
        .await;
    h.save_app_state(NodeRole::Bob, &ns_ledger, b"ledger-head-v1")
        .await;

    h.assert_full_equivalence("multi_app_isolated_parity")
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_cloaked_custody_nullification_and_delivery_ack_parity() {
    let mut h = DualEngineHarness::new("diff-osc-custody").await;

    // Topology: Alice <-> Bob <-> Carol (Alice and Carol are NOT directly paired!)
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Bob, NodeRole::Carol, PairModeKind::StandingContact)
        .await;

    let pair_ac = LogicalScope::Pair(NodeRole::Alice, NodeRole::Carol);
    let eid = entity_for_label("osc-cloaked-custody-ac-1");

    h.put_record(
        NodeRole::Alice,
        pair_ac,
        eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Pair([0; 32], [0; 32]),
        b"cloaked-for-carol-via-blind-bob",
        &[NodeRole::Carol],
        CustodyAckTracking::Tracked,
    )
    .await;

    let mesh_refs = [
        &(h.mesh_nodes[0].clone() as Arc<dyn SpacetimeBackend>),
        &(h.mesh_nodes[1].clone() as Arc<dyn SpacetimeBackend>),
        &(h.mesh_nodes[2].clone() as Arc<dyn SpacetimeBackend>),
    ];
    let mesh_ref_slices: Vec<&Arc<dyn SpacetimeBackend>> = mesh_refs.to_vec();
    wait_until_pulsing!(6_000, &mesh_ref_slices, || async {
        h.mesh_nodes[NodeRole::Carol.index()]
            .get_record(h.resolve_mesh_scope(pair_ac), eid)
            .await
            .is_some()
            && h.mesh_nodes[NodeRole::Alice.index()]
                .is_custody_acked(eid)
                .await
            && h.cs_nodes[NodeRole::Carol.index()]
                .get_record(h.resolve_cs_scope(pair_ac), eid)
                .await
                .is_some()
            && h.cs_nodes[NodeRole::Alice.index()]
                .is_custody_acked(eid)
                .await
    })
    .await;

    // Blind custodian Bob never decrypts Alice <-> Carol's Pair record.
    assert!(
        h.mesh_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_mesh_scope(pair_ac), eid)
            .await
            .is_none()
    );
    assert!(
        h.cs_nodes[NodeRole::Bob.index()]
            .get_record(h.resolve_cs_scope(pair_ac), eid)
            .await
            .is_none()
    );

    h.assert_full_equivalence("osc_custody_delivered_and_acked")
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_multi_device_constellation_backup_and_device_revocation_parity() {
    let h = DualEngineHarness::new("diff-constellation").await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;

    // 1. Alice updates profile and publishes encrypted identity backup.
    h.update_profile(
        NodeRole::Alice,
        LocalProfileMetadata {
            handle: Some(FabricHandle::normalize("@alice-constellation.myc").unwrap()),
            display_name: DisplayName::try_from_str("Alice Sovereign").unwrap(),
            bio: ProfileBio::try_from_str("Multi-device constellation test").unwrap(),
            ..Default::default()
        },
    )
    .await;

    let (m_code, m_scope, m_rev, _) = h.mesh_nodes[NodeRole::Alice.index()]
        .publish_identity_backup(RecoveryRotationPolicy::PreserveExisting)
        .await
        .expect("mesh publish backup");
    let (c_code, c_scope, c_rev, _) = h.cs_nodes[NodeRole::Alice.index()]
        .publish_identity_backup(RecoveryRotationPolicy::PreserveExisting)
        .await
        .expect("cs publish backup");
    assert_eq!(m_rev, c_rev);
    assert_eq!(m_rev.get(), 1);
    assert!(!m_scope.is_zero() && !c_scope.is_zero());

    // 2. Second device (Alice2) recovers Alice's identity on both Mesh and ClientServer!
    let m_dir_a2 = TempVaultDir::new("const-m-a2");
    let alice2_m = spawn_mesh_node_in_hub(
        &h.mesh_hub,
        &m_dir_a2.vault_dir(),
        &FabricHandle::normalize("@temp-a2.myc").unwrap(),
    )
    .await;
    let (m_tb, _) = h.mesh_nodes[NodeRole::Bob.index()]
        .mint_pair_ticket()
        .await
        .unwrap();
    alice2_m
        .connect_pair_ticket(&m_tb, PairModeKind::StandingContact)
        .await
        .unwrap();
    // Ensure Bob holds Alice's cloaked self-recovery capsule, keeping revision consistent across engines.
    let _ = h.mesh_nodes[NodeRole::Alice.index()]
        .trigger_reconciliation_pulse()
        .await;
    let (m_code2, _, m_rev2) = h.mesh_nodes[NodeRole::Alice.index()]
        .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    assert_eq!(m_code.as_str(), m_code2.as_str());
    assert_eq!(m_rev2.get(), 1);

    wait_until_pulsing!(
        4_000,
        &[&(h.mesh_nodes[NodeRole::Alice.index()].clone() as Arc<dyn SpacetimeBackend>)],
        || async {
            !h.mesh_nodes[NodeRole::Bob.index()]
                .custodian_capsules_snapshot()
                .await
                .is_empty()
        }
    )
    .await;
    let (rec_m_rid, rec_m_handle, rec_m_rev) = alice2_m
        .restore_identity_backup(&m_code, Some(DeviceLabel::try_from_str("Phone").unwrap()))
        .await
        .expect("mesh restore_identity_backup");

    let c_dir_a2 = TempVaultDir::new("const-c-a2");
    let alice2_c = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&h.cs_hub),
        &c_dir_a2.vault_dir(),
        &FabricHandle::normalize("@temp-a2.myc").unwrap(),
    )
    .unwrap();
    let (rec_c_rid, rec_c_handle, rec_c_rev) = alice2_c
        .restore_identity_backup(&c_code, Some(DeviceLabel::try_from_str("Phone").unwrap()))
        .await
        .expect("cs restore_identity_backup");

    assert_eq!(rec_m_rid, h.mesh_roots[NodeRole::Alice.index()]);
    assert_eq!(rec_c_rid, h.cs_roots[NodeRole::Alice.index()]);
    assert_eq!(rec_m_handle, rec_c_handle);
    assert_eq!(rec_m_rev.get(), 1);
    assert_eq!(rec_c_rev.get(), 1);

    // 3. Pair Alice2 <-> Alice1 on Mesh so Alice1 receives Alice2's DeviceManifest, then revoke Alice2!
    let (m_ta, _) = h.mesh_nodes[NodeRole::Alice.index()]
        .mint_pair_ticket()
        .await
        .unwrap();
    alice2_m
        .connect_pair_ticket(&m_ta, PairModeKind::StandingContact)
        .await
        .unwrap();
    let m_target = alice2_m.local_peer_id();
    let c_target = alice2_c.local_peer_id();
    wait_until_pulsing!(
        4_000,
        &[
            &(h.mesh_nodes[NodeRole::Alice.index()].clone() as Arc<dyn SpacetimeBackend>),
            &(alice2_m.clone() as Arc<dyn SpacetimeBackend>),
        ],
        || async {
            h.mesh_nodes[NodeRole::Alice.index()]
                .identity_snapshot()
                .await
                .device_manifest
                .is_device_active(m_target.as_bytes())
        }
    )
    .await;

    let m_ep = h.mesh_nodes[NodeRole::Alice.index()]
        .revoke_device(m_target, Vec::new())
        .await
        .expect("mesh revoke_device");
    let c_ep = h.cs_nodes[NodeRole::Alice.index()]
        .revoke_device(c_target, Vec::new())
        .await
        .expect("cs revoke_device");
    assert!(m_ep.get() >= 2 && c_ep.get() >= 2);
    assert_eq!(
        h.mesh_nodes[NodeRole::Alice.index()]
            .is_device_revoked(m_target)
            .await,
        RevocationStatus::Revoked
    );
    assert_eq!(
        h.cs_nodes[NodeRole::Alice.index()]
            .is_device_revoked(c_target)
            .await,
        RevocationStatus::Revoked
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_packet_loss_reordering_and_hub_transport_convergence() {
    let mut h = DualEngineHarness::new("chaos-loss").await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Bob, NodeRole::Carol, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Carol, NodeRole::Dave, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Carol, PairModeKind::StandingContact)
        .await;

    // Inject 25% deterministic packet drop on InMemoryTransportHub while writing 20 records + edits.
    h.mesh_hub.set_drop_every_n(Some(4));

    let scope = LogicalScope::Feed(NodeRole::Alice, 0x02);
    for i in 0..20usize {
        let eid = entity_for_label(&format!("chaos-drop-{i}"));
        h.put_record(
            NodeRole::Alice,
            scope,
            eid,
            ParentFold::zero(),
            RecordEditKind::Genesis,
            ScopePolicy::Contacts2HopFoaf,
            format!("chaos-v1-{i}").as_bytes(),
            &[],
            CustodyAckTracking::Untracked,
        )
        .await;
        if i % 3 == 0 {
            h.put_record(
                NodeRole::Alice,
                scope,
                eid,
                ParentFold::zero(),
                RecordEditKind::Edit,
                ScopePolicy::Contacts2HopFoaf,
                format!("chaos-v2-{i}").as_bytes(),
                &[],
                CustodyAckTracking::Untracked,
            )
            .await;
        }
        if i % 7 == 0 {
            h.delete_record(
                NodeRole::Alice,
                scope,
                eid,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                &[],
            )
            .await;
        }
    }

    let (_, _, dropped_during_loss) = h.mesh_hub.stats();
    assert!(dropped_during_loss > 0, "expected Chaos hub to drop packets");

    // Disable packet drops and verify IBLT rateless reconciliation recovers 100% of dropped frames!
    h.mesh_hub.set_drop_every_n(None);
    h.assert_full_equivalence("after_chaos_packet_loss_recovery")
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn differential_clock_skew_stress_and_hlc_monotonicity() {
    let mut h = DualEngineHarness::new("diff-clock-skew").await;
    h.pair_nodes(NodeRole::Alice, NodeRole::Bob, PairModeKind::StandingContact)
        .await;
    h.pair_nodes(NodeRole::Bob, NodeRole::Carol, PairModeKind::StandingContact)
        .await;

    // Apply skewed physical clocks across both engines: Alice +45s, Bob -30s, Carol +15s.
    for (role, skew) in [
        (NodeRole::Alice, 45_000i64),
        (NodeRole::Bob, -30_000i64),
        (NodeRole::Carol, 15_000i64),
    ] {
        h.mesh_nodes[role.index()]
            .set_simulated_clock_skew_ms(ClockSkewMs::new(skew))
            .await;
        h.cs_nodes[role.index()]
            .set_simulated_clock_skew_ms(ClockSkewMs::new(skew))
            .await;
    }

    let scope = LogicalScope::Feed(NodeRole::Alice, 0x02);
    let eid = entity_for_label("skewed-causal-entity");
    h.put_record(
        NodeRole::Alice,
        scope,
        eid,
        ParentFold::zero(),
        RecordEditKind::Genesis,
        ScopePolicy::Contacts2HopFoaf,
        b"skew-v1",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;

    // Subsequent edits from Alice (even after reducing Alice's skew) must remain monotonically ahead.
    h.mesh_nodes[NodeRole::Alice.index()]
        .set_simulated_clock_skew_ms(ClockSkewMs::new(-10_000))
        .await;
    h.cs_nodes[NodeRole::Alice.index()]
        .set_simulated_clock_skew_ms(ClockSkewMs::new(-10_000))
        .await;

    h.put_record(
        NodeRole::Alice,
        scope,
        eid,
        ParentFold::zero(),
        RecordEditKind::Edit,
        ScopePolicy::Contacts2HopFoaf,
        b"skew-v2-monotonic",
        &[],
        CustodyAckTracking::Untracked,
    )
    .await;

    // Interleaved pair messages between Alice (+45s/-10s) and Bob (-30s).
    let dm_scope = LogicalScope::Pair(NodeRole::Alice, NodeRole::Bob);
    for round in 0..8usize {
        let sender = if round % 2 == 0 {
            NodeRole::Alice
        } else {
            NodeRole::Bob
        };
        let dm_eid = entity_for_label(&format!("skew-dm-{round}"));
        h.put_record(
            sender,
            dm_scope,
            dm_eid,
            ParentFold::zero(),
            RecordEditKind::Genesis,
            ScopePolicy::Pair([0; 32], [0; 32]),
            format!("dm-round-{round}").as_bytes(),
            &[],
            CustodyAckTracking::Untracked,
        )
        .await;
    }

    h.assert_full_equivalence("clock_skew_stress_final").await;
}

#[test]
fn trace_replayer_detects_injected_violations_and_roundtrips_clean_traces() {
    let root = RootId::from_raw_bytes([0x11; 32]);
    let dev = DeviceId::from_raw_bytes([0x22; 32]);
    let peer_dev = DeviceId::from_raw_bytes([0x33; 32]);
    let scope = ScopeId::from_raw_bytes([0x44; 32]);
    let eid = EntityId::from_raw_bytes([0x55; 32]);
    let drop_tag = DropTag::from_raw_bytes([0x66; 32]);

    let mk_ev = |seq: u64, ms: u64, kind: FabricTraceKind| FabricTraceEvent {
        seq: TraceSeq::new(seq),
        at: HlcInstant::new(HlcPhysicalMs::new(ms), HlcLogical::ZERO),
        observer_root: root,
        observer_device: dev,
        kind,
    };

    // 1. Clean trace roundtrips through CBOR & JSONL with 0 violations.
    let clean = vec![
        mk_ev(
            1,
            1000,
            FabricTraceKind::PeerLinkUp {
                peer_device: peer_dev,
                peer_root: root,
                medium: TraceMediumKind::DirectIp,
                mode: PairModeKind::StandingContact,
            },
        ),
        mk_ev(
            2,
            1001,
            FabricTraceKind::CustodyStored {
                drop_tag,
                entity: eid,
                quota: SprayQuota::new_clamped(4),
                payload_bytes: ByteCount::new(512),
                burden_ewma: BurdenEwmaBps::new(512),
            },
        ),
        mk_ev(
            3,
            1002,
            FabricTraceKind::CustodyNullified {
                drop_tag,
                entity: eid,
                delivery_rtt: RetentionSecs::new(2),
            },
        ),
        mk_ev(
            4,
            1003,
            FabricTraceKind::IbltPeelResolved {
                peer_device: peer_dev,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        ),
    ];
    let cbor = to_cbor_bytes(&clean).expect("to_cbor_bytes");
    assert_eq!(from_cbor_bytes(&cbor).unwrap(), clean);
    let jsonl = to_jsonl_bytes(&clean).expect("to_jsonl_bytes");
    assert_eq!(from_jsonl_bytes(&jsonl).unwrap(), clean);
    let clean_report = replay_and_audit_trace(&clean).expect("audit clean");
    assert!(clean_report.is_clean());
    assert_eq!(clean_report.total_custody_stored.get(), 1);
    assert_eq!(clean_report.total_custody_nullified.get(), 1);
    assert_eq!(clean_report.active_custody_entries.get(), 0);

    // 2. NonMonotonicSeq violation.
    let bad_seq = vec![
        mk_ev(5, 1000, FabricTraceKind::PeerLinkDown { peer_device: peer_dev }),
        mk_ev(5, 1001, FabricTraceKind::PeerLinkDown { peer_device: peer_dev }),
    ];
    let rep_seq = TraceReplayer::audit(&bad_seq);
    assert!(matches!(
        rep_seq.violations.as_slice(),
        [TraceAuditViolation::NonMonotonicSeq { .. }]
    ));

    // 3. HlcRegression violation.
    let bad_hlc = vec![
        mk_ev(1, 2000, FabricTraceKind::PeerLinkDown { peer_device: peer_dev }),
        mk_ev(2, 1999, FabricTraceKind::PeerLinkDown { peer_device: peer_dev }),
    ];
    let rep_hlc = TraceReplayer::audit(&bad_hlc);
    assert!(matches!(
        rep_hlc.violations.as_slice(),
        [TraceAuditViolation::HlcRegression { .. }]
    ));

    // 4. PostNullifierReadmission violation.
    let bad_null = vec![
        mk_ev(
            1,
            1000,
            FabricTraceKind::CustodyNullified {
                drop_tag,
                entity: eid,
                delivery_rtt: RetentionSecs::new(1),
            },
        ),
        mk_ev(
            2,
            1001,
            FabricTraceKind::RecordAdmitted {
                scope,
                entity: eid,
                author: root,
                from_cloaked_custody: true,
                wire_bytes: ByteCount::new(512),
            },
        ),
    ];
    let rep_null = TraceReplayer::audit(&bad_null);
    assert!(matches!(
        rep_null.violations.as_slice(),
        [TraceAuditViolation::PostNullifierReadmission { .. }]
    ));

    // 5. QuiescentDemandBurst violation.
    let bad_quiescent = vec![
        mk_ev(
            1,
            1000,
            FabricTraceKind::IbltPeelResolved {
                peer_device: peer_dev,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        ),
        mk_ev(
            2,
            1001,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: peer_dev,
                cell_count: SymbolCount::new(64),
                wire_bytes: ByteCount::new(2816),
            },
        ),
    ];
    let rep_q = TraceReplayer::audit(&bad_quiescent);
    assert!(matches!(
        rep_q.violations.as_slice(),
        [TraceAuditViolation::QuiescentDemandBurst { .. }]
    ));
}

// ============================================================================
// Proximity Policy, Local Board Kernel, Multi-Item Bao & AirShare Parity
// ============================================================================

#[test]
fn local_board_materialization_and_policy_tag_exhaustive_truth_table() {
    use mycelium_ui::verified_kernels::{
        SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY, SCOPE_POLICY_PROXIMITY_ISLAND,
        authorize_local_board_materialization_kernel,
    };

    let policies = [
        (ScopePolicy::SelfOnly, 0u8, false),
        (ScopePolicy::Pair([1; 32], [2; 32]), 1u8, false),
        (ScopePolicy::CloseContacts, 2u8, false),
        (ScopePolicy::AuthorContacts1Hop, 3u8, false),
        (ScopePolicy::Contacts2HopFoaf, 4u8, false),
        (ScopePolicy::ContactsOrSoftBridge, 5u8, false),
        (ScopePolicy::ExplicitRatchetMembers, 6u8, false),
        (ScopePolicy::ExplicitRoots(vec![[3; 32]]), 7u8, false),
        (ScopePolicy::SystemControl, 8u8, false),
        (ScopePolicy::BlindCustody, 9u8, false),
        (ScopePolicy::ProximityIsland, SCOPE_POLICY_PROXIMITY_ISLAND, true),
        (
            ScopePolicy::ProximityBlindCustody,
            SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY,
            true,
        ),
    ];

    for (policy, expected_tag, is_prox) in &policies {
        assert_eq!(policy_kind_code(policy), *expected_tag);
        assert_eq!(policy.tag(), *expected_tag);
        assert_eq!(policy.is_proximity_only(), *is_prox);

        for opted_in in [false, true] {
            for slashed_or_blocked in [false, true] {
                let (materialize, blind_relay) = authorize_local_board_materialization_kernel(
                    opted_in,
                    *expected_tag,
                    slashed_or_blocked,
                );
                if slashed_or_blocked {
                    assert!(!materialize && !blind_relay);
                } else if *is_prox {
                    let expect_mat = opted_in && *expected_tag == SCOPE_POLICY_PROXIMITY_ISLAND;
                    assert_eq!(materialize, expect_mat);
                    assert!(
                        blind_relay,
                        "non-slashed proximity capsules MUST remain relayable for always-on civic relay"
                    );
                } else {
                    assert!(materialize && blind_relay);
                }
            }
        }
    }
}

#[test]
fn bao_transfer_engine_multi_item_interleaved_drop_and_exact_resumption() {
    use mycelium_ui::fabric::transfer::{
        BaoOfferDescriptor, BaoTransferEngine, MYCBAO11_CHUNK_GROUP_BYTES, TransferId,
    };

    let tx = BaoTransferEngine::new();
    let rx = BaoTransferEngine::new();
    let tid = TransferId::generate().expect("transfer id");

    // Prepare 3 heterogeneous items in a single AirShare/Bao drop bundle:
    //   Item 0: 42 KiB encrypted WebP photo (3 chunks)
    //   Item 1: 19 KiB encrypted Markdown note (2 chunks)
    //   Item 2: 68 KiB raw verified binary (5 chunks)
    let specs: &[(&str, &str, usize, bool)] = &[
        ("photo.webp", "image/webp", MYCBAO11_CHUNK_GROUP_BYTES * 2 + 9_500, true),
        ("notes.md", "text/markdown", MYCBAO11_CHUNK_GROUP_BYTES + 2_700, true),
        ("update.bin", "application/octet-stream", MYCBAO11_CHUNK_GROUP_BYTES * 4 + 2_464, false),
    ];

    let mut plaintexts = Vec::new();
    let mut offer_items = Vec::new();
    let mut all_slices = Vec::new();

    for (idx, &(title, mime, len, enc)) in specs.iter().enumerate() {
        let mut data = vec![0u8; len];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(53 + idx * 11) ^ (i >> 4)).wrapping_add(idx * 29)) as u8;
        }
        let cid = *blake3::hash(&data).as_bytes();
        let k_media = if enc {
            *blake3::hash(format!("multi-item-k-{idx}").as_bytes()).as_bytes()
        } else {
            [0u8; 32]
        };
        let (item, slices) = tx
            .slice_blob_to_chunks_with_meta(tid, cid, &data, k_media, mime, title)
            .expect("slice item");
        plaintexts.push((cid, data));
        offer_items.push(item);
        all_slices.push(slices);
    }

    rx.begin_inbound_transfer(BaoOfferDescriptor {
        transfer_id: tid,
        items: offer_items,
    })
    .expect("begin multi-item inbound transfer");

    // Simulate chaotic interleaved packet loss across all 3 items: drop chunk 1 of every item
    // plus chunk 3 of item 2, and inject corrupted substitutes for dropped chunks first!
    for (item_idx, slices) in all_slices.iter().enumerate() {
        for (chunk_idx, slice) in slices.iter().enumerate() {
            let dropped = chunk_idx == 1 || (item_idx == 2 && chunk_idx == 3);
            if dropped {
                let mut corrupted = slice.clone();
                let mid = corrupted.ciphertext_chunk.len() / 2;
                corrupted.ciphertext_chunk[mid] ^= 0x3C;
                assert!(
                    rx.ingest_verified_chunk(&corrupted).is_err(),
                    "corrupted item={item_idx} chunk={chunk_idx} must be rejected"
                );
            } else {
                let prog = rx.ingest_verified_chunk(slice).expect("valid interleaved chunk");
                assert!(!prog.completed);
            }
        }
    }

    assert_eq!(rx.missing_chunk_indices(tid, plaintexts[0].0), vec![1]);
    assert_eq!(rx.missing_chunk_indices(tid, plaintexts[1].0), vec![1]);
    assert_eq!(rx.missing_chunk_indices(tid, plaintexts[2].0), vec![1, 3]);

    // Resume ONLY the exact missing chunks requested by `build_range_request`, then finalize!
    for (item_idx, (cid, expected)) in plaintexts.iter().enumerate() {
        assert!(rx.finalize_verified_item(tid, *cid).is_err());
        let req = rx.build_range_request(tid, *cid);
        assert!(!req.missing_chunks.is_empty());
        for missing_idx in req.missing_chunks {
            let _ = rx
                .ingest_verified_chunk(&all_slices[item_idx][missing_idx as usize])
                .expect("ingest resumed chunk");
        }
        assert!(rx.missing_chunk_indices(tid, *cid).is_empty());
        let recovered = rx
            .finalize_verified_item(tid, *cid)
            .expect("finalize multi-item blob");
        assert_eq!(&recovered, expected, "multi-item blob {item_idx} byte-exact match");
    }
}

#[test]
fn airshare_concurrent_windows_pruning_and_cross_session_isolation() {
    use mycelium_ui::fabric::transfer::{
        AirShareBearerHint, AirShareSessionManager, AirShareWindowTtlSecs, BaoOfferItem,
    };

    let mut rx = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(120));
    let mut tx_a = AirShareSessionManager::new();
    let mut tx_b = AirShareSessionManager::new();

    let t0 = 1_770_000_000u64;
    let adv_1 = rx.open_receive_window_with_bearers(
        t0,
        vec![AirShareBearerHint::LanUdp {
            addr: "192.168.1.50:42819".into(),
        }],
    );
    let adv_2 = rx.open_receive_window_with_bearers(
        t0 + 60,
        vec![AirShareBearerHint::WifiAwareNan {
            service_id: [0x99; 6],
        }],
    );
    assert_ne!(adv_1.session_id, adv_2.session_id);
    assert_ne!(adv_1.ephemeral_kem_ek, adv_2.ephemeral_kem_ek);

    let item = BaoOfferItem {
        cid: [0x77; 32],
        bao_root: [0x78; 32],
        k_media: [0x79; 32],
        mime: "image/webp".into(),
        byte_len: 16_384,
        title_hint: "snap.webp".into(),
    };

    let env_1 = tx_a
        .create_offer(&adv_1, vec![item.clone()], Vec::new(), t0 + 10)
        .expect("offer 1");
    let env_2 = tx_b
        .create_offer(&adv_2, vec![item.clone()], Vec::new(), t0 + 70)
        .expect("offer 2");

    // Cross-session substitution attack (env_1 sealed to adv_1, re-labeled with adv_2.session_id) MUST fail!
    let mut cross_session = env_1.clone();
    cross_session.session_id = adv_2.session_id;
    assert!(
        rx.receive_offer(&cross_session, t0 + 75).is_err(),
        "cross-session KEM/AAD substitution must fail decapsulation/AEAD"
    );

    // At t0 + 125, window 1 is expired (120 s TTL) while window 2 is still live (until t0 + 180)!
    assert!(
        rx.receive_offer(&env_1, t0 + 125).is_err(),
        "expired window 1 must be pruned and rejected"
    );
    let pending_2 = rx
        .receive_offer(&env_2, t0 + 125)
        .expect("live window 2 must still accept valid offer");
    assert_eq!(pending_2.sas_code, adv_2.sas_code);

    // Accept window 2's offer; tx_a cannot open tx_b's accept envelope!
    let acc_2 = rx
        .accept_offer(pending_2.transfer_id, None)
        .expect("accept window 2");
    assert!(tx_a.open_accept_envelope(&acc_2).is_err());
    let opened_2 = tx_b
        .open_accept_envelope(&acc_2)
        .expect("tx_b opens its own accept envelope");
    assert!(opened_2.accepted);
}

#[test]
fn relational_wire_magic_and_proximity_scope_policy_roundtrip() {
    use mycelium_data::relational::{
        AttrTag, EDGE_GROUP, EDGE_LOCAL_WINDOW, REL_WIRE_MAGIC, RelEdgeRef, RelWireFact,
    };
    use mycelium_data::{ScopePolicy, SpacetimeCapsule};

    assert_eq!(REL_WIRE_MAGIC, b"MYR5");
    let group_id = [0xAA; 32];
    let local_win = [0xBB; 32];
    let fact = RelWireFact::new_cbor(
        AttrTag(0x0001),
        [0x11; 32],
        42,
        vec![
            RelEdgeRef {
                kind: EDGE_GROUP,
                target: group_id,
            },
            RelEdgeRef {
                kind: EDGE_LOCAL_WINDOW,
                target: local_win,
            },
        ],
        &("text/plain".to_string(), b"myr5-payload".to_vec()),
    )
    .expect("construct MYR5 RelWireFact");
    let wire = fact.encode_wire().expect("encode MYR5 wire");
    assert!(wire.starts_with(b"MYR5"));
    let decoded = RelWireFact::decode_wire(&wire).expect("decode MYR5 wire");
    assert_eq!(decoded, fact);
    assert_eq!(decoded.edges.len(), 2);
    assert_eq!(decoded.edges[0].kind, EDGE_GROUP);
    assert_eq!(decoded.edges[0].target, group_id);
    assert_eq!(decoded.edges[1].kind, EDGE_LOCAL_WINDOW);
    assert_eq!(decoded.edges[1].target, local_win);

    // Legacy MYR4 and MYR3 wire headers must fail closed immediately.
    for legacy_magic in [b"MYR4", b"MYR3", b"MYR2", b"MYR1"] {
        let mut legacy = wire.clone();
        legacy[..4].copy_from_slice(legacy_magic);
        assert!(
            RelWireFact::decode_wire(&legacy).is_err(),
            "legacy {:?} wire header must be rejected",
            String::from_utf8_lossy(legacy_magic)
        );
    }

    // CBOR roundtrip of ProximityIsland and ProximityBlindCustody capsules preserves policy tag.
    for policy in [ScopePolicy::ProximityIsland, ScopePolicy::ProximityBlindCustody] {
        let mut cap = SpacetimeCapsule::new_live(
            [0x31; 32],
            [0x32; 32],
            [0x33; 16],
            1_770_000_000_123,
            9,
            false,
            [0x34; 32],
            [0x35; 32],
            [0x36; 32],
            wire.clone(),
            [0x37; 56],
        );
        cap.policy = policy.clone();
        let mut cbor = Vec::new();
        ciborium::into_writer(&cap, &mut cbor).expect("encode capsule");
        let rt: SpacetimeCapsule = ciborium::from_reader(cbor.as_slice()).expect("decode capsule");
        assert_eq!(rt.policy, policy);
        assert!(rt.policy.is_proximity_only());
    }
}

#[test]
fn scope_policy_peer_authorization_and_proximity_isolation_matrix() {
    let local = [0x01; 32];
    let author = [0x02; 32];
    let peer_friend = [0x03; 32];
    let peer_stranger = [0x04; 32];

    // ProximityIsland and ProximityBlindCustody admit non-blocked peers over proximity bearers
    // regardless of standing contact status, while unconditionally rejecting blocked/revoked peers!
    for policy in [ScopePolicy::ProximityIsland, ScopePolicy::ProximityBlindCustody] {
        // Blocked/revoked peer is always denied.
        assert!(!policy.authorize_for_peer(
            &peer_stranger,
            &local,
            &author,
            true,
            true,
            true,
            true,
            true,
            true,
            true,
        ));
        assert!(!policy.authorize_for_peer(
            &peer_friend,
            &local,
            &author,
            true,
            false,
            false,
            false,
            false,
            false,
            false,
        ));
        // Non-blocked stranger over proximity link is authorized for Local civic relay / island!
        assert!(policy.authorize_for_peer(
            &peer_stranger,
            &local,
            &author,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
        ));
        // Non-blocked standing friend over proximity link is also authorized.
        assert!(policy.authorize_for_peer(
            &peer_friend,
            &local,
            &author,
            false,
            true,
            true,
            true,
            true,
            true,
            true,
        ));
    }

    // Meanwhile, ExplicitRatchetMembers strictly requires `peer_is_explicit_ratchet_member` (arg 10).
    assert!(!ScopePolicy::ExplicitRatchetMembers.authorize_for_peer(
        &peer_stranger,
        &local,
        &author,
        false,
        true,
        true,
        true,
        true,
        true,
        false,
    ));
    assert!(ScopePolicy::ExplicitRatchetMembers.authorize_for_peer(
        &peer_friend,
        &local,
        &author,
        false,
        false,
        false,
        false,
        false,
        false,
        true,
    ));
    assert!(!ScopePolicy::ExplicitRatchetMembers.authorize_for_peer(
        &peer_friend,
        &local,
        &author,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
    ));
}

#[test]
fn group_induction_and_v103_verified_kernel_exhaustive_bounds_matrix() {
    use mycelium_data::{
        GROUP_INDUCTION_STATUS_ACCEPTED, GROUP_INDUCTION_STATUS_PENDING,
        GROUP_INDUCTION_STATUS_REJECTED, GroupInductionTransitionCheck,
        authorize_group_induction_transition,
    };
    use mycelium_ui::verified_kernels::{
        authorize_event_venue_checkin, authorize_gathering_invite_mutation,
        classify_inbound_pair_lease_mode,
    };

    // 1. Exhaustive 2,048-state matrix for `authorize_group_induction_transition`:
    //    zero grace period, candidate-only transition, absorbing rejection/acceptance.
    for has_existing in [false, true] {
        for current_status in [
            GROUP_INDUCTION_STATUS_PENDING,
            GROUP_INDUCTION_STATUS_ACCEPTED,
            GROUP_INDUCTION_STATUS_REJECTED,
            3u8,
        ] {
            for next_status in [
                GROUP_INDUCTION_STATUS_PENDING,
                GROUP_INDUCTION_STATUS_ACCEPTED,
                GROUP_INDUCTION_STATUS_REJECTED,
                3u8,
            ] {
                for mask in 0u8..64 {
                    let check = GroupInductionTransitionCheck {
                        has_existing,
                        current_status,
                        next_status,
                        actor_is_inductor: (mask & 1) != 0,
                        actor_is_candidate: (mask & 2) != 0,
                        inductor_authorized: (mask & 4) != 0,
                        candidate_is_standing_friend: (mask & 8) != 0,
                        candidate_not_blocked_or_revoked: (mask & 16) != 0,
                        candidate_already_active_member: (mask & 32) != 0,
                    };
                    let (allowed, admit_now) = authorize_group_induction_transition(&check);
                    assert_eq!((allowed, admit_now), check.evaluate());

                    let expected_allowed = if !has_existing {
                        next_status == GROUP_INDUCTION_STATUS_PENDING
                            && check.actor_is_inductor
                            && check.inductor_authorized
                            && check.candidate_is_standing_friend
                            && check.candidate_not_blocked_or_revoked
                            && !check.candidate_already_active_member
                    } else {
                        current_status == GROUP_INDUCTION_STATUS_PENDING
                            && check.actor_is_candidate
                            && check.candidate_not_blocked_or_revoked
                            && (next_status == GROUP_INDUCTION_STATUS_ACCEPTED
                                || next_status == GROUP_INDUCTION_STATUS_REJECTED)
                    };
                    let expected_admit =
                        expected_allowed && has_existing && next_status == GROUP_INDUCTION_STATUS_ACCEPTED;
                    assert_eq!(
                        (allowed, admit_now),
                        (expected_allowed, expected_admit),
                        "mismatch for {check:?}"
                    );
                    if !has_existing {
                        assert!(!admit_now, "zero grace period: genesis induction can never admit immediately");
                    }
                    if has_existing && current_status == GROUP_INDUCTION_STATUS_REJECTED {
                        assert!(!allowed && !admit_now, "rejection must be strictly absorbing");
                    }
                    if has_existing && !check.actor_is_candidate {
                        assert!(!allowed && !admit_now, "only candidate may transition an existing induction");
                    }
                }
            }
        }
    }

    // 2. Exhaustive 16-state matrix for `classify_inbound_pair_lease_mode`.
    for mask in 0u8..16 {
        let already_standing = (mask & 1) != 0;
        let quarantine = (mask & 2) != 0;
        let matched_psk = (mask & 4) != 0;
        let req_soft = (mask & 8) != 0;
        let got = classify_inbound_pair_lease_mode(already_standing, quarantine, matched_psk, req_soft);
        let expected = !already_standing && ((quarantine && matched_psk) || req_soft);
        assert_eq!(got, expected);
        if already_standing {
            assert!(!got, "standing endpoints must never be downgraded to quarantined soft bridge");
        }
        if !already_standing && quarantine && matched_psk {
            assert!(got, "shareable invite PSK dials must be quarantined when enabled");
        }
    }

    // 3. Exhaustive 16-state matrix for `authorize_gathering_invite_mutation`.
    for mask in 0u8..16 {
        let is_group_event = (mask & 1) != 0;
        let is_host = (mask & 2) != 0;
        let is_delegated = (mask & 4) != 0;
        let modifies_delegation = (mask & 8) != 0;
        let got = authorize_gathering_invite_mutation(
            is_group_event,
            is_host,
            is_delegated,
            modifies_delegation,
        );
        let expected = !is_group_event && (is_host || (is_delegated && !modifies_delegation));
        assert_eq!(got, expected);
        if is_group_event {
            assert!(!got, "Group Events strictly forbid invite list or permission mutation");
        }
        if modifies_delegation && !is_host {
            assert!(!got, "only host may modify delegation permissions on standalone events");
        }
    }

    // 4. Exhaustive 32-state matrix for `authorize_event_venue_checkin`.
    for mask in 0u8..32 {
        let enabled = (mask & 1) != 0;
        let has_vk = (mask & 2) != 0;
        let is_host = (mask & 4) != 0;
        let is_invited = (mask & 8) != 0;
        let sig_valid = (mask & 16) != 0;
        let got = authorize_event_venue_checkin(enabled, has_vk, is_host, is_invited, sig_valid);
        let expected = enabled && has_vk && !is_host && is_invited && sig_valid;
        assert_eq!(got, expected);
        if is_host {
            assert!(!got, "host can never check in as a guest");
        }
        if !is_invited || !sig_valid || !enabled || !has_vk {
            assert!(!got);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_engine_local_board_default_opt_in_and_proximity_scope_parity() {
    // Both MeshSpacetimeBackend and ClientServerSpacetimeBackend start OPTED IN to Local,
    // honor LocalBoardOptIn transitions identically, and preserve proximity policy metadata!
    let dir_mesh = TempVaultDir::new("dual-local-mesh");
    let dir_cs = TempVaultDir::new("dual-local-cs");
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("ep");
    let handle_m = FabricHandle::normalize("@dual_local_mesh.myc").expect("handle m");
    let handle_c = FabricHandle::normalize("@dual_local_cs.myc").expect("handle c");

    let mesh = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(dir_mesh.path.clone()),
        &ep,
        &handle_m,
    )
    .await
    .expect("boot mesh");
    let hub = Arc::new(SpacetimeHubServer::new());
    let cs = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&hub),
        &VaultDirPath::new(dir_cs.path.clone()),
        &handle_c,
    )
    .expect("boot cs");

    // Both Mesh and ClientServer default to OPTED_IN, accept ProximityIsland writes when OPTED_IN,
    // and reject ProximityIsland writes when toggled to OPTED_OUT!
    let backends: [Arc<dyn SpacetimeBackend>; 2] = [mesh.clone(), cs.clone()];
    for (idx, b) in backends.iter().enumerate() {
        assert!(
            b.local_board_opted_in().await.is_opted_in(),
            "backend {idx} must default to OPTED_IN"
        );
        let scope = ScopeId::from_raw_bytes([0xC0 + idx as u8; 32]);
        let eid = EntityId::from_raw_bytes([0xD0 + idx as u8; 32]);
        let rec = b
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ProximityIsland,
                payload: OpaqueRecordPayload::from_vec(b"MYR5-parity-check".to_vec()),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .expect("put_record ProximityIsland while default OPTED_IN");
        assert_eq!(rec.policy, ScopePolicy::ProximityIsland);
        let loaded = b.get_record(scope, eid).await.expect("get_record");
        assert_eq!(loaded.policy, ScopePolicy::ProximityIsland);
        assert_eq!(loaded.payload.as_bytes(), b"MYR5-parity-check");

        b.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
        assert!(
            !b.local_board_opted_in().await.is_opted_in(),
            "backend {idx} must transition cleanly to OPTED_OUT"
        );
        assert!(
            b.get_record(scope, eid).await.is_none(),
            "backend {idx} must purge materialized ProximityIsland records upon OPTED_OUT"
        );
        let opt_out_scope = ScopeId::from_raw_bytes([0xC5 + idx as u8; 32]);
        let opt_out_eid = EntityId::from_raw_bytes([0xD5 + idx as u8; 32]);
        assert!(
            b.put_record(PutRecordRequest {
                scope_id: opt_out_scope,
                entity_id: opt_out_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ProximityIsland,
                payload: OpaqueRecordPayload::from_vec(b"MYR5-must-fail-opted-out".to_vec()),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .is_err(),
            "backend {idx} must reject ProximityIsland writes while opted out"
        );

        b.set_local_board_opted_in(LocalBoardOptIn::OPTED_IN).await;
        assert!(b.local_board_opted_in().await.is_opted_in());
    }
}

#[test]
fn bao_transfer_engine_raw_and_encrypted_edge_cases_and_progress_accounting() {
    use mycelium_ui::fabric::transfer::{
        BaoOfferDescriptor, BaoTransferEngine, MAX_BAO_TRANSFER_BLOB_BYTES,
        MYCBAO11_CHUNK_GROUP_BYTES, TransferId,
    };

    let engine = BaoTransferEngine::new();
    let tid = TransferId::generate().expect("tid");
    assert_eq!(tid.to_hex().len(), 32);

    // Zero-byte raw blob is rejected; zero-byte encrypted blob is valid (16B Poly1305 tag).
    assert!(
        engine
            .slice_blob_to_chunks(tid, [0x01; 32], &[], [0u8; 32])
            .is_err(),
        "0-byte raw Bao blob must fail bounds check"
    );
    let (empty_enc_item, empty_enc_slices) = engine
        .slice_blob_to_chunks(tid, [0x02; 32], &[], [0x55; 32])
        .expect("0-byte encrypted Bao blob succeeds");
    assert_eq!(empty_enc_item.byte_len, 0);
    assert_eq!(empty_enc_slices.len(), 1);

    let rx = BaoTransferEngine::new();
    rx.begin_inbound_transfer(BaoOfferDescriptor {
        transfer_id: tid,
        items: vec![empty_enc_item],
    })
    .expect("begin empty enc transfer");
    let prog = rx
        .ingest_verified_chunk(&empty_enc_slices[0])
        .expect("ingest empty enc chunk");
    assert!(prog.completed);
    assert_eq!(prog.received_chunks, 1);
    assert_eq!(prog.total_chunks, 1);
    let pt = rx
        .finalize_verified_item(tid, [0x02; 32])
        .expect("finalize empty enc");
    assert!(pt.is_empty());

    // Exact multi-chunk progress accounting across 3 chunks (`40_000 B`).
    let tid2 = TransferId::generate().expect("tid2");
    let cid2 = [0x03; 32];
    let data2: Vec<u8> = (0..(MYCBAO11_CHUNK_GROUP_BYTES * 2 + 7_232))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let (item2, slices2) = engine
        .slice_blob_to_chunks(tid2, cid2, &data2, [0x77; 32])
        .expect("slice 3-chunk blob");
    assert_eq!(slices2.len(), 3);
    assert!(item2.byte_len < MAX_BAO_TRANSFER_BLOB_BYTES);

    rx.begin_inbound_transfer(BaoOfferDescriptor {
        transfer_id: tid2,
        items: vec![item2],
    })
    .expect("begin 3-chunk transfer");

    let p0 = rx.ingest_verified_chunk(&slices2[2]).expect("chunk 2");
    assert_eq!(p0.received_chunks, 1);
    assert!(!p0.completed);
    assert_eq!(rx.missing_chunk_indices(tid2, cid2), vec![0, 1]);

    let p1 = rx.ingest_verified_chunk(&slices2[0]).expect("chunk 0");
    assert_eq!(p1.received_chunks, 2);
    assert!(!p1.completed);
    assert_eq!(rx.missing_chunk_indices(tid2, cid2), vec![1]);

    let p2 = rx.ingest_verified_chunk(&slices2[1]).expect("chunk 1");
    assert_eq!(p2.received_chunks, 3);
    assert!(p2.completed);
    assert!(rx.missing_chunk_indices(tid2, cid2).is_empty());
    assert_eq!(
        rx.finalize_verified_item(tid2, cid2).expect("finalize 3-chunk"),
        data2
    );
}

#[test]
fn airshare_sas_code_determinism_and_entropy_uniqueness() {
    use mycelium_ui::fabric::transfer::AirShareSasCode;

    let mut distinct_codes = BTreeSet::new();
    for seed in 0u8..64 {
        let ek = blake3::hash(&[0xA5, seed]).as_bytes().repeat(49); // 1568 B ML-KEM-1024 EK size
        let c1 = AirShareSasCode::from_ephemeral_kem_ek(&ek);
        let c2 = AirShareSasCode::from_ephemeral_kem_ek(&ek);
        assert_eq!(c1, c2, "SAS derivation must be deterministic");
        let parts: Vec<&str> = c1.as_str().split_whitespace().collect();
        assert_eq!(parts.len(), 4, "SAS format must be `<Botanical> <Creature> · <NNNN>`");
        assert_eq!(parts[2], "·");
        assert_eq!(parts[3].len(), 4);
        assert!(
            parts[3].parse::<u32>().is_ok(),
            "fourth SAS token must be 4-digit numeric suffix, got {:?}",
            parts[3]
        );
        distinct_codes.insert(c1.as_str().to_string());
    }
    assert!(
        distinct_codes.len() >= 60,
        "64 distinct ML-KEM-1024 keys should produce nearly 64 distinct SAS codes, got {}",
        distinct_codes.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_pq_scope_commit_rejects_public_root_id_symmetric_unwrap_on_both_engines() {
    use mycelium_caps::{LocalScopeUnwrapKey, ScopeRatchetManager, SignedScopeEpochCommit};

    async fn verify_pq_commit_unwrap_security(
        label: &str,
        alice: &Arc<dyn SpacetimeBackend>,
        bob: &Arc<dyn SpacetimeBackend>,
        carol: &Arc<dyn SpacetimeBackend>,
    ) -> ScopeId {
        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;
        let alice_did = alice.local_peer_id();
        let bob_did = bob.local_peer_id();
        let carol_did = carol.local_peer_id();

        let group_scope = ScopeId::from_raw_bytes(blake3::derive_key("ptt-pq-scope-sec", label.as_bytes()));
        let changed = alice
            .ensure_explicit_ratchet_scope(
                group_scope,
                vec![alice_rid, bob_rid, carol_rid],
                Vec::new(),
            )
            .await
            .expect("init explicit PQ ratchet scope");
        assert!(changed.is_changed());

        let evict_commit = alice
            .evict_group_voucher_branch(group_scope, vec![carol_rid])
            .await
            .expect("evict carol voucher branch");
        assert_eq!(evict_commit.epoch_num, 2);

        // Extract the Genesis (epoch 1) commit capsule stored by ensure_explicit_ratchet_scope
        // so an uninitialized ScopeRatchetManager reaches apply_treekem_commit directly!
        #[derive(serde::Deserialize)]
        struct ExtractedSysctrlCommit {
            #[serde(rename = "ScopeEpochCommit")]
            commit: SignedScopeEpochCommit,
        }
        let mut eid_buf = [0u8; 40];
        eid_buf[..32].copy_from_slice(group_scope.as_bytes());
        eid_buf[32..40].copy_from_slice(&evict_commit.parent_epoch_tag);
        let genesis_eid =
            EntityId::from_raw_bytes(blake3::derive_key("mycelium-sysctrl-commit", &eid_buf));
        let genesis_cap = alice
            .get_capsule(ScopeId::system_control(alice_rid), genesis_eid)
            .await
            .expect("genesis ScopeEpochCommit capsule");
        let genesis_cbor = mycelium_ui::constellation::decompress_myz9_zeroizing(
            genesis_cap.encrypted_payload.as_slice(),
            1 << 20,
        )
        .expect("decompress MYZ9 SystemControl payload");
        let genesis_commit =
            ciborium::from_reader::<ExtractedSysctrlCommit, _>(genesis_cbor.as_slice())
                .expect("decode genesis ScopeEpochCommit")
                .commit;
        assert_eq!(genesis_commit.epoch_num, 1);

        // 1. Public RootId, DeviceId, and ScopeId bytes MUST NEVER unwrap the Genesis PQ commit!
        let mut probe_mgr = ScopeRatchetManager::new();
        for pub_id in [
            *alice_rid.as_bytes(),
            *bob_rid.as_bytes(),
            *carol_rid.as_bytes(),
            *alice_did.as_bytes(),
            *bob_did.as_bytes(),
            *carol_did.as_bytes(),
        ] {
            assert!(
                probe_mgr
                    .admit_pq_epoch_commit(
                        &genesis_commit,
                        &LocalScopeUnwrapKey::SymmetricKey {
                            recipient_id: pub_id,
                            key: &pub_id,
                        },
                    )
                    .is_err(),
                "{label}: public identifier bytes must NEVER unwrap Genesis PQ scope commit"
            );
            assert!(
                probe_mgr
                    .admit_pq_epoch_commit(
                        &genesis_commit,
                        &LocalScopeUnwrapKey::SymmetricKey {
                            recipient_id: pub_id,
                            key: group_scope.as_bytes(),
                        },
                    )
                    .is_err(),
                "{label}: public ScopeId bytes must NEVER unwrap Genesis PQ scope commit"
            );
        }

        // 2. Evicted Carol's real ML-KEM-1024 DK unwraps Genesis (epoch 1), then MUST be rejected on epoch 2 eviction!
        let (carol_ek, carol_dk) = carol.local_kem_pair_opt().await.expect("carol kem pair");
        let mut carol_mgr = ScopeRatchetManager::new();
        let carol_gen_ok = carol_mgr
            .admit_pq_epoch_commit(
                &genesis_commit,
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: *carol_did.as_bytes(),
                    kem_ek: carol_ek.as_bytes(),
                    kem_dk: carol_dk.as_bytes(),
                },
            )
            .or_else(|_| {
                carol_mgr.admit_pq_epoch_commit(
                    &genesis_commit,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: *carol_rid.as_bytes(),
                        kem_ek: carol_ek.as_bytes(),
                        kem_dk: carol_dk.as_bytes(),
                    },
                )
            });
        assert!(carol_gen_ok.is_ok(), "{label}: Carol unwraps epoch 1 before eviction");
        for carol_id in [*carol_did.as_bytes(), *carol_rid.as_bytes()] {
            assert!(
                carol_mgr
                    .admit_pq_epoch_commit(
                        &evict_commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: carol_id,
                            kem_ek: carol_ek.as_bytes(),
                            kem_dk: carol_dk.as_bytes(),
                        },
                    )
                    .is_err(),
                "{label}: evicted Carol ML-KEM-1024 DK must not unwrap post-eviction commit"
            );
        }

        // 3. Retained Bob's real ML-KEM-1024 DK unwraps BOTH Genesis (epoch 1) and eviction (epoch 2),
        //    while public RootId/DeviceId/ScopeId symmetric keys still fail on epoch 2!
        let (bob_ek, bob_dk) = bob.local_kem_pair_opt().await.expect("bob kem pair");
        for commit_step in [&genesis_commit, &evict_commit] {
            if commit_step.epoch_num == 2 {
                for pub_id in [*alice_rid.as_bytes(), *bob_rid.as_bytes(), *bob_did.as_bytes()] {
                    assert!(
                        probe_mgr
                            .admit_pq_epoch_commit(
                                commit_step,
                                &LocalScopeUnwrapKey::SymmetricKey {
                                    recipient_id: pub_id,
                                    key: &pub_id,
                                },
                            )
                            .is_err(),
                        "{label}: public identifier bytes must NEVER unwrap epoch 2 PQ commit"
                    );
                }
            }
            let bob_unwrapped = probe_mgr
                .admit_pq_epoch_commit(
                    commit_step,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: *bob_did.as_bytes(),
                        kem_ek: bob_ek.as_bytes(),
                        kem_dk: bob_dk.as_bytes(),
                    },
                )
                .or_else(|_| {
                    probe_mgr.admit_pq_epoch_commit(
                        commit_step,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: *bob_rid.as_bytes(),
                            kem_ek: bob_ek.as_bytes(),
                            kem_dk: bob_dk.as_bytes(),
                        },
                    )
                });
            assert!(
                bob_unwrapped.is_ok(),
                "{label}: retained Bob ML-KEM-1024 DK must unwrap real PQ commit epoch {}",
                commit_step.epoch_num
            );
        }

        group_scope
    }

    // Engine A: MeshSpacetimeBackend
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("ep");
    let m_dirs = [
        TempVaultDir::new("pq-sec-ma"),
        TempVaultDir::new("pq-sec-mb"),
        TempVaultDir::new("pq-sec-mc"),
    ];
    let m_alice: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(m_dirs[0].path.clone()),
        &ep,
        &FabricHandle::normalize("@pq_ma.myc").unwrap(),
    )
    .await
    .unwrap();
    let m_bob: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(m_dirs[1].path.clone()),
        &ep,
        &FabricHandle::normalize("@pq_mb.myc").unwrap(),
    )
    .await
    .unwrap();
    let m_carol: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_in_dir_with_options(
        &VaultDirPath::new(m_dirs[2].path.clone()),
        &ep,
        &FabricHandle::normalize("@pq_mc.myc").unwrap(),
    )
    .await
    .unwrap();
    let tb = m_bob.mint_pair_ticket().await.unwrap().0;
    let tc = m_carol.mint_pair_ticket().await.unwrap().0;
    m_alice
        .connect_pair_ticket(&tb, PairModeKind::StandingContact)
        .await
        .unwrap();
    m_alice
        .connect_pair_ticket(&tc, PairModeKind::StandingContact)
        .await
        .unwrap();
    let start = std::time::Instant::now();
    let m_bob_rid = m_bob.local_root_id().await;
    let m_carol_rid = m_carol.local_root_id().await;
    while !m_alice.has_known_root_kem_or_manifest(m_bob_rid).await
        || !m_alice.has_known_root_kem_or_manifest(m_carol_rid).await
    {
        assert!(start.elapsed() < Duration::from_secs(6), "mesh manifest sync timed out");
        let _ = m_alice.trigger_reconciliation_pulse().await;
        let _ = m_bob.trigger_reconciliation_pulse().await;
        let _ = m_carol.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let _ = verify_pq_commit_unwrap_security("mesh", &m_alice, &m_bob, &m_carol).await;

    // Engine B: ClientServerSpacetimeBackend
    let hub = SpacetimeHubServer::new();
    let cs_alice: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@pq_ca.myc").unwrap(),
    )
    .unwrap();
    let cs_bob: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@pq_cb.myc").unwrap(),
    )
    .unwrap();
    let cs_carol: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@pq_cc.myc").unwrap(),
    )
    .unwrap();
    assert!(
        cs_alice
            .has_known_root_kem_or_manifest(cs_bob.local_root_id().await)
            .await
    );
    let cs_scope = verify_pq_commit_unwrap_security("client_server", &cs_alice, &cs_bob, &cs_carol).await;

    // Verify Bob on ClientServer can author AND delete in ExplicitRatchetMembers using the synced PQ epoch
    // (without any rogue deterministic scope_id.as_bytes() fallback), while evicted Carol is denied!
    let bob_eid = EntityId::from_raw_bytes([0xB7; 32]);
    cs_bob
        .put_record(PutRecordRequest {
            scope_id: cs_scope,
            entity_id: bob_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"bob-pq-hub-msg"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .expect("retained Bob writes in PQ scope on hub");
    assert_eq!(
        cs_alice
            .get_record(cs_scope, bob_eid)
            .await
            .expect("Alice decrypts Bob's PQ hub record")
            .payload
            .as_bytes(),
        b"bob-pq-hub-msg"
    );
    assert!(cs_carol.get_record(cs_scope, bob_eid).await.is_none());
    assert!(
        cs_carol
            .put_record(PutRecordRequest {
                scope_id: cs_scope,
                entity_id: EntityId::from_raw_bytes([0xC8; 32]),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ExplicitRatchetMembers,
                payload: OpaqueRecordPayload::from_slice(b"evicted-carol-attempt"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .is_err()
    );

    let tomb = cs_bob
        .delete_record(
            cs_scope,
            bob_eid,
            ParentFold::zero(),
            ScopePolicy::ExplicitRatchetMembers,
            Vec::new(),
        )
        .await
        .expect("retained Bob deletes own PQ scope record without deterministic fallback");
    assert!(tomb.is_tombstone);
    assert!(cs_alice.get_record(cs_scope, bob_eid).await.unwrap().is_tombstone);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_server_hub_proximity_blind_custody_ack_tracking_sibling_devices_and_delegated_traits_parity() {
    use mycelium_crypto::composite_sig::mldsa87_ed25519_extract_ed25519_keypair;
    use mycelium_crypto::pseudonym::{EpochDay, PseudonymPrincipalId, RlnBurstWindow, seal_local_pseudonym};
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

    let hub = SpacetimeHubServer::new();
    let alice = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@hub_par_alice.myc").unwrap(),
    )
    .unwrap();
    let alice_laptop = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@hub_par_laptop_tmp.myc").unwrap(),
    )
    .unwrap();
    let relay_bob = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@hub_par_relay.myc").unwrap(),
    )
    .unwrap();
    let carol = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@hub_par_carol.myc").unwrap(),
    )
    .unwrap();
    let outsider = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@hub_par_out.myc").unwrap(),
    )
    .unwrap();

    // Link Alice <-> RelayBob and Alice <-> Carol.
    let tb = relay_bob.mint_pair_ticket().await.unwrap().0;
    let tc = carol.mint_pair_ticket().await.unwrap().0;
    alice
        .connect_pair_ticket(&tb, PairModeKind::StandingContact)
        .await
        .unwrap();
    alice
        .connect_pair_ticket(&tc, PairModeKind::StandingContact)
        .await
        .unwrap();

    // 1. Sibling constellation device_ids parity in presence_snapshot():
    let (backup_code, _, _, _) = alice
        .publish_identity_backup(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    let (adopted_rid, _, _) = alice_laptop
        .restore_identity_backup(
            &backup_code,
            Some(DeviceLabel::try_from_str("Workstation").unwrap()),
        )
        .await
        .unwrap();
    let alice_rid = alice.local_root_id().await;
    assert_eq!(adopted_rid, alice_rid);

    let mut expected_alice_devices = vec![alice.local_peer_id(), alice_laptop.local_peer_id()];
    expected_alice_devices.sort();
    let carol_presence = carol.presence_snapshot().await;
    let alice_pres = carol_presence.get(&alice_rid).expect("Alice in Carol presence");
    assert_eq!(alice_pres.active_device_count.get(), 2);
    assert_eq!(
        alice_pres.device_ids, expected_alice_devices,
        "ClientServer presence_snapshot must return full sorted sibling constellation device_ids"
    );

    // 2. ProximityBlindCustody civic relay on opted-out hub client:
    relay_bob
        .set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT)
        .await;
    assert!(!relay_bob.local_board_opted_in().await.is_opted_in());

    let prox_scope = ScopeId::local_board();
    let prox_eid = EntityId::from_raw_bytes([0x41; 32]);
    let relay_bob_rid = relay_bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    alice
        .put_record(PutRecordRequest {
            scope_id: prox_scope,
            entity_id: prox_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ProximityIsland,
            payload: OpaqueRecordPayload::from_slice(b"ambient-local-beacon"),
            custody_targets: vec![relay_bob_rid, carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .expect("Alice writes ProximityIsland record");

    assert_eq!(
        carol
            .get_record(prox_scope, prox_eid)
            .await
            .expect("opted-in Carol materializes ProximityIsland")
            .payload
            .as_bytes(),
        b"ambient-local-beacon"
    );
    assert!(
        relay_bob.get_record(prox_scope, prox_eid).await.is_none(),
        "opted-out civic relay Bob must materialize 0 plaintext proximity records"
    );
    let bob_custody = relay_bob.custodian_capsules_snapshot().await;
    let blind_prox_cap = bob_custody
        .iter()
        .find(|c| {
            c.header.entity_id == *prox_eid.as_bytes()
                && c.policy == ScopePolicy::ProximityBlindCustody
        })
        .cloned()
        .expect("opted-out civic relay Bob must hold downgraded ScopePolicy::ProximityBlindCustody in OscCustodyStore");
    // Carrier-only ProximityBlindCustody capsules MUST NEVER be materialized into plaintext via ingest_external_capsule!
    assert!(
        outsider
            .ingest_external_capsule(blind_prox_cap)
            .await
            .expect("ingest_external_capsule handles ProximityBlindCustody without error")
            .is_none(),
        "ProximityBlindCustody capsule must never materialize into a plaintext FabricRecord"
    );

    // 3. CustodyAckTracking::Untracked vs Tracked preservation across late-joiner catchup:
    let cust_scope = ScopeId::from_raw_bytes([0x52; 32]);
    let eid_untracked = EntityId::from_raw_bytes([0x53; 32]);
    let eid_tracked = EntityId::from_raw_bytes([0x54; 32]);

    // Mint Dave's persistent sovereign identity in dave_dir against an isolated hub first so Dave is
    // genuinely absent from `hub` when Alice publishes, forcing delivery strictly via catchup_client_in_hub_locked!
    let dave_dir = TempVaultDir::new("hub-dave-catchup");
    let dave_handle = FabricHandle::normalize("@hub_par_dave_persist.myc").unwrap();
    let dave_persist_rid = {
        let isolated_hub = SpacetimeHubServer::new();
        let dave_boot = ClientServerSpacetimeBackend::connect_in_dir(
            isolated_hub,
            &VaultDirPath::new(dave_dir.path.clone()),
            &dave_handle,
        )
        .unwrap();
        dave_boot.local_root_id().await
    };

    alice
        .put_record(PutRecordRequest {
            scope_id: cust_scope,
            entity_id: eid_untracked,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::BlindCustody,
            payload: OpaqueRecordPayload::from_slice(b"untracked-custody"),
            custody_targets: vec![dave_persist_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    alice
        .put_record(PutRecordRequest {
            scope_id: cust_scope,
            entity_id: eid_tracked,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::BlindCustody,
            payload: OpaqueRecordPayload::from_slice(b"tracked-custody"),
            custody_targets: vec![dave_persist_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();
    assert!(!alice.is_custody_acked(eid_untracked).await);
    assert!(!alice.is_custody_acked(eid_tracked).await);

    let dave_reconnected = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&hub),
        &VaultDirPath::new(dave_dir.path.clone()),
        &dave_handle,
    )
    .unwrap();
    let _ = dave_reconnected.trigger_reconciliation_pulse().await.unwrap();
    assert_eq!(
        dave_reconnected
            .get_record(cust_scope, eid_untracked)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"untracked-custody"
    );
    assert_eq!(
        dave_reconnected
            .get_record(cust_scope, eid_tracked)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"tracked-custody"
    );
    assert!(
        !alice.is_custody_acked(eid_untracked).await,
        "Untracked custody record must NOT emit CustodyAcked upon offline hub catchup"
    );
    assert!(
        alice.is_custody_acked(eid_tracked).await,
        "Tracked custody record MUST emit CustodyAcked upon offline hub catchup"
    );

    // 4. All 5 delegated SpacetimeBackend methods on ClientServerSpacetimeBackend:
    let gov_scope = ScopeId::from_raw_bytes([0x67; 32]);
    alice
        .ensure_explicit_ratchet_scope(gov_scope, vec![alice_rid, carol_rid], Vec::new())
        .await
        .unwrap();
    assert!(
        alice
            .authorize_group_steward_quorum(
                gov_scope,
                StewardCosignerCount::new(1),
                StewardCount::new(3),
                EpochNum::new(2),
            )
            .await
            .is_err()
    );
    assert!(
        alice
            .authorize_group_steward_quorum(
                gov_scope,
                StewardCosignerCount::new(2),
                StewardCount::new(3),
                EpochNum::new(2),
            )
            .await
            .is_ok()
    );
    let evict_commit = alice
        .evict_group_voucher_branch(gov_scope, vec![carol_rid])
        .await
        .expect("ClientServer delegates evict_group_voucher_branch");
    assert_eq!(evict_commit.epoch_num, 2);
    assert!(!alice.is_root_authorized_in_scope(gov_scope, carol_rid).await);

    let (_, sk_pseudo) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x4D; 64]).unwrap();
    let (ed_sk, ed_vk) = mldsa87_ed25519_extract_ed25519_keypair(sk_pseudo.as_slice()).unwrap();
    let d0 = CapsuleDigest::from_raw_bytes(*blake3::hash(b"cs-pseudo-0").as_bytes());
    let seal0 = seal_local_pseudonym(
        &ed_sk,
        vec![ed_vk],
        0,
        EpochDay(21_200),
        RlnBurstWindow(77),
        1,
        b"cs-eid-0",
        d0.as_bytes(),
    )
    .unwrap();
    let (verified_pid, cond) = alice
        .verify_local_pseudonym_author(&seal0, d0, &[ProximityConductanceQ16::new(48_000)])
        .await
        .expect("ClientServer delegates verify_local_pseudonym_author");
    assert_eq!(verified_pid, seal0.principal_id());
    assert!(cond.get() > 0);

    // K = 1 -> 2nd share in same burst window triggers RLN slash!
    assert!(
        alice
            .record_rln_share_and_check_slash(
                KeyImage32::from_raw_bytes(seal0.key_image),
                seal0.rln_share.clone(),
            )
            .await
            .is_none()
    );
    let d1 = CapsuleDigest::from_raw_bytes(*blake3::hash(b"cs-pseudo-1").as_bytes());
    let seal1 = seal_local_pseudonym(
        &ed_sk,
        vec![ed_vk],
        0,
        EpochDay(21_200),
        RlnBurstWindow(77),
        1,
        b"cs-eid-1",
        d1.as_bytes(),
    )
    .unwrap();
    let slash = alice
        .record_rln_share_and_check_slash(
            KeyImage32::from_raw_bytes(seal1.key_image),
            seal1.rln_share.clone(),
        )
        .await
        .expect("ClientServer delegates record_rln_share_and_check_slash");
    assert_eq!(slash.key_image, seal0.key_image);
    assert!(
        alice
            .verify_local_pseudonym_author(&seal1, d1, &[ProximityConductanceQ16::new(48_000)])
            .await
            .is_err(),
        "slashed pseudonym must be rejected by ClientServer verify_local_pseudonym_author"
    );

    let blocked_pid = PseudonymPrincipalId([0xE3; 32]);
    alice.block_pseudonym_principal(blocked_pid).await;
    assert!(alice.is_pseudonym_blocked(blocked_pid).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sm21_client_server_tier3_slash_revokes_devices_and_pure_is_custody_acked_tracks_all_targets() {
    let hub = SpacetimeHubServer::new();
    let dir_a = TempVaultDir::new("sm21-a");
    let dir_b = TempVaultDir::new("sm21-b");
    let dir_c = TempVaultDir::new("sm21-c");
    let dir_m = TempVaultDir::new("sm21-mal");

    let alice = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&hub),
        &dir_a.vault_dir(),
        &FabricHandle::normalize("@sm21-alice.myc").unwrap(),
    )
    .unwrap();
    let bob = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&hub),
        &dir_b.vault_dir(),
        &FabricHandle::normalize("@sm21-bob.myc").unwrap(),
    )
    .unwrap();
    let carol = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&hub),
        &dir_c.vault_dir(),
        &FabricHandle::normalize("@sm21-carol.myc").unwrap(),
    )
    .unwrap();
    let mallory = ClientServerSpacetimeBackend::connect_in_dir(
        Arc::clone(&hub),
        &dir_m.vault_dir(),
        &FabricHandle::normalize("@sm21-mallory.myc").unwrap(),
    )
    .unwrap();

    let (tb, _) = bob.mint_pair_ticket().await.unwrap();
    let (tc, _) = carol.mint_pair_ticket().await.unwrap();
    let (tm, _) = mallory.mint_pair_ticket().await.unwrap();
    alice.connect_pair_ticket(&tb, PairModeKind::StandingContact).await.unwrap();
    alice.connect_pair_ticket(&tc, PairModeKind::StandingContact).await.unwrap();
    alice.connect_pair_ticket(&tm, PairModeKind::StandingContact).await.unwrap();

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let mallory_rid = mallory.local_root_id().await;
    let mallory_did = mallory.local_peer_id();

    // 1. Pure `is_custody_acked()` predicate: with 2 custody targets (Bob & Carol), record is
    //    acked when and only when ALL targets in `custody_targets` are in `delivered_to`.
    let grp_scope = ScopeId::from_raw_bytes([0x7Cu8; 32]);
    alice
        .ensure_explicit_ratchet_scope(grp_scope, vec![alice_rid, bob_rid, carol_rid], Vec::new())
        .await
        .unwrap();
    let eid = EntityId::from_raw_bytes([0x8Du8; 32]);
    alice
        .put_record(PutRecordRequest {
            scope_id: grp_scope,
            entity_id: eid,
            parent_fold: ParentFold::default(),
            policy: ScopePolicy::ExplicitRatchetMembers,
            edit_kind: RecordEditKind::Genesis,
            payload: OpaqueRecordPayload::from_slice(b"sm21-tracked-group-msg"),
            extra_direct_peers: Vec::new(),
            custody_targets: vec![bob_rid, carol_rid],
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();
    assert!(
        alice.is_custody_acked(eid).await,
        "online Bob + Carol both received group record so pure custody_targets.is_subset(&delivered_to) is true"
    );

    // 2. Tier-3 indictment slash on ClientServer marks accused device revoked in hub & client!
    assert_eq!(alice.is_device_revoked(mallory_did).await, RevocationStatus::Active);
    let _ = alice
        .apply_tier3_indictment_slash(mallory_rid, VoucherChain::new(Vec::new()))
        .await
        .unwrap();
    assert_eq!(
        alice.is_device_revoked(mallory_did).await,
        RevocationStatus::Revoked,
        "apply_tier3_indictment_slash must revoke accused devices on ClientServerSpacetimeBackend"
    );
}

