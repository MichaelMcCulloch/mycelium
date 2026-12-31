// SPDX-License-Identifier: AGPL-3.0-or-later
//! Orthogonal Transport Port, Wire Codec & Overlay Routing Abstractions.
//!
//! Decouples Layer 7 capsule & application state ("what") from transport
//! mechanisms ("how"), allowing `SovereignUiRuntime` to run identically over
//! the P2P UDP [`LiveMeshEngine`] or `SpacetimeHubServer`.
//!
//! Wire framing ([`SecureLinkCodec`]) and overlay routing ([`OverlayRouter`])
//! are strictly orthogonal traits so either dimension can be swapped
//! independently without touching capsule logic.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;

use std::sync::Mutex as StdMutex;

use mycelium_crypto::derive_key;
use mycelium_wire::{
    FrameType, ReplayWindow65536, decode_stealth_envelope, derive_hp_key, encode_stealth_envelope,
};
use rand_core::{TryRng, UnwrapErr};
use zeroize::Zeroizing;

use crate::error::UiError;
use crate::transport::{
    ConnectedPeerInfo, LinkMedium, LiveMeshEngine, LivePairTicket, MeshSyncFrame,
    PeerEndpointEntry, SignedDhtAuthorRecord,
};

/// Object-safe boxed future type using zero external crate dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Orthogonal Transport Traits ("what" is completely ignorant of "how")
// ---------------------------------------------------------------------------

/// Core frame transport capability for peer identity, session connection, and
/// `MeshSyncFrame` exchange.
pub trait FrameTransport: Send + Sync {
    /// Return this node's 32-byte transport device `PeerId`.
    fn local_peer_id(&self) -> [u8; 32];

    /// Return this node's static ML-KEM-1024 encapsulation key bytes.
    fn local_static_kem_ek(&self) -> Vec<u8>;

    /// Return `(static_kem_ek, static_kem_dk)` when managed by the transport.
    fn local_static_kem_keypair(&self) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        None
    }

    /// Look up a peer's static ML-KEM-1024 encapsulation key bytes, if known.
    fn peer_static_kem_ek<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
    ) -> BoxFuture<'a, Option<Vec<u8>>>;

    /// Return a snapshot of currently connected peers.
    fn connected_peers(&self) -> BoxFuture<'_, Vec<ConnectedPeerInfo>>;

    /// Return a snapshot of currently connected peers excluding `parked_cold` direct sessions.
    fn active_unparked_connected_peers(&self) -> BoxFuture<'_, Vec<ConnectedPeerInfo>> {
        self.connected_peers()
    }

    /// Return the classified 4-way physical-bearer [`LinkMedium`] for `peer_id`'s active session.
    fn peer_link_medium<'a>(&'a self, _peer_id: &'a [u8; 32]) -> BoxFuture<'a, Option<LinkMedium>> {
        Box::pin(async { None })
    }

    /// Send a single `MeshSyncFrame` to `target_peer_id`.
    fn send_frame_to<'a>(
        &'a self,
        target_peer_id: [u8; 32],
        frame: &'a MeshSyncFrame,
    ) -> BoxFuture<'a, Result<(), UiError>>;

    /// Broadcast a `MeshSyncFrame` to all connected peers except `exclude`.
    fn broadcast_frame_except<'a>(
        &'a self,
        frame: &'a MeshSyncFrame,
        exclude: &'a [[u8; 32]],
    ) -> BoxFuture<'a, Result<usize, UiError>>;

    /// Connect to a peer using an out-of-band pairing ticket.
    fn connect_with_ticket<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>>;

    /// Connect via soft bridge (e.g. introduction / ephemeral link).
    fn connect_soft_bridge<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>>;

    /// Non-preempting background soft-bridge auto-dial.
    fn connect_soft_bridge_background<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        self.connect_soft_bridge(ticket)
    }

    /// Mint a fresh pairing ticket and its URI representation.
    fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, String), UiError>>;

    /// Immediately close/evict the active transport session for `peer_id` without revoking its identity.
    fn disconnect_peer(&self, _peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Revoke all sessions and trust state for `peer_id`.
    fn revoke_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()>;

    /// Remove `peer_id` from persistent friend directory state.
    fn remove_known_friend(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()>;

    /// Update the local social handle advertised on future handshakes.
    fn set_local_handle(&self, handle: String) -> BoxFuture<'_, ()>;

    /// Update the local display name advertised on future tickets and handshakes.
    fn set_local_display_name(&self, _display_name: String) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Rotate the 1-to-Many shareable `standing_invite_psk`.
    fn rotate_standing_invite_psk(&self, _new_psk: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Toggle whether inbound peers dialing the shareable `standing_invite_psk` are quarantined.
    fn set_quarantine_shareable_invites(&self, _enabled: bool) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Promote an ephemeral soft-bridge endpoint entry to a permanent standing friend.
    fn promote_soft_bridge_to_friend(&self, _peer_id: [u8; 32]) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }

    /// Apply a local spacetime clock offset in milliseconds.
    fn set_mesh_clock_offset_ms(&self, offset_ms: i64);

    /// Synchronously abort all background I/O tasks and release bound transport sockets on shutdown.
    fn shutdown_now(&self) {}

    /// Perform a one-shot wake attempt for known offline friends.
    fn wake_known_friends_once(&self) -> BoxFuture<'_, usize>;
}

/// Optional decentralized author directory capability (S/Kademlia DHT or hub).
pub trait PeerDirectory: Send + Sync {
    /// Query the directory for a signed author record by 32-byte key.
    fn dht_query_author(&self, _key: [u8; 32]) -> BoxFuture<'_, Option<SignedDhtAuthorRecord>> {
        Box::pin(async { None })
    }

    /// Publish a signed author record into the directory.
    fn dht_publish_author_record(&self, _rec: SignedDhtAuthorRecord) -> BoxFuture<'_, usize> {
        Box::pin(async { 0 })
    }

    /// Seed locally persisted author records into the directory cache.
    fn seed_dht_author_records(&self, _records: Vec<SignedDhtAuthorRecord>) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Optional underlay endpoint, relay bridge, and rendezvous control capability.
pub trait MeshEndpointControl: Send + Sync {
    /// Local transport bind address (loopback placeholder for non-UDP hubs).
    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    /// Externally advertised transport socket address.
    fn advertised_addr(&self) -> SocketAddr {
        self.local_addr()
    }

    /// Ranked candidate endpoint strings for author records.
    fn advertised_udp_candidates(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    /// Configured bootstrap relay bridge spec strings.
    fn bootstrap_bridge_specs(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    /// Replace configured bootstrap relay bridge spec strings.
    fn set_bootstrap_bridge_specs(&self, _specs: Vec<String>) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async { Ok(()) })
    }

    /// Active witness / relay bridge spec strings advertised to peers.
    fn active_bridge_spec_strings(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    /// Record bridge specs advertised by a connected friend.
    fn record_friend_bridges(
        &self,
        _peer_id: [u8; 32],
        _bridges: Vec<String>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Persist the social `root_id` verified for transport `peer_id` into `endpoints.mycenc`.
    fn record_peer_root_id(&self, _peer_id: [u8; 32], _root_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Snapshot all persisted `LinkLease::Standing` endpoint entries from `endpoints.mycenc`.
    fn persisted_standing_endpoints(&self) -> BoxFuture<'_, Vec<PeerEndpointEntry>> {
        Box::pin(async { Vec::new() })
    }

    /// Export friend reconnect ticket URIs (excluding any peer IDs in `exclude_peer_ids`).
    fn export_friend_ticket_uris<'a>(
        &'a self,
        _exclude_peer_ids: &'a [[u8; 32]],
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    /// Spawn a background dial attempt for `ticket`.
    fn spawn_dial_ticket_background(&self, _ticket: LivePairTicket) {}

    /// Register an extra blinded rendezvous tag (e.g. for self-recovery).
    fn register_extra_rendezvous_tag(&self, _tag: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Send a blinded self-recovery peel probe to rendezvous targets.
    fn send_self_recovery_peel_probe(
        &self,
        _target_tag: [u8; 32],
        _payload: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async { Ok(()) })
    }

    /// Toggle headless Home Relay server mode.
    fn set_relay_server_mode(&self, _enabled: bool) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Unconditionally recover transport sockets, NAT state, and sessions across a network handover.
    fn notify_network_handover(
        &self,
        _ips: Vec<std::net::IpAddr>,
        _rebind_sockets: bool,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Return all safe bindable raw Unix FDs `(PrimaryV4_fd, PrimaryV6_fd, LanV4_fd)`.
    fn udp_socket_fds_all_bindable(&self) -> (Option<i32>, Option<i32>, Option<i32>) {
        (None, None, None)
    }
}

/// Blanket supertrait unifying all transport capabilities needed by `SovereignUiRuntime`.
pub trait CapsuleTransport:
    FrameTransport + PeerDirectory + MeshEndpointControl + Send + Sync
{
}

impl<T: FrameTransport + PeerDirectory + MeshEndpointControl + Send + Sync> CapsuleTransport for T {}

// ---------------------------------------------------------------------------
// LiveMeshEngine Adapter Implementations (Zero-Cycle One-Way Dependency)
// ---------------------------------------------------------------------------

impl FrameTransport for LiveMeshEngine {
    fn local_peer_id(&self) -> [u8; 32] {
        LiveMeshEngine::local_peer_id(self)
    }

    fn local_static_kem_ek(&self) -> Vec<u8> {
        LiveMeshEngine::local_static_kem_ek(self)
    }

    fn local_static_kem_keypair(&self) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        LiveMeshEngine::local_static_kem_keypair(self)
    }

    fn peer_static_kem_ek<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move { LiveMeshEngine::peer_static_kem_ek(self, peer_id).await })
    }

    fn connected_peers(&self) -> BoxFuture<'_, Vec<ConnectedPeerInfo>> {
        Box::pin(async move { LiveMeshEngine::connected_peers(self).await })
    }

    fn active_unparked_connected_peers(&self) -> BoxFuture<'_, Vec<ConnectedPeerInfo>> {
        Box::pin(async move { LiveMeshEngine::active_unparked_connected_peers(self).await })
    }

    fn peer_link_medium<'a>(&'a self, peer_id: &'a [u8; 32]) -> BoxFuture<'a, Option<LinkMedium>> {
        Box::pin(async move { LiveMeshEngine::peer_link_medium(self, peer_id).await })
    }

    fn send_frame_to<'a>(
        &'a self,
        target_peer_id: [u8; 32],
        frame: &'a MeshSyncFrame,
    ) -> BoxFuture<'a, Result<(), UiError>> {
        Box::pin(async move { LiveMeshEngine::send_frame_to(self, target_peer_id, frame).await })
    }

    fn broadcast_frame_except<'a>(
        &'a self,
        frame: &'a MeshSyncFrame,
        exclude: &'a [[u8; 32]],
    ) -> BoxFuture<'a, Result<usize, UiError>> {
        Box::pin(async move { LiveMeshEngine::broadcast_frame_except(self, frame, exclude).await })
    }

    fn connect_with_ticket<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        Box::pin(async move { LiveMeshEngine::connect_with_ticket(self, ticket).await })
    }

    fn connect_soft_bridge<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        Box::pin(async move { LiveMeshEngine::connect_soft_bridge(self, ticket).await })
    }

    fn connect_soft_bridge_background<'a>(
        &'a self,
        ticket: &'a LivePairTicket,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        Box::pin(async move { LiveMeshEngine::connect_soft_bridge_background(self, ticket).await })
    }

    fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, String), UiError>> {
        Box::pin(async move { LiveMeshEngine::mint_pair_ticket(self).await })
    }

    fn disconnect_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = LiveMeshEngine::disconnect_peer(self, &peer_id).await;
        })
    }

    fn revoke_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = LiveMeshEngine::revoke_peer(self, peer_id).await;
        })
    }

    fn remove_known_friend(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::remove_known_friend(self, &peer_id).await;
        })
    }

    fn set_local_handle(&self, handle: String) -> BoxFuture<'_, ()> {
        Box::pin(async move { LiveMeshEngine::set_local_handle(self, handle).await })
    }

    fn set_local_display_name(&self, display_name: String) -> BoxFuture<'_, ()> {
        Box::pin(async move { LiveMeshEngine::set_local_display_name(self, display_name).await })
    }

    fn rotate_standing_invite_psk(&self, new_psk: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move { LiveMeshEngine::rotate_standing_invite_psk(self, new_psk).await })
    }

    fn set_quarantine_shareable_invites(&self, enabled: bool) -> BoxFuture<'_, ()> {
        Box::pin(async move { LiveMeshEngine::set_quarantine_shareable_invites(self, enabled).await })
    }

    fn promote_soft_bridge_to_friend(&self, peer_id: [u8; 32]) -> BoxFuture<'_, bool> {
        Box::pin(async move { LiveMeshEngine::promote_soft_bridge_to_friend(self, &peer_id).await })
    }

    fn set_mesh_clock_offset_ms(&self, offset_ms: i64) {
        LiveMeshEngine::set_mesh_clock_offset_ms(self, offset_ms);
    }

    fn shutdown_now(&self) {
        LiveMeshEngine::shutdown_now(self);
    }

    fn wake_known_friends_once(&self) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            if let Some(arc) = self.upgrade_arc() {
                arc.wake_known_friends_once().await;
                arc.known_friend_identities().await.len()
            } else {
                0
            }
        })
    }
}

impl PeerDirectory for LiveMeshEngine {
    fn dht_query_author(&self, key: [u8; 32]) -> BoxFuture<'_, Option<SignedDhtAuthorRecord>> {
        Box::pin(async move { LiveMeshEngine::dht_query_author(self, key).await })
    }

    fn dht_publish_author_record(&self, rec: SignedDhtAuthorRecord) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            if LiveMeshEngine::dht_publish_author_record(self, rec).await.is_ok() {
                LiveMeshEngine::connected_peers(self).await.len().max(1)
            } else {
                0
            }
        })
    }

    fn seed_dht_author_records(&self, records: Vec<SignedDhtAuthorRecord>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::seed_dht_author_records(self, records);
        })
    }
}

impl MeshEndpointControl for LiveMeshEngine {
    fn local_addr(&self) -> SocketAddr {
        LiveMeshEngine::local_addr(self)
    }

    fn advertised_addr(&self) -> SocketAddr {
        LiveMeshEngine::advertised_addr(self)
    }

    fn advertised_udp_candidates(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move { LiveMeshEngine::advertised_udp_candidates(self).await })
    }

    fn bootstrap_bridge_specs(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move { LiveMeshEngine::bootstrap_bridge_specs(self).await })
    }

    fn set_bootstrap_bridge_specs(&self, specs: Vec<String>) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            let _ = LiveMeshEngine::set_bootstrap_bridge_specs(self, specs).await;
            Ok(())
        })
    }

    fn active_bridge_spec_strings(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move { LiveMeshEngine::active_bridge_spec_strings(self).await })
    }

    fn record_friend_bridges(&self, peer_id: [u8; 32], bridges: Vec<String>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::record_friend_bridges(self, peer_id, bridges).await;
        })
    }

    fn record_peer_root_id(&self, peer_id: [u8; 32], root_id: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::record_peer_root_id(self, peer_id, root_id).await;
        })
    }

    fn persisted_standing_endpoints(&self) -> BoxFuture<'_, Vec<PeerEndpointEntry>> {
        Box::pin(async move { LiveMeshEngine::persisted_standing_endpoints(self).await })
    }

    fn export_friend_ticket_uris<'a>(
        &'a self,
        exclude_peer_ids: &'a [[u8; 32]],
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let excluded: HashSet<[u8; 32]> = exclude_peer_ids.iter().copied().collect();
            LiveMeshEngine::export_friend_ticket_uris(self, &excluded).await
        })
    }

    fn spawn_dial_ticket_background(&self, ticket: LivePairTicket) {
        if let Some(arc) = self.upgrade_arc() {
            tokio::spawn(async move {
                arc.spawn_dial_ticket_background(ticket).await;
            });
        }
    }

    fn register_extra_rendezvous_tag(&self, tag: [u8; 32]) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::register_extra_rendezvous_tag(self, tag).await;
        })
    }

    fn send_self_recovery_peel_probe(
        &self,
        target_tag: [u8; 32],
        payload: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            let uri = String::from_utf8(payload)
                .map_err(|e| UiError::InvalidIpcRequest(format!("invalid UTF-8 probe URI: {e}")))?;
            LiveMeshEngine::send_self_recovery_peel_probe(self, target_tag, uri).await
        })
    }

    fn set_relay_server_mode(&self, enabled: bool) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::set_relay_server_mode(self, enabled);
        })
    }

    fn notify_network_handover(
        &self,
        ips: Vec<std::net::IpAddr>,
        rebind_sockets: bool,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            LiveMeshEngine::notify_network_handover(self, ips, rebind_sockets).await;
        })
    }

    fn udp_socket_fds_all_bindable(&self) -> (Option<i32>, Option<i32>, Option<i32>) {
        LiveMeshEngine::udp_socket_fds_all_bindable(self)
    }
}

// ---------------------------------------------------------------------------
// Orthogonal Wire Framing (SecureLinkCodec) & Overlay Routing (OverlayRouter)
// ---------------------------------------------------------------------------

/// Orthogonal encrypted link framing codec completely ignorant of routing topology.
pub trait SecureLinkCodec: Send + Sync {
    /// Human-readable codec identifier.
    fn codec_name(&self) -> &'static str;

    /// Seal `plaintext` using `session_key` and monotonic `nonce_seq`.
    fn seal_frame(
        &self,
        session_key: &[u8; 32],
        nonce_seq: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, UiError>;

    /// Open and authenticate `ciphertext` using `session_key` and expected `nonce_seq`.
    fn open_frame(
        &self,
        session_key: &[u8; 32],
        nonce_seq: u64,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, UiError>;
}

const STEALTH_CODEC_MAGIC: [u8; 3] = [0x53, 0x4c, 0x01];
const STEALTH_CODEC_SESSION_ID: u64 = 0x4d59_435f_5354_4c31;
const STEALTH_CODEC_CHUNK_BYTES: usize = 1_200;

const STEALTH_CODEC_MAX_REPLAY_WINDOWS: usize = 256;

/// WireGuard-like Stealth Envelope link codec backed by `mycelium_wire::StealthEnvelope`
/// with persistent per-key [`ReplayWindow65536`] state that commits atomically on full frame auth.
#[derive(Debug, Default)]
pub struct StealthLinkCodec {
    replay_windows: StdMutex<HashMap<[u8; 32], ReplayWindow65536>>,
}

impl SecureLinkCodec for StealthLinkCodec {
    fn codec_name(&self) -> &'static str {
        "mycelium-stealth-envelope-v1"
    }

    fn seal_frame(
        &self,
        session_key: &[u8; 32],
        nonce_seq: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, UiError> {
        let k_hp = derive_hp_key(session_key);
        let chunks: Vec<&[u8]> = if plaintext.is_empty() {
            vec![&[]]
        } else {
            plaintext.chunks(STEALTH_CODEC_CHUNK_BYTES).collect()
        };
        let chunk_count = u32::try_from(chunks.len())
            .map_err(|_| UiError::LiveMesh("StealthLinkCodec chunk count overflow".into()))?;
        let mut out = Vec::with_capacity(7 + plaintext.len() + chunks.len() * 80);
        out.extend_from_slice(&STEALTH_CODEC_MAGIC);
        out.extend_from_slice(&chunk_count.to_be_bytes());
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let seq = nonce_seq
                .checked_add(idx as u64)
                .ok_or_else(|| UiError::LiveMesh("StealthLinkCodec nonce overflow".into()))?;
            let env = encode_stealth_envelope(
                session_key,
                &k_hp,
                STEALTH_CODEC_SESSION_ID,
                seq,
                FrameType::PeerDerpCell,
                chunk,
                0,
                None,
            )?;
            let env_len = u16::try_from(env.len())
                .map_err(|_| UiError::LiveMesh("StealthEnvelope exceeded u16".into()))?;
            out.extend_from_slice(&env_len.to_be_bytes());
            out.extend_from_slice(&env);
        }
        Ok(out)
    }

    fn open_frame(
        &self,
        session_key: &[u8; 32],
        nonce_seq: u64,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, UiError> {
        if ciphertext.len() < 7 || ciphertext[..3] != STEALTH_CODEC_MAGIC {
            return Err(UiError::LiveMesh("invalid StealthLinkCodec header".into()));
        }
        let k_hp = derive_hp_key(session_key);
        let count = u32::from_be_bytes(
            ciphertext[3..7]
                .try_into()
                .map_err(|_| UiError::LiveMesh("missing chunk count".into()))?,
        );
        if count == 0 {
            return Err(UiError::LiveMesh("StealthLinkCodec zero chunk count".into()));
        }
        let key_tag = *blake3::hash(session_key).as_bytes();
        let mut guard = self
            .replay_windows
            .lock()
            .map_err(|_| UiError::LiveMesh("StealthLinkCodec replay window poisoned".into()))?;
        let mut candidate_rw = guard.get(&key_tag).cloned().unwrap_or_default();
        let mut pos = 7usize;
        let mut out = Vec::new();
        for idx in 0..count {
            let expected_seq = nonce_seq
                .checked_add(u64::from(idx))
                .ok_or_else(|| UiError::LiveMesh("StealthLinkCodec nonce overflow".into()))?;
            if pos + 2 > ciphertext.len() {
                return Err(UiError::LiveMesh("truncated StealthLinkCodec chunk len".into()));
            }
            let env_len = usize::from(u16::from_be_bytes([ciphertext[pos], ciphertext[pos + 1]]));
            pos += 2;
            if pos + env_len > ciphertext.len() {
                return Err(UiError::LiveMesh("truncated StealthLinkCodec envelope".into()));
            }
            let dec = decode_stealth_envelope(
                session_key,
                &k_hp,
                STEALTH_CODEC_SESSION_ID,
                None,
                &mut candidate_rw,
                &ciphertext[pos..pos + env_len],
            )?;
            if dec.frame_type != FrameType::PeerDerpCell || dec.pkt_counter != expected_seq {
                return Err(UiError::LiveMesh("StealthLinkCodec sequence mismatch".into()));
            }
            out.extend_from_slice(&dec.inner_payload);
            pos += env_len;
        }
        if pos != ciphertext.len() {
            return Err(UiError::LiveMesh("trailing bytes in StealthLinkCodec frame".into()));
        }
        if !guard.contains_key(&key_tag) && guard.len() >= STEALTH_CODEC_MAX_REPLAY_WINDOWS {
            if let Some(evict_k) = guard.keys().next().copied() {
                guard.remove(&evict_k);
            }
        }
        guard.insert(key_tag, candidate_rw);
        Ok(out)
    }
}

/// Alternative randomized-nonce `StealthEnvelope`-backed tunnel codec proving
/// transport framing swaps cleanly without magic headers or deterministic nonces,
/// maintaining a persistent sliding [`ReplayWindow65536`] across `open_frame` calls.
#[derive(Debug, Default)]
pub struct FramedTunnelCodec {
    replay_window: StdMutex<BTreeMap<[u8; 32], ReplayWindow65536>>,
}

/// Shared zero-config [`FramedTunnelCodec`] value instance for `&FramedTunnelCodec as &dyn SecureLinkCodec`.
#[allow(non_upper_case_globals)]
pub static FramedTunnelCodec: FramedTunnelCodec = FramedTunnelCodec::new();

impl FramedTunnelCodec {
    /// Construct a fresh [`FramedTunnelCodec`] with an empty persistent replay window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            replay_window: StdMutex::new(BTreeMap::new()),
        }
    }

    fn derive_frame_params(session_key: &[u8; 32], salt: &[u8; 24]) -> ([u8; 32], [u8; 32], u64, u32) {
        let mut ikm = Zeroizing::new([0u8; 56]);
        ikm[..32].copy_from_slice(session_key);
        ikm[32..56].copy_from_slice(salt);
        let frame_key = derive_key("mycelium-framed-tunnel-key", &*ikm);
        let k_hp = derive_hp_key(&frame_key);
        let sid_bytes = derive_key("mycelium-framed-tunnel-sid", &*ikm);
        let hdr_bytes = derive_key("mycelium-framed-tunnel-hdr", &*ikm);
        let frame_sid = u64::from_be_bytes(sid_bytes[..8].try_into().expect("8 B"));
        let count_mask = u32::from_be_bytes(hdr_bytes[..4].try_into().expect("4 B"));
        (frame_key, k_hp, frame_sid, count_mask)
    }
}

impl SecureLinkCodec for FramedTunnelCodec {
    fn codec_name(&self) -> &'static str {
        "framed-tunnel"
    }

    fn seal_frame(
        &self,
        session_key: &[u8; 32],
        nonce_seq: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, UiError> {
        let mut salt = [0u8; 24];
        UnwrapErr(rand::rngs::SysRng)
            .try_fill_bytes(&mut salt)
            .map_err(|e| UiError::LiveMesh(format!("FramedTunnelCodec CSPRNG failed: {e}")))?;
        let (frame_key, k_hp, frame_sid, count_mask) = Self::derive_frame_params(session_key, &salt);
        let chunks: Vec<&[u8]> = if plaintext.is_empty() {
            vec![&[]]
        } else {
            plaintext.chunks(STEALTH_CODEC_CHUNK_BYTES).collect()
        };
        let chunk_count = u32::try_from(chunks.len())
            .map_err(|_| UiError::LiveMesh("FramedTunnelCodec chunk count overflow".into()))?;
        let mut out = Vec::with_capacity(28 + plaintext.len() + chunks.len() * 80);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&(chunk_count ^ count_mask).to_be_bytes());
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let seq = nonce_seq
                .checked_add(idx as u64)
                .ok_or_else(|| UiError::LiveMesh("FramedTunnelCodec nonce overflow".into()))?;
            let env = encode_stealth_envelope(
                &frame_key,
                &k_hp,
                frame_sid,
                seq,
                FrameType::InnerIpv6Packet,
                chunk,
                0,
                None,
            )?;
            let env_len = u16::try_from(env.len())
                .map_err(|_| UiError::LiveMesh("StealthEnvelope exceeded u16".into()))?;
            out.extend_from_slice(&env_len.to_be_bytes());
            out.extend_from_slice(&env);
        }
        Ok(out)
    }

    fn open_frame(
        &self,
        session_key: &[u8; 32],
        nonce_seq: u64,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, UiError> {
        if ciphertext.len() < 28 {
            return Err(UiError::LiveMesh("invalid FramedTunnelCodec header".into()));
        }
        let salt: [u8; 24] = ciphertext[..24]
            .try_into()
            .map_err(|_| UiError::LiveMesh("missing salt".into()))?;
        let (frame_key, k_hp, frame_sid, count_mask) = Self::derive_frame_params(session_key, &salt);
        let count = u32::from_be_bytes(
            ciphertext[24..28]
                .try_into()
                .map_err(|_| UiError::LiveMesh("missing chunk count".into()))?,
        ) ^ count_mask;
        if count == 0 {
            return Err(UiError::LiveMesh("FramedTunnelCodec zero chunk count".into()));
        }
        let key_tag = *blake3::hash(session_key).as_bytes();
        let mut guard = self
            .replay_window
            .lock()
            .map_err(|_| UiError::LiveMesh("FramedTunnelCodec replay window poisoned".into()))?;
        let mut candidate_rw = guard.get(&key_tag).cloned().unwrap_or_default();
        let mut pos = 28usize;
        let mut out = Vec::new();
        for idx in 0..count {
            let expected_seq = nonce_seq
                .checked_add(u64::from(idx))
                .ok_or_else(|| UiError::LiveMesh("FramedTunnelCodec nonce overflow".into()))?;
            if pos + 2 > ciphertext.len() {
                return Err(UiError::LiveMesh("truncated FramedTunnelCodec chunk len".into()));
            }
            let env_len = usize::from(u16::from_be_bytes([ciphertext[pos], ciphertext[pos + 1]]));
            pos += 2;
            if pos + env_len > ciphertext.len() {
                return Err(UiError::LiveMesh("truncated FramedTunnelCodec envelope".into()));
            }
            let dec = decode_stealth_envelope(
                &frame_key,
                &k_hp,
                frame_sid,
                None,
                &mut candidate_rw,
                &ciphertext[pos..pos + env_len],
            )?;
            if dec.frame_type != FrameType::InnerIpv6Packet || dec.pkt_counter != expected_seq {
                return Err(UiError::LiveMesh("FramedTunnelCodec sequence mismatch".into()));
            }
            out.extend_from_slice(&dec.inner_payload);
            pos += env_len;
        }
        if pos != ciphertext.len() {
            return Err(UiError::LiveMesh("trailing bytes in FramedTunnelCodec frame".into()));
        }
        if !guard.contains_key(&key_tag) && guard.len() >= STEALTH_CODEC_MAX_REPLAY_WINDOWS {
            if let Some(evict_k) = guard.keys().next().copied() {
                guard.remove(&evict_k);
            }
        }
        guard.insert(key_tag, candidate_rw);
        Ok(out)
    }
}

/// Orthogonal overlay next-hop router completely ignorant of `SecureLinkCodec`.
pub trait OverlayRouter: Send + Sync {
    /// Human-readable router identifier.
    fn router_name(&self) -> &'static str;

    /// Record or update a route to `dest` via `next_hop` with path `metric`.
    fn record_peer_route(&mut self, dest: [u8; 32], next_hop: [u8; 32], metric: u32);

    /// Withdraw any route to `dest`.
    fn withdraw_peer_route(&mut self, dest: [u8; 32]);

    /// Resolve the next-hop peer ID for `dest`.
    fn resolve_next_hop(&self, dest: [u8; 32]) -> Option<[u8; 32]>;

    /// Number of active destinations in this routing table.
    fn route_count(&self) -> usize;
}

/// BGP-metric overlay router backed by `mycelium_bgp::compute_med` and deterministic
/// lowest-MED route selection.
#[derive(Debug, Default, Clone)]
pub struct BgpOverlayRouter {
    routes: BTreeMap<[u8; 32], ([u8; 32], u32)>,
}

impl BgpOverlayRouter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl OverlayRouter for BgpOverlayRouter {
    fn router_name(&self) -> &'static str {
        "mycelium-bgp-overlay-v1"
    }

    fn record_peer_route(&mut self, dest: [u8; 32], next_hop: [u8; 32], metric: u32) {
        let med = mycelium_bgp::compute_med(metric, 0, false);
        match self.routes.get(&dest) {
            Some(&(_, existing_med)) if existing_med < med => {}
            _ => {
                self.routes.insert(dest, (next_hop, med));
            }
        }
    }

    fn withdraw_peer_route(&mut self, dest: [u8; 32]) {
        self.routes.remove(&dest);
    }

    fn resolve_next_hop(&self, dest: [u8; 32]) -> Option<[u8; 32]> {
        self.routes.get(&dest).map(|&(nh, _)| nh)
    }

    fn route_count(&self) -> usize {
        self.routes.len()
    }
}

/// Central hub overlay router that routes every registered member via `hub_id`.
#[derive(Debug, Clone)]
pub struct HubOverlayRouter {
    hub_id: [u8; 32],
    members: BTreeSet<[u8; 32]>,
}

impl HubOverlayRouter {
    #[must_use]
    pub fn new(hub_id: [u8; 32]) -> Self {
        Self {
            hub_id,
            members: BTreeSet::new(),
        }
    }
}

impl OverlayRouter for HubOverlayRouter {
    fn router_name(&self) -> &'static str {
        "central-hub-overlay-v1"
    }

    fn record_peer_route(&mut self, dest: [u8; 32], _next_hop: [u8; 32], _metric: u32) {
        self.members.insert(dest);
    }

    fn withdraw_peer_route(&mut self, dest: [u8; 32]) {
        self.members.remove(&dest);
    }

    fn resolve_next_hop(&self, dest: [u8; 32]) -> Option<[u8; 32]> {
        self.members.contains(&dest).then_some(self.hub_id)
    }

    fn route_count(&self) -> usize {
        self.members.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::transport::{MAX_SYNC_FRAME_DECOMPRESSED_BYTES, decode_sync_frame_wire};
    use crate::verified_kernels::{
        MAX_RELAY_PKTS_PER_SEC, authorize_pre_decompression_wire_frame,
        authorize_social_relay_forward, compute_social_relay_plan,
    };

    fn peer(tag: u8) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[0] = tag;
        id[15] = tag.wrapping_mul(17);
        id[31] = tag.wrapping_mul(31);
        id
    }

    fn test_key(seed: u8) -> [u8; 32] {
        let mut k = [seed; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(13));
        }
        k
    }

    fn pattern_payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i % 251) as u8).wrapping_add((i >> 8) as u8))
            .collect()
    }

    // -----------------------------------------------------------------------
    // 1. Orthogonal Codec & Router Combinator Harness
    // -----------------------------------------------------------------------

    struct RoutedSealedChannel<C: SecureLinkCodec, R: OverlayRouter> {
        codec: C,
        router: R,
        link_keys: BTreeMap<[u8; 32], [u8; 32]>,
        tx_seq: BTreeMap<[u8; 32], u64>,
    }

    impl<C: SecureLinkCodec, R: OverlayRouter> RoutedSealedChannel<C, R> {
        fn new(codec: C, router: R) -> Self {
            Self {
                codec,
                router,
                link_keys: BTreeMap::new(),
                tx_seq: BTreeMap::new(),
            }
        }

        fn install_link_key(&mut self, next_hop: [u8; 32], key: [u8; 32]) {
            self.link_keys.insert(next_hop, key);
            self.tx_seq.entry(next_hop).or_insert(1);
        }

        fn seal_routed_payload(
            &mut self,
            dest: [u8; 32],
            plaintext: &[u8],
        ) -> Result<([u8; 32], u64, Vec<u8>), UiError> {
            let nh = self
                .router
                .resolve_next_hop(dest)
                .ok_or_else(|| UiError::LiveMesh("no overlay route to destination".into()))?;
            let key = *self
                .link_keys
                .get(&nh)
                .ok_or_else(|| UiError::LiveMesh("missing session key for next-hop".into()))?;
            let seq = *self.tx_seq.get(&nh).unwrap_or(&1);
            let stride = plaintext.len().div_ceil(STEALTH_CODEC_CHUNK_BYTES).max(1) as u64;
            self.tx_seq.insert(nh, seq.saturating_add(stride));
            let sealed = self.codec.seal_frame(&key, seq, plaintext)?;
            Ok((nh, seq, sealed))
        }

        fn open_routed_payload(
            &self,
            next_hop: [u8; 32],
            seq: u64,
            sealed: &[u8],
        ) -> Result<Vec<u8>, UiError> {
            let key = *self
                .link_keys
                .get(&next_hop)
                .ok_or_else(|| UiError::LiveMesh("missing rx session key for next-hop".into()))?;
            self.codec.open_frame(&key, seq, sealed)
        }
    }

    fn verify_codec_router_orthogonality<C: SecureLinkCodec, R: OverlayRouter>(
        codec: C,
        router: R,
        expected_hub_override: Option<[u8; 32]>,
    ) {
        let mut ch = RoutedSealedChannel::new(codec, router);
        let dest_a = peer(0xA1);
        let dest_b = peer(0xB2);
        let nh_fast = peer(0x11);
        let nh_slow = peer(0x22);
        let key_fast = test_key(0x33);
        let key_slow = test_key(0x44);

        ch.install_link_key(nh_fast, key_fast);
        ch.install_link_key(nh_slow, key_slow);
        if let Some(hub) = expected_hub_override {
            ch.install_link_key(hub, test_key(0x55));
        }

        ch.router.record_peer_route(dest_a, nh_slow, 120);
        ch.router.record_peer_route(dest_a, nh_fast, 12);
        ch.router.record_peer_route(dest_b, nh_slow, 45);

        assert_eq!(ch.router.route_count(), 2);

        for size in [0usize, 1, 64, 1_199, 1_200, 1_201, 3_900] {
            let pt = pattern_payload(size, (size & 0xFF) as u8);
            let (chosen_nh, seq, wire) = ch
                .seal_routed_payload(dest_a, &pt)
                .expect("seal routed payload");
            if let Some(hub) = expected_hub_override {
                assert_eq!(chosen_nh, hub);
            } else {
                assert_eq!(chosen_nh, nh_fast);
            }
            let opened = ch
                .open_routed_payload(chosen_nh, seq, &wire)
                .expect("open routed payload");
            assert_eq!(opened, pt);
        }

        let (chosen_b, seq_b, wire_b) = ch
            .seal_routed_payload(dest_b, b"orthogonality-b")
            .expect("seal dest_b");
        if let Some(hub) = expected_hub_override {
            assert_eq!(chosen_b, hub);
        } else {
            assert_eq!(chosen_b, nh_slow);
        }
        assert_eq!(
            ch.open_routed_payload(chosen_b, seq_b, &wire_b)
                .expect("open dest_b"),
            b"orthogonality-b"
        );

        ch.router.withdraw_peer_route(dest_a);
        assert_eq!(ch.router.route_count(), 1);
        assert!(ch.seal_routed_payload(dest_a, b"gone").is_err());
    }

    #[test]
    fn codec_and_router_orthogonality_all_four_matrix_combinations() {
        let hub_id = peer(0xFE);
        verify_codec_router_orthogonality(StealthLinkCodec::default(), BgpOverlayRouter::new(), None);
        verify_codec_router_orthogonality(
            StealthLinkCodec::default(),
            HubOverlayRouter::new(hub_id),
            Some(hub_id),
        );
        verify_codec_router_orthogonality(FramedTunnelCodec::new(), BgpOverlayRouter::new(), None);
        verify_codec_router_orthogonality(
            FramedTunnelCodec::new(),
            HubOverlayRouter::new(hub_id),
            Some(hub_id),
        );
    }

    #[test]
    fn dynamic_trait_objects_for_codec_and_router_swap_independently() {
        let codecs: Vec<Box<dyn SecureLinkCodec>> =
            vec![Box::new(StealthLinkCodec::default()), Box::new(FramedTunnelCodec::new())];
        let mut routers: Vec<Box<dyn OverlayRouter>> = vec![
            Box::new(BgpOverlayRouter::new()),
            Box::new(HubOverlayRouter::new(peer(0xEE))),
        ];

        assert_eq!(codecs[0].codec_name(), "mycelium-stealth-envelope-v1");
        assert_eq!(codecs[1].codec_name(), "framed-tunnel");
        assert_eq!(routers[0].router_name(), "mycelium-bgp-overlay-v1");
        assert_eq!(routers[1].router_name(), "central-hub-overlay-v1");

        let dest = peer(0x10);
        let nh = peer(0x20);
        for router in &mut routers {
            router.record_peer_route(dest, nh, 10);
            assert!(router.resolve_next_hop(dest).is_some());
            assert_eq!(router.route_count(), 1);
        }

        let key = test_key(0x77);
        let pt = b"dynamic-dispatch-payload";
        for codec in &codecs {
            let ct = codec.seal_frame(&key, 42, pt).expect("seal");
            let dec = codec.open_frame(&key, 42, &ct).expect("open");
            assert_eq!(dec, pt);
        }
    }

    // -----------------------------------------------------------------------
    // 2. StealthLinkCodec Unit Tests
    // -----------------------------------------------------------------------

    #[test]
    fn stealth_codec_roundtrips_empty_single_and_multi_chunk_payloads() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0x01);

        let sizes = [
            0usize, 1, 2, 16, 127, 512, 1_199, 1_200, 1_201, 2_399, 2_400, 2_401, 5_000, 12_345,
        ];
        for (i, &sz) in sizes.iter().enumerate() {
            let pt = pattern_payload(sz, (i as u8).wrapping_mul(19));
            let seq = (i as u64) * 100 + 7;
            let sealed = codec.seal_frame(&key, seq, &pt).expect("stealth seal");
            assert!(sealed.len() >= 7);
            assert_eq!(&sealed[..3], &[0x53, 0x4c, 0x01]);
            let expected_chunks = if sz == 0 {
                1u32
            } else {
                sz.div_ceil(1_200) as u32
            };
            let wire_chunks = u32::from_be_bytes(sealed[3..7].try_into().unwrap());
            assert_eq!(wire_chunks, expected_chunks);

            let opened = codec.open_frame(&key, seq, &sealed).expect("stealth open");
            assert_eq!(opened, pt, "roundtrip mismatch at size {sz}");
        }
    }

    #[test]
    fn stealth_codec_rejects_wrong_key_and_wrong_sequence() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0x12);
        let wrong_key = test_key(0x13);
        let pt = pattern_payload(2_500, 0xAA);
        let sealed = codec.seal_frame(&key, 50, &pt).expect("seal");

        assert!(codec.open_frame(&wrong_key, 50, &sealed).is_err());
        assert!(codec.open_frame(&key, 49, &sealed).is_err());
        assert!(codec.open_frame(&key, 51, &sealed).is_err());
        assert!(codec.open_frame(&key, 0, &sealed).is_err());
        assert!(codec.open_frame(&key, u64::MAX, &sealed).is_err());
    }

    #[test]
    fn stealth_codec_rejects_malformed_headers_truncations_and_trailing_bytes() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0x25);
        let sealed = codec
            .seal_frame(&key, 9, &pattern_payload(1_500, 0x5A))
            .expect("seal");

        // Short / invalid magic headers.
        assert!(codec.open_frame(&key, 9, &[]).is_err());
        assert!(codec.open_frame(&key, 9, &[0x53, 0x4c, 0x01]).is_err());
        assert!(codec.open_frame(&key, 9, &sealed[..6]).is_err());

        let mut bad_magic = sealed.clone();
        bad_magic[0] ^= 0x01;
        assert!(codec.open_frame(&key, 9, &bad_magic).is_err());

        let mut bad_ver = sealed.clone();
        bad_ver[2] = 0x02;
        assert!(codec.open_frame(&key, 9, &bad_ver).is_err());

        // Count mismatch (claiming more or fewer chunks).
        let mut count_too_small = sealed.clone();
        count_too_small[3..7].copy_from_slice(&1u32.to_be_bytes());
        assert!(codec.open_frame(&key, 9, &count_too_small).is_err());

        let mut count_too_large = sealed.clone();
        count_too_large[3..7].copy_from_slice(&3u32.to_be_bytes());
        assert!(codec.open_frame(&key, 9, &count_too_large).is_err());

        let mut zero_count = sealed.clone();
        zero_count[3..7].copy_from_slice(&0u32.to_be_bytes());
        assert!(codec.open_frame(&key, 9, &zero_count).is_err());

        // Truncation at every prefix length strictly shorter than `sealed.len()`.
        for trunc_len in 7..sealed.len() {
            assert!(
                codec.open_frame(&key, 9, &sealed[..trunc_len]).is_err(),
                "expected truncation failure at len {trunc_len}"
            );
        }

        // Trailing garbage byte.
        let mut trailing = sealed.clone();
        trailing.push(0x00);
        assert!(codec.open_frame(&key, 9, &trailing).is_err());

        // Inflated chunk length prefix.
        let mut bad_chunk_len = sealed.clone();
        let orig_len = u16::from_be_bytes([bad_chunk_len[7], bad_chunk_len[8]]);
        bad_chunk_len[7..9].copy_from_slice(&(orig_len + 1).to_be_bytes());
        assert!(codec.open_frame(&key, 9, &bad_chunk_len).is_err());
    }

    #[test]
    fn stealth_codec_rejects_every_single_byte_bitflip_inside_envelope() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0x66);
        let pt = b"header-protection-and-aead-integrity-check";
        let sealed = codec.seal_frame(&key, 777, pt).expect("seal");

        // Bytes 9..sealed.len() comprise the entire StealthEnvelope (masked header + ciphertext + tag).
        for byte_idx in 9..sealed.len() {
            for bit in [0x01u8, 0x10u8, 0x80u8] {
                let mut mutated = sealed.clone();
                mutated[byte_idx] ^= bit;
                assert!(
                    codec.open_frame(&key, 777, &mutated).is_err(),
                    "bitflip at byte {byte_idx} (mask {bit:#x}) was not rejected"
                );
            }
        }
    }

    #[test]
    fn stealth_codec_handles_u64_max_near_saturation_without_panicking() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0x9A);
        let pt = pattern_payload(300, 0x11);
        let sealed = codec.seal_frame(&key, u64::MAX - 5, &pt).expect("seal");
        let opened = codec
            .open_frame(&key, u64::MAX - 5, &sealed)
            .expect("open");
        assert_eq!(opened, pt);
        // Replaying the same sequence on the same codec instance must fail.
        assert!(codec.open_frame(&key, u64::MAX - 5, &sealed).is_err());

        // Multi-chunk when nonce_seq overflows u64 must reject instead of reusing nonce u64::MAX.
        let big_pt = pattern_payload(2_500, 0x22);
        assert!(codec.seal_frame(&key, u64::MAX - 1, &big_pt).is_err());
        let valid_codec = StealthLinkCodec::default();
        let sealed_big = valid_codec.seal_frame(&key, u64::MAX - 2, &big_pt).expect("exact fit");
        let opened_big = valid_codec
            .open_frame(&key, u64::MAX - 2, &sealed_big)
            .expect("open exact fit");
        assert_eq!(opened_big, big_pt);
    }

    // -----------------------------------------------------------------------
    // 3. FramedTunnelCodec Unit Tests
    // -----------------------------------------------------------------------

    #[test]
    fn framed_tunnel_codec_roundtrips_various_sizes_and_nonces() {
        let codec = FramedTunnelCodec::new();
        let key = test_key(0x3B);

        for (idx, sz) in [0usize, 1, 15, 16, 17, 255, 1_024, 4_096, 16_384]
            .iter()
            .enumerate()
        {
            let pt = pattern_payload(*sz, (idx as u8).wrapping_mul(31));
            let seq = (idx as u64) * 1_000_003 + 1;
            let sealed = codec.seal_frame(&key, seq, &pt).expect("tunnel seal");
            assert!(!sealed.starts_with(b"MYCTUN1\0"));
            let sealed_again = codec.seal_frame(&key, seq, &pt).expect("tunnel seal randomized");
            assert_ne!(sealed, sealed_again, "same (key, seq, pt) must use fresh random salt");

            let opened = codec.open_frame(&key, seq, &sealed).expect("tunnel open");
            assert_eq!(opened, pt);
            assert!(
                codec.open_frame(&key, seq, &sealed).is_err(),
                "replaying same seq on stateful FramedTunnelCodec must fail"
            );
            assert!(
                codec.open_frame(&key, seq, &sealed_again).is_err(),
                "reusing same seq on stateful FramedTunnelCodec must fail"
            );
            assert_eq!(
                FramedTunnelCodec::new()
                    .open_frame(&key, seq, &sealed_again)
                    .expect("fresh codec open 2"),
                pt
            );
        }
    }

    #[test]
    fn framed_tunnel_codec_rejects_every_byte_mutation_and_header_tamper() {
        let codec = FramedTunnelCodec::new();
        let key = test_key(0x7C);
        let wrong_key = test_key(0x7D);
        let pt = b"framed-tunnel-aad-and-nonce-binding-verification";
        let sealed = codec.seal_frame(&key, 123_456, pt).expect("seal");

        assert!(codec.open_frame(&wrong_key, 123_456, &sealed).is_err());
        assert!(codec.open_frame(&key, 123_455, &sealed).is_err());
        assert!(codec.open_frame(&key, 123_457, &sealed).is_err());

        for idx in 0..sealed.len() {
            let mut mutated = sealed.clone();
            mutated[idx] ^= 0x40;
            assert!(
                codec.open_frame(&key, 123_456, &mutated).is_err(),
                "tunnel mutation at byte {idx} must fail"
            );
        }

        for trunc in 0..sealed.len() {
            assert!(
                codec.open_frame(&key, 123_456, &sealed[..trunc]).is_err(),
                "tunnel truncation at {trunc} must fail"
            );
        }

        let mut extended = sealed.clone();
        extended.push(0xFF);
        assert!(codec.open_frame(&key, 123_456, &extended).is_err());
    }

    #[test]
    fn stealth_and_tunnel_wire_formats_are_mutually_incompatible() {
        let key = test_key(0x88);
        let pt = b"cross-codec-rejection";
        let stealth_codec = StealthLinkCodec::default();
        let stealth_wire = stealth_codec.seal_frame(&key, 5, pt).expect("stealth");
        let tunnel_wire = FramedTunnelCodec.seal_frame(&key, 5, pt).expect("tunnel");

        assert!(FramedTunnelCodec.open_frame(&key, 5, &stealth_wire).is_err());
        assert!(stealth_codec.open_frame(&key, 5, &tunnel_wire).is_err());
    }

    // -----------------------------------------------------------------------
    // 4. ReplayWindow65536 Sliding Window, Boundary & Header Protection Tests
    // -----------------------------------------------------------------------

    #[test]
    fn replay_window_65536_rejects_duplicates_and_enforces_sliding_boundaries() {
        let key = test_key(0x51);
        let k_hp = derive_hp_key(&key);
        let sid = 0x1122_3344_5566_7788u64;
        let mut rw = ReplayWindow65536::new();

        // First packet at seq 10 succeeds; duplicate fails.
        let env10 =
            encode_stealth_envelope(&key, &k_hp, sid, 10, FrameType::PeerDerpCell, b"p10", 0, None)
                .expect("enc 10");
        let dec10 = decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env10)
            .expect("first 10 ok");
        assert_eq!(dec10.pkt_counter, 10);
        assert_eq!(dec10.inner_payload, b"p10");
        assert!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env10).is_err(),
            "duplicate seq 10 must fail"
        );

        // Out-of-order packets behind top (seq 10) within window succeed once.
        for seq in [0u64, 1, 5, 9] {
            let env = encode_stealth_envelope(
                &key,
                &k_hp,
                sid,
                seq,
                FrameType::PeerDerpCell,
                b"ooo",
                0,
                None,
            )
            .expect("enc ooo");
            let dec = decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env)
                .expect("ooo within window ok");
            assert_eq!(dec.pkt_counter, seq);
            assert!(
                decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env).is_err(),
                "replay of ooo seq {seq} must fail"
            );
        }

        // Jump forward by 65_536 from 10 -> 65_546? Actually let's jump to 65_546:
        // Previously seen: 0, 1, 5, 9, 10. Unseen: 11 (diff = 65_535) and 8 (diff = 65_538) and 2 (diff = 65_544).
        // Let's also test an unseen seq at exact 65_536 distance: jump to 65_547 so unseen seq 11 has diff=65_536 and seq 12 has diff=65_535!
        let env_top = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            65_547,
            FrameType::PeerDerpCell,
            b"top",
            0,
            None,
        )
        .expect("enc top");
        let dec_top = decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_top)
            .expect("jump to 65547 ok");
        assert_eq!(dec_top.pkt_counter, 65_547);

        // Exact 65,536-gap jump behind top (65_547 - 65_536 = 11) MUST be rejected as stale!
        let env_stale_exact = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            11,
            FrameType::PeerDerpCell,
            b"stale11",
            0,
            None,
        )
        .expect("enc 11");
        assert!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_stale_exact).is_err(),
            "seq at exact 65536 distance behind top must be rejected"
        );

        // Older seqs (e.g. 2, 10) also rejected.
        let env_stale_2 = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            2,
            FrameType::PeerDerpCell,
            b"stale2",
            0,
            None,
        )
        .expect("enc 2");
        assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_stale_2).is_err());
        assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env10).is_err());

        // Seq at exact 65,535 distance behind top (65_547 - 65_535 = 12) is the oldest valid slot!
        let env_boundary_ok = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            12,
            FrameType::PeerDerpCell,
            b"edge12",
            0,
            None,
        )
        .expect("enc 12");
        let dec_edge = decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_boundary_ok)
            .expect("seq at 65535 distance behind top should be accepted");
        assert_eq!(dec_edge.pkt_counter, 12);
        // And replaying that boundary slot is rejected.
        assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_boundary_ok).is_err());
    }

    #[test]
    fn replay_window_65536_large_jumps_and_corrupted_header_protection_do_not_advance_window() {
        let key = test_key(0x61);
        let k_hp = derive_hp_key(&key);
        let sid = 0xDEAD_BEEF_CAFE_0001u64;
        let mut rw = ReplayWindow65536::new();

        // Advance to seq 100.
        let env100 =
            encode_stealth_envelope(&key, &k_hp, sid, 100, FrameType::PeerDerpCell, b"100", 0, None)
                .expect("enc 100");
        decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env100).expect("100 ok");

        // Create a high-counter packet (seq 200_000) and corrupt its header/ciphertext.
        // Crucially, failed authentication MUST NOT poison `rw` by advancing `top` to 200_000!
        let env200k = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            200_000,
            FrameType::PeerDerpCell,
            b"200k",
            0,
            None,
        )
        .expect("enc 200k");
        for flip_pos in [0usize, 1, 8, env200k.len() / 2, env200k.len() - 1] {
            let mut corrupted = env200k.clone();
            corrupted[flip_pos] ^= 0x81;
            assert!(
                decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &corrupted).is_err(),
                "corrupted envelope at {flip_pos} must fail"
            );
        }

        // Wrong session_id or wrong k_hp must fail and not advance window.
        let wrong_hp = derive_hp_key(&test_key(0x62));
        assert!(decode_stealth_envelope(&key, &wrong_hp, sid, None, &mut rw, &env200k).is_err());
        assert!(decode_stealth_envelope(&key, &k_hp, sid ^ 1, None, &mut rw, &env200k).is_err());

        // Prove window did NOT advance to 200_000: seq 101 and seq 99 still succeed!
        let env99 =
            encode_stealth_envelope(&key, &k_hp, sid, 99, FrameType::PeerDerpCell, b"99", 0, None)
                .expect("enc 99");
        let env101 = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            101,
            FrameType::PeerDerpCell,
            b"101",
            0,
            None,
        )
        .expect("enc 101");
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env99)
                .expect("99 still valid")
                .pkt_counter,
            99
        );
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env101)
                .expect("101 still valid")
                .pkt_counter,
            101
        );

        // Now authentic 200_000 advances window, evicting seq 102 and admitting 200_000 - 65_535.
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env200k)
                .expect("authentic 200k ok")
                .pkt_counter,
            200_000
        );
        let env102 = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            102,
            FrameType::PeerDerpCell,
            b"102",
            0,
            None,
        )
        .expect("enc 102");
        assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env102).is_err());

        let boundary_valid = 200_000u64 - 65_535;
        let env_bv = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            boundary_valid,
            FrameType::PeerDerpCell,
            b"bv",
            0,
            None,
        )
        .expect("enc bv");
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_bv)
                .expect("boundary valid ok")
                .pkt_counter,
            boundary_valid
        );
    }

    #[test]
    fn replay_window_65536_sliding_increment_across_1024_word_boundaries() {
        let key = test_key(0x49);
        let k_hp = derive_hp_key(&key);
        let sid = 0x55AA_55AA_0000_1234u64;
        let mut rw = ReplayWindow65536::new();

        // Step across multiple 64-bit word boundaries and verify interleaved backlog acceptance.
        let mut accepted = Vec::new();
        for step in (0u64..1_024).step_by(16) {
            let top = step + 200;
            let env = encode_stealth_envelope(
                &key,
                &k_hp,
                sid,
                top,
                FrameType::PeerDerpCell,
                b"step",
                0,
                None,
            )
            .expect("enc");
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env).expect("step ok");
            accepted.push(top);
        }

        // Fill in missing odd offsets behind top=1208 within [1000..1200]
        for fill in 1_001u64..1_050 {
            if accepted.contains(&fill) {
                continue;
            }
            let env = encode_stealth_envelope(
                &key,
                &k_hp,
                sid,
                fill,
                FrameType::PeerDerpCell,
                b"fill",
                0,
                None,
            )
            .expect("enc fill");
            assert_eq!(
                decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env)
                    .expect("unseen fill within window")
                    .pkt_counter,
                fill
            );
            assert!(
                decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env).is_err(),
                "second attempt at {fill} must fail"
            );
        }
    }

    // -----------------------------------------------------------------------
    // 5. BgpOverlayRouter vs HubOverlayRouter, Flap Dampening, TTL & Revocation
    // -----------------------------------------------------------------------

    #[test]
    fn bgp_overlay_router_selects_lowest_med_and_ignores_worse_paths() {
        let mut bgp = BgpOverlayRouter::new();
        assert_eq!(bgp.router_name(), "mycelium-bgp-overlay-v1");
        assert_eq!(bgp.route_count(), 0);

        let dest = peer(0xD1);
        let nh_high = peer(0x01);
        let nh_mid = peer(0x02);
        let nh_low = peer(0x03);
        let nh_tie = peer(0x04);

        assert_eq!(bgp.resolve_next_hop(dest), None);

        bgp.record_peer_route(dest, nh_high, 250);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh_high));
        assert_eq!(bgp.route_count(), 1);

        // Better metric (lower MED) replaces existing next_hop.
        bgp.record_peer_route(dest, nh_mid, 80);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh_mid));

        // Worse metric does NOT displace better route.
        bgp.record_peer_route(dest, nh_high, 200);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh_mid));

        // Strict best metric wins.
        bgp.record_peer_route(dest, nh_low, 15);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh_low));

        // Equal metric updates (since guard is `existing_med < med`).
        bgp.record_peer_route(dest, nh_tie, 15);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh_tie));

        // Consistency check against mycelium_bgp::compute_med.
        assert!(
            mycelium_bgp::compute_med(15, 0, false) < mycelium_bgp::compute_med(80, 0, false)
        );
        assert!(
            mycelium_bgp::compute_med(80, 0, false) < mycelium_bgp::compute_med(250, 0, false)
        );

        bgp.withdraw_peer_route(dest);
        assert_eq!(bgp.resolve_next_hop(dest), None);
        assert_eq!(bgp.route_count(), 0);
    }

    #[test]
    fn hub_overlay_router_routes_all_members_through_hub_and_handles_withdrawals() {
        let hub_id = peer(0xF0);
        let mut hub = HubOverlayRouter::new(hub_id);
        assert_eq!(hub.router_name(), "central-hub-overlay-v1");
        assert_eq!(hub.route_count(), 0);

        let members: Vec<[u8; 32]> = (1u8..=25).map(peer).collect();
        for (i, &m) in members.iter().enumerate() {
            // Even when arbitrary next_hop or high metric is passed, hub routes via `hub_id`.
            hub.record_peer_route(m, peer(i as u8 + 100), (i as u32) * 50);
            assert_eq!(hub.resolve_next_hop(m), Some(hub_id));
        }
        assert_eq!(hub.route_count(), 25);

        // Duplicate registration is idempotent.
        hub.record_peer_route(members[0], peer(0xAA), 1);
        assert_eq!(hub.route_count(), 25);

        // Withdrawals remove only the specified destination.
        hub.withdraw_peer_route(members[5]);
        assert_eq!(hub.resolve_next_hop(members[5]), None);
        assert_eq!(hub.route_count(), 24);
        assert_eq!(hub.resolve_next_hop(members[6]), Some(hub_id));

        // Unknown destination resolves to None.
        assert_eq!(hub.resolve_next_hop(peer(0xFE)), None);
    }

    #[test]
    fn bgp_route_flap_dampening_and_revoked_next_hop_failover_simulation() {
        // Model flap dampening + revoked next-hop exclusion layered orthogonally around OverlayRouter.
        struct DampenedOverlaySupervisor<R: OverlayRouter> {
            router: R,
            revoked_peers: BTreeSet<[u8; 32]>,
            flap_penalty: BTreeMap<[u8; 32], u32>,
            suppressed_until_tick: BTreeMap<[u8; 32], u64>,
            candidates: BTreeMap<[u8; 32], Vec<([u8; 32], u32)>>,
        }

        impl<R: OverlayRouter> DampenedOverlaySupervisor<R> {
            fn new(router: R) -> Self {
                Self {
                    router,
                    revoked_peers: BTreeSet::new(),
                    flap_penalty: BTreeMap::new(),
                    suppressed_until_tick: BTreeMap::new(),
                    candidates: BTreeMap::new(),
                }
            }

            fn announce(&mut self, tick: u64, dest: [u8; 32], next_hop: [u8; 32], metric: u32) {
                if self.revoked_peers.contains(&dest) || self.revoked_peers.contains(&next_hop) {
                    return;
                }
                let list = self.candidates.entry(dest).or_default();
                if let Some(slot) = list.iter_mut().find(|(nh, _)| *nh == next_hop) {
                    slot.1 = metric;
                } else {
                    list.push((next_hop, metric));
                }
                if self
                    .suppressed_until_tick
                    .get(&dest)
                    .is_some_and(|&until| tick < until)
                {
                    return;
                }
                self.recompute_active_route(dest);
            }

            fn withdraw_flap(&mut self, tick: u64, dest: [u8; 32], flap_nh: [u8; 32]) {
                if let Some(list) = self.candidates.get_mut(&dest) {
                    list.retain(|(nh, _)| *nh != flap_nh);
                }
                let penalty = self.flap_penalty.entry(dest).or_insert(0);
                *penalty = penalty.saturating_add(1_000);
                if *penalty >= 3_000 {
                    // Suppress flapping destination for 20 ticks.
                    self.suppressed_until_tick.insert(dest, tick + 20);
                    self.router.withdraw_peer_route(dest);
                    return;
                }
                self.recompute_active_route(dest);
            }

            fn revoke_next_hop(&mut self, revoked_nh: [u8; 32]) {
                self.revoked_peers.insert(revoked_nh);
                let affected: Vec<[u8; 32]> = self.candidates.keys().copied().collect();
                for dest in affected {
                    if let Some(list) = self.candidates.get_mut(&dest) {
                        list.retain(|(nh, _)| *nh != revoked_nh);
                    }
                    self.recompute_active_route(dest);
                }
            }

            fn recompute_active_route(&mut self, dest: [u8; 32]) {
                self.router.withdraw_peer_route(dest);
                if let Some(list) = self.candidates.get(&dest) {
                    for &(nh, metric) in list {
                        if !self.revoked_peers.contains(&nh) {
                            self.router.record_peer_route(dest, nh, metric);
                        }
                    }
                }
            }
        }

        let mut sup = DampenedOverlaySupervisor::new(BgpOverlayRouter::new());
        let dest = peer(0xA0);
        let nh_primary = peer(0x01);
        let nh_backup = peer(0x02);
        let nh_tertiary = peer(0x03);

        // Install primary (metric 10), backup (metric 40), tertiary (metric 90).
        sup.announce(1, dest, nh_primary, 10);
        sup.announce(1, dest, nh_backup, 40);
        sup.announce(1, dest, nh_tertiary, 90);
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_primary));

        // Revoking `nh_primary` must immediately exclude it and fail over to `nh_backup`.
        sup.revoke_next_hop(nh_primary);
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_backup));

        // Future announcements via revoked `nh_primary` are ignored even with metric 1.
        sup.announce(2, dest, nh_primary, 1);
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_backup));

        // Repeated route flaps on `dest` trigger flap dampening suppression.
        sup.withdraw_flap(3, dest, nh_backup);
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_tertiary)); // 1000 < 3000
        sup.announce(4, dest, nh_backup, 40);
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_backup));
        sup.withdraw_flap(5, dest, nh_backup); // 2000 < 3000
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_tertiary));
        sup.announce(6, dest, nh_backup, 40);
        sup.withdraw_flap(7, dest, nh_backup); // 3000 >= 3000 -> dampened until tick 27!
        assert_eq!(sup.router.resolve_next_hop(dest), None);

        // Re-announcement during suppression window stays suppressed.
        sup.announce(15, dest, nh_backup, 20);
        assert_eq!(sup.router.resolve_next_hop(dest), None);

        // Once suppression expires at tick >= 27, route recovers cleanly.
        sup.announce(27, dest, nh_backup, 20);
        assert_eq!(sup.router.resolve_next_hop(dest), Some(nh_backup));
    }

    #[test]
    fn ttl_exhaustion_and_social_relay_forwarding_invariants() {
        // Exhaustive check over small TTL and max_ttl combinations.
        for max_ttl in 0u8..=8 {
            for ttl in 0u8..=10 {
                for already_seen in [false, true] {
                    for sender_revoked in [false, true] {
                        let out = authorize_social_relay_forward(
                            ttl,
                            max_ttl,
                            already_seen,
                            sender_revoked,
                        );
                        if ttl == 0 || ttl > max_ttl || already_seen || sender_revoked {
                            assert_eq!(out, None);
                        } else {
                            let next_ttl = out.expect("forward authorized");
                            assert_eq!(next_ttl, ttl - 1);
                            assert!(next_ttl < ttl);
                        }
                    }
                }
            }
        }

        // Verify multi-hop TTL exhaustion countdown reaches None cleanly.
        let mut cur_ttl = 4u8;
        let mut hops = 0usize;
        while let Some(next_ttl) = authorize_social_relay_forward(cur_ttl, 6, false, false) {
            hops += 1;
            cur_ttl = next_ttl;
        }
        assert_eq!(hops, 4);
        assert_eq!(cur_ttl, 0);

        // Social relay plan: unicast route uses fanout <= 1; gossip fallback bounded <= 6;
        // zero tokens / revoked sender / already seen yields fanout 0.
        let (u_fanout, u_ttl) =
            compute_social_relay_plan(true, 100, 3, MAX_RELAY_PKTS_PER_SEC, false, false);
        assert!(u_fanout <= 1);
        if u_fanout > 0 {
            assert!(u_ttl < 3);
        }
        let (g_fanout, g_ttl) =
            compute_social_relay_plan(false, 100, 3, MAX_RELAY_PKTS_PER_SEC, false, false);
        assert!(g_fanout <= 6);
        if g_fanout > 0 {
            assert!(g_ttl < 3);
        }
        let (small_fanout, small_ttl) =
            compute_social_relay_plan(false, 2, 3, MAX_RELAY_PKTS_PER_SEC, false, false);
        assert!(small_fanout <= 2);
        if small_fanout > 0 {
            assert!(small_ttl < 3);
        }
        assert_eq!(compute_social_relay_plan(true, 10, 0, 10, false, false), (0, 0));
        assert_eq!(compute_social_relay_plan(true, 10, 3, 0, false, false), (0, 0));
        assert_eq!(compute_social_relay_plan(true, 10, 3, 10, true, false), (0, 0));
        assert_eq!(compute_social_relay_plan(true, 10, 3, 10, false, true), (0, 0));
    }

    // -----------------------------------------------------------------------
    // 6. MeshSyncFrame Wire Decoding & Oversized Bomb Rejection Tests
    // -----------------------------------------------------------------------

    #[test]
    fn wire_sync_frame_decoder_and_pre_decompression_bomb_gate_reject_invalid_and_oversized() {
        const { assert!(MAX_SYNC_FRAME_DECOMPRESSED_BYTES >= 65_536) };

        // Empty, truncated, and corrupted payloads must all fail cleanly.
        assert!(decode_sync_frame_wire(&[]).is_err());
        assert!(decode_sync_frame_wire(&[0x00]).is_err());
        assert!(decode_sync_frame_wire(b"NOT_A_VALID_MYCELIUM_SYNC_FRAME").is_err());

        // Zstd magic header (0xFD2FB528 little-endian: 28 B5 2F FD) with garbage body fails.
        let fake_zstd = [0x28u8, 0xB5, 0x2F, 0xFD, 0x00, 0x00, 0xFF, 0xFF];
        assert!(decode_sync_frame_wire(&fake_zstd).is_err());

        // Valid-looking large length-prefixed bomb / oversized header patterns fail cleanly.
        let mut oversized_be = Vec::from((MAX_SYNC_FRAME_DECOMPRESSED_BYTES as u64 + 1).to_be_bytes());
        oversized_be.extend_from_slice(&[0xAA; 64]);
        assert!(decode_sync_frame_wire(&oversized_be).is_err());

        let mut oversized_le = Vec::from((MAX_SYNC_FRAME_DECOMPRESSED_BYTES as u64 + 1).to_le_bytes());
        oversized_le.extend_from_slice(&[0xBB; 64]);
        assert!(decode_sync_frame_wire(&oversized_le).is_err());

        // Pre-decompression verified gate:
        // 1. Unauthenticated frames MUST ALWAYS be rejected regardless of size.
        for sz in [0usize, 1, 64, 1_024, 65_536, MAX_SYNC_FRAME_DECOMPRESSED_BYTES] {
            assert!(!authorize_pre_decompression_wire_frame(
                false,
                sz,
                MAX_SYNC_FRAME_DECOMPRESSED_BYTES
            ));
        }
        // 2. Empty or extreme oversized decompression bombs MUST ALWAYS be rejected even if authenticated.
        assert!(!authorize_pre_decompression_wire_frame(
            true,
            0,
            MAX_SYNC_FRAME_DECOMPRESSED_BYTES
        ));
        assert!(!authorize_pre_decompression_wire_frame(
            true,
            usize::MAX,
            MAX_SYNC_FRAME_DECOMPRESSED_BYTES
        ));
        assert!(!authorize_pre_decompression_wire_frame(
            true,
            MAX_SYNC_FRAME_DECOMPRESSED_BYTES.saturating_mul(2),
            MAX_SYNC_FRAME_DECOMPRESSED_BYTES
        ));
        // 3. Reasonable authenticated frame passes.
        assert!(authorize_pre_decompression_wire_frame(true, 128, 1_024));
    }

    // -----------------------------------------------------------------------
    // 7. FrameTransport / PeerDirectory / MeshEndpointControl / CapsuleTransport
    // -----------------------------------------------------------------------

    struct MockCapsuleTransport {
        peer_id: [u8; 32],
        ek: Vec<u8>,
        peers: Mutex<Vec<ConnectedPeerInfo>>,
        revoked: Mutex<Vec<[u8; 32]>>,
        removed_friends: Mutex<Vec<[u8; 32]>>,
        handle: Mutex<String>,
        clock_offset_ms: AtomicI64,
        wakes: AtomicUsize,
    }

    impl MockCapsuleTransport {
        fn new(tag: u8) -> Self {
            Self {
                peer_id: peer(tag),
                ek: vec![tag; 32],
                peers: Mutex::new(Vec::new()),
                revoked: Mutex::new(Vec::new()),
                removed_friends: Mutex::new(Vec::new()),
                handle: Mutex::new(format!("@peer{tag}.myc")),
                clock_offset_ms: AtomicI64::new(0),
                wakes: AtomicUsize::new(0),
            }
        }
    }

    impl FrameTransport for MockCapsuleTransport {
        fn local_peer_id(&self) -> [u8; 32] {
            self.peer_id
        }

        fn local_static_kem_ek(&self) -> Vec<u8> {
            self.ek.clone()
        }

        fn peer_static_kem_ek<'a>(
            &'a self,
            _peer_id: &'a [u8; 32],
        ) -> BoxFuture<'a, Option<Vec<u8>>> {
            Box::pin(async { None })
        }

        fn connected_peers(&self) -> BoxFuture<'_, Vec<ConnectedPeerInfo>> {
            Box::pin(async { self.peers.lock().unwrap().clone() })
        }

        fn send_frame_to<'a>(
            &'a self,
            _target_peer_id: [u8; 32],
            _frame: &'a MeshSyncFrame,
        ) -> BoxFuture<'a, Result<(), UiError>> {
            Box::pin(async { Ok(()) })
        }

        fn broadcast_frame_except<'a>(
            &'a self,
            _frame: &'a MeshSyncFrame,
            exclude: &'a [[u8; 32]],
        ) -> BoxFuture<'a, Result<usize, UiError>> {
            Box::pin(async move {
                let count = self
                    .peers
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|p| !exclude.contains(&p.peer_id))
                    .count();
                Ok(count)
            })
        }

        fn connect_with_ticket<'a>(
            &'a self,
            ticket: &'a LivePairTicket,
        ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
            Box::pin(async move {
                let info = ConnectedPeerInfo {
                    peer_id: ticket.peer_id_array(),
                    handle: ticket.handle.clone(),
                    display_name: ticket.display_name.clone(),
                    sig_vk: vec![0x99; 32],
                    udp_addr: ticket.udp_addr.clone(),
                    root_id: None,
                };
                self.peers.lock().unwrap().push(info.clone());
                Ok(info)
            })
        }

        fn connect_soft_bridge<'a>(
            &'a self,
            ticket: &'a LivePairTicket,
        ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
            self.connect_with_ticket(ticket)
        }

        fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, String), UiError>> {
            Box::pin(async {
                let ticket = LivePairTicket {
                    udp_addr: "127.0.0.1:42819".to_string(),
                    peer_id: self.peer_id.to_vec(),
                    handle: self.handle.lock().unwrap().clone(),
                    display_name: String::new(),
                    ek_blake3_pin: blake3::hash(&self.ek).as_bytes().to_vec(),
                    invite_psk: vec![0x55; 32],
                    candidates: Vec::new(),
                    bridges: Vec::new(),
                };
                let uri = ticket.encode_uri()?;
                Ok((ticket, uri))
            })
        }

        fn disconnect_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.peers.lock().unwrap().retain(|p| p.peer_id != peer_id);
            })
        }

        fn revoke_peer(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.revoked.lock().unwrap().push(peer_id);
                self.peers.lock().unwrap().retain(|p| p.peer_id != peer_id);
            })
        }

        fn remove_known_friend(&self, peer_id: [u8; 32]) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.removed_friends.lock().unwrap().push(peer_id);
            })
        }

        fn set_local_handle(&self, handle: String) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                *self.handle.lock().unwrap() = handle;
            })
        }

        fn set_mesh_clock_offset_ms(&self, offset_ms: i64) {
            self.clock_offset_ms.store(offset_ms, Ordering::Relaxed);
        }

        fn wake_known_friends_once(&self) -> BoxFuture<'_, usize> {
            Box::pin(async move {
                self.wakes.fetch_add(1, Ordering::Relaxed);
                self.peers.lock().unwrap().len()
            })
        }
    }

    impl PeerDirectory for MockCapsuleTransport {}
    impl MeshEndpointControl for MockCapsuleTransport {}

    #[tokio::test]
    async fn capsule_transport_blanket_impl_and_trait_defaults_work_end_to_end() {
        let mock = Arc::new(MockCapsuleTransport::new(0x42));
        let node: Arc<dyn CapsuleTransport> = Arc::clone(&mock) as Arc<dyn CapsuleTransport>;
        assert_eq!(node.local_peer_id(), peer(0x42));
        assert_eq!(node.local_static_kem_ek(), vec![0x42u8; 32]);
        assert!(node.local_static_kem_keypair().is_none());
        assert!(node.peer_static_kem_ek(&peer(0x01)).await.is_none());
        assert!(node.connected_peers().await.is_empty());

        // Default MeshEndpointControl methods
        let loopback_zero = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        assert_eq!(node.local_addr(), loopback_zero);
        assert_eq!(node.advertised_addr(), loopback_zero);
        assert!(node.advertised_udp_candidates().await.is_empty());
        assert!(node.bootstrap_bridge_specs().await.is_empty());
        assert!(node.set_bootstrap_bridge_specs(vec![]).await.is_ok());
        assert!(node.active_bridge_spec_strings().await.is_empty());
        node.record_friend_bridges(peer(0x02), vec!["bridge.myc".into()])
            .await;
        assert!(node.export_friend_ticket_uris(&[]).await.is_empty());
        node.register_extra_rendezvous_tag([0x77; 32]).await;
        assert!(node.send_self_recovery_peel_probe([0x88; 32], vec![1, 2]).await.is_ok());
        node.set_relay_server_mode(true).await;

        // Default PeerDirectory methods
        assert!(node.dht_query_author([0x11; 32]).await.is_none());
        node.seed_dht_author_records(Vec::new()).await;

        // FrameTransport lifecycle
        let (ticket, uri) = node.mint_pair_ticket().await.expect("mint ticket");
        assert!(!uri.is_empty());
        node.spawn_dial_ticket_background(ticket.clone());

        let mut other_ticket = ticket.clone();
        other_ticket.peer_id = peer(0x77).to_vec();
        other_ticket.handle = "@bob.myc".to_string();
        let connected = node
            .connect_soft_bridge_background(&other_ticket)
            .await
            .expect("connect soft bridge bg");
        assert_eq!(connected.peer_id, peer(0x77));
        assert_eq!(node.connected_peers().await.len(), 1);
        assert_eq!(node.wake_known_friends_once().await, 1);
        assert_eq!(mock.wakes.load(Ordering::Relaxed), 1);

        node.set_local_handle("@alice-renamed.myc".into()).await;
        node.set_mesh_clock_offset_ms(-1_250);
        assert_eq!(mock.clock_offset_ms.load(Ordering::Relaxed), -1_250);
        let (_, updated_uri) = node.mint_pair_ticket().await.expect("mint after rename");
        assert_ne!(updated_uri, uri);

        node.revoke_peer(peer(0x77)).await;
        assert!(node.connected_peers().await.is_empty());
        assert_eq!(mock.revoked.lock().unwrap().as_slice(), &[peer(0x77)]);
        node.remove_known_friend(peer(0x77)).await;
        assert_eq!(
            mock.removed_friends.lock().unwrap().as_slice(),
            &[peer(0x77)]
        );
    }

    // -----------------------------------------------------------------------
    // 8. Large-Scale Deterministic Codec + Router Stress Matrix
    // -----------------------------------------------------------------------

    #[test]
    fn large_scale_multi_peer_bgp_and_codec_stress_matrix() {
        let mut bgp = BgpOverlayRouter::new();
        let stealth = StealthLinkCodec::default();
        let tunnel = FramedTunnelCodec::new();

        // Populate 64 destinations with 4 candidate next-hops each in varying insertion orders.
        for dest_idx in 1u8..=64 {
            let dest = peer(dest_idx);
            let mut candidates = [
                (peer(dest_idx.wrapping_add(100)), 90u32),
                (peer(dest_idx.wrapping_add(110)), 15u32),
                (peer(dest_idx.wrapping_add(120)), 240u32),
                (peer(dest_idx.wrapping_add(130)), 45u32),
            ];
            let rot = (dest_idx as usize) % 4;
            candidates.rotate_left(rot);
            for (nh, metric) in candidates {
                bgp.record_peer_route(dest, nh, metric);
            }
            // Regardless of insertion rotation, metric=15 next-hop always wins.
            assert_eq!(
                bgp.resolve_next_hop(dest),
                Some(peer(dest_idx.wrapping_add(110)))
            );
        }
        assert_eq!(bgp.route_count(), 64);

        // Seal & open 64 routed frames alternating StealthLinkCodec and FramedTunnelCodec.
        for i in 1u8..=64 {
            let dest = peer(i);
            let nh = bgp.resolve_next_hop(dest).expect("route exists");
            let mut link_key = [0u8; 32];
            link_key.copy_from_slice(&nh);
            let pt = pattern_payload((i as usize) * 47, i);
            let seq = u64::from(i) * 17;

            if i % 2 == 0 {
                let wire = stealth.seal_frame(&link_key, seq, &pt).expect("stealth seal");
                let out = stealth.open_frame(&link_key, seq, &wire).expect("stealth open");
                assert_eq!(out, pt);
                assert!(tunnel.open_frame(&link_key, seq, &wire).is_err());
            } else {
                let wire = tunnel.seal_frame(&link_key, seq, &pt).expect("tunnel seal");
                let out = tunnel.open_frame(&link_key, seq, &wire).expect("tunnel open");
                assert_eq!(out, pt);
                assert!(stealth.open_frame(&link_key, seq, &wire).is_err());
            }
        }

        // Withdraw even-numbered destinations and confirm odd destinations stay intact.
        for i in (2u8..=64).step_by(2) {
            bgp.withdraw_peer_route(peer(i));
        }
        assert_eq!(bgp.route_count(), 32);
        for i in 1u8..=64 {
            if i % 2 == 0 {
                assert_eq!(bgp.resolve_next_hop(peer(i)), None);
            } else {
                assert!(bgp.resolve_next_hop(peer(i)).is_some());
            }
        }
    }

    #[test]
    fn stealth_codec_chunk_boundary_exactness_across_1200_byte_multiples() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0xC3);

        let mut seq = 800u64;
        for base in [1_200usize, 2_400, 3_600] {
            for delta in [-1isize, 0, 1] {
                let len = (base as isize + delta) as usize;
                let pt = pattern_payload(len, 0x7E);
                let sealed = codec.seal_frame(&key, seq, &pt).expect("seal");
                let wire_chunks = u32::from_be_bytes(sealed[3..7].try_into().unwrap());
                let expected = len.div_ceil(1_200) as u32;
                assert_eq!(wire_chunks, expected, "chunk count wrong for len {len}");
                let dec = codec.open_frame(&key, seq, &sealed).expect("open");
                assert_eq!(dec, pt);
                seq += 16;
            }
        }
    }

    #[test]
    fn bgp_overlay_router_handles_med_saturation_and_repeated_withdrawals() {
        let mut bgp = BgpOverlayRouter::new();
        let dest = peer(0x91);
        let nh1 = peer(0x92);
        let nh2 = peer(0x93);

        // Withdraw on empty table is a harmless no-op.
        bgp.withdraw_peer_route(dest);
        assert_eq!(bgp.route_count(), 0);

        bgp.record_peer_route(dest, nh1, u32::MAX);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh1));

        bgp.record_peer_route(dest, nh2, 0);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh2));

        // Metric 1 cannot beat metric 0.
        bgp.record_peer_route(dest, nh1, 1);
        assert_eq!(bgp.resolve_next_hop(dest), Some(nh2));

        bgp.withdraw_peer_route(dest);
        bgp.withdraw_peer_route(dest);
        assert_eq!(bgp.route_count(), 0);
    }

    #[test]
    fn replay_window_65536_u64_max_boundary_and_zero_counter_handling() {
        let key = test_key(0xAA);
        let k_hp = derive_hp_key(&key);
        let sid = 0x0102_0304_0506_0708u64;
        let mut rw = ReplayWindow65536::new();

        // Zero counter is accepted once, rejected on replay.
        let env0 =
            encode_stealth_envelope(&key, &k_hp, sid, 0, FrameType::PeerDerpCell, b"zero", 0, None)
                .expect("enc 0");
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env0)
                .expect("seq 0 accepted")
                .pkt_counter,
            0
        );
        assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env0).is_err());

        // High counter near u64::MAX works cleanly without overflow.
        let mut rw_high = ReplayWindow65536::new();
        let top = u64::MAX - 10;
        let env_high = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            top,
            FrameType::PeerDerpCell,
            b"high",
            0,
            None,
        )
        .expect("enc high");
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw_high, &env_high)
                .expect("high counter ok")
                .pkt_counter,
            top
        );
        assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw_high, &env_high).is_err());

        let near_edge = top - 65_535;
        let env_near = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            near_edge,
            FrameType::PeerDerpCell,
            b"near",
            0,
            None,
        )
        .expect("enc near");
        assert_eq!(
            decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw_high, &env_near)
                .expect("near edge valid")
                .pkt_counter,
            near_edge
        );
    }

    #[test]
    fn tunnel_codec_rejects_length_tampering_even_if_payload_re_encrypted_with_wrong_aad() {
        let codec = FramedTunnelCodec::new();
        let key = test_key(0x5F);
        let pt = b"aad-length-check";
        let sealed = codec.seal_frame(&key, 42, pt).expect("seal");

        // Tamper the masked chunk_count header bytes (24..28) and salt bytes (0..24).
        let mut tampered_count = sealed.clone();
        tampered_count[24] ^= 0x01;
        assert!(codec.open_frame(&key, 42, &tampered_count).is_err());

        let mut tampered_salt = sealed.clone();
        tampered_salt[8] ^= 0x80;
        assert!(codec.open_frame(&key, 42, &tampered_salt).is_err());
        assert!(codec.open_frame(&key, 43, &sealed).is_err());
    }

    // -----------------------------------------------------------------------
    // 9. Multi-Hop Overlay Routing Simulation & Cycle-Freedom Tests
    // -----------------------------------------------------------------------

    #[test]
    fn multi_hop_bgp_overlay_routing_with_ttl_exhaustion_prevents_forwarding_loops() {
        // Construct a 5-node ring of BgpOverlayRouter instances and simulate TTL-bounded forwarding.
        let ids: Vec<[u8; 32]> = (1u8..=5).map(peer).collect();
        let mut routers: BTreeMap<[u8; 32], BgpOverlayRouter> = ids
            .iter()
            .map(|&id| (id, BgpOverlayRouter::new()))
            .collect();

        // Install a forwarding loop between node 0 -> 1 -> 2 -> 0 for `dest`.
        let dest = peer(0xDD);
        routers.get_mut(&ids[0]).unwrap().record_peer_route(dest, ids[1], 10);
        routers.get_mut(&ids[1]).unwrap().record_peer_route(dest, ids[2], 10);
        routers.get_mut(&ids[2]).unwrap().record_peer_route(dest, ids[0], 10);

        let mut cur = ids[0];
        let mut ttl = 5u8;
        let mut visited_hops = 0usize;
        while let Some(next_ttl) = authorize_social_relay_forward(ttl, 6, false, false) {
            let nh = routers
                .get(&cur)
                .and_then(|r| r.resolve_next_hop(dest))
                .expect("looping route exists");
            visited_hops += 1;
            cur = nh;
            ttl = next_ttl;
        }
        assert_eq!(visited_hops, 5);
        assert_eq!(ttl, 0);
        assert_eq!(authorize_social_relay_forward(ttl, 6, false, false), None);

        // Now break the loop by withdrawing node 2's stale route and installing direct path to `dest`.
        routers.get_mut(&ids[2]).unwrap().withdraw_peer_route(dest);
        routers.get_mut(&ids[2]).unwrap().record_peer_route(dest, dest, 5);

        let mut cur2 = ids[0];
        let mut ttl2 = 5u8;
        let mut path = vec![cur2];
        while cur2 != dest {
            let next_ttl = authorize_social_relay_forward(ttl2, 6, false, false)
                .expect("loop-free path completes within TTL");
            let nh = routers
                .get(&cur2)
                .and_then(|r| r.resolve_next_hop(dest))
                .expect("next hop present");
            path.push(nh);
            cur2 = nh;
            ttl2 = next_ttl;
        }
        assert_eq!(path, vec![ids[0], ids[1], ids[2], dest]);
        assert_eq!(ttl2, 2);
    }

    #[test]
    fn bgp_and_hub_routers_preserve_orthogonality_under_codec_rotation() {
        let hub_id = peer(0xFA);
        let mut bgp = BgpOverlayRouter::new();
        let mut hub = HubOverlayRouter::new(hub_id);

        let dests: Vec<[u8; 32]> = (10u8..30).map(peer).collect();
        let nh_a = peer(0xA1);
        let nh_b = peer(0xB2);

        for (i, &d) in dests.iter().enumerate() {
            let metric_a = ((i * 7) % 100) as u32 + 1;
            let metric_b = ((i * 13) % 100) as u32 + 1;
            bgp.record_peer_route(d, nh_a, metric_a);
            bgp.record_peer_route(d, nh_b, metric_b);
            hub.record_peer_route(d, nh_a, metric_a);
            hub.record_peer_route(d, nh_b, metric_b);
        }

        assert_eq!(bgp.route_count(), dests.len());
        assert_eq!(hub.route_count(), dests.len());

        let key_a = test_key(0x11);
        let key_b = test_key(0x22);
        let key_hub = test_key(0x33);

        for (i, &d) in dests.iter().enumerate() {
            let metric_a = ((i * 7) % 100) as u32 + 1;
            let metric_b = ((i * 13) % 100) as u32 + 1;
            let expected_bgp_nh = if metric_b <= metric_a { nh_b } else { nh_a };
            assert_eq!(bgp.resolve_next_hop(d), Some(expected_bgp_nh));
            assert_eq!(hub.resolve_next_hop(d), Some(hub_id));

            let pt = pattern_payload(64 + i * 11, i as u8);
            let seq = (i as u64) + 1;

            // Seal BGP-routed frame with StealthLinkCodec and Hub-routed frame with FramedTunnelCodec.
            let bgp_key = if expected_bgp_nh == nh_a { key_a } else { key_b };
            let bgp_codec = StealthLinkCodec::default();
            let bgp_wire = bgp_codec.seal_frame(&bgp_key, seq, &pt).unwrap();
            assert_eq!(bgp_codec.open_frame(&bgp_key, seq, &bgp_wire).unwrap(), pt);

            let hub_codec = FramedTunnelCodec::new();
            let hub_wire = hub_codec.seal_frame(&key_hub, seq, &pt).unwrap();
            assert_eq!(hub_codec.open_frame(&key_hub, seq, &hub_wire).unwrap(), pt);
        }
    }

    #[test]
    fn stealth_codec_large_64kib_payload_and_key_domain_separation() {
        let codec1 = StealthLinkCodec::default();
        let codec2 = StealthLinkCodec::default();
        let pt = pattern_payload(65_536, 0x3D);
        let k1 = test_key(0x01);
        let k2 = test_key(0x02);

        let wire1 = codec1.seal_frame(&k1, 1, &pt).expect("seal 64 KiB k1");
        let wire2 = codec2.seal_frame(&k2, 1, &pt).expect("seal 64 KiB k2");
        assert_ne!(wire1, wire2);

        // 65_536 / 1_200 = 54.613 -> 55 chunks.
        let chunks = u32::from_be_bytes(wire1[3..7].try_into().unwrap());
        assert_eq!(chunks, 55);

        assert_eq!(codec1.open_frame(&k1, 1, &wire1).expect("open k1"), pt);
        assert_eq!(codec2.open_frame(&k2, 1, &wire2).expect("open k2"), pt);
        assert!(codec2.open_frame(&k2, 1, &wire1).is_err());
        assert!(codec1.open_frame(&k1, 1, &wire2).is_err());
    }

    #[test]
    fn framed_tunnel_codec_distinct_ciphertexts_across_keys_and_nonces() {
        let codec = FramedTunnelCodec::new();
        let pt = b"identical-plaintext-different-nonces-and-keys";
        let k1 = test_key(0xA1);
        let k2 = test_key(0xA2);

        let c1_seq1 = codec.seal_frame(&k1, 1, pt).unwrap();
        let c1_seq2 = codec.seal_frame(&k1, 2, pt).unwrap();
        let c2_seq1 = codec.seal_frame(&k2, 1, pt).unwrap();

        assert_ne!(c1_seq1, c1_seq2);
        assert_ne!(c1_seq1, c2_seq1);
        assert_ne!(c1_seq2, c2_seq1);

        assert_eq!(codec.open_frame(&k1, 1, &c1_seq1).unwrap(), pt);
        assert_eq!(codec.open_frame(&k1, 2, &c1_seq2).unwrap(), pt);
        assert_eq!(codec.open_frame(&k2, 1, &c2_seq1).unwrap(), pt);
    }

    #[test]
    fn replay_window_65536_strictly_monotone_burst_and_sparse_skip_patterns() {
        let key = test_key(0xE4);
        let k_hp = derive_hp_key(&key);
        let sid = 0xCAFE_BABE_1234_5678u64;
        let mut rw = ReplayWindow65536::new();

        // Burst of 200 sequential frames, then skip 50_000, then verify old vs in-window split.
        for seq in 1u64..=200 {
            let env = encode_stealth_envelope(
                &key,
                &k_hp,
                sid,
                seq,
                FrameType::PeerDerpCell,
                &seq.to_le_bytes(),
                0,
                None,
            )
            .unwrap();
            let dec = decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env).unwrap();
            assert_eq!(dec.pkt_counter, seq);
        }

        // Jump to 70_000 -> window covers [4_465 ..= 70_000].
        let env_70k = encode_stealth_envelope(
            &key,
            &k_hp,
            sid,
            70_000,
            FrameType::PeerDerpCell,
            b"70k",
            0,
            None,
        )
        .unwrap();
        decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env_70k).unwrap();

        // Everything <= 4_464 is evicted (including unseen seq 4_464 and seen seq 150).
        for stale in [150u64, 201, 4_464] {
            let env = encode_stealth_envelope(
                &key,
                &k_hp,
                sid,
                stale,
                FrameType::PeerDerpCell,
                b"stale",
                0,
                None,
            )
            .unwrap();
            assert!(
                decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env).is_err(),
                "counter {stale} should be stale relative to top=70_000"
            );
        }

        // Unseen counters in [4_465 .. 70_000] succeed once and fail on replay.
        for valid in [4_465u64, 4_466, 32_768, 69_999] {
            let env = encode_stealth_envelope(
                &key,
                &k_hp,
                sid,
                valid,
                FrameType::PeerDerpCell,
                b"valid",
                0,
                None,
            )
            .unwrap();
            assert_eq!(
                decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env)
                    .unwrap()
                    .pkt_counter,
                valid
            );
            assert!(decode_stealth_envelope(&key, &k_hp, sid, None, &mut rw, &env).is_err());
        }
    }

    #[test]
    fn social_relay_plan_respects_neighbor_count_and_token_budget_matrix() {
        for has_route in [false, true] {
            for neighbors in [0usize, 1, 3, 6, 7, 50] {
                for ttl in [0u8, 1, 2, 6, 7] {
                    for tokens in [0u32, 1, 5, MAX_RELAY_PKTS_PER_SEC] {
                        let (fanout, plan_ttl) = compute_social_relay_plan(
                            has_route,
                            neighbors,
                            ttl,
                            tokens,
                            false,
                            false,
                        );
                        if has_route {
                            assert!(fanout <= 1);
                        } else {
                            assert!(fanout <= 6);
                        }
                        if fanout > 0 {
                            assert!(plan_ttl < ttl);
                            assert!(tokens > 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn stealth_codec_corrupted_second_chunk_fails_entire_frame() {
        let codec = StealthLinkCodec::default();
        let key = test_key(0xB9);
        // 2_500 bytes -> 3 chunks (1200 + 1200 + 100).
        let pt = pattern_payload(2_500, 0x4C);
        let sealed = codec.seal_frame(&key, 33, &pt).expect("seal 3 chunks");

        // Locate start of chunk 1 envelope:
        // 7-byte header + 2-byte chunk0 len + chunk0 envelope len.
        let chunk0_len = usize::from(u16::from_be_bytes([sealed[7], sealed[8]]));
        let chunk1_env_start = 7 + 2 + chunk0_len + 2;
        assert!(chunk1_env_start + 10 < sealed.len());

        let mut corrupted = sealed.clone();
        corrupted[chunk1_env_start + 5] ^= 0xFF;
        assert!(codec.open_frame(&key, 33, &corrupted).is_err());

        // Also corrupting chunk0 counter/tag or swapping chunk0 and chunk1 fails.
        let mut swapped = sealed.clone();
        swapped[9] ^= 0x01;
        assert!(codec.open_frame(&key, 33, &swapped).is_err());
    }

    #[test]
    fn live_pair_ticket_and_connected_peer_info_fields_roundtrip_via_uri() {
        let pid = peer(0x71);
        let ek = vec![0xAB; 32];
        let ticket = LivePairTicket {
            udp_addr: "192.0.2.10:42819".to_string(),
            peer_id: pid.to_vec(),
            handle: "@alice.myc".to_string(),
            display_name: "Alice".to_string(),
            ek_blake3_pin: blake3::hash(&ek).as_bytes().to_vec(),
            invite_psk: vec![0xCC; 32],
            candidates: vec!["198.51.100.2:42819".to_string()],
            bridges: vec!["bridge.mycelium.local:42819".to_string()],
        };
        assert_eq!(ticket.peer_id_array(), pid);
        let uri = ticket.encode_uri().expect("encode pair ticket URI");
        assert!(!uri.is_empty());

        let info = ConnectedPeerInfo {
            peer_id: pid,
            handle: "@alice.myc".to_string(),
            display_name: "Alice".to_string(),
            sig_vk: vec![0x55; 64],
            udp_addr: ticket.udp_addr.clone(),
            root_id: None,
        };
        assert_eq!(info.peer_id, pid);
        assert_eq!(info.handle, "@alice.myc");
        assert_eq!(info.display_name, "Alice");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn capsule_transport_wave1_v103_trait_methods_work_on_live_mesh_and_default_mocks() {
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use std::sync::Arc;

        // 1. Default trait no-ops on MockCapsuleTransport compile and return safe defaults.
        let mock = MockCapsuleTransport::new(0x81);
        mock.set_local_display_name("Mock User".to_string()).await;
        mock.rotate_standing_invite_psk([0x44; 32]).await;
        mock.set_quarantine_shareable_invites(true).await;
        assert!(!mock.promote_soft_bridge_to_friend(peer(0x82)).await);
        mock.notify_network_handover(Vec::new(), false).await;
        assert_eq!(mock.udp_socket_fds_all_bindable(), (None, None, None));

        // 2. LiveMeshEngine CapsuleTransport adapter forwards all Wave 1 capabilities cleanly.
        let (vk_a, sk_a) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x91; 64]).expect("keygen a");
        let pid_a = *blake3::hash(&vk_a).as_bytes();
        let (eng_a, _rx_a) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            pid_a,
            "@port-a.myc".to_string(),
            vk_a,
            sk_a,
        )
        .await
        .expect("bind a");

        let (vk_b, sk_b) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x92; 64]).expect("keygen b");
        let pid_b = *blake3::hash(&vk_b).as_bytes();
        let (eng_b, _rx_b) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            pid_b,
            "@port-b.myc".to_string(),
            vk_b,
            sk_b,
        )
        .await
        .expect("bind b");

        let tr_a: Arc<dyn CapsuleTransport> = eng_a.clone();
        let tr_b: Arc<dyn CapsuleTransport> = eng_b.clone();

        tr_a.set_local_display_name("Adapter Alice".to_string()).await;
        tr_b.set_local_display_name("Adapter Bob".to_string()).await;
        tr_a.set_quarantine_shareable_invites(true).await;

        let new_psk = [0x6Eu8; 32];
        tr_a.rotate_standing_invite_psk(new_psk).await;
        let (ticket_a, uri_a) = tr_a.mint_pair_ticket().await.expect("mint via trait");
        assert!(!uri_a.is_empty());
        assert_eq!(ticket_a.display_name, "Adapter Alice");
        assert_eq!(ticket_a.invite_psk_array(), new_psk);

        let connected_info = tr_b
            .connect_with_ticket(&ticket_a)
            .await
            .expect("connect via trait");
        assert_eq!(connected_info.peer_id, pid_a);
        assert_eq!(connected_info.display_name, "Adapter Alice");

        // Promote quarantined peer via CapsuleTransport trait.
        assert!(tr_a.promote_soft_bridge_to_friend(pid_b).await);
        assert!(!tr_a.promote_soft_bridge_to_friend(peer(0xFF)).await);

        // Dual-stack bindable FDs exposed via trait without leaking kernel slots.
        let (v4_fd, v6_fd, lan_fd) = tr_a.udp_socket_fds_all_bindable();
        #[cfg(unix)]
        assert!(v4_fd.is_some() || v6_fd.is_some(), "got ({v4_fd:?}, {v6_fd:?}, {lan_fd:?})");
        #[cfg(not(unix))]
        assert_eq!((v4_fd, v6_fd, lan_fd), (None, None, None));

        // Handover call via CapsuleTransport trait completes cleanly.
        tr_a.notify_network_handover(
            vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)],
            false,
        )
        .await;
        tr_b.notify_network_handover(Vec::new(), false).await;

        let peers_b = tr_b.connected_peers().await;
        assert!(
            peers_b
                .iter()
                .any(|p| p.peer_id == pid_a && p.display_name == "Adapter Alice")
        );
    }

    #[test]
    fn live_pair_ticket_display_name_sanitizes_on_decode_and_caps_uri() {
        let pid = peer(0x73);
        let ek = vec![0xCD; 32];
        let ticket = LivePairTicket {
            udp_addr: "198.51.100.40:42819".to_string(),
            peer_id: pid.to_vec(),
            handle: "@bob.myc".to_string(),
            display_name: "  Bob\x07\tDisplay Name With Extra Length Beyond 48 Bytes Limit  ".to_string(),
            ek_blake3_pin: blake3::hash(&ek).as_bytes().to_vec(),
            invite_psk: vec![0xEE; 32],
            candidates: Vec::new(),
            bridges: vec!["198.51.100.99:42819#RelaySec9".to_string()],
        };
        let uri = ticket.encode_uri().expect("encode capped URI");
        assert!(uri.len() <= crate::transport::MAX_PAIR_URI_BYTES);
        let decoded = LivePairTicket::decode_uri(&uri).expect("decode URI");
        assert!(decoded.display_name.len() <= 48);
        assert!(!decoded.display_name.contains('\x07'));
        assert!(decoded.display_name.starts_with("BobDisplay Name"));
        assert_eq!(decoded.bridges, vec!["198.51.100.99:42819#RelaySec9".to_string()]);
    }

    #[test]
    fn stealth_and_framed_tunnel_codecs_enforce_atomic_multi_chunk_replay_window_and_256_key_cap() {
        let stealth = StealthLinkCodec::default();
        let tunnel = FramedTunnelCodec::new();
        let key = test_key(0xD4);
        let wrong_key = test_key(0xD5);

        // 1. Multi-chunk (`5,200 B` -> 5 chunks x 1,200 B) atomic replay-window commit check on BOTH codecs:
        //    If chunk #3 is corrupted on the wire, `open_frame` MUST fail AND MUST NOT commit chunks #0..#2
        //    into the persistent `ReplayWindow65536` (so a clean retransmission of the exact same `nonce_seq`
        //    still opens once, and a subsequent replay is rejected!).
        let large_pt = pattern_payload(5_200, 0x7A);
        for codec in [&stealth as &dyn SecureLinkCodec, &tunnel as &dyn SecureLinkCodec] {
            let ct_seq10 = codec.seal_frame(&key, 10, &large_pt).expect("seal 5-chunk frame");
            // Verify randomized non-repeating framing on FramedTunnelCodec (zero static magic leak).
            if codec.codec_name() == "framed-tunnel" {
                let ct_again = codec.seal_frame(&key, 10, &large_pt).unwrap();
                assert_ne!(ct_seq10[..28], ct_again[..28]);
                assert_ne!(&ct_seq10[..3], &STEALTH_CODEC_MAGIC);
            }

            // Wrong key and wrong expected nonce_seq MUST fail without burning `nonce_seq = 10..15`!
            assert!(codec.open_frame(&wrong_key, 10, &ct_seq10).is_err());
            assert!(codec.open_frame(&key, 11, &ct_seq10).is_err());

            // Corrupt trailing chunk bytes near the end of the 5-chunk frame -> fails atomically!
            let mut corrupted_tail = ct_seq10.clone();
            let tail_idx = corrupted_tail.len() - 7;
            corrupted_tail[tail_idx] ^= 0x80;
            assert!(codec.open_frame(&key, 10, &corrupted_tail).is_err());

            // Truncated ciphertext and trailing garbage bytes also fail atomically without advancing replay state!
            assert!(codec.open_frame(&key, 10, &ct_seq10[..ct_seq10.len() - 12]).is_err());
            let mut trailing = ct_seq10.clone();
            trailing.push(0x00);
            assert!(codec.open_frame(&key, 10, &trailing).is_err());

            // Authentic `ct_seq10` STILL opens cleanly because no failed attempt mutated `ReplayWindow65536`!
            let opened = codec
                .open_frame(&key, 10, &ct_seq10)
                .expect("atomic rollback must preserve replay window for clean retransmission");
            assert_eq!(opened, large_pt);

            // Replaying `ct_seq10` (or a fresh seal reusing overlapping `nonce_seq = 14`) MUST now fail closed!
            assert!(
                codec.open_frame(&key, 10, &ct_seq10).is_err(),
                "{} must reject replay after atomic commit",
                codec.codec_name()
            );
            let overlapping_seq14 = codec.seal_frame(&key, 14, b"overlap-last-chunk").unwrap();
            assert!(
                codec.open_frame(&key, 14, &overlapping_seq14).is_err(),
                "{} must reject overlapping chunk counter 14 already consumed by 5-chunk [10..=14] frame",
                codec.codec_name()
            );

            // Next disjoint sequence `15` succeeds!
            let next_seq15 = codec.seal_frame(&key, 15, b"clean-next-seq").unwrap();
            assert_eq!(codec.open_frame(&key, 15, &next_seq15).unwrap(), b"clean-next-seq");

            // Empty 0-byte payload roundtrips cleanly as a single authenticated 0-byte chunk!
            let empty_ct = codec.seal_frame(&key, 20, b"").unwrap();
            assert!(codec.open_frame(&key, 20, &empty_ct).unwrap().is_empty());
            assert!(codec.open_frame(&key, 20, &empty_ct).is_err());
        }

        // 2. Flooding > 256 (`STEALTH_CODEC_MAX_REPLAY_WINDOWS`) distinct session keys into `StealthLinkCodec`
        //    strictly bounds `replay_windows.len() <= 256`!
        for i in 0..300u16 {
            let mut k = [0u8; 32];
            k[..2].copy_from_slice(&i.to_be_bytes());
            let ct = stealth.seal_frame(&k, 1, b"cap-check").unwrap();
            assert_eq!(stealth.open_frame(&k, 1, &ct).unwrap(), b"cap-check");
            assert!(stealth.replay_windows.lock().unwrap().len() <= STEALTH_CODEC_MAX_REPLAY_WINDOWS);
        }
        assert_eq!(
            stealth.replay_windows.lock().unwrap().len(),
            STEALTH_CODEC_MAX_REPLAY_WINDOWS
        );
    }
}
