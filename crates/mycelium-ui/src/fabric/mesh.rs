// SPDX-License-Identifier: AGPL-3.0-or-later
//! Peer-to-Peer Mesh `SpacetimeBackend` (`MeshSpacetimeBackend`).
//!
//! Thin async transport & persistence shell over the encapsulated
//! [`FabricCoreKernel`], [`SessionGateTable`], [`RatelessSyncTable`], and
//! [`OscCustodyStore`]. Implements:
//! - 6NF-pure [`PrincipalPresence`] via [`SpacetimeBackend::presence_snapshot`]
//!   with zero profile blobs in transport or fabric persistence.
//! - Fail-closed `UnverifiedLink -> PrincipalHello / WantManifest ->
//!   VerifiedPrincipalSession` admission backed by Verus `VerifiedSessionGateMachine`.
//! - Centralized `anchor_dirty_gen`-driven cloaked recovery refresh.
//! - Private-field `FabricCoreKernel` + `#[must_use] KernelSideEffects`.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use mycelium_caps::{CAP_BLIND_CUSTODY, HardwarePostureTier, SignedScopeEpochCommit};
use mycelium_crypto::pseudonym::{LocalFloodSlash, LocalPseudonymSeal, PseudonymPrincipalId, RlnShare};
use mycelium_data::{
    ScopePolicy, SketchCell, SpacetimeCapsule, authorize_capsule_link_egress, derive_self_recovery_rendezvous_tag,
    peel_rateless_difference, verify_self_recovery_tag_preimage,
};
use mycelium_trust::DampCert;
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot};

use super::authz::{PeerAuthzDecision, PeerAuthzEvidence, evaluate_peer_authz_relations};
use super::custody_iblt::{
    CustodyAdmitReport, CustodyQuiescenceWake, DIGEST_FALLBACK_MAX_ITEMS, DigestFallbackCellKind, OscCustodyStore,
    PeerRatelessView, PersistFabricSnapshot, PersistWatermarks, RatelessSyncTable, SyncPhase, append_encoded_wal_batch,
    encode_digest_fallback_cell_pages, find_authorized_capsule_by_digest, persist_encrypted_snapshot_to_wal,
    rank_connected_custody_carriers,
};
use super::kernel::{
    ApkChunkApplyOutcome, ApkChunkSliceInput, ApkGossipPayloadPlan, BlockedDissolutionAllowance, CloakedOrigin,
    FabricCoreKernel, FabricWalEntry, HydrateEngineParams, HydratedEngineCore, IdentityFreshness, KernelSideEffects,
    OfflinePresenceHint, PersistedFabricVault, PurgeCheckPolicy, SystemControlPayload, attach_trace_sink_slot,
    build_l2_custody_beacon, capsule_to_fabric_record, compute_apk_download_total_chunks, decode_system_control_payload,
    derive_friendship_state_entity_id, encode_fabric_wal_entry, hydrate_persisted_fabric_engine,
    is_pair_friendship_state_capsule, load_vault_and_open_chained_wal, lookup_dht_author_in_map, read_trace_sink_slot,
    sysctrl_damp_cert_entity_id, sysctrl_flood_slash_entity_id, sysctrl_manifest_entity_id,
};
use super::port::{
    BootIdentityMaterial, CasStorePort, ContactPolicyState, DurabilityPort, EigenTrustNetworkPort,
    FabricEvent, FabricIdentityAnchor, FabricIdentitySnapshot, FabricRecord, FabricVaultController, LocalProfileMetadata,
    NetworkTrustPort, PersistedIdentityFile, PersistedStandingFriendSeed, PrincipalPresence, ProvisionDeviceRequest,
    PutRecordRequest, RecordAdmissionHook, SpacetimeBackend, active_bridge_endpoints, bounded_btree_set_insert,
    bounded_hash_map_insert, bounded_peer_contact_roots_insert, broadcast_capsule_frame,
    dial_unconnected_ticket_uris_background, emit_fabric_events, export_friend_tickets_typed, fabric_vault_aead_key,
    load_or_create_boot_identity_material, now_unix_ms, register_blob_in_streamer, save_local_identity,
    save_recovery_secret, send_capsule_frame, serve_blob_from_streamer, work_kib_from_bytes,
};
use super::recovery::{
    InFlightRecovery, OpenedPortableAccountBackup, RecoveryProbeRole, VerifiedRecoveryBundle,
    await_in_flight_recovery_probe, decode_identity_anchor, export_portable_backup_from_parts,
    stage_opened_portable_backup_to_dir,
};
use super::session_gate::{PrincipalHelloPayload, SessionAdmitOutcome, SessionDeniedReason, SessionGateTable};
use super::trace::{FabricTraceKind, FabricTraceSink};
use super::transfer::BaoTransferEngine;
use super::types::{
    AckedCustodyRecord, ActorModerationState, ApkBinaryBytes, ApkSeederRole, ApkVersionCode, AppStatePlaintext, AppVisibility,
    AssetFilename, AttestationPosture, AuthorDirectoryQuery, BackupPassphrase, BackupRevision, BaoRoot, BlobAad,
    BlobPlaintext, ByteCount, CapabilityRights, CapsuleDigest, CasCid, CertSha256, ClockSkewMs, ConductanceQ16,
    CorroborationCount, CouncilVerifyingKeys, CustodyAckTracking, DeterministicEpochSeed, DeviceCount, DeviceId,
    DeviceLabel, DisplayNameHint, DropTag, EndpointSpec, EntityId, EpochNum, EpochTag, ExplicitScopeChanged, FabricHandle,
    HelloDirection, HlcInstant, HlcLogical, HlcPhysicalMs, HttpRangeHeader, InboundInviteQuarantine, IndictmentSilentPurge,
    InfraCapabilityHeld, InstallConsent, InvitePsk32, KeyImage32, LinkMediumTag, LocalBoardOptIn, LocalDensityCount,
    LocalIpList, MagicHeader4, ManifestEpoch, MimeType, MlDsaSigningKey, MlKemDecapsKey, MlKemEncapsKey, MycblobUriString,
    NetworkHandoverMode, NodeRoleMode, OpaqueRecordPayload, OscPairSecret, PairModeKind, PairTicketUri, ParentFold,
    PeerCount, PeelCompletion, PersistMode, PersistStatus, PersistenceGen, PreimageAnchor24, PrincipalId, ProfileRevision,
    ProximityConductanceQ16, PurgeDisposition, RecordCount, RecordEditKind, RecoveryCode, RecoveryRotationPolicy,
    RelayClearPolicy, RendezvousTag, RetentionSecs, RevocationStatus, RootId, ScopeId, ScopePopulation, SealedCiphertext,
    SprayHopAffinity, StateNamespace, StewardCosignerCount, StewardCount, SymbolCount, SymbolIndex, TableSlotCap, TempDirPrefix, TraceMediumKind,
    UnicastPort, VaultDirPath, VaultFileName, VaultPassphrase, VerifiedDeviceManifest, VerifiedScopeCommit,
    VoucherChain, WalBaseDigest, WalFrameCount, WalKeyDomain,
};
use zeroize::Zeroize;
use crate::apk_updater::{
    ApkReleaseManifest, ApkWitnessAttestation, MigrationOutcome, PeerTrustLineage, create_pre_update_snapshot,
    extract_apk_bao_slice,
};
use crate::cap_isolation::{VerifiedTauriManifests, verify_embedded_tauri_security_config};
use crate::constellation::SignedDeviceManifest;
use crate::error::UiError;
use crate::transport::endpoints::{build_endpoint_reconnect_ticket, effective_default_home_relay_spec};
use crate::transport::{
    ConnectedPeerInfo, InboundMeshEvent, LiveMeshEngine, LivePairTicket, MeshSyncFrame, PeerTrustEntry,
    SignedDhtAuthorRecord, derive_standing_invite_psk_from_sig_sk, derive_static_kem_seed_from_sig_sk,
};
use crate::mycblob::{DEFAULT_BLOB_CAPACITANCE_BYTES, MycblobResponse, MycblobStreamer};
use crate::transport_port::{BoxFuture, CapsuleTransport};
use crate::verified_fabric_fsm::{
    HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH, HELLO_ADMIT_REPLY_AS_REPLY, MAX_DHT_AUTHOR_RECORDS,
    MAX_HUB_RECORDS, MAX_KERNEL_PEER_MANIFESTS, MAX_KNOWN_CAS_CIDS, MAX_MESH_CONTACT_ROOTS_PER_PEER,
    MAX_MESH_MANUAL_PULSE_PEERS, MAX_MESH_PENDING_UNDECRYPTED_PER_SCOPE,
    MAX_MESH_PENDING_UNDECRYPTED_SCOPES, MAX_MESH_PENDING_WAL_ENTRIES, MAX_MESH_RELAY_ADDRS,
    MAX_RATELESS_DEMAND_CELLS, VerifiedOscCustodyMachine, VerifiedRatelessSyncMachine,
    VerifiedSessionGateMachine,
};
use crate::verified_kernels::{
    bound_prefix_trie_active_neighbors, decide_explicit_pair_vs_intro_gate, should_seed_default_home_relay,
};

const LOCAL_FABRIC_STATE_FILE: VaultFileName = VaultFileName::new("local_social_state.mycenc");
const LOCAL_FABRIC_WAL_FILE: VaultFileName = VaultFileName::new("local_social_state.mycwal");
const MYC6_MAGIC: MagicHeader4 = MagicHeader4::from_raw_bytes(*b"MYC6");
const LOCAL_FABRIC_STATE_AAD: BlobAad = BlobAad::new(b"mycelium-local-social-state-aad");
const MAX_LOCAL_FABRIC_STATE_PERSIST_BYTES: ByteCount = ByteCount::new(32 * 1024 * 1024);

struct MeshState {
    kernel: FabricCoreKernel,

    sessions: SessionGateTable,
    rateless: RatelessSyncTable,
    custody: OscCustodyStore,
    transfer: BaoTransferEngine,

    last_manual_pulse_by_peer: HashMap<DeviceId, (EpochNum, std::time::Instant)>,
    consensus_gen: EpochNum,

    peer_active_contact_roots: HashMap<RootId, Vec<RootId>>,
    dht_author_records: HashMap<RootId, SignedDhtAuthorRecord>,
    relay_addrs: Vec<EndpointSpec>,
    relay_addrs_explicitly_cleared: bool,

    in_flight_recovery: Option<InFlightRecovery>,
    current_epoch: EpochNum,
    persist_gen: PersistenceGen,
    sync_notify: Arc<Notify>,
    hello_admitted_notify: Arc<Notify>,
    pending_undecrypted_capsules: HashMap<ScopeId, Vec<(DeviceId, SpacetimeCapsule)>>,
    pending_wal_entries: Vec<FabricWalEntry>,
    wal_base_seq: WalFrameCount,
    checkpoint_req_gen: PersistenceGen,
    needs_full_checkpoint: bool,
    quarantine_shareable_invites: InboundInviteQuarantine,
    known_cas_cids: Arc<StdMutex<BTreeSet<CasCid>>>,
}

impl MeshState {
    fn bump_records_revision(&self) { self.kernel.bump_records_revision(); }
    fn arm_full_checkpoint(&mut self) {
        self.needs_full_checkpoint = true;
        self.checkpoint_req_gen = PersistenceGen::new(self.checkpoint_req_gen.get().wrapping_add(1));
    }
    fn enqueue_wal_entry(&mut self, entry: FabricWalEntry) {
        if self.pending_wal_entries.len() < MAX_MESH_PENDING_WAL_ENTRIES {
            self.pending_wal_entries.push(entry);
        } else {
            self.arm_full_checkpoint();
        }
    }
    fn enqueue_wal_entries<I: IntoIterator<Item = FabricWalEntry>>(&mut self, entries: I) {
        for entry in entries {
            self.enqueue_wal_entry(entry);
        }
    }
    fn needs_auto_wal_flush(&self) -> bool {
        self.pending_wal_entries.len() >= MAX_MESH_PENDING_WAL_ENTRIES
    }
}

#[inline]
fn clamp_relay_addrs(mut v: Vec<EndpointSpec>) -> Vec<EndpointSpec> {
    v.truncate(MAX_MESH_RELAY_ADDRS);
    v
}

/// P2P UDP Mesh [`SpacetimeBackend`] backed by [`LiveMeshEngine`] / [`CapsuleTransport`],
/// [`FabricCoreKernel`], [`SessionGateTable`], [`RatelessSyncTable`], and [`OscCustodyStore`].
pub struct MeshSpacetimeBackend {
    state: Arc<AsyncMutex<MeshState>>,
    network_trust: Arc<EigenTrustNetworkPort>,
    transport: Arc<dyn CapsuleTransport>,
    live_mesh_handle: Option<Arc<LiveMeshEngine>>,
    sync_notify: Arc<Notify>,
    hello_admitted_notify: Arc<Notify>,
    events_tx: broadcast::Sender<FabricEvent>,
    manifests: VerifiedTauriManifests,
    mycblob: MycblobStreamer,
    known_cas_cids: Arc<StdMutex<BTreeSet<CasCid>>>,
    persist_mutex: Arc<AsyncMutex<PersistWatermarks>>,
    records_revision: Arc<AtomicU64>,
    cold_boot_records: Arc<StdMutex<BTreeSet<(ScopeId, EntityId)>>>,
    trace_sink_slot: Arc<StdMutex<Option<Arc<FabricTraceSink>>>>,
    sync_task: tokio::task::JoinHandle<()>,
    bg_tasks: StdMutex<VecDeque<tokio::task::AbortHandle>>,
}

impl Drop for MeshSpacetimeBackend {
    fn drop(&mut self) {
        self.sync_task.abort();
        if let Ok(mut g) = self.bg_tasks.lock() { for h in g.drain(..) { h.abort(); } }
        self.transport.shutdown_now();
    }
}

impl MeshSpacetimeBackend {
    fn track_bg_task(&self, handle: tokio::task::JoinHandle<()>) {
        let ah = handle.abort_handle();
        if let Ok(mut g) = self.bg_tasks.lock() {
            g.retain(|h| !h.is_finished());
            while g.len() >= 128 { g.pop_front(); }
            g.push_back(ah);
        }
    }
    pub async fn new_in_dir(vault_dir: &VaultDirPath) -> Result<Arc<Self>, UiError> {
        let bind_addr = EndpointSpec::try_from_str("127.0.0.1:0")?;
        Self::new_in_dir_with_options(vault_dir, &bind_addr, &FabricHandle::default()).await
    }
    pub async fn new_in_dir_with_options(vault_dir: &VaultDirPath, bind_addr: &EndpointSpec, initial_handle: &FabricHandle) -> Result<Arc<Self>, UiError> {
        Self::new_in_dir_internal(vault_dir.clone(), bind_addr.clone(), initial_handle.clone(), None, NodeRoleMode::SovereignClient, AttestationPosture::hardware_tee(), None).await
    }
    pub async fn new_in_dir_with_posture(vault_dir: &VaultDirPath, bind_addr: &EndpointSpec, initial_handle: &FabricHandle, posture: AttestationPosture) -> Result<Arc<Self>, UiError> {
        Self::new_in_dir_with_posture_and_relays(vault_dir, bind_addr, initial_handle, posture, None).await
    }
    pub async fn new_in_dir_with_posture_and_relays(
        vault_dir: &VaultDirPath, bind_addr: &EndpointSpec, initial_handle: &FabricHandle, posture: AttestationPosture,
        initial_relays: Option<(Vec<EndpointSpec>, RelayClearPolicy)>,
    ) -> Result<Arc<Self>, UiError> {
        Self::new_in_dir_internal(vault_dir.clone(), bind_addr.clone(), initial_handle.clone(), None, NodeRoleMode::SovereignClient, posture, initial_relays).await
    }
    /// Atomically commits a RAM-verified [`VerifiedRecoveryBundle`] into `vault_dir`
    /// (`local_identity.mycenc`, `recovery_secret.key`, `bridges.mycenc`, and
    /// `local_social_state.mycenc`), boots the active mesh backend adopting the recovered
    /// identity, manifest, deterministic pair seeds, and custodian tickets, and spawns
    /// background dials to recovered standing friends.
    pub async fn new_from_verified_recovery_bundle(
        vault_dir: &VaultDirPath, bind_addr: &EndpointSpec, posture: AttestationPosture, bundle: VerifiedRecoveryBundle,
        device_label: Option<DeviceLabel>, relay_addrs: &[EndpointSpec], relay_clear_policy: RelayClearPolicy,
    ) -> Result<Arc<Self>, UiError> {
        vault_dir.ensure_dir_exists()?;
        save_local_identity(vault_dir, &PersistedIdentityFile {
            root_id: bundle.anchor.root_id, suite03_vk: bundle.anchor.suite03_vk.as_bytes().to_vec(),
            suite03_sk: bundle.anchor.suite03_sk.as_bytes().to_vec(),
            preimage_master_seed: *bundle.anchor.preimage_master_seed.as_bytes(),
            handle: bundle.anchor.handle.clone(), backup_revision: bundle.anchor.revision,
        })?;
        save_recovery_secret(vault_dir, &bundle.recovery_secret)?;
        let init_relays = (!relay_addrs.is_empty() || relay_clear_policy.clears_all()).then(|| (relay_addrs.to_vec(), relay_clear_policy));
        let backend = Self::new_in_dir_with_posture_and_relays(vault_dir, bind_addr, &bundle.anchor.handle, posture, init_relays).await?;
        let (rec_scope, epoch0_secret) = ScopeId::self_recovery(&bundle.recovery_secret);
        let rtag = RendezvousTag::from_raw_bytes(derive_self_recovery_rendezvous_tag(rec_scope.as_bytes()));
        if crate::verified_transport_fsm::authorize_extra_rendezvous_tag_kind_kernel(true, false, false) {
            backend.transport.register_extra_rendezvous_tag(*rtag.as_bytes()).await;
        }
        let (handle, ticket_uris, manifest_cap, recovery_custody, trust_plane) = {
            let mut guard = backend.state.lock().await;
            guard.kernel.local_recovery_secret = Some(bundle.recovery_secret.clone());
            let (_, manifest_cap, mut fx) = guard.kernel.adopt_recovered_identity(bundle.anchor.clone(), device_label)?;
            let lrid = guard.kernel.local_root_id;
            fx.merge(guard.kernel.ensure_deterministic_scope(rec_scope, &epoch0_secret, &[lrid]));
            admit_recovered_inner_capsule_locked(&mut guard, bundle.inner_capsule, bundle.inner_payload);
            let uris = guard.kernel.last_recovered_friend_tickets().to_vec();
            guard.sessions.clear_all_local_manifest_caches();
            fx.mark_all_rateless_dirty();
            let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut guard, fx, &uris);
            let trust_plane = reseed_network_trust_locked(&guard);
            if let Ok(mut cb) = backend.cold_boot_records.lock() {
                for &k in guard.kernel.capsules().keys() {
                    bounded_btree_set_insert(&mut cb, k, TableSlotCap::new(MAX_HUB_RECORDS));
                }
            }
            (guard.kernel.local_handle.clone(), uris, manifest_cap, recovery_custody, trust_plane)
        };
        if let Some(ref lm) = backend.live_mesh_handle { lm.update_peer_trust_plane(trust_plane).await; }
        backend.transport.set_local_handle(handle.as_str().to_string()).await;
        let _ = broadcast_capsule_frame(&backend.transport, manifest_cap, None).await;
        if !recovery_custody.is_empty() { push_cloaked_custody_frames(&backend.transport, &backend.state, recovery_custody).await; }
        let local_pid = backend.local_peer_id();
        ticket_uris.into_iter().filter_map(|u| u.decode_ticket().ok())
            .filter(|t| DeviceId::from_raw_bytes(t.peer_id_array()) != local_pid)
            .for_each(|t| { backend.transport.spawn_dial_ticket_background(t); });
        backend.persist_only().await;
        for ev in [FabricEvent::PresenceChanged, FabricEvent::ContactsChanged, FabricEvent::ConstellationChanged] {
            let _ = backend.events_tx.send(ev);
        }
        Ok(backend)
    }
    pub async fn new_relay_in_dir(vault_dir: &VaultDirPath, bind_addr: &EndpointSpec, initial_handle: &FabricHandle) -> Result<Arc<Self>, UiError> {
        Self::new_in_dir_internal(vault_dir.clone(), bind_addr.clone(), initial_handle.clone(), None, NodeRoleMode::HeadlessRelay, AttestationPosture::hardware_tee(), None).await
    }
    pub async fn new_temp(prefix: &TempDirPrefix) -> Result<Arc<Self>, UiError> {
        let dir = VaultDirPath::create_temp_dir(prefix)?;
        Self::new_in_dir_internal(dir.clone(), EndpointSpec::try_from_str("127.0.0.1:0")?, FabricHandle::default(), Some(dir), NodeRoleMode::SovereignClient, AttestationPosture::hardware_tee(), None).await
    }
    pub async fn new_with_udp(bind_addr: &EndpointSpec, initial_handle: &FabricHandle) -> Result<Arc<Self>, UiError> {
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mesh-udp")?)?;
        Self::new_in_dir_internal(dir.clone(), bind_addr.clone(), initial_handle.clone(), Some(dir), NodeRoleMode::SovereignClient, AttestationPosture::hardware_tee(), None).await
    }
    pub async fn new_with_transport(
        vault_dir: &VaultDirPath, initial_handle: &FabricHandle, transport: Arc<dyn CapsuleTransport>,
        inbound_rx: mpsc::Receiver<InboundMeshEvent>, local_kem_pair_opt: Option<(MlKemEncapsKey, MlKemDecapsKey)>,
    ) -> Result<Arc<Self>, UiError> {
        Self::new_with_transport_internal(vault_dir.clone(), initial_handle.clone(), transport, inbound_rx, local_kem_pair_opt, None, NodeRoleMode::SovereignClient, AttestationPosture::hardware_tee(), None, None, None).await
    }

    async fn new_in_dir_internal(
        vault_dir: VaultDirPath, bind_addr: EndpointSpec, initial_handle: FabricHandle, temp_cleanup_dir: Option<VaultDirPath>,
        role_mode: NodeRoleMode, local_posture_tier: AttestationPosture,
        initial_relays: Option<(Vec<EndpointSpec>, RelayClearPolicy)>,
    ) -> Result<Arc<Self>, UiError> {
        vault_dir.ensure_dir_exists()?;
        let boot_id = load_or_create_boot_identity_material(&vault_dir, &initial_handle)?;
        let standing_psk = derive_standing_invite_psk_from_sig_sk(boot_id.device_sig_sk.as_bytes());
        let kem_seed = derive_static_kem_seed_from_sig_sk(boot_id.device_sig_sk.as_bytes());
        let (live_mesh, mut unbounded_rx) = LiveMeshEngine::bind_with_identity(
            bind_addr.as_str(), *boot_id.device_id.as_bytes(), boot_id.loaded_id.handle.as_str().to_string(),
            boot_id.device_sig_vk.as_bytes().to_vec(), zeroize::Zeroizing::new(boot_id.device_sig_sk.as_bytes().to_vec()),
            kem_seed, standing_psk,
        ).await?;
        if role_mode.is_relay() { live_mesh.set_relay_server_mode(true); }
        live_mesh.attach_persistence_paths_for_boot(
            vault_dir.join_file(VaultFileName::new("endpoints.mycenc")),
            vault_dir.join_file(VaultFileName::new("bridges.mycenc")),
        ).await;
        let local_kem_pair = live_mesh.local_static_kem_keypair()
            .and_then(|(ek, dk)| Some((MlKemEncapsKey::try_from_vec(ek).ok()?, MlKemDecapsKey::try_from_zeroizing(dk).ok()?)));
        let (inbound_tx, inbound_rx) = mpsc::channel(4096);
        let inbound_bridge_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = inbound_tx.closed() => break,
                    maybe_ev = unbounded_rx.recv() => match maybe_ev {
                        Some(ev) => if inbound_tx.send(ev).await.is_err() { break; },
                        None => break,
                    }
                }
            }
        });
        let transport: Arc<dyn CapsuleTransport> = live_mesh.clone();
        let backend = Self::new_with_transport_internal(
            vault_dir, initial_handle, transport, inbound_rx, local_kem_pair, temp_cleanup_dir,
            role_mode, local_posture_tier, Some(live_mesh), initial_relays, Some(boot_id),
        ).await?;
        backend.track_bg_task(inbound_bridge_task);
        Ok(backend)
    }

    async fn new_with_transport_internal(
        vault_dir: VaultDirPath, initial_handle: FabricHandle, transport: Arc<dyn CapsuleTransport>,
        inbound_rx: mpsc::Receiver<InboundMeshEvent>, local_kem_pair_opt: Option<(MlKemEncapsKey, MlKemDecapsKey)>,
        temp_cleanup_dir: Option<VaultDirPath>, role_mode: NodeRoleMode, local_posture_tier: AttestationPosture,
        live_mesh_handle: Option<Arc<LiveMeshEngine>>,
        initial_relays: Option<(Vec<EndpointSpec>, RelayClearPolicy)>,
        preloaded_boot: Option<BootIdentityMaterial>,
    ) -> Result<Arc<Self>, UiError> {
        vault_dir.ensure_dir_exists()?;
        let BootIdentityMaterial { device_sig_vk, loaded_id, is_fresh_id, local_recovery_secret, .. } = match preloaded_boot {
            Some(b) => b,
            None => load_or_create_boot_identity_material(&vault_dir, &initial_handle)?,
        };
        let (device_id, local_root_id) = (DeviceId::from_raw_bytes(transport.local_peer_id()), loaded_id.root_id);
        let local_suite03_sk = MlDsaSigningKey::try_from_slice(&loaded_id.suite03_sk)?;
        if role_mode.is_relay() && live_mesh_handle.is_none() { transport.set_relay_server_mode(true).await; }
        if live_mesh_handle.is_none() { transport.set_local_handle(loaded_id.handle.as_str().to_string()).await; }

        let vault = FabricVaultController::boot_daemon_only(&vault_dir, local_root_id)?;
        let manifests = verify_embedded_tauri_security_config()?;
        let vault_key = fabric_vault_aead_key(&local_suite03_sk);
        let mycblob = MycblobStreamer::with_persistent_cas(
            DEFAULT_BLOB_CAPACITANCE_BYTES, vault_dir.as_path().join("cas_store"), *vault_key.as_bytes(),
        )?;
        let local_kem_pair = local_kem_pair_opt.or_else(|| {
            transport.local_static_kem_keypair()
                .and_then(|(ek, dk)| Some((MlKemEncapsKey::try_from_vec(ek).ok()?, MlKemDecapsKey::try_from_zeroizing(dk).ok()?)))
        });
        let local_kem_ek = local_kem_pair.as_ref().map(|(ek, _)| ek.clone())
            .or_else(|| MlKemEncapsKey::try_from_vec(transport.local_static_kem_ek()).ok())
            .ok_or_else(|| UiError::LiveMesh("missing local KEM encapsulation key".into()))?;

        let boot_vault = load_vault_and_open_chained_wal::<PersistedFabricVault, _>(
            &vault_dir, LOCAL_FABRIC_STATE_FILE, MYC6_MAGIC, LOCAL_FABRIC_STATE_AAD, MAX_LOCAL_FABRIC_STATE_PERSIST_BYTES,
            LOCAL_FABRIC_WAL_FILE, WalKeyDomain::LocalMesh, &vault_key,
            if is_fresh_id { IdentityFreshness::Fresh } else { IdentityFreshness::Existing }, |p| p.version,
        );
        let local_cap_rights = if role_mode.is_relay() { CapabilityRights::blind_infra_box() } else { CapabilityRights::primary_device() };
        let HydratedEngineCore {
            kernel, custody, transfer, network_trust, records_revision, trace_sink_slot, replayed_custodians,
            mut relay_addrs, mut relay_addrs_explicitly_cleared, dht_author_records, peer_active_contact_roots,
        } = hydrate_persisted_fabric_engine(
            HydrateEngineParams {
                vault_dir, temp_cleanup_dir, vault, device_id, device_sig_vk, local_kem_ek, local_kem_pair, loaded_id,
                local_recovery_secret: local_recovery_secret.clone(), local_cap_rights, local_posture_tier, blobs: mycblob.clone(),
            },
            boot_vault.persisted, boot_vault.replayed_wal_entries,
        )?;

        let default_relay_spec =
            effective_default_home_relay_spec().and_then(|s| EndpointSpec::try_from_str(&s).ok());
        let applied_initial_relays = if let Some((init_specs, clear_policy)) = initial_relays {
            if clear_policy.clears_all() {
                let _ = transport.set_bootstrap_bridge_specs(Vec::new()).await;
                relay_addrs.clear();
                relay_addrs_explicitly_cleared = true;
                true
            } else if !init_specs.is_empty() {
                let clamped_init = clamp_relay_addrs(init_specs);
                let _ = transport
                    .set_bootstrap_bridge_specs(clamped_init.iter().map(|s| s.as_str().to_string()).collect())
                    .await;
                relay_addrs = clamp_relay_addrs(
                    transport.bootstrap_bridge_specs().await.into_iter().filter_map(|s| EndpointSpec::try_from_str(&s).ok()).collect(),
                );
                relay_addrs_explicitly_cleared = false;
                true
            } else {
                false
            }
        } else {
            false
        };
        if !kernel.local_display_name.as_str().is_empty() {
            transport.set_local_display_name(kernel.local_display_name.as_str().to_string()).await;
        }
        if let Some(psk) = kernel.active_invite_psk() {
            transport.rotate_standing_invite_psk(*psk.as_bytes()).await;
        }
        let known_cas_cids = Arc::new(StdMutex::new(kernel.known_cas_cids().clone()));
        let mut did_register_via_set = false;
        if !applied_initial_relays {
            let live_specs = transport.bootstrap_bridge_specs().await;
            if !relay_addrs.is_empty() {
                let target_specs: Vec<String> = relay_addrs.iter().map(|s| s.as_str().to_string()).collect();
                if live_specs != target_specs {
                    let _ = transport.set_bootstrap_bridge_specs(target_specs).await;
                    did_register_via_set = true;
                }
            } else if should_seed_default_home_relay(
                !live_specs.is_empty(),
                relay_addrs_explicitly_cleared,
                transport.local_addr().ip().is_loopback(),
                role_mode.is_relay(),
                default_relay_spec.is_some(),
            ) {
                if let Some(spec) = default_relay_spec {
                    let _ = transport.set_bootstrap_bridge_specs(vec![spec.as_str().to_string()]).await;
                    did_register_via_set = true;
                    relay_addrs = clamp_relay_addrs(
                        transport.bootstrap_bridge_specs().await.into_iter().filter_map(|s| EndpointSpec::try_from_str(&s).ok()).collect(),
                    );
                }
            } else if !relay_addrs_explicitly_cleared {
                relay_addrs = clamp_relay_addrs(
                    live_specs.into_iter().filter_map(|s| EndpointSpec::try_from_str(&s).ok()).collect(),
                );
            }
        } else {
            did_register_via_set = true;
        }
        if !did_register_via_set && !relay_addrs.is_empty() && let Some(ref lm) = live_mesh_handle {
            lm.register_with_bridges_and_friends().await;
        }
        if !dht_author_records.is_empty() {
            transport.seed_dht_author_records(dht_author_records.values().cloned().collect()).await;
        }
        if let Some(sec) = local_recovery_secret.as_ref()
            && crate::verified_transport_fsm::authorize_extra_rendezvous_tag_kind_kernel(true, false, false)
        {
            transport
                .register_extra_rendezvous_tag(derive_self_recovery_rendezvous_tag(ScopeId::self_recovery(sec).0.as_bytes()))
                .await;
        }

        let sync_notify = Arc::new(Notify::new());
        let hello_admitted_notify = Arc::new(Notify::new());
        let (events_tx, _) = broadcast::channel(512);
        let local_manifest = kernel.local_device_manifest().clone();
        relay_addrs.truncate(MAX_MESH_RELAY_ADDRS);
        let mut st = MeshState {
            kernel, sessions: SessionGateTable::new(), rateless: RatelessSyncTable::new(), custody, transfer,
            last_manual_pulse_by_peer: HashMap::new(), consensus_gen: EpochNum::new(1), peer_active_contact_roots,
            dht_author_records, relay_addrs, relay_addrs_explicitly_cleared, in_flight_recovery: None,
            current_epoch: EpochNum::new(1), persist_gen: PersistenceGen::ZERO, sync_notify: Arc::clone(&sync_notify),
            hello_admitted_notify: Arc::clone(&hello_admitted_notify), pending_undecrypted_capsules: HashMap::new(),
            pending_wal_entries: Vec::new(), wal_base_seq: WalFrameCount::ZERO, checkpoint_req_gen: PersistenceGen::ZERO,
            needs_full_checkpoint: false, quarantine_shareable_invites: InboundInviteQuarantine::AcceptAsStanding,
            known_cas_cids: Arc::clone(&known_cas_cids),
        };
        for ccap in replayed_custodians {
            let _ = admit_cloaked_custody_capsule_locked(&mut st, ccap);
        }
        let _ = system_control_manifest_capsule(&mut st, &local_manifest);
        let cold_boot_records = Arc::new(StdMutex::new(
            st.kernel.capsules().keys().copied().take(MAX_HUB_RECORDS).collect::<BTreeSet<(ScopeId, EntityId)>>(),
        ));
        if st.kernel.local_recovery_secret.is_some() && st.custody.last_self_recovery_custody_key.is_none() {
            let boot_friend_tickets = export_friend_tickets_typed(&transport).await;
            let fx = st.kernel.mark_anchor_dirty_explicit();
            let _ = apply_kernel_side_effects_locked(&mut st, fx, &boot_friend_tickets);
        }
        let initial_trust_plane = build_peer_trust_plane_locked(&st);
        let initial_revoked_transport = st.kernel.blocked_and_revoked_transport_peer_ids();
        rebuild_all_peer_rateless_stores_locked(&mut st);

        let state = Arc::new(AsyncMutex::new(st));
        if let Some(ref lm) = live_mesh_handle {
            lm.update_peer_trust_plane(initial_trust_plane).await;
            for pid in initial_revoked_transport {
                let _ = lm.revoke_peer(pid).await;
            }
        }
        let persist_mutex = Arc::new(AsyncMutex::new(PersistWatermarks {
            social_gen: PersistenceGen::ZERO,
            wal_port: Some(boot_vault.wal_port),
        }));
        if boot_vault.needs_initial_checkpoint {
            state.lock().await.arm_full_checkpoint();
            flush_state_and_wal_serialized(&state, &persist_mutex).await;
        }
        let sync_task = tokio::spawn(run_mesh_sync_loop(
            Arc::clone(&state),
            Arc::clone(&transport),
            live_mesh_handle.clone(),
            events_tx.clone(),
            Arc::clone(&persist_mutex),
            Arc::clone(&sync_notify),
            inbound_rx,
        ));
        let boot_tr = Arc::clone(&transport);
        let boot_wake_task = tokio::spawn(async move {
            if !boot_tr.persisted_standing_endpoints().await.is_empty() {
                let _ = boot_tr.wake_known_friends_once().await;
            }
        });
        let mut bg_init = VecDeque::with_capacity(2);
        bg_init.push_back(boot_wake_task.abort_handle());
        Ok(Arc::new(Self {
            state, network_trust, transport, live_mesh_handle, sync_notify, hello_admitted_notify, events_tx,
            manifests, mycblob, known_cas_cids, persist_mutex, records_revision, cold_boot_records, trace_sink_slot, sync_task,
            bg_tasks: StdMutex::new(bg_init),
        }))
    }

    pub async fn flush_pending_persistence(&self) {
        flush_state_and_wal_serialized(&self.state, &self.persist_mutex).await;
        if let Some(ref lm) = self.live_mesh_handle { lm.flush_persistence().await; }
    }

    pub async fn refresh_self_recovery_backup_if_configured(&self) {
        if self.state.lock().await.kernel.local_recovery_secret.is_none() {
            return;
        }
        let friend_tickets = export_friend_tickets_typed(&self.transport).await;
        let recovery_custody = {
            let mut guard = self.state.lock().await;
            let fx = guard.kernel.mark_anchor_dirty_explicit();
            apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets).0
        };
        if !recovery_custody.is_empty() {
            push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await;
            self.persist_only().await;
        }
    }

    #[must_use] pub fn sync_notify(&self) -> &Arc<Notify> { &self.sync_notify }
    #[must_use] pub fn manifests(&self) -> &VerifiedTauriManifests { &self.manifests }
    pub async fn local_kem_keypair(&self) -> Option<(MlKemEncapsKey, MlKemDecapsKey)> {
        self.state.lock().await.kernel.local_kem_pair.clone()
    }
    pub async fn has_peer_root_in_live_peers(&self, peer_id: DeviceId, root_id: RootId) -> bool {
        self.state.lock().await.sessions.has_verified_device_root(peer_id, root_id)
    }

    pub async fn evaluate_algebraic_diff_for_peer(
        &self, peer_id: DeviceId,
    ) -> Option<(bool, RecordCount, Vec<CapsuleDigest>, Vec<CapsuleDigest>)> {
        let mut guard = self.state.lock().await;
        let rid = guard.sessions.resolve_verified_root(peer_id)?;
        let store = ensure_peer_rateless_store_locked(&mut guard, peer_id, rid);
        let peel = peel_rateless_difference(store.prefix_cells(), store.prefix_cells());
        Some((
            peel.origin_equal && peel.complete,
            RecordCount::new(store.len()),
            peel.local_only.into_iter().map(CapsuleDigest::from_raw_bytes).collect(),
            peel.remote_only.into_iter().map(CapsuleDigest::from_raw_bytes).collect(),
        ))
    }

    async fn persist_only(&self) {
        let mut wm = self.persist_mutex.lock().await;
        checkpoint_full_under_persist_mutex(&mut wm, &self.state).await;
    }

    async fn flush_wal_now(&self) {
        flush_state_and_wal_serialized(&self.state, &self.persist_mutex).await;
    }

    #[cfg(test)] pub(crate) async fn scope_ratchet_epoch(&self, scope_id: ScopeId) -> Option<u64> {
        self.state.lock().await.kernel.scope_ratchet_epoch(scope_id)
    }
    pub async fn filter_custody_acked(&self, entity_ids: &[EntityId]) -> Vec<EntityId> {
        let guard = self.state.lock().await;
        entity_ids.iter().copied().filter(|&eid| guard.custody.is_entity_acked(eid)).collect()
    }
    pub async fn put_record_no_persist(&self, req: PutRecordRequest) -> Result<FabricRecord, UiError> {
        self.put_record_inner(req, PersistMode::Batched).await
    }

    async fn put_record_inner(&self, req: PutRecordRequest, mode: PersistMode) -> Result<FabricRecord, UiError> {
        let connected = self.transport.connected_peers().await;
        let ((rec, cap, direct_targets, cloaked_caps), hello_targets) = {
            let mut guard = self.state.lock().await;
            let (_auth_rec, stored, old_digest, fx) = guard.kernel.execute_local_put(&req)?;
            update_rateless_for_stored_capsule_locked(&mut guard, old_digest, &stored);
            let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
            let out = finalize_local_write_locked(
                &mut guard, stored, Some(&req.payload), req.edit_kind,
                &req.extra_direct_peers, &req.custody_targets, req.custody_ack, &connected,
            );
            let total_anchors = RecordCount::new(guard.kernel.local_scope_anchors.len());
            let h_targets: Vec<ConnectedPeerInfo> = connected.into_iter().filter(|cp| {
                let pid = DeviceId::from_raw_bytes(cp.peer_id);
                out.2.contains(&pid) && guard.sessions.should_advertise_scope_anchors(pid, total_anchors)
            }).collect();
            (out, h_targets)
        };
        if !hello_targets.is_empty() {
            send_principal_hello_to_peers(&self.state, &self.transport, &hello_targets, HelloDirection::Reply).await;
        }
        self.dispatch_sealed_write_inner(cap, direct_targets, cloaked_caps, mode).await;
        Ok(rec)
    }

    pub async fn update_contact_policy_no_persist(&self, policy: ContactPolicyState) {
        self.update_contact_policy_inner(policy, PersistMode::Batched).await;
    }

    async fn update_contact_policy_inner(&self, policy: ContactPolicyState, mode: PersistMode) {
        let (unblocked_transport_pids, re_hello_pids, revoked_changed, trust_plane, need_anchor_flush, events) = {
            let mut guard = self.state.lock().await;
            let unblocked_roots: Vec<RootId> = guard.kernel.scope_policy().blocked_roots.iter().copied()
                .filter(|r| !policy.blocked_roots.contains(r) && !policy.revoked_roots.contains(r)).collect();
            let unblocked_any = !unblocked_roots.is_empty();
            let (revoked_changed, mut fx) = guard.kernel.update_contact_policy(policy);
            if fx.wal_entries.is_empty() && !revoked_changed { return; }
            let unblocked_pids = guard.kernel.unblocked_transport_peer_ids(&unblocked_roots);
            let (soft_set, rev_set) = (guard.kernel.scope_policy().soft_bridge_roots.clone(), guard.kernel.scope_policy().revoked_roots.clone());
            let quarantine = guard.quarantine_shareable_invites;
            let promoted_pids = guard.sessions.apply_contact_policy(&soft_set, quarantine);
            let mut re_hello: BTreeSet<[u8; 32]> = promoted_pids.into_iter().map(|d| *d.as_bytes()).collect();
            for &pid in &unblocked_pids {
                guard.sessions.clear_local_manifest_cache_for(DeviceId::from_raw_bytes(pid));
                re_hello.insert(pid);
            }
            for rid in &rev_set {
                guard.custody.purge_peer_osc_session(rid);
                let revoked_pids: Vec<DeviceId> = guard.sessions.verified_sessions()
                    .filter(|(_, s)| s.root_id() == *rid || RootId::from_raw_bytes(*s.device_id().as_bytes()) == *rid)
                    .map(|(&pid, _)| pid).collect();
                for pid in revoked_pids { guard.sessions.mark_device_revoked(pid); }
            }
            let events = std::mem::take(&mut fx.fabric_events);
            let refresh_anchor = apply_non_anchor_side_effects_locked(&mut guard, fx);
            let need_anchor = refresh_anchor && guard.kernel.is_anchor_dirty() && guard.kernel.local_recovery_secret.is_some();
            let trust_plane = reseed_network_trust_locked(&guard);
            if unblocked_any || !re_hello.is_empty() { guard.sync_notify.notify_one(); }
            if !mode.is_immediate() && revoked_changed { guard.arm_full_checkpoint(); }
            (unblocked_pids, re_hello, revoked_changed, trust_plane, need_anchor, events)
        };
        let recovery_custody = if need_anchor_flush {
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let mut guard = self.state.lock().await;
            if guard.kernel.is_anchor_dirty() { flush_recovery_anchor_if_dirty_locked(&mut guard, &friend_tickets) } else { Vec::new() }
        } else { Vec::new() };
        if let Some(ref lm) = self.live_mesh_handle {
            for pid in unblocked_transport_pids { lm.unrevoke_peer(pid).await; }
            lm.update_peer_trust_plane(trust_plane).await;
        }
        if !re_hello_pids.is_empty() {
            let targets: Vec<_> = self.transport.connected_peers().await.into_iter().filter(|c| re_hello_pids.contains(&c.peer_id)).collect();
            if !targets.is_empty() { send_principal_hello_to_peers(&self.state, &self.transport, &targets, HelloDirection::Initial).await; }
        }
        if !recovery_custody.is_empty() { push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await; }
        if mode.is_immediate() {
            if revoked_changed { self.persist_only().await; } else { self.flush_wal_now().await; }
        } else if self.state.lock().await.needs_auto_wal_flush() { self.flush_wal_now().await; }
        emit_fabric_events(&self.events_tx, events);
    }

    pub async fn disconnect_or_purge_peers_no_persist(&self, peer_ids: &[DeviceId], disposition: PurgeDisposition) {
        self.disconnect_or_purge_peers_inner(peer_ids, disposition, PersistMode::Batched).await;
    }

    pub async fn disconnect_or_purge_peers(&self, peer_ids: &[DeviceId], disposition: PurgeDisposition) {
        self.disconnect_or_purge_peers_inner(peer_ids, disposition, PersistMode::Immediate).await;
    }

    async fn disconnect_or_purge_peers_inner(&self, peer_ids: &[DeviceId], disposition: PurgeDisposition, mode: PersistMode) {
        if peer_ids.is_empty() {
            return;
        }
        for &peer_id in peer_ids {
            if disposition.revokes_transport_peer() {
                self.transport.revoke_peer(*peer_id.as_bytes()).await;
                self.transport.remove_known_friend(*peer_id.as_bytes()).await;
            } else if matches!(disposition, PurgeDisposition::DissolveFriendship)
                && let Some(ref lm) = self.live_mesh_handle
            {
                lm.dissolve_peer_friendship(*peer_id.as_bytes()).await;
            }
        }
        let friend_tickets = export_friend_tickets_typed(&self.transport).await;
        let (trust_plane, recovery_custody, events) = {
            let mut guard = self.state.lock().await;
            let mut fx = KernelSideEffects::empty();
            for &peer_id in peer_ids {
                let verified_rid = guard
                    .sessions
                    .remove_device(peer_id)
                    .map(|s| s.root_id())
                    .or_else(|| guard.kernel.find_manifest_root_for_device(peer_id));
                guard.rateless.remove_peer(peer_id);
                guard.last_manual_pulse_by_peer.remove(&peer_id);
                if let Some(rid) = verified_rid {
                    guard.peer_active_contact_roots.remove(&rid);
                }
                if disposition.blocks_root() {
                    if let Some(rid) = verified_rid {
                        fx.merge(guard.kernel.add_blocked_root(rid));
                    }
                    fx.merge(guard.kernel.add_blocked_root(RootId::from_raw_bytes(*peer_id.as_bytes())));
                }
                guard.kernel.emit_trace(FabricTraceKind::PeerLinkDown { peer_device: peer_id });
            }
            fx.mark_all_rateless_dirty();
            fx.fabric_events.push(FabricEvent::PresenceChanged);
            fx.fabric_events.push(FabricEvent::ContactsChanged);
            let (recovery_custody, events) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
            let trust_plane = reseed_network_trust_locked(&guard);
            guard.bump_records_revision();
            if !mode.is_immediate() {
                guard.arm_full_checkpoint();
            }
            (trust_plane, recovery_custody, events)
        };
        if let Some(ref lm) = self.live_mesh_handle {
            lm.update_peer_trust_plane(trust_plane).await;
        }
        let remaining_connected = self.transport.connected_peers().await;
        if !remaining_connected.is_empty() {
            send_principal_hello_to_peers(&self.state, &self.transport, &remaining_connected, HelloDirection::Initial).await;
        }
        if !recovery_custody.is_empty() {
            push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await;
        }
        if mode.is_immediate() {
            self.persist_only().await;
        } else if self.state.lock().await.needs_auto_wal_flush() {
            self.flush_wal_now().await;
        }
        emit_fabric_events(&self.events_tx, events);
    }

    async fn dispatch_sealed_write_inner(
        &self, cap: SpacetimeCapsule, direct_targets: Vec<DeviceId>, cloaked_caps: Vec<SpacetimeCapsule>,
        mode: PersistMode,
    ) {
        for pid in direct_targets {
            send_capsule_frame(&self.transport, pid, cap.clone()).await;
        }
        if !cloaked_caps.is_empty() {
            push_cloaked_custody_frames(&self.transport, &self.state, cloaked_caps).await;
        }
        if mode.is_immediate() || self.state.lock().await.needs_auto_wal_flush() {
            self.flush_wal_now().await;
        }
    }

    async fn prepare_recovery_backup_mesh(
        &self, rotation: RecoveryRotationPolicy, mode: RecoveryRevisionMode,
    ) -> Result<(RecoveryCode, ScopeId, BackupRevision, PeerCount), UiError> {
        let bump_revision = matches!(mode, RecoveryRevisionMode::BumpAndPublish);
        let friend_tickets = export_friend_tickets_typed(&self.transport).await;
        let (code, rec_scope, slot_tag, rev, recovery_custody) = {
            let mut guard = self.state.lock().await;
            let (secret, changed, mut fx) = guard.kernel.ensure_or_rotate_recovery_secret(rotation)?;
            let (rec_scope, _) = ScopeId::self_recovery(&secret);
            if bump_revision {
                guard.kernel.local_backup_revision = guard.kernel.local_backup_revision.saturating_add(BackupRevision::new(1));
            }
            if bump_revision || changed || guard.custody.last_self_recovery_custody_key.is_none() {
                fx.merge(guard.kernel.mark_anchor_dirty_explicit());
            } else if guard.kernel.is_anchor_dirty() {
                fx.refresh_recovery_anchor = true;
            }
            let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
            let slot_tag = guard
                .custody
                .last_self_recovery_custody_key
                .as_ref()
                .map(|(tag, _, _)| ScopeId::from_raw_bytes(*tag.as_bytes()))
                .unwrap_or(rec_scope);
            (RecoveryCode::encode_from_secret(&secret), rec_scope, slot_tag, guard.kernel.local_backup_revision, recovery_custody)
        };
        if bump_revision || !recovery_custody.is_empty() {
            self.transport.register_extra_rendezvous_tag(derive_self_recovery_rendezvous_tag(rec_scope.as_bytes())).await;
            let pushed = push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await;
            self.persist_only().await;
            Ok((code, slot_tag, rev, pushed))
        } else {
            Ok((code, slot_tag, rev, PeerCount::ZERO))
        }
    }
}

impl SpacetimeBackend for MeshSpacetimeBackend {
    fn local_peer_id(&self) -> DeviceId { DeviceId::from_raw_bytes(self.transport.local_peer_id()) }
    fn local_root_id(&self) -> BoxFuture<'_, RootId> { Box::pin(async move { self.state.lock().await.kernel.local_root_id }) }
    fn local_handle(&self) -> BoxFuture<'_, FabricHandle> {
        Box::pin(async move { self.state.lock().await.kernel.local_handle.clone() })
    }

    fn identity_snapshot(&self) -> BoxFuture<'_, FabricIdentitySnapshot> {
        Box::pin(async move {
            let guard = self.state.lock().await;
            let (listen_addr, advertised_addr) = (self.transport.local_addr(), self.transport.advertised_addr());
            let beacon = build_l2_custody_beacon(
                guard.kernel.local_peer_id,
                UnicastPort::new(listen_addr.port()),
                guard.custody.custody_burden_ewma_bps,
                &guard.custody.custodian_capsules,
            );
            guard.kernel.build_identity_snapshot(guard.current_epoch, listen_addr, advertised_addr, guard.relay_addrs.clone(), beacon)
        })
    }

    fn update_local_profile_metadata(&self, meta: LocalProfileMetadata) -> BoxFuture<'_, Result<ProfileRevision, UiError>> {
        Box::pin(async move {
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let (new_handle, new_display_name, new_rev, recovery_custody, events) = {
                let mut guard = self.state.lock().await;
                let new_rev = guard.kernel.apply_local_profile_metadata(meta)?;
                let fx = guard.kernel.mark_anchor_dirty_explicit();
                let (recovery_custody, events) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                (guard.kernel.local_handle.clone(), guard.kernel.local_display_name.clone(), new_rev, recovery_custody, events)
            };
            self.transport.set_local_handle(new_handle.as_str().to_string()).await;
            self.transport.set_local_display_name(new_display_name.as_str().to_string()).await;
            let connected = self.transport.connected_peers().await;
            send_principal_hello_to_peers(&self.state, &self.transport, &connected, HelloDirection::Initial).await;
            if !recovery_custody.is_empty() { push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await; }
            self.persist_only().await;
            emit_fabric_events(&self.events_tx, events);
            Ok(new_rev)
        })
    }

    fn set_local_display_name(&self, name: DisplayNameHint) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let raw = name.as_str().to_string();
            self.state.lock().await.kernel.set_local_display_name(name);
            self.transport.set_local_display_name(raw).await;
        })
    }

    fn export_portable_backup<'a>(&'a self, passphrase: &'a BackupPassphrase) -> BoxFuture<'a, Result<OpaqueRecordPayload, UiError>> {
        Box::pin(async move {
            let (vault_data, opened_base, cids) = {
                let mut guard = self.state.lock().await;
                let snap = prepare_persist_fabric_snapshot(&mut guard);
                let cids: Vec<CasCid> = guard.kernel.known_cas_cids().iter().copied().collect();
                (snap.vault_data, guard.kernel.build_opened_portable_backup(OpaqueRecordPayload::default(), Vec::new()), cids)
            };
            let mut vault_cbor = zeroize::Zeroizing::new(Vec::with_capacity(8192));
            ciborium::into_writer(&vault_data, &mut *vault_cbor)
                .map_err(|e| UiError::InvalidIpcRequest(format!("encode vault backup CBOR: {e}")))?;
            export_portable_backup_from_parts(opened_base, OpaqueRecordPayload::from_slice(&vault_cbor), cids, &self.mycblob, passphrase).await
        })
    }

    fn get_recovery_code_info(
        &self, rotation: RecoveryRotationPolicy,
    ) -> BoxFuture<'_, Result<(RecoveryCode, ScopeId, BackupRevision), UiError>> {
        Box::pin(async move {
            let (code, slot, rev, _) = self.prepare_recovery_backup_mesh(rotation, RecoveryRevisionMode::ReadExisting).await?;
            Ok((code, slot, rev))
        })
    }

    fn publish_identity_backup(
        &self, rotation: RecoveryRotationPolicy,
    ) -> BoxFuture<'_, Result<(RecoveryCode, ScopeId, BackupRevision, PeerCount), UiError>> {
        Box::pin(async move { self.prepare_recovery_backup_mesh(rotation, RecoveryRevisionMode::BumpAndPublish).await })
    }

    fn restore_identity_backup<'a>(
        &'a self, recovery_code: &'a RecoveryCode, device_label: Option<DeviceLabel>,
    ) -> BoxFuture<'a, Result<(RootId, FabricHandle, BackupRevision), UiError>> {
        Box::pin(async move {
            let secret = recovery_code.decode_secret()?;
            let (rec_scope, epoch0_secret) = ScopeId::self_recovery(&secret);
            let (immediate_opt, rx_opt, role) = {
                let mut guard = self.state.lock().await;
                if let Some(ref mut inflight) = guard.in_flight_recovery {
                    if inflight.rec_scope != rec_scope {
                        return Err(UiError::InvalidIpcRequest(
                            "another identity recovery probe is already in flight".into(),
                        ));
                    }
                    if inflight.candidate_label.is_none() && device_label.is_some() {
                        inflight.candidate_label = device_label.clone();
                    }
                    let (tx, rx) = oneshot::channel();
                    if !inflight.try_push_waiter(tx) {
                        return Err(UiError::InvalidIpcRequest(
                            "identity recovery probe waiter queue full".into(),
                        ));
                    }
                    (None, Some(rx), RecoveryProbeRole::Follower)
                } else if let Some(res) = try_recover_from_existing_custody_locked(&mut guard, &secret, device_label.clone()) {
                    (Some(res), None, RecoveryProbeRole::Leader)
                } else {
                    let (tx, rx) = oneshot::channel();
                    guard.in_flight_recovery = Some(InFlightRecovery {
                        rec_scope,
                        candidate_secret: secret.clone(),
                        candidate_label: device_label,
                        waiters: vec![tx],
                    });
                    (None, Some(rx), RecoveryProbeRole::Leader)
                }
            };
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let rtag = RendezvousTag::from_raw_bytes(derive_self_recovery_rendezvous_tag(rec_scope.as_bytes()));
            assert!(verify_self_recovery_tag_preimage(rtag.as_bytes(), rec_scope.as_bytes()));
            if let Some((_, null_caps)) = immediate_opt {
                push_cloaked_custody_frames(&self.transport, &self.state, null_caps).await;
            } else if let Some(mut rx) = rx_opt {
                let mut cancel_guard = InFlightRecoveryCancelGuard { state: &self.state, rec_scope, role, disarmed: false };
                let tr = Arc::clone(&self.transport);
                let st = Arc::clone(&self.state);
                let res = await_in_flight_recovery_probe(&tr, rec_scope, role, &mut rx, || {
                    let (tr2, st2) = (Arc::clone(&tr), Arc::clone(&st));
                    Box::pin(async move { pulse_connected_peers_once(&tr2, &st2).await })
                }).await;
                drop(rx);
                cancel_guard.disarmed = true;
                if let Err(err) = res {
                    InFlightRecovery::clear_slot_on_abort(&mut self.state.lock().await.in_flight_recovery, rec_scope, role);
                    return Err(err);
                }
            }
            self.transport.register_extra_rendezvous_tag(*rtag.as_bytes()).await;
            let (root_id, handle, rev, ticket_uris, manifest_cap, recovery_custody, trust_plane) = {
                let mut guard = self.state.lock().await;
                let lrid = guard.kernel.local_root_id;
                let mut fx = guard.kernel.ensure_deterministic_scope(rec_scope, &epoch0_secret, &[lrid]);
                let mut uris = guard.kernel.last_recovered_friend_tickets().to_vec();
                if uris.is_empty() {
                    uris = guard.kernel.raw_plaintexts().iter().find_map(|(&(sid, _), raw)| {
                        (sid == rec_scope).then(|| decode_identity_anchor(raw).map(|a| a.friend_ticket_uris)).flatten()
                    }).unwrap_or_default();
                    let _ = guard.kernel.merge_recovered_friend_tickets(&uris);
                }
                let mut merged_tickets = friend_tickets;
                for u in &uris { if !merged_tickets.contains(u) { merged_tickets.push(u.clone()); } }
                let manifest = guard.kernel.local_device_manifest().clone();
                let manifest_cap = store_system_control_payload_locked(
                    &mut guard, lrid, sysctrl_manifest_entity_id(lrid), &SystemControlPayload::DeviceManifest(manifest),
                )?;
                guard.sessions.clear_all_local_manifest_caches();
                fx.merge(guard.kernel.mark_anchor_dirty_explicit());
                fx.mark_all_rateless_dirty();
                let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut guard, fx, &merged_tickets);
                let trust_plane = reseed_network_trust_locked(&guard);
                (lrid, guard.kernel.local_handle.clone(), guard.kernel.local_backup_revision, uris, manifest_cap, recovery_custody, trust_plane)
            };
            if let Some(ref lm) = self.live_mesh_handle { lm.update_peer_trust_plane(trust_plane).await; }
            self.transport.set_local_handle(handle.as_str().to_string()).await;
            let connected = self.transport.connected_peers().await;
            send_principal_hello_to_peers(&self.state, &self.transport, &connected, HelloDirection::Initial).await;
            let _ = broadcast_capsule_frame(&self.transport, manifest_cap, None).await;
            let sync_frames: Vec<(DeviceId, MeshSyncFrame)> = {
                let mut guard = self.state.lock().await;
                connected.iter().filter_map(|cp| {
                    let pid = DeviceId::from_raw_bytes(cp.peer_id);
                    build_sync_frame_for_peer(&mut guard, pid).map(|sf| (pid, sf))
                }).collect()
            };
            for (pid, sf) in sync_frames { let _ = self.transport.send_frame_to(*pid.as_bytes(), &sf).await; }
            if !recovery_custody.is_empty() { push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await; }
            let local_pid = self.local_peer_id();
            for t in ticket_uris.into_iter().filter_map(|u| u.decode_ticket().ok()).filter(|t| DeviceId::from_raw_bytes(t.peer_id_array()) != local_pid) {
                self.transport.spawn_dial_ticket_background(t);
            }
            for ev in [FabricEvent::PresenceChanged, FabricEvent::ContactsChanged, FabricEvent::ConstellationChanged] {
                let _ = self.events_tx.send(ev);
            }
            self.persist_only().await;
            Ok((root_id, handle, rev))
        })
    }

    fn provision_device(&self, req: ProvisionDeviceRequest) -> BoxFuture<'_, Result<ManifestEpoch, UiError>> {
        Box::pin(async move {
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let (new_epoch, manifest_cap, cloaked_caps, trust_plane, events) = {
                let mut guard = self.state.lock().await;
                let (signed, manifest_cap, _old_digest, fx) = guard.kernel.provision_device(req)?;
                guard.sessions.clear_all_local_manifest_caches();
                let (cloaked_caps, events) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                let trust_plane = reseed_network_trust_locked(&guard);
                (ManifestEpoch::new(signed.epoch), manifest_cap, cloaked_caps, trust_plane, events)
            };
            if let Some(ref lm) = self.live_mesh_handle {
                lm.update_peer_trust_plane(trust_plane).await;
            }
            let _ = broadcast_capsule_frame(&self.transport, manifest_cap, None).await;
            if !cloaked_caps.is_empty() {
                push_cloaked_custody_frames(&self.transport, &self.state, cloaked_caps).await;
            }
            self.persist_only().await;
            emit_fabric_events(&self.events_tx, events);
            Ok(new_epoch)
        })
    }

    fn revoke_device(
        &self, target_device_id: DeviceId, active_explicit_scopes: Vec<(ScopeId, Vec<RootId>)>,
    ) -> BoxFuture<'_, Result<ManifestEpoch, UiError>> {
        Box::pin(async move {
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let (new_epoch, manifest_cap, commit_caps, cloaked_caps, trust_plane, events) = {
                let mut guard = self.state.lock().await;
                let (signed, manifest_cap, commit_caps, fx) =
                    guard.kernel.revoke_device(target_device_id, active_explicit_scopes)?;
                guard.sessions.mark_device_revoked(target_device_id);
                guard.sessions.clear_all_local_manifest_caches();
                let (cloaked_caps, events) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                let trust_plane = reseed_network_trust_locked(&guard);
                (ManifestEpoch::new(signed.epoch), manifest_cap, commit_caps, cloaked_caps, trust_plane, events)
            };
            if let Some(ref lm) = self.live_mesh_handle {
                lm.update_peer_trust_plane(trust_plane).await;
            }
            self.transport.revoke_peer(*target_device_id.as_bytes()).await;
            self.transport.remove_known_friend(*target_device_id.as_bytes()).await;
            let _ = broadcast_capsule_frame(&self.transport, manifest_cap, Some(target_device_id)).await;
            for ccap in commit_caps {
                let _ = broadcast_capsule_frame(&self.transport, ccap, Some(target_device_id)).await;
            }
            if !cloaked_caps.is_empty() {
                push_cloaked_custody_frames(&self.transport, &self.state, cloaked_caps).await;
            }
            self.persist_only().await;
            emit_fabric_events(&self.events_tx, events);
            Ok(new_epoch)
        })
    }

    fn is_device_revoked(&self, device_id: DeviceId) -> BoxFuture<'_, RevocationStatus> {
        Box::pin(async move {
            let guard = self.state.lock().await;
            let as_root = RootId::from_raw_bytes(*device_id.as_bytes());
            if guard.kernel.is_revoked_root(as_root) || guard.kernel.local_device_manifest().is_device_revoked(device_id.as_bytes()) {
                RevocationStatus::Revoked
            } else {
                RevocationStatus::Active
            }
        })
    }
    fn vault_unlock<'a>(
        &'a self, passphrase: &'a VaultPassphrase,
    ) -> BoxFuture<'a, Result<(RecordCount, Vec<OpaqueRecordPayload>), UiError>> {
        Box::pin(async move { self.state.lock().await.kernel.vault.unlock(passphrase) })
    }
    fn vault_lock(&self) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move { self.state.lock().await.kernel.vault.lock_on_screen_off(); Ok(()) })
    }
    fn set_record_admission_hook(&self, hook: Arc<dyn RecordAdmissionHook>) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.state.lock().await.kernel.admission_hook = hook; })
    }

    fn ensure_deterministic_scope(
        &self, scope_id: ScopeId, shared_secret: DeterministicEpochSeed, writers: Vec<RootId>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (friend_tickets, connected) =
                tokio::join!(export_friend_tickets_typed(&self.transport), self.transport.connected_peers());
            let (recovery_custody, hello_targets) = {
                let mut guard = self.state.lock().await;
                let scope_was_new = !guard.kernel.has_scope_ratchet(scope_id);
                let fx = guard.kernel.ensure_deterministic_scope(scope_id, &shared_secret, &writers);
                if scope_was_new || !fx.is_empty() { guard.arm_full_checkpoint(); }
                let (local_root, total_anchors) =
                    (guard.kernel.local_root_id, RecordCount::new(guard.kernel.local_scope_anchors.len()));
                let targets: Vec<ConnectedPeerInfo> = connected.into_iter().filter(|cp| {
                    let pid = DeviceId::from_raw_bytes(cp.peer_id);
                    let eligible = guard.sessions.resolve_verified_root(pid)
                        .or_else(|| guard.kernel.find_manifest_root_for_device(pid))
                        .is_some_and(|rid| rid != local_root && writers.contains(&rid));
                    eligible && guard.sessions.should_advertise_scope_anchors(pid, total_anchors)
                }).collect();
                (apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets).0, targets)
            };
            if !hello_targets.is_empty() {
                send_principal_hello_to_peers(&self.state, &self.transport, &hello_targets, HelloDirection::Reply).await;
            }
            if !recovery_custody.is_empty() { push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await; }
        })
    }

    fn ensure_explicit_ratchet_scope(
        &self, scope_id: ScopeId, members: Vec<RootId>, newly_revoked: Vec<RootId>,
    ) -> BoxFuture<'_, Result<ExplicitScopeChanged, UiError>> {
        Box::pin(async move {
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let (changed, commit_cap, recovery_custody) = {
                let mut guard = self.state.lock().await;
                let (changed, cap_opt, _old_digest, fx) =
                    guard.kernel.ensure_explicit_ratchet_scope(scope_id, &members, &newly_revoked)?;
                if changed.is_changed() {
                    guard.rateless.clear_quiescent();
                }
                let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                (changed, cap_opt, recovery_custody)
            };
            if !recovery_custody.is_empty() {
                push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await;
            }
            if let Some(ccap) = commit_cap {
                let _ = broadcast_capsule_frame(&self.transport, ccap, None).await;
                self.persist_only().await;
            }
            Ok(changed)
        })
    }

    fn is_root_authorized_in_scope(&self, scope_id: ScopeId, root_id: RootId) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.state.lock().await.kernel.is_root_authorized_in_scope(scope_id, root_id) })
    }

    fn put_record(&self, req: PutRecordRequest) -> BoxFuture<'_, Result<FabricRecord, UiError>> {
        Box::pin(async move { self.put_record_inner(req, PersistMode::Immediate).await })
    }

    fn put_record_with_persist(&self, req: PutRecordRequest, mode: PersistMode) -> BoxFuture<'_, Result<FabricRecord, UiError>> {
        Box::pin(async move { self.put_record_inner(req, mode).await })
    }

    fn delete_record(
        &self, scope_id: ScopeId, entity_id: EntityId, parent_fold: ParentFold, policy: ScopePolicy, custody_targets: Vec<RootId>,
    ) -> BoxFuture<'_, Result<FabricRecord, UiError>> {
        Box::pin(async move {
            let connected = self.transport.connected_peers().await;
            let (rec, tomb, direct_targets, cloaked_caps) = {
                let mut guard = self.state.lock().await;
                let (_auth_rec, stored, old_digest, fx) = guard.kernel.execute_local_delete(scope_id, entity_id, parent_fold, policy)?;
                update_rateless_for_stored_capsule_locked(&mut guard, old_digest, &stored);
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                finalize_local_write_locked(&mut guard, stored, None, RecordEditKind::Edit, &[], &custody_targets, CustodyAckTracking::Untracked, &connected)
            };
            self.dispatch_sealed_write_inner(tomb, direct_targets, cloaked_caps, PersistMode::Immediate).await;
            Ok(rec)
        })
    }

    fn get_record(&self, scope_id: ScopeId, entity_id: EntityId) -> BoxFuture<'_, Option<FabricRecord>> {
        Box::pin(async move { self.state.lock().await.kernel.get_record(scope_id, entity_id) })
    }
    fn get_capsule(&self, scope_id: ScopeId, entity_id: EntityId) -> BoxFuture<'_, Option<SpacetimeCapsule>> {
        Box::pin(async move { self.state.lock().await.kernel.get_capsule(scope_id, entity_id).cloned() })
    }

    fn ingest_external_capsule(&self, cap: SpacetimeCapsule) -> BoxFuture<'_, Result<Option<FabricRecord>, UiError>> {
        Box::pin(async move {
            let rec_opt = {
                let mut guard = self.state.lock().await;
                let Some((auth_rec, stored, old_digest, wire_bytes, fx)) = guard.kernel.ingest_external_capsule(cap)? else {
                    return Ok(None);
                };
                let new_digest = CapsuleDigest::from_raw_bytes(stored.state_digest());
                update_rateless_for_stored_capsule_locked(&mut guard, old_digest, &stored);
                if old_digest != Some(new_digest) {
                    record_unsolicited_verified_work_for_peer_locked(&guard, auth_rec.record().sender_device_id, wire_bytes);
                }
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                Some(auth_rec.into_record())
            };
            if let Some(ref rec) = rec_opt {
                self.flush_wal_now().await;
                let _ = self.events_tx.send(FabricEvent::RecordIngested { record: rec.clone() });
            }
            Ok(rec_opt)
        })
    }

    fn list_records(&self) -> BoxFuture<'_, Vec<FabricRecord>> { Box::pin(async move { self.state.lock().await.kernel.list_records() }) }
    fn records_revision(&self) -> u64 { self.records_revision.load(Ordering::Acquire) }
    fn cold_boot_record_keys(&self) -> Option<BTreeSet<(ScopeId, EntityId)>> { self.cold_boot_records.lock().ok().map(|g| g.clone()) }

    fn purge_local_records(&self, keys: Vec<(ScopeId, EntityId)>, exclude_entities: Vec<EntityId>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            {
                let mut guard = self.state.lock().await;
                let fx = guard.kernel.purge_local_records(&keys, &exclude_entities);
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
            }
            self.flush_wal_now().await;
        })
    }

    fn is_custody_acked(&self, entity_id: EntityId) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.state.lock().await.custody.is_entity_acked(entity_id) })
    }
    fn filter_custody_acked<'a>(&'a self, entity_ids: &'a [EntityId]) -> BoxFuture<'a, Vec<EntityId>> {
        Box::pin(async move { MeshSpacetimeBackend::filter_custody_acked(self, entity_ids).await })
    }
    fn acked_custody_entities(&self) -> BoxFuture<'_, Vec<AckedCustodyRecord>> {
        Box::pin(async move { self.state.lock().await.custody.acked_records_snapshot() })
    }
    fn blob_streamer(&self) -> &MycblobStreamer { &self.mycblob }
    fn put_blob(&self, filename: &AssetFilename, mime: &MimeType, bytes: &BlobPlaintext) -> Result<MycblobUriString, UiError> {
        register_blob_in_streamer(&self.mycblob, filename, mime, bytes)
    }

    fn serve_blob_range(
        &self, bao_root: BaoRoot, filename: &AssetFilename, range_header: &HttpRangeHeader,
    ) -> Result<MycblobResponse, UiError> {
        serve_blob_from_streamer(&self.mycblob, bao_root, filename, range_header)
    }

    fn put_cas_blob(&self, mime: &MimeType, plaintext: &BlobPlaintext) -> Result<(CasCid, BaoRoot), UiError> {
        let (cid, bao) = CasStorePort::put_cas_blob(&self.mycblob, mime, plaintext)?;
        if let Ok(mut g) = self.known_cas_cids.lock() { bounded_btree_set_insert(&mut g, cid, TableSlotCap::new(MAX_KNOWN_CAS_CIDS)); }
        Ok((cid, bao))
    }

    fn delete_cas_blob(&self, cid: CasCid) -> Result<(), UiError> {
        if let Ok(mut g) = self.known_cas_cids.lock() { g.remove(&cid); }
        CasStorePort::delete_cas_blob(&self.mycblob, cid)
    }

    fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, PairTicketUri), UiError>> {
        Box::pin(async move {
            let (ticket, raw_uri) = self.transport.mint_pair_ticket().await?;
            let uri = PairTicketUri::try_from_str(&raw_uri)?;
            Ok((ticket, uri))
        })
    }

    fn rotate_standing_invite_psk(&self, new_psk: InvitePsk32) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            let raw = *new_psk.as_bytes();
            self.state.lock().await.kernel.set_active_invite_psk(new_psk);
            self.transport.rotate_standing_invite_psk(raw).await;
            self.persist_only().await;
            Ok(())
        })
    }

    fn set_inbound_invite_quarantine(&self, policy: InboundInviteQuarantine) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.state.lock().await.quarantine_shareable_invites = policy;
            self.transport.set_quarantine_shareable_invites(policy.is_quarantined()).await;
        })
    }

    fn promote_peer_to_standing(&self, root_id: RootId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (device_ids, sync_frames): (Vec<DeviceId>, Vec<(DeviceId, MeshSyncFrame)>) = {
                let mut guard = self.state.lock().await;
                if guard.kernel.is_blocked_root(root_id) || guard.kernel.is_revoked_root(root_id) {
                    return;
                }
                guard.kernel.remove_soft_bridge_root(root_id);
                guard.sessions.promote_root_to_standing(root_id);
                rebuild_all_peer_rateless_stores_locked(&mut guard);
                let mut ids: BTreeSet<DeviceId> = guard
                    .sessions
                    .verified_sessions()
                    .filter_map(|(&did, s)| (s.root_id() == root_id).then_some(did))
                    .collect();
                if let Some(m) = guard.kernel.peer_device_manifest(root_id) {
                    for dev in &m.devices { ids.insert(DeviceId::from_raw_bytes(dev.device_id)); }
                }
                let mut frames = Vec::new();
                for &did in &ids {
                    let was_quiescent = guard.rateless.is_quiescent(did);
                    guard.rateless.clear_peer_quiescent(did);
                    if guard.sessions.resolve_verified_root(did) == Some(root_id) {
                        if was_quiescent {
                            guard.kernel.emit_trace(FabricTraceKind::PeerLinkUp {
                                peer_device: did,
                                peer_root: root_id,
                                medium: TraceMediumKind::DirectIp,
                                mode: PairModeKind::StandingContact,
                            });
                        }
                        if let Some(sf) = build_sync_frame_for_peer(&mut guard, did) {
                            frames.push((did, sf));
                        }
                    }
                }
                (ids.into_iter().collect(), frames)
            };
            for did in &device_ids { let _ = self.transport.promote_soft_bridge_to_friend(*did.as_bytes()).await; }
            let connected = self.transport.connected_peers().await;
            let targets: Vec<_> = connected
                .into_iter()
                .filter(|c| device_ids.contains(&DeviceId::from_raw_bytes(c.peer_id)))
                .collect();
            if !targets.is_empty() {
                send_principal_hello_to_peers(&self.state, &self.transport, &targets, HelloDirection::Initial).await;
            }
            for (did, sf) in sync_frames {
                let _ = self.transport.send_frame_to(*did.as_bytes(), &sf).await;
            }
            self.persist_only().await;
            let _ = self.events_tx.send(FabricEvent::PresenceChanged);
            let _ = self.events_tx.send(FabricEvent::ContactsChanged);
        })
    }

    fn connect_pair_ticket<'a>(
        &'a self, ticket: &'a LivePairTicket, mode: PairModeKind,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        Box::pin(async move {
            let soft_bridge = mode.is_soft_bridge();
            let bridges = ticket.bridges.clone();
            let target_pid = DeviceId::from_raw_bytes(ticket.peer_id_array());
            let had_prior_entry = {
                let ticket_addr = EndpointSpec::try_from_str(&ticket.udp_addr)?;
                let mut guard = self.state.lock().await;
                let pid_as_root = RootId::from_raw_bytes(*target_pid.as_bytes());
                let known_rid = guard
                    .sessions
                    .resolve_verified_root(target_pid)
                    .or_else(|| guard.kernel.find_manifest_root_for_device(target_pid));
                let pre_blocked = guard.kernel.is_blocked_root(pid_as_root)
                    || guard.kernel.is_revoked_root(pid_as_root)
                    || known_rid.is_some_and(|r| guard.kernel.is_blocked_root(r) || guard.kernel.is_revoked_root(r));
                let pre_already_friend = known_rid.is_some_and(|r| is_standing_contact_root(&guard, r));
                if !decide_explicit_pair_vs_intro_gate(pre_blocked, pre_already_friend, soft_bridge, false) {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings before pairing.".into(),
                    ));
                }
                let had_prior = guard.sessions.has_entry(target_pid);
                let _ = guard.sessions.on_link_connected(target_pid, ticket_addr, mode);
                had_prior
            };
            let mut dial_guard = TentativeQuarantineDialGuard {
                state: &self.state,
                transport: &self.transport,
                target_pid,
                armed: !had_prior_entry,
            };
            let dial_res = if soft_bridge {
                self.transport.connect_soft_bridge(ticket).await
            } else {
                self.transport.connect_with_ticket(ticket).await
            };
            dial_guard.armed = false;
            let mut info = match dial_res {
                Ok(info) => info,
                Err(err) => {
                    if !had_prior_entry
                        && !self.transport.connected_peers().await.iter().any(|c| c.peer_id == *target_pid.as_bytes())
                    {
                        self.state.lock().await.sessions.rollback_unverified_if_unpromoted(target_pid);
                    }
                    return Err(err);
                }
            };
            let info_pid = DeviceId::from_raw_bytes(info.peer_id);
            let info_addr = EndpointSpec::try_from_str(&info.udp_addr)?;
            if !bridges.is_empty() {
                self.transport.record_friend_bridges(*info_pid.as_bytes(), bridges).await;
            }
            let peer_ek_opt =
                self.transport.peer_static_kem_ek(info_pid.as_bytes()).await.and_then(|b| MlKemEncapsKey::try_from_vec(b).ok());
            let friend_tickets = if !soft_bridge { export_friend_tickets_typed(&self.transport).await } else { Vec::new() };
            let (blocked_after_link, trust_plane, recovery_custody, verified_rid_opt, events) = {
                let mut guard = self.state.lock().await;
                let existing_rid = guard
                    .sessions
                    .resolve_verified_root(info_pid)
                    .or_else(|| guard.kernel.find_manifest_root_for_device(info_pid));
                let pid_as_root = RootId::from_raw_bytes(*info_pid.as_bytes());
                let post_blocked = guard.kernel.is_blocked_root(pid_as_root)
                    || guard.kernel.is_revoked_root(pid_as_root)
                    || existing_rid.is_some_and(|r| guard.kernel.is_blocked_root(r) || guard.kernel.is_revoked_root(r));
                let post_already_friend = existing_rid.is_some_and(|r| is_standing_contact_root(&guard, r));
                if !decide_explicit_pair_vs_intro_gate(post_blocked, post_already_friend, soft_bridge, false) {
                    let _ = guard.sessions.remove_device(info_pid);
                    (true, HashMap::new(), Vec::new(), None, Vec::new())
                } else {
                    let _ = guard.sessions.on_link_connected(info_pid, info_addr, mode);
                    let mut fx = KernelSideEffects::empty();
                    if let Some(rid) = existing_rid {
                        let was_soft = guard.kernel.is_soft_bridge_root(rid);
                        if soft_bridge {
                            guard.kernel.insert_soft_bridge_root(rid);
                            let soft_set = guard.kernel.scope_policy().soft_bridge_roots.clone();
                            let quarantine = guard.quarantine_shareable_invites;
                            guard.sessions.apply_contact_policy(&soft_set, quarantine);
                        } else {
                            guard.kernel.remove_soft_bridge_root(rid);
                            guard.sessions.promote_root_to_standing(rid);
                            fx.merge(guard.kernel.note_standing_custodians_changed());
                        }
                        if let Some(ek) = peer_ek_opt {
                            guard.kernel.insert_known_root_kem_ek_if_vacant(rid, ek);
                        }
                        let (_, pair_fx) = guard.kernel.ensure_pair_scope(rid);
                        fx.merge(pair_fx);
                        if !guard.rateless.is_quiescent(info_pid) || was_soft != soft_bridge {
                            fx.mark_root_dirty(rid);
                            guard.rateless.clear_peer_quiescent(info_pid);
                            guard.kernel.emit_trace(FabricTraceKind::PeerLinkUp {
                                peer_device: info_pid,
                                peer_root: rid,
                                medium: TraceMediumKind::DirectIp,
                                mode,
                            });
                        }
                    }
                    let (recovery_custody, events) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                    let trust_plane = reseed_network_trust_locked(&guard);
                    (false, trust_plane, recovery_custody, existing_rid, events)
                }
            };
            if blocked_after_link {
                self.transport.revoke_peer(*info_pid.as_bytes()).await;
                self.transport.remove_known_friend(*info_pid.as_bytes()).await;
                return Err(UiError::InvalidIpcRequest(
                    "This account is blocked. Unblock in Settings before pairing.".into(),
                ));
            }
            if let Some(ref lm) = self.live_mesh_handle {
                lm.update_peer_trust_plane(trust_plane).await;
            }
            send_principal_hello_to_peers(&self.state, &self.transport, std::slice::from_ref(&info), HelloDirection::Initial)
                .await;
            if verified_rid_opt.is_some()
                && let Some(sf) = build_sync_frame_for_peer(&mut *self.state.lock().await, info_pid)
            {
                let _ = self.transport.send_frame_to(*info_pid.as_bytes(), &sf).await;
            }
            if !recovery_custody.is_empty() {
                push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await;
            }
            let mut resolved_rid = verified_rid_opt;
            if resolved_rid.is_none() {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(8_000);
                loop {
                    let notified = self.hello_admitted_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if let Some(rid) = self.state.lock().await.sessions.resolve_verified_root(info_pid) {
                        resolved_rid = Some(rid);
                        break;
                    }
                    let now_wait = tokio::time::Instant::now();
                    if now_wait >= deadline {
                        resolved_rid = self.state.lock().await.sessions.resolve_verified_root(info_pid);
                        break;
                    }
                    let step_deadline = (now_wait + Duration::from_millis(350)).min(deadline);
                    if tokio::time::timeout_at(step_deadline, notified).await.is_err() {
                        if let Some(rid) = self.state.lock().await.sessions.resolve_verified_root(info_pid) {
                            resolved_rid = Some(rid);
                            break;
                        }
                        if tokio::time::Instant::now() < deadline {
                            send_principal_hello_to_peers(
                                &self.state,
                                &self.transport,
                                std::slice::from_ref(&info),
                                HelloDirection::Initial,
                            )
                            .await;
                        }
                    }
                }
            }
            if let Some(rid) = resolved_rid {
                info.root_id = Some(*rid.as_bytes());
                self.transport.record_peer_root_id(*info_pid.as_bytes(), *rid.as_bytes()).await;
            }
            self.persist_only().await;
            emit_fabric_events(&self.events_tx, events);
            Ok(info)
        })
    }

    fn spawn_dial_ticket(&self, ticket: LivePairTicket, mode: PairModeKind) {
        let soft_bridge = mode.is_soft_bridge();
        let (tr, state, events_tx, live_mesh_handle, persist_mutex) = (
            Arc::clone(&self.transport),
            Arc::clone(&self.state),
            self.events_tx.clone(),
            self.live_mesh_handle.clone(),
            Arc::clone(&self.persist_mutex),
        );
        let (local_pid, target_pid) =
            (DeviceId::from_raw_bytes(tr.local_peer_id()), DeviceId::from_raw_bytes(ticket.peer_id_array()));
        if local_pid == target_pid {
            return;
        }
        let dial_task = tokio::spawn(async move {
            let is_connected = || async { tr.connected_peers().await.iter().any(|c| c.peer_id == *target_pid.as_bytes()) };
            if is_connected().await {
                if !soft_bridge {
                    let _ = tr.connect_with_ticket(&ticket).await;
                    let friend_tickets = export_friend_tickets_typed(&tr).await;
                    let (trust_plane, sf_opt, recovery_custody) = {
                        let mut g = state.lock().await;
                        let mut fx = KernelSideEffects::empty();
                        if let Some(rid) = g.sessions.resolve_verified_root(target_pid) {
                            let was_quiescent = g.rateless.is_quiescent(target_pid);
                            g.kernel.remove_soft_bridge_root(rid);
                            g.sessions.promote_root_to_standing(rid);
                            fx.merge(g.kernel.note_standing_custodians_changed());
                            fx.mark_root_dirty(rid);
                            g.rateless.clear_peer_quiescent(target_pid);
                            if was_quiescent {
                                g.kernel.emit_trace(FabricTraceKind::PeerLinkUp {
                                    peer_device: target_pid,
                                    peer_root: rid,
                                    medium: TraceMediumKind::DirectIp,
                                    mode: PairModeKind::StandingContact,
                                });
                            }
                        }
                        let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut g, fx, &friend_tickets);
                        let trust_plane = reseed_network_trust_locked(&g);
                        let sf_opt = build_sync_frame_for_peer(&mut g, target_pid);
                        g.arm_full_checkpoint();
                        (trust_plane, sf_opt, recovery_custody)
                    };
                    if let Some(ref lm) = live_mesh_handle {
                        lm.update_peer_trust_plane(trust_plane).await;
                    }
                    let targets: Vec<_> =
                        tr.connected_peers().await.into_iter().filter(|c| c.peer_id == *target_pid.as_bytes()).collect();
                    send_principal_hello_to_peers(&state, &tr, &targets, HelloDirection::Initial).await;
                    if let Some(sf) = sf_opt {
                        let _ = tr.send_frame_to(*target_pid.as_bytes(), &sf).await;
                    }
                    if !recovery_custody.is_empty() {
                        push_cloaked_custody_frames(&tr, &state, recovery_custody).await;
                    }
                    flush_state_and_wal_serialized(&state, &persist_mutex).await;
                    let _ = events_tx.send(FabricEvent::PresenceChanged);
                    let _ = events_tx.send(FabricEvent::ContactsChanged);
                }
                return;
            }
            let Ok(ticket_addr) = EndpointSpec::try_from_str(&ticket.udp_addr) else { return; };
            if soft_bridge {
                if local_pid > target_pid {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    if is_connected().await { return; }
                }
                let had_prior = {
                    let mut g = state.lock().await;
                    let had = g.sessions.has_entry(target_pid);
                    let _ = g.sessions.on_link_connected(target_pid, ticket_addr, mode);
                    had
                };
                let _ = tr.connect_soft_bridge_background(&ticket).await;
                if !had_prior && !is_connected().await {
                    state.lock().await.sessions.rollback_unverified_if_unpromoted(target_pid);
                }
            } else {
                tr.spawn_dial_ticket_background(ticket);
            }
        });
        self.track_bg_task(dial_task);
    }

    fn export_friend_ticket_uris(&self) -> BoxFuture<'_, Vec<PairTicketUri>> {
        Box::pin(async move {
            let mut out = export_friend_tickets_typed(&self.transport).await;
            let guard = self.state.lock().await;
            for u in guard.kernel.last_recovered_friend_tickets() {
                if !out.contains(u) {
                    out.push(u.clone());
                }
            }
            out
        })
    }

    fn persisted_standing_friend_seeds(&self) -> BoxFuture<'_, Vec<PersistedStandingFriendSeed>> {
        Box::pin(async move {
            let entries = self.transport.persisted_standing_endpoints().await;
            let local_pid = self.local_peer_id();
            let guard = self.state.lock().await;
            let local_rid = guard.kernel.local_root_id;
            let mut seen_pids = HashSet::new();
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                let pid = DeviceId::from_raw_bytes(entry.peer_id);
                let pid_as_root = RootId::from_raw_bytes(entry.peer_id);
                if pid == local_pid || guard.kernel.is_blocked_root(pid_as_root) || guard.kernel.is_revoked_root(pid_as_root) {
                    continue;
                }
                let root_opt = guard
                    .sessions
                    .resolve_verified_root(pid)
                    .or_else(|| guard.kernel.find_manifest_root_for_device(pid))
                    .or_else(|| entry.root_id.map(RootId::from_raw_bytes));
                if let Some(rid) = root_opt
                    && (rid == local_rid || guard.kernel.is_blocked_root(rid) || guard.kernel.is_revoked_root(rid))
                {
                    continue;
                }
                let handle = FabricHandle::normalize(&entry.handle).ok();
                let display_name_hint = DisplayNameHint::from_untrusted_opt(&entry.display_name);
                let ticket = build_endpoint_reconnect_ticket(&entry, Vec::new(), None);
                let ticket_uri = PairTicketUri::from_ticket(&ticket).ok();
                seen_pids.insert(pid);
                out.push(PersistedStandingFriendSeed { root_id: root_opt, device_id: pid, handle, display_name_hint, ticket_uri });
            }
            for uri in guard.kernel.last_recovered_friend_tickets() {
                let Ok(t) = uri.decode_ticket() else { continue };
                let pid = DeviceId::from_raw_bytes(t.peer_id_array());
                let pid_as_root = RootId::from_raw_bytes(*pid.as_bytes());
                if pid == local_pid
                    || !seen_pids.insert(pid)
                    || guard.kernel.is_blocked_root(pid_as_root)
                    || guard.kernel.is_revoked_root(pid_as_root)
                {
                    continue;
                }
                let root_opt = guard.sessions.resolve_verified_root(pid).or_else(|| guard.kernel.find_manifest_root_for_device(pid));
                if let Some(rid) = root_opt
                    && (rid == local_rid || guard.kernel.is_blocked_root(rid) || guard.kernel.is_revoked_root(rid))
                {
                    continue;
                }
                out.push(PersistedStandingFriendSeed {
                    root_id: root_opt,
                    device_id: pid,
                    handle: FabricHandle::normalize(&t.handle).ok(),
                    display_name_hint: DisplayNameHint::from_untrusted_opt(&t.display_name),
                    ticket_uri: Some(uri.clone()),
                });
            }
            out
        })
    }

    fn disconnect_or_purge_peer(&self, peer_id: DeviceId, disposition: PurgeDisposition) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.disconnect_or_purge_peers_inner(std::slice::from_ref(&peer_id), disposition, PersistMode::Immediate).await; })
    }
    fn disconnect_or_purge_peers_with_persist<'a>(
        &'a self, peer_ids: &'a [DeviceId], disposition: PurgeDisposition, mode: PersistMode,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.disconnect_or_purge_peers_inner(peer_ids, disposition, mode).await })
    }

    fn presence_snapshot(&self) -> BoxFuture<'_, BTreeMap<RootId, PrincipalPresence>> {
        Box::pin(async move {
            let (connected, standing_eps) =
                tokio::join!(self.transport.connected_peers(), self.transport.persisted_standing_endpoints());
            let guard = self.state.lock().await;
            let (online_pids, _online_rids) = resolve_online_peer_sets(&guard, &connected);
            let policy = guard.kernel.scope_policy();
            let mut manifest_device_counts: HashMap<RootId, DeviceCount> = guard
                .kernel
                .peer_device_manifests()
                .iter()
                .map(|(&rid, m)| (rid, DeviceCount::new(m.devices.len().max(1))))
                .collect();
            manifest_device_counts
                .insert(guard.kernel.local_root_id, DeviceCount::new(guard.kernel.local_device_manifest().devices.len().max(1)));
            let mut out = guard.sessions.build_presence_snapshot(
                &online_pids,
                &policy.blocked_roots,
                &policy.revoked_roots,
                &policy.soft_bridge_roots,
                &guard.peer_active_contact_roots,
                &manifest_device_counts,
            );
            let mut hints: HashMap<RootId, OfflinePresenceHint> = HashMap::new();
            for ep in standing_eps {
                let pid = DeviceId::from_raw_bytes(ep.peer_id);
                if let Some(rid) = guard.kernel.find_manifest_root_for_device(pid).or_else(|| ep.root_id.map(RootId::from_raw_bytes)) {
                    hints.entry(rid).or_insert_with(|| OfflinePresenceHint {
                        udp_addr: ep.last_direct_addr.as_deref().and_then(|s| EndpointSpec::try_from_str(s).ok()),
                        mode: Some(PairModeKind::StandingContact),
                        display_name_hint: DisplayNameHint::from_untrusted_opt(&ep.display_name),
                    });
                }
            }
            let mut allowed_offline_roots: BTreeSet<RootId> = hints.keys().copied().collect();
            allowed_offline_roots.extend(policy.close_contact_roots.iter().copied());
            allowed_offline_roots.extend(policy.soft_bridge_roots.iter().copied());
            allowed_offline_roots.extend(guard.sessions.revoked_roots());
            allowed_offline_roots.extend(out.keys().copied());
            guard.kernel.hydrate_offline_manifest_presence(
                &mut out,
                &guard.peer_active_contact_roots,
                &hints,
                None,
                Some(&allowed_offline_roots),
            );
            out
        })
    }

    fn update_contact_policy(&self, policy: ContactPolicyState) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.update_contact_policy_inner(policy, PersistMode::Immediate).await })
    }
    fn update_contact_policy_with_persist(&self, policy: ContactPolicyState, mode: PersistMode) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.update_contact_policy_inner(policy, mode).await })
    }
    fn flush_pending_persistence(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { MeshSpacetimeBackend::flush_pending_persistence(self).await })
    }

    fn update_endpoints(
        &self, listen_addr: Option<EndpointSpec>, relay_addrs: Option<Vec<EndpointSpec>>, clear_relays: RelayClearPolicy,
    ) -> BoxFuture<'_, Result<(SocketAddr, Vec<EndpointSpec>), UiError>> {
        Box::pin(async move {
            if listen_addr.is_none() {
                if clear_relays.clears_all() {
                    let guard = self.state.lock().await;
                    if guard.relay_addrs.is_empty() && guard.relay_addrs_explicitly_cleared {
                        return Ok((self.transport.local_addr(), Vec::new()));
                    }
                } else if let Some(ref specs) = relay_addrs {
                    let clamped = clamp_relay_addrs(specs.clone());
                    let unchanged = {
                        let guard = self.state.lock().await;
                        guard.relay_addrs == clamped && guard.relay_addrs_explicitly_cleared == clamped.is_empty()
                    };
                    if unchanged {
                        if !clamped.is_empty() {
                            self.transport
                                .set_bootstrap_bridge_specs(clamped.iter().map(|s| s.as_str().to_string()).collect())
                                .await?;
                        }
                        return Ok((self.transport.local_addr(), clamped));
                    }
                } else {
                    let saved = clamp_relay_addrs(
                        self.transport.bootstrap_bridge_specs().await.into_iter().filter_map(|s| EndpointSpec::try_from_str(&s).ok()).collect(),
                    );
                    return Ok((self.transport.local_addr(), saved));
                }
            }
            if let Some(ref addr) = listen_addr
                && let Some(ref lm) = self.live_mesh_handle
            {
                let _ = lm.rebind_socket(addr.as_str()).await?;
            }
            if clear_relays.clears_all() {
                self.transport.set_bootstrap_bridge_specs(Vec::new()).await?;
                let mut guard = self.state.lock().await;
                guard.relay_addrs.clear();
                guard.relay_addrs_explicitly_cleared = true;
            } else if let Some(specs) = relay_addrs {
                let specs = clamp_relay_addrs(specs);
                let cleared = specs.is_empty();
                self.transport.set_bootstrap_bridge_specs(specs.iter().map(|s| s.as_str().to_string()).collect()).await?;
                let mut guard = self.state.lock().await;
                guard.relay_addrs = specs;
                guard.relay_addrs_explicitly_cleared = cleared;
            }
            let saved = clamp_relay_addrs(
                self.transport.bootstrap_bridge_specs().await.into_iter().filter_map(|s| EndpointSpec::try_from_str(&s).ok()).collect(),
            );
            self.persist_only().await;
            Ok((self.transport.local_addr(), saved))
        })
    }

    fn notify_network_handover(&self, local_ips: LocalIpList, mode: NetworkHandoverMode) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.transport.notify_network_handover(local_ips.into_vec(), mode.forces_rebind()).await; })
    }

    fn set_app_foreground(&self, visibility: AppVisibility) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let prev_fg = guard.kernel.app_visibility.is_foreground();
            guard.kernel.app_visibility = visibility;
            if !prev_fg && visibility.is_foreground() {
                guard.sync_notify.notify_one();
            }
        })
    }

    fn spacetime_now_ms(&self) -> BoxFuture<'_, HlcPhysicalMs> {
        Box::pin(async move { self.state.lock().await.kernel.spacetime_now_ms() })
    }

    fn set_simulated_clock_skew_ms(&self, skew: ClockSkewMs) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.state.lock().await.kernel.simulated_clock_skew = skew;
            self.transport.set_mesh_clock_offset_ms(skew.get());
        })
    }

    fn trigger_reconciliation_pulse(&self) -> BoxFuture<'_, Result<PeerCount, UiError>> {
        Box::pin(async move { Ok(pulse_connected_peers(&self.transport, &self.state).await) })
    }

    fn dht_publish_author_record(&self, public_capsules: Vec<SpacetimeCapsule>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let candidates: Vec<EndpointSpec> = self
                .transport
                .advertised_udp_candidates()
                .await
                .into_iter()
                .filter_map(|s| EndpointSpec::try_from_str(&s).ok())
                .collect();
            let bridges = active_bridge_endpoints(&self.transport).await;
            let Ok(kem_ek) = MlKemEncapsKey::try_from_vec(self.transport.local_static_kem_ek()) else {
                return;
            };
            let rec_opt = {
                let mut guard = self.state.lock().await;
                guard.kernel.sign_local_dht_author_record(&kem_ek, &candidates, &bridges, public_capsules)
            };
            if let Some(rec) = rec_opt {
                {
                    let mut guard = self.state.lock().await;
                    let lrid = guard.kernel.local_root_id;
                    bounded_hash_map_insert(&mut guard.dht_author_records, RootId::from_raw_bytes(rec.root_id), rec.clone(), TableSlotCap::new(MAX_DHT_AUTHOR_RECORDS), Some(&lrid));
                }
                let _ = self.transport.dht_publish_author_record(rec).await;
            }
        })
    }

    fn dht_lookup_author_record<'a>(
        &'a self, query: &'a AuthorDirectoryQuery,
    ) -> BoxFuture<'a, Result<Option<SignedDhtAuthorRecord>, UiError>> {
        Box::pin(async move {
            let now_ms = self.spacetime_now_ms().await;
            let remote = self.transport.dht_query_author(*query.dht_key().as_bytes()).await;
            let mut guard = self.state.lock().await;
            let Some(cand) = remote.or_else(|| lookup_dht_author_in_map(&guard.dht_author_records, query)) else {
                return Ok(None);
            };
            let Some((rid, verified)) = guard.kernel.cache_verified_dht_author_record(cand, now_ms) else {
                return Ok(None);
            };
            let lrid = guard.kernel.local_root_id;
            bounded_hash_map_insert(&mut guard.dht_author_records, rid, verified.clone(), TableSlotCap::new(MAX_DHT_AUTHOR_RECORDS), Some(&lrid));
            Ok(Some(verified))
        })
    }

    fn save_app_state<'a>(
        &'a self, namespace: &'a StateNamespace, plaintext: &'a AppStatePlaintext,
    ) -> BoxFuture<'a, Result<(), UiError>> {
        Box::pin(async move {
            let had_wal = {
                let mut guard = self.state.lock().await;
                let fx = guard.kernel.save_app_state(namespace, plaintext);
                let non_empty = !fx.wal_entries.is_empty();
                let _ = apply_non_anchor_side_effects_locked(&mut guard, fx);
                non_empty
            };
            if had_wal {
                self.flush_wal_now().await;
            }
            Ok(())
        })
    }

    fn load_app_state<'a>(&'a self, namespace: &'a StateNamespace) -> BoxFuture<'a, Result<Option<AppStatePlaintext>, UiError>> {
        Box::pin(async move { Ok(self.state.lock().await.kernel.load_app_state(namespace)) })
    }
    fn apk_update_status_json(&self) -> BoxFuture<'_, serde_json::Value> {
        Box::pin(async move { self.state.lock().await.kernel.build_apk_update_status_json() })
    }

    fn apk_register_installed(
        &self, version_code: ApkVersionCode, signing_cert_sha256: CertSha256,
    ) -> BoxFuture<'_, Result<serde_json::Value, UiError>> {
        Box::pin(async move {
            let (status, vault_dir, outcome, needs_serialized_flush) = {
                let mut guard = self.state.lock().await;
                let prev_rep = guard.kernel.apk_updater.last_migration_report.clone();
                let prev_ver = guard.kernel.apk_updater.installed_version_code;
                let status = guard.kernel.register_installed_apk(version_code, signing_cert_sha256);
                let outcome = (guard.kernel.apk_updater.last_migration_report != prev_rep)
                    .then(|| guard.kernel.apk_updater.last_migration_report.as_ref().map(|r| r.outcome))
                    .flatten();
                let needs_flush = outcome != Some(MigrationOutcome::RolledBack)
                    && (outcome.is_some()
                        || guard.kernel.apk_updater.installed_version_code != prev_ver
                        || !guard.pending_wal_entries.is_empty());
                if needs_flush {
                    guard.arm_full_checkpoint();
                }
                (status, guard.kernel.vault_dir.clone(), outcome, needs_flush)
            };
            if outcome == Some(MigrationOutcome::RolledBack) {
                let wm = self.persist_mutex.lock().await;
                {
                    let mut guard = self.state.lock().await;
                    guard.pending_wal_entries.clear();
                    guard.needs_full_checkpoint = false;
                }
                let mycenc_path = vault_dir.join_vault_file(LOCAL_FABRIC_STATE_FILE);
                if let Ok(bytes) = std::fs::read(mycenc_path.as_path())
                    && let Some(ref port) = wm.wal_port
                {
                    let new_base = WalBaseDigest::from_raw_bytes(*blake3::hash(&bytes).as_bytes());
                    let _ = port.reset_for_checkpoint(new_base);
                }
            } else if needs_serialized_flush {
                flush_state_and_wal_serialized(&self.state, &self.persist_mutex).await;
            }
            Ok(status)
        })
    }

    fn apk_seed_release_manifest(&self, manifest: ApkReleaseManifest) -> BoxFuture<'_, Result<serde_json::Value, UiError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            guard.kernel.admit_candidate_manifest(manifest);
            Ok(guard.kernel.build_apk_update_status_json())
        })
    }

    fn apk_prepare_install(
        &self, expected_version_code: Option<ApkVersionCode>, user_consented: InstallConsent,
    ) -> BoxFuture<'_, Result<serde_json::Value, UiError>> {
        Box::pin(async move {
            self.persist_only().await;
            self.state.lock().await.kernel.prepare_verified_apk_install(expected_version_code, user_consented)
        })
    }

    fn set_release_council_vks(&self, council_vks: CouncilVerifyingKeys) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.state.lock().await.kernel.set_release_council_vks(council_vks); })
    }
    fn set_peer_trust_lineage(&self, root_id: RootId, lineage: PeerTrustLineage) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let lrid = *guard.kernel.local_root_id.as_bytes();
            bounded_hash_map_insert(&mut guard.kernel.apk_updater.peer_lineages, *root_id.as_bytes(), lineage, TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS), Some(&lrid));
        })
    }

    fn seed_verified_apk(
        &self, manifest: ApkReleaseManifest, apk_bytes: Option<ApkBinaryBytes>, seeder_role: ApkSeederRole,
    ) -> BoxFuture<'_, Result<ApkWitnessAttestation, UiError>> {
        Box::pin(async move {
            let (att, gcap, equiv_cap_opt) = {
                let mut guard = self.state.lock().await;
                let plan = guard.kernel.prepare_local_apk_gossip_payloads(&manifest, apk_bytes.as_ref(), seeder_role, None)?;
                let att = plan.witness.clone();
                let (gcap, equiv) = store_apk_gossip_plan_locked(&mut guard, plan)?;
                (att, gcap, equiv)
            };
            let _ = broadcast_capsule_frame(&self.transport, gcap, None).await;
            if let Some(ecap) = equiv_cap_opt {
                let _ = broadcast_capsule_frame(&self.transport, ecap, None).await;
            }
            Ok(att)
        })
    }

    fn broadcast_apk_gossip(
        &self, manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation,
    ) -> BoxFuture<'_, Result<PeerCount, UiError>> {
        Box::pin(async move {
            let (gcap, equiv_cap_opt) = {
                let mut guard = self.state.lock().await;
                let plan = guard.kernel.prepare_remote_apk_gossip_payloads(manifest, witness)?;
                store_apk_gossip_plan_locked(&mut guard, plan)?
            };
            let sent = broadcast_capsule_frame(&self.transport, gcap, None).await?;
            if let Some(ecap) = equiv_cap_opt {
                let _ = broadcast_capsule_frame(&self.transport, ecap, None).await;
            }
            Ok(sent)
        })
    }

    fn subscribe_fabric_events(&self) -> broadcast::Receiver<FabricEvent> { self.events_tx.subscribe() }
    fn attach_trace_sink(&self, sink: Option<Arc<FabricTraceSink>>) { attach_trace_sink_slot(&self.trace_sink_slot, sink); }
    fn trace_sink(&self) -> Option<Arc<FabricTraceSink>> { read_trace_sink_slot(&self.trace_sink_slot) }

    fn submit_damp_cert<'a>(&'a self, cert: &'a DampCert) -> BoxFuture<'a, Result<PrincipalId, UiError>> {
        Box::pin(async move {
            let (accused, damp_cap, trust_plane) = {
                let mut guard = self.state.lock().await;
                let accused = guard.kernel.network_trust.apply_damp_cert(cert)?;
                let lrid = guard.kernel.local_root_id;
                let damp_cap = store_system_control_payload_locked(
                    &mut guard,
                    lrid,
                    sysctrl_damp_cert_entity_id(accused),
                    &SystemControlPayload::DampCert(cert.clone()),
                )?;
                let trust_plane = reseed_network_trust_locked(&guard);
                let trust_snap = guard.kernel.network_trust.export_snapshot();
                guard.enqueue_wal_entry(FabricWalEntry::NetworkTrustSnapshot(trust_snap));
                guard.arm_full_checkpoint();
                (accused, damp_cap, trust_plane)
            };
            if let Some(ref lm) = self.live_mesh_handle {
                lm.update_peer_trust_plane(trust_plane).await;
            }
            let _ = broadcast_capsule_frame(&self.transport, damp_cap, None).await;
            self.persist_only().await;
            Ok(accused)
        })
    }

    fn local_board_opted_in(&self) -> BoxFuture<'_, LocalBoardOptIn> {
        Box::pin(async move { self.state.lock().await.kernel.local_board_opted_in() })
    }
    fn set_local_board_opted_in(&self, opted_in: LocalBoardOptIn) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            {
                let mut guard = self.state.lock().await;
                let fx = guard.kernel.set_local_board_opted_in(opted_in);
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
            }
            self.persist_only().await;
        })
    }
    fn block_pseudonym_principal(&self, principal: PseudonymPrincipalId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            {
                let mut guard = self.state.lock().await;
                let fx = guard.kernel.block_pseudonym_principal(principal);
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
            }
            self.persist_only().await;
        })
    }
    fn is_pseudonym_blocked(&self, principal: PseudonymPrincipalId) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.state.lock().await.kernel.is_pseudonym_blocked(principal) })
    }

    fn record_rln_share_and_check_slash(
        &self, key_image: KeyImage32, share: RlnShare,
    ) -> BoxFuture<'_, Option<LocalFloodSlash>> {
        Box::pin(async move {
            let (slash_opt, slash_cap_opt) = {
                let mut guard = self.state.lock().await;
                let (slash_opt, fx) = guard.kernel.record_rln_share_and_check_slash(key_image, share);
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                let slash_cap_opt = slash_opt.as_ref().and_then(|s| {
                    let lrid = guard.kernel.local_root_id;
                    guard.arm_full_checkpoint();
                    store_system_control_payload_locked(
                        &mut guard,
                        lrid,
                        sysctrl_flood_slash_entity_id(KeyImage32::from_raw_bytes(s.key_image), s.burst_window),
                        &SystemControlPayload::LocalFloodSlash(s.clone()),
                    )
                    .ok()
                });
                (slash_opt, slash_cap_opt)
            };
            if let Some(cap) = slash_cap_opt {
                let _ = broadcast_capsule_frame(&self.transport, cap, None).await;
                self.persist_only().await;
            }
            slash_opt
        })
    }

    fn admit_flood_slash(&self, slash: LocalFloodSlash) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let admitted = {
                let mut guard = self.state.lock().await;
                let (admitted, fx) = guard.kernel.admit_flood_slash(slash);
                if admitted {
                    let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                    guard.arm_full_checkpoint();
                }
                admitted
            };
            if admitted {
                self.persist_only().await;
            }
            admitted
        })
    }

    fn verify_local_pseudonym_author<'a>(
        &'a self, seal: &'a LocalPseudonymSeal, msg_digest: CapsuleDigest,
        ring_trusts_q16: &'a [ProximityConductanceQ16],
    ) -> BoxFuture<'a, Result<(PseudonymPrincipalId, ConductanceQ16), UiError>> {
        Box::pin(async move {
            let v = self.state.lock().await.kernel.verify_local_pseudonym_author(seal, msg_digest, ring_trusts_q16)?;
            let pid = v.pseudonym_id().ok_or_else(|| UiError::InvalidIpcRequest("not a pseudonym".into()))?;
            Ok((pid, v.ring_min_trust_q16().unwrap_or(ConductanceQ16::ZERO)))
        })
    }

    fn evict_group_voucher_branch(
        &self, scope_id: ScopeId, evicted_branch_roots: Vec<RootId>,
    ) -> BoxFuture<'_, Result<SignedScopeEpochCommit, UiError>> {
        Box::pin(async move {
            let friend_tickets = export_friend_tickets_typed(&self.transport).await;
            let (commit, commit_cap, recovery_custody) = {
                let mut guard = self.state.lock().await;
                let (commit, cap, fx) = guard.kernel.evict_group_voucher_branch(scope_id, &evicted_branch_roots)?;
                guard.rateless.clear_quiescent();
                let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                (commit, cap, recovery_custody)
            };
            if !recovery_custody.is_empty() {
                push_cloaked_custody_frames(&self.transport, &self.state, recovery_custody).await;
            }
            let _ = broadcast_capsule_frame(&self.transport, commit_cap, None).await;
            self.persist_only().await;
            Ok(commit)
        })
    }

    fn current_scope_epoch(&self, scope_id: ScopeId) -> BoxFuture<'_, EpochNum> {
        Box::pin(async move { self.state.lock().await.kernel.current_scope_epoch(scope_id) })
    }

    fn authorize_group_steward_quorum(
        &self, scope_id: ScopeId, valid_cosigners: StewardCosignerCount, total_stewards: StewardCount,
        proposed_epoch: EpochNum,
    ) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            self.state.lock().await.kernel.authorize_group_steward_quorum(scope_id, valid_cosigners, total_stewards, proposed_epoch)
        })
    }

    fn silent_indictment_purge(&self, purge: IndictmentSilentPurge) -> BoxFuture<'_, Result<RecordCount, UiError>> {
        Box::pin(async move {
            let bao_roots: Vec<[u8; 32]> =
                purge.bao_roots.iter().filter(|r| !r.is_zero()).map(|r| r.into_bytes()).collect();
            let (k_cnt, c_cnt, t_cnt) = {
                let mut guard = self.state.lock().await;
                let (k_cnt, fx) = guard.kernel.silent_indictment_purge(&purge);
                let (c_cnt, c_digests) = guard.custody.silent_indictment_purge_with_digests(&purge);
                for d in c_digests {
                    guard.rateless.remove_digest_from_all(d);
                }
                let t_cnt = guard.transfer.abort_and_zeroize_bao_roots(&bao_roots);
                {
                    let MeshState {
                        ref kernel,
                        ref custody,
                        ref mut pending_undecrypted_capsules,
                        ..
                    } = *guard;
                    for list in pending_undecrypted_capsules.values_mut() {
                        list.retain_mut(|(_, cap)| {
                            let drop_it = kernel.is_capsule_indicted(cap) || custody.is_custody_capsule_indicted(cap);
                            if drop_it {
                                cap.encrypted_payload.zeroize();
                            }
                            !drop_it
                        });
                    }
                }
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                if c_cnt.get() > 0 || !bao_roots.is_empty() {
                    guard.arm_full_checkpoint();
                }
                (k_cnt, c_cnt, t_cnt)
            };
            let b_cnt = self.mycblob.silent_purge_bao_roots(&bao_roots);
            self.flush_wal_now().await;
            Ok(RecordCount::new(k_cnt.get().saturating_add(c_cnt.get()).saturating_add(b_cnt).saturating_add(t_cnt)))
        })
    }

    fn apply_tier3_indictment_slash(
        &self, accused: RootId, vouchers: VoucherChain,
    ) -> BoxFuture<'_, Result<RecordCount, UiError>> {
        Box::pin(async move {
            let persisted_endpoints = self.transport.persisted_standing_endpoints().await;
            let (slashed, severed_pids, trust_plane) = {
                let mut guard = self.state.lock().await;
                let mut extra_known_devices: BTreeMap<RootId, Vec<DeviceId>> = BTreeMap::new();
                for (&pid, sess) in guard.sessions.verified_sessions() {
                    extra_known_devices.entry(sess.root_id()).or_default().push(pid);
                }
                for entry in persisted_endpoints {
                    let pid = DeviceId::from_raw_bytes(entry.peer_id);
                    if let Some(rid) = guard
                        .sessions
                        .resolve_verified_root(pid)
                        .or_else(|| guard.kernel.find_manifest_root_for_device(pid))
                        .or_else(|| entry.root_id.map(RootId::from_raw_bytes))
                    {
                        extra_known_devices.entry(rid).or_default().push(pid);
                    }
                }
                let (slashed, mut severed_pids, fx) = guard
                    .kernel
                    .apply_tier3_indictment_slash_with_devices(accused, &vouchers, &extra_known_devices);
                let active_pids: Vec<DeviceId> = guard
                    .sessions
                    .verified_sessions()
                    .filter(|(_, s)| s.root_id() == accused || RootId::from_raw_bytes(*s.device_id().as_bytes()) == accused)
                    .map(|(&pid, _)| pid)
                    .collect();
                for pid in active_pids {
                    if !severed_pids.contains(&pid) {
                        severed_pids.push(pid);
                    }
                }
                for &pid in &severed_pids {
                    guard.sessions.mark_device_revoked(pid);
                    let _ = guard.sessions.remove_device(pid);
                    guard.rateless.remove_peer(pid);
                }
                guard.custody.purge_peer_osc_session(&accused);
                let (_, c_digests) = guard.custody.purge_custody_for_revoked_root(accused);
                for d in c_digests { guard.rateless.remove_digest_from_all(d); }
                guard.peer_active_contact_roots.remove(&accused);
                guard.dht_author_records.remove(&accused);
                let _ = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                let trust_plane = build_peer_trust_plane_locked(&guard);
                (slashed, severed_pids, trust_plane)
            };
            for pid in severed_pids {
                self.transport.revoke_peer(*pid.as_bytes()).await;
                self.transport.remove_known_friend(*pid.as_bytes()).await;
            }
            if let Some(ref lm) = self.live_mesh_handle { lm.update_peer_trust_plane(trust_plane).await; }
            self.flush_wal_now().await;
            Ok(slashed)
        })
    }

    fn unblock_root(&self, root_id: RootId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (unblocked_pids, events) = {
                let mut guard = self.state.lock().await;
                let (pids, fx) = guard.kernel.unblock_root_and_devices(root_id);
                if fx.is_empty() { return; }
                for &pid in &pids { guard.sessions.clear_local_manifest_cache_for(DeviceId::from_raw_bytes(pid)); }
                let (_, events) = apply_kernel_side_effects_locked(&mut guard, fx, &[]);
                guard.sync_notify.notify_one();
                (pids, events)
            };
            if let Some(ref lm) = self.live_mesh_handle {
                for &pid in &unblocked_pids { lm.unrevoke_peer(pid).await; }
            }
            let targets: Vec<_> = self.transport.connected_peers().await.into_iter().filter(|c| unblocked_pids.contains(&c.peer_id)).collect();
            if !targets.is_empty() {
                send_principal_hello_to_peers(&self.state, &self.transport, &targets, HelloDirection::Initial).await;
            }
            self.flush_wal_now().await;
            emit_fabric_events(&self.events_tx, events);
        })
    }

    fn network_trust_opt(&self) -> Option<&Arc<EigenTrustNetworkPort>> { Some(&self.network_trust) }
    fn transport_opt(&self) -> Option<&Arc<dyn CapsuleTransport>> { Some(&self.transport) }
    fn live_mesh_opt(&self) -> Option<&Arc<LiveMeshEngine>> { self.live_mesh_handle.as_ref() }
    fn local_kem_pair_opt(&self) -> BoxFuture<'_, Option<(MlKemEncapsKey, MlKemDecapsKey)>> {
        Box::pin(async move { self.local_kem_keypair().await })
    }
    fn has_known_root_kem_or_manifest(&self, root_id: RootId) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let g = self.state.lock().await;
            g.kernel.known_root_kem_eks.contains_key(&root_id) || g.kernel.peer_device_manifest(root_id).is_some()
        })
    }
    fn custodian_capsules_snapshot(&self) -> BoxFuture<'_, Vec<SpacetimeCapsule>> {
        Box::pin(async move { self.state.lock().await.custody.custodian_capsules.values().cloned().collect() })
    }
    fn custody_srtt_deliv_s(&self) -> BoxFuture<'_, RetentionSecs> {
        Box::pin(async move { self.state.lock().await.custody.custody_srtt_deliv_s })
    }
    fn peer_rateless_prefix_cells(&self, peer_id: DeviceId) -> BoxFuture<'_, Vec<SketchCell>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let Some(rid) = guard.sessions.resolve_verified_root(peer_id) else { return Vec::new(); };
            ensure_peer_rateless_store_locked(&mut guard, peer_id, rid).prefix_cells().to_vec()
        })
    }
    fn evaluate_algebraic_diff_for_peer(
        &self, peer_id: DeviceId,
    ) -> BoxFuture<'_, Option<(bool, RecordCount, Vec<CapsuleDigest>, Vec<CapsuleDigest>)>> {
        Box::pin(async move { MeshSpacetimeBackend::evaluate_algebraic_diff_for_peer(self, peer_id).await })
    }
    fn spool_sealed_inbox_for_test<'a>(&'a self, plaintext: &'a OpaqueRecordPayload) -> BoxFuture<'a, Result<RecordCount, UiError>> {
        Box::pin(async move { self.state.lock().await.kernel.spool_sealed_inbox(plaintext) })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.flush_pending_persistence().await;
            self.sync_task.abort();
            {
                let mut wm = self.persist_mutex.lock().await;
                if let Some(ref port) = wm.wal_port { port.close_for_checkpoint(); }
                wm.wal_port = None;
            }
            self.state.lock().await.kernel.vault.lock_on_screen_off();
            if let Some(ref lm) = self.live_mesh_handle {
                let addr = lm.local_addr();
                if addr.port() != 0 {
                    let _ = lm.rebind_socket(if addr.is_ipv6() { "[::1]:0" } else { "127.0.0.1:0" }).await;
                }
            }
        })
    }
}

async fn pulse_connected_peers_once(transport: &Arc<dyn CapsuleTransport>, state: &Arc<AsyncMutex<MeshState>>) {
    let _ = pulse_connected_peers(transport, state).await;
}

async fn pulse_connected_peers(transport: &Arc<dyn CapsuleTransport>, state: &Arc<AsyncMutex<MeshState>>) -> PeerCount {
    const MIN_SAME_GEN_PULSE_INTERVAL: Duration = Duration::from_millis(160);
    let connected = transport.connected_peers().await;
    let active_cap = bound_prefix_trie_active_neighbors(connected.len() as u64, 64, 2) as usize;
    let now = std::time::Instant::now();
    let frames: Vec<(DeviceId, MeshSyncFrame)> = {
        let mut guard = state.lock().await;
        let cur_gen = guard.consensus_gen;
        connected.iter().take(active_cap).filter_map(|cp| {
            let pid = DeviceId::from_raw_bytes(cp.peer_id);
            if let Some(&(last_gen, last_at)) = guard.last_manual_pulse_by_peer.get(&pid)
                && last_gen == cur_gen && now.saturating_duration_since(last_at) < MIN_SAME_GEN_PULSE_INTERVAL
            {
                return None;
            }
            let frame = build_sync_frame_for_peer(&mut guard, pid)?;
            bounded_hash_map_insert(&mut guard.last_manual_pulse_by_peer, pid, (cur_gen, now), TableSlotCap::new(MAX_MESH_MANUAL_PULSE_PEERS), None);
            Some((pid, frame))
        }).collect()
    };
    let count = PeerCount::new(frames.len());
    for (pid, frame) in frames { let _ = transport.send_frame_to(*pid.as_bytes(), &frame).await; }
    count
}

struct TentativeQuarantineDialGuard<'a> {
    state: &'a Arc<AsyncMutex<MeshState>>, transport: &'a Arc<dyn CapsuleTransport>, target_pid: DeviceId, armed: bool,
}

impl Drop for TentativeQuarantineDialGuard<'_> {
    fn drop(&mut self) {
        if !self.armed { return; }
        let (state, transport, target_pid) = (Arc::clone(self.state), Arc::clone(self.transport), self.target_pid);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if !transport.connected_peers().await.iter().any(|c| c.peer_id == *target_pid.as_bytes()) {
                    state.lock().await.sessions.rollback_unverified_if_unpromoted(target_pid);
                }
            });
        } else if let Ok(mut g) = self.state.try_lock() {
            g.sessions.rollback_unverified_if_unpromoted(target_pid);
        }
    }
}

struct InFlightRecoveryCancelGuard<'a> {
    state: &'a Arc<AsyncMutex<MeshState>>, rec_scope: ScopeId, role: RecoveryProbeRole, disarmed: bool,
}

impl Drop for InFlightRecoveryCancelGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed { return; }
        let (rec_scope, role) = (self.rec_scope, self.role);
        if let Ok(mut guard) = self.state.try_lock() {
            InFlightRecovery::clear_slot_on_abort(&mut guard.in_flight_recovery, rec_scope, role);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let state = Arc::clone(self.state);
            handle.spawn(async move {
                InFlightRecovery::clear_slot_on_abort(&mut state.lock().await.in_flight_recovery, rec_scope, role);
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Centralized KernelSideEffects Application & Recovery Anchor Flush
// ---------------------------------------------------------------------------

fn apply_non_anchor_side_effects_locked(guard: &mut MeshState, fx: KernelSideEffects) -> bool {
    if fx.invalidates_all_roots() {
        rebuild_all_peer_rateless_stores_locked(guard);
    } else if !fx.dirty_rateless.is_clean() {
        let verified_peers: Vec<(DeviceId, RootId)> =
            guard.sessions.verified_sessions().map(|(&pid, s)| (pid, s.root_id())).collect();
        guard.rateless.invalidate_dirty(&fx.dirty_rateless, &verified_peers);
    }
    if !fx.wal_entries.is_empty() {
        guard.enqueue_wal_entries(fx.wal_entries);
    }
    fx.refresh_recovery_anchor
}

fn apply_kernel_side_effects_locked(
    guard: &mut MeshState, mut fx: KernelSideEffects, friend_tickets: &[PairTicketUri],
) -> (Vec<SpacetimeCapsule>, Vec<FabricEvent>) {
    let events = std::mem::take(&mut fx.fabric_events);
    let refresh_anchor = apply_non_anchor_side_effects_locked(guard, fx);
    let recovery_custody = if refresh_anchor && guard.kernel.is_anchor_dirty() {
        flush_recovery_anchor_if_dirty_locked(guard, friend_tickets)
    } else {
        Vec::new()
    };
    (recovery_custody, events)
}

fn flush_recovery_anchor_if_dirty_locked(guard: &mut MeshState, friend_tickets: &[PairTicketUri]) -> Vec<SpacetimeCapsule> {
    let lrid = guard.kernel.local_root_id;
    let lpid = guard.kernel.local_peer_id;
    let custody_cap = CapabilityRights::from_bits(CAP_BLIND_CUSTODY);
    let standing_peers: Vec<(DeviceId, RootId)> = guard
        .sessions
        .verified_sessions()
        .filter(|&(&pid, s)| pid != lpid && s.root_id() != lrid && is_standing_contact_root(guard, s.root_id()))
        .map(|(&pid, s)| (pid, s.root_id()))
        .collect();
    let sib_count = DeviceCount::new(guard.sessions.verified_sessions().filter(|(_, s)| s.root_id() == lrid).count());
    let explicit_caps: HashMap<(DeviceId, RootId), InfraCapabilityHeld> = standing_peers
        .iter()
        .filter_map(|&(pid, rid)| peer_explicit_infra_cap_locked(guard, pid, rid, custody_cap).map(|held| ((pid, rid), held)))
        .collect();
    let (caps, digest_updates, fx) = guard.kernel.flush_recovery_anchor_if_dirty(
        friend_tickets,
        &mut guard.custody,
        &standing_peers,
        sib_count,
        |pid, rid, _| Some(explicit_caps.get(&(pid, rid)).copied().unwrap_or(InfraCapabilityHeld::Missing)),
    );
    let _ = apply_non_anchor_side_effects_locked(guard, fx);
    if !digest_updates.is_empty() {
        let mut delta = 0usize;
        for (old_d, new_d) in digest_updates {
            update_peer_rateless_stores_for_custodian_locked(guard, old_d, new_d, &ScopePolicy::BlindCustody, CustodyQuiescenceWake::WakeEligibleCarriers);
            delta = delta.saturating_add(usize::from(old_d != Some(new_d)));
        }
        if VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(delta, true) {
            guard.consensus_gen = guard.consensus_gen.saturating_add(EpochNum::new(1));
        }
    }
    caps
}

// ---------------------------------------------------------------------------
// Transport, Persistence & WAL Helpers
// ---------------------------------------------------------------------------

fn build_sync_frame_with_cells(kernel: &FabricCoreKernel, start_symbol: SymbolCount, cells: Vec<SketchCell>) -> MeshSyncFrame {
    let now_ms = kernel.spacetime_now_ms();
    MeshSyncFrame::SpacetimeSyncFrame {
        sender_peer_id: *kernel.local_peer_id.as_bytes(),
        profile_revision: kernel.local_profile_revision.get(),
        backup_revision: kernel.local_backup_revision.get(),
        hlc_physical_ms: now_ms.get(),
        hlc_logical: kernel.hlc.logical.get(),
        radar_tx_ms: now_ms.get(),
        radar_echo_peer_tx_ms: 0,
        radar_echo_hold_ms: 0,
        start_symbol: start_symbol.get() as u32,
        rateless_cells: cells.into_iter().map(|c| (c.count, c.id_xor, c.check_xor)).collect(),
    }
}

fn prepare_persist_fabric_snapshot(guard: &mut MeshState) -> PersistFabricSnapshot<PersistedFabricVault> {
    guard.persist_gen = guard.persist_gen.saturating_add(PersistenceGen::new(1));
    if let Ok(cids) = guard.known_cas_cids.lock() { guard.kernel.set_known_cas_cids(cids.clone()); }
    let policy = if guard.relay_addrs_explicitly_cleared { RelayClearPolicy::ClearAll } else { RelayClearPolicy::PreserveOrReplace };
    let vault_data = guard.kernel.export_persisted_vault(
        &guard.custody,
        guard.relay_addrs.clone(),
        policy,
        guard.dht_author_records.values().cloned().collect(),
        guard.peer_active_contact_roots.iter().map(|(&r, f)| (r, f.clone())).collect(),
    );
    PersistFabricSnapshot {
        gen_seq: guard.persist_gen,
        vault_dir: guard.kernel.vault_dir.clone(),
        aead_key: guard.kernel.derive_vault_key(),
        vault_data,
    }
}

async fn persist_fabric_snapshot_locked(wm: &mut PersistWatermarks, snap: PersistFabricSnapshot<PersistedFabricVault>) -> bool {
    persist_encrypted_snapshot_to_wal(
        wm, snap, LOCAL_FABRIC_STATE_FILE, MYC6_MAGIC, LOCAL_FABRIC_STATE_AAD, LOCAL_FABRIC_WAL_FILE, WalKeyDomain::LocalMesh,
    ).await
}

fn drain_snapshotted_wal_watermark_locked(
    guard: &mut MeshState, snap_wal_end: WalFrameCount, clear_ckpt_req_gen: Option<PersistenceGen>,
) {
    let drain_n = usize::try_from(snap_wal_end.get().saturating_sub(guard.wal_base_seq.get()))
        .unwrap_or(usize::MAX).min(guard.pending_wal_entries.len());
    guard.pending_wal_entries.drain(..drain_n);
    guard.wal_base_seq = guard.wal_base_seq.max(snap_wal_end);
    if clear_ckpt_req_gen == Some(guard.checkpoint_req_gen) && guard.pending_wal_entries.is_empty() {
        guard.needs_full_checkpoint = false;
    }
}

async fn checkpoint_full_under_persist_mutex(wm: &mut PersistWatermarks, state: &Arc<AsyncMutex<MeshState>>) -> bool {
    let (snap, snap_wal_end, snap_req_gen) = {
        let mut guard = state.lock().await;
        let wal_end = guard.wal_base_seq.saturating_add(WalFrameCount::new(guard.pending_wal_entries.len() as u64));
        (prepare_persist_fabric_snapshot(&mut guard), wal_end, guard.checkpoint_req_gen)
    };
    let ok = persist_fabric_snapshot_locked(wm, snap).await;
    if ok { drain_snapshotted_wal_watermark_locked(&mut *state.lock().await, snap_wal_end, Some(snap_req_gen)); }
    ok
}

async fn append_wal_entries_locked(wm: &PersistWatermarks, entries: &[FabricWalEntry]) -> Result<bool, ()> {
    let encoded: Vec<_> = entries.iter().map(|e| encode_fabric_wal_entry(e).map_err(|_| ())).collect::<Result<_, _>>()?;
    append_encoded_wal_batch(wm, encoded).await
}

async fn flush_state_and_wal_serialized(
    state: &Arc<AsyncMutex<MeshState>>, persist_mutex: &Arc<AsyncMutex<PersistWatermarks>>,
) {
    let mut wm = persist_mutex.lock().await;
    enum FlushPlan { Full, Wal { entries: Vec<FabricWalEntry>, wal_end: WalFrameCount }, None }
    let plan = {
        let guard = state.lock().await;
        if guard.needs_full_checkpoint {
            FlushPlan::Full
        } else if !guard.pending_wal_entries.is_empty() {
            let wal_end = guard.wal_base_seq.saturating_add(WalFrameCount::new(guard.pending_wal_entries.len() as u64));
            FlushPlan::Wal { entries: guard.pending_wal_entries.clone(), wal_end }
        } else {
            FlushPlan::None
        }
    };
    match plan {
        FlushPlan::Full => {
            let _ = checkpoint_full_under_persist_mutex(&mut wm, state).await;
        }
        FlushPlan::Wal { entries, wal_end } => match append_wal_entries_locked(&wm, &entries).await {
            Ok(needs_compact) => {
                let needs_ckpt = {
                    let mut guard = state.lock().await;
                    drain_snapshotted_wal_watermark_locked(&mut guard, wal_end, None);
                    needs_compact || guard.needs_full_checkpoint
                };
                if needs_ckpt {
                    let _ = checkpoint_full_under_persist_mutex(&mut wm, state).await;
                }
            }
            Err(()) => {
                let _ = checkpoint_full_under_persist_mutex(&mut wm, state).await;
            }
        },
        FlushPlan::None => {}
    }
}

// ---------------------------------------------------------------------------
// Network Trust Helpers
// ---------------------------------------------------------------------------

fn record_verified_work_for_peer_locked(guard: &MeshState, from_peer_id: DeviceId, wire_bytes: ByteCount) {
    if from_peer_id == guard.kernel.local_peer_id { return; }
    let local_p = PrincipalId::from_device_id(guard.kernel.local_peer_id);
    let from_p = PrincipalId::from_device_id(from_peer_id);
    let _ = guard.kernel.network_trust.record_verified_work(local_p, from_p, work_kib_from_bytes(wire_bytes));
}

fn record_unsolicited_verified_work_for_peer_locked(guard: &MeshState, from_peer_id: DeviceId, wire_bytes: ByteCount) {
    if from_peer_id == guard.kernel.local_peer_id { return; }
    let local_p = PrincipalId::from_device_id(guard.kernel.local_peer_id);
    let from_p = PrincipalId::from_device_id(from_peer_id);
    let _ = guard.kernel.network_trust.record_unsolicited_verified_work(local_p, from_p, work_kib_from_bytes(wire_bytes));
}

fn peer_explicit_infra_cap_locked(
    guard: &MeshState, pid: DeviceId, rid: RootId, required_cap: CapabilityRights,
) -> Option<InfraCapabilityHeld> {
    guard.kernel.peer_explicit_infra_cap(pid, rid, required_cap)
}

fn build_peer_trust_plane_locked(guard: &MeshState) -> HashMap<[u8; 32], PeerTrustEntry> {
    guard.kernel.build_peer_trust_plane(guard.sessions.verified_sessions().map(|(&pid, _)| pid))
}

fn reseed_network_trust_locked(guard: &MeshState) -> HashMap<[u8; 32], PeerTrustEntry> {
    let sessions = guard.sessions.all_device_revocation_states();
    guard.kernel.reseed_network_trust(&sessions, |rid| is_standing_contact_root(guard, rid))
}

// ---------------------------------------------------------------------------
// Authorized Capsule Join, SystemControl & Rateless Store Maintenance
// ---------------------------------------------------------------------------

fn update_rateless_for_stored_capsule_locked(
    guard: &mut MeshState, old_digest: Option<CapsuleDigest>, stored: &SpacetimeCapsule,
) {
    let new_digest = CapsuleDigest::from_raw_bytes(stored.state_digest());
    if VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(usize::from(old_digest != Some(new_digest)), true) {
        guard.consensus_gen = guard.consensus_gen.saturating_add(EpochNum::new(1));
    }
    let peer_decisions: HashMap<DeviceId, bool> = guard
        .sessions
        .verified_sessions()
        .map(|(&pid, s)| {
            let medium = resolve_peer_link_medium(guard, pid);
            let allow = authorize_capsule_link_egress(&stored.policy, medium.get())
                && is_capsule_authorized_for_peer(guard, stored, s.root_id());
            (pid, allow)
        })
        .collect();
    guard.rateless.update_peer_rateless_stores_for_capsule(
        old_digest,
        stored,
        |pid| peer_decisions.contains_key(&pid).then(|| RootId::from_raw_bytes(*pid.as_bytes())),
        |_, pid_token| {
            peer_decisions
                .get(&DeviceId::from_raw_bytes(*pid_token.as_bytes()))
                .copied()
                .unwrap_or(false)
        },
    );
}

fn store_system_control_payload_locked(
    guard: &mut MeshState, signer_root_id: RootId, entity_id: EntityId, payload: &SystemControlPayload,
) -> Result<SpacetimeCapsule, UiError> {
    let (cap, old_digest, fx) = guard.kernel.store_system_control_payload(signer_root_id, entity_id, payload)?;
    let _ = apply_non_anchor_side_effects_locked(guard, fx);
    update_rateless_for_stored_capsule_locked(guard, old_digest, &cap);
    Ok(cap)
}

fn store_apk_gossip_plan_locked(
    guard: &mut MeshState, plan: ApkGossipPayloadPlan,
) -> Result<(SpacetimeCapsule, Option<SpacetimeCapsule>), UiError> {
    let equiv =
        plan.equiv_payload.and_then(|(root, eid, payload)| store_system_control_payload_locked(guard, root, eid, &payload).ok());
    let gcap = store_system_control_payload_locked(guard, plan.gossip_author, plan.gossip_eid, &plan.gossip_payload)?;
    Ok((gcap, equiv))
}

fn finalize_local_write_locked(
    guard: &mut MeshState, stored: SpacetimeCapsule, payload: Option<&OpaqueRecordPayload>, edit_kind: RecordEditKind,
    extra_direct_peers: &[RootId], custody_targets: &[RootId], custody_ack: CustodyAckTracking, connected: &[ConnectedPeerInfo],
) -> (FabricRecord, SpacetimeCapsule, Vec<DeviceId>, Vec<SpacetimeCapsule>) {
    let scope_id = ScopeId::from_raw_bytes(stored.header.scope_id);
    let entity_id = EntityId::from_raw_bytes(stored.header.entity_id);
    let rec = capsule_to_fabric_record(&stored, payload);
    let iblt_direct_targets = collect_authorized_connected_peers(guard, &stored, connected);
    let mut direct_targets = iblt_direct_targets.clone();
    for &extra_root in extra_direct_peers {
        if !guard.kernel.is_blocked_root(extra_root) && !guard.kernel.is_revoked_root(extra_root) {
            let is_fs_cap = is_pair_friendship_state_capsule(guard.kernel.local_root_id, extra_root, &stored);
            for cp in connected {
                let cpid = DeviceId::from_raw_bytes(cp.peer_id);
                let resolved = guard
                    .sessions
                    .resolve_verified_root(cpid)
                    .or_else(|| is_fs_cap.then(|| guard.kernel.find_manifest_root_for_device(cpid)).flatten());
                if resolved == Some(extra_root) && !direct_targets.contains(&cpid) {
                    direct_targets.push(cpid);
                }
            }
        }
    }
    let local_root = guard.kernel.local_root_id;
    let policy_blind = stored.policy == ScopePolicy::BlindCustody;
    let (mut eligible_custody, mut any_wake) = (Vec::with_capacity(custody_targets.len()), false);
    for &tr in custody_targets {
        let direct_cnt = iblt_direct_targets.iter().filter(|&&pid| guard.sessions.resolve_verified_root(pid) == Some(tr)).count();
        let manifest_cnt = guard.kernel.peer_device_manifest(tr)
            .map_or(0usize, |m| m.devices.iter().filter(|d| !m.revoked_device_ids.contains(&d.device_id)).count());
        let mutual_standing = guard.peer_active_contact_roots.get(&tr).is_some_and(|roots| roots.contains(&local_root));
        let (should_seal, wake_q) = VerifiedOscCustodyMachine::classify_custody_seal_and_quiescence_wake(
            tr == local_root, guard.kernel.is_blocked_root(tr) || guard.kernel.is_revoked_root(tr),
            policy_blind, mutual_standing, direct_cnt, manifest_cnt,
        );
        if should_seal { eligible_custody.push(tr); any_wake |= wake_q; }
    }
    let cloaked_caps = if eligible_custody.is_empty() { Vec::new() } else {
        let commits = guard.kernel.scope_commits.get(&scope_id).cloned().unwrap_or_default();
        let wake_policy = if any_wake { CustodyQuiescenceWake::WakeEligibleCarriers } else { CustodyQuiescenceWake::PreserveQuiescent };
        seal_cloaked_custody_for_targets_with_wake_locked(guard, &eligible_custody, &commits, &stored, custody_ack, wake_policy)
    };
    guard.kernel.emit_record_sealed_trace(
        scope_id, entity_id, edit_kind, payload.map_or(ByteCount::ZERO, OpaqueRecordPayload::len_bytes),
        PeerCount::new(direct_targets.len()), PeerCount::new(cloaked_caps.len()),
    );
    (rec, stored, direct_targets, cloaked_caps)
}

fn admit_and_join_opened_payload_locked(
    guard: &mut MeshState, cap: SpacetimeCapsule, sender_root: RootId, payload: OpaqueRecordPayload,
    leaf_rights: CapabilityRights,
) -> Option<FabricRecord> {
    let (auth_rec, stored, old_digest, wire_bytes, fx) = guard.kernel.admit_opened_remote_capsule(
        cap,
        sender_root,
        payload,
        leaf_rights,
        BlockedDissolutionAllowance::AllowDissolution,
    )?;
    let new_digest = CapsuleDigest::from_raw_bytes(stored.state_digest());
    let _ = apply_non_anchor_side_effects_locked(guard, fx);
    update_rateless_for_stored_capsule_locked(guard, old_digest, &stored);
    if old_digest != Some(new_digest) {
        record_unsolicited_verified_work_for_peer_locked(guard, auth_rec.record().sender_device_id, wire_bytes);
    }
    Some(auth_rec.into_record())
}

fn is_standing_contact_root(guard: &MeshState, root_id: RootId) -> bool {
    if root_id == guard.kernel.local_root_id {
        return true;
    }
    if guard.kernel.is_blocked_root(root_id) || guard.kernel.is_revoked_root(root_id) || guard.kernel.is_soft_bridge_root(root_id)
    {
        return false;
    }
    guard.sessions.verified_sessions().any(|(_, s)| !s.mode().is_soft_bridge() && s.root_id() == root_id)
}

fn evaluate_peer_capsule_authz(
    guard: &MeshState, cap: &SpacetimeCapsule, peer_root_id: RootId, medium: Option<LinkMediumTag>,
) -> bool {
    let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
    let author_root = RootId::from_raw_bytes(cap.author_root_id);
    let ev = PeerAuthzEvidence {
        viewer_root: guard.kernel.local_root_id,
        author_root,
        peer_root: peer_root_id,
        is_revoked: guard.kernel.is_revoked_root(peer_root_id),
        is_blocked: guard.kernel.is_blocked_root(peer_root_id),
        is_friendship_dissolution_capsule: is_pair_friendship_state_capsule(guard.kernel.local_root_id, peer_root_id, cap),
        is_purged: guard.kernel.is_capsule_indicted(cap),
        is_standing_contact: is_standing_contact_root(guard, peer_root_id),
        is_in_close_circle: guard.kernel.is_close_contact_root(peer_root_id),
        is_author_attested_friend: guard
            .peer_active_contact_roots
            .get(&author_root)
            .is_some_and(|roots| roots.contains(&peer_root_id)),
        has_mutual_foaf_bridge: guard.peer_active_contact_roots.values().any(|roots| roots.contains(&peer_root_id)),
        is_soft_bridge: guard.kernel.is_soft_bridge_root(peer_root_id)
            || guard.sessions.verified_sessions().any(|(_, s)| s.root_id() == peer_root_id && s.mode().is_soft_bridge()),
        is_explicit_ratchet_member: guard.kernel.is_root_authorized_in_scope(key.0, peer_root_id),
    };
    match evaluate_peer_authz_relations(&ev) {
        PeerAuthzDecision::Deny => false,
        PeerAuthzDecision::AllowFriendshipDissolution => {
            medium.is_none_or(|m| authorize_capsule_link_egress(&cap.policy, m.get()))
        }
        PeerAuthzDecision::EvaluatePolicy(rel) => match medium {
            Some(m) => guard.kernel.authorize_capsule_for_peer_on_medium(cap, peer_root_id, &rel, m),
            None => guard.kernel.authorize_capsule_for_peer(cap, peer_root_id, &rel),
        },
    }
}

fn is_capsule_authorized_for_peer_on_medium(
    guard: &MeshState, cap: &SpacetimeCapsule, peer_root_id: RootId, medium: LinkMediumTag,
) -> bool {
    evaluate_peer_capsule_authz(guard, cap, peer_root_id, Some(medium))
}

fn is_capsule_authorized_for_peer(guard: &MeshState, cap: &SpacetimeCapsule, peer_root_id: RootId) -> bool {
    evaluate_peer_capsule_authz(guard, cap, peer_root_id, None)
}

fn resolve_peer_link_medium(guard: &MeshState, peer_id: DeviceId) -> LinkMediumTag {
    guard
        .sessions
        .verified_session(peer_id)
        .map_or(LinkMediumTag::WAN_OVERLAY, |s| LinkMediumTag::from_endpoint_spec(s.udp_addr()))
}

fn collect_authorized_connected_peers(
    guard: &MeshState, cap: &SpacetimeCapsule, connected: &[ConnectedPeerInfo],
) -> Vec<DeviceId> {
    let cap_neighbors = bound_prefix_trie_active_neighbors(connected.len() as u64, 64, 2) as usize;
    let mut authorized: Vec<DeviceId> = connected
        .iter()
        .take(cap_neighbors)
        .filter_map(|cp| {
            let pid = DeviceId::from_raw_bytes(cp.peer_id);
            let rid = guard.sessions.resolve_verified_root(pid)?;
            let medium = EndpointSpec::try_from_str(&cp.udp_addr)
                .map_or_else(|_| resolve_peer_link_medium(guard, pid), |ep| LinkMediumTag::from_endpoint_spec(&ep));
            is_capsule_authorized_for_peer_on_medium(guard, cap, rid, medium).then_some(pid)
        })
        .collect();
    if matches!(cap.policy, ScopePolicy::ExplicitRatchetMembers | ScopePolicy::ProximityIsland) {
        let fanout = FabricCoreKernel::compute_emergent_gossip_fanout(ScopePopulation::new(authorized.len())).get();
        authorized.truncate(fanout);
    }
    authorized
}

fn ensure_peer_rateless_store_locked(
    guard: &mut MeshState, peer_id: DeviceId, peer_root_id: RootId,
) -> PeerRatelessView<'_> {
    let peer_medium = resolve_peer_link_medium(guard, peer_id);
    let auth_set: HashSet<CapsuleDigest> = guard
        .kernel
        .capsules()
        .values()
        .filter(|cap| {
            authorize_capsule_link_egress(&cap.policy, peer_medium.get())
                && is_capsule_authorized_for_peer(guard, cap, peer_root_id)
        })
        .map(|cap| CapsuleDigest::from_raw_bytes(cap.state_digest()))
        .collect();
    let capsules = guard.kernel.capsules();
    let custodian_capsules = &guard.custody.custodian_capsules;
    let policy = guard.kernel.scope_policy();
    guard.rateless.ensure_peer_rateless_store(
        peer_id,
        peer_root_id,
        peer_medium,
        capsules,
        custodian_capsules,
        &policy.blocked_roots,
        &policy.revoked_roots,
        |cap, _| auth_set.contains(&CapsuleDigest::from_raw_bytes(cap.state_digest())),
    )
}

fn rebuild_all_peer_rateless_stores_locked(guard: &mut MeshState) {
    let verified: Vec<(DeviceId, RootId, LinkMediumTag)> = guard
        .sessions
        .verified_sessions()
        .map(|(&pid, s)| (pid, s.root_id(), LinkMediumTag::from_endpoint_spec(s.udp_addr())))
        .collect();
    let mut auth_by_root: HashMap<RootId, HashSet<CapsuleDigest>> = HashMap::new();
    for &(_, rid, _) in &verified {
        auth_by_root.entry(rid).or_insert_with(|| {
            guard
                .kernel
                .capsules()
                .values()
                .filter(|cap| is_capsule_authorized_for_peer(guard, cap, rid))
                .map(|cap| CapsuleDigest::from_raw_bytes(cap.state_digest()))
                .collect()
        });
    }
    let capsules = guard.kernel.capsules();
    let custodian_capsules = &guard.custody.custodian_capsules;
    let policy = guard.kernel.scope_policy();
    guard.rateless.rebuild_all_peer_rateless_stores(
        &verified,
        capsules,
        custodian_capsules,
        &policy.blocked_roots,
        &policy.revoked_roots,
        |cap, rid| auth_by_root.get(&rid).is_some_and(|s| s.contains(&CapsuleDigest::from_raw_bytes(cap.state_digest()))),
    );
}

fn update_peer_rateless_stores_for_custodian_locked(
    guard: &mut MeshState, old_digest: Option<CapsuleDigest>, new_digest: CapsuleDigest,
    cap_policy: &ScopePolicy, wake_policy: CustodyQuiescenceWake,
) {
    let peers: HashMap<DeviceId, (RootId, LinkMediumTag)> = guard
        .sessions
        .verified_sessions()
        .map(|(&pid, s)| (pid, (s.root_id(), LinkMediumTag::from_endpoint_spec(s.udp_addr()))))
        .collect();
    let policy = guard.kernel.scope_policy();
    guard.rateless.update_peer_rateless_stores_for_custodian(
        old_digest, new_digest, cap_policy, &policy.blocked_roots, &policy.revoked_roots, wake_policy,
        |pid| peers.get(&pid).copied(),
    );
}

fn build_sync_frame_for_peer(guard: &mut MeshState, peer_id: DeviceId) -> Option<MeshSyncFrame> {
    if guard.rateless.is_quiescent(peer_id) {
        return None;
    }
    let rid = guard.sessions.resolve_verified_root(peer_id)?;
    let from_as_root = RootId::from_raw_bytes(*peer_id.as_bytes());
    if guard.kernel.is_revoked_root(rid)
        || guard.kernel.is_revoked_root(from_as_root)
        || guard.kernel.is_blocked_root(rid)
        || guard.kernel.is_blocked_root(from_as_root)
    {
        return None;
    }
    let cells = ensure_peer_rateless_store_locked(guard, peer_id, rid).prefix_cells().to_vec();
    let wire_bytes = ByteCount::new((cells.len() as u64).saturating_mul(44));
    guard.kernel.emit_trace(FabricTraceKind::IbltSyncEmitted {
        peer_device: peer_id,
        cell_count: SymbolCount::new(cells.len()),
        wire_bytes,
    });
    Some(build_sync_frame_with_cells(&guard.kernel, SymbolCount::ZERO, cells))
}

fn find_authorized_capsule_by_digest_locked(
    guard: &MeshState, digest: CapsuleDigest, peer_root_id: RootId, peer_medium: LinkMediumTag,
) -> Option<&SpacetimeCapsule> {
    let policy = guard.kernel.scope_policy();
    find_authorized_capsule_by_digest(
        guard.kernel.capsules(),
        guard.kernel.digest_index(),
        &guard.custody.custodian_capsules,
        &guard.custody.custodian_digest_index,
        &policy.blocked_roots,
        &policy.revoked_roots,
        digest,
        peer_root_id,
        peer_medium,
        |cap, rid| is_capsule_authorized_for_peer(guard, cap, rid),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryRevisionMode {
    ReadExisting,
    BumpAndPublish,
}

fn collect_sorted_authorized_digests_for_peer_locked(
    guard: &MeshState, peer_root_id: RootId, peer_medium: LinkMediumTag,
) -> BTreeSet<[u8; 32]> {
    let mut out = BTreeSet::new();
    for cap in guard.kernel.capsules().values() {
        if authorize_capsule_link_egress(&cap.policy, peer_medium.get())
            && is_capsule_authorized_for_peer(guard, cap, peer_root_id)
        {
            out.insert(cap.state_digest());
            if out.len() >= DIGEST_FALLBACK_MAX_ITEMS {
                return out;
            }
        }
    }
    if !guard.kernel.is_blocked_root(peer_root_id) && !guard.kernel.is_revoked_root(peer_root_id) {
        for cap in guard.custody.custodian_capsules.values() {
            if guard.custody.can_egress_custody_capsule_on_medium(cap, peer_medium) {
                out.insert(cap.state_digest());
                if out.len() >= DIGEST_FALLBACK_MAX_ITEMS {
                    return out;
                }
            }
        }
    }
    out
}

fn build_digest_fallback_sync_frames_locked(
    guard: &MeshState, peer_root_id: RootId, peer_medium: LinkMediumTag, kind: DigestFallbackCellKind,
) -> Vec<MeshSyncFrame> {
    let digests = collect_sorted_authorized_digests_for_peer_locked(guard, peer_root_id, peer_medium);
    encode_digest_fallback_cell_pages(&digests, kind)
        .into_iter()
        .map(|(sym, cells)| build_sync_frame_with_cells(&guard.kernel, sym, cells))
        .collect()
}

fn collect_sorted_authorized_capsule_frames_locked(
    guard: &MeshState, digests: &[[u8; 32]], max_take: RecordCount, peer_root_id: RootId, peer_medium: LinkMediumTag,
) -> Vec<MeshSyncFrame> {
    let mut caps_to_send: Vec<SpacetimeCapsule> = digests
        .iter()
        .take(max_take.get())
        .filter_map(|&d| find_authorized_capsule_by_digest_locked(guard, CapsuleDigest::from_raw_bytes(d), peer_root_id, peer_medium))
        .cloned()
        .collect();
    caps_to_send.sort_by_key(|c| u8::from(c.policy != ScopePolicy::SystemControl));
    caps_to_send.into_iter().map(|cap| MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap))).collect()
}

// ---------------------------------------------------------------------------
// OSC Custody Wrappers over OscCustodyStore
// ---------------------------------------------------------------------------

fn apply_custody_report_rateless_delta_locked(
    guard: &mut MeshState, old_digest: Option<CapsuleDigest>, new_digest: Option<CapsuleDigest>,
    evicted_digest: Option<CapsuleDigest>, cap_policy: &ScopePolicy, wake_policy: CustodyQuiescenceWake,
) -> usize {
    if let Some(ev) = evicted_digest { guard.rateless.remove_digest_from_all(ev); }
    let Some(new_d) = new_digest else { return 0usize; };
    update_peer_rateless_stores_for_custodian_locked(guard, old_digest, new_d, cap_policy, wake_policy);
    usize::from(old_digest != Some(new_d))
}

fn finalize_custody_admit_report_locked(guard: &mut MeshState, report: CustodyAdmitReport, cap_policy: &ScopePolicy) -> bool {
    if !report.accepted {
        if let Some(ev) = report.evicted_digest { guard.rateless.remove_digest_from_all(ev); }
        return false;
    }
    if let Some((drop_tag, entity, quota, payload_bytes, burden_ewma)) = report.trace_stored {
        guard.kernel.emit_trace(FabricTraceKind::CustodyStored { drop_tag, entity, quota, payload_bytes, burden_ewma });
    }
    let delta = apply_custody_report_rateless_delta_locked(guard, report.old_digest, report.new_digest, report.evicted_digest, cap_policy, CustodyQuiescenceWake::WakeEligibleCarriers);
    if VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(delta, true) {
        guard.consensus_gen = guard.consensus_gen.saturating_add(EpochNum::new(1));
    }
    true
}

fn admit_cloaked_custody_capsule_locked(guard: &mut MeshState, cap: SpacetimeCapsule) -> bool {
    let now_s = guard.kernel.spacetime_now_s();
    let cap_policy = cap.policy.clone();
    for d in guard.custody.prune_littles_law(now_s) { guard.rateless.remove_digest_from_all(d); }
    let report = guard.custody.admit_cloaked_custody_capsule(cap, now_s);
    finalize_custody_admit_report_locked(guard, report, &cap_policy)
}

fn admit_proximity_blind_custody_capsule_locked(
    guard: &mut MeshState, cap: SpacetimeCapsule, initial_conductance: ProximityConductanceQ16,
    local_density: LocalDensityCount, corroborations: CorroborationCount,
) -> bool {
    let now_s = guard.kernel.spacetime_now_s();
    let cap_policy = cap.policy.clone();
    for d in guard.custody.prune_littles_law(now_s) { guard.rateless.remove_digest_from_all(d); }
    let attenuated_preview =
        FabricCoreKernel::compute_proximity_hop_conductance(initial_conductance, local_density, corroborations);
    if initial_conductance.is_extinguished() && attenuated_preview.is_extinguished() { return false; }
    let (report, next_cond) =
        guard.custody.admit_proximity_blind_custody_capsule(cap, initial_conductance, local_density, corroborations, now_s);
    debug_assert_eq!(attenuated_preview, next_cond);
    finalize_custody_admit_report_locked(guard, report, &cap_policy)
}

fn apply_custody_nullifier_locked(guard: &mut MeshState, nullifier_cap: SpacetimeCapsule) -> (bool, Option<EntityId>) {
    let (now_s, now_ms) = (guard.kernel.spacetime_now_s(), guard.kernel.spacetime_now_ms());
    let cap_policy = nullifier_cap.policy.clone();
    let report = guard.custody.apply_custody_nullifier(nullifier_cap, now_s, now_ms);
    if let Some((drop_tag, entity, delivery_rtt)) = report.delivery_rtt {
        guard.kernel.emit_trace(FabricTraceKind::CustodyNullified { drop_tag, entity, delivery_rtt });
    }
    if report.changed {
        let delta = apply_custody_report_rateless_delta_locked(guard, report.old_digest, report.new_digest, report.evicted_digest, &cap_policy, CustodyQuiescenceWake::WakeEligibleCarriers);
        if VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(delta, true) {
            guard.consensus_gen = guard.consensus_gen.saturating_add(EpochNum::new(1));
        }
    } else if let Some(ev) = report.evicted_digest {
        guard.rateless.remove_digest_from_all(ev);
    }
    (report.changed, report.acked_entity)
}

#[cfg(test)]
fn seal_cloaked_custody_for_targets_locked(
    guard: &mut MeshState, targets: &[RootId], commits: &[SignedScopeEpochCommit], inner_cap: &SpacetimeCapsule,
    ack: CustodyAckTracking,
) -> Vec<SpacetimeCapsule> {
    seal_cloaked_custody_for_targets_with_wake_locked(guard, targets, commits, inner_cap, ack, CustodyQuiescenceWake::WakeEligibleCarriers)
}

fn seal_cloaked_custody_for_targets_with_wake_locked(
    guard: &mut MeshState, targets: &[RootId], commits: &[SignedScopeEpochCommit], inner_cap: &SpacetimeCapsule,
    ack: CustodyAckTracking, wake_policy: CustodyQuiescenceWake,
) -> Vec<SpacetimeCapsule> {
    let (now_s, local_root) = (guard.kernel.spacetime_now_s(), guard.kernel.local_root_id);
    let local_manifest = guard.kernel.local_device_manifest().clone();
    let local_scope_anchors = guard.kernel.local_scope_anchors.clone();
    let kem_by_root: HashMap<RootId, Vec<MlKemEncapsKey>> =
        targets.iter().map(|&rid| (rid, guard.kernel.collect_target_kem_eks(rid))).collect();
    let (pairs, wal_drops) = guard.custody.seal_cloaked_custody_for_targets(
        local_root, &local_manifest, &local_scope_anchors, targets, commits, inner_cap, ack, now_s,
        |rid| kem_by_root.get(&rid).cloned().unwrap_or_default(),
    );
    guard.enqueue_wal_entries(wal_drops.into_iter().map(FabricWalEntry::OutboundCustodyDrop));
    let (mut caps, mut strict_delta_count) = (Vec::with_capacity(pairs.len()), 0usize);
    for (c, report) in pairs {
        if let Some((drop_tag, entity, quota, payload_bytes, burden_ewma)) = report.trace_stored {
            guard.kernel.emit_trace(FabricTraceKind::CustodyStored { drop_tag, entity, quota, payload_bytes, burden_ewma });
        }
        strict_delta_count = strict_delta_count.saturating_add(
            apply_custody_report_rateless_delta_locked(guard, report.old_digest, report.new_digest, report.evicted_digest, &c.policy, wake_policy),
        );
        caps.push(c);
    }
    if VerifiedRatelessSyncMachine::should_advance_consensus_gen_on_custody_batch(strict_delta_count, wake_policy.allows_wake()) {
        guard.consensus_gen = guard.consensus_gen.saturating_add(EpochNum::new(1));
    }
    caps
}

async fn push_cloaked_custody_frames(
    transport: &Arc<dyn CapsuleTransport>, state: &Arc<AsyncMutex<MeshState>>, caps: Vec<SpacetimeCapsule>,
) -> PeerCount {
    push_cloaked_custody_frames_except(transport, state, caps, None).await
}

async fn push_cloaked_custody_frames_except(
    transport: &Arc<dyn CapsuleTransport>, state: &Arc<AsyncMutex<MeshState>>, caps: Vec<SpacetimeCapsule>,
    except_peer: Option<DeviceId>,
) -> PeerCount {
    if caps.is_empty() { return PeerCount::ZERO; }
    let connected = transport.connected_peers().await;
    if connected.is_empty() { return PeerCount::ZERO; }
    let targets: Vec<(DeviceId, LinkMediumTag)> = {
        let guard = state.lock().await;
        rank_connected_custody_carriers(
            &connected,
            except_peer,
            &guard.kernel.network_trust,
            |pid| {
                let rid = guard.sessions.resolve_verified_root(pid)?;
                (!guard.kernel.is_blocked_root(rid) && !guard.kernel.is_revoked_root(rid)).then_some(rid)
            },
            |pid, rid, cap| peer_explicit_infra_cap_locked(&guard, pid, rid, cap),
            |pid| resolve_peer_link_medium(&guard, pid),
        )
    };
    let mut sent = 0usize;
    for cap in caps {
        let allowed_targets: Vec<DeviceId> = {
            let mut guard = state.lock().await;
            targets.iter().filter_map(|&(pid, m)| {
                if !guard.custody.can_egress_custody_capsule_on_medium(&cap, m) { return None; }
                let is_focus = except_peer.is_none() || guard.sessions.resolve_verified_root(pid).is_some();
                guard.custody.take_spray_focus_hop(&cap, SprayHopAffinity::from_closer_or_trusted(is_focus)).then_some(pid)
            }).collect()
        };
        let pushed_any = !allowed_targets.is_empty();
        for pid in allowed_targets { send_capsule_frame(transport, pid, cap.clone()).await; }
        if pushed_any { sent += 1; }
    }
    PeerCount::new(sent)
}

fn try_recover_from_existing_custody_locked(
    guard: &mut MeshState, candidate_secret: & super::types::RecoverySecret, device_label: Option<DeviceLabel>,
) -> Option<(FabricIdentityAnchor, Vec<SpacetimeCapsule>)> {
    let candidates: Vec<SpacetimeCapsule> = guard
        .custody
        .custodian_capsules
        .values()
        .filter(|c| c.header.is_cloaked_custody() && !c.header.is_tombstone() && !c.encrypted_payload.is_empty())
        .cloned()
        .collect();
    for cap in candidates {
        let Some(bundle) = guard.custody.try_unwrap_bundle(
            Some(candidate_secret),
            guard.kernel.local_root_id,
            guard.kernel.local_kem_pair.as_ref(),
            &cap,
        ) else {
            continue;
        };
        let inner = bundle.capsule;
        if let Some((payload, anchor)) = guard.kernel.open_self_recovery_inner_capsule_with_secret(candidate_secret, &inner) {
            let Ok((_, _, fx_adopt)) = guard.kernel.adopt_recovered_identity(anchor.clone(), device_label.clone()) else {
                continue;
            };
            let _ = save_recovery_secret(&guard.kernel.vault_dir, candidate_secret);
            guard.kernel.local_recovery_secret = Some(candidate_secret.clone());
            if let Some((sid, tag, p0)) = bundle.sender_scope_anchor {
                guard.kernel.register_remote_scope_preimage_anchor(
                    ScopeId::from_raw_bytes(sid),
                    EpochTag::from_raw_bytes(tag),
                    DeviceId::from_raw_bytes(inner.sender_device_id),
                    super::types::PreimageAnchor24::from_raw_bytes(p0),
                );
            }
            let null_cap = SpacetimeCapsule::new_custody_nullifier(
                cap.header.scope_id,
                bundle.nullifier_preimage,
                cap.header.parent_fold,
                cap.header.hlc_ms,
            );
            let _ = apply_custody_nullifier_locked(guard, null_cap.clone());
            let _ = guard.kernel.merge_recovered_friend_tickets(&anchor.friend_ticket_uris);
            let _ = apply_non_anchor_side_effects_locked(guard, fx_adopt);
            admit_recovered_inner_capsule_locked(guard, inner, payload);
            return Some((anchor, vec![null_cap]));
        }
    }
    None
}

fn admit_recovered_inner_capsule_locked(guard: &mut MeshState, inner: SpacetimeCapsule, payload: OpaqueRecordPayload) {
    if let Some((stored, old_digest, fx)) = guard.kernel.admit_recovered_inner_capsule(inner, payload) {
        let _ = apply_non_anchor_side_effects_locked(guard, fx);
        update_rateless_for_stored_capsule_locked(guard, old_digest, &stored);
    }
}

fn resolve_online_peer_sets(guard: &MeshState, connected: &[ConnectedPeerInfo]) -> (HashSet<DeviceId>, HashSet<RootId>) {
    let (mut pids, mut rids) = (HashSet::new(), HashSet::new());
    pids.insert(guard.kernel.local_peer_id);
    rids.insert(guard.kernel.local_root_id);
    for cp in connected {
        let cpid = DeviceId::from_raw_bytes(cp.peer_id);
        pids.insert(cpid);
        if let Some(rid) = guard.sessions.resolve_verified_root(cpid) {
            rids.insert(rid);
        }
    }
    (pids, rids)
}

// ---------------------------------------------------------------------------
// APK Quorum & Manifest SystemControl Helpers
// ---------------------------------------------------------------------------

fn system_control_manifest_capsule(guard: &mut MeshState, m: &SignedDeviceManifest) -> Option<SpacetimeCapsule> {
    let (cap, side_opt) = guard.kernel.ensure_system_control_manifest_capsule(m)?;
    if let Some((old_digest, fx)) = side_opt {
        let _ = apply_non_anchor_side_effects_locked(guard, fx);
        update_rateless_for_stored_capsule_locked(guard, old_digest, &cap);
    }
    Some(cap)
}

fn maybe_prepare_apk_chunk_requests(guard: &mut MeshState, ver: ApkVersionCode) -> Vec<(DeviceId, MeshSyncFrame)> {
    let Some(manifest) = guard.kernel.apk_updater.candidate_manifests.get(&ver.get()).cloned() else {
        return Vec::new();
    };
    let Some(eval) = guard.kernel.evaluate_apk_quorum_for_version(ver) else {
        return Vec::new();
    };
    let Some(sel) = eval.selection.as_ref() else {
        return Vec::new();
    };
    let seeder_root = RootId::from_raw_bytes(sel.seeder.root_id);
    let prog = guard
        .kernel
        .apk_updater
        .in_progress_downloads
        .entry((manifest.version_code, manifest.apk_bao_root))
        .or_insert_with(|| compute_apk_download_total_chunks(&manifest));
    prog.sync_next_request_chunk();
    if prog.next_request_chunk >= prog.total_chunks {
        return Vec::new();
    }
    let Some(seeder_pid) = guard.sessions.verified_sessions().find(|(_, s)| s.root_id() == seeder_root).map(|(&pid, _)| pid)
    else {
        return Vec::new();
    };
    vec![(
        seeder_pid,
        MeshSyncFrame::ApkChunkRequestFrame {
            version_code: manifest.version_code,
            apk_bao_root: manifest.apk_bao_root,
            chunk_group_index: prog.next_request_chunk,
        },
    )]
}

// ---------------------------------------------------------------------------
// Inbound Capsule Ingestion (Zero-Guessing Sender Root Binding)
// ---------------------------------------------------------------------------

fn resolve_sender_root_id(
    guard: &MeshState, sender_peer_id: DeviceId, declared_root: RootId,
) -> Option<(RootId, CapabilityRights)> {
    let sess_root = guard.sessions.verified_session(sender_peer_id).map(|s| s.root_id());
    guard.kernel.resolve_sender_root_id(sender_peer_id, declared_root, sess_root)
}

enum IngestOutcome {
    AcceptedRecord(FabricRecord),
    AcceptedSystemControl {
        constellation_changed: bool,
        local_constellation_changed: bool,
        admitted_commit_scopes: Vec<ScopeId>,
        admitted_manifest_scope: Option<ScopeId>,
        apk_requests: Vec<(DeviceId, MeshSyncFrame)>,
        extra_forwards: Vec<SpacetimeCapsule>,
    },
    CustodianStored,
    CustodianNullified {
        acked_entity: Option<EntityId>,
        custodian_changed: bool,
    },
    CloakedUnwrapped {
        nullifier: Box<SpacetimeCapsule>,
        admitted_commit_scopes: Vec<ScopeId>,
        inner_capsule: Box<SpacetimeCapsule>,
        inner_outcome: Box<IngestOutcome>,
    },
    RecoveredSelfIdentity(FabricIdentityAnchor, OpaqueRecordPayload),
    NeedAuthorManifest {
        from_peer_id: DeviceId,
        author_root: RootId,
    },
    Rejected,
}

fn buffer_undecrypted_capsule_for_scope_locked(
    guard: &mut MeshState, sid: ScopeId, from_peer_id: DeviceId, cap: SpacetimeCapsule,
) {
    let total: usize = guard.pending_undecrypted_capsules.values().map(Vec::len).sum();
    if total >= 512 { return; }
    if !guard.pending_undecrypted_capsules.contains_key(&sid)
        && guard.pending_undecrypted_capsules.len() >= MAX_MESH_PENDING_UNDECRYPTED_SCOPES
        && let Some(victim) = guard.pending_undecrypted_capsules.keys().min().copied()
    {
        guard.pending_undecrypted_capsules.remove(&victim);
    }
    let entry = guard.pending_undecrypted_capsules.entry(sid).or_default();
    if entry.len() < MAX_MESH_PENDING_UNDECRYPTED_PER_SCOPE && !entry.iter().any(|(_, c)| c.state_digest() == cap.state_digest()) {
        entry.push((from_peer_id, cap));
    }
}

fn buffer_undecrypted_capsule_locked(guard: &mut MeshState, from_peer_id: DeviceId, cap: SpacetimeCapsule) {
    let sid = ScopeId::from_raw_bytes(cap.header.scope_id);
    buffer_undecrypted_capsule_for_scope_locked(guard, sid, from_peer_id, cap);
}

fn ingest_spacetime_capsule(guard: &mut MeshState, from_peer_id: DeviceId, mut cap: SpacetimeCapsule) -> IngestOutcome {
    let from_as_root = RootId::from_raw_bytes(*from_peer_id.as_bytes());
    let author_root = RootId::from_raw_bytes(cap.author_root_id);
    if guard.kernel.is_revoked_root(from_as_root)
        || guard.kernel.is_capsule_indicted(&cap)
        || guard.custody.is_custody_capsule_indicted(&cap)
    {
        cap.encrypted_payload.zeroize();
        return IngestOutcome::Rejected;
    }
    if guard.kernel.is_blocked_root(from_as_root)
        && !is_pair_friendship_state_capsule(guard.kernel.local_root_id, author_root, &cap)
    {
        return IngestOutcome::Rejected;
    }

    if cap.header.is_cloaked_custody() {
        if cap.header.is_custody_nullifier() {
            let null_wire_bytes = ByteCount::new(cap.encrypted_payload.len().max(64) as u64);
            let (changed, acked_entity) = apply_custody_nullifier_locked(guard, cap);
            return if changed || acked_entity.is_some() {
                if changed {
                    record_unsolicited_verified_work_for_peer_locked(guard, from_peer_id, null_wire_bytes);
                }
                IngestOutcome::CustodianNullified { acked_entity, custodian_changed: changed }
            } else {
                IngestOutcome::Rejected
            };
        }
        let k = (DropTag::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        if guard.custody.custodian_capsules.get(&k).is_some_and(SpacetimeCapsule::has_valid_custody_nullifier) {
            return IngestOutcome::Rejected;
        }
        let unwrapped = guard
            .in_flight_recovery
            .as_ref()
            .and_then(|r| {
                guard.custody.try_unwrap_bundle(
                    Some(&r.candidate_secret),
                    guard.kernel.local_root_id,
                    guard.kernel.local_kem_pair.as_ref(),
                    &cap,
                )
            })
            .or_else(|| {
                guard.custody.try_unwrap_bundle(
                    guard.kernel.local_recovery_secret.as_ref(),
                    guard.kernel.local_root_id,
                    guard.kernel.local_kem_pair.as_ref(),
                    &cap,
                )
            });
        if let Some(bundle) = unwrapped {
            if let Some(m) = bundle.sender_manifest
                && let Ok(vm) = VerifiedDeviceManifest::verify(m)
            {
                let (_, merged_opt, fx_m) = guard.kernel.cache_and_merge_verified_manifest(&vm);
                let _ = apply_non_anchor_side_effects_locked(guard, fx_m);
                guard.sessions.sync_with_verified_manifest(&vm);
                if let Some(ref merged) = merged_opt {
                    let _ = system_control_manifest_capsule(guard, merged);
                } else if vm.root_id() != guard.kernel.local_root_id {
                    let _ = system_control_manifest_capsule(guard, vm.as_inner());
                }
            }
            if let Some((sender_root_raw, sec_raw)) = bundle.pair_osc_secret {
                let lrid = guard.kernel.local_root_id;
                let osc_out = guard.custody.maybe_adopt_kem_pair_secret(
                    lrid, RootId::from_raw_bytes(sender_root_raw), &OscPairSecret::from_raw_bytes(sec_raw),
                );
                if osc_out.persist_status().is_dirty() { guard.arm_full_checkpoint(); }
                if osc_out.needs_echo_reply() { guard.sync_notify.notify_one(); }
            }
            if let Some((sid, tag, p0)) = bundle.sender_scope_anchor {
                guard.kernel.register_remote_scope_preimage_anchor(
                    ScopeId::from_raw_bytes(sid),
                    EpochTag::from_raw_bytes(tag),
                    DeviceId::from_raw_bytes(bundle.capsule.sender_device_id),
                    super::types::PreimageAnchor24::from_raw_bytes(p0),
                );
            }
            let mut admitted_commit_scopes = Vec::new();
            for commit in bundle.commits {
                if let Ok(vc) = VerifiedScopeCommit::verify(commit) {
                    let was_new = !guard
                        .kernel
                        .scope_commits
                        .get(&vc.scope_id())
                        .is_some_and(|l| l.iter().any(|c| c.epoch_tag == vc.as_inner().epoch_tag));
                    if was_new && guard.kernel.admit_or_buffer_verified_pq_commit(&vc) {
                        admitted_commit_scopes.push(vc.scope_id());
                    }
                }
            }
            if !admitted_commit_scopes.is_empty() {
                rebuild_all_peer_rateless_stores_locked(guard);
                guard.bump_records_revision();
            }
            let null_cap = SpacetimeCapsule::new_custody_nullifier(
                cap.header.scope_id,
                bundle.nullifier_preimage,
                cap.header.parent_fold,
                cap.header.hlc_ms,
            );
            let _ = apply_custody_nullifier_locked(guard, null_cap.clone());
            let inner_cap = bundle.capsule;
            let inner_outcome = ingest_spacetime_capsule(guard, from_peer_id, inner_cap.clone());
            return IngestOutcome::CloakedUnwrapped {
                nullifier: Box::new(null_cap),
                admitted_commit_scopes,
                inner_capsule: Box::new(inner_cap),
                inner_outcome: Box::new(inner_outcome),
            };
        }
        return if admit_cloaked_custody_capsule_locked(guard, cap) {
            IngestOutcome::CustodianStored
        } else {
            IngestOutcome::Rejected
        };
    }

    if guard.kernel.is_revoked_root(author_root) {
        return IngestOutcome::Rejected;
    }
    if guard.kernel.is_blocked_root(author_root)
        && !is_pair_friendship_state_capsule(guard.kernel.local_root_id, author_root, &cap)
    {
        return IngestOutcome::Rejected;
    }

    if cap.policy == ScopePolicy::SystemControl {
        return ingest_system_control_capsule_locked(guard, cap);
    }

    if cap.policy.is_proximity_only() {
        let moderation = ActorModerationState::from_slashed_or_blocked(
            guard.kernel.is_author_pseudonym_blocked_or_slashed(author_root)
                || guard.kernel.is_blocked_root(author_root)
                || guard.kernel.is_revoked_root(author_root),
        );
        let (allow_materialize, allow_blind_relay) =
            guard.kernel.evaluate_local_board_materialization(&cap.policy, moderation);
        if !allow_materialize {
            if allow_blind_relay {
                let density = LocalDensityCount::new(guard.sessions.verified_sessions().count().min(usize::from(u16::MAX)) as u16);
                let mut relay_cap = cap;
                relay_cap.policy = ScopePolicy::ProximityBlindCustody;
                return if admit_proximity_blind_custody_capsule_locked(
                    guard,
                    relay_cap,
                    ProximityConductanceQ16::FULL,
                    density,
                    CorroborationCount::ZERO,
                ) {
                    IngestOutcome::CustodianStored
                } else {
                    IngestOutcome::Rejected
                };
            }
            return IngestOutcome::Rejected;
        }
    }

    let cap_scope_id = ScopeId::from_raw_bytes(cap.header.scope_id);
    if let Some(cand_sec) = guard
        .in_flight_recovery
        .as_ref()
        .filter(|r| r.rec_scope == cap_scope_id)
        .map(|r| r.candidate_secret.clone())
        && let Some((payload, anchor)) = guard.kernel.open_self_recovery_inner_capsule_with_secret(&cand_sec, &cap)
    {
        return IngestOutcome::RecoveredSelfIdentity(anchor, payload);
    }
    let post_recovery_refresh = cap.author_root_id == *guard.kernel.local_root_id.as_bytes()
        && cap.sender_device_id != *guard.kernel.local_peer_id.as_bytes()
        && guard.kernel.local_recovery_secret.as_ref().is_some_and(|s| ScopeId::self_recovery(s).0 == cap_scope_id);
    if post_recovery_refresh && let Some((payload, anchor)) = guard.kernel.open_self_recovery_inner_capsule(&cap) {
        return IngestOutcome::RecoveredSelfIdentity(anchor, payload);
    }

    let sender_did = DeviceId::from_raw_bytes(cap.sender_device_id);
    let Some((verified_root, leaf_rights)) = resolve_sender_root_id(guard, sender_did, author_root) else {
        let sender_as_root = RootId::from_raw_bytes(*sender_did.as_bytes());
        let from_as_root = RootId::from_raw_bytes(*from_peer_id.as_bytes());
        let allowed_unverified = !cap.header.is_tombstone()
            && !guard.kernel.is_revoked_root(author_root)
            && !guard.kernel.is_revoked_root(sender_as_root)
            && !guard.kernel.is_revoked_root(from_as_root)
            && !guard.kernel.is_blocked_root(author_root)
            && !guard.kernel.is_blocked_root(from_as_root);
        if allowed_unverified {
            if sender_did != from_peer_id
                && author_root != guard.kernel.local_root_id
                && guard.sessions.resolve_verified_root(from_peer_id).is_some_and(|r| r != author_root)
                && guard.kernel.peer_device_manifest(author_root).is_none()
            {
                buffer_undecrypted_capsule_for_scope_locked(guard, ScopeId::system_control(author_root), from_peer_id, cap);
                return IngestOutcome::NeedAuthorManifest { from_peer_id, author_root };
            }
            if guard.sessions.resolve_verified_root(from_peer_id).is_none()
                || (sender_did == from_peer_id && guard.kernel.peer_device_manifest(author_root).is_none())
                || (author_root == guard.kernel.local_root_id
                    && !guard.kernel.local_device_manifest().is_device_revoked(sender_did.as_bytes()))
            {
                buffer_undecrypted_capsule_for_scope_locked(guard, ScopeId::system_control(author_root), from_peer_id, cap);
            }
        }
        return IngestOutcome::Rejected;
    };
    if verified_root != author_root {
        return IngestOutcome::Rejected;
    }
    let hlc = HlcInstant::new(HlcPhysicalMs::new(cap.header.hlc_ms), HlcLogical::new(cap.header.hlc_logical));
    guard.kernel.observe_remote_hlc(hlc);
    guard.kernel.ensure_deterministic_scope_for_policy(&cap);

    let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
    if guard.kernel.is_entity_or_key_purged(key.0, key.1).is_purged() || guard.kernel.is_capsule_indicted(&cap) {
        return IngestOutcome::Rejected;
    }

    if cap.header.is_tombstone() {
        zeroize::Zeroize::zeroize(&mut cap.encrypted_payload);
        cap.encrypted_payload.clear();
        cap.encrypted_payload.shrink_to_fit();
    }
    let Ok(pt) = guard.kernel.open_inbound_capsule_in_scope(&cap) else {
        if !cap.header.is_tombstone()
            && (cap.policy != ScopePolicy::SelfOnly || author_root == guard.kernel.local_root_id)
        {
            buffer_undecrypted_capsule_locked(guard, from_peer_id, cap);
        }
        return IngestOutcome::Rejected;
    };
    admit_and_join_opened_payload_locked(guard, cap, author_root, pt, leaf_rights)
        .map_or(IngestOutcome::Rejected, IngestOutcome::AcceptedRecord)
}

fn ingest_system_control_capsule_locked(guard: &mut MeshState, cap: SpacetimeCapsule) -> IngestOutcome {
    if cap.header.is_tombstone() {
        return IngestOutcome::Rejected;
    }
    let Some(ctrl) = decode_system_control_payload(&SealedCiphertext::from_slice(&cap.encrypted_payload)) else {
        return IngestOutcome::Rejected;
    };
    let cap_scope = ScopeId::from_raw_bytes(cap.header.scope_id);
    let cap_author = RootId::from_raw_bytes(cap.author_root_id);
    let Some((outcome, fx_ctrl)) = guard.kernel.ingest_system_control_payload(cap_scope, cap_author, ctrl) else {
        return IngestOutcome::Rejected;
    };
    let _ = apply_non_anchor_side_effects_locked(guard, fx_ctrl);
    for did in outcome.manifest_revoked_devices {
        guard.sessions.mark_device_revoked(did);
    }
    if let Some(m) = guard.kernel.peer_device_manifest(cap_author).cloned()
        && let Ok(vm) = VerifiedDeviceManifest::verify(m)
    {
        guard.sessions.sync_with_verified_manifest(&vm);
    }
    let local_constellation_changed = outcome.constellation_changed && cap_author == guard.kernel.local_root_id;
    if local_constellation_changed {
        let local_m = guard.kernel.local_device_manifest().clone();
        if let Ok(vm) = VerifiedDeviceManifest::verify(local_m) {
            guard.sessions.sync_with_verified_manifest(&vm);
        }
        guard.sessions.clear_all_local_manifest_caches();
        rebuild_all_peer_rateless_stores_locked(guard);
    } else if outcome.constellation_changed {
        rebuild_all_peer_rateless_stores_locked(guard);
    }
    if outcome.constellation_changed || outcome.slashed_principal.is_some() {
        let _ = reseed_network_trust_locked(guard);
    }
    if outcome.slashed_principal.is_some() {
        let trust_snap = guard.kernel.network_trust.export_snapshot();
        guard.enqueue_wal_entry(FabricWalEntry::NetworkTrustSnapshot(trust_snap));
        guard.needs_full_checkpoint = true;
    }
    let mut admitted_commit_scopes = Vec::new();
    if let Some(sid) = outcome.admitted_commit_scope {
        rebuild_all_peer_rateless_stores_locked(guard);
        guard.bump_records_revision();
        admitted_commit_scopes.push(sid);
    }
    let mut extra_forwards: Vec<SpacetimeCapsule> = outcome
        .extra_equiv_payload
        .into_iter()
        .filter_map(|(root, eid, payload)| store_system_control_payload_locked(guard, root, eid, &payload).ok())
        .collect();
    let apk_requests = outcome.apk_check_version.map_or_else(Vec::new, |ver| maybe_prepare_apk_chunk_requests(guard, ver));
    guard
        .kernel
        .observe_remote_hlc(HlcInstant::new(HlcPhysicalMs::new(cap.header.hlc_ms), HlcLogical::new(cap.header.hlc_logical)));
    let cap_eid = EntityId::from_raw_bytes(cap.header.entity_id);
    let wire_bytes = ByteCount::new(cap.encrypted_payload.len() as u64);
    let (joined, old_digest, fx_join) =
        guard.kernel.authorize_and_store_trusted_capsule(cap.clone(), None, PurgeCheckPolicy::EnforcePurgeFilter);
    if joined {
        if let Some(stored) = guard.kernel.get_capsule(cap_scope, cap_eid).cloned() {
            update_rateless_for_stored_capsule_locked(guard, old_digest, &stored);
        }
        let _ = apply_non_anchor_side_effects_locked(guard, fx_join);
    }
    let upgraded_manifest_cap = if !joined && outcome.constellation_changed {
        let latest = if cap_author == guard.kernel.local_root_id {
            Some(guard.kernel.local_device_manifest().clone())
        } else {
            guard.kernel.peer_device_manifest(cap_author).cloned()
        };
        latest.and_then(|m| system_control_manifest_capsule(guard, &m))
    } else {
        None
    };
    if joined || upgraded_manifest_cap.is_some() {
        if let Some(up) = upgraded_manifest_cap {
            extra_forwards.push(up);
        }
        let admitted_manifest_scope = (outcome.admitted_commit_scope.is_none()
            && guard.kernel.peer_device_manifest(cap_author).is_some())
        .then(|| ScopeId::system_control(cap_author));
        guard.kernel.emit_record_admitted_trace(cap_scope, cap_eid, cap_author, CloakedOrigin::Direct, wire_bytes);
        IngestOutcome::AcceptedSystemControl {
            constellation_changed: outcome.constellation_changed,
            local_constellation_changed,
            admitted_commit_scopes,
            admitted_manifest_scope,
            apk_requests,
            extra_forwards,
        }
    } else {
        IngestOutcome::Rejected
    }
}

#[derive(Default)]
struct PostIngestActions {
    persist_state: PersistStatus,
    emitted_records: Vec<FabricRecord>,
    acked_entities: Vec<EntityId>,
    constellation_changed: bool,
    local_constellation_changed: bool,
    contacts_changed: bool,
    admitted_commit_scopes: Vec<ScopeId>,
    admitted_manifest_scopes: Vec<ScopeId>,
    custody_broadcasts: Vec<SpacetimeCapsule>,
    custody_forwards: Vec<SpacetimeCapsule>,
    capsule_forwards: Vec<SpacetimeCapsule>,
    apk_requests: Vec<(DeviceId, MeshSyncFrame)>,
    recovered_friend_tickets_to_dial: Vec<PairTicketUri>,
}

fn process_post_ingest_outcome_locked(
    guard: &mut MeshState, cap: &SpacetimeCapsule, outcome: IngestOutcome, actions: &mut PostIngestActions,
) {
    let scope_id = ScopeId::from_raw_bytes(cap.header.scope_id);
    match outcome {
        IngestOutcome::AcceptedRecord(rec) => {
            actions.emitted_records.push(rec);
            actions.capsule_forwards.push(cap.clone());
        }
        IngestOutcome::AcceptedSystemControl {
            constellation_changed,
            local_constellation_changed,
            admitted_commit_scopes,
            admitted_manifest_scope,
            apk_requests,
            extra_forwards,
        } => {
            actions.persist_state = PersistStatus::Dirty;
            actions.constellation_changed |= constellation_changed;
            actions.local_constellation_changed |= local_constellation_changed;
            actions.admitted_commit_scopes.extend(admitted_commit_scopes);
            if let Some(msid) = admitted_manifest_scope
                && !actions.admitted_manifest_scopes.contains(&msid)
            {
                actions.admitted_manifest_scopes.push(msid);
            }
            actions.apk_requests.extend(apk_requests);
            actions.capsule_forwards.push(cap.clone());
            actions.capsule_forwards.extend(extra_forwards);
        }
        IngestOutcome::CustodianStored => {
            guard.enqueue_wal_entry(FabricWalEntry::UpsertCustodian { capsule: cap.clone() });
            actions.custody_forwards.push(cap.clone());
        }
        IngestOutcome::CustodianNullified { acked_entity, custodian_changed } => {
            if custodian_changed {
                guard.enqueue_wal_entry(FabricWalEntry::UpsertCustodian { capsule: cap.clone() });
            }
            if let Some(eid) = acked_entity {
                guard.enqueue_wal_entry(FabricWalEntry::CustodyAck { entity_id: eid, acked_at_ms: guard.kernel.spacetime_now_ms().get() });
                actions.acked_entities.push(eid);
            }
            actions.custody_forwards.push(cap.clone());
        }
        IngestOutcome::CloakedUnwrapped { nullifier, admitted_commit_scopes, inner_capsule, inner_outcome } => {
            actions.persist_state = PersistStatus::Dirty;
            actions.admitted_commit_scopes.extend(admitted_commit_scopes);
            actions.custody_broadcasts.push(*nullifier);
            process_post_ingest_outcome_locked(guard, &inner_capsule, *inner_outcome, actions);
        }
        IngestOutcome::RecoveredSelfIdentity(anchor, payload) => {
            let inflight_opt =
                guard.in_flight_recovery.as_ref().is_some_and(|r| r.rec_scope == scope_id).then(|| guard.in_flight_recovery.take()).flatten();
            if let Some(inflight) = inflight_opt {
                if let Ok((_, _, mut fx_adopt)) = guard.kernel.adopt_recovered_identity(anchor.clone(), inflight.candidate_label) {
                    let _ = save_recovery_secret(&guard.kernel.vault_dir, &inflight.candidate_secret);
                    let (_, epoch0_secret) = ScopeId::self_recovery(&inflight.candidate_secret);
                    guard.kernel.local_recovery_secret = Some(inflight.candidate_secret);
                    let lrid = guard.kernel.local_root_id;
                    fx_adopt.merge(guard.kernel.ensure_deterministic_scope(scope_id, &epoch0_secret, &[lrid]));
                    let _ = guard.kernel.merge_recovered_friend_tickets(&anchor.friend_ticket_uris);
                    let _ = apply_non_anchor_side_effects_locked(guard, fx_adopt);
                    actions.persist_state = PersistStatus::Dirty;
                    actions.constellation_changed = true;
                    actions.local_constellation_changed = true;
                    admit_recovered_inner_capsule_locked(guard, cap.clone(), payload);
                    rebuild_all_peer_rateless_stores_locked(guard);
                    let _ = reseed_network_trust_locked(guard);
                    for tx in inflight.waiters {
                        let _ = tx.send(cap.clone());
                    }
                }
            } else if anchor.root_id == guard.kernel.local_root_id {
                actions.persist_state = PersistStatus::Dirty;
                actions.constellation_changed = true;
                actions.local_constellation_changed = true;
                let newly_added = guard.kernel.merge_recovered_friend_tickets(&anchor.friend_ticket_uris);
                let lrid = guard.kernel.local_root_id;
                for &(sid, ref sec) in &anchor.pair_secrets {
                    let fx_pair = guard.kernel.ensure_deterministic_scope(sid, sec, &[lrid]);
                    let _ = apply_non_anchor_side_effects_locked(guard, fx_pair);
                }
                if let Ok(m) = ciborium::from_reader::<SignedDeviceManifest, _>(anchor.device_manifest_cbor.as_bytes())
                    && let Ok(vm) = VerifiedDeviceManifest::verify(m)
                {
                    let (_, _, fx_m) = guard.kernel.cache_and_merge_verified_manifest(&vm);
                    let _ = apply_non_anchor_side_effects_locked(guard, fx_m);
                    guard.sessions.sync_with_verified_manifest(&vm);
                }
                actions.recovered_friend_tickets_to_dial.extend(newly_added);
                admit_recovered_inner_capsule_locked(guard, cap.clone(), payload);
                rebuild_all_peer_rateless_stores_locked(guard);
                let _ = reseed_network_trust_locked(guard);
            }
        }
        IngestOutcome::NeedAuthorManifest { from_peer_id, author_root } => {
            let already_queued = actions.apk_requests.iter().any(|(pid, f)| {
                *pid == from_peer_id
                    && matches!(f, MeshSyncFrame::WantManifest { root_id, .. } if *root_id == *author_root.as_bytes())
            });
            if !already_queued {
                actions.apk_requests.push((
                    from_peer_id,
                    MeshSyncFrame::WantManifest {
                        root_id: *author_root.as_bytes(),
                        expected_epoch: 1,
                        expected_digest: [0u8; 32],
                    },
                ));
            }
        }
        IngestOutcome::Rejected => {}
    }
}

// ---------------------------------------------------------------------------
// PrincipalHello / WantManifest Handshake & Async Mesh Sync Loop
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ManifestShareMode {
    ExcludeTargetOrMultiDevice,
    PrincipalHello { is_reply: HelloDirection, peer_manifest_epoch: EpochNum },
}

fn collect_shareable_friend_manifest_capsules(
    guard: &mut MeshState, target_root: RootId, mode: ManifestShareMode,
) -> Vec<SpacetimeCapsule> {
    let local_rid = guard.kernel.local_root_id;
    let manifests: Vec<SignedDeviceManifest> = guard
        .kernel
        .peer_device_manifests()
        .values()
        .filter(|m| {
            let m_rid = RootId::from_raw_bytes(m.root_id);
            if m_rid == local_rid || guard.kernel.is_revoked_root(m_rid) || guard.kernel.is_blocked_root(m_rid) {
                return false;
            }
            match mode {
                ManifestShareMode::ExcludeTargetOrMultiDevice => m_rid != target_root || m.epoch > 1 || m.devices.len() > 1,
                ManifestShareMode::PrincipalHello { is_reply, peer_manifest_epoch } => {
                    (!is_reply.is_reply() && m_rid != target_root)
                        || (m_rid == target_root && m.epoch > peer_manifest_epoch.get())
                }
            }
        })
        .cloned()
        .collect();
    manifests.iter().filter_map(|fm| system_control_manifest_capsule(guard, fm)).collect()
}

fn build_principal_hello_frame(
    guard: &mut MeshState, target_device: DeviceId, target_root: Option<RootId>, bridges: &[EndpointSpec],
    direction: HelloDirection,
) -> MeshSyncFrame {
    let local_rid = guard.kernel.local_root_id;
    let policy = guard.kernel.scope_policy();
    let friend_roots: Vec<[u8; 32]> = guard
        .sessions
        .active_standing_roots(local_rid, &policy.blocked_roots, &policy.revoked_roots, &policy.soft_bridge_roots)
        .into_iter()
        .map(|r| *r.as_bytes())
        .collect();
    let pair_osc_secret = target_root
        .and_then(|rid| {
            let had = guard.custody.pairwise_osc_secrets.contains_key(&rid);
            let sec = guard.custody.ensure_outbound_osc_secret_for_root(local_rid, rid);
            if !had && sec.is_some() {
                guard.needs_full_checkpoint = true;
            }
            sec
        })
        .map(|s| s.as_bytes().to_vec());
    let local_epoch = guard.kernel.local_manifest_epoch();
    let local_digest = guard.kernel.local_manifest_digest();
    let inline_manifest = if guard.sessions.should_inline_manifest(target_device, local_epoch, local_digest) {
        guard.sessions.mark_local_manifest_sent(target_device, local_epoch, local_digest);
        Some(guard.kernel.local_device_manifest().clone())
    } else {
        None
    };
    let scope_preimage_anchors = guard.kernel.collect_scope_preimage_anchors();
    if !target_root.is_some_and(|r| guard.kernel.is_blocked_root(r) || guard.kernel.is_revoked_root(r)) {
        guard.sessions.mark_local_scope_anchors_sent(target_device, RecordCount::new(scope_preimage_anchors.len()));
    }
    MeshSyncFrame::PrincipalHello {
        root_id: *local_rid.as_bytes(),
        manifest_epoch: local_epoch.get(),
        manifest_digest: *local_digest.as_bytes(),
        inline_manifest,
        active_friend_roots: friend_roots,
        scope_preimage_anchors,
        pair_osc_secret,
        active_bridges: bridges.iter().map(|b| b.as_str().to_string()).collect(),
        is_reply: direction.is_reply(),
        display_name: guard.kernel.local_display_name.as_str().to_string(),
    }
}

async fn send_principal_hello_to_peers(
    state: &Arc<AsyncMutex<MeshState>>, transport: &Arc<dyn CapsuleTransport>, connected: &[ConnectedPeerInfo],
    direction: HelloDirection,
) {
    if connected.is_empty() { return; }
    let bridges = active_bridge_endpoints(transport).await;
    let per_peer_frames: Vec<(DeviceId, MeshSyncFrame)> = {
        let mut guard = state.lock().await;
        guard.kernel.ensure_self_root_scope();
        connected.iter().map(|cp| {
            let cpid = DeviceId::from_raw_bytes(cp.peer_id);
            let rid_opt = guard.sessions.resolve_verified_root(cpid);
            let peer_bridges: Vec<EndpointSpec> = bridges
                .iter()
                .filter(|b| b.as_str() != cp.udp_addr)
                .cloned()
                .collect();
            (cpid, build_principal_hello_frame(&mut guard, cpid, rid_opt, &peer_bridges, direction))
        }).collect()
    };
    for (pid, frame) in per_peer_frames { let _ = transport.send_frame_to(*pid.as_bytes(), &frame).await; }
}

async fn flush_inbound_wal_or_arm_checkpoint(
    state: &Arc<AsyncMutex<MeshState>>,
    persist_mutex: &Arc<AsyncMutex<PersistWatermarks>>,
    next_checkpoint_flush: &mut Option<tokio::time::Instant>,
) {
    let mut wm = persist_mutex.lock().await;
    let (needs_full, batch_opt) = {
        let guard = state.lock().await;
        if guard.pending_wal_entries.is_empty() {
            (guard.needs_full_checkpoint, None)
        } else {
            let wal_end = guard.wal_base_seq.saturating_add(WalFrameCount::new(guard.pending_wal_entries.len() as u64));
            (guard.needs_full_checkpoint, Some((guard.pending_wal_entries.clone(), wal_end)))
        }
    };
    if let Some((entries, wal_end)) = batch_opt {
        match append_wal_entries_locked(&wm, &entries).await {
            Ok(false) => {
                let still_needs_full = {
                    let mut guard = state.lock().await;
                    drain_snapshotted_wal_watermark_locked(&mut guard, wal_end, None);
                    guard.needs_full_checkpoint
                };
                if still_needs_full {
                    next_checkpoint_flush.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(250));
                }
                return;
            }
            Ok(true) => {
                {
                    let mut guard = state.lock().await;
                    drain_snapshotted_wal_watermark_locked(&mut guard, wal_end, None);
                }
                if checkpoint_full_under_persist_mutex(&mut wm, state).await
                    && !state.lock().await.needs_full_checkpoint
                {
                    *next_checkpoint_flush = None;
                } else {
                    next_checkpoint_flush.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(250));
                }
                return;
            }
            Err(()) => {
                if checkpoint_full_under_persist_mutex(&mut wm, state).await
                    && !state.lock().await.needs_full_checkpoint
                {
                    *next_checkpoint_flush = None;
                } else {
                    next_checkpoint_flush.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(250));
                }
                return;
            }
        }
    }
    if needs_full {
        next_checkpoint_flush.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(250));
    }
}

async fn run_mesh_sync_loop(
    state: Arc<AsyncMutex<MeshState>>, transport: Arc<dyn CapsuleTransport>, live_mesh_handle: Option<Arc<LiveMeshEngine>>,
    events_tx: broadcast::Sender<FabricEvent>, persist_mutex: Arc<AsyncMutex<PersistWatermarks>>, sync_notify: Arc<Notify>,
    mut inbound_rx: mpsc::Receiver<InboundMeshEvent>,
) {
    let mut burst_count = 0usize;
    let mut next_checkpoint_flush: Option<tokio::time::Instant> = None;
    loop {
        let quarantine_deadline_opt = state.lock().await.sessions.next_quarantined_retry_instant().map(tokio::time::Instant::from_std);
        let quarantine_deadline = quarantine_deadline_opt.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3_600));
        let checkpoint_deadline = next_checkpoint_flush.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3_600));
        tokio::select! {
            maybe_ev = inbound_rx.recv() => {
                let Some(ev) = maybe_ev else { flush_state_and_wal_serialized(&state, &persist_mutex).await; break; };
                if handle_inbound_mesh_event(&state, &transport, live_mesh_handle.as_ref(), &events_tx, ev).await.is_dirty() {
                    state.lock().await.arm_full_checkpoint();
                }
                burst_count += 1;
                while burst_count < 64 && !state.lock().await.needs_auto_wal_flush() {
                    let Ok(next_ev) = inbound_rx.try_recv() else { break; };
                    if handle_inbound_mesh_event(&state, &transport, live_mesh_handle.as_ref(), &events_tx, next_ev).await.is_dirty() {
                        state.lock().await.arm_full_checkpoint();
                    }
                    burst_count += 1;
                }
                flush_inbound_wal_or_arm_checkpoint(&state, &persist_mutex, &mut next_checkpoint_flush).await;
                burst_count = 0;
            }
            _ = tokio::time::sleep_until(checkpoint_deadline), if next_checkpoint_flush.is_some() => {
                next_checkpoint_flush = None;
                flush_state_and_wal_serialized(&state, &persist_mutex).await;
            }
            _ = tokio::time::sleep_until(quarantine_deadline), if quarantine_deadline_opt.is_some() => {
                let (all_c, active_connected) = tokio::join!(transport.connected_peers(), transport.active_unparked_connected_peers());
                let all_pids: HashSet<DeviceId> = all_c.iter().map(|cp| DeviceId::from_raw_bytes(cp.peer_id)).collect();
                let active_pids: HashSet<DeviceId> = active_connected.iter().map(|cp| DeviceId::from_raw_bytes(cp.peer_id)).collect();
                let (due_pids, stalled) = state.lock().await.sessions.poll_due_quarantined_retries(std::time::Instant::now(), &all_pids, &active_pids);
                for stalled_did in stalled { transport.disconnect_peer(*stalled_did.as_bytes()).await; }
                if !due_pids.is_empty() {
                    let due_set: HashSet<DeviceId> = due_pids.into_iter().collect();
                    let unverified: Vec<_> = active_connected
                        .into_iter()
                        .filter(|cp| due_set.contains(&DeviceId::from_raw_bytes(cp.peer_id)))
                        .collect();
                    if !unverified.is_empty() {
                        send_principal_hello_to_peers(&state, &transport, &unverified, HelloDirection::Initial).await;
                    }
                }
            }
            _ = sync_notify.notified() => {
                let connected = transport.connected_peers().await;
                let verified: Vec<_> = {
                    let guard = state.lock().await;
                    connected
                        .into_iter()
                        .filter(|cp| guard.sessions.resolve_verified_root(DeviceId::from_raw_bytes(cp.peer_id)).is_some())
                        .collect()
                };
                if !verified.is_empty() { send_principal_hello_to_peers(&state, &transport, &verified, HelloDirection::Reply).await; }
            }
        }
    }
}

async fn handle_inbound_mesh_event(
    state: &Arc<AsyncMutex<MeshState>>, transport: &Arc<dyn CapsuleTransport>, live_mesh_handle: Option<&Arc<LiveMeshEngine>>,
    events_tx: &broadcast::Sender<FabricEvent>, ev: InboundMeshEvent,
) -> PersistStatus {
    match ev {
        InboundMeshEvent::PeerConnected { peer_id, display_name, udp_addr, soft_bridge, .. } => {
            let pid = DeviceId::from_raw_bytes(peer_id);
            let Ok(peer_ep) = EndpointSpec::try_from_str(&udp_addr) else { return PersistStatus::Clean; };
            let name_hint = DisplayNameHint::from_untrusted_opt(&display_name);
            let bridges = active_bridge_endpoints(transport).await;
            let (hello_opt, friend_manifest_caps, trust_plane, emit_presence) = {
                let mut guard = state.lock().await;
                let pid_as_root = RootId::from_raw_bytes(peer_id);
                if guard.kernel.is_revoked_root(pid_as_root) {
                    guard.sessions.mark_device_revoked(pid);
                    drop(guard);
                    transport.disconnect_peer(peer_id).await;
                    return PersistStatus::Clean;
                }
                let mode = if soft_bridge { PairModeKind::SoftBridge } else { PairModeKind::StandingContact };
                // Quarantine: never guess RootId == DeviceId, never insert into
                // verified_sessions, never build rateless store, never key OSC, never emit
                // PresenceChanged for a newly quarantined UnverifiedLink!
                let _ = guard.sessions.on_link_connected_with_name(pid, peer_ep, mode, name_hint);
                let already_verified_rid = guard.sessions.resolve_verified_root(pid);
                if let Some(rid) = already_verified_rid
                    && !soft_bridge
                    && !guard.quarantine_shareable_invites.is_quarantined()
                {
                    let was_soft = guard.kernel.is_soft_bridge_root(rid)
                        || guard.sessions.verified_session(pid).is_some_and(|s| s.mode().is_soft_bridge());
                    guard.kernel.remove_soft_bridge_root(rid);
                    guard.sessions.promote_root_to_standing(rid);
                    if was_soft {
                        rebuild_all_peer_rateless_stores_locked(&mut guard);
                    }
                }
                guard.kernel.ensure_self_root_scope();
                let hello = build_principal_hello_frame(&mut guard, pid, already_verified_rid, &bridges, HelloDirection::Initial);
                let (caps, emit_presence) = if let Some(rid) = already_verified_rid {
                    if guard.kernel.is_blocked_root(rid) {
                        let fs_key = (
                            ScopeId::pair(guard.kernel.local_root_id, rid),
                            derive_friendship_state_entity_id(guard.kernel.local_root_id, rid),
                        );
                        let fs_caps: Vec<SpacetimeCapsule> =
                            guard.kernel.get_capsule(fs_key.0, fs_key.1).cloned().into_iter().collect();
                        guard.sessions.remove_link(pid);
                        guard.rateless.remove_peer(pid);
                        return {
                            drop(guard);
                            for fcap in fs_caps {
                                send_capsule_frame(transport, pid, fcap).await;
                            }
                            transport.disconnect_peer(peer_id).await;
                            PersistStatus::Clean
                        };
                    }
                    guard.rateless.clear_peer_quiescent(pid);
                    guard.kernel.emit_trace(FabricTraceKind::PeerLinkUp {
                        peer_device: pid,
                        peer_root: rid,
                        medium: TraceMediumKind::DirectIp,
                        mode,
                    });
                    let caps = collect_shareable_friend_manifest_capsules(
                        &mut guard,
                        rid,
                        ManifestShareMode::ExcludeTargetOrMultiDevice,
                    );
                    (caps, true)
                } else {
                    (Vec::new(), false)
                };
                let tp = reseed_network_trust_locked(&guard);
                (Some(hello), caps, tp, emit_presence)
            };
            if let Some(lm) = live_mesh_handle { lm.update_peer_trust_plane(trust_plane).await; }
            if let Some(hello) = hello_opt { let _ = transport.send_frame_to(peer_id, &hello).await; }
            for fcap in friend_manifest_caps { send_capsule_frame(transport, pid, fcap).await; }
            if emit_presence {
                let _ = events_tx.send(FabricEvent::PresenceChanged);
                let _ = events_tx.send(FabricEvent::ContactsChanged);
            }
            PersistStatus::Clean
        }
        InboundMeshEvent::PeerDisconnected { peer_id } => {
            let pid = DeviceId::from_raw_bytes(peer_id);
            let should_emit = {
                let mut guard = state.lock().await;
                guard.rateless.clear_peer_quiescent(pid);
                guard.last_manual_pulse_by_peer.remove(&pid);
                guard.sessions.clear_local_manifest_cache_for(pid);
                if guard.sessions.resolve_verified_root(pid).is_some() { true } else { let _ = guard.sessions.rollback_unverified_if_unpromoted(pid); false }
            };
            if should_emit { let _ = events_tx.send(FabricEvent::PresenceChanged); }
            PersistStatus::Clean
        }
        InboundMeshEvent::FriendPresenceReconnected { peer_id, .. } => {
            let pid = DeviceId::from_raw_bytes(peer_id);
            let targets: Vec<_> = transport.connected_peers().await.into_iter().filter(|c| c.peer_id == peer_id).collect();
            send_principal_hello_to_peers(state, transport, &targets, HelloDirection::Initial).await;
            let (sf_opt, friend_manifest_caps) = {
                let mut guard = state.lock().await;
                guard.rateless.clear_peer_quiescent(pid);
                if let Some(rid) = guard.sessions.resolve_verified_root(pid) {
                    (
                        build_sync_frame_for_peer(&mut guard, pid),
                        collect_shareable_friend_manifest_capsules(&mut guard, rid, ManifestShareMode::ExcludeTargetOrMultiDevice),
                    )
                } else { (None, Vec::new()) }
            };
            for fcap in friend_manifest_caps { send_capsule_frame(transport, pid, fcap).await; }
            if let Some(sf) = sf_opt { let _ = transport.send_frame_to(peer_id, &sf).await; }
            PersistStatus::Clean
        }
        InboundMeshEvent::SyncFrame { from_peer_id, frame } => {
            handle_inbound_sync_frame(state, transport, live_mesh_handle, events_tx, DeviceId::from_raw_bytes(from_peer_id), *frame).await
        }
    }
}

async fn handle_inbound_sync_frame(
    state: &Arc<AsyncMutex<MeshState>>, transport: &Arc<dyn CapsuleTransport>, live_mesh_handle: Option<&Arc<LiveMeshEngine>>,
    events_tx: &broadcast::Sender<FabricEvent>, from_peer_id: DeviceId, frame: MeshSyncFrame,
) -> PersistStatus {
    match frame {
        MeshSyncFrame::PrincipalHello {
            root_id, manifest_epoch, manifest_digest, inline_manifest, active_friend_roots,
            scope_preimage_anchors, pair_osc_secret, active_bridges, is_reply, display_name,
        } => {
            if !active_bridges.is_empty() { transport.record_friend_bridges(*from_peer_id.as_bytes(), active_bridges).await; }
            let peer_ek_opt =
                transport.peer_static_kem_ek(from_peer_id.as_bytes()).await.and_then(|b| MlKemEncapsKey::try_from_vec(b).ok());
            let friend_tickets = export_friend_tickets_typed(transport).await;
            enum HelloAction {
                SendWantManifest(MeshSyncFrame),
                SendNewerManifest(Box<SpacetimeCapsule>),
                SendBlockedFriendship(Vec<SpacetimeCapsule>, HashMap<[u8; 32], PeerTrustEntry>),
                RevokeAndDrop,
                DisconnectAndDrop,
                Drop,
                Admitted {
                    admitted_root: RootId, reply_dir: Option<HelloDirection>, notify_other_standing_peers: bool, need_sync: bool,
                    persist_dirty: bool, forward_manifest_cap: Option<SpacetimeCapsule>, reply_manifest_caps: Vec<SpacetimeCapsule>,
                    recovery_custody: Vec<SpacetimeCapsule>, trust_plane: HashMap<[u8; 32], PeerTrustEntry>,
                },
            }
            let action = {
                let mut guard = state.lock().await;
                let claimed_root = RootId::from_raw_bytes(root_id);
                let typed_friends: Vec<RootId> = active_friend_roots.iter().copied().map(RootId::from_raw_bytes).collect();
                let typed_anchors: Vec<(ScopeId, EpochTag, PreimageAnchor24)> = scope_preimage_anchors
                    .iter()
                    .map(|&(sid, tag, p0)| {
                        (ScopeId::from_raw_bytes(sid), EpochTag::from_raw_bytes(tag), PreimageAnchor24::from_raw_bytes(p0))
                    })
                    .collect();
                let typed_osc = pair_osc_secret.as_deref().and_then(|v| OscPairSecret::try_from_slice(v).ok());
                let payload = PrincipalHelloPayload {
                    root_id: claimed_root,
                    manifest_epoch: ManifestEpoch::new(manifest_epoch),
                    manifest_digest: CapsuleDigest::from_raw_bytes(manifest_digest),
                    inline_manifest,
                    active_friend_roots: typed_friends,
                    scope_preimage_anchors: typed_anchors,
                    pair_osc_secret: typed_osc,
                    active_bridges: Vec::new(),
                    direction: if is_reply { HelloDirection::Reply } else { HelloDirection::Initial },
                    display_name: DisplayNameHint::from_untrusted_opt(&display_name),
                };
                let cached_manifest = if claimed_root == guard.kernel.local_root_id {
                    Some(guard.kernel.local_device_manifest().clone())
                } else {
                    guard.kernel.peer_device_manifest(claimed_root).cloned()
                };
                let was_already_verified = guard.sessions.resolve_verified_root(from_peer_id).is_some();
                let was_active_standing =
                    guard.sessions.verified_session(from_peer_id).is_some_and(|s| !s.mode().is_soft_bridge());
                let outcome = {
                    let MeshState { ref kernel, ref mut sessions, .. } = *guard;
                    let policy = kernel.session_policy_context();
                    sessions.admit_hello(from_peer_id, &payload, cached_manifest.as_ref(), &policy)
                };
                match outcome {
                    SessionAdmitOutcome::NeedManifest(req) => HelloAction::SendWantManifest(MeshSyncFrame::WantManifest {
                        root_id: *req.root_id.as_bytes(), expected_epoch: req.expected_epoch.get(), expected_digest: *req.expected_digest.as_bytes(),
                    }),
                    SessionAdmitOutcome::Denied(SessionDeniedReason::Blocked) => {
                        if !VerifiedSessionGateMachine::classify_blocked_hello_denial_action(was_already_verified, is_reply) {
                            HelloAction::Drop
                        } else {
                            let _ = guard.sessions.evict_on_terminal_denial(from_peer_id);
                            guard.rateless.remove_peer(from_peer_id);
                            let fs_key = (ScopeId::pair(guard.kernel.local_root_id, claimed_root), derive_friendship_state_entity_id(guard.kernel.local_root_id, claimed_root));
                            let fs_caps: Vec<SpacetimeCapsule> = guard.kernel.get_capsule(fs_key.0, fs_key.1).cloned().into_iter().collect();
                            HelloAction::SendBlockedFriendship(fs_caps, reseed_network_trust_locked(&guard))
                        }
                    }
                    SessionAdmitOutcome::Denied(SessionDeniedReason::EpochRegression) => {
                        if let Some(ref cm) = cached_manifest && cm.is_device_active(from_peer_id.as_bytes())
                            && !guard.kernel.is_blocked_root(claimed_root) && !guard.kernel.is_revoked_root(claimed_root)
                            && let Some(cap) = system_control_manifest_capsule(&mut guard, cm)
                        { HelloAction::SendNewerManifest(Box::new(cap)) }
                        else {
                            let evict = guard.sessions.evict_on_terminal_denial(from_peer_id);
                            guard.rateless.remove_peer(from_peer_id);
                            if evict { HelloAction::DisconnectAndDrop } else { HelloAction::Drop }
                        }
                    }
                    SessionAdmitOutcome::Denied(SessionDeniedReason::Revoked) => {
                        guard.sessions.mark_device_revoked(from_peer_id); guard.rateless.remove_peer(from_peer_id); HelloAction::RevokeAndDrop
                    }
                    SessionAdmitOutcome::Denied(SessionDeniedReason::NoQuarantinedLink) => HelloAction::Drop,
                    SessionAdmitOutcome::Denied(
                        SessionDeniedReason::InvalidManifestSignature | SessionDeniedReason::DeviceNotActiveInManifest
                        | SessionDeniedReason::RootIdMismatch | SessionDeniedReason::ManifestDigestMismatch,
                    ) => {
                        let evict = guard.sessions.evict_on_terminal_denial(from_peer_id);
                        guard.rateless.remove_peer(from_peer_id);
                        if evict { HelloAction::DisconnectAndDrop } else { HelloAction::Drop }
                    }
                    SessionAdmitOutcome::Admitted { session, verified_manifest } => {
                        if !was_already_verified { guard.sessions.clear_local_manifest_cache_for(from_peer_id); }
                        let rid = session.root_id();
                        let mut fx = KernelSideEffects::empty();
                        if !session.mode().is_soft_bridge() {
                            guard.kernel.remove_soft_bridge_root(rid);
                            if !was_already_verified && rid != guard.kernel.local_root_id {
                                fx.merge(guard.kernel.note_standing_custodians_changed());
                            }
                        } else if !was_already_verified {
                            guard.kernel.insert_soft_bridge_root(rid);
                        }
                        let mut hello_dirty = false;
                        if let Some(ek) = peer_ek_opt && !guard.kernel.known_root_kem_eks.contains_key(&rid) {
                            guard.kernel.insert_known_root_kem_ek(rid, ek);
                            hello_dirty = true;
                        }
                        let prev_ep = guard.kernel.peer_device_manifest(verified_manifest.root_id()).map_or(0, |e| e.epoch);
                        let (new_ep, merged_opt, manifest_fx) =
                            guard.kernel.cache_and_merge_verified_manifest(&verified_manifest);
                        if new_ep.get() > prev_ep || merged_opt.is_some() {
                            hello_dirty = true;
                        }
                        fx.merge(manifest_fx);
                        guard.sessions.sync_with_verified_manifest(&verified_manifest);
                        guard.hello_admitted_notify.notify_waiters();
                        let forward_manifest_cap = if let Some(merged) = merged_opt {
                            guard.sessions.clear_all_local_manifest_caches();
                            let lrid = guard.kernel.local_root_id;
                            store_system_control_payload_locked(&mut guard, lrid, sysctrl_manifest_entity_id(lrid), &SystemControlPayload::DeviceManifest(merged)).ok()
                        } else if verified_manifest.root_id() != guard.kernel.local_root_id {
                            let m_rid = verified_manifest.root_id();
                            let (sid, eid) = (ScopeId::system_control(m_rid), sysctrl_manifest_entity_id(m_rid));
                            let stale_cached_cap = guard.kernel.get_capsule(sid, eid).is_some_and(|existing| {
                                !matches!(decode_system_control_payload(&SealedCiphertext::from_slice(&existing.encrypted_payload)), Some(SystemControlPayload::DeviceManifest(ref em)) if em.epoch >= new_ep.get())
                            });
                            if new_ep.get() > prev_ep || stale_cached_cap { system_control_manifest_capsule(&mut guard, verified_manifest.as_inner()) } else { None }
                        } else { None };
                        let mut anchor_scopes: BTreeSet<ScopeId> = BTreeSet::new();
                        for (sid, tag, p0) in scope_preimage_anchors {
                            let typed_sid = ScopeId::from_raw_bytes(sid);
                            anchor_scopes.insert(typed_sid);
                            guard.kernel.register_remote_scope_preimage_anchor(
                                typed_sid, EpochTag::from_raw_bytes(tag), from_peer_id, super::types::PreimageAnchor24::from_raw_bytes(p0),
                            );
                        }
                        let dir = if is_reply { HelloDirection::Reply } else { HelloDirection::Initial };
                        let mut need_osc_echo = false;
                        if let Some(sec) = pair_osc_secret.and_then(|v| OscPairSecret::try_from_slice(&v).ok()) {
                            let lrid = guard.kernel.local_root_id;
                            let osc_out = guard.custody.record_verified_inbound_osc_secret(lrid, rid, &sec, dir);
                            hello_dirty |= osc_out.persist_status().is_dirty();
                            need_osc_echo = osc_out.needs_echo_reply();
                        }
                        let (pair_sid, pair_fx) = guard.kernel.ensure_pair_scope(rid);
                        anchor_scopes.insert(pair_sid);
                        anchor_scopes.insert(ScopeId::system_control(rid));
                        if rid == guard.kernel.local_root_id { anchor_scopes.insert(ScopeId::self_root(rid)); }
                        hello_dirty |= !pair_fx.wal_entries.is_empty();
                        fx.merge(pair_fx);
                        let mut replayed_actions = PostIngestActions::default();
                        for sid in anchor_scopes {
                            if let Some(pending) = guard.pending_undecrypted_capsules.remove(&sid) {
                                for (p_from, p_cap) in pending {
                                    let p_out = ingest_spacetime_capsule(&mut guard, p_from, p_cap.clone());
                                    process_post_ingest_outcome_locked(&mut guard, &p_cap, p_out, &mut replayed_actions);
                                }
                            }
                        }
                        if replayed_actions.persist_state.is_dirty() || !replayed_actions.emitted_records.is_empty() { hello_dirty = true; }
                        for rec in replayed_actions.emitted_records { let _ = events_tx.send(FabricEvent::RecordIngested { record: rec }); }
                        for eid in replayed_actions.acked_entities { let _ = events_tx.send(FabricEvent::CustodyAcked { entity_id: eid }); }
                        let typed_friends: Vec<RootId> = active_friend_roots.into_iter().map(RootId::from_raw_bytes)
                            .collect::<BTreeSet<RootId>>().into_iter().take(MAX_MESH_CONTACT_ROOTS_PER_PEER).collect();
                        let local_rid = guard.kernel.local_root_id;
                        let prev_peer_attested_local =
                            guard.peer_active_contact_roots.get(&rid).is_some_and(|r| r.contains(&local_rid));
                        let now_peer_attests_local = typed_friends.contains(&local_rid);
                        let friends_changed = guard.peer_active_contact_roots.get(&rid) != Some(&typed_friends);
                        hello_dirty |= friends_changed;
                        bounded_peer_contact_roots_insert(&mut guard.peer_active_contact_roots, rid, typed_friends);
                        if !was_already_verified || friends_changed { rebuild_all_peer_rateless_stores_locked(&mut guard); }
                        if !was_already_verified || friends_changed || dir == HelloDirection::Initial {
                            guard.rateless.clear_peer_quiescent(from_peer_id);
                            let _ = ensure_peer_rateless_store_locked(&mut guard, from_peer_id, rid);
                            guard.kernel.emit_trace(FabricTraceKind::PeerLinkUp {
                                peer_device: from_peer_id, peer_root: rid, medium: TraceMediumKind::DirectIp, mode: session.mode(),
                            });
                        }
                        let mut reply_caps = collect_shareable_friend_manifest_capsules(
                            &mut guard, rid, ManifestShareMode::PrincipalHello { is_reply: dir, peer_manifest_epoch: EpochNum::new(manifest_epoch) },
                        );
                        if !was_already_verified {
                            let bootstrap_caps: Vec<SpacetimeCapsule> = guard.kernel.capsules().values()
                                .filter(|c| c.author_root_id == *local_rid.as_bytes() && c.policy == ScopePolicy::ContactsOrSoftBridge && is_capsule_authorized_for_peer(&guard, c, rid))
                                .cloned().collect();
                            reply_caps.extend(bootstrap_caps);
                        }
                        let (recovery_custody, _) = apply_kernel_side_effects_locked(&mut guard, fx, &friend_tickets);
                        if hello_dirty || !recovery_custody.is_empty() { guard.arm_full_checkpoint(); }
                        let tp = reseed_network_trust_locked(&guard);
                        let now_active_standing = !session.mode().is_soft_bridge();
                        let reply_kind = VerifiedSessionGateMachine::decide_hello_reply_on_admit(
                            is_reply, was_active_standing, now_active_standing, prev_peer_attested_local, now_peer_attests_local, need_osc_echo,
                        );
                        let reply_dir = match reply_kind {
                            HELLO_ADMIT_REPLY_AS_INITIAL_REFRESH => Some(HelloDirection::Initial),
                            HELLO_ADMIT_REPLY_AS_REPLY => Some(HelloDirection::Reply),
                            _ => None,
                        };
                        let notify_other_standing_peers = !was_active_standing && now_active_standing && rid != local_rid;
                        HelloAction::Admitted {
                            admitted_root: rid,
                            reply_dir,
                            notify_other_standing_peers,
                            need_sync: !is_reply || !was_already_verified || friends_changed,
                            persist_dirty: hello_dirty || !recovery_custody.is_empty(),
                            forward_manifest_cap,
                            reply_manifest_caps: reply_caps,
                            recovery_custody,
                            trust_plane: tp,
                        }
                    }
                }
            };
            match action {
                HelloAction::SendWantManifest(want_frame) => { let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &want_frame).await; }
                HelloAction::SendNewerManifest(cap) => { send_capsule_frame(transport, from_peer_id, *cap).await; }
                HelloAction::SendBlockedFriendship(fs_caps, tp) => {
                    if let Some(lm) = live_mesh_handle { lm.update_peer_trust_plane(tp).await; }
                    for fcap in fs_caps { send_capsule_frame(transport, from_peer_id, fcap).await; }
                    transport.disconnect_peer(*from_peer_id.as_bytes()).await;
                }
                HelloAction::RevokeAndDrop => {
                    transport.revoke_peer(*from_peer_id.as_bytes()).await;
                    transport.remove_known_friend(*from_peer_id.as_bytes()).await;
                }
                HelloAction::DisconnectAndDrop => { transport.disconnect_peer(*from_peer_id.as_bytes()).await; }
                HelloAction::Drop => {}
                HelloAction::Admitted {
                    admitted_root, reply_dir, notify_other_standing_peers, need_sync,
                    persist_dirty, forward_manifest_cap, reply_manifest_caps, recovery_custody, trust_plane,
                } => {
                    transport.record_peer_root_id(*from_peer_id.as_bytes(), *admitted_root.as_bytes()).await;
                    if let Some(lm) = live_mesh_handle { lm.update_peer_trust_plane(trust_plane).await; }
                    if reply_dir.is_some() || notify_other_standing_peers {
                        let connected = transport.connected_peers().await;
                        if let Some(rdir) = reply_dir {
                            let self_t: Vec<_> = connected.iter().filter(|c| c.peer_id == *from_peer_id.as_bytes()).cloned().collect();
                            send_principal_hello_to_peers(state, transport, &self_t, rdir).await;
                        }
                        if notify_other_standing_peers {
                            let others: Vec<_> = {
                                let guard = state.lock().await;
                                connected.into_iter().filter(|c| {
                                    c.peer_id != *from_peer_id.as_bytes()
                                        && guard.sessions.resolve_verified_root(DeviceId::from_raw_bytes(c.peer_id)).is_some()
                                }).collect()
                            };
                            send_principal_hello_to_peers(state, transport, &others, HelloDirection::Reply).await;
                        }
                    }
                    if let Some(fcap) = forward_manifest_cap {
                        let _ = broadcast_capsule_frame(transport, fcap, Some(from_peer_id)).await;
                    }
                    for fcap in reply_manifest_caps {
                        send_capsule_frame(transport, from_peer_id, fcap).await;
                    }
                    if !recovery_custody.is_empty() {
                        push_cloaked_custody_frames(transport, state, recovery_custody).await;
                    }
                    if need_sync && let Some(sf) = build_sync_frame_for_peer(&mut *state.lock().await, from_peer_id) {
                        let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &sf).await;
                    }
                    let _ = events_tx.send(FabricEvent::PresenceChanged);
                    let _ = events_tx.send(FabricEvent::ContactsChanged);
                    if persist_dirty || state.lock().await.needs_full_checkpoint {
                        return PersistStatus::Dirty;
                    }
                }
            }
        }

        MeshSyncFrame::WantManifest { root_id, .. } => {
            let requested_root = RootId::from_raw_bytes(root_id);
            let bridges = active_bridge_endpoints(transport).await;
            let reply_opt: Option<MeshSyncFrame> = {
                let mut guard = state.lock().await;
                if requested_root == guard.kernel.local_root_id {
                    guard.sessions.clear_local_manifest_cache_for(from_peer_id);
                    let target_root = guard.sessions.resolve_verified_root(from_peer_id);
                    Some(build_principal_hello_frame(&mut guard, from_peer_id, target_root, &bridges, HelloDirection::Reply))
                } else if let Some(peer_m) = guard.kernel.peer_device_manifest(requested_root).cloned() {
                    system_control_manifest_capsule(&mut guard, &peer_m)
                        .map(|cap| MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap)))
                } else {
                    None
                }
            };
            if let Some(reply) = reply_opt {
                let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &reply).await;
            }
        }

        MeshSyncFrame::SpacetimeSyncFrame {
            hlc_physical_ms, hlc_logical, radar_tx_ms, radar_echo_peer_tx_ms, radar_echo_hold_ms, start_symbol, rateless_cells, ..
        } => {
            let frames: Vec<MeshSyncFrame> = {
                let mut guard = state.lock().await;
                guard.kernel.observe_remote_hlc(HlcInstant::new(HlcPhysicalMs::new(hlc_physical_ms), HlcLogical::new(hlc_logical)));
                if radar_echo_peer_tx_ms > 0 {
                    let now_ms = now_unix_ms().get() as i128;
                    let rtt = now_ms.saturating_sub(i128::from(radar_echo_peer_tx_ms));
                    let est = i128::from(radar_tx_ms) + (rtt.saturating_sub(i128::from(radar_echo_hold_ms))) / 2 - now_ms;
                    if est.abs() < 60_000 { guard.kernel.mesh_clock_offset = ClockSkewMs::new(est as i64); }
                }
                let Some(rid) = guard.sessions.resolve_verified_root(from_peer_id) else { return PersistStatus::Clean; };
                let from_as_root = RootId::from_raw_bytes(*from_peer_id.as_bytes());
                if guard.kernel.is_revoked_root(rid) || guard.kernel.is_revoked_root(from_as_root) {
                    Vec::new()
                } else if guard.kernel.is_blocked_root(rid) || guard.kernel.is_blocked_root(from_as_root) {
                    let fs_key = (
                        ScopeId::pair(guard.kernel.local_root_id, rid),
                        derive_friendship_state_entity_id(guard.kernel.local_root_id, rid),
                    );
                    guard.kernel.get_capsule(fs_key.0, fs_key.1).cloned()
                        .map(|cap| vec![MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap))]).unwrap_or_default()
                } else {
                    let raw_cells: Vec<_> =
                        rateless_cells.iter().map(|&(count, id_xor, check_xor)| SketchCell { count, id_xor, check_xor }).collect();
                    let peer_medium = resolve_peer_link_medium(&guard, from_peer_id);
                    let phase = SyncPhase::classify(SymbolIndex::new(start_symbol), &raw_cells);
                    match phase {
                        SyncPhase::DigestFallbackOffer { .. } | SyncPhase::DigestFallbackReply { .. } => {
                            let is_offer = matches!(phase, SyncPhase::DigestFallbackOffer { .. });
                            guard.rateless.clear_peer_quiescent(from_peer_id);
                            let local_digests = collect_sorted_authorized_digests_for_peer_locked(&guard, rid, peer_medium);
                            let missing_locally: Vec<[u8; 32]> =
                                raw_cells.iter().take(DIGEST_FALLBACK_MAX_ITEMS).map(|c| c.id_xor).filter(|d| !local_digests.contains(d)).collect();
                            let mut out = Vec::new();
                            if !missing_locally.is_empty() {
                                out.push(MeshSyncFrame::RatelessDemandFrame {
                                    sender_peer_id: *guard.kernel.local_peer_id.as_bytes(),
                                    wanted_digests: missing_locally,
                                    extend_from_symbol: None,
                                });
                            }
                            if is_offer {
                                out.extend(build_digest_fallback_sync_frames_locked(&guard, rid, peer_medium, DigestFallbackCellKind::Reply));
                            }
                            out
                        }
                        SyncPhase::ExtendedRateless { start_symbol } => {
                            let remote_len = raw_cells.len().min(MAX_RATELESS_DEMAND_CELLS);
                            if (start_symbol as usize).saturating_add(remote_len) >= MAX_RATELESS_DEMAND_CELLS {
                                guard.rateless.clear_peer_quiescent(from_peer_id);
                                build_digest_fallback_sync_frames_locked(&guard, rid, peer_medium, DigestFallbackCellKind::Offer)
                            } else if let Some(permit) = guard.rateless.mint_extended_demand_for_peer(from_peer_id, SymbolCount::new(remote_len), SymbolCount::new(start_symbol as usize)) {
                                vec![MeshSyncFrame::RatelessDemandFrame {
                                    sender_peer_id: *guard.kernel.local_peer_id.as_bytes(),
                                    wanted_digests: Vec::new(),
                                    extend_from_symbol: Some((0u32, permit.next_window_end() as u16)),
                                }]
                            } else {
                                guard.rateless.clear_peer_quiescent(from_peer_id);
                                build_digest_fallback_sync_frames_locked(&guard, rid, peer_medium, DigestFallbackCellKind::Offer)
                            }
                        }
                        SyncPhase::InitialPrefix => {
                            let remote_cells = if raw_cells.len() > MAX_RATELESS_DEMAND_CELLS { &raw_cells[..MAX_RATELESS_DEMAND_CELLS] } else { &raw_cells[..] };
                            let local_cells = ensure_peer_rateless_store_locked(&mut guard, from_peer_id, rid)
                                .encode_symbols(SymbolIndex::new(0), SymbolCount::new(remote_cells.len()));
                            let peel = peel_rateless_difference(&local_cells, remote_cells);
                            let zero_delta = peel.complete && peel.local_only.is_empty() && peel.remote_only.is_empty();
                            let permit_opt = guard.rateless.evaluate_peel_for_peer(
                                from_peer_id, PeelCompletion::from_complete(peel.complete), RecordCount::new(peel.local_only.len()), RecordCount::new(peel.remote_only.len()), SymbolCount::new(remote_cells.len()),
                            );
                            guard.kernel.emit_trace(FabricTraceKind::IbltPeelResolved {
                                peer_device: from_peer_id, peeled_cleanly: peel.complete,
                                local_only: SymbolCount::new(peel.local_only.len()),
                                remote_only: SymbolCount::new(peel.remote_only.len()),
                            });
                            if zero_delta {
                                debug_assert!(permit_opt.is_none());
                                if radar_echo_peer_tx_ms == 0 {
                                    let cells = ensure_peer_rateless_store_locked(&mut guard, from_peer_id, rid).prefix_cells().to_vec();
                                    let mut echo = build_sync_frame_with_cells(&guard.kernel, SymbolCount::ZERO, cells);
                                    if let MeshSyncFrame::SpacetimeSyncFrame { radar_echo_peer_tx_ms: ref mut echo_tx, .. } = echo {
                                        *echo_tx = radar_tx_ms.max(1);
                                    }
                                    vec![echo]
                                } else { Vec::new() }
                            } else if let Some(permit) = permit_opt {
                                let mut out = collect_sorted_authorized_capsule_frames_locked(
                                    &guard, &peel.local_only, RecordCount::new(permit.push_capsules()), rid, peer_medium,
                                );
                                let ext = (permit.demand_cells() > 0 && remote_cells.len() < MAX_RATELESS_DEMAND_CELLS)
                                    .then_some((0u32, permit.next_window_end() as u16));
                                let wanted_cap = if peel.complete { permit.wanted_remote_digests().min(DIGEST_FALLBACK_MAX_ITEMS) } else { DIGEST_FALLBACK_MAX_ITEMS };
                                let wanted: Vec<[u8; 32]> = peel.remote_only.into_iter().take(wanted_cap).collect();
                                if !wanted.is_empty() || ext.is_some() {
                                    out.push(MeshSyncFrame::RatelessDemandFrame {
                                        sender_peer_id: *guard.kernel.local_peer_id.as_bytes(),
                                        wanted_digests: wanted,
                                        extend_from_symbol: ext,
                                    });
                                }
                                out
                            } else {
                                let mut out = Vec::new();
                                if !peel.remote_only.is_empty() {
                                    out.push(MeshSyncFrame::RatelessDemandFrame {
                                        sender_peer_id: *guard.kernel.local_peer_id.as_bytes(),
                                        wanted_digests: peel.remote_only.into_iter().take(DIGEST_FALLBACK_MAX_ITEMS).collect(),
                                        extend_from_symbol: None,
                                    });
                                }
                                out.extend(build_digest_fallback_sync_frames_locked(&guard, rid, peer_medium, DigestFallbackCellKind::Offer));
                                out
                            }
                        }
                    }
                }
            };
            for f in frames { let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &f).await; }
        }

        MeshSyncFrame::RatelessDemandFrame { wanted_digests, extend_from_symbol, .. } => {
            let frames: Vec<MeshSyncFrame> = {
                let mut guard = state.lock().await;
                let Some(rid) = guard.sessions.resolve_verified_root(from_peer_id) else { return PersistStatus::Clean; };
                let peer_medium = resolve_peer_link_medium(&guard, from_peer_id);
                let mut out = collect_sorted_authorized_capsule_frames_locked(
                    &guard, &wanted_digests, RecordCount::new(DIGEST_FALLBACK_MAX_ITEMS), rid, peer_medium,
                );
                if let Some((start_idx, count)) = extend_from_symbol.filter(|&(s, c)| c > 0 || s > 0) {
                    let (start_sym, total_symbols, wire_bytes) =
                        VerifiedRatelessSyncMachine::bound_cumulative_demand_window(start_idx as usize, usize::from(count));
                    let cells = ensure_peer_rateless_store_locked(&mut guard, from_peer_id, rid)
                        .encode_symbols(SymbolIndex::new(start_sym as u32), SymbolCount::new(total_symbols));
                    if !guard.rateless.is_quiescent(from_peer_id) {
                        guard.kernel.emit_trace(FabricTraceKind::IbltSyncEmitted {
                            peer_device: from_peer_id, cell_count: SymbolCount::new(cells.len()),
                            wire_bytes: ByteCount::new(wire_bytes as u64),
                        });
                    }
                    out.push(build_sync_frame_with_cells(&guard.kernel, SymbolCount::new(start_sym), cells));
                }
                out
            };
            for f in frames { let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &f).await; }
        }

        MeshSyncFrame::SpacetimeCapsuleFrame(cap_box) => {
            let cap = *cap_box;
            let connected = transport.connected_peers().await;
            let mut actions = PostIngestActions::default();
            let (fwd_targets, trust_plane_opt, anchor_dirty) = {
                let mut guard = state.lock().await;
                if !guard.sessions.has_entry(from_peer_id)
                    && !cap.header.is_cloaked_custody()
                    && cap.policy != ScopePolicy::SystemControl
                    && guard.in_flight_recovery.is_none()
                    && !is_pair_friendship_state_capsule(
                        guard.kernel.local_root_id,
                        RootId::from_raw_bytes(cap.author_root_id),
                        &cap,
                    )
                {
                    return PersistStatus::Clean;
                }
                let outcome = ingest_spacetime_capsule(&mut guard, from_peer_id, cap.clone());
                process_post_ingest_outcome_locked(&mut guard, &cap, outcome, &mut actions);
                let (mut commit_idx, mut manifest_idx) = (0usize, 0usize);
                while commit_idx < actions.admitted_commit_scopes.len() || manifest_idx < actions.admitted_manifest_scopes.len() {
                    let sid = if commit_idx < actions.admitted_commit_scopes.len() {
                        let s = actions.admitted_commit_scopes[commit_idx]; commit_idx += 1; s
                    } else {
                        let s = actions.admitted_manifest_scopes[manifest_idx]; manifest_idx += 1; s
                    };
                    if let Some(pending) = guard.pending_undecrypted_capsules.remove(&sid) {
                        for (p_from, p_cap) in pending {
                            let p_out = ingest_spacetime_capsule(&mut guard, p_from, p_cap.clone());
                            process_post_ingest_outcome_locked(&mut guard, &p_cap, p_out, &mut actions);
                        }
                    }
                }
                let anchor_dirty = guard.kernel.is_anchor_dirty();
                let tp_opt = (actions.constellation_changed || !actions.emitted_records.is_empty()
                    || !actions.acked_entities.is_empty() || guard.needs_full_checkpoint)
                    .then(|| build_peer_trust_plane_locked(&guard));
                let fwds: Vec<(DeviceId, SpacetimeCapsule)> = actions.capsule_forwards.drain(..)
                    .flat_map(|fwd_cap| {
                        collect_authorized_connected_peers(&guard, &fwd_cap, &connected)
                            .into_iter().filter(move |pid| *pid != from_peer_id).map(move |pid| (pid, fwd_cap.clone()))
                    }).collect();
                (fwds, tp_opt, anchor_dirty)
            };
            if anchor_dirty {
                let friend_tickets = export_friend_tickets_typed(transport).await;
                let extra_recovery = {
                    let mut guard = state.lock().await;
                    if guard.kernel.is_anchor_dirty() { flush_recovery_anchor_if_dirty_locked(&mut guard, &friend_tickets) } else { Vec::new() }
                };
                if !extra_recovery.is_empty() {
                    actions.persist_state = PersistStatus::Dirty;
                    actions.custody_broadcasts.extend(extra_recovery);
                }
            }
            if let (Some(lm), Some(tp)) = (live_mesh_handle, trust_plane_opt) { lm.update_peer_trust_plane(tp).await; }
            for (pid, fwd_cap) in fwd_targets { send_capsule_frame(transport, pid, fwd_cap).await; }
            push_cloaked_custody_frames(transport, state, actions.custody_broadcasts).await;
            push_cloaked_custody_frames_except(transport, state, actions.custody_forwards, Some(from_peer_id)).await;
            for (pid, req) in actions.apk_requests { let _ = transport.send_frame_to(*pid.as_bytes(), &req).await; }
            if !actions.admitted_commit_scopes.is_empty() {
                send_principal_hello_to_peers(state, transport, &connected, HelloDirection::Reply).await;
                if let Some(sf) = build_sync_frame_for_peer(&mut *state.lock().await, from_peer_id) {
                    let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &sf).await;
                }
            }
            if !actions.recovered_friend_tickets_to_dial.is_empty() {
                dial_unconnected_ticket_uris_background(
                    transport, DeviceId::from_raw_bytes(transport.local_peer_id()), &connected,
                    actions.recovered_friend_tickets_to_dial,
                );
            }
            for rec in actions.emitted_records { let _ = events_tx.send(FabricEvent::RecordIngested { record: rec }); }
            for eid in actions.acked_entities { let _ = events_tx.send(FabricEvent::CustodyAcked { entity_id: eid }); }
            if actions.contacts_changed {
                let _ = events_tx.send(FabricEvent::PresenceChanged);
                let _ = events_tx.send(FabricEvent::ContactsChanged);
            }
            if actions.local_constellation_changed { state.lock().await.sync_notify.notify_one(); }
            if actions.constellation_changed { let _ = events_tx.send(FabricEvent::ConstellationChanged); }
            return actions.persist_state;
        }

        MeshSyncFrame::SelfScopePeelFrame { recovery_scope_id, requester_ticket_uri, .. } => {
            let rec_scope = ScopeId::from_raw_bytes(recovery_scope_id);
            let is_local_owner = state.lock().await.kernel.local_recovery_secret.as_ref().is_some_and(|s| ScopeId::self_recovery(s).0 == rec_scope);
            let owner_friend_tickets = if is_local_owner { export_friend_tickets_typed(transport).await } else { Vec::new() };
            let matches: Vec<SpacetimeCapsule> = {
                let mut guard = state.lock().await;
                let mut out: Vec<SpacetimeCapsule> = Vec::new();
                if is_local_owner {
                    let lrid = guard.kernel.local_root_id;
                    let extra_pair_roots: Vec<RootId> = guard
                        .sessions
                        .verified_sessions()
                        .filter(|(_, s)| s.root_id() != lrid)
                        .map(|(_, s)| s.root_id())
                        .collect();
                    if let Some((_, _, inner_cap, _)) = guard.kernel.build_local_recovery_inner_capsule(owner_friend_tickets, &extra_pair_roots) {
                        out.push(inner_cap);
                    }
                    let local_manifest = guard.kernel.local_device_manifest().clone();
                    if let Some(mcap) = system_control_manifest_capsule(&mut guard, &local_manifest) { out.push(mcap); }
                } else {
                    for (&(sid, _), c) in guard.kernel.capsules() { if sid == rec_scope { out.push(c.clone()); } }
                    for c in guard.custody.custodian_capsules.values() {
                        if c.header.scope_id == *rec_scope.as_bytes() || (c.header.is_cloaked_custody() && !c.header.is_tombstone()) {
                            out.push(c.clone());
                        }
                    }
                }
                out
            };
            if !matches.is_empty() {
                let already_connected = from_peer_id != DeviceId::from_raw_bytes([0u8; 32])
                    && transport.connected_peers().await.iter().any(|c| c.peer_id == *from_peer_id.as_bytes());
                let dest = if already_connected {
                    from_peer_id
                } else if let Ok(t) = LivePairTicket::decode_uri(&requester_ticket_uri) {
                    let _ = transport.connect_with_ticket(&t).await;
                    DeviceId::from_raw_bytes(t.peer_id_array())
                } else { from_peer_id };
                for cap in matches { send_capsule_frame(transport, dest, cap).await; }
            }
        }

        MeshSyncFrame::ApkChunkRequestFrame { version_code, apk_bao_root, chunk_group_index } => {
            let resp = state.lock().await.kernel.apk_updater.seeded_apks.get(&(version_code, apk_bao_root))
                .and_then(|bytes| extract_apk_bao_slice(bytes, chunk_group_index).ok())
                .map(|bao_slice| MeshSyncFrame::ApkChunkResponseFrame { version_code, apk_bao_root, chunk_group_index, bao_slice });
            if let Some(f) = resp { let _ = transport.send_frame_to(*from_peer_id.as_bytes(), &f).await; }
        }

        MeshSyncFrame::ApkChunkResponseFrame { version_code, apk_bao_root, chunk_group_index, bao_slice } => {
            let (next_req, ready_json, trust_plane_opt) = {
                let mut guard = state.lock().await;
                let slice_bytes = ByteCount::new(bao_slice.len() as u64);
                let input = ApkChunkSliceInput {
                    version_code: ApkVersionCode::new(version_code), bao_root: BaoRoot::from_raw_bytes(apk_bao_root),
                    chunk_group_index, bao_slice: &bao_slice,
                };
                match guard.kernel.apply_apk_chunk_slice(input) {
                    ApkChunkApplyOutcome::StagedReady(val) => {
                        record_verified_work_for_peer_locked(&guard, from_peer_id, slice_bytes);
                        (Vec::new(), Some(val), Some(build_peer_trust_plane_locked(&guard)))
                    }
                    ApkChunkApplyOutcome::VerifiedNeedsMore(ver) => {
                        record_verified_work_for_peer_locked(&guard, from_peer_id, slice_bytes);
                        (maybe_prepare_apk_chunk_requests(&mut guard, ver), None, Some(build_peer_trust_plane_locked(&guard)))
                    }
                    ApkChunkApplyOutcome::NeedsMore(ver) => (maybe_prepare_apk_chunk_requests(&mut guard, ver), None, None),
                }
            };
            if let (Some(lm), Some(tp)) = (live_mesh_handle, trust_plane_opt) { lm.update_peer_trust_plane(tp).await; }
            for (pid, req) in next_req { let _ = transport.send_frame_to(*pid.as_bytes(), &req).await; }
            if let Some(val) = ready_json { let _ = events_tx.send(FabricEvent::ApkUpdateReady(val)); }
        }

        MeshSyncFrame::BgpRouteAnnounceFrame { .. } | MeshSyncFrame::DhtFindNode { .. } | MeshSyncFrame::DhtNodesReply { .. }
        | MeshSyncFrame::DhtStoreAuthor { .. } | MeshSyncFrame::DhtGetAuthor { .. } | MeshSyncFrame::DhtAuthorReply { .. }
        | MeshSyncFrame::Unknown { .. } => {}
    }
    PersistStatus::Clean
}

/// Create a pre-update rollback snapshot of the mesh node's vault directory.
pub async fn create_mesh_pre_update_snapshot(
    backend: &MeshSpacetimeBackend, from_ver: ApkVersionCode, to_ver: ApkVersionCode,
) -> Result<VaultDirPath, UiError> {
    backend.persist_only().await;
    let dir = backend.state.lock().await.kernel.vault_dir.clone();
    let snap = create_pre_update_snapshot(dir.as_path(), from_ver.get(), to_ver.get())?;
    Ok(VaultDirPath::new(snap))
}

/// Atomically commits a RAM-verified [`OpenedPortableAccountBackup`] into `dir`,
/// provisions/ensures the local device limb in `SignedDeviceManifest`, and boots
/// [`MeshSpacetimeBackend`].
pub async fn commit_opened_portable_backup_to_dir(
    dir: &VaultDirPath, opened: OpenedPortableAccountBackup, posture: HardwarePostureTier,
    relay_override: Option<Vec<EndpointSpec>>,
) -> Result<Arc<MeshSpacetimeBackend>, UiError> {
    let bind_addr = EndpointSpec::try_from_str("127.0.0.1:0")?;
    commit_opened_portable_backup_to_dir_with_bind(dir, &bind_addr, opened, posture, relay_override).await
}

/// Returns `true` if the portable backup's embedded `PersistedFabricVault` explicitly
/// configured or cleared Home Relay endpoints.
#[must_use]
pub(crate) fn opened_portable_backup_has_explicit_relays(opened: &OpenedPortableAccountBackup) -> bool {
    if opened.persisted_vault_cbor.is_empty() {
        return false;
    }
    ciborium::from_reader::<PersistedFabricVault, _>(opened.persisted_vault_cbor.as_bytes())
        .is_ok_and(|v| !v.relay_addrs.is_empty() || v.relay_addrs_explicitly_cleared)
}

/// Variant of [`commit_opened_portable_backup_to_dir`] with an explicit UDP `bind_addr`.
pub async fn commit_opened_portable_backup_to_dir_with_bind(
    dir: &VaultDirPath, bind_addr: &EndpointSpec, opened: OpenedPortableAccountBackup,
    posture: HardwarePostureTier, relay_override: Option<Vec<EndpointSpec>>,
) -> Result<Arc<MeshSpacetimeBackend>, UiError> {
    let handle = stage_opened_portable_backup_to_dir(
        dir, &opened, LOCAL_FABRIC_STATE_FILE, MYC6_MAGIC, LOCAL_FABRIC_STATE_AAD, LOCAL_FABRIC_WAL_FILE,
    )?;
    let init_relays = relay_override.map(|r| {
        let policy = if r.is_empty() { RelayClearPolicy::ClearAll } else { RelayClearPolicy::PreserveOrReplace };
        (r, policy)
    });
    let backend = MeshSpacetimeBackend::new_in_dir_with_posture_and_relays(
        dir, bind_addr, &handle, AttestationPosture::from_tier(posture), init_relays,
    ).await?;
    let ticket_uris = backend.state.lock().await.kernel.last_recovered_friend_tickets().to_vec();
    dial_unconnected_ticket_uris_background(&backend.transport, backend.local_peer_id(), &[], ticket_uris);
    backend.persist_only().await;
    Ok(backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::kernel::{
        LocalDeviceInclusion, generate_suite03_kem_from_sig_sk, sysctrl_commit_entity_id,
    };
    use super::super::types::{CustodyAckTracking, RecoverySecret, TempDirPrefix, UnixSecs, WorkKib};
    use crate::verified_kernels::{
        compute_cumulative_rateless_demand_window, decide_osc_secret_adoption_and_mode,
    };
    use mycelium_caps::ScopeEpochReason;

    async fn spawn_mesh_node(handle_raw: &str) -> (Arc<MeshSpacetimeBackend>, VaultDirPath) {
        let prefix = TempDirPrefix::try_from_str("mesh-wb").unwrap();
        let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle = FabricHandle::normalize(handle_raw).unwrap();
        let backend = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind, &handle)
            .await
            .unwrap();
        (backend, dir)
    }

    fn seed_peer_identity_in_guard(
        guard: &mut MeshState,
        peer: &MeshState,
        mode: PairModeKind,
    ) {
        let pid = peer.kernel.local_peer_id;
        let rid = peer.kernel.local_root_id;
        guard.kernel.insert_known_root_vk(rid, peer.kernel.local_suite03_vk.clone());
        if let Some((ek, _)) = peer.kernel.local_kem_pair.as_ref() {
            guard.kernel.insert_known_root_kem_ek(rid, ek.clone());
        }
        let vm = VerifiedDeviceManifest::verify(peer.kernel.local_device_manifest().clone()).unwrap();
        let _ = guard.kernel.cache_and_merge_verified_manifest(&vm);
        let _ = guard.sessions.on_link_connected(
            pid,
            EndpointSpec::try_from_str("127.0.0.1:41000").unwrap(),
            mode,
        );
        let payload = PrincipalHelloPayload {
            root_id: rid,
            manifest_epoch: ManifestEpoch::new(vm.as_inner().epoch),
            manifest_digest: vm.manifest_digest(),
            inline_manifest: Some(vm.as_inner().clone()),
            active_friend_roots: Vec::new(),
            scope_preimage_anchors: Vec::new(),
            pair_osc_secret: None,
            active_bridges: Vec::new(),
            direction: HelloDirection::Initial,
            display_name: None,
        };
        let policy = guard.kernel.session_policy_context();
        let outcome = guard
            .sessions
            .admit_hello(pid, &payload, Some(vm.as_inner()), &policy);
        assert!(matches!(outcome, SessionAdmitOutcome::Admitted { .. }));
        if mode.is_soft_bridge() {
            guard.kernel.insert_soft_bridge_root(rid);
        }
        let _ = guard.kernel.ensure_pair_scope(rid);
        rebuild_all_peer_rateless_stores_locked(guard);
    }

    fn make_inner_test_capsule(
        guard: &mut MeshState,
        scope: ScopeId,
        eid: EntityId,
        policy: ScopePolicy,
        payload: &[u8],
    ) -> SpacetimeCapsule {
        let req = PutRecordRequest {
            scope_id: scope,
            entity_id: eid,
            parent_fold: ParentFold::default(),
            policy,
            edit_kind: RecordEditKind::Genesis,
            payload: OpaqueRecordPayload::from_slice(payload),
            extra_direct_peers: Vec::new(),
            custody_targets: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        };
        let (cap, _) = guard.kernel.seal_local_record_capsule(&req).unwrap();
        cap
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn osc_symmetric_kem_fmd_filter_dyadic_padding_and_nullifier_verification() {
        let (alice, _dir_a) = spawn_mesh_node("osc-alice.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("osc-bob.myc").await;
        let (stranger, _dir_c) = spawn_mesh_node("osc-stranger.myc").await;

        let bob_rid = bob.local_root_id().await;
        let bob_ek = bob.local_kem_keypair().await.unwrap().0;
        let alice_rid = alice.local_root_id().await;

        {
            let bg = bob.state.lock().await;
            let mut ag = alice.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
        }

        let scope = ScopeId::pair(alice_rid, bob_rid);
        let eid = EntityId::from_raw_bytes([0x1A; 32]);

        let mut ag = alice.state.lock().await;
        let inner_small = make_inner_test_capsule(
            &mut ag,
            scope,
            eid,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"hi",
        );
        let inner_medium = make_inner_test_capsule(
            &mut ag,
            scope,
            EntityId::from_raw_bytes([0x1B; 32]),
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"hello world padding test 1234",
        );

        let cloaked_small = seal_cloaked_custody_for_targets_locked(
            &mut ag,
            &[bob_rid],
            &[],
            &inner_small,
            CustodyAckTracking::Tracked,
        );
        let cloaked_medium = seal_cloaked_custody_for_targets_locked(
            &mut ag,
            &[bob_rid],
            &[],
            &inner_medium,
            CustodyAckTracking::Untracked,
        );
        assert_eq!(cloaked_small.len(), 1);
        assert_eq!(cloaked_medium.len(), 1);
        assert_eq!(cloaked_small[0].encrypted_payload[0], 0x02);
        assert_eq!(
            cloaked_small[0].encrypted_payload.len(),
            cloaked_medium[0].encrypted_payload.len()
        );

        let fmd_bob = blake3::derive_key("mycelium-fmd", bob_rid.as_bytes());
        assert_eq!(cloaked_small[0].header.scope_id[0], fmd_bob[0]);
        assert_eq!(cloaked_small[0].header.scope_id[1] & 0xF0, fmd_bob[1] & 0xF0);

        {
            let mut sg = stranger.state.lock().await;
            let outcome =
                ingest_spacetime_capsule(&mut sg, alice.local_peer_id(), cloaked_small[0].clone());
            assert!(matches!(outcome, IngestOutcome::CustodianStored));
        }

        let mut tampered_fmd = cloaked_small[0].clone();
        tampered_fmd.header.scope_id[0] ^= 0xFF;
        {
            let bg = bob.state.lock().await;
            assert!(bg
                .custody
                .try_unwrap_bundle(
                    bg.kernel.local_recovery_secret.as_ref(),
                    bg.kernel.local_root_id,
                    bg.kernel.local_kem_pair.as_ref(),
                    &tampered_fmd,
                )
                .is_none());
        }

        let nullifier_cap = {
            let mut bg = bob.state.lock().await;
            let outcome =
                ingest_spacetime_capsule(&mut bg, alice.local_peer_id(), cloaked_small[0].clone());
            match outcome {
                IngestOutcome::CloakedUnwrapped {
                    nullifier,
                    inner_outcome,
                    ..
                } => {
                    assert!(matches!(*inner_outcome, IngestOutcome::AcceptedRecord(_)));
                    assert!(bg.custody.confirmed_osc_roots.contains(&alice_rid));
                    assert!(bg.custody.pairwise_osc_secrets.contains_key(&alice_rid));
                    *nullifier
                }
                other => panic!(
                    "expected CloakedUnwrapped, got {:?}",
                    std::mem::discriminant(&other)
                ),
            }
        };

        let mut bad_nullifier = nullifier_cap.clone();
        bad_nullifier.author_root_id[0] ^= 0x01;
        let (bad_changed, bad_ack) = apply_custody_nullifier_locked(&mut ag, bad_nullifier);
        assert!(!bad_changed);
        assert!(bad_ack.is_none());

        let (changed, acked_eid) = apply_custody_nullifier_locked(&mut ag, nullifier_cap.clone());
        assert!(changed);
        assert_eq!(acked_eid, Some(eid));
        assert!(ag.custody.acked_custody_entities.contains(&eid));
        assert!(ag.custody.custody_srtt_deliv_s.get() >= 1);

        let (changed2, acked2) = apply_custody_nullifier_locked(&mut ag, nullifier_cap);
        assert!(!changed2);
        assert!(acked2.is_none());

        ag.custody.confirmed_osc_roots.insert(bob_rid);
        let inner_next = make_inner_test_capsule(
            &mut ag,
            scope,
            EntityId::from_raw_bytes([0x1C; 32]),
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"fast 0x01 symmetric",
        );
        let cloaked_sym = seal_cloaked_custody_for_targets_locked(
            &mut ag,
            &[bob_rid],
            &[],
            &inner_next,
            CustodyAckTracking::Untracked,
        );
        assert_eq!(cloaked_sym.len(), 1);
        assert_eq!(cloaked_sym[0].encrypted_payload[0], 0x01);
        assert_ne!(bob_ek.as_bytes(), &[0u8; 32]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bidirectional_osc_adoption_policy_and_principal_hello_handshake_upgrade() {
        let (alice, _dir_a) = spawn_mesh_node("hello-a.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("hello-b.myc").await;

        assert_eq!(
            decide_osc_secret_adoption_and_mode(false, false, false, false),
            (2, false)
        );
        assert_eq!(
            decide_osc_secret_adoption_and_mode(true, true, false, false),
            (1, false)
        );
        assert_eq!(
            decide_osc_secret_adoption_and_mode(false, true, false, true),
            (2, false)
        );
        assert_eq!(
            decide_osc_secret_adoption_and_mode(false, false, true, false),
            (2, true)
        );

        let alice_pid = alice.local_peer_id();
        let alice_rid = alice.local_root_id().await;
        let bob_pid = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;

        let hello_from_bob = {
            let ag = alice.state.lock().await;
            let mut bg = bob.state.lock().await;
            seed_peer_identity_in_guard(&mut bg, &ag, PairModeKind::StandingContact);
            build_principal_hello_frame(
                &mut bg,
                alice_pid,
                Some(alice_rid),
                &[],
                HelloDirection::Reply,
            )
        };
        {
            let mut ag = alice.state.lock().await;
            let bg = bob.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
            ag.rateless.mark_quiescent(bob_pid);
        }

        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            hello_from_bob,
        )
        .await;

        let ag = alice.state.lock().await;
        assert!(ag.custody.confirmed_osc_roots.contains(&bob_rid));
        assert!(ag.custody.pairwise_osc_secrets.contains_key(&bob_rid));
        assert!(!ag.custody.osc_receive_keys.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unverified_link_quarantine_want_manifest_and_presence_admission() {
        let (alice, _dir_a) = spawn_mesh_node("q-alice.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("q-bob.myc").await;
        let bob_pid = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;

        // 1. PeerConnected quarantines Bob in UnverifiedLink — NEVER appears in presence_snapshot
        //    or verified_sessions, and NEVER guesses RootId == DeviceId!
        let _ = handle_inbound_mesh_event(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            InboundMeshEvent::PeerConnected {
                peer_id: *bob_pid.as_bytes(),
                handle: bob.local_handle().await.as_str().to_string(),
                display_name: String::new(),
                sig_vk: bob.state.lock().await.kernel.local_device_sig_vk.as_bytes().to_vec(),
                udp_addr: "127.0.0.1:43001".into(),
                initiated_locally: false,
                soft_bridge: false,
            },
        )
        .await;

        assert!(alice.state.lock().await.sessions.is_quarantined(bob_pid));
        assert!(alice.state.lock().await.sessions.resolve_verified_root(bob_pid).is_none());
        assert!(alice.presence_snapshot().await.is_empty());
        assert!(!alice.has_peer_root_in_live_peers(bob_pid, RootId::from_raw_bytes(*bob_pid.as_bytes())).await);

        // 2. PrincipalHello with inline_manifest: None on cold cache triggers WantManifest and
        //    keeps Bob quarantined until a verified manifest arrives!
        let (bob_epoch, bob_digest, bob_manifest) = {
            let bg = bob.state.lock().await;
            (
                bg.kernel.local_manifest_epoch().get(),
                *bg.kernel.local_manifest_digest().as_bytes(),
                bg.kernel.local_device_manifest().clone(),
            )
        };
        let cache_miss_hello = MeshSyncFrame::PrincipalHello {
            root_id: *bob_rid.as_bytes(),
            manifest_epoch: bob_epoch,
            manifest_digest: bob_digest,
            inline_manifest: None,
            active_friend_roots: Vec::new(),
            scope_preimage_anchors: Vec::new(),
            pair_osc_secret: None,
            active_bridges: Vec::new(),
            is_reply: false,
            display_name: String::new(),
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            cache_miss_hello,
        )
        .await;
        assert!(alice.state.lock().await.sessions.is_quarantined(bob_pid));
        assert!(alice.presence_snapshot().await.is_empty());

        // 3. PrincipalHello with valid inline_manifest admits Bob ONCE via Verus kernel!
        let valid_hello = MeshSyncFrame::PrincipalHello {
            root_id: *bob_rid.as_bytes(),
            manifest_epoch: bob_epoch,
            manifest_digest: bob_digest,
            inline_manifest: Some(bob_manifest),
            active_friend_roots: Vec::new(),
            scope_preimage_anchors: Vec::new(),
            pair_osc_secret: None,
            active_bridges: Vec::new(),
            is_reply: true,
            display_name: String::new(),
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            valid_hello,
        )
        .await;
        assert!(!alice.state.lock().await.sessions.is_quarantined(bob_pid));
        assert!(alice.has_peer_root_in_live_peers(bob_pid, bob_rid).await);
        let presence = alice.presence_snapshot().await;
        assert!(presence.contains_key(&bob_rid));
        assert_eq!(presence[&bob_rid].primary_device_id, bob_pid);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quiescent_peers_silence_and_invalidation_on_write_control_custody_and_hello() {
        let (alice, _dir_a) = spawn_mesh_node("quiesce-a.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("quiesce-b.myc").await;
        let alice_pid = alice.local_peer_id();
        let bob_pid = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;
        let alice_rid = alice.local_root_id().await;

        {
            let bg = bob.state.lock().await;
            let mut ag = alice.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
        }

        let matching_cells: Vec<(i32, [u8; 32], u64)> = {
            let mut ag = alice.state.lock().await;
            ensure_peer_rateless_store_locked(&mut ag, bob_pid, bob_rid)
                .prefix_cells()
                .iter()
                .map(|c| (c.count, c.id_xor, c.check_xor))
                .collect()
        };
        let sync_frame = MeshSyncFrame::SpacetimeSyncFrame {
            sender_peer_id: *bob_pid.as_bytes(),
            profile_revision: 1,
            backup_revision: 0,
            hlc_physical_ms: now_unix_ms().get(),
            hlc_logical: 0,
            radar_tx_ms: 0,
            radar_echo_peer_tx_ms: 0,
            radar_echo_hold_ms: 0,
            start_symbol: 0,
            rateless_cells: matching_cells,
        };

        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            sync_frame,
        )
        .await;

        {
            let mut ag = alice.state.lock().await;
            assert!(ag.rateless.is_quiescent(bob_pid));
            assert!(build_sync_frame_for_peer(&mut ag, bob_pid).is_none());
        }

        let scope = ScopeId::pair(alice_rid, bob_rid);
        alice
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: EntityId::from_raw_bytes([0x41; 32]),
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"wake-quiescent"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        {
            let mut ag = alice.state.lock().await;
            assert!(!ag.rateless.is_quiescent(bob_pid));
            assert!(build_sync_frame_for_peer(&mut ag, bob_pid).is_some());
            ag.rateless.mark_quiescent(bob_pid);
        }

        let ex_scope = ScopeId::from_raw_bytes([0x92; 32]);
        let ch = alice
            .ensure_explicit_ratchet_scope(ex_scope, vec![bob_rid], Vec::new())
            .await
            .unwrap();
        assert!(ch.is_changed());
        {
            let mut ag = alice.state.lock().await;
            assert!(!ag.rateless.is_quiescent(bob_pid));
            ag.rateless.mark_quiescent(bob_pid);
        }

        {
            let mut ag = alice.state.lock().await;
            let cloaked = SpacetimeCapsule::new_cloaked_custody(
                [0x55; 32],
                [0x66; 32],
                [0u8; 16],
                1_700_000_000_000,
                4,
                vec![0x01, 0x02, 0x03],
                [0u8; 56],
            );
            assert!(admit_cloaked_custody_capsule_locked(&mut ag, cloaked.clone()));
            assert!(!ag.rateless.is_quiescent(bob_pid));
            ag.rateless.mark_quiescent(bob_pid);
            assert!(!admit_cloaked_custody_capsule_locked(&mut ag, cloaked));
            assert!(ag.rateless.is_quiescent(bob_pid), "zero-delta duplicate custody admit must preserve quiescence");
        }

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(64)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));
        let hello_changed = {
            let mut bg = bob.state.lock().await;
            let mut f = build_principal_hello_frame(
                &mut bg,
                alice_pid,
                Some(alice_rid),
                &[],
                HelloDirection::Reply,
            );
            if let MeshSyncFrame::PrincipalHello {
                ref mut active_friend_roots,
                ..
            } = f
            {
                active_friend_roots.push([0xEE; 32]);
            }
            f
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            hello_changed,
        )
        .await;
        assert!(!alice.state.lock().await.rateless.is_quiescent(bob_pid));
        assert!(
            sink.snapshot()
                .iter()
                .any(|e| matches!(e.kind, FabricTraceKind::PeerLinkUp { .. }))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cumulative_rateless_iblt_demand_extension_and_authorized_digest_filtering() {
        let (alice, _dir_a) = spawn_mesh_node("iblt-a.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("iblt-b.myc").await;
        let (stranger, _dir_c) = spawn_mesh_node("iblt-c.myc").await;
        let alice_rid = alice.local_root_id().await;
        let bob_pid = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;
        let stranger_pid = stranger.local_peer_id();
        let stranger_rid = stranger.local_root_id().await;

        {
            let bg = bob.state.lock().await;
            let sg = stranger.state.lock().await;
            let mut ag = alice.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
            seed_peer_identity_in_guard(&mut ag, &sg, PairModeKind::SoftBridge);
        }

        let self_eid = EntityId::from_raw_bytes([0x01; 32]);
        let pair_eid = EntityId::from_raw_bytes([0x02; 32]);
        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        alice
            .put_record(PutRecordRequest {
                scope_id: ScopeId::self_root(alice_rid),
                entity_id: self_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::SelfOnly,
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"secret-self"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        alice
            .put_record(PutRecordRequest {
                scope_id: pair_scope,
                entity_id: pair_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"for-bob"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();

        let (self_digest, pair_digest) = {
            let ag = alice.state.lock().await;
            let sc = ag
                .kernel
                .get_capsule(ScopeId::self_root(alice_rid), self_eid)
                .unwrap();
            let pc = ag.kernel.get_capsule(pair_scope, pair_eid).unwrap();
            (
                CapsuleDigest::from_raw_bytes(sc.state_digest()),
                CapsuleDigest::from_raw_bytes(pc.state_digest()),
            )
        };

        {
            let ag = alice.state.lock().await;
            assert!(
                find_authorized_capsule_by_digest_locked(&ag, pair_digest, bob_rid, LinkMediumTag::WAN_OVERLAY).is_some()
            );
            assert!(
                find_authorized_capsule_by_digest_locked(&ag, self_digest, bob_rid, LinkMediumTag::WAN_OVERLAY).is_none()
            );
            assert!(
                find_authorized_capsule_by_digest_locked(&ag, pair_digest, stranger_rid, LinkMediumTag::WAN_OVERLAY).is_none()
            );
            assert!(
                find_authorized_capsule_by_digest_locked(&ag, self_digest, stranger_rid, LinkMediumTag::WAN_OVERLAY).is_none()
            );
        }

        let (s0, n0, w0) = compute_cumulative_rateless_demand_window(16, 512, 16, 44);
        assert_eq!(s0, 0);
        assert!((32..=512).contains(&n0));
        assert_eq!(w0, (n0 * 44) as u128);

        let (s1, n1, _) = compute_cumulative_rateless_demand_window(500, 512, 64, 44);
        assert_eq!(s1, 0);
        assert_eq!(n1, 512);

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(64)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));
        let demand = MeshSyncFrame::RatelessDemandFrame {
            sender_peer_id: *bob_pid.as_bytes(),
            wanted_digests: vec![*self_digest.as_bytes(), *pair_digest.as_bytes()],
            extend_from_symbol: Some((0, 32)),
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            demand,
        )
        .await;
        assert!(
            sink.snapshot()
                .iter()
                .any(|e| matches!(e.kind, FabricTraceKind::IbltSyncEmitted { .. }))
        );

        let ext_sync = MeshSyncFrame::SpacetimeSyncFrame {
            sender_peer_id: *stranger_pid.as_bytes(),
            profile_revision: 1,
            backup_revision: 0,
            hlc_physical_ms: now_unix_ms().get(),
            hlc_logical: 0,
            radar_tx_ms: 0,
            radar_echo_peer_tx_ms: 0,
            radar_echo_hold_ms: 0,
            start_symbol: 8,
            rateless_cells: vec![(0, [0u8; 32], 0); 16],
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            stranger_pid,
            ext_sync,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pending_undecrypted_capsules_buffer_and_replay_upon_scope_epoch_commit() {
        let (alice, _dir_a) = spawn_mesh_node("replay-a.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("replay-b.myc").await;
        let alice_pid = alice.local_peer_id();
        let alice_rid = alice.local_root_id().await;
        let bob_pid = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;

        {
            let mut ag = alice.state.lock().await;
            let mut bg = bob.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
            seed_peer_identity_in_guard(&mut bg, &ag, PairModeKind::StandingContact);
        }

        let explicit_scope = ScopeId::from_raw_bytes([0xD4; 32]);
        let eid = EntityId::from_raw_bytes([0xE5; 32]);

        let (commit_cap, data_cap) = {
            let mut ag = alice.state.lock().await;
            let commit = ag
                .kernel
                .rotate_explicit_pq_scope(
                    explicit_scope,
                    ScopeEpochReason::Genesis,
                    &[alice_rid, bob_rid],
                    &[],
                )
                .unwrap();
            let ccap = store_system_control_payload_locked(
                &mut ag,
                alice_rid,
                sysctrl_commit_entity_id(
                    ScopeId::from_raw_bytes(commit.scope_id),
                    EpochTag::from_raw_bytes(commit.epoch_tag),
                ),
                &SystemControlPayload::ScopeEpochCommit(commit),
            )
            .unwrap();
            let dcap = make_inner_test_capsule(
                &mut ag,
                explicit_scope,
                eid,
                ScopePolicy::ExplicitRatchetMembers,
                b"secret-before-commit",
            );
            (ccap, dcap)
        };

        let mut bob_events = bob.subscribe_fabric_events();
        let _ = handle_inbound_sync_frame(
            &bob.state,
            &bob.transport,
            bob.live_mesh_handle.as_ref(),
            &bob.events_tx,
            alice_pid,
            MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(data_cap)),
        )
        .await;

        {
            let bg = bob.state.lock().await;
            assert_eq!(
                bg.pending_undecrypted_capsules
                    .get(&explicit_scope)
                    .map_or(0, Vec::len),
                1
            );
            assert!(bg.kernel.get_capsule(explicit_scope, eid).is_none());
        }

        let status = handle_inbound_sync_frame(
            &bob.state,
            &bob.transport,
            bob.live_mesh_handle.as_ref(),
            &bob.events_tx,
            alice_pid,
            MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(commit_cap)),
        )
        .await;
        assert!(status.is_dirty());

        {
            let bg = bob.state.lock().await;
            assert!(!bg.pending_undecrypted_capsules.contains_key(&explicit_scope));
            assert!(bg.kernel.get_capsule(explicit_scope, eid).is_some());
            assert_eq!(
                bg.kernel
                    .raw_plaintexts()
                    .get(&(explicit_scope, eid))
                    .unwrap()
                    .as_bytes(),
                b"secret-before-commit"
            );
        }
        let rec = bob.get_record(explicit_scope, eid).await.unwrap();
        assert_eq!(rec.payload.as_bytes(), b"secret-before-commit");
        assert!(matches!(
            bob_events.try_recv(),
            Ok(FabricEvent::RecordIngested { record }) if record.entity_id == eid
        ));
        let _ = bob_pid;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn littles_law_custody_pruning_evicts_expired_slots_while_retaining_fresh_and_nullified()
    {
        let (node, _dir) = spawn_mesh_node("prune.myc").await;
        let peer_pid = DeviceId::from_raw_bytes([0xCC; 32]);
        let mut guard = node.state.lock().await;
        let now_s = guard.kernel.spacetime_now_s();

        let expired_key = (
            DropTag::from_raw_bytes([0x11; 32]),
            EntityId::from_raw_bytes([0x21; 32]),
        );
        let fresh_key = (
            DropTag::from_raw_bytes([0x12; 32]),
            EntityId::from_raw_bytes([0x22; 32]),
        );
        let nullified_key = (
            DropTag::from_raw_bytes([0x13; 32]),
            EntityId::from_raw_bytes([0x23; 32]),
        );

        let mk_custody = |k: (DropTag, EntityId)| {
            SpacetimeCapsule::new_cloaked_custody(
                *k.0.as_bytes(),
                *k.1.as_bytes(),
                [0u8; 16],
                1_700_000_000_000,
                4,
                vec![0x01; 64],
                [0u8; 56],
            )
        };

        let c_expired = mk_custody(expired_key);
        let c_fresh = mk_custody(fresh_key);
        let preimage = [0x99u8; 32];
        let derived_eid = *blake3::hash(&preimage).as_bytes();
        let mut c_null = SpacetimeCapsule::new_cloaked_custody(
            *nullified_key.0.as_bytes(),
            derived_eid,
            [0u8; 16],
            1_700_000_000_000,
            4,
            vec![0x01; 64],
            [0u8; 56],
        );
        let real_null_key = (nullified_key.0, EntityId::from_raw_bytes(derived_eid));
        assert!(c_null.apply_custody_nullifier(preimage, 1_700_000_001_000));

        assert!(admit_cloaked_custody_capsule_locked(&mut guard, c_expired.clone()));
        assert!(admit_cloaked_custody_capsule_locked(&mut guard, c_fresh));
        assert!(admit_cloaked_custody_capsule_locked(&mut guard, c_null));

        let _ = ensure_peer_rateless_store_locked(
            &mut guard,
            peer_pid,
            RootId::from_raw_bytes(*peer_pid.as_bytes()),
        );
        let exp_digest = CapsuleDigest::from_raw_bytes(c_expired.state_digest());

        guard.custody.custody_srtt_deliv_s = RetentionSecs::new(10);
        guard.custody.custody_rttvar_deliv_s = RetentionSecs::new(5);
        let very_old = UnixSecs::new(now_s.get().saturating_sub(30 * 86_400));
        guard
            .custody
            .custody_meta
            .get_mut(&expired_key)
            .unwrap()
            .admitted_unix_s = very_old;
        guard
            .custody
            .custody_meta
            .entry(real_null_key)
            .or_default()
            .admitted_unix_s = very_old;

        let pruned = guard.custody.prune_littles_law(now_s);
        for d in pruned {
            guard.rateless.remove_digest_from_all(d);
        }

        assert!(!guard.custody.custodian_capsules.contains_key(&expired_key));
        assert!(!guard.custody.custody_meta.contains_key(&expired_key));
        assert!(!guard.custody.custodian_digest_index.contains_key(&exp_digest));
        assert!(guard.custody.custodian_capsules.contains_key(&fresh_key));
        assert!(guard.custody.custodian_capsules.contains_key(&real_null_key));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn self_recovery_custodian_refresh_coalescing_redemption_and_waiter_handoff() {
        let (alice, _dir_a) = spawn_mesh_node("rec-a.myc").await;
        let (custodian, _dir_b) = spawn_mesh_node("rec-b.myc").await;
        let (new_device, _dir_c) = spawn_mesh_node("rec-new.myc").await;

        let (code, _slot, _rev) = alice
            .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
            .await
            .unwrap();
        let friend_uri = custodian.mint_pair_ticket().await.unwrap().1;
        let (cloaked_caps, anchor_scope) = {
            let mut ag = alice.state.lock().await;
            let cg = custodian.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &cg, PairModeKind::StandingContact);
            // Flush the dirty anchor caused by `ensure_pair_scope`, then verify a second
            // flush while clean is a zero-work no-op!
            let _ = flush_recovery_anchor_if_dirty_locked(&mut ag, std::slice::from_ref(&friend_uri));
            assert!(
                flush_recovery_anchor_if_dirty_locked(&mut ag, std::slice::from_ref(&friend_uri))
                    .is_empty()
            );
            // Marking dirty via KernelSideEffects flushes once and clears dirty_gen!
            let fx = ag.kernel.mark_anchor_dirty_explicit();
            let (caps, _) = apply_kernel_side_effects_locked(&mut ag, fx, &[friend_uri]);
            assert!(!ag.kernel.is_anchor_dirty());
            let sec = ag.kernel.local_recovery_secret.clone().unwrap();
            (caps, ScopeId::self_recovery(&sec).0)
        };
        assert_eq!(cloaked_caps.len(), 2);
        assert!(cloaked_caps[0].has_valid_custody_nullifier());
        let cloaked = cloaked_caps[1].clone();

        {
            let mut cg = custodian.state.lock().await;
            let out = ingest_spacetime_capsule(&mut cg, alice.local_peer_id(), cloaked.clone());
            assert!(matches!(out, IngestOutcome::CustodianStored));
            assert!(cg.custody.custodian_capsules.contains_key(&(
                DropTag::from_raw_bytes(cloaked.header.scope_id),
                EntityId::from_raw_bytes(cloaked.header.entity_id),
            )));
        }

        let secret = code.decode_secret().unwrap();
        {
            let mut ng = new_device.state.lock().await;
            assert!(admit_cloaked_custody_capsule_locked(&mut ng, cloaked));
            let (recovered_anchor, null_caps) = try_recover_from_existing_custody_locked(
                &mut ng,
                &secret,
                Some(DeviceLabel::try_from_str("RecoveredPhone").unwrap()),
            )
            .expect("new device must unwrap self-recovery anchor via OSC 0x03 recovery key");
            assert_eq!(recovered_anchor.root_id, alice.local_root_id().await);
            assert_eq!(ng.kernel.local_root_id, alice.local_root_id().await);
            assert_eq!(ng.kernel.local_recovery_secret.as_ref(), Some(&secret));
            assert_eq!(null_caps.len(), 1);
            assert!(null_caps[0].has_valid_custody_nullifier());
        }

        let (tx, rx) = oneshot::channel();
        let inner_rec = {
            let mut ag = alice.state.lock().await;
            ag.kernel
                .build_local_recovery_inner_capsule(Vec::new(), &[])
                .unwrap()
                .2
        };
        let (waiter_node, _dir_w) = spawn_mesh_node("rec-wait.myc").await;
        {
            let mut wg = waiter_node.state.lock().await;
            assert!(wg.kernel.local_recovery_secret.is_none());
            wg.in_flight_recovery = Some(InFlightRecovery {
                rec_scope: anchor_scope,
                candidate_secret: secret.clone(),
                candidate_label: Some(DeviceLabel::try_from_str("WaiterPhone").unwrap()),
                waiters: vec![tx],
            });
            let out =
                ingest_spacetime_capsule(&mut wg, custodian.local_peer_id(), inner_rec.clone());
            let mut actions = PostIngestActions::default();
            process_post_ingest_outcome_locked(&mut wg, &inner_rec, out, &mut actions);
            assert!(actions.constellation_changed);
            assert_eq!(wg.kernel.local_recovery_secret.as_ref(), Some(&secret));
            assert!(wg.in_flight_recovery.is_none());
        }
        assert!(rx.await.is_ok());
        let _ = RecoverySecret::generate();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_capsule_join_lattice_system_control_and_restart_persistence() {
        let (dir_node, dir) = spawn_mesh_node("persist-lattice.myc").await;
        let root_id = dir_node.local_root_id().await;
        let scope = ScopeId::self_root(root_id);
        let eid = EntityId::from_raw_bytes([0xA8; 32]);

        let rec = dir_node
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::SelfOnly,
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"persisted-v1"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        assert_eq!(rec.payload.as_bytes(), b"persisted-v1");

        let tomb = dir_node
            .delete_record(
                scope,
                eid,
                ParentFold::default(),
                ScopePolicy::SelfOnly,
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(tomb.is_tombstone);
        assert!(
            dir_node
                .put_record(PutRecordRequest {
                    scope_id: scope,
                    entity_id: eid,
                    parent_fold: ParentFold::default(),
                    policy: ScopePolicy::SelfOnly,
                    edit_kind: RecordEditKind::Edit,
                    payload: OpaqueRecordPayload::from_slice(b"resurrect"),
                    extra_direct_peers: Vec::new(),
                    custody_targets: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .is_err()
        );

        {
            let mut guard = dir_node.state.lock().await;
            let bad_ctrl = SpacetimeCapsule::new_live(
                *ScopeId::system_control(root_id).as_bytes(),
                [0xBB; 32],
                [0u8; 16],
                now_unix_ms().get(),
                1,
                false,
                *root_id.as_bytes(),
                *dir_node.local_peer_id().as_bytes(),
                [0u8; 32],
                b"corrupt-myz9".to_vec(),
                [0u8; 56],
            )
            .with_policy(ScopePolicy::SystemControl);
            assert!(matches!(
                ingest_system_control_capsule_locked(&mut guard, bad_ctrl),
                IngestOutcome::Rejected
            ));

            let tomb_ctrl = SpacetimeCapsule::new_tombstone(
                *ScopeId::system_control(root_id).as_bytes(),
                [0xBC; 32],
                [0u8; 16],
                now_unix_ms().get(),
                1,
                *root_id.as_bytes(),
                *dir_node.local_peer_id().as_bytes(),
                [0u8; 56],
            )
            .with_policy(ScopePolicy::SystemControl);
            assert!(matches!(
                ingest_system_control_capsule_locked(&mut guard, tomb_ctrl),
                IngestOutcome::Rejected
            ));
        }

        let live_eid = EntityId::from_raw_bytes([0xA9; 32]);
        dir_node
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: live_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::SelfOnly,
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"live-after-restart"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        let blocked = RootId::from_raw_bytes([0xF1; 32]);
        dir_node
            .update_contact_policy(ContactPolicyState {
                blocked_roots: BTreeSet::from([blocked]),
                ..Default::default()
            })
            .await;
        dir_node.flush_pending_persistence().await;
        drop(dir_node);

        let bind2 = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle2 = FabricHandle::normalize("persist-lattice.myc").unwrap();
        let restarted = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind2, &handle2)
            .await
            .unwrap();
        assert_eq!(restarted.local_root_id().await, root_id);
        let loaded_live = restarted.get_record(scope, live_eid).await.unwrap();
        assert_eq!(loaded_live.payload.as_bytes(), b"live-after-restart");
        assert!(restarted.get_record(scope, eid).await.unwrap().is_tombstone);
        assert!(restarted.state.lock().await.kernel.is_blocked_root(blocked));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_peer_authorization_matrix_soft_bridge_foaf_and_blocked_isolation() {
        let (alice, _da) = spawn_mesh_node("auth-a.myc").await;
        let (bob, _db) = spawn_mesh_node("auth-b.myc").await;
        let (charlie, _dc) = spawn_mesh_node("auth-c.myc").await;
        let (bridge, _dd) = spawn_mesh_node("auth-d.myc").await;
        let (stranger, _de) = spawn_mesh_node("auth-e.myc").await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let charlie_rid = charlie.local_root_id().await;
        let bridge_rid = bridge.local_root_id().await;
        let stranger_rid = stranger.local_root_id().await;

        let mut ag = alice.state.lock().await;
        {
            let bg = bob.state.lock().await;
            let cg = charlie.state.lock().await;
            let dg = bridge.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
            seed_peer_identity_in_guard(&mut ag, &dg, PairModeKind::SoftBridge);
            let _ = ag.kernel.update_contact_policy(ContactPolicyState {
                close_contact_roots: BTreeSet::from([bob_rid]),
                soft_bridge_roots: BTreeSet::from([bridge_rid]),
                ..Default::default()
            });
            ag.peer_active_contact_roots.insert(bob_rid, vec![charlie_rid]);
            let _ = cg;
        }

        let mk_cap = |scope: ScopeId, eid: u8, policy: ScopePolicy| {
            SpacetimeCapsule::new_live(
                *scope.as_bytes(),
                [eid; 32],
                [0u8; 16],
                now_unix_ms().get(),
                1,
                false,
                *alice_rid.as_bytes(),
                *ag.kernel.local_peer_id.as_bytes(),
                [0u8; 32],
                vec![1, 2],
                [0u8; 56],
            )
            .with_policy(policy)
        };

        let c_close = mk_cap(
            ScopeId::from_raw_bytes([0x11; 32]),
            1,
            ScopePolicy::CloseContacts,
        );
        assert!(is_capsule_authorized_for_peer(&ag, &c_close, bob_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_close, bridge_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_close, charlie_rid));

        let c_1hop = mk_cap(
            ScopeId::from_raw_bytes([0x12; 32]),
            2,
            ScopePolicy::AuthorContacts1Hop,
        );
        assert!(is_capsule_authorized_for_peer(&ag, &c_1hop, bob_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_1hop, bridge_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_1hop, charlie_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_1hop, stranger_rid));

        let c_pair = mk_cap(
            ScopeId::pair(alice_rid, charlie_rid),
            3,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *charlie_rid.as_bytes()),
        );
        assert!(is_capsule_authorized_for_peer(&ag, &c_pair, charlie_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_pair, bridge_rid));

        let _ = ag.kernel.add_blocked_root(bob_rid);
        assert!(!is_capsule_authorized_for_peer(&ag, &c_close, bob_rid));
        assert!(!is_capsule_authorized_for_peer(&ag, &c_1hop, bob_rid));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inbound_mesh_event_peer_connected_reconnected_apk_and_revoke_device() {
        let (alice, _da) = spawn_mesh_node("ev-a.myc").await;
        let (bob, _db) = spawn_mesh_node("ev-b.myc").await;
        let bob_pid = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;

        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(64)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));

        // Connect + verify Bob via PrincipalHello so Bob enters verified_sessions cleanly.
        {
            let bg = bob.state.lock().await;
            let mut ag = alice.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
        }
        let status = handle_inbound_mesh_event(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            InboundMeshEvent::PeerConnected {
                peer_id: *bob_pid.as_bytes(),
                handle: bob.local_handle().await.as_str().to_string(),
                display_name: String::new(),
                sig_vk: bob.state.lock().await.kernel.local_device_sig_vk.as_bytes().to_vec(),
                udp_addr: "127.0.0.1:43001".into(),
                initiated_locally: false,
                soft_bridge: false,
            },
        )
        .await;
        assert!(!status.is_dirty());
        assert!(alice.has_peer_root_in_live_peers(bob_pid, bob_rid).await);
        assert!(
            sink.snapshot()
                .iter()
                .any(|e| matches!(e.kind, FabricTraceKind::PeerLinkUp { .. }))
        );

        let _ = handle_inbound_mesh_event(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            InboundMeshEvent::FriendPresenceReconnected {
                peer_id: *bob_pid.as_bytes(),
                probe_addr: "127.0.0.1:43001".parse().unwrap(),
            },
        )
        .await;

        // Provision a second constellation device via provision_device, establish explicit scope, and revoke it!
        let (second_dev, second_vk, second_sk) =
            super::super::types::generate_device_transport_keys().unwrap();
        let (second_ek, _) = generate_suite03_kem_from_sig_sk(&second_sk).unwrap();
        let _ = alice
            .provision_device(ProvisionDeviceRequest {
                device_id: second_dev,
                device_sig_vk: second_vk,
                static_kem_ek: second_ek,
                label: DeviceLabel::try_from_str("Spare").unwrap(),
                cap_rights: CapabilityRights::primary_device(),
                posture_tier: AttestationPosture::hardware_tee(),
            })
            .await
            .unwrap();
        let alice_rid = alice.local_root_id().await;
        let ex_scope = ScopeId::from_raw_bytes([0xF3; 32]);
        let _ = alice
            .ensure_explicit_ratchet_scope(ex_scope, vec![bob_rid], Vec::new())
            .await
            .unwrap();
        let new_ep = alice
            .revoke_device(second_dev, vec![(ex_scope, vec![bob_rid])])
            .await
            .unwrap();
        assert!(new_ep.get() >= 3);
        assert_eq!(alice.is_device_revoked(second_dev).await, RevocationStatus::Revoked);

        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            MeshSyncFrame::ApkChunkRequestFrame {
                version_code: 999,
                apk_bao_root: [0x22; 32],
                chunk_group_index: 0,
            },
        )
        .await;
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            MeshSyncFrame::SelfScopePeelFrame {
                recovery_scope_id: [0xAA; 32],
                requester_peer_id: *bob_pid.as_bytes(),
                requester_ticket_uri: bob.mint_pair_ticket().await.unwrap().1.as_str().to_string(),
            },
        )
        .await;

        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let purgable_eid = EntityId::from_raw_bytes([0xD1; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: pair_scope,
                entity_id: purgable_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"ephemeral"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        alice
            .purge_local_records(vec![(pair_scope, purgable_eid)], Vec::new())
            .await;
        assert!(alice.get_record(pair_scope, purgable_eid).await.is_none());
        let diff = alice.evaluate_algebraic_diff_for_peer(bob_pid).await.unwrap();
        assert!(diff.0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_soft_bridge_disconnect_purge_and_app_state_vault_lock_cycle() {
        let (alice, _da) = spawn_mesh_node("bridge-a.myc").await;
        let (bridge, _db) = spawn_mesh_node("bridge-b.myc").await;
        let bridge_pid = bridge.local_peer_id();
        let bridge_rid = bridge.local_root_id().await;

        {
            let bg = bridge.state.lock().await;
            let mut ag = alice.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::SoftBridge);
        }
        let presence = alice.presence_snapshot().await;
        assert_eq!(presence.len(), 1);
        assert_eq!(presence[&bridge_rid].mode, PairModeKind::SoftBridge);

        let ns = StateNamespace::try_from_str("mesh.scroll").unwrap();
        alice
            .save_app_state(&ns, &AppStatePlaintext::from_slice(b"pos=42"))
            .await
            .unwrap();
        assert_eq!(
            alice.load_app_state(&ns).await.unwrap().unwrap().as_bytes(),
            b"pos=42"
        );
        alice.vault_lock().await.unwrap();

        alice
            .disconnect_or_purge_peer(bridge_pid, PurgeDisposition::BlockRoot)
            .await;
        assert!(alice.presence_snapshot().await.is_empty());
        assert!(alice.state.lock().await.kernel.is_blocked_root(bridge_rid));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bilateral_quiescence_echo_converges_both_sides_in_one_rtt_with_zero_trace_violations()
    {
        let (alice, _da) = spawn_mesh_node("biquiesce-a.myc").await;
        let (bob, _db) = spawn_mesh_node("biquiesce-b.myc").await;
        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(128)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));
        bob.attach_trace_sink(Some(Arc::clone(&sink)));

        let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
        alice
            .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();
        let alice_pid = alice.local_peer_id();
        let bob_pid = bob.local_peer_id();

        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            let aq = alice.state.lock().await.rateless.is_quiescent(bob_pid);
            let bq = bob.state.lock().await.rateless.is_quiescent(alice_pid);
            if aq && bq {
                break;
            }
            let _ = alice.trigger_reconciliation_pulse().await;
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(
            alice.state.lock().await.rateless.is_quiescent(bob_pid),
            "Alice must reach bilateral quiescence even when only Alice pulses"
        );
        assert!(
            bob.state.lock().await.rateless.is_quiescent(alice_pid),
            "Bob must reach bilateral quiescence and echo once"
        );
        assert_eq!(
            alice.trigger_reconciliation_pulse().await.unwrap(),
            PeerCount::ZERO
        );
        assert_eq!(
            bob.trigger_reconciliation_pulse().await.unwrap(),
            PeerCount::ZERO
        );
        let report = crate::fabric::trace::replay_and_audit_trace(&sink.snapshot()).unwrap();
        assert!(
            report.is_clean(),
            "TraceReplayer violations: {:?}",
            report.violations
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn blind_infra_box_rejected_for_local_and_remote_authoring_and_tombstoning() {
        let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let relay_dir =
            VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("blind-box").unwrap()).unwrap();
        let relay = MeshSpacetimeBackend::new_relay_in_dir(
            &relay_dir,
            &ep,
            &FabricHandle::normalize("@homebox.myc").unwrap(),
        )
        .await
        .unwrap();
        let relay_rid = relay.local_root_id().await;
        let relay_scope = ScopeId::self_root(relay_rid);
        let relay_eid = EntityId::from_raw_bytes([0x77; 32]);

        let put_err = relay
            .put_record(PutRecordRequest {
                scope_id: relay_scope,
                entity_id: relay_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"forbidden-by-blind-box"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap_err();
        assert!(
            put_err.to_string().contains("CAP_AUTHOR_CONTENT"),
            "unexpected err: {put_err}"
        );

        let del_err = relay
            .delete_record(
                relay_scope,
                relay_eid,
                ParentFold::zero(),
                ScopePolicy::SelfOnly,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(
            del_err.to_string().contains("CAP_AUTHOR_CONTENT"),
            "unexpected err: {del_err}"
        );

        let (alice, _da) = spawn_mesh_node("p1-alice.myc").await;
        let (bob, _db) = spawn_mesh_node("p1-bob.myc").await;
        let (box_did, box_vk, box_sk) =
            super::super::types::generate_device_transport_keys().unwrap();
        let box_kem_seed = derive_static_kem_seed_from_sig_sk(box_sk.as_bytes());
        let (box_ek_raw, _) = mycelium_crypto::CryptoSubstrate::kem_keygen(
            &mycelium_crypto::Suite03MlKem1024MlDsa87,
            &box_kem_seed,
        )
        .unwrap();
        let box_ek = MlKemEncapsKey::try_from_vec(box_ek_raw).unwrap();

        let new_ep = alice
            .provision_device(ProvisionDeviceRequest {
                device_id: box_did,
                device_sig_vk: box_vk,
                static_kem_ek: box_ek,
                label: DeviceLabel::try_from_str("Alice Home Relay").unwrap(),
                cap_rights: CapabilityRights::blind_infra_box(),
                posture_tier: AttestationPosture::hardware_tee(),
            })
            .await
            .unwrap();
        assert!(new_ep.get() >= 2);

        let alice_rid = alice.local_root_id().await;
        let alice_manifest = alice
            .state
            .lock()
            .await
            .kernel
            .local_device_manifest()
            .clone();
        assert!(alice_manifest.verify());
        assert!(!alice_manifest.is_device_authorized_for_read_decrypt(
            box_did.as_bytes(),
            mycelium_caps::HardwarePostureTier::UnattestedSoftware,
        ));
        assert!(!alice_manifest.is_device_authorized_for_author_content(box_did.as_bytes()));

        {
            let mut bg = bob.state.lock().await;
            let vm = VerifiedDeviceManifest::verify(alice_manifest).unwrap();
            let _ = bg.kernel.cache_and_merge_verified_manifest(&vm);
            let eks = bg.kernel.collect_member_kem_eks(
                alice_rid,
                LocalDeviceInclusion::ExcludeSelf,
                AttestationPosture::unattested_software(),
            );
            let box_as_root = RootId::from_raw_bytes(box_did.into_bytes());
            assert!(!eks.iter().any(|(id, _)| *id == box_as_root));
            assert!(
                eks.iter()
                    .any(|(id, _)| *id == RootId::from_raw_bytes(alice.local_peer_id().into_bytes()))
            );

            let bob_rid = bg.kernel.local_root_id;
            let pair_scope = ScopeId::pair(alice_rid, bob_rid);
            let forged_eid = EntityId::from_raw_bytes([0x88; 32]);
            let forged_live = SpacetimeCapsule {
                header: mycelium_data::SpacetimeCapsuleHeader {
                    scope_id: pair_scope.into_bytes(),
                    entity_id: forged_eid.into_bytes(),
                    parent_fold: [0u8; 16],
                    hlc_ms: now_unix_ms().get(),
                    hlc_logical: 1,
                    flags: 0,
                },
                author_root_id: alice_rid.into_bytes(),
                sender_device_id: box_did.into_bytes(),
                policy: ScopePolicy::Pair(alice_rid.into_bytes(), bob_rid.into_bytes()),
                auth_envelope_56: [0u8; 56],
                encrypted_payload: b"forged-from-blind-box".to_vec(),
                bao_payload_root: [0u8; 32],
            };
            assert!(matches!(
                ingest_spacetime_capsule(&mut bg, box_did, forged_live),
                IngestOutcome::Rejected
            ));

            let forged_tomb = SpacetimeCapsule {
                header: mycelium_data::SpacetimeCapsuleHeader {
                    scope_id: pair_scope.into_bytes(),
                    entity_id: forged_eid.into_bytes(),
                    parent_fold: [0u8; 16],
                    hlc_ms: now_unix_ms().get() + 10,
                    hlc_logical: 2,
                    flags: mycelium_data::CAPSULE_FLAG_TOMBSTONE,
                },
                author_root_id: alice_rid.into_bytes(),
                sender_device_id: box_did.into_bytes(),
                policy: ScopePolicy::Pair(alice_rid.into_bytes(), bob_rid.into_bytes()),
                auth_envelope_56: [0u8; 56],
                encrypted_payload: Vec::new(),
                bao_payload_root: [0u8; 32],
            };
            assert!(matches!(
                ingest_spacetime_capsule(&mut bg, box_did, forged_tomb),
                IngestOutcome::Rejected
            ));
        }
        relay_dir.remove_dir_best_effort();
    }

    fn make_mesh_equivocation_damp_cert(seed: &[u8; 64]) -> (PrincipalId, DampCert) {
        use mycelium_crypto::{
            ChainAction, PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId, substrate_for_suite,
        };
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub.sig_keygen(seed).unwrap();
        let accused = PeerId::from_device_vk(&vk);
        let mut l1 = SigchainLink {
            seq: 5,
            prev_hash: [0x61; 32],
            timestamp: 1_760_000_100,
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            action: ChainAction::RejuvenateDevice {
                device_id: PeerId([0xAA; 32]),
            },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        l1.root_sig = sub
            .sig_sign(&sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
            .unwrap();
        let mut l2 = SigchainLink {
            seq: 5,
            prev_hash: [0x61; 32],
            timestamp: 1_760_000_101,
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            action: ChainAction::RevokeDevice {
                device_id: PeerId([0xAA; 32]),
                reason: "mesh-equivocation".into(),
            },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        l2.root_sig = sub
            .sig_sign(&sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
            .unwrap();
        let cert = DampCert::SigchainEquivocation {
            accused_peer_id: accused,
            signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            signer_vk: vk,
            link_a: l1,
            link_b: l2,
        };
        (PrincipalId::from_peer_id(accused), cert)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_trust_reseed_work_damp_cert_and_explicit_infra_cap_helpers() {
        let dir = VaultDirPath::create_temp_dir(
            &TempDirPrefix::try_from_str("p2-mesh-wb").unwrap(),
        )
        .unwrap();
        let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle = FabricHandle::normalize("@p2-alice.myc").unwrap();
        let alice = MeshSpacetimeBackend::new_in_dir_with_posture(
            &dir,
            &bind,
            &handle,
            AttestationPosture::dedicated_hsm(),
        )
        .await
        .unwrap();

        assert_eq!(work_kib_from_bytes(ByteCount::ZERO), WorkKib::new(1));
        assert_eq!(work_kib_from_bytes(ByteCount::new(1)), WorkKib::new(1));
        assert_eq!(work_kib_from_bytes(ByteCount::new(1024)), WorkKib::new(1));
        assert_eq!(work_kib_from_bytes(ByteCount::new(1025)), WorkKib::new(2));

        let (box_did, box_vk, box_sk) =
            super::super::types::generate_device_transport_keys().unwrap();
        let (box_ek, _) = generate_suite03_kem_from_sig_sk(&box_sk).unwrap();
        alice
            .provision_device(ProvisionDeviceRequest {
                device_id: box_did,
                device_sig_vk: box_vk,
                static_kem_ek: box_ek,
                label: DeviceLabel::try_from_str("Blind Home Box").unwrap(),
                cap_rights: CapabilityRights::blind_infra_box(),
                posture_tier: AttestationPosture::dedicated_hsm(),
            })
            .await
            .unwrap();

        let (laptop_did, laptop_vk, laptop_sk) =
            super::super::types::generate_device_transport_keys().unwrap();
        let (laptop_ek, _) = generate_suite03_kem_from_sig_sk(&laptop_sk).unwrap();
        alice
            .provision_device(ProvisionDeviceRequest {
                device_id: laptop_did,
                device_sig_vk: laptop_vk,
                static_kem_ek: laptop_ek,
                label: DeviceLabel::try_from_str("Software Laptop").unwrap(),
                cap_rights: CapabilityRights::restricted_device(),
                posture_tier: AttestationPosture::unattested_software(),
            })
            .await
            .unwrap();

        let box_p = PrincipalId::from_device_id(box_did);
        let laptop_p = PrincipalId::from_device_id(laptop_did);
        let trust = alice.network_trust_opt().expect("network_trust_opt");

        assert!(trust.score_q32(box_p).get() >= mycelium_trust::TAU_TRUSTED_Q32);
        assert_eq!(trust.standing(box_p), Some(mycelium_trust::Standing::Good));
        assert_eq!(trust.score_q32(laptop_p).get(), 0);
        assert_eq!(
            trust.standing(laptop_p),
            Some(mycelium_trust::Standing::MissingSelf)
        );

        {
            let guard = alice.state.lock().await;
            let lrid = guard.kernel.local_root_id;
            assert_eq!(
                peer_explicit_infra_cap_locked(
                    &guard,
                    box_did,
                    lrid,
                    CapabilityRights::from_bits(CAP_BLIND_CUSTODY)
                ),
                Some(InfraCapabilityHeld::Held)
            );
            assert_eq!(
                peer_explicit_infra_cap_locked(
                    &guard,
                    laptop_did,
                    lrid,
                    CapabilityRights::from_bits(CAP_BLIND_CUSTODY)
                ),
                Some(InfraCapabilityHeld::Missing)
            );
            let plane = build_peer_trust_plane_locked(&guard);
            let box_entry = plane.get(box_did.as_bytes()).expect("box in trust plane");
            assert!(box_entry.holds_relay_cap && !box_entry.is_bad && box_entry.transit_weight_q32 > 0);
            let laptop_entry = plane
                .get(laptop_did.as_bytes())
                .expect("laptop in trust plane");
            assert!(!laptop_entry.holds_relay_cap && !laptop_entry.is_bad);
        }

        let (offender, cert) = make_mesh_equivocation_damp_cert(&[0xB3; 64]);
        let slashed = alice.submit_damp_cert(&cert).await.unwrap();
        assert_eq!(slashed, offender);
        assert!(trust.is_bad(offender));
        assert_eq!(trust.standing(offender), Some(mycelium_trust::Standing::Bad));
        assert_eq!(trust.score_q32(offender).get(), 0);

        drop(alice);
        let restarted = MeshSpacetimeBackend::new_in_dir_with_posture(
            &dir,
            &bind,
            &handle,
            AttestationPosture::dedicated_hsm(),
        )
        .await
        .unwrap();
        let trust2 = restarted.network_trust_opt().expect("restarted trust");
        assert!(trust2.is_bad(offender));
        assert_eq!(
            trust2.standing(offender),
            Some(mycelium_trust::Standing::Bad)
        );
        assert_eq!(trust2.score_q32(offender).get(), 0);
        assert!(trust2.score_q32(box_p).get() >= mycelium_trust::TAU_TRUSTED_Q32);

        dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn myc6_vault_cut_rejects_myc3_and_enforces_opted_out_civic_relay_zero_materialization() {
        let prefix = TempDirPrefix::try_from_str("myc6-vault").unwrap();
        let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle = FabricHandle::normalize("@civic.myc").unwrap();

        // 1. Boot fresh node (defaults to OPTED_IN!), opt OUT, block a pseudonym, persist -> verify MYC6 header on disk!
        let pseudo_blocked = PseudonymPrincipalId([0x42; 32]);
        {
            let node = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind, &handle).await.unwrap();
            assert!(node.local_board_opted_in().await.is_opted_in());
            node.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
            assert!(!node.local_board_opted_in().await.is_opted_in());
            node.block_pseudonym_principal(pseudo_blocked).await;
            node.flush_pending_persistence().await;
            let raw = std::fs::read(dir.join_file(LOCAL_FABRIC_STATE_FILE)).unwrap();
            assert_eq!(&raw[..4], b"MYC6", "fabric vault must be sealed with MYC6 magic");
        }

        // 2. Restart from MYC6 vault -> explicit OPTED_OUT & blocked_pseudonyms survive, and toggling back OPTED_IN survives too!
        {
            let restarted = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind, &handle).await.unwrap();
            assert!(!restarted.local_board_opted_in().await.is_opted_in());
            assert!(restarted.is_pseudonym_blocked(pseudo_blocked).await);
            restarted.set_local_board_opted_in(LocalBoardOptIn::OPTED_IN).await;
            assert!(restarted.local_board_opted_in().await.is_opted_in());
            restarted.flush_pending_persistence().await;
        }
        {
            let restarted_on = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind, &handle).await.unwrap();
            assert!(restarted_on.local_board_opted_in().await.is_opted_in());
            assert!(restarted_on.is_pseudonym_blocked(pseudo_blocked).await);
        }

        // 3. Overwrite vault magic with invalid MYC3 -> cleanly rejected on boot (starts fresh at OPTED_IN)!
        {
            let mut raw = std::fs::read(dir.join_file(LOCAL_FABRIC_STATE_FILE)).unwrap();
            raw[..4].copy_from_slice(b"MYC3");
            std::fs::write(dir.join_file(LOCAL_FABRIC_STATE_FILE), &raw).unwrap();
            let _ = std::fs::remove_file(dir.join_file(LOCAL_FABRIC_WAL_FILE));
            let clean_node = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind, &handle).await.unwrap();
            assert!(!clean_node.is_pseudonym_blocked(pseudo_blocked).await);
            assert!(clean_node.local_board_opted_in().await.is_opted_in());
            clean_node.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
            assert!(!clean_node.local_board_opted_in().await.is_opted_in());

            // 4. Opted-out node receives inbound ProximityIsland capsule:
            //    ZERO plaintext materialization, STILL admitted into OscCustodyStore for civic relay,
            //    and NEVER leaks over WAN_OVERLAY!
            let prox_scope = ScopeId::local_board();
            let prox_eid = EntityId::from_raw_bytes([0x9A; 32]);
            let prox_cap = SpacetimeCapsule::new_live(
                *prox_scope.as_bytes(),
                *prox_eid.as_bytes(),
                [0u8; 16],
                1_700_000_000_000,
                0,
                false,
                [0x77; 32],
                [0x78; 32],
                *blake3::hash(&[0xBB; 512]).as_bytes(),
                vec![0xBB; 512],
                [0u8; 56],
            )
            .with_policy(ScopePolicy::ProximityIsland);
            {
                let mut guard = clean_node.state.lock().await;
                let outcome = ingest_spacetime_capsule(&mut guard, DeviceId::from_raw_bytes([0x78; 32]), prox_cap.clone());
                assert!(matches!(outcome, IngestOutcome::CustodianStored));
                assert!(guard.kernel.get_record(prox_scope, prox_eid).is_none());
                assert!(guard.kernel.local_island_aead_key().is_none());
                assert_eq!(guard.custody.custodian_capsules.len(), 1);
                let stored_cust = guard.custody.custodian_capsules.values().next().unwrap();
                assert!(!guard.custody.can_egress_custody_capsule_on_medium(stored_cust, LinkMediumTag::WAN_OVERLAY));
                assert!(guard.custody.can_egress_custody_capsule_on_medium(stored_cust, LinkMediumTag::BLE_PROXIMITY));
            }
            assert!(clean_node.get_record(prox_scope, prox_eid).await.is_none());
            assert!(clean_node.list_records().await.is_empty());
        }

        dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_export_and_commit_portable_backup_restores_identity_records_and_cas_on_new_device() {
        let src_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mesh-bak-src").unwrap()).unwrap();
        let dst_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mesh-bak-dst").unwrap()).unwrap();
        let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let handle = FabricHandle::normalize("@alice-backup.myc").unwrap();
        let src = MeshSpacetimeBackend::new_in_dir_with_options(&src_dir, &bind, &handle).await.unwrap();
        let src_rid = src.local_root_id().await;
        let src_did = src.local_peer_id();

        src.set_local_display_name(DisplayNameHint::try_from_str("Alice Portable").unwrap()).await;
        let scope = ScopeId::self_root(src_rid);
        let eid = EntityId::from_raw_bytes(*blake3::hash(b"portable-note-1").as_bytes());
        src.put_record(PutRecordRequest {
            scope_id: scope,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::SelfOnly,
            payload: OpaqueRecordPayload::from_slice(b"secret-journal-entry"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let media = b"RIFF\x0c\x00\x00\x00WEBPportable-avatar";
        let (cid, _) = src.put_cas_blob(&mime, &BlobPlaintext::from_slice(media)).unwrap();

        let pw = BackupPassphrase::try_from_str("backup-passphrase-2026!").unwrap();
        let sealed = src.export_portable_backup(&pw).await.expect("export portable backup");
        let opened = crate::fabric::recovery::open_portable_account_backup_in_ram(&sealed, &pw).expect("open in RAM");
        let restored = commit_opened_portable_backup_to_dir(
            &dst_dir,
            opened,
            HardwarePostureTier::HardwareTee,
            Some(Vec::new()),
        )
        .await
        .expect("commit portable backup to fresh dir");

        assert_eq!(restored.local_root_id().await, src_rid);
        assert_eq!(restored.local_handle().await, handle);
        assert_ne!(restored.local_peer_id(), src_did, "restored dir provisions its own device limb");
        let snap = restored.identity_snapshot().await;
        assert!(snap.device_manifest.is_device_active(restored.local_peer_id().as_bytes()));
        assert_eq!(snap.display_name.as_str(), "Alice Portable");
        let rec = restored.get_record(scope, eid).await.expect("self record restored");
        assert_eq!(rec.payload.as_bytes(), b"secret-journal-entry");
        let (got_mime, got_bytes, _) = restored.get_cas_blob(cid).unwrap().expect("CAS blob restored");
        assert_eq!(got_mime.as_str(), "image/webp");
        assert_eq!(got_bytes.as_ref(), media);

        drop(src);
        drop(restored);
        src_dir.remove_dir_best_effort();
        dst_dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_backend_quarantine_invite_rotation_display_name_and_handover_e2e() {
        let alice_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mesh-w1-a").unwrap()).unwrap();
        let bob_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mesh-w1-b").unwrap()).unwrap();
        let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
        let alice_h = FabricHandle::normalize("@alice-w1.myc").unwrap();
        let bob_h = FabricHandle::normalize("@bob-w1.myc").unwrap();

        let alice = MeshSpacetimeBackend::new_in_dir_with_options(&alice_dir, &bind, &alice_h).await.unwrap();
        let bob = MeshSpacetimeBackend::new_in_dir_with_options(&bob_dir, &bind, &bob_h).await.unwrap();
        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;

        let alice_dn = DisplayNameHint::try_from_str("Alice Mesh").unwrap();
        let bob_dn = DisplayNameHint::try_from_str("Bob Mesh").unwrap();
        alice.set_local_display_name(alice_dn.clone()).await;
        bob.set_local_display_name(bob_dn.clone()).await;
        alice.set_inbound_invite_quarantine(InboundInviteQuarantine::QuarantineUntilAccepted).await;

        let (alice_ticket, _) = alice.mint_pair_ticket().await.unwrap();
        assert_eq!(alice_ticket.display_name, "Alice Mesh");
        bob.connect_pair_ticket(&alice_ticket, PairModeKind::StandingContact).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            let ap = alice.presence_snapshot().await;
            let bp = bob.presence_snapshot().await;
            if ap.contains_key(&bob_rid) && bp.contains_key(&alice_rid) {
                assert_eq!(ap.get(&bob_rid).unwrap().mode, PairModeKind::SoftBridge);
                assert_eq!(ap.get(&bob_rid).unwrap().display_name_hint, Some(bob_dn.clone()));
                assert_eq!(bp.get(&alice_rid).unwrap().display_name_hint, Some(alice_dn.clone()));
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for quarantined presence");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        // Promote Bob to standing contact on Alice.
        alice.promote_peer_to_standing(bob_rid).await;
        assert_eq!(alice.presence_snapshot().await.get(&bob_rid).unwrap().mode, PairModeKind::StandingContact);

        // Network handover on both NormalSync and ForceHandoverRebind completes cleanly without dropping peer state.
        alice.notify_network_handover(LocalIpList::empty(), NetworkHandoverMode::NormalSync).await;
        alice.trigger_network_handover(NetworkHandoverMode::ForceHandoverRebind).await;

        // Rotate standing invite PSK and verify persistence across restart!
        let rotated_psk = InvitePsk32::generate().unwrap();
        alice.rotate_standing_invite_psk(rotated_psk.clone()).await.unwrap();
        let (post_rot_ticket, _) = alice.mint_pair_ticket().await.unwrap();
        assert_eq!(post_rot_ticket.invite_psk_array(), *rotated_psk.as_bytes());
        drop(alice);

        let alice_restarted = MeshSpacetimeBackend::new_in_dir_with_options(&alice_dir, &bind, &alice_h).await.unwrap();
        let (restarted_ticket, _) = alice_restarted.mint_pair_ticket().await.unwrap();
        assert_eq!(
            restarted_ticket.invite_psk_array(),
            *rotated_psk.as_bytes(),
            "rotated standing_invite_psk must survive restart"
        );

        drop(alice_restarted);
        drop(bob);
        alice_dir.remove_dir_best_effort();
        bob_dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_default_relay_env_seeds_zero_bootstrap_relay() {
        if std::env::var("MYCELIUM_DEFAULT_RELAY").is_err() {
            assert!(effective_default_home_relay_spec().is_none());
            let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mesh-norelay").unwrap()).unwrap();
            let bind = EndpointSpec::try_from_str("0.0.0.0:0").unwrap();
            let handle = FabricHandle::normalize("@norelay.myc").unwrap();
            let node = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &bind, &handle).await.unwrap();
            let snap = node.identity_snapshot().await;
            assert!(snap.relay_addrs.is_empty(), "unset MYCELIUM_DEFAULT_RELAY must seed zero bootstrap relay");
            drop(node);
            dir.remove_dir_best_effort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn proximity_island_capsule_never_enters_wan_peer_rateless_sketch_on_incremental_write() {
        let (alice, _da) = spawn_mesh_node("med-a.myc").await;
        let (lan_peer, _dl) = spawn_mesh_node("med-lan.myc").await;
        let (wan_peer, _dw) = spawn_mesh_node("med-wan.myc").await;
        let lan_pid = lan_peer.local_peer_id();
        let lan_rid = lan_peer.local_root_id().await;
        let wan_pid = wan_peer.local_peer_id();
        let wan_rid = wan_peer.local_root_id().await;

        {
            let mut ag = alice.state.lock().await;
            let lg = lan_peer.state.lock().await;
            let wg = wan_peer.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &lg, PairModeKind::StandingContact);
            seed_peer_identity_in_guard(&mut ag, &wg, PairModeKind::StandingContact);
            // Override WAN peer's verified session endpoint to a public WAN IPv4 address (LinkMediumTag::WAN_OVERLAY)
            let wan_ep = EndpointSpec::try_from_str("203.0.113.10:42819").unwrap();
            let _ = ag.sessions.on_link_connected(wan_pid, wan_ep, PairModeKind::StandingContact);
            let _ = ensure_peer_rateless_store_locked(&mut ag, lan_pid, lan_rid);
            let _ = ensure_peer_rateless_store_locked(&mut ag, wan_pid, wan_rid);
        }

        let lan_count_before = alice.evaluate_algebraic_diff_for_peer(lan_pid).await.unwrap().1.get();
        let wan_count_before = alice.evaluate_algebraic_diff_for_peer(wan_pid).await.unwrap().1.get();

        // Incrementally write a ProximityIsland record: LAN peer sketch admits it; WAN peer sketch MUST NOT!
        let prox_scope = ScopeId::local_board();
        let prox_eid = EntityId::from_raw_bytes([0xE7; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: prox_scope,
                entity_id: prox_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ProximityIsland,
                payload: OpaqueRecordPayload::from_slice(b"local-only-proximity-beacon"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();

        let lan_count_after = alice.evaluate_algebraic_diff_for_peer(lan_pid).await.unwrap().1.get();
        let wan_count_after = alice.evaluate_algebraic_diff_for_peer(wan_pid).await.unwrap().1.get();
        assert_eq!(lan_count_after, lan_count_before + 1, "LAN peer rateless sketch must admit ProximityIsland");
        assert_eq!(wan_count_after, wan_count_before, "WAN peer rateless sketch must never admit ProximityIsland");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rateless_digest_fallback_reconciles_above_512_symbol_ceiling_to_quiescence() {
        let (alice, _da) = spawn_mesh_node("highdiff-a.myc").await;
        let (bob, _db) = spawn_mesh_node("highdiff-b.myc").await;
        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;

        // Write 620 distinct records on Alice BEFORE pairing so |A \Delta B| > 512 rateless symbol peel limit!
        let feed_scope = ScopeId::feed(alice_rid, super::super::types::FeedRing::new(1));
        for idx in 0..620u32 {
            let mut raw_eid = [0u8; 32];
            raw_eid[..4].copy_from_slice(&idx.to_le_bytes());
            raw_eid[4] = 0x5A;
            alice
                .put_record_no_persist(PutRecordRequest {
                    scope_id: feed_scope,
                    entity_id: EntityId::from_raw_bytes(raw_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: OpaqueRecordPayload::from_vec(format!("high-card-{idx}").into_bytes()),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .unwrap();
        }
        // Also write 25 distinct records on Bob so symmetric difference is bidirectional!
        let bob_scope = ScopeId::feed(bob_rid, super::super::types::FeedRing::new(1));
        for idx in 0..25u32 {
            let mut raw_eid = [0u8; 32];
            raw_eid[..4].copy_from_slice(&idx.to_le_bytes());
            raw_eid[4] = 0xB5;
            bob.put_record_no_persist(PutRecordRequest {
                scope_id: bob_scope,
                entity_id: EntityId::from_raw_bytes(raw_eid),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::AuthorContacts1Hop,
                payload: OpaqueRecordPayload::from_vec(format!("bob-card-{idx}").into_bytes()),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        }

        let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
        alice
            .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();

        let mut sample_alice_eid = [0u8; 32];
        sample_alice_eid[..4].copy_from_slice(&619u32.to_le_bytes());
        sample_alice_eid[4] = 0x5A;
        let mut sample_bob_eid = [0u8; 32];
        sample_bob_eid[..4].copy_from_slice(&24u32.to_le_bytes());
        sample_bob_eid[4] = 0xB5;

        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        while std::time::Instant::now() < deadline {
            if bob.list_records().await.len() >= 645 && alice.list_records().await.len() >= 645 {
                break;
            }
            let _ = alice.trigger_reconciliation_pulse().await;
            let _ = bob.trigger_reconciliation_pulse().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert!(
            bob.get_record(feed_scope, EntityId::from_raw_bytes(sample_alice_eid)).await.is_some(),
            "Bob must converge across >512 capsule difference via bounded digest fallback (got {} records)",
            bob.list_records().await.len()
        );
        assert!(
            alice.get_record(bob_scope, EntityId::from_raw_bytes(sample_bob_eid)).await.is_some(),
            "Alice must receive Bob's records during bidirectional >512 digest fallback"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn osc_custody_drops_never_pollute_extra_rendezvous_tags_and_terminal_hello_denial_disconnects_session() {
        let (alice, _da) = spawn_mesh_node("osc-tag-alice.myc").await;
        let (bob, _db) = spawn_mesh_node("osc-tag-bob.myc").await;
        let (carol, _dc) = spawn_mesh_node("osc-tag-carol.myc").await;
        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;

        let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
        let (carol_ticket, _) = carol.mint_pair_ticket().await.unwrap();
        alice
            .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();
        alice
            .connect_pair_ticket(&carol_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();

        let pair_deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < pair_deadline {
            let has_both = {
                let g = alice.state.lock().await;
                g.kernel.known_root_kem_eks.contains_key(&bob_rid)
                    && g.sessions.verified_sessions().any(|(_, s)| s.root_id() == carol_rid)
            };
            if has_both {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Disconnect Bob so he is offline when Alice writes a DM with OSC custody_targets: [bob_rid].
        let bob_pid = bob.local_peer_id();
        alice.transport.disconnect_peer(*bob_pid.as_bytes()).await;
        bob.transport.disconnect_peer(*alice.local_peer_id().as_bytes()).await;

        let alice_lm = alice.live_mesh_handle.as_ref().expect("alice live_mesh");
        let carol_lm = carol.live_mesh_handle.as_ref().expect("carol live_mesh");
        let alice_tags_before = alice_lm.extra_rendezvous_tags_snapshot().await;
        let carol_tags_before = carol_lm.extra_rendezvous_tags_snapshot().await;

        let dm_scope = ScopeId::pair(alice_rid, bob_rid);
        alice
            .put_record(PutRecordRequest {
                scope_id: dm_scope,
                entity_id: EntityId::from_raw_bytes([0x47; 32]),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                payload: OpaqueRecordPayload::from_slice(b"offline-osc-custody-payload"),
                custody_targets: vec![bob_rid],
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Tracked,
            })
            .await
            .unwrap();

        let custody_deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < custody_deadline {
            if !carol.state.lock().await.custody.custodian_capsules.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let carol_drop_tags: Vec<[u8; 32]> = carol
            .state
            .lock()
            .await
            .custody
            .custodian_capsules
            .keys()
            .map(|(dtag, _)| *dtag.as_bytes())
            .collect();
        assert!(
            !carol_drop_tags.is_empty(),
            "Carol must ingest Alice's cloaked OSC custody drop for offline Bob"
        );

        let alice_tags_after = alice_lm.extra_rendezvous_tags_snapshot().await;
        let carol_tags_after = carol_lm.extra_rendezvous_tags_snapshot().await;
        assert_eq!(
            alice_tags_after, alice_tags_before,
            "sealing OSC custody drops must never register random DropTags in extra_rendezvous_tags"
        );
        assert_eq!(
            carol_tags_after, carol_tags_before,
            "ingesting CustodianStored OSC drops must never register random DropTags in extra_rendezvous_tags"
        );
        for dtag in &carol_drop_tags {
            assert!(!carol_tags_after.contains(dtag));
            assert!(!alice_tags_after.contains(dtag));
        }

        // Ephemeral AirShare tags register and cleanly unregister on window close.
        let airshare_ephemeral_tag = [0xA5; 32];
        alice.transport.register_extra_rendezvous_tag(airshare_ephemeral_tag).await;
        assert!(alice_lm.extra_rendezvous_tags_snapshot().await.contains(&airshare_ephemeral_tag));
        alice_lm.unregister_extra_rendezvous_tag(&airshare_ephemeral_tag).await;
        assert!(!alice_lm.extra_rendezvous_tags_snapshot().await.contains(&airshare_ephemeral_tag));

        // Terminal PrincipalHello denial (`Blocked` and `InvalidManifestSignature`) immediately disconnects
        // the peer transport session and purges the link from SessionGateTable instead of looping at 400ms!
        let (mallory, _dm) = spawn_mesh_node("osc-tag-mallory.myc").await;
        let mallory_rid = mallory.local_root_id().await;
        let mallory_pid = mallory.local_peer_id();
        alice
            .update_contact_policy_no_persist(ContactPolicyState {
                blocked_roots: BTreeSet::from([mallory_rid]),
                revoked_roots: HashSet::new(),
                soft_bridge_roots: BTreeSet::new(),
                close_contact_roots: BTreeSet::new(),
            })
            .await;

        let (alice_ticket, _) = alice.mint_pair_ticket().await.unwrap();
        let mallory_lm = mallory.live_mesh_handle.as_ref().expect("mallory live_mesh");
        // Connect transport-only from Mallory -> Alice so Mallory enters Unverified on Alice and sends PrincipalHello.
        mallory_lm.connect_with_ticket(&alice_ticket).await.unwrap();

        let block_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < block_deadline {
            let alice_connected = alice
                .transport
                .connected_peers()
                .await
                .iter()
                .any(|p| p.peer_id == *mallory_pid.as_bytes());
            let has_gate_entry = alice.state.lock().await.sessions.has_entry(mallory_pid);
            if !alice_connected && !has_gate_entry {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(
            !alice
                .transport
                .connected_peers()
                .await
                .iter()
                .any(|p| p.peer_id == *mallory_pid.as_bytes()),
            "Blocked PrincipalHello must immediately disconnect peer transport session"
        );
        assert!(
            !alice.state.lock().await.sessions.has_entry(mallory_pid),
            "Blocked PrincipalHello must remove link from SessionGateTable"
        );

        // Also verify corrupted inline manifest signature (`InvalidManifestSignature`) disconnects immediately!
        let (rogue_did, rogue_vk, rogue_sk) =
            super::super::types::generate_device_transport_keys().unwrap();
        let (rogue_lm, _rogue_rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            *rogue_did.as_bytes(),
            "@rogue-bad-sig.myc".into(),
            rogue_vk.as_bytes().to_vec(),
            zeroize::Zeroizing::new(rogue_sk.as_bytes().to_vec()),
        )
        .await
        .unwrap();
        let rogue_pid = DeviceId::from_raw_bytes(rogue_lm.local_peer_id());
        rogue_lm.connect_with_ticket(&alice_ticket).await.unwrap();
        let quarantine_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < quarantine_deadline {
            if alice.state.lock().await.sessions.has_entry(rogue_pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut forged_manifest = mallory.state.lock().await.kernel.local_device_manifest().clone();
        forged_manifest.root_sig[0] ^= 0xFF;
        let bad_hello = MeshSyncFrame::PrincipalHello {
            root_id: forged_manifest.root_id,
            manifest_epoch: forged_manifest.epoch,
            manifest_digest: forged_manifest.manifest_digest(),
            inline_manifest: Some(forged_manifest),
            active_friend_roots: Vec::new(),
            scope_preimage_anchors: Vec::new(),
            pair_osc_secret: None,
            active_bridges: Vec::new(),
            is_reply: false,
            display_name: String::new(),
        };
        let _ = rogue_lm
            .send_frame_to(*alice.local_peer_id().as_bytes(), &bad_hello)
            .await;

        let rogue_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < rogue_deadline {
            let alice_connected = alice
                .transport
                .connected_peers()
                .await
                .iter()
                .any(|p| p.peer_id == *rogue_pid.as_bytes());
            let has_gate_entry = alice.state.lock().await.sessions.has_entry(rogue_pid);
            if !alice_connected && !has_gate_entry {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(
            !alice
                .transport
                .connected_peers()
                .await
                .iter()
                .any(|p| p.peer_id == *rogue_pid.as_bytes()),
            "InvalidManifestSignature PrincipalHello must immediately disconnect rogue transport session"
        );
        assert!(
            !alice.state.lock().await.sessions.has_entry(rogue_pid),
            "InvalidManifestSignature PrincipalHello must purge rogue link from SessionGateTable"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_digest_fallback_paging_converges_past_512_cell_iblt_ceiling_without_leaking_unauthorized_capsules() {
        use super::super::custody_iblt::{
            DIGEST_FALLBACK_CELL_OFFER, DIGEST_FALLBACK_CELL_REPLY, DIGEST_FALLBACK_START_SYMBOL,
        };

        let (alice, _da) = spawn_mesh_node("fb-page-a.myc").await;
        let (bob, _db) = spawn_mesh_node("fb-page-b.myc").await;
        let (carol, _dc) = spawn_mesh_node("fb-page-c.myc").await;

        let alice_rid = alice.local_root_id().await;
        let alice_pid = alice.local_peer_id();
        let bob_rid = bob.local_root_id().await;
        let bob_pid = bob.local_peer_id();
        let carol_rid = carol.local_root_id().await;

        {
            let mut ag = alice.state.lock().await;
            let mut bg = bob.state.lock().await;
            seed_peer_identity_in_guard(&mut ag, &bg, PairModeKind::StandingContact);
            seed_peer_identity_in_guard(&mut bg, &ag, PairModeKind::StandingContact);
        }

        // 1. Alice writes:
        //    - 1 `SelfOnly` secret note (NEVER authorized for Bob!)
        //    - 1 `Pair(alice, carol)` private DM (NEVER authorized for Bob!)
        //    - 12 `Pair(alice, bob)` shared records (authorized for Bob!)
        let self_eid = EntityId::from_raw_bytes([0x01; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: ScopeId::self_root(alice_rid),
                entity_id: self_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::SelfOnly,
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"alice-vault-private"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();

        let ac_scope = ScopeId::pair(alice_rid, carol_rid);
        let ac_eid = EntityId::from_raw_bytes([0x02; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: ac_scope,
                entity_id: ac_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"alice-carol-secret-dm"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();

        let ab_scope = ScopeId::pair(alice_rid, bob_rid);
        let mut ab_digests = Vec::new();
        for idx in 0..12u8 {
            let mut raw = [0u8; 32];
            raw[0] = 0xAB;
            raw[31] = idx;
            let eid = EntityId::from_raw_bytes(raw);
            alice
                .put_record(PutRecordRequest {
                    scope_id: ab_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::default(),
                    policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                    edit_kind: RecordEditKind::Genesis,
                    payload: OpaqueRecordPayload::from_vec(format!("ab-msg-{idx}").into_bytes()),
                    extra_direct_peers: Vec::new(),
                    custody_targets: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .unwrap();
            let d = alice
                .state
                .lock()
                .await
                .kernel
                .get_capsule(ab_scope, eid)
                .unwrap()
                .state_digest();
            ab_digests.push(d);
        }

        let (self_digest, ac_digest) = {
            let ag = alice.state.lock().await;
            (
                ag.kernel
                    .get_capsule(ScopeId::self_root(alice_rid), self_eid)
                    .unwrap()
                    .state_digest(),
                ag.kernel
                    .get_capsule(ac_scope, ac_eid)
                    .unwrap()
                    .state_digest(),
            )
        };

        // 2. Simulate Bob hitting the 512-cell rateless extended ceiling (`start_symbol >= DIGEST_FALLBACK_START_SYMBOL`)
        //    by sending an empty `DigestFallbackOffer` page 0 to Alice, and verify Alice's per-peer rateless store
        //    for Bob contains ONLY Bob-authorized digests (0 `SelfOnly`, 0 `Pair(alice, carol)` digests)!
        {
            let mut ag = alice.state.lock().await;
            let view = ensure_peer_rateless_store_locked(&mut ag, bob_pid, bob_rid);
            let empty_prefix = [mycelium_data::SketchCell::default(); 64];
            let peel = mycelium_data::peel_rateless_difference(view.prefix_cells(), &empty_prefix);
            assert!(peel.complete);
            assert!(
                !peel.local_only.contains(&self_digest),
                "SelfOnly digest must never appear in Bob's per-peer rateless sketch"
            );
            assert!(
                !peel.local_only.contains(&ac_digest),
                "Alice-Carol DM digest must never appear in Bob's per-peer rateless sketch"
            );
            for &d in &ab_digests {
                assert!(peel.local_only.contains(&d));
            }
        }

        // Bob sends `DigestFallbackOffer` (start_symbol = DIGEST_FALLBACK_START_SYMBOL) AND a malicious
        // `DigestFallbackReply` / `RatelessDemandFrame` explicitly asking for `self_digest` and `ac_digest`!
        let offer_frame = MeshSyncFrame::SpacetimeSyncFrame {
            sender_peer_id: *bob_pid.as_bytes(),
            profile_revision: 1,
            backup_revision: 0,
            hlc_physical_ms: now_unix_ms().get(),
            hlc_logical: 0,
            radar_tx_ms: 0,
            radar_echo_peer_tx_ms: 0,
            radar_echo_hold_ms: 0,
            start_symbol: DIGEST_FALLBACK_START_SYMBOL,
            rateless_cells: vec![(DIGEST_FALLBACK_CELL_OFFER, [0x99; 32], 0)],
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            offer_frame,
        )
        .await;

        let reply_probe_frame = MeshSyncFrame::SpacetimeSyncFrame {
            sender_peer_id: *bob_pid.as_bytes(),
            profile_revision: 1,
            backup_revision: 0,
            hlc_physical_ms: now_unix_ms().get(),
            hlc_logical: 1,
            radar_tx_ms: 0,
            radar_echo_peer_tx_ms: 0,
            radar_echo_hold_ms: 0,
            start_symbol: DIGEST_FALLBACK_START_SYMBOL,
            rateless_cells: vec![
                (DIGEST_FALLBACK_CELL_REPLY, self_digest, 0),
                (DIGEST_FALLBACK_CELL_REPLY, ac_digest, 0),
            ],
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            reply_probe_frame,
        )
        .await;

        // Also test direct `RatelessDemandFrame` exceeding 512-cell `extend_from_symbol`:
        // `(512, 256)` MUST be clamped by `mint_extended_demand_for_peer` without panicking or leaking!
        let clamped_demand = MeshSyncFrame::RatelessDemandFrame {
            sender_peer_id: *bob_pid.as_bytes(),
            wanted_digests: vec![self_digest, ac_digest],
            extend_from_symbol: Some((512, 256)),
        };
        let _ = handle_inbound_sync_frame(
            &alice.state,
            &alice.transport,
            alice.live_mesh_handle.as_ref(),
            &alice.events_tx,
            bob_pid,
            clamped_demand,
        )
        .await;

        assert!(bob.get_record(ScopeId::self_root(alice_rid), self_eid).await.is_none());
        assert!(bob.get_record(ac_scope, ac_eid).await.is_none());
        let _ = alice_pid;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mesh_silent_indictment_purge_and_tier3_slash_zeroize_cas_transfer_custody_and_sever_sessions_quietly() {
        let (alice, _da) = spawn_mesh_node("indict-mesh-a.myc").await;
        let (offender, _do) = spawn_mesh_node("indict-mesh-off.myc").await;
        let mut alice_events = alice.subscribe_fabric_events();
        while alice_events.try_recv().is_ok() {}

        // 1. Store a CAS media blob, slice it into `BaoTransferEngine`, and write two social capsules
        //    on quiescent single-node `alice` BEFORE connecting live UDP peers so zero background peer
        //    events race with our `silent_indictment_purge` quietness check!
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let bad_media = BlobPlaintext::from_slice(b"indicted-media-payload-bytes-for-zeroization");
        let (bad_cid, cas_bao) = alice.put_cas_blob(&mime, &bad_media).unwrap();
        let tid = super::super::transfer::TransferId([0x71; 16]);
        let (sliced_item, _) = alice
            .state
            .lock()
            .await
            .transfer
            .slice_blob_to_chunks(tid, *bad_cid.as_bytes(), bad_media.as_bytes(), [0u8; 32])
            .unwrap();
        let indicted_bao = BaoRoot::from_raw_bytes(sliced_item.bao_root);

        let scope = ScopeId::from_raw_bytes([0x66; 32]);
        let indicted_eid = EntityId::from_raw_bytes([0x67; 32]);
        let innocent_eid = EntityId::from_raw_bytes([0x68; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: indicted_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::AuthorContacts1Hop,
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"indicted-record-body"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        alice
            .put_record(PutRecordRequest {
                scope_id: scope,
                entity_id: innocent_eid,
                parent_fold: ParentFold::default(),
                policy: ScopePolicy::AuthorContacts1Hop,
                edit_kind: RecordEditKind::Genesis,
                payload: OpaqueRecordPayload::from_slice(b"innocent-record-body"),
                extra_direct_peers: Vec::new(),
                custody_targets: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        while alice_events.try_recv().is_ok() {}

        // 2. Execute `silent_indictment_purge`:
        //    - Evicts & zeroizes `indicted_eid`, CAS blob `cas_bao`, and `BaoTransferEngine` slices `indicted_bao`!
        //    - Preserves `innocent_eid`!
        //    - Emits ZERO `FabricEvent` notifications!
        let purged_total = alice
            .silent_indictment_purge(IndictmentSilentPurge::new(
                vec![indicted_eid],
                vec![cas_bao, indicted_bao],
            ))
            .await
            .unwrap();
        assert!(purged_total.get() >= 2);
        assert!(
            alice_events.try_recv().is_err(),
            "silent_indictment_purge on MeshSpacetimeBackend MUST emit zero FabricEvents"
        );
        assert!(alice.get_record(scope, indicted_eid).await.is_none());
        assert!(alice.get_record(scope, innocent_eid).await.is_some());
        assert!(alice.get_cas_blob(bad_cid).unwrap().is_none());
        assert!(
            alice
                .state
                .lock()
                .await
                .transfer
                .outbound_slices_for_transfer(tid)
                .is_empty()
        );

        // 3. Pair Alice <-> Offender over live UDP mesh and execute `apply_tier3_indictment_slash`:
        //    - Globally revokes `offender_rid` and severs Offender's live UDP transport session!
        let (off_ticket, _) = offender.mint_pair_ticket().await.unwrap();
        let _ = alice
            .connect_pair_ticket(&off_ticket, PairModeKind::StandingContact)
            .await
            .unwrap();
        let offender_rid = offender.local_root_id().await;
        let offender_pid = offender.local_peer_id();

        let pair_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < pair_deadline {
            if alice.presence_snapshot().await.contains_key(&offender_rid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(alice.presence_snapshot().await.contains_key(&offender_rid));

        let _ = alice
            .apply_tier3_indictment_slash(offender_rid, VoucherChain::new(Vec::new()))
            .await
            .unwrap();
        assert!(!alice.presence_snapshot().await.contains_key(&offender_rid));
        assert!(
            !alice
                .transport
                .connected_peers()
                .await
                .iter()
                .any(|p| p.peer_id == *offender_pid.as_bytes()),
            "Tier-3 indictment slash must immediately sever offender's live transport session"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connected_target_custody_passivity_and_offline_or_blind_target_sealing_mealy_law() {
        let (alice, _dir_a) = spawn_mesh_node("cpass-a.myc").await;
        let (bob, _dir_b) = spawn_mesh_node("cpass-b.myc").await;
        let (carol, _dir_c) = spawn_mesh_node("cpass-c.myc").await;
        let (dave, _dir_d) = spawn_mesh_node("cpass-d.myc").await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;
        let dave_rid = dave.local_root_id().await;
        let dave_pid = dave.local_peer_id();

        let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
        let (carol_ticket, _) = carol.mint_pair_ticket().await.unwrap();
        let (dave_ticket, _) = dave.mint_pair_ticket().await.unwrap();
        alice.connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact).await.unwrap();
        alice.connect_pair_ticket(&carol_ticket, PairModeKind::StandingContact).await.unwrap();
        alice.connect_pair_ticket(&dave_ticket, PairModeKind::StandingContact).await.unwrap();

        let pair_deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut mutual = false;
        while std::time::Instant::now() < pair_deadline {
            let snap = alice.presence_snapshot().await;
            mutual = {
                let ag = alice.state.lock().await;
                ag.peer_active_contact_roots.get(&bob_rid).is_some_and(|r| r.contains(&alice_rid))
                    && ag.peer_active_contact_roots.get(&carol_rid).is_some_and(|r| r.contains(&alice_rid))
                    && ag.peer_active_contact_roots.get(&dave_rid).is_some_and(|r| r.contains(&alice_rid))
            };
            if snap.contains_key(&bob_rid)
                && snap.contains_key(&carol_rid)
                && snap.contains_key(&dave_rid)
                && alice.has_known_root_kem_or_manifest(bob_rid).await
                && alice.has_known_root_kem_or_manifest(carol_rid).await
                && alice.has_known_root_kem_or_manifest(dave_rid).await
                && mutual
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let (m_bob, m_carol, m_dave) = {
            let ag = alice.state.lock().await;
            (
                ag.peer_active_contact_roots.get(&bob_rid).is_some_and(|r| r.contains(&alice_rid)),
                ag.peer_active_contact_roots.get(&carol_rid).is_some_and(|r| r.contains(&alice_rid)),
                ag.peer_active_contact_roots.get(&dave_rid).is_some_and(|r| r.contains(&alice_rid)),
            )
        };
        assert!(
            mutual,
            "3-flight PrincipalHello must establish mutual peer_active_contact_roots attestation (bob={m_bob}, carol={m_carol}, dave={m_dave})"
        );
        assert!(alice.has_known_root_kem_or_manifest(bob_rid).await);
        assert!(alice.has_known_root_kem_or_manifest(carol_rid).await);

        // Drive all 3 star edges (Alice <-> Bob, Carol, Dave) to natural bilateral zero-delta
        // IBLT quiescence so zero pairing control frames remain in flight before step 1.
        let (alice_pid, bob_pid, carol_pid) =
            (alice.local_peer_id(), bob.local_peer_id(), carol.local_peer_id());
        let quiesce_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < quiesce_deadline {
            let all_q = {
                let ag = alice.state.lock().await;
                ag.rateless.is_quiescent(dave_pid)
                    && ag.rateless.is_quiescent(bob_pid)
                    && ag.rateless.is_quiescent(carol_pid)
            } && dave.state.lock().await.rateless.is_quiescent(alice_pid)
                && bob.state.lock().await.rateless.is_quiescent(alice_pid)
                && carol.state.lock().await.rateless.is_quiescent(alice_pid);
            if all_q {
                break;
            }
            for n in [&alice, &bob, &carol, &dave] {
                pulse_connected_peers_once(&n.transport, &n.state).await;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let (baseline_custody, gen_before_online) = {
            let ag = alice.state.lock().await;
            assert!(
                ag.rateless.is_quiescent(dave_pid),
                "Alice -> Dave must reach natural IBLT quiescence before step 1"
            );
            (ag.custody.custodian_capsules.len(), ag.consensus_gen)
        };

        // 1. Seal a Pair DM to ONLINE mutually-standing Bob (`custody_targets: vec![bob_rid]`):
        //    Custody drop IS stored locally for connectionless-UDP resilience, while
        //    `classify_custody_seal_and_quiescence_wake` returns `(true, false)`:
        //    uninvolved quiescent peer Dave MUST remain quiescent and `consensus_gen` MUST add +0
        //    beyond the primary capsule's +1 (measured atomically before Bob's async CustodyNullifier returns).
        let dm_ab_scope = ScopeId::pair(alice_rid, bob_rid);
        let dm_ab_eid = EntityId::from_raw_bytes([0x61; 32]);
        let req_ab = PutRecordRequest {
            scope_id: dm_ab_scope,
            entity_id: dm_ab_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"online-direct-dm-preserves-carrier-quiescence"),
            custody_targets: vec![bob_rid],
            extra_direct_peers: vec![bob_rid],
            custody_ack: CustodyAckTracking::Tracked,
        };
        let connected_now = alice.transport.connected_peers().await;
        let gen_after_online = {
            let mut ag = alice.state.lock().await;
            let (_auth_rec, stored, old_digest, fx) = ag.kernel.execute_local_put(&req_ab).unwrap();
            update_rateless_for_stored_capsule_locked(&mut ag, old_digest, &stored);
            let _ = apply_kernel_side_effects_locked(&mut ag, fx, &[]);
            let (_rec, _cap, _direct, cloaked) = finalize_local_write_locked(
                &mut ag,
                stored,
                Some(&req_ab.payload),
                req_ab.edit_kind,
                &req_ab.extra_direct_peers,
                &req_ab.custody_targets,
                req_ab.custody_ack,
                &connected_now,
            );
            assert_eq!(cloaked.len(), 1);
            assert!(ag.custody.custodian_capsules.len() > baseline_custody);
            assert!(
                ag.rateless.is_quiescent(dave_pid),
                "connected-target custody seal must NEVER clear carrier rateless quiescence"
            );
            assert_eq!(
                ag.consensus_gen,
                gen_before_online.saturating_add(EpochNum::new(1)),
                "connected-target custody seal must add +0 beyond the primary capsule's +1 consensus_gen"
            );
            ag.consensus_gen
        };

        // 2. Disconnect Carol (non-connected target!), then write a Pair DM for offline Carol:
        //    `classify_custody_seal_and_quiescence_wake` returns `(true, true)`, waking carrier Dave
        //    and advancing `consensus_gen`!
        drop(carol);
        alice.transport.disconnect_peer(*carol_pid.as_bytes()).await;
        let gen_before_offline = {
            let ag = alice.state.lock().await;
            assert!(ag.rateless.is_quiescent(dave_pid));
            assert_eq!(ag.consensus_gen, gen_after_online);
            ag.consensus_gen
        };

        let dm_ac_scope = ScopeId::pair(alice_rid, carol_rid);
        let dm_ac_eid = EntityId::from_raw_bytes([0x64; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: dm_ac_scope,
                entity_id: dm_ac_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
                payload: OpaqueRecordPayload::from_slice(b"offline-carol-wakes-carrier-quiescence"),
                custody_targets: vec![carol_rid],
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Tracked,
            })
            .await
            .unwrap();
        {
            let ag = alice.state.lock().await;
            assert!(
                !ag.rateless.is_quiescent(dave_pid),
                "non-connected target custody seal must wake eligible carrier rateless quiescence"
            );
            assert!(
                ag.consensus_gen >= gen_before_offline.saturating_add(EpochNum::new(2)),
                "non-connected target custody seal must advance consensus_gen by >= +2 (+1 primary +1 custody batch)"
            );
        }

        // 3. Single-writer `AuthorContacts1Hop` (`writers = [alice_rid]`) created via
        //    `ensure_deterministic_scope` + `put_record` must advertise the new scope preimage
        //    anchor to standing friend Bob (`peer_sent_anchors < local_total_anchors`) once,
        //    become passive (`should_advertise_scope_anchors == false`), and decrypt on Bob!
        let friends_scope = ScopeId::feed(alice_rid, super::super::types::FeedRing::new(1));
        alice
            .ensure_deterministic_scope(
                friends_scope,
                DeterministicEpochSeed::from_raw_bytes(*friends_scope.as_bytes()),
                vec![alice_rid],
            )
            .await;
        let post_eid = EntityId::from_raw_bytes([0x68; 32]);
        alice
            .put_record(PutRecordRequest {
                scope_id: friends_scope,
                entity_id: post_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::AuthorContacts1Hop,
                payload: OpaqueRecordPayload::from_slice(b"single-writer-friends-ring-post"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        {
            let ag = alice.state.lock().await;
            let total = RecordCount::new(ag.kernel.local_scope_anchors.len());
            assert!(
                !ag.sessions.should_advertise_scope_anchors(bob_pid, total),
                "Bob's sent scope anchor watermark must reach local_total_anchors after 1 PrincipalHello"
            );
        }
        let post_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < post_deadline {
            if bob.get_record(friends_scope, post_eid).await.is_some() {
                break;
            }
            pulse_connected_peers_once(&alice.transport, &alice.state).await;
            pulse_connected_peers_once(&bob.transport, &bob.state).await;
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            bob.get_record(friends_scope, post_eid)
                .await
                .expect("Bob must decrypt Alice's single-writer RING_FRIENDS post")
                .payload,
            OpaqueRecordPayload::from_slice(b"single-writer-friends-ring-post")
        );
    }
}
