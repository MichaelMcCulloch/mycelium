// SPDX-License-Identifier: AGPL-3.0-or-later
//! Non-P2P Client-Server Hub implementation of [`super::port::SpacetimeBackend`].
//!
//! Shares [`super::kernel::FabricCoreKernel`] and `#[must_use]`
//! [`super::kernel::KernelSideEffects`] directly with
//! [`super::mesh::MeshSpacetimeBackend`] so policy evaluation, typestated
//! authorization, WAL durability, and identity/constellation semantics stay
//! identical across both engines while carrying zero pre-6NF profile blobs in
//! `HubClientProfile`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};

use mycelium_caps::{HardwarePostureTier, SignedScopeEpochCommit};
use mycelium_crypto::pseudonym::{LocalFloodSlash, LocalPseudonymSeal, PseudonymPrincipalId, RlnShare};
use mycelium_data::{L2CustodyBeacon64, ScopePolicy, SpacetimeCapsule};
use mycelium_trust::DampCert;
use tokio::sync::broadcast;

use super::authz::{
    AuthorizationGate, AuthorizedRecord, AuthorizedTransition, EntityPurgeState, PeerAuthzDecision, PeerAuthzEvidence,
    VerifiedAuthor, VerifiedRecord, evaluate_peer_authz_relations,
};
use super::custody_iblt::OscCustodyStore;
use super::kernel::{
    CapsuleSeamInputs, CloakedOrigin, FabricCoreKernel, FabricWalEntry, HydrateEngineParams, HydratedEngineCore,
    IdentityFreshness, KernelSideEffects, OfflinePresenceHint, PersistedFabricVault, attach_trace_sink_slot,
    derive_fabric_wal_key, encode_fabric_wal_entry, generate_suite03_kem_from_sig_sk, hydrate_persisted_fabric_engine,
    is_pair_friendship_state_capsule, load_vault_and_open_chained_wal, read_trace_sink_slot,
    save_encrypted_cbor_vault_returning_digest,
};
use super::port::{
    BootIdentityMaterial, CasStorePort, ChainedWalDurabilityPort, ContactPolicyState, DurabilityPort, EigenTrustNetworkPort,
    FabricEvent, FabricIdentityAnchor, FabricIdentitySnapshot, FabricRecord, FabricVaultController, LocalProfileMetadata,
    NetworkTrustPort, PrincipalPresence, ProvisionDeviceRequest, PutRecordRequest, RecordAdmissionDecision,
    RecordAdmissionHook, SpacetimeBackend, bounded_btree_set_insert, bounded_hash_map_insert, bounded_hash_set_insert,
    bounded_peer_contact_roots_insert, bounded_scope_commit_insert, fabric_vault_aead_key,
    load_or_create_boot_identity_material, now_unix_ms, register_blob_in_streamer, save_recovery_secret,
    serve_blob_from_streamer,
};
use super::recovery::export_portable_backup_from_parts;
use super::trace::{FabricTraceKind, FabricTraceSink};
use super::transfer::BaoTransferEngine;
use super::types::{
    AckedCustodyRecord, ActorModerationState, ApkBinaryBytes, ApkSeederRole, ApkVersionCode, AppStatePlaintext, AppVisibility,
    AssetFilename, AttestationPosture, AuthorDirectoryQuery, BackupPassphrase, BackupRevision, BaoRoot, BlobAad, BlobPlaintext,
    ByteCount, CapabilityRights, CapsuleDigest, CasCid, CertSha256, ClockSkewMs, ConductanceQ16, CorroborationCount,
    CouncilVerifyingKeys, CustodyAckTracking, DeterministicEpochSeed, DeviceCount, DeviceId, DeviceLabel, DhtKey,
    DisplayNameHint, EmitFabricEvents, EndpointSpec, EntityId, EpochNum, ExplicitScopeChanged, FabricHandle, HlcPhysicalMs,
    HttpRangeHeader, InboundInviteQuarantine, IndictmentSilentPurge, InstallConsent, InvitePsk32, KeyImage32,
    LocalBoardOptIn, LocalDensityCount, MagicHeader4, ManifestEpoch, MbmlRatioQ16, MimeType, MlDsaSigningKey,
    MlDsaVerifyingKey, MlKemEncapsKey, MycblobUriString, OnlineStatus, OpaqueRecordPayload, PairModeKind, PairTicketUri,
    ParentFold, PeerCount, PersistStatus, PrincipalId, ProfileRevision, ProximityConductanceQ16, PurgeDisposition,
    RecordCount, RecordEditKind, RecoveryCode, RecoveryRotationPolicy, RelayClearPolicy, RevocationStatus, RootId, ScopeId,
    StateNamespace, StewardCosignerCount, StewardCount, TableSlotCap, TempDirPrefix, TraceMediumKind, VaultDirPath, VaultFileName,
    VaultPassphrase, VerifiedDeviceManifest, VerifiedScopeCommit, VoucherChain, WalBaseDigest, WalKeyDomain,
};
use zeroize::Zeroize;
use crate::apk_updater::{ApkReleaseManifest, ApkWitnessAttestation, PeerTrustLineage};
use crate::constellation::SignedDeviceManifest;
use crate::error::UiError;
use crate::transport::{ConnectedPeerInfo, LivePairTicket, SignedDhtAuthorRecord, derive_standing_invite_psk_from_sig_sk};
use crate::mycblob::{DEFAULT_BLOB_CAPACITANCE_BYTES, MycblobResponse, MycblobStreamer};
use crate::transport_port::BoxFuture;
use crate::verified_fabric_fsm::{
    MAX_CONTACT_POLICY_SET_ENTRIES, MAX_DHT_AUTHOR_RECORDS, MAX_HUB_CLIENTS, MAX_HUB_RECORDS,
    MAX_HUB_REVOKED_DEVICES, MAX_HUB_TICKETS, MAX_KERNEL_PEER_MANIFESTS, MAX_KERNEL_SCOPE_COMMIT_SCOPES,
    MAX_KNOWN_CAS_CIDS, MAX_PURGED_BAO_ROOTS, VerifiedSessionGateMachine,
};

const HUB_FABRIC_STATE_FILE: VaultFileName = VaultFileName::new("hub_client_state.mycenc");
const HUB_FABRIC_WAL_FILE: VaultFileName = VaultFileName::new("hub_client_state.mycwal");
const HUB_STATE_MAGIC: MagicHeader4 = MagicHeader4::from_raw_bytes(*b"MYCH");
const HUB_STATE_AAD: BlobAad = BlobAad::new(b"mycelium-hub-client-state-aad");
const MAX_HUB_STATE_PERSIST_BYTES: ByteCount = ByteCount::new(32 * 1024 * 1024);

#[derive(Clone, Debug)]
struct StoredHubRecord {
    record: FabricRecord,
    capsule: SpacetimeCapsule,
    custody_targets: BTreeSet<RootId>,
    track_custody: CustodyAckTracking,
    delivered_to: BTreeSet<RootId>,
}

impl StoredHubRecord {
    #[inline]
    #[must_use]
    fn is_custody_acked(&self) -> bool {
        self.track_custody.is_tracked()
            && !self.custody_targets.is_empty()
            && self.custody_targets.is_subset(&self.delivered_to)
    }
}

/// Application-blind hub presence entry (ZERO pre-6NF profile blobs!).
#[derive(Clone, Debug)]
struct HubClientProfile {
    device_id: DeviceId,
    root_id: RootId,
    sig_vk: MlDsaVerifyingKey,
    addr: SocketAddr,
    standing_contacts: BTreeSet<RootId>,
    close_contact_roots: BTreeSet<RootId>,
    soft_bridge_roots: BTreeSet<RootId>,
    blocked_roots: BTreeSet<RootId>,
    revoked_roots: HashSet<RootId>,
    active_invite_psk: InvitePsk32,
    quarantine_shareable_invites: InboundInviteQuarantine,
    display_name_hint: Option<DisplayNameHint>,
    local_state: Weak<StdMutex<ClientLocalState>>,
    events_tx: broadcast::Sender<FabricEvent>,
}

#[derive(Clone, Debug, Default)]
struct HubInner {
    records: BTreeMap<(ScopeId, EntityId), StoredHubRecord>,
    explicit_scope_members: HashMap<ScopeId, BTreeSet<RootId>>,
    scope_commits: HashMap<ScopeId, Vec<SignedScopeEpochCommit>>,
    recovery_anchors: HashMap<ScopeId, FabricIdentityAnchor>,
    directory_records: HashMap<DhtKey, SignedDhtAuthorRecord>,
    tickets: HashMap<DeviceId, LivePairTicket>,
    device_manifests: HashMap<RootId, SignedDeviceManifest>,
    revoked_devices: HashSet<DeviceId>,
    clients: HashMap<DeviceId, HubClientProfile>,
    indicted_entities: HashSet<EntityId>,
    indicted_bao_roots: BTreeSet<[u8; 32]>,
    next_port: u16,
    records_rev: Arc<AtomicU64>,
}

impl HubInner {
    fn bump_records_rev(&self) {
        self.records_rev.fetch_add(1, Ordering::AcqRel);
    }

    fn insert_client_bounded(&mut self, device_id: DeviceId, profile: HubClientProfile) {
        if !self.clients.contains_key(&device_id) {
            while self.clients.len() >= MAX_HUB_CLIENTS {
                let victim = self
                    .clients
                    .iter()
                    .min_by_key(|&(&did, c)| (c.local_state.upgrade().is_some(), did))
                    .map(|(&did, _)| did);
                let Some(vdid) = victim else { break };
                self.clients.remove(&vdid);
                self.tickets.remove(&vdid);
            }
        }
        self.clients.insert(device_id, profile);
    }

    fn insert_ticket_bounded(&mut self, device_id: DeviceId, ticket: LivePairTicket) {
        if !self.tickets.contains_key(&device_id) {
            while self.tickets.len() >= MAX_HUB_TICKETS {
                let victim = self
                    .tickets
                    .keys()
                    .min_by_key(|&&did| (self.clients.contains_key(&did), did))
                    .copied();
                let Some(vdid) = victim else { break };
                self.tickets.remove(&vdid);
            }
        }
        self.tickets.insert(device_id, ticket);
    }

    fn insert_record_bounded(&mut self, key: (ScopeId, EntityId), stored: StoredHubRecord) {
        if !self.records.contains_key(&key) {
            while self.records.len() >= MAX_HUB_RECORDS {
                let victim = self
                    .records
                    .iter()
                    .min_by_key(|&(&k, s)| {
                        let protected = matches!(s.record.policy, ScopePolicy::SelfOnly | ScopePolicy::SystemControl);
                        (!s.record.is_tombstone, protected, s.record.hlc.physical.get(), s.record.hlc.logical.get(), k)
                    })
                    .map(|(&k, _)| k);
                let Some(vk) = victim else { break };
                if let Some(mut removed) = self.records.remove(&vk) {
                    removed.capsule.encrypted_payload.zeroize();
                    removed.record.payload.into_vec().zeroize();
                }
            }
        }
        self.records.insert(key, stored);
    }
}

/// Central stateful server for [`ClientServerSpacetimeBackend`].
pub struct SpacetimeHubServer {
    inner: StdMutex<HubInner>,
    blobs: MycblobStreamer,
    records_rev: Arc<AtomicU64>,
}

impl SpacetimeHubServer {
    /// Construct a fresh central [`SpacetimeHubServer`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        let records_rev = Arc::new(AtomicU64::new(0));
        Arc::new(Self {
            inner: StdMutex::new(HubInner { next_port: 44_000, records_rev: Arc::clone(&records_rev), ..HubInner::default() }),
            blobs: MycblobStreamer::with_capacitance_budget(DEFAULT_BLOB_CAPACITANCE_BYTES),
            records_rev,
        })
    }
}

struct ClientLocalState {
    kernel: FabricCoreKernel,
    custody: OscCustodyStore,
    transfer: BaoTransferEngine,
    local_kem_ek: MlKemEncapsKey,
    addr: SocketAddr,
    invite_psk: InvitePsk32,
    quarantine_shareable_invites: InboundInviteQuarantine,
    linked_peer_roots: BTreeSet<RootId>,
    peer_active_contact_roots: HashMap<RootId, Vec<RootId>>,
    known_cas_cids: Arc<StdMutex<BTreeSet<CasCid>>>,
    durability: Option<Arc<dyn DurabilityPort>>,
}

/// Non-P2P client-server [`SpacetimeBackend`] connected to [`SpacetimeHubServer`].
#[derive(Clone)]
pub struct ClientServerSpacetimeBackend {
    hub: Arc<SpacetimeHubServer>,
    state: Arc<StdMutex<ClientLocalState>>,
    network_trust: Arc<EigenTrustNetworkPort>,
    blobs: MycblobStreamer,
    known_cas_cids: Arc<StdMutex<BTreeSet<CasCid>>>,
    events_tx: broadcast::Sender<FabricEvent>,
    records_revision: Arc<AtomicU64>,
    trace_sink_slot: Arc<StdMutex<Option<Arc<FabricTraceSink>>>>,
}

impl ClientServerSpacetimeBackend {
    /// Connect a fresh client node with `handle` to `hub` using an isolated temporary vault directory.
    pub fn connect(hub: Arc<SpacetimeHubServer>, handle: &FabricHandle) -> Result<Arc<Self>, UiError> {
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("hub")?)?;
        Self::connect_internal(hub, dir.clone(), handle, Some(dir))
    }

    /// Connect a persistent client node with `handle` to `hub` backed by `.mycenc` files in `dir`.
    pub fn connect_in_dir(hub: Arc<SpacetimeHubServer>, dir: &VaultDirPath, handle: &FabricHandle) -> Result<Arc<Self>, UiError> {
        Self::connect_internal(hub, dir.clone(), handle, None)
    }

    fn connect_internal(
        hub: Arc<SpacetimeHubServer>, vault_dir: VaultDirPath, initial_handle: &FabricHandle,
        temp_cleanup_dir: Option<VaultDirPath>,
    ) -> Result<Arc<Self>, UiError> {
        vault_dir.ensure_dir_exists()?;
        let BootIdentityMaterial {
            device_id,
            device_sig_vk,
            device_sig_sk,
            loaded_id,
            is_fresh_id: is_fresh,
            local_recovery_secret,
        } = load_or_create_boot_identity_material(&vault_dir, initial_handle)?;
        let (local_kem_ek, local_kem_dk) = generate_suite03_kem_from_sig_sk(&device_sig_sk)?;
        let default_invite_psk = InvitePsk32::from_raw_bytes(derive_standing_invite_psk_from_sig_sk(device_sig_sk.as_bytes()));

        let local_root_id = loaded_id.root_id;
        let local_suite03_sk = MlDsaSigningKey::try_from_slice(&loaded_id.suite03_sk)?;
        let local_handle = loaded_id.handle.clone();
        let vault = FabricVaultController::boot_daemon_only(&vault_dir, local_root_id)?;
        let vault_key = fabric_vault_aead_key(&local_suite03_sk);
        let is_persistent = temp_cleanup_dir.is_none();
        let boot_vault = load_vault_and_open_chained_wal::<PersistedFabricVault, _>(
            &vault_dir,
            HUB_FABRIC_STATE_FILE,
            HUB_STATE_MAGIC,
            HUB_STATE_AAD,
            MAX_HUB_STATE_PERSIST_BYTES,
            HUB_FABRIC_WAL_FILE,
            WalKeyDomain::HubClient,
            &vault_key,
            if is_fresh { IdentityFreshness::Fresh } else { IdentityFreshness::Existing },
            |p| p.version,
        );
        let port = {
            let mut hi = hub.inner.lock().map_err(|_| UiError::LiveMesh("hub mutex poisoned".into()))?;
            let p = hi.next_port;
            hi.next_port = hi.next_port.saturating_add(1);
            p
        };
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (events_tx, _) = broadcast::channel(512);
        let blobs = if is_persistent {
            MycblobStreamer::with_shared_store_and_persistent_cas(
                &hub.blobs,
                vault_dir.as_path().join("hub_cas_store"),
                *vault_key.as_bytes(),
            )?
        } else {
            hub.blobs.clone()
        };
        let HydratedEngineCore {
            kernel,
            mut custody,
            transfer,
            network_trust,
            records_revision,
            trace_sink_slot,
            replayed_custodians,
            peer_active_contact_roots,
            ..
        } = hydrate_persisted_fabric_engine(
            HydrateEngineParams {
                vault_dir,
                temp_cleanup_dir,
                vault,
                device_id,
                device_sig_vk: device_sig_vk.clone(),
                local_kem_ek: local_kem_ek.clone(),
                local_kem_pair: Some((local_kem_ek.clone(), local_kem_dk)),
                loaded_id,
                local_recovery_secret,
                local_cap_rights: CapabilityRights::primary_device(),
                local_posture_tier: AttestationPosture::hardware_tee(),
                blobs: blobs.clone(),
            },
            boot_vault.persisted,
            boot_vault.replayed_wal_entries,
        )?;
        for ccap in replayed_custodians {
            let now_s = kernel.spacetime_now_s();
            let _ = custody.admit_cloaked_custody_capsule(ccap, now_s);
        }
        let local_device_manifest = kernel.local_device_manifest().clone();
        let policy_snap = kernel.scope_policy().clone();
        let invite_psk = kernel.active_invite_psk().cloned().unwrap_or(default_invite_psk);
        let display_name_hint = DisplayNameHint::from_display_name(&kernel.local_display_name);
        let known_cas_cids = Arc::new(StdMutex::new(kernel.known_cas_cids().clone()));
        let linked_peer_roots: BTreeSet<RootId> = peer_active_contact_roots
            .keys()
            .copied()
            .chain(policy_snap.close_contact_roots.iter().copied())
            .chain(policy_snap.soft_bridge_roots.iter().copied())
            .filter(|&r| r != local_root_id && !policy_snap.blocked_roots.contains(&r) && !policy_snap.revoked_roots.contains(&r))
            .take(MAX_CONTACT_POLICY_SET_ENTRIES)
            .collect();
        let seeded_standing_contacts: BTreeSet<RootId> =
            linked_peer_roots.iter().copied().filter(|r| !policy_snap.soft_bridge_roots.contains(r)).collect();

        let mut st = ClientLocalState {
            kernel,
            custody,
            transfer,
            local_kem_ek: local_kem_ek.clone(),
            addr,
            invite_psk: invite_psk.clone(),
            quarantine_shareable_invites: InboundInviteQuarantine::AcceptAsStanding,
            linked_peer_roots,
            peer_active_contact_roots,
            known_cas_cids: Arc::clone(&known_cas_cids),
            durability: Some(boot_vault.wal_port as Arc<dyn DurabilityPort>),
        };
        if boot_vault.needs_initial_checkpoint {
            persist_hub_client_state(&mut st);
        }
        let state = Arc::new(StdMutex::new(st));
        let (existing_peer_manifests, existing_commits, peer_clients) = {
            let mut hi = hub.inner.lock().map_err(|_| UiError::LiveMesh("hub mutex poisoned".into()))?;
            let existing_peer_manifests: Vec<SignedDeviceManifest> = hi
                .device_manifests
                .iter()
                .filter(|&(&rid, _)| rid != local_root_id)
                .map(|(_, m)| m.clone())
                .collect();
            let existing_commits: Vec<SignedScopeEpochCommit> = hi
                .scope_commits
                .iter()
                .filter(|(sid, _)| hi.explicit_scope_members.get(*sid).is_some_and(|m| m.contains(&local_root_id)))
                .flat_map(|(_, list)| list.iter().cloned())
                .collect();
            let peer_clients: Vec<HubClientProfile> = hi.clients.values().cloned().collect();
            bounded_hash_map_insert(
                &mut hi.device_manifests,
                local_root_id,
                local_device_manifest.clone(),
                TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS),
                None,
            );
            hi.insert_ticket_bounded(
                device_id,
                LivePairTicket {
                    udp_addr: addr.to_string(),
                    peer_id: device_id.as_bytes().to_vec(),
                    handle: local_handle.as_str().to_string(),
                    display_name: display_name_hint.as_ref().map_or_else(String::new, |d| d.as_str().to_string()),
                    ek_blake3_pin: local_kem_ek.blake3_pin().into_bytes().to_vec(),
                    invite_psk: invite_psk.as_bytes().to_vec(),
                    candidates: Vec::new(),
                    bridges: Vec::new(),
                },
            );
            hi.insert_client_bounded(
                device_id,
                HubClientProfile {
                    device_id,
                    root_id: local_root_id,
                    sig_vk: device_sig_vk,
                    addr,
                    standing_contacts: seeded_standing_contacts,
                    close_contact_roots: policy_snap.close_contact_roots,
                    soft_bridge_roots: policy_snap.soft_bridge_roots,
                    blocked_roots: policy_snap.blocked_roots,
                    revoked_roots: policy_snap.revoked_roots,
                    active_invite_psk: invite_psk,
                    quarantine_shareable_invites: InboundInviteQuarantine::AcceptAsStanding,
                    display_name_hint,
                    local_state: Arc::downgrade(&state),
                    events_tx: events_tx.clone(),
                },
            );
            (existing_peer_manifests, existing_commits, peer_clients)
        };
        if (!existing_peer_manifests.is_empty() || !existing_commits.is_empty())
            && let Ok(mut g) = state.lock()
        {
            sync_manifests_and_commits_into_client(&existing_peer_manifests, &existing_commits, &mut g, &events_tx);
        }
        if let Ok(vm) = VerifiedDeviceManifest::verify(local_device_manifest) {
            for pc in peer_clients {
                if let Some(la) = pc.local_state.upgrade()
                    && let Ok(mut pg) = la.lock()
                {
                    let (_, _, fx) = pg.kernel.cache_and_merge_verified_manifest(&vm);
                    consume_hub_side_effects(&mut pg, fx, &pc.events_tx);
                }
            }
        }
        if let Ok(mut hi) = hub.inner.lock() {
            if let Ok(mut g) = state.lock() {
                refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
            }
            let client_arcs: Vec<Arc<StdMutex<ClientLocalState>>> = hi
                .clients
                .values()
                .filter_map(|c| c.local_state.upgrade())
                .collect();
            for arc in client_arcs {
                if let Ok(mut pg) = arc.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut pg);
                }
            }
        }
        Ok(Arc::new(Self { hub, state, network_trust, blobs, known_cas_cids, events_tx, records_revision, trace_sink_slot }))
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, ClientLocalState>, UiError> {
        self.state.lock().map_err(|_| UiError::LiveMesh("mutex poisoned".into()))
    }

    fn lock_hub(&self) -> Result<std::sync::MutexGuard<'_, HubInner>, UiError> {
        self.hub.inner.lock().map_err(|_| UiError::LiveMesh("hub mutex poisoned".into()))
    }

    fn sync_catchup_from_hub(&self) {
        if let (Ok(mut hi), Ok(g)) = (self.hub.inner.lock(), self.state.lock()) {
            let (did, rid) = (g.kernel.local_peer_id, g.kernel.local_root_id);
            drop(g);
            catchup_client_in_hub_locked(&mut hi, did, rid, EmitFabricEvents::Emit);
        }
    }

    fn refresh_hub_recovery_anchor_if_dirty(&self) {
        let needs_refresh = self.state.lock().is_ok_and(|g| {
            g.kernel.is_anchor_dirty() && g.kernel.local_recovery_secret.is_some()
        });
        if !needs_refresh {
            return;
        }
        if let (Ok(mut hi), Ok(mut g)) = (self.hub.inner.lock(), self.state.lock()) {
            refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
        }
    }

    fn prepare_recovery_backup(
        &self, rotation: RecoveryRotationPolicy, bump_rev: BackupRevisionBump,
    ) -> Result<(RecoveryCode, ScopeId, BackupRevision, PeerCount), UiError> {
        let local_did = self.lock_state()?.kernel.local_peer_id;
        let (extra_pair_roots, friend_uris) = {
            let hi = self.lock_hub()?;
            collect_hub_friend_uris(&hi, local_did)
        };
        let (code, rec_scope, rev, tickets_count, anchor) = {
            let mut g = self.lock_state()?;
            let (secret, _, fx) = g.kernel.ensure_or_rotate_recovery_secret(rotation)?;
            if matches!(bump_rev, BackupRevisionBump::Increment) {
                g.kernel.local_backup_revision = g.kernel.local_backup_revision.saturating_add(BackupRevision::new(1));
            }
            let (rec_scope, _) = ScopeId::self_recovery(&secret);
            let anchor = g.kernel.build_identity_anchor(friend_uris, &extra_pair_roots);
            g.kernel.mark_anchor_flushed();
            consume_hub_side_effects(&mut g, fx, &self.events_tx);
            persist_hub_client_state(&mut g);
            let tickets_count = PeerCount::new(anchor.friend_ticket_uris.len().max(1));
            (RecoveryCode::encode_from_secret(&secret), rec_scope, g.kernel.local_backup_revision, tickets_count, anchor)
        };
        bounded_hash_map_insert(&mut self.lock_hub()?.recovery_anchors, rec_scope, anchor, TableSlotCap::new(MAX_HUB_TICKETS), None);
        Ok((code, rec_scope, rev, tickets_count))
    }

    fn commit_local_write(
        &self, auth_rec: AuthorizedRecord, cap: SpacetimeCapsule, fx: KernelSideEffects, edit_kind: RecordEditKind,
        payload_bytes: ByteCount, custody_targets: Vec<RootId>, custody_ack: CustodyAckTracking,
    ) -> Result<FabricRecord, UiError> {
        {
            let mut g = self.lock_state()?;
            consume_hub_side_effects(&mut g, fx, &self.events_tx);
            let rec = auth_rec.record();
            g.kernel.emit_record_sealed_trace(
                rec.scope_id,
                rec.entity_id,
                edit_kind,
                payload_bytes,
                PeerCount::ZERO,
                PeerCount::new(custody_targets.len()),
            );
        }
        let ret_rec = auth_rec.record().clone();
        let mut hi = self.lock_hub()?;
        publish_and_fanout_in_hub_locked(&mut hi, auth_rec, cap, custody_targets, custody_ack);
        if let Ok(mut g) = self.state.lock() {
            refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
        }
        Ok(ret_rec)
    }
}

#[derive(Clone, Copy)]
enum BackupRevisionBump {
    Preserve,
    Increment,
}

impl SpacetimeBackend for ClientServerSpacetimeBackend {
    fn local_peer_id(&self) -> DeviceId {
        self.state.lock().map_or(DeviceId::zero(), |g| g.kernel.local_peer_id)
    }

    fn local_root_id(&self) -> BoxFuture<'_, RootId> {
        Box::pin(async move { self.state.lock().map_or(RootId::zero(), |g| g.kernel.local_root_id) })
    }

    fn local_handle(&self) -> BoxFuture<'_, FabricHandle> {
        Box::pin(async move { self.state.lock().map(|g| g.kernel.local_handle.clone()).unwrap_or_default() })
    }

    fn identity_snapshot(&self) -> BoxFuture<'_, FabricIdentitySnapshot> {
        Box::pin(async move {
            let g = self.state.lock().expect("client state poisoned");
            let beacon = L2CustodyBeacon64 {
                cap_flags: 0,
                aperture_k: 0,
                iblt_root_8b: [0u8; 8],
                locus_prefix_4b: core::array::from_fn(|i| g.kernel.local_peer_id.as_bytes()[i]),
                unicast_port: g.addr.port(),
                mailbox_bloom_40b: [0u8; 40],
            };
            g.kernel.build_identity_snapshot(EpochNum::new(1), g.addr, g.addr, Vec::new(), beacon)
        })
    }

    fn update_local_profile_metadata(&self, meta: LocalProfileMetadata) -> BoxFuture<'_, Result<ProfileRevision, UiError>> {
        Box::pin(async move {
            let (did, rid, rev, handle, display_name_hint) = {
                let mut g = self.lock_state()?;
                let rev = g.kernel.apply_local_profile_metadata(meta)?;
                let fx = g.kernel.mark_anchor_dirty_explicit();
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
                let hint = DisplayNameHint::from_display_name(&g.kernel.local_display_name);
                (g.kernel.local_peer_id, g.kernel.local_root_id, rev, g.kernel.local_handle.clone(), hint)
            };
            if let Ok(mut hi) = self.hub.inner.lock() {
                if let Some(t) = hi.tickets.get_mut(&did) {
                    t.handle = handle.as_str().to_string();
                    t.display_name = display_name_hint.as_ref().map_or_else(String::new, |d| d.as_str().to_string());
                }
                if let Some(c) = hi.clients.get_mut(&did) {
                    c.display_name_hint = display_name_hint;
                }
                if let Ok(mut g) = self.state.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                let notify_txs: Vec<_> = hi
                    .clients
                    .values()
                    .filter(|c| c.device_id != did && (c.standing_contacts.contains(&rid) || c.root_id == rid))
                    .map(|c| c.events_tx.clone())
                    .collect();
                for tx in notify_txs {
                    let _ = tx.send(FabricEvent::PresenceChanged);
                    let _ = tx.send(FabricEvent::ContactsChanged);
                }
            }
            Ok(rev)
        })
    }

    fn set_local_display_name(&self, name: DisplayNameHint) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let did = match self.state.lock() {
                Ok(mut g) => {
                    g.kernel.set_local_display_name(name.clone());
                    g.kernel.local_peer_id
                }
                Err(_) => return,
            };
            if let Ok(mut hi) = self.hub.inner.lock() {
                if let Some(t) = hi.tickets.get_mut(&did) {
                    t.display_name = name.as_str().to_string();
                }
                if let Some(c) = hi.clients.get_mut(&did) {
                    c.display_name_hint = Some(name);
                }
            }
        })
    }

    fn export_portable_backup<'a>(
        &'a self, passphrase: &'a BackupPassphrase,
    ) -> BoxFuture<'a, Result<OpaqueRecordPayload, UiError>> {
        Box::pin(async move {
            let (vault_data, opened_base, cids) = {
                let mut g = self.lock_state()?;
                let cloned_cids = g.known_cas_cids.lock().ok().map(|c| c.clone());
                if let Some(c) = cloned_cids {
                    g.kernel.set_known_cas_cids(c);
                }
                let snap = g.kernel.export_persisted_vault(
                    &g.custody,
                    Vec::new(),
                    RelayClearPolicy::PreserveOrReplace,
                    Vec::new(),
                    g.peer_active_contact_roots.iter().map(|(&r, f)| (r, f.clone())).collect(),
                );
                let cids: Vec<CasCid> = g.kernel.known_cas_cids().iter().copied().collect();
                let opened_base = g.kernel.build_opened_portable_backup(OpaqueRecordPayload::default(), Vec::new());
                (snap, opened_base, cids)
            };
            let mut vault_cbor = zeroize::Zeroizing::new(Vec::with_capacity(8192));
            ciborium::into_writer(&vault_data, &mut *vault_cbor)
                .map_err(|e| UiError::InvalidIpcRequest(format!("encode hub vault backup CBOR: {e}")))?;
            export_portable_backup_from_parts(opened_base, OpaqueRecordPayload::from_slice(&vault_cbor), cids, &self.blobs, passphrase).await
        })
    }

    fn get_recovery_code_info(
        &self, rotation: RecoveryRotationPolicy,
    ) -> BoxFuture<'_, Result<(RecoveryCode, ScopeId, BackupRevision), UiError>> {
        Box::pin(async move {
            let (code, rec_scope, rev, _) = self.prepare_recovery_backup(rotation, BackupRevisionBump::Preserve)?;
            Ok((code, rec_scope, rev))
        })
    }

    fn publish_identity_backup(
        &self, rotation: RecoveryRotationPolicy,
    ) -> BoxFuture<'_, Result<(RecoveryCode, ScopeId, BackupRevision, PeerCount), UiError>> {
        Box::pin(async move { self.prepare_recovery_backup(rotation, BackupRevisionBump::Increment) })
    }

    fn restore_identity_backup<'a>(
        &'a self, recovery_code: &'a RecoveryCode, device_label: Option<DeviceLabel>,
    ) -> BoxFuture<'a, Result<(RootId, FabricHandle, BackupRevision), UiError>> {
        Box::pin(async move {
            let secret = recovery_code.decode_secret()?;
            let (rec_scope, _) = ScopeId::self_recovery(&secret);
            let anchor = self
                .lock_hub()?
                .recovery_anchors
                .get(&rec_scope)
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest("recovery anchor not found on hub".into()))?;
            let (did, old_rid, new_rid, handle, rev, updated_manifest, ticket_uris) = {
                let mut g = self.lock_state()?;
                let old_rid = g.kernel.local_root_id;
                let (signed, _mcap, fx) = g.kernel.adopt_recovered_identity(anchor.clone(), device_label)?;
                save_recovery_secret(&g.kernel.vault_dir, &secret)?;
                g.kernel.local_recovery_secret = Some(secret.clone());
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
                (
                    g.kernel.local_peer_id,
                    old_rid,
                    g.kernel.local_root_id,
                    g.kernel.local_handle.clone(),
                    g.kernel.local_backup_revision,
                    signed,
                    anchor.friend_ticket_uris.clone(),
                )
            };
            let friend_pids: Vec<DeviceId> = ticket_uris
                .iter()
                .filter_map(|u| u.decode_ticket().ok())
                .map(|t| DeviceId::from_raw_bytes(t.peer_id_array()))
                .filter(|&pid| pid != did)
                .collect();
            let siblings_to_persist = {
                let mut hi = self.lock_hub()?;
                let siblings = sync_sibling_manifests_locked(&mut hi, new_rid, did, &updated_manifest, None);
                if let Some(c) = hi.clients.get_mut(&did) {
                    c.root_id = new_rid;
                }
                if let Some(t) = hi.tickets.get_mut(&did) {
                    t.handle = handle.as_str().to_string();
                }
                let mut existing_friends: BTreeSet<RootId> = hi
                    .clients
                    .values()
                    .filter(|c| c.root_id == new_rid)
                    .flat_map(|c| c.standing_contacts.iter().copied())
                    .collect();
                for fpid in friend_pids {
                    if let Some(fc) = hi.clients.get_mut(&fpid) {
                        if fc.root_id != new_rid {
                            bounded_btree_set_insert(&mut fc.standing_contacts, new_rid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                            existing_friends.insert(fc.root_id);
                        }
                    }
                }
                if let Some(c) = hi.clients.get_mut(&did) {
                    for fr in existing_friends {
                        bounded_btree_set_insert(&mut c.standing_contacts, fr, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                    }
                }
                if old_rid != new_rid {
                    hi.clients.values_mut().for_each(|c| {
                        c.standing_contacts.remove(&old_rid);
                    });
                }
                if let Ok(mut g) = self.state.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                hi.clients.values().filter(|c| c.root_id == new_rid || c.standing_contacts.contains(&new_rid)).for_each(|c| {
                    let _ = c.events_tx.send(FabricEvent::ConstellationChanged);
                });
                catchup_client_in_hub_locked(&mut hi, did, new_rid, EmitFabricEvents::Silent);
                hi.bump_records_rev();
                siblings
            };
            persist_upgraded_siblings(&siblings_to_persist);
            let _ = self.events_tx.send(FabricEvent::ConstellationChanged);
            Ok((new_rid, handle, rev))
        })
    }

    fn provision_device(&self, req: ProvisionDeviceRequest) -> BoxFuture<'_, Result<ManifestEpoch, UiError>> {
        Box::pin(async move {
            let (ldid, lrid, new_epoch, signed_manifest) = {
                let mut g = self.lock_state()?;
                let (signed, _cap, _, fx) = g.kernel.provision_device(req)?;
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
                (g.kernel.local_peer_id, g.kernel.local_root_id, ManifestEpoch::new(signed.epoch), signed)
            };
            let siblings_to_persist = if let Ok(mut hi) = self.hub.inner.lock() {
                let siblings = sync_sibling_manifests_locked(&mut hi, lrid, ldid, &signed_manifest, None);
                if let Ok(mut g) = self.state.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                hi.clients.values().for_each(|c| {
                    let _ = c.events_tx.send(FabricEvent::ConstellationChanged);
                });
                hi.bump_records_rev();
                siblings
            } else {
                Vec::new()
            };
            persist_upgraded_siblings(&siblings_to_persist);
            Ok(new_epoch)
        })
    }

    fn revoke_device(
        &self, target_device_id: DeviceId, active_explicit_scopes: Vec<(ScopeId, Vec<RootId>)>,
    ) -> BoxFuture<'_, Result<ManifestEpoch, UiError>> {
        Box::pin(async move {
            let scopes_copy: Vec<ScopeId> = active_explicit_scopes.iter().map(|&(s, _)| s).collect();
            let (ldid, lrid, new_epoch, signed_manifest, local_commits) = {
                let mut g = self.lock_state()?;
                let (signed, _mcap, _ccaps, fx) = g.kernel.revoke_device(target_device_id, active_explicit_scopes)?;
                let commits: Vec<(ScopeId, Vec<SignedScopeEpochCommit>)> = scopes_copy
                    .iter()
                    .filter_map(|sid| g.kernel.scope_commits.get(sid).cloned().map(|c| (*sid, c)))
                    .collect();
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
                (g.kernel.local_peer_id, g.kernel.local_root_id, ManifestEpoch::new(signed.epoch), signed, commits)
            };
            let siblings_to_persist = if let Ok(mut hi) = self.hub.inner.lock() {
                let target_root = RootId::from_raw_bytes(*target_device_id.as_bytes());
                bounded_hash_set_insert(&mut hi.revoked_devices, target_device_id, TableSlotCap::new(MAX_HUB_REVOKED_DEVICES));
                let siblings = sync_sibling_manifests_locked(&mut hi, lrid, ldid, &signed_manifest, Some(target_root));
                if let Some(target_c) = hi.clients.get_mut(&target_device_id) {
                    bounded_hash_set_insert(&mut target_c.revoked_roots, target_root, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                    target_c.standing_contacts.clear();
                }
                hi.clients.values_mut().for_each(|c| {
                    bounded_hash_set_insert(&mut c.revoked_roots, target_root, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                });
                for sid in scopes_copy {
                    if let Some(members) = hi.explicit_scope_members.get_mut(&sid) {
                        members.remove(&target_root);
                    }
                }
                for (sid, commits) in local_commits {
                    for commit in commits {
                        record_and_fanout_hub_scope_commit_locked(&mut hi, sid, ldid, commit);
                    }
                }
                if let Ok(mut g) = self.state.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                hi.clients.values().for_each(|c| {
                    let _ = c.events_tx.send(FabricEvent::ConstellationChanged);
                });
                hi.bump_records_rev();
                siblings
            } else {
                Vec::new()
            };
            persist_upgraded_siblings(&siblings_to_persist);
            Ok(new_epoch)
        })
    }

    fn is_device_revoked(&self, device_id: DeviceId) -> BoxFuture<'_, RevocationStatus> {
        Box::pin(async move {
            let as_root = RootId::from_raw_bytes(*device_id.as_bytes());
            let local_rev = self
                .state
                .lock()
                .map(|g| {
                    g.kernel.is_revoked_root(as_root) || g.kernel.local_device_manifest().is_device_revoked(device_id.as_bytes())
                })
                .unwrap_or(false);
            let hub_rev = self.hub.inner.lock().map(|hi| hi.revoked_devices.contains(&device_id)).unwrap_or(false);
            if local_rev || hub_rev { RevocationStatus::Revoked } else { RevocationStatus::Active }
        })
    }

    fn vault_unlock<'a>(
        &'a self, passphrase: &'a VaultPassphrase,
    ) -> BoxFuture<'a, Result<(RecordCount, Vec<OpaqueRecordPayload>), UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            g.kernel.vault.unlock(passphrase)
        })
    }

    fn vault_lock(&self) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            g.kernel.vault.lock_on_screen_off();
            Ok(())
        })
    }

    fn set_record_admission_hook(&self, hook: Arc<dyn RecordAdmissionHook>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                g.kernel.admission_hook = hook;
            }
        })
    }

    fn ensure_deterministic_scope(
        &self, scope_id: ScopeId, shared_secret: DeterministicEpochSeed, writers: Vec<RootId>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut had_fx = false;
            if let Ok(mut g) = self.state.lock() {
                let scope_was_new = !g.kernel.has_scope_ratchet(scope_id);
                let fx = g.kernel.ensure_deterministic_scope(scope_id, &shared_secret, &writers);
                had_fx = scope_was_new || !fx.is_empty();
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                if had_fx {
                    persist_hub_client_state(&mut g);
                }
                g.kernel.bump_records_revision();
            }
            if had_fx {
                self.refresh_hub_recovery_anchor_if_dirty();
            }
        })
    }

    fn ensure_explicit_ratchet_scope(
        &self, scope_id: ScopeId, members: Vec<RootId>, newly_revoked: Vec<RootId>,
    ) -> BoxFuture<'_, Result<ExplicitScopeChanged, UiError>> {
        Box::pin(async move {
            let (ldid, lrid) = {
                let g = self.lock_state()?;
                (g.kernel.local_peer_id, g.kernel.local_root_id)
            };
            let mut next_set: BTreeSet<RootId> = members
                .into_iter()
                .filter(|m| !newly_revoked.contains(m))
                .take(MAX_CONTACT_POLICY_SET_ENTRIES)
                .collect();
            if !newly_revoked.contains(&lrid) {
                bounded_btree_set_insert(&mut next_set, lrid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
            }
            let (hub_changed, member_manifests) = {
                let hi = self.lock_hub()?;
                let changed = hi.explicit_scope_members.get(&scope_id) != Some(&next_set);
                let manifests: Vec<SignedDeviceManifest> = next_set
                    .iter()
                    .chain(newly_revoked.iter())
                    .filter(|&&r| r != lrid)
                    .filter_map(|r| hi.device_manifests.get(r).cloned())
                    .collect();
                (changed, manifests)
            };
            let members_vec: Vec<RootId> = next_set.iter().copied().collect();
            let (changed, latest_commit) = {
                let mut g = self.lock_state()?;
                sync_manifests_and_commits_into_client(&member_manifests, &[], &mut g, &self.events_tx);
                let (changed, _, _, fx) = g.kernel.ensure_explicit_ratchet_scope(scope_id, &members_vec, &newly_revoked)?;
                if changed.is_changed() {
                    consume_hub_side_effects(&mut g, fx, &self.events_tx);
                    g.kernel.bump_records_revision();
                    persist_hub_client_state(&mut g);
                    let commit = g.kernel.scope_commits.get(&scope_id).and_then(|l| l.last()).cloned();
                    (ExplicitScopeChanged::RotatedOrUpdated, commit)
                } else if hub_changed {
                    let reason = if newly_revoked.is_empty() {
                        mycelium_caps::ScopeEpochReason::MemberAdd
                    } else {
                        mycelium_caps::ScopeEpochReason::MemberRemove
                    };
                    let commit = g.kernel.rotate_explicit_pq_scope(scope_id, reason, &members_vec, &newly_revoked)?;
                    g.kernel.bump_records_revision();
                    persist_hub_client_state(&mut g);
                    (ExplicitScopeChanged::RotatedOrUpdated, Some(commit))
                } else {
                    (ExplicitScopeChanged::Unchanged, None)
                }
            };
            if changed.is_changed() || hub_changed {
                let mut hi = self.lock_hub()?;
                bounded_hash_map_insert(
                    &mut hi.explicit_scope_members,
                    scope_id,
                    next_set.clone(),
                    TableSlotCap::new(MAX_KERNEL_SCOPE_COMMIT_SCOPES),
                    None,
                );
                if let Some(commit) = latest_commit {
                    record_and_fanout_hub_scope_commit_locked(&mut hi, scope_id, ldid, commit);
                }
                let targets: Vec<_> =
                    hi.clients.values().filter(|c| next_set.contains(&c.root_id)).map(|c| (c.device_id, c.root_id)).collect();
                for (did, rid) in targets {
                    catchup_client_in_hub_locked(&mut hi, did, rid, EmitFabricEvents::Emit);
                }
                if let Ok(mut g) = self.state.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                hi.bump_records_rev();
            }
            Ok(changed)
        })
    }

    fn is_root_authorized_in_scope(&self, scope_id: ScopeId, root_id: RootId) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            if let Ok(hi) = self.hub.inner.lock()
                && let Some(set) = hi.explicit_scope_members.get(&scope_id)
            {
                return set.contains(&root_id);
            }
            self.state.lock().is_ok_and(|g| g.kernel.is_root_authorized_in_scope(scope_id, root_id))
        })
    }

    fn put_record(&self, req: PutRecordRequest) -> BoxFuture<'_, Result<FabricRecord, UiError>> {
        Box::pin(async move {
            if req.policy == ScopePolicy::ExplicitRatchetMembers {
                let (member_ok, commits_for_me, manifests_for_me) = {
                    let lrid = self.lock_state()?.kernel.local_root_id;
                    let hi = self.lock_hub()?;
                    let ok = hi.explicit_scope_members.get(&req.scope_id).is_some_and(|m| m.contains(&lrid));
                    let commits = hi.scope_commits.get(&req.scope_id).cloned().unwrap_or_default();
                    let manifests: Vec<_> = hi.device_manifests.values().cloned().collect();
                    (ok, commits, manifests)
                };
                if !member_ok {
                    return Err(UiError::InvalidIpcRequest("ExplicitRatchetMembers scope requires initialized membership".into()));
                }
                if let Ok(mut g) = self.state.lock() {
                    sync_manifests_and_commits_into_client(&manifests_for_me, &commits_for_me, &mut g, &self.events_tx);
                }
            }
            let (auth_rec, stored, fx) = {
                let mut g = self.lock_state()?;
                let (auth_rec, stored, _old_digest, fx) = g.kernel.execute_local_put(&req)?;
                (auth_rec, stored, fx)
            };
            self.commit_local_write(
                auth_rec,
                stored,
                fx,
                req.edit_kind,
                req.payload.len_bytes(),
                req.custody_targets,
                req.custody_ack,
            )
        })
    }

    fn delete_record(
        &self, scope_id: ScopeId, entity_id: EntityId, parent_fold: ParentFold, policy: ScopePolicy, custody_targets: Vec<RootId>,
    ) -> BoxFuture<'_, Result<FabricRecord, UiError>> {
        Box::pin(async move {
            self.sync_catchup_from_hub();
            let (auth_rec, tomb, fx) = {
                let mut g = self.lock_state()?;
                let (auth_rec, tomb, _old_digest, fx) =
                    g.kernel.execute_local_delete(scope_id, entity_id, parent_fold, policy)?;
                (auth_rec, tomb, fx)
            };
            self.commit_local_write(
                auth_rec,
                tomb,
                fx,
                RecordEditKind::Edit,
                ByteCount::ZERO,
                custody_targets,
                CustodyAckTracking::Untracked,
            )
        })
    }

    fn get_record(&self, scope_id: ScopeId, entity_id: EntityId) -> BoxFuture<'_, Option<FabricRecord>> {
        Box::pin(async move {
            self.sync_catchup_from_hub();
            self.state.lock().ok().and_then(|g| g.kernel.get_record(scope_id, entity_id))
        })
    }

    fn get_capsule(&self, scope_id: ScopeId, entity_id: EntityId) -> BoxFuture<'_, Option<SpacetimeCapsule>> {
        Box::pin(async move {
            self.sync_catchup_from_hub();
            self.state.lock().ok().and_then(|g| g.kernel.get_capsule(scope_id, entity_id).cloned())
        })
    }

    fn ingest_external_capsule(&self, cap: SpacetimeCapsule) -> BoxFuture<'_, Result<Option<FabricRecord>, UiError>> {
        Box::pin(async move {
            let rec_opt = {
                let mut g = self.lock_state()?;
                let Some((auth_rec, _stored, _old_digest, _wire_bytes, fx)) = g.kernel.ingest_external_capsule(cap)? else {
                    return Ok(None);
                };
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                Some(auth_rec.into_record())
            };
            self.refresh_hub_recovery_anchor_if_dirty();
            if let Some(ref rec) = rec_opt {
                let _ = self.events_tx.send(FabricEvent::RecordIngested { record: rec.clone() });
            }
            Ok(rec_opt)
        })
    }

    fn list_records(&self) -> BoxFuture<'_, Vec<FabricRecord>> {
        Box::pin(async move {
            self.sync_catchup_from_hub();
            self.state.lock().map(|g| g.kernel.list_records()).unwrap_or_default()
        })
    }

    fn records_revision(&self) -> u64 {
        self.records_revision.load(Ordering::Acquire).saturating_add(self.hub.records_rev.load(Ordering::Acquire))
    }

    fn purge_local_records(&self, keys: Vec<(ScopeId, EntityId)>, exclude_entities: Vec<EntityId>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                let fx = g.kernel.purge_local_records(&keys, &exclude_entities);
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
            }
        })
    }

    fn is_custody_acked(&self, entity_id: EntityId) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            if self.state.lock().is_ok_and(|g| g.custody.is_entity_acked(entity_id)) {
                return true;
            }
            self.hub
                .inner
                .lock()
                .map(|hi| hi.records.values().any(|r| r.record.entity_id == entity_id && r.is_custody_acked()))
                .unwrap_or(false)
        })
    }

    fn filter_custody_acked<'a>(&'a self, entity_ids: &'a [EntityId]) -> BoxFuture<'a, Vec<EntityId>> {
        Box::pin(async move {
            let local_acked: HashSet<EntityId> = self
                .state
                .lock()
                .map(|g| entity_ids.iter().copied().filter(|&e| g.custody.is_entity_acked(e)).collect())
                .unwrap_or_default();
            let hub_acked: HashSet<EntityId> = self
                .hub
                .inner
                .lock()
                .map(|hi| {
                    hi.records
                        .values()
                        .filter(|r| r.is_custody_acked() && entity_ids.contains(&r.record.entity_id))
                        .map(|r| r.record.entity_id)
                        .collect()
                })
                .unwrap_or_default();
            entity_ids.iter().copied().filter(|e| local_acked.contains(e) || hub_acked.contains(e)).collect()
        })
    }

    fn acked_custody_entities(&self) -> BoxFuture<'_, Vec<AckedCustodyRecord>> {
        Box::pin(async move {
            let mut by_eid: BTreeMap<EntityId, HlcPhysicalMs> = self
                .state
                .lock()
                .map(|g| g.custody.acked_records_snapshot().into_iter().map(|r| (r.entity_id, r.acked_ms)).collect())
                .unwrap_or_default();
            if let Ok(hi) = self.hub.inner.lock() {
                for r in hi.records.values().filter(|r| r.is_custody_acked()) {
                    by_eid.entry(r.record.entity_id).or_insert(r.record.hlc.physical);
                }
            }
            by_eid.into_iter().map(|(entity_id, acked_ms)| AckedCustodyRecord::new(entity_id, acked_ms)).collect()
        })
    }

    fn blob_streamer(&self) -> &MycblobStreamer {
        &self.blobs
    }

    fn put_blob(&self, filename: &AssetFilename, mime: &MimeType, bytes: &BlobPlaintext) -> Result<MycblobUriString, UiError> {
        register_blob_in_streamer(&self.blobs, filename, mime, bytes)
    }

    fn serve_blob_range(
        &self, bao_root: BaoRoot, filename: &AssetFilename, range_header: &HttpRangeHeader,
    ) -> Result<MycblobResponse, UiError> {
        serve_blob_from_streamer(&self.blobs, bao_root, filename, range_header)
    }

    fn put_cas_blob(&self, mime: &MimeType, plaintext: &BlobPlaintext) -> Result<(CasCid, BaoRoot), UiError> {
        let (cid, bao) = CasStorePort::put_cas_blob(&self.blobs, mime, plaintext)?;
        if let Ok(mut g) = self.known_cas_cids.lock() { bounded_btree_set_insert(&mut g, cid, TableSlotCap::new(MAX_KNOWN_CAS_CIDS)); }
        Ok((cid, bao))
    }

    fn delete_cas_blob(&self, cid: CasCid) -> Result<(), UiError> {
        if let Ok(mut g) = self.known_cas_cids.lock() { g.remove(&cid); }
        CasStorePort::delete_cas_blob(&self.blobs, cid)
    }

    fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, PairTicketUri), UiError>> {
        Box::pin(async move {
            let g = self.lock_state()?;
            let ticket = LivePairTicket {
                udp_addr: g.addr.to_string(),
                peer_id: g.kernel.local_peer_id.as_bytes().to_vec(),
                handle: g.kernel.local_handle.as_str().to_string(),
                display_name: g.kernel.local_display_name.as_str().to_string(),
                ek_blake3_pin: g.local_kem_ek.blake3_pin().into_bytes().to_vec(),
                invite_psk: g.invite_psk.as_bytes().to_vec(),
                candidates: Vec::new(),
                bridges: Vec::new(),
            };
            let uri = PairTicketUri::from_ticket(&ticket)?;
            Ok((ticket, uri))
        })
    }

    fn rotate_standing_invite_psk(&self, new_psk: InvitePsk32) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            let did = {
                let mut g = self.lock_state()?;
                g.invite_psk = new_psk.clone();
                g.kernel.set_active_invite_psk(new_psk.clone());
                persist_hub_client_state(&mut g);
                g.kernel.local_peer_id
            };
            if let Ok(mut hi) = self.hub.inner.lock() {
                if let Some(c) = hi.clients.get_mut(&did) {
                    c.active_invite_psk = new_psk.clone();
                }
                if let Some(t) = hi.tickets.get_mut(&did) {
                    t.invite_psk = new_psk.as_bytes().to_vec();
                }
            }
            Ok(())
        })
    }

    fn set_inbound_invite_quarantine(&self, policy: InboundInviteQuarantine) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let did = match self.state.lock() {
                Ok(mut g) => {
                    g.quarantine_shareable_invites = policy;
                    g.kernel.local_peer_id
                }
                Err(_) => return,
            };
            if let Ok(mut hi) = self.hub.inner.lock()
                && let Some(c) = hi.clients.get_mut(&did)
            {
                c.quarantine_shareable_invites = policy;
            }
        })
    }

    fn promote_peer_to_standing(&self, root_id: RootId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Canonical lock order (`hub.inner` -> `self.state`) with zero unlocked gap.
            let peer_txs = if let Ok(mut hi) = self.hub.inner.lock() {
                let Some((did, local_rid)) = (match self.state.lock() {
                    Ok(mut g) => {
                        if g.kernel.is_blocked_root(root_id) || g.kernel.is_revoked_root(root_id) {
                            None
                        } else {
                            bounded_btree_set_insert(
                                &mut g.linked_peer_roots,
                                root_id,
                                TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                            );
                            g.kernel.remove_soft_bridge_root(root_id);
                            let (did, lrid) = (g.kernel.local_peer_id, g.kernel.local_root_id);
                            if let Some(c) = hi.clients.get_mut(&did)
                                && !c.blocked_roots.contains(&root_id)
                                && !c.revoked_roots.contains(&root_id)
                            {
                                c.soft_bridge_roots.remove(&root_id);
                                bounded_btree_set_insert(
                                    &mut c.standing_contacts,
                                    root_id,
                                    TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                                );
                            }
                            let fx = g.kernel.note_standing_custodians_changed();
                            consume_hub_side_effects(&mut g, fx, &self.events_tx);
                            persist_hub_client_state(&mut g);
                            refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                            Some((did, lrid))
                        }
                    }
                    Err(_) => None,
                }) else {
                    return;
                };
                let peer_clients: Vec<(DeviceId, broadcast::Sender<FabricEvent>)> = hi
                    .clients
                    .iter()
                    .filter(|&(_, c)| c.root_id == root_id)
                    .map(|(&cdid, c)| (cdid, c.events_tx.clone()))
                    .collect();
                hi.bump_records_rev();
                catchup_client_in_hub_locked(&mut hi, did, local_rid, EmitFabricEvents::Emit);
                for (pdid, _) in &peer_clients {
                    catchup_client_in_hub_locked(&mut hi, *pdid, root_id, EmitFabricEvents::Emit);
                }
                peer_clients.into_iter().map(|(_, tx)| tx).collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            for tx in peer_txs {
                let _ = tx.send(FabricEvent::PresenceChanged);
                let _ = tx.send(FabricEvent::ContactsChanged);
            }
            let _ = self.events_tx.send(FabricEvent::PresenceChanged);
            let _ = self.events_tx.send(FabricEvent::ContactsChanged);
        })
    }

    fn connect_pair_ticket<'a>(
        &'a self, ticket: &'a LivePairTicket, mode: PairModeKind,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>> {
        Box::pin(async move {
            let target_did = DeviceId::from_raw_bytes(ticket.peer_id_array());
            let target_did_as_root = RootId::from_raw_bytes(*target_did.as_bytes());
            let (local_did, local_rid) = {
                let g = self.lock_state()?;
                if target_did == g.kernel.local_peer_id {
                    return Err(UiError::InvalidIpcRequest("cannot connect to self".into()));
                }
                if g.kernel.is_blocked_root(target_did_as_root) || g.kernel.is_revoked_root(target_did_as_root) {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings before pairing.".into(),
                    ));
                }
                (g.kernel.local_peer_id, g.kernel.local_root_id)
            };
            let info = {
                let mut hi = self.lock_hub()?;
                if hi.revoked_devices.contains(&target_did) {
                    return Err(UiError::LiveMesh("target device is revoked".into()));
                }
                let target_client = hi
                    .clients
                    .get(&target_did)
                    .ok_or_else(|| UiError::LiveMesh("target peer not registered on hub".into()))?
                    .clone();
                let target_rid = target_client.root_id;
                let local_blocked_target = self.state.lock().is_ok_and(|g| {
                    g.kernel.is_blocked_root(target_rid) || g.kernel.is_revoked_root(target_rid)
                });
                if local_blocked_target {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings before pairing.".into(),
                    ));
                }
                let already_standing = target_client.standing_contacts.contains(&local_rid);
                let ticket_psk = InvitePsk32::from_raw_bytes(ticket.invite_psk_array());
                let matched_standing_psk = ticket_psk == target_client.active_invite_psk;
                if !already_standing && !matched_standing_psk {
                    return Err(UiError::LiveMesh("standing invite_psk authorization failed (invite link rotated)".into()));
                }
                let target_is_soft = crate::verified_kernels::classify_inbound_pair_lease_mode(
                    already_standing,
                    target_client.quarantine_shareable_invites.is_quarantined(),
                    matched_standing_psk,
                    mode.is_soft_bridge(),
                );
                let target_mode = if target_is_soft { PairModeKind::SoftBridge } else { PairModeKind::StandingContact };
                let target_handle = hi.tickets.get(&target_did).map(|t| t.handle.clone()).unwrap_or_default();
                let target_display_name = target_client
                    .display_name_hint
                    .as_ref()
                    .map(|d| d.as_str().to_string())
                    .unwrap_or_else(|| ticket.display_name.clone());
                let info = ConnectedPeerInfo {
                    peer_id: *target_client.device_id.as_bytes(),
                    handle: target_handle,
                    display_name: target_display_name,
                    sig_vk: target_client.sig_vk.as_bytes().to_vec(),
                    udp_addr: target_client.addr.to_string(),
                    root_id: Some(*target_rid.as_bytes()),
                };
                apply_hub_client_link(hi.clients.get_mut(&local_did), target_rid, mode);
                let target_blocked_local = target_client.blocked_roots.contains(&local_rid)
                    || target_client.revoked_roots.contains(&local_rid);
                if !target_blocked_local {
                    apply_hub_client_link(hi.clients.get_mut(&target_did), local_rid, target_mode);
                }
                let local_manifest_opt = hi.device_manifests.get(&local_rid).cloned();
                let target_manifest_opt = hi.device_manifests.get(&target_rid).cloned();
                if let Ok(mut g) = self.state.lock() {
                    if let Some(ref tm) = target_manifest_opt {
                        sync_manifests_and_commits_into_client(std::slice::from_ref(tm), &[], &mut g, &self.events_tx);
                    }
                    apply_local_client_link(&mut g, target_did, target_rid, mode, &self.events_tx);
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                if !target_blocked_local
                    && let Some(t_arc) = target_client.local_state.upgrade()
                    && let Ok(mut tg) = t_arc.lock()
                {
                    if let Some(ref lm) = local_manifest_opt {
                        sync_manifests_and_commits_into_client(std::slice::from_ref(lm), &[], &mut tg, &target_client.events_tx);
                    }
                    apply_local_client_link(&mut tg, local_did, local_rid, target_mode, &target_client.events_tx);
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut tg);
                }
                catchup_client_in_hub_locked(&mut hi, local_did, local_rid, EmitFabricEvents::Emit);
                if !target_blocked_local {
                    catchup_client_in_hub_locked(&mut hi, target_did, target_rid, EmitFabricEvents::Emit);
                    let _ = target_client.events_tx.send(FabricEvent::PresenceChanged);
                    let _ = target_client.events_tx.send(FabricEvent::ContactsChanged);
                }
                hi.bump_records_rev();
                info
            };
            let _ = self.events_tx.send(FabricEvent::PresenceChanged);
            let _ = self.events_tx.send(FabricEvent::ContactsChanged);
            Ok(info)
        })
    }

    fn spawn_dial_ticket(&self, ticket: LivePairTicket, mode: PairModeKind) {
        let temp = self.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = temp.connect_pair_ticket(&ticket, mode).await;
            });
        }
    }

    fn export_friend_ticket_uris(&self) -> BoxFuture<'_, Vec<PairTicketUri>> {
        Box::pin(async move {
            let Ok(g) = self.state.lock() else {
                return Vec::new();
            };
            let local_did = g.kernel.local_peer_id;
            drop(g);
            let Ok(hi) = self.hub.inner.lock() else {
                return Vec::new();
            };
            collect_hub_friend_uris(&hi, local_did).1
        })
    }

    fn persisted_standing_friend_seeds(&self) -> BoxFuture<'_, Vec<super::port::PersistedStandingFriendSeed>> {
        Box::pin(async move {
            let uris = self.export_friend_ticket_uris().await;
            let Ok(g) = self.state.lock() else { return Vec::new(); };
            let local_pid = g.kernel.local_peer_id;
            let local_rid = g.kernel.local_root_id;
            uris.into_iter()
                .filter_map(|uri| {
                    let t = uri.decode_ticket().ok()?;
                    let pid = DeviceId::from_raw_bytes(t.peer_id_array());
                    let pid_as_root = RootId::from_raw_bytes(*pid.as_bytes());
                    if pid == local_pid || g.kernel.is_blocked_root(pid_as_root) || g.kernel.is_revoked_root(pid_as_root) {
                        return None;
                    }
                    let root_opt = g.kernel.find_manifest_root_for_device(pid);
                    if let Some(rid) = root_opt
                        && (rid == local_rid || g.kernel.is_blocked_root(rid) || g.kernel.is_revoked_root(rid))
                    {
                        return None;
                    }
                    let handle = FabricHandle::normalize(&t.handle).ok();
                    let display_name_hint = DisplayNameHint::from_untrusted_opt(&t.display_name);
                    Some(super::port::PersistedStandingFriendSeed {
                        root_id: root_opt,
                        device_id: pid,
                        handle,
                        display_name_hint,
                        ticket_uri: Some(uri),
                    })
                })
                .collect()
        })
    }

    fn disconnect_or_purge_peer(&self, peer_id: DeviceId, disposition: PurgeDisposition) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (local_did, local_rid) = {
                let g = self.state.lock().expect("client state poisoned");
                (g.kernel.local_peer_id, g.kernel.local_root_id)
            };
            let target_rid_opt = if let Ok(mut hi) = self.hub.inner.lock() {
                let target_rid = hi
                    .clients
                    .get(&peer_id)
                    .map(|c| c.root_id)
                    .or_else(|| self.state.lock().ok().and_then(|g| g.kernel.find_manifest_root_for_device(peer_id)))
                    .unwrap_or_else(|| RootId::from_raw_bytes(*peer_id.as_bytes()));
                if let Some(lc) = hi.clients.get_mut(&local_did) {
                    lc.standing_contacts.remove(&target_rid);
                    lc.soft_bridge_roots.remove(&target_rid);
                    if disposition.blocks_root() {
                        bounded_btree_set_insert(&mut lc.blocked_roots, target_rid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                    }
                }
                if let Some(tc) = hi.clients.get_mut(&peer_id) {
                    tc.standing_contacts.remove(&local_rid);
                    tc.soft_bridge_roots.remove(&local_rid);
                }
                hi.bump_records_rev();
                Some(target_rid)
            } else {
                None
            };
            if let Some(target_rid) = target_rid_opt
                && let Ok(mut g) = self.state.lock()
            {
                g.linked_peer_roots.remove(&target_rid);
                g.peer_active_contact_roots.remove(&target_rid);
                if disposition.blocks_root() {
                    let fx = g.kernel.add_blocked_root(target_rid);
                    consume_hub_side_effects(&mut g, fx, &self.events_tx);
                } else {
                    g.kernel.remove_soft_bridge_root(target_rid);
                }
                let fx_cust = g.kernel.note_standing_custodians_changed();
                consume_hub_side_effects(&mut g, fx_cust, &self.events_tx);
                g.kernel.emit_trace(FabricTraceKind::PeerLinkDown { peer_device: peer_id });
                persist_hub_client_state(&mut g);
            }
            self.refresh_hub_recovery_anchor_if_dirty();
            let _ = self.events_tx.send(FabricEvent::PresenceChanged);
            let _ = self.events_tx.send(FabricEvent::ContactsChanged);
        })
    }

    fn presence_snapshot(&self) -> BoxFuture<'_, BTreeMap<RootId, PrincipalPresence>> {
        Box::pin(async move {
            let Ok(g) = self.state.lock() else {
                return BTreeMap::new();
            };
            let (local_did, local_rid, linked_roots) =
                (g.kernel.local_peer_id, g.kernel.local_root_id, g.linked_peer_roots.clone());
            drop(g);
            let (mut out, seen_roots, observed_contacts, extra_manifests) = {
                let Ok(hi) = self.hub.inner.lock() else {
                    return BTreeMap::new();
                };
                let Some(me) = hi.clients.get(&local_did) else {
                    return BTreeMap::new();
                };
                let seen_roots: BTreeSet<RootId> = me
                    .standing_contacts
                    .iter()
                    .chain(&me.soft_bridge_roots)
                    .chain(&linked_roots)
                    .copied()
                    .filter(|&rid| rid != local_rid && !me.blocked_roots.contains(&rid))
                    .collect();
                let mut out = BTreeMap::new();
                let mut observed_contacts: HashMap<RootId, Vec<RootId>> = HashMap::new();
                for &rid in &seen_roots {
                    let mut devs: Vec<&HubClientProfile> = hi.clients.values().filter(|c| c.root_id == rid).collect();
                    if devs.is_empty() {
                        continue;
                    }
                    devs.sort_by_key(|c| *c.device_id.as_bytes());
                    let is_dev_revoked = |did: DeviceId| {
                        let dev_as_root = RootId::from_raw_bytes(*did.as_bytes());
                        hi.revoked_devices.contains(&did)
                            || me.revoked_roots.contains(&dev_as_root)
                            || hi.device_manifests.get(&rid).is_some_and(|m| m.is_device_revoked(did.as_bytes()))
                    };
                    let primary = devs.iter().copied().find(|c| !is_dev_revoked(c.device_id)).unwrap_or(devs[0]);
                    let mut sibling_ids: BTreeSet<DeviceId> =
                        devs.iter().map(|c| c.device_id).filter(|&d| !is_dev_revoked(d)).collect();
                    if let Some(m) = hi.device_manifests.get(&rid) {
                        for entry in &m.devices {
                            let did = DeviceId::from_raw_bytes(entry.device_id);
                            if !is_dev_revoked(did) {
                                sibling_ids.insert(did);
                            }
                        }
                    }
                    if sibling_ids.is_empty() {
                        sibling_ids.insert(primary.device_id);
                    }
                    let device_ids: Vec<DeviceId> = sibling_ids.into_iter().collect();
                    let dev_count = DeviceCount::new(
                        hi.device_manifests.get(&rid).map_or(device_ids.len().max(1), |m| m.devices.len().max(1)),
                    );
                    let revoked = me.revoked_roots.contains(&rid) || is_dev_revoked(primary.device_id);
                    let is_standing = VerifiedSessionGateMachine::classify_effective_presence_standing(
                        me.standing_contacts.contains(&rid),
                        me.soft_bridge_roots.contains(&rid),
                    );
                    let udp_addr = EndpointSpec::from_socket_addr(primary.addr);
                    let active_contact_roots: Vec<RootId> = primary.standing_contacts.iter().copied().collect();
                    observed_contacts.insert(rid, active_contact_roots.clone());
                    out.insert(
                        rid,
                        PrincipalPresence {
                            root_id: rid,
                            primary_device_id: primary.device_id,
                            device_ids,
                            sig_vk: primary.sig_vk.clone(),
                            udp_addr,
                            online: if revoked { OnlineStatus::Offline } else { OnlineStatus::Online },
                            mode: if is_standing { PairModeKind::StandingContact } else { PairModeKind::SoftBridge },
                            revocation: if revoked { RevocationStatus::Revoked } else { RevocationStatus::Active },
                            active_device_count: dev_count,
                            active_contact_roots,
                            mbml_ratio_q16: MbmlRatioQ16::new(65_536),
                            display_name_hint: primary.display_name_hint.clone(),
                        },
                    );
                }
                let extra_manifests: HashMap<RootId, SignedDeviceManifest> = seen_roots
                    .iter()
                    .filter_map(|&rid| hi.device_manifests.get(&rid).map(|m| (rid, m.clone())))
                    .collect();
                (out, seen_roots, observed_contacts, extra_manifests)
            };
            if let Ok(mut g) = self.state.lock() {
                for (rid, contacts) in observed_contacts {
                    bounded_peer_contact_roots_insert(&mut g.peer_active_contact_roots, rid, contacts);
                }
                let empty_hints: HashMap<RootId, OfflinePresenceHint> = HashMap::new();
                g.kernel.hydrate_offline_manifest_presence(
                    &mut out,
                    &g.peer_active_contact_roots,
                    &empty_hints,
                    Some(&extra_manifests),
                    Some(&seen_roots),
                );
            }
            out
        })
    }

    fn update_contact_policy(&self, policy: ContactPolicyState) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Canonical lock order (`hub.inner` -> `self.state`) with zero unlocked gap.
            let Ok(mut hi) = self.hub.inner.lock() else {
                return;
            };
            let (did, rid) = {
                let mut g = self.state.lock().expect("client state poisoned");
                let (revoked_changed, fx) = g.kernel.update_contact_policy(policy);
                let hub_needs_sync = hi.clients.get(&g.kernel.local_peer_id).is_some_and(|c| {
                    c.soft_bridge_roots != g.kernel.scope_policy().soft_bridge_roots
                        || c.close_contact_roots != g.kernel.scope_policy().close_contact_roots
                        || c.blocked_roots != g.kernel.scope_policy().blocked_roots
                });
                if fx.is_empty() && !revoked_changed && !hub_needs_sync {
                    return;
                }
                let rev_roots: Vec<RootId> = g.kernel.scope_policy().revoked_roots.iter().copied().collect();
                for rev_r in &rev_roots {
                    let _ = g.custody.purge_peer_osc_session(rev_r);
                }
                if revoked_changed {
                    for ev in &fx.fabric_events {
                        let _ = self.events_tx.send(ev.clone());
                    }
                    persist_hub_client_state(&mut g);
                } else {
                    consume_hub_side_effects(&mut g, fx, &self.events_tx);
                }
                let canonical = g.kernel.scope_policy().clone();
                let (did, rid) = (g.kernel.local_peer_id, g.kernel.local_root_id);
                let linked_roots = g.linked_peer_roots.clone();
                if let Some(c) = hi.clients.get_mut(&did) {
                    let quarantine = c.quarantine_shareable_invites.is_quarantined();
                    c.close_contact_roots = canonical.close_contact_roots;
                    c.blocked_roots = canonical.blocked_roots;
                    for r in canonical.revoked_roots {
                        bounded_hash_set_insert(&mut c.revoked_roots, r, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                    }
                    let mut effective_soft = canonical.soft_bridge_roots;
                    for lrid in linked_roots {
                        if lrid == rid || c.blocked_roots.contains(&lrid) || c.revoked_roots.contains(&lrid) {
                            continue;
                        }
                        let was_standing = c.standing_contacts.contains(&lrid);
                        let now_standing = VerifiedSessionGateMachine::reconcile_session_standing_on_policy_update(
                            was_standing,
                            effective_soft.contains(&lrid),
                            quarantine,
                        );
                        if now_standing {
                            effective_soft.remove(&lrid);
                            bounded_btree_set_insert(
                                &mut c.standing_contacts,
                                lrid,
                                TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                            );
                        } else {
                            c.standing_contacts.remove(&lrid);
                            bounded_btree_set_insert(
                                &mut effective_soft,
                                lrid,
                                TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                            );
                            g.kernel.insert_soft_bridge_root(lrid);
                        }
                    }
                    c.soft_bridge_roots = effective_soft;
                }
                let fx_cust = g.kernel.note_standing_custodians_changed();
                consume_hub_side_effects(&mut g, fx_cust, &self.events_tx);
                refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                (did, rid)
            };
            catchup_client_in_hub_locked(&mut hi, did, rid, EmitFabricEvents::Emit);
            hi.bump_records_rev();
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let local_did_opt = if let Ok(mut g) = self.state.lock() {
                persist_hub_client_state(&mut g);
                if let Some(ref dur) = g.durability {
                    dur.close_for_checkpoint();
                }
                g.durability = None;
                g.kernel.vault.lock_on_screen_off();
                Some(g.kernel.local_peer_id)
            } else {
                None
            };
            if let (Some(did), Ok(mut hi)) = (local_did_opt, self.hub.inner.lock()) {
                hi.clients.remove(&did);
                hi.tickets.remove(&did);
            }
        })
    }

    fn update_endpoints(
        &self, _listen_addr: Option<EndpointSpec>, _relay_addrs: Option<Vec<EndpointSpec>>, _clear_relays: RelayClearPolicy,
    ) -> BoxFuture<'_, Result<(SocketAddr, Vec<EndpointSpec>), UiError>> {
        Box::pin(async move {
            let addr = self.lock_state()?.addr;
            Ok((addr, Vec::new()))
        })
    }

    fn set_app_foreground(&self, visibility: AppVisibility) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                g.kernel.app_visibility = visibility;
            }
        })
    }

    fn spacetime_now_ms(&self) -> BoxFuture<'_, HlcPhysicalMs> {
        Box::pin(async move { self.state.lock().map(|g| g.kernel.spacetime_now_ms()).unwrap_or_else(|_| now_unix_ms()) })
    }

    fn set_simulated_clock_skew_ms(&self, skew: ClockSkewMs) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                g.kernel.simulated_clock_skew = skew;
            }
        })
    }

    fn trigger_reconciliation_pulse(&self) -> BoxFuture<'_, Result<PeerCount, UiError>> {
        Box::pin(async move {
            self.sync_catchup_from_hub();
            let count = self
                .hub
                .inner
                .lock()
                .map(|hi| {
                    let did = self.local_peer_id();
                    hi.clients.get(&did).map_or(0, |c| c.standing_contacts.len() + c.soft_bridge_roots.len())
                })
                .unwrap_or(0);
            Ok(PeerCount::new(count))
        })
    }

    fn dht_publish_author_record(&self, public_capsules: Vec<SpacetimeCapsule>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let rec_opt = {
                let mut g = self.state.lock().expect("client state poisoned");
                let addr_ep = EndpointSpec::from_socket_addr(g.addr);
                let kem_ek = g.local_kem_ek.clone();
                g.kernel.sign_local_dht_author_record(&kem_ek, std::slice::from_ref(&addr_ep), &[], public_capsules)
            };
            if let Some(rec) = rec_opt
                && let Ok(mut hi) = self.hub.inner.lock()
            {
                bounded_hash_map_insert(
                    &mut hi.directory_records,
                    DhtKey::for_root(RootId::from_raw_bytes(rec.root_id)),
                    rec.clone(),
                    TableSlotCap::new(MAX_DHT_AUTHOR_RECORDS),
                    None,
                );
                if let Ok(handle) = FabricHandle::normalize(&rec.handle) {
                    bounded_hash_map_insert(
                        &mut hi.directory_records,
                        DhtKey::for_handle(&handle),
                        rec,
                        TableSlotCap::new(MAX_DHT_AUTHOR_RECORDS),
                        None,
                    );
                }
            }
        })
    }

    fn dht_lookup_author_record<'a>(
        &'a self, query: &'a AuthorDirectoryQuery,
    ) -> BoxFuture<'a, Result<Option<SignedDhtAuthorRecord>, UiError>> {
        Box::pin(async move {
            let key = query.dht_key();
            let now_ms = self.spacetime_now_ms().await;
            let Some(rec) = self.hub.inner.lock().ok().and_then(|hi| hi.directory_records.get(&key).cloned()) else {
                return Ok(None);
            };
            let mut g = self.lock_state()?;
            Ok(g.kernel.cache_verified_dht_author_record(rec, now_ms).map(|(_, r)| r))
        })
    }

    fn save_app_state<'a>(
        &'a self, namespace: &'a StateNamespace, plaintext: &'a AppStatePlaintext,
    ) -> BoxFuture<'a, Result<(), UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            let fx = g.kernel.save_app_state(namespace, plaintext);
            consume_hub_side_effects(&mut g, fx, &self.events_tx);
            Ok(())
        })
    }

    fn load_app_state<'a>(&'a self, namespace: &'a StateNamespace) -> BoxFuture<'a, Result<Option<AppStatePlaintext>, UiError>> {
        Box::pin(async move {
            let g = self.lock_state()?;
            Ok(g.kernel.load_app_state(namespace))
        })
    }

    fn apk_update_status_json(&self) -> BoxFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let g = self.state.lock().expect("client state poisoned");
            g.kernel.build_apk_update_status_json()
        })
    }

    fn apk_register_installed(
        &self, version_code: ApkVersionCode, signing_cert_sha256: CertSha256,
    ) -> BoxFuture<'_, Result<serde_json::Value, UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            Ok(g.kernel.register_installed_apk(version_code, signing_cert_sha256))
        })
    }

    fn apk_seed_release_manifest(&self, manifest: ApkReleaseManifest) -> BoxFuture<'_, Result<serde_json::Value, UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            g.kernel.admit_candidate_manifest(manifest);
            Ok(g.kernel.build_apk_update_status_json())
        })
    }

    fn apk_prepare_install(
        &self, expected_version_code: Option<ApkVersionCode>, user_consented: InstallConsent,
    ) -> BoxFuture<'_, Result<serde_json::Value, UiError>> {
        Box::pin(async move {
            let g = self.lock_state()?;
            g.kernel.prepare_verified_apk_install(expected_version_code, user_consented)
        })
    }

    fn set_release_council_vks(&self, vks: CouncilVerifyingKeys) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                g.kernel.set_release_council_vks(vks);
            }
        })
    }

    fn set_peer_trust_lineage(&self, root_id: RootId, lineage: PeerTrustLineage) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                let lrid = *g.kernel.local_root_id.as_bytes();
                bounded_hash_map_insert(
                    &mut g.kernel.apk_updater.peer_lineages,
                    *root_id.as_bytes(),
                    lineage,
                    TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS),
                    Some(&lrid),
                );
            }
        })
    }

    fn seed_verified_apk(
        &self, manifest: ApkReleaseManifest, apk_bytes: Option<ApkBinaryBytes>, seeder_role: ApkSeederRole,
    ) -> BoxFuture<'_, Result<ApkWitnessAttestation, UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            let (att, _) = g.kernel.sign_and_stage_local_apk_witness(&manifest, apk_bytes.as_ref(), seeder_role, None)?;
            Ok(att)
        })
    }

    fn broadcast_apk_gossip(
        &self, manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation,
    ) -> BoxFuture<'_, Result<PeerCount, UiError>> {
        Box::pin(async move {
            let local_did = self.lock_state()?.kernel.local_peer_id;
            let peers: Vec<HubClientProfile> = self
                .hub
                .inner
                .lock()
                .map(|hi| hi.clients.values().filter(|c| c.device_id != local_did).cloned().collect())
                .unwrap_or_default();
            let count = peers.len();
            for peer in peers {
                if let Some(la) = peer.local_state.upgrade()
                    && let Ok(mut pg) = la.lock()
                {
                    let _ = pg.kernel.prepare_remote_apk_gossip_payloads(manifest.clone(), witness.clone());
                }
            }
            Ok(PeerCount::new(count))
        })
    }

    fn subscribe_fabric_events(&self) -> broadcast::Receiver<FabricEvent> {
        self.events_tx.subscribe()
    }

    fn attach_trace_sink(&self, sink: Option<Arc<FabricTraceSink>>) {
        attach_trace_sink_slot(&self.trace_sink_slot, sink);
    }

    fn trace_sink(&self) -> Option<Arc<FabricTraceSink>> {
        read_trace_sink_slot(&self.trace_sink_slot)
    }

    fn submit_damp_cert<'a>(&'a self, cert: &'a DampCert) -> BoxFuture<'a, Result<PrincipalId, UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            let accused = g.kernel.network_trust.apply_damp_cert(cert)?;
            persist_hub_client_state(&mut g);
            Ok(accused)
        })
    }

    fn local_board_opted_in(&self) -> BoxFuture<'_, LocalBoardOptIn> {
        Box::pin(async move { self.state.lock().map(|g| g.kernel.local_board_opted_in()).unwrap_or_default() })
    }

    fn set_local_board_opted_in(&self, opted_in: LocalBoardOptIn) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                let fx = g.kernel.set_local_board_opted_in(opted_in);
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
            }
        })
    }

    fn block_pseudonym_principal(&self, principal: PseudonymPrincipalId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut g) = self.state.lock() {
                let fx = g.kernel.block_pseudonym_principal(principal);
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
            }
        })
    }

    fn is_pseudonym_blocked(&self, principal: PseudonymPrincipalId) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.state.lock().is_ok_and(|g| g.kernel.is_pseudonym_blocked(principal)) })
    }

    fn record_rln_share_and_check_slash(
        &self, key_image: KeyImage32, share: RlnShare,
    ) -> BoxFuture<'_, Option<LocalFloodSlash>> {
        Box::pin(async move {
            let slash_opt = {
                let mut g = self.state.lock().ok()?;
                let (slash_opt, fx) = g.kernel.record_rln_share_and_check_slash(key_image, share);
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                if slash_opt.is_some() {
                    persist_hub_client_state(&mut g);
                }
                slash_opt
            };
            if let Some(ref slash) = slash_opt {
                let local_did = self.local_peer_id();
                let peers: Vec<HubClientProfile> = self
                    .hub
                    .inner
                    .lock()
                    .map(|hi| hi.clients.values().filter(|c| c.device_id != local_did).cloned().collect())
                    .unwrap_or_default();
                for peer in peers {
                    if let Some(la) = peer.local_state.upgrade()
                        && let Ok(mut pg) = la.lock()
                    {
                        let (admitted, fx) = pg.kernel.admit_flood_slash(slash.clone());
                        if admitted {
                            consume_hub_side_effects(&mut pg, fx, &peer.events_tx);
                        }
                    }
                }
            }
            slash_opt
        })
    }

    fn admit_flood_slash(&self, slash: LocalFloodSlash) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let Ok(mut g) = self.state.lock() else {
                return false;
            };
            let (admitted, fx) = g.kernel.admit_flood_slash(slash);
            if admitted {
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
            }
            admitted
        })
    }

    fn verify_local_pseudonym_author<'a>(
        &'a self, seal: &'a LocalPseudonymSeal, msg_digest: CapsuleDigest,
        ring_trusts_q16: &'a [ProximityConductanceQ16],
    ) -> BoxFuture<'a, Result<(PseudonymPrincipalId, ConductanceQ16), UiError>> {
        Box::pin(async move {
            let g = self.lock_state()?;
            let v = g.kernel.verify_local_pseudonym_author(seal, msg_digest, ring_trusts_q16)?;
            let pid = v.pseudonym_id().ok_or_else(|| UiError::InvalidIpcRequest("not a pseudonym".into()))?;
            Ok((pid, v.ring_min_trust_q16().unwrap_or(ConductanceQ16::ZERO)))
        })
    }

    fn evict_group_voucher_branch(
        &self, scope_id: ScopeId, evicted_branch_roots: Vec<RootId>,
    ) -> BoxFuture<'_, Result<SignedScopeEpochCommit, UiError>> {
        Box::pin(async move {
            let (ldid, lrid) = {
                let g = self.lock_state()?;
                (g.kernel.local_peer_id, g.kernel.local_root_id)
            };
            let manifests: Vec<SignedDeviceManifest> = self
                .lock_hub()?
                .device_manifests
                .iter()
                .filter(|&(&r, _)| r != lrid)
                .map(|(_, m)| m.clone())
                .collect();
            let commit = {
                let mut g = self.lock_state()?;
                sync_manifests_and_commits_into_client(&manifests, &[], &mut g, &self.events_tx);
                let (commit, _cap, fx) = g.kernel.evict_group_voucher_branch(scope_id, &evicted_branch_roots)?;
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                persist_hub_client_state(&mut g);
                commit
            };
            {
                let mut hi = self.lock_hub()?;
                if let Some(members) = hi.explicit_scope_members.get_mut(&scope_id) {
                    for r in &evicted_branch_roots {
                        members.remove(r);
                    }
                }
                record_and_fanout_hub_scope_commit_locked(&mut hi, scope_id, ldid, commit.clone());
                if let Ok(mut g) = self.state.lock() {
                    refresh_client_recovery_anchor_in_hub_locked(&mut hi, &mut g);
                }
                hi.bump_records_rev();
            }
            Ok(commit)
        })
    }

    fn current_scope_epoch(&self, scope_id: ScopeId) -> BoxFuture<'_, EpochNum> {
        Box::pin(async move {
            self.lock_state()
                .map_or(EpochNum::new(0), |g| g.kernel.current_scope_epoch(scope_id))
        })
    }

    fn authorize_group_steward_quorum(
        &self, scope_id: ScopeId, valid_cosigners: StewardCosignerCount, total_stewards: StewardCount,
        proposed_epoch: EpochNum,
    ) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async move {
            self.lock_state()?
                .kernel
                .authorize_group_steward_quorum(scope_id, valid_cosigners, total_stewards, proposed_epoch)
        })
    }

    fn silent_indictment_purge(&self, purge: IndictmentSilentPurge) -> BoxFuture<'_, Result<RecordCount, UiError>> {
        Box::pin(async move {
            let raw_roots: Vec<[u8; 32]> =
                purge.bao_roots.iter().filter(|r| !r.is_zero()).map(|r| r.into_bytes()).collect();
            let (k_cnt, c_cnt, t_cnt) = {
                let mut g = self.lock_state()?;
                let (k_cnt, fx) = g.kernel.silent_indictment_purge(&purge);
                let c_cnt = g.custody.silent_indictment_purge(&purge);
                let t_cnt = g.transfer.abort_and_zeroize_bao_roots(&raw_roots);
                if !fx.wal_entries.is_empty() {
                    append_hub_wal_entries(&mut g, &fx.wal_entries);
                }
                (k_cnt, c_cnt, t_cnt)
            };
            let mut hub_evicted = 0usize;
            if let Ok(mut hi) = self.hub.inner.lock() {
                for &eid in &purge.entities {
                    bounded_hash_set_insert(&mut hi.indicted_entities, eid, TableSlotCap::new(MAX_HUB_REVOKED_DEVICES));
                }
                for &root in &raw_roots {
                    bounded_btree_set_insert(&mut hi.indicted_bao_roots, root, TableSlotCap::new(MAX_PURGED_BAO_ROOTS));
                }
                let hit_keys: Vec<(ScopeId, EntityId)> = hi
                    .records
                    .iter()
                    .filter(|(k, s)| {
                        hi.indicted_entities.contains(&k.1)
                            || (s.capsule.bao_payload_root != [0u8; 32]
                                && hi.indicted_bao_roots.contains(&s.capsule.bao_payload_root))
                    })
                    .map(|(&k, _)| k)
                    .collect();
                for k in hit_keys {
                    if let Some(mut removed) = hi.records.remove(&k) {
                        removed.capsule.encrypted_payload.zeroize();
                        removed.capsule.into_tombstone(removed.capsule.header.hlc_ms, 0, [0u8; 56]);
                        removed.record.payload.into_vec().zeroize();
                        hub_evicted = hub_evicted.saturating_add(1);
                    }
                }
                if hub_evicted > 0 {
                    hi.bump_records_rev();
                }
            }
            let b_cnt = self.blobs.silent_purge_bao_roots(&raw_roots);
            Ok(RecordCount::new(
                k_cnt.get().max(hub_evicted).saturating_add(c_cnt.get()).saturating_add(b_cnt).saturating_add(t_cnt),
            ))
        })
    }

    fn apply_tier3_indictment_slash(
        &self, accused: RootId, vouchers: VoucherChain,
    ) -> BoxFuture<'_, Result<RecordCount, UiError>> {
        Box::pin(async move {
            // Canonical lock order (`hub.inner` -> `self.state`) + hub-wide device & sibling revocation.
            let mut hi = self.lock_hub()?;
            let mut extra_known_devices: BTreeMap<RootId, Vec<DeviceId>> = BTreeMap::new();
            for c in hi.clients.values() {
                extra_known_devices.entry(c.root_id).or_default().push(c.device_id);
            }
            let (local_did, local_rid, slashed, mut accused_devs) = {
                let mut g = self.lock_state()?;
                g.linked_peer_roots.remove(&accused);
                let (slashed, devs, fx) = g
                    .kernel
                    .apply_tier3_indictment_slash_with_devices(accused, &vouchers, &extra_known_devices);
                let _ = g.custody.purge_custody_for_revoked_root(accused);
                if !fx.wal_entries.is_empty() {
                    append_hub_wal_entries(&mut g, &fx.wal_entries);
                }
                (g.kernel.local_peer_id, g.kernel.local_root_id, slashed, devs)
            };
            accused_devs.push(DeviceId::from_raw_bytes(*accused.as_bytes()));
            if let Some(m) = hi.device_manifests.get(&accused) {
                for d in &m.devices {
                    accused_devs.push(DeviceId::from_raw_bytes(d.device_id));
                }
                for rev in &m.revoked_device_ids {
                    accused_devs.push(DeviceId::from_raw_bytes(*rev));
                }
            }
            for c in hi.clients.values() {
                if c.root_id == accused {
                    accused_devs.push(c.device_id);
                }
            }
            for dev in &accused_devs {
                bounded_hash_set_insert(&mut hi.revoked_devices, *dev, TableSlotCap::new(MAX_HUB_REVOKED_DEVICES));
                hi.tickets.remove(dev);
            }
            for members in hi.explicit_scope_members.values_mut() {
                members.remove(&accused);
                for dev in &accused_devs {
                    members.remove(&RootId::from_raw_bytes(*dev.as_bytes()));
                }
            }
            let mut sibling_states = Vec::new();
            for c in hi.clients.values_mut() {
                if c.root_id == accused {
                    c.standing_contacts.clear();
                    c.soft_bridge_roots.clear();
                    c.close_contact_roots.clear();
                } else {
                    c.standing_contacts.remove(&accused);
                    c.soft_bridge_roots.remove(&accused);
                    c.close_contact_roots.remove(&accused);
                    bounded_hash_set_insert(&mut c.revoked_roots, accused, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
                    if c.root_id == local_rid && c.device_id != local_did {
                        sibling_states.push((c.local_state.clone(), c.events_tx.clone()));
                    }
                }
            }
            for (weak_st, ev_tx) in sibling_states {
                if let Some(st_arc) = weak_st.upgrade()
                    && let Ok(mut sg) = st_arc.lock()
                {
                    sg.linked_peer_roots.remove(&accused);
                    let fx_sib = sg.kernel.add_revoked_root(accused);
                    let _ = sg.custody.purge_peer_osc_session(&accused);
                    let _ = sg.custody.purge_custody_for_revoked_root(accused);
                    consume_hub_side_effects(&mut sg, fx_sib, &ev_tx);
                }
            }
            hi.bump_records_rev();
            Ok(slashed)
        })
    }

    fn unblock_root(&self, root_id: RootId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (did, rid) = {
                let Ok(mut g) = self.state.lock() else {
                    return;
                };
                let (_, fx) = g.kernel.unblock_root_and_devices(root_id);
                if fx.is_empty() {
                    return;
                }
                consume_hub_side_effects(&mut g, fx, &self.events_tx);
                (g.kernel.local_peer_id, g.kernel.local_root_id)
            };
            if let Ok(mut hi) = self.hub.inner.lock() {
                if let Some(c) = hi.clients.get_mut(&did) {
                    c.blocked_roots.remove(&root_id);
                }
                catchup_client_in_hub_locked(&mut hi, did, rid, EmitFabricEvents::Emit);
                hi.bump_records_rev();
            }
        })
    }

    fn network_trust_opt(&self) -> Option<&Arc<EigenTrustNetworkPort>> {
        Some(&self.network_trust)
    }

    fn local_kem_pair_opt(&self) -> BoxFuture<'_, Option<(MlKemEncapsKey, super::types::MlKemDecapsKey)>> {
        Box::pin(async move { self.state.lock().ok().and_then(|g| g.kernel.local_kem_pair.clone()) })
    }

    fn has_known_root_kem_or_manifest(&self, root_id: RootId) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.state
                .lock()
                .is_ok_and(|g| g.kernel.known_root_kem_eks.contains_key(&root_id) || g.kernel.peer_device_manifest(root_id).is_some())
                || self.hub.inner.lock().is_ok_and(|hi| hi.device_manifests.contains_key(&root_id))
        })
    }

    fn custodian_capsules_snapshot(&self) -> BoxFuture<'_, Vec<SpacetimeCapsule>> {
        Box::pin(async move {
            self.sync_catchup_from_hub();
            self.state.lock().map(|g| g.custody.custodian_capsules.values().cloned().collect()).unwrap_or_default()
        })
    }

    fn spool_sealed_inbox_for_test<'a>(
        &'a self, plaintext: &'a OpaqueRecordPayload,
    ) -> BoxFuture<'a, Result<RecordCount, UiError>> {
        Box::pin(async move {
            let mut g = self.lock_state()?;
            g.kernel.spool_sealed_inbox(plaintext)
        })
    }
}

// ---------------------------------------------------------------------------
// Hub Side-Effects, Authorization, Fan-Out & Encrypted Client Persistence
// ---------------------------------------------------------------------------

fn refresh_client_recovery_anchor_in_hub_locked(hi: &mut HubInner, g: &mut ClientLocalState) {
    if !g.kernel.is_anchor_dirty() {
        return;
    }
    let local_did = g.kernel.local_peer_id;
    let local_as_root = RootId::from_raw_bytes(*local_did.as_bytes());
    if hi.revoked_devices.contains(&local_did)
        || g.kernel.is_revoked_root(local_as_root)
        || g.kernel.local_device_manifest().is_device_revoked(local_did.as_bytes())
    {
        g.kernel.mark_anchor_flushed();
        return;
    }
    let Some(secret) = g.kernel.local_recovery_secret.clone() else {
        return;
    };
    let (extra_pair_roots, friend_uris) = collect_hub_friend_uris(hi, local_did);
    let (rec_scope, _) = ScopeId::self_recovery(&secret);
    let anchor = g.kernel.build_identity_anchor(friend_uris, &extra_pair_roots);
    g.kernel.mark_anchor_flushed();
    bounded_hash_map_insert(&mut hi.recovery_anchors, rec_scope, anchor, TableSlotCap::new(MAX_HUB_TICKETS), None);
}

fn consume_hub_side_effects(g: &mut ClientLocalState, fx: KernelSideEffects, events_tx: &broadcast::Sender<FabricEvent>) {
    if !fx.wal_entries.is_empty() {
        append_hub_wal_entries(g, &fx.wal_entries);
    }
    for ev in fx.fabric_events {
        let _ = events_tx.send(ev);
    }
}

fn sync_manifests_and_commits_into_client(
    manifests: &[SignedDeviceManifest], commits: &[SignedScopeEpochCommit], g: &mut ClientLocalState,
    events_tx: &broadcast::Sender<FabricEvent>,
) {
    for m in manifests {
        if let Ok(vm) = VerifiedDeviceManifest::verify(m.clone()) {
            let (_, _, fx) = g.kernel.cache_and_merge_verified_manifest(&vm);
            consume_hub_side_effects(g, fx, events_tx);
        }
    }
    for commit in commits {
        if let Ok(vc) = VerifiedScopeCommit::verify(commit.clone()) {
            let _ = g.kernel.admit_or_buffer_verified_pq_commit(&vc);
        }
    }
}

fn record_and_fanout_hub_scope_commit_locked(
    hi: &mut HubInner, scope_id: ScopeId, exclude_did: DeviceId, commit: SignedScopeEpochCommit,
) {
    let _ = bounded_scope_commit_insert(&mut hi.scope_commits, scope_id, commit.clone());
    let Ok(vc) = VerifiedScopeCommit::verify(commit) else {
        return;
    };
    let committer_manifest = hi.device_manifests.get(&vc.committer_root()).cloned();
    let targets: Vec<HubClientProfile> = hi
        .clients
        .values()
        .filter(|c| c.device_id != exclude_did && hi.explicit_scope_members.get(&scope_id).is_some_and(|m| m.contains(&c.root_id)))
        .cloned()
        .collect();
    for c in targets {
        if let Some(la) = c.local_state.upgrade()
            && let Ok(mut lg) = la.lock()
        {
            if let Some(ref cm) = committer_manifest
                && let Ok(vm) = VerifiedDeviceManifest::verify(cm.clone())
            {
                let (_, _, fx) = lg.kernel.cache_and_merge_verified_manifest(&vm);
                consume_hub_side_effects(&mut lg, fx, &c.events_tx);
            }
            let _ = lg.kernel.admit_or_buffer_verified_pq_commit(&vc);
            refresh_client_recovery_anchor_in_hub_locked(hi, &mut lg);
        }
    }
}

struct ManifestSyncTarget {
    is_sibling: bool,
    should_merge_manifest: bool,
    local_arc: Arc<StdMutex<ClientLocalState>>,
    events_tx: broadcast::Sender<FabricEvent>,
}

fn sync_sibling_manifests_locked(
    hi: &mut HubInner, root_id: RootId, exclude_did: DeviceId, signed: &SignedDeviceManifest, revoke_root: Option<RootId>,
) -> Vec<Arc<StdMutex<ClientLocalState>>> {
    bounded_hash_map_insert(&mut hi.device_manifests, root_id, signed.clone(), TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS), None);
    let verified_opt = VerifiedDeviceManifest::verify(signed.clone()).ok();
    let mut to_persist = Vec::new();
    let client_entries: Vec<ManifestSyncTarget> = hi
        .clients
        .values()
        .filter_map(|c| {
            if c.device_id == exclude_did && revoke_root.is_none() {
                return None;
            }
            let is_sibling = c.root_id == root_id;
            let is_peer_knowing_root = c.standing_contacts.contains(&root_id) || c.soft_bridge_roots.contains(&root_id);
            let should_merge_manifest = is_sibling || is_peer_knowing_root;
            if !should_merge_manifest && revoke_root.is_none() {
                return None;
            }
            c.local_state.upgrade().map(|local_arc| ManifestSyncTarget {
                is_sibling,
                should_merge_manifest,
                local_arc,
                events_tx: c.events_tx.clone(),
            })
        })
        .collect();
    for target in client_entries {
        if let Ok(mut cg) = target.local_arc.lock() {
            if let Some(ref vm) = verified_opt
                && target.should_merge_manifest
            {
                let (_, _, fx) = cg.kernel.cache_and_merge_verified_manifest(vm);
                consume_hub_side_effects(&mut cg, fx, &target.events_tx);
            }
            if let Some(rev) = revoke_root {
                let fx_rev = cg.kernel.add_revoked_root(rev);
                consume_hub_side_effects(&mut cg, fx_rev, &target.events_tx);
            }
            refresh_client_recovery_anchor_in_hub_locked(hi, &mut cg);
            if target.is_sibling {
                to_persist.push(Arc::clone(&target.local_arc));
            }
        }
    }
    to_persist
}

fn persist_upgraded_siblings(siblings: &[Arc<StdMutex<ClientLocalState>>]) {
    for arc in siblings {
        if let Ok(mut cg) = arc.lock() {
            persist_hub_client_state(&mut cg);
        }
    }
}

fn collect_hub_friend_uris(hi: &HubInner, local_did: DeviceId) -> (Vec<RootId>, Vec<PairTicketUri>) {
    let extra_pair_roots: Vec<RootId> =
        hi.clients.get(&local_did).map(|me| me.standing_contacts.iter().copied().collect()).unwrap_or_default();
    let friend_uris = extra_pair_roots
        .iter()
        .flat_map(|&frid| {
            hi.clients
                .iter()
                .filter(move |(_, fc)| fc.root_id == frid)
                .filter_map(|(fdid, _)| hi.tickets.get(fdid).and_then(|t| PairTicketUri::from_ticket(t).ok()))
        })
        .collect();
    (extra_pair_roots, friend_uris)
}

fn apply_hub_client_link(client: Option<&mut HubClientProfile>, target_rid: RootId, mode: PairModeKind) {
    if let Some(c) = client {
        if c.blocked_roots.contains(&target_rid) || c.revoked_roots.contains(&target_rid) {
            return;
        }
        if mode.is_soft_bridge() && !c.standing_contacts.contains(&target_rid) {
            bounded_btree_set_insert(&mut c.soft_bridge_roots, target_rid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
        } else {
            c.soft_bridge_roots.remove(&target_rid);
            bounded_btree_set_insert(&mut c.standing_contacts, target_rid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
        }
    }
}

fn apply_local_client_link(
    g: &mut ClientLocalState, target_did: DeviceId, target_rid: RootId, mode: PairModeKind,
    events_tx: &broadcast::Sender<FabricEvent>,
) {
    if g.kernel.is_blocked_root(target_rid) || g.kernel.is_revoked_root(target_rid) {
        return;
    }
    bounded_btree_set_insert(&mut g.linked_peer_roots, target_rid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
    if !g.peer_active_contact_roots.contains_key(&target_rid) {
        bounded_peer_contact_roots_insert(&mut g.peer_active_contact_roots, target_rid, Vec::new());
    }
    if mode.is_soft_bridge() {
        g.kernel.insert_soft_bridge_root(target_rid);
    } else {
        g.kernel.remove_soft_bridge_root(target_rid);
    }
    let (_, fx) = g.kernel.ensure_pair_scope(target_rid);
    consume_hub_side_effects(g, fx, events_tx);
    persist_hub_client_state(g);
    g.kernel.bump_records_revision();
    g.kernel.emit_trace(FabricTraceKind::PeerLinkUp {
        peer_device: target_did,
        peer_root: target_rid,
        medium: TraceMediumKind::DirectIp,
        mode,
    });
}

fn hub_authorizes_record_for_recipient(
    hi: &HubInner, stored: &StoredHubRecord, recipient_did: DeviceId, recipient_root: RootId,
) -> bool {
    let rec = &stored.record;
    if rec.policy == ScopePolicy::SystemControl || hi.revoked_devices.contains(&recipient_did) {
        return false;
    }
    if let Some(m) = hi.device_manifests.get(&recipient_root)
        && !m.is_device_authorized_for_read_decrypt(recipient_did.as_bytes(), HardwarePostureTier::UnattestedSoftware)
    {
        return false;
    }
    if let Some(m) = hi.device_manifests.get(&rec.author_root_id)
        && !m.is_device_authorized_for_author_content(rec.sender_device_id.as_bytes())
    {
        return false;
    }
    if matches!(rec.policy, ScopePolicy::BlindCustody | ScopePolicy::ProximityBlindCustody) {
        return stored.custody_targets.contains(&recipient_root);
    }
    let author = rec.author_root_id;
    let sender_dev_as_root = RootId::from_raw_bytes(*rec.sender_device_id.as_bytes());
    let recipient_dev_as_root = RootId::from_raw_bytes(*recipient_did.as_bytes());
    let author_clients: Vec<&HubClientProfile> = hi.clients.values().filter(|c| c.root_id == author).collect();
    let recipient_client = hi.clients.get(&recipient_did);

    let is_standing_contact = author_clients
        .iter()
        .any(|ac| ac.standing_contacts.contains(&recipient_root) && !ac.soft_bridge_roots.contains(&recipient_root))
        && recipient_client
            .is_some_and(|rc| rc.standing_contacts.contains(&author) && !rc.soft_bridge_roots.contains(&author));
    let author_contacts: BTreeSet<RootId> = author_clients
        .iter()
        .flat_map(|ac| {
            ac.standing_contacts.iter().copied().filter(|c| !ac.soft_bridge_roots.contains(c) && !ac.blocked_roots.contains(c))
        })
        .collect();
    let ev = PeerAuthzEvidence {
        viewer_root: author,
        author_root: author,
        peer_root: recipient_root,
        is_revoked: author_clients
            .iter()
            .any(|ac| ac.revoked_roots.contains(&recipient_root) || ac.revoked_roots.contains(&recipient_dev_as_root))
            || recipient_client
                .is_some_and(|rc| rc.revoked_roots.contains(&author) || rc.revoked_roots.contains(&sender_dev_as_root)),
        is_blocked: author_clients.iter().any(|ac| ac.blocked_roots.contains(&recipient_root))
            || recipient_client.is_some_and(|rc| rc.blocked_roots.contains(&author)),
        is_friendship_dissolution_capsule: is_pair_friendship_state_capsule(recipient_root, author, &stored.capsule),
        is_purged: false,
        is_standing_contact,
        is_in_close_circle: author_clients.iter().any(|ac| ac.close_contact_roots.contains(&recipient_root)),
        is_author_attested_friend: is_standing_contact,
        has_mutual_foaf_bridge: author_contacts.iter().any(|mid| {
            hi.clients.values().any(|mc| {
                mc.root_id == *mid
                    && mc.standing_contacts.contains(&recipient_root)
                    && !mc.soft_bridge_roots.contains(&recipient_root)
                    && !mc.blocked_roots.contains(&recipient_root)
            })
        }),
        is_soft_bridge: author_clients.iter().any(|ac| ac.soft_bridge_roots.contains(&recipient_root))
            || recipient_client.is_some_and(|rc| rc.soft_bridge_roots.contains(&author)),
        is_explicit_ratchet_member: hi.explicit_scope_members.get(&rec.scope_id).is_some_and(|m| m.contains(&recipient_root)),
    };
    match evaluate_peer_authz_relations(&ev) {
        PeerAuthzDecision::Deny => false,
        PeerAuthzDecision::AllowFriendshipDissolution => true,
        PeerAuthzDecision::EvaluatePolicy(rel) => rel.authorize_policy(&rec.policy, recipient_root, author, author),
    }
}

fn apply_authorized_transition_to_client_locked(
    g: &mut ClientLocalState, transition: AuthorizedTransition, cap: SpacetimeCapsule,
) -> Option<AuthorizedRecord> {
    let preview = transition.authorized_record()?.clone();
    let rec = preview.record();
    let key = (rec.scope_id, rec.entity_id);
    if ScopeId::from_raw_bytes(cap.header.scope_id) != key.0
        || EntityId::from_raw_bytes(cap.header.entity_id) != key.1
        || RootId::from_raw_bytes(cap.author_root_id) != rec.author_root_id
        || cap.header.is_tombstone() != rec.is_tombstone
    {
        return None;
    }
    let pt = (!rec.is_tombstone).then(|| rec.payload.clone());
    let (applied, _, fx) = g.kernel.apply_authorized_capsule(transition, cap, pt);
    if !applied {
        return None;
    }
    if !fx.wal_entries.is_empty() {
        append_hub_wal_entries(g, &fx.wal_entries);
    }
    Some(preview)
}

fn try_admit_record_into_client_locked(
    g: &mut ClientLocalState, verified: VerifiedRecord, cap: SpacetimeCapsule, seam: CapsuleSeamInputs,
) -> Option<AuthorizedRecord> {
    let key = (verified.record().scope_id, verified.record().entity_id);
    let existing_rec = g.kernel.get_record(key.0, key.1);
    let existing_digest = g.kernel.get_capsule(key.0, key.1).map(|ec| CapsuleDigest::from_raw_bytes(ec.state_digest()));
    let incoming_digest = CapsuleDigest::from_raw_bytes(cap.state_digest());
    let transition =
        g.kernel.admit_authenticated_record(existing_rec.as_ref(), existing_digest, verified, incoming_digest, &seam).ok()?;
    let wire_bytes = ByteCount::new(cap.encrypted_payload.len() as u64);
    let origin = if cap.header.is_cloaked_custody() { CloakedOrigin::Cloaked } else { CloakedOrigin::Direct };
    let auth_rec = apply_authorized_transition_to_client_locked(g, transition, cap)?;
    let author = auth_rec.record().author_root_id;
    g.kernel.emit_record_admitted_trace(key.0, key.1, author, origin, wire_bytes);
    Some(auth_rec)
}

fn try_deliver_to_client(
    client: &HubClientProfile, stored: &StoredHubRecord, local_density: LocalDensityCount, _persist: PersistStatus,
) -> bool {
    let Some(local_arc) = client.local_state.upgrade() else {
        return false;
    };
    let Ok(mut lg) = local_arc.lock() else {
        return false;
    };
    if lg.kernel.is_capsule_indicted(&stored.capsule) || lg.custody.is_custody_capsule_indicted(&stored.capsule) {
        return false;
    }
    let author = stored.record.author_root_id;
    let moderation = ActorModerationState::from_slashed_or_blocked(
        lg.kernel.is_author_pseudonym_blocked_or_slashed(author)
            || lg.kernel.is_blocked_root(author)
            || lg.kernel.is_revoked_root(author),
    );
    if stored.record.policy.is_proximity_only() {
        let (allow_materialize, allow_blind_relay) =
            lg.kernel.evaluate_local_board_materialization(&stored.record.policy, moderation);
        if !allow_materialize {
            if allow_blind_relay {
                let mut relay_cap = stored.capsule.clone();
                relay_cap.policy = ScopePolicy::ProximityBlindCustody;
                let now_s = lg.kernel.spacetime_now_s();
                let (rep, _) = lg.custody.admit_proximity_blind_custody_capsule(
                    relay_cap.clone(),
                    ProximityConductanceQ16::FULL,
                    local_density,
                    CorroborationCount::ZERO,
                    now_s,
                );
                if rep.accepted {
                    append_hub_wal_entries(&mut lg, &[FabricWalEntry::UpsertCustodian { capsule: relay_cap }]);
                }
            }
            return stored.record.policy == ScopePolicy::ProximityBlindCustody
                && stored.custody_targets.contains(&client.root_id)
                && !moderation.is_slashed_or_blocked();
        }
    } else if lg.kernel.is_author_pseudonym_blocked_or_slashed(author) {
        return false;
    }
    lg.kernel.observe_remote_hlc(stored.record.hlc);
    let is_fs = is_pair_friendship_state_capsule(lg.kernel.local_root_id, author, &stored.capsule);
    let seam = CapsuleSeamInputs {
        sender_blocked_or_revoked: lg.kernel.is_revoked_root(author) || (!is_fs && lg.kernel.is_blocked_root(author)),
        author_blocked_or_revoked: false,
        sender_root_matches_author: true,
        aead_and_preimage_valid: true,
    };
    let leaf_rights = lg.kernel.resolve_leaf_capability_rights(author, stored.record.sender_device_id);
    let remote_author = VerifiedAuthor::from_verified_remote_with_rights(author, leaf_rights);
    let Ok(verified) = VerifiedRecord::from_verified_remote(remote_author, stored.record.clone()) else {
        return false;
    };
    try_admit_record_into_client_locked(&mut lg, verified, stored.capsule.clone(), seam).is_some()
}

fn notify_custody_acked_for_author(hi: &HubInner, author_rid: RootId, eid: EntityId) {
    let acked_at_ms = now_unix_ms().get();
    hi.clients.values().filter(|c| c.root_id == author_rid).for_each(|c| {
        if let Some(la) = c.local_state.upgrade()
            && let Ok(mut lg) = la.lock()
            && lg.custody.insert_acked_entity_bounded(eid)
        {
            append_hub_wal_entries(&mut lg, &[FabricWalEntry::CustodyAck { entity_id: eid, acked_at_ms }]);
        }
        let _ = c.events_tx.send(FabricEvent::CustodyAcked { entity_id: eid });
    });
}

struct BlindHubLatticeAdmission;

impl RecordAdmissionHook for BlindHubLatticeAdmission {
    fn validate_inbound(
        &self, existing: Option<&FabricRecord>, incoming: &FabricRecord, _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        if let Some(cur) = existing
            && !cur.is_tombstone
            && incoming.is_tombstone
            && incoming.author_root_id != cur.author_root_id
            && matches!(cur.policy, ScopePolicy::Pair(_, _) | ScopePolicy::ExplicitRatchetMembers)
        {
            return RecordAdmissionDecision::Reject;
        }
        RecordAdmissionDecision::Accept
    }
}

fn publish_and_fanout_in_hub_locked(
    hi: &mut HubInner, auth_rec: AuthorizedRecord, mut cap: SpacetimeCapsule, custody_targets: Vec<RootId>,
    track_custody: CustodyAckTracking,
) {
    let rec = auth_rec.into_record();
    if hi.indicted_entities.contains(&rec.entity_id)
        || (cap.bao_payload_root != [0u8; 32] && hi.indicted_bao_roots.contains(&cap.bao_payload_root))
    {
        cap.encrypted_payload.zeroize();
        return;
    }
    let key = (rec.scope_id, rec.entity_id);
    let target_set: BTreeSet<RootId> = custody_targets.into_iter().take(MAX_CONTACT_POLICY_SET_ENTRIES).collect();
    let mut acked_on_update = false;
    let stored = match hi.records.get_mut(&key) {
        Some(existing) => {
            let was_acked = existing.is_custody_acked();
            let existing_digest = CapsuleDigest::from_raw_bytes(existing.capsule.state_digest());
            let incoming_digest = CapsuleDigest::from_raw_bytes(cap.state_digest());
            let leaf_rights = hi.device_manifests.get(&rec.author_root_id).map_or_else(CapabilityRights::primary_device, |m| {
                CapabilityRights::from_bits(m.effective_rights_for_device(rec.sender_device_id.as_bytes()))
            });
            let hub_author = VerifiedAuthor::from_verified_remote_with_rights(rec.author_root_id, leaf_rights);
            let Ok(verified) = VerifiedRecord::from_verified_remote(hub_author, rec.clone()) else {
                return;
            };
            let Ok(hub_transition) = AuthorizationGate::authorize_with_seam(
                Some(&existing.record),
                Some(existing_digest),
                verified,
                incoming_digest,
                Some(&BlindHubLatticeAdmission),
                &rec.author_root_id,
                &CapsuleSeamInputs::local_sovereign(),
                EntityPurgeState::Active,
            ) else {
                return;
            };
            match hub_transition {
                AuthorizedTransition::EvictUnauthorizedTombstoneWithLive(ar)
                | AuthorizedTransition::SupersedeExisting(ar)
                | AuthorizedTransition::AdmitNew(ar) => {
                    if cap.header.is_tombstone() {
                        if cap.policy == ScopePolicy::AuthorContacts1Hop
                            && existing.capsule.policy != ScopePolicy::AuthorContacts1Hop
                        {
                            cap.policy = existing.capsule.policy.clone();
                        }
                        cap.encrypted_payload.zeroize();
                        cap.encrypted_payload.clear();
                    }
                    let mut next_rec = ar.into_record();
                    next_rec.policy = cap.policy.clone();
                    existing.record = next_rec;
                    existing.capsule = cap;
                }
                AuthorizedTransition::KeepExisting => return,
            }
            if !target_set.is_empty() {
                existing.custody_targets = target_set;
            }
            if track_custody.is_tracked() {
                existing.track_custody = CustodyAckTracking::Tracked;
            }
            acked_on_update = !was_acked && existing.is_custody_acked();
            existing.clone()
        }
        None => {
            let s = StoredHubRecord {
                record: rec.clone(),
                capsule: cap,
                custody_targets: target_set,
                track_custody,
                delivered_to: BTreeSet::new(),
            };
            hi.insert_record_bounded(key, s.clone());
            s
        }
    };
    if acked_on_update {
        notify_custody_acked_for_author(hi, rec.author_root_id, rec.entity_id);
    }
    hi.bump_records_rev();
    let client_list: Vec<HubClientProfile> = hi.clients.values().cloned().collect();
    let local_density = LocalDensityCount::new(client_list.len().min(usize::from(u16::MAX)) as u16);
    let newly_delivered_roots: BTreeSet<RootId> = client_list
        .iter()
        .filter(|c| {
            c.device_id != rec.sender_device_id
                && hub_authorizes_record_for_recipient(hi, &stored, c.device_id, c.root_id)
                && try_deliver_to_client(c, &stored, local_density, PersistStatus::Dirty)
        })
        .map(|c| {
            if stored.record.policy != ScopePolicy::ProximityBlindCustody {
                let _ = c.events_tx.send(FabricEvent::RecordIngested { record: stored.record.clone() });
            }
            c.root_id
        })
        .collect();
    if !newly_delivered_roots.is_empty() {
        let acked_now = hi.records.get_mut(&key).is_some_and(|entry| {
            let was_acked = entry.is_custody_acked();
            for r in newly_delivered_roots {
                bounded_btree_set_insert(&mut entry.delivered_to, r, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
            }
            !was_acked && entry.is_custody_acked()
        });
        if acked_now {
            notify_custody_acked_for_author(hi, rec.author_root_id, rec.entity_id);
        }
    }
}

fn catchup_client_in_hub_locked(hi: &mut HubInner, target_did: DeviceId, target_rid: RootId, emit_events: EmitFabricEvents) {
    let Some(target_client) = hi.clients.get(&target_did).cloned() else {
        return;
    };
    if let Some(la) = target_client.local_state.upgrade()
        && let Ok(mut lg) = la.lock()
    {
        let manifests: Vec<SignedDeviceManifest> =
            hi.device_manifests.iter().filter(|&(&r, _)| r != target_rid).map(|(_, m)| m.clone()).collect();
        let commits: Vec<SignedScopeEpochCommit> = hi
            .scope_commits
            .iter()
            .filter(|(sid, _)| hi.explicit_scope_members.get(*sid).is_some_and(|m| m.contains(&target_rid)))
            .flat_map(|(_, list)| list.iter().cloned())
            .collect();
        sync_manifests_and_commits_into_client(&manifests, &commits, &mut lg, &target_client.events_tx);
    }
    let local_density = LocalDensityCount::new(hi.clients.len().min(usize::from(u16::MAX)) as u16);
    let all_records: Vec<_> = hi.records.iter().map(|(&k, v)| (k, v.clone())).collect();
    let mut delivered_keys = Vec::new();
    let mut emitted = Vec::new();
    for (key, stored) in all_records {
        if hub_authorizes_record_for_recipient(hi, &stored, target_did, target_rid)
            && try_deliver_to_client(&target_client, &stored, local_density, PersistStatus::Clean)
        {
            delivered_keys.push((key, stored.record.author_root_id, stored.record.entity_id));
            if stored.record.policy != ScopePolicy::ProximityBlindCustody {
                emitted.push(stored.record);
            }
        }
    }
    if !emitted.is_empty() && emit_events.should_emit() {
        for rec in emitted {
            let _ = target_client.events_tx.send(FabricEvent::RecordIngested { record: rec });
        }
    }
    for (key, author_rid, eid) in delivered_keys {
        let acked_now = hi.records.get_mut(&key).is_some_and(|entry| {
            let was_acked = entry.is_custody_acked();
            bounded_btree_set_insert(&mut entry.delivered_to, target_rid, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
            !was_acked && entry.is_custody_acked()
        });
        if acked_now {
            notify_custody_acked_for_author(hi, author_rid, eid);
        }
    }
}

fn persist_hub_client_state(g: &mut ClientLocalState) {
    if let Ok(cids) = g.known_cas_cids.lock() {
        g.kernel.set_known_cas_cids(cids.clone());
    }
    let snap = g.kernel.export_persisted_vault(
        &g.custody,
        Vec::new(),
        RelayClearPolicy::PreserveOrReplace,
        Vec::new(),
        g.peer_active_contact_roots.iter().map(|(&r, f)| (r, f.clone())).collect(),
    );
    let key = g.kernel.derive_vault_key();
    if let Ok(digest) = save_encrypted_cbor_vault_returning_digest(
        &g.kernel.vault_dir,
        HUB_FABRIC_STATE_FILE,
        HUB_STATE_MAGIC,
        &key,
        HUB_STATE_AAD,
        &snap,
    ) {
        let base_digest = WalBaseDigest::from_raw_bytes(digest);
        if let Some(ref dur) = g.durability {
            let _ = dur.reset_for_checkpoint(base_digest);
        } else {
            let wal_path = g.kernel.vault_dir.join_vault_file(HUB_FABRIC_WAL_FILE);
            let wal_key = derive_fabric_wal_key(WalKeyDomain::HubClient, &key);
            g.durability = ChainedWalDurabilityPort::reset_new(wal_path, wal_key, base_digest)
                .ok()
                .map(|p| Arc::new(p) as Arc<dyn DurabilityPort>);
        }
    }
}

fn append_hub_wal_entries(g: &mut ClientLocalState, entries: &[FabricWalEntry]) {
    if entries.is_empty() {
        return;
    }
    let needs_compact = match g.durability.as_ref() {
        Some(dur) => {
            let mut encoded = Vec::with_capacity(entries.len());
            for entry in entries {
                let Ok(cbor) = encode_fabric_wal_entry(entry) else {
                    persist_hub_client_state(g);
                    return;
                };
                encoded.push(cbor);
            }
            dur.append_wal_batch(&encoded).unwrap_or(true)
        }
        None => true,
    };
    if needs_compact {
        persist_hub_client_state(g);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::types::{DisplayName, ProfileBio, RecoverySecret};

    async fn connect_client(
        hub: &Arc<SpacetimeHubServer>,
        handle_raw: &str,
    ) -> Arc<ClientServerSpacetimeBackend> {
        let handle = FabricHandle::normalize(handle_raw).unwrap();
        ClientServerSpacetimeBackend::connect(Arc::clone(hub), &handle).unwrap()
    }

    async fn link_clients(
        a: &Arc<ClientServerSpacetimeBackend>,
        b: &Arc<ClientServerSpacetimeBackend>,
        mode: PairModeKind,
    ) {
        let ticket = b.mint_pair_ticket().await.unwrap().0;
        let _ = a.connect_pair_ticket(&ticket, mode).await.unwrap();
    }

    fn make_req(
        scope_id: ScopeId,
        entity_id: EntityId,
        policy: ScopePolicy,
        payload: &[u8],
    ) -> PutRecordRequest {
        PutRecordRequest {
            scope_id,
            entity_id,
            parent_fold: ParentFold::default(),
            policy,
            edit_kind: RecordEditKind::Genesis,
            payload: OpaqueRecordPayload::from_slice(payload),
            extra_direct_peers: Vec::new(),
            custody_targets: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_multi_client_isolation_close_contacts_blind_custody_and_reconnect_persistence() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "hub-alice.myc").await;
        let bob = connect_client(&hub, "hub-bob.myc").await;
        let charlie = connect_client(&hub, "hub-charlie.myc").await;
        let bridge = connect_client(&hub, "hub-bridge.myc").await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let bridge_rid = bridge.local_root_id().await;

        link_clients(&alice, &bob, PairModeKind::StandingContact).await;
        link_clients(&alice, &bridge, PairModeKind::SoftBridge).await;
        link_clients(&bob, &charlie, PairModeKind::StandingContact).await;

        // Verify presence_snapshot() canonical presence projection!
        let alice_pres = alice.presence_snapshot().await;
        assert_eq!(alice_pres.len(), 2);
        assert_eq!(alice_pres[&bob_rid].online, OnlineStatus::Online);
        assert_eq!(alice_pres[&bob_rid].mode, PairModeKind::StandingContact);
        assert_eq!(alice_pres[&bridge_rid].mode, PairModeKind::SoftBridge);

        // Verify SelfOnly is never leaked to any other hub client.
        let self_scope = ScopeId::self_root(alice_rid);
        let self_eid = EntityId::from_raw_bytes([0x01; 32]);
        alice.put_record(make_req(self_scope, self_eid, ScopePolicy::SelfOnly, b"private")).await.unwrap();
        assert!(alice.get_record(self_scope, self_eid).await.is_some());
        assert!(bob.get_record(self_scope, self_eid).await.is_none());
        assert!(charlie.get_record(self_scope, self_eid).await.is_none());

        // Verify Pair delivers ONLY to Alice & Bob, never Charlie or Bridge.
        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let pair_eid = EntityId::from_raw_bytes([0x02; 32]);
        alice.put_record(make_req(
            pair_scope,
            pair_eid,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"pair-msg",
        )).await.unwrap();
        assert_eq!(bob.get_record(pair_scope, pair_eid).await.unwrap().payload.as_bytes(), b"pair-msg");
        assert!(charlie.get_record(pair_scope, pair_eid).await.is_none());
        assert!(bridge.get_record(pair_scope, pair_eid).await.is_none());

        // Verify CloseContacts excludes regular StandingContact until Bob is marked close_contact.
        let close_scope = ScopeId::from_raw_bytes([0x21; 32]);
        let close_eid = EntityId::from_raw_bytes([0x03; 32]);
        alice.put_record(make_req(close_scope, close_eid, ScopePolicy::CloseContacts, b"inner-circle")).await.unwrap();
        assert!(bob.get_record(close_scope, close_eid).await.is_none());

        alice.update_contact_policy(ContactPolicyState {
            close_contact_roots: BTreeSet::from([bob_rid]),
            ..Default::default()
        }).await;
        bob.trigger_reconciliation_pulse().await.unwrap();
        assert_eq!(bob.get_record(close_scope, close_eid).await.unwrap().payload.as_bytes(), b"inner-circle");
        assert!(charlie.get_record(close_scope, close_eid).await.is_none());

        // Verify BlindCustody routes exclusively to custody_targets and sets CustodyAckTracking ack!
        let mut bob_events = bob.subscribe_fabric_events();
        let mut alice_events = alice.subscribe_fabric_events();
        let cust_eid = EntityId::from_raw_bytes([0x04; 32]);
        alice.put_record(PutRecordRequest {
            scope_id: ScopeId::from_raw_bytes([0x33; 32]),
            entity_id: cust_eid,
            parent_fold: ParentFold::default(),
            policy: ScopePolicy::BlindCustody,
            edit_kind: RecordEditKind::Genesis,
            payload: OpaqueRecordPayload::from_slice(b"blind-custody"),
            extra_direct_peers: Vec::new(),
            custody_targets: vec![bob_rid],
            custody_ack: CustodyAckTracking::Tracked,
        }).await.unwrap();
        assert!(alice.is_custody_acked(cust_eid).await);
        assert!(matches!(alice_events.try_recv(), Ok(FabricEvent::CustodyAcked { entity_id }) if entity_id == cust_eid));
        assert!(matches!(bob_events.try_recv(), Ok(FabricEvent::RecordIngested { record }) if record.entity_id == cust_eid));
        assert!(charlie.get_record(ScopeId::from_raw_bytes([0x33; 32]), cust_eid).await.is_none());
        assert!(bridge.get_record(ScopeId::from_raw_bytes([0x33; 32]), cust_eid).await.is_none());

        // Verify Tombstone & Purge isolation.
        let tomb = alice.delete_record(pair_scope, pair_eid, ParentFold::default(), ScopePolicy::AuthorContacts1Hop, Vec::new()).await.unwrap();
        assert!(tomb.is_tombstone);
        assert!(bob.get_record(pair_scope, pair_eid).await.unwrap().is_tombstone);
        assert!(alice.put_record(make_req(pair_scope, pair_eid, ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()), b"resurrect")).await.is_err());

        // Verify persistent vault survives reconnect via connect_in_dir.
        let prefix = TempDirPrefix::try_from_str("hub-persist").unwrap();
        let persist_dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let h = FabricHandle::normalize("persist-hub.myc").unwrap();
        let node = ClientServerSpacetimeBackend::connect_in_dir(Arc::clone(&hub), &persist_dir, &h).unwrap();
        let n_rid = node.local_root_id().await;
        let ns = StateNamespace::try_from_str("hub.prefs").unwrap();
        node.save_app_state(&ns, &AppStatePlaintext::from_slice(b"v=1")).await.unwrap();
        let n_scope = ScopeId::self_root(n_rid);
        let n_eid = EntityId::from_raw_bytes([0x77; 32]);
        node.put_record(make_req(n_scope, n_eid, ScopePolicy::SelfOnly, b"persisted")).await.unwrap();
        drop(node);

        let reopened = ClientServerSpacetimeBackend::connect_in_dir(Arc::clone(&hub), &persist_dir, &h).unwrap();
        assert_eq!(reopened.local_root_id().await, n_rid);
        assert_eq!(reopened.get_record(n_scope, n_eid).await.unwrap().payload.as_bytes(), b"persisted");
        assert_eq!(reopened.load_app_state(&ns).await.unwrap().unwrap().as_bytes(), b"v=1");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sibling_constellation_manifest_propagation_and_device_revocation() {
        let hub = SpacetimeHubServer::new();
        let dev1 = connect_client(&hub, "const-a.myc").await;
        let dev2 = connect_client(&hub, "const-b.myc").await;
        let friend = connect_client(&hub, "const-friend.myc").await;

        link_clients(&dev1, &friend, PairModeKind::StandingContact).await;
        let (code, _scope, _rev, _) = dev1.publish_identity_backup(RecoveryRotationPolicy::PreserveExisting).await.unwrap();

        let (new_rid, new_handle, _) = dev2
            .restore_identity_backup(&code, Some(DeviceLabel::try_from_str("Laptop").unwrap()))
            .await
            .unwrap();
        let dev1_rid = dev1.local_root_id().await;
        assert_eq!(new_rid, dev1_rid);
        assert_eq!(new_handle.as_str(), "@const-a.myc");

        let dev1_snap = dev1.identity_snapshot().await;
        let dev2_snap = dev2.identity_snapshot().await;
        assert_eq!(dev1_snap.device_manifest.epoch, dev2_snap.device_manifest.epoch);
        assert_eq!(dev1_snap.device_manifest.devices.len(), 2);
        {
            let hi = hub.inner.lock().unwrap();
            let hub_m = hi.device_manifests.get(&dev1_rid).unwrap();
            assert_eq!(hub_m.epoch, dev2_snap.device_manifest.epoch);
            assert_eq!(hub_m.devices.len(), 2);
        }

        let friend_presence = friend.presence_snapshot().await;
        assert_eq!(friend_presence.len(), 1);
        assert_eq!(friend_presence.values().next().unwrap().active_device_count.get(), 2);

        let ex_scope = ScopeId::from_raw_bytes([0x8A; 32]);
        let friend_rid = friend.local_root_id().await;
        dev1.ensure_explicit_ratchet_scope(ex_scope, vec![friend_rid], Vec::new()).await.unwrap();

        let dev2_did = dev2.local_peer_id();
        let revoked_ep = dev1.revoke_device(dev2_did, vec![(ex_scope, vec![friend_rid])]).await.unwrap();
        assert!(revoked_ep.get() > dev1_snap.device_manifest.epoch);
        assert_eq!(dev1.is_device_revoked(dev2_did).await, RevocationStatus::Revoked);
        assert_eq!(friend.is_device_revoked(dev2_did).await, RevocationStatus::Revoked);
        assert_eq!(dev1.identity_snapshot().await.device_manifest.devices.len(), 1);

        {
            let hi = hub.inner.lock().unwrap();
            assert!(hi.revoked_devices.contains(&dev2_did));
            assert!(hi.clients.get(&dev2_did).unwrap().standing_contacts.is_empty());
            assert!(!hi.explicit_scope_members.get(&ex_scope).unwrap().contains(&RootId::from_raw_bytes(*dev2_did.as_bytes())));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_escrowed_recovery_anchor_rotation_and_redemption_edges() {
        let hub = SpacetimeHubServer::new();
        let original = connect_client(&hub, "orig.myc").await;
        let friend = connect_client(&hub, "pal.myc").await;
        link_clients(&original, &friend, PairModeKind::StandingContact).await;

        let rev1 = original.update_local_profile_metadata(LocalProfileMetadata {
            handle: None,
            display_name: DisplayName::from_untrusted_lossy("Original Alice"),
            bio: ProfileBio::from_untrusted_lossy("Sovereign User"),
            avatar_bytes: None,
            avatar_mime: None,
            banner_bytes: None,
            banner_mime: None,
        }).await.unwrap();
        assert_eq!(rev1.get(), 2);

        let (code1, scope1, bk_rev1) = original.get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting).await.unwrap();
        let (code_same, scope_same, bk_rev_same) = original.get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting).await.unwrap();
        assert_eq!(code1.as_str(), code_same.as_str());
        assert_eq!(scope1, scope_same);
        assert_eq!(bk_rev1, bk_rev_same);

        let (code2, scope2, bk_rev2, tickets_n) = original.publish_identity_backup(RecoveryRotationPolicy::RotateSecret).await.unwrap();
        assert_ne!(scope1, scope2);
        assert!(bk_rev2.get() > bk_rev1.get());
        assert!(tickets_n.get() >= 1);

        let unescrowed = RecoveryCode::encode_from_secret(&RecoverySecret::generate().unwrap());
        let fail_node = connect_client(&hub, "fail.myc").await;
        assert!(fail_node.restore_identity_backup(&unescrowed, None).await.is_err());

        // Redeem rotated root-bootstrap anchor on a fresh device (zero duplicated profile blobs in anchor!).
        let restored = connect_client(&hub, "fresh.myc").await;
        let old_restored_rid = restored.local_root_id().await;
        let (adopted_rid, adopted_handle, adopted_rev) = restored
            .restore_identity_backup(&code2, Some(DeviceLabel::try_from_str("BackupUnit").unwrap()))
            .await
            .unwrap();
        assert_eq!(adopted_rid, original.local_root_id().await);
        assert_eq!(adopted_handle.as_str(), "@orig.myc");
        assert_eq!(adopted_rev, bk_rev2);

        let snap = restored.identity_snapshot().await;
        assert_eq!(snap.local_root_id, original.local_root_id().await);
        assert_eq!(snap.handle.as_str(), "@orig.myc");

        let restored_presence = restored.presence_snapshot().await;
        assert_eq!(restored_presence.len(), 1);
        assert!(restored_presence.contains_key(&friend.local_root_id().await));
        {
            let hi = hub.inner.lock().unwrap();
            assert!(hi.clients.values().all(|c| !c.standing_contacts.contains(&old_restored_rid)));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn explicit_ratchet_scope_rotation_member_revocation_and_uninitialized_rejection() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "exp-a.myc").await;
        let bob = connect_client(&hub, "exp-b.myc").await;
        let charlie = connect_client(&hub, "exp-c.myc").await;

        let bob_rid = bob.local_root_id().await;
        let charlie_rid = charlie.local_root_id().await;
        let alice_rid = alice.local_root_id().await;
        let scope = ScopeId::from_raw_bytes([0xE4; 32]);
        let eid1 = EntityId::from_raw_bytes([0x01; 32]);
        let eid2 = EntityId::from_raw_bytes([0x02; 32]);

        assert!(alice.put_record(make_req(scope, eid1, ScopePolicy::ExplicitRatchetMembers, b"no-epoch")).await.is_err());

        let ch1 = alice.ensure_explicit_ratchet_scope(scope, vec![bob_rid], Vec::new()).await.unwrap();
        assert!(ch1.is_changed());
        assert!(alice.is_root_authorized_in_scope(scope, alice_rid).await);
        assert!(alice.is_root_authorized_in_scope(scope, bob_rid).await);
        assert!(!alice.is_root_authorized_in_scope(scope, charlie_rid).await);

        alice.put_record(make_req(scope, eid1, ScopePolicy::ExplicitRatchetMembers, b"ep1-for-bob")).await.unwrap();
        assert_eq!(bob.get_record(scope, eid1).await.unwrap().payload.as_bytes(), b"ep1-for-bob");
        assert!(charlie.get_record(scope, eid1).await.is_none());

        let ch_noop = alice.ensure_explicit_ratchet_scope(scope, vec![bob_rid], Vec::new()).await.unwrap();
        assert!(!ch_noop.is_changed());

        let ch_add = alice.ensure_explicit_ratchet_scope(scope, vec![bob_rid, charlie_rid], Vec::new()).await.unwrap();
        assert!(ch_add.is_changed());
        assert!(alice.is_root_authorized_in_scope(scope, charlie_rid).await);
        assert_eq!(charlie.get_record(scope, eid1).await.unwrap().payload.as_bytes(), b"ep1-for-bob");

        let ch_rem = alice.ensure_explicit_ratchet_scope(scope, vec![charlie_rid], vec![bob_rid]).await.unwrap();
        assert!(ch_rem.is_changed());
        assert!(!alice.is_root_authorized_in_scope(scope, bob_rid).await);

        alice.put_record(make_req(scope, eid2, ScopePolicy::ExplicitRatchetMembers, b"ep3-without-bob")).await.unwrap();
        assert_eq!(charlie.get_record(scope, eid2).await.unwrap().payload.as_bytes(), b"ep3-without-bob");
        assert!(bob.get_record(scope, eid2).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn blocked_revoked_author_isolation_and_trace_sink_emission() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "blk-a.myc").await;
        let bob = connect_client(&hub, "blk-b.myc").await;
        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(128)));
        alice.attach_trace_sink(Some(Arc::clone(&sink)));
        assert!(alice.trace_sink().is_some());

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let bob_did = bob.local_peer_id();
        link_clients(&alice, &bob, PairModeKind::StandingContact).await;

        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let e_pre = EntityId::from_raw_bytes([0xB1; 32]);
        alice.put_record(make_req(
            pair_scope,
            e_pre,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"before-block",
        )).await.unwrap();
        assert!(bob.get_record(pair_scope, e_pre).await.is_some());

        alice.disconnect_or_purge_peer(bob_did, PurgeDisposition::BlockRoot).await;
        assert!(alice.presence_snapshot().await.is_empty());

        let e_post = EntityId::from_raw_bytes([0xB2; 32]);
        bob.put_record(make_req(
            pair_scope,
            e_post,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"blocked-sender",
        )).await.unwrap();
        assert!(alice.get_record(pair_scope, e_post).await.is_none());

        let bob_cap = bob.get_capsule(pair_scope, e_post).await.unwrap();
        assert!(alice.ingest_external_capsule(bob_cap).await.unwrap().is_none());

        let carol_hub = SpacetimeHubServer::new();
        let carol = connect_client(&carol_hub, "blk-c.myc").await;
        let carol_rid = carol.local_root_id().await;
        let ac_scope = ScopeId::pair(alice_rid, carol_rid);
        let e_carol = EntityId::from_raw_bytes([0xB3; 32]);
        let _ = carol.put_record(make_req(
            ac_scope,
            e_carol,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            b"carol-direct",
        )).await.unwrap();
        let carol_cap = carol.get_capsule(ac_scope, e_carol).await.unwrap();
        let ingested = alice.ingest_external_capsule(carol_cap.clone()).await.unwrap().unwrap();
        assert_eq!(ingested.payload.as_bytes(), b"carol-direct");
        assert!(alice.ingest_external_capsule(carol_cap).await.is_err());

        let events = sink.snapshot();
        assert!(events.iter().any(|e| matches!(e.kind, FabricTraceKind::PeerLinkUp { .. })));
        assert!(events.iter().any(|e| matches!(e.kind, FabricTraceKind::RecordSealed { .. })));
        assert!(events.iter().any(|e| matches!(e.kind, FabricTraceKind::PeerLinkDown { .. })));
        assert!(events.iter().any(|e| matches!(e.kind, FabricTraceKind::RecordAdmitted { .. })));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_dht_directory_lease_apk_seeder_gossip_and_purge_records() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "dht-a.myc").await;
        let bob = connect_client(&hub, "dht-b.myc").await;
        let alice_rid = alice.local_root_id().await;

        alice.dht_publish_author_record(Vec::new()).await;
        let by_root = bob.dht_lookup_author_record(&AuthorDirectoryQuery::ByRoot(alice_rid)).await.unwrap().unwrap();
        assert_eq!(by_root.root_id, *alice_rid.as_bytes());
        let by_handle = bob.dht_lookup_author_record(&AuthorDirectoryQuery::ByHandle(alice.local_handle().await)).await.unwrap().unwrap();
        assert_eq!(by_handle.root_id, *alice_rid.as_bytes());

        bob.set_simulated_clock_skew_ms(ClockSkewMs::new(10 * 86_400 * 1000)).await;
        assert!(bob.dht_lookup_author_record(&AuthorDirectoryQuery::ByRoot(alice_rid)).await.unwrap().is_none());
        bob.set_simulated_clock_skew_ms(ClockSkewMs::ZERO).await;

        use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2};
        use crate::apk_updater::{APK_APPLICATION_ID, CURRENT_APK_SCHEMA_VERSION, compute_apk_hashes_and_outboard};
        use super::super::types::MlDsaVerifyingKey as CouncilVk;

        let bytes = ApkBinaryBytes::try_from_vec(vec![0x7E; 512]).unwrap();
        let (sha, broot, _) = compute_apk_hashes_and_outboard(bytes.as_bytes());
        let unsigned_manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 910,
            min_sdk: 26,
            target_sdk: 35,
            apk_size_bytes: bytes.as_bytes().len() as u64,
            apk_sha256: sha,
            apk_bao_root: broot,
            signing_cert_sha256: [0x4Cu8; 32],
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: "hub test unsigned".into(),
            council_signatures: Vec::new(),
        };
        let _ = alice.seed_verified_apk(unsigned_manifest, Some(bytes.clone()), ApkSeederRole::ApexSeeder).await.unwrap();
        assert!(alice.apk_update_status_json().await["candidateVersionCode"].is_null());

        let (vk0, sk0) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x51; 64]).unwrap();
        let (vk1, sk1) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x52; 64]).unwrap();
        let (vk2, _sk2) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x53; 64]).unwrap();
        let council = CouncilVerifyingKeys::new([
            CouncilVk::try_from_vec(vk0).unwrap(),
            CouncilVk::try_from_vec(vk1).unwrap(),
            CouncilVk::try_from_vec(vk2).unwrap(),
        ]);
        alice.set_release_council_vks(council.clone()).await;
        bob.set_release_council_vks(council).await;
        let mut signed_manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 910,
            min_sdk: 26,
            target_sdk: 35,
            apk_size_bytes: bytes.as_bytes().len() as u64,
            apk_sha256: sha,
            apk_bao_root: broot,
            signing_cert_sha256: [0x4Cu8; 32],
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: "hub test signed".into(),
            council_signatures: Vec::new(),
        };
        signed_manifest.sign_with_council_key(0, &sk0).unwrap();
        signed_manifest.sign_with_council_key(1, &sk1).unwrap();
        let witness = alice.seed_verified_apk(signed_manifest.clone(), Some(bytes), ApkSeederRole::ApexSeeder).await.unwrap();
        let fanout = alice.broadcast_apk_gossip(Some(signed_manifest), witness).await.unwrap();
        assert_eq!(fanout.get(), 1);
        let status_json = alice.apk_update_status_json().await;
        assert_eq!(status_json["ok"], true);
        assert_eq!(status_json["candidateVersionCode"], 910);
        assert_eq!(bob.apk_update_status_json().await["candidateVersionCode"], 910);

        let self_scope = ScopeId::self_root(alice_rid);
        let e1 = EntityId::from_raw_bytes([0xC1; 32]);
        let e2 = EntityId::from_raw_bytes([0xC2; 32]);
        alice.put_record(make_req(self_scope, e1, ScopePolicy::SelfOnly, b"one")).await.unwrap();
        alice.put_record(make_req(self_scope, e2, ScopePolicy::SelfOnly, b"two")).await.unwrap();
        alice.purge_local_records(vec![(self_scope, e1)], vec![e2]).await;
        assert!(alice.get_record(self_scope, e1).await.is_none());
        assert!(alice.get_record(self_scope, e2).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_authorizes_foaf_2hop_author_contacts_1hop_and_soft_bridge_upgrade() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "foaf-a.myc").await;
        let bob = connect_client(&hub, "foaf-b.myc").await;
        let carol = connect_client(&hub, "foaf-c.myc").await;
        let bridge = connect_client(&hub, "foaf-d.myc").await;
        let outsider = connect_client(&hub, "foaf-e.myc").await;

        let alice_rid = alice.local_root_id().await;
        let bob_did = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;
        let carol_did = carol.local_peer_id();
        let carol_rid = carol.local_root_id().await;
        let bridge_did = bridge.local_peer_id();
        let bridge_rid = bridge.local_root_id().await;
        let outsider_did = outsider.local_peer_id();
        let outsider_rid = outsider.local_root_id().await;

        link_clients(&alice, &bob, PairModeKind::StandingContact).await;
        link_clients(&bob, &carol, PairModeKind::StandingContact).await;
        link_clients(&alice, &bridge, PairModeKind::SoftBridge).await;

        let s_1hop = ScopeId::from_raw_bytes([0x61; 32]);
        let e_1hop = EntityId::from_raw_bytes([0x62; 32]);
        alice.put_record(make_req(s_1hop, e_1hop, ScopePolicy::AuthorContacts1Hop, b"one-hop")).await.unwrap();
        assert_eq!(bob.get_record(s_1hop, e_1hop).await.unwrap().payload.as_bytes(), b"one-hop");
        assert!(carol.get_record(s_1hop, e_1hop).await.is_none());
        assert!(bridge.get_record(s_1hop, e_1hop).await.is_none());
        assert!(outsider.get_record(s_1hop, e_1hop).await.is_none());

        {
            let hi = hub.inner.lock().unwrap();
            let stored_1hop = hi.records.get(&(s_1hop, e_1hop)).unwrap();
            assert!(hub_authorizes_record_for_recipient(&hi, stored_1hop, bob_did, bob_rid));
            assert!(!hub_authorizes_record_for_recipient(&hi, stored_1hop, carol_did, carol_rid));
            assert!(!hub_authorizes_record_for_recipient(&hi, stored_1hop, bridge_did, bridge_rid));
            assert!(!hub_authorizes_record_for_recipient(&hi, stored_1hop, outsider_did, outsider_rid));
        }

        let s_ex = ScopeId::from_raw_bytes([0x63; 32]);
        let e_ex = EntityId::from_raw_bytes([0x64; 32]);
        alice.put_record(make_req(
            s_ex,
            e_ex,
            ScopePolicy::ExplicitRoots(vec![*carol_rid.as_bytes()]),
            b"explicit-root",
        )).await.unwrap();
        assert_eq!(carol.get_record(s_ex, e_ex).await.unwrap().payload.as_bytes(), b"explicit-root");
        assert!(outsider.get_record(s_ex, e_ex).await.is_none());

        link_clients(&alice, &bridge, PairModeKind::StandingContact).await;
        assert_eq!(bridge.get_record(s_1hop, e_1hop).await.unwrap().payload.as_bytes(), b"one-hop");
        let alice_presence = alice.presence_snapshot().await;
        assert!(alice_presence.get(&bridge_rid).is_some_and(|p| p.mode == PairModeKind::StandingContact));
        let _ = alice_rid;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_blob_streamer_vault_unlock_admission_hook_and_edit_supersede() {
        struct RejectPayloadKeywordHook;
        impl RecordAdmissionHook for RejectPayloadKeywordHook {
            fn validate_inbound(
                &self,
                _existing: Option<&FabricRecord>,
                incoming: &FabricRecord,
                _local_root_id: RootId,
            ) -> super::super::port::RecordAdmissionDecision {
                if incoming.payload.as_bytes() == b"blocked-keyword" {
                    super::super::port::RecordAdmissionDecision::Reject
                } else {
                    super::super::port::RecordAdmissionDecision::Accept
                }
            }
        }

        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "feat-a.myc").await;
        let bob = connect_client(&hub, "feat-b.myc").await;
        link_clients(&alice, &bob, PairModeKind::StandingContact).await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        alice.set_record_admission_hook(Arc::new(RejectPayloadKeywordHook)).await;
        assert!(alice.local_kem_pair_opt().await.is_some());
        alice.set_app_foreground(AppVisibility::Foreground).await;
        let (addr, relays) = alice.update_endpoints(None, None, RelayClearPolicy::PreserveOrReplace).await.unwrap();
        assert_ne!(addr.port(), 0);
        assert!(relays.is_empty());

        let friend_uris = alice.export_friend_ticket_uris().await;
        assert_eq!(friend_uris.len(), 1);
        assert_eq!(friend_uris[0].decode_ticket().unwrap().peer_id_array(), *bob.local_peer_id().as_bytes());

        let fname = AssetFilename::try_from_str("avatar.png").unwrap();
        let mime = MimeType::try_from_str("image/png").unwrap();
        let bytes = BlobPlaintext::from_slice(b"0123456789ABCDEF");
        let uri = alice.put_blob(&fname, &mime, &bytes).unwrap();
        let hex_root = uri.as_str().strip_prefix("mycblob://").unwrap().split('/').next().unwrap();
        let root_vec = hex::decode(hex_root).unwrap();
        let bao_root = BaoRoot::try_from_slice(&root_vec).unwrap();
        let range = HttpRangeHeader::try_from_str("bytes=4-9").unwrap();
        let resp = bob.serve_blob_range(bao_root, &fname, &range).unwrap();
        assert_eq!(resp.body.as_slice(), b"456789");

        let spooled_cnt = alice
            .spool_sealed_inbox_for_test(&OpaqueRecordPayload::from_slice(b"sealed-msg"))
            .await
            .unwrap();
        assert_eq!(spooled_cnt.get(), 1);
        alice.vault_lock().await.unwrap();

        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let eid = EntityId::from_raw_bytes([0xD5; 32]);
        bob.put_record(make_req(
            pair_scope,
            eid,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"blocked-keyword",
        )).await.unwrap();
        assert!(alice.get_record(pair_scope, eid).await.is_none());

        let eid_edit = EntityId::from_raw_bytes([0xD6; 32]);
        bob.put_record(make_req(
            pair_scope,
            eid_edit,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"v1",
        )).await.unwrap();
        assert_eq!(alice.get_record(pair_scope, eid_edit).await.unwrap().payload.as_bytes(), b"v1");

        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        bob.put_record(PutRecordRequest {
            scope_id: pair_scope,
            entity_id: eid_edit,
            parent_fold: ParentFold::default(),
            policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            edit_kind: RecordEditKind::Edit,
            payload: OpaqueRecordPayload::from_slice(b"v2-edited"),
            extra_direct_peers: Vec::new(),
            custody_targets: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        }).await.unwrap();
        assert_eq!(alice.get_record(pair_scope, eid_edit).await.unwrap().payload.as_bytes(), b"v2-edited");
        assert!(alice.list_records().await.iter().any(|r| r.entity_id == eid_edit));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_spawn_dial_ticket_and_revocation_policy_symmetry() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "sym-a.myc").await;
        let bob = connect_client(&hub, "sym-b.myc").await;

        let bob_ticket = bob.mint_pair_ticket().await.unwrap().0;
        alice.spawn_dial_ticket(bob_ticket, PairModeKind::StandingContact);
        for _ in 0..40 {
            if !alice.presence_snapshot().await.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(alice.presence_snapshot().await.len(), 1);

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        alice.update_contact_policy(ContactPolicyState {
            revoked_roots: HashSet::from([bob_rid]),
            ..Default::default()
        }).await;
        let eid = EntityId::from_raw_bytes([0xE8; 32]);
        bob.put_record(make_req(
            pair_scope,
            eid,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"revoked-post",
        )).await.unwrap();
        assert!(alice.get_record(pair_scope, eid).await.is_none());
        assert_eq!(alice.is_device_revoked(DeviceId::from_raw_bytes(*bob_rid.as_bytes())).await, RevocationStatus::Revoked);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_catchup_triggers_custody_ack_on_late_joiner_and_unlock_drains_inbox() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "ack-a.myc").await;
        let bob = connect_client(&hub, "ack-b.myc").await;
        let carol = connect_client(&hub, "ack-c.myc").await;
        link_clients(&alice, &bob, PairModeKind::StandingContact).await;

        let alice_rid = alice.local_root_id().await;
        let carol_rid = carol.local_root_id().await;

        let cust_scope = ScopeId::from_raw_bytes([0x99; 32]);
        let cust_eid = EntityId::from_raw_bytes([0x9A; 32]);
        let mut alice_events = alice.subscribe_fabric_events();
        alice.put_record(PutRecordRequest {
            scope_id: cust_scope,
            entity_id: cust_eid,
            parent_fold: ParentFold::default(),
            policy: ScopePolicy::BlindCustody,
            edit_kind: RecordEditKind::Genesis,
            payload: OpaqueRecordPayload::from_slice(b"deferred-custody"),
            extra_direct_peers: Vec::new(),
            custody_targets: vec![carol_rid],
            custody_ack: CustodyAckTracking::Tracked,
        }).await.unwrap();

        let _ = carol.trigger_reconciliation_pulse().await.unwrap();
        assert_eq!(carol.get_record(cust_scope, cust_eid).await.unwrap().payload.as_bytes(), b"deferred-custody");
        assert!(alice.is_custody_acked(cust_eid).await);
        assert!(matches!(alice_events.try_recv(), Ok(FabricEvent::CustodyAcked { entity_id }) if entity_id == cust_eid));

        assert_eq!(alice.local_handle().await.as_str(), "@ack-a.myc");
        let base_ms = alice.spacetime_now_ms().await.get();
        alice.set_simulated_clock_skew_ms(ClockSkewMs::new(5_000)).await;
        assert!(alice.spacetime_now_ms().await.get() >= base_ms + 4_500);
        alice.set_simulated_clock_skew_ms(ClockSkewMs::ZERO).await;

        let spooled = alice
            .spool_sealed_inbox_for_test(&OpaqueRecordPayload::from_slice(b"inbox-payload"))
            .await
            .unwrap();
        assert_eq!(spooled.get(), 1);
        let pass = VaultPassphrase::from_str_slice("correct-horse-battery-staple");
        let (drained_cnt, drained_items) = alice.vault_unlock(&pass).await.unwrap();
        assert_eq!(drained_cnt.get(), 1);
        assert_eq!(drained_items[0].as_bytes(), b"inbox-payload");
        let _ = alice_rid;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hub_client_events_subscribe_and_disconnect_non_blocking_clears_link_only() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "nb-a.myc").await;
        let bob = connect_client(&hub, "nb-b.myc").await;
        link_clients(&alice, &bob, PairModeKind::StandingContact).await;

        let alice_rid = alice.local_root_id().await;
        let bob_did = bob.local_peer_id();
        let bob_rid = bob.local_root_id().await;
        assert_eq!(alice.presence_snapshot().await.len(), 1);

        alice.disconnect_or_purge_peer(bob_did, PurgeDisposition::DisconnectOnly).await;
        assert!(alice.presence_snapshot().await.is_empty());

        link_clients(&alice, &bob, PairModeKind::StandingContact).await;
        assert_eq!(alice.presence_snapshot().await.len(), 1);
        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let eid = EntityId::from_raw_bytes([0xF9; 32]);
        bob.put_record(make_req(
            pair_scope,
            eid,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"relinked",
        )).await.unwrap();
        assert_eq!(alice.get_record(pair_scope, eid).await.unwrap().payload.as_bytes(), b"relinked");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hub_client_invite_rotation_quarantine_display_name_and_portable_backup_parity() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "rot-a.myc").await;
        let bob = connect_client(&hub, "rot-b.myc").await;
        let carol = connect_client(&hub, "rot-c.myc").await;

        let alice_name = DisplayNameHint::try_from_str("Alice Hub").unwrap();
        let bob_name = DisplayNameHint::try_from_str("Bob Hub").unwrap();
        alice.set_local_display_name(alice_name.clone()).await;
        bob.set_local_display_name(bob_name.clone()).await;
        alice.set_inbound_invite_quarantine(InboundInviteQuarantine::QuarantineUntilAccepted).await;

        let (old_ticket, _) = alice.mint_pair_ticket().await.unwrap();
        assert_eq!(old_ticket.display_name, "Alice Hub");

        // Bob dials Alice's shareable invite: quarantined as SoftBridge on Alice!
        let info = bob.connect_pair_ticket(&old_ticket, PairModeKind::StandingContact).await.unwrap();
        assert_eq!(info.display_name, "Alice Hub");
        let bob_rid = bob.local_root_id().await;
        let alice_rid = alice.local_root_id().await;
        let alice_pres = alice.presence_snapshot().await;
        assert_eq!(alice_pres.get(&bob_rid).unwrap().mode, PairModeKind::SoftBridge);
        assert_eq!(alice_pres.get(&bob_rid).unwrap().display_name_hint, Some(bob_name));
        let bob_pres = bob.presence_snapshot().await;
        assert_eq!(bob_pres.get(&alice_rid).unwrap().display_name_hint, Some(alice_name));

        // Promote Bob to StandingContact on Alice.
        alice.promote_peer_to_standing(bob_rid).await;
        assert_eq!(alice.presence_snapshot().await.get(&bob_rid).unwrap().mode, PairModeKind::StandingContact);

        // Rotate Alice's standing invite PSK: old ticket rejected for Carol, new ticket succeeds!
        let new_psk = InvitePsk32::generate().unwrap();
        alice.rotate_standing_invite_psk(new_psk.clone()).await.unwrap();
        assert!(carol.connect_pair_ticket(&old_ticket, PairModeKind::StandingContact).await.is_err());
        let (new_ticket, _) = alice.mint_pair_ticket().await.unwrap();
        assert_eq!(new_ticket.invite_psk_array(), *new_psk.as_bytes());
        carol.connect_pair_ticket(&new_ticket, PairModeKind::StandingContact).await.unwrap();

        // Portable backup export roundtrips via open_portable_account_backup_in_ram!
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let (cid, _) = alice.put_cas_blob(&mime, &BlobPlaintext::from_slice(b"hub-media")).unwrap();
        let pw = BackupPassphrase::try_from_str("hub-backup-pass-2026").unwrap();
        let sealed = alice.export_portable_backup(&pw).await.expect("export hub backup");
        let opened = crate::fabric::recovery::open_portable_account_backup_in_ram(&sealed, &pw).expect("open hub backup");
        assert_eq!(opened.root_id, alice_rid);
        assert_eq!(opened.cas_blobs.len(), 1);
        assert_eq!(opened.cas_blobs[0].cid, cid);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hub_client_persists_rotated_invite_psk_and_updates_display_name_on_profile_update() {
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("hub-rot-pers").unwrap()).unwrap();
        let hub = SpacetimeHubServer::new();
        let handle = FabricHandle::normalize("@hub-persist.myc").unwrap();
        let peer_h = FabricHandle::normalize("@hub-peer.myc").unwrap();

        let rotated = InvitePsk32::generate().unwrap();
        let old_ticket = {
            let client = ClientServerSpacetimeBackend::connect_in_dir(Arc::clone(&hub), &dir, &handle).unwrap();
            let (t_old, _) = client.mint_pair_ticket().await.unwrap();
            client.rotate_standing_invite_psk(rotated.clone()).await.unwrap();
            let _ = client
                .update_local_profile_metadata(LocalProfileMetadata {
                    handle: Some(handle.clone()),
                    display_name: crate::fabric::types::DisplayName::from_untrusted_lossy("Persisted Hub Name"),
                    bio: crate::fabric::types::ProfileBio::default(),
                    avatar_bytes: None,
                    avatar_mime: None,
                    banner_bytes: None,
                    banner_mime: None,
                })
                .await
                .unwrap();
            let (t_new, _) = client.mint_pair_ticket().await.unwrap();
            assert_eq!(t_new.invite_psk_array(), *rotated.as_bytes());
            assert_eq!(t_new.display_name, "Persisted Hub Name");
            t_old
        };

        // Reconnect from disk: rotated PSK and display name must remain active!
        let hub2 = SpacetimeHubServer::new();
        let reloaded = ClientServerSpacetimeBackend::connect_in_dir(Arc::clone(&hub2), &dir, &handle).unwrap();
        let stranger = connect_client(&hub2, peer_h.as_str()).await;
        let (reloaded_ticket, _) = reloaded.mint_pair_ticket().await.unwrap();
        assert_eq!(reloaded_ticket.invite_psk_array(), *rotated.as_bytes());
        assert_eq!(reloaded_ticket.display_name, "Persisted Hub Name");
        assert!(stranger.connect_pair_ticket(&old_ticket, PairModeKind::StandingContact).await.is_err());

        // Existing standing friend can still reconnect after PSK rotation, and promote_peer_to_standing is idempotent.
        stranger.connect_pair_ticket(&reloaded_ticket, PairModeKind::StandingContact).await.unwrap();
        let reloaded_rid = reloaded.local_root_id().await;
        let stranger_rid = stranger.local_root_id().await;
        reloaded.promote_peer_to_standing(stranger_rid).await;
        let rotated2 = InvitePsk32::generate().unwrap();
        reloaded.rotate_standing_invite_psk(rotated2).await.unwrap();
        stranger.connect_pair_ticket(&reloaded_ticket, PairModeKind::StandingContact).await.unwrap();
        assert_eq!(
            stranger.presence_snapshot().await.get(&reloaded_rid).and_then(|p| p.display_name_hint.as_ref()).map(|d| d.as_str()),
            Some("Persisted Hub Name")
        );
        dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hub_silent_indictment_purge_tier3_slash_and_local_board_blind_relay_parity() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "hub-ind-a.myc").await;
        let bob = connect_client(&hub, "hub-ind-b.myc").await;
        let offender = connect_client(&hub, "hub-ind-off.myc").await;
        link_clients(&alice, &bob, PairModeKind::StandingContact).await;
        link_clients(&alice, &offender, PairModeKind::StandingContact).await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let offender_rid = offender.local_root_id().await;

        // 1. Local Proximity Board Opt-In vs Opt-Out Blind Relay Parity on Hub:
        //    `bob` explicitly opts out (`LocalBoardOptIn::OPTED_OUT`) while `alice` stays `OPTED_IN` and
        //    publishes a `ProximityIsland` post.
        //    `bob` MUST NOT materialize plaintext (`bob.get_record(...) == None`), yet `bob` carries
        //    the attenuated `ProximityBlindCustody` capsule in `custodian_capsules_snapshot()`!
        bob.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
        assert!(!bob.local_board_opted_in().await.is_opted_in());
        alice.set_local_board_opted_in(LocalBoardOptIn::OPTED_IN).await;
        assert!(alice.local_board_opted_in().await.is_opted_in());

        let local_scope = ScopeId::local_board();
        let prox_eid = EntityId::from_raw_bytes([0x81; 32]);
        alice
            .put_record(make_req(
                local_scope,
                prox_eid,
                ScopePolicy::ProximityIsland,
                b"hub-local-plaza-post",
            ))
            .await
            .unwrap();
        assert_eq!(
            alice.get_record(local_scope, prox_eid).await.unwrap().payload.as_bytes(),
            b"hub-local-plaza-post"
        );
        assert!(
            bob.get_record(local_scope, prox_eid).await.is_none(),
            "opted-out client must never materialize ProximityIsland plaintext"
        );
        assert!(
            bob.custodian_capsules_snapshot()
                .await
                .iter()
                .any(|c| c.header.entity_id == *prox_eid.as_bytes()
                    && c.policy == ScopePolicy::ProximityBlindCustody),
            "opted-out client must act as a bounded blind proximity custodian"
        );

        // Once Alice opts out, her materialized `ProximityIsland` record is purged immediately!
        alice.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
        assert!(alice.get_record(local_scope, prox_eid).await.is_none());

        // 2. `silent_indictment_purge` on `ClientServerSpacetimeBackend`:
        //    Evicts & zeroizes indicted `EntityId` and `BaoRoot` across client vault, `SpacetimeHubServer::inner.records`,
        //    `MycblobStreamer` CAS, and `BaoTransferEngine`, while emitting ZERO `FabricEvent`s!
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let bad_blob = BlobPlaintext::from_slice(b"hub-indicted-cas-media-bytes");
        let (bad_cid, cas_bao) = alice.put_cas_blob(&mime, &bad_blob).unwrap();
        let tid = super::super::transfer::TransferId([0x82; 16]);
        let (sliced_item, _) = alice
            .state
            .lock()
            .unwrap()
            .transfer
            .slice_blob_to_chunks(tid, *bad_cid.as_bytes(), bad_blob.as_bytes(), [0u8; 32])
            .unwrap();
        let bad_bao = BaoRoot::from_raw_bytes(sliced_item.bao_root);

        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let bad_eid = EntityId::from_raw_bytes([0x83; 32]);
        let good_eid = EntityId::from_raw_bytes([0x84; 32]);
        alice
            .put_record(make_req(
                pair_scope,
                bad_eid,
                ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                b"hub-indicted-dm",
            ))
            .await
            .unwrap();
        alice
            .put_record(make_req(
                pair_scope,
                good_eid,
                ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
                b"hub-innocent-dm",
            ))
            .await
            .unwrap();

        let mut alice_events = alice.subscribe_fabric_events();
        while alice_events.try_recv().is_ok() {}

        let purged = alice
            .silent_indictment_purge(IndictmentSilentPurge::new(
                vec![bad_eid],
                vec![cas_bao, bad_bao],
            ))
            .await
            .unwrap();
        assert!(purged.get() >= 2);
        assert!(
            alice_events.try_recv().is_err(),
            "silent_indictment_purge on ClientServerSpacetimeBackend MUST emit zero FabricEvents"
        );
        assert!(alice.get_record(pair_scope, bad_eid).await.is_none());
        assert!(alice.get_record(pair_scope, good_eid).await.is_some());
        assert!(alice.get_cas_blob(bad_cid).unwrap().is_none());
        assert!(
            !hub.inner
                .lock()
                .unwrap()
                .records
                .contains_key(&(pair_scope, bad_eid)),
            "silent_indictment_purge must also purge and zeroize the hub's stored capsule"
        );

        // 3. `apply_tier3_indictment_slash` revokes `offender_rid` across the hub, removes offender tickets,
        //    severs offender from `alice`'s presence, and blocks post-slash writes from `offender`!
        assert!(alice.presence_snapshot().await.contains_key(&offender_rid));
        let _ = alice
            .apply_tier3_indictment_slash(offender_rid, VoucherChain::new(Vec::new()))
            .await
            .unwrap();
        assert!(!alice.presence_snapshot().await.contains_key(&offender_rid));
        assert!(
            hub.inner
                .lock()
                .unwrap()
                .revoked_devices
                .contains(&offender.local_peer_id())
        );
        let offender_scope = ScopeId::pair(alice_rid, offender_rid);
        let offender_eid = EntityId::from_raw_bytes([0x89; 32]);
        let _ = offender
            .put_record(make_req(
                offender_scope,
                offender_eid,
                ScopePolicy::Pair(*alice_rid.as_bytes(), *offender_rid.as_bytes()),
                b"post-slash-write-blocked",
            ))
            .await;
        assert!(
            alice.get_record(offender_scope, offender_eid).await.is_none(),
            "globally slashed offender must never deliver records to alice after Tier-3 slash"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hub_group_voucher_branch_eviction_and_steward_bft_quorum_gate_parity() {
        let hub = SpacetimeHubServer::new();
        let steward = connect_client(&hub, "grp-stew.myc").await;
        let bob = connect_client(&hub, "grp-bob.myc").await;
        let carol = connect_client(&hub, "grp-carol.myc").await;
        let dave = connect_client(&hub, "grp-dave.myc").await;

        for peer in [&bob, &carol, &dave] {
            link_clients(&steward, peer, PairModeKind::StandingContact).await;
        }
        link_clients(&bob, &carol, PairModeKind::StandingContact).await;

        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;
        let dave_rid = dave.local_root_id().await;
        let grp_scope = ScopeId::group(
            CapsuleDigest::from_raw_bytes([0x9C; 32]),
            crate::fabric::types::ScopeTier::new(1),
        );

        // 1. Initialize Epoch 1 across `[steward, bob, carol, dave]` and deliver pre-eviction message.
        let ch = steward
            .ensure_explicit_ratchet_scope(grp_scope, vec![bob_rid, carol_rid, dave_rid], Vec::new())
            .await
            .unwrap();
        assert!(ch.is_changed());
        assert_eq!(steward.current_scope_epoch(grp_scope).await, EpochNum::new(1));
        assert_eq!(bob.current_scope_epoch(grp_scope).await, EpochNum::new(1));
        assert_eq!(dave.current_scope_epoch(grp_scope).await, EpochNum::new(1));

        let eid_e1 = EntityId::from_raw_bytes([0xA1; 32]);
        steward
            .put_record(make_req(
                grp_scope,
                eid_e1,
                ScopePolicy::ExplicitRatchetMembers,
                b"epoch-1-all-four",
            ))
            .await
            .unwrap();
        assert_eq!(
            dave.get_record(grp_scope, eid_e1).await.unwrap().payload.as_bytes(),
            b"epoch-1-all-four"
        );

        // 2. BFT Steward Quorum check: `2 of 3` cosigners at proposed epoch `2` succeeds;
        //    `1 of 3` cosigners OR stale proposed epoch `1` fails closed!
        assert!(
            steward
                .authorize_group_steward_quorum(
                    grp_scope,
                    StewardCosignerCount::new(2),
                    StewardCount::new(3),
                    EpochNum::new(2),
                )
                .await
                .is_ok()
        );
        assert!(
            steward
                .authorize_group_steward_quorum(
                    grp_scope,
                    StewardCosignerCount::new(1),
                    StewardCount::new(3),
                    EpochNum::new(2),
                )
                .await
                .is_err()
        );
        assert!(
            steward
                .authorize_group_steward_quorum(
                    grp_scope,
                    StewardCosignerCount::new(3),
                    StewardCount::new(3),
                    EpochNum::new(1),
                )
                .await
                .is_err()
        );

        // 3. Evict vouched branch `[carol_rid, dave_rid]` in a single logarithmic TreeKEM commit:
        //    `steward` and `bob` advance to Epoch 2 and exchange post-eviction messages, while
        //    evicted `carol` and `dave` CANNOT receive Epoch 2 records!
        let evict_commit = steward
            .evict_group_voucher_branch(grp_scope, vec![carol_rid, dave_rid])
            .await
            .expect("evict voucher branch on hub");
        assert_eq!(evict_commit.epoch_num, 2);
        assert_eq!(steward.current_scope_epoch(grp_scope).await, EpochNum::new(2));
        assert_eq!(bob.current_scope_epoch(grp_scope).await, EpochNum::new(2));

        let eid_e2 = EntityId::from_raw_bytes([0xA2; 32]);
        steward
            .put_record(make_req(
                grp_scope,
                eid_e2,
                ScopePolicy::ExplicitRatchetMembers,
                b"epoch-2-only-steward-and-bob",
            ))
            .await
            .unwrap();
        assert_eq!(
            bob.get_record(grp_scope, eid_e2).await.unwrap().payload.as_bytes(),
            b"epoch-2-only-steward-and-bob"
        );
        assert!(carol.get_record(grp_scope, eid_e2).await.is_none());
        assert!(dave.get_record(grp_scope, eid_e2).await.is_none());
    }

    #[tokio::test]
    async fn quarantined_soft_bridge_survives_stale_policy_flush_and_blocked_promotion_is_rejected() {
        let hub = SpacetimeHubServer::new();
        let alice = connect_client(&hub, "@alice.myc").await;
        let bob = connect_client(&hub, "@bob.myc").await;
        let carol = connect_client(&hub, "@carol.myc").await;

        alice
            .set_inbound_invite_quarantine(InboundInviteQuarantine::QuarantineUntilAccepted)
            .await;
        bob.set_inbound_invite_quarantine(InboundInviteQuarantine::QuarantineUntilAccepted)
            .await;

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let carol_rid = carol.local_root_id().await;

        // 1. Bob dials Alice's shareable invite ticket under QuarantineUntilAccepted -> SoftBridge.
        let (alice_ticket, _) = alice.mint_pair_ticket().await.unwrap();
        let _ = bob
            .connect_pair_ticket(&alice_ticket, PairModeKind::SoftBridge)
            .await
            .unwrap();

        assert_eq!(
            alice.presence_snapshot().await.get(&bob_rid).map(|p| p.mode),
            Some(PairModeKind::SoftBridge),
        );
        assert_eq!(
            bob.presence_snapshot().await.get(&alice_rid).map(|p| p.mode),
            Some(PairModeKind::SoftBridge),
        );

        // 2. Concurrent/stale empty ContactPolicyState flush on Alice (before Bob's invite capsule
        //    arrives) MUST NOT flip Bob's presence mode to StandingContact or drop AuthorContacts1Hop isolation.
        alice
            .update_contact_policy(ContactPolicyState::default())
            .await;
        assert_eq!(
            alice.presence_snapshot().await.get(&bob_rid).map(|p| p.mode),
            Some(PairModeKind::SoftBridge),
        );
        let friends_scope = ScopeId::from_raw_bytes(*alice_rid.as_bytes());
        let secret_eid = EntityId::from_raw_bytes([0xE1; 32]);
        alice
            .put_record(make_req(
                friends_scope,
                secret_eid,
                ScopePolicy::AuthorContacts1Hop,
                b"standing-friends-only",
            ))
            .await
            .unwrap();
        assert!(
            bob.get_record(friends_scope, secret_eid).await.is_none(),
            "quarantined SoftBridge peer must never receive AuthorContacts1Hop records before mutual promotion"
        );

        // 3. Explicit bilateral promotion transitions both sides to StandingContact and unlocks 1-hop records.
        alice.promote_peer_to_standing(bob_rid).await;
        bob.promote_peer_to_standing(alice_rid).await;
        assert_eq!(
            alice.presence_snapshot().await.get(&bob_rid).map(|p| p.mode),
            Some(PairModeKind::StandingContact),
        );
        assert_eq!(
            bob.presence_snapshot().await.get(&alice_rid).map(|p| p.mode),
            Some(PairModeKind::StandingContact),
        );
        assert_eq!(
            bob.get_record(friends_scope, secret_eid)
                .await
                .unwrap()
                .payload
                .as_bytes(),
            b"standing-friends-only",
        );

        // 4. Blocking Carol strictly prevents any delayed `promote_peer_to_standing(carol_rid)` from resurrecting Carol.
        let _ = carol
            .connect_pair_ticket(&alice_ticket, PairModeKind::SoftBridge)
            .await
            .unwrap();
        let mut block_policy = ContactPolicyState::default();
        block_policy.blocked_roots.insert(carol_rid);
        alice.update_contact_policy(block_policy).await;
        alice.promote_peer_to_standing(carol_rid).await;
        assert!(
            !alice.presence_snapshot().await.contains_key(&carol_rid),
            "blocked root must never appear in presence_snapshot or promote to StandingContact"
        );
    }
}
