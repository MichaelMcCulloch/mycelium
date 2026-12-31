// SPDX-License-Identifier: AGPL-3.0-or-later
//! Encapsulated Private-Field `FabricCoreKernel` & `#[must_use] KernelSideEffects`.
//!
//! Shared by BOTH [`super::mesh::MeshSpacetimeBackend`] and
//! [`super::client_server::ClientServerSpacetimeBackend`].
//!
//! Strictly encapsulates `capsules`, `scope_ratchets`, `local_device_manifest`,
//! `peer_device_manifests`, `scope_policy`, and `anchor_dirty_gen` as private
//! fields. Every mutating transition returns a `#[must_use]` [`KernelSideEffects`]
//! so callers cannot drop rateless IBLT invalidations, coalesced self-recovery
//! anchor refreshes, WAL appends, or fabric event emissions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use mycelium_caps::{
    CAP_BLIND_CUSTODY, CAP_RELAY_TRANSIT, CapsError, DeterministicScopeSeed, EpochTag8,
    HardwarePostureTier, LocalScopeUnwrapKey, PREIMAGE_CHAIN_DEPTH, ScopeEpochReason,
    ScopeRatchetManager, ScopeRecipientKey, SignedScopeEpochCommit,
    compute_device_scope_preimage_anchor,
};
use mycelium_crypto::pseudonym::{
    LocalFloodSlash, LocalPseudonymSeal, PseudonymPrincipalId, RlnBurstWindow, RlnShare,
};
use mycelium_crypto::{PeerId, derive_key};
use mycelium_data::{
    L2CustodyBeacon64, ScopePolicy, SpacetimeCapsule,
    SpacetimeCapsuleHeader, attenuate_proximity_conductance, authorize_capsule_link_egress,
};
use mycelium_netstack::{ATP_MAX, SeptalPoreController};
use mycelium_trust::{EigenTrustSnapshot, TAU_MISSING_SELF_Q32};
use mycelium_vault::{ChainedAeadWal, seal_envelope_to_inbox};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use super::authz::{
    AuthorizationGate, AuthorizedRecord, AuthorizedTransition, AuthzDenied, EvaluatedPeerRelations, VerifiedAuthor,
    VerifiedRecord,
};
pub(crate) use super::authz::{CapsuleSeamInputs, EntityPurgeState};
use super::custody_iblt::{DirtyRateless, OscCustodyStore, OutboundCustodyDropWal, PersistedOscCustodyState};
pub(crate) use super::port::{
    ApkChunkApplyOutcome, ApkChunkSliceInput, ApkGossipPayloadPlan, BlockedDissolutionAllowance, CloakedOrigin,
    IdentityFreshness, LocalDeviceInclusion, ManifestInitContext, OfflinePresenceHint,
    PurgeCheckPolicy, ScopeRatchetsCborRef, SystemControlIngestOutcome, SystemControlPayload, attach_trace_sink_slot,
    boot_eigen_trust_from_snapshot, bounded_btree_map_insert, bounded_btree_set_insert, bounded_hash_map_insert,
    bounded_hash_set_insert, bounded_peer_contact_roots_insert, bounded_scope_commit_insert,
    build_initial_or_upgraded_device_manifest, build_l2_custody_beacon,
    capsule_to_fabric_record, clamp_contact_policy_state, compute_apk_download_total_chunks, decode_system_control_payload,
    derive_fabric_wal_key, derive_friendship_state_entity_id, encode_system_control_payload,
    generate_suite03_kem_from_sig_sk, is_pair_friendship_state_capsule, lookup_dht_author_in_map,
    preserve_forward_compat_backup_if_non_empty, quarantine_vault_file_if_non_empty, read_trace_sink_slot,
    restore_scope_ratchets_from_cbor, save_encrypted_cbor_vault_returning_digest, sysctrl_apk_equiv_entity_id,
    sysctrl_apk_gossip_entity_id, sysctrl_commit_entity_id, sysctrl_damp_cert_entity_id, sysctrl_flood_slash_entity_id,
    sysctrl_manifest_entity_id,
};
use super::port::{
    ChainedWalDurabilityPort, ContactPolicyState, DefaultSingleAuthorAdmission, EigenTrustNetworkPort, FabricEvent,
    FabricIdentityAnchor, FabricIdentitySnapshot, FabricRecord, FabricVaultController, LocalProfileMetadata,
    NetworkTrustPort, PersistedIdentityFile, PrincipalPresence, ProvisionDeviceRequest, PutRecordRequest, RecordAdmissionHook,
    fabric_vault_aead_key, now_unix_ms, now_unix_secs, open_magic_blob,
    save_local_identity, save_recovery_secret,
};
use super::recovery::{
    AnchorDirtyTracker, OpenedPortableAccountBackup, PortableBackupCasBlob, decode_identity_anchor, encode_identity_anchor,
    merge_bootstrap_ticket_uris,
};
use super::self_constellation::{
    merge_sibling_constellation_manifest, sign_adopted_recovered_manifest,
    sign_provisioned_device_manifest, sign_revoked_device_manifest,
};
use super::session_gate::SessionPolicyContext;
use super::trace::{FabricTraceKind, FabricTraceSink};
use super::transfer::BaoTransferEngine;
use super::tribunal::{PseudonymTribunalState, execute_tier3_voucher_chain_slash};
use super::types::{
    ActorModerationState, ApkBinaryBytes, ApkSeederRole, ApkVersionCode, AppStatePlaintext, AppVisibility,
    AttestationPosture, AuthEnvelope56, AuthenticatedCapsuleOpen, BackupPresence, BackupRevision, BaoRootDigest,
    BlobAad, ByteCount, CapabilityRights, CapsuleBudgetDelta, CapsuleDigest, CapsuleZeroizeMode, CasCid, CausalSeq, CertSha256, ClockSkewMs,
    CorroborationCount, CouncilVerifyingKeys, DeterministicEpochSeed, DeviceCount, DeviceId, DeviceLabel, DisplayName,
    DisplayNameHint, EndpointSpec, EntityId, EpochNum, EpochTag, ExplicitScopeChanged, FabricHandle, HlcInstant,
    HlcLogical, HlcPhysicalMs, IndictmentSilentPurge, InfraCapabilityHeld, InstallConsent, InvitePsk32, KdfDomain,
    KeyImage32, LinkMediumTag, LocalBoardOptIn, LocalBoardParticipation, LocalDensityCount,
    MagicHeader4, ManifestEpoch,
    MbmlRatioQ16, MimeType, MlDsaSigningKey, MlDsaVerifyingKey, MlKemDecapsKey, MlKemEncapsKey, MulticastPermission,
    OnlineStatus, OpaqueRecordPayload, PairModeKind, PairTicketUri, ParentFold, PeerCount, PreimageAnchor24,
    PreimageMasterSeed, PrincipalId, ProfileBio, ProfileImageBytes, ProfileRevision, ProximityConductanceQ16, RecordCount,
    RecordEditKind, RecoveryRotationPolicy, RecoverySecret, RelayClearPolicy, RevocationStatus, RootId, ScopeId,
    ScopePopulation, SealedCiphertext, SeptalAtpCount, StateNamespace, StewardCosignerCount, StewardCount, TableSlotCap, UlaIpv6Addr,
    UnixSecs, VaultAeadKey, VaultDirPath, VaultFileName, VaultFilePath, VerifiedApkManifest, VerifiedApkWitness,
    VerifiedDeviceManifest, VerifiedEquivocationProof, VerifiedScopeCommit, VoucherChain, WalEntrySlice,
    WalKeyDomain, derive_local_island_aead_key,
};
use crate::apk_updater::{
    ApkEquivocationProof, ApkReleaseManifest, ApkUpdaterState,
    ApkWitnessAttestation, DisjointQuorumEvaluation, MIN_DISJOINT_WITNESSES, MIN_SUITE01_RELEASE_SIGS, PeerTrustLineage,
    REQUIRED_QUORUM_BRANCHES, StagedVerifiedApk, complete_or_rollback_post_update_migration, compute_apk_hashes_and_outboard,
    create_pre_update_snapshot, evaluate_disjoint_quorum, ip_prefix_bucket_from_socket_addr, verify_apk_bao_slice,
    write_bytes_atomic_sync,
};
use crate::constellation::{ConstellationDeviceEntry, SignedDeviceManifest};
use crate::error::UiError;
use crate::transport::SignedDhtAuthorRecord;
use crate::mycblob::MycblobStreamer;
use crate::transport::PeerTrustEntry;
use crate::verified_fabric_fsm::{
    MAX_CONTACT_POLICY_SET_ENTRIES, MAX_DHT_AUTHOR_RECORDS, MAX_KERNEL_APP_STATES,
    MAX_KERNEL_CAPSULES, MAX_KERNEL_FRIEND_TICKETS, MAX_KERNEL_KNOWN_ROOT_KEYS,
    MAX_KERNEL_LOCAL_SCOPE_ANCHORS, MAX_KERNEL_PAIR_SEEDS, MAX_KERNEL_PEER_MANIFESTS,
    MAX_KERNEL_PURGED_ENTRIES, MAX_KERNEL_SERIALIZED_BUDGET_BYTES, MAX_KNOWN_CAS_CIDS,
    MAX_MESH_RELAY_ADDRS,
};
use crate::verified_kernels::{
    MAX_APK_WITNESS_VERSIONS, MAX_APK_WITNESSES_PER_VERSION, VAULT_BOOT_CLEAN_FRESH,
    VAULT_BOOT_LOAD_CURRENT, VAULT_BOOT_LOAD_FORWARD_COMPAT, VAULT_BOOT_MIGRATE_UPGRADE, VAULT_BOOT_QUARANTINE_CORRUPT,
    VAULT_VERSION_CURRENT, authorize_apk_update_release_kernel, authorize_l2_multicast_impulse,
    authorize_local_board_materialization_kernel, authorize_silent_indictment_fabric_purge_kernel,
    classify_vault_boot_disposition, decide_constellation_manifest_epoch,
    emergent_gossip_fanout_kernel, is_dht_author_lease_live, verify_device_root_binding_gate,
};

/// Compile-time enforced side-effect batch returned by every mutating
/// [`FabricCoreKernel`] transition.
#[must_use = "KernelSideEffects must be applied to rateless stores, recovery anchor, WAL, and event bus"]
#[derive(Clone, Debug, Default)]
pub(crate) struct KernelSideEffects {
    pub dirty_rateless: DirtyRateless,
    pub refresh_recovery_anchor: bool,
    pub wal_entries: Vec<FabricWalEntry>,
    pub fabric_events: Vec<FabricEvent>,
}

impl KernelSideEffects {
    #[inline]
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.dirty_rateless.is_clean()
            && !self.refresh_recovery_anchor
            && self.wal_entries.is_empty()
            && self.fabric_events.is_empty()
    }

    #[inline]
    #[must_use]
    pub(crate) const fn invalidates_all_roots(&self) -> bool {
        self.dirty_rateless.is_all()
    }

    pub(crate) fn mark_all_rateless_dirty(&mut self) {
        self.dirty_rateless.mark_all();
    }

    pub(crate) fn mark_root_dirty(&mut self, root: RootId) {
        self.dirty_rateless.mark_root(root);
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.dirty_rateless.merge(other.dirty_rateless);
        self.refresh_recovery_anchor |= other.refresh_recovery_anchor;
        self.wal_entries.extend(other.wal_entries);
        self.fabric_events.extend(other.fabric_events);
    }
}

/// Incremental encrypted WAL delta record CBOR-serialized inside each `ChainedAeadWal` frame.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum FabricWalEntry {
    UpsertCapsule { scope_id: ScopeId, entity_id: EntityId, capsule: SpacetimeCapsule, plaintext: Option<OpaqueRecordPayload> },
    PurgeKeys { keys: Vec<(ScopeId, EntityId)>, entities: Vec<EntityId> },
    AppState { namespace: StateNamespace, blob: AppStatePlaintext },
    CustodyAck { entity_id: EntityId, acked_at_ms: u64 },
    ContactPolicy { root_id: RootId, is_close: bool, is_soft_bridge: bool, is_blocked: bool },
    UpsertCustodian { capsule: SpacetimeCapsule },
    OutboundCustodyDrop(OutboundCustodyDropWal),
    NetworkTrustSnapshot(EigenTrustSnapshot),
    LocalBoardOptIn(LocalBoardOptIn),
    BlockPseudonym(PseudonymPrincipalId),
    AdmitFloodSlash(LocalFloodSlash),
    RevokeRoot { root_id: RootId },
    IndictmentSilentPurge { entities: Vec<EntityId>, bao_roots: Vec<BaoRootDigest> },
    Unknown { raw_cbor: Vec<u8> },
}

#[derive(Serialize)]
enum KnownFabricWalEntryRef<'a> {
    UpsertCapsule { scope_id: &'a ScopeId, entity_id: &'a EntityId, capsule: &'a SpacetimeCapsule, plaintext: &'a Option<OpaqueRecordPayload> },
    PurgeKeys { keys: &'a [(ScopeId, EntityId)], entities: &'a [EntityId] },
    AppState { namespace: &'a StateNamespace, blob: &'a AppStatePlaintext },
    CustodyAck { entity_id: &'a EntityId, acked_at_ms: u64 },
    ContactPolicy { root_id: &'a RootId, is_close: bool, is_soft_bridge: bool, is_blocked: bool },
    UpsertCustodian { capsule: &'a SpacetimeCapsule },
    OutboundCustodyDrop(&'a OutboundCustodyDropWal),
    NetworkTrustSnapshot(&'a EigenTrustSnapshot),
    LocalBoardOptIn(&'a LocalBoardOptIn),
    BlockPseudonym(&'a PseudonymPrincipalId),
    AdmitFloodSlash(&'a LocalFloodSlash),
    RevokeRoot { root_id: &'a RootId },
    IndictmentSilentPurge { entities: &'a [EntityId], bao_roots: &'a [BaoRootDigest] },
}

#[derive(Deserialize)]
#[allow(clippy::large_enum_variant)]
enum KnownFabricWalEntryOwned {
    UpsertCapsule { scope_id: ScopeId, entity_id: EntityId, capsule: SpacetimeCapsule, plaintext: Option<OpaqueRecordPayload> },
    PurgeKeys { keys: Vec<(ScopeId, EntityId)>, entities: Vec<EntityId> },
    AppState { namespace: StateNamespace, blob: AppStatePlaintext },
    CustodyAck { entity_id: EntityId, acked_at_ms: u64 },
    ContactPolicy { root_id: RootId, is_close: bool, is_soft_bridge: bool, is_blocked: bool },
    UpsertCustodian { capsule: SpacetimeCapsule },
    OutboundCustodyDrop(OutboundCustodyDropWal),
    NetworkTrustSnapshot(EigenTrustSnapshot),
    LocalBoardOptIn(LocalBoardOptIn),
    BlockPseudonym(PseudonymPrincipalId),
    AdmitFloodSlash(LocalFloodSlash),
    RevokeRoot { root_id: RootId },
    IndictmentSilentPurge { entities: Vec<EntityId>, bao_roots: Vec<BaoRootDigest> },
}

impl From<KnownFabricWalEntryOwned> for FabricWalEntry {
    fn from(v: KnownFabricWalEntryOwned) -> Self {
        use KnownFabricWalEntryOwned as K;
        match v {
            K::UpsertCapsule { scope_id, entity_id, capsule, plaintext } => Self::UpsertCapsule { scope_id, entity_id, capsule, plaintext },
            K::PurgeKeys { keys, entities } => Self::PurgeKeys { keys, entities },
            K::AppState { namespace, blob } => Self::AppState { namespace, blob },
            K::CustodyAck { entity_id, acked_at_ms } => Self::CustodyAck { entity_id, acked_at_ms },
            K::ContactPolicy { root_id, is_close, is_soft_bridge, is_blocked } => Self::ContactPolicy { root_id, is_close, is_soft_bridge, is_blocked },
            K::UpsertCustodian { capsule } => Self::UpsertCustodian { capsule },
            K::OutboundCustodyDrop(d) => Self::OutboundCustodyDrop(d),
            K::NetworkTrustSnapshot(s) => Self::NetworkTrustSnapshot(s),
            K::LocalBoardOptIn(o) => Self::LocalBoardOptIn(o),
            K::BlockPseudonym(p) => Self::BlockPseudonym(p),
            K::AdmitFloodSlash(s) => Self::AdmitFloodSlash(s),
            K::RevokeRoot { root_id } => Self::RevokeRoot { root_id },
            K::IndictmentSilentPurge { entities, bao_roots } => Self::IndictmentSilentPurge { entities, bao_roots },
        }
    }
}

impl Serialize for FabricWalEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use KnownFabricWalEntryRef as R;
        match self {
            Self::UpsertCapsule { scope_id, entity_id, capsule, plaintext } => R::UpsertCapsule { scope_id, entity_id, capsule, plaintext }.serialize(serializer),
            Self::PurgeKeys { keys, entities } => R::PurgeKeys { keys, entities }.serialize(serializer),
            Self::AppState { namespace, blob } => R::AppState { namespace, blob }.serialize(serializer),
            Self::CustodyAck { entity_id, acked_at_ms } => R::CustodyAck { entity_id, acked_at_ms: *acked_at_ms }.serialize(serializer),
            Self::ContactPolicy { root_id, is_close, is_soft_bridge, is_blocked } => {
                R::ContactPolicy { root_id, is_close: *is_close, is_soft_bridge: *is_soft_bridge, is_blocked: *is_blocked }.serialize(serializer)
            }
            Self::UpsertCustodian { capsule } => R::UpsertCustodian { capsule }.serialize(serializer),
            Self::OutboundCustodyDrop(d) => R::OutboundCustodyDrop(d).serialize(serializer),
            Self::NetworkTrustSnapshot(s) => R::NetworkTrustSnapshot(s).serialize(serializer),
            Self::LocalBoardOptIn(o) => R::LocalBoardOptIn(o).serialize(serializer),
            Self::BlockPseudonym(p) => R::BlockPseudonym(p).serialize(serializer),
            Self::AdmitFloodSlash(s) => R::AdmitFloodSlash(s).serialize(serializer),
            Self::RevokeRoot { root_id } => R::RevokeRoot { root_id }.serialize(serializer),
            Self::IndictmentSilentPurge { entities, bao_roots } => R::IndictmentSilentPurge { entities, bao_roots }.serialize(serializer),
            Self::Unknown { raw_cbor } => ciborium::from_reader::<ciborium::Value, _>(raw_cbor.as_slice())
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for FabricWalEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?;
        if let Ok(known) = val.deserialized::<KnownFabricWalEntryOwned>() {
            return Ok(Self::from(known));
        }
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&val, &mut raw_cbor).map_err(serde::de::Error::custom)?;
        Ok(Self::Unknown { raw_cbor })
    }
}

pub(crate) fn encode_fabric_wal_entry(entry: &FabricWalEntry) -> Result<Zeroizing<Vec<u8>>, UiError> {
    let mut out = Zeroizing::new(Vec::with_capacity(512));
    ciborium::into_writer(entry, &mut *out).map_err(|e| UiError::InvalidIpcRequest(format!("encode WAL entry: {e}")))?;
    Ok(out)
}

pub(crate) fn decode_fabric_wal_entry(bytes: WalEntrySlice<'_>) -> Option<FabricWalEntry> {
    ciborium::from_reader::<FabricWalEntry, _>(bytes.as_bytes()).ok()
}

/// Typed allowance for blocked peer friendship-dissolution capsules during remote ingress.
pub(crate) type AdmittedRemoteCapsule =
    (AuthorizedRecord, SpacetimeCapsule, Option<CapsuleDigest>, ByteCount, KernelSideEffects);
pub(crate) type SystemControlManifestMutation = (Option<CapsuleDigest>, KernelSideEffects);

/// Current persisted encrypted fabric vault schema (`MYC6` / `MYCH`, `version = 7`).
pub(crate) const PERSISTED_FABRIC_VAULT_VERSION: u32 = VAULT_VERSION_CURRENT;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct PersistedFabricVault {
    #[serde(default)] pub version: u32,
    #[serde(default)] pub causal_seq: CausalSeq,
    #[serde(default)] pub capsules: Vec<SpacetimeCapsule>,
    #[serde(default)] pub raw_plaintexts: Vec<(ScopeId, EntityId, Vec<u8>)>,
    #[serde(default)] pub custody: PersistedOscCustodyState,
    #[serde(default)] pub known_root_kem_eks: Vec<(RootId, MlKemEncapsKey)>,
    #[serde(default, with = "serde_bytes")] pub scope_ratchets_cbor: Vec<u8>,
    #[serde(default)] pub scope_commits: Vec<(ScopeId, Vec<SignedScopeEpochCommit>)>,
    #[serde(default)] pub relay_addrs: Vec<EndpointSpec>,
    #[serde(default)] pub relay_addrs_explicitly_cleared: bool,
    #[serde(default)] pub hlc_physical_ms: HlcPhysicalMs,
    #[serde(default)] pub hlc_logical: HlcLogical,
    #[serde(default)] pub dht_author_records: Vec<SignedDhtAuthorRecord>,
    #[serde(default)] pub local_device_manifest: Option<SignedDeviceManifest>,
    #[serde(default)] pub peer_device_manifests: Vec<SignedDeviceManifest>,
    #[serde(default)] pub known_root_vks: Vec<(RootId, MlDsaVerifyingKey)>,
    #[serde(default)] pub peer_active_contact_roots: Vec<(RootId, Vec<RootId>)>,
    #[serde(default)] pub network_trust_snapshot: Option<EigenTrustSnapshot>,
    #[serde(default)] pub core: CorePersistedFields,
}

pub(crate) struct HydrateEngineParams {
    pub vault_dir: VaultDirPath,
    pub temp_cleanup_dir: Option<VaultDirPath>,
    pub vault: FabricVaultController,
    pub device_id: DeviceId,
    pub device_sig_vk: MlDsaVerifyingKey,
    pub local_kem_ek: MlKemEncapsKey,
    pub local_kem_pair: Option<(MlKemEncapsKey, MlKemDecapsKey)>,
    pub loaded_id: PersistedIdentityFile,
    pub local_recovery_secret: Option<RecoverySecret>,
    pub local_cap_rights: CapabilityRights,
    pub local_posture_tier: AttestationPosture,
    pub blobs: MycblobStreamer,
}

pub(crate) struct HydratedEngineCore {
    pub kernel: FabricCoreKernel,
    pub custody: OscCustodyStore,
    pub transfer: BaoTransferEngine,
    pub network_trust: Arc<EigenTrustNetworkPort>,
    pub records_revision: Arc<AtomicU64>,
    pub trace_sink_slot: Arc<StdMutex<Option<Arc<FabricTraceSink>>>>,
    pub replayed_custodians: Vec<SpacetimeCapsule>,
    pub relay_addrs: Vec<EndpointSpec>,
    pub relay_addrs_explicitly_cleared: bool,
    pub dht_author_records: HashMap<RootId, SignedDhtAuthorRecord>,
    pub peer_active_contact_roots: HashMap<RootId, Vec<RootId>>,
}

/// Loaded encrypted state vault + healed `ChainedAeadWal` durability port.
pub(crate) struct LoadedVaultAndWal<T> {
    pub persisted: Option<T>,
    pub replayed_wal_entries: Vec<FabricWalEntry>,
    pub wal_port: Arc<ChainedWalDurabilityPort>,
    pub needs_initial_checkpoint: bool,
}

/// Shared boot parameters for [`FabricCoreKernel::new_from_boot`].
pub(crate) struct CoreFabricBoot {
    pub vault_dir: VaultDirPath,
    pub temp_cleanup_dir: Option<VaultDirPath>,
    pub vault: FabricVaultController,
    pub local_peer_id: DeviceId,
    pub local_root_id: RootId,
    pub local_cap_rights: CapabilityRights,
    pub local_posture_tier: AttestationPosture,
    pub local_device_sig_vk: MlDsaVerifyingKey,
    pub local_kem_pair: Option<(MlKemEncapsKey, MlKemDecapsKey)>,
    pub local_suite03_vk: MlDsaVerifyingKey,
    pub local_suite03_sk: MlDsaSigningKey,
    pub local_preimage_master_seed: PreimageMasterSeed,
    pub local_recovery_secret: Option<RecoverySecret>,
    pub local_backup_revision: BackupRevision,
    pub local_handle: FabricHandle,
    pub local_device_manifest: SignedDeviceManifest,
    pub peer_device_manifests: BTreeMap<RootId, SignedDeviceManifest>,
    pub known_root_vks: HashMap<RootId, MlDsaVerifyingKey>,
    pub known_root_kem_eks: BTreeMap<RootId, MlKemEncapsKey>,
    pub scope_ratchets: ScopeRatchetManager,
    pub scope_commits: HashMap<ScopeId, Vec<SignedScopeEpochCommit>>,
    pub capsules: BTreeMap<(ScopeId, EntityId), SpacetimeCapsule>,
    pub raw_plaintexts: BTreeMap<(ScopeId, EntityId), OpaqueRecordPayload>,
    pub hlc: HlcInstant,
    pub causal_seq: CausalSeq,
    pub records_revision: Arc<AtomicU64>,
    pub network_trust: Arc<EigenTrustNetworkPort>,
    pub trace_sink_slot: Arc<StdMutex<Option<Arc<FabricTraceSink>>>>,
}

/// Shared persisted profile, purge, and contact-policy fields hydrated into [`FabricCoreKernel`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CorePersistedFields {
    #[serde(default)] pub local_display_name: DisplayName,
    #[serde(default)] pub local_bio: ProfileBio,
    #[serde(default)] pub local_avatar_bytes: Option<ProfileImageBytes>,
    #[serde(default)] pub local_avatar_mime: Option<MimeType>,
    #[serde(default)] pub local_banner_bytes: Option<ProfileImageBytes>,
    #[serde(default)] pub local_banner_mime: Option<MimeType>,
    #[serde(default)] pub local_profile_revision: ProfileRevision,
    #[serde(default)] pub purged_entities: HashSet<EntityId>,
    #[serde(default)] pub purged_keys: HashSet<(ScopeId, EntityId)>,
    #[serde(default)] pub close_contact_roots: BTreeSet<RootId>,
    #[serde(default)] pub soft_bridge_roots: BTreeSet<RootId>,
    #[serde(default)] pub blocked_roots: BTreeSet<RootId>,
    #[serde(default)] pub revoked_roots: HashSet<RootId>,
    #[serde(default)] pub app_states: BTreeMap<StateNamespace, AppStatePlaintext>,
    #[serde(default)] pub local_board_opted_in: LocalBoardOptIn,
    #[serde(default)] pub blocked_pseudonyms: BTreeSet<PseudonymPrincipalId>,
    #[serde(default)] pub slashed_pseudonyms: Vec<(KeyImage32, RlnBurstWindow, LocalFloodSlash)>,
    #[serde(default)] pub indicted_bao_roots: BTreeSet<[u8; 32]>,
    #[serde(default)] pub known_cas_cids: BTreeSet<CasCid>,
    #[serde(default, with = "super::types::serde_opt_invite_psk32")] pub active_invite_psk: Option<InvitePsk32>,
    #[serde(default)] pub last_friend_ticket_uris: Vec<String>,
    #[serde(default)] pub deterministic_pair_seeds: Vec<(ScopeId, DeterministicEpochSeed)>,
}

const MAX_PENDING_FUTURE_SCOPE_COMMITS_PER_SCOPE: usize = 32;
const MAX_PENDING_FUTURE_SCOPE_COMMIT_SCOPES: usize = 256;
const MAX_WAL_RATCHET_FAST_FORWARD_STEPS: u64 = PREIMAGE_CHAIN_DEPTH;

/// Shared encapsulated sovereign fabric kernel.
///
/// `capsules`, `digest_index`, `raw_plaintexts`, `scope_ratchets`,
/// `local_device_manifest`, `peer_device_manifests`, `scope_policy`, and
/// `anchor_dirty_gen` are **strictly private** to this module.
pub(crate) struct FabricCoreKernel {
    pub vault_dir: VaultDirPath,
    pub temp_cleanup_dir: Option<VaultDirPath>,
    pub vault: FabricVaultController,
    pub local_peer_id: DeviceId,
    pub local_root_id: RootId,
    pub local_cap_rights: CapabilityRights,
    pub local_posture_tier: AttestationPosture,
    pub local_device_sig_vk: MlDsaVerifyingKey,
    pub local_kem_pair: Option<(MlKemEncapsKey, MlKemDecapsKey)>,
    pub local_suite03_vk: MlDsaVerifyingKey,
    pub local_suite03_sk: MlDsaSigningKey,
    pub local_preimage_master_seed: PreimageMasterSeed,
    pub local_recovery_secret: Option<RecoverySecret>,
    pub local_backup_revision: BackupRevision,
    pub local_handle: FabricHandle,
    pub local_display_name: DisplayName,
    pub local_bio: ProfileBio,
    pub local_avatar_bytes: Option<ProfileImageBytes>,
    pub local_avatar_mime: Option<MimeType>,
    pub local_banner_bytes: Option<ProfileImageBytes>,
    pub local_banner_mime: Option<MimeType>,
    pub local_profile_revision: ProfileRevision,
    pub known_root_vks: HashMap<RootId, MlDsaVerifyingKey>,
    pub known_root_kem_eks: BTreeMap<RootId, MlKemEncapsKey>,
    pub septum: SeptalPoreController,
    pub scope_commits: HashMap<ScopeId, Vec<SignedScopeEpochCommit>>,
    pub local_scope_anchors: HashMap<(ScopeId, EpochTag), PreimageAnchor24>,
    pub purged_entities: HashSet<EntityId>,
    pub purged_keys: HashSet<(ScopeId, EntityId)>,
    pub app_states: BTreeMap<StateNamespace, AppStatePlaintext>,
    pub admission_hook: Arc<dyn RecordAdmissionHook>,
    pub hlc: HlcInstant,
    pub mesh_clock_offset: ClockSkewMs,
    pub simulated_clock_skew: ClockSkewMs,
    pub causal_seq: CausalSeq,
    pub app_visibility: AppVisibility,
    pub apk_updater: ApkUpdaterState,
    pub release_council_vks: Option<CouncilVerifyingKeys>,
    pub network_trust: Arc<EigenTrustNetworkPort>,
    pub trace_sink_slot: Arc<StdMutex<Option<Arc<FabricTraceSink>>>>,
    pub records_revision: Arc<AtomicU64>,

    // --- Strictly Private Encapsulated Kernel Fields ---
    capsules: BTreeMap<(ScopeId, EntityId), SpacetimeCapsule>,
    digest_index: HashMap<CapsuleDigest, (ScopeId, EntityId)>,
    raw_plaintexts: BTreeMap<(ScopeId, EntityId), OpaqueRecordPayload>,
    serialized_capsule_bytes: usize,
    scope_ratchets: ScopeRatchetManager,
    local_device_manifest: SignedDeviceManifest,
    peer_device_manifests: BTreeMap<RootId, SignedDeviceManifest>,
    scope_policy: ContactPolicyState,
    anchor_dirty_gen: AnchorDirtyTracker,
    deterministic_pair_seeds: BTreeMap<ScopeId, DeterministicEpochSeed>,
    last_friend_ticket_uris: Vec<String>,
    last_recovered_friend_tickets: Vec<PairTicketUri>,
    pending_future_scope_commits: BTreeMap<ScopeId, Vec<SignedScopeEpochCommit>>,
    local_board: LocalBoardParticipation,
    tribunal: PseudonymTribunalState,
    known_cas_cids: BTreeSet<CasCid>,
    active_invite_psk: Option<InvitePsk32>,
}

#[inline]
fn slot_serialized_bytes(cap: &SpacetimeCapsule, pt: Option<&OpaqueRecordPayload>) -> usize {
    256usize
        .saturating_add(cap.encrypted_payload.len())
        .saturating_add(pt.map_or(0, |p| p.as_bytes().len()))
}

impl Drop for FabricCoreKernel {
    fn drop(&mut self) {
        if let Some(dir) = self.temp_cleanup_dir.take() {
            dir.remove_dir_best_effort();
        }
    }
}

impl FabricCoreKernel {
    pub(crate) fn new_from_boot(mut boot: CoreFabricBoot, p: CorePersistedFields) -> Self {
        let display_name = if p.local_display_name.as_str().is_empty() {
            DisplayName::from_handle_fallback(&boot.local_handle)
        } else {
            p.local_display_name
        };
        let tribunal = PseudonymTribunalState::from_persisted(
            p.blocked_pseudonyms,
            p.slashed_pseudonyms,
            p.indicted_bao_roots,
        );
        let purged_entities: HashSet<EntityId> = p.purged_entities.into_iter().take(MAX_KERNEL_PURGED_ENTRIES).collect();
        let purged_keys: HashSet<(ScopeId, EntityId)> = p.purged_keys.into_iter().take(MAX_KERNEL_PURGED_ENTRIES).collect();
        let indicted_boot_keys: Vec<(ScopeId, EntityId)> = boot
            .capsules
            .iter()
            .filter(|(k, cap)| {
                purged_entities.contains(&k.1)
                    || purged_keys.contains(k)
                    || tribunal.is_bao_root_indicted(&cap.bao_payload_root)
            })
            .map(|(&k, _)| k)
            .collect();
        for k in indicted_boot_keys {
            if let Some(mut old_cap) = boot.capsules.remove(&k) {
                old_cap.encrypted_payload.zeroize();
                old_cap.into_tombstone(old_cap.header.hlc_ms, 0, [0u8; 56]);
            }
            if let Some(old_pt) = boot.raw_plaintexts.remove(&k) {
                old_pt.into_vec().zeroize();
            }
        }
        boot.raw_plaintexts.retain(|k, _| boot.capsules.get(k).is_some_and(|c| !c.header.is_tombstone()));
        let mut digest_index = HashMap::with_capacity(boot.capsules.len().min(MAX_KERNEL_CAPSULES));
        let mut serialized_capsule_bytes = 0usize;
        for (&k, cap) in &boot.capsules {
            digest_index.insert(CapsuleDigest::from_raw_bytes(cap.state_digest()), k);
            serialized_capsule_bytes = serialized_capsule_bytes.saturating_add(slot_serialized_bytes(
                cap,
                boot.raw_plaintexts.get(&k),
            ));
        }
        let mut revoked_roots = p.revoked_roots;
        for rev_id in &boot.local_device_manifest.revoked_device_ids {
            let _ = bounded_hash_set_insert(&mut revoked_roots, RootId::from_raw_bytes(*rev_id), TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
        }
        for m in boot.peer_device_manifests.values() {
            for rev_id in &m.revoked_device_ids {
                let _ = bounded_hash_set_insert(&mut revoked_roots, RootId::from_raw_bytes(*rev_id), TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
            }
        }
        let mut scope_policy = ContactPolicyState {
            close_contact_roots: p.close_contact_roots,
            soft_bridge_roots: p.soft_bridge_roots,
            blocked_roots: p.blocked_roots,
            revoked_roots,
        };
        clamp_contact_policy_state(&mut scope_policy);
        let deterministic_pair_seeds: BTreeMap<ScopeId, DeterministicEpochSeed> =
            p.deterministic_pair_seeds.into_iter().take(MAX_KERNEL_PAIR_SEEDS).collect();
        let mut last_friend_ticket_uris = p.last_friend_ticket_uris;
        last_friend_ticket_uris.truncate(MAX_KERNEL_FRIEND_TICKETS);
        let local_board = LocalBoardParticipation::from_opt_in(p.local_board_opted_in);
        bounded_btree_map_insert(
            &mut boot.peer_device_manifests,
            boot.local_root_id,
            boot.local_device_manifest.clone(),
            TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS),
            Some(&boot.local_root_id),
        );
        while boot.peer_device_manifests.len() > MAX_KERNEL_PEER_MANIFESTS {
            let Some(vk) = boot.peer_device_manifests.keys().find(|&&k| k != boot.local_root_id).copied() else { break };
            boot.peer_device_manifests.remove(&vk);
        }
        while boot.known_root_vks.len() > MAX_KERNEL_KNOWN_ROOT_KEYS {
            let Some(vk) = boot.known_root_vks.keys().filter(|&&k| k != boot.local_root_id).min().copied() else { break };
            boot.known_root_vks.remove(&vk);
        }
        while boot.known_root_kem_eks.len() > MAX_KERNEL_KNOWN_ROOT_KEYS {
            let Some(vk) = boot.known_root_kem_eks.keys().find(|&&k| k != boot.local_root_id).copied() else { break };
            boot.known_root_kem_eks.remove(&vk);
        }
        let mut bounded_scope_commits = HashMap::new();
        for (_, list) in boot.scope_commits {
            for commit in list {
                let sid = ScopeId::from_raw_bytes(commit.scope_id);
                let _ = bounded_scope_commit_insert(&mut bounded_scope_commits, sid, commit);
            }
        }
        let app_states: BTreeMap<StateNamespace, AppStatePlaintext> =
            p.app_states.into_iter().take(MAX_KERNEL_APP_STATES).collect();
        let known_cas_cids: BTreeSet<CasCid> =
            p.known_cas_cids.into_iter().take(MAX_KNOWN_CAS_CIDS).collect();
        let mut kernel = Self {
            vault_dir: boot.vault_dir,
            temp_cleanup_dir: boot.temp_cleanup_dir,
            vault: boot.vault,
            local_peer_id: boot.local_peer_id,
            local_root_id: boot.local_root_id,
            local_cap_rights: boot.local_cap_rights,
            local_posture_tier: boot.local_posture_tier,
            local_device_sig_vk: boot.local_device_sig_vk,
            local_kem_pair: boot.local_kem_pair,
            local_suite03_vk: boot.local_suite03_vk,
            local_suite03_sk: boot.local_suite03_sk,
            local_preimage_master_seed: boot.local_preimage_master_seed,
            local_recovery_secret: boot.local_recovery_secret,
            local_backup_revision: boot.local_backup_revision,
            local_handle: boot.local_handle,
            local_display_name: display_name,
            local_bio: p.local_bio,
            local_avatar_bytes: p.local_avatar_bytes,
            local_avatar_mime: p.local_avatar_mime,
            local_banner_bytes: p.local_banner_bytes,
            local_banner_mime: p.local_banner_mime,
            local_profile_revision: ProfileRevision::new(p.local_profile_revision.get().max(1)),
            known_root_vks: boot.known_root_vks,
            known_root_kem_eks: boot.known_root_kem_eks,
            septum: SeptalPoreController::new(PeerId(*boot.local_peer_id.as_bytes())),
            scope_commits: bounded_scope_commits,
            local_scope_anchors: HashMap::new(),
            purged_entities,
            purged_keys,
            app_states,
            admission_hook: Arc::new(DefaultSingleAuthorAdmission),
            hlc: boot.hlc,
            mesh_clock_offset: ClockSkewMs::ZERO,
            simulated_clock_skew: ClockSkewMs::ZERO,
            causal_seq: boot.causal_seq,
            app_visibility: AppVisibility::Background,
            apk_updater: ApkUpdaterState::default(),
            release_council_vks: None,
            network_trust: boot.network_trust,
            trace_sink_slot: boot.trace_sink_slot,
            records_revision: boot.records_revision,
            capsules: boot.capsules,
            digest_index,
            raw_plaintexts: boot.raw_plaintexts,
            serialized_capsule_bytes,
            scope_ratchets: boot.scope_ratchets,
            local_device_manifest: boot.local_device_manifest,
            peer_device_manifests: boot.peer_device_manifests,
            scope_policy,
            anchor_dirty_gen: AnchorDirtyTracker::new(),
            deterministic_pair_seeds,
            last_friend_ticket_uris,
            last_recovered_friend_tickets: Vec::new(),
            pending_future_scope_commits: BTreeMap::new(),
            local_board,
            tribunal,
            known_cas_cids,
            active_invite_psk: p.active_invite_psk,
        };
        kernel.prune_capsules_to_budget(None, CapsuleBudgetDelta::ZERO);
        kernel.ensure_self_root_scope();
        let persisted_pair_seeds: Vec<(ScopeId, DeterministicEpochSeed)> = kernel
            .deterministic_pair_seeds
            .iter()
            .map(|(&sid, &sec)| (sid, sec))
            .collect();
        let lrid = kernel.local_root_id;
        for (sid, sec) in persisted_pair_seeds {
            if !kernel.has_scope_ratchet(sid) {
                let tag = kernel.scope_ratchets.grant_deterministic_writer(
                    *sid.as_bytes(),
                    &sec.to_caps_seed(),
                    *lrid.as_bytes(),
                );
                let _ = kernel.ensure_scope_anchor_cached(sid, EpochTag::from_caps_tag(tag));
            }
        }
        let pruned_tickets = kernel.prune_cached_friend_ticket_uris();
        kernel.last_recovered_friend_tickets = pruned_tickets;
        let self_sid = ScopeId::self_root(lrid);
        let unhydrated_self_caps: Vec<((ScopeId, EntityId), SpacetimeCapsule)> = kernel
            .capsules
            .iter()
            .filter(|(k, c)| {
                k.0 == self_sid
                    && c.policy == ScopePolicy::SelfOnly
                    && !c.header.is_tombstone()
                    && c.author_root_id == *lrid.as_bytes()
                    && !kernel.raw_plaintexts.contains_key(k)
            })
            .map(|(&k, c)| (k, c.clone()))
            .collect();
        for (k, c) in unhydrated_self_caps {
            if let Ok(pt) = kernel.open_inbound_capsule_in_scope(&c) {
                kernel.serialized_capsule_bytes = kernel.serialized_capsule_bytes.saturating_add(pt.as_bytes().len());
                kernel.raw_plaintexts.insert(k, pt);
            }
        }
        kernel.prune_capsules_to_budget(None, CapsuleBudgetDelta::ZERO);
        if kernel.local_board.is_opted_in() {
            kernel.ensure_local_island_scope_if_opted_in(ScopeId::local_board(), kernel.local_root_id);
        }
        kernel
    }

    fn remove_capsule_slot_1to1(&mut self, key: (ScopeId, EntityId), zeroize_mode: CapsuleZeroizeMode) -> Option<SpacetimeCapsule> {
        let mut removed = self.capsules.remove(&key)?;
        let old_pt = self.raw_plaintexts.remove(&key);
        let footprint = slot_serialized_bytes(&removed, old_pt.as_ref());
        self.serialized_capsule_bytes = self.serialized_capsule_bytes.saturating_sub(footprint);
        let od = CapsuleDigest::from_raw_bytes(removed.state_digest());
        if self.digest_index.get(&od) == Some(&key) {
            self.digest_index.remove(&od);
        }
        if zeroize_mode.should_zeroize() {
            removed.encrypted_payload.zeroize();
            removed.into_tombstone(removed.header.hlc_ms, 0, [0u8; 56]);
            if let Some(pt) = old_pt {
                pt.into_vec().zeroize();
            }
        }
        Some(removed)
    }

    fn prune_capsules_to_budget(&mut self, protect_key: Option<(ScopeId, EntityId)>, incoming_extra: CapsuleBudgetDelta) {
        let max_count_for_new = if protect_key.is_some_and(|k| !self.capsules.contains_key(&k)) {
            MAX_KERNEL_CAPSULES.saturating_sub(1)
        } else {
            MAX_KERNEL_CAPSULES
        };
        let self_rec_scope = self.local_recovery_secret.as_ref().map(|s| ScopeId::self_recovery(s).0);
        while self.capsules.len() > max_count_for_new
            || self.serialized_capsule_bytes.saturating_add(incoming_extra.get()) > MAX_KERNEL_SERIALIZED_BUDGET_BYTES
        {
            let victim = self
                .capsules
                .iter()
                .filter(|&(&k, _)| Some(k) != protect_key)
                .min_by_key(|&(&k, cap)| {
                    let is_rec = Some(k.0) == self_rec_scope;
                    let is_protected_policy =
                        cap.policy == ScopePolicy::SelfOnly || cap.policy == ScopePolicy::SystemControl;
                    let not_tombstone = !cap.header.is_tombstone();
                    (is_rec, is_protected_policy, not_tombstone, cap.header.hlc_ms, k)
                })
                .map(|(&k, _)| k);
            let Some(vk) = victim else { break };
            let _ = self.remove_capsule_slot_1to1(vk, CapsuleZeroizeMode::RetainMetadataOnly);
        }
        debug_assert!(self.capsules.len() <= MAX_KERNEL_CAPSULES);
    }

    pub(crate) fn insert_known_root_vk(&mut self, rid: RootId, vk: MlDsaVerifyingKey) {
        let lrid = self.local_root_id;
        bounded_hash_map_insert(&mut self.known_root_vks, rid, vk, TableSlotCap::new(MAX_KERNEL_KNOWN_ROOT_KEYS), Some(&lrid));
    }

    pub(crate) fn insert_known_root_kem_ek(&mut self, rid: RootId, ek: MlKemEncapsKey) {
        let lrid = self.local_root_id;
        bounded_btree_map_insert(&mut self.known_root_kem_eks, rid, ek, TableSlotCap::new(MAX_KERNEL_KNOWN_ROOT_KEYS), Some(&lrid));
    }

    pub(crate) fn insert_known_root_kem_ek_if_vacant(&mut self, rid: RootId, ek: MlKemEncapsKey) {
        if !self.known_root_kem_eks.contains_key(&rid) {
            self.insert_known_root_kem_ek(rid, ek);
        }
    }

    pub(crate) fn bump_records_revision(&self) {
        self.records_revision.fetch_add(1, Ordering::AcqRel);
    }

    // --- Encapsulated Read-Only Accessors ---
    #[inline] #[must_use] pub(crate) fn capsules(&self) -> &BTreeMap<(ScopeId, EntityId), SpacetimeCapsule> { &self.capsules }
    #[inline] #[must_use] pub(crate) fn digest_index(&self) -> &HashMap<CapsuleDigest, (ScopeId, EntityId)> { &self.digest_index }
    #[inline] #[must_use] pub(crate) fn raw_plaintexts(&self) -> &BTreeMap<(ScopeId, EntityId), OpaqueRecordPayload> { &self.raw_plaintexts }
    #[inline] #[must_use] pub(crate) fn get_capsule(&self, scope_id: ScopeId, entity_id: EntityId) -> Option<&SpacetimeCapsule> { self.capsules.get(&(scope_id, entity_id)) }

    #[must_use]
    pub(crate) fn get_record(&self, scope_id: ScopeId, entity_id: EntityId) -> Option<FabricRecord> {
        let cap = self.capsules.get(&(scope_id, entity_id))?;
        (!self.is_internal_control_capsule(cap))
            .then(|| capsule_to_fabric_record(cap, self.raw_plaintexts.get(&(scope_id, entity_id))))
    }

    #[must_use]
    pub(crate) fn list_records(&self) -> Vec<FabricRecord> {
        self.capsules
            .iter()
            .filter(|(_, c)| !self.is_internal_control_capsule(c))
            .map(|(k, c)| capsule_to_fabric_record(c, self.raw_plaintexts.get(k)))
            .collect()
    }

    #[inline] #[must_use] pub(crate) fn local_device_manifest(&self) -> &SignedDeviceManifest { &self.local_device_manifest }
    #[inline] #[must_use] pub(crate) fn local_manifest_epoch(&self) -> ManifestEpoch { ManifestEpoch::new(self.local_device_manifest.epoch) }
    #[inline] #[must_use] pub(crate) fn local_manifest_digest(&self) -> CapsuleDigest { CapsuleDigest::from_raw_bytes(self.local_device_manifest.manifest_digest()) }
    #[inline] #[must_use] pub(crate) fn peer_device_manifest(&self, root_id: RootId) -> Option<&SignedDeviceManifest> {
        if root_id == self.local_root_id { Some(&self.local_device_manifest) } else { self.peer_device_manifests.get(&root_id) }
    }
    #[inline] #[must_use] pub(crate) fn peer_device_manifests(&self) -> &BTreeMap<RootId, SignedDeviceManifest> { &self.peer_device_manifests }
    #[inline] #[must_use] pub(crate) fn scope_policy(&self) -> &ContactPolicyState { &self.scope_policy }
    #[inline] #[must_use] pub(crate) fn is_blocked_root(&self, root_id: RootId) -> bool { self.scope_policy.blocked_roots.contains(&root_id) }
    #[inline] #[must_use] pub(crate) fn is_revoked_root(&self, root_id: RootId) -> bool { self.scope_policy.revoked_roots.contains(&root_id) }
    #[inline] #[must_use] pub(crate) fn is_close_contact_root(&self, root_id: RootId) -> bool { self.scope_policy.close_contact_roots.contains(&root_id) }
    #[inline] #[must_use] pub(crate) fn is_soft_bridge_root(&self, root_id: RootId) -> bool { self.scope_policy.soft_bridge_roots.contains(&root_id) }

    #[inline]
    #[must_use]
    pub(crate) fn is_entity_or_key_purged(&self, scope_id: ScopeId, entity_id: EntityId) -> EntityPurgeState {
        if self.purged_entities.contains(&entity_id) || self.purged_keys.contains(&(scope_id, entity_id)) {
            EntityPurgeState::Purged
        } else {
            EntityPurgeState::Active
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_capsule_indicted(&self, cap: &SpacetimeCapsule) -> bool {
        let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        self.purged_entities.contains(&key.1)
            || self.purged_keys.contains(&key)
            || self.tribunal.is_bao_root_indicted(&cap.bao_payload_root)
    }

    #[inline]
    #[must_use]
    pub(crate) fn session_policy_context(&self) -> SessionPolicyContext<'_> {
        SessionPolicyContext {
            local_root_id: self.local_root_id,
            local_device_manifest: &self.local_device_manifest,
            blocked_roots: &self.scope_policy.blocked_roots,
            revoked_roots: &self.scope_policy.revoked_roots,
            soft_bridge_roots: &self.scope_policy.soft_bridge_roots,
        }
    }

    #[inline] #[must_use] pub(crate) fn is_anchor_dirty(&self) -> bool { self.anchor_dirty_gen.is_dirty() }
    #[inline] pub(crate) fn mark_anchor_flushed(&mut self) { self.anchor_dirty_gen.mark_flushed(); }
    #[cfg(test)] #[inline] #[must_use] pub(crate) fn anchor_dirty_gen(&self) -> EpochNum { self.anchor_dirty_gen.dirty_gen() }
    #[inline] #[must_use] pub(crate) fn has_scope_ratchet(&self, scope_id: ScopeId) -> bool { self.scope_ratchets.current_epoch(scope_id.as_bytes()).is_some() }
    #[cfg(test)] #[inline] #[must_use] pub(crate) fn scope_ratchet_epoch(&self, scope_id: ScopeId) -> Option<u64> {
        self.scope_ratchets.current_epoch(scope_id.as_bytes()).map(|(epoch, _)| epoch)
    }

    #[must_use]
    pub(crate) fn find_manifest_root_for_device(&self, device_id: DeviceId) -> Option<RootId> {
        if self.local_device_manifest.is_device_active(device_id.as_bytes()) { return Some(self.local_root_id); }
        self.peer_device_manifests.iter().find_map(|(&rid, m)| m.is_device_active(device_id.as_bytes()).then_some(rid))
    }

    pub(crate) fn mark_anchor_dirty_explicit(&mut self) -> KernelSideEffects {
        self.anchor_dirty_gen.mark_dirty();
        KernelSideEffects { refresh_recovery_anchor: true, ..KernelSideEffects::default() }
    }

    #[inline] #[must_use] pub(crate) fn is_root_authorized_in_scope(&self, scope_id: ScopeId, root_id: RootId) -> bool {
        self.scope_ratchets.is_root_authorized(scope_id.as_bytes(), root_id.as_bytes())
    }
    #[must_use] pub(crate) fn export_scope_ratchets_cbor(&self) -> Vec<u8> { self.scope_ratchets.to_cbor().map(|z| z.as_slice().to_vec()).unwrap_or_default() }
    #[must_use] pub(crate) fn collect_scope_preimage_anchors(&self) -> Vec<([u8; 32], [u8; 8], [u8; 24])> {
        self.local_scope_anchors.iter().map(|(&(sid, tag), &p0)| (*sid.as_bytes(), *tag.as_bytes(), *p0.as_bytes())).collect()
    }

    pub(crate) fn register_remote_scope_preimage_anchor(
        &mut self, scope_id: ScopeId, epoch_tag: EpochTag, device_id: DeviceId, anchor: PreimageAnchor24,
    ) {
        self.scope_ratchets.register_device_preimage_anchor(*scope_id.as_bytes(), epoch_tag.to_caps_tag(), *device_id.as_bytes(), anchor.to_caps_anchor());
    }

    fn is_friend_ticket_uri_allowed(&self, uri: &PairTicketUri) -> bool {
        let Ok(ticket) = uri.decode_ticket() else {
            return false;
        };
        let pid = DeviceId::from_raw_bytes(ticket.peer_id_array());
        if pid == self.local_peer_id {
            return false;
        }
        let pid_as_root = RootId::from_raw_bytes(*pid.as_bytes());
        if self.is_blocked_root(pid_as_root) || self.is_revoked_root(pid_as_root) {
            return false;
        }
        if let Some(rid) = self.find_manifest_root_for_device(pid)
            && (rid == self.local_root_id || self.is_blocked_root(rid) || self.is_revoked_root(rid))
        {
            return false;
        }
        true
    }

    fn prune_cached_friend_ticket_uris(&mut self) -> Vec<PairTicketUri> {
        let kept: Vec<PairTicketUri> = self
            .last_friend_ticket_uris
            .iter()
            .filter_map(|s| PairTicketUri::try_from_str(s).ok())
            .filter(|u| self.is_friend_ticket_uri_allowed(u))
            .collect();
        let deduped = merge_bootstrap_ticket_uris(&kept, &[]);
        self.last_friend_ticket_uris = deduped.iter().map(|u| u.as_str().to_string()).collect();
        deduped
    }

    fn resolve_and_cache_friend_ticket_uris(&mut self, supplied: &[PairTicketUri]) -> Vec<PairTicketUri> {
        if !supplied.is_empty() {
            let filtered: Vec<PairTicketUri> = supplied
                .iter()
                .filter(|u| self.is_friend_ticket_uri_allowed(u))
                .cloned()
                .collect();
            let deduped = merge_bootstrap_ticket_uris(&filtered, &[]);
            self.last_friend_ticket_uris = deduped.iter().map(|u| u.as_str().to_string()).collect();
            deduped
        } else {
            self.prune_cached_friend_ticket_uris()
        }
    }

    #[must_use] pub(crate) fn last_recovered_friend_tickets(&self) -> &[PairTicketUri] { &self.last_recovered_friend_tickets }

    pub(crate) fn merge_recovered_friend_tickets(&mut self, incoming: &[PairTicketUri]) -> Vec<PairTicketUri> {
        let mut newly_added = Vec::new();
        for u in incoming {
            if !self.last_recovered_friend_tickets.contains(u) {
                self.last_recovered_friend_tickets.push(u.clone());
                newly_added.push(u.clone());
            }
        }
        self.last_recovered_friend_tickets = merge_bootstrap_ticket_uris(&self.last_recovered_friend_tickets, &[]);
        let cached = self.prune_cached_friend_ticket_uris();
        let merged_cached: Vec<PairTicketUri> = merge_bootstrap_ticket_uris(&cached, incoming)
            .into_iter()
            .filter(|u| self.is_friend_ticket_uri_allowed(u))
            .collect();
        self.last_friend_ticket_uris = merged_cached.iter().map(|u| u.as_str().to_string()).collect();
        newly_added
    }

    pub(crate) fn export_persisted_vault(
        &self, custody: &OscCustodyStore, relay_addrs: Vec<EndpointSpec>, relay_clear_policy: RelayClearPolicy,
        dht_author_records: Vec<SignedDhtAuthorRecord>, peer_active_contact_roots: Vec<(RootId, Vec<RootId>)>,
    ) -> PersistedFabricVault {
        PersistedFabricVault {
            version: PERSISTED_FABRIC_VAULT_VERSION,
            causal_seq: self.causal_seq,
            capsules: self.capsules.values().cloned().collect(),
            raw_plaintexts: self.raw_plaintexts.iter().map(|(&(sid, eid), pt)| (sid, eid, pt.as_bytes().to_vec())).collect(),
            custody: custody.export_persisted(),
            known_root_kem_eks: self.known_root_kem_eks.iter().map(|(&r, ek)| (r, ek.clone())).collect(),
            scope_ratchets_cbor: self.export_scope_ratchets_cbor(),
            scope_commits: self.scope_commits.iter().map(|(&sid, c)| (sid, c.clone())).collect(),
            relay_addrs,
            relay_addrs_explicitly_cleared: relay_clear_policy.clears_all(),
            hlc_physical_ms: self.hlc.physical,
            hlc_logical: self.hlc.logical,
            dht_author_records,
            local_device_manifest: Some(self.local_device_manifest.clone()),
            peer_device_manifests: self
                .peer_device_manifests
                .iter()
                .filter(|&(&rid, _)| rid != self.local_root_id)
                .map(|(_, m)| m.clone())
                .chain(std::iter::once(self.local_device_manifest.clone()))
                .collect(),
            known_root_vks: self.known_root_vks.iter().map(|(&rid, vk)| (rid, vk.clone())).collect(),
            peer_active_contact_roots,
            network_trust_snapshot: Some(self.network_trust.export_snapshot()),
            core: self.to_persisted_fields(),
        }
    }

    pub(crate) fn to_persisted_fields(&self) -> CorePersistedFields {
        CorePersistedFields {
            local_display_name: self.local_display_name.clone(),
            local_bio: self.local_bio.clone(),
            local_avatar_bytes: self.local_avatar_bytes.clone(),
            local_avatar_mime: self.local_avatar_mime.clone(),
            local_banner_bytes: self.local_banner_bytes.clone(),
            local_banner_mime: self.local_banner_mime.clone(),
            local_profile_revision: self.local_profile_revision,
            purged_entities: self.purged_entities.clone(),
            purged_keys: self.purged_keys.clone(),
            close_contact_roots: self.scope_policy.close_contact_roots.clone(),
            soft_bridge_roots: self.scope_policy.soft_bridge_roots.clone(),
            blocked_roots: self.scope_policy.blocked_roots.clone(),
            revoked_roots: self.scope_policy.revoked_roots.clone(),
            app_states: self.app_states.clone(),
            local_board_opted_in: self.local_board.as_opt_in(),
            blocked_pseudonyms: self.tribunal.blocked_pseudonyms().clone(),
            slashed_pseudonyms: self
                .tribunal
                .slashed_pseudonyms()
                .iter()
                .map(|(&(ki, win), slash)| (ki, win, slash.clone()))
                .collect(),
            indicted_bao_roots: self.tribunal.indicted_bao_roots().clone(),
            known_cas_cids: self.known_cas_cids.clone(),
            active_invite_psk: self.active_invite_psk.clone(),
            last_friend_ticket_uris: self.last_friend_ticket_uris.clone(),
            deterministic_pair_seeds: self
                .deterministic_pair_seeds
                .iter()
                .map(|(&sid, &sec)| (sid, sec))
                .collect(),
        }
    }

    /// Deterministically hydrates offline [`PrincipalPresence`] records from `peer_device_manifests`
    /// (plus any hub `extra_manifests`) and reconciles active manifest device counts/IDs for online roots.
    pub(crate) fn hydrate_offline_manifest_presence(
        &self, out: &mut BTreeMap<RootId, PrincipalPresence>,
        peer_active_contact_roots: &HashMap<RootId, Vec<RootId>>,
        endpoint_hints: &HashMap<RootId, OfflinePresenceHint>,
        extra_manifests: Option<&HashMap<RootId, SignedDeviceManifest>>,
        allowed_roots: Option<&BTreeSet<RootId>>,
    ) {
        let mut manifests: BTreeMap<RootId, &SignedDeviceManifest> = self
            .peer_device_manifests
            .iter()
            .map(|(&r, m)| (r, if r == self.local_root_id { &self.local_device_manifest } else { m }))
            .collect();
        manifests.insert(self.local_root_id, &self.local_device_manifest);
        if let Some(extra) = extra_manifests {
            for (&r, m) in extra {
                if manifests.get(&r).is_none_or(|cur| m.epoch > cur.epoch) {
                    manifests.insert(r, m);
                }
            }
        }
        let unspec_addr = EndpointSpec::from_socket_addr(SocketAddr::from(([0, 0, 0, 0], 0)));
        for (&rid, m) in &manifests {
            if rid == self.local_root_id
                || self.is_blocked_root(rid)
                || self.is_revoked_root(rid)
                || allowed_roots.is_some_and(|allowed| !allowed.contains(&rid))
            {
                continue;
            }
            if let Some(existing) = out.get_mut(&rid) {
                let mut active_ids: Vec<DeviceId> = m
                    .devices
                    .iter()
                    .filter(|d| {
                        !m.is_device_revoked(&d.device_id)
                            && !self.is_revoked_root(RootId::from_raw_bytes(d.device_id))
                    })
                    .map(|d| DeviceId::from_raw_bytes(d.device_id))
                    .collect();
                active_ids.sort_by_key(|d| *d.as_bytes());
                let mut merged_ids: BTreeSet<DeviceId> = existing.device_ids.iter().copied().collect();
                merged_ids.extend(active_ids.iter().copied());
                existing.device_ids = merged_ids.into_iter().collect();
                existing.active_device_count =
                    DeviceCount::new(active_ids.len().max(existing.active_device_count.get()).max(1));
                if existing.active_contact_roots.is_empty()
                    && let Some(contacts) = peer_active_contact_roots.get(&rid)
                {
                    existing.active_contact_roots = contacts.clone();
                }
            }
        }
        let mut online_claimed_devices: HashMap<DeviceId, RootId> = HashMap::new();
        for (&owner_rid, p) in out.iter() {
            if p.online.is_online() && !p.revocation.is_revoked() {
                online_claimed_devices.insert(p.primary_device_id, owner_rid);
                for &did in &p.device_ids {
                    online_claimed_devices.insert(did, owner_rid);
                }
            }
        }
        for (rid, m) in manifests {
            if out.contains_key(&rid)
                || rid == self.local_root_id
                || self.is_blocked_root(rid)
                || self.is_revoked_root(rid)
                || allowed_roots.is_some_and(|allowed| !allowed.contains(&rid))
            {
                continue;
            }
            let non_revoked_devs: Vec<&ConstellationDeviceEntry> = m
                .devices
                .iter()
                .filter(|d| {
                    !m.is_device_revoked(&d.device_id)
                        && !self.is_revoked_root(RootId::from_raw_bytes(d.device_id))
                })
                .collect();
            let mut active_devs: Vec<&ConstellationDeviceEntry> = non_revoked_devs
                .iter()
                .copied()
                .filter(|d| {
                    let did = DeviceId::from_raw_bytes(d.device_id);
                    !online_claimed_devices
                        .get(&did)
                        .is_some_and(|&owner| owner != rid)
                })
                .collect();
            if !non_revoked_devs.is_empty() && active_devs.is_empty() {
                // Every hardware device of this offline identity has cryptographically signed into
                // a different live online principal's constellation (post-recovery supersession).
                continue;
            }
            active_devs.sort_by_key(|d| d.device_id);
            let active_ids: Vec<DeviceId> = active_devs
                .iter()
                .map(|d| DeviceId::from_raw_bytes(d.device_id))
                .collect();
            let mut all_devs: Vec<&ConstellationDeviceEntry> = m.devices.iter().collect();
            all_devs.sort_by_key(|d| d.device_id);
            let all_revoked =
                self.is_revoked_root(rid) || (non_revoked_devs.is_empty() && !all_devs.is_empty());
            let primary_entry = active_devs.first().or_else(|| all_devs.first()).copied();
            let primary_did =
                primary_entry.map_or_else(|| DeviceId::from_raw_bytes(*rid.as_bytes()), |d| DeviceId::from_raw_bytes(d.device_id));
            let Some(sig_vk) = primary_entry
                .and_then(|d| MlDsaVerifyingKey::try_from_slice(&d.device_sig_vk).ok())
                .or_else(|| MlDsaVerifyingKey::try_from_slice(&m.root_sig_vk).ok())
                .or_else(|| self.known_root_vks.get(&rid).cloned())
            else {
                continue;
            };
            let hint = endpoint_hints.get(&rid);
            let mode = if self.is_soft_bridge_root(rid) {
                PairModeKind::SoftBridge
            } else if let Some(h_mode) = hint.and_then(|h| h.mode) {
                h_mode
            } else if self.is_close_contact_root(rid) {
                PairModeKind::StandingContact
            } else {
                PairModeKind::SoftBridge
            };
            let device_ids = if active_ids.is_empty() { vec![primary_did] } else { active_ids };
            let active_device_count = DeviceCount::new(if all_revoked { 0 } else { device_ids.len().max(1) });
            out.insert(
                rid,
                PrincipalPresence {
                    root_id: rid,
                    primary_device_id: primary_did,
                    device_ids,
                    sig_vk,
                    udp_addr: hint.and_then(|h| h.udp_addr.clone()).unwrap_or_else(|| unspec_addr.clone()),
                    online: OnlineStatus::Offline,
                    mode,
                    revocation: if all_revoked { RevocationStatus::Revoked } else { RevocationStatus::Active },
                    active_device_count,
                    active_contact_roots: peer_active_contact_roots.get(&rid).cloned().unwrap_or_default(),
                    mbml_ratio_q16: MbmlRatioQ16::new(65_536),
                    display_name_hint: hint.and_then(|h| h.display_name_hint.clone()),
                },
            );
        }
    }

    pub(crate) fn set_known_cas_cids(&mut self, mut cids: BTreeSet<CasCid>) {
        while cids.len() > MAX_KNOWN_CAS_CIDS {
            let _ = cids.pop_first();
        }
        self.known_cas_cids = cids;
    }
    #[must_use] pub(crate) fn known_cas_cids(&self) -> &BTreeSet<CasCid> { &self.known_cas_cids }
    #[must_use] pub(crate) fn active_invite_psk(&self) -> Option<&InvitePsk32> { self.active_invite_psk.as_ref() }
    pub(crate) fn set_active_invite_psk(&mut self, psk: InvitePsk32) { self.active_invite_psk = Some(psk); }
    pub(crate) fn set_local_display_name(&mut self, name: DisplayNameHint) { self.local_display_name = name.into_display_name(); }

    #[must_use]
    pub(crate) fn build_opened_portable_backup(
        &self, persisted_vault_cbor: OpaqueRecordPayload, cas_blobs: Vec<PortableBackupCasBlob>,
    ) -> OpenedPortableAccountBackup {
        OpenedPortableAccountBackup {
            root_id: self.local_root_id,
            local_handle: self.local_handle.clone(),
            local_suite03_vk: self.local_suite03_vk.clone(),
            local_suite03_sk: self.local_suite03_sk.clone(),
            preimage_master_seed: self.local_preimage_master_seed.clone(),
            backup_revision: self.local_backup_revision,
            recovery_secret: self.local_recovery_secret.clone(),
            persisted_vault_cbor,
            cas_blobs,
        }
    }

    // --- Proximity Local Board, Pseudonym Block/RLN Slashing & Emergent Conductance ---
    #[inline] #[must_use] pub(crate) const fn local_board_opted_in(&self) -> LocalBoardOptIn { self.local_board.as_opt_in() }
    #[cfg(test)] #[inline] #[must_use] pub(crate) const fn local_island_aead_key(&self) -> Option<&super::types::LocalIslandAeadKey> { self.local_board.island_aead_key() }
    #[inline] #[must_use] pub(crate) fn blocked_pseudonyms(&self) -> &BTreeSet<PseudonymPrincipalId> { self.tribunal.blocked_pseudonyms() }
    #[inline] #[must_use] pub(crate) fn slashed_pseudonyms(&self) -> &BTreeMap<(KeyImage32, RlnBurstWindow), LocalFloodSlash> { self.tribunal.slashed_pseudonyms() }
    #[inline] #[must_use] pub(crate) fn is_pseudonym_blocked(&self, principal: PseudonymPrincipalId) -> bool { self.tribunal.is_pseudonym_blocked(principal) }
    #[inline] #[must_use] pub(crate) fn is_pseudonym_slashed_or_blocked(&self, key_image: KeyImage32, burst_window: RlnBurstWindow) -> bool {
        self.tribunal.is_pseudonym_slashed_or_blocked(key_image, burst_window)
    }

    #[must_use]
    pub(crate) fn is_author_pseudonym_blocked_or_slashed(&self, author_root: RootId) -> bool {
        self.tribunal.is_author_pseudonym_blocked_or_slashed(author_root)
    }

    /// Evaluates Verus-verified [`authorize_local_board_materialization_kernel`] for an inbound
    /// capsule policy, returning `(allow_plaintext_materialize, allow_blind_custody_relay)`.
    #[inline]
    #[must_use]
    pub(crate) fn evaluate_local_board_materialization(&self, policy: &ScopePolicy, moderation: ActorModerationState) -> (bool, bool) {
        authorize_local_board_materialization_kernel(
            self.local_board.is_opted_in(),
            policy.tag(),
            moderation.is_slashed_or_blocked(),
        )
    }

    /// Computes monotonic proximity hop conductance via Verus-verified [`attenuate_proximity_conductance`].
    #[inline]
    #[must_use]
    pub(crate) const fn compute_proximity_hop_conductance(
        remaining: ProximityConductanceQ16, local_density: LocalDensityCount, corroborations: CorroborationCount,
    ) -> ProximityConductanceQ16 {
        ProximityConductanceQ16::new(attenuate_proximity_conductance(
            remaining.get(),
            local_density.get(),
            corroborations.get(),
        ))
    }

    /// Computes continuous $O(\log N)$ emergent gossip fanout via Verus-verified [`emergent_gossip_fanout_kernel`].
    #[inline]
    #[must_use]
    pub(crate) const fn compute_emergent_gossip_fanout(population: ScopePopulation) -> PeerCount {
        PeerCount::new(emergent_gossip_fanout_kernel(population.get()))
    }

    fn ensure_local_island_scope_if_opted_in(&mut self, scope_id: ScopeId, writer_root: RootId) {
        let Some(ambient_key) = self.local_board.island_aead_key() else {
            return;
        };
        let derived;
        let island_key = if scope_id == ScopeId::local_board() {
            ambient_key
        } else {
            derived = derive_local_island_aead_key(scope_id);
            &derived
        };
        let caps_seed = DeterministicScopeSeed::from_bytes(*island_key.as_bytes());
        let tag = self.scope_ratchets.grant_deterministic_writer(*scope_id.as_bytes(), &caps_seed, *writer_root.as_bytes());
        let _ = self.ensure_scope_anchor_cached(scope_id, EpochTag::from_caps_tag(tag));
    }

    /// Verifies an inbound [`LocalPseudonymSeal`] against `blocked_pseudonyms` and
    /// `slashed_pseudonyms`, returning an unforgeable [`VerifiedAuthor`].
    pub(crate) fn verify_local_pseudonym_author(
        &self, seal: &LocalPseudonymSeal, msg_digest: CapsuleDigest, ring_trusts_q16: &[ProximityConductanceQ16],
    ) -> Result<VerifiedAuthor, AuthzDenied> {
        let ki = KeyImage32::from_raw_bytes(seal.key_image);
        if self.is_pseudonym_slashed_or_blocked(ki, seal.rln_share.burst_window) {
            return Err(AuthzDenied::PseudonymSlashedOrBlocked);
        }
        VerifiedAuthor::from_verified_pseudonym(
            seal,
            msg_digest,
            ring_trusts_q16,
            self.blocked_pseudonyms(),
            self.slashed_pseudonyms(),
        )
    }

    /// Toggles ambient Local proximity board participation:
    /// - Enabling derives and retains the deterministic ambient Local island AEAD key.
    /// - Disabling zeroizes & drops the key and purges ALL materialized proximity records
    ///   while preserving bounded blind custody relay in `OscCustodyStore`.
    pub(crate) fn set_local_board_opted_in(&mut self, opted_in: LocalBoardOptIn) -> KernelSideEffects {
        self.local_board.set_opted_in(opted_in);
        let mut fx = KernelSideEffects::empty();
        if opted_in.is_opted_in() {
            let local_scope = ScopeId::local_board();
            self.ensure_local_island_scope_if_opted_in(local_scope, self.local_root_id);
        } else {
            let local_keys: Vec<(ScopeId, EntityId)> = self
                .capsules
                .iter()
                .filter(|(_, c)| c.policy.is_proximity_only())
                .map(|(&k, _)| k)
                .collect();
            for k in local_keys {
                let _ = self.remove_capsule_slot_1to1(k, CapsuleZeroizeMode::RetainMetadataOnly);
            }
            self.bump_records_revision();
            fx.mark_all_rateless_dirty();
        }
        fx.wal_entries.push(FabricWalEntry::LocalBoardOptIn(opted_in));
        fx
    }

    /// 1-tap persistent actor block & purge across ALL decoy rings in the UTC epoch day.
    pub(crate) fn block_pseudonym_principal(&mut self, principal: PseudonymPrincipalId) -> KernelSideEffects {
        self.tribunal.block_principal(principal);
        let matching: Vec<(ScopeId, EntityId)> = self
            .capsules
            .iter()
            .filter(|(_, c)| c.author_root_id == principal.0)
            .map(|(&k, _)| k)
            .collect();
        for k in matching {
            let _ = self.remove_capsule_slot_1to1(k, CapsuleZeroizeMode::RetainMetadataOnly);
        }
        self.bump_records_revision();
        let mut fx = KernelSideEffects::empty();
        fx.mark_all_rateless_dirty();
        fx.wal_entries.push(FabricWalEntry::BlockPseudonym(principal));
        fx
    }

    /// Records a verified prime-field Shamir RLN share into the bounded cache and returns
    /// `Some(LocalFloodSlash)` as soon as `K + 1` distinct shares in `(key_image, burst_window)`
    /// recover `a_0`.
    pub(crate) fn record_rln_share_and_check_slash(
        &mut self, key_image: KeyImage32, share: RlnShare,
    ) -> (Option<LocalFloodSlash>, KernelSideEffects) {
        let (slash_opt, newly_admitted) = self.tribunal.record_rln_share(key_image, share);
        let mut fx = KernelSideEffects::empty();
        if newly_admitted && let Some(ref slash) = slash_opt {
            fx.wal_entries.push(FabricWalEntry::AdmitFloodSlash(slash.clone()));
        }
        (slash_opt, fx)
    }

    /// Verifies a [`LocalFloodSlash`] in $O(1)$ time and admits it into persistent state.
    pub(crate) fn admit_flood_slash(&mut self, slash: LocalFloodSlash) -> (bool, KernelSideEffects) {
        if !self.tribunal.admit_flood_slash(slash.clone()) {
            return (false, KernelSideEffects::empty());
        }
        let mut fx = KernelSideEffects::empty();
        fx.wal_entries.push(FabricWalEntry::AdmitFloodSlash(slash));
        (true, fx)
    }

    // --- Trace & HLC ---

    pub(crate) fn emit_trace(&self, kind: FabricTraceKind) {
        let sink_opt = self.trace_sink_slot.lock().ok().and_then(|g| g.clone());
        if let Some(sink) = sink_opt {
            if sink.is_enabled() {
                let _ = sink.record(self.hlc, self.local_root_id, self.local_peer_id, kind);
            }
        }
    }

    #[must_use]
    pub(crate) fn spacetime_now_ms(&self) -> HlcPhysicalMs {
        let raw = (now_unix_ms().get() as i128
            + i128::from(self.mesh_clock_offset.get())
            + i128::from(self.simulated_clock_skew.get()))
        .max(0) as u64;
        HlcPhysicalMs::new(raw)
    }

    #[must_use]
    pub(crate) fn spacetime_now_s(&self) -> UnixSecs {
        UnixSecs::new(self.spacetime_now_ms().get() / 1000)
    }

    fn advance_hlc(&mut self, remote: Option<HlcInstant>) -> HlcInstant {
        let wall_ms = self.spacetime_now_ms();
        let (r_ms, r_log, has_remote) = remote.map_or((0, 0, false), |r| (r.physical.get(), r.logical.get(), true));
        let (next_ms, next_log) = SpacetimeCapsuleHeader::causal_tick_and_observe(
            self.hlc.physical.get(),
            self.hlc.logical.get(),
            wall_ms.get(),
            r_ms,
            r_log,
            has_remote,
        );
        self.hlc = HlcInstant::new(HlcPhysicalMs::new(next_ms), HlcLogical::new(next_log));
        self.hlc
    }

    pub(crate) fn tick_local_hlc(&mut self) -> HlcInstant {
        self.causal_seq = self.causal_seq.saturating_add(CausalSeq::new(1));
        self.advance_hlc(None)
    }

    pub(crate) fn observe_remote_hlc(&mut self, remote: HlcInstant) -> HlcInstant {
        self.advance_hlc(Some(remote))
    }

    #[must_use]
    pub(crate) fn is_internal_control_capsule(&self, cap: &SpacetimeCapsule) -> bool {
        cap.policy == ScopePolicy::SystemControl
            || self
                .local_recovery_secret
                .as_ref()
                .is_some_and(|sec| ScopeId::from_raw_bytes(cap.header.scope_id) == ScopeId::self_recovery(sec).0)
    }

    // --- Scopes, Ratchets & Preimage Anchors ---

    fn mark_anchor_dirty_effect(&mut self, fx: &mut KernelSideEffects) {
        let _ = self.anchor_dirty_gen.mark_dirty();
        if self.local_recovery_secret.is_some() {
            fx.refresh_recovery_anchor = true;
        }
    }

    pub(crate) fn note_standing_custodians_changed(&mut self) -> KernelSideEffects {
        let mut fx = KernelSideEffects::empty();
        self.mark_anchor_dirty_effect(&mut fx);
        fx
    }

    pub(crate) fn cache_local_scope_anchor(&mut self, scope_id: ScopeId, envelope: AuthEnvelope56) {
        let env = envelope.to_sender_ratchet();
        let _ = self.ensure_scope_anchor_cached(scope_id, EpochTag::from_raw_bytes(env.epoch_tag));
    }

    pub(crate) fn ensure_scope_anchor_cached(&mut self, scope_id: ScopeId, epoch_tag: EpochTag) -> PreimageAnchor24 {
        if let Some(&p0) = self.local_scope_anchors.get(&(scope_id, epoch_tag)) {
            return p0;
        }
        let caps_tag = epoch_tag.to_caps_tag();
        let caps_p0 =
            compute_device_scope_preimage_anchor(&self.local_preimage_master_seed.to_caps_seed(), scope_id.as_bytes(), caps_tag);
        let p0 = PreimageAnchor24::from_caps_anchor(caps_p0);
        bounded_hash_map_insert(
            &mut self.local_scope_anchors,
            (scope_id, epoch_tag),
            p0,
            TableSlotCap::new(MAX_KERNEL_LOCAL_SCOPE_ANCHORS),
            None,
        );
        self.scope_ratchets.register_device_preimage_anchor(
            *scope_id.as_bytes(),
            caps_tag,
            *self.local_peer_id.as_bytes(),
            caps_p0,
        );
        p0
    }

    fn canonical_self_root_seed(&self) -> DeterministicScopeSeed {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(self.local_preimage_master_seed.as_bytes());
        ikm[32..].copy_from_slice(self.local_root_id.as_bytes());
        DeterministicScopeSeed::from_bytes(blake3::derive_key("mycelium-self-root-pms-v1", &*ikm))
    }

    fn legacy_self_root_seeds(&self) -> Vec<DeterministicScopeSeed> {
        let lrid = self.local_root_id;
        let mut seeds = vec![DeterministicScopeSeed::from_bytes(derive_key(
            "mycelium-self-root-local",
            lrid.as_bytes(),
        ))];
        if let Some(ref r) = self.local_recovery_secret {
            let mut ikm = Zeroizing::new([0u8; 64]);
            ikm[..32].copy_from_slice(r.as_bytes());
            ikm[32..].copy_from_slice(lrid.as_bytes());
            seeds.push(DeterministicScopeSeed::from_bytes(blake3::derive_key(
                "mycelium-self-root-scope-secret",
                &*ikm,
            )));
        }
        seeds
    }

    fn try_open_legacy_self_root_authenticated(&self, cap: &SpacetimeCapsule) -> Option<AuthenticatedCapsuleOpen> {
        let lrid = self.local_root_id;
        let sid = ScopeId::from_raw_bytes(cap.header.scope_id);
        let author_root = RootId::from_raw_bytes(cap.author_root_id);
        if cap.policy != ScopePolicy::SelfOnly || sid != ScopeId::self_root(lrid) || author_root != lrid {
            return None;
        }
        let eid = EntityId::from_raw_bytes(cap.header.entity_id);
        let sender_device = DeviceId::from_raw_bytes(cap.sender_device_id);
        let hlc = HlcInstant::new(HlcPhysicalMs::new(cap.header.hlc_ms), HlcLogical::new(cap.header.hlc_logical));
        let ct = SealedCiphertext::from_slice(&cap.encrypted_payload);
        let env = AuthEnvelope56::from_raw_bytes(cap.auth_envelope_56);
        for legacy_seed in self.legacy_self_root_seeds() {
            let mut legacy_mgr = ScopeRatchetManager::new();
            let _ = legacy_mgr.init_deterministic_scope(*sid.as_bytes(), &legacy_seed, vec![*lrid.as_bytes()]);
            if let Ok(opened) = AuthenticatedCapsuleOpen::open_in_scope(
                &mut legacy_mgr,
                sid,
                eid,
                author_root,
                sender_device,
                hlc,
                &ct,
                &env,
            ) {
                return Some(opened);
            }
        }
        None
    }

    pub(crate) fn ensure_self_root_scope(&mut self) {
        let lrid = self.local_root_id;
        let sid = ScopeId::self_root(lrid);
        let sec = self.canonical_self_root_seed();
        let tag = match self.scope_ratchets.current_epoch(sid.as_bytes()) {
            Some((ep, cur_tag)) if ep >= 1 => cur_tag,
            Some((0, cur_tag)) => {
                let expected_tag = ScopeRatchetManager::new().init_deterministic_scope(
                    *sid.as_bytes(),
                    &sec,
                    vec![*lrid.as_bytes()],
                );
                if cur_tag == expected_tag {
                    let _ = self
                        .scope_ratchets
                        .grant_deterministic_writer(*sid.as_bytes(), &sec, *lrid.as_bytes());
                    cur_tag
                } else {
                    self.scope_ratchets.init_deterministic_scope(
                        *sid.as_bytes(),
                        &sec,
                        vec![*lrid.as_bytes()],
                    )
                }
            }
            _ => self
                .scope_ratchets
                .grant_deterministic_writer(*sid.as_bytes(), &sec, *lrid.as_bytes()),
        };
        let _ = self.ensure_scope_anchor_cached(sid, EpochTag::from_caps_tag(tag));
    }

    pub(crate) fn ensure_pair_scope(&mut self, partner_root: RootId) -> (ScopeId, KernelSideEffects) {
        let lrid = self.local_root_id;
        let sid = ScopeId::pair(lrid, partner_root);
        let sid_seed = sid.to_deterministic_seed();
        let tag = self.scope_ratchets.grant_deterministic_writer(*sid.as_bytes(), &sid_seed, *lrid.as_bytes());
        let _ = self.scope_ratchets.grant_deterministic_writer(*sid.as_bytes(), &sid_seed, *partner_root.as_bytes());
        let _ = self.ensure_scope_anchor_cached(sid, EpochTag::from_caps_tag(tag));
        let mut fx = KernelSideEffects::empty();
        if partner_root != lrid {
            let epoch_seed = DeterministicEpochSeed::from_raw_bytes(*sid.as_bytes());
            let inserted = self.deterministic_pair_seeds.get(&sid).is_none_or(|prev| !prev.ct_eq(&epoch_seed));
            if inserted {
                bounded_btree_map_insert(
                    &mut self.deterministic_pair_seeds,
                    sid,
                    epoch_seed,
                    TableSlotCap::new(MAX_KERNEL_PAIR_SEEDS),
                    None,
                );
                self.mark_anchor_dirty_effect(&mut fx);
            }
        }
        (sid, fx)
    }

    pub(crate) fn ensure_deterministic_scope(
        &mut self, scope_id: ScopeId, shared_secret: &DeterministicEpochSeed, writers: &[RootId],
    ) -> KernelSideEffects {
        let caps_seed = shared_secret.to_caps_seed();
        let mut tag = None;
        if writers.is_empty() {
            let lrid = self.local_root_id;
            tag = Some(self.scope_ratchets.grant_deterministic_writer(*scope_id.as_bytes(), &caps_seed, *lrid.as_bytes()));
        } else {
            for &w in writers {
                tag = Some(self.scope_ratchets.grant_deterministic_writer(*scope_id.as_bytes(), &caps_seed, *w.as_bytes()));
            }
        }
        if let Some(t) = tag {
            let _ = self.ensure_scope_anchor_cached(scope_id, EpochTag::from_caps_tag(t));
        }
        let mut fx = KernelSideEffects::empty();
        let changed = self.deterministic_pair_seeds.get(&scope_id).is_none_or(|prev| !prev.ct_eq(shared_secret));
        if changed {
            bounded_btree_map_insert(
                &mut self.deterministic_pair_seeds,
                scope_id,
                *shared_secret,
                TableSlotCap::new(MAX_KERNEL_PAIR_SEEDS),
                None,
            );
            self.mark_anchor_dirty_effect(&mut fx);
        }
        fx
    }

    fn grant_policy_writers_and_cache(&mut self, scope_id: ScopeId, policy: &ScopePolicy, initial_writer: RootId) {
        if self.scope_ratchets.current_epoch(scope_id.as_bytes()).is_some_and(|(ep, _)| ep > 0) {
            return;
        }
        match policy {
            ScopePolicy::ProximityIsland => {
                self.ensure_local_island_scope_if_opted_in(scope_id, initial_writer);
                return;
            }
            ScopePolicy::ProximityBlindCustody => {
                // Blind proximity custody capsules are NEVER materialized or unwrapped via scope ratchets.
                return;
            }
            _ => {}
        }
        let scope_seed = scope_id.to_deterministic_seed();
        let mut tag =
            self.scope_ratchets.grant_deterministic_writer(*scope_id.as_bytes(), &scope_seed, *initial_writer.as_bytes());
        let extra: Vec<[u8; 32]> = match policy {
            ScopePolicy::Pair(a, b) => vec![*a, *b],
            ScopePolicy::ExplicitRoots(roots) => roots.clone(),
            ScopePolicy::SelfOnly
            | ScopePolicy::CloseContacts
            | ScopePolicy::AuthorContacts1Hop
            | ScopePolicy::Contacts2HopFoaf
            | ScopePolicy::ContactsOrSoftBridge
            | ScopePolicy::ExplicitRatchetMembers
            | ScopePolicy::SystemControl
            | ScopePolicy::BlindCustody
            | ScopePolicy::ProximityIsland
            | ScopePolicy::ProximityBlindCustody
            | ScopePolicy::Unknown { .. } => Vec::new(),
        };
        for r in extra {
            tag = self.scope_ratchets.grant_deterministic_writer(*scope_id.as_bytes(), &scope_seed, r);
        }
        let _ = self.ensure_scope_anchor_cached(scope_id, EpochTag::from_caps_tag(tag));
    }

    pub(crate) fn ensure_scope_for_local_write(
        &mut self, scope_id: ScopeId, policy: &ScopePolicy, author_root_id: RootId,
    ) -> Result<(), UiError> {
        if scope_id == ScopeId::self_root(self.local_root_id) {
            self.ensure_self_root_scope();
            return Ok(());
        }
        match policy {
            ScopePolicy::ExplicitRatchetMembers => {
                let ready = self.scope_ratchets.current_epoch(scope_id.as_bytes()).is_some_and(|(ep, _)| ep >= 1);
                return if ready {
                    Ok(())
                } else {
                    Err(UiError::InvalidIpcRequest(
                        "ExplicitRatchetMembers scope requires established PQ epoch (epoch >= 1)".into(),
                    ))
                };
            }
            ScopePolicy::ProximityIsland => {
                if !self.local_board.is_opted_in() {
                    return Err(UiError::InvalidIpcRequest(
                        "Local proximity board opt-in is required before writing ProximityIsland capsules".into(),
                    ));
                }
                self.ensure_local_island_scope_if_opted_in(scope_id, author_root_id);
                return Ok(());
            }
            ScopePolicy::ProximityBlindCustody => {
                return Err(UiError::InvalidIpcRequest(
                    "ProximityBlindCustody capsules are carrier-only and cannot be locally materialized".into(),
                ));
            }
            _ => {}
        }
        self.grant_policy_writers_and_cache(scope_id, policy, author_root_id);
        Ok(())
    }

    pub(crate) fn ensure_deterministic_scope_for_policy(&mut self, cap: &SpacetimeCapsule) {
        let sid = ScopeId::from_raw_bytes(cap.header.scope_id);
        if sid == ScopeId::self_root(self.local_root_id) {
            self.ensure_self_root_scope();
            return;
        }
        if let Some(sec) = self.local_recovery_secret.clone() {
            let (rec_scope, rec_epoch0) = ScopeId::self_recovery(&sec);
            if sid == rec_scope {
                let tag = self.scope_ratchets.grant_deterministic_writer(
                    *rec_scope.as_bytes(),
                    &rec_epoch0.to_caps_seed(),
                    cap.author_root_id,
                );
                let _ = self.ensure_scope_anchor_cached(rec_scope, EpochTag::from_caps_tag(tag));
                return;
            }
        }
        if cap.policy != ScopePolicy::ExplicitRatchetMembers {
            self.grant_policy_writers_and_cache(sid, &cap.policy, RootId::from_raw_bytes(cap.author_root_id));
        }
    }

    // --- Capability Rights & KEM Resolution ---

    #[inline]
    #[must_use]
    pub(crate) fn local_device_capability_rights(&self) -> CapabilityRights {
        CapabilityRights::from_bits(self.local_device_manifest.effective_rights_for_device(self.local_peer_id.as_bytes()))
    }

    #[must_use]
    pub(crate) fn resolve_leaf_capability_rights(&self, author_root: RootId, sender_device_id: DeviceId) -> CapabilityRights {
        if let Some(manifest) = self.peer_device_manifest(author_root) {
            return CapabilityRights::from_bits(manifest.effective_rights_for_device(sender_device_id.as_bytes()));
        }
        CapabilityRights::primary_device()
    }

    #[must_use]
    pub(crate) fn collect_member_kem_eks(
        &self, root_id: RootId, inclusion: LocalDeviceInclusion, posture_floor: AttestationPosture,
    ) -> Vec<(RootId, MlKemEncapsKey)> {
        let mut out = Vec::new();
        if let Some(manifest) = self.peer_device_manifest(root_id) {
            for d in &manifest.devices {
                if !manifest.is_device_authorized_for_read_decrypt(&d.device_id, posture_floor.tier()) {
                    continue;
                }
                let dev_as_root = RootId::from_raw_bytes(d.device_id);
                if inclusion == LocalDeviceInclusion::ExcludeSelf && d.device_id == *self.local_peer_id.as_bytes() {
                    continue;
                }
                if self.scope_policy.revoked_roots.contains(&dev_as_root) || out.iter().any(|(id, _)| *id == dev_as_root) {
                    continue;
                }
                let ek_opt = if !d.static_kem_ek.is_empty() {
                    MlKemEncapsKey::try_from_slice(&d.static_kem_ek).ok()
                } else if root_id == self.local_root_id && d.device_id == *self.local_peer_id.as_bytes() {
                    self.local_kem_pair.as_ref().map(|(ek, _)| ek.clone())
                } else {
                    None
                };
                if let Some(ek) = ek_opt {
                    out.push((dev_as_root, ek));
                }
            }
            return out;
        }
        if out.is_empty() && root_id != self.local_root_id {
            if let Some(ek) = self.known_root_kem_eks.get(&root_id) {
                out.push((root_id, ek.clone()));
            }
        }
        out
    }

    #[must_use]
    pub(crate) fn collect_target_kem_eks(&self, root_id: RootId) -> Vec<MlKemEncapsKey> {
        let mut eks: Vec<MlKemEncapsKey> = self
            .peer_device_manifest(root_id)
            .map(|m| {
                m.devices
                    .iter()
                    .filter(|d| {
                        m.is_device_authorized_for_read_decrypt(&d.device_id, HardwarePostureTier::UnattestedSoftware)
                    })
                    .filter_map(|d| MlKemEncapsKey::try_from_slice(&d.static_kem_ek).ok())
                    .collect()
            })
            .unwrap_or_default();
        if eks.is_empty()
            && let Some(ek) = self.known_root_kem_eks.get(&root_id).cloned()
        {
            eks.push(ek);
        }
        eks
    }

    #[must_use]
    pub(crate) fn derive_self_scope_unwrap_key(&self) -> VaultAeadKey {
        VaultAeadKey::derive_from_signing_key(KdfDomain::new("mycelium-self-scope-unwrap"), &self.local_suite03_sk)
    }

    #[must_use]
    fn collect_explicit_scope_pq_keys(&self, members: &[RootId]) -> (Vec<(RootId, MlKemEncapsKey)>, Option<VaultAeadKey>) {
        let mut owned_keys: Vec<(RootId, MlKemEncapsKey)> = Vec::new();
        let mut self_unwrap_key: Option<VaultAeadKey> = None;
        for &m in members {
            let eks =
                self.collect_member_kem_eks(m, LocalDeviceInclusion::IncludeSelf, AttestationPosture::unattested_software());
            if eks.is_empty() {
                if m == self.local_root_id {
                    self_unwrap_key = Some(self.derive_self_scope_unwrap_key());
                }
            } else {
                for (id, ek) in eks {
                    if !owned_keys.iter().any(|(x, _)| *x == id) {
                        owned_keys.push((id, ek));
                    }
                }
            }
        }
        (owned_keys, self_unwrap_key)
    }

    // --- Explicit PQ Scope Rotation ---

    #[must_use]
    pub(crate) fn compute_explicit_scope_rotation(
        &self, scope_id: ScopeId, members: &[RootId], newly_revoked: &[RootId],
    ) -> Option<(Vec<RootId>, ScopeEpochReason)> {
        let mut uniq = Vec::new();
        for &m in members {
            if !newly_revoked.contains(&m) && !uniq.contains(&m) {
                uniq.push(m);
            }
        }
        let lrid = self.local_root_id;
        if !newly_revoked.contains(&lrid) && !uniq.contains(&lrid) {
            uniq.push(lrid);
        }
        let is_genesis = self.scope_ratchets.current_epoch(scope_id.as_bytes()).is_none_or(|(ep, _)| ep == 0);
        let needs_rotate = is_genesis
            || !newly_revoked.is_empty()
            || uniq.iter().any(|m| !self.scope_ratchets.is_root_authorized(scope_id.as_bytes(), m.as_bytes()));
        if !needs_rotate {
            return None;
        }
        let reason = if is_genesis {
            ScopeEpochReason::Genesis
        } else if !newly_revoked.is_empty() {
            ScopeEpochReason::MemberRemove
        } else {
            ScopeEpochReason::MemberAdd
        };
        Some((uniq, reason))
    }

    pub(crate) fn rotate_explicit_pq_scope(
        &mut self, scope_id: ScopeId, reason: ScopeEpochReason, members: &[RootId], newly_revoked: &[RootId],
    ) -> Result<SignedScopeEpochCommit, UiError> {
        let lrid = self.local_root_id;
        let (owned_keys, self_unwrap_key) = self.collect_explicit_scope_pq_keys(members);
        let recips: Vec<ScopeRecipientKey<'_>> = owned_keys
            .iter()
            .map(|(id, ek)| ScopeRecipientKey::PqKemEk { recipient_id: *id.as_bytes(), kem_ek: ek.as_bytes() })
            .chain(self_unwrap_key.iter().map(|k| ScopeRecipientKey::SymmetricKey {
                recipient_id: *lrid.as_bytes(),
                key: k.as_bytes(),
            }))
            .collect();
        let raw_members: Vec<[u8; 32]> = members.iter().map(|r| *r.as_bytes()).collect();
        let raw_revoked: Vec<[u8; 32]> = newly_revoked.iter().map(|r| *r.as_bytes()).collect();
        let commit = self
            .scope_ratchets
            .rotate_epoch_with_pq_commit(
                scope_id.as_bytes(),
                reason,
                raw_members,
                raw_revoked,
                &recips,
                *lrid.as_bytes(),
                self.local_suite03_vk.as_bytes(),
                self.local_suite03_sk.as_bytes(),
            )
            .map_err(|e| UiError::InvalidIpcRequest(format!("rotate explicit scope: {e}")))?;
        let ep_num = EpochNum::new(commit.epoch_num);
        let mem_count = PeerCount::new(commit.authorized_roots.len());
        let _ = self.ensure_scope_anchor_cached(scope_id, EpochTag::from_raw_bytes(commit.epoch_tag));
        self.record_scope_commit(commit.clone());
        self.emit_trace(FabricTraceKind::ScopeEpochAdvanced { scope: scope_id, epoch: ep_num, member_count: mem_count });
        Ok(commit)
    }

    pub(crate) fn ensure_explicit_ratchet_scope(
        &mut self, scope_id: ScopeId, members: &[RootId], newly_revoked: &[RootId],
    ) -> Result<(ExplicitScopeChanged, Option<SpacetimeCapsule>, Option<CapsuleDigest>, KernelSideEffects), UiError> {
        let Some((uniq, reason)) = self.compute_explicit_scope_rotation(scope_id, members, newly_revoked) else {
            return Ok((ExplicitScopeChanged::Unchanged, None, None, KernelSideEffects::empty()));
        };
        let commit = self.rotate_explicit_pq_scope(scope_id, reason, &uniq, newly_revoked)?;
        let eid = sysctrl_commit_entity_id(scope_id, EpochTag::from_raw_bytes(commit.epoch_tag));
        let lrid = self.local_root_id;
        let (cap, old_digest, mut fx) =
            self.store_system_control_payload(lrid, eid, &SystemControlPayload::ScopeEpochCommit(commit))?;
        self.mark_anchor_dirty_effect(&mut fx);
        fx.mark_all_rateless_dirty();
        Ok((ExplicitScopeChanged::RotatedOrUpdated, Some(cap), old_digest, fx))
    }

    /// Evicts an entire vouched branch (`evicted_branch_roots`) from a TreeKEM group scope
    /// in a single logarithmic PQ `MemberRemove` commit via [`ScopeRatchetManager::evict_voucher_branch`].
    pub(crate) fn evict_group_voucher_branch(
        &mut self, scope_id: ScopeId, evicted_branch_roots: &[RootId],
    ) -> Result<(SignedScopeEpochCommit, SpacetimeCapsule, KernelSideEffects), UiError> {
        if evicted_branch_roots.is_empty() {
            return Err(UiError::InvalidIpcRequest("evicted_branch_roots must not be empty".into()));
        }
        let evicted_set: BTreeSet<RootId> = evicted_branch_roots.iter().copied().collect();
        let lrid = self.local_root_id;
        let mut candidate_roots: BTreeSet<RootId> = self
            .scope_commits
            .get(&scope_id)
            .and_then(|list| list.last())
            .map(|c| c.authorized_roots.iter().copied().map(RootId::from_raw_bytes).collect())
            .unwrap_or_default();
        candidate_roots.insert(lrid);
        for &rid in self.peer_device_manifests.keys() {
            if self.is_root_authorized_in_scope(scope_id, rid) {
                candidate_roots.insert(rid);
            }
        }
        let remaining_members: Vec<RootId> = candidate_roots
            .into_iter()
            .filter(|r| !evicted_set.contains(r) && self.is_root_authorized_in_scope(scope_id, *r))
            .collect();
        let (owned_keys, self_unwrap_key) = self.collect_explicit_scope_pq_keys(&remaining_members);
        let recips: Vec<ScopeRecipientKey<'_>> = owned_keys
            .iter()
            .map(|(id, ek)| ScopeRecipientKey::PqKemEk { recipient_id: *id.as_bytes(), kem_ek: ek.as_bytes() })
            .chain(self_unwrap_key.iter().map(|k| ScopeRecipientKey::SymmetricKey {
                recipient_id: *lrid.as_bytes(),
                key: k.as_bytes(),
            }))
            .collect();
        let raw_evicted: Vec<[u8; 32]> = evicted_branch_roots.iter().map(|r| *r.as_bytes()).collect();
        let commit = self
            .scope_ratchets
            .evict_voucher_branch(
                scope_id.as_bytes(),
                &raw_evicted,
                &recips,
                *lrid.as_bytes(),
                self.local_suite03_vk.as_bytes(),
                self.local_suite03_sk.as_bytes(),
            )
            .map_err(|e| UiError::InvalidIpcRequest(format!("evict_voucher_branch: {e}")))?;
        let ep_num = EpochNum::new(commit.epoch_num);
        let mem_count = PeerCount::new(commit.authorized_roots.len());
        let _ = self.ensure_scope_anchor_cached(scope_id, EpochTag::from_raw_bytes(commit.epoch_tag));
        self.record_scope_commit(commit.clone());
        self.emit_trace(FabricTraceKind::ScopeEpochAdvanced { scope: scope_id, epoch: ep_num, member_count: mem_count });
        let eid = sysctrl_commit_entity_id(scope_id, EpochTag::from_raw_bytes(commit.epoch_tag));
        let (cap, _, mut fx) =
            self.store_system_control_payload(lrid, eid, &SystemControlPayload::ScopeEpochCommit(commit.clone()))?;
        self.mark_anchor_dirty_effect(&mut fx);
        fx.mark_all_rateless_dirty();
        Ok((commit, cap, fx))
    }

    #[must_use]
    pub(crate) fn current_scope_epoch(&self, scope_id: ScopeId) -> EpochNum {
        EpochNum::new(self.scope_ratchets.current_epoch(scope_id.as_bytes()).map_or(0, |(ep, _)| ep))
    }

    /// Verifies multi-steward BFT governance quorum (`>= 2/3` stewards & strict epoch monotonicity)
    /// for advancing `scope_id` via [`ScopeRatchetManager::authorize_steward_quorum_for_scope`].
    pub(crate) fn authorize_group_steward_quorum(
        &self, scope_id: ScopeId, valid_cosigners: StewardCosignerCount, total_stewards: StewardCount, proposed_epoch: EpochNum,
    ) -> Result<(), UiError> {
        self.scope_ratchets
            .authorize_steward_quorum_for_scope(
                scope_id.as_bytes(),
                valid_cosigners.get(),
                total_stewards.get(),
                proposed_epoch.get(),
            )
            .map_err(|e| UiError::InvalidIpcRequest(format!("steward quorum denied: {e}")))
    }

    pub(crate) fn record_scope_commit(&mut self, commit: SignedScopeEpochCommit) {
        let sid = ScopeId::from_raw_bytes(commit.scope_id);
        let _ = bounded_scope_commit_insert(&mut self.scope_commits, sid, commit);
    }

    fn try_admit_single_verified_pq_commit(
        &mut self, verified: &VerifiedScopeCommit,
    ) -> Result<(EpochTag, bool), (UiError, bool)> {
        if self.scope_policy.revoked_roots.contains(&verified.committer_root()) {
            return Err((UiError::InvalidIpcRequest("committer root is revoked".into()), false));
        }
        let scope_id = verified.scope_id();
        let cur_ep = self.current_scope_epoch(scope_id).get();
        let commit = verified.as_inner();
        let was_new =
            !self.scope_commits.get(&scope_id).is_some_and(|l| l.iter().any(|c| c.epoch_tag == commit.epoch_tag));
        let (ldid, lrid) = (self.local_peer_id, self.local_root_id);
        let self_unwrap_key = self.derive_self_scope_unwrap_key();
        let sym = LocalScopeUnwrapKey::SymmetricKey { recipient_id: *lrid.as_bytes(), key: self_unwrap_key.as_bytes() };
        let res = match self.local_kem_pair.clone() {
            Some((ek, dk)) => self
                .scope_ratchets
                .admit_pq_epoch_commit(
                    commit,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: *ldid.as_bytes(),
                        kem_ek: ek.as_bytes(),
                        kem_dk: dk.as_bytes(),
                    },
                )
                .or_else(|_| {
                    self.scope_ratchets.admit_pq_epoch_commit(
                        commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: *lrid.as_bytes(),
                            kem_ek: ek.as_bytes(),
                            kem_dk: dk.as_bytes(),
                        },
                    )
                })
                .or_else(|_| self.scope_ratchets.admit_pq_epoch_commit(commit, &sym)),
            None => self.scope_ratchets.admit_pq_epoch_commit(commit, &sym),
        };
        let new_tag = match res {
            Ok(tag) => EpochTag::from_caps_tag(tag),
            Err(caps_err) => {
                let is_parent_epoch_gap = commit.epoch_num > cur_ep
                    && commit.parent_epoch_tag != [0u8; 8]
                    && (matches!(
                        caps_err,
                        CapsError::TreeKemEpochMismatch { expected_base_epoch, got_base_epoch }
                            if got_base_epoch > expected_base_epoch
                    ) || (cur_ep == 0
                        && commit.epoch_num > 1
                        && matches!(caps_err, CapsError::BatchMismatch(_) | CapsError::TreeKemDecapsFailed)));
                return Err((
                    UiError::InvalidIpcRequest(format!("admit_pq_epoch_commit failed: {caps_err}")),
                    is_parent_epoch_gap,
                ));
            }
        };
        let _ = self.ensure_scope_anchor_cached(scope_id, new_tag);
        self.record_scope_commit(commit.clone());
        if was_new {
            self.emit_trace(FabricTraceKind::ScopeEpochAdvanced {
                scope: scope_id,
                epoch: verified.epoch_num(),
                member_count: PeerCount::new(commit.authorized_roots.len()),
            });
        }
        Ok((new_tag, was_new))
    }

    fn drain_pending_future_scope_commits(&mut self, scope_id: ScopeId) -> usize {
        let mut total_admitted = 0usize;
        while let Some(mut pending) = self.pending_future_scope_commits.remove(&scope_id) {
            pending.sort_by_key(|c| c.epoch_num);
            let mut admitted_in_pass = 0usize;
            let mut remaining = Vec::new();
            for commit in pending {
                let already_recorded = self
                    .scope_commits
                    .get(&scope_id)
                    .is_some_and(|l| l.iter().any(|c| c.epoch_tag == commit.epoch_tag));
                if already_recorded {
                    continue;
                }
                let Ok(vc) = VerifiedScopeCommit::verify(commit.clone()) else {
                    continue;
                };
                match self.try_admit_single_verified_pq_commit(&vc) {
                    Ok((_, was_new)) => {
                        if was_new {
                            admitted_in_pass += 1;
                            total_admitted += 1;
                        }
                    }
                    Err((_, is_gap)) => {
                        if is_gap {
                            remaining.push(commit);
                        }
                    }
                }
            }
            if !remaining.is_empty() {
                self.pending_future_scope_commits.insert(scope_id, remaining);
            }
            if admitted_in_pass == 0 {
                break;
            }
        }
        total_admitted
    }

    pub(crate) fn buffer_future_verified_pq_commit(&mut self, verified: &VerifiedScopeCommit) {
        if self.scope_policy.revoked_roots.contains(&verified.committer_root()) {
            return;
        }
        let scope_id = verified.scope_id();
        let commit = verified.as_inner();
        let cur_ep = self.current_scope_epoch(scope_id).get();
        if commit.epoch_num <= cur_ep || commit.parent_epoch_tag == [0u8; 8] {
            return;
        }
        if self
            .scope_commits
            .get(&scope_id)
            .is_some_and(|l| l.iter().any(|c| c.epoch_tag == commit.epoch_tag))
        {
            return;
        }
        if !self.pending_future_scope_commits.contains_key(&scope_id)
            && self.pending_future_scope_commits.len() >= MAX_PENDING_FUTURE_SCOPE_COMMIT_SCOPES
        {
            return;
        }
        let queue = self.pending_future_scope_commits.entry(scope_id).or_default();
        if queue.iter().any(|c| c.epoch_tag == commit.epoch_tag) {
            return;
        }
        queue.push(commit.clone());
        queue.sort_by_key(|c| c.epoch_num);
        if queue.len() > MAX_PENDING_FUTURE_SCOPE_COMMITS_PER_SCOPE {
            queue.truncate(MAX_PENDING_FUTURE_SCOPE_COMMITS_PER_SCOPE);
        }
    }

    pub(crate) fn admit_or_buffer_verified_pq_commit(&mut self, verified: &VerifiedScopeCommit) -> bool {
        let scope_id = verified.scope_id();
        match self.try_admit_single_verified_pq_commit(verified) {
            Ok((_, mut was_new)) => {
                if self.drain_pending_future_scope_commits(scope_id) > 0 {
                    was_new = true;
                }
                was_new
            }
            Err((_, true)) => {
                self.buffer_future_verified_pq_commit(verified);
                false
            }
            Err((_, false)) => false,
        }
    }

    // --- Capsule Authorization, Sealing, Opening & Typestated Storage ---

    #[must_use]
    pub(crate) fn authorize_capsule_for_peer_on_medium(
        &self, cap: &SpacetimeCapsule, peer_root_id: RootId, rel: &EvaluatedPeerRelations, medium: LinkMediumTag,
    ) -> bool {
        if !authorize_capsule_link_egress(&cap.policy, medium.get()) {
            return false;
        }
        self.authorize_capsule_for_peer(cap, peer_root_id, rel)
    }

    #[must_use]
    pub(crate) fn authorize_capsule_for_peer(
        &self, cap: &SpacetimeCapsule, peer_root_id: RootId, rel: &EvaluatedPeerRelations,
    ) -> bool {
        if self.is_capsule_indicted(cap) {
            return false;
        }
        let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        if self.purged_entities.contains(&key.1) || self.purged_keys.contains(&key) {
            return false;
        }
        if key.0 == ScopeId::self_root(self.local_root_id) {
            return peer_root_id == self.local_root_id && !rel.is_blocked_or_revoked;
        }
        if let Some(sec) = self.local_recovery_secret.as_ref() {
            if key.0 == ScopeId::self_recovery(sec).0 {
                return peer_root_id == self.local_root_id && !rel.is_blocked_or_revoked;
            }
        }
        cap.policy.authorize_for_peer(
            peer_root_id.as_bytes(),
            self.local_root_id.as_bytes(),
            &cap.author_root_id,
            rel.is_blocked_or_revoked,
            rel.is_standing_contact,
            rel.is_close_contact,
            rel.is_author_attested_contact,
            rel.is_foaf_2hop,
            rel.is_soft_bridge,
            rel.is_explicit_ratchet_member,
        )
    }

    #[must_use]
    pub(crate) fn build_capsule_seam_inputs(&self, sender_device_id: DeviceId, author_root_id: RootId) -> CapsuleSeamInputs {
        let sender_as_root = RootId::from_raw_bytes(*sender_device_id.as_bytes());
        CapsuleSeamInputs {
            sender_blocked_or_revoked: self.scope_policy.blocked_roots.contains(&sender_as_root)
                || self.scope_policy.revoked_roots.contains(&sender_as_root),
            author_blocked_or_revoked: self.scope_policy.blocked_roots.contains(&author_root_id)
                || self.scope_policy.revoked_roots.contains(&author_root_id),
            sender_root_matches_author: true,
            aead_and_preimage_valid: true,
        }
    }

    pub(crate) fn admit_authenticated_record(
        &self, existing_rec: Option<&FabricRecord>, existing_digest: Option<CapsuleDigest>, verified: VerifiedRecord,
        incoming_digest: CapsuleDigest, seam: &CapsuleSeamInputs,
    ) -> Result<AuthorizedTransition, AuthzDenied> {
        let key = (verified.record().scope_id, verified.record().entity_id);
        let purge_state = self.is_entity_or_key_purged(key.0, key.1);
        match AuthorizationGate::authorize_with_seam(
            existing_rec,
            existing_digest,
            verified,
            incoming_digest,
            Some(self.admission_hook.as_ref()),
            &self.local_root_id,
            seam,
            purge_state,
        ) {
            Ok(transition) => Ok(transition),
            Err(err) => {
                self.emit_trace(FabricTraceKind::RecordRejected { scope: key.0, entity: key.1 });
                Err(err)
            }
        }
    }

    /// Sole encapsulated storage mutator for `capsules`, `digest_index`, and `raw_plaintexts`.
    /// Requires a compile-time unforgeable [`AuthorizedTransition`] produced by [`AuthorizationGate`].
    pub(crate) fn apply_authorized_capsule(
        &mut self, transition: AuthorizedTransition, mut cap: SpacetimeCapsule, plaintext: Option<OpaqueRecordPayload>,
    ) -> (bool, Option<CapsuleDigest>, KernelSideEffects) {
        if !transition.is_mutating() {
            return (false, None, KernelSideEffects::empty());
        }
        if self.is_capsule_indicted(&cap) {
            cap.encrypted_payload.zeroize();
            if let Some(pt) = plaintext {
                pt.into_vec().zeroize();
            }
            return (false, None, KernelSideEffects::empty());
        }
        let evict_tomb = transition.evicts_unauthorized_tombstone();
        let Some(auth_rec) = transition.into_authorized_record() else {
            return (false, None, KernelSideEffects::empty());
        };
        let key = (auth_rec.record().scope_id, auth_rec.record().entity_id);
        let old_digest = self.capsules.get(&key).map(|c| CapsuleDigest::from_raw_bytes(c.state_digest()));
        let old_bytes = self
            .capsules
            .get(&key)
            .map_or(0, |c| slot_serialized_bytes(c, self.raw_plaintexts.get(&key)));
        let est_new_bytes = slot_serialized_bytes(
            &cap,
            if cap.header.is_tombstone() { None } else { plaintext.as_ref() },
        );
        self.prune_capsules_to_budget(Some(key), CapsuleBudgetDelta::new(est_new_bytes.saturating_sub(old_bytes)));
        let accepted = match self.capsules.get_mut(&key) {
            Some(existing) if evict_tomb => {
                *existing = cap.clone();
                true
            }
            Some(existing) => existing.join_in_place(cap.clone()),
            None => {
                self.capsules.insert(key, cap.clone());
                true
            }
        };
        if !accepted {
            return (false, old_digest, KernelSideEffects::empty());
        }
        let stored = self.capsules.get(&key).unwrap().clone();
        let new_digest = CapsuleDigest::from_raw_bytes(stored.state_digest());
        if let Some(od) = old_digest.filter(|&d| d != new_digest)
            && self.digest_index.get(&od) == Some(&key)
        {
            self.digest_index.remove(&od);
        }
        self.digest_index.insert(new_digest, key);
        if stored.header.is_tombstone() {
            if let Some(old_pt) = self.raw_plaintexts.remove(&key) {
                old_pt.into_vec().zeroize();
            }
        } else if let Some(pt) = plaintext.clone() {
            self.raw_plaintexts.insert(key, pt);
        }
        let final_bytes = slot_serialized_bytes(&stored, self.raw_plaintexts.get(&key));
        self.serialized_capsule_bytes = self
            .serialized_capsule_bytes
            .saturating_sub(old_bytes)
            .saturating_add(final_bytes);
        self.prune_capsules_to_budget(Some(key), CapsuleBudgetDelta::ZERO);
        self.bump_records_revision();

        let mut fx = KernelSideEffects::empty();
        fx.wal_entries.push(FabricWalEntry::UpsertCapsule {
            scope_id: key.0,
            entity_id: key.1,
            capsule: stored,
            plaintext: self.raw_plaintexts.get(&key).cloned(),
        });
        (true, old_digest, fx)
    }

    fn seal_in_scope_at_hlc(
        &mut self, scope_id: ScopeId, entity_id: EntityId, hlc: HlcInstant, payload: Option<&OpaqueRecordPayload>,
    ) -> Result<(Vec<u8>, [u8; 56]), UiError> {
        let (lrid, lpid) = (self.local_root_id, self.local_peer_id);
        let pt = payload.map_or(&[][..], OpaqueRecordPayload::as_bytes);
        let (ct, env_56) = self
            .scope_ratchets
            .seal_in_scope(
                scope_id.as_bytes(),
                entity_id.as_bytes(),
                lrid.as_bytes(),
                lpid.as_bytes(),
                hlc.physical.get(),
                hlc.logical.get(),
                pt,
            )
            .map_err(|e| UiError::InvalidIpcRequest(format!("seal_in_scope: {e}")))?;
        self.cache_local_scope_anchor(scope_id, AuthEnvelope56::from_raw_bytes(env_56));
        Ok((ct, env_56))
    }

    fn seal_in_scope_and_cache(
        &mut self, scope_id: ScopeId, entity_id: EntityId, payload: Option<&OpaqueRecordPayload>,
    ) -> Result<(HlcInstant, Vec<u8>, [u8; 56]), UiError> {
        let hlc = self.tick_local_hlc();
        let (ct, env_56) = self.seal_in_scope_at_hlc(scope_id, entity_id, hlc, payload)?;
        Ok((hlc, ct, env_56))
    }

    /// Unified single-pass local `put_record` preparation, authorization, sealing, and storage
    /// shared by both `MeshSpacetimeBackend` and `ClientServerSpacetimeBackend`.
    pub(crate) fn execute_local_put(
        &mut self, req: &PutRecordRequest,
    ) -> Result<(AuthorizedRecord, SpacetimeCapsule, Option<CapsuleDigest>, KernelSideEffects), UiError> {
        if req.policy == ScopePolicy::SystemControl {
            return Err(UiError::InvalidIpcRequest("SystemControl policy is reserved for backend control capsules".into()));
        }
        let key = (req.scope_id, req.entity_id);
        let existing_cap = self.capsules.get(&key).cloned();
        let existing_rec = existing_cap.as_ref().map(|c| capsule_to_fabric_record(c, self.raw_plaintexts.get(&key)));
        let existing_digest = existing_cap.as_ref().map(|c| CapsuleDigest::from_raw_bytes(c.state_digest()));

        let now_ms = self.spacetime_now_ms();
        let mut base_hlc = self.hlc;
        if let Some(ref er) = existing_rec {
            base_hlc = base_hlc.observe_remote(now_ms, er.hlc);
        }
        let next_hlc = base_hlc.tick_causal(now_ms);

        let local_author =
            VerifiedAuthor::from_local_sovereign_with_rights(self.local_root_id, self.local_device_capability_rights());
        let proposed_rec = FabricRecord {
            scope_id: req.scope_id,
            entity_id: req.entity_id,
            parent_fold: req.parent_fold,
            hlc: next_hlc,
            is_tombstone: false,
            is_edited: req.edit_kind.is_edit(),
            author_root_id: self.local_root_id,
            sender_device_id: self.local_peer_id,
            policy: req.policy.clone(),
            payload: req.payload.clone(),
        };
        let verified = VerifiedRecord::from_local_sovereign(local_author, proposed_rec)?;
        let transition = self.admit_authenticated_record(
            existing_rec.as_ref(),
            existing_digest,
            verified,
            CapsuleDigest::zero(),
            &CapsuleSeamInputs::local_sovereign(),
        )?;
        let Some(auth_rec) = transition.authorized_record().cloned() else {
            return Err(UiError::InvalidIpcRequest("cannot upsert into a tombstoned capsule".into()));
        };

        self.ensure_scope_for_local_write(req.scope_id, &req.policy, self.local_root_id)?;
        self.hlc = next_hlc;
        self.causal_seq = self.causal_seq.saturating_add(CausalSeq::new(1));
        let (ct, env_56) = self.seal_in_scope_at_hlc(req.scope_id, req.entity_id, next_hlc, Some(&req.payload))?;
        let incoming = SpacetimeCapsule::new_live(
            *req.scope_id.as_bytes(),
            *req.entity_id.as_bytes(),
            *req.parent_fold.as_bytes(),
            next_hlc.physical.get(),
            next_hlc.logical.get(),
            req.edit_kind.is_edit(),
            *self.local_root_id.as_bytes(),
            *self.local_peer_id.as_bytes(),
            *blake3::hash(&ct).as_bytes(),
            ct,
            env_56,
        )
        .with_policy(req.policy.clone());
        let (mutated, old_digest, fx) = self.apply_authorized_capsule(transition, incoming, Some(req.payload.clone()));
        if !mutated {
            return Err(UiError::InvalidIpcRequest("capsule lattice rejected local put_record".into()));
        }
        let stored = self.capsules.get(&key).cloned().ok_or_else(|| UiError::InvalidIpcRequest("missing capsule".into()))?;
        Ok((auth_rec, stored, old_digest, fx))
    }

    /// Unified single-pass local `delete_record` preparation, authorization, tombstone sealing,
    /// and storage shared by both `MeshSpacetimeBackend` and `ClientServerSpacetimeBackend`.
    pub(crate) fn execute_local_delete(
        &mut self, scope_id: ScopeId, entity_id: EntityId, parent_fold: ParentFold, policy: ScopePolicy,
    ) -> Result<(AuthorizedRecord, SpacetimeCapsule, Option<CapsuleDigest>, KernelSideEffects), UiError> {
        let key = (scope_id, entity_id);
        let existing_cap = self.capsules.get(&key).cloned();
        let eff_policy = existing_cap.as_ref().map_or_else(
            || policy.clone(),
            |c| {
                if policy == ScopePolicy::AuthorContacts1Hop && c.policy != ScopePolicy::AuthorContacts1Hop {
                    c.policy.clone()
                } else {
                    policy.clone()
                }
            },
        );
        let eff_parent_fold =
            existing_cap.as_ref().map_or(parent_fold, |c| ParentFold::from_raw_bytes(c.header.parent_fold));
        if eff_policy == ScopePolicy::SystemControl {
            return Err(UiError::InvalidIpcRequest("SystemControl policy is reserved for backend control capsules".into()));
        }
        let existing_rec = existing_cap.as_ref().map(|c| capsule_to_fabric_record(c, self.raw_plaintexts.get(&key)));
        let existing_digest = existing_cap.as_ref().map(|c| CapsuleDigest::from_raw_bytes(c.state_digest()));

        let now_ms = self.spacetime_now_ms();
        let mut base_hlc = self.hlc;
        if let Some(ref er) = existing_rec {
            base_hlc = base_hlc.observe_remote(now_ms, er.hlc);
        }
        let next_hlc = base_hlc.tick_causal(now_ms);

        let local_author =
            VerifiedAuthor::from_local_sovereign_with_rights(self.local_root_id, self.local_device_capability_rights());
        let proposed_tomb = FabricRecord {
            scope_id,
            entity_id,
            parent_fold: eff_parent_fold,
            hlc: next_hlc,
            is_tombstone: true,
            is_edited: false,
            author_root_id: self.local_root_id,
            sender_device_id: self.local_peer_id,
            policy: eff_policy.clone(),
            payload: OpaqueRecordPayload::default(),
        };
        let verified = VerifiedRecord::from_local_sovereign(local_author, proposed_tomb)?;
        let transition = self.admit_authenticated_record(
            existing_rec.as_ref(),
            existing_digest,
            verified,
            CapsuleDigest::zero(),
            &CapsuleSeamInputs::local_sovereign(),
        )?;
        let Some(auth_rec) = transition.authorized_record().cloned() else {
            return Err(UiError::InvalidIpcRequest("only author can delete message".into()));
        };

        self.ensure_scope_for_local_write(scope_id, &eff_policy, self.local_root_id)?;
        self.hlc = next_hlc;
        self.causal_seq = self.causal_seq.saturating_add(CausalSeq::new(1));
        let (_, delete_auth_56) = self.seal_in_scope_at_hlc(scope_id, entity_id, next_hlc, None)?;
        let tomb = SpacetimeCapsule::new_tombstone(
            *scope_id.as_bytes(),
            *entity_id.as_bytes(),
            *eff_parent_fold.as_bytes(),
            next_hlc.physical.get(),
            next_hlc.logical.get(),
            *self.local_root_id.as_bytes(),
            *self.local_peer_id.as_bytes(),
            delete_auth_56,
        )
        .with_policy(eff_policy);
        let (mutated, old_digest, fx) = self.apply_authorized_capsule(transition, tomb.clone(), None);
        if !mutated {
            return Err(UiError::InvalidIpcRequest("capsule lattice rejected local delete_record".into()));
        }
        let stored = self.capsules.get(&key).cloned().unwrap_or(tomb);
        Ok((auth_rec, stored, old_digest, fx))
    }

    /// Unified remote/external opened-capsule admission, lattice join, and trace emission.
    pub(crate) fn admit_opened_remote_capsule(
        &mut self, cap: SpacetimeCapsule, sender_root: RootId, payload: OpaqueRecordPayload, leaf_rights: CapabilityRights,
        dissolution_allowance: BlockedDissolutionAllowance,
    ) -> Option<AdmittedRemoteCapsule> {
        let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let incoming_rec = capsule_to_fabric_record(&cap, (!cap.header.is_tombstone()).then_some(&payload));
        let existing_cap = self.capsules.get(&key).cloned();
        let existing_rec = existing_cap.as_ref().map(|c| capsule_to_fabric_record(c, self.raw_plaintexts.get(&key)));
        let existing_digest = existing_cap.as_ref().map(|c| CapsuleDigest::from_raw_bytes(c.state_digest()));
        let incoming_digest = CapsuleDigest::from_raw_bytes(cap.state_digest());
        let mut seam = self.build_capsule_seam_inputs(incoming_rec.sender_device_id, incoming_rec.author_root_id);
        if matches!(dissolution_allowance, BlockedDissolutionAllowance::AllowDissolution)
            && is_pair_friendship_state_capsule(self.local_root_id, incoming_rec.author_root_id, &cap)
            && !self.is_revoked_root(incoming_rec.author_root_id)
            && !self.is_revoked_root(RootId::from_raw_bytes(*incoming_rec.sender_device_id.as_bytes()))
        {
            seam.sender_blocked_or_revoked = false;
            seam.author_blocked_or_revoked = false;
        }
        let remote_author = VerifiedAuthor::from_verified_remote_with_rights(sender_root, leaf_rights);
        let verified = VerifiedRecord::from_verified_remote(remote_author, incoming_rec.clone()).ok()?;
        let transition =
            self.admit_authenticated_record(existing_rec.as_ref(), existing_digest, verified, incoming_digest, &seam).ok()?;
        let wire_bytes = ByteCount::new(cap.encrypted_payload.len() as u64);
        let pt_opt = (!incoming_rec.is_tombstone).then_some(payload);
        let (mutated, old_digest, fx) = self.apply_authorized_capsule(transition, cap, pt_opt);
        if !mutated {
            return None;
        }
        let stored = self.capsules.get(&key)?.clone();
        let stored_rec = capsule_to_fabric_record(&stored, self.raw_plaintexts.get(&key));
        self.emit_record_admitted_trace(key.0, key.1, stored_rec.author_root_id, CloakedOrigin::Direct, wire_bytes);
        let final_auth = AuthorizationGate::authorize(None, VerifiedRecord::from_verified_remote(remote_author, stored_rec).ok()?, None, &self.local_root_id)
            .ok()?
            .into_authorized_record()?;
        Some((final_auth, stored, old_digest, wire_bytes, fx))
    }

    /// Unified `SpacetimeBackend::ingest_external_capsule` execution across both engines.
    pub(crate) fn ingest_external_capsule(
        &mut self, mut cap: SpacetimeCapsule,
    ) -> Result<Option<AdmittedRemoteCapsule>, UiError> {
        let Some(opened) = self.open_external_capsule_authenticated(&mut cap)? else {
            return Ok(None);
        };
        let sender_root = opened.sender_root_id();
        let leaf_rights = self.resolve_leaf_capability_rights(sender_root, opened.sender_device_id());
        Ok(self.admit_opened_remote_capsule(
            cap,
            sender_root,
            opened.into_payload(),
            leaf_rights,
            BlockedDissolutionAllowance::StrictDeny,
        ))
    }

    pub(crate) fn open_external_capsule_authenticated(
        &mut self, cap: &mut SpacetimeCapsule,
    ) -> Result<Option<AuthenticatedCapsuleOpen>, UiError> {
        if cap.policy == ScopePolicy::SystemControl || cap.header.is_cloaked_custody() {
            return Err(UiError::InvalidIpcRequest("external ingestion does not accept control or cloaked capsules".into()));
        }
        let (scope_id, entity_id) =
            (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let (author_root, sender_device) =
            (RootId::from_raw_bytes(cap.author_root_id), DeviceId::from_raw_bytes(cap.sender_device_id));
        let moderation = ActorModerationState::from_slashed_or_blocked(self.is_author_pseudonym_blocked_or_slashed(author_root));
        let (allow_materialize, _allow_blind_relay) =
            self.evaluate_local_board_materialization(&cap.policy, moderation);
        if !allow_materialize {
            return Ok(None);
        }
        if self.scope_policy.blocked_roots.contains(&author_root)
            || self.scope_policy.revoked_roots.contains(&author_root)
            || self.is_capsule_indicted(cap)
        {
            return Ok(None);
        }
        if cap.policy != ScopePolicy::ExplicitRatchetMembers && cap.policy != ScopePolicy::SelfOnly {
            self.ensure_deterministic_scope_for_policy(cap);
        } else if cap.policy == ScopePolicy::SelfOnly && scope_id == ScopeId::self_root(self.local_root_id) {
            self.ensure_self_root_scope();
        }
        let hlc = HlcInstant::new(HlcPhysicalMs::new(cap.header.hlc_ms), HlcLogical::new(cap.header.hlc_logical));
        self.observe_remote_hlc(hlc);
        if cap.header.is_tombstone() {
            cap.encrypted_payload.zeroize();
            cap.encrypted_payload.clear();
            cap.encrypted_payload.shrink_to_fit();
        }
        let ct = SealedCiphertext::from_slice(&cap.encrypted_payload);
        let env = AuthEnvelope56::from_raw_bytes(cap.auth_envelope_56);
        match AuthenticatedCapsuleOpen::open_in_scope(
            &mut self.scope_ratchets,
            scope_id,
            entity_id,
            author_root,
            sender_device,
            hlc,
            &ct,
            &env,
        ) {
            Ok(opened) => Ok(Some(opened)),
            Err(primary_err) => match self.try_open_legacy_self_root_authenticated(cap) {
                Some(legacy_opened) => Ok(Some(legacy_opened)),
                None => Err(primary_err),
            },
        }
    }

    /// Opens an inbound non-control capsule using `scope_ratchets` (used by Mesh ingress).
    pub(crate) fn open_inbound_capsule_in_scope(&mut self, cap: &SpacetimeCapsule) -> Result<OpaqueRecordPayload, UiError> {
        if self.is_capsule_indicted(cap) {
            return Err(UiError::InvalidIpcRequest("indicted capsule rejected".into()));
        }
        match self.scope_ratchets.open_in_scope(
            &cap.header.scope_id,
            &cap.header.entity_id,
            &cap.author_root_id,
            &cap.sender_device_id,
            cap.header.hlc_ms,
            cap.header.hlc_logical,
            &cap.encrypted_payload,
            &cap.auth_envelope_56,
        ) {
            Ok(pt) => Ok(OpaqueRecordPayload::from_vec(pt)),
            Err(e) => match self.try_open_legacy_self_root_authenticated(cap) {
                Some(legacy_opened) => Ok(legacy_opened.into_payload()),
                None => Err(UiError::InvalidIpcRequest(format!("open_in_scope: {e}"))),
            },
        }
    }

    pub(crate) fn build_system_control_capsule(
        &mut self, signer_root_id: RootId, entity_id: EntityId, payload: &SystemControlPayload,
    ) -> Result<SpacetimeCapsule, UiError> {
        let compressed = encode_system_control_payload(payload)?;
        let hlc = self.tick_local_hlc();
        let scope_id = ScopeId::system_control(signer_root_id);
        Ok(SpacetimeCapsule::new_live(
            *scope_id.as_bytes(),
            *entity_id.as_bytes(),
            [0u8; 16],
            hlc.physical.get(),
            hlc.logical.get(),
            false,
            *signer_root_id.as_bytes(),
            *self.local_peer_id.as_bytes(),
            *blake3::hash(compressed.as_bytes()).as_bytes(),
            compressed.into_vec(),
            [0u8; 56],
        )
        .with_policy(ScopePolicy::SystemControl))
    }

    /// Authorizes and stores a pre-verified internal or recovered capsule through `AuthorizationGate`.
    pub(crate) fn authorize_and_store_trusted_capsule(
        &mut self, cap: SpacetimeCapsule, plaintext: Option<OpaqueRecordPayload>, purge_policy: PurgeCheckPolicy,
    ) -> (bool, Option<CapsuleDigest>, KernelSideEffects) {
        let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let existing_cap = self.capsules.get(&key);
        let existing_rec = existing_cap.map(|c| capsule_to_fabric_record(c, self.raw_plaintexts.get(&key)));
        let existing_digest = existing_cap.map(|c| CapsuleDigest::from_raw_bytes(c.state_digest()));
        let incoming_rec = capsule_to_fabric_record(&cap, plaintext.as_ref());
        let incoming_digest = CapsuleDigest::from_raw_bytes(cap.state_digest());
        let author = incoming_rec.author_root_id;
        let verified = if author == self.local_root_id {
            VerifiedRecord::from_local_sovereign(VerifiedAuthor::from_local_sovereign(self.local_root_id), incoming_rec)
        } else {
            VerifiedRecord::from_verified_remote(VerifiedAuthor::from_verified_remote(author), incoming_rec)
        };
        let purge_state = match purge_policy {
            PurgeCheckPolicy::EnforcePurgeFilter => self.is_entity_or_key_purged(key.0, key.1),
            PurgeCheckPolicy::BypassForSystemControl => EntityPurgeState::Active,
        };
        let Ok(v) = verified else { return (false, None, KernelSideEffects::empty()); };
        let Ok(transition) = AuthorizationGate::authorize_with_seam(
            existing_rec.as_ref(),
            existing_digest,
            v,
            incoming_digest,
            None,
            &self.local_root_id,
            &CapsuleSeamInputs::local_sovereign(),
            purge_state,
        ) else {
            return (false, None, KernelSideEffects::empty());
        };
        self.apply_authorized_capsule(transition, cap, plaintext)
    }

    pub(crate) fn store_system_control_payload(
        &mut self, signer_root_id: RootId, entity_id: EntityId, payload: &SystemControlPayload,
    ) -> Result<(SpacetimeCapsule, Option<CapsuleDigest>, KernelSideEffects), UiError> {
        let cap = self.build_system_control_capsule(signer_root_id, entity_id, payload)?;
        let key = (ScopeId::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let wire_bytes = ByteCount::new(cap.encrypted_payload.len() as u64);
        let (mutated, old_digest, fx) =
            self.authorize_and_store_trusted_capsule(cap.clone(), None, PurgeCheckPolicy::BypassForSystemControl);
        if mutated {
            if signer_root_id == self.local_root_id {
                self.emit_record_sealed_trace(key.0, key.1, RecordEditKind::Genesis, wire_bytes, PeerCount::ZERO, PeerCount::ZERO);
            } else {
                self.emit_record_admitted_trace(key.0, key.1, signer_root_id, CloakedOrigin::Direct, wire_bytes);
            }
        }
        Ok((cap, old_digest, fx))
    }

    // --- Contact Policy & Purging ---

    pub(crate) fn update_contact_policy(&mut self, policy: ContactPolicyState) -> (bool, KernelSideEffects) {
        let revoked_changed = policy.revoked_roots.iter().any(|r| !self.scope_policy.revoked_roots.contains(r));
        let affected_roots: BTreeSet<RootId> = self
            .scope_policy
            .close_contact_roots
            .iter()
            .chain(&self.scope_policy.soft_bridge_roots)
            .chain(&self.scope_policy.blocked_roots)
            .chain(&policy.close_contact_roots)
            .chain(&policy.soft_bridge_roots)
            .chain(&policy.blocked_roots)
            .copied()
            .collect();
        let wal_deltas: Vec<FabricWalEntry> = affected_roots
            .into_iter()
            .filter_map(|root_id| {
                let old_tuple = (
                    self.scope_policy.close_contact_roots.contains(&root_id),
                    self.scope_policy.soft_bridge_roots.contains(&root_id),
                    self.scope_policy.blocked_roots.contains(&root_id),
                );
                let new_tuple = (
                    policy.close_contact_roots.contains(&root_id),
                    policy.soft_bridge_roots.contains(&root_id),
                    policy.blocked_roots.contains(&root_id),
                );
                (old_tuple != new_tuple).then_some(FabricWalEntry::ContactPolicy {
                    root_id,
                    is_close: new_tuple.0,
                    is_soft_bridge: new_tuple.1,
                    is_blocked: new_tuple.2,
                })
            })
            .collect();
        let mut fx = KernelSideEffects::empty();
        if wal_deltas.is_empty() && !revoked_changed {
            return (false, fx);
        }
        self.scope_policy.close_contact_roots = policy.close_contact_roots;
        self.scope_policy.soft_bridge_roots = policy.soft_bridge_roots;
        self.scope_policy.blocked_roots = policy.blocked_roots;
        for r in policy.revoked_roots {
            if bounded_hash_set_insert(&mut self.scope_policy.revoked_roots, r, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES)) {
                fx.wal_entries.push(FabricWalEntry::RevokeRoot { root_id: r });
            }
        }
        clamp_contact_policy_state(&mut self.scope_policy);
        let _ = self.prune_cached_friend_ticket_uris();
        fx.mark_all_rateless_dirty();
        fx.wal_entries.extend(wal_deltas);
        fx.fabric_events.push(FabricEvent::PresenceChanged);
        fx.fabric_events.push(FabricEvent::ContactsChanged);
        (revoked_changed, fx)
    }

    pub(crate) fn add_blocked_root(&mut self, root_id: RootId) -> KernelSideEffects {
        let _ = bounded_btree_set_insert(&mut self.scope_policy.blocked_roots, root_id, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
        self.scope_policy.soft_bridge_roots.remove(&root_id);
        let _ = self.prune_cached_friend_ticket_uris();
        let mut fx = KernelSideEffects::empty();
        fx.mark_root_dirty(root_id);
        fx.wal_entries.push(FabricWalEntry::ContactPolicy {
            root_id,
            is_close: self.scope_policy.close_contact_roots.contains(&root_id),
            is_soft_bridge: false,
            is_blocked: true,
        });
        fx.fabric_events.push(FabricEvent::PresenceChanged);
        fx.fabric_events.push(FabricEvent::ContactsChanged);
        fx
    }

    pub(crate) fn remove_soft_bridge_root(&mut self, root_id: RootId) {
        self.scope_policy.soft_bridge_roots.remove(&root_id);
    }

    pub(crate) fn insert_soft_bridge_root(&mut self, root_id: RootId) {
        let _ = bounded_btree_set_insert(&mut self.scope_policy.soft_bridge_roots, root_id, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
    }

    pub(crate) fn add_revoked_root(&mut self, root_id: RootId) -> KernelSideEffects {
        let mut fx = KernelSideEffects::empty();
        if bounded_hash_set_insert(&mut self.scope_policy.revoked_roots, root_id, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES)) {
            let _ = self.prune_cached_friend_ticket_uris();
            fx.mark_all_rateless_dirty();
            fx.wal_entries.push(FabricWalEntry::RevokeRoot { root_id });
        }
        fx
    }

    pub(crate) fn remove_blocked_root(&mut self, root_id: RootId) -> KernelSideEffects {
        let mut fx = KernelSideEffects::empty();
        if self.scope_policy.blocked_roots.remove(&root_id) {
            fx.mark_root_dirty(root_id);
            fx.wal_entries.push(FabricWalEntry::ContactPolicy {
                root_id,
                is_close: self.scope_policy.close_contact_roots.contains(&root_id),
                is_soft_bridge: self.scope_policy.soft_bridge_roots.contains(&root_id),
                is_blocked: false,
            });
            fx.fabric_events.push(FabricEvent::PresenceChanged);
            fx.fabric_events.push(FabricEvent::ContactsChanged);
        }
        fx
    }

    /// Quietly purges and zeroizes all local records/capsules matching `purge.entities` or
    /// `purge.bao_roots`, persisting anti-resurrection tombstones via `FabricWalEntry::IndictmentSilentPurge`
    /// while emitting **zero** UI notifications (`plan.emit_ui_notification == false`).
    pub(crate) fn silent_indictment_purge(&mut self, purge: &IndictmentSilentPurge) -> (RecordCount, KernelSideEffects) {
        let ent_cnt = u32::try_from(purge.entities.len()).unwrap_or(u32::MAX);
        let bao_cnt = u32::try_from(purge.bao_roots.len()).unwrap_or(u32::MAX);
        let plan = authorize_silent_indictment_fabric_purge_kernel(ent_cnt, bao_cnt, false);
        debug_assert!(!plan.emit_ui_notification);
        if !plan.zeroize_cas_and_custody {
            return (RecordCount::ZERO, KernelSideEffects::empty());
        }
        self.tribunal.record_indicted_bao_roots(&purge.bao_roots);
        let matching_keys: Vec<(ScopeId, EntityId)> = self
            .capsules
            .iter()
            .filter(|(k, cap)| {
                purge.entities.contains(&k.1) || self.tribunal.is_bao_root_indicted(&cap.bao_payload_root)
            })
            .map(|(&k, _)| k)
            .collect();
        let evicted_count = RecordCount::new(matching_keys.len());
        for &k in &matching_keys {
            let _ = self.remove_capsule_slot_1to1(k, CapsuleZeroizeMode::ZeroizeSecrets);
        }
        let mut fx = self.purge_local_records(&matching_keys, &purge.entities);
        fx.wal_entries.clear();
        fx.fabric_events.clear();
        fx.wal_entries.push(FabricWalEntry::IndictmentSilentPurge {
            entities: purge.entities.clone(),
            bao_roots: purge.bao_roots.clone(),
        });
        (evicted_count, fx)
    }

    /// Applies a Tier-3 global indictment tombstone & voucher-chain EigenTrust slash, resolving
    /// device limbs from `peer_device_manifests` unified with authenticated session/endpoint `DeviceId`s.
    pub(crate) fn apply_tier3_indictment_slash_with_devices(
        &mut self,
        accused: RootId,
        vouchers: &VoucherChain,
        extra_known_devices: &BTreeMap<RootId, Vec<DeviceId>>,
    ) -> (RecordCount, Vec<DeviceId>, KernelSideEffects) {
        let plan = authorize_silent_indictment_fabric_purge_kernel(0, 0, true);
        debug_assert!(!plan.emit_ui_notification);
        let (slashed, severed_devices) = execute_tier3_voucher_chain_slash(
            accused,
            self.local_root_id,
            plan.revoke_root_globally,
            vouchers,
            &self.peer_device_manifests,
            extra_known_devices,
            &self.network_trust,
        );
        let mut fx = KernelSideEffects::empty();
        if plan.revoke_root_globally && accused != self.local_root_id {
            fx.merge(self.add_revoked_root(accused));
            for &did in &severed_devices {
                fx.merge(self.add_revoked_root(RootId::from_raw_bytes(*did.as_bytes())));
            }
        }
        fx.wal_entries.push(FabricWalEntry::NetworkTrustSnapshot(self.network_trust.export_snapshot()));
        fx.mark_all_rateless_dirty();
        (slashed, severed_devices, fx)
    }

    pub(crate) fn purge_local_records(
        &mut self, keys: &[(ScopeId, EntityId)], exclude_entities: &[EntityId],
    ) -> KernelSideEffects {
        for &e in exclude_entities {
            let _ = bounded_hash_set_insert(&mut self.purged_entities, e, TableSlotCap::new(MAX_KERNEL_PURGED_ENTRIES));
        }
        for &k in keys {
            let _ = bounded_hash_set_insert(&mut self.purged_keys, k, TableSlotCap::new(MAX_KERNEL_PURGED_ENTRIES));
            let _ = self.remove_capsule_slot_1to1(k, CapsuleZeroizeMode::RetainMetadataOnly);
        }
        for &e in exclude_entities {
            let matching: Vec<(ScopeId, EntityId)> = self.capsules.keys().filter(|&&(_, eid)| eid == e).copied().collect();
            for k in matching {
                let _ = self.remove_capsule_slot_1to1(k, CapsuleZeroizeMode::RetainMetadataOnly);
            }
        }
        self.bump_records_revision();
        let mut fx = KernelSideEffects::empty();
        fx.mark_all_rateless_dirty();
        fx.wal_entries.push(FabricWalEntry::PurgeKeys { keys: keys.to_vec(), entities: exclude_entities.to_vec() });
        fx
    }

    /// Replays one [`FabricWalEntry`] into this kernel (shared by Mesh and ClientServer boot!).
    pub(crate) fn replay_wal_entry(&mut self, entry: FabricWalEntry) -> Option<SpacetimeCapsule> {
        match entry {
            FabricWalEntry::UpsertCapsule { scope_id, entity_id, mut capsule, plaintext } => {
                if self.is_capsule_indicted(&capsule) {
                    capsule.encrypted_payload.zeroize();
                    if let Some(pt) = plaintext {
                        pt.into_vec().zeroize();
                    }
                    return None;
                }
                let hlc = HlcInstant::new(HlcPhysicalMs::new(capsule.header.hlc_ms), HlcLogical::new(capsule.header.hlc_logical));
                if hlc.physical > self.hlc.physical {
                    self.hlc = hlc;
                } else if hlc.physical == self.hlc.physical && hlc.logical > self.hlc.logical {
                    self.hlc.logical = hlc.logical;
                }
                let k = (scope_id, entity_id);
                if let Some(old) = self.capsules.get(&k) {
                    let old_d = CapsuleDigest::from_raw_bytes(old.state_digest());
                    if self.digest_index.get(&old_d) == Some(&k) {
                        self.digest_index.remove(&old_d);
                    }
                }
                if capsule.policy == ScopePolicy::SystemControl && !capsule.header.is_tombstone() {
                    if let Some(ctrl) =
                        decode_system_control_payload(&SealedCiphertext::from_slice(&capsule.encrypted_payload))
                    {
                        let _ = self.ingest_system_control_payload(
                            scope_id,
                            RootId::from_raw_bytes(capsule.author_root_id),
                            ctrl,
                        );
                    }
                } else if capsule.policy != ScopePolicy::ExplicitRatchetMembers && capsule.policy != ScopePolicy::SystemControl {
                    self.ensure_deterministic_scope_for_policy(&capsule);
                }
                let local_pid = self.local_peer_id;
                if capsule.sender_device_id == *local_pid.as_bytes() && capsule.policy != ScopePolicy::SystemControl {
                    let env = mycelium_caps::SenderRatchetEnvelope56::from_bytes(&capsule.auth_envelope_56);
                    if self
                        .scope_ratchets
                        .current_epoch(scope_id.as_bytes())
                        .is_some_and(|(_, tag)| tag == EpochTag8::from_bytes(env.epoch_tag))
                    {
                        let cur_seq = self
                            .scope_ratchets
                            .outbound_chain_state(scope_id.as_bytes(), local_pid.as_bytes())
                            .map_or(0, |(_, s)| s);
                        if env.ratchet_seq >= cur_seq
                            && env.ratchet_seq.saturating_sub(cur_seq) < MAX_WAL_RATCHET_FAST_FORWARD_STEPS
                        {
                            // Advance forward-secret symmetric ratchet chain step-by-step to the WAL watermark.
                            for _ in cur_seq..=env.ratchet_seq {
                                if self
                                    .scope_ratchets
                                    .seal_in_scope(
                                        scope_id.as_bytes(),
                                        &capsule.header.entity_id,
                                        &capsule.author_root_id,
                                        local_pid.as_bytes(),
                                        capsule.header.hlc_ms,
                                        capsule.header.hlc_logical,
                                        &[],
                                    )
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                let old_bytes = self
                    .capsules
                    .get(&k)
                    .map_or(0, |c| slot_serialized_bytes(c, self.raw_plaintexts.get(&k)));
                let new_bytes = slot_serialized_bytes(
                    &capsule,
                    if capsule.header.is_tombstone() { None } else { plaintext.as_ref() },
                );
                self.prune_capsules_to_budget(Some(k), CapsuleBudgetDelta::new(new_bytes.saturating_sub(old_bytes)));
                self.digest_index.insert(CapsuleDigest::from_raw_bytes(capsule.state_digest()), k);
                if capsule.header.is_tombstone() {
                    if let Some(old_pt) = self.raw_plaintexts.remove(&k) {
                        old_pt.into_vec().zeroize();
                    }
                } else if let Some(pt) = plaintext {
                    self.raw_plaintexts.insert(k, pt);
                }
                self.capsules.insert(k, capsule);
                self.serialized_capsule_bytes = self
                    .serialized_capsule_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
                self.prune_capsules_to_budget(Some(k), CapsuleBudgetDelta::ZERO);
                self.bump_records_revision();
                None
            }
            FabricWalEntry::PurgeKeys { keys, entities } => {
                let _ = self.purge_local_records(&keys, &entities);
                None
            }
            FabricWalEntry::AppState { namespace, blob } => {
                bounded_btree_map_insert(&mut self.app_states, namespace, blob, TableSlotCap::new(MAX_KERNEL_APP_STATES), None);
                None
            }
            FabricWalEntry::ContactPolicy { root_id, is_close, is_soft_bridge, is_blocked } => {
                if is_close {
                    let _ = bounded_btree_set_insert(
                        &mut self.scope_policy.close_contact_roots,
                        root_id,
                        TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                    );
                } else {
                    self.scope_policy.close_contact_roots.remove(&root_id);
                }
                if is_soft_bridge {
                    let _ = bounded_btree_set_insert(
                        &mut self.scope_policy.soft_bridge_roots,
                        root_id,
                        TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                    );
                } else {
                    self.scope_policy.soft_bridge_roots.remove(&root_id);
                }
                if is_blocked {
                    let _ = bounded_btree_set_insert(
                        &mut self.scope_policy.blocked_roots,
                        root_id,
                        TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                    );
                } else {
                    let _ = self.remove_blocked_root(root_id);
                }
                None
            }
            FabricWalEntry::UpsertCustodian { capsule } => Some(capsule),
            FabricWalEntry::NetworkTrustSnapshot(snap) => {
                let _ = self.network_trust.replace_from_snapshot(snap);
                None
            }
            FabricWalEntry::LocalBoardOptIn(opted_in) => {
                let _ = self.set_local_board_opted_in(opted_in);
                None
            }
            FabricWalEntry::BlockPseudonym(principal) => {
                let _ = self.block_pseudonym_principal(principal);
                None
            }
            FabricWalEntry::AdmitFloodSlash(slash) => {
                let _ = self.admit_flood_slash(slash);
                None
            }
            FabricWalEntry::RevokeRoot { root_id } => {
                let _ = self.add_revoked_root(root_id);
                None
            }
            FabricWalEntry::IndictmentSilentPurge { entities, bao_roots } => {
                let _ = self.silent_indictment_purge(&IndictmentSilentPurge::new(entities, bao_roots));
                None
            }
            FabricWalEntry::CustodyAck { .. } | FabricWalEntry::OutboundCustodyDrop(_) | FabricWalEntry::Unknown { .. } => None,
        }
    }

    /// Unified WAL replay + indicted Bao root purge across `FabricCoreKernel`, `OscCustodyStore`,
    /// `BaoTransferEngine`, and `MycblobStreamer` (shared by Mesh and ClientServer boot!).
    /// Returns any replayed `UpsertCustodian` capsules so callers can register them in custody/IBLT.
    pub(crate) fn replay_wal_and_purge_indicted(
        &mut self, entries: Vec<FabricWalEntry>, custody: &mut OscCustodyStore, transfer: &mut BaoTransferEngine,
        blobs: &MycblobStreamer,
    ) -> Vec<SpacetimeCapsule> {
        self.ensure_self_root_scope();
        let mut replayed_custodians = Vec::new();
        for entry in entries {
            match entry {
                FabricWalEntry::CustodyAck { entity_id, acked_at_ms } => {
                    if !custody.purged_custody_entities.contains(&entity_id) {
                        let _ = custody.insert_acked_entity_bounded(entity_id);
                    }
                    for tr in custody.outbound_custody_trackers.values_mut() {
                        if tr.entity_id == entity_id && tr.delivered_hlc_ms.is_none() {
                            tr.delivered_hlc_ms = Some(HlcPhysicalMs::new(acked_at_ms));
                        }
                    }
                }
                FabricWalEntry::UpsertCustodian { capsule } => {
                    replayed_custodians.push(capsule);
                }
                FabricWalEntry::OutboundCustodyDrop(mut drop_wal) => {
                    if let Some((target_rid, _)) = &drop_wal.new_pair_osc_secret
                        && self.is_revoked_root(*target_rid)
                    {
                        drop_wal.new_pair_osc_secret = None;
                    }
                    custody.replay_outbound_custody_drop(drop_wal);
                }
                FabricWalEntry::IndictmentSilentPurge { entities, bao_roots } => {
                    let purge = IndictmentSilentPurge::new(entities, bao_roots);
                    let raw_roots: Vec<[u8; 32]> =
                        purge.bao_roots.iter().filter(|r| !r.is_zero()).map(|r| r.into_bytes()).collect();
                    let _ = self.silent_indictment_purge(&purge);
                    let _ = custody.silent_indictment_purge(&purge);
                    let _ = transfer.abort_and_zeroize_bao_roots(&raw_roots);
                    let _ = blobs.silent_purge_bao_roots(&raw_roots);
                }
                FabricWalEntry::Unknown { .. } => {}
                other => {
                    if let Some(cap) = self.replay_wal_entry(other) {
                        replayed_custodians.push(cap);
                    }
                }
            }
        }
        for rev_rid in &self.scope_policy.revoked_roots {
            let _ = custody.purge_peer_osc_session(rev_rid);
        }
        let persisted_indicted_roots: Vec<[u8; 32]> = self
            .tribunal
            .indicted_bao_roots()
            .union(&custody.purged_bao_roots)
            .copied()
            .collect();
        if !persisted_indicted_roots.is_empty() {
            let _ = blobs.silent_purge_bao_roots(&persisted_indicted_roots);
            let _ = transfer.abort_and_zeroize_bao_roots(&persisted_indicted_roots);
        }
        replayed_custodians
    }

    #[must_use]
    pub(crate) fn peer_explicit_infra_cap(
        &self, pid: DeviceId, rid: RootId, required_cap: CapabilityRights,
    ) -> Option<InfraCapabilityHeld> {
        let manifest = if rid == self.local_root_id {
            Some(&self.local_device_manifest)
        } else {
            self.peer_device_manifest(rid)
        }?;
        let did = pid.as_bytes();
        if manifest.device_entry(did).is_none() && !manifest.is_device_revoked(did) {
            return None;
        }
        Some(if manifest.is_device_authorized_for_infra(did, required_cap.bits()) {
            InfraCapabilityHeld::Held
        } else {
            InfraCapabilityHeld::Missing
        })
    }

    #[must_use]
    pub(crate) fn build_peer_trust_plane<I>(&self, verified_session_devices: I) -> HashMap<[u8; 32], PeerTrustEntry>
    where
        I: IntoIterator<Item = DeviceId>,
    {
        let local_pid = self.local_peer_id;
        let mut explicit_relay_cap: HashMap<[u8; 32], bool> = HashMap::new();
        for m in std::iter::once(&self.local_device_manifest).chain(self.peer_device_manifests.values()) {
            for entry in &m.devices {
                if entry.device_id == *local_pid.as_bytes() {
                    continue;
                }
                explicit_relay_cap.insert(
                    entry.device_id,
                    m.is_device_authorized_for_infra(&entry.device_id, CAP_RELAY_TRANSIT),
                );
            }
            for &rev in &m.revoked_device_ids {
                explicit_relay_cap.insert(rev, false);
            }
        }
        let mut all_pids: BTreeSet<[u8; 32]> =
            self.network_trust.peer_principals().into_iter().map(PrincipalId::into_bytes).collect();
        all_pids.extend(explicit_relay_cap.keys().copied());
        all_pids.extend(verified_session_devices.into_iter().map(|d| *d.as_bytes()));
        all_pids.remove(local_pid.as_bytes());

        all_pids
            .into_iter()
            .map(|pid_bytes| {
                let principal = PrincipalId::from_raw_bytes(pid_bytes);
                let is_bad = self.network_trust.is_bad(principal);
                let holds_relay_cap = explicit_relay_cap.get(&pid_bytes).copied().unwrap_or(false);
                let transit_weight_q32 = self.network_trust.transit_weight(principal).get();
                (pid_bytes, PeerTrustEntry { transit_weight_q32, holds_relay_cap, is_bad })
            })
            .collect()
    }

    #[must_use]
    pub(crate) fn reseed_network_trust<F>(
        &self, verified_sessions: &[(DeviceId, bool)], is_standing_1hop: F,
    ) -> HashMap<[u8; 32], PeerTrustEntry>
    where
        F: Fn(RootId) -> bool,
    {
        let local_p = PrincipalId::from_device_id(self.local_peer_id);
        let now_unix_s = self.spacetime_now_s().get();
        let mut manifested_devices: HashSet<DeviceId> = HashSet::new();
        let mut vouched: Vec<PrincipalId> = Vec::new();
        let revoked_session_pids: HashSet<DeviceId> =
            verified_sessions.iter().filter_map(|&(pid, rev)| rev.then_some(pid)).collect();

        let mut upsert_manifest = |m: &SignedDeviceManifest,
                                   is_local: bool,
                                   allow_vouch: bool,
                                   filter_revoked_sess: bool,
                                   vouched: &mut Vec<PrincipalId>| {
            for entry in &m.devices {
                if m.is_device_revoked(&entry.device_id) {
                    continue;
                }
                let did = DeviceId::from_raw_bytes(entry.device_id);
                let principal = PrincipalId::from_device_id(did);
                manifested_devices.insert(did);
                let verified_tier = if is_local {
                    entry.posture_tier
                } else {
                    m.verified_external_posture_for_device(&entry.device_id, now_unix_s)
                };
                let _ = self.network_trust.upsert_principal(principal, AttestationPosture::from_tier(verified_tier));
                let holds_infra = m.is_device_authorized_for_infra(&entry.device_id, CAP_RELAY_TRANSIT)
                    || m.is_device_authorized_for_infra(&entry.device_id, CAP_BLIND_CUSTODY);
                if allow_vouch
                    && (!filter_revoked_sess || !revoked_session_pids.contains(&did))
                    && holds_infra
                    && principal != local_p
                    && !self.network_trust.is_bad(principal)
                {
                    vouched.push(principal);
                }
            }
        };
        upsert_manifest(&self.local_device_manifest, true, true, false, &mut vouched);
        for (&root_id, manifest) in &self.peer_device_manifests {
            let standing_1hop = root_id != self.local_root_id && is_standing_1hop(root_id);
            let root_principal = PrincipalId::from_root_id(root_id);
            if standing_1hop && root_principal != local_p && !self.network_trust.is_bad(root_principal) {
                let verified_root_posture = AttestationPosture::from_tier(manifest.max_verified_external_posture(now_unix_s));
                let _ = self.network_trust.upsert_principal(root_principal, verified_root_posture);
                vouched.push(root_principal);
            }
            upsert_manifest(manifest, root_id == self.local_root_id, standing_1hop, true, &mut vouched);
        }

        for &(pid, _) in verified_sessions {
            if pid == self.local_peer_id || manifested_devices.contains(&pid) {
                continue;
            }
            let _ = self
                .network_trust
                .upsert_principal(PrincipalId::from_device_id(pid), AttestationPosture::unattested_software());
        }

        let _ = self.network_trust.reseed_from_social_graph(&vouched);
        self.build_peer_trust_plane(verified_sessions.iter().map(|&(pid, _)| pid))
    }

    #[must_use]
    pub(crate) fn blocked_and_revoked_transport_peer_ids(&self) -> Vec<[u8; 32]> {
        let mut ids: BTreeSet<[u8; 32]> = self
            .scope_policy
            .blocked_roots
            .iter()
            .chain(self.scope_policy.revoked_roots.iter())
            .copied()
            .map(RootId::into_bytes)
            .collect();
        for (&rid, m) in &self.peer_device_manifests {
            if self.scope_policy.blocked_roots.contains(&rid) || self.scope_policy.revoked_roots.contains(&rid) {
                ids.extend(m.devices.iter().map(|d| d.device_id));
            }
        }
        ids.into_iter().collect()
    }

    #[must_use]
    pub(crate) fn unblocked_transport_peer_ids(&self, unblocked_roots: &[RootId]) -> Vec<[u8; 32]> {
        let mut unblocked_pids: Vec<[u8; 32]> = Vec::new();
        for &ur in unblocked_roots {
            if !self.is_revoked_root(ur) {
                unblocked_pids.push(ur.into_bytes());
                if let Some(m) = self.peer_device_manifest(ur) {
                    for d in &m.devices {
                        let d_as_root = RootId::from_raw_bytes(d.device_id);
                        if !self.is_blocked_root(d_as_root) && !self.is_revoked_root(d_as_root) {
                            unblocked_pids.push(d.device_id);
                        }
                    }
                }
            }
        }
        unblocked_pids
    }

    pub(crate) fn unblock_root_and_devices(&mut self, root_id: RootId) -> (Vec<[u8; 32]>, KernelSideEffects) {
        let mut fx = self.remove_blocked_root(root_id);
        let mut pids = Vec::new();
        if !self.is_revoked_root(root_id) {
            pids.push(root_id.into_bytes());
            let manifest_dids: Vec<[u8; 32]> = self
                .peer_device_manifest(root_id)
                .map(|m| m.devices.iter().map(|d| d.device_id).collect())
                .unwrap_or_default();
            for did in manifest_dids {
                let d_as_root = RootId::from_raw_bytes(did);
                fx.merge(self.remove_blocked_root(d_as_root));
                if !self.is_revoked_root(d_as_root) {
                    pids.push(did);
                }
            }
        }
        (pids, fx)
    }

    #[must_use]
    pub(crate) fn resolve_sender_root_id(
        &self, sender_peer_id: DeviceId, declared_root: RootId, verified_session_root: Option<RootId>,
    ) -> Option<(RootId, CapabilityRights)> {
        if sender_peer_id == self.local_peer_id {
            if !self.local_device_manifest.is_device_authorized_for_author_content(sender_peer_id.as_bytes()) {
                return None;
            }
            return Some((self.local_root_id, self.local_device_capability_rights()));
        }
        let sender_as_root = RootId::from_raw_bytes(*sender_peer_id.as_bytes());
        if let Some(manifest) = self.peer_device_manifest(declared_root) {
            if verify_device_root_binding_gate(
                true,
                true,
                manifest.is_device_active(sender_peer_id.as_bytes()),
                manifest.is_device_revoked(sender_peer_id.as_bytes()),
                !self.is_revoked_root(declared_root) && !self.is_revoked_root(sender_as_root),
            ) {
                if !manifest.is_device_authorized_for_author_content(sender_peer_id.as_bytes()) {
                    return None;
                }
                return Some((declared_root, CapabilityRights::from_bits(manifest.effective_rights_for_device(sender_peer_id.as_bytes()))));
            }
            if manifest.is_device_revoked(sender_peer_id.as_bytes()) {
                return None;
            }
        }
        if declared_root == self.local_root_id {
            let local_m = &self.local_device_manifest;
            if verify_device_root_binding_gate(
                true,
                true,
                local_m.is_device_active(sender_peer_id.as_bytes()),
                local_m.is_device_revoked(sender_peer_id.as_bytes()),
                !self.is_revoked_root(sender_as_root),
            ) && local_m.is_device_authorized_for_author_content(sender_peer_id.as_bytes())
            {
                return Some((self.local_root_id, CapabilityRights::from_bits(local_m.effective_rights_for_device(sender_peer_id.as_bytes()))));
            }
            return None;
        }
        let sess_rid = verified_session_root.filter(|&r| !self.is_revoked_root(r))?;
        let manifest = self.peer_device_manifest(sess_rid)?;
        if manifest.is_device_revoked(sender_peer_id.as_bytes())
            || !manifest.is_device_authorized_for_author_content(sender_peer_id.as_bytes())
        {
            return None;
        }
        Some((sess_rid, CapabilityRights::from_bits(manifest.effective_rights_for_device(sender_peer_id.as_bytes()))))
    }

    pub(crate) fn ensure_system_control_manifest_capsule(
        &mut self, m: &SignedDeviceManifest,
    ) -> Option<(SpacetimeCapsule, Option<SystemControlManifestMutation>)> {
        let rid = RootId::from_raw_bytes(m.root_id);
        let sid = ScopeId::system_control(rid);
        let eid = sysctrl_manifest_entity_id(rid);
        let current_is_up_to_date = self.capsules.get(&(sid, eid)).is_some_and(|existing| {
            matches!(
                decode_system_control_payload(&SealedCiphertext::from_slice(&existing.encrypted_payload)),
                Some(SystemControlPayload::DeviceManifest(ref em)) if em.epoch >= m.epoch
            )
        });
        if current_is_up_to_date {
            return self.capsules.get(&(sid, eid)).cloned().map(|c| (c, None));
        }
        self.store_system_control_payload(rid, eid, &SystemControlPayload::DeviceManifest(m.clone()))
            .ok()
            .map(|(cap, od, fx)| (cap, Some((od, fx))))
    }

    pub(crate) fn admit_recovered_inner_capsule(
        &mut self, inner: SpacetimeCapsule, payload: OpaqueRecordPayload,
    ) -> Option<(SpacetimeCapsule, Option<CapsuleDigest>, KernelSideEffects)> {
        let key = (ScopeId::from_raw_bytes(inner.header.scope_id), EntityId::from_raw_bytes(inner.header.entity_id));
        let (mutated, old_digest, fx) =
            self.authorize_and_store_trusted_capsule(inner.clone(), Some(payload), PurgeCheckPolicy::EnforcePurgeFilter);
        mutated.then(|| (self.capsules.get(&key).cloned().unwrap_or(inner), old_digest, fx))
    }

    pub(crate) fn cache_verified_dht_author_record(
        &mut self, rec: SignedDhtAuthorRecord, now_ms: HlcPhysicalMs,
    ) -> Option<(RootId, SignedDhtAuthorRecord)> {
        if !rec.verify() || !is_dht_author_lease_live(rec.hlc_physical_ms, now_ms.get()) {
            return None;
        }
        let rid = RootId::from_raw_bytes(rec.root_id);
        if let Ok(ek) = MlKemEncapsKey::try_from_slice(&rec.kem_ek) {
            self.insert_known_root_kem_ek_if_vacant(rid, ek);
        }
        if let Ok(vk) = MlDsaVerifyingKey::try_from_slice(&rec.sig_vk)
            && !self.known_root_vks.contains_key(&rid)
        {
            self.insert_known_root_vk(rid, vk);
        }
        Some((rid, rec))
    }

    // --- Manifest Caching, Constellation Provisioning & Revocation ---

    pub(crate) fn cache_and_merge_verified_manifest(
        &mut self, verified: &VerifiedDeviceManifest,
    ) -> (ManifestEpoch, Option<SignedDeviceManifest>, KernelSideEffects) {
        let m = verified.as_inner();
        let rid = verified.root_id();
        if let Ok(vk) = MlDsaVerifyingKey::try_from_slice(&m.root_sig_vk) {
            self.insert_known_root_vk(rid, vk);
        }
        if let Some(ek) = m
            .devices
            .iter()
            .filter(|d| m.is_device_authorized_for_read_decrypt(&d.device_id, HardwarePostureTier::UnattestedSoftware))
            .find_map(|d| MlKemEncapsKey::try_from_slice(&d.static_kem_ek).ok())
        {
            self.insert_known_root_kem_ek(rid, ek);
        }

        if rid == self.local_root_id {
            return self.merge_same_root_sibling_manifest(verified);
        }

        let cur_ep = self.peer_device_manifests.get(&rid).map_or(0, |e| e.epoch);
        let mut fx = KernelSideEffects::empty();
        if decide_constellation_manifest_epoch(cur_ep, m.epoch, true, true, m.devices.len()) == 1 {
            for rev_id in &m.revoked_device_ids {
                let _ = bounded_hash_set_insert(
                    &mut self.scope_policy.revoked_roots,
                    RootId::from_raw_bytes(*rev_id),
                    TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
                );
            }
            let lrid = self.local_root_id;
            bounded_btree_map_insert(
                &mut self.peer_device_manifests,
                rid,
                m.clone(),
                TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS),
                Some(&lrid),
            );
            fx.mark_root_dirty(rid);
            return (verified.epoch(), None, fx);
        }
        (ManifestEpoch::new(cur_ep), None, fx)
    }

    fn merge_same_root_sibling_manifest(
        &mut self, verified: &VerifiedDeviceManifest,
    ) -> (ManifestEpoch, Option<SignedDeviceManifest>, KernelSideEffects) {
        let rid = self.local_root_id;
        let now_ms = self.spacetime_now_ms();
        let outcome = merge_sibling_constellation_manifest(
            rid,
            self.local_peer_id,
            &self.local_suite03_vk,
            &self.local_suite03_sk,
            &self.local_device_manifest,
            verified,
            now_ms,
        );
        for rev_id in &outcome.merged_revoked {
            let _ = bounded_hash_set_insert(
                &mut self.scope_policy.revoked_roots,
                RootId::from_raw_bytes(*rev_id),
                TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
            );
        }
        let _ = self.prune_cached_friend_ticket_uris();

        let mut fx = KernelSideEffects::empty();
        if let Some(updated) = outcome.updated_local_manifest {
            self.local_device_manifest = updated.clone();
            bounded_btree_map_insert(
                &mut self.peer_device_manifests,
                rid,
                updated,
                TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS),
                Some(&rid),
            );
            let _ = self.save_local_identity();
        } else {
            bounded_btree_map_insert(
                &mut self.peer_device_manifests,
                rid,
                self.local_device_manifest.clone(),
                TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS),
                Some(&rid),
            );
        }
        if outcome.mark_anchor_dirty {
            self.mark_anchor_dirty_effect(&mut fx);
        }
        if outcome.mark_root_dirty {
            fx.mark_root_dirty(rid);
        }
        if outcome.mark_all_rateless_dirty {
            fx.mark_all_rateless_dirty();
        }
        (
            ManifestEpoch::new(self.local_device_manifest.epoch),
            outcome.newly_signed_manifest,
            fx,
        )
    }

    pub(crate) fn provision_device(
        &mut self, req: ProvisionDeviceRequest,
    ) -> Result<(SignedDeviceManifest, SpacetimeCapsule, Option<CapsuleDigest>, KernelSideEffects), UiError> {
        let now_ms = self.spacetime_now_ms();
        let signed = sign_provisioned_device_manifest(
            self.local_root_id,
            self.local_device_capability_rights(),
            self.local_posture_tier,
            &self.local_suite03_vk,
            &self.local_suite03_sk,
            &self.local_preimage_master_seed,
            &self.local_device_manifest,
            req,
            now_ms,
        )?;
        self.local_device_manifest = signed.clone();
        let lrid = self.local_root_id;
        bounded_btree_map_insert(&mut self.peer_device_manifests, lrid, signed.clone(), TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS), Some(&lrid));
        let (manifest_cap, old_digest, mut fx) = self.store_system_control_payload(
            lrid,
            sysctrl_manifest_entity_id(lrid),
            &SystemControlPayload::DeviceManifest(signed.clone()),
        )?;
        self.mark_anchor_dirty_effect(&mut fx);
        fx.mark_all_rateless_dirty();
        fx.fabric_events.push(FabricEvent::ConstellationChanged);
        Ok((signed, manifest_cap, old_digest, fx))
    }

    pub(crate) fn revoke_device(
        &mut self, target_device_id: DeviceId, active_explicit_scopes: Vec<(ScopeId, Vec<RootId>)>,
    ) -> Result<(SignedDeviceManifest, SpacetimeCapsule, Vec<SpacetimeCapsule>, KernelSideEffects), UiError> {
        let now_ms = self.spacetime_now_ms();
        let signed = sign_revoked_device_manifest(
            self.local_root_id,
            self.local_peer_id,
            self.local_device_capability_rights(),
            self.local_posture_tier,
            &self.local_suite03_vk,
            &self.local_suite03_sk,
            &self.local_device_manifest,
            target_device_id,
            now_ms,
        )?;
        self.local_device_manifest = signed.clone();
        let lrid = self.local_root_id;
        bounded_btree_map_insert(&mut self.peer_device_manifests, lrid, signed.clone(), TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS), Some(&lrid));
        let target_as_root = RootId::from_raw_bytes(*target_device_id.as_bytes());
        let _ = bounded_hash_set_insert(&mut self.scope_policy.revoked_roots, target_as_root, TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES));
        self.ensure_self_root_scope();

        let scope_members = std::iter::once((ScopeId::self_root(lrid), vec![lrid]))
            .chain(active_explicit_scopes)
            .filter(|(sid, _)| self.has_scope_ratchet(*sid))
            .map(|(sid, mut members)| {
                if !members.contains(&lrid) {
                    members.push(lrid);
                }
                (sid, members)
            })
            .collect::<BTreeMap<_, _>>();

        let mut fx = KernelSideEffects::empty();
        let mut commit_caps = Vec::new();
        for (sid, members) in scope_members {
            let commit = self.rotate_explicit_pq_scope(sid, ScopeEpochReason::DeviceRevoke, &members, &[target_as_root])?;
            let eid = sysctrl_commit_entity_id(sid, EpochTag::from_raw_bytes(commit.epoch_tag));
            let (ccap, _, sub_fx) =
                self.store_system_control_payload(lrid, eid, &SystemControlPayload::ScopeEpochCommit(commit))?;
            fx.merge(sub_fx);
            commit_caps.push(ccap);
        }

        let (manifest_cap, _, sub_fx) = self.store_system_control_payload(
            lrid,
            sysctrl_manifest_entity_id(lrid),
            &SystemControlPayload::DeviceManifest(signed.clone()),
        )?;
        fx.merge(sub_fx);
        self.mark_anchor_dirty_effect(&mut fx);
        fx.mark_all_rateless_dirty();
        fx.fabric_events.push(FabricEvent::ConstellationChanged);
        Ok((signed, manifest_cap, commit_caps, fx))
    }

    // --- Identity, Recovery Anchor & Coalesced Automatic Flush ---

    pub(crate) fn save_local_identity(&self) -> Result<(), UiError> {
        save_local_identity(
            &self.vault_dir,
            &PersistedIdentityFile {
                root_id: self.local_root_id,
                suite03_vk: self.local_suite03_vk.as_bytes().to_vec(),
                suite03_sk: self.local_suite03_sk.as_bytes().to_vec(),
                preimage_master_seed: *self.local_preimage_master_seed.as_bytes(),
                handle: self.local_handle.clone(),
                backup_revision: self.local_backup_revision,
            },
        )
    }

    pub(crate) fn apply_local_profile_metadata(&mut self, meta: LocalProfileMetadata) -> Result<ProfileRevision, UiError> {
        if let Some(h) = meta.handle {
            self.local_handle = h;
        }
        self.local_display_name = if meta.display_name.as_str().is_empty() {
            DisplayName::from_handle_fallback(&self.local_handle)
        } else {
            meta.display_name
        };
        self.local_bio = meta.bio;
        self.local_avatar_bytes = meta.avatar_bytes;
        self.local_avatar_mime = meta.avatar_mime;
        self.local_banner_bytes = meta.banner_bytes;
        self.local_banner_mime = meta.banner_mime;
        self.local_profile_revision = self.local_profile_revision.saturating_add(ProfileRevision::new(1));
        self.save_local_identity()?;
        Ok(self.local_profile_revision)
    }

    pub(crate) fn ensure_or_rotate_recovery_secret(
        &mut self, rotation: RecoveryRotationPolicy,
    ) -> Result<(RecoverySecret, bool, KernelSideEffects), UiError> {
        if !rotation.is_rotate() {
            if let Some(existing) = self.local_recovery_secret.as_ref() {
                return Ok((existing.clone(), false, KernelSideEffects::empty()));
            }
        }
        let secret = RecoverySecret::generate()?;
        save_recovery_secret(&self.vault_dir, &secret)?;
        self.local_recovery_secret = Some(secret.clone());
        let mut fx = KernelSideEffects::empty();
        self.mark_anchor_dirty_effect(&mut fx);
        Ok((secret, true, fx))
    }

    /// Builds a root-bootstrap-only [`FabricIdentityAnchor`] (zero duplicated pre-6NF profile blobs!).
    #[must_use]
    pub(crate) fn build_identity_anchor(
        &mut self, friend_ticket_uris: Vec<PairTicketUri>, extra_pair_roots: &[RootId],
    ) -> FabricIdentityAnchor {
        let effective_friend_tickets = self.resolve_and_cache_friend_ticket_uris(&friend_ticket_uris);
        let mut manifest_cbor = Vec::new();
        let _ = ciborium::into_writer(&self.local_device_manifest, &mut manifest_cbor);
        let mut pair_map = self.deterministic_pair_seeds.clone();
        for &pr in extra_pair_roots {
            if pr != self.local_root_id {
                let ps = ScopeId::pair(self.local_root_id, pr);
                pair_map.entry(ps).or_insert_with(|| DeterministicEpochSeed::from_raw_bytes(*ps.as_bytes()));
            }
        }
        FabricIdentityAnchor {
            root_id: self.local_root_id,
            suite03_vk: self.local_suite03_vk.clone(),
            suite03_sk: self.local_suite03_sk.clone(),
            preimage_master_seed: self.local_preimage_master_seed.clone(),
            handle: self.local_handle.clone(),
            revision: BackupRevision::new(self.local_backup_revision.get().max(1)),
            device_manifest_cbor: OpaqueRecordPayload::from_vec(manifest_cbor),
            friend_ticket_uris: effective_friend_tickets,
            pair_secrets: pair_map.into_iter().collect(),
        }
    }

    pub(crate) fn build_local_recovery_inner_capsule(
        &mut self, friend_tickets: Vec<PairTicketUri>, extra_pair_roots: &[RootId],
    ) -> Option<(RecoverySecret, ScopeId, SpacetimeCapsule, OpaqueRecordPayload)> {
        let secret = self.local_recovery_secret.clone()?;
        let (rec_scope, epoch0_secret) = ScopeId::self_recovery(&secret);
        let lrid = self.local_root_id;
        let lpid = self.local_peer_id;
        let tag = self.scope_ratchets.grant_deterministic_writer(
            *rec_scope.as_bytes(),
            &epoch0_secret.to_caps_seed(),
            *lrid.as_bytes(),
        );
        let _ = self.ensure_scope_anchor_cached(rec_scope, EpochTag::from_caps_tag(tag));
        let anchor = self.build_identity_anchor(friend_tickets, extra_pair_roots);
        let compressed = encode_identity_anchor(&anchor).ok()?;
        let anchor_eid = EntityId::from_raw_bytes(blake3::derive_key("mycelium-self-recovery-anchor", rec_scope.as_bytes()));
        let (hlc, ct, env_56) = self.seal_in_scope_and_cache(rec_scope, anchor_eid, Some(&compressed)).ok()?;
        let inner_cap = SpacetimeCapsule::new_live(
            *rec_scope.as_bytes(),
            *anchor_eid.as_bytes(),
            [0u8; 16],
            hlc.physical.get(),
            hlc.logical.get(),
            true,
            *lrid.as_bytes(),
            *lpid.as_bytes(),
            *blake3::hash(&ct).as_bytes(),
            ct,
            env_56,
        )
        .with_policy(ScopePolicy::SelfOnly);
        Some((secret, rec_scope, inner_cap, compressed))
    }

    /// Single coalesced self-recovery anchor refresh site (replaces all 11 manual calls!).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(crate) fn flush_recovery_anchor_if_dirty<C>(
        &mut self, friend_tickets: &[PairTicketUri], custody: &mut OscCustodyStore, standing_candidates: &[(DeviceId, RootId)],
        sibling_count: DeviceCount, explicit_custody_cap: C,
    ) -> (Vec<SpacetimeCapsule>, Vec<(Option<CapsuleDigest>, CapsuleDigest)>, KernelSideEffects)
    where
        C: Fn(DeviceId, RootId, CapabilityRights) -> Option<InfraCapabilityHeld>,
    {
        if !self.anchor_dirty_gen.is_dirty() || self.local_recovery_secret.is_none() {
            return (Vec::new(), Vec::new(), KernelSideEffects::empty());
        }
        let extra_roots: Vec<RootId> = standing_candidates.iter().map(|&(_, r)| r).collect();
        let Some((secret, rec_scope, inner_cap, compressed)) =
            self.build_local_recovery_inner_capsule(friend_tickets.to_vec(), &extra_roots)
        else {
            return (Vec::new(), Vec::new(), KernelSideEffects::empty());
        };

        let anchor_eid = EntityId::from_raw_bytes(inner_cap.header.entity_id);
        let anchor_len = compressed.len_bytes();
        let (applied, _, mut fx) =
            self.authorize_and_store_trusted_capsule(inner_cap.clone(), Some(compressed), PurgeCheckPolicy::EnforcePurgeFilter);
        if applied {
            self.emit_record_sealed_trace(rec_scope, anchor_eid, RecordEditKind::Genesis, anchor_len, PeerCount::ZERO, PeerCount::ZERO);
        }

        let now_s = self.spacetime_now_s();
        let now_ms = self.spacetime_now_ms();
        let local_manifest = self.local_device_manifest.clone();
        let (out_caps, digest_updates, wal_drops) = custody.seal_self_recovery_custodian_drop(
            &secret,
            rec_scope,
            &local_manifest,
            &self.local_scope_anchors,
            &inner_cap,
            standing_candidates,
            sibling_count,
            &self.network_trust,
            now_s,
            now_ms,
            explicit_custody_cap,
        );
        fx.wal_entries.extend(wal_drops.into_iter().map(FabricWalEntry::OutboundCustodyDrop));
        self.anchor_dirty_gen.mark_flushed();
        (out_caps, digest_updates, fx)
    }

    pub(crate) fn open_self_recovery_inner_capsule_with_secret(
        &self, sec: &RecoverySecret, inner: &SpacetimeCapsule,
    ) -> Option<(OpaqueRecordPayload, FabricIdentityAnchor)> {
        let (rec_scope, ep0) = ScopeId::self_recovery(sec);
        if inner.header.scope_id != *rec_scope.as_bytes() || inner.header.is_tombstone() {
            return None;
        }
        let mut probe_ratchets = self.scope_ratchets.clone();
        let _ = probe_ratchets.grant_deterministic_writer(*rec_scope.as_bytes(), &ep0.to_caps_seed(), inner.author_root_id);
        let pt = probe_ratchets
            .open_in_scope(
                &inner.header.scope_id,
                &inner.header.entity_id,
                &inner.author_root_id,
                &inner.sender_device_id,
                inner.header.hlc_ms,
                inner.header.hlc_logical,
                &inner.encrypted_payload,
                &inner.auth_envelope_56,
            )
            .ok()?;
        let payload = OpaqueRecordPayload::from_vec(pt);
        decode_identity_anchor(&payload).map(|anchor| (payload, anchor))
    }

    pub(crate) fn open_self_recovery_inner_capsule(
        &mut self, inner: &SpacetimeCapsule,
    ) -> Option<(OpaqueRecordPayload, FabricIdentityAnchor)> {
        let sec = self.local_recovery_secret.clone()?;
        let res = self.open_self_recovery_inner_capsule_with_secret(&sec, inner)?;
        let (rec_scope, ep0) = ScopeId::self_recovery(&sec);
        let _ = self.scope_ratchets.grant_deterministic_writer(*rec_scope.as_bytes(), &ep0.to_caps_seed(), inner.author_root_id);
        Some(res)
    }

    pub(crate) fn adopt_recovered_identity(
        &mut self, anchor: FabricIdentityAnchor, device_label: Option<DeviceLabel>,
    ) -> Result<(SignedDeviceManifest, SpacetimeCapsule, KernelSideEffects), UiError> {
        let local_pid_as_root = RootId::from_raw_bytes(*self.local_peer_id.as_bytes());
        let now_ms = self.spacetime_now_ms();
        let (signed, base_revoked) = sign_adopted_recovered_manifest(
            &anchor,
            self.local_peer_id,
            &self.local_device_sig_vk,
            self.local_kem_pair.as_ref(),
            &self.local_device_manifest,
            self.is_revoked_root(local_pid_as_root),
            device_label,
            self.local_cap_rights,
            self.local_posture_tier,
            now_ms,
        )?;

        self.local_root_id = anchor.root_id;
        self.local_suite03_vk = anchor.suite03_vk;
        self.local_suite03_sk = anchor.suite03_sk;
        self.local_preimage_master_seed = anchor.preimage_master_seed;
        self.scope_ratchets
            .set_local_preimage_seed(self.local_preimage_master_seed.to_caps_seed());
        self.local_handle = anchor.handle;
        self.local_display_name = DisplayName::from_handle_fallback(&self.local_handle);
        self.local_backup_revision =
            BackupRevision::new(self.local_backup_revision.get().max(anchor.revision.get()));
        self.local_device_manifest = signed.clone();
        let lrid = self.local_root_id;
        bounded_btree_map_insert(&mut self.peer_device_manifests, lrid, signed.clone(), TableSlotCap::new(MAX_KERNEL_PEER_MANIFESTS), Some(&lrid));
        self.insert_known_root_vk(lrid, self.local_suite03_vk.clone());
        for rev_id in &base_revoked {
            let _ = bounded_hash_set_insert(
                &mut self.scope_policy.revoked_roots,
                RootId::from_raw_bytes(*rev_id),
                TableSlotCap::new(MAX_CONTACT_POLICY_SET_ENTRIES),
            );
        }
        for &(sid, ref sec) in &anchor.pair_secrets {
            let tag = self.scope_ratchets.grant_deterministic_writer(
                *sid.as_bytes(),
                &sec.to_caps_seed(),
                *lrid.as_bytes(),
            );
            let _ = self.ensure_scope_anchor_cached(sid, EpochTag::from_caps_tag(tag));
            bounded_btree_map_insert(&mut self.deterministic_pair_seeds, sid, *sec, TableSlotCap::new(MAX_KERNEL_PAIR_SEEDS), None);
        }
        let _ = self.merge_recovered_friend_tickets(&anchor.friend_ticket_uris);
        self.ensure_self_root_scope();
        self.save_local_identity()?;

        let (manifest_cap, _, mut fx) = self.store_system_control_payload(
            lrid,
            sysctrl_manifest_entity_id(lrid),
            &SystemControlPayload::DeviceManifest(signed.clone()),
        )?;
        self.mark_anchor_dirty_effect(&mut fx);
        fx.mark_all_rateless_dirty();
        fx.fabric_events.push(FabricEvent::PresenceChanged);
        fx.fabric_events.push(FabricEvent::ContactsChanged);
        fx.fabric_events.push(FabricEvent::ConstellationChanged);
        Ok((signed, manifest_cap, fx))
    }

    // --- APK 5-Lock Quorum, SystemControl Ingest, DHT, Snapshot & Vault ---

    pub(crate) fn set_release_council_vks(&mut self, vks: CouncilVerifyingKeys) {
        self.apk_updater.council_suite01_vks = vks.to_raw_array();
        self.release_council_vks = Some(vks);
    }

    pub(crate) fn register_installed_apk(
        &mut self, version_code: ApkVersionCode, signing_cert_sha256: CertSha256,
    ) -> serde_json::Value {
        self.apk_updater.installed_version_code = version_code.get();
        self.apk_updater.installed_signing_cert_sha256 = *signing_cert_sha256.as_bytes();
        self.apk_updater.clear_obsolete_for_installed(version_code.get());
        let vault_key = self.derive_vault_key();
        let mig_res = complete_or_rollback_post_update_migration(
            self.vault_dir.as_path(),
            version_code.get(),
            vault_key.as_bytes(),
        )
        .or_else(|e| match self.local_recovery_secret.as_ref() {
            Some(secret) => {
                complete_or_rollback_post_update_migration(self.vault_dir.as_path(), version_code.get(), secret.as_bytes())
            }
            None => Err(e),
        });
        if let Ok(Some(rep)) = mig_res {
            self.apk_updater.last_migration_report = Some(rep);
        }
        self.build_apk_update_status_json()
    }

    fn slash_apk_equivocator_and_revalidate(&mut self, offender_root: RootId, proof: ApkEquivocationProof) {
        let raw_offender = *offender_root.as_bytes();
        self.apk_updater.slashed_equivocators.insert(raw_offender);
        if !self.apk_updater.equivocation_proofs.contains(&proof) {
            self.apk_updater.equivocation_proofs.push(proof);
        }
        for witnesses in self.apk_updater.witnesses_by_version.values_mut() {
            witnesses.remove(&raw_offender);
        }
        let degraded_versions: Vec<u64> = self
            .apk_updater
            .in_progress_downloads
            .keys()
            .map(|&(ver, _)| ver)
            .chain(self.apk_updater.staged_verified_apk.iter().map(|s| s.version_code))
            .collect::<BTreeSet<u64>>()
            .into_iter()
            .filter(|&ver| {
                self.apk_updater.is_version_equivocated(ver)
                    || self
                        .evaluate_apk_quorum_for_version(ApkVersionCode::new(ver))
                        .is_none_or(|q| q.max_independent_branches_count < REQUIRED_QUORUM_BRANCHES)
            })
            .collect();
        if !degraded_versions.is_empty() {
            self.apk_updater
                .in_progress_downloads
                .retain(|&(ver, _), _| !degraded_versions.contains(&ver));
            if self
                .apk_updater
                .staged_verified_apk
                .as_ref()
                .is_some_and(|s| degraded_versions.contains(&s.version_code))
                && let Some(old_staged) = self.apk_updater.staged_verified_apk.take()
            {
                let _ = std::fs::remove_file(&old_staged.staged_path);
            }
        }
    }

    pub(crate) fn admit_candidate_manifest(&mut self, manifest: ApkReleaseManifest) {
        if manifest.version_code <= self.apk_updater.installed_version_code {
            self.apk_updater.last_rejected_reason = Some("Candidate version <= installed".into());
            return;
        }
        if self.apk_updater.installed_signing_cert_sha256 != [0u8; 32]
            && manifest.signing_cert_sha256 != self.apk_updater.installed_signing_cert_sha256
        {
            self.apk_updater.last_rejected_reason = Some("Signing cert SHA-256 mismatch".into());
            return;
        }
        let Some(council_vks) = self.release_council_vks.as_ref() else {
            self.apk_updater.last_rejected_reason = Some("Insufficient 2-of-3 release council signatures".into());
            return;
        };
        match VerifiedApkManifest::verify(manifest, council_vks) {
            Ok(verified) => {
                let ver = verified.version_code().get();
                let inner = verified.into_inner();
                if let Some(existing) = self.apk_updater.candidate_manifests.get(&ver)
                    && (existing.apk_sha256 != inner.apk_sha256 || existing.apk_bao_root != inner.apk_bao_root)
                {
                    self.apk_updater.equivocated_versions.insert(ver);
                    self.apk_updater.last_rejected_reason =
                        Some("Conflicting council-signed manifests for identical versionCode".into());
                    self.apk_updater.in_progress_downloads.retain(|&(v, _), _| v != ver);
                    if self.apk_updater.staged_verified_apk.as_ref().is_some_and(|s| s.version_code == ver)
                        && let Some(old_staged) = self.apk_updater.staged_verified_apk.take()
                    {
                        let _ = std::fs::remove_file(&old_staged.staged_path);
                    }
                    return;
                }
                self.apk_updater.candidate_manifests.insert(ver, inner);
            }
            Err(_) => {
                self.apk_updater.last_rejected_reason = Some("Insufficient 2-of-3 release council signatures".into());
            }
        }
    }

    pub(crate) fn record_verified_apk_witness(&mut self, verified: &VerifiedApkWitness) -> Option<ApkEquivocationProof> {
        let wroot = verified.witness_root();
        if self.apk_updater.slashed_equivocators.contains(wroot.as_bytes()) {
            return None;
        }
        let witness = verified.as_inner();
        let ver = verified.version_code().get();
        if let Some(existing) = self.apk_updater.witnesses_by_version.get(&ver).and_then(|m| m.get(wroot.as_bytes())).cloned() {
            if existing.apk_sha256 != witness.apk_sha256 || existing.apk_bao_root != witness.apk_bao_root {
                let proof = ApkEquivocationProof { a: existing, b: witness.clone() };
                self.slash_apk_equivocator_and_revalidate(wroot, proof.clone());
                self.apk_updater.last_rejected_reason = Some("Witness equivocation detected and slashed".into());
                return Some(proof);
            }
        }
        if self.apk_updater.witnesses_by_version.len() >= MAX_APK_WITNESS_VERSIONS
            && !self.apk_updater.witnesses_by_version.contains_key(&ver)
        {
            if let Some(&min_ver) = self.apk_updater.witnesses_by_version.keys().min() {
                if ver <= min_ver {
                    return None;
                }
                self.apk_updater.witnesses_by_version.remove(&min_ver);
            }
        }
        let entry = self.apk_updater.witnesses_by_version.entry(ver).or_default();
        if entry.len() < MAX_APK_WITNESSES_PER_VERSION || entry.contains_key(wroot.as_bytes()) {
            entry.insert(*wroot.as_bytes(), witness.clone());
        }
        None
    }

    #[must_use]
    pub(crate) fn evaluate_apk_quorum_for_version(&self, ver: ApkVersionCode) -> Option<DisjointQuorumEvaluation> {
        let manifest = self.apk_updater.candidate_manifests.get(&ver.get())?;
        let witnesses = self.apk_updater.witnesses_by_version.get(&ver.get())?;
        let cands: Vec<_> = witnesses
            .iter()
            .filter_map(|(wroot, att)| {
                if self.apk_updater.slashed_equivocators.contains(wroot)
                    || att.apk_sha256 != manifest.apk_sha256
                    || att.apk_bao_root != manifest.apk_bao_root
                {
                    return None;
                }
                self.apk_updater.peer_lineages.get(wroot).map(|l| (*l, att.is_seeder))
            })
            .collect();
        Some(evaluate_disjoint_quorum(&cands))
    }

    #[must_use]
    pub(crate) fn build_apk_update_status_json(&self) -> serde_json::Value {
        let latest_ver = self.apk_updater.candidate_manifests.keys().max().copied();
        let quorum = latest_ver.and_then(|v| self.evaluate_apk_quorum_for_version(ApkVersionCode::new(v)));
        json!({
            "ok": true,
            "installedVersionCode": self.apk_updater.installed_version_code,
            "installedSigningCertSha256Hex": hex::encode(self.apk_updater.installed_signing_cert_sha256),
            "requiredQuorumBranches": REQUIRED_QUORUM_BRANCHES,
            "minDisjointWitnesses": MIN_DISJOINT_WITNESSES,
            "candidateVersionCode": latest_ver,
            "quorumSatisfied": quorum.as_ref().is_some_and(|q| q.selection.is_some()),
            "disjointBranchesCount": quorum.as_ref().map_or(0, |q| q.max_independent_branches_count),
            "stagedVerifiedApk": self.apk_updater.staged_verified_apk.as_ref().map(|s| json!({
                "versionCode": s.version_code,
                "stagedPath": s.staged_path.to_string_lossy(),
                "apkSizeBytes": s.apk_size_bytes,
                "verifiedBranches": s.verified_branches,
                "councilSigsVerified": s.council_sigs_verified,
            })),
            "slashedEquivocators": self.apk_updater.slashed_equivocators.iter().map(hex::encode).collect::<Vec<_>>(),
            "lastMigrationReport": self.apk_updater.last_migration_report,
            "lastRejectedReason": self.apk_updater.last_rejected_reason,
        })
    }

    pub(crate) fn prepare_verified_apk_install(
        &self, expected_version_code: Option<ApkVersionCode>, consent: InstallConsent,
    ) -> Result<serde_json::Value, UiError> {
        let staged = self
            .apk_updater
            .staged_verified_apk
            .as_ref()
            .filter(|s| expected_version_code.is_none_or(|v| v.get() == s.version_code))
            .ok_or_else(|| UiError::InvalidIpcRequest("no staged verified APK ready".into()))?
            .clone();
        let snap_path =
            create_pre_update_snapshot(self.vault_dir.as_path(), self.apk_updater.installed_version_code, staged.version_code)?;
        let highest_seen = self.apk_updater.candidate_manifests.keys().max().copied().unwrap_or(staged.version_code);
        let cert_matches = staged.signing_cert_sha256 == self.apk_updater.installed_signing_cert_sha256;
        let live_branches = self
            .evaluate_apk_quorum_for_version(ApkVersionCode::new(staged.version_code))
            .map_or(staged.verified_branches, |q| q.max_independent_branches_count);
        let quorum_ok = staged.verified_branches >= REQUIRED_QUORUM_BRANCHES && live_branches >= REQUIRED_QUORUM_BRANCHES;
        let equivocated = self.apk_updater.is_version_equivocated(staged.version_code);
        let allowed = authorize_apk_update_release_kernel(
            self.apk_updater.installed_version_code,
            highest_seen,
            staged.version_code,
            staged.council_sigs_verified,
            cert_matches,
            quorum_ok,
            equivocated,
            staged.staged_path.exists(),
            staged.apk_size_bytes,
            snap_path.exists(),
            consent.is_consented(),
        );
        if !allowed {
            return Err(UiError::InvalidIpcRequest("five-lock APK release install gate rejected candidate".into()));
        }
        Ok(json!({
            "ok": true,
            "stagedApkPath": staged.staged_path.to_string_lossy(),
            "versionCode": staged.version_code,
        }))
    }

    pub(crate) fn sign_and_stage_local_apk_witness(
        &mut self, manifest: &ApkReleaseManifest, apk_bytes: Option<&ApkBinaryBytes>, seeder_role: ApkSeederRole,
        lineage_addr: Option<SocketAddr>,
    ) -> Result<(ApkWitnessAttestation, Option<ApkEquivocationProof>), UiError> {
        let is_seeder = seeder_role.is_apex_seeder();
        let now_s = self.spacetime_now_s();
        let att = ApkWitnessAttestation::sign_new(
            self.local_suite03_vk.as_bytes().to_vec(),
            self.local_suite03_sk.as_bytes(),
            manifest.version_code,
            manifest.apk_sha256,
            manifest.apk_bao_root,
            manifest.signing_cert_sha256,
            is_seeder,
            now_s.get(),
        )?;
        if let Some(addr) = lineage_addr {
            let lrid = self.local_root_id;
            let local_p = PrincipalId::from_device_id(self.local_peer_id);
            let hw_attested = self.local_posture_tier.is_hardware_attested();
            let raw_score = self.network_trust.score_q32(local_p).get();
            let eigentrust_q32 = if !hw_attested {
                raw_score.min(TAU_MISSING_SELF_Q32)
            } else if raw_score == 0 {
                u32::MAX
            } else {
                raw_score
            };
            self.apk_updater.peer_lineages.entry(*lrid.as_bytes()).or_insert(PeerTrustLineage {
                root_id: *lrid.as_bytes(),
                self_mesh_owner_id: *lrid.as_bytes(),
                first_hop_voucher_id: *lrid.as_bytes(),
                ip_prefix_bucket: ip_prefix_bucket_from_socket_addr(addr),
                hardware_attested: hw_attested,
                damp_slashed: self.network_trust.is_bad(local_p),
                eigentrust_q32,
                mbml_ratio_q16: 65_536,
            });
        }
        self.admit_candidate_manifest(manifest.clone());
        if is_seeder && self.apk_updater.candidate_manifests.contains_key(&manifest.version_code) {
            if let Some(bytes) = apk_bytes {
                self.apk_updater.seeded_apks.insert((manifest.version_code, manifest.apk_bao_root), bytes.as_bytes().to_vec());
            }
        }
        let verified_att = VerifiedApkWitness::verify(att.clone())?;
        let equiv = self.record_verified_apk_witness(&verified_att);
        Ok((att, equiv))
    }

    pub(crate) fn prepare_local_apk_gossip_payloads(
        &mut self, manifest: &ApkReleaseManifest, apk_bytes: Option<&ApkBinaryBytes>, seeder_role: ApkSeederRole,
        lineage_addr: Option<SocketAddr>,
    ) -> Result<ApkGossipPayloadPlan, UiError> {
        let (att, equiv_opt) = self.sign_and_stage_local_apk_witness(manifest, apk_bytes, seeder_role, lineage_addr)?;
        let wroot = RootId::from_raw_bytes(att.witness_root_id);
        let ver = ApkVersionCode::new(att.version_code);
        Ok(ApkGossipPayloadPlan {
            witness: att.clone(),
            gossip_author: self.local_root_id,
            gossip_eid: sysctrl_apk_gossip_entity_id(wroot, ver),
            gossip_payload: SystemControlPayload::ApkUpdateGossip { manifest: Some(manifest.clone()), witness: att },
            equiv_payload: equiv_opt
                .map(|proof| (wroot, sysctrl_apk_equiv_entity_id(wroot, ver), SystemControlPayload::ApkEquivocation(proof))),
        })
    }

    pub(crate) fn prepare_remote_apk_gossip_payloads(
        &mut self, manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation,
    ) -> Result<ApkGossipPayloadPlan, UiError> {
        let verified_att = VerifiedApkWitness::verify(witness.clone())?;
        let wroot = verified_att.witness_root();
        let ver = verified_att.version_code();
        let equiv_payload = self
            .record_verified_apk_witness(&verified_att)
            .map(|proof| (wroot, sysctrl_apk_equiv_entity_id(wroot, ver), SystemControlPayload::ApkEquivocation(proof)));
        if let Some(ref m) = manifest {
            self.admit_candidate_manifest(m.clone());
        }
        Ok(ApkGossipPayloadPlan {
            witness: witness.clone(),
            gossip_author: wroot,
            gossip_eid: sysctrl_apk_gossip_entity_id(wroot, ver),
            gossip_payload: SystemControlPayload::ApkUpdateGossip { manifest, witness },
            equiv_payload,
        })
    }

    pub(crate) fn apply_apk_chunk_slice(&mut self, input: ApkChunkSliceInput<'_>) -> ApkChunkApplyOutcome {
        let mut verified_chunk = false;
        let done = if let Some(prog) =
            self.apk_updater.in_progress_downloads.get_mut(&(input.version_code.get(), *input.bao_root.as_bytes()))
        {
            if !prog.verified_chunks.contains_key(&input.chunk_group_index)
                && let Ok(plain) = verify_apk_bao_slice(
                    prog.manifest.apk_size_bytes,
                    &prog.manifest.apk_bao_root,
                    input.chunk_group_index,
                    input.bao_slice,
                )
            {
                verified_chunk = true;
                prog.verified_chunks.insert(input.chunk_group_index, plain);
                if prog.verified_chunks.len() as u64 >= prog.total_chunks {
                    let mut assembled = Vec::with_capacity(prog.manifest.apk_size_bytes as usize);
                    for c in prog.verified_chunks.values() {
                        assembled.extend_from_slice(c);
                    }
                    assembled.truncate(prog.manifest.apk_size_bytes as usize);
                    prog.sync_next_request_chunk();
                    Some((assembled, prog.manifest.clone()))
                } else {
                    prog.sync_next_request_chunk();
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some((bytes, m)) = done {
            let hash_ok = *blake3::hash(&bytes).as_bytes() == m.apk_sha256
                || compute_apk_hashes_and_outboard(&bytes).0 == m.apk_sha256;
            let council_sigs_verified = self
                .release_council_vks
                .as_ref()
                .and_then(|vks| m.verify_council_threshold(&vks.to_raw_array()).ok())
                .unwrap_or(0);
            let verified_branches = self
                .evaluate_apk_quorum_for_version(ApkVersionCode::new(m.version_code))
                .map_or(0, |q| q.max_independent_branches_count);
            if hash_ok
                && council_sigs_verified >= MIN_SUITE01_RELEASE_SIGS
                && verified_branches >= REQUIRED_QUORUM_BRANCHES
                && !self.apk_updater.is_version_equivocated(m.version_code)
            {
                let staged_path = self.vault_dir.join_apk_stage(ApkVersionCode::new(m.version_code));
                if write_bytes_atomic_sync(&staged_path, &bytes).is_ok() {
                    self.apk_updater.in_progress_downloads.remove(&(m.version_code, m.apk_bao_root));
                    self.apk_updater.staged_verified_apk = Some(StagedVerifiedApk {
                        version_code: m.version_code,
                        apk_sha256: m.apk_sha256,
                        apk_bao_root: m.apk_bao_root,
                        signing_cert_sha256: m.signing_cert_sha256,
                        apk_size_bytes: m.apk_size_bytes,
                        staged_path,
                        verified_branches,
                        council_sigs_verified,
                    });
                    return ApkChunkApplyOutcome::StagedReady(self.build_apk_update_status_json());
                }
            }
        }
        if verified_chunk {
            ApkChunkApplyOutcome::VerifiedNeedsMore(input.version_code)
        } else {
            ApkChunkApplyOutcome::NeedsMore(input.version_code)
        }
    }

    pub(crate) fn ingest_system_control_payload(
        &mut self, cap_scope: ScopeId, cap_author: RootId, ctrl: SystemControlPayload,
    ) -> Option<(SystemControlIngestOutcome, KernelSideEffects)> {
        let mut out = SystemControlIngestOutcome {
            constellation_changed: false,
            admitted_commit_scope: None,
            apk_check_version: None,
            extra_equiv_payload: None,
            manifest_revoked_devices: Vec::new(),
            slashed_principal: None,
            verified_manifest: None,
        };
        let mut fx = KernelSideEffects::empty();
        match ctrl {
            SystemControlPayload::ScopeEpochCommit(commit) => {
                let vc = VerifiedScopeCommit::verify(commit).ok()?;
                if vc.committer_root() != cap_author
                    || cap_scope != ScopeId::system_control(vc.committer_root())
                    || self.scope_policy.revoked_roots.contains(&vc.committer_root())
                {
                    return None;
                }
                let was_new = !self
                    .scope_commits
                    .get(&vc.scope_id())
                    .is_some_and(|l| l.iter().any(|c| c.epoch_tag == vc.as_inner().epoch_tag));
                if was_new && self.admit_or_buffer_verified_pq_commit(&vc) {
                    out.admitted_commit_scope = Some(vc.scope_id());
                }
            }
            SystemControlPayload::DeviceManifest(manifest) => {
                let vm = VerifiedDeviceManifest::verify(manifest).ok()?;
                if vm.root_id() != cap_author
                    || cap_scope != ScopeId::system_control(vm.root_id())
                    || self.scope_policy.revoked_roots.contains(&vm.root_id())
                {
                    return None;
                }
                let prev_ep = self.peer_device_manifests.get(&vm.root_id()).map_or(0, |m| m.epoch);
                let prev_local_digest = self.local_device_manifest.manifest_digest();
                let (new_ep, merged_opt, sub_fx) = self.cache_and_merge_verified_manifest(&vm);
                fx.merge(sub_fx);
                out.constellation_changed = new_ep.get() > prev_ep
                    || self.local_device_manifest.manifest_digest() != prev_local_digest;
                if let Some(merged) = merged_opt {
                    out.extra_equiv_payload = Some((
                        self.local_root_id,
                        sysctrl_manifest_entity_id(self.local_root_id),
                        SystemControlPayload::DeviceManifest(merged),
                    ));
                }
                out.manifest_revoked_devices = self
                    .peer_device_manifests
                    .get(&vm.root_id())
                    .map_or_else(|| vm.as_inner().revoked_device_ids.clone(), |m| m.revoked_device_ids.clone())
                    .into_iter()
                    .map(DeviceId::from_raw_bytes)
                    .collect();
                out.verified_manifest = Some(vm);
            }
            SystemControlPayload::ApkUpdateGossip { manifest, witness } => {
                let vw = VerifiedApkWitness::verify(witness).ok()?;
                if vw.witness_root() != cap_author || cap_scope != ScopeId::system_control(vw.witness_root()) {
                    return None;
                }
                let ver = vw.version_code();
                if let Some(proof) = self.record_verified_apk_witness(&vw) {
                    out.extra_equiv_payload = Some((
                        vw.witness_root(),
                        sysctrl_apk_equiv_entity_id(vw.witness_root(), ver),
                        SystemControlPayload::ApkEquivocation(proof),
                    ));
                }
                if let Some(m) = manifest {
                    self.admit_candidate_manifest(m);
                }
                out.apk_check_version = Some(ver);
            }
            SystemControlPayload::ApkEquivocation(proof) => {
                let veq = VerifiedEquivocationProof::verify(proof).ok()?;
                if cap_scope != ScopeId::system_control(cap_author) {
                    return None;
                }
                let offender = veq.offender_root();
                self.slash_apk_equivocator_and_revalidate(offender, veq.into_inner());
                self.apk_updater.last_rejected_reason = Some("Witness equivocation detected and slashed".into());
            }
            SystemControlPayload::DampCert(cert) => {
                if cap_scope != ScopeId::system_control(cap_author) {
                    return None;
                }
                let accused = self.network_trust.apply_damp_cert(&cert).ok()?;
                out.slashed_principal = Some(accused);
            }
            SystemControlPayload::LocalFloodSlash(slash) => {
                if cap_scope != ScopeId::system_control(cap_author) {
                    return None;
                }
                let (admitted, sub_fx) = self.admit_flood_slash(slash);
                if !admitted {
                    return None;
                }
                fx.merge(sub_fx);
            }
            SystemControlPayload::Unknown { .. } => {
                if cap_scope != ScopeId::system_control(cap_author) {
                    return None;
                }
            }
        }
        Some((out, fx))
    }

    pub(crate) fn build_identity_snapshot(
        &self, current_epoch: EpochNum, listen_addr: SocketAddr, advertised_addr: SocketAddr, relay_addrs: Vec<EndpointSpec>,
        l2_custody_beacon: L2CustodyBeacon64,
    ) -> FabricIdentitySnapshot {
        let ula = UlaIpv6Addr::from_ipv6(mycelium_bgp::peer_id_to_ula_ipv6(&PeerId(*self.local_peer_id.as_bytes())));
        let multicast = if authorize_l2_multicast_impulse(self.app_visibility.is_foreground(), 0) {
            MulticastPermission::Permitted
        } else {
            MulticastPermission::Denied
        };
        FabricIdentitySnapshot {
            local_peer_id: self.local_peer_id,
            local_root_id: self.local_root_id,
            local_device_sig_vk: self.local_device_sig_vk.clone(),
            suite03_vk: self.local_suite03_vk.clone(),
            suite03_sk: self.local_suite03_sk.clone(),
            handle: self.local_handle.clone(),
            display_name: self.local_display_name.clone(),
            bio: self.local_bio.clone(),
            avatar_bytes: self.local_avatar_bytes.clone(),
            avatar_mime: self.local_avatar_mime.clone(),
            banner_bytes: self.local_banner_bytes.clone(),
            banner_mime: self.local_banner_mime.clone(),
            profile_revision: self.local_profile_revision,
            backup_revision: self.local_backup_revision,
            backup_presence: if self.local_recovery_secret.is_some() { BackupPresence::Present } else { BackupPresence::Absent },
            device_manifest: self.local_device_manifest.clone(),
            ula_ipv6: ula,
            zone3_status: self.vault.is_zone3_online(),
            vault_status: self.vault.lock_status(),
            spooled_inbox_count: RecordCount::new(self.vault.zone3().spooled_inbox_count().unwrap_or(0)),
            septal_atp: SeptalAtpCount::new(self.septum.atp_balance()),
            septal_max_atp: SeptalAtpCount::new(ATP_MAX),
            current_epoch,
            listen_addr,
            advertised_addr,
            relay_addrs,
            l2_custody_beacon,
            l2_multicast: multicast,
        }
    }

    pub(crate) fn spool_sealed_inbox(&mut self, plaintext: &OpaqueRecordPayload) -> Result<RecordCount, UiError> {
        let ek = self
            .vault
            .zone3()
            .public_inbox_kem_ek()
            .ok_or_else(|| UiError::InvalidIpcRequest("Zone 3 EK missing".into()))?
            .to_vec();
        let envelope = seal_envelope_to_inbox(&ek, plaintext.as_bytes())?;
        Ok(RecordCount::new(self.vault.zone3_mut().spool_inbound_while_locked(&envelope)? as usize))
    }

    #[must_use]
    pub(crate) fn derive_vault_key(&self) -> VaultAeadKey {
        fabric_vault_aead_key(&self.local_suite03_sk)
    }

    pub(crate) fn save_app_state(&mut self, namespace: &StateNamespace, plaintext: &AppStatePlaintext) -> KernelSideEffects {
        bounded_btree_map_insert(
            &mut self.app_states,
            namespace.clone(),
            plaintext.clone(),
            TableSlotCap::new(MAX_KERNEL_APP_STATES),
            None,
        );
        let mut fx = KernelSideEffects::empty();
        fx.wal_entries.push(FabricWalEntry::AppState { namespace: namespace.clone(), blob: plaintext.clone() });
        fx
    }

    #[must_use]
    pub(crate) fn load_app_state(&self, namespace: &StateNamespace) -> Option<AppStatePlaintext> {
        self.app_states.get(namespace).cloned()
    }

    pub(crate) fn sign_local_dht_author_record(
        &mut self, kem_ek: &MlKemEncapsKey, candidates: &[EndpointSpec], bridges: &[EndpointSpec],
        public_capsules: Vec<SpacetimeCapsule>,
    ) -> Option<SignedDhtAuthorRecord> {
        let hlc = self.tick_local_hlc();
        SignedDhtAuthorRecord::sign(
            *self.local_root_id.as_bytes(),
            *self.local_peer_id.as_bytes(),
            self.local_handle.as_str().to_string(),
            self.local_display_name.as_str().to_string(),
            self.local_bio.as_str().to_string(),
            self.local_avatar_bytes.as_ref().map(|b| b.as_bytes().to_vec()),
            self.local_avatar_mime.as_ref().map(|m| m.as_str().to_string()),
            kem_ek.as_bytes().to_vec(),
            self.local_suite03_vk.as_bytes().to_vec(),
            candidates.iter().map(|c| c.as_str().to_string()).collect(),
            bridges.iter().map(|b| b.as_str().to_string()).collect(),
            public_capsules,
            hlc.physical.get(),
            hlc.logical.get(),
            self.local_suite03_sk.as_bytes(),
        )
        .ok()
    }

    pub(crate) fn emit_record_sealed_trace(
        &self, scope: ScopeId, entity: EntityId, edit_kind: RecordEditKind, payload_bytes: ByteCount, direct_fanout: PeerCount,
        custody_fanout: PeerCount,
    ) {
        self.emit_trace(FabricTraceKind::RecordSealed { scope, entity, edit_kind, payload_bytes, direct_fanout, custody_fanout });
    }

    pub(crate) fn emit_record_admitted_trace(
        &self, scope: ScopeId, entity: EntityId, author: RootId, origin: CloakedOrigin, wire_bytes: ByteCount,
    ) {
        self.emit_trace(FabricTraceKind::RecordAdmitted {
            scope,
            entity,
            author,
            from_cloaked_custody: origin.is_cloaked(),
            wire_bytes,
        });
    }
}

// ---------------------------------------------------------------------------
// Vault + WAL Boot Hydration
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_vault_and_open_chained_wal<T, V>(
    vault_dir: &VaultDirPath, state_file: VaultFileName, magic: MagicHeader4, state_aad: BlobAad, max_bytes: ByteCount,
    wal_file: VaultFileName, wal_domain: WalKeyDomain, vault_key: &VaultAeadKey, freshness: IdentityFreshness, version_of: V,
) -> LoadedVaultAndWal<T>
where
    T: serde::de::DeserializeOwned,
    V: FnOnce(&T) -> u32,
{
    let state_path = VaultFilePath::new(vault_dir.join_file(state_file));
    let wal_file_path = VaultFilePath::new(vault_dir.join_file(wal_file));
    let now_s = now_unix_secs();
    let raw_bytes_opt = std::fs::read(state_path.as_path()).ok();
    let file_exists = raw_bytes_opt.is_some();
    let file_non_empty = raw_bytes_opt.as_ref().is_some_and(|b| !b.is_empty());
    let decoded_opt = raw_bytes_opt.filter(|b| !b.is_empty()).and_then(|bytes| {
        let digest = *blake3::hash(&bytes).as_bytes();
        let raw = open_magic_blob(magic, vault_key, state_aad, &SealedCiphertext::from_vec(bytes), max_bytes)?;
        let parsed = ciborium::from_reader::<T, _>(raw.as_slice()).ok()?;
        Some((parsed, digest))
    });
    let persisted_ver = decoded_opt.as_ref().map_or(0, |(p, _)| version_of(p));
    let (disp, must_quarantine, disp_needs_checkpoint) =
        classify_vault_boot_disposition(file_exists, file_non_empty, decoded_opt.is_some(), persisted_ver);

    if must_quarantine || disp == VAULT_BOOT_QUARANTINE_CORRUPT {
        quarantine_vault_file_if_non_empty(&state_path, now_s);
        quarantine_vault_file_if_non_empty(&wal_file_path, now_s);
        let wal_key = derive_fabric_wal_key(wal_domain, vault_key);
        let wal_port = Arc::new(ChainedWalDurabilityPort::from_wal(wal_file_path, wal_key, None));
        return LoadedVaultAndWal { persisted: None, replayed_wal_entries: Vec::new(), wal_port, needs_initial_checkpoint: true };
    }
    if disp == VAULT_BOOT_CLEAN_FRESH {
        quarantine_vault_file_if_non_empty(&wal_file_path, now_s);
    } else if disp == VAULT_BOOT_LOAD_FORWARD_COMPAT {
        let ver_num = EpochNum::new(u64::from(persisted_ver));
        preserve_forward_compat_backup_if_non_empty(&state_path, ver_num, now_s);
        preserve_forward_compat_backup_if_non_empty(&wal_file_path, ver_num, now_s);
    }

    let (persisted, base_digest_opt) = match decoded_opt {
        Some((p, digest))
            if matches!(disp, VAULT_BOOT_LOAD_CURRENT | VAULT_BOOT_MIGRATE_UPGRADE | VAULT_BOOT_LOAD_FORWARD_COMPAT) =>
        {
            (Some(p), Some(digest))
        }
        _ => (None, None),
    };
    let wal_key = derive_fabric_wal_key(wal_domain, vault_key);
    let (replayed_wal_entries, replayed_token_opt) = if let Some(base_digest) = base_digest_opt {
        match ChainedAeadWal::replay_for_append(wal_file_path.as_path(), &wal_key, &base_digest) {
            Ok((raw_frames, token)) => {
                let entries: Vec<FabricWalEntry> =
                    raw_frames.iter().filter_map(|raw| decode_fabric_wal_entry(WalEntrySlice::new(raw))).collect();
                (entries, Some(token))
            }
            Err(_) => {
                quarantine_vault_file_if_non_empty(&wal_file_path, now_s);
                (Vec::new(), None)
            }
        }
    } else {
        (Vec::new(), None)
    };
    let is_fresh = matches!(freshness, IdentityFreshness::Fresh);
    let append_wal = match replayed_token_opt {
        Some(token) if !is_fresh && !disp_needs_checkpoint => {
            ChainedWalDurabilityPort::open_replayed(wal_file_path.clone(), wal_key.clone(), token)
                .ok()
                .map(Arc::new)
        }
        _ => None,
    };
    let needs_initial_checkpoint = disp_needs_checkpoint || base_digest_opt.is_none() || is_fresh || append_wal.is_none();
    let wal_port = append_wal.unwrap_or_else(|| Arc::new(ChainedWalDurabilityPort::from_wal(wal_file_path, wal_key, None)));
    LoadedVaultAndWal { persisted, replayed_wal_entries, wal_port, needs_initial_checkpoint }
}

pub(crate) fn hydrate_persisted_fabric_engine(
    params: HydrateEngineParams, persisted: Option<PersistedFabricVault>, wal_entries: Vec<FabricWalEntry>,
) -> Result<HydratedEngineCore, UiError> {
    let local_root_id = params.loaded_id.root_id;
    let local_suite03_vk = MlDsaVerifyingKey::try_from_vec(params.loaded_id.suite03_vk.clone())?;
    let local_suite03_sk = MlDsaSigningKey::try_from_slice(&params.loaded_id.suite03_sk)?;
    let local_preimage_master_seed = PreimageMasterSeed::from_raw_bytes(params.loaded_id.preimage_master_seed);
    let mut hlc_physical_ms = now_unix_ms();
    let (mut hlc_logical, mut causal_seq) = (HlcLogical::ZERO, CausalSeq::ZERO);
    let mut scope_ratchets = restore_scope_ratchets_from_cbor(ScopeRatchetsCborRef::EMPTY, &local_preimage_master_seed);
    let (mut capsules, mut raw_plaintexts) = (BTreeMap::new(), BTreeMap::new());
    let mut custody_persisted = PersistedOscCustodyState::default();
    let mut known_root_kem_eks = BTreeMap::from([(local_root_id, params.local_kem_ek.clone())]);
    let mut known_root_vks = HashMap::from([(local_root_id, local_suite03_vk.clone())]);
    let (mut saved_local_manifest, mut saved_trust_snap) = (None, None);
    let (mut scope_commits, mut peer_device_manifests) = (HashMap::new(), BTreeMap::new());
    let (mut peer_active_contact_roots, mut dht_author_records) = (HashMap::new(), HashMap::new());
    let (mut relay_addrs, mut relay_addrs_explicitly_cleared) = (Vec::new(), false);
    let mut core_persisted = CorePersistedFields::default();

    if let Some(p) = persisted {
        hlc_physical_ms = HlcPhysicalMs::new(hlc_physical_ms.get().max(p.hlc_physical_ms.get()));
        hlc_logical = p.hlc_logical;
        causal_seq = p.causal_seq;
        scope_ratchets =
            restore_scope_ratchets_from_cbor(ScopeRatchetsCborRef(&p.scope_ratchets_cbor), &local_preimage_master_seed);
        capsules = p
            .capsules
            .into_iter()
            .map(|c| ((ScopeId::from_raw_bytes(c.header.scope_id), EntityId::from_raw_bytes(c.header.entity_id)), c))
            .collect();
        raw_plaintexts = p
            .raw_plaintexts
            .into_iter()
            .filter(|(sid, eid, _)| capsules.get(&(*sid, *eid)).is_some_and(|c| !c.header.is_tombstone()))
            .map(|(sid, eid, raw)| ((sid, eid), OpaqueRecordPayload::from_vec(raw)))
            .collect();
        custody_persisted = p.custody;
        known_root_kem_eks.extend(p.known_root_kem_eks.into_iter().take(MAX_KERNEL_KNOWN_ROOT_KEYS));
        scope_commits = p.scope_commits.into_iter().collect();
        relay_addrs = p.relay_addrs.into_iter().take(MAX_MESH_RELAY_ADDRS).collect();
        relay_addrs_explicitly_cleared = p.relay_addrs_explicitly_cleared;
        dht_author_records = p
            .dht_author_records
            .into_iter()
            .take(MAX_DHT_AUTHOR_RECORDS)
            .map(|r| (RootId::from_raw_bytes(r.root_id), r))
            .collect();
        saved_local_manifest = p.local_device_manifest.filter(SignedDeviceManifest::verify);
        peer_device_manifests = p
            .peer_device_manifests
            .into_iter()
            .filter_map(|m| VerifiedDeviceManifest::verify(m).ok())
            .take(MAX_KERNEL_PEER_MANIFESTS)
            .map(|vm| (vm.root_id(), vm.into_inner()))
            .collect();
        known_root_vks.extend(p.known_root_vks.into_iter().take(MAX_KERNEL_KNOWN_ROOT_KEYS));
        for (peer_rid, roots) in p.peer_active_contact_roots {
            bounded_peer_contact_roots_insert(&mut peer_active_contact_roots, peer_rid, roots);
        }
        saved_trust_snap = p.network_trust_snapshot;
        core_persisted = p.core;
    }
    let network_trust = boot_eigen_trust_from_snapshot(params.device_id, saved_trust_snap);
    let local_device_manifest = build_initial_or_upgraded_device_manifest(ManifestInitContext {
        saved_manifest: saved_local_manifest,
        local_root_id,
        local_peer_id: params.device_id,
        device_sig_vk: &params.device_sig_vk,
        local_kem_ek: &params.local_kem_ek,
        suite03_vk: &local_suite03_vk,
        suite03_sk: &local_suite03_sk,
        preimage_seed: &local_preimage_master_seed,
        now_ms: hlc_physical_ms,
        local_cap_rights: params.local_cap_rights,
        local_posture_tier: params.local_posture_tier,
    })?;
    let records_revision = Arc::new(AtomicU64::new(1));
    let trace_sink_slot = Arc::new(StdMutex::new(None));
    let mut kernel = FabricCoreKernel::new_from_boot(
        CoreFabricBoot {
            vault_dir: params.vault_dir,
            temp_cleanup_dir: params.temp_cleanup_dir,
            vault: params.vault,
            local_peer_id: params.device_id,
            local_root_id,
            local_cap_rights: params.local_cap_rights,
            local_posture_tier: params.local_posture_tier,
            local_device_sig_vk: params.device_sig_vk,
            local_kem_pair: params.local_kem_pair,
            local_suite03_vk,
            local_suite03_sk,
            local_preimage_master_seed,
            local_recovery_secret: params.local_recovery_secret,
            local_backup_revision: params.loaded_id.backup_revision,
            local_handle: params.loaded_id.handle.clone(),
            local_device_manifest,
            peer_device_manifests,
            known_root_vks,
            known_root_kem_eks,
            scope_ratchets,
            scope_commits,
            capsules,
            raw_plaintexts,
            hlc: HlcInstant::new(hlc_physical_ms, hlc_logical),
            causal_seq,
            records_revision: Arc::clone(&records_revision),
            network_trust: Arc::clone(&network_trust),
            trace_sink_slot: Arc::clone(&trace_sink_slot),
        },
        core_persisted,
    );
    let mut custody = OscCustodyStore::from_persisted(custody_persisted);
    let mut transfer = BaoTransferEngine::with_cas_store(Arc::new(params.blobs.clone()));
    let replayed_custodians = kernel.replay_wal_and_purge_indicted(wal_entries, &mut custody, &mut transfer, &params.blobs);
    Ok(HydratedEngineCore {
        kernel,
        custody,
        transfer,
        network_trust,
        records_revision,
        trace_sink_slot,
        replayed_custodians,
        relay_addrs,
        relay_addrs_explicitly_cleared,
        dht_author_records,
        peer_active_contact_roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
    use crate::fabric::port::load_or_create_device_transport_key;
    use crate::fabric::types::{
        CustodyAckTracking, TempDirPrefix, generate_device_transport_keys,
        generate_suite03_identity_keys,
    };

    impl FabricCoreKernel {
        pub(crate) fn seal_local_record_capsule(
            &mut self, req: &PutRecordRequest,
        ) -> Result<(SpacetimeCapsule, FabricRecord), UiError> {
            if req.policy == ScopePolicy::SystemControl {
                return Err(UiError::InvalidIpcRequest(
                    "SystemControl policy is reserved for backend control capsules".into(),
                ));
            }
            self.ensure_scope_for_local_write(req.scope_id, &req.policy, self.local_root_id)?;
            let hlc = self.tick_local_hlc();
            let (ct, env_56) = self.seal_in_scope_at_hlc(req.scope_id, req.entity_id, hlc, Some(&req.payload))?;
            let cap = SpacetimeCapsule::new_live(
                *req.scope_id.as_bytes(),
                *req.entity_id.as_bytes(),
                *req.parent_fold.as_bytes(),
                hlc.physical.get(),
                hlc.logical.get(),
                req.edit_kind.is_edit(),
                *self.local_root_id.as_bytes(),
                *self.local_peer_id.as_bytes(),
                *blake3::hash(&ct).as_bytes(),
                ct,
                env_56,
            )
            .with_policy(req.policy.clone());
            let rec = capsule_to_fabric_record(&cap, Some(&req.payload));
            Ok((cap, rec))
        }
    }

    fn make_test_kernel(handle_str: &str) -> FabricCoreKernel {
        let dir = VaultDirPath::create_temp_dir(
            &TempDirPrefix::try_from_str("kern").unwrap(),
        )
        .unwrap();
        let (did, dvk, dsk) = load_or_create_device_transport_key(&dir).unwrap();
        let (rvk, rsk, pms) = generate_suite03_identity_keys().unwrap();
        let rid = rvk.derive_root_id();
        let (ek, dk) = generate_suite03_kem_from_sig_sk(&dsk).unwrap();
        let manifest = build_initial_or_upgraded_device_manifest(ManifestInitContext {
            saved_manifest: None,
            local_root_id: rid,
            local_peer_id: did,
            device_sig_vk: &dvk,
            local_kem_ek: &ek,
            suite03_vk: &rvk,
            suite03_sk: &rsk,
            preimage_seed: &pms,
            now_ms: HlcPhysicalMs::new(1_000),
            local_cap_rights: CapabilityRights::primary_device(),
            local_posture_tier: AttestationPosture::unattested_software(),
        })
        .unwrap();
        let vault = FabricVaultController::boot_daemon_only(&dir, rid).unwrap();
        let mut ratchets = ScopeRatchetManager::new();
        ratchets.set_local_preimage_seed(pms.to_caps_seed());
        let trust = Arc::new(EigenTrustNetworkPort::new(PrincipalId::from_device_id(did)));
        FabricCoreKernel::new_from_boot(
            CoreFabricBoot {
                vault_dir: dir.clone(),
                temp_cleanup_dir: Some(dir),
                vault,
                local_peer_id: did,
                local_root_id: rid,
                local_cap_rights: CapabilityRights::primary_device(),
                local_posture_tier: AttestationPosture::unattested_software(),
                local_device_sig_vk: dvk,
                local_kem_pair: Some((ek, dk)),
                local_suite03_vk: rvk,
                local_suite03_sk: rsk,
                local_preimage_master_seed: pms,
                local_recovery_secret: None,
                local_backup_revision: BackupRevision::ZERO,
                local_handle: FabricHandle::normalize(handle_str).unwrap(),
                local_device_manifest: manifest,
                peer_device_manifests: BTreeMap::new(),
                known_root_vks: HashMap::new(),
                known_root_kem_eks: BTreeMap::new(),
                scope_ratchets: ratchets,
                scope_commits: HashMap::new(),
                capsules: BTreeMap::new(),
                raw_plaintexts: BTreeMap::new(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(1_000), HlcLogical::new(0)),
                causal_seq: CausalSeq::ZERO,
                records_revision: Arc::new(AtomicU64::new(0)),
                network_trust: trust,
                trace_sink_slot: Arc::new(StdMutex::new(None)),
            },
            CorePersistedFields::default(),
        )
    }

    #[test]
    fn kernel_mutations_emit_must_use_side_effects_and_coalesce_anchor_dirty_gen() {
        let mut k = make_test_kernel("@alice.myc");
        let (_, rotated, fx_sec) = k
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        assert!(rotated);
        assert!(fx_sec.refresh_recovery_anchor);
        assert!(k.is_anchor_dirty());

        let bob_rid = RootId::from_raw_bytes([0xBB; 32]);
        let (_, fx_pair) = k.ensure_pair_scope(bob_rid);
        assert!(fx_pair.refresh_recovery_anchor);
        let gen_before_flush = k.anchor_dirty_gen();
        assert!(gen_before_flush.get() >= 2);

        let mut custody = OscCustodyStore::default();
        let (caps, _digests, fx_flush) = k.flush_recovery_anchor_if_dirty(
            &[],
            &mut custody,
            &[],
            DeviceCount::new(0),
            |_, _, _| None,
        );
        assert_eq!(caps.len(), 1);
        assert!(!fx_flush.wal_entries.is_empty());
        assert!(!k.is_anchor_dirty());

        // Second flush while clean is a strict zero-work no-op!
        let (caps2, _, fx2) = k.flush_recovery_anchor_if_dirty(
            &[],
            &mut custody,
            &[],
            DeviceCount::new(0),
            |_, _, _| None,
        );
        assert!(caps2.is_empty());
        assert!(fx2.is_empty());
    }

    #[test]
    fn kernel_provision_and_revoke_device_emit_anchor_refresh_and_constellation_event() {
        let mut k = make_test_kernel("@constell.myc");
        let _ = k
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        let (dev2_id, dev2_vk, dev2_sk) = generate_device_transport_keys().unwrap();
        let (dev2_ek, _) = generate_suite03_kem_from_sig_sk(&dev2_sk).unwrap();
        let (signed, _cap, _, fx_prov) = k
            .provision_device(ProvisionDeviceRequest {
                device_id: dev2_id,
                device_sig_vk: dev2_vk,
                static_kem_ek: dev2_ek,
                label: DeviceLabel::try_from_str("Tablet").unwrap(),
                cap_rights: CapabilityRights::primary_device(),
                posture_tier: AttestationPosture::unattested_software(),
            })
            .unwrap();
        assert_eq!(signed.epoch, 2);
        assert!(fx_prov.refresh_recovery_anchor);
        assert!(fx_prov.invalidates_all_roots());
        assert!(fx_prov.fabric_events.iter().any(|e| matches!(e, FabricEvent::ConstellationChanged)));

        let (rev_signed, _mcap, commit_caps, fx_rev) = k.revoke_device(dev2_id, Vec::new()).unwrap();
        assert_eq!(rev_signed.epoch, 3);
        assert!(!commit_caps.is_empty());
        assert!(fx_rev.refresh_recovery_anchor);
        assert!(k.is_revoked_root(RootId::from_raw_bytes(*dev2_id.as_bytes())));
    }

    #[test]
    fn kernel_contact_policy_update_and_wal_replay_roundtrip() {
        let mut k = make_test_kernel("@policy.myc");
        let bob = RootId::from_raw_bytes([0x22; 32]);
        let mut close = BTreeSet::new();
        close.insert(bob);
        let (rev_changed, fx) = k.update_contact_policy(ContactPolicyState {
            close_contact_roots: close,
            ..Default::default()
        });
        assert!(!rev_changed);
        assert!(fx.invalidates_all_roots());
        assert_eq!(fx.wal_entries.len(), 1);
        assert!(fx.fabric_events.iter().any(|e| matches!(e, FabricEvent::PresenceChanged)));

        // Replay WAL onto a fresh kernel and confirm identical policy & capsule state
        let mut k2 = make_test_kernel("@policy-replay.myc");
        for entry in fx.wal_entries {
            let encoded = encode_fabric_wal_entry(&entry).unwrap();
            let decoded = decode_fabric_wal_entry(WalEntrySlice::new(&encoded)).unwrap();
            let _ = k2.replay_wal_entry(decoded);
        }
        assert!(k2.is_close_contact_root(bob));
    }

    #[test]
    fn kernel_seal_authorize_store_and_purge_roundtrip() {
        let mut k = make_test_kernel("@records.myc");
        let scope = ScopeId::self_root(k.local_root_id);
        let eid = EntityId::from_raw_bytes([0x55; 32]);
        let req = PutRecordRequest {
            scope_id: scope,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::SelfOnly,
            payload: OpaqueRecordPayload::from_slice(b"kernel-encapsulated-payload"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        };
        let (cap, rec) = k.seal_local_record_capsule(&req).unwrap();
        let author = VerifiedAuthor::from_local_sovereign(k.local_root_id);
        let verified = VerifiedRecord::from_local_sovereign(author, rec).unwrap();
        let transition = k
            .admit_authenticated_record(
                None,
                None,
                verified,
                CapsuleDigest::from_raw_bytes(cap.state_digest()),
                &CapsuleSeamInputs::local_sovereign(),
            )
            .unwrap();
        let (applied, old_d, fx) = k.apply_authorized_capsule(transition, cap, Some(req.payload.clone()));
        assert!(applied);
        assert!(old_d.is_none());
        assert_eq!(fx.wal_entries.len(), 1);
        assert_eq!(
            k.get_record(scope, eid).unwrap().payload.as_bytes(),
            b"kernel-encapsulated-payload"
        );

        let fx_purge = k.purge_local_records(&[(scope, eid)], &[eid]);
        assert!(fx_purge.invalidates_all_roots());
        assert!(k.get_record(scope, eid).is_none());
        assert_eq!(k.is_entity_or_key_purged(scope, eid), EntityPurgeState::Purged);
    }

    #[test]
    fn kernel_adopt_recovered_identity_adopts_root_and_strips_profile_blobs_from_anchor() {
        let mut k_src = make_test_kernel("@source.myc");
        let _ = k_src
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        let anchor = k_src.build_identity_anchor(Vec::new(), &[]);
        let enc = encode_identity_anchor(&anchor).unwrap();
        let dec = decode_identity_anchor(&enc).unwrap();
        assert_eq!(dec.root_id, k_src.local_root_id);

        let mut k_dst = make_test_kernel("@fresh-device.myc");
        let (signed, _mcap, fx) = k_dst
            .adopt_recovered_identity(
                dec,
                Some(DeviceLabel::try_from_str("Recovered Device").unwrap()),
            )
            .unwrap();
        assert_eq!(k_dst.local_root_id, k_src.local_root_id);
        assert_eq!(signed.devices.len(), 2);
        assert!(fx.invalidates_all_roots());
        assert!(fx.fabric_events.iter().any(|e| matches!(e, FabricEvent::ConstellationChanged)));
    }

    #[test]
    fn kernel_explicit_pq_scope_rotation_and_sibling_manifest_merge() {
        let mut k1 = make_test_kernel("@alice1.myc");
        let mut k2 = make_test_kernel("@alice2.myc");
        let bob_rid = k2.local_root_id;
        let bob_vm = VerifiedDeviceManifest::verify(k2.local_device_manifest().clone()).unwrap();
        let (_ep, merged, fx_m) = k1.cache_and_merge_verified_manifest(&bob_vm);
        assert!(merged.is_none());
        assert!(!fx_m.dirty_rateless.is_clean());

        let scope = ScopeId::group(
            CapsuleDigest::from_raw_bytes([0xAB; 32]),
            super::super::types::ScopeTier::new(1),
        );
        let (changed, cap_opt, _, fx_rot) = k1
            .ensure_explicit_ratchet_scope(scope, &[k1.local_root_id, bob_rid], &[])
            .unwrap();
        assert!(changed.is_changed());
        assert!(cap_opt.is_some());
        assert!(fx_rot.invalidates_all_roots());

        // Idempotent second call -> Unchanged
        let (changed2, cap2, _, fx2) = k1
            .ensure_explicit_ratchet_scope(scope, &[k1.local_root_id, bob_rid], &[])
            .unwrap();
        assert!(!changed2.is_changed());
        assert!(cap2.is_none());
        assert!(fx2.is_empty());

        // Bob ingests the PQ commit via SystemControl
        let cap = cap_opt.unwrap();
        let ctrl = decode_system_control_payload(&SealedCiphertext::from_slice(&cap.encrypted_payload))
            .unwrap();
        let (outcome, _) = k2
            .ingest_system_control_payload(
                ScopeId::from_raw_bytes(cap.header.scope_id),
                RootId::from_raw_bytes(cap.author_root_id),
                ctrl,
            )
            .unwrap();
        assert_eq!(outcome.admitted_commit_scope, Some(scope));
        assert!(k2.is_root_authorized_in_scope(scope, bob_rid));
    }

    #[test]
    fn kernel_side_effects_merge_deduplicates_roots_and_preserves_flags() {
        let mut a = KernelSideEffects::empty();
        let mut b = KernelSideEffects::empty();
        let r1 = RootId::from_raw_bytes([1; 32]);
        let r2 = RootId::from_raw_bytes([2; 32]);
        a.mark_root_dirty(r1);
        b.mark_root_dirty(r1);
        b.mark_root_dirty(r2);
        b.refresh_recovery_anchor = true;
        b.fabric_events.push(FabricEvent::PresenceChanged);
        a.merge(b);
        assert_eq!(a.dirty_rateless, DirtyRateless::Peers(BTreeSet::from([r1, r2])));
        assert!(a.refresh_recovery_anchor);
        assert_eq!(a.fabric_events.len(), 1);
    }

    #[test]
    fn opted_out_civic_relay_zero_materialization_rln_slash_block_and_governance() {
        use mycelium_crypto::composite_sig::{
            mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
        };
        use mycelium_crypto::pseudonym::{EpochDay, RLN_DEFAULT_BURST_THRESHOLD, seal_local_pseudonym};

        let mut k = make_test_kernel("@civic.myc");
        let local_scope = ScopeId::local_board();

        // 1. Default opted-in: ambient Local island AEAD key derived & ProximityIsland materialization enabled!
        assert!(k.local_board_opted_in().is_opted_in());
        assert_eq!(k.local_island_aead_key(), Some(&derive_local_island_aead_key(local_scope)));
        assert_eq!(k.evaluate_local_board_materialization(&ScopePolicy::ProximityIsland, ActorModerationState::Allowed), (true, true));

        // Opting OUT drops local island AEAD key, disables plaintext materialization,
        // keeps blind custody relay enabled for Allowed actors, and rejects ProximityIsland writes!
        let fx_initial_off = k.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT);
        assert!(!fx_initial_off.wal_entries.is_empty());
        assert!(!k.local_board_opted_in().is_opted_in());
        assert!(k.local_island_aead_key().is_none());
        assert_eq!(k.evaluate_local_board_materialization(&ScopePolicy::ProximityIsland, ActorModerationState::Allowed), (false, true));
        assert_eq!(
            k.evaluate_local_board_materialization(&ScopePolicy::ProximityBlindCustody, ActorModerationState::Allowed),
            (false, true)
        );
        assert_eq!(k.evaluate_local_board_materialization(&ScopePolicy::ProximityIsland, ActorModerationState::SlashedOrBlocked), (false, false));

        // Writing a ProximityIsland record while opted out is rejected!
        let prox_eid = EntityId::from_raw_bytes([0x61; 32]);
        let req_prox = PutRecordRequest {
            scope_id: local_scope,
            entity_id: prox_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ProximityIsland,
            payload: OpaqueRecordPayload::from_slice(b"neighborhood-alert"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        };
        assert!(k.seal_local_record_capsule(&req_prox).is_err());

        // 2. Opt back IN -> re-derives deterministic ambient Local island AEAD key & materializes ProximityIsland!
        let fx_on = k.set_local_board_opted_in(LocalBoardOptIn::OPTED_IN);
        assert!(k.local_board_opted_in().is_opted_in());
        assert_eq!(k.local_island_aead_key(), Some(&derive_local_island_aead_key(local_scope)));
        assert_eq!(k.evaluate_local_board_materialization(&ScopePolicy::ProximityIsland, ActorModerationState::Allowed), (true, true));
        assert!(!fx_on.wal_entries.is_empty());

        let (prox_cap, prox_rec) = k.seal_local_record_capsule(&req_prox).unwrap();
        let author = VerifiedAuthor::from_local_sovereign(k.local_root_id);
        let vr = VerifiedRecord::from_local_sovereign(author, prox_rec).unwrap();
        let tr = k
            .admit_authenticated_record(
                None,
                None,
                vr,
                CapsuleDigest::from_raw_bytes(prox_cap.state_digest()),
                &CapsuleSeamInputs::local_sovereign(),
            )
            .unwrap();
        let (applied, _, _fx_put) = k.apply_authorized_capsule(tr, prox_cap.clone(), Some(req_prox.payload.clone()));
        assert!(applied);
        assert!(k.get_record(local_scope, prox_eid).is_some());

        // Proximity WAN non-leakage & monotonic conductance attenuation
        let peer_rid = RootId::from_raw_bytes([0x55; 32]);
        let rel = EvaluatedPeerRelations { is_standing_contact: true, ..Default::default() };
        assert!(!k.authorize_capsule_for_peer_on_medium(&prox_cap, peer_rid, &rel, LinkMediumTag::WAN_OVERLAY));
        assert!(k.authorize_capsule_for_peer_on_medium(&prox_cap, peer_rid, &rel, LinkMediumTag::BLE_PROXIMITY));
        assert!(k.authorize_capsule_for_peer_on_medium(&prox_cap, peer_rid, &rel, LinkMediumTag::WIFI_PROXIMITY));
        assert!(k.authorize_capsule_for_peer_on_medium(&prox_cap, peer_rid, &rel, LinkMediumTag::LAN_MULTICAST));

        let c0 = ProximityConductanceQ16::new(40_000);
        let c1 = FabricCoreKernel::compute_proximity_hop_conductance(c0, LocalDensityCount::new(8), CorroborationCount::ZERO);
        let c2 = FabricCoreKernel::compute_proximity_hop_conductance(c1, LocalDensityCount::new(8), CorroborationCount::ZERO);
        assert!(c1.get() < c0.get() && c2.get() < c1.get());
        assert!(FabricCoreKernel::compute_emergent_gossip_fanout(ScopePopulation::new(100)).get()
            >= FabricCoreKernel::compute_emergent_gossip_fanout(ScopePopulation::new(10)).get());

        // 3. Opt OUT -> drops ambient key & purges all materialized Local records!
        let fx_off = k.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT);
        assert!(!k.local_board_opted_in().is_opted_in());
        assert!(k.local_island_aead_key().is_none());
        assert!(k.get_record(local_scope, prox_eid).is_none());
        assert!(fx_off.invalidates_all_roots());
        let mut ext_cap = prox_cap.clone();
        assert!(k.open_external_capsule_authenticated(&mut ext_cap).unwrap().is_none());

        // 4. RLN K+1 flood-slash triggers automatically & 1-tap PseudonymPrincipalId block purges across decoy rings!
        let make_member = |tag: u8| {
            let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[tag; 64]).unwrap();
            let (ed_sk, _) = mldsa87_ed25519_extract_ed25519_keypair(&sk).unwrap();
            let ed_vk = mldsa87_ed25519_extract_ed25519_vk(&vk).unwrap();
            (ed_sk, ed_vk)
        };
        let (spam_sk, spam_vk) = make_member(0x31);
        let (_, d1) = make_member(0x32);
        let (_, d2) = make_member(0x33);
        let (_, d3) = make_member(0x34);
        let ring_a = vec![spam_vk, d1, d2];
        let ring_b = vec![d3, spam_vk, d1];
        let epoch = EpochDay(20_600);
        let window = RlnBurstWindow(42);
        let mut last_slash = None;
        let mut spam_key_image = KeyImage32::zero();
        for i in 0u8..=RLN_DEFAULT_BURST_THRESHOLD {
            let seal = seal_local_pseudonym(
                &spam_sk,
                if i % 2 == 0 { ring_a.clone() } else { ring_b.clone() },
                if i % 2 == 0 { 0 } else { 1 },
                epoch,
                window,
                RLN_DEFAULT_BURST_THRESHOLD,
                &[0x70 + i; 32],
                &[0x80 + i; 32],
            )
            .unwrap();
            spam_key_image = KeyImage32::from_raw_bytes(seal.key_image);
            let (sl, _fx_sl) = k.record_rln_share_and_check_slash(spam_key_image, seal.rln_share);
            if i < RLN_DEFAULT_BURST_THRESHOLD {
                assert!(sl.is_none());
            } else {
                last_slash = sl;
            }
        }
        let slash = last_slash.expect("K+1 distinct RLN shares must recover slash proof");
        assert!(k.is_pseudonym_slashed_or_blocked(spam_key_image, window));
        // Fresh kernel verifies & admits slash in O(1)
        let mut k_peer = make_test_kernel("@civicpeer.myc");
        let (admitted, _fx_adm) = k_peer.admit_flood_slash(slash.clone());
        assert!(admitted);
        assert!(k_peer.is_pseudonym_slashed_or_blocked(spam_key_image, window));
        // Forged slash rejected
        let mut forged = slash;
        forged.recovered_a0[0] ^= 0x01;
        assert!(!k_peer.admit_flood_slash(forged).0);

        // 1-tap PseudonymPrincipalId block blocks across different decoy rings
        let pseudo_id = spam_key_image.pseudonym_principal_id();
        let _fx_blk = k_peer.block_pseudonym_principal(pseudo_id);
        assert!(k_peer.is_pseudonym_blocked(pseudo_id));
        assert!(k_peer.is_author_pseudonym_blocked_or_slashed(RootId::from_raw_bytes(pseudo_id.0)));

        // 5. TreeKEM evict_group_voucher_branch & authorize_group_steward_quorum
        let mut k_bob = make_test_kernel("@civicbob.myc");
        let mut k_carol = make_test_kernel("@civiccarol.myc");
        let bob_rid = k_bob.local_root_id;
        let carol_rid = k_carol.local_root_id;
        let _ = k.cache_and_merge_verified_manifest(&VerifiedDeviceManifest::verify(k_bob.local_device_manifest().clone()).unwrap());
        let _ = k.cache_and_merge_verified_manifest(&VerifiedDeviceManifest::verify(k_carol.local_device_manifest().clone()).unwrap());
        let grp_scope = ScopeId::from_group_id(super::super::types::GroupId([0xDE; 32]), super::super::types::ScopeTier::new(1));
        let (ch, _, _, _) = k
            .ensure_explicit_ratchet_scope(grp_scope, &[k.local_root_id, bob_rid, carol_rid], &[])
            .unwrap();
        assert!(ch.is_changed());
        assert!(k.authorize_group_steward_quorum(grp_scope, StewardCosignerCount::new(2), StewardCount::new(3), EpochNum::new(2)).is_ok());
        assert!(k.authorize_group_steward_quorum(grp_scope, StewardCosignerCount::new(1), StewardCount::new(3), EpochNum::new(2)).is_err());
        let (evict_commit, _evict_cap, _fx_ev) = k.evict_group_voucher_branch(grp_scope, &[bob_rid, carol_rid]).unwrap();
        assert_eq!(evict_commit.epoch_num, 2);
        assert!(!k.is_root_authorized_in_scope(grp_scope, bob_rid));
        assert!(!k.is_root_authorized_in_scope(grp_scope, carol_rid));
        assert!(k.is_root_authorized_in_scope(grp_scope, k.local_root_id));
        let _ = (&mut k_bob, &mut k_carol);
    }

    #[test]
    fn kernel_persists_known_cas_cids_active_invite_psk_display_name_and_builds_portable_backup() {
        let mut k = make_test_kernel("@kern-w1.myc");
        assert!(k.known_cas_cids().is_empty());
        assert!(k.active_invite_psk().is_none());

        let cid_a = CasCid::from_raw_bytes([0x11; 32]);
        let cid_b = CasCid::from_raw_bytes([0x22; 32]);
        let mut cids = BTreeSet::new();
        cids.insert(cid_a);
        cids.insert(cid_b);
        k.set_known_cas_cids(cids.clone());
        assert_eq!(k.known_cas_cids(), &cids);

        let psk = InvitePsk32::generate().expect("generate invite psk");
        k.set_active_invite_psk(psk.clone());
        assert_eq!(k.active_invite_psk(), Some(&psk));

        let hint = DisplayNameHint::try_from_str("Kernel Display Name").unwrap();
        k.set_local_display_name(hint);
        assert_eq!(k.local_display_name.as_str(), "Kernel Display Name");

        // Verify PersistedFabricVault CBOR roundtrip preserves known_cas_cids, active_invite_psk, and local_display_name!
        let custody = OscCustodyStore::default();
        let vault_snap = k.export_persisted_vault(
            &custody,
            Vec::new(),
            RelayClearPolicy::PreserveOrReplace,
            Vec::new(),
            Vec::new(),
        );
        let mut cbor = Vec::new();
        ciborium::into_writer(&vault_snap, &mut cbor).expect("encode PersistedFabricVault");
        let decoded: PersistedFabricVault =
            ciborium::from_reader(cbor.as_slice()).expect("decode PersistedFabricVault");
        assert_eq!(decoded.core.known_cas_cids, cids);
        assert_eq!(decoded.core.active_invite_psk, Some(psk));
        assert_eq!(decoded.core.local_display_name.as_str(), "Kernel Display Name");

        // Verify build_opened_portable_backup binds exact root_id, handle, keys, vault CBOR, and CAS blobs.
        let blob = PortableBackupCasBlob {
            cid: cid_a,
            mime: MimeType::try_from_str("image/webp").unwrap(),
            bytes: super::super::types::BlobPlaintext::from_slice(b"kernel-cas-bytes"),
        };
        let opened = k.build_opened_portable_backup(
            OpaqueRecordPayload::from_slice(&cbor),
            vec![blob.clone()],
        );
        assert_eq!(opened.root_id, k.local_root_id);
        assert_eq!(opened.local_handle, k.local_handle);
        assert_eq!(opened.local_suite03_vk, k.local_suite03_vk);
        assert_eq!(opened.preimage_master_seed, k.local_preimage_master_seed);
        assert_eq!(opened.persisted_vault_cbor.as_bytes(), cbor.as_slice());
        assert_eq!(opened.cas_blobs, vec![blob]);
    }

    #[test]
    fn persisted_fabric_vault_deserializes_legacy_cbor_without_new_v103_fields() {
        // Simulates upgrading from a pre-v1.0.3 PersistedFabricVault missing known_cas_cids / active_invite_psk.
        let core = CorePersistedFields {
            local_display_name: DisplayName::from_untrusted_lossy("Legacy User"),
            ..CorePersistedFields::default()
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&core, &mut buf).expect("encode core");
        let decoded: CorePersistedFields = ciborium::from_reader(buf.as_slice()).expect("decode core");
        assert_eq!(decoded.local_display_name.as_str(), "Legacy User");
        assert!(decoded.known_cas_cids.is_empty());
        assert!(decoded.active_invite_psk.is_none());
    }

    #[test]
    fn fail_safe_vault_boot_migrates_v6_with_wal_quarantines_corrupt_and_preserves_forward_compat_backup() {
        let k = make_test_kernel("@vault-mig.myc");
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("vmig").unwrap()).unwrap();
        let state_file = VaultFileName::new("fabric_state.mycenc");
        let wal_file = VaultFileName::new("fabric_state.wal.mycenc");
        let magic = MagicHeader4::from_raw_bytes(*b"MYC6");
        let aad = BlobAad::new(b"mycelium-test-vault");
        let max_bytes = ByteCount::new(4 * 1024 * 1024);
        let wal_dom = WalKeyDomain::LocalMesh;
        let vkey = k.derive_vault_key();

        // 1. v6 vault + v6 WAL entry must replay WAL cleanly and mark needs_initial_checkpoint = true for v7 upgrade.
        let mut v6 = k.export_persisted_vault(&OscCustodyStore::default(), Vec::new(), RelayClearPolicy::PreserveOrReplace, Vec::new(), Vec::new());
        v6.version = crate::verified_kernels::VAULT_VERSION_MIN_SUPPORTED;
        let base_digest = save_encrypted_cbor_vault_returning_digest(&dir, state_file, magic, &vkey, aad, &v6).unwrap();
        let wal_key = derive_fabric_wal_key(wal_dom, &vkey);
        let wal_path = dir.join_file(wal_file);
        let mut wal = ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &wal_key, &base_digest).unwrap();
        let ns = StateNamespace::try_from_str("mig.ns").unwrap();
        let blob = AppStatePlaintext::from_slice(b"v6-wal-delta");
        let raw_entry = encode_fabric_wal_entry(&FabricWalEntry::AppState { namespace: ns.clone(), blob: blob.clone() }).unwrap();
        wal.append_frame(&raw_entry).unwrap();
        drop(wal);

        let loaded_v6 = load_vault_and_open_chained_wal::<PersistedFabricVault, _>(
            &dir, state_file, magic, aad, max_bytes, wal_file, wal_dom, &vkey, IdentityFreshness::Existing, |p| p.version,
        );
        assert_eq!(loaded_v6.persisted.as_ref().unwrap().version, 6);
        assert_eq!(loaded_v6.replayed_wal_entries.len(), 1);
        assert!(loaded_v6.needs_initial_checkpoint);

        // 2. Forward-compat v8 vault preserves .v8_backup.<ts> without needlessly clobbering v8 on clean read-only boot.
        let mut v8 = v6.clone();
        v8.version = PERSISTED_FABRIC_VAULT_VERSION + 1;
        let _ = save_encrypted_cbor_vault_returning_digest(&dir, state_file, magic, &vkey, aad, &v8).unwrap();
        let loaded_v8 = load_vault_and_open_chained_wal::<PersistedFabricVault, _>(
            &dir, state_file, magic, aad, max_bytes, wal_file, wal_dom, &vkey, IdentityFreshness::Existing, |p| p.version,
        );
        assert_eq!(loaded_v8.persisted.as_ref().unwrap().version, PERSISTED_FABRIC_VAULT_VERSION + 1);
        assert!(!loaded_v8.needs_initial_checkpoint);
        let entries_v8: Vec<String> = std::fs::read_dir(dir.as_path())
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned()))
            .collect();
        assert!(entries_v8.iter().any(|n| n.contains(".v8_backup.")));

        // 3. Corrupt non-empty vault is quarantined to .corrupt.<ts> (never silently wiped!).
        std::fs::write(dir.join_file(state_file), b"corrupt-non-empty-ciphertext").unwrap();
        let loaded_corrupt = load_vault_and_open_chained_wal::<PersistedFabricVault, _>(
            &dir, state_file, magic, aad, max_bytes, wal_file, wal_dom, &vkey, IdentityFreshness::Existing, |p| p.version,
        );
        assert!(loaded_corrupt.persisted.is_none());
        assert!(!dir.join_file(state_file).exists());
        let entries_corrupt: Vec<String> = std::fs::read_dir(dir.as_path())
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned()))
            .collect();
        assert!(entries_corrupt.iter().any(|n| n.starts_with("fabric_state.mycenc.corrupt.")));
        let _ = std::fs::remove_dir_all(dir.as_path());
    }

    #[test]
    fn open_system_control_payload_and_fabric_wal_entry_roundtrip_unknown_cbor() {
        let mut future_cbor = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(vec![(
            ciborium::Value::Text("FutureV99Variant".into()),
            ciborium::Value::Bytes(vec![1, 2, 3, 4]),
        )]), &mut future_cbor)
        .unwrap();

        let ctrl: SystemControlPayload = ciborium::from_reader(future_cbor.as_slice()).unwrap();
        assert!(matches!(ctrl, SystemControlPayload::Unknown { .. }));
        let mut reencoded_ctrl = Vec::new();
        ciborium::into_writer(&ctrl, &mut reencoded_ctrl).unwrap();
        assert_eq!(reencoded_ctrl, future_cbor);

        let wal: FabricWalEntry = decode_fabric_wal_entry(WalEntrySlice::new(&future_cbor)).unwrap();
        assert!(matches!(wal, FabricWalEntry::Unknown { .. }));
        let reencoded_wal = encode_fabric_wal_entry(&wal).unwrap();
        assert_eq!(reencoded_wal.as_slice(), future_cbor.as_slice());
    }

    #[test]
    fn out_of_order_scope_epoch_commits_buffer_child_and_converge_when_parent_arrives() {
        let mut steward = make_test_kernel("@steward.myc");
        let mut member_b = make_test_kernel("@memberb.myc");
        let member_c = make_test_kernel("@memberc.myc");
        let b_rid = member_b.local_root_id;
        let c_rid = member_c.local_root_id;

        let vm_b = VerifiedDeviceManifest::verify(member_b.local_device_manifest().clone()).unwrap();
        let vm_c = VerifiedDeviceManifest::verify(member_c.local_device_manifest().clone()).unwrap();
        let _ = steward.cache_and_merge_verified_manifest(&vm_b);
        let _ = steward.cache_and_merge_verified_manifest(&vm_c);
        let vm_s = VerifiedDeviceManifest::verify(steward.local_device_manifest().clone()).unwrap();
        let _ = member_b.cache_and_merge_verified_manifest(&vm_s);

        let scope = ScopeId::group(
            CapsuleDigest::from_raw_bytes([0xC7; 32]),
            super::super::types::ScopeTier::new(1),
        );
        // Epoch 1: Genesis with [steward, member_b] — admitted on member_b so scope is initialized at Epoch 1.
        let (ch1, cap_e1_opt, _, _fx_e1) = steward
            .ensure_explicit_ratchet_scope(scope, &[steward.local_root_id, b_rid], &[])
            .unwrap();
        assert!(ch1.is_changed());
        let cap_e1 = cap_e1_opt.unwrap();
        let ctrl_e1 =
            decode_system_control_payload(&SealedCiphertext::from_slice(&cap_e1.encrypted_payload)).unwrap();
        let (out_e1, _) = member_b
            .ingest_system_control_payload(
                ScopeId::from_raw_bytes(cap_e1.header.scope_id),
                RootId::from_raw_bytes(cap_e1.author_root_id),
                ctrl_e1,
            )
            .unwrap();
        assert_eq!(out_e1.admitted_commit_scope, Some(scope));
        assert_eq!(member_b.current_scope_epoch(scope), EpochNum::new(1));

        // Epoch 2: MemberAdd adding member_c -> epoch 2 depends on parent epoch 1
        let (ch2, cap_e2_opt, _, _fx_e2) = steward
            .ensure_explicit_ratchet_scope(scope, &[steward.local_root_id, b_rid, c_rid], &[])
            .unwrap();
        assert!(ch2.is_changed());
        assert_eq!(steward.current_scope_epoch(scope), EpochNum::new(2));
        let cap_e2 = cap_e2_opt.unwrap();

        // Epoch 3: MemberRemove evicting member_c -> epoch 3 depends on parent epoch 2!
        let (ch3, cap_e3_opt, _, _fx_e3) = steward
            .ensure_explicit_ratchet_scope(scope, &[steward.local_root_id, b_rid], &[c_rid])
            .unwrap();
        assert!(ch3.is_changed());
        assert_eq!(steward.current_scope_epoch(scope), EpochNum::new(3));
        let cap_e3 = cap_e3_opt.unwrap();

        // Seal a group capsule at Epoch 3
        let eid = EntityId::from_raw_bytes([0xE3; 32]);
        let (_, sealed_e3, _, _) = steward
            .execute_local_put(&PutRecordRequest {
                scope_id: scope,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ExplicitRatchetMembers,
                payload: OpaqueRecordPayload::from_slice(b"epoch-three-secret"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .unwrap();

        // Deliver E+3 BEFORE E+2 to member_b (who is currently at E+1)!
        let ctrl_e3 =
            decode_system_control_payload(&SealedCiphertext::from_slice(&cap_e3.encrypted_payload)).unwrap();
        let (out_early, _) = member_b
            .ingest_system_control_payload(
                ScopeId::from_raw_bytes(cap_e3.header.scope_id),
                RootId::from_raw_bytes(cap_e3.author_root_id),
                ctrl_e3,
            )
            .unwrap();
        assert_eq!(out_early.admitted_commit_scope, None, "E+3 must buffer without poisoning scope_commits");
        assert_eq!(member_b.current_scope_epoch(scope), EpochNum::new(1));
        assert_eq!(
            member_b.scope_commits.get(&scope).map(Vec::len),
            Some(1),
            "unadmitted future commit must not enter scope_commits"
        );

        // Now deliver missing parent E+2 -> drains buffered E+3 and converges directly to epoch 3!
        let ctrl_e2 =
            decode_system_control_payload(&SealedCiphertext::from_slice(&cap_e2.encrypted_payload)).unwrap();
        let (out_parent, _) = member_b
            .ingest_system_control_payload(
                ScopeId::from_raw_bytes(cap_e2.header.scope_id),
                RootId::from_raw_bytes(cap_e2.author_root_id),
                ctrl_e2,
            )
            .unwrap();
        assert_eq!(out_parent.admitted_commit_scope, Some(scope));
        assert_eq!(member_b.current_scope_epoch(scope), EpochNum::new(3));
        let opened = member_b.open_inbound_capsule_in_scope(&sealed_e3).unwrap();
        assert_eq!(opened.as_bytes(), b"epoch-three-secret");
    }

    #[test]
    fn self_root_pms_unification_and_legacy_self_root_upgrade_decryption() {
        let mut d1 = make_test_kernel("@unify-self.myc");
        let lrid = d1.local_root_id;
        let sid = ScopeId::self_root(lrid);

        // Craft two legacy SelfOnly capsules sealed under both legacy epoch-0 KDF domains.
        let (sec, _, _) = d1
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        let legacy_local_seed =
            DeterministicScopeSeed::from_bytes(derive_key("mycelium-self-root-local", lrid.as_bytes()));
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(sec.as_bytes());
        ikm[32..].copy_from_slice(lrid.as_bytes());
        let legacy_rec_seed = DeterministicScopeSeed::from_bytes(blake3::derive_key(
            "mycelium-self-root-scope-secret",
            &*ikm,
        ));

        for (idx, legacy_seed) in [legacy_local_seed, legacy_rec_seed].into_iter().enumerate() {
            let mut legacy_mgr = ScopeRatchetManager::new();
            legacy_mgr.set_local_preimage_seed(d1.local_preimage_master_seed.to_caps_seed());
            let _ = legacy_mgr.init_deterministic_scope(*sid.as_bytes(), &legacy_seed, vec![*lrid.as_bytes()]);
            let eid = EntityId::from_raw_bytes([0x40 + idx as u8; 32]);
            let expected = format!("legacy-payload-{idx}");
            let (ct, env56) = legacy_mgr
                .seal_in_scope(
                    sid.as_bytes(),
                    eid.as_bytes(),
                    lrid.as_bytes(),
                    d1.local_peer_id.as_bytes(),
                    2_000 + idx as u64,
                    0,
                    expected.as_bytes(),
                )
                .unwrap();
            let mut cap = SpacetimeCapsule::new_live(
                *sid.as_bytes(),
                *eid.as_bytes(),
                [0u8; 16],
                2_000 + idx as u64,
                0,
                false,
                *lrid.as_bytes(),
                *d1.local_peer_id.as_bytes(),
                *blake3::hash(&ct).as_bytes(),
                ct,
                env56,
            )
            .with_policy(ScopePolicy::SelfOnly);

            let pt_inbound = d1.open_inbound_capsule_in_scope(&cap).unwrap();
            assert_eq!(pt_inbound.as_bytes(), expected.as_bytes());
            let opened_ext = d1.open_external_capsule_authenticated(&mut cap).unwrap().unwrap();
            assert_eq!(opened_ext.into_payload().as_bytes(), expected.as_bytes());
        }
    }

    #[test]
    fn sibling_manifest_merge_revoked_self_never_marks_anchor_dirty_and_preserves_friend_tickets() {
        use crate::LivePairTicket;
        let mut d1 = make_test_kernel("@constell-guard.myc");
        let _ = d1
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        let friend_peer = make_test_kernel("@friend-peer.myc");
        let friend_ticket = LivePairTicket {
            udp_addr: "127.0.0.1:41234".into(),
            peer_id: friend_peer.local_peer_id.as_bytes().to_vec(),
            handle: "@friend-peer.myc".into(),
            display_name: "Friend Peer".into(),
            ek_blake3_pin: vec![0x11; 32],
            invite_psk: vec![0x22; 32],
            candidates: Vec::new(),
            bridges: Vec::new(),
        };
        let friend_uri = PairTicketUri::from_ticket(&friend_ticket).unwrap();

        // Populate friend_ticket_uris and verify passing empty `&[]` retains cached tickets!
        let anchor1 = d1.build_identity_anchor(vec![friend_uri.clone()], &[friend_peer.local_root_id]);
        assert_eq!(anchor1.friend_ticket_uris, vec![friend_uri.clone()]);
        let anchor2 = d1.build_identity_anchor(Vec::new(), &[]);
        assert_eq!(
            anchor2.friend_ticket_uris,
            vec![friend_uri],
            "passing empty friend_tickets must retain cached standing friend tickets"
        );

        // Adopt identity onto d2, then d1 revokes d2; when d2 merges the manifest revoking d2,
        // d2 must NEVER mark its recovery anchor dirty!
        let mut d2 = make_test_kernel("@constell-d2.myc");
        let _ = d2
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        let (d2_manifest, _, _) = d2.adopt_recovered_identity(anchor2.clone(), None).unwrap();
        let mut cust_d2 = OscCustodyStore::default();
        let _ = d2.flush_recovery_anchor_if_dirty(&[], &mut cust_d2, &[], DeviceCount::ZERO, |_, _, _| None);
        assert!(!d2.is_anchor_dirty());

        let _ = d1.cache_and_merge_verified_manifest(&VerifiedDeviceManifest::verify(d2_manifest).unwrap());
        let (rev_manifest, _, _, _) = d1.revoke_device(d2.local_peer_id, Vec::new()).unwrap();
        let vm_rev = VerifiedDeviceManifest::verify(rev_manifest.clone()).unwrap();
        let (_, _, fx_on_revoked_d2) = d2.cache_and_merge_verified_manifest(&vm_rev);
        assert!(
            !fx_on_revoked_d2.refresh_recovery_anchor && !d2.is_anchor_dirty(),
            "revoked sibling device must never mark recovery anchor dirty"
        );

        // Atomic precondition check on adopt_recovered_identity: a revoked device attempting to adopt
        // must fail BEFORE mutating its original local_root_id!
        let mut rev_anchor = anchor2;
        let mut rev_cbor = Vec::new();
        ciborium::into_writer(&rev_manifest, &mut rev_cbor).unwrap();
        rev_anchor.device_manifest_cbor = OpaqueRecordPayload::from_vec(rev_cbor);
        let original_root = make_test_kernel("@orig-unmutated.myc");
        let mut target = original_root;
        target.local_peer_id = d2.local_peer_id;
        let pre_root = target.local_root_id;
        assert!(target.adopt_recovered_identity(rev_anchor, None).is_err());
        assert_eq!(target.local_root_id, pre_root, "failed adopt_recovered_identity must not mutate self");
    }

    #[test]
    fn wal_replay_applies_system_control_and_fast_forwards_ratchet_beyond_1024_steps() {
        let mut src = make_test_kernel("@wal-ff.myc");
        let scope = ScopeId::self_root(src.local_root_id);
        let eid = EntityId::from_raw_bytes([0x91; 32]);
        let mut last_wal = None;
        for step in 0..1_100u32 {
            let edit = if step == 0 { RecordEditKind::Genesis } else { RecordEditKind::Edit };
            let (_, _, _, mut fx) = src
                .execute_local_put(&PutRecordRequest {
                    scope_id: scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: edit,
                    policy: ScopePolicy::SelfOnly,
                    payload: OpaqueRecordPayload::from_vec(format!("step-{step}").into_bytes()),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .unwrap();
            last_wal = fx.wal_entries.pop();
        }
        // Build a fresh kernel sharing exact keys/pms/device_id and replay only the 1,100th WAL entry (delta = 1099 > 1024).
        let snap = src.export_persisted_vault(
            &OscCustodyStore::default(),
            Vec::new(),
            RelayClearPolicy::PreserveOrReplace,
            Vec::new(),
            Vec::new(),
        );
        let mut fresh_ratchets = ScopeRatchetManager::new();
        fresh_ratchets.set_local_preimage_seed(src.local_preimage_master_seed.to_caps_seed());
        let replay_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("walr").unwrap()).unwrap();
        let replay_vault = FabricVaultController::boot_daemon_only(&replay_dir, src.local_root_id).unwrap();
        let mut replayed = FabricCoreKernel::new_from_boot(
            CoreFabricBoot {
                vault_dir: replay_dir.clone(),
                temp_cleanup_dir: Some(replay_dir),
                vault: replay_vault,
                local_peer_id: src.local_peer_id,
                local_root_id: src.local_root_id,
                local_cap_rights: src.local_cap_rights,
                local_posture_tier: src.local_posture_tier,
                local_device_sig_vk: src.local_device_sig_vk.clone(),
                local_kem_pair: src.local_kem_pair.clone(),
                local_suite03_vk: src.local_suite03_vk.clone(),
                local_suite03_sk: src.local_suite03_sk.clone(),
                local_preimage_master_seed: src.local_preimage_master_seed.clone(),
                local_recovery_secret: None,
                local_backup_revision: src.local_backup_revision,
                local_handle: src.local_handle.clone(),
                local_device_manifest: src.local_device_manifest().clone(),
                peer_device_manifests: BTreeMap::new(),
                known_root_vks: HashMap::new(),
                known_root_kem_eks: BTreeMap::new(),
                scope_ratchets: fresh_ratchets,
                scope_commits: HashMap::new(),
                capsules: BTreeMap::new(),
                raw_plaintexts: BTreeMap::new(),
                hlc: HlcInstant::new(HlcPhysicalMs::new(1_000), HlcLogical::ZERO),
                causal_seq: CausalSeq::ZERO,
                records_revision: Arc::new(AtomicU64::new(0)),
                network_trust: Arc::new(EigenTrustNetworkPort::new(PrincipalId::from_device_id(src.local_peer_id))),
                trace_sink_slot: Arc::new(StdMutex::new(None)),
            },
            snap.core,
        );
        let _ = replayed.replay_wal_entry(last_wal.unwrap());
        let next_eid = EntityId::from_raw_bytes([0x92; 32]);
        let (_, post_replay_cap, _, _) = replayed
            .execute_local_put(&PutRecordRequest {
                scope_id: scope,
                entity_id: next_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"after-large-wal-gap"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .unwrap();
        let env = mycelium_caps::SenderRatchetEnvelope56::from_bytes(&post_replay_cap.auth_envelope_56);
        assert_eq!(env.ratchet_seq, 1_100, "WAL replay must fast-forward ratchet_seq past 1024-step deltas");
    }

    #[test]
    fn kernel_24mib_serialized_capsule_budget_prunes_tombstones_and_social_oldest_while_preserving_sovereign_anchors() {
        let mut k = make_test_kernel("@budget-24m.myc");
        let (rec_sec, _, _) = k
            .ensure_or_rotate_recovery_secret(RecoveryRotationPolicy::PreserveExisting)
            .unwrap();
        let (rec_scope, rec_seed) = ScopeId::self_recovery(&rec_sec);
        let _ = k.ensure_deterministic_scope(
            rec_scope,
            &DeterministicEpochSeed::from_raw_bytes(*rec_seed.as_bytes()),
            &[k.local_root_id],
        );

        // 1. Insert protected capsules FIRST (so they carry the OLDEST HLC timestamps in the kernel!):
        //    - `SelfOnly` sovereign profile/contact state in `ScopeId::self_root(local_root_id)`
        //    - `SystemControl` signed device manifest capsule
        //    - `ScopeId::self_recovery` encrypted identity recovery anchor capsule
        let self_scope = ScopeId::self_root(k.local_root_id);
        let self_eid_a = EntityId::from_raw_bytes([0x01; 32]);
        let self_eid_b = EntityId::from_raw_bytes([0x02; 32]);
        for (eid, payload) in [
            (self_eid_a, b"sovereign-self-contacts-tuple".as_slice()),
            (self_eid_b, b"sovereign-self-preferences-tuple".as_slice()),
        ] {
            let _ = k
                .execute_local_put(&PutRecordRequest {
                    scope_id: self_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::SelfOnly,
                    payload: OpaqueRecordPayload::from_slice(payload),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .expect("put SelfOnly protected record");
        }

        let sys_scope = ScopeId::system_control(k.local_root_id);
        let sys_eid = sysctrl_manifest_entity_id(k.local_root_id);
        let manifest_clone = k.local_device_manifest().clone();
        let _ = k
            .store_system_control_payload(
                k.local_root_id,
                sys_eid,
                &SystemControlPayload::DeviceManifest(manifest_clone),
            )
            .expect("store SystemControl manifest");

        let rec_eid = EntityId::from_raw_bytes([0x03; 32]);
        let _ = k
            .execute_local_put(&PutRecordRequest {
                scope_id: rec_scope,
                entity_id: rec_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::AuthorContacts1Hop,
                payload: OpaqueRecordPayload::from_slice(b"self-recovery-anchor-cbor"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .expect("put self_recovery anchor record");

        // 2. Insert 3 social records and immediately delete 2 of them into tombstones at aNEWER HLC
        //    than the first live social record, so we can verify tombstones are evicted BEFORE live
        //    social records regardless of HLC age!
        let social_scope = ScopeId::from_raw_bytes([0x55; 32]);
        let live_early_eid = EntityId::from_raw_bytes([0x10; 32]);
        let tomb_newer_eid_1 = EntityId::from_raw_bytes([0x11; 32]);
        let tomb_newer_eid_2 = EntityId::from_raw_bytes([0x12; 32]);
        let half_mib_payload = OpaqueRecordPayload::from_vec(vec![0x41; 512 * 1024]);
        for eid in [live_early_eid, tomb_newer_eid_1, tomb_newer_eid_2] {
            let _ = k
                .execute_local_put(&PutRecordRequest {
                    scope_id: social_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: half_mib_payload.clone(),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .unwrap();
        }
        for tomb_eid in [tomb_newer_eid_1, tomb_newer_eid_2] {
            let _ = k
                .execute_local_delete(
                    social_scope,
                    tomb_eid,
                    ParentFold::zero(),
                    ScopePolicy::AuthorContacts1Hop,
                )
                .unwrap();
            assert!(!k.raw_plaintexts().contains_key(&(social_scope, tomb_eid)));
            assert!(k.get_capsule(social_scope, tomb_eid).unwrap().header.is_tombstone());
        }

        // 3. Before streaming multi-MiB chunks, trigger an exact 350-byte budget overflow via
        //    `prune_capsules_to_budget` so freeing the two ~240 B newer-HLC tombstones satisfies
        //    `MAX_KERNEL_SERIALIZED_BUDGET_BYTES` FIRST while `live_early_eid` (512 KiB, older HLC) survives!
        let exact_tombstone_overflow = MAX_KERNEL_SERIALIZED_BUDGET_BYTES
            .saturating_sub(k.serialized_capsule_bytes)
            .saturating_add(350);
        k.prune_capsules_to_budget(None, CapsuleBudgetDelta::new(exact_tombstone_overflow));
        assert!(
            k.get_capsule(social_scope, tomb_newer_eid_1).is_none()
                && k.get_capsule(social_scope, tomb_newer_eid_2).is_none()
                && k.get_capsule(social_scope, live_early_eid).is_some(),
            "tombstones must be pruned before live social records even when tombstones have newer HLC"
        );

        // 4. Stream 20 social capsules each carrying ~800 KiB plaintext (~800 KiB ciphertext + ~800 KiB
        //    cached RAM plaintext => ~1.6 MiB serialized footprint per slot, ~32 MiB cumulative > 24 MiB!).
        let chunk_800k = OpaqueRecordPayload::from_vec(vec![0x5A; 800 * 1024]);
        let mut streamed_social_eids = Vec::new();

        for idx in 0..20u8 {
            let mut raw_eid = [0u8; 32];
            raw_eid[0] = 0x80;
            raw_eid[31] = idx;
            let eid = EntityId::from_raw_bytes(raw_eid);
            streamed_social_eids.push(eid);
            let policy = if idx % 2 == 0 {
                ScopePolicy::AuthorContacts1Hop
            } else {
                ScopePolicy::Contacts2HopFoaf
            };
            let _ = k
                .execute_local_put(&PutRecordRequest {
                    scope_id: social_scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: chunk_800k.clone(),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .expect("put 800 KiB social record within 24 MiB budget");

            // Invariant A: `serialized_capsule_bytes` NEVER exceeds `MAX_KERNEL_SERIALIZED_BUDGET_BYTES` (`24 MiB`),
            // and equals the exact sum of `slot_serialized_bytes` over all retained capsules!
            assert!(
                k.serialized_capsule_bytes <= MAX_KERNEL_SERIALIZED_BUDGET_BYTES,
                "serialized_capsule_bytes {} exceeded 24 MiB ceiling {}",
                k.serialized_capsule_bytes,
                MAX_KERNEL_SERIALIZED_BUDGET_BYTES
            );
            let recomputed_bytes: usize = k
                .capsules()
                .iter()
                .map(|(slot_k, cap)| slot_serialized_bytes(cap, k.raw_plaintexts().get(slot_k)))
                .sum();
            assert_eq!(
                k.serialized_capsule_bytes, recomputed_bytes,
                "serialized_capsule_bytes drifted from exact slot sum at step {idx}"
            );

            // Invariant B: `capsules` and `digest_index` remain 1:1 synchronized with zero dangling digests
            // or orphaned plaintexts!
            assert_eq!(k.digest_index().len(), k.capsules().len());
            for (&slot_k, cap) in k.capsules() {
                let d = CapsuleDigest::from_raw_bytes(cap.state_digest());
                assert_eq!(k.digest_index().get(&d), Some(&slot_k));
                if cap.header.is_tombstone() || cap.policy == ScopePolicy::SystemControl {
                    assert!(!k.raw_plaintexts().contains_key(&slot_k));
                } else {
                    assert!(k.raw_plaintexts().contains_key(&slot_k));
                }
            }
            for slot_k in k.raw_plaintexts().keys() {
                assert!(k.capsules().contains_key(slot_k));
            }
        }

        // Invariant C: ALL sovereign `SelfOnly`, `SystemControl`, and `ScopeId::self_recovery` anchor
        // capsules MUST survive untouched despite having the oldest HLC timestamps in the vault!
        assert!(k.get_capsule(self_scope, self_eid_a).is_some(), "SelfOnly contacts capsule must be preserved");
        assert!(k.get_capsule(self_scope, self_eid_b).is_some(), "SelfOnly preferences capsule must be preserved");
        assert!(k.get_capsule(sys_scope, sys_eid).is_some(), "SystemControl manifest capsule must be preserved");
        assert!(k.get_capsule(rec_scope, rec_eid).is_some(), "self_recovery anchor capsule must be preserved");

        // Invariant D: Oldest unpinned social capsules were pruned monotonically while newest social capsules remain!
        assert!(k.get_capsule(social_scope, live_early_eid).is_none());
        assert!(k.get_capsule(social_scope, streamed_social_eids[0]).is_none());
        assert!(k.get_capsule(social_scope, *streamed_social_eids.last().unwrap()).is_some());
    }

    #[test]
    fn kernel_remove_slot_zeroize_modes_and_silent_indictment_purge_emit_zero_ui_events() {
        use crate::mycblob::MycblobStreamer;

        let mut k = make_test_kernel("@indict-zero.myc");
        let scope = ScopeId::from_raw_bytes([0x62; 32]);
        let eid_retain = EntityId::from_raw_bytes([0x21; 32]);
        let eid_zeroize = EntityId::from_raw_bytes([0x22; 32]);
        let eid_by_entity = EntityId::from_raw_bytes([0x23; 32]);
        let eid_by_bao = EntityId::from_raw_bytes([0x24; 32]);
        let eid_innocent = EntityId::from_raw_bytes([0x25; 32]);

        for (eid, body) in [
            (eid_retain, b"retain-metadata-mode".as_slice()),
            (eid_zeroize, b"zeroize-secrets-mode".as_slice()),
            (eid_by_entity, b"indicted-by-entity-id".as_slice()),
            (eid_by_bao, b"indicted-by-bao-root".as_slice()),
            (eid_innocent, b"innocent-bystander-post".as_slice()),
        ] {
            let _ = k
                .execute_local_put(&PutRecordRequest {
                    scope_id: scope,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: OpaqueRecordPayload::from_slice(body),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .unwrap();
        }

        // 1. Direct `remove_capsule_slot_1to1` comparison:
        //    - `RetainMetadataOnly` removes from maps & updates byte accounting without mutating returned struct into tombstone.
        //    - `ZeroizeSecrets` zeroizes ciphertext, converts returned capsule into tombstone, and zeroizes RAM plaintext.
        let removed_retain = k
            .remove_capsule_slot_1to1((scope, eid_retain), CapsuleZeroizeMode::RetainMetadataOnly)
            .expect("remove retain slot");
        assert!(!removed_retain.header.is_tombstone());
        assert!(!removed_retain.encrypted_payload.is_empty());
        assert!(!k.capsules().contains_key(&(scope, eid_retain)));
        assert!(!k.raw_plaintexts().contains_key(&(scope, eid_retain)));

        let removed_zero = k
            .remove_capsule_slot_1to1((scope, eid_zeroize), CapsuleZeroizeMode::ZeroizeSecrets)
            .expect("remove zeroize slot");
        assert!(removed_zero.header.is_tombstone());
        assert!(removed_zero.encrypted_payload.is_empty());
        assert_eq!(removed_zero.auth_envelope_56, [0u8; 56]);
        assert!(!k.capsules().contains_key(&(scope, eid_zeroize)));
        assert!(!k.raw_plaintexts().contains_key(&(scope, eid_zeroize)));

        // 2. Tag `eid_by_bao` with a distinct non-zero `bao_payload_root`, keep a clone of both indicted
        //    capsules for re-admission rejection checks, and execute `silent_indictment_purge`.
        let indicted_bao = super::super::types::BaoRoot::from_raw_bytes([0xE7; 32]);
        let old_bao_digest = CapsuleDigest::from_raw_bytes(k.get_capsule(scope, eid_by_bao).unwrap().state_digest());
        k.digest_index.remove(&old_bao_digest);
        k.capsules.get_mut(&(scope, eid_by_bao)).unwrap().bao_payload_root = indicted_bao.into_bytes();
        let new_bao_digest = CapsuleDigest::from_raw_bytes(k.get_capsule(scope, eid_by_bao).unwrap().state_digest());
        k.digest_index.insert(new_bao_digest, (scope, eid_by_bao));

        let replay_entity_cap = k.get_capsule(scope, eid_by_entity).unwrap().clone();
        let replay_bao_cap = k.get_capsule(scope, eid_by_bao).unwrap().clone();

        // Empty indictment purge is a no-op with 0 events and 0 WAL entries.
        let (zero_cnt, zero_fx) = k.silent_indictment_purge(&IndictmentSilentPurge::new(Vec::new(), Vec::new()));
        assert_eq!(zero_cnt, RecordCount::ZERO);
        assert!(zero_fx.fabric_events.is_empty());
        assert!(zero_fx.wal_entries.is_empty());

        let (evicted_cnt, purge_fx) = k.silent_indictment_purge(&IndictmentSilentPurge::new(
            vec![eid_by_entity],
            vec![indicted_bao],
        ));
        assert_eq!(evicted_cnt, RecordCount::new(2));
        assert!(
            purge_fx.fabric_events.is_empty(),
            "silent_indictment_purge MUST emit zero UI/Fabric notifications"
        );
        assert_eq!(purge_fx.wal_entries.len(), 1);
        assert!(matches!(purge_fx.wal_entries[0], FabricWalEntry::IndictmentSilentPurge { .. }));

        assert!(k.get_capsule(scope, eid_by_entity).is_none());
        assert!(k.get_capsule(scope, eid_by_bao).is_none());
        assert!(k.get_capsule(scope, eid_innocent).is_some());
        assert_eq!(k.digest_index().len(), k.capsules().len());

        // 3. Anti-resurrection invariant: indicted capsules are rejected across `open_inbound_capsule_in_scope`,
        //    `authorize_and_store_trusted_capsule`, `authorize_capsule_for_peer`, AND `replay_wal_and_purge_indicted`!
        assert!(k.open_inbound_capsule_in_scope(&replay_entity_cap).is_err());
        assert!(k.open_inbound_capsule_in_scope(&replay_bao_cap).is_err());
        let (stored_ent, _, _) = k.authorize_and_store_trusted_capsule(
            replay_entity_cap.clone(),
            Some(OpaqueRecordPayload::from_slice(b"resurrect-attempt-1")),
            PurgeCheckPolicy::EnforcePurgeFilter,
        );
        assert!(!stored_ent);
        let (stored_bao, _, _) = k.authorize_and_store_trusted_capsule(
            replay_bao_cap.clone(),
            Some(OpaqueRecordPayload::from_slice(b"resurrect-attempt-2")),
            PurgeCheckPolicy::BypassForSystemControl,
        );
        assert!(!stored_bao, "indicted BaoRoot must fail closed even under BypassForSystemControl");

        let mut custody = OscCustodyStore::default();
        let mut transfer = BaoTransferEngine::new();
        let blobs = MycblobStreamer::with_capacitance_budget(2 * 1024 * 1024);
        let _ = k.replay_wal_and_purge_indicted(
            vec![
                FabricWalEntry::UpsertCapsule {
                    scope_id: scope,
                    entity_id: eid_by_entity,
                    capsule: replay_entity_cap,
                    plaintext: Some(OpaqueRecordPayload::from_slice(b"wal-resurrect-1")),
                },
                FabricWalEntry::UpsertCapsule {
                    scope_id: scope,
                    entity_id: eid_by_bao,
                    capsule: replay_bao_cap,
                    plaintext: Some(OpaqueRecordPayload::from_slice(b"wal-resurrect-2")),
                },
            ],
            &mut custody,
            &mut transfer,
            &blobs,
        );
        assert!(k.get_capsule(scope, eid_by_entity).is_none());
        assert!(k.get_capsule(scope, eid_by_bao).is_none());
        assert!(k.get_capsule(scope, eid_innocent).is_some());
    }

    #[test]
    fn kernel_local_board_opt_out_purges_proximity_records_and_tier3_slash_severs_constellation_limbs() {
        use crate::LivePairTicket;

        let mut k = make_test_kernel("@board-tier3.myc");
        let local_scope = ScopeId::local_board();
        let prox_eid = EntityId::from_raw_bytes([0x71; 32]);
        let social_scope = ScopeId::from_raw_bytes([0x72; 32]);
        let social_eid = EntityId::from_raw_bytes([0x73; 32]);

        // 1. Default participation is `LocalBoardOptIn::OPTED_IN`; opting out (`OPTED_OUT`) zeroizes the
        //    island AEAD key, blocks local writes to `ProximityIsland`, and denies plaintext materialization
        //    while allowing blind custody relay!
        assert!(k.local_board_opted_in().is_opted_in());
        let _ = k.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT);
        assert!(!k.local_board_opted_in().is_opted_in());
        assert_eq!(
            k.evaluate_local_board_materialization(&ScopePolicy::ProximityIsland, ActorModerationState::Allowed),
            (false, true)
        );
        assert!(
            k.execute_local_put(&PutRecordRequest {
                scope_id: local_scope,
                entity_id: prox_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ProximityIsland,
                payload: OpaqueRecordPayload::from_slice(b"must-fail-before-opt-in"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .is_err()
        );
        // `ProximityBlindCustody` is strictly carrier-only even when opted in!
        let fx_in = k.set_local_board_opted_in(LocalBoardOptIn::OPTED_IN);
        assert!(k.local_board_opted_in().is_opted_in());
        assert!(k.local_island_aead_key().is_some());
        assert!(matches!(fx_in.wal_entries.as_slice(), [FabricWalEntry::LocalBoardOptIn(LocalBoardOptIn::OPTED_IN)]));
        assert!(
            k.execute_local_put(&PutRecordRequest {
                scope_id: local_scope,
                entity_id: prox_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ProximityBlindCustody,
                payload: OpaqueRecordPayload::from_slice(b"carrier-only-never-materialized"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .is_err()
        );

        // 2. While opted in, materialize both a `ProximityIsland` post and an `AuthorContacts1Hop` post,
        //    then opt out -> `local_island_aead_key` is dropped/zeroized and `ProximityIsland` capsules are purged,
        //    while `AuthorContacts1Hop` capsules survive untouched!
        let _ = k
            .execute_local_put(&PutRecordRequest {
                scope_id: local_scope,
                entity_id: prox_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::ProximityIsland,
                payload: OpaqueRecordPayload::from_slice(b"ephemeral-plaza-note"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .expect("write ProximityIsland record while opted in");
        let _ = k
            .execute_local_put(&PutRecordRequest {
                scope_id: social_scope,
                entity_id: social_eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::AuthorContacts1Hop,
                payload: OpaqueRecordPayload::from_slice(b"standing-social-post"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .expect("write standing social post");
        assert!(k.get_capsule(local_scope, prox_eid).is_some());

        let fx_out = k.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT);
        assert!(!k.local_board_opted_in().is_opted_in());
        assert!(k.local_island_aead_key().is_none());
        assert!(fx_out.dirty_rateless.is_all());
        assert!(k.get_capsule(local_scope, prox_eid).is_none());
        assert!(k.get_capsule(social_scope, social_eid).is_some());

        // 3. Tier-3 global indictment slash severs an accused principal AND all of its constellation
        //    device limbs (both from `peer_device_manifests` and `extra_known_devices`), prunes cached
        //    friend tickets belonging to the accused constellation, and refuses self-revocation!
        let accused_kern = make_test_kernel("@accused-actor.myc");
        let accused_rid = accused_kern.local_root_id;
        let accused_dev_1 = accused_kern.local_peer_id;
        let accused_dev_2 = DeviceId::from_raw_bytes([0xAD; 32]);
        let vm_accused = VerifiedDeviceManifest::verify(accused_kern.local_device_manifest().clone()).unwrap();
        let _ = k.cache_and_merge_verified_manifest(&vm_accused);

        let accused_ticket = LivePairTicket {
            udp_addr: "198.51.100.88:42819".into(),
            peer_id: accused_dev_1.as_bytes().to_vec(),
            handle: "@accused-actor.myc".into(),
            display_name: "Accused".into(),
            ek_blake3_pin: vec![0x33; 32],
            invite_psk: vec![0x44; 32],
            candidates: Vec::new(),
            bridges: Vec::new(),
        };
        let accused_uri = PairTicketUri::from_ticket(&accused_ticket).unwrap();
        let _ = k.merge_recovered_friend_tickets(std::slice::from_ref(&accused_uri));

        let mut extra_devs = BTreeMap::new();
        extra_devs.insert(accused_rid, vec![accused_dev_2]);
        let voucher_rid = RootId::from_raw_bytes([0xB7; 32]);
        let vouchers = VoucherChain::new(vec![voucher_rid]);
        let (_slashed_cnt, severed_devs, slash_fx) =
            k.apply_tier3_indictment_slash_with_devices(accused_rid, &vouchers, &extra_devs);
        assert!(severed_devs.contains(&accused_dev_1));
        assert!(severed_devs.contains(&accused_dev_2));
        assert!(k.is_revoked_root(accused_rid));
        assert!(k.is_revoked_root(RootId::from_raw_bytes(*accused_dev_1.as_bytes())));
        assert!(k.is_revoked_root(RootId::from_raw_bytes(*accused_dev_2.as_bytes())));
        assert!(slash_fx.dirty_rateless.is_all());

        // Self-targeted Tier-3 slash attempt MUST NEVER mark `local_root_id` as revoked!
        let local_rid = k.local_root_id;
        let _ = k.apply_tier3_indictment_slash_with_devices(
            local_rid,
            &VoucherChain::new(Vec::new()),
            &BTreeMap::new(),
        );
        assert!(!k.is_revoked_root(local_rid));
    }

    #[test]
    fn kernel_offline_manifest_presence_suppresses_recovered_ghost_identities_and_merges_multi_limb_counts() {
        let mut observer = make_test_kernel("@observer.myc");
        let mut alice_old = make_test_kernel("@alice-old.myc");
        let alice_new = make_test_kernel("@alice-new.myc");
        let bob_offline = make_test_kernel("@bob-offline.myc");

        // Provision a second limb onto `bob_offline`'s constellation so `bob_offline` has 2 active devices.
        let (_, d2_vk, d2_sk) = generate_device_transport_keys().unwrap();
        let (d2_ek, _) = Suite03MlKem1024MlDsa87.kem_keygen(&[0xB2; 64]).unwrap();
        let d2_id = DeviceId::from_raw_bytes(*blake3::hash(d2_vk.as_bytes()).as_bytes());
        let bob_m2 = sign_provisioned_device_manifest(
            bob_offline.local_root_id,
            CapabilityRights::primary_device(),
            AttestationPosture::hardware_tee(),
            &bob_offline.local_suite03_vk,
            &bob_offline.local_suite03_sk,
            &bob_offline.local_preimage_master_seed,
            bob_offline.local_device_manifest(),
            ProvisionDeviceRequest {
                device_id: d2_id,
                device_sig_vk: d2_vk,
                static_kem_ek: MlKemEncapsKey::try_from_vec(d2_ek).unwrap(),
                label: DeviceLabel::try_from_str("Bob Tablet").unwrap(),
                cap_rights: CapabilityRights::restricted_device(),
                posture_tier: AttestationPosture::unattested_software(),
            },
            HlcPhysicalMs::new(5_000),
        )
        .unwrap();
        let _ = (&d2_sk, &mut alice_old);

        let _ = observer.cache_and_merge_verified_manifest(
            &VerifiedDeviceManifest::verify(alice_old.local_device_manifest().clone()).unwrap(),
        );
        let _ = observer.cache_and_merge_verified_manifest(&VerifiedDeviceManifest::verify(bob_m2).unwrap());

        // Suppose `alice_old`'s hardware device (`alice_old.local_peer_id`) is now online and signed into
        // `alice_new.local_root_id` (post-recovery / identity supersession).
        let mut presence = BTreeMap::new();
        presence.insert(
            alice_new.local_root_id,
            PrincipalPresence {
                root_id: alice_new.local_root_id,
                primary_device_id: alice_old.local_peer_id,
                device_ids: vec![alice_old.local_peer_id],
                sig_vk: alice_new.local_suite03_vk.clone(),
                udp_addr: EndpointSpec::try_from_str("198.51.100.12:42819").unwrap(),
                online: OnlineStatus::Online,
                mode: PairModeKind::StandingContact,
                revocation: RevocationStatus::Active,
                active_device_count: DeviceCount::new(1),
                active_contact_roots: Vec::new(),
                mbml_ratio_q16: MbmlRatioQ16::new(65_536),
                display_name_hint: super::super::types::DisplayNameHint::from_untrusted_opt("Alice New"),
            },
        );

        let mut contact_roots = HashMap::new();
        contact_roots.insert(bob_offline.local_root_id, vec![observer.local_root_id]);
        observer.hydrate_offline_manifest_presence(&mut presence, &contact_roots, &HashMap::new(), None, None);

        assert!(
            !presence.contains_key(&alice_old.local_root_id),
            "superseded offline identity whose hardware limbs belong to an online principal must not appear as ghost presence"
        );
        let bob_p = presence
            .get(&bob_offline.local_root_id)
            .expect("multi-limb offline principal must hydrate from cached VerifiedDeviceManifest");
        assert!(!bob_p.online.is_online());
        assert_eq!(bob_p.active_device_count, DeviceCount::new(2));
        assert_eq!(bob_p.device_ids.len(), 2);
        assert_eq!(bob_p.active_contact_roots, vec![observer.local_root_id]);
    }
}
