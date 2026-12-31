// SPDX-License-Identifier: AGPL-3.0-or-later
//! Application-Blind `SpacetimeBackend` Port & Shared Vault/Blob Primitives.

#![allow(clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use mycelium_caps::{
    EpochTag8, ScopeRatchetManager, SignedScopeEpochCommit, compute_device_scope_preimage_anchor,
};
use mycelium_crypto::pseudonym::{
    LocalFloodSlash, LocalPseudonymSeal, PseudonymPrincipalId, RlnBurstWindow, RlnShare,
};
use mycelium_crypto::{
    CryptoSubstrate, Suite03MlKem1024MlDsa87, derive_key, xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt,
};
use mycelium_data::{
    EntangledHlc, L2_CAP_BLE5_EXT_ADV, L2_CAP_LINK_UNICAST, L2_CAP_WIFI_AWARE_NAN, L2CustodyBeacon64, ScopePolicy,
    SketchCell, SpacetimeCapsule,
};
use mycelium_trust::{DampCert, EigenTrustEngine, EigenTrustSnapshot, Standing};
use mycelium_vault::{
    ChainedAeadWal, ReplayedWalToken, SealedDaemonBlob, Zone0Enclave, Zone1Db, Zone2Cas, Zone3DaemonStore,
    generate_weekly_inbox_keypair_from_seed, inbox_epoch_week,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use zeroize::{Zeroize, Zeroizing};

use super::trace::FabricTraceSink;
use super::types::{
    AckedCustodyRecord, ApkBinaryBytes, ApkSeederRole, ApkVersionCode, AppStatePlaintext, AppVisibility, AssetFilename,
    AttestationPosture, AuthorDirectoryQuery, BackupPassphrase, BackupPresence, BackupRevision, BaoRoot, BlobAad,
    BlobPlaintext, BurdenEwmaBps, ByteCount, CapabilityRights, CapsuleDigest, CasCid, CertSha256, ClockOffsetMs,
    ClockSkewMs, ConductanceQ16, CouncilVerifyingKeys, CustodyAckTracking, DeterministicEpochSeed, DeviceCount, DeviceId,
    DeviceLabel, DisplayName, DisplayNameHint, DropTag, DurationMs, EigenTrustQ32, ElapsedSecs, EndpointSpec, EntityId,
    EpochNum, EpochTag, ExplicitScopeChanged, FabricHandle, HandoverDisposition, HlcInstant, HlcLogical, HlcPhysicalMs,
    HttpRangeHeader, InboundInviteQuarantine, IndictmentSilentPurge, InfraCapabilityHeld, InstallConsent, InvitePsk32,
    KdfDomain, KeyImage32, LocalBoardOptIn, LocalIpList, MagicHeader4, ManifestEpoch, MbmlRatioQ16, MimeType,
    MlDsaSigningKey, MlDsaVerifyingKey, MlKemDecapsKey, MlKemEncapsKey, MulticastPermission, MycblobUriString,
    NetworkHandoverMode, Nonce16, Nonce24, NullifierPreimage, OnlineStatus, OpaqueRecordPayload, OscCloakKey, OscDetectKey,
    OscPairSecret, PairModeKind, PairTicketUri, ParentFold, PeerCount, PersistMode, PreimageMasterSeed, PrincipalId,
    ProfileBio, ProfileImageBytes, ProfileRevision, ProximityConductanceQ16, PurgeDisposition, RadarTimestampMs,
    RecordCount, RecordEditKind, RecoveryCode, RecoveryRotationPolicy, RecoverySecret, RelayClearPolicy, RetentionSecs,
    RevocationStatus, RootId, RttMs, ScopeId, SealedCiphertext, SeptalAtpCount, SprayQuota, StateNamespace,
    StewardCosignerCount, StewardCount, TableSlotCap, UlaIpv6Addr, UnicastPort, UnixSecs, VaultAeadKey, VaultDirPath, VaultFileName,
    VaultFilePath, VaultLockStatus, VaultPassphrase, VerifiedDeviceManifest, VoucherChain, WalBaseDigest, WalByteCount,
    WalEntrySlice, WalFrameCount, WalKeyDomain, WorkKib, ZoneOnlineStatus, derive_inbox_seed_64,
    generate_device_transport_keys, generate_suite03_identity_keys,
};
use crate::apk_updater::{
    APK_BAO_CHUNK_GROUP_BYTES, ApkDownloadProgress, ApkEquivocationProof, ApkReleaseManifest, ApkWitnessAttestation,
    PeerTrustLineage, write_bytes_atomic_sync,
};
use crate::constellation::{
    ConstellationDeviceEntry, SignedDeviceManifest, compress_myz9_zeroizing, decompress_myz9_zeroizing,
};
use crate::error::UiError;
use crate::transport::{
    ConnectedPeerInfo, InboundMeshEvent, LiveMeshEngine, LivePairTicket, MeshSyncFrame, SignedDhtAuthorRecord,
    derive_static_kem_seed_from_sig_sk,
};
use crate::mycblob::{MycblobResponse, MycblobStreamer};
use crate::transport_port::{BoxFuture, CapsuleTransport};
use crate::verified_kernels::{
    MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES, compute_custody_aperture_k, select_cloaked_dyadic_tier_bytes,
};

/// Re-export of [`InboundMeshEvent`] for backend-agnostic transport adapters.
pub type FabricInboundEvent = InboundMeshEvent;

/// Opaque decrypted record stored and replicated by any [`SpacetimeBackend`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricRecord {
    pub scope_id: ScopeId,
    pub entity_id: EntityId,
    pub parent_fold: ParentFold,
    pub hlc: HlcInstant,
    pub is_tombstone: bool,
    pub is_edited: bool,
    pub author_root_id: RootId,
    pub sender_device_id: DeviceId,
    pub policy: ScopePolicy,
    pub payload: OpaqueRecordPayload,
}

/// Canonical alias for [`FabricRecord`] across orthogonal fabric ports and typestates.
pub type SpacetimeRecord = FabricRecord;

// ---------------------------------------------------------------------------
// Orthogonal Backend Ports: Clock, CAS Blob Store, and Crash-Safe Durability
// ---------------------------------------------------------------------------

/// Narrow algebraic port for causal spacetime clocks (`EntangledHlc` + radar offset).
pub trait SpacetimeClockPort: Send + Sync {
    /// Advances and returns a strictly monotonic local [`HlcInstant`].
    fn now_hlc(&self) -> HlcInstant;

    /// Observes a remote peer's [`HlcInstant`] with an RTT sample in milliseconds,
    /// returning the updated strictly causal local [`HlcInstant`].
    fn observe_peer_hlc(&self, remote: HlcInstant, rtt_ms: RttMs) -> HlcInstant;

    /// Returns the current proper physical Unix timestamp in seconds.
    fn physical_unix_s(&self) -> UnixSecs;
}

/// Live [`SpacetimeClockPort`] adapter wrapping `Mutex<EntangledHlc>`.
#[derive(Debug)]
pub struct EntangledClockPort {
    clock: StdMutex<EntangledHlc>,
}

impl Default for EntangledClockPort {
    fn default() -> Self {
        Self::new()
    }
}

impl EntangledClockPort {
    /// Creates a new [`EntangledClockPort`] seeded from the current wall clock.
    #[must_use]
    pub fn new() -> Self {
        Self { clock: StdMutex::new(EntangledHlc::new(now_unix_ms().get(), 0)) }
    }

    /// Creates an [`EntangledClockPort`] seeded from an existing [`HlcInstant`].
    #[must_use]
    pub const fn from_hlc(hlc: HlcInstant) -> Self {
        Self { clock: StdMutex::new(EntangledHlc::new(hlc.physical.get(), hlc.logical.get())) }
    }

    /// Updates the bounded Einstein–Poincaré radar offset in milliseconds.
    pub fn set_radar_offset_ms(&self, offset_ms: ClockOffsetMs) {
        if let Ok(mut g) = self.clock.lock() {
            g.set_radar_offset_ms(offset_ms.get());
        }
    }

    /// Sets simulated clock skew in milliseconds for deterministic tests.
    pub fn set_simulated_skew_ms(&self, skew_ms: ClockSkewMs) {
        if let Ok(mut g) = self.clock.lock() {
            g.set_simulated_skew_ms(skew_ms.get());
        }
    }

    /// Ingests a radar RTT sample `(t1_ms, t3_ms, hold_ms, t4_ms)` into the clock.
    #[must_use]
    pub fn observe_radar_sample(
        &self, t1_ms: RadarTimestampMs, t3_ms: RadarTimestampMs, hold_ms: DurationMs, t4_ms: RadarTimestampMs,
    ) -> Option<(ClockOffsetMs, DurationMs)> {
        self.clock
            .lock()
            .ok()
            .and_then(|mut g| g.observe_radar_sample(t1_ms.get(), t3_ms.get(), hold_ms.get(), t4_ms.get()))
            .map(|(off, rtt)| (ClockOffsetMs::new(off), DurationMs::new(rtt)))
    }

    /// Returns a non-mutating snapshot of the current [`HlcInstant`].
    #[must_use]
    pub fn snapshot_hlc(&self) -> HlcInstant {
        self.clock.lock().map_or(HlcInstant::zero(), |g| {
            let (p, l) = g.current();
            HlcInstant::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
        })
    }
}

impl SpacetimeClockPort for EntangledClockPort {
    fn now_hlc(&self) -> HlcInstant {
        let wall_ms = now_unix_ms().get();
        let (p, l) = self.clock.lock().map_or((wall_ms, 0), |mut g| g.tick_local(wall_ms));
        HlcInstant::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
    }

    fn observe_peer_hlc(&self, remote: HlcInstant, rtt_ms: RttMs) -> HlcInstant {
        let wall_ms = now_unix_ms().get();
        let (p, l) =
            self.clock.lock().map_or((wall_ms.max(remote.physical.get()), remote.logical.get().saturating_add(1)), |mut g| {
                g.observe_remote(wall_ms, remote.physical.get(), remote.logical.get(), rtt_ms.get())
            });
        HlcInstant::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
    }

    fn physical_unix_s(&self) -> UnixSecs {
        let wall_ms = now_unix_ms().get();
        let proper_ms = self.clock.lock().map_or(wall_ms, |g| g.proper_time_ms(wall_ms));
        UnixSecs::new(proper_ms / 1000)
    }
}

/// Narrow content-addressed blob storage port (`cas_store`: `CasCid -> SealedBlob`).
pub trait CasStorePort: Send + Sync {
    /// Seals and stores `plaintext` under `mime`, returning its content-addressed `(CasCid, BaoRoot)`.
    fn put_cas_blob(&self, mime: &MimeType, plaintext: &BlobPlaintext) -> Result<(CasCid, BaoRoot), UiError>;

    /// Fetches and verifies the blob stored at `cid`, if present.
    fn get_cas_blob(&self, cid: CasCid) -> Result<Option<(MimeType, Arc<[u8]>, BaoRoot)>, UiError>;

    /// Returns `true` if `cid` is present in the CAS store.
    fn has_cas_blob(&self, cid: CasCid) -> bool;

    /// Deletes `cid` from the CAS store.
    fn delete_cas_blob(&self, cid: CasCid) -> Result<(), UiError>;
}

impl CasStorePort for MycblobStreamer {
    fn put_cas_blob(&self, mime: &MimeType, plaintext: &BlobPlaintext) -> Result<(CasCid, BaoRoot), UiError> {
        let (cid, bao) = MycblobStreamer::put_cas_blob(self, mime.as_str(), plaintext.as_bytes())?;
        Ok((CasCid::from_raw_bytes(cid), BaoRoot::from_raw_bytes(bao)))
    }

    fn get_cas_blob(&self, cid: CasCid) -> Result<Option<(MimeType, Arc<[u8]>, BaoRoot)>, UiError> {
        match MycblobStreamer::get_cas_blob(self, cid.as_bytes())? {
            Some((mime, bytes, bao)) => Ok(Some((MimeType::try_from_str(&mime)?, bytes, BaoRoot::from_raw_bytes(bao)))),
            None => Ok(None),
        }
    }

    fn has_cas_blob(&self, cid: CasCid) -> bool {
        MycblobStreamer::has_cas_blob(self, cid.as_bytes())
    }

    fn delete_cas_blob(&self, cid: CasCid) -> Result<(), UiError> {
        MycblobStreamer::delete_cas_blob(self, cid.as_bytes())
    }
}

/// Narrow crash-safe WAL + checkpoint durability port (`ChainedAeadWal` + `.mycenc`).
pub trait DurabilityPort: Send + Sync {
    /// Appends a single opaque CBOR WAL frame. Returns `Ok(true)` if checkpoint compaction is advised.
    fn append_wal_frame(&self, frame_bytes: WalEntrySlice<'_>) -> Result<bool, UiError>;

    /// Appends a batch of opaque CBOR WAL frames. Returns `Ok(true)` if checkpoint compaction is advised.
    fn append_wal_batch(&self, frames: &[Zeroizing<Vec<u8>>]) -> Result<bool, UiError> {
        let mut needs_compact = false;
        for frame in frames {
            needs_compact |= self.append_wal_frame(WalEntrySlice::new(frame.as_slice()))?;
        }
        Ok(needs_compact)
    }

    /// Drops any open WAL handle before writing a new checkpoint file.
    fn close_for_checkpoint(&self) {}

    /// Resets/rotates the WAL anchored to a newly persisted checkpoint `checkpoint_digest`.
    fn reset_for_checkpoint(&self, checkpoint_digest: WalBaseDigest) -> Result<(), UiError>;

    /// Returns `true` if the WAL currently recommends checkpoint compaction.
    fn should_compact(&self) -> bool;
}

enum WalPortState {
    Open(ChainedAeadWal),
    Poisoned(String),
}

/// Concrete [`DurabilityPort`] backed by `mycelium_vault::ChainedAeadWal`.
pub struct ChainedWalDurabilityPort {
    wal_path: VaultFilePath,
    wal_key: Zeroizing<[u8; 32]>,
    wal: StdMutex<WalPortState>,
}

impl std::fmt::Debug for ChainedWalDurabilityPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_open_wal = self.wal.lock().is_ok_and(|g| {
            matches!(&*g, WalPortState::Open(w) if !w.is_poisoned())
        });
        f.debug_struct("ChainedWalDurabilityPort")
            .field("wal_path", &self.wal_path)
            .field("has_open_wal", &has_open_wal)
            .finish_non_exhaustive()
    }
}

impl ChainedWalDurabilityPort {
    /// Wraps an optionally opened [`ChainedAeadWal`] together with its path and AEAD key.
    #[must_use]
    pub fn from_wal(wal_path: VaultFilePath, wal_key: Zeroizing<[u8; 32]>, wal: Option<ChainedAeadWal>) -> Self {
        let state = match wal {
            Some(w) if w.is_poisoned() => WalPortState::Poisoned("WAL handle poisoned".into()),
            Some(w) => WalPortState::Open(w),
            None => WalPortState::Poisoned("WAL handle uninitialized; checkpoint required".into()),
        };
        Self { wal_path, wal_key, wal: StdMutex::new(state) }
    }

    /// Opens a verified [`ReplayedWalToken`] directly for appending.
    pub fn open_replayed(
        wal_path: VaultFilePath, wal_key: Zeroizing<[u8; 32]>, token: ReplayedWalToken,
    ) -> Result<Self, UiError> {
        let wal = ChainedAeadWal::open_replayed(token)?;
        Ok(Self::from_wal(wal_path, wal_key, Some(wal)))
    }

    /// Opens an existing WAL for appending anchored at `base_digest`.
    pub fn open_for_append(
        wal_path: VaultFilePath, wal_key: Zeroizing<[u8; 32]>, base_digest: WalBaseDigest, replayed_count: WalFrameCount,
        replayed_bytes: WalByteCount,
    ) -> Result<Self, UiError> {
        let wal = ChainedAeadWal::open_for_append(
            wal_path.as_path(),
            &wal_key,
            base_digest.as_bytes(),
            replayed_count.get(),
            replayed_bytes.get(),
        )?;
        Ok(Self::from_wal(wal_path, wal_key, Some(wal)))
    }

    /// Resets/creates a fresh WAL anchored at `base_digest`.
    pub fn reset_new(wal_path: VaultFilePath, wal_key: Zeroizing<[u8; 32]>, base_digest: WalBaseDigest) -> Result<Self, UiError> {
        let wal = ChainedAeadWal::reset_for_new_checkpoint(wal_path.as_path(), &wal_key, base_digest.as_bytes())?;
        Ok(Self::from_wal(wal_path, wal_key, Some(wal)))
    }

    /// Returns `true` iff this durability port is currently closed or poisoned.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.wal.lock().map_or(true, |g| match &*g {
            WalPortState::Open(w) => w.is_poisoned(),
            WalPortState::Poisoned(_) => true,
        })
    }
}

impl DurabilityPort for ChainedWalDurabilityPort {
    fn append_wal_frame(&self, frame_bytes: WalEntrySlice<'_>) -> Result<bool, UiError> {
        let mut g = self.wal.lock().map_err(|_| UiError::LiveMesh("WAL durability mutex poisoned".into()))?;
        match &mut *g {
            WalPortState::Open(wal) => {
                if wal.is_poisoned() {
                    let msg = "WAL handle poisoned after failed I/O".to_string();
                    *g = WalPortState::Poisoned(msg.clone());
                    return Err(UiError::LiveMesh(msg));
                }
                match wal.append_frame(frame_bytes.as_bytes()) {
                    Ok(needs_compact) => Ok(needs_compact),
                    Err(err) => {
                        if wal.is_poisoned() {
                            *g = WalPortState::Poisoned(format!("WAL handle poisoned: {err}"));
                        }
                        Err(err.into())
                    }
                }
            }
            WalPortState::Poisoned(reason) => Err(UiError::LiveMesh(format!("WAL durability port unavailable: {reason}"))),
        }
    }

    fn append_wal_batch(&self, frames: &[Zeroizing<Vec<u8>>]) -> Result<bool, UiError> {
        let mut g = self.wal.lock().map_err(|_| UiError::LiveMesh("WAL durability mutex poisoned".into()))?;
        match &mut *g {
            WalPortState::Open(wal) => {
                if wal.is_poisoned() {
                    let msg = "WAL handle poisoned after failed I/O".to_string();
                    *g = WalPortState::Poisoned(msg.clone());
                    return Err(UiError::LiveMesh(msg));
                }
                match wal.append_frames_batch(frames) {
                    Ok(needs_compact) => Ok(needs_compact),
                    Err(err) => {
                        if wal.is_poisoned() {
                            *g = WalPortState::Poisoned(format!("WAL handle poisoned: {err}"));
                        }
                        Err(err.into())
                    }
                }
            }
            WalPortState::Poisoned(reason) => Err(UiError::LiveMesh(format!("WAL durability port unavailable: {reason}"))),
        }
    }

    fn close_for_checkpoint(&self) {
        if let Ok(mut g) = self.wal.lock() {
            *g = WalPortState::Poisoned("WAL closed for checkpoint".into());
        }
    }

    fn reset_for_checkpoint(&self, checkpoint_digest: WalBaseDigest) -> Result<(), UiError> {
        let mut g = self.wal.lock().map_err(|_| UiError::LiveMesh("WAL durability mutex poisoned".into()))?;
        match ChainedAeadWal::reset_for_new_checkpoint(
            self.wal_path.as_path(),
            &self.wal_key,
            checkpoint_digest.as_bytes(),
        ) {
            Ok(new_wal) => {
                *g = WalPortState::Open(new_wal);
                Ok(())
            }
            Err(err) => {
                *g = WalPortState::Poisoned(format!("WAL checkpoint reset failed: {err}"));
                Err(err.into())
            }
        }
    }

    fn should_compact(&self) -> bool {
        self.wal.lock().map_or(true, |g| match &*g {
            WalPortState::Open(w) => w.is_poisoned() || w.should_compact(),
            WalPortState::Poisoned(_) => true,
        })
    }
}

/// Narrow continuous network & custody conductance port backed by
/// `mycelium_trust::EigenTrustEngine`, SybilGuard social-to-device seeding,
/// hardware posture clamping, and cryptographic `DampCert` slashing.
pub trait NetworkTrustPort: Send + Sync {
    /// Registers a principal or updates its verified hardware attestation posture.
    fn upsert_principal(&self, principal: PrincipalId, posture: AttestationPosture) -> Result<(), UiError>;

    /// Recomputes pre-trusted SybilGuard seeds `p_0` across vouched leaf principals
    /// (excluding local self and `Standing::Bad` principals), leaving unvouched peers at `0`.
    fn reseed_from_social_graph(&self, vouched_principals: &[PrincipalId]) -> Result<(), UiError>;

    /// Credits verified metabolic work `W_{from, to}` (in KiB) and recomputes scores when seeded.
    fn record_verified_work(&self, from: PrincipalId, to: PrincipalId, work: WorkKib) -> Result<(), UiError>;

    /// Exponentially decays all recorded metabolic work with a 30-day half-life.
    fn decay_work(&self, elapsed: ElapsedSecs);

    /// Verifies a cryptographic [`DampCert`] fraud proof, slashes the offending principal
    /// to `Standing::Bad` (`0`) with a 50% sponsor loyalty cut, renormalizes seeds, and
    /// returns the slashed [`PrincipalId`].
    fn apply_damp_cert(&self, cert: &DampCert) -> Result<PrincipalId, UiError>;

    /// Applies a Tier-3 network-wide indictment slash: forces `accused` to
    /// `Standing::Bad` (`0`), applies multi-hop attenuated cuts across `vouchers`
    /// (`hop 0 > hop 1 > hop 2`) and coupled sponsors, renormalizes pre-trusted seeds,
    /// recomputes EigenTrust, and returns the count of slashed voucher/sponsor principals.
    fn apply_tier3_indictment_slash(&self, accused: RootId, vouchers: &VoucherChain) -> RecordCount;

    /// Returns the current `Q0.32` EigenTrust score for `principal` (`0` if unknown or `Bad`).
    fn score_q32(&self, principal: PrincipalId) -> EigenTrustQ32;

    /// Returns the [`Standing`] of `principal`, or `None` if unregistered.
    fn standing(&self, principal: PrincipalId) -> Option<Standing>;

    /// Returns the Boehm reverse-dominance-clamped `Q0.32` transit selection weight.
    fn transit_weight(&self, principal: PrincipalId) -> EigenTrustQ32;

    /// Evaluates Verus-proven dual-plane conductance in `Q0.16` (`0..=2 * Q16_ONE`).
    fn dual_plane_conductance(
        &self, principal: PrincipalId, holds_infra_cap: InfraCapabilityHeld, hyphal: ConductanceQ16,
    ) -> ConductanceQ16;

    /// Returns `true` iff `principal` has been cryptographically excised as `Standing::Bad`.
    fn is_bad(&self, principal: PrincipalId) -> bool;

    /// Exports a canonical serializable [`EigenTrustSnapshot`] for encrypted vault persistence.
    fn export_snapshot(&self) -> EigenTrustSnapshot;
}

const EIGENTRUST_HOURLY_DECAY_SECS: u64 = 3_600;

#[derive(Debug)]
struct EigenTrustPortState {
    engine: EigenTrustEngine,
    scores_dirty: bool,
    last_decay_unix_s: u64,
}

impl EigenTrustPortState {
    fn new(engine: EigenTrustEngine, now_s: UnixSecs) -> Self {
        Self {
            engine,
            scores_dirty: false,
            last_decay_unix_s: now_s.get(),
        }
    }

    fn maybe_hourly_decay(&mut self, now_s: UnixSecs) {
        let cur = now_s.get();
        if self.last_decay_unix_s == 0 {
            self.last_decay_unix_s = cur;
            return;
        }
        let elapsed = cur.saturating_sub(self.last_decay_unix_s);
        if elapsed >= EIGENTRUST_HOURLY_DECAY_SECS {
            let decay_secs = (elapsed / EIGENTRUST_HOURLY_DECAY_SECS) * EIGENTRUST_HOURLY_DECAY_SECS;
            self.engine.decay_all_work(decay_secs);
            self.last_decay_unix_s = self.last_decay_unix_s.saturating_add(decay_secs);
            self.scores_dirty = true;
        }
    }

    fn ensure_recomputed(&mut self) -> Result<(), UiError> {
        if self.scores_dirty {
            self.engine.recompute()?;
            self.scores_dirty = false;
        }
        Ok(())
    }
}

/// Concrete [`NetworkTrustPort`] adapter wrapping lazy-recomputed [`EigenTrustPortState`].
#[derive(Debug)]
pub struct EigenTrustNetworkPort {
    state: StdMutex<EigenTrustPortState>,
}

impl EigenTrustNetworkPort {
    /// Creates a new [`EigenTrustNetworkPort`] anchored at `local`.
    #[must_use]
    pub fn new(local: PrincipalId) -> Self {
        Self {
            state: StdMutex::new(EigenTrustPortState::new(
                EigenTrustEngine::new(local.to_peer_id()),
                now_unix_secs(),
            )),
        }
    }

    /// Reconstructs an [`EigenTrustNetworkPort`] from a persisted [`EigenTrustSnapshot`].
    pub fn from_snapshot(snap: EigenTrustSnapshot) -> Result<Self, UiError> {
        let engine = EigenTrustEngine::from_snapshot(snap)?;
        Ok(Self { state: StdMutex::new(EigenTrustPortState::new(engine, now_unix_secs())) })
    }

    /// Atomically replaces the underlying engine state from a replayed [`EigenTrustSnapshot`].
    pub fn replace_from_snapshot(&self, snap: EigenTrustSnapshot) -> Result<(), UiError> {
        let rebuilt = EigenTrustEngine::from_snapshot(snap)?;
        let mut st = self.state.lock().map_err(|_| UiError::LiveMesh("network trust mutex poisoned".into()))?;
        *st = EigenTrustPortState::new(rebuilt, now_unix_secs());
        Ok(())
    }

    /// Returns the local anchor [`PrincipalId`].
    #[must_use]
    pub fn local_principal(&self) -> PrincipalId {
        self.state.lock().map_or(PrincipalId::zero(), |st| PrincipalId::from_peer_id(st.engine.local_peer()))
    }

    /// Returns all registered remote neighborhood [`PrincipalId`]s in canonical order.
    #[must_use]
    pub fn peer_principals(&self) -> Vec<PrincipalId> {
        self.state.lock().map_or_else(|_| Vec::new(), |st| st.engine.peer_ids().into_iter().map(PrincipalId::from_peer_id).collect())
    }

    /// Returns hyphal reciprocal conductance in `Q0.16` between local self and `principal`.
    #[must_use]
    pub fn hyphal_reciprocity_conductance(&self, principal: PrincipalId) -> ConductanceQ16 {
        self.state.lock().map_or(ConductanceQ16::ZERO, |mut st| {
            st.maybe_hourly_decay(now_unix_secs());
            ConductanceQ16::new(st.engine.hyphal_reciprocity_conductance_q16(&principal.to_peer_id()))
        })
    }

    /// Returns the recorded metabolic work `W_{from, to}` in KiB after event-driven hourly decay.
    #[must_use]
    pub fn verified_work_kib(&self, from: PrincipalId, to: PrincipalId) -> WorkKib {
        self.state.lock().map_or(WorkKib::ZERO, |mut st| {
            st.maybe_hourly_decay(now_unix_secs());
            WorkKib::new(st.engine.work_kib(&from.to_peer_id(), &to.to_peer_id()))
        })
    }

    /// Attenuates unsolicited inbound work credit via Verus-verified
    /// [`mycelium_trust::attenuate_unsolicited_work_kib_kernel`] against `existing_work_kib`,
    /// recording the attenuated delta in $O(\log D)$ and marking `scores_dirty = true`.
    pub fn record_unsolicited_verified_work(
        &self, from: PrincipalId, to: PrincipalId, raw_work: WorkKib,
    ) -> Result<WorkKib, UiError> {
        if from == to || raw_work.get() == 0 {
            return Ok(WorkKib::ZERO);
        }
        let mut st = self.state.lock().map_err(|_| UiError::LiveMesh("network trust mutex poisoned".into()))?;
        st.maybe_hourly_decay(now_unix_secs());
        let from_pid = from.to_peer_id();
        let to_pid = to.to_peer_id();
        if st.engine.is_bad(&from_pid) || st.engine.is_bad(&to_pid) {
            return Ok(WorkKib::ZERO);
        }
        if st.engine.is_attested(&from_pid).is_none() {
            st.engine.upsert_peer(from_pid, false)?;
        }
        if st.engine.is_attested(&to_pid).is_none() {
            st.engine.upsert_peer(to_pid, false)?;
        }
        let existing = st.engine.work_kib(&from_pid, &to_pid);
        let credited = mycelium_trust::attenuate_unsolicited_work_kib_kernel(raw_work.get(), existing);
        if credited > 0 {
            st.engine.record_work(from_pid, to_pid, credited)?;
            st.scores_dirty = true;
        }
        Ok(WorkKib::new(credited))
    }
}

impl NetworkTrustPort for EigenTrustNetworkPort {
    fn upsert_principal(&self, principal: PrincipalId, posture: AttestationPosture) -> Result<(), UiError> {
        let mut st = self.state.lock().map_err(|_| UiError::LiveMesh("network trust mutex poisoned".into()))?;
        let pid = principal.to_peer_id();
        let att = posture.is_hardware_attested();
        let prev = st.engine.is_attested(&pid);
        st.engine.upsert_peer(pid, att)?;
        if prev != Some(att) {
            st.scores_dirty = true;
        }
        Ok(())
    }

    fn reseed_from_social_graph(&self, vouched_principals: &[PrincipalId]) -> Result<(), UiError> {
        let mut st = self.state.lock().map_err(|_| UiError::LiveMesh("network trust mutex poisoned".into()))?;
        st.maybe_hourly_decay(now_unix_secs());
        let local = st.engine.local_peer();
        let filtered: Vec<mycelium_crypto::PeerId> = vouched_principals
            .iter()
            .map(|p| p.to_peer_id())
            .filter(|pid| *pid != local && !st.engine.is_bad(pid))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if filtered.is_empty() {
            st.engine.clear_seeds();
            st.engine.recompute()?;
            st.scores_dirty = false;
            return Ok(());
        }
        for &pid in &filtered {
            if st.engine.is_attested(&pid).is_none() {
                st.engine.upsert_peer(pid, false)?;
            }
        }
        let existing_seeds: std::collections::BTreeMap<[u8; 32], u64> = st
            .engine
            .export_snapshot()
            .peers
            .into_iter()
            .filter(|ps| !ps.is_bad && ps.seed_p_q32 > 0)
            .map(|ps| (ps.peer_id, ps.seed_p_q32))
            .collect();
        let existing_max: u64 = filtered
            .iter()
            .filter_map(|pid| existing_seeds.get(&pid.0).copied())
            .max()
            .unwrap_or(0);
        if existing_max == 0 {
            st.engine.set_uniform_pre_trusted(&filtered)?;
        } else {
            let raw_weights: Vec<(mycelium_crypto::PeerId, u128)> = filtered
                .iter()
                .map(|&pid| {
                    let cur = existing_seeds.get(&pid.0).copied().unwrap_or(0);
                    let w = if cur > 0 { u128::from(cur) } else { u128::from(existing_max) };
                    (pid, w)
                })
                .collect();
            let sum_w: u128 = raw_weights.iter().map(|&(_, w)| w).sum();
            let q32_one: u128 = 1u128 << 32;
            let mut allocated: u128 = 0;
            let mut seeds: Vec<(mycelium_crypto::PeerId, u64)> = raw_weights
                .iter()
                .map(|&(pid, w)| {
                    let scaled = ((w * q32_one) / sum_w) as u64;
                    allocated += u128::from(scaled);
                    (pid, scaled)
                })
                .collect();
            let rem = (q32_one.saturating_sub(allocated)) as usize;
            for idx in 0..rem.min(seeds.len()) {
                seeds[idx].1 = seeds[idx].1.saturating_add(1);
            }
            st.engine.set_pre_trusted_seeds(&seeds)?;
        }
        st.engine.recompute()?;
        st.scores_dirty = false;
        Ok(())
    }

    fn record_verified_work(&self, from: PrincipalId, to: PrincipalId, work: WorkKib) -> Result<(), UiError> {
        if from == to || work.get() == 0 {
            return Ok(());
        }
        let mut st = self.state.lock().map_err(|_| UiError::LiveMesh("network trust mutex poisoned".into()))?;
        st.maybe_hourly_decay(now_unix_secs());
        let from_pid = from.to_peer_id();
        let to_pid = to.to_peer_id();
        if st.engine.is_bad(&from_pid) || st.engine.is_bad(&to_pid) {
            return Ok(());
        }
        if st.engine.is_attested(&from_pid).is_none() {
            st.engine.upsert_peer(from_pid, false)?;
        }
        if st.engine.is_attested(&to_pid).is_none() {
            st.engine.upsert_peer(to_pid, false)?;
        }
        st.engine.record_work(from_pid, to_pid, work.get())?;
        st.scores_dirty = true;
        Ok(())
    }

    fn decay_work(&self, elapsed: ElapsedSecs) {
        if elapsed.get() == 0 {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            st.engine.decay_all_work(elapsed.get());
            st.last_decay_unix_s = now_unix_secs().get();
            st.scores_dirty = true;
        }
    }

    fn apply_damp_cert(&self, cert: &DampCert) -> Result<PrincipalId, UiError> {
        let mut st = self.state.lock().map_err(|_| UiError::LiveMesh("network trust mutex poisoned".into()))?;
        st.maybe_hourly_decay(now_unix_secs());
        let outcome = st.engine.apply_verified_damp_cert(cert)?;
        st.scores_dirty = true;
        Ok(PrincipalId::from_peer_id(outcome.accused))
    }

    fn apply_tier3_indictment_slash(&self, accused: RootId, vouchers: &VoucherChain) -> RecordCount {
        let Ok(mut st) = self.state.lock() else {
            return RecordCount::ZERO;
        };
        st.maybe_hourly_decay(now_unix_secs());
        let accused_pid = PrincipalId::from_root_id(accused).to_peer_id();
        let chain_pids: Vec<mycelium_crypto::PeerId> = vouchers
            .as_slice()
            .iter()
            .copied()
            .map(|r| PrincipalId::from_root_id(r).to_peer_id())
            .collect();
        let count = st.engine.apply_tier3_indictment_slash(accused_pid, &chain_pids);
        st.scores_dirty = true;
        RecordCount::new(count)
    }

    fn score_q32(&self, principal: PrincipalId) -> EigenTrustQ32 {
        self.state.lock().map_or(EigenTrustQ32::ZERO, |mut st| {
            st.maybe_hourly_decay(now_unix_secs());
            if st.ensure_recomputed().is_err() {
                return EigenTrustQ32::ZERO;
            }
            let raw = st.engine.score_q32(&principal.to_peer_id());
            EigenTrustQ32::new(raw.min(u64::from(u32::MAX)) as u32)
        })
    }

    fn standing(&self, principal: PrincipalId) -> Option<Standing> {
        let mut st = self.state.lock().ok()?;
        st.maybe_hourly_decay(now_unix_secs());
        st.ensure_recomputed().ok()?;
        st.engine.standing(&principal.to_peer_id())
    }

    fn transit_weight(&self, principal: PrincipalId) -> EigenTrustQ32 {
        self.state.lock().map_or(EigenTrustQ32::ZERO, |mut st| {
            st.maybe_hourly_decay(now_unix_secs());
            if st.ensure_recomputed().is_err() {
                return EigenTrustQ32::ZERO;
            }
            EigenTrustQ32::new(st.engine.transit_selection_weight(&principal.to_peer_id()))
        })
    }

    fn dual_plane_conductance(
        &self, principal: PrincipalId, holds_infra_cap: InfraCapabilityHeld, hyphal: ConductanceQ16,
    ) -> ConductanceQ16 {
        self.state.lock().map_or(ConductanceQ16::ZERO, |mut st| {
            st.maybe_hourly_decay(now_unix_secs());
            if st.ensure_recomputed().is_err() {
                return ConductanceQ16::ZERO;
            }
            ConductanceQ16::new(st.engine.dual_plane_conductance_q16(&principal.to_peer_id(), holds_infra_cap.is_held(), hyphal.get()))
        })
    }

    fn is_bad(&self, principal: PrincipalId) -> bool {
        self.state.lock().is_ok_and(|st| st.engine.is_bad(&principal.to_peer_id()))
    }

    fn export_snapshot(&self) -> EigenTrustSnapshot {
        self.state.lock().map_or_else(
            |_| EigenTrustSnapshot { local_peer: [0u8; 32], peers: Vec::new(), work_edges: Vec::new() },
            |mut st| {
                st.maybe_hourly_decay(now_unix_secs());
                st.engine.export_snapshot()
            },
        )
    }
}

/// Request to link or update a sibling principal in the local [`SignedDeviceManifest`]
/// with explicit attenuated [`CapabilityRights`] and [`AttestationPosture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionDeviceRequest {
    pub device_id: DeviceId,
    pub device_sig_vk: MlDsaVerifyingKey,
    pub static_kem_ek: MlKemEncapsKey,
    pub label: DeviceLabel,
    pub cap_rights: CapabilityRights,
    pub posture_tier: AttestationPosture,
}

/// Request to create or update an opaque record inside a [`SpacetimeBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutRecordRequest {
    pub scope_id: ScopeId,
    pub entity_id: EntityId,
    pub parent_fold: ParentFold,
    pub edit_kind: RecordEditKind,
    pub policy: ScopePolicy,
    pub payload: OpaqueRecordPayload,
    pub custody_targets: Vec<RootId>,
    pub extra_direct_peers: Vec<RootId>,
    pub custody_ack: CustodyAckTracking,
}

/// Admission decision returned by [`RecordAdmissionHook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordAdmissionDecision {
    Accept,
    Reject,
}

/// Application-supplied admission policy evaluated on inbound records without
/// leaking application schemas into the backend fabric.
pub trait RecordAdmissionHook: Send + Sync {
    fn validate_inbound(
        &self, existing: Option<&FabricRecord>, incoming: &FabricRecord, local_root_id: RootId,
    ) -> RecordAdmissionDecision;
}

/// Reusable single-author live-record admission rule shared across application hooks.
#[must_use]
pub fn evaluate_single_author_admission(existing: Option<&FabricRecord>, incoming: &FabricRecord) -> RecordAdmissionDecision {
    match existing {
        Some(cur) if cur.is_tombstone => {
            if cur.author_root_id == incoming.author_root_id { RecordAdmissionDecision::Reject } else { RecordAdmissionDecision::Accept }
        }
        Some(cur) => {
            if cur.author_root_id == incoming.author_root_id { RecordAdmissionDecision::Accept } else { RecordAdmissionDecision::Reject }
        }
        None => RecordAdmissionDecision::Accept,
    }
}

/// Default single-author admission policy: accepts new records and only
/// permits updates/tombstones from the original author.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSingleAuthorAdmission;

impl RecordAdmissionHook for DefaultSingleAuthorAdmission {
    fn validate_inbound(
        &self, existing: Option<&FabricRecord>, incoming: &FabricRecord, _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        if let Some(cur) = existing {
            if cur.author_root_id != incoming.author_root_id {
                return RecordAdmissionDecision::Reject;
            }
        }
        RecordAdmissionDecision::Accept
    }
}

/// Application-blind live principal presence returned by [`SpacetimeBackend::presence_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalPresence {
    pub root_id: RootId,
    pub primary_device_id: DeviceId,
    pub device_ids: Vec<DeviceId>,
    pub sig_vk: MlDsaVerifyingKey,
    pub udp_addr: EndpointSpec,
    pub online: OnlineStatus,
    pub mode: PairModeKind,
    pub revocation: RevocationStatus,
    pub active_device_count: DeviceCount,
    pub active_contact_roots: Vec<RootId>,
    pub mbml_ratio_q16: MbmlRatioQ16,
    #[serde(default)]
    pub display_name_hint: Option<DisplayNameHint>,
}

/// Typed persisted standing friend seed resolved from transport `LinkLease::Standing`
/// endpoints cross-checked against cryptographically verified device manifests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedStandingFriendSeed {
    pub root_id: Option<RootId>,
    pub device_id: DeviceId,
    pub handle: Option<FabricHandle>,
    pub display_name_hint: Option<DisplayNameHint>,
    pub ticket_uri: Option<PairTicketUri>,
}

/// Application-controlled contact classification & blocking sets replicated into
/// the backend's [`ScopePolicy`] evaluation engine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactPolicyState {
    pub close_contact_roots: BTreeSet<RootId>,
    pub soft_bridge_roots: BTreeSet<RootId>,
    pub blocked_roots: BTreeSet<RootId>,
    pub revoked_roots: HashSet<RootId>,
}

/// Local identity profile metadata synchronized across peers and backup anchors.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProfileMetadata {
    pub handle: Option<FabricHandle>,
    pub display_name: DisplayName,
    pub bio: ProfileBio,
    #[serde(default)]
    pub avatar_bytes: Option<ProfileImageBytes>,
    pub avatar_mime: Option<MimeType>,
    #[serde(default)]
    pub banner_bytes: Option<ProfileImageBytes>,
    pub banner_mime: Option<MimeType>,
}

/// Point-in-time snapshot of the local node's sovereign identity, vault, and network state.
#[derive(Clone, Debug)]
pub struct FabricIdentitySnapshot {
    pub local_peer_id: DeviceId,
    pub local_root_id: RootId,
    pub local_device_sig_vk: MlDsaVerifyingKey,
    pub suite03_vk: MlDsaVerifyingKey,
    pub suite03_sk: MlDsaSigningKey,
    pub handle: FabricHandle,
    pub display_name: DisplayName,
    pub bio: ProfileBio,
    pub avatar_bytes: Option<ProfileImageBytes>,
    pub avatar_mime: Option<MimeType>,
    pub banner_bytes: Option<ProfileImageBytes>,
    pub banner_mime: Option<MimeType>,
    pub profile_revision: ProfileRevision,
    pub backup_revision: BackupRevision,
    pub backup_presence: BackupPresence,
    pub device_manifest: SignedDeviceManifest,
    pub ula_ipv6: UlaIpv6Addr,
    pub zone3_status: ZoneOnlineStatus,
    pub vault_status: VaultLockStatus,
    pub spooled_inbox_count: RecordCount,
    pub septal_atp: SeptalAtpCount,
    pub septal_max_atp: SeptalAtpCount,
    pub current_epoch: EpochNum,
    pub listen_addr: SocketAddr,
    pub advertised_addr: SocketAddr,
    pub relay_addrs: Vec<EndpointSpec>,
    pub l2_custody_beacon: L2CustodyBeacon64,
    pub l2_multicast: MulticastPermission,
}

/// Application-blind self-recovery identity anchor stored in Sub-mode 3 custody or hub escrow.
/// Contains strictly root-bootstrap authority (zero duplicated pre-6NF profile blobs).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FabricIdentityAnchor {
    pub root_id: RootId,
    pub suite03_vk: MlDsaVerifyingKey,
    #[serde(with = "super::types::serde_mldsa_sk")]
    pub suite03_sk: MlDsaSigningKey,
    #[serde(with = "super::types::serde_preimage_seed")]
    pub preimage_master_seed: PreimageMasterSeed,
    pub handle: FabricHandle,
    pub revision: BackupRevision,
    pub device_manifest_cbor: OpaqueRecordPayload,
    #[serde(default)]
    pub friend_ticket_uris: Vec<PairTicketUri>,
    #[serde(default)]
    pub pair_secrets: Vec<(ScopeId, DeterministicEpochSeed)>,
}

/// Real-time events emitted by a [`SpacetimeBackend`] to any subscribed Frontend.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum FabricEvent {
    RecordIngested { record: FabricRecord },
    PresenceChanged,
    ContactsChanged,
    ConstellationChanged,
    CustodyAcked { entity_id: EntityId },
    ApkUpdateReady(serde_json::Value),
}

/// Unified, application-blind storage, replication, identity, and blob backend.
pub trait SpacetimeBackend: Send + Sync {
    // --- Identity & Lifecycle ---
    fn local_peer_id(&self) -> DeviceId;
    fn local_root_id(&self) -> BoxFuture<'_, RootId>;
    fn local_handle(&self) -> BoxFuture<'_, FabricHandle>;
    fn identity_snapshot(&self) -> BoxFuture<'_, FabricIdentitySnapshot>;
    fn update_local_profile_metadata(&self, meta: LocalProfileMetadata) -> BoxFuture<'_, Result<ProfileRevision, UiError>>;
    fn set_local_display_name(&self, _name: DisplayNameHint) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn export_portable_backup<'a>(
        &'a self, _passphrase: &'a BackupPassphrase,
    ) -> BoxFuture<'a, Result<OpaqueRecordPayload, UiError>> {
        Box::pin(async {
            Err(UiError::InvalidIpcRequest("portable account backup export is not supported by this backend".into()))
        })
    }
    fn get_recovery_code_info(
        &self, rotation: RecoveryRotationPolicy,
    ) -> BoxFuture<'_, Result<(RecoveryCode, ScopeId, BackupRevision), UiError>>;
    fn publish_identity_backup(
        &self, rotation: RecoveryRotationPolicy,
    ) -> BoxFuture<'_, Result<(RecoveryCode, ScopeId, BackupRevision, PeerCount), UiError>>;
    fn restore_identity_backup<'a>(
        &'a self, recovery_code: &'a RecoveryCode, device_label: Option<DeviceLabel>,
    ) -> BoxFuture<'a, Result<(RootId, FabricHandle, BackupRevision), UiError>>;
    fn provision_device(&self, req: ProvisionDeviceRequest) -> BoxFuture<'_, Result<ManifestEpoch, UiError>>;
    fn revoke_device(
        &self, target_device_id: DeviceId, active_explicit_scopes: Vec<(ScopeId, Vec<RootId>)>,
    ) -> BoxFuture<'_, Result<ManifestEpoch, UiError>>;
    fn is_device_revoked(&self, device_id: DeviceId) -> BoxFuture<'_, RevocationStatus>;
    fn vault_unlock<'a>(
        &'a self, passphrase: &'a VaultPassphrase,
    ) -> BoxFuture<'a, Result<(RecordCount, Vec<OpaqueRecordPayload>), UiError>>;
    fn vault_lock(&self) -> BoxFuture<'_, Result<(), UiError>>;

    // --- Opaque Records, Scopes & Delivery ---
    fn set_record_admission_hook(&self, hook: Arc<dyn RecordAdmissionHook>) -> BoxFuture<'_, ()>;
    fn ensure_deterministic_scope(
        &self, scope_id: ScopeId, shared_secret: DeterministicEpochSeed, writers: Vec<RootId>,
    ) -> BoxFuture<'_, ()>;
    fn ensure_explicit_ratchet_scope(
        &self, scope_id: ScopeId, members: Vec<RootId>, newly_revoked: Vec<RootId>,
    ) -> BoxFuture<'_, Result<ExplicitScopeChanged, UiError>>;
    fn is_root_authorized_in_scope(&self, scope_id: ScopeId, root_id: RootId) -> BoxFuture<'_, bool>;
    fn put_record(&self, req: PutRecordRequest) -> BoxFuture<'_, Result<FabricRecord, UiError>>;
    fn put_record_with_persist(&self, req: PutRecordRequest, _mode: PersistMode) -> BoxFuture<'_, Result<FabricRecord, UiError>> {
        self.put_record(req)
    }
    fn delete_record(
        &self, scope_id: ScopeId, entity_id: EntityId, parent_fold: ParentFold, policy: ScopePolicy, custody_targets: Vec<RootId>,
    ) -> BoxFuture<'_, Result<FabricRecord, UiError>>;
    fn get_record(&self, scope_id: ScopeId, entity_id: EntityId) -> BoxFuture<'_, Option<FabricRecord>>;
    fn get_capsule(&self, scope_id: ScopeId, entity_id: EntityId) -> BoxFuture<'_, Option<SpacetimeCapsule>>;
    fn ingest_external_capsule(&self, cap: SpacetimeCapsule) -> BoxFuture<'_, Result<Option<FabricRecord>, UiError>>;
    fn list_records(&self) -> BoxFuture<'_, Vec<FabricRecord>>;
    /// Monotonic non-zero revision counter bumped whenever the set or contents
    /// of records returned by [`Self::list_records`] may have changed.
    fn records_revision(&self) -> u64;
    /// Returns the exact set of `(ScopeId, EntityId)` record keys hydrated from persistent
    /// cold storage before live network sync began, or `None` for purely in-memory backends.
    fn cold_boot_record_keys(&self) -> Option<BTreeSet<(ScopeId, EntityId)>> {
        None
    }
    fn purge_local_records(&self, keys: Vec<(ScopeId, EntityId)>, exclude_entities: Vec<EntityId>) -> BoxFuture<'_, ()>;
    fn is_custody_acked(&self, entity_id: EntityId) -> BoxFuture<'_, bool>;
    fn acked_custody_entities(&self) -> BoxFuture<'_, Vec<AckedCustodyRecord>> {
        Box::pin(async { Vec::new() })
    }
    fn filter_custody_acked<'a>(&'a self, entity_ids: &'a [EntityId]) -> BoxFuture<'a, Vec<EntityId>> {
        Box::pin(async move {
            let mut acked = Vec::new();
            for &eid in entity_ids {
                if self.is_custody_acked(eid).await { acked.push(eid); }
            }
            acked
        })
    }

    // --- Content-Addressed Blobs (`MycblobStreamer` Unified Inside Backend) ---
    fn blob_streamer(&self) -> &MycblobStreamer;
    fn put_blob(&self, filename: &AssetFilename, mime: &MimeType, bytes: &BlobPlaintext) -> Result<MycblobUriString, UiError>;
    fn serve_blob_range(
        &self, bao_root: BaoRoot, filename: &AssetFilename, range_header: &HttpRangeHeader,
    ) -> Result<MycblobResponse, UiError>;
    fn put_cas_blob(&self, mime: &MimeType, plaintext: &BlobPlaintext) -> Result<(CasCid, BaoRoot), UiError> {
        CasStorePort::put_cas_blob(self.blob_streamer(), mime, plaintext)
    }
    fn get_cas_blob(&self, cid: CasCid) -> Result<Option<(MimeType, Arc<[u8]>, BaoRoot)>, UiError> {
        CasStorePort::get_cas_blob(self.blob_streamer(), cid)
    }
    fn has_cas_blob(&self, cid: CasCid) -> bool {
        CasStorePort::has_cas_blob(self.blob_streamer(), cid)
    }
    fn delete_cas_blob(&self, cid: CasCid) -> Result<(), UiError> {
        CasStorePort::delete_cas_blob(self.blob_streamer(), cid)
    }

    // --- Contacts, Pairing, Directory, Encrypted App State & APK Quorum ---
    fn mint_pair_ticket(&self) -> BoxFuture<'_, Result<(LivePairTicket, PairTicketUri), UiError>>;
    fn rotate_standing_invite_psk(&self, _new_psk: InvitePsk32) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async { Ok(()) })
    }
    fn set_inbound_invite_quarantine(&self, _policy: InboundInviteQuarantine) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn promote_peer_to_standing(&self, _root_id: RootId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn connect_pair_ticket<'a>(
        &'a self, ticket: &'a LivePairTicket, mode: PairModeKind,
    ) -> BoxFuture<'a, Result<ConnectedPeerInfo, UiError>>;
    fn spawn_dial_ticket(&self, ticket: LivePairTicket, mode: PairModeKind);
    fn export_friend_ticket_uris(&self) -> BoxFuture<'_, Vec<PairTicketUri>> {
        Box::pin(async { Vec::new() })
    }
    fn persisted_standing_friend_seeds(&self) -> BoxFuture<'_, Vec<PersistedStandingFriendSeed>> {
        Box::pin(async { Vec::new() })
    }
    fn disconnect_or_purge_peer(&self, peer_id: DeviceId, disposition: PurgeDisposition) -> BoxFuture<'_, ()>;
    fn disconnect_or_purge_peers_with_persist<'a>(
        &'a self, peer_ids: &'a [DeviceId], disposition: PurgeDisposition, _mode: PersistMode,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for &peer_id in peer_ids { self.disconnect_or_purge_peer(peer_id, disposition).await; }
        })
    }
    fn presence_snapshot(&self) -> BoxFuture<'_, BTreeMap<RootId, PrincipalPresence>>;
    fn update_contact_policy(&self, policy: ContactPolicyState) -> BoxFuture<'_, ()>;
    fn update_contact_policy_with_persist(&self, policy: ContactPolicyState, _mode: PersistMode) -> BoxFuture<'_, ()> {
        self.update_contact_policy(policy)
    }
    fn flush_pending_persistence(&self) -> BoxFuture<'_, ()> { Box::pin(async {}) }
    /// Cleanly aborts background sync tasks, closes open WAL/vault file handles, and unbinds
    /// fixed transport ports prior to in-place account replacement or teardown.
    fn shutdown(&self) -> BoxFuture<'_, ()> { Box::pin(async {}) }
    fn update_endpoints(
        &self, listen_addr: Option<EndpointSpec>, relay_addrs: Option<Vec<EndpointSpec>>, clear_relays: RelayClearPolicy,
    ) -> BoxFuture<'_, Result<(SocketAddr, Vec<EndpointSpec>), UiError>>;
    fn notify_network_handover(&self, _local_ips: LocalIpList, _mode: NetworkHandoverMode) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn trigger_network_handover(&self, mode: HandoverDisposition) -> BoxFuture<'_, ()> {
        self.notify_network_handover(LocalIpList::empty(), mode)
    }
    fn set_app_foreground(&self, visibility: AppVisibility) -> BoxFuture<'_, ()>;
    fn spacetime_now_ms(&self) -> BoxFuture<'_, HlcPhysicalMs>;
    fn set_simulated_clock_skew_ms(&self, skew: ClockSkewMs) -> BoxFuture<'_, ()>;
    fn trigger_reconciliation_pulse(&self) -> BoxFuture<'_, Result<PeerCount, UiError>>;
    fn dht_publish_author_record(&self, public_capsules: Vec<SpacetimeCapsule>) -> BoxFuture<'_, ()>;
    fn dht_lookup_author_record<'a>(
        &'a self, query: &'a AuthorDirectoryQuery,
    ) -> BoxFuture<'a, Result<Option<SignedDhtAuthorRecord>, UiError>>;
    fn save_app_state<'a>(
        &'a self, namespace: &'a StateNamespace, plaintext: &'a AppStatePlaintext,
    ) -> BoxFuture<'a, Result<(), UiError>>;
    fn load_app_state<'a>(&'a self, namespace: &'a StateNamespace) -> BoxFuture<'a, Result<Option<AppStatePlaintext>, UiError>>;
    fn apk_update_status_json(&self) -> BoxFuture<'_, serde_json::Value>;
    fn apk_register_installed(
        &self, version_code: ApkVersionCode, signing_cert_sha256: CertSha256,
    ) -> BoxFuture<'_, Result<serde_json::Value, UiError>>;
    fn apk_seed_release_manifest(&self, manifest: ApkReleaseManifest) -> BoxFuture<'_, Result<serde_json::Value, UiError>>;
    fn apk_prepare_install(
        &self, expected_version_code: Option<ApkVersionCode>, user_consented: InstallConsent,
    ) -> BoxFuture<'_, Result<serde_json::Value, UiError>>;
    fn set_release_council_vks(&self, vks: CouncilVerifyingKeys) -> BoxFuture<'_, ()>;
    fn set_peer_trust_lineage(&self, root_id: RootId, lineage: PeerTrustLineage) -> BoxFuture<'_, ()>;
    fn seed_verified_apk(
        &self, manifest: ApkReleaseManifest, apk_bytes: Option<ApkBinaryBytes>, seeder_role: ApkSeederRole,
    ) -> BoxFuture<'_, Result<ApkWitnessAttestation, UiError>>;
    fn broadcast_apk_gossip(
        &self, manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation,
    ) -> BoxFuture<'_, Result<PeerCount, UiError>>;
    fn subscribe_fabric_events(&self) -> broadcast::Receiver<FabricEvent>;
    fn attach_trace_sink(&self, sink: Option<Arc<FabricTraceSink>>);
    fn trace_sink(&self) -> Option<Arc<FabricTraceSink>>;
    fn submit_damp_cert<'a>(&'a self, _cert: &'a DampCert) -> BoxFuture<'a, Result<PrincipalId, UiError>> {
        Box::pin(async { Err(UiError::InvalidIpcRequest("DAMP fraud proof submission is not supported by this backend".into())) })
    }

    // --- Proximity Local Board, Pseudonym Moderation, RLN Slashing & TreeKEM Governance ---
    fn local_board_opted_in(&self) -> BoxFuture<'_, LocalBoardOptIn> {
        Box::pin(async { LocalBoardOptIn::OPTED_IN })
    }
    fn set_local_board_opted_in(&self, _opted_in: LocalBoardOptIn) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn block_pseudonym_principal(&self, _principal: PseudonymPrincipalId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn is_pseudonym_blocked(&self, _principal: PseudonymPrincipalId) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
    fn record_rln_share_and_check_slash(
        &self, _key_image: KeyImage32, _share: RlnShare,
    ) -> BoxFuture<'_, Option<LocalFloodSlash>> {
        Box::pin(async { None })
    }
    fn admit_flood_slash(&self, _slash: LocalFloodSlash) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
    fn verify_local_pseudonym_author<'a>(
        &'a self, _seal: &'a LocalPseudonymSeal, _msg_digest: CapsuleDigest,
        _ring_trusts_q16: &'a [ProximityConductanceQ16],
    ) -> BoxFuture<'a, Result<(PseudonymPrincipalId, ConductanceQ16), UiError>> {
        Box::pin(async { Err(UiError::InvalidIpcRequest("local pseudonym seal verification is not supported by this backend".into())) })
    }
    fn evict_group_voucher_branch(
        &self, _scope_id: ScopeId, _evicted_branch_roots: Vec<RootId>,
    ) -> BoxFuture<'_, Result<SignedScopeEpochCommit, UiError>> {
        Box::pin(async { Err(UiError::InvalidIpcRequest("voucher branch eviction is not supported by this backend".into())) })
    }
    fn current_scope_epoch(&self, _scope_id: ScopeId) -> BoxFuture<'_, EpochNum> {
        Box::pin(async { EpochNum::new(0) })
    }
    fn authorize_group_steward_quorum(
        &self, _scope_id: ScopeId, _valid_cosigners: StewardCosignerCount, _total_stewards: StewardCount,
        _proposed_epoch: EpochNum,
    ) -> BoxFuture<'_, Result<(), UiError>> {
        Box::pin(async { Err(UiError::InvalidIpcRequest("steward quorum authorization is not supported by this backend".into())) })
    }

    // --- Silent Network-Wide Indictment Purge, Tier-3 Voucher Slash & Sovereign Unblock ---
    fn silent_indictment_purge(&self, _purge: IndictmentSilentPurge) -> BoxFuture<'_, Result<RecordCount, UiError>> {
        Box::pin(async { Ok(RecordCount::ZERO) })
    }
    fn apply_tier3_indictment_slash(
        &self, _accused: RootId, _vouchers: VoucherChain,
    ) -> BoxFuture<'_, Result<RecordCount, UiError>> {
        Box::pin(async { Ok(RecordCount::ZERO) })
    }
    fn unblock_root(&self, _root_id: RootId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    // --- Optional Mesh/Test Inspection Hooks ---
    fn network_trust_opt(&self) -> Option<&Arc<EigenTrustNetworkPort>> {
        None
    }
    fn transport_opt(&self) -> Option<&Arc<dyn CapsuleTransport>> {
        None
    }
    fn live_mesh_opt(&self) -> Option<&Arc<LiveMeshEngine>> {
        None
    }
    fn local_kem_pair_opt(&self) -> BoxFuture<'_, Option<(MlKemEncapsKey, MlKemDecapsKey)>> {
        Box::pin(async { None })
    }
    fn has_known_root_kem_or_manifest(&self, _root_id: RootId) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
    fn custodian_capsules_snapshot(&self) -> BoxFuture<'_, Vec<SpacetimeCapsule>> {
        Box::pin(async { Vec::new() })
    }
    fn custody_srtt_deliv_s(&self) -> BoxFuture<'_, RetentionSecs> {
        Box::pin(async { RetentionSecs::ZERO })
    }
    fn peer_rateless_prefix_cells(&self, _peer_id: DeviceId) -> BoxFuture<'_, Vec<SketchCell>> {
        Box::pin(async { Vec::new() })
    }
    fn evaluate_algebraic_diff_for_peer(
        &self, _peer_id: DeviceId,
    ) -> BoxFuture<'_, Option<(bool, RecordCount, Vec<CapsuleDigest>, Vec<CapsuleDigest>)>> {
        Box::pin(async { None })
    }
    fn spool_sealed_inbox_for_test<'a>(
        &'a self, _plaintext: &'a OpaqueRecordPayload,
    ) -> BoxFuture<'a, Result<RecordCount, UiError>> {
        Box::pin(async { Ok(RecordCount::ZERO) })
    }
}

// ---------------------------------------------------------------------------
// Shared Application-Blind Persistence, Vault & Blob Helpers
// ---------------------------------------------------------------------------

const RECOVERY_SECRET_KEY_FILE: VaultFileName = VaultFileName::new("recovery_secret.key");
const RECOVERY_DEVICE_KEY_FILE: VaultFileName = VaultFileName::new("device_wrap.mycenc");
const RECOVERY_DEVICE_KEY_AAD: BlobAad = BlobAad::new(b"mycelium-device-wrap-key-aad");
const DEVICE_TRANSPORT_KEY_FILE: VaultFileName = VaultFileName::new("device_transport.mycenc");
const LOCAL_IDENTITY_FILE: VaultFileName = VaultFileName::new("local_identity.mycenc");
const DAEMON_DIR_NAME: VaultFileName = VaultFileName::new("daemon");
const VAULT_REDB_NAME: VaultFileName = VaultFileName::new("vault.redb");
const VAULT_CAS_NAME: VaultFileName = VaultFileName::new("cas");

const DEVICE_TRANSPORT_SEAL_MAGIC: MagicHeader4 = MagicHeader4::from_raw_bytes(*b"MYCD");
const DEVICE_TRANSPORT_AAD: BlobAad = BlobAad::new(b"mycelium-device-transport-aad");
const RECOVERY_SECRET_SEAL_MAGIC: MagicHeader4 = MagicHeader4::from_raw_bytes(*b"MYCK");
const RECOVERY_SECRET_AAD: BlobAad = BlobAad::new(b"mycelium-v1-recovery-secret-aad");
const LOCAL_IDENTITY_SEAL_MAGIC: MagicHeader4 = MagicHeader4::from_raw_bytes(*b"MYCI");
const LOCAL_IDENTITY_AAD: BlobAad = BlobAad::new(b"mycelium-local-identity-aad");

enum FabricVaultMount {
    Locked,
    Unlocked {
        zone1: Zone1Db,
        zone2: Zone2Cas,
    },
}

/// Four-Zone Vault orchestrator backed by `mycelium_vault`.
pub struct FabricVaultController {
    vault_dir: VaultDirPath,
    vault_epoch: EpochNum,
    salt: VaultAeadKey,
    inbox_seed: Zeroizing<[u8; 64]>,
    zone0: Zone0Enclave,
    mount: FabricVaultMount,
    zone3: Zone3DaemonStore,
}

impl std::fmt::Debug for FabricVaultController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FabricVaultController")
            .field("vault_dir", &self.vault_dir)
            .field("is_unlocked", &self.is_unlocked())
            .field("zone3_online", &true)
            .finish_non_exhaustive()
    }
}

impl FabricVaultController {
    pub(crate) fn boot_daemon_only(vault_dir: &VaultDirPath, seed_id: RootId) -> Result<Self, UiError> {
        let daemon_dir = vault_dir.join_file(DAEMON_DIR_NAME);
        std::fs::create_dir_all(&daemon_dir)?;
        let salt = VaultAeadKey::from_raw_bytes(derive_key("mycelium-v1-ui-vault-salt", seed_id.as_bytes()));
        let inbox_seed = derive_inbox_seed_64(seed_id);
        let k_net_daemon = derive_key("mycelium-v1-ui-net-daemon", seed_id.as_bytes());
        let mut zone3 = Zone3DaemonStore::open(&daemon_dir, k_net_daemon.into())?;
        if zone3.public_inbox_key().is_none() {
            let epoch_week = inbox_epoch_week(now_unix_secs().get());
            let (pub_key, _) = generate_weekly_inbox_keypair_from_seed(epoch_week, &inbox_seed)?;
            zone3.set_public_inbox_key(pub_key)?;
        }
        let zone0 = Zone0Enclave::new_locked(zone3.public_inbox_key().cloned());
        Ok(Self {
            vault_dir: vault_dir.clone(),
            vault_epoch: EpochNum::new(1),
            salt,
            inbox_seed,
            zone0,
            mount: FabricVaultMount::Locked,
            zone3,
        })
    }

    #[must_use]
    pub(crate) fn is_unlocked(&self) -> bool {
        self.zone0.is_unlocked() && matches!(self.mount, FabricVaultMount::Unlocked { .. })
    }

    #[must_use]
    pub(crate) fn lock_status(&self) -> VaultLockStatus {
        if self.is_unlocked() { VaultLockStatus::Unlocked } else { VaultLockStatus::Locked }
    }

    #[must_use]
    pub(crate) const fn is_zone3_online(&self) -> ZoneOnlineStatus {
        ZoneOnlineStatus::Online
    }

    #[must_use]
    pub(crate) fn zone3(&self) -> &Zone3DaemonStore {
        &self.zone3
    }

    #[must_use]
    pub(crate) fn zone3_mut(&mut self) -> &mut Zone3DaemonStore {
        &mut self.zone3
    }

    pub(crate) fn unlock(&mut self, passphrase: &VaultPassphrase) -> Result<(RecordCount, Vec<OpaqueRecordPayload>), UiError> {
        if self.is_unlocked() {
            return Ok((RecordCount::ZERO, Vec::new()));
        }
        let mut hasher = blake3::Hasher::new_keyed(self.salt.as_bytes());
        hasher.update(b"mycelium-v1-vault-unlock");
        hasher.update(passphrase.as_bytes());
        let mut k_vault_master = Zeroizing::new(*hasher.finalize().as_bytes());
        let zone1 = Zone1Db::open_or_create(self.vault_dir.join_file(VAULT_REDB_NAME), &k_vault_master, self.vault_epoch.get())?;
        let zone2 = Zone2Cas::open(self.vault_dir.join_file(VAULT_CAS_NAME), &k_vault_master)?;
        let epoch_week =
            self.zone3.public_inbox_key().map_or_else(|| inbox_epoch_week(now_unix_secs().get()), |p| p.inbox_epoch_week);
        let (pub_key, dk_buf) = generate_weekly_inbox_keypair_from_seed(epoch_week, &self.inbox_seed)?;
        self.zone0.unlock(&mut k_vault_master, pub_key.clone(), dk_buf, None)?;
        if let Err(err) = self.zone3.set_public_inbox_key(pub_key) {
            self.zone0.lock();
            return Err(err.into());
        }
        let drained: Vec<OpaqueRecordPayload> = match self.zone3.drain_sealed_inbox(&self.zone0) {
            Ok(items) => items.into_iter().map(OpaqueRecordPayload::from_vec).collect(),
            Err(err) => {
                self.zone0.lock();
                return Err(err.into());
            }
        };
        self.mount = FabricVaultMount::Unlocked { zone1, zone2 };
        let _ = (&self.mount,);
        if let FabricVaultMount::Unlocked { ref zone1, ref zone2 } = self.mount {
            let _ = (zone1, zone2);
        }
        Ok((RecordCount::new(drained.len()), drained))
    }

    pub(crate) fn lock_on_screen_off(&mut self) {
        self.mount = FabricVaultMount::Locked;
        self.zone0.lock();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PersistedDeviceTransportKey {
    pub(crate) device_id: DeviceId,
    #[serde(with = "serde_bytes")]
    pub(crate) device_sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(crate) device_sig_sk: Vec<u8>,
}

impl Drop for PersistedDeviceTransportKey {
    fn drop(&mut self) {
        self.device_sig_sk.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PersistedIdentityFile {
    pub(crate) root_id: RootId,
    #[serde(with = "serde_bytes")]
    pub(crate) suite03_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(crate) suite03_sk: Vec<u8>,
    pub(crate) preimage_master_seed: [u8; 32],
    pub(crate) handle: FabricHandle,
    pub(crate) backup_revision: BackupRevision,
}

impl Drop for PersistedIdentityFile {
    fn drop(&mut self) {
        self.suite03_sk.zeroize();
        self.preimage_master_seed.zeroize();
    }
}

pub(crate) fn now_unix_secs() -> UnixSecs {
    UnixSecs::new(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
}

pub(crate) fn now_unix_ms() -> HlcPhysicalMs {
    HlcPhysicalMs::new(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64))
}

pub(crate) fn seal_magic_blob(
    magic: MagicHeader4, key: &VaultAeadKey, aad: BlobAad, plaintext: &OpaqueRecordPayload,
) -> Result<SealedCiphertext, UiError> {
    let nonce = Nonce24::generate()?;
    let ct = xchacha20_poly1305_encrypt(key.as_bytes(), nonce.as_bytes(), aad.as_bytes(), plaintext.as_bytes())?;
    let mut out = Vec::with_capacity(28 + ct.len());
    out.extend_from_slice(magic.as_bytes());
    out.extend_from_slice(nonce.as_bytes());
    out.extend_from_slice(&ct);
    Ok(SealedCiphertext::from_vec(out))
}

pub(crate) fn open_magic_blob(
    magic: MagicHeader4, key: &VaultAeadKey, aad: BlobAad, blob: &SealedCiphertext, max_len: ByteCount,
) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = blob.as_bytes();
    if bytes.len() <= 28 || (bytes.len() as u64) > max_len.get() || &bytes[..4] != magic.as_bytes() {
        return None;
    }
    let nonce: [u8; 24] = bytes[4..28].try_into().ok()?;
    xchacha20_poly1305_decrypt(key.as_bytes(), &nonce, aad.as_bytes(), &bytes[28..]).ok().map(Zeroizing::new)
}

/// Seal/unseal `device_wrap.mycenc` using `mycelium_vault::SealedDaemonBlob` under a Zone-3
/// daemon-boot key so no raw plaintext 32-byte `.key` file resides on disk.
pub(crate) fn load_or_create_recovery_wrap_key(vault_dir: &VaultDirPath) -> Result<VaultAeadKey, UiError> {
    let sealed_path = vault_dir.join_file(RECOVERY_DEVICE_KEY_FILE);
    let seal_key = Zeroizing::new(derive_key("mycelium-zone3-device-wrap-seal-v1", RECOVERY_DEVICE_KEY_AAD.as_bytes()));
    if let Ok(bytes) = std::fs::read(&sealed_path)
        && let Ok(blob) = SealedDaemonBlob::from_cbor(&bytes)
        && let Ok(pt) = blob.open(&seal_key, RECOVERY_DEVICE_KEY_AAD.as_bytes())
        && pt.len() == 32
    {
        return VaultAeadKey::try_from_slice(&pt);
    }
    let raw = VaultAeadKey::generate()?;
    let sealed = SealedDaemonBlob::seal(&seal_key, RECOVERY_DEVICE_KEY_AAD.as_bytes(), raw.as_bytes())?.to_cbor()?;
    write_bytes_atomic_sync(&sealed_path, &sealed)?;
    Ok(raw)
}

pub(crate) struct BootIdentityMaterial {
    pub(crate) device_id: DeviceId,
    pub(crate) device_sig_vk: MlDsaVerifyingKey,
    pub(crate) device_sig_sk: MlDsaSigningKey,
    pub(crate) loaded_id: PersistedIdentityFile,
    pub(crate) is_fresh_id: bool,
    pub(crate) local_recovery_secret: Option<RecoverySecret>,
}

/// Deduplicated boot loader: opens `device_wrap.mycenc` ONCE and loads device transport key,
/// sovereign root identity, and optional recovery secret using that single wrap key.
pub(crate) fn load_or_create_boot_identity_material(
    vault_dir: &VaultDirPath, initial_handle: &FabricHandle,
) -> Result<BootIdentityMaterial, UiError> {
    let wrap = load_or_create_recovery_wrap_key(vault_dir)?;
    let (device_id, device_sig_vk, device_sig_sk) = load_or_create_device_transport_key_with_wrap(vault_dir, &wrap)?;
    let (loaded_id, is_fresh_id) = load_or_create_local_identity_with_wrap(vault_dir, initial_handle, &wrap)?;
    let local_recovery_secret = load_recovery_secret_with_wrap(vault_dir, &wrap);
    Ok(BootIdentityMaterial {
        device_id,
        device_sig_vk,
        device_sig_sk,
        loaded_id,
        is_fresh_id,
        local_recovery_secret,
    })
}

fn load_or_create_device_transport_key_with_wrap(
    vault_dir: &VaultDirPath, wrap: &VaultAeadKey,
) -> Result<(DeviceId, MlDsaVerifyingKey, MlDsaSigningKey), UiError> {
    let key = VaultAeadKey::derive_with_key(KdfDomain::new("mycelium-device-transport-wrap"), wrap);
    let path = vault_dir.join_file(DEVICE_TRANSPORT_KEY_FILE);
    if let Ok(bytes) = std::fs::read(&path) {
        let sealed = SealedCiphertext::from_vec(bytes);
        if let Some(pt) =
            open_magic_blob(DEVICE_TRANSPORT_SEAL_MAGIC, &key, DEVICE_TRANSPORT_AAD, &sealed, ByteCount::new(65_536))
        {
            if let Ok(dec) = ciborium::from_reader::<PersistedDeviceTransportKey, _>(pt.as_slice()) {
                if let (Ok(vk), Ok(sk)) = (
                    MlDsaVerifyingKey::try_from_vec(dec.device_sig_vk.clone()),
                    MlDsaSigningKey::try_from_slice(&dec.device_sig_sk),
                ) {
                    if vk.derive_device_id() == dec.device_id {
                        return Ok((dec.device_id, vk, sk));
                    }
                }
            }
        }
    }
    let (did, vk, sk) = generate_device_transport_keys()?;
    let payload = PersistedDeviceTransportKey {
        device_id: did,
        device_sig_vk: vk.as_bytes().to_vec(),
        device_sig_sk: sk.as_bytes().to_vec(),
    };
    let mut raw = Zeroizing::new(Vec::with_capacity(4096));
    ciborium::into_writer(&payload, &mut *raw).map_err(|e| UiError::InvalidIpcRequest(format!("encode dev key: {e}")))?;
    let sealed =
        seal_magic_blob(DEVICE_TRANSPORT_SEAL_MAGIC, &key, DEVICE_TRANSPORT_AAD, &OpaqueRecordPayload::from_slice(&raw))?;
    write_bytes_atomic_sync(&path, sealed.as_bytes())?;
    Ok((did, vk, sk))
}

#[allow(dead_code)]
pub(crate) fn load_or_create_device_transport_key(
    vault_dir: &VaultDirPath,
) -> Result<(DeviceId, MlDsaVerifyingKey, MlDsaSigningKey), UiError> {
    let wrap = load_or_create_recovery_wrap_key(vault_dir)?;
    load_or_create_device_transport_key_with_wrap(vault_dir, &wrap)
}

fn load_or_create_local_identity_with_wrap(
    vault_dir: &VaultDirPath, initial_handle: &FabricHandle, wrap: &VaultAeadKey,
) -> Result<(PersistedIdentityFile, bool), UiError> {
    let key = VaultAeadKey::derive_with_key(KdfDomain::new("mycelium-local-identity-wrap"), wrap);
    let path = vault_dir.join_file(LOCAL_IDENTITY_FILE);
    if let Ok(bytes) = std::fs::read(&path) {
        let sealed = SealedCiphertext::from_vec(bytes);
        if let Some(pt) =
            open_magic_blob(LOCAL_IDENTITY_SEAL_MAGIC, &key, LOCAL_IDENTITY_AAD, &sealed, ByteCount::new(128 * 1024))
        {
            if let Ok(id) = ciborium::from_reader::<PersistedIdentityFile, _>(pt.as_slice()) {
                if *blake3::hash(&id.suite03_vk).as_bytes() == *id.root_id.as_bytes() && !id.suite03_sk.is_empty() {
                    return Ok((id, false));
                }
            }
        }
    }
    let (vk, sk, pms) = generate_suite03_identity_keys()?;
    let id = PersistedIdentityFile {
        root_id: vk.derive_root_id(),
        suite03_vk: vk.as_bytes().to_vec(),
        suite03_sk: sk.as_bytes().to_vec(),
        preimage_master_seed: *pms.as_bytes(),
        handle: initial_handle.clone(),
        backup_revision: BackupRevision::ZERO,
    };
    save_local_identity_with_wrap(vault_dir, &id, wrap)?;
    Ok((id, true))
}

#[allow(dead_code)]
pub(crate) fn load_or_create_local_identity(
    vault_dir: &VaultDirPath, initial_handle: &FabricHandle,
) -> Result<(PersistedIdentityFile, bool), UiError> {
    let wrap = load_or_create_recovery_wrap_key(vault_dir)?;
    load_or_create_local_identity_with_wrap(vault_dir, initial_handle, &wrap)
}

fn save_local_identity_with_wrap(
    vault_dir: &VaultDirPath, id: &PersistedIdentityFile, wrap: &VaultAeadKey,
) -> Result<(), UiError> {
    let key = VaultAeadKey::derive_with_key(KdfDomain::new("mycelium-local-identity-wrap"), wrap);
    let mut raw = Zeroizing::new(Vec::with_capacity(8192));
    ciborium::into_writer(id, &mut *raw).map_err(|e| UiError::InvalidIpcRequest(format!("encode id: {e}")))?;
    let sealed = seal_magic_blob(LOCAL_IDENTITY_SEAL_MAGIC, &key, LOCAL_IDENTITY_AAD, &OpaqueRecordPayload::from_slice(&raw))?;
    write_bytes_atomic_sync(&vault_dir.join_file(LOCAL_IDENTITY_FILE), sealed.as_bytes())
}

pub(crate) fn save_local_identity(vault_dir: &VaultDirPath, id: &PersistedIdentityFile) -> Result<(), UiError> {
    let wrap = load_or_create_recovery_wrap_key(vault_dir)?;
    save_local_identity_with_wrap(vault_dir, id, &wrap)
}

fn load_recovery_secret_with_wrap(vault_dir: &VaultDirPath, wrap: &VaultAeadKey) -> Option<RecoverySecret> {
    let bytes = std::fs::read(vault_dir.join_file(RECOVERY_SECRET_KEY_FILE)).ok()?;
    let sealed = SealedCiphertext::from_vec(bytes);
    let pt = open_magic_blob(RECOVERY_SECRET_SEAL_MAGIC, wrap, RECOVERY_SECRET_AAD, &sealed, ByteCount::new(128))?;
    RecoverySecret::try_from_slice(&pt).ok()
}

#[allow(dead_code)]
pub(crate) fn load_recovery_secret(vault_dir: &VaultDirPath) -> Option<RecoverySecret> {
    let wrap = load_or_create_recovery_wrap_key(vault_dir).ok()?;
    load_recovery_secret_with_wrap(vault_dir, &wrap)
}

pub(crate) fn save_recovery_secret(vault_dir: &VaultDirPath, secret: &RecoverySecret) -> Result<(), UiError> {
    let wrap = load_or_create_recovery_wrap_key(vault_dir)?;
    let sealed = seal_magic_blob(
        RECOVERY_SECRET_SEAL_MAGIC,
        &wrap,
        RECOVERY_SECRET_AAD,
        &OpaqueRecordPayload::from_slice(secret.as_bytes()),
    )?;
    write_bytes_atomic_sync(&vault_dir.join_file(RECOVERY_SECRET_KEY_FILE), sealed.as_bytes())
}

pub(crate) fn fabric_vault_aead_key(local_suite03_sk: &MlDsaSigningKey) -> VaultAeadKey {
    VaultAeadKey::derive_from_signing_key(KdfDomain::new("mycelium-local-social-state-key"), local_suite03_sk)
}

pub(crate) fn register_blob_in_streamer(
    streamer: &MycblobStreamer, filename: &AssetFilename, mime: &MimeType, bytes: &BlobPlaintext,
) -> Result<MycblobUriString, UiError> {
    let kind = if mime.as_str().starts_with("image/") {
        "image"
    } else if mime.as_str().starts_with("video/") {
        "video"
    } else {
        "file"
    };
    let safe_filename = AssetFilename::sanitized(Some(filename.as_str()), kind, mime);
    let k_media = VaultAeadKey::generate()?;
    let bao_root_raw = streamer.put_asset(safe_filename.as_str(), mime.as_str(), *k_media.as_bytes(), bytes.as_bytes())?;
    MycblobUriString::try_from_parts(BaoRoot::from_raw_bytes(bao_root_raw), &safe_filename)
}

pub(crate) fn serve_blob_from_streamer(
    streamer: &MycblobStreamer, bao_root: BaoRoot, filename: &AssetFilename, range_header: &HttpRangeHeader,
) -> Result<MycblobResponse, UiError> {
    streamer.serve_range(bao_root.as_bytes(), filename.as_str(), range_header.as_opt_str())
}

// ---------------------------------------------------------------------------
// Shared Wire Compression & Stateless OSC AEAD/KEM Custody Codec
// ---------------------------------------------------------------------------

/// Inner bundle sealed inside an OSC `0x01` or `0x02` cloaked custody capsule.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CloakedCustodyBundle {
    #[serde(default)]
    pub commits: Vec<SignedScopeEpochCommit>,
    #[serde(default)]
    pub sender_manifest: Option<SignedDeviceManifest>,
    #[serde(default)]
    pub sender_scope_anchor: Option<([u8; 32], [u8; 8], [u8; 24])>,
    #[serde(default)]
    pub pair_osc_secret: Option<([u8; 32], [u8; 32])>,
    pub capsule: SpacetimeCapsule,
    pub nullifier_preimage: [u8; 32],
}

/// Custodian admission metadata used by Little's-Law pruning and spray-focus forwarding.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LocalCustodyMeta {
    #[serde(default)]
    pub admitted_unix_s: UnixSecs,
    #[serde(default)]
    pub local_spray_quota: SprayQuota,
    #[serde(default)]
    pub payload_bytes: u32,
    #[serde(default, skip_serializing)]
    pub local_origin_target_root: Option<RootId>,
    #[serde(default)]
    pub proximity_conductance: Option<ProximityConductanceQ16>,
    #[serde(default)]
    pub nullified_at_unix_s: Option<UnixSecs>,
}

/// Outbound delivery tracker for sender-side custody nullifier acknowledgment.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct OutboundCustodyTracker {
    #[serde(default)]
    pub target_root: RootId,
    #[serde(default)]
    pub entity_id: EntityId,
    #[serde(default)]
    pub sent_hlc_ms: HlcPhysicalMs,
    #[serde(default)]
    pub delivered_hlc_ms: Option<HlcPhysicalMs>,
}

pub(crate) fn encode_cbor_myz9<T: Serialize>(value: &T) -> Result<OpaqueRecordPayload, UiError> {
    let mut raw = Zeroizing::new(Vec::with_capacity(1024));
    ciborium::into_writer(value, &mut *raw).map_err(|e| UiError::InvalidIpcRequest(format!("CBOR encode error: {e}")))?;
    let comp = compress_myz9_zeroizing(&raw, MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES as usize)?;
    Ok(OpaqueRecordPayload::from_slice(&comp))
}

pub(crate) fn decode_cbor_myz9<T: serde::de::DeserializeOwned>(bytes: &SealedCiphertext) -> Option<T> {
    let dec = decompress_myz9_zeroizing(bytes.as_bytes(), MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES as usize).ok()?;
    ciborium::from_reader(dec.as_slice()).ok()
}

pub(crate) fn osc_derive_pair_keys(secret: &OscPairSecret) -> (OscDetectKey, OscCloakKey) {
    (
        OscDetectKey::from_raw_bytes(blake3::derive_key("mycelium-osc-detect", secret.as_bytes())),
        OscCloakKey::from_raw_bytes(blake3::derive_key("mycelium-osc-cloak", secret.as_bytes())),
    )
}

pub(crate) fn osc_derive_recovery_keys(secret: &RecoverySecret) -> (OscDetectKey, OscCloakKey) {
    (
        OscDetectKey::from_raw_bytes(blake3::derive_key("mycelium-osc-recovery-detect", secret.as_bytes())),
        OscCloakKey::from_raw_bytes(blake3::derive_key("mycelium-osc-recovery-cloak", secret.as_bytes())),
    )
}

pub(crate) fn osc_aead_key_and_iv(k_cloak: &OscCloakKey, nonce_16: Nonce16, drop_tag: DropTag) -> (VaultAeadKey, Nonce24) {
    let mut ikm = Zeroizing::new([0u8; 48]);
    ikm[..32].copy_from_slice(k_cloak.as_bytes());
    ikm[32..].copy_from_slice(nonce_16.as_bytes());
    let aead_key = VaultAeadKey::from_raw_bytes(blake3::derive_key("mycelium-osc-aead", &*ikm));
    let iv_full = blake3::derive_key("mycelium-osc-iv", drop_tag.as_bytes());
    let mut iv = [0u8; 24];
    iv.copy_from_slice(&iv_full[..24]);
    (aead_key, Nonce24::from_raw_bytes(iv))
}

pub(crate) fn osc_pack_and_pad_bundle(bundle: &CloakedCustodyBundle) -> Result<Zeroizing<Vec<u8>>, UiError> {
    let mut cbor = Zeroizing::new(Vec::with_capacity(512));
    ciborium::into_writer(bundle, &mut *cbor).map_err(|e| UiError::InvalidIpcRequest(format!("OSC bundle CBOR encode: {e}")))?;
    let padded_len = select_cloaked_dyadic_tier_bytes(4usize.saturating_add(cbor.len()));
    let mut plain = Zeroizing::new(vec![0u8; padded_len]);
    plain[..4].copy_from_slice(&(cbor.len() as u32).to_le_bytes());
    plain[4..4 + cbor.len()].copy_from_slice(&cbor);
    Ok(plain)
}

pub(crate) fn osc_unpad_and_decode_bundle(plain: &OpaqueRecordPayload) -> Option<CloakedCustodyBundle> {
    let bytes = plain.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    let cbor_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if bytes.len() < 4usize.saturating_add(cbor_len) {
        return None;
    }
    ciborium::from_reader(&bytes[4..4 + cbor_len]).ok()
}

fn osc_finish_cloaked_capsule(
    k_cloak: &OscCloakKey, nonce_16: Nonce16, drop_tag: DropTag, coarse_hlc_ms: HlcPhysicalMs, spray_quota: SprayQuota,
    bundle: &CloakedCustodyBundle, prefix: &OpaqueRecordPayload,
) -> Result<SpacetimeCapsule, UiError> {
    let plain = osc_pack_and_pad_bundle(bundle)?;
    let (aead_key, aead_iv) = osc_aead_key_and_iv(k_cloak, nonce_16, drop_tag);
    let ct = xchacha20_poly1305_encrypt(aead_key.as_bytes(), aead_iv.as_bytes(), drop_tag.as_bytes(), &plain)?;
    let mut outer_ct = Vec::with_capacity(prefix.as_bytes().len() + ct.len());
    outer_ct.extend_from_slice(prefix.as_bytes());
    outer_ct.extend_from_slice(&ct);
    let outer_eid = NullifierPreimage::from_raw_bytes(bundle.nullifier_preimage).outer_entity_id();
    Ok(SpacetimeCapsule::new_cloaked_custody(
        *drop_tag.as_bytes(),
        *outer_eid.as_bytes(),
        [0u8; 16],
        coarse_hlc_ms.get(),
        u32::from(spray_quota.get()),
        outer_ct,
        [0u8; 56],
    ))
}

pub(crate) fn osc_seal_symmetric(
    k_detect: &OscDetectKey, k_cloak: &OscCloakKey, coarse_hlc_ms: HlcPhysicalMs, spray_quota: SprayQuota,
    bundle: &CloakedCustodyBundle,
) -> Result<SpacetimeCapsule, UiError> {
    let nonce_16 = Nonce16::generate()?;
    let tag_full = blake3::keyed_hash(k_detect.as_bytes(), nonce_16.as_bytes());
    let mut drop_tag_raw = [0u8; 32];
    drop_tag_raw[..16].copy_from_slice(nonce_16.as_bytes());
    drop_tag_raw[16..].copy_from_slice(&tag_full.as_bytes()[..16]);
    osc_finish_cloaked_capsule(
        k_cloak,
        nonce_16,
        DropTag::from_raw_bytes(drop_tag_raw),
        coarse_hlc_ms,
        spray_quota,
        bundle,
        &OpaqueRecordPayload::from_slice(&[0x01]),
    )
}

pub(crate) fn osc_seal_kem(
    target_root: RootId, target_kem_ek: &MlKemEncapsKey, coarse_hlc_ms: HlcPhysicalMs, spray_quota: SprayQuota,
    bundle: &CloakedCustodyBundle,
) -> Result<SpacetimeCapsule, UiError> {
    let (kem_ct, ss) = Suite03MlKem1024MlDsa87.kem_encaps(target_kem_ek.as_bytes())?;
    let mut nonce_raw = *Nonce16::generate()?.as_bytes();
    let fmd = blake3::derive_key("mycelium-fmd", target_root.as_bytes());
    nonce_raw[0] = fmd[0];
    nonce_raw[1] = (nonce_raw[1] & 0x0F) | (fmd[1] & 0xF0);
    let nonce_16 = Nonce16::from_raw_bytes(nonce_raw);
    let tag_16 = Nonce16::generate()?;
    let mut drop_tag_raw = [0u8; 32];
    drop_tag_raw[..16].copy_from_slice(nonce_16.as_bytes());
    drop_tag_raw[16..].copy_from_slice(tag_16.as_bytes());
    let k_cloak = OscCloakKey::from_raw_bytes(blake3::derive_key("mycelium-osc-kem-cloak", &ss.0));
    let kem_len_u16 = u16::try_from(kem_ct.len()).map_err(|_| UiError::InvalidIpcRequest("KEM ciphertext exceeds u16".into()))?;
    let mut prefix = Vec::with_capacity(3 + kem_ct.len());
    prefix.push(0x02);
    prefix.extend_from_slice(&kem_len_u16.to_le_bytes());
    prefix.extend_from_slice(&kem_ct);
    osc_finish_cloaked_capsule(
        &k_cloak,
        nonce_16,
        DropTag::from_raw_bytes(drop_tag_raw),
        coarse_hlc_ms,
        spray_quota,
        bundle,
        &OpaqueRecordPayload::from_vec(prefix),
    )
}

fn osc_decrypt_and_verify_with_cloak(
    k_cloak: &OscCloakKey, nonce_16: Nonce16, drop_tag: DropTag, ct: &SealedCiphertext, expected_eid: EntityId,
) -> Option<CloakedCustodyBundle> {
    let (aead_key, aead_iv) = osc_aead_key_and_iv(k_cloak, nonce_16, drop_tag);
    let plain = xchacha20_poly1305_decrypt(aead_key.as_bytes(), aead_iv.as_bytes(), drop_tag.as_bytes(), ct.as_bytes()).ok()?;
    let bundle = osc_unpad_and_decode_bundle(&OpaqueRecordPayload::from_vec(plain))?;
    (*blake3::hash(&bundle.nullifier_preimage).as_bytes() == *expected_eid.as_bytes()).then_some(bundle)
}

pub(crate) fn osc_try_unwrap_bundle(
    recovery_secret: Option<&RecoverySecret>, osc_receive_keys: &HashMap<OscDetectKey, (RootId, OscCloakKey)>,
    local_root_id: RootId, local_kem_pair: Option<&(MlKemEncapsKey, MlKemDecapsKey)>, cap: &SpacetimeCapsule,
) -> Option<CloakedCustodyBundle> {
    if !cap.header.is_cloaked_custody() || cap.header.is_tombstone() || cap.encrypted_payload.is_empty() {
        return None;
    }
    let drop_tag = DropTag::from_raw_bytes(cap.header.scope_id);
    let expected_eid = EntityId::from_raw_bytes(cap.header.entity_id);
    let nonce_raw: [u8; 16] = drop_tag.as_bytes()[..16].try_into().ok()?;
    let nonce_16 = Nonce16::from_raw_bytes(nonce_raw);
    match cap.encrypted_payload[0] {
        0x01 => {
            let ct = SealedCiphertext::from_slice(&cap.encrypted_payload[1..]);
            let tag_16 = &drop_tag.as_bytes()[16..];
            recovery_secret
                .map(osc_derive_recovery_keys)
                .into_iter()
                .chain(osc_receive_keys.iter().map(|(kd, (_, kc))| (*kd, kc.clone())))
                .filter(|(kd, _)| {
                    bool::from(blake3::keyed_hash(kd.as_bytes(), nonce_16.as_bytes()).as_bytes()[..16].ct_eq(tag_16))
                })
                .find_map(|(_, kc)| osc_decrypt_and_verify_with_cloak(&kc, nonce_16, drop_tag, &ct, expected_eid))
        }
        0x02 => {
            let payload = &cap.encrypted_payload;
            if payload.len() < 3 {
                return None;
            }
            let fmd = blake3::derive_key("mycelium-fmd", local_root_id.as_bytes());
            if nonce_raw[0] != fmd[0] || (nonce_raw[1] & 0xF0) != (fmd[1] & 0xF0) {
                return None;
            }
            let kem_len = u16::from_le_bytes([payload[1], payload[2]]) as usize;
            if payload.len() < 3usize.saturating_add(kem_len).saturating_add(16) {
                return None;
            }
            let (ek, dk) = local_kem_pair?;
            let ss = Suite03MlKem1024MlDsa87.kem_decaps(dk.as_bytes(), ek.as_bytes(), &payload[3..3 + kem_len]).ok()?;
            let k_cloak = OscCloakKey::from_raw_bytes(blake3::derive_key("mycelium-osc-kem-cloak", &ss.0));
            let ct = SealedCiphertext::from_slice(&payload[3 + kem_len..]);
            osc_decrypt_and_verify_with_cloak(&k_cloak, nonce_16, drop_tag, &ct, expected_eid)
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PurgeCheckPolicy {
    EnforcePurgeFilter,
    BypassForSystemControl,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ScopeRatchetsCborRef<'a>(pub(crate) &'a [u8]);

impl ScopeRatchetsCborRef<'_> {
    pub(crate) const EMPTY: Self = Self(&[]);
}

/// Internal control-plane payloads transported inside `ScopePolicy::SystemControl` capsules.
#[derive(Clone, Debug)]
pub(crate) enum SystemControlPayload {
    ScopeEpochCommit(SignedScopeEpochCommit),
    DeviceManifest(SignedDeviceManifest),
    ApkUpdateGossip { manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation },
    ApkEquivocation(ApkEquivocationProof),
    DampCert(DampCert),
    LocalFloodSlash(LocalFloodSlash),
    Unknown { raw_cbor: Vec<u8> },
}

#[derive(Serialize)]
enum KnownSystemControlPayloadRef<'a> {
    ScopeEpochCommit(&'a SignedScopeEpochCommit),
    DeviceManifest(&'a SignedDeviceManifest),
    ApkUpdateGossip { manifest: &'a Option<ApkReleaseManifest>, witness: &'a ApkWitnessAttestation },
    ApkEquivocation(&'a ApkEquivocationProof),
    DampCert(&'a DampCert),
    LocalFloodSlash(&'a LocalFloodSlash),
}

#[derive(Deserialize)]
enum KnownSystemControlPayloadOwned {
    ScopeEpochCommit(SignedScopeEpochCommit),
    DeviceManifest(SignedDeviceManifest),
    ApkUpdateGossip { manifest: Option<ApkReleaseManifest>, witness: ApkWitnessAttestation },
    ApkEquivocation(ApkEquivocationProof),
    DampCert(DampCert),
    LocalFloodSlash(LocalFloodSlash),
}

impl From<KnownSystemControlPayloadOwned> for SystemControlPayload {
    fn from(v: KnownSystemControlPayloadOwned) -> Self {
        use KnownSystemControlPayloadOwned as K;
        match v {
            K::ScopeEpochCommit(c) => Self::ScopeEpochCommit(c),
            K::DeviceManifest(m) => Self::DeviceManifest(m),
            K::ApkUpdateGossip { manifest, witness } => Self::ApkUpdateGossip { manifest, witness },
            K::ApkEquivocation(p) => Self::ApkEquivocation(p),
            K::DampCert(c) => Self::DampCert(c),
            K::LocalFloodSlash(s) => Self::LocalFloodSlash(s),
        }
    }
}

impl Serialize for SystemControlPayload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use KnownSystemControlPayloadRef as R;
        match self {
            Self::ScopeEpochCommit(c) => R::ScopeEpochCommit(c).serialize(serializer),
            Self::DeviceManifest(m) => R::DeviceManifest(m).serialize(serializer),
            Self::ApkUpdateGossip { manifest, witness } => R::ApkUpdateGossip { manifest, witness }.serialize(serializer),
            Self::ApkEquivocation(p) => R::ApkEquivocation(p).serialize(serializer),
            Self::DampCert(c) => R::DampCert(c).serialize(serializer),
            Self::LocalFloodSlash(s) => R::LocalFloodSlash(s).serialize(serializer),
            Self::Unknown { raw_cbor } => ciborium::from_reader::<ciborium::Value, _>(raw_cbor.as_slice())
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SystemControlPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?;
        if let Ok(known) = val.deserialized::<KnownSystemControlPayloadOwned>() {
            return Ok(Self::from(known));
        }
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&val, &mut raw_cbor).map_err(serde::de::Error::custom)?;
        Ok(Self::Unknown { raw_cbor })
    }
}

pub(crate) fn derive_fabric_wal_key(domain: WalKeyDomain, vault_key: &VaultAeadKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive_key(domain.context_str(), vault_key.as_bytes()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockedDissolutionAllowance {
    AllowDissolution,
    StrictDeny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityFreshness {
    Fresh,
    Existing,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OfflinePresenceHint {
    pub udp_addr: Option<EndpointSpec>,
    pub mode: Option<PairModeKind>,
    pub display_name_hint: Option<DisplayNameHint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CloakedOrigin {
    Direct,
    Cloaked,
}

impl CloakedOrigin {
    #[must_use]
    pub(crate) const fn is_cloaked(self) -> bool {
        matches!(self, Self::Cloaked)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalDeviceInclusion {
    IncludeSelf,
    ExcludeSelf,
}

pub(crate) struct ManifestInitContext<'a> {
    pub saved_manifest: Option<SignedDeviceManifest>,
    pub local_root_id: RootId,
    pub local_peer_id: DeviceId,
    pub device_sig_vk: &'a MlDsaVerifyingKey,
    pub local_kem_ek: &'a MlKemEncapsKey,
    pub suite03_vk: &'a MlDsaVerifyingKey,
    pub suite03_sk: &'a MlDsaSigningKey,
    pub preimage_seed: &'a PreimageMasterSeed,
    pub now_ms: HlcPhysicalMs,
    pub local_cap_rights: CapabilityRights,
    pub local_posture_tier: AttestationPosture,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IncomingManifestEpochOrder {
    Newer,
    EqualOrOlder,
}

pub(crate) fn merge_constellation_device_entries(
    local_entry: &ConstellationDeviceEntry,
    incoming_entry: &ConstellationDeviceEntry,
    epoch_order: IncomingManifestEpochOrder,
) -> ConstellationDeviceEntry {
    let incoming_epoch_newer = epoch_order == IncomingManifestEpochOrder::Newer;
    let prefer_incoming = incoming_entry.added_hlc_ms > local_entry.added_hlc_ms
        || (incoming_entry.added_hlc_ms == local_entry.added_hlc_ms
            && ((incoming_entry.platform_cred_cbor.is_some() && local_entry.platform_cred_cbor.is_none())
                || (incoming_epoch_newer
                    && (incoming_entry.platform_cred_cbor.is_some()
                        || local_entry.platform_cred_cbor.is_none()))));
    let (primary, secondary) = if prefer_incoming {
        (incoming_entry, local_entry)
    } else {
        (local_entry, incoming_entry)
    };
    let mut merged = primary.clone();
    if merged.platform_cred_cbor.is_none()
        && secondary.platform_cred_cbor.is_some()
        && merged.posture_tier == secondary.posture_tier
    {
        merged.platform_cred_cbor = secondary.platform_cred_cbor.clone();
    }
    if merged.static_kem_ek.is_empty() && !secondary.static_kem_ek.is_empty() {
        merged.static_kem_ek = secondary.static_kem_ek.clone();
    }
    merged
}

pub(crate) fn attach_trace_sink_slot(slot: &StdMutex<Option<Arc<FabricTraceSink>>>, sink: Option<Arc<FabricTraceSink>>) {
    if let Ok(mut guard) = slot.lock() {
        *guard = sink;
    }
}

pub(crate) fn read_trace_sink_slot(slot: &StdMutex<Option<Arc<FabricTraceSink>>>) -> Option<Arc<FabricTraceSink>> {
    slot.lock().ok().and_then(|g| g.clone())
}

pub(crate) fn sysctrl_manifest_entity_id(root_id: RootId) -> EntityId {
    EntityId::from_raw_bytes(blake3::derive_key("mycelium-sysctrl-manifest", root_id.as_bytes()))
}

pub(crate) fn sysctrl_commit_entity_id(scope_id: ScopeId, epoch_tag: EpochTag) -> EntityId {
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(scope_id.as_bytes());
    buf[32..40].copy_from_slice(epoch_tag.as_bytes());
    EntityId::from_raw_bytes(blake3::derive_key("mycelium-sysctrl-commit", &buf))
}

fn sysctrl_apk_entity_id(ctx: &BlobAad, witness_root_id: RootId, version_code: ApkVersionCode) -> EntityId {
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(witness_root_id.as_bytes());
    buf[32..40].copy_from_slice(&version_code.get().to_le_bytes());
    let domain = std::str::from_utf8(ctx.as_bytes()).unwrap_or("mycelium-sysctrl-apk");
    EntityId::from_raw_bytes(blake3::derive_key(domain, &buf))
}

pub(crate) fn sysctrl_apk_gossip_entity_id(witness_root_id: RootId, version_code: ApkVersionCode) -> EntityId {
    sysctrl_apk_entity_id(&BlobAad::new(b"mycelium-sysctrl-apk-gossip"), witness_root_id, version_code)
}

pub(crate) fn sysctrl_apk_equiv_entity_id(witness_root_id: RootId, version_code: ApkVersionCode) -> EntityId {
    sysctrl_apk_entity_id(&BlobAad::new(b"mycelium-sysctrl-apk-equiv"), witness_root_id, version_code)
}

pub(crate) fn sysctrl_damp_cert_entity_id(accused: PrincipalId) -> EntityId {
    EntityId::from_raw_bytes(blake3::derive_key("mycelium-sysctrl-damp-cert", accused.as_bytes()))
}

pub(crate) fn sysctrl_flood_slash_entity_id(key_image: KeyImage32, burst_window: RlnBurstWindow) -> EntityId {
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(key_image.as_bytes());
    buf[32..40].copy_from_slice(&burst_window.0.to_le_bytes());
    EntityId::from_raw_bytes(blake3::derive_key("mycelium-sysctrl-flood-slash", &buf))
}

pub(crate) fn encode_system_control_payload(payload: &SystemControlPayload) -> Result<OpaqueRecordPayload, UiError> {
    encode_cbor_myz9(payload)
}

pub(crate) fn decode_system_control_payload(compressed: &SealedCiphertext) -> Option<SystemControlPayload> {
    decode_cbor_myz9(compressed)
}

pub(crate) fn capsule_to_fabric_record(cap: &SpacetimeCapsule, plaintext: Option<&OpaqueRecordPayload>) -> FabricRecord {
    FabricRecord {
        scope_id: ScopeId::from_raw_bytes(cap.header.scope_id),
        entity_id: EntityId::from_raw_bytes(cap.header.entity_id),
        parent_fold: ParentFold::from_raw_bytes(cap.header.parent_fold),
        hlc: HlcInstant::new(HlcPhysicalMs::new(cap.header.hlc_ms), HlcLogical::new(cap.header.hlc_logical)),
        is_tombstone: cap.header.is_tombstone(),
        is_edited: cap.header.is_edited(),
        author_root_id: RootId::from_raw_bytes(cap.author_root_id),
        sender_device_id: DeviceId::from_raw_bytes(cap.sender_device_id),
        policy: cap.policy.clone(),
        payload: if cap.header.is_tombstone() { OpaqueRecordPayload::default() } else { plaintext.cloned().unwrap_or_default() },
    }
}

#[inline]
#[must_use]
pub(crate) fn derive_friendship_state_entity_id(root_a: RootId, root_b: RootId) -> EntityId {
    let pair_scope = ScopeId::pair(root_a, root_b);
    EntityId::from_raw_bytes(blake3::derive_key("mycelium-friendship-state", pair_scope.as_bytes()))
}

#[inline]
#[must_use]
pub(crate) fn is_pair_friendship_state_capsule(local_root_id: RootId, peer_root_id: RootId, cap: &SpacetimeCapsule) -> bool {
    let expected_scope = ScopeId::pair(local_root_id, peer_root_id);
    let expected_eid = derive_friendship_state_entity_id(local_root_id, peer_root_id);
    cap.header.scope_id == *expected_scope.as_bytes() && cap.header.entity_id == *expected_eid.as_bytes()
}

fn host_hardware_platform_kind() -> mycelium_keystore::PlatformKind {
    if cfg!(target_os = "android") {
        mycelium_keystore::PlatformKind::AndroidStrongBoxTee
    } else if cfg!(target_os = "ios") {
        mycelium_keystore::PlatformKind::IosSecureEnclave
    } else if cfg!(target_os = "macos") {
        mycelium_keystore::PlatformKind::MacOsSecureEnclave
    } else if cfg!(target_os = "windows") {
        mycelium_keystore::PlatformKind::WindowsCngTpm2
    } else {
        mycelium_keystore::PlatformKind::LinuxTpm2
    }
}

fn mint_hardware_platform_cred_cbor(
    local_root_id: RootId, local_peer_id: DeviceId, preimage_seed: &PreimageMasterSeed, now_ms: HlcPhysicalMs,
    posture_tier: AttestationPosture,
) -> Option<Vec<u8>> {
    if !posture_tier.is_hardware_attested() {
        return None;
    }
    let cred_seed = derive_key("mycelium-device-platform-cred-v1", preimage_seed.as_bytes());
    mycelium_keystore::mint_device_platform_cred(
        *local_peer_id.as_bytes(),
        host_hardware_platform_kind(),
        true,
        now_ms.get() / 1_000,
        *local_root_id.as_bytes(),
        &cred_seed,
    )
    .ok()
    .and_then(|cred| cred.to_cbor_bytes().ok())
}

pub(crate) fn make_local_constellation_entry(
    local_root_id: RootId, local_peer_id: DeviceId, preimage_seed: &PreimageMasterSeed, sig_vk_bytes: OpaqueRecordPayload,
    kem_ek_bytes: OpaqueRecordPayload, label: DeviceLabel, now_ms: HlcPhysicalMs, cap_rights: CapabilityRights,
    posture_tier: AttestationPosture,
) -> ConstellationDeviceEntry {
    let p0 = compute_device_scope_preimage_anchor(
        &preimage_seed.to_caps_seed(),
        ScopeId::self_root(local_root_id).as_bytes(),
        EpochTag8::ZERO,
    );
    let platform_cred_cbor =
        mint_hardware_platform_cred_cbor(local_root_id, local_peer_id, preimage_seed, now_ms, posture_tier);
    ConstellationDeviceEntry {
        device_id: *local_peer_id.as_bytes(),
        device_sig_vk: sig_vk_bytes.into_vec(),
        static_kem_ek: kem_ek_bytes.into_vec(),
        preimage_anchor_24: p0.into_bytes(),
        label: label.into_string(),
        added_hlc_ms: now_ms.get(),
        cap_rights: cap_rights.bits(),
        posture_tier: posture_tier.tier(),
        platform_cred_cbor,
    }
}

pub(crate) fn build_initial_or_upgraded_device_manifest(ctx: ManifestInitContext<'_>) -> Result<SignedDeviceManifest, UiError> {
    let now_s = ctx.now_ms.get() / 1_000;
    let (epoch, mut devices, revoked) = match ctx.saved_manifest {
        Some(mut m) => {
            if let Some(idx) = m.devices.iter().position(|d| d.device_id == *ctx.local_peer_id.as_bytes()) {
                let needs_cred_refresh = ctx.local_posture_tier.is_hardware_attested()
                    && !AttestationPosture::from_tier(
                        m.verified_external_posture_for_device(ctx.local_peer_id.as_bytes(), now_s),
                    )
                    .is_hardware_attested();
                if m.devices[idx].posture_tier == ctx.local_posture_tier.tier() && !needs_cred_refresh {
                    return Ok(m);
                }
                m.devices[idx].posture_tier = ctx.local_posture_tier.tier();
                m.devices[idx].platform_cred_cbor = mint_hardware_platform_cred_cbor(
                    ctx.local_root_id,
                    ctx.local_peer_id,
                    ctx.preimage_seed,
                    ctx.now_ms,
                    ctx.local_posture_tier,
                );
                return SignedDeviceManifest::sign(
                    *ctx.local_root_id.as_bytes(),
                    ctx.suite03_vk.as_bytes().to_vec(),
                    ctx.suite03_sk.as_bytes(),
                    m.epoch.saturating_add(1),
                    ctx.now_ms.get(),
                    m.devices,
                    m.revoked_device_ids,
                );
            }
            (m.epoch.saturating_add(1), m.devices, m.revoked_device_ids)
        }
        None => (1, Vec::new(), Vec::new()),
    };
    devices.push(make_local_constellation_entry(
        ctx.local_root_id,
        ctx.local_peer_id,
        ctx.preimage_seed,
        OpaqueRecordPayload::from_slice(ctx.device_sig_vk.as_bytes()),
        OpaqueRecordPayload::from_slice(ctx.local_kem_ek.as_bytes()),
        DeviceLabel::default(),
        ctx.now_ms,
        ctx.local_cap_rights,
        ctx.local_posture_tier,
    ));
    SignedDeviceManifest::sign(
        *ctx.local_root_id.as_bytes(),
        ctx.suite03_vk.as_bytes().to_vec(),
        ctx.suite03_sk.as_bytes(),
        epoch,
        ctx.now_ms.get(),
        devices,
        revoked,
    )
}

pub(crate) fn build_l2_custody_beacon(
    local_peer_id: DeviceId, unicast_port: UnicastPort, custody_burden_ewma: BurdenEwmaBps,
    custodian_capsules: &BTreeMap<(DropTag, EntityId), SpacetimeCapsule>,
) -> L2CustodyBeacon64 {
    let mut iblt_root_8b = [0u8; 8];
    let mut beacon = L2CustodyBeacon64 {
        cap_flags: L2_CAP_LINK_UNICAST | L2_CAP_WIFI_AWARE_NAN | L2_CAP_BLE5_EXT_ADV,
        aperture_k: compute_custody_aperture_k(custody_burden_ewma.get(), 65_536),
        iblt_root_8b: [0u8; 8],
        locus_prefix_4b: core::array::from_fn(|i| local_peer_id.as_bytes()[i]),
        unicast_port: unicast_port.get(),
        mailbox_bloom_40b: [0u8; 40],
    };
    for (&(drop_tag, _), cap) in custodian_capsules {
        let d = cap.state_digest();
        for i in 0..8 {
            iblt_root_8b[i] ^= d[i];
        }
        if cap.header.is_cloaked_custody() && !cap.header.is_tombstone() {
            beacon.insert_tag_hint(drop_tag.as_bytes());
        }
    }
    beacon.iblt_root_8b = iblt_root_8b;
    beacon
}

pub(crate) fn save_encrypted_cbor_vault_returning_digest<T: serde::Serialize>(
    vault_dir: &VaultDirPath, file_name: VaultFileName, magic: MagicHeader4, key: &VaultAeadKey, aad: BlobAad, value: &T,
) -> Result<[u8; 32], UiError> {
    let mut raw = Zeroizing::new(Vec::with_capacity(4096));
    ciborium::into_writer(value, &mut *raw).map_err(|e| UiError::InvalidIpcRequest(format!("encode encrypted vault: {e}")))?;
    let sealed = seal_magic_blob(magic, key, aad, &OpaqueRecordPayload::from_slice(&raw))?;
    let digest = *blake3::hash(sealed.as_bytes()).as_bytes();
    write_bytes_atomic_sync(&vault_dir.join_file(file_name), sealed.as_bytes())?;
    Ok(digest)
}

pub(crate) fn quarantine_vault_file_if_non_empty(src: &VaultFilePath, now_s: UnixSecs) {
    if std::fs::metadata(src.as_path()).is_ok_and(|m| m.len() > 0) {
        let mut dst = src.as_path().as_os_str().to_os_string();
        dst.push(format!(".corrupt.{}", now_s.get()));
        let _ = std::fs::rename(src.as_path(), std::path::PathBuf::from(dst));
    }
}

pub(crate) fn preserve_forward_compat_backup_if_non_empty(src: &VaultFilePath, persisted_ver: EpochNum, now_s: UnixSecs) {
    if std::fs::metadata(src.as_path()).is_ok_and(|m| m.len() > 0) {
        let mut dst = src.as_path().as_os_str().to_os_string();
        dst.push(format!(".v{}_backup.{}", persisted_ver.get(), now_s.get()));
        let _ = std::fs::copy(src.as_path(), std::path::PathBuf::from(dst));
    }
}

#[must_use]
pub(crate) fn boot_eigen_trust_from_snapshot(
    device_id: DeviceId, saved_snap: Option<EigenTrustSnapshot>,
) -> Arc<EigenTrustNetworkPort> {
    let local_principal = PrincipalId::from_device_id(device_id);
    Arc::new(
        saved_snap
            .filter(|snap| snap.local_peer == *device_id.as_bytes())
            .and_then(|snap| EigenTrustNetworkPort::from_snapshot(snap).ok())
            .unwrap_or_else(|| EigenTrustNetworkPort::new(local_principal)),
    )
}

#[must_use]
pub(crate) fn lookup_dht_author_in_map(
    records: &HashMap<RootId, SignedDhtAuthorRecord>, query: &AuthorDirectoryQuery,
) -> Option<SignedDhtAuthorRecord> {
    match query {
        AuthorDirectoryQuery::ByRoot(rid) => records.get(rid).cloned(),
        AuthorDirectoryQuery::ByHandle(handle) => {
            let key = handle.normalized_key();
            records
                .values()
                .find(|r| FabricHandle::normalize(&r.handle).is_ok_and(|h| h.normalized_key() == key))
                .cloned()
        }
    }
}

#[must_use]
pub(crate) fn restore_scope_ratchets_from_cbor(
    cbor: ScopeRatchetsCborRef<'_>, preimage_seed: &PreimageMasterSeed,
) -> ScopeRatchetManager {
    let mut ratchets = (!cbor.0.is_empty())
        .then(|| ScopeRatchetManager::from_cbor(cbor.0).ok())
        .flatten()
        .unwrap_or_default();
    ratchets.set_local_preimage_seed(preimage_seed.to_caps_seed());
    ratchets
}

pub(crate) fn generate_suite03_kem_from_sig_sk(
    device_sig_sk: &MlDsaSigningKey,
) -> Result<(MlKemEncapsKey, MlKemDecapsKey), UiError> {
    let static_kem_seed = derive_static_kem_seed_from_sig_sk(device_sig_sk.as_bytes());
    let (ek_raw, dk_raw) = Suite03MlKem1024MlDsa87.kem_keygen(&static_kem_seed)?;
    Ok((MlKemEncapsKey::try_from_vec(ek_raw)?, MlKemDecapsKey::try_from_zeroizing(dk_raw)?))
}

pub(crate) struct ApkGossipPayloadPlan {
    pub witness: ApkWitnessAttestation,
    pub gossip_author: RootId,
    pub gossip_eid: EntityId,
    pub gossip_payload: SystemControlPayload,
    pub equiv_payload: Option<(RootId, EntityId, SystemControlPayload)>,
}

pub(crate) struct ApkChunkSliceInput<'a> {
    pub version_code: ApkVersionCode,
    pub bao_root: BaoRoot,
    pub chunk_group_index: u64,
    pub bao_slice: &'a [u8],
}

pub(crate) enum ApkChunkApplyOutcome {
    StagedReady(serde_json::Value),
    VerifiedNeedsMore(ApkVersionCode),
    NeedsMore(ApkVersionCode),
}

pub(crate) fn compute_apk_download_total_chunks(manifest: &ApkReleaseManifest) -> ApkDownloadProgress {
    ApkDownloadProgress {
        manifest: manifest.clone(),
        total_chunks: manifest.apk_size_bytes.div_ceil(APK_BAO_CHUNK_GROUP_BYTES as u64),
        verified_chunks: BTreeMap::new(),
        next_request_chunk: 0,
    }
}

pub(crate) struct SystemControlIngestOutcome {
    pub constellation_changed: bool,
    pub admitted_commit_scope: Option<ScopeId>,
    pub apk_check_version: Option<ApkVersionCode>,
    pub extra_equiv_payload: Option<(RootId, EntityId, SystemControlPayload)>,
    pub manifest_revoked_devices: Vec<DeviceId>,
    pub slashed_principal: Option<PrincipalId>,
    pub verified_manifest: Option<VerifiedDeviceManifest>,
}

pub(crate) fn emit_fabric_events(tx: &broadcast::Sender<FabricEvent>, events: Vec<FabricEvent>) {
    for ev in events {
        let _ = tx.send(ev);
    }
}

pub(crate) async fn export_friend_tickets_typed(transport: &Arc<dyn CapsuleTransport>) -> Vec<PairTicketUri> {
    transport.export_friend_ticket_uris(&[]).await.into_iter().filter_map(|u| PairTicketUri::try_from_str(&u).ok()).collect()
}

pub(crate) async fn send_capsule_frame(transport: &Arc<dyn CapsuleTransport>, peer_id: DeviceId, cap: SpacetimeCapsule) {
    let _ = transport.send_frame_to(*peer_id.as_bytes(), &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap))).await;
}

pub(crate) async fn broadcast_capsule_frame(
    transport: &Arc<dyn CapsuleTransport>, cap: SpacetimeCapsule, except: Option<DeviceId>,
) -> Result<PeerCount, UiError> {
    let raw_except: Vec<[u8; 32]> = except.into_iter().map(|id| *id.as_bytes()).collect();
    let count = transport.broadcast_frame_except(&MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap)), &raw_except).await?;
    Ok(PeerCount::new(count))
}

pub(crate) async fn active_bridge_endpoints(transport: &Arc<dyn CapsuleTransport>) -> Vec<EndpointSpec> {
    transport.active_bridge_spec_strings().await.into_iter().filter_map(|s| EndpointSpec::try_from_str(&s).ok()).collect()
}

#[inline]
#[must_use]
pub(crate) fn work_kib_from_bytes(bytes: ByteCount) -> WorkKib {
    WorkKib::new(bytes.get().div_ceil(1024).max(1))
}

pub(crate) fn dial_unconnected_ticket_uris_background(
    transport: &Arc<dyn CapsuleTransport>, local_pid: DeviceId, connected: &[ConnectedPeerInfo],
    ticket_uris: Vec<PairTicketUri>,
) {
    let connected_pids: HashSet<DeviceId> = connected.iter().map(|cp| DeviceId::from_raw_bytes(cp.peer_id)).collect();
    ticket_uris
        .into_iter()
        .filter_map(|u| u.decode_ticket().ok())
        .filter(|t| {
            let p = DeviceId::from_raw_bytes(t.peer_id_array());
            p != local_pid && !connected_pids.contains(&p)
        })
        .for_each(|t| {
            transport.spawn_dial_ticket_background(t);
        });
}

// ---------------------------------------------------------------------------
// Shared Bounded Collection Combinators (Hard-Cap Invariants)
// ---------------------------------------------------------------------------

#[inline]
pub(crate) fn bounded_btree_set_insert<T: Ord>(set: &mut BTreeSet<T>, val: T, max_cap: TableSlotCap) -> bool {
    let cap = max_cap.get();
    if cap == 0 {
        return false;
    }
    if set.contains(&val) {
        return false;
    }
    while set.len() >= cap {
        let _ = set.pop_first();
    }
    set.insert(val)
}

#[inline]
pub(crate) fn bounded_hash_set_insert<T: Eq + std::hash::Hash + Ord + Clone>(
    set: &mut HashSet<T>, val: T, max_cap: TableSlotCap,
) -> bool {
    let cap = max_cap.get();
    if cap == 0 {
        return false;
    }
    if set.contains(&val) {
        return false;
    }
    while set.len() >= cap {
        let Some(victim) = set.iter().min().cloned() else { break };
        set.remove(&victim);
    }
    set.insert(val)
}

#[inline]
pub(crate) fn bounded_btree_map_insert<K: Ord + Clone, V>(
    map: &mut BTreeMap<K, V>, key: K, val: V, max_cap: TableSlotCap, protected: Option<&K>,
) {
    let cap = max_cap.get();
    if cap == 0 {
        return;
    }
    if !map.contains_key(&key) {
        while map.len() >= cap {
            let victim = map.keys().find(|&k| Some(k) != protected).cloned();
            let Some(vk) = victim else { return };
            map.remove(&vk);
        }
    }
    map.insert(key, val);
}

#[inline]
pub(crate) fn bounded_hash_map_insert<K: Eq + std::hash::Hash + Ord + Clone, V>(
    map: &mut HashMap<K, V>, key: K, val: V, max_cap: TableSlotCap, protected: Option<&K>,
) {
    let cap = max_cap.get();
    if cap == 0 {
        return;
    }
    if !map.contains_key(&key) {
        while map.len() >= cap {
            let victim = map.keys().filter(|&k| Some(k) != protected).min().cloned();
            let Some(vk) = victim else { return };
            map.remove(&vk);
        }
    }
    map.insert(key, val);
}

pub(crate) fn bounded_scope_commit_insert(
    map: &mut HashMap<ScopeId, Vec<SignedScopeEpochCommit>>,
    sid: ScopeId,
    commit: SignedScopeEpochCommit,
) -> bool {
    use crate::verified_fabric_fsm::{MAX_KERNEL_COMMITS_PER_SCOPE, MAX_KERNEL_SCOPE_COMMIT_SCOPES};
    if !map.contains_key(&sid) && map.len() >= MAX_KERNEL_SCOPE_COMMIT_SCOPES {
        if let Some(victim) = map
            .iter()
            .min_by_key(|&(&k, list)| (list.last().map_or(0, |c| c.epoch_num), k))
            .map(|(&k, _)| k)
        {
            map.remove(&victim);
        }
    }
    let list = map.entry(sid).or_default();
    if list.iter().any(|c| c.epoch_num == commit.epoch_num && c.epoch_tag == commit.epoch_tag) {
        return false;
    }
    list.push(commit);
    list.sort_by_key(|c| c.epoch_num);
    if list.len() > MAX_KERNEL_COMMITS_PER_SCOPE {
        let drop_n = list.len() - MAX_KERNEL_COMMITS_PER_SCOPE;
        list.drain(..drop_n);
    }
    true
}

pub(crate) fn bounded_peer_contact_roots_insert(
    map: &mut HashMap<RootId, Vec<RootId>>,
    peer_root: RootId,
    mut roots: Vec<RootId>,
) {
    use crate::verified_fabric_fsm::{
        MAX_MESH_CONTACT_ROOTS_PER_PEER, MAX_MESH_PEER_CONTACT_ROOTS_PEERS,
    };
    if roots.len() > MAX_MESH_CONTACT_ROOTS_PER_PEER {
        roots.truncate(MAX_MESH_CONTACT_ROOTS_PER_PEER);
    }
    bounded_hash_map_insert(map, peer_root, roots, TableSlotCap::new(MAX_MESH_PEER_CONTACT_ROOTS_PEERS), None);
}

pub(crate) fn clamp_contact_policy_state(policy: &mut ContactPolicyState) {
    use crate::verified_fabric_fsm::MAX_CONTACT_POLICY_SET_ENTRIES;
    while policy.close_contact_roots.len() > MAX_CONTACT_POLICY_SET_ENTRIES {
        let _ = policy.close_contact_roots.pop_first();
    }
    while policy.soft_bridge_roots.len() > MAX_CONTACT_POLICY_SET_ENTRIES {
        let _ = policy.soft_bridge_roots.pop_first();
    }
    while policy.blocked_roots.len() > MAX_CONTACT_POLICY_SET_ENTRIES {
        let _ = policy.blocked_roots.pop_first();
    }
    while policy.revoked_roots.len() > MAX_CONTACT_POLICY_SET_ENTRIES {
        let Some(victim) = policy.revoked_roots.iter().min().cloned() else { break };
        policy.revoked_roots.remove(&victim);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fabric::types::TempDirPrefix;

    #[test]
    fn recovery_wrap_key_seals_to_mycenc_without_plaintext_key_leak() {
        let prefix = TempDirPrefix::try_from_str("wrap-seal").unwrap();
        let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let stray_legacy_path = dir.as_path().join("device_wrap.key");
        let sealed_path = dir.join_file(RECOVERY_DEVICE_KEY_FILE);
        let stray_raw = [0x5Au8; 32];
        write_bytes_atomic_sync(&stray_legacy_path, &stray_raw).unwrap();

        let generated = load_or_create_recovery_wrap_key(&dir).unwrap();
        assert_ne!(generated.as_bytes(), &stray_raw, "retired plaintext device_wrap.key must never be adopted");
        let on_disk = std::fs::read(&sealed_path).unwrap();
        assert!(!on_disk.windows(32).any(|w| w == *generated.as_bytes()));

        let reloaded = load_or_create_recovery_wrap_key(&dir).unwrap();
        assert_eq!(reloaded.as_bytes(), generated.as_bytes());
    }

    #[test]
    fn spacetime_clock_cas_and_durability_ports_work_end_to_end() {
        // 1. SpacetimeClockPort via EntangledClockPort
        let clock: Arc<dyn SpacetimeClockPort> = Arc::new(EntangledClockPort::new());
        let h1 = clock.now_hlc();
        let h2 = clock.now_hlc();
        assert!(h2 > h1);
        let remote = HlcInstant::new(
            HlcPhysicalMs::new(h2.physical.get().saturating_add(500)),
            HlcLogical::new(3),
        );
        let h3 = clock.observe_peer_hlc(remote, RttMs::new(40));
        assert!(h3 > remote);
        assert!(clock.physical_unix_s().get() > 0);

        let concrete_clock = EntangledClockPort::from_hlc(h1);
        concrete_clock.set_simulated_skew_ms(ClockSkewMs::new(1_000));
        assert!(
            concrete_clock
                .observe_radar_sample(
                    RadarTimestampMs::new(1_000_000),
                    RadarTimestampMs::new(1_000_120),
                    DurationMs::new(10),
                    RadarTimestampMs::new(1_000_060),
                )
                .is_some()
        );
        assert!(concrete_clock.now_hlc() > h1);

        // 2. CasStorePort via MycblobStreamer
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        let cas: &dyn CasStorePort = &streamer;
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let body = BlobPlaintext::from_slice(b"cas-port-roundtrip-payload");
        let (cid, bao) = cas.put_cas_blob(&mime, &body).unwrap();
        assert!(cas.has_cas_blob(cid));
        let (got_mime, got_bytes, got_bao) = cas.get_cas_blob(cid).unwrap().unwrap();
        assert_eq!(got_mime, mime);
        assert_eq!(got_bytes.as_ref(), body.as_bytes());
        assert_eq!(got_bao, bao);
        cas.delete_cas_blob(cid).unwrap();
        assert!(!cas.has_cas_blob(cid));
        assert!(cas.get_cas_blob(cid).unwrap().is_none());

        // 3. DurabilityPort via ChainedWalDurabilityPort
        let prefix = TempDirPrefix::try_from_str("dur-port").unwrap();
        let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let wal_path = VaultFilePath::new(dir.as_path().join("port_test.mycwal"));
        let wal_key = Zeroizing::new([0x42u8; 32]);
        let base_digest = WalBaseDigest::from_raw_bytes([0x11u8; 32]);
        let dur: Arc<dyn DurabilityPort> = Arc::new(
            ChainedWalDurabilityPort::reset_new(wal_path.clone(), wal_key.clone(), base_digest)
                .unwrap(),
        );
        assert!(!dur.should_compact());
        assert!(!dur.append_wal_frame(WalEntrySlice::new(b"frame-1")).unwrap());
        assert!(
            !dur.append_wal_batch(&[
                Zeroizing::new(b"frame-2".to_vec()),
                Zeroizing::new(b"frame-3".to_vec()),
            ])
            .unwrap()
        );
        let (replayed, _, _) = ChainedAeadWal::replay_and_heal(
            wal_path.as_path(),
            &wal_key,
            base_digest.as_bytes(),
        )
        .unwrap();
        assert_eq!(replayed.len(), 3);
        assert_eq!(replayed[0].as_slice(), b"frame-1");
        assert_eq!(replayed[2].as_slice(), b"frame-3");

        let next_digest = WalBaseDigest::from_raw_bytes([0x22u8; 32]);
        dur.close_for_checkpoint();
        assert!(dur.should_compact());
        dur.reset_for_checkpoint(next_digest).unwrap();
        assert!(!dur.should_compact());
        let (replayed_after, _, _) = ChainedAeadWal::replay_and_heal(
            wal_path.as_path(),
            &wal_key,
            next_digest.as_bytes(),
        )
        .unwrap();
        assert!(replayed_after.is_empty());
        dir.remove_dir_best_effort();
    }

    #[test]
    fn entangled_clock_port_monotonicity_causality_radar_and_skew_invariants() {
        let clock = EntangledClockPort::default();
        let initial_snap = clock.snapshot_hlc();
        assert!(initial_snap.physical.get() > 0);

        // Strictly monotonic across 128 consecutive local ticks even within the same millisecond.
        let mut prev = clock.now_hlc();
        for _ in 0..128 {
            let next = clock.now_hlc();
            assert!(
                next > prev,
                "local HLC must advance strictly monotonically: prev={prev:?} next={next:?}"
            );
            prev = next;
        }
        assert_eq!(clock.snapshot_hlc(), prev);

        // Observing an older remote HLC still produces a strictly newer instant.
        let past_remote = HlcInstant::new(
            HlcPhysicalMs::new(prev.physical.get().saturating_sub(10_000)),
            HlcLogical::new(999),
        );
        let after_past = clock.observe_peer_hlc(past_remote, RttMs::new(15));
        assert!(after_past > prev);
        assert!(after_past > past_remote);

        // Observing a future remote HLC jumps ahead causally across varied RTT values.
        for (delta_ms, rtt) in [(50u64, 0u32), (250, 20), (1_200, 180), (4_000, 500)] {
            let base = clock.snapshot_hlc();
            let future = HlcInstant::new(
                HlcPhysicalMs::new(base.physical.get().saturating_add(delta_ms)),
                HlcLogical::new(7),
            );
            let observed = clock.observe_peer_hlc(future, RttMs::new(rtt));
            assert!(
                observed > future,
                "observed HLC must strictly dominate remote HLC (delta={delta_ms}, rtt={rtt})"
            );
            assert!(observed > base);
        }

        // Seeded clock with explicit radar offset and simulated skew.
        let seeded_hlc = HlcInstant::new(HlcPhysicalMs::new(1_750_000_000_000), HlcLogical::new(4));
        let seeded = EntangledClockPort::from_hlc(seeded_hlc);
        assert_eq!(seeded.snapshot_hlc(), seeded_hlc);

        let unix_before = seeded.physical_unix_s();
        seeded.set_radar_offset_ms(ClockOffsetMs::new(2_500));
        seeded.set_simulated_skew_ms(ClockSkewMs::new(5_000));
        let unix_after_pos = seeded.physical_unix_s();
        assert!(
            unix_after_pos.get() >= unix_before.get().saturating_add(5),
            "positive radar offset + skew should shift physical_unix_s forward"
        );

        seeded.set_radar_offset_ms(ClockOffsetMs::new(-2_000));
        seeded.set_simulated_skew_ms(ClockSkewMs::new(-5_000));
        let unix_after_neg = seeded.physical_unix_s();
        assert!(
            unix_after_neg < unix_after_pos,
            "negative radar offset + skew should shift physical_unix_s backward"
        );

        // Radar sample ingestion: valid symmetric sample returns Some((offset, rtt)).
        let sample = seeded.observe_radar_sample(
            RadarTimestampMs::new(2_000_000),
            RadarTimestampMs::new(2_000_090),
            DurationMs::new(10),
            RadarTimestampMs::new(2_000_070),
        );
        let (off, rtt) = sample.expect("valid radar sample");
        assert_eq!(rtt, DurationMs::new(60));
        assert_eq!(off, ClockOffsetMs::new(50));

        // Invalid radar sample where t4 < t1 or hold > (t4 - t1) is rejected cleanly.
        assert!(
            seeded
                .observe_radar_sample(
                    RadarTimestampMs::new(2_000_100),
                    RadarTimestampMs::new(2_000_120),
                    DurationMs::new(5),
                    RadarTimestampMs::new(2_000_050),
                )
                .is_none()
        );
        assert!(
            seeded
                .observe_radar_sample(
                    RadarTimestampMs::new(2_000_000),
                    RadarTimestampMs::new(2_000_050),
                    DurationMs::new(200),
                    RadarTimestampMs::new(2_000_040),
                )
                .is_none()
        );

        // Concurrent threads ticking the same EntangledClockPort produce unique instants.
        let shared: Arc<dyn SpacetimeClockPort> = Arc::new(EntangledClockPort::new());
        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&shared);
            handles.push(std::thread::spawn(move || {
                (0..32).map(|_| c.now_hlc()).collect::<Vec<_>>()
            }));
        }
        let mut all = BTreeSet::new();
        for h in handles {
            for inst in h.join().unwrap() {
                assert!(all.insert(inst), "concurrent HLC ticks must be strictly unique");
            }
        }
        assert_eq!(all.len(), 128);
    }

    #[test]
    fn cas_store_port_deduplication_mime_isolation_and_delete_lifecycle() {
        let streamer = MycblobStreamer::with_capacitance_budget(2 * 1024 * 1024);
        let cas: &dyn CasStorePort = &streamer;

        let webp = MimeType::try_from_str("image/webp").unwrap();
        let png = MimeType::try_from_str("image/png").unwrap();
        let bin = MimeType::try_from_str("application/octet-stream").unwrap();

        let payload_a = BlobPlaintext::from_slice(b"identical-bytes-across-mime-boundaries");
        let payload_b = BlobPlaintext::from_slice(b"distinct-secondary-blob-payload-1234567890");
        let payload_empty = BlobPlaintext::from_slice(b"");

        // Content-addressed deduplication: identical (mime, bytes) returns identical (cid, bao).
        let (cid_a1, bao_a1) = cas.put_cas_blob(&webp, &payload_a).unwrap();
        let (cid_a2, bao_a2) = cas.put_cas_blob(&webp, &payload_a).unwrap();
        assert_eq!(cid_a1, cid_a2);
        assert_eq!(bao_a1, bao_a2);

        // MIME domain separation: same bytes under a different MIME yields a distinct CasCid.
        let (cid_png, bao_png) = cas.put_cas_blob(&png, &payload_a).unwrap();
        assert_ne!(cid_a1, cid_png);
        assert!(!bao_png.is_zero());

        // Distinct payload under third MIME.
        let (cid_b, bao_b) = cas.put_cas_blob(&bin, &payload_b).unwrap();
        assert_ne!(cid_b, cid_a1);
        assert_ne!(cid_b, cid_png);

        // Empty payload roundtrips cleanly.
        let (cid_empty, _bao_empty) = cas.put_cas_blob(&bin, &payload_empty).unwrap();
        assert!(cas.has_cas_blob(cid_empty));
        let (m_empty, b_empty, _) = cas.get_cas_blob(cid_empty).unwrap().unwrap();
        assert_eq!(m_empty, bin);
        assert!(b_empty.is_empty());

        // Missing CID lookup returns None and delete is idempotent.
        let unknown = CasCid::from_raw_bytes([0x9E; 32]);
        assert!(!cas.has_cas_blob(unknown));
        assert!(cas.get_cas_blob(unknown).unwrap().is_none());
        cas.delete_cas_blob(unknown).unwrap();

        // Deleting one MIME variant leaves the other MIME variant intact.
        cas.delete_cas_blob(cid_a1).unwrap();
        assert!(!cas.has_cas_blob(cid_a1));
        assert!(cas.has_cas_blob(cid_png));
        assert!(cas.has_cas_blob(cid_b));

        // Double delete is idempotent.
        cas.delete_cas_blob(cid_a1).unwrap();
        assert!(cas.get_cas_blob(cid_a1).unwrap().is_none());

        // Re-inserting after delete restores exact same CasCid and retrieves matching BaoRoot.
        let (cid_a3, bao_a3) = cas.put_cas_blob(&webp, &payload_a).unwrap();
        assert_eq!(cid_a3, cid_a1);
        assert!(!bao_a3.is_zero());
        let (m_got, bytes_got, bao_got) = cas.get_cas_blob(cid_a3).unwrap().unwrap();
        assert_eq!(m_got, webp);
        assert_eq!(bytes_got.as_ref(), payload_a.as_bytes());
        assert_eq!(bao_got, bao_a3);
        let (mb, bb, baob) = cas.get_cas_blob(cid_b).unwrap().unwrap();
        assert_eq!(mb, bin);
        assert_eq!(bb.as_ref(), payload_b.as_bytes());
        assert_eq!(baob, bao_b);
    }

    #[test]
    fn durability_port_reopen_checkpoint_rotation_debug_redaction_and_default_batch() {
        let prefix = TempDirPrefix::try_from_str("dur-lifecycle").unwrap();
        let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let wal_file = dir.join_vault_file(VaultFileName::new("lifecycle.mycwal"));
        let wal_key = Zeroizing::new([0x7Au8; 32]);
        let anchor_v1 = WalBaseDigest::from_raw_bytes([0xA1u8; 32]);
        let anchor_v2 = WalBaseDigest::from_raw_bytes([0xB2u8; 32]);

        // 1. Closed/uninitialized port (`from_wal(..., None)`) advises compaction, redacts key in Debug,
        //    and fails closed on append rather than silently returning Ok(true)!
        let closed = ChainedWalDurabilityPort::from_wal(wal_file.clone(), wal_key.clone(), None);
        let dbg_closed = format!("{closed:?}");
        assert!(dbg_closed.contains("ChainedWalDurabilityPort"));
        assert!(dbg_closed.contains("has_open_wal: false"));
        assert!(!dbg_closed.contains("7a7a7a7a"));
        assert!(closed.is_poisoned());
        assert!(closed.should_compact());
        assert!(closed.append_wal_frame(WalEntrySlice::new(b"rejected")).is_err());
        assert!(
            closed
                .append_wal_batch(&[Zeroizing::new(b"rejected-batch".to_vec())])
                .is_err()
        );

        // 2. Fresh reset + append frames + drop + replay + reopen via `open_for_append`.
        {
            let port =
                ChainedWalDurabilityPort::reset_new(wal_file.clone(), wal_key.clone(), anchor_v1)
                    .unwrap();
            let dbg_open = format!("{port:?}");
            assert!(dbg_open.contains("has_open_wal: true"));
            assert!(!port.should_compact());
            assert!(!port.append_wal_frame(WalEntrySlice::new(b"entry-001")).unwrap());
            assert!(
                !port
                    .append_wal_batch(&[
                        Zeroizing::new(b"entry-002".to_vec()),
                        Zeroizing::new(b"entry-003".to_vec()),
                    ])
                    .unwrap()
            );
            // Empty batch is a safe no-op.
            assert!(!port.append_wal_batch(&[]).unwrap());
        }

        let (replayed1, count1, bytes1) = ChainedAeadWal::replay_and_heal(
            wal_file.as_path(),
            &wal_key,
            anchor_v1.as_bytes(),
        )
        .unwrap();
        assert_eq!(replayed1.len(), 3);
        assert_eq!(count1, 3);
        assert!(bytes1 > 0);

        // Reopen for append continuing the exact hash chain.
        let reopened = ChainedWalDurabilityPort::open_for_append(
            wal_file.clone(),
            wal_key.clone(),
            anchor_v1,
            WalFrameCount::new(count1),
            WalByteCount::new(bytes1),
        )
        .unwrap();
        assert!(!reopened.should_compact());
        assert!(!reopened.append_wal_frame(WalEntrySlice::new(b"entry-004")).unwrap());
        assert!(!reopened.append_wal_frame(WalEntrySlice::new(b"entry-005")).unwrap());

        let (replayed2, count2, _) = ChainedAeadWal::replay_and_heal(
            wal_file.as_path(),
            &wal_key,
            anchor_v1.as_bytes(),
        )
        .unwrap();
        assert_eq!(count2, 5);
        assert_eq!(replayed2[0].as_slice(), b"entry-001");
        assert_eq!(replayed2[3].as_slice(), b"entry-004");
        assert_eq!(replayed2[4].as_slice(), b"entry-005");

        // Wrong anchor digest yields zero replayed frames (fail-closed chain anchor check).
        let (wrong_anchor_replayed, _, _) = ChainedAeadWal::replay_and_heal(
            wal_file.as_path(),
            &wal_key,
            anchor_v2.as_bytes(),
        )
        .unwrap();
        assert!(wrong_anchor_replayed.is_empty());

        // Checkpoint rotation resets chain to anchor_v2.
        reopened.close_for_checkpoint();
        assert!(reopened.should_compact());
        reopened.reset_for_checkpoint(anchor_v2).unwrap();
        assert!(!reopened.should_compact());
        assert!(
            !reopened
                .append_wal_frame(WalEntrySlice::new(b"post-checkpoint-001"))
                .unwrap()
        );
        let (replayed_v2, _, _) = ChainedAeadWal::replay_and_heal(
            wal_file.as_path(),
            &wal_key,
            anchor_v2.as_bytes(),
        )
        .unwrap();
        assert_eq!(replayed_v2.len(), 1);
        assert_eq!(replayed_v2[0].as_slice(), b"post-checkpoint-001");

        // 3. Verify default `DurabilityPort::append_wal_batch` delegates cleanly to `append_wal_frame`.
        struct MockMemoryDurability {
            frames: StdMutex<Vec<Vec<u8>>>,
            last_anchor: StdMutex<Option<WalBaseDigest>>,
            compact_after: usize,
        }
        impl DurabilityPort for MockMemoryDurability {
            fn append_wal_frame(&self, frame_bytes: WalEntrySlice<'_>) -> Result<bool, UiError> {
                let mut g = self.frames.lock().unwrap();
                g.push(frame_bytes.as_bytes().to_vec());
                Ok(g.len() >= self.compact_after)
            }
            fn reset_for_checkpoint(&self, checkpoint_digest: WalBaseDigest) -> Result<(), UiError> {
                self.frames.lock().unwrap().clear();
                *self.last_anchor.lock().unwrap() = Some(checkpoint_digest);
                Ok(())
            }
            fn should_compact(&self) -> bool {
                self.frames.lock().unwrap().len() >= self.compact_after
            }
        }
        let mock = MockMemoryDurability {
            frames: StdMutex::new(Vec::new()),
            last_anchor: StdMutex::new(None),
            compact_after: 3,
        };
        assert!(!mock.should_compact());
        assert!(
            !mock
                .append_wal_batch(&[
                    Zeroizing::new(b"m1".to_vec()),
                    Zeroizing::new(b"m2".to_vec()),
                ])
                .unwrap()
        );
        assert!(!mock.should_compact());
        assert!(
            mock.append_wal_batch(&[Zeroizing::new(b"m3".to_vec())])
                .unwrap()
        );
        assert!(mock.should_compact());
        mock.reset_for_checkpoint(anchor_v2).unwrap();
        assert!(!mock.should_compact());
        assert_eq!(*mock.last_anchor.lock().unwrap(), Some(anchor_v2));

        dir.remove_dir_best_effort();
    }

    #[test]
    fn default_single_author_admission_enforces_strict_author_sovereignty() {
        let hook = DefaultSingleAuthorAdmission;
        let alice = RootId::from_raw_bytes([0xA1; 32]);
        let bob = RootId::from_raw_bytes([0xB2; 32]);
        let local = RootId::from_raw_bytes([0xC3; 32]);

        let mk = |author: RootId, is_tombstone: bool, is_edited: bool| FabricRecord {
            scope_id: ScopeId::from_raw_bytes([0x10; 32]),
            entity_id: EntityId::from_raw_bytes([0x20; 32]),
            parent_fold: ParentFold::zero(),
            hlc: HlcInstant::new(HlcPhysicalMs::new(10_000), HlcLogical::new(1)),
            is_tombstone,
            is_edited,
            author_root_id: author,
            sender_device_id: DeviceId::from_raw_bytes(*author.as_bytes()),
            policy: ScopePolicy::AuthorContacts1Hop,
            payload: OpaqueRecordPayload::from_slice(b"body"),
        };

        let alice_live = mk(alice, false, false);
        let alice_edit = mk(alice, false, true);
        let alice_tomb = mk(alice, true, false);
        let bob_edit = mk(bob, false, true);
        let bob_tomb = mk(bob, true, false);

        // Genesis records (live or tombstone) are accepted for any author.
        assert_eq!(
            hook.validate_inbound(None, &alice_live, local),
            RecordAdmissionDecision::Accept
        );
        assert_eq!(
            hook.validate_inbound(None, &bob_tomb, local),
            RecordAdmissionDecision::Accept
        );

        // Same-author edit and tombstone accepted; cross-author edit and tombstone rejected.
        assert_eq!(
            hook.validate_inbound(Some(&alice_live), &alice_edit, local),
            RecordAdmissionDecision::Accept
        );
        assert_eq!(
            hook.validate_inbound(Some(&alice_live), &alice_tomb, local),
            RecordAdmissionDecision::Accept
        );
        assert_eq!(
            hook.validate_inbound(Some(&alice_live), &bob_edit, local),
            RecordAdmissionDecision::Reject
        );
        assert_eq!(
            hook.validate_inbound(Some(&alice_live), &bob_tomb, local),
            RecordAdmissionDecision::Reject
        );
        // Even if local_root_id == bob, DefaultSingleAuthorAdmission refuses Bob overwriting Alice.
        assert_eq!(
            hook.validate_inbound(Some(&alice_live), &bob_tomb, bob),
            RecordAdmissionDecision::Reject
        );
    }

    fn make_test_equivocation_damp_cert(seed: &[u8; 64]) -> (PrincipalId, DampCert) {
        use mycelium_crypto::{
            ChainAction, PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId, substrate_for_suite,
        };
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub.sig_keygen(seed).unwrap();
        let peer = PeerId::from_device_vk(&vk);
        let mut l1 = SigchainLink {
            seq: 11,
            prev_hash: [0x33; 32],
            timestamp: 1_760_000_000,
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            action: ChainAction::RejuvenateDevice {
                device_id: PeerId([0x77; 32]),
            },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        l1.root_sig = sub
            .sig_sign(&sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
            .unwrap();
        let mut l2 = SigchainLink {
            seq: 11,
            prev_hash: [0x33; 32],
            timestamp: 1_760_000_001,
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            action: ChainAction::RevokeDevice {
                device_id: PeerId([0x77; 32]),
                reason: "equivocation".into(),
            },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        l2.root_sig = sub
            .sig_sign(&sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
            .unwrap();
        let cert = DampCert::SigchainEquivocation {
            accused_peer_id: peer,
            signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            signer_vk: vk,
            link_a: l1,
            link_b: l2,
        };
        (PrincipalId::from_peer_id(peer), cert)
    }

    #[test]
    fn eigentrust_network_port_sybilguard_seeding_posture_clamp_work_and_empty_reseed() {
        let local = PrincipalId::from_raw_bytes([0x01; 32]);
        let vouched_hsm = PrincipalId::from_raw_bytes([0x02; 32]);
        let vouched_sw = PrincipalId::from_raw_bytes([0x03; 32]);
        let sybil = PrincipalId::from_raw_bytes([0x04; 32]);

        let port = EigenTrustNetworkPort::new(local);
        assert_eq!(port.local_principal(), local);
        assert_eq!(port.score_q32(local).get(), u32::MAX);

        port.upsert_principal(vouched_hsm, AttestationPosture::dedicated_hsm())
            .unwrap();
        port.upsert_principal(vouched_sw, AttestationPosture::unattested_software())
            .unwrap();
        port.upsert_principal(sybil, AttestationPosture::unattested_software())
            .unwrap();

        // Seed only the vouched principals (plus duplicate and local which must be filtered cleanly).
        port.reseed_from_social_graph(&[local, vouched_hsm, vouched_sw, vouched_hsm])
            .unwrap();

        assert!(port.score_q32(vouched_hsm).get() >= mycelium_trust::TAU_TRUSTED_Q32);
        assert_eq!(port.standing(vouched_hsm), Some(Standing::Good));
        assert!(port.score_q32(vouched_sw).get() <= mycelium_trust::TAU_MISSING_SELF_Q32);
        assert_eq!(port.standing(vouched_sw), Some(Standing::MissingSelf));
        // Unvouched Sybil receives p_0 = 0 and score = 0.
        assert_eq!(port.score_q32(sybil), EigenTrustQ32::ZERO);
        assert_eq!(port.transit_weight(sybil), EigenTrustQ32::ZERO);

        // Verified work + decay + self-work/zero-work no-ops.
        port.record_verified_work(local, local, WorkKib::new(100)).unwrap();
        port.record_verified_work(local, vouched_hsm, WorkKib::ZERO).unwrap();
        let unregistered = PrincipalId::from_raw_bytes([0x09; 32]);
        port.record_verified_work(local, unregistered, WorkKib::new(128)).unwrap();
        assert!(port.peer_principals().contains(&unregistered));
        assert!(port.hyphal_reciprocity_conductance(vouched_hsm).get() > 0);

        // Dual-plane conductance strictly gates missing infra capability to 0 and orders HSM > SW.
        let hyphal = ConductanceQ16::new(mycelium_trust::HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
        assert_eq!(
            port.dual_plane_conductance(vouched_hsm, InfraCapabilityHeld::Missing, hyphal),
            ConductanceQ16::ZERO
        );
        let g_hsm = port.dual_plane_conductance(vouched_hsm, InfraCapabilityHeld::Held, hyphal);
        let g_sw = port.dual_plane_conductance(vouched_sw, InfraCapabilityHeld::Held, hyphal);
        assert!(g_hsm > g_sw);

        // Decay work cleanly without error.
        port.decay_work(ElapsedSecs::new(86_400 * 30));
        assert!(port.score_q32(vouched_hsm).get() > 0);

        // Clearing vouched seeds resets remote peer scores cleanly to 0.
        port.reseed_from_social_graph(&[]).unwrap();
        assert_eq!(port.score_q32(vouched_hsm), EigenTrustQ32::ZERO);
        assert_eq!(port.score_q32(local).get(), u32::MAX);
    }

    #[test]
    fn eigentrust_network_port_damp_cert_slash_loyalty_penalty_and_snapshot_roundtrip() {
        let local = PrincipalId::from_raw_bytes([0x10; 32]);
        let anchor = PrincipalId::from_raw_bytes([0x11; 32]);
        let sponsor = PrincipalId::from_raw_bytes([0x12; 32]);
        let (offender, cert) = make_test_equivocation_damp_cert(&[0x5A; 64]);

        let port = EigenTrustNetworkPort::new(local);
        port.upsert_principal(anchor, AttestationPosture::dedicated_hsm())
            .unwrap();
        port.upsert_principal(sponsor, AttestationPosture::hardware_tee())
            .unwrap();
        port.upsert_principal(offender, AttestationPosture::hardware_tee())
            .unwrap();
        port.reseed_from_social_graph(&[anchor]).unwrap();
        port.record_verified_work(anchor, sponsor, WorkKib::new(100_000))
            .unwrap();
        port.record_verified_work(sponsor, offender, WorkKib::new(65_536))
            .unwrap();

        let snap_before = port.export_snapshot();
        let edge_before = snap_before
            .work_edges
            .iter()
            .find(|&&(f, t, _)| f == *anchor.as_bytes() && t == *sponsor.as_bytes())
            .map(|e| e.2)
            .unwrap();
        assert_eq!(edge_before, 100_000);

        // Apply cryptographic DAMP fraud proof.
        let slashed = port.apply_damp_cert(&cert).unwrap();
        assert_eq!(slashed, offender);
        assert!(port.is_bad(offender));
        assert_eq!(port.standing(offender), Some(Standing::Bad));
        assert_eq!(port.score_q32(offender), EigenTrustQ32::ZERO);
        assert_eq!(port.transit_weight(offender), EigenTrustQ32::ZERO);
        assert_eq!(
            port.dual_plane_conductance(
                offender,
                InfraCapabilityHeld::Held,
                ConductanceQ16::new(mycelium_trust::Q16_ONE)
            ),
            ConductanceQ16::ZERO
        );

        // Verify 50% Haidt sponsor loyalty cut on (anchor -> sponsor).
        let snap_after = port.export_snapshot();
        let edge_after = snap_after
            .work_edges
            .iter()
            .find(|&&(f, t, _)| f == *anchor.as_bytes() && t == *sponsor.as_bytes())
            .map(|e| e.2)
            .unwrap();
        assert_eq!(edge_after, 50_000);

        // Subsequent reseed attempting to include offender MUST ignore offender (remains Bad & 0).
        port.reseed_from_social_graph(&[anchor, offender]).unwrap();
        assert!(port.is_bad(offender));
        assert_eq!(port.score_q32(offender), EigenTrustQ32::ZERO);

        // Snapshot roundtrip preserves Bad excision and scores identically across cold restart.
        let restored = EigenTrustNetworkPort::from_snapshot(port.export_snapshot()).unwrap();
        assert!(restored.is_bad(offender));
        assert_eq!(restored.standing(offender), Some(Standing::Bad));
        assert_eq!(restored.score_q32(offender), EigenTrustQ32::ZERO);
        assert_eq!(restored.score_q32(anchor), port.score_q32(anchor));
        assert_eq!(restored.score_q32(sponsor), port.score_q32(sponsor));

        // replace_from_snapshot also restores cleanly on an existing instance.
        let fresh = EigenTrustNetworkPort::new(local);
        assert!(!fresh.is_bad(offender));
        fresh.replace_from_snapshot(port.export_snapshot()).unwrap();
        assert!(fresh.is_bad(offender));
        assert_eq!(fresh.score_q32(sponsor), port.score_q32(sponsor));
    }

    #[test]
    fn eigentrust_network_port_transitive_work_standing_transitions_and_symbiosome_damp_cert() {
        use mycelium_crypto::{EcvrfKeypair, PeerId, SuiteId, substrate_for_suite};
        use mycelium_trust::{
            HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16, Q16_ONE, REVERSE_DOMINANCE_CAP_Q32,
            SYMBIOSOME_CONTRACT_SIG_CTX, TAU_MISSING_SELF_Q32, TAU_TRUSTED_Q32,
            symbiosome_audit_vrf_input, symbiosome_contract_sign_bytes,
        };

        let local = PrincipalId::from_raw_bytes([0xA0; 32]);
        let anchor = PrincipalId::from_raw_bytes([0xA1; 32]);
        let anchor2 = PrincipalId::from_raw_bytes([0xA4; 32]);
        let friend_2hop = PrincipalId::from_raw_bytes([0xA2; 32]);
        let sw_2hop = PrincipalId::from_raw_bytes([0xA3; 32]);

        let port = EigenTrustNetworkPort::new(local);
        port.upsert_principal(anchor, AttestationPosture::dedicated_hsm())
            .unwrap();
        port.upsert_principal(anchor2, AttestationPosture::dedicated_hsm())
            .unwrap();
        port.upsert_principal(friend_2hop, AttestationPosture::hardware_tee())
            .unwrap();
        port.upsert_principal(sw_2hop, AttestationPosture::unattested_software())
            .unwrap();

        // Only anchors are 1-hop vouched; 2-hop peers start at Probationary / MissingSelf with score 0.
        port.reseed_from_social_graph(&[anchor, anchor2]).unwrap();
        assert_eq!(port.standing(anchor), Some(Standing::Good));
        assert_eq!(port.standing(friend_2hop), Some(Standing::Probationary));
        assert_eq!(port.score_q32(friend_2hop), EigenTrustQ32::ZERO);
        assert_eq!(port.standing(sw_2hop), Some(Standing::MissingSelf));
        assert_eq!(port.score_q32(sw_2hop), EigenTrustQ32::ZERO);

        // Verified metabolic work from anchor -> friend_2hop promotes friend_2hop to Standing::Good,
        // while transit_weight stays clamped at Boehm REVERSE_DOMINANCE_CAP_Q32.
        port.record_verified_work(anchor, friend_2hop, WorkKib::new(512 * 1024))
            .unwrap();
        assert!(port.score_q32(friend_2hop).get() >= TAU_TRUSTED_Q32);
        assert_eq!(port.standing(friend_2hop), Some(Standing::Good));
        assert_eq!(
            port.transit_weight(friend_2hop).get(),
            REVERSE_DOMINANCE_CAP_Q32
        );

        // Even massive work from anchor2 into unattested sw_2hop NEVER crosses TAU_MISSING_SELF_Q32.
        port.record_verified_work(anchor2, sw_2hop, WorkKib::new(50_000_000))
            .unwrap();
        assert!(port.score_q32(sw_2hop).get() <= TAU_MISSING_SELF_Q32);
        assert_eq!(port.standing(sw_2hop), Some(Standing::MissingSelf));

        // Dual-plane conductance strictly ranks Good HSM > MissingSelf SW > missing cap (0).
        let hyphal = ConductanceQ16::new(HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
        let g_good = port.dual_plane_conductance(friend_2hop, InfraCapabilityHeld::Held, hyphal);
        let g_sw = port.dual_plane_conductance(sw_2hop, InfraCapabilityHeld::Held, hyphal);
        assert!(g_good > g_sw);
        assert!(g_good.get() <= 2 * Q16_ONE);
        assert_eq!(
            port.dual_plane_conductance(friend_2hop, InfraCapabilityHeld::Missing, hyphal),
            ConductanceQ16::ZERO
        );
        assert!(InfraCapabilityHeld::Held.is_held());
        assert!(!InfraCapabilityHeld::Missing.is_held());

        // Verify SymbiosomeDefault DampCert also excises the defaulting custodian to Standing::Bad!
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (owner_vk, owner_sk) = sub.sig_keygen(&[0x71; 64]).unwrap();
        let (cust_vk, cust_sk) = sub.sig_keygen(&[0x72; 64]).unwrap();
        let owner_pid = PeerId::from_device_vk(&owner_vk);
        let cust_pid = PeerId::from_device_vk(&cust_vk);
        let cust_principal = PrincipalId::from_peer_id(cust_pid);
        let ecvrf = EcvrfKeypair::from_device_master_seed(&[0x73; 32]);
        let contract_id = [0x74; 32];
        let cmsg = symbiosome_contract_sign_bytes(
            &contract_id,
            &owner_pid,
            ecvrf.public_key(),
            &cust_pid,
            10,
            100,
        );
        let proofs: Vec<_> = (20u64..25)
            .map(|e| (e, ecvrf.prove(&symbiosome_audit_vrf_input(e, &contract_id)).unwrap().0))
            .collect();
        let sym_cert = DampCert::SymbiosomeDefault {
            contract_id,
            owner_peer_id: owner_pid,
            owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            owner_sig_vk: owner_vk,
            owner_ecvrf_vk: *ecvrf.public_key(),
            custodian_peer_id: cust_pid,
            custodian_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            custodian_sig_vk: cust_vk,
            owner_contract_sig: sub
                .sig_sign(&owner_sk, &cmsg, SYMBIOSOME_CONTRACT_SIG_CTX)
                .unwrap(),
            custodian_contract_sig: sub
                .sig_sign(&cust_sk, &cmsg, SYMBIOSOME_CONTRACT_SIG_CTX)
                .unwrap(),
            start_epoch_h: 10,
            end_epoch_h: 100,
            consecutive_audit_proofs: proofs,
        };
        port.upsert_principal(cust_principal, AttestationPosture::dedicated_hsm())
            .unwrap();
        let excised = port.apply_damp_cert(&sym_cert).unwrap();
        assert_eq!(excised, cust_principal);
        assert!(port.is_bad(cust_principal));
        assert_eq!(port.standing(cust_principal), Some(Standing::Bad));
        assert_eq!(port.score_q32(cust_principal), EigenTrustQ32::ZERO);
        assert_eq!(
            port.dual_plane_conductance(
                cust_principal,
                InfraCapabilityHeld::Held,
                ConductanceQ16::new(Q16_ONE)
            ),
            ConductanceQ16::ZERO
        );
    }

    #[test]
    fn load_or_create_boot_identity_material_deduplicates_and_reloads_stably() {
        let dir = VaultDirPath::create_temp_dir(
            &crate::fabric::types::TempDirPrefix::try_from_str("boot-dedup").unwrap(),
        )
        .unwrap();
        let initial_handle = FabricHandle::normalize("@boot-dedup.myc").unwrap();
        let first = load_or_create_boot_identity_material(&dir, &initial_handle).expect("initial boot load");
        assert!(first.is_fresh_id);
        assert_eq!(first.loaded_id.handle, initial_handle);
        assert!(first.local_recovery_secret.is_none());

        let rec = RecoverySecret::generate().unwrap();
        save_recovery_secret(&dir, &rec).expect("save recovery secret");

        let other_handle = FabricHandle::normalize("@ignored-on-reload.myc").unwrap();
        let second = load_or_create_boot_identity_material(&dir, &other_handle).expect("second boot load");
        assert!(!second.is_fresh_id);
        assert_eq!(second.device_id, first.device_id);
        assert_eq!(second.device_sig_vk, first.device_sig_vk);
        assert_eq!(second.loaded_id.root_id, first.loaded_id.root_id);
        assert_eq!(second.loaded_id.handle, initial_handle);
        assert_eq!(second.local_recovery_secret.as_ref().map(|s| *s.as_bytes()), Some(*rec.as_bytes()));

        dir.remove_dir_best_effort();
    }

    #[test]
    fn eigentrust_network_port_lazy_dirty_recompute_hourly_decay_and_unsolicited_attenuation() {
        let local = PrincipalId::from_raw_bytes([0xC0; 32]);
        let anchor = PrincipalId::from_raw_bytes([0xC1; 32]);
        let peer = PrincipalId::from_raw_bytes([0xC2; 32]);

        let port = EigenTrustNetworkPort::new(local);
        port.upsert_principal(anchor, AttestationPosture::hardware_tee()).unwrap();
        port.upsert_principal(peer, AttestationPosture::hardware_tee()).unwrap();
        port.reseed_from_social_graph(&[anchor]).unwrap();

        // record_verified_work sets scores_dirty = true without immediate power iteration;
        // score_q32 lazily recomputes and clears scores_dirty.
        port.record_verified_work(anchor, peer, WorkKib::new(256 * 1024)).unwrap();
        assert!(port.state.lock().unwrap().scores_dirty);
        assert!(port.score_q32(peer).get() >= mycelium_trust::TAU_TRUSTED_Q32);
        assert!(!port.state.lock().unwrap().scores_dirty);

        // Unsolicited work credit attenuates via Michaelis-Menten kernel (<= 64 KiB) and diminishes with existing work.
        let c1 = port.record_unsolicited_verified_work(local, peer, WorkKib::new(4096)).unwrap();
        assert!(c1.get() >= 1 && c1.get() <= 64);
        let c2 = port.record_unsolicited_verified_work(local, peer, WorkKib::new(4096)).unwrap();
        assert!(c2.get() <= c1.get());
        assert!(port.state.lock().unwrap().scores_dirty);

        // Event-driven hourly decay runs when >= 3600s elapsed since last_decay_unix_s.
        let work_before = port.verified_work_kib(anchor, peer).get();
        {
            let mut st = port.state.lock().unwrap();
            st.last_decay_unix_s = now_unix_secs().get().saturating_sub(86_400 * 30);
        }
        let work_after = port.verified_work_kib(anchor, peer).get();
        assert!(work_after < work_before);
    }

    #[test]
    fn fabric_vault_controller_unlock_rolls_back_zone0_on_sealed_inbox_drain_error() {
        let prefix = super::super::types::TempDirPrefix::try_from_str("fvc-tx-unlock").unwrap();
        let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
        let seed_id = RootId::from_raw_bytes([0xD4; 32]);
        let mut ctrl = FabricVaultController::boot_daemon_only(&dir, seed_id).unwrap();
        assert!(!ctrl.is_unlocked());
        assert!(!ctrl.zone0.is_unlocked());

        // 1. Obstruct vault.redb with a directory so Zone1Db::open_unlocked fails after zone0.unlock!
        let redb_obstruction = dir.join_file(VAULT_REDB_NAME);
        std::fs::create_dir_all(&redb_obstruction).unwrap();

        let pass = VaultPassphrase::from_str_slice("correct-horse-battery-staple");
        assert!(ctrl.unlock(&pass).is_err());
        assert!(
            !ctrl.zone0.is_unlocked(),
            "zone0 MUST roll back to locked when Zone1Db::open_unlocked returns Err"
        );
        assert!(!ctrl.is_unlocked());
        std::fs::remove_dir_all(&redb_obstruction).unwrap();

        // 2. Obstruct daemon/inbox with a regular file so drain_sealed_inbox fails after Zone1/Zone2 open!
        let inbox_dir = dir.join_file(DAEMON_DIR_NAME).join("inbox");
        let _ = std::fs::remove_dir_all(&inbox_dir);
        std::fs::write(&inbox_dir, b"not-a-directory").unwrap();
        assert!(ctrl.unlock(&pass).is_err());
        assert!(
            !ctrl.zone0.is_unlocked(),
            "zone0 MUST roll back to locked when drain_sealed_inbox returns Err"
        );
        assert!(!ctrl.is_unlocked());

        // Restoring daemon/inbox directory allows subsequent unlock to succeed cleanly.
        std::fs::remove_file(&inbox_dir).unwrap();
        std::fs::create_dir_all(&inbox_dir).unwrap();
        let (cnt, items) = ctrl.unlock(&pass).unwrap();
        assert_eq!(cnt, RecordCount::ZERO);
        assert!(items.is_empty());
        assert!(ctrl.is_unlocked());
        assert!(ctrl.zone0.is_unlocked());

        dir.remove_dir_best_effort();
    }

    #[test]
    fn table_slot_cap_bounded_collections_protect_anchor_keys_and_reject_zero_capacity() {
        let mut bset = BTreeSet::new();
        let mut hset = HashSet::new();
        let mut bmap = BTreeMap::new();
        let mut hmap = HashMap::new();

        // 1. TableSlotCap::ZERO strictly rejects insertions without panicking or allocating.
        assert!(!bounded_btree_set_insert(&mut bset, 1u32, TableSlotCap::ZERO));
        assert!(!bounded_hash_set_insert(&mut hset, 1u32, TableSlotCap::ZERO));
        bounded_btree_map_insert(&mut bmap, 1u32, "a", TableSlotCap::ZERO, None);
        bounded_hash_map_insert(&mut hmap, 1u32, "a", TableSlotCap::ZERO, None);
        assert!(bset.is_empty() && hset.is_empty() && bmap.is_empty() && hmap.is_empty());

        // 2. Bounded sets maintain `len <= cap`, deduplicate existing elements, and evict deterministic min keys.
        let cap4 = TableSlotCap::new(4);
        for v in 0u32..10 {
            assert!(bounded_btree_set_insert(&mut bset, v, cap4));
            assert!(!bounded_btree_set_insert(&mut bset, v, cap4));
            assert!(bounded_hash_set_insert(&mut hset, v, cap4));
            assert!(!bounded_hash_set_insert(&mut hset, v, cap4));
            assert!(bset.len() <= 4 && hset.len() <= 4);
        }
        assert_eq!(bset, BTreeSet::from([6, 7, 8, 9]));
        assert_eq!(hset, HashSet::from([6, 7, 8, 9]));

        // 3. Bounded maps never evict `protected: Some(&anchor)` even when `anchor` has the smallest key!
        let anchor = 0u32;
        bounded_btree_map_insert(&mut bmap, anchor, "self", cap4, Some(&anchor));
        bounded_hash_map_insert(&mut hmap, anchor, "self", cap4, Some(&anchor));
        for k in 1u32..12 {
            bounded_btree_map_insert(&mut bmap, k, "peer", cap4, Some(&anchor));
            bounded_hash_map_insert(&mut hmap, k, "peer", cap4, Some(&anchor));
            assert!(bmap.len() <= 4 && hmap.len() <= 4);
            assert_eq!(bmap.get(&anchor), Some(&"self"));
            assert_eq!(hmap.get(&anchor), Some(&"self"));
        }
        // Updating existing protected key in-place at full capacity succeeds without eviction.
        bounded_btree_map_insert(&mut bmap, anchor, "self-v2", cap4, Some(&anchor));
        bounded_hash_map_insert(&mut hmap, anchor, "self-v2", cap4, Some(&anchor));
        assert_eq!(bmap.get(&anchor), Some(&"self-v2"));
        assert_eq!(hmap.get(&anchor), Some(&"self-v2"));
        assert_eq!(bmap.len(), 4);
        assert_eq!(hmap.len(), 4);

        // Single-slot cap=1 with protected anchor refuses to overwrite the sole protected entry.
        let mut bmap1 = BTreeMap::new();
        let mut hmap1 = HashMap::new();
        let cap1 = TableSlotCap::new(1);
        bounded_btree_map_insert(&mut bmap1, anchor, "pinned", cap1, Some(&anchor));
        bounded_hash_map_insert(&mut hmap1, anchor, "pinned", cap1, Some(&anchor));
        bounded_btree_map_insert(&mut bmap1, 99u32, "intruder", cap1, Some(&anchor));
        bounded_hash_map_insert(&mut hmap1, 99u32, "intruder", cap1, Some(&anchor));
        assert_eq!(bmap1.len(), 1);
        assert!(bmap1.contains_key(&anchor) && !bmap1.contains_key(&99));
        assert_eq!(hmap1.len(), 1);
        assert!(hmap1.contains_key(&anchor) && !hmap1.contains_key(&99));
    }

    #[test]
    fn bounded_peer_contact_roots_and_contact_policy_clamp_enforce_fsm_ceilings() {
        use crate::verified_fabric_fsm::{
            MAX_CONTACT_POLICY_SET_ENTRIES, MAX_MESH_CONTACT_ROOTS_PER_PEER,
            MAX_MESH_PEER_CONTACT_ROOTS_PEERS,
        };

        let root_of = |i: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            RootId::from_raw_bytes(b)
        };

        let mut peer_contacts: HashMap<RootId, Vec<RootId>> = HashMap::new();
        let oversized_roots: Vec<RootId> = (0..(MAX_MESH_CONTACT_ROOTS_PER_PEER as u32 + 40))
            .map(root_of)
            .collect();
        for p in 0..(MAX_MESH_PEER_CONTACT_ROOTS_PEERS as u32 + 12) {
            bounded_peer_contact_roots_insert(
                &mut peer_contacts,
                root_of(p),
                oversized_roots.clone(),
            );
        }
        assert_eq!(peer_contacts.len(), MAX_MESH_PEER_CONTACT_ROOTS_PEERS);
        assert!(
            peer_contacts
                .values()
                .all(|v| v.len() == MAX_MESH_CONTACT_ROOTS_PER_PEER)
        );

        let mut policy = ContactPolicyState::default();
        for i in 0..(MAX_CONTACT_POLICY_SET_ENTRIES as u32 + 25) {
            let r = root_of(i);
            policy.close_contact_roots.insert(r);
            policy.soft_bridge_roots.insert(r);
            policy.blocked_roots.insert(r);
            policy.revoked_roots.insert(r);
        }
        clamp_contact_policy_state(&mut policy);
        assert_eq!(policy.close_contact_roots.len(), MAX_CONTACT_POLICY_SET_ENTRIES);
        assert_eq!(policy.soft_bridge_roots.len(), MAX_CONTACT_POLICY_SET_ENTRIES);
        assert_eq!(policy.blocked_roots.len(), MAX_CONTACT_POLICY_SET_ENTRIES);
        assert_eq!(policy.revoked_roots.len(), MAX_CONTACT_POLICY_SET_ENTRIES);
    }
}
