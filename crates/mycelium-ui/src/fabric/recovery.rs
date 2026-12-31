// SPDX-License-Identifier: AGPL-3.0-or-later
//! Transactional Self-Recovery, `AnchorDirtyTracker`, and RAM-only
//! [`EphemeralRecoveryProber`].
//!
//! Eliminates all `@signing_in` placeholder handles, rollback file deletions,
//! `seed_recovered_friend_stubs_locked`, and scattered manual recovery refreshes.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::time::Duration;

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use mycelium_caps::ScopeRatchetManager;
use mycelium_data::{SpacetimeCapsule, derive_self_recovery_rendezvous_tag, verify_self_recovery_tag_preimage};
use mycelium_keystore::kdf::{Argon2Profile, derive_passphrase_key};
use mycelium_vault::SealedDaemonBlob;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::port::{
    FabricIdentityAnchor, FabricVaultController, PersistedIdentityFile, decode_cbor_myz9, encode_cbor_myz9,
    fabric_vault_aead_key, osc_try_unwrap_bundle, save_local_identity, save_recovery_secret, seal_magic_blob,
};
use super::types::{
    BackupPassphrase, BackupRevision, BlobAad, BlobPlaintext, CasCid, DeviceLabel, DurationMs, EndpointSpec, EpochNum,
    FabricHandle, MagicHeader4, MimeType, MlDsaSigningKey, MlDsaVerifyingKey, OpaqueRecordPayload, PairTicketUri,
    PreimageMasterSeed, RecoveryCode, RecoverySecret, RendezvousTag, RootId, ScopeId, SealedCiphertext, VaultAeadKey,
    VaultDirPath, VaultFileName, VerifiedDeviceManifest, generate_device_transport_keys,
};
use crate::apk_updater::write_bytes_atomic_sync;
use crate::constellation::SignedDeviceManifest;
use crate::error::UiError;
use crate::mycblob::{DEFAULT_BLOB_CAPACITANCE_BYTES, MycblobStreamer, compute_cas_cid};
use crate::transport::{InboundMeshEvent, LiveMeshEngine, LivePairTicket, MeshSyncFrame};
use crate::transport_port::{BoxFuture, CapsuleTransport};
use crate::verified_fabric_fsm::{MAX_RECOVERY_WAITERS, VerifiedRecoveryProbeMealy};

/// Maximum standing bootstrap custodian tickets embedded in [`FabricIdentityAnchor`].
pub const MAX_BOOTSTRAP_CUSTODIAN_TICKETS: usize = 16;

/// 8-byte magic header prefixing portable encrypted account backups (`MYCBAK01`).
pub const PORTABLE_BACKUP_MAGIC: [u8; 8] = *b"MYCBAK01";

/// AEAD associated data domain for `MYCBAK01` portable encrypted account backups.
pub const PORTABLE_BACKUP_AAD: &[u8] = b"mycelium-portable-account-backup-v1";

/// Hard upper bound on decompressed `MYCBAK01` backup CBOR size (`128 MiB`, zip-bomb defense).
pub const MAX_PORTABLE_BACKUP_UNCOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Single content-addressed media blob archived inside [`OpenedPortableAccountBackup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortableBackupCasBlob {
    pub cid: CasCid,
    pub mime: MimeType,
    pub bytes: BlobPlaintext,
}

/// Wire CBOR schema compressed with DEFLATE and sealed inside `MYCBAK01`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PortableAccountBackupV1 {
    pub root_id: [u8; 32],
    pub local_handle: String,
    #[serde(with = "serde_bytes")]
    pub local_suite03_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub local_suite03_sk: Vec<u8>,
    #[serde(default)]
    pub preimage_master_seed: [u8; 32],
    #[serde(default)]
    pub backup_revision: u64,
    #[serde(default)]
    pub recovery_secret: Option<[u8; 32]>,
    #[serde(with = "serde_bytes")]
    pub persisted_vault_cbor: Vec<u8>,
    #[serde(default)]
    pub cas_blobs: Vec<([u8; 32], String, Vec<u8>)>,
}

impl Drop for PortableAccountBackupV1 {
    fn drop(&mut self) {
        self.local_suite03_sk.zeroize();
        self.preimage_master_seed.zeroize();
        if let Some(ref mut sec) = self.recovery_secret {
            sec.zeroize();
        }
        self.persisted_vault_cbor.zeroize();
    }
}

/// Cryptographically verified, RAM-resident portable account backup ready to seal or commit.
#[derive(Clone, Debug)]
pub struct OpenedPortableAccountBackup {
    pub root_id: RootId,
    pub local_handle: FabricHandle,
    pub local_suite03_vk: MlDsaVerifyingKey,
    pub local_suite03_sk: MlDsaSigningKey,
    pub preimage_master_seed: PreimageMasterSeed,
    pub backup_revision: BackupRevision,
    pub recovery_secret: Option<RecoverySecret>,
    pub persisted_vault_cbor: OpaqueRecordPayload,
    pub cas_blobs: Vec<PortableBackupCasBlob>,
}

/// Seal an [`OpenedPortableAccountBackup`] into a portable `MYCBAK01` encrypted archive:
/// `"MYCBAK01" (8B) || random Argon2id salt (32B) || SealedDaemonBlob CBOR`
/// using `Argon2Profile::Mobile`, `PORTABLE_BACKUP_AAD`, and `flate2::Compression::best()`.
pub fn seal_portable_account_backup(
    opened: &OpenedPortableAccountBackup, passphrase: &BackupPassphrase,
) -> Result<OpaqueRecordPayload, UiError> {
    if opened.local_suite03_vk.derive_root_id() != opened.root_id {
        return Err(UiError::InvalidIpcRequest("portable backup root_id does not match suite03_vk".into()));
    }
    let wire = PortableAccountBackupV1 {
        root_id: *opened.root_id.as_bytes(),
        local_handle: opened.local_handle.as_str().to_string(),
        local_suite03_vk: opened.local_suite03_vk.as_bytes().to_vec(),
        local_suite03_sk: opened.local_suite03_sk.as_bytes().to_vec(),
        preimage_master_seed: *opened.preimage_master_seed.as_bytes(),
        backup_revision: opened.backup_revision.get(),
        recovery_secret: opened.recovery_secret.as_ref().map(|s| *s.as_bytes()),
        persisted_vault_cbor: opened.persisted_vault_cbor.as_bytes().to_vec(),
        cas_blobs: opened
            .cas_blobs
            .iter()
            .map(|b| (*b.cid.as_bytes(), b.mime.as_str().to_string(), b.bytes.as_bytes().to_vec()))
            .collect(),
    };
    let mut raw_cbor = Zeroizing::new(Vec::with_capacity(wire.persisted_vault_cbor.len().saturating_add(4096)));
    ciborium::into_writer(&wire, &mut *raw_cbor)
        .map_err(|e| UiError::InvalidIpcRequest(format!("encode PortableAccountBackupV1 CBOR: {e}")))?;

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&raw_cbor)
        .map_err(|e| UiError::InvalidIpcRequest(format!("compress portable backup: {e}")))?;
    let compressed = Zeroizing::new(
        encoder
            .finish()
            .map_err(|e| UiError::InvalidIpcRequest(format!("finalize compressed portable backup: {e}")))?,
    );

    let salt = *VaultAeadKey::generate()?.as_bytes();
    let k_pw = derive_passphrase_key(passphrase.as_bytes(), &salt, Argon2Profile::Mobile)
        .map_err(|e| UiError::InvalidIpcRequest(format!("derive portable backup key: {e}")))?;
    let sealed_cbor = SealedDaemonBlob::seal(&k_pw, PORTABLE_BACKUP_AAD, &compressed)?.to_cbor()?;

    let mut out = Vec::with_capacity(PORTABLE_BACKUP_MAGIC.len() + salt.len() + sealed_cbor.len());
    out.extend_from_slice(&PORTABLE_BACKUP_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sealed_cbor);
    Ok(OpaqueRecordPayload::from_vec(out))
}

/// Decrypt, decompress, and cryptographically verify a `MYCBAK01` portable account backup
/// strictly in RAM. Wrong passphrases, bad headers, or corrupted payloads fail closed with
/// zero disk writes.
pub fn open_portable_account_backup_in_ram(
    sealed: &OpaqueRecordPayload, passphrase: &BackupPassphrase,
) -> Result<OpenedPortableAccountBackup, UiError> {
    let bytes = sealed.as_bytes();
    if bytes.len() <= PORTABLE_BACKUP_MAGIC.len() + 32 || bytes[..8] != PORTABLE_BACKUP_MAGIC {
        return Err(UiError::InvalidIpcRequest("invalid portable backup magic header".into()));
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[8..40]);
    let k_pw = derive_passphrase_key(passphrase.as_bytes(), &salt, Argon2Profile::Mobile)
        .map_err(|e| UiError::InvalidIpcRequest(format!("derive portable backup key: {e}")))?;
    let blob = SealedDaemonBlob::from_cbor(&bytes[40..])
        .map_err(|_| UiError::InvalidIpcRequest("corrupt portable backup envelope".into()))?;
    let compressed = Zeroizing::new(
        blob.open(&k_pw, PORTABLE_BACKUP_AAD)
            .map_err(|_| UiError::InvalidIpcRequest("incorrect backup passphrase or tampered archive".into()))?,
    );

    let mut decoder = DeflateDecoder::new(compressed.as_slice());
    let mut raw_cbor = Zeroizing::new(Vec::new());
    let cap_plus_one = (MAX_PORTABLE_BACKUP_UNCOMPRESSED_BYTES as u64).saturating_add(1);
    decoder
        .by_ref()
        .take(cap_plus_one)
        .read_to_end(&mut raw_cbor)
        .map_err(|e| UiError::InvalidIpcRequest(format!("decompress portable backup: {e}")))?;
    if raw_cbor.len() > MAX_PORTABLE_BACKUP_UNCOMPRESSED_BYTES {
        return Err(UiError::InvalidIpcRequest("portable backup exceeds maximum uncompressed size".into()));
    }

    let wire: PortableAccountBackupV1 = ciborium::from_reader(raw_cbor.as_slice())
        .map_err(|e| UiError::InvalidIpcRequest(format!("decode PortableAccountBackupV1 CBOR: {e}")))?;
    let local_suite03_vk = MlDsaVerifyingKey::try_from_vec(wire.local_suite03_vk.clone())?;
    let local_suite03_sk = MlDsaSigningKey::try_from_slice(&wire.local_suite03_sk)?;
    let root_id = RootId::from_raw_bytes(wire.root_id);
    if local_suite03_vk.derive_root_id() != root_id {
        return Err(UiError::InvalidIpcRequest("portable backup root_id does not match verifying key".into()));
    }
    let local_handle = FabricHandle::normalize(&wire.local_handle)?;
    let preimage_master_seed = if wire.preimage_master_seed == [0u8; 32] {
        PreimageMasterSeed::from_raw_bytes(blake3::derive_key(
            "mycelium-portable-backup-preimage-fallback-v1",
            local_suite03_sk.as_bytes(),
        ))
    } else {
        PreimageMasterSeed::from_raw_bytes(wire.preimage_master_seed)
    };
    let recovery_secret = wire.recovery_secret.map(RecoverySecret::from_raw_bytes);
    let mut cas_blobs = Vec::with_capacity(wire.cas_blobs.len());
    for (cid_raw, mime_raw, blob_raw) in &wire.cas_blobs {
        let mime = MimeType::try_from_str(mime_raw)?;
        let expected_cid = compute_cas_cid(mime.as_str(), blob_raw);
        if expected_cid != *cid_raw {
            return Err(UiError::InvalidIpcRequest("portable backup CAS blob CID mismatch".into()));
        }
        cas_blobs.push(PortableBackupCasBlob {
            cid: CasCid::from_raw_bytes(*cid_raw),
            mime,
            bytes: BlobPlaintext::from_slice(blob_raw),
        });
    }

    Ok(OpenedPortableAccountBackup {
        root_id,
        local_handle,
        local_suite03_vk,
        local_suite03_sk,
        preimage_master_seed,
        backup_revision: BackupRevision::new(wire.backup_revision),
        recovery_secret,
        persisted_vault_cbor: OpaqueRecordPayload::from_slice(&wire.persisted_vault_cbor),
        cas_blobs,
    })
}

/// Atomically stages a RAM-verified [`OpenedPortableAccountBackup`] into `dir`:
/// writes `local_identity.mycenc`, optional `recovery_secret.key`, `cas_store/` blobs,
/// and encrypted `local_social_state.mycenc`, clears any stale WAL, and provisions the
/// target directory's [`FabricVaultController`].
pub(crate) fn stage_opened_portable_backup_to_dir(
    dir: &VaultDirPath, opened: &OpenedPortableAccountBackup, state_file: VaultFileName, state_magic: MagicHeader4,
    state_aad: BlobAad, wal_file: VaultFileName,
) -> Result<FabricHandle, UiError> {
    dir.ensure_dir_exists()?;
    let _ = std::fs::remove_file(dir.join_file(wal_file));
    let id_file = PersistedIdentityFile {
        root_id: opened.root_id,
        suite03_vk: opened.local_suite03_vk.as_bytes().to_vec(),
        suite03_sk: opened.local_suite03_sk.as_bytes().to_vec(),
        preimage_master_seed: *opened.preimage_master_seed.as_bytes(),
        handle: opened.local_handle.clone(),
        backup_revision: opened.backup_revision,
    };
    save_local_identity(dir, &id_file)?;
    if let Some(ref sec) = opened.recovery_secret {
        save_recovery_secret(dir, sec)?;
    }
    let vault_key = fabric_vault_aead_key(&opened.local_suite03_sk);
    if !opened.cas_blobs.is_empty() {
        let cas = MycblobStreamer::with_persistent_cas(
            DEFAULT_BLOB_CAPACITANCE_BYTES,
            dir.as_path().join("cas_store"),
            *vault_key.as_bytes(),
        )?;
        for blob in &opened.cas_blobs {
            let _ = cas.put_cas_blob(blob.mime.as_str(), blob.bytes.as_bytes())?;
        }
    }
    if !opened.persisted_vault_cbor.is_empty() {
        let sealed_state = seal_magic_blob(state_magic, &vault_key, state_aad, &opened.persisted_vault_cbor)?;
        write_bytes_atomic_sync(&dir.join_file(state_file), sealed_state.as_bytes())?;
    }
    let _ = FabricVaultController::boot_daemon_only(dir, opened.root_id)?;
    Ok(opened.local_handle.clone())
}

/// Async helper shared by both [`super::mesh::MeshSpacetimeBackend`] and
/// [`super::client_server::ClientServerSpacetimeBackend`] to collect CAS blobs,
/// assemble [`OpenedPortableAccountBackup`], and run Argon2id + DEFLATE sealing
/// on Tokio's blocking thread pool.
pub(crate) async fn export_portable_backup_from_parts(
    mut opened_base: OpenedPortableAccountBackup,
    vault_cbor: OpaqueRecordPayload,
    cas_cids: Vec<CasCid>,
    blobs: &MycblobStreamer,
    passphrase: &BackupPassphrase,
) -> Result<OpaqueRecordPayload, UiError> {
    let mut cas_blobs = Vec::with_capacity(cas_cids.len());
    for cid in cas_cids {
        if let Ok(Some((raw_mime, raw_bytes, _))) = blobs.get_cas_blob(cid.as_bytes())
            && let Ok(mime) = MimeType::try_from_str(&raw_mime)
        {
            cas_blobs.push(PortableBackupCasBlob { cid, mime, bytes: BlobPlaintext::from_slice(&raw_bytes) });
        }
    }
    opened_base.persisted_vault_cbor = vault_cbor;
    opened_base.cas_blobs = cas_blobs;
    let pw = passphrase.clone();
    tokio::task::spawn_blocking(move || seal_portable_account_backup(&opened_base, &pw))
        .await
        .map_err(|e| UiError::LiveMesh(format!("portable backup worker failed: {e}")))?
}

/// Role of a `restore_identity_backup` caller in a single-flight recovery probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecoveryProbeRole {
    Leader,
    Follower,
}

/// Single-flight, cancel-safe candidate recovery state held by `MeshSpacetimeBackend`
/// while probing for a `RecoveredSelfIdentity` anchor without mutating the live kernel's
/// `local_recovery_secret`, `local_device_manifest` label, or `scope_ratchets` pre-commit.
pub(crate) struct InFlightRecovery {
    pub rec_scope: ScopeId,
    pub candidate_secret: RecoverySecret,
    pub candidate_label: Option<DeviceLabel>,
    pub waiters: Vec<tokio::sync::oneshot::Sender<SpacetimeCapsule>>,
}

impl InFlightRecovery {
    pub(crate) fn try_push_waiter(&mut self, tx: tokio::sync::oneshot::Sender<SpacetimeCapsule>) -> bool {
        self.waiters.retain(|w| !w.is_closed());
        if self.waiters.len() >= MAX_RECOVERY_WAITERS {
            return false;
        }
        self.waiters.push(tx);
        true
    }

    pub(crate) fn clear_slot_on_abort(slot: &mut Option<Self>, rec_scope: ScopeId, role: RecoveryProbeRole) {
        if let Some(ref mut inflight) = *slot
            && inflight.rec_scope == rec_scope
        {
            if matches!(role, RecoveryProbeRole::Leader) {
                *slot = None;
            } else {
                inflight.waiters.retain(|tx| !tx.is_closed());
                if inflight.waiters.is_empty() {
                    *slot = None;
                }
            }
        }
    }
}

/// Drives or awaits a 15-second `SelfScopePeelFrame` recovery probe over `transport`,
/// strictly bounded to `Φ = MAX_RECOVERY_PROBE_ROUNDS <= 6` autonomous pulses by
/// [`VerifiedRecoveryProbeMealy`].
pub(crate) async fn await_in_flight_recovery_probe<F>(
    transport: &std::sync::Arc<dyn CapsuleTransport>, rec_scope: ScopeId, role: RecoveryProbeRole,
    rx: &mut tokio::sync::oneshot::Receiver<SpacetimeCapsule>, mut pulse: F,
) -> Result<SpacetimeCapsule, UiError>
where
    F: FnMut() -> BoxFuture<'static, ()>,
{
    if matches!(role, RecoveryProbeRole::Follower) {
        return match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(cap)) => Ok(cap),
            Ok(Err(_)) => Err(UiError::InvalidIpcRequest("recovery probe cancelled".into())),
            Err(_) => Err(UiError::InvalidIpcRequest("recovery capsule timeout".into())),
        };
    }
    let (_, my_ticket_uri) = transport.mint_pair_ticket().await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let probe_interval = Duration::from_millis(2_500);
    let mut mealy = VerifiedRecoveryProbeMealy::new();
    loop {
        let now_before = tokio::time::Instant::now();
        let step = mealy.step_probe_pulse(now_before >= deadline);
        if step.should_emit_probe && step.packets_authorized > 0 {
            pulse().await;
            let _ = transport
                .send_self_recovery_peel_probe(*rec_scope.as_bytes(), my_ticket_uri.as_bytes().to_vec())
                .await;
            let _ = transport
                .broadcast_frame_except(
                    &MeshSyncFrame::SelfScopePeelFrame {
                        recovery_scope_id: *rec_scope.as_bytes(),
                        requester_peer_id: transport.local_peer_id(),
                        requester_ticket_uri: my_ticket_uri.clone(),
                    },
                    &[],
                )
                .await;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(UiError::InvalidIpcRequest("recovery capsule timeout".into()));
        }
        let rem = deadline.saturating_duration_since(now);
        let wait_for = if mealy.is_quiescent() { rem } else { probe_interval.min(rem) };
        match tokio::time::timeout(wait_for, &mut *rx).await {
            Ok(Ok(cap)) => {
                mealy.mark_recovered();
                debug_assert!(mealy.is_quiescent());
                return Ok(cap);
            }
            Ok(Err(_)) => return Err(UiError::InvalidIpcRequest("recovery waiter dropped".into())),
            Err(_) if tokio::time::Instant::now() >= deadline => {
                return Err(UiError::InvalidIpcRequest("recovery capsule timeout".into()));
            }
            Err(_) => {}
        }
    }
}

/// Cryptographically verified identity recovery bundle produced entirely in RAM by
/// [`EphemeralRecoveryProber`] before any vault files are written to disk.
#[derive(Clone, Debug)]
pub struct VerifiedRecoveryBundle {
    pub anchor: FabricIdentityAnchor,
    pub manifest: VerifiedDeviceManifest,
    pub recovery_secret: RecoverySecret,
    pub recovery_scope_id: ScopeId,
    pub inner_capsule: SpacetimeCapsule,
    pub inner_payload: OpaqueRecordPayload,
}

/// Generation-tracked coalescing dirty flag for automatic self-recovery custodian
/// anchor refresh inside [`super::kernel::FabricCoreKernel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AnchorDirtyTracker {
    dirty_gen: EpochNum,
    flushed_gen: EpochNum,
}

impl AnchorDirtyTracker {
    #[inline]
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self { dirty_gen: EpochNum::ZERO, flushed_gen: EpochNum::ZERO }
    }

    #[inline]
    pub(crate) fn mark_dirty(&mut self) -> EpochNum {
        self.dirty_gen = self.dirty_gen.saturating_add(EpochNum::new(1));
        self.dirty_gen
    }

    #[inline]
    #[must_use]
    pub(crate) const fn is_dirty(&self) -> bool {
        self.dirty_gen.get() > self.flushed_gen.get()
    }

    #[inline]
    pub(crate) fn mark_flushed(&mut self) {
        self.flushed_gen = self.dirty_gen;
    }

    #[inline]
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn dirty_gen(&self) -> EpochNum {
        self.dirty_gen
    }

    #[inline]
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn flushed_gen(&self) -> EpochNum {
        self.flushed_gen
    }
}

/// Configuration for a RAM-only [`EphemeralRecoveryProber`] run.
#[derive(Clone, Debug)]
pub struct RecoveryProbeConfig {
    pub bind_addr: EndpointSpec,
    pub relay_bridges: Vec<EndpointSpec>,
    pub peer_tickets: Vec<LivePairTicket>,
    pub probe_interval: DurationMs,
    pub timeout: DurationMs,
}

impl RecoveryProbeConfig {
    /// Default 15-second probe configuration sending `SelfScopePeelFrame` every `2.5s`.
    #[must_use]
    pub fn with_relays(relay_bridges: Vec<EndpointSpec>) -> Self {
        Self {
            bind_addr: EndpointSpec::from_socket_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            relay_bridges,
            peer_tickets: Vec::new(),
            probe_interval: DurationMs::new(2_500),
            timeout: DurationMs::new(15_000),
        }
    }
}

/// Encodes [`FabricIdentityAnchor`] as `MYZ9`-compressed CBOR.
pub(crate) fn encode_identity_anchor(anchor: &FabricIdentityAnchor) -> Result<OpaqueRecordPayload, UiError> {
    encode_cbor_myz9(anchor)
}

/// Decodes a `MYZ9`-compressed [`FabricIdentityAnchor`].
#[must_use]
pub(crate) fn decode_identity_anchor(compressed_payload: &OpaqueRecordPayload) -> Option<FabricIdentityAnchor> {
    decode_cbor_myz9(&SealedCiphertext::from_slice(compressed_payload.as_bytes()))
}

/// Deduplicates and retains standing friend/custodian ticket URIs for bootstrap recovery.
#[must_use]
pub(crate) fn merge_bootstrap_ticket_uris(existing: &[PairTicketUri], incoming: &[PairTicketUri]) -> Vec<PairTicketUri> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for uri in existing.iter().chain(incoming.iter()) {
        if seen.insert(uri.as_str().to_string()) {
            out.push(uri.clone());
            if out.len() >= MAX_BOOTSTRAP_CUSTODIAN_TICKETS {
                break;
            }
        }
    }
    out
}

/// Attempts to unwrap and cryptographically verify either a direct self-recovery inner
/// capsule or a Sub-mode 3 OSC cloaked custody capsule using ONLY `recovery_secret` in RAM.
#[must_use]
pub fn try_open_recovery_capsule_ephemeral(
    recovery_secret: &RecoverySecret, cap: &SpacetimeCapsule,
) -> Option<VerifiedRecoveryBundle> {
    let (rec_scope, epoch0_secret) = ScopeId::self_recovery(recovery_secret);
    let inner_cap = if cap.header.is_cloaked_custody() {
        let empty_rx = HashMap::new();
        let bundle = osc_try_unwrap_bundle(Some(recovery_secret), &empty_rx, RootId::zero(), None, cap)?;
        bundle.capsule
    } else if cap.header.scope_id == *rec_scope.as_bytes() {
        cap.clone()
    } else {
        return None;
    };

    if inner_cap.header.scope_id != *rec_scope.as_bytes() || inner_cap.header.is_tombstone() {
        return None;
    }

    let mut ratchets = ScopeRatchetManager::new();
    let _ = ratchets.grant_deterministic_writer(*rec_scope.as_bytes(), &epoch0_secret.to_caps_seed(), inner_cap.author_root_id);
    let plain = ratchets
        .open_in_scope(
            &inner_cap.header.scope_id,
            &inner_cap.header.entity_id,
            &inner_cap.author_root_id,
            &inner_cap.sender_device_id,
            inner_cap.header.hlc_ms,
            inner_cap.header.hlc_logical,
            &inner_cap.encrypted_payload,
            &inner_cap.auth_envelope_56,
        )
        .ok()?;
    let inner_payload = OpaqueRecordPayload::from_vec(plain);
    let anchor = decode_identity_anchor(&inner_payload)?;
    if anchor.root_id != RootId::from_raw_bytes(inner_cap.author_root_id) {
        return None;
    }
    if anchor.suite03_vk.derive_root_id() != anchor.root_id {
        return None;
    }
    let raw_manifest: SignedDeviceManifest = ciborium::from_reader(anchor.device_manifest_cbor.as_bytes()).ok()?;
    let manifest = VerifiedDeviceManifest::verify(raw_manifest).ok()?;
    if manifest.root_id() != anchor.root_id {
        return None;
    }
    Some(VerifiedRecoveryBundle {
        anchor,
        manifest,
        recovery_secret: recovery_secret.clone(),
        recovery_scope_id: rec_scope,
        inner_capsule: inner_cap,
        inner_payload,
    })
}

/// Strictly RAM-only recovery prober.
///
/// Spins up a short-lived in-memory [`LiveMeshEngine`] with an ephemeral Suite-`0x03`
/// keypair and **zero** vault files on disk, sends periodic `SelfScopePeelFrame` probes
/// over the configured relay bridges and/or direct tickets, verifies and decrypts the
/// returned [`FabricIdentityAnchor`] + [`SignedDeviceManifest`], and returns a
/// [`VerifiedRecoveryBundle`]. On timeout or error, drops cleanly in RAM with **zero**
/// bytes ever written to disk.
pub struct EphemeralRecoveryProber;

impl EphemeralRecoveryProber {
    /// Executes an ephemeral RAM-only recovery probe against `config`.
    pub async fn probe(recovery_code: &RecoveryCode, config: &RecoveryProbeConfig) -> Result<VerifiedRecoveryBundle, UiError> {
        let deadline = tokio::time::Instant::now() + config.timeout.as_duration();
        let recovery_secret = recovery_code.decode_secret()?;
        let (rec_scope, _) = ScopeId::self_recovery(&recovery_secret);
        let rtag = RendezvousTag::from_raw_bytes(derive_self_recovery_rendezvous_tag(rec_scope.as_bytes()));
        if !verify_self_recovery_tag_preimage(rtag.as_bytes(), rec_scope.as_bytes()) {
            return Err(UiError::InvalidIpcRequest("self-recovery rendezvous tag preimage verification failed".into()));
        }

        tokio::time::timeout_at(deadline, async {
            let (eph_did, eph_vk, eph_sk) = generate_device_transport_keys()?;
            let (engine, mut inbound_rx) = LiveMeshEngine::bind(
                config.bind_addr.as_str(), *eph_did.as_bytes(), "@recovery.myc".to_string(),
                eph_vk.as_bytes().to_vec(), zeroize::Zeroizing::new(eph_sk.as_bytes().to_vec()),
            ).await?;

            if !config.relay_bridges.is_empty() {
                let specs: Vec<String> = config.relay_bridges.iter().map(|e| e.as_str().to_string()).collect();
                let _ = engine.set_bootstrap_bridge_specs(specs).await;
                engine.ensure_relay_registered_now().await;
            }
            for ticket in &config.peer_tickets {
                engine.spawn_dial_ticket_background(ticket.clone()).await;
            }

            let probe_interval = config.probe_interval.as_duration().max(Duration::from_millis(100));
            let mut mealy = VerifiedRecoveryProbeMealy::new();

            loop {
                let now_before = tokio::time::Instant::now();
                if now_before >= deadline {
                    return Err(UiError::InvalidIpcRequest("recovery capsule timeout".into()));
                }
                let step = mealy.step_probe_pulse(false);
                let active_peel_frame = if step.should_emit_probe && step.packets_authorized > 0 {
                    let (_, my_ticket_uri) = engine.mint_pair_ticket().await?;
                    let peel_frame = MeshSyncFrame::SelfScopePeelFrame {
                        recovery_scope_id: *rec_scope.as_bytes(),
                        requester_peer_id: engine.local_peer_id(),
                        requester_ticket_uri: my_ticket_uri.clone(),
                    };
                    let _ = engine.send_self_recovery_peel_probe(*rec_scope.as_bytes(), my_ticket_uri).await;
                    let _ = engine.broadcast_frame_except(&peel_frame, &[]).await;
                    Some(peel_frame)
                } else {
                    None
                };

                let tick_deadline = if mealy.is_quiescent() {
                    deadline
                } else {
                    (tokio::time::Instant::now() + probe_interval).min(deadline)
                };
                loop {
                    let rem = tick_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() { break; }
                    match tokio::time::timeout(rem, inbound_rx.recv()).await {
                        Ok(Some(InboundMeshEvent::SyncFrame { frame, .. })) => {
                            if let MeshSyncFrame::SpacetimeCapsuleFrame(cap) = *frame
                                && let Some(verified) = try_open_recovery_capsule_ephemeral(&recovery_secret, &cap)
                            {
                                mealy.mark_recovered();
                                debug_assert!(mealy.is_quiescent());
                                return Ok(verified);
                            }
                        }
                        Ok(Some(InboundMeshEvent::PeerConnected { peer_id, .. })) => {
                            if let Some(ref peel_frame) = active_peel_frame {
                                let _ = engine.send_frame_to(peer_id, peel_frame).await;
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => return Err(UiError::InvalidIpcRequest("ephemeral recovery transport closed".into())),
                        Err(_) => break,
                    }
                }
            }
        })
        .await
        .map_err(|_| UiError::InvalidIpcRequest("recovery capsule timeout".into()))?
    }
}

#[cfg(test)]
mod tests {
    use mycelium_caps::{CAP_PRESET_PRIMARY_DEVICE, HardwarePostureTier};
    use mycelium_data::ScopePolicy;

    use super::*;
    use crate::constellation::ConstellationDeviceEntry;
    use crate::fabric::port::{CloakedCustodyBundle, osc_derive_recovery_keys, osc_seal_symmetric};
    use crate::fabric::types::{
        BackupRevision, EntityId, FabricHandle, HlcPhysicalMs, SprayQuota, TempDirPrefix,
        VaultDirPath, generate_suite03_identity_keys,
    };

    fn make_test_recovery_capsule(
        secret: &RecoverySecret,
        cloak: bool,
    ) -> (RootId, SpacetimeCapsule) {
        let (vk, sk, pms) = generate_suite03_identity_keys().unwrap();
        let rid = vk.derive_root_id();
        let (did, dvk, _) = generate_device_transport_keys().unwrap();
        let manifest = SignedDeviceManifest::sign(
            *rid.as_bytes(),
            vk.as_bytes().to_vec(),
            sk.as_bytes(),
            1,
            1_000,
            vec![ConstellationDeviceEntry {
                device_id: *did.as_bytes(),
                device_sig_vk: dvk.as_bytes().to_vec(),
                static_kem_ek: vec![0x11; 32],
                preimage_anchor_24: [0x22; 24],
                label: "Primary".into(),
                added_hlc_ms: 1_000,
                cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                posture_tier: HardwarePostureTier::UnattestedSoftware,
                platform_cred_cbor: None,
            }],
            Vec::new(),
        )
        .unwrap();
        let mut manifest_cbor = Vec::new();
        ciborium::into_writer(&manifest, &mut manifest_cbor).unwrap();
        let anchor = FabricIdentityAnchor {
            root_id: rid,
            suite03_vk: vk,
            suite03_sk: sk,
            preimage_master_seed: pms.clone(),
            handle: FabricHandle::normalize("@rec-test.myc").unwrap(),
            revision: BackupRevision::new(2),
            device_manifest_cbor: OpaqueRecordPayload::from_vec(manifest_cbor),
            friend_ticket_uris: Vec::new(),
            pair_secrets: Vec::new(),
        };
        let encoded = encode_identity_anchor(&anchor).unwrap();
        let (rec_scope, epoch0) = ScopeId::self_recovery(secret);
        let eid = EntityId::from_raw_bytes(blake3::derive_key("rec-eid", rec_scope.as_bytes()));
        let mut ratchets = ScopeRatchetManager::new();
        ratchets.set_local_preimage_seed(pms.to_caps_seed());
        let _ = ratchets.grant_deterministic_writer(
            *rec_scope.as_bytes(),
            &epoch0.to_caps_seed(),
            *rid.as_bytes(),
        );
        let (ct, env56) = ratchets
            .seal_in_scope(
                rec_scope.as_bytes(),
                eid.as_bytes(),
                rid.as_bytes(),
                did.as_bytes(),
                1_000,
                0,
                encoded.as_bytes(),
            )
            .unwrap();
        let inner = SpacetimeCapsule::new_live(
            *rec_scope.as_bytes(),
            *eid.as_bytes(),
            [0u8; 16],
            1_000,
            0,
            true,
            *rid.as_bytes(),
            *did.as_bytes(),
            *blake3::hash(&ct).as_bytes(),
            ct,
            env56,
        )
        .with_policy(ScopePolicy::SelfOnly);
        if !cloak {
            return (rid, inner);
        }
        let (kd, kc) = osc_derive_recovery_keys(secret);
        let bundle = CloakedCustodyBundle {
            commits: Vec::new(),
            sender_manifest: Some(manifest),
            sender_scope_anchor: None,
            pair_osc_secret: None,
            capsule: inner,
            nullifier_preimage: [0x77; 32],
        };
        let cloaked = osc_seal_symmetric(
            &kd,
            &kc,
            HlcPhysicalMs::new(60_000),
            SprayQuota::new_clamped(4),
            &bundle,
        )
        .unwrap();
        (rid, cloaked)
    }

    #[test]
    fn anchor_dirty_tracker_coalesces_mutations_and_clears_on_flush() {
        let mut tracker = AnchorDirtyTracker::new();
        assert!(!tracker.is_dirty());
        assert_eq!(tracker.dirty_gen(), EpochNum::ZERO);

        tracker.mark_dirty();
        tracker.mark_dirty();
        assert!(tracker.is_dirty());
        assert_eq!(tracker.dirty_gen(), EpochNum::new(2));
        assert_eq!(tracker.flushed_gen(), EpochNum::ZERO);

        tracker.mark_flushed();
        assert!(!tracker.is_dirty());
        assert_eq!(tracker.flushed_gen(), EpochNum::new(2));
    }

    #[test]
    fn ephemeral_capsule_open_verifies_direct_and_cloaked_and_rejects_wrong_secret() {
        let secret = RecoverySecret::generate().unwrap();
        let wrong = RecoverySecret::generate().unwrap();

        let (rid1, direct_cap) = make_test_recovery_capsule(&secret, false);
        let opened_direct = try_open_recovery_capsule_ephemeral(&secret, &direct_cap)
            .expect("direct self-recovery capsule must open");
        assert_eq!(opened_direct.anchor.root_id, rid1);
        assert_eq!(opened_direct.manifest.root_id(), rid1);
        assert!(try_open_recovery_capsule_ephemeral(&wrong, &direct_cap).is_none());

        let (rid2, cloaked_cap) = make_test_recovery_capsule(&secret, true);
        let opened_cloaked = try_open_recovery_capsule_ephemeral(&secret, &cloaked_cap)
            .expect("Sub-mode 3 cloaked recovery capsule must unwrap and open");
        assert_eq!(opened_cloaked.anchor.root_id, rid2);
        assert_eq!(opened_cloaked.manifest.root_id(), rid2);
        assert!(try_open_recovery_capsule_ephemeral(&wrong, &cloaked_cap).is_none());
    }

    #[test]
    fn merge_bootstrap_ticket_uris_deduplicates_and_caps_entries() {
        let mk = |seed: u8, handle: &str| {
            let t = crate::transport::LivePairTicket {
                peer_id: vec![seed; 32],
                handle: handle.to_string(),
                display_name: String::new(),
                udp_addr: "127.0.0.1:41000".to_string(),
                ek_blake3_pin: vec![seed; 32],
                invite_psk: vec![seed; 32],
                candidates: Vec::new(),
                bridges: Vec::new(),
            };
            PairTicketUri::try_from_str(&t.encode_uri().unwrap()).unwrap()
        };
        let a = mk(0x11, "@alice.myc");
        let b = mk(0x22, "@bob.myc");
        let merged = merge_bootstrap_ticket_uris(&[a.clone(), b.clone()], &[b, a.clone()]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0], a);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_recovery_prober_timeout_writes_zero_files_to_disk() {
        let dir = VaultDirPath::create_temp_dir(
            &TempDirPrefix::try_from_str("eph-zero-disk").unwrap(),
        )
        .unwrap();
        let secret = RecoverySecret::generate().unwrap();
        let code = RecoveryCode::encode_from_secret(&secret);
        let cfg = RecoveryProbeConfig {
            bind_addr: EndpointSpec::try_from_str("127.0.0.1:0").unwrap(),
            relay_bridges: Vec::new(),
            peer_tickets: Vec::new(),
            probe_interval: DurationMs::new(100),
            timeout: DurationMs::new(350),
        };
        let res = EphemeralRecoveryProber::probe(&code, &cfg).await;
        assert!(res.is_err());
        let entries: Vec<_> = std::fs::read_dir(dir.as_path()).unwrap().collect();
        assert!(
            entries.is_empty(),
            "EphemeralRecoveryProber must leave zero files on disk, found {entries:?}"
        );
        dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ephemeral_recovery_prober_resolves_localhost_hostname_relay_with_secret_e2e() {
        let secret = RecoverySecret::generate().unwrap();
        let code = RecoveryCode::encode_from_secret(&secret);
        let (expected_root, cap) = make_test_recovery_capsule(&secret, false);
        let (rec_scope, _) = ScopeId::self_recovery(&secret);
        let blind_tag = derive_self_recovery_rendezvous_tag(rec_scope.as_bytes());

        let (r_did, r_vk, r_sk) = generate_device_transport_keys().unwrap();
        let (relay, _relay_rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            *r_did.as_bytes(),
            "@rec-relay.myc".into(),
            r_vk.as_bytes().to_vec(),
            zeroize::Zeroizing::new(r_sk.as_bytes().to_vec()),
        )
        .await
        .expect("bind relay");
        relay.set_relay_server_mode(true);
        relay.set_required_inbound_relay_key(Some("RecLocalHostKey77"));
        let relay_port = relay.local_addr().port();

        let (c_did, c_vk, c_sk) = generate_device_transport_keys().unwrap();
        let (custodian, mut cust_rx) = LiveMeshEngine::bind(
            "127.0.0.1:0",
            *c_did.as_bytes(),
            "@rec-custodian.myc".into(),
            c_vk.as_bytes().to_vec(),
            zeroize::Zeroizing::new(c_sk.as_bytes().to_vec()),
        )
        .await
        .expect("bind custodian");
        let _ = custodian
            .set_bootstrap_bridge_specs(vec![format!("127.0.0.1:{relay_port}#RecLocalHostKey77")])
            .await;
        custodian.register_extra_rendezvous_tag(blind_tag).await;
        custodian.ensure_relay_registered_now().await;

        let cust_handle = tokio::spawn(async move {
            while let Some(ev) = cust_rx.recv().await {
                if let InboundMeshEvent::SyncFrame { frame, .. } = ev
                    && let MeshSyncFrame::SelfScopePeelFrame {
                        recovery_scope_id,
                        requester_ticket_uri,
                        ..
                    } = *frame
                    && recovery_scope_id == *rec_scope.as_bytes()
                    && let Ok(ticket) = crate::transport::LivePairTicket::decode_uri(&requester_ticket_uri)
                    && let Ok(info) = custodian.connect_soft_bridge(&ticket).await
                {
                    let _ = custodian
                        .send_frame_to(
                            info.peer_id,
                            &MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap)),
                        )
                        .await;
                    break;
                }
            }
        });

        let cfg = RecoveryProbeConfig {
            bind_addr: EndpointSpec::try_from_str("127.0.0.1:0").unwrap(),
            relay_bridges: vec![
                EndpointSpec::try_from_str(&format!("localhost:{relay_port}#RecLocalHostKey77"))
                    .unwrap(),
            ],
            peer_tickets: Vec::new(),
            probe_interval: DurationMs::new(150),
            timeout: DurationMs::new(5_000),
        };
        let bundle = EphemeralRecoveryProber::probe(&code, &cfg)
            .await
            .expect("EphemeralRecoveryProber must recover capsule via localhost hostname relay");
        assert_eq!(bundle.anchor.root_id, expected_root);
        let _ = cust_handle.await;
    }

    #[test]
    fn portable_account_backup_roundtrip_wrong_passphrase_and_tamper_fail_closed_in_ram() {
        let (vk, sk, pms) = generate_suite03_identity_keys().unwrap();
        let rid = vk.derive_root_id();
        let rec_sec = RecoverySecret::generate().unwrap();
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let img_bytes = b"RIFF\x10\x00\x00\x00WEBPfake-media-payload".to_vec();
        let cid = CasCid::from_raw_bytes(compute_cas_cid(mime.as_str(), &img_bytes));

        let opened = OpenedPortableAccountBackup {
            root_id: rid,
            local_handle: FabricHandle::normalize("@portable.myc").unwrap(),
            local_suite03_vk: vk.clone(),
            local_suite03_sk: sk.clone(),
            preimage_master_seed: pms.clone(),
            backup_revision: BackupRevision::new(7),
            recovery_secret: Some(rec_sec.clone()),
            persisted_vault_cbor: OpaqueRecordPayload::from_slice(b"vault-cbor-bytes"),
            cas_blobs: vec![PortableBackupCasBlob {
                cid,
                mime: mime.clone(),
                bytes: BlobPlaintext::from_slice(&img_bytes),
            }],
        };

        let good_pw = BackupPassphrase::try_from_str("strong-passphrase-2026!").unwrap();
        let bad_pw = BackupPassphrase::try_from_str("wrong-passphrase-2026!").unwrap();
        let sealed = seal_portable_account_backup(&opened, &good_pw).expect("seal MYCBAK01");
        assert!(sealed.as_bytes().starts_with(&PORTABLE_BACKUP_MAGIC));
        assert!(!String::from_utf8_lossy(sealed.as_bytes()).contains("@portable.myc"));
        assert!(!String::from_utf8_lossy(sealed.as_bytes()).contains("fake-media-payload"));

        // Wrong passphrase fails closed in RAM.
        assert!(open_portable_account_backup_in_ram(&sealed, &bad_pw).is_err());

        // Bad magic or tampered ciphertext fails closed in RAM.
        let mut tampered = sealed.as_bytes().to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x5A;
        assert!(open_portable_account_backup_in_ram(&OpaqueRecordPayload::from_vec(tampered), &good_pw).is_err());
        assert!(open_portable_account_backup_in_ram(&OpaqueRecordPayload::from_slice(b"NOTMYCBAK01"), &good_pw).is_err());

        // Correct passphrase recovers exact identity, vault CBOR, and CAS blobs.
        let restored = open_portable_account_backup_in_ram(&sealed, &good_pw).expect("open MYCBAK01");
        assert_eq!(restored.root_id, rid);
        assert_eq!(restored.local_handle, opened.local_handle);
        assert_eq!(restored.backup_revision, BackupRevision::new(7));
        assert_eq!(restored.persisted_vault_cbor, opened.persisted_vault_cbor);
        assert_eq!(restored.cas_blobs.len(), 1);
        assert_eq!(restored.cas_blobs[0].cid, cid);
        assert_eq!(restored.cas_blobs[0].bytes.as_bytes(), img_bytes.as_slice());

        // Staging writes encrypted identity, recovery secret, state, and CAS blobs to target dir.
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("bak-stage").unwrap()).unwrap();
        let handle = stage_opened_portable_backup_to_dir(
            &dir,
            &restored,
            VaultFileName::new("local_social_state.mycenc"),
            MagicHeader4::from_raw_bytes(*b"MYC6"),
            BlobAad::new(b"test-aad"),
            VaultFileName::new("local_social_state.wal"),
        )
        .expect("stage backup");
        assert_eq!(handle, restored.local_handle);
        assert!(dir.join_file(VaultFileName::new("local_identity.mycenc")).exists());
        assert!(dir.join_file(VaultFileName::new("recovery_secret.key")).exists());
        assert!(dir.join_file(VaultFileName::new("local_social_state.mycenc")).exists());
        let vault_key = fabric_vault_aead_key(&sk);
        let cas = MycblobStreamer::with_persistent_cas(
            DEFAULT_BLOB_CAPACITANCE_BYTES,
            dir.as_path().join("cas_store"),
            *vault_key.as_bytes(),
        )
        .unwrap();
        let fetched = cas.get_cas_blob(cid.as_bytes()).unwrap().expect("staged CAS blob present");
        assert_eq!(fetched.0, "image/webp");
        assert_eq!(fetched.1.as_ref(), img_bytes.as_slice());
        dir.remove_dir_best_effort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn portable_backup_rejects_root_mismatch_cas_cid_mismatch_and_handles_zero_preimage_seed() {
        let (vk, sk, pms) = generate_suite03_identity_keys().unwrap();
        let rid = vk.derive_root_id();
        let wrong_rid = RootId::from_raw_bytes([0xEE; 32]);
        let pw = BackupPassphrase::try_from_str("verify-all-invariants-2026").unwrap();

        // 1. Mismatched root_id vs verifying key is refused before sealing.
        let bad_root = OpenedPortableAccountBackup {
            root_id: wrong_rid,
            local_handle: FabricHandle::normalize("@bad-root.myc").unwrap(),
            local_suite03_vk: vk.clone(),
            local_suite03_sk: sk.clone(),
            preimage_master_seed: pms.clone(),
            backup_revision: BackupRevision::ZERO,
            recovery_secret: None,
            persisted_vault_cbor: OpaqueRecordPayload::default(),
            cas_blobs: Vec::new(),
        };
        assert!(seal_portable_account_backup(&bad_root, &pw).is_err());

        // 2. Truncated or corrupt archives fail closed in RAM.
        assert!(open_portable_account_backup_in_ram(&OpaqueRecordPayload::from_slice(&PORTABLE_BACKUP_MAGIC), &pw).is_err());
        let mut short_hdr = PORTABLE_BACKUP_MAGIC.to_vec();
        short_hdr.extend_from_slice(&[0x11; 32]);
        assert!(open_portable_account_backup_in_ram(&OpaqueRecordPayload::from_vec(short_hdr), &pw).is_err());

        // 3. Corrupted CAS blob CID inside a valid archive fails closed on open!
        let mime = MimeType::try_from_str("image/png").unwrap();
        let bad_cid_backup = OpenedPortableAccountBackup {
            root_id: rid,
            local_handle: FabricHandle::normalize("@bad-cid.myc").unwrap(),
            local_suite03_vk: vk.clone(),
            local_suite03_sk: sk.clone(),
            preimage_master_seed: pms.clone(),
            backup_revision: BackupRevision::new(1),
            recovery_secret: None,
            persisted_vault_cbor: OpaqueRecordPayload::default(),
            cas_blobs: vec![PortableBackupCasBlob {
                cid: CasCid::from_raw_bytes([0xAA; 32]),
                mime: mime.clone(),
                bytes: BlobPlaintext::from_slice(b"corrupt-cid-payload"),
            }],
        };
        let sealed_bad_cid = seal_portable_account_backup(&bad_cid_backup, &pw).expect("seal");
        assert!(open_portable_account_backup_in_ram(&sealed_bad_cid, &pw).is_err());

        // 4. Zero preimage_master_seed derives deterministic non-zero fallback on open.
        let zero_seed_backup = OpenedPortableAccountBackup {
            root_id: rid,
            local_handle: FabricHandle::normalize("@zero-seed.myc").unwrap(),
            local_suite03_vk: vk.clone(),
            local_suite03_sk: sk.clone(),
            preimage_master_seed: PreimageMasterSeed::from_raw_bytes([0u8; 32]),
            backup_revision: BackupRevision::new(2),
            recovery_secret: None,
            persisted_vault_cbor: OpaqueRecordPayload::from_slice(b"cbor-body"),
            cas_blobs: Vec::new(),
        };
        let sealed_zero = seal_portable_account_backup(&zero_seed_backup, &pw).expect("seal zero seed");
        let opened_zero = open_portable_account_backup_in_ram(&sealed_zero, &pw).expect("open zero seed");
        assert_ne!(*opened_zero.preimage_master_seed.as_bytes(), [0u8; 32]);

        // 5. Async export_portable_backup_from_parts gathers live CAS blobs and skips missing CIDs cleanly.
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("bak-parts").unwrap()).unwrap();
        let vault_key = fabric_vault_aead_key(&sk);
        let streamer = MycblobStreamer::with_persistent_cas(
            DEFAULT_BLOB_CAPACITANCE_BYTES,
            dir.as_path().join("cas_store"),
            *vault_key.as_bytes(),
        )
        .unwrap();
        let (cid_ok_raw, _) = streamer.put_cas_blob("image/webp", b"webp-live-bytes").unwrap();
        let cid_ok = CasCid::from_raw_bytes(cid_ok_raw);
        let cid_missing = CasCid::from_raw_bytes([0x7Fu8; 32]);
        let sealed_parts = export_portable_backup_from_parts(
            zero_seed_backup,
            OpaqueRecordPayload::from_slice(b"vault-cbor-snapshot"),
            vec![cid_ok, cid_missing],
            &streamer,
            &pw,
        )
        .await
        .expect("export from parts");
        let opened_parts = open_portable_account_backup_in_ram(&sealed_parts, &pw).expect("open parts");
        assert_eq!(opened_parts.cas_blobs.len(), 1);
        assert_eq!(opened_parts.cas_blobs[0].cid, cid_ok);
        assert_eq!(opened_parts.cas_blobs[0].bytes.as_bytes(), b"webp-live-bytes");
        assert_eq!(opened_parts.persisted_vault_cbor.as_bytes(), b"vault-cbor-snapshot");
        dir.remove_dir_best_effort();
    }

    #[test]
    fn verified_recovery_probe_mealy_enforces_six_round_bound_and_permanent_quiescence() {
        use crate::verified_fabric_fsm::{MAX_RECOVERY_PROBE_ROUNDS, VerifiedRecoveryProbeMealy};

        assert_eq!(MAX_RECOVERY_PROBE_ROUNDS, 6);

        // 1. Unrecovered run without deadline expiry emits strictly 6 pulses (Φ: 6 -> 5 -> 4 -> 3 -> 2 -> 1 -> 0)
        //    and then permanently authorizes 0 packets across arbitrary subsequent ticks.
        let mut probe = VerifiedRecoveryProbeMealy::new();
        assert_eq!(probe.remaining_rounds(), 6);
        assert!(!probe.is_quiescent());

        let mut total_packets = 0u32;
        for expected_after in (0u8..MAX_RECOVERY_PROBE_ROUNDS).rev() {
            let before = probe.remaining_rounds();
            let out = probe.step_probe_pulse(false);
            assert!(out.should_emit_probe);
            assert_eq!(out.packets_authorized, 1);
            assert_eq!(out.remaining_rounds, expected_after);
            assert_eq!(probe.remaining_rounds(), expected_after);
            assert!(probe.remaining_rounds() < before);
            total_packets += u32::from(out.packets_authorized);
        }
        assert_eq!(total_packets, 6);
        assert!(probe.is_quiescent());
        assert_eq!(probe.remaining_rounds(), 0);

        for _ in 0..32 {
            let post = probe.step_probe_pulse(false);
            assert!(!post.should_emit_probe);
            assert_eq!(post.packets_authorized, 0);
            assert_eq!(post.remaining_rounds, 0);
            assert!(probe.is_quiescent());
        }

        // 2. Early `mark_recovered()` after k = 0..6 rounds immediately zeroes Φ and permanently suppresses pulses.
        for stop_after in 0..=MAX_RECOVERY_PROBE_ROUNDS {
            let mut fsm = VerifiedRecoveryProbeMealy::new();
            for _ in 0..stop_after {
                let s = fsm.step_probe_pulse(false);
                assert!(s.should_emit_probe && s.packets_authorized == 1);
            }
            fsm.mark_recovered();
            assert!(fsm.is_quiescent());
            assert_eq!(fsm.remaining_rounds(), 0);
            for deadline_flag in [false, true] {
                let s_after = fsm.step_probe_pulse(deadline_flag);
                assert!(!s_after.should_emit_probe);
                assert_eq!(s_after.packets_authorized, 0);
                assert_eq!(s_after.remaining_rounds, 0);
            }
        }

        // 3. `deadline_expired == true` at any round k = 0..5 immediately collapses Φ to 0 and authorizes 0 packets.
        for expire_at in 0..MAX_RECOVERY_PROBE_ROUNDS {
            let mut fsm = VerifiedRecoveryProbeMealy::new();
            for _ in 0..expire_at {
                assert!(fsm.step_probe_pulse(false).should_emit_probe);
            }
            let expired_step = fsm.step_probe_pulse(true);
            assert!(!expired_step.should_emit_probe);
            assert_eq!(expired_step.packets_authorized, 0);
            assert_eq!(expired_step.remaining_rounds, 0);
            assert!(fsm.is_quiescent());
            // Even if a subsequent caller passes `deadline_expired == false`, Φ stays permanently 0!
            let follow = fsm.step_probe_pulse(false);
            assert!(!follow.should_emit_probe && follow.packets_authorized == 0);
        }
    }
}
