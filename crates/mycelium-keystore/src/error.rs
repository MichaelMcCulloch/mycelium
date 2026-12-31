// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for the Mycelium Layer 0 keystore crate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported commodity OS keystore and hardware attestation platforms across the five target OSes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlatformKind {
    MacOsSecureEnclave,
    IosSecureEnclave,
    AndroidStrongBoxTee,
    WindowsCngTpm2,
    LinuxTpm2,
    LinuxSoftwareKeyring,
}

impl PlatformKind {
    /// Deterministic 1-byte wire tag used in the domain-separated attestation signing payload.
    #[must_use]
    pub const fn tag_u8(self) -> u8 {
        match self {
            Self::MacOsSecureEnclave => 1,
            Self::IosSecureEnclave => 2,
            Self::AndroidStrongBoxTee => 3,
            Self::WindowsCngTpm2 => 4,
            Self::LinuxTpm2 => 5,
            Self::LinuxSoftwareKeyring => 6,
        }
    }
    /// Returns `true` if this platform kind represents hardware-backed key storage.
    #[must_use]
    pub const fn is_hardware_capable(self) -> bool { !matches!(self, Self::LinuxSoftwareKeyring) }
}

/// Errors returned by `mycelium-keystore` key derivation, attestation, and provider backends.
#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error(
        "weak Argon2id parameters rejected: m_cost_kib={m_cost_kib} (min 8192), \
         t_cost={t_cost} (min 1), p_cost={p_cost} (min 1)")]
    WeakArgon2Params {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
    #[error("Argon2id key derivation failed: {0}")] Argon2(String),
    #[error("invalid platform attestation P-256 ECDSA signature")]
    InvalidSignature,
    #[error("invalid SEC1 NIST P-256 attestation verifying key")]
    InvalidAttestationKey,
    #[error("platform attestation expired: cred epoch {epoch_7d}, current epoch {current_epoch_7d}")]
    AttestationExpired {
        epoch_7d: u64,
        current_epoch_7d: u64,
    },
    #[error(
        "platform attestation claims future epoch: cred epoch {epoch_7d}, current epoch {current_epoch_7d}"
    )]
    AttestationFutureEpoch {
        epoch_7d: u64,
        current_epoch_7d: u64,
    },
    #[error("platform attestation quorum beacon hash mismatch")]
    BeaconMismatch,
    #[error("hardware attestation claim rejected for software-only platform {0:?}")]
    HardwareClaimRejected(PlatformKind),
    #[error("invalid SELF_MESH co-sign voucher: {0}")] SelfMeshVoucherInvalid(String),
    #[error("CBOR serialization error: {0}")] CborEncode(String),
    #[error("CBOR deserialization error: {0}")] CborDecode(String),
    #[error("CBOR payload size {size} exceeds maximum allowed {max} bytes")]
    CborPayloadTooLarge {
        size: usize,
        max: usize,
    },
    #[error("user presence verification is required to unseal K_plat")]
    UserPresenceRequired,
    #[error("user presence verification failed: invalid token or secret")]
    UserPresenceInvalid,
    #[error(
        "keystore unlock exponential backoff active after {failed_attempts} failed attempts (retry at {retry_at_unix_s})"
    )]
    UnlockBackoffActive {
        failed_attempts: u8,
        retry_at_unix_s: u64,
    },
    #[error(
        "platform attestation epoch regression rejected: cred epoch {cred_epoch_7d} < ratcheted epoch {ratcheted_epoch_7d}"
    )]
    CredEpochRegression {
        cred_epoch_7d: u64,
        ratcheted_epoch_7d: u64,
    },
    #[error("OS keyring unavailable: {0}")] KeyringUnavailable(String),
    #[error("TPM 2.0 unavailable: {0}")] TpmUnavailable(String),
    #[error("TPM 2.0 operation failed: {0}")] TpmOperationFailed(String),
    #[error("cryptographic failure: {0}")] CryptoFailure(String),
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
    #[error("corrupted keystore storage: {0}")] StorageCorrupted(String),
    #[error("invalid input: {0}")] InvalidInput(String),
}
