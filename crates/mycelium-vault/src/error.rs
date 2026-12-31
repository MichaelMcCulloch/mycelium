// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for the Four-Zone Mycelium vault (`mycelium-vault`).

use thiserror::Error;

/// Errors returned by `mycelium-vault` operations across Zones 0–3.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault Zones 0-2 are currently locked")]
    VaultLocked,
    #[error("vault Zones 0-2 are already unlocked")]
    VaultAlreadyUnlocked,
    #[error("vault zone {0} is not mounted")] ZoneNotMounted(&'static str),
    #[error("crypto error: {0}")] Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("keystore error: {0}")] Keystore(#[from] mycelium_keystore::KeystoreError),
    #[error("enclave error: {0}")] Enclave(#[from] mycelium_sys_enclave::EnclaveError),
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
    #[error("redb database error: {0}")] RedbDatabase(String),
    #[error("redb transaction error: {0}")] RedbTransaction(String),
    #[error("redb table error: {0}")] RedbTable(String),
    #[error("redb storage error: {0}")] RedbStorage(String),
    #[error("redb commit error: {0}")] RedbCommit(String),
    #[error("CBOR encoding error: {0}")] CborEncode(String),
    #[error("CBOR decoding error: {0}")] CborDecode(String),
    #[error("invalid encrypted page header: {0}")] InvalidPageHeader(String),
    #[error("page {page_id} AEAD authentication or AAD binding failed")]
    PageAuthenticationFailed {
        page_id: u64,
    },
    #[error("vault epoch mismatch: expected {expected}, got {actual}")]
    PageEpochMismatch {
        expected: u64,
        actual: u64,
    },
    #[error("bao encode error: {0}")] BaoEncode(String),
    #[error("bao decode/verification error: {0}")] BaoDecode(String),
    #[error("invalid MYCBAO11 header: {0}")] InvalidBaoHeader(String),
    #[error("invalid ECVRF audit challenge: {0}")] InvalidAuditChallenge(String),
    #[error("symbiosome shard not found")]
    ShardNotFound([u8; 32]),
    #[error("CAS object not found")]
    ObjectNotFound([u8; 32]),
    #[error("key not found: {0}")] KeyNotFound(String),
    #[error("corrupted vault metadata: {0}")] CorruptedMetadata(String),
    #[error("invalid argument: {0}")] InvalidArgument(String),
}

impl From<redb::DatabaseError> for VaultError {
    fn from(err: redb::DatabaseError) -> Self { Self::RedbDatabase(err.to_string()) }
}

impl From<redb::TransactionError> for VaultError {
    fn from(err: redb::TransactionError) -> Self { Self::RedbTransaction(err.to_string()) }
}

impl From<redb::TableError> for VaultError {
    fn from(err: redb::TableError) -> Self { Self::RedbTable(err.to_string()) }
}

impl From<redb::StorageError> for VaultError {
    fn from(err: redb::StorageError) -> Self { Self::RedbStorage(err.to_string()) }
}

impl From<redb::CommitError> for VaultError {
    fn from(err: redb::CommitError) -> Self { Self::RedbCommit(err.to_string()) }
}

pub(crate) fn cbor_encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(|e| VaultError::CborEncode(e.to_string()))?;
    Ok(out)
}

pub(crate) fn cbor_decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, VaultError> {
    ciborium::de::from_reader(bytes).map_err(|e| VaultError::CborDecode(e.to_string()))
}
