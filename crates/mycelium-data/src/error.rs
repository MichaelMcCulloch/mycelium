// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 5 decentralized social data plane (`mycelium-data`).

use thiserror::Error;

/// Unified error type for Layer 5 6NF relational-lattice storage, verified blobs,
/// spacetime capsules, and MBML contracts.
#[derive(Debug, Error)]
pub enum DataError {
    #[error("crypto error: {0}")]
    Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("vault error: {0}")]
    Vault(#[from] mycelium_vault::VaultError),
    #[error("capability error: {0}")]
    Caps(#[from] mycelium_caps::CapsError),
    #[error("trust error: {0}")]
    Trust(#[from] mycelium_trust::TrustError),
    #[error("cbor encode error: {0}")]
    CborEncode(String),
    #[error("cbor decode error: {0}")]
    CborDecode(String),
    #[error("verified media error: {0}")]
    VerifiedMedia(String),
    #[error("MBML contract/audit error: {0}")]
    Mbml(String),
    #[error("Sanctity media scrub error: {0}")]
    MediaScrub(String),
    #[error("exodus import error: {0}")]
    ExodusImport(String),
    #[error("relational store error: {0}")]
    Relational(String),
    #[error("tribunal evidence bundle error: {0}")]
    TribunalBundle(String),
}

pub(crate) fn cbor_encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, DataError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| DataError::CborEncode(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn cbor_decode<T: for<'de> serde::Deserialize<'de>>(bytes: &[u8]) -> Result<T, DataError> {
    ciborium::de::from_reader(bytes).map_err(|e| DataError::CborDecode(e.to_string()))
}
