// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 0 cryptographic operations.

use thiserror::Error;

/// Errors returned by `mycelium-crypto` primitives and protocols.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("ERR_SUITE_DEPRECATED: cryptographic suite 0xFF is deprecated and prohibited")]
    SuiteDeprecated,
    #[error("unsupported cryptographic suite id: 0x{0:02x}")] UnsupportedSuite(u8),
    #[error("application context exceeds 255 bytes")]
    ContextTooLong,
    #[error("invalid public key length: expected {expected} bytes, got {got}")]
    InvalidPublicKeyLength {
        expected: usize,
        got: usize,
    },
    #[error("invalid secret key length: expected {expected} bytes, got {got}")]
    InvalidSecretKeyLength {
        expected: usize,
        got: usize,
    },
    #[error("invalid ciphertext length: expected {expected} bytes, got {got}")]
    InvalidCiphertextLength {
        expected: usize,
        got: usize,
    },
    #[error("invalid key format: {0}")] InvalidKeyFormat(&'static str),
    #[error("failed to generate Elligator2-representable dirty X25519 keypair")]
    Elligator2GenerationFailed,
    #[error("X25519 Diffie-Hellman produced an all-zero low-order point")]
    LowOrderPoint,
    #[error("KEM operation failed: {0}")] KemFailure(String),
    #[error("signature operation failed: {0}")] SignatureFailure(String),
    #[error("AEAD encryption or authentication failed")]
    AeadFailure,
    #[error("keyed MAC verification failed")]
    MacVerificationFailed,
    #[error("invalid BLAKE3 Merkle inclusion proof")]
    MerkleProofInvalid,
    #[error("ECVRF verification failed")]
    VrfVerificationFailed,
    #[error("invalid ECVRF public key")]
    InvalidVrfPublicKey,
    #[error("invalid ECVRF proof")]
    InvalidVrfProof,
    #[error("ECVRF Try-And-Increment failed after 256 attempts")]
    VrfEncodeToCurveFailed,
    #[error("sigchain error: {0}")] SigchainError(String),
    #[error("Shamir secret sharing error: {0}")] ShamirError(String),
    #[error("pseudonym ring/RLN error: {0}")] PseudonymError(String),
    #[error("ECVRF tribunal juror draft ineligible: {0}")]
    JurorDraftIneligible(&'static str),
    #[error("statutory 18 U.S.C. § 2258A ESP franking error: {0}")]
    FrankingError(&'static str),
    #[error("OS CSPRNG failure")]
    RngFailure,
    #[error("CBOR serialization error: {0}")] SerializationError(String),
}
