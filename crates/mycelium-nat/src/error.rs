// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 2 (`mycelium-nat`).

use thiserror::Error;

/// Unified error type for STUN, NAT-PMP/PCP, Birthday probing, and PathManager.
#[derive(Debug, Error)]
pub enum NatError {
    #[error("malformed STUN message: {0}")] StunMalformed(&'static str),
    #[error("invalid STUN magic cookie")]
    StunInvalidMagicCookie,
    #[error("STUN FINGERPRINT CRC-32 mismatch")]
    StunFingerprintMismatch,
    #[error("NAT classification rejected: STUN responders do not span two distinct /24 (or /48) subnets")]
    StunInsufficientDistinctSubnets,
    #[error("malformed NAT-PMP/PCP packet: {0}")] PortMappingMalformed(&'static str),
    #[error("NAT-PMP/PCP mapping rejected with gateway result code {0}")] PortMappingFailed(u8),
    #[error("invalid RendezvousCommit: {0}")] InvalidRendezvousCommit(&'static str),
    #[error("stale RendezvousCommit STUN timestamp (age {age_secs}s >= {max_secs}s)")]
    RendezvousCommitStale {
        age_secs: u64,
        max_secs: u64,
    },
    #[error("RendezvousCommit composite signature or counter-signature invalid")]
    RendezvousCommitSignatureInvalid,
    #[error("RendezvousCommit peer binding mismatch")]
    RendezvousCommitPeerMismatch,
    #[error("path probe failed: {0}")] PathProbeFailed(&'static str),
    #[error("operation timed out")]
    TimedOut,
    #[error("wire error: {0}")] Wire(#[from] mycelium_wire::WireError),
    #[error("crypto error: {0}")] Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("CBOR codec error: {0}")] Cbor(String),
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
}
