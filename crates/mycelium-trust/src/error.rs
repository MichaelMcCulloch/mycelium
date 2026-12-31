// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 3 trust, reputation, and DAMP certification.

use mycelium_crypto::{CryptoError, PeerId};
use thiserror::Error;

/// Errors returned by `mycelium-trust` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrustError {
    #[error("neighborhood peer capacity exceeded (max {max})")]
    NeighborhoodCapacityExceeded {
        max: usize,
    },
    #[error("unknown peer in trust neighborhood: {0:?}")] UnknownPeer(PeerId),
    #[error("invalid pre-trusted seed vector: {0}")] InvalidSeedVector(&'static str),
    #[error("self-directed metabolic work is prohibited for peer {0:?}")] SelfWorkNotAllowed(PeerId),
    #[error("invalid DAMP certificate: {0}")] InvalidDampCert(String),
    #[error("cryptographic error: {0}")] Crypto(#[from] CryptoError),
    #[error("CBOR serialization error: {0}")] Serialization(String),
}
