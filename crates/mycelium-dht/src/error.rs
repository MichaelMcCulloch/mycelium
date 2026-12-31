// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 2 (`mycelium-dht`) S/Kademlia, ticket storage,

use mycelium_crypto::CryptoError;
use thiserror::Error;

/// Errors returned by `mycelium-dht` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DhtError {
    #[error("cryptographic error: {0}")] Crypto(#[from] CryptoError),
    #[error(
        "S/Kademlia NodeId crypto puzzle failed (required c1={required_c1}, c2={required_c2})")]
    StaticPuzzleFailed {
        required_c1: u8,
        required_c2: u8,
    },
    #[error(
        "SybilControl work heartbeat failed: required {required_bits} leading zero bits, got {got_bits}"
    )]
    SybilWorkFailed {
        required_bits: u8,
        got_bits: u8,
    },
    #[error("neighbor challenge list must be non-empty to build SybilControl Merkle root")]
    NeighborMerkleEmpty,
    #[error("SybilControl heartbeat binding mismatch: {0}")] SybilBindingMismatch(&'static str),
    #[error("invalid signed sibling list: {0}")] InvalidSiblingList(&'static str),
    #[error("encrypted peer ticket size {size} B exceeds maximum {max} B")]
    TicketTooLarge {
        size: usize,
        max: usize,
    },
    #[error("encrypted peer ticket expired at {expires_at} s (now {now} s)")]
    TicketExpired {
        expires_at: u64,
        now: u64,
    },
    #[error("unauthenticated encrypted peer ticket: {0}")] TicketUnauthenticated(&'static str),
    #[error("DHT bandwidth cap exceeded: requested {requested} B, available {available} B")]
    BandwidthExceeded {
        requested: usize,
        available: usize,
    },
    #[error("ticket store capacity exceeded")]
    StoreCapacityExceeded,
    #[error("insufficient Quorum-VRF submissions: got {got}, required {required}")]
    QuorumVrfInsufficientPeers {
        got: usize,
        required: usize,
    },
    #[error("invalid Quorum-VRF submission: {0}")] QuorumVrfInvalidProof(&'static str),
    #[error("no eligible platform-attested peer (>= 72h uptime) for Quorum-VRF root election")]
    QuorumVrfNoEligibleRoot,
    #[error("invalid UnifiedPush wake payload: {0}")] UnifiedPushInvalid(&'static str),
    #[error("RFC 8291 Web Push crypto error: {0}")] WebPushCryptoError(&'static str),
    #[error("invalid dual-friend APNS wake bridge configuration: {0}")] InvalidWakeBridge(&'static str),
    #[error("invalid disjoint walk branch index {0} (must be < 3)")] WalkInvalidBranch(usize),
    #[error("serialization error: {0}")] Serialization(&'static str),
}
