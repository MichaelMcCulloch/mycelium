// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 3 routing, policy, and flap damping.

use std::net::Ipv6Addr;

use mycelium_crypto::{CryptoError, PeerId};
use mycelium_trust::TrustError;
use thiserror::Error;

/// Errors returned by `mycelium-bgp` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BgpError {
    #[error("routing loop detected: local peer {0:?} present in AS_PATH")] LoopDetected(PeerId),
    #[error("AS_PATH hop count {hops} outside allowed 1..={max}")]
    HopLimitExceeded {
        hops: usize,
        max: usize,
    },
    #[error("route via next hop {0:?} is damped")] RouteDamped(PeerId),
    #[error("ephemeral direct route to {peer:?} expired after {idle_secs}s idle")]
    EphemeralRouteExpired {
        peer: PeerId,
        idle_secs: u64,
    },
    #[error("valley-free policy dropped unauthorized transit from {inbound:?} to {outbound:?}")]
    UnauthorizedTransit {
        inbound: PeerId,
        outbound: PeerId,
    },
    #[error("invalid PeerDerpLease token: {0}")] InvalidPeerDerpLease(&'static str),
    #[error("PeerDerpLease token expired")]
    PeerDerpLeaseExpired,
    #[error("PeerDerpLease MBML byte quota exhausted")]
    PeerDerpLeaseQuotaExhausted,
    #[error("insufficient EigenTrust score {score_q32:#010x} < {required_q32:#010x} for peer {peer:?}")]
    InsufficientTrustScore {
        peer: PeerId,
        score_q32: u32,
        required_q32: u32,
    },
    #[error("invalid MobilityHandoffCert: {0}")] InvalidMobilityHandoffCert(&'static str),
    #[error("IPv6 address {0} is outside fd4d:7963::/32")] InvalidUlaAddress(Ipv6Addr),
    #[error("anti-spoof check failed: src {src_ip} does not match peer {expected_peer:?}")]
    SourceAddressSpoofed {
        expected_peer: PeerId,
        src_ip: Ipv6Addr,
    },
    #[error("cryptographic error: {0}")] Crypto(#[from] CryptoError),
    #[error("trust error: {0}")] Trust(#[from] TrustError),
    #[error("CBOR serialization error: {0}")] Cbor(String),
}
