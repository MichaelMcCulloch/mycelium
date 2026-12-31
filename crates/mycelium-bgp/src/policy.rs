// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stub Device-AS Valley-Free adjacency tiers, signed MBML `PeerDerpLease`

use mycelium_crypto::{PeerId, UserRootId, substrate_for_suite};
use mycelium_trust::TAU_TRUSTED_Q32;
use serde::{Deserialize, Serialize};

use crate::error::BgpError;
use crate::verified_bgp::{
    TIER_EPHEMERAL_DIRECT, TIER_SELF_MESH, TIER_TRUSTED_PEER, ephemeral_inbound_valid,
    export_policy_allowed_kernel, lease_is_live_and_valid_scalar,
};

pub use crate::verified_bgp::{
    EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS, LEASE_ECN_FULL_PCT, LEASE_ECN_START_PCT, LEASE_Q16_ONE,
    LEASE_Q16_SQUARED, LEASE_UTIL_CLAMP_Q16, MAX_AS_HOPS, bgp_hop_vector_loop_free_kernel,
    lease_ecn_backpressure_prob_q16, lease_hyperbolic_impedance_q16,
};

/// Domain-separated application context for [`PeerDerpLease`] composite signatures.
pub const PEER_DERP_LEASE_APP_CTX: &[u8] = b"mycelium-v1-bgp-peer-derp-lease";

/// Three Device-AS BGP adjacency tiers enforcing Valley-Free no-transit policies.
///
/// `SelfMesh` carries its required [`UserRootId`] directly so `SelfMesh` without a
/// root identity is structurally unrepresentable.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AdjacencyTier {
    SelfMesh(UserRootId),
    TrustedPeer,
    EphemeralDirect,
}

impl AdjacencyTier {
    /// Returns the bound [`UserRootId`] when this tier is [`Self::SelfMesh`].
    #[must_use]
    pub const fn self_mesh_root(&self) -> Option<UserRootId> {
        match self {
            Self::SelfMesh(root) => Some(*root),
            Self::TrustedPeer | Self::EphemeralDirect => None,
        }
    }

    /// Returns `true` iff this tier is [`Self::SelfMesh`].
    #[must_use]
    pub const fn is_self_mesh(&self) -> bool {
        matches!(self, Self::SelfMesh(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PeerDerpLeaseBody {
    suite_id: u8,
    sponsor_peer_id: PeerId,
    client_peer_id: PeerId,
    relay_peer_id: PeerId,
    max_bytes: u64,
    expires_unix_s: u64,
}

/// Signed MBML-metered transit authorization token binding
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDerpLease {
    pub suite_id: u8,
    pub sponsor_peer_id: PeerId,
    pub client_peer_id: PeerId,
    pub relay_peer_id: PeerId,
    pub max_bytes: u64,
    pub bytes_used: u64,
    pub expires_unix_s: u64,
    #[serde(with = "serde_bytes")]
    pub sponsor_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl PeerDerpLease {
    fn canonical_body_bytes(&self) -> Result<Vec<u8>, BgpError> {
        let body = PeerDerpLeaseBody { suite_id: self.suite_id, sponsor_peer_id: self.sponsor_peer_id,
            client_peer_id: self.client_peer_id, relay_peer_id: self.relay_peer_id, max_bytes: self.max_bytes,
            expires_unix_s: self.expires_unix_s, };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&body, &mut out).map_err(|e| BgpError::Cbor(e.to_string()))?;
        Ok(out)
    }
    /// Issue and composite-sign a new [`PeerDerpLease`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(suite_id: u8, sponsor_peer_id: PeerId, client_peer_id: PeerId, relay_peer_id: PeerId,
        max_bytes: u64, expires_unix_s: u64, sponsor_vk: Vec<u8>,
        sponsor_sk: &[u8]) -> Result<Self, BgpError> {
        if PeerId::from_device_vk(&sponsor_vk) != sponsor_peer_id {
            return Err(BgpError::InvalidPeerDerpLease(
                "sponsor_vk does not derive sponsor_peer_id",
            ));
        }
        if max_bytes == 0 {
            return Err(BgpError::InvalidPeerDerpLease(
                "lease max_bytes must be positive",
            ));
        }
        if sponsor_peer_id == relay_peer_id || client_peer_id == relay_peer_id {
            return Err(BgpError::InvalidPeerDerpLease(
                "relay_peer_id must differ from sponsor and client",
            ));
        }
        let mut lease = Self {
            suite_id,
            sponsor_peer_id,
            client_peer_id,
            relay_peer_id,
            max_bytes,
            bytes_used: 0,
            expires_unix_s,
            sponsor_vk,
            signature: Vec::new(),
        };
        let body = lease.canonical_body_bytes()?;
        let sub = substrate_for_suite(suite_id)?;
        lease.signature = sub.sig_sign(sponsor_sk, &body, PEER_DERP_LEASE_APP_CTX)?;
        Ok(lease)
    }
    /// Check pure scalar metadata invariants (binding, trust gate `TAU_TRUSTED_Q32`,
    #[must_use]
    pub fn is_live_metadata(&self, expected_sponsor: PeerId, expected_client: PeerId, expected_relay: PeerId,
        sponsor_trust_q32: u32, now_unix_s: u64) -> bool {
        lease_is_live_and_valid_scalar(
            true,
            self.sponsor_peer_id == expected_sponsor,
            self.client_peer_id == expected_client,
            self.relay_peer_id == expected_relay,
            now_unix_s,
            self.expires_unix_s,
            self.bytes_used,
            self.max_bytes,
            sponsor_trust_q32,
        )
    }
    /// Verify peer bindings, sponsor trust threshold (`>= TAU_TRUSTED_Q32`),
    pub fn verify(&self, expected_sponsor: PeerId, expected_client: PeerId, expected_relay: PeerId,
        sponsor_trust_q32: u32, now_unix_s: u64) -> Result<(), BgpError> {
        if self.sponsor_peer_id != expected_sponsor {
            return Err(BgpError::InvalidPeerDerpLease("sponsor_peer_id mismatch"));
        }
        if self.client_peer_id != expected_client {
            return Err(BgpError::InvalidPeerDerpLease("client_peer_id mismatch"));
        }
        if self.relay_peer_id != expected_relay {
            return Err(BgpError::InvalidPeerDerpLease("relay_peer_id mismatch"));
        }
        if PeerId::from_device_vk(&self.sponsor_vk) != expected_sponsor {
            return Err(BgpError::InvalidPeerDerpLease(
                "sponsor_vk does not derive expected sponsor_peer_id",
            ));
        }
        if sponsor_trust_q32 < TAU_TRUSTED_Q32 {
            return Err(BgpError::InsufficientTrustScore { peer: expected_sponsor, score_q32: sponsor_trust_q32,
                required_q32: TAU_TRUSTED_Q32, });
        }
        if now_unix_s > self.expires_unix_s { return Err(BgpError::PeerDerpLeaseExpired); }
        if self.bytes_used >= self.max_bytes { return Err(BgpError::PeerDerpLeaseQuotaExhausted); }
        debug_assert!(self.is_live_metadata(
            expected_sponsor,
            expected_client,
            expected_relay,
            sponsor_trust_q32,
            now_unix_s,
        ));
        let body = self.canonical_body_bytes()?;
        let sub = substrate_for_suite(self.suite_id)?;
        if !sub.sig_verify(&self.sponsor_vk, &body, &self.signature, PEER_DERP_LEASE_APP_CTX) {
            return Err(BgpError::InvalidPeerDerpLease(
                "PeerDerpLease composite signature invalid",
            ));
        }
        Ok(())
    }
    /// Return remaining MBML byte quota on this lease.
    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 { self.max_bytes.saturating_sub(self.bytes_used) }
    /// Meter `byte_count` bytes against this lease's `max_bytes` quota.
    pub fn consume_bytes(&mut self, byte_count: u64) -> Result<(), BgpError> {
        let next = self.bytes_used.checked_add(byte_count).ok_or(BgpError::PeerDerpLeaseQuotaExhausted)?;
        if next > self.max_bytes { return Err(BgpError::PeerDerpLeaseQuotaExhausted); }
        self.bytes_used = next;
        Ok(())
    }
    /// Continuous `Q16.16` hyperbolic metabolic lease impedance
    #[must_use]
    pub const fn hyperbolic_impedance_q16(&self) -> u64 {
        lease_hyperbolic_impedance_q16(self.bytes_used, self.max_bytes)
    }
    /// Continuous `Q0.16` (`0..=65_536`) ECN congestion-marking backpressure probability,
    #[must_use]
    pub const fn ecn_backpressure_prob_q16(&self) -> u32 {
        lease_ecn_backpressure_prob_q16(self.bytes_used, self.max_bytes)
    }
}

/// Neighbor peering state tracked by the BGP speaker.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborSession {
    pub peer_id: PeerId,
    pub tier: AdjacencyTier,
    pub trust_score_q32: u32,
    pub last_activity_unix_s: u64,
}

impl NeighborSession {
    /// Return `true` if this is an `EphemeralDirect` session that has been idle
    #[must_use]
    pub const fn is_ephemeral_expired(&self, now_unix_s: u64) -> bool {
        matches!(self.tier, AdjacencyTier::EphemeralDirect)
            && now_unix_s.saturating_sub(self.last_activity_unix_s)
                >= EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS
    }
}

/// Route metadata evaluated by RIB-In and Valley-Free RIB-Out policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicyMetadata {
    pub destination: PeerId,
    pub next_hop: PeerId,
    pub as_path: Vec<PeerId>,
    pub inbound_tier: AdjacencyTier,
    pub origin_tier: AdjacencyTier,
    pub is_damped: bool,
    pub last_activity_unix_s: u64,
}

/// Validate an inbound route advertisement (RIB-In) against loop detection,
pub fn validate_rib_in(
    local_peer_id: PeerId,
    local_user_root_id: Option<UserRootId>,
    route: &RoutePolicyMetadata,
    now_unix_s: u64,
) -> Result<(), BgpError> {
    if route.is_damped {
        return Err(BgpError::RouteDamped(route.next_hop));
    }
    if route.as_path.is_empty() || route.as_path.len() > MAX_AS_HOPS {
        return Err(BgpError::HopLimitExceeded {
            hops: route.as_path.len(),
            max: MAX_AS_HOPS,
        });
    }
    if route.as_path.contains(&local_peer_id) {
        return Err(BgpError::LoopDetected(local_peer_id));
    }
    match route.inbound_tier {
        AdjacencyTier::SelfMesh(inbound_root) => {
            if local_user_root_id != Some(inbound_root) {
                return Err(BgpError::UnauthorizedTransit {
                    inbound: route.next_hop,
                    outbound: local_peer_id,
                });
            }
        }
        AdjacencyTier::EphemeralDirect => {
            if route.as_path.len() != 1 || route.as_path[0] != route.next_hop {
                return Err(BgpError::HopLimitExceeded {
                    hops: route.as_path.len(),
                    max: 1,
                });
            }
            let idle_secs = now_unix_s.saturating_sub(route.last_activity_unix_s);
            if !ephemeral_inbound_valid(route.as_path.len(), idle_secs) {
                return Err(BgpError::EphemeralRouteExpired {
                    peer: route.next_hop,
                    idle_secs,
                });
            }
        }
        AdjacencyTier::TrustedPeer => {}
    }
    Ok(())
}

const fn adjacency_tier_tag(tier: AdjacencyTier) -> u8 {
    match tier {
        AdjacencyTier::SelfMesh(_) => TIER_SELF_MESH,
        AdjacencyTier::TrustedPeer => TIER_TRUSTED_PEER,
        AdjacencyTier::EphemeralDirect => TIER_EPHEMERAL_DIRECT,
    }
}

/// Pure scalar Valley-Free RIB-Out export predicate.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn export_policy_allowed_scalar(
    local_user_root_id: Option<UserRootId>,
    inbound_tier: AdjacencyTier,
    origin_tier: AdjacencyTier,
    outbound_tier: AdjacencyTier,
    as_path_len: usize,
    is_damped: bool,
    has_loop_or_split_horizon: bool,
    ephemeral_expired: bool,
    has_valid_lease: bool,
) -> bool {
    let outbound_shares_local_root = match (local_user_root_id, outbound_tier) {
        (Some(l), AdjacencyTier::SelfMesh(o)) => const_bytes32_eq(&l.0, &o.0),
        _ => false,
    };
    let inbound_shares_local_root = match (local_user_root_id, inbound_tier) {
        (Some(l), AdjacencyTier::SelfMesh(i)) => const_bytes32_eq(&l.0, &i.0),
        _ => false,
    };
    let origin_is_local_self_mesh = match (local_user_root_id, origin_tier) {
        (Some(l), AdjacencyTier::SelfMesh(o)) => const_bytes32_eq(&l.0, &o.0),
        _ => false,
    };
    export_policy_allowed_kernel(
        adjacency_tier_tag(inbound_tier),
        adjacency_tier_tag(outbound_tier),
        outbound_shares_local_root,
        inbound_shares_local_root,
        origin_is_local_self_mesh,
        as_path_len,
        is_damped,
        has_loop_or_split_horizon,
        ephemeral_expired,
        has_valid_lease,
    )
}

const fn const_bytes32_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] { return false; }
        i += 1;
    }
    true
}

/// Check whether `as_path` is a non-empty, loop-free hop vector with `< MAX_AS_HOPS` hops
/// (so prepending `local_peer_id` yields `<= MAX_AS_HOPS` distinct AS hops), delegating to
/// the Verus-verified [`bgp_hop_vector_loop_free_kernel`].
#[must_use]
pub fn is_hop_vector_exportable_loop_free(local_peer_id: PeerId, as_path: &[PeerId]) -> bool {
    let as_path_len = u8::try_from(as_path.len()).unwrap_or(u8::MAX);
    let contains_local = as_path.contains(&local_peer_id);
    let has_dup = as_path
        .iter()
        .enumerate()
        .any(|(i, p)| as_path[i + 1..].contains(p));
    bgp_hop_vector_loop_free_kernel(as_path_len, contains_local, has_dup)
}

/// Evaluate Valley-Free `RIB-Out` export policy for `route` toward `outbound`,
#[must_use]
pub fn should_export_route(local_peer_id: PeerId, local_user_root_id: Option<UserRootId>,
    route: &RoutePolicyMetadata, outbound: &NeighborSession, lease: Option<&PeerDerpLease>,
    sponsor_trust_q32: u32, now_unix_s: u64) -> bool {
    let has_loop_or_split_horizon = !is_hop_vector_exportable_loop_free(local_peer_id, &route.as_path)
        || route.next_hop == outbound.peer_id
        || route.as_path.contains(&outbound.peer_id);
    let inbound_ephemeral_expired = matches!(route.inbound_tier, AdjacencyTier::EphemeralDirect)
        && now_unix_s.saturating_sub(route.last_activity_unix_s)
            >= EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS;
    let ephemeral_expired = inbound_ephemeral_expired || outbound.is_ephemeral_expired(now_unix_s);
    let has_valid_lease = match lease {
        Some(tok) => {
            tok.verify(route.next_hop, outbound.peer_id, local_peer_id, sponsor_trust_q32, now_unix_s).is_ok() || tok
                    .verify(outbound.peer_id, route.next_hop, local_peer_id, sponsor_trust_q32, now_unix_s).is_ok()
        },
        None => false,
    };
    export_policy_allowed_scalar(
        local_user_root_id,
        route.inbound_tier,
        route.origin_tier,
        outbound.tier,
        route.as_path.len(),
        route.is_damped,
        has_loop_or_split_horizon,
        ephemeral_expired,
        has_valid_lease,
    )
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    fn dummy_lease(bytes_used: u64, max_bytes: u64) -> PeerDerpLease {
        PeerDerpLease {
            suite_id: 0x03,
            sponsor_peer_id: PeerId([0x11; 32]),
            client_peer_id: PeerId([0x22; 32]),
            relay_peer_id: PeerId([0x33; 32]),
            max_bytes,
            bytes_used,
            expires_unix_s: 2_000_000_000,
            sponsor_vk: Vec::new(), signature: Vec::new(),
        }
    }
    #[kani::proof]
    fn prove_hyperbolic_impedance_and_ecn_bounded_monotone() {
        let clamped_20x = LEASE_Q16_SQUARED / (LEASE_Q16_ONE - LEASE_UTIL_CLAMP_Q16);
        let samples = [0u64, 2_500, 5_000, 7_250, 9_500, 10_000, 12_000];
        let i: usize = kani::any();
        let j: usize = kani::any();
        kani::assume(i <= j && j < samples.len());
        let l1 = dummy_lease(samples[i], 10_000);
        let l2 = dummy_lease(samples[j], 10_000);
        let imp1 = l1.hyperbolic_impedance_q16();
        let imp2 = l2.hyperbolic_impedance_q16();
        let ecn1 = l1.ecn_backpressure_prob_q16();
        let ecn2 = l2.ecn_backpressure_prob_q16();
        assert!(imp1 >= 65_536 && imp1 <= imp2 && imp2 <= clamped_20x);
        assert!(ecn1 <= ecn2 && ecn2 <= 65_536);
        assert_eq!(dummy_lease(5_000, 10_000).hyperbolic_impedance_q16(), 131_072);
        assert_eq!(dummy_lease(7_250, 10_000).ecn_backpressure_prob_q16(), 32_768);
    }
}
