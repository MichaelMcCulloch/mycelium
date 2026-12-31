// SPDX-License-Identifier: AGPL-3.0-or-later
//! 24-Hour Quorum-VRF Fallback Root Selection (Section 6.2).

use std::collections::HashSet;

use mycelium_crypto::ecvrf::{ECVRF_HASH_LEN, ECVRF_PK_LEN, ECVRF_PROOF_LEN};
use mycelium_crypto::{EcvrfKeypair, ecvrf_verify};
use serde::{Deserialize, Serialize};

use crate::error::DhtError;
use crate::skademlia::NodeId;
use crate::verified_dht;

/// Quorum-VRF epoch duration (`24 hours = 86,400` seconds).
pub const QUORUM_EPOCH_SECS: u64 = verified_dht::QUORUM_EPOCH_SECS;

/// Number of top pre-trusted peers required to form the Quorum-VRF beacon (`8`).
pub const QUORUM_TOP_PEERS: usize = verified_dht::QUORUM_TOP_PEERS;

/// Minimum continuous uptime required for fallback root eligibility (`72 hours = 259,200` s).
pub const MIN_ROOT_UPTIME_SECS: u64 = verified_dht::MIN_ROOT_UPTIME_SECS;

/// Convert Unix seconds to the 24-hour Quorum-VRF epoch index (`unix_secs / 86_400`).
#[must_use]
pub fn quorum_epoch_24h(unix_secs: u64) -> u64 {
    verified_dht::quorum_epoch_24h_exec(unix_secs)
}

/// Construct the canonical RFC 9381 VRF input `alpha` for 24-hour epoch `epoch_24h`.
#[must_use]
pub fn quorum_epoch_alpha(epoch_24h: u64) -> Vec<u8> {
    let mut alpha = Vec::with_capacity(29 + 8);
    alpha.extend_from_slice(b"mycelium-v1-quorum-vrf-epoch:");
    alpha.extend_from_slice(&epoch_24h.to_be_bytes());
    alpha
}

/// A pre-trusted peer's RFC 9381 ECVRF submission for a 24-hour epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumVrfSubmission {
    pub peer_node_id: NodeId,
    pub vrf_pk: [u8; ECVRF_PK_LEN],
    pub epoch_24h: u64,
    #[serde(with = "serde_bytes")]
    pub proof_pi: [u8; ECVRF_PROOF_LEN],
}

impl QuorumVrfSubmission {
    /// Produce a valid RFC 9381 [`QuorumVrfSubmission`] for `epoch_24h` using `keypair`.
    pub fn prove(peer_node_id: NodeId, keypair: &EcvrfKeypair, epoch_24h: u64) -> Result<Self, DhtError> {
        let alpha = quorum_epoch_alpha(epoch_24h);
        let (proof_pi, _beta) = keypair.prove(&alpha)?;
        Ok(Self { peer_node_id, vrf_pk: *keypair.public_key(), epoch_24h, proof_pi }) }
}

/// Candidate peer evaluated for 24-hour fallback spanning-tree root election.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCandidate {
    pub node_id: NodeId,
    pub is_attested: bool,
    pub uptime_secs: u64,
}

/// Verify top-8 pre-trusted peers' RFC 9381 ECVRF proofs for `expected_epoch_24h`,
pub fn verify_and_compute_quorum_beacon(expected_epoch_24h: u64,
    submissions: &[QuorumVrfSubmission]) -> Result<[u8; 32], DhtError> {
    if !verified_dht::quorum_has_sufficient_peers(submissions.len()) {
        return Err(DhtError::QuorumVrfInsufficientPeers { got: submissions.len(), required: QUORUM_TOP_PEERS });
    }
    let alpha = quorum_epoch_alpha(expected_epoch_24h);
    let mut seen_nodes: HashSet<NodeId> = HashSet::with_capacity(submissions.len());
    let mut seen_pks: HashSet<[u8; ECVRF_PK_LEN]> = HashSet::with_capacity(submissions.len());
    let mut verified_betas: Vec<[u8; ECVRF_HASH_LEN]> = Vec::with_capacity(submissions.len());
    for sub in submissions {
        if sub.epoch_24h != expected_epoch_24h {
            return Err(DhtError::QuorumVrfInvalidProof("epoch mismatch"));
        }
        if !seen_nodes.insert(sub.peer_node_id) {
            return Err(DhtError::QuorumVrfInvalidProof("duplicate peer_node_id"));
        }
        if !seen_pks.insert(sub.vrf_pk) { return Err(DhtError::QuorumVrfInvalidProof("duplicate vrf_pk")); }
        let beta = ecvrf_verify(&sub.vrf_pk, &alpha, &sub.proof_pi)?;
        verified_betas.push(beta);
    }
    if !verified_dht::quorum_has_sufficient_peers(verified_betas.len()) {
        return Err(DhtError::QuorumVrfInsufficientPeers { got: verified_betas.len(),
            required: QUORUM_TOP_PEERS, });
    }
    let mut top8: Vec<[u8; ECVRF_HASH_LEN]> = verified_betas[..QUORUM_TOP_PEERS].to_vec();
    top8.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    for beta in &top8 {
        hasher.update(beta);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Elect the fallback root candidate satisfying `is_attested && uptime_secs >= 72h`
pub fn elect_quorum_root(
    beacon_b_e: &[u8; 32],
    candidates: &[RootCandidate],
) -> Result<RootCandidate, DhtError> {
    let beacon_id = NodeId(*beacon_b_e);
    candidates.iter().copied()
        .filter(|c| verified_dht::quorum_candidate_eligible(c.is_attested, c.uptime_secs))
        .min_by(|a, b| {
            a.node_id.xor_distance(&beacon_id).cmp(&b.node_id.xor_distance(&beacon_id))
                .then_with(|| a.node_id.cmp(&b.node_id))
        }).ok_or(DhtError::QuorumVrfNoEligibleRoot)
}
