// SPDX-License-Identifier: AGPL-3.0-or-later
//! Personalized Metabolic-Reserve `Q0.32` EigenTrust engine for Layer 3.

use std::collections::{BTreeMap, BTreeSet};

use mycelium_crypto::PeerId;
use serde::{Deserialize, Serialize};

use crate::error::TrustError;
use crate::scalar_core::{
    EIGENTRUST_ITERATIONS, MAX_NEIGHBORHOOD_PEERS, Q32_ONE, TAU_TRUSTED_Q32,
    clamp_reverse_dominance, compute_metabolic_c_ij, decay_work_30d_halflife, eigentrust_step_csr,
    hyphal_conductance_q16, loyalty_slash_work, node_trust_cap, uniform_per_edge_trust_flux_q32,
};
use crate::verified_trust::{
    VOUCHER_SLASH_HOP0_Q32, VOUCHER_SLASH_HOP1_Q32, VOUCHER_SLASH_HOP2_Q32,
    VerifiedEigenTrustMachine, VerifiedExcisionWitness, dual_plane_relay_conductance_q16,
    voucher_chain_slash_factor_q32,
};

/// Serializable snapshot of a single peer's trust record inside [`EigenTrustSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EigenTrustPeerSnapshot {
    pub peer_id: [u8; 32],
    pub is_attested: bool,
    pub is_bad: bool,
    pub seed_p_q32: u64,
}

/// Serializable snapshot of an [`EigenTrustEngine`] neighborhood graph and seed state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EigenTrustSnapshot {
    pub local_peer: [u8; 32],
    pub peers: Vec<EigenTrustPeerSnapshot>,
    pub work_edges: Vec<([u8; 32], [u8; 32], u64)>,
}

/// Peer standing classification produced by [`EigenTrustEngine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Standing {
    Good,
    Probationary,
    MissingSelf,
    Bad,
}

#[derive(Clone, Debug)]
enum PeerTrustState {
    BadTombstone,
    Active {
        seed_p_q32: u64,
        score_q32: u64,
        work_out: BTreeMap<PeerId, u64>,
    },
}

#[derive(Clone, Debug)]
struct PeerRecord {
    is_attested: bool,
    inserted_seq: u64,
    state: PeerTrustState,
}

impl PeerRecord {
    fn new(is_attested: bool, inserted_seq: u64) -> Self {
        Self {
            is_attested,
            inserted_seq,
            state: PeerTrustState::Active {
                seed_p_q32: 0,
                score_q32: 0,
                work_out: BTreeMap::new(),
            },
        }
    }

    const fn is_bad(&self) -> bool {
        matches!(self.state, PeerTrustState::BadTombstone)
    }

    const fn seed_p_q32(&self) -> u64 {
        match &self.state {
            PeerTrustState::BadTombstone => 0,
            PeerTrustState::Active { seed_p_q32, .. } => *seed_p_q32,
        }
    }

    const fn score_q32(&self) -> u64 {
        match &self.state {
            PeerTrustState::BadTombstone => 0,
            PeerTrustState::Active { score_q32, .. } => *score_q32,
        }
    }

    fn standing(&self) -> Standing {
        match &self.state {
            PeerTrustState::BadTombstone => Standing::Bad,
            PeerTrustState::Active { score_q32, .. } => {
                if !self.is_attested {
                    Standing::MissingSelf
                } else if *score_q32 >= TAU_TRUSTED_Q32 as u64 {
                    Standing::Good
                } else {
                    Standing::Probationary
                }
            }
        }
    }
}

/// Personalized Metabolic-Reserve `Q0.32` EigenTrust engine for local node `0`,
/// with strictly private state governed by [`VerifiedEigenTrustMachine`].
#[derive(Clone, Debug)]
pub struct EigenTrustEngine {
    local_peer: PeerId,
    local_work_out: BTreeMap<PeerId, u64>,
    local_score_q32: u64,
    peers: BTreeMap<PeerId, PeerRecord>,
    next_insert_seq: u64,
    last_iteration_sums: [u64; EIGENTRUST_ITERATIONS],
    machine: VerifiedEigenTrustMachine,
}

impl EigenTrustEngine {
    /// Create a new personalized EigenTrust engine anchored at `local_peer` (node `0`).
    #[must_use]
    pub fn new(local_peer: PeerId) -> Self {
        Self {
            local_peer,
            local_work_out: BTreeMap::new(),
            local_score_q32: Q32_ONE,
            peers: BTreeMap::new(),
            next_insert_seq: 0,
            last_iteration_sums: [Q32_ONE; EIGENTRUST_ITERATIONS],
            machine: VerifiedEigenTrustMachine::new(),
        }
    }
    /// Read-only view of the underlying single-AST [`VerifiedEigenTrustMachine`].
    #[must_use]
    pub const fn verified_machine(&self) -> &VerifiedEigenTrustMachine {
        &self.machine
    }
    /// Return the local node `PeerId` (node `0`).
    #[must_use]
    pub const fn local_peer(&self) -> PeerId { self.local_peer }
    /// Return the total number of nodes in the neighborhood graph (including local node `0`).
    #[must_use]
    pub fn node_count(&self) -> usize { self.machine.node_count() }
    /// Return `true` iff `peer` has been excised as `Standing::Bad`.
    #[must_use]
    pub fn is_bad(&self, peer: &PeerId) -> bool {
        if *peer == self.local_peer {
            false
        } else {
            self.peers.get(peer).is_some_and(PeerRecord::is_bad)
        }
    }
    /// Return the hardware attestation status of `peer`, or `None` if unknown.
    #[must_use]
    pub fn is_attested(&self, peer: &PeerId) -> Option<bool> {
        if *peer == self.local_peer {
            Some(true)
        } else {
            self.peers.get(peer).map(|r| r.is_attested)
        }
    }
    /// Return all registered neighborhood peer IDs in canonical order (excluding local node `0`).
    #[must_use]
    pub fn peer_ids(&self) -> Vec<PeerId> {
        self.peers.keys().copied().collect()
    }
    /// Establish the mathematically exact Sovereign Self-Anchored Fixed Point (`t = e_0`):
    /// local node `0` holds `Q32_ONE`, every remote peer has `seed_p_q32 = 0` and `score_q32 = 0`,
    /// and all `EIGENTRUST_ITERATIONS` sums record exact `Q32_ONE` mass conservation.
    fn apply_sovereign_self_anchor(&mut self) {
        let local_score = self.machine.step_apply_sovereign_self_anchor();
        self.local_score_q32 = local_score;
        for rec in self.peers.values_mut() {
            if let PeerTrustState::Active {
                seed_p_q32,
                score_q32,
                ..
            } = &mut rec.state
            {
                *seed_p_q32 = 0;
                *score_q32 = 0;
            }
        }
        self.last_iteration_sums = [local_score; EIGENTRUST_ITERATIONS];
    }
    fn sovereign_self_anchor_trace(n: usize, record_trace: bool) -> Vec<Vec<u64>> {
        if record_trace {
            let mut row = vec![0u64; n];
            row[0] = Q32_ONE;
            vec![row; EIGENTRUST_ITERATIONS]
        } else {
            Vec::new()
        }
    }
    fn count_nonzero_active_seeds(&self) -> usize {
        self.peers
            .values()
            .filter(|r| r.seed_p_q32() > 0)
            .count()
    }
    /// Clear all pre-trusted seed weights (`seed_p_q32 = 0`) and establish the sovereign
    /// self-anchored fixed point (`t = e_0`), e.g. when zero vouched peers exist yet.
    pub fn clear_seeds(&mut self) {
        self.apply_sovereign_self_anchor();
    }
    /// Export a canonical, serializable snapshot of the neighborhood peers, seeds, and work edges.
    #[must_use]
    pub fn export_snapshot(&self) -> EigenTrustSnapshot {
        let peers = self
            .peers
            .iter()
            .map(|(peer_id, rec)| EigenTrustPeerSnapshot {
                peer_id: peer_id.0,
                is_attested: rec.is_attested,
                is_bad: rec.is_bad(),
                seed_p_q32: rec.seed_p_q32(),
            })
            .collect();
        let mut work_edges: Vec<([u8; 32], [u8; 32], u64)> = self
            .local_work_out
            .iter()
            .filter(|&(_, &w)| w > 0)
            .map(|(to, &w)| (self.local_peer.0, to.0, w))
            .chain(self.peers.iter().flat_map(|(from, rec)| {
                let iter: Box<dyn Iterator<Item = ([u8; 32], [u8; 32], u64)> + '_> =
                    match &rec.state {
                        PeerTrustState::BadTombstone => Box::new(core::iter::empty()),
                        PeerTrustState::Active { work_out, .. } => Box::new(
                            work_out
                                .iter()
                                .filter(|&(_, &w)| w > 0)
                                .map(move |(to, &w)| (from.0, to.0, w)),
                        ),
                    };
                iter
            }))
            .collect();
        work_edges.sort_unstable_by_key(|&(from, to, _)| (from, to));
        EigenTrustSnapshot { local_peer: self.local_peer.0, peers, work_edges }
    }
    /// Reconstruct an [`EigenTrustEngine`] from a serialized [`EigenTrustSnapshot`].
    pub fn from_snapshot(snap: EigenTrustSnapshot) -> Result<Self, TrustError> {
        let local_peer = PeerId(snap.local_peer);
        let mut engine = Self::new(local_peer);
        for peer_snap in snap.peers {
            let peer_id = PeerId(peer_snap.peer_id);
            if peer_id == local_peer {
                continue;
            }
            engine.upsert_peer(peer_id, peer_snap.is_attested)?;
            if peer_snap.is_bad {
                let witness = VerifiedExcisionWitness::try_new(true, false)
                    .expect("remote snapshot tombstone witness");
                if let Some(rec) = engine.peers.get_mut(&peer_id) {
                    rec.state = PeerTrustState::BadTombstone;
                }
                let _ = engine.machine.step_excise_remote_peer(witness, false, 0);
            } else if let Some(rec) = engine.peers.get_mut(&peer_id) {
                rec.state = PeerTrustState::Active {
                    seed_p_q32: peer_snap.seed_p_q32,
                    score_q32: 0,
                    work_out: BTreeMap::new(),
                };
            }
        }
        for (from_bytes, to_bytes, work_kib) in snap.work_edges {
            if work_kib == 0 {
                continue;
            }
            let from = PeerId(from_bytes);
            let to = PeerId(to_bytes);
            if from != local_peer && engine.is_bad(&from) {
                continue;
            }
            engine.record_work(from, to, work_kib)?;
        }
        let active_seed_sum: u128 = engine
            .peers
            .values()
            .map(|r| r.seed_p_q32() as u128)
            .sum();
        if active_seed_sum > 0 {
            if active_seed_sum != Q32_ONE as u128 {
                engine.renormalize_seeds_after_excision();
            }
            let nonzero_seeds = engine.count_nonzero_active_seeds();
            let ok = engine
                .machine
                .step_set_pre_trusted_seeds(nonzero_seeds, Q32_ONE);
            debug_assert!(ok);
            engine.recompute()?;
        }
        Ok(engine)
    }
    /// Evict the lowest-ranked unseeded, non-slashed remote peer (`seed_p_q32 == 0 && !is_bad`)
    /// ordered by `(score_q32, total_work_kib, peer_id)`.
    ///
    /// Returns `true` if a slot was freed, or `false` when every remote peer is either a
    /// pre-trusted seed (`seed_p_q32 > 0`) or a slashed `Standing::Bad` tombstone.
    pub fn evict_lowest_unseeded_peer(&mut self) -> bool {
        let mut inbound_work: BTreeMap<PeerId, u64> = BTreeMap::new();
        for (&to, &w) in &self.local_work_out {
            if w > 0 {
                let entry = inbound_work.entry(to).or_insert(0);
                *entry = entry.saturating_add(w);
            }
        }
        for rec in self.peers.values() {
            if let PeerTrustState::Active { work_out, .. } = &rec.state {
                for (&to, &w) in work_out {
                    if w > 0 {
                        let entry = inbound_work.entry(to).or_insert(0);
                        *entry = entry.saturating_add(w);
                    }
                }
            }
        }
        let victim = self
            .peers
            .iter()
            .filter_map(|(&peer_id, rec)| match &rec.state {
                PeerTrustState::Active {
                    seed_p_q32: 0,
                    score_q32,
                    work_out,
                } => {
                    let out_w = work_out.values().fold(0u64, |acc, &v| acc.saturating_add(v));
                    let in_w = inbound_work.get(&peer_id).copied().unwrap_or(0);
                    Some((
                        peer_id,
                        (
                            *score_q32,
                            u8::from(rec.is_attested),
                            out_w.saturating_add(in_w),
                            rec.inserted_seq,
                            peer_id,
                        ),
                    ))
                }
                _ => None,
            })
            .min_by_key(|&(_, key)| key)
            .map(|(peer_id, key)| (peer_id, key.0));

        if let Some((evicted, evicted_score)) = victim {
            let ok = self.machine.step_evict_unseeded_active_peer(evicted_score);
            debug_assert!(ok);
            self.local_score_q32 = self.local_score_q32.saturating_add(evicted_score);
            self.peers.remove(&evicted);
            self.local_work_out.remove(&evicted);
            for rec in self.peers.values_mut() {
                if let PeerTrustState::Active { work_out, .. } = &mut rec.state {
                    work_out.remove(&evicted);
                }
            }
            true
        } else {
            false
        }
    }
    /// Register a peer in the neighborhood or update its attestation status.
    ///
    /// At `MAX_NEIGHBORHOOD_PEERS` (`4,096`), automatically evicts the lowest-ranked unseeded
    /// non-slashed peer via [`Self::evict_lowest_unseeded_peer`], returning
    /// `Err(TrustError::NeighborhoodCapacityExceeded)` only when all `4,095` remote slots are
    /// seeded or slashed `is_bad`.
    pub fn upsert_peer(&mut self, peer: PeerId, is_attested: bool) -> Result<(), TrustError> {
        if peer == self.local_peer { return Ok(()); }
        if let Some(existing) = self.peers.get_mut(&peer) {
            let still_bad = self.machine.absorb_bad_tombstone_state(existing.is_bad(), false);
            debug_assert_eq!(still_bad, existing.is_bad());
            existing.is_attested = is_attested;
            return Ok(());
        }
        if self.node_count() >= MAX_NEIGHBORHOOD_PEERS && !self.evict_lowest_unseeded_peer() {
            return Err(TrustError::NeighborhoodCapacityExceeded { max: MAX_NEIGHBORHOOD_PEERS });
        }
        let admitted = self.machine.step_register_remote_peer();
        debug_assert!(admitted);
        let seq = self.next_insert_seq;
        self.next_insert_seq = self.next_insert_seq.saturating_add(1);
        self.peers.insert(peer, PeerRecord::new(is_attested, seq));
        Ok(())
    }
    /// Update the attestation status of an already-registered peer.
    pub fn set_attestation(&mut self, peer: &PeerId, is_attested: bool) -> Result<(), TrustError> {
        if *peer == self.local_peer { return Ok(()); }
        let rec = self.peers.get_mut(peer).ok_or(TrustError::UnknownPeer(*peer))?;
        rec.is_attested = is_attested;
        Ok(())
    }
    /// Configure the pre-trusted 1-hop seed vector `p` (`p[0] = 0`, `sum(p) == Q32_ONE`).
    pub fn set_pre_trusted_seeds(&mut self, seeds: &[(PeerId, u64)]) -> Result<(), TrustError> {
        if seeds.is_empty() {
            return Err(TrustError::InvalidSeedVector(
                "pre-trusted seed list must not be empty",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut total: u128 = 0;
        for &(peer, weight) in seeds {
            if peer == self.local_peer {
                return Err(TrustError::InvalidSeedVector(
                    "local node p[0] must remain 0",
                ));
            }
            if !seen.insert(peer) {
                return Err(TrustError::InvalidSeedVector(
                    "duplicate PeerId in pre-trusted seeds",
                ));
            }
            let rec = self.peers.get(&peer).ok_or(TrustError::UnknownPeer(peer))?;
            if rec.is_bad() {
                return Err(TrustError::InvalidSeedVector(
                    "cannot assign pre-trusted seed weight to a Standing::Bad peer",
                ));
            }
            total += weight as u128;
        }
        if total != Q32_ONE as u128 {
            return Err(TrustError::InvalidSeedVector(
                "pre-trusted seed weights must sum to Q32_ONE (2^32)",
            ));
        }
        for rec in self.peers.values_mut() {
            if let PeerTrustState::Active { seed_p_q32, .. } = &mut rec.state {
                *seed_p_q32 = 0;
            }
        }
        for &(peer, weight) in seeds {
            if let Some(rec) = self.peers.get_mut(&peer)
                && let PeerTrustState::Active { seed_p_q32, .. } = &mut rec.state
            {
                *seed_p_q32 = weight;
            }
        }
        let nonzero_seeds = self.count_nonzero_active_seeds();
        let ok = self.machine.step_set_pre_trusted_seeds(nonzero_seeds, Q32_ONE);
        debug_assert!(ok);
        Ok(())
    }
    /// Distribute `Q32_ONE` uniformly across `peers` in canonical `PeerId` order,
    pub fn set_uniform_pre_trusted(&mut self, peers: &[PeerId]) -> Result<(), TrustError> {
        if peers.is_empty() {
            return Err(TrustError::InvalidSeedVector(
                "pre-trusted seed list must not be empty",
            ));
        }
        let mut canonical = BTreeSet::new();
        for &peer in peers {
            if peer == self.local_peer {
                return Err(TrustError::InvalidSeedVector(
                    "local node p[0] must remain 0",
                ));
            }
            let rec = self.peers.get(&peer).ok_or(TrustError::UnknownPeer(peer))?;
            if rec.is_bad() {
                return Err(TrustError::InvalidSeedVector(
                    "cannot assign pre-trusted seed weight to a Standing::Bad peer",
                ));
            }
            if !canonical.insert(peer) {
                return Err(TrustError::InvalidSeedVector(
                    "duplicate PeerId in pre-trusted seeds",
                ));
            }
        }
        let count = canonical.len() as u64;
        let base = uniform_per_edge_trust_flux_q32(count);
        let rem = Q32_ONE - base * count;
        let seeds: Vec<(PeerId, u64)> = canonical .into_iter().enumerate().map(|(idx, peer)| {
                let extra = if (idx as u64) < rem { 1 } else { 0 };
                (peer, base + extra)
            }).collect();
        self.set_pre_trusted_seeds(&seeds)
    }
    /// Record verified metabolic work `W_{from, to}` in KiB-equivalents (`W_{ii} = 0`).
    pub fn record_work(&mut self, from: PeerId, to: PeerId, work_kib: u64) -> Result<(), TrustError> {
        if from == to { return Err(TrustError::SelfWorkNotAllowed(from)); }
        if work_kib == 0 { return Ok(()); }
        let from_is_bad = if from != self.local_peer {
            self.peers.get(&from).ok_or(TrustError::UnknownPeer(from))?.is_bad()
        } else {
            false
        };
        let to_is_bad = if to != self.local_peer {
            self.peers.get(&to).ok_or(TrustError::UnknownPeer(to))?.is_bad()
        } else {
            false
        };
        if !self.machine.can_admit_work_edge(from == to, from_is_bad, to_is_bad) {
            return Ok(());
        }
        let out_map = if from == self.local_peer {
            &mut self.local_work_out
        } else {
            let rec = self.peers.get_mut(&from).ok_or(TrustError::UnknownPeer(from))?;
            let PeerTrustState::Active { work_out, .. } = &mut rec.state else {
                return Ok(());
            };
            work_out
        };
        let entry = out_map.entry(to).or_insert(0);
        *entry = entry.saturating_add(work_kib);
        Ok(())
    }
    /// Return the current verified metabolic work `W_{from, to}` in KiB.
    #[must_use]
    pub fn work_kib(&self, from: &PeerId, to: &PeerId) -> u64 {
        if from == to { return 0; }
        if *from == self.local_peer {
            self.local_work_out.get(to).copied().unwrap_or(0)
        } else {
            self.peers
                .get(from)
                .and_then(|r| match &r.state {
                    PeerTrustState::Active { work_out, .. } => work_out.get(to).copied(),
                    PeerTrustState::BadTombstone => None,
                })
                .unwrap_or(0)
        }
    }
    /// Return the total outgoing metabolic work `sum_{k != from} W_{from, k}` in KiB.
    #[must_use]
    pub fn outgoing_work_sum_kib(&self, from: &PeerId) -> u64 {
        let out_map = if *from == self.local_peer {
            &self.local_work_out
        } else if let Some(r) = self.peers.get(from) {
            match &r.state {
                PeerTrustState::Active { work_out, .. } => work_out,
                PeerTrustState::BadTombstone => return 0,
            }
        } else {
            return 0;
        };
        out_map.values().fold(0u64, |acc, &v| acc.saturating_add(v))
    }
    /// Compute row-normalized metabolic trust `C_{from, to}` in `Q0.32` with the
    #[must_use]
    pub fn c_ij(&self, from: &PeerId, to: &PeerId) -> u32 {
        if from == to { return 0; }
        let w_ij = self.work_kib(from, to);
        if w_ij == 0 { return 0; }
        let sum_w = self.outgoing_work_sum_kib(from);
        compute_metabolic_c_ij(w_ij, sum_w)
    }
    /// Compute Gauss's Law conserved uniform per-edge outbound trust flux in `Q0.32`
    /// for `from` based on its non-zero outgoing work degree.
    #[must_use]
    pub fn uniform_outbound_flux_q32(&self, from: &PeerId) -> u64 {
        let out_map = if *from == self.local_peer {
            &self.local_work_out
        } else if let Some(r) = self.peers.get(from) {
            match &r.state {
                PeerTrustState::Active { work_out, .. } => work_out,
                PeerTrustState::BadTombstone => return 0,
            }
        } else {
            return 0;
        };
        let degree = out_map.values().filter(|&&w| w > 0).count() as u64;
        uniform_per_edge_trust_flux_q32(degree)
    }
    /// Compute hyphal reciprocal conductance in `Q0.16` between `local_peer` and `peer`
    /// using verified inbound vs outbound metabolic work (`f_in`, `f_out`).
    #[must_use]
    pub fn hyphal_reciprocity_conductance_q16(&self, peer: &PeerId) -> u64 {
        let f_in = self.work_kib(peer, &self.local_peer);
        let f_out = self.work_kib(&self.local_peer, peer);
        hyphal_conductance_q16(f_in, f_out)
    }
    /// Exponentially decay all recorded metabolic work across the neighborhood
    pub fn decay_all_work(&mut self, elapsed_secs: u64) {
        if elapsed_secs == 0 { return; }
        Self::decay_map(&mut self.local_work_out, elapsed_secs);
        for rec in self.peers.values_mut() {
            if let PeerTrustState::Active { work_out, .. } = &mut rec.state {
                Self::decay_map(work_out, elapsed_secs);
            }
        }
    }
    fn decay_map(map: &mut BTreeMap<PeerId, u64>, elapsed_secs: u64) {
        map.retain(|_, w| {
            *w = decay_work_30d_halflife(*w, elapsed_secs);
            *w > 0
        });
    }
    /// Execute `K = 32` power iterations of Personalized Metabolic-Reserve `Q0.32` EigenTrust
    pub fn recompute(&mut self) -> Result<(), TrustError> {
        let _ = self.recompute_internal(false)?;
        Ok(())
    }
    /// Execute `K = 32` power iterations and return the full `t^(k)` trace for each
    pub fn recompute_with_trace(&mut self) -> Result<Vec<Vec<u64>>, TrustError> {
        self.recompute_internal(true)
    }
    fn recompute_internal(&mut self, record_trace: bool) -> Result<Vec<Vec<u64>>, TrustError> {
        let n = self.node_count();
        if n == 1 || self.peers.values().all(PeerRecord::is_bad) {
            self.apply_sovereign_self_anchor();
            return Ok(Self::sovereign_self_anchor_trace(n, record_trace));
        }
        let mut idx_map: BTreeMap<PeerId, usize> = BTreeMap::new();
        idx_map.insert(self.local_peer, 0);
        for (i, peer_id) in self.peers.keys().enumerate() {
            idx_map.insert(*peer_id, i + 1);
        }
        let mut p_values = vec![0u64; n];
        let mut is_attested = vec![true; n];
        let mut is_bad = vec![false; n];
        let mut p_sum: u128 = 0;
        for (i, rec) in self.peers.values().enumerate() {
            let idx = i + 1;
            p_values[idx] = rec.seed_p_q32();
            p_sum += rec.seed_p_q32() as u128;
            is_attested[idx] = rec.is_attested;
            is_bad[idx] = rec.is_bad();
        }
        if p_sum == 0 {
            self.apply_sovereign_self_anchor();
            return Ok(Self::sovereign_self_anchor_trace(n, record_trace));
        }
        if p_sum != Q32_ONE as u128 {
            return Err(TrustError::InvalidSeedVector(
                "pre-trusted seed vector must sum to Q32_ONE before recompute",
            ));
        }
        let mut row_offsets = Vec::with_capacity(n + 1);
        let mut col_indices = Vec::new();
        let mut c_values = Vec::new();
        let mut r_values = Vec::with_capacity(n);
        row_offsets.push(0);
        Self::push_csr_row(0, &self.local_work_out, &idx_map, &mut row_offsets, &mut col_indices, &mut c_values,
            &mut r_values);
        let empty_work = BTreeMap::new();
        for (i, rec) in self.peers.values().enumerate() {
            let row_idx = i + 1;
            let work_out = match &rec.state {
                PeerTrustState::Active { work_out, .. } => work_out,
                PeerTrustState::BadTombstone => &empty_work,
            };
            Self::push_csr_row(row_idx, work_out, &idx_map, &mut row_offsets, &mut col_indices,
                &mut c_values, &mut r_values);
        }
        let mut t_curr = vec![0u64; n];
        let mut init_sum = 0u64;
        for j in 0..n {
            let cap_j = node_trust_cap(is_attested[j], is_bad[j]);
            let clamped = p_values[j].min(cap_j);
            t_curr[j] = clamped;
            init_sum += clamped;
        }
        if init_sum < Q32_ONE {
            let mut rem = Q32_ONE - init_sum;
            for j in 0..n {
                if rem == 0 { break; }
                let cap_j = node_trust_cap(is_attested[j], is_bad[j]);
                let add = cap_j.saturating_sub(t_curr[j]).min(rem);
                t_curr[j] += add;
                rem -= add;
            }
        }
        let mut t_next = vec![0u64; n];
        let mut scratch = vec![0u64; n];
        let mut trace = if record_trace { Vec::with_capacity(EIGENTRUST_ITERATIONS) } else { Vec::new() };
        for sum_slot in self.last_iteration_sums.iter_mut().take(EIGENTRUST_ITERATIONS) {
            eigentrust_step_csr(n, &row_offsets, &col_indices, &c_values, &r_values, &p_values, &is_attested,
                &is_bad, &t_curr, &mut t_next, &mut scratch);
            let step_sum: u64 = t_next.iter().sum();
            *sum_slot = step_sum;
            debug_assert_eq!(step_sum, Q32_ONE);
            if record_trace { trace.push(t_next.clone()); }
            core::mem::swap(&mut t_curr, &mut t_next);
        }
        self.local_score_q32 = t_curr[0];
        let mut remote_sum: u64 = 0;
        for (i, rec) in self.peers.values_mut().enumerate() {
            if let PeerTrustState::Active { score_q32, .. } = &mut rec.state {
                *score_q32 = t_curr[i + 1];
                remote_sum = remote_sum.saturating_add(t_curr[i + 1]);
            } else {
                debug_assert_eq!(t_curr[i + 1], 0);
            }
        }
        let mass_ok = self
            .machine
            .step_commit_recomputed_scores(self.local_score_q32, remote_sum);
        debug_assert!(mass_ok);
        Ok(trace)
    }
    fn push_csr_row(row_idx: usize, work_out: &BTreeMap<PeerId, u64>, idx_map: &BTreeMap<PeerId, usize>,
        row_offsets: &mut Vec<usize>, col_indices: &mut Vec<usize>, c_values: &mut Vec<u32>,
        r_values: &mut Vec<u64>) {
        let sum_w: u64 = work_out.values().fold(0u64, |acc, &v| acc.saturating_add(v));
        let mut row_c_sum: u64 = 0;
        for (target, &w_ij) in work_out {
            if w_ij == 0 { continue; }
            if let Some(&col_idx) = idx_map.get(target) {
                if col_idx == row_idx { continue; }
                let c_ij = compute_metabolic_c_ij(w_ij, sum_w);
                if c_ij > 0 {
                    col_indices.push(col_idx);
                    c_values.push(c_ij);
                    row_c_sum += c_ij as u64;
                }
            }
        }
        row_offsets.push(col_indices.len());
        r_values.push(Q32_ONE - row_c_sum);
    }
    /// Return the current `Q0.32` EigenTrust score for `peer` (`0` if unknown or `Bad`).
    #[must_use]
    pub fn score_q32(&self, peer: &PeerId) -> u64 {
        if *peer == self.local_peer {
            self.local_score_q32
        } else {
            self.peers.get(peer).map_or(0, PeerRecord::score_q32)
        }
    }
    /// Return the [`Standing`] of `peer`, or `None` if `peer` is not in the neighborhood.
    #[must_use]
    pub fn standing(&self, peer: &PeerId) -> Option<Standing> {
        if *peer == self.local_peer {
            Some(if self.local_score_q32 >= TAU_TRUSTED_Q32 as u64 {
                Standing::Good
            } else { Standing::Probationary }) } else { self.peers.get(peer).map(PeerRecord::standing) }
    }
    /// TrustGate oracle: returns `true` iff `t_peer >= TAU_TRUSTED_Q32` (`0.1500`)
    #[must_use]
    pub fn qualifies_for_trusted_relay(&self, peer: &PeerId) -> bool {
        let Some(standing) = self.standing(peer) else {
            return false;
        };
        if standing == Standing::Bad { return false; }
        self.score_q32(peer) >= TAU_TRUSTED_Q32 as u64
    }
    /// Return the effective transit selection weight in `Q0.32`, clamped by
    #[must_use]
    pub fn transit_selection_weight(&self, peer: &PeerId) -> u32 {
        let Some(standing) = self.standing(peer) else {
            return 0;
        };
        if standing == Standing::Bad { return 0; }
        let score = self.score_q32(peer);
        let raw_u32 = if score > (u32::MAX as u64) { u32::MAX } else { score as u32 };
        clamp_reverse_dominance(raw_u32)
    }
    /// Compute the Verus-verified dual-plane relay conductance in `Q0.16` (`0..=2 * Q16_ONE`)
    /// combining infrastructure capability, DAMP excision status, EigenTrust transit weight,
    /// and hyphal reciprocal conductance.
    #[must_use]
    pub fn dual_plane_conductance_q16(&self, peer: &PeerId, holds_infra_cap: bool, hyphal_q16: u64) -> u64 {
        dual_plane_relay_conductance_q16(
            holds_infra_cap,
            self.is_bad(peer),
            self.transit_selection_weight(peer),
            hyphal_q16,
        )
    }
    /// Return the sum of all `Q0.32` trust scores across the neighborhood.
    #[must_use]
    pub fn total_mass_q32(&self) -> u64 {
        self.local_score_q32
            + self
                .peers
                .values()
                .fold(0u64, |acc, r| acc.saturating_add(r.score_q32()))
    }
    /// Return the total `Q0.32` mass observed at each of the `32` power iterations
    #[must_use]
    pub const fn last_iteration_sums(&self) -> &[u64; EIGENTRUST_ITERATIONS] { &self.last_iteration_sums }

    pub(crate) fn step_unverified_anergy(&mut self) -> u8 {
        self.machine.step_unverified_accusation()
    }

    pub(crate) fn collect_metabolic_sponsors(&self, accused: PeerId) -> Vec<(PeerId, u32)> {
        let mut sponsors: Vec<(PeerId, u32)> = Vec::new();
        let local_c_uv = self.c_ij(&self.local_peer, &accused);
        if local_c_uv > 0 {
            sponsors.push((self.local_peer, local_c_uv));
        }
        for &peer_id in self.peers.keys() {
            if peer_id == accused {
                continue;
            }
            let c_uv = self.c_ij(&peer_id, &accused);
            if c_uv > 0 {
                sponsors.push((peer_id, c_uv));
            }
        }
        sponsors
    }

    pub(crate) fn apply_verified_damp_excision(
        &mut self,
        witness: VerifiedExcisionWitness,
        accused: PeerId,
    ) -> Result<Vec<(PeerId, u32)>, TrustError> {
        let sponsors = self.collect_metabolic_sponsors(accused);
        self.excise_peer_and_slash_targets(witness, accused, &sponsors, false)?;
        Ok(sponsors)
    }

    /// Apply a finalized Tier-3 tribunal indictment excision and DAMP voucher-chain slash.
    ///
    /// Marks `accused` as `Standing::Bad` (`is_bad = true`, unless `accused == self.local_peer`),
    /// zeroes all edges and seed weight on `accused`, slashes inbound metabolic work
    /// (`loyalty_slash_work`) to both metabolic sponsors (`c_ij(u, accused) > 0`) and explicit
    /// `voucher_chain` vouchers (attenuated across hops `0, 1, 2` via
    /// [`voucher_chain_slash_factor_q32`]: [`VOUCHER_SLASH_HOP0_Q32`], [`VOUCHER_SLASH_HOP1_Q32`],
    /// [`VOUCHER_SLASH_HOP2_Q32`]), renormalizes pre-trusted seeds, and recomputes EigenTrust.
    ///
    /// Returns the number of distinct sponsors/vouchers whose coupling qualified for slashing.
    pub fn apply_tier3_indictment_slash(
        &mut self,
        accused: PeerId,
        voucher_chain: &[PeerId],
    ) -> usize {
        const {
            assert!(VOUCHER_SLASH_HOP0_Q32 > VOUCHER_SLASH_HOP1_Q32);
            assert!(VOUCHER_SLASH_HOP1_Q32 > VOUCHER_SLASH_HOP2_Q32);
            assert!(VOUCHER_SLASH_HOP2_Q32 > 0);
        }
        let Some(witness) = VerifiedExcisionWitness::try_new(true, accused == self.local_peer)
        else {
            return 0;
        };
        let mut slash_targets: BTreeMap<PeerId, u32> =
            self.collect_metabolic_sponsors(accused).into_iter().collect();
        for (idx, &voucher) in voucher_chain.iter().enumerate() {
            if voucher == accused {
                continue;
            }
            let hop_depth = u8::try_from(idx).unwrap_or(u8::MAX);
            let hop_factor = voucher_chain_slash_factor_q32(hop_depth);
            if hop_factor > 0 && (voucher == self.local_peer || self.peers.contains_key(&voucher)) {
                let slot = slash_targets.entry(voucher).or_insert(0);
                if hop_factor > *slot {
                    *slot = hop_factor;
                }
            }
        }
        let targets_vec: Vec<(PeerId, u32)> = slash_targets.into_iter().collect();
        let _ = self.excise_peer_and_slash_targets(witness, accused, &targets_vec, true);
        targets_vec.len()
    }

    /// Shared excision + loyalty-slash state transition used by both Signal-2 [`DampCert`]
    /// excision and finalized Tier-3 tribunal indictment slashing.
    fn excise_peer_and_slash_targets(
        &mut self,
        witness: VerifiedExcisionWitness,
        accused: PeerId,
        slash_targets: &[(PeerId, u32)],
        preserve_min_unit_work: bool,
    ) -> Result<(), TrustError> {
        if !self.peers.contains_key(&accused) {
            self.upsert_peer(accused, false)?;
        }
        let was_already_bad = self.is_bad(&accused);
        let absorbed_bad = self.machine.absorb_bad_tombstone_state(was_already_bad, true);
        debug_assert!(absorbed_bad);
        self.local_work_out.remove(&accused);
        for (&peer_id, rec) in &mut self.peers {
            if peer_id == accused {
                rec.state = PeerTrustState::BadTombstone;
            } else if let PeerTrustState::Active { work_out, .. } = &mut rec.state {
                work_out.remove(&accused);
            }
        }
        for &(sponsor_u, c_eff) in slash_targets {
            if sponsor_u != self.local_peer
                && let Some(w) = self.local_work_out.get_mut(&sponsor_u)
            {
                let prev = *w;
                let slashed = loyalty_slash_work(prev, c_eff);
                *w = if preserve_min_unit_work && prev > 0 && c_eff < u32::MAX && slashed == 0 {
                    1
                } else {
                    slashed
                };
                if *w == 0 {
                    self.local_work_out.remove(&sponsor_u);
                }
            }
            for (&i_peer, rec) in &mut self.peers {
                if i_peer == accused || i_peer == sponsor_u {
                    continue;
                }
                if let PeerTrustState::Active { work_out, .. } = &mut rec.state
                    && let Some(w) = work_out.get_mut(&sponsor_u)
                {
                    let prev = *w;
                    let slashed = loyalty_slash_work(prev, c_eff);
                    *w = if preserve_min_unit_work && prev > 0 && c_eff < u32::MAX && slashed == 0 {
                        1
                    } else {
                        slashed
                    };
                    if *w == 0 {
                        work_out.remove(&sponsor_u);
                    }
                }
            }
        }
        self.renormalize_seeds_after_excision();
        let remaining_seeds = self.count_nonzero_active_seeds();
        let _ = self
            .machine
            .step_excise_remote_peer(witness, was_already_bad, remaining_seeds);
        self.recompute()?;
        debug_assert_eq!(self.score_q32(&accused), 0);
        Ok(())
    }

    fn renormalize_seeds_after_excision(&mut self) {
        let active_sum: u128 = self
            .peers
            .values()
            .map(|r| r.seed_p_q32() as u128)
            .sum();
        if active_sum == Q32_ONE as u128 { return; }
        if active_sum > 0 {
            let mut allocated: u64 = 0;
            let mut active_peers: Vec<PeerId> = Vec::new();
            for (&peer_id, rec) in &mut self.peers {
                if let PeerTrustState::Active { seed_p_q32, .. } = &mut rec.state
                    && *seed_p_q32 > 0
                {
                    let numer = (*seed_p_q32 as u128) * (Q32_ONE as u128);
                    let scaled = numer.checked_div(active_sum).unwrap_or(0) as u64;
                    *seed_p_q32 = scaled;
                    allocated += scaled;
                    active_peers.push(peer_id);
                }
            }
            let mut rem = Q32_ONE - allocated;
            for peer_id in active_peers {
                if rem == 0 { break; }
                if let Some(rec) = self.peers.get_mut(&peer_id)
                    && let PeerTrustState::Active { seed_p_q32, .. } = &mut rec.state
                {
                    *seed_p_q32 += 1;
                    rem -= 1;
                }
            }
        } else {
            self.apply_sovereign_self_anchor();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::damp::DampCert;
    use crate::scalar_core::{HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16, Q16_ONE, TAU_MISSING_SELF_Q32};
    use mycelium_crypto::{
        ChainAction, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId, substrate_for_suite,
    };

    fn make_equivocation_cert(seed: &[u8; 64]) -> (PeerId, DampCert) {
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk, sk) = sub.sig_keygen(seed).unwrap();
        let peer = PeerId::from_device_vk(&vk);
        let mut l1 = SigchainLink {
            seq: 1,
            prev_hash: [0x11; 32],
            timestamp: 1_760_000_000,
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            action: ChainAction::RejuvenateDevice { device_id: PeerId([9; 32]) },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        l1.root_sig = sub
            .sig_sign(&sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
            .unwrap();
        let mut l2 = SigchainLink {
            seq: 1,
            prev_hash: [0x11; 32],
            timestamp: 1_760_000_001,
            suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            action: ChainAction::RevokeDevice {
                device_id: PeerId([9; 32]),
                reason: "equivocation".into(),
            },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        l2.root_sig = sub
            .sig_sign(&sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
            .unwrap();
        let cert = DampCert::SigchainEquivocation {
            accused_peer_id: peer,
            signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            signer_vk: vk,
            link_a: l1,
            link_b: l2,
        };
        (peer, cert)
    }

    #[test]
    fn snapshot_cbor_roundtrip_preserves_bad_excisions_attestation_clamps_scores_and_edges() {
        let local = PeerId([0x80; 32]);
        let anchor = PeerId([0x10; 32]);
        let attested_friend = PeerId([0x20; 32]);
        let unattested_peer = PeerId([0x30; 32]);
        let (bad_peer, damp_cert) = make_equivocation_cert(&[0x44; 64]);

        let mut engine = EigenTrustEngine::new(local);
        engine.upsert_peer(anchor, true).unwrap();
        engine.upsert_peer(attested_friend, true).unwrap();
        engine.upsert_peer(unattested_peer, false).unwrap();
        engine.upsert_peer(bad_peer, true).unwrap();

        engine.set_uniform_pre_trusted(&[anchor, attested_friend]).unwrap();
        engine.record_work(local, anchor, 128_000).unwrap();
        engine.record_work(anchor, attested_friend, 256_000).unwrap();
        engine.record_work(anchor, unattested_peer, 10_000_000).unwrap();
        engine.record_work(attested_friend, bad_peer, 65_536).unwrap();
        engine.recompute().unwrap();

        engine.apply_verified_damp_cert(&damp_cert).unwrap();
        assert!(engine.is_bad(&bad_peer));
        assert!(!engine.is_bad(&local));
        assert!(!engine.is_bad(&anchor));
        assert_eq!(engine.is_attested(&local), Some(true));
        assert_eq!(engine.is_attested(&unattested_peer), Some(false));
        assert_eq!(engine.is_attested(&PeerId([0xFF; 32])), None);
        assert!(engine.score_q32(&unattested_peer) <= TAU_MISSING_SELF_Q32 as u64);

        let snap = engine.export_snapshot();
        let mut cbor_bytes = Vec::new();
        ciborium::ser::into_writer(&snap, &mut cbor_bytes).unwrap();
        let decoded: EigenTrustSnapshot =
            ciborium::de::from_reader(cbor_bytes.as_slice()).unwrap();
        assert_eq!(decoded, snap);

        let restored = EigenTrustEngine::from_snapshot(decoded).unwrap();
        assert_eq!(restored.local_peer(), engine.local_peer());
        assert_eq!(restored.peer_ids(), engine.peer_ids());
        assert!(!restored.peer_ids().contains(&local));
        assert_eq!(restored.standing(&bad_peer), Some(Standing::Bad));
        assert!(restored.is_bad(&bad_peer));
        assert_eq!(restored.score_q32(&bad_peer), 0);
        assert_eq!(restored.standing(&unattested_peer), Some(Standing::MissingSelf));
        assert!(restored.score_q32(&unattested_peer) <= TAU_MISSING_SELF_Q32 as u64);
        assert_eq!(restored.score_q32(&local), engine.score_q32(&local));
        for peer in [anchor, attested_friend, unattested_peer, bad_peer] {
            assert_eq!(restored.score_q32(&peer), engine.score_q32(&peer));
            assert_eq!(restored.standing(&peer), engine.standing(&peer));
            assert_eq!(restored.is_attested(&peer), engine.is_attested(&peer));
            assert_eq!(restored.is_bad(&peer), engine.is_bad(&peer));
        }
        assert_eq!(restored.work_kib(&local, &anchor), engine.work_kib(&local, &anchor));
        assert_eq!(
            restored.work_kib(&anchor, &attested_friend),
            engine.work_kib(&anchor, &attested_friend)
        );
        assert_eq!(
            restored.work_kib(&anchor, &unattested_peer),
            engine.work_kib(&anchor, &unattested_peer)
        );
        assert_eq!(restored.work_kib(&attested_friend, &bad_peer), 0);

        let reexported = restored.export_snapshot();
        let mut cbor_bytes_after = Vec::new();
        ciborium::ser::into_writer(&reexported, &mut cbor_bytes_after).unwrap();
        assert_eq!(reexported, snap);
        assert_eq!(cbor_bytes_after, cbor_bytes);
    }

    #[test]
    fn dual_plane_conductance_gates_bad_and_unprivileged_and_orders_attested_above_unattested() {
        let local = PeerId([0x01; 32]);
        let vouched_attested = PeerId([0x02; 32]);
        let unattested_sw = PeerId([0x03; 32]);
        let (bad_peer, damp_cert) = make_equivocation_cert(&[0x55; 64]);

        let mut engine = EigenTrustEngine::new(local);
        engine.upsert_peer(vouched_attested, true).unwrap();
        engine.upsert_peer(unattested_sw, false).unwrap();
        engine.upsert_peer(bad_peer, true).unwrap();
        engine.set_uniform_pre_trusted(&[vouched_attested]).unwrap();
        engine.record_work(vouched_attested, unattested_sw, 50_000_000).unwrap();
        engine.recompute().unwrap();
        engine.apply_verified_damp_cert(&damp_cert).unwrap();

        let hyphal = HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16;

        // Standing::Bad must always yield 0 even with holds_infra_cap == true and max hyphal.
        assert_eq!(engine.dual_plane_conductance_q16(&bad_peer, true, Q16_ONE), 0);
        assert_eq!(engine.dual_plane_conductance_q16(&bad_peer, false, Q16_ONE), 0);

        // holds_infra_cap == false must always yield 0 even for a Good hardware-attested peer.
        assert_eq!(engine.dual_plane_conductance_q16(&vouched_attested, false, hyphal), 0);
        assert_eq!(engine.dual_plane_conductance_q16(&unattested_sw, false, hyphal), 0);

        // Hardware-attested vouched peer must strictly outrank unattested software peer at equal hyphal.
        let g_attested = engine.dual_plane_conductance_q16(&vouched_attested, true, hyphal);
        let g_unattested = engine.dual_plane_conductance_q16(&unattested_sw, true, hyphal);
        assert!(g_attested > g_unattested);
        assert!(g_attested <= 2 * Q16_ONE);
        assert!(g_unattested <= 2 * Q16_ONE);

        // Clamping hyphal_q16 above Q16_ONE never overflows or exceeds 2 * Q16_ONE.
        assert_eq!(
            engine.dual_plane_conductance_q16(&vouched_attested, true, u64::MAX),
            engine.dual_plane_conductance_q16(&vouched_attested, true, Q16_ONE)
        );
    }

    #[test]
    fn clear_seeds_and_unnormalized_snapshot_restore() {
        let local = PeerId([0x01; 32]);
        let p1 = PeerId([0x02; 32]);
        let p2 = PeerId([0x03; 32]);

        let mut engine = EigenTrustEngine::new(local);
        engine.upsert_peer(p1, true).unwrap();
        engine.upsert_peer(p2, true).unwrap();
        engine.set_uniform_pre_trusted(&[p1, p2]).unwrap();
        engine.clear_seeds();

        let empty_seed_snap = engine.export_snapshot();
        assert!(empty_seed_snap.peers.iter().all(|p| p.seed_p_q32 == 0));
        let restored_empty = EigenTrustEngine::from_snapshot(empty_seed_snap.clone()).unwrap();
        assert_eq!(restored_empty.export_snapshot(), empty_seed_snap);
        assert_eq!(restored_empty.score_q32(&local), Q32_ONE);
        assert_eq!(restored_empty.score_q32(&p1), 0);

        // Non-normalized seeds over non-bad peers renormalize to Q32_ONE and recompute.
        let mut unnormalized = empty_seed_snap;
        unnormalized.peers[0].seed_p_q32 = 100;
        unnormalized.peers[1].seed_p_q32 = 300;
        let restored_norm = EigenTrustEngine::from_snapshot(unnormalized).unwrap();
        assert_eq!(restored_norm.total_mass_q32(), Q32_ONE);
        assert!(restored_norm.score_q32(&p2) > restored_norm.score_q32(&p1));

        // Partial non-zero seed sums (0 < p_sum != Q32_ONE) must still be rejected by recompute().
        engine.recompute().unwrap();
        assert_eq!(engine.score_q32(&local), Q32_ONE);
        assert_eq!(engine.score_q32(&p1), 0);
        assert_eq!(engine.score_q32(&p2), 0);
        if let PeerTrustState::Active { seed_p_q32, .. } =
            &mut engine.peers.get_mut(&p1).unwrap().state
        {
            *seed_p_q32 = 123;
        }
        assert!(matches!(
            engine.recompute(),
            Err(TrustError::InvalidSeedVector(_))
        ));
    }
}
