// SPDX-License-Identifier: AGPL-3.0-or-later
//! 5G Modem-RRC energy-crossover planner, per-network adaptive NAT binding horizon,
//! baseband lease coalescer, and emergent sovereign peer witness election.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::verified_nat;

/// Payload threshold (4 KiB) below which a 6-packet DCUtR hole punch consumes more
/// 5G RRC tail energy than forwarding a single 0.5-RTT datagram via a blind witness.
pub const DIRECT_UPGRADE_CROSSOVER_BYTES: usize = verified_nat::DIRECT_UPGRADE_CROSSOVER_BYTES as usize;

/// Idle duration (seconds) with zero active ARQ transfers after which a direct UDP
/// session parks to cold, eliminating warm peer keepalives at rest.
pub const DIRECT_SESSION_IDLE_PARK_SECS: u64 = verified_nat::DIRECT_SESSION_IDLE_PARK_SECS;

/// Minimum learned NAT UDP binding horizon (seconds).
pub const NAT_HORIZON_MIN_SECS: u64 = verified_nat::NAT_HORIZON_MIN_SECS;

/// Initial learned NAT UDP binding horizon (seconds) for an unseen network fingerprint.
pub const NAT_HORIZON_INITIAL_SECS: u64 = verified_nat::NAT_HORIZON_INITIAL_SECS;

/// Maximum learned NAT UDP binding horizon (seconds).
pub const NAT_HORIZON_MAX_SECS: u64 = verified_nat::NAT_HORIZON_MAX_SECS;

/// Hard capacity bound on tracked network fingerprints in [`AdaptiveNatHorizonTable`] (`64`).
pub const MAX_TRACKED_NETWORK_HORIZONS: usize = verified_nat::MAX_TRACKED_NETWORK_HORIZONS;

/// Cooldown (seconds, 15 minutes) after an RTT-synchronized DCUtR attempt fails against
/// a symmetric CGNAT pair on the current network fingerprint.
pub const DCUTR_SYMMETRIC_COOLDOWN_SECS: u64 = 900;

/// Maximum one-way DCUtR synchronization lead delay (milliseconds).
const DCUTR_MAX_SYNC_LEAD_DELAY_MS: u64 = 2_500;

/// Routing decision produced by the 5G modem-RRC energy-crossover planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportRouteDecision {
    /// An already-warm direct UDP session exists; transmit directly.
    UseWarmDirect,
    /// Forward a single 0.5-RTT simplex datagram via a blind witness with zero hole-punch packets.
    WitnessSimplex05Rtt,
    /// Forward via blind witness and simultaneously trigger RTT-synchronized DCUtR hole-punch upgrade.
    WitnessPlusDcutrUpgrade,
    /// No warm direct session and no blind witness route available; dial cold direct.
    ColdDirectDial,
}

/// Decide the optimal transport route balancing 5G RRC tail energy against direct-path upgrade payoff.
#[must_use]
pub fn decide_rrc_crossover_route(
    queued_bytes: usize,
    has_warm_direct: bool,
    has_witness_route: bool,
    dcutr_cooldown_active: bool,
) -> TransportRouteDecision {
    match verified_nat::decide_rrc_crossover_route(
        queued_bytes as u64,
        has_warm_direct,
        has_witness_route,
        dcutr_cooldown_active,
    ) {
        verified_nat::ROUTE_USE_WARM_DIRECT => TransportRouteDecision::UseWarmDirect,
        verified_nat::ROUTE_WITNESS_SIMPLEX_05RTT => TransportRouteDecision::WitnessSimplex05Rtt,
        verified_nat::ROUTE_WITNESS_PLUS_DCUTR_UPGRADE => TransportRouteDecision::WitnessPlusDcutrUpgrade,
        verified_nat::ROUTE_COLD_DIRECT_DIAL => TransportRouteDecision::ColdDirectDial,
        _ => TransportRouteDecision::ColdDirectDial,
    }
}

/// Returns `true` when an idle direct UDP session with zero active ARQ transfers should
/// be parked to cold so zero warm keepalives are emitted at rest.
#[must_use]
pub fn should_park_idle_direct_session(
    idle_secs: u64,
    active_inflight_transfers: usize,
) -> bool {
    verified_nat::should_park_idle_direct_session(idle_secs, active_inflight_transfers as u64)
}

/// Compute the one-way lead delay `(witness_initiator_rtt_ms / 2).min(2_500)` so initiator
/// and responder UDP hole-punch packets cross their respective NATs simultaneously.
#[must_use]
pub const fn compute_dcutr_synchronized_delay_ms(witness_initiator_rtt_ms: u64) -> u64 {
    let half = witness_initiator_rtt_ms / 2;
    if half > DCUTR_MAX_SYNC_LEAD_DELAY_MS {
        DCUTR_MAX_SYNC_LEAD_DELAY_MS
    } else {
        half
    }
}

/// Closed learning phase of a [`NetworkHorizonRecord`].
#[derive(Serialize, Deserialize, Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum HorizonState {
    #[default]
    Exploring,
    Locked,
}

impl HorizonState {
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked)
    }

    #[inline]
    const fn to_verified_code(self) -> u8 {
        match self {
            Self::Exploring => verified_nat::HORIZON_STATE_EXPLORING,
            Self::Locked => verified_nat::HORIZON_STATE_LOCKED,
        }
    }

    #[inline]
    const fn from_verified_code(code: u8) -> Self {
        match code {
            verified_nat::HORIZON_STATE_LOCKED => Self::Locked,
            _ => Self::Exploring,
        }
    }
}

#[derive(Deserialize)]
struct NetworkHorizonRecordDe {
    network_fingerprint: u64,
    learned_horizon_secs: u64,
    consecutive_clean_renewals: u32,
    #[serde(default)]
    state: Option<HorizonState>,
    #[serde(default)]
    ceiling_locked: bool,
}

/// Learned UDP NAT binding horizon state for a single network fingerprint.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct NetworkHorizonRecord {
    pub network_fingerprint: u64,
    pub learned_horizon_secs: u64,
    pub consecutive_clean_renewals: u32,
    pub state: HorizonState,
}

impl<'de> Deserialize<'de> for NetworkHorizonRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = NetworkHorizonRecordDe::deserialize(deserializer)?;
        let state = raw.state.unwrap_or(if raw.ceiling_locked {
            HorizonState::Locked
        } else {
            HorizonState::Exploring
        });
        Ok(Self {
            network_fingerprint: raw.network_fingerprint,
            learned_horizon_secs: raw.learned_horizon_secs,
            consecutive_clean_renewals: raw.consecutive_clean_renewals,
            state,
        })
    }
}

impl NetworkHorizonRecord {
    /// Construct a fresh record at [`NAT_HORIZON_INITIAL_SECS`] in [`HorizonState::Exploring`].
    #[must_use]
    pub const fn new(network_fingerprint: u64) -> Self {
        Self {
            network_fingerprint,
            learned_horizon_secs: NAT_HORIZON_INITIAL_SECS,
            consecutive_clean_renewals: 0,
            state: HorizonState::Exploring,
        }
    }

    /// Returns `true` once a NAT binding drop has locked the learned horizon ceiling.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.state.is_locked()
    }
}

#[derive(Deserialize)]
struct AdaptiveNatHorizonTableDe {
    #[serde(default)]
    records: BTreeMap<u64, NetworkHorizonRecord>,
    #[serde(default)]
    lru_order: Vec<u64>,
}

/// Per-network adaptive NAT binding horizon table persisted across network transitions,
/// bounded to [`MAX_TRACKED_NETWORK_HORIZONS`] (`64`) via least-recently-updated eviction
/// and driven by [`verified_nat::VerifiedNatHorizonMachine`].
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveNatHorizonTable {
    #[serde(skip)]
    machine: verified_nat::VerifiedNatHorizonMachine,
    records: BTreeMap<u64, NetworkHorizonRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lru_order: Vec<u64>,
}

impl Default for AdaptiveNatHorizonTable {
    fn default() -> Self {
        Self::new()
    }
}

impl<'de> Deserialize<'de> for AdaptiveNatHorizonTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut raw = AdaptiveNatHorizonTableDe::deserialize(deserializer)?;
        for rec in raw.records.values_mut() {
            rec.learned_horizon_secs = verified_nat::clamp_nat_horizon(rec.learned_horizon_secs);
        }
        let mut lru_order = Vec::with_capacity(raw.records.len());
        for fp in raw.lru_order {
            if raw.records.contains_key(&fp) && !lru_order.contains(&fp) {
                lru_order.push(fp);
            }
        }
        for &fp in raw.records.keys() {
            if !lru_order.contains(&fp) {
                lru_order.push(fp);
            }
        }
        let (machine, excess) =
            verified_nat::VerifiedNatHorizonMachine::from_clamped_len(raw.records.len());
        for evicted_fp in lru_order.drain(..excess) {
            raw.records.remove(&evicted_fp);
        }
        debug_assert_eq!(raw.records.len(), machine.tracked_len());
        debug_assert_eq!(lru_order.len(), raw.records.len());
        Ok(Self {
            machine,
            records: raw.records,
            lru_order,
        })
    }
}

impl AdaptiveNatHorizonTable {
    /// Create an empty adaptive NAT horizon table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            machine: verified_nat::VerifiedNatHorizonMachine::new(),
            records: BTreeMap::new(),
            lru_order: Vec::new(),
        }
    }

    /// Number of tracked network fingerprints (`<= MAX_TRACKED_NETWORK_HORIZONS`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.machine.tracked_len()
    }

    /// Whether the horizon table currently tracks zero fingerprints.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.machine.tracked_len() == 0
    }

    /// Return the read-only record for `network_fingerprint`, if learned.
    #[must_use]
    pub fn record_for(&self, network_fingerprint: u64) -> Option<&NetworkHorizonRecord> {
        self.records.get(&network_fingerprint)
    }

    /// Return the current learned NAT binding horizon (in seconds) for `network_fingerprint`,
    /// defaulting to [`NAT_HORIZON_INITIAL_SECS`] and always clamped to `[45, 600]`.
    #[must_use]
    pub fn horizon_for(&self, network_fingerprint: u64) -> u64 {
        let raw = self
            .records
            .get(&network_fingerprint)
            .map(|r| r.learned_horizon_secs)
            .unwrap_or(NAT_HORIZON_INITIAL_SECS);
        verified_nat::clamp_nat_horizon(raw)
    }

    /// Return the recommended idle rendezvous/NAT keepalive interval (in seconds) for
    /// `network_fingerprint`, stretching smoothly from [`NAT_HORIZON_INITIAL_SECS`] up to
    /// [`NAT_HORIZON_MAX_SECS`] across verified renewals.
    #[inline]
    #[must_use]
    pub fn recommended_keepalive_secs(&self, network_fingerprint: u64) -> u64 {
        self.horizon_for(network_fingerprint)
    }

    fn evict_and_touch_lru(&mut self, network_fingerprint: u64) {
        let already_present = self.records.contains_key(&network_fingerprint);
        let evict_lru = self.machine.prepare_touch_or_insert(already_present);
        if evict_lru && !self.lru_order.is_empty() {
            let oldest_fp = self.lru_order.remove(0);
            self.records.remove(&oldest_fp);
        }
        self.lru_order.retain(|&fp| fp != network_fingerprint);
        self.lru_order.push(network_fingerprint);
    }

    /// Record a clean lease renewal at the current horizon, driving `Exploring` steps (`3/2` up
    /// to [`NAT_HORIZON_MAX_SECS`]) through [`verified_nat::VerifiedNatHorizonMachine::step_clean_renewal`].
    pub fn observe_clean_renewal(&mut self, network_fingerprint: u64) -> u64 {
        self.evict_and_touch_lru(network_fingerprint);
        let cur_rec = self
            .records
            .entry(network_fingerprint)
            .or_insert_with(|| NetworkHorizonRecord::new(network_fingerprint));
        let (next_h, next_clean, next_state) = self.machine.step_clean_renewal(
            cur_rec.learned_horizon_secs,
            cur_rec.consecutive_clean_renewals,
            cur_rec.state.to_verified_code(),
        );
        cur_rec.learned_horizon_secs = next_h;
        cur_rec.consecutive_clean_renewals = next_clean;
        cur_rec.state = HorizonState::from_verified_code(next_state);
        debug_assert_eq!(self.records.len(), self.machine.tracked_len());
        next_h
    }

    /// Record an observed NAT binding drop. Clamps the horizon down to `(cur * 3 / 4).max(45)`
    /// and transitions to [`HorizonState::Locked`] via [`verified_nat::VerifiedNatHorizonMachine::step_binding_drop`].
    pub fn observe_binding_drop(&mut self, network_fingerprint: u64) -> u64 {
        self.evict_and_touch_lru(network_fingerprint);
        let cur_rec = self
            .records
            .entry(network_fingerprint)
            .or_insert_with(|| NetworkHorizonRecord::new(network_fingerprint));
        let (next_h, next_clean, next_state) =
            self.machine.step_binding_drop(cur_rec.learned_horizon_secs);
        cur_rec.learned_horizon_secs = next_h;
        cur_rec.consecutive_clean_renewals = next_clean;
        cur_rec.state = HorizonState::from_verified_code(next_state);
        debug_assert_eq!(self.records.len(), self.machine.tracked_len());
        next_h
    }

    /// Explicitly reset `network_fingerprint` from [`HorizonState::Locked`] back to
    /// [`HorizonState::Exploring`] at [`NAT_HORIZON_INITIAL_SECS`] (`60` s).
    pub fn reset_horizon_to_exploring(&mut self, network_fingerprint: u64) -> u64 {
        self.evict_and_touch_lru(network_fingerprint);
        let cur_rec = self
            .records
            .entry(network_fingerprint)
            .or_insert_with(|| NetworkHorizonRecord::new(network_fingerprint));
        let (next_h, next_clean, next_state) = self.machine.step_reset_to_exploring();
        cur_rec.learned_horizon_secs = next_h;
        cur_rec.consecutive_clean_renewals = next_clean;
        cur_rec.state = HorizonState::from_verified_code(next_state);
        debug_assert_eq!(self.records.len(), self.machine.tracked_len());
        next_h
    }
}

/// Coalesce due witness lease renewals so the modem stays in `RRC_IDLE` until at least
/// one lease reaches `horizon_secs`, then batches all leases at or above the 70% slack
/// threshold into a single micro-burst.
#[must_use]
pub fn coalesce_due_witness_leases(
    now_unix_s: u64,
    horizon_secs: u64,
    leases: &[([u8; 32], u64)],
) -> Vec<[u8; 32]> {
    let any_due = leases
        .iter()
        .any(|&(_, last_renewed)| now_unix_s.saturating_sub(last_renewed) >= horizon_secs);
    if !any_due {
        return Vec::new();
    }
    coalesce_opportunistic_on_radio_wake(now_unix_s, horizon_secs, leases)
}

/// Opportunistically batch all witness leases within the 70% slack threshold
/// (`elapsed >= (horizon_secs * 7) / 10`) while the baseband radio is already awake.
#[must_use]
pub fn coalesce_opportunistic_on_radio_wake(
    now_unix_s: u64,
    horizon_secs: u64,
    leases: &[([u8; 32], u64)],
) -> Vec<[u8; 32]> {
    let slack_threshold = ((u128::from(horizon_secs) * 7) / 10) as u64;
    leases
        .iter()
        .filter_map(|&(witness_id, last_renewed)| {
            if now_unix_s.saturating_sub(last_renewed) >= slack_threshold {
                Some(witness_id)
            } else {
                None
            }
        })
        .collect()
}

/// Candidate relay/witness node evaluated for blind-witness election.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCandidate {
    pub peer_id: [u8; 32],
    pub addr: SocketAddr,
    pub unsolicited_inbound_verified: bool,
    pub is_bootstrap_fallback: bool,
    pub conductance_q16: u32,
    pub rtt_ms: u32,
}

#[inline]
fn ipv4_is_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

#[inline]
fn ipv4_is_non_public(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || ipv4_is_cgnat(v4)
}

#[inline]
fn ipv6_is_non_public(v6: Ipv6Addr) -> bool {
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
}

/// Compute a subnet-diversity bucket identifier: `/24` prefix for public IPv4, `/48` prefix
/// for public IPv6, with all loopback/private/link-local/unspecified addresses collapsed into `0`.
#[must_use]
pub fn subnet_diversity_bucket(addr: &SocketAddr) -> u64 {
    match addr.ip() {
        IpAddr::V4(v4) => bucket_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return bucket_v4(v4);
            }
            if ipv6_is_non_public(v6) {
                return 0;
            }
            let o = v6.octets();
            (2u64 << 56)
                | (u64::from(o[0]) << 40)
                | (u64::from(o[1]) << 32)
                | (u64::from(o[2]) << 24)
                | (u64::from(o[3]) << 16)
                | (u64::from(o[4]) << 8)
                | u64::from(o[5])
        }
    }
}

#[inline]
fn bucket_v4(v4: Ipv4Addr) -> u64 {
    if ipv4_is_non_public(v4) {
        return 0;
    }
    let o = v4.octets();
    (1u64 << 56) | (u64::from(o[0]) << 16) | (u64::from(o[1]) << 8) | u64::from(o[2])
}

fn compare_witness_rank(a: &WitnessCandidate, b: &WitnessCandidate) -> core::cmp::Ordering {
    b.conductance_q16
        .cmp(&a.conductance_q16)
        .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
        .then_with(|| a.peer_id.cmp(&b.peer_id))
}

fn select_diverse_then_fill(
    sorted_pool: &[&WitnessCandidate],
    target_k: usize,
    elected: &mut Vec<WitnessCandidate>,
    seen_peers: &mut BTreeSet<[u8; 32]>,
    used_buckets: &mut BTreeSet<u64>,
) {
    // Pass 1: prefer distinct subnet diversity buckets.
    for &cand in sorted_pool {
        if elected.len() >= target_k {
            return;
        }
        if seen_peers.contains(&cand.peer_id) {
            continue;
        }
        let bucket = subnet_diversity_bucket(&cand.addr);
        if used_buckets.insert(bucket) {
            seen_peers.insert(cand.peer_id);
            elected.push(cand.clone());
        }
    }
    // Pass 2: fill any remaining slots regardless of subnet bucket.
    for &cand in sorted_pool {
        if elected.len() >= target_k {
            return;
        }
        if seen_peers.insert(cand.peer_id) {
            elected.push(cand.clone());
        }
    }
}

/// Elect up to `target_k` blind witnesses, strongly preferring sovereign verified peer
/// witnesses across distinct `/24` or `/48` subnets and only falling back to hosted
/// bootstrap relays for any remaining shortfall.
#[must_use]
pub fn elect_sovereign_blind_witnesses(
    candidates: &[WitnessCandidate],
    target_k: usize,
) -> Vec<WitnessCandidate> {
    if target_k == 0 || candidates.is_empty() {
        return Vec::new();
    }

    let mut sovereign: Vec<&WitnessCandidate> = candidates
        .iter()
        .filter(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified)
        .collect();
    sovereign.sort_by(|a, b| compare_witness_rank(a, b));

    let mut bootstrap: Vec<&WitnessCandidate> = candidates
        .iter()
        .filter(|c| c.is_bootstrap_fallback)
        .collect();

    let (sov_budget, boot_budget) = verified_nat::allocate_witness_slots(
        sovereign.len() as u64,
        bootstrap.len() as u64,
        target_k as u64,
    );

    let mut elected = Vec::with_capacity(target_k.min(candidates.len()));
    let mut seen_peers = BTreeSet::new();
    let mut used_buckets = BTreeSet::new();

    select_diverse_then_fill(
        &sovereign,
        sov_budget as usize,
        &mut elected,
        &mut seen_peers,
        &mut used_buckets,
    );

    if boot_budget > 0 && elected.len() < target_k {
        bootstrap.sort_by(|a, b| compare_witness_rank(a, b));
        select_diverse_then_fill(
            &bootstrap,
            (elected.len() + boot_budget as usize).min(target_k),
            &mut elected,
            &mut seen_peers,
            &mut used_buckets,
        );
    }

    elected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddrV4, SocketAddrV6};

    #[test]
    fn energy_crossover_and_idle_parking_and_dcutr_delay() {
        // 180B text DM without warm direct -> 0.5-RTT witness simplex (0 hole-punch packets)
        assert_eq!(
            decide_rrc_crossover_route(180, false, true, false),
            TransportRouteDecision::WitnessSimplex05Rtt
        );
        // 120 KiB photo without warm direct and no cooldown -> witness + DCUtR upgrade
        assert_eq!(
            decide_rrc_crossover_route(120 * 1024, false, true, false),
            TransportRouteDecision::WitnessPlusDcutrUpgrade
        );
        // Exact crossover boundary (4096 bytes) upgrades unless cooldown is active
        assert_eq!(
            decide_rrc_crossover_route(DIRECT_UPGRADE_CROSSOVER_BYTES, false, true, false),
            TransportRouteDecision::WitnessPlusDcutrUpgrade
        );
        // Symmetric CGNAT cooldown keeps large transfer on witness simplex with 0 retry storms
        assert_eq!(
            decide_rrc_crossover_route(120 * 1024, false, true, true),
            TransportRouteDecision::WitnessSimplex05Rtt
        );
        // Warm direct wins regardless of size or cooldown
        assert_eq!(
            decide_rrc_crossover_route(180, true, true, true),
            TransportRouteDecision::UseWarmDirect
        );
        // No warm direct and no witness -> cold direct dial
        assert_eq!(
            decide_rrc_crossover_route(180, false, false, false),
            TransportRouteDecision::ColdDirectDial
        );

        // Idle parking rules
        assert!(!should_park_idle_direct_session(19, 0));
        assert!(should_park_idle_direct_session(20, 0));
        assert!(!should_park_idle_direct_session(60, 1));

        // DCUtR lead delay synchronization
        assert_eq!(compute_dcutr_synchronized_delay_ms(80), 40);
        assert_eq!(compute_dcutr_synchronized_delay_ms(8_000), 2_500);
    }

    #[test]
    fn adaptive_nat_horizon_progression_drop_lock_and_coalescing() {
        let mut table = AdaptiveNatHorizonTable::new();
        let fp = 0xCAFE_BABE_1234_5678u64;
        assert_eq!(table.horizon_for(fp), 60);

        // Expected step-up progression: 60 -> 90 -> 135 -> 202 -> 303 -> 454 -> 600
        let expected_steps = [90u64, 135, 202, 303, 454, 600];
        let mut prev = 60u64;
        for &next in &expected_steps {
            assert_eq!(table.observe_clean_renewal(fp), prev);
            assert_eq!(table.observe_clean_renewal(fp), next);
            prev = next;
        }
        // Further clean renewals stay capped at 600
        assert_eq!(table.observe_clean_renewal(fp), 600);
        assert_eq!(table.observe_clean_renewal(fp), 600);

        // Second network climbs to 303 then experiences a binding drop -> 227 locked
        let fp2 = 0xDEAD_BEEF_0000_0002u64;
        for _ in 0..8 {
            table.observe_clean_renewal(fp2);
        }
        assert_eq!(table.horizon_for(fp2), 303);
        assert_eq!(table.observe_binding_drop(fp2), 227);
        assert_eq!(table.record_for(fp2).unwrap().state, HorizonState::Locked);
        assert!(table.record_for(fp2).unwrap().is_locked());
        // Locked ceiling prevents subsequent clean renewals from stepping back up
        for _ in 0..6 {
            assert_eq!(table.observe_clean_renewal(fp2), 227);
        }
        // Minimum clamp at 45s
        let fp3 = 0x0000_0000_0000_0003u64;
        assert_eq!(table.observe_binding_drop(fp3), 45);
        assert_eq!(table.observe_binding_drop(fp3), 45);

        // Baseband coalescing: horizon = 100s -> 70% slack threshold = 70s
        let w1 = [0x11; 32];
        let w2 = [0x22; 32];
        let w3 = [0x33; 32];
        let leases = [(w1, 1_000), (w2, 1_030), (w3, 1_050)];
        // At t = 1_099: max elapsed is 99 < 100 -> radio stays RRC_IDLE (empty)
        assert!(coalesce_due_witness_leases(1_099, 100, &leases).is_empty());
        // Opportunistic wake at t = 1_080 (radio already awake) renews w1 (80s) only
        assert_eq!(
            coalesce_opportunistic_on_radio_wake(1_080, 100, &leases),
            vec![w1]
        );
        // At t = 1_100: w1 is due (100s >= 100s), so w2 (70s >= 70s) is batched in same burst,
        // while w3 (50s < 70s) is left alone.
        assert_eq!(
            coalesce_due_witness_leases(1_100, 100, &leases),
            vec![w1, w2]
        );
    }

    #[test]
    fn sovereign_peer_witness_election_retires_bootstrap_and_enforces_subnet_diversity() {
        let addr_pub_a1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 4433));
        let addr_pub_a2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 4433));
        let addr_pub_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 4433));
        let addr_boot = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 4433));

        // Verify loopback/private collapse vs public /24 and /48
        let v4_priv_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1234));
        let v4_loop = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        let v6_loop = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1234, 0, 0));
        let v6_pub_1 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0001, 0, 0, 0, 1),
            4433,
            0,
            0,
        ));
        let v6_pub_2 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0x0002, 0x0001, 0, 0, 0, 1),
            4433,
            0,
            0,
        ));
        assert_eq!(subnet_diversity_bucket(&v4_priv_a), 0);
        assert_eq!(subnet_diversity_bucket(&v4_loop), 0);
        assert_eq!(subnet_diversity_bucket(&v6_loop), 0);
        assert_eq!(
            subnet_diversity_bucket(&SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(100, 64, 12, 1),
                4433
            ))),
            0
        );
        assert_eq!(
            subnet_diversity_bucket(&SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(100, 127, 255, 254),
                4433
            ))),
            0
        );
        assert_ne!(
            subnet_diversity_bucket(&SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(100, 128, 0, 1),
                4433
            ))),
            0
        );
        assert_eq!(
            subnet_diversity_bucket(&addr_pub_a1),
            subnet_diversity_bucket(&addr_pub_a2)
        );
        assert_ne!(
            subnet_diversity_bucket(&addr_pub_a1),
            subnet_diversity_bucket(&addr_pub_b)
        );
        assert_ne!(
            subnet_diversity_bucket(&v6_pub_1),
            subnet_diversity_bucket(&v6_pub_2)
        );

        let bootstrap = WitnessCandidate {
            peer_id: [0x01; 32],
            addr: addr_boot,
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: true,
            conductance_q16: u32::MAX,
            rtt_ms: 5,
        };
        let unverified_peer = WitnessCandidate {
            peer_id: [0x02; 32],
            addr: addr_pub_b,
            unsolicited_inbound_verified: false,
            is_bootstrap_fallback: false,
            conductance_q16: 65_535,
            rtt_ms: 10,
        };
        let peer_a1 = WitnessCandidate {
            peer_id: [0x10; 32],
            addr: addr_pub_a1,
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 60_000,
            rtt_ms: 15,
        };
        let peer_a2_same_subnet = WitnessCandidate {
            peer_id: [0x11; 32],
            addr: addr_pub_a2,
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 59_000,
            rtt_ms: 12,
        };
        let peer_b_diff_subnet = WitnessCandidate {
            peer_id: [0x20; 32],
            addr: addr_pub_b,
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 40_000,
            rtt_ms: 35,
        };

        // 1. With 2 verified public-IP peers across distinct /24 subnets + 1 unverified + 1 bootstrap,
        //    target_k = 2 elects ONLY the 2 diverse sovereign peers and allocates 0 bootstrap slots.
        let elected_2 = elect_sovereign_blind_witnesses(
            &[
                bootstrap.clone(),
                unverified_peer.clone(),
                peer_a1.clone(),
                peer_a2_same_subnet.clone(),
                peer_b_diff_subnet.clone(),
            ],
            2,
        );
        assert_eq!(elected_2.len(), 2);
        assert_eq!(elected_2[0].peer_id, peer_a1.peer_id);
        assert_eq!(elected_2[1].peer_id, peer_b_diff_subnet.peer_id);
        assert!(elected_2.iter().all(|c| !c.is_bootstrap_fallback));

        // 2. With target_k = 3, pass 2 fills the 3rd slot from remaining sovereign peer_a2_same_subnet,
        //    still keeping bootstrap at 0 slots.
        let elected_3 = elect_sovereign_blind_witnesses(
            &[
                bootstrap.clone(),
                unverified_peer.clone(),
                peer_a1.clone(),
                peer_a2_same_subnet.clone(),
                peer_b_diff_subnet.clone(),
            ],
            3,
        );
        assert_eq!(elected_3.len(), 3);
        assert!(elected_3.iter().all(|c| !c.is_bootstrap_fallback));
        assert_eq!(elected_3[2].peer_id, peer_a2_same_subnet.peer_id);

        // 3. Only when sovereign verified peers < target_k does bootstrap fill the shortfall.
        let elected_shortfall =
            elect_sovereign_blind_witnesses(&[bootstrap.clone(), unverified_peer, peer_a1.clone()], 2);
        assert_eq!(elected_shortfall.len(), 2);
        assert_eq!(elected_shortfall[0].peer_id, peer_a1.peer_id);
        assert_eq!(elected_shortfall[1].peer_id, bootstrap.peer_id);
    }
}
