// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded 5-Step RFC 4271 Deterministic FIB Comparator, `fd4d:7963::/32` Device-AS ULA
//! Directory, and [`VerifiedBgpRibMachine`] integration.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use mycelium_crypto::PeerId;
use mycelium_trust::{REVERSE_DOMINANCE_CAP_Q32, TAU_TRUSTED_Q32};
use serde::{Deserialize, Serialize};

use crate::error::BgpError;
use crate::flap::{FlapDamper, FlapEventKind, MobilityHandoffCert};
use crate::policy::{
    AdjacencyTier, EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS, MAX_AS_HOPS, RoutePolicyMetadata,
};
use crate::verified_bgp::{
    clamped_relay_weight_scalar, ephemeral_inbound_valid, route_sort_key_cmp_scalar,
};

pub use crate::verified_bgp::{
    BgpRibAnnounceOutcome, LOCAL_PREF_DIRECT_WAN_UDP, LOCAL_PREF_EPHEMERAL_DIRECT, LOCAL_PREF_LAN,
    LOCAL_PREF_PEER_DERP, LOCAL_PREF_SELF_MESH, LoopFreeAsVectorWitness, MAX_FIB_DAMPERS,
    MAX_FIB_ROUTES, MAX_ULA_DIRECTORY_ENTRIES, MED_QUANTUM_MS, MOBILE_BATTERY_MED_PENALTY,
    VerifiedBgpRibMachine, VerifiedBgpRouteRank, bgp_route_strictly_better, compute_med,
    quantize_med_q16, route_eligibility_scalar, tie_hash_32_lt,
};

const _: () = {
    assert!(crate::verified_bgp::REVERSE_DOMINANCE_CAP_Q32 == REVERSE_DOMINANCE_CAP_Q32);
    assert!(crate::verified_bgp::TAU_TRUSTED_Q32 == TAU_TRUSTED_Q32);
};

/// Top 32 bits of every Mycelium Device-AS ULA IPv6 address (`fd4d:7963::/32`).
pub const MYCELIUM_ULA_PREFIX_U32: u32 = 0xfd4d_7963;

/// Top 4 octets of `fd4d:7963::/32`.
pub const MYCELIUM_ULA_PREFIX_BYTES: [u8; 4] = [0xfd, 0x4d, 0x79, 0x63];

/// Standardized `LOCAL_PREF` tiers from README Section 7.1.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocalPrefTier {
    PeerDerp = LOCAL_PREF_PEER_DERP,
    SelfMesh = LOCAL_PREF_SELF_MESH,
    EphemeralDirect = LOCAL_PREF_EPHEMERAL_DIRECT,
    DirectWanUdp = LOCAL_PREF_DIRECT_WAN_UDP,
    Lan = LOCAL_PREF_LAN,
}

impl LocalPrefTier {
    /// Return the integer `LOCAL_PREF` value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Derive the deterministic `fd4d:7963::/32` ULA IPv6 address for `peer_id`.
#[must_use]
pub const fn peer_id_to_ula_ipv6(peer_id: &PeerId) -> Ipv6Addr {
    let b = &peer_id.0;
    Ipv6Addr::new(
        0xfd4d,
        0x7963,
        u16::from_be_bytes([b[20], b[21]]),
        u16::from_be_bytes([b[22], b[23]]),
        u16::from_be_bytes([b[24], b[25]]),
        u16::from_be_bytes([b[26], b[27]]),
        u16::from_be_bytes([b[28], b[29]]),
        u16::from_be_bytes([b[30], b[31]]),
    )
}

/// Return `true` iff `addr` falls within `fd4d:7963::/32`.
#[must_use]
pub const fn is_mycelium_ula(addr: &Ipv6Addr) -> bool {
    let o = addr.octets();
    o[0] == MYCELIUM_ULA_PREFIX_BYTES[0]
        && o[1] == MYCELIUM_ULA_PREFIX_BYTES[1]
        && o[2] == MYCELIUM_ULA_PREFIX_BYTES[2]
        && o[3] == MYCELIUM_ULA_PREFIX_BYTES[3]
}

/// Extract the lower 96-bit `PeerId` suffix (`[u8; 12]`) if `addr` is in `fd4d:7963::/32`.
#[must_use]
pub const fn extract_ula_peer_suffix(addr: &Ipv6Addr) -> Option<[u8; 12]> {
    if !is_mycelium_ula(addr) {
        return None;
    }
    let o = addr.octets();
    Some([
        o[4], o[5], o[6], o[7], o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15],
    ])
}

/// Anti-spoof validator verifying that `src_ip` is the exact `fd4d:7963::/32` ULA for `authenticated_peer`.
pub fn verify_source_ula_anti_spoof(
    authenticated_peer: &PeerId,
    src_ip: &Ipv6Addr,
) -> Result<(), BgpError> {
    if !is_mycelium_ula(src_ip) {
        return Err(BgpError::InvalidUlaAddress(*src_ip));
    }
    let expected = peer_id_to_ula_ipv6(authenticated_peer);
    if *src_ip != expected {
        return Err(BgpError::SourceAddressSpoofed {
            expected_peer: *authenticated_peer,
            src_ip: *src_ip,
        });
    }
    Ok(())
}

const fn peer_ula_suffix(peer_id: &PeerId) -> [u8; 12] {
    let b = &peer_id.0;
    [
        b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
    ]
}

/// Bounded reverse 96-bit `fd4d:7963::/32` -> `PeerId` directory (`<= MAX_ULA_DIRECTORY_ENTRIES = 4,096`).
#[derive(Clone, Debug, Default)]
pub struct UlaDirectory {
    by_suffix: BTreeMap<[u8; 12], (PeerId, u64)>,
    pinned_suffix: Option<[u8; 12]>,
    next_seq: u64,
}

impl PartialEq for UlaDirectory {
    fn eq(&self, other: &Self) -> bool {
        self.by_suffix.len() == other.by_suffix.len()
            && self
                .by_suffix
                .iter()
                .all(|(k, (p, _))| other.by_suffix.get(k).map(|(op, _)| op) == Some(p))
    }
}

impl Eq for UlaDirectory {}

impl UlaDirectory {
    /// Construct an empty bounded [`UlaDirectory`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            by_suffix: BTreeMap::new(),
            pinned_suffix: None,
            next_seq: 0,
        }
    }

    fn with_pinned_local(local_peer: PeerId) -> Self {
        let mut dir = Self::new();
        let suffix = peer_ula_suffix(&local_peer);
        dir.pinned_suffix = Some(suffix);
        let _ = dir.register(local_peer);
        dir
    }

    /// Register `peer_id` (evicting the oldest non-pinned entry if at `MAX_ULA_DIRECTORY_ENTRIES = 4,096`)
    /// and return its derived `fd4d:7963::/32` address.
    pub fn register(&mut self, peer_id: PeerId) -> Ipv6Addr {
        let addr = peer_id_to_ula_ipv6(&peer_id);
        let suffix = peer_ula_suffix(&peer_id);
        if !self.by_suffix.contains_key(&suffix)
            && self.by_suffix.len() >= MAX_ULA_DIRECTORY_ENTRIES
        {
            let pinned = self.pinned_suffix;
            let victim = self
                .by_suffix
                .iter()
                .filter(|&(k, _)| Some(*k) != pinned)
                .min_by_key(|&(k, &(_, seq))| (seq, *k))
                .map(|(&k, _)| k);
            if let Some(evicted) = victim {
                self.by_suffix.remove(&evicted);
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.by_suffix.insert(suffix, (peer_id, seq));
        addr
    }

    /// Remove `peer_id` from the reverse lookup directory if it matches and is not pinned.
    pub fn remove(&mut self, peer_id: &PeerId) {
        let suffix = peer_ula_suffix(peer_id);
        if Some(suffix) == self.pinned_suffix {
            return;
        }
        if self.by_suffix.get(&suffix).map(|(p, _)| p) == Some(peer_id) {
            self.by_suffix.remove(&suffix);
        }
    }

    /// Reverse-lookup a `PeerId` from a `fd4d:7963::/32` IPv6 address.
    #[must_use]
    pub fn lookup_by_ipv6(&self, addr: &Ipv6Addr) -> Option<PeerId> {
        let suffix = extract_ula_peer_suffix(addr)?;
        self.by_suffix.get(&suffix).map(|&(p, _)| p)
    }

    /// Number of currently registered `fd4d:7963::/32` peer suffixes (`<= 4,096`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_suffix.len()
    }

    /// Returns `true` when no peers are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_suffix.is_empty()
    }

    /// Retain only peers present in `live_peers` (always preserving `pinned_suffix`).
    fn retain_live_peers(&mut self, live_peers: &BTreeSet<PeerId>) {
        let pinned = self.pinned_suffix;
        self.by_suffix
            .retain(|k, (peer_id, _)| Some(*k) == pinned || live_peers.contains(peer_id));
    }
}

/// Compute the symmetric, domain-separated deterministic Step-5 tie-breaker hash.
#[must_use]
pub fn compute_tie_hash(local_peer_id: &PeerId, next_hop_peer_id: &PeerId) -> [u8; 32] {
    let (lo, hi) = if local_peer_id.0 <= next_hop_peer_id.0 {
        (&local_peer_id.0, &next_hop_peer_id.0)
    } else {
        (&next_hop_peer_id.0, &local_peer_id.0)
    };
    let mut buf64 = [0u8; 64];
    buf64[..32].copy_from_slice(lo);
    buf64[32..64].copy_from_slice(hi);
    mycelium_crypto::derive_key("mycelium-bgp-fib-tie-break", &buf64)
}

/// Pure scalar 5-step RFC 4271 route comparison key.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSortKey {
    pub local_pref: u32,
    pub as_path_len: usize,
    pub med: u32,
    pub flap_penalty: u64,
    pub tie_hash: [u8; 32],
}

impl RouteSortKey {
    /// Deterministic total-order comparison (`Ordering::Less` = `self` is preferred).
    #[must_use]
    pub fn compare(&self, other: &Self) -> Ordering {
        let tie_cmp: i8 = match self.tie_hash.cmp(&other.tie_hash) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        };
        match route_sort_key_cmp_scalar(
            self.local_pref,
            self.as_path_len,
            self.med,
            self.flap_penalty,
            other.local_pref,
            other.as_path_len,
            other.med,
            other.flap_penalty,
            tie_cmp,
        ) {
            -1 => Ordering::Less,
            0 => Ordering::Equal,
            _ => Ordering::Greater,
        }
    }
}

impl Ord for RouteSortKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare(other)
    }
}

impl PartialOrd for RouteSortKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Candidate route stored in the Forwarding Information Base (`FIB`).
///
/// Flap penalty and suppression state are NEVER cached on `FibRoute`; they are projected
/// directly from [`FibTable`]'s canonical [`FlapDamper`] map.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FibRoute {
    pub destination: PeerId,
    pub next_hop: PeerId,
    pub as_path: Vec<PeerId>,
    pub inbound_tier: AdjacencyTier,
    pub origin_tier: AdjacencyTier,
    pub local_pref: u32,
    pub med: u32,
    pub tie_hash: [u8; 32],
    pub last_activity_unix_s: u64,
}

impl FibRoute {
    /// Extract the quantized 5-step RFC 4271 [`RouteSortKey`] (`med_q16 = (med / 16) * 16`)
    /// given the current `flap_penalty` projected from [`FibTable`]'s canonical [`FlapDamper`].
    #[must_use]
    pub fn sort_key_with_penalty(&self, flap_penalty: u64) -> RouteSortKey {
        RouteSortKey {
            local_pref: self.local_pref,
            as_path_len: self.as_path.len(),
            med: quantize_med_q16(self.med),
            flap_penalty,
            tie_hash: self.tie_hash,
        }
    }

    /// Extract the baseline quantized 5-step RFC 4271 [`RouteSortKey`] (`flap_penalty = 0`).
    #[must_use]
    pub fn sort_key(&self) -> RouteSortKey {
        self.sort_key_with_penalty(0)
    }

    /// Project [`VerifiedBgpRouteRank`] for [`VerifiedBgpRibMachine`] best-path evaluation.
    #[must_use]
    pub fn verified_rank_with_penalty(&self, flap_penalty: u64) -> VerifiedBgpRouteRank {
        VerifiedBgpRouteRank {
            local_pref: self.local_pref,
            as_hops: u8::try_from(self.as_path.len()).unwrap_or(u8::MAX),
            med_ms: self.med,
            flap_pen: flap_penalty,
            blake3_tie: self.tie_hash,
        }
    }

    /// Project [`RoutePolicyMetadata`] for Valley-Free policy evaluation given `is_damped`.
    #[must_use]
    pub fn policy_metadata(&self, is_damped: bool) -> RoutePolicyMetadata {
        RoutePolicyMetadata {
            destination: self.destination,
            next_hop: self.next_hop,
            as_path: self.as_path.clone(),
            inbound_tier: self.inbound_tier,
            origin_tier: self.origin_tier,
            is_damped,
            last_activity_unix_s: self.last_activity_unix_s,
        }
    }

    /// Step-1 FIB eligibility predicate given `is_damped` from [`FibTable`]'s canonical damper.
    #[must_use]
    pub fn is_eligible_with_damping(
        &self,
        local_peer_id: &PeerId,
        is_damped: bool,
        now_unix_s: u64,
    ) -> bool {
        let is_ephemeral_expired = matches!(self.inbound_tier, AdjacencyTier::EphemeralDirect)
            && now_unix_s.saturating_sub(self.last_activity_unix_s)
                >= EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS;
        route_eligibility_scalar(
            is_damped,
            self.as_path.len(),
            self.as_path.contains(local_peer_id),
            is_ephemeral_expired,
        )
    }

    /// Baseline Step-1 FIB eligibility predicate (`is_damped = false`).
    #[must_use]
    pub fn is_eligible(&self, local_peer_id: &PeerId, now_unix_s: u64) -> bool {
        self.is_eligible_with_damping(local_peer_id, false, now_unix_s)
    }

    /// Compare two routes via the quantized 5-step RFC 4271 comparator with explicit penalties.
    #[must_use]
    pub fn compare_rfc4271_with_penalties(
        &self,
        self_penalty: u64,
        other: &Self,
        other_penalty: u64,
    ) -> Ordering {
        self.sort_key_with_penalty(self_penalty)
            .compare(&other.sort_key_with_penalty(other_penalty))
    }

    /// Compare two routes via the baseline quantized 5-step RFC 4271 comparator (`flap_penalty = 0`).
    #[must_use]
    pub fn compare_rfc4271(&self, other: &Self) -> Ordering {
        self.compare_rfc4271_with_penalties(0, other, 0)
    }
}

/// Transit relay candidate evaluated under Boehm's Reverse Dominance Cap.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitRelayCandidate {
    pub peer_id: PeerId,
    pub eigentrust_q32: u32,
    pub is_bad: bool,
    pub med: u32,
}

/// Compute the Boehm Reverse Dominance clamped transit selection weight in `Q0.32`.
#[inline]
#[must_use]
pub const fn clamped_relay_weight_q32(candidate: &TransitRelayCandidate) -> u32 {
    clamped_relay_weight_scalar(candidate.eigentrust_q32, candidate.is_bad)
}

/// Compute clamped `Q0.32` selection weights (`<= 858_993_459`) for all candidates.
#[must_use]
pub fn compute_clamped_relay_weights(candidates: &[TransitRelayCandidate]) -> Vec<(PeerId, u32)> {
    candidates
        .iter()
        .filter_map(|c| {
            let w = clamped_relay_weight_q32(c);
            if w > 0 {
                debug_assert!(w <= REVERSE_DOMINANCE_CAP_Q32);
                Some((c.peer_id, w))
            } else {
                None
            }
        })
        .collect()
}

/// Deterministically select a transit relay from `candidates` using integer weighted sampling.
#[must_use]
pub fn select_transit_relay_weighted(
    candidates: &[TransitRelayCandidate],
    selector_seed: u64,
) -> Option<&TransitRelayCandidate> {
    let mut total_weight: u128 = 0;
    for c in candidates {
        total_weight += clamped_relay_weight_q32(c) as u128;
    }
    if total_weight == 0 {
        return None;
    }
    let target = (selector_seed as u128) % total_weight;
    let mut acc: u128 = 0;
    for c in candidates {
        let w = clamped_relay_weight_q32(c) as u128;
        if w == 0 {
            continue;
        }
        acc += w;
        if target < acc {
            return Some(c);
        }
    }
    None
}

fn has_non_adjacent_as_cycle(as_path: &[PeerId]) -> Option<PeerId> {
    for (i, &p) in as_path.iter().enumerate() {
        let mut saw_different = false;
        for &q in &as_path[i + 1..] {
            if q != p {
                saw_different = true;
            } else if saw_different {
                return Some(p);
            }
        }
    }
    None
}

/// Bounded Forwarding Information Base (`FIB`) managing candidate paths (`<= 4,096`),
/// flap dampers (`<= 12,288`), and reverse ULA mappings (`<= 4,096`) backed by [`VerifiedBgpRibMachine`].
#[derive(Clone, Debug)]
pub struct FibTable {
    local_peer_id: PeerId,
    routes: BTreeMap<(PeerId, PeerId), FibRoute>,
    dampers: BTreeMap<(PeerId, PeerId), FlapDamper>,
    ula_dir: UlaDirectory,
    machine: VerifiedBgpRibMachine,
}

impl FibTable {
    /// Construct a new bounded [`FibTable`] anchored at `local_peer_id`.
    #[must_use]
    pub fn new(local_peer_id: PeerId) -> Self {
        let ula_dir = UlaDirectory::with_pinned_local(local_peer_id);
        let machine = VerifiedBgpRibMachine::new();
        Self {
            local_peer_id,
            routes: BTreeMap::new(),
            dampers: BTreeMap::new(),
            ula_dir,
            machine,
        }
    }

    /// Return the local `PeerId`.
    #[must_use]
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Read-only view of the underlying single-AST [`VerifiedBgpRibMachine`].
    #[must_use]
    pub const fn rib_machine(&self) -> &VerifiedBgpRibMachine {
        &self.machine
    }

    /// Return the local `fd4d:7963::/32` ULA IPv6 address.
    #[must_use]
    pub const fn local_ula_ipv6(&self) -> Ipv6Addr {
        peer_id_to_ula_ipv6(&self.local_peer_id)
    }

    /// Reverse-lookup a `PeerId` from a `fd4d:7963::/32` IPv6 address.
    #[must_use]
    pub fn lookup_peer_by_ula(&self, addr: &Ipv6Addr) -> Option<PeerId> {
        self.ula_dir.lookup_by_ipv6(addr)
    }

    /// Number of currently installed candidate routes (`<= MAX_FIB_ROUTES = 4,096`).
    #[must_use]
    pub fn route_count(&self) -> usize {
        self.machine.route_count()
    }

    /// Number of currently tracked flap dampers (`<= MAX_FIB_DAMPERS = 12,288`).
    #[must_use]
    pub fn damper_count(&self) -> usize {
        self.machine.damper_count()
    }

    /// Number of currently registered ULA directory entries (`1..=MAX_ULA_DIRECTORY_ENTRIES = 4,096`).
    #[must_use]
    pub fn ula_entry_count(&self) -> usize {
        self.machine.ula_count()
    }

    /// Read-only inspection of the [`FlapDamper`] for `(destination, next_hop)`, if non-quiescent.
    #[must_use]
    pub fn damper(&self, destination: PeerId, next_hop: PeerId) -> Option<&FlapDamper> {
        self.dampers.get(&(destination, next_hop))
    }

    fn damper_state_for(&self, destination: PeerId, next_hop: PeerId) -> (bool, u64) {
        self.dampers
            .get(&(destination, next_hop))
            .map_or((false, 0), |d| (d.is_suppressed(), d.combined_penalty()))
    }

    fn compute_max_installed_hops(&self) -> u8 {
        self.routes
            .values()
            .map(|r| u8::try_from(r.as_path.len()).unwrap_or(MAX_AS_HOPS as u8))
            .max()
            .unwrap_or(0)
    }

    fn sync_rib_machine(&mut self) {
        let max_hops = self.compute_max_installed_hops();
        let ok = self.machine.step_sync_bounded_tables(
            self.routes.len(),
            self.dampers.len(),
            self.ula_dir.len(),
            max_hops,
        );
        debug_assert!(ok);
    }

    fn prune_ula_and_orphan_dampers(&mut self) {
        let routes = &self.routes;
        self.dampers
            .retain(|key, d| !d.is_quiescent() && (routes.contains_key(key) || d.is_suppressed()));
        let mut live_peers = BTreeSet::new();
        live_peers.insert(self.local_peer_id);
        for route in self.routes.values() {
            live_peers.insert(route.destination);
            live_peers.insert(route.next_hop);
        }
        self.ula_dir.retain_live_peers(&live_peers);
        self.sync_rib_machine();
    }

    fn evict_one_worst_route(&mut self) {
        let mut per_dest_counts: BTreeMap<PeerId, usize> = BTreeMap::new();
        for &(dst, _) in self.routes.keys() {
            *per_dest_counts.entry(dst).or_insert(0) += 1;
        }
        let victim = self
            .routes
            .iter()
            .max_by(|(ka, ra), (kb, rb)| {
                let (da, pa) = self.damper_state_for(ka.0, ka.1);
                let (db, pb) = self.damper_state_for(kb.0, kb.1);
                let red_a = per_dest_counts.get(&ka.0).copied().unwrap_or(1) > 1;
                let red_b = per_dest_counts.get(&kb.0).copied().unwrap_or(1) > 1;
                da.cmp(&db)
                    .then_with(|| red_a.cmp(&red_b))
                    .then_with(|| ra.compare_rfc4271_with_penalties(pa, rb, pb))
                    .then_with(|| rb.last_activity_unix_s.cmp(&ra.last_activity_unix_s))
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(&k, _)| k);
        if let Some(evicted_key) = victim {
            self.routes.remove(&evicted_key);
            self.prune_ula_and_orphan_dampers();
        }
    }

    fn ensure_damper_capacity_for(&mut self, key: (PeerId, PeerId), now_ms: u64) {
        if self.dampers.contains_key(&key) || self.dampers.len() < MAX_FIB_DAMPERS {
            return;
        }
        for d in self.dampers.values_mut() {
            d.advance_time_ms(now_ms);
        }
        let routes = &self.routes;
        self.dampers
            .retain(|k, d| !d.is_quiescent() && (routes.contains_key(k) || d.is_suppressed()));
        if self.dampers.len() < MAX_FIB_DAMPERS {
            return;
        }
        // Evict the lowest-penalty / oldest-updated non-pinned damper entry
        let non_pinned_victim = self
            .dampers
            .iter()
            .filter(|(k, _)| !self.routes.contains_key(k))
            .min_by_key(|&(&k, d)| (d.combined_penalty(), d.last_decay_ms().unwrap_or(0), k))
            .map(|(&k, _)| k);
        let victim = non_pinned_victim.or_else(|| {
            self.dampers
                .iter()
                .min_by_key(|&(&k, d)| (d.combined_penalty(), d.last_decay_ms().unwrap_or(0), k))
                .map(|(&k, _)| k)
        });
        if let Some(evicted) = victim {
            self.dampers.remove(&evicted);
        }
    }

    /// Mint a Law-III [`LoopFreeAsVectorWitness`] for `as_path` or return the corresponding [`BgpError`].
    pub fn mint_loop_free_witness(
        &self,
        as_path: &[PeerId],
    ) -> Result<LoopFreeAsVectorWitness, BgpError> {
        let hops = as_path.len();
        let contains_local = as_path.contains(&self.local_peer_id);
        let cycle_peer = has_non_adjacent_as_cycle(as_path);
        if let Some(w) =
            LoopFreeAsVectorWitness::try_new(hops, contains_local, cycle_peer.is_some())
        {
            Ok(w)
        } else if hops == 0 || hops > MAX_AS_HOPS {
            Err(BgpError::HopLimitExceeded {
                hops,
                max: MAX_AS_HOPS,
            })
        } else if contains_local {
            Err(BgpError::LoopDetected(self.local_peer_id))
        } else {
            Err(BgpError::LoopDetected(
                cycle_peer.unwrap_or(self.local_peer_id),
            ))
        }
    }

    /// Announce and install/update a candidate route in the bounded FIB via [`VerifiedBgpRibMachine`],
    /// returning [`BgpRibAnnounceOutcome`] (`export_permits == 0` on damped, duplicate, sub-16ms MED
    /// jitter, or inferior route announcements).
    pub fn announce_route(
        &mut self,
        mut route: FibRoute,
        now_unix_s: u64,
    ) -> Result<BgpRibAnnounceOutcome, BgpError> {
        let witness = self.mint_loop_free_witness(&route.as_path)?;
        if matches!(route.inbound_tier, AdjacencyTier::EphemeralDirect) {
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
        route.tie_hash = compute_tie_hash(&self.local_peer_id, &route.next_hop);
        let key = (route.destination, route.next_hop);
        if let Some(damper) = self.dampers.get_mut(&key) {
            damper.advance_time_ms(now_unix_s.saturating_mul(1_000));
            if damper.is_quiescent() {
                self.dampers.remove(&key);
            }
        }
        let incumbent_best = self.best_route(&route.destination, now_unix_s).map(|best| {
            let (_, pen) = self.damper_state_for(best.destination, best.next_hop);
            best.verified_rank_with_penalty(pen)
        });
        let (candidate_is_damped, candidate_penalty) =
            self.damper_state_for(route.destination, route.next_hop);
        let candidate_rank = route.verified_rank_with_penalty(candidate_penalty);

        if !self.routes.contains_key(&key) && self.routes.len() >= MAX_FIB_ROUTES {
            let _ = self.purge_expired_ephemeral(now_unix_s);
            if self.routes.len() >= MAX_FIB_ROUTES {
                self.evict_one_worst_route();
            }
        }
        self.ula_dir.register(route.destination);
        self.ula_dir.register(route.next_hop);
        self.routes.insert(key, route);

        let out = self.machine.step_announce_route(
            witness,
            self.routes.len(),
            self.dampers.len(),
            self.ula_dir.len(),
            candidate_is_damped,
            incumbent_best.is_some(),
            candidate_rank,
            incumbent_best.unwrap_or(candidate_rank),
        );
        Ok(out)
    }

    /// Install or update a route in the bounded FIB (`<= MAX_FIB_ROUTES = 4,096`).
    pub fn upsert_route(&mut self, route: FibRoute, now_unix_s: u64) -> Result<(), BgpError> {
        self.announce_route(route, now_unix_s).map(|_| ())
    }

    /// Remove `(destination, next_hop)` from the FIB and immediately prune orphaned
    /// unsuppressed dampers and unreferenced [`UlaDirectory`] entries.
    pub fn remove_route(&mut self, destination: PeerId, next_hop: PeerId) -> Option<FibRoute> {
        let removed = self.routes.remove(&(destination, next_hop));
        if removed.is_some() {
            self.prune_ula_and_orphan_dampers();
        }
        removed
    }

    /// Record a flap event on `(destination, next_hop)` through [`FibTable`]'s bounded damper map (`<= 12,288`).
    pub fn record_flap_event(
        &mut self,
        destination: PeerId,
        next_hop: PeerId,
        now_ms: u64,
        kind: FlapEventKind,
    ) -> FlapDamper {
        let key = (destination, next_hop);
        self.ensure_damper_capacity_for(key, now_ms);
        let damper = self.dampers.entry(key).or_default();
        damper.record_event(now_ms, kind);
        let snap = *damper;
        if snap.is_quiescent() {
            self.dampers.remove(&key);
        }
        self.sync_rib_machine();
        snap
    }

    /// Record a mobility update on `(destination, next_hop)` through [`FibTable`]'s bounded damper map (`<= 12,288`).
    pub fn record_mobility_update(
        &mut self,
        destination: PeerId,
        next_hop: PeerId,
        now_ms: u64,
        handoff_cert: Option<&MobilityHandoffCert>,
    ) -> Result<FlapDamper, BgpError> {
        let key = (destination, next_hop);
        self.ensure_damper_capacity_for(key, now_ms);
        let damper = self.dampers.entry(key).or_default();
        let res = damper.record_mobility_update(next_hop, now_ms, handoff_cert);
        let snap = *damper;
        if snap.is_quiescent() {
            self.dampers.remove(&key);
        }
        self.sync_rib_machine();
        res.map(|()| snap)
    }

    /// Advance flap-damper decay across all tracked paths to `now_ms`, automatically GC-ing
    /// zero-penalty quiescent dampers and unsuppressed orphan dampers.
    pub fn advance_flap_dampers(&mut self, now_ms: u64) {
        for damper in self.dampers.values_mut() {
            damper.advance_time_ms(now_ms);
        }
        let routes = &self.routes;
        self.dampers
            .retain(|key, d| !d.is_quiescent() && (routes.contains_key(key) || d.is_suppressed()));
        self.sync_rib_machine();
    }

    /// Purge all `EphemeralDirect` routes idle for `>= 120 s`, along with orphaned dampers
    /// and unreferenced [`UlaDirectory`] entries so dead peers never leak in RAM.
    pub fn purge_expired_ephemeral(&mut self, now_unix_s: u64) -> usize {
        let now_ms = now_unix_s.saturating_mul(1_000);
        let before = self.routes.len();
        let dampers = &mut self.dampers;
        self.routes.retain(|key, r| {
            let expired = matches!(r.inbound_tier, AdjacencyTier::EphemeralDirect)
                && now_unix_s.saturating_sub(r.last_activity_unix_s)
                    >= EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS;
            if expired && let Some(d) = dampers.get_mut(key) {
                d.advance_time_ms(now_ms);
            }
            !expired
        });
        let purged = before - self.routes.len();
        if purged > 0 {
            self.prune_ula_and_orphan_dampers();
        } else {
            self.sync_rib_machine();
        }
        purged
    }

    /// Return all eligible routes for `destination` sorted by the quantized 5-step RFC 4271
    /// comparator using live flap-damper projections.
    #[must_use]
    pub fn eligible_routes_sorted(&self, destination: &PeerId, now_unix_s: u64) -> Vec<&FibRoute> {
        let mut out: Vec<(&FibRoute, u64)> = self
            .routes
            .iter()
            .filter_map(|((dst, nh), r)| {
                if dst != destination {
                    return None;
                }
                let (is_damped, penalty) = self.damper_state_for(*dst, *nh);
                r.is_eligible_with_damping(&self.local_peer_id, is_damped, now_unix_s)
                    .then_some((r, penalty))
            })
            .collect();
        out.sort_by(|(a, pa), (b, pb)| a.compare_rfc4271_with_penalties(*pa, b, *pb));
        out.into_iter().map(|(r, _)| r).collect()
    }

    /// Select the single best eligible FIB route for `destination` at `now_unix_s`.
    #[must_use]
    pub fn best_route(&self, destination: &PeerId, now_unix_s: u64) -> Option<&FibRoute> {
        self.eligible_routes_sorted(destination, now_unix_s)
            .into_iter()
            .next()
    }
}
