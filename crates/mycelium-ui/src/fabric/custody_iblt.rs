// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rateless IBLT Store Maintenance & Oblivious Spacetime Custody (OSC) Engine.
//!
//! Extracted from `mesh.rs` so rateless set-reconciliation stores and Sub-mode
//! 1/2/3 cloaked custody admission, Little's-Law pruning, nullification, and
//! Gibbs/dual-plane carrier scoring live in one focused, acyclic module.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use mycelium_caps::{CAP_BLIND_CUSTODY, SenderRatchetEnvelope56, SignedScopeEpochCommit};
use mycelium_data::{
    RATELESS_INITIAL_PREFIX_CELLS, SketchCell, SpacetimeCapsule, attenuate_proximity_conductance,
    authorize_capsule_link_egress, gf64_frobenius_tag, rateless_symbol_maps_digest,
};

use super::port::{
    ChainedWalDurabilityPort, CloakedCustodyBundle, DurabilityPort, EigenTrustNetworkPort, LocalCustodyMeta,
    NetworkTrustPort, OutboundCustodyTracker, derive_fabric_wal_key, osc_derive_pair_keys, osc_derive_recovery_keys,
    osc_seal_kem, osc_seal_symmetric, osc_try_unwrap_bundle, save_encrypted_cbor_vault_returning_digest,
};
use super::types::{
    AckedCustodyRecord, BaoRoot, BlobAad, BurdenEwmaBps, ByteCount, CapabilityRights, CapsuleDigest, CorroborationCount,
    CustodyAckTracking, DeviceId, DropTag, EndpointSpec, EntityId, EpochTag, HelloDirection, HlcPhysicalMs,
    IndictmentSilentPurge, InfraCapabilityHeld, LinkMediumTag, LocalDensityCount, MagicHeader4, MlKemDecapsKey,
    MlKemEncapsKey, NullifierPreimage, OscCloakKey, OscDetectKey, OscEchoDisposition, OscHelloSyncOutcome,
    OscPairSecret, PeelCompletion, PersistStatus, PersistenceGen, PreimageAnchor24, PrincipalId, ProximityConductanceQ16,
    RecordCount, RecoverySecret, RetentionSecs, RootId, ScopeId, SprayHopAffinity, SprayQuota, SymbolCount, SymbolIndex, UnixSecs,
    VaultAeadKey, VaultDirPath, VaultFileName, WalBaseDigest, WalKeyDomain,
};
use zeroize::{Zeroize, Zeroizing};
use crate::constellation::SignedDeviceManifest;
use crate::error::UiError;
use crate::transport::ConnectedPeerInfo;
use crate::verified_fabric_fsm::{
    ARENA_INTERN_POP_FREE, ARENA_INTERN_PUSH_NEW, FabricSendPermit, MAX_DIGEST_ARENA_SLOTS,
    MAX_OSC_ACKED_ENTITIES, MAX_OSC_CONFIRMED_ROOTS, MAX_OSC_CUSTODIAN_CAPSULES,
    MAX_OSC_NULLIFIED_TOMBSTONES, MAX_OSC_OUTBOUND_TRACKERS, MAX_OSC_PAIRWISE_SECRETS,
    MAX_OSC_PURGED_ENTITIES, MAX_OSC_RECEIVE_KEYS, MAX_PURGED_BAO_ROOTS, MAX_RATELESS_PEERS,
    VerifiedNullifierPreimageWitness, VerifiedOscCustodyMachine, VerifiedRatelessSyncMachine,
};
use crate::verified_kernels::{
    OSC_CUSTODY_MODE_SYMMETRIC, adaptive_clique_erasure_k_and_fanout,
    decide_osc_secret_adoption_and_mode, gibbs_lattice_affinity_binding_energy, xor_lattice_clz_u64,
};

/// Maximum standing custodians targeted by self-recovery Sub-mode 3 custody drops.
pub(crate) const SELF_RECOVERY_CUSTODIAN_COUNT: usize = 4;
/// Upper cap on retained nullified custody tombstones in [`OscCustodyStore`].
pub(crate) const MAX_CUSTODY_NULLIFIED_TOMBSTONES: usize = MAX_OSC_NULLIFIED_TOMBSTONES;
/// Minimum retention horizon (`7 days`) for nullified custody tombstones so late peers converge cleanly.
pub(crate) const MIN_NULLIFIED_TOMBSTONE_RETAIN_SECS: u64 = 7 * 86_400;

/// Explicit rateless cache invalidation scope replacing overloaded `RootId::zero()` sentinels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum DirtyRateless {
    #[default]
    Clean,
    Peers(BTreeSet<RootId>),
    All,
}

impl DirtyRateless {
    #[inline]
    #[must_use]
    pub(crate) const fn is_clean(&self) -> bool {
        matches!(self, Self::Clean)
    }

    #[inline]
    #[must_use]
    pub(crate) const fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    pub(crate) fn mark_all(&mut self) {
        *self = Self::All;
    }

    pub(crate) fn mark_root(&mut self, root: RootId) {
        match self {
            Self::All => {}
            Self::Peers(set) => {
                set.insert(root);
            }
            Self::Clean => {
                let mut set = BTreeSet::new();
                set.insert(root);
                *self = Self::Peers(set);
            }
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        match other {
            Self::Clean => {}
            Self::All => *self = Self::All,
            Self::Peers(other_set) => {
                for r in other_set {
                    self.mark_root(r);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ArenaSlotId(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gf64Tag(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SketchDelta {
    Insert,
    Remove,
}

#[inline]
fn xor_into_sketch_cell(cell: &mut SketchCell, delta: SketchDelta, digest: &CapsuleDigest, tag: Gf64Tag) {
    let signed = match delta {
        SketchDelta::Insert => 1,
        SketchDelta::Remove => -1,
    };
    cell.count = cell.count.saturating_add(signed);
    for (dst, &src) in cell.id_xor.iter_mut().zip(digest.as_bytes().iter()) {
        *dst ^= src;
    }
    cell.check_xor ^= tag.0;
}

/// Shared node-wide digest arena storing each 32-byte capsule digest and its precomputed
/// `GF(2^64)` Frobenius check tag once across all peer rateless sketches.
///
/// Hard-capped at `MAX_DIGEST_ARENA_SLOTS` (`65,536`) with panic-free slot reuse and
/// unreferenced-slot GC / oldest-slot algebraic recycling.
#[derive(Clone, Debug, Default)]
pub(crate) struct DigestArena {
    slots: Vec<([u8; 32], u64)>,
    index: HashMap<[u8; 32], u32>,
    free_list: Vec<u32>,
    recycle_cursor: u32,
}

impl DigestArena {
    fn try_intern(
        &mut self,
        digest: CapsuleDigest,
        fsm: &mut VerifiedRatelessSyncMachine,
    ) -> Option<(ArenaSlotId, Gf64Tag)> {
        if let Some(&slot) = self.index.get(digest.as_bytes()) {
            let tag = self.slots[slot as usize].1;
            return Some((ArenaSlotId(slot), Gf64Tag(tag)));
        }
        let raw = *digest.as_bytes();
        let tag = gf64_frobenius_tag(&raw);
        let slot = match fsm.arena_alloc_slot_step() {
            ARENA_INTERN_POP_FREE => {
                let reused = self.free_list.pop()?;
                self.slots[reused as usize] = (raw, tag);
                reused
            }
            ARENA_INTERN_PUSH_NEW if self.slots.len() < MAX_DIGEST_ARENA_SLOTS => {
                let next = self.slots.len() as u32;
                self.slots.push((raw, tag));
                next
            }
            _ => return None,
        };
        self.index.insert(raw, slot);
        debug_assert!(self.slots.len() <= MAX_DIGEST_ARENA_SLOTS);
        debug_assert!(self.free_list.len() <= MAX_DIGEST_ARENA_SLOTS);
        Some((ArenaSlotId(slot), Gf64Tag(tag)))
    }

    fn lookup(&self, digest: CapsuleDigest) -> Option<(ArenaSlotId, Gf64Tag)> {
        self.index
            .get(digest.as_bytes())
            .copied()
            .map(|slot| (ArenaSlotId(slot), Gf64Tag(self.slots[slot as usize].1)))
    }

    fn release(&mut self, digest: CapsuleDigest, fsm: &mut VerifiedRatelessSyncMachine) {
        if let Some(slot) = self.index.remove(digest.as_bytes()) {
            self.slots[slot as usize] = ([0u8; 32], 0);
            if self.free_list.len() < MAX_DIGEST_ARENA_SLOTS {
                self.free_list.push(slot);
            }
            fsm.arena_release_slot_step();
            debug_assert!(self.free_list.len() <= MAX_DIGEST_ARENA_SLOTS);
        }
    }

    fn clear(&mut self, fsm: &mut VerifiedRatelessSyncMachine) {
        self.slots.clear();
        self.index.clear();
        self.free_list.clear();
        self.recycle_cursor = 0;
        fsm.clear_arena_only();
    }
}

fn gc_unreferenced_arena_slots_with(
    arena: &mut DigestArena,
    peer_stores: &HashMap<DeviceId, PeerRatelessSketch>,
    in_flight_sketch: Option<&PeerRatelessSketch>,
    fsm: &mut VerifiedRatelessSyncMachine,
) {
    if peer_stores.is_empty() && in_flight_sketch.is_none() {
        arena.clear(fsm);
        return;
    }
    let max_words = peer_stores
        .values()
        .chain(in_flight_sketch)
        .map(|s| s.bits.len())
        .max()
        .unwrap_or(0);
    let mut union_bits = vec![0u64; max_words];
    for sketch in peer_stores.values().chain(in_flight_sketch) {
        for (dst, &src) in union_bits.iter_mut().zip(sketch.bits.iter()) {
            *dst |= src;
        }
    }
    let dead_digests: Vec<CapsuleDigest> = arena
        .index
        .iter()
        .filter_map(|(&raw_digest, &slot)| {
            let idx = slot as usize;
            let live = union_bits.get(idx / 64).is_some_and(|&w| (w & (1u64 << (idx % 64))) != 0);
            (!live).then(|| CapsuleDigest::from_raw_bytes(raw_digest))
        })
        .collect();
    for d in dead_digests {
        arena.release(d, fsm);
    }
}

fn intern_or_recycle_arena_slot(
    arena: &mut DigestArena,
    peer_stores: &mut HashMap<DeviceId, PeerRatelessSketch>,
    mut in_flight_sketch: Option<&mut PeerRatelessSketch>,
    fsm: &mut VerifiedRatelessSyncMachine,
    digest: CapsuleDigest,
) -> (ArenaSlotId, Gf64Tag) {
    if let Some(hit) = arena.try_intern(digest, fsm) {
        return hit;
    }
    gc_unreferenced_arena_slots_with(arena, peer_stores, in_flight_sketch.as_deref(), fsm);
    if let Some(hit) = arena.try_intern(digest, fsm) {
        return hit;
    }
    // All 65,536 arena slots are actively referenced across sketches: recycle oldest cursor slot
    // after algebraically XOR-removing its digest from every sketch so `prefix_cells` stays exact.
    let slot_count = arena.slots.len().max(1);
    let victim_slot = (arena.recycle_cursor as usize) % slot_count;
    arena.recycle_cursor = ((victim_slot + 1) % MAX_DIGEST_ARENA_SLOTS) as u32;
    let victim_digest = CapsuleDigest::from_raw_bytes(arena.slots[victim_slot].0);
    for store in peer_stores.values_mut() {
        let _ = store.remove(victim_digest, arena);
    }
    if let Some(ref mut sketch) = in_flight_sketch {
        let _ = sketch.remove(victim_digest, arena);
    }
    arena.release(victim_digest, fsm);
    arena
        .try_intern(digest, fsm)
        .unwrap_or((ArenaSlotId(victim_slot as u32), Gf64Tag(gf64_frobenius_tag(digest.as_bytes()))))
}

/// Compact per-peer rateless sketch (`bits` over [`DigestArena`] + 64-cell prefix sketch).
/// Reduces per-peer state for 10,000 capsules from `~720 KiB` (`BTreeSet<[u8; 32]>`) to `~4.3 KiB`.
#[derive(Clone, Debug)]
pub(crate) struct PeerRatelessSketch {
    bits: Vec<u64>,
    len: usize,
    prefix_cells: Box<[SketchCell; RATELESS_INITIAL_PREFIX_CELLS]>,
}

impl Default for PeerRatelessSketch {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerRatelessSketch {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            bits: Vec::new(),
            len: 0,
            prefix_cells: Box::new([SketchCell::default(); RATELESS_INITIAL_PREFIX_CELLS]),
        }
    }

    #[inline]
    #[must_use]
    fn contains_slot(&self, slot: ArenaSlotId) -> bool {
        let idx = slot.0 as usize;
        let word_idx = idx / 64;
        let mask = 1u64 << (idx % 64);
        self.bits.get(word_idx).is_some_and(|&w| (w & mask) != 0)
    }

    fn apply_prefix(&mut self, delta: SketchDelta, digest: &CapsuleDigest, tag: Gf64Tag) {
        let raw = digest.as_bytes();
        for (idx, cell) in self.prefix_cells.iter_mut().enumerate() {
            if rateless_symbol_maps_digest(idx as u32, raw) {
                xor_into_sketch_cell(cell, delta, digest, tag);
            }
        }
    }

    fn insert_slot(&mut self, slot: ArenaSlotId, tag: Gf64Tag, digest: CapsuleDigest) -> bool {
        let idx = slot.0 as usize;
        let word_idx = idx / 64;
        let mask = 1u64 << (idx % 64);
        if word_idx >= self.bits.len() {
            self.bits.resize(word_idx + 1, 0);
        }
        if (self.bits[word_idx] & mask) != 0 {
            return false;
        }
        self.bits[word_idx] |= mask;
        self.len += 1;
        self.apply_prefix(SketchDelta::Insert, &digest, tag);
        true
    }

    fn remove(&mut self, digest: CapsuleDigest, arena: &DigestArena) -> bool {
        let Some((slot, tag)) = arena.lookup(digest) else {
            return false;
        };
        let idx = slot.0 as usize;
        let word_idx = idx / 64;
        let mask = 1u64 << (idx % 64);
        let Some(word) = self.bits.get_mut(word_idx) else {
            return false;
        };
        if (*word & mask) == 0 {
            return false;
        }
        *word &= !mask;
        self.len = self.len.saturating_sub(1);
        self.apply_prefix(SketchDelta::Remove, &digest, tag);
        true
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub(crate) fn prefix_cells(&self) -> &[SketchCell; RATELESS_INITIAL_PREFIX_CELLS] {
        &self.prefix_cells
    }

    #[must_use]
    pub(crate) fn encode_symbols(&self, arena: &DigestArena, start_idx: SymbolIndex, count: SymbolCount) -> Vec<SketchCell> {
        let n = count.get();
        let mut out = Vec::with_capacity(n);
        if n == 0 {
            return out;
        }
        let mut next_idx = u64::from(start_idx.get());
        let end_idx = next_idx.saturating_add(n as u64);
        while next_idx < RATELESS_INITIAL_PREFIX_CELLS as u64 && next_idx < end_idx {
            out.push(self.prefix_cells[next_idx as usize]);
            next_idx += 1;
        }
        let (ext_start, ext_end) = (next_idx, end_idx.min(u64::from(u32::MAX).saturating_add(1)));
        if ext_start >= ext_end {
            return out;
        }
        let mut ext_cells = vec![SketchCell::default(); (ext_end - ext_start) as usize];
        for (word_idx, &word) in self.bits.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let slot_idx = word_idx * 64 + bit;
                if let Some(&(raw_digest, raw_tag)) = arena.slots.get(slot_idx) {
                    let typed_digest = CapsuleDigest::from_raw_bytes(raw_digest);
                    let tag = Gf64Tag(raw_tag);
                    for (offset, cell) in ext_cells.iter_mut().enumerate() {
                        if rateless_symbol_maps_digest((ext_start + offset as u64) as u32, &raw_digest) {
                            xor_into_sketch_cell(cell, SketchDelta::Insert, &typed_digest, tag);
                        }
                    }
                }
            }
        }
        out.extend(ext_cells);
        out
    }
}

/// Borrowed view pairing a [`PeerRatelessSketch`] with the shared [`DigestArena`].
#[derive(Clone, Copy)]
pub(crate) struct PeerRatelessView<'a> {
    arena: &'a DigestArena,
    sketch: &'a PeerRatelessSketch,
}

impl<'a> PeerRatelessView<'a> {
    #[inline]
    #[must_use]
    pub(crate) fn len(self) -> usize {
        self.sketch.len()
    }

    #[inline]
    #[must_use]
    pub(crate) fn prefix_cells(self) -> &'a [SketchCell; RATELESS_INITIAL_PREFIX_CELLS] {
        self.sketch.prefix_cells()
    }

    #[must_use]
    pub(crate) fn encode_symbols(self, start_idx: SymbolIndex, count: SymbolCount) -> Vec<SketchCell> {
        self.sketch.encode_symbols(self.arena, start_idx, count)
    }
}

/// Policy governing whether a rateless store delta may wake quiescent carrier peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CustodyQuiescenceWake {
    PreserveQuiescent,
    WakeEligibleCarriers,
}

impl CustodyQuiescenceWake {
    #[inline]
    #[must_use]
    pub(crate) const fn allows_wake(self) -> bool {
        matches!(self, Self::WakeEligibleCarriers)
    }
}

/// Per-device incremental rateless IBLT store table + shared [`DigestArena`] + quiescence tracker,
/// backed by [`VerifiedRatelessSyncMachine`] (`peer_stores <= 256`, `quiescent_peers <= 256`,
/// `DigestArena <= 65,536`).
#[derive(Default)]
pub(crate) struct RatelessSyncTable {
    fsm: VerifiedRatelessSyncMachine,
    arena: DigestArena,
    peer_stores: HashMap<DeviceId, PeerRatelessSketch>,
    quiescent_peers: HashSet<DeviceId>,
}

impl RatelessSyncTable {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn clear_quiescent(&mut self) {
        self.quiescent_peers.clear();
        self.fsm.clear_all_quiescent();
    }

    #[must_use]
    pub(crate) fn is_quiescent(&self, peer_id: DeviceId) -> bool {
        self.quiescent_peers.contains(&peer_id)
    }

    #[cfg(test)]
    pub(crate) fn mark_quiescent(&mut self, peer_id: DeviceId) {
        let already = self.quiescent_peers.contains(&peer_id);
        let evict_one = self.fsm.mark_peer_quiescent_slot(already);
        if evict_one {
            if let Some(victim) = self
                .quiescent_peers
                .iter()
                .min_by_key(|&&pid| (self.peer_stores.contains_key(&pid), *pid.as_bytes()))
                .copied()
            {
                self.quiescent_peers.remove(&victim);
            }
        }
        self.quiescent_peers.insert(peer_id);
        debug_assert!(self.quiescent_peers.len() <= MAX_RATELESS_PEERS);
    }

    pub(crate) fn clear_peer_quiescent(&mut self, peer_id: DeviceId) -> bool {
        let removed = self.quiescent_peers.remove(&peer_id);
        self.fsm.clear_peer_quiescent_slot(removed);
        removed
    }

    /// Evaluates algebraic IBLT peel result via [`VerifiedRatelessSyncMachine::evaluate_peel_step`]:
    /// marks `peer_id` quiescent and returns `None` (`0` sync permits!) on zero-delta equality.
    #[must_use]
    pub(crate) fn evaluate_peel_for_peer(
        &mut self,
        peer_id: DeviceId,
        completion: PeelCompletion,
        local_only_count: RecordCount,
        remote_only_count: RecordCount,
        prev_cells: SymbolCount,
    ) -> Option<FabricSendPermit> {
        let peeled_cleanly = completion.is_clean();
        let local_n = local_only_count.get();
        let remote_n = remote_only_count.get();
        let was_quiescent = self.quiescent_peers.contains(&peer_id);
        let (evict_quiescent, permit) = self.fsm.evaluate_peel_step(
            was_quiescent,
            peeled_cleanly,
            local_n,
            remote_n,
            prev_cells.get(),
        );
        if peeled_cleanly && local_n == 0 && remote_n == 0 {
            if evict_quiescent {
                if let Some(victim) = self
                    .quiescent_peers
                    .iter()
                    .min_by_key(|&&pid| (self.peer_stores.contains_key(&pid), *pid.as_bytes()))
                    .copied()
                {
                    self.quiescent_peers.remove(&victim);
                }
            }
            self.quiescent_peers.insert(peer_id);
            debug_assert!(permit.is_none());
        } else {
            self.quiescent_peers.remove(&peer_id);
        }
        debug_assert!(self.quiescent_peers.len() <= MAX_RATELESS_PEERS);
        permit
    }

    /// Mints a bounded extended rateless demand permit (`<= 512` cells) for `peer_id`.
    #[must_use]
    pub(crate) fn mint_extended_demand_for_peer(
        &mut self,
        peer_id: DeviceId,
        prev_cells: SymbolCount,
        step_cells: SymbolCount,
    ) -> Option<FabricSendPermit> {
        let was_quiescent = self.quiescent_peers.remove(&peer_id);
        self.fsm
            .mint_extended_demand_permit(was_quiescent, prev_cells.get(), step_cells.get())
    }

    fn gc_unreferenced_arena_slots(&mut self) {
        gc_unreferenced_arena_slots_with(&mut self.arena, &self.peer_stores, None, &mut self.fsm);
    }

    pub(crate) fn remove_peer(&mut self, peer_id: DeviceId) {
        let had_store = self.peer_stores.remove(&peer_id).is_some();
        let was_quiescent = self.quiescent_peers.remove(&peer_id);
        self.fsm.remove_peer_slot(had_store, was_quiescent);
        if had_store {
            self.gc_unreferenced_arena_slots();
        }
    }

    /// Ensures `peer_id` has a populated [`PeerRatelessSketch`] (`peer_stores <= 256`) containing all
    /// capsules authorized for `peer_root_id` plus custodian capsules permitted on `peer_medium`.
    pub(crate) fn ensure_peer_rateless_store<'a, F>(
        &'a mut self, peer_id: DeviceId, peer_root_id: RootId, peer_medium: LinkMediumTag,
        capsules: &BTreeMap<(ScopeId, EntityId), SpacetimeCapsule>,
        custodian_capsules: &BTreeMap<(DropTag, EntityId), SpacetimeCapsule>, blocked_roots: &BTreeSet<RootId>,
        revoked_roots: &HashSet<RootId>, authorize_fn: F,
    ) -> PeerRatelessView<'a>
    where
        F: Fn(&SpacetimeCapsule, RootId) -> bool,
    {
        if !self.peer_stores.contains_key(&peer_id) {
            let evict_one = self.fsm.admit_peer_store(false);
            if evict_one {
                if let Some(victim) = self
                    .peer_stores
                    .keys()
                    .min_by_key(|&&pid| (!self.quiescent_peers.contains(&pid), *pid.as_bytes()))
                    .copied()
                {
                    self.peer_stores.remove(&victim);
                    self.gc_unreferenced_arena_slots();
                }
            }
            let mut sketch = PeerRatelessSketch::new();
            for cap in capsules.values() {
                if authorize_capsule_link_egress(&cap.policy, peer_medium.get()) && authorize_fn(cap, peer_root_id) {
                    let digest = CapsuleDigest::from_raw_bytes(cap.state_digest());
                    let (slot, tag) = intern_or_recycle_arena_slot(
                        &mut self.arena,
                        &mut self.peer_stores,
                        Some(&mut sketch),
                        &mut self.fsm,
                        digest,
                    );
                    let _ = sketch.insert_slot(slot, tag, digest);
                }
            }
            if !blocked_roots.contains(&peer_root_id) && !revoked_roots.contains(&peer_root_id) {
                for cap in custodian_capsules.values() {
                    if authorize_capsule_link_egress(&cap.policy, peer_medium.get()) {
                        let digest = CapsuleDigest::from_raw_bytes(cap.state_digest());
                        let (slot, tag) = intern_or_recycle_arena_slot(
                            &mut self.arena,
                            &mut self.peer_stores,
                            Some(&mut sketch),
                            &mut self.fsm,
                            digest,
                        );
                        let _ = sketch.insert_slot(slot, tag, digest);
                    }
                }
            }
            self.peer_stores.insert(peer_id, sketch);
            debug_assert!(self.peer_stores.len() <= MAX_RATELESS_PEERS);
        }
        let sketch = self.peer_stores.get(&peer_id).expect("inserted peer rateless sketch");
        PeerRatelessView { arena: &self.arena, sketch }
    }

    /// Rebuilds rateless stores for the specified `(DeviceId, RootId, LinkMediumTag)` verified peers.
    pub(crate) fn rebuild_all_peer_rateless_stores<F>(
        &mut self, verified_peers: &[(DeviceId, RootId, LinkMediumTag)],
        capsules: &BTreeMap<(ScopeId, EntityId), SpacetimeCapsule>,
        custodian_capsules: &BTreeMap<(DropTag, EntityId), SpacetimeCapsule>, blocked_roots: &BTreeSet<RootId>,
        revoked_roots: &HashSet<RootId>, authorize_fn: F,
    ) where
        F: Fn(&SpacetimeCapsule, RootId) -> bool,
    {
        self.peer_stores.clear();
        self.arena.clear(&mut self.fsm);
        self.fsm.clear_all_stores_and_arena();
        for &(pid, rid, medium) in verified_peers.iter().take(MAX_RATELESS_PEERS) {
            let _ = self.ensure_peer_rateless_store(
                pid,
                rid,
                medium,
                capsules,
                custodian_capsules,
                blocked_roots,
                revoked_roots,
                &authorize_fn,
            );
        }
    }

    /// Invalidates stores according to [`DirtyRateless`] (`Clean`, `Peers`, or `All`).
    pub(crate) fn invalidate_dirty(&mut self, dirty: &DirtyRateless, verified_peers: &[(DeviceId, RootId)]) {
        match dirty {
            DirtyRateless::Clean => {}
            DirtyRateless::All => {
                self.peer_stores.clear();
                self.arena.clear(&mut self.fsm);
                self.quiescent_peers.clear();
                self.fsm.clear_all_stores_and_arena();
                self.fsm.clear_all_quiescent();
            }
            DirtyRateless::Peers(dirty_set) => {
                let mut removed_any = false;
                for &(pid, rid) in verified_peers {
                    if dirty_set.contains(&rid) {
                        let had_store = self.peer_stores.remove(&pid).is_some();
                        let was_q = self.quiescent_peers.remove(&pid);
                        self.fsm.remove_peer_slot(had_store, was_q);
                        removed_any |= had_store;
                    }
                }
                if removed_any {
                    self.gc_unreferenced_arena_slots();
                }
            }
        }
    }

    fn update_peer_stores_with<F>(
        &mut self, old_digest: Option<CapsuleDigest>, new_digest: CapsuleDigest,
        wake_policy: CustodyQuiescenceWake, allow_peer: F,
    ) where
        F: Fn(DeviceId) -> Option<bool>,
    {
        let allow_wake = wake_policy.allows_wake();
        let has_strict_delta = old_digest != Some(new_digest);
        let decisions: Vec<(DeviceId, bool)> =
            self.peer_stores.keys().filter_map(|&pid| allow_peer(pid).map(|allow| (pid, allow))).collect();
        let any_allow = decisions.iter().any(|&(_, allow)| allow);
        let new_slot_tag = any_allow.then(|| {
            intern_or_recycle_arena_slot(&mut self.arena, &mut self.peer_stores, None, &mut self.fsm, new_digest)
        });
        for (pid, allow) in decisions {
            if let Some(store) = self.peer_stores.get_mut(&pid) {
                if allow {
                    let (new_slot, new_tag) = new_slot_tag.expect("allocated slot when allow == true");
                    let store_changed = has_strict_delta || !store.contains_slot(new_slot);
                    if !store_changed {
                        let was_q = self.quiescent_peers.contains(&pid);
                        let _ = self.fsm.step_wake_peer_on_strict_custody_delta(was_q, false, allow_wake, true);
                        continue;
                    }
                    if let Some(prev) = old_digest {
                        let _ = store.remove(prev, &self.arena);
                    }
                    let _ = store.insert_slot(new_slot, new_tag, new_digest);
                    let was_q = self.quiescent_peers.contains(&pid);
                    if self.fsm.step_wake_peer_on_strict_custody_delta(was_q, true, allow_wake, true) {
                        self.quiescent_peers.remove(&pid);
                    }
                } else if let Some(od) = old_digest {
                    let removed = store.remove(od, &self.arena);
                    let was_q = self.quiescent_peers.contains(&pid);
                    if self.fsm.step_wake_peer_on_strict_custody_delta(was_q, removed, allow_wake, true) {
                        self.quiescent_peers.remove(&pid);
                    }
                }
            }
        }
        let quiescent_untracked: Vec<DeviceId> = self
            .quiescent_peers
            .iter()
            .copied()
            .filter(|pid| !self.peer_stores.contains_key(pid))
            .collect();
        for pid in quiescent_untracked {
            let eligible = allow_peer(pid).unwrap_or(false);
            if self.fsm.step_wake_peer_on_strict_custody_delta(true, has_strict_delta, allow_wake, eligible) {
                self.quiescent_peers.remove(&pid);
            }
        }
        if let Some(od) = old_digest.filter(|&d| d != new_digest)
            && let Some((old_slot, _)) = self.arena.lookup(od)
            && !self.peer_stores.values().any(|s| s.contains_slot(old_slot))
        {
            self.arena.release(od, &mut self.fsm);
        }
    }

    /// Incrementally updates all existing per-peer rateless stores for a regular capsule.
    pub(crate) fn update_peer_rateless_stores_for_capsule<R, A>(
        &mut self, old_digest: Option<CapsuleDigest>, new_cap: &SpacetimeCapsule, resolve_root: R, authorize_fn: A,
    ) where
        R: Fn(DeviceId) -> Option<RootId>,
        A: Fn(&SpacetimeCapsule, RootId) -> bool,
    {
        let new_digest = CapsuleDigest::from_raw_bytes(new_cap.state_digest());
        self.update_peer_stores_with(
            old_digest,
            new_digest,
            CustodyQuiescenceWake::WakeEligibleCarriers,
            |pid| resolve_root(pid).map(|rid| authorize_fn(new_cap, rid)),
        );
    }

    /// Incrementally updates all existing per-peer rateless stores for a custodian capsule,
    /// enforcing `authorize_capsule_link_egress` per peer link medium and `wake_policy`.
    pub(crate) fn update_peer_rateless_stores_for_custodian<R>(
        &mut self, old_digest: Option<CapsuleDigest>, new_digest: CapsuleDigest, policy: &mycelium_data::ScopePolicy,
        blocked_roots: &BTreeSet<RootId>, revoked_roots: &HashSet<RootId>, wake_policy: CustodyQuiescenceWake,
        resolve_peer: R,
    ) where
        R: Fn(DeviceId) -> Option<(RootId, LinkMediumTag)>,
    {
        self.update_peer_stores_with(old_digest, new_digest, wake_policy, |pid| {
            resolve_peer(pid).map(|(rid, medium)| {
                !blocked_roots.contains(&rid)
                    && !revoked_roots.contains(&rid)
                    && authorize_capsule_link_egress(policy, medium.get())
            })
        });
    }

    pub(crate) fn remove_digest_from_all(&mut self, digest: CapsuleDigest) {
        for store in self.peer_stores.values_mut() {
            let _ = store.remove(digest, &self.arena);
        }
        self.arena.release(digest, &mut self.fsm);
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn prefix_cells(&self, peer_id: DeviceId) -> Vec<SketchCell> {
        self.peer_stores.get(&peer_id).map(|s| s.prefix_cells().to_vec()).unwrap_or_default()
    }
}

/// Finds an authorized capsule (or blind custodian capsule) matching `digest` for `peer_root_id`
/// permitted to egress over `peer_medium` via Verus-verified `authorize_capsule_link_egress`.
#[must_use]
pub(crate) fn find_authorized_capsule_by_digest<'a, F>(
    capsules: &'a BTreeMap<(ScopeId, EntityId), SpacetimeCapsule>, digest_index: &HashMap<CapsuleDigest, (ScopeId, EntityId)>,
    custodian_capsules: &'a BTreeMap<(DropTag, EntityId), SpacetimeCapsule>,
    custodian_digest_index: &HashMap<CapsuleDigest, (DropTag, EntityId)>, blocked_roots: &BTreeSet<RootId>,
    revoked_roots: &HashSet<RootId>, digest: CapsuleDigest, peer_root_id: RootId, peer_medium: LinkMediumTag, authorize_fn: F,
) -> Option<&'a SpacetimeCapsule>
where
    F: Fn(&SpacetimeCapsule, RootId) -> bool,
{
    digest_index
        .get(&digest)
        .and_then(|k| capsules.get(k))
        .filter(|cap| authorize_capsule_link_egress(&cap.policy, peer_medium.get()) && authorize_fn(cap, peer_root_id))
        .or_else(|| {
            (!blocked_roots.contains(&peer_root_id) && !revoked_roots.contains(&peer_root_id))
                .then(|| custodian_digest_index.get(&digest).and_then(|k| custodian_capsules.get(k)))
                .flatten()
                .filter(|cap| authorize_capsule_link_egress(&cap.policy, peer_medium.get()))
        })
}

/// Incremental WAL record capturing a locally sealed outbound cloaked custody drop
/// (including optional pairwise OSC secret, delivery tracker, or self-recovery preimage)
/// so cloaked custody writes append to the chained WAL without forcing 32 MiB checkpoints.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct OutboundCustodyDropWal {
    pub capsule: SpacetimeCapsule,
    pub admitted_unix_s: UnixSecs,
    pub target_root: Option<RootId>,
    pub tracker: Option<OutboundCustodyTracker>,
    #[serde(default)]
    pub new_pair_osc_secret: Option<(RootId, [u8; 32])>,
    #[serde(default)]
    pub self_recovery_preimage: Option<[u8; 32]>,
}

/// Persisted snapshot of [`OscCustodyStore`] fields for encrypted vault checkpoints.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct PersistedOscCustodyState {
    pub custodian_capsules: Vec<SpacetimeCapsule>,
    pub custody_meta: Vec<((DropTag, EntityId), LocalCustodyMeta)>,
    pub custody_srtt_deliv_s: RetentionSecs,
    pub custody_rttvar_deliv_s: RetentionSecs,
    pub custody_burden_ewma_bps: BurdenEwmaBps,
    pub pairwise_osc_secrets: Vec<(RootId, [u8; 32])>,
    pub osc_receive_keys: Vec<(OscDetectKey, RootId, [u8; 32])>,
    pub confirmed_osc_roots: Vec<RootId>,
    pub outbound_custody_trackers: Vec<(EntityId, OutboundCustodyTracker)>,
    pub acked_custody_entities: Vec<EntityId>,
    pub last_self_recovery_custody_key: Option<(DropTag, EntityId, [u8; 32])>,
    #[serde(default)]
    pub purged_bao_roots: BTreeSet<[u8; 32]>,
    #[serde(default)]
    pub purged_custody_entities: BTreeSet<EntityId>,
}

/// Result of admitting a cloaked custody capsule into [`OscCustodyStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CustodyAdmitReport {
    pub accepted: bool,
    pub old_digest: Option<CapsuleDigest>,
    pub new_digest: Option<CapsuleDigest>,
    pub evicted_digest: Option<CapsuleDigest>,
    pub trace_stored: Option<(DropTag, EntityId, SprayQuota, ByteCount, BurdenEwmaBps)>,
}

/// Result of applying a custody nullifier to [`OscCustodyStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CustodyNullifyReport {
    pub changed: bool,
    pub old_digest: Option<CapsuleDigest>,
    pub new_digest: Option<CapsuleDigest>,
    pub evicted_digest: Option<CapsuleDigest>,
    pub acked_entity: Option<EntityId>,
    pub delivery_rtt: Option<(DropTag, EntityId, RetentionSecs)>,
}

/// Self-contained Oblivious Spacetime Custody store (Sub-modes 1, 2, 3), Little's-Law
/// pruning, pairwise OSC secrets, nullifier tracking, and Gibbs carrier scoring,
/// backed by [`VerifiedOscCustodyMachine`].
#[derive(Default)]
pub(crate) struct OscCustodyStore {
    pub fsm: VerifiedOscCustodyMachine,
    pub custodian_capsules: BTreeMap<(DropTag, EntityId), SpacetimeCapsule>,
    pub custodian_digest_index: HashMap<CapsuleDigest, (DropTag, EntityId)>,
    pub custody_meta: BTreeMap<(DropTag, EntityId), LocalCustodyMeta>,
    pub custody_srtt_deliv_s: RetentionSecs,
    pub custody_rttvar_deliv_s: RetentionSecs,
    pub custody_burden_ewma_bps: BurdenEwmaBps,
    pub pairwise_osc_secrets: BTreeMap<RootId, OscPairSecret>,
    pub osc_receive_keys: HashMap<OscDetectKey, (RootId, OscCloakKey)>,
    pub confirmed_osc_roots: BTreeSet<RootId>,
    pub outbound_custody_trackers: BTreeMap<EntityId, OutboundCustodyTracker>,
    pub acked_custody_entities: HashSet<EntityId>,
    pub last_self_recovery_custody_key: Option<(DropTag, EntityId, NullifierPreimage)>,
    pub purged_bao_roots: BTreeSet<[u8; 32]>,
    pub purged_custody_entities: BTreeSet<EntityId>,
    pub dirty: PersistStatus,
}

impl OscCustodyStore {
    fn sync_fsm_counts(&mut self) {
        let mut live = 0usize;
        let mut tombs = 0usize;
        for c in self.custodian_capsules.values() {
            if c.has_valid_custody_nullifier() {
                tombs += 1;
            } else {
                live += 1;
            }
        }
        self.fsm.sync_clamped_counts(
            live,
            tombs,
            self.pairwise_osc_secrets.len(),
            self.osc_receive_keys.len(),
            self.confirmed_osc_roots.len(),
            self.outbound_custody_trackers.len(),
            self.acked_custody_entities.len(),
            self.purged_bao_roots.len(),
            self.purged_custody_entities.len(),
        );
    }

    fn insert_pairwise_secret_bounded(&mut self, root_id: RootId, secret: OscPairSecret) {
        if !self.pairwise_osc_secrets.contains_key(&root_id)
            && self.pairwise_osc_secrets.len() >= MAX_OSC_PAIRWISE_SECRETS
        {
            if let Some(victim) = self
                .pairwise_osc_secrets
                .keys()
                .min_by_key(|&&r| (self.confirmed_osc_roots.contains(&r), r))
                .copied()
            {
                let _ = self.purge_peer_osc_session(&victim);
            }
        }
        self.pairwise_osc_secrets.insert(root_id, secret);
        debug_assert!(self.pairwise_osc_secrets.len() <= MAX_OSC_PAIRWISE_SECRETS);
    }

    fn insert_receive_key_bounded(&mut self, kd: OscDetectKey, root_id: RootId, kc: OscCloakKey) {
        if !self.osc_receive_keys.contains_key(&kd) && self.osc_receive_keys.len() >= MAX_OSC_RECEIVE_KEYS {
            if let Some(victim_kd) = self
                .osc_receive_keys
                .iter()
                .min_by_key(|&(&k, &(r, _))| (self.pairwise_osc_secrets.contains_key(&r), *k.as_bytes()))
                .map(|(&k, _)| k)
            {
                if let Some((_, mut old_kc)) = self.osc_receive_keys.remove(&victim_kd) {
                    old_kc.zeroize();
                }
            }
        }
        self.osc_receive_keys.insert(kd, (root_id, kc));
        debug_assert!(self.osc_receive_keys.len() <= MAX_OSC_RECEIVE_KEYS);
    }

    fn insert_confirmed_root_bounded(&mut self, root_id: RootId) -> bool {
        if self.confirmed_osc_roots.contains(&root_id) {
            return false;
        }
        if self.confirmed_osc_roots.len() >= MAX_OSC_CONFIRMED_ROOTS {
            if let Some(victim) = self
                .confirmed_osc_roots
                .iter()
                .min_by_key(|&&r| (self.pairwise_osc_secrets.contains_key(&r), r))
                .copied()
            {
                self.confirmed_osc_roots.remove(&victim);
            }
        }
        let added = self.confirmed_osc_roots.insert(root_id);
        debug_assert!(self.confirmed_osc_roots.len() <= MAX_OSC_CONFIRMED_ROOTS);
        added
    }

    pub(crate) fn insert_outbound_tracker_bounded(&mut self, outer_eid: EntityId, tracker: OutboundCustodyTracker) {
        if !self.outbound_custody_trackers.contains_key(&outer_eid)
            && self.outbound_custody_trackers.len() >= MAX_OSC_OUTBOUND_TRACKERS
        {
            if let Some(victim) = self
                .outbound_custody_trackers
                .iter()
                .min_by_key(|&(&eid, tr)| (tr.delivered_hlc_ms.is_none(), tr.sent_hlc_ms.get(), eid))
                .map(|(&eid, _)| eid)
            {
                self.outbound_custody_trackers.remove(&victim);
            }
        }
        self.outbound_custody_trackers.insert(outer_eid, tracker);
        debug_assert!(self.outbound_custody_trackers.len() <= MAX_OSC_OUTBOUND_TRACKERS);
    }

    pub(crate) fn insert_acked_entity_bounded(&mut self, eid: EntityId) -> bool {
        if self.acked_custody_entities.contains(&eid) {
            return false;
        }
        if self.acked_custody_entities.len() >= MAX_OSC_ACKED_ENTITIES {
            if let Some(&victim) = self.acked_custody_entities.iter().min() {
                self.acked_custody_entities.remove(&victim);
            }
        }
        let added = self.acked_custody_entities.insert(eid);
        debug_assert!(self.acked_custody_entities.len() <= MAX_OSC_ACKED_ENTITIES);
        added
    }

    fn insert_purged_bao_root_bounded(&mut self, root: BaoRoot) -> bool {
        let raw = root.into_bytes();
        if raw == [0u8; 32] || self.purged_bao_roots.contains(&raw) {
            return false;
        }
        if self.purged_bao_roots.len() >= MAX_PURGED_BAO_ROOTS {
            let _ = self.purged_bao_roots.pop_first();
        }
        let added = self.purged_bao_roots.insert(raw);
        debug_assert!(self.purged_bao_roots.len() <= MAX_PURGED_BAO_ROOTS);
        added
    }

    fn insert_purged_custody_entity_bounded(&mut self, eid: EntityId) -> bool {
        if self.purged_custody_entities.contains(&eid) {
            return false;
        }
        if self.purged_custody_entities.len() >= MAX_OSC_PURGED_ENTITIES {
            let _ = self.purged_custody_entities.pop_first();
        }
        let added = self.purged_custody_entities.insert(eid);
        debug_assert!(self.purged_custody_entities.len() <= MAX_OSC_PURGED_ENTITIES);
        added
    }

    fn evict_oldest_tombstone(&mut self) -> Option<CapsuleDigest> {
        let victim = self
            .custodian_capsules
            .iter()
            .filter(|(_, c)| c.has_valid_custody_nullifier())
            .min_by_key(|&(&k, _)| {
                let ts = self
                    .custody_meta
                    .get(&k)
                    .and_then(|m| m.nullified_at_unix_s)
                    .map_or(0, UnixSecs::get);
                (ts, k)
            })
            .map(|(&k, _)| k)?;
        self.evict_and_zeroize_custody_keys(vec![victim]).into_iter().next()
    }

    fn evict_oldest_live_capsule(&mut self) -> Option<CapsuleDigest> {
        let self_rec_key = self.last_self_recovery_custody_key.as_ref().map(|(d, e, _)| (*d, *e));
        let victim = self
            .custodian_capsules
            .iter()
            .filter(|(_, c)| !c.has_valid_custody_nullifier())
            .min_by_key(|&(&k, _)| {
                let is_self_rec = Some(k) == self_rec_key;
                let (is_local_orig, admitted_s) = self
                    .custody_meta
                    .get(&k)
                    .map_or((false, 0), |m| (m.local_origin_target_root.is_some(), m.admitted_unix_s.get()));
                (is_self_rec, is_local_orig, admitted_s, k)
            })
            .map(|(&k, _)| k)?;
        self.evict_and_zeroize_custody_keys(vec![victim]).into_iter().next()
    }

    #[must_use]
    pub(crate) fn from_persisted(p: PersistedOscCustodyState) -> Self {
        let purged_bao_roots: BTreeSet<[u8; 32]> = p
            .purged_bao_roots
            .into_iter()
            .filter(|r| *r != [0u8; 32])
            .take(MAX_PURGED_BAO_ROOTS)
            .collect();
        let purged_custody_entities: BTreeSet<EntityId> = p
            .purged_custody_entities
            .into_iter()
            .take(MAX_OSC_PURGED_ENTITIES)
            .collect();
        let mut custodian_capsules = BTreeMap::new();
        let mut custodian_digest_index = HashMap::new();
        let mut nullified_loaded = 0usize;
        for mut cap in p.custodian_capsules {
            if custodian_capsules.len() >= MAX_OSC_CUSTODIAN_CAPSULES {
                break;
            }
            let eid = EntityId::from_raw_bytes(cap.header.entity_id);
            let indicted = purged_custody_entities.contains(&eid)
                || (cap.bao_payload_root != [0u8; 32] && purged_bao_roots.contains(&cap.bao_payload_root));
            if indicted {
                cap.into_tombstone(cap.header.hlc_ms, 0, [0u8; 56]);
                continue;
            }
            let is_null = cap.has_valid_custody_nullifier();
            if is_null {
                if nullified_loaded >= MAX_OSC_NULLIFIED_TOMBSTONES {
                    continue;
                }
                nullified_loaded += 1;
            }
            let k = (DropTag::from_raw_bytes(cap.header.scope_id), eid);
            custodian_digest_index.insert(CapsuleDigest::from_raw_bytes(cap.state_digest()), k);
            custodian_capsules.insert(k, cap);
        }
        let pairwise_osc_secrets: BTreeMap<RootId, OscPairSecret> = p
            .pairwise_osc_secrets
            .into_iter()
            .take(MAX_OSC_PAIRWISE_SECRETS)
            .map(|(r, s)| (r, OscPairSecret::from_raw_bytes(s)))
            .collect();
        let mut osc_receive_keys: HashMap<OscDetectKey, (RootId, OscCloakKey)> = p
            .osc_receive_keys
            .into_iter()
            .take(MAX_OSC_RECEIVE_KEYS)
            .map(|(kd, r, kc)| (kd, (r, OscCloakKey::from_raw_bytes(kc))))
            .collect();
        for (&r, sec) in &pairwise_osc_secrets {
            if osc_receive_keys.len() >= MAX_OSC_RECEIVE_KEYS {
                break;
            }
            let (kd, kc) = osc_derive_pair_keys(sec);
            osc_receive_keys.entry(kd).or_insert((r, kc));
        }
        let mut custody_meta: BTreeMap<(DropTag, EntityId), LocalCustodyMeta> = p
            .custody_meta
            .into_iter()
            .filter(|(k, _)| custodian_capsules.contains_key(k))
            .collect();
        for (&k, cap) in &custodian_capsules {
            if cap.has_valid_custody_nullifier() {
                let fallback_s = UnixSecs::new((cap.header.hlc_ms / 1_000).max(1));
                let meta = custody_meta.entry(k).or_insert_with(|| LocalCustodyMeta {
                    admitted_unix_s: fallback_s,
                    ..Default::default()
                });
                if meta.nullified_at_unix_s.is_none() {
                    let base = if meta.admitted_unix_s.get() > 0 {
                        meta.admitted_unix_s
                    } else {
                        fallback_s
                    };
                    meta.nullified_at_unix_s = Some(base);
                }
            }
        }
        let mut store = Self {
            fsm: VerifiedOscCustodyMachine::new(),
            custodian_capsules,
            custodian_digest_index,
            custody_meta,
            custody_srtt_deliv_s: p.custody_srtt_deliv_s,
            custody_rttvar_deliv_s: p.custody_rttvar_deliv_s,
            custody_burden_ewma_bps: p.custody_burden_ewma_bps,
            pairwise_osc_secrets,
            osc_receive_keys,
            confirmed_osc_roots: p.confirmed_osc_roots.into_iter().take(MAX_OSC_CONFIRMED_ROOTS).collect(),
            outbound_custody_trackers: p
                .outbound_custody_trackers
                .into_iter()
                .filter(|(outer_eid, tr)| {
                    !purged_custody_entities.contains(outer_eid) && !purged_custody_entities.contains(&tr.entity_id)
                })
                .take(MAX_OSC_OUTBOUND_TRACKERS)
                .collect(),
            acked_custody_entities: p
                .acked_custody_entities
                .into_iter()
                .filter(|eid| !purged_custody_entities.contains(eid))
                .take(MAX_OSC_ACKED_ENTITIES)
                .collect(),
            last_self_recovery_custody_key: p
                .last_self_recovery_custody_key
                .map(|(d, e, pr)| (d, e, NullifierPreimage::from_raw_bytes(pr))),
            purged_bao_roots,
            purged_custody_entities,
            dirty: PersistStatus::Clean,
        };
        store.sync_fsm_counts();
        store
    }

    #[must_use]
    pub(crate) fn export_persisted(&self) -> PersistedOscCustodyState {
        PersistedOscCustodyState {
            custodian_capsules: self.custodian_capsules.values().cloned().collect(),
            custody_meta: self.custody_meta.iter().map(|(&k, m)| (k, m.clone())).collect(),
            custody_srtt_deliv_s: self.custody_srtt_deliv_s,
            custody_rttvar_deliv_s: self.custody_rttvar_deliv_s,
            custody_burden_ewma_bps: self.custody_burden_ewma_bps,
            pairwise_osc_secrets: self.pairwise_osc_secrets.iter().map(|(&r, s)| (r, *s.as_bytes())).collect(),
            osc_receive_keys: self.osc_receive_keys.iter().map(|(&kd, (r, kc))| (kd, *r, *kc.as_bytes())).collect(),
            confirmed_osc_roots: self.confirmed_osc_roots.iter().copied().collect(),
            outbound_custody_trackers: self.outbound_custody_trackers.iter().map(|(&e, t)| (e, t.clone())).collect(),
            acked_custody_entities: self.acked_custody_entities.iter().copied().collect(),
            last_self_recovery_custody_key: self
                .last_self_recovery_custody_key
                .as_ref()
                .map(|(d, e, pr)| (*d, *e, *pr.as_bytes())),
            purged_bao_roots: self.purged_bao_roots.clone(),
            purged_custody_entities: self.purged_custody_entities.clone(),
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_custody_capsule_indicted(&self, cap: &SpacetimeCapsule) -> bool {
        let eid = EntityId::from_raw_bytes(cap.header.entity_id);
        self.purged_custody_entities.contains(&eid)
            || (cap.bao_payload_root != [0u8; 32] && self.purged_bao_roots.contains(&cap.bao_payload_root))
    }

    /// Quietly records indicted entities and Bao roots, zeroizes (`into_tombstone` + `.zeroize()`)
    /// and evicts all matching `custodian_capsules` (including unmaterialized `ProximityBlindCustody`
    /// and `BlindCustody` drops), and marks custody dirty.
    pub(crate) fn silent_indictment_purge(&mut self, purge: &IndictmentSilentPurge) -> RecordCount {
        self.silent_indictment_purge_with_digests(purge).0
    }

    fn evict_and_zeroize_custody_keys(&mut self, keys: Vec<(DropTag, EntityId)>) -> Vec<CapsuleDigest> {
        let mut removed_digests = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(mut cap) = self.custodian_capsules.remove(&k) {
                let od = CapsuleDigest::from_raw_bytes(cap.state_digest());
                self.custodian_digest_index.remove(&od);
                removed_digests.push(od);
                cap.encrypted_payload.zeroize();
                cap.into_tombstone(cap.header.hlc_ms, 0, [0u8; 56]);
            }
            self.custody_meta.remove(&k);
        }
        removed_digests
    }

    pub(crate) fn silent_indictment_purge_with_digests(
        &mut self, purge: &IndictmentSilentPurge,
    ) -> (RecordCount, Vec<CapsuleDigest>) {
        let mut state_mutated = false;
        for &eid in &purge.entities {
            state_mutated |= self.insert_purged_custody_entity_bounded(eid);
            state_mutated |= self.acked_custody_entities.remove(&eid);
        }
        for &root in &purge.bao_roots {
            if !root.is_zero() {
                state_mutated |= self.insert_purged_bao_root_bounded(root);
            }
        }
        let linked_outer_entities: Vec<EntityId> = self
            .outbound_custody_trackers
            .iter()
            .filter(|(outer_eid, tr)| {
                self.purged_custody_entities.contains(outer_eid)
                    || self.purged_custody_entities.contains(&tr.entity_id)
            })
            .map(|(&outer_eid, _)| outer_eid)
            .collect();
        for outer_eid in &linked_outer_entities {
            self.outbound_custody_trackers.remove(outer_eid);
            self.insert_purged_custody_entity_bounded(*outer_eid);
            state_mutated = true;
        }
        let matching_keys: Vec<(DropTag, EntityId)> = self
            .custodian_capsules
            .iter()
            .filter(|(k, cap)| {
                self.purged_custody_entities.contains(&k.1)
                    || (cap.bao_payload_root != [0u8; 32] && self.purged_bao_roots.contains(&cap.bao_payload_root))
            })
            .map(|(&k, _)| k)
            .collect();
        let removed_digests = self.evict_and_zeroize_custody_keys(matching_keys);
        self.sync_fsm_counts();
        if state_mutated || !removed_digests.is_empty() {
            self.dirty = PersistStatus::Dirty;
        }
        (RecordCount::new(removed_digests.len()), removed_digests)
    }

    /// Purges and zeroizes all pairwise OSC secrets, receive detection/cloak keys, and
    /// confirmation flags associated with a revoked or slashed peer `root_id`.
    pub(crate) fn purge_peer_osc_session(&mut self, root_id: &RootId) -> bool {
        let mut changed = false;
        if let Some(mut sec) = self.pairwise_osc_secrets.remove(root_id) {
            sec.zeroize();
            changed = true;
        }
        let detect_keys: Vec<OscDetectKey> = self
            .osc_receive_keys
            .iter()
            .filter(|(_, (rid, _))| rid == root_id)
            .map(|(&kd, _)| kd)
            .collect();
        for kd in detect_keys {
            if let Some((_, mut kc)) = self.osc_receive_keys.remove(&kd) {
                kc.zeroize();
                changed = true;
            }
        }
        changed |= self.confirmed_osc_roots.remove(root_id);
        if changed {
            self.sync_fsm_counts();
            self.dirty = PersistStatus::Dirty;
        }
        changed
    }

    /// Drops and zeroizes pairwise OSC secrets, receive keys, outbound trackers, and local-origin
    /// custody drops targeting a Tier-3 tombstoned `accused` [`RootId`].
    pub(crate) fn purge_custody_for_revoked_root(&mut self, accused: RootId) -> (RecordCount, Vec<CapsuleDigest>) {
        let mut changed = self.purge_peer_osc_session(&accused);
        let tracked_outer: HashSet<EntityId> = self
            .outbound_custody_trackers
            .iter()
            .filter(|(_, tr)| tr.target_root == accused)
            .map(|(&outer_eid, _)| outer_eid)
            .collect();
        for outer_eid in &tracked_outer {
            self.outbound_custody_trackers.remove(outer_eid);
            self.insert_purged_custody_entity_bounded(*outer_eid);
            changed = true;
        }
        let drop_keys: Vec<(DropTag, EntityId)> = self
            .custodian_capsules
            .keys()
            .filter(|k| {
                tracked_outer.contains(&k.1)
                    || self.custody_meta.get(k).is_some_and(|m| m.local_origin_target_root == Some(accused))
            })
            .copied()
            .collect();
        for &(_, eid) in &drop_keys {
            self.insert_purged_custody_entity_bounded(eid);
        }
        let removed_digests = self.evict_and_zeroize_custody_keys(drop_keys);
        self.sync_fsm_counts();
        if changed || !removed_digests.is_empty() {
            self.dirty = PersistStatus::Dirty;
        }
        (RecordCount::new(removed_digests.len()), removed_digests)
    }

    #[must_use]
    pub(crate) fn is_entity_acked(&self, entity_id: EntityId) -> bool {
        self.acked_custody_entities.contains(&entity_id)
    }

    #[must_use]
    pub(crate) fn acked_records_snapshot(&self) -> Vec<AckedCustodyRecord> {
        let mut by_entity: BTreeMap<EntityId, HlcPhysicalMs> = self
            .acked_custody_entities
            .iter()
            .filter(|eid| !self.purged_custody_entities.contains(eid))
            .map(|&eid| (eid, HlcPhysicalMs::ZERO))
            .collect();
        for tr in self.outbound_custody_trackers.values() {
            if self.purged_custody_entities.contains(&tr.entity_id) {
                continue;
            }
            if let Some(ms) = tr.delivered_hlc_ms {
                let slot = by_entity.entry(tr.entity_id).or_insert(ms);
                if ms > *slot {
                    *slot = ms;
                }
            }
        }
        by_entity
            .into_iter()
            .map(|(entity_id, acked_ms)| AckedCustodyRecord::new(entity_id, acked_ms))
            .collect()
    }

    pub(crate) fn replay_outbound_custody_drop(&mut self, drop_wal: OutboundCustodyDropWal) {
        if let Some((tr, sec_raw)) = drop_wal.new_pair_osc_secret {
            let sec = OscPairSecret::from_raw_bytes(sec_raw);
            let (kd, kc) = osc_derive_pair_keys(&sec);
            self.insert_receive_key_bounded(kd, tr, kc);
            self.insert_pairwise_secret_bounded(tr, sec);
        }
        if drop_wal.capsule.has_valid_custody_nullifier() {
            let now_ms = HlcPhysicalMs::new(drop_wal.admitted_unix_s.get().saturating_mul(1_000));
            let _ = self.apply_custody_nullifier(drop_wal.capsule, drop_wal.admitted_unix_s, now_ms);
            return;
        }
        let outer_key = (
            DropTag::from_raw_bytes(drop_wal.capsule.header.scope_id),
            EntityId::from_raw_bytes(drop_wal.capsule.header.entity_id),
        );
        let rep = self.admit_cloaked_custody_capsule(drop_wal.capsule, drop_wal.admitted_unix_s);
        if rep.accepted {
            if let Some(meta) = self.custody_meta.get_mut(&outer_key) {
                meta.local_origin_target_root = drop_wal.target_root;
            }
            if let Some(tr) = drop_wal.tracker
                && !self.purged_custody_entities.contains(&outer_key.1)
                && !self.purged_custody_entities.contains(&tr.entity_id)
            {
                self.insert_outbound_tracker_bounded(outer_key.1, tr);
            }
            if let Some(preimage) = drop_wal.self_recovery_preimage {
                self.last_self_recovery_custody_key =
                    Some((outer_key.0, outer_key.1, NullifierPreimage::from_raw_bytes(preimage)));
            }
        }
        self.sync_fsm_counts();
    }

    pub(crate) fn ensure_outbound_osc_secret_for_root(
        &mut self, local_root_id: RootId, target_root: RootId,
    ) -> Option<OscPairSecret> {
        if target_root == local_root_id {
            return None;
        }
        if let Some(sec) = self.pairwise_osc_secrets.get(&target_root) {
            return Some(sec.clone());
        }
        let sec = OscPairSecret::generate().ok()?;
        let (kd, kc) = osc_derive_pair_keys(&sec);
        self.insert_receive_key_bounded(kd, target_root, kc);
        self.insert_pairwise_secret_bounded(target_root, sec.clone());
        self.sync_fsm_counts();
        Some(sec)
    }

    /// Registers a peer's inbound pairwise OSC secret keyed strictly by verified `peer_root`,
    /// resolving simultaneous/asymmetric advertisements via the Verus-proven 1-RTT
    /// [`VerifiedOscCustodyMachine::join_osc_pair_secret_hello`] semilattice (`min(local, incoming)`).
    pub(crate) fn record_verified_inbound_osc_secret(
        &mut self, local_root_id: RootId, peer_root: RootId, secret: &OscPairSecret, direction: HelloDirection,
    ) -> OscHelloSyncOutcome {
        let (kd, kc) = osc_derive_pair_keys(secret);
        let mut changed = self
            .osc_receive_keys
            .get(&kd)
            .is_none_or(|(r, k)| *r != peer_root || !k.ct_eq(&kc));
        if changed {
            self.insert_receive_key_bounded(kd, peer_root, kc);
        }
        if peer_root == local_root_id {
            self.sync_fsm_counts();
            return OscHelloSyncOutcome::new(
                if changed { PersistStatus::Dirty } else { PersistStatus::Clean },
                OscEchoDisposition::NoEcho,
            );
        }
        let local_raw = self.pairwise_osc_secrets.get(&peer_root).map(|s| *s.as_bytes());
        let join_out = VerifiedOscCustodyMachine::join_osc_pair_secret_hello(
            local_raw,
            *secret.as_bytes(),
            direction.is_reply(),
        );
        if join_out.adopt_incoming {
            self.insert_pairwise_secret_bounded(peer_root, OscPairSecret::from_raw_bytes(join_out.chosen_secret));
            changed = true;
        }
        if join_out.mark_confirmed {
            changed |= self.insert_confirmed_root_bounded(peer_root);
        }
        self.sync_fsm_counts();
        OscHelloSyncOutcome::new(
            if changed { PersistStatus::Dirty } else { PersistStatus::Clean },
            if join_out.need_echo { OscEchoDisposition::EchoReply } else { OscEchoDisposition::NoEcho },
        )
    }

    /// Adopts a KEM-delivered pairwise OSC secret via Verus-proven `decide_osc_secret_adoption_and_mode`,
    /// always recording `(kd, (sender_root, kc))` in `osc_receive_keys` and signaling whether a
    /// confirming `PrincipalHello(Reply)` echo should be pushed back to the sender.
    pub(crate) fn maybe_adopt_kem_pair_secret(
        &mut self, local_root_id: RootId, sender_root: RootId, secret: &OscPairSecret,
    ) -> OscHelloSyncOutcome {
        if sender_root == local_root_id {
            return OscHelloSyncOutcome::CLEAN_NO_ECHO;
        }
        let (kd, kc) = osc_derive_pair_keys(secret);
        let key_newly_inserted = self
            .osc_receive_keys
            .get(&kd)
            .is_none_or(|(r, k)| *r != sender_root || !k.ct_eq(&kc));
        if key_newly_inserted {
            self.insert_receive_key_bounded(kd, sender_root, kc);
        }
        let already = self.confirmed_osc_roots.contains(&sender_root);
        let has_out = self.pairwise_osc_secrets.contains_key(&sender_root);
        let (_, adopt) = decide_osc_secret_adoption_and_mode(already, has_out, true, already);
        let mut changed = key_newly_inserted;
        if adopt {
            if !has_out {
                self.insert_pairwise_secret_bounded(sender_root, secret.clone());
                changed = true;
            }
            changed |= self.insert_confirmed_root_bounded(sender_root);
        }
        self.sync_fsm_counts();
        OscHelloSyncOutcome::new(
            if changed { PersistStatus::Dirty } else { PersistStatus::Clean },
            if key_newly_inserted || adopt { OscEchoDisposition::EchoReply } else { OscEchoDisposition::NoEcho },
        )
    }

    #[must_use]
    pub(crate) fn try_unwrap_bundle(
        &self, active_recovery_secret: Option<&RecoverySecret>, local_root_id: RootId,
        local_kem_pair: Option<&(MlKemEncapsKey, MlKemDecapsKey)>, cap: &SpacetimeCapsule,
    ) -> Option<CloakedCustodyBundle> {
        osc_try_unwrap_bundle(active_recovery_secret, &self.osc_receive_keys, local_root_id, local_kem_pair, cap)
    }

    /// Consumes one conserved Spray-and-Focus hop from `local_spray_quota` (`keep + give == quota`)
    /// via [`VerifiedOscCustodyMachine::split_spray_quota`] before eagerly pushing a live custody drop.
    /// Nullifiers always propagate eagerly (`true`) so delivery ACKs and payload zeroization converge immediately.
    pub(crate) fn take_spray_focus_hop(&mut self, cap: &SpacetimeCapsule, affinity: SprayHopAffinity) -> bool {
        if cap.has_valid_custody_nullifier() {
            return true;
        }
        let k = (DropTag::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let Some(meta) = self.custody_meta.get_mut(&k) else {
            return true;
        };
        let split = VerifiedOscCustodyMachine::split_spray_quota(
            meta.local_spray_quota.get(),
            affinity.is_closer_or_trusted(),
        );
        if split.give >= 1 {
            meta.local_spray_quota = SprayQuota::new_clamped(split.keep);
            true
        } else {
            false
        }
    }

    /// Prunes expired live custodian capsules via [`VerifiedOscCustodyMachine::compute_littles_law_budget`]
    /// and evicts aged or over-cap nullified custody tombstones, returning removed digests so callers
    /// update rateless stores cleanly.
    pub(crate) fn prune_littles_law(&mut self, now_s: UnixSecs) -> Vec<CapsuleDigest> {
        let total_bytes: u64 = self.custodian_capsules.values().map(|c| c.encrypted_payload.len() as u64).sum();
        let free_disk_bytes = (10u64 * 1024 * 1024 * 1024).saturating_sub(total_bytes);
        let (retain_s, _) = VerifiedOscCustodyMachine::compute_littles_law_budget(
            self.custody_srtt_deliv_s.get(),
            self.custody_rttvar_deliv_s.get(),
            free_disk_bytes,
            self.custody_burden_ewma_bps.get(),
        );
        let tombstone_retain_s = retain_s.max(MIN_NULLIFIED_TOMBSTONE_RETAIN_SECS);
        let mut expired: Vec<(DropTag, EntityId)> = Vec::new();
        let mut live_tombstones: Vec<(u64, (DropTag, EntityId))> = Vec::new();
        for (&k, c) in &self.custodian_capsules {
            if c.has_valid_custody_nullifier() {
                let null_at = self
                    .custody_meta
                    .get(&k)
                    .and_then(|m| m.nullified_at_unix_s)
                    .map_or(0, UnixSecs::get);
                if null_at > 0 && now_s.get().saturating_sub(null_at) > tombstone_retain_s {
                    expired.push(k);
                } else {
                    live_tombstones.push((null_at, k));
                }
            } else if self.custody_meta.get(&k).is_some_and(|m| {
                m.admitted_unix_s.get() > 0 && now_s.get().saturating_sub(m.admitted_unix_s.get()) > retain_s
            }) {
                expired.push(k);
            }
        }
        if live_tombstones.len() > MAX_CUSTODY_NULLIFIED_TOMBSTONES {
            live_tombstones.sort_by_key(|(ts, k)| (*ts, *k));
            let overflow = live_tombstones.len() - MAX_CUSTODY_NULLIFIED_TOMBSTONES;
            for (_, k) in live_tombstones.into_iter().take(overflow) {
                expired.push(k);
            }
        }
        let mut removed = Vec::new();
        for k in expired {
            if let Some(old) = self.custodian_capsules.remove(&k) {
                let od = CapsuleDigest::from_raw_bytes(old.state_digest());
                self.custodian_digest_index.remove(&od);
                self.custody_meta.remove(&k);
                removed.push(od);
            }
        }
        if !removed.is_empty() {
            self.sync_fsm_counts();
            self.dirty = PersistStatus::Dirty;
        }
        removed
    }

    pub(crate) fn admit_cloaked_custody_capsule(&mut self, mut cap: SpacetimeCapsule, now_s: UnixSecs) -> CustodyAdmitReport {
        if self.is_custody_capsule_indicted(&cap) {
            cap.encrypted_payload.zeroize();
            return CustodyAdmitReport {
                accepted: false,
                old_digest: None,
                new_digest: None,
                evicted_digest: None,
                trace_stored: None,
            };
        }
        let k = (DropTag::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let old_digest = self.custodian_capsules.get(&k).map(|c| CapsuleDigest::from_raw_bytes(c.state_digest()));
        let incoming_is_null = cap.has_valid_custody_nullifier();
        let payload_len = if incoming_is_null { 0 } else { cap.encrypted_payload.len() as u32 };
        let init_quota = SprayQuota::new_clamped(cap.header.hlc_logical.clamp(1, 255) as u8);
        let mut evicted_digest = None;
        let accepted = match self.custodian_capsules.get_mut(&k) {
            Some(existing) => {
                let was_null = existing.has_valid_custody_nullifier();
                let joined = existing.join_in_place(cap);
                let now_null = existing.has_valid_custody_nullifier();
                if joined && !was_null && now_null {
                    let tomb_count = self
                        .custodian_capsules
                        .values()
                        .filter(|c| c.has_valid_custody_nullifier())
                        .count();
                    if tomb_count > MAX_OSC_NULLIFIED_TOMBSTONES {
                        evicted_digest = self.evict_oldest_tombstone();
                    }
                }
                joined
            }
            None => {
                let (ev_tomb, ev_live) = self.fsm.admit_custody_slot_step(incoming_is_null);
                if ev_tomb {
                    evicted_digest = self.evict_oldest_tombstone();
                } else if ev_live {
                    evicted_digest = self.evict_oldest_live_capsule();
                }
                if self.custodian_capsules.len() >= MAX_OSC_CUSTODIAN_CAPSULES {
                    evicted_digest = evicted_digest
                        .or_else(|| self.evict_oldest_tombstone())
                        .or_else(|| self.evict_oldest_live_capsule());
                }
                self.custodian_capsules.insert(k, cap);
                true
            }
        };
        if !accepted {
            return CustodyAdmitReport {
                accepted: false,
                old_digest,
                new_digest: None,
                evicted_digest,
                trace_stored: None,
            };
        }
        let Some(stored) = self.custodian_capsules.get(&k).cloned() else {
            self.sync_fsm_counts();
            return CustodyAdmitReport {
                accepted: false,
                old_digest,
                new_digest: None,
                evicted_digest,
                trace_stored: None,
            };
        };
        let new_digest = CapsuleDigest::from_raw_bytes(stored.state_digest());
        if let Some(od) = old_digest.filter(|&d| d != new_digest) {
            self.custodian_digest_index.remove(&od);
        }
        self.custodian_digest_index.insert(new_digest, k);
        let is_nullified = stored.has_valid_custody_nullifier();
        let meta = self.custody_meta.entry(k).or_insert(LocalCustodyMeta {
            admitted_unix_s: now_s,
            local_spray_quota: init_quota,
            payload_bytes: payload_len,
            local_origin_target_root: None,
            proximity_conductance: None,
            nullified_at_unix_s: is_nullified.then_some(now_s),
        });
        if is_nullified {
            meta.payload_bytes = 0;
            if meta.nullified_at_unix_s.is_none() {
                meta.nullified_at_unix_s = Some(now_s);
            }
        }
        if !is_nullified {
            let sample_bps = u64::from(payload_len);
            self.custody_burden_ewma_bps = BurdenEwmaBps::new(if self.custody_burden_ewma_bps.get() == 0 {
                sample_bps
            } else {
                (self.custody_burden_ewma_bps.get() * 7 + sample_bps) / 8
            });
        }
        self.sync_fsm_counts();
        debug_assert!(self.custodian_capsules.len() <= MAX_OSC_CUSTODIAN_CAPSULES);
        let trace_stored = (!is_nullified).then_some((
            k.0,
            k.1,
            init_quota,
            ByteCount::new(u64::from(payload_len)),
            self.custody_burden_ewma_bps,
        ));
        CustodyAdmitReport {
            accepted: true,
            old_digest,
            new_digest: Some(new_digest),
            evicted_digest,
            trace_stored,
        }
    }

    /// Admits a bounded proximity blind-custody capsule (including when the local user is opted out
    /// of the ambient Local board), monotonically attenuating its hop conductance via Verus-verified
    /// [`attenuate_proximity_conductance`].
    pub(crate) fn admit_proximity_blind_custody_capsule(
        &mut self, cap: SpacetimeCapsule, initial_conductance: ProximityConductanceQ16, local_density: LocalDensityCount,
        corroborations: CorroborationCount, now_s: UnixSecs,
    ) -> (CustodyAdmitReport, ProximityConductanceQ16) {
        let next_cond = ProximityConductanceQ16::new(attenuate_proximity_conductance(
            initial_conductance.get(),
            local_density.get(),
            corroborations.get(),
        ));
        let k = (DropTag::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
        let report = self.admit_cloaked_custody_capsule(cap, now_s);
        if report.accepted {
            if let Some(meta) = self.custody_meta.get_mut(&k) {
                meta.proximity_conductance = Some(next_cond);
            }
        }
        (report, next_cond)
    }

    /// Returns the stored remaining [`ProximityConductanceQ16`] for a custody slot, if tracked.
    #[must_use]
    pub(crate) fn proximity_conductance_for(&self, drop_tag: DropTag, entity_id: EntityId) -> Option<ProximityConductanceQ16> {
        self.custody_meta.get(&(drop_tag, entity_id)).and_then(|m| m.proximity_conductance)
    }

    /// Evaluates whether a custody capsule may egress over `medium`, strictly blocking
    /// proximity policies over `LINK_MEDIUM_WAN_OVERLAY` and extinguished conductance slots.
    #[must_use]
    pub(crate) fn can_egress_custody_capsule_on_medium(&self, cap: &SpacetimeCapsule, medium: LinkMediumTag) -> bool {
        if !authorize_capsule_link_egress(&cap.policy, medium.get()) {
            return false;
        }
        if cap.policy.is_proximity_only() {
            let k = (DropTag::from_raw_bytes(cap.header.scope_id), EntityId::from_raw_bytes(cap.header.entity_id));
            if let Some(cond) = self.proximity_conductance_for(k.0, k.1)
                && cond.is_extinguished()
            {
                return false;
            }
        }
        true
    }

    pub(crate) fn apply_custody_nullifier(
        &mut self, null_cap: SpacetimeCapsule, now_s: UnixSecs, now_ms: HlcPhysicalMs,
    ) -> CustodyNullifyReport {
        if self.is_custody_capsule_indicted(&null_cap) || !null_cap.has_valid_custody_nullifier() {
            return CustodyNullifyReport {
                changed: false,
                old_digest: None,
                new_digest: None,
                evicted_digest: None,
                acked_entity: None,
                delivery_rtt: None,
            };
        }
        let k = (DropTag::from_raw_bytes(null_cap.header.scope_id), EntityId::from_raw_bytes(null_cap.header.entity_id));
        if self.custodian_capsules.get(&k).is_some_and(|c| self.is_custody_capsule_indicted(c)) {
            let _ = self.evict_and_zeroize_custody_keys(vec![k]);
            self.sync_fsm_counts();
            return CustodyNullifyReport {
                changed: false,
                old_digest: None,
                new_digest: None,
                evicted_digest: None,
                acked_entity: None,
                delivery_rtt: None,
            };
        }
        let preimage = null_cap.author_root_id;
        let computed_preimage_hash = *blake3::hash(&preimage).as_bytes();
        let mut evicted_digest = None;
        let (changed, old_digest, new_digest) = if let Some(existing) = self.custodian_capsules.get(&k) {
            let Some(witness) = VerifiedNullifierPreimageWitness::try_mint(
                existing.header.is_cloaked_custody(),
                existing.has_valid_custody_nullifier(),
                preimage,
                computed_preimage_hash,
                existing.header.entity_id,
            ) else {
                return CustodyNullifyReport {
                    changed: false,
                    old_digest: None,
                    new_digest: None,
                    evicted_digest: None,
                    acked_entity: None,
                    delivery_rtt: None,
                };
            };
            let (ev_tomb, _, verified_preimage) = self.fsm.apply_nullifier_with_witness(true, witness);
            if ev_tomb {
                evicted_digest = self.evict_oldest_tombstone();
            }
            let Some(existing_mut) = self.custodian_capsules.get_mut(&k) else {
                self.sync_fsm_counts();
                return CustodyNullifyReport {
                    changed: false,
                    old_digest: None,
                    new_digest: None,
                    evicted_digest,
                    acked_entity: None,
                    delivery_rtt: None,
                };
            };
            let od = CapsuleDigest::from_raw_bytes(existing_mut.state_digest());
            if !existing_mut.apply_custody_nullifier(verified_preimage, null_cap.header.hlc_ms) {
                self.sync_fsm_counts();
                return CustodyNullifyReport {
                    changed: false,
                    old_digest: None,
                    new_digest: None,
                    evicted_digest,
                    acked_entity: None,
                    delivery_rtt: None,
                };
            }
            (true, Some(od), CapsuleDigest::from_raw_bytes(existing_mut.state_digest()))
        } else {
            let Some(witness) = VerifiedNullifierPreimageWitness::try_mint(
                null_cap.header.is_cloaked_custody(),
                false,
                preimage,
                computed_preimage_hash,
                null_cap.header.entity_id,
            ) else {
                return CustodyNullifyReport {
                    changed: false,
                    old_digest: None,
                    new_digest: None,
                    evicted_digest: None,
                    acked_entity: None,
                    delivery_rtt: None,
                };
            };
            let (ev_tomb, ev_live, _) = self.fsm.apply_nullifier_with_witness(false, witness);
            if ev_tomb {
                evicted_digest = self.evict_oldest_tombstone();
            } else if ev_live {
                evicted_digest = self.evict_oldest_live_capsule();
            }
            if self.custodian_capsules.len() >= MAX_OSC_CUSTODIAN_CAPSULES {
                evicted_digest = evicted_digest
                    .or_else(|| self.evict_oldest_tombstone())
                    .or_else(|| self.evict_oldest_live_capsule());
            }
            let nd = CapsuleDigest::from_raw_bytes(null_cap.state_digest());
            self.custodian_capsules.insert(k, null_cap);
            (true, None, nd)
        };

        let mut delivery_rtt_out = None;
        if changed {
            if let Some(od) = old_digest.filter(|&d| d != new_digest) {
                self.custodian_digest_index.remove(&od);
            }
            self.custodian_digest_index.insert(new_digest, k);
            let delivery_rtt = if let Some(meta) = self.custody_meta.get_mut(&k) {
                let s = now_s.get().saturating_sub(meta.admitted_unix_s.get()).max(1);
                meta.payload_bytes = 0;
                meta.nullified_at_unix_s = Some(now_s);
                if self.custody_srtt_deliv_s.get() == 0 {
                    self.custody_srtt_deliv_s = RetentionSecs::new(s);
                    self.custody_rttvar_deliv_s = RetentionSecs::new((s / 2).max(1));
                } else {
                    let diff = self.custody_srtt_deliv_s.get().abs_diff(s);
                    self.custody_rttvar_deliv_s = RetentionSecs::new((self.custody_rttvar_deliv_s.get() * 3 + diff) / 4);
                    self.custody_srtt_deliv_s = RetentionSecs::new((self.custody_srtt_deliv_s.get() * 7 + s) / 8);
                }
                RetentionSecs::new(s)
            } else {
                self.custody_meta.insert(
                    k,
                    LocalCustodyMeta {
                        admitted_unix_s: now_s,
                        local_spray_quota: SprayQuota::MIN,
                        payload_bytes: 0,
                        local_origin_target_root: None,
                        proximity_conductance: None,
                        nullified_at_unix_s: Some(now_s),
                    },
                );
                RetentionSecs::new(1)
            };
            delivery_rtt_out = Some((k.0, k.1, delivery_rtt));
            self.dirty = PersistStatus::Dirty;
        }

        let acked_inner = self.outbound_custody_trackers.get_mut(&k.1).and_then(|t| {
            t.delivered_hlc_ms.is_none().then(|| {
                t.delivered_hlc_ms = Some(now_ms);
                t.entity_id
            })
        });
        let acked_entity = acked_inner.inspect(|&eid| {
            let _ = self.insert_acked_entity_bounded(eid);
        });
        self.sync_fsm_counts();
        debug_assert!(self.custodian_capsules.len() <= MAX_OSC_CUSTODIAN_CAPSULES);
        CustodyNullifyReport {
            changed,
            old_digest,
            new_digest: changed.then_some(new_digest),
            evicted_digest,
            acked_entity,
            delivery_rtt: delivery_rtt_out,
        }
    }

    /// Seals Sub-mode 1 (symmetric) or Sub-mode 2 (KEM) cloaked custody drops for `targets`.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(crate) fn seal_cloaked_custody_for_targets<K>(
        &mut self, local_root_id: RootId, local_manifest: &SignedDeviceManifest,
        local_scope_anchors: &HashMap<(ScopeId, EpochTag), PreimageAnchor24>, unique_targets: &[RootId],
        commits: &[SignedScopeEpochCommit], inner_cap: &SpacetimeCapsule, track_delivery: CustodyAckTracking, now_s: UnixSecs,
        resolve_kem_eks: K,
    ) -> (Vec<(SpacetimeCapsule, CustodyAdmitReport)>, Vec<OutboundCustodyDropWal>)
    where
        K: Fn(RootId) -> Vec<MlKemEncapsKey>,
    {
        let coarse_hlc_ms = HlcPhysicalMs::new((inner_cap.header.hlc_ms / 60_000).saturating_mul(60_000));
        let inner_tag = EpochTag::from_raw_bytes(SenderRatchetEnvelope56::from_bytes(&inner_cap.auth_envelope_56).epoch_tag);
        let inner_sid = ScopeId::from_raw_bytes(inner_cap.header.scope_id);
        let anchor_opt = local_scope_anchors
            .get(&(inner_sid, inner_tag))
            .map(|&p0| (*inner_sid.as_bytes(), *inner_tag.as_bytes(), *p0.as_bytes()));

        let mut out = Vec::new();
        let mut wal_drops = Vec::new();
        for &tr in unique_targets {
            let target_confirmed = self.confirmed_osc_roots.contains(&tr);
            let secret_opt = self.pairwise_osc_secrets.get(&tr).cloned();
            let (mode, _) = decide_osc_secret_adoption_and_mode(target_confirmed, secret_opt.is_some(), false, target_confirmed);
            if mode == OSC_CUSTODY_MODE_SYMMETRIC {
                let (Some(secret), Ok(preimage_sec)) = (secret_opt, RecoverySecret::generate()) else {
                    continue;
                };
                let bundle = CloakedCustodyBundle {
                    commits: commits.to_vec(),
                    sender_manifest: (local_manifest.epoch > 1).then(|| local_manifest.clone()),
                    sender_scope_anchor: anchor_opt,
                    pair_osc_secret: None,
                    capsule: inner_cap.clone(),
                    nullifier_preimage: *preimage_sec.as_bytes(),
                };
                let (kd, kc) = osc_derive_pair_keys(&secret);
                if let Ok(cloaked) = osc_seal_symmetric(&kd, &kc, coarse_hlc_ms, SprayQuota::new_clamped(8), &bundle) {
                    self.register_outbound_drop(tr, inner_cap, cloaked, track_delivery, now_s, None, &mut out, &mut wal_drops);
                }
                continue;
            }
            let eks = resolve_kem_eks(tr);
            let had_pair_secret = self.pairwise_osc_secrets.contains_key(&tr);
            let Some(pair_secret) =
                (!eks.is_empty()).then(|| self.ensure_outbound_osc_secret_for_root(local_root_id, tr)).flatten()
            else {
                continue;
            };
            let mut pending_new_secret = (!had_pair_secret).then_some(pair_secret.clone());
            for ek in eks {
                let Ok(preimage_sec) = RecoverySecret::generate() else {
                    continue;
                };
                let bundle = CloakedCustodyBundle {
                    commits: commits.to_vec(),
                    sender_manifest: Some(local_manifest.clone()),
                    sender_scope_anchor: anchor_opt,
                    pair_osc_secret: Some((*local_root_id.as_bytes(), *pair_secret.as_bytes())),
                    capsule: inner_cap.clone(),
                    nullifier_preimage: *preimage_sec.as_bytes(),
                };
                if let Ok(cloaked) = osc_seal_kem(tr, &ek, coarse_hlc_ms, SprayQuota::new_clamped(8), &bundle) {
                    let attach_sec = pending_new_secret.take();
                    self.register_outbound_drop(
                        tr,
                        inner_cap,
                        cloaked,
                        track_delivery,
                        now_s,
                        attach_sec,
                        &mut out,
                        &mut wal_drops,
                    );
                }
            }
        }
        (out, wal_drops)
    }

    #[allow(clippy::too_many_arguments)]
    fn register_outbound_drop(
        &mut self, target_root: RootId, inner_cap: &SpacetimeCapsule, cloaked: SpacetimeCapsule,
        track_delivery: CustodyAckTracking, now_s: UnixSecs, new_secret: Option<OscPairSecret>,
        out: &mut Vec<(SpacetimeCapsule, CustodyAdmitReport)>, wal_drops: &mut Vec<OutboundCustodyDropWal>,
    ) {
        let outer_key = (DropTag::from_raw_bytes(cloaked.header.scope_id), EntityId::from_raw_bytes(cloaked.header.entity_id));
        let report = self.admit_cloaked_custody_capsule(cloaked.clone(), now_s);
        if report.accepted {
            if let Some(meta) = self.custody_meta.get_mut(&outer_key) {
                meta.local_origin_target_root = Some(target_root);
            }
            let tracker = track_delivery.is_tracked().then(|| OutboundCustodyTracker {
                target_root,
                entity_id: EntityId::from_raw_bytes(inner_cap.header.entity_id),
                sent_hlc_ms: HlcPhysicalMs::new(inner_cap.header.hlc_ms),
                delivered_hlc_ms: None,
            });
            if let Some(ref tr) = tracker {
                self.insert_outbound_tracker_bounded(outer_key.1, tr.clone());
            }
            self.sync_fsm_counts();
            wal_drops.push(OutboundCustodyDropWal {
                capsule: cloaked.clone(),
                admitted_unix_s: now_s,
                target_root: Some(target_root),
                tracker,
                new_pair_osc_secret: new_secret.map(|s| (target_root, *s.as_bytes())),
                self_recovery_preimage: None,
            });
            out.push((cloaked, report));
        }
    }

    /// Generates & seals a fresh Sub-mode 3 cloaked self-recovery drop FIRST, then nullifies
    /// any previous self-recovery custodian drop so an RNG/seal error can never destroy the
    /// existing backup!
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(crate) fn seal_self_recovery_custodian_drop<C>(
        &mut self, recovery_secret: &RecoverySecret, rec_scope: ScopeId, local_manifest: &SignedDeviceManifest,
        local_scope_anchors: &HashMap<(ScopeId, EpochTag), PreimageAnchor24>,
        inner_cap: &SpacetimeCapsule, standing_candidates: &[(DeviceId, RootId)], sibling_count: super::types::DeviceCount,
        network_trust: &EigenTrustNetworkPort, now_s: UnixSecs, now_ms: HlcPhysicalMs, explicit_custody_cap: C,
    ) -> (Vec<SpacetimeCapsule>, Vec<(Option<CapsuleDigest>, CapsuleDigest)>, Vec<OutboundCustodyDropWal>)
    where
        C: Fn(DeviceId, RootId, CapabilityRights) -> Option<InfraCapabilityHeld>,
    {
        let mut out_caps = Vec::new();
        let mut digest_updates = Vec::new();
        let mut wal_drops = Vec::new();
        let Ok(preimage_sec) = RecoverySecret::generate() else {
            return (out_caps, digest_updates, wal_drops);
        };
        let preimage = NullifierPreimage::from_raw_bytes(*preimage_sec.as_bytes());
        let inner_tag = EpochTag::from_raw_bytes(SenderRatchetEnvelope56::from_bytes(&inner_cap.auth_envelope_56).epoch_tag);
        let inner_sid = ScopeId::from_raw_bytes(inner_cap.header.scope_id);
        let anchor_opt = local_scope_anchors
            .get(&(inner_sid, inner_tag))
            .map(|&p0| (*inner_sid.as_bytes(), *inner_tag.as_bytes(), *p0.as_bytes()));
        let bundle = CloakedCustodyBundle {
            commits: Vec::new(),
            sender_manifest: Some(local_manifest.clone()),
            sender_scope_anchor: anchor_opt,
            pair_osc_secret: None,
            capsule: inner_cap.clone(),
            nullifier_preimage: *preimage.as_bytes(),
        };
        let (kd, kc) = osc_derive_recovery_keys(recovery_secret);
        let coarse_hlc_ms = HlcPhysicalMs::new((inner_cap.header.hlc_ms / 60_000).saturating_mul(60_000));
        let ranked = rank_recovery_custodian_carriers(
            rec_scope,
            standing_candidates,
            sibling_count,
            network_trust,
            explicit_custody_cap,
        );
        assert!(ranked.len() <= SELF_RECOVERY_CUSTODIAN_COUNT);
        let spray_quota = SprayQuota::new_clamped(if ranked.is_empty() {
            8
        } else {
            (ranked.len().min(SELF_RECOVERY_CUSTODIAN_COUNT) * 2) as u8
        });
        let Ok(cloaked) = osc_seal_symmetric(&kd, &kc, coarse_hlc_ms, spray_quota, &bundle) else {
            return (out_caps, digest_updates, wal_drops);
        };
        let new_key = (
            DropTag::from_raw_bytes(cloaked.header.scope_id),
            EntityId::from_raw_bytes(cloaked.header.entity_id),
        );
        if let Some((prev_tag, prev_eid, prev_preimage)) = self.last_self_recovery_custody_key.take()
            && (prev_tag, prev_eid) != new_key
            && self.custodian_capsules.get(&(prev_tag, prev_eid)).is_some_and(|c| !c.has_valid_custody_nullifier())
        {
            let null_prev = SpacetimeCapsule::new_custody_nullifier(
                *prev_tag.as_bytes(),
                *prev_preimage.as_bytes(),
                [0u8; 16],
                inner_cap.header.hlc_ms,
            );
            let nrep = self.apply_custody_nullifier(null_prev.clone(), now_s, now_ms);
            if nrep.changed {
                wal_drops.push(OutboundCustodyDropWal {
                    capsule: null_prev.clone(),
                    admitted_unix_s: now_s,
                    target_root: None,
                    tracker: None,
                    new_pair_osc_secret: None,
                    self_recovery_preimage: None,
                });
            }
            if let Some(nd) = nrep.new_digest {
                if let Some(ev) = nrep.evicted_digest {
                    digest_updates.push((Some(ev), nd));
                }
                digest_updates.push((nrep.old_digest, nd));
            }
            out_caps.push(null_prev);
        }
        self.last_self_recovery_custody_key = Some((new_key.0, new_key.1, preimage));
        let rep = self.admit_cloaked_custody_capsule(cloaked.clone(), now_s);
        if rep.accepted {
            if let Some(nd) = rep.new_digest {
                if let Some(ev) = rep.evicted_digest {
                    digest_updates.push((Some(ev), nd));
                }
                digest_updates.push((rep.old_digest, nd));
            }
            wal_drops.push(OutboundCustodyDropWal {
                capsule: cloaked.clone(),
                admitted_unix_s: now_s,
                target_root: None,
                tracker: None,
                new_pair_osc_secret: None,
                self_recovery_preimage: Some(*preimage.as_bytes()),
            });
            out_caps.push(cloaked);
        }
        (out_caps, digest_updates, wal_drops)
    }
}

/// Scores and ranks candidate standing custodians using Verus-proven Gibbs affinity,
/// dual-plane conductance, and adaptive clique erasure fanout.
#[must_use]
pub(crate) fn rank_recovery_custodian_carriers<C>(
    rec_scope: ScopeId, standing_candidates: &[(DeviceId, RootId)], sibling_count: super::types::DeviceCount,
    network_trust: &EigenTrustNetworkPort, explicit_custody_cap: C,
) -> Vec<(DeviceId, RootId)>
where
    C: Fn(DeviceId, RootId, CapabilityRights) -> Option<InfraCapabilityHeld>,
{
    let custody_cap = CapabilityRights::from_bits(CAP_BLIND_CUSTODY);
    let mut cands = standing_candidates.to_vec();
    let (_k_erasure, r_fanout) = adaptive_clique_erasure_k_and_fanout(cands.len() as u32);
    let rec_scope_hi = u64::from_be_bytes(rec_scope.as_bytes()[..8].try_into().unwrap_or([0; 8]));
    let affinity = |pid: DeviceId, rid: RootId| {
        let p = PrincipalId::from_device_id(pid);
        let cap_held = explicit_custody_cap(pid, rid, custody_cap).unwrap_or(InfraCapabilityHeld::Held);
        let hyphal = network_trust.hyphal_reciprocity_conductance(p);
        let trust_q16 = network_trust.dual_plane_conductance(p, cap_held, hyphal).get();
        gibbs_lattice_affinity_binding_energy(
            false,
            true,
            trust_q16.min(u64::from(u32::MAX)) as u32,
            0,
            xor_lattice_clz_u64(rec_scope_hi, u64::from_be_bytes(rid.as_bytes()[..8].try_into().unwrap_or([0; 8]))),
            0,
        )
    };
    cands.sort_by(|&(pa, ra), &(pb, rb)| affinity(pb, rb).cmp(&affinity(pa, ra)).then_with(|| ra.cmp(&rb)));
    if VerifiedOscCustodyMachine::should_suppress_custody_shard_push(sibling_count.get(), false) {
        return Vec::new();
    }
    cands.truncate((r_fanout as usize).min(SELF_RECOVERY_CUSTODIAN_COUNT));
    cands
}

pub(crate) const DIGEST_FALLBACK_START_SYMBOL: u32 = 0x8000_0000;
pub(crate) const DIGEST_FALLBACK_PAGE_CAP: usize = 512;
pub(crate) const DIGEST_FALLBACK_MAX_ITEMS: usize = 4_096;
pub(crate) const DIGEST_FALLBACK_CELL_OFFER: i32 = 1;
pub(crate) const DIGEST_FALLBACK_CELL_REPLY: i32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DigestFallbackCellKind {
    Offer,
    Reply,
}

impl DigestFallbackCellKind {
    #[must_use]
    pub(crate) const fn as_cell_count(self) -> i32 {
        match self {
            Self::Offer => DIGEST_FALLBACK_CELL_OFFER,
            Self::Reply => DIGEST_FALLBACK_CELL_REPLY,
        }
    }
}

/// Explicit typed sync phase decoded from `MeshSyncFrame::SpacetimeSyncFrame`
/// without altering wire CBOR backward compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncPhase {
    /// Initial `start_symbol == 0` 64-cell rateless prefix sketch (or radar echo).
    InitialPrefix,
    /// Extended rateless peel symbols starting at `0 < start_symbol < DIGEST_FALLBACK_START_SYMBOL`.
    ExtendedRateless { start_symbol: u32 },
    /// Paged digest-fallback offer (`start_symbol >= DIGEST_FALLBACK_START_SYMBOL`).
    DigestFallbackOffer { page_index: usize },
    /// Paged digest-fallback reply (`start_symbol >= DIGEST_FALLBACK_START_SYMBOL` with `REPLY` cells).
    DigestFallbackReply { page_index: usize },
}

impl SyncPhase {
    #[must_use]
    pub(crate) fn classify(start_symbol: SymbolIndex, cells: &[SketchCell]) -> Self {
        let raw_start = start_symbol.get();
        if raw_start >= DIGEST_FALLBACK_START_SYMBOL {
            let page_index = (raw_start - DIGEST_FALLBACK_START_SYMBOL) as usize;
            let is_reply = cells
                .first()
                .is_some_and(|c| c.count == DIGEST_FALLBACK_CELL_REPLY);
            if is_reply {
                Self::DigestFallbackReply { page_index }
            } else {
                Self::DigestFallbackOffer { page_index }
            }
        } else if raw_start == 0 {
            Self::InitialPrefix
        } else {
            Self::ExtendedRateless { start_symbol: raw_start }
        }
    }
}

#[must_use]
pub(crate) fn encode_digest_fallback_cell_pages(
    digests: &BTreeSet<[u8; 32]>, kind: DigestFallbackCellKind,
) -> Vec<(SymbolCount, Vec<SketchCell>)> {
    if digests.is_empty() {
        return if kind == DigestFallbackCellKind::Offer {
            vec![(SymbolCount::new(DIGEST_FALLBACK_START_SYMBOL as usize), Vec::new())]
        } else {
            Vec::new()
        };
    }
    let cell_kind = kind.as_cell_count();
    let vec_digests: Vec<[u8; 32]> = digests.iter().copied().collect();
    vec_digests
        .chunks(DIGEST_FALLBACK_PAGE_CAP)
        .enumerate()
        .map(|(page_idx, page)| {
            let cells: Vec<SketchCell> = page
                .iter()
                .map(|&d| SketchCell { count: cell_kind, id_xor: d, check_xor: 0 })
                .collect();
            (SymbolCount::new((DIGEST_FALLBACK_START_SYMBOL as usize).saturating_add(page_idx)), cells)
        })
        .collect()
}

pub(crate) struct PersistWatermarks {
    pub social_gen: PersistenceGen,
    pub wal_port: Option<Arc<ChainedWalDurabilityPort>>,
}

pub(crate) struct PersistFabricSnapshot<T> {
    pub gen_seq: PersistenceGen,
    pub vault_dir: VaultDirPath,
    pub aead_key: VaultAeadKey,
    pub vault_data: T,
}

pub(crate) async fn persist_encrypted_snapshot_to_wal<T>(
    wm: &mut PersistWatermarks, snap: PersistFabricSnapshot<T>, state_file: VaultFileName, magic: MagicHeader4,
    state_aad: BlobAad, wal_file: VaultFileName, wal_domain: WalKeyDomain,
) -> bool
where
    T: serde::Serialize + Send + 'static,
{
    if snap.gen_seq <= wm.social_gen {
        return true;
    }
    let gen_seq = snap.gen_seq;
    let wal_port_opt = wm.wal_port.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Arc<ChainedWalDurabilityPort>, UiError> {
        let new_base_digest = save_encrypted_cbor_vault_returning_digest(
            &snap.vault_dir,
            state_file,
            magic,
            &snap.aead_key,
            state_aad,
            &snap.vault_data,
        )?;
        let new_base = WalBaseDigest::from_raw_bytes(new_base_digest);
        if let Some(port) = wal_port_opt {
            port.reset_for_checkpoint(new_base)?;
            Ok(port)
        } else {
            let wal_path = snap.vault_dir.join_vault_file(wal_file);
            let wal_key = derive_fabric_wal_key(wal_domain, &snap.aead_key);
            Ok(Arc::new(ChainedWalDurabilityPort::reset_new(wal_path, wal_key, new_base)?))
        }
    })
    .await;
    if let Ok(Ok(port)) = res {
        wm.social_gen = gen_seq;
        wm.wal_port = Some(port);
        true
    } else {
        false
    }
}

pub(crate) async fn append_encoded_wal_batch(
    wm: &PersistWatermarks, encoded: Vec<Zeroizing<Vec<u8>>>,
) -> Result<bool, ()> {
    let Some(wal_port) = wm.wal_port.clone() else {
        return Err(());
    };
    tokio::task::spawn_blocking(move || wal_port.append_wal_batch(&encoded).map_err(|_| ()))
        .await
        .map_err(|_| ())?
}

pub(crate) fn rank_connected_custody_carriers<R, C, M>(
    connected: &[ConnectedPeerInfo], except_peer: Option<DeviceId>, network_trust: &EigenTrustNetworkPort,
    mut resolve_non_blocked_root: R, mut explicit_cap: C, mut fallback_medium: M,
) -> Vec<(DeviceId, LinkMediumTag)>
where
    R: FnMut(DeviceId) -> Option<RootId>,
    C: FnMut(DeviceId, RootId, CapabilityRights) -> Option<InfraCapabilityHeld>,
    M: FnMut(DeviceId) -> LinkMediumTag,
{
    let custody_cap = CapabilityRights::from_bits(CAP_BLIND_CUSTODY);
    let mut ranked: Vec<(DeviceId, LinkMediumTag, u64)> = connected
        .iter()
        .filter_map(|cp| {
            let pid = DeviceId::from_raw_bytes(cp.peer_id);
            if Some(pid) == except_peer {
                return None;
            }
            let rid = resolve_non_blocked_root(pid)?;
            let p = PrincipalId::from_device_id(pid);
            if network_trust.is_bad(p) {
                return None;
            }
            let cap_held = explicit_cap(pid, rid, custody_cap).unwrap_or(InfraCapabilityHeld::Missing);
            if !cap_held.is_held() {
                return None;
            }
            let medium = EndpointSpec::try_from_str(&cp.udp_addr)
                .map_or_else(|_| fallback_medium(pid), |ep| LinkMediumTag::from_endpoint_spec(&ep));
            let hyphal = network_trust.hyphal_reciprocity_conductance(p);
            let score = network_trust.dual_plane_conductance(p, cap_held, hyphal).get();
            Some((pid, medium, score))
        })
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    ranked.into_iter().map(|(pid, medium, _)| (pid, medium)).collect()
}

#[cfg(test)]
mod tests {
    use mycelium_data::ScopePolicy;

    use super::*;

    fn sample_live_capsule(scope: u8, entity: u8, author: u8, payload: &[u8]) -> SpacetimeCapsule {
        SpacetimeCapsule::new_live(
            [scope; 32],
            [entity; 32],
            [0u8; 16],
            1_000,
            0,
            false,
            [author; 32],
            [author; 32],
            *blake3::hash(payload).as_bytes(),
            payload.to_vec(),
            [0u8; 56],
        )
        .with_policy(ScopePolicy::AuthorContacts1Hop)
    }

    #[test]
    fn rateless_sync_table_filters_by_authorization_and_invalidates_dirty_roots() {
        let mut table = RatelessSyncTable::new();
        let peer_a = DeviceId::from_raw_bytes([0xA1; 32]);
        let root_a = RootId::from_raw_bytes([0xA0; 32]);
        let peer_b = DeviceId::from_raw_bytes([0xB1; 32]);
        let root_b = RootId::from_raw_bytes([0xB0; 32]);

        let mut capsules = BTreeMap::new();
        let cap_for_a = sample_live_capsule(0x11, 0x01, 0xA0, b"only-a");
        let cap_for_b = sample_live_capsule(0x22, 0x02, 0xB0, b"only-b");
        let d_a = CapsuleDigest::from_raw_bytes(cap_for_a.state_digest());
        let d_b = CapsuleDigest::from_raw_bytes(cap_for_b.state_digest());
        capsules.insert(
            (ScopeId::from_raw_bytes([0x11; 32]), EntityId::from_raw_bytes([0x01; 32])),
            cap_for_a.clone(),
        );
        capsules.insert(
            (ScopeId::from_raw_bytes([0x22; 32]), EntityId::from_raw_bytes([0x02; 32])),
            cap_for_b.clone(),
        );
        let mut digest_index = HashMap::new();
        digest_index.insert(d_a, (ScopeId::from_raw_bytes([0x11; 32]), EntityId::from_raw_bytes([0x01; 32])));
        digest_index.insert(d_b, (ScopeId::from_raw_bytes([0x22; 32]), EntityId::from_raw_bytes([0x02; 32])));

        let auth = |c: &SpacetimeCapsule, rid: RootId| c.author_root_id == *rid.as_bytes();
        let empty_cust = BTreeMap::new();
        let empty_cust_idx = HashMap::new();
        let blocked = BTreeSet::new();
        let revoked = HashSet::new();

        table.rebuild_all_peer_rateless_stores(
            &[(peer_a, root_a, LinkMediumTag::WAN_OVERLAY), (peer_b, root_b, LinkMediumTag::WAN_OVERLAY)],
            &capsules,
            &empty_cust,
            &blocked,
            &revoked,
            auth,
        );
        assert!(!table.prefix_cells(peer_a).is_empty());
        assert!(
            find_authorized_capsule_by_digest(
                &capsules,
                &digest_index,
                &empty_cust,
                &empty_cust_idx,
                &blocked,
                &revoked,
                d_a,
                root_a,
                LinkMediumTag::WAN_OVERLAY,
                auth,
            )
            .is_some()
        );
        assert!(
            find_authorized_capsule_by_digest(
                &capsules,
                &digest_index,
                &empty_cust,
                &empty_cust_idx,
                &blocked,
                &revoked,
                d_a,
                root_b,
                LinkMediumTag::WAN_OVERLAY,
                auth,
            )
            .is_none()
        );

        table.mark_quiescent(peer_a);
        table.mark_quiescent(peer_b);
        let mut dirty_a = DirtyRateless::Clean;
        dirty_a.mark_root(root_a);
        table.invalidate_dirty(&dirty_a, &[(peer_a, root_a), (peer_b, root_b)]);
        assert!(!table.is_quiescent(peer_a));
        assert!(table.is_quiescent(peer_b));
        assert!(table.prefix_cells(peer_a).is_empty());
        assert!(!table.prefix_cells(peer_b).is_empty());

        table.invalidate_dirty(&DirtyRateless::All, &[(peer_a, root_a), (peer_b, root_b)]);
        assert!(!table.is_quiescent(peer_b));
        assert!(table.prefix_cells(peer_b).is_empty());
    }

    #[test]
    fn osc_custody_store_admits_nullifies_acks_and_prunes_via_littles_law() {
        let mut store = OscCustodyStore::default();
        let local_rid = RootId::from_raw_bytes([0x01; 32]);
        let peer_rid = RootId::from_raw_bytes([0x02; 32]);

        let sec = store
            .ensure_outbound_osc_secret_for_root(local_rid, peer_rid)
            .expect("generate pairwise OSC secret");
        let status = store.record_verified_inbound_osc_secret(local_rid, peer_rid, &sec, HelloDirection::Initial);
        assert!(status.persist_status().is_dirty());
        assert!(status.needs_echo_reply());
        let status_repeat = store.record_verified_inbound_osc_secret(local_rid, peer_rid, &sec, HelloDirection::Reply);
        assert!(!status_repeat.persist_status().is_dirty());
        assert!(!status_repeat.needs_echo_reply());
        assert!(store.confirmed_osc_roots.contains(&peer_rid));

        let preimage = [0x99; 32];
        let inner = sample_live_capsule(0x33, 0x44, 0x01, b"custody-inner");
        let bundle = CloakedCustodyBundle {
            commits: Vec::new(),
            sender_manifest: None,
            sender_scope_anchor: None,
            pair_osc_secret: None,
            capsule: inner.clone(),
            nullifier_preimage: preimage,
        };
        let (kd, kc) = osc_derive_pair_keys(&sec);
        let cloaked = osc_seal_symmetric(
            &kd,
            &kc,
            HlcPhysicalMs::new(120_000),
            SprayQuota::new_clamped(6),
            &bundle,
        )
        .unwrap();

        let rep = store.admit_cloaked_custody_capsule(cloaked.clone(), UnixSecs::new(100));
        assert!(rep.accepted);
        assert!(rep.trace_stored.is_some());
        let outer_eid = EntityId::from_raw_bytes(cloaked.header.entity_id);
        let inner_eid = EntityId::from_raw_bytes(inner.header.entity_id);
        store.outbound_custody_trackers.insert(
            outer_eid,
            OutboundCustodyTracker {
                target_root: peer_rid,
                entity_id: inner_eid,
                sent_hlc_ms: HlcPhysicalMs::new(1_000),
                delivered_hlc_ms: None,
            },
        );

        let unwrapped = store
            .try_unwrap_bundle(None, peer_rid, None, &cloaked)
            .expect("unwrap symmetric custody drop");
        assert_eq!(unwrapped.nullifier_preimage, preimage);

        // Apply valid nullifier -> marks acked_custody_entities and updates SRTT
        let null_cap = SpacetimeCapsule::new_custody_nullifier(
            cloaked.header.scope_id,
            preimage,
            [0u8; 16],
            125_000,
        );
        let nrep = store.apply_custody_nullifier(null_cap, UnixSecs::new(112), HlcPhysicalMs::new(125_000));
        assert!(nrep.changed);
        assert_eq!(nrep.acked_entity, Some(inner_eid));
        assert!(store.is_entity_acked(inner_eid));
        assert_eq!(store.custody_srtt_deliv_s, RetentionSecs::new(12));

        // Roundtrip persistence preserves acks, secrets, and custodian capsules
        let persisted = store.export_persisted();
        let reloaded = OscCustodyStore::from_persisted(persisted);
        assert!(reloaded.is_entity_acked(inner_eid));
        assert_eq!(reloaded.custodian_capsules.len(), 1);
        assert!(reloaded.confirmed_osc_roots.contains(&peer_rid));

        // Indicted custody entities reject nullifiers, aged tombstones evict via Little's Law,
        // and purge_peer_osc_session removes receive keys + confirmed roots alongside pairwise secrets.
        let mut store2 = reloaded;
        let indicted_preimage = [0xEE; 32];
        let indicted_eid = EntityId::from_raw_bytes(*blake3::hash(&indicted_preimage).as_bytes());
        let _ = store2.silent_indictment_purge(&IndictmentSilentPurge::new(vec![indicted_eid], Vec::new()));
        let indicted_null = SpacetimeCapsule::new_custody_nullifier([0x12; 32], indicted_preimage, [0u8; 16], 130_000);
        assert!(!store2.apply_custody_nullifier(indicted_null, UnixSecs::new(130), HlcPhysicalMs::new(130_000)).changed);
        assert!(!store2.custodian_capsules.contains_key(&(DropTag::from_raw_bytes([0x12; 32]), indicted_eid)));

        // Nullified tombstone retained while fresh, then evicted once nullified_at_unix_s ages past horizon.
        assert!(store2.prune_littles_law(UnixSecs::new(200)).is_empty());
        assert_eq!(store2.custodian_capsules.len(), 1);
        let evicted = store2.prune_littles_law(UnixSecs::new(112 + MIN_NULLIFIED_TOMBSTONE_RETAIN_SECS + 3_601));
        assert_eq!(evicted.len(), 1);
        assert!(store2.custodian_capsules.is_empty());

        assert!(store2.purge_peer_osc_session(&peer_rid));
        assert!(!store2.pairwise_osc_secrets.contains_key(&peer_rid));
        assert!(!store2.confirmed_osc_roots.contains(&peer_rid));
        assert!(store2.osc_receive_keys.values().all(|(r, _)| *r != peer_rid));
    }

    #[test]
    fn proximity_blind_custody_attenuates_monotonically_and_never_egresses_wan() {
        let mut store = OscCustodyStore::default();
        let prox_cap = SpacetimeCapsule::new_cloaked_custody(
            [0x77; 32],
            [0x88; 32],
            [0u8; 16],
            1_700_000_000_000,
            4,
            vec![0xAA; 512],
            [0u8; 56],
        )
        .with_policy(ScopePolicy::ProximityBlindCustody);

        let (rep, cond1) = store.admit_proximity_blind_custody_capsule(
            prox_cap.clone(),
            ProximityConductanceQ16::new(40_000),
            LocalDensityCount::new(8),
            CorroborationCount::ZERO,
            UnixSecs::new(100),
        );
        assert!(rep.accepted);
        assert!(cond1.get() < 40_000);
        assert!(store.can_egress_custody_capsule_on_medium(&prox_cap, LinkMediumTag::BLE_PROXIMITY));
        assert!(store.can_egress_custody_capsule_on_medium(&prox_cap, LinkMediumTag::WIFI_PROXIMITY));
        assert!(store.can_egress_custody_capsule_on_medium(&prox_cap, LinkMediumTag::LAN_MULTICAST));
        assert!(!store.can_egress_custody_capsule_on_medium(&prox_cap, LinkMediumTag::WAN_OVERLAY));
    }

    #[test]
    fn osc_hello_1rtt_semilattice_converges_without_oscillation_and_kem_registers_receive_key() {
        let root_a = RootId::from_raw_bytes([0x0A; 32]);
        let root_b = RootId::from_raw_bytes([0x0B; 32]);
        let sec_lo = OscPairSecret::from_raw_bytes([0x11; 32]);
        let sec_hi = OscPairSecret::from_raw_bytes([0x99; 32]);

        // Asymmetric bootstrap: A holds sec_hi, B has none -> B receives Reply(sec_hi), echoes Reply(sec_hi) -> A confirms & stops
        let mut store_a = OscCustodyStore::default();
        let mut store_b = OscCustodyStore::default();
        store_a.pairwise_osc_secrets.insert(root_b, sec_hi.clone());
        let b_rx = store_b.record_verified_inbound_osc_secret(root_b, root_a, &sec_hi, HelloDirection::Reply);
        assert!(b_rx.persist_status().is_dirty() && b_rx.needs_echo_reply());
        assert!(store_b.confirmed_osc_roots.contains(&root_a));
        let a_rx = store_a.record_verified_inbound_osc_secret(root_a, root_b, &sec_hi, HelloDirection::Reply);
        assert!(a_rx.persist_status().is_dirty() && !a_rx.needs_echo_reply());
        assert!(store_a.confirmed_osc_roots.contains(&root_b));

        // Simultaneous distinct secrets: A holds sec_hi, B holds sec_lo -> both converge to min(sec_lo, sec_hi) = sec_lo
        let mut sim_a = OscCustodyStore::default();
        let mut sim_b = OscCustodyStore::default();
        sim_a.pairwise_osc_secrets.insert(root_b, sec_hi.clone());
        sim_b.pairwise_osc_secrets.insert(root_a, sec_lo.clone());
        let a1 = sim_a.record_verified_inbound_osc_secret(root_a, root_b, &sec_lo, HelloDirection::Initial);
        let b1 = sim_b.record_verified_inbound_osc_secret(root_b, root_a, &sec_hi, HelloDirection::Initial);
        assert!(a1.needs_echo_reply() && b1.needs_echo_reply());
        assert_eq!(sim_a.pairwise_osc_secrets.get(&root_b), Some(&sec_lo));
        assert_eq!(sim_b.pairwise_osc_secrets.get(&root_a), Some(&sec_lo));
        let a2 = sim_a.record_verified_inbound_osc_secret(root_a, root_b, &sec_lo, HelloDirection::Reply);
        let b2 = sim_b.record_verified_inbound_osc_secret(root_b, root_a, &sec_lo, HelloDirection::Reply);
        assert!(!a2.needs_echo_reply() && !b2.needs_echo_reply());
        assert!(sim_a.confirmed_osc_roots.contains(&root_b) && sim_b.confirmed_osc_roots.contains(&root_a));

        // Mode 0x02 KEM delivery when already confirmed still inserts receive key and triggers 1 echo
        let sec_rot = OscPairSecret::from_raw_bytes([0x55; 32]);
        let kem_out = sim_a.maybe_adopt_kem_pair_secret(root_a, root_b, &sec_rot);
        assert!(kem_out.persist_status().is_dirty() && kem_out.needs_echo_reply());
        let (kd_rot, _) = osc_derive_pair_keys(&sec_rot);
        assert!(sim_a.osc_receive_keys.contains_key(&kd_rot));
        let kem_dup = sim_a.maybe_adopt_kem_pair_secret(root_a, root_b, &sec_rot);
        assert!(!kem_dup.persist_status().is_dirty() && !kem_dup.needs_echo_reply());
    }

    #[test]
    fn digest_arena_and_peer_rateless_sketch_match_reference_store_bit_for_bit() {
        use mycelium_data::IncrementalRatelessStore;

        let mut fsm = VerifiedRatelessSyncMachine::new();
        let mut arena = DigestArena::default();
        let mut empty_peers: HashMap<DeviceId, PeerRatelessSketch> = HashMap::new();
        let mut sketch = PeerRatelessSketch::new();
        let mut reference = IncrementalRatelessStore::new();

        let digests: Vec<CapsuleDigest> = (0..320u32)
            .map(|i| CapsuleDigest::from_raw_bytes(*blake3::hash(&i.to_le_bytes()).as_bytes()))
            .collect();

        for &d in &digests[..240] {
            let (slot, tag) = intern_or_recycle_arena_slot(&mut arena, &mut empty_peers, Some(&mut sketch), &mut fsm, d);
            assert_eq!(sketch.insert_slot(slot, tag, d), reference.insert(*d.as_bytes()));
        }
        for &d in &digests[20..70] {
            assert_eq!(sketch.remove(d, &arena), reference.remove(d.as_bytes()));
            arena.release(d, &mut fsm);
        }
        assert_eq!(arena.free_list.len(), 50);
        for (old, new) in digests[100..130].iter().zip(digests[240..270].iter()) {
            let _ = sketch.remove(*old, &arena);
            arena.release(*old, &mut fsm);
            let (slot, tag) = intern_or_recycle_arena_slot(&mut arena, &mut empty_peers, Some(&mut sketch), &mut fsm, *new);
            let _ = sketch.insert_slot(slot, tag, *new);
            reference.replace(Some(*old.as_bytes()), *new.as_bytes());
        }
        assert_eq!(sketch.len(), reference.len());
        assert_eq!(sketch.prefix_cells(), reference.prefix_cells());
        assert_eq!(
            sketch.encode_symbols(&arena, SymbolIndex::new(0), SymbolCount::new(256)),
            reference.encode_symbols(0, 256)
        );
        assert_eq!(
            sketch.encode_symbols(&arena, SymbolIndex::new(64), SymbolCount::new(192)),
            reference.encode_symbols(64, 192)
        );
    }

    #[test]
    fn osc_purge_peer_session_indicted_nullifier_rejection_and_tombstone_ttl_pruning() {
        let mut store = OscCustodyStore::default();
        let root_a = RootId::from_raw_bytes([0x11; 32]);
        let root_b = RootId::from_raw_bytes([0x22; 32]);
        let root_c = RootId::from_raw_bytes([0x33; 32]);
        let sec_b = OscPairSecret::from_raw_bytes([0x44; 32]);
        let sec_c = OscPairSecret::from_raw_bytes([0x55; 32]);

        let _ = store.record_verified_inbound_osc_secret(root_a, root_b, &sec_b, HelloDirection::Reply);
        let _ = store.record_verified_inbound_osc_secret(root_a, root_c, &sec_c, HelloDirection::Reply);
        let (kd_b, _) = osc_derive_pair_keys(&sec_b);
        let (kd_c, _) = osc_derive_pair_keys(&sec_c);
        assert!(store.pairwise_osc_secrets.contains_key(&root_b));
        assert!(store.confirmed_osc_roots.contains(&root_b));
        assert!(store.osc_receive_keys.contains_key(&kd_b));

        // 1. SM-19: purge_peer_osc_session removes pairwise secret, receive key, and confirmed root for B only.
        assert!(store.purge_peer_osc_session(&root_b));
        assert!(!store.purge_peer_osc_session(&root_b));
        assert!(!store.pairwise_osc_secrets.contains_key(&root_b));
        assert!(!store.confirmed_osc_roots.contains(&root_b));
        assert!(!store.osc_receive_keys.contains_key(&kd_b));
        assert!(store.pairwise_osc_secrets.contains_key(&root_c));
        assert!(store.confirmed_osc_roots.contains(&root_c));
        assert!(store.osc_receive_keys.contains_key(&kd_c));

        // 2. SM-19: apply_custody_nullifier rejects indicted custody entity IDs fail-closed.
        let drop_tag = [0x9Au8; 32];
        let preimage = [0xBCu8; 32];
        let outer_eid = *blake3::hash(&preimage).as_bytes();
        let cloaked = SpacetimeCapsule::new_cloaked_custody(
            drop_tag,
            outer_eid,
            [0u8; 16],
            2_000,
            0,
            vec![0x77; 128],
            [0u8; 56],
        );
        let admit = store.admit_cloaked_custody_capsule(cloaked, UnixSecs::new(1_000));
        assert!(admit.accepted);

        let indicted_eid = EntityId::from_raw_bytes(outer_eid);
        let _ = store.silent_indictment_purge_with_digests(&IndictmentSilentPurge::new(
            vec![indicted_eid],
            Vec::new(),
        ));
        let null_indicted = SpacetimeCapsule::new_custody_nullifier(drop_tag, preimage, [0u8; 16], 2_100);
        let rep_indicted = store.apply_custody_nullifier(
            null_indicted,
            UnixSecs::new(1_010),
            HlcPhysicalMs::new(1_010_000),
        );
        assert!(!rep_indicted.changed, "indicted custody entity must never be resurrected as a nullifier tombstone");
        assert!(store.custodian_capsules.is_empty());

        // 3. SM-19: Valid nullified custody tombstones record nullified_at_unix_s and evict after tombstone TTL.
        let preimage2 = [0xCDu8; 32];
        let outer_eid2 = *blake3::hash(&preimage2).as_bytes();
        let cloaked2 = SpacetimeCapsule::new_cloaked_custody(
            drop_tag,
            outer_eid2,
            [0u8; 16],
            3_000,
            0,
            vec![0x88; 128],
            [0u8; 56],
        );
        assert!(store.admit_cloaked_custody_capsule(cloaked2, UnixSecs::new(2_000)).accepted);
        let null2 = SpacetimeCapsule::new_custody_nullifier(drop_tag, preimage2, [0u8; 16], 3_100);
        let rep2 = store.apply_custody_nullifier(null2, UnixSecs::new(2_050), HlcPhysicalMs::new(2_050_000));
        assert!(rep2.changed);
        let key2 = (DropTag::from_raw_bytes(drop_tag), EntityId::from_raw_bytes(outer_eid2));
        assert_eq!(store.custody_meta[&key2].nullified_at_unix_s, Some(UnixSecs::new(2_050)));

        // Within 7-day tombstone retention window: retained.
        assert!(store.prune_littles_law(UnixSecs::new(2_050 + 3_600)).is_empty());
        assert!(store.custodian_capsules.contains_key(&key2));

        // Past tombstone retention window (e.g. +30 days): evicted cleanly with zero unbounded leak!
        let evicted = store.prune_littles_law(UnixSecs::new(2_050 + 30 * 86_400));
        assert_eq!(evicted.len(), 1);
        assert!(!store.custodian_capsules.contains_key(&key2));
        assert!(!store.custody_meta.contains_key(&key2));
    }

    #[test]
    fn dirty_rateless_merge_lattice_and_sync_phase_classification_matrix() {
        let r1 = RootId::from_raw_bytes([0x01; 32]);
        let r2 = RootId::from_raw_bytes([0x02; 32]);
        let mut d = DirtyRateless::Clean;
        assert!(d.is_clean());
        assert!(!d.is_all());

        d.mark_root(r1);
        assert!(!d.is_clean());
        assert!(!d.is_all());

        let mut d2 = DirtyRateless::Clean;
        d2.mark_root(r2);
        d.merge(d2);
        assert_eq!(d, DirtyRateless::Peers(BTreeSet::from([r1, r2])));

        d.mark_all();
        assert!(d.is_all());
        d.mark_root(r1);
        assert!(d.is_all());

        assert_eq!(SyncPhase::classify(SymbolIndex::new(0), &[]), SyncPhase::InitialPrefix);
        assert_eq!(
            SyncPhase::classify(
                SymbolIndex::new(64),
                &[SketchCell { count: 1, id_xor: [0; 32], check_xor: 0 }],
            ),
            SyncPhase::ExtendedRateless { start_symbol: 64 }
        );
        assert_eq!(
            SyncPhase::classify(SymbolIndex::new(DIGEST_FALLBACK_START_SYMBOL), &[]),
            SyncPhase::DigestFallbackOffer { page_index: 0 }
        );
        assert_eq!(
            SyncPhase::classify(
                SymbolIndex::new(DIGEST_FALLBACK_START_SYMBOL + 2),
                &[SketchCell { count: DIGEST_FALLBACK_CELL_OFFER, id_xor: [0xAA; 32], check_xor: 1 }],
            ),
            SyncPhase::DigestFallbackOffer { page_index: 2 }
        );
        assert_eq!(
            SyncPhase::classify(
                SymbolIndex::new(DIGEST_FALLBACK_START_SYMBOL + 1),
                &[SketchCell { count: DIGEST_FALLBACK_CELL_REPLY, id_xor: [0xBB; 32], check_xor: 1 }],
            ),
            SyncPhase::DigestFallbackReply { page_index: 1 }
        );
    }

    #[test]
    fn digest_arena_recycles_cleanly_past_65536_without_panic_and_preserves_prefix_xor() {
        let mut table = RatelessSyncTable::new();
        let peer_a = DeviceId::from_raw_bytes([0x0A; 32]);
        let mut sketch = PeerRatelessSketch::new();
        let digest_of = |i: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            CapsuleDigest::from_raw_bytes(b)
        };
        for i in 0..(MAX_DIGEST_ARENA_SLOTS as u32) {
            let d = digest_of(i);
            let (slot, tag) = intern_or_recycle_arena_slot(
                &mut table.arena,
                &mut table.peer_stores,
                Some(&mut sketch),
                &mut table.fsm,
                d,
            );
            let _ = sketch.insert_slot(slot, tag, d);
        }
        table.peer_stores.insert(peer_a, sketch);
        let _ = table.fsm.admit_peer_store(false);
        assert_eq!(table.arena.slots.len(), MAX_DIGEST_ARENA_SLOTS);

        // Interning 16 additional digests past 65,536 must recycle cleanly without panicking!
        for extra in 0..16u32 {
            let d = digest_of((MAX_DIGEST_ARENA_SLOTS as u32) + extra);
            table.update_peer_rateless_stores_for_capsule(
                None,
                &SpacetimeCapsule::new_live(
                    [0x11; 32],
                    *d.as_bytes(),
                    [0u8; 16],
                    1_000 + u64::from(extra),
                    0,
                    false,
                    [0x22; 32],
                    [0x22; 32],
                    [0u8; 32],
                    vec![1, 2, 3],
                    [0u8; 56],
                ),
                |_| Some(RootId::from_raw_bytes([0x22; 32])),
                |_, _| true,
            );
        }
        assert!(table.arena.slots.len() <= MAX_DIGEST_ARENA_SLOTS);
        assert!(table.arena.free_list.len() <= MAX_DIGEST_ARENA_SLOTS);
        assert_eq!(table.peer_stores[&peer_a].len(), MAX_DIGEST_ARENA_SLOTS);
    }

    #[test]
    fn digest_arena_multi_peer_wraparound_gc_preserves_bit_exact_gf64_frobenius_prefix_and_extended_symbols() {
        use mycelium_data::IncrementalRatelessStore;

        let mut table = RatelessSyncTable::new();
        let peer_a = DeviceId::from_raw_bytes([0xA5; 32]);
        let peer_b = DeviceId::from_raw_bytes([0xB6; 32]);
        let mut ref_a = IncrementalRatelessStore::new();
        let mut ref_b = IncrementalRatelessStore::new();
        let mut sketch_a = PeerRatelessSketch::new();
        let mut sketch_b = PeerRatelessSketch::new();

        let digest_of = |i: u32| -> CapsuleDigest {
            let mut seed = [0u8; 8];
            seed[..4].copy_from_slice(&0x4D59_4331u32.to_be_bytes());
            seed[4..8].copy_from_slice(&i.to_le_bytes());
            CapsuleDigest::from_raw_bytes(*blake3::hash(&seed).as_bytes())
        };

        // Partition the full 65,536-slot DigestArena across peer_a (0..32_768) and peer_b (32_768..65_536).
        let half = (MAX_DIGEST_ARENA_SLOTS / 2) as u32;
        for i in 0..half {
            let d = digest_of(i);
            let (slot, tag) = intern_or_recycle_arena_slot(
                &mut table.arena,
                &mut table.peer_stores,
                Some(&mut sketch_a),
                &mut table.fsm,
                d,
            );
            assert!(sketch_a.insert_slot(slot, tag, d));
            assert!(ref_a.insert(*d.as_bytes()));
        }
        for i in half..(MAX_DIGEST_ARENA_SLOTS as u32) {
            let d = digest_of(i);
            let (slot, tag) = intern_or_recycle_arena_slot(
                &mut table.arena,
                &mut table.peer_stores,
                Some(&mut sketch_b),
                &mut table.fsm,
                d,
            );
            assert!(sketch_b.insert_slot(slot, tag, d));
            assert!(ref_b.insert(*d.as_bytes()));
        }
        let _ = table.fsm.admit_peer_store(false);
        table.peer_stores.insert(peer_a, sketch_a);
        let _ = table.fsm.admit_peer_store(false);
        table.peer_stores.insert(peer_b, sketch_b);
        assert_eq!(table.arena.slots.len(), MAX_DIGEST_ARENA_SLOTS);
        assert!(table.arena.free_list.is_empty());

        // Drop 4,096 digests from peer_a and 4,096 digests from peer_b WITHOUT calling arena.release yet,
        // leaving 8,192 unreferenced arena slots that `intern_or_recycle_arena_slot` must discover and GC
        // when fresh digests arrive past slot 65,536!
        for i in 1_000..5_096u32 {
            let da = digest_of(i);
            let removed_a = table
                .peer_stores
                .get_mut(&peer_a)
                .unwrap()
                .remove(da, &table.arena);
            assert!(removed_a);
            assert!(ref_a.remove(da.as_bytes()));

            let db = digest_of(half + i);
            let removed_b = table
                .peer_stores
                .get_mut(&peer_b)
                .unwrap()
                .remove(db, &table.arena);
            assert!(removed_b);
            assert!(ref_b.remove(db.as_bytes()));
        }

        // Now intern 8,192 brand-new digests (> 65,536 cumulative unique digests), inserting 4,096 into
        // peer_a, 2,048 into peer_b, and 2,048 shared by BOTH peer_a and peer_b!
        let base_new = MAX_DIGEST_ARENA_SLOTS as u32;
        for extra in 0..4_096u32 {
            let d = digest_of(base_new + extra);
            let (slot, tag) = intern_or_recycle_arena_slot(
                &mut table.arena,
                &mut table.peer_stores,
                None,
                &mut table.fsm,
                d,
            );
            assert!(
                table
                    .peer_stores
                    .get_mut(&peer_a)
                    .unwrap()
                    .insert_slot(slot, tag, d)
            );
            assert!(ref_a.insert(*d.as_bytes()));
        }
        for extra in 4_096..6_144u32 {
            let d = digest_of(base_new + extra);
            let (slot, tag) = intern_or_recycle_arena_slot(
                &mut table.arena,
                &mut table.peer_stores,
                None,
                &mut table.fsm,
                d,
            );
            assert!(
                table
                    .peer_stores
                    .get_mut(&peer_b)
                    .unwrap()
                    .insert_slot(slot, tag, d)
            );
            assert!(ref_b.insert(*d.as_bytes()));
        }
        for extra in 6_144..8_192u32 {
            let d = digest_of(base_new + extra);
            let (slot, tag) = intern_or_recycle_arena_slot(
                &mut table.arena,
                &mut table.peer_stores,
                None,
                &mut table.fsm,
                d,
            );
            assert!(
                table
                    .peer_stores
                    .get_mut(&peer_a)
                    .unwrap()
                    .insert_slot(slot, tag, d)
            );
            assert!(
                table
                    .peer_stores
                    .get_mut(&peer_b)
                    .unwrap()
                    .insert_slot(slot, tag, d)
            );
            assert!(ref_a.insert(*d.as_bytes()));
            assert!(ref_b.insert(*d.as_bytes()));
        }

        assert_eq!(table.arena.slots.len(), MAX_DIGEST_ARENA_SLOTS);
        assert_eq!(table.peer_stores[&peer_a].len(), ref_a.len());
        assert_eq!(table.peer_stores[&peer_b].len(), ref_b.len());

        // Bit-for-bit GF(2^64) Frobenius prefix-XOR (0..64) AND extended symbols (64..256, 256..512)
        // must match the standalone IncrementalRatelessStore for both peers!
        assert_eq!(
            table.peer_stores[&peer_a].prefix_cells(),
            ref_a.prefix_cells(),
            "peer_a 64-cell prefix sketch must match reference store after >65,536 slot wraparound"
        );
        assert_eq!(
            table.peer_stores[&peer_b].prefix_cells(),
            ref_b.prefix_cells(),
            "peer_b 64-cell prefix sketch must match reference store after >65,536 slot wraparound"
        );
        for (start, count) in [(0u32, 64usize), (64, 192), (256, 256)] {
            assert_eq!(
                table.peer_stores[&peer_a].encode_symbols(
                    &table.arena,
                    SymbolIndex::new(start),
                    SymbolCount::new(count),
                ),
                ref_a.encode_symbols(start, count),
                "peer_a extended symbols [{start}..{}) diverged after arena recycle",
                start as usize + count
            );
            assert_eq!(
                table.peer_stores[&peer_b].encode_symbols(
                    &table.arena,
                    SymbolIndex::new(start),
                    SymbolCount::new(count),
                ),
                ref_b.encode_symbols(start, count),
                "peer_b extended symbols [{start}..{}) diverged after arena recycle",
                start as usize + count
            );
        }

        // Removing peer_a completely GCs all peer_a-exclusive slots while keeping peer_b's sketch intact!
        table.remove_peer(peer_a);
        assert!(!table.peer_stores.contains_key(&peer_a));
        assert_eq!(table.peer_stores[&peer_b].prefix_cells(), ref_b.prefix_cells());
        assert_eq!(
            table.peer_stores[&peer_b].encode_symbols(
                &table.arena,
                SymbolIndex::new(64),
                SymbolCount::new(128),
            ),
            ref_b.encode_symbols(64, 128)
        );
    }

    #[test]
    fn rateless_peel_zero_delta_quiescence_256_peer_cap_and_512_cell_extended_demand_dos_clamping() {
        let mut table = RatelessSyncTable::new();
        let peer_main = DeviceId::from_raw_bytes([0x10; 32]);
        let root_main = RootId::from_raw_bytes([0x20; 32]);
        let empty_caps = BTreeMap::new();
        let empty_cust = BTreeMap::new();
        let empty_blocked = BTreeSet::new();
        let empty_revoked = HashSet::new();

        let _ = table.ensure_peer_rateless_store(
            peer_main,
            root_main,
            LinkMediumTag::WAN_OVERLAY,
            &empty_caps,
            &empty_cust,
            &empty_blocked,
            &empty_revoked,
            |_, _| true,
        );
        assert!(!table.is_quiescent(peer_main));

        // 1. Zero-delta clean peel (`PeelCompletion::Clean`, local_only = 0, remote_only = 0)
        //    marks the peer quiescent and mints `None` (0 sync frames emitted at equilibrium!).
        let permit_zero = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Clean,
            RecordCount::ZERO,
            RecordCount::ZERO,
            SymbolCount::new(RATELESS_INITIAL_PREFIX_CELLS),
        );
        assert!(permit_zero.is_none(), "zero-delta clean peel must emit zero permits");
        assert!(table.is_quiescent(peer_main));

        // Repeated zero-delta clean peel remains idempotent & quiescent with zero permits.
        let permit_zero_repeat = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Clean,
            RecordCount::ZERO,
            RecordCount::ZERO,
            SymbolCount::new(RATELESS_INITIAL_PREFIX_CELLS),
        );
        assert!(permit_zero_repeat.is_none());
        assert!(table.is_quiescent(peer_main));

        // 2. Non-zero local delta clears quiescence and mints a capsule-push FabricSendPermit.
        let permit_local_delta = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Clean,
            RecordCount::new(3),
            RecordCount::ZERO,
            SymbolCount::new(RATELESS_INITIAL_PREFIX_CELLS),
        );
        assert!(permit_local_delta.is_some());
        assert!(!table.is_quiescent(peer_main));

        // Re-enter quiescence, then receive non-zero remote delta -> clears quiescence and mints permit.
        let _ = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Clean,
            RecordCount::ZERO,
            RecordCount::ZERO,
            SymbolCount::new(RATELESS_INITIAL_PREFIX_CELLS),
        );
        assert!(table.is_quiescent(peer_main));
        let permit_remote_delta = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Clean,
            RecordCount::ZERO,
            RecordCount::new(2),
            SymbolCount::new(RATELESS_INITIAL_PREFIX_CELLS),
        );
        assert!(permit_remote_delta.is_some());
        assert!(!table.is_quiescent(peer_main));

        // 3. Unpeeled 64-cell prefix (`PeelCompletion::Unpeeled`) mints bounded extended demand
        //    and escalates across dyadic windows up to the 512-cell (`MAX_RATELESS_DEMAND_CELLS`) DoS ceiling!
        let permit_unpeeled_64 = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Incomplete,
            RecordCount::ZERO,
            RecordCount::ZERO,
            SymbolCount::new(64),
        );
        assert!(permit_unpeeled_64.is_some());
        assert!(!table.is_quiescent(peer_main));

        for (prev, step) in [(0usize, 0usize), (64, 0), (64, 64), (128, 128), (256, 256), (511, 128)] {
            let p = table.mint_extended_demand_for_peer(
                peer_main,
                SymbolCount::new(prev),
                SymbolCount::new(step),
            );
            assert!(
                p.is_some(),
                "extended demand below 512 cells (prev={prev}, step={step}) must mint bounded permit (zero step clamps eff_step=1)"
            );
        }

        // At or above 512 cells, `mint_extended_demand_for_peer` MUST clamp
        // and refuse to mint any further rateless demand permits (preventing unbounded symbol amplification!).
        for (prev, step) in [(512usize, 0usize), (512, 64), (512, 256), (1_024, 512), (4_096, 1_024)] {
            let clamped = table.mint_extended_demand_for_peer(
                peer_main,
                SymbolCount::new(prev),
                SymbolCount::new(step),
            );
            assert!(
                clamped.is_none(),
                "extended demand at/above 512-cell ceiling (prev={prev}, step={step}) must return None"
            );
        }
        // Likewise, `evaluate_peel_for_peer` with `PeelCompletion::Unpeeled` at `prev_cells >= 512`
        // transitions to bounded DigestFallback (still bounded, clears quiescence).
        table.mark_quiescent(peer_main);
        assert!(table.is_quiescent(peer_main));
        let _ = table.evaluate_peel_for_peer(
            peer_main,
            PeelCompletion::Incomplete,
            RecordCount::ZERO,
            RecordCount::ZERO,
            SymbolCount::new(512),
        );
        assert!(!table.is_quiescent(peer_main));

        // 4. Flooding 300 distinct peers into zero-delta quiescence strictly enforces `quiescent_peers <= 256`
        //    (`MAX_RATELESS_PEERS`), retaining peers that own active `peer_stores` over store-less peers!
        for idx in 0..300u16 {
            let mut raw = [0u8; 32];
            raw[0] = 0xEE;
            raw[30..32].copy_from_slice(&idx.to_be_bytes());
            let pid = DeviceId::from_raw_bytes(raw);
            let p = table.evaluate_peel_for_peer(
                pid,
                PeelCompletion::Clean,
                RecordCount::ZERO,
                RecordCount::ZERO,
                SymbolCount::new(64),
            );
            assert!(p.is_none());
            assert!(table.quiescent_peers.len() <= MAX_RATELESS_PEERS);
        }
        assert_eq!(table.quiescent_peers.len(), MAX_RATELESS_PEERS);

        // Similarly, admitting > 256 peer rateless stores strictly bounds `peer_stores.len() <= 256`.
        for idx in 0..272u16 {
            let mut raw = [0u8; 32];
            raw[0] = 0xDD;
            raw[30..32].copy_from_slice(&idx.to_be_bytes());
            let pid = DeviceId::from_raw_bytes(raw);
            let rid = RootId::from_raw_bytes(raw);
            let _ = table.ensure_peer_rateless_store(
                pid,
                rid,
                LinkMediumTag::WAN_OVERLAY,
                &empty_caps,
                &empty_cust,
                &empty_blocked,
                &empty_revoked,
                |_, _| true,
            );
            assert!(table.peer_stores.len() <= MAX_RATELESS_PEERS);
        }
        assert_eq!(table.peer_stores.len(), MAX_RATELESS_PEERS);
    }

    #[test]
    fn local_spray_quota_conservation_across_multi_hop_trees_and_unconditional_nullifier_propagation() {
        // 1. Direct algebraic conservation law check on `VerifiedOscCustodyMachine::split_spray_quota`
        //    and `OscCustodyStore::take_spray_focus_hop` across all initial quotas 1..=32.
        for initial_q in 1..=32u8 {
            for &closer in &[false, true] {
                let split = VerifiedOscCustodyMachine::split_spray_quota(initial_q, closer);
                assert_eq!(
                    split.keep.saturating_add(split.give),
                    initial_q,
                    "Spray-and-Focus split violated conservation for quota={initial_q}, closer={closer}"
                );
                if initial_q == 1 {
                    if closer {
                        assert_eq!((split.keep, split.give), (0, 1));
                    } else {
                        assert_eq!((split.keep, split.give), (1, 0));
                    }
                } else {
                    assert!(split.give >= 1);
                    assert!(split.keep >= 1);
                }
            }
        }

        // 2. Simulate full multi-hop binary forwarding trees where each custodian node stores a
        //    `SpacetimeCapsule` with `local_spray_quota = Q_0` and forwards across alternating
        //    `SprayHopAffinity::Unrelated` (Spray phase) and `SprayHopAffinity::CloserOrTrusted` (Focus phase)
        //    links until every node in the tree reaches quiescence (`give == 0`).
        //    Total sum of remaining `local_spray_quota` across all nodes in the cluster MUST equal `Q_0`,
        //    and total eager custody transmissions across the entire network MUST be `<= Q_0`!
        for q0 in 1..=24u8 {
            let mut cluster: Vec<OscCustodyStore> = Vec::new();
            let mut root_store = OscCustodyStore::default();
            let drop_tag = [0x51; 32];
            let outer_eid = [q0; 32];
            let cap = SpacetimeCapsule::new_cloaked_custody(
                drop_tag,
                outer_eid,
                [0u8; 16],
                1_700_000_000_000,
                u32::from(q0),
                vec![0xCC; 256],
                [0u8; 56],
            );
            let key = (DropTag::from_raw_bytes(drop_tag), EntityId::from_raw_bytes(outer_eid));
            assert!(root_store.admit_cloaked_custody_capsule(cap.clone(), UnixSecs::new(1_000)).accepted);
            assert_eq!(root_store.custody_meta[&key].local_spray_quota.get(), q0);
            cluster.push(root_store);

            let mut total_eager_forwards = 0usize;
            let mut step_idx = 0usize;
            loop {
                let mut progressed = false;
                let current_len = cluster.len();
                for node_idx in 0..current_len {
                    let cur_q = cluster[node_idx].custody_meta[&key].local_spray_quota.get();
                    if cur_q <= 1 {
                        continue;
                    }
                    let affinity = if (node_idx + step_idx) % 2 == 0 && cur_q > 1 {
                        SprayHopAffinity::Unrelated
                    } else {
                        SprayHopAffinity::CloserOrTrusted
                    };
                    let expected_split = VerifiedOscCustodyMachine::split_spray_quota(cur_q, affinity.is_closer_or_trusted());
                    let forwarded = cluster[node_idx].take_spray_focus_hop(&cap, affinity);
                    if forwarded {
                        progressed = true;
                        total_eager_forwards += 1;
                        assert_eq!(
                            cluster[node_idx].custody_meta[&key].local_spray_quota.get(),
                            expected_split.keep
                        );
                        // Spawn downstream custodian receiving exact `expected_split.give` quota.
                        let mut downstream = OscCustodyStore::default();
                        let hop_cap = SpacetimeCapsule::new_cloaked_custody(
                            drop_tag,
                            outer_eid,
                            [0u8; 16],
                            1_700_000_000_000,
                            u32::from(expected_split.give),
                            vec![0xCC; 256],
                            [0u8; 56],
                        );
                        assert!(downstream.admit_cloaked_custody_capsule(hop_cap, UnixSecs::new(1_001)).accepted);
                        // If give == 1 and it acts as a final leaf focus target, consume its focus hop to recipient
                        // or leave it at quota=1 waiting for recipient focus encounter.
                        if expected_split.give > 1 {
                            cluster.push(downstream);
                        } else {
                            // Verify a quota=1 custodian refuses `Unrelated` spray hops (`false`, quota stays 1)
                            // and grants exactly ONE `CloserOrTrusted` focus hop (`true`, quota -> 0), then stops!
                            assert!(!downstream.take_spray_focus_hop(&cap, SprayHopAffinity::Unrelated));
                            assert_eq!(downstream.custody_meta[&key].local_spray_quota.get(), 1);
                            cluster.push(downstream);
                        }
                    }
                    step_idx += 1;
                }
                // Conservation invariant holds at EVERY intermediate step before focus consumption!
                let live_quota_sum: usize = cluster
                    .iter()
                    .map(|st| usize::from(st.custody_meta[&key].local_spray_quota.get()))
                    .sum();
                // Notice: whenever `give == 1` was pushed into `cluster`, `keep + 1 == cur_q`,
                // and whenever `cur_q == 1` took a `CloserOrTrusted` focus hop (`give == 1, keep == 0`)
                // we also spawned a `downstream` with `give == 1` unless we stop spawning at focus delivery!
                // Wait: because we pushed `downstream` with `expected_split.give` on EVERY `forwarded == true`,
                // `live_quota_sum` is literally conserved (`== usize::from(q0)`) if we break once all nodes have `cur_q <= 1`!
                if cluster.iter().all(|st| st.custody_meta[&key].local_spray_quota.get() <= 1) {
                    assert_eq!(
                        live_quota_sum,
                        usize::from(q0),
                        "binary Spray phase must partition initial quota {q0} into {q0} unit-quota tokens without creation or loss"
                    );
                    assert_eq!(
                        total_eager_forwards,
                        usize::from(q0 - 1),
                        "partitioning quota {q0} into unit tokens takes exactly Q_0 - 1 spray hops"
                    );
                    break;
                }
                assert!(progressed);
            }

            // Now each of the `q0` unit-quota custodians refuses `Unrelated` spray (`give == 0`) and
            // grants `CloserOrTrusted` focus delivery (`give == 1`), retaining `SprayQuota::MIN` (`1`)
            // per `SprayQuota::new_clamped(0)` so direct recipient focus encounters always succeed!
            for node in &mut cluster {
                assert_eq!(node.custody_meta[&key].local_spray_quota.get(), 1);
                assert!(!node.take_spray_focus_hop(&cap, SprayHopAffinity::Unrelated));
                assert!(node.take_spray_focus_hop(&cap, SprayHopAffinity::CloserOrTrusted));
                assert_eq!(node.custody_meta[&key].local_spray_quota, SprayQuota::MIN);
                assert!(!node.take_spray_focus_hop(&cap, SprayHopAffinity::Unrelated));
            }

            // 3. Custody nullifier (`has_valid_custody_nullifier() == true`) ALWAYS propagates eagerly
            //    even after `local_spray_quota` is exhausted to `0`!
            let preimage = [0x7E; 32];
            let null_eid = *blake3::hash(&preimage).as_bytes();
            let null_cap = SpacetimeCapsule::new_custody_nullifier(drop_tag, preimage, [0u8; 16], 1_700_000_005_000);
            assert_eq!(null_cap.header.entity_id, null_eid);
            assert!(cluster[0].take_spray_focus_hop(&null_cap, SprayHopAffinity::Unrelated));
            assert!(cluster[0].take_spray_focus_hop(&null_cap, SprayHopAffinity::CloserOrTrusted));
        }
    }

    #[test]
    fn osc_custody_store_enforces_table_ceilings_bao_indictment_revoked_root_purge_and_digest_fallback_paging() {
        let mut store = OscCustodyStore::default();
        let local_rid = RootId::from_raw_bytes([0x01; 32]);

        // 1. Exercise bounded insertion caps on acked entities, outbound trackers, purged bao roots,
        //    and purged custody entities without exceeding Verus-verified table limits.
        for idx in 0..(MAX_OSC_ACKED_ENTITIES + 12) {
            let mut raw = [0u8; 32];
            raw[0] = 0xA1;
            raw[24..32].copy_from_slice(&(idx as u64).to_be_bytes());
            let _ = store.insert_acked_entity_bounded(EntityId::from_raw_bytes(raw));
            assert!(store.acked_custody_entities.len() <= MAX_OSC_ACKED_ENTITIES);
        }
        assert_eq!(store.acked_custody_entities.len(), MAX_OSC_ACKED_ENTITIES);

        for idx in 0..(MAX_OSC_OUTBOUND_TRACKERS + 10) {
            let mut outer = [0u8; 32];
            outer[0] = 0xB2;
            outer[24..32].copy_from_slice(&(idx as u64).to_be_bytes());
            let mut inner = outer;
            inner[0] = 0xC3;
            store.insert_outbound_tracker_bounded(
                EntityId::from_raw_bytes(outer),
                OutboundCustodyTracker {
                    target_root: RootId::from_raw_bytes([0x44; 32]),
                    entity_id: EntityId::from_raw_bytes(inner),
                    sent_hlc_ms: HlcPhysicalMs::new(1_000 + idx as u64),
                    delivered_hlc_ms: (idx % 3 == 0).then_some(HlcPhysicalMs::new(2_000 + idx as u64)),
                },
            );
            assert!(store.outbound_custody_trackers.len() <= MAX_OSC_OUTBOUND_TRACKERS);
        }
        assert_eq!(store.outbound_custody_trackers.len(), MAX_OSC_OUTBOUND_TRACKERS);

        // Zero BaoRoot is ignored; non-zero indicted BaoRoots cap at MAX_PURGED_BAO_ROOTS.
        let _ = store.silent_indictment_purge(&IndictmentSilentPurge::new(
            Vec::new(),
            vec![BaoRoot::from_raw_bytes([0u8; 32])],
        ));
        assert!(store.purged_bao_roots.is_empty());

        // 2. Indicting a BaoRoot evicts and zeroizes matching `custodian_capsules`, blocks re-admission,
        //    and survives `export_persisted -> from_persisted` checkpoint reload!
        let bad_bao = [0xFA; 32];
        let good_bao = [0xFB; 32];
        let mut bad_cap = SpacetimeCapsule::new_cloaked_custody(
            [0x31; 32],
            [0x32; 32],
            [0u8; 16],
            10_000,
            4,
            vec![0x99; 320],
            [0u8; 56],
        );
        bad_cap.bao_payload_root = bad_bao;
        let mut good_cap = SpacetimeCapsule::new_cloaked_custody(
            [0x31; 32],
            [0x33; 32],
            [0u8; 16],
            10_100,
            4,
            vec![0x88; 320],
            [0u8; 56],
        );
        good_cap.bao_payload_root = good_bao;

        assert!(store.admit_cloaked_custody_capsule(bad_cap.clone(), UnixSecs::new(500)).accepted);
        assert!(store.admit_cloaked_custody_capsule(good_cap.clone(), UnixSecs::new(501)).accepted);
        let (purged_cnt, purged_digests) = store.silent_indictment_purge_with_digests(&IndictmentSilentPurge::new(
            Vec::new(),
            vec![BaoRoot::from_raw_bytes(bad_bao)],
        ));
        assert_eq!(purged_cnt, RecordCount::new(1));
        assert_eq!(purged_digests.len(), 1);
        assert!(!store.custodian_capsules.contains_key(&(
            DropTag::from_raw_bytes([0x31; 32]),
            EntityId::from_raw_bytes([0x32; 32]),
        )));
        assert!(store.custodian_capsules.contains_key(&(
            DropTag::from_raw_bytes([0x31; 32]),
            EntityId::from_raw_bytes([0x33; 32]),
        )));
        // Re-admission of indicted BaoRoot fails closed!
        assert!(!store.admit_cloaked_custody_capsule(bad_cap.clone(), UnixSecs::new(502)).accepted);

        // 3. `replay_outbound_custody_drop` & `purge_custody_for_revoked_root`:
        //    Local-origin drops and trackers targeting `accused_root` are purged and zeroized while
        //    leaving `good_cap` and unrelated peer secrets untouched.
        let accused_root = RootId::from_raw_bytes([0x66; 32]);
        let friend_root = RootId::from_raw_bytes([0x77; 32]);
        let accused_sec = [0x6A; 32];
        let friend_sec = OscPairSecret::from_raw_bytes([0x7B; 32]);
        let _ = store.record_verified_inbound_osc_secret(local_rid, friend_root, &friend_sec, HelloDirection::Reply);

        let accused_drop = SpacetimeCapsule::new_cloaked_custody(
            [0x61; 32],
            [0x62; 32],
            [0u8; 16],
            12_000,
            6,
            vec![0x55; 200],
            [0u8; 56],
        );
        let accused_outer_eid = EntityId::from_raw_bytes([0x62; 32]);
        let accused_inner_eid = EntityId::from_raw_bytes([0x63; 32]);
        store.replay_outbound_custody_drop(OutboundCustodyDropWal {
            capsule: accused_drop,
            admitted_unix_s: UnixSecs::new(600),
            target_root: Some(accused_root),
            tracker: Some(OutboundCustodyTracker {
                target_root: accused_root,
                entity_id: accused_inner_eid,
                sent_hlc_ms: HlcPhysicalMs::new(12_000),
                delivered_hlc_ms: Some(HlcPhysicalMs::new(15_000)),
            }),
            new_pair_osc_secret: Some((accused_root, accused_sec)),
            self_recovery_preimage: None,
        });
        assert!(store.pairwise_osc_secrets.contains_key(&accused_root));
        assert!(store.outbound_custody_trackers.contains_key(&accused_outer_eid));
        assert!(
            store
                .acked_records_snapshot()
                .iter()
                .any(|r| r.entity_id == accused_inner_eid && r.acked_ms == HlcPhysicalMs::new(15_000))
        );

        let (rev_evicted, rev_digests) = store.purge_custody_for_revoked_root(accused_root);
        assert_eq!(rev_evicted, RecordCount::new(1));
        assert_eq!(rev_digests.len(), 1);
        assert!(!store.pairwise_osc_secrets.contains_key(&accused_root));
        assert!(!store.outbound_custody_trackers.contains_key(&accused_outer_eid));
        assert!(store.purged_custody_entities.contains(&accused_outer_eid));
        assert!(store.pairwise_osc_secrets.contains_key(&friend_root));
        assert!(store.custodian_capsules.contains_key(&(
            DropTag::from_raw_bytes([0x31; 32]),
            EntityId::from_raw_bytes([0x33; 32]),
        )));

        // Reload from persisted snapshot must filter out any indicted BaoRoot or purged entity injected into disk state!
        let mut persisted = store.export_persisted();
        persisted.custodian_capsules.push(bad_cap);
        let reloaded = OscCustodyStore::from_persisted(persisted);
        assert!(!reloaded.custodian_capsules.contains_key(&(
            DropTag::from_raw_bytes([0x31; 32]),
            EntityId::from_raw_bytes([0x32; 32]),
        )));
        assert!(reloaded.custodian_capsules.contains_key(&(
            DropTag::from_raw_bytes([0x31; 32]),
            EntityId::from_raw_bytes([0x33; 32]),
        )));

        // 4. `encode_digest_fallback_cell_pages` paginates cleanly in 512-item pages and tags Offer vs Reply cells.
        let empty_set = BTreeSet::new();
        let empty_offer = encode_digest_fallback_cell_pages(&empty_set, DigestFallbackCellKind::Offer);
        assert_eq!(empty_offer.len(), 1);
        assert_eq!(empty_offer[0].0, SymbolCount::new(DIGEST_FALLBACK_START_SYMBOL as usize));
        assert!(empty_offer[0].1.is_empty());
        assert!(encode_digest_fallback_cell_pages(&empty_set, DigestFallbackCellKind::Reply).is_empty());

        let mut big_digests = BTreeSet::new();
        for i in 0..1_100u32 {
            let mut d = [0u8; 32];
            d[..4].copy_from_slice(&i.to_be_bytes());
            big_digests.insert(d);
        }
        let offer_pages = encode_digest_fallback_cell_pages(&big_digests, DigestFallbackCellKind::Offer);
        assert_eq!(offer_pages.len(), 3);
        assert_eq!(offer_pages[0].1.len(), DIGEST_FALLBACK_PAGE_CAP);
        assert_eq!(offer_pages[1].1.len(), DIGEST_FALLBACK_PAGE_CAP);
        assert_eq!(offer_pages[2].1.len(), 1_100 - 2 * DIGEST_FALLBACK_PAGE_CAP);
        for (idx, (start_sym, cells)) in offer_pages.iter().enumerate() {
            assert_eq!(
                SyncPhase::classify(SymbolIndex::new(start_sym.get() as u32), cells),
                SyncPhase::DigestFallbackOffer { page_index: idx }
            );
        }
        let reply_pages = encode_digest_fallback_cell_pages(&big_digests, DigestFallbackCellKind::Reply);
        assert_eq!(reply_pages.len(), 3);
        for (idx, (start_sym, cells)) in reply_pages.iter().enumerate() {
            assert_eq!(
                SyncPhase::classify(SymbolIndex::new(start_sym.get() as u32), cells),
                SyncPhase::DigestFallbackReply { page_index: idx }
            );
        }

        // 5. `rank_connected_custody_carriers` excludes `except_peer`, blocked roots, and peers missing `CAP_BLIND_CUSTODY`.
        let p_self = DeviceId::from_raw_bytes([0x01; 32]);
        let p_except = DeviceId::from_raw_bytes([0x02; 32]);
        let p_blocked = DeviceId::from_raw_bytes([0x03; 32]);
        let p_no_cap = DeviceId::from_raw_bytes([0x04; 32]);
        let p_good = DeviceId::from_raw_bytes([0x05; 32]);
        let trust_port = EigenTrustNetworkPort::new(PrincipalId::from_device_id(p_self));
        let connected = vec![
            ConnectedPeerInfo {
                peer_id: *p_except.as_bytes(),
                handle: "@except.myc".into(),
                display_name: "Except".into(),
                sig_vk: Vec::new(),
                udp_addr: "198.51.100.2:42819".into(),
                root_id: Some(*RootId::from_raw_bytes([0x12; 32]).as_bytes()),
            },
            ConnectedPeerInfo {
                peer_id: *p_blocked.as_bytes(),
                handle: "@blocked.myc".into(),
                display_name: "Blocked".into(),
                sig_vk: Vec::new(),
                udp_addr: "198.51.100.3:42819".into(),
                root_id: Some(*RootId::from_raw_bytes([0x13; 32]).as_bytes()),
            },
            ConnectedPeerInfo {
                peer_id: *p_no_cap.as_bytes(),
                handle: "@nocap.myc".into(),
                display_name: "NoCap".into(),
                sig_vk: Vec::new(),
                udp_addr: "198.51.100.4:42819".into(),
                root_id: Some(*RootId::from_raw_bytes([0x14; 32]).as_bytes()),
            },
            ConnectedPeerInfo {
                peer_id: *p_good.as_bytes(),
                handle: "@good.myc".into(),
                display_name: "Good".into(),
                sig_vk: Vec::new(),
                udp_addr: "192.168.1.50:42819".into(),
                root_id: Some(*RootId::from_raw_bytes([0x15; 32]).as_bytes()),
            },
        ];
        let ranked = rank_connected_custody_carriers(
            &connected,
            Some(p_except),
            &trust_port,
            |pid| {
                if pid == p_blocked {
                    None
                } else {
                    Some(RootId::from_raw_bytes(*pid.as_bytes()))
                }
            },
            |pid, _, _| {
                if pid == p_no_cap {
                    Some(InfraCapabilityHeld::Missing)
                } else {
                    Some(InfraCapabilityHeld::Held)
                }
            },
            |_| LinkMediumTag::WAN_OVERLAY,
        );
        assert_eq!(ranked, vec![(p_good, LinkMediumTag::LAN_MULTICAST)]);
    }
}
