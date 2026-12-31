// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logarithmic Post-Quantum Left-Balanced Binary TreeKEM (`Suite 0x03`: ML-KEM-1024 + XChaCha20-Poly1305).
//!
//! Welds the Verus-proven 1-based binary heap kernels (`lkh_sibling_idx`, `lkh_bounds_valid_kernel`,
//! `lkh_required_height_for_members`, `treekem_copath_depth_bound_kernel`) directly into production
//! TreeKEM path updates, copath resolution, and evicted-ancestor rotation checks.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use mycelium_crypto::{
    SuiteId, substrate_for_suite, xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt,
};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::capchain::PeerRootId;
use crate::error::CapsError;
use crate::verified_frontier_caps::{
    EPOCH_REASON_DEVICE_REVOKE, EPOCH_REASON_GENESIS, EPOCH_REASON_MEMBER_ADD,
    EPOCH_REASON_MEMBER_REMOVE, EPOCH_REASON_PCS_HEAL, MAX_LKH_HEIGHT, MAX_TREEKEM_MEMBERS,
    RATCHET_NONCE_BYTES, VerifiedSenderRatchetMachine, lkh_bounds_valid_kernel,
    lkh_required_height_for_members, lkh_sibling_idx, treekem_copath_depth_bound_kernel,
};

const TREEKEM_SUITE_ID: u8 = SuiteId::MlKem1024MlDsa87.as_byte();
const TREEKEM_PARENT_CTX: &str = "mycelium-treekem-parent";
const TREEKEM_NODE_KEM_CTX: &str = "mycelium-treekem-node-kem";
const TREEKEM_ROOT_EPOCH_CTX: &str = "mycelium-treekem-root-epoch";
const TREEKEM_COPATH_AEAD_CTX: &str = "mycelium-treekem-copath-aead";
const TREEKEM_COPATH_AAD_DOMAIN: &[u8; 32] = b"mycelium-treekem-copath-aad-dom1";
const TREEKEM_SYM_LEAF_KEM_CTX: &str = "mycelium-treekem-sym-leaf-kem";
const TREEKEM_BOOTSTRAP_NODE_CTX: &str = "mycelium-treekem-bootstrap-node";

/// Reason an epoch transition was committed in a scope.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeEpochReason {
    Genesis,
    MemberAdd,
    MemberRemove,
    DeviceRevoke,
    PcsHeal,
}

impl ScopeEpochReason {
    /// Canonical `u8` discriminant verified by [`VerifiedSenderRatchetMachine::admit_treekem_pcs_update`].
    #[inline]
    #[must_use]
    pub const fn as_reason_code(self) -> u8 {
        match self {
            Self::Genesis => EPOCH_REASON_GENESIS,
            Self::MemberAdd => EPOCH_REASON_MEMBER_ADD,
            Self::MemberRemove => EPOCH_REASON_MEMBER_REMOVE,
            Self::DeviceRevoke => EPOCH_REASON_DEVICE_REVOKE,
            Self::PcsHeal => EPOCH_REASON_PCS_HEAL,
        }
    }

    /// Whether this commit reason permits an optional `committer_recovery_ct` self-recovery capsule.
    ///
    /// Strictly `false` on [`Self::PcsHeal`], [`Self::MemberRemove`], and [`Self::DeviceRevoke`]
    /// so compromise of a committer's static leaf key never compromises post-heal/post-eviction epochs.
    #[inline]
    #[must_use]
    pub const fn allows_committer_recovery(self) -> bool {
        matches!(self, Self::Genesis | Self::MemberAdd)
    }
}

/// Single `Suite 0x03` (ML-KEM-1024 + XChaCha20-Poly1305) copath ciphertext sealing a 32-byte path secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeKemCopathCiphertext {
    /// 1-based binary heap node index whose `ek_v` received this encapsulation.
    pub target_node_idx: u32,
    /// `Suite 0x03` ML-KEM-1024 ciphertext bytes.
    #[serde(with = "serde_bytes")]
    pub kem_ct: Vec<u8>,
    /// 32-byte path secret sealed with XChaCha20-Poly1305 (`32B ct || 16B Poly1305 tag`).
    #[serde(with = "serde_bytes")]
    pub sealed_path_secret: [u8; 48],
}

/// Logarithmic post-quantum Left-Balanced Binary TreeKEM path update (`O(log2 N)` copath ciphertexts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeKemPathUpdate {
    /// Height `h = ceil(log2(leaf_count))` (`0` for single-member scope, `1..=16` for `2..=65,536`).
    pub tree_height: u8,
    /// Total allocated leaf slots (`0..leaf_count`, including blanked/evicted slots).
    pub leaf_count: u32,
    /// Committer's 0-based leaf slot (`0..leaf_count`).
    pub committer_leaf_idx: u32,
    /// Leaf assignments `(recipient_id, leaf_slot)` established or advertised by this commit.
    pub assigned_leaves: Vec<(PeerRootId, u32)>,
    /// Evicted 0-based leaf slots whose leaves and ancestor paths were blanked/rotated.
    pub evicted_leaves: Vec<u32>,
    /// Updated public `Suite 0x03` encapsulation keys `(node_idx, ek_v)` along the direct path
    /// and for newly assigned leaves.
    pub updated_node_eks: Vec<(u32, Vec<u8>)>,
    /// Copath resolution ciphertexts (`<= ceil(log2 N)` on populated trees).
    pub copath_ciphertexts: Vec<TreeKemCopathCiphertext>,
    /// Optional committer self-recovery ciphertext present ONLY on `Genesis` / `MemberAdd`
    /// bootstrap commits so a cold observer holding the committer's static leaf key can replay them.
    /// Always `None` on `PcsHeal`, `MemberRemove`, and `DeviceRevoke` for strict PCS.
    #[serde(default)]
    pub committer_recovery_ct: Option<TreeKemCopathCiphertext>,
}

/// Internal per-scope Left-Balanced Binary TreeKEM ratchet tree state (all 7 fields strictly private).
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct TreeKemState {
    tree_height: u8,
    leaf_count: u32,
    member_leaves: BTreeMap<[u8; 32], u32>,
    leaf_members: BTreeMap<u32, [u8; 32]>,
    node_eks: BTreeMap<u32, Vec<u8>>,
    local_path_secrets: BTreeMap<u32, [u8; 32]>,
    #[serde(skip)]
    cached_node_dks: BTreeMap<u32, Zeroizing<Vec<u8>>>,
}

impl TreeKemState {
    #[inline]
    #[must_use]
    pub(crate) const fn tree_height(&self) -> u8 {
        self.tree_height
    }

    #[inline]
    #[must_use]
    pub(crate) const fn leaf_count(&self) -> u32 {
        self.leaf_count
    }

    #[inline]
    pub(crate) fn member_root_ids(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.member_leaves.keys().copied()
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_wf(&self) -> bool {
        self.tree_height <= MAX_LKH_HEIGHT
            && (self.leaf_count as usize) <= MAX_TREEKEM_MEMBERS
            && self.member_leaves.len() <= MAX_TREEKEM_MEMBERS
            && self.leaf_members.len() <= MAX_TREEKEM_MEMBERS
            && self.node_eks.len() < (2usize << MAX_LKH_HEIGHT)
            && self.local_path_secrets.len() <= (usize::from(MAX_LKH_HEIGHT) + 1)
    }

    #[cfg(test)]
    pub(crate) fn local_path_secret_values(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.local_path_secrets.values()
    }

    #[cfg(test)]
    pub(crate) const fn member_leaves(&self) -> &BTreeMap<[u8; 32], u32> {
        &self.member_leaves
    }

    #[cfg(test)]
    pub(crate) const fn node_eks(&self) -> &BTreeMap<u32, Vec<u8>> {
        &self.node_eks
    }
}

impl Clone for TreeKemState {
    fn clone(&self) -> Self {
        Self {
            tree_height: self.tree_height,
            leaf_count: self.leaf_count,
            member_leaves: self.member_leaves.clone(),
            leaf_members: self.leaf_members.clone(),
            node_eks: self.node_eks.clone(),
            local_path_secrets: self.local_path_secrets.clone(),
            cached_node_dks: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for TreeKemState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeKemState")
            .field("tree_height", &self.tree_height)
            .field("leaf_count", &self.leaf_count)
            .field("active_members", &self.leaf_members.len())
            .field("populated_nodes", &self.node_eks.len())
            .finish()
    }
}

impl Zeroize for TreeKemState {
    fn zeroize(&mut self) {
        for sec in self.local_path_secrets.values_mut() {
            sec.zeroize();
        }
        self.local_path_secrets.clear();
        self.cached_node_dks.clear();
        self.node_eks.clear();
        self.member_leaves.clear();
        self.leaf_members.clear();
        self.tree_height = 0;
        self.leaf_count = 0;
    }
}

impl Drop for TreeKemState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Compute the required Left-Balanced Binary TreeKEM height (`0` for 1 leaf, `ceil(log2(leaf_count))` for `2..=65,536`).
pub fn treekem_height_for_leaves(leaf_count: u32) -> Result<u8, CapsError> {
    match leaf_count {
        0 => Err(CapsError::InvalidTreeKemGroup("TreeKEM leaf_count must be >= 1")),
        1 => Ok(0),
        n => lkh_required_height_for_members(n as usize)
            .ok_or(CapsError::InvalidTreeKemGroup("TreeKEM leaf_count exceeds 65,536")),
    }
}

/// Resolve the 1-based binary heap copath target node indices for `committer_leaf_idx` in a
/// tree of `leaf_count` leaves given the set of populated (non-blank) node indices.
///
/// For any populated tree (zero blank internal nodes), this returns at most `ceil(log2(leaf_count))`
/// target indices and validates the logarithmic copath depth bound via [`treekem_copath_depth_bound_kernel`].
pub fn resolve_treekem_copath_indices(
    leaf_count: u32,
    committer_leaf_idx: u32,
    populated_nodes: &BTreeSet<u32>,
) -> Result<Vec<(u32, u32)>, CapsError> {
    let height = treekem_height_for_leaves(leaf_count)?;
    if committer_leaf_idx >= leaf_count {
        return Err(CapsError::InvalidLkhTree("committer_leaf_idx out of bounds"));
    }
    let levels = copath_levels_for_leaf(height, committer_leaf_idx)?;
    let mut out = Vec::with_capacity(levels.len());
    let mut hit_levels = 0usize;
    for (sib_idx, parent_idx) in levels {
        let mut resolved = Vec::new();
        resolve_subtree_set(populated_nodes, height, sib_idx, &mut resolved);
        if !resolved.is_empty() {
            hit_levels += 1;
        }
        for target in resolved {
            out.push((target, parent_idx));
        }
    }
    if !treekem_copath_depth_bound_kernel(leaf_count as usize, hit_levels, true) {
        return Err(CapsError::InvalidTreeKemGroup("TreeKEM copath depth bound exceeded"));
    }
    Ok(out)
}

#[inline]
pub(crate) fn leaf_slot_to_node_idx(tree_height: u8, leaf_slot: u32) -> Result<u32, CapsError> {
    if tree_height == 0 {
        if leaf_slot == 0 {
            return Ok(1);
        }
        return Err(CapsError::InvalidLkhTree("leaf_slot out of bounds for height 0"));
    }
    if !lkh_bounds_valid_kernel(tree_height, leaf_slot as usize) {
        return Err(CapsError::InvalidLkhTree("leaf_slot out of bounds for TreeKEM height"));
    }
    Ok((1u32 << tree_height) + leaf_slot)
}

#[inline]
pub(crate) fn is_heap_ancestor(ancestor: u32, descendant: u32) -> bool {
    if ancestor == 0 || descendant == 0 || ancestor > descendant {
        return false;
    }
    let d_anc = 31 - ancestor.leading_zeros();
    let d_desc = 31 - descendant.leading_zeros();
    d_desc >= d_anc && (descendant >> (d_desc - d_anc)) == ancestor
}

#[inline]
pub(crate) fn lowest_common_ancestor(a: u32, b: u32) -> Option<u32> {
    if a == 0 || b == 0 {
        return None;
    }
    let mut cur = a;
    while cur >= 1 {
        if is_heap_ancestor(cur, b) {
            return Some(cur);
        }
        if cur == 1 {
            break;
        }
        cur >>= 1;
    }
    None
}

#[inline]
fn remap_node_idx_for_growth(node_idx: u32, delta_height: u8) -> u32 {
    if delta_height == 0 || node_idx == 0 {
        return node_idx;
    }
    let depth = 31 - node_idx.leading_zeros();
    let offset = node_idx - (1u32 << depth);
    (1u32 << (depth + u32::from(delta_height))) + offset
}

pub(crate) fn grow_tree_to_height(tree: &mut TreeKemState, new_height: u8) {
    if new_height <= tree.tree_height {
        return;
    }
    let delta = new_height - tree.tree_height;
    let old_eks = core::mem::take(&mut tree.node_eks);
    for (k, v) in old_eks {
        tree.node_eks.insert(remap_node_idx_for_growth(k, delta), v);
    }
    let old_secs = core::mem::take(&mut tree.local_path_secrets);
    for (k, v) in old_secs {
        tree.local_path_secrets.insert(remap_node_idx_for_growth(k, delta), v);
    }
    let old_dks = core::mem::take(&mut tree.cached_node_dks);
    for (k, v) in old_dks {
        tree.cached_node_dks.insert(remap_node_idx_for_growth(k, delta), v);
    }
    tree.tree_height = new_height;
}

pub(crate) fn allocate_leaf_slot(
    tree: &mut TreeKemState,
    forbidden_slots: &BTreeSet<u32>,
) -> Result<u32, CapsError> {
    for slot in 0..tree.leaf_count {
        if !tree.leaf_members.contains_key(&slot) && !forbidden_slots.contains(&slot) {
            return Ok(slot);
        }
    }
    if (tree.leaf_count as usize) >= MAX_TREEKEM_MEMBERS {
        return Err(CapsError::CapacityExhausted {
            collection: "treekem_members",
            max: MAX_TREEKEM_MEMBERS,
        });
    }
    let slot = tree.leaf_count;
    tree.leaf_count += 1;
    Ok(slot)
}

pub(crate) fn blank_leaf_and_ancestors(tree: &mut TreeKemState, leaf_slot: u32) -> Result<(), CapsError> {
    if let Some(peer_id) = tree.leaf_members.remove(&leaf_slot) {
        tree.member_leaves.remove(&peer_id);
    }
    if tree.leaf_count == 0 || leaf_slot >= tree.leaf_count {
        return Ok(());
    }
    let mut cur = leaf_slot_to_node_idx(tree.tree_height, leaf_slot)?;
    loop {
        tree.node_eks.remove(&cur);
        if let Some(mut sec) = tree.local_path_secrets.remove(&cur) {
            sec.zeroize();
        }
        tree.cached_node_dks.remove(&cur);
        if cur == 1 {
            break;
        }
        cur >>= 1;
    }
    Ok(())
}

pub(crate) fn blank_strict_ancestors(tree: &mut TreeKemState, leaf_slot: u32) -> Result<(), CapsError> {
    if tree.leaf_count == 0 || leaf_slot >= tree.leaf_count {
        return Ok(());
    }
    let mut cur = leaf_slot_to_node_idx(tree.tree_height, leaf_slot)? >> 1;
    while cur >= 1 {
        tree.node_eks.remove(&cur);
        if let Some(mut sec) = tree.local_path_secrets.remove(&cur) {
            sec.zeroize();
        }
        tree.cached_node_dks.remove(&cur);
        if cur == 1 {
            break;
        }
        cur >>= 1;
    }
    Ok(())
}

/// Deterministically merge concurrent sibling `TreeKemState` branches off the same parent epoch.
///
/// Starts from the canonical `primary_tree`, blanks any member absent from `authorized_roots` or
/// present in `revoked_actors`, and folds every non-revoked newly added member leaf (`MemberAdd`)
/// from `sibling_trees` in canonical `(branch, PeerId)` order while blanking strict ancestors per
/// RFC 9420 §12.1.1 so subsequent commits encapsulate to all concurrently added members.
pub(crate) fn merge_concurrent_branch_trees(
    primary_tree: &TreeKemState,
    sibling_trees: &[&TreeKemState],
    authorized_roots: &BTreeSet<[u8; 32]>,
    revoked_actors: &BTreeMap<[u8; 32], u64>,
) -> TreeKemState {
    let mut merged = primary_tree.clone();
    let evicted_slots: Vec<u32> = merged
        .member_leaves
        .iter()
        .filter(|(id, _)| revoked_actors.contains_key(*id) || !authorized_roots.contains(*id))
        .map(|(_, &slot)| slot)
        .collect();
    let mut forbidden_slots: BTreeSet<u32> = evicted_slots.iter().copied().collect();
    for slot in evicted_slots {
        let _ = blank_leaf_and_ancestors(&mut merged, slot);
    }

    for sib_tree in sibling_trees {
        for (&peer_id, &br_slot) in &sib_tree.member_leaves {
            if !authorized_roots.contains(&peer_id)
                || revoked_actors.contains_key(&peer_id)
                || merged.member_leaves.contains_key(&peer_id)
            {
                continue;
            }
            let Ok(br_leaf_node) = leaf_slot_to_node_idx(sib_tree.tree_height, br_slot) else {
                continue;
            };
            let Some(leaf_ek) = sib_tree.node_eks.get(&br_leaf_node).cloned() else {
                continue;
            };
            let target_slot = if br_slot < merged.leaf_count
                && !merged.leaf_members.contains_key(&br_slot)
                && !forbidden_slots.contains(&br_slot)
            {
                br_slot
            } else {
                let Ok(allocated) = allocate_leaf_slot(&mut merged, &forbidden_slots) else {
                    continue;
                };
                allocated
            };
            forbidden_slots.insert(target_slot);
            merged.member_leaves.insert(peer_id, target_slot);
            merged.leaf_members.insert(target_slot, peer_id);
            if let Ok(req_h) = treekem_height_for_leaves(merged.leaf_count) {
                grow_tree_to_height(&mut merged, req_h);
            }
            if let Ok(target_node) = leaf_slot_to_node_idx(merged.tree_height, target_slot) {
                merged.node_eks.insert(target_node, leaf_ek);
                let _ = blank_strict_ancestors(&mut merged, target_slot);
            }
        }
    }
    merged
}

pub(crate) fn copath_levels_for_leaf(tree_height: u8, leaf_slot: u32) -> Result<Vec<(u32, u32)>, CapsError> {
    let mut cur = leaf_slot_to_node_idx(tree_height, leaf_slot)?;
    let mut levels = Vec::with_capacity(usize::from(tree_height));
    while cur > 1 {
        let sib = lkh_sibling_idx(cur as usize) as u32;
        let parent = cur >> 1;
        levels.push((sib, parent));
        cur = parent;
    }
    Ok(levels)
}

pub(crate) fn resolve_subtree_map(node_eks: &BTreeMap<u32, Vec<u8>>, tree_height: u8, node_idx: u32, out: &mut Vec<u32>) {
    if node_eks.contains_key(&node_idx) {
        out.push(node_idx);
        return;
    }
    let leaf_base = 1u32 << tree_height;
    if node_idx >= leaf_base {
        return;
    }
    resolve_subtree_map(node_eks, tree_height, node_idx << 1, out);
    resolve_subtree_map(node_eks, tree_height, (node_idx << 1) | 1, out);
}

fn resolve_subtree_set(populated: &BTreeSet<u32>, tree_height: u8, node_idx: u32, out: &mut Vec<u32>) {
    if populated.contains(&node_idx) {
        out.push(node_idx);
        return;
    }
    let leaf_base = 1u32 << tree_height;
    if node_idx >= leaf_base {
        return;
    }
    resolve_subtree_set(populated, tree_height, node_idx << 1, out);
    resolve_subtree_set(populated, tree_height, (node_idx << 1) | 1, out);
}

pub(crate) fn derive_treekem_parent_secret(child_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(TREEKEM_PARENT_CTX, child_secret))
}

pub(crate) fn derive_treekem_node_keypair(node_secret: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CapsError> {
    let mut h = blake3::Hasher::new_derive_key(TREEKEM_NODE_KEM_CTX);
    h.update(node_secret);
    let mut seed = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *seed);
    Ok(substrate_for_suite(TREEKEM_SUITE_ID)?.kem_keygen(&seed)?)
}

pub(crate) fn derive_treekem_root_epoch_bytes(s_root: &[u8; 32], scope_id: &[u8; 32], epoch_num: u64) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(TREEKEM_ROOT_EPOCH_CTX);
    h.update(s_root);
    h.update(scope_id);
    h.update(&epoch_num.to_be_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
}

pub(crate) fn derive_symmetric_leaf_kem(
    scope_id: &[u8; 32],
    recipient_id: &[u8; 32],
    sym_key: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CapsError> {
    let mut h = blake3::Hasher::new_derive_key(TREEKEM_SYM_LEAF_KEM_CTX);
    h.update(scope_id);
    h.update(recipient_id);
    h.update(sym_key);
    let mut seed = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *seed);
    Ok(substrate_for_suite(TREEKEM_SUITE_ID)?.kem_keygen(&seed)?)
}

pub(crate) fn derive_bootstrap_node_secret(
    bootstrap_seed: &[u8; 32],
    scope_id: &[u8; 32],
    node_idx: u32,
) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(TREEKEM_BOOTSTRAP_NODE_CTX);
    h.update(bootstrap_seed);
    h.update(scope_id);
    h.update(&node_idx.to_be_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn build_treekem_copath_aead(
    kem_ss: &[u8; 32],
    scope_id: &[u8; 32],
    parent_epoch_tag: &[u8; 8],
    epoch_num: u64,
    epoch_tag: &[u8; 8],
    target_node_idx: u32,
    path_node_idx: u32,
) -> (Zeroizing<[u8; 32]>, [u8; RATCHET_NONCE_BYTES], [u8; 96]) {
    let mut aad = [0u8; 96];
    aad[0..32].copy_from_slice(scope_id);
    aad[32..40].copy_from_slice(parent_epoch_tag);
    aad[40..48].copy_from_slice(&epoch_num.to_be_bytes());
    aad[48..56].copy_from_slice(epoch_tag);
    aad[56..60].copy_from_slice(&target_node_idx.to_be_bytes());
    aad[60..64].copy_from_slice(&path_node_idx.to_be_bytes());
    aad[64..96].copy_from_slice(TREEKEM_COPATH_AAD_DOMAIN);

    let mut h = blake3::Hasher::new_derive_key(TREEKEM_COPATH_AEAD_CTX);
    h.update(kem_ss);
    h.update(&aad);
    let mut kn = Zeroizing::new([0u8; 56]);
    h.finalize_xof().fill(&mut *kn);
    let key: [u8; 32] = kn[0..32].try_into().unwrap();
    let nonce: [u8; RATCHET_NONCE_BYTES] = kn[32..56].try_into().unwrap();
    (Zeroizing::new(key), nonce, aad)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_treekem_path_secret(
    kem_ss: &[u8; 32],
    scope_id: &[u8; 32],
    parent_epoch_tag: &[u8; 8],
    epoch_num: u64,
    epoch_tag: &[u8; 8],
    target_node_idx: u32,
    path_node_idx: u32,
    path_secret: &[u8; 32],
) -> Result<[u8; 48], CapsError> {
    let (key, nonce, aad) = build_treekem_copath_aead(
        kem_ss, scope_id, parent_epoch_tag, epoch_num, epoch_tag, target_node_idx, path_node_idx,
    );
    let ct = xchacha20_poly1305_encrypt(&key, &nonce, &aad, path_secret)?;
    if ct.len() != 48 {
        return Err(CapsError::TreeKemDecapsFailed);
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&ct);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn open_treekem_path_secret(
    kem_ss: &[u8; 32],
    scope_id: &[u8; 32],
    parent_epoch_tag: &[u8; 8],
    epoch_num: u64,
    epoch_tag: &[u8; 8],
    target_node_idx: u32,
    path_node_idx: u32,
    sealed_path_secret: &[u8; 48],
) -> Result<Zeroizing<[u8; 32]>, CapsError> {
    let (key, nonce, aad) = build_treekem_copath_aead(
        kem_ss, scope_id, parent_epoch_tag, epoch_num, epoch_tag, target_node_idx, path_node_idx,
    );
    let pt = xchacha20_poly1305_decrypt_zeroizing(&key, &nonce, &aad, sealed_path_secret)
        .map_err(|_| CapsError::TreeKemDecapsFailed)?;
    if pt.len() != 32 {
        return Err(CapsError::TreeKemDecapsFailed);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&pt);
    Ok(Zeroizing::new(out))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decaps_treekem_ciphertext(
    ek: &[u8],
    dk: &[u8],
    scope_id: &[u8; 32],
    parent_epoch_tag: &[u8; 8],
    epoch_num: u64,
    epoch_tag: &[u8; 8],
    ct: &TreeKemCopathCiphertext,
    path_node_idx: u32,
) -> Result<Zeroizing<[u8; 32]>, CapsError> {
    let sub = substrate_for_suite(TREEKEM_SUITE_ID)?;
    let ss = sub
        .kem_decaps(dk, ek, &ct.kem_ct)
        .map_err(|_| CapsError::TreeKemDecapsFailed)?;
    open_treekem_path_secret(
        &ss.0,
        scope_id,
        parent_epoch_tag,
        epoch_num,
        epoch_tag,
        ct.target_node_idx,
        path_node_idx,
        &ct.sealed_path_secret,
    )
}

pub(crate) fn validate_treekem_update(
    update: &TreeKemPathUpdate,
    reason: ScopeEpochReason,
) -> Result<(), CapsError> {
    if !reason.allows_committer_recovery() && update.committer_recovery_ct.is_some() {
        return Err(CapsError::InvalidTreeKemGroup(
            "committer_recovery_ct prohibited on PCS/revocation commit",
        ));
    }
    let expected_h = treekem_height_for_leaves(update.leaf_count)?;
    if update.tree_height != expected_h {
        return Err(CapsError::InvalidTreeKemGroup("tree_height does not match leaf_count"));
    }
    if update.committer_leaf_idx >= update.leaf_count {
        return Err(CapsError::InvalidLkhTree("committer_leaf_idx >= leaf_count"));
    }
    let committer_node = leaf_slot_to_node_idx(expected_h, update.committer_leaf_idx)?;
    let max_node_excl = 2u32 << expected_h;

    let mut evicted_forbidden: BTreeSet<u32> = BTreeSet::new();
    let mut evicted_leaf_nodes: BTreeSet<u32> = BTreeSet::new();
    for &ev_slot in &update.evicted_leaves {
        if ev_slot >= update.leaf_count || ev_slot == update.committer_leaf_idx {
            return Err(CapsError::InvalidTreeKemGroup("invalid evicted leaf slot"));
        }
        let mut cur = leaf_slot_to_node_idx(expected_h, ev_slot)?;
        evicted_leaf_nodes.insert(cur);
        loop {
            evicted_forbidden.insert(cur);
            if cur == 1 {
                break;
            }
            cur >>= 1;
        }
    }

    let mut evicted_ancestors_rotated = update
        .updated_node_eks
        .iter()
        .all(|(idx, _)| !evicted_leaf_nodes.contains(idx));

    let copath_levels = copath_levels_for_leaf(expected_h, update.committer_leaf_idx)?;
    let mut hit_levels: BTreeSet<usize> = BTreeSet::new();
    let mut seen_targets: Vec<u32> = Vec::with_capacity(update.copath_ciphertexts.len());

    if update.copath_ciphertexts.len() > update.leaf_count as usize {
        return Err(CapsError::InvalidTreeKemGroup("copath_ciphertexts exceeds leaf_count"));
    }

    for ct in &update.copath_ciphertexts {
        if ct.target_node_idx == 0 || ct.target_node_idx >= max_node_excl {
            return Err(CapsError::InvalidTreeKemGroup("copath target_node_idx out of range"));
        }
        if evicted_forbidden.contains(&ct.target_node_idx) {
            evicted_ancestors_rotated = false;
        }
        let Some(lvl) = copath_levels
            .iter()
            .position(|&(sib_idx, _)| is_heap_ancestor(sib_idx, ct.target_node_idx))
        else {
            return Err(CapsError::InvalidTreeKemGroup("copath target outside committer copath"));
        };
        hit_levels.insert(lvl);
        if seen_targets.iter().any(|&prev| {
            prev == ct.target_node_idx
                || is_heap_ancestor(prev, ct.target_node_idx)
                || is_heap_ancestor(ct.target_node_idx, prev)
        }) {
            return Err(CapsError::InvalidTreeKemGroup("overlapping copath target subtrees"));
        }
        seen_targets.push(ct.target_node_idx);
    }

    if let Some(ref rec_ct) = update.committer_recovery_ct
        && rec_ct.target_node_idx != committer_node
    {
        return Err(CapsError::InvalidTreeKemGroup("committer_recovery_ct target mismatch"));
    }

    if !VerifiedSenderRatchetMachine::admit_treekem_pcs_update(
        reason.as_reason_code(),
        update.committer_recovery_ct.is_some(),
        update.leaf_count as usize,
        hit_levels.len(),
        evicted_ancestors_rotated,
    ) {
        return Err(CapsError::InvalidTreeKemGroup("TreeKEM copath depth or eviction bound violated"));
    }
    Ok(())
}

/// Apply a validated [`TreeKemPathUpdate`] on a receiver, decapsulating its unique copath path
/// secret and returning `(root_epoch_secret_bytes, updated_tree)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_treekem_update(
    base_tree: &TreeKemState,
    scope_id: &[u8; 32],
    parent_epoch_tag: &[u8; 8],
    epoch_num: u64,
    epoch_tag: &[u8; 8],
    upd: &TreeKemPathUpdate,
    local_id: [u8; 32],
    leaf_pair_fn: impl FnOnce() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CapsError>,
) -> Result<(Zeroizing<[u8; 32]>, TreeKemState), CapsError> {
    if (upd.leaf_count as usize) > MAX_TREEKEM_MEMBERS || upd.tree_height > MAX_LKH_HEIGHT {
        return Err(CapsError::CapacityExhausted {
            collection: "treekem_members",
            max: MAX_TREEKEM_MEMBERS,
        });
    }
    let mut next_tree = base_tree.clone();
    if next_tree.leaf_count == 0 {
        next_tree.tree_height = upd.tree_height;
        next_tree.leaf_count = upd.leaf_count;
    } else {
        if upd.tree_height < next_tree.tree_height {
            return Err(CapsError::InvalidTreeKemGroup("TreeKEM height cannot shrink"));
        }
        grow_tree_to_height(&mut next_tree, upd.tree_height);
        next_tree.leaf_count = next_tree.leaf_count.max(upd.leaf_count);
    }

    let prior_local_slot = next_tree.member_leaves.get(&local_id).copied();
    for &ev_slot in &upd.evicted_leaves {
        if prior_local_slot == Some(ev_slot) {
            return Err(CapsError::UnauthorizedRevoker);
        }
        blank_leaf_and_ancestors(&mut next_tree, ev_slot)?;
    }

    for &(peer_id, slot) in &upd.assigned_leaves {
        if slot >= next_tree.leaf_count {
            return Err(CapsError::InvalidLkhTree("assigned leaf slot out of bounds"));
        }
        let is_new_or_moved = base_tree.member_leaves.get(&peer_id) != Some(&slot);
        if let Some(prev_peer) = next_tree.leaf_members.insert(slot, peer_id)
            && prev_peer != peer_id
        {
            next_tree.member_leaves.remove(&prev_peer);
        }
        next_tree.member_leaves.insert(peer_id, slot);
        if is_new_or_moved {
            blank_strict_ancestors(&mut next_tree, slot)?;
        }
    }

    let my_leaf_slot = next_tree
        .member_leaves
        .get(&local_id)
        .copied()
        .ok_or(CapsError::TreeKemDecapsFailed)?;
    if upd.evicted_leaves.contains(&my_leaf_slot) {
        return Err(CapsError::UnauthorizedRevoker);
    }

    let my_leaf_node = leaf_slot_to_node_idx(next_tree.tree_height, my_leaf_slot)?;
    let committer_node = leaf_slot_to_node_idx(next_tree.tree_height, upd.committer_leaf_idx)?;

    let (start_node_idx, start_secret) = if my_leaf_slot == upd.committer_leaf_idx {
        let rec_ct = upd.committer_recovery_ct.as_ref().ok_or(CapsError::TreeKemDecapsFailed)?;
        let (ek, dk) = leaf_pair_fn()?;
        let s_leaf = decaps_treekem_ciphertext(
            &ek, &dk, scope_id, parent_epoch_tag, epoch_num, epoch_tag, rec_ct, committer_node,
        )?;
        (committer_node, s_leaf)
    } else {
        let mut matched: Option<(u32, &TreeKemCopathCiphertext)> = None;
        let mut anc = my_leaf_node;
        loop {
            if let Some(ct) = upd.copath_ciphertexts.iter().find(|c| c.target_node_idx == anc) {
                matched = Some((anc, ct));
                break;
            }
            if anc == 1 {
                break;
            }
            anc >>= 1;
        }
        let (target_node, ct) = matched.ok_or(CapsError::TreeKemDecapsFailed)?;
        let parent_idx = lowest_common_ancestor(target_node, committer_node)
            .ok_or(CapsError::InvalidTreeKemGroup("no LCA between target and committer"))?;

        let mut decapped: Option<Zeroizing<[u8; 32]>> = None;
        if let Some(node_sec) = next_tree.local_path_secrets.get(&target_node).copied() {
            let (ek_v, dk_v) = if let (Some(ek_c), Some(dk_c)) =
                (next_tree.node_eks.get(&target_node), next_tree.cached_node_dks.get(&target_node))
            {
                (ek_c.clone(), dk_c.clone())
            } else {
                let (ek_d, dk_d) = derive_treekem_node_keypair(&node_sec)?;
                next_tree.cached_node_dks.insert(target_node, dk_d.clone());
                (ek_d, dk_d)
            };
            if let Ok(sec) = decaps_treekem_ciphertext(
                &ek_v, &dk_v, scope_id, parent_epoch_tag, epoch_num, epoch_tag, ct, parent_idx,
            ) {
                decapped = Some(sec);
            }
        }
        if decapped.is_none() && target_node == my_leaf_node {
            let (ek, dk) = leaf_pair_fn()?;
            decapped = Some(decaps_treekem_ciphertext(
                &ek, &dk, scope_id, parent_epoch_tag, epoch_num, epoch_tag, ct, parent_idx,
            )?);
        }
        (parent_idx, decapped.ok_or(CapsError::TreeKemDecapsFailed)?)
    };

    let mut upd_ek_lookup: BTreeMap<u32, &[u8]> = BTreeMap::new();
    for (node_idx, ek) in &upd.updated_node_eks {
        next_tree.node_eks.insert(*node_idx, ek.clone());
        upd_ek_lookup.insert(*node_idx, ek.as_slice());
    }

    let mut cur_node = start_node_idx;
    let mut cur_sec = start_secret;
    let mut s_root = Zeroizing::new([0u8; 32]);
    loop {
        let (ek_v, dk_v) = derive_treekem_node_keypair(&cur_sec)?;
        if let Some(advertised_ek) = upd_ek_lookup.get(&cur_node)
            && *advertised_ek != ek_v.as_slice()
        {
            return Err(CapsError::TreeKemConfirmationFailed);
        }
        next_tree.local_path_secrets.insert(cur_node, *cur_sec);
        next_tree.cached_node_dks.insert(cur_node, dk_v);
        next_tree.node_eks.insert(cur_node, ek_v);
        if cur_node == 1 {
            *s_root = *cur_sec;
            break;
        }
        cur_node >>= 1;
        cur_sec = derive_treekem_parent_secret(&cur_sec);
    }

    Ok((derive_treekem_root_epoch_bytes(&s_root, scope_id, epoch_num), next_tree))
}

pub(crate) type PopulatedTreeKemBootstrap = (Zeroizing<[u8; 32]>, BTreeSet<[u8; 32]>, TreeKemState);

/// Build a populated Left-Balanced Binary TreeKEM state at epoch 1 for `members` from a shared
/// `bootstrap_seed`, returning `(root_epoch_secret_bytes, member_roots, tree)`.
pub(crate) fn build_populated_treekem_state(
    scope_id: [u8; 32],
    bootstrap_seed: &[u8; 32],
    members: &[([u8; 32], Vec<u8>)],
    local_leaf_idx: u32,
) -> Result<PopulatedTreeKemBootstrap, CapsError> {
    if members.len() > MAX_TREEKEM_MEMBERS {
        return Err(CapsError::CapacityExhausted {
            collection: "treekem_members",
            max: MAX_TREEKEM_MEMBERS,
        });
    }
    let leaf_count = u32::try_from(members.len())
        .map_err(|_| CapsError::InvalidTreeKemGroup("too many members"))?;
    let height = treekem_height_for_leaves(leaf_count)?;
    if local_leaf_idx >= leaf_count {
        return Err(CapsError::InvalidLkhTree("local_leaf_idx out of bounds"));
    }
    let mut tree = TreeKemState {
        tree_height: height,
        leaf_count,
        member_leaves: BTreeMap::new(),
        leaf_members: BTreeMap::new(),
        node_eks: BTreeMap::new(),
        local_path_secrets: BTreeMap::new(),
        cached_node_dks: BTreeMap::new(),
    };
    let mut roots = BTreeSet::new();
    for (idx, (peer_id, ek)) in members.iter().enumerate() {
        let slot = idx as u32;
        let node_idx = leaf_slot_to_node_idx(height, slot)?;
        tree.member_leaves.insert(*peer_id, slot);
        tree.leaf_members.insert(slot, *peer_id);
        tree.node_eks.insert(node_idx, ek.clone());
        roots.insert(*peer_id);
    }
    let local_node = leaf_slot_to_node_idx(height, local_leaf_idx)?;
    let mut local_path_set = BTreeSet::new();
    let mut cur = local_node;
    while cur >= 1 {
        local_path_set.insert(cur);
        if cur == 1 {
            break;
        }
        cur >>= 1;
    }
    let internal_limit = 1u32 << height;
    let mut s_root = Zeroizing::new([0u8; 32]);
    for node_idx in 1..internal_limit {
        let s_v = derive_bootstrap_node_secret(bootstrap_seed, &scope_id, node_idx);
        let (ek_v, dk_v) = derive_treekem_node_keypair(&s_v)?;
        tree.node_eks.insert(node_idx, ek_v);
        if node_idx == 1 {
            *s_root = *s_v;
        }
        if local_path_set.contains(&node_idx) {
            tree.local_path_secrets.insert(node_idx, *s_v);
            tree.cached_node_dks.insert(node_idx, dk_v);
        }
    }
    if height == 0 {
        let s_v = derive_bootstrap_node_secret(bootstrap_seed, &scope_id, 1);
        *s_root = *s_v;
        tree.local_path_secrets.insert(1, *s_v);
    }
    Ok((derive_treekem_root_epoch_bytes(&s_root, &scope_id, 1), roots, tree))
}

/// Commit a TreeKEM epoch path update (evictions, leaf assignments, height growth, direct path
/// rotation, and `<= ceil(log2 N)` copath encapsulations), returning `(epoch_secret_bytes, epoch_tag_bytes, tree_update, next_tree)`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn build_treekem_path_update(
    base_tree: &TreeKemState,
    scope_id: &[u8; 32],
    parent_epoch_tag: &[u8; 8],
    new_ep: u64,
    committer_root_id: [u8; 32],
    reason: ScopeEpochReason,
    filtered_roots: &BTreeSet<[u8; 32]>,
    merged_rev: &BTreeMap<[u8; 32], u64>,
    active_recip_eks: &[([u8; 32], Vec<u8>)],
    active_recip_ids: &BTreeSet<[u8; 32]>,
    epoch_tag_fn: impl Fn(&[u8; 32]) -> [u8; 8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 8], TreeKemPathUpdate, TreeKemState), CapsError> {
    if !base_tree.is_wf() || active_recip_eks.len() > MAX_TREEKEM_MEMBERS {
        return Err(CapsError::CapacityExhausted {
            collection: "treekem_members",
            max: MAX_TREEKEM_MEMBERS,
        });
    }
    let mut next_tree = base_tree.clone();
    let was_empty_tree = next_tree.leaf_count == 0;
    let is_member_remove = reason == ScopeEpochReason::MemberRemove;
    let allow_committer_recovery = reason.allows_committer_recovery();

    let mut evicted_leaves: Vec<u32> = Vec::new();
    let existing_pairs: Vec<([u8; 32], u32)> =
        next_tree.member_leaves.iter().map(|(&id, &slot)| (id, slot)).collect();
    for (peer_id, slot) in existing_pairs {
        let explicitly_revoked = merged_rev.contains_key(&peer_id);
        let omitted_on_remove = is_member_remove
            && !active_recip_ids.is_empty()
            && !active_recip_ids.contains(&peer_id)
            && !filtered_roots.contains(&peer_id);
        if explicitly_revoked || omitted_on_remove {
            evicted_leaves.push(slot);
        }
    }
    evicted_leaves.sort_unstable();
    evicted_leaves.dedup();
    let evicted_set: BTreeSet<u32> = evicted_leaves.iter().copied().collect();
    for &ev_slot in &evicted_leaves {
        blank_leaf_and_ancestors(&mut next_tree, ev_slot)?;
    }

    let mut newly_assigned: Vec<([u8; 32], u32, Vec<u8>)> = Vec::new();
    let mut freshly_added_slots: Vec<u32> = Vec::new();
    for (rid, ek) in active_recip_eks {
        if let Some(&slot) = next_tree.member_leaves.get(rid) {
            newly_assigned.push((*rid, slot, ek.clone()));
        } else {
            let slot = allocate_leaf_slot(&mut next_tree, &evicted_set)?;
            next_tree.member_leaves.insert(*rid, slot);
            next_tree.leaf_members.insert(slot, *rid);
            newly_assigned.push((*rid, slot, ek.clone()));
            freshly_added_slots.push(slot);
        }
    }

    let committer_leaf_idx = if let Some(&slot) = next_tree.member_leaves.get(&committer_root_id) {
        slot
    } else {
        let slot = allocate_leaf_slot(&mut next_tree, &evicted_set)?;
        next_tree.member_leaves.insert(committer_root_id, slot);
        next_tree.leaf_members.insert(slot, committer_root_id);
        freshly_added_slots.push(slot);
        slot
    };

    let new_height = treekem_height_for_leaves(next_tree.leaf_count)?;
    grow_tree_to_height(&mut next_tree, new_height);

    // RFC 9420 §12.1.1: adding a new leaf MUST blank every strict ancestor on its path
    // to the root so copath resolution descends past pre-join internal nodes down to the
    // new member's leaf EK (preserving both new-member joinability and Forward Secrecy).
    for &slot in &freshly_added_slots {
        blank_strict_ancestors(&mut next_tree, slot)?;
    }

    let mut updated_eks_map: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (_, slot, ek) in &newly_assigned {
        let node_idx = leaf_slot_to_node_idx(new_height, *slot)?;
        if freshly_added_slots.contains(slot) || !next_tree.node_eks.contains_key(&node_idx) {
            next_tree.node_eks.insert(node_idx, ek.clone());
            updated_eks_map.insert(node_idx, ek.clone());
        }
    }

    let committer_static_ek = active_recip_eks
        .iter()
        .find(|(id, _)| *id == committer_root_id)
        .map(|(_, ek)| ek.clone());

    let mut s_leaf = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(&mut *s_leaf).map_err(|_| mycelium_crypto::CryptoError::RngFailure)?;

    let committer_node_idx = leaf_slot_to_node_idx(new_height, committer_leaf_idx)?;
    let mut direct_path_secrets: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
    let mut cur_node = committer_node_idx;
    let mut cur_sec = Zeroizing::new(*s_leaf);

    for s in next_tree.local_path_secrets.values_mut() {
        s.zeroize();
    }
    next_tree.local_path_secrets.clear();
    next_tree.cached_node_dks.clear();

    loop {
        let (ek_v, dk_v) = derive_treekem_node_keypair(&cur_sec)?;
        next_tree.node_eks.insert(cur_node, ek_v.clone());
        updated_eks_map.insert(cur_node, ek_v);
        next_tree.local_path_secrets.insert(cur_node, *cur_sec);
        next_tree.cached_node_dks.insert(cur_node, dk_v);
        direct_path_secrets.insert(cur_node, Zeroizing::new(*cur_sec));
        if cur_node == 1 {
            break;
        }
        cur_node >>= 1;
        cur_sec = derive_treekem_parent_secret(&cur_sec);
    }

    let s_root = direct_path_secrets
        .get(&1)
        .ok_or(CapsError::InvalidTreeKemGroup("missing root path secret"))?;
    let new_sec_bytes = derive_treekem_root_epoch_bytes(s_root, scope_id, new_ep);
    let new_tag_bytes = epoch_tag_fn(&new_sec_bytes);

    let copath_levels = copath_levels_for_leaf(new_height, committer_leaf_idx)?;
    let mut copath_ciphertexts: Vec<TreeKemCopathCiphertext> = Vec::with_capacity(copath_levels.len());
    let sub = substrate_for_suite(TREEKEM_SUITE_ID)?;
    for (sib_idx, parent_idx) in copath_levels {
        let parent_sec = direct_path_secrets
            .get(&parent_idx)
            .ok_or(CapsError::InvalidTreeKemGroup("missing parent path secret"))?;
        let mut targets = Vec::new();
        resolve_subtree_map(&next_tree.node_eks, new_height, sib_idx, &mut targets);
        for target_node_idx in targets {
            let target_ek = next_tree
                .node_eks
                .get(&target_node_idx)
                .ok_or(CapsError::InvalidTreeKemGroup("resolved copath target missing ek"))?;
            let (kem_ct, ss) = sub.kem_encaps(target_ek)?;
            let sealed_path_secret = seal_treekem_path_secret(
                &ss.0,
                scope_id,
                parent_epoch_tag,
                new_ep,
                &new_tag_bytes,
                target_node_idx,
                parent_idx,
                parent_sec,
            )?;
            copath_ciphertexts.push(TreeKemCopathCiphertext {
                target_node_idx,
                kem_ct,
                sealed_path_secret,
            });
        }
    }

    let committer_recovery_ct = if allow_committer_recovery
        && let Some(ref static_ek) = committer_static_ek
    {
        let (kem_ct, ss) = sub.kem_encaps(static_ek)?;
        let sealed_path_secret = seal_treekem_path_secret(
            &ss.0,
            scope_id,
            parent_epoch_tag,
            new_ep,
            &new_tag_bytes,
            committer_node_idx,
            committer_node_idx,
            &s_leaf,
        )?;
        Some(TreeKemCopathCiphertext {
            target_node_idx: committer_node_idx,
            kem_ct,
            sealed_path_secret,
        })
    } else {
        None
    };

    let advertise_all = was_empty_tree || allow_committer_recovery;
    let assigned_leaves: Vec<(PeerRootId, u32)> = if advertise_all {
        next_tree
            .leaf_members
            .iter()
            .map(|(&slot, &peer_id)| (peer_id, slot))
            .collect()
    } else {
        next_tree
            .leaf_members
            .iter()
            .filter(|&(&slot, &peer_id)| base_tree.member_leaves.get(&peer_id) != Some(&slot))
            .map(|(&slot, &peer_id)| (peer_id, slot))
            .collect()
    };

    let tree_update = TreeKemPathUpdate {
        tree_height: new_height,
        leaf_count: next_tree.leaf_count,
        committer_leaf_idx,
        assigned_leaves,
        evicted_leaves,
        updated_node_eks: updated_eks_map.into_iter().collect(),
        copath_ciphertexts,
        committer_recovery_ct,
    };
    validate_treekem_update(&tree_update, reason)?;
    Ok((new_sec_bytes, new_tag_bytes, tree_update, next_tree))
}
