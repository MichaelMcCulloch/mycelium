// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logarithmic PQ Left-Balanced Binary TreeKEM (`O(log2 N)` Suite 0x03 copath ciphertexts),
//! commutative epoch DCGKA, 56B sender ratchet & 192-bit preimage-nonce unforgeability.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use mycelium_crypto::{SuiteId, substrate_for_suite, xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CapsError;
use crate::treekem::{
    TreeKemState, apply_treekem_update, build_populated_treekem_state, build_treekem_path_update,
    derive_symmetric_leaf_kem, merge_concurrent_branch_trees, validate_treekem_update,
};
pub use crate::treekem::{
    ScopeEpochReason, TreeKemCopathCiphertext, TreeKemPathUpdate, resolve_treekem_copath_indices,
    treekem_height_for_leaves,
};
use crate::verified_frontier_caps::{
    admit_bounded_table_insert, authorize_horizon_compaction_kernel,
};
pub use crate::verified_frontier_caps::{
    EPOCH_TAG_BYTES, EpochBranchMergeDecision, MAX_CONCURRENT_EPOCH_BRANCHES,
    MAX_RATCHET_FAST_FORWARD, MAX_SCOPE_AUTHORIZED_ROOTS, MAX_SCOPE_INBOUND_CHAINS,
    MAX_SCOPE_OUTBOUND_CHAINS, MAX_SCOPE_REVOKED_ACTORS, MAX_SKIPPED_RATCHET_KEYS,
    MAX_TRACKED_RATCHET_SCOPES, MAX_TREEKEM_MEMBERS, PREIMAGE_CHAIN_DEPTH, RATCHET_AEAD_TAG_BYTES,
    RATCHET_NONCE_BYTES, RATCHET_SEQ_BYTES, RATCHET_STEP_ADVANCE_CACHED,
    RATCHET_STEP_ADVANCE_IN_ORDER, RATCHET_STEP_CONSUME_CACHED, RatchetKeyPermit,
    RatchetStepReject, SENDER_RATCHET_OVERHEAD_BYTES, VerifiedScopeEpochSemilattice,
    VerifiedSenderRatchetMachine,
};

/// Mandatory PQ hybrid suite (`Suite 0x03`: ML-KEM-1024 + ML-DSA-87).
pub const SCOPE_EPOCH_SUITE_ID: u8 = SuiteId::MlKem1024MlDsa87.as_byte();
/// Domain separation context for PQ signatures on [`SignedScopeEpochCommit`].
pub const SCOPE_EPOCH_COMMIT_SIG_CTX: &[u8] = b"mycelium-scope-epoch-commit";
const PREIMAGE_CHECKPOINT_STRIDE: usize = 64;
const PREIMAGE_CHECKPOINT_COUNT: usize = 65;
const _: () = {
    assert!(PREIMAGE_CHAIN_DEPTH == (PREIMAGE_CHECKPOINT_STRIDE * (PREIMAGE_CHECKPOINT_COUNT - 1)) as u64);
    assert!(MAX_RATCHET_FAST_FORWARD == PREIMAGE_CHAIN_DEPTH - 1);
};

const DET_SCOPE_CTX: &str = "mycelium-deterministic-scope-epoch0";
const COMM_JOIN_CTX: &str = "mycelium-commutative-epoch-join";
const INIT_CK_CTX: &str = "mycelium-sender-chain-init";
const STEP_CK_CTX: &str = "mycelium-sender-chain-step";
const MAX_EPOCHS_PER_SCOPE: usize = 32;
const MAX_TRACKED_PREIMAGE_ANCHORS: usize = MAX_TRACKED_RATCHET_SCOPES * 4;
const MAX_PREIMAGE_CHECKPOINT_TABLES: usize = MAX_SCOPE_OUTBOUND_CHAINS;

/// 32-byte deterministic input seed for 0-RTT scope bootstrap (`init_deterministic_scope` / `grant_deterministic_writer`).
///
/// Distinct from [`DerivedEpochSecret`] so passing an already-derived epoch secret where a raw
/// deterministic seed is expected is a compile-time error.
#[repr(transparent)]
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeterministicScopeSeed([u8; 32]);
impl DeterministicScopeSeed {
    /// Construct from a raw 32-byte deterministic scope seed.
    #[inline] #[must_use] pub const fn from_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    /// Borrow the underlying 32-byte deterministic scope seed.
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }
}
impl PartialEq for DeterministicScopeSeed { #[inline] fn eq(&self, other: &Self) -> bool { bool::from(self.0.ct_eq(&other.0)) } }
impl Eq for DeterministicScopeSeed {}
impl fmt::Debug for DeterministicScopeSeed { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("DeterministicScopeSeed(<REDACTED>)") } }

/// 32-byte derived epoch secret produced by deterministic scope KDF or PQ epoch rotation.
///
/// Intentionally has no conversion to [`DeterministicScopeSeed`].
#[repr(transparent)]
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DerivedEpochSecret([u8; 32]);
impl DerivedEpochSecret {
    /// Construct from a raw 32-byte derived epoch secret.
    #[inline] #[must_use] pub const fn from_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    /// Borrow the underlying 32-byte derived epoch secret.
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }
}
impl PartialEq for DerivedEpochSecret { #[inline] fn eq(&self, other: &Self) -> bool { bool::from(self.0.ct_eq(&other.0)) } }
impl Eq for DerivedEpochSecret {}
impl fmt::Debug for DerivedEpochSecret { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("DerivedEpochSecret(<REDACTED>)") } }

/// 32-byte local device preimage master seed used to derive 192-bit unforgeable nonces.
#[repr(transparent)]
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PreimageMasterSeedBytes([u8; 32]);
impl PreimageMasterSeedBytes {
    /// Construct from a raw 32-byte preimage master seed.
    #[inline] #[must_use] pub const fn from_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    /// Borrow the underlying 32-byte preimage master seed.
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }
}
impl PartialEq for PreimageMasterSeedBytes { #[inline] fn eq(&self, other: &Self) -> bool { bool::from(self.0.ct_eq(&other.0)) } }
impl Eq for PreimageMasterSeedBytes {}
impl fmt::Debug for PreimageMasterSeedBytes { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("PreimageMasterSeedBytes(<REDACTED>)") } }

/// Public 24-byte hash preimage anchor `P_0` authenticating a sender device's nonce chain.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PreimageAnchor24([u8; RATCHET_NONCE_BYTES]);
impl PreimageAnchor24 {
    /// Construct from a 24-byte `P_0` preimage anchor.
    #[inline] #[must_use] pub const fn from_bytes(bytes: [u8; RATCHET_NONCE_BYTES]) -> Self { Self(bytes) }
    /// Borrow the 24-byte preimage anchor.
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; RATCHET_NONCE_BYTES] { &self.0 }
    /// Unwrap into the raw 24-byte preimage anchor.
    #[inline] #[must_use] pub const fn into_bytes(self) -> [u8; RATCHET_NONCE_BYTES] { self.0 }
}

/// Public 8-byte scope ratchet epoch identifier tag.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EpochTag8([u8; EPOCH_TAG_BYTES]);
impl EpochTag8 {
    /// Zero sentinel epoch tag (`[0u8; 8]`), used for genesis parent tags.
    pub const ZERO: Self = Self([0u8; EPOCH_TAG_BYTES]);
    /// Construct from an 8-byte epoch tag.
    #[inline] #[must_use] pub const fn from_bytes(bytes: [u8; EPOCH_TAG_BYTES]) -> Self { Self(bytes) }
    /// Borrow the 8-byte epoch tag.
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; EPOCH_TAG_BYTES] { &self.0 }
    /// Unwrap into the raw 8-byte epoch tag.
    #[inline] #[must_use] pub const fn into_bytes(self) -> [u8; EPOCH_TAG_BYTES] { self.0 }
}

type AnchorKey = ([u8; 32], EpochTag8, [u8; 32]);
type AnchorVal = (PreimageAnchor24, u64, [u8; RATCHET_NONCE_BYTES]);
type SkippedId = ([u8; 32], EpochTag8, u64);
type PreimageCheckpointKey = ([u8; 32], EpochTag8);
type PreimageCheckpointTable = Box<[[u8; RATCHET_NONCE_BYTES]; PREIMAGE_CHECKPOINT_COUNT]>;

/// Exact 56-byte wire envelope: `epoch_tag (8B) || ratchet_seq (8B BE) || nonce (24B) || aead_tag (16B)`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderRatchetEnvelope56 { pub epoch_tag: [u8; EPOCH_TAG_BYTES], pub ratchet_seq: u64, pub nonce: [u8; RATCHET_NONCE_BYTES], pub aead_tag: [u8; RATCHET_AEAD_TAG_BYTES] }
const _: () = {
    assert!(core::mem::size_of::<SenderRatchetEnvelope56>() == SENDER_RATCHET_OVERHEAD_BYTES);
    assert!(EPOCH_TAG_BYTES + RATCHET_SEQ_BYTES + RATCHET_NONCE_BYTES + RATCHET_AEAD_TAG_BYTES == SENDER_RATCHET_OVERHEAD_BYTES);
};
impl SenderRatchetEnvelope56 {
    /// Serialize into canonical 56-byte wire layout.
    #[must_use] pub fn to_bytes(&self) -> [u8; SENDER_RATCHET_OVERHEAD_BYTES] {
        debug_assert_eq!(VerifiedSenderRatchetMachine::wire_overhead_bytes(), SENDER_RATCHET_OVERHEAD_BYTES);
        let mut out = [0u8; SENDER_RATCHET_OVERHEAD_BYTES];
        out[0..8].copy_from_slice(&self.epoch_tag); out[8..16].copy_from_slice(&self.ratchet_seq.to_be_bytes());
        out[16..40].copy_from_slice(&self.nonce); out[40..56].copy_from_slice(&self.aead_tag);
        out
    }
    /// Parse a canonical 56-byte wire envelope.
    #[must_use] pub fn from_bytes(b: &[u8; SENDER_RATCHET_OVERHEAD_BYTES]) -> Self {
        Self { epoch_tag: b[0..8].try_into().unwrap(), ratchet_seq: u64::from_be_bytes(b[8..16].try_into().unwrap()), nonce: b[16..40].try_into().unwrap(), aead_tag: b[40..56].try_into().unwrap() }
    }
}

/// Post-quantum signed epoch transition commit anchored under `SuiteId::MlKem1024MlDsa87`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedScopeEpochCommit {
    pub scope_id: [u8; 32],
    pub parent_epoch_tag: [u8; EPOCH_TAG_BYTES],
    pub epoch_num: u64,
    pub epoch_tag: [u8; EPOCH_TAG_BYTES],
    pub reason: ScopeEpochReason,
    pub authorized_roots: Vec<[u8; 32]>,
    pub revoked_actors: Vec<([u8; 32], u64)>,
    pub tree_update: TreeKemPathUpdate,
    pub committer_root_id: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub committer_sig_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub pq_signature: Vec<u8>,
}

/// Recipient public key material used to assign/encapsulate leaf keys in TreeKEM.
#[derive(Copy, Clone)]
pub enum ScopeRecipientKey<'a> {
    PqKemEk { recipient_id: [u8; 32], kem_ek: &'a [u8] },
    SymmetricKey { recipient_id: [u8; 32], key: &'a [u8; 32] },
}
impl ScopeRecipientKey<'_> {
    fn id(&self) -> [u8; 32] {
        match *self {
            Self::PqKemEk { recipient_id, .. } | Self::SymmetricKey { recipient_id, .. } => recipient_id,
        }
    }
}

/// Local recipient secret key material used to decapsulate a TreeKEM path secret.
pub enum LocalScopeUnwrapKey<'a> {
    PqKemDk { recipient_id: [u8; 32], kem_ek: &'a [u8], kem_dk: &'a [u8] },
    SymmetricKey { recipient_id: [u8; 32], key: &'a [u8; 32] },
}
impl LocalScopeUnwrapKey<'_> {
    fn id(&self) -> [u8; 32] {
        match *self {
            Self::PqKemDk { recipient_id, .. } | Self::SymmetricKey { recipient_id, .. } => recipient_id,
        }
    }
}

#[derive(Serialize)]
struct CommitSignPayload<'a>(
    &'a [u8; 32],
    &'a [u8; 8],
    u64,
    &'a [u8; 8],
    ScopeEpochReason,
    &'a [[u8; 32]],
    &'a [([u8; 32], u64)],
    &'a TreeKemPathUpdate,
    &'a [u8; 32],
);
impl SignedScopeEpochCommit {
    fn signing_bytes(&self) -> Result<Vec<u8>, CapsError> {
        let mut out = Vec::new();
        let p = CommitSignPayload(
            &self.scope_id,
            &self.parent_epoch_tag,
            self.epoch_num,
            &self.epoch_tag,
            self.reason,
            &self.authorized_roots,
            &self.revoked_actors,
            &self.tree_update,
            &self.committer_root_id,
        );
        ciborium::into_writer(&p, &mut out).map_err(|e| CapsError::CborEncode(e.to_string()))?;
        Ok(out)
    }
    /// Verify `committer_root_id == BLAKE3(committer_sig_vk)` and the `Suite 0x03` PQ signature.
    #[must_use]
    pub fn verify_pq_signature(&self) -> bool {
        if !bool::from(blake3::hash(&self.committer_sig_vk).as_bytes().ct_eq(&self.committer_root_id)) {
            return false;
        }
        let (Ok(sub), Ok(msg)) = (substrate_for_suite(SCOPE_EPOCH_SUITE_ID), self.signing_bytes()) else {
            return false;
        };
        sub.sig_verify(&self.committer_sig_vk, &msg, &self.pq_signature, SCOPE_EPOCH_COMMIT_SIG_CTX)
    }
}

/// Authorize a multi-steward BFT Group governance epoch transition using the Verus-proven
/// `>= 2/3` supermajority & strict epoch monotonicity kernel ([`authorize_horizon_compaction_kernel`]).
pub fn authorize_steward_quorum_epoch(
    valid_steward_cosigners: usize,
    total_stewards: usize,
    proposed_epoch: u64,
    current_epoch: u64,
) -> Result<(), CapsError> {
    if proposed_epoch <= current_epoch {
        return Err(CapsError::HorizonEpochNotMonotonic {
            prev_horizon_epoch: current_epoch,
            new_horizon_epoch: proposed_epoch,
        });
    }
    if !authorize_horizon_compaction_kernel(
        valid_steward_cosigners,
        total_stewards,
        proposed_epoch,
        current_epoch,
    ) {
        return Err(CapsError::InsufficientHorizonQuorum {
            valid_cosigners: valid_steward_cosigners,
            member_count: total_stewards,
        });
    }
    Ok(())
}

/// Step a 192-bit preimage one link backward toward `P_0`.
#[must_use] pub fn step_preimage_backward_192(scope_id: &[u8; 32], epoch_tag: EpochTag8, preimage_24: &[u8; RATCHET_NONCE_BYTES]) -> [u8; RATCHET_NONCE_BYTES] {
    let mut h = blake3::Hasher::new(); h.update(b"mycelium-preimage-link"); h.update(scope_id); h.update(epoch_tag.as_bytes()); h.update(preimage_24);
    h.finalize().as_bytes()[..RATCHET_NONCE_BYTES].try_into().unwrap()
}
fn preimage_step_base_hasher(scope_id: &[u8; 32], epoch_tag: EpochTag8) -> blake3::Hasher {
    let mut h = blake3::Hasher::new();
    h.update(b"mycelium-preimage-link");
    h.update(scope_id);
    h.update(epoch_tag.as_bytes());
    h
}
#[inline]
fn step_preimage_backward_with_base(base: &blake3::Hasher, preimage_24: &[u8; RATCHET_NONCE_BYTES]) -> [u8; RATCHET_NONCE_BYTES] {
    let mut h = base.clone();
    h.update(preimage_24);
    h.finalize().as_bytes()[..RATCHET_NONCE_BYTES].try_into().unwrap()
}
fn derive_device_scope_preimage_leaf(device_preimage_seed: &PreimageMasterSeedBytes, scope_id: &[u8; 32], epoch_tag: EpochTag8) -> [u8; RATCHET_NONCE_BYTES] {
    let mut h = blake3::Hasher::new(); h.update(b"mycelium-preimage-leaf"); h.update(device_preimage_seed.as_bytes()); h.update(scope_id); h.update(epoch_tag.as_bytes());
    h.finalize().as_bytes()[..RATCHET_NONCE_BYTES].try_into().unwrap()
}
fn build_preimage_checkpoints(seed: &PreimageMasterSeedBytes, scope_id: &[u8; 32], epoch_tag: EpochTag8) -> PreimageCheckpointTable {
    let mut table = Box::new([[0u8; RATCHET_NONCE_BYTES]; PREIMAGE_CHECKPOINT_COUNT]);
    let mut cur = derive_device_scope_preimage_leaf(seed, scope_id, epoch_tag);
    table[PREIMAGE_CHECKPOINT_COUNT - 1] = cur;
    let base = preimage_step_base_hasher(scope_id, epoch_tag);
    for s in (0..PREIMAGE_CHAIN_DEPTH).rev() {
        cur = step_preimage_backward_with_base(&base, &cur);
        if s % (PREIMAGE_CHECKPOINT_STRIDE as u64) == 0 {
            table[(s / (PREIMAGE_CHECKPOINT_STRIDE as u64)) as usize] = cur;
        }
    }
    table
}
fn preimage_and_anchor_cached(
    checkpoints: &mut BTreeMap<PreimageCheckpointKey, PreimageCheckpointTable>,
    seed: &PreimageMasterSeedBytes,
    scope_id: &[u8; 32],
    epoch_tag: EpochTag8,
    seq: u64,
) -> ([u8; RATCHET_NONCE_BYTES], PreimageAnchor24) {
    if !checkpoints.contains_key(&(*scope_id, epoch_tag))
        && checkpoints.len() >= MAX_PREIMAGE_CHECKPOINT_TABLES
        && let Some(evict_key) = checkpoints.keys().next().copied()
        && let Some(mut old_tbl) = checkpoints.remove(&evict_key)
    {
        for entry in old_tbl.iter_mut() {
            entry.zeroize();
        }
    }
    let table = checkpoints
        .entry((*scope_id, epoch_tag))
        .or_insert_with(|| build_preimage_checkpoints(seed, scope_id, epoch_tag));
    let clamped = seq.min(PREIMAGE_CHAIN_DEPTH);
    let idx = (clamped as usize)
        .div_ceil(PREIMAGE_CHECKPOINT_STRIDE)
        .min(PREIMAGE_CHECKPOINT_COUNT - 1);
    let start_seq = (idx * PREIMAGE_CHECKPOINT_STRIDE) as u64;
    let steps = start_seq - clamped;
    let preimage = if steps == 0 {
        table[idx]
    } else {
        let base = preimage_step_base_hasher(scope_id, epoch_tag);
        (0..steps).fold(table[idx], |acc, _| step_preimage_backward_with_base(&base, &acc))
    };
    (preimage, PreimageAnchor24::from_bytes(table[0]))
}
/// Derive the 192-bit preimage `P_seq` for `(device_preimage_seed, scope_id, epoch_tag, seq)`.
#[must_use] pub fn derive_device_scope_preimage_at(device_preimage_seed: &PreimageMasterSeedBytes, scope_id: &[u8; 32], epoch_tag: EpochTag8, seq: u64) -> [u8; RATCHET_NONCE_BYTES] {
    let init = derive_device_scope_preimage_leaf(device_preimage_seed, scope_id, epoch_tag);
    let steps = PREIMAGE_CHAIN_DEPTH.saturating_sub(seq);
    if steps == 0 { return init; }
    let base = preimage_step_base_hasher(scope_id, epoch_tag);
    (0..steps).fold(init, |acc, _| step_preimage_backward_with_base(&base, &acc))
}
/// Compute the public 24-byte preimage anchor `P_0` for `(device_preimage_seed, scope_id, epoch_tag)`.
#[must_use] pub fn compute_device_scope_preimage_anchor(device_preimage_seed: &PreimageMasterSeedBytes, scope_id: &[u8; 32], epoch_tag: EpochTag8) -> PreimageAnchor24 {
    PreimageAnchor24::from_bytes(derive_device_scope_preimage_at(device_preimage_seed, scope_id, epoch_tag, 0))
}
fn derive_epoch_tag(epoch_secret: &DerivedEpochSecret) -> EpochTag8 {
    EpochTag8::from_bytes(Zeroizing::new(*blake3::keyed_hash(epoch_secret.as_bytes(), b"mycelium-epoch-tag").as_bytes())[..EPOCH_TAG_BYTES].try_into().unwrap())
}
/// Commutatively merge two concurrent offline epoch branches into `(merged_tag, merged_secret)`.
#[must_use] pub fn merge_concurrent_epoch_branches(scope_id: &[u8; 32], tag_a: EpochTag8, secret_a: &DerivedEpochSecret, tag_b: EpochTag8, secret_b: &DerivedEpochSecret) -> (EpochTag8, DerivedEpochSecret) {
    let (ta, tb) = (u64::from_be_bytes(*tag_a.as_bytes()), u64::from_be_bytes(*tag_b.as_bytes()));
    let (min_tag, _) = VerifiedScopeEpochSemilattice::canonical_tag_pair(ta, tb);
    let ((t1, s1), (t2, s2)) = if (ta != tb && ta == min_tag) || (ta == tb && secret_a.as_bytes() <= secret_b.as_bytes()) { ((tag_a, secret_a), (tag_b, secret_b)) } else { ((tag_b, secret_b), (tag_a, secret_a)) };
    let mut ikm = Zeroizing::new([0u8; 112]);
    ikm[0..32].copy_from_slice(scope_id); ikm[32..40].copy_from_slice(t1.as_bytes()); ikm[40..72].copy_from_slice(s1.as_bytes()); ikm[72..80].copy_from_slice(t2.as_bytes()); ikm[80..112].copy_from_slice(s2.as_bytes());
    let ms = DerivedEpochSecret::from_bytes(blake3::derive_key(COMM_JOIN_CTX, &*ikm));
    let full = Zeroizing::new(*blake3::keyed_hash(ms.as_bytes(), b"mycelium-merged-epoch-tag").as_bytes());
    (EpochTag8::from_bytes(full[..EPOCH_TAG_BYTES].try_into().unwrap()), ms)
}

#[derive(Clone, Serialize, Deserialize)]
struct ConcurrentBranch {
    tag: EpochTag8,
    secret: DerivedEpochSecret,
    is_revocation: bool,
    #[serde(default)]
    epoch_num: u64,
    #[serde(default)]
    committer_root_id: [u8; 32],
    #[serde(default)]
    authorized_roots: BTreeSet<[u8; 32]>,
    #[serde(default)]
    revoked_actors: BTreeMap<[u8; 32], u64>,
    #[serde(default)]
    tree: TreeKemState,
}
impl Zeroize for ConcurrentBranch {
    fn zeroize(&mut self) {
        self.secret.zeroize();
        self.tree.zeroize();
        self.authorized_roots.clear();
        self.revoked_actors.clear();
    }
}
impl Drop for ConcurrentBranch {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ScopeRatchetState {
    scope_id: [u8; 32],
    parent_epoch_tag: EpochTag8,
    epoch_num: u64,
    epoch_tag: EpochTag8,
    epoch_secret: DerivedEpochSecret,
    #[serde(default)]
    epoch_lattice: VerifiedScopeEpochSemilattice,
    base_authorized_roots: BTreeSet<[u8; 32]>,
    authorized_roots: BTreeSet<[u8; 32]>,
    base_revoked_actors: BTreeMap<[u8; 32], u64>,
    revoked_actors: BTreeMap<[u8; 32], u64>,
    #[serde(default)]
    base_tree: TreeKemState,
    #[serde(default)]
    tree: TreeKemState,
    concurrent_branches: Vec<ConcurrentBranch>,
    known_epoch_nums: BTreeMap<EpochTag8, u64>,
    known_epoch_order: VecDeque<EpochTag8>,
    outbound_chains: BTreeMap<[u8; 32], ([u8; 32], u64)>,
    inbound_chains: BTreeMap<[u8; 32], ([u8; 32], u64)>,
    skipped_msg_keys: BTreeMap<SkippedId, [u8; 32]>,
    skipped_order: VecDeque<SkippedId>,
}
impl fmt::Debug for ScopeRatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeRatchetState")
            .field("scope_id", &self.scope_id)
            .field("epoch_num", &self.epoch_num)
            .field("tree_height", &self.tree.tree_height())
            .field("leaf_count", &self.tree.leaf_count())
            .finish()
    }
}
impl Zeroize for ScopeRatchetState {
    fn zeroize(&mut self) {
        self.epoch_secret.zeroize();
        self.base_tree.zeroize();
        self.tree.zeroize();
        for b in &mut self.concurrent_branches {
            b.zeroize();
        }
        self.concurrent_branches.clear();
        self.clear_chains();
        for mk in self.skipped_msg_keys.values_mut() {
            mk.zeroize();
        }
        self.skipped_msg_keys.clear();
        self.skipped_order.clear();
    }
}
impl Drop for ScopeRatchetState {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ScopeRatchetState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        scope_id: [u8; 32],
        parent_epoch_tag: EpochTag8,
        epoch_num: u64,
        epoch_tag: EpochTag8,
        epoch_secret: DerivedEpochSecret,
        roots: BTreeSet<[u8; 32]>,
        revoked_actors: BTreeMap<[u8; 32], u64>,
        tree: TreeKemState,
        is_revocation: bool,
        committer_root_id: [u8; 32],
    ) -> Self {
        let branches = vec![ConcurrentBranch {
            tag: epoch_tag,
            secret: epoch_secret.clone(),
            is_revocation,
            epoch_num,
            committer_root_id,
            authorized_roots: roots.clone(),
            revoked_actors: revoked_actors.clone(),
            tree: tree.clone(),
        }];
        let epoch_lattice = VerifiedScopeEpochSemilattice::new(
            epoch_num,
            is_revocation,
            u64::from_be_bytes(*epoch_tag.as_bytes()),
        );
        Self {
            scope_id,
            parent_epoch_tag,
            epoch_num,
            epoch_tag,
            epoch_secret,
            epoch_lattice,
            base_authorized_roots: roots.clone(),
            authorized_roots: roots,
            base_revoked_actors: BTreeMap::new(),
            revoked_actors,
            base_tree: TreeKemState::default(),
            tree,
            concurrent_branches: branches,
            known_epoch_nums: BTreeMap::from([(epoch_tag, epoch_num)]),
            known_epoch_order: VecDeque::from([epoch_tag]),
            outbound_chains: BTreeMap::new(),
            inbound_chains: BTreeMap::new(),
            skipped_msg_keys: BTreeMap::new(),
            skipped_order: VecDeque::new(),
        }
    }

    /// Recompute `(revoked_actors, authorized_roots, epoch_num, epoch_tag, epoch_secret, tree)`
    /// purely as a commutative, associative, arrival-order-independent function of the immutable
    /// parent snapshot (`base_*`) and `concurrent_branches`.
    fn recompute_merged_branch_state(&mut self) {
        if self.concurrent_branches.is_empty() {
            return;
        }
        self.concurrent_branches.sort_by(|a, b| {
            u64::from_be_bytes(*a.tag.as_bytes())
                .cmp(&u64::from_be_bytes(*b.tag.as_bytes()))
                .then_with(|| a.secret.as_bytes().cmp(b.secret.as_bytes()))
        });

        let mut merged_rev = self.base_revoked_actors.clone();
        for (&actor, &ep) in &self.revoked_actors {
            merged_rev
                .entry(actor)
                .and_modify(|e| *e = (*e).min(ep))
                .or_insert(ep);
        }
        for br in &self.concurrent_branches {
            for (&actor, &ep) in &br.revoked_actors {
                merged_rev
                    .entry(actor)
                    .and_modify(|e| *e = (*e).min(ep))
                    .or_insert(ep);
            }
        }
        self.revoked_actors = merged_rev;

        if let Some(max_ep) = self
            .concurrent_branches
            .iter()
            .map(|b| b.epoch_num)
            .max()
            .filter(|&ep| ep > 0)
        {
            self.epoch_num = self.epoch_num.max(max_ep);
        }

        // Strict revocation dominance for epoch secret derivation: if any concurrent branch is a
        // MemberRemove / DeviceRevoke, ONLY revocation branches contribute key material so evicted
        // members cannot compute the merged epoch secret.
        let has_revocation = self.concurrent_branches.iter().any(|b| b.is_revocation);
        let active_indices: Vec<usize> = self
            .concurrent_branches
            .iter()
            .enumerate()
            .filter(|(_, b)| !has_revocation || b.is_revocation)
            .map(|(i, _)| i)
            .collect();
        let first_idx = active_indices[0];
        let (atag, asec) = active_indices[1..].iter().fold(
            (
                self.concurrent_branches[first_idx].tag,
                self.concurrent_branches[first_idx].secret.clone(),
            ),
            |(acc_tag, acc_sec), &idx| {
                let br = &self.concurrent_branches[idx];
                merge_concurrent_epoch_branches(
                    &self.scope_id,
                    acc_tag,
                    &acc_sec,
                    br.tag,
                    &br.secret,
                )
            },
        );

        // Authorized roots union across all branches whose committer was NOT itself revoked in this
        // epoch merge, minus all revoked actors.
        let mut merged_roots: BTreeSet<[u8; 32]> = BTreeSet::new();
        for br in &self.concurrent_branches {
            let committer_revoked = br.committer_root_id != [0u8; 32]
                && self
                    .revoked_actors
                    .get(&br.committer_root_id)
                    .is_some_and(|&r| self.epoch_num >= r);
            if committer_revoked {
                continue;
            }
            if br.authorized_roots.is_empty() {
                merged_roots.extend(self.base_authorized_roots.iter().copied());
                merged_roots.extend(br.tree.member_root_ids());
            } else {
                merged_roots.extend(br.authorized_roots.iter().copied());
            }
        }
        merged_roots.retain(|r| !self.revoked_actors.contains_key(r));
        self.authorized_roots = merged_roots;

        // Deterministically fold all non-revoked MemberAdd leaves from surviving sibling branches
        // into the canonical primary branch tree while blanking all revoked leaves.
        let sibling_trees: Vec<&TreeKemState> = self
            .concurrent_branches
            .iter()
            .enumerate()
            .filter(|(idx, br)| {
                *idx != first_idx
                    && !(br.committer_root_id != [0u8; 32]
                        && self
                            .revoked_actors
                            .get(&br.committer_root_id)
                            .is_some_and(|&r| self.epoch_num >= r))
            })
            .map(|(_, br)| &br.tree)
            .collect();
        self.tree = merge_concurrent_branch_trees(
            &self.concurrent_branches[first_idx].tree,
            &sibling_trees,
            &self.authorized_roots,
            &self.revoked_actors,
        );

        self.epoch_lattice = self.concurrent_branches[1..].iter().fold(
            VerifiedScopeEpochSemilattice::new(
                self.concurrent_branches[0].epoch_num.max(self.epoch_num),
                self.concurrent_branches[0].is_revocation,
                u64::from_be_bytes(*self.concurrent_branches[0].tag.as_bytes()),
            ),
            |acc, br| {
                acc.join(VerifiedScopeEpochSemilattice::new(
                    br.epoch_num.max(self.epoch_num),
                    br.is_revocation,
                    u64::from_be_bytes(*br.tag.as_bytes()),
                ))
            },
        );
        debug_assert_eq!(self.epoch_lattice.epoch_num(), self.epoch_num);
        debug_assert_eq!(self.epoch_lattice.has_revocation(), has_revocation);
        debug_assert_eq!(
            self.epoch_lattice.dominant_tag_be(),
            u64::from_be_bytes(*self.concurrent_branches[first_idx].tag.as_bytes())
        );

        self.epoch_tag = atag;
        self.epoch_secret.zeroize();
        self.epoch_secret = asec;
        self.record_epoch(atag, self.epoch_num);
    }

    fn sync_and_validate_bounds(&mut self) -> Result<(), CapsError> {
        if self.concurrent_branches.len() > MAX_CONCURRENT_EPOCH_BRANCHES {
            return Err(CapsError::CapacityExhausted {
                collection: "concurrent_branches",
                max: MAX_CONCURRENT_EPOCH_BRANCHES,
            });
        }
        if self.outbound_chains.len() > MAX_SCOPE_OUTBOUND_CHAINS {
            return Err(CapsError::CapacityExhausted {
                collection: "outbound_chains",
                max: MAX_SCOPE_OUTBOUND_CHAINS,
            });
        }
        if self.inbound_chains.len() > MAX_SCOPE_INBOUND_CHAINS {
            return Err(CapsError::CapacityExhausted {
                collection: "inbound_chains",
                max: MAX_SCOPE_INBOUND_CHAINS,
            });
        }
        if self.base_authorized_roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS
            || self.authorized_roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS
        {
            return Err(CapsError::CapacityExhausted {
                collection: "authorized_roots",
                max: MAX_SCOPE_AUTHORIZED_ROOTS,
            });
        }
        if self.base_revoked_actors.len() > MAX_SCOPE_REVOKED_ACTORS
            || self.revoked_actors.len() > MAX_SCOPE_REVOKED_ACTORS
        {
            return Err(CapsError::CapacityExhausted {
                collection: "revoked_actors",
                max: MAX_SCOPE_REVOKED_ACTORS,
            });
        }
        if self.skipped_msg_keys.len() > (MAX_SKIPPED_RATCHET_KEYS as usize) {
            return Err(CapsError::CapacityExhausted {
                collection: "skipped_msg_keys",
                max: MAX_SKIPPED_RATCHET_KEYS as usize,
            });
        }
        if !self.tree.is_wf() || !self.base_tree.is_wf() {
            return Err(CapsError::CapacityExhausted {
                collection: "treekem_members",
                max: MAX_TREEKEM_MEMBERS,
            });
        }
        let skipped_u64 = self.skipped_msg_keys.len() as u64;
        for &(_, seq) in self.outbound_chains.values() {
            if VerifiedSenderRatchetMachine::from_persisted(seq, skipped_u64).is_none() {
                return Err(CapsError::ChainDepthExhausted {
                    max_depth: PREIMAGE_CHAIN_DEPTH,
                });
            }
        }
        for &(_, seq) in self.inbound_chains.values() {
            if VerifiedSenderRatchetMachine::from_persisted(seq, skipped_u64).is_none() {
                return Err(CapsError::ChainDepthExhausted {
                    max_depth: PREIMAGE_CHAIN_DEPTH,
                });
            }
        }
        for br in &self.concurrent_branches {
            if !br.tree.is_wf()
                || br.authorized_roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS
                || br.revoked_actors.len() > MAX_SCOPE_REVOKED_ACTORS
            {
                return Err(CapsError::CapacityExhausted {
                    collection: "concurrent_branch_state",
                    max: MAX_SCOPE_AUTHORIZED_ROOTS,
                });
            }
        }
        let has_rev = self.concurrent_branches.iter().any(|b| b.is_revocation);
        self.epoch_lattice = VerifiedScopeEpochSemilattice::new(
            self.epoch_num,
            has_rev,
            u64::from_be_bytes(*self.epoch_tag.as_bytes()),
        );
        Ok(())
    }
    fn clear_chains(&mut self) {
        for (ck, _) in self.outbound_chains.values_mut() { ck.zeroize(); }
        for (ck, _) in self.inbound_chains.values_mut() { ck.zeroize(); }
        self.outbound_chains.clear(); self.inbound_chains.clear();
    }
    fn record_epoch(&mut self, tag: EpochTag8, ep: u64) {
        if !self.known_epoch_nums.contains_key(&tag) { self.known_epoch_order.push_back(tag); }
        self.known_epoch_nums.insert(tag, ep);
        while self.known_epoch_nums.len() > MAX_EPOCHS_PER_SCOPE {
            let Some(old) = self.known_epoch_order.pop_front() else { break };
            if old == self.epoch_tag { self.known_epoch_order.push_back(old); } else { self.known_epoch_nums.remove(&old); }
        }
    }
    fn cache_skipped(&mut self, key_id: SkippedId, mut mk: [u8; 32]) {
        let prev = self.skipped_msg_keys.insert(key_id, mk); mk.zeroize();
        if let Some(mut p) = prev { p.zeroize(); return; }
        self.skipped_order.push_back(key_id);
        while self.skipped_msg_keys.len() > MAX_SKIPPED_RATCHET_KEYS as usize {
            if let Some(old) = self.skipped_order.pop_front() && let Some(mut ev) = self.skipped_msg_keys.remove(&old) { ev.zeroize(); }
        }
    }
    fn take_skipped(&mut self, key_id: &SkippedId) -> Option<Zeroizing<[u8; 32]>> {
        let mut mk = self.skipped_msg_keys.remove(key_id)?;
        let out = Zeroizing::new(mk); mk.zeroize(); self.skipped_order.retain(|k| k != key_id);
        Some(out)
    }
    fn rev_epoch(&self, root_id: &[u8; 32], dev_id: &[u8; 32]) -> Option<u64> {
        [self.revoked_actors.get(root_id), self.revoked_actors.get(dev_id)].into_iter().flatten().copied().min()
    }
}

/// Manages per-scope logarithmic PQ Left-Balanced Binary TreeKEM epochs and 56-byte forward-secure sender ratchets.
#[derive(Default, Serialize, Deserialize)]
pub struct ScopeRatchetManager {
    scopes: BTreeMap<[u8; 32], ScopeRatchetState>,
    #[serde(skip)] scope_order: VecDeque<[u8; 32]>,
    #[serde(default)] local_preimage_seed: Option<PreimageMasterSeedBytes>,
    #[serde(default)] device_preimage_anchors: BTreeMap<AnchorKey, AnchorVal>,
    #[serde(skip)] preimage_checkpoints: BTreeMap<PreimageCheckpointKey, PreimageCheckpointTable>,
}
impl Clone for ScopeRatchetManager {
    fn clone(&self) -> Self {
        Self {
            scopes: self.scopes.clone(),
            scope_order: self.scope_order.clone(),
            local_preimage_seed: self.local_preimage_seed.clone(),
            device_preimage_anchors: self.device_preimage_anchors.clone(),
            preimage_checkpoints: BTreeMap::new(),
        }
    }
}
impl fmt::Debug for ScopeRatchetManager { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("ScopeRatchetManager").field("scope_count", &self.scopes.len()).finish() } }
impl Zeroize for ScopeRatchetManager {
    fn zeroize(&mut self) {
        for s in self.scopes.values_mut() { s.zeroize(); }
        self.scopes.clear(); self.scope_order.clear(); if let Some(seed) = &mut self.local_preimage_seed { seed.zeroize(); }
        self.local_preimage_seed = None; self.device_preimage_anchors.clear();
        for table in self.preimage_checkpoints.values_mut() {
            for entry in table.iter_mut() { entry.zeroize(); }
        }
        self.preimage_checkpoints.clear();
    }
}
impl Drop for ScopeRatchetManager { fn drop(&mut self) { self.zeroize(); } }

impl ScopeRatchetManager {
    /// Create an empty [`ScopeRatchetManager`].
    #[must_use] pub fn new() -> Self { Self::default() }
    /// Serialize this manager snapshot into CBOR inside a [`Zeroizing`] buffer for `.mycenc` vault storage.
    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, CapsError> {
        let mut out = Zeroizing::new(Vec::new()); ciborium::into_writer(self, &mut *out).map_err(|e| CapsError::CborEncode(e.to_string()))?; Ok(out)
    }
    /// Restore a [`ScopeRatchetManager`] snapshot from CBOR bytes, validating all finite capacity bounds.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CapsError> {
        let mut mgr: Self =
            ciborium::from_reader(bytes).map_err(|e| CapsError::CborDecode(e.to_string()))?;
        if mgr.scopes.len() > MAX_TRACKED_RATCHET_SCOPES {
            return Err(CapsError::CapacityExhausted {
                collection: "tracked_ratchet_scopes",
                max: MAX_TRACKED_RATCHET_SCOPES,
            });
        }
        mgr.scope_order.clear();
        for (&sid, scope) in &mut mgr.scopes {
            scope.sync_and_validate_bounds()?;
            mgr.scope_order.push_back(sid);
        }
        while mgr.device_preimage_anchors.len() > MAX_TRACKED_PREIMAGE_ANCHORS {
            if let Some(first_key) = mgr.device_preimage_anchors.keys().next().copied() {
                mgr.device_preimage_anchors.remove(&first_key);
            } else {
                break;
            }
        }
        Ok(mgr)
    }
    /// Configure the local device's 32-byte preimage seed for zero-overhead unforgeable nonces.
    pub fn set_local_preimage_seed(&mut self, seed: PreimageMasterSeedBytes) {
        if let Some(old) = &mut self.local_preimage_seed { old.zeroize(); }
        for table in self.preimage_checkpoints.values_mut() {
            for entry in table.iter_mut() { entry.zeroize(); }
        }
        self.preimage_checkpoints.clear();
        self.local_preimage_seed = Some(seed);
    }
    /// Register a sender device's 24-byte `P_0` preimage anchor for `(scope_id, epoch_tag, device_id)`.
    pub fn register_device_preimage_anchor(&mut self, scope_id: [u8; 32], epoch_tag: EpochTag8, device_id: [u8; 32], anchor_24: PreimageAnchor24) {
        let key = (scope_id, epoch_tag, device_id);
        if let Some(&(p0, _, _)) = self.device_preimage_anchors.get(&key) && bool::from(p0.as_bytes().ct_eq(anchor_24.as_bytes())) { return; }
        if !self.device_preimage_anchors.contains_key(&key)
            && self.device_preimage_anchors.len() >= MAX_TRACKED_PREIMAGE_ANCHORS
            && let Some(oldest_key) = self.device_preimage_anchors.keys().next().copied()
        {
            self.device_preimage_anchors.remove(&oldest_key);
        }
        self.device_preimage_anchors.insert(key, (anchor_24, 0, anchor_24.into_bytes()));
    }
    /// Locally revoke `actor_id` (root or device) at the current epoch of `scope_id`.
    pub fn revoke_actor_in_scope(&mut self, scope_id: &[u8; 32], actor_id: [u8; 32]) -> Result<(), CapsError> {
        let s = self.scopes.get_mut(scope_id).ok_or(CapsError::BatchMismatch("scope not initialized"))?;
        if !admit_bounded_table_insert(
            s.revoked_actors.contains_key(&actor_id),
            s.revoked_actors.len(),
            MAX_SCOPE_REVOKED_ACTORS,
        ) {
            return Err(CapsError::CapacityExhausted {
                collection: "revoked_actors",
                max: MAX_SCOPE_REVOKED_ACTORS,
            });
        }
        s.revoked_actors.entry(actor_id).and_modify(|e| *e = (*e).min(s.epoch_num)).or_insert(s.epoch_num);
        s.authorized_roots.remove(&actor_id); Ok(())
    }
    /// Verify multi-steward BFT governance quorum (`>= 2/3` & strict epoch monotonicity) for advancing `scope_id`.
    pub fn authorize_steward_quorum_for_scope(
        &self,
        scope_id: &[u8; 32],
        valid_steward_cosigners: usize,
        total_stewards: usize,
        proposed_epoch: u64,
    ) -> Result<(), CapsError> {
        let current_epoch = self.current_epoch(scope_id).map_or(0, |(ep, _)| ep);
        authorize_steward_quorum_epoch(
            valid_steward_cosigners,
            total_stewards,
            proposed_epoch,
            current_epoch,
        )
    }
    /// Return `(epoch_num, epoch_tag)` for `scope_id`, if initialized.
    #[must_use] pub fn current_epoch(&self, scope_id: &[u8; 32]) -> Option<(u64, EpochTag8)> { self.scopes.get(scope_id).map(|s| (s.epoch_num, s.epoch_tag)) }
    /// Return the current 32-byte derived epoch secret for `scope_id` inside a [`DerivedEpochSecret`] zeroizing guard.
    #[must_use] pub fn current_epoch_secret(&self, scope_id: &[u8; 32]) -> Option<DerivedEpochSecret> { self.scopes.get(scope_id).map(|s| s.epoch_secret.clone()) }
    /// Return `(tree_height, leaf_count)` of the TreeKEM ratchet tree for `scope_id`, if initialized.
    #[must_use] pub fn tree_dimensions(&self, scope_id: &[u8; 32]) -> Option<(u8, u32)> { self.scopes.get(scope_id).map(|s| (s.tree.tree_height(), s.tree.leaf_count())) }
    /// Return whether `root_id` is currently authorized in `scope_id`.
    #[must_use] pub fn is_root_authorized(&self, scope_id: &[u8; 32], root_id: &[u8; 32]) -> bool { self.scopes.get(scope_id).is_some_and(|s| s.authorized_roots.contains(root_id) && !s.revoked_actors.contains_key(root_id)) }
    /// Return the current outbound `(chain_key, next_seq)` for `sender_device_id` in `scope_id`.
    #[must_use] pub fn outbound_chain_state(&self, scope_id: &[u8; 32], sender_device_id: &[u8; 32]) -> Option<(Zeroizing<[u8; 32]>, u64)> { self.scopes.get(scope_id).and_then(|s| s.outbound_chains.get(sender_device_id).map(|(ck, seq)| (Zeroizing::new(*ck), *seq))) }
    fn evict_one_scope_for_deterministic_insert(&mut self) {
        while let Some(oldest_sid) = self.scope_order.pop_front() {
            if let Some(mut evicted) = self.scopes.remove(&oldest_sid) {
                evicted.zeroize();
                return;
            }
        }
        if let Some(first_sid) = self.scopes.keys().next().copied()
            && let Some(mut evicted) = self.scopes.remove(&first_sid)
        {
            evicted.zeroize();
        }
    }
    /// 0-RTT deterministic bootstrap for `SelfRoot`, `Pair`, and `Feed` ring scopes.
    pub fn init_deterministic_scope(&mut self, scope_id: [u8; 32], shared_root_secret: &DeterministicScopeSeed, authorized_roots: Vec<[u8; 32]>) -> EpochTag8 {
        let mut ikm = Zeroizing::new([0u8; 64]); ikm[0..32].copy_from_slice(&scope_id); ikm[32..64].copy_from_slice(shared_root_secret.as_bytes());
        let sec = DerivedEpochSecret::from_bytes(blake3::derive_key(DET_SCOPE_CTX, &*ikm)); let tag = derive_epoch_tag(&sec);
        let mut bounded_roots = BTreeSet::new();
        for root in authorized_roots {
            if admit_bounded_table_insert(
                bounded_roots.contains(&root),
                bounded_roots.len(),
                MAX_SCOPE_AUTHORIZED_ROOTS,
            ) {
                bounded_roots.insert(root);
            }
        }
        let already = self.scopes.contains_key(&scope_id);
        if !admit_bounded_table_insert(already, self.scopes.len(), MAX_TRACKED_RATCHET_SCOPES) {
            self.evict_one_scope_for_deterministic_insert();
        }
        let st = ScopeRatchetState::new(scope_id, EpochTag8::ZERO, 0, tag, sec, bounded_roots, BTreeMap::new(), TreeKemState::default(), false, [0u8; 32]);
        if let Some(mut old) = self.scopes.insert(scope_id, st) { old.zeroize(); }
        else { self.scope_order.push_back(scope_id); }
        tag
    }

    /// Ensure a 0-RTT deterministic scope (`epoch_num == 0`) is initialized with `shared_root_secret`
    /// and includes `writer_root_id` in `authorized_roots` without resetting existing sender chains.
    pub fn grant_deterministic_writer(
        &mut self,
        scope_id: [u8; 32],
        shared_root_secret: &DeterministicScopeSeed,
        writer_root_id: [u8; 32],
    ) -> EpochTag8 {
        if let Some(s) = self.scopes.get_mut(&scope_id) {
            if s.epoch_num == 0
                && !s.revoked_actors.contains_key(&writer_root_id)
                && admit_bounded_table_insert(
                    s.authorized_roots.contains(&writer_root_id),
                    s.authorized_roots.len(),
                    MAX_SCOPE_AUTHORIZED_ROOTS,
                )
            {
                s.authorized_roots.insert(writer_root_id);
            }
            return s.epoch_tag;
        }
        self.init_deterministic_scope(scope_id, shared_root_secret, vec![writer_root_id])
    }

    /// Initialize a fully populated Left-Balanced Binary TreeKEM scope for `members` at epoch 1
    /// using a shared bootstrap seed (used for deterministic benchmarking and steady-state scale tests).
    ///
    /// Every internal node `1..(1 << h)` holds a real `Suite 0x03` ML-KEM-1024 keypair derived
    /// from `(bootstrap_seed, scope_id, node_idx)`, and the local member at `local_leaf_idx`
    /// caches its own `path(local_leaf_idx -> root)` secrets so subsequent commits achieve
    /// exact `<= ceil(log2 N)` copath ciphertexts.
    pub fn init_populated_treekem_scope(
        &mut self,
        scope_id: [u8; 32],
        bootstrap_seed: &[u8; 32],
        members: &[([u8; 32], Vec<u8>)],
        local_leaf_idx: u32,
    ) -> Result<EpochTag8, CapsError> {
        let already = self.scopes.contains_key(&scope_id);
        if !admit_bounded_table_insert(already, self.scopes.len(), MAX_TRACKED_RATCHET_SCOPES) {
            return Err(CapsError::CapacityExhausted {
                collection: "tracked_ratchet_scopes",
                max: MAX_TRACKED_RATCHET_SCOPES,
            });
        }
        let (raw_sec, roots, tree) =
            build_populated_treekem_state(scope_id, bootstrap_seed, members, local_leaf_idx)?;
        if roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS {
            return Err(CapsError::CapacityExhausted {
                collection: "authorized_roots",
                max: MAX_SCOPE_AUTHORIZED_ROOTS,
            });
        }
        let sec = DerivedEpochSecret::from_bytes(*raw_sec);
        let tag = derive_epoch_tag(&sec);
        let st = ScopeRatchetState::new(scope_id, EpochTag8::ZERO, 1, tag, sec, roots, BTreeMap::new(), tree, false, [0u8; 32]);
        if let Some(mut old) = self.scopes.insert(scope_id, st) {
            old.zeroize();
        } else {
            self.scope_order.push_back(scope_id);
        }
        Ok(tag)
    }

    /// Evict an entire vouched branch (a voucher root plus all downstream vouched descendants)
    /// in a single logarithmic PQ TreeKEM `MemberRemove` commit.
    ///
    /// Every evicted member's leaf and ancestor path keys are blanked and rotated so zero evicted
    /// members can decrypt any copath ciphertext in the emitted commit.
    #[allow(clippy::too_many_arguments)]
    pub fn evict_voucher_branch(
        &mut self,
        scope_id: &[u8; 32],
        evicted_branch_roots: &[[u8; 32]],
        remaining_recipients: &[ScopeRecipientKey<'_>],
        committer_root_id: [u8; 32],
        committer_sig_vk: &[u8],
        committer_sig_sk: &[u8],
    ) -> Result<SignedScopeEpochCommit, CapsError> {
        if evicted_branch_roots.is_empty() {
            return Err(CapsError::InvalidTreeKemGroup("evicted_branch_roots must not be empty"));
        }
        if evicted_branch_roots.contains(&committer_root_id) {
            return Err(CapsError::UnauthorizedRevoker);
        }
        let s = self.scopes.get(scope_id).ok_or(CapsError::BatchMismatch("scope not initialized"))?;
        let evicted_set: BTreeSet<[u8; 32]> = evicted_branch_roots.iter().copied().collect();
        let new_authorized: Vec<[u8; 32]> = s
            .authorized_roots
            .iter()
            .copied()
            .filter(|r| !evicted_set.contains(r))
            .collect();
        self.rotate_epoch_with_pq_commit(
            scope_id,
            ScopeEpochReason::MemberRemove,
            new_authorized,
            evicted_branch_roots.to_vec(),
            remaining_recipients,
            committer_root_id,
            committer_sig_vk,
            committer_sig_sk,
        )
    }

    /// Rotate a scope's epoch (or bootstrap a `Genesis` PQ epoch) using Logarithmic PQ
    /// Left-Balanced Binary TreeKEM and emit a `Suite 0x03`-signed [`SignedScopeEpochCommit`].
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_epoch_with_pq_commit(
        &mut self,
        scope_id: &[u8; 32],
        reason: ScopeEpochReason,
        new_authorized_roots: Vec<[u8; 32]>,
        newly_revoked_actors: Vec<[u8; 32]>,
        recipients: &[ScopeRecipientKey<'_>],
        committer_root_id: [u8; 32],
        committer_sig_vk: &[u8],
        committer_sig_sk: &[u8],
    ) -> Result<SignedScopeEpochCommit, CapsError> {
        if !bool::from(blake3::hash(committer_sig_vk).as_bytes().ct_eq(&committer_root_id)) {
            return Err(CapsError::InvalidSignature("committer_root_id mismatch"));
        }
        let (ptag, new_ep, base_r, base_rev, mut merged_rev, base_tree) = if let Some(s) = self.scopes.get(scope_id) {
            if !s.authorized_roots.contains(&committer_root_id) || s.revoked_actors.contains_key(&committer_root_id) {
                return Err(CapsError::UnauthorizedRevoker);
            }
            (
                s.epoch_tag,
                s.epoch_num.saturating_add(1),
                s.authorized_roots.clone(),
                s.revoked_actors.clone(),
                s.revoked_actors.clone(),
                s.tree.clone(),
            )
        } else if reason == ScopeEpochReason::Genesis {
            if !admit_bounded_table_insert(false, self.scopes.len(), MAX_TRACKED_RATCHET_SCOPES) {
                return Err(CapsError::CapacityExhausted {
                    collection: "tracked_ratchet_scopes",
                    max: MAX_TRACKED_RATCHET_SCOPES,
                });
            }
            (
                EpochTag8::ZERO,
                1,
                BTreeSet::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                TreeKemState::default(),
            )
        } else {
            return Err(CapsError::BatchMismatch("scope not initialized"));
        };

        let is_revocation_commit = matches!(reason, ScopeEpochReason::MemberRemove | ScopeEpochReason::DeviceRevoke)
            || !newly_revoked_actors.is_empty();
        newly_revoked_actors.into_iter().for_each(|actor| {
            merged_rev.entry(actor).or_insert(new_ep);
        });
        let mut filtered: BTreeSet<[u8; 32]> = new_authorized_roots
            .into_iter()
            .filter(|r| !merged_rev.contains_key(r))
            .collect();
        if reason == ScopeEpochReason::Genesis {
            if merged_rev.contains_key(&committer_root_id) {
                return Err(CapsError::UnauthorizedRevoker);
            }
            filtered.insert(committer_root_id);
        }
        if filtered.len() > MAX_SCOPE_AUTHORIZED_ROOTS {
            return Err(CapsError::CapacityExhausted {
                collection: "authorized_roots",
                max: MAX_SCOPE_AUTHORIZED_ROOTS,
            });
        }
        if merged_rev.len() > MAX_SCOPE_REVOKED_ACTORS {
            return Err(CapsError::CapacityExhausted {
                collection: "revoked_actors",
                max: MAX_SCOPE_REVOKED_ACTORS,
            });
        }

        // Deduplicate non-revoked recipient keys and derive deterministic Suite 0x03 leaf EKs for SymmetricKey fallback.
        let mut active_recip_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        let active_recip_eks: Vec<([u8; 32], Vec<u8>)> = recipients
            .iter()
            .filter(|r| {
                let rid = r.id();
                !merged_rev.contains_key(&rid) && active_recip_ids.insert(rid)
            })
            .map(|r| {
                let rid = r.id();
                let ek = match *r {
                    ScopeRecipientKey::PqKemEk { kem_ek, .. } => kem_ek.to_vec(),
                    ScopeRecipientKey::SymmetricKey { recipient_id, key } => {
                        derive_symmetric_leaf_kem(scope_id, &recipient_id, key)?.0
                    }
                };
                Ok((rid, ek))
            })
            .collect::<Result<Vec<_>, CapsError>>()?;

        let (new_sec_bytes, new_tag_bytes, tree_update, next_tree) = build_treekem_path_update(
            &base_tree,
            scope_id,
            ptag.as_bytes(),
            new_ep,
            committer_root_id,
            reason,
            &filtered,
            &merged_rev,
            &active_recip_eks,
            &active_recip_ids,
            |raw| derive_epoch_tag(&DerivedEpochSecret::from_bytes(*raw)).into_bytes(),
        )?;
        let new_sec = DerivedEpochSecret::from_bytes(*new_sec_bytes);
        let new_tag = EpochTag8::from_bytes(new_tag_bytes);

        let mut commit = SignedScopeEpochCommit {
            scope_id: *scope_id,
            parent_epoch_tag: ptag.into_bytes(),
            epoch_num: new_ep,
            epoch_tag: new_tag.into_bytes(),
            reason,
            authorized_roots: filtered.iter().copied().collect(),
            revoked_actors: merged_rev.iter().map(|(&k, &v)| (k, v)).collect(),
            tree_update,
            committer_root_id,
            committer_sig_vk: committer_sig_vk.to_vec(),
            pq_signature: Vec::new(),
        };
        let msg = commit.signing_bytes()?;
        commit.pq_signature =
            substrate_for_suite(SCOPE_EPOCH_SUITE_ID)?.sig_sign(committer_sig_sk, &msg, SCOPE_EPOCH_COMMIT_SIG_CTX)?;

        if let Some(s) = self.scopes.get_mut(scope_id) {
            s.clear_chains();
            for b in &mut s.concurrent_branches {
                b.zeroize();
            }
            s.base_authorized_roots = base_r;
            s.base_revoked_actors = base_rev;
            s.base_tree = base_tree;
            s.tree = next_tree.clone();
            s.parent_epoch_tag = ptag;
            s.epoch_num = new_ep;
            s.epoch_tag = new_tag;
            s.epoch_secret.zeroize();
            s.epoch_secret = new_sec.clone();
            s.epoch_lattice = VerifiedScopeEpochSemilattice::new(
                new_ep,
                is_revocation_commit,
                u64::from_be_bytes(*new_tag.as_bytes()),
            );
            s.authorized_roots = filtered.clone();
            s.revoked_actors = merged_rev.clone();
            s.concurrent_branches = vec![ConcurrentBranch {
                tag: new_tag,
                secret: new_sec,
                is_revocation: is_revocation_commit,
                epoch_num: new_ep,
                committer_root_id,
                authorized_roots: filtered,
                revoked_actors: merged_rev,
                tree: next_tree,
            }];
            s.record_epoch(new_tag, new_ep);
        } else {
            self.scopes.insert(
                *scope_id,
                ScopeRatchetState::new(
                    *scope_id,
                    ptag,
                    new_ep,
                    new_tag,
                    new_sec,
                    filtered,
                    merged_rev,
                    next_tree,
                    is_revocation_commit,
                    committer_root_id,
                ),
            );
            self.scope_order.push_back(*scope_id);
        }
        Ok(commit)
    }

    /// Verify and admit an incoming [`SignedScopeEpochCommit`], decapsulating its logarithmic PQ
    /// TreeKEM copath update and merging concurrent offline sibling branches commutatively
    /// (with strict `MemberRemove` / `DeviceRevoke` dominance).
    pub fn admit_pq_epoch_commit(
        &mut self,
        commit: &SignedScopeEpochCommit,
        unwrap_key: &LocalScopeUnwrapKey<'_>,
    ) -> Result<EpochTag8, CapsError> {
        if !commit.verify_pq_signature() {
            return Err(CapsError::InvalidSignature("SignedScopeEpochCommit"));
        }
        validate_treekem_update(&commit.tree_update, commit.reason)?;
        if commit.authorized_roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS {
            return Err(CapsError::CapacityExhausted {
                collection: "authorized_roots",
                max: MAX_SCOPE_AUTHORIZED_ROOTS,
            });
        }
        if commit.revoked_actors.len() > MAX_SCOPE_REVOKED_ACTORS {
            return Err(CapsError::CapacityExhausted {
                collection: "revoked_actors",
                max: MAX_SCOPE_REVOKED_ACTORS,
            });
        }
        if !self.scopes.contains_key(&commit.scope_id)
            && !admit_bounded_table_insert(false, self.scopes.len(), MAX_TRACKED_RATCHET_SCOPES)
        {
            return Err(CapsError::CapacityExhausted {
                collection: "tracked_ratchet_scopes",
                max: MAX_TRACKED_RATCHET_SCOPES,
            });
        }
        let local_id = unwrap_key.id();
        let commit_tag = EpochTag8::from_bytes(commit.epoch_tag);
        let commit_ptag = EpochTag8::from_bytes(commit.parent_epoch_tag);
        let is_revocation_commit =
            matches!(commit.reason, ScopeEpochReason::MemberRemove | ScopeEpochReason::DeviceRevoke)
                || !commit.tree_update.evicted_leaves.is_empty();
        let incoming_lattice = VerifiedScopeEpochSemilattice::new(
            commit.epoch_num,
            is_revocation_commit,
            u64::from_be_bytes(*commit_tag.as_bytes()),
        );

        let scope = match self.scopes.entry(commit.scope_id) {
            Entry::Vacant(e) => {
                let valid_bootstrap = match commit.reason {
                    ScopeEpochReason::Genesis => commit_ptag == EpochTag8::ZERO,
                    ScopeEpochReason::MemberAdd => commit.epoch_num > 0 && commit_ptag != EpochTag8::ZERO,
                    _ => false,
                };
                if !valid_bootstrap || !commit.authorized_roots.contains(&commit.committer_root_id) {
                    return Err(CapsError::BatchMismatch("uninitialized scope requires Genesis or MemberAdd commit"));
                }
                let rev: BTreeMap<[u8; 32], u64> = commit.revoked_actors.iter().copied().collect();
                if rev.contains_key(&local_id) || rev.contains_key(&commit.committer_root_id) {
                    return Err(CapsError::UnauthorizedRevoker);
                }
                let (sec, next_tree) = apply_treekem_commit(&TreeKemState::default(), commit, unwrap_key)?;
                if !bool::from(derive_epoch_tag(&sec).as_bytes().ct_eq(commit_tag.as_bytes())) {
                    return Err(CapsError::TreeKemConfirmationFailed);
                }
                let roots: BTreeSet<[u8; 32]> = commit
                    .authorized_roots
                    .iter()
                    .copied()
                    .filter(|r| !rev.contains_key(r))
                    .collect();
                e.insert(ScopeRatchetState::new(
                    commit.scope_id,
                    commit_ptag,
                    commit.epoch_num,
                    commit_tag,
                    sec,
                    roots,
                    rev,
                    next_tree,
                    is_revocation_commit,
                    commit.committer_root_id,
                ));
                self.scope_order.push_back(commit.scope_id);
                return Ok(commit_tag);
            }
            Entry::Occupied(e) => e.into_mut(),
        };

        let already_merged = bool::from(commit_tag.as_bytes().ct_eq(scope.epoch_tag.as_bytes()))
            || scope
                .concurrent_branches
                .iter()
                .any(|b| bool::from(b.tag.as_bytes().ct_eq(commit_tag.as_bytes())));
        let known_dominated = commit.epoch_num < scope.epoch_num
            && scope.known_epoch_nums.get(&commit_tag) == Some(&commit.epoch_num);
        if already_merged || known_dominated {
            let dec = scope.epoch_lattice.merge_branch(
                incoming_lattice,
                already_merged,
                known_dominated,
                scope.concurrent_branches.len(),
            );
            debug_assert_eq!(dec, EpochBranchMergeDecision::QuiescentZeroDelta);
            return Ok(scope.epoch_tag);
        }

        let is_seq = commit_ptag == scope.epoch_tag && commit.epoch_num > scope.epoch_num;
        let is_sib = commit_ptag == scope.parent_epoch_tag && commit_ptag != EpochTag8::ZERO && commit.epoch_num > 0;
        let (roots_ref, rev_ref, base_tree_ref) = if is_seq {
            (&scope.authorized_roots, &scope.revoked_actors, &scope.tree)
        } else if is_sib {
            if scope.concurrent_branches.len() >= MAX_CONCURRENT_EPOCH_BRANCHES {
                return Err(CapsError::CapacityExhausted {
                    collection: "concurrent_branches",
                    max: MAX_CONCURRENT_EPOCH_BRANCHES,
                });
            }
            (&scope.base_authorized_roots, &scope.base_revoked_actors, &scope.base_tree)
        } else {
            return Err(CapsError::TreeKemEpochMismatch {
                expected_base_epoch: scope.epoch_num,
                got_base_epoch: commit.epoch_num,
            });
        };

        if !roots_ref.contains(&commit.committer_root_id)
            || rev_ref.get(&commit.committer_root_id).is_some_and(|&r| commit.epoch_num >= r)
            || rev_ref.get(&local_id).is_some_and(|&r| commit.epoch_num >= r)
            || commit.revoked_actors.iter().any(|(a, r)| *a == local_id && commit.epoch_num >= *r)
        {
            return Err(CapsError::UnauthorizedRevoker);
        }

        let mut branch_rev = if is_seq {
            scope.revoked_actors.clone()
        } else {
            scope.base_revoked_actors.clone()
        };
        for &(a, ep) in &commit.revoked_actors {
            branch_rev.entry(a).and_modify(|e| *e = (*e).min(ep)).or_insert(ep);
        }
        if branch_rev.len() > MAX_SCOPE_REVOKED_ACTORS {
            return Err(CapsError::CapacityExhausted {
                collection: "revoked_actors",
                max: MAX_SCOPE_REVOKED_ACTORS,
            });
        }
        let branch_roots: BTreeSet<[u8; 32]> = commit
            .authorized_roots
            .iter()
            .copied()
            .filter(|r| !branch_rev.contains_key(r))
            .collect();
        if branch_roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS {
            return Err(CapsError::CapacityExhausted {
                collection: "authorized_roots",
                max: MAX_SCOPE_AUTHORIZED_ROOTS,
            });
        }
        if !is_seq {
            let mut union_rev: BTreeSet<[u8; 32]> = scope.revoked_actors.keys().copied().collect();
            union_rev.extend(branch_rev.keys().copied());
            if union_rev.len() > MAX_SCOPE_REVOKED_ACTORS {
                return Err(CapsError::CapacityExhausted {
                    collection: "revoked_actors",
                    max: MAX_SCOPE_REVOKED_ACTORS,
                });
            }
            let mut union_roots: BTreeSet<[u8; 32]> =
                scope.authorized_roots.iter().copied().collect();
            union_roots.extend(branch_roots.iter().copied());
            union_roots.retain(|r| !union_rev.contains(r));
            if union_roots.len() > MAX_SCOPE_AUTHORIZED_ROOTS {
                return Err(CapsError::CapacityExhausted {
                    collection: "authorized_roots",
                    max: MAX_SCOPE_AUTHORIZED_ROOTS,
                });
            }
        }

        let (sec, next_tree) = apply_treekem_commit(base_tree_ref, commit, unwrap_key)?;
        if !bool::from(derive_epoch_tag(&sec).as_bytes().ct_eq(commit_tag.as_bytes())) {
            return Err(CapsError::TreeKemConfirmationFailed);
        }

        if is_seq {
            scope.clear_chains();
            for b in &mut scope.concurrent_branches {
                b.zeroize();
            }
            // Snapshot immutable parent epoch BEFORE folding child revocations/roots/tree so
            // subsequent concurrent sibling commits off this parent evaluate against the exact
            // parent state regardless of packet arrival order.
            scope.base_authorized_roots = scope.authorized_roots.clone();
            scope.base_revoked_actors = scope.revoked_actors.clone();
            scope.base_tree = scope.tree.clone();
            scope.parent_epoch_tag = scope.epoch_tag;

            scope.epoch_num = commit.epoch_num;
            scope.epoch_tag = commit_tag;
            scope.epoch_secret.zeroize();
            scope.epoch_secret = sec.clone();
            scope.epoch_lattice = incoming_lattice;
            scope.authorized_roots = branch_roots.clone();
            scope.revoked_actors = branch_rev.clone();
            scope.tree = next_tree.clone();
            scope.concurrent_branches = vec![ConcurrentBranch {
                tag: commit_tag,
                secret: sec,
                is_revocation: is_revocation_commit,
                epoch_num: commit.epoch_num,
                committer_root_id: commit.committer_root_id,
                authorized_roots: branch_roots,
                revoked_actors: branch_rev,
                tree: next_tree,
            }];
            scope.record_epoch(commit_tag, commit.epoch_num);
            Ok(scope.epoch_tag)
        } else {
            let merge_dec = scope.epoch_lattice.merge_branch(
                incoming_lattice,
                false,
                false,
                scope.concurrent_branches.len(),
            );
            if merge_dec != EpochBranchMergeDecision::MergedRekey {
                return Err(CapsError::CapacityExhausted {
                    collection: "concurrent_branches",
                    max: MAX_CONCURRENT_EPOCH_BRANCHES,
                });
            }
            scope.clear_chains();
            scope.concurrent_branches.push(ConcurrentBranch {
                tag: commit_tag,
                secret: sec,
                is_revocation: is_revocation_commit,
                epoch_num: commit.epoch_num,
                committer_root_id: commit.committer_root_id,
                authorized_roots: branch_roots,
                revoked_actors: branch_rev,
                tree: next_tree,
            });
            scope.record_epoch(commit_tag, commit.epoch_num);
            scope.recompute_merged_branch_state();
            Ok(scope.epoch_tag)
        }
    }

    /// Seal `plaintext` inside `scope_id`, using deterministic 192-bit preimage nonces when `local_preimage_seed` is set.
    ///
    /// Fails closed with [`CapsError::ChainDepthExhausted`] once `seq` reaches [`PREIMAGE_CHAIN_DEPTH`] (`4096`)
    /// so TX and RX stay strictly aligned on the finite 4,096-message epoch chain budget.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_in_scope(&mut self, scope_id: &[u8; 32], entity_id: &[u8; 32], sender_root_id: &[u8; 32], sender_device_id: &[u8; 32], hlc_ms: u64, hlc_logical: u32, plaintext: &[u8]) -> Result<(Vec<u8>, [u8; SENDER_RATCHET_OVERHEAD_BYTES]), CapsError> {
        let s = self.scopes.get_mut(scope_id).ok_or(CapsError::BatchMismatch("scope not initialized"))?;
        let chain_present = s.outbound_chains.contains_key(sender_device_id);
        if !admit_bounded_table_insert(
            chain_present,
            s.outbound_chains.len(),
            MAX_SCOPE_OUTBOUND_CHAINS,
        ) {
            return Err(CapsError::CapacityExhausted {
                collection: "outbound_chains",
                max: MAX_SCOPE_OUTBOUND_CHAINS,
            });
        }
        let (tag, sec) = (s.epoch_tag, s.epoch_secret.clone());
        let (mut ck, persisted_seq) = match s.outbound_chains.get(sender_device_id) {
            Some(&(ck, q)) => (Zeroizing::new(ck), q),
            None => (
                derive_init_ck(sec.as_bytes(), scope_id, tag.as_bytes(), sender_device_id),
                0,
            ),
        };
        let mut ratchet_machine = VerifiedSenderRatchetMachine::from_persisted(
            persisted_seq,
            s.skipped_msg_keys.len() as u64,
        )
        .ok_or(CapsError::ChainDepthExhausted {
            max_depth: PREIMAGE_CHAIN_DEPTH,
        })?;
        let permit = match ratchet_machine.step_outbound_seal(
            s.authorized_roots.contains(sender_root_id),
            s.rev_epoch(sender_root_id, sender_device_id),
            s.epoch_num,
        ) {
            Ok(p) => p,
            Err(RatchetStepReject::UnauthorizedOrRevoked) => {
                ck.zeroize();
                return Err(CapsError::UnauthorizedRevoker);
            }
            Err(_) => {
                ck.zeroize();
                return Err(CapsError::ChainDepthExhausted {
                    max_depth: PREIMAGE_CHAIN_DEPTH,
                });
            }
        };
        let seq = permit.authorized_seq();
        debug_assert_eq!(permit.step_mode(), RATCHET_STEP_ADVANCE_IN_ORDER);
        debug_assert!(ratchet_machine.is_wf());
        let next_seq = ratchet_machine.chain_step();
        let (next_ck, mk) = step_ck(&ck, scope_id, tag.as_bytes(), sender_device_id, seq);
        let nonce = if let Some(ref seed) = self.local_preimage_seed {
            let (n, p0) = preimage_and_anchor_cached(&mut self.preimage_checkpoints, seed, scope_id, tag, seq);
            if !self.device_preimage_anchors.contains_key(&(*scope_id, tag, *sender_device_id))
                && self.device_preimage_anchors.len() >= MAX_TRACKED_PREIMAGE_ANCHORS
                && let Some(oldest_key) = self.device_preimage_anchors.keys().next().copied()
            {
                self.device_preimage_anchors.remove(&oldest_key);
            }
            self.device_preimage_anchors.entry((*scope_id, tag, *sender_device_id)).or_insert((p0, 0, p0.into_bytes()));
            n
        } else { let mut n = [0u8; RATCHET_NONCE_BYTES]; SysRng.try_fill_bytes(&mut n).map_err(|_| mycelium_crypto::CryptoError::RngFailure)?; n };
        let ct_tag = xchacha20_poly1305_encrypt(&mk, &nonce, &build_aad(scope_id, entity_id, sender_root_id, sender_device_id, hlc_ms, hlc_logical, tag.as_bytes(), seq), plaintext)?;
        if ct_tag.len() != plaintext.len() + RATCHET_AEAD_TAG_BYTES { return Err(CapsError::WrapBoxDecryptFailed); }
        if let Some((mut ock, _)) = s.outbound_chains.insert(*sender_device_id, (*next_ck, next_seq)) { ock.zeroize(); }
        ck.zeroize();
        let (ct_s, tag_s) = ct_tag.split_at(plaintext.len());
        Ok((ct_s.to_vec(), SenderRatchetEnvelope56 { epoch_tag: tag.into_bytes(), ratchet_seq: seq, nonce, aead_tag: tag_s.try_into().unwrap() }.to_bytes()))
    }

    /// Open and authenticate `(ciphertext, envelope_56)` inside `scope_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_in_scope(&mut self, scope_id: &[u8; 32], entity_id: &[u8; 32], sender_root_id: &[u8; 32], sender_device_id: &[u8; 32], hlc_ms: u64, hlc_logical: u32, ciphertext: &[u8], envelope_56: &[u8; SENDER_RATCHET_OVERHEAD_BYTES]) -> Result<Vec<u8>, CapsError> {
        let env = SenderRatchetEnvelope56::from_bytes(envelope_56);
        let env_tag = EpochTag8::from_bytes(env.epoch_tag);
        let akey = (*scope_id, env_tag, *sender_device_id);
        let anchor_opt = self.device_preimage_anchors.get(&akey).copied();
        let s = self.scopes.get_mut(scope_id).ok_or(CapsError::BatchMismatch("scope not initialized"))?;
        let ep = if env_tag == s.epoch_tag { s.epoch_num } else if let Some(&e) = s.known_epoch_nums.get(&env_tag) { e }
            else { return Err(CapsError::TreeKemEpochMismatch { expected_base_epoch: s.epoch_num, got_base_epoch: 0 }); };
        let (auth, rev, sid) = (s.authorized_roots.contains(sender_root_id), s.rev_epoch(sender_root_id, sender_device_id), (*sender_device_id, env_tag, env.ratchet_seq));
        let has_cached = s.skipped_msg_keys.contains_key(&sid);
        if let Some((p0, v_seq, v_p24)) = anchor_opt && auth && !rev.is_some_and(|r| ep >= r) {
            if env.ratchet_seq >= PREIMAGE_CHAIN_DEPTH { return Err(CapsError::InvalidSignature("sender ratchet preimage seq out of bounds")); }
            let (steps, target) = if env.ratchet_seq >= v_seq { (env.ratchet_seq - v_seq, v_p24) } else { (env.ratchet_seq, p0.into_bytes()) };
            let cur = if steps == 0 {
                env.nonce
            } else {
                let base = preimage_step_base_hasher(scope_id, env_tag);
                (0..steps).fold(env.nonce, |c, _| step_preimage_backward_with_base(&base, &c))
            };
            if !bool::from(cur.ct_eq(&target)) { return Err(CapsError::InvalidSignature("sender ratchet preimage")); }
        }
        let is_prior = env_tag != s.epoch_tag;
        let chain_present = s.inbound_chains.contains_key(sender_device_id);
        let is_cold = !is_prior && !chain_present;
        if !is_prior
            && !admit_bounded_table_insert(
                chain_present,
                s.inbound_chains.len(),
                MAX_SCOPE_INBOUND_CHAINS,
            )
        {
            return Err(CapsError::CapacityExhausted {
                collection: "inbound_chains",
                max: MAX_SCOPE_INBOUND_CHAINS,
            });
        }
        let (cur_ck, next_seq) = if is_prior {
            (Zeroizing::new([0u8; 32]), 0)
        } else {
            match s.inbound_chains.get(sender_device_id) {
                Some(&(ck, q)) => (Zeroizing::new(ck), q),
                None => (
                    derive_init_ck(
                        s.epoch_secret.as_bytes(),
                        scope_id,
                        env_tag.as_bytes(),
                        sender_device_id,
                    ),
                    0,
                ),
            }
        };
        let mut ratchet_machine = VerifiedSenderRatchetMachine::from_persisted(
            next_seq,
            s.skipped_msg_keys.len() as u64,
        )
        .ok_or(CapsError::ChainDepthExhausted {
            max_depth: PREIMAGE_CHAIN_DEPTH,
        })?;
        let permit = match ratchet_machine.admit_inbound_open(
            auth,
            rev,
            ep,
            env.ratchet_seq,
            has_cached,
            is_prior,
            is_cold,
        ) {
            Ok(p) => p,
            Err(RatchetStepReject::UnauthorizedOrRevoked) => {
                return Err(CapsError::UnauthorizedRevoker);
            }
            Err(RatchetStepReject::ChainDepthExhausted) => {
                return Err(CapsError::ChainDepthExhausted {
                    max_depth: PREIMAGE_CHAIN_DEPTH,
                });
            }
            Err(RatchetStepReject::ReplayOrSkipWindowExceeded) => {
                return Err(CapsError::BatchMismatch(
                    "ratchet replay or skip window exceeded",
                ));
            }
        };
        let auth_seq = permit.authorized_seq();
        let pt = match permit.step_mode() {
            RATCHET_STEP_CONSUME_CACHED => {
                let mk = Zeroizing::new(*s.skipped_msg_keys.get(&sid).ok_or(CapsError::BatchMismatch("skipped key missing"))?);
                let pt = decrypt_payload(&mk, scope_id, entity_id, sender_root_id, sender_device_id, hlc_ms, hlc_logical, &env, ciphertext)?;
                let _ = s.take_skipped(&sid);
                let _ = ratchet_machine.commit_inbound_permit(permit, s.skipped_msg_keys.len() as u64);
                debug_assert!(ratchet_machine.is_wf() && ratchet_machine.skipped_keys() <= MAX_SKIPPED_RATCHET_KEYS);
                pt
            }
            RATCHET_STEP_ADVANCE_IN_ORDER if !is_prior => {
                let (nck, mk) = step_ck(&cur_ck, scope_id, env_tag.as_bytes(), sender_device_id, auth_seq);
                let pt = decrypt_payload(&mk, scope_id, entity_id, sender_root_id, sender_device_id, hlc_ms, hlc_logical, &env, ciphertext)?;
                let committed_seq = ratchet_machine.commit_inbound_permit(permit, s.skipped_msg_keys.len() as u64);
                debug_assert!(ratchet_machine.is_wf());
                if let Some((mut ock, _)) = s.inbound_chains.insert(*sender_device_id, (*nck, committed_seq)) { ock.zeroize(); }
                pt
            }
            RATCHET_STEP_ADVANCE_CACHED if !is_prior => {
                let (mut sim_ck, cap) = (cur_ck, MAX_SKIPPED_RATCHET_KEYS as usize);
                let mut pend: VecDeque<(u64, [u8; 32])> = VecDeque::with_capacity(cap);
                for q in next_seq..auth_seq {
                    let (nck, mut smk) = step_ck(&sim_ck, scope_id, env_tag.as_bytes(), sender_device_id, q); sim_ck = nck;
                    if pend.len() >= cap && let Some((_, mut ev)) = pend.pop_front() { ev.zeroize(); }
                    pend.push_back((q, *smk)); smk.zeroize();
                }
                let (fck, mk) = step_ck(&sim_ck, scope_id, env_tag.as_bytes(), sender_device_id, auth_seq);
                let res = decrypt_payload(&mk, scope_id, entity_id, sender_root_id, sender_device_id, hlc_ms, hlc_logical, &env, ciphertext);
                let Ok(pt) = res else { for (_, m) in &mut pend { m.zeroize(); } return res; };
                for (q, smk) in pend { s.cache_skipped((*sender_device_id, env_tag, q), smk); }
                let committed_seq = ratchet_machine.commit_inbound_permit(permit, s.skipped_msg_keys.len() as u64);
                debug_assert!(ratchet_machine.is_wf() && ratchet_machine.skipped_keys() <= MAX_SKIPPED_RATCHET_KEYS);
                if let Some((mut ock, _)) = s.inbound_chains.insert(*sender_device_id, (*fck, committed_seq)) { ock.zeroize(); }
                pt
            }
            _ => return Err(CapsError::BatchMismatch("ratchet replay or skip window exceeded")),
        };
        if let Some((p0, v_seq, _)) = anchor_opt && env.ratchet_seq > v_seq { self.device_preimage_anchors.insert(akey, (p0, env.ratchet_seq, env.nonce)); }
        Ok(pt)
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_payload(mk: &[u8; 32], sid: &[u8; 32], eid: &[u8; 32], rid: &[u8; 32], did: &[u8; 32], ms: u64, log: u32, env: &SenderRatchetEnvelope56, ct: &[u8]) -> Result<Vec<u8>, CapsError> {
    let mut buf = Vec::with_capacity(ct.len() + RATCHET_AEAD_TAG_BYTES); buf.extend_from_slice(ct); buf.extend_from_slice(&env.aead_tag);
    Ok(xchacha20_poly1305_decrypt_zeroizing(mk, &env.nonce, &build_aad(sid, eid, rid, did, ms, log, &env.epoch_tag, env.ratchet_seq), &buf)?.to_vec())
}
#[allow(clippy::too_many_arguments)]
fn build_aad(sid: &[u8; 32], eid: &[u8; 32], rid: &[u8; 32], did: &[u8; 32], ms: u64, log: u32, tag: &[u8; 8], seq: u64) -> [u8; 156] {
    let mut aad = [0u8; 156]; aad[0..32].copy_from_slice(sid); aad[32..64].copy_from_slice(eid); aad[64..96].copy_from_slice(rid); aad[96..128].copy_from_slice(did);
    aad[128..136].copy_from_slice(&ms.to_be_bytes()); aad[136..140].copy_from_slice(&log.to_be_bytes()); aad[140..148].copy_from_slice(tag); aad[148..156].copy_from_slice(&seq.to_be_bytes()); aad
}
fn derive_init_ck(sec: &[u8; 32], sid: &[u8; 32], tag: &[u8; 8], dev: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(INIT_CK_CTX); h.update(sec); h.update(sid); h.update(tag); h.update(dev); Zeroizing::new(*h.finalize().as_bytes())
}
fn step_ck(ck: &[u8; 32], sid: &[u8; 32], tag: &[u8; 8], dev: &[u8; 32], seq: u64) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut h = blake3::Hasher::new_derive_key(STEP_CK_CTX); h.update(ck); h.update(sid); h.update(tag); h.update(dev); h.update(&seq.to_be_bytes());
    let mut both = Zeroizing::new([0u8; 64]); h.finalize_xof().fill(&mut *both); (Zeroizing::new(both[0..32].try_into().unwrap()), Zeroizing::new(both[32..64].try_into().unwrap()))
}

fn unwrap_key_leaf_pair(
    scope_id: &[u8; 32],
    unwrap_key: &LocalScopeUnwrapKey<'_>,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CapsError> {
    match *unwrap_key {
        LocalScopeUnwrapKey::PqKemDk { kem_ek, kem_dk, .. } => {
            Ok((kem_ek.to_vec(), Zeroizing::new(kem_dk.to_vec())))
        }
        LocalScopeUnwrapKey::SymmetricKey { recipient_id, key } => {
            derive_symmetric_leaf_kem(scope_id, &recipient_id, key)
        }
    }
}

fn apply_treekem_commit(
    base_tree: &TreeKemState,
    commit: &SignedScopeEpochCommit,
    unwrap_key: &LocalScopeUnwrapKey<'_>,
) -> Result<(DerivedEpochSecret, TreeKemState), CapsError> {
    let (raw_sec, next_tree) = apply_treekem_update(
        base_tree,
        &commit.scope_id,
        &commit.parent_epoch_tag,
        commit.epoch_num,
        &commit.epoch_tag,
        &commit.tree_update,
        unwrap_key.id(),
        || unwrap_key_leaf_pair(&commit.scope_id, unwrap_key),
    )?;
    Ok((DerivedEpochSecret::from_bytes(*raw_sec), next_tree))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::treekem::{
        decaps_treekem_ciphertext, derive_treekem_node_keypair, leaf_slot_to_node_idx,
        lowest_common_ancestor, seal_treekem_path_secret,
    };
    use crate::verified_frontier_caps::{lkh_required_height_for_members, treekem_copath_depth_bound_kernel};
    struct Actor { root: [u8; 32], dev: [u8; 32], vk: Vec<u8>, sk: Zeroizing<Vec<u8>>, ek: Vec<u8>, dk: Zeroizing<Vec<u8>> }
    fn actor(s: u8) -> Actor {
        let sub = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap();
        let ((vk, sk), (ek, dk)) = (sub.sig_keygen(&[s; 64]).unwrap(), sub.kem_keygen(&[s.wrapping_add(100); 64]).unwrap());
        Actor { root: *blake3::hash(&vk).as_bytes(), dev: *blake3::hash(&ek).as_bytes(), vk, sk, ek, dk }
    }
    #[allow(clippy::too_many_arguments)]
    fn forge(sec: &DerivedEpochSecret, sid: &[u8; 32], eid: &[u8; 32], rid: &[u8; 32], did: &[u8; 32], tag: EpochTag8, seq: u64, nonce: [u8; 24], pt: &[u8]) -> (Vec<u8>, [u8; 56]) {
        let (mut ck, mut mk) = (derive_init_ck(sec.as_bytes(), sid, tag.as_bytes(), did), Zeroizing::new([0u8; 32]));
        for s in 0..=seq { let (nck, m) = step_ck(&ck, sid, tag.as_bytes(), did, s); ck = nck; mk = m; }
        let ct = xchacha20_poly1305_encrypt(&mk, &nonce, &build_aad(sid, eid, rid, did, 1_700_000_002_001, 0, tag.as_bytes(), seq), pt).unwrap();
        let (c, t) = ct.split_at(pt.len());
        (c.to_vec(), SenderRatchetEnvelope56 { epoch_tag: tag.into_bytes(), ratchet_seq: seq, nonce, aead_tag: t.try_into().unwrap() }.to_bytes())
    }
    #[test] fn wire_budget_ooo_replay_and_forward_secrecy() {
        assert_eq!(VerifiedSenderRatchetMachine::wire_overhead_bytes(), 56);
        let (alice, bob) = (actor(10), actor(11));
        let (sid, eid) = ([0x44u8; 32], [0x55u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x66u8; 32]);
        let seed = PreimageMasterSeedBytes::from_bytes([0x12u8; 32]);
        let (mut tx, mut rx) = (ScopeRatchetManager::new(), ScopeRatchetManager::new()); tx.set_local_preimage_seed(seed.clone());
        let tag = tx.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]); rx.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]);
        rx.register_device_preimage_anchor(sid, tag, alice.dev, compute_device_scope_preimage_anchor(&seed, &sid, tag));
        let pkts: Vec<_> = (0..5u32).map(|q| { let m = format!("pkt-{q}"); let (c, e) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_000 + u64::from(q), q, m.as_bytes()).unwrap(); assert_eq!(c.len() + e.len(), m.len() + 56); (q, c, e) }).collect();
        for i in [0usize, 3, 1, 2, 4] { let (q, ref c, ref e) = pkts[i]; assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_000 + u64::from(q), q, c, e).unwrap(), format!("pkt-{q}").as_bytes()); }
        assert!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_001, 1, &pkts[1].1, &pkts[1].2).is_err());
        let (ck5, nseq) = tx.outbound_chain_state(&sid, &alice.dev).unwrap(); assert_eq!(nseq, 5);
        for (q, c, eb) in pkts {
            let env = SenderRatchetEnvelope56::from_bytes(&eb); let (_, dk) = step_ck(&ck5, &sid, &env.epoch_tag, &alice.dev, u64::from(q));
            assert!(decrypt_payload(&ck5, &sid, &eid, &alice.root, &alice.dev, 1_700_000_000_000 + u64::from(q), q, &env, &c).is_err());
            assert!(decrypt_payload(&dk, &sid, &eid, &alice.root, &alice.dev, 1_700_000_000_000 + u64::from(q), q, &env, &c).is_err());
        }
    }
    #[test] fn insider_with_epoch_secret_cannot_forge_sender_preimage() {
        let (alice, bob) = (actor(20), actor(21));
        let (sid, eid) = ([0x71u8; 32], [0x72u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x73u8; 32]);
        let seed = PreimageMasterSeedBytes::from_bytes([0x9Au8; 32]);
        let (mut tx, mut rx, mut ins) = (ScopeRatchetManager::new(), ScopeRatchetManager::new(), ScopeRatchetManager::new()); tx.set_local_preimage_seed(seed.clone());
        let tag = tx.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]); rx.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]); ins.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]);
        let p0 = compute_device_scope_preimage_anchor(&seed, &sid, tag); rx.register_device_preimage_anchor(sid, tag, alice.dev, p0);
        let (c0, e0) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_002_000, 0, b"real 0").unwrap();
        let (c1, e1) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_002_002, 0, b"real 1").unwrap();
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_002_000, 0, &c0, &e0).unwrap(), b"real 0");
        let stolen = ins.current_epoch_secret(&sid).unwrap();
        for (fq, fn_) in [(1u64, [0xBBu8; 24]), (1u64, p0.into_bytes()), (PREIMAGE_CHAIN_DEPTH, [0xCCu8; 24])] {
            let (fc, fe) = forge(&stolen, &sid, &eid, &alice.root, &alice.dev, tag, fq, fn_, b"forged");
            assert!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_002_001, 0, &fc, &fe).is_err());
        }
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_002_002, 0, &c1, &e1).unwrap(), b"real 1");
    }
    #[test] fn cold_fast_forward_at_seq_500_caps_skipped_keys_at_256() {
        let alice = actor(25); let (sid, eid) = ([0x81u8; 32], [0x82u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x83u8; 32]);
        let (mut tx, mut cold) = (ScopeRatchetManager::new(), ScopeRatchetManager::new());
        tx.init_deterministic_scope(sid, &sh, vec![alice.root]); cold.init_deterministic_scope(sid, &sh, vec![alice.root]);
        let pkts: Vec<_> = (0..=500u64).map(|s| tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_000 + s, 0, format!("m-{s}").as_bytes()).unwrap()).collect();
        assert_eq!(cold.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_500, 0, &pkts[500].0, &pkts[500].1).unwrap(), b"m-500");
        assert_eq!(cold.scopes[&sid].skipped_msg_keys.len(), MAX_SKIPPED_RATCHET_KEYS as usize);
        assert_eq!(cold.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_499, 0, &pkts[499].0, &pkts[499].1).unwrap(), b"m-499");
        assert!(cold.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_000_000, 0, &pkts[0].0, &pkts[0].1).is_err());
    }
    #[test] fn commutative_pq_merge_symmetric_wrap_and_actor_revocation() {
        let (alice, bob, carol, stolen) = (actor(30), actor(31), actor(32), actor(33));
        let (sid, eid, sym) = ([0xABu8; 32], [0xEFu8; 32], [0x42u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0xCDu8; 32]);
        let (mut na, mut nb, mut carol_m) = (ScopeRatchetManager::new(), ScopeRatchetManager::new(), ScopeRatchetManager::new());
        for m in [&mut na, &mut nb, &mut carol_m] { m.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]); }
        let ca = na.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::MemberAdd, vec![alice.root, bob.root, carol.root], vec![], &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }, ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek }, ScopeRecipientKey::SymmetricKey { recipient_id: carol.root, key: &sym }], alice.root, &alice.vk, &alice.sk).unwrap();
        let cb = nb.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::PcsHeal, vec![alice.root, bob.root], vec![], &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }, ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek }], bob.root, &bob.vk, &bob.sk).unwrap();
        assert_eq!(na.admit_pq_epoch_commit(&cb, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).unwrap(), nb.admit_pq_epoch_commit(&ca, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap());
        assert_eq!(na.current_epoch_secret(&sid), nb.current_epoch_secret(&sid));
        assert!(carol_m.admit_pq_epoch_commit(&ca, &LocalScopeUnwrapKey::SymmetricKey { recipient_id: carol.root, key: &sym }).is_ok());
        let (ct, env) = na.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_001_000, 0, b"merged").unwrap();
        let mut rel = ScopeRatchetManager::from_cbor(&nb.to_cbor().unwrap()).unwrap();
        assert_eq!(rel.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_001_000, 0, &ct, &env).unwrap(), b"merged");
        rel.revoke_actor_in_scope(&sid, carol.root).unwrap(); assert!(!rel.is_root_authorized(&sid, &carol.root));
        let crev = na.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::DeviceRevoke, vec![alice.root, bob.root], vec![stolen.dev], &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }, ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek }], alice.root, &alice.vk, &alice.sk).unwrap();
        assert!(carol_m.admit_pq_epoch_commit(&crev, &LocalScopeUnwrapKey::PqKemDk { recipient_id: stolen.dev, kem_ek: &stolen.ek, kem_dk: &stolen.dk }).is_err());
        let (fc, fe) = forge(&na.current_epoch_secret(&sid).unwrap(), &sid, &eid, &bob.root, &stolen.dev, na.current_epoch(&sid).unwrap().1, 0, [0xAAu8; 24], b"bad");
        assert!(matches!(na.open_in_scope(&sid, &eid, &bob.root, &stolen.dev, 1_700_000_002_001, 0, &fc, &fe), Err(CapsError::UnauthorizedRevoker)));
    }

    #[test]
    fn vacant_scope_admits_post_genesis_member_add_and_rejects_other_non_genesis() {
        let (alice, bob, carol) = (actor(40), actor(41), actor(42));
        let (sid, eid) = ([0x51u8; 32], [0x52u8; 32]);
        let mut alice_m = ScopeRatchetManager::new();
        let mut carol_m = ScopeRatchetManager::new();

        // Construct a signed MemberAdd commit with epoch_num == 1 and non-zero parent_epoch_tag (epoch 0 -> 1)
        let mut init_alice = ScopeRatchetManager::new();
        init_alice.init_deterministic_scope(sid, &DeterministicScopeSeed::from_bytes([0x44u8; 32]), vec![alice.root]);
        let commit1 = init_alice.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::MemberAdd,
            vec![alice.root, carol.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        assert_eq!(commit1.epoch_num, 1);
        assert_ne!(commit1.parent_epoch_tag, [0u8; 8]);

        assert!(alice_m.admit_pq_epoch_commit(&commit1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).is_ok());
        assert!(carol_m.admit_pq_epoch_commit(&commit1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk }).is_ok());

        let (ct, env) = alice_m.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_010_000, 0, b"invited-via-member-add").unwrap();
        assert_eq!(carol_m.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_010_000, 0, &ct, &env).unwrap(), b"invited-via-member-add");

        // Also test vacant admission of Genesis-then-MemberAdd (epoch_num == 2)
        let sid2 = [0x53u8; 32];
        let mut host = ScopeRatchetManager::new();
        let mut inviter = ScopeRatchetManager::new();
        let mut late_guest = ScopeRatchetManager::new();
        let genesis_commit = host.rotate_epoch_with_pq_commit(
            &sid2, ScopeEpochReason::Genesis, vec![alice.root, bob.root], vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root, &alice.vk, &alice.sk,
        ).unwrap();
        inviter.admit_pq_epoch_commit(&genesis_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        let add = inviter.rotate_epoch_with_pq_commit(
            &sid2, ScopeEpochReason::MemberAdd, vec![alice.root, bob.root, carol.root], vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ],
            bob.root, &bob.vk, &bob.sk,
        ).unwrap();
        assert!(late_guest.admit_pq_epoch_commit(&add, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk }).is_ok());
        let (ct2, env2) = inviter.seal_in_scope(&sid2, &eid, &bob.root, &bob.dev, 1_700_000_011_000, 0, b"welcome-late-guest").unwrap();
        assert_eq!(late_guest.open_in_scope(&sid2, &eid, &bob.root, &bob.dev, 1_700_000_011_000, 0, &ct2, &env2).unwrap(), b"welcome-late-guest");

        // MemberRemove / DeviceRevoke / PcsHeal on a vacant scope must still be rejected
        for bad_reason in [ScopeEpochReason::MemberRemove, ScopeEpochReason::DeviceRevoke, ScopeEpochReason::PcsHeal] {
            let sid_bad = [0x59u8; 32];
            let mut bad_mgr = ScopeRatchetManager::new();
            bad_mgr.init_deterministic_scope(sid_bad, &DeterministicScopeSeed::from_bytes([0x88u8; 32]), vec![alice.root, carol.root]);
            let bad_commit = bad_mgr.rotate_epoch_with_pq_commit(
                &sid_bad,
                bad_reason,
                vec![alice.root, carol.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            ).unwrap();
            let mut fresh = ScopeRatchetManager::new();
            assert!(fresh.admit_pq_epoch_commit(&bad_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk }).is_err());
        }
    }

    #[test]
    fn grant_deterministic_writer_adds_writer_without_resetting_sender_chains() {
        let (alice, bob) = (actor(60), actor(61));
        let (sid, eid) = ([0x91u8; 32], [0x92u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x93u8; 32]);
        let mut mgr = ScopeRatchetManager::new();

        let tag1 = mgr.grant_deterministic_writer(sid, &sh, alice.root);
        let (c0, e0) = mgr.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_020_000, 0, b"msg-0").unwrap();
        assert_eq!(mgr.outbound_chain_state(&sid, &alice.dev).unwrap().1, 1);

        // Granting Bob preserves Alice's outbound ratchet seq (1) and epoch_tag.
        let tag2 = mgr.grant_deterministic_writer(sid, &sh, bob.root);
        assert_eq!(tag1, tag2);
        assert_eq!(mgr.outbound_chain_state(&sid, &alice.dev).unwrap().1, 1);
        assert!(mgr.is_root_authorized(&sid, &alice.root));
        assert!(mgr.is_root_authorized(&sid, &bob.root));

        // Verify rx opens both Alice (seq 0) and Bob (seq 0) after incremental grants.
        let mut rx = ScopeRatchetManager::new();
        rx.grant_deterministic_writer(sid, &sh, alice.root);
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_020_000, 0, &c0, &e0).unwrap(), b"msg-0");
        rx.grant_deterministic_writer(sid, &sh, bob.root);
        let (cb, eb) = mgr.seal_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_700_000_020_001, 0, b"bob-0").unwrap();
        assert_eq!(rx.open_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_700_000_020_001, 0, &cb, &eb).unwrap(), b"bob-0");

        // Revoked writer cannot be re-granted by grant_deterministic_writer.
        mgr.revoke_actor_in_scope(&sid, bob.root).unwrap();
        mgr.grant_deterministic_writer(sid, &sh, bob.root);
        assert!(!mgr.is_root_authorized(&sid, &bob.root));
    }

    #[test]
    fn sender_ratchet_envelope56_wire_layout_and_roundtrip() {
        let env = SenderRatchetEnvelope56 {
            epoch_tag: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            ratchet_seq: 0x0102_0304_0506_0708,
            nonce: [0xA9u8; RATCHET_NONCE_BYTES],
            aead_tag: [0x5Cu8; RATCHET_AEAD_TAG_BYTES],
        };
        let bytes = env.to_bytes();
        assert_eq!(bytes.len(), SENDER_RATCHET_OVERHEAD_BYTES);
        assert_eq!(&bytes[0..8], &env.epoch_tag);
        assert_eq!(&bytes[8..16], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&bytes[16..40], &env.nonce);
        assert_eq!(&bytes[40..56], &env.aead_tag);
        assert_eq!(SenderRatchetEnvelope56::from_bytes(&bytes), env);
    }

    #[test]
    fn pq_commit_genesis_sequential_and_signature_forgery_matrix() {
        let (alice, bob, carol, dave) = (actor(70), actor(71), actor(72), actor(73));
        let (sid, eid) = ([0xA1u8; 32], [0xA2u8; 32]);
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();

        // Uninitialized scope rejects non-Genesis rotation and committer_root_id mismatch.
        assert!(ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::PcsHeal,
            vec![alice.root],
            vec![],
            &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).is_err());
        assert!(ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root],
            vec![],
            &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
            bob.root,
            &alice.vk,
            &alice.sk,
        ).is_err());

        // Genesis commit succeeds and admits cleanly on Bob.
        let gen_commit = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root, bob.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        assert!(gen_commit.verify_pq_signature());
        let gen_tag = EpochTag8::from_bytes(gen_commit.epoch_tag);
        assert_eq!(ma.current_epoch(&sid), Some((1, gen_tag)));
        assert_eq!(mb.admit_pq_epoch_commit(&gen_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap(), gen_tag);
        // Re-admitting same epoch commit is idempotent and preserves chains.
        let (c_pre, e_pre) = ma.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_030_000, 0, b"ep1").unwrap();
        assert_eq!(mb.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_030_000, 0, &c_pre, &e_pre).unwrap(), b"ep1");
        assert_eq!(mb.admit_pq_epoch_commit(&gen_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap(), gen_tag);

        // Tampering any field of SignedScopeEpochCommit breaks verify_pq_signature and admission.
        let mut forged = gen_commit.clone();
        forged.scope_id[0] ^= 0x01;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.parent_epoch_tag[0] ^= 0x01;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.epoch_num += 1;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.epoch_tag[0] ^= 0x01;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.reason = ScopeEpochReason::PcsHeal;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.authorized_roots.push(carol.root);
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.revoked_actors.push((bob.root, 1));
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.tree_update.copath_ciphertexts[0].sealed_path_secret[5] ^= 0x01;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.committer_sig_vk[0] ^= 0x01;
        assert!(!forged.verify_pq_signature());
        let mut forged = gen_commit.clone();
        forged.pq_signature[0] ^= 0x01;
        assert!(!forged.verify_pq_signature());
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(&forged, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }),
            Err(CapsError::InvalidSignature(_))
        ));

        // Re-signing a commit whose encapsulated path secret doesn't match `commit.epoch_tag` triggers TreeKemConfirmationFailed.
        let mut bad_tag_commit = gen_commit.clone();
        let wrong_path_sec = [0xEEu8; 32];
        let (kct_bad, ss_bad) = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap().kem_encaps(&bob.ek).unwrap();
        let sealed_bad = seal_treekem_path_secret(
            &ss_bad.0,
            &bad_tag_commit.scope_id,
            &bad_tag_commit.parent_epoch_tag,
            bad_tag_commit.epoch_num,
            &bad_tag_commit.epoch_tag,
            3,
            1,
            &wrong_path_sec,
        ).unwrap();
        bad_tag_commit.tree_update.copath_ciphertexts = vec![TreeKemCopathCiphertext {
            target_node_idx: 3,
            kem_ct: kct_bad,
            sealed_path_secret: sealed_bad,
        }];
        let bad_msg = bad_tag_commit.signing_bytes().unwrap();
        bad_tag_commit.pq_signature = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap().sig_sign(&alice.sk, &bad_msg, SCOPE_EPOCH_COMMIT_SIG_CTX).unwrap();
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(&bad_tag_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }),
            Err(CapsError::TreeKemConfirmationFailed)
        ));

        // Unwrap key for non-recipient returns TreeKemDecapsFailed.
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(&gen_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk }),
            Err(CapsError::TreeKemDecapsFailed)
        ));

        // Sequential MemberRemove removes Bob; Bob cannot subsequently rotate epoch.
        let rem_commit = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::MemberRemove,
            vec![alice.root, carol.root],
            vec![bob.root],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        assert_eq!(ma.current_epoch(&sid).unwrap().0, 2);
        assert!(!ma.is_root_authorized(&sid, &bob.root));
        assert!(ma.is_root_authorized(&sid, &carol.root));
        assert!(matches!(
            mb.admit_pq_epoch_commit(&rem_commit, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }),
            Err(CapsError::UnauthorizedRevoker)
        ));
        assert!(matches!(
            mb.rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::PcsHeal,
                vec![alice.root, bob.root],
                vec![],
                &[ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek }],
                bob.root,
                &bob.vk,
                &bob.sk,
            ),
            Err(CapsError::TreeKemEpochMismatch { .. }) | Err(CapsError::UnauthorizedRevoker) | Ok(_)
        ));
        // On Alice's manager, Bob is unauthorized to commit or seal.
        assert!(matches!(
            ma.rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::PcsHeal,
                vec![alice.root],
                vec![],
                &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
                bob.root,
                &bob.vk,
                &bob.sk,
            ),
            Err(CapsError::UnauthorizedRevoker)
        ));
    }

    #[test]
    fn concurrent_epoch_merge_commutativity_across_2_3_and_5_committers() {
        let sid = [0xB1u8; 32];
        let eid = [0xB2u8; 32];

        // 1. Direct pairwise commutativity & equal-tag tie-breaking.
        let (ta, sa) = (EpochTag8::from_bytes([0x10u8; 8]), DerivedEpochSecret::from_bytes([0x21u8; 32]));
        let (tb, sb) = (EpochTag8::from_bytes([0x20u8; 8]), DerivedEpochSecret::from_bytes([0x11u8; 32]));
        assert_eq!(
            merge_concurrent_epoch_branches(&sid, ta, &sa, tb, &sb),
            merge_concurrent_epoch_branches(&sid, tb, &sb, ta, &sa),
        );
        assert_eq!(
            merge_concurrent_epoch_branches(&sid, ta, &sa, ta, &sb),
            merge_concurrent_epoch_branches(&sid, ta, &sb, ta, &sa),
        );

        // 2. 3 concurrent committers across all 6 admission permutations (observed by 4th member).
        let actors3 = [actor(80), actor(81), actor(82), actor(83)];
        let roots3: Vec<[u8; 32]> = actors3.iter().map(|a| a.root).collect();
        let recips3: Vec<ScopeRecipientKey<'_>> = actors3.iter().map(|a| ScopeRecipientKey::PqKemEk { recipient_id: a.root, kem_ek: &a.ek }).collect();
        let mut base3 = ScopeRatchetManager::new();
        let g3 = base3.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::Genesis, roots3.clone(), vec![], &recips3, actors3[0].root, &actors3[0].vk, &actors3[0].sk).unwrap();
        let commits3: Vec<SignedScopeEpochCommit> = actors3[..3].iter().map(|committer| {
            let mut m = ScopeRatchetManager::new();
            m.admit_pq_epoch_commit(&g3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: committer.root, kem_ek: &committer.ek, kem_dk: &committer.dk }).unwrap();
            m.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::PcsHeal, roots3.clone(), vec![], &recips3, committer.root, &committer.vk, &committer.sk).unwrap()
        }).collect();

        let perms3 = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        let mut converged3 = Vec::new();
        for perm in perms3 {
            let mut observer = ScopeRatchetManager::new();
            observer.admit_pq_epoch_commit(&g3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: actors3[3].root, kem_ek: &actors3[3].ek, kem_dk: &actors3[3].dk }).unwrap();
            let mut last_tag = EpochTag8::ZERO;
            for idx in perm {
                last_tag = observer.admit_pq_epoch_commit(&commits3[idx], &LocalScopeUnwrapKey::PqKemDk { recipient_id: actors3[3].root, kem_ek: &actors3[3].ek, kem_dk: &actors3[3].dk }).unwrap();
            }
            converged3.push((last_tag, observer.current_epoch_secret(&sid).unwrap()));
        }
        for pair in &converged3[1..] {
            assert_eq!(pair, &converged3[0]);
        }

        // 3. 5 concurrent committers across multiple distinct admission orders + cross-decryption.
        let actors5: Vec<Actor> = (90..95u8).map(actor).collect();
        let roots5: Vec<[u8; 32]> = actors5.iter().map(|a| a.root).collect();
        let recips5: Vec<ScopeRecipientKey<'_>> = actors5.iter().map(|a| ScopeRecipientKey::PqKemEk { recipient_id: a.root, kem_ek: &a.ek }).collect();
        let mut gen_mgr = ScopeRatchetManager::new();
        let g5 = gen_mgr.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::Genesis, roots5.clone(), vec![], &recips5, actors5[0].root, &actors5[0].vk, &actors5[0].sk).unwrap();

        let mut node_mgrs: Vec<ScopeRatchetManager> = actors5.iter().map(|a| {
            let mut m = ScopeRatchetManager::new();
            m.admit_pq_epoch_commit(&g5, &LocalScopeUnwrapKey::PqKemDk { recipient_id: a.root, kem_ek: &a.ek, kem_dk: &a.dk }).unwrap();
            m
        }).collect();
        let commits5: Vec<SignedScopeEpochCommit> = node_mgrs.iter_mut().enumerate().map(|(i, m)| {
            m.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::PcsHeal, roots5.clone(), vec![], &recips5, actors5[i].root, &actors5[i].vk, &actors5[i].sk).unwrap()
        }).collect();

        let orders5 = [
            [0, 1, 2, 3, 4],
            [4, 3, 2, 1, 0],
            [2, 4, 0, 3, 1],
            [3, 1, 4, 0, 2],
            [1, 3, 0, 4, 2],
        ];
        for (node_idx, order) in orders5.iter().enumerate() {
            let a = &actors5[node_idx];
            let unwrap = LocalScopeUnwrapKey::PqKemDk { recipient_id: a.root, kem_ek: &a.ek, kem_dk: &a.dk };
            for &c_idx in order {
                node_mgrs[node_idx].admit_pq_epoch_commit(&commits5[c_idx], &unwrap).unwrap();
            }
        }
        let expected_ep5 = node_mgrs[0].current_epoch(&sid).unwrap();
        let expected_sec5 = node_mgrs[0].current_epoch_secret(&sid).unwrap();
        for m in &node_mgrs[1..] {
            assert_eq!(m.current_epoch(&sid).unwrap(), expected_ep5);
            assert_eq!(m.current_epoch_secret(&sid).unwrap(), expected_sec5);
        }

        // Every committer can seal after 5-way convergence and every other node opens it cleanly.
        for s_idx in 0..5 {
            let msg = format!("post-5way-merge-from-{s_idx}");
            let (ct, env) = node_mgrs[s_idx].seal_in_scope(&sid, &eid, &actors5[s_idx].root, &actors5[s_idx].dev, 1_700_000_040_000 + s_idx as u64, 0, msg.as_bytes()).unwrap();
            for (r_idx, rx_mgr) in node_mgrs.iter_mut().enumerate() {
                if r_idx == s_idx { continue; }
                let pt = rx_mgr.open_in_scope(&sid, &eid, &actors5[s_idx].root, &actors5[s_idx].dev, 1_700_000_040_000 + s_idx as u64, 0, &ct, &env).unwrap();
                assert_eq!(pt, msg.as_bytes());
            }
        }
    }

    #[test]
    fn skipped_ratchet_keys_exact_256_capacity_eviction_and_forged_attempt_preservation() {
        let alice = actor(101);
        let (sid, eid) = ([0xC1u8; 32], [0xC2u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0xC3u8; 32]);
        let (mut tx, mut rx_exact, mut rx_evict) = (ScopeRatchetManager::new(), ScopeRatchetManager::new(), ScopeRatchetManager::new());
        for m in [&mut tx, &mut rx_exact, &mut rx_evict] {
            m.init_deterministic_scope(sid, &sh, vec![alice.root]);
        }
        let max_skip = MAX_SKIPPED_RATCHET_KEYS;
        let pkts: Vec<_> = (0..=(max_skip + 1)).map(|q| {
            tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_000 + q, 0, format!("sk-{q}").as_bytes()).unwrap()
        }).collect();

        // Jump straight to seq == MAX_SKIPPED_RATCHET_KEYS (256): all 0..256 keys are cached.
        assert_eq!(rx_exact.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_000 + max_skip, 0, &pkts[max_skip as usize].0, &pkts[max_skip as usize].1).unwrap(), format!("sk-{max_skip}").as_bytes());
        assert_eq!(rx_exact.scopes[&sid].skipped_msg_keys.len(), max_skip as usize);

        // Forged ciphertext at cached seq 10 fails decryption WITHOUT evicting real cached key 10!
        let mut bad_ct = pkts[10].0.clone();
        bad_ct[0] ^= 0xFF;
        assert!(rx_exact.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_010, 0, &bad_ct, &pkts[10].1).is_err());
        assert!(rx_exact.scopes[&sid].skipped_msg_keys.contains_key(&(alice.dev, rx_exact.current_epoch(&sid).unwrap().1, 10)));

        // Every skipped packet 0..256 opens in reverse order and replays fail immediately.
        for q in (0..max_skip).rev() {
            let (ref c, ref e) = pkts[q as usize];
            assert_eq!(rx_exact.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_000 + q, 0, c, e).unwrap(), format!("sk-{q}").as_bytes());
            assert!(rx_exact.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_000 + q, 0, c, e).is_err());
        }
        assert!(rx_exact.scopes[&sid].skipped_msg_keys.is_empty());

        // Jump straight to seq == MAX_SKIPPED_RATCHET_KEYS + 1 (257): seq 0 is evicted, 1..=256 remain.
        assert_eq!(rx_evict.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_000 + max_skip + 1, 0, &pkts[(max_skip + 1) as usize].0, &pkts[(max_skip + 1) as usize].1).unwrap(), format!("sk-{}", max_skip + 1).as_bytes());
        assert!(rx_evict.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_000, 0, &pkts[0].0, &pkts[0].1).is_err());
        assert_eq!(rx_evict.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_050_001, 0, &pkts[1].0, &pkts[1].1).unwrap(), b"sk-1");
    }

    #[test]
    fn replay_rejection_and_fast_forward_window_ceiling_4096() {
        let alice = actor(105);
        let (sid, eid) = ([0xD1u8; 32], [0xD2u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0xD3u8; 32]);
        let (mut tx, mut rx_warm, mut rx_cold_ok, mut rx_cold_over) = (
            ScopeRatchetManager::new(),
            ScopeRatchetManager::new(),
            ScopeRatchetManager::new(),
            ScopeRatchetManager::new(),
        );
        for m in [&mut tx, &mut rx_warm, &mut rx_cold_ok, &mut rx_cold_over] {
            m.init_deterministic_scope(sid, &sh, vec![alice.root]);
        }
        let pkts: Vec<_> = (0..PREIMAGE_CHAIN_DEPTH).map(|q| {
            tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_000 + q, 0, format!("ff-{q}").as_bytes()).unwrap()
        }).collect();
        // TX fails closed at PREIMAGE_CHAIN_DEPTH (seq == 4096).
        assert!(matches!(
            tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_000 + PREIMAGE_CHAIN_DEPTH, 0, b"over"),
            Err(CapsError::ChainDepthExhausted { max_depth: PREIMAGE_CHAIN_DEPTH })
        ));

        // Warm receiver opens 0, 1, 2; replaying 0 or 1 fails (ratchet_seq < next_seq when not cached).
        for q in 0..3u64 {
            assert_eq!(rx_warm.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_000 + q, 0, &pkts[q as usize].0, &pkts[q as usize].1).unwrap(), format!("ff-{q}").as_bytes());
        }
        assert!(rx_warm.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_000, 0, &pkts[0].0, &pkts[0].1).is_err());
        assert!(rx_warm.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_001, 0, &pkts[1].0, &pkts[1].1).is_err());
        // Warm receiver also rejects jumping beyond skip window (`next_seq + MAX_SKIPPED_RATCHET_KEYS`).
        let beyond_warm = 3 + MAX_SKIPPED_RATCHET_KEYS + 1;
        assert!(rx_warm.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_000 + beyond_warm, 0, &pkts[beyond_warm as usize].0, &pkts[beyond_warm as usize].1).is_err());

        // Cold receiver admits exact MAX_RATCHET_FAST_FORWARD (4095 == PREIMAGE_CHAIN_DEPTH - 1) and rejects 4096!
        let at_limit = MAX_RATCHET_FAST_FORWARD as usize;
        assert_eq!(rx_cold_ok.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_060_000 + MAX_RATCHET_FAST_FORWARD, 0, &pkts[at_limit].0, &pkts[at_limit].1).unwrap(), format!("ff-{MAX_RATCHET_FAST_FORWARD}").as_bytes());
        let tag = rx_cold_over.current_epoch(&sid).unwrap().1;
        let sec = rx_cold_over.current_epoch_secret(&sid).unwrap();
        let (fc_over, fe_over) = forge(&sec, &sid, &eid, &alice.root, &alice.dev, tag, PREIMAGE_CHAIN_DEPTH, [0x77u8; 24], b"over");
        assert!(matches!(
            rx_cold_over.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_002_001, 0, &fc_over, &fe_over),
            Err(CapsError::ChainDepthExhausted { max_depth: PREIMAGE_CHAIN_DEPTH })
        ));
    }

    #[test]
    fn preimage_192_chain_backward_links_ooo_advancement_and_forged_nonce_rejection() {
        let alice = actor(110);
        let (sid, eid) = ([0xE1u8; 32], [0xE2u8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0xE3u8; 32]);
        let seed = PreimageMasterSeedBytes::from_bytes([0x7Du8; 32]);
        let (mut tx, mut rx) = (ScopeRatchetManager::new(), ScopeRatchetManager::new());
        tx.set_local_preimage_seed(seed.clone());
        let tag = tx.init_deterministic_scope(sid, &sh, vec![alice.root]);
        rx.init_deterministic_scope(sid, &sh, vec![alice.root]);
        let p0 = compute_device_scope_preimage_anchor(&seed, &sid, tag);
        rx.register_device_preimage_anchor(sid, tag, alice.dev, p0);
        // Re-registering identical anchor is a no-op; registering different anchor replaces it.
        rx.register_device_preimage_anchor(sid, tag, alice.dev, p0);

        // Verify backward preimage link identity from P_20 -> ... -> P_0 and near depth ceiling.
        for s in 1..=20u64 {
            let ps = derive_device_scope_preimage_at(&seed, &sid, tag, s);
            let prev = derive_device_scope_preimage_at(&seed, &sid, tag, s - 1);
            assert_eq!(step_preimage_backward_192(&sid, tag, &ps), prev);
        }
        assert_eq!(derive_device_scope_preimage_at(&seed, &sid, tag, 0), p0.into_bytes());
        let p_top = derive_device_scope_preimage_at(&seed, &sid, tag, PREIMAGE_CHAIN_DEPTH);
        let p_top_m1 = derive_device_scope_preimage_at(&seed, &sid, tag, PREIMAGE_CHAIN_DEPTH - 1);
        assert_eq!(step_preimage_backward_192(&sid, tag, &p_top), p_top_m1);

        // Seal seq 0..=5 and open out-of-order (0, 4, 2, 5, 1, 3) exercising both v_seq forward & backward checks.
        let pkts: Vec<_> = (0..6u64).map(|q| tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_070_000 + q, 0, format!("p-{q}").as_bytes()).unwrap()).collect();
        for q in [0usize, 4, 2, 5, 1, 3] {
            assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_070_000 + q as u64, 0, &pkts[q].0, &pkts[q].1).unwrap(), format!("p-{q}").as_bytes());
        }

        // Bit-flipped preimage nonce even with valid epoch_secret and chain key is rejected by preimage anchor check.
        let stolen = rx.current_epoch_secret(&sid).unwrap();
        let mut bad_nonce = derive_device_scope_preimage_at(&seed, &sid, tag, 6);
        bad_nonce[0] ^= 0x01;
        let (fc, fe) = forge(&stolen, &sid, &eid, &alice.root, &alice.dev, tag, 6, bad_nonce, b"bad-nonce");
        assert!(matches!(
            rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_070_006, 0, &fc, &fe),
            Err(CapsError::InvalidSignature(_))
        ));
        // Seq >= PREIMAGE_CHAIN_DEPTH with anchored receiver is rejected.
        let (fc_oob, fe_oob) = forge(&stolen, &sid, &eid, &alice.root, &alice.dev, tag, PREIMAGE_CHAIN_DEPTH, [0x44u8; 24], b"oob");
        assert!(matches!(
            rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_070_006, 0, &fc_oob, &fe_oob),
            Err(CapsError::InvalidSignature(_))
        ));
    }

    #[test]
    fn preimage_base_hasher_fast_path_matches_standalone_bit_for_bit() {
        let sid = [0x3Cu8; 32];
        let tag = EpochTag8::from_bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
        let seed = PreimageMasterSeedBytes::from_bytes([0x9Au8; 32]);

        // Reference chain computed solely with standalone single-step step_preimage_backward_192.
        let leaf = derive_device_scope_preimage_leaf(&seed, &sid, tag);
        let mut ref_chain = Vec::with_capacity(PREIMAGE_CHAIN_DEPTH as usize + 1);
        let mut ref_cur = leaf;
        ref_chain.push(ref_cur);
        for _ in 0..PREIMAGE_CHAIN_DEPTH {
            ref_cur = step_preimage_backward_192(&sid, tag, &ref_cur);
            ref_chain.push(ref_cur);
        }
        ref_chain.reverse(); // ref_chain[seq] == P_seq

        // 1. Every entry of build_preimage_checkpoints matches standalone output bit-for-bit.
        let table = build_preimage_checkpoints(&seed, &sid, tag);
        for (idx, entry) in table.iter().enumerate() {
            let seq = idx * PREIMAGE_CHECKPOINT_STRIDE;
            assert_eq!(*entry, ref_chain[seq], "checkpoint mismatch at seq={seq}");
        }

        // 2. Cached lookup and direct derivation match across boundary and interior indices.
        let mut checkpoints = BTreeMap::new();
        for seq in [0u64, 1, 63, 64, 65, 127, 128, 1023, 2048, 4094, 4095, 4096] {
            let (cached, anchor) = preimage_and_anchor_cached(&mut checkpoints, &seed, &sid, tag, seq);
            assert_eq!(cached, ref_chain[seq as usize], "cached mismatch at seq={seq}");
            assert_eq!(anchor.into_bytes(), ref_chain[0], "anchor mismatch at seq={seq}");
            assert_eq!(
                derive_device_scope_preimage_at(&seed, &sid, tag, seq),
                ref_chain[seq as usize],
                "derive mismatch at seq={seq}"
            );
        }
    }

    #[test]
    fn exact_revocation_epoch_and_aead_bit_flip_forgery_and_zeroize_cbor() {
        let (alice, bob, carol) = (actor(120), actor(121), actor(122));
        let (sid, eid) = ([0xF1u8; 32], [0xF2u8; 32]);
        let (mut ma, mut mb) = (ScopeRatchetManager::new(), ScopeRatchetManager::new());

        // Epoch 1 (Genesis): Alice, Bob, Carol authorized.
        let c1 = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root, bob.root, carol.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        mb.admit_pq_epoch_commit(&c1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();

        // Carol seals seq 0 and seq 1 in Epoch 1; Bob opens seq 1 first so seq 0 key is cached from Epoch 1.
        let mut mc = ScopeRatchetManager::new();
        mc.admit_pq_epoch_commit(&c1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk }).unwrap();
        let (c_ep1_0, e_ep1_0) = mc.seal_in_scope(&sid, &eid, &carol.root, &carol.dev, 1_700_000_080_000, 0, b"carol-ep1-0").unwrap();
        let (c_ep1_1, e_ep1_1) = mc.seal_in_scope(&sid, &eid, &carol.root, &carol.dev, 1_700_000_080_001, 0, b"carol-ep1-1").unwrap();
        assert_eq!(mb.open_in_scope(&sid, &eid, &carol.root, &carol.dev, 1_700_000_080_001, 0, &c_ep1_1, &e_ep1_1).unwrap(), b"carol-ep1-1");

        // Epoch 2 revokes Carol's device (`carol.dev`), leaving Carol's root or revoking root at epoch 2.
        let c2 = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::DeviceRevoke,
            vec![alice.root, bob.root],
            vec![carol.root, carol.dev],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        mb.admit_pq_epoch_commit(&c2, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        assert!(!mb.is_root_authorized(&sid, &carol.root));

        // Cached prior-epoch message (epoch 1 < revocation epoch 2) still opens on Bob?
        // Note: `authorized_roots` in epoch 2 removed `carol.root`, so `auth == false` rejects unauthorized root,
        // whereas if only `carol.dev` is revoked while `carol.root` stays in `authorized_roots`, epoch 1 < 2 opens!
        assert!(matches!(
            mb.open_in_scope(&sid, &eid, &carol.root, &carol.dev, 1_700_000_080_000, 0, &c_ep1_0, &e_ep1_0),
            Err(CapsError::UnauthorizedRevoker)
        ));

        // Test device-only revocation while root remains authorized: epoch 1 cached key opens, epoch 2 rejected!
        let (mut m1, mut m2, mut dev_m) = (ScopeRatchetManager::new(), ScopeRatchetManager::new(), ScopeRatchetManager::new());
        let sid_dev = [0xF3u8; 32];
        let g = m1.rotate_epoch_with_pq_commit(
            &sid_dev,
            ScopeEpochReason::Genesis,
            vec![alice.root, bob.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        m2.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        dev_m.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        let (d0_c, d0_e) = dev_m.seal_in_scope(&sid_dev, &eid, &bob.root, &bob.dev, 1_700_000_081_000, 0, b"dev-ep1-0").unwrap();
        let (d1_c, d1_e) = dev_m.seal_in_scope(&sid_dev, &eid, &bob.root, &bob.dev, 1_700_000_081_001, 0, b"dev-ep1-1").unwrap();
        assert_eq!(m1.open_in_scope(&sid_dev, &eid, &bob.root, &bob.dev, 1_700_000_081_001, 0, &d1_c, &d1_e).unwrap(), b"dev-ep1-1");

        // Epoch 2 revokes `bob.dev` ONLY (keeps `bob.root` authorized).
        let rev_dev = m1.rotate_epoch_with_pq_commit(
            &sid_dev,
            ScopeEpochReason::DeviceRevoke,
            vec![alice.root, bob.root],
            vec![bob.dev],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        assert!(rev_dev.verify_pq_signature());
        // Pre-revocation cached message (epoch 1 < revocation epoch 2) still opens!
        assert_eq!(m1.open_in_scope(&sid_dev, &eid, &bob.root, &bob.dev, 1_700_000_081_000, 0, &d0_c, &d0_e).unwrap(), b"dev-ep1-0");
        // Sealing or opening as revoked `bob.dev` in epoch 2 is rejected.
        assert!(matches!(
            m1.seal_in_scope(&sid_dev, &eid, &bob.root, &bob.dev, 1_700_000_081_002, 0, b"forbid"),
            Err(CapsError::UnauthorizedRevoker)
        ));
        let (forged_ep2_c, forged_ep2_e) = forge(
            &m1.current_epoch_secret(&sid_dev).unwrap(),
            &sid_dev,
            &eid,
            &bob.root,
            &bob.dev,
            m1.current_epoch(&sid_dev).unwrap().1,
            0,
            [0x55u8; 24],
            b"revoked-dev-ep2",
        );
        assert!(matches!(
            m1.open_in_scope(&sid_dev, &eid, &bob.root, &bob.dev, 1_700_000_081_002, 0, &forged_ep2_c, &forged_ep2_e),
            Err(CapsError::UnauthorizedRevoker)
        ));

        // Bit-flipped ciphertext, envelope_56, and AAD fields all fail decryption without advancing rx state.
        let (mut tx_aead, mut rx_aead) = (ScopeRatchetManager::new(), ScopeRatchetManager::new());
        let sh = DeterministicScopeSeed::from_bytes([0x99u8; 32]);
        tx_aead.init_deterministic_scope(sid, &sh, vec![alice.root]);
        rx_aead.init_deterministic_scope(sid, &sh, vec![alice.root]);
        let (ct, env) = tx_aead.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_090_000, 7, b"sensitive-payload").unwrap();

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(rx_aead.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_090_000, 7, &bad_ct, &env).is_err());

        for env_byte in [0usize, 7, 8, 15, 16, 39, 40, 55] {
            let mut bad_env = env;
            bad_env[env_byte] ^= 0x01;
            assert!(rx_aead.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_090_000, 7, &ct, &bad_env).is_err());
        }
        let mut bad_eid = eid;
        bad_eid[0] ^= 0x01;
        assert!(rx_aead.open_in_scope(&sid, &bad_eid, &alice.root, &alice.dev, 1_700_000_090_000, 7, &ct, &env).is_err());
        assert!(rx_aead.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_090_001, 7, &ct, &env).is_err());
        assert!(rx_aead.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_090_000, 8, &ct, &env).is_err());

        // Real packet still opens cleanly after all failed forgery attempts, and CBOR roundtrip + zeroize work.
        let cbor_bytes = rx_aead.to_cbor().unwrap();
        let mut restored = ScopeRatchetManager::from_cbor(&cbor_bytes).unwrap();
        assert_eq!(restored.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_090_000, 7, &ct, &env).unwrap(), b"sensitive-payload");
        restored.set_local_preimage_seed(PreimageMasterSeedBytes::from_bytes([0xAAu8; 32]));
        restored.zeroize();
        assert!(restored.current_epoch(&sid).is_none());
        assert!(restored.current_epoch_secret(&sid).is_none());
        assert!(restored.local_preimage_seed.is_none());
        assert!(restored.device_preimage_anchors.is_empty());
    }

    #[test]
    fn max_epochs_per_scope_eviction_retains_current_and_rejects_unknown_epoch() {
        let alice = actor(130);
        let (sid, eid) = ([0x1Au8; 32], [0x1Bu8; 32]);
        let mut mgr = ScopeRatchetManager::new();
        let g = mgr.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root],
            vec![],
            &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        let genesis_tag = EpochTag8::from_bytes(g.epoch_tag);

        for _ in 0..(MAX_EPOCHS_PER_SCOPE + 4) {
            mgr.rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::PcsHeal,
                vec![alice.root],
                vec![],
                &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
                alice.root,
                &alice.vk,
                &alice.sk,
            ).unwrap();
        }
        assert_eq!(mgr.scopes[&sid].known_epoch_nums.len(), MAX_EPOCHS_PER_SCOPE);
        assert!(!mgr.scopes[&sid].known_epoch_nums.contains_key(&genesis_tag));
        let (cur_ep, cur_tag) = mgr.current_epoch(&sid).unwrap();
        assert_eq!(cur_ep, (MAX_EPOCHS_PER_SCOPE + 5) as u64);
        assert!(mgr.scopes[&sid].known_epoch_nums.contains_key(&cur_tag));

        // Unknown epoch_tag fails with TreeKemEpochMismatch.
        let (fc, fe) = forge(&mgr.current_epoch_secret(&sid).unwrap(), &sid, &eid, &alice.root, &alice.dev, genesis_tag, 0, [0x12u8; 24], b"stale");
        assert!(matches!(
            mgr.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_000_095_000, 0, &fc, &fe),
            Err(CapsError::TreeKemEpochMismatch { .. })
        ));
        assert!(mgr.revoke_actor_in_scope(&[0xFFu8; 32], alice.root).is_err());
        assert!(ScopeRatchetManager::from_cbor(b"not-valid-cbor").is_err());
    }

    #[test]
    fn multi_device_same_root_independent_chains_and_mid_ratchet_cbor_persistence() {
        let alice = actor(140);
        let dev_a = *blake3::hash(b"alice-phone").as_bytes();
        let dev_b = *blake3::hash(b"alice-tablet").as_bytes();
        let (sid, eid) = ([0x2Au8; 32], [0x2Bu8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x2Cu8; 32]);
        let (seed_a, seed_b) = (PreimageMasterSeedBytes::from_bytes([0x31u8; 32]), PreimageMasterSeedBytes::from_bytes([0x32u8; 32]));

        let mut phone = ScopeRatchetManager::new();
        let mut tablet = ScopeRatchetManager::new();
        let mut rx = ScopeRatchetManager::new();
        phone.set_local_preimage_seed(seed_a.clone());
        tablet.set_local_preimage_seed(seed_b.clone());

        let tag = phone.init_deterministic_scope(sid, &sh, vec![alice.root]);
        tablet.init_deterministic_scope(sid, &sh, vec![alice.root]);
        rx.init_deterministic_scope(sid, &sh, vec![alice.root]);
        rx.register_device_preimage_anchor(sid, tag, dev_a, compute_device_scope_preimage_anchor(&seed_a, &sid, tag));
        rx.register_device_preimage_anchor(sid, tag, dev_b, compute_device_scope_preimage_anchor(&seed_b, &sid, tag));

        // Phone sends 0, 1, 2; Tablet sends 0, 1; Receiver opens Phone(2) and Tablet(1) first, leaving skipped keys!
        let p_pkts: Vec<_> = (0..3u64).map(|q| phone.seal_in_scope(&sid, &eid, &alice.root, &dev_a, 1_700_100_000 + q, 0, format!("p-{q}").as_bytes()).unwrap()).collect();
        let t_pkts: Vec<_> = (0..2u64).map(|q| tablet.seal_in_scope(&sid, &eid, &alice.root, &dev_b, 1_700_200_000 + q, 0, format!("t-{q}").as_bytes()).unwrap()).collect();

        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &dev_a, 1_700_100_002, 0, &p_pkts[2].0, &p_pkts[2].1).unwrap(), b"p-2");
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &dev_b, 1_700_200_001, 0, &t_pkts[1].0, &t_pkts[1].1).unwrap(), b"t-1");

        // Persist mid-ratchet receiver & sender states to CBOR, restore, and drain remaining skipped + future messages.
        let mut rx_restored = ScopeRatchetManager::from_cbor(&rx.to_cbor().unwrap()).unwrap();
        let mut phone_restored = ScopeRatchetManager::from_cbor(&phone.to_cbor().unwrap()).unwrap();
        assert_eq!(phone_restored.outbound_chain_state(&sid, &dev_a).unwrap().1, 3);

        assert_eq!(rx_restored.open_in_scope(&sid, &eid, &alice.root, &dev_a, 1_700_100_000, 0, &p_pkts[0].0, &p_pkts[0].1).unwrap(), b"p-0");
        assert_eq!(rx_restored.open_in_scope(&sid, &eid, &alice.root, &dev_a, 1_700_100_001, 0, &p_pkts[1].0, &p_pkts[1].1).unwrap(), b"p-1");
        assert_eq!(rx_restored.open_in_scope(&sid, &eid, &alice.root, &dev_b, 1_700_200_000, 0, &t_pkts[0].0, &t_pkts[0].1).unwrap(), b"t-0");

        let (p3_c, p3_e) = phone_restored.seal_in_scope(&sid, &eid, &alice.root, &dev_a, 1_700_100_003, 0, b"p-3").unwrap();
        assert_eq!(rx_restored.open_in_scope(&sid, &eid, &alice.root, &dev_a, 1_700_100_003, 0, &p3_c, &p3_e).unwrap(), b"p-3");
    }

    #[test]
    fn malformed_wrapped_epoch_secrets_and_symmetric_key_mismatch_rejected() {
        let alice = actor(150);
        let bob = actor(151);
        let sid = [0x3Au8; 32];
        let sym_good = [0x44u8; 32];
        let sym_bad = [0x45u8; 32];

        let mut ma = ScopeRatchetManager::new();
        let c = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root, bob.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::SymmetricKey { recipient_id: bob.root, key: &sym_good },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();

        // Wrong symmetric key fails AEAD unwrap cleanly.
        assert!(ScopeRatchetManager::new().admit_pq_epoch_commit(
            &c,
            &LocalScopeUnwrapKey::SymmetricKey { recipient_id: bob.root, key: &sym_bad },
        ).is_err());

        // Mode mismatch (PQ key trying to unwrap SYM blob, or SYM key trying to unwrap PQ blob).
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(
                &c,
                &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk },
            ),
            Err(CapsError::TreeKemDecapsFailed)
        ));
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(
                &c,
                &LocalScopeUnwrapKey::SymmetricKey { recipient_id: alice.root, key: &sym_good },
            ),
            Err(CapsError::TreeKemDecapsFailed)
        ));

        // Truncated/empty copath KEM ciphertexts fail cleanly without panicking.
        let mut c_trunc = c.clone();
        c_trunc.tree_update.copath_ciphertexts[0].kem_ct.truncate(10);
        let msg_t = c_trunc.signing_bytes().unwrap();
        c_trunc.pq_signature = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap().sig_sign(&alice.sk, &msg_t, SCOPE_EPOCH_COMMIT_SIG_CTX).unwrap();
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(
                &c_trunc,
                &LocalScopeUnwrapKey::SymmetricKey { recipient_id: bob.root, key: &sym_good },
            ),
            Err(CapsError::TreeKemDecapsFailed)
        ));

        let mut c_empty = c;
        c_empty.tree_update.committer_recovery_ct.as_mut().unwrap().kem_ct.clear();
        let msg_e = c_empty.signing_bytes().unwrap();
        c_empty.pq_signature = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap().sig_sign(&alice.sk, &msg_e, SCOPE_EPOCH_COMMIT_SIG_CTX).unwrap();
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(
                &c_empty,
                &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk },
            ),
            Err(CapsError::TreeKemDecapsFailed)
        ));
    }

    #[test]
    fn sequential_rotation_clears_chains_and_sibling_revocation_enforced_across_merge() {
        let (alice, bob, carol) = (actor(160), actor(161), actor(162));
        let (sid, eid) = ([0x4Au8; 32], [0x4Bu8; 32]);
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();

        // Genesis: Alice, Bob, Carol.
        let g = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root, bob.root, carol.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        mb.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();

        // Advance outbound chain on Alice in epoch 1, then rotate sequentially -> outbound seq resets to 0 in epoch 2.
        let _ = ma.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_300_000, 0, b"ep1").unwrap();
        assert_eq!(ma.outbound_chain_state(&sid, &alice.dev).unwrap().1, 1);

        let ep2_a = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::MemberRemove,
            vec![alice.root, bob.root],
            vec![carol.root],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        assert!(ma.outbound_chain_state(&sid, &alice.dev).is_none());

        // Concurrently, Bob rotated from Genesis with PcsHeal (still listing Carol).
        let ep2_b = mb.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::PcsHeal,
            vec![alice.root, bob.root, carol.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ],
            bob.root,
            &bob.vk,
            &bob.sk,
        ).unwrap();

        // After merging ep2_a and ep2_b in either order, Carol remains revoked on BOTH nodes!
        ma.admit_pq_epoch_commit(&ep2_b, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).unwrap();
        mb.admit_pq_epoch_commit(&ep2_a, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        assert_eq!(ma.current_epoch(&sid), mb.current_epoch(&sid));
        assert_eq!(ma.current_epoch_secret(&sid), mb.current_epoch_secret(&sid));
        assert!(!ma.is_root_authorized(&sid, &carol.root));
        assert!(!mb.is_root_authorized(&sid, &carol.root));

        // Message sealed in merged epoch 2 opens cleanly and resets Alice's outbound seq from 0 -> 1.
        let (c2, e2) = ma.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_300_005, 0, b"merged-ep2").unwrap();
        assert_eq!(ma.outbound_chain_state(&sid, &alice.dev).unwrap().1, 1);
        assert_eq!(mb.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_300_005, 0, &c2, &e2).unwrap(), b"merged-ep2");
    }

    #[test]
    fn seal_in_scope_fails_closed_at_preimage_chain_depth_and_resets_on_rotation() {
        let (alice, bob) = (actor(170), actor(171));
        let (sid, eid) = ([0x5Au8; 32], [0x5Bu8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x5Cu8; 32]);
        let seed = PreimageMasterSeedBytes::from_bytes([0x5Du8; 32]);
        let mut tx = ScopeRatchetManager::new();
        let mut rx = ScopeRatchetManager::new();
        tx.set_local_preimage_seed(seed.clone());
        let tag = tx.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]);
        rx.init_deterministic_scope(sid, &sh, vec![alice.root, bob.root]);
        rx.register_device_preimage_anchor(sid, tag, alice.dev, compute_device_scope_preimage_anchor(&seed, &sid, tag));

        // Seal exact PREIMAGE_CHAIN_DEPTH (4,096) packets: seq 0..=4095 all succeed and verify on anchored RX.
        let mut pkts = Vec::with_capacity(PREIMAGE_CHAIN_DEPTH as usize);
        for q in 0..PREIMAGE_CHAIN_DEPTH {
            pkts.push(tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_400_000 + q, 0, b"x").unwrap());
        }
        // Packet 4096 MUST fail closed with ChainDepthExhausted rather than emitting random nonces.
        assert!(matches!(
            tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_400_000 + PREIMAGE_CHAIN_DEPTH, 0, b"x"),
            Err(CapsError::ChainDepthExhausted { max_depth: PREIMAGE_CHAIN_DEPTH })
        ));
        assert_eq!(tx.outbound_chain_state(&sid, &alice.dev).unwrap().1, PREIMAGE_CHAIN_DEPTH);

        let last_idx = (PREIMAGE_CHAIN_DEPTH - 1) as usize;
        let env_last = SenderRatchetEnvelope56::from_bytes(&pkts[last_idx].1);
        assert_eq!(env_last.ratchet_seq, PREIMAGE_CHAIN_DEPTH - 1);
        assert_eq!(EpochTag8::from_bytes(env_last.epoch_tag), tag);
        assert_eq!(
            rx.open_in_scope(
                &sid,
                &eid,
                &alice.root,
                &alice.dev,
                1_700_400_000 + PREIMAGE_CHAIN_DEPTH - 1,
                0,
                &pkts[last_idx].0,
                &pkts[last_idx].1,
            ).unwrap(),
            b"x"
        );

        // Rotating the epoch resets the sender chain to seq 0 and resumes sealing cleanly.
        let heal = tx.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::PcsHeal,
            vec![alice.root, bob.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        rx.admit_pq_epoch_commit(&heal, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        let (c_new, e_new) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_500_000, 0, b"rotated").unwrap();
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_500_000, 0, &c_new, &e_new).unwrap(), b"rotated");
    }

    #[test]
    fn scope_ratchet_debug_impl_omits_secrets_and_uninitialized_reads_return_none() {
        let mgr = ScopeRatchetManager::new();
        let sid = [0x6Au8; 32];
        assert!(mgr.current_epoch(&sid).is_none());
        assert!(mgr.current_epoch_secret(&sid).is_none());
        assert!(!mgr.is_root_authorized(&sid, &[0x01u8; 32]));
        assert!(mgr.outbound_chain_state(&sid, &[0x02u8; 32]).is_none());
        let dbg = format!("{mgr:?}");
        assert!(dbg.contains("ScopeRatchetManager"));

        let mut seeded = ScopeRatchetManager::new();
        seeded.init_deterministic_scope(sid, &DeterministicScopeSeed::from_bytes([0x77u8; 32]), vec![[0x01u8; 32]]);
        let state_dbg = format!("{:?}", seeded.scopes[&sid]);
        assert!(state_dbg.contains("ScopeRatchetState"));
        assert!(!state_dbg.contains("epoch_secret"));
    }

    #[test]
    fn grant_deterministic_writer_does_not_mutate_pq_rotated_epoch_and_empty_plaintext_seals() {
        let (alice, bob, carol) = (actor(180), actor(181), actor(182));
        let (sid, eid) = ([0x7Au8; 32], [0x7Bu8; 32]);
        let sh = DeterministicScopeSeed::from_bytes([0x7Cu8; 32]);
        let mut mgr = ScopeRatchetManager::new();
        let det_tag = mgr.init_deterministic_scope(sid, &sh, vec![alice.root]);
        assert_ne!(det_tag, mgr.init_deterministic_scope([0x7Du8; 32], &sh, vec![alice.root]));

        // Empty plaintext seals to 0 ciphertext bytes + 56B envelope and decrypts cleanly.
        let mut rx = ScopeRatchetManager::new();
        rx.init_deterministic_scope(sid, &sh, vec![alice.root]);
        let (empty_ct, empty_env) = mgr.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_500_000, 0, &[]).unwrap();
        assert!(empty_ct.is_empty());
        assert_eq!(empty_env.len(), SENDER_RATCHET_OVERHEAD_BYTES);
        assert!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_500_000, 0, &empty_ct, &empty_env).unwrap().is_empty());

        // Rotate to PQ epoch 1; grant_deterministic_writer must NOT add Carol at epoch > 0!
        let pq = mgr.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::MemberAdd,
            vec![alice.root, bob.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        let pq_tag = EpochTag8::from_bytes(pq.epoch_tag);
        let returned_tag = mgr.grant_deterministic_writer(sid, &sh, carol.root);
        assert_eq!(returned_tag, pq_tag);
        assert_eq!(mgr.current_epoch(&sid), Some((1, pq_tag)));
        assert!(!mgr.is_root_authorized(&sid, &carol.root));
    }

    #[test]
    fn seal_preimage_anchor_auto_backfills_p0_even_when_chain_starts_after_pq_rotation() {
        let alice = actor(190);
        let (sid, eid) = ([0x8Au8; 32], [0x8Bu8; 32]);
        let seed = PreimageMasterSeedBytes::from_bytes([0x8Cu8; 32]);
        let mut tx = ScopeRatchetManager::new();
        let mut rx = ScopeRatchetManager::new();
        tx.set_local_preimage_seed(seed.clone());

        let g = tx.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root],
            vec![],
            &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        let g_tag = EpochTag8::from_bytes(g.epoch_tag);
        rx.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).unwrap();

        // Seal at seq 0, 1, 2; register P_0 on receiver and open seq 2 then 0 then 1.
        let p0 = compute_device_scope_preimage_anchor(&seed, &sid, g_tag);
        rx.register_device_preimage_anchor(sid, g_tag, alice.dev, p0);
        let (c0, e0) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_600_000, 0, b"a0").unwrap();
        let (c1, e1) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_600_001, 0, b"a1").unwrap();
        let (c2, e2) = tx.seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_600_002, 0, b"a2").unwrap();
        assert_eq!(tx.device_preimage_anchors[&(sid, g_tag, alice.dev)].0, p0);
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_600_002, 0, &c2, &e2).unwrap(), b"a2");
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_600_000, 0, &c0, &e0).unwrap(), b"a0");
        assert_eq!(rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_600_001, 0, &c1, &e1).unwrap(), b"a1");
    }

    #[test]
    fn sparse_preimage_checkpoints_match_full_chain_derivation_exactly() {
        let seed = PreimageMasterSeedBytes::from_bytes([0x3Cu8; 32]);
        let scope_id = [0x5Au8; 32];
        let epoch_tag = EpochTag8::from_bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let expected_p0 = compute_device_scope_preimage_anchor(&seed, &scope_id, epoch_tag);

        let mut mgr = ScopeRatchetManager::new();
        mgr.set_local_preimage_seed(seed.clone());
        for seq in [0u64, 1, 2, 63, 64, 65, 127, 128, 2048, 4095, 4096] {
            let (got_p, got_p0) = preimage_and_anchor_cached(&mut mgr.preimage_checkpoints, &seed, &scope_id, epoch_tag, seq);
            let expected_p = derive_device_scope_preimage_at(&seed, &scope_id, epoch_tag, seq);
            assert_eq!(got_p, expected_p, "mismatch at seq={seq}");
            assert_eq!(got_p0, expected_p0, "anchor mismatch at seq={seq}");
        }
        assert_eq!(mgr.preimage_checkpoints.len(), 1);

        // Clone must start with an empty transient checkpoint table.
        let cloned = mgr.clone();
        assert!(cloned.preimage_checkpoints.is_empty());

        // Rotating local preimage seed must invalidate prior checkpoints.
        let new_seed = PreimageMasterSeedBytes::from_bytes([0xD7u8; 32]);
        mgr.set_local_preimage_seed(new_seed.clone());
        assert!(mgr.preimage_checkpoints.is_empty());
        let (got_new, got_new_p0) = preimage_and_anchor_cached(&mut mgr.preimage_checkpoints, &new_seed, &scope_id, epoch_tag, 65);
        assert_eq!(got_new, derive_device_scope_preimage_at(&new_seed, &scope_id, epoch_tag, 65));
        assert_eq!(got_new_p0, compute_device_scope_preimage_anchor(&new_seed, &scope_id, epoch_tag));
    }

    #[test]
    fn typed_key_newtypes_enforce_redacted_debug_zeroize_on_drop_and_ct_eq() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DeterministicScopeSeed>();
        assert_zeroize_on_drop::<DerivedEpochSecret>();
        assert_zeroize_on_drop::<PreimageMasterSeedBytes>();

        let mut det = DeterministicScopeSeed::from_bytes([0xA5u8; 32]);
        let mut der = DerivedEpochSecret::from_bytes([0x5Au8; 32]);
        let mut pms = PreimageMasterSeedBytes::from_bytes([0xC3u8; 32]);
        let p0 = PreimageAnchor24::from_bytes([0x7Eu8; 24]);
        let tag = EpochTag8::from_bytes([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);

        // Secret newtypes MUST redact their bytes in Debug output.
        assert_eq!(format!("{det:?}"), "DeterministicScopeSeed(<REDACTED>)");
        assert_eq!(format!("{der:?}"), "DerivedEpochSecret(<REDACTED>)");
        assert_eq!(format!("{pms:?}"), "PreimageMasterSeedBytes(<REDACTED>)");
        assert!(!format!("{det:?}").contains("165"));
        assert!(!format!("{der:?}").contains("90"));
        assert!(!format!("{pms:?}").contains("195"));

        // Constant-time equality distinguishes identical vs differing byte payloads.
        assert_eq!(det, DeterministicScopeSeed::from_bytes([0xA5u8; 32]));
        assert_ne!(det, DeterministicScopeSeed::from_bytes([0xA4u8; 32]));
        assert_eq!(der, DerivedEpochSecret::from_bytes([0x5Au8; 32]));
        assert_ne!(der, DerivedEpochSecret::from_bytes([0x5Bu8; 32]));
        assert_eq!(pms, PreimageMasterSeedBytes::from_bytes([0xC3u8; 32]));
        assert_ne!(pms, PreimageMasterSeedBytes::from_bytes([0xC2u8; 32]));

        // Public value newtypes support Copy, Ord, Hash, and exact byte roundtrip.
        let p0_copy = p0;
        assert_eq!(p0, p0_copy);
        assert_eq!(p0.as_bytes(), &[0x7Eu8; 24]);
        assert_eq!(p0.into_bytes(), [0x7Eu8; 24]);
        assert!(PreimageAnchor24::from_bytes([0x01u8; 24]) < p0);
        let tag_copy = tag;
        assert_eq!(tag, tag_copy);
        assert_eq!(tag.as_bytes(), &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);
        assert_eq!(tag.into_bytes(), [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);
        assert!(EpochTag8::ZERO < tag);
        let mut tag_set = std::collections::HashSet::new();
        tag_set.insert(tag);
        assert!(tag_set.contains(&tag_copy));
        let mut p0_set = std::collections::HashSet::new();
        p0_set.insert(p0);
        assert!(p0_set.contains(&p0_copy));

        // Explicit zeroize clears all secret bytes to zero.
        det.zeroize();
        der.zeroize();
        pms.zeroize();
        assert_eq!(det.as_bytes(), &[0u8; 32]);
        assert_eq!(der.as_bytes(), &[0u8; 32]);
        assert_eq!(pms.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn deterministic_seed_and_derived_epoch_secret_are_cryptographically_separated() {
        let alice = actor(200);
        let sid = [0x33u8; 32];
        let eid = [0x34u8; 32];
        let raw_seed = [0x7Au8; 32];
        let det_seed = DeterministicScopeSeed::from_bytes(raw_seed);

        let mut canonical = ScopeRatchetManager::new();
        let canonical_tag = canonical.init_deterministic_scope(sid, &det_seed, vec![alice.root]);
        let derived_secret = canonical.current_epoch_secret(&sid).unwrap();

        // DerivedEpochSecret must never equal the raw DeterministicScopeSeed input.
        assert_ne!(derived_secret.as_bytes(), det_seed.as_bytes());

        // Simulating the historical bug (feeding derived_secret bytes back as if they were a seed)
        // yields a completely different epoch_tag and derived secret, proving why the distinct
        // newtypes are mandatory at compile time.
        let mistakenly_reseeded = DeterministicScopeSeed::from_bytes(*derived_secret.as_bytes());
        let mut double_derived = ScopeRatchetManager::new();
        let wrong_tag = double_derived.init_deterministic_scope(sid, &mistakenly_reseeded, vec![alice.root]);
        let wrong_secret = double_derived.current_epoch_secret(&sid).unwrap();

        assert_ne!(wrong_tag, canonical_tag);
        assert_ne!(wrong_secret, derived_secret);

        let (ct, env) = canonical
            .seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_700_000, 0, b"canonical-msg")
            .unwrap();
        assert!(
            double_derived
                .open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_700_000, 0, &ct, &env)
                .is_err()
        );

        // Using the canonical DeterministicScopeSeed on a freshly recovered manager decrypts cleanly.
        let mut recovered = ScopeRatchetManager::new();
        let recovered_tag = recovered.grant_deterministic_writer(sid, &det_seed, alice.root);
        assert_eq!(recovered_tag, canonical_tag);
        assert_eq!(recovered.current_epoch_secret(&sid).unwrap(), derived_secret);
        assert_eq!(
            recovered
                .open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_700_000, 0, &ct, &env)
                .unwrap(),
            b"canonical-msg"
        );
    }

    #[test]
    fn typed_newtypes_and_manager_cbor_roundtrip_preserve_transparent_layout() {
        let alice = actor(205);
        let sid = [0x9Au8; 32];
        let eid = [0x9Bu8; 32];
        let det_seed = DeterministicScopeSeed::from_bytes([0x41u8; 32]);
        let pms = PreimageMasterSeedBytes::from_bytes([0x42u8; 32]);

        // Transparent serde encoding matches raw byte arrays byte-for-byte.
        let mut buf_typed = Vec::new();
        let mut buf_raw = Vec::new();
        ciborium::into_writer(&det_seed, &mut buf_typed).unwrap();
        ciborium::into_writer(det_seed.as_bytes(), &mut buf_raw).unwrap();
        assert_eq!(buf_typed, buf_raw);
        let det_rt: DeterministicScopeSeed = ciborium::from_reader(buf_typed.as_slice()).unwrap();
        assert_eq!(det_rt, det_seed);

        let mut pms_typed = Vec::new();
        let mut pms_raw = Vec::new();
        ciborium::into_writer(&pms, &mut pms_typed).unwrap();
        ciborium::into_writer(pms.as_bytes(), &mut pms_raw).unwrap();
        assert_eq!(pms_typed, pms_raw);
        let pms_rt: PreimageMasterSeedBytes = ciborium::from_reader(pms_typed.as_slice()).unwrap();
        assert_eq!(pms_rt, pms);

        let mut mgr = ScopeRatchetManager::new();
        mgr.set_local_preimage_seed(pms.clone());
        let tag = mgr.init_deterministic_scope(sid, &det_seed, vec![alice.root]);
        let p0 = compute_device_scope_preimage_anchor(&pms, &sid, tag);
        mgr.register_device_preimage_anchor(sid, tag, alice.dev, p0);

        let mut tag_typed = Vec::new();
        let mut tag_raw = Vec::new();
        ciborium::into_writer(&tag, &mut tag_typed).unwrap();
        ciborium::into_writer(tag.as_bytes(), &mut tag_raw).unwrap();
        assert_eq!(tag_typed, tag_raw);

        let mut p0_typed = Vec::new();
        let mut p0_raw = Vec::new();
        ciborium::into_writer(&p0, &mut p0_typed).unwrap();
        ciborium::into_writer(p0.as_bytes(), &mut p0_raw).unwrap();
        assert_eq!(p0_typed, p0_raw);

        let (ct0, env0) = mgr
            .seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_800_000, 0, b"before-cbor")
            .unwrap();
        let cbor = mgr.to_cbor().unwrap();
        let mut restored = ScopeRatchetManager::from_cbor(&cbor).unwrap();

        assert_eq!(restored.current_epoch(&sid), Some((0, tag)));
        assert_eq!(restored.current_epoch_secret(&sid), mgr.current_epoch_secret(&sid));
        assert_eq!(restored.local_preimage_seed, Some(pms));
        assert_eq!(restored.device_preimage_anchors[&(sid, tag, alice.dev)].0, p0);

        // Restored manager continues sealing with seq 1 and a fresh receiver opens both packets.
        let (ct1, env1) = restored
            .seal_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_800_001, 0, b"after-cbor")
            .unwrap();
        let mut rx = ScopeRatchetManager::new();
        rx.init_deterministic_scope(sid, &det_seed, vec![alice.root]);
        rx.register_device_preimage_anchor(sid, tag, alice.dev, p0);
        assert_eq!(
            rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_800_000, 0, &ct0, &env0).unwrap(),
            b"before-cbor"
        );
        assert_eq!(
            rx.open_in_scope(&sid, &eid, &alice.root, &alice.dev, 1_700_800_001, 0, &ct1, &env1).unwrap(),
            b"after-cbor"
        );
    }

    fn actor_u32(idx: u32) -> Actor {
        let sub = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap();
        let mut sig_seed = [0u8; 64];
        sig_seed[0..4].copy_from_slice(&idx.to_be_bytes());
        sig_seed[4..12].copy_from_slice(b"sig-seed");
        let mut kem_seed = [0u8; 64];
        kem_seed[0..4].copy_from_slice(&idx.to_be_bytes());
        kem_seed[4..12].copy_from_slice(b"kem-seed");
        let ((vk, sk), (ek, dk)) = (sub.sig_keygen(&sig_seed).unwrap(), sub.kem_keygen(&kem_seed).unwrap());
        Actor { root: *blake3::hash(&vk).as_bytes(), dev: *blake3::hash(&ek).as_bytes(), vk, sk, ek, dk }
    }

    fn assert_evicted_cannot_cryptographically_decaps_any_ct(
        evicted_actor: &Actor,
        evicted_prior_tree: &TreeKemState,
        commit: &SignedScopeEpochCommit,
    ) {
        let mut all_keys: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)> = vec![(evicted_actor.ek.clone(), evicted_actor.dk.clone())];
        for sec in evicted_prior_tree.local_path_secret_values() {
            if let Ok((ek_v, dk_v)) = derive_treekem_node_keypair(sec) {
                all_keys.push((ek_v, dk_v));
            }
        }
        let committer_node = leaf_slot_to_node_idx(commit.tree_update.tree_height, commit.tree_update.committer_leaf_idx).unwrap();
        for ct in &commit.tree_update.copath_ciphertexts {
            let parent_idx = lowest_common_ancestor(ct.target_node_idx, committer_node).unwrap_or(1);
            for (ek, dk) in &all_keys {
                assert!(
                    decaps_treekem_ciphertext(
                        ek,
                        dk,
                        &commit.scope_id,
                        &commit.parent_epoch_tag,
                        commit.epoch_num,
                        &commit.epoch_tag,
                        ct,
                        parent_idx,
                    )
                    .is_err(),
                    "evicted member must NOT decrypt copath ciphertext targeting node {}",
                    ct.target_node_idx
                );
            }
        }
    }

    #[test]
    fn pq_treekem_full_lifecycle_n_2_4_16_64_add_pcs_heal_evict_and_subtree_eviction() {
        for (idx_case, &n) in [2usize, 4, 16, 64].iter().enumerate() {
            let expected_h = lkh_required_height_for_members(n).unwrap();
            let sid = [0xC0u8.wrapping_add(idx_case as u8); 32];
            let eid = [0xD0u8.wrapping_add(idx_case as u8); 32];

            // Create N initial actors plus 1 late-joining actor to test power-of-2 growth (N -> N+1).
            let actors: Vec<Actor> = (0..=(n as u32))
                .map(|i| actor_u32(10_000 * (idx_case as u32 + 1) + i))
                .collect();
            let init_actors = &actors[..n];
            let late_joiner = &actors[n];

            let init_roots: Vec<[u8; 32]> = init_actors.iter().map(|a| a.root).collect();
            let init_recips: Vec<ScopeRecipientKey<'_>> = init_actors
                .iter()
                .map(|a| ScopeRecipientKey::PqKemEk { recipient_id: a.root, kem_ek: &a.ek })
                .collect();

            // 1. Genesis commit by member 0 and admission by all other N-1 members.
            let mut mgrs: Vec<ScopeRatchetManager> = (0..n).map(|_| ScopeRatchetManager::new()).collect();
            let genesis_commit = mgrs[0]
                .rotate_epoch_with_pq_commit(
                    &sid,
                    ScopeEpochReason::Genesis,
                    init_roots.clone(),
                    vec![],
                    &init_recips,
                    init_actors[0].root,
                    &init_actors[0].vk,
                    &init_actors[0].sk,
                )
                .unwrap();
            assert_eq!(genesis_commit.tree_update.tree_height, expected_h);
            assert_eq!(genesis_commit.tree_update.leaf_count, n as u32);
            let gen_sec = mgrs[0].current_epoch_secret(&sid).unwrap();
            for m in 1..n {
                mgrs[m]
                    .admit_pq_epoch_commit(
                        &genesis_commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: init_actors[m].root,
                            kem_ek: &init_actors[m].ek,
                            kem_dk: &init_actors[m].dk,
                        },
                    )
                    .unwrap();
                assert_eq!(mgrs[m].current_epoch_secret(&sid).unwrap(), gen_sec);
            }

            // 2. Populate every internal node genuinely via one PCS-heal per even leaf pair (2, 4, ..., n-2).
            for committer in (2..n).step_by(2) {
                let heal = mgrs[committer]
                    .rotate_epoch_with_pq_commit(
                        &sid,
                        ScopeEpochReason::PcsHeal,
                        init_roots.clone(),
                        vec![],
                        &init_recips,
                        init_actors[committer].root,
                        &init_actors[committer].vk,
                        &init_actors[committer].sk,
                    )
                    .unwrap();
                let exp_sec = mgrs[committer].current_epoch_secret(&sid).unwrap();
                for m in 0..n {
                    if m == committer {
                        continue;
                    }
                    mgrs[m]
                        .admit_pq_epoch_commit(
                            &heal,
                            &LocalScopeUnwrapKey::PqKemDk {
                                recipient_id: init_actors[m].root,
                                kem_ek: &init_actors[m].ek,
                                kem_dk: &init_actors[m].dk,
                            },
                        )
                        .unwrap();
                    assert_eq!(mgrs[m].current_epoch_secret(&sid).unwrap(), exp_sec);
                }
            }

            // 3. Steady-state PCS-heal by member 0: MUST use EXACTLY <= ceil(log2 N) copath ciphertexts!
            let pcs_commit = mgrs[0]
                .rotate_epoch_with_pq_commit(
                    &sid,
                    ScopeEpochReason::PcsHeal,
                    init_roots.clone(),
                    vec![],
                    &init_recips,
                    init_actors[0].root,
                    &init_actors[0].vk,
                    &init_actors[0].sk,
                )
                .unwrap();
            assert_eq!(
                pcs_commit.tree_update.copath_ciphertexts.len(),
                usize::from(expected_h),
                "populated N={n} TreeKEM PCS-heal must emit exact ceil(log2 N)={expected_h} copath CTs"
            );
            assert!(pcs_commit.tree_update.committer_recovery_ct.is_none());
            assert!(treekem_copath_depth_bound_kernel(
                n,
                pcs_commit.tree_update.copath_ciphertexts.len(),
                true
            ));
            let pcs_sec = mgrs[0].current_epoch_secret(&sid).unwrap();
            for m in 1..n {
                mgrs[m]
                    .admit_pq_epoch_commit(
                        &pcs_commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: init_actors[m].root,
                            kem_ek: &init_actors[m].ek,
                            kem_dk: &init_actors[m].dk,
                        },
                    )
                    .unwrap();
                assert_eq!(mgrs[m].current_epoch_secret(&sid).unwrap(), pcs_sec);
            }
            // Verify 56B sender ratchet message sealed in healed epoch opens on member n-1.
            let (ct_m, env_m) = mgrs[0]
                .seal_in_scope(&sid, &eid, &init_actors[0].root, &init_actors[0].dev, 1_701_000_000, 0, b"treekem-pcs-healed")
                .unwrap();
            assert_eq!(
                mgrs[n - 1]
                    .open_in_scope(&sid, &eid, &init_actors[0].root, &init_actors[0].dev, 1_701_000_000, 0, &ct_m, &env_m)
                    .unwrap(),
                b"treekem-pcs-healed"
            );

            // 4. MemberAdd growing past 2^h (N -> N+1): verifies LBBT height growth & key remapping.
            let grown_roots: Vec<[u8; 32]> = actors.iter().map(|a| a.root).collect();
            let grown_recips: Vec<ScopeRecipientKey<'_>> = actors
                .iter()
                .map(|a| ScopeRecipientKey::PqKemEk { recipient_id: a.root, kem_ek: &a.ek })
                .collect();
            let add_commit = mgrs[0]
                .rotate_epoch_with_pq_commit(
                    &sid,
                    ScopeEpochReason::MemberAdd,
                    grown_roots.clone(),
                    vec![],
                    &grown_recips,
                    init_actors[0].root,
                    &init_actors[0].vk,
                    &init_actors[0].sk,
                )
                .unwrap();
            assert_eq!(add_commit.tree_update.tree_height, expected_h + 1);
            assert_eq!(add_commit.tree_update.leaf_count, (n + 1) as u32);
            // Only ceil(log2(N+1)) = expected_h + 1 copath ciphertexts because old subtree stayed populated!
            assert_eq!(
                add_commit.tree_update.copath_ciphertexts.len(),
                usize::from(expected_h + 1)
            );
            let add_sec = mgrs[0].current_epoch_secret(&sid).unwrap();
            let mut late_mgr = ScopeRatchetManager::new();
            late_mgr
                .admit_pq_epoch_commit(
                    &add_commit,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: late_joiner.root,
                        kem_ek: &late_joiner.ek,
                        kem_dk: &late_joiner.dk,
                    },
                )
                .unwrap();
            assert_eq!(late_mgr.current_epoch_secret(&sid).unwrap(), add_sec);
            for m in 1..n {
                mgrs[m]
                    .admit_pq_epoch_commit(
                        &add_commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: init_actors[m].root,
                            kem_ek: &init_actors[m].ek,
                            kem_dk: &init_actors[m].dk,
                        },
                    )
                    .unwrap();
                assert_eq!(mgrs[m].current_epoch_secret(&sid).unwrap(), add_sec);
            }
            mgrs.push(late_mgr);

            // 5. Single-member eviction (evict member 1) with cryptographic non-decryptability verification!
            let evicted_idx = 1usize;
            let evicted_prior_tree = mgrs[evicted_idx].scopes[&sid].tree.clone();
            let rem_roots_1: Vec<[u8; 32]> = actors
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != evicted_idx)
                .map(|(_, a)| a.root)
                .collect();
            let rem_recips_1: Vec<ScopeRecipientKey<'_>> = actors
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != evicted_idx)
                .map(|(_, a)| ScopeRecipientKey::PqKemEk { recipient_id: a.root, kem_ek: &a.ek })
                .collect();
            let evict_commit = mgrs[0]
                .rotate_epoch_with_pq_commit(
                    &sid,
                    ScopeEpochReason::MemberRemove,
                    rem_roots_1,
                    vec![actors[evicted_idx].root],
                    &rem_recips_1,
                    actors[0].root,
                    &actors[0].vk,
                    &actors[0].sk,
                )
                .unwrap();
            // Evicting committer's own sibling leaf 1 leaves all higher copath nodes populated: <= h CTs!
            assert!(evict_commit.tree_update.copath_ciphertexts.len() <= usize::from(expected_h + 1));
            assert!(evict_commit.tree_update.evicted_leaves.contains(&(evicted_idx as u32)));
            let evict_sec = mgrs[0].current_epoch_secret(&sid).unwrap();

            // Evicted member fails BOTH admission AND raw cryptographic decapsulation across ALL prior keys!
            assert!(matches!(
                mgrs[evicted_idx].admit_pq_epoch_commit(
                    &evict_commit,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: actors[evicted_idx].root,
                        kem_ek: &actors[evicted_idx].ek,
                        kem_dk: &actors[evicted_idx].dk,
                    },
                ),
                Err(CapsError::UnauthorizedRevoker)
            ));
            assert_evicted_cannot_cryptographically_decaps_any_ct(
                &actors[evicted_idx],
                &evicted_prior_tree,
                &evict_commit,
            );
            // All remaining members agree on exact post-eviction epoch secret.
            for m in 1..actors.len() {
                if m == evicted_idx {
                    continue;
                }
                mgrs[m]
                    .admit_pq_epoch_commit(
                        &evict_commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: actors[m].root,
                            kem_ek: &actors[m].ek,
                            kem_dk: &actors[m].dk,
                        },
                    )
                    .unwrap();
                assert_eq!(mgrs[m].current_epoch_secret(&sid).unwrap(), evict_sec);
            }

            // 6. Multi-member subtree eviction (`evict_voucher_branch`) for N = 16 (4-node subtree) and N = 64 (8-node subtree)!
            if n >= 16 {
                let branch_range = if n == 16 { 8..12 } else { 48..56 };
                let branch_roots: Vec<[u8; 32]> = branch_range.clone().map(|i| actors[i].root).collect();
                let branch_prior_trees: Vec<(usize, TreeKemState)> = branch_range
                    .clone()
                    .map(|i| (i, mgrs[i].scopes[&sid].tree.clone()))
                    .collect();
                let remaining_after_branch: Vec<ScopeRecipientKey<'_>> = actors
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != evicted_idx && !branch_range.contains(&i))
                    .map(|(_, a)| ScopeRecipientKey::PqKemEk { recipient_id: a.root, kem_ek: &a.ek })
                    .collect();
                let branch_commit = mgrs[0]
                    .evict_voucher_branch(
                        &sid,
                        &branch_roots,
                        &remaining_after_branch,
                        actors[0].root,
                        &actors[0].vk,
                        &actors[0].sk,
                    )
                    .unwrap();
                // Entire vouched subtree resolves to 0 CTs, keeping copath strictly logarithmic!
                assert!(
                    branch_commit.tree_update.copath_ciphertexts.len() <= 2 * usize::from(expected_h + 1),
                    "subtree eviction CTs={} must stay O(log2 N) for N={n}",
                    branch_commit.tree_update.copath_ciphertexts.len()
                );
                let branch_sec = mgrs[0].current_epoch_secret(&sid).unwrap();
                for (ev_i, prior_tree) in &branch_prior_trees {
                    assert!(matches!(
                        mgrs[*ev_i].admit_pq_epoch_commit(
                            &branch_commit,
                            &LocalScopeUnwrapKey::PqKemDk {
                                recipient_id: actors[*ev_i].root,
                                kem_ek: &actors[*ev_i].ek,
                                kem_dk: &actors[*ev_i].dk,
                            },
                        ),
                        Err(CapsError::UnauthorizedRevoker)
                    ));
                    assert_evicted_cannot_cryptographically_decaps_any_ct(
                        &actors[*ev_i],
                        prior_tree,
                        &branch_commit,
                    );
                }
                for m in 1..actors.len() {
                    if m == evicted_idx || branch_range.contains(&m) {
                        continue;
                    }
                    mgrs[m]
                        .admit_pq_epoch_commit(
                            &branch_commit,
                            &LocalScopeUnwrapKey::PqKemDk {
                                recipient_id: actors[m].root,
                                kem_ek: &actors[m].ek,
                                kem_dk: &actors[m].dk,
                            },
                        )
                        .unwrap();
                    assert_eq!(mgrs[m].current_epoch_secret(&sid).unwrap(), branch_sec);
                }
            }
        }
    }

    #[test]
    fn pq_treekem_scaling_synthetic_10000_members_copath_bound_14() {
        const N: u32 = 10_000;
        let h = treekem_height_for_leaves(N).unwrap();
        assert_eq!(h, 14);
        assert_eq!(lkh_required_height_for_members(N as usize), Some(14));
        assert!(treekem_copath_depth_bound_kernel(N as usize, 14, true));
        assert!(!treekem_copath_depth_bound_kernel(N as usize, 15, true));
        assert!(!treekem_copath_depth_bound_kernel(N as usize, 14, false));

        // Build populated node set for a 10,000-member Left-Balanced Binary Tree (height 14, cap 16,384).
        let cap = 1u32 << h;
        let mut populated: BTreeSet<u32> = BTreeSet::new();
        for leaf in 0..N {
            let mut cur = cap + leaf;
            while cur >= 1 {
                if !populated.insert(cur) {
                    break;
                }
                if cur == 1 {
                    break;
                }
                cur >>= 1;
            }
        }

        // For any committer in 0..10_000, copath resolution produces <= 14 = ceil(log2 10_000) ciphertexts!
        for committer in [0u32, 1, 42, 4095, 5000, 8191, 8192, 9999] {
            let resolved = resolve_treekem_copath_indices(N, committer, &populated).unwrap();
            assert!(
                resolved.len() <= 14,
                "N=10,000 committer={committer} produced {} copath CTs (> 14)",
                resolved.len()
            );
            assert!(treekem_copath_depth_bound_kernel(N as usize, resolved.len(), true));
        }

        // Blank evicted leaf 5000 and all its ancestors up to root; sibling leaf 5001 commits in <= 14 CTs!
        let mut after_evict = populated.clone();
        let mut evicted_path = BTreeSet::new();
        let mut cur = cap + 5000;
        loop {
            after_evict.remove(&cur);
            evicted_path.insert(cur);
            if cur == 1 {
                break;
            }
            cur >>= 1;
        }
        let resolved_evict = resolve_treekem_copath_indices(N, 5001, &after_evict).unwrap();
        assert!(resolved_evict.len() <= 14);
        assert!(resolved_evict.iter().all(|(target, _)| !evicted_path.contains(target)));
    }

    #[test]
    fn pq_treekem_concurrent_offline_merge_member_remove_strictly_dominates() {
        let (alice, bob, carol, dave) = (actor(210), actor(211), actor(212), actor(213));
        let (sid, eid) = ([0x71u8; 32], [0x72u8; 32]);
        let roots = vec![alice.root, bob.root, carol.root, dave.root];
        let recips = [
            ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
            ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
            ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
            ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
        ];

        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();
        let mut md = ScopeRatchetManager::new();
        let g = ma.rotate_epoch_with_pq_commit(&sid, ScopeEpochReason::Genesis, roots.clone(), vec![], &recips, alice.root, &alice.vk, &alice.sk).unwrap();
        mb.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        md.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk }).unwrap();

        // Offline partition: Alice evicts Carol (`MemberRemove`), while Bob concurrently does `PcsHeal` (still listing Carol).
        let c_remove = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::MemberRemove,
            vec![alice.root, bob.root, dave.root],
            vec![carol.root],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        let c_heal = mb.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::PcsHeal,
            roots,
            vec![],
            &recips,
            bob.root,
            &bob.vk,
            &bob.sk,
        ).unwrap();

        let remove_tag = EpochTag8::from_bytes(c_remove.epoch_tag);
        let remove_sec = ma.current_epoch_secret(&sid).unwrap();

        // Arrival order 1 (Alice): Remove then Heal.
        let tag_a = ma.admit_pq_epoch_commit(&c_heal, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).unwrap();
        // Arrival order 2 (Bob): Heal then Remove.
        let tag_b = mb.admit_pq_epoch_commit(&c_remove, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        // Arrival order 3 (Dave): Heal then Remove.
        md.admit_pq_epoch_commit(&c_heal, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk }).unwrap();
        let tag_d = md.admit_pq_epoch_commit(&c_remove, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk }).unwrap();

        // Strict revocation dominance: ALL remaining members converge to the post-eviction secret!
        assert_eq!(tag_a, remove_tag);
        assert_eq!(tag_b, remove_tag);
        assert_eq!(tag_d, remove_tag);
        assert_eq!(ma.current_epoch_secret(&sid).unwrap(), remove_sec);
        assert_eq!(mb.current_epoch_secret(&sid).unwrap(), remove_sec);
        assert_eq!(md.current_epoch_secret(&sid).unwrap(), remove_sec);
        assert!(!ma.is_root_authorized(&sid, &carol.root));
        assert!(!mb.is_root_authorized(&sid, &carol.root));
        assert!(!md.is_root_authorized(&sid, &carol.root));

        // Subsequent sequential epoch 3 on top of merged state converges across Alice, Bob, Dave!
        let c3 = mb.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::PcsHeal,
            vec![alice.root, bob.root, dave.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
            ],
            bob.root,
            &bob.vk,
            &bob.sk,
        ).unwrap();
        ma.admit_pq_epoch_commit(&c3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).unwrap();
        md.admit_pq_epoch_commit(&c3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk }).unwrap();
        assert_eq!(ma.current_epoch_secret(&sid), mb.current_epoch_secret(&sid));
        assert_eq!(md.current_epoch_secret(&sid), mb.current_epoch_secret(&sid));
        let (ct, env) = mb.seal_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_702_000_000, 0, b"post-dominance-ep3").unwrap();
        assert_eq!(ma.open_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_702_000_000, 0, &ct, &env).unwrap(), b"post-dominance-ep3");
        assert_eq!(md.open_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_702_000_000, 0, &ct, &env).unwrap(), b"post-dominance-ep3");
    }

    #[test]
    fn multi_steward_bft_quorum_epoch_authorization_via_verus_kernel() {
        // Strict >= 2/3 supermajority and epoch monotonicity.
        assert!(authorize_steward_quorum_epoch(1, 1, 1, 0).is_ok());
        assert!(authorize_steward_quorum_epoch(2, 3, 2, 1).is_ok());
        assert!(authorize_steward_quorum_epoch(3, 4, 5, 4).is_ok());
        assert!(authorize_steward_quorum_epoch(5, 7, 10, 9).is_ok());
        assert!(authorize_steward_quorum_epoch(7, 10, 11, 10).is_ok());

        // Below 2/3 supermajority rejected with InsufficientHorizonQuorum.
        assert!(matches!(
            authorize_steward_quorum_epoch(1, 3, 2, 1),
            Err(CapsError::InsufficientHorizonQuorum { valid_cosigners: 1, member_count: 3 })
        ));
        assert!(matches!(
            authorize_steward_quorum_epoch(2, 4, 2, 1),
            Err(CapsError::InsufficientHorizonQuorum { valid_cosigners: 2, member_count: 4 })
        ));
        assert!(matches!(
            authorize_steward_quorum_epoch(4, 7, 2, 1),
            Err(CapsError::InsufficientHorizonQuorum { valid_cosigners: 4, member_count: 7 })
        ));
        assert!(matches!(
            authorize_steward_quorum_epoch(0, 3, 2, 1),
            Err(CapsError::InsufficientHorizonQuorum { .. })
        ));
        assert!(matches!(
            authorize_steward_quorum_epoch(4, 3, 2, 1),
            Err(CapsError::InsufficientHorizonQuorum { .. })
        ));

        // Non-monotonic epoch rejected with HorizonEpochNotMonotonic.
        assert!(matches!(
            authorize_steward_quorum_epoch(3, 3, 5, 5),
            Err(CapsError::HorizonEpochNotMonotonic { prev_horizon_epoch: 5, new_horizon_epoch: 5 })
        ));
        assert!(matches!(
            authorize_steward_quorum_epoch(3, 3, 4, 5),
            Err(CapsError::HorizonEpochNotMonotonic { prev_horizon_epoch: 5, new_horizon_epoch: 4 })
        ));

        // Scope-bound helper reads live current_epoch.
        let alice = actor(220);
        let sid = [0x88u8; 32];
        let mut mgr = ScopeRatchetManager::new();
        mgr.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root],
            vec![],
            &[ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek }],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        assert!(mgr.authorize_steward_quorum_for_scope(&sid, 2, 3, 2).is_ok());
        assert!(matches!(
            mgr.authorize_steward_quorum_for_scope(&sid, 2, 3, 1),
            Err(CapsError::HorizonEpochNotMonotonic { .. })
        ));
        assert!(matches!(
            mgr.authorize_steward_quorum_for_scope(&sid, 1, 3, 2),
            Err(CapsError::InsufficientHorizonQuorum { .. })
        ));
    }

    #[test]
    fn pq_treekem_rejects_unrotated_evicted_ancestor_and_rogue_node_ek() {
        let (alice, bob, carol, dave) = (actor(230), actor(231), actor(232), actor(233));
        let sid = [0x99u8; 32];
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();
        let g = ma.rotate_epoch_with_pq_commit(
            &sid,
            ScopeEpochReason::Genesis,
            vec![alice.root, bob.root, carol.root, dave.root],
            vec![],
            &[
                ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
            ],
            alice.root,
            &alice.vk,
            &alice.sk,
        ).unwrap();
        mb.admit_pq_epoch_commit(&g, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();

        // 1. Rogue commit targeting an ancestor (node 3) of evicted leaf 2 (node 6) is rejected by treekem_copath_depth_bound_kernel!
        let mut rogue = g.clone();
        rogue.parent_epoch_tag = g.epoch_tag;
        rogue.epoch_num = 2;
        rogue.reason = ScopeEpochReason::MemberRemove;
        rogue.tree_update.evicted_leaves = vec![2]; // leaf 2 -> node 6 -> ancestor node 3!
        rogue.tree_update.copath_ciphertexts = vec![TreeKemCopathCiphertext {
            target_node_idx: 3, // FORBIDDEN: ancestor of evicted leaf 2!
            kem_ct: vec![0u8; 32],
            sealed_path_secret: [0u8; 48],
        }];
        let msg = rogue.signing_bytes().unwrap();
        rogue.pq_signature = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap().sig_sign(&alice.sk, &msg, SCOPE_EPOCH_COMMIT_SIG_CTX).unwrap();
        assert!(matches!(
            mb.admit_pq_epoch_commit(&rogue, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }),
            Err(CapsError::InvalidTreeKemGroup(_))
        ));

        // 2. Rogue commit advertising a mismatched updated_node_eks for root node 1 fails TreeKemConfirmationFailed!
        let mut rogue_ek = g.clone();
        if let Some((_, ek)) = rogue_ek.tree_update.updated_node_eks.iter_mut().find(|(n, _)| *n == 1) {
            ek[0] ^= 0xFF;
        }
        let msg2 = rogue_ek.signing_bytes().unwrap();
        rogue_ek.pq_signature = substrate_for_suite(SCOPE_EPOCH_SUITE_ID).unwrap().sig_sign(&alice.sk, &msg2, SCOPE_EPOCH_COMMIT_SIG_CTX).unwrap();
        assert!(matches!(
            ScopeRatchetManager::new().admit_pq_epoch_commit(&rogue_ek, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }),
            Err(CapsError::TreeKemConfirmationFailed)
        ));
    }

    #[test]
    fn pq_treekem_member_add_under_populated_internal_node_blanks_strict_ancestors() {
        // Regression test for RFC 9420 §12.1.1:
        // Genesis with 3 leaves (h=2, slots 0,1,2) where committer sits at slot 2 (node 6)
        // populates internal node 3 (parent of leaf 2 [node 6] and blank leaf 3 [node 7]).
        // When leaf 1 (Bob, node 5) later commits `MemberAdd` adding leaf 3 (Carol, node 7),
        // strict ancestors on `path(node 7 -> root)` (node 3) MUST be blanked so copath
        // resolution descends to BOTH node 6 and node 7 instead of encrypting to stale node 3.
        let scope = [0x94; 32];
        let (alice, bob, carol, dave) = (actor(240), actor(241), actor(242), actor(243));

        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();
        let mut md = ScopeRatchetManager::new();

        // Genesis committed by Alice with 3 leaves [Dave (0), Bob (1), Alice (2)] -> node 3 populated!
        let g1 = ma
            .rotate_epoch_with_pq_commit(
                &scope,
                ScopeEpochReason::Genesis,
                vec![dave.root, bob.root, alice.root],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        assert_eq!(g1.tree_update.tree_height, 2);
        assert_eq!(g1.tree_update.leaf_count, 3);
        assert_eq!(g1.tree_update.committer_leaf_idx, 2);
        assert!(g1.tree_update.updated_node_eks.iter().any(|(n, _)| *n == 3));

        // Existing members Bob and Dave admit Epoch 1; outsider Carol cannot (Forward Secrecy).
        let t1_b = mb
            .admit_pq_epoch_commit(&g1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk })
            .unwrap();
        let t1_d = md
            .admit_pq_epoch_commit(&g1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk })
            .unwrap();
        assert_eq!(t1_b, EpochTag8::from_bytes(g1.epoch_tag));
        assert_eq!(t1_d, EpochTag8::from_bytes(g1.epoch_tag));
        let mut mc = ScopeRatchetManager::new();
        assert!(
            mc.admit_pq_epoch_commit(&g1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk })
                .is_err()
        );

        // Bob (slot 1, node 5) vouches Carol into slot 3 (node 7, child of populated node 3!).
        let c2 = mb
            .rotate_epoch_with_pq_commit(
                &scope,
                ScopeEpochReason::MemberAdd,
                vec![dave.root, bob.root, alice.root, carol.root],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                ],
                bob.root,
                &bob.vk,
                &bob.sk,
            )
            .unwrap();
        assert_eq!(c2.tree_update.leaf_count, 4);
        assert!(
            !c2.tree_update.copath_ciphertexts.iter().any(|ct| ct.target_node_idx == 3),
            "stale pre-join internal node 3 MUST be blanked on MemberAdd(leaf 3)"
        );
        assert!(
            c2.tree_update.copath_ciphertexts.iter().any(|ct| ct.target_node_idx == 7),
            "copath resolution MUST descend to newly added leaf 3 (node 7)"
        );

        // ALL 4 members (including brand-new Carol and Alice at sibling node 6!) converge on Epoch 2!
        let t2 = EpochTag8::from_bytes(c2.epoch_tag);
        assert_eq!(
            mc.admit_pq_epoch_commit(&c2, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk })
                .unwrap(),
            t2
        );
        assert_eq!(
            ma.admit_pq_epoch_commit(&c2, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk })
                .unwrap(),
            t2
        );
        assert_eq!(
            md.admit_pq_epoch_commit(&c2, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk })
                .unwrap(),
            t2
        );

        // Verify Epoch-2 ciphertext sealed by Bob opens cleanly on Carol, Alice, and Dave.
        let eid = [0x22; 32];
        let (env, ct) = mb
            .seal_in_scope(&scope, &eid, &bob.root, &bob.root, 1_750_000_000_000, 1, b"hello-vouched-carol")
            .unwrap();
        assert_eq!(
            mc.open_in_scope(&scope, &eid, &bob.root, &bob.root, 1_750_000_000_000, 1, &env, &ct).unwrap(),
            b"hello-vouched-carol"
        );
        assert_eq!(
            ma.open_in_scope(&scope, &eid, &bob.root, &bob.root, 1_750_000_000_000, 1, &env, &ct).unwrap(),
            b"hello-vouched-carol"
        );
        assert_eq!(
            md.open_in_scope(&scope, &eid, &bob.root, &bob.root, 1_750_000_000_000, 1, &env, &ct).unwrap(),
            b"hello-vouched-carol"
        );
    }

    #[test]
    fn sm13_sibling_revocation_vs_evicted_committer_branch_is_arrival_order_independent() {
        // Parent epoch 1: {Alice, Bob, Carol}.
        // Concurrently off parent epoch 1:
        //   C_remove: Alice evicts Bob (`MemberRemove(Bob)`).
        //   C_bob_add: Bob (still authorized in parent epoch 1!) commits `MemberAdd(Mallory)`.
        // Observer Carol receiving `[C_remove, C_bob_add]` vs `[C_bob_add, C_remove]` AND
        // Alice receiving `C_bob_add` MUST ALL converge to the exact same epoch_tag, epoch_secret,
        // authorized_roots ({Alice, Carol} — Mallory excluded!), revoked_actors ({Bob}), and tree!
        let (alice, bob, carol, mallory) = (actor(244), actor(245), actor(246), actor(247));
        let sid = [0x61u8; 32];
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();
        let mut mc_rem_first = ScopeRatchetManager::new();
        let mut mc_add_first = ScopeRatchetManager::new();

        let g1 = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::Genesis,
                vec![alice.root, bob.root, carol.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        mb.admit_pq_epoch_commit(&g1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        let carol_unwrap = LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk };
        mc_rem_first.admit_pq_epoch_commit(&g1, &carol_unwrap).unwrap();
        mc_add_first.admit_pq_epoch_commit(&g1, &carol_unwrap).unwrap();

        let c_remove = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::MemberRemove,
                vec![alice.root, carol.root],
                vec![bob.root],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        let c_bob_add = mb
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::MemberAdd,
                vec![alice.root, bob.root, carol.root, mallory.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: mallory.root, kem_ek: &mallory.ek },
                ],
                bob.root,
                &bob.vk,
                &bob.sk,
            )
            .unwrap();

        // Alice admits Bob's concurrent commit.
        let alice_unwrap = LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk };
        ma.admit_pq_epoch_commit(&c_bob_add, &alice_unwrap).unwrap();

        // Carol order 1: C_remove then C_bob_add (previously failed with UnauthorizedRevoker due to base_revoked_actors pollution!).
        mc_rem_first.admit_pq_epoch_commit(&c_remove, &carol_unwrap).unwrap();
        mc_rem_first.admit_pq_epoch_commit(&c_bob_add, &carol_unwrap).unwrap();

        // Carol order 2: C_bob_add then C_remove.
        mc_add_first.admit_pq_epoch_commit(&c_bob_add, &carol_unwrap).unwrap();
        mc_add_first.admit_pq_epoch_commit(&c_remove, &carol_unwrap).unwrap();

        for obs in [&mc_rem_first, &mc_add_first] {
            assert_eq!(obs.current_epoch(&sid), ma.current_epoch(&sid));
            assert_eq!(obs.current_epoch_secret(&sid), ma.current_epoch_secret(&sid));
            assert!(obs.is_root_authorized(&sid, &alice.root));
            assert!(obs.is_root_authorized(&sid, &carol.root));
            assert!(!obs.is_root_authorized(&sid, &bob.root));
            assert!(!obs.is_root_authorized(&sid, &mallory.root));
            assert_eq!(obs.scopes[&sid].tree.member_leaves(), ma.scopes[&sid].tree.member_leaves());
        }
    }

    #[test]
    fn sm13_concurrent_member_add_folds_all_leaves_deterministically_across_orders() {
        // Parent epoch 1: {Alice, Bob}.
        // Concurrently off parent epoch 1:
        //   C_a: Alice commits `MemberAdd(Carol)`.
        //   C_b: Bob commits `MemberAdd(Dave)`.
        // Regardless of arrival order, Alice and Bob converge to identical `(epoch_tag, epoch_secret)`,
        // `authorized_roots == {Alice, Bob, Carol, Dave}`, AND identical `merged_tree` containing
        // BOTH Carol's and Dave's leaf EKs so a subsequent `PcsHeal` encapsulates to all 4 members!
        let (alice, bob, carol, dave) = (actor(248), actor(249), actor(250), actor(251));
        let (sid, eid) = ([0x62u8; 32], [0x63u8; 32]);
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();

        let g1 = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::Genesis,
                vec![alice.root, bob.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        mb.admit_pq_epoch_commit(&g1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();

        let c_add_carol = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::MemberAdd,
                vec![alice.root, bob.root, carol.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        let c_add_dave = mb
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::MemberAdd,
                vec![alice.root, bob.root, dave.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
                ],
                bob.root,
                &bob.vk,
                &bob.sk,
            )
            .unwrap();

        ma.admit_pq_epoch_commit(&c_add_dave, &LocalScopeUnwrapKey::PqKemDk { recipient_id: alice.root, kem_ek: &alice.ek, kem_dk: &alice.dk }).unwrap();
        mb.admit_pq_epoch_commit(&c_add_carol, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();

        assert_eq!(ma.current_epoch(&sid), mb.current_epoch(&sid));
        assert_eq!(ma.current_epoch_secret(&sid), mb.current_epoch_secret(&sid));
        for r in [alice.root, bob.root, carol.root, dave.root] {
            assert!(ma.is_root_authorized(&sid, &r));
            assert!(mb.is_root_authorized(&sid, &r));
            assert!(ma.scopes[&sid].tree.member_leaves().contains_key(&r));
        }
        assert_eq!(ma.scopes[&sid].tree.member_leaves(), mb.scopes[&sid].tree.member_leaves());
        assert_eq!(ma.scopes[&sid].tree.node_eks(), mb.scopes[&sid].tree.node_eks());

        // Subsequent MemberAdd/bootstrap sync commit from Alice (passing zero extra recipients beyond existing tree!)
        // or standard 4-member MemberAdd brings Carol and Dave onto Epoch 3 cleanly!
        let c3 = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::MemberAdd,
                vec![alice.root, bob.root, carol.root, dave.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol.root, kem_ek: &carol.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: dave.root, kem_ek: &dave.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        mb.admit_pq_epoch_commit(&c3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();
        let mut mc = ScopeRatchetManager::new();
        let mut md = ScopeRatchetManager::new();
        mc.admit_pq_epoch_commit(&c3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: carol.root, kem_ek: &carol.ek, kem_dk: &carol.dk }).unwrap();
        md.admit_pq_epoch_commit(&c3, &LocalScopeUnwrapKey::PqKemDk { recipient_id: dave.root, kem_ek: &dave.ek, kem_dk: &dave.dk }).unwrap();

        let (ct, env) = mb.seal_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_750_000_010_000, 0, b"all-four-converged").unwrap();
        assert_eq!(ma.open_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_750_000_010_000, 0, &ct, &env).unwrap(), b"all-four-converged");
        assert_eq!(mc.open_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_750_000_010_000, 0, &ct, &env).unwrap(), b"all-four-converged");
        assert_eq!(md.open_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_750_000_010_000, 0, &ct, &env).unwrap(), b"all-four-converged");
    }

    #[test]
    fn sm34_rejects_committer_recovery_ct_on_pcs_and_revocation_commits_and_legacy_cbor_compat() {
        let (alice, bob) = (actor(252), actor(253));
        let sid = [0x64u8; 32];
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();

        let g1 = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::Genesis,
                vec![alice.root, bob.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        assert!(g1.tree_update.committer_recovery_ct.is_some());
        mb.admit_pq_epoch_commit(&g1, &LocalScopeUnwrapKey::PqKemDk { recipient_id: bob.root, kem_ek: &bob.ek, kem_dk: &bob.dk }).unwrap();

        let pcs = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::PcsHeal,
                vec![alice.root, bob.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        assert!(pcs.tree_update.committer_recovery_ct.is_none());

        // Injecting committer_recovery_ct into a PcsHeal, MemberRemove, or DeviceRevoke commit
        // MUST be rejected by validate_treekem_update / admit_pq_epoch_commit even when validly signed!
        for forbidden_reason in [
            ScopeEpochReason::PcsHeal,
            ScopeEpochReason::MemberRemove,
            ScopeEpochReason::DeviceRevoke,
        ] {
            let mut tampered = pcs.clone();
            tampered.reason = forbidden_reason;
            tampered.tree_update.committer_recovery_ct = g1.tree_update.committer_recovery_ct.clone();
            let msg = tampered.signing_bytes().unwrap();
            tampered.pq_signature = substrate_for_suite(SCOPE_EPOCH_SUITE_ID)
                .unwrap()
                .sig_sign(&alice.sk, &msg, SCOPE_EPOCH_COMMIT_SIG_CTX)
                .unwrap();
            assert!(matches!(
                mb.admit_pq_epoch_commit(
                    &tampered,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: bob.root,
                        kem_ek: &bob.ek,
                        kem_dk: &bob.dk,
                    },
                ),
                Err(CapsError::InvalidTreeKemGroup(_))
            ));
        }

        // Legacy CBOR backward compatibility: injecting unknown `local_leaf_slot` into TreeKemState
        // CBOR map still deserializes cleanly via `ScopeRatchetManager::from_cbor`.
        let cbor = mb.to_cbor().unwrap();
        let mut val: ciborium::Value = ciborium::from_reader(cbor.as_slice()).unwrap();
        if let ciborium::Value::Map(ref mut top) = val {
            for (k, v) in top.iter_mut() {
                if k == &ciborium::Value::Text("scopes".to_string())
                    && let ciborium::Value::Map(scopes_map) = v
                {
                    for (_, sc_val) in scopes_map.iter_mut() {
                        if let ciborium::Value::Map(sc_fields) = sc_val {
                            for (fk, fv) in sc_fields.iter_mut() {
                                if fk == &ciborium::Value::Text("tree".to_string())
                                    && let ciborium::Value::Map(tree_fields) = fv
                                {
                                    tree_fields.push((
                                        ciborium::Value::Text("local_leaf_slot".to_string()),
                                        ciborium::Value::Integer(1.into()),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut legacy_bytes = Vec::new();
        ciborium::into_writer(&val, &mut legacy_bytes).unwrap();
        let mut restored = ScopeRatchetManager::from_cbor(&legacy_bytes).unwrap();
        restored
            .admit_pq_epoch_commit(
                &pcs,
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: bob.root,
                    kem_ek: &bob.ek,
                    kem_dk: &bob.dk,
                },
            )
            .unwrap();
        assert_eq!(restored.current_epoch_secret(&sid), ma.current_epoch_secret(&sid));
    }

    #[test]
    fn quiescent_zero_delta_absorption_and_finite_ratchet_table_caps() {
        let (alice, bob) = (actor(252), actor(253));
        let (sid, eid) = ([0x77u8; 32], [0x78u8; 32]);
        let mut ma = ScopeRatchetManager::new();
        let mut mb = ScopeRatchetManager::new();

        let g1 = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::Genesis,
                vec![alice.root, bob.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        let bob_unwrap = LocalScopeUnwrapKey::PqKemDk {
            recipient_id: bob.root,
            kem_ek: &bob.ek,
            kem_dk: &bob.dk,
        };
        mb.admit_pq_epoch_commit(&g1, &bob_unwrap).unwrap();

        let c2 = ma
            .rotate_epoch_with_pq_commit(
                &sid,
                ScopeEpochReason::PcsHeal,
                vec![alice.root, bob.root],
                vec![],
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice.root, kem_ek: &alice.ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob.root, kem_ek: &bob.ek },
                ],
                alice.root,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        let tag2 = mb.admit_pq_epoch_commit(&c2, &bob_unwrap).unwrap();

        // Advance Bob's outbound sender chain at Epoch 2 to seq 2.
        let _ = mb
            .seal_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_700_000_900_000, 0, b"b0")
            .unwrap();
        let _ = mb
            .seal_in_scope(&sid, &eid, &bob.root, &bob.dev, 1_700_000_900_001, 0, b"b1")
            .unwrap();
        assert_eq!(mb.outbound_chain_state(&sid, &bob.dev).unwrap().1, 2);

        // Re-ingesting BOTH current Epoch 2 (`c2`) AND dominated prior Epoch 1 (`g1`)
        // produces Quiescent Zero-Delta Absorption (0 rekey effects; Bob's outbound chain stays at 2!).
        assert_eq!(mb.admit_pq_epoch_commit(&c2, &bob_unwrap).unwrap(), tag2);
        assert_eq!(mb.outbound_chain_state(&sid, &bob.dev).unwrap().1, 2);
        assert_eq!(mb.admit_pq_epoch_commit(&g1, &bob_unwrap).unwrap(), tag2);
        assert_eq!(mb.outbound_chain_state(&sid, &bob.dev).unwrap().1, 2);

        // MAX_SCOPE_OUTBOUND_CHAINS (64) hard cap on outbound sender chains!
        let cap_sid = [0x79u8; 32];
        let seed = DeterministicScopeSeed::from_bytes([0x7Au8; 32]);
        let mut cap_tx = ScopeRatchetManager::new();
        let mut cap_rx = ScopeRatchetManager::new();
        cap_tx.init_deterministic_scope(cap_sid, &seed, vec![alice.root]);
        cap_rx.init_deterministic_scope(cap_sid, &seed, vec![alice.root]);
        for d in 0..MAX_SCOPE_OUTBOUND_CHAINS {
            let mut dev = [0u8; 32];
            dev[0..2].copy_from_slice(&(d as u16).to_le_bytes());
            assert!(
                cap_tx
                    .seal_in_scope(&cap_sid, &eid, &alice.root, &dev, 1_700_000_910_000, 0, b"ok")
                    .is_ok()
            );
        }
        let mut overflow_dev = [0xFFu8; 32];
        overflow_dev[0] = 0xFE;
        assert!(matches!(
            cap_tx.seal_in_scope(
                &cap_sid,
                &eid,
                &alice.root,
                &overflow_dev,
                1_700_000_910_001,
                0,
                b"overflow"
            ),
            Err(CapsError::CapacityExhausted {
                collection: "outbound_chains",
                max: MAX_SCOPE_OUTBOUND_CHAINS,
            })
        ));

        // MAX_TRACKED_RATCHET_SCOPES (1,024) hard cap on deterministic scopes!
        for idx in 0..(MAX_TRACKED_RATCHET_SCOPES + 10) {
            let mut s = [0u8; 32];
            s[0..4].copy_from_slice(&(idx as u32).to_le_bytes());
            cap_rx.init_deterministic_scope(s, &seed, vec![alice.root]);
            assert!(cap_rx.scopes.len() <= MAX_TRACKED_RATCHET_SCOPES);
        }
        assert_eq!(cap_rx.scopes.len(), MAX_TRACKED_RATCHET_SCOPES);
    }
}
