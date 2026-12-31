// SPDX-License-Identifier: AGPL-3.0-or-later
//! 256-Bit Hardened S/Kademlia Overlay, Static/Dynamic Crypto Puzzles,

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mycelium_crypto::{
    Blake3MerkleTree, Suite01TicketSlh128f, Suite03MlKem1024MlDsa87, SuiteId, CryptoSubstrate,
};
use mycelium_wire::IpPrefix;
use serde::{Deserialize, Serialize};

use crate::error::DhtError;
use crate::verified_dht;

/// Length of a 256-bit S/Kademlia `NodeId` in bytes.
pub const NODE_ID_LEN: usize = 32;

/// Number of contacts per S/Kademlia $k$-bucket (`k = 16`).
pub const K_BUCKET: usize = verified_dht::K_BUCKET;

/// Number of $k$-buckets in the 256-bit routing table.
pub const NUM_BUCKETS: usize = verified_dht::NUM_BUCKETS;

/// Iterative lookup concurrency parameter ($\alpha = 3$).
pub const ALPHA: usize = verified_dht::KADEMLIA_ALPHA as usize;

/// Maximum number of closest peers in a signed sibling list ($s = 8$).
pub const S_SIBLINGS: usize = 8;

/// Number of strictly node- and prefix-disjoint parallel lookup walks ($d = 3$).
pub const D_DISJOINT_WALKS: usize = verified_dht::D_DISJOINT_WALKS;

/// Production static S/Kademlia puzzle difficulty ($c_1 = 20$ leading zero bits).
pub const C1_STATIC_BITS: u8 = 20;

/// Production dynamic S/Kademlia puzzle difficulty ($c_2 = 16$ leading zero bits).
pub const C2_DYNAMIC_BITS: u8 = 16;

/// SybilControl heartbeat epoch duration (`3,600` seconds = 1 hour).
pub const EPOCH_HOUR_SECS: u64 = 3_600;

/// Required leading zero bits for hourly Neighbor-Chained SybilControl work (`18`).
pub const SYBIL_WORK_LEADING_ZEROS: u8 = 18;

/// Maximum peers admitted from the same `/24` IPv4 or `/48` IPv6 prefix in one $k$-bucket.
pub const MAX_PREFIX_PER_BUCKET: usize = verified_dht::MAX_PER_PREFIX_PER_BUCKET;

/// Maximum peers admitted from the same `/24` IPv4 or `/48` IPv6 prefix globally.
pub const MAX_PREFIX_GLOBAL: usize = verified_dht::MAX_PER_PREFIX_GLOBAL;

/// Maximum total peers across all 256 `k`-buckets (`256 * 16 = 4,096`).
pub const MAX_ROUTING_TABLE_PEERS: usize = verified_dht::MAX_ROUTING_TABLE_PEERS;

/// Hard capacity bound on [`DisjointLookupCoordinator::visited_nodes`] (`512`).
pub const MAX_WALK_VISITED_NODES: usize = verified_dht::MAX_WALK_VISITED_NODES;

/// Hard capacity bound on [`DisjointLookupCoordinator::visited_prefixes`] (`512`).
pub const MAX_WALK_VISITED_PREFIXES: usize = verified_dht::MAX_WALK_VISITED_PREFIXES;

/// Hard capacity bound on each walk branch frontier (`64`, keeping closest XOR distance entries).
pub const MAX_WALK_FRONTIER: usize = verified_dht::MAX_WALK_FRONTIER;

/// Hard capacity bound on each walk branch queried path (`30`).
pub const MAX_WALK_PATH_LEN: usize = verified_dht::MAX_WALK_PATH_LEN;

/// Hard passivity ceiling on total RPCs emitted per [`DisjointLookupCoordinator`] (`90`).
pub const MAX_WALK_RPC_BUDGET: u16 = verified_dht::MAX_WALK_RPC_BUDGET;

/// Composite signature application context for signed sibling lists.
pub const SIBLING_LIST_APP_CTX: &[u8] = b"mycelium-v1-skad-siblings";

/// 256-bit S/Kademlia node identifier (`NodeId([u8; 32])`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; NODE_ID_LEN]);

/// 256-bit big-endian XOR distance between two [`NodeId`]s.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct XorDistance(pub [u8; NODE_ID_LEN]);

impl NodeId {
    /// Construct a [`NodeId`] from raw 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; NODE_ID_LEN]) -> Self { Self(bytes) }
    /// Return the underlying 32-byte slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NODE_ID_LEN] { &self.0 }
    /// Compute the exact 256-bit bitwise XOR distance `self ^ other`.
    #[must_use]
    pub fn xor_distance(&self, other: &Self) -> XorDistance {
        let mut out = [0u8; NODE_ID_LEN];
        let mut i = 0;
        while i < NODE_ID_LEN {
            out[i] = self.0[i] ^ other.0[i];
            i += 1;
        }
        XorDistance(out)
    }
    /// Compute the $k$-bucket index (`0..256`) for `other` relative to `self`.
    #[must_use]
    pub fn bucket_index(&self, other: &Self) -> Option<usize> {
        let dist = self.xor_distance(other);
        let lz = leading_zeros_256(&dist.0);
        verified_dht::skad_bucket_index_from_lz(lz)
    }
    /// Extract the four big-endian 64-bit limbs `(w0, w1, w2, w3)` of this 256-bit [`NodeId`].
    #[must_use]
    pub const fn to_be_u64_limbs(&self) -> (u64, u64, u64, u64) {
        let w0 = u64::from_be_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]);
        let w1 = u64::from_be_bytes([
            self.0[8], self.0[9], self.0[10], self.0[11], self.0[12], self.0[13], self.0[14],
            self.0[15],
        ]);
        let w2 = u64::from_be_bytes([
            self.0[16], self.0[17], self.0[18], self.0[19], self.0[20], self.0[21], self.0[22],
            self.0[23],
        ]);
        let w3 = u64::from_be_bytes([
            self.0[24], self.0[25], self.0[26], self.0[27], self.0[28], self.0[29], self.0[30],
            self.0[31],
        ]);
        (w0, w1, w2, w3)
    }
    /// Returns `true` iff `(self ^ target) < (other ^ target)` via verified 256-bit Lyapunov XOR descent.
    #[must_use]
    pub fn xor_strictly_closer(&self, other: &Self, target: &Self) -> bool {
        let (cur0, cur1, cur2, cur3) = other.to_be_u64_limbs();
        let (cand0, cand1, cand2, cand3) = self.to_be_u64_limbs();
        let (tgt0, tgt1, tgt2, tgt3) = target.to_be_u64_limbs();
        verified_dht::is_strict_xor_descent_256_exec(
            cur0, cur1, cur2, cur3, cand0, cand1, cand2, cand3, tgt0, tgt1, tgt2, tgt3,
        )
    }
}

/// Count leading zero bits in a big-endian 256-bit value (`0..=256`).
#[must_use]
pub fn leading_zeros_256(bytes: &[u8; NODE_ID_LEN]) -> u16 {
    let mut total: u16 = 0;
    let mut i = 0;
    while i < NODE_ID_LEN {
        let b = bytes[i];
        if b == 0 {
            total += 8;
        } else {
            total += b.leading_zeros() as u16;
            break;
        }
        i += 1;
    }
    total
}

/// Normalized `/24` IPv4 or `/48` IPv6 network prefix used to defeat eclipse floods.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SubnetPrefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl SubnetPrefix {
    /// Extract the `/24` IPv4 or `/48` IPv6 prefix from an [`IpAddr`].
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::from_ipv4(v4), IpAddr::V6(v6) => Self::from_ipv6(v6),
        }
    }
    /// Extract the `/24` prefix from an [`Ipv4Addr`].
    #[must_use]
    pub const fn from_ipv4(v4: Ipv4Addr) -> Self {
        let o = v4.octets();
        Self::V4([o[0], o[1], o[2]])
    }
    /// Extract the `/48` prefix (or normalized IPv4 `/24` for IPv4-mapped IPv6) from an [`Ipv6Addr`].
    #[must_use]
    pub fn from_ipv6(v6: Ipv6Addr) -> Self {
        if let Some(v4) = v6.to_ipv4_mapped() {
            Self::from_ipv4(v4)
        } else {
            let o = v6.octets();
            Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    }
    /// Bijective 64-bit encoding of the prefix tag and prefix bytes.
    #[must_use]
    pub const fn as_u64_key(&self) -> u64 {
        match *self {
            Self::V4(p) => { (4u64 << 56) | ((p[0] as u64) << 16) | ((p[1] as u64) << 8) | (p[2] as u64) }
            Self::V6(p) => {
                (6u64 << 56)
                    | ((p[0] as u64) << 40)
                    | ((p[1] as u64) << 32)
                    | ((p[2] as u64) << 24)
                    | ((p[3] as u64) << 16)
                    | ((p[4] as u64) << 8)
                    | (p[5] as u64)
            }
        }
    }
}

impl From<IpAddr> for SubnetPrefix {
    fn from(ip: IpAddr) -> Self { Self::from_ip(ip) }
}

impl From<IpPrefix> for SubnetPrefix {
    fn from(p: IpPrefix) -> Self {
        match p {
            IpPrefix::V4(oct) => Self::V4(oct), IpPrefix::V6(oct) => Self::V6(oct),
        }
    }
}

impl From<SubnetPrefix> for IpPrefix {
    fn from(p: SubnetPrefix) -> Self {
        match p {
            SubnetPrefix::V4(oct) => Self::V4(oct), SubnetPrefix::V6(oct) => Self::V6(oct),
        }
    }
}

/// Configurable S/Kademlia static (`c1`) and dynamic (`c2`) crypto-puzzle parameters.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkademliaPuzzleParams {
    pub c1_bits: u8,
    pub c2_bits: u8,
}

impl SkademliaPuzzleParams {
    /// Production S/Kademlia parameters (`c1 = 20`, `c2 = 16`).
    pub const PRODUCTION: Self = Self { c1_bits: C1_STATIC_BITS, c2_bits: C2_DYNAMIC_BITS };
    /// Construct custom bounded puzzle parameters (e.g. for fast unit tests).
    #[must_use]
    pub const fn new(c1_bits: u8, c2_bits: u8) -> Self { Self { c1_bits, c2_bits } }
}

impl Default for SkademliaPuzzleParams {
    fn default() -> Self { Self::PRODUCTION }
}

/// Proof binding a node's public key to its S/Kademlia [`NodeId`] via static (`c1`)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkademliaIdentityProof {
    pub public_key: Vec<u8>,
    pub static_salt: u64,
    pub dynamic_nonce: u64,
    pub node_id: NodeId,
}

impl SkademliaIdentityProof {
    /// Derive the deterministic `NodeId` committed to `(public_key, static_salt)`.
    #[must_use]
    pub fn derive_node_id(public_key: &[u8], static_salt: u64) -> NodeId {
        let mut h = blake3::Hasher::new();
        h.update(b"mycelium-v1-skad-nodeid");
        h.update(public_key);
        h.update(&static_salt.to_be_bytes());
        NodeId(*h.finalize().as_bytes())
    }
    /// Compute the static `c1` puzzle hash over `node_id`.
    #[must_use]
    pub fn static_puzzle_hash(node_id: &NodeId) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"mycelium-v1-skad-c1");
        h.update(&node_id.0);
        *h.finalize().as_bytes()
    }
    /// Compute the dynamic `c2` puzzle hash over `(node_id, dynamic_nonce)`.
    #[must_use]
    pub fn dynamic_puzzle_hash(node_id: &NodeId, dynamic_nonce: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"mycelium-v1-skad-c2");
        h.update(&node_id.0);
        h.update(&dynamic_nonce.to_be_bytes());
        *h.finalize().as_bytes()
    }
    /// Mine a fresh [`SkademliaIdentityProof`] satisfying `params.c1_bits` and `params.c2_bits`.
    #[must_use]
    pub fn mine(public_key: Vec<u8>, params: SkademliaPuzzleParams) -> Self {
        let mut static_salt = 0u64;
        let node_id = loop {
            let candidate = Self::derive_node_id(&public_key, static_salt);
            let c1_digest = Self::static_puzzle_hash(&candidate);
            if verified_dht::skad_meets_difficulty(leading_zeros_256(&c1_digest), params.c1_bits) {
                break candidate;
            }
            static_salt = static_salt.wrapping_add(1);
        };
        let mut dynamic_nonce = 0u64;
        loop {
            let c2_digest = Self::dynamic_puzzle_hash(&node_id, dynamic_nonce);
            if verified_dht::skad_meets_difficulty(leading_zeros_256(&c2_digest), params.c2_bits) {
                break;
            }
            dynamic_nonce = dynamic_nonce.wrapping_add(1);
        }
        Self { public_key, static_salt, dynamic_nonce, node_id }
    }
    /// Verify that `self.node_id` matches `(public_key, static_salt)` and satisfies
    /// `params.c1_bits` and `params.c2_bits`, minting a linear [`verified_dht::VerifiedPoWNodeIdWitness`].
    pub fn verify_witness(
        &self,
        params: SkademliaPuzzleParams,
    ) -> Result<verified_dht::VerifiedPoWNodeIdWitness, DhtError> {
        let expected_id = Self::derive_node_id(&self.public_key, self.static_salt);
        let c1_lz = leading_zeros_256(&Self::static_puzzle_hash(&self.node_id));
        let c2_lz = leading_zeros_256(&Self::dynamic_puzzle_hash(&self.node_id, self.dynamic_nonce));
        verified_dht::VerifiedPoWNodeIdWitness::try_mint(
            !self.public_key.is_empty(),
            expected_id == self.node_id,
            c1_lz,
            params.c1_bits,
            c2_lz,
            params.c2_bits,
        )
        .ok_or(DhtError::StaticPuzzleFailed {
            required_c1: params.c1_bits,
            required_c2: params.c2_bits,
        })
    }
    /// Verify that `self.node_id` matches `(public_key, static_salt)` and satisfies
    pub fn verify(&self, params: SkademliaPuzzleParams) -> Result<(), DhtError> {
        self.verify_witness(params).map(|_| ())
    }
}

/// Hourly Neighbor-Chained SybilControl work proof (Section 6.2):
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SybilWorkHeartbeat {
    pub node_id: NodeId,
    pub epoch_h: u64,
    pub neighbor_merkle_root: [u8; 32],
    pub nonce: u64,
    pub work_hash: [u8; 32],
}

/// Convert Unix seconds to the SybilControl hourly epoch `epoch_h = unix_secs / 3_600`.
#[must_use]
pub const fn epoch_from_unix_secs(unix_secs: u64) -> u64 { unix_secs / EPOCH_HOUR_SECS }

/// Build the canonical BLAKE3 Merkle root of neighbors' prior-epoch challenges.
pub fn canonical_neighbor_merkle_root(
    neighbor_challenges: &[[u8; 32]],
) -> Result<[u8; 32], DhtError> {
    if neighbor_challenges.is_empty() { return Err(DhtError::NeighborMerkleEmpty); }
    let mut sorted = neighbor_challenges.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let tree = Blake3MerkleTree::from_items(sorted.iter().map(|c| c.as_slice()))?;
    Ok(tree.root())
}

/// Compute `H_work = BLAKE3(NodeId || epoch_h || neighbor_merkle_root || nonce_64)`.
#[must_use]
pub fn compute_sybil_work_hash(
    node_id: &NodeId,
    epoch_h: u64,
    neighbor_merkle_root: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&node_id.0);
    h.update(&epoch_h.to_be_bytes());
    h.update(neighbor_merkle_root);
    h.update(&nonce.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Mine a real hourly Neighbor-Chained SybilControl [`SybilWorkHeartbeat`] with
pub fn mine_sybil_work_heartbeat(
    node_id: NodeId,
    epoch_h: u64,
    neighbor_challenges: &[[u8; 32]],
    min_leading_zeros: u8,
) -> Result<SybilWorkHeartbeat, DhtError> {
    let root = canonical_neighbor_merkle_root(neighbor_challenges)?;
    let mut nonce = 0u64;
    let work_hash = loop {
        let candidate = compute_sybil_work_hash(&node_id, epoch_h, &root, nonce);
        if verified_dht::skad_meets_difficulty(leading_zeros_256(&candidate), min_leading_zeros) {
            break candidate;
        }
        nonce = nonce.wrapping_add(1);
    };
    Ok(SybilWorkHeartbeat { node_id, epoch_h, neighbor_merkle_root: root, nonce, work_hash }) }

/// Verify an hourly Neighbor-Chained SybilControl [`SybilWorkHeartbeat`].
pub fn verify_sybil_work_heartbeat(
    heartbeat: &SybilWorkHeartbeat,
    expected_epoch_h: u64,
    expected_neighbor_challenges: &[[u8; 32]],
    min_leading_zeros: u8,
) -> Result<(), DhtError> {
    if heartbeat.epoch_h != expected_epoch_h {
        return Err(DhtError::SybilBindingMismatch("epoch mismatch"));
    }
    let expected_root = canonical_neighbor_merkle_root(expected_neighbor_challenges)?;
    if heartbeat.neighbor_merkle_root != expected_root {
        return Err(DhtError::SybilBindingMismatch("neighbor Merkle root mismatch"));
    }
    let computed = compute_sybil_work_hash(&heartbeat.node_id, heartbeat.epoch_h,
        &heartbeat.neighbor_merkle_root, heartbeat.nonce);
    if computed != heartbeat.work_hash {
        return Err(DhtError::SybilBindingMismatch("work_hash digest mismatch"));
    }
    let got_bits = leading_zeros_256(&computed);
    if !verified_dht::skad_meets_difficulty(got_bits, min_leading_zeros) {
        return Err(DhtError::SybilWorkFailed { required_bits: min_leading_zeros,
            got_bits: got_bits.min(255) as u8, });
    }
    Ok(())
}

impl SybilWorkHeartbeat {
    /// Derive this node's challenge token `challenge_{i, h}` exported to neighbors
    #[must_use]
    pub fn derive_neighbor_challenge(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"mycelium-v1-neighbor-challenge");
        h.update(&self.work_hash);
        h.update(&self.node_id.0);
        *h.finalize().as_bytes()
    }
}

/// Contact entry stored in an S/Kademlia $k$-bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerContact {
    pub node_id: NodeId,
    pub addr: SocketAddr,
    pub prefix: SubnetPrefix,
    pub first_seen_secs: u64,
    pub last_seen_secs: u64,
    pub is_live: bool,
    pub latest_heartbeat: Option<SybilWorkHeartbeat>,
}

impl PeerContact {
    /// Construct a new live [`PeerContact`] extracting its `/24` or `/48` prefix from `addr.ip()`.
    #[must_use]
    pub fn new(node_id: NodeId, addr: SocketAddr, now_secs: u64) -> Self {
        let prefix = SubnetPrefix::from_ip(addr.ip());
        Self { node_id, addr, prefix, first_seen_secs: now_secs, last_seen_secs: now_secs, is_live: true,
            latest_heartbeat: None, }
    }
}

/// Outcome of attempting to admit a peer into [`RoutingTable`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    LocalSelf,
    RefreshedIncumbent,
    Admitted,
    RejectedPrefixCap,
    RejectedBucketFullPreferIncumbent,
}

/// Single $k$-bucket holding up to [`K_BUCKET`] (`16`) contacts ordered from
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KBucket { entries: Vec<PeerContact>, }

impl KBucket {
    /// Return slice of contacts in this bucket.
    #[must_use]
    pub fn entries(&self) -> &[PeerContact] { &self.entries }
    /// Number of contacts currently in this bucket.
    #[must_use]
    pub fn len(&self) -> usize { self.entries.len() }
    /// Whether this bucket is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    /// Count how many contacts in this bucket belong to `prefix`.
    #[must_use]
    pub fn prefix_count(&self, prefix: &SubnetPrefix) -> usize {
        self.entries.iter().filter(|e| &e.prefix == prefix).count()
    }
}

/// 256-bucket S/Kademlia routing table backed by [`verified_dht::VerifiedKademliaTableMachine`]
/// enforcing `256 x 16`, `<= 1` per prefix per bucket, `<= 2` per prefix globally, and
/// [`verified_dht::VerifiedPoWNodeIdWitness`] admission gating.
#[derive(Clone, Debug)]
pub struct RoutingTable {
    local_id: NodeId,
    machine: verified_dht::VerifiedKademliaTableMachine,
    buckets: Vec<KBucket>,
    global_prefix_counts: HashMap<SubnetPrefix, usize>,
}

impl RoutingTable {
    /// Create an empty 256-bucket routing table for `local_id`.
    #[must_use]
    pub fn new(local_id: NodeId) -> Self {
        Self {
            local_id,
            machine: verified_dht::VerifiedKademliaTableMachine::new(),
            buckets: vec![KBucket::default(); NUM_BUCKETS],
            global_prefix_counts: HashMap::new(),
        }
    }
    /// Return this node's local [`NodeId`].
    #[must_use]
    pub const fn local_id(&self) -> NodeId { self.local_id }
    /// Return the total number of peers across all 256 buckets (`<= 4,096`).
    #[must_use]
    pub const fn total_peers(&self) -> usize { self.machine.total_peers() }
    /// Return the number of peers in bucket `idx` (`0..256`).
    #[must_use]
    pub fn bucket_len(&self, idx: usize) -> usize { self.buckets.get(idx).map_or(0, KBucket::len) }
    /// Return the number of peers in bucket `idx` sharing `prefix`.
    #[must_use]
    pub fn bucket_prefix_count(&self, idx: usize, prefix: &SubnetPrefix) -> usize {
        self.buckets.get(idx).map_or(0, |b| b.prefix_count(prefix))
    }
    /// Return the global count of peers across all 256 buckets sharing `prefix`.
    #[must_use]
    pub fn global_prefix_count(&self, prefix: &SubnetPrefix) -> usize {
        self.global_prefix_counts.get(prefix).copied().unwrap_or(0)
    }
    /// Inspect bucket `idx`.
    #[must_use]
    pub fn bucket(&self, idx: usize) -> Option<&KBucket> { self.buckets.get(idx) }
    /// Attempt to admit or refresh `peer` consuming an explicit linear
    /// [`verified_dht::VerifiedPoWNodeIdWitness`].
    pub fn admit_verified_pow_peer(
        &mut self,
        mut peer: PeerContact,
        pow_witness: verified_dht::VerifiedPoWNodeIdWitness,
    ) -> AdmitOutcome {
        peer.prefix = SubnetPrefix::from_ip(peer.addr.ip());
        let Some(b_idx) = self.local_id.bucket_index(&peer.node_id) else {
            return AdmitOutcome::LocalSelf;
        };
        let existing_pos = self.buckets[b_idx]
            .entries
            .iter()
            .position(|e| e.node_id == peer.node_id);
        let verdict = self.machine.admit_peer_with_pow_witness(
            b_idx,
            self.buckets[b_idx].len(),
            existing_pos.is_some(),
            self.buckets[b_idx].prefix_count(&peer.prefix),
            self.global_prefix_count(&peer.prefix),
            pow_witness,
        );
        if let Some(pos) = existing_pos {
            debug_assert_eq!(verdict, verified_dht::BUCKET_ADMIT_INCUMBENT);
            let existing_prefix = self.buckets[b_idx].entries[pos].prefix;
            if existing_prefix != peer.prefix {
                let bucket_has_new = self.buckets[b_idx].prefix_count(&peer.prefix);
                let global_has_new = self.global_prefix_count(&peer.prefix);
                if !self
                    .machine
                    .can_migrate_incumbent_prefix(b_idx, bucket_has_new, global_has_new)
                {
                    return AdmitOutcome::RejectedPrefixCap;
                }
                self.decrement_global_prefix(existing_prefix);
                self.increment_global_prefix(peer.prefix);
                self.buckets[b_idx].entries[pos].prefix = peer.prefix;
            }
            let incumbent = &mut self.buckets[b_idx].entries[pos];
            incumbent.addr = peer.addr;
            incumbent.last_seen_secs = incumbent.last_seen_secs.max(peer.last_seen_secs);
            incumbent.is_live = true;
            if peer.latest_heartbeat.is_some() {
                incumbent.latest_heartbeat = peer.latest_heartbeat;
            }
            return AdmitOutcome::RefreshedIncumbent;
        }
        match verdict {
            verified_dht::BUCKET_ADMIT_REJECT_PREFIX => AdmitOutcome::RejectedPrefixCap,
            verified_dht::BUCKET_ADMIT_REJECT_FULL => AdmitOutcome::RejectedBucketFullPreferIncumbent,
            verified_dht::BUCKET_ADMIT_OK => {
                self.buckets[b_idx].entries.push(peer.clone());
                self.increment_global_prefix(peer.prefix);
                AdmitOutcome::Admitted
            }
            _ => AdmitOutcome::RefreshedIncumbent,
        }
    }
    /// Verify `proof` against `params` (`proof.node_id == peer.node_id`), mint a linear
    /// [`verified_dht::VerifiedPoWNodeIdWitness`], and admit `peer` through
    /// [`verified_dht::VerifiedKademliaTableMachine`].
    pub fn admit_peer_with_proof(
        &mut self,
        peer: PeerContact,
        proof: &SkademliaIdentityProof,
        params: SkademliaPuzzleParams,
    ) -> Result<AdmitOutcome, DhtError> {
        if proof.node_id != peer.node_id {
            return Err(DhtError::StaticPuzzleFailed {
                required_c1: params.c1_bits,
                required_c2: params.c2_bits,
            });
        }
        let witness = proof.verify_witness(params)?;
        Ok(self.admit_verified_pow_peer(peer, witness))
    }
    /// Attempt to admit or refresh a session-authenticated `peer` while strictly preserving
    /// `256 x 16` bucket bounds and `/24`/`/48` subnet eclipse limits via
    /// [`verified_dht::VerifiedKademliaTableMachine`].
    pub fn admit_peer(&mut self, peer: PeerContact) -> AdmitOutcome {
        let c1_lz = leading_zeros_256(&SkademliaIdentityProof::static_puzzle_hash(&peer.node_id));
        let witness = verified_dht::VerifiedPoWNodeIdWitness::try_mint(true, true, c1_lz, 0, 0, 0)
            .expect("zero-threshold session-authenticated PoW witness valid");
        self.admit_verified_pow_peer(peer, witness)
    }
    /// Mark an incumbent peer dead (e.g., after failed RPC probes).
    pub fn mark_peer_dead(&mut self, node_id: &NodeId) -> bool {
        let Some(b_idx) = self.local_id.bucket_index(node_id) else {
            return false;
        };
        if let Some(entry) = self.buckets[b_idx] .entries .iter_mut().find(|e| &e.node_id == node_id)
        {
            entry.is_live = false;
            true
        } else { false }
    }
    /// Explicitly evict a peer that has been marked dead (`!is_live`), updating global
    /// prefix counts and [`verified_dht::VerifiedKademliaTableMachine`].
    pub fn evict_dead_peer(&mut self, node_id: &NodeId) -> bool {
        let Some(b_idx) = self.local_id.bucket_index(node_id) else {
            return false;
        };
        let dead_pos = self.buckets[b_idx]
            .entries
            .iter()
            .position(|e| &e.node_id == node_id && !e.is_live);
        if self.machine.evict_dead_peer_step(b_idx, dead_pos.is_some())
            && let Some(pos) = dead_pos
        {
            let removed = self.buckets[b_idx].entries.remove(pos);
            self.decrement_global_prefix(removed.prefix);
            true
        } else {
            false
        }
    }
    /// Return up to `limit` peers closest to `target` by 256-bit XOR distance.
    #[must_use]
    pub fn closest_peers(&self, target: &NodeId, limit: usize) -> Vec<PeerContact> {
        let mut all: Vec<PeerContact> = self.buckets.iter().flat_map(|b| b.entries.iter().cloned()).collect();
        all.sort_by(|a, b| {
            a.node_id.xor_distance(target).cmp(&b.node_id.xor_distance(target)).then_with(|| a.node_id.cmp(&b.node_id))
        });
        all.truncate(limit);
        all
    }
    /// Collect all contacts across the routing table.
    #[must_use]
    pub fn all_peers(&self) -> Vec<PeerContact> {
        self.buckets.iter().flat_map(|b| b.entries.iter().cloned()).collect()
    }
    /// Verify all routing table invariants at runtime (`<= 16` per bucket,
    /// `<= 1` prefix per bucket, `<= 2` prefix globally, and `total_peers <= 4,096`).
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        let mut global_check: HashMap<SubnetPrefix, usize> = HashMap::new();
        let mut actual_total = 0usize;
        for b in &self.buckets {
            if b.len() > K_BUCKET { return false; }
            actual_total += b.len();
            let mut local_prefixes: HashSet<SubnetPrefix> = HashSet::new();
            let mut local_ids: HashSet<NodeId> = HashSet::new();
            for e in &b.entries {
                if !local_prefixes.insert(e.prefix) { return false; }
                if !local_ids.insert(e.node_id) { return false; }
                *global_check.entry(e.prefix).or_insert(0) += 1;
            }
        }
        actual_total == self.machine.total_peers()
            && self.machine.total_peers() <= MAX_ROUTING_TABLE_PEERS
            && global_check.values().all(|&c| c <= MAX_PREFIX_GLOBAL)
            && global_check == self.global_prefix_counts
    }
    fn increment_global_prefix(&mut self, prefix: SubnetPrefix) {
        *self.global_prefix_counts.entry(prefix).or_insert(0) += 1;
    }
    fn decrement_global_prefix(&mut self, prefix: SubnetPrefix) {
        if let Some(cnt) = self.global_prefix_counts.get_mut(&prefix) {
            if *cnt <= 1 {
                self.global_prefix_counts.remove(&prefix);
            } else {
                *cnt -= 1;
            }
        }
    }
}

/// Signed S/Kademlia sibling list (`s = 8` closest peers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSiblingList {
    pub owner: NodeId,
    pub issued_at_secs: u64,
    pub siblings: Vec<NodeId>,
    pub suite_id: u8,
    pub signer_vk: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedSiblingList {
    fn signable_bytes(owner: &NodeId, issued_at_secs: u64, siblings: &[NodeId]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + 8 + 1 + siblings.len() * 32);
        buf.extend_from_slice(&owner.0);
        buf.extend_from_slice(&issued_at_secs.to_be_bytes());
        buf.push(siblings.len() as u8);
        for s in siblings {
            buf.extend_from_slice(&s.0);
        }
        buf
    }
    /// Sign up to `S_SIBLINGS` (`8`) closest sibling `NodeId`s using Suite `0x01`
    pub fn sign(owner: NodeId, issued_at_secs: u64, siblings: Vec<NodeId>, suite_id: SuiteId,
        signer_vk: Vec<u8>, signer_sk: &[u8]) -> Result<Self, DhtError> {
        if siblings.len() > S_SIBLINGS {
            return Err(DhtError::InvalidSiblingList("exceeds S_SIBLINGS = 8"));
        }
        let msg = Self::signable_bytes(&owner, issued_at_secs, &siblings);
        let signature = match suite_id {
            SuiteId::Frodo1344SlhSha2 => Suite01TicketSlh128f.sig_sign(signer_sk, &msg, SIBLING_LIST_APP_CTX)?,
            SuiteId::MlKem1024MlDsa87 => Suite03MlKem1024MlDsa87.sig_sign(signer_sk, &msg, SIBLING_LIST_APP_CTX)?,
            SuiteId::Hqc256SlhShake => {
                return Err(DhtError::InvalidSiblingList("sibling lists require Suite 0x01 or 0x03"));
            }
        };
        Ok(Self { owner, issued_at_secs, siblings, suite_id: suite_id.as_byte(), signer_vk, signature }) }
    /// Verify the sibling list size (`<= 8`) and composite signature.
    pub fn verify(&self) -> Result<(), DhtError> {
        if self.siblings.len() > S_SIBLINGS {
            return Err(DhtError::InvalidSiblingList("exceeds S_SIBLINGS = 8"));
        }
        let suite = SuiteId::from_byte(self.suite_id)?;
        let msg = Self::signable_bytes(&self.owner, self.issued_at_secs, &self.siblings);
        let ok = match suite {
            SuiteId::Frodo1344SlhSha2 => {
                Suite01TicketSlh128f.sig_verify(&self.signer_vk, &msg, &self.signature, SIBLING_LIST_APP_CTX)
            }
            SuiteId::MlKem1024MlDsa87 => {
                Suite03MlKem1024MlDsa87.sig_verify(&self.signer_vk, &msg, &self.signature, SIBLING_LIST_APP_CTX)
            }
            SuiteId::Hqc256SlhShake => false,
        };
        if !ok { return Err(DhtError::InvalidSiblingList("composite signature verification failed")); }
        Ok(())
    }
}

/// Response returned by a queried DHT peer during an iterative lookup step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LookupResponse {
    pub closer_peers: Vec<PeerContact>,
    pub ticket_bytes: Option<Vec<u8>>,
    pub responsive: bool,
}

#[derive(Clone, Debug, Default)]
struct WalkBranch {
    frontier: Vec<PeerContact>,
    queried_path: Vec<PeerContact>,
}

/// Result of executing `d = 3` strictly node- and prefix-disjoint iterative walks.
#[derive(Clone, Debug)]
pub struct DisjointLookupResult {
    pub target: NodeId,
    pub closest_peers: Vec<PeerContact>,
    pub walk_paths: [Vec<PeerContact>; D_DISJOINT_WALKS],
    pub found_ticket_bytes: Option<Vec<u8>>,
}

/// Iterative lookup coordinator executing `d = 3` strictly node-disjoint AND
/// prefix-disjoint walks backed by [`verified_dht::VerifiedDisjointWalkMachine`]:
/// - `visited_nodes <= 512`, `visited_prefixes <= 512`, `frontier <= 64` (retaining closest XOR), `queried_path <= 30`.
/// - Passivity potential `Φ = remaining_rpc_budget <= 90` (`Φ == 0` or converged `==> 0` RPCs).
/// - Strict 256-bit Lyapunov XOR descent on closer frontier steps.
#[derive(Clone, Debug)]
pub struct DisjointLookupCoordinator {
    target: NodeId,
    machine: verified_dht::VerifiedDisjointWalkMachine,
    visited_nodes: HashSet<NodeId>,
    visited_prefixes: HashSet<SubnetPrefix>,
    walks: [WalkBranch; D_DISJOINT_WALKS],
    responsive_found: Vec<PeerContact>,
    found_ticket_bytes: Option<Vec<u8>>,
}

impl DisjointLookupCoordinator {
    /// Initialize a 3-walk disjoint lookup coordinator seeded round-robin from
    #[must_use]
    pub fn new(target: NodeId, initial_seeds: Vec<PeerContact>) -> Self {
        let mut coord = Self {
            target,
            machine: verified_dht::VerifiedDisjointWalkMachine::new(MAX_WALK_RPC_BUDGET),
            visited_nodes: HashSet::new(),
            visited_prefixes: HashSet::new(),
            walks: [
                WalkBranch::default(),
                WalkBranch::default(),
                WalkBranch::default(),
            ],
            responsive_found: Vec::new(),
            found_ticket_bytes: None,
        };
        let mut walk_idx = 0usize;
        for seed in initial_seeds {
            if coord.try_enqueue_for_walk(walk_idx, seed).is_ok_and(|b| b) {
                walk_idx = (walk_idx + 1) % D_DISJOINT_WALKS;
            }
        }
        coord
    }

    /// Remaining RPC budget `Φ` (`<= 90`).
    #[must_use]
    pub const fn remaining_rpc_budget(&self) -> u16 {
        self.machine.remaining_rpc_budget()
    }

    /// Whether this coordinator has converged.
    #[must_use]
    pub const fn is_converged(&self) -> bool {
        self.machine.is_converged()
    }

    fn try_enqueue_internal(
        &mut self,
        walk_idx: usize,
        mut peer: PeerContact,
        ref_hop: Option<&NodeId>,
    ) -> Result<bool, DhtError> {
        if walk_idx >= D_DISJOINT_WALKS {
            return Err(DhtError::WalkInvalidBranch(walk_idx));
        }
        peer.prefix = SubnetPrefix::from_ip(peer.addr.ip());
        let node_visited = self.visited_nodes.contains(&peer.node_id);
        let prefix_visited = self.visited_prefixes.contains(&peer.prefix);
        let farthest_idx = find_farthest_frontier_index(&self.walks[walk_idx].frontier, &self.target);
        let closer_than_farthest = farthest_idx.is_some_and(|idx| {
            peer.node_id
                .xor_strictly_closer(&self.walks[walk_idx].frontier[idx].node_id, &self.target)
        });

        let (require_xor_descent, (cur0, cur1, cur2, cur3)) = if let Some(hop_id) = ref_hop {
            (true, hop_id.to_be_u64_limbs())
        } else if self.walks[walk_idx].frontier.len() >= MAX_WALK_FRONTIER {
            (
                true,
                farthest_idx.map_or((0, 0, 0, 0), |idx| {
                    self.walks[walk_idx].frontier[idx].node_id.to_be_u64_limbs()
                }),
            )
        } else {
            (false, (0, 0, 0, 0))
        };
        let (cand0, cand1, cand2, cand3) = peer.node_id.to_be_u64_limbs();
        let (tgt0, tgt1, tgt2, tgt3) = self.target.to_be_u64_limbs();

        let verdict = self.machine.try_admit_frontier_candidate(
            walk_idx,
            node_visited,
            prefix_visited,
            require_xor_descent,
            cur0,
            cur1,
            cur2,
            cur3,
            cand0,
            cand1,
            cand2,
            cand3,
            tgt0,
            tgt1,
            tgt2,
            tgt3,
            closer_than_farthest,
        );
        match verdict {
            verified_dht::WALK_ENQUEUE_PUSHED => {
                self.visited_nodes.insert(peer.node_id);
                self.visited_prefixes.insert(peer.prefix);
                self.walks[walk_idx].frontier.push(peer);
                debug_assert_eq!(self.visited_nodes.len(), self.machine.visited_nodes_len());
                debug_assert_eq!(
                    self.visited_prefixes.len(),
                    self.machine.visited_prefixes_len()
                );
                debug_assert!(self.walks[walk_idx].frontier.len() <= MAX_WALK_FRONTIER);
                Ok(true)
            }
            verified_dht::WALK_ENQUEUE_REPLACED_FARTHEST => {
                self.visited_nodes.insert(peer.node_id);
                self.visited_prefixes.insert(peer.prefix);
                if let Some(idx) = farthest_idx {
                    self.walks[walk_idx].frontier[idx] = peer;
                }
                debug_assert_eq!(self.visited_nodes.len(), self.machine.visited_nodes_len());
                debug_assert_eq!(
                    self.visited_prefixes.len(),
                    self.machine.visited_prefixes_len()
                );
                debug_assert_eq!(self.walks[walk_idx].frontier.len(), MAX_WALK_FRONTIER);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Claim `(peer.node_id, peer.prefix)` globally for walk branch `walk_idx` (`0..3`),
    /// enforcing `visited_nodes <= 512`, `visited_prefixes <= 512`, and `frontier <= 64`
    /// (replacing the farthest XOR entry if full and `peer` is strictly closer to `target`).
    pub fn try_enqueue_for_walk(&mut self, walk_idx: usize, peer: PeerContact) -> Result<bool, DhtError> {
        self.try_enqueue_internal(walk_idx, peer, None)
    }

    /// Enqueue a candidate returned by `queried_hop`, enforcing strict 256-bit Lyapunov XOR
    /// distance descent (`peer ^ target < queried_hop ^ target`) in addition to disjointness
    /// and all bounded frontier/visited capacities.
    pub fn try_enqueue_closer_hop_for_walk(
        &mut self,
        walk_idx: usize,
        queried_hop: &NodeId,
        peer: PeerContact,
    ) -> Result<bool, DhtError> {
        self.try_enqueue_internal(walk_idx, peer, Some(queried_hop))
    }

    /// Compute the Verus-proven `(ceil(log2(N)), hops * alpha)` lookup round and RPC budgets.
    #[must_use]
    pub fn recommended_lookup_budget(estimated_nodes: u64) -> (u64, u64) {
        if estimated_nodes == verified_dht::MILLION_NODES {
            let (hops, rpcs) = verified_dht::kademlia_ceil_log2_and_rpcs_exec(
                verified_dht::MILLION_NODES,
                verified_dht::KADEMLIA_ALPHA,
            );
            debug_assert_eq!(hops, verified_dht::MILLION_NODE_MAX_HOPS);
            debug_assert_eq!(rpcs, verified_dht::MILLION_NODE_MAX_RPCS);
            (hops, rpcs)
        } else if estimated_nodes == verified_dht::BILLION_NODES {
            let (hops, rpcs) = verified_dht::kademlia_ceil_log2_and_rpcs_exec(
                verified_dht::BILLION_NODES,
                verified_dht::KADEMLIA_ALPHA,
            );
            debug_assert_eq!(hops, verified_dht::BILLION_NODE_MAX_HOPS);
            debug_assert_eq!(rpcs, verified_dht::BILLION_NODE_MAX_RPCS);
            (hops, rpcs)
        } else {
            let bounded = estimated_nodes.clamp(1, verified_dht::BILLION_NODES);
            verified_dht::kademlia_ceil_log2_and_rpcs_exec(bounded, ALPHA as u64)
        }
    }
    /// Return the global set of visited nodes across all 3 walks (`<= 512`).
    #[must_use]
    pub fn visited_nodes(&self) -> &HashSet<NodeId> { &self.visited_nodes }
    /// Return the global set of visited `/24`/`/48` prefixes across all 3 walks (`<= 512`).
    #[must_use]
    pub fn visited_prefixes(&self) -> &HashSet<SubnetPrefix> { &self.visited_prefixes }
    /// Return the current frontier slice for `walk_idx` (`0..3`, length `<= 64`).
    #[must_use]
    pub fn walk_frontier(&self, walk_idx: usize) -> &[PeerContact] {
        self.walks.get(walk_idx).map_or(&[], |b| &b.frontier)
    }
    /// Derive whether walk branch `walk_idx` (`0..3`) is currently stalled purely from
    /// its frontier (`frontier.is_empty()`), without any permanently latched boolean.
    #[must_use]
    pub fn is_walk_stalled(&self, walk_idx: usize) -> bool {
        self.walks
            .get(walk_idx)
            .is_none_or(|branch| branch.frontier.is_empty())
    }
    /// Execute iterative `d = 3` disjoint walks up to `max_rounds` (`<= 30`) using `query_fn`,
    /// gated at every RPC emission by [`verified_dht::VerifiedDisjointWalkMachine::try_emit_walk_rpc`].
    pub fn run_iterative_lookup<F>(mut self, max_rounds: usize, mut query_fn: F) -> DisjointLookupResult
    where
        F: FnMut(&PeerContact, &NodeId) -> LookupResponse,
    {
        let (recommended_hops, _) = Self::recommended_lookup_budget(self.visited_nodes.len() as u64);
        let raw_rounds = if max_rounds == 0 {
            recommended_hops.max(1) as usize
        } else {
            max_rounds
        };
        let rounds = raw_rounds.min(MAX_WALK_PATH_LEN);
        let round_rpc_cap = (rounds * D_DISJOINT_WALKS).min(usize::from(MAX_WALK_RPC_BUDGET)) as u16;
        self.machine.clamp_rpc_budget(round_rpc_cap);

        for _round in 0..rounds {
            if self.machine.remaining_rpc_budget() == 0 || self.machine.is_converged() {
                break;
            }
            let mut any_progressed = false;
            for w in 0..D_DISJOINT_WALKS {
                if !self.machine.try_emit_walk_rpc(w) {
                    continue;
                }
                let hop = pop_min_gibbs_boltzmann_frontier(&mut self.walks[w].frontier, &self.target);
                let hop_id = hop.node_id;
                self.walks[w].queried_path.push(hop.clone());
                debug_assert!(self.walks[w].queried_path.len() <= MAX_WALK_PATH_LEN);
                any_progressed = true;
                let resp = query_fn(&hop, &self.target);
                if resp.responsive {
                    self.responsive_found.push(hop);
                    if self.found_ticket_bytes.is_none()
                        && let Some(t) = resp.ticket_bytes
                    {
                        self.found_ticket_bytes = Some(t);
                    }
                    for cand in resp.closer_peers {
                        let _ = self.try_enqueue_closer_hop_for_walk(w, &hop_id, cand);
                    }
                }
            }
            if !any_progressed {
                self.machine.mark_converged();
                break;
            }
        }
        self.machine.mark_converged();
        let target = self.target;
        self.responsive_found.sort_by(|a, b| {
            a.node_id.xor_distance(&target).cmp(&b.node_id.xor_distance(&target))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        self.responsive_found.truncate(K_BUCKET);
        let [w0, w1, w2] = self.walks;
        DisjointLookupResult {
            target,
            closest_peers: self.responsive_found,
            walk_paths: [w0.queried_path, w1.queried_path, w2.queried_path],
            found_ticket_bytes: self.found_ticket_bytes,
        }
    }
}

#[must_use]
fn find_farthest_frontier_index(frontier: &[PeerContact], target: &NodeId) -> Option<usize> {
    frontier
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| {
            a.node_id
                .xor_distance(target)
                .cmp(&b.node_id.xor_distance(target))
                .then_with(|| a.node_id.cmp(&b.node_id))
        })
        .map(|(idx, _)| idx)
}

#[must_use]
fn gibbs_boltzmann_routing_potential(peer: &PeerContact, target: &NodeId) -> (u64, XorDistance) {
    let xor = peer.node_id.xor_distance(target);
    let liveness_barrier: u64 = if peer.is_live { 0 } else { 257 * 1_024 };
    if xor.0 == [0u8; NODE_ID_LEN] { return (liveness_barrier, xor); }
    let lz = leading_zeros_256(&xor.0);
    let shell_bits = 256u64 - u64::from(lz);
    let lead_bit_idx = usize::from(lz);
    let mut mantissa_q8 = 0u64;
    for k in 0..8usize {
        let bit_pos = lead_bit_idx + 1 + k;
        let bit = if bit_pos < 256 { u64::from((xor.0[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1) } else { 0 };
        mantissa_q8 = (mantissa_q8 << 1) | bit;
    }
    let e_xor_q10 = (shell_bits << 10) | (mantissa_q8 << 2);
    let sybil_bonus_q10 = match peer.latest_heartbeat {
        Some(ref hb)
            if hb.node_id == peer.node_id && compute_sybil_work_hash(
                    &hb.node_id,
                    hb.epoch_h,
                    &hb.neighbor_merkle_root,
                    hb.nonce,
                ) == hb.work_hash =>
        {
            let pow_lz = u64::from(leading_zeros_256(&hb.work_hash).min(48));
            (192 + pow_lz * 12).min(640)
        }
        _ => 0,
    };
    let tenure_secs = peer.last_seen_secs.saturating_sub(peer.first_seen_secs);
    let tenure_bits = if tenure_secs == 0 { 0 } else { u64::from(64 - tenure_secs.leading_zeros()) };
    let tenure_bonus_q10 = (tenure_bits * 16).min(256);
    let conductance_q10 = (sybil_bonus_q10 + tenure_bonus_q10).min(896);
    let potential_q10 = liveness_barrier + e_xor_q10.saturating_sub(conductance_q10).max(1);
    (potential_q10, xor)
}

fn pop_min_gibbs_boltzmann_frontier(frontier: &mut Vec<PeerContact>, target: &NodeId) -> PeerContact {
    debug_assert!(!frontier.is_empty());
    let mut best_idx = 0usize;
    let mut best_potential = gibbs_boltzmann_routing_potential(&frontier[0], target).0;
    for (idx, cand) in frontier.iter().enumerate().skip(1) {
        let potential = gibbs_boltzmann_routing_potential(cand, target).0;
        if potential < best_potential
            || (potential == best_potential && cand.node_id.xor_strictly_closer(&frontier[best_idx].node_id, target))
        {
            best_idx = idx;
            best_potential = potential;
        }
    }
    frontier.remove(best_idx)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_gibbs_boltzmann_frontier_prefers_closer_xor() {
        let target = NodeId([0xAAu8; NODE_ID_LEN]);
        let mut far_bytes = target.0;
        far_bytes[0] ^= 0xFF;
        let mut close_bytes = target.0;
        close_bytes[3] ^= 0x04;
        let far = PeerContact::new(NodeId(far_bytes), SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 10)), 7000), 1_000);
        let close = PeerContact::new(NodeId(close_bytes), SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 2, 10)), 7000), 1_000);
        let mut frontier = vec![far, close.clone()];
        let picked = pop_min_gibbs_boltzmann_frontier(&mut frontier, &target);
        assert_eq!(picked.node_id, close.node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disjoint_walk_stall_derives_purely_from_frontier_and_recovers_on_enqueue() {
        let target = NodeId([0x77u8; NODE_ID_LEN]);
        let seed0 = PeerContact::new(
            NodeId([0x11u8; NODE_ID_LEN]),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 1)), 7000),
            1_000,
        );
        // Seed only walk 0 initially: walks 1 and 2 start with empty frontiers.
        let mut coord = DisjointLookupCoordinator::new(target, vec![seed0]);
        assert!(!coord.is_walk_stalled(0));
        assert!(coord.is_walk_stalled(1));
        assert!(coord.is_walk_stalled(2));

        // Enqueueing a late contact into walk 1 immediately un-stalls walk 1 (SM-37).
        let late_seed1 = PeerContact::new(
            NodeId([0x22u8; NODE_ID_LEN]),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 7000),
            1_005,
        );
        assert!(coord.try_enqueue_for_walk(1, late_seed1.clone()).unwrap());
        assert!(!coord.is_walk_stalled(1));

        let res = coord.run_iterative_lookup(3, |_peer, _| LookupResponse {
            closer_peers: Vec::new(),
            ticket_bytes: None,
            responsive: true,
        });
        assert_eq!(res.walk_paths[0].len(), 1);
        assert_eq!(res.walk_paths[1], vec![late_seed1]);
        assert!(res.walk_paths[2].is_empty());
    }
}
