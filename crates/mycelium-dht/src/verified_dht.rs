// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Production Mealy Machines & Kernels (`mycelium-dht::verified_dht`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::verus as verus_ghost_block;

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_ghost_block {
    ($($tt:tt)*) => {};
}

macro_rules! dual_consts {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const $name:ident : $ty:ty = $val:expr ;
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis const $name : $ty = $val ;
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const $name : $ty = $val ;
        )*
    };
}

macro_rules! dual_linear_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $(
                    $(#[$fmeta:meta])*
                    $fname:ident : $fty:ty
                ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis struct $name {
                    $(
                        $(#[$fmeta])*
                        $fname : $fty,
                    )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis struct $name {
                $(
                    $(#[$fmeta])*
                    $fname : $fty,
                )*
            }
        )*
    };
}

macro_rules! dual_verified {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
                $( proof [ $($pf:tt)* ] )?
                $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures $($ens)+
                {
                    $( proof { $($pf)* } )?
                    $body
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
        )*
    };
}

macro_rules! dual_impl_verified {
    (
        impl const $ty:ty {
            $(
                $(#[$meta:meta])*
                $vis:vis const fn $name:ident ( $($args:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
                    requires [ $($req:tt)* ]
                    ensures [ $($ens:tt)+ ]
                    $( proof [ $($pf:tt)* ] )?
                $body:block
            )*
        }
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            impl $ty {
                $(
                    $(#[$meta])*
                    $vis fn $name ( $($args)* ) -> ( $ret_name : $ret_ty )
                        requires $($req)* true,
                        ensures $($ens)+
                    {
                        $( proof { $($pf)* } )?
                        $body
                    }
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $(
                #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
                $(#[$meta])*
                $vis const fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
    (
        impl $ty:ty {
            $(
                $(#[$meta:meta])*
                $vis:vis fn $name:ident ( $($args:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
                    requires [ $($req:tt)* ]
                    ensures [ $($ens:tt)+ ]
                    $( proof [ $($pf:tt)* ] )?
                $body:block
            )*
        }
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            impl $ty {
                $(
                    $(#[$meta])*
                    $vis fn $name ( $($args)* ) -> ( $ret_name : $ret_ty )
                        requires $($req)* true,
                        ensures $($ens)+
                    {
                        $( proof { $($pf)* } )?
                        $body
                    }
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $(
                #[allow(clippy::manual_range_contains, clippy::manual_clamp, clippy::implicit_saturating_sub)]
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// Number of contacts per S/Kademlia `k`-bucket (`k = 16`).
    pub const K_BUCKET: usize = 16;
    /// Number of `k`-buckets in the 256-bit routing table (`256`).
    pub const NUM_BUCKETS: usize = 256;
    /// Maximum total peers across all 256 `k`-buckets (`256 * 16 = 4,096`).
    pub const MAX_ROUTING_TABLE_PEERS: usize = 4_096;
    /// Maximum peers admitted from the same `/24` or `/48` prefix in one bucket (`1`).
    pub const MAX_PER_PREFIX_PER_BUCKET: usize = 1;
    /// Maximum peers admitted from the same `/24` or `/48` prefix globally (`2`).
    pub const MAX_PER_PREFIX_GLOBAL: usize = 2;
    /// Maximum serialized size of a single `EncryptedPeerTicket` (`24 KiB`).
    pub const MAX_TICKET_BYTES: usize = 24 * 1024;
    /// Maximum aggregate RAM/disk bytes held by `BoundedTicketStore` (`64 MiB`).
    pub const MAX_TICKET_STORE_BYTES: usize = 64 * 1024 * 1024;
    /// Maximum DHT ticket serving bandwidth (`16 KiB/s`).
    pub const MAX_DHT_BANDWIDTH_BPS: usize = 16 * 1024;
    /// Number of strictly node- and prefix-disjoint parallel lookup walks (`d = 3`).
    pub const D_DISJOINT_WALKS: usize = 3;
    /// Hard capacity bound on `DisjointLookupCoordinator::visited_nodes` (`512`).
    pub const MAX_WALK_VISITED_NODES: usize = 512;
    /// Hard capacity bound on `DisjointLookupCoordinator::visited_prefixes` (`512`).
    pub const MAX_WALK_VISITED_PREFIXES: usize = 512;
    /// Hard capacity bound on each `WalkBranch::frontier` (`64`, retaining closest XOR distance entries).
    pub const MAX_WALK_FRONTIER: usize = 64;
    /// Hard capacity bound on each `WalkBranch::queried_path` (`30`).
    pub const MAX_WALK_PATH_LEN: usize = 30;
    /// Hard passivity ceiling on total RPC emissions per `DisjointLookupCoordinator` (`90`).
    pub const MAX_WALK_RPC_BUDGET: u16 = 90;
    /// Quorum-VRF epoch duration (`24 hours = 86,400` s).
    pub const QUORUM_EPOCH_SECS: u64 = 24 * 3_600;
    /// Number of top pre-trusted peers required to form the Quorum-VRF beacon (`8`).
    pub const QUORUM_TOP_PEERS: usize = 8;
    /// Minimum continuous uptime required for fallback root eligibility (`72 hours = 259,200` s).
    pub const MIN_ROOT_UPTIME_SECS: u64 = 72 * 3_600;
    /// Iterative lookup concurrency parameter (`alpha = 3`).
    pub const KADEMLIA_ALPHA: u64 = 3;
    /// 1 million nodes scale benchmark constant.
    pub const MILLION_NODES: u64 = 1_000_000;
    /// 1 billion nodes scale benchmark constant.
    pub const BILLION_NODES: u64 = 1_000_000_000;
    /// Logarithmic hop budget at 1 million nodes (`ceil(log2(1,000,000)) = 20`).
    pub const MILLION_NODE_MAX_HOPS: u64 = 20;
    /// Total RPC budget at 1 million nodes (`20 * 3 = 60`).
    pub const MILLION_NODE_MAX_RPCS: u64 = 60;
    /// Logarithmic hop budget at 1 billion nodes (`ceil(log2(1,000,000,000)) = 30`).
    pub const BILLION_NODE_MAX_HOPS: u64 = 30;
    /// Total RPC budget at 1 billion nodes (`30 * 3 = 90`).
    pub const BILLION_NODE_MAX_RPCS: u64 = 90;
    /// Total fixed wire size of the inner Suite `0x03` sealed wake (`1,728` B).
    pub const SUITE03_SEALED_WAKE_LEN: usize = 1_728;
    /// Bucket admission verdict: incumbent peer already in bucket.
    pub const BUCKET_ADMIT_INCUMBENT: u8 = 0;
    /// Bucket admission verdict: rejected by `/24`/`/48` prefix cap.
    pub const BUCKET_ADMIT_REJECT_PREFIX: u8 = 1;
    /// Bucket admission verdict: rejected because bucket is full (`16`) preferring incumbent.
    pub const BUCKET_ADMIT_REJECT_FULL: u8 = 2;
    /// Bucket admission verdict: peer admitted.
    pub const BUCKET_ADMIT_OK: u8 = 3;
    /// Disjoint walk frontier admission verdict: rejected (visited, full cap, or non-closer XOR).
    pub const WALK_ENQUEUE_REJECTED: u8 = 0;
    /// Disjoint walk frontier admission verdict: pushed into non-full frontier (`<= 64`).
    pub const WALK_ENQUEUE_PUSHED: u8 = 1;
    /// Disjoint walk frontier admission verdict: replaced farthest frontier entry with strictly closer XOR entry (`== 64`).
    pub const WALK_ENQUEUE_REPLACED_FARTHEST: u8 = 2;
    /// Ticket validity code: valid and unexpired.
    pub const TICKET_TIME_VALID: u8 = 0;
    /// Ticket validity code: expired (`now_secs > expires_at`).
    pub const TICKET_TIME_EXPIRED: u8 = 1;
    /// Ticket validity code: invalid (`expires_at < issued_at`).
    pub const TICKET_TIME_INVERTED: u8 = 2;
    /// Ticket lease join-semilattice verdict: insert fresh lease (no live incumbent).
    pub const TICKET_JOIN_INSERT_FRESH: u8 = 0;
    /// Ticket lease join-semilattice verdict: replace live incumbent from same root with strictly newer HLC lease.
    pub const TICKET_JOIN_REPLACE_NEWER: u8 = 1;
    /// Ticket lease join-semilattice verdict: stale or duplicate lease from same root absorbed with zero byte-delta.
    pub const TICKET_JOIN_ABSORB_ZERO_DELTA: u8 = 2;
    /// Ticket lease join-semilattice verdict: rejected due to signer root mismatch against live incumbent.
    pub const TICKET_JOIN_REJECT_ROOT_MISMATCH: u8 = 3;
}

dual_linear_structs! {
    /// Linear S/Kademlia PoW witness proving a `NodeId` satisfies its key-bound derivation
    /// and static (`c1`) + dynamic (`c2`) leading-zero difficulty thresholds.
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedPoWNodeIdWitness {
        c1_lz: u16,
        req_c1: u8,
        c2_lz: u16,
        req_c2: u8,
    }

    /// Single-AST Mealy machine driving `DisjointLookupCoordinator` bounded sets
    /// (`visited_nodes <= 512`, `visited_prefixes <= 512`, `frontier <= 64`, `queried_path <= 30`),
    /// passivity potential `Φ = remaining_rpc_budget <= 90`, and strict 256-bit Lyapunov XOR descent.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedDisjointWalkMachine {
        visited_nodes_len: usize,
        visited_prefixes_len: usize,
        f0_len: usize,
        f1_len: usize,
        f2_len: usize,
        p0_len: usize,
        p1_len: usize,
        p2_len: usize,
        remaining_rpc_budget: u16,
        converged: bool,
    }

    /// Single-AST Mealy machine driving `RoutingTable` (`256 x 16`, `<= 1` prefix/bucket,
    /// `<= 2` prefix global, `VerifiedPoWNodeIdWitness` admission).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedKademliaTableMachine {
        total_peers: usize,
    }

    /// Single-AST Mealy machine driving `BoundedTicketStore` (`<= 24 KiB`/ticket,
    /// `<= 64 MiB` total, `(same_root, hlc)` join-semilattice with zero-delta absorption).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VerifiedTicketStoreMachine {
        max_total_bytes: usize,
        max_ticket_bytes: usize,
        total_bytes: usize,
        entry_count: usize,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn lyapunov_xor_potential_spec(node_id: u64, target_id: u64) -> nat {
        (node_id ^ target_id) as nat
    }

    pub open spec fn spec_p64() -> nat {
        0x1_0000_0000_0000_0000nat
    }

    /// Exact 256-bit unsigned big-endian XOR potential `0 <= V(node, target) < 2^256`.
    pub open spec fn spec_xor_potential_256(
        n0: u64,
        n1: u64,
        n2: u64,
        n3: u64,
        t0: u64,
        t1: u64,
        t2: u64,
        t3: u64,
    ) -> nat {
        let p = spec_p64();
        ((((n0 ^ t0) as nat) * p + ((n1 ^ t1) as nat)) * p + ((n2 ^ t2) as nat)) * p + ((n3 ^ t3) as nat)
    }

    proof fn lemma_xor_potential_256_lexicographic(
        cur0: u64,
        cur1: u64,
        cur2: u64,
        cur3: u64,
        cand0: u64,
        cand1: u64,
        cand2: u64,
        cand3: u64,
        t0: u64,
        t1: u64,
        t2: u64,
        t3: u64,
    )
        ensures
            ({
                let a0 = (cand0 ^ t0) as nat;
                let a1 = (cand1 ^ t1) as nat;
                let a2 = (cand2 ^ t2) as nat;
                let a3 = (cand3 ^ t3) as nat;
                let b0 = (cur0 ^ t0) as nat;
                let b1 = (cur1 ^ t1) as nat;
                let b2 = (cur2 ^ t2) as nat;
                let b3 = (cur3 ^ t3) as nat;
                let lex_lt = (a0 < b0)
                    || (a0 == b0 && a1 < b1)
                    || (a0 == b0 && a1 == b1 && a2 < b2)
                    || (a0 == b0 && a1 == b1 && a2 == b2 && a3 < b3);
                lex_lt <==> (
                    spec_xor_potential_256(cand0, cand1, cand2, cand3, t0, t1, t2, t3)
                    < spec_xor_potential_256(cur0, cur1, cur2, cur3, t0, t1, t2, t3)
                )
            }),
    {
        let p: nat = 0x1_0000_0000_0000_0000nat;
        let a0 = (cand0 ^ t0) as nat;
        let a1 = (cand1 ^ t1) as nat;
        let a2 = (cand2 ^ t2) as nat;
        let a3 = (cand3 ^ t3) as nat;
        let b0 = (cur0 ^ t0) as nat;
        let b1 = (cur1 ^ t1) as nat;
        let b2 = (cur2 ^ t2) as nat;
        let b3 = (cur3 ^ t3) as nat;
        assert(a0 < p && a1 < p && a2 < p && a3 < p);
        assert(b0 < p && b1 < p && b2 < p && b3 < p);
        let tail_a2 = a2 * p + a3;
        let tail_b2 = b2 * p + b3;
        assert(tail_a2 < p * p);
        assert(tail_b2 < p * p);
        let tail_a1 = a1 * p * p + tail_a2;
        let tail_b1 = b1 * p * p + tail_b2;
        assert(tail_a1 < p * p * p);
        assert(tail_b1 < p * p * p);
        assert(spec_xor_potential_256(cand0, cand1, cand2, cand3, t0, t1, t2, t3) == a0 * p * p * p + tail_a1);
        assert(spec_xor_potential_256(cur0, cur1, cur2, cur3, t0, t1, t2, t3) == b0 * p * p * p + tail_b1);
    }

    pub open spec fn is_lyapunov_descent_trajectory_spec(traj: Seq<u64>, target_id: u64) -> bool {
        forall|k: int|
            0 <= k < traj.len() - 1 ==> lyapunov_xor_potential_spec(traj[k + 1], target_id)
                < lyapunov_xor_potential_spec(#[trigger] traj[k], target_id)
    }

    pub proof fn lemma_lyapunov_trajectory_irrotational_and_terminating(
        traj: Seq<u64>,
        target_id: u64,
        i: int,
        j: int,
    )
        requires
            is_lyapunov_descent_trajectory_spec(traj, target_id),
            0 <= i < j < traj.len(),
        ensures
            lyapunov_xor_potential_spec(traj[j], target_id) + ((j - i) as nat)
                <= lyapunov_xor_potential_spec(traj[i], target_id),
            lyapunov_xor_potential_spec(traj[j], target_id)
                < lyapunov_xor_potential_spec(traj[i], target_id),
            traj[i] != traj[j],
        decreases j - i,
    {
        if j == i + 1 {
            let _ = traj[i];
            assert(lyapunov_xor_potential_spec(traj[i + 1], target_id)
                < lyapunov_xor_potential_spec(traj[i], target_id));
        } else {
            lemma_lyapunov_trajectory_irrotational_and_terminating(traj, target_id, i, j - 1);
            let _ = traj[j - 1];
            assert(lyapunov_xor_potential_spec(traj[j], target_id)
                < lyapunov_xor_potential_spec(traj[j - 1], target_id));
        }
    }

    pub open spec fn pow2_spec(exp: nat) -> nat
        decreases exp,
    {
        if exp == 0nat { 1nat } else { 2nat * pow2_spec((exp - 1) as nat) }
    }

    pub open spec fn xor_halving_after_hops_spec(initial_xor_rank: nat, hops: nat) -> nat
        decreases hops,
    {
        if hops == 0nat {
            initial_xor_rank
        } else {
            xor_halving_after_hops_spec(initial_xor_rank / 2nat, (hops - 1) as nat)
        }
    }

    pub proof fn lemma_pow2_million_and_billion_brackets()
        ensures
            pow2_spec(19nat) == 524_288nat,
            pow2_spec(20nat) == 1_048_576nat,
            pow2_spec(19nat) < (MILLION_NODES as nat) && (MILLION_NODES as nat) < pow2_spec(20nat),
            pow2_spec(29nat) == 536_870_912nat,
            pow2_spec(30nat) == 1_073_741_824nat,
            pow2_spec(29nat) < (BILLION_NODES as nat) && (BILLION_NODES as nat) < pow2_spec(30nat),
    {
        assert(pow2_spec(19nat) == 524_288nat) by (compute);
        assert(pow2_spec(20nat) == 1_048_576nat) by (compute);
        assert(pow2_spec(29nat) == 536_870_912nat) by (compute);
        assert(pow2_spec(30nat) == 1_073_741_824nat) by (compute);
    }

    pub proof fn lemma_kademlia_xor_halving_reaches_zero_inductive(initial_xor_rank: nat, hops: nat)
        requires initial_xor_rank < pow2_spec(hops),
        ensures xor_halving_after_hops_spec(initial_xor_rank, hops) == 0nat,
        decreases hops,
    {
        if hops == 0nat {
            assert(pow2_spec(0nat) == 1nat);
        } else {
            let p = pow2_spec((hops - 1) as nat);
            assert(pow2_spec(hops) == 2nat * p);
            assert(initial_xor_rank / 2nat < p) by (nonlinear_arith)
                requires initial_xor_rank < 2nat * p;
            lemma_kademlia_xor_halving_reaches_zero_inductive(initial_xor_rank / 2nat, (hops - 1) as nat);
        }
    }

    pub proof fn theorem8_logarithmic_kademlia_routing_stretch(
        million_target_rank: nat,
        billion_target_rank: nat,
    )
        requires
            million_target_rank < (MILLION_NODES as nat),
            billion_target_rank < (BILLION_NODES as nat),
        ensures
            pow2_spec(19nat) == 524_288nat && pow2_spec(20nat) == 1_048_576nat,
            pow2_spec(19nat) < (MILLION_NODES as nat) && (MILLION_NODES as nat) < pow2_spec(20nat),
            pow2_spec(29nat) == 536_870_912nat && pow2_spec(30nat) == 1_073_741_824nat,
            pow2_spec(29nat) < (BILLION_NODES as nat) && (BILLION_NODES as nat) < pow2_spec(30nat),
            xor_halving_after_hops_spec(million_target_rank, MILLION_NODE_MAX_HOPS as nat) == 0nat,
            (MILLION_NODE_MAX_HOPS as nat) * (KADEMLIA_ALPHA as nat) == (MILLION_NODE_MAX_RPCS as nat),
            xor_halving_after_hops_spec(billion_target_rank, BILLION_NODE_MAX_HOPS as nat) == 0nat,
            (BILLION_NODE_MAX_HOPS as nat) * (KADEMLIA_ALPHA as nat) == (BILLION_NODE_MAX_RPCS as nat),
    {
        lemma_pow2_million_and_billion_brackets();
        lemma_kademlia_xor_halving_reaches_zero_inductive(million_target_rank, 20nat);
        lemma_kademlia_xor_halving_reaches_zero_inductive(billion_target_rank, 30nat);
    }

    pub proof fn lemma_pow2_exact_table()
        ensures
            pow2_spec(0) == 1, pow2_spec(1) == 2, pow2_spec(2) == 4, pow2_spec(3) == 8,
            pow2_spec(4) == 16, pow2_spec(5) == 32, pow2_spec(6) == 64, pow2_spec(7) == 128,
            pow2_spec(8) == 256, pow2_spec(9) == 512, pow2_spec(10) == 1_024, pow2_spec(11) == 2_048,
            pow2_spec(12) == 4_096, pow2_spec(13) == 8_192, pow2_spec(14) == 16_384, pow2_spec(15) == 32_768,
            pow2_spec(16) == 65_536, pow2_spec(17) == 131_072, pow2_spec(18) == 262_144, pow2_spec(19) == 524_288,
            pow2_spec(20) == 1_048_576, pow2_spec(21) == 2_097_152, pow2_spec(22) == 4_194_304,
            pow2_spec(23) == 8_388_608, pow2_spec(24) == 16_777_216, pow2_spec(25) == 33_554_432,
            pow2_spec(26) == 67_108_864, pow2_spec(27) == 134_217_728, pow2_spec(28) == 268_435_456,
            pow2_spec(29) == 536_870_912, pow2_spec(30) == 1_073_741_824,
    {
        assert(pow2_spec(0) == 1) by (compute);
        assert(pow2_spec(5) == 32) by (compute);
        assert(pow2_spec(10) == 1_024) by (compute);
        assert(pow2_spec(15) == 32_768) by (compute);
        assert(pow2_spec(20) == 1_048_576) by (compute);
        assert(pow2_spec(25) == 33_554_432) by (compute);
        assert(pow2_spec(28) == 268_435_456) by (compute);
        assert(pow2_spec(30) == 1_073_741_824) by (compute);
    }

    /// Strict total order on `(hlc_hi, hlc_lo, digest_tag)` for same-root ticket lease join-semilattice.
    pub open spec fn spec_lease_strictly_newer(
        inc: (u64, u64, u64),
        cur: (u64, u64, u64),
    ) -> bool {
        inc.0 > cur.0
            || (inc.0 == cur.0 && inc.1 > cur.1)
            || (inc.0 == cur.0 && inc.1 == cur.1 && inc.2 > cur.2)
    }

    /// Join-semilattice operator `a ⊔ b` over same-root ticket leases.
    pub open spec fn spec_lease_join(
        a: (u64, u64, u64),
        b: (u64, u64, u64),
    ) -> (u64, u64, u64) {
        if spec_lease_strictly_newer(b, a) {
            b
        } else {
            a
        }
    }

    /// Algebraic proof that `spec_lease_join` forms a bounded join-semilattice
    /// (idempotent, commutative, associative) with zero-delta absorption on stale/duplicate leases.
    pub proof fn theorem_ticket_lease_join_semilattice(
        a: (u64, u64, u64),
        b: (u64, u64, u64),
        c: (u64, u64, u64),
    )
        ensures
            spec_lease_join(a, a) == a,
            spec_lease_join(a, b) == spec_lease_join(b, a),
            spec_lease_join(spec_lease_join(a, b), c) == spec_lease_join(a, spec_lease_join(b, c)),
            !spec_lease_strictly_newer(b, a) ==> spec_lease_join(a, b) == a,
    { }

    impl VerifiedPoWNodeIdWitness {
        pub closed spec fn spec_c1_lz(&self) -> u16 { self.c1_lz }
        pub closed spec fn spec_req_c1(&self) -> u8 { self.req_c1 }
        pub closed spec fn spec_c2_lz(&self) -> u16 { self.c2_lz }
        pub closed spec fn spec_req_c2(&self) -> u8 { self.req_c2 }

        pub open spec fn wf(&self) -> bool {
            self.spec_c1_lz() >= (self.spec_req_c1() as u16)
                && self.spec_c2_lz() >= (self.spec_req_c2() as u16)
        }
    }

    impl VerifiedDisjointWalkMachine {
        pub closed spec fn spec_visited_nodes_len(&self) -> usize { self.visited_nodes_len }
        pub closed spec fn spec_visited_prefixes_len(&self) -> usize { self.visited_prefixes_len }
        pub closed spec fn spec_frontier_len(&self, walk_idx: usize) -> usize {
            if walk_idx == 0 {
                self.f0_len
            } else if walk_idx == 1 {
                self.f1_len
            } else {
                self.f2_len
            }
        }
        pub closed spec fn spec_path_len(&self, walk_idx: usize) -> usize {
            if walk_idx == 0 {
                self.p0_len
            } else if walk_idx == 1 {
                self.p1_len
            } else {
                self.p2_len
            }
        }
        pub closed spec fn spec_remaining_rpc_budget(&self) -> u16 { self.remaining_rpc_budget }
        pub closed spec fn spec_converged(&self) -> bool { self.converged }

        /// Law I: Hard internal capacity bounds (`512` nodes, `512` prefixes, `64` frontier, `30` path, `<= 90` RPCs).
        pub open spec fn wf(&self) -> bool {
            self.spec_visited_nodes_len() <= MAX_WALK_VISITED_NODES
                && self.spec_visited_prefixes_len() <= MAX_WALK_VISITED_PREFIXES
                && self.spec_frontier_len(0) <= MAX_WALK_FRONTIER
                && self.spec_frontier_len(1) <= MAX_WALK_FRONTIER
                && self.spec_frontier_len(2) <= MAX_WALK_FRONTIER
                && self.spec_path_len(0) <= MAX_WALK_PATH_LEN
                && self.spec_path_len(1) <= MAX_WALK_PATH_LEN
                && self.spec_path_len(2) <= MAX_WALK_PATH_LEN
                && self.spec_remaining_rpc_budget() <= MAX_WALK_RPC_BUDGET
        }

        /// Law II: Passivity Lyapunov Potential `Φ = remaining_rpc_budget <= 90`.
        pub open spec fn phi(&self) -> nat {
            self.spec_remaining_rpc_budget() as nat
        }
    }

    impl VerifiedKademliaTableMachine {
        pub closed spec fn spec_total_peers(&self) -> usize { self.total_peers }

        /// Law I: Bounded 256 x 16 routing table capacity (`total_peers <= 4,096`).
        pub open spec fn wf(&self) -> bool {
            self.spec_total_peers() <= MAX_ROUTING_TABLE_PEERS
        }
    }

    impl VerifiedTicketStoreMachine {
        pub closed spec fn spec_max_total_bytes(&self) -> usize { self.max_total_bytes }
        pub closed spec fn spec_max_ticket_bytes(&self) -> usize { self.max_ticket_bytes }
        pub closed spec fn spec_total_bytes(&self) -> usize { self.total_bytes }
        pub closed spec fn spec_entry_count(&self) -> usize { self.entry_count }

        /// Law I: Bounded per-ticket (`<= 24 KiB`) and aggregate (`<= 64 MiB`) store capacity.
        pub open spec fn wf(&self) -> bool {
            self.spec_max_total_bytes() <= MAX_TICKET_STORE_BYTES
                && self.spec_max_ticket_bytes() <= MAX_TICKET_BYTES
                && self.spec_total_bytes() <= self.spec_max_total_bytes()
        }
    }
} // verus!

dual_verified! {
    /// Verify S/Kademlia or SybilControl leading-zero difficulty `leading_zeros >= required_bits`.
    #[inline]
    #[must_use]
    pub fn skad_meets_difficulty(leading_zeros: u16, required_bits: u8) -> (ok: bool)
        requires []
        ensures [ ok <==> (leading_zeros >= (required_bits as u16)) ]
    {
        leading_zeros >= (required_bits as u16)
    }

    /// Map leading-zero count `lz` (`0..=256`) of `self ^ other` to its 256-bucket index (`0..256`).
    #[inline]
    #[must_use]
    pub fn skad_bucket_index_from_lz(lz: u16) -> (idx: Option<usize>)
        requires []
        ensures [
            match idx {
                Some(b) => lz < 256 && b == 255usize - (lz as usize) && b < NUM_BUCKETS,
                None => lz >= 256,
            }
        ]
    {
        if lz >= 256 {
            None
        } else {
            Some(255usize - (lz as usize))
        }
    }

    /// Evaluate S/Kademlia `k`-bucket admission enforcing `K = 16`, `<= 1` per prefix per bucket, and `<= 2` global.
    #[inline]
    #[must_use]
    pub fn skad_can_admit_to_bucket(
        bucket_len: usize,
        already_in_bucket: bool,
        bucket_prefix_count: usize,
        global_prefix_count: usize,
    ) -> (outcome: u8)
        requires []
        ensures [
            already_in_bucket ==> outcome == BUCKET_ADMIT_INCUMBENT,
            (!already_in_bucket && (bucket_prefix_count >= MAX_PER_PREFIX_PER_BUCKET
                || global_prefix_count >= MAX_PER_PREFIX_GLOBAL)) ==> outcome == BUCKET_ADMIT_REJECT_PREFIX,
            (!already_in_bucket && bucket_prefix_count < MAX_PER_PREFIX_PER_BUCKET
                && global_prefix_count < MAX_PER_PREFIX_GLOBAL && bucket_len >= K_BUCKET)
                ==> outcome == BUCKET_ADMIT_REJECT_FULL,
            (!already_in_bucket
                && bucket_prefix_count < MAX_PER_PREFIX_PER_BUCKET
                && global_prefix_count < MAX_PER_PREFIX_GLOBAL
                && bucket_len < K_BUCKET) <==> outcome == BUCKET_ADMIT_OK,
        ]
    {
        if already_in_bucket {
            BUCKET_ADMIT_INCUMBENT
        } else if bucket_prefix_count >= MAX_PER_PREFIX_PER_BUCKET
            || global_prefix_count >= MAX_PER_PREFIX_GLOBAL
        {
            BUCKET_ADMIT_REJECT_PREFIX
        } else if bucket_len >= K_BUCKET {
            BUCKET_ADMIT_REJECT_FULL
        } else {
            BUCKET_ADMIT_OK
        }
    }

    /// Enforce `d = 3` strictly node- and prefix-disjoint walk admission.
    #[inline]
    #[must_use]
    pub fn disjoint_walk_can_step(
        walk_idx: usize,
        node_visited: bool,
        prefix_visited: bool,
    ) -> (admit: bool)
        requires []
        ensures [
            admit <==> (walk_idx < D_DISJOINT_WALKS && !node_visited && !prefix_visited)
        ]
    {
        walk_idx < D_DISJOINT_WALKS && !node_visited && !prefix_visited
    }

    /// Strict 64-bit limb Lyapunov XOR descent hop check.
    #[inline]
    #[must_use]
    pub fn lyapunov_descent_hop_exec(
        current_node: u64,
        next_candidate: u64,
        target_id: u64,
    ) -> (accepted: bool)
        requires []
        ensures [
            accepted == (lyapunov_xor_potential_spec(next_candidate, target_id)
                < lyapunov_xor_potential_spec(current_node, target_id)),
            (current_node == target_id) ==> !accepted,
        ]
        proof [
            assert((target_id ^ target_id) == 0u64) by (bit_vector);
        ]
    {
        (next_candidate ^ target_id) < (current_node ^ target_id)
    }

    /// Law IV: Exact 256-bit strict Lyapunov XOR distance descent across four big-endian `u64` limbs.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    #[must_use]
    pub fn is_strict_xor_descent_256_exec(
        cur0: u64,
        cur1: u64,
        cur2: u64,
        cur3: u64,
        cand0: u64,
        cand1: u64,
        cand2: u64,
        cand3: u64,
        tgt0: u64,
        tgt1: u64,
        tgt2: u64,
        tgt3: u64,
    ) -> (accepted: bool)
        requires []
        ensures [
            accepted <==> (
                spec_xor_potential_256(cand0, cand1, cand2, cand3, tgt0, tgt1, tgt2, tgt3)
                < spec_xor_potential_256(cur0, cur1, cur2, cur3, tgt0, tgt1, tgt2, tgt3)
            )
        ]
        proof [
            lemma_xor_potential_256_lexicographic(
                cur0, cur1, cur2, cur3, cand0, cand1, cand2, cand3, tgt0, tgt1, tgt2, tgt3,
            );
        ]
    {
        let a0 = cand0 ^ tgt0;
        let b0 = cur0 ^ tgt0;
        if a0 != b0 {
            return lyapunov_descent_hop_exec(cur0, cand0, tgt0);
        }
        let a1 = cand1 ^ tgt1;
        let b1 = cur1 ^ tgt1;
        if a1 != b1 {
            return lyapunov_descent_hop_exec(cur1, cand1, tgt1);
        }
        let a2 = cand2 ^ tgt2;
        let b2 = cur2 ^ tgt2;
        if a2 != b2 {
            return lyapunov_descent_hop_exec(cur2, cand2, tgt2);
        }
        lyapunov_descent_hop_exec(cur3, cand3, tgt3)
    }

    /// Compute exact logarithmic Kademlia lookup bound `(ceil(log2(network_nodes)), hops * alpha)` up to `10^9` nodes.
    #[inline]
    #[must_use]
    pub fn kademlia_ceil_log2_and_rpcs_exec(
        network_nodes: u64,
        alpha: u64,
    ) -> (res: (u64, u64))
        requires [ 1u64 <= network_nodes && network_nodes <= BILLION_NODES, 1u64 <= alpha && alpha <= 16u64, ]
        ensures [
            res.0 <= 30u64,
            res.1 == res.0 * alpha,
            (network_nodes as nat) <= pow2_spec(res.0 as nat),
            res.0 > 0u64 ==> pow2_spec((res.0 - 1) as nat) < (network_nodes as nat),
            (network_nodes == MILLION_NODES && alpha == KADEMLIA_ALPHA) ==> (res.0 == 20u64 && res.1 == 60u64),
            (network_nodes == BILLION_NODES && alpha == KADEMLIA_ALPHA) ==> (res.0 == 30u64 && res.1 == 90u64),
        ]
        proof [
            lemma_pow2_exact_table();
        ]
    {
        let hops: u64 = if network_nodes <= 1 { 0 }
            else if network_nodes <= 2 { 1 }
            else if network_nodes <= 4 { 2 }
            else if network_nodes <= 8 { 3 }
            else if network_nodes <= 16 { 4 }
            else if network_nodes <= 32 { 5 }
            else if network_nodes <= 64 { 6 }
            else if network_nodes <= 128 { 7 }
            else if network_nodes <= 256 { 8 }
            else if network_nodes <= 512 { 9 }
            else if network_nodes <= 1_024 { 10 }
            else if network_nodes <= 2_048 { 11 }
            else if network_nodes <= 4_096 { 12 }
            else if network_nodes <= 8_192 { 13 }
            else if network_nodes <= 16_384 { 14 }
            else if network_nodes <= 32_768 { 15 }
            else if network_nodes <= 65_536 { 16 }
            else if network_nodes <= 131_072 { 17 }
            else if network_nodes <= 262_144 { 18 }
            else if network_nodes <= 524_288 { 19 }
            else if network_nodes <= 1_048_576 { 20 }
            else if network_nodes <= 2_097_152 { 21 }
            else if network_nodes <= 4_194_304 { 22 }
            else if network_nodes <= 8_388_608 { 23 }
            else if network_nodes <= 16_777_216 { 24 }
            else if network_nodes <= 33_554_432 { 25 }
            else if network_nodes <= 67_108_864 { 26 }
            else if network_nodes <= 134_217_728 { 27 }
            else if network_nodes <= 268_435_456 { 28 }
            else if network_nodes <= 536_870_912 { 29 }
            else { 30 };
        (hops, hops * alpha)
    }

    /// Compute the 24-hour Quorum-VRF epoch index `unix_secs / 86_400`.
    #[inline]
    #[must_use]
    pub fn quorum_epoch_24h_exec(unix_secs: u64) -> (epoch: u64)
        requires []
        ensures [ epoch == unix_secs / QUORUM_EPOCH_SECS ]
    {
        unix_secs / QUORUM_EPOCH_SECS
    }

    /// Enforce minimum `QUORUM_TOP_PEERS` (`8`) verified submissions for Quorum-VRF beacon formation.
    #[inline]
    #[must_use]
    pub fn quorum_has_sufficient_peers(count: usize) -> (ok: bool)
        requires []
        ensures [ ok <==> count >= QUORUM_TOP_PEERS ]
    {
        count >= QUORUM_TOP_PEERS
    }

    /// Enforce fallback root eligibility (`is_attested && uptime_secs >= 72 hours`).
    #[inline]
    #[must_use]
    pub fn quorum_candidate_eligible(is_attested: bool, uptime_secs: u64) -> (eligible: bool)
        requires []
        ensures [ eligible <==> (is_attested && uptime_secs >= MIN_ROOT_UPTIME_SECS) ]
    {
        is_attested && uptime_secs >= MIN_ROOT_UPTIME_SECS
    }

    /// Clamp custom ticket store `(max_total, max_ticket, max_bps)` below production hard caps.
    #[inline]
    #[must_use]
    pub fn ticket_store_clamp_limits(
        req_total: usize,
        req_ticket: usize,
        req_bps: usize,
    ) -> (clamped: (usize, usize, usize))
        requires []
        ensures [
            clamped.0 <= MAX_TICKET_STORE_BYTES,
            clamped.1 <= MAX_TICKET_BYTES,
            clamped.2 <= MAX_DHT_BANDWIDTH_BPS,
        ]
    {
        let total = if req_total <= MAX_TICKET_STORE_BYTES { req_total } else { MAX_TICKET_STORE_BYTES };
        let ticket = if req_ticket <= MAX_TICKET_BYTES { req_ticket } else { MAX_TICKET_BYTES };
        let bps = if req_bps <= MAX_DHT_BANDWIDTH_BPS { req_bps } else { MAX_DHT_BANDWIDTH_BPS };
        (total, ticket, bps)
    }

    /// Validate that a serialized ticket length respects both `max_ticket_bytes` and `24 KiB`.
    #[inline]
    #[must_use]
    pub fn ticket_size_within_cap(size_bytes: usize, max_ticket_bytes: usize) -> (ok: bool)
        requires [ max_ticket_bytes <= MAX_TICKET_BYTES, ]
        ensures [ ok <==> (size_bytes <= max_ticket_bytes && size_bytes <= MAX_TICKET_BYTES) ]
    {
        size_bytes <= max_ticket_bytes
    }

    /// Validate ticket `issued_at <= expires_at` and `now_secs <= expires_at`.
    #[inline]
    #[must_use]
    pub fn ticket_expiry_valid(issued_at: u64, expires_at: u64, now_secs: u64) -> (status: u8)
        requires []
        ensures [
            now_secs > expires_at ==> status == TICKET_TIME_EXPIRED,
            (now_secs <= expires_at && expires_at < issued_at) ==> status == TICKET_TIME_INVERTED,
            (now_secs <= expires_at && expires_at >= issued_at) ==> status == TICKET_TIME_VALID,
        ]
    {
        if now_secs > expires_at {
            TICKET_TIME_EXPIRED
        } else if expires_at < issued_at {
            TICKET_TIME_INVERTED
        } else {
            TICKET_TIME_VALID
        }
    }

    /// Determine whether inserting `new_bytes` into `total_bytes` requires eviction against `max_total_bytes`.
    #[inline]
    #[must_use]
    pub fn ticket_store_needs_eviction(
        total_bytes: usize,
        new_bytes: usize,
        max_total_bytes: usize,
    ) -> (evict: bool)
        requires [ total_bytes <= MAX_TICKET_STORE_BYTES, new_bytes <= MAX_TICKET_BYTES, ]
        ensures [ evict <==> (total_bytes + new_bytes > max_total_bytes) ]
    {
        total_bytes + new_bytes > max_total_bytes
    }

    /// Attempt to consume `requested_bytes` from `available_bytes` token bucket without underflow.
    #[inline]
    #[must_use]
    pub fn bandwidth_try_consume_exec(
        available_bytes: usize,
        requested_bytes: usize,
    ) -> (res: (bool, usize))
        requires []
        ensures [
            res.0 <==> (requested_bytes <= available_bytes),
            res.0 ==> res.1 == available_bytes - requested_bytes,
            !res.0 ==> res.1 == available_bytes,
        ]
    {
        if requested_bytes > available_bytes {
            (false, available_bytes)
        } else {
            (true, available_bytes - requested_bytes)
        }
    }

    /// Check whether a mobile wake digest entry is still within `ttl_secs` of `first_seen_secs`.
    #[inline]
    #[must_use]
    pub fn wake_ttl_not_expired(
        first_seen_secs: u64,
        now_secs: u64,
        ttl_secs: u64,
    ) -> (fresh: bool)
        requires []
        ensures [
            fresh <==> (now_secs < first_seen_secs || (now_secs - first_seen_secs) <= ttl_secs)
        ]
    {
        if now_secs < first_seen_secs {
            true
        } else {
            (now_secs - first_seen_secs) <= ttl_secs
        }
    }

    /// Clamp iOS wake deduplicator capacity to `>= 1`.
    #[inline]
    #[must_use]
    pub fn wake_dedup_capacity_clamp(requested_cap: usize) -> (cap: usize)
        requires []
        ensures [
            cap >= 1,
            requested_cap >= 1 ==> cap == requested_cap,
            requested_cap == 0 ==> cap == 1,
        ]
    {
        if requested_cap >= 1 { requested_cap } else { 1 }
    }

    /// Validate fixed wire length (`1,728` B) of an inner Suite `0x03` sealed wake envelope.
    #[inline]
    #[must_use]
    pub fn wake_envelope_len_valid(len: usize) -> (ok: bool)
        requires []
        ensures [ ok <==> len == SUITE03_SEALED_WAKE_LEN ]
    {
        len == SUITE03_SEALED_WAKE_LEN
    }
}

dual_impl_verified! {
    impl VerifiedPoWNodeIdWitness {
        /// Mint a linear [`VerifiedPoWNodeIdWitness`] iff `public_key` is non-empty, `node_id`
        /// matches its BLAKE3 commitment, and static (`c1`) + dynamic (`c2`) difficulties hold.
        #[inline]
        #[must_use]
        pub fn try_mint(
            pubkey_non_empty: bool,
            node_id_matches_derivation: bool,
            c1_lz: u16,
            req_c1: u8,
            c2_lz: u16,
            req_c2: u8,
        ) -> (res: Option<VerifiedPoWNodeIdWitness>)
            requires []
            ensures [
                res.is_some() <==> (
                    pubkey_non_empty
                    && node_id_matches_derivation
                    && c1_lz >= (req_c1 as u16)
                    && c2_lz >= (req_c2 as u16)
                ),
                match res {
                    Some(w) => w.wf()
                        && w.spec_req_c1() == req_c1
                        && w.spec_req_c2() == req_c2,
                    None => true,
                },
            ]
        {
            if pubkey_non_empty
                && node_id_matches_derivation
                && skad_meets_difficulty(c1_lz, req_c1)
                && skad_meets_difficulty(c2_lz, req_c2)
            {
                Some(VerifiedPoWNodeIdWitness {
                    c1_lz,
                    req_c1,
                    c2_lz,
                    req_c2,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl const VerifiedDisjointWalkMachine {
        /// Construct a fresh [`VerifiedDisjointWalkMachine`] with bounded RPC budget `<= 90`.
        #[inline]
        #[must_use]
        pub const fn new(initial_rpc_budget: u16) -> (res: VerifiedDisjointWalkMachine)
            requires []
            ensures [
                res.wf(),
                res.phi() <= MAX_WALK_RPC_BUDGET as nat,
                res.spec_visited_nodes_len() == 0,
                res.spec_visited_prefixes_len() == 0,
                res.spec_frontier_len(0) == 0,
                res.spec_frontier_len(1) == 0,
                res.spec_frontier_len(2) == 0,
                res.spec_path_len(0) == 0,
                res.spec_path_len(1) == 0,
                res.spec_path_len(2) == 0,
                !res.spec_converged(),
            ]
        {
            let budget = if initial_rpc_budget <= MAX_WALK_RPC_BUDGET {
                initial_rpc_budget
            } else {
                MAX_WALK_RPC_BUDGET
            };
            VerifiedDisjointWalkMachine {
                visited_nodes_len: 0,
                visited_prefixes_len: 0,
                f0_len: 0,
                f1_len: 0,
                f2_len: 0,
                p0_len: 0,
                p1_len: 0,
                p2_len: 0,
                remaining_rpc_budget: budget,
                converged: false,
            }
        }

        /// Remaining RPC budget `Φ` (`<= 90`).
        #[inline]
        #[must_use]
        pub const fn remaining_rpc_budget(&self) -> (b: u16)
            requires [ self.wf(), ]
            ensures [ b == self.spec_remaining_rpc_budget(), b <= MAX_WALK_RPC_BUDGET ]
        {
            self.remaining_rpc_budget
        }

        /// Whether the coordinator has converged.
        #[inline]
        #[must_use]
        pub const fn is_converged(&self) -> (c: bool)
            requires [ self.wf(), ]
            ensures [ c == self.spec_converged() ]
        {
            self.converged
        }

        /// Tracked visited node count (`<= 512`).
        #[inline]
        #[must_use]
        pub const fn visited_nodes_len(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_visited_nodes_len(), n <= MAX_WALK_VISITED_NODES ]
        {
            self.visited_nodes_len
        }

        /// Tracked visited prefix count (`<= 512`).
        #[inline]
        #[must_use]
        pub const fn visited_prefixes_len(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_visited_prefixes_len(), n <= MAX_WALK_VISITED_PREFIXES ]
        {
            self.visited_prefixes_len
        }
    }
}

dual_impl_verified! {
    impl VerifiedDisjointWalkMachine {
        /// Monotonically clamp `remaining_rpc_budget` downward for a bounded-round lookup (`Φ' <= Φ <= 90`).
        #[inline]
        pub fn clamp_rpc_budget(&mut self, max_rpcs: u16) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).phi() <= old(self).phi(),
                final(self).phi() <= max_rpcs as nat,
            ]
        {
            if max_rpcs < self.remaining_rpc_budget {
                self.remaining_rpc_budget = max_rpcs;
            }
        }

        /// Mark the 3-walk coordinator converged, silencing all subsequent RPC emissions.
        #[inline]
        pub fn mark_converged(&mut self) -> (done: ())
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).spec_converged(),
                final(self).phi() == old(self).phi(),
            ]
        {
            self.converged = true;
        }

        /// Law I + Law IV Disjoint Walk Frontier Admission:
        /// - Enforces `walk_idx < 3`, node/prefix disjointness, `visited_nodes < 512`, `visited_prefixes < 512`.
        /// - When `require_xor_descent` is `true` (iterative closer-hop expansion or full-frontier `64` replacement),
        ///   strictly requires 256-bit Lyapunov XOR descent `V(cand, tgt) < V(ref_cur, tgt)`.
        /// - When frontier is full (`== 64`), additionally requires `closer_than_farthest_frontier` and
        ///   replaces the farthest entry (`WALK_ENQUEUE_REPLACED_FARTHEST`), keeping `frontier.len() == 64`.
        #[allow(clippy::too_many_arguments)]
        #[inline]
        #[must_use]
        pub fn try_admit_frontier_candidate(
            &mut self,
            walk_idx: usize,
            node_visited: bool,
            prefix_visited: bool,
            require_xor_descent: bool,
            cur0: u64,
            cur1: u64,
            cur2: u64,
            cur3: u64,
            cand0: u64,
            cand1: u64,
            cand2: u64,
            cand3: u64,
            tgt0: u64,
            tgt1: u64,
            tgt2: u64,
            tgt3: u64,
            closer_than_farthest_frontier: bool,
        ) -> (verdict: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                final(self).phi() == old(self).phi(),
                (verdict != WALK_ENQUEUE_REJECTED) ==> (
                    walk_idx < D_DISJOINT_WALKS
                    && (node_visited == false)
                    && (prefix_visited == false)
                    && old(self).spec_visited_nodes_len() < MAX_WALK_VISITED_NODES
                    && old(self).spec_visited_prefixes_len() < MAX_WALK_VISITED_PREFIXES
                    && final(self).spec_visited_nodes_len() == old(self).spec_visited_nodes_len() + 1
                    && final(self).spec_visited_prefixes_len() == old(self).spec_visited_prefixes_len() + 1
                ),
                (verdict != WALK_ENQUEUE_REJECTED && require_xor_descent) ==> (
                    spec_xor_potential_256(cand0, cand1, cand2, cand3, tgt0, tgt1, tgt2, tgt3)
                    < spec_xor_potential_256(cur0, cur1, cur2, cur3, tgt0, tgt1, tgt2, tgt3)
                ),
                (verdict == WALK_ENQUEUE_PUSHED) ==> (
                    old(self).spec_frontier_len(walk_idx) < MAX_WALK_FRONTIER
                    && final(self).spec_frontier_len(walk_idx) == old(self).spec_frontier_len(walk_idx) + 1
                ),
                (verdict == WALK_ENQUEUE_REPLACED_FARTHEST) ==> (
                    old(self).spec_frontier_len(walk_idx) == MAX_WALK_FRONTIER
                    && closer_than_farthest_frontier
                    && final(self).spec_frontier_len(walk_idx) == MAX_WALK_FRONTIER
                ),
                (verdict == WALK_ENQUEUE_REJECTED) ==> (
                    final(self).spec_visited_nodes_len() == old(self).spec_visited_nodes_len()
                    && final(self).spec_visited_prefixes_len() == old(self).spec_visited_prefixes_len()
                ),
            ]
        {
            if !disjoint_walk_can_step(walk_idx, node_visited, prefix_visited) {
                return WALK_ENQUEUE_REJECTED;
            }
            if self.visited_nodes_len >= MAX_WALK_VISITED_NODES
                || self.visited_prefixes_len >= MAX_WALK_VISITED_PREFIXES
            {
                return WALK_ENQUEUE_REJECTED;
            }
            if require_xor_descent
                && !is_strict_xor_descent_256_exec(
                    cur0, cur1, cur2, cur3, cand0, cand1, cand2, cand3, tgt0, tgt1, tgt2, tgt3,
                )
            {
                return WALK_ENQUEUE_REJECTED;
            }
            let cur_f_len = if walk_idx == 0 {
                self.f0_len
            } else if walk_idx == 1 {
                self.f1_len
            } else {
                self.f2_len
            };
            if cur_f_len < MAX_WALK_FRONTIER {
                self.visited_nodes_len += 1;
                self.visited_prefixes_len += 1;
                if walk_idx == 0 {
                    self.f0_len += 1;
                } else if walk_idx == 1 {
                    self.f1_len += 1;
                } else {
                    self.f2_len += 1;
                }
                WALK_ENQUEUE_PUSHED
            } else if closer_than_farthest_frontier {
                self.visited_nodes_len += 1;
                self.visited_prefixes_len += 1;
                WALK_ENQUEUE_REPLACED_FARTHEST
            } else {
                WALK_ENQUEUE_REJECTED
            }
        }

        /// Law II Passivity RPC Emission Gate:
        /// - `Φ == 0` or `converged` `==> false` (`0` RPCs).
        /// - Every `true` strictly decrements `Φ = remaining_rpc_budget`, pops 1 entry from
        ///   `frontier[walk_idx]`, and appends 1 entry to `queried_path[walk_idx] <= 30`.
        #[inline]
        #[must_use]
        pub fn try_emit_walk_rpc(&mut self, walk_idx: usize) -> (emitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                (old(self).phi() == 0 || old(self).spec_converged())
                    ==> (!emitted && final(self).phi() == old(self).phi()),
                walk_idx >= D_DISJOINT_WALKS
                    ==> (!emitted && final(self).phi() == old(self).phi()),
                emitted ==> (
                    walk_idx < D_DISJOINT_WALKS
                    && final(self).phi() < old(self).phi()
                    && final(self).phi() + 1 == old(self).phi()
                    && old(self).spec_frontier_len(walk_idx) >= 1
                    && final(self).spec_frontier_len(walk_idx) + 1 == old(self).spec_frontier_len(walk_idx)
                    && old(self).spec_path_len(walk_idx) < MAX_WALK_PATH_LEN
                    && final(self).spec_path_len(walk_idx) == old(self).spec_path_len(walk_idx) + 1
                ),
                !emitted ==> final(self).phi() == old(self).phi(),
            ]
        {
            if walk_idx >= D_DISJOINT_WALKS || self.converged || self.remaining_rpc_budget == 0 {
                return false;
            }
            if walk_idx == 0 {
                if self.f0_len == 0 || self.p0_len >= MAX_WALK_PATH_LEN {
                    return false;
                }
                self.f0_len -= 1;
                self.p0_len += 1;
            } else if walk_idx == 1 {
                if self.f1_len == 0 || self.p1_len >= MAX_WALK_PATH_LEN {
                    return false;
                }
                self.f1_len -= 1;
                self.p1_len += 1;
            } else {
                if self.f2_len == 0 || self.p2_len >= MAX_WALK_PATH_LEN {
                    return false;
                }
                self.f2_len -= 1;
                self.p2_len += 1;
            }
            self.remaining_rpc_budget -= 1;
            true
        }
    }
}

dual_impl_verified! {
    impl const VerifiedKademliaTableMachine {
        /// Construct an empty [`VerifiedKademliaTableMachine`] (`total_peers == 0 <= 4,096`).
        #[inline]
        #[must_use]
        pub const fn new() -> (res: VerifiedKademliaTableMachine)
            requires []
            ensures [
                res.wf(),
                res.spec_total_peers() == 0,
            ]
        {
            VerifiedKademliaTableMachine { total_peers: 0 }
        }

        /// Total peers tracked across all 256 buckets (`<= 4,096`).
        #[inline]
        #[must_use]
        pub const fn total_peers(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_total_peers(), n <= MAX_ROUTING_TABLE_PEERS ]
        {
            self.total_peers
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedKademliaTableMachine {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

dual_impl_verified! {
    impl VerifiedKademliaTableMachine {
        /// Admit or refresh a peer in bucket `b_idx` (`0..256`), consuming a linear [`VerifiedPoWNodeIdWitness`]
        /// and enforcing `K_BUCKET = 16`, `<= 1` per prefix per bucket, `<= 2` per prefix globally,
        /// and `total_peers <= 4,096`.
        #[inline]
        #[must_use]
        pub fn admit_peer_with_pow_witness(
            &mut self,
            b_idx: usize,
            bucket_len: usize,
            already_in_bucket: bool,
            bucket_prefix_count: usize,
            global_prefix_count: usize,
            witness: VerifiedPoWNodeIdWitness,
        ) -> (outcome: u8)
            requires [
                old(self).wf(),
                witness.wf(),
            ]
            ensures [
                final(self).wf(),
                already_in_bucket ==> (
                    outcome == BUCKET_ADMIT_INCUMBENT
                    && final(self).spec_total_peers() == old(self).spec_total_peers()
                ),
                (outcome == BUCKET_ADMIT_OK) ==> (
                    b_idx < NUM_BUCKETS
                    && !already_in_bucket
                    && bucket_len < K_BUCKET
                    && bucket_prefix_count < MAX_PER_PREFIX_PER_BUCKET
                    && global_prefix_count < MAX_PER_PREFIX_GLOBAL
                    && old(self).spec_total_peers() < MAX_ROUTING_TABLE_PEERS
                    && final(self).spec_total_peers() == old(self).spec_total_peers() + 1
                ),
                (outcome != BUCKET_ADMIT_OK) ==> (
                    final(self).spec_total_peers() == old(self).spec_total_peers()
                ),
            ]
        {
            let _ = witness.c1_lz;
            if already_in_bucket {
                return BUCKET_ADMIT_INCUMBENT;
            }
            if b_idx >= NUM_BUCKETS {
                return BUCKET_ADMIT_REJECT_FULL;
            }
            let verdict = skad_can_admit_to_bucket(
                bucket_len,
                false,
                bucket_prefix_count,
                global_prefix_count,
            );
            if verdict == BUCKET_ADMIT_OK {
                if self.total_peers >= MAX_ROUTING_TABLE_PEERS {
                    BUCKET_ADMIT_REJECT_FULL
                } else {
                    self.total_peers += 1;
                    BUCKET_ADMIT_OK
                }
            } else {
                verdict
            }
        }

        /// Check whether an incumbent peer changing its endpoint prefix satisfies bucket (`< 1`)
        /// and global (`< 2`) prefix caps without changing `total_peers`.
        #[inline]
        #[must_use]
        pub fn can_migrate_incumbent_prefix(
            &self,
            b_idx: usize,
            new_bucket_prefix_count: usize,
            new_global_prefix_count: usize,
        ) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [
                ok <==> (
                    b_idx < NUM_BUCKETS
                    && new_bucket_prefix_count < MAX_PER_PREFIX_PER_BUCKET
                    && new_global_prefix_count < MAX_PER_PREFIX_GLOBAL
                ),
            ]
        {
            b_idx < NUM_BUCKETS
                && skad_can_admit_to_bucket(
                    0,
                    false,
                    new_bucket_prefix_count,
                    new_global_prefix_count,
                ) == BUCKET_ADMIT_OK
        }

        /// Evict a dead peer (`!is_live`) from bucket `b_idx`, decrementing `total_peers`.
        #[inline]
        #[must_use]
        pub fn evict_dead_peer_step(
            &mut self,
            b_idx: usize,
            peer_is_dead_and_present: bool,
        ) -> (evicted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                evicted <==> (b_idx < NUM_BUCKETS && peer_is_dead_and_present && old(self).spec_total_peers() > 0),
                evicted ==> final(self).spec_total_peers() + 1 == old(self).spec_total_peers(),
                !evicted ==> final(self).spec_total_peers() == old(self).spec_total_peers(),
            ]
        {
            if b_idx < NUM_BUCKETS && peer_is_dead_and_present && self.total_peers > 0 {
                self.total_peers -= 1;
                true
            } else {
                false
            }
        }
    }
}

dual_impl_verified! {
    impl const VerifiedTicketStoreMachine {
        /// Construct a bounded [`VerifiedTicketStoreMachine`] clamping capacities to `<= 64 MiB` and `<= 24 KiB`.
        #[inline]
        #[must_use]
        pub const fn new(
            req_max_total_bytes: usize,
            req_max_ticket_bytes: usize,
        ) -> (res: VerifiedTicketStoreMachine)
            requires []
            ensures [
                res.wf(),
                res.spec_total_bytes() == 0,
                res.spec_entry_count() == 0,
                res.spec_max_total_bytes() <= MAX_TICKET_STORE_BYTES,
                res.spec_max_ticket_bytes() <= MAX_TICKET_BYTES,
            ]
        {
            let max_total = if req_max_total_bytes <= MAX_TICKET_STORE_BYTES {
                req_max_total_bytes
            } else {
                MAX_TICKET_STORE_BYTES
            };
            let max_ticket = if req_max_ticket_bytes <= MAX_TICKET_BYTES {
                req_max_ticket_bytes
            } else {
                MAX_TICKET_BYTES
            };
            VerifiedTicketStoreMachine {
                max_total_bytes: max_total,
                max_ticket_bytes: max_ticket,
                total_bytes: 0,
                entry_count: 0,
            }
        }

        /// Current aggregate ticket bytes stored (`<= max_total_bytes <= 64 MiB`).
        #[inline]
        #[must_use]
        pub const fn total_bytes(&self) -> (b: usize)
            requires [ self.wf(), ]
            ensures [
                b == self.spec_total_bytes(),
                b <= self.spec_max_total_bytes(),
                b <= MAX_TICKET_STORE_BYTES,
            ]
        {
            self.total_bytes
        }

        /// Clamped maximum total byte capacity (`<= 64 MiB`).
        #[inline]
        #[must_use]
        pub const fn max_total_bytes(&self) -> (b: usize)
            requires [ self.wf(), ]
            ensures [ b == self.spec_max_total_bytes(), b <= MAX_TICKET_STORE_BYTES ]
        {
            self.max_total_bytes
        }

        /// Clamped maximum per-ticket byte capacity (`<= 24 KiB`).
        #[inline]
        #[must_use]
        pub const fn max_ticket_bytes(&self) -> (b: usize)
            requires [ self.wf(), ]
            ensures [ b == self.spec_max_ticket_bytes(), b <= MAX_TICKET_BYTES ]
        {
            self.max_ticket_bytes
        }

        /// Number of stored distinct peer tickets.
        #[inline]
        #[must_use]
        pub const fn entry_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_entry_count() ]
        {
            self.entry_count
        }
    }
}

dual_impl_verified! {
    impl VerifiedTicketStoreMachine {
        /// Evaluate the `(same_root, hlc)` join-semilattice admission decision for a verified ticket:
        /// - No live incumbent -> `TICKET_JOIN_INSERT_FRESH`.
        /// - Live incumbent with `!same_root` -> `TICKET_JOIN_REJECT_ROOT_MISMATCH` (`0` byte delta).
        /// - Live incumbent with `same_root` and `incoming <= incumbent` -> `TICKET_JOIN_ABSORB_ZERO_DELTA`
        ///   (stale or duplicate lease absorbed with `0` byte delta and `0` evictions).
        /// - Live incumbent with `same_root` and `incoming > incumbent` -> `TICKET_JOIN_REPLACE_NEWER`.
        #[allow(clippy::too_many_arguments)]
        #[inline]
        #[must_use]
        pub fn evaluate_lease_join(
            &self,
            has_live_incumbent: bool,
            same_root: bool,
            cur_hlc_hi: u64,
            cur_hlc_lo: u64,
            cur_digest_tag: u64,
            inc_hlc_hi: u64,
            inc_hlc_lo: u64,
            inc_digest_tag: u64,
        ) -> (verdict: u8)
            requires [ self.wf(), ]
            ensures [
                !has_live_incumbent ==> verdict == TICKET_JOIN_INSERT_FRESH,
                (has_live_incumbent && !same_root) ==> verdict == TICKET_JOIN_REJECT_ROOT_MISMATCH,
                (has_live_incumbent && same_root
                    && !spec_lease_strictly_newer(
                        (inc_hlc_hi, inc_hlc_lo, inc_digest_tag),
                        (cur_hlc_hi, cur_hlc_lo, cur_digest_tag),
                    )) ==> (
                    verdict == TICKET_JOIN_ABSORB_ZERO_DELTA
                    && spec_lease_join(
                        (cur_hlc_hi, cur_hlc_lo, cur_digest_tag),
                        (inc_hlc_hi, inc_hlc_lo, inc_digest_tag),
                    ) == (cur_hlc_hi, cur_hlc_lo, cur_digest_tag)
                ),
                (has_live_incumbent && same_root
                    && spec_lease_strictly_newer(
                        (inc_hlc_hi, inc_hlc_lo, inc_digest_tag),
                        (cur_hlc_hi, cur_hlc_lo, cur_digest_tag),
                    )) ==> (
                    verdict == TICKET_JOIN_REPLACE_NEWER
                    && spec_lease_join(
                        (cur_hlc_hi, cur_hlc_lo, cur_digest_tag),
                        (inc_hlc_hi, inc_hlc_lo, inc_digest_tag),
                    ) == (inc_hlc_hi, inc_hlc_lo, inc_digest_tag)
                ),
            ]
        {
            if !has_live_incumbent {
                return TICKET_JOIN_INSERT_FRESH;
            }
            if !same_root {
                return TICKET_JOIN_REJECT_ROOT_MISMATCH;
            }
            let newer = inc_hlc_hi > cur_hlc_hi
                || (inc_hlc_hi == cur_hlc_hi && inc_hlc_lo > cur_hlc_lo)
                || (inc_hlc_hi == cur_hlc_hi
                    && inc_hlc_lo == cur_hlc_lo
                    && inc_digest_tag > cur_digest_tag);
            if newer {
                TICKET_JOIN_REPLACE_NEWER
            } else {
                TICKET_JOIN_ABSORB_ZERO_DELTA
            }
        }

        /// Check whether `new_len` fits within both `max_ticket_bytes` (`<= 24 KiB`) and `max_total_bytes` (`<= 64 MiB`).
        #[inline]
        #[must_use]
        pub fn can_fit_single_ticket(&self, new_len: usize) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [
                ok <==> (new_len <= self.spec_max_ticket_bytes() && new_len <= self.spec_max_total_bytes()),
                ok ==> new_len <= MAX_TICKET_BYTES,
            ]
        {
            ticket_size_within_cap(new_len, self.max_ticket_bytes) && new_len <= self.max_total_bytes
        }

        /// Determine whether inserting `new_len` requires evicting lower-energy entries first.
        #[inline]
        #[must_use]
        pub fn needs_eviction_for(&self, new_len: usize) -> (evict: bool)
            requires [
                self.wf(),
                new_len <= self.spec_max_ticket_bytes(),
            ]
            ensures [
                evict <==> (self.spec_total_bytes() + new_len > self.spec_max_total_bytes()),
            ]
        {
            ticket_store_needs_eviction(self.total_bytes, new_len, self.max_total_bytes)
        }

        /// Reclaim `removed_len` bytes when evicting, replacing, or pruning a stored ticket entry.
        #[inline]
        #[must_use]
        pub fn try_remove_entry_bytes(&mut self, removed_len: usize) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (old(self).spec_entry_count() > 0 && removed_len <= old(self).spec_total_bytes()),
                ok ==> (
                    final(self).spec_total_bytes() + removed_len == old(self).spec_total_bytes()
                    && final(self).spec_entry_count() + 1 == old(self).spec_entry_count()
                ),
                !ok ==> (
                    final(self).spec_total_bytes() == old(self).spec_total_bytes()
                    && final(self).spec_entry_count() == old(self).spec_entry_count()
                ),
            ]
        {
            if self.entry_count > 0 && removed_len <= self.total_bytes {
                self.total_bytes -= removed_len;
                self.entry_count -= 1;
                true
            } else {
                false
            }
        }

        /// Commit `new_len` bytes for a newly stored ticket entry while preserving `total_bytes <= max_total_bytes <= 64 MiB`.
        #[inline]
        #[must_use]
        pub fn try_commit_insert_bytes(&mut self, new_len: usize) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (
                    new_len <= old(self).spec_max_ticket_bytes()
                    && old(self).spec_total_bytes() + new_len <= old(self).spec_max_total_bytes()
                    && old(self).spec_entry_count() < usize::MAX
                ),
                ok ==> (
                    final(self).spec_total_bytes() == old(self).spec_total_bytes() + new_len
                    && final(self).spec_total_bytes() <= MAX_TICKET_STORE_BYTES
                    && final(self).spec_entry_count() == old(self).spec_entry_count() + 1
                ),
                !ok ==> (
                    final(self).spec_total_bytes() == old(self).spec_total_bytes()
                    && final(self).spec_entry_count() == old(self).spec_entry_count()
                ),
            ]
        {
            if new_len <= self.max_ticket_bytes
                && new_len <= self.max_total_bytes - self.total_bytes
                && self.entry_count < usize::MAX
            {
                self.total_bytes += new_len;
                self.entry_count += 1;
                true
            } else {
                false
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub proof fn witness_live_dht_machines_closure()
        ensures
            spec_lease_join((100, 200, 1), (100, 200, 1)) == (100, 200, 1),
            spec_lease_join((100, 200, 5), (99, 500, 9)) == (100, 200, 5),
            spec_lease_join((100, 200, 5), (101, 200, 1)) == (101, 200, 1),
            spec_xor_potential_256(0, 0, 0, 1, 0, 0, 0, 0) < spec_xor_potential_256(0, 0, 1, 0, 0, 0, 0, 0),
    {
        theorem_ticket_lease_join_semilattice((100, 200, 5), (99, 500, 9), (101, 200, 1));
        assert((0u64 ^ 0u64) == 0u64 && (1u64 ^ 0u64) == 1u64) by (bit_vector);
        lemma_xor_potential_256_lexicographic(0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0);
    }
} // verus!
