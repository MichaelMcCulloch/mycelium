// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Sans-I/O Mealy Machines for Layer 3 BGP (`mycelium-bgp::verified_bgp`).
//!
//! Houses [`VerifiedBgpRibMachine`], [`VerifiedFlapDamper`], [`LoopFreeAsVectorWitness`],
//! and quantized 5-step RFC 4271 strict total order [`bgp_route_strictly_better`].

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::verus as verus_ghost_block;

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_ghost_block {
    ($($tt:tt)*) => {};
}

#[cfg(verus_keep_ghost)]
macro_rules! verus_proof {
    ($($tt:tt)*) => { proof! { $($tt)* } };
}

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_proof {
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
                $( $fvis:vis $fname:ident : $fty:ty ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis struct $name {
                    $( $fvis $fname : $fty, )*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Debug)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty, )*
            }
        )*
    };
}

macro_rules! dual_verified_const {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(
                $(#[$meta])*
                $vis const fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty )
                    requires $($req)* true,
                    ensures $($ens)+
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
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
                $body
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            $body
        )*
    };
}

macro_rules! dual_impl_verified {
    (
        impl $ty:ident {
            $(
                $(#[$meta:meta])*
                $vis:vis fn $name:ident ( $($args:tt)* ) -> ( $ret_name:ident : $ret_ty:ty )
                    requires [ $($req:tt)* ]
                    ensures [ $($ens:tt)+ ]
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
                    $body
                )*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        impl $ty {
            $(
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
    };
}

dual_consts! {
    /// `1.0` in `Q0.32` fixed-point representation (`2^32`).
    pub const Q32_ONE: u64 = 4_294_967_296;
    /// Trusted relay gate (`0.1500` in `Q0.32`).
    pub const TAU_TRUSTED_Q32: u32 = 0x2666_6666;
    /// Boehm Reverse Dominance Cap (`0.2000` in `Q0.32`).
    pub const REVERSE_DOMINANCE_CAP_Q32: u32 = 858_993_459;
    /// Maximum AS-path hop count permitted (`MAX_AS_HOPS = 8`).
    pub const MAX_AS_HOPS: usize = 8;
    /// Hard capacity cap on active `(destination, next_hop)` candidate routes in `FibTable` (`4,096`).
    pub const MAX_FIB_ROUTES: usize = 4_096;
    /// Hard capacity cap on tracked `(destination, next_hop)` flap dampers in `FibTable` (`12,288`).
    pub const MAX_FIB_DAMPERS: usize = 12_288;
    /// Hard capacity cap on reverse `fd4d:7963::/32` ULA directory entries (`4,096`).
    pub const MAX_ULA_DIRECTORY_ENTRIES: usize = 4_096;
    /// MED RTT quantization quantum in milliseconds (`16 ms`) suppressing sub-16ms route churn.
    pub const MED_QUANTUM_MS: u32 = 16;
    /// Maximum non-coalesced route flaps before `VerifiedFlapDamper` unconditionally suppresses export (`12`).
    pub const MAX_FLAPS_BEFORE_SUPPRESSION: u8 = 12;
    /// Idle timeout in seconds before an `EphemeralDirect` 1-hop cut-through expires (`120 s`).
    pub const EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS: u64 = 120;
    /// `LOCAL_PREF` for direct LAN UDP paths (`300`).
    pub const LOCAL_PREF_LAN: u32 = 300;
    /// `LOCAL_PREF` for direct WAN UDP paths (`250`).
    pub const LOCAL_PREF_DIRECT_WAN_UDP: u32 = 250;
    /// `LOCAL_PREF` for 1-hop `EPHEMERAL_DIRECT` cut-through paths (`200`).
    pub const LOCAL_PREF_EPHEMERAL_DIRECT: u32 = 200;
    /// `LOCAL_PREF` for `SELF_MESH` sibling transit paths (`150`).
    pub const LOCAL_PREF_SELF_MESH: u32 = 150;
    /// `LOCAL_PREF` for reciprocal `Peer-DERP` relay paths (`100`).
    pub const LOCAL_PREF_PEER_DERP: u32 = 100;
    /// Integer MED penalty added when operating on mobile battery (`+250`).
    pub const MOBILE_BATTERY_MED_PENALTY: u32 = 250;
    /// `1.0` penalty point in `Q16.16` fixed-point representation (`65_536`).
    pub const Q16_SCALE: u32 = 65_536;
    /// `P_fast` 5-second `Q0.32` decay multiplier for a `900 s` half-life (`0xFF04_1E3C`).
    pub const K_FAST_5S_Q32: u32 = 0xFF04_1E3C;
    /// `P_slow` 5-second `Q0.32` decay multiplier for a `7,200 s` half-life (`0xFFE0_7631`).
    pub const K_SLOW_5S_Q32: u32 = 0xFFE0_7631;
    /// Decay interval granularity in seconds (`5 s`).
    pub const FLAP_DECAY_TICK_SECS: u64 = 5;
    /// Decay interval granularity in milliseconds (`5,000 ms`).
    pub const FLAP_DECAY_TICK_MS: u64 = 5_000;
    /// Sliding coalescing window for path/mobility updates (`3,000 ms`).
    pub const MOBILITY_COALESCE_WINDOW_MS: u64 = 3_000;
    /// `P_fast` withdrawal penalty (`+1,000 * 65,536`).
    pub const PENALTY_WITHDRAWAL_FAST: u32 = 65_536_000;
    /// `P_slow` withdrawal penalty (`+600 * 65,536`).
    pub const PENALTY_WITHDRAWAL_SLOW: u32 = 39_321_600;
    /// `P_fast` attribute-change penalty (`+500 * 65,536`).
    pub const PENALTY_ATTR_FAST: u32 = 32_768_000;
    /// `P_slow` attribute-change penalty (`+200 * 65,536`).
    pub const PENALTY_ATTR_SLOW: u32 = 13_107_200;
    /// `P_fast` coalesced un-flagged mobility update penalty (`+1,000 * 65,536`).
    pub const PENALTY_UNFLAGGED_COALESCE_FAST: u32 = 65_536_000;
    /// `P_slow` coalesced un-flagged mobility update penalty (`+500 * 65,536`).
    pub const PENALTY_UNFLAGGED_COALESCE_SLOW: u32 = 32_768_000;
    /// `P_fast` verified `MOBILITY_HANDOFF` coalesced penalty (`+250 * 65,536`).
    pub const PENALTY_HANDOFF_FAST: u32 = 16_384_000;
    /// `P_slow` verified `MOBILITY_HANDOFF` coalesced penalty (`+100 * 65,536`).
    pub const PENALTY_HANDOFF_SLOW: u32 = 6_553_600;
    /// `P_fast` suppression cutoff (`>= 3,000 * 65,536`, reached in `<= 12` non-coalesced flaps).
    pub const SUPPRESS_FAST_CUTOFF: u32 = 196_608_000;
    /// `P_slow` suppression cutoff (`>= 2,500 * 65,536`).
    pub const SUPPRESS_SLOW_CUTOFF: u32 = 163_840_000;
    /// Hysteresis reuse floor for both `P_fast` and `P_slow` (`< 750 * 65,536`).
    pub const REUSE_FLOOR: u32 = 49_152_000;
    /// Hard penalty ceiling (`18,000 * 65,536`).
    pub const PENALTY_CEILING: u32 = 1_179_648_000;
    /// `1.0` unit scale in `Q16.16` / `Q0.16` fixed-point representation (`65,536`).
    pub const LEASE_Q16_ONE: u64 = 65_536;
    /// Squared `Q16.16` scale (`65,536^2 = 4,294,967,296`) for hyperbolic impedance division.
    pub const LEASE_Q16_SQUARED: u64 = 4_294_967_296;
    /// `95%` utilization clamp in `Q0.16` (`floor(65,536 * 0.95) = 62,259`).
    pub const LEASE_UTIL_CLAMP_Q16: u64 = 62_259;
    /// Utilization percentage (`50%`) where smooth ECN backpressure marking begins ramping.
    pub const LEASE_ECN_START_PCT: u64 = 50;
    /// Utilization percentage (`95%`) where ECN backpressure reaches `100%` (`65,536`).
    pub const LEASE_ECN_FULL_PCT: u64 = 95;
    /// Scalar tier tag for `AdjacencyTier::SelfMesh`.
    pub const TIER_SELF_MESH: u8 = 0;
    /// Scalar tier tag for `AdjacencyTier::TrustedPeer`.
    pub const TIER_TRUSTED_PEER: u8 = 1;
    /// Scalar tier tag for `AdjacencyTier::EphemeralDirect`.
    pub const TIER_EPHEMERAL_DIRECT: u8 = 2;
    /// Scalar flap kind tag for `FlapEventKind::Withdrawal`.
    pub const FLAP_KIND_WITHDRAWAL: u8 = 0;
    /// Scalar flap kind tag for `FlapEventKind::AttributeChange`.
    pub const FLAP_KIND_ATTR_CHANGE: u8 = 1;
    /// Scalar flap kind tag for `FlapEventKind::UnflaggedMobilityUpdate`.
    pub const FLAP_KIND_UNFLAGGED_MOBILITY: u8 = 2;
    /// Scalar flap kind tag for `FlapEventKind::VerifiedMobilityHandoff`.
    pub const FLAP_KIND_VERIFIED_HANDOFF: u8 = 3;
}

dual_linear_structs! {
    /// Unforgeable Law-III witness proving an inbound BGP `AS_PATH` is non-empty,
    /// within `1..=MAX_AS_HOPS` (`8`), free of local-AS loops, and free of non-adjacent AS cycles.
    #[derive(PartialEq, Eq)]
    pub struct LoopFreeAsVectorWitness {
        as_hops: u8,
    }

    /// Quantized 5-step RFC 4271 route ranking tuple `(local_pref DESC, as_hops ASC, med_q16 ASC, flap_pen ASC, blake3_tie ASC)`.
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct VerifiedBgpRouteRank {
        pub local_pref: u32,
        pub as_hops: u8,
        pub med_ms: u32,
        pub flap_pen: u64,
        pub blake3_tie: [u8; 32],
    }

    /// Mealy transition outcome for [`VerifiedBgpRibMachine::step_announce_route`].
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct BgpRibAnnounceOutcome {
        pub installed: bool,
        pub export_permits: u8,
    }

    /// Single-AST dual-timescale `Q16.16` mobility-coalesced route flap damper Mealy machine.
    ///
    /// Fields are strictly private to enforce penalty ceilings, `REUSE_FLOOR` hysteresis,
    /// and `<= 12` flap cutoff suppression.
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct VerifiedFlapDamper {
        p_fast: u32,
        p_slow: u32,
        suppressed: bool,
        has_coalesce_start: bool,
        last_coalesce_start_ms: u64,
        has_last_decay: bool,
        last_decay_ms: u64,
    }

    /// Single-AST bounded BGP RIB + FlapDamper + ULA Directory Mealy machine.
    ///
    /// Fields are strictly private to enforce Law I hard capacity bounds:
    /// `route_count <= 4_096`, `damper_count <= 12_288`, `1 <= ula_count <= 4_096`,
    /// and `max_installed_as_hops <= 8`.
    #[derive(Clone, PartialEq, Eq)]
    pub struct VerifiedBgpRibMachine {
        route_count: usize,
        damper_count: usize,
        ula_count: usize,
        max_installed_as_hops: u8,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn lease_is_live_and_valid_spec(
        signature_valid: bool,
        sponsor_matches: bool,
        client_matches: bool,
        relay_matches: bool,
        now_unix_s: u64,
        expires_unix_s: u64,
        bytes_used: u64,
        max_bytes: u64,
        sponsor_trust_q32: u32,
    ) -> bool {
        &&& signature_valid
        &&& sponsor_matches
        &&& client_matches
        &&& relay_matches
        &&& now_unix_s <= expires_unix_s
        &&& bytes_used < max_bytes
        &&& sponsor_trust_q32 >= TAU_TRUSTED_Q32
    }

    pub open spec fn export_policy_allowed_spec(
        inbound_tier: u8,
        outbound_tier: u8,
        outbound_shares_local_root: bool,
        inbound_shares_local_root: bool,
        origin_is_local_self_mesh: bool,
        as_path_len: usize,
        is_damped: bool,
        has_loop_or_split_horizon: bool,
        ephemeral_expired: bool,
        has_valid_lease: bool,
    ) -> bool {
        if is_damped
            || has_loop_or_split_horizon
            || ephemeral_expired
            || as_path_len == 0
            || as_path_len > MAX_AS_HOPS
            || inbound_tier == TIER_EPHEMERAL_DIRECT
        {
            false
        } else if outbound_tier == TIER_SELF_MESH {
            outbound_shares_local_root && (inbound_tier != TIER_SELF_MESH || inbound_shares_local_root)
        } else if outbound_tier == TIER_TRUSTED_PEER {
            origin_is_local_self_mesh || has_valid_lease
        } else {
            false
        }
    }

    pub open spec fn ephemeral_inbound_valid_spec(as_path_len: usize, idle_secs: u64) -> bool {
        as_path_len == 1 && idle_secs < EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS
    }

    pub open spec fn route_sort_cmp_spec(
        a_local_pref: u32,
        a_as_path_len: usize,
        a_med: u32,
        a_flap_penalty: u64,
        b_local_pref: u32,
        b_as_path_len: usize,
        b_med: u32,
        b_flap_penalty: u64,
        tie_cmp: i8,
    ) -> i8 {
        if a_local_pref != b_local_pref {
            if a_local_pref > b_local_pref { -1i8 } else { 1i8 }
        } else if a_as_path_len != b_as_path_len {
            if a_as_path_len < b_as_path_len { -1i8 } else { 1i8 }
        } else if a_med != b_med {
            if a_med < b_med { -1i8 } else { 1i8 }
        } else if a_flap_penalty != b_flap_penalty {
            if a_flap_penalty < b_flap_penalty { -1i8 } else { 1i8 }
        } else if tie_cmp < 0 {
            -1i8
        } else if tie_cmp > 0 {
            1i8
        } else {
            0i8
        }
    }

    pub open spec fn spec_quantize_med_q16(med_ms: u32) -> u32 {
        ((med_ms / 16u32) * 16u32) as u32
    }

    pub open spec fn spec_bytes32_lt_from(a: Seq<u8>, b: Seq<u8>, idx: int) -> bool
        decreases (if idx < 32 { 32 - idx } else { 0 }),
    {
        if idx < 0 || idx >= 32 || a.len() < 32 || b.len() < 32 {
            false
        } else if a[idx] != b[idx] {
            a[idx] < b[idx]
        } else {
            spec_bytes32_lt_from(a, b, idx + 1)
        }
    }

    /// Law IV Strict Total Order over quantized `(local_pref DESC, as_hops ASC, med_q16 ASC, flap_pen ASC, blake3_tie ASC)`.
    pub open spec fn spec_bgp_route_strictly_better(
        a: VerifiedBgpRouteRank,
        b: VerifiedBgpRouteRank,
    ) -> bool {
        let a_med_q16 = spec_quantize_med_q16(a.med_ms);
        let b_med_q16 = spec_quantize_med_q16(b.med_ms);
        if a.local_pref != b.local_pref {
            a.local_pref > b.local_pref
        } else if a.as_hops != b.as_hops {
            a.as_hops < b.as_hops
        } else if a_med_q16 != b_med_q16 {
            a_med_q16 < b_med_q16
        } else if a.flap_pen != b.flap_pen {
            a.flap_pen < b.flap_pen
        } else {
            spec_bytes32_lt_from(a.blake3_tie@, b.blake3_tie@, 0)
        }
    }

    impl LoopFreeAsVectorWitness {
        pub closed spec fn spec_as_hops(&self) -> u8 {
            self.as_hops
        }

        pub closed spec fn wf(&self) -> bool {
            1u8 <= self.as_hops && (self.as_hops as usize) <= MAX_AS_HOPS
        }
    }

    impl VerifiedFlapDamper {
        pub closed spec fn spec_p_fast(&self) -> u32 { self.p_fast }
        pub closed spec fn spec_p_slow(&self) -> u32 { self.p_slow }
        pub closed spec fn spec_suppressed(&self) -> bool { self.suppressed }
        pub closed spec fn spec_has_coalesce(&self) -> bool { self.has_coalesce_start }
        pub closed spec fn spec_last_coalesce_ms(&self) -> u64 { self.last_coalesce_start_ms }
        pub closed spec fn spec_has_decay(&self) -> bool { self.has_last_decay }
        pub closed spec fn spec_last_decay_ms(&self) -> u64 { self.last_decay_ms }

        pub closed spec fn wf(&self) -> bool {
            &&& self.p_fast <= PENALTY_CEILING
            &&& self.p_slow <= PENALTY_CEILING
            &&& ((self.p_fast < REUSE_FLOOR && self.p_slow < REUSE_FLOOR) ==> !self.suppressed)
            &&& ((self.p_fast >= SUPPRESS_FAST_CUTOFF || self.p_slow >= SUPPRESS_SLOW_CUTOFF) ==> self.suppressed)
            &&& (!self.has_coalesce_start ==> self.last_coalesce_start_ms == 0u64)
            &&& (!self.has_last_decay ==> self.last_decay_ms == 0u64)
        }
    }

    impl VerifiedBgpRibMachine {
        pub closed spec fn spec_route_count(&self) -> usize { self.route_count }
        pub closed spec fn spec_damper_count(&self) -> usize { self.damper_count }
        pub closed spec fn spec_ula_count(&self) -> usize { self.ula_count }
        pub closed spec fn spec_max_as_hops(&self) -> u8 { self.max_installed_as_hops }

        /// Law I invariant: bounded `routes <= 4_096`, `dampers <= 12_288`, `1 <= ula_dir <= 4_096`,
        /// and `max_installed_as_hops <= MAX_AS_HOPS` (`8`).
        pub closed spec fn wf(&self) -> bool {
            &&& self.route_count <= MAX_FIB_ROUTES
            &&& self.damper_count <= MAX_FIB_DAMPERS
            &&& 1usize <= self.ula_count
            &&& self.ula_count <= MAX_ULA_DIRECTORY_ENTRIES
            &&& (self.max_installed_as_hops as usize) <= MAX_AS_HOPS
            &&& (self.route_count == 0usize ==> self.max_installed_as_hops == 0u8)
        }
    }
}

dual_verified_const! {
    /// Quantize Multi-Exit Discriminator (`MED`) to `16 ms` buckets (`(med_ms / 16) * 16`)
    /// so sub-16ms RTT jitter never triggers autonomous BGP best-path re-export churn.
    #[inline]
    #[must_use]
    pub const fn quantize_med_q16(med_ms: u32) -> (med_q16: u32)
        requires []
        ensures [
            med_q16 == spec_quantize_med_q16(med_ms),
            med_q16 <= med_ms,
        ]
    {
        verus_proof! {
            assert(((med_ms / 16u32) * 16u32) <= med_ms) by (nonlinear_arith);
        }
        (med_ms / MED_QUANTUM_MS) * MED_QUANTUM_MS
    }

    /// Verify pure scalar `PeerDerpLease` liveness and trust threshold (`>= TAU_TRUSTED_Q32`).
    #[inline]
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn lease_is_live_and_valid_scalar(
        signature_valid: bool,
        sponsor_matches: bool,
        client_matches: bool,
        relay_matches: bool,
        now_unix_s: u64,
        expires_unix_s: u64,
        bytes_used: u64,
        max_bytes: u64,
        sponsor_trust_q32: u32,
    ) -> (res: bool)
        requires []
        ensures [
            res == lease_is_live_and_valid_spec(
                signature_valid,
                sponsor_matches,
                client_matches,
                relay_matches,
                now_unix_s,
                expires_unix_s,
                bytes_used,
                max_bytes,
                sponsor_trust_q32,
            ),
        ]
    {
        signature_valid
            && sponsor_matches
            && client_matches
            && relay_matches
            && now_unix_s <= expires_unix_s
            && bytes_used < max_bytes
            && sponsor_trust_q32 >= TAU_TRUSTED_Q32
    }

    /// Pure scalar Valley-Free RIB-Out export kernel.
    #[inline]
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn export_policy_allowed_kernel(
        inbound_tier: u8,
        outbound_tier: u8,
        outbound_shares_local_root: bool,
        inbound_shares_local_root: bool,
        origin_is_local_self_mesh: bool,
        as_path_len: usize,
        is_damped: bool,
        has_loop_or_split_horizon: bool,
        ephemeral_expired: bool,
        has_valid_lease: bool,
    ) -> (res: bool)
        requires []
        ensures [
            res == export_policy_allowed_spec(
                inbound_tier,
                outbound_tier,
                outbound_shares_local_root,
                inbound_shares_local_root,
                origin_is_local_self_mesh,
                as_path_len,
                is_damped,
                has_loop_or_split_horizon,
                ephemeral_expired,
                has_valid_lease,
            ),
            is_damped ==> !res,
        ]
    {
        if is_damped
            || has_loop_or_split_horizon
            || ephemeral_expired
            || as_path_len == 0
            || as_path_len > MAX_AS_HOPS
            || inbound_tier == TIER_EPHEMERAL_DIRECT
        {
            false
        } else if outbound_tier == TIER_SELF_MESH {
            outbound_shares_local_root && (inbound_tier != TIER_SELF_MESH || inbound_shares_local_root)
        } else if outbound_tier == TIER_TRUSTED_PEER {
            origin_is_local_self_mesh || has_valid_lease
        } else {
            false
        }
    }

    /// Verify `EphemeralDirect` 1-hop cut-through validity (`as_path_len == 1 && idle_secs < 120`).
    #[inline]
    #[must_use]
    pub const fn ephemeral_inbound_valid(as_path_len: usize, idle_secs: u64) -> (res: bool)
        requires []
        ensures [
            res == ephemeral_inbound_valid_spec(as_path_len, idle_secs),
            res ==> (as_path_len == 1 && idle_secs < 120u64),
        ]
    {
        as_path_len == 1 && idle_secs < EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS
    }

    /// Pure scalar `Q16.16` hyperbolic metabolic lease impedance `1 / (1 - min(u, 0.95))`.
    #[inline]
    #[must_use]
    pub const fn lease_hyperbolic_impedance_q16(bytes_used: u64, max_bytes: u64) -> (imp: u64)
        requires []
        ensures [
            imp >= LEASE_Q16_ONE,
            (imp as int) <= (LEASE_Q16_SQUARED as int) / ((LEASE_Q16_ONE as int) - (LEASE_UTIL_CLAMP_Q16 as int)),
        ]
    {
        let u_clamped = if max_bytes == 0 || bytes_used >= max_bytes {
            LEASE_UTIL_CLAMP_Q16
        } else {
            let u_raw = (((bytes_used as u128) << 16) / (max_bytes as u128)) as u64;
            if u_raw > LEASE_UTIL_CLAMP_Q16 {
                LEASE_UTIL_CLAMP_Q16
            } else {
                u_raw
            }
        };
        verus_proof! {
            let denom: int = (LEASE_Q16_ONE as int) - (u_clamped as int);
            let min_denom: int = (LEASE_Q16_ONE as int) - (LEASE_UTIL_CLAMP_Q16 as int);
            assert(0 < min_denom && min_denom <= denom && denom <= (LEASE_Q16_ONE as int));
            assert((LEASE_Q16_SQUARED as int) / denom >= (LEASE_Q16_ONE as int)
                && (LEASE_Q16_SQUARED as int) / denom <= (LEASE_Q16_SQUARED as int) / min_denom)
                by (nonlinear_arith)
                requires
                    LEASE_Q16_ONE == 65_536u64,
                    LEASE_Q16_SQUARED == 4_294_967_296u64,
                    LEASE_UTIL_CLAMP_Q16 == 62_259u64,
                    denom == (LEASE_Q16_ONE as int) - (u_clamped as int),
                    min_denom == (LEASE_Q16_ONE as int) - (LEASE_UTIL_CLAMP_Q16 as int),
                    0 < min_denom && min_denom <= denom && denom <= (LEASE_Q16_ONE as int);
        }
        LEASE_Q16_SQUARED / (LEASE_Q16_ONE - u_clamped)
    }

    /// Pure scalar `Q0.16` (`0..=65_536`) smooth ECN congestion-marking backpressure probability.
    #[inline]
    #[must_use]
    pub const fn lease_ecn_backpressure_prob_q16(bytes_used: u64, max_bytes: u64) -> (prob: u32)
        requires []
        ensures [ prob <= (LEASE_Q16_ONE as u32), ]
    {
        let prob_one = LEASE_Q16_ONE as u32;
        if max_bytes == 0 || bytes_used >= max_bytes {
            return prob_one;
        }
        verus_proof! {
            assert((bytes_used as nat) * 100nat <= (u64::MAX as nat) * 100nat);
            assert((max_bytes as nat) * (LEASE_ECN_START_PCT as nat) <= (u64::MAX as nat) * 100nat
                && (max_bytes as nat) * (LEASE_ECN_FULL_PCT as nat) <= (u64::MAX as nat) * 100nat
                && (u64::MAX as nat) * 100nat <= (u128::MAX as nat)) by (nonlinear_arith)
                requires
                    LEASE_ECN_START_PCT == 50u64,
                    LEASE_ECN_FULL_PCT == 95u64,
                    (u64::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFFnat,
                    (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat;
        }
        let used_scaled: u128 = (bytes_used as u128) * 100u128;
        let start_scaled: u128 = (max_bytes as u128) * (LEASE_ECN_START_PCT as u128);
        if used_scaled <= start_scaled {
            return 0;
        }
        let full_scaled: u128 = (max_bytes as u128) * (LEASE_ECN_FULL_PCT as u128);
        if used_scaled >= full_scaled {
            return prob_one;
        }
        let numer: u128 = used_scaled - start_scaled;
        let denom: u128 = full_scaled - start_scaled;
        let q32_one: u128 = 1u128 << 32;
        verus_proof! {
            assert(denom == (max_bytes as u128) * 45u128) by (nonlinear_arith)
                requires
                    start_scaled == (max_bytes as u128) * 50u128,
                    full_scaled == (max_bytes as u128) * 95u128,
                    denom == full_scaled - start_scaled;
            assert(denom >= 45u128);
            assert(numer < denom);
            assert(denom <= (u64::MAX as u128) * 45u128);
            assert(q32_one == 4_294_967_296u128) by (bit_vector) requires q32_one == (1u128 << 32);
            assert(numer <= 0xFFFF_FFFF_FFFF_FFFF_FFFFu128 && denom <= 0xFFFF_FFFF_FFFF_FFFF_FFFFu128) by (nonlinear_arith)
                requires numer < denom, denom <= (u64::MAX as u128) * 45u128,
                    (u64::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFFnat;
            assert((numer << 32) == numer * q32_one && (denom >> 1) <= denom && numer * q32_one + (denom >> 1) <= 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128)
                by (bit_vector)
                requires
                    numer <= 0xFFFF_FFFF_FFFF_FFFF_FFFFu128,
                    denom <= 0xFFFF_FFFF_FFFF_FFFF_FFFFu128,
                    q32_one == 4_294_967_296u128;
        }
        let raw_x: u128 = ((numer << 32) + (denom >> 1)) / denom;
        let x_q32: u128 = if raw_x > q32_one { q32_one } else { raw_x };
        verus_proof! {
            assert(0u128 <= x_q32 && x_q32 <= q32_one);
            assert((1u128 << 79) < 1_000_000_000_000_000_000_000_000u128) by (bit_vector);
            assert((x_q32 as nat) * (x_q32 as nat) <= (q32_one as nat) * (q32_one as nat)
                && 3nat * (q32_one as nat) >= 2nat * (x_q32 as nat)
                && (x_q32 as nat) * (x_q32 as nat) * (3nat * (q32_one as nat) - 2nat * (x_q32 as nat))
                    <= (q32_one as nat) * (q32_one as nat) * (q32_one as nat)
                && (q32_one as nat) * (q32_one as nat) * (q32_one as nat) + 1_000_000_000_000_000_000_000_000nat
                    <= (u128::MAX as nat))
                by (nonlinear_arith)
                requires 0u128 <= x_q32 && x_q32 <= q32_one, q32_one == 4_294_967_296u128,
                    (u128::MAX as nat) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFnat;
        }
        let poly_q96: u128 = x_q32 * x_q32 * (3u128 * q32_one - 2u128 * x_q32);
        let prob_q16: u128 = (poly_q96 + (1u128 << 79)) >> 80;
        if prob_q16 > (prob_one as u128) {
            prob_one
        } else {
            prob_q16 as u32
        }
    }

    /// Pure scalar Step-1 FIB eligibility predicate (`!is_damped && 1..=MAX_AS_HOPS && !loop && !expired`).
    #[inline]
    #[must_use]
    pub const fn route_eligibility_scalar(
        is_damped: bool,
        as_path_len: usize,
        contains_local_peer: bool,
        is_ephemeral_expired: bool,
    ) -> (res: bool)
        requires []
        ensures [
            res == (!is_damped && 1 <= as_path_len && as_path_len <= MAX_AS_HOPS
                && !contains_local_peer && !is_ephemeral_expired),
        ]
    {
        !is_damped
            && as_path_len >= 1
            && as_path_len <= MAX_AS_HOPS
            && !contains_local_peer
            && !is_ephemeral_expired
    }

    /// Verify loop-free AS hop-vector pre-prepend export eligibility (`1 <= len < MAX_AS_HOPS`,
    /// zero local loop, zero internal duplicate AS, guaranteeing `len + 1 <= MAX_AS_HOPS`).
    #[inline]
    #[must_use]
    pub const fn bgp_hop_vector_loop_free_kernel(
        as_path_len: u8,
        contains_local: bool,
        has_dup: bool,
    ) -> (ok: bool)
        requires []
        ensures [
            ok <==> (
                as_path_len >= 1u8
                && (as_path_len as usize) < MAX_AS_HOPS
                && !contains_local
                && !has_dup
            ),
            ok ==> ((as_path_len as usize) + 1 <= MAX_AS_HOPS),
        ]
    {
        as_path_len >= 1u8
            && (as_path_len as usize) < MAX_AS_HOPS
            && !contains_local
            && !has_dup
    }

    /// Deterministic 5-step RFC 4271 route comparison (`-1` = `a` preferred, `0` = equal, `1` = `b` preferred).
    #[inline]
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn route_sort_key_cmp_scalar(
        a_local_pref: u32,
        a_as_path_len: usize,
        a_med: u32,
        a_flap_penalty: u64,
        b_local_pref: u32,
        b_as_path_len: usize,
        b_med: u32,
        b_flap_penalty: u64,
        tie_cmp: i8,
    ) -> (ord: i8)
        requires []
        ensures [
            ord == route_sort_cmp_spec(
                a_local_pref, a_as_path_len, a_med, a_flap_penalty,
                b_local_pref, b_as_path_len, b_med, b_flap_penalty, tie_cmp,
            ),
            ord == -1i8 || ord == 0i8 || ord == 1i8,
        ]
    {
        if a_local_pref != b_local_pref {
            if a_local_pref > b_local_pref { -1 } else { 1 }
        } else if a_as_path_len != b_as_path_len {
            if a_as_path_len < b_as_path_len { -1 } else { 1 }
        } else if a_med != b_med {
            if a_med < b_med { -1 } else { 1 }
        } else if a_flap_penalty != b_flap_penalty {
            if a_flap_penalty < b_flap_penalty { -1 } else { 1 }
        } else if tie_cmp < 0 {
            -1
        } else if tie_cmp > 0 {
            1
        } else {
            0
        }
    }

    /// Compute integer Multi-Exit Discriminator (`MED`) without floating-point math.
    #[inline]
    #[must_use]
    pub const fn compute_med(srtt_ms: u32, loss_pct: u32, on_mobile_battery: bool) -> (res: u32)
        requires []
        ensures [
            (srtt_ms <= 1_000_000u32 && loss_pct <= 100u32) ==> (
                res == srtt_ms + 20u32 * loss_pct + (if on_mobile_battery { 250u32 } else { 0u32 })
            ),
        ]
    {
        let penalty: u32 = if on_mobile_battery { MOBILE_BATTERY_MED_PENALTY } else { 0 };
        srtt_ms.saturating_add(20u32.saturating_mul(loss_pct)).saturating_add(penalty)
    }

    /// Boehm Reverse Dominance Cap (`0.2000` in `Q0.32` = `858_993_459`).
    #[inline]
    #[must_use]
    const fn clamp_reverse_dominance_bgp(weight_q32: u32) -> (res: u32)
        requires []
        ensures [
            res <= REVERSE_DOMINANCE_CAP_Q32,
            res <= weight_q32,
            weight_q32 <= REVERSE_DOMINANCE_CAP_Q32 ==> res == weight_q32,
            weight_q32 > REVERSE_DOMINANCE_CAP_Q32 ==> res == REVERSE_DOMINANCE_CAP_Q32,
        ]
    {
        if weight_q32 > REVERSE_DOMINANCE_CAP_Q32 {
            REVERSE_DOMINANCE_CAP_Q32
        } else {
            weight_q32
        }
    }

    /// Compute Boehm Reverse Dominance clamped transit selection weight in `Q0.32`.
    #[inline]
    #[must_use]
    pub const fn clamped_relay_weight_scalar(eigentrust_q32: u32, is_bad: bool) -> (res: u32)
        requires []
        ensures [
            res <= REVERSE_DOMINANCE_CAP_Q32,
            (is_bad || eigentrust_q32 < TAU_TRUSTED_Q32) ==> res == 0u32,
        ]
    {
        if is_bad || eigentrust_q32 < TAU_TRUSTED_Q32 {
            0
        } else {
            clamp_reverse_dominance_bgp(eigentrust_q32)
        }
    }

    /// Exact 5-second integer fixed-point decay step: `floor((p_q16 * k_q32) / 2^32)`.
    #[inline]
    #[must_use]
    pub const fn decay_5s_step(p_q16: u32, k_q32: u32) -> (res: u32)
        requires []
        ensures [
            res <= p_q16,
            (res as nat) == ((p_q16 as nat) * (k_q32 as nat)) / (Q32_ONE as nat),
        ]
    {
        verus_proof! {
            assert((p_q16 as nat) * (k_q32 as nat) <= (p_q16 as nat) * (Q32_ONE as nat)) by (nonlinear_arith)
                requires (k_q32 as nat) < (Q32_ONE as nat), Q32_ONE == 4_294_967_296u64;
        }
        let prod: u64 = (p_q16 as u64) * (k_q32 as u64);
        let shifted: u64 = prod >> 32;
        verus_proof! {
            assert((prod >> 32) == prod / 4_294_967_296u64) by (bit_vector);
            assert(shifted <= (p_q16 as u64) && shifted <= (u32::MAX as u64));
        }
        shifted as u32
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_bytes32_lt_step(a: Seq<u8>, b: Seq<u8>, k: int)
        requires
            a.len() == 32,
            b.len() == 32,
            0 <= k < 32,
            forall|m: int| 0 <= m < k ==> a[m] == b[m],
        ensures
            spec_bytes32_lt_from(a, b, 0) == spec_bytes32_lt_from(a, b, k),
        decreases k,
    {
        if k > 0 {
            lemma_bytes32_lt_step(a, b, k - 1);
            assert(a[k - 1] == b[k - 1]);
        }
    }
}

macro_rules! dual_loop_verified {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $($req:tt)* ]
                ensures [ $($ens:tt)+ ]
            {
                [ $($pre:tt)* ]
                @while ($($cond:tt)+)
                    invariant [ $($inv:tt)+ ]
                    decreases [ $($dec:tt)+ ]
                $loop_body:block
                $($post:tt)*
            }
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
                    $($pre)*
                    while $($cond)+
                        invariant $($inv)+
                        decreases $($dec)+
                    $loop_body
                    $($post)*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty
            {
                $($pre)*
                while $($cond)+
                $loop_body
                $($post)*
            }
        )*
    };
}

dual_loop_verified! {
    /// Lexicographic `<` comparator over 32-byte BLAKE3 tie-break digests.
    #[inline]
    #[must_use]
    pub fn tie_hash_32_lt(a: &[u8; 32], b: &[u8; 32]) -> (lt: bool)
        requires []
        ensures [
            lt == spec_bytes32_lt_from(a@, b@, 0),
        ]
    {
        [ let mut i: usize = 0; ]
        @while (i < 32)
            invariant [
                i <= 32,
                a@.len() == 32,
                b@.len() == 32,
                forall|m: int| 0 <= m < (i as int) ==> a@[m] == b@[m],
            ]
            decreases [ 32 - i, ]
        {
            if a[i] != b[i] {
                verus_proof! {
                    lemma_bytes32_lt_step(a@, b@, i as int);
                }
                return a[i] < b[i];
            }
            i += 1;
        }
        verus_proof! {
            lemma_bytes32_lt_step(a@, b@, 31);
            assert(a@[31] == b@[31]);
            assert(spec_bytes32_lt_from(a@, b@, 31) == spec_bytes32_lt_from(a@, b@, 32));
            assert(!spec_bytes32_lt_from(a@, b@, 32));
        }
        false
    }

    #[inline]
    #[must_use]
    fn decay_registers_loop(p_fast: u32, p_slow: u32, ticks_5s: u64) -> (res: (u32, u32))
        requires [
            p_fast <= PENALTY_CEILING,
            p_slow <= PENALTY_CEILING,
        ]
        ensures [
            res.0 <= p_fast,
            res.1 <= p_slow,
            res.0 <= PENALTY_CEILING,
            res.1 <= PENALTY_CEILING,
        ]
    {
        [
            let mut pf = p_fast;
            let mut ps = p_slow;
            let mut t: u64 = 0;
        ]
        @while (t < ticks_5s)
            invariant [
                t <= ticks_5s,
                pf <= p_fast,
                ps <= p_slow,
                pf <= PENALTY_CEILING,
                ps <= PENALTY_CEILING,
            ]
            decreases [ ticks_5s - t, ]
        {
            if pf == 0 && ps == 0 {
                break;
            }
            pf = decay_5s_step(pf, K_FAST_5S_Q32);
            ps = decay_5s_step(ps, K_SLOW_5S_Q32);
            t += 1;
        }
        (pf, ps)
    }
}

dual_verified! {
    /// Law IV Verified quantized 5-step RFC 4271 strict comparator (`a` strictly preferred over `b`).
    #[inline]
    #[must_use]
    pub fn bgp_route_strictly_better(
        a: &VerifiedBgpRouteRank,
        b: &VerifiedBgpRouteRank,
    ) -> (better: bool)
        requires []
        ensures [
            better == spec_bgp_route_strictly_better(*a, *b),
        ]
    {
        let a_med_q16 = quantize_med_q16(a.med_ms);
        let b_med_q16 = quantize_med_q16(b.med_ms);
        if a.local_pref != b.local_pref {
            a.local_pref > b.local_pref
        } else if a.as_hops != b.as_hops {
            a.as_hops < b.as_hops
        } else if a_med_q16 != b_med_q16 {
            a_med_q16 < b_med_q16
        } else if a.flap_pen != b.flap_pen {
            a.flap_pen < b.flap_pen
        } else {
            tie_hash_32_lt(&a.blake3_tie, &b.blake3_tie)
        }
    }
}

dual_impl_verified! {
    impl LoopFreeAsVectorWitness {
        /// Mint an unforgeable Law-III [`LoopFreeAsVectorWitness`] iff `1 <= as_hops <= MAX_AS_HOPS` (`8`),
        /// `!contains_local_peer`, and `!has_non_adjacent_cycle`.
        #[inline]
        #[must_use]
        pub fn try_new(
            as_hops: usize,
            contains_local_peer: bool,
            has_non_adjacent_cycle: bool,
        ) -> (res: Option<LoopFreeAsVectorWitness>)
            requires []
            ensures [
                res.is_some() <==> (
                    1usize <= as_hops
                    && as_hops <= MAX_AS_HOPS
                    && !contains_local_peer
                    && !has_non_adjacent_cycle
                ),
                match res {
                    Some(w) => w.wf() && (w.spec_as_hops() as usize) == as_hops,
                    None => true,
                },
            ]
        {
            if as_hops == 0
                || as_hops > MAX_AS_HOPS
                || contains_local_peer
                || has_non_adjacent_cycle
            {
                None
            } else {
                Some(LoopFreeAsVectorWitness {
                    as_hops: as_hops as u8,
                })
            }
        }

        /// Validated AS hop count (`1..=8`).
        #[inline]
        #[must_use]
        pub fn as_hops(&self) -> (hops: u8)
            requires [ self.wf(), ]
            ensures [
                hops == self.spec_as_hops(),
                1u8 <= hops && (hops as usize) <= MAX_AS_HOPS,
            ]
        {
            self.as_hops
        }
    }
}

dual_impl_verified! {
    impl VerifiedFlapDamper {
        /// Construct a quiescent undamped [`VerifiedFlapDamper`].
        #[inline]
        #[must_use]
        pub fn new() -> (d: Self)
            requires []
            ensures [
                d.wf(),
                d.spec_p_fast() == 0u32,
                d.spec_p_slow() == 0u32,
                !d.spec_suppressed(),
                !d.spec_has_coalesce(),
                !d.spec_has_decay(),
            ]
        {
            Self {
                p_fast: 0,
                p_slow: 0,
                suppressed: false,
                has_coalesce_start: false,
                last_coalesce_start_ms: 0,
                has_last_decay: false,
                last_decay_ms: 0,
            }
        }

        /// Construct a sanitized [`VerifiedFlapDamper`] clamping registers to [`PENALTY_CEILING`]
        /// and enforcing `REUSE_FLOOR` / `SUPPRESS_*_CUTOFF` hysteresis bounds.
        #[inline]
        #[must_use]
        #[allow(clippy::too_many_arguments)]
        pub fn from_parts_sanitized(
            p_fast: u32,
            p_slow: u32,
            suppressed: bool,
            has_coalesce_start: bool,
            last_coalesce_start_ms: u64,
            has_last_decay: bool,
            last_decay_ms: u64,
        ) -> (d: Self)
            requires []
            ensures [
                d.wf(),
                (p_fast == 0u32 && p_slow == 0u32) ==> !d.spec_suppressed(),
            ]
        {
            let pf = if p_fast > PENALTY_CEILING { PENALTY_CEILING } else { p_fast };
            let ps = if p_slow > PENALTY_CEILING { PENALTY_CEILING } else { p_slow };
            let sup = if pf < REUSE_FLOOR && ps < REUSE_FLOOR {
                false
            } else if pf >= SUPPRESS_FAST_CUTOFF || ps >= SUPPRESS_SLOW_CUTOFF {
                true
            } else {
                suppressed
            };
            Self {
                p_fast: pf,
                p_slow: ps,
                suppressed: sup,
                has_coalesce_start,
                last_coalesce_start_ms: if has_coalesce_start { last_coalesce_start_ms } else { 0 },
                has_last_decay,
                last_decay_ms: if has_last_decay { last_decay_ms } else { 0 },
            }
        }

        /// Fast-timescale `Q16.16` penalty register (`<= PENALTY_CEILING`).
        #[inline]
        #[must_use]
        pub fn p_fast(&self) -> (pf: u32)
            requires [ self.wf(), ]
            ensures [ pf == self.spec_p_fast(), pf <= PENALTY_CEILING, ]
        {
            self.p_fast
        }

        /// Slow-timescale `Q16.16` penalty register (`<= PENALTY_CEILING`).
        #[inline]
        #[must_use]
        pub fn p_slow(&self) -> (ps: u32)
            requires [ self.wf(), ]
            ensures [ ps == self.spec_p_slow(), ps <= PENALTY_CEILING, ]
        {
            self.p_slow
        }

        /// Returns `true` iff this route is currently flap-suppressed (`0` export permits).
        #[inline]
        #[must_use]
        pub fn is_suppressed(&self) -> (sup: bool)
            requires [ self.wf(), ]
            ensures [
                sup == self.spec_suppressed(),
                (self.spec_p_fast() >= SUPPRESS_FAST_CUTOFF || self.spec_p_slow() >= SUPPRESS_SLOW_CUTOFF) ==> sup,
                (self.spec_p_fast() < REUSE_FLOOR && self.spec_p_slow() < REUSE_FLOOR) ==> !sup,
            ]
        {
            self.suppressed
        }

        /// Returns `true` when both penalty registers have decayed to `0` (`!suppressed`).
        #[inline]
        #[must_use]
        pub fn is_quiescent(&self) -> (q: bool)
            requires [ self.wf(), ]
            ensures [
                q == (self.spec_p_fast() == 0u32 && self.spec_p_slow() == 0u32 && !self.spec_suppressed()),
            ]
        {
            self.p_fast == 0 && self.p_slow == 0 && !self.suppressed
        }

        /// Combined `Q16.16` penalty (`p_fast + p_slow`).
        #[inline]
        #[must_use]
        pub fn combined_penalty(&self) -> (pen: u64)
            requires [ self.wf(), ]
            ensures [ pen == (self.spec_p_fast() as u64) + (self.spec_p_slow() as u64), ]
        {
            (self.p_fast as u64) + (self.p_slow as u64)
        }

        /// Active mobility coalescing window start timestamp, if any.
        #[inline]
        #[must_use]
        pub fn last_coalesce_start_ms(&self) -> (ts: Option<u64>)
            requires [ self.wf(), ]
            ensures [
                ts.is_some() == self.spec_has_coalesce(),
                match ts {
                    Some(v) => v == self.spec_last_coalesce_ms(),
                    None => true,
                },
            ]
        {
            if self.has_coalesce_start {
                Some(self.last_coalesce_start_ms)
            } else {
                None
            }
        }

        /// Last 5-second decay timestamp in milliseconds, if any.
        #[inline]
        #[must_use]
        pub fn last_decay_ms(&self) -> (ts: Option<u64>)
            requires [ self.wf(), ]
            ensures [
                ts.is_some() == self.spec_has_decay(),
                match ts {
                    Some(v) => v == self.spec_last_decay_ms(),
                    None => true,
                },
            ]
        {
            if self.has_last_decay {
                Some(self.last_decay_ms)
            } else {
                None
            }
        }

        /// Advance exponential decay by `ticks_5s` 5-second steps and enforce hysteresis reuse floor.
        #[inline]
        pub fn decay_ticks(&mut self, ticks_5s: u64) -> (sup: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                sup == final(self).spec_suppressed(),
                final(self).spec_p_fast() <= old(self).spec_p_fast(),
                final(self).spec_p_slow() <= old(self).spec_p_slow(),
                (final(self).spec_p_fast() < REUSE_FLOOR && final(self).spec_p_slow() < REUSE_FLOOR)
                    ==> !final(self).spec_suppressed(),
                (old(self).spec_suppressed()
                    && (final(self).spec_p_fast() >= REUSE_FLOOR || final(self).spec_p_slow() >= REUSE_FLOOR))
                    ==> final(self).spec_suppressed(),
            ]
        {
            let (pf, ps) = decay_registers_loop(self.p_fast, self.p_slow, ticks_5s);
            self.p_fast = pf;
            self.p_slow = ps;
            if self.suppressed && pf < REUSE_FLOOR && ps < REUSE_FLOOR {
                self.suppressed = false;
            } else if pf >= SUPPRESS_FAST_CUTOFF || ps >= SUPPRESS_SLOW_CUTOFF {
                self.suppressed = true;
            }
            self.suppressed
        }

        /// Advance wall-clock/monotonic time in milliseconds, decaying any whole `5,000 ms` intervals.
        #[inline]
        pub fn advance_time_ms(&mut self, now_ms: u64) -> (sup: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                sup == final(self).spec_suppressed(),
                final(self).spec_p_fast() <= old(self).spec_p_fast(),
                final(self).spec_p_slow() <= old(self).spec_p_slow(),
            ]
        {
            if !self.has_last_decay {
                self.has_last_decay = true;
                self.last_decay_ms = now_ms;
            } else if now_ms > self.last_decay_ms {
                let elapsed_ms = now_ms - self.last_decay_ms;
                let ticks = elapsed_ms / FLAP_DECAY_TICK_MS;
                if ticks > 0 {
                    verus_proof! {
                        assert(ticks * FLAP_DECAY_TICK_MS <= elapsed_ms) by (nonlinear_arith)
                            requires ticks == elapsed_ms / FLAP_DECAY_TICK_MS;
                    }
                    let next_decay_ms = self.last_decay_ms + ticks * FLAP_DECAY_TICK_MS;
                    let _ = self.decay_ticks(ticks);
                    self.has_last_decay = true;
                    self.last_decay_ms = next_decay_ms;
                }
            }
            self.suppressed
        }

        /// Record a single flap penalty step after time advancement (Law II: each non-coalesced
        /// flap adds `>= PENALTY_HANDOFF_FAST = 16_384_000`, reaching `SUPPRESS_FAST_CUTOFF = 196_608_000`
        /// in at most `12` flaps).
        #[inline]
        pub fn apply_flap_penalty_step(&mut self, now_ms: u64, kind_code: u8) -> (sup: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                sup == final(self).spec_suppressed(),
                (kind_code != FLAP_KIND_WITHDRAWAL
                    && old(self).spec_has_coalesce()
                    && now_ms >= old(self).spec_last_coalesce_ms()
                    && (now_ms - old(self).spec_last_coalesce_ms()) <= MOBILITY_COALESCE_WINDOW_MS) ==> (
                    *final(self) == *old(self)
                ),
                (!old(self).spec_has_coalesce()
                    && kind_code == FLAP_KIND_VERIFIED_HANDOFF
                    && old(self).spec_p_fast() == 0u32
                    && old(self).spec_p_slow() == 0u32
                    && !old(self).spec_suppressed()) ==> (
                    final(self).spec_p_fast() == PENALTY_HANDOFF_FAST
                    && final(self).spec_p_slow() == PENALTY_HANDOFF_SLOW
                    && !final(self).spec_suppressed()
                ),
                ((kind_code == FLAP_KIND_WITHDRAWAL
                    || !old(self).spec_has_coalesce()
                    || now_ms < old(self).spec_last_coalesce_ms()
                    || (now_ms - old(self).spec_last_coalesce_ms()) > MOBILITY_COALESCE_WINDOW_MS)
                    && (old(self).spec_p_fast() as nat) + (PENALTY_HANDOFF_FAST as nat) >= (SUPPRESS_FAST_CUTOFF as nat))
                    ==> final(self).spec_suppressed(),
            ]
        {
            let is_coalescible = kind_code != FLAP_KIND_WITHDRAWAL;
            if is_coalescible {
                if self.has_coalesce_start
                    && now_ms >= self.last_coalesce_start_ms
                    && (now_ms - self.last_coalesce_start_ms) <= MOBILITY_COALESCE_WINDOW_MS
                {
                    return self.suppressed;
                }
                self.has_coalesce_start = true;
                self.last_coalesce_start_ms = now_ms;
            }
            let (add_fast, add_slow) = if kind_code == FLAP_KIND_WITHDRAWAL {
                (PENALTY_WITHDRAWAL_FAST, PENALTY_WITHDRAWAL_SLOW)
            } else if kind_code == FLAP_KIND_ATTR_CHANGE {
                (PENALTY_ATTR_FAST, PENALTY_ATTR_SLOW)
            } else if kind_code == FLAP_KIND_UNFLAGGED_MOBILITY {
                (PENALTY_UNFLAGGED_COALESCE_FAST, PENALTY_UNFLAGGED_COALESCE_SLOW)
            } else {
                (PENALTY_HANDOFF_FAST, PENALTY_HANDOFF_SLOW)
            };
            let raw_fast = self.p_fast.saturating_add(add_fast);
            let new_fast = if raw_fast > PENALTY_CEILING { PENALTY_CEILING } else { raw_fast };
            let raw_slow = self.p_slow.saturating_add(add_slow);
            let new_slow = if raw_slow > PENALTY_CEILING { PENALTY_CEILING } else { raw_slow };
            let new_suppressed = self.suppressed
                || new_fast >= SUPPRESS_FAST_CUTOFF
                || new_slow >= SUPPRESS_SLOW_CUTOFF;
            self.p_fast = new_fast;
            self.p_slow = new_slow;
            self.suppressed = new_suppressed;
            self.suppressed
        }

        /// Advance decay to `now_ms` and record a flap event of `kind_code`.
        #[inline]
        pub fn record_event(&mut self, now_ms: u64, kind_code: u8) -> (sup: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                sup == final(self).spec_suppressed(),
            ]
        {
            let _ = self.advance_time_ms(now_ms);
            self.apply_flap_penalty_step(now_ms, kind_code)
        }
    }
}

dual_impl_verified! {
    impl VerifiedBgpRibMachine {
        /// Construct a new bounded [`VerifiedBgpRibMachine`] (`0` routes, `0` dampers, `1` local ULA).
        #[inline]
        #[must_use]
        pub fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_route_count() == 0usize,
                m.spec_damper_count() == 0usize,
                m.spec_ula_count() == 1usize,
                m.spec_max_as_hops() == 0u8,
            ]
        {
            Self {
                route_count: 0,
                damper_count: 0,
                ula_count: 1,
                max_installed_as_hops: 0,
            }
        }

        /// Active candidate route count (`<= MAX_FIB_ROUTES = 4,096`).
        #[inline]
        #[must_use]
        pub fn route_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_route_count(), n <= MAX_FIB_ROUTES, ]
        {
            self.route_count
        }

        /// Active tracked flap damper count (`<= MAX_FIB_DAMPERS = 12,288`).
        #[inline]
        #[must_use]
        pub fn damper_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_damper_count(), n <= MAX_FIB_DAMPERS, ]
        {
            self.damper_count
        }

        /// Active reverse ULA directory entry count (`1..=MAX_ULA_DIRECTORY_ENTRIES = 4,096`).
        #[inline]
        #[must_use]
        pub fn ula_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [
                n == self.spec_ula_count(),
                1usize <= n && n <= MAX_ULA_DIRECTORY_ENTRIES,
            ]
        {
            self.ula_count
        }

        /// Maximum `AS_PATH` hop length across installed routes (`<= MAX_AS_HOPS = 8`).
        #[inline]
        #[must_use]
        pub fn max_installed_as_hops(&self) -> (h: u8)
            requires [ self.wf(), ]
            ensures [
                h == self.spec_max_as_hops(),
                (h as usize) <= MAX_AS_HOPS,
            ]
        {
            self.max_installed_as_hops
        }

        /// Law I + Law II + Law III + Law IV route announcement & bounded installation transition:
        /// - Requires [`LoopFreeAsVectorWitness`] (`1 <= as_hops <= 8`),
        /// - Enforces `next_route_count <= MAX_FIB_ROUTES`, `next_damper_count <= MAX_FIB_DAMPERS`,
        ///   and `1 <= next_ula_count <= MAX_ULA_DIRECTORY_ENTRIES`,
        /// - Emits `0` export permits when damped OR when an incumbent best route exists and
        ///   `!spec_bgp_route_strictly_better(candidate, incumbent_best)` (duplicate/sub-16ms-jitter/inferior).
        #[inline]
        #[allow(clippy::too_many_arguments)]
        pub fn step_announce_route(
            &mut self,
            witness: LoopFreeAsVectorWitness,
            next_route_count: usize,
            next_damper_count: usize,
            next_ula_count: usize,
            candidate_is_damped: bool,
            has_incumbent_best: bool,
            candidate: VerifiedBgpRouteRank,
            incumbent_best: VerifiedBgpRouteRank,
        ) -> (out: BgpRibAnnounceOutcome)
            requires [
                old(self).wf(),
                witness.wf(),
                next_route_count <= MAX_FIB_ROUTES,
                next_damper_count <= MAX_FIB_DAMPERS,
                1usize <= next_ula_count && next_ula_count <= MAX_ULA_DIRECTORY_ENTRIES,
            ]
            ensures [
                final(self).wf(),
                out.installed,
                out.export_permits <= 1u8,
                candidate_is_damped ==> out.export_permits == 0u8,
                (has_incumbent_best && !spec_bgp_route_strictly_better(candidate, incumbent_best))
                    ==> out.export_permits == 0u8,
                (out.export_permits == 1u8) <==> (
                    !candidate_is_damped
                    && (!has_incumbent_best || spec_bgp_route_strictly_better(candidate, incumbent_best))
                ),
                final(self).spec_route_count() == next_route_count,
                final(self).spec_damper_count() == next_damper_count,
                final(self).spec_ula_count() == next_ula_count,
                (final(self).spec_max_as_hops() as usize) <= MAX_AS_HOPS,
            ]
        {
            let hops = witness.as_hops();
            self.route_count = next_route_count;
            self.damper_count = next_damper_count;
            self.ula_count = next_ula_count;
            if next_route_count == 0 {
                self.max_installed_as_hops = 0;
            } else if hops > self.max_installed_as_hops {
                self.max_installed_as_hops = hops;
            }
            let export_permits = if candidate_is_damped {
                0u8
            } else if !has_incumbent_best || bgp_route_strictly_better(&candidate, &incumbent_best) {
                1u8
            } else {
                0u8
            };
            BgpRibAnnounceOutcome {
                installed: true,
                export_permits,
            }
        }

        /// Synchronize bounded collection cardinalities after route removal, damper GC/eviction,
        /// or ephemeral route expiry while preserving Law I bounds.
        #[inline]
        pub fn step_sync_bounded_tables(
            &mut self,
            next_route_count: usize,
            next_damper_count: usize,
            next_ula_count: usize,
            next_max_as_hops: u8,
        ) -> (ok: bool)
            requires [
                old(self).wf(),
                next_route_count <= MAX_FIB_ROUTES,
                next_damper_count <= MAX_FIB_DAMPERS,
                1usize <= next_ula_count && next_ula_count <= MAX_ULA_DIRECTORY_ENTRIES,
                (next_max_as_hops as usize) <= MAX_AS_HOPS,
                next_route_count == 0usize ==> next_max_as_hops == 0u8,
            ]
            ensures [
                final(self).wf(),
                ok,
                final(self).spec_route_count() == next_route_count,
                final(self).spec_damper_count() == next_damper_count,
                final(self).spec_ula_count() == next_ula_count,
                final(self).spec_max_as_hops() == next_max_as_hops,
            ]
        {
            self.route_count = next_route_count;
            self.damper_count = next_damper_count;
            self.ula_count = next_ula_count;
            self.max_installed_as_hops = next_max_as_hops;
            true
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedFlapDamper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedBgpRibMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    proof fn lemma_bytes32_lt_irreflexive(a: Seq<u8>, idx: int)
        ensures !spec_bytes32_lt_from(a, a, idx),
        decreases (if idx < 32 { 32 - idx } else { 0 }),
    {
        if 0 <= idx && idx < 32 && a.len() >= 32 {
            lemma_bytes32_lt_irreflexive(a, idx + 1);
        }
    }

    proof fn lemma_bytes32_lt_asymmetric(a: Seq<u8>, b: Seq<u8>, idx: int)
        requires spec_bytes32_lt_from(a, b, idx),
        ensures !spec_bytes32_lt_from(b, a, idx),
        decreases (if idx < 32 { 32 - idx } else { 0 }),
    {
        if a[idx] == b[idx] {
            lemma_bytes32_lt_asymmetric(a, b, idx + 1);
        }
    }

    proof fn lemma_bytes32_lt_transitive(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>, idx: int)
        requires
            spec_bytes32_lt_from(a, b, idx),
            spec_bytes32_lt_from(b, c, idx),
        ensures
            spec_bytes32_lt_from(a, c, idx),
        decreases (if idx < 32 { 32 - idx } else { 0 }),
    {
        if a[idx] == b[idx] && b[idx] == c[idx] {
            lemma_bytes32_lt_transitive(a, b, c, idx + 1);
        }
    }

    proof fn lemma_bytes32_lt_trichotomy(a: Seq<u8>, b: Seq<u8>, idx: int)
        requires
            a.len() == 32,
            b.len() == 32,
            0 <= idx <= 32,
        ensures
            (forall|k: int| idx <= k < 32 ==> a[k] == b[k])
            || spec_bytes32_lt_from(a, b, idx)
            || spec_bytes32_lt_from(b, a, idx),
        decreases 32 - idx,
    {
        if idx < 32 && a[idx] == b[idx] {
            lemma_bytes32_lt_trichotomy(a, b, idx + 1);
        }
    }

    /// Law IV Theorem: `spec_bgp_route_strictly_better` over quantized
    /// `(local_pref DESC, as_hops ASC, med_q16 ASC, flap_pen ASC, blake3_tie ASC)`
    /// (`med_q16 = (med_ms / 16) * 16`) is irreflexive, asymmetric, transitive, and total
    /// up to quantized tuple equivalence.
    pub proof fn theorem_bgp_route_strictly_better_irreflexive_and_transitive(
        a: VerifiedBgpRouteRank,
        b: VerifiedBgpRouteRank,
        c: VerifiedBgpRouteRank,
    )
        ensures
            !spec_bgp_route_strictly_better(a, a),
            spec_bgp_route_strictly_better(a, b) ==> !spec_bgp_route_strictly_better(b, a),
            (spec_bgp_route_strictly_better(a, b) && spec_bgp_route_strictly_better(b, c))
                ==> spec_bgp_route_strictly_better(a, c),
            (a.local_pref == b.local_pref
                && a.as_hops == b.as_hops
                && spec_quantize_med_q16(a.med_ms) == spec_quantize_med_q16(b.med_ms)
                && a.flap_pen == b.flap_pen
                && (forall|k: int| 0 <= k < 32 ==> a.blake3_tie@[k] == b.blake3_tie@[k]))
                || spec_bgp_route_strictly_better(a, b)
                || spec_bgp_route_strictly_better(b, a),
    {
        lemma_bytes32_lt_irreflexive(a.blake3_tie@, 0);
        if spec_bytes32_lt_from(a.blake3_tie@, b.blake3_tie@, 0) {
            lemma_bytes32_lt_asymmetric(a.blake3_tie@, b.blake3_tie@, 0);
        }
        if spec_bytes32_lt_from(a.blake3_tie@, b.blake3_tie@, 0)
            && spec_bytes32_lt_from(b.blake3_tie@, c.blake3_tie@, 0)
        {
            lemma_bytes32_lt_transitive(a.blake3_tie@, b.blake3_tie@, c.blake3_tie@, 0);
        }
        lemma_bytes32_lt_trichotomy(a.blake3_tie@, b.blake3_tie@, 0);
    }

    /// Law II Theorem: `12` non-coalesced route flaps unconditionally breach `SUPPRESS_FAST_CUTOFF`
    /// across ALL flap event kinds (`Withdrawal`, `AttributeChange`, `UnflaggedMobility`,
    /// and even minimum-penalty `VerifiedMobilityHandoff`), suppressing route export (`0` permits).
    pub proof fn theorem_flap_damper_suppresses_within_12_flaps(
        add_each: nat,
         outbound_tier: u8,
    )
        requires
            add_each >= (PENALTY_HANDOFF_FAST as nat),
        ensures
            12nat * (PENALTY_HANDOFF_FAST as nat) == (SUPPRESS_FAST_CUTOFF as nat),
            12nat * add_each >= (SUPPRESS_FAST_CUTOFF as nat),
            !export_policy_allowed_spec(
                TIER_TRUSTED_PEER, outbound_tier, true, true, true, 1usize,
                true, false, false, true,
            ),
    {
        assert(12nat * (PENALTY_HANDOFF_FAST as nat) == (SUPPRESS_FAST_CUTOFF as nat)) by (compute);
        assert(12nat * add_each >= 12nat * (PENALTY_HANDOFF_FAST as nat)) by (nonlinear_arith)
            requires add_each >= (PENALTY_HANDOFF_FAST as nat);
    }

    proof fn lemma_valley_free_no_unauthorized_friend_transit(as_path_len: usize)
        ensures
            !export_policy_allowed_spec(
                TIER_TRUSTED_PEER, TIER_TRUSTED_PEER, false, false, false, as_path_len,
                false, false, false, false,
            ),
            !export_policy_allowed_spec(
                TIER_EPHEMERAL_DIRECT, TIER_SELF_MESH, true, false, false, 1usize,
                false, false, false, true,
            ),
            !ephemeral_inbound_valid_spec(1usize, EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS),
    {
    }

    proof fn lemma_self_mesh_permits_intra_user_transit()
        ensures
            export_policy_allowed_spec(
                TIER_SELF_MESH, TIER_SELF_MESH, true, true, true, 1usize,
                false, false, false, false,
            ),
    {
    }

    proof fn lemma_trusted_peer_export_iff_local_self_mesh_or_live_lease(
        inbound_tier: u8,
        outbound_shares_local_root: bool,
        inbound_shares_local_root: bool,
        origin_is_local_self_mesh: bool,
        as_path_len: usize,
        has_valid_lease: bool,
    )
        requires
            inbound_tier != TIER_EPHEMERAL_DIRECT,
            1 <= as_path_len && as_path_len <= MAX_AS_HOPS,
        ensures
            export_policy_allowed_spec(
                inbound_tier,
                TIER_TRUSTED_PEER,
                outbound_shares_local_root,
                inbound_shares_local_root,
                origin_is_local_self_mesh,
                as_path_len,
                false,
                false,
                false,
                has_valid_lease,
            ) <==> (origin_is_local_self_mesh || has_valid_lease),
    {
    }

    proof fn lemma_fib_comparator_total_order(
        a_lp: u32, a_hops: usize, a_med: u32, a_flap: u64, a_tie: u64,
        b_lp: u32, b_hops: usize, b_med: u32, b_flap: u64, b_tie: u64,
        c_lp: u32, c_hops: usize, c_med: u32, c_flap: u64, c_tie: u64,
    )
        ensures
            route_sort_cmp_spec(a_lp, a_hops, a_med, a_flap, a_lp, a_hops, a_med, a_flap, 0i8) == 0i8,
            ({
                let ab_tie: i8 = if a_tie < b_tie { -1i8 } else if a_tie > b_tie { 1i8 } else { 0i8 };
                let ba_tie: i8 = if b_tie < a_tie { -1i8 } else if b_tie > a_tie { 1i8 } else { 0i8 };
                let ab = route_sort_cmp_spec(a_lp, a_hops, a_med, a_flap, b_lp, b_hops, b_med, b_flap, ab_tie);
                let ba = route_sort_cmp_spec(b_lp, b_hops, b_med, b_flap, a_lp, a_hops, a_med, a_flap, ba_tie);
                (ab == -1i8 <==> ba == 1i8)
                    && (ab == 0i8 <==> (a_lp == b_lp && a_hops == b_hops && a_med == b_med && a_flap == b_flap && a_tie == b_tie))
            }),
            ({
                let ab_tie: i8 = if a_tie < b_tie { -1i8 } else if a_tie > b_tie { 1i8 } else { 0i8 };
                let bc_tie: i8 = if b_tie < c_tie { -1i8 } else if b_tie > c_tie { 1i8 } else { 0i8 };
                let ac_tie: i8 = if a_tie < c_tie { -1i8 } else if a_tie > c_tie { 1i8 } else { 0i8 };
                let ab = route_sort_cmp_spec(a_lp, a_hops, a_med, a_flap, b_lp, b_hops, b_med, b_flap, ab_tie);
                let bc = route_sort_cmp_spec(b_lp, b_hops, b_med, b_flap, c_lp, c_hops, c_med, c_flap, bc_tie);
                let ac = route_sort_cmp_spec(a_lp, a_hops, a_med, a_flap, c_lp, c_hops, c_med, c_flap, ac_tie);
                (ab <= 0i8 && bc <= 0i8) ==> ac <= 0i8
            }),
    {
    }

    pub open spec fn slow_decay_ticks_spec(p: nat, ticks: nat) -> nat
        decreases ticks,
    {
        if ticks == 0 {
            p
        } else {
            let prev = slow_decay_ticks_spec(p, (ticks - 1) as nat);
            (prev * (K_SLOW_5S_Q32 as nat)) / (Q32_ONE as nat)
        }
    }

    spec fn pow_999517(k: nat) -> nat
        decreases k,
    {
        if k == 0 { 1nat } else { pow_999517((k - 1) as nat) * 999_517nat }
    }

    spec fn pow_1m(k: nat) -> nat
        decreases k,
    {
        if k == 0 { 1nat } else { pow_1m((k - 1) as nat) * 1_000_000nat }
    }

    spec fn scaled_999517(t: nat) -> nat
        decreases t,
    {
        if t == 0 {
            1_000_000_000nat
        } else {
            (scaled_999517((t - 1) as nat) * 999_517nat) / 1_000_000nat
        }
    }

    proof fn lemma_scaled_999517_at_181()
        ensures scaled_999517(181nat) >= 916_000_000nat,
    {
        assert(scaled_999517(181nat) >= 916_000_000nat) by (compute);
    }

    proof fn lemma_scaled_999517_monotone(t: nat)
        requires t <= 181nat,
        ensures scaled_999517(t) >= scaled_999517(181nat),
        decreases 181nat - t,
    {
        if t < 181nat {
            lemma_scaled_999517_monotone(t + 1nat);
            assert(scaled_999517(t) >= scaled_999517(t + 1nat)) by (nonlinear_arith)
                requires scaled_999517(t + 1nat) == (scaled_999517(t) * 999_517nat) / 1_000_000nat;
        }
    }

    proof fn lemma_pow_ratio_scaled(t: nat)
        requires t <= 181nat,
        ensures
            pow_999517(t) * 1_000_000_000nat >= scaled_999517(t) * pow_1m(t),
            scaled_999517(t) >= 916_000_000nat,
            pow_1m(t) > 0,
        decreases t,
    {
        if t == 0 {
            assert(pow_999517(t) == 1nat);
            assert(pow_1m(t) == 1nat);
            assert(scaled_999517(t) == 1_000_000_000nat);
            assert(pow_999517(t) * 1_000_000_000nat >= scaled_999517(t) * pow_1m(t)) by (nonlinear_arith)
                requires pow_999517(t) == 1nat, pow_1m(t) == 1nat, scaled_999517(t) == 1_000_000_000nat;
        } else {
            lemma_pow_ratio_scaled((t - 1) as nat);
            assert(scaled_999517(t) * 1_000_000nat <= scaled_999517((t - 1) as nat) * 999_517nat) by (nonlinear_arith)
                requires scaled_999517(t) == (scaled_999517((t - 1) as nat) * 999_517nat) / 1_000_000nat;
            assert(pow_999517(t) * 1_000_000_000nat * 1_000_000nat >= scaled_999517(t) * pow_1m(t) * 1_000_000nat)
                by (nonlinear_arith)
                requires
                    pow_999517((t - 1) as nat) * 1_000_000_000nat >= scaled_999517((t - 1) as nat) * pow_1m((t - 1) as nat),
                    pow_999517(t) == pow_999517((t - 1) as nat) * 999_517nat,
                    pow_1m(t) == pow_1m((t - 1) as nat) * 1_000_000nat,
                    scaled_999517(t) * 1_000_000nat <= scaled_999517((t - 1) as nat) * 999_517nat;
            assert(pow_999517(t) * 1_000_000_000nat >= scaled_999517(t) * pow_1m(t)) by (nonlinear_arith)
                requires pow_999517(t) * 1_000_000_000nat * 1_000_000nat >= scaled_999517(t) * pow_1m(t) * 1_000_000nat;
            lemma_scaled_999517_monotone(t);
            lemma_scaled_999517_at_181();
        }
    }

    proof fn lemma_pow_ratio_181(t: nat)
        requires t <= 181nat,
        ensures pow_999517(t) * 1_000_000nat >= 916_000nat * pow_1m(t), pow_1m(t) > 0,
        decreases t,
    {
        lemma_pow_ratio_scaled(t);
        assert(pow_999517(t) * 1_000_000nat >= 916_000nat * pow_1m(t)) by (nonlinear_arith)
            requires
                pow_999517(t) * 1_000_000_000nat >= scaled_999517(t) * pow_1m(t),
                scaled_999517(t) >= 916_000_000nat;
    }

    proof fn lemma_slow_decay_ticks_lower_aux(p: nat, t: nat)
        requires p >= 30_000_000nat, t <= 181nat,
        ensures
            slow_decay_ticks_spec(p, t) * pow_1m(t) >= p * pow_999517(t),
            slow_decay_ticks_spec(p, t) >= (p * 916_000nat) / 1_000_000nat,
        decreases t,
    {
        if t == 0 {
            assert(pow_1m(0) == 1nat);
            assert(pow_999517(0) == 1nat);
        } else {
            lemma_slow_decay_ticks_lower_aux(p, (t - 1) as nat);
            let prev = slow_decay_ticks_spec(p, (t - 1) as nat);
            assert(prev >= 20_000_000nat) by (nonlinear_arith)
                requires p >= 30_000_000nat, prev >= (p * 916_000nat) / 1_000_000nat;
            assert((prev * (K_SLOW_5S_Q32 as nat)) / (Q32_ONE as nat) * 1_000_000nat >= prev * 999_517nat)
                by (nonlinear_arith)
                requires prev >= 20_000_000nat, K_SLOW_5S_Q32 == 4_292_900_401u32, Q32_ONE == 4_294_967_296u64;
            let next = (prev * (K_SLOW_5S_Q32 as nat)) / (Q32_ONE as nat);
            assert(next * pow_1m(t) >= p * pow_999517(t)) by (nonlinear_arith)
                requires
                    prev * pow_1m((t - 1) as nat) >= p * pow_999517((t - 1) as nat),
                    next * 1_000_000nat >= prev * 999_517nat,
                    pow_1m(t) == pow_1m((t - 1) as nat) * 1_000_000nat,
                    pow_999517(t) == pow_999517((t - 1) as nat) * 999_517nat;
            lemma_pow_ratio_181(t);
            assert(next >= (p * 916_000nat) / 1_000_000nat) by (nonlinear_arith)
                requires
                    next * pow_1m(t) >= p * pow_999517(t),
                    pow_999517(t) * 1_000_000nat >= 916_000nat * pow_1m(t),
                    pow_1m(t) > 0;
        }
    }

    proof fn lemma_slow_decay_181_lower_bound(p: nat)
        requires p >= 39_321_600nat,
        ensures slow_decay_ticks_spec(p, 181nat) >= (p * 916_000nat) / 1_000_000nat,
    {
        lemma_slow_decay_ticks_lower_aux(p, 181nat);
        lemma_pow_ratio_181(181nat);
        assert(slow_decay_ticks_spec(p, 181nat) >= (p * 916_000nat) / 1_000_000nat);
    }

    pub proof fn lemma_905s_attacker_breaches_p_slow()
        ensures ({
            let p1 = PENALTY_WITHDRAWAL_SLOW as nat;
            let p2 = slow_decay_ticks_spec(p1, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
            let p3 = slow_decay_ticks_spec(p2, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
            let p4 = slow_decay_ticks_spec(p3, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
            let p5 = slow_decay_ticks_spec(p4, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
            p5 >= (SUPPRESS_SLOW_CUTOFF as nat)
        }),
    {
        let p1 = PENALTY_WITHDRAWAL_SLOW as nat;
        lemma_slow_decay_181_lower_bound(p1);
        let p2 = slow_decay_ticks_spec(p1, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
        lemma_slow_decay_181_lower_bound(p2);
        let p3 = slow_decay_ticks_spec(p2, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
        lemma_slow_decay_181_lower_bound(p3);
        let p4 = slow_decay_ticks_spec(p3, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
        lemma_slow_decay_181_lower_bound(p4);
        let p5 = slow_decay_ticks_spec(p4, 181nat) + (PENALTY_WITHDRAWAL_SLOW as nat);
        assert(p5 >= (SUPPRESS_SLOW_CUTOFF as nat));
    }

    pub proof fn lemma_hyperbolic_impedance_monotone_and_bounded(u1: int, u2: int, max_b: int)
        requires 0 <= u1 <= u2, max_b > 0,
        ensures ({
            let q16: int = 65_536;
            let q16_sq: int = q16 * q16;
            let clamp: int = (q16 * 95) / 100;
            let r1 = (u1 * q16) / max_b;
            let r2 = (u2 * q16) / max_b;
            let c1 = if r1 > clamp { clamp } else { r1 };
            let c2 = if r2 > clamp { clamp } else { r2 };
            let imp1 = q16_sq / (q16 - c1);
            let imp2 = q16_sq / (q16 - c2);
            imp1 >= q16 && imp1 <= imp2 && imp2 <= q16_sq / (q16 - clamp)
        }),
    {
        let q16: int = 65_536;
        let q16_sq: int = q16 * q16;
        let clamp: int = (q16 * 95) / 100;
        let r1 = (u1 * q16) / max_b;
        let r2 = (u2 * q16) / max_b;
        let c1 = if r1 > clamp { clamp } else { r1 };
        let c2 = if r2 > clamp { clamp } else { r2 };
        assert(0 <= r1 && r1 <= r2) by (nonlinear_arith)
            requires 0 <= u1 <= u2, max_b > 0, q16 == 65_536, r1 == (u1 * q16) / max_b, r2 == (u2 * q16) / max_b;
        assert(0 <= c1 <= c2 <= clamp);
        let d1 = q16 - c1;
        let d2 = q16 - c2;
        let dmax = q16 - clamp;
        assert(0 < dmax <= d2 <= d1 <= q16);
        assert(q16_sq / d1 >= q16 && q16_sq / d1 <= q16_sq / d2 && q16_sq / d2 <= q16_sq / dmax) by (nonlinear_arith)
            requires q16 == 65_536, q16_sq == q16 * q16, 0 < dmax <= d2 <= d1 <= q16;
    }

    pub proof fn lemma_smoothstep_ecn_monotone_and_bounded(x1: int, x2: int)
        requires 0 <= x1 <= x2 <= 4_294_967_296,
        ensures ({
            let q: int = 4_294_967_296;
            let p1 = x1 * x1 * (3 * q - 2 * x1);
            let p2 = x2 * x2 * (3 * q - 2 * x2);
            0 <= p1 && p1 <= p2 && p2 <= q * q * q
        }),
    {
        let q: int = 4_294_967_296;
        assert(0 <= x1 * x1 * (3 * q - 2 * x1) && x1 * x1 * (3 * q - 2 * x1) <= x2 * x2 * (3 * q - 2 * x2)
            && x2 * x2 * (3 * q - 2 * x2) <= q * q * q) by (nonlinear_arith)
            requires 0 <= x1 <= x2 <= q;
    }
}
