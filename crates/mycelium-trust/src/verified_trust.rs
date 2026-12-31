// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Production Execution Kernels (`mycelium-trust::verified_trust`).

#[cfg(verus_keep_ghost)]
use vstd::{assert_seqs_equal, assert_sets_equal};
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

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! assert_seqs_equal {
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

dual_consts! {
    /// `1.0` in `Q0.32` fixed-point representation (`2^32 = 4_294_967_296`).
    pub const Q32_ONE: u64 = 4_294_967_296;
    /// `0.5` in `Q0.32` fixed-point representation (`2^31 = 2_147_483_648`).
    pub const Q32_HALF: u64 = 2_147_483_648;
    /// `1.0` in `Q0.16` fixed-point representation (`65_536`).
    pub const Q16_ONE: u64 = 65_536;
    /// EigenTrust damping factor `alpha = 0.25` in `Q0.32` (`2^30 = 1_073_741_824`).
    pub const ALPHA_Q32: u64 = 1_073_741_824;
    /// EigenTrust continuation factor `1 - alpha = 0.75` in `Q0.32` (`3 * 2^30 = 3_221_225_472`).
    pub const ONE_MINUS_ALPHA_Q32: u64 = 3_221_225_472;
    /// Number of deterministic power iterations executed by the EigenTrust engine.
    pub const EIGENTRUST_ITERATIONS: usize = 32;
    /// Maximum number of nodes (local self + 3-hop neighbors) in a neighborhood graph.
    pub const MAX_NEIGHBORHOOD_PEERS: usize = 4_096;
    /// 64 MiB Metabolic Prudence Self-Reserve in KiB (`64 * 1024 = 65_536 KiB`).
    pub const METABOLIC_SELF_RESERVE_KIB: u64 = 65_536;
    /// NK Missing-Self ceiling (`0.0800` in `Q0.32`).
    pub const TAU_MISSING_SELF_Q32: u32 = 343_597_383;
    /// Trusted relay gate (`0.1500` in `Q0.32`).
    pub const TAU_TRUSTED_Q32: u32 = 0x2666_6666;
    /// Boehm Reverse Dominance Cap (`0.2000` in `Q0.32` = `858_993_459`).
    pub const REVERSE_DOMINANCE_CAP_Q32: u32 = 858_993_459;
    /// Intimate Dunbar-50 social degree reference (`50`).
    pub const INTIMATE_DUNBAR50_DEGREE: u64 = 50;
    /// Spam influencer hub out-degree reference (`10_000`).
    pub const SPAM_INFLUENCER_HUB_DEGREE: u64 = 10_000;
    /// Gauss conserved per-edge trust flux for degree `50` (`floor(2^32 / 50)`).
    pub const DUNBAR50_PER_EDGE_FLUX_Q32: u64 = 85_899_345;
    /// Gauss conserved per-edge trust flux for degree `10_000` (`floor(2^32 / 10_000)`).
    pub const SPAM_HUB_PER_EDGE_FLUX_Q32: u64 = 429_496;
    /// Hyphal reciprocal equilibrium conductance in `Q0.16` (`0.5000 = 32_768`).
    pub const HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16: u64 = 32_768;
    /// MBML defector conductance threshold in `Q0.16` (`0.2000 = 13_107`).
    pub const MBML_DEFECTOR_Q16: u64 = 13_107;
    /// Mandatory 48-hour cooldown (`172_800_000 ms`) after unblocking before re-blocking is allowed.
    pub const REBLOCK_COOLDOWN_MS: u64 = 48 * 3_600 * 1_000;
    /// Minimum distinct graph-independent reporter clusters (`d >= 3` / distinct provenance trees) to trigger a tribunal.
    pub const MIN_TRIBUNAL_INDEPENDENT_CLUSTERS: u32 = 3;
    /// Minimum substantive (non-abstain) juror votes before enforcing the rolling entropy floor.
    pub const JUROR_ENTROPY_MIN_VOTES: u64 = 6;
    /// Maximum modal vote share (`85%`) permitted once a juror reaches `JUROR_ENTROPY_MIN_VOTES`.
    pub const JUROR_MAX_MODE_SHARE_PCT: u64 = 85;
    /// Standing decay penalty (`0.0625` in `Q16` = `4_096`) applied when a juror violates the entropy floor.
    pub const ENTROPY_FLOOR_PENALTY_Q16: u32 = 4_096;
    /// Community Note `Helpful` rating (`+1.0` in signed `Q16` = `+65_536`).
    pub const NOTE_RATING_HELPFUL_Q16: i32 = 65_536;
    /// Community Note `Somewhat` rating (`+0.25` in signed `Q16` = `+16_384`).
    pub const NOTE_RATING_SOMEWHAT_Q16: i32 = 16_384;
    /// Community Note `NotHelpful` rating (`-1.0` in signed `Q16` = `-65_536`).
    pub const NOTE_RATING_NOT_HELPFUL_Q16: i32 = -65_536;
    /// Lower bound (`-2.0` in signed `Q16` = `-131_072`) for 2D bridging matrix factorization parameters.
    pub const MF_PARAM_MIN_Q16: i32 = -131_072;
    /// Upper bound (`+2.0` in signed `Q16` = `+131_072`) for 2D bridging matrix factorization parameters.
    pub const MF_PARAM_MAX_Q16: i32 = 131_072;
    /// Minimum distinct rater clusters (`2`) required for cross-cluster bridging consensus.
    pub const MIN_BRIDGING_CLUSTERS: u32 = 2;
    /// Initial Wald `SPRT` blind tribunal panel size (`J_0 = 7`).
    pub const SPRT_INITIAL_PANEL_SIZE: u8 = 7;
    /// First gray-zone expanded Wald `SPRT` panel size (`J_1 = 15`).
    pub const SPRT_SECOND_PANEL_SIZE: u8 = 15;
    /// Maximum terminal Wald `SPRT` panel size (`J_2 = 23`).
    pub const SPRT_MAX_PANEL_SIZE: u8 = 23;
    /// Compact kernel verdict tag for immediate final `Exonerate` (`0`).
    pub const SPRT_TAG_EXONERATE: u8 = 0;
    /// Compact kernel verdict tag for automatic gray-zone expansion to `J_1 = 15` (`1`).
    pub const SPRT_TAG_EXPAND_15: u8 = 1;
    /// Compact kernel verdict tag for immediate final `Indict` (`2`).
    pub const SPRT_TAG_INDICT: u8 = 2;
    /// Compact kernel verdict tag for automatic gray-zone expansion to `J_2 = 23` (`3`).
    pub const SPRT_TAG_EXPAND_23: u8 = 3;
    /// Compact kernel verdict tag when `< 7` votes have been cast (`ExpandPanel(7)` = `4`).
    pub const SPRT_TAG_EXPAND_7: u8 = 4;
    /// First-time offender protective sentencing quantile `gamma(0) = 0.50` in `Q16` (`32_768`).
    pub const GAMMA_MIN_Q16: u32 = 32_768;
    /// Repeat-offender maximum protective sentencing quantile `gamma_max = 0.75` in `Q16` (`49_152`).
    pub const GAMMA_MAX_Q16: u32 = 49_152;
    /// Per-prior-indictment quantile shift `0.08 * 65_536 = 5_243` in `Q16`.
    pub const GAMMA_STEP_PER_STRIKE_Q16: u32 = 5_243;
    /// Hard outlier immunity ceiling (`0.33 * 65_536 = 21_627` in `Q16`) on `TooHarsh(x)`.
    pub const TOO_HARSH_OUTLIER_CAP_Q16: u32 = 21_627;
    /// Sentinel log-duration (`u32::MAX`) representing permanent (`infinity`) exclusion.
    pub const LOG_DURATION_ETERNITY_Q16: u32 = u32::MAX;
    /// Supermajority CA weight (`ceil(2/3 * 65_536) = 43_691`) required for permanent `Tier3NetworkTombstone`.
    pub const PERMANENT_TIER3_SUPERMAJORITY_Q16: u32 = 43_691;
    /// Decay window (`180 days = 15_552_000_000 ms`) after which minor Tier-1 prior strikes expire.
    pub const TIER1_STRIKE_DECAY_WINDOW_MS: u64 = 180 * 86_400 * 1_000;
    /// Direct (`hop 0`) voucher effective metabolic coupling (`0.2000` in `Q0.32` -> 50% loyalty slash).
    pub const VOUCHER_SLASH_HOP0_Q32: u32 = 858_993_460;
    /// Second-degree (`hop 1`) voucher effective metabolic coupling (`0.1000` in `Q0.32` -> 25% loyalty slash).
    pub const VOUCHER_SLASH_HOP1_Q32: u32 = 429_496_730;
    /// Third-degree (`hop 2`) voucher effective metabolic coupling (`0.0500` in `Q0.32` -> 12.5% loyalty slash).
    pub const VOUCHER_SLASH_HOP2_Q32: u32 = 214_748_365;
    /// Slash join-semilattice evidence bitmask: empty (`0x00`).
    pub const SLASH_EVIDENCE_NONE: u8 = 0x00;
    /// Slash join-semilattice evidence bit: `DampCert::CorruptedBaoDelivery` (`0x01`).
    pub const SLASH_EVIDENCE_DAMP_BAO: u8 = 0x01;
    /// Slash join-semilattice evidence bit: `DampCert::SigchainEquivocation` (`0x02`).
    pub const SLASH_EVIDENCE_DAMP_EQUIVOCATION: u8 = 0x02;
    /// Slash join-semilattice evidence bit: `DampCert::SymbiosomeDefault` (`0x04`).
    pub const SLASH_EVIDENCE_DAMP_SYMBIOSOME: u8 = 0x04;
    /// Slash join-semilattice evidence bit: finalized Tier-3 `IndictmentCert` (`0x08`).
    pub const SLASH_EVIDENCE_TIER3_INDICTMENT: u8 = 0x08;
    /// Valid 4-bit slash evidence mask (`0x0F`).
    pub const SLASH_EVIDENCE_ALL_MASK: u8 = 0x0F;
    /// Default full `Q16` reporter standing (`1.00 = 65_536`).
    pub const DEFAULT_REPORTER_STANDING_Q16: u32 = 65_536;
    /// Minimum `Q16` reporter standing (`0.50 = 32_768`) required to open a tribunal (2-strike eligibility gate).
    pub const MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16: u32 = 32_768;
    /// `Q16` reporter standing slash applied on each false-report exoneration (`21_846` -> 2-strike burnout).
    pub const FALSE_REPORT_EXONERATION_SLASH_Q16: u32 = 21_846;
    /// `Q16` reporter standing recovery credited on an upheld indictment (`10_923`).
    pub const UPHELD_REPORT_INDICTMENT_RECOVERY_Q16: u32 = 10_923;
    /// Blind Phase-1 ballot choice tag: uncast (`0`).
    pub const BALLOT_CHOICE_NONE: u8 = 0;
    /// Blind Phase-1 ballot choice tag: `Indict` (`1`).
    pub const BALLOT_CHOICE_INDICT: u8 = 1;
    /// Blind Phase-1 ballot choice tag: `Exonerate` (`2`).
    pub const BALLOT_CHOICE_EXONERATE: u8 = 2;
    /// Blind Phase-1 ballot choice tag: `Abstain` (`3`).
    pub const BALLOT_CHOICE_ABSTAIN: u8 = 3;
    /// Sequential Wald SPRT terminal verdict tag: pending / in progress (`0`).
    pub const TRIBUNAL_VERDICT_PENDING: u8 = 0;
    /// Sequential Wald SPRT absorbing terminal verdict tag: `Exonerated` (`1`).
    pub const TRIBUNAL_VERDICT_EXONERATED: u8 = 1;
    /// Sequential Wald SPRT absorbing terminal verdict tag: `Indicted` (`2`).
    pub const TRIBUNAL_VERDICT_INDICTED: u8 = 2;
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
                #[allow(
                    clippy::manual_range_contains,
                    clippy::manual_clamp,
                    clippy::implicit_saturating_sub
                )]
                $(#[$meta])*
                $vis fn $name ( $($args)* ) -> $ret_ty
                $body
            )*
        }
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

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn spec_clamp_reverse_dominance(weight_q32: u32) -> u32 {
        if weight_q32 > REVERSE_DOMINANCE_CAP_Q32 {
            REVERSE_DOMINANCE_CAP_Q32
        } else {
            weight_q32
        }
    }

    pub open spec fn spec_loyalty_slash_factor_q32(c_uv_q32: u32) -> u64 {
        let penalty_q32: nat = (5nat * (c_uv_q32 as nat)) / 2nat;
        let raw_factor: nat = if penalty_q32 >= Q32_ONE as nat {
            0nat
        } else {
            ((Q32_ONE as nat) - penalty_q32) as nat
        };
        if raw_factor < Q32_HALF as nat {
            Q32_HALF
        } else {
            raw_factor as u64
        }
    }

    pub open spec fn spec_loyalty_slash_work(w_iu_kib: u64, c_uv_q32: u32) -> u64 {
        let factor_q32 = spec_loyalty_slash_factor_q32(c_uv_q32);
        (((w_iu_kib as nat) * (factor_q32 as nat)) / (Q32_ONE as nat)) as u64
    }

    pub open spec fn q32_mul_floor_spec(a_q32: u64, b_q32: u64) -> nat {
        ((a_q32 as nat) * (b_q32 as nat)) / (Q32_ONE as nat)
    }

    pub open spec fn metabolic_c_ij_spec(w_ij_kib: u64, sum_w_ik_kib: u64) -> nat {
        ((w_ij_kib as nat) * (Q32_ONE as nat))
            / ((METABOLIC_SELF_RESERVE_KIB as nat) + (sum_w_ik_kib as nat))
    }

    pub open spec fn node_trust_cap_spec(is_attested: bool, is_bad: bool) -> u64 {
        if is_bad {
            0u64
        } else if !is_attested {
            TAU_MISSING_SELF_Q32 as u64
        } else {
            Q32_ONE
        }
    }

    pub open spec fn uniform_per_edge_trust_flux_q32_spec(degree: u64) -> u64 {
        if degree == 0u64 {
            0u64
        } else {
            (Q32_ONE / degree) as u64
        }
    }

    pub open spec fn hyphal_conductance_q16_spec(f_in: nat, f_out: nat) -> nat {
        ((f_in + 1nat) * (Q16_ONE as nat)) / (f_in + f_out + 2nat)
    }

    pub open spec fn attenuate_unsolicited_work_kib_spec(
        raw_kib: u64,
        existing_work_kib: u64,
    ) -> u64 {
        if raw_kib == 0u64 {
            0u64
        } else {
            (((64nat * (raw_kib as nat) + 63nat))
                / (64nat + (raw_kib as nat) + (existing_work_kib as nat))) as u64
        }
    }

    pub open spec fn dual_plane_relay_conductance_q16_spec(
        holds_infra_cap: bool,
        is_bad: bool,
        trust_weight_q32: u32,
        hyphal_q16: u64,
    ) -> u64 {
        if !holds_infra_cap || is_bad {
            0u64
        } else {
            let clamped_w: u64 = spec_clamp_reverse_dominance(trust_weight_q32) as u64;
            let clamped_hyphal: u64 = if hyphal_q16 > Q16_ONE { Q16_ONE } else { hyphal_q16 };
            let trust_norm_q16: u64 =
                (((clamped_w as nat) * (Q16_ONE as nat)) / (REVERSE_DOMINANCE_CAP_Q32 as nat)) as u64;
            let trust_core: u64 = ((3nat * (trust_norm_q16 as nat)) / 2nat) as u64;
            let hyphal_term: u64 = (((clamped_hyphal as nat)
                * ((Q16_ONE as nat) + 3nat * (trust_norm_q16 as nat)))
                / (16nat * (Q16_ONE as nat))) as u64;
            (trust_core + hyphal_term) as u64
        }
    }

    pub open spec fn sat_add_u64_spec(a: u64, b: u64) -> u64 {
        if (a as nat) + (b as nat) > (u64::MAX as nat) {
            u64::MAX
        } else {
            (a + b) as u64
        }
    }

    pub open spec fn authorize_reblock_cooldown_spec(now_ms: u64, last_unblocked_at_ms: u64) -> bool {
        if last_unblocked_at_ms == 0u64 {
            true
        } else {
            now_ms >= sat_add_u64_spec(last_unblocked_at_ms, REBLOCK_COOLDOWN_MS)
        }
    }

    pub open spec fn remaining_reblock_cooldown_ms_spec(now_ms: u64, last_unblocked_at_ms: u64) -> u64 {
        if last_unblocked_at_ms == 0u64 {
            0u64
        } else {
            let deadline = sat_add_u64_spec(last_unblocked_at_ms, REBLOCK_COOLDOWN_MS);
            if now_ms >= deadline {
                0u64
            } else {
                (deadline - now_ms) as u64
            }
        }
    }

    pub open spec fn qualifies_tribunal_independent_reports_spec(distinct_cluster_count: u32) -> bool {
        distinct_cluster_count >= MIN_TRIBUNAL_INDEPENDENT_CLUSTERS
    }

    pub open spec fn compute_ca_delta_q16_spec(
        agreed_on_case: bool,
        p_i_indict_q16: u32,
        p_j_indict_q16: u32,
    ) -> i32 {
        let pi: int = if p_i_indict_q16 > 65_536u32 { 65_536int } else { p_i_indict_q16 as int };
        let pj: int = if p_j_indict_q16 > 65_536u32 { 65_536int } else { p_j_indict_q16 as int };
        let agree_num: int = pi * pj + (65_536int - pi) * (65_536int - pj);
        let marginal_q16: int = (agree_num + 65_535int) / 65_536int;
        let observed_q16: int = if agreed_on_case { 65_536int } else { 0int };
        (observed_q16 - marginal_q16) as i32
    }

    pub open spec fn passes_juror_entropy_floor_spec(indict_votes: u32, exonerate_votes: u32) -> bool {
        let total: nat = (indict_votes as nat) + (exonerate_votes as nat);
        if total < (JUROR_ENTROPY_MIN_VOTES as nat) {
            true
        } else {
            (indict_votes as nat) * 100nat <= total * (JUROR_MAX_MODE_SHARE_PCT as nat)
                && (exonerate_votes as nat) * 100nat <= total * (JUROR_MAX_MODE_SHARE_PCT as nat)
        }
    }

    pub open spec fn update_civic_evaluator_standing_q16_spec(
        current_q16: u32,
        ca_delta_q16: i32,
        entropy_ok: bool,
    ) -> u32 {
        let base: int = if current_q16 > 65_536u32 { 65_536int } else { current_q16 as int };
        let eff_delta: int = if entropy_ok {
            ca_delta_q16 as int
        } else if ca_delta_q16 < 0i32 {
            (ca_delta_q16 as int) - (ENTROPY_FLOOR_PENALTY_Q16 as int)
        } else {
            -(ENTROPY_FLOOR_PENALTY_Q16 as int)
        };
        let raw: int = base + eff_delta;
        if raw < 0int {
            0u32
        } else if raw > 65_536int {
            65_536u32
        } else {
            raw as u32
        }
    }

    pub open spec fn clamp_mf_param_q16_spec(val: int) -> i32 {
        if val < (MF_PARAM_MIN_Q16 as int) {
            MF_PARAM_MIN_Q16
        } else if val > (MF_PARAM_MAX_Q16 as int) {
            MF_PARAM_MAX_Q16
        } else {
            val as i32
        }
    }

    pub open spec fn abs_i32_spec(v: i32) -> int {
        if v < 0i32 {
            -(v as int)
        } else {
            v as int
        }
    }

    pub open spec fn is_bridging_consensus_reached_spec(
        intercept_iota_q16: i32,
        polarization_f_q16: i32,
        min_iota_q16: i32,
        max_abs_f_q16: i32,
        distinct_rater_clusters: u32,
    ) -> bool {
        distinct_rater_clusters >= MIN_BRIDGING_CLUSTERS
            && intercept_iota_q16 >= min_iota_q16
            && abs_i32_spec(polarization_f_q16) <= (max_abs_f_q16 as int)
    }

    pub open spec fn evaluate_wald_sprt_spec(
        panel_votes_cast: u8,
        llr_q16: i32,
        bound_a_q16: i32,
        bound_b_q16: i32,
        bridging_iota_q16: i32,
        polarization_f_q16: i32,
        min_bridge_iota_q16: i32,
        max_abs_f_q16: i32,
        distinct_clusters: u32,
    ) -> u8 {
        let bridging_ok = is_bridging_consensus_reached_spec(
            bridging_iota_q16,
            polarization_f_q16,
            min_bridge_iota_q16,
            max_abs_f_q16,
            distinct_clusters,
        );
        if panel_votes_cast < SPRT_INITIAL_PANEL_SIZE {
            SPRT_TAG_EXPAND_7
        } else if (llr_q16 as int) <= -(bound_b_q16 as int) {
            SPRT_TAG_EXONERATE
        } else if llr_q16 >= bound_a_q16 && bridging_ok {
            SPRT_TAG_INDICT
        } else if llr_q16 >= bound_a_q16
            && !bridging_ok
            && panel_votes_cast >= SPRT_MAX_PANEL_SIZE
        {
            SPRT_TAG_EXONERATE
        } else if panel_votes_cast < SPRT_SECOND_PANEL_SIZE {
            SPRT_TAG_EXPAND_15
        } else if panel_votes_cast < SPRT_MAX_PANEL_SIZE {
            SPRT_TAG_EXPAND_23
        } else {
            SPRT_TAG_EXONERATE
        }
    }

    pub open spec fn compute_recidivism_gamma_q16_spec(prior_indictments_k: u32) -> u32 {
        let raw: nat = (GAMMA_MIN_Q16 as nat)
            + (GAMMA_STEP_PER_STRIKE_Q16 as nat) * (prior_indictments_k as nat);
        if raw > (GAMMA_MAX_Q16 as nat) {
            GAMMA_MAX_Q16
        } else {
            raw as u32
        }
    }

    pub open spec fn interval_point_admissible_spec(
        too_harsh_q16: u32,
        too_lenient_q16: u32,
        gamma_q16: u32,
    ) -> bool {
        (too_harsh_q16 <= TOO_HARSH_OUTLIER_CAP_Q16)
            && ((too_harsh_q16 as nat) * 65_536nat
                <= (gamma_q16 as nat) * ((too_harsh_q16 as nat) + (too_lenient_q16 as nat)))
    }

    pub open spec fn consensus_band_position_q16_spec(
        lo_q16: u32,
        hi_q16: u32,
        gamma_q16: u32,
    ) -> u32 {
        if hi_q16 <= lo_q16 {
            lo_q16
        } else {
            let g: nat = if gamma_q16 < GAMMA_MIN_Q16 {
                GAMMA_MIN_Q16 as nat
            } else if gamma_q16 > GAMMA_MAX_Q16 {
                GAMMA_MAX_Q16 as nat
            } else {
                gamma_q16 as nat
            };
            let alpha_q16: nat = 32_768nat + 2nat * ((g - (GAMMA_MIN_Q16 as nat)) as nat);
            let span: nat = (hi_q16 - lo_q16) as nat;
            let offset: nat = (span * alpha_q16) / 65_536nat;
            (lo_q16 + (offset as u32)) as u32
        }
    }

    pub open spec fn authorize_permanent_tier3_spec(
        eternity_weight_q16: u32,
        tier3_weight_q16: u32,
        distinct_indicting_clusters: u32,
    ) -> bool {
        distinct_indicting_clusters >= MIN_BRIDGING_CLUSTERS
            && eternity_weight_q16 >= PERMANENT_TIER3_SUPERMAJORITY_Q16
            && tier3_weight_q16 >= PERMANENT_TIER3_SUPERMAJORITY_Q16
    }

    pub open spec fn prior_strike_counts_as_active_spec(
        reach_tier_code: u8,
        verdict_hlc_ms: u64,
        now_ms: u64,
    ) -> bool {
        if reach_tier_code >= 2u8 {
            true
        } else if reach_tier_code == 1u8 {
            now_ms < sat_add_u64_spec(verdict_hlc_ms, TIER1_STRIKE_DECAY_WINDOW_MS)
        } else {
            false
        }
    }

    pub open spec fn voucher_chain_slash_factor_q32_spec(hop_depth: u8) -> u32 {
        if hop_depth == 0u8 {
            VOUCHER_SLASH_HOP0_Q32
        } else if hop_depth == 1u8 {
            VOUCHER_SLASH_HOP1_Q32
        } else if hop_depth == 2u8 {
            VOUCHER_SLASH_HOP2_Q32
        } else {
            0u32
        }
    }
}

dual_verified_const! {
    /// Compute `floor((a_q32 * b_q32) / 2^32)` using a `u128` intermediate.
    #[inline]
    #[must_use]
    pub const fn q32_mul_floor(a_q32: u64, b_q32: u64) -> (res: u64)
        requires [ b_q32 <= Q32_ONE, ]
        ensures [
            (res as nat) == q32_mul_floor_spec(a_q32, b_q32),
            res <= a_q32,
            (a_q32 <= Q32_ONE) ==> (res <= b_q32 && res <= Q32_ONE),
        ]
    {
        verus_proof! {
            assert((a_q32 as nat) * (b_q32 as nat) <= (a_q32 as nat) * (Q32_ONE as nat)) by (nonlinear_arith)
                requires b_q32 <= Q32_ONE, Q32_ONE == 4_294_967_296u64;
            if a_q32 <= Q32_ONE {
                assert((a_q32 as nat) * (b_q32 as nat) <= (Q32_ONE as nat) * (b_q32 as nat)) by (nonlinear_arith)
                    requires a_q32 <= Q32_ONE, Q32_ONE == 4_294_967_296u64;
            }
        }
        let prod: u128 = (a_q32 as u128) * (b_q32 as u128);
        let shifted: u128 = prod >> 32;
        verus_proof! {
            assert((prod >> 32) == prod / 4_294_967_296u128) by (bit_vector);
            assert(shifted <= (a_q32 as u128) && shifted <= (u64::MAX as u128));
            if a_q32 <= Q32_ONE {
                assert(shifted <= (b_q32 as u128) && shifted <= (Q32_ONE as u128));
            }
        }
        shifted as u64
    }

    /// Compute row-normalized metabolic trust `C_{ij}` in `Q0.32` with the mandatory
    /// `64 MiB` (`65_536 KiB`) Metabolic Prudence Self-Reserve.
    #[inline]
    #[must_use]
    pub const fn compute_metabolic_c_ij(w_ij_kib: u64, sum_w_ik_kib: u64) -> (res: u32)
        requires []
        ensures [
            (res as u128) <= (u32::MAX as u128),
            (res as u64) <= Q32_ONE,
            w_ij_kib <= sum_w_ik_kib ==> (
                (res as nat) == metabolic_c_ij_spec(w_ij_kib, sum_w_ik_kib)
                && (res as u64) < Q32_ONE
            ),
        ]
    {
        let numer: u128 = (w_ij_kib as u128) << 32;
        let denom: u128 = (METABOLIC_SELF_RESERVE_KIB as u128) + (sum_w_ik_kib as u128);
        verus_proof! {
            assert(denom >= 65_536u128);
            assert(((w_ij_kib as u128) << 32) == (w_ij_kib as u128) * 4_294_967_296u128) by (bit_vector);
        }
        let raw: u128 = numer / denom;
        verus_proof! {
            if w_ij_kib <= sum_w_ik_kib {
                assert(numer < denom * 4_294_967_296u128) by (nonlinear_arith)
                    requires
                        numer == (w_ij_kib as u128) * 4_294_967_296u128,
                        denom == 65_536u128 + (sum_w_ik_kib as u128),
                        w_ij_kib <= sum_w_ik_kib;
                assert(raw < 4_294_967_296u128) by (nonlinear_arith)
                    requires
                        raw == numer / denom,
                        numer < denom * 4_294_967_296u128,
                        denom >= 65_536u128;
                assert(raw <= (u32::MAX as u128));
            }
        }
        if raw > (u32::MAX as u128) {
            u32::MAX
        } else {
            raw as u32
        }
    }

    /// Apply Boehm's Reverse Dominance Cap (`0.2000` in `Q0.32` = `858_993_459`).
    #[inline]
    #[must_use]
    pub const fn clamp_reverse_dominance(weight_q32: u32) -> (capped: u32)
        requires []
        ensures [
            capped == spec_clamp_reverse_dominance(weight_q32),
            capped <= REVERSE_DOMINANCE_CAP_Q32,
            weight_q32 <= REVERSE_DOMINANCE_CAP_Q32 ==> capped == weight_q32,
            weight_q32 > REVERSE_DOMINANCE_CAP_Q32 ==> capped == REVERSE_DOMINANCE_CAP_Q32,
        ]
    {
        if weight_q32 > REVERSE_DOMINANCE_CAP_Q32 {
            REVERSE_DOMINANCE_CAP_Q32
        } else {
            weight_q32
        }
    }

    /// Compute Haidt Loyalty Back-Propagation Slashing on sponsor work `W_{iu}`:
    /// `W_{iu} * max(0.5, 1 - 2.5 * C_{uv})`.
    #[inline]
    #[must_use]
    #[allow(clippy::implicit_saturating_sub)]
    pub const fn loyalty_slash_work(w_iu_kib: u64, c_uv_q32: u32) -> (slashed: u64)
        requires []
        ensures [
            slashed == spec_loyalty_slash_work(w_iu_kib, c_uv_q32),
            w_iu_kib / 2u64 <= slashed,
            slashed <= w_iu_kib,
            c_uv_q32 == 0u32 ==> slashed == w_iu_kib,
            c_uv_q32 >= 858_993_460u32 ==> slashed == w_iu_kib / 2u64,
        ]
    {
        let penalty_q32: u128 = (5u128 * (c_uv_q32 as u128)) / 2u128;
        let q32_one_128: u128 = Q32_ONE as u128;
        let raw_factor: u128 = if penalty_q32 >= q32_one_128 {
            0u128
        } else {
            q32_one_128 - penalty_q32
        };
        let floor_half: u128 = Q32_HALF as u128;
        let factor_q32: u128 = if raw_factor < floor_half { floor_half } else { raw_factor };
        verus_proof! {
            assert(factor_q32 <= Q32_ONE as u128);
            assert((w_iu_kib as nat) * (factor_q32 as nat) <= (u64::MAX as nat) * (Q32_ONE as nat)) by (nonlinear_arith)
                requires w_iu_kib <= u64::MAX, factor_q32 <= Q32_ONE as u128;
        }
        let prod: u128 = (w_iu_kib as u128) * factor_q32;
        let shifted: u128 = prod >> 32u32;
        verus_proof! {
            assert((prod >> 32u32) == (prod / 4_294_967_296u128) && (prod >> 32u32) <= u64::MAX as u128) by (bit_vector)
                requires prod <= (u64::MAX as u128) * (Q32_ONE as u128);
            assert(Q32_HALF <= factor_q32 && factor_q32 <= Q32_ONE);
            assert(Q32_ONE == 2 * Q32_HALF);
            assert((w_iu_kib as nat) / 2 <= ((w_iu_kib as nat) * (factor_q32 as nat)) / (Q32_ONE as nat)) by (nonlinear_arith)
                requires Q32_HALF as nat <= factor_q32 as nat, Q32_ONE as nat == 2 * (Q32_HALF as nat);
            assert(((w_iu_kib as nat) * (factor_q32 as nat)) / (Q32_ONE as nat) <= (w_iu_kib as nat)) by (nonlinear_arith)
                requires factor_q32 as nat <= Q32_ONE as nat, Q32_ONE > 0;
            if c_uv_q32 >= 858_993_460u32 {
                assert(factor_q32 == Q32_HALF);
                assert(((w_iu_kib as nat) * (Q32_HALF as nat)) / (Q32_ONE as nat) == (w_iu_kib as nat) / 2) by (nonlinear_arith)
                    requires Q32_ONE as nat == 2 * (Q32_HALF as nat), Q32_HALF > 0;
            }
            if c_uv_q32 == 0u32 {
                assert(factor_q32 == Q32_ONE);
                assert(((w_iu_kib as nat) * (Q32_ONE as nat)) / (Q32_ONE as nat) == (w_iu_kib as nat)) by (nonlinear_arith)
                    requires Q32_ONE > 0;
            }
        }
        shifted as u64
    }

    /// Return the maximum permissible `Q0.32` trust score for a node given its
    /// attestation and `DampCert` excision status.
    #[inline]
    #[must_use]
    pub const fn node_trust_cap(is_attested: bool, is_bad: bool) -> (res: u64)
        requires []
        ensures [
            res == node_trust_cap_spec(is_attested, is_bad),
            res <= Q32_ONE,
            !is_attested ==> res <= (TAU_MISSING_SELF_Q32 as u64),
            is_bad ==> res == 0u64,
        ]
    {
        if is_bad {
            0u64
        } else if !is_attested {
            TAU_MISSING_SELF_Q32 as u64
        } else {
            Q32_ONE
        }
    }

    /// Gauss's Law conserved per-edge outbound trust flux in `Q0.32` for a node of out-degree `degree`.
    #[inline]
    #[must_use]
    #[allow(clippy::manual_checked_ops)]
    pub const fn uniform_per_edge_trust_flux_q32(degree: u64) -> (flux: u64)
        requires []
        ensures [
            flux == uniform_per_edge_trust_flux_q32_spec(degree),
            degree > 0u64 ==> (flux as nat) * (degree as nat) <= (Q32_ONE as nat),
        ]
    {
        if degree == 0u64 {
            0u64
        } else {
            verus_proof! {
                assert(((Q32_ONE / degree) as nat) * (degree as nat) <= (Q32_ONE as nat)) by (nonlinear_arith)
                    requires degree > 0u64;
            }
            Q32_ONE / degree
        }
    }

    /// Hyphal reciprocal conductance in `Q0.16`: `floor((f_in + 1) * 65_536 / (f_in + f_out + 2))`.
    #[inline]
    #[must_use]
    pub const fn hyphal_conductance_q16(f_in: u64, f_out: u64) -> (g_q16: u64)
        requires []
        ensures [
            g_q16 as nat == hyphal_conductance_q16_spec(f_in as nat, f_out as nat),
            g_q16 <= Q16_ONE,
            (f_in == f_out) ==> g_q16 == HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16,
        ]
    {
        let num: u128 = ((f_in as u128) + 1u128) * (Q16_ONE as u128);
        let den: u128 = (f_in as u128) + (f_out as u128) + 2u128;
        verus_proof! {
            let fi = f_in as nat;
            let fo = f_out as nat;
            assert(((fi + 1nat) * 65_536nat) / (fi + fo + 2nat) <= 65_536nat) by (nonlinear_arith);
            if fi == fo {
                assert((fi + fo + 2nat) == 2nat * (fi + 1nat));
                assert(((fi + 1nat) * 65_536nat) == 32_768nat * (2nat * (fi + 1nat))) by (nonlinear_arith);
                assert(((fi + 1nat) * 65_536nat) / (2nat * (fi + 1nat)) == 32_768nat) by (nonlinear_arith);
            }
        }
        (num / den) as u64
    }

    /// Michaelis-Menten concave saturation kernel attenuating unsolicited inbound work (`<= 64 KiB`),
    /// monotonically suppressed by `existing_work_kib` so repeated unsolicited floods yield diminishing credit.
    #[inline]
    #[must_use]
    pub const fn attenuate_unsolicited_work_kib_kernel(
        raw_kib: u64,
        existing_work_kib: u64,
    ) -> (credited_kib: u64)
        requires []
        ensures [
            credited_kib == attenuate_unsolicited_work_kib_spec(raw_kib, existing_work_kib),
            credited_kib <= 64u64,
            credited_kib <= raw_kib,
            raw_kib == 0u64 ==> credited_kib == 0u64,
            (raw_kib >= 1u64 && existing_work_kib == 0u64) ==> credited_kib >= 1u64,
        ]
    {
        if raw_kib == 0u64 {
            0u64
        } else {
            let num: u128 = 64u128 * (raw_kib as u128) + 63u128;
            let den: u128 = 64u128 + (raw_kib as u128) + (existing_work_kib as u128);
            verus_proof! {
                let r = raw_kib as nat;
                let e = existing_work_kib as nat;
                assert((64nat * r + 63nat) / (64nat + r + e) < 64nat) by (nonlinear_arith)
                    requires r >= 1nat;
                assert((64nat * r + 63nat) < (r + 1nat) * (64nat + r + e)) by (nonlinear_arith)
                    requires r >= 1nat;
                assert((64nat * r + 63nat) / (64nat + r + e) <= r) by (nonlinear_arith)
                    requires
                        r >= 1nat,
                        (64nat * r + 63nat) < (r + 1nat) * (64nat + r + e);
                if e == 0nat {
                    assert((64nat * r + 63nat) >= (64nat + r)) by (nonlinear_arith)
                        requires r >= 1nat;
                    assert((64nat * r + 63nat) / (64nat + r) >= 1nat) by (nonlinear_arith)
                        requires r >= 1nat, (64nat * r + 63nat) >= (64nat + r);
                }
            }
            (num / den) as u64
        }
    }

    /// Dual-plane relay conductance in `Q0.16` (`6:1` EigenTrust dominance, `0..=2 * Q16_ONE`)
    /// combining infrastructure capability gate, DAMP excision status, Boehm-clamped EigenTrust
    /// transit weight (`trust_core = 1.5 * trust_norm_q16`), and trust-modulated hyphal conductance
    /// (`hyphal_term = clamped_hyphal * (1 + 3 * trust_norm_q16) / 16`).
    #[inline]
    #[must_use]
    pub const fn dual_plane_relay_conductance_q16(
        holds_infra_cap: bool,
        is_bad: bool,
        trust_weight_q32: u32,
        hyphal_q16: u64,
    ) -> (score_q16: u64)
        requires []
        ensures [
            score_q16 == dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_weight_q32, hyphal_q16),
            (!holds_infra_cap || is_bad) ==> score_q16 == 0u64,
            score_q16 <= 2u64 * Q16_ONE,
            trust_weight_q32 == 0u32 ==> score_q16 <= 4_096u64,
            (holds_infra_cap && !is_bad && trust_weight_q32 >= TAU_MISSING_SELF_Q32)
                ==> score_q16 >= 39_321u64,
        ]
    {
        if !holds_infra_cap || is_bad {
            0u64
        } else {
            let clamped_w: u64 = clamp_reverse_dominance(trust_weight_q32) as u64;
            let clamped_hyphal: u64 = if hyphal_q16 > Q16_ONE { Q16_ONE } else { hyphal_q16 };
            verus_proof! {
                assert(clamped_w <= REVERSE_DOMINANCE_CAP_Q32 as u64);
                assert((clamped_w as nat) * (Q16_ONE as nat) <= (REVERSE_DOMINANCE_CAP_Q32 as nat) * (Q16_ONE as nat))
                    by (nonlinear_arith)
                    requires
                        clamped_w <= REVERSE_DOMINANCE_CAP_Q32 as u64,
                        Q16_ONE == 65_536u64,
                        REVERSE_DOMINANCE_CAP_Q32 == 858_993_459u32;
            }
            let trust_norm_q16: u64 = (clamped_w * Q16_ONE) / (REVERSE_DOMINANCE_CAP_Q32 as u64);
            verus_proof! {
                assert(trust_norm_q16 <= Q16_ONE) by (nonlinear_arith)
                    requires
                        clamped_w <= 858_993_459u64,
                        (trust_norm_q16 as nat) == ((clamped_w as nat) * 65_536nat) / 858_993_459nat;
                assert((3nat * (trust_norm_q16 as nat)) <= 3nat * 65_536nat) by (nonlinear_arith)
                    requires trust_norm_q16 <= 65_536u64;
                assert((clamped_hyphal as nat) * (65_536nat + 3nat * (trust_norm_q16 as nat)) <= 65_536nat * (4nat * 65_536nat))
                    by (nonlinear_arith)
                    requires
                        clamped_hyphal <= 65_536u64,
                        trust_norm_q16 <= 65_536u64;
            }
            let trust_core: u64 = (3u64 * trust_norm_q16) / 2u64;
            let hyphal_term: u64 =
                (clamped_hyphal * (Q16_ONE + 3u64 * trust_norm_q16)) / (16u64 * Q16_ONE);
            verus_proof! {
                assert(trust_core <= 98_304u64) by (nonlinear_arith)
                    requires
                        trust_norm_q16 <= 65_536u64,
                        (trust_core as nat) == (3nat * (trust_norm_q16 as nat)) / 2nat;
                assert(hyphal_term <= 16_384u64) by (nonlinear_arith)
                    requires
                        clamped_hyphal <= 65_536u64,
                        trust_norm_q16 <= 65_536u64,
                        (hyphal_term as nat) == ((clamped_hyphal as nat) * (65_536nat + 3nat * (trust_norm_q16 as nat))) / (16nat * 65_536nat);
                if trust_weight_q32 == 0u32 {
                    assert(clamped_w == 0u64);
                    assert(trust_norm_q16 == 0u64);
                    assert(trust_core == 0u64);
                    assert(hyphal_term <= 4_096u64) by (nonlinear_arith)
                        requires
                            clamped_hyphal <= 65_536u64,
                            (hyphal_term as nat) == ((clamped_hyphal as nat) * 65_536nat) / (16nat * 65_536nat);
                }
                if trust_weight_q32 >= TAU_MISSING_SELF_Q32 {
                    assert(clamped_w >= 343_597_383u64);
                    assert(trust_norm_q16 >= 26_214u64) by (nonlinear_arith)
                        requires
                            clamped_w >= 343_597_383u64,
                            (trust_norm_q16 as nat) == ((clamped_w as nat) * 65_536nat) / 858_993_459nat;
                    assert(trust_core >= 39_321u64) by (nonlinear_arith)
                        requires
                            trust_norm_q16 >= 26_214u64,
                            (trust_core as nat) == (3nat * (trust_norm_q16 as nat)) / 2nat;
                }
            }
            trust_core + hyphal_term
        }
    }

    /// Authorize a re-block transition after an unblock event (`48h` mandatory cooldown).
    ///
    /// If `last_unblocked_at_ms == 0`, no prior unblock cooldown is active (`true`).
    /// Otherwise `now_ms >= sat_add(last_unblocked_at_ms, REBLOCK_COOLDOWN_MS)` is required.
    #[inline]
    #[must_use]
    pub const fn authorize_reblock_cooldown_kernel(
        now_ms: u64,
        last_unblocked_at_ms: u64,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == authorize_reblock_cooldown_spec(now_ms, last_unblocked_at_ms),
            last_unblocked_at_ms == 0u64 ==> allowed,
            (0u64 < last_unblocked_at_ms
                && last_unblocked_at_ms <= u64::MAX - REBLOCK_COOLDOWN_MS
                && now_ms < last_unblocked_at_ms + REBLOCK_COOLDOWN_MS) ==> !allowed,
            (0u64 < last_unblocked_at_ms
                && (now_ms as nat) < (last_unblocked_at_ms as nat) + (REBLOCK_COOLDOWN_MS as nat)
                && now_ms < u64::MAX) ==> !allowed,
        ]
    {
        if last_unblocked_at_ms == 0u64 {
            true
        } else {
            let deadline: u64 = if last_unblocked_at_ms > u64::MAX - REBLOCK_COOLDOWN_MS {
                u64::MAX
            } else {
                last_unblocked_at_ms + REBLOCK_COOLDOWN_MS
            };
            now_ms >= deadline
        }
    }

    /// Compute the remaining `48h` re-block cooldown in milliseconds (`0` iff re-blocking is allowed).
    #[inline]
    #[must_use]
    #[allow(clippy::implicit_saturating_sub)]
    pub const fn remaining_reblock_cooldown_ms_kernel(
        now_ms: u64,
        last_unblocked_at_ms: u64,
    ) -> (rem_ms: u64)
        requires []
        ensures [
            rem_ms == remaining_reblock_cooldown_ms_spec(now_ms, last_unblocked_at_ms),
            (rem_ms == 0u64) == authorize_reblock_cooldown_spec(now_ms, last_unblocked_at_ms),
            now_ms >= last_unblocked_at_ms ==> rem_ms <= REBLOCK_COOLDOWN_MS,
        ]
    {
        if last_unblocked_at_ms == 0u64 {
            0u64
        } else {
            let deadline: u64 = if last_unblocked_at_ms > u64::MAX - REBLOCK_COOLDOWN_MS {
                u64::MAX
            } else {
                last_unblocked_at_ms + REBLOCK_COOLDOWN_MS
            };
            if now_ms >= deadline {
                0u64
            } else {
                deadline - now_ms
            }
        }
    }

    /// Gate blind tribunal trigger on `>= 3` graph-independent report clusters (`d >= 3` or distinct voucher roots).
    #[inline]
    #[must_use]
    pub const fn qualifies_tribunal_independent_reports_kernel(
        distinct_cluster_count: u32,
    ) -> (qualifies: bool)
        requires []
        ensures [
            qualifies == qualifies_tribunal_independent_reports_spec(distinct_cluster_count),
            qualifies == (distinct_cluster_count >= 3u32),
        ]
    {
        distinct_cluster_count >= MIN_TRIBUNAL_INDEPENDENT_CLUSTERS
    }

    /// Compute fixed-point (`Q16`, `1.0 = 65_536`) Correlated Agreement (`CA`) peer-prediction delta:
    /// `Delta_{ij} = I(v_i(c) == v_j(c)) - Pr_{c_1 != c_2}[v_i(c_1) == v_j(c_2)]`.
    #[inline]
    #[must_use]
    #[allow(clippy::manual_clamp, clippy::manual_div_ceil)]
    pub const fn compute_ca_delta_q16(
        agreed_on_case: bool,
        p_i_indict_q16: u32,
        p_j_indict_q16: u32,
    ) -> (delta_q16: i32)
        requires []
        ensures [
            delta_q16 == compute_ca_delta_q16_spec(agreed_on_case, p_i_indict_q16, p_j_indict_q16),
            -65_536i32 <= delta_q16 && delta_q16 <= 65_536i32,
            (agreed_on_case && p_i_indict_q16 == 65_536u32 && p_j_indict_q16 == 65_536u32) ==> delta_q16 == 0i32,
            (agreed_on_case && p_i_indict_q16 == 0u32 && p_j_indict_q16 == 0u32) ==> delta_q16 == 0i32,
        ]
    {
        let pi: u64 = if p_i_indict_q16 > 65_536u32 { 65_536u64 } else { p_i_indict_q16 as u64 };
        let pj: u64 = if p_j_indict_q16 > 65_536u32 { 65_536u64 } else { p_j_indict_q16 as u64 };
        let qi: u64 = 65_536u64 - pi;
        let qj: u64 = 65_536u64 - pj;
        verus_proof! {
            assert(pi * pj + qi * qj <= 65_536u64 * 65_536u64) by (nonlinear_arith)
                requires
                    pi <= 65_536u64,
                    pj <= 65_536u64,
                    qi == 65_536u64 - pi,
                    qj == 65_536u64 - pj;
        }
        let agree_num: u64 = pi * pj + qi * qj;
        let marginal_q16: u64 = (agree_num + 65_535u64) / 65_536u64;
        verus_proof! {
            assert(marginal_q16 <= 65_536u64) by (nonlinear_arith)
                requires
                    agree_num <= 65_536u64 * 65_536u64,
                    (marginal_q16 as int) == ((agree_num as int) + 65_535int) / 65_536int;
        }
        let observed_q16: i64 = if agreed_on_case { 65_536i64 } else { 0i64 };
        (observed_q16 - (marginal_q16 as i64)) as i32
    }

    /// Rolling juror vote-diversity / entropy floor kernel: once substantive votes `>= 6`,
    /// neither `Indict` nor `Exonerate` may exceed `85%` of substantive votes.
    #[inline]
    #[must_use]
    pub const fn passes_juror_entropy_floor_kernel(
        indict_votes: u32,
        exonerate_votes: u32,
    ) -> (ok: bool)
        requires []
        ensures [
            ok == passes_juror_entropy_floor_spec(indict_votes, exonerate_votes),
            ((indict_votes as u64) + (exonerate_votes as u64) < JUROR_ENTROPY_MIN_VOTES) ==> ok,
            (indict_votes >= 6u32 && exonerate_votes == 0u32) ==> !ok,
            (exonerate_votes >= 6u32 && indict_votes == 0u32) ==> !ok,
        ]
    {
        let total: u64 = (indict_votes as u64) + (exonerate_votes as u64);
        if total < JUROR_ENTROPY_MIN_VOTES {
            true
        } else {
            verus_proof! {
                assert((indict_votes as nat) * 100nat <= (u32::MAX as nat) * 100nat) by (nonlinear_arith)
                    requires indict_votes <= u32::MAX;
                assert((exonerate_votes as nat) * 100nat <= (u32::MAX as nat) * 100nat) by (nonlinear_arith)
                    requires exonerate_votes <= u32::MAX;
                assert((total as nat) * 85nat <= 2nat * (u32::MAX as nat) * 85nat) by (nonlinear_arith)
                    requires total <= 2u64 * (u32::MAX as u64);
            }
            (indict_votes as u64) * 100u64 <= total * JUROR_MAX_MODE_SHARE_PCT
                && (exonerate_votes as u64) * 100u64 <= total * JUROR_MAX_MODE_SHARE_PCT
        }
    }

    /// Update orthogonal non-transferable `CivicEvaluatorStanding` in `Q16` (`[0, 65_536]`),
    /// blocking positive gains and decaying standing when `entropy_ok == false`.
    #[inline]
    #[must_use]
    #[allow(clippy::manual_clamp)]
    pub const fn update_civic_evaluator_standing_q16(
        current_q16: u32,
        ca_delta_q16: i32,
        entropy_ok: bool,
    ) -> (next_q16: u32)
        requires []
        ensures [
            next_q16 == update_civic_evaluator_standing_q16_spec(current_q16, ca_delta_q16, entropy_ok),
            next_q16 <= 65_536u32,
            !entropy_ok ==> next_q16 <= current_q16,
            (!entropy_ok && 0u32 < current_q16 && current_q16 <= 65_536u32) ==> next_q16 < current_q16,
        ]
    {
        let base: i64 = if current_q16 > 65_536u32 { 65_536i64 } else { current_q16 as i64 };
        let eff_delta: i64 = if entropy_ok {
            ca_delta_q16 as i64
        } else if ca_delta_q16 < 0i32 {
            (ca_delta_q16 as i64) - (ENTROPY_FLOOR_PENALTY_Q16 as i64)
        } else {
            -(ENTROPY_FLOOR_PENALTY_Q16 as i64)
        };
        let raw: i64 = base + eff_delta;
        if raw < 0i64 {
            0u32
        } else if raw > 65_536i64 {
            65_536u32
        } else {
            raw as u32
        }
    }

    /// Clamp a signed `Q16` 2D matrix factorization parameter to `[-131_072, +131_072]` (`[-2.0, +2.0]`).
    #[inline]
    #[must_use]
    #[allow(clippy::manual_clamp)]
    pub const fn clamp_mf_param_q16(val: i64) -> (clamped: i32)
        requires []
        ensures [
            clamped == clamp_mf_param_q16_spec(val as int),
            MF_PARAM_MIN_Q16 <= clamped && clamped <= MF_PARAM_MAX_Q16,
        ]
    {
        if val < (MF_PARAM_MIN_Q16 as i64) {
            MF_PARAM_MIN_Q16
        } else if val > (MF_PARAM_MAX_Q16 as i64) {
            MF_PARAM_MAX_Q16
        } else {
            val as i32
        }
    }

    /// Deterministic fixed-point 2D matrix factorization rating predictor:
    /// `r_hat_{ui} = clamp(mu + b_u + iota_i + (p_u * f_i) / 65_536, -131_072, +131_072)`.
    #[inline]
    #[must_use]
    pub const fn predict_bridging_rating_q16_kernel(
        mu_q16: i32,
        user_bias_q16: i32,
        item_intercept_q16: i32,
        user_factor_q16: i32,
        item_factor_q16: i32,
    ) -> (pred_q16: i32)
        requires []
        ensures [
            MF_PARAM_MIN_Q16 <= pred_q16 && pred_q16 <= MF_PARAM_MAX_Q16,
        ]
    {
        let pu: i64 = clamp_mf_param_q16(user_factor_q16 as i64) as i64;
        let fi: i64 = clamp_mf_param_q16(item_factor_q16 as i64) as i64;
        verus_proof! {
            assert(-17_179_869_184i64 <= pu * fi && pu * fi <= 17_179_869_184i64)
                by (nonlinear_arith)
                requires
                    -131_072i64 <= pu && pu <= 131_072i64,
                    -131_072i64 <= fi && fi <= 131_072i64;
        }
        let prod: i64 = pu * fi;
        let dot_q16: i64 = prod / 65_536i64;
        verus_proof! {
            assert(-262_144int <= (prod as int) / 65_536int && (prod as int) / 65_536int <= 262_144int)
                by (nonlinear_arith)
                requires -17_179_869_184int <= (prod as int) && (prod as int) <= 17_179_869_184int;
        }
        let sum: i64 = (mu_q16 as i64) + (user_bias_q16 as i64) + (item_intercept_q16 as i64) + dot_q16;
        clamp_mf_param_q16(sum)
    }

    /// Deterministic fixed-point alternating gradient step for 2D bridging matrix factorization:
    /// `theta' = clamp(theta + lr * (err * grad_driver - lambda * theta), -131_072, +131_072)`.
    #[inline]
    #[must_use]
    #[allow(clippy::manual_clamp)]
    pub const fn mf_sgd_step_param_q16_kernel(
        param_q16: i32,
        grad_driver_q16: i32,
        err_q16: i32,
        lr_q16: u32,
        reg_lambda_q16: u32,
    ) -> (next_param_q16: i32)
        requires []
        ensures [
            MF_PARAM_MIN_Q16 <= next_param_q16 && next_param_q16 <= MF_PARAM_MAX_Q16,
        ]
    {
        let p: i64 = clamp_mf_param_q16(param_q16 as i64) as i64;
        let gd: i64 = clamp_mf_param_q16(grad_driver_q16 as i64) as i64;
        let er: i64 = if err_q16 < -262_144i32 {
            -262_144i64
        } else if err_q16 > 262_144i32 {
            262_144i64
        } else {
            err_q16 as i64
        };
        let lr: i64 = if lr_q16 > 65_536u32 { 65_536i64 } else { lr_q16 as i64 };
        let lam: i64 = if reg_lambda_q16 > 65_536u32 { 65_536i64 } else { reg_lambda_q16 as i64 };
        verus_proof! {
            assert(-34_359_738_368i64 <= er * gd && er * gd <= 34_359_738_368i64)
                by (nonlinear_arith)
                requires -262_144i64 <= er <= 262_144i64, -131_072i64 <= gd <= 131_072i64;
            assert(-8_589_934_592i64 <= lam * p && lam * p <= 8_589_934_592i64)
                by (nonlinear_arith)
                requires 0i64 <= lam <= 65_536i64, -131_072i64 <= p <= 131_072i64;
        }
        let er_prod: i64 = er * gd;
        let reg_prod: i64 = lam * p;
        let err_term: i64 = er_prod / 65_536i64;
        let reg_term: i64 = reg_prod / 65_536i64;
        verus_proof! {
            assert(-524_288int <= (er_prod as int) / 65_536int && (er_prod as int) / 65_536int <= 524_288int)
                by (nonlinear_arith)
                requires -34_359_738_368int <= (er_prod as int) <= 34_359_738_368int;
            assert(-131_072int <= (reg_prod as int) / 65_536int && (reg_prod as int) / 65_536int <= 131_072int)
                by (nonlinear_arith)
                requires -8_589_934_592int <= (reg_prod as int) <= 8_589_934_592int;
        }
        let diff: i64 = err_term - reg_term;
        verus_proof! {
            assert(-42_949_672_960i64 <= lr * diff && lr * diff <= 42_949_672_960i64)
                by (nonlinear_arith)
                requires 0i64 <= lr <= 65_536i64, -655_360i64 <= diff <= 655_360i64;
        }
        let step_prod: i64 = lr * diff;
        let step: i64 = step_prod / 65_536i64;
        verus_proof! {
            assert(-655_360int <= (step_prod as int) / 65_536int && (step_prod as int) / 65_536int <= 655_360int)
                by (nonlinear_arith)
                requires -42_949_672_960int <= (step_prod as int) <= 42_949_672_960int;
        }
        clamp_mf_param_q16(p + step)
    }

    /// Cross-cluster bridging display/admission gate for Community Notes and tribunal verdicts:
    /// surfaces iff `distinct_rater_clusters >= 2 && intercept_iota_q16 >= min_iota_q16 && |polarization_f_q16| <= max_abs_f_q16`.
    #[inline]
    #[must_use]
    pub const fn is_bridging_consensus_reached_kernel(
        intercept_iota_q16: i32,
        polarization_f_q16: i32,
        min_iota_q16: i32,
        max_abs_f_q16: i32,
        distinct_rater_clusters: u32,
    ) -> (reached: bool)
        requires []
        ensures [
            reached == is_bridging_consensus_reached_spec(
                intercept_iota_q16,
                polarization_f_q16,
                min_iota_q16,
                max_abs_f_q16,
                distinct_rater_clusters,
            ),
            distinct_rater_clusters < 2u32 ==> !reached,
            intercept_iota_q16 < min_iota_q16 ==> !reached,
            abs_i32_spec(polarization_f_q16) > (max_abs_f_q16 as int) ==> !reached,
        ]
    {
        let abs_f: i64 = if polarization_f_q16 < 0i32 {
            -(polarization_f_q16 as i64)
        } else {
            polarization_f_q16 as i64
        };
        distinct_rater_clusters >= MIN_BRIDGING_CLUSTERS
            && intercept_iota_q16 >= min_iota_q16
            && abs_f <= (max_abs_f_q16 as i64)
    }

    /// Symmetric Wald `SPRT` sequential tribunal panel kernel (`J_0 = 7 -> J_1 = 15 -> J_2 = 23`),
    /// gating `SPRT_TAG_INDICT` on full 2D cross-cluster bridging consensus (`distinct_clusters >= 2`,
    /// `bridging_iota_q16 >= min_bridge_iota_q16`, and `|polarization_f_q16| <= max_abs_f_q16`).
    #[inline]
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn evaluate_wald_sprt_kernel(
        panel_votes_cast: u8,
        llr_q16: i32,
        bound_a_q16: i32,
        bound_b_q16: i32,
        bridging_iota_q16: i32,
        polarization_f_q16: i32,
        min_bridge_iota_q16: i32,
        max_abs_f_q16: i32,
        distinct_clusters: u32,
    ) -> (tag: u8)
        requires []
        ensures [
            tag == evaluate_wald_sprt_spec(
                panel_votes_cast,
                llr_q16,
                bound_a_q16,
                bound_b_q16,
                bridging_iota_q16,
                polarization_f_q16,
                min_bridge_iota_q16,
                max_abs_f_q16,
                distinct_clusters,
            ),
            panel_votes_cast >= SPRT_MAX_PANEL_SIZE ==> (
                tag == SPRT_TAG_EXONERATE || tag == SPRT_TAG_INDICT
            ),
            !is_bridging_consensus_reached_spec(
                bridging_iota_q16,
                polarization_f_q16,
                min_bridge_iota_q16,
                max_abs_f_q16,
                distinct_clusters,
            ) ==> tag != SPRT_TAG_INDICT,
            (panel_votes_cast >= SPRT_MAX_PANEL_SIZE
                && !is_bridging_consensus_reached_spec(
                    bridging_iota_q16,
                    polarization_f_q16,
                    min_bridge_iota_q16,
                    max_abs_f_q16,
                    distinct_clusters,
                )) ==> tag == SPRT_TAG_EXONERATE,
        ]
    {
        let bridging_ok = is_bridging_consensus_reached_kernel(
            bridging_iota_q16,
            polarization_f_q16,
            min_bridge_iota_q16,
            max_abs_f_q16,
            distinct_clusters,
        );
        if panel_votes_cast < SPRT_INITIAL_PANEL_SIZE {
            SPRT_TAG_EXPAND_7
        } else if (llr_q16 as i64) <= -(bound_b_q16 as i64) {
            SPRT_TAG_EXONERATE
        } else if llr_q16 >= bound_a_q16 && bridging_ok {
            SPRT_TAG_INDICT
        } else if llr_q16 >= bound_a_q16
            && !bridging_ok
            && panel_votes_cast >= SPRT_MAX_PANEL_SIZE
        {
            SPRT_TAG_EXONERATE
        } else if panel_votes_cast < SPRT_SECOND_PANEL_SIZE {
            SPRT_TAG_EXPAND_15
        } else if panel_votes_cast < SPRT_MAX_PANEL_SIZE {
            SPRT_TAG_EXPAND_23
        } else {
            SPRT_TAG_EXONERATE
        }
    }

    /// Compute bifurcated recidivism protective quantile `gamma(k) = min(0.75, 0.50 + 0.08 * k)` in `Q16`.
    #[inline]
    #[must_use]
    pub const fn compute_recidivism_gamma_q16(prior_indictments_k: u32) -> (gamma_q16: u32)
        requires []
        ensures [
            gamma_q16 == compute_recidivism_gamma_q16_spec(prior_indictments_k),
            GAMMA_MIN_Q16 <= gamma_q16 && gamma_q16 <= GAMMA_MAX_Q16,
            prior_indictments_k == 0u32 ==> gamma_q16 == GAMMA_MIN_Q16,
            prior_indictments_k >= 4u32 ==> gamma_q16 == GAMMA_MAX_Q16,
        ]
    {
        verus_proof! {
            assert(32_768u64 + 5_243u64 * (prior_indictments_k as u64) <= 32_768u64 + 5_243u64 * (u32::MAX as u64))
                by (nonlinear_arith)
                requires prior_indictments_k <= u32::MAX;
        }
        let raw: u64 = (GAMMA_MIN_Q16 as u64)
            + (GAMMA_STEP_PER_STRIKE_Q16 as u64) * (prior_indictments_k as u64);
        if raw > (GAMMA_MAX_Q16 as u64) {
            GAMMA_MAX_Q16
        } else {
            raw as u32
        }
    }

    /// Adaptive interval sentencing crossing predicate with hard `33%` outlier immunity cap.
    #[inline]
    #[must_use]
    pub const fn interval_point_admissible_kernel(
        too_harsh_q16: u32,
        too_lenient_q16: u32,
        gamma_q16: u32,
    ) -> (admissible: bool)
        requires []
        ensures [
            admissible == interval_point_admissible_spec(too_harsh_q16, too_lenient_q16, gamma_q16),
            too_harsh_q16 > TOO_HARSH_OUTLIER_CAP_Q16 ==> !admissible,
            too_harsh_q16 == 0u32 ==> admissible,
        ]
    {
        let sum_disagree: u128 = (too_harsh_q16 as u128) + (too_lenient_q16 as u128);
        let g128: u128 = gamma_q16 as u128;
        verus_proof! {
            assert(g128 * sum_disagree <= (u32::MAX as u128) * (2u128 * (u32::MAX as u128)))
                by (nonlinear_arith)
                requires
                    g128 <= (u32::MAX as u128),
                    sum_disagree <= 2u128 * (u32::MAX as u128);
        }
        (too_harsh_q16 <= TOO_HARSH_OUTLIER_CAP_Q16)
            && ((too_harsh_q16 as u128) * 65_536u128 <= g128 * sum_disagree)
    }

    /// Select the recidivism-adapted duration point within a zero-disagreement consensus overlap `[lo_q16, hi_q16]`:
    /// lands at the exact midpoint when `k = 0` (`gamma = 0.50`) and slides monotonically to `hi_q16` as `gamma -> 0.75`.
    #[inline]
    #[must_use]
    #[allow(clippy::manual_clamp)]
    pub const fn consensus_band_position_q16_kernel(
        lo_q16: u32,
        hi_q16: u32,
        gamma_q16: u32,
    ) -> (pos_q16: u32)
        requires []
        ensures [
            pos_q16 == consensus_band_position_q16_spec(lo_q16, hi_q16, gamma_q16),
            lo_q16 <= hi_q16 ==> (lo_q16 <= pos_q16 && pos_q16 <= hi_q16),
            (lo_q16 <= hi_q16 && gamma_q16 <= GAMMA_MIN_Q16)
                ==> (pos_q16 as int) == (lo_q16 as int) + (((hi_q16 as int) - (lo_q16 as int)) / 2int),
            (lo_q16 <= hi_q16 && gamma_q16 >= GAMMA_MAX_Q16) ==> pos_q16 == hi_q16,
        ]
    {
        if hi_q16 <= lo_q16 {
            lo_q16
        } else {
            let g: u32 = if gamma_q16 < GAMMA_MIN_Q16 {
                GAMMA_MIN_Q16
            } else if gamma_q16 > GAMMA_MAX_Q16 {
                GAMMA_MAX_Q16
            } else {
                gamma_q16
            };
            let alpha_q16: u64 = 32_768u64 + 2u64 * ((g - GAMMA_MIN_Q16) as u64);
            let span: u64 = (hi_q16 - lo_q16) as u64;
            verus_proof! {
                assert(span * alpha_q16 <= (u32::MAX as u64) * 65_536u64)
                    by (nonlinear_arith)
                    requires span <= (u32::MAX as u64), alpha_q16 <= 65_536u64;
            }
            let offset: u64 = (span * alpha_q16) / 65_536u64;
            verus_proof! {
                let s = span as int;
                let a = alpha_q16 as int;
                assert(32_768int <= a && a <= 65_536int);
                assert((s * a) / 65_536int <= s) by (nonlinear_arith)
                    requires 0int <= s, 0int <= a <= 65_536int;
                if g == GAMMA_MIN_Q16 {
                    assert(a == 32_768int);
                    assert((s * 32_768int) / 65_536int == s / 2int) by (nonlinear_arith)
                        requires 0int <= s;
                }
                if g == GAMMA_MAX_Q16 {
                    assert(a == 65_536int);
                    assert((s * 65_536int) / 65_536int == s) by (nonlinear_arith)
                        requires 0int <= s;
                }
            }
            lo_q16 + (offset as u32)
        }
    }

    /// Supermajority (`>= 2/3` CA weight) AND cross-cluster (`>= 2` clusters) authorization gate
    /// for permanent `LOG_DURATION_ETERNITY_Q16` + `Tier3NetworkTombstone`.
    #[inline]
    #[must_use]
    pub const fn authorize_permanent_tier3_kernel(
        eternity_weight_q16: u32,
        tier3_weight_q16: u32,
        distinct_indicting_clusters: u32,
    ) -> (authorized: bool)
        requires []
        ensures [
            authorized == authorize_permanent_tier3_spec(
                eternity_weight_q16,
                tier3_weight_q16,
                distinct_indicting_clusters,
            ),
            distinct_indicting_clusters < 2u32 ==> !authorized,
            eternity_weight_q16 < PERMANENT_TIER3_SUPERMAJORITY_Q16 ==> !authorized,
            tier3_weight_q16 < PERMANENT_TIER3_SUPERMAJORITY_Q16 ==> !authorized,
        ]
    {
        distinct_indicting_clusters >= MIN_BRIDGING_CLUSTERS
            && eternity_weight_q16 >= PERMANENT_TIER3_SUPERMAJORITY_Q16
            && tier3_weight_q16 >= PERMANENT_TIER3_SUPERMAJORITY_Q16
    }

    /// Bifurcated prior-indictment decay filter: Tier-1 minor offenses expire after `180 days`,
    /// while severe Tier-2 and Tier-3 indictments remain active permanently.
    #[inline]
    #[must_use]
    pub const fn prior_strike_counts_as_active_kernel(
        reach_tier_code: u8,
        verdict_hlc_ms: u64,
        now_ms: u64,
    ) -> (active: bool)
        requires []
        ensures [
            active == prior_strike_counts_as_active_spec(reach_tier_code, verdict_hlc_ms, now_ms),
            reach_tier_code >= 2u8 ==> active,
            reach_tier_code == 0u8 ==> !active,
        ]
    {
        if reach_tier_code >= 2u8 {
            true
        } else if reach_tier_code == 1u8 {
            let expiry: u64 = if verdict_hlc_ms > u64::MAX - TIER1_STRIKE_DECAY_WINDOW_MS {
                u64::MAX
            } else {
                verdict_hlc_ms + TIER1_STRIKE_DECAY_WINDOW_MS
            };
            now_ms < expiry
        } else {
            false
        }
    }

    /// Effective `Q0.32` metabolic coupling factor for Tier-3 DAMP voucher chain slashing
    /// attenuated by hop depth (`0 -> 50% slash`, `1 -> 25% slash`, `2 -> 12.5% slash`, `>= 3 -> 0%`).
    #[inline]
    #[must_use]
    pub const fn voucher_chain_slash_factor_q32(hop_depth: u8) -> (c_eff_q32: u32)
        requires []
        ensures [
            c_eff_q32 == voucher_chain_slash_factor_q32_spec(hop_depth),
            (c_eff_q32 as u64) <= Q32_ONE,
            hop_depth == 0u8 ==> c_eff_q32 == VOUCHER_SLASH_HOP0_Q32,
            hop_depth == 1u8 ==> c_eff_q32 == VOUCHER_SLASH_HOP1_Q32,
            hop_depth == 2u8 ==> c_eff_q32 == VOUCHER_SLASH_HOP2_Q32,
            hop_depth >= 3u8 ==> c_eff_q32 == 0u32,
        ]
    {
        if hop_depth == 0u8 {
            VOUCHER_SLASH_HOP0_Q32
        } else if hop_depth == 1u8 {
            VOUCHER_SLASH_HOP1_Q32
        } else if hop_depth == 2u8 {
            VOUCHER_SLASH_HOP2_Q32
        } else {
            0u32
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn sum_u64(s: Seq<u64>) -> int
        decreases s.len(),
    {
        if s.len() == 0 {
            0int
        } else {
            sum_u64(s.drop_last()) + (s.last() as int)
        }
    }

    pub open spec fn sum_csr_c(c_values: Seq<u32>, start: int, end: int) -> int
        decreases (if end > start { end - start } else { 0 }),
    {
        if end <= start {
            0int
        } else {
            sum_csr_c(c_values, start, end - 1) + (c_values[end - 1] as int)
        }
    }

    pub open spec fn csr_row_stochastic_spec(
        n: int,
        row_offsets: Seq<usize>,
        col_indices: Seq<usize>,
        c_values: Seq<u32>,
        r_values: Seq<u64>,
    ) -> bool {
        &&& row_offsets.len() == n + 1
        &&& row_offsets[0] == 0
        &&& col_indices.len() == c_values.len()
        &&& row_offsets[n] == col_indices.len()
        &&& r_values.len() == n
        &&& (forall|e: int| 0 <= e < col_indices.len() ==> (#[trigger] col_indices[e]) < n)
        &&& (forall|i: int| 0 <= i < n ==> (
            #[trigger] row_offsets[i] <= row_offsets[i + 1]
            && r_values[i] <= Q32_ONE
            && sum_csr_c(c_values, row_offsets[i] as int, row_offsets[i + 1] as int) + (r_values[i] as int)
                == (Q32_ONE as int)
        ))
    }

    proof fn lemma_sum_u64_nonneg(s: Seq<u64>)
        ensures sum_u64(s) >= 0,
        decreases s.len(),
    {
        if s.len() > 0 {
            lemma_sum_u64_nonneg(s.drop_last());
        }
    }

    proof fn lemma_sum_u64_elem_le(s: Seq<u64>, idx: int)
        requires 0 <= idx < s.len(),
        ensures (s[idx] as int) <= sum_u64(s),
        decreases s.len(),
    {
        lemma_sum_u64_nonneg(s.drop_last());
        if idx < s.len() - 1 {
            assert(s.drop_last()[idx] == s[idx]);
            lemma_sum_u64_elem_le(s.drop_last(), idx);
        } else {
            assert(s.last() == s[s.len() - 1]);
        }
    }

    proof fn lemma_sum_u64_update(s: Seq<u64>, idx: int, new_val: u64)
        requires 0 <= idx < s.len(),
        ensures sum_u64(s.update(idx, new_val)) == sum_u64(s) - (s[idx] as int) + (new_val as int),
        decreases s.len(),
    {
        let s2 = s.update(idx, new_val);
        if s.len() == 1 {
            assert_seqs_equal!(s2.drop_last() == Seq::<u64>::empty());
            assert_seqs_equal!(s.drop_last() == Seq::<u64>::empty());
            assert(s2.last() == new_val);
            assert(s.last() == s[0]);
        } else if idx == s.len() - 1 {
            assert_seqs_equal!(s2.drop_last() == s.drop_last());
            assert(s2.last() == new_val);
            assert(s.last() == s[idx]);
        } else {
            assert_seqs_equal!(s2.drop_last() == s.drop_last().update(idx, new_val));
            assert(s2.last() == s.last());
            assert(s.drop_last()[idx] == s[idx]);
            lemma_sum_u64_update(s.drop_last(), idx, new_val);
        }
    }

    proof fn lemma_sum_u64_take(s: Seq<u64>, k: int)
        requires 0 <= k <= s.len(),
        ensures sum_u64(s.take(k)) >= 0, sum_u64(s.take(k)) <= sum_u64(s),
        decreases s.len() - k,
    {
        lemma_sum_u64_nonneg(s.take(k));
        if k < s.len() {
            assert_seqs_equal!(s.take(k + 1).drop_last() == s.take(k));
            lemma_sum_u64_take(s, k + 1);
        } else {
            assert_seqs_equal!(s.take(k) == s);
        }
    }

    proof fn lemma_sum_u64_zeros(s: Seq<u64>, k: int)
        requires
            0 <= k <= s.len(),
            forall|x: int| 0 <= x < k ==> s[x] == 0u64,
        ensures
            sum_u64(s.take(k)) == 0int,
        decreases k,
    {
        if k == 0 {
            assert_seqs_equal!(s.take(0) == Seq::<u64>::empty());
        } else {
            lemma_sum_u64_zeros(s, k - 1);
            lemma_sum_u64_take_step(s, k - 1);
        }
    }

    proof fn lemma_sum_u64_take_step(s: Seq<u64>, k: int)
        requires 0 <= k < s.len(),
        ensures sum_u64(s.take(k + 1)) == sum_u64(s.take(k)) + (s[k] as int),
    {
        assert_seqs_equal!(s.take(k + 1).drop_last() == s.take(k));
    }

    proof fn lemma_sum_csr_c_nonneg(c_values: Seq<u32>, start: int, end: int)
        ensures sum_csr_c(c_values, start, end) >= 0,
        decreases (if end > start { end - start } else { 0 }),
    {
        if end > start {
            lemma_sum_csr_c_nonneg(c_values, start, end - 1);
        }
    }

    proof fn lemma_sum_csr_c_monotone(c_values: Seq<u32>, start: int, mid: int, end: int)
        requires start <= mid <= end,
        ensures sum_csr_c(c_values, start, mid) <= sum_csr_c(c_values, start, end),
        decreases end - mid,
    {
        if mid < end {
            lemma_sum_csr_c_monotone(c_values, start, mid, end - 1);
        }
    }

    proof fn lemma_row_offsets_bounded(row_offsets: Seq<usize>, k: int, n: int)
        requires
            0 <= k <= n,
            row_offsets.len() == n + 1,
            forall|i: int| 0 <= i < n ==> #[trigger] row_offsets[i] <= row_offsets[i + 1],
        ensures
            row_offsets[k] <= row_offsets[n],
        decreases n - k,
    {
        if k < n {
            lemma_row_offsets_bounded(row_offsets, k + 1, n);
        }
    }

    proof fn lemma_q32_mul_floor_bounds(a: u64, b: u64)
        requires a <= Q32_ONE, b <= Q32_ONE,
        ensures
            (q32_mul_floor_spec(a, b) as int) * (Q32_ONE as int) <= (a as int) * (b as int),
            q32_mul_floor_spec(a, b) <= (a as nat),
            q32_mul_floor_spec(a, b) <= (b as nat),
    {
        assert((q32_mul_floor_spec(a, b) as int) * (Q32_ONE as int) <= (a as int) * (b as int)) by (nonlinear_arith)
            requires
                q32_mul_floor_spec(a, b) == ((a as nat) * (b as nat)) / (Q32_ONE as nat),
                Q32_ONE == 4_294_967_296u64;
        assert(q32_mul_floor_spec(a, b) <= (a as nat) && q32_mul_floor_spec(a, b) <= (b as nat)) by (nonlinear_arith)
            requires
                q32_mul_floor_spec(a, b) == ((a as nat) * (b as nat)) / (Q32_ONE as nat),
                a <= Q32_ONE,
                b <= Q32_ONE,
                Q32_ONE == 4_294_967_296u64;
    }

    proof fn lemma_sum_tilde_finish(flow_sum: int, p_sum: int, d_acc: int, tilde_sum: int)
        requires
            flow_sum >= 0,
            d_acc >= 0,
            flow_sum + d_acc <= (Q32_ONE as int),
            p_sum == (Q32_ONE as int),
            tilde_sum * (Q32_ONE as int) * (Q32_ONE as int)
                <= (flow_sum * (Q32_ONE as int) + d_acc * p_sum) * (ONE_MINUS_ALPHA_Q32 as int)
                    + p_sum * (Q32_ONE as int) * (ALPHA_Q32 as int),
        ensures tilde_sum <= (Q32_ONE as int),
    {
        assert(tilde_sum <= (Q32_ONE as int)) by (nonlinear_arith)
            requires
                flow_sum >= 0,
                d_acc >= 0,
                flow_sum + d_acc <= (Q32_ONE as int),
                p_sum == (Q32_ONE as int),
                Q32_ONE == 4_294_967_296u64,
                ONE_MINUS_ALPHA_Q32 == 3_221_225_472u64,
                ALPHA_Q32 == 1_073_741_824u64,
                tilde_sum * (Q32_ONE as int) * (Q32_ONE as int)
                    <= (flow_sum * (Q32_ONE as int) + d_acc * p_sum) * (ONE_MINUS_ALPHA_Q32 as int)
                        + p_sum * (Q32_ONE as int) * (ALPHA_Q32 as int);
    }

    proof fn lemma_sum_tilde_monotone_bound(
        f_part: int,
        f_tot: int,
        p_part: int,
        p_tot: int,
        d_acc: int,
        tilde_sum: int,
    )
        requires
            0 <= f_part <= f_tot,
            0 <= p_part <= p_tot,
            d_acc >= 0,
            f_tot + d_acc <= (Q32_ONE as int),
            p_tot == (Q32_ONE as int),
            tilde_sum * (Q32_ONE as int) * (Q32_ONE as int)
                <= (f_part * (Q32_ONE as int) + d_acc * p_part) * (ONE_MINUS_ALPHA_Q32 as int)
                    + p_part * (Q32_ONE as int) * (ALPHA_Q32 as int),
        ensures tilde_sum <= (Q32_ONE as int),
    {
        assert((f_part * (Q32_ONE as int) + d_acc * p_part) <= (f_tot * (Q32_ONE as int) + d_acc * p_tot))
            by (nonlinear_arith)
            requires 0 <= f_part <= f_tot, 0 <= p_part <= p_tot, d_acc >= 0;
        assert(p_part * (Q32_ONE as int) * (ALPHA_Q32 as int) <= p_tot * (Q32_ONE as int) * (ALPHA_Q32 as int))
            by (nonlinear_arith)
            requires 0 <= p_part <= p_tot;
        lemma_sum_tilde_finish(f_tot, p_tot, d_acc, tilde_sum);
    }
}

macro_rules! dual_verified {
    (
        $(#[$meta:meta])*
        $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? )
            requires [ $($req:tt)+ ]
            ensures [ $($ens:tt)+ ]
        { $($body:tt)* }
    ) => {
        dual_verified!(
            @munch
            header [ $(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) requires [ $($req)+ ] ensures [ $($ens)+ ] ]
            stack []
            v_acc []
            r_acc []
            input [ $($body)* ]
        );
    };
    (
        @munch
        header [ $(#[$meta:meta])* $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* ) requires [ $($req:tt)+ ] ensures [ $($ens:tt)+ ] ]
        stack []
        v_acc [ $($v_out:tt)* ]
        r_acc [ $($r_out:tt)* ]
        input []
    ) => {
        #[cfg(verus_keep_ghost)]
        verus_ghost_block! {
            $(#[$meta])*
            $vis fn $name ( $( $arg : $arg_ty ),* )
                requires $($req)+
                ensures $($ens)+
            {
                $($v_out)*
            }
        }
        #[cfg(not(verus_keep_ghost))]
        $(#[$meta])*
        $vis fn $name ( $( $arg : $arg_ty ),* ) {
            $($r_out)*
        }
    };
    (
        @munch
        header $hdr:tt
        stack [ ( v_pre [ $($vp:tt)* ] r_pre [ $($rp:tt)* ] rest [ $($parent_rest:tt)* ] ) $($stack_tail:tt)* ]
        v_acc [ $($v_inner:tt)* ]
        r_acc [ $($r_inner:tt)* ]
        input []
    ) => {
        dual_verified!(
            @munch
            header $hdr
            stack [ $($stack_tail)* ]
            v_acc [ $($vp)* { $($v_inner)* } ]
            r_acc [ $($rp)* { $($r_inner)* } ]
            input [ $($parent_rest)* ]
        );
    };
    (
        @munch
        header $hdr:tt
        stack $st:tt
        v_acc [ $($va:tt)* ]
        r_acc [ $($ra:tt)* ]
        input [ @code [ $($c:tt)* ] $($rest:tt)* ]
    ) => {
        dual_verified!(
            @munch
            header $hdr
            stack $st
            v_acc [ $($va)* $($c)* ]
            r_acc [ $($ra)* $($c)* ]
            input [ $($rest)* ]
        );
    };
    (
        @munch
        header $hdr:tt
        stack $st:tt
        v_acc [ $($va:tt)* ]
        r_acc $ra:tt
        input [ @ghost [ $($g:tt)* ] $($rest:tt)* ]
    ) => {
        dual_verified!(
            @munch
            header $hdr
            stack $st
            v_acc [ $($va)* $($g)* ]
            r_acc $ra
            input [ $($rest)* ]
        );
    };
    (
        @munch
        header $hdr:tt
        stack [ $($st:tt)* ]
        v_acc [ $($va:tt)* ]
        r_acc [ $($ra:tt)* ]
        input [ @while ($($cond:tt)+) invariant [ $($inv:tt)+ ] decreases [ $($dec:tt)+ ] { $($wb:tt)* } $($rest:tt)* ]
    ) => {
        dual_verified!(
            @munch
            header $hdr
            stack [ ( v_pre [ $($va)* while $($cond)+ invariant $($inv)+ decreases $($dec)+ ] r_pre [ $($ra)* while $($cond)+ ] rest [ $($rest)* ] ) $($st)* ]
            v_acc []
            r_acc []
            input [ $($wb)* ]
        );
    };
    (
        @munch
        header $hdr:tt
        stack [ $($st:tt)* ]
        v_acc [ $($va:tt)* ]
        r_acc [ $($ra:tt)* ]
        input [ @if ($($cond:tt)+) { $($ib:tt)* } $($rest:tt)* ]
    ) => {
        dual_verified!(
            @munch
            header $hdr
            stack [ ( v_pre [ $($va)* if $($cond)+ ] r_pre [ $($ra)* if $($cond)+ ] rest [ $($rest)* ] ) $($st)* ]
            v_acc []
            r_acc []
            input [ $($ib)* ]
        );
    };
}

dual_verified! {
    /// Verified CSR `Q0.32` EigenTrust power-iteration step.
    #[allow(clippy::too_many_arguments)]
    pub fn eigentrust_step_csr(
        n: usize,
        row_offsets: &[usize],
        col_indices: &[usize],
        c_values: &[u32],
        r_values: &[u64],
        p_values: &[u64],
        is_attested: &[bool],
        is_bad: &[bool],
        t_prev: &[u64],
        t_next: &mut [u64],
        flow_scratch: &mut [u64],
    )
        requires [
            n >= 1,
            n <= MAX_NEIGHBORHOOD_PEERS,
            csr_row_stochastic_spec(n as int, row_offsets@, col_indices@, c_values@, r_values@),
            p_values@.len() == n,
            is_attested@.len() == n,
            is_bad@.len() == n,
            t_prev@.len() == n,
            old(t_next)@.len() == n,
            old(flow_scratch)@.len() == n,
            forall|j: int| 0 <= j < n ==> p_values@[j] <= Q32_ONE,
            sum_u64(p_values@) == (Q32_ONE as int),
            forall|i: int| 0 <= i < n ==> t_prev@[i] <= Q32_ONE,
            sum_u64(t_prev@) == (Q32_ONE as int),
            exists|anchor: int| 0 <= anchor < n && is_attested@[anchor] && !is_bad@[anchor],
        ]
        ensures [
            final(t_next)@.len() == n,
            final(flow_scratch)@.len() == n,
            sum_u64(final(t_next)@) == (Q32_ONE as int),
            forall|i: int| 0 <= i < n ==> final(t_next)@[i] <= node_trust_cap_spec(is_attested@[i], is_bad@[i]),
            forall|i: int| 0 <= i < n && !is_attested@[i] ==> (
                final(t_next)@[i] <= (TAU_MISSING_SELF_Q32 as u64)
                && final(t_next)@[i] < (TAU_TRUSTED_Q32 as u64)
            ),
            forall|i: int| 0 <= i < n && is_bad@[i] ==> final(t_next)@[i] == 0u64,
        ]
    {
        @code [ let mut init_idx: usize = 0; ]
        @while (init_idx < n)
            invariant [
                init_idx <= n,
                flow_scratch@.len() == n,
                forall|k: int| 0 <= k < init_idx ==> flow_scratch@[k] == 0u64,
            ]
            decreases [ n - init_idx, ]
        {
            @code [
                flow_scratch[init_idx] = 0u64;
                init_idx += 1;
            ]
        }
        @ghost [
            proof {
                lemma_sum_u64_zeros(flow_scratch@, n as int);
                assert_seqs_equal!(flow_scratch@.take(n as int) == flow_scratch@);
                assert_seqs_equal!(t_prev@.take(0) == Seq::<u64>::empty());
            }
        ]
        @code [
            let mut d_acc: u64 = 0u64;
            let mut i: usize = 0;
        ]
        @while (i < n)
            invariant [
                i <= n,
                n <= MAX_NEIGHBORHOOD_PEERS,
                csr_row_stochastic_spec(n as int, row_offsets@, col_indices@, c_values@, r_values@),
                t_prev@.len() == n,
                flow_scratch@.len() == n,
                forall|x: int| 0 <= x < n ==> t_prev@[x] <= Q32_ONE,
                sum_u64(t_prev@) == (Q32_ONE as int),
                sum_u64(flow_scratch@) + (d_acc as int) <= sum_u64(t_prev@.take(i as int)),
                sum_u64(t_prev@.take(i as int)) <= (Q32_ONE as int),
                sum_u64(flow_scratch@) >= 0,
            ]
            decreases [ n - i, ]
        {
            @code [
                let t_i = t_prev[i];
                let r_i = r_values[i];
                let start = row_offsets[i];
                let end = row_offsets[i + 1];
                let r_contrib = q32_mul_floor(r_i, t_i);
            ]
            @ghost [
                let ghost d_before_row = d_acc;
                let ghost flow_sum_before_row = sum_u64(flow_scratch@);
                proof {
                    lemma_row_offsets_bounded(row_offsets@, (i + 1) as int, n as int);
                    lemma_sum_u64_take(t_prev@, (i + 1) as int);
                    lemma_sum_u64_take_step(t_prev@, i as int);
                    lemma_q32_mul_floor_bounds(r_i, t_i);
                    assert(r_contrib <= t_i);
                    assert((d_before_row as int) + (r_contrib as int) <= sum_u64(t_prev@.take((i + 1) as int)));
                }
            ]
            @code [
                d_acc += r_contrib;
                let mut edge = start;
            ]
            @ghost [ let ghost mut row_flow_sum: int = 0int; ]
            @while (edge < end)
                invariant [
                    i < n,
                    start == row_offsets@[i as int],
                    end == row_offsets@[(i + 1) as int],
                    start <= edge <= end,
                    end <= col_indices@.len(),
                    csr_row_stochastic_spec(n as int, row_offsets@, col_indices@, c_values@, r_values@),
                    t_prev@.len() == n,
                    flow_scratch@.len() == n,
                    t_i == t_prev@[i as int],
                    t_i <= Q32_ONE,
                    r_i == r_values@[i as int],
                    r_i <= Q32_ONE,
                    (r_contrib as int) * (Q32_ONE as int) <= (r_i as int) * (t_i as int),
                    d_acc == d_before_row + r_contrib,
                    row_flow_sum >= 0,
                    row_flow_sum * (Q32_ONE as int) <= sum_csr_c(c_values@, start as int, edge as int) * (t_i as int),
                    sum_u64(flow_scratch@) == flow_sum_before_row + row_flow_sum,
                    flow_sum_before_row + (d_before_row as int) <= sum_u64(t_prev@.take(i as int)),
                    sum_u64(t_prev@.take(i as int)) + (t_i as int) == sum_u64(t_prev@.take((i + 1) as int)),
                    sum_u64(t_prev@.take((i + 1) as int)) <= (Q32_ONE as int),
                ]
                decreases [ end - edge, ]
            {
                @code [
                    let j = col_indices[edge];
                    let c_edge = c_values[edge] as u64;
                ]
                @ghost [
                    let ghost row_c_prefix = sum_csr_c(c_values@, start as int, edge as int);
                    let ghost row_c_all = sum_csr_c(c_values@, start as int, end as int);
                    proof {
                        lemma_sum_csr_c_nonneg(c_values@, start as int, edge as int);
                        lemma_sum_csr_c_monotone(c_values@, start as int, (edge + 1) as int, end as int);
                        assert(row_c_all + (r_i as int) == (Q32_ONE as int));
                        assert(c_edge <= Q32_ONE);
                    }
                ]
                @code [
                    let c_contrib = q32_mul_floor(c_edge, t_i);
                    let prev_flow_j = flow_scratch[j];
                ]
                @ghost [
                    proof {
                        lemma_q32_mul_floor_bounds(c_edge, t_i);
                        lemma_sum_u64_elem_le(flow_scratch@, j as int);
                        lemma_sum_u64_nonneg(flow_scratch@);
                        let next_row_flow = row_flow_sum + (c_contrib as int);
                        let next_row_c = sum_csr_c(c_values@, start as int, (edge + 1) as int);
                        assert(next_row_flow * (Q32_ONE as int)
                            == row_flow_sum * (Q32_ONE as int) + (c_contrib as int) * (Q32_ONE as int)) by (nonlinear_arith)
                            requires next_row_flow == row_flow_sum + (c_contrib as int);
                        assert(next_row_c * (t_i as int) == row_c_prefix * (t_i as int) + (c_edge as int) * (t_i as int))
                            by (nonlinear_arith)
                            requires next_row_c == row_c_prefix + (c_edge as int);
                        assert((next_row_flow + (r_contrib as int)) * (Q32_ONE as int)
                            <= (next_row_c + (r_i as int)) * (t_i as int)) by (nonlinear_arith)
                            requires
                                next_row_flow * (Q32_ONE as int) <= next_row_c * (t_i as int),
                                (r_contrib as int) * (Q32_ONE as int) <= (r_i as int) * (t_i as int);
                        assert((next_row_c + (r_i as int)) * (t_i as int) <= (Q32_ONE as int) * (t_i as int))
                            by (nonlinear_arith)
                            requires
                                next_row_c <= row_c_all,
                                row_c_all + (r_i as int) == (Q32_ONE as int),
                                t_i >= 0;
                        assert((next_row_flow + (r_contrib as int)) <= (t_i as int)) by (nonlinear_arith)
                            requires
                                (next_row_flow + (r_contrib as int)) * (Q32_ONE as int) <= (Q32_ONE as int) * (t_i as int),
                                Q32_ONE == 4_294_967_296u64;
                        assert(prev_flow_j + c_contrib <= Q32_ONE);
                        lemma_sum_u64_update(flow_scratch@, j as int, (prev_flow_j + c_contrib) as u64);
                    }
                ]
                @code [ flow_scratch[j] = prev_flow_j + c_contrib; ]
                @ghost [
                    proof {
                        row_flow_sum = row_flow_sum + (c_contrib as int);
                    }
                ]
                @code [ edge += 1; ]
            }
            @ghost [
                proof {
                    lemma_sum_csr_c_nonneg(c_values@, start as int, end as int);
                    assert((row_flow_sum + (r_contrib as int)) * (Q32_ONE as int)
                        <= (sum_csr_c(c_values@, start as int, end as int) + (r_i as int)) * (t_i as int))
                        by (nonlinear_arith)
                        requires
                            row_flow_sum * (Q32_ONE as int) <= sum_csr_c(c_values@, start as int, end as int) * (t_i as int),
                            (r_contrib as int) * (Q32_ONE as int) <= (r_i as int) * (t_i as int);
                    assert(row_flow_sum + (r_contrib as int) <= (t_i as int)) by (nonlinear_arith)
                        requires
                            (row_flow_sum + (r_contrib as int)) * (Q32_ONE as int) <= (Q32_ONE as int) * (t_i as int),
                            Q32_ONE == 4_294_967_296u64;
                    lemma_sum_u64_nonneg(flow_scratch@);
                }
            ]
            @code [ i += 1; ]
        }
        @ghost [
            proof {
                assert_seqs_equal!(t_prev@.take(n as int) == t_prev@);
                assert(sum_u64(flow_scratch@) + (d_acc as int) <= (Q32_ONE as int));
            }
            let ghost mut tilde_seq: Seq<u64> = Seq::empty();
            let ghost mut t_next_prefix: Seq<u64> = Seq::empty();
        ]
        @code [
            let mut sum_hat: u64 = 0u64;
            let mut j: usize = 0;
        ]
        @while (j < n)
            invariant [
                j <= n,
                n <= MAX_NEIGHBORHOOD_PEERS,
                flow_scratch@.len() == n,
                p_values@.len() == n,
                is_attested@.len() == n,
                is_bad@.len() == n,
                t_next@.len() == n,
                t_next_prefix.len() == j,
                tilde_seq.len() == j,
                forall|x: int| 0 <= x < j ==> t_next@[x] == t_next_prefix[x],
                forall|x: int| 0 <= x < n ==> p_values@[x] <= Q32_ONE,
                sum_u64(p_values@) == (Q32_ONE as int),
                sum_u64(flow_scratch@) + (d_acc as int) <= (Q32_ONE as int),
                sum_u64(flow_scratch@) >= 0,
                (sum_hat as int) == sum_u64(t_next_prefix),
                forall|x: int| 0 <= x < j ==> (
                    t_next_prefix[x] <= tilde_seq[x]
                    && t_next_prefix[x] <= node_trust_cap_spec(is_attested@[x], is_bad@[x])
                ),
                sum_u64(t_next_prefix) <= sum_u64(tilde_seq),
                sum_u64(tilde_seq) <= (Q32_ONE as int),
                sum_u64(tilde_seq) * (Q32_ONE as int) * (Q32_ONE as int)
                    <= (sum_u64(flow_scratch@.take(j as int)) * (Q32_ONE as int)
                        + (d_acc as int) * sum_u64(p_values@.take(j as int))) * (ONE_MINUS_ALPHA_Q32 as int)
                        + sum_u64(p_values@.take(j as int)) * (Q32_ONE as int) * (ALPHA_Q32 as int),
            ]
            decreases [ n - j, ]
        {
            @ghost [
                proof {
                    lemma_sum_u64_elem_le(flow_scratch@, j as int);
                    lemma_sum_u64_nonneg(flow_scratch@);
                    assert((d_acc as int) <= (Q32_ONE as int));
                }
            ]
            @code [ let d_share = q32_mul_floor(d_acc, p_values[j]); ]
            @ghost [
                proof {
                    lemma_q32_mul_floor_bounds(d_acc, p_values@[j as int]);
                    assert(d_share <= d_acc);
                    lemma_sum_u64_elem_le(flow_scratch@, j as int);
                    assert(flow_scratch@[j as int] + d_share <= Q32_ONE);
                }
            ]
            @code [
                let flow_j = flow_scratch[j] + d_share;
                let term1 = q32_mul_floor(flow_j, ONE_MINUS_ALPHA_Q32);
                let term2 = q32_mul_floor(p_values[j], ALPHA_Q32);
                let tilde_j = term1 + term2;
                let cap_j = node_trust_cap(is_attested[j], is_bad[j]);
                let hat_j = if tilde_j > cap_j { cap_j } else { tilde_j };
            ]
            @ghost [
                let ghost next_tilde = tilde_seq.push(tilde_j);
                let ghost next_prefix = t_next_prefix.push(hat_j);
                proof {
                    assert_seqs_equal!(next_tilde.drop_last() == tilde_seq);
                    assert(next_tilde.last() == tilde_j);
                    assert_seqs_equal!(next_prefix.drop_last() == t_next_prefix);
                    assert(next_prefix.last() == hat_j);
                    assert_seqs_equal!(flow_scratch@.take((j + 1) as int).drop_last() == flow_scratch@.take(j as int));
                    assert(flow_scratch@.take((j + 1) as int).last() == flow_scratch@[j as int]);
                    assert_seqs_equal!(p_values@.take((j + 1) as int).drop_last() == p_values@.take(j as int));
                    assert(p_values@.take((j + 1) as int).last() == p_values@[j as int]);
                    let dp = d_share as int;
                    lemma_q32_mul_floor_bounds(flow_j, ONE_MINUS_ALPHA_Q32);
                    lemma_q32_mul_floor_bounds(p_values@[j as int], ALPHA_Q32);
                    assert((tilde_j as int) * (Q32_ONE as int) * (Q32_ONE as int)
                        <= ((flow_scratch@[j as int] as int) * (Q32_ONE as int)
                            + (d_acc as int) * (p_values@[j as int] as int)) * (ONE_MINUS_ALPHA_Q32 as int)
                            + (p_values@[j as int] as int) * (Q32_ONE as int) * (ALPHA_Q32 as int)) by (nonlinear_arith)
                        requires
                            (tilde_j as int) == (term1 as int) + (term2 as int),
                            (term1 as int) * (Q32_ONE as int) <= ((flow_scratch@[j as int] as int) + dp) * (ONE_MINUS_ALPHA_Q32 as int),
                            dp * (Q32_ONE as int) <= (d_acc as int) * (p_values@[j as int] as int),
                            (term2 as int) * (Q32_ONE as int) <= (p_values@[j as int] as int) * (ALPHA_Q32 as int),
                            Q32_ONE == 4_294_967_296u64;
                    lemma_sum_u64_take_step(flow_scratch@, j as int);
                    lemma_sum_u64_take_step(p_values@, j as int);
                    assert(sum_u64(next_tilde) * (Q32_ONE as int) * (Q32_ONE as int)
                        == sum_u64(tilde_seq) * (Q32_ONE as int) * (Q32_ONE as int)
                            + (tilde_j as int) * (Q32_ONE as int) * (Q32_ONE as int)) by (nonlinear_arith)
                        requires sum_u64(next_tilde) == sum_u64(tilde_seq) + (tilde_j as int);
                    assert((sum_u64(flow_scratch@.take((j + 1) as int)) * (Q32_ONE as int)
                        + (d_acc as int) * sum_u64(p_values@.take((j + 1) as int))) * (ONE_MINUS_ALPHA_Q32 as int)
                        + sum_u64(p_values@.take((j + 1) as int)) * (Q32_ONE as int) * (ALPHA_Q32 as int)
                        == (sum_u64(flow_scratch@.take(j as int)) * (Q32_ONE as int)
                            + (d_acc as int) * sum_u64(p_values@.take(j as int))) * (ONE_MINUS_ALPHA_Q32 as int)
                            + sum_u64(p_values@.take(j as int)) * (Q32_ONE as int) * (ALPHA_Q32 as int)
                            + ((flow_scratch@[j as int] as int) * (Q32_ONE as int)
                                + (d_acc as int) * (p_values@[j as int] as int)) * (ONE_MINUS_ALPHA_Q32 as int)
                            + (p_values@[j as int] as int) * (Q32_ONE as int) * (ALPHA_Q32 as int)) by (nonlinear_arith)
                        requires
                            sum_u64(flow_scratch@.take((j + 1) as int))
                                == sum_u64(flow_scratch@.take(j as int)) + (flow_scratch@[j as int] as int),
                            sum_u64(p_values@.take((j + 1) as int))
                                == sum_u64(p_values@.take(j as int)) + (p_values@[j as int] as int);
                    lemma_sum_u64_take(flow_scratch@, (j + 1) as int);
                    lemma_sum_u64_take(p_values@, (j + 1) as int);
                    lemma_sum_tilde_monotone_bound(
                        sum_u64(flow_scratch@.take((j + 1) as int)),
                        sum_u64(flow_scratch@),
                        sum_u64(p_values@.take((j + 1) as int)),
                        sum_u64(p_values@),
                        d_acc as int,
                        sum_u64(next_tilde),
                    );
                    tilde_seq = next_tilde;
                    t_next_prefix = next_prefix;
                }
            ]
            @code [
                t_next[j] = hat_j;
                sum_hat += hat_j;
                j += 1;
            ]
        }
        @ghost [
            proof {
                assert_seqs_equal!(t_next@ == t_next_prefix);
                assert(sum_u64(t_next@) == (sum_hat as int));
            }
        ]
        @code [
            let initial_delta: u64 = Q32_ONE - sum_hat;
            let mut remaining: u64 = initial_delta;
        ]
        @if (remaining > 0) {
            @code [ let mut k: usize = 0; ]
            @while (k < n)
                invariant [
                    k <= n,
                    n <= MAX_NEIGHBORHOOD_PEERS,
                    initial_delta <= Q32_ONE,
                    t_next@.len() == n,
                    p_values@.len() == n,
                    forall|x: int| 0 <= x < n ==> p_values@[x] <= Q32_ONE,
                    is_attested@.len() == n,
                    is_bad@.len() == n,
                    sum_u64(t_next@) + (remaining as int) == (Q32_ONE as int),
                    forall|x: int| 0 <= x < n ==> t_next@[x] <= node_trust_cap_spec(is_attested@[x], is_bad@[x]),
                ]
                decreases [ n - k, ]
            {
                @code [
                    let p_k = p_values[k];
                    if p_k > 0 {
                        let cap_k = node_trust_cap(is_attested[k], is_bad[k]);
                        let cur = t_next[k];
                        let headroom = cap_k - cur;
                        let share = q32_mul_floor(initial_delta, p_k);
                        let add1 = if share < headroom { share } else { headroom };
                        let add = if add1 < remaining { add1 } else { remaining };
                        verus_proof! {
                            lemma_sum_u64_update(t_next@, k as int, (cur + add) as u64);
                        }
                        t_next[k] = cur + add;
                        remaining -= add;
                    }
                    k += 1;
                ]
            }
        }
        @if (remaining > 0) {
            @code [ let mut k: usize = 0; ]
            @while (k < n)
                invariant [
                    k <= n,
                    n <= MAX_NEIGHBORHOOD_PEERS,
                    initial_delta <= Q32_ONE,
                    t_next@.len() == n,
                    p_values@.len() == n,
                    forall|x: int| 0 <= x < n ==> p_values@[x] <= Q32_ONE,
                    is_attested@.len() == n,
                    is_bad@.len() == n,
                    sum_u64(t_next@) + (remaining as int) == (Q32_ONE as int),
                    forall|x: int| 0 <= x < n ==> t_next@[x] <= node_trust_cap_spec(is_attested@[x], is_bad@[x]),
                ]
                decreases [ n - k, ]
            {
                @code [
                    if remaining == 0 {
                        break;
                    }
                    if p_values[k] > 0 {
                        let cap_k = node_trust_cap(is_attested[k], is_bad[k]);
                        let cur = t_next[k];
                        if cur < cap_k {
                            verus_proof! {
                                lemma_sum_u64_update(t_next@, k as int, (cur + 1) as u64);
                            }
                            t_next[k] = cur + 1;
                            remaining -= 1;
                        }
                    }
                    k += 1;
                ]
            }
        }
        @if (remaining > 0) {
            @code [ let mut k: usize = 0; ]
            @while (k < n)
                invariant [
                    k <= n,
                    n <= MAX_NEIGHBORHOOD_PEERS,
                    initial_delta <= Q32_ONE,
                    t_next@.len() == n,
                    is_attested@.len() == n,
                    is_bad@.len() == n,
                    sum_u64(t_next@) + (remaining as int) == (Q32_ONE as int),
                    forall|x: int| 0 <= x < n ==> t_next@[x] <= node_trust_cap_spec(is_attested@[x], is_bad@[x]),
                    remaining > 0 ==> forall|x: int| 0 <= x < k && #[trigger] is_attested@[x] && !is_bad@[x]
                        ==> t_next@[x] == Q32_ONE,
                ]
                decreases [ n - k, ]
            {
                @code [
                    if remaining > 0 {
                        let cap_k = node_trust_cap(is_attested[k], is_bad[k]);
                        let cur = t_next[k];
                        let headroom = cap_k - cur;
                        let add = if headroom < remaining { headroom } else { remaining };
                        verus_proof! {
                            lemma_sum_u64_update(t_next@, k as int, (cur + add) as u64);
                            if remaining - add > 0 {
                                assert(add == headroom);
                                assert(cur + add == cap_k);
                            }
                        }
                        t_next[k] = cur + add;
                        remaining -= add;
                    }
                    k += 1;
                ]
            }
            @ghost [
                proof {
                    if remaining > 0 {
                        assert(k == n);
                        let anchor = choose|a: int| 0 <= a < n && is_attested@[a] && !is_bad@[a];
                        assert(t_next@[anchor] == Q32_ONE);
                        lemma_sum_u64_elem_le(t_next@, anchor);
                        assert(false);
                    }
                }
            ]
        }
        @ghost [
            proof {
                assert(remaining == 0u64);
                assert((TAU_MISSING_SELF_Q32 as u64) < (TAU_TRUSTED_Q32 as u64));
            }
        ]
    }
}

dual_linear_structs! {
    /// Unforgeable Signal-2 / Tier-3 excision witness proving cryptographic `DampCert` or
    /// finalized Tier-3 tribunal authorization against a non-local peer (`!accused_is_local`).
    #[derive(PartialEq, Eq)]
    pub struct VerifiedExcisionWitness {
        verified_signal2_tag: u8,
    }

    /// Single-AST Mealy machine governing [`EigenTrustEngine`](crate::EigenTrustEngine) invariants:
    /// - Bounded neighborhood `1 <= node_count <= MAX_NEIGHBORHOOD_PEERS` (`4,096`),
    /// - Conserved `Q32_ONE` trust mass (`local_score_q32 + remote_score_sum_q32 == Q32_ONE`),
    /// - Signal-1 immune anergy (`0` state delta and `0` permits on unverified accusations),
    /// - Permanent `PeerTrustState::BadTombstone` absorption.
    #[derive(Clone, PartialEq, Eq)]
    pub struct VerifiedEigenTrustMachine {
        node_count: usize,
        bad_tombstone_count: usize,
        seeded_remote_count: usize,
        local_score_q32: u64,
        remote_score_sum_q32: u64,
        active_seed_sum_q32: u64,
    }

    /// Mealy output of [`VerifiedSlashSemilattice::ingest_evidence`].
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct SlashIngestOutcome {
        pub newly_excised_peer: bool,
        pub lattice_advanced: bool,
        pub gossip_permits: u8,
    }

    /// Single-AST bounded join-semilattice over `DampCert` variants and finalized Tier-3
    /// `IndictmentCert` excisions (`associative`, `commutative`, `idempotent`, with Quiescent
    /// Zero-Delta Absorption emitting `0` gossip permits when re-ingesting known evidence).
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct VerifiedSlashSemilattice {
        evidence_mask: u8,
    }

    /// Mealy output of [`VerifiedTribunalSprtMachine::step_evaluate_sprt_panel`].
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct TribunalSprtStepOutcome {
        pub verdict_code: u8,
        pub target_panel_size: u8,
        pub expansion_draft_permits: u8,
    }

    /// Single-AST Mealy machine owning:
    /// - 2-phase blind ballot progression (Phase-1 immutable before Phase-2 context unlock;
    ///   write-once Phase-2 sentence verdict),
    /// - 2-strike reporter standing eligibility (`65_536 -> 43_690 >= 32_768 -> 21_844 < 32_768`),
    /// - Sequential Wald SPRT `7 -> 15 -> 23` panel expansion with absorbing terminal verdict
    ///   (`Exonerated | Indicted`).
    #[derive(Clone, PartialEq, Eq)]
    pub struct VerifiedTribunalSprtMachine {
        reporter_standing_q16: u32,
        false_report_strikes: u8,
        tribunal_opened: bool,
        panel_round: u8,
        target_panel_size: u8,
        votes_cast: u8,
        terminal_verdict: u8,
        phase1_choice: u8,
        phase1_committed_ms: u64,
        phase2_context_unlocked: bool,
        has_phase2_verdict: bool,
        phase2_reach_tier: u8,
        phase2_log_duration_q16: u32,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    impl VerifiedExcisionWitness {
        pub closed spec fn wf(&self) -> bool {
            self.verified_signal2_tag == 1u8
        }
    }

    impl VerifiedEigenTrustMachine {
        pub closed spec fn spec_node_count(&self) -> usize { self.node_count }
        pub closed spec fn spec_bad_count(&self) -> usize { self.bad_tombstone_count }
        pub closed spec fn spec_seeded_count(&self) -> usize { self.seeded_remote_count }
        pub closed spec fn spec_local_score_q32(&self) -> u64 { self.local_score_q32 }
        pub closed spec fn spec_remote_score_sum_q32(&self) -> u64 { self.remote_score_sum_q32 }
        pub closed spec fn spec_active_seed_sum_q32(&self) -> u64 { self.active_seed_sum_q32 }

        pub closed spec fn wf(&self) -> bool {
            &&& 1usize <= self.node_count
            &&& self.node_count <= MAX_NEIGHBORHOOD_PEERS
            &&& self.bad_tombstone_count < self.node_count
            &&& (self.seeded_remote_count as nat) + (self.bad_tombstone_count as nat)
                <= (self.node_count - 1usize) as nat
            &&& (self.local_score_q32 as nat) + (self.remote_score_sum_q32 as nat) == (Q32_ONE as nat)
            &&& (self.active_seed_sum_q32 == 0u64 || self.active_seed_sum_q32 == Q32_ONE)
            &&& (self.active_seed_sum_q32 == 0u64 ==> (
                self.local_score_q32 == Q32_ONE
                && self.remote_score_sum_q32 == 0u64
                && self.seeded_remote_count == 0usize
            ))
            &&& (self.seeded_remote_count == 0usize ==> self.active_seed_sum_q32 == 0u64)
        }
    }

    impl VerifiedSlashSemilattice {
        pub closed spec fn spec_mask(&self) -> u8 { self.evidence_mask }

        pub closed spec fn wf(&self) -> bool {
            (self.evidence_mask & !SLASH_EVIDENCE_ALL_MASK) == 0u8
        }
    }

    impl VerifiedTribunalSprtMachine {
        pub closed spec fn spec_reporter_standing_q16(&self) -> u32 { self.reporter_standing_q16 }
        pub closed spec fn spec_false_report_strikes(&self) -> u8 { self.false_report_strikes }
        pub closed spec fn spec_tribunal_opened(&self) -> bool { self.tribunal_opened }
        pub closed spec fn spec_panel_round(&self) -> u8 { self.panel_round }
        pub closed spec fn spec_target_panel_size(&self) -> u8 { self.target_panel_size }
        pub closed spec fn spec_votes_cast(&self) -> u8 { self.votes_cast }
        pub closed spec fn spec_terminal_verdict(&self) -> u8 { self.terminal_verdict }
        pub closed spec fn spec_phase1_choice(&self) -> u8 { self.phase1_choice }
        pub closed spec fn spec_phase1_committed_ms(&self) -> u64 { self.phase1_committed_ms }
        pub closed spec fn spec_phase2_context_unlocked(&self) -> bool { self.phase2_context_unlocked }
        pub closed spec fn spec_has_phase2_verdict(&self) -> bool { self.has_phase2_verdict }
        pub closed spec fn spec_phase2_reach_tier(&self) -> u8 { self.phase2_reach_tier }
        pub closed spec fn spec_phase2_log_duration_q16(&self) -> u32 { self.phase2_log_duration_q16 }

        pub closed spec fn wf(&self) -> bool {
            &&& self.reporter_standing_q16 <= DEFAULT_REPORTER_STANDING_Q16
            &&& ((self.panel_round == 0u8 && self.target_panel_size == SPRT_INITIAL_PANEL_SIZE)
                || (self.panel_round == 1u8 && self.target_panel_size == SPRT_SECOND_PANEL_SIZE)
                || (self.panel_round == 2u8 && self.target_panel_size == SPRT_MAX_PANEL_SIZE))
            &&& self.votes_cast <= SPRT_MAX_PANEL_SIZE
            &&& self.terminal_verdict <= TRIBUNAL_VERDICT_INDICTED
            &&& (!self.tribunal_opened ==> (
                self.panel_round == 0u8
                && self.target_panel_size == SPRT_INITIAL_PANEL_SIZE
                && self.votes_cast == 0u8
                && self.terminal_verdict == TRIBUNAL_VERDICT_PENDING
                && self.phase1_choice == BALLOT_CHOICE_NONE
            ))
            &&& self.phase1_choice <= BALLOT_CHOICE_ABSTAIN
            &&& (self.phase1_choice == BALLOT_CHOICE_NONE ==> (
                self.phase1_committed_ms == 0u64
                && !self.phase2_context_unlocked
                && !self.has_phase2_verdict
            ))
            &&& (self.phase2_context_unlocked <==> (self.phase1_choice == BALLOT_CHOICE_INDICT))
            &&& (self.has_phase2_verdict ==> (
                self.phase2_context_unlocked
                && self.phase1_choice == BALLOT_CHOICE_INDICT
                && 1u8 <= self.phase2_reach_tier
                && self.phase2_reach_tier <= 3u8
            ))
            &&& (!self.has_phase2_verdict ==> (
                self.phase2_reach_tier == 0u8
                && self.phase2_log_duration_q16 == 0u32
            ))
        }
    }
}

dual_impl_verified! {
    impl VerifiedExcisionWitness {
        /// Mint an unforgeable [`VerifiedExcisionWitness`] iff `verified_signal2_or_tier3 && !accused_is_local`.
        #[inline]
        #[must_use]
        pub fn try_new(
            verified_signal2_or_tier3: bool,
            accused_is_local: bool,
        ) -> (res: Option<VerifiedExcisionWitness>)
            requires []
            ensures [
                res.is_some() <==> (verified_signal2_or_tier3 && !accused_is_local),
                match res {
                    Some(w) => w.wf(),
                    None => true,
                },
            ]
        {
            if verified_signal2_or_tier3 && !accused_is_local {
                Some(VerifiedExcisionWitness {
                    verified_signal2_tag: 1,
                })
            } else {
                None
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedEigenTrustMachine {
        /// Construct a sovereign self-anchored [`VerifiedEigenTrustMachine`] (`node_count = 1`, `local_score = Q32_ONE`).
        #[inline]
        #[must_use]
        pub fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_node_count() == 1usize,
                m.spec_bad_count() == 0usize,
                m.spec_seeded_count() == 0usize,
                m.spec_local_score_q32() == Q32_ONE,
                m.spec_remote_score_sum_q32() == 0u64,
                m.spec_active_seed_sum_q32() == 0u64,
            ]
        {
            Self {
                node_count: 1,
                bad_tombstone_count: 0,
                seeded_remote_count: 0,
                local_score_q32: Q32_ONE,
                remote_score_sum_q32: 0,
                active_seed_sum_q32: 0,
            }
        }

        /// Total nodes in neighborhood (`1..=4,096`).
        #[inline]
        #[must_use]
        pub fn node_count(&self) -> (n: usize)
            requires [ self.wf(), ]
            ensures [ n == self.spec_node_count(), 1usize <= n && n <= MAX_NEIGHBORHOOD_PEERS, ]
        {
            self.node_count
        }

        /// Excised `PeerTrustState::BadTombstone` count (`< node_count`).
        #[inline]
        #[must_use]
        pub fn bad_tombstone_count(&self) -> (b: usize)
            requires [ self.wf(), ]
            ensures [ b == self.spec_bad_count(), b < self.spec_node_count(), ]
        {
            self.bad_tombstone_count
        }

        /// Count of remote peers with positive pre-trusted seed weight.
        #[inline]
        #[must_use]
        pub fn seeded_remote_count(&self) -> (s: usize)
            requires [ self.wf(), ]
            ensures [ s == self.spec_seeded_count(), ]
        {
            self.seeded_remote_count
        }

        /// Local node `0` `Q0.32` EigenTrust score.
        #[inline]
        #[must_use]
        pub fn local_score_q32(&self) -> (score: u64)
            requires [ self.wf(), ]
            ensures [ score == self.spec_local_score_q32(), score <= Q32_ONE, ]
        {
            self.local_score_q32
        }

        /// Sum of remote peer `Q0.32` EigenTrust scores.
        #[inline]
        #[must_use]
        pub fn remote_score_sum_q32(&self) -> (sum_q32: u64)
            requires [ self.wf(), ]
            ensures [ sum_q32 == self.spec_remote_score_sum_q32(), sum_q32 <= Q32_ONE, ]
        {
            self.remote_score_sum_q32
        }

        /// Exact conserved neighborhood `Q0.32` trust mass (`local_score_q32 + remote_score_sum_q32 == Q32_ONE`).
        #[inline]
        #[must_use]
        pub fn total_mass_q32(&self) -> (mass: u64)
            requires [ self.wf(), ]
            ensures [ mass == Q32_ONE, ]
        {
            self.local_score_q32 + self.remote_score_sum_q32
        }

        /// Signal-1 Immune Anergy transition: unverified accusations produce `0` state mutation and `0` permits.
        #[inline]
        pub fn step_unverified_accusation(&mut self) -> (permits: u8)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                permits == 0u8,
                *final(self) == *old(self),
            ]
        {
            0
        }

        /// Verified work-edge admission gate: self-edges and edges involving `BadTombstone` peers are forbidden.
        #[inline]
        #[must_use]
        pub fn can_admit_work_edge(
            &self,
            is_self_edge: bool,
            from_is_bad: bool,
            to_is_bad: bool,
        ) -> (admitted: bool)
            requires [ self.wf(), ]
            ensures [
                admitted == (!is_self_edge && !from_is_bad && !to_is_bad),
                (from_is_bad || to_is_bad) ==> !admitted,
            ]
        {
            !is_self_edge && !from_is_bad && !to_is_bad
        }

        /// Permanent `PeerTrustState::BadTombstone` absorption law: once `was_bad_tombstone`,
        /// the peer remains `BadTombstone` forever regardless of future inputs.
        #[inline]
        #[must_use]
        pub fn absorb_bad_tombstone_state(
            &self,
            was_bad_tombstone: bool,
            excise_now: bool,
        ) -> (is_bad_tombstone: bool)
            requires [ self.wf(), ]
            ensures [
                is_bad_tombstone == (was_bad_tombstone || excise_now),
                was_bad_tombstone ==> is_bad_tombstone,
            ]
        {
            was_bad_tombstone || excise_now
        }

        /// Register one new active remote peer (`node_count < MAX_NEIGHBORHOOD_PEERS = 4,096`).
        #[inline]
        #[must_use]
        pub fn step_register_remote_peer(&mut self) -> (admitted: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                admitted <==> (old(self).spec_node_count() < MAX_NEIGHBORHOOD_PEERS),
                admitted ==> (
                    final(self).spec_node_count() == old(self).spec_node_count() + 1usize
                    && final(self).spec_bad_count() == old(self).spec_bad_count()
                    && final(self).spec_local_score_q32() + final(self).spec_remote_score_sum_q32() == Q32_ONE
                ),
                !admitted ==> (*final(self) == *old(self)),
            ]
        {
            if self.node_count >= MAX_NEIGHBORHOOD_PEERS {
                false
            } else {
                self.node_count += 1;
                true
            }
        }

        /// Evict one active unseeded non-`BadTombstone` remote peer, returning its `evicted_score_q32`
        /// to `local_score_q32` to preserve exact `Q32_ONE` mass conservation while never evicting
        /// `BadTombstone` tombstones or seeded anchors.
        #[inline]
        #[must_use]
        pub fn step_evict_unseeded_active_peer(&mut self, evicted_score_q32: u64) -> (evicted: bool)
            requires [
                old(self).wf(),
                evicted_score_q32 <= old(self).spec_remote_score_sum_q32(),
            ]
            ensures [
                final(self).wf(),
                evicted <==> (
                    old(self).spec_node_count() > 1usize
                    && (old(self).spec_seeded_count() as nat) + (old(self).spec_bad_count() as nat)
                        < ((old(self).spec_node_count() - 1usize) as nat)
                ),
                evicted ==> (
                    final(self).spec_node_count() + 1usize == old(self).spec_node_count()
                    && final(self).spec_bad_count() == old(self).spec_bad_count()
                ),
                !evicted ==> (*final(self) == *old(self)),
            ]
        {
            if self.node_count <= 1 {
                return false;
            }
            let remote_slots = self.node_count - 1;
            if self.seeded_remote_count >= remote_slots - self.bad_tombstone_count {
                return false;
            }
            self.node_count -= 1;
            self.remote_score_sum_q32 -= evicted_score_q32;
            self.local_score_q32 += evicted_score_q32;
            true
        }

        /// Establish the Sovereign Self-Anchored Fixed Point (`local = Q32_ONE`, all remote `= 0`).
        #[inline]
        pub fn step_apply_sovereign_self_anchor(&mut self) -> (local_q32: u64)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                local_q32 == Q32_ONE,
                final(self).spec_local_score_q32() == Q32_ONE,
                final(self).spec_remote_score_sum_q32() == 0u64,
                final(self).spec_active_seed_sum_q32() == 0u64,
                final(self).spec_seeded_count() == 0usize,
                final(self).spec_node_count() == old(self).spec_node_count(),
                final(self).spec_bad_count() == old(self).spec_bad_count(),
            ]
        {
            self.seeded_remote_count = 0;
            self.active_seed_sum_q32 = 0;
            self.local_score_q32 = Q32_ONE;
            self.remote_score_sum_q32 = 0;
            Q32_ONE
        }

        /// Commit a validated pre-trusted 1-hop seed configuration (`seed_sum_q32 == Q32_ONE`).
        #[inline]
        #[must_use]
        pub fn step_set_pre_trusted_seeds(
            &mut self,
            nonzero_seeded_peers: usize,
            seed_sum_q32: u64,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (
                    nonzero_seeded_peers >= 1usize
                    && seed_sum_q32 == Q32_ONE
                    && (nonzero_seeded_peers as nat) + (old(self).spec_bad_count() as nat)
                        <= ((old(self).spec_node_count() - 1usize) as nat)
                ),
                ok ==> (
                    final(self).spec_seeded_count() == nonzero_seeded_peers
                    && final(self).spec_active_seed_sum_q32() == Q32_ONE
                ),
                !ok ==> (*final(self) == *old(self)),
            ]
        {
            let remote_slots = self.node_count - 1;
            if nonzero_seeded_peers == 0
                || seed_sum_q32 != Q32_ONE
                || nonzero_seeded_peers > remote_slots - self.bad_tombstone_count
            {
                false
            } else {
                self.seeded_remote_count = nonzero_seeded_peers;
                self.active_seed_sum_q32 = Q32_ONE;
                true
            }
        }

        /// Commit recomputed `Q0.32` EigenTrust scores conserving exact `Q32_ONE` mass.
        #[inline]
        #[must_use]
        pub fn step_commit_recomputed_scores(
            &mut self,
            local_score_q32: u64,
            remote_score_sum_q32: u64,
        ) -> (ok: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                ok <==> (
                    (local_score_q32 as nat) + (remote_score_sum_q32 as nat) == (Q32_ONE as nat)
                    && (old(self).spec_active_seed_sum_q32() == 0u64
                        ==> (local_score_q32 == Q32_ONE && remote_score_sum_q32 == 0u64))
                ),
                ok ==> (
                    final(self).spec_local_score_q32() == local_score_q32
                    && final(self).spec_remote_score_sum_q32() == remote_score_sum_q32
                ),
                !ok ==> (*final(self) == *old(self)),
            ]
        {
            if local_score_q32 > Q32_ONE || Q32_ONE - local_score_q32 != remote_score_sum_q32 {
                return false;
            }
            if self.active_seed_sum_q32 == 0
                && (local_score_q32 != Q32_ONE || remote_score_sum_q32 != 0)
            {
                return false;
            }
            self.local_score_q32 = local_score_q32;
            self.remote_score_sum_q32 = remote_score_sum_q32;
            true
        }

        /// Excision transition gated by [`VerifiedExcisionWitness`], permanently absorbing the
        /// accused remote peer into `PeerTrustState::BadTombstone` (`bad_tombstone_count` monotone non-decreasing).
        #[inline]
        pub fn step_excise_remote_peer(
            &mut self,
            witness: VerifiedExcisionWitness,
            was_already_bad: bool,
            remaining_nonzero_seeds: usize,
        ) -> (newly_excised: bool)
            requires [
                old(self).wf(),
                witness.wf(),
                !was_already_bad ==> (old(self).spec_bad_count() + 1usize < old(self).spec_node_count()),
                (remaining_nonzero_seeds as nat)
                    + (if was_already_bad {
                        old(self).spec_bad_count() as nat
                    } else {
                        (old(self).spec_bad_count() + 1usize) as nat
                    })
                    <= ((old(self).spec_node_count() - 1usize) as nat),
            ]
            ensures [
                final(self).wf(),
                newly_excised == !was_already_bad,
                final(self).spec_bad_count() >= old(self).spec_bad_count(),
                was_already_bad ==> final(self).spec_bad_count() == old(self).spec_bad_count(),
                !was_already_bad ==> final(self).spec_bad_count() == old(self).spec_bad_count() + 1usize,
                remaining_nonzero_seeds == 0usize ==> (
                    final(self).spec_local_score_q32() == Q32_ONE
                    && final(self).spec_remote_score_sum_q32() == 0u64
                ),
            ]
        {
            let _ = witness.verified_signal2_tag;
            if !was_already_bad {
                self.bad_tombstone_count += 1;
            }
            if remaining_nonzero_seeds == 0 {
                self.seeded_remote_count = 0;
                self.active_seed_sum_q32 = 0;
                self.local_score_q32 = Q32_ONE;
                self.remote_score_sum_q32 = 0;
            } else {
                self.seeded_remote_count = remaining_nonzero_seeds;
                self.active_seed_sum_q32 = Q32_ONE;
            }
            !was_already_bad
        }
    }
}

dual_impl_verified! {
    impl VerifiedSlashSemilattice {
        /// Empty bottom element (`0x00`) of the slash join-semilattice.
        #[inline]
        #[must_use]
        pub fn new() -> (s: Self)
            requires []
            ensures [ s.wf(), s.spec_mask() == SLASH_EVIDENCE_NONE, ]
        {
            verus_proof! {
                assert((0u8 & !0x0Fu8) == 0u8) by (bit_vector);
            }
            Self {
                evidence_mask: SLASH_EVIDENCE_NONE,
            }
        }

        /// Construct a semilattice element from a sanitized evidence bitmask (`<= 0x0F`).
        #[inline]
        #[must_use]
        pub fn from_evidence_bit(bit: u8) -> (s: Self)
            requires []
            ensures [
                s.wf(),
                s.spec_mask() == (bit & SLASH_EVIDENCE_ALL_MASK),
            ]
        {
            let masked = bit & SLASH_EVIDENCE_ALL_MASK;
            verus_proof! {
                assert(((bit & 0x0Fu8) & !0x0Fu8) == 0u8) by (bit_vector);
            }
            Self {
                evidence_mask: masked,
            }
        }

        /// Raw 4-bit evidence mask (`0x00..=0x0F`).
        #[inline]
        #[must_use]
        pub fn evidence_mask(&self) -> (m: u8)
            requires [ self.wf(), ]
            ensures [ m == self.spec_mask(), ]
        {
            self.evidence_mask
        }

        /// Returns `true` iff any verified `DampCert` or Tier-3 `IndictmentCert` has been absorbed.
        #[inline]
        #[must_use]
        pub fn is_excised(&self) -> (excised: bool)
            requires [ self.wf(), ]
            ensures [ excised == (self.spec_mask() != 0u8), ]
        {
            self.evidence_mask != 0
        }

        /// Semilattice partial-order inclusion (`other <= self` iff `(self | other) == self`).
        #[inline]
        #[must_use]
        pub fn contains(&self, other: &Self) -> (has: bool)
            requires [ self.wf(), other.wf(), ]
            ensures [
                has == ((self.spec_mask() & other.spec_mask()) == other.spec_mask()),
                has <==> ((self.spec_mask() | other.spec_mask()) == self.spec_mask()),
            ]
        {
            let a = self.evidence_mask;
            let b = other.evidence_mask;
            verus_proof! {
                assert(((a & b) == b) <==> ((a | b) == a)) by (bit_vector);
            }
            (a & b) == b
        }

        /// Join (`union`) of two [`VerifiedSlashSemilattice`] elements: associative, commutative, and idempotent.
        #[inline]
        #[must_use]
        pub fn join(&self, other: &Self) -> (joined: Self)
            requires [ self.wf(), other.wf(), ]
            ensures [
                joined.wf(),
                joined.spec_mask() == (self.spec_mask() | other.spec_mask()),
                (other.spec_mask() | self.spec_mask()) == joined.spec_mask(),
                (self.spec_mask() == other.spec_mask()) ==> (joined == *self),
            ]
        {
            let a = self.evidence_mask;
            let b = other.evidence_mask;
            let m = a | b;
            verus_proof! {
                assert(((a | b) & !0x0Fu8) == 0u8 && (a | b) == (b | a) && (a | a) == a) by (bit_vector)
                    requires (a & !0x0Fu8) == 0u8, (b & !0x0Fu8) == 0u8;
            }
            Self { evidence_mask: m }
        }

        /// Mealy ingestion step with **Quiescent Zero-Delta Absorption**:
        /// re-ingesting an already-known `DampCert`/indictment (`digest_already_known` or empty evidence)
        /// leaves state unchanged and emits `0` gossip permits.
        #[inline]
        pub fn ingest_evidence(
            &mut self,
            incoming: &VerifiedSlashSemilattice,
            digest_already_known: bool,
        ) -> (out: SlashIngestOutcome)
            requires [
                old(self).wf(),
                incoming.wf(),
                digest_already_known ==> ((old(self).spec_mask() & incoming.spec_mask()) == incoming.spec_mask()),
            ]
            ensures [
                final(self).wf(),
                out.gossip_permits <= 1u8,
                (digest_already_known || incoming.spec_mask() == 0u8) ==> (
                    out.gossip_permits == 0u8
                    && !out.newly_excised_peer
                    && !out.lattice_advanced
                    && *final(self) == *old(self)
                ),
                (!digest_already_known && incoming.spec_mask() != 0u8) ==> (
                    final(self).spec_mask() == (old(self).spec_mask() | incoming.spec_mask())
                    && out.gossip_permits == 1u8
                    && (old(self).spec_mask() != 0u8 ==> !out.newly_excised_peer)
                    && (old(self).spec_mask() == 0u8 ==> out.newly_excised_peer)
                ),
            ]
        {
            if digest_already_known || incoming.evidence_mask == 0 {
                return SlashIngestOutcome {
                    newly_excised_peer: false,
                    lattice_advanced: false,
                    gossip_permits: 0,
                };
            }
            let prev = self.evidence_mask;
            let next = prev | incoming.evidence_mask;
            verus_proof! {
                let b = incoming.evidence_mask;
                assert(((prev | b) & !0x0Fu8) == 0u8 && (b != 0u8 ==> (prev | b) != 0u8)) by (bit_vector)
                    requires (prev & !0x0Fu8) == 0u8, (b & !0x0Fu8) == 0u8;
            }
            self.evidence_mask = next;
            SlashIngestOutcome {
                newly_excised_peer: prev == 0,
                lattice_advanced: next != prev,
                gossip_permits: 1,
            }
        }
    }
}

dual_impl_verified! {
    impl VerifiedTribunalSprtMachine {
        /// Construct a quiescent [`VerifiedTribunalSprtMachine`] at full `1.00` (`65_536`) reporter standing.
        #[inline]
        #[must_use]
        pub fn new() -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_reporter_standing_q16() == DEFAULT_REPORTER_STANDING_Q16,
                m.spec_false_report_strikes() == 0u8,
                !m.spec_tribunal_opened(),
                m.spec_target_panel_size() == SPRT_INITIAL_PANEL_SIZE,
                m.spec_terminal_verdict() == TRIBUNAL_VERDICT_PENDING,
                m.spec_phase1_choice() == BALLOT_CHOICE_NONE,
                !m.spec_phase2_context_unlocked(),
                !m.spec_has_phase2_verdict(),
            ]
        {
            Self {
                reporter_standing_q16: DEFAULT_REPORTER_STANDING_Q16,
                false_report_strikes: 0,
                tribunal_opened: false,
                panel_round: 0,
                target_panel_size: SPRT_INITIAL_PANEL_SIZE,
                votes_cast: 0,
                terminal_verdict: TRIBUNAL_VERDICT_PENDING,
                phase1_choice: BALLOT_CHOICE_NONE,
                phase1_committed_ms: 0,
                phase2_context_unlocked: false,
                has_phase2_verdict: false,
                phase2_reach_tier: 0,
                phase2_log_duration_q16: 0,
            }
        }

        /// Construct a [`VerifiedTribunalSprtMachine`] with a clamped initial reporter `Q16` standing.
        #[inline]
        #[must_use]
        pub fn with_reporter_standing(standing_q16: u32) -> (m: Self)
            requires []
            ensures [
                m.wf(),
                m.spec_reporter_standing_q16() <= DEFAULT_REPORTER_STANDING_Q16,
                !m.spec_tribunal_opened(),
            ]
        {
            let clamped = if standing_q16 > DEFAULT_REPORTER_STANDING_Q16 {
                DEFAULT_REPORTER_STANDING_Q16
            } else {
                standing_q16
            };
            Self {
                reporter_standing_q16: clamped,
                false_report_strikes: 0,
                tribunal_opened: false,
                panel_round: 0,
                target_panel_size: SPRT_INITIAL_PANEL_SIZE,
                votes_cast: 0,
                terminal_verdict: TRIBUNAL_VERDICT_PENDING,
                phase1_choice: BALLOT_CHOICE_NONE,
                phase1_committed_ms: 0,
                phase2_context_unlocked: false,
                has_phase2_verdict: false,
                phase2_reach_tier: 0,
                phase2_log_duration_q16: 0,
            }
        }

        /// Current `Q16` reporter standing (`0..=65,536`).
        #[inline]
        #[must_use]
        pub fn reporter_standing_q16(&self) -> (s: u32)
            requires [ self.wf(), ]
            ensures [ s == self.spec_reporter_standing_q16(), s <= DEFAULT_REPORTER_STANDING_Q16, ]
        {
            self.reporter_standing_q16
        }

        /// Cumulative false-report strike count.
        #[inline]
        #[must_use]
        pub fn false_report_strikes(&self) -> (k: u8)
            requires [ self.wf(), ]
            ensures [ k == self.spec_false_report_strikes(), ]
        {
            self.false_report_strikes
        }

        /// 2-strike reporter standing eligibility gate (`reporter_standing_q16 >= 32,768`).
        #[inline]
        #[must_use]
        pub fn is_reporter_eligible(&self) -> (ok: bool)
            requires [ self.wf(), ]
            ensures [
                ok == (self.spec_reporter_standing_q16() >= MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16),
            ]
        {
            self.reporter_standing_q16 >= MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16
        }

        /// Returns `true` iff this tribunal case has been opened.
        #[inline]
        #[must_use]
        pub fn tribunal_opened(&self) -> (open: bool)
            requires [ self.wf(), ]
            ensures [ open == self.spec_tribunal_opened(), ]
        {
            self.tribunal_opened
        }

        /// Current sequential SPRT panel round (`0 -> 1 -> 2`).
        #[inline]
        #[must_use]
        pub fn panel_round(&self) -> (r: u8)
            requires [ self.wf(), ]
            ensures [ r == self.spec_panel_round(), r <= 2u8, ]
        {
            self.panel_round
        }

        /// Current sequential SPRT target panel size (`7 | 15 | 23`).
        #[inline]
        #[must_use]
        pub fn target_panel_size(&self) -> (sz: u8)
            requires [ self.wf(), ]
            ensures [
                sz == self.spec_target_panel_size(),
                sz == SPRT_INITIAL_PANEL_SIZE || sz == SPRT_SECOND_PANEL_SIZE || sz == SPRT_MAX_PANEL_SIZE,
            ]
        {
            self.target_panel_size
        }

        /// Current votes cast in this panel (`<= 23`).
        #[inline]
        #[must_use]
        pub fn votes_cast(&self) -> (v: u8)
            requires [ self.wf(), ]
            ensures [ v == self.spec_votes_cast(), v <= SPRT_MAX_PANEL_SIZE, ]
        {
            self.votes_cast
        }

        /// Current terminal verdict code (`0 = Pending`, `1 = Exonerated`, `2 = Indicted`).
        #[inline]
        #[must_use]
        pub fn terminal_verdict(&self) -> (v: u8)
            requires [ self.wf(), ]
            ensures [ v == self.spec_terminal_verdict(), v <= TRIBUNAL_VERDICT_INDICTED, ]
        {
            self.terminal_verdict
        }

        /// Blind Phase-1 fact-finding choice (`0 = None`, `1 = Indict`, `2 = Exonerate`, `3 = Abstain`).
        #[inline]
        #[must_use]
        pub fn phase1_choice(&self) -> (c: u8)
            requires [ self.wf(), ]
            ensures [ c == self.spec_phase1_choice(), c <= BALLOT_CHOICE_ABSTAIN, ]
        {
            self.phase1_choice
        }

        /// Immutable Phase-1 commitment timestamp in milliseconds (`0` before Phase-1 commit).
        #[inline]
        #[must_use]
        pub fn phase1_committed_ms(&self) -> (ts: u64)
            requires [ self.wf(), ]
            ensures [ ts == self.spec_phase1_committed_ms(), ]
        {
            self.phase1_committed_ms
        }

        /// Returns `true` iff Phase-2 recidivism context is unlocked (`phase1_choice == BALLOT_CHOICE_INDICT`).
        #[inline]
        #[must_use]
        pub fn is_phase2_context_unlocked(&self) -> (u: bool)
            requires [ self.wf(), ]
            ensures [
                u == self.spec_phase2_context_unlocked(),
                u <==> (self.spec_phase1_choice() == BALLOT_CHOICE_INDICT),
            ]
        {
            self.phase2_context_unlocked
        }

        /// Returns `true` iff the write-once Phase-2 sentence ballot has been committed.
        #[inline]
        #[must_use]
        pub fn has_phase2_verdict(&self) -> (has: bool)
            requires [ self.wf(), ]
            ensures [
                has == self.spec_has_phase2_verdict(),
                has ==> self.spec_phase2_context_unlocked(),
            ]
        {
            self.has_phase2_verdict
        }

        /// Committed Phase-2 reach tier (`1..=3`, or `0` if not committed).
        #[inline]
        #[must_use]
        pub fn phase2_reach_tier(&self) -> (t: u8)
            requires [ self.wf(), ]
            ensures [ t == self.spec_phase2_reach_tier(), ]
        {
            self.phase2_reach_tier
        }

        /// Committed Phase-2 log-duration in `Q16` (`0` if not committed).
        #[inline]
        #[must_use]
        pub fn phase2_log_duration_q16(&self) -> (d: u32)
            requires [ self.wf(), ]
            ensures [ d == self.spec_phase2_log_duration_q16(), ]
        {
            self.phase2_log_duration_q16
        }

        /// Update reporter standing upon finalized verdict (`-21,846` on false-report exoneration
        /// causing 2-strike burnout below `32,768`; `+10,923` recovery on upheld indictment).
        #[inline]
        pub fn apply_verdict_to_reporter_standing(&mut self, upheld_indictment: bool) -> (next_q16: u32)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                next_q16 == final(self).spec_reporter_standing_q16(),
                next_q16 <= DEFAULT_REPORTER_STANDING_Q16,
                !upheld_indictment ==> next_q16 <= old(self).spec_reporter_standing_q16(),
                (!upheld_indictment && old(self).spec_reporter_standing_q16() == DEFAULT_REPORTER_STANDING_Q16)
                    ==> next_q16 == 43_690u32,
                (!upheld_indictment && old(self).spec_reporter_standing_q16() == 43_690u32)
                    ==> (next_q16 == 21_844u32 && next_q16 < MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16),
            ]
        {
            if upheld_indictment {
                let added = self
                    .reporter_standing_q16
                    .saturating_add(UPHELD_REPORT_INDICTMENT_RECOVERY_Q16);
                self.reporter_standing_q16 = if added > DEFAULT_REPORTER_STANDING_Q16 {
                    DEFAULT_REPORTER_STANDING_Q16
                } else {
                    added
                };
                if self.false_report_strikes > 0 {
                    self.false_report_strikes -= 1;
                }
            } else {
                self.reporter_standing_q16 = self
                    .reporter_standing_q16
                    .saturating_sub(FALSE_REPORT_EXONERATION_SLASH_Q16);
                self.false_report_strikes = self.false_report_strikes.saturating_add(1);
            }
            self.reporter_standing_q16
        }

        /// Attempt to open a blind tribunal gated by 2-strike reporter standing eligibility (`>= 32,768`)
        /// AND `>= 3` graph-independent report clusters.
        #[inline]
        #[must_use]
        pub fn try_open_tribunal(&mut self, distinct_independent_clusters: u32) -> (opened: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                opened <==> (
                    !old(self).spec_tribunal_opened()
                    && old(self).spec_reporter_standing_q16() >= MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16
                    && distinct_independent_clusters >= MIN_TRIBUNAL_INDEPENDENT_CLUSTERS
                ),
                opened ==> (
                    final(self).spec_tribunal_opened()
                    && final(self).spec_target_panel_size() == SPRT_INITIAL_PANEL_SIZE
                    && final(self).spec_terminal_verdict() == TRIBUNAL_VERDICT_PENDING
                ),
                !opened ==> (*final(self) == *old(self)),
            ]
        {
            if self.tribunal_opened
                || self.reporter_standing_q16 < MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16
                || !qualifies_tribunal_independent_reports_kernel(distinct_independent_clusters)
            {
                false
            } else {
                self.tribunal_opened = true;
                true
            }
        }

        /// Commit an immutable Phase-1 blind fact-finding ballot (`Indict | Exonerate | Abstain`).
        ///
        /// Once committed, Phase-1 is strictly immutable (preventing retroactive fact-vote changes
        /// after Phase-2 recidivism context unlocks AND preventing timestamp-refresh attacks).
        #[inline]
        #[must_use]
        pub fn commit_phase1_blind_ballot(
            &mut self,
            choice_code: u8,
            committed_ms: u64,
        ) -> (committed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                committed <==> (
                    old(self).spec_tribunal_opened()
                    && old(self).spec_terminal_verdict() == TRIBUNAL_VERDICT_PENDING
                    && old(self).spec_phase1_choice() == BALLOT_CHOICE_NONE
                    && 1u8 <= choice_code
                    && choice_code <= BALLOT_CHOICE_ABSTAIN
                ),
                old(self).spec_phase1_choice() != BALLOT_CHOICE_NONE ==> (
                    !committed && *final(self) == *old(self)
                ),
                committed ==> (
                    final(self).spec_phase1_choice() == choice_code
                    && final(self).spec_phase1_committed_ms() == committed_ms
                    && (final(self).spec_phase2_context_unlocked() <==> (choice_code == BALLOT_CHOICE_INDICT))
                    && !final(self).spec_has_phase2_verdict()
                ),
                !committed ==> (*final(self) == *old(self)),
            ]
        {
            if !self.tribunal_opened
                || self.terminal_verdict != TRIBUNAL_VERDICT_PENDING
                || self.phase1_choice != BALLOT_CHOICE_NONE
                || choice_code == BALLOT_CHOICE_NONE
                || choice_code > BALLOT_CHOICE_ABSTAIN
            {
                return false;
            }
            self.phase1_choice = choice_code;
            self.phase1_committed_ms = committed_ms;
            self.phase2_context_unlocked = choice_code == BALLOT_CHOICE_INDICT;
            true
        }

        /// Commit the write-once Phase-2 history-informed sentence ballot (`reach_tier in 1..=3`, `log_duration_q16`),
        /// strictly gated on `phase2_context_unlocked` (`phase1_choice == Indict`) while keeping Phase-1 immutable.
        #[inline]
        #[must_use]
        pub fn commit_phase2_sentence_verdict(
            &mut self,
            reach_tier_code: u8,
            log_duration_q16: u32,
        ) -> (committed: bool)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                committed <==> (
                    old(self).spec_tribunal_opened()
                    && old(self).spec_phase2_context_unlocked()
                    && !old(self).spec_has_phase2_verdict()
                    && 1u8 <= reach_tier_code
                    && reach_tier_code <= 3u8
                ),
                !old(self).spec_phase2_context_unlocked() ==> (!committed && *final(self) == *old(self)),
                old(self).spec_has_phase2_verdict() ==> (!committed && *final(self) == *old(self)),
                final(self).spec_phase1_choice() == old(self).spec_phase1_choice(),
                final(self).spec_phase1_committed_ms() == old(self).spec_phase1_committed_ms(),
                committed ==> (
                    final(self).spec_has_phase2_verdict()
                    && final(self).spec_phase2_reach_tier() == reach_tier_code
                    && final(self).spec_phase2_log_duration_q16() == log_duration_q16
                ),
                !committed ==> (*final(self) == *old(self)),
            ]
        {
            if !self.tribunal_opened
                || !self.phase2_context_unlocked
                || self.has_phase2_verdict
                || reach_tier_code < 1
                || reach_tier_code > 3
            {
                return false;
            }
            self.has_phase2_verdict = true;
            self.phase2_reach_tier = reach_tier_code;
            self.phase2_log_duration_q16 = log_duration_q16;
            true
        }

        /// Step the symmetric Wald SPRT sequential panel (`7 -> 15 -> 23`) with strictly absorbing
        /// terminal verdicts (`TRIBUNAL_VERDICT_EXONERATED` | `TRIBUNAL_VERDICT_INDICTED`).
        #[inline]
        #[allow(clippy::too_many_arguments)]
        pub fn step_evaluate_sprt_panel(
            &mut self,
            panel_votes_cast: u8,
            llr_q16: i32,
            bound_a_q16: i32,
            bound_b_q16: i32,
            bridging_iota_q16: i32,
            polarization_f_q16: i32,
            min_bridge_iota_q16: i32,
            max_abs_f_q16: i32,
            distinct_clusters: u32,
        ) -> (out: TribunalSprtStepOutcome)
            requires [ old(self).wf(), ]
            ensures [
                final(self).wf(),
                out.verdict_code == final(self).spec_terminal_verdict(),
                out.target_panel_size == final(self).spec_target_panel_size(),
                final(self).spec_panel_round() >= old(self).spec_panel_round(),
                final(self).spec_target_panel_size() >= old(self).spec_target_panel_size(),
                old(self).spec_terminal_verdict() != TRIBUNAL_VERDICT_PENDING ==> (
                    *final(self) == *old(self)
                    && out.verdict_code == old(self).spec_terminal_verdict()
                    && out.expansion_draft_permits == 0u8
                ),
                !old(self).spec_tribunal_opened() ==> (
                    *final(self) == *old(self)
                    && out.expansion_draft_permits == 0u8
                ),
                (old(self).spec_tribunal_opened() && panel_votes_cast >= SPRT_MAX_PANEL_SIZE) ==> (
                    (final(self).spec_terminal_verdict() == TRIBUNAL_VERDICT_EXONERATED
                        || final(self).spec_terminal_verdict() == TRIBUNAL_VERDICT_INDICTED)
                    && out.expansion_draft_permits == 0u8
                ),
                out.expansion_draft_permits <= 16u8,
            ]
        {
            if !self.tribunal_opened || self.terminal_verdict != TRIBUNAL_VERDICT_PENDING {
                return TribunalSprtStepOutcome {
                    verdict_code: self.terminal_verdict,
                    target_panel_size: self.target_panel_size,
                    expansion_draft_permits: 0,
                };
            }
            let clamped_votes = if panel_votes_cast > SPRT_MAX_PANEL_SIZE {
                SPRT_MAX_PANEL_SIZE
            } else {
                panel_votes_cast
            };
            if clamped_votes > self.votes_cast {
                self.votes_cast = clamped_votes;
            }
            let tag = evaluate_wald_sprt_kernel(
                self.votes_cast,
                llr_q16,
                bound_a_q16,
                bound_b_q16,
                bridging_iota_q16,
                polarization_f_q16,
                min_bridge_iota_q16,
                max_abs_f_q16,
                distinct_clusters,
            );
            let mut permits: u8 = 0;
            if tag == SPRT_TAG_EXONERATE {
                self.terminal_verdict = TRIBUNAL_VERDICT_EXONERATED;
            } else if tag == SPRT_TAG_INDICT {
                self.terminal_verdict = TRIBUNAL_VERDICT_INDICTED;
            } else if tag == SPRT_TAG_EXPAND_15 {
                if self.panel_round == 0 {
                    permits = SPRT_SECOND_PANEL_SIZE - self.target_panel_size;
                    self.panel_round = 1;
                    self.target_panel_size = SPRT_SECOND_PANEL_SIZE;
                }
            } else if tag == SPRT_TAG_EXPAND_23 && self.panel_round < 2 {
                permits = SPRT_MAX_PANEL_SIZE - self.target_panel_size;
                self.panel_round = 2;
                self.target_panel_size = SPRT_MAX_PANEL_SIZE;
            }
            TribunalSprtStepOutcome {
                verdict_code: self.terminal_verdict,
                target_panel_size: self.target_panel_size,
                expansion_draft_permits: permits,
            }
        }
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedEigenTrustMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedSlashSemilattice {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for VerifiedTribunalSprtMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    use vstd::set::*;

    /// Deductive Join-Semilattice Algebraic Laws for [`VerifiedSlashSemilattice`]:
    /// Proves associativity, commutativity, idempotence, bottom identity (`0x00`),
    /// and Quiescent Zero-Delta Absorption (`(a & b) == b ==> (a | b) == a`).
    pub proof fn theorem_slash_semilattice_algebraic_laws(
        a: VerifiedSlashSemilattice,
        b: VerifiedSlashSemilattice,
        c: VerifiedSlashSemilattice,
    )
        requires a.wf(), b.wf(), c.wf(),
        ensures
            ((a.spec_mask() | b.spec_mask()) | c.spec_mask())
                == (a.spec_mask() | (b.spec_mask() | c.spec_mask())),
            (a.spec_mask() | b.spec_mask()) == (b.spec_mask() | a.spec_mask()),
            (a.spec_mask() | a.spec_mask()) == a.spec_mask(),
            (a.spec_mask() | SLASH_EVIDENCE_NONE) == a.spec_mask(),
            ((a.spec_mask() & b.spec_mask()) == b.spec_mask())
                ==> ((a.spec_mask() | b.spec_mask()) == a.spec_mask()),
    {
        let ma = a.spec_mask();
        let mb = b.spec_mask();
        let mc = c.spec_mask();
        assert(
            ((ma | mb) | mc) == (ma | (mb | mc))
            && (ma | mb) == (mb | ma)
            && (ma | ma) == ma
            && (ma | 0u8) == ma
            && (((ma & mb) == mb) ==> ((ma | mb) == ma))
        ) by (bit_vector);
    }

    /// Deductive Unbounded Certificate-Digest Set Join-Semilattice & Quiescent Zero-Delta Absorption:
    /// Over arbitrary sets of canonical `DampCert` and Tier-3 `IndictmentCert` digests,
    /// set union is associative, commutative, idempotent, and re-ingesting any known digest `d in s1`
    /// produces zero set delta (`s1.insert(d) =~= s1`).
    pub proof fn theorem_slash_digest_set_semilattice_and_zero_delta_absorption(
        s1: Set<nat>,
        s2: Set<nat>,
        s3: Set<nat>,
        known_digest: nat,
    )
        requires s1.contains(known_digest),
        ensures
            s1.union(s2).union(s3) == s1.union(s2.union(s3)),
            s1.union(s2) == s2.union(s1),
            s1.union(s1) == s1,
            s1.insert(known_digest) == s1,
    {
        assert_sets_equal!(s1.union(s2).union(s3) == s1.union(s2.union(s3)));
        assert_sets_equal!(s1.union(s2) == s2.union(s1));
        assert_sets_equal!(s1.union(s1) == s1);
        assert_sets_equal!(s1.insert(known_digest) == s1);
    }

    pub proof fn lemma_loyalty_slash_work_bounds(w_iu_kib: u64, c_uv_q32: u32)
        ensures
            w_iu_kib / 2u64 <= spec_loyalty_slash_work(w_iu_kib, c_uv_q32),
            spec_loyalty_slash_work(w_iu_kib, c_uv_q32) <= w_iu_kib,
            c_uv_q32 == 0u32 ==> spec_loyalty_slash_work(w_iu_kib, c_uv_q32) == w_iu_kib,
            c_uv_q32 >= 858_993_460u32 ==> spec_loyalty_slash_work(w_iu_kib, c_uv_q32) == w_iu_kib / 2u64,
    {
        let f = spec_loyalty_slash_factor_q32(c_uv_q32);
        assert(Q32_HALF <= f && f <= Q32_ONE);
        assert(Q32_ONE == 2 * Q32_HALF);
        assert((w_iu_kib as nat) / 2 <= ((w_iu_kib as nat) * (f as nat)) / (Q32_ONE as nat)) by (nonlinear_arith)
            requires Q32_HALF as nat <= f as nat, Q32_ONE as nat == 2 * (Q32_HALF as nat);
        assert(((w_iu_kib as nat) * (f as nat)) / (Q32_ONE as nat) <= (w_iu_kib as nat)) by (nonlinear_arith)
            requires f as nat <= Q32_ONE as nat, Q32_ONE > 0;
        if c_uv_q32 >= 858_993_460u32 {
            assert(f == Q32_HALF);
            assert(((w_iu_kib as nat) * (Q32_HALF as nat)) / (Q32_ONE as nat) == (w_iu_kib as nat) / 2)
                by (nonlinear_arith)
                requires Q32_ONE as nat == 2 * (Q32_HALF as nat), Q32_HALF > 0;
        }
        if c_uv_q32 == 0u32 {
            assert(f == Q32_ONE);
            assert(((w_iu_kib as nat) * (Q32_ONE as nat)) / (Q32_ONE as nat) == (w_iu_kib as nat))
                by (nonlinear_arith)
                requires Q32_ONE > 0;
        }
    }

    proof fn lemma_metabolic_c_ij_concrete_values()
        ensures
            ((16nat * (Q32_ONE as nat)) / (65_536nat + 16nat)) == 1_048_320nat,
            ((262_144nat * (Q32_ONE as nat)) / (65_536nat + 262_144nat)) == 3_435_973_836nat,
    {
        assert(((16nat * (Q32_ONE as nat)) / (65_536nat + 16nat)) == 1_048_320nat) by (compute);
        assert(((262_144nat * (Q32_ONE as nat)) / (65_536nat + 262_144nat)) == 3_435_973_836nat) by (compute);
    }

    pub proof fn inhabited_metabolic_c_ij()
        ensures exists|w: u64, sum_w: u64| w <= sum_w && #[trigger] metabolic_c_ij_spec(w, sum_w) == 1_048_320nat,
    {
        lemma_metabolic_c_ij_concrete_values();
        assert(metabolic_c_ij_spec(16u64, 16u64) == 1_048_320nat);
    }

    pub proof fn inhabited_eigentrust_csr_step()
        ensures
            exists|ro: Seq<usize>, ci: Seq<usize>, cv: Seq<u32>, r: Seq<u64>, p: Seq<u64>, att: Seq<bool>, bad: Seq<bool>, t0: Seq<u64>|
                csr_row_stochastic_spec(2int, ro, ci, cv, r)
                && sum_u64(p) == (Q32_ONE as int)
                && sum_u64(t0) == (Q32_ONE as int)
                && att.len() == 2 && bad.len() == 2
                && att[0] && !bad[0] && !att[1] && !bad[1],
    {
        let ro: Seq<usize> = seq![0usize, 1usize, 2usize];
        let ci: Seq<usize> = seq![1usize, 0usize];
        let cv: Seq<u32> = seq![u32::MAX, u32::MAX];
        let r: Seq<u64> = seq![1u64, 1u64];
        let p: Seq<u64> = seq![Q32_ONE, 0u64];
        let att: Seq<bool> = seq![true, false];
        let bad: Seq<bool> = seq![false, false];
        let t0: Seq<u64> = seq![Q32_ONE, 0u64];
        reveal_with_fuel(sum_u64, 4);
        reveal_with_fuel(sum_csr_c, 4);
        assert(ro.len() == 3 && ci.len() == 2 && cv.len() == 2 && r.len() == 2);
        assert(ro[0] == 0usize && ro[1] == 1usize && ro[2] == 2usize);
        assert(ci[0] == 1usize && ci[1] == 0usize);
        assert(att.len() == 2 && bad.len() == 2);
        assert(att[0] && !bad[0] && !att[1] && !bad[1]);
        assert(sum_csr_c(cv, 0int, 1int) == u32::MAX as int);
        assert(sum_csr_c(cv, 1int, 2int) == u32::MAX as int);
        assert(ro[0] <= ro[1] && ro[1] <= ro[2]);
        assert(r[0] <= Q32_ONE && r[1] <= Q32_ONE);
        assert(sum_csr_c(cv, ro[0] as int, ro[1] as int) + (r[0] as int) == (Q32_ONE as int));
        assert(sum_csr_c(cv, ro[1] as int, ro[2] as int) + (r[1] as int) == (Q32_ONE as int));
        assert_seqs_equal!(p.drop_last() == seq![Q32_ONE]);
        assert_seqs_equal!(p.drop_last().drop_last() == Seq::<u64>::empty());
        assert(sum_u64(p) == (Q32_ONE as int));
        assert_seqs_equal!(t0.drop_last() == seq![Q32_ONE]);
        assert_seqs_equal!(t0.drop_last().drop_last() == Seq::<u64>::empty());
        assert(sum_u64(t0) == (Q32_ONE as int));
        assert(csr_row_stochastic_spec(2int, ro, ci, cv, r));
    }

    pub open spec fn outbound_trust_flux_sum_spec(edge_fluxes: Seq<u64>) -> nat
        decreases edge_fluxes.len(),
    {
        if edge_fluxes.len() == 0 {
            0nat
        } else {
            outbound_trust_flux_sum_spec(edge_fluxes.drop_last()) + (edge_fluxes.last() as nat)
        }
    }

    pub open spec fn count_edges_at_or_above_flux_spec(edge_fluxes: Seq<u64>, min_flux_q32: u64) -> nat
        decreases edge_fluxes.len(),
    {
        if edge_fluxes.len() == 0 {
            0nat
        } else {
            let hit = if edge_fluxes.last() >= min_flux_q32 { 1nat } else { 0nat };
            count_edges_at_or_above_flux_spec(edge_fluxes.drop_last(), min_flux_q32) + hit
        }
    }

    pub proof fn lemma_gauss_flux_markov_concentration(edge_fluxes: Seq<u64>, min_flux_q32: u64)
        ensures
            count_edges_at_or_above_flux_spec(edge_fluxes, min_flux_q32) * (min_flux_q32 as nat)
                <= outbound_trust_flux_sum_spec(edge_fluxes),
        decreases edge_fluxes.len(),
    {
        if edge_fluxes.len() == 0 {
            assert(0nat * (min_flux_q32 as nat) == 0nat) by (nonlinear_arith);
        } else {
            let prefix = edge_fluxes.drop_last();
            lemma_gauss_flux_markov_concentration(prefix, min_flux_q32);
            let c_prev = count_edges_at_or_above_flux_spec(prefix, min_flux_q32);
            let last = edge_fluxes.last();
            if last >= min_flux_q32 {
                assert((c_prev + 1nat) * (min_flux_q32 as nat) == c_prev * (min_flux_q32 as nat) + (min_flux_q32 as nat))
                    by (nonlinear_arith);
            }
        }
    }

    pub proof fn theorem_physics1_gauss_law_conserved_trust_flux_hub_dilution(
        d_small: u64,
        d_large: u64,
        arbitrary_hub_fluxes: Seq<u64>,
    )
        requires
            1u64 <= d_small <= d_large,
            outbound_trust_flux_sum_spec(arbitrary_hub_fluxes) <= (Q32_ONE as nat),
            arbitrary_hub_fluxes.len() == SPAM_INFLUENCER_HUB_DEGREE as int,
        ensures
            uniform_per_edge_trust_flux_q32_spec(d_large) <= uniform_per_edge_trust_flux_q32_spec(d_small),
            uniform_per_edge_trust_flux_q32_spec(SPAM_INFLUENCER_HUB_DEGREE) == SPAM_HUB_PER_EDGE_FLUX_Q32,
            uniform_per_edge_trust_flux_q32_spec(INTIMATE_DUNBAR50_DEGREE) == DUNBAR50_PER_EDGE_FLUX_Q32,
            DUNBAR50_PER_EDGE_FLUX_Q32 / SPAM_HUB_PER_EDGE_FLUX_Q32 == 200u64,
            count_edges_at_or_above_flux_spec(arbitrary_hub_fluxes, DUNBAR50_PER_EDGE_FLUX_Q32) <= 50nat,
            count_edges_at_or_above_flux_spec(arbitrary_hub_fluxes, (SPAM_HUB_PER_EDGE_FLUX_Q32 + 1u64) as u64)
                < (SPAM_INFLUENCER_HUB_DEGREE as nat),
    {
        assert((Q32_ONE / d_large) <= (Q32_ONE / d_small)) by (nonlinear_arith)
            requires 1u64 <= d_small <= d_large;
        assert(uniform_per_edge_trust_flux_q32_spec(10_000u64) == 429_496u64) by (compute);
        assert(uniform_per_edge_trust_flux_q32_spec(50u64) == 85_899_345u64) by (compute);
        assert(85_899_345u64 / 429_496u64 == 200u64) by (compute);
        lemma_gauss_flux_markov_concentration(arbitrary_hub_fluxes, DUNBAR50_PER_EDGE_FLUX_Q32);
        let c50 = count_edges_at_or_above_flux_spec(arbitrary_hub_fluxes, DUNBAR50_PER_EDGE_FLUX_Q32);
        assert(c50 <= 50nat) by (nonlinear_arith)
            requires c50 * 85_899_345nat <= 4_294_967_296nat;
        let above_mean = (SPAM_HUB_PER_EDGE_FLUX_Q32 + 1u64) as u64;
        lemma_gauss_flux_markov_concentration(arbitrary_hub_fluxes, above_mean);
        let c_mean = count_edges_at_or_above_flux_spec(arbitrary_hub_fluxes, above_mean);
        assert(c_mean < 10_000nat) by (nonlinear_arith)
            requires above_mean == 429_497u64, c_mean * (above_mean as nat) <= 4_294_967_296nat;
    }

    pub proof fn lemma_rat_floor_monotone(a: nat, b: nat, c: nat, d: nat)
        requires b > 0nat, d > 0nat, a * d <= c * b,
        ensures a / b <= c / d,
    {
        let q1 = a / b;
        assert(q1 * b <= a) by (nonlinear_arith) requires b > 0nat, q1 == a / b;
        assert((q1 * b) * d <= a * d) by (nonlinear_arith) requires q1 * b <= a;
        assert((q1 * d) * b == (q1 * b) * d) by (nonlinear_arith);
        assert(q1 * d <= c) by (nonlinear_arith) requires b > 0nat, (q1 * d) * b <= c * b;
        assert(q1 <= c / d) by (nonlinear_arith) requires d > 0nat, q1 * d <= c;
    }

    pub proof fn theorem_physics4_mycorrhizal_conductance_and_nash_cooperation(
        f_partner: nat,
        f_out_low: nat,
        f_out_high: nat,
        f_parasite_asymptotic: nat,
        f_coop_low: nat,
        f_coop_high: nat,
    )
        requires
            f_partner >= 1nat,
            f_out_low <= f_out_high,
            f_parasite_asymptotic >= 65_535nat,
            f_coop_low <= f_coop_high,
        ensures
            hyphal_conductance_q16_spec(0nat, f_out_high) <= hyphal_conductance_q16_spec(0nat, f_out_low),
            (f_out_high >= 4nat) ==> hyphal_conductance_q16_spec(0nat, f_out_high) < (MBML_DEFECTOR_Q16 as nat),
            hyphal_conductance_q16_spec(0nat, f_parasite_asymptotic) == 0nat,
            hyphal_conductance_q16_spec(f_coop_low, f_partner) <= hyphal_conductance_q16_spec(f_coop_high, f_partner),
            hyphal_conductance_q16_spec(f_partner, f_partner) == (HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16 as nat),
            hyphal_conductance_q16_spec(f_partner, f_partner) >= (MBML_DEFECTOR_Q16 as nat),
            hyphal_conductance_q16_spec(0nat, f_partner) < hyphal_conductance_q16_spec(f_partner, f_partner),
    {
        lemma_rat_floor_monotone(65_536nat, f_out_high + 2nat, 65_536nat, f_out_low + 2nat);
        if f_out_high >= 4nat {
            assert(65_536nat / (f_out_high + 2nat) < 13_107nat) by (nonlinear_arith)
                requires f_out_high >= 4nat;
        }
        assert(65_536nat / (f_parasite_asymptotic + 2nat) == 0nat) by (nonlinear_arith)
            requires f_parasite_asymptotic >= 65_535nat;
        let a = (f_coop_low + 1nat) * 65_536nat;
        let b = f_coop_low + f_partner + 2nat;
        let c = (f_coop_high + 1nat) * 65_536nat;
        let d = f_coop_high + f_partner + 2nat;
        assert(a * d <= c * b) by (nonlinear_arith)
            requires
                f_coop_low <= f_coop_high,
                a == (f_coop_low + 1nat) * 65_536nat,
                b == f_coop_low + f_partner + 2nat,
                c == (f_coop_high + 1nat) * 65_536nat,
                d == f_coop_high + f_partner + 2nat;
        lemma_rat_floor_monotone(a, b, c, d);
        assert(((f_partner + 1nat) * 65_536nat) == 32_768nat * (2nat * (f_partner + 1nat))) by (nonlinear_arith);
        assert((f_partner + f_partner + 2nat) == 2nat * (f_partner + 1nat));
        assert(((f_partner + 1nat) * 65_536nat) / (2nat * (f_partner + 1nat)) == 32_768nat) by (nonlinear_arith)
            requires f_partner >= 1nat;
        assert(65_536nat / (f_partner + 2nat) < 32_768nat) by (nonlinear_arith)
            requires f_partner >= 1nat;
    }

    pub proof fn lemma_dual_plane_conductance_properties(
        holds_infra_cap: bool,
        is_bad: bool,
        trust_lo: u32,
        trust_hi: u32,
        hyphal_lo: u64,
        hyphal_hi: u64,
    )
        requires
            trust_lo <= trust_hi,
            hyphal_lo <= hyphal_hi,
        ensures
            (!holds_infra_cap) ==> dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_lo, hyphal_lo) == 0u64,
            is_bad ==> dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_lo, hyphal_lo) == 0u64,
            dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, 0u32, hyphal_hi) <= 4_096u64,
            (holds_infra_cap && !is_bad && trust_hi >= TAU_MISSING_SELF_Q32)
                ==> dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_hi, hyphal_lo) >= 39_321u64,
            dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_lo, hyphal_lo) <= 2u64 * Q16_ONE,
            dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_hi, hyphal_hi) <= 2u64 * Q16_ONE,
            (holds_infra_cap && !is_bad) ==> (
                dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_lo, hyphal_lo)
                    <= dual_plane_relay_conductance_q16_spec(holds_infra_cap, is_bad, trust_hi, hyphal_hi)
            ),
    {
        let h_lo: nat = (if hyphal_lo > Q16_ONE { Q16_ONE } else { hyphal_lo }) as nat;
        let h_hi: nat = (if hyphal_hi > Q16_ONE { Q16_ONE } else { hyphal_hi }) as nat;
        let w_lo: nat = spec_clamp_reverse_dominance(trust_lo) as nat;
        let w_hi: nat = spec_clamp_reverse_dominance(trust_hi) as nat;
        assert(0nat <= h_lo <= h_hi <= 65_536nat);
        assert(0nat <= w_lo <= w_hi <= 858_993_459nat);
        let tn_lo: nat = (w_lo * 65_536nat) / 858_993_459nat;
        let tn_hi: nat = (w_hi * 65_536nat) / 858_993_459nat;
        assert(tn_lo <= tn_hi && tn_hi <= 65_536nat) by (nonlinear_arith)
            requires
                0nat <= w_lo <= w_hi <= 858_993_459nat,
                tn_lo == (w_lo * 65_536nat) / 858_993_459nat,
                tn_hi == (w_hi * 65_536nat) / 858_993_459nat;
        let tc_lo: nat = (3nat * tn_lo) / 2nat;
        let tc_hi: nat = (3nat * tn_hi) / 2nat;
        let ht_lo: nat = (h_lo * (65_536nat + 3nat * tn_lo)) / (16nat * 65_536nat);
        let ht_hi: nat = (h_hi * (65_536nat + 3nat * tn_hi)) / (16nat * 65_536nat);
        assert(tc_lo <= tc_hi && tc_hi <= 98_304nat) by (nonlinear_arith)
            requires
                tn_lo <= tn_hi <= 65_536nat,
                tc_lo == (3nat * tn_lo) / 2nat,
                tc_hi == (3nat * tn_hi) / 2nat;
        assert(h_lo * (65_536nat + 3nat * tn_lo) <= h_hi * (65_536nat + 3nat * tn_hi)) by (nonlinear_arith)
            requires 0nat <= h_lo <= h_hi, 0nat <= tn_lo <= tn_hi;
        assert(ht_lo <= ht_hi && ht_hi <= 16_384nat) by (nonlinear_arith)
            requires
                h_lo * (65_536nat + 3nat * tn_lo) <= h_hi * (65_536nat + 3nat * tn_hi),
                h_hi <= 65_536nat,
                tn_hi <= 65_536nat,
                ht_lo == (h_lo * (65_536nat + 3nat * tn_lo)) / (16nat * 65_536nat),
                ht_hi == (h_hi * (65_536nat + 3nat * tn_hi)) / (16nat * 65_536nat);
        assert((h_hi * 65_536nat) / (16nat * 65_536nat) <= 4_096nat) by (nonlinear_arith)
            requires h_hi <= 65_536nat;
        if trust_hi >= TAU_MISSING_SELF_Q32 {
            assert(w_hi >= 343_597_383nat);
            assert(tn_hi >= 26_214nat) by (nonlinear_arith)
                requires w_hi >= 343_597_383nat, tn_hi == (w_hi * 65_536nat) / 858_993_459nat;
            assert(tc_hi >= 39_321nat && tc_hi <= 98_304nat) by (nonlinear_arith)
                requires tn_hi >= 26_214nat, tn_hi <= 65_536nat, tc_hi == (3nat * tn_hi) / 2nat;
            let cross_ht: nat = (h_lo * (65_536nat + 3nat * tn_hi)) / (16nat * 65_536nat);
            assert(cross_ht <= 16_384nat) by (nonlinear_arith)
                requires
                    h_lo <= 65_536nat,
                    tn_hi <= 65_536nat,
                    cross_ht == (h_lo * (65_536nat + 3nat * tn_hi)) / (16nat * 65_536nat);
        }
    }

    /// Rapid Unblock-Reply-Reblock Prohibition:
    /// Whenever `0 < last_unblocked_at_ms` and `now_ms` falls inside the 48-hour (`172_800_000 ms`)
    /// post-unblock cooldown window, re-blocking is unconditionally rejected (`false`) with strictly
    /// positive remaining cooldown milliseconds.
    pub proof fn theorem_rapid_reblock_cooldown_blocks_unblock_reply_reblock(
        now_ms: u64,
        last_unblocked_at_ms: u64,
    )
        requires
            0u64 < last_unblocked_at_ms,
            last_unblocked_at_ms <= u64::MAX - REBLOCK_COOLDOWN_MS,
            now_ms < last_unblocked_at_ms + REBLOCK_COOLDOWN_MS,
        ensures
            !authorize_reblock_cooldown_spec(now_ms, last_unblocked_at_ms),
            remaining_reblock_cooldown_ms_spec(now_ms, last_unblocked_at_ms) > 0u64,
    {
    }

    /// Anti-Button-Slammer Correlated Agreement Theorem:
    /// 1. Two constant `Indict` button-slammers (`p_i == p_j == 65_536`) agreeing on a case score `0`.
    /// 2. A constant `Indict` button-slammer (`p_i == 65_536`, agreeing w.p. `p_j`) achieves exact `0`
    ///    expected CA against any peer marginal `p_j in [0, 65_536]`.
    /// 3. A constant `Exonerate` button-slammer (`p_i == 0`, agreeing w.p. `1 - p_j`) achieves exact `0`
    ///    expected CA against any peer marginal `p_j in [0, 65_536]`.
    /// 4. Any evidence-blind prior-guessing coin-flipper (`p_i in [0, 65_536]`) achieves `<= 0`
    ///    expected CA against any peer marginal `p_j in [0, 65_536]`.
    pub proof fn theorem_constant_button_slammer_scores_zero_or_negative_expected_ca(
        p_i_q16: u32,
        p_j_q16: u32,
    )
        requires
            p_i_q16 <= 65_536u32,
            p_j_q16 <= 65_536u32,
        ensures
            compute_ca_delta_q16_spec(true, 65_536u32, 65_536u32) == 0i32,
            compute_ca_delta_q16_spec(true, 0u32, 0u32) == 0i32,
            (p_j_q16 as int) * (compute_ca_delta_q16_spec(true, 65_536u32, p_j_q16) as int)
                + (65_536int - (p_j_q16 as int))
                    * (compute_ca_delta_q16_spec(false, 65_536u32, p_j_q16) as int)
                == 0int,
            (65_536int - (p_j_q16 as int))
                * (compute_ca_delta_q16_spec(true, 0u32, p_j_q16) as int)
                + (p_j_q16 as int) * (compute_ca_delta_q16_spec(false, 0u32, p_j_q16) as int)
                == 0int,
            ({
                let pi = p_i_q16 as int;
                let pj = p_j_q16 as int;
                let agree_num = pi * pj + (65_536int - pi) * (65_536int - pj);
                let disagree_num = 65_536int * 65_536int - agree_num;
                agree_num * (compute_ca_delta_q16_spec(true, p_i_q16, p_j_q16) as int)
                    + disagree_num * (compute_ca_delta_q16_spec(false, p_i_q16, p_j_q16) as int)
                    <= 0int
            }),
    {
        assert(compute_ca_delta_q16_spec(true, 65_536u32, 65_536u32) == 0i32) by (compute);
        assert(compute_ca_delta_q16_spec(true, 0u32, 0u32) == 0i32) by (compute);
        let pj = p_j_q16 as int;
        assert(65_536int * pj + (65_536int - 65_536int) * (65_536int - pj) == 65_536int * pj)
            by (nonlinear_arith);
        assert(((65_536int * pj) + 65_535int) / 65_536int == pj) by (nonlinear_arith)
            requires 0int <= pj <= 65_536int;
        let qj = 65_536int - pj;
        assert(0int * pj + 65_536int * qj == 65_536int * qj) by (nonlinear_arith);
        assert(((65_536int * qj) + 65_535int) / 65_536int == qj) by (nonlinear_arith)
            requires 0int <= qj <= 65_536int;
        assert(pj * (65_536int - pj) + (65_536int - pj) * (-pj) == 0int) by (nonlinear_arith);
        assert(qj * (65_536int - qj) + (65_536int - qj) * (-qj) == 0int) by (nonlinear_arith);

        let pi = p_i_q16 as int;
        let agree_num = pi * pj + (65_536int - pi) * (65_536int - pj);
        assert(0int <= agree_num && agree_num <= 65_536int * 65_536int) by (nonlinear_arith)
            requires
                0int <= pi <= 65_536int,
                0int <= pj <= 65_536int,
                agree_num == pi * pj + (65_536int - pi) * (65_536int - pj);
        let m = (agree_num + 65_535int) / 65_536int;
        assert(65_536int * m >= agree_num && 0int <= m <= 65_536int) by (nonlinear_arith)
            requires
                0int <= agree_num <= 65_536int * 65_536int,
                m == (agree_num + 65_535int) / 65_536int;
        let disagree_num = 65_536int * 65_536int - agree_num;
        assert(
            agree_num * (65_536int - m) + disagree_num * (-m)
                == 65_536int * (agree_num - 65_536int * m)
        ) by (nonlinear_arith)
            requires disagree_num == 65_536int * 65_536int - agree_num;
        assert(65_536int * (agree_num - 65_536int * m) <= 0int) by (nonlinear_arith)
            requires 65_536int * m >= agree_num;
    }

    /// 2D Bridging Matrix Factorization Display / Admission Characterization:
    /// A Community Note or tribunal bridging gate surfaces iff `distinct_rater_clusters >= 2`,
    /// `intercept_iota_q16 >= min_iota_q16`, and `|polarization_f_q16| <= max_abs_f_q16`.
    pub proof fn theorem_bridging_consensus_rejects_partisan_and_single_cluster(
        intercept_iota_q16: i32,
        polarization_f_q16: i32,
        min_iota_q16: i32,
        max_abs_f_q16: i32,
        distinct_rater_clusters: u32,
    )
        ensures
            is_bridging_consensus_reached_spec(
                intercept_iota_q16,
                polarization_f_q16,
                min_iota_q16,
                max_abs_f_q16,
                distinct_rater_clusters,
            ) <==> (
                distinct_rater_clusters >= 2u32
                && intercept_iota_q16 >= min_iota_q16
                && abs_i32_spec(polarization_f_q16) <= (max_abs_f_q16 as int)
            ),
    {
    }

    /// Wald `SPRT` Bounded-Traffic Termination (`J_2 = 23`) and Anti-Echo-Chamber Theorem:
    /// 1. At `panel_votes_cast >= 23`, `evaluate_wald_sprt_spec` NEVER requests panel expansion.
    /// 2. Whenever cross-cluster bridging fails (`bridging_iota_q16 < min_bridge_iota_q16`),
    ///    `evaluate_wald_sprt_spec` NEVER returns `SPRT_TAG_INDICT`, and at `panel_votes_cast >= 23`
    ///    unconditionally exonerates (`SPRT_TAG_EXONERATE`).
    pub proof fn theorem_wald_sprt_terminates_at_23_and_blocks_echo_chambers(
        panel_votes_cast: u8,
        llr_q16: i32,
        bound_a_q16: i32,
        bound_b_q16: i32,
        bridging_iota_q16: i32,
        polarization_f_q16: i32,
        min_bridge_iota_q16: i32,
        max_abs_f_q16: i32,
        distinct_clusters: u32,
    )
        ensures
            ({
                let tag = evaluate_wald_sprt_spec(
                    panel_votes_cast,
                    llr_q16,
                    bound_a_q16,
                    bound_b_q16,
                    bridging_iota_q16,
                    polarization_f_q16,
                    min_bridge_iota_q16,
                    max_abs_f_q16,
                    distinct_clusters,
                );
                let bridging_ok = is_bridging_consensus_reached_spec(
                    bridging_iota_q16,
                    polarization_f_q16,
                    min_bridge_iota_q16,
                    max_abs_f_q16,
                    distinct_clusters,
                );
                &&& (panel_votes_cast >= 23u8 ==> (
                    tag != SPRT_TAG_EXPAND_7
                    && tag != SPRT_TAG_EXPAND_15
                    && tag != SPRT_TAG_EXPAND_23
                    && (tag == SPRT_TAG_EXONERATE || tag == SPRT_TAG_INDICT)
                ))
                &&& (!bridging_ok ==> tag != SPRT_TAG_INDICT)
                &&& ((panel_votes_cast >= 23u8 && !bridging_ok)
                    ==> tag == SPRT_TAG_EXONERATE)
            }),
    {
    }

    /// Bifurcated Recidivism Quantile Monotonicity & Bounds:
    /// `gamma(k)` stays within `[32_768, 49_152]` (`[0.50, 0.75]` in `Q16`) and increases
    /// monotonically with verified prior-indictment count `k1 <= k2`.
    pub proof fn theorem_recidivism_gamma_monotone_and_bounded(k1: u32, k2: u32)
        requires k1 <= k2,
        ensures
            32_768u32 <= compute_recidivism_gamma_q16_spec(k1),
            compute_recidivism_gamma_q16_spec(k1) <= compute_recidivism_gamma_q16_spec(k2),
            compute_recidivism_gamma_q16_spec(k2) <= 49_152u32,
    {
        assert((GAMMA_STEP_PER_STRIKE_Q16 as nat) * (k1 as nat)
            <= (GAMMA_STEP_PER_STRIKE_Q16 as nat) * (k2 as nat)) by (nonlinear_arith)
            requires k1 <= k2;
    }

    /// Adaptive Sentencing Outlier Immunity Theorem:
    /// Whenever strictly more than `33%` (`> 21_627` in `Q16`) of CA-weighted jurors consider
    /// candidate duration `x` too harsh (`U_i < x`), `x` is unconditionally inadmissible
    /// regardless of `gamma_q16` or `too_lenient_q16`.
    pub proof fn theorem_outlier_immunity_blocks_excessive_sentences(
        too_harsh_q16: u32,
        too_lenient_q16: u32,
        gamma_q16: u32,
    )
        requires too_harsh_q16 > TOO_HARSH_OUTLIER_CAP_Q16,
        ensures !interval_point_admissible_spec(too_harsh_q16, too_lenient_q16, gamma_q16),
    {
    }

    /// Tier-3 DAMP Voucher Chain Contagion Attenuation Theorem:
    /// Effective slash coupling attenuates monotonically with voucher hop depth (`hop 0 >= hop 1 >= hop 2 >= hop 3+ == 0`),
    /// so nearer vouchers suffer at least as severe a `loyalty_slash_work` penalty as deeper vouchers,
    /// while direct (`hop 0`) vouchers have inbound metabolic work halved (`w_kib / 2`).
    pub proof fn theorem_tier3_voucher_slash_attenuates_with_hop_depth(
        w_kib: u64,
        hop_near: u8,
        hop_far: u8,
    )
        requires hop_near <= hop_far,
        ensures
            voucher_chain_slash_factor_q32_spec(hop_far) <= voucher_chain_slash_factor_q32_spec(hop_near),
            spec_loyalty_slash_work(w_kib, voucher_chain_slash_factor_q32_spec(hop_near))
                <= spec_loyalty_slash_work(w_kib, voucher_chain_slash_factor_q32_spec(hop_far)),
            spec_loyalty_slash_work(w_kib, voucher_chain_slash_factor_q32_spec(0u8)) == w_kib / 2u64,
            hop_far >= 3u8 ==> spec_loyalty_slash_work(w_kib, voucher_chain_slash_factor_q32_spec(hop_far)) == w_kib,
    {
        let c_near = voucher_chain_slash_factor_q32_spec(hop_near);
        let c_far = voucher_chain_slash_factor_q32_spec(hop_far);
        assert(c_far <= c_near);
        let f_near = spec_loyalty_slash_factor_q32(c_near);
        let f_far = spec_loyalty_slash_factor_q32(c_far);
        assert(f_near <= f_far && f_far <= Q32_ONE);
        let q_near: nat = ((w_kib as nat) * (f_near as nat)) / (Q32_ONE as nat);
        let q_far: nat = ((w_kib as nat) * (f_far as nat)) / (Q32_ONE as nat);
        assert(q_near <= q_far && q_far <= (w_kib as nat)) by (nonlinear_arith)
            requires
                f_near <= f_far,
                f_far <= Q32_ONE,
                Q32_ONE == 4_294_967_296u64,
                q_near == ((w_kib as nat) * (f_near as nat)) / (Q32_ONE as nat),
                q_far == ((w_kib as nat) * (f_far as nat)) / (Q32_ONE as nat);
        assert(spec_loyalty_slash_work(w_kib, c_near) == (q_near as u64));
        assert(spec_loyalty_slash_work(w_kib, c_far) == (q_far as u64));
        lemma_loyalty_slash_work_bounds(w_kib, voucher_chain_slash_factor_q32_spec(0u8));
        if hop_far >= 3u8 {
            lemma_loyalty_slash_work_bounds(w_kib, 0u32);
        }
    }
}
