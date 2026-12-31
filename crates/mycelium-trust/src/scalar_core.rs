// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pointer-free pure integer `Q0.32` fixed-point math for Layer 3 EigenTrust.

pub use crate::verified_trust::{
    ALPHA_Q32, DUNBAR50_PER_EDGE_FLUX_Q32, EIGENTRUST_ITERATIONS,
    HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16, INTIMATE_DUNBAR50_DEGREE, MAX_NEIGHBORHOOD_PEERS,
    MBML_DEFECTOR_Q16, METABOLIC_SELF_RESERVE_KIB, ONE_MINUS_ALPHA_Q32, Q16_ONE, Q32_HALF,
    Q32_ONE, REVERSE_DOMINANCE_CAP_Q32, SPAM_HUB_PER_EDGE_FLUX_Q32, SPAM_INFLUENCER_HUB_DEGREE,
    TAU_MISSING_SELF_Q32, TAU_TRUSTED_Q32, attenuate_unsolicited_work_kib_kernel,
    clamp_reverse_dominance, compute_metabolic_c_ij, eigentrust_step_csr, hyphal_conductance_q16,
    loyalty_slash_work, node_trust_cap, q32_mul_floor, uniform_per_edge_trust_flux_q32,
};

/// Metabolic work exponential decay half-life (`30 days = 2_592_000 s`).
pub const WORK_HALF_LIFE_SECS: u64 = 30 * 86_400;

const HALF_LIFE_STEP_SECS: u64 = WORK_HALF_LIFE_SECS / 32;

const DECAY_32_STEPS_Q32: [u64; 33] = [
    4_294_967_296, // 0/32
    4_202_935_003, // 1/32
    4_112_874_773, // 2/32
    4_024_744_348, // 3/32
    3_938_502_376, // 4/32
    3_854_108_391, // 5/32
    3_771_522_796, // 6/32
    3_690_706_840, // 7/32
    3_611_622_603, // 8/32
    3_534_232_978, // 9/32
    3_458_501_653, // 10/32
    3_384_393_094, // 11/32
    3_311_872_529, // 12/32
    3_240_905_930, // 13/32
    3_171_459_999, // 14/32
    3_103_502_151, // 15/32
    3_037_000_500, // 16/32
    2_971_923_842, // 17/32
    2_908_241_642, // 18/32
    2_845_924_021, // 19/32
    2_784_941_738, // 20/32
    2_725_266_179, // 21/32
    2_666_869_345, // 22/32
    2_609_723_834, // 23/32
    2_553_802_834, // 24/32
    2_499_080_105, // 25/32
    2_445_529_972, // 26/32
    2_393_127_307, // 27/32
    2_341_847_524, // 28/32
    2_291_666_561, // 29/32
    2_242_560_872, // 30/32
    2_194_507_417, // 31/32
    2_147_483_648, // 32/32
];

/// Exponentially decay metabolic work (KiB) with a 30-day (`2_592_000 s`) half-life
#[inline]
#[must_use]
pub const fn decay_work_30d_halflife(work_kib: u64, elapsed_secs: u64) -> u64 {
    if work_kib == 0 || elapsed_secs == 0 { return work_kib; }
    let full_halvings = elapsed_secs / WORK_HALF_LIFE_SECS;
    if full_halvings >= 64 { return 0; }
    let rem = elapsed_secs % WORK_HALF_LIFE_SECS;
    let idx = (rem / HALF_LIFE_STEP_SECS) as usize;
    let sub = rem % HALF_LIFE_STEP_SECS;
    let hi = DECAY_32_STEPS_Q32[idx];
    let lo = DECAY_32_STEPS_Q32[idx + 1];
    let interp_drop = (((hi - lo) as u128 * (sub as u128)) / (HALF_LIFE_STEP_SECS as u128)) as u64;
    let factor_q32 = hi - interp_drop;
    let shift = 32 + (full_halvings as u32);
    (((work_kib as u128) * (factor_q32 as u128)) >> shift) as u64
}

/// Compute $C^\infty$-smooth pure-integer `Q0.32` Boltzmann exponential attenuation
#[inline]
#[must_use]
pub const fn boltzmann_attenuation_q32(c_uv_q32: u64) -> u64 {
    if c_uv_q32 == 0 { return Q32_ONE; }
    let c = if c_uv_q32 > Q32_ONE { Q32_ONE as u128 } else { c_uv_q32 as u128 };
    let base_const: u128 = 3u128 << 72;
    let linear_term: u128 = (15u128 * c) << 36;
    let quad_term: u128 = 25u128 * c * c;
    let numer: u128 = (base_const - linear_term) + quad_term;
    let denom: u128 = (base_const + linear_term) + quad_term;
    let r1_q52: u128 = ((numer << 52) + (denom >> 1)) / denom;
    let r2_q52: u128 = ((r1_q52 * r1_q52) + (1u128 << 51)) >> 52;
    let res_q32: u128 = ((r2_q52 * r2_q52) + (1u128 << 71)) >> 72;
    if res_q32 > (Q32_ONE as u128) {
        Q32_ONE
    } else { res_q32 as u64 }
}

/// Apply smooth Boltzmann exponential attenuation [`boltzmann_attenuation_q32`] to
#[inline]
#[must_use]
pub const fn boltzmann_attenuate_work(w_iu_kib: u64, c_uv_q32: u64) -> u64 {
    q32_mul_floor(w_iu_kib, boltzmann_attenuation_q32(c_uv_q32))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_compute_metabolic_c_ij_no_overflow_and_bounded() {
        let w_ij: u64 = kani::any();
        let sum_w_ik: u64 = kani::any();
        let c = compute_metabolic_c_ij(w_ij, sum_w_ik);
        assert!(c <= u32::MAX);
        if w_ij <= sum_w_ik { assert!((c as u64) < Q32_ONE); }
    }
    #[kani::proof]
    fn prove_loyalty_slash_work_bounds() {
        let w: u64 = kani::any();
        let c: u32 = kani::any();
        let slashed = loyalty_slash_work(w, c);
        assert!(slashed >= w / 2);
        assert!(slashed <= w);
    }
    #[kani::proof]
    fn prove_eigentrust_step_mass_conservation_and_missing_self_clamp() {
        let row_offsets = [0usize, 1, 2, 3, 4];
        let col_indices = [1usize, 2, 3, 1];
        let c0: u32 = kani::any();
        let c1: u32 = kani::any();
        let c2: u32 = kani::any();
        let c3: u32 = kani::any();
        let c_values = [c0, c1, c2, c3];
        let r_values = [
            Q32_ONE - (c0 as u64), Q32_ONE - (c1 as u64),
            Q32_ONE - (c2 as u64), Q32_ONE - (c3 as u64),
        ];
        let p1: u64 = kani::any();
        let p2: u64 = kani::any();
        kani::assume(p1 <= Q32_ONE);
        kani::assume(p2 <= Q32_ONE - p1);
        let p3 = Q32_ONE - p1 - p2;
        let p_values = [0u64, p1, p2, p3];
        let is_attested = [true, kani::any(), kani::any(), kani::any()];
        let is_bad = [false, kani::any(), kani::any(), kani::any()];
        let t0: u64 = kani::any();
        let t1: u64 = kani::any();
        let t2: u64 = kani::any();
        kani::assume(t0 <= Q32_ONE);
        kani::assume(t1 <= Q32_ONE - t0);
        kani::assume(t2 <= Q32_ONE - t0 - t1);
        let t3 = Q32_ONE - t0 - t1 - t2;
        let t_prev = [t0, t1, t2, t3];
        let mut t_next = [0u64; 4];
        let mut scratch = [0u64; 4];
        eigentrust_step_csr(4, &row_offsets, &col_indices, &c_values, &r_values, &p_values, &is_attested,
            &is_bad, &t_prev, &mut t_next, &mut scratch);
        let total = t_next[0] + t_next[1] + t_next[2] + t_next[3];
        assert_eq!(total, Q32_ONE);
        let mut idx = 0usize;
        while idx < 4 {
            if is_bad[idx] {
                assert_eq!(t_next[idx], 0);
            } else if !is_attested[idx] {
                assert!(t_next[idx] <= TAU_MISSING_SELF_Q32 as u64);
            }
            idx += 1;
        }
    }
    #[kani::proof]
    fn prove_boltzmann_attenuation_bounded_and_monotone() {
        assert_eq!(boltzmann_attenuation_q32(0), Q32_ONE);
        assert!(boltzmann_attenuation_q32(Q32_ONE) > 350_000_000);
        let c1: u64 = kani::any();
        let c2: u64 = kani::any();
        let y1 = boltzmann_attenuation_q32(c1);
        let y2 = boltzmann_attenuation_q32(c2);
        assert!(y1 > 350_000_000 && y1 <= Q32_ONE);
        if c1 <= c2 { assert!(y2 <= y1); }
    }
    #[kani::proof]
    fn prove_decay_work_30d_halflife_monotone() {
        let w: u64 = kani::any();
        let t1: u64 = kani::any();
        let t2: u64 = kani::any();
        assert_eq!(decay_work_30d_halflife(w, 0), w);
        assert_eq!(decay_work_30d_halflife(w, WORK_HALF_LIFE_SECS), w / 2);
        if t1 <= t2 { assert!(decay_work_30d_halflife(w, t2) <= decay_work_30d_halflife(w, t1)); }
    }
}
