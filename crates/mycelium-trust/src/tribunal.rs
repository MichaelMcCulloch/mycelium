// SPDX-License-Identifier: AGPL-3.0-or-later
//! Blind Bridging Tribunals, Correlated Agreement (`CA`), 2D Matrix Factorization
//! Community Notes, Symmetric Wald `SPRT` Sequential Panels, and Bifurcated
//! Two-Axis Adaptive Interval Sentencing (`mycelium-trust::tribunal`).

use std::collections::{BTreeMap, BTreeSet};

use mycelium_crypto::PeerId;
use serde::{Deserialize, Serialize};

use crate::damp::SlashSemilatticeLedger;
use crate::eigentrust::EigenTrustEngine;
pub use crate::verified_trust::{
    BALLOT_CHOICE_ABSTAIN, BALLOT_CHOICE_EXONERATE, BALLOT_CHOICE_INDICT, BALLOT_CHOICE_NONE,
    DEFAULT_REPORTER_STANDING_Q16, ENTROPY_FLOOR_PENALTY_Q16, FALSE_REPORT_EXONERATION_SLASH_Q16,
    GAMMA_MAX_Q16, GAMMA_MIN_Q16, GAMMA_STEP_PER_STRIKE_Q16, JUROR_ENTROPY_MIN_VOTES,
    JUROR_MAX_MODE_SHARE_PCT, LOG_DURATION_ETERNITY_Q16, MF_PARAM_MAX_Q16, MF_PARAM_MIN_Q16,
    MIN_BRIDGING_CLUSTERS, MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16,
    MIN_TRIBUNAL_INDEPENDENT_CLUSTERS, NOTE_RATING_HELPFUL_Q16, NOTE_RATING_NOT_HELPFUL_Q16,
    NOTE_RATING_SOMEWHAT_Q16, PERMANENT_TIER3_SUPERMAJORITY_Q16, REBLOCK_COOLDOWN_MS,
    SLASH_EVIDENCE_ALL_MASK, SLASH_EVIDENCE_DAMP_BAO, SLASH_EVIDENCE_DAMP_EQUIVOCATION,
    SLASH_EVIDENCE_DAMP_SYMBIOSOME, SLASH_EVIDENCE_NONE, SLASH_EVIDENCE_TIER3_INDICTMENT,
    SPRT_INITIAL_PANEL_SIZE, SPRT_MAX_PANEL_SIZE, SPRT_SECOND_PANEL_SIZE, SPRT_TAG_EXONERATE,
    SPRT_TAG_EXPAND_7, SPRT_TAG_EXPAND_15, SPRT_TAG_EXPAND_23, SPRT_TAG_INDICT,
    SlashIngestOutcome, TIER1_STRIKE_DECAY_WINDOW_MS, TOO_HARSH_OUTLIER_CAP_Q16,
    TRIBUNAL_VERDICT_EXONERATED, TRIBUNAL_VERDICT_INDICTED, TRIBUNAL_VERDICT_PENDING,
    TribunalSprtStepOutcome, UPHELD_REPORT_INDICTMENT_RECOVERY_Q16, VOUCHER_SLASH_HOP0_Q32,
    VOUCHER_SLASH_HOP1_Q32, VOUCHER_SLASH_HOP2_Q32, VerifiedSlashSemilattice,
    VerifiedTribunalSprtMachine, authorize_permanent_tier3_kernel,
    authorize_reblock_cooldown_kernel,
    authorize_reblock_cooldown_kernel as authorize_reblock_cooldown, clamp_mf_param_q16,
    compute_ca_delta_q16, compute_recidivism_gamma_q16, consensus_band_position_q16_kernel,
    evaluate_wald_sprt_kernel, interval_point_admissible_kernel,
    is_bridging_consensus_reached_kernel, mf_sgd_step_param_q16_kernel,
    passes_juror_entropy_floor_kernel, predict_bridging_rating_q16_kernel,
    prior_strike_counts_as_active_kernel, qualifies_tribunal_independent_reports_kernel,
    remaining_reblock_cooldown_ms_kernel,
    remaining_reblock_cooldown_ms_kernel as remaining_reblock_cooldown_ms,
    update_civic_evaluator_standing_q16, voucher_chain_slash_factor_q32,
};

/// Default neutral initial `CivicEvaluatorStanding` (`0.50` in `Q16` = `32_768`).
pub const DEFAULT_CIVIC_STANDING_Q16: u32 = 32_768;

/// Minimum `Q16` common-ground intercept (`~0.30` = `19_661`) for surfacing a Community Note.
pub const DEFAULT_MIN_NOTE_INTERCEPT_Q16: i32 = 19_661;

/// Maximum `Q16` absolute polarization factor (`~0.40` = `26_214`) for surfacing a Community Note.
pub const DEFAULT_MAX_NOTE_POLARIZATION_Q16: i32 = 26_214;

/// Default symmetric Wald `SPRT` upper indictment log-likelihood bound `+A` (`+2.20` in `Q16` = `144_179`).
pub const DEFAULT_SPRT_BOUND_A_Q16: i32 = 144_179;

/// Default symmetric Wald `SPRT` lower exoneration log-likelihood bound `+B` (`+2.20` in `Q16` = `144_179`).
pub const DEFAULT_SPRT_BOUND_B_Q16: i32 = 144_179;

/// Default minimum cross-cluster bridging intercept (`+0.10` in `Q16` = `6_554`) required to indict.
pub const DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16: i32 = 6_554;

/// Per-vote Wald `SPRT` log-odds increment `ln(0.75 / 0.25) = ln(3)` in `Q16` (`71_998`) at full standing `1.0`.
pub const SPRT_LOG_ODDS_UNIT_Q16: i32 = 71_998;

/// Canonical `Q16` log-duration `ln(1 + 0) * 65_536 = 0`.
pub const LOG_DURATION_ZERO_Q16: u32 = 0;

/// Canonical `Q16` log-duration for `1 hour` (`ln(3_601) * 65_536 = 536_641`).
pub const LOG_DURATION_1_HOUR_Q16: u32 = 536_641;

/// Canonical `Q16` log-duration for `1 day` (`ln(86_401) * 65_536 = 744_932`).
pub const LOG_DURATION_1_DAY_Q16: u32 = 744_932;

/// Canonical `Q16` log-duration for `7 days` (`ln(604_801) * 65_536 = 872_458`).
pub const LOG_DURATION_7_DAYS_Q16: u32 = 872_458;

/// Canonical `Q16` log-duration for `30 days` (`ln(2_592_001) * 65_536 = 967_831`).
pub const LOG_DURATION_30_DAYS_Q16: u32 = 967_831;

/// Canonical `Q16` log-duration for `180 days` (`ln(15_552_001) * 65_536 = 1_085_256`).
pub const LOG_DURATION_180_DAYS_Q16: u32 = 1_085_256;

/// Canonical `Q16` log-duration for `365 days` (`ln(31_536_001) * 65_536 = 1_131_587`).
pub const LOG_DURATION_365_DAYS_Q16: u32 = 1_131_587;

/// Maximum finite `Q16` log-duration (`365 days`) when permanent `Tier3NetworkTombstone` is not authorized.
pub const MAX_FINITE_LOG_DURATION_Q16: u32 = LOG_DURATION_365_DAYS_Q16;

/// Minimum pairwise social graph distance (`d >= 3`) required between independent tribunal reporters.
pub const MIN_INDEPENDENT_REPORT_DISTANCE: u8 = 3;

// ============================================================================
// 1. 48-Hour Re-Block Cooldown & Graph-Independent Tribunal Trigger
// ============================================================================

/// Graph-provenance report signal used to evaluate whether a blind tribunal is triggered.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependentReportSignal {
    pub reporter_peer_id: PeerId,
    pub provenance_cluster_id: u32,
    pub min_social_distance_to_prior: u8,
}

/// Count distinct graph-independent reporter clusters (`d >= 3` and distinct `provenance_cluster_id`).
#[must_use]
pub fn count_independent_report_clusters(reports: &[IndependentReportSignal]) -> u32 {
    let mut seen_reporters = BTreeSet::new();
    let mut admitted_clusters = BTreeSet::new();
    for sig in reports {
        if !seen_reporters.insert(sig.reporter_peer_id) {
            continue;
        }
        let distance_ok = admitted_clusters.is_empty()
            || sig.min_social_distance_to_prior >= MIN_INDEPENDENT_REPORT_DISTANCE;
        if distance_ok {
            admitted_clusters.insert(sig.provenance_cluster_id);
        }
    }
    u32::try_from(admitted_clusters.len()).unwrap_or(u32::MAX)
}

/// Return `true` iff `reports` contain at least `3` graph-independent clusters (`d >= 3`).
#[must_use]
pub fn qualifies_tribunal_independent_reports(reports: &[IndependentReportSignal]) -> bool {
    qualifies_tribunal_independent_reports_kernel(count_independent_report_clusters(reports))
}

// ============================================================================
// 2. Correlated Agreement (CA) & CivicEvaluatorStanding
// ============================================================================

/// Blind Phase-1 fact-finding vote cast by an ECVRF-drafted juror.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TribunalVoteChoice {
    Exonerate,
    Indict,
    Abstain,
}

impl TribunalVoteChoice {
    /// Encode this choice to its compact `u8` tag for [`VerifiedTribunalSprtMachine`].
    #[inline]
    #[must_use]
    pub const fn to_ballot_code(self) -> u8 {
        match self {
            Self::Indict => BALLOT_CHOICE_INDICT,
            Self::Exonerate => BALLOT_CHOICE_EXONERATE,
            Self::Abstain => BALLOT_CHOICE_ABSTAIN,
        }
    }

    /// Decode a compact `u8` tag from [`VerifiedTribunalSprtMachine`].
    #[inline]
    #[must_use]
    pub const fn from_ballot_code(code: u8) -> Option<Self> {
        match code {
            BALLOT_CHOICE_INDICT => Some(Self::Indict),
            BALLOT_CHOICE_EXONERATE => Some(Self::Exonerate),
            BALLOT_CHOICE_ABSTAIN => Some(Self::Abstain),
            _ => None,
        }
    }
}

/// Non-transferable orthogonal civic juror reputation updated via Correlated Agreement (`CA`)
/// and guarded by a rolling vote-diversity entropy floor (`0` financial tokens).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CivicEvaluatorStanding {
    pub standing_q16: u32,
    pub indict_votes: u32,
    pub exonerate_votes: u32,
    pub abstain_votes: u32,
}

impl Default for CivicEvaluatorStanding {
    fn default() -> Self {
        Self::new()
    }
}

impl CivicEvaluatorStanding {
    /// Construct a new evaluator record at neutral standing (`0.50` = `32_768` in `Q16`).
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            standing_q16: DEFAULT_CIVIC_STANDING_Q16,
            indict_votes: 0,
            exonerate_votes: 0,
            abstain_votes: 0,
        }
    }

    /// Construct an evaluator record with an explicit initial `Q16` standing (clamped to `[0, 65_536]`).
    #[inline]
    #[must_use]
    pub const fn with_initial_standing(standing_q16: u32) -> Self {
        let clamped = if standing_q16 > 65_536 { 65_536 } else { standing_q16 };
        Self {
            standing_q16: clamped,
            indict_votes: 0,
            exonerate_votes: 0,
            abstain_votes: 0,
        }
    }

    /// Total non-abstain votes cast by this evaluator.
    #[inline]
    #[must_use]
    pub const fn substantive_votes(&self) -> u32 {
        self.indict_votes.saturating_add(self.exonerate_votes)
    }

    /// Empirical marginal `Indict` rate `p_i` in `Q16` (`[0, 65_536]`; `32_768` when `0` votes cast).
    #[inline]
    #[must_use]
    pub const fn marginal_indict_prob_q16(&self) -> u32 {
        let total = (self.indict_votes as u64) + (self.exonerate_votes as u64);
        match ((self.indict_votes as u64) * 65_536u64).checked_div(total) {
            Some(q) => q as u32,
            None => 32_768,
        }
    }

    /// Return `true` iff this evaluator satisfies the rolling vote-diversity / entropy floor
    /// (`<= 85%` modal concentration once substantive votes `>= 6`).
    #[inline]
    #[must_use]
    pub const fn passes_entropy_floor(&self) -> bool {
        const {
            assert!(JUROR_ENTROPY_MIN_VOTES == 6);
            assert!(JUROR_MAX_MODE_SHARE_PCT == 85);
            assert!(ENTROPY_FLOOR_PENALTY_Q16 == 4_096);
        }
        passes_juror_entropy_floor_kernel(self.indict_votes, self.exonerate_votes)
    }

    /// Record a raw ballot choice into rolling history counters without updating `standing_q16`.
    pub const fn record_vote(&mut self, choice: TribunalVoteChoice) {
        match choice {
            TribunalVoteChoice::Indict => {
                self.indict_votes = self.indict_votes.saturating_add(1);
            }
            TribunalVoteChoice::Exonerate => {
                self.exonerate_votes = self.exonerate_votes.saturating_add(1);
            }
            TribunalVoteChoice::Abstain => {
                self.abstain_votes = self.abstain_votes.saturating_add(1);
            }
        }
    }

    /// Apply a `Q16` Correlated Agreement delta via [`update_civic_evaluator_standing_q16`].
    pub const fn apply_ca_delta(&mut self, ca_delta_q16: i32) -> u32 {
        let entropy_ok = self.passes_entropy_floor();
        self.standing_q16 =
            update_civic_evaluator_standing_q16(self.standing_q16, ca_delta_q16, entropy_ok);
        self.standing_q16
    }

    /// Record `my_choice`, compute pairwise Correlated Agreement against a peer with marginal
    /// `Indict` rate `peer_marginal_indict_q16`, update `standing_q16`, and return `ca_delta_q16`.
    pub fn evaluate_against_peer(
        &mut self,
        my_choice: TribunalVoteChoice,
        peer_choice: TribunalVoteChoice,
        peer_marginal_indict_q16: u32,
    ) -> i32 {
        self.record_vote(my_choice);
        if my_choice == TribunalVoteChoice::Abstain || peer_choice == TribunalVoteChoice::Abstain {
            return 0;
        }
        let my_p = self.marginal_indict_prob_q16();
        let agreed = my_choice == peer_choice;
        let delta = compute_ca_delta_q16(agreed, my_p, peer_marginal_indict_q16);
        let _ = self.apply_ca_delta(delta);
        delta
    }
}

/// Score an entire jury panel pairwise via Correlated Agreement (`CA`), updating every
/// substantive juror's [`CivicEvaluatorStanding`] and returning `(peer_id, mean_ca_delta_q16, new_standing_q16)`.
pub fn score_panel_correlated_agreement(
    panel: &mut [(PeerId, CivicEvaluatorStanding, TribunalVoteChoice)],
) -> Vec<(PeerId, i32, u32)> {
    panel
        .iter_mut()
        .for_each(|(_, standing, choice)| standing.record_vote(*choice));
    let marginals: Vec<u32> = panel
        .iter()
        .map(|(_, standing, _)| standing.marginal_indict_prob_q16())
        .collect();
    let choices: Vec<TribunalVoteChoice> = panel.iter().map(|(_, _, choice)| *choice).collect();
    panel
        .iter_mut()
        .enumerate()
        .map(|(i, (peer_id, standing, choice_i))| {
            if *choice_i == TribunalVoteChoice::Abstain {
                (*peer_id, 0, standing.standing_q16)
            } else {
                let (delta_sum, peer_count) = choices
                    .iter()
                    .copied()
                    .enumerate()
                    .filter(|&(j, choice_j)| i != j && choice_j != TribunalVoteChoice::Abstain)
                    .fold((0i64, 0i64), |(sum, cnt), (j, choice_j)| {
                        let delta = compute_ca_delta_q16(
                            *choice_i == choice_j,
                            marginals[i],
                            marginals[j],
                        );
                        (sum + i64::from(delta), cnt + 1)
                    });
                let mean_delta = delta_sum.checked_div(peer_count).unwrap_or(0) as i32;
                let updated = standing.apply_ca_delta(mean_delta);
                (*peer_id, mean_delta, updated)
            }
        })
        .collect()
}

// ============================================================================
// 3. 2D Fixed-Point Bridging Matrix Factorization (Community Notes & Tribunals)
// ============================================================================

/// Non-punitive Community Note rating (`ATTR_CONTEXT_NOTE_RATING`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CommunityNoteRating {
    Helpful,
    Somewhat,
    NotHelpful,
}

impl CommunityNoteRating {
    /// Convert this rating to its canonical signed `Q16` target (`+65_536`, `+16_384`, `-65_536`).
    #[inline]
    #[must_use]
    pub const fn to_q16(self) -> i32 {
        match self {
            Self::Helpful => NOTE_RATING_HELPFUL_Q16,
            Self::Somewhat => NOTE_RATING_SOMEWHAT_Q16,
            Self::NotHelpful => NOTE_RATING_NOT_HELPFUL_Q16,
        }
    }
}

/// Single cluster-tagged rating observation `(rater, cluster, item, rating_q16)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgingRatingObservation {
    pub rater_id: [u8; 32],
    pub rater_cluster_id: [u8; 32],
    pub item_id: [u8; 32],
    pub rating_q16: i32,
}

/// Hyperparameters for deterministic fixed-point 2D bridging matrix factorization.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgingMfConfig {
    pub epochs: u32,
    pub lr_q16: u32,
    pub intercept_reg_q16: u32,
    pub user_bias_reg_q16: u32,
    pub factor_reg_q16: u32,
    pub min_intercept_iota_q16: i32,
    pub max_abs_polarization_f_q16: i32,
}

impl Default for BridgingMfConfig {
    fn default() -> Self {
        Self {
            epochs: 40,
            lr_q16: 16_384,
            intercept_reg_q16: 3_277,
            user_bias_reg_q16: 26_214,
            factor_reg_q16: 3_277,
            min_intercept_iota_q16: DEFAULT_MIN_NOTE_INTERCEPT_Q16,
            max_abs_polarization_f_q16: DEFAULT_MAX_NOTE_POLARIZATION_Q16,
        }
    }
}

/// Solved 2D bridging factorization parameters and admission decision for one note/case.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgingItemEstimate {
    pub item_id: [u8; 32],
    pub intercept_iota_q16: i32,
    pub polarization_f_q16: i32,
    pub distinct_rater_clusters: u32,
    pub consensus_reached: bool,
}

/// Complete deterministic 2D bridging matrix factorization model output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgingMfSolution {
    pub global_mean_mu_q16: i32,
    pub user_biases_q16: BTreeMap<[u8; 32], i32>,
    pub user_factors_q16: BTreeMap<[u8; 32], i32>,
    pub items: BTreeMap<[u8; 32], BridgingItemEstimate>,
}

/// Solve deterministic fixed-point 2D bridging matrix factorization
/// `r_{ui} ~= mu + b_u + iota_i + p_u * f_i` with synchronous full-batch
/// cluster-balanced epoch updates and Verus-verified parameter clamping / consensus gating.
#[must_use]
pub fn solve_bridging_matrix_factorization(
    observations: &[BridgingRatingObservation],
    config: BridgingMfConfig,
) -> BridgingMfSolution {
    let mu_q16: i32 = 0;
    if observations.is_empty() {
        return BridgingMfSolution {
            global_mean_mu_q16: mu_q16,
            user_biases_q16: BTreeMap::new(),
            user_factors_q16: BTreeMap::new(),
            items: BTreeMap::new(),
        };
    }

    // Canonicalize observations by (item_id, rater_id) -> (cluster_id, clamped_rating_q16)
    type CanonicalObsMap = BTreeMap<([u8; 32], [u8; 32]), ([u8; 32], i32)>;
    type ItemClusterStatsMap = BTreeMap<[u8; 32], BTreeMap<[u8; 32], (i64, u32)>>;
    let mut canonical_obs: CanonicalObsMap = BTreeMap::new();
    let mut rater_cluster: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    for obs in observations {
        let clamped_r = clamp_mf_param_q16(i64::from(obs.rating_q16));
        canonical_obs.insert((obs.item_id, obs.rater_id), (obs.rater_cluster_id, clamped_r));
        rater_cluster.insert(obs.rater_id, obs.rater_cluster_id);
    }

    // Per-item cluster statistics: item_id -> cluster_id -> (sum_ratings, count)
    let mut item_cluster_stats: ItemClusterStatsMap = BTreeMap::new();
    for (&(item_id, _rater_id), &(cluster_id, rating_q16)) in &canonical_obs {
        let entry = item_cluster_stats
            .entry(item_id)
            .or_default()
            .entry(cluster_id)
            .or_insert((0, 0));
        entry.0 += i64::from(rating_q16);
        entry.1 += 1;
    }

    let mut item_intercepts: BTreeMap<[u8; 32], i32> = BTreeMap::new();
    let mut item_cluster_counts: BTreeMap<[u8; 32], u32> = BTreeMap::new();

    // Closed-form cluster-balanced initial intercept + locate max-spread item for symmetry breaking
    let mut anchor_item_and_spread: Option<([u8; 32], i64)> = None;
    for (&item_id, clusters) in &item_cluster_stats {
        let c_len = u32::try_from(clusters.len()).unwrap_or(u32::MAX);
        item_cluster_counts.insert(item_id, c_len);
        let (sum_cluster_means, min_mean, max_mean) = clusters.values().fold(
            (0i64, i64::MAX, i64::MIN),
            |(sum_m, lo, hi), &(sum_r, cnt)| {
                let mean = sum_r / i64::from(cnt.max(1));
                (sum_m + mean, lo.min(mean), hi.max(mean))
            },
        );
        let init_iota = clamp_mf_param_q16(sum_cluster_means / i64::from(c_len.max(1)));
        item_intercepts.insert(item_id, init_iota);
        let spread = if c_len >= 2 { max_mean - min_mean } else { 0 };
        match anchor_item_and_spread {
            None => anchor_item_and_spread = Some((item_id, spread)),
            Some((_, best_spread)) if spread > best_spread => {
                anchor_item_and_spread = Some((item_id, spread));
            }
            _ => {}
        }
    }

    // Deterministic centered cluster latent polarity initialization (breaks p_u = f_i = 0 saddle)
    let all_clusters: Vec<[u8; 32]> = rater_cluster
        .values()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cluster_seed_p: BTreeMap<[u8; 32], i32> =
        if let Some((anchor_item, spread)) = anchor_item_and_spread
            && spread > 0
            && let Some(anchor_clusters) = item_cluster_stats.get(&anchor_item)
        {
            let anchor_iota = i64::from(*item_intercepts.get(&anchor_item).unwrap_or(&0));
            let half_spread = (spread / 2).max(65_536);
            all_clusters
                .iter()
                .enumerate()
                .map(|(idx, &cid)| {
                    let p_init = if let Some(&(sum_r, cnt)) = anchor_clusters.get(&cid) {
                        let mean = sum_r / i64::from(cnt.max(1));
                        let scaled = ((mean - anchor_iota) * 65_536) / half_spread;
                        clamp_mf_param_q16(scaled.clamp(-65_536, 65_536))
                    } else if idx % 2 == 0 {
                        32_768
                    } else {
                        -32_768
                    };
                    (cid, p_init)
                })
                .collect()
        } else {
            all_clusters
                .iter()
                .enumerate()
                .map(|(idx, &cid)| {
                    let p_init = if all_clusters.len() < 2 {
                        0
                    } else if idx % 2 == 0 {
                        49_152
                    } else {
                        -49_152
                    };
                    (cid, p_init)
                })
                .collect()
        };

    let mut user_biases: BTreeMap<[u8; 32], i32> =
        rater_cluster.keys().map(|&rater_id| (rater_id, 0)).collect();
    let mut user_factors: BTreeMap<[u8; 32], i32> = rater_cluster
        .iter()
        .map(|(&rater_id, cid)| (rater_id, *cluster_seed_p.get(cid).unwrap_or(&0)))
        .collect();

    // Closed-form initial item polarization projection onto seeded p_u
    let mut item_factors: BTreeMap<[u8; 32], i32> = item_cluster_stats
        .iter()
        .map(|(&item_id, clusters)| {
            let iota = i64::from(*item_intercepts.get(&item_id).unwrap_or(&0));
            let (num_q16, den_q16) = clusters.iter().fold(
                (0i64, 65_536i64),
                |(num, den), (cid, &(sum_r, cnt))| {
                    let mean_r = sum_r / i64::from(cnt.max(1));
                    let p_c = i64::from(*cluster_seed_p.get(cid).unwrap_or(&0));
                    let resid = mean_r - iota;
                    (num + (resid * p_c) / 65_536, den + (p_c * p_c) / 65_536)
                },
            );
            (item_id, clamp_mf_param_q16((num_q16 * 65_536) / den_q16.max(1)))
        })
        .collect();

    // Synchronous full-batch cluster-balanced epoch updates (order-independent)
    let user_lr_q16 = (config.lr_q16 / 2).max(u32::from(config.lr_q16 > 0));
    for _epoch in 0..config.epochs {
        type ClusterGradMap = BTreeMap<[u8; 32], (i64, i64, i64)>;
        let (item_cluster_grads, rater_grads, cluster_p_grads) = canonical_obs.iter().fold(
            (
                BTreeMap::<[u8; 32], ClusterGradMap>::new(),
                BTreeMap::<[u8; 32], (i64, i64, i64)>::new(),
                BTreeMap::<[u8; 32], (i64, i64)>::new(),
            ),
            |(mut i_grads, mut u_grads, mut c_p_grads),
             (&(item_id, rater_id), &(cluster_id, rating_q16))| {
                let b_u = *user_biases.get(&rater_id).unwrap_or(&0);
                let p_u = *user_factors.get(&rater_id).unwrap_or(&0);
                let iota_i = *item_intercepts.get(&item_id).unwrap_or(&0);
                let f_i = *item_factors.get(&item_id).unwrap_or(&0);

                let pred = predict_bridging_rating_q16_kernel(mu_q16, b_u, iota_i, p_u, f_i);
                let err = i64::from(clamp_mf_param_q16(i64::from(rating_q16) - i64::from(pred)));
                let p_grad = (err * i64::from(f_i)) / 65_536;

                let c_acc = i_grads
                    .entry(item_id)
                    .or_default()
                    .entry(cluster_id)
                    .or_insert((0, 0, 0));
                c_acc.0 += err;
                c_acc.1 += (err * i64::from(p_u)) / 65_536;
                c_acc.2 += 1;

                let u_acc = u_grads.entry(rater_id).or_insert((0, 0, 0));
                u_acc.0 += err;
                u_acc.1 += p_grad;
                u_acc.2 += 1;

                let cp_acc = c_p_grads.entry(cluster_id).or_insert((0, 0));
                cp_acc.0 += p_grad;
                cp_acc.1 += 1;

                (i_grads, u_grads, c_p_grads)
            },
        );

        let next_items: Vec<([u8; 32], i32, i32)> = item_cluster_grads
            .iter()
            .map(|(&item_id, clusters)| {
                let c_count = (clusters.len().max(1)) as i64;
                let (sum_mean_iota, sum_mean_f) = clusters.values().fold(
                    (0i64, 0i64),
                    |(acc_i, acc_f), &(sum_err, sum_f_grad, cnt)| {
                        let denom = cnt.max(1);
                        (acc_i + sum_err / denom, acc_f + sum_f_grad / denom)
                    },
                );
                let mean_iota_grad = (sum_mean_iota / c_count) as i32;
                let mean_f_grad = (sum_mean_f / c_count) as i32;
                let iota_i = *item_intercepts.get(&item_id).unwrap_or(&0);
                let f_i = *item_factors.get(&item_id).unwrap_or(&0);
                let next_iota = mf_sgd_step_param_q16_kernel(
                    iota_i,
                    65_536,
                    mean_iota_grad,
                    config.lr_q16,
                    config.intercept_reg_q16,
                );
                let next_f = mf_sgd_step_param_q16_kernel(
                    f_i,
                    65_536,
                    mean_f_grad,
                    config.lr_q16,
                    config.factor_reg_q16,
                );
                (item_id, next_iota, next_f)
            })
            .collect();

        let next_users: Vec<([u8; 32], i32, i32)> = rater_grads
            .iter()
            .map(|(&rater_id, &(sum_err, sum_p_grad, cnt))| {
                let denom = cnt.max(1);
                let mean_b_grad = (sum_err / denom) as i32;
                let mean_p_grad = if cnt >= 2 {
                    (sum_p_grad / denom) as i32
                } else if let Some(cid) = rater_cluster.get(&rater_id)
                    && let Some(&(c_sum_p, c_cnt)) = cluster_p_grads.get(cid)
                {
                    (c_sum_p / c_cnt.max(1)) as i32
                } else {
                    (sum_p_grad / denom) as i32
                };
                let b_u = *user_biases.get(&rater_id).unwrap_or(&0);
                let p_u = *user_factors.get(&rater_id).unwrap_or(&0);
                let next_b = mf_sgd_step_param_q16_kernel(
                    b_u,
                    65_536,
                    mean_b_grad,
                    user_lr_q16,
                    config.user_bias_reg_q16,
                );
                let next_p = mf_sgd_step_param_q16_kernel(
                    p_u,
                    65_536,
                    mean_p_grad,
                    user_lr_q16,
                    config.factor_reg_q16,
                );
                (rater_id, next_b, next_p)
            })
            .collect();

        next_items.into_iter().for_each(|(item_id, ni, nf)| {
            item_intercepts.insert(item_id, ni);
            item_factors.insert(item_id, nf);
        });
        next_users.into_iter().for_each(|(rater_id, nb, np)| {
            user_biases.insert(rater_id, nb);
            user_factors.insert(rater_id, np);
        });
    }

    let items = item_cluster_counts
        .iter()
        .map(|(&item_id, &distinct_clusters)| {
            let intercept_iota_q16 = *item_intercepts.get(&item_id).unwrap_or(&0);
            let polarization_f_q16 = *item_factors.get(&item_id).unwrap_or(&0);
            let consensus_reached = is_bridging_consensus_reached_kernel(
                intercept_iota_q16,
                polarization_f_q16,
                config.min_intercept_iota_q16,
                config.max_abs_polarization_f_q16,
                distinct_clusters,
            );
            (
                item_id,
                BridgingItemEstimate {
                    item_id,
                    intercept_iota_q16,
                    polarization_f_q16,
                    distinct_rater_clusters: distinct_clusters,
                    consensus_reached,
                },
            )
        })
        .collect();

    BridgingMfSolution {
        global_mean_mu_q16: mu_q16,
        user_biases_q16: user_biases,
        user_factors_q16: user_factors,
        items,
    }
}

// ============================================================================
// 4. Symmetric Wald SPRT Sequential Panel (J_0 = 7 -> J_1 = 15 -> J_2 = 23)
// ============================================================================

/// Outcome of evaluating a symmetric Wald `SPRT` blind tribunal panel (`0` appeals).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SprtVerdict {
    Exonerate,
    ExpandPanel { next_target_jurors: u8 },
    Indict,
}

impl SprtVerdict {
    /// Decode a compact `u8` tag returned by [`evaluate_wald_sprt_kernel`].
    #[inline]
    #[must_use]
    pub const fn from_kernel_tag(tag: u8) -> Self {
        const {
            assert!(SPRT_TAG_EXPAND_7 == 4);
        }
        match tag {
            SPRT_TAG_EXONERATE => Self::Exonerate,
            SPRT_TAG_EXPAND_15 => Self::ExpandPanel {
                next_target_jurors: SPRT_SECOND_PANEL_SIZE,
            },
            SPRT_TAG_INDICT => Self::Indict,
            SPRT_TAG_EXPAND_23 => Self::ExpandPanel {
                next_target_jurors: SPRT_MAX_PANEL_SIZE,
            },
            _ => Self::ExpandPanel {
                next_target_jurors: SPRT_INITIAL_PANEL_SIZE,
            },
        }
    }
}

/// Evaluate the Verus-verified symmetric Wald `SPRT` sequential panel decision rule.
#[inline]
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_wald_sprt(
    panel_votes_cast: u8,
    llr_q16: i32,
    bound_a_q16: i32,
    bound_b_q16: i32,
    bridging_iota_q16: i32,
    polarization_f_q16: i32,
    min_bridge_iota_q16: i32,
    max_abs_f_q16: i32,
    distinct_clusters: u32,
) -> SprtVerdict {
    SprtVerdict::from_kernel_tag(evaluate_wald_sprt_kernel(
        panel_votes_cast,
        llr_q16,
        bound_a_q16,
        bound_b_q16,
        bridging_iota_q16,
        polarization_f_q16,
        min_bridge_iota_q16,
        max_abs_f_q16,
        distinct_clusters,
    ))
}

/// Individual juror ballot submitted to a Wald `SPRT` sequential panel.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SprtJurorBallot {
    pub juror_id: [u8; 32],
    pub cluster_id: [u8; 32],
    pub ca_standing_q16: u32,
    pub choice: TribunalVoteChoice,
}

/// Full diagnostic & verdict output of [`evaluate_wald_sprt_panel`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SprtPanelEvaluation {
    pub votes_cast: u8,
    pub llr_q16: i32,
    pub bridging_iota_q16: i32,
    pub polarization_f_q16: i32,
    pub distinct_clusters: u32,
    pub verdict: SprtVerdict,
}

/// Compute CA-weighted log-likelihood ratio `Lambda` and 2D cross-cluster bridging intercept
/// `iota_c` over `ballots`, returning the symmetric Wald `SPRT` panel decision.
#[must_use]
pub fn evaluate_wald_sprt_panel(
    ballots: &[SprtJurorBallot],
    bound_a_q16: i32,
    bound_b_q16: i32,
    min_bridge_iota_q16: i32,
) -> SprtPanelEvaluation {
    let votes_cast = u8::try_from(ballots.len()).unwrap_or(u8::MAX);
    let sprt_case_item_id = [0u8; 32];
    let (llr_acc, mf_obs) = ballots.iter().fold(
        (0i64, Vec::with_capacity(ballots.len())),
        |(llr, mut obs), b| {
            let step = (i64::from(b.ca_standing_q16.min(65_536))
                * i64::from(SPRT_LOG_ODDS_UNIT_Q16))
                / 65_536;
            match b.choice {
                TribunalVoteChoice::Indict => {
                    obs.push(BridgingRatingObservation {
                        rater_id: b.juror_id,
                        rater_cluster_id: b.cluster_id,
                        item_id: sprt_case_item_id,
                        rating_q16: NOTE_RATING_HELPFUL_Q16,
                    });
                    (llr + step, obs)
                }
                TribunalVoteChoice::Exonerate => {
                    obs.push(BridgingRatingObservation {
                        rater_id: b.juror_id,
                        rater_cluster_id: b.cluster_id,
                        item_id: sprt_case_item_id,
                        rating_q16: NOTE_RATING_NOT_HELPFUL_Q16,
                    });
                    (llr - step, obs)
                }
                TribunalVoteChoice::Abstain => (llr, obs),
            }
        },
    );
    let llr_q16 = llr_acc.clamp(i64::from(i32::MIN) + 1, i64::from(i32::MAX)) as i32;
    let mf_sol = solve_bridging_matrix_factorization(
        &mf_obs,
        BridgingMfConfig {
            min_intercept_iota_q16: min_bridge_iota_q16,
            max_abs_polarization_f_q16: DEFAULT_MAX_NOTE_POLARIZATION_Q16,
            ..BridgingMfConfig::default()
        },
    );
    let (bridging_iota_q16, polarization_f_q16, distinct_clusters) =
        if let Some(est) = mf_sol.items.get(&sprt_case_item_id) {
            let effective_iota = if est.distinct_rater_clusters < MIN_BRIDGING_CLUSTERS {
                MF_PARAM_MIN_Q16
            } else {
                est.intercept_iota_q16
            };
            (
                effective_iota,
                est.polarization_f_q16,
                est.distinct_rater_clusters,
            )
        } else {
            (MF_PARAM_MIN_Q16, 0, 0)
        };

    let verdict = evaluate_wald_sprt(
        votes_cast,
        llr_q16,
        bound_a_q16,
        bound_b_q16,
        bridging_iota_q16,
        polarization_f_q16,
        min_bridge_iota_q16,
        DEFAULT_MAX_NOTE_POLARIZATION_Q16,
        distinct_clusters,
    );
    SprtPanelEvaluation {
        votes_cast,
        llr_q16,
        bridging_iota_q16,
        polarization_f_q16,
        distinct_clusters,
        verdict,
    }
}

// ============================================================================
// 5. Two-Axis Adaptive Interval Sentencing & Bifurcated Recidivism
// ============================================================================

/// Reach restriction axis of two-axis tribunal sentencing (`Duration × Reach Tier`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReachTier {
    /// Cuts `RING_PUBLIC`, `RING_FOAF`, `Local` board authoring, and stranger `AirShare`;
    /// preserves existing `Friends`, `1:1` DMs, and private `Groups`.
    Tier1CommonsQuarantine = 1,
    /// Cuts Tier 1 plus revokes `CAP_RESHARE` / `CAP_INTRODUCE`, evicts from `MemberVouched`
    /// Groups, and halts third-party blind custody pinning.
    Tier2SocialFreeze = 2,
    /// Full `revoked_root_ids` network tombstone + DAMP loyalty slashing on the voucher chain.
    Tier3NetworkTombstone = 3,
}

impl ReachTier {
    /// Numeric tier code (`1`, `2`, or `3`).
    #[inline]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Phase-2 history-informed two-axis sentence ballot cast by an indicting juror.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurorSentenceBallot {
    pub ca_weight_q16: u32,
    pub min_log_duration_q16: u32,
    pub max_log_duration_q16: u32,
    pub reach_tier: ReachTier,
}

/// Finalized two-axis sentence computed by [`solve_adaptive_sentence`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedSentence {
    pub log_duration_q16: u32,
    pub reach_tier: ReachTier,
    pub gamma_q16: u32,
    pub is_permanent: bool,
    pub too_harsh_q16: u32,
    pub too_lenient_q16: u32,
}

/// Signed finalized indictment certificate forming the respondent's bifurcated recidivism record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndictmentCert {
    pub case_id: [u8; 32],
    pub accused_peer_id: PeerId,
    pub category_code: u16,
    pub verdict_hlc_ms: u64,
    pub reach_tier: ReachTier,
    pub log_duration_q16: u32,
    pub verified_excerpt_digests: Vec<[u8; 32]>,
    pub withheld_nullifier_digests: Vec<[u8; 32]>,
    pub distinct_indicting_clusters: u32,
}

impl IndictmentCert {
    /// Compute the canonical BLAKE3 digest of this [`IndictmentCert`] for
    /// [`SlashSemilatticeLedger`] deduplication and quiescent zero-delta absorption.
    #[must_use]
    pub fn canonical_slash_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("mycelium-slash-tier3-indictment-v1");
        h.update(&self.case_id);
        h.update(&self.accused_peer_id.0);
        h.update(&self.category_code.to_le_bytes());
        h.update(&self.verdict_hlc_ms.to_le_bytes());
        h.update(&[self.reach_tier.code()]);
        h.update(&self.log_duration_q16.to_le_bytes());
        h.update(&self.distinct_indicting_clusters.to_le_bytes());
        for d in &self.verified_excerpt_digests {
            h.update(d);
        }
        for d in &self.withheld_nullifier_digests {
            h.update(d);
        }
        *h.finalize().as_bytes()
    }
}

impl SlashSemilatticeLedger {
    /// Absorb a finalized Tier-3 [`IndictmentCert`] into the join-semilattice and `engine`,
    /// emitting `0` gossip permits on duplicate re-ingestion (**Quiescent Zero-Delta Absorption**).
    pub fn ingest_tier3_indictment(
        &mut self,
        engine: &mut EigenTrustEngine,
        cert: &IndictmentCert,
        voucher_chain: &[PeerId],
    ) -> (usize, SlashIngestOutcome) {
        if cert.reach_tier != ReachTier::Tier3NetworkTombstone
            || cert.accused_peer_id == engine.local_peer()
        {
            return (
                0,
                SlashIngestOutcome {
                    newly_excised_peer: false,
                    lattice_advanced: false,
                    gossip_permits: 0,
                },
            );
        }
        let digest = cert.canonical_slash_digest();
        let step = self.ingest_tier3_indictment_digest_step(digest, cert.accused_peer_id);
        if step.gossip_permits == 0 {
            return (0, step);
        }
        let slashed = engine.apply_tier3_indictment_slash(cert.accused_peer_id, voucher_chain);
        (slashed, step)
    }
}

/// Evaluate `ballots` via [`evaluate_wald_sprt_panel`] and drive [`VerifiedTribunalSprtMachine`]
/// (`7 -> 15 -> 23` expansion with absorbing `Exonerated | Indicted` terminal verdict).
pub fn step_tribunal_sprt_machine_with_panel(
    machine: &mut VerifiedTribunalSprtMachine,
    ballots: &[SprtJurorBallot],
    bound_a_q16: i32,
    bound_b_q16: i32,
    min_bridge_iota_q16: i32,
) -> (SprtPanelEvaluation, TribunalSprtStepOutcome) {
    let eval = evaluate_wald_sprt_panel(ballots, bound_a_q16, bound_b_q16, min_bridge_iota_q16);
    let step = machine.step_evaluate_sprt_panel(
        eval.votes_cast,
        eval.llr_q16,
        bound_a_q16,
        bound_b_q16,
        eval.bridging_iota_q16,
        eval.polarization_f_q16,
        min_bridge_iota_q16,
        DEFAULT_MAX_NOTE_POLARIZATION_Q16,
        eval.distinct_clusters,
    );
    (eval, step)
}

/// Compact Phase-2 recidivism chain unlocked only after a juror commits an `Indict` fact vote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorIndictmentSummary {
    pub accused_peer_id: PeerId,
    pub certs: Vec<IndictmentCert>,
}

impl PriorIndictmentSummary {
    /// Count active prior strikes at `now_ms` (expiring Tier-1 offenses after `180 days`,
    /// keeping Tier-2 and Tier-3 indictments non-expiring).
    #[must_use]
    pub fn effective_prior_strike_count(&self, now_ms: u64) -> u32 {
        effective_prior_strike_count(&self.certs, now_ms)
    }
}

/// Count active prior strikes across `certs` at `now_ms` via [`prior_strike_counts_as_active_kernel`].
#[must_use]
pub fn effective_prior_strike_count(certs: &[IndictmentCert], now_ms: u64) -> u32 {
    certs.iter().fold(0u32, |acc, cert| {
        if prior_strike_counts_as_active_kernel(cert.reach_tier.code(), cert.verdict_hlc_ms, now_ms)
        {
            acc.saturating_add(1)
        } else {
            acc
        }
    })
}

/// Solve the Two-Axis Adaptive Interval Sentence (`TooHarsh` vs `TooLenient` crossing with
/// `33%` outlier immunity, `gamma(k)` recidivism quantile shift, and `>= 2/3` cross-cluster
/// supermajority gating on `LOG_DURATION_ETERNITY_Q16` / `Tier3NetworkTombstone`).
#[must_use]
pub fn solve_adaptive_sentence(
    ballots: &[JurorSentenceBallot],
    prior_indictments_k: u32,
    distinct_indicting_clusters: u32,
) -> FinalizedSentence {
    let gamma_q16 = compute_recidivism_gamma_q16(prior_indictments_k);
    if ballots.is_empty() {
        return FinalizedSentence {
            log_duration_q16: LOG_DURATION_ZERO_Q16,
            reach_tier: ReachTier::Tier1CommonsQuarantine,
            gamma_q16,
            is_permanent: false,
            too_harsh_q16: 0,
            too_lenient_q16: 0,
        };
    }

    // Normalize CA weights to sum exactly to Q16_ONE (65_536)
    let raw_sum: u128 = ballots.iter().map(|b| u128::from(b.ca_weight_q16)).sum();
    let norm_weights: Vec<u32> = if raw_sum == 0 {
        let n = ballots.len() as u32;
        let base = 65_536u32 / n;
        let rem = 65_536u32 - base * n;
        (0..ballots.len())
            .map(|idx| base + u32::from((idx as u32) < rem))
            .collect()
    } else {
        let base_weights: Vec<u32> = ballots
            .iter()
            .map(|b| {
                (u128::from(b.ca_weight_q16) * 65_536u128)
                    .checked_div(raw_sum)
                    .unwrap_or(0) as u32
            })
            .collect();
        let allocated: u32 = base_weights.iter().copied().sum();
        let rem = 65_536u32.saturating_sub(allocated);
        ballots
            .iter()
            .zip(base_weights)
            .fold(
                (Vec::with_capacity(ballots.len()), rem),
                |(mut out, rem_left), (b, w)| {
                    if rem_left > 0 && b.ca_weight_q16 > 0 {
                        out.push(w + 1);
                        (out, rem_left - 1)
                    } else {
                        out.push(w);
                        (out, rem_left)
                    }
                },
            )
            .0
    };

    let effective_raw_sum: u128 = if raw_sum == 0 {
        ballots.len() as u128
    } else {
        raw_sum
    };
    let mut raw_tier1_sum: u128 = 0;
    let mut raw_tier2_sum: u128 = 0;
    let mut raw_tier3_sum: u128 = 0;
    let mut raw_joint_perm_tier3_sum: u128 = 0;
    for b in ballots {
        let bw = if raw_sum == 0 {
            1u128
        } else {
            u128::from(b.ca_weight_q16)
        };
        let hi = b.min_log_duration_q16.max(b.max_log_duration_q16);
        match b.reach_tier {
            ReachTier::Tier1CommonsQuarantine => raw_tier1_sum += bw,
            ReachTier::Tier2SocialFreeze => raw_tier2_sum += bw,
            ReachTier::Tier3NetworkTombstone => {
                raw_tier3_sum += bw;
                if hi == LOG_DURATION_ETERNITY_Q16 {
                    raw_joint_perm_tier3_sum += bw;
                }
            }
        }
    }

    let intervals: Vec<(u32, u32, u32, ReachTier)> = ballots
        .iter()
        .zip(norm_weights.iter().copied())
        .map(|(b, w)| {
            let lo = b.min_log_duration_q16.min(b.max_log_duration_q16);
            let hi = b.min_log_duration_q16.max(b.max_log_duration_q16);
            (lo, hi, w, b.reach_tier)
        })
        .collect();

    let mut joint_perm_tier3_w: u32 = 0;
    let mut tier1_w: u32 = 0;
    let mut tier2_w: u32 = 0;
    let mut tier3_w: u32 = 0;
    let mut has_eternity_endpoint = false;
    let mut finite_pts: Vec<u32> = Vec::with_capacity(1 + intervals.len() * 2);
    finite_pts.push(LOG_DURATION_ZERO_Q16);

    for &(lo, hi, w, tier) in &intervals {
        if lo < LOG_DURATION_ETERNITY_Q16 {
            finite_pts.push(lo);
        } else {
            has_eternity_endpoint = true;
        }
        if hi < LOG_DURATION_ETERNITY_Q16 {
            finite_pts.push(hi);
        } else {
            has_eternity_endpoint = true;
            if tier == ReachTier::Tier3NetworkTombstone {
                joint_perm_tier3_w = joint_perm_tier3_w.saturating_add(w);
            }
        }
        match tier {
            ReachTier::Tier1CommonsQuarantine => tier1_w = tier1_w.saturating_add(w),
            ReachTier::Tier2SocialFreeze => tier2_w = tier2_w.saturating_add(w),
            ReachTier::Tier3NetworkTombstone => tier3_w = tier3_w.saturating_add(w),
        }
    }

    if has_eternity_endpoint {
        finite_pts.push(MAX_FINITE_LOG_DURATION_Q16);
    }
    finite_pts.sort_unstable();
    finite_pts.dedup();

    let exact_joint_perm_tier3_q16 = if raw_joint_perm_tier3_sum * 3 >= effective_raw_sum * 2 {
        joint_perm_tier3_w.max(PERMANENT_TIER3_SUPERMAJORITY_Q16)
    } else {
        joint_perm_tier3_w.min(PERMANENT_TIER3_SUPERMAJORITY_Q16 - 1)
    };
    let exact_tier3_q16 = if raw_tier3_sum * 3 >= effective_raw_sum * 2 {
        tier3_w.max(PERMANENT_TIER3_SUPERMAJORITY_Q16)
    } else {
        tier3_w.min(PERMANENT_TIER3_SUPERMAJORITY_Q16 - 1)
    };
    let permanent_tier3_ok = authorize_permanent_tier3_kernel(
        exact_joint_perm_tier3_q16,
        exact_tier3_q16,
        distinct_indicting_clusters,
    );
    let tier3_supermajority_ok = distinct_indicting_clusters >= MIN_BRIDGING_CLUSTERS
        && exact_tier3_q16 >= PERMANENT_TIER3_SUPERMAJORITY_Q16;

    // Candidate set: {0, finite L_i, finite U_i, pairwise midpoints} (+ sentinel eternity if authorized)
    let base_len = finite_pts.len();
    let mut candidates = finite_pts.clone();
    for i in 0..base_len {
        for j in (i + 1)..base_len {
            let mid = finite_pts[i] + (finite_pts[j] - finite_pts[i]) / 2;
            candidates.push(mid);
        }
    }
    if permanent_tier3_ok {
        candidates.push(LOG_DURATION_ETERNITY_Q16);
    }
    candidates.sort_unstable();
    candidates.dedup();

    let disagreement_at = |x: u32| -> (u32, u32) {
        intervals.iter().fold((0u32, 0u32), |(th, tl), &(lo, hi, w, _)| {
            let next_th = if hi < x { th.saturating_add(w) } else { th };
            let next_tl = if lo > x { tl.saturating_add(w) } else { tl };
            (next_th, next_tl)
        })
    };

    let admissible: Vec<(u32, u32, u32)> = candidates
        .into_iter()
        .filter_map(|x| {
            let (th, tl) = disagreement_at(x);
            if interval_point_admissible_kernel(th, tl, gamma_q16) {
                Some((x, th, tl))
            } else {
                None
            }
        })
        .collect();

    let &(x_sup, sup_th, sup_tl) = admissible
        .last()
        .unwrap_or(&(LOG_DURATION_ZERO_Q16, 0, 0));

    let log_duration_q16 = if x_sup == LOG_DURATION_ETERNITY_Q16 {
        LOG_DURATION_ETERNITY_Q16
    } else {
        // Locate the contiguous top plateau sharing (sup_th, sup_tl) and apply gamma(k) position
        let mut plateau_lo = x_sup;
        for &(x, th, tl) in admissible.iter().rev() {
            if th == sup_th && tl == sup_tl {
                plateau_lo = x;
            } else {
                break;
            }
        }
        consensus_band_position_q16_kernel(plateau_lo, x_sup, gamma_q16)
    };

    let (too_harsh_q16, too_lenient_q16) = disagreement_at(log_duration_q16);
    let is_permanent = log_duration_q16 == LOG_DURATION_ETERNITY_Q16 && permanent_tier3_ok;

    let tier1_strictly_below_gamma = tier1_w < gamma_q16
        && raw_tier1_sum * 65_536u128 < effective_raw_sum * u128::from(gamma_q16);
    let reach_tier = if is_permanent || tier3_supermajority_ok {
        ReachTier::Tier3NetworkTombstone
    } else if (raw_tier2_sum + raw_tier3_sum) > 0 && tier1_strictly_below_gamma {
        ReachTier::Tier2SocialFreeze
    } else {
        ReachTier::Tier1CommonsQuarantine
    };

    FinalizedSentence {
        log_duration_q16,
        reach_tier,
        gamma_q16,
        is_permanent,
        too_harsh_q16,
        too_lenient_q16,
    }
}

#[cfg(test)]
mod blind_tribunal_and_bridging_tests {
    use super::*;
    use crate::eigentrust::{EigenTrustEngine, Standing};
    use crate::scalar_core::{Q32_ONE, TAU_TRUSTED_Q32};

    fn test_peer(id: u8) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[0] = id;
        bytes[31] = id.wrapping_mul(17).wrapping_add(3);
        PeerId(bytes)
    }

    #[test]
    fn reblock_48h_cooldown_and_independent_report_cluster_gate() {
        // Never previously unblocked -> immediate block allowed
        assert!(authorize_reblock_cooldown(1_000, 0));
        assert_eq!(remaining_reblock_cooldown_ms(1_000, 0), 0);

        // Unblocked at t = 10_000_000 -> rapid unblock-reply-reblock inside 48h strictly rejected
        let unblocked_at = 10_000_000u64;
        assert!(!authorize_reblock_cooldown(unblocked_at, unblocked_at));
        assert_eq!(
            remaining_reblock_cooldown_ms(unblocked_at, unblocked_at),
            REBLOCK_COOLDOWN_MS
        );
        assert!(!authorize_reblock_cooldown(
            unblocked_at + REBLOCK_COOLDOWN_MS - 1,
            unblocked_at
        ));
        assert_eq!(
            remaining_reblock_cooldown_ms(unblocked_at + REBLOCK_COOLDOWN_MS - 1, unblocked_at),
            1
        );

        // Exact 48h boundary unlocks re-blocking
        assert!(authorize_reblock_cooldown(
            unblocked_at + REBLOCK_COOLDOWN_MS,
            unblocked_at
        ));
        assert_eq!(
            remaining_reblock_cooldown_ms(unblocked_at + REBLOCK_COOLDOWN_MS, unblocked_at),
            0
        );

        // Overflow safety near u64::MAX
        assert!(!authorize_reblock_cooldown(u64::MAX - 10, u64::MAX - 50));

        // 3-friend single-cluster clique cannot trigger a blind tribunal
        let clique_reports = [
            IndependentReportSignal {
                reporter_peer_id: test_peer(1),
                provenance_cluster_id: 10,
                min_social_distance_to_prior: 255,
            },
            IndependentReportSignal {
                reporter_peer_id: test_peer(2),
                provenance_cluster_id: 10,
                min_social_distance_to_prior: 1,
            },
            IndependentReportSignal {
                reporter_peer_id: test_peer(3),
                provenance_cluster_id: 11,
                min_social_distance_to_prior: 2, // d = 2 < 3 rejected
            },
        ];
        assert_eq!(count_independent_report_clusters(&clique_reports), 1);
        assert!(!qualifies_tribunal_independent_reports(&clique_reports));

        // 3 distinct graph-independent clusters with d >= 3 trigger tribunal
        let independent_reports = [
            IndependentReportSignal {
                reporter_peer_id: test_peer(1),
                provenance_cluster_id: 10,
                min_social_distance_to_prior: 255,
            },
            IndependentReportSignal {
                reporter_peer_id: test_peer(2),
                provenance_cluster_id: 20,
                min_social_distance_to_prior: 3,
            },
            IndependentReportSignal {
                reporter_peer_id: test_peer(3),
                provenance_cluster_id: 30,
                min_social_distance_to_prior: 4,
            },
        ];
        assert_eq!(count_independent_report_clusters(&independent_reports), 3);
        assert!(qualifies_tribunal_independent_reports(&independent_reports));
    }

    #[test]
    fn correlated_agreement_penalizes_button_slammers_and_rewards_discerning_jurors() {
        // Constant Indict slammer (p_i = 65_536) vs any peer distribution p_j achieves exact 0 expected CA
        for p_j in [0u32, 16_384, 32_768, 49_152, 65_536] {
            let d_agree = compute_ca_delta_q16(true, 65_536, p_j);
            let d_disagree = compute_ca_delta_q16(false, 65_536, p_j);
            let expected_scaled = i64::from(p_j) * i64::from(d_agree)
                + i64::from(65_536 - p_j) * i64::from(d_disagree);
            assert_eq!(expected_scaled, 0);
        }
        assert_eq!(compute_ca_delta_q16(true, 65_536, 65_536), 0);

        // Simulate 10 cases (5 guilty, 5 innocent) with 2 honest discerning jurors + 1 Indict button-slammer
        let mut slammer = CivicEvaluatorStanding::new();
        let mut honest_a = CivicEvaluatorStanding::new();
        let mut honest_b = CivicEvaluatorStanding::new();
        let initial = slammer.standing_q16;
        let mut cumulative_slammer_ca: i64 = 0;
        let mut cumulative_honest_ca: i64 = 0;

        for case_idx in 0..10 {
            let truth = if case_idx % 2 == 0 {
                TribunalVoteChoice::Indict
            } else {
                TribunalVoteChoice::Exonerate
            };
            let mut panel = [
                (test_peer(1), honest_a, truth),
                (test_peer(2), honest_b, truth),
                (test_peer(3), slammer, TribunalVoteChoice::Indict),
            ];
            let outcomes = score_panel_correlated_agreement(&mut panel);
            honest_a = panel[0].1;
            honest_b = panel[1].1;
            slammer = panel[2].1;
            cumulative_honest_ca += i64::from(outcomes[0].1);
            cumulative_slammer_ca += i64::from(outcomes[2].1);
            if case_idx % 2 == 1 {
                // Across every balanced (Indict, Exonerate) pair, button-slammer cumulative CA <= 0
                assert!(
                    cumulative_slammer_ca <= 0,
                    "button-slammer gained positive cumulative CA at case {case_idx}: {cumulative_slammer_ca}"
                );
            }
        }

        assert!(cumulative_slammer_ca <= 0);
        assert!(cumulative_honest_ca > 0);
        assert!(!slammer.passes_entropy_floor());
        assert!(honest_a.passes_entropy_floor());
        assert!(slammer.standing_q16 < initial);
        assert!(honest_a.standing_q16 > initial);
        assert_eq!(honest_a.standing_q16, honest_b.standing_q16);
    }

    fn id32(n: u32) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..4].copy_from_slice(&n.to_be_bytes());
        out[28..].copy_from_slice(&n.to_le_bytes());
        out
    }

    #[test]
    fn bridging_matrix_factorization_suppresses_partisan_dunks_and_surfaces_cross_cluster_note() {
        let mut obs = Vec::new();
        // Cluster 1: raters 1..=60 (10:1 larger brigading cluster); Cluster 2: raters 101..=106
        // Note 100: Partisan dunk loved by Cluster 1, hated by Cluster 2 -> high |f|, low iota -> SUPPRESSED
        for rater_id in 1..=60 {
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(1),
                item_id: id32(100),
                rating_q16: CommunityNoteRating::Helpful.to_q16(),
            });
        }
        for rater_id in 101..=106 {
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(2),
                item_id: id32(100),
                rating_q16: CommunityNoteRating::NotHelpful.to_q16(),
            });
        }

        // Note 200: Counter-partisan dunk hated by Cluster 1, loved by Cluster 2 -> SUPPRESSED
        for rater_id in 1..=60 {
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(1),
                item_id: id32(200),
                rating_q16: CommunityNoteRating::NotHelpful.to_q16(),
            });
        }
        for rater_id in 101..=106 {
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(2),
                item_id: id32(200),
                rating_q16: CommunityNoteRating::Helpful.to_q16(),
            });
        }

        // Note 300: Single-cluster pile-on (rated Helpful only by Cluster 1) -> SUPPRESSED
        for rater_id in 1..=60 {
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(1),
                item_id: id32(300),
                rating_q16: CommunityNoteRating::Helpful.to_q16(),
            });
        }

        // Note 400: Genuine clarifying context rated Helpful/Somewhat across BOTH clusters -> SURFACES!
        for rater_id in 1..=60 {
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(1),
                item_id: id32(400),
                rating_q16: CommunityNoteRating::Helpful.to_q16(),
            });
        }
        for rater_id in 101..=106 {
            let rating = if rater_id >= 105 {
                CommunityNoteRating::Somewhat
            } else {
                CommunityNoteRating::Helpful
            };
            obs.push(BridgingRatingObservation {
                rater_id: id32(rater_id),
                rater_cluster_id: id32(2),
                item_id: id32(400),
                rating_q16: rating.to_q16(),
            });
        }

        let sol = solve_bridging_matrix_factorization(&obs, BridgingMfConfig::default());
        let mut obs_reversed = obs.clone();
        obs_reversed.reverse();
        let sol_rev =
            solve_bridging_matrix_factorization(&obs_reversed, BridgingMfConfig::default());
        assert_eq!(sol, sol_rev, "synchronous full-batch MF must be order-independent");

        let partisan_a = sol.items[&id32(100)];
        let partisan_b = sol.items[&id32(200)];
        let single_cluster = sol.items[&id32(300)];
        let bridging = sol.items[&id32(400)];

        assert!(!partisan_a.consensus_reached);
        assert!(partisan_a.polarization_f_q16.abs() > DEFAULT_MAX_NOTE_POLARIZATION_Q16);
        assert!(!partisan_b.consensus_reached);
        assert!(partisan_b.polarization_f_q16.abs() > DEFAULT_MAX_NOTE_POLARIZATION_Q16);
        assert_eq!(single_cluster.distinct_rater_clusters, 1);
        assert!(!single_cluster.consensus_reached);

        assert_eq!(bridging.distinct_rater_clusters, 2);
        assert!(bridging.intercept_iota_q16 >= DEFAULT_MIN_NOTE_INTERCEPT_Q16);
        assert!(bridging.polarization_f_q16.abs() <= DEFAULT_MAX_NOTE_POLARIZATION_Q16);
        assert!(bridging.consensus_reached);
    }

    #[test]
    fn wald_sprt_fast_7_vote_verdicts_gray_zone_expansion_and_anti_echo_chamber() {
        let mk_ballot = |id: u32, cluster_id: u32, choice: TribunalVoteChoice| SprtJurorBallot {
            juror_id: id32(id),
            cluster_id: id32(cluster_id),
            ca_standing_q16: DEFAULT_CIVIC_STANDING_Q16,
            choice,
        };

        // 1. 7-vote clear exoneration (1 Indict, 6 Exonerate across 2 clusters) -> immediate Exonerate
        let clear_exon: Vec<_> = (0..7)
            .map(|i| {
                let choice = if i == 0 {
                    TribunalVoteChoice::Indict
                } else {
                    TribunalVoteChoice::Exonerate
                };
                mk_ballot(i, i % 2, choice)
            })
            .collect();
        let eval_exon = evaluate_wald_sprt_panel(
            &clear_exon,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert_eq!(eval_exon.verdict, SprtVerdict::Exonerate);

        // 2. 7-vote clear cross-cluster indictment (6 Indict, 1 Exonerate across 3 clusters) -> immediate Indict
        let clear_indict: Vec<_> = (0..7)
            .map(|i| {
                let choice = if i == 6 {
                    TribunalVoteChoice::Exonerate
                } else {
                    TribunalVoteChoice::Indict
                };
                mk_ballot(i, i % 3, choice)
            })
            .collect();
        let eval_indict = evaluate_wald_sprt_panel(
            &clear_indict,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert_eq!(eval_indict.verdict, SprtVerdict::Indict);

        // 3. 7-vote borderline 4-3 split -> expands to J_1 = 15
        let split_7: Vec<_> = (0..7)
            .map(|i| {
                let choice = if i < 4 {
                    TribunalVoteChoice::Indict
                } else {
                    TribunalVoteChoice::Exonerate
                };
                mk_ballot(i, i % 2, choice)
            })
            .collect();
        let eval_7 = evaluate_wald_sprt_panel(
            &split_7,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert_eq!(
            eval_7.verdict,
            SprtVerdict::ExpandPanel {
                next_target_jurors: 15
            }
        );

        // 4. 15-vote borderline 8-7 split -> expands to J_2 = 23
        let split_15: Vec<_> = (0..15)
            .map(|i| {
                let choice = if i < 8 {
                    TribunalVoteChoice::Indict
                } else {
                    TribunalVoteChoice::Exonerate
                };
                mk_ballot(i, i % 2, choice)
            })
            .collect();
        let eval_15 = evaluate_wald_sprt_panel(
            &split_15,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert_eq!(
            eval_15.verdict,
            SprtVerdict::ExpandPanel {
                next_target_jurors: 23
            }
        );

        // 5. 23-vote inconclusive 12-11 split -> terminates as Exonerate (presumption of innocence)
        let split_23: Vec<_> = (0..23)
            .map(|i| {
                let choice = if i < 12 {
                    TribunalVoteChoice::Indict
                } else {
                    TribunalVoteChoice::Exonerate
                };
                mk_ballot(i, i % 2, choice)
            })
            .collect();
        let eval_23 = evaluate_wald_sprt_panel(
            &split_23,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert_eq!(eval_23.verdict, SprtVerdict::Exonerate);

        // 6. Anti-echo-chamber guarantee: 20 jurors from Cluster 0 vote Indict while all 3 jurors
        //    from Cluster 1 vote Exonerate -> LLR >> +A, but bridging_iota < 0 -> EXONERATED!
        let echo_chamber_23: Vec<_> = (0..23)
            .map(|i| {
                if i < 20 {
                    mk_ballot(i, 0, TribunalVoteChoice::Indict)
                } else {
                    mk_ballot(i, 1, TribunalVoteChoice::Exonerate)
                }
            })
            .collect();
        let eval_echo = evaluate_wald_sprt_panel(
            &echo_chamber_23,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert!(eval_echo.llr_q16 >= DEFAULT_SPRT_BOUND_A_Q16);
        assert!(eval_echo.bridging_iota_q16 < DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16);
        assert_eq!(eval_echo.verdict, SprtVerdict::Exonerate);

        // 7. Anti-polarization guarantee: 2 clusters vote unanimously Indict (20 votes) while
        //    Cluster 2 votes unanimously Exonerate (3 votes) -> LLR >= +A AND bridging_iota >= min_iota,
        //    but |polarization_f_q16| > DEFAULT_MAX_NOTE_POLARIZATION_Q16 blocks Indict!
        let polarized_23: Vec<_> = (0..23)
            .map(|i| {
                if i < 10 {
                    mk_ballot(i, 0, TribunalVoteChoice::Indict)
                } else if i < 20 {
                    mk_ballot(i, 1, TribunalVoteChoice::Indict)
                } else {
                    mk_ballot(i, 2, TribunalVoteChoice::Exonerate)
                }
            })
            .collect();
        let eval_pol = evaluate_wald_sprt_panel(
            &polarized_23,
            DEFAULT_SPRT_BOUND_A_Q16,
            DEFAULT_SPRT_BOUND_B_Q16,
            DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        );
        assert!(eval_pol.llr_q16 >= DEFAULT_SPRT_BOUND_A_Q16);
        assert!(eval_pol.bridging_iota_q16 >= DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16);
        assert!(eval_pol.polarization_f_q16.abs() > DEFAULT_MAX_NOTE_POLARIZATION_Q16);
        assert_eq!(eval_pol.verdict, SprtVerdict::Exonerate);
    }

    #[test]
    fn adaptive_interval_sentencing_outlier_immunity_recidivism_shift_and_strike_decay() {
        // Exact spec scenario: 12 jurors vote [1d, 7d] + 4 outlier jurors (25%) vote [365d, inf]
        let mut ballots = Vec::new();
        for _ in 0..12 {
            ballots.push(JurorSentenceBallot {
                ca_weight_q16: DEFAULT_CIVIC_STANDING_Q16,
                min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                max_log_duration_q16: LOG_DURATION_7_DAYS_Q16,
                reach_tier: ReachTier::Tier1CommonsQuarantine,
            });
        }
        for _ in 0..4 {
            ballots.push(JurorSentenceBallot {
                ca_weight_q16: DEFAULT_CIVIC_STANDING_Q16,
                min_log_duration_q16: LOG_DURATION_365_DAYS_Q16,
                max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                reach_tier: ReachTier::Tier3NetworkTombstone,
            });
        }

        let s_k0 = solve_adaptive_sentence(&ballots, 0, 3);
        let s_k3 = solve_adaptive_sentence(&ballots, 3, 3);
        assert!(
            s_k0.log_duration_q16 >= LOG_DURATION_1_DAY_Q16
                && s_k0.log_duration_q16 <= LOG_DURATION_7_DAYS_Q16,
            "outlier immunity failed at k=0: {}",
            s_k0.log_duration_q16
        );
        assert!(
            s_k3.log_duration_q16 >= LOG_DURATION_1_DAY_Q16
                && s_k3.log_duration_q16 <= LOG_DURATION_7_DAYS_Q16,
            "outlier immunity failed at k=3: {}",
            s_k3.log_duration_q16
        );
        assert!(!s_k0.is_permanent);
        assert!(!s_k3.is_permanent);
        assert_eq!(s_k0.reach_tier, ReachTier::Tier1CommonsQuarantine);
        assert_eq!(s_k3.reach_tier, ReachTier::Tier1CommonsQuarantine);
        // k=0 lands at midpoint of [1d, 7d] while k=3 shifts monotonically toward the upper edge 7d!
        let expected_mid =
            LOG_DURATION_1_DAY_Q16 + (LOG_DURATION_7_DAYS_Q16 - LOG_DURATION_1_DAY_Q16) / 2;
        assert_eq!(s_k0.log_duration_q16, expected_mid);
        assert!(s_k3.log_duration_q16 > s_k0.log_duration_q16);

        // Pure consensus overlap band [1d, 30d] with 60% Tier 1 / 40% Tier 2:
        // k=0 -> midpoint & Tier 1; k=3 -> upper consensus edge & escalates to Tier 2!
        let mut overlap_ballots = Vec::new();
        for i in 0..10 {
            overlap_ballots.push(JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                max_log_duration_q16: LOG_DURATION_30_DAYS_Q16,
                reach_tier: if i < 6 {
                    ReachTier::Tier1CommonsQuarantine
                } else {
                    ReachTier::Tier2SocialFreeze
                },
            });
        }
        let ov_k0 = solve_adaptive_sentence(&overlap_ballots, 0, 2);
        let ov_k3 = solve_adaptive_sentence(&overlap_ballots, 3, 2);
        let ov_mid =
            LOG_DURATION_1_DAY_Q16 + (LOG_DURATION_30_DAYS_Q16 - LOG_DURATION_1_DAY_Q16) / 2;
        assert_eq!(ov_k0.log_duration_q16, ov_mid);
        assert_eq!(ov_k0.reach_tier, ReachTier::Tier1CommonsQuarantine);
        assert!(ov_k3.log_duration_q16 > ov_k0.log_duration_q16);
        assert_eq!(ov_k3.reach_tier, ReachTier::Tier2SocialFreeze);

        // Permanent Tier-3 requires BOTH >= 2/3 weight AND >= 2 clusters
        let perm_ballots: Vec<_> = (0..9)
            .map(|_| JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                reach_tier: ReachTier::Tier3NetworkTombstone,
            })
            .collect();
        let single_cluster_perm = solve_adaptive_sentence(&perm_ballots, 2, 1);
        assert!(!single_cluster_perm.is_permanent);
        assert!(single_cluster_perm.log_duration_q16 < LOG_DURATION_ETERNITY_Q16);
        assert_eq!(single_cluster_perm.reach_tier, ReachTier::Tier2SocialFreeze);

        let multi_cluster_perm = solve_adaptive_sentence(&perm_ballots, 2, 3);
        assert!(multi_cluster_perm.is_permanent);
        assert_eq!(
            multi_cluster_perm.log_duration_q16,
            LOG_DURATION_ETERNITY_Q16
        );
        assert_eq!(
            multi_cluster_perm.reach_tier,
            ReachTier::Tier3NetworkTombstone
        );

        // Split marginal votes (e.g. 1/3 joint [Eternity, Tier3] + 1/3 [Eternity, Tier1] + 1/3 [1d, Tier3])
        // have >= 2/3 marginal Eternity and >= 2/3 marginal Tier3, yet ONLY 1/3 joint (Eternity, Tier3)
        // and MUST NOT authorize permanent Tier-3!
        let mut split_marginal_ballots = Vec::new();
        for _ in 0..3 {
            split_marginal_ballots.push(JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                reach_tier: ReachTier::Tier3NetworkTombstone,
            });
            split_marginal_ballots.push(JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
                reach_tier: ReachTier::Tier1CommonsQuarantine,
            });
            split_marginal_ballots.push(JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                max_log_duration_q16: LOG_DURATION_7_DAYS_Q16,
                reach_tier: ReachTier::Tier3NetworkTombstone,
            });
        }
        let split_res = solve_adaptive_sentence(&split_marginal_ballots, 2, 3);
        assert!(
            !split_res.is_permanent,
            "split marginal (Eternity, Tier1) + (1d, Tier3) must never authorize permanent Tier-3"
        );
        assert!(split_res.log_duration_q16 < LOG_DURATION_ETERNITY_Q16);

        // Order-invariant 75% Tier-1 majority vs 25% Tier-2 minority when gamma = 0.75 (k >= 3):
        // Even if the 25% Tier-2 minority appears FIRST in the ballot vector (receiving Q16 remainder +1),
        // the 75% Tier-1 majority MUST NOT be overridden!
        let mut minority_first_ballots = Vec::new();
        for _ in 0..3 {
            minority_first_ballots.push(JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                max_log_duration_q16: LOG_DURATION_7_DAYS_Q16,
                reach_tier: ReachTier::Tier2SocialFreeze,
            });
        }
        for _ in 0..9 {
            minority_first_ballots.push(JurorSentenceBallot {
                ca_weight_q16: 65_536,
                min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                max_log_duration_q16: LOG_DURATION_7_DAYS_Q16,
                reach_tier: ReachTier::Tier1CommonsQuarantine,
            });
        }
        let minority_first_k3 = solve_adaptive_sentence(&minority_first_ballots, 3, 3);
        assert_eq!(
            minority_first_k3.reach_tier,
            ReachTier::Tier1CommonsQuarantine,
            "25% Tier-2 minority must never override 75% Tier-1 majority at gamma = 0.75"
        );

        // Tier-1 180-day strike decay vs non-expiring Tier-2/3 in PriorIndictmentSummary
        let summary = PriorIndictmentSummary {
            accused_peer_id: test_peer(99),
            certs: vec![
                IndictmentCert {
                    case_id: [1; 32],
                    accused_peer_id: test_peer(99),
                    category_code: 10,
                    verdict_hlc_ms: 1_000,
                    reach_tier: ReachTier::Tier1CommonsQuarantine,
                    log_duration_q16: LOG_DURATION_1_DAY_Q16,
                    verified_excerpt_digests: vec![[0xAA; 32]],
                    withheld_nullifier_digests: Vec::new(),
                    distinct_indicting_clusters: 3,
                },
                IndictmentCert {
                    case_id: [2; 32],
                    accused_peer_id: test_peer(99),
                    category_code: 20,
                    verdict_hlc_ms: 2_000,
                    reach_tier: ReachTier::Tier2SocialFreeze,
                    log_duration_q16: LOG_DURATION_30_DAYS_Q16,
                    verified_excerpt_digests: vec![[0xBB; 32]],
                    withheld_nullifier_digests: Vec::new(),
                    distinct_indicting_clusters: 3,
                },
            ],
        };
        assert_eq!(summary.effective_prior_strike_count(5_000), 2);
        assert_eq!(
            summary.effective_prior_strike_count(1_000 + TIER1_STRIKE_DECAY_WINDOW_MS + 1),
            1
        );
    }

    #[test]
    fn tier3_voucher_chain_slash_collapses_nazi_bar_clique_leader() {
        let local = test_peer(0);
        let anchor = test_peer(1);
        let honest_peer = test_peer(2);
        let clique_leader = test_peer(10);
        let hop1_recruiter = test_peer(11);
        let hop2_enabler = test_peer(12);
        let bad_recruit_1 = test_peer(21);
        let bad_recruit_2 = test_peer(22);
        let bad_recruit_3 = test_peer(23);

        let mut engine = EigenTrustEngine::new(local);
        for p in [
            anchor,
            honest_peer,
            clique_leader,
            hop1_recruiter,
            hop2_enabler,
            bad_recruit_1,
            bad_recruit_2,
            bad_recruit_3,
        ] {
            engine.upsert_peer(p, true).unwrap();
        }
        engine.set_pre_trusted_seeds(&[(anchor, Q32_ONE)]).unwrap();
        engine.record_work(anchor, honest_peer, 280_000).unwrap();
        engine.record_work(anchor, clique_leader, 260_000).unwrap();
        engine.record_work(anchor, hop1_recruiter, 60_000).unwrap();
        engine.record_work(anchor, hop2_enabler, 60_000).unwrap();
        engine.recompute().unwrap();

        // Initially clique_leader holds Standing::Good and qualifies for trusted relay
        assert_eq!(engine.standing(&clique_leader), Some(Standing::Good));
        assert!(engine.qualifies_for_trusted_relay(&clique_leader));
        let leader_initial_score = engine.score_q32(&clique_leader);

        // Local node cannot be marked bad even if targeted
        assert_eq!(engine.apply_tier3_indictment_slash(local, &[clique_leader]), 0);
        assert!(!engine.is_bad(&local));

        // Tombstone bad_recruit_1, 2, 3 who were vouched by [clique_leader (hop 0), hop1_recruiter (hop 1), hop2_enabler (hop 2)]
        for recruit in [bad_recruit_1, bad_recruit_2, bad_recruit_3] {
            let slashed = engine.apply_tier3_indictment_slash(
                recruit,
                &[clique_leader, hop1_recruiter, hop2_enabler],
            );
            assert_eq!(slashed, 3);
            assert_eq!(engine.standing(&recruit), Some(Standing::Bad));
            assert_eq!(engine.score_q32(&recruit), 0);
            assert_eq!(engine.total_mass_q32(), Q32_ONE);
        }

        // Direct voucher (hop 0: 260_000 -> 130_000 -> 65_000 -> 32_500) suffers sharper attenuation
        // than hop 1 (60_000 -> 45_000 -> 33_750 -> 25_312) and hop 2 (60_000 -> 52_500 -> 45_937 -> 40_194)
        assert_eq!(engine.work_kib(&anchor, &clique_leader), 32_500);
        assert!(
            engine.work_kib(&anchor, &hop1_recruiter) < engine.work_kib(&anchor, &hop2_enabler)
        );
        assert!(engine.score_q32(&clique_leader) < leader_initial_score / 4);
        assert!(engine.score_q32(&clique_leader) < u64::from(TAU_TRUSTED_Q32));
        assert_eq!(
            engine.standing(&clique_leader),
            Some(Standing::Probationary)
        );
        assert!(!engine.qualifies_for_trusted_relay(&clique_leader));
        assert_eq!(engine.standing(&honest_peer), Some(Standing::Good));
    }
}
