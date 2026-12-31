#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 3 Trust, Personalized Metabolic-Reserve `Q0.32` EigenTrust, and

pub mod damp;
pub mod error;
pub mod eigentrust;
pub mod scalar_core;
pub mod tribunal;
pub mod verified_trust;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use damp::{
    AnergyOutcome, BAO_CHUNK_GROUP_SIZE, BAO_MANIFEST_SIG_CTX, BAO_RECEIPT_SIG_CTX, DampCert,
    DampOutcome, MIN_CONSECUTIVE_AUDIT_EPOCHS, SYMBIOSOME_AUDIT_VRF_PREFIX,
    SYMBIOSOME_CONTRACT_SIG_CTX, SignedBaoManifest, SignedDeliveryReceipt,
    SlashSemilatticeLedger, bao_manifest_sign_bytes, bao_receipt_sign_bytes,
    symbiosome_audit_vrf_input, symbiosome_contract_sign_bytes,
};
pub use eigentrust::{EigenTrustEngine, EigenTrustPeerSnapshot, EigenTrustSnapshot, Standing};
pub use error::TrustError;
pub use scalar_core::{
    ALPHA_Q32, DUNBAR50_PER_EDGE_FLUX_Q32, EIGENTRUST_ITERATIONS,
    HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16, INTIMATE_DUNBAR50_DEGREE, MAX_NEIGHBORHOOD_PEERS,
    MBML_DEFECTOR_Q16, METABOLIC_SELF_RESERVE_KIB, ONE_MINUS_ALPHA_Q32, Q16_ONE, Q32_HALF,
    Q32_ONE, REVERSE_DOMINANCE_CAP_Q32, SPAM_HUB_PER_EDGE_FLUX_Q32, SPAM_INFLUENCER_HUB_DEGREE,
    TAU_MISSING_SELF_Q32, TAU_TRUSTED_Q32, WORK_HALF_LIFE_SECS,
    attenuate_unsolicited_work_kib_kernel, clamp_reverse_dominance, compute_metabolic_c_ij,
    decay_work_30d_halflife, eigentrust_step_csr, hyphal_conductance_q16, loyalty_slash_work,
    node_trust_cap, q32_mul_floor, uniform_per_edge_trust_flux_q32,
};
pub use verified_trust::{
    VerifiedEigenTrustMachine, VerifiedExcisionWitness, dual_plane_relay_conductance_q16,
};
pub use tribunal::{
    BALLOT_CHOICE_ABSTAIN, BALLOT_CHOICE_EXONERATE, BALLOT_CHOICE_INDICT, BALLOT_CHOICE_NONE,
    BridgingItemEstimate, BridgingMfConfig, BridgingMfSolution, BridgingRatingObservation,
    CivicEvaluatorStanding, CommunityNoteRating, DEFAULT_CIVIC_STANDING_Q16,
    DEFAULT_MAX_NOTE_POLARIZATION_Q16, DEFAULT_MIN_NOTE_INTERCEPT_Q16,
    DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16, DEFAULT_REPORTER_STANDING_Q16,
    DEFAULT_SPRT_BOUND_A_Q16, DEFAULT_SPRT_BOUND_B_Q16, ENTROPY_FLOOR_PENALTY_Q16,
    FALSE_REPORT_EXONERATION_SLASH_Q16, FinalizedSentence, GAMMA_MAX_Q16, GAMMA_MIN_Q16,
    GAMMA_STEP_PER_STRIKE_Q16, IndependentReportSignal, IndictmentCert, JUROR_ENTROPY_MIN_VOTES,
    JUROR_MAX_MODE_SHARE_PCT, JurorSentenceBallot, LOG_DURATION_1_DAY_Q16,
    LOG_DURATION_1_HOUR_Q16, LOG_DURATION_7_DAYS_Q16, LOG_DURATION_30_DAYS_Q16,
    LOG_DURATION_180_DAYS_Q16, LOG_DURATION_365_DAYS_Q16, LOG_DURATION_ETERNITY_Q16,
    LOG_DURATION_ZERO_Q16, MAX_FINITE_LOG_DURATION_Q16, MF_PARAM_MAX_Q16, MF_PARAM_MIN_Q16,
    MIN_BRIDGING_CLUSTERS, MIN_INDEPENDENT_REPORT_DISTANCE,
    MIN_REPORTER_TRIBUNAL_TRIGGER_STANDING_Q16, MIN_TRIBUNAL_INDEPENDENT_CLUSTERS,
    NOTE_RATING_HELPFUL_Q16, NOTE_RATING_NOT_HELPFUL_Q16, NOTE_RATING_SOMEWHAT_Q16,
    PERMANENT_TIER3_SUPERMAJORITY_Q16, PriorIndictmentSummary, REBLOCK_COOLDOWN_MS, ReachTier,
    SLASH_EVIDENCE_ALL_MASK, SLASH_EVIDENCE_DAMP_BAO, SLASH_EVIDENCE_DAMP_EQUIVOCATION,
    SLASH_EVIDENCE_DAMP_SYMBIOSOME, SLASH_EVIDENCE_NONE, SLASH_EVIDENCE_TIER3_INDICTMENT,
    SPRT_INITIAL_PANEL_SIZE, SPRT_LOG_ODDS_UNIT_Q16, SPRT_MAX_PANEL_SIZE, SPRT_SECOND_PANEL_SIZE,
    SPRT_TAG_EXONERATE, SPRT_TAG_EXPAND_7, SPRT_TAG_EXPAND_15, SPRT_TAG_EXPAND_23,
    SPRT_TAG_INDICT, SlashIngestOutcome, SprtJurorBallot, SprtPanelEvaluation, SprtVerdict,
    TIER1_STRIKE_DECAY_WINDOW_MS, TOO_HARSH_OUTLIER_CAP_Q16, TRIBUNAL_VERDICT_EXONERATED,
    TRIBUNAL_VERDICT_INDICTED, TRIBUNAL_VERDICT_PENDING, TribunalSprtStepOutcome,
    TribunalVoteChoice, UPHELD_REPORT_INDICTMENT_RECOVERY_Q16, VOUCHER_SLASH_HOP0_Q32,
    VOUCHER_SLASH_HOP1_Q32, VOUCHER_SLASH_HOP2_Q32, VerifiedSlashSemilattice,
    VerifiedTribunalSprtMachine, authorize_permanent_tier3_kernel, authorize_reblock_cooldown,
    authorize_reblock_cooldown_kernel, clamp_mf_param_q16, compute_ca_delta_q16,
    compute_recidivism_gamma_q16, consensus_band_position_q16_kernel,
    count_independent_report_clusters, effective_prior_strike_count, evaluate_wald_sprt,
    evaluate_wald_sprt_kernel, evaluate_wald_sprt_panel, interval_point_admissible_kernel,
    is_bridging_consensus_reached_kernel, mf_sgd_step_param_q16_kernel,
    passes_juror_entropy_floor_kernel, predict_bridging_rating_q16_kernel,
    prior_strike_counts_as_active_kernel, qualifies_tribunal_independent_reports,
    qualifies_tribunal_independent_reports_kernel, remaining_reblock_cooldown_ms,
    remaining_reblock_cooldown_ms_kernel, score_panel_correlated_agreement,
    solve_adaptive_sentence, solve_bridging_matrix_factorization,
    step_tribunal_sprt_machine_with_panel, update_civic_evaluator_standing_q16,
    voucher_chain_slash_factor_q32,
};

#[cfg(test)]
mod tests {
    use bao_tree::io::outboard::PostOrderMemOutboard;
    use bao_tree::io::sync::encode_ranges_validated;
    use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
    use mycelium_crypto::{
        ChainAction, EcvrfKeypair, PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId,
        substrate_for_suite,
    };
    use super::*;
    #[test]
    fn eigentrust_sybil_defense_anergy_and_mass_conservation_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let (local, anchor, anchor2, friend, unattested, sybil) =
            (PeerId([0; 32]), PeerId([1; 32]), PeerId([5; 32]), PeerId([2; 32]), PeerId([3; 32]), PeerId([4; 32]));
        let mut engine = EigenTrustEngine::new(local);
        for (p, att) in [(anchor, true), (anchor2, true), (friend, true), (unattested, false), (sybil, false)] {
            engine.upsert_peer(p, att).unwrap();
        }
        engine.set_uniform_pre_trusted(&[anchor, anchor2]).unwrap();
        engine.record_work(anchor, friend, 256 * 1024).unwrap();
        assert_eq!(engine.c_ij(&anchor, &friend), 3_435_973_836);
        engine.record_work(friend, sybil, 16).unwrap();
        engine.record_work(anchor2, unattested, 50_000_000).unwrap();
        let before = engine.work_kib(&anchor, &friend);
        assert_eq!(engine.process_unverified_accusation(sybil, friend, "spam"),
            AnergyOutcome::IgnoredNoProof { reporter: sybil, accused: friend }
        );
        assert_eq!(engine.work_kib(&anchor, &friend), before);
        let trace = engine.recompute_with_trace().unwrap();
        assert_eq!(trace.len(), EIGENTRUST_ITERATIONS);
        for vec_k in &trace {
            assert_eq!(vec_k.iter().sum::<u64>(), Q32_ONE);
            assert!(vec_k[4] <= TAU_MISSING_SELF_Q32 as u64);
        }
        assert!(engine.qualifies_for_trusted_relay(&friend));
        assert!(!engine.qualifies_for_trusted_relay(&unattested));
        assert_eq!(engine.transit_selection_weight(&friend), REVERSE_DOMINANCE_CAP_Q32);
        assert_eq!(
            uniform_per_edge_trust_flux_q32(INTIMATE_DUNBAR50_DEGREE),
            DUNBAR50_PER_EDGE_FLUX_Q32
        );
        assert_eq!(
            uniform_per_edge_trust_flux_q32(SPAM_INFLUENCER_HUB_DEGREE),
            SPAM_HUB_PER_EDGE_FLUX_Q32
        );
        assert_eq!(engine.uniform_outbound_flux_q32(&anchor), Q32_ONE);
        assert_eq!(hyphal_conductance_q16(1_024, 1_024), HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
        assert!(hyphal_conductance_q16(0, 5) < MBML_DEFECTOR_Q16);
        engine.record_work(local, friend, 4_096).unwrap();
        engine.record_work(friend, local, 4_096).unwrap();
        assert_eq!(engine.hyphal_reciprocity_conductance_q16(&friend), HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
        assert!(dual_plane_relay_conductance_q16(true, false, 0, Q16_ONE) <= 4_096);
        assert!(dual_plane_relay_conductance_q16(true, false, TAU_MISSING_SELF_Q32, 0) >= 39_321);
        assert_eq!(attenuate_unsolicited_work_kib_kernel(0, 0), 0);
        assert_eq!(attenuate_unsolicited_work_kib_kernel(1, 0), 1);
        assert_eq!(attenuate_unsolicited_work_kib_kernel(64, 0), 32);
        assert!(attenuate_unsolicited_work_kib_kernel(u64::MAX, 0) <= 64);
    }
    #[test]
    fn damp_certs_cbor_and_haidt_loyalty_slash_e2e() {
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (owner_vk, owner_sk) = sub.sig_keygen(&[0x11u8; 64]).unwrap();
        let (accused_vk, accused_sk) = sub.sig_keygen(&[0x22u8; 64]).unwrap();
        let accused = PeerId::from_device_vk(&accused_vk);
        let data: Vec<u8> = (0..40_960u32).map(|i| (i % 251) as u8).collect();
        let outboard = PostOrderMemOutboard::create(&data, BlockSize::from_chunk_log(4));
        let bao_root = *outboard.root.as_bytes();
        let owner_sig = sub.sig_sign(&owner_sk, &bao_manifest_sign_bytes(&bao_root, data.len() as u64), BAO_MANIFEST_SIG_CTX).unwrap();
        let mut encoded_slice = Vec::new();
        encode_ranges_validated(&data, &outboard, &ChunkRanges::from(ChunkNum(16)..ChunkNum(32)), &mut encoded_slice).unwrap();
        let mut bad_chunk = data[16_384..32_768].to_vec();
        bad_chunk[42] ^= 0xFF;
        let bad_hash = *blake3::hash(&bad_chunk).as_bytes();
        let accused_sig = sub.sig_sign(&accused_sk, &bao_receipt_sign_bytes(&bao_root, 1, &bad_hash), BAO_RECEIPT_SIG_CTX).unwrap();
        let bao_cert = DampCert::CorruptedBaoDelivery {
            accused_peer_id: accused,
            accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), accused_sig_vk: accused_vk.clone(),
            owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), owner_sig_vk: owner_vk.clone(),
            signed_bao_manifest: SignedBaoManifest { bao_root, total_len: data.len() as u64, owner_sig: owner_sig.clone() },
            signed_delivery_receipt: SignedDeliveryReceipt { bao_root, chunk_group_index: 1, delivered_chunk_blake3: bad_hash, accused_sig },
            delivered_chunk_bytes: bad_chunk,
            encoded_bao_slice_proof: encoded_slice,
        };
        let decoded_bao = DampCert::from_cbor(&bao_cert.to_cbor().unwrap()).unwrap();
        assert_eq!(decoded_bao.verify_damp_cert().unwrap(), accused);
        let mut engine = EigenTrustEngine::new(PeerId([0; 32]));
        let (anchor, sponsor) = (PeerId([1; 32]), PeerId([2; 32]));
        for p in [anchor, sponsor, accused] { engine.upsert_peer(p, true).unwrap(); }
        engine.set_pre_trusted_seeds(&[(anchor, Q32_ONE)]).unwrap();
        engine.record_work(anchor, sponsor, 100_000).unwrap();
        engine.record_work(sponsor, accused, 65_536).unwrap();
        engine.recompute().unwrap();
        let outcome = engine.apply_verified_damp_cert(&decoded_bao).unwrap();
        assert_eq!(outcome.accused, accused);
        assert_eq!(engine.standing(&accused), Some(Standing::Bad));
        assert_eq!(engine.score_q32(&accused), 0);
        assert_eq!(engine.work_kib(&anchor, &sponsor), 50_000);
        let mut l1 = SigchainLink { seq: 7, prev_hash: [0xAB; 32], timestamp: 1_750_000_000, suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), action: ChainAction::RejuvenateDevice { device_id: PeerId([5; 32]) }, root_sig: Vec::new(), device_cosig: None };
        l1.root_sig = sub.sig_sign(&accused_sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX).unwrap();
        let mut l2 = SigchainLink { seq: 7, prev_hash: [0xAB; 32], timestamp: 1_750_000_001, suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), action: ChainAction::RevokeDevice { device_id: PeerId([5; 32]), reason: "fork".into() }, root_sig: Vec::new(), device_cosig: None };
        l2.root_sig = sub.sig_sign(&accused_sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX).unwrap();
        let eq = DampCert::SigchainEquivocation { accused_peer_id: accused, signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), signer_vk: accused_vk.clone(), link_a: l1, link_b: l2 };
        assert_eq!(eq.verify_damp_cert().unwrap(), accused);
        let ecvrf = EcvrfKeypair::from_device_master_seed(&[0x66u8; 32]);
        let cid = [0x99u8; 32];
        let owner = PeerId::from_device_vk(&owner_vk);
        let cmsg = symbiosome_contract_sign_bytes(&cid, &owner, ecvrf.public_key(), &accused, 100, 200);
        let proofs: Vec<_> = (110u64..115).map(|e| (e, ecvrf.prove(&symbiosome_audit_vrf_input(e, &cid)).unwrap().0)).collect();
        let sym = DampCert::SymbiosomeDefault { contract_id: cid, owner_peer_id: owner, owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), owner_sig_vk: owner_vk, owner_ecvrf_vk: *ecvrf.public_key(),
            custodian_peer_id: accused, custodian_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), custodian_sig_vk: accused_vk,
            owner_contract_sig: sub.sig_sign(&owner_sk, &cmsg, SYMBIOSOME_CONTRACT_SIG_CTX).unwrap(),
            custodian_contract_sig: sub.sig_sign(&accused_sk, &cmsg, SYMBIOSOME_CONTRACT_SIG_CTX).unwrap(),
            start_epoch_h: 100, end_epoch_h: 200, consecutive_audit_proofs: proofs, };
        assert_eq!(sym.verify_damp_cert().unwrap(), accused);
    }
}
