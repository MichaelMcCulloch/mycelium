// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Seam & Scaling-Bound Suite for `mycelium-trust` (Layer 3).
//!
//! Covers:
//! - Personalized Metabolic-Reserve `Q0.32` EigenTrust fixed-point convergence and exact
//!   `Q32_ONE` mass conservation across all `K = 32` power iterations.
//! - Sybil collusion clique isolation: zero trust amplification without pre-trusted seed flow,
//!   `MissingSelf` ceiling (`TAU_MISSING_SELF_Q32`), and Gauss's Law hub dilution.
//! - Two-Signal Danger Model (`DampCert`) verification, Signal-1 immune anergy, Haidt loyalty
//!   sponsor slashing monotonicity, and permanent recovery barriers on `Standing::Bad`.
//! - `scalar_core` fixed-point overflow-freedom, Boltzmann attenuation, 30-day work half-life,
//!   and hyphal conductance bounds.

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::encode_ranges_validated;
use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
use mycelium_crypto::{
    ChainAction, EcvrfKeypair, PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId,
    substrate_for_suite,
};
use mycelium_trust::scalar_core::{boltzmann_attenuate_work, boltzmann_attenuation_q32};
use mycelium_trust::{
    ALPHA_Q32, AnergyOutcome, BAO_MANIFEST_SIG_CTX, BAO_RECEIPT_SIG_CTX, DUNBAR50_PER_EDGE_FLUX_Q32,
    DampCert, EIGENTRUST_ITERATIONS, EigenTrustEngine, HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16,
    INTIMATE_DUNBAR50_DEGREE, MAX_NEIGHBORHOOD_PEERS, MBML_DEFECTOR_Q16,
    METABOLIC_SELF_RESERVE_KIB, MIN_CONSECUTIVE_AUDIT_EPOCHS, ONE_MINUS_ALPHA_Q32, Q16_ONE,
    Q32_HALF, Q32_ONE, REVERSE_DOMINANCE_CAP_Q32, SPAM_HUB_PER_EDGE_FLUX_Q32,
    SPAM_INFLUENCER_HUB_DEGREE, SYMBIOSOME_CONTRACT_SIG_CTX, SignedBaoManifest,
    SignedDeliveryReceipt, Standing, TAU_MISSING_SELF_Q32, TAU_TRUSTED_Q32, TrustError,
    WORK_HALF_LIFE_SECS, bao_manifest_sign_bytes, bao_receipt_sign_bytes,
    clamp_reverse_dominance, compute_metabolic_c_ij, decay_work_30d_halflife,
    eigentrust_step_csr, hyphal_conductance_q16, loyalty_slash_work, node_trust_cap,
    q32_mul_floor, symbiosome_audit_vrf_input, symbiosome_contract_sign_bytes,
    uniform_per_edge_trust_flux_q32,
};

fn peer(tag: u16) -> PeerId {
    let mut b = [0u8; 32];
    b[0..2].copy_from_slice(&tag.to_be_bytes());
    b[31] = (tag as u8).wrapping_mul(13).wrapping_add(7);
    PeerId(b)
}

#[test]
fn eigentrust_fixed_point_convergence_and_mass_conservation() {
    let local = peer(0);
    let anchor_a = peer(1);
    let anchor_b = peer(2);
    let relay_1 = peer(3);
    let relay_2 = peer(4);
    let leaf_prob = peer(5);

    let mut engine = EigenTrustEngine::new(local);
    // Reject invalid seed configurations
    assert!(matches!(
        engine.set_pre_trusted_seeds(&[]),
        Err(TrustError::InvalidSeedVector(_))
    ));
    assert!(matches!(
        engine.set_pre_trusted_seeds(&[(local, Q32_ONE)]),
        Err(TrustError::InvalidSeedVector(_))
    ));
    assert!(matches!(
        engine.set_pre_trusted_seeds(&[(anchor_a, Q32_ONE)]),
        Err(TrustError::UnknownPeer(_))
    ));

    for p in [anchor_a, anchor_b, relay_1, relay_2, leaf_prob] {
        engine.upsert_peer(p, true).unwrap();
    }
    // Seed sum != Q32_ONE must fail
    assert!(matches!(
        engine.set_pre_trusted_seeds(&[(anchor_a, Q32_ONE - 1)]),
        Err(TrustError::InvalidSeedVector(_))
    ));
    // Duplicate seed rejected
    assert!(matches!(
        engine.set_uniform_pre_trusted(&[anchor_a, anchor_a]),
        Err(TrustError::InvalidSeedVector(_))
    ));

    engine.set_uniform_pre_trusted(&[anchor_a, anchor_b]).unwrap();
    engine.record_work(anchor_a, relay_1, 512 * 1024).unwrap();
    engine.record_work(anchor_b, relay_1, 512 * 1024).unwrap();
    engine.record_work(relay_1, relay_2, 256 * 1024).unwrap();
    engine.record_work(relay_2, leaf_prob, 1_024).unwrap();

    // Self-work is forbidden
    assert!(matches!(
        engine.record_work(anchor_a, anchor_a, 100),
        Err(TrustError::SelfWorkNotAllowed(_))
    ));

    let trace = engine.recompute_with_trace().unwrap();
    assert_eq!(trace.len(), EIGENTRUST_ITERATIONS);

    // Every single iteration conserves exact Q32_ONE mass
    for (k, row) in trace.iter().enumerate() {
        let sum: u64 = row.iter().sum();
        assert_eq!(sum, Q32_ONE, "mass drift at iteration {k}");
    }
    assert_eq!(engine.total_mass_q32(), Q32_ONE);
    assert!(engine.last_iteration_sums().iter().all(|&s| s == Q32_ONE));

    // Verify monotonic fixed-point contraction: L1 delta between late iterations is tiny
    let prev = &trace[EIGENTRUST_ITERATIONS - 2];
    let final_vec = &trace[EIGENTRUST_ITERATIONS - 1];
    let l1_delta: u64 = prev
        .iter()
        .zip(final_vec.iter())
        .map(|(&a, &b)| a.abs_diff(b))
        .sum();
    assert!(
        l1_delta <= 4_096,
        "EigenTrust failed to converge within 32 iterations: l1_delta={l1_delta}"
    );

    // Relay 1 receives direct anchor trust and qualifies; leaf_prob stays Probationary
    assert!(engine.score_q32(&relay_1) >= u64::from(TAU_TRUSTED_Q32));
    assert!(engine.qualifies_for_trusted_relay(&relay_1));
    assert_eq!(engine.standing(&relay_1), Some(Standing::Good));
    assert!(!engine.qualifies_for_trusted_relay(&leaf_prob));
    assert_eq!(engine.standing(&leaf_prob), Some(Standing::Probationary));
    assert_eq!(
        engine.transit_selection_weight(&relay_1),
        engine
            .score_q32(&relay_1)
            .min(u64::from(REVERSE_DOMINANCE_CAP_Q32)) as u32
    );
}

#[test]
fn sybil_collusion_clique_isolation_and_zero_amplification() {
    let local = peer(0);
    let anchor_1 = peer(1);
    let anchor_2 = peer(2);
    let honest_peer = peer(3);

    let mut engine = EigenTrustEngine::new(local);
    for p in [anchor_1, anchor_2, honest_peer] {
        engine.upsert_peer(p, true).unwrap();
    }
    engine.set_uniform_pre_trusted(&[anchor_1, anchor_2]).unwrap();
    engine.record_work(anchor_1, honest_peer, 1_000_000).unwrap();
    engine.record_work(anchor_2, honest_peer, 1_000_000).unwrap();

    // Create a 32-node Sybil collusion clique (16 attested, 16 unattested)
    let sybils: Vec<PeerId> = (100..132u16).map(peer).collect();
    for (idx, &s) in sybils.iter().enumerate() {
        engine.upsert_peer(s, idx < 16).unwrap();
    }
    // Sybils pump gigantic mutually-signed work edges (100 GiB-equiv each) in a dense ring/clique
    for i in 0..sybils.len() {
        for step in 1..=6 {
            let j = (i + step) % sybils.len();
            engine.record_work(sybils[i], sybils[j], 100_000_000).unwrap();
        }
    }

    // With ZERO incoming work from pre-trusted seeds/honest graph, the entire 32-node Sybil
    // clique must receive 0 (or zero amplification beyond rounding) trust mass!
    engine.recompute().unwrap();
    assert_eq!(engine.total_mass_q32(), Q32_ONE);
    let clique_mass_isolated: u64 = sybils.iter().map(|s| engine.score_q32(s)).sum();
    assert_eq!(
        clique_mass_isolated, 0,
        "isolated Sybil clique must receive zero trust mass"
    );
    for s in &sybils {
        assert!(!engine.qualifies_for_trusted_relay(s));
        assert_eq!(engine.transit_selection_weight(s), 0);
    }

    // Now test a boundary attack: an unattested Sybil receives a massive 100 GiB edge from anchor_2
    let unattested_sybil = sybils[20];
    engine.record_work(anchor_2, unattested_sybil, 100_000_000).unwrap();
    engine.recompute().unwrap();
    assert_eq!(engine.total_mass_q32(), Q32_ONE);
    assert_eq!(engine.standing(&unattested_sybil), Some(Standing::MissingSelf));
    assert!(engine.score_q32(&unattested_sybil) <= u64::from(TAU_MISSING_SELF_Q32));
    assert!(!engine.qualifies_for_trusted_relay(&unattested_sybil));

    // Even if an attested Sybil gets a tiny 1 KiB edge from honest_peer while pumping
    // internal edges, it cannot amplify trust above honest_peer or qualify for trusted relay
    let attested_sybil = sybils[0];
    engine.record_work(honest_peer, attested_sybil, 1).unwrap();
    engine.recompute().unwrap();
    assert!(!engine.qualifies_for_trusted_relay(&attested_sybil));
    assert!(engine.score_q32(&attested_sybil) < engine.score_q32(&honest_peer));

    // Gauss's Law outbound flux conservation across spam hub degrees
    assert_eq!(
        uniform_per_edge_trust_flux_q32(INTIMATE_DUNBAR50_DEGREE),
        DUNBAR50_PER_EDGE_FLUX_Q32
    );
    assert_eq!(
        uniform_per_edge_trust_flux_q32(SPAM_INFLUENCER_HUB_DEGREE),
        SPAM_HUB_PER_EDGE_FLUX_Q32
    );
    const {
        assert!(SPAM_HUB_PER_EDGE_FLUX_Q32 * SPAM_INFLUENCER_HUB_DEGREE <= Q32_ONE);
    }
}

#[test]
fn damp_slashing_monotonicity_anergy_and_recovery_barriers() {
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (owner_vk, owner_sk) = sub.sig_keygen(&[0x11; 64]).unwrap();
    let (accused_vk, accused_sk) = sub.sig_keygen(&[0x22; 64]).unwrap();
    let (sponsor_vk, _sponsor_sk) = sub.sig_keygen(&[0x33; 64]).unwrap();
    let owner = PeerId::from_device_vk(&owner_vk);
    let accused = PeerId::from_device_vk(&accused_vk);
    let sponsor = PeerId::from_device_vk(&sponsor_vk);
    let anchor = peer(1);
    let local = peer(0);

    // 1. Build a valid CorruptedBaoDelivery DampCert and verify tampering fails
    let data: Vec<u8> = (0..40_960u32).map(|i| (i % 251) as u8).collect();
    let outboard = PostOrderMemOutboard::create(&data, BlockSize::from_chunk_log(4));
    let bao_root = *outboard.root.as_bytes();
    let owner_sig = sub
        .sig_sign(
            &owner_sk,
            &bao_manifest_sign_bytes(&bao_root, data.len() as u64),
            BAO_MANIFEST_SIG_CTX,
        )
        .unwrap();
    let mut slice_proof = Vec::new();
    encode_ranges_validated(
        &data,
        &outboard,
        &ChunkRanges::from(ChunkNum(16)..ChunkNum(32)),
        &mut slice_proof,
    )
    .unwrap();

    // Honest chunk must NOT frame an honest peer
    let honest_chunk = data[16_384..32_768].to_vec();
    let honest_hash = *blake3::hash(&honest_chunk).as_bytes();
    let honest_receipt_sig = sub
        .sig_sign(
            &accused_sk,
            &bao_receipt_sign_bytes(&bao_root, 1, &honest_hash),
            BAO_RECEIPT_SIG_CTX,
        )
        .unwrap();
    let honest_frame_attempt = DampCert::CorruptedBaoDelivery {
        accused_peer_id: accused,
        accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        accused_sig_vk: accused_vk.clone(),
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        owner_sig_vk: owner_vk.clone(),
        signed_bao_manifest: SignedBaoManifest {
            bao_root,
            total_len: data.len() as u64,
            owner_sig: owner_sig.clone(),
        },
        signed_delivery_receipt: SignedDeliveryReceipt {
            bao_root,
            chunk_group_index: 1,
            delivered_chunk_blake3: honest_hash,
            accused_sig: honest_receipt_sig,
        },
        delivered_chunk_bytes: honest_chunk,
        encoded_bao_slice_proof: slice_proof.clone(),
    };
    assert!(matches!(
        honest_frame_attempt.verify_damp_cert(),
        Err(TrustError::InvalidDampCert(_))
    ));

    // Genuine corrupted chunk succeeds verification
    let mut bad_chunk = data[16_384..32_768].to_vec();
    bad_chunk[77] ^= 0x55;
    let bad_hash = *blake3::hash(&bad_chunk).as_bytes();
    let bad_receipt_sig = sub
        .sig_sign(
            &accused_sk,
            &bao_receipt_sign_bytes(&bao_root, 1, &bad_hash),
            BAO_RECEIPT_SIG_CTX,
        )
        .unwrap();
    let bao_cert = DampCert::CorruptedBaoDelivery {
        accused_peer_id: accused,
        accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        accused_sig_vk: accused_vk.clone(),
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        owner_sig_vk: owner_vk.clone(),
        signed_bao_manifest: SignedBaoManifest {
            bao_root,
            total_len: data.len() as u64,
            owner_sig,
        },
        signed_delivery_receipt: SignedDeliveryReceipt {
            bao_root,
            chunk_group_index: 1,
            delivered_chunk_blake3: bad_hash,
            accused_sig: bad_receipt_sig,
        },
        delivered_chunk_bytes: bad_chunk,
        encoded_bao_slice_proof: slice_proof,
    };
    let decoded_bao = DampCert::from_cbor(&bao_cert.to_cbor().unwrap()).unwrap();
    assert_eq!(decoded_bao.verify_damp_cert().unwrap(), accused);

    // 2. Test Signal-1 immune anergy vs Signal-2 DAMP excision & Haidt loyalty slashing
    let mut engine = EigenTrustEngine::new(local);
    for p in [anchor, sponsor, accused] {
        engine.upsert_peer(p, true).unwrap();
    }
    engine.set_pre_trusted_seeds(&[(anchor, Q32_ONE)]).unwrap();
    engine.record_work(anchor, sponsor, 120_000).unwrap();
    engine.record_work(sponsor, accused, 80_000).unwrap();
    engine.record_work(accused, anchor, 10_000).unwrap();
    engine.recompute().unwrap();
    let sponsor_work_before = engine.work_kib(&anchor, &sponsor);
    let accused_score_before = engine.score_q32(&accused);
    assert!(accused_score_before > 0);

    // Signal-1 unverified accusation leaves everything untouched
    assert_eq!(
        engine.process_unverified_accusation(anchor, accused, "suspected"),
        AnergyOutcome::IgnoredNoProof {
            reporter: anchor,
            accused
        }
    );
    assert_eq!(engine.work_kib(&anchor, &sponsor), sponsor_work_before);
    assert_eq!(engine.score_q32(&accused), accused_score_before);

    // Signal-2 verified DAMP cert excises accused & slashes sponsor monotonically in [w/2, w]
    let outcome = engine.apply_verified_damp_cert(&decoded_bao).unwrap();
    assert_eq!(outcome.accused, accused);
    assert_eq!(outcome.slashed_sponsors.len(), 1);
    assert_eq!(outcome.slashed_sponsors[0].0, sponsor);
    let sponsor_work_after = engine.work_kib(&anchor, &sponsor);
    assert!(sponsor_work_after >= sponsor_work_before / 2 && sponsor_work_after <= sponsor_work_before);
    assert_eq!(engine.standing(&accused), Some(Standing::Bad));
    assert_eq!(engine.score_q32(&accused), 0);
    assert_eq!(engine.transit_selection_weight(&accused), 0);
    assert!(!engine.qualifies_for_trusted_relay(&accused));
    assert_eq!(engine.work_kib(&sponsor, &accused), 0);
    assert_eq!(engine.work_kib(&accused, &anchor), 0);
    assert_eq!(engine.total_mass_q32(), Q32_ONE);

    // Recovery barriers: Standing::Bad cannot receive work or be assigned pre-trusted seed
    engine.record_work(anchor, accused, 999_999).unwrap();
    assert_eq!(engine.work_kib(&anchor, &accused), 0);
    assert!(matches!(
        engine.set_pre_trusted_seeds(&[(accused, Q32_ONE)]),
        Err(TrustError::InvalidSeedVector(_))
    ));
    engine.recompute().unwrap();
    assert_eq!(engine.score_q32(&accused), 0);
    assert_eq!(engine.standing(&accused), Some(Standing::Bad));

    // 3. SigchainEquivocation & SymbiosomeDefault validation + rejection of non-consecutive audits
    let mut link_a = SigchainLink {
        seq: 42,
        prev_hash: [0x12; 32],
        timestamp: 1_760_000_000,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RejuvenateDevice { device_id: peer(9) },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    link_a.root_sig = sub
        .sig_sign(
            &accused_sk,
            &link_a.canonical_payload_cbor().unwrap(),
            SIGCHAIN_LINK_APP_CTX,
        )
        .unwrap();
    let mut link_b = SigchainLink {
        seq: 42,
        prev_hash: [0x12; 32],
        timestamp: 1_760_000_001,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RevokeDevice {
            device_id: peer(9),
            reason: "equivocate".into(),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    link_b.root_sig = sub
        .sig_sign(
            &accused_sk,
            &link_b.canonical_payload_cbor().unwrap(),
            SIGCHAIN_LINK_APP_CTX,
        )
        .unwrap();
    // Identical links must be rejected
    let eq_same = DampCert::SigchainEquivocation {
        accused_peer_id: accused,
        signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        signer_vk: accused_vk.clone(),
        link_a: link_a.clone(),
        link_b: link_a.clone(),
    };
    assert!(matches!(eq_same.verify_damp_cert(), Err(TrustError::InvalidDampCert(_))));
    let eq_ok = DampCert::SigchainEquivocation {
        accused_peer_id: accused,
        signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        signer_vk: accused_vk.clone(),
        link_a,
        link_b,
    };
    assert_eq!(eq_ok.verify_damp_cert().unwrap(), accused);

    // SymbiosomeDefault requires >= 5 strictly consecutive VRF audit epochs
    let ecvrf = EcvrfKeypair::from_device_master_seed(&[0x77; 32]);
    let cid = [0x88; 32];
    let cmsg = symbiosome_contract_sign_bytes(&cid, &owner, ecvrf.public_key(), &accused, 10, 50);
    let owner_csig = sub.sig_sign(&owner_sk, &cmsg, SYMBIOSOME_CONTRACT_SIG_CTX).unwrap();
    let cust_csig = sub.sig_sign(&accused_sk, &cmsg, SYMBIOSOME_CONTRACT_SIG_CTX).unwrap();
    let bad_gap_proofs: Vec<(u64, [u8; 80])> = [10u64, 11, 12, 14, 15]
        .into_iter()
        .map(|e| (e, ecvrf.prove(&symbiosome_audit_vrf_input(e, &cid)).unwrap().0))
        .collect();
    let sym_gap = DampCert::SymbiosomeDefault {
        contract_id: cid,
        owner_peer_id: owner,
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        owner_sig_vk: owner_vk.clone(),
        owner_ecvrf_vk: *ecvrf.public_key(),
        custodian_peer_id: accused,
        custodian_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        custodian_sig_vk: accused_vk.clone(),
        owner_contract_sig: owner_csig.clone(),
        custodian_contract_sig: cust_csig.clone(),
        start_epoch_h: 10,
        end_epoch_h: 50,
        consecutive_audit_proofs: bad_gap_proofs,
    };
    assert!(matches!(sym_gap.verify_damp_cert(), Err(TrustError::InvalidDampCert(_))));

    let ok_proofs: Vec<(u64, [u8; 80])> = (20..20 + MIN_CONSECUTIVE_AUDIT_EPOCHS as u64)
        .map(|e| (e, ecvrf.prove(&symbiosome_audit_vrf_input(e, &cid)).unwrap().0))
        .collect();
    let sym_ok = DampCert::SymbiosomeDefault {
        contract_id: cid,
        owner_peer_id: owner,
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        owner_sig_vk: owner_vk,
        owner_ecvrf_vk: *ecvrf.public_key(),
        custodian_peer_id: accused,
        custodian_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        custodian_sig_vk: accused_vk,
        owner_contract_sig: owner_csig,
        custodian_contract_sig: cust_csig,
        start_epoch_h: 10,
        end_epoch_h: 50,
        consecutive_audit_proofs: ok_proofs,
    };
    assert_eq!(sym_ok.verify_damp_cert().unwrap(), accused);
}

#[test]
fn scalar_core_fixed_point_bounds_and_neighborhood_cap() {
    assert_eq!(ALPHA_Q32 + ONE_MINUS_ALPHA_Q32, Q32_ONE);
    assert_eq!(Q32_HALF * 2, Q32_ONE);

    // 1. Metabolic C_ij bounds & self-reserve
    assert_eq!(compute_metabolic_c_ij(0, 1_000), 0);
    assert_eq!(
        compute_metabolic_c_ij(1_000, 0),
        ((1_000u128 * u128::from(Q32_ONE)) / u128::from(METABOLIC_SELF_RESERVE_KIB)) as u32
    );
    let c_half = compute_metabolic_c_ij(METABOLIC_SELF_RESERVE_KIB, METABOLIC_SELF_RESERVE_KIB);
    assert_eq!(c_half, Q32_HALF as u32);
    let c_sat = compute_metabolic_c_ij(u64::MAX, u64::MAX);
    assert!((c_sat as u64) < Q32_ONE);

    // 2. q32_mul_floor & loyalty_slash_work bounds
    assert_eq!(q32_mul_floor(1_000, Q32_ONE), 1_000);
    assert_eq!(q32_mul_floor(1_000, Q32_HALF), 500);
    assert_eq!(loyalty_slash_work(1_000, 0), 1_000);
    assert_eq!(loyalty_slash_work(1_000, (Q32_ONE / 10) as u32), 750);
    assert_eq!(loyalty_slash_work(1_000, Q32_HALF as u32), 500);
    assert_eq!(loyalty_slash_work(1_000, u32::MAX), 500);
    for step in 1..=10u64 {
        let prev = loyalty_slash_work(1_000, ((Q32_ONE * (step - 1)) / 20) as u32);
        let curr = loyalty_slash_work(1_000, ((Q32_ONE * step) / 20) as u32);
        assert!(curr <= prev && curr >= 500);
    }

    // 3. 30-day work decay half-life and monotonicity
    let w0 = 1_048_576u64;
    assert_eq!(decay_work_30d_halflife(w0, 0), w0);
    assert_eq!(decay_work_30d_halflife(w0, WORK_HALF_LIFE_SECS), w0 / 2);
    assert_eq!(decay_work_30d_halflife(w0, WORK_HALF_LIFE_SECS * 2), w0 / 4);
    assert_eq!(decay_work_30d_halflife(w0, WORK_HALF_LIFE_SECS * 64), 0);
    for day in 1..90u64 {
        let prev = decay_work_30d_halflife(w0, (day - 1) * 86_400);
        let curr = decay_work_30d_halflife(w0, day * 86_400);
        assert!(curr <= prev);
    }

    // 4. Boltzmann attenuation & hyphal conductance
    assert_eq!(boltzmann_attenuation_q32(0), Q32_ONE);
    let b_full = boltzmann_attenuation_q32(Q32_ONE);
    assert!(b_full > 350_000_000 && b_full <= Q32_ONE);
    assert!(boltzmann_attenuation_q32(Q32_HALF) >= b_full);
    assert_eq!(boltzmann_attenuate_work(1_000, 0), 1_000);

    assert_eq!(hyphal_conductance_q16(10_000, 10_000), HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
    assert_eq!(hyphal_conductance_q16(0, 0), HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
    assert!(hyphal_conductance_q16(0, 100) < MBML_DEFECTOR_Q16);
    assert!(hyphal_conductance_q16(10_000, 1_000) <= Q16_ONE);

    // 5. Reverse dominance clamp, node trust cap, and direct CSR step mass conservation
    assert_eq!(clamp_reverse_dominance(u32::MAX), REVERSE_DOMINANCE_CAP_Q32);
    assert_eq!(clamp_reverse_dominance(123_456), 123_456);
    assert_eq!(node_trust_cap(true, true), 0);
    assert_eq!(node_trust_cap(false, true), 0);
    assert_eq!(node_trust_cap(false, false), u64::from(TAU_MISSING_SELF_Q32));
    assert_eq!(node_trust_cap(true, false), Q32_ONE);

    let row_offsets = [0usize, 1, 2, 3];
    let col_indices = [1usize, 2, 0];
    let c_values = [Q32_HALF as u32, Q32_HALF as u32, Q32_HALF as u32];
    let r_values = [Q32_HALF, Q32_HALF, Q32_HALF];
    let p_values = [0u64, Q32_HALF, Q32_HALF];
    let is_attested = [true, true, false];
    let is_bad = [false, false, false];
    let mut t_curr = [0u64, Q32_HALF, Q32_HALF];
    let mut t_next = [0u64; 3];
    let mut scratch = [0u64; 3];
    for _ in 0..8 {
        eigentrust_step_csr(
            3,
            &row_offsets,
            &col_indices,
            &c_values,
            &r_values,
            &p_values,
            &is_attested,
            &is_bad,
            &t_curr,
            &mut t_next,
            &mut scratch,
        );
        assert_eq!(t_next.iter().sum::<u64>(), Q32_ONE);
        assert!(t_next[2] <= u64::from(TAU_MISSING_SELF_Q32));
        t_curr = t_next;
    }

    // 6. Neighborhood capacity ceiling (MAX_NEIGHBORHOOD_PEERS = 4,096 -> local + 4,095 peers):
    //    (a) unseeded remote peers are evicted lowest-(score_q32, total_work, peer_id) first;
    //    (b) NeighborhoodCapacityExceeded is returned iff all 4,095 remote slots are seeded (or Bad).
    let mut cap_engine = EigenTrustEngine::new(peer(0));
    for idx in 1..MAX_NEIGHBORHOOD_PEERS as u16 {
        cap_engine.upsert_peer(peer(idx), true).unwrap();
        if idx >= 2 {
            // Give peers 2..4095 non-zero work so peer(1) has the lowest (0, 0, peer(1)) rank
            cap_engine.record_work(peer(0), peer(idx), 16).unwrap();
        }
    }
    assert_eq!(cap_engine.node_count(), MAX_NEIGHBORHOOD_PEERS);
    // Inserting peer(9000) evicts lowest unseeded peer(1) and keeps node_count == MAX_NEIGHBORHOOD_PEERS!
    cap_engine.upsert_peer(peer(9000), true).unwrap();
    assert_eq!(cap_engine.node_count(), MAX_NEIGHBORHOOD_PEERS);
    assert_eq!(cap_engine.standing(&peer(1)), None);
    assert_eq!(cap_engine.standing(&peer(9000)), Some(Standing::Probationary));

    // Seed all 4,095 currently occupied remote slots uniformly -> zero unseeded victims remain!
    let all_remote = cap_engine.peer_ids();
    assert_eq!(all_remote.len(), MAX_NEIGHBORHOOD_PEERS - 1);
    cap_engine.set_uniform_pre_trusted(&all_remote).unwrap();
    assert!(!cap_engine.evict_lowest_unseeded_peer());
    assert!(matches!(
        cap_engine.upsert_peer(peer(9999), true),
        Err(TrustError::NeighborhoodCapacityExceeded {
            max: MAX_NEIGHBORHOOD_PEERS
        })
    ));
}

#[test]
fn excising_last_vouched_seed_never_promotes_unvouched_strangers_and_self_anchors() {
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (friend_b_vk, friend_b_sk) = sub.sig_keygen(&[0xA5; 64]).unwrap();
    let alice = peer(0);
    let friend_b = PeerId::from_device_vk(&friend_b_vk);
    let attested_stranger_1 = peer(201);
    let attested_stranger_2 = peer(202);
    let unattested_stranger_1 = peer(203);
    let unattested_stranger_2 = peer(204);
    let strangers = [
        attested_stranger_1,
        attested_stranger_2,
        unattested_stranger_1,
        unattested_stranger_2,
    ];

    let mut engine = EigenTrustEngine::new(alice);
    engine.upsert_peer(friend_b, true).unwrap();
    engine.upsert_peer(attested_stranger_1, true).unwrap();
    engine.upsert_peer(attested_stranger_2, true).unwrap();
    engine.upsert_peer(unattested_stranger_1, false).unwrap();
    engine.upsert_peer(unattested_stranger_2, false).unwrap();

    // Only friend_b is vouched as a pre-trusted seed; strangers are unvouched.
    engine.set_pre_trusted_seeds(&[(friend_b, Q32_ONE)]).unwrap();
    engine.record_work(alice, friend_b, 256_000).unwrap();
    engine.record_work(friend_b, attested_stranger_1, 128_000).unwrap();
    engine.record_work(friend_b, unattested_stranger_1, 128_000).unwrap();
    // Strangers pump mutual work edges trying to attract trust on seed excision.
    engine.record_work(attested_stranger_1, attested_stranger_2, 10_000_000).unwrap();
    engine.record_work(attested_stranger_2, attested_stranger_1, 10_000_000).unwrap();
    engine.record_work(unattested_stranger_1, unattested_stranger_2, 10_000_000).unwrap();
    engine.record_work(unattested_stranger_2, attested_stranger_1, 10_000_000).unwrap();
    engine.recompute().unwrap();
    assert!(engine.score_q32(&friend_b) > 0);
    assert!(engine.score_q32(&attested_stranger_1) > 0);

    // Excise Alice's only vouched friend B via a cryptographically verified DampCert.
    let mut link_a = SigchainLink {
        seq: 1,
        prev_hash: [0x33; 32],
        timestamp: 1_760_000_100,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RejuvenateDevice { device_id: peer(77) },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    link_a.root_sig = sub
        .sig_sign(
            &friend_b_sk,
            &link_a.canonical_payload_cbor().unwrap(),
            SIGCHAIN_LINK_APP_CTX,
        )
        .unwrap();
    let mut link_b = SigchainLink {
        seq: 1,
        prev_hash: [0x33; 32],
        timestamp: 1_760_000_101,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RevokeDevice {
            device_id: peer(77),
            reason: "equivocation".into(),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    link_b.root_sig = sub
        .sig_sign(
            &friend_b_sk,
            &link_b.canonical_payload_cbor().unwrap(),
            SIGCHAIN_LINK_APP_CTX,
        )
        .unwrap();
    let cert = DampCert::SigchainEquivocation {
        accused_peer_id: friend_b,
        signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        signer_vk: friend_b_vk,
        link_a,
        link_b,
    };

    let outcome = engine.apply_verified_damp_cert(&cert).unwrap();
    assert_eq!(outcome.accused, friend_b);
    assert_eq!(engine.standing(&friend_b), Some(Standing::Bad));
    assert_eq!(engine.score_q32(&friend_b), 0);

    // Sovereign Self-Anchored Fixed Point (t = e_0):
    // NO unvouched stranger (attested or unattested) may be promoted into seed_p_q32 or receive score.
    let snap = engine.export_snapshot();
    for peer_snap in &snap.peers {
        assert_eq!(
            peer_snap.seed_p_q32, 0,
            "unvouched/excised peer must have seed_p_q32 == 0 after excision"
        );
    }
    for s in &strangers {
        assert_eq!(
            engine.score_q32(s),
            0,
            "unvouched stranger must have score_q32 == 0 after last vouched seed is excised"
        );
        assert!(!engine.qualifies_for_trusted_relay(s));
        assert_eq!(engine.transit_selection_weight(s), 0);
    }
    assert_eq!(engine.score_q32(&alice), Q32_ONE);
    assert_eq!(engine.total_mass_q32(), Q32_ONE);
    assert!(engine.last_iteration_sums().iter().all(|&sum| sum == Q32_ONE));

    // Recomputing with trace under zero external seeds remains at exact t = e_0.
    let trace = engine.recompute_with_trace().unwrap();
    assert_eq!(trace.len(), EIGENTRUST_ITERATIONS);
    for row in &trace {
        assert_eq!(row[0], Q32_ONE);
        assert!(row[1..].iter().all(|&v| v == 0));
        assert_eq!(row.iter().sum::<u64>(), Q32_ONE);
    }

    // Explicit clear_seeds() also establishes exact t = e_0, while empty seed setters still error.
    engine.set_uniform_pre_trusted(&[attested_stranger_1]).unwrap();
    engine.recompute().unwrap();
    assert!(engine.score_q32(&attested_stranger_1) > 0);
    engine.clear_seeds();
    assert_eq!(engine.score_q32(&alice), Q32_ONE);
    for s in &strangers {
        assert_eq!(engine.score_q32(s), 0);
    }
    assert!(engine.export_snapshot().peers.iter().all(|p| p.seed_p_q32 == 0));
    assert!(matches!(
        engine.set_pre_trusted_seeds(&[]),
        Err(TrustError::InvalidSeedVector(_))
    ));
    assert!(matches!(
        engine.set_uniform_pre_trusted(&[]),
        Err(TrustError::InvalidSeedVector(_))
    ));
}

#[test]
fn blind_tribunal_sprt_ca_bridging_sentencing_and_tier3_voucher_slash_e2e_seam() {
    use mycelium_trust::{
        BridgingMfConfig, BridgingRatingObservation, CivicEvaluatorStanding, CommunityNoteRating,
        DEFAULT_MAX_NOTE_POLARIZATION_Q16, DEFAULT_MIN_NOTE_INTERCEPT_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16, DEFAULT_SPRT_BOUND_A_Q16, DEFAULT_SPRT_BOUND_B_Q16,
        HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16, IndependentReportSignal, IndictmentCert,
        JurorSentenceBallot, LOG_DURATION_1_DAY_Q16, LOG_DURATION_7_DAYS_Q16,
        LOG_DURATION_30_DAYS_Q16, LOG_DURATION_365_DAYS_Q16, LOG_DURATION_ETERNITY_Q16,
        PriorIndictmentSummary, REBLOCK_COOLDOWN_MS, ReachTier, SprtJurorBallot, SprtVerdict,
        TIER1_STRIKE_DECAY_WINDOW_MS, TribunalVoteChoice, authorize_reblock_cooldown,
        compute_recidivism_gamma_q16, evaluate_wald_sprt_panel,
        qualifies_tribunal_independent_reports, remaining_reblock_cooldown_ms,
        score_panel_correlated_agreement, solve_adaptive_sentence,
        solve_bridging_matrix_factorization, voucher_chain_slash_factor_q32,
    };

    // 1. 48h Re-block cooldown prevents weaponized rapid unblock-reply-reblock
    let unblock_ts = 500_000_000u64;
    assert!(authorize_reblock_cooldown(unblock_ts, 0));
    assert!(!authorize_reblock_cooldown(unblock_ts + 5_000, unblock_ts));
    assert_eq!(
        remaining_reblock_cooldown_ms(unblock_ts + 5_000, unblock_ts),
        REBLOCK_COOLDOWN_MS - 5_000
    );
    assert!(authorize_reblock_cooldown(
        unblock_ts + REBLOCK_COOLDOWN_MS,
        unblock_ts
    ));

    // 2. Graph-independent report trigger requires >= 3 distinct provenance clusters (d >= 3)
    let reports_2_clusters = [
        IndependentReportSignal {
            reporter_peer_id: peer(10),
            provenance_cluster_id: 1,
            min_social_distance_to_prior: 255,
        },
        IndependentReportSignal {
            reporter_peer_id: peer(11),
            provenance_cluster_id: 2,
            min_social_distance_to_prior: 4,
        },
        IndependentReportSignal {
            reporter_peer_id: peer(12),
            provenance_cluster_id: 2,
            min_social_distance_to_prior: 1,
        },
    ];
    assert!(!qualifies_tribunal_independent_reports(&reports_2_clusters));

    let reports_3_clusters = [
        reports_2_clusters[0],
        reports_2_clusters[1],
        IndependentReportSignal {
            reporter_peer_id: peer(13),
            provenance_cluster_id: 3,
            min_social_distance_to_prior: 3,
        },
    ];
    assert!(qualifies_tribunal_independent_reports(&reports_3_clusters));

    // 3. Community Notes 2D Bridging Matrix Factorization under 4:1 cluster brigading
    let mut note_obs = Vec::new();
    let tag32 = |n: u32| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&n.to_be_bytes());
        b[28..].copy_from_slice(&n.to_le_bytes());
        b
    };
    // Cluster 100 has 8 raters; Cluster 200 has 2 raters.
    // Note 1 is partisan (Cluster 100 brigades Helpful, Cluster 200 rates NotHelpful) -> must NOT surface!
    // Note 2 bridges both clusters (Helpful across both) -> MUST surface!
    for r in 0..8u32 {
        note_obs.push(BridgingRatingObservation {
            rater_id: tag32(1_000 + r),
            rater_cluster_id: tag32(100),
            item_id: tag32(1),
            rating_q16: CommunityNoteRating::Helpful.to_q16(),
        });
        note_obs.push(BridgingRatingObservation {
            rater_id: tag32(1_000 + r),
            rater_cluster_id: tag32(100),
            item_id: tag32(2),
            rating_q16: CommunityNoteRating::Helpful.to_q16(),
        });
    }
    for r in 0..2u32 {
        note_obs.push(BridgingRatingObservation {
            rater_id: tag32(2_000 + r),
            rater_cluster_id: tag32(200),
            item_id: tag32(1),
            rating_q16: CommunityNoteRating::NotHelpful.to_q16(),
        });
        note_obs.push(BridgingRatingObservation {
            rater_id: tag32(2_000 + r),
            rater_cluster_id: tag32(200),
            item_id: tag32(2),
            rating_q16: CommunityNoteRating::Helpful.to_q16(),
        });
    }
    let mf = solve_bridging_matrix_factorization(&note_obs, BridgingMfConfig::default());
    assert!(!mf.items[&tag32(1)].consensus_reached);
    assert!(mf.items[&tag32(1)].polarization_f_q16.abs() > DEFAULT_MAX_NOTE_POLARIZATION_Q16);
    assert!(mf.items[&tag32(2)].consensus_reached);
    assert!(mf.items[&tag32(2)].intercept_iota_q16 >= DEFAULT_MIN_NOTE_INTERCEPT_Q16);

    // 4. Juror CA calibration across 8 prior cases -> button-slammer loses standing while honest jurors gain
    let mut juror_standings: Vec<CivicEvaluatorStanding> =
        (0..8).map(|_| CivicEvaluatorStanding::new()).collect();
    let mut slammer_cum_ca: i64 = 0;
    for round in 0..8 {
        let case_guilty = round % 2 == 0;
        let honest_vote = if case_guilty {
            TribunalVoteChoice::Indict
        } else {
            TribunalVoteChoice::Exonerate
        };
        let mut panel: Vec<(PeerId, CivicEvaluatorStanding, TribunalVoteChoice)> = juror_standings
            .iter()
            .copied()
            .enumerate()
            .map(|(idx, st)| {
                // Juror 7 is an Indict button-slammer
                let vote = if idx == 7 {
                    TribunalVoteChoice::Indict
                } else {
                    honest_vote
                };
                (peer(300 + idx as u16), st, vote)
            })
            .collect();
        let scored = score_panel_correlated_agreement(&mut panel);
        slammer_cum_ca += i64::from(scored[7].1);
        for (idx, (_, st, _)) in panel.into_iter().enumerate() {
            juror_standings[idx] = st;
        }
    }
    assert!(slammer_cum_ca <= 0);
    assert!(!juror_standings[7].passes_entropy_floor());
    assert!(juror_standings[0].standing_q16 > juror_standings[7].standing_q16);

    // 5. Symmetric Wald SPRT: 7-vote cross-cluster slam-dunk Indict (0 appeals)
    let sprt_ballots: Vec<SprtJurorBallot> = (0..7)
        .map(|idx| SprtJurorBallot {
            juror_id: tag32(idx as u32),
            cluster_id: tag32((idx % 3) as u32),
            ca_standing_q16: juror_standings[idx].standing_q16,
            choice: TribunalVoteChoice::Indict,
        })
        .collect();
    let sprt_eval = evaluate_wald_sprt_panel(
        &sprt_ballots,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(sprt_eval.verdict, SprtVerdict::Indict);

    // 6. Phase-2 Bifurcated Recidivism & Two-Axis Sentencing + CBOR serialization roundtrip
    let t0 = 1_000_000u64;
    let accused = peer(666);
    let prior_summary = PriorIndictmentSummary {
        accused_peer_id: accused,
        certs: vec![
            IndictmentCert {
                case_id: [0x11; 32],
                accused_peer_id: accused,
                category_code: 1,
                verdict_hlc_ms: t0,
                reach_tier: ReachTier::Tier1CommonsQuarantine,
                log_duration_q16: LOG_DURATION_1_DAY_Q16,
                verified_excerpt_digests: vec![[0xA1; 32]],
                withheld_nullifier_digests: Vec::new(),
                distinct_indicting_clusters: 3,
            },
            IndictmentCert {
                case_id: [0x22; 32],
                accused_peer_id: accused,
                category_code: 2,
                verdict_hlc_ms: t0 + 10_000,
                reach_tier: ReachTier::Tier2SocialFreeze,
                log_duration_q16: LOG_DURATION_7_DAYS_Q16,
                verified_excerpt_digests: vec![[0xA2; 32]],
                withheld_nullifier_digests: vec![[0xB2; 32]],
                distinct_indicting_clusters: 3,
            },
            IndictmentCert {
                case_id: [0x33; 32],
                accused_peer_id: accused,
                category_code: 3,
                verdict_hlc_ms: t0 + 20_000,
                reach_tier: ReachTier::Tier2SocialFreeze,
                log_duration_q16: LOG_DURATION_30_DAYS_Q16,
                verified_excerpt_digests: vec![[0xA3; 32]],
                withheld_nullifier_digests: Vec::new(),
                distinct_indicting_clusters: 3,
            },
        ],
    };
    let mut cbor_buf = Vec::new();
    ciborium::ser::into_writer(&prior_summary, &mut cbor_buf).unwrap();
    let decoded_summary: PriorIndictmentSummary =
        ciborium::de::from_reader(cbor_buf.as_slice()).unwrap();
    assert_eq!(decoded_summary, prior_summary);
    assert_eq!(decoded_summary.effective_prior_strike_count(t0 + 50_000), 3);
    let strikes_after_180d =
        decoded_summary.effective_prior_strike_count(t0 + TIER1_STRIKE_DECAY_WINDOW_MS + 1);
    assert_eq!(strikes_after_180d, 2);
    assert!(compute_recidivism_gamma_q16(3) > compute_recidivism_gamma_q16(0));

    // Outlier immunity (12 jurors [1d, 7d] + 4 jurors [365d, inf]) vs genuine supermajority Tier-3 tombstone
    let mut moderate_with_outliers = Vec::new();
    for _ in 0..12 {
        moderate_with_outliers.push(JurorSentenceBallot {
            ca_weight_q16: 45_000,
            min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
            max_log_duration_q16: LOG_DURATION_7_DAYS_Q16,
            reach_tier: ReachTier::Tier1CommonsQuarantine,
        });
    }
    for _ in 0..4 {
        moderate_with_outliers.push(JurorSentenceBallot {
            ca_weight_q16: 45_000,
            min_log_duration_q16: LOG_DURATION_365_DAYS_Q16,
            max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
            reach_tier: ReachTier::Tier3NetworkTombstone,
        });
    }
    let moderate_sentence = solve_adaptive_sentence(&moderate_with_outliers, 0, 3);
    assert!(
        moderate_sentence.log_duration_q16 >= LOG_DURATION_1_DAY_Q16
            && moderate_sentence.log_duration_q16 <= LOG_DURATION_7_DAYS_Q16
    );
    assert_eq!(
        moderate_sentence.reach_tier,
        ReachTier::Tier1CommonsQuarantine
    );

    let severe_tier3_ballots: Vec<JurorSentenceBallot> = (0..7)
        .map(|i| JurorSentenceBallot {
            ca_weight_q16: juror_standings[i].standing_q16,
            min_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
            max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
            reach_tier: if i < 6 {
                ReachTier::Tier3NetworkTombstone
            } else {
                ReachTier::Tier2SocialFreeze
            },
        })
        .collect();
    let tier3_sentence = solve_adaptive_sentence(&severe_tier3_ballots, strikes_after_180d, 3);
    assert!(tier3_sentence.is_permanent);
    assert_eq!(tier3_sentence.reach_tier, ReachTier::Tier3NetworkTombstone);

    // 7. Apply Tier-3 DAMP voucher chain slash to EigenTrustEngine and verify Nazi-bar collapse
    assert!(voucher_chain_slash_factor_q32(0) > voucher_chain_slash_factor_q32(1));
    assert!(voucher_chain_slash_factor_q32(1) > voucher_chain_slash_factor_q32(2));
    assert_eq!(voucher_chain_slash_factor_q32(3), 0);

    let local = peer(0);
    let anchor = peer(1);
    let honest_relay = peer(2);
    let nazi_bar_leader = peer(50);
    let cell_member_a = accused;
    let cell_member_b = peer(667);

    let mut engine = EigenTrustEngine::new(local);
    for p in [
        anchor,
        honest_relay,
        nazi_bar_leader,
        cell_member_a,
        cell_member_b,
    ] {
        engine.upsert_peer(p, true).unwrap();
    }
    engine.set_pre_trusted_seeds(&[(anchor, Q32_ONE)]).unwrap();
    engine.record_work(anchor, honest_relay, 200_000).unwrap();
    engine
        .record_work(anchor, nazi_bar_leader, 250_000)
        .unwrap();
    engine
        .record_work(nazi_bar_leader, cell_member_a, 90_000)
        .unwrap();
    engine
        .record_work(nazi_bar_leader, cell_member_b, 90_000)
        .unwrap();
    engine.recompute().unwrap();
    assert_eq!(engine.standing(&nazi_bar_leader), Some(Standing::Good));
    let leader_conductance_before =
        engine.dual_plane_conductance_q16(&nazi_bar_leader, true, HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);

    assert_eq!(
        engine.apply_tier3_indictment_slash(cell_member_a, &[nazi_bar_leader]),
        1
    );
    assert_eq!(
        engine.apply_tier3_indictment_slash(cell_member_b, &[nazi_bar_leader]),
        1
    );
    assert_eq!(engine.standing(&cell_member_a), Some(Standing::Bad));
    assert_eq!(engine.standing(&cell_member_b), Some(Standing::Bad));
    assert_eq!(
        engine.dual_plane_conductance_q16(&cell_member_a, true, Q16_ONE),
        0
    );
    assert!(!engine.qualifies_for_trusted_relay(&nazi_bar_leader));
    assert_eq!(
        engine.standing(&nazi_bar_leader),
        Some(Standing::Probationary)
    );
    let leader_conductance_after =
        engine.dual_plane_conductance_q16(&nazi_bar_leader, true, HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
    assert!(leader_conductance_after < leader_conductance_before);
    assert_eq!(engine.total_mass_q32(), Q32_ONE);
}

#[test]
fn verified_eigentrust_machine_slash_semilattice_and_tribunal_sprt_mealy_laws() {
    use mycelium_trust::{
        BALLOT_CHOICE_ABSTAIN, BALLOT_CHOICE_EXONERATE, BALLOT_CHOICE_INDICT,
        DEFAULT_CIVIC_STANDING_Q16, DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
        DEFAULT_REPORTER_STANDING_Q16, DEFAULT_SPRT_BOUND_A_Q16, DEFAULT_SPRT_BOUND_B_Q16,
        IndictmentCert, LOG_DURATION_ETERNITY_Q16, ReachTier, SLASH_EVIDENCE_DAMP_BAO,
        SLASH_EVIDENCE_DAMP_EQUIVOCATION, SLASH_EVIDENCE_TIER3_INDICTMENT,
        SlashSemilatticeLedger, SprtJurorBallot, TRIBUNAL_VERDICT_EXONERATED,
        TRIBUNAL_VERDICT_INDICTED, TRIBUNAL_VERDICT_PENDING, TribunalVoteChoice,
        VerifiedSlashSemilattice, VerifiedTribunalSprtMachine,
        step_tribunal_sprt_machine_with_panel,
    };

    // 1. VerifiedSlashSemilattice algebraic laws (associative, commutative, idempotent) + 0-permit absorption
    let a = VerifiedSlashSemilattice::from_evidence_bit(SLASH_EVIDENCE_DAMP_BAO);
    let b = VerifiedSlashSemilattice::from_evidence_bit(SLASH_EVIDENCE_DAMP_EQUIVOCATION);
    let c = VerifiedSlashSemilattice::from_evidence_bit(SLASH_EVIDENCE_TIER3_INDICTMENT);
    assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
    assert_eq!(a.join(&b), b.join(&a));
    assert_eq!(a.join(&a), a);

    // 2. SlashSemilatticeLedger over live DampCert + Tier-3 IndictmentCert with Quiescent Zero-Delta Absorption
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (vk, sk) = sub.sig_keygen(&[0x77; 64]).unwrap();
    let bad_peer = PeerId::from_device_vk(&vk);
    let mut l1 = SigchainLink {
        seq: 3,
        prev_hash: [0x22; 32],
        timestamp: 1_765_000_000,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RejuvenateDevice {
            device_id: PeerId([9; 32]),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    l1.root_sig = sub
        .sig_sign(&sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    let mut l2 = SigchainLink {
        seq: 3,
        prev_hash: [0x22; 32],
        timestamp: 1_765_000_001,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RevokeDevice {
            device_id: PeerId([9; 32]),
            reason: "fork".into(),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    l2.root_sig = sub
        .sig_sign(&sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    let eq_cert = DampCert::SigchainEquivocation {
        accused_peer_id: bad_peer,
        signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        signer_vk: vk,
        link_a: l1,
        link_b: l2,
    };

    let local = peer(0);
    let anchor = peer(1);
    let sponsor = peer(2);
    let mut engine = EigenTrustEngine::new(local);
    for p in [anchor, sponsor, bad_peer] {
        engine.upsert_peer(p, true).unwrap();
    }
    engine.set_pre_trusted_seeds(&[(anchor, Q32_ONE)]).unwrap();
    engine.record_work(anchor, sponsor, 128_000).unwrap();
    engine.record_work(sponsor, bad_peer, 64_000).unwrap();
    engine.recompute().unwrap();
    assert_eq!(engine.verified_machine().total_mass_q32(), Q32_ONE);

    let mut ledger_a = SlashSemilatticeLedger::new();
    let (damp_out1, step1) = ledger_a.ingest_damp_cert(&mut engine, &eq_cert).unwrap();
    assert!(damp_out1.is_some());
    assert_eq!(step1.gossip_permits, 1);
    assert!(step1.newly_excised_peer);
    assert_eq!(engine.verified_machine().bad_tombstone_count(), 1);
    assert_eq!(engine.verified_machine().total_mass_q32(), Q32_ONE);

    // Re-ingesting the exact same DampCert -> Quiescent Zero-Delta Absorption (0 gossip permits!)
    let (damp_out2, step2) = ledger_a.ingest_damp_cert(&mut engine, &eq_cert).unwrap();
    assert!(damp_out2.is_none());
    assert_eq!(step2.gossip_permits, 0);
    assert!(!step2.newly_excised_peer);

    // BadTombstone permanent absorption: re-upserting or recording work to/from bad_peer cannot resurrect it
    engine.upsert_peer(bad_peer, true).unwrap();
    engine.record_work(sponsor, bad_peer, 1_000_000).unwrap();
    engine.record_work(bad_peer, sponsor, 1_000_000).unwrap();
    assert_eq!(engine.standing(&bad_peer), Some(Standing::Bad));
    assert_eq!(engine.score_q32(&bad_peer), 0);
    assert_eq!(engine.verified_machine().bad_tombstone_count(), 1);

    // Tier-3 IndictmentCert ingestion & duplicate 0-permit absorption + ledger join laws
    let offender2 = peer(99);
    engine.upsert_peer(offender2, true).unwrap();
    let ind_cert = IndictmentCert {
        case_id: [0xAB; 32],
        accused_peer_id: offender2,
        category_code: 11,
        verdict_hlc_ms: 1_765_500_000_000,
        reach_tier: ReachTier::Tier3NetworkTombstone,
        log_duration_q16: LOG_DURATION_ETERNITY_Q16,
        verified_excerpt_digests: vec![[0x01; 32]],
        withheld_nullifier_digests: Vec::new(),
        distinct_indicting_clusters: 3,
    };
    let mut ledger_b = SlashSemilatticeLedger::new();
    let (slashed_cnt1, ind_step1) = ledger_b.ingest_tier3_indictment(&mut engine, &ind_cert, &[sponsor]);
    assert_eq!(slashed_cnt1, 1);
    assert_eq!(ind_step1.gossip_permits, 1);
    let (slashed_cnt2, ind_step2) = ledger_b.ingest_tier3_indictment(&mut engine, &ind_cert, &[sponsor]);
    assert_eq!(slashed_cnt2, 0);
    assert_eq!(ind_step2.gossip_permits, 0);
    assert_eq!(ledger_a.join(&ledger_b), ledger_b.join(&ledger_a));
    assert_eq!(ledger_a.join(&ledger_a), ledger_a);

    // 3. VerifiedTribunalSprtMachine: 2-strike reporter burnout, 2-phase blind ballot, and 7->15->23 SPRT
    let mut rep = VerifiedTribunalSprtMachine::new();
    assert_eq!(rep.reporter_standing_q16(), DEFAULT_REPORTER_STANDING_Q16);
    assert!(rep.is_reporter_eligible());
    // 1st false report -> 43,690 >= 32,768 (still eligible)
    assert_eq!(rep.apply_verdict_to_reporter_standing(false), 43_690);
    assert!(rep.is_reporter_eligible());
    // 2nd false report -> 21,844 < 32,768 (burned out! cannot open 3rd tribunal)
    assert_eq!(rep.apply_verdict_to_reporter_standing(false), 21_844);
    assert!(!rep.is_reporter_eligible());
    assert!(!rep.try_open_tribunal(3));
    // Rehabilitation via upheld indictment restores standing >= 32,768
    assert_eq!(rep.apply_verdict_to_reporter_standing(true), 32_767);
    assert!(!rep.try_open_tribunal(3));
    assert_eq!(rep.apply_verdict_to_reporter_standing(true), 43_690);
    assert!(rep.try_open_tribunal(3));

    // Phase-2 sentence rejected before Phase-1 blind ballot
    assert!(!rep.is_phase2_context_unlocked());
    assert!(!rep.commit_phase2_sentence_verdict(2, 500_000));
    // Phase-1 blind ballot committed as Indict -> unlocks Phase-2 context & freezes Phase-1
    assert!(rep.commit_phase1_blind_ballot(BALLOT_CHOICE_INDICT, 123_456));
    assert!(rep.is_phase2_context_unlocked());
    assert!(!rep.commit_phase1_blind_ballot(BALLOT_CHOICE_EXONERATE, 123_457));
    assert!(!rep.commit_phase1_blind_ballot(BALLOT_CHOICE_ABSTAIN, 123_456));
    assert_eq!(rep.phase1_choice(), BALLOT_CHOICE_INDICT);
    assert_eq!(rep.phase1_committed_ms(), 123_456);
    // Write-once Phase-2 verdict
    assert!(rep.commit_phase2_sentence_verdict(2, 744_932));
    assert!(!rep.commit_phase2_sentence_verdict(3, LOG_DURATION_ETERNITY_Q16));
    assert_eq!(rep.phase2_reach_tier(), 2);
    assert_eq!(rep.phase2_log_duration_q16(), 744_932);

    // Wald SPRT 7 -> 15 -> 23 sequential expansion & absorbing terminal verdict
    let mk_b = |id: u8, cl: u8, choice: TribunalVoteChoice| SprtJurorBallot {
        juror_id: [id; 32],
        cluster_id: [cl; 32],
        ca_standing_q16: DEFAULT_CIVIC_STANDING_Q16,
        choice,
    };
    let split_7: Vec<_> = (0..7u8)
        .map(|i| mk_b(i + 1, i % 2, if i < 4 { TribunalVoteChoice::Indict } else { TribunalVoteChoice::Exonerate }))
        .collect();
    let (_, s7) = step_tribunal_sprt_machine_with_panel(
        &mut rep,
        &split_7,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(s7.verdict_code, TRIBUNAL_VERDICT_PENDING);
    assert_eq!(s7.target_panel_size, 15);
    assert_eq!(s7.expansion_draft_permits, 8);

    let split_15: Vec<_> = (0..15u8)
        .map(|i| mk_b(i + 1, i % 2, if i < 8 { TribunalVoteChoice::Indict } else { TribunalVoteChoice::Exonerate }))
        .collect();
    let (_, s15) = step_tribunal_sprt_machine_with_panel(
        &mut rep,
        &split_15,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(s15.verdict_code, TRIBUNAL_VERDICT_PENDING);
    assert_eq!(s15.target_panel_size, 23);
    assert_eq!(s15.expansion_draft_permits, 8);

    let split_23: Vec<_> = (0..23u8)
        .map(|i| mk_b(i + 1, i % 2, if i < 12 { TribunalVoteChoice::Indict } else { TribunalVoteChoice::Exonerate }))
        .collect();
    let (_, s23) = step_tribunal_sprt_machine_with_panel(
        &mut rep,
        &split_23,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(s23.verdict_code, TRIBUNAL_VERDICT_EXONERATED);
    assert_eq!(s23.expansion_draft_permits, 0);

    // Terminal Exonerated verdict is strictly absorbing even if 23 unanimous Indict votes arrive later
    let unanimous_indict: Vec<_> = (0..23u8)
        .map(|i| mk_b(i + 1, i % 3, TribunalVoteChoice::Indict))
        .collect();
    let (_, s_absorbed) = step_tribunal_sprt_machine_with_panel(
        &mut rep,
        &unanimous_indict,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(s_absorbed.verdict_code, TRIBUNAL_VERDICT_EXONERATED);
    assert_eq!(s_absorbed.expansion_draft_permits, 0);

    // Conversely, a fresh panel with 7 clear cross-cluster Indict votes absorbs at Indicted
    let mut rep_ind = VerifiedTribunalSprtMachine::new();
    assert!(rep_ind.try_open_tribunal(3));
    let clear_indict_7: Vec<_> = (0..7u8)
        .map(|i| mk_b(i + 1, i % 3, if i == 6 { TribunalVoteChoice::Exonerate } else { TribunalVoteChoice::Indict }))
        .collect();
    let (_, s_ind) = step_tribunal_sprt_machine_with_panel(
        &mut rep_ind,
        &clear_indict_7,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(s_ind.verdict_code, TRIBUNAL_VERDICT_INDICTED);
    assert_eq!(s_ind.expansion_draft_permits, 0);
}
