// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Cryptographic Seam Attack-Surface Verification Suite (`mycelium-crypto`).

use mycelium_crypto::composite_sig::{
    MLDSA87_SIG_LEN, MLDSA87_SK_LEN, MLDSA87_VK_LEN, mldsa87_ed25519_keygen,
    mldsa87_ed25519_sign, mldsa87_ed25519_verify, slh_ed25519_keygen, slh_ed25519_sign,
    slh_ed25519_verify,
};
use mycelium_crypto::ecvrf::{
    ECVRF_HASH_LEN, ECVRF_PK_LEN, ECVRF_PROOF_LEN, EcvrfKeypair, ecvrf_proof_to_hash,
    ecvrf_verify,
};
use mycelium_crypto::shamir::{
    DEFAULT_RECOVERY_SHARES, DEFAULT_RECOVERY_THRESHOLD, decapsulate_guardian_share,
    reconstruct_root_seed, recover_root_seed_from_guardian_shares,
    split_and_encapsulate_root_seed_with_rng,
};
use mycelium_crypto::{
    Blake3MerkleTree, ChainAction, CryptoError, CryptoSubstrate, DeviceStatus, DirtyX25519Keypair,
    EspReportTrack, FRANKED_ESP_INNER_HEADER_LEN, FRANKED_ESP_MIN_AEAD_LEN,
    FrankedEspReportEnvelope, IdentitySigchain, JurorDraftTicket, PINNED_STATUTORY_ESP_KEM_EK,
    PeerId, REJUVENATION_CUT_SECS, SIGCHAIN_LINK_APP_CTX, SUITE01_KEM_LABEL,
    SUITE01_ROOT_SIG_LABEL, SUITE01_TICKET_SIG_LABEL, SUITE02_KEM_LABEL, SUITE02_SIG_LABEL,
    SUITE03_KEM_LABEL, SUITE03_KEM_WIRE_LEN, SUITE03_SIG_LABEL, SigchainLink,
    Suite01Frodo1344SlhSha2, Suite01TicketSlh128f, Suite02Hqc256SlhShake, Suite03MlKem1024MlDsa87,
    SuiteId, TRIBUNAL_ECVRF_ALPHA_LEN, TRIBUNAL_ECVRF_DRAFT_DOMAIN, TRIBUNAL_MAX_PANEL_ROUND,
    TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS, UserRootId, build_composite_prehash,
    build_juror_draft_alpha, chacha20_header_protect, decode_elligator2_representative,
    derive_blinded_absence_commitment, derive_key, derive_rendezvous_slot_keypair,
    dirty_x25519_dh, is_montgomery_u, is_valid_ecvrf_public_key, keyed_mac,
    open_franked_esp_report, prove_juror_draft_ticket, seal_franked_esp_report,
    seal_franked_esp_report_with_rng, sign_rendezvous_register_proof, substrate_for_suite,
    universal_combine, verify_blinded_absence_commitment, verify_inclusion_proof,
    verify_juror_draft_ticket, verify_keyed_mac, verify_rendezvous_register_proof,
    vrf_hash_to_rank_score_u64, xchacha20_poly1305_decrypt,
    xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use slh_dsa::{Sha2_128f, Sha2_256f, Shake256f};
use zeroize::Zeroizing;

fn seed64(tag: u8) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (idx, b) in out.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add(idx as u8);
    }
    out
}

#[test]
fn suite_registry_rejects_deprecated_and_unknown_ids() {
    assert_eq!(SuiteId::from_byte(0x01), Ok(SuiteId::Frodo1344SlhSha2));
    assert_eq!(SuiteId::from_byte(0x02), Ok(SuiteId::Hqc256SlhShake));
    assert_eq!(SuiteId::from_byte(0x03), Ok(SuiteId::MlKem1024MlDsa87));
    assert_eq!(SuiteId::from_byte(0xFF), Err(CryptoError::SuiteDeprecated));
    assert_eq!(substrate_for_suite(0xFF).err(), Some(CryptoError::SuiteDeprecated));

    for byte in [0x00u8, 0x04, 0x10, 0x7F, 0xFE] {
        assert_eq!(SuiteId::from_byte(byte), Err(CryptoError::UnsupportedSuite(byte)));
        assert_eq!(substrate_for_suite(byte).err(), Some(CryptoError::UnsupportedSuite(byte)));
    }
}

#[test]
fn kem_roundtrip_wrong_dk_and_length_bounds_across_all_suites() {
    let suites: [(&dyn CryptoSubstrate, usize, usize); 3] = [
        (&Suite01Frodo1344SlhSha2, 21_552, 21_728),
        (&Suite02Hqc256SlhShake, 7_269, 14_453),
        (&Suite03MlKem1024MlDsa87, 1_600, 1_600),
    ];

    for (idx, (sub, expected_ek, expected_ct)) in suites.into_iter().enumerate() {
        let tag = (idx as u8) + 1;
        let (ek_a, dk_a) = sub.kem_keygen(&seed64(tag)).unwrap();
        let (ek_b, dk_b) = sub.kem_keygen(&seed64(tag + 10)).unwrap();
        assert_eq!(ek_a.len(), expected_ek);

        let (ct, ss_enc) = sub.kem_encaps_deterministic(&ek_a, &seed64(tag + 20)).unwrap();
        assert_eq!(ct.len(), expected_ct);

        let ss_dec = sub.kem_decaps(&dk_a, &ek_a, &ct).unwrap();
        assert_eq!(ss_dec, ss_enc);

        // Wrong decapsulation key must implicitly reject (divergent shared secret) or fail.
        if let Ok(ss_wrong_dk) = sub.kem_decaps(&dk_b, &ek_a, &ct) {
            assert_ne!(ss_wrong_dk, ss_enc);
        }
        // Decapsulating against mismatched ek_wire must also diverge via UniversalCombiner.
        if let Ok(ss_wrong_ek) = sub.kem_decaps(&dk_a, &ek_b, &ct) {
            assert_ne!(ss_wrong_ek, ss_enc);
        }

        // Truncated and oversized ek, dk, ct must all fail with exact length errors.
        for bad_ek in [Vec::new(), ek_a[..expected_ek - 1].to_vec(), [ek_a.as_slice(), &[0u8]].concat()] {
            assert_eq!(
                sub.kem_encaps_deterministic(&bad_ek, &seed64(0x40)),
                Err(CryptoError::InvalidPublicKeyLength {
                    expected: expected_ek,
                    got: bad_ek.len(),
                })
            );
            assert_eq!(
                sub.kem_decaps(&dk_a, &bad_ek, &ct),
                Err(CryptoError::InvalidPublicKeyLength {
                    expected: expected_ek,
                    got: bad_ek.len(),
                })
            );
        }

        for bad_dk in [Vec::new(), dk_a[..dk_a.len() - 1].to_vec(), [dk_a.as_slice(), &[0u8]].concat()] {
            assert_eq!(
                sub.kem_decaps(&bad_dk, &ek_a, &ct),
                Err(CryptoError::InvalidSecretKeyLength {
                    expected: dk_a.len(),
                    got: bad_dk.len(),
                })
            );
        }

        for bad_ct in [Vec::new(), ct[..expected_ct - 1].to_vec(), [ct.as_slice(), &[0u8]].concat()] {
            assert_eq!(
                sub.kem_decaps(&dk_a, &ek_a, &bad_ct),
                Err(CryptoError::InvalidCiphertextLength {
                    expected: expected_ct,
                    got: bad_ct.len(),
                })
            );
        }
    }

    // FIPS 203 public key validation must reject out-of-range ML-KEM-1024 coefficients.
    let malformed_mlkem_ek = vec![0xFFu8; 1_600];
    assert!(matches!(
        Suite03MlKem1024MlDsa87.kem_encaps_deterministic(&malformed_mlkem_ek, &seed64(0x55)),
        Err(CryptoError::InvalidKeyFormat(_))
    ));
}

#[test]
fn kem_ciphertext_bitflips_cause_implicit_rejection_across_pq_and_x25519_legs() {
    let suites: [&dyn CryptoSubstrate; 3] = [
        &Suite01Frodo1344SlhSha2,
        &Suite02Hqc256SlhShake,
        &Suite03MlKem1024MlDsa87,
    ];

    for (idx, sub) in suites.into_iter().enumerate() {
        let (ek, dk) = sub.kem_keygen(&seed64(0x30 + idx as u8)).unwrap();
        let (ct, ss_good) = sub.kem_encaps_deterministic(&ek, &seed64(0x60 + idx as u8)).unwrap();
        let pq_len = ct.len() - 32;

        // Flip bits at start, midpoint, end of PQ ciphertext, and inside the 32 B Elligator2 leg
        // (using 0x01 at the tail byte so we don't flip an unused top-2-bit padding bit of Fe25519).
        for (offset, mask) in [
            (0usize, 0x80u8),
            (pq_len / 2, 0x80),
            (pq_len - 1, 0x80),
            (pq_len, 0x80),
            (ct.len() - 1, 0x01),
        ] {
            let mut tampered = ct.clone();
            tampered[offset] ^= mask;
            if let Ok(ss_bad) = sub.kem_decaps(&dk, &ek, &tampered) {
                assert_ne!(
                    ss_bad, ss_good,
                    "suite {:?} offset {offset} bitflip must diverge shared secret",
                    sub.suite_id()
                );
            }
        }
    }
}

#[test]
fn hybrid_universal_combiner_sensitivity_and_dirty_x25519_low_order_rejection() {
    let ss_pq = [0x11u8; 32];
    let ss_t = [0x22u8; 32];
    let ct_pq = [0x33u8; 64];
    let ct_t = [0x44u8; 32];
    let ek_pq = [0x55u8; 64];
    let ek_t = [0x66u8; 32];

    let base = universal_combine(&ss_pq, &ss_t, &ct_pq, &ct_t, &ek_pq, &ek_t, SUITE03_KEM_LABEL);

    let mut mod_pq = ss_pq;
    mod_pq[0] ^= 1;
    assert_ne!(universal_combine(&mod_pq, &ss_t, &ct_pq, &ct_t, &ek_pq, &ek_t, SUITE03_KEM_LABEL), base);

    let mut mod_t = ss_t;
    mod_t[31] ^= 1;
    assert_ne!(universal_combine(&ss_pq, &mod_t, &ct_pq, &ct_t, &ek_pq, &ek_t, SUITE03_KEM_LABEL), base);

    let mut mod_ct_pq = ct_pq;
    mod_ct_pq[17] ^= 1;
    assert_ne!(universal_combine(&ss_pq, &ss_t, &mod_ct_pq, &ct_t, &ek_pq, &ek_t, SUITE03_KEM_LABEL), base);

    let mut mod_ct_t = ct_t;
    mod_ct_t[4] ^= 1;
    assert_ne!(universal_combine(&ss_pq, &ss_t, &ct_pq, &mod_ct_t, &ek_pq, &ek_t, SUITE03_KEM_LABEL), base);

    let mut mod_ek_pq = ek_pq;
    mod_ek_pq[63] ^= 1;
    assert_ne!(universal_combine(&ss_pq, &ss_t, &ct_pq, &ct_t, &mod_ek_pq, &ek_t, SUITE03_KEM_LABEL), base);

    let mut mod_ek_t = ek_t;
    mod_ek_t[15] ^= 1;
    assert_ne!(universal_combine(&ss_pq, &ss_t, &ct_pq, &ct_t, &ek_pq, &mod_ek_t, SUITE03_KEM_LABEL), base);

    assert_ne!(universal_combine(&ss_pq, &ss_t, &ct_pq, &ct_t, &ek_pq, &ek_t, SUITE01_KEM_LABEL), base);
    assert_ne!(universal_combine(&ss_pq, &ss_t, &ct_pq, &ct_t, &ek_pq, &ek_t, SUITE02_KEM_LABEL), base);

    // Low-order Curve25519 points must be rejected with LowOrderPoint.
    let kp = DirtyX25519Keypair::from_seed(&seed64(0x91)).unwrap();
    assert!(is_montgomery_u(&kp.decoded_u_point));
    assert_eq!(decode_elligator2_representative(&kp.wire_representative), kp.decoded_u_point);
    let low_order_points: [[u8; 32]; 4] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ];
    for pt in low_order_points {
        assert_eq!(dirty_x25519_dh(&kp.clamped_secret, &pt), Err(CryptoError::LowOrderPoint));
    }
}

#[test]
fn mldsa87_and_slh_composite_signatures_enforce_strict_and_and_domain_separation() {
    let msg = b"mycelium-ptt-composite-signature-payload";
    let ctx = b"mycelium-ptt-ctx";

    // Suite 0x03 (ML-DSA-87 + Ed25519) detailed offset checks
    let (vk3, sk3) = mldsa87_ed25519_keygen(&seed64(0x11)).unwrap();
    let (vk3_other, _) = mldsa87_ed25519_keygen(&seed64(0x12)).unwrap();
    assert_eq!(vk3.len(), MLDSA87_VK_LEN + 32);
    assert_eq!(sk3.len(), MLDSA87_SK_LEN + 32);

    let sig3 = mldsa87_ed25519_sign(&sk3, msg, ctx).unwrap();
    assert_eq!(sig3.len(), MLDSA87_SIG_LEN + 64);
    assert!(mldsa87_ed25519_verify(&vk3, msg, &sig3, ctx));

    // Message bit-flip, empty message, context mismatch, and oversized context (>255 B)
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    assert!(!mldsa87_ed25519_verify(&vk3, &bad_msg, &sig3, ctx));
    assert!(!mldsa87_ed25519_verify(&vk3, b"", &sig3, ctx));
    assert!(!mldsa87_ed25519_verify(&vk3, msg, &sig3, b"wrong-ctx"));
    assert!(!mldsa87_ed25519_verify(&vk3_other, msg, &sig3, ctx));
    assert_eq!(mldsa87_ed25519_sign(&sk3, msg, &[0x41u8; 256]), Err(CryptoError::ContextTooLong));
    assert!(mldsa87_ed25519_sign(&sk3, msg, &[0x41u8; 255]).is_ok());

    // Signature byte-flips across header (c_tilde), z-polynomial, hint, and Ed25519 legs
    let offsets = [
        0usize,
        15,
        64,
        1_024,
        MLDSA87_SIG_LEN / 2,
        MLDSA87_SIG_LEN - 50,
        MLDSA87_SIG_LEN - 1,
        MLDSA87_SIG_LEN,
        MLDSA87_SIG_LEN + 31,
        MLDSA87_SIG_LEN + 63,
    ];
    for offset in offsets {
        let mut flipped = sig3.clone();
        flipped[offset] ^= 0x01;
        assert!(
            !mldsa87_ed25519_verify(&vk3, msg, &flipped, ctx),
            "ML-DSA-87 composite verification must fail on flip at offset {offset}"
        );
    }

    // Truncated / oversized sig & vk & sk rejections
    assert!(!mldsa87_ed25519_verify(&vk3, msg, &sig3[..sig3.len() - 1], ctx));
    assert!(!mldsa87_ed25519_verify(&vk3[..vk3.len() - 1], msg, &sig3, ctx));
    assert_eq!(
        mldsa87_ed25519_sign(&sk3[..sk3.len() - 1], msg, ctx),
        Err(CryptoError::InvalidSecretKeyLength {
            expected: MLDSA87_SK_LEN + 32,
            got: sk3.len() - 1,
        })
    );

    // Suite 0x01 Root (SLH-SHA2-256f), Suite 0x01 Ticket (SLH-SHA2-128f), Suite 0x02 (SLH-SHAKE-256f)
    let (vk_ticket, sk_ticket) = slh_ed25519_keygen::<Sha2_128f>(&seed64(0x21)).unwrap();
    let sig_ticket = slh_ed25519_sign::<Sha2_128f>(&sk_ticket, msg, ctx).unwrap();
    assert!(slh_ed25519_verify::<Sha2_128f>(&vk_ticket, msg, &sig_ticket, ctx));

    let (vk1, sk1) = slh_ed25519_keygen::<Sha2_256f>(&seed64(0x22)).unwrap();
    let sig1 = slh_ed25519_sign::<Sha2_256f>(&sk1, msg, ctx).unwrap();
    assert!(slh_ed25519_verify::<Sha2_256f>(&vk1, msg, &sig1, ctx));

    let (vk2, sk2) = slh_ed25519_keygen::<Shake256f>(&seed64(0x23)).unwrap();
    let sig2 = slh_ed25519_sign::<Shake256f>(&sk2, msg, ctx).unwrap();
    assert!(slh_ed25519_verify::<Shake256f>(&vk2, msg, &sig2, ctx));

    // Strict-AND: breaking EITHER PQ leg OR Ed25519 leg fails verification for SLH-DSA suites.
    for (label, vk, sig, verify_fn) in [
        (
            "ticket",
            vk_ticket.as_slice(),
            sig_ticket.as_slice(),
            slh_ed25519_verify::<Sha2_128f> as fn(&[u8], &[u8], &[u8], &[u8]) -> bool,
        ),
        ("suite01", vk1.as_slice(), sig1.as_slice(), slh_ed25519_verify::<Sha2_256f>),
        ("suite02", vk2.as_slice(), sig2.as_slice(), slh_ed25519_verify::<Shake256f>),
    ] {
        let mut bad_pq = sig.to_vec();
        bad_pq[0] ^= 0x40;
        assert!(!verify_fn(vk, msg, &bad_pq, ctx), "{label} PQ leg flip must fail");

        let mut bad_pq_mid = sig.to_vec();
        bad_pq_mid[(sig.len() - 64) / 2] ^= 0x04;
        assert!(!verify_fn(vk, msg, &bad_pq_mid, ctx), "{label} PQ mid flip must fail");

        let mut bad_ed = sig.to_vec();
        let ed_pos = sig.len() - 16;
        bad_ed[ed_pos] ^= 0x20;
        assert!(!verify_fn(vk, msg, &bad_ed, ctx), "{label} Ed25519 leg flip must fail");
    }

    // Cross-suite confusion rejection & LAMPS prehash label domain separation
    assert!(!Suite02Hqc256SlhShake.sig_verify(&vk1, msg, &sig1, ctx));
    assert!(!Suite01Frodo1344SlhSha2.sig_verify(&vk2, msg, &sig2, ctx));
    assert!(!Suite03MlKem1024MlDsa87.sig_verify(&vk1, msg, &sig1, ctx));
    assert!(!Suite01TicketSlh128f.sig_verify(&vk3, msg, &sig3, ctx));

    let p_r1 = build_composite_prehash(SUITE01_ROOT_SIG_LABEL, msg, ctx).unwrap();
    let p_t1 = build_composite_prehash(SUITE01_TICKET_SIG_LABEL, msg, ctx).unwrap();
    let p_2 = build_composite_prehash(SUITE02_SIG_LABEL, msg, ctx).unwrap();
    let p_3 = build_composite_prehash(SUITE03_SIG_LABEL, msg, ctx).unwrap();
    assert_ne!(p_r1, p_t1);
    assert_ne!(p_r1, p_2);
    assert_ne!(p_r1, p_3);
    assert_ne!(p_2, p_3);
}

#[test]
fn xchacha20_poly1305_bitflips_truncation_aad_and_zeroizing() {
    let key = derive_key("mycelium-ptt-aead", b"ikm-material");
    let nonce = [0xA7u8; 24];
    let aad = b"mycelium-v1-aad-header-binding";
    let pt = b"Confidential sovereign payload for XChaCha20-Poly1305 AEAD verification";

    let ct = xchacha20_poly1305_encrypt(&key, &nonce, aad, pt).unwrap();
    assert_eq!(ct.len(), pt.len() + 16);

    let dec = xchacha20_poly1305_decrypt(&key, &nonce, aad, &ct).unwrap();
    assert_eq!(dec, pt);
    let dec_z: Zeroizing<Vec<u8>> = xchacha20_poly1305_decrypt_zeroizing(&key, &nonce, aad, &ct).unwrap();
    assert_eq!(dec_z.as_slice(), pt);

    // Every byte of key, nonce, AAD, ciphertext, and 16-byte Poly1305 tag must fail closed on 1-bit flip.
    for i in 0..key.len() {
        let mut bad_key = key;
        bad_key[i] ^= 0x01;
        assert_eq!(xchacha20_poly1305_decrypt(&bad_key, &nonce, aad, &ct), Err(CryptoError::AeadFailure));
    }
    for i in 0..nonce.len() {
        let mut bad_nonce = nonce;
        bad_nonce[i] ^= 0x01;
        assert_eq!(xchacha20_poly1305_decrypt(&key, &bad_nonce, aad, &ct), Err(CryptoError::AeadFailure));
    }
    for i in 0..aad.len() {
        let mut bad_aad = aad.to_vec();
        bad_aad[i] ^= 0x01;
        assert_eq!(xchacha20_poly1305_decrypt(&key, &nonce, &bad_aad, &ct), Err(CryptoError::AeadFailure));
    }
    assert_eq!(xchacha20_poly1305_decrypt(&key, &nonce, b"", &ct), Err(CryptoError::AeadFailure));
    for i in 0..ct.len() {
        let mut bad_ct = ct.clone();
        bad_ct[i] ^= 0x01;
        assert_eq!(xchacha20_poly1305_decrypt(&key, &nonce, aad, &bad_ct), Err(CryptoError::AeadFailure));
    }

    // Empty plaintext and large payload roundtrips
    let ct_empty = xchacha20_poly1305_encrypt(&key, &nonce, b"", b"").unwrap();
    assert_eq!(ct_empty.len(), 16);
    assert_eq!(xchacha20_poly1305_decrypt(&key, &nonce, b"", &ct_empty).unwrap(), b"");

    let big_pt: Vec<u8> = (0..65_536usize).map(|i| (i.wrapping_mul(13) & 0xFF) as u8).collect();
    let ct_big = xchacha20_poly1305_encrypt(&key, &nonce, aad, &big_pt).unwrap();
    assert_eq!(xchacha20_poly1305_decrypt_zeroizing(&key, &nonce, aad, &ct_big).unwrap().as_slice(), big_pt.as_slice());

    // Any ciphertext shorter than 16 bytes must be rejected immediately.
    for trunc_len in 0..16usize {
        assert_eq!(
            xchacha20_poly1305_decrypt(&key, &nonce, aad, &ct[..trunc_len]),
            Err(CryptoError::AeadFailure)
        );
        assert_eq!(
            xchacha20_poly1305_decrypt_zeroizing(&key, &nonce, aad, &ct[..trunc_len]),
            Err(CryptoError::AeadFailure)
        );
    }

    // Header protection involution & MAC / Merkle verification
    let mut hdr = *b"0123456789ABCDEF";
    let hdr_orig = hdr;
    let iv = [0x5Au8; 12];
    chacha20_header_protect(&key, &iv, &mut hdr);
    assert_ne!(hdr, hdr_orig);
    chacha20_header_protect(&key, &iv, &mut hdr);
    assert_eq!(hdr, hdr_orig);

    let mac = keyed_mac(&key, pt);
    assert!(verify_keyed_mac(&key, pt, &mac));
    let mut bad_mac = mac;
    bad_mac[31] ^= 1;
    assert!(!verify_keyed_mac(&key, pt, &bad_mac));

    let items: Vec<[u8; 4]> = (0..5u32).map(|n| n.to_be_bytes()).collect();
    let tree = Blake3MerkleTree::from_items(&items).unwrap();
    let mut proof = tree.inclusion_proof(2).unwrap();
    assert!(verify_inclusion_proof(&tree.root(), &items[2], &proof));
    assert!(!verify_inclusion_proof(&tree.root(), &items[3], &proof));
    proof.siblings[0][0] ^= 1;
    assert!(!verify_inclusion_proof(&tree.root(), &items[2], &proof));
}

#[test]
fn sigchain_lifecycle_rotation_revocation_and_adversarial_rejection() {
    let (root_vk, root_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&seed64(0x01)).unwrap();
    let (fake_vk, fake_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&seed64(0x02)).unwrap();
    let (dev1_vk, dev1_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x03)).unwrap();
    let (dev2_vk, dev2_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x04)).unwrap();
    let (rot_vk, rot_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x05)).unwrap();

    let t0 = 1_750_000_000u64;
    let empty_chain = IdentitySigchain::default();
    assert!(matches!(empty_chain.evaluate(t0), Err(CryptoError::SigchainError(_))));

    let mut chain = IdentitySigchain::new_with_genesis(root_vk.clone(), &root_sk, t0).unwrap();
    let d1 = chain
        .enroll_device(&root_sk, dev1_vk.clone(), &dev1_sk, SuiteId::MlKem1024MlDsa87, "desktop", t0 + 10)
        .unwrap();

    // Verify 90-day archival decay and rejuvenation
    assert_eq!(chain.evaluate(t0 + 10 + REJUVENATION_CUT_SECS - 1).unwrap().device_status(&d1), Some(DeviceStatus::Active));
    assert_eq!(
        chain.evaluate(t0 + 10 + REJUVENATION_CUT_SECS).unwrap().device_status(&d1),
        Some(DeviceStatus::ReadOnlyArchival)
    );
    chain.rejuvenate_device(&root_sk, d1, t0 + REJUVENATION_CUT_SECS + 100).unwrap();
    assert_eq!(
        chain.evaluate(t0 + REJUVENATION_CUT_SECS + 200).unwrap().device_status(&d1),
        Some(DeviceStatus::Active)
    );

    // Enroll and revoke second device; rejuvenating a revoked device must fail closed.
    let d2 = chain
        .enroll_device(&root_sk, dev2_vk.clone(), &dev2_sk, SuiteId::MlKem1024MlDsa87, "tablet", t0 + REJUVENATION_CUT_SECS + 250)
        .unwrap();
    chain.revoke_device(&root_sk, d2, "compromised", t0 + REJUVENATION_CUT_SECS + 300).unwrap();
    assert!(matches!(
        chain.rejuvenate_device(&root_sk, d2, t0 + REJUVENATION_CUT_SECS + 400),
        Err(CryptoError::SigchainError(_))
    ));

    // Adversarial checks on append_link before substrate rotation:
    let valid_state = chain.evaluate(t0 + REJUVENATION_CUT_SECS + 500).unwrap();
    let mut bad_prev_link = SigchainLink {
        seq: valid_state.head_seq() + 1,
        prev_hash: *valid_state.head_hash(),
        timestamp: t0 + REJUVENATION_CUT_SECS + 500,
        suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
        action: ChainAction::SetRecoveryQuorum {
            threshold: 2,
            total_shares: 3,
            guardian_ids: vec![UserRootId([1; 32]), UserRootId([2; 32]), UserRootId([3; 32])],
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    bad_prev_link.prev_hash[0] ^= 0xFF;
    bad_prev_link.root_sig = Suite01Frodo1344SlhSha2
        .sig_sign(&root_sk, &bad_prev_link.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    assert!(matches!(chain.append_link(bad_prev_link), Err(CryptoError::SigchainError(_))));

    // Out-of-order seq rejection
    let mut bad_seq_link = SigchainLink {
        seq: valid_state.head_seq() + 2,
        prev_hash: *valid_state.head_hash(),
        timestamp: t0 + REJUVENATION_CUT_SECS + 500,
        suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
        action: ChainAction::RejuvenateDevice { device_id: d1 },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    bad_seq_link.root_sig = Suite01Frodo1344SlhSha2
        .sig_sign(&root_sk, &bad_seq_link.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    assert!(matches!(chain.append_link(bad_seq_link), Err(CryptoError::SigchainError(_))));

    // Timestamp regression rejection
    let mut back_ts_link = SigchainLink {
        seq: valid_state.head_seq() + 1,
        prev_hash: *valid_state.head_hash(),
        timestamp: t0 + REJUVENATION_CUT_SECS + 200,
        suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
        action: ChainAction::RejuvenateDevice { device_id: d1 },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    back_ts_link.root_sig = Suite01Frodo1344SlhSha2
        .sig_sign(&root_sk, &back_ts_link.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    assert!(matches!(chain.append_link(back_ts_link), Err(CryptoError::SigchainError(_))));

    // Forged signature (signed with wrong root key) rejection
    let mut forged_link = SigchainLink {
        seq: valid_state.head_seq() + 1,
        prev_hash: *valid_state.head_hash(),
        timestamp: t0 + REJUVENATION_CUT_SECS + 500,
        suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
        action: ChainAction::RejuvenateDevice { device_id: d1 },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    forged_link.root_sig = Suite01Frodo1344SlhSha2
        .sig_sign(&fake_sk, &forged_link.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    assert!(matches!(chain.append_link(forged_link), Err(CryptoError::SigchainError(_))));
    let _ = fake_vk;

    // Missing device_cosig on EnrollDevice rejection
    let (dev3_vk, _) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x06)).unwrap();
    let mut missing_cosig = SigchainLink {
        seq: valid_state.head_seq() + 1,
        prev_hash: *valid_state.head_hash(),
        timestamp: t0 + REJUVENATION_CUT_SECS + 500,
        suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
        action: ChainAction::EnrollDevice {
            device_id: PeerId::from_device_vk(&dev3_vk),
            device_vk: dev3_vk,
            device_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            label: "unsigned-dev".into(),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    missing_cosig.root_sig = Suite01Frodo1344SlhSha2
        .sig_sign(&root_sk, &missing_cosig.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    assert!(matches!(chain.append_link(missing_cosig), Err(CryptoError::SigchainError(_))));

    // Rotate substrate from Suite 0x01 to Suite 0x03; afterwards old root_sk & wrong Suite 0x03 sk are rejected!
    let (_, wrong_rot_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x09)).unwrap();
    let t_rot = t0 + REJUVENATION_CUT_SECS + 600;
    chain
        .rotate_substrate(&root_sk, SuiteId::MlKem1024MlDsa87, rot_vk.clone(), &rot_sk, t_rot)
        .unwrap();
    assert!(matches!(
        chain.rejuvenate_device(&root_sk, d1, t_rot + 10),
        Err(CryptoError::InvalidSecretKeyLength { .. })
    ));
    assert!(matches!(
        chain.rejuvenate_device(&wrong_rot_sk, d1, t_rot + 10),
        Err(CryptoError::SigchainError(_))
    ));
    chain.rejuvenate_device(&rot_sk, d1, t_rot + 20).unwrap();

    let decoded = IdentitySigchain::from_cbor(&chain.to_cbor().unwrap()).unwrap();
    let ev = decoded.evaluate(t_rot + 30).unwrap();
    assert_eq!(ev.root_id(), UserRootId::from_genesis_vk(&root_vk));
    assert_eq!(ev.active_root_suite(), SuiteId::MlKem1024MlDsa87);
    assert_eq!(ev.active_root_vk(), rot_vk.as_slice());
    assert_eq!(ev.evaluated_at_unix_s(), t_rot + 30);
    assert_eq!(ev.active_device_count(), 1);
    assert_eq!(ev.device_status(&d1), Some(DeviceStatus::Active));
    assert_eq!(ev.device_status(&d2), Some(DeviceStatus::Revoked));
    assert_eq!(
        DeviceStatus::Active.join(DeviceStatus::ReadOnlyArchival),
        DeviceStatus::ReadOnlyArchival
    );
    assert_eq!(
        DeviceStatus::ReadOnlyArchival.join(DeviceStatus::Revoked),
        DeviceStatus::Revoked
    );
    let d1_rec = ev.device(&d1).expect("d1 enrolled");
    assert_eq!(ev.devices().len(), 2);
    assert_eq!(
        d1_rec.status_at(t_rot + 20 + REJUVENATION_CUT_SECS - 1),
        DeviceStatus::Active
    );
    assert_eq!(
        d1_rec.status_at(t_rot + 20 + REJUVENATION_CUT_SECS),
        DeviceStatus::ReadOnlyArchival
    );
    let d2_rec = ev.device(&d2).expect("d2 enrolled");
    assert!(d2_rec.is_revoked());
    assert_eq!(d2_rec.last_endorsed_at(), None);
    assert_eq!(d2_rec.status_at(0), DeviceStatus::Revoked);
}

#[test]
fn ecvrf_deterministic_proof_and_tamper_rejection() {
    let kp = EcvrfKeypair::from_device_master_seed(&[0x5Du8; 32]);
    let alpha = b"MYC-AUDIT-V1-epoch-12345";
    let (pi1, beta1) = kp.prove(alpha).unwrap();
    let (pi2, beta2) = kp.prove(alpha).unwrap();
    assert_eq!(pi1.len(), ECVRF_PROOF_LEN);
    assert_eq!(beta1.len(), ECVRF_HASH_LEN);
    assert_eq!(kp.public_key().len(), ECVRF_PK_LEN);
    assert_eq!(pi1, pi2);
    assert_eq!(beta1, beta2);

    assert_eq!(ecvrf_verify(kp.public_key(), alpha, &pi1), Ok(beta1));
    assert_eq!(ecvrf_proof_to_hash(&pi1), Ok(beta1));

    // Wrong alpha -> VrfVerificationFailed
    assert_eq!(ecvrf_verify(kp.public_key(), b"MYC-AUDIT-V1-epoch-12346", &pi1), Err(CryptoError::VrfVerificationFailed));

    // Wrong public key -> VrfVerificationFailed
    let kp_other = EcvrfKeypair::from_device_master_seed(&[0x5Eu8; 32]);
    assert_eq!(ecvrf_verify(kp_other.public_key(), alpha, &pi1), Err(CryptoError::VrfVerificationFailed));

    // Tampered beta diverges
    let mut bad_beta = beta1;
    bad_beta[0] ^= 0x01;
    assert_ne!(ecvrf_verify(kp.public_key(), alpha, &pi1).unwrap(), bad_beta);

    // Tamper proof across Gamma (0..32), c (32..48), and s (48..80)
    for offset in [0usize, 15, 31, 32, 40, 47, 48, 64, 79] {
        let mut tampered_pi = pi1;
        tampered_pi[offset] ^= 0x01;
        let res = ecvrf_verify(kp.public_key(), alpha, &tampered_pi);
        assert!(
            matches!(res, Err(CryptoError::InvalidVrfProof | CryptoError::VrfVerificationFailed)),
            "tampered proof at offset {offset} must fail, got {res:?}"
        );
    }

    // Small-order public key (identity point) rejected
    let mut identity_pk = [0u8; 32];
    identity_pk[0] = 1;
    assert_eq!(ecvrf_verify(&identity_pk, alpha, &pi1), Err(CryptoError::InvalidVrfPublicKey));
}

#[test]
fn shamir_threshold_quorum_underquorum_and_duplicate_share_rejection() {
    let guardians: Vec<_> = (0..DEFAULT_RECOVERY_SHARES)
        .map(|i| Suite01Frodo1344SlhSha2.kem_keygen(&seed64(0x70 + i)).unwrap())
        .collect();
    let eks: Vec<&[u8]> = guardians.iter().map(|(ek, _)| ek.as_slice()).collect();
    let root_seed = seed64(0xAA);
    let mut rng = ChaCha20Rng::from_seed([0x42u8; 32]);

    // Invalid split parameters rejected
    assert!(matches!(
        split_and_encapsulate_root_seed_with_rng(&root_seed, 1, &eks, &mut rng),
        Err(CryptoError::ShamirError(_))
    ));
    assert!(matches!(
        split_and_encapsulate_root_seed_with_rng(&root_seed, 6, &eks, &mut rng),
        Err(CryptoError::ShamirError(_))
    ));

    let pkgs = split_and_encapsulate_root_seed_with_rng(
        &root_seed,
        DEFAULT_RECOVERY_THRESHOLD,
        &eks,
        &mut rng,
    )
    .unwrap();
    assert_eq!(pkgs.len(), usize::from(DEFAULT_RECOVERY_SHARES));

    // Multiple distinct 3-of-5 quorums must recover exact root_seed.
    for subset in [[0usize, 1, 2], [0, 2, 4], [1, 3, 4], [2, 3, 4]] {
        let quorum = [
            (&pkgs[subset[0]], guardians[subset[0]].1.as_slice(), guardians[subset[0]].0.as_slice()),
            (&pkgs[subset[1]], guardians[subset[1]].1.as_slice(), guardians[subset[1]].0.as_slice()),
            (&pkgs[subset[2]], guardians[subset[2]].1.as_slice(), guardians[subset[2]].0.as_slice()),
        ];
        let recovered = recover_root_seed_from_guardian_shares(DEFAULT_RECOVERY_THRESHOLD, &quorum).unwrap();
        assert_eq!(*recovered, root_seed);
    }

    // Decapsulate raw shares for under-quorum and duplicate-share attacks.
    let s0 = decapsulate_guardian_share(&pkgs[0], &guardians[0].1, &guardians[0].0).unwrap();
    let s1 = decapsulate_guardian_share(&pkgs[1], &guardians[1].1, &guardians[1].0).unwrap();

    // (k - 1) under-quorum fails when threshold=3, and even forcing k=2 yields wrong seed!
    assert!(matches!(
        reconstruct_root_seed(DEFAULT_RECOVERY_THRESHOLD, &[s0.clone(), s1.clone()]),
        Err(CryptoError::ShamirError(_))
    ));
    let wrong_seed = reconstruct_root_seed(2, &[s0.clone(), s1.clone()]).unwrap();
    assert_ne!(*wrong_seed, root_seed);

    // Duplicate share index must be rejected by GF(2^8) Lagrange interpolation.
    assert!(matches!(
        reconstruct_root_seed(DEFAULT_RECOVERY_THRESHOLD, &[s0.clone(), s0, s1]),
        Err(CryptoError::ShamirError(_))
    ));

    // Wrong guardian dk, tampered encrypted_share, and guardian_index AAD mismatch fail closed.
    assert_eq!(
        decapsulate_guardian_share(&pkgs[0], &guardians[1].1, &guardians[0].0),
        Err(CryptoError::AeadFailure)
    );
    let mut bad_share_ct = pkgs[0].clone();
    bad_share_ct.encrypted_share[0] ^= 1;
    assert_eq!(
        decapsulate_guardian_share(&bad_share_ct, &guardians[0].1, &guardians[0].0),
        Err(CryptoError::AeadFailure)
    );
    let mut bad_guardian_idx = pkgs[0].clone();
    bad_guardian_idx.guardian_index = 9;
    assert_eq!(
        decapsulate_guardian_share(&bad_guardian_idx, &guardians[0].1, &guardians[0].0),
        Err(CryptoError::AeadFailure)
    );
}

#[test]
fn ecvrf_juror_draft_ticket_kat_eligibility_and_adversarial_seams() {
    assert_eq!(TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS, 4);
    assert_eq!(TRIBUNAL_MAX_PANEL_ROUND, 2);
    assert_eq!(TRIBUNAL_ECVRF_DRAFT_DOMAIN, b"mycelium-tribunal-ecvrf-draft");
    assert_eq!(TRIBUNAL_ECVRF_ALPHA_LEN, 62);

    let juror_kp = EcvrfKeypair::from_device_master_seed(&[0x73u8; 32]);
    let other_kp = EcvrfKeypair::from_device_master_seed(&[0x74u8; 32]);
    let case_id = [0x9Au8; 32];
    let min_tau = 1u64 << 28;

    // Deterministic KAT check: proving twice yields identical proof & rank_score_u64,
    // matching standalone RFC 9381 ECVRF verification over domain-separated alpha.
    for round in 0u8..=TRIBUNAL_MAX_PANEL_ROUND {
        let t1 = prove_juror_draft_ticket(&juror_kp, &case_id, round).unwrap();
        let t2 = prove_juror_draft_ticket(&juror_kp, &case_id, round).unwrap();
        assert_eq!(t1, t2);

        let alpha = build_juror_draft_alpha(&case_id, round);
        let beta = ecvrf_verify(juror_kp.public_key(), &alpha, &t1.vrf_proof).unwrap();
        assert_eq!(vrf_hash_to_rank_score_u64(&beta), t1.rank_score_u64);

        let rank_ok =
            verify_juror_draft_ticket(&t1, 4, min_tau, min_tau, t1.rank_score_u64).unwrap();
        assert_eq!(rank_ok, t1.rank_score_u64);

        let cbor = t1.to_cbor().unwrap();
        assert_eq!(JurorDraftTicket::from_cbor(&cbor).unwrap(), t1);
    }

    let ticket = prove_juror_draft_ticket(&juror_kp, &case_id, 0).unwrap();

    // 1. d < 4 unconditional rejection across all panel rounds (self, friend, FoAF, 3-hop).
    for round in [0u8, 1, 2, 3, 255] {
        let rt = prove_juror_draft_ticket(&juror_kp, &case_id, round).unwrap();
        for hops in 0u8..4u8 {
            assert!(
                matches!(
                    verify_juror_draft_ticket(&rt, hops, u64::MAX, min_tau, u64::MAX),
                    Err(CryptoError::JurorDraftIneligible(_))
                ),
                "hops={hops} round={round} must be unconditionally rejected"
            );
        }
    }

    // 2. tau < min_tau rejection across all rounds.
    for round in 0u8..=2u8 {
        let rt = prove_juror_draft_ticket(&juror_kp, &case_id, round).unwrap();
        for bad_tau in [0u64, 1, min_tau - 1] {
            assert!(matches!(
                verify_juror_draft_ticket(&rt, 6, bad_tau, min_tau, u64::MAX),
                Err(CryptoError::JurorDraftIneligible(_))
            ));
        }
    }

    // 3. panel_round > 2 rejection (no unbounded SPRT expansion beyond J_2 = 23).
    for bad_round in [3u8, 4, 7, 128, 255] {
        let rt = prove_juror_draft_ticket(&juror_kp, &case_id, bad_round).unwrap();
        assert!(matches!(
            verify_juror_draft_ticket(&rt, 4, min_tau, min_tau, u64::MAX),
            Err(CryptoError::JurorDraftIneligible(_))
        ));
    }

    // 4. Selection cutoff boundary enforcement.
    if ticket.rank_score_u64 > 0 {
        assert!(matches!(
            verify_juror_draft_ticket(&ticket, 4, min_tau, min_tau, ticket.rank_score_u64 - 1),
            Err(CryptoError::JurorDraftIneligible(_))
        ));
    }

    // 5. Cryptographic forgeries: wrong VRF PK, small-order identity PK, cross-case replay,
    //    cross-round replay, forged rank_score_u64, and proof bitflips.
    let mut wrong_pk = ticket.clone();
    wrong_pk.juror_vrf_pk = *other_kp.public_key();
    assert_eq!(
        verify_juror_draft_ticket(&wrong_pk, 4, min_tau, min_tau, u64::MAX),
        Err(CryptoError::VrfVerificationFailed)
    );

    let mut small_order_pk = ticket.clone();
    small_order_pk.juror_vrf_pk = [0u8; 32];
    small_order_pk.juror_vrf_pk[0] = 1;
    assert_eq!(
        verify_juror_draft_ticket(&small_order_pk, 4, min_tau, min_tau, u64::MAX),
        Err(CryptoError::InvalidVrfPublicKey)
    );

    let mut wrong_case = ticket.clone();
    wrong_case.case_id[0] ^= 0x01;
    assert_eq!(
        verify_juror_draft_ticket(&wrong_case, 4, min_tau, min_tau, u64::MAX),
        Err(CryptoError::VrfVerificationFailed)
    );

    let mut wrong_round = ticket.clone();
    wrong_round.panel_round = 1;
    assert_eq!(
        verify_juror_draft_ticket(&wrong_round, 4, min_tau, min_tau, u64::MAX),
        Err(CryptoError::VrfVerificationFailed)
    );

    let mut forged_rank = ticket.clone();
    forged_rank.rank_score_u64 ^= 0x01;
    assert_eq!(
        verify_juror_draft_ticket(&forged_rank, 4, min_tau, min_tau, u64::MAX),
        Err(CryptoError::VrfVerificationFailed)
    );

    for offset in [0usize, 15, 31, 32, 47, 48, 63, 79] {
        let mut flipped = ticket.clone();
        flipped.vrf_proof[offset] ^= 0x01;
        let res = verify_juror_draft_ticket(&flipped, 4, min_tau, min_tau, u64::MAX);
        assert!(matches!(
            res,
            Err(CryptoError::InvalidVrfProof | CryptoError::VrfVerificationFailed)
        ));
    }
}

#[test]
fn blinded_absence_commitment_collision_resistance_and_hiding() {
    let bao_root = [0x45u8; 32];
    let entity_id = [0x67u8; 32];
    let case_salt = [0x89u8; 32];

    let base = derive_blinded_absence_commitment(&bao_root, &entity_id, &case_salt);
    assert!(verify_blinded_absence_commitment(
        &bao_root, &entity_id, &case_salt, &base
    ));

    // Must never leak raw bao_root or unkeyed BLAKE3(bao_root).
    assert_ne!(base, bao_root);
    assert_ne!(base, *blake3::hash(&bao_root).as_bytes());

    // 1-bit avalanche / collision resistance across every byte of bao_root, entity_id, and case_salt.
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(base);

    for i in 0..32usize {
        let mut b = bao_root;
        b[i] ^= 0x80;
        let c_b = derive_blinded_absence_commitment(&b, &entity_id, &case_salt);
        assert!(seen.insert(c_b), "collision on bao_root byte {i}");
        assert!(!verify_blinded_absence_commitment(
            &b, &entity_id, &case_salt, &base
        ));

        let mut e = entity_id;
        e[i] ^= 0x40;
        let c_e = derive_blinded_absence_commitment(&bao_root, &e, &case_salt);
        assert!(seen.insert(c_e), "collision on entity_id byte {i}");
        assert!(!verify_blinded_absence_commitment(
            &bao_root, &e, &case_salt, &base
        ));

        let mut s = case_salt;
        s[i] ^= 0x20;
        let c_s = derive_blinded_absence_commitment(&bao_root, &entity_id, &s);
        assert!(seen.insert(c_s), "collision on case_salt byte {i}");
        assert!(!verify_blinded_absence_commitment(
            &bao_root, &entity_id, &s, &base
        ));
    }

    // Argument-order permutation sensitivity.
    assert_ne!(
        derive_blinded_absence_commitment(&entity_id, &bao_root, &case_salt),
        base
    );
    assert_ne!(
        derive_blinded_absence_commitment(&bao_root, &case_salt, &entity_id),
        base
    );
}

#[test]
fn franked_esp_report_envelope_roundtrip_wrong_key_and_tampered_aad_seams() {
    assert_eq!(SUITE03_KEM_WIRE_LEN, 1_600);
    assert_eq!(FRANKED_ESP_INNER_HEADER_LEN, 96);
    assert_eq!(FRANKED_ESP_MIN_AEAD_LEN, 136);
    assert_eq!(PINNED_STATUTORY_ESP_KEM_EK.len(), SUITE03_KEM_WIRE_LEN);

    let (esp_ek, esp_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0xE1)).unwrap();
    let (civilian_ek, civilian_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0xE2)).unwrap();

    let entity_id = [0x1Au8; 32];
    let bao_root = [0x2Bu8; 32];
    let author_root_id = [0x3Cu8; 32];
    let metadata_cbor = b"\xa3gversion\x07etrackaAgcontextmstatutory-esp";

    // Sealing to PINNED_STATUTORY_ESP_KEM_EK must succeed and produce zero-plaintext CBOR,
    // while decapsulation by any civilian keypair fails closed.
    let pinned_env = seal_franked_esp_report(
        &PINNED_STATUTORY_ESP_KEM_EK,
        EspReportTrack::StatutoryContraband,
        &entity_id,
        &bao_root,
        &author_root_id,
        metadata_cbor,
    )
    .unwrap();
    let pinned_cbor = pinned_env.to_cbor().unwrap();
    assert!(!pinned_cbor
        .windows(32)
        .any(|w| w == entity_id || w == bao_root || w == author_root_id));
    assert_eq!(
        open_franked_esp_report(&pinned_env, &civilian_dk, &PINNED_STATUTORY_ESP_KEM_EK),
        Err(CryptoError::AeadFailure)
    );

    // Non-statutory tracks are structurally rejected before encapsulation.
    for track in [
        EspReportTrack::VictimPrivacyCrisis,
        EspReportTrack::ContentLabelingFlood,
        EspReportTrack::BlindBridgingTribunal,
    ] {
        assert!(!track.is_statutory_contraband());
        assert!(matches!(
            seal_franked_esp_report(
                &esp_ek,
                track,
                &entity_id,
                &bao_root,
                &author_root_id,
                metadata_cbor,
            ),
            Err(CryptoError::FrankingError(_))
        ));
    }

    // Malformed / wrong-length ESP public keys fail closed.
    assert_eq!(
        seal_franked_esp_report(
            &esp_ek[..1599],
            EspReportTrack::StatutoryContraband,
            &entity_id,
            &bao_root,
            &author_root_id,
            metadata_cbor,
        ),
        Err(CryptoError::InvalidPublicKeyLength {
            expected: SUITE03_KEM_WIRE_LEN,
            got: 1599,
        })
    );
    assert!(matches!(
        seal_franked_esp_report(
            &vec![0xFFu8; SUITE03_KEM_WIRE_LEN],
            EspReportTrack::StatutoryContraband,
            &entity_id,
            &bao_root,
            &author_root_id,
            metadata_cbor,
        ),
        Err(CryptoError::InvalidKeyFormat(_))
    ));

    // Deterministic RNG seal + OS RNG seal roundtrips.
    let mut rng = ChaCha20Rng::from_seed([0xD4u8; 32]);
    let env = seal_franked_esp_report_with_rng(
        &esp_ek,
        EspReportTrack::StatutoryContraband,
        &entity_id,
        &bao_root,
        &author_root_id,
        metadata_cbor,
        &mut rng,
    )
    .unwrap();
    let env_os = seal_franked_esp_report(
        &esp_ek,
        EspReportTrack::StatutoryContraband,
        &entity_id,
        &bao_root,
        &author_root_id,
        metadata_cbor,
    )
    .unwrap();
    assert_ne!(env.kem_ciphertext, env_os.kem_ciphertext);
    assert_ne!(env.blinded_absence_commitment, env_os.blinded_absence_commitment);

    for candidate in [&env, &env_os] {
        let cbor = candidate.to_cbor().unwrap();
        assert!(!cbor
            .windows(32)
            .any(|w| w == entity_id || w == bao_root || w == author_root_id));
        let decoded = FrankedEspReportEnvelope::from_cbor(&cbor).unwrap();
        let opened = open_franked_esp_report(&decoded, &esp_dk, &esp_ek).unwrap();
        assert_eq!(opened.entity_id, entity_id);
        assert_eq!(opened.bao_root, bao_root);
        assert_eq!(opened.author_root_id, author_root_id);
        assert_eq!(opened.reporter_franking_tag, candidate.reporter_franking_tag);
        assert_eq!(opened.metadata_cbor.as_slice(), metadata_cbor);
    }

    // Wrong keypair (e.g., civilian peer / relay attempting to open) fails closed.
    assert_eq!(
        open_franked_esp_report(&env, &civilian_dk, &civilian_ek),
        Err(CryptoError::AeadFailure)
    );
    assert_eq!(
        open_franked_esp_report(&env, &civilian_dk, &esp_ek),
        Err(CryptoError::AeadFailure)
    );
    assert_eq!(
        open_franked_esp_report(&env, &esp_dk, &civilian_ek),
        Err(CryptoError::AeadFailure)
    );

    // Tampered-AAD rejection across every bound envelope header field.
    for idx in [0usize, 15, 31] {
        let mut t_commit = env.clone();
        t_commit.blinded_absence_commitment[idx] ^= 0x01;
        assert_eq!(
            open_franked_esp_report(&t_commit, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );

        let mut t_tag = env.clone();
        t_tag.reporter_franking_tag[idx] ^= 0x01;
        assert_eq!(
            open_franked_esp_report(&t_tag, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );
    }

    // Bitflips across PQ leg & X25519 leg of KEM ciphertext, plus nonce/body/tag of AEAD payload.
    for kem_idx in [0usize, 784, 1567, 1568, 1599] {
        let mut t_kem = env.clone();
        t_kem.kem_ciphertext[kem_idx] ^= 0x01;
        assert_eq!(
            open_franked_esp_report(&t_kem, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );
    }
    for aead_idx in [0usize, 23, 24, 56, 88, env.encrypted_payload.len() - 1] {
        let mut t_aead = env.clone();
        t_aead.encrypted_payload[aead_idx] ^= 0x01;
        assert_eq!(
            open_franked_esp_report(&t_aead, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );
    }

    // Verified bounds kernel rejections (< 136 B AEAD or != 1600 B KEM).
    let mut short_aead = env.clone();
    short_aead.encrypted_payload.truncate(FRANKED_ESP_MIN_AEAD_LEN - 1);
    assert_eq!(
        open_franked_esp_report(&short_aead, &esp_dk, &esp_ek),
        Err(CryptoError::AeadFailure)
    );

    let mut oversized_kem = env;
    oversized_kem.kem_ciphertext.push(0);
    assert_eq!(
        open_franked_esp_report(&oversized_kem, &esp_dk, &esp_ek),
        Err(CryptoError::InvalidCiphertextLength {
            expected: SUITE03_KEM_WIRE_LEN,
            got: SUITE03_KEM_WIRE_LEN + 1,
        })
    );
}

#[test]
fn ecvrf_pk_validation_and_rendezvous_register_slot_pop_seams() {
    let kp = EcvrfKeypair::from_device_master_seed(&[0x91u8; 32]);
    assert!(is_valid_ecvrf_public_key(kp.public_key()));
    let mut identity_pk = [0u8; 32];
    identity_pk[0] = 1;
    assert!(!is_valid_ecvrf_public_key(&identity_pk));
    assert!(!is_valid_ecvrf_public_key(&[0xFFu8; 32]));

    let master_a = [0x41u8; 32];
    let master_b = [0x42u8; 32];
    let tag_1 = [0x71u8; 32];
    let tag_2 = [0x72u8; 32];
    let (seed_a1, vk_a1) = derive_rendezvous_slot_keypair(&master_a, &tag_1);
    let (_, vk_a2) = derive_rendezvous_slot_keypair(&master_a, &tag_2);
    let (_, vk_b1) = derive_rendezvous_slot_keypair(&master_b, &tag_1);
    assert_ne!(vk_a1, vk_a2);
    assert_ne!(vk_a1, vk_b1);

    let ts = 1_780_000_123u64;
    let (r, s) = sign_rendezvous_register_proof(&seed_a1, &tag_1, ts, true);
    assert!(verify_rendezvous_register_proof(&vk_a1, &tag_1, ts, true, &r, &s));
    assert!(!verify_rendezvous_register_proof(&vk_a1, &tag_1, ts, false, &r, &s));
    assert!(!verify_rendezvous_register_proof(&vk_a1, &tag_1, ts + 1, true, &r, &s));
    assert!(!verify_rendezvous_register_proof(&vk_a1, &tag_2, ts, true, &r, &s));
    assert!(!verify_rendezvous_register_proof(&vk_b1, &tag_1, ts, true, &r, &s));
    assert!(!verify_rendezvous_register_proof(&identity_pk, &tag_1, ts, true, &r, &s));
}

#[test]
fn sigchain_finite_caps_16_active_64_total_and_1024_links_fail_closed() {
    use mycelium_crypto::{
        MAX_ACTIVE_SIGCHAIN_DEVICES, MAX_SIGCHAIN_DEVICES, MAX_SIGCHAIN_LINKS,
    };

    let (root01_vk, root01_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&seed64(0xA0)).unwrap();
    let (root03_vk, root03_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0xA1)).unwrap();
    let mut ts = 1_800_000_000u64;

    let mut chain = IdentitySigchain::new_with_genesis(root01_vk, &root01_sk, ts).unwrap();
    // Rotate immediately onto fast Suite 0x03 (ML-DSA-87 + Ed25519) for high-volume cap verification.
    ts += 1;
    chain
        .rotate_substrate(&root01_sk, SuiteId::MlKem1024MlDsa87, root03_vk, &root03_sk, ts)
        .unwrap();

    // Enroll 16 active devices (`MAX_ACTIVE_SIGCHAIN_DEVICES = 16`).
    let mut enrolled = Vec::new();
    for i in 0..MAX_ACTIVE_SIGCHAIN_DEVICES {
        let mut dev_seed = [0u8; 64];
        dev_seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let (dvk, dsk) = Suite03MlKem1024MlDsa87.sig_keygen(&dev_seed).unwrap();
        ts += 1;
        let pid = chain
            .enroll_device(
                &root03_sk,
                dvk,
                &dsk,
                SuiteId::MlKem1024MlDsa87,
                format!("dev-{i}"),
                ts,
            )
            .unwrap();
        enrolled.push(pid);
    }
    assert_eq!(chain.evaluate(ts).unwrap().active_device_count(), 16);

    // 17th concurrently active device MUST fail closed!
    let (extra_vk, extra_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0xEE)).unwrap();
    assert!(matches!(
        chain.enroll_device(
            &root03_sk,
            extra_vk,
            &extra_sk,
            SuiteId::MlKem1024MlDsa87,
            "overflow-active-17",
            ts + 1,
        ),
        Err(CryptoError::SigchainError(_))
    ));

    // Revoking prior devices frees active slots up to `MAX_SIGCHAIN_DEVICES = 64` total historical devices.
    for &pid in &enrolled {
        ts += 1;
        chain
            .revoke_device(&root03_sk, pid, "rotate-fleet", ts)
            .unwrap();
    }
    for i in MAX_ACTIVE_SIGCHAIN_DEVICES..MAX_SIGCHAIN_DEVICES {
        let mut dev_seed = [0u8; 64];
        dev_seed[..8].copy_from_slice(&(i as u64 + 1_000).to_le_bytes());
        let (dvk, dsk) = Suite03MlKem1024MlDsa87.sig_keygen(&dev_seed).unwrap();
        ts += 1;
        let pid = chain
            .enroll_device(
                &root03_sk,
                dvk,
                &dsk,
                SuiteId::MlKem1024MlDsa87,
                format!("dev-{i}"),
                ts,
            )
            .unwrap();
        ts += 1;
        chain
            .revoke_device(&root03_sk, pid, "retired", ts)
            .unwrap();
    }
    assert_eq!(chain.evaluate(ts).unwrap().devices().len(), 64);

    // 65th historical device MUST fail closed even with 0 active devices!
    let (dev65_vk, dev65_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0xEF)).unwrap();
    assert!(matches!(
        chain.enroll_device(
            &root03_sk,
            dev65_vk,
            &dev65_sk,
            SuiteId::MlKem1024MlDsa87,
            "overflow-total-65",
            ts + 1,
        ),
        Err(CryptoError::SigchainError(_))
    ));

    // Test `MAX_SIGCHAIN_LINKS = 1,024` hard cap via CBOR deserialization & append_link:
    #[derive(serde::Serialize)]
    struct OversizedWire {
        links: Vec<SigchainLink>,
    }
    let sample_link = chain.links()[0].clone();
    let oversized_wire = OversizedWire {
        links: vec![sample_link; MAX_SIGCHAIN_LINKS + 1],
    };
    let mut cbor_buf = Vec::new();
    ciborium::ser::into_writer(&oversized_wire, &mut cbor_buf).unwrap();
    assert!(matches!(
        IdentitySigchain::from_cbor(&cbor_buf),
        Err(CryptoError::SerializationError(_))
    ));
}
