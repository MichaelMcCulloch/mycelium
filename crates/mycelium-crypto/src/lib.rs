// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 0 cryptographic primitives and post-quantum hybrid suites for Mycelium.

pub mod combiner;
pub mod composite_sig;
pub mod ecvrf;
pub mod elligator_dirty;
pub mod error;
pub mod franking;
pub mod pseudonym;
pub mod shamir;
pub mod sigchain;
pub mod substrate;
pub mod symmetric;
pub mod verified_crypto;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use combiner::{
    SUITE01_KEM_LABEL, SUITE02_KEM_LABEL, SUITE03_KEM_LABEL, universal_combine,
};
pub use composite_sig::{
    COMPOSITE_SIG_PREFIX, SUITE01_ROOT_SIG_LABEL, SUITE01_TICKET_SIG_LABEL, SUITE02_SIG_LABEL,
    SUITE03_SIG_LABEL, build_composite_prehash, mldsa87_ed25519_extract_ed25519_keypair,
    mldsa87_ed25519_extract_ed25519_vk,
};
pub use ecvrf::{
    ECVRF_HASH_LEN, ECVRF_PK_LEN, ECVRF_PROOF_LEN, EcvrfKeypair, JurorDraftTicket,
    TRIBUNAL_ECVRF_ALPHA_LEN, TRIBUNAL_ECVRF_DRAFT_DOMAIN, TRIBUNAL_MAX_PANEL_ROUND,
    TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS, build_juror_draft_alpha, ecvrf_proof_to_hash, ecvrf_verify,
    is_valid_ecvrf_public_key, prove_juror_draft_ticket, verify_juror_draft_ticket,
    vrf_hash_to_rank_score_u64,
};
pub use elligator_dirty::{
    DirtyX25519Keypair, decode_elligator2_representative, dirty_x25519_dh, is_montgomery_u,
};
pub use error::CryptoError;
pub use franking::{
    BLINDED_ABSENCE_COMMITMENT_CONTEXT, EspReportTrack, FRANKED_ESP_AAD_DOMAIN,
    FRANKED_ESP_AEAD_KEY_CONTEXT, FRANKED_ESP_BLIND_SALT_CONTEXT, FRANKED_ESP_INNER_HEADER_LEN,
    FRANKED_ESP_MAC_KEY_CONTEXT, FRANKED_ESP_MIN_AEAD_LEN, FRANKED_ESP_TAG_DOMAIN,
    FrankedEspReportEnvelope, OpenedFrankedEspReport, PINNED_STATUTORY_ESP_KEM_EK,
    SUITE03_KEM_WIRE_LEN, derive_blinded_absence_commitment, open_franked_esp_report,
    seal_franked_esp_report, seal_franked_esp_report_with_rng, verify_blinded_absence_commitment,
};
pub use pseudonym::{
    AIRSHARE_CONTEXT_DOMAIN, EpochDay, FloodSlashPermit, KEY_IMAGE_DOMAIN, LocalFloodSlash,
    LocalPseudonymSeal, MAX_RLN_EPOCH_SHARES, PRINCIPAL_DOMAIN, PSEUDONYM_RING_MAX,
    PSEUDONYM_RING_MIN, PseudonymPrincipalId, RENDEZVOUS_SLOT_POP_DOMAIN, RLN_A0_DOMAIN,
    RLN_COEFF_DOMAIN, RLN_DEFAULT_BURST_THRESHOLD, RLN_LATTICE_CONFLICT_SLASHED,
    RLN_LATTICE_EMPTY, RLN_LATTICE_SINGLE, RLN_WINDOW_SECS, RlnBurstWindow, RlnEpochShareTracker,
    RlnShare, VENUE_CHECKIN_CONTEXT_DOMAIN, VerifiedRlnSlashSemilattice,
    compute_ring_min_trust_q16, create_rln_share, create_rln_share_with_rng,
    derive_epoch_ephemeral_posting_keypair, derive_key_image, derive_pseudonym_principal,
    derive_rendezvous_slot_keypair, derive_rln_a0_commitment, derive_venue_checkin_vk,
    recover_rln_secret_from_shares, seal_local_pseudonym, seal_local_pseudonym_with_rng,
    sign_rendezvous_register_proof, sign_venue_checkin_proof, sign_with_ephemeral_post_key,
    verify_ephemeral_post_signature, verify_flood_slash, verify_local_pseudonym_seal,
    verify_rendezvous_register_proof, verify_rln_share, verify_venue_checkin_proof,
};
pub use shamir::{
    DEFAULT_RECOVERY_SHARES, DEFAULT_RECOVERY_THRESHOLD, GuardianEncryptedShare,
    decapsulate_guardian_share, reconstruct_root_seed, recover_root_seed_from_guardian_shares,
    split_and_encapsulate_root_seed, split_and_encapsulate_root_seed_with_rng,
};
pub use sigchain::{
    ChainAction, DeviceEnrollmentState, DeviceStatus, EnrolledDevice, EvaluatedSigchain,
    IdentitySigchain, MAX_ACTIVE_SIGCHAIN_DEVICES, MAX_SIGCHAIN_DEVICES, MAX_SIGCHAIN_LINKS,
    PeerId, REJUVENATION_CUT_SECS, SIGCHAIN_LINK_APP_CTX, SigchainLink, UserRootId,
    VerifiedSigchainMachine,
};
pub use substrate::{
    CryptoSubstrate, SharedSecret, Suite01Frodo1344SlhSha2, Suite01TicketSlh128f,
    Suite02Hqc256SlhShake, Suite03MlKem1024MlDsa87, SuiteId, substrate_for_suite,
};
pub use symmetric::{
    Blake3MerkleTree, MERKLE_LEAF_DOMAIN, MERKLE_NODE_DOMAIN, MerkleInclusionProof,
    chacha20_header_protect, derive_key, keyed_mac, merkle_leaf_hash, merkle_node_hash,
    verify_inclusion_proof, verify_inclusion_proof_hash, verify_keyed_mac,
    xchacha20_poly1305_decrypt, xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_suite_id_rejects_deprecated() {
        let b: u8 = kani::any();
        let res = SuiteId::from_byte(b);
        if b == 0xFF {
            assert_eq!(res, Err(CryptoError::SuiteDeprecated));
        } else if b == 0x01 {
            assert_eq!(res, Ok(SuiteId::Frodo1344SlhSha2));
        } else if b == 0x02 {
            assert_eq!(res, Ok(SuiteId::Hqc256SlhShake));
        } else if b == 0x03 {
            assert_eq!(res, Ok(SuiteId::MlKem1024MlDsa87));
        } else {
            assert_eq!(res, Err(CryptoError::UnsupportedSuite(b)));
        }
    }
    #[kani::proof]
    fn prove_merkle_domain_separation() {
        let left: [u8; 32] = kani::any();
        let right: [u8; 32] = kani::any();
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&left);
        combined[32..].copy_from_slice(&right);
        let mut leaf_input = [0u8; 65];
        leaf_input[0] = MERKLE_LEAF_DOMAIN;
        leaf_input[1..].copy_from_slice(&combined);
        let mut node_input = [0u8; 65];
        node_input[0] = MERKLE_NODE_DOMAIN;
        node_input[1..].copy_from_slice(&combined);
        assert_ne!(MERKLE_LEAF_DOMAIN, MERKLE_NODE_DOMAIN);
        assert_ne!(leaf_input, node_input);
        let leaf_h = merkle_leaf_hash(&combined);
        let node_h = merkle_node_hash(&left, &right);
        assert_eq!(leaf_h, *blake3::hash(&leaf_input).as_bytes());
        assert_eq!(node_h, *blake3::hash(&node_input).as_bytes());
    }
    #[kani::proof]
    fn prove_header_protect_involution() {
        let key: [u8; 32] = kani::any();
        let iv: [u8; 12] = kani::any();
        let original: [u8; 16] = kani::any();
        let mut buf = original;
        chacha20_header_protect(&key, &iv, &mut buf);
        chacha20_header_protect(&key, &iv, &mut buf);
        assert_eq!(buf, original);
    }
    #[kani::proof]
    fn prove_composite_prehash_ctx_bound() {
        let len: usize = kani::any();
        kani::assume(len <= 300);
        let ctx = vec![0x41u8; len];
        let res = build_composite_prehash(SUITE03_SIG_LABEL, b"msg", &ctx);
        if len > 255 {
            assert_eq!(res, Err(CryptoError::ContextTooLong));
        } else {
            let m = res.expect("ctx <= 255 succeeds");
            assert_eq!(m.len(), 32 + SUITE03_SIG_LABEL.len() + 1 + len + 64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    #[test]
    fn all_suites_kem_sig_and_combiner_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        assert_eq!(substrate_for_suite(0xFF).err(), Some(CryptoError::SuiteDeprecated));
        for (id, ek_len, ct_len) in [(0x01u8, 21_552, 21_728), (0x02, 7_269, 14_453), (0x03, 1_600, 1_600)] {
            let sub = substrate_for_suite(id).unwrap();
            let (ek, dk) = sub.kem_keygen(&[id; 64]).unwrap();
            assert_eq!(ek.len(), ek_len);
            let (ct, ss1) = sub.kem_encaps_deterministic(&ek, &[id + 1; 64]).unwrap();
            assert_eq!(ct.len(), ct_len);
            assert_eq!(sub.kem_decaps(&dk, &ek, &ct).unwrap(), ss1);
            let mut flip = ct.clone();
            flip[0] ^= 1;
            assert_ne!(sub.kem_decaps(&dk, &ek, &flip).unwrap(), ss1);
            flip[0] ^= 1;
            let last = flip.len() - 10;
            flip[last] ^= 1;
            assert_ne!(sub.kem_decaps(&dk, &ek, &flip).unwrap(), ss1);
        }
        let bad_mlkem_ek = vec![0xFFu8; 1_600];
        assert!(matches!(
            Suite03MlKem1024MlDsa87.kem_encaps_deterministic(&bad_mlkem_ek, &[0xAAu8; 64]),
            Err(CryptoError::InvalidKeyFormat(_))
        ));
        for &(sub, vk_len, sig_len) in &[ (&Suite01Frodo1344SlhSha2 as &dyn CryptoSubstrate, 96, 49_920),
            (&Suite01TicketSlh128f, 64, 17_152), (&Suite02Hqc256SlhShake, 96, 49_920),
            (&Suite03MlKem1024MlDsa87, 2_624, 4_691),
        ] {
            let (vk, sk) = sub.sig_keygen(&[0x5Au8; 64]).unwrap();
            assert_eq!(vk.len(), vk_len);
            let sig = sub.sig_sign(&sk, b"msg", b"ctx").unwrap();
            assert_eq!(sig.len(), sig_len);
            assert!(sub.sig_verify(&vk, b"msg", &sig, b"ctx"));
            assert!(!sub.sig_verify(&vk, b"bad", &sig, b"ctx"));
            let mut flip_pq = sig.clone();
            flip_pq[10] ^= 1;
            assert!(!sub.sig_verify(&vk, b"msg", &flip_pq, b"ctx"));
            let mut flip_ed = sig.clone();
            let ed_i = flip_ed.len() - 5;
            flip_ed[ed_i] ^= 1;
            assert!(!sub.sig_verify(&vk, b"msg", &flip_ed, b"ctx"));
        }
        let mut rng = ChaCha20Rng::from_seed([0x77u8; 32]);
        let a = DirtyX25519Keypair::generate(&mut rng).unwrap();
        let b = DirtyX25519Keypair::from_seed(&[1u8; 64]).unwrap();
        assert_eq!(*dirty_x25519_dh(&a.clamped_secret, &b.decoded_u_point).unwrap(),
            *dirty_x25519_dh(&b.clamped_secret, &a.decoded_u_point).unwrap()
        );
        assert_eq!(dirty_x25519_dh(&a.clamped_secret, &[0u8; 32]), Err(CryptoError::LowOrderPoint));
    }
    #[test]
    fn sigchain_shamir_aead_and_merkle_e2e() {
        let (root_vk, root_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[1u8; 64]).unwrap();
        let (dev_vk, dev_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[2u8; 64]).unwrap();
        let (dev2_vk, dev2_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[3u8; 64]).unwrap();
        let t0 = 1_700_000_000u64;
        let mut chain = IdentitySigchain::new_with_genesis(root_vk.clone(), &root_sk, t0).unwrap();
        let d1 = chain.enroll_device(&root_sk, dev_vk, &dev_sk, SuiteId::MlKem1024MlDsa87, "laptop", t0 + 10).unwrap();
        let d2 = chain.enroll_device(&root_sk, dev2_vk, &dev2_sk, SuiteId::MlKem1024MlDsa87, "phone", t0 + 20).unwrap();
        assert_eq!(chain.evaluate(t0 + 10 + REJUVENATION_CUT_SECS).unwrap().device_status(&d1), Some(DeviceStatus::ReadOnlyArchival));
        chain.rejuvenate_device(&root_sk, d1, t0 + 8_000_000).unwrap();
        chain.revoke_device(&root_sk, d2, "lost", t0 + 8_000_100).unwrap();
        let (new_vk, new_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[5u8; 64]).unwrap();
        chain.rotate_substrate(&root_sk, SuiteId::MlKem1024MlDsa87, new_vk, &new_sk, t0 + 8_000_200).unwrap();
        let decoded = IdentitySigchain::from_cbor(&chain.to_cbor().unwrap()).unwrap();
        let ev = decoded.evaluate(t0 + 8_000_300).unwrap();
        assert_eq!(ev.root_id, UserRootId::from_genesis_vk(&root_vk));
        assert_eq!(ev.device_status(&d1), Some(DeviceStatus::Active));
        assert_eq!(ev.device_status(&d2), Some(DeviceStatus::Revoked));
        let guardians: Vec<_> = (0..5u8).map(|i| Suite01Frodo1344SlhSha2.kem_keygen(&[i + 10; 64]).unwrap()).collect();
        let eks: Vec<&[u8]> = guardians.iter().map(|(ek, _)| ek.as_slice()).collect();
        let mut root_seed = [0u8; 64];
        rand::rng().fill(&mut root_seed[..]);
        let pkgs = split_and_encapsulate_root_seed(&root_seed, DEFAULT_RECOVERY_THRESHOLD, &eks).unwrap();
        let rec = recover_root_seed_from_guardian_shares(DEFAULT_RECOVERY_THRESHOLD,
            &[(&pkgs[0], &guardians[0].1, &guardians[0].0), (&pkgs[2], &guardians[2].1, &guardians[2].0), (&pkgs[4], &guardians[4].1, &guardians[4].0)]).unwrap();
        assert_eq!(*rec, root_seed);
        let key = derive_key("ctx", b"ikm");
        let ct = xchacha20_poly1305_encrypt(&key, &[0x24u8; 24], b"aad", b"pt").unwrap();
        assert_eq!(xchacha20_poly1305_decrypt(&key, &[0x24u8; 24], b"aad", &ct).unwrap(), b"pt");
        let items: Vec<[u8; 8]> = (0..7u64).map(|i| i.to_le_bytes()).collect();
        let tree = Blake3MerkleTree::from_items(&items).unwrap();
        assert!(verify_inclusion_proof(&tree.root(), &items[3], &tree.inclusion_proof(3).unwrap()));
    }
}
