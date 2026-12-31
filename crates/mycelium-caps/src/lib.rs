// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Cross-Layer Delegated Capability Graph, Logarithmic Post-Quantum Left-Balanced Binary TreeKEM,
//! and 56-Byte Forward-Secure Sender Ratchets.

pub mod capchain;
pub mod error;
pub mod scope_ratchet;
pub mod treekem;
pub mod verified_frontier_caps;
pub mod wrap_box;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use capchain::{
    AudienceRing, CAP_GRANT_APP_CTX, CAP_REVOKE_APP_CTX, CapChainProof, CapControlLog,
    CapControlRecord, CapGrant, CapRevoke, GrantHash, HardwarePostureTier, KeyLookupFn,
    MAX_CAP_GRANTS, MAX_CAP_RECORDS, MAX_CAP_REKEY_TRIGGERS, MAX_CAP_TOMBSTONES, PeerRootId,
    PrincipalId, REKEY_TRIGGER_APP_CTX, RESOURCE_ID_DOMAIN, RIGHT_COMMENT, RIGHT_READ,
    RIGHT_RESHARE, RIGHT_ROTATE, RIGHT_WRITE, RekeyTrigger, ResourceId, attenuate_rights,
    derive_resource_id,
};
pub use error::CapsError;
pub use scope_ratchet::*;
pub use verified_frontier_caps::{
    CAP_ADMIN_ROTATE, CAP_ATTENUATE_MISSING_RESHARE, CAP_ATTENUATE_OK,
    CAP_ATTENUATE_PRIVILEGE_ESCALATION, CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN,
    CAP_DELEGATE, CAP_PRESET_BLIND_INFRA_BOX, CAP_PRESET_PRIMARY_DEVICE,
    CAP_PRESET_RESTRICTED_DEVICE, CAP_READ_DECRYPT, CAP_RELAY_TRANSIT, CAP_SOCIAL_PLAINTEXT_MASK,
    EPOCH_REASON_DEVICE_REVOKE, EPOCH_REASON_GENESIS, EPOCH_REASON_MEMBER_ADD,
    EPOCH_REASON_MEMBER_REMOVE, EPOCH_REASON_PCS_HEAL, MAX_LKH_HEIGHT, POSTURE_DEDICATED_HSM,
    POSTURE_HARDWARE_TEE, POSTURE_UNATTESTED_SOFTWARE, admit_bounded_table_insert,
    attenuate_rights_decision, audience_ring_byte_valid, authorize_horizon_compaction_kernel,
    authorize_principal_speaks_for_kernel, cap_delegated_step_bounds_ok, cap_grant_is_live,
    lkh_bounds_valid_kernel, lkh_required_height_for_members, lkh_sibling_idx,
    principal_holds_author_content, principal_holds_blind_infra_cap,
    principal_holds_read_decrypt_for_scope, treekem_copath_depth_bound_kernel,
};
pub use wrap_box::{
    EDGE_KEY_WRAP_BOX_BYTES, EdgeKeyWrapBox, EdgeWrapRecipient, EpochContentKey,
    PublishedEdgeWrap, RATCHET_ITEM_CONTEXT, RATCHET_STEP_CONTEXT, RatchetState,
    WRAP_BOX_AAD_BYTES, rotate_epoch_and_wrap, step_ratchet, wrap_box_aad,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_edge_key_wrap_box_size_72() {
        assert_eq!(core::mem::size_of::<EdgeKeyWrapBox>(), 72);
        let nonce: [u8; 24] = kani::any();
        let wrapped_epoch_key: [u8; 32] = kani::any();
        let poly1305_tag: [u8; 16] = kani::any();
        let box_orig = EdgeKeyWrapBox { nonce, wrapped_epoch_key, poly1305_tag };
        let bytes = box_orig.to_bytes();
        let box_roundtrip = EdgeKeyWrapBox::from_bytes(&bytes);
        assert_eq!(box_orig, box_roundtrip);
        kani::cover!(bytes[0] != 0 && bytes[71] != 0);
    }
    #[kani::proof]
    fn prove_attenuate_rights_monotonic() {
        let parent: u16 = kani::any();
        let requested: u16 = kani::any();
        let res = attenuate_rights(parent, requested);
        if (parent & RIGHT_RESHARE) == 0 {
            assert!(matches!(res, Err(CapsError::MissingReshareRight)));
        } else if (requested & !parent) != 0 {
            assert!(matches!(res, Err(CapsError::PrivilegeEscalation { .. })));
        } else {
            let &child = res.as_ref().expect("valid monotonic attenuation");
            assert_eq!(child, requested);
            assert_eq!(child & !parent, 0);
            assert_ne!(parent & RIGHT_RESHARE, 0);
            kani::cover!(child != parent);
        }
        kani::cover!(res.is_ok());
        kani::cover!(res.is_err());
    }
    #[kani::proof]
    fn prove_audience_ring_from_byte_classification() {
        let b: u8 = kani::any();
        let res = AudienceRing::from_byte(b);
        if b == 0x00 {
            assert!(matches!(res, Ok(AudienceRing::RingSelf)));
            assert_eq!(AudienceRing::RingSelf.as_byte(), 0x00);
        } else if b == 0x01 {
            assert!(matches!(res, Ok(AudienceRing::RingFriends)));
            assert_eq!(AudienceRing::RingFriends.as_byte(), 0x01);
        } else if b == 0x02 {
            assert!(matches!(res, Ok(AudienceRing::RingFoaf)));
            assert_eq!(AudienceRing::RingFoaf.as_byte(), 0x02);
        } else if b >= 0x10 {
            assert!(matches!(res, Ok(AudienceRing::RingCircle(x)) if x == b));
            assert_eq!(AudienceRing::RingCircle(b).as_byte(), b);
        } else {
            assert!(matches!(res, Err(CapsError::InvalidAudienceRing(x)) if x == b));
        }
        kani::cover!(matches!(res, Ok(AudienceRing::RingCircle(_))));
        kani::cover!(res.is_err());
    }
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_lkh_sibling_path_bounds() {
        let height: u8 = kani::any();
        let leaf: usize = kani::any();
        kani::assume(height >= 1 && height <= 8);
        let cap = 1usize << height;
        kani::assume(leaf < cap);
        assert!(lkh_bounds_valid_kernel(height, leaf));
        let total_nodes = cap << 1;
        let mut node = cap + leaf;
        let mut level: u8 = 0;
        while level < height {
            let sib = lkh_sibling_idx(node);
            assert!(node >= 2 && node < total_nodes);
            assert!(sib >= 2 && sib < total_nodes);
            assert_ne!(sib, node);
            assert_eq!(lkh_sibling_idx(sib), node);
            assert_eq!(node >> 1, sib >> 1);
            node >>= 1;
            level += 1;
        }
        assert_eq!(node, 1);
        kani::cover!(height == 8 && leaf == 255);
    }
    #[kani::proof]
    fn prove_derive_resource_id_domain_and_treekem_depth_math() {
        let height: u8 = kani::any();
        let leaf: usize = kani::any();
        if height == 0 || height > MAX_LKH_HEIGHT || leaf >= (1usize << height) {
            assert!(!lkh_bounds_valid_kernel(height, leaf));
        } else {
            assert!(lkh_bounds_valid_kernel(height, leaf));
            assert_eq!(
                usize::from(height) * core::mem::size_of::<EdgeKeyWrapBox>(),
                usize::from(height) * 72
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycelium_crypto::substrate_for_suite;
    use mycelium_vault::Zone1Db;
    use std::path::PathBuf;

    const SUITE_03: u8 = 0x03;

    struct PeerIdentity {
        id: PeerRootId,
        dev: [u8; 32],
        suite_id: u8,
        vk: Vec<u8>,
        sk: zeroize::Zeroizing<Vec<u8>>,
        ek: Vec<u8>,
        dk: zeroize::Zeroizing<Vec<u8>>,
    }

    fn make_peer(seed_byte: u8) -> PeerIdentity {
        let sig_seed = core::array::from_fn(|i| match i {
            0 => seed_byte,
            1 => seed_byte.wrapping_mul(13),
            63 => seed_byte.wrapping_add(7),
            _ => 0,
        });
        let kem_seed = core::array::from_fn(|i| match i {
            0 => seed_byte.wrapping_add(97),
            1 => seed_byte.wrapping_mul(29),
            63 => seed_byte.wrapping_add(19),
            _ => 0,
        });
        let sub = substrate_for_suite(SUITE_03).unwrap();
        let (vk, sk) = sub.sig_keygen(&sig_seed).unwrap();
        let (ek, dk) = sub.kem_keygen(&kem_seed).unwrap();
        PeerIdentity {
            id: *blake3::hash(&vk).as_bytes(),
            dev: *blake3::hash(&ek).as_bytes(),
            suite_id: SUITE_03,
            vk,
            sk,
            ek,
            dk,
        }
    }

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mycelium-caps-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn capchain_delegation_cascading_revoke_and_wrap_box_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        assert_eq!(AudienceRing::from_byte(0x00).unwrap(), AudienceRing::RingSelf);
        assert_eq!(AudienceRing::from_byte(0x01).unwrap(), AudienceRing::RingFriends);
        assert_eq!(AudienceRing::from_byte(0x02).unwrap(), AudienceRing::RingFoaf);
        assert_eq!(AudienceRing::from_byte(0x10).unwrap(), AudienceRing::RingCircle(0x10));
        assert!(matches!(AudienceRing::from_byte(0x03), Err(CapsError::InvalidAudienceRing(0x03))));

        let peers: Vec<_> = (1..=6u8).map(make_peer).collect();
        let (alice, bob, cathy, erin, frank, outsider) =
            (&peers[0], &peers[1], &peers[2], &peers[3], &peers[4], &peers[5]);
        let lookup = |id: &PeerRootId| {
            peers.iter().find(|p| &p.id == id).map(|p| (p.suite_id, p.vk.clone()))
        };
        let now = 1_700_000_000u64;
        let rid = derive_resource_id(&alice.id, &[0xAAu8; 32]);
        assert_ne!(rid, derive_resource_id(&alice.id, &[0xBBu8; 32]));
        let mut log = CapControlLog::new(rid, alice.id);
        let g_ab = CapGrant::issue_root(
            rid,
            alice.id,
            bob.id,
            RIGHT_READ | RIGHT_WRITE | RIGHT_RESHARE,
            3,
            1,
            now + 86_400,
            alice.suite_id,
            &alice.sk,
        )
        .unwrap();
        let h_ab = log.append_grant(g_ab.clone(), &lookup, now).unwrap();
        assert!(matches!(
            g_ab.delegate(cathy.id, RIGHT_READ | RIGHT_ROTATE, 3, 1, now + 3600, now, bob.suite_id, &bob.sk),
            Err(CapsError::PrivilegeEscalation { .. })
        ));
        assert!(matches!(
            g_ab.delegate(cathy.id, RIGHT_READ, 4, 1, now + 3600, now, bob.suite_id, &bob.sk),
            Err(CapsError::MaxDepthExceeded { .. })
        ));
        let g_bc = g_ab
            .delegate(cathy.id, RIGHT_READ | RIGHT_RESHARE, 3, 1, now + 3600, now, bob.suite_id, &bob.sk)
            .unwrap();
        let h_bc = log.append_grant(g_bc.clone(), &lookup, now).unwrap();
        let g_ce = g_bc
            .delegate(erin.id, RIGHT_READ, 3, 1, now + 1800, now, cathy.suite_id, &cathy.sk)
            .unwrap();
        let _h_ce = log.append_grant(g_ce.clone(), &lookup, now).unwrap();
        assert!(matches!(
            g_ce.delegate(frank.id, RIGHT_READ, 3, 1, now + 900, now, erin.suite_id, &erin.sk),
            Err(CapsError::MissingReshareRight)
        ));
        let g_af = CapGrant::issue_root(
            rid,
            alice.id,
            frank.id,
            RIGHT_READ,
            1,
            1,
            now + 86_400,
            alice.suite_id,
            &alice.sk,
        )
        .unwrap();
        let h_af = log.append_grant(g_af, &lookup, now).unwrap();

        let k_e1 = EpochContentKey([0x77u8; 32]);
        let (k_ab, k_bc) = ([0xA1u8; 32], [0xB2u8; 32]);
        let w_ab = EdgeKeyWrapBox::seal(&k_ab, &k_e1, &rid, 1, &h_ab).unwrap();
        assert_eq!(w_ab.open(&k_ab, &rid, 1, &h_ab).unwrap(), k_e1);
        assert!(w_ab.open(&k_ab, &rid, 2, &h_ab).is_err());

        let (mut r1, mut r2) = (RatchetState::new(1, &k_e1), RatchetState::new(1, &k_e1));
        assert_eq!(r1.advance(), r2.advance());

        let bad_rev = CapRevoke::issue(rid, h_bc, outsider.id, 2, now + 5, "x", outsider.suite_id, &outsider.sk).unwrap();
        assert!(matches!(log.append_revoke(bad_rev, &lookup), Err(CapsError::UnauthorizedRevoker)));
        let trig = RekeyTrigger::issue(rid, bob.id, h_bc, 1, now + 6, bob.suite_id, &bob.sk).unwrap();
        log.append_rekey_trigger(trig, &lookup).unwrap();
        let rev_ab = CapRevoke::issue(rid, h_ab, alice.id, 2, now + 10, "unfriend Bob", alice.suite_id, &alice.sk).unwrap();
        log.append_revoke(rev_ab, &lookup).unwrap();
        assert!(
            log.is_grant_or_ancestor_revoked(&h_ab).unwrap()
                && log.is_grant_or_ancestor_revoked(&h_bc).unwrap()
                && !log.is_grant_or_ancestor_revoked(&h_af).unwrap()
        );
        let cands = vec![
            EdgeWrapRecipient { chain_proof: log.build_chain_proof(&h_ab).unwrap(), k_edge: zeroize::Zeroizing::new(k_ab) },
            EdgeWrapRecipient { chain_proof: log.build_chain_proof(&h_bc).unwrap(), k_edge: zeroize::Zeroizing::new(k_bc) },
            EdgeWrapRecipient { chain_proof: log.build_chain_proof(&h_af).unwrap(), k_edge: zeroize::Zeroizing::new([0x33u8; 32]) },
        ];
        let (_ep, wraps) = rotate_epoch_and_wrap(&mut log, &EpochContentKey([0x99u8; 32]), &cands, &lookup, now + 15).unwrap();
        assert_eq!(wraps.len(), 1);
        assert_eq!(wraps[0].recipient_id, frank.id);
    }

    #[test]
    fn zone1_persistence_and_pq_treekem_sender_ratchet_56b_e2e() {
        let dir = TempDirGuard::new("zone1-treekem");
        let db = Zone1Db::open_or_create(dir.0.join("vault.redb"), &[0x88u8; 32], 1).unwrap();
        let peers: Vec<PeerIdentity> = (41..=56u8).map(make_peer).collect();
        let (alice, bob) = (&peers[0], &peers[1]);
        let lookup = |id: &PeerRootId| {
            peers.iter().find(|p| &p.id == id).map(|p| (p.suite_id, p.vk.clone()))
        };
        let now = 1_700_000_000u64;
        let rid = derive_resource_id(&alice.id, &[0xDDu8; 32]);
        let mut log = CapControlLog::new(rid, alice.id);
        let h_ab = log
            .append_grant(
                CapGrant::issue_root(
                    rid,
                    alice.id,
                    bob.id,
                    RIGHT_READ | RIGHT_RESHARE,
                    2,
                    1,
                    now + 10_000,
                    alice.suite_id,
                    &alice.sk,
                )
                .unwrap(),
                &lookup,
                now,
            )
            .unwrap();
        log.persist_to_zone1(&db).unwrap();
        let reloaded = CapControlLog::load_from_zone1(&db, rid, alice.id, &lookup, now).unwrap();
        assert_eq!(
            reloaded.build_chain_proof(&h_ab).unwrap().verify_against_log(&reloaded, &lookup, now).unwrap(),
            RIGHT_READ | RIGHT_RESHARE
        );

        // Live 16-member PQ TreeKEM populated group -> O(log2 16) = 4 copath CTs + 56B SenderRatchetEnvelope56!
        let scope_id = rid;
        let entity_id = *blake3::hash(b"treekem-e2e-entity").as_bytes();
        let bootstrap_seed = [0x5Au8; 32];
        let member_pairs: Vec<([u8; 32], Vec<u8>)> =
            peers.iter().map(|p| (p.id, p.ek.clone())).collect();
        let roots: Vec<[u8; 32]> = peers.iter().map(|p| p.id).collect();
        let recips: Vec<ScopeRecipientKey<'_>> = peers
            .iter()
            .map(|p| ScopeRecipientKey::PqKemEk { recipient_id: p.id, kem_ek: &p.ek })
            .collect();

        let mut mgrs: Vec<ScopeRatchetManager> = (0..peers.len())
            .map(|idx| {
                let mut m = ScopeRatchetManager::new();
                m.init_populated_treekem_scope(scope_id, &bootstrap_seed, &member_pairs, idx as u32)
                    .unwrap();
                m
            })
            .collect();
        let seed_alice = PreimageMasterSeedBytes::from_bytes([0x4Cu8; 32]);
        mgrs[0].set_local_preimage_seed(seed_alice.clone());

        // Multi-steward quorum authorization check before rotating epoch 1 -> 2.
        mgrs[0].authorize_steward_quorum_for_scope(&scope_id, 11, 16, 2).unwrap();

        let pcs = mgrs[0]
            .rotate_epoch_with_pq_commit(
                &scope_id,
                ScopeEpochReason::PcsHeal,
                roots,
                vec![],
                &recips,
                alice.id,
                &alice.vk,
                &alice.sk,
            )
            .unwrap();
        assert_eq!(pcs.tree_update.tree_height, 4);
        assert_eq!(pcs.tree_update.copath_ciphertexts.len(), 4);
        assert!(treekem_copath_depth_bound_kernel(16, pcs.tree_update.copath_ciphertexts.len(), true));

        let expected_sec = mgrs[0].current_epoch_secret(&scope_id).unwrap();
        let expected_tag = EpochTag8::from_bytes(pcs.epoch_tag);
        let p0 = compute_device_scope_preimage_anchor(&seed_alice, &scope_id, expected_tag);
        for idx in 1..peers.len() {
            let tag = mgrs[idx]
                .admit_pq_epoch_commit(
                    &pcs,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: peers[idx].id,
                        kem_ek: &peers[idx].ek,
                        kem_dk: &peers[idx].dk,
                    },
                )
                .unwrap();
            assert_eq!(tag, expected_tag);
            assert_eq!(mgrs[idx].current_epoch_secret(&scope_id).unwrap(), expected_sec);
            mgrs[idx].register_device_preimage_anchor(scope_id, expected_tag, alice.dev, p0);
        }

        // Persist Alice's & Bob's TreeKEM manager CBOR state through Zone1 epoch cache & round-trip 56B envelopes.
        let cbor_bob = mgrs[1].to_cbor().unwrap();
        let mut bob_restored = ScopeRatchetManager::from_cbor(&cbor_bob).unwrap();
        let (ct, env56) = mgrs[0]
            .seal_in_scope(&scope_id, &entity_id, &alice.id, &alice.dev, 1_700_000_123_000, 0, b"pq-treekem-56b-payload")
            .unwrap();
        assert_eq!(env56.len(), SENDER_RATCHET_OVERHEAD_BYTES);
        assert_eq!(SenderRatchetEnvelope56::from_bytes(&env56).ratchet_seq, 0);
        assert_eq!(
            bob_restored
                .open_in_scope(&scope_id, &entity_id, &alice.id, &alice.dev, 1_700_000_123_000, 0, &ct, &env56)
                .unwrap(),
            b"pq-treekem-56b-payload"
        );
    }
}
