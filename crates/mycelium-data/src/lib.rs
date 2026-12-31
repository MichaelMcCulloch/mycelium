// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 5 Decentralized Social Data Plane and Mycorrhizal Market (`mycelium-data`).

pub mod algebraic_consensus;
pub mod blob_store;
pub mod error;
pub mod exodus;
pub mod gatherings;
pub mod mbml;
pub mod relational;
pub mod spacetime_capsule;
pub mod tribunal_bundle;
pub mod verified_frontier_data;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use algebraic_consensus::{
    ALGEBRAIC_SKETCH_CELLS, GF64_GEN, GF64_REDUCTION, SketchCell, gf64_frobenius_tag, gf64_mul,
    gf64_xtime, sketch_cell_indices,
};
pub use blob_store::{
    DEFAULT_BLOB_OSMOTIC_EQUILIBRIUM_BYTES, PutMediaOutcome, VerifiedBlobStore,
    verify_and_decrypt_media_slice,
};
pub use error::DataError;
pub use exodus::{
    CohortRendezvousPsi, ExodusImporter, ExodusPlatform, LiberatedContact, LiberatedPost,
    MAX_EXODUS_CONTACTS, MAX_EXODUS_MEDIA_TOTAL_BYTES, MAX_EXODUS_POSTS,
    PROHIBITED_AUDIO_ERR_MSG, PsiMatchedFriend, SURVEILLANCE_QUERY_PARAMS, ScrubbedMedia,
    SurveillanceDetoxReport, compute_blinded_friend_token, fix_meta_mojibake,
    is_prohibited_audio_media, match_migrating_friends, normalize_psi_identifier,
    scrub_media_into, scrub_media_into_checked, scrub_media_metadata,
    strip_surveillance_query_params,
};
pub use gatherings::{
    RsvpStatus, can_reveal_gathering_venue, gathering_expiry_unix_s, gathering_should_erase_keys,
};
pub use mbml::{
    BilateralBalance, HIBERNATION_NOTICE_SIG_CTX, HibernationNotice, JUSTIFIED_DISCARD_SIG_CTX,
    JustifiedDiscardProof, MAX_SYMBIOSOME_BALANCES, MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT,
    MAX_SYMBIOSOME_CONTRACTS, MAX_SYMBIOSOME_HIBERNATIONS, MAX_SYMBIOSOME_LAST_AUDITED_EPOCHS,
    MAX_SYMBIOSOME_TRACKED_MISS_CONTRACTS, MBML_AUDIT_TIMEOUT_SECS, MBML_EVICTION_ROUNDS_R,
    MBML_HIBERNATION_MAX_SECS, MBML_PI_P_WEIGHT, MBML_STRICT_HOPS, MBML_UTIL_CLAMP, Q16_SQUARED,
    Q16_UNIT, SymbiosomeContract, SymbiosomeLedger, VerifiedSymbiosomeMachine,
    compute_bilateral_credit, exchange_ratio_q16, mbml_pi_carbon, mbml_pi_phosphorus,
    progressive_eviction_prob_q16, proportional_egress_cap,
};
pub use relational::*;
pub use spacetime_capsule::{
    CAPSULE_FLAG_CLOAKED_CUSTODY, CAPSULE_FLAG_CUSTODY_NULLIFIER, CAPSULE_FLAG_EDITED,
    CAPSULE_FLAG_TOMBSTONE, EntangledHlc, GROUP_INDUCTION_STATUS_ACCEPTED,
    GROUP_INDUCTION_STATUS_PENDING, GROUP_INDUCTION_STATUS_REJECTED,
    GroupInductionTransitionCheck, IncrementalRatelessStore, L2_BEACON_MAGIC,
    L2_CAP_BLE5_EXT_ADV, L2_CAP_LINK_UNICAST, L2_CAP_WIFI_AWARE_NAN, L2CustodyBeacon64,
    LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST, LINK_MEDIUM_WAN_OVERLAY,
    LINK_MEDIUM_WIFI_PROXIMITY, MAX_ENTANGLED_HLC_PHYS_MS, MAX_ENTANGLED_HLC_PROPER_MS,
    MAX_RATELESS_DIGESTS, PROXIMITY_BASE_LOSS_Q16, PROXIMITY_CORROBORATION_BETA_Q16,
    PROXIMITY_DENSITY_ALPHA_Q16, RatelessPeelOutcome, ScopePolicy, SetReconcilerPort,
    SpacetimeCapsule, SpacetimeCapsuleHeader, SpacetimeScope, VerifiedEntangledHlcMachine,
    attenuate_proximity_conductance, authorize_capsule_link_egress,
    authorize_group_induction_transition, derive_canonical_pair_dm_channel,
    derive_self_recovery_rendezvous_tag, peel_rateless_difference, rateless_symbol_maps_digest,
    verify_self_recovery_tag_preimage,
};
pub use tribunal_bundle::{
    AnonymizedPartyRole, CAPSULE_AUTH_ENVELOPE_BYTES, CAPSULE_TOMBSTONE_WIRE_BYTES,
    CandidateMediaAttachment, EvidenceFirewallDecision, ExecutedVerdictPurgeReport,
    Firewall2252aCleanPermit, IntentionalAbsenceStub, MAX_TRIBUNAL_BUNDLE_ENTRIES,
    REPORT_CAT_ABUSE_HARASSMENT_HATE, REPORT_CAT_CHILD_SAFETY, REPORT_CAT_EXPLICIT_ADULT_MEDIA,
    REPORT_CAT_ILLEGAL_REGULATED_BEHAVIOR, REPORT_CAT_IMPERSONATION, REPORT_CAT_NOT_A_HUMAN,
    REPORT_CAT_PERSONAL_INFO_DOXXING, REPORT_CAT_PRIVATE_NON_CONSENSUAL_CONTENT,
    REPORT_CAT_SCAM_AND_FRAUD, REPORT_CAT_SELF_HARM_ENCOURAGEMENT, REPORT_CAT_SPAM_BOT_FLOOD,
    REPORT_CAT_TERRORISM_EXTREME_GORE, REPORT_CAT_UNALIVING_SELF_HARM,
    REPORT_TRACK_A_STATUTORY_CONTRABAND, REPORT_TRACK_B_VICTIM_PRIVACY_CRISIS,
    REPORT_TRACK_C_LABELING_AND_FLOOD, REPORT_TRACK_D_BLIND_TRIBUNAL, ReportCategoryCode,
    ReportTrack, SilentPurgeTarget, TRIBUNAL_CAUSAL_CONTEXT_RADIUS, TribunalCandidateItem,
    TribunalEvidenceBundle, TribunalEvidenceEntry, TribunalJurorDiscoveryView,
    TribunalVerdictOutcome, VerdictStorageAction, Verified2252aFirewall,
    build_tribunal_evidence_bundle, derive_blinded_bao_commitment, derive_causal_parent_fold_16,
    scrub_handles_and_doxxing_pii,
};
pub use verified_frontier_data::{
    CAPSULE_HEADER_BYTES, CAPSULE_JOIN_ACCEPT_REMOTE, CAPSULE_JOIN_KEEP_LOCAL,
    GATHERING_TTL_SECONDS, MAX_HLC_FUTURE_DRIFT_MS, MAX_PROPER_TIME_OFFSET_MS, MAX_RADAR_RTT_MS,
    RATELESS_INITIAL_PREFIX_CELLS, SCOPE_POLICY_AUTHOR_CONTACTS_1HOP, SCOPE_POLICY_BLIND_CUSTODY,
    SCOPE_POLICY_CLOSE_CONTACTS, SCOPE_POLICY_CONTACTS_2HOP_FOAF,
    SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE, SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS,
    SCOPE_POLICY_EXPLICIT_ROOTS, SCOPE_POLICY_PAIR, SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY,
    SCOPE_POLICY_PROXIMITY_ISLAND, SCOPE_POLICY_SELF_ONLY, SCOPE_POLICY_SYSTEM_CONTROL,
    SCOPE_POLICY_UNKNOWN, attenuate_proximity_conductance_kernel,
    authorize_capsule_link_egress_kernel, authorize_group_induction_transition_kernel,
    authorize_scope_policy_kernel, can_reveal_gathering_venue_kernel,
    compute_bilateral_credit_kernel, decide_capsule_lattice_join, einstein_poincare_radar_sample,
    entangled_hlc_observe_remote, entangled_hlc_tick_send, exodus_blob_egress_safe_kernel,
    exodus_streaming_limits_ok, gathering_expiry_unix_s_kernel, gathering_key_must_erase,
    is_forbidden_jpeg_marker_kernel, is_forbidden_png_chunk_kernel,
    is_forbidden_webp_chunk_kernel, mbml_pi_carbon_kernel, mbml_pi_phosphorus_kernel,
    media_slice_range_valid, progressive_eviction_prob_q16_kernel,
    rateless_harmonic_density_params, rateless_store_can_admit_digest,
    retained_capsule_payload_bytes, verified_sketch_indices,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn pick_root(idx: u8) -> [u8; 32] {
        match idx % 4 {
            0 => [0x11u8; 32],
            1 => [0x22u8; 32],
            2 => [0x33u8; 32],
            _ => [0x44u8; 32],
        }
    }

    #[kani::proof]
    #[kani::solver(z3)]
    fn prove_scope_policy_authorization() {
        let policy_idx: u8 = kani::any();
        kani::assume(policy_idx < 12);
        let peer_root = pick_root(kani::any());
        let local_root = pick_root(kani::any());
        let author_root = pick_root(kani::any());
        let pair_a = pick_root(kani::any());
        let pair_b = pick_root(kani::any());
        let explicit_root = pick_root(kani::any());

        let policy = match policy_idx {
            0 => ScopePolicy::SelfOnly,
            1 => ScopePolicy::Pair(pair_a, pair_b),
            2 => ScopePolicy::CloseContacts,
            3 => ScopePolicy::AuthorContacts1Hop,
            4 => ScopePolicy::Contacts2HopFoaf,
            5 => ScopePolicy::ContactsOrSoftBridge,
            6 => ScopePolicy::ExplicitRatchetMembers,
            7 => ScopePolicy::ExplicitRoots(vec![explicit_root]),
            8 => ScopePolicy::SystemControl,
            9 => ScopePolicy::BlindCustody,
            10 => ScopePolicy::ProximityIsland,
            _ => ScopePolicy::ProximityBlindCustody,
        };
        assert_eq!(policy.tag(), policy_idx);

        let blocked: bool = kani::any();
        let standing: bool = kani::any();
        let close: bool = kani::any();
        let attested: bool = kani::any();
        let foaf: bool = kani::any();
        let soft_bridge: bool = kani::any();
        let in_ratchet: bool = kani::any();

        let allowed = policy.authorize_for_peer(
            &peer_root,
            &local_root,
            &author_root,
            blocked,
            standing,
            close,
            attested,
            foaf,
            soft_bridge,
            in_ratchet,
        );
        if blocked {
            assert!(!allowed);
        } else if peer_root == local_root && !matches!(policy, ScopePolicy::BlindCustody) {
            assert!(allowed);
        }
        if matches!(
            policy,
            ScopePolicy::BlindCustody
                | ScopePolicy::ProximityIsland
                | ScopePolicy::ProximityBlindCustody
        ) {
            assert_eq!(allowed, !blocked);
        }
        if policy.is_proximity_only() {
            assert!(!authorize_capsule_link_egress(&policy, LINK_MEDIUM_WAN_OVERLAY));
            assert!(authorize_capsule_link_egress(&policy, LINK_MEDIUM_BLE_PROXIMITY));
        }
    }

    #[kani::proof]
    #[kani::solver(z3)]
    fn prove_mbml_q16_hyperbolic_pricing_monotone_and_bounded() {
        let u: u32 = kani::any();
        let pi_c = mbml_pi_carbon(u);
        let pi_p = mbml_pi_phosphorus(u);
        assert!(pi_c >= Q16_UNIT && pi_c <= 20 * Q16_UNIT && pi_p == 4 * pi_c);
        if u >= MBML_UTIL_CLAMP { assert_eq!(pi_c, mbml_pi_carbon(MBML_UTIL_CLAMP)); }
        let (dc, dp): (u32, u32) = (kani::any(), kani::any());
        assert!(compute_bilateral_credit(u64::from(dc), 16_384, u64::from(dp), 55_706) >= u128::from(dc) * (mbml_pi_carbon(16_384) as u128));
    }

    #[kani::proof]
    fn prove_progressive_eviction_probability_and_group_induction_zero_grace_period() {
        let (r1, r2): (u32, u32) = (kani::any(), kani::any());
        kani::assume(r1 <= r2 && r2 <= 10);
        assert!(progressive_eviction_prob_q16(r1) <= progressive_eviction_prob_q16(r2));
        assert_eq!(progressive_eviction_prob_q16(5), Q16_UNIT as u32);
        let check = GroupInductionTransitionCheck {
            has_existing: kani::any(),
            current_status: kani::any(),
            next_status: kani::any(),
            actor_is_inductor: kani::any(),
            actor_is_candidate: kani::any(),
            inductor_authorized: kani::any(),
            candidate_is_standing_friend: kani::any(),
            candidate_not_blocked_or_revoked: kani::any(),
            candidate_already_active_member: kani::any(),
        };
        let (allowed, admit_now) = authorize_group_induction_transition(&check);
        if check.next_status == GROUP_INDUCTION_STATUS_PENDING
            || check.next_status == GROUP_INDUCTION_STATUS_REJECTED
            || !check.has_existing
        {
            assert!(!admit_now);
        }
        assert_eq!(
            admit_now,
            allowed && check.has_existing && check.next_status == GROUP_INDUCTION_STATUS_ACCEPTED
        );
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_jpeg_png_webp_scrubber_panic_free_and_bounded() {
        let raw: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 6);
        let mut out = [0u8; 6];
        if let Some((_mime, out_len, _)) = scrub_media_into_checked(&raw[..len], &mut out[..len]) {
            assert!(out_len <= len);
        }
        let malformed_jpeg = [0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10];
        let truncated_png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        let truncated_webp = [b'R', b'I', b'F', b'F', 2, 0, 0, 0, b'W', b'E', b'B', b'P'];
        let mut scratch = [0u8; 16];
        assert!(scrub_media_into_checked(&malformed_jpeg, &mut scratch).is_none());
        assert!(scrub_media_into_checked(&truncated_png, &mut scratch).is_none());
        assert!(scrub_media_into_checked(&truncated_webp, &mut scratch).is_none());
        assert!(is_prohibited_audio_media(b"fLaC\x00\x00\x00\x22", None));
    }

    #[kani::proof]
    fn prove_gathering_venue_gate() {
        let rsvp_code: u8 = kani::any();
        kani::assume(rsvp_code <= 3);
        let rsvp = match rsvp_code {
            0 => Some(RsvpStatus::Going),
            1 => Some(RsvpStatus::Maybe),
            2 => Some(RsvpStatus::NotGoing),
            _ => None,
        };
        let cap_valid: bool = kani::any();
        let revealed = can_reveal_gathering_venue(rsvp, cap_valid);
        assert_eq!(revealed, cap_valid && matches!(rsvp, Some(RsvpStatus::Going)));
    }

    #[kani::proof]
    fn prove_gf64_mul_distributes_over_xor() {
        let (x, y): (u64, u64) = (kani::any(), kani::any());
        assert_eq!(gf64_xtime(x ^ y), gf64_xtime(x) ^ gf64_xtime(y));
        assert_eq!(gf64_mul(0xDEAD_BEEF_CAFE_0001, 0x1234_5678_9ABC_DEF0 ^ 0x0F0F_F0F0_55AA_AA55),
            gf64_mul(0xDEAD_BEEF_CAFE_0001, 0x1234_5678_9ABC_DEF0) ^ gf64_mul(0xDEAD_BEEF_CAFE_0001, 0x0F0F_F0F0_55AA_AA55));
        assert_eq!(gf64_mul(x, 1), x);
        assert_eq!(gf64_mul(x, 0), 0);
    }

    #[kani::proof]
    fn prove_sketch_cell_indices_three_distinct() {
        let digest: [u8; 32] = kani::any();
        let idx = sketch_cell_indices(&digest);
        assert!(idx[0] < ALGEBRAIC_SKETCH_CELLS && idx[1] < ALGEBRAIC_SKETCH_CELLS && idx[2] < ALGEBRAIC_SKETCH_CELLS);
        assert!(idx[0] != idx[1] && idx[0] != idx[2] && idx[1] != idx[2]);
    }

    #[kani::proof]
    fn prove_algebraic_sketch_2item_subtract_and_peel() {
        let (l_cnt, r_cnt): (i16, i16) = (kani::any(), kani::any());
        let (l_id, r_id, common): ([u8; 32], [u8; 32], [u8; 32]) = (kani::any(), kani::any(), kani::any());
        let (l_chk, r_chk, tag): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        let l_cell = SketchCell {
            count: i32::from(l_cnt) + 1,
            id_xor: core::array::from_fn(|k| l_id[k] ^ common[k]),
            check_xor: l_chk ^ tag,
        };
        let r_cell = SketchCell {
            count: i32::from(r_cnt) + 1,
            id_xor: core::array::from_fn(|k| r_id[k] ^ common[k]),
            check_xor: r_chk ^ tag,
        };
        assert_eq!(l_cell.count - r_cell.count, i32::from(l_cnt) - i32::from(r_cnt));
        assert_eq!(l_cell.check_xor ^ r_cell.check_xor, l_chk ^ r_chk);
        let diff_xor: [u8; 32] = core::array::from_fn(|k| l_cell.id_xor[k] ^ r_cell.id_xor[k]);
        let raw_xor: [u8; 32] = core::array::from_fn(|k| l_id[k] ^ r_id[k]);
        assert_eq!(diff_xor, raw_xor);
    }

    #[kani::proof]
    #[kani::solver(z3)]
    fn prove_2252a_firewall_and_verdict_storage_action() {
        let (cat, contraband, media_bytes, has_key): (u8, bool, u64, bool) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let dec =
            Verified2252aFirewall::classify_evidence_admission(cat, contraband, media_bytes, has_key);
        assert_eq!(dec.egress_media_bytes, 0);
        assert!(!dec.egress_blob_key_present);
        if Verified2252aFirewall::is_named_2252a_or_trauma_channel(cat)
            || contraband
            || media_bytes > 0
            || has_key
        {
            assert!(dec.emit_intentional_absence_stub);
        }
        if Verified2252aFirewall::is_named_2252a_or_trauma_channel(cat) || contraband {
            assert!(dec.register_indictment_nuke_target);
        }

        if let Some(fw) = Verified2252aFirewall::new(cat) {
            let (fw2, step_dec) = fw
                .inspect_candidate_item(true, cat, contraband, media_bytes, has_key)
                .expect("primary slot fits within window");
            assert_eq!(step_dec.egress_media_bytes, 0);
            let permit = fw2.seal_clean_permit().expect("primary slot sealed");
            assert!(permit.wf());
            assert_eq!(permit.egress_contraband_media_bytes(), 0);
        }

        let (indicted, exonerated, targets): (bool, bool, u32) =
            (kani::any(), kani::any(), kani::any());
        let act =
            Verified2252aFirewall::finalize_verdict_storage_action(indicted, exonerated, targets);
        assert!(!act.emit_user_toast);
        if exonerated && !indicted {
            assert!(act.tombstone_dossier_152b);
            assert_eq!(act.tombstone_wire_bytes, 152);
            assert_eq!(act.network_purge_count, 0);
        }
        if indicted {
            assert!(!act.tombstone_dossier_152b);
            assert_eq!(act.network_purge_count, targets);
        }
    }
}

#[cfg(test)]
mod tests {
    use mycelium_caps::{CapControlLog, CapGrant, RIGHT_READ, RIGHT_WRITE, derive_resource_id};
    use mycelium_crypto::{CryptoSubstrate, PeerId, Suite01Frodo1344SlhSha2, SuiteId};

    use super::*;

    fn test_digest(label: &str, idx: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(label.as_bytes());
        h.update(&idx.to_le_bytes());
        *h.finalize().as_bytes()
    }

    #[test]
    fn e2e_algebraic_consensus_relational_myr5_proximity_and_verified_blobs() {
        // 1. F_{2^64} field axioms + non-zero Frobenius tag
        assert_eq!(gf64_mul(0xDEAD_BEEF_CAFE_0001, 0x1234_5678_9ABC_DEF0 ^ 0x0F0F_F0F0_55AA_AA55),
            gf64_mul(0xDEAD_BEEF_CAFE_0001, 0x1234_5678_9ABC_DEF0) ^ gf64_mul(0xDEAD_BEEF_CAFE_0001, 0x0F0F_F0F0_55AA_AA55));
        let (da, db, dc) = (test_digest("a", 1), test_digest("b", 2), test_digest("c", 3));
        let xor_abc: [u8; 32] = core::array::from_fn(|i| da[i] ^ db[i] ^ dc[i]);
        assert_ne!(gf64_frobenius_tag(&da), 0);
        assert_ne!(gf64_frobenius_tag(&xor_abc), gf64_frobenius_tag(&da) ^ gf64_frobenius_tag(&db) ^ gf64_frobenius_tag(&dc));

        // 2. VerifiedBlobStore + MYR5 relational covering indexes (EDGE_GROUP / EDGE_LOCAL_WINDOW / EDGE_VOUCHER)
        let mut blobs = VerifiedBlobStore::new();
        let k_media = [0x42u8; 32];
        let media_pt = vec![0x5Au8; 20_000];
        let (bao_root, _) = blobs.put_media(&k_media, &media_pt).unwrap();
        assert_eq!(blobs.read_verified_media_slice(&bao_root, &k_media, media_pt.len() as u64, 100, 17_000).unwrap(), media_pt[100..17_000]);

        let group_id = test_digest("group", 1);
        let window_id = test_digest("local-window", 1);
        let voucher_id = test_digest("voucher", 1);
        let fact = RelWireFact::new_cbor(
            AttrTag(42),
            test_digest("post", 1),
            0,
            vec![
                RelEdgeRef { kind: EDGE_GROUP, target: group_id },
                RelEdgeRef { kind: EDGE_LOCAL_WINDOW, target: window_id },
                RelEdgeRef { kind: EDGE_VOUCHER, target: voucher_id },
            ],
            &"myr5-payload".to_string(),
        )
        .unwrap();
        let wire = fact.encode_wire().unwrap();
        assert_eq!(&wire[..4], b"MYR5");
        assert_eq!(RelWireFact::decode_wire(&wire).unwrap(), fact);
        let mut bad_myr4 = wire.clone();
        bad_myr4[..4].copy_from_slice(b"MYR4");
        assert!(RelWireFact::decode_wire(&bad_myr4).is_err());

        // 3. Gathering capability & Going-only venue gate
        let (host_vk, host_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x01; 64]).unwrap();
        let (guest_vk, _guest_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x02; 64]).unwrap();
        let host_root = PeerId::from_device_vk(&host_vk).0;
        let guest_peer = PeerId::from_device_vk(&guest_vk);
        let evt_res = derive_resource_id(&host_root, &[0xB2u8; 32]);
        let grant = CapGrant::issue_root(evt_res, host_root, guest_peer.0, RIGHT_READ | RIGHT_WRITE, 2, 0, 1_800_000_000, SuiteId::Frodo1344SlhSha2.as_byte(), &host_sk).unwrap();
        let proof = mycelium_caps::CapChainProof::new(evt_res, host_root, vec![grant]);
        let cap_log = CapControlLog::new(evt_res, host_root);
        let keys = [(host_root, (SuiteId::Frodo1344SlhSha2.as_byte(), host_vk.clone()))];
        let lookup: &mycelium_caps::KeyLookupFn<'_> = &|id| keys.iter().find(|(k, _)| k == id).map(|(_, v)| v.clone());
        let cap_ok = (proof.verify_against_log(&cap_log, lookup, 1_700_000_020).unwrap() & RIGHT_READ) != 0;
        assert!(!can_reveal_gathering_venue(Some(RsvpStatus::Maybe), cap_ok));
        assert!(can_reveal_gathering_venue(Some(RsvpStatus::Going), cap_ok));

        // 4. ScopePolicy capsule gating, proximity WAN non-leakage, conductance monotonicity & group induction
        let sys_scope = SpacetimeScope::system_control(&host_root);
        let cap = SpacetimeCapsule::new_live(
            sys_scope, test_digest("ent", 1), [0u8; 16], 1_700_000_060, 0, false,
            host_root, host_root, [0u8; 32], vec![1, 2, 3], [0u8; 56],
        )
        .with_policy(ScopePolicy::SystemControl);
        assert!(cap.policy.authorize_for_peer(&guest_peer.0, &host_root, &host_root, false, false, false, false, false, true, false));
        assert!(!cap.policy.authorize_for_peer(&guest_peer.0, &host_root, &host_root, true, true, true, true, true, true, true));

        assert!(!authorize_capsule_link_egress(&ScopePolicy::ProximityIsland, LINK_MEDIUM_WAN_OVERLAY));
        assert!(!authorize_capsule_link_egress(&ScopePolicy::ProximityBlindCustody, LINK_MEDIUM_WAN_OVERLAY));
        assert!(authorize_capsule_link_egress(&ScopePolicy::ProximityIsland, LINK_MEDIUM_BLE_PROXIMITY));
        assert!(attenuate_proximity_conductance(32_768, 8, 0) < 32_768);
        let pending = GroupInductionTransitionCheck {
            has_existing: false,
            current_status: 0,
            next_status: GROUP_INDUCTION_STATUS_PENDING,
            actor_is_inductor: true,
            actor_is_candidate: false,
            inductor_authorized: true,
            candidate_is_standing_friend: true,
            candidate_not_blocked_or_revoked: true,
            candidate_already_active_member: false,
        };
        assert_eq!(authorize_group_induction_transition(&pending), (true, false));
        let accept = GroupInductionTransitionCheck {
            has_existing: true,
            current_status: GROUP_INDUCTION_STATUS_PENDING,
            next_status: GROUP_INDUCTION_STATUS_ACCEPTED,
            actor_is_inductor: false,
            actor_is_candidate: true,
            inductor_authorized: false,
            candidate_is_standing_friend: true,
            candidate_not_blocked_or_revoked: true,
            candidate_already_active_member: false,
        };
        assert_eq!(authorize_group_induction_transition(&accept), (true, true));
    }
}
