// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! Integration seam tests for Section 2.1 Structural `18 U.S.C. § 2252A` Non-Violation Firewall,
//! `IntentionalAbsenceStub` causal continuity, handle/PII scrubbing, Discovery/Juror projection,
//! and zeroizing CAS/Relational indictment purges (`mycelium-data`).

use mycelium_crypto::PeerId;
use mycelium_data::{
    AnonymizedPartyRole, AttrTag, AuthorizedTombstoneOwnerWitness, CAPSULE_AUTH_ENVELOPE_BYTES,
    CAPSULE_HEADER_BYTES, CAPSULE_TOMBSTONE_WIRE_BYTES, Cid, EDGE_MEDIA_CID, EntangledHlc,
    ExodusImporter, ExodusPlatform, IncrementalRatelessStore, IntentionalAbsenceStub,
    MAX_EXODUS_CONTACTS, MAX_EXODUS_MEDIA_TOTAL_BYTES, MAX_EXODUS_POSTS,
    MAX_PROPER_TIME_OFFSET_MS, MAX_RATELESS_DIGESTS, MAX_REL_CID_REFCOUNTS,
    MAX_REL_DOMINATED_ENTITIES, MAX_REL_INDICTED_ENTITIES, MAX_REL_STORE_RECORDS,
    MAX_SYMBIOSOME_BALANCES, MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT,
    MAX_SYMBIOSOME_CONTRACTS, MAX_SYMBIOSOME_HIBERNATIONS, MAX_TRIBUNAL_BUNDLE_ENTRIES,
    RelEdgeRef, RelWireFact, ReportCategoryCode, ReportTrack, SpacetimeCapsule,
    SpacetimeRelStore, SpacetimeScope, SymbiosomeLedger, TRIBUNAL_CAUSAL_CONTEXT_RADIUS,
    TribunalCandidateItem, TribunalEvidenceBundle, TribunalEvidenceEntry,
    TribunalJurorDiscoveryView, TribunalVerdictOutcome, Verified2252aFirewall, VerifiedBlobStore,
    VerifiedEntangledHlcMachine, VerifiedRelStoreSemilattice, VerifiedSymbiosomeMachine,
    build_tribunal_evidence_bundle, derive_blinded_bao_commitment, derive_causal_parent_fold_16,
    derive_facet_record_id, scrub_handles_and_doxxing_pii,
};

fn test_id(domain: &str, idx: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&idx.to_le_bytes());
    *hasher.finalize().as_bytes()
}

#[test]
fn report_taxonomy_exhaustively_routes_tracks_a_b_c_d_and_enforces_2252a_kernel() {
    let expected = [
        (
            1u8,
            ReportCategoryCode::ChildSafety,
            ReportTrack::TrackAStatutoryContraband,
            true,
        ),
        (
            2u8,
            ReportCategoryCode::TerrorismExtremeGore,
            ReportTrack::TrackAStatutoryContraband,
            true,
        ),
        (
            3u8,
            ReportCategoryCode::PrivateNonConsensualContent,
            ReportTrack::TrackBVictimPrivacyCrisis,
            true,
        ),
        (
            4u8,
            ReportCategoryCode::UnalivingSelfHarm,
            ReportTrack::TrackBVictimPrivacyCrisis,
            true,
        ),
        (
            5u8,
            ReportCategoryCode::PersonalInfoDoxxing,
            ReportTrack::TrackBVictimPrivacyCrisis,
            false,
        ),
        (
            6u8,
            ReportCategoryCode::ExplicitAdultMedia,
            ReportTrack::TrackCLabelingAndFlood,
            false,
        ),
        (
            7u8,
            ReportCategoryCode::SpamBotFlood,
            ReportTrack::TrackCLabelingAndFlood,
            false,
        ),
        (
            8u8,
            ReportCategoryCode::ScamAndFraud,
            ReportTrack::TrackDBlindTribunal,
            false,
        ),
        (
            9u8,
            ReportCategoryCode::Impersonation,
            ReportTrack::TrackDBlindTribunal,
            false,
        ),
        (
            10u8,
            ReportCategoryCode::NotAHuman,
            ReportTrack::TrackDBlindTribunal,
            false,
        ),
        (
            11u8,
            ReportCategoryCode::AbuseHarassmentHate,
            ReportTrack::TrackDBlindTribunal,
            false,
        ),
        (
            12u8,
            ReportCategoryCode::IllegalRegulatedBehavior,
            ReportTrack::TrackDBlindTribunal,
            false,
        ),
        (
            13u8,
            ReportCategoryCode::SelfHarmEncouragement,
            ReportTrack::TrackDBlindTribunal,
            false,
        ),
    ];

    for (code, cat, track, is_named) in expected {
        assert_eq!(ReportCategoryCode::from_code(code), Some(cat));
        assert_eq!(cat.code(), code);
        assert_eq!(cat.track(), track);
        assert_eq!(cat.is_named_2252a_or_trauma_channel(), is_named);
        assert_eq!(
            Verified2252aFirewall::is_named_2252a_or_trauma_channel(code),
            is_named
        );

        for contraband_flag in [false, true] {
            for media_bytes in [0u64, 1, 10_485_760] {
                for has_key in [false, true] {
                    let dec = Verified2252aFirewall::classify_evidence_admission(
                        code,
                        contraband_flag,
                        media_bytes,
                        has_key,
                    );
                    assert_eq!(dec.egress_media_bytes, 0);
                    assert!(!dec.egress_blob_key_present);
                    if is_named || contraband_flag || media_bytes > 0 || has_key {
                        assert!(dec.emit_intentional_absence_stub);
                    } else {
                        assert!(!dec.emit_intentional_absence_stub);
                    }
                    assert_eq!(
                        dec.register_indictment_nuke_target,
                        is_named || contraband_flag
                    );
                }
            }
        }
    }

    assert_eq!(ReportCategoryCode::from_code(0), None);
    assert_eq!(ReportCategoryCode::from_code(14), None);
    assert_eq!(ReportTrack::from_code(0), None);
    assert_eq!(ReportTrack::from_code(5), None);
}

#[test]
fn named_channel_and_context_contraband_smuggling_preserve_parent_fold_with_zero_media_or_keys() {
    let case_id = test_id("case-smuggle", 42);
    let roles = [
        ("@predator.myc", AnonymizedPartyRole::Respondent),
        ("@victim_a", AnonymizedPartyRole::Participant(0)),
        ("Witness Bravo", AnonymizedPartyRole::Participant(1)),
    ];

    // 15 messages in causal sequence; primary target at index 7, so `±5` window selects indices `2..=12` (11 entries).
    let mut candidates = Vec::new();
    let mut running_fold = [0u8; 16];
    for idx in 0..15u64 {
        let eid = test_id("chat-msg", idx);
        let hlc_ms = 1_750_000_000_000 + idx * 50;
        let hlc_log = (idx % 3) as u32;
        let role = match idx {
            7 | 3 | 11 => AnonymizedPartyRole::Respondent,
            6 | 8 => AnonymizedPartyRole::Participant(0),
            _ => AnonymizedPartyRole::Participant(1),
        };
        let mut item = TribunalCandidateItem::new(
            eid,
            role,
            hlc_ms,
            hlc_log,
            running_fold,
            format!("turn {idx}: @predator.myc replied to @victim_a and Witness Bravo"),
            test_id("capsule-auth", idx),
        );

        match idx {
            // Offset -4 (inside ±5): smuggled CSAM contraband in context window!
            3 => {
                item = item
                    .with_media(test_id("smuggled-csam-bao-1", 3), 524_288, true)
                    .with_media(test_id("smuggled-csam-bao-2", 3), 262_144, true)
                    .with_named_channel_flag(Some(ReportCategoryCode::ChildSafety));
            }
            // Offset -1 (inside ±5): innocent participant's normal image -> media stripped to omitted_media stub, NOT nuked.
            6 => {
                item = item.with_media(test_id("bystander-cat-photo", 6), 32_768, true);
            }
            // Primary target (offset 0): SelfHarmEncouragement with attached media.
            7 => {
                item = item.with_media(test_id("primary-harm-media", 7), 131_072, true);
            }
            // Offset +4 (inside ±5): smuggled NCII contraband in context window!
            11 => {
                item = item
                    .with_media(test_id("smuggled-ncii-bao", 11), 1_048_576, true)
                    .with_named_channel_flag(Some(
                        ReportCategoryCode::PrivateNonConsensualContent,
                    ));
            }
            // Offset +6 (outside ±5): must be excluded by window radius bound.
            13 => {
                item = item
                    .with_media(test_id("outside-window-bao", 13), 4_096, true)
                    .with_named_channel_flag(Some(ReportCategoryCode::TerrorismExtremeGore));
            }
            _ => {}
        }

        running_fold = derive_causal_parent_fold_16(&running_fold, &eid, hlc_ms, hlc_log);
        candidates.push(item);
    }

    let primary_eid = candidates[7].entity_id;
    let bundle = build_tribunal_evidence_bundle(
        case_id,
        primary_eid,
        ReportCategoryCode::SelfHarmEncouragement,
        &candidates,
        &roles,
        false,
    )
    .unwrap();

    assert_eq!(
        bundle.entries.len(),
        2 * TRIBUNAL_CAUSAL_CONTEXT_RADIUS + 1
    );
    assert_eq!(bundle.entries.first().unwrap().entity_id(), candidates[2].entity_id);
    assert_eq!(bundle.entries.last().unwrap().entity_id(), candidates[12].entity_id);

    // Causal `parent_fold` chain across `SignedTranscriptExcerpt -> WithheldByStatutoryFirewall -> SignedTranscriptExcerpt` is unbroken!
    assert!(bundle.verify_causal_parent_fold_chain());

    // Verify smuggled CSAM at candidate[3] (bundle.entries[1]) is WithheldByStatutoryFirewall with 2 withheld blobs.
    match &bundle.entries[1] {
        TribunalEvidenceEntry::WithheldByStatutoryFirewall(IntentionalAbsenceStub {
            entity_id,
            firewall_track,
            category_code,
            blinded_bao_commitment,
            withheld_media_count,
            entangled_hlc_ms,
            entangled_hlc_logical,
            parent_fold_digest,
        }) => {
            assert_eq!(*entity_id, candidates[3].entity_id);
            assert_eq!(*firewall_track, ReportTrack::TrackAStatutoryContraband.code());
            assert_eq!(*category_code, ReportCategoryCode::ChildSafety.code());
            assert_eq!(*withheld_media_count, 2);
            let expected_commit = derive_blinded_bao_commitment(
                &case_id,
                &candidates[3].entity_id,
                *entangled_hlc_ms,
                *entangled_hlc_logical,
                parent_fold_digest,
                *firewall_track,
                *category_code,
                &[
                    test_id("smuggled-csam-bao-1", 3),
                    test_id("smuggled-csam-bao-2", 3),
                ],
            );
            assert_eq!(*blinded_bao_commitment, expected_commit);
        }
        other => panic!("expected WithheldByStatutoryFirewall at bundle[1], got {other:?}"),
    }

    // Verify smuggled NCII at candidate[11] (bundle.entries[9]) is WithheldByStatutoryFirewall under Track B.
    match &bundle.entries[9] {
        TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub) => {
            assert_eq!(stub.entity_id, candidates[11].entity_id);
            assert_eq!(stub.firewall_track, ReportTrack::TrackBVictimPrivacyCrisis.code());
            assert_eq!(
                stub.category_code,
                ReportCategoryCode::PrivateNonConsensualContent.code()
            );
            assert_eq!(stub.withheld_media_count, 1);
        }
        other => panic!("expected WithheldByStatutoryFirewall at bundle[9], got {other:?}"),
    }

    // Verify primary SelfHarmEncouragement item (candidate[7] -> bundle.entries[5]) keeps signed scrubbed transcript
    // while withholding attached media as `omitted_media: Some(IntentionalAbsenceStub)`.
    match &bundle.entries[5] {
        TribunalEvidenceEntry::SignedTranscriptExcerpt {
            entity_id,
            speaker,
            scrubbed_text,
            omitted_media,
            ..
        } => {
            assert_eq!(*entity_id, primary_eid);
            assert_eq!(*speaker, AnonymizedPartyRole::Respondent);
            assert_eq!(
                scrubbed_text,
                "turn 7: Respondent replied to Participant A and Participant B"
            );
            let stub = omitted_media.as_ref().expect("primary media must be withheld to stub");
            assert_eq!(stub.withheld_media_count, 1);
        }
        other => panic!("expected SignedTranscriptExcerpt at bundle[5], got {other:?}"),
    }

    // Indictment purge targets contain strictly: smuggled CSAM (3), primary (7), smuggled NCII (11).
    // Innocent bystander (6) and out-of-window (13) are NOT in `indictment_purge_targets`.
    let purge_eids: Vec<[u8; 32]> = bundle
        .indictment_purge_targets
        .iter()
        .map(|t| t.entity_id)
        .collect();
    assert_eq!(
        purge_eids,
        vec![
            candidates[3].entity_id,
            candidates[7].entity_id,
            candidates[11].entity_id,
        ]
    );

    // Also test direct 16-byte entity-prefix `parent_fold` continuity across a primary Track-A ChildSafety stub.
    let e0 = test_id("direct-0", 0);
    let e1 = test_id("direct-1", 1);
    let e2 = test_id("direct-2", 2);
    let f1: [u8; 16] = core::array::from_fn(|i| e0[i]);
    let f2: [u8; 16] = core::array::from_fn(|i| e1[i]);
    let direct_chain = [
        TribunalCandidateItem::new(e0, AnonymizedPartyRole::Participant(0), 100, 0, [0u8; 16], "before", test_id("a", 0)),
        TribunalCandidateItem::new(e1, AnonymizedPartyRole::Respondent, 200, 0, f1, "contraband", test_id("a", 1))
            .with_media(test_id("csam-direct", 1), 8_192, true),
        TribunalCandidateItem::new(e2, AnonymizedPartyRole::Participant(0), 300, 0, f2, "after", test_id("a", 2)),
    ];
    let direct_bundle = build_tribunal_evidence_bundle(
        test_id("case-direct", 1),
        e1,
        ReportCategoryCode::ChildSafety,
        &direct_chain,
        &[],
        false,
    )
    .unwrap();
    assert!(matches!(
        direct_bundle.entries[1],
        TribunalEvidenceEntry::WithheldByStatutoryFirewall(_)
    ));
    assert!(direct_bundle.verify_causal_parent_fold_chain());
}

#[test]
fn personal_info_doxxing_bundle_masks_all_pii_classes_and_preserves_unicode_boundaries() {
    let primary_eid = test_id("doxx-post", 1);
    let roles = [
        ("@stalker_x.myc", AnonymizedPartyRole::Respondent),
        ("@target_user", AnonymizedPartyRole::Participant(0)),
        ("Target Realname", AnonymizedPartyRole::Participant(1)),
    ];
    let doxx_text = "🔥 Doxxing @target_user (Target Realname) by @stalker_x: SSN 987-65-4321, \
        cell 1-800-555-0199 / (212) 555-0144, email real.target_99@sub.example.co.uk, \
        home 1600 Pennsylvania Ave, Suite 300 — cc @accomplice_handle 東京!";

    let item = TribunalCandidateItem::new(
        primary_eid,
        AnonymizedPartyRole::Respondent,
        5_000,
        0,
        [0u8; 16],
        doxx_text,
        test_id("auth-doxx", 1),
    )
    .with_media(test_id("id-card-photo-bao", 1), 98_304, true);

    // `PersonalInfoDoxxing` automatically enables PII masking even when caller passes `mask_doxxing_pii = false`!
    let bundle = build_tribunal_evidence_bundle(
        test_id("case-doxx", 1),
        primary_eid,
        ReportCategoryCode::PersonalInfoDoxxing,
        &[item],
        &roles,
        false,
    )
    .unwrap();

    assert_eq!(bundle.track, ReportTrack::TrackBVictimPrivacyCrisis);
    assert_eq!(bundle.entries.len(), 1);
    match &bundle.entries[0] {
        TribunalEvidenceEntry::SignedTranscriptExcerpt {
            scrubbed_text,
            omitted_media,
            ..
        } => {
            assert!(!scrubbed_text.contains("target_user"));
            assert!(!scrubbed_text.contains("Target Realname"));
            assert!(!scrubbed_text.contains("stalker_x"));
            assert!(!scrubbed_text.contains("987-65-4321"));
            assert!(!scrubbed_text.contains("555-0199"));
            assert!(!scrubbed_text.contains("555-0144"));
            assert!(!scrubbed_text.contains("example.co.uk"));
            assert!(!scrubbed_text.contains("1600 Pennsylvania Ave"));
            assert!(!scrubbed_text.contains("Suite 300"));
            assert!(!scrubbed_text.contains("accomplice_handle"));

            assert!(scrubbed_text.contains("🔥"));
            assert!(scrubbed_text.contains("東京!"));
            assert!(scrubbed_text.contains("Participant A"));
            assert!(scrubbed_text.contains("Participant B"));
            assert!(scrubbed_text.contains("Respondent"));
            assert!(scrubbed_text.contains("XXX-XX-XXXX"));
            assert!(scrubbed_text.contains("[REDACTED-PHONE]"));
            assert!(scrubbed_text.contains("[REDACTED-EMAIL]"));
            assert!(scrubbed_text.contains("[REDACTED-ADDRESS]"));
            assert!(scrubbed_text.contains("[REDACTED-HANDLE]"));

            // Attached ID-card image is stripped to `IntentionalAbsenceStub`.
            let stub = omitted_media.as_ref().expect("attached doxxing image must be stripped");
            assert_eq!(stub.withheld_media_count, 1);
            assert_eq!(stub.category_code, ReportCategoryCode::PersonalInfoDoxxing.code());
        }
        other => panic!("expected SignedTranscriptExcerpt, got {other:?}"),
    }

    // Also verify non-doxxing handle scrub does not corrupt words containing handle substrings (`"malice"` when handle is `"alice"`).
    let tricky = scrub_handles_and_doxxing_pii(
        "No malice from @alice or alice.myc toward palace.",
        &[("alice", AnonymizedPartyRole::Participant(0))],
        false,
    );
    assert_eq!(
        tricky,
        "No malice from Participant A or Participant A toward palace."
    );
}

#[test]
fn juror_discovery_view_has_zero_respondent_prose_field_and_zero_raw_bao_roots() {
    let primary_eid = test_id("scam-msg", 9);
    let raw_bao_root = test_id("secret-bao-root-never-for-jurors", 9);
    let item = TribunalCandidateItem::new(
        primary_eid,
        AnonymizedPartyRole::Respondent,
        10_000,
        1,
        [0u8; 16],
        "Send keys to @scammer immediately",
        test_id("scam-auth", 9),
    )
    .with_media(raw_bao_root, 40_960, true);

    let bundle = build_tribunal_evidence_bundle(
        test_id("case-discovery", 9),
        primary_eid,
        ReportCategoryCode::ScamAndFraud,
        &[item],
        &[("@scammer", AnonymizedPartyRole::Respondent)],
        false,
    )
    .unwrap();

    let view: TribunalJurorDiscoveryView = bundle.to_juror_discovery_view();
    let encoded = view.encode_cbor().unwrap();
    let decoded = TribunalJurorDiscoveryView::decode_cbor(&encoded).unwrap();
    assert_eq!(decoded, view);

    // 1. Raw `BaoRoot` bytes must NEVER appear anywhere inside the Juror/Discovery CBOR wire packet.
    assert!(!encoded.windows(32).any(|w| w == raw_bao_root));

    // 2. Inspect CBOR map keys directly to verify exact schema & ZERO respondent prose/statement field
    //    and ZERO `indictment_purge_targets` field.
    let cbor_val: ciborium::Value = ciborium::de::from_reader(encoded.as_slice()).unwrap();
    let map = cbor_val.as_map().expect("TribunalJurorDiscoveryView must serialize as CBOR map");
    let keys: Vec<String> = map
        .iter()
        .map(|(k, _)| k.as_text().unwrap().to_string())
        .collect();
    assert_eq!(
        keys,
        vec![
            "case_id",
            "primary_entity_id",
            "category_code",
            "track",
            "entries",
            "absence_commitments",
            "excerpt_auth_digests",
        ]
    );
    assert!(!keys.iter().any(|k| k.contains("respondent") || k.contains("statement") || k.contains("essay") || k.contains("purge")));
}

#[test]
fn end_to_end_silent_indictment_purge_zeroizes_cas_and_rel_while_exoneration_152b_tombstones_dossier() {
    assert_eq!(
        CAPSULE_HEADER_BYTES + CAPSULE_AUTH_ENVELOPE_BYTES,
        CAPSULE_TOMBSTONE_WIRE_BYTES
    );
    assert_eq!(CAPSULE_TOMBSTONE_WIRE_BYTES, 152);

    // Verify pending expansion kernel branch directly.
    let pending_act = Verified2252aFirewall::finalize_verdict_storage_action(false, false, 5);
    assert!(!pending_act.tombstone_dossier_152b);
    assert_eq!(pending_act.network_purge_count, 0);
    assert!(!pending_act.emit_user_toast);

    let scope = SpacetimeScope::group(&test_id("group-genesis", 1), 0);
    let accused_root = test_id("accused-root", 1);
    let bystander_root = test_id("bystander-root", 2);

    let bystander_eid = test_id("bystander-eid", 1);
    let primary_eid = test_id("indicted-primary-eid", 2);
    let smuggled_eid = test_id("indicted-context-eid", 3);

    let mut blobs = VerifiedBlobStore::new();
    let k_bystander = [0x11u8; 32];
    let k_primary = [0x22u8; 32];
    let k_smuggled = [0x33u8; 32];

    let bystander_pt = vec![0x41u8; 6_144];
    let primary_pt = vec![0x42u8; 16_384];
    let smuggled_pt = vec![0x43u8; 24_576];

    let (bystander_bao, bystander_ct_len) = blobs.put_media(&k_bystander, &bystander_pt).unwrap();
    let (primary_bao, _) = blobs.put_media(&k_primary, &primary_pt).unwrap();
    let (smuggled_bao, _) = blobs.put_media(&k_smuggled, &smuggled_pt).unwrap();
    assert_eq!(blobs.len(), 3);

    let bystander_cid = Cid::from_mime_and_bytes("image/webp", &bystander_pt);
    let primary_cid = Cid::from_mime_and_bytes("image/webp", &primary_pt);
    let smuggled_cid = Cid::from_mime_and_bytes("image/webp", &smuggled_pt);

    let mut rel = SpacetimeRelStore::new();
    for (eid, author, hlc, cid, label) in [
        (bystander_eid, bystander_root, 1_000u64, bystander_cid, "bystander-post"),
        (primary_eid, accused_root, 2_000u64, primary_cid, "primary-abuse"),
        (smuggled_eid, accused_root, 3_000u64, smuggled_cid, "context-contraband"),
    ] {
        let wf = RelWireFact::new_cbor(
            AttrTag(10),
            eid,
            0,
            vec![RelEdgeRef {
                kind: EDGE_MEDIA_CID,
                target: cid.0,
            }],
            &label.to_string(),
        )
        .unwrap();
        assert!(rel.apply_record(scope, eid, author, hlc, 0, false, 1, Some(wf)).accepted);
    }

    let f0 = [0u8; 16];
    let f1 = derive_causal_parent_fold_16(&f0, &bystander_eid, 1_000, 0);
    let f2 = derive_causal_parent_fold_16(&f1, &primary_eid, 2_000, 0);
    let candidates = [
        TribunalCandidateItem::new(
            bystander_eid,
            AnonymizedPartyRole::Participant(0),
            1_000,
            0,
            f0,
            "hello from @bystander",
            test_id("auth", 1),
        )
        .with_media(bystander_bao, bystander_pt.len() as u64, true),
        TribunalCandidateItem::new(
            primary_eid,
            AnonymizedPartyRole::Respondent,
            2_000,
            0,
            f1,
            "harassment from @accused",
            test_id("auth", 2),
        )
        .with_media(primary_bao, primary_pt.len() as u64, true),
        TribunalCandidateItem::new(
            smuggled_eid,
            AnonymizedPartyRole::Respondent,
            3_000,
            0,
            f2,
            "contraband from @accused",
            test_id("auth", 3),
        )
        .with_media(smuggled_bao, smuggled_pt.len() as u64, true)
        .with_named_channel_flag(Some(ReportCategoryCode::TerrorismExtremeGore)),
    ];

    let bundle = build_tribunal_evidence_bundle(
        test_id("case-e2e", 77),
        primary_eid,
        ReportCategoryCode::AbuseHarassmentHate,
        &candidates,
        &[
            ("@accused", AnonymizedPartyRole::Respondent),
            ("@bystander", AnonymizedPartyRole::Participant(0)),
        ],
        false,
    )
    .unwrap();

    // 1. Gray-zone pending expansion leaves everything intact.
    let mut dossier_cap = SpacetimeCapsule::new_live(
        scope,
        bundle.case_id,
        [0u8; 16],
        3_500,
        0,
        false,
        accused_root,
        accused_root,
        test_id("dossier-bao", 77),
        bundle.encode_cbor().unwrap(),
        [0xAAu8; 56],
    );
    let pending_rep = bundle.apply_verdict_to_stores(
        TribunalVerdictOutcome::PendingPanelExpansion,
        scope,
        3_600,
        0,
        [0xBBu8; 56],
        Some(&mut dossier_cap),
        &mut rel,
        &mut blobs,
    );
    assert!(!pending_rep.dossier_tombstoned_152b);
    assert_eq!(pending_rep.purged_rel_entities, 0);
    assert_eq!(pending_rep.purged_cas_bao_roots, 0);
    assert!(!dossier_cap.header.is_tombstone());

    // 2. Exoneration on a cloned dossier capsule converts it to a 152 B tombstone (`0` payload bytes).
    let mut exonerated_dossier = dossier_cap.clone();
    let exon_rep = bundle.apply_verdict_to_stores(
        TribunalVerdictOutcome::Exonerated,
        scope,
        3_700,
        0,
        [0xCCu8; 56],
        Some(&mut exonerated_dossier),
        &mut rel,
        &mut blobs,
    );
    assert!(exon_rep.dossier_tombstoned_152b);
    assert_eq!(exon_rep.action.tombstone_wire_bytes, 152);
    assert_eq!(exonerated_dossier.encrypted_payload.len(), 0);
    assert_eq!(exonerated_dossier.bao_payload_root, [0u8; 32]);
    assert_eq!(blobs.len(), 3);
    assert_eq!(rel.len_live(), 3);

    // 3. Indictment quietly zeroizes & purges `primary_eid` + `smuggled_eid` and their BaoRoots,
    //    while preserving `bystander_eid` and `bystander_bao` untouched!
    let indict_rep = bundle.apply_verdict_to_stores(
        TribunalVerdictOutcome::Indicted,
        scope,
        4_000,
        0,
        [0xDDu8; 56],
        None,
        &mut rel,
        &mut blobs,
    );
    assert!(!indict_rep.action.emit_user_toast);
    assert_eq!(indict_rep.action.network_purge_count, 2);
    assert_eq!(indict_rep.purged_rel_entities, 2);
    assert_eq!(indict_rep.purged_cas_bao_roots, 2);
    assert_eq!(indict_rep.orphaned_cids.len(), 2);
    assert!(indict_rep.orphaned_cids.contains(&primary_cid));
    assert!(indict_rep.orphaned_cids.contains(&smuggled_cid));

    assert!(!blobs.contains(&primary_bao));
    assert!(!blobs.contains(&smuggled_bao));
    assert!(blobs.contains(&bystander_bao));
    assert_eq!(blobs.total_stored_bytes(), bystander_ct_len);

    assert!(rel.is_entity_indicted(&primary_eid));
    assert!(rel.is_entity_indicted(&smuggled_eid));
    assert!(!rel.is_entity_indicted(&bystander_eid));
    assert_eq!(rel.len_live(), 1);
    assert_eq!(rel.entity_facts(&bystander_eid).len(), 1);

    // 4. Epistemic admissibility gate: Track-D harassment bundle with signed respondent text is admissible,
    //    whereas named statutory/trauma (1..=4), Track-C (6..=7), or empty-caption photo posts fail closed!
    assert!(bundle.is_epistemically_admissible_for_civilian_tribunal());
    let view = bundle.to_juror_discovery_view();
    assert!(view.is_epistemically_admissible_for_civilian_tribunal());
    assert_ne!(view.canonical_digest(), [0u8; 32]);

    for non_civilian in [
        ReportCategoryCode::ChildSafety,
        ReportCategoryCode::TerrorismExtremeGore,
        ReportCategoryCode::PrivateNonConsensualContent,
        ReportCategoryCode::UnalivingSelfHarm,
        ReportCategoryCode::ExplicitAdultMedia,
        ReportCategoryCode::SpamBotFlood,
    ] {
        let non_civ_bundle = build_tribunal_evidence_bundle(
            test_id("case-non-civ", u64::from(non_civilian.code())),
            primary_eid,
            non_civilian,
            &candidates,
            &[],
            false,
        )
        .unwrap();
        assert!(
            !non_civ_bundle.is_epistemically_admissible_for_civilian_tribunal(),
            "non-civilian category {:?} must never enter civilian tribunals",
            non_civilian
        );
    }

    let empty_photo_item = TribunalCandidateItem::new(
        primary_eid,
        AnonymizedPartyRole::Respondent,
        2_000,
        0,
        [0u8; 16],
        "   ",
        test_id("auth-photo", 2),
    )
    .with_media(primary_bao, primary_pt.len() as u64, true);
    let empty_photo_bundle = build_tribunal_evidence_bundle(
        test_id("case-empty-photo", 1),
        primary_eid,
        ReportCategoryCode::AbuseHarassmentHate,
        &[empty_photo_item],
        &[],
        false,
    )
    .unwrap();
    assert!(!empty_photo_bundle.is_epistemically_admissible_for_civilian_tribunal());
}

#[test]
fn verified_2252a_firewall_linear_clean_permit_and_entangled_hlc_machine_bounds() {
    // 1. Verified2252aFirewall refuses invalid category 0 / 14, refuses sealing without primary,
    //    and mints a valid linear Firewall2252aCleanPermit with 0 contraband media bytes.
    assert!(Verified2252aFirewall::new(0).is_none());
    assert!(Verified2252aFirewall::new(14).is_none());

    let fw_no_primary = Verified2252aFirewall::new(ReportCategoryCode::ScamAndFraud.code()).unwrap();
    let (fw_ctx_only, _) = fw_no_primary
        .inspect_candidate_item(false, 0, false, 0, false)
        .unwrap();
    assert!(fw_ctx_only.seal_clean_permit().is_none());

    let fw_csam = Verified2252aFirewall::new(ReportCategoryCode::ChildSafety.code()).unwrap();
    let (fw_csam_after, dec) = fw_csam
        .inspect_candidate_item(true, ReportCategoryCode::ChildSafety.code(), true, 1_048_576, true)
        .unwrap();
    assert_eq!(dec.egress_media_bytes, 0);
    assert!(!dec.egress_blob_key_present);
    assert!(dec.emit_intentional_absence_stub);
    assert!(dec.register_indictment_nuke_target);

    let permit = fw_csam_after.seal_clean_permit().unwrap();
    assert!(permit.wf());
    assert_eq!(permit.egress_contraband_media_bytes(), 0);
    assert_eq!(permit.window_entries(), 1);
    assert_eq!(permit.intentional_absence_stubs_emitted(), 1);
    assert_eq!(permit.indictment_nuke_targets(), 1);

    let eid = test_id("csam-sealed", 1);
    let case_id = test_id("csam-case", 1);
    let stub = IntentionalAbsenceStub {
        entity_id: eid,
        entangled_hlc_ms: 1_000,
        entangled_hlc_logical: 0,
        parent_fold_digest: [0u8; 16],
        firewall_track: ReportTrack::TrackAStatutoryContraband.code(),
        category_code: ReportCategoryCode::ChildSafety.code(),
        blinded_bao_commitment: test_id("commit", 1),
        withheld_media_count: 1,
    };
    let sealed = TribunalEvidenceBundle::seal_with_clean_permit(
        permit,
        case_id,
        eid,
        vec![TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub)],
        Vec::new(),
    )
    .unwrap();
    assert_eq!(sealed.entries.len(), 1);
    assert_eq!(MAX_TRIBUNAL_BUNDLE_ENTRIES, 11);

    // 2. VerifiedEntangledHlcMachine + EntangledHlc monotonic advancement & radar offset clamp.
    let mut clock = EntangledHlc::new(5_000, 3);
    clock.set_radar_offset_ms(999_999_999);
    assert_eq!(clock.radar_offset_ms(), MAX_PROPER_TIME_OFFSET_MS);
    clock.set_radar_offset_ms(-999_999_999);
    assert_eq!(clock.radar_offset_ms(), -MAX_PROPER_TIME_OFFSET_MS);
    clock.set_radar_offset_ms(0);

    let t1 = clock.tick_local(4_000);
    assert_eq!(t1, (5_000, 4));
    let t2 = clock.observe_remote(5_000, 999_999_999, 7, 40);
    assert!(t2 > t1);
    assert!(t2.0 <= 5_000 + 300_000 + 1);

    let hlc_m = VerifiedEntangledHlcMachine::new(100, 2, 500_000);
    assert!(hlc_m.wf());
    assert_eq!(hlc_m.radar_offset_ms(), MAX_PROPER_TIME_OFFSET_MS);
    let hlc_m2 = hlc_m.advance_causal_slot(100, 2, true).unwrap();
    assert!(hlc_m2.advance_causal_slot(99, 9, false).is_none());
    let hlc_m3 = VerifiedEntangledHlcMachine::new(100, 2, 0)
        .advance_causal_slot(100, 2, true)
        .unwrap();
    assert!(hlc_m3.advance_causal_slot(100, 3, false).is_some());
}

#[test]
fn spacetime_rel_store_enforces_hard_finite_bounds_compaction_and_quiescent_zero_delta_passivity() {
    assert_eq!(MAX_REL_STORE_RECORDS, 131_072);
    assert_eq!(MAX_REL_DOMINATED_ENTITIES, 32_768);
    assert_eq!(MAX_REL_INDICTED_ENTITIES, 16_384);
    assert_eq!(MAX_REL_CID_REFCOUNTS, 16_384);

    // Law III witness checks
    assert!(AuthorizedTombstoneOwnerWitness::try_issue(false, false, false).is_none());
    let w = AuthorizedTombstoneOwnerWitness::try_issue(true, false, false).unwrap();
    assert!(w.wf() && !w.is_by_indictment());

    // Law I + Law II direct machine checks
    let sem = VerifiedRelStoreSemilattice::new();
    assert!(sem.wf());
    // Law II: !accepted with non-zero deltas MUST be rejected (`None`)!
    assert!(sem.commit_step(0, 0, 0, 0, 0, 0, 0, false, 1).is_none());

    let scope = test_id("cap-scope", 1);
    let author = test_id("cap-author", 1);
    let mut store = SpacetimeRelStore::new();
    assert!(store.is_well_formed());

    // Insert 4 tombstones (HLC 1..=4), 4 subordinate facets (HLC 10..=13), and fill remaining
    // slots up to MAX_REL_STORE_RECORDS (131,072) with live anchor facts (HLC >= 100).
    let mut tomb_ids = Vec::new();
    for i in 0..4u64 {
        let tid = test_id("tomb-rec", i);
        tomb_ids.push(tid);
        let out = store.apply_record(scope, tid, author, 1 + i, 0, true, i, None);
        assert!(out.accepted);
    }
    let parent_anchor = test_id("parent-anchor", 0);
    let mut sub_ids = Vec::new();
    for i in 0..4u64 {
        let sid = derive_facet_record_id(AttrTag(20 + i as u16), &parent_anchor);
        sub_ids.push(sid);
        let wf = RelWireFact {
            attr: AttrTag(20 + i as u16),
            primary_entity: parent_anchor,
            scalar_u64: i,
            edges: Vec::new(),
            value_bytes: vec![0x01],
            lattice_law: None,
        };
        let out = store.apply_record(scope, sid, author, 10 + i, 0, false, i, Some(wf));
        assert!(out.accepted);
    }

    let remaining_to_cap = MAX_REL_STORE_RECORDS - store.len_records();
    for i in 0..(remaining_to_cap as u64) {
        let mut rid = [0u8; 32];
        rid[0] = 0xAA;
        rid[1..9].copy_from_slice(&i.to_le_bytes());
        let wf = RelWireFact {
            attr: AttrTag(1),
            primary_entity: rid,
            scalar_u64: i,
            edges: Vec::new(),
            value_bytes: vec![0x01],
            lattice_law: None,
        };
        let out = store.apply_record(scope, rid, author, 100 + i, 0, false, 1, Some(wf));
        assert!(out.accepted);
    }
    assert_eq!(store.len_records(), MAX_REL_STORE_RECORDS);
    assert!(store.is_well_formed());

    // Duplicate / dominated record at capacity: Law II -> accepted == false && deltas.is_empty()!
    let dup_id = sub_ids[0];
    let dup_wf = RelWireFact {
        attr: AttrTag(20),
        primary_entity: parent_anchor,
        scalar_u64: 0,
        edges: Vec::new(),
        value_bytes: vec![0x01],
        lattice_law: None,
    };
    let dup_out = store.apply_record(scope, dup_id, author, 5, 0, false, 0, Some(dup_wf));
    assert!(!dup_out.accepted);
    assert!(dup_out.deltas.is_empty());
    assert_eq!(store.len_records(), MAX_REL_STORE_RECORDS);

    // Admitting 4 new live anchors at capacity deterministically compacts the 4 oldest tombstones FIRST (Tier 1)!
    for k in 0..4u64 {
        let nid = test_id("over-cap-tier1", k);
        let wf = RelWireFact {
            attr: AttrTag(1),
            primary_entity: nid,
            scalar_u64: k,
            edges: Vec::new(),
            value_bytes: vec![0x02],
            lattice_law: None,
        };
        let out = store.apply_record(scope, nid, author, 500_000 + k, 0, false, 1, Some(wf));
        assert!(out.accepted);
        // Evicting a tombstone emits 0 retraction deltas, so only the +1 insertion delta is emitted!
        assert_eq!(out.deltas.len(), 1);
        assert_eq!(out.deltas[0].weight, 1);
        assert_eq!(store.len_records(), MAX_REL_STORE_RECORDS);
    }
    for tid in &tomb_ids {
        assert!(store.get_record(&scope, tid).is_none());
    }

    // Admitting 1 more live anchor now compacts the oldest subordinate facet `sub_ids[0]` (Tier 2),
    // emitting `-1` retraction + `+1` insertion and preserving 4-index consistency!
    let extra_id = test_id("over-cap-tier2", 99);
    let extra_wf = RelWireFact {
        attr: AttrTag(1),
        primary_entity: extra_id,
        scalar_u64: 99,
        edges: Vec::new(),
        value_bytes: vec![0x03],
        lattice_law: None,
    };
    let tier2_out =
        store.apply_record(scope, extra_id, author, 600_000, 0, false, 1, Some(extra_wf));
    assert!(tier2_out.accepted);
    assert_eq!(tier2_out.deltas.len(), 2);
    assert_eq!(tier2_out.deltas[0].weight, -1);
    assert_eq!(tier2_out.deltas[0].fact.record_id, sub_ids[0]);
    assert_eq!(tier2_out.deltas[1].weight, 1);
    assert_eq!(store.len_records(), MAX_REL_STORE_RECORDS);
    assert_eq!(store.len_live(), MAX_REL_STORE_RECORDS);
    assert!(store.is_well_formed());
}

#[test]
fn rateless_store_symbiosome_ledger_and_exodus_importer_enforce_hard_bounds() {
    // 1. IncrementalRatelessStore enforces MAX_RATELESS_DIGESTS = 65_536
    assert_eq!(MAX_RATELESS_DIGESTS, 65_536);
    let mut rateless = IncrementalRatelessStore::new();
    let first_digest = [0u8; 32];
    for i in 0..(MAX_RATELESS_DIGESTS as u64) {
        let mut d = [0u8; 32];
        d[0..8].copy_from_slice(&i.to_le_bytes());
        assert!(rateless.insert(d));
    }
    assert_eq!(rateless.len(), MAX_RATELESS_DIGESTS);
    let overflow_digest = [0xFFu8; 32];
    assert!(!rateless.insert(overflow_digest));
    assert_eq!(rateless.len(), MAX_RATELESS_DIGESTS);
    // `replace` of an existing digest at capacity succeeds cleanly!
    rateless.replace(Some(first_digest), overflow_digest);
    assert_eq!(rateless.len(), MAX_RATELESS_DIGESTS);
    assert!(rateless.contains(&overflow_digest));
    assert!(!rateless.contains(&first_digest));

    // 2. SymbiosomeLedger & VerifiedSymbiosomeMachine enforce <= 1,024 / <= 64 bounds
    assert_eq!(MAX_SYMBIOSOME_CONTRACTS, 1_024);
    assert_eq!(MAX_SYMBIOSOME_BALANCES, 1_024);
    assert_eq!(MAX_SYMBIOSOME_HIBERNATIONS, 1_024);
    assert_eq!(MAX_SYMBIOSOME_CONSECUTIVE_MISSES_PER_CONTRACT, 64);
    let sym_m = VerifiedSymbiosomeMachine::new();
    assert!(sym_m.wf());
    assert!(
        VerifiedSymbiosomeMachine::from_verified_snapshot(1_025, 0, 0, 0, 0, 0).is_none()
    );
    assert!(
        VerifiedSymbiosomeMachine::from_verified_snapshot(10, 0, 0, 1, 65, 1).is_none()
    );

    let local_pid = PeerId([0x11u8; 32]);
    let mut ledger = SymbiosomeLedger::new(local_pid);
    assert!(ledger.is_well_formed());
    for i in 0..(MAX_SYMBIOSOME_BALANCES as u64) {
        let mut r = [0x22u8; 32];
        r[0..8].copy_from_slice(&i.to_le_bytes());
        assert!(
            ledger
                .record_bilateral_service(local_pid, PeerId(r), 1024, 0, 0, 0)
                .is_ok()
        );
    }
    assert!(ledger.is_well_formed());
    let over_peer = PeerId([0xFEu8; 32]);
    assert!(
        ledger
            .record_bilateral_service(local_pid, over_peer, 1024, 0, 0, 0)
            .is_err()
    );
    assert!(ledger.is_well_formed());

    // 3. ExodusImporter enforces MAX_EXODUS_CONTACTS = 16_384, MAX_EXODUS_POSTS = 65_536,
    //    and MAX_EXODUS_MEDIA_TOTAL_BYTES = 64 MiB.
    assert_eq!(MAX_EXODUS_CONTACTS, 16_384);
    assert_eq!(MAX_EXODUS_POSTS, 65_536);
    assert_eq!(MAX_EXODUS_MEDIA_TOTAL_BYTES, 64 * 1024 * 1024);

    let mut importer = ExodusImporter::new();
    assert!(importer.is_within_limits());

    // Build Meta JSON with 16,385 contacts -> fails closed atomically with 0 contacts committed!
    let mut sld_json = String::with_capacity(MAX_EXODUS_CONTACTS * 26 + 64);
    sld_json.push_str("{\"string_list_data\":[");
    for i in 0..=MAX_EXODUS_CONTACTS {
        if i > 0 {
            sld_json.push(',');
        }
        sld_json.push_str("{\"value\":\"u");
        sld_json.push_str(&i.to_string());
        sld_json.push_str("\"}");
    }
    sld_json.push_str("]}");
    assert!(
        importer
            .import_meta_json(&sld_json, ExodusPlatform::Instagram)
            .is_err()
    );
    assert_eq!(importer.contacts().len(), 0);
    assert!(importer.is_within_limits());

    // Oversized > 64 MiB raw media slice fails closed before scrubbing/allocating!
    let mut blobs = VerifiedBlobStore::new();
    let oversized_media = vec![0u8; MAX_EXODUS_MEDIA_TOTAL_BYTES + 1];
    assert!(
        importer
            .scrub_and_encrypt_media(&oversized_media, &mut blobs, &[0x44u8; 32])
            .is_err()
    );
    assert_eq!(importer.total_media_bytes(), 0);
}
