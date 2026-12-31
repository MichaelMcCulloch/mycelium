// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mycelium IPC Handlers: 5-Rung Account Block/Unblock (48h Verus Cooldown),
//! Non-Punitive Bridging Community Notes, 4-Track Reporting (§ 2252A Zero-Media Firewall,
//! `IntentionalAbsenceStub`, 988 Crisis Support, Mature Media Blur), Blind Bridging Tribunals,
//! Two-Phase Bifurcated Sentencing & Silent Network-Wide Indictment Purge.
//!
//! Strictly respects the Frontend -> Backend `SpacetimeBackend` port seam.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mycelium_crypto::{
    EspReportTrack, FrankedEspReportEnvelope, PeerId, prove_juror_draft_ticket,
    seal_franked_esp_report,
};
use mycelium_data::relational::EDGE_MEDIA_CID;
use mycelium_data::{
    AnonymizedPartyRole, CandidateMediaAttachment, ReportCategoryCode, ReportTrack, ScopePolicy,
    SilentPurgeTarget, SpacetimeScope, TRIBUNAL_CAUSAL_CONTEXT_RADIUS, TribunalCandidateItem,
    TribunalEvidenceBundle, TribunalEvidenceEntry, TribunalJurorDiscoveryView,
    build_tribunal_evidence_bundle, derive_causal_parent_fold_16,
};
use mycelium_trust::{
    CivicEvaluatorStanding, DEFAULT_CIVIC_STANDING_Q16, LOG_DURATION_ETERNITY_Q16,
    PriorIndictmentSummary, SPRT_INITIAL_PANEL_SIZE, authorize_reblock_cooldown,
    remaining_reblock_cooldown_ms,
};
use serde_json::{Value, json};

use crate::domain::conversations::normalize_handle_key;
use crate::domain::social_schema::*;
use crate::domain::tribunal_panel::{
    TRIBUNAL_CASE_SCOPE_CONTEXT, collect_blind_neighbors_for_local_in_rel,
};
use crate::domain::tribunal_schema::*;
use crate::domain::visibility::SCOPE_RING_FOAF;
use crate::error::UiError;
use crate::fabric::port::PutRecordRequest;
use crate::fabric::types::{
    AppStatePlaintext, CustodyAckTracking, DeviceId, EntityId, GroupId, OpaqueRecordPayload,
    ParentFold, PersistMode, PurgeDisposition, RecordEditKind, RootId, ScopeId, ScopeTier,
    StateNamespace,
};
use crate::mycblob::{MycblobStreamer, parse_bao_root_hex};
use crate::runtime::*;
use crate::verified_kernels::{
    authorize_pair_report_submission_and_tribunal_open_kernel,
    authorize_safety_report_cooldown_bypass_kernel, is_reporter_eligible_for_tribunal_trigger_kernel,
};
use crate::verified_social_kernels::authorize_tribunal_ballot_progression_kernel;

use super::projections::*;

const ESP_2258A_OUTBOX_NAMESPACE: &str = "esp_2258a_outbox_v1";

fn format_reblock_cooldown_message(now_ms: u64, unblocked_at_ms: u64) -> String {
    let rem_ms = remaining_reblock_cooldown_ms(now_ms, unblocked_at_ms);
    let total_mins = rem_ms.div_ceil(60_000).max(1);
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    let window_label = match (hours, mins) {
        (h, 0) if h > 0 => format!("{h}h"),
        (h, m) if h > 0 => format!("{h}h {m}m"),
        (_, m) => format!("{m}m"),
    };
    format!("You can block this account again in {window_label}.")
}

fn evaluator_standing_pct(standing_q16: u32) -> u64 {
    ((u64::from(standing_q16) * 100 + 32_768) / 65_536).min(100)
}

/// Enforce Reach Tier 1 (`CommonsQuarantine`) check before authoring to public commons
/// (`RING_PUBLIC`, `RING_FOAF`, `Local` proximity board, or stranger `AirShare`).
pub(crate) fn enforce_commons_reach_unrestricted(guard: &SocialState) -> Result<(), UiError> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let (tier, _) = active_reach_restriction_for_root(guard, &lrid);
    if tier >= 1 {
        return Err(UiError::InvalidIpcRequest(
            "Public, extended-network, and nearby broadcasts are temporarily restricted on this account."
                .into(),
        ));
    }
    Ok(())
}

/// Enforce Reach Tier 2 (`SocialFreeze`) check before vouching, introducing, or minting invites.
pub(crate) fn enforce_social_growth_unrestricted(guard: &SocialState) -> Result<(), UiError> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let (tier, _) = active_reach_restriction_for_root(guard, &lrid);
    if tier >= 2 {
        return Err(UiError::InvalidIpcRequest(
            "Introductions and group invitations are restricted on this account.".into(),
        ));
    }
    Ok(())
}

fn project_evidence_entry_json(entry: &TribunalEvidenceEntry) -> Value {
    match entry {
        TribunalEvidenceEntry::SignedTranscriptExcerpt {
            entity_id,
            speaker,
            entangled_hlc_ms,
            entangled_hlc_logical,
            parent_fold_digest,
            scrubbed_text,
            capsule_auth_digest,
            omitted_media,
        } => {
            let omitted_json = omitted_media.as_ref().map(|stub| {
                json!({
                    "entityId": hex::encode(stub.entity_id),
                    "placeholder": "Withheld media — safety policy",
                    "firewallTrack": stub.firewall_track,
                    "categoryCode": stub.category_code,
                    "blindedBaoCommitment": hex::encode(stub.blinded_bao_commitment),
                    "parentFoldDigest": hex::encode(stub.parent_fold_digest),
                    "withheldMediaCount": stub.withheld_media_count,
                    "egressMediaBytes": 0,
                    "hasBlobMediaKey": false,
                })
            });
            json!({
                "kind": "excerpt",
                "entityId": hex::encode(entity_id),
                "speaker": speaker.label(),
                "hlcPhysicalMs": entangled_hlc_ms,
                "hlcLogical": entangled_hlc_logical,
                "parentFoldDigest": hex::encode(parent_fold_digest),
                "scrubbedText": scrubbed_text,
                "capsuleAuthDigest": hex::encode(capsule_auth_digest),
                "omittedMedia": omitted_json,
                "egressMediaBytes": entry.egress_media_bytes(),
                "hasBlobMediaKey": entry.has_blob_media_key(),
            })
        }
        TribunalEvidenceEntry::WithheldByStatutoryFirewall(stub) => json!({
            "kind": "absence_stub",
            "entityId": hex::encode(stub.entity_id),
            "placeholder": "Withheld media — safety policy",
            "hlcPhysicalMs": stub.entangled_hlc_ms,
            "hlcLogical": stub.entangled_hlc_logical,
            "parentFoldDigest": hex::encode(stub.parent_fold_digest),
            "firewallTrack": stub.firewall_track,
            "categoryCode": stub.category_code,
            "blindedBaoCommitment": hex::encode(stub.blinded_bao_commitment),
            "withheldMediaCount": stub.withheld_media_count,
            "egressMediaBytes": entry.egress_media_bytes(),
            "hasBlobMediaKey": entry.has_blob_media_key(),
        }),
    }
}

fn project_discovery_view_entries(view: &TribunalJurorDiscoveryView) -> Vec<Value> {
    view.entries.iter().map(project_evidence_entry_json).collect()
}

fn build_prior_indictment_summary_for_accused(
    guard: &SocialState,
    accused_root: [u8; 32],
    exclude_case_id: Option<[u8; 32]>,
) -> (PriorIndictmentSummary, Value) {
    let now_ms = spacetime_now_ms(guard);
    let mut certs = Vec::new();
    for f in guard.rel.entity_attr_facts(&accused_root, ATTR_INDICTMENT_CERT) {
        if f.is_tombstone {
            continue;
        }
        if let Ok(ic) = f.decode_value::<IndictmentCertFacet>()
            && ic.cert.accused_peer_id.0 == accused_root
            && exclude_case_id.is_none_or(|ex| ic.cert.case_id != ex)
        {
            certs.push(ic.cert);
        }
    }
    certs.sort_by(|a, b| {
        a.verdict_hlc_ms
            .cmp(&b.verdict_hlc_ms)
            .then_with(|| a.case_id.cmp(&b.case_id))
    });
    let mut seen_cases: HashSet<[u8; 32]> = HashSet::new();
    certs.retain(|c| seen_cases.insert(c.case_id));
    let summary = PriorIndictmentSummary {
        accused_peer_id: PeerId(accused_root),
        certs,
    };
    let effective_k = summary.effective_prior_strike_count(now_ms);
    let items: Vec<Value> = summary
        .certs
        .iter()
        .map(|c| {
            let cat_slug = u8::try_from(c.category_code)
                .ok()
                .and_then(ReportCategoryCode::from_code)
                .map_or("harassment_hate", report_category_slug);
            json!({
                "caseId": hex::encode(c.case_id),
                "category": cat_slug,
                "verdictAtMs": c.verdict_hlc_ms,
                "reachTier": c.reach_tier.code(),
                "logDurationQ16": c.log_duration_q16,
                "verifiedExcerptDigests": c.verified_excerpt_digests.iter().map(hex::encode).collect::<Vec<_>>(),
                "withheldNullifierDigests": c.withheld_nullifier_digests.iter().map(hex::encode).collect::<Vec<_>>(),
            })
        })
        .collect();
    let dto = json!({
        "effectivePriorStrikes": effective_k,
        "totalPriorIndictments": summary.certs.len(),
        "priorIndictments": items,
    });
    (summary, dto)
}

fn collect_tribunal_inbox_views(guard: &SocialState) -> (bool, u64, Vec<Value>, Vec<Value>) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let prefs = get_self_prefs(&guard.rel);
    let standing_q16 = prefs
        .civic_evaluator_standing
        .map_or(DEFAULT_CIVIC_STANDING_Q16, |s| s.standing_q16);
    let standing_pct = evaluator_standing_pct(standing_q16);

    let finalized_cases = collect_finalized_indictment_case_ids_in_rel(&guard.rel);

    let mut discovery_notices = Vec::new();
    let mut pending_ballots = Vec::new();

    let mut dossiers: Vec<TribunalDossierFacet> = guard
        .rel
        .attr_facts(ATTR_TRIBUNAL_DOSSIER)
        .into_iter()
        .filter(|f| !f.is_tombstone)
        .filter_map(|f| f.decode_value::<TribunalDossierFacet>().ok())
        .collect();
    dossiers.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then_with(|| a.case_id.cmp(&b.case_id)));

    for d in dossiers {
        let proj_status =
            project_dossier_status_in_rel(&guard.rel, &d.case_id, Some(&finalized_cases));
        if proj_status.is_exonerated() {
            continue;
        }
        let is_indicted = proj_status.is_indicted();
        let cat = ReportCategoryCode::from_code(d.category_code)
            .unwrap_or(ReportCategoryCode::AbuseHarassmentHate);
        let track = ReportTrack::from_code(d.track_code).unwrap_or_else(|| cat.track());

        if d.accused_root == lrid {
            let cat_dist: Vec<Value> = d
                .category_counts
                .iter()
                .map(|&(code, count)| {
                    let slug = ReportCategoryCode::from_code(code)
                        .map_or("harassment_hate", report_category_slug);
                    json!({ "category": slug, "count": count })
                })
                .collect();
            discovery_notices.push(json!({
                "caseId": hex::encode(d.case_id),
                "primaryEntityId": hex::encode(d.primary_entity_id),
                "category": report_category_slug(cat),
                "track": report_track_letter(track),
                "categoryCounts": cat_dist,
                "status": if is_indicted { "indicted" } else { "open" },
                "createdAtMs": d.created_ms,
                "entries": project_discovery_view_entries(&d.discovery_view),
                "absenceCommitments": d.discovery_view.absence_commitments.iter().map(hex::encode).collect::<Vec<_>>(),
                "excerptAuthDigests": d.discovery_view.excerpt_auth_digests.iter().map(hex::encode).collect::<Vec<_>>(),
                "canSubmitProseReply": false,
            }));
        }

        if prefs.civic_review_opted_in && !is_indicted && d.drafted_jurors.contains(&lrid) {
            let ballot_eid = derive_tribunal_ballot_record_id(&d.case_id, &lrid);
            let my_ballot: Option<TribunalBallotFacet> = guard
                .rel
                .entity_attr_facts(&d.case_id, ATTR_TRIBUNAL_BALLOT)
                .into_iter()
                .find(|bf| !bf.is_tombstone && bf.record_id == ballot_eid)
                .and_then(|bf| bf.decode_value::<TribunalBallotFacet>().ok());

            let (phase1_locked, my_choice_str, phase2_done) = match my_ballot {
                None => (false, None, false),
                Some(ref b) => (
                    true,
                    ballot_choice_as_str(b.phase1_choice_code),
                    b.phase2_sentence.is_some(),
                ),
            };
            // Once a juror finishes (Phase 1 exonerate/abstain, or Phase 1 indict + Phase 2 sentence),
            // the ballot is complete and leaves `pendingBallots`.
            let needs_phase2 = phase1_locked && my_choice_str == Some("indict") && !phase2_done;
            if phase1_locked && !needs_phase2 {
                continue;
            }
            // Bifurcated Rule 404(b) Gate: `priorSummary` is STRICTLY `null` until Phase 1 is
            // irreversibly locked with `myPhase1Choice == "indict"`!
            let prior_summary_val = if phase1_locked && my_choice_str == Some("indict") {
                build_prior_indictment_summary_for_accused(guard, d.accused_root, Some(d.case_id)).1
            } else {
                Value::Null
            };
            pending_ballots.push(json!({
                "caseId": hex::encode(d.case_id),
                "primaryEntityId": hex::encode(d.primary_entity_id),
                "category": report_category_slug(cat),
                "track": report_track_letter(track),
                "panelTargetSize": d.panel_target_size,
                "createdAtMs": d.created_ms,
                "entries": project_discovery_view_entries(&d.discovery_view),
                "absenceCommitments": d.discovery_view.absence_commitments.iter().map(hex::encode).collect::<Vec<_>>(),
                "excerptAuthDigests": d.discovery_view.excerpt_auth_digests.iter().map(hex::encode).collect::<Vec<_>>(),
                "phase1Locked": phase1_locked,
                "myPhase1Choice": my_choice_str,
                "requiresPhase2": needs_phase2,
                "priorSummary": prior_summary_val,
                "canSubmitProseReply": false,
            }));
        }
    }

    (
        prefs.civic_review_opted_in,
        standing_pct,
        discovery_notices,
        pending_ballots,
    )
}

/// Build the 6 safety, block, and tribunal `initial_state` top-level fields.
pub(crate) fn build_initial_state_safety_fields(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
) -> (Vec<String>, Vec<Value>, bool, usize, u8, u64) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let now_ms = spacetime_now_ms(guard);
    let mut blocked_root_ids = Vec::new();
    let mut blocked_accounts = Vec::new();

    for (rid, edge) in all_self_peer_edges(&guard.rel) {
        if rid == [0u8; 32] || rid == lrid {
            continue;
        }
        let rem_ms = remaining_reblock_cooldown_ms(now_ms, edge.unblocked_at_ms);
        let reblock_available_at_ms = if rem_ms > 0 {
            now_ms.saturating_add(rem_ms)
        } else {
            0
        };
        let is_blocked = edge.is_blocked();
        if is_blocked {
            blocked_root_ids.push(hex::encode(rid));
        }
        if is_blocked || reblock_available_at_ms > now_ms {
            let proj = resolve_identity_projection(guard, mycblob, &rid);
            blocked_accounts.push(json!({
                "rootId": hex::encode(rid),
                "handle": proj.handle,
                "displayName": proj.display_name,
                "blockedAtMs": edge.blocked_at_ms(),
                "isBlocked": is_blocked,
                "unblockedAtMs": edge.unblocked_at_ms,
                "reblockAvailableAtMs": reblock_available_at_ms,
            }));
        }
    }
    blocked_root_ids.sort();
    blocked_accounts.sort_by(|a, b| a["rootId"].as_str().cmp(&b["rootId"].as_str()));

    let (review_opted_in, _, discovery_notices, pending_ballots) =
        collect_tribunal_inbox_views(guard);
    let open_own_discovery = discovery_notices
        .iter()
        .filter(|n| n["status"].as_str() == Some("open"))
        .count();
    let pending_review_count = pending_ballots.len() + open_own_discovery;
    let (my_tier, my_exp_ms) = active_reach_restriction_for_root(guard, &lrid);
    (
        blocked_root_ids,
        blocked_accounts,
        review_opted_in,
        pending_review_count,
        my_tier,
        my_exp_ms,
    )
}

fn resolve_target_root_from_payload(
    guard: &SocialState,
    payload: &Value,
) -> Result<([u8; 32], Option<[u8; 32]>), UiError> {
    let lrid = guard.identity.local_root_id.into_bytes();
    if let Some(id_raw) = payload
        .get("rootId")
        .or_else(|| payload.get("actorRootId"))
        .or_else(|| payload.get("peerId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(parsed) = parse_bao_root_hex(id_raw)
    {
        let resolved = resolve_id_to_root(guard, &parsed);
        if resolved == lrid {
            return Err(UiError::InvalidIpcRequest("cannot target local account".into()));
        }
        return Ok((resolved, Some(parsed)));
    }

    let handle_raw = payload
        .get("handle")
        .or_else(|| payload.get("rootId"))
        .or_else(|| payload.get("peerId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| UiError::InvalidIpcRequest("missing `rootId` or `handle`".into()))?;
    let norm = normalize_handle_key(handle_raw);
    if !norm.is_empty() {
        for row in join_state_contacts_6nf(guard) {
            if row.root_id != lrid && normalize_handle_key(&row.handle) == norm {
                return Ok((row.root_id, Some(row.primary_device_id)));
            }
        }
        if let Some(rid) = guard
            .lookup_roots_by_handle_key(&norm)
            .and_then(|roots| roots.iter().copied().find(|r| *r != lrid))
        {
            return Ok((rid, None));
        }
        for (rid, edge) in all_self_peer_edges(&guard.rel) {
            if rid != lrid
                && edge
                    .handle_hint
                    .as_deref()
                    .is_some_and(|h| normalize_handle_key(h) == norm)
            {
                return Ok((rid, None));
            }
        }
    }
    Err(UiError::InvalidIpcRequest(format!(
        "account `{handle_raw}` not found"
    )))
}

fn collect_media_attachments_for_anchor(
    mycblob: &MycblobStreamer,
    anchor: &ContentAnchor,
) -> (Vec<CandidateMediaAttachment>, Vec<[u8; 32]>) {
    let mut attachments = Vec::new();
    let mut bao_roots = BTreeSet::new();
    if let Some(ref m) = anchor.media {
        bao_roots.insert(m.cid.0);
        if let Ok(Some((_, raw_bytes, br))) = mycblob.get_cas_blob(&m.cid.0) {
            if br != [0u8; 32] {
                bao_roots.insert(br);
            }
            attachments.push(CandidateMediaAttachment {
                bao_root: if br != [0u8; 32] { br } else { m.cid.0 },
                media_bytes_len: raw_bytes.len() as u64,
                has_media_key: true,
            });
        } else {
            attachments.push(CandidateMediaAttachment {
                bao_root: m.cid.0,
                media_bytes_len: 1,
                has_media_key: true,
            });
        }
    }
    (attachments, bao_roots.into_iter().collect())
}

/// Build a signed `±5` causal context window and `TribunalEvidenceBundle` around `(accused_root, target_eid)`.
fn build_report_evidence_bundle_locked(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    case_id: [u8; 32],
    accused_root: [u8; 32],
    primary_entity_id: [u8; 32],
    is_account_level_target: bool,
    category: ReportCategoryCode,
) -> (TribunalEvidenceBundle, [u8; 32], Vec<SilentPurgeTarget>) {
    let mut raw_window: Vec<([u8; 32], [u8; 32], [u8; 32], u64, u32, ContentAnchor)>;
    let primary_anchor = (primary_entity_id != [0u8; 32])
        .then(|| get_content_anchor(&guard.rel, &primary_entity_id))
        .flatten();

    if let Some((pfact, ref panchor)) = primary_anchor {
        match &panchor.surface {
            ContentSurface::ChatMsg { channel_scope, .. } => {
                let mut ch_msgs: Vec<_> = guard
                    .rel
                    .attr_facts(ATTR_CONTENT_ANCHOR)
                    .into_iter()
                    .filter(|f| !f.is_tombstone)
                    .filter_map(|f| {
                        let a = f.decode_value::<ContentAnchor>().ok()?;
                        matches!(
                            a.surface,
                            ContentSurface::ChatMsg {
                                channel_scope: cs,
                                ..
                            } if cs == *channel_scope
                        )
                        .then_some((
                            f.record_id,
                            f.scope_id,
                            f.author_root,
                            f.hlc_ms,
                            f.hlc_logical,
                            a,
                        ))
                    })
                    .collect();
                ch_msgs.sort_by_key(|a| (a.3, a.4, a.0));
                let center = ch_msgs
                    .iter()
                    .position(|x| x.0 == pfact.record_id)
                    .unwrap_or(0);
                let radius = TRIBUNAL_CAUSAL_CONTEXT_RADIUS;
                let lo = center.saturating_sub(radius);
                let hi = (center + radius + 1).min(ch_msgs.len());
                raw_window = ch_msgs[lo..hi].to_vec();
            }
            ContentSurface::Comment { root_post_id, .. } => {
                let mut thread_items: Vec<_> = guard
                    .rel
                    .attr_facts(ATTR_CONTENT_ANCHOR)
                    .into_iter()
                    .filter(|f| !f.is_tombstone)
                    .filter_map(|f| {
                        let a = f.decode_value::<ContentAnchor>().ok()?;
                        let in_thread = f.record_id == *root_post_id
                            || matches!(
                                a.surface,
                                ContentSurface::Comment {
                                    root_post_id: rp,
                                    ..
                                } if rp == *root_post_id
                            );
                        in_thread.then_some((
                            f.record_id,
                            f.scope_id,
                            f.author_root,
                            f.hlc_ms,
                            f.hlc_logical,
                            a,
                        ))
                    })
                    .collect();
                thread_items.sort_by_key(|a| (a.3, a.4, a.0));
                let center = thread_items
                    .iter()
                    .position(|x| x.0 == pfact.record_id)
                    .unwrap_or(0);
                let radius = TRIBUNAL_CAUSAL_CONTEXT_RADIUS;
                let lo = center.saturating_sub(radius);
                let hi = (center + radius + 1).min(thread_items.len());
                raw_window = thread_items[lo..hi].to_vec();
            }
            _ => {
                let mut author_items: Vec<_> = guard
                    .rel
                    .attr_facts(ATTR_CONTENT_ANCHOR)
                    .into_iter()
                    .filter(|f| {
                        !f.is_tombstone
                            && (f.author_root == accused_root || f.record_id == pfact.record_id)
                    })
                    .filter_map(|f| {
                        let a = f.decode_value::<ContentAnchor>().ok()?;
                        Some((
                            f.record_id,
                            f.scope_id,
                            f.author_root,
                            f.hlc_ms,
                            f.hlc_logical,
                            a,
                        ))
                    })
                    .collect();
                author_items.sort_by_key(|a| (a.3, a.4, a.0));
                let center = author_items
                    .iter()
                    .position(|x| x.0 == pfact.record_id)
                    .unwrap_or(0);
                let radius = TRIBUNAL_CAUSAL_CONTEXT_RADIUS;
                let lo = center.saturating_sub(radius);
                let hi = (center + radius + 1).min(author_items.len());
                raw_window = author_items[lo..hi].to_vec();
            }
        }
    } else {
        let mut author_items: Vec<_> = guard
            .rel
            .attr_facts(ATTR_CONTENT_ANCHOR)
            .into_iter()
            .filter(|f| !f.is_tombstone && f.author_root == accused_root)
            .filter_map(|f| {
                let a = f.decode_value::<ContentAnchor>().ok()?;
                Some((
                    f.record_id,
                    f.scope_id,
                    f.author_root,
                    f.hlc_ms,
                    f.hlc_logical,
                    a,
                ))
            })
            .collect();
        author_items.sort_by_key(|a| (a.3, a.4, a.0));
        let take_n = (TRIBUNAL_CAUSAL_CONTEXT_RADIUS * 2) + 1;
        let start = author_items.len().saturating_sub(take_n);
        raw_window = author_items[start..].to_vec();
    }

    let effective_primary_eid = if primary_entity_id != [0u8; 32] {
        primary_entity_id
    } else {
        raw_window
            .last()
            .map_or_else(|| derive_tribunal_case_id(&accused_root, &[0u8; 32]), |x| x.0)
    };

    if !raw_window.iter().any(|x| x.0 == effective_primary_eid) {
        let max_before = TRIBUNAL_CAUSAL_CONTEXT_RADIUS * 2;
        if raw_window.len() > max_before {
            let drain_n = raw_window.len() - max_before;
            raw_window.drain(0..drain_n);
        }
        raw_window.push((
            effective_primary_eid,
            [0u8; 32],
            accused_root,
            spacetime_now_ms(guard),
            0,
            ContentAnchor {
                surface: ContentSurface::FeedPost {
                    ring: SCOPE_RING_FOAF,
                    reply_to: None,
                    group_id: None,
                    is_local_island: false,
                },
                body: String::new(),
                repost_of: None,
                quote_of: None,
                media: None,
                mentions: Vec::new(),
                external_id: None,
                pseudonym_seal_cbor: None,
                pseudonym_label: None,
            },
        ));
    }

    // Assign anonymized speaker roles (`Respondent`, `Participant A`, `Participant B`, ...)
    // and populate `handle_to_role` so every `@handle` mention in text is scrubbed!
    let mut speaker_roles: HashMap<[u8; 32], AnonymizedPartyRole> = HashMap::new();
    speaker_roles.insert(accused_root, AnonymizedPartyRole::Respondent);
    let mut next_participant_idx: u8 = 0;
    let mut handle_to_role: Vec<(String, AnonymizedPartyRole)> = Vec::new();

    let mut register_speaker = |rid: [u8; 32]| -> AnonymizedPartyRole {
        let role = *speaker_roles.entry(rid).or_insert_with(|| {
            let r = AnonymizedPartyRole::Participant(next_participant_idx);
            next_participant_idx = next_participant_idx.saturating_add(1);
            r
        });
        let proj = resolve_identity_projection(guard, mycblob, &rid);
        let bare = proj.handle.trim().trim_start_matches('@').to_string();
        if !bare.is_empty() && !handle_to_role.iter().any(|(h, _)| h.eq_ignore_ascii_case(&bare)) {
            handle_to_role.push((bare.clone(), role));
            if let Some(short_prefix) = bare.strip_suffix(".myc")
                && !short_prefix.is_empty()
            {
                handle_to_role.push((short_prefix.to_string(), role));
            }
        }
        role
    };
    let _ = register_speaker(accused_root);

    let mut candidates = Vec::with_capacity(raw_window.len());
    let mut primary_bao_root = [0u8; 32];
    let mut all_purge_targets: Vec<SilentPurgeTarget> = Vec::new();
    let mut running_fold = [0u8; 16];
    let mut prev_slot: Option<([u8; 32], u64, u32)> = None;

    for (eid, scope_id, author_root, hlc_ms, hlc_log, anchor) in raw_window {
        let speaker = register_speaker(author_root);
        for mref in &anchor.mentions {
            let _ = register_speaker(mref.target_root);
        }
        let parent_fold_16 = if let Some((p_eid, p_ms, p_log)) = prev_slot {
            derive_causal_parent_fold_16(&running_fold, &p_eid, p_ms, p_log)
        } else {
            [0u8; 16]
        };
        running_fold = parent_fold_16;
        prev_slot = Some((eid, hlc_ms, hlc_log));

        let (media_attachments, extra_bao_roots) =
            collect_media_attachments_for_anchor(mycblob, &anchor);
        if eid == effective_primary_eid {
            if let Some(first_br) = extra_bao_roots.first().copied() {
                primary_bao_root = first_br;
            }
            all_purge_targets.push(SilentPurgeTarget {
                entity_id: eid,
                bao_roots: extra_bao_roots,
            });
        }
        let is_flagged_contraband = resolve_entity_media_label(guard, &eid) == "withheld"
            || (eid == effective_primary_eid && category.is_named_2252a_or_trauma_channel());
        let auth_digest = if scope_id != [0u8; 32]
            && let Some(env) = guard.record_envelopes.get(&(scope_id, eid))
        {
            let mut h = blake3::Hasher::new_derive_key("mycelium-excerpt-auth-digest-v1");
            h.update(&eid);
            h.update(&author_root);
            h.update(&hlc_ms.to_le_bytes());
            h.update(&hlc_log.to_le_bytes());
            h.update(&env.auth_envelope_56);
            h.update(&env.wire_blake3);
            *h.finalize().as_bytes()
        } else {
            [0u8; 32]
        };
        let mut item = TribunalCandidateItem::new(
            eid,
            speaker,
            hlc_ms,
            hlc_log,
            parent_fold_16,
            anchor.body,
            auth_digest,
        );
        for att in media_attachments {
            item = item.with_media(att.bao_root, att.media_bytes_len, att.has_media_key);
        }
        if is_flagged_contraband {
            item = item.with_named_channel_flag(Some(category));
        }
        candidates.push(item);
    }

    let handle_refs: Vec<(&str, AnonymizedPartyRole)> = handle_to_role
        .iter()
        .map(|(s, r)| (s.as_str(), *r))
        .collect();
    let mut bundle = build_tribunal_evidence_bundle(
        case_id,
        effective_primary_eid,
        category,
        &candidates,
        &handle_refs,
        category.requires_doxxing_pii_mask(),
    )
    .expect("primary_entity_id is guaranteed present in non-empty raw_window")
    .with_account_level_target(is_account_level_target);
    for t in &all_purge_targets {
        if let Some(existing) = bundle
            .indictment_purge_targets
            .iter_mut()
            .find(|x| x.entity_id == t.entity_id)
        {
            for &br in &t.bao_roots {
                if !existing.bao_roots.contains(&br) {
                    existing.bao_roots.push(br);
                }
            }
        } else {
            bundle.indictment_purge_targets.push(t.clone());
        }
    }
    let final_targets = bundle.indictment_purge_targets.clone();
    (bundle, primary_bao_root, final_targets)
}

impl SovereignUiRuntime {
    async fn execute_account_block_inner(
        &self,
        target_rid: [u8; 32],
        raw_device_hint: Option<[u8; 32]>,
        bypass_cooldown_for_safety_report: bool,
        record_report_signal_ms: Option<u64>,
    ) -> Result<(u64, Vec<([u8; 32], Vec<RootId>)>), UiError> {
        let (lrid, now_ms, pids, new_edge, groups_to_rotate) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            if target_rid == lrid || target_rid == [0u8; 32] {
                return Err(UiError::InvalidIpcRequest("cannot block local account".into()));
            }
            let now_ms = spacetime_now_ms(&guard);
            let mut edge = get_self_peer_edge(&guard.rel, &target_rid);
            if !bypass_cooldown_for_safety_report
                && !edge.is_blocked()
                && !authorize_reblock_cooldown(now_ms, edge.unblocked_at_ms)
            {
                return Err(UiError::InvalidIpcRequest(format_reblock_cooldown_message(
                    now_ms,
                    edge.unblocked_at_ms,
                )));
            }
            let typed_rid = RootId::from_raw_bytes(target_rid);
            let mut pid_set: BTreeSet<[u8; 32]> = BTreeSet::from([target_rid]);
            if let Some(raw_d) = raw_device_hint {
                pid_set.insert(raw_d);
            }
            if let Some(p) = guard.presence.get(&typed_rid) {
                pid_set.insert(p.primary_device_id.into_bytes());
                pid_set.extend(p.device_ids.iter().map(|d| d.into_bytes()));
            }
            let pids: Vec<[u8; 32]> = pid_set.into_iter().collect();

            if let Some(sig_ms) = record_report_signal_ms {
                edge.last_report_signal_ms = edge.last_report_signal_ms.max(sig_ms);
            }
            edge.transition_to_blocked(now_ms, pids.iter().copied());

            // Rotate any explicit PQ TreeKEM group scopes owned/stewarded by local user where target_rid is active.
            let mut groups_to_rotate = Vec::new();
            for gf in guard.rel.attr_facts(ATTR_GROUP_ANCHOR) {
                if !gf.is_tombstone
                    && let Ok(ga) = gf.decode_value::<GroupAnchor>()
                {
                    let gid = gf.primary_entity;
                    let local_is_steward = ga.founder_root == lrid
                        || get_group_member_role(&guard.rel, &gid, &lrid)
                            .is_some_and(|r| r.is_steward_or_founder());
                    if local_is_steward && is_active_group_member(&guard.rel, &gid, &target_rid) {
                        let remaining: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                            .into_iter()
                            .map(|m| m.member_root)
                            .filter(|&r| r != target_rid)
                            .chain(std::iter::once(lrid))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .map(RootId::from_raw_bytes)
                            .collect();
                        groups_to_rotate.push((gid, remaining));
                    }
                }
            }
            (lrid, now_ms, pids, edge, groups_to_rotate)
        };

        // 1. Emit pairwise `ATTR_PAIR_NO_CONTACT { active: true }` BEFORE severing link so peer learns seal.
        let typed_lrid = RootId::from_raw_bytes(lrid);
        let typed_target = RootId::from_raw_bytes(target_rid);
        let pair_scope = ScopeId::pair(typed_lrid, typed_target);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_target])
            .await;
        let (min_r, max_r) = sorted_root_pair(lrid, target_rid);
        let pnc_wf = build_pair_no_contact_fact(&PairNoContactFacet {
            initiator_root: lrid,
            target_root: target_rid,
            active: true,
            updated_ms: now_ms,
        })?;
        let pnc_enc = encode_rel_wire_fact(&pnc_wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: EntityId::from_raw_bytes(derive_pair_no_contact_record_id(
                        &lrid,
                        &target_rid,
                    )),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(pnc_enc),
                    custody_targets: vec![typed_target],
                    extra_direct_peers: vec![typed_target],
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                false,
            )
            .await;

        // 2. Persist `SelfPeerEdge { blocked: true }` & update backend ContactPolicy + `PurgeDisposition::BlockRoot`.
        let edge_wf = build_self_peer_edge_fact(target_rid, &new_edge)?;
        self.put_self_fact(
            derive_self_peer_edge_record_id(&target_rid),
            edge_wf,
            false,
        )
        .await?;
        {
            let mut guard = self.social.lock().await;
            guard.presence.remove(&typed_target);
        }
        self.push_contact_policy(PersistMode::Batched).await;

        for &(gid, ref remaining) in &groups_to_rotate {
            let gscope = ScopeId::from_group_id(GroupId(gid), ScopeTier::ZERO);
            let _ = self
                .backend
                .ensure_explicit_ratchet_scope(gscope, remaining.clone(), vec![typed_target])
                .await;
        }

        let device_ids: Vec<DeviceId> = pids.into_iter().map(DeviceId::from_raw_bytes).collect();
        self.backend
            .disconnect_or_purge_peers_with_persist(
                &device_ids,
                PurgeDisposition::BlockRoot,
                PersistMode::Immediate,
            )
            .await;
        self.backend.flush_pending_persistence().await;
        Ok((now_ms, groups_to_rotate))
    }

    pub(super) async fn cmd_account_block(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let (target_rid, raw_dev) = {
            let guard = self.social.lock().await;
            resolve_target_root_from_payload(&guard, &payload)?
        };
        let (blocked_at_ms, _) = self
            .execute_account_block_inner(target_rid, raw_dev, false, None)
            .await?;
        let root_hex = hex::encode(target_rid);
        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "blockedRootId": root_hex, "isBlocked": true }),
        );
        Ok(json!({
            "ok": true,
            "rootId": root_hex,
            "isBlocked": true,
            "blockedAtMs": blocked_at_ms,
        }))
    }

    pub(super) async fn cmd_account_unblock(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let (lrid, target_rid, now_ms, prior_blocked_devices, updated_edge) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (target_rid, _) = resolve_target_root_from_payload(&guard, &payload)?;
            let now_ms = spacetime_now_ms(&guard);
            let mut edge = get_self_peer_edge(&guard.rel, &target_rid);
            let prior_devs = edge.transition_unblock(now_ms);
            (lrid, target_rid, now_ms, prior_devs, edge)
        };

        let edge_wf = build_self_peer_edge_fact(target_rid, &updated_edge)?;
        self.put_self_fact(
            derive_self_peer_edge_record_id(&target_rid),
            edge_wf,
            false,
        )
        .await?;
        let typed_target = RootId::from_raw_bytes(target_rid);
        self.backend.unblock_root(typed_target).await;
        for did in prior_blocked_devices {
            let d_as_root = RootId::from_raw_bytes(did);
            if d_as_root != typed_target {
                self.backend.unblock_root(d_as_root).await;
            }
        }
        self.push_contact_policy(PersistMode::Immediate).await;

        let typed_lrid = RootId::from_raw_bytes(lrid);
        let pair_scope = ScopeId::pair(typed_lrid, typed_target);
        self.ensure_det_scope(pair_scope, vec![typed_lrid, typed_target])
            .await;
        let (min_r, max_r) = sorted_root_pair(lrid, target_rid);
        let pnc_wf = build_pair_no_contact_fact(&PairNoContactFacet {
            initiator_root: lrid,
            target_root: target_rid,
            active: false,
            updated_ms: now_ms,
        })?;
        let pnc_enc = encode_rel_wire_fact(&pnc_wf)?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: pair_scope,
                    entity_id: EntityId::from_raw_bytes(derive_pair_no_contact_record_id(
                        &lrid,
                        &target_rid,
                    )),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Pair(min_r, max_r),
                    payload: OpaqueRecordPayload::from_vec(pnc_enc),
                    custody_targets: vec![typed_target],
                    extra_direct_peers: vec![typed_target],
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await;

        let rem_ms = remaining_reblock_cooldown_ms(now_ms, now_ms);
        let reblock_available_at_ms = now_ms.saturating_add(rem_ms);
        let root_hex = hex::encode(target_rid);
        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "unblockedRootId": root_hex, "isBlocked": false }),
        );
        Ok(json!({
            "ok": true,
            "rootId": root_hex,
            "isBlocked": false,
            "unblockedAtMs": now_ms,
            "reblockAvailableAtMs": reblock_available_at_ms,
        }))
    }

    pub(super) async fn cmd_context_note_add(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let post_id_raw = payload
            .get("postId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `postId`".into()))?;
        let body = payload
            .get("body")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("Context note body cannot be empty".into()))?
            .to_string();
        if body.chars().count() > 560 {
            return Err(UiError::InvalidIpcRequest(
                "Context note must be 560 characters or fewer".into(),
            ));
        }
        let source_url = payload
            .get("sourceUrl")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        let post_eid = derive_entity_id(post_id_raw);
        let (note_id, scope_id, policy, custody_targets, encoded, canonical_post_str) = {
            let guard = self.social.lock().await;
            enforce_commons_reach_unrestricted(&guard)?;
            let lrid = guard.identity.local_root_id.into_bytes();
            let now_ms = spacetime_now_ms(&guard);
            let (post_fact, post_anchor) = get_content_anchor(&guard.rel, &post_eid)
                .ok_or_else(|| UiError::InvalidIpcRequest("Target post not found".into()))?;
            let ContentSurface::FeedPost {
                group_id,
                is_local_island,
                ..
            } = post_anchor.surface
            else {
                return Err(UiError::InvalidIpcRequest(
                    "Context notes can only be added to feed posts".into(),
                ));
            };
            if is_local_island {
                return Err(UiError::InvalidIpcRequest(
                    "Context notes are not supported on ephemeral nearby posts".into(),
                ));
            }
            let (scope_id, policy, custody) = if let Some(gid) = group_id
                && is_active_group_member(&guard.rel, &gid, &lrid)
            {
                let targets: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect();
                (
                    ScopeId::from_group_id(GroupId(gid), ScopeTier::ZERO),
                    ScopePolicy::ExplicitRatchetMembers,
                    targets,
                )
            } else {
                let mut targets = all_connected_non_self_peer_roots(&guard);
                let author_rid = RootId::from_raw_bytes(post_fact.author_root);
                if post_fact.author_root != lrid && !targets.contains(&author_rid) {
                    targets.push(author_rid);
                }
                (
                    ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                    ScopePolicy::Contacts2HopFoaf,
                    targets,
                )
            };
            let note_id = derive_context_note_record_id(&post_eid, &lrid, now_ms);
            let note = ContextNoteFacet {
                post_id: post_eid,
                author_root: lrid,
                body,
                source_url,
                created_ms: now_ms,
            };
            let wf = build_context_note_fact(&note)?;
            (
                note_id,
                scope_id,
                policy,
                custody,
                encode_rel_wire_fact(&wf)?,
                content_id_str(&post_fact.record_id, &post_anchor),
            )
        };

        let is_ratchet_note = policy == ScopePolicy::ExplicitRatchetMembers;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id,
                    entity_id: EntityId::from_raw_bytes(note_id),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: if is_ratchet_note {
                        custody_targets.clone()
                    } else {
                        Vec::new()
                    },
                    extra_direct_peers: custody_targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        let (bridged, proposed) = {
            let guard = self.social.lock().await;
            evaluate_post_context_notes_json(&guard, &post_eid)
        };
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({ "postId": canonical_post_str }),
        );
        Ok(json!({
            "ok": true,
            "noteId": hex::encode(note_id),
            "postId": canonical_post_str,
            "contextNote": bridged,
            "proposedContextNotes": proposed,
        }))
    }

    pub(super) async fn cmd_context_note_rate(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let note_id = parse_bao_root_hex(
            payload
                .get("noteId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `noteId`".into()))?,
        )?;
        let rating_raw = payload
            .get("rating")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `rating`".into()))?;
        let (rating_code, _) = parse_community_note_rating(rating_raw)?;

        let (rating_eid, post_eid, scope_id, policy, custody_targets, encoded, canonical_post_str) =
        {
            let guard = self.social.lock().await;
            enforce_commons_reach_unrestricted(&guard)?;
            let lrid = guard.identity.local_root_id.into_bytes();
            let note_fact = guard
                .rel
                .attr_facts(ATTR_CONTEXT_NOTE)
                .into_iter()
                .find(|f| !f.is_tombstone && f.record_id == note_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("Context note not found".into()))?;
            let note = note_fact
                .decode_value::<ContextNoteFacet>()
                .map_err(|_| UiError::InvalidIpcRequest("Invalid context note tuple".into()))?;
            let post_eid = note.post_id;
            let post_opt = get_content_anchor(&guard.rel, &post_eid);
            let group_id_opt = post_opt.as_ref().and_then(|(_, a)| match a.surface {
                ContentSurface::FeedPost { group_id, .. } => group_id,
                _ => None,
            });
            let (scope_id, policy, custody) = if let Some(gid) = group_id_opt
                && is_active_group_member(&guard.rel, &gid, &lrid)
            {
                let targets: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect();
                (
                    ScopeId::from_group_id(GroupId(gid), ScopeTier::ZERO),
                    ScopePolicy::ExplicitRatchetMembers,
                    targets,
                )
            } else {
                let mut targets = all_connected_non_self_peer_roots(&guard);
                for r in [
                    note.author_root,
                    post_opt.as_ref().map_or([0u8; 32], |(pf, _)| pf.author_root),
                ] {
                    if r != [0u8; 32] && r != lrid {
                        let tr = RootId::from_raw_bytes(r);
                        if !targets.contains(&tr) {
                            targets.push(tr);
                        }
                    }
                }
                (
                    ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                    ScopePolicy::Contacts2HopFoaf,
                    targets,
                )
            };
            let rating_eid = derive_context_note_rating_record_id(&note_id, &lrid);
            let rf = ContextNoteRatingFacet {
                note_id,
                post_id: post_eid,
                rater_root: lrid,
                rating_code,
            };
            let wf = build_context_note_rating_fact(&rf)?;
            let post_str = resolve_content_id_str(&guard.rel, &post_eid);
            (
                rating_eid,
                post_eid,
                scope_id,
                policy,
                custody,
                encode_rel_wire_fact(&wf)?,
                post_str,
            )
        };

        let is_ratchet_rating = policy == ScopePolicy::ExplicitRatchetMembers;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id,
                    entity_id: EntityId::from_raw_bytes(rating_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: if is_ratchet_rating {
                        custody_targets.clone()
                    } else {
                        Vec::new()
                    },
                    extra_direct_peers: custody_targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        let (bridged, proposed) = {
            let guard = self.social.lock().await;
            evaluate_post_context_notes_json(&guard, &post_eid)
        };
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({ "postId": canonical_post_str }),
        );
        Ok(json!({
            "ok": true,
            "noteId": hex::encode(note_id),
            "postId": canonical_post_str,
            "rating": rating_code_as_str(rating_code),
            "contextNote": bridged,
            "proposedContextNotes": proposed,
        }))
    }

    pub(super) async fn cmd_content_report_submit(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let category_raw = payload
            .get("category")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `category`".into()))?;
        let (is_non_punitive_self_harm, cat_opt) = parse_report_category_slug(category_raw)?;

        // Track B non-punitive self-harm crisis support card: zero block, zero ban, zero dossier.
        if is_non_punitive_self_harm {
            return Ok(json!({
                "ok": true,
                "track": "B",
                "crisisSupport": true,
                "supportPhone": "988",
                "supportMessage": "Free, confidential support is available 24/7 — call or text 988.",
            }));
        }

        let category = cat_opt.expect("non-crisis report category must resolve");
        let track = category.track();
        let target_kind = payload
            .get("targetKind")
            .and_then(Value::as_str)
            .unwrap_or("post")
            .trim()
            .to_string();
        let entity_id_opt: Option<[u8; 32]> = payload
            .get("entityId")
            .or_else(|| payload.get("postId"))
            .or_else(|| payload.get("messageId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(derive_entity_id);
        let explicit_actor_opt: Option<[u8; 32]> = payload
            .get("actorRootId")
            .or_else(|| payload.get("rootId"))
            .or_else(|| payload.get("peerId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| parse_bao_root_hex(s).ok());

        // Track C1: `explicit_media` -> commit `ATTR_MEDIA_LABEL("mature")`, zero block!
        if category == ReportCategoryCode::ExplicitAdultMedia {
            let target_eid = entity_id_opt.ok_or_else(|| {
                UiError::InvalidIpcRequest("missing `entityId` for explicit media label".into())
            })?;
            let (label_rec_id, scope_id, policy, custody_targets, encoded) = {
                let guard = self.social.lock().await;
                let lrid = guard.identity.local_root_id.into_bytes();
                let (_, target_anchor) = get_content_anchor(&guard.rel, &target_eid)
                    .ok_or_else(|| UiError::InvalidIpcRequest("Reported content not found".into()))?;
                let group_id_opt = match target_anchor.surface {
                    ContentSurface::FeedPost { group_id, .. } => group_id,
                    ContentSurface::ChatMsg {
                        channel_kind: ChannelKind::Group(gid),
                        ..
                    } if get_group_anchor(&guard.rel, &gid).is_some() => Some(gid),
                    _ => None,
                };
                let (scope_id, policy, custody) = if let Some(gid) = group_id_opt
                    && is_active_group_member(&guard.rel, &gid, &lrid)
                {
                    let targets: Vec<RootId> = get_active_group_members(&guard.rel, &gid)
                        .into_iter()
                        .map(|m| m.member_root)
                        .filter(|&r| r != lrid)
                        .map(RootId::from_raw_bytes)
                        .collect();
                    (
                        ScopeId::from_group_id(GroupId(gid), ScopeTier::ZERO),
                        ScopePolicy::ExplicitRatchetMembers,
                        targets,
                    )
                } else {
                    (
                        ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                        ScopePolicy::Contacts2HopFoaf,
                        all_connected_non_self_peer_roots(&guard),
                    )
                };
                let label_rec_id = derive_media_label_record_id(&target_eid, &lrid);
                let wf = build_media_label_fact(&MediaLabelFacet {
                    target_entity_id: target_eid,
                    reporter_root: lrid,
                    label: "mature".into(),
                })?;
                (
                    label_rec_id,
                    scope_id,
                    policy,
                    custody,
                    encode_rel_wire_fact(&wf)?,
                )
            };
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id,
                        entity_id: EntityId::from_raw_bytes(label_rec_id),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy,
                        payload: OpaqueRecordPayload::from_vec(encoded),
                        custody_targets: custody_targets.clone(),
                        extra_direct_peers: custody_targets,
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Immediate,
                    false,
                )
                .await?;
            emit_wrapped(
                &self.events_tx,
                "feed_updated",
                json!({ "entityId": hex::encode(target_eid), "mediaLabel": "mature" }),
            );
            return Ok(json!({
                "ok": true,
                "track": "C",
                "category": "explicit_media",
                "entityId": hex::encode(target_eid),
                "mediaLabel": "mature",
                "blocked": false,
            }));
        }

        // Resolve accused author root for Track C2 (`spam`), Track A, Track B, and Track D.
        let bypass_cooldown = authorize_safety_report_cooldown_bypass_kernel(category.code());
        let (lrid, accused_root, target_eid) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let now_ms = spacetime_now_ms(&guard);
            let from_entity_author = match entity_id_opt {
                Some(eid) => {
                    let (fact, _) = get_content_anchor(&guard.rel, &eid).ok_or_else(|| {
                        UiError::InvalidIpcRequest("Reported content not found".into())
                    })?;
                    Some(fact.author_root)
                }
                None => None,
            };
            let resolved_explicit = explicit_actor_opt.map(|r| resolve_id_to_root(&guard, &r));
            if let (Some(exp_actor), Some(entity_author)) = (resolved_explicit, from_entity_author)
                && exp_actor != entity_author
            {
                return Err(UiError::InvalidIpcRequest(
                    "Reported content author does not match target account".into(),
                ));
            }
            let accused = from_entity_author.or(resolved_explicit).ok_or_else(|| {
                UiError::InvalidIpcRequest(
                    "missing `actorRootId` or resolvable `entityId` author".into(),
                )
            })?;
            if accused == lrid {
                return Err(UiError::InvalidIpcRequest(
                    "cannot submit punitive report against local account".into(),
                ));
            }
            if category != ReportCategoryCode::SpamBotFlood {
                let edge = get_self_peer_edge(&guard.rel, &accused);
                if !bypass_cooldown
                    && !edge.is_blocked()
                    && !authorize_reblock_cooldown(now_ms, edge.unblocked_at_ms)
                {
                    return Err(UiError::InvalidIpcRequest(format_reblock_cooldown_message(
                        now_ms,
                        edge.unblocked_at_ms,
                    )));
                }
            }
            (lrid, accused, entity_id_opt.unwrap_or([0u8; 32]))
        };

        // Track C2: `spam` -> attenuate closeness conductance (`ATTR_SELF_PEER_CLOSENESS`) + mute author, zero block!
        if category == ReportCategoryCode::SpamBotFlood {
            let (updated_edge, updated_closeness) = {
                let guard = self.social.lock().await;
                let now_s = spacetime_now_s(&guard);
                let mut edge = get_self_peer_edge(&guard.rel, &accused_root);
                let attenuated_q16 = edge.closeness_q16 / 4;
                edge.closeness_q16 = attenuated_q16;
                edge.closeness_updated_s = now_s;
                edge.muted = true;
                (
                    edge,
                    SelfPeerClosenessFacet {
                        closeness_q16: attenuated_q16,
                        closeness_updated_s: now_s,
                    },
                )
            };
            let cwf = build_self_peer_closeness_fact(accused_root, &updated_closeness)?;
            self.put_self_fact(
                derive_self_peer_closeness_record_id(&accused_root),
                cwf,
                false,
            )
            .await?;
            let wf = build_self_peer_edge_fact(accused_root, &updated_edge)?;
            self.put_self_fact(
                derive_self_peer_edge_record_id(&accused_root),
                wf,
                true,
            )
            .await?;
            return Ok(json!({
                "ok": true,
                "track": "C",
                "category": "spam",
                "actorRootId": hex::encode(accused_root),
                "muted": true,
                "blocked": false,
            }));
        }

        // Serialize punitive report signal emission & dossier opening across concurrent submissions
        // so concurrent reports against distinct entities of the same `accused_root` cannot race
        // past the max-1-open-tribunal check or the 48h pair-report cooldown (`SM-23`).
        let _report_submit_guard = self.report_submit_mutex.lock().await;

        // Tracks A, B, D: build § 2252A-compliant zero-media `TribunalEvidenceBundle`,
        // optional franked § 2258A ESP envelope spooled strictly to local encrypted vault (Track A),
        // local CAS contraband purge (Track A), gossip Suite-`0x03`-signed `ATTR_REPORT_SIGNAL`
        // (strictly excluding `accused_root`!), check `>= 3` `G_blind` independent-cluster tribunal trigger, and block!
        let is_account_level_target = target_eid == [0u8; 32];
        let effective_target_eid = if !is_account_level_target {
            target_eid
        } else {
            derive_account_report_target_id(&accused_root, category.code())
        };
        let case_id = derive_tribunal_case_id(&accused_root, &effective_target_eid);
        let esp_ek = self.statutory_esp_kem_ek();
        let (
            bundle,
            franked_esp_opt,
            local_track_a_bao_roots,
            local_track_a_cids,
            sig_rec_id,
            sig_encoded,
            foaf_scope,
            gossip_targets,
            emit_report_signal,
            signal_now_ms,
            prev_last_report_signal_ms,
        ) = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let now_ms = spacetime_now_ms(&guard);
            let prev_last_sig_ms = get_self_peer_edge(&guard.rel, &accused_root).last_report_signal_ms;
            let (emit_signal, _) = authorize_pair_report_submission_and_tribunal_open_kernel(
                category.code(),
                now_ms,
                prev_last_sig_ms,
                true,
                false,
                false,
            );
            let (bundle, primary_bao_root, purge_targets) = build_report_evidence_bundle_locked(
                &guard,
                mycblob,
                case_id,
                accused_root,
                effective_target_eid,
                is_account_level_target,
                category,
            );

            let mut local_bao_roots = Vec::new();
            let mut local_cids = Vec::new();
            let franked_esp: Option<FrankedEspReportEnvelope> =
                if track == ReportTrack::TrackAStatutoryContraband {
                    for t in &purge_targets {
                        for &br in &t.bao_roots {
                            if br != [0u8; 32] && !local_bao_roots.contains(&br) {
                                local_bao_roots.push(br);
                            }
                        }
                    }
                    if target_eid != [0u8; 32] {
                        for f in guard.rel.entity_facts(&target_eid) {
                            for e in &f.edges {
                                if e.kind == EDGE_MEDIA_CID && e.target != [0u8; 32] {
                                    local_cids.push(e.target);
                                }
                            }
                        }
                    }
                    let mut meta_cbor = Vec::new();
                    let _ = ciborium::into_writer(
                        &json!({
                            "category": report_category_slug(category),
                            "reportedAtMs": now_ms,
                            "targetKind": target_kind,
                        }),
                        &mut meta_cbor,
                    );
                    Some(
                        seal_franked_esp_report(
                            &esp_ek,
                            EspReportTrack::StatutoryContraband,
                            &bundle.primary_entity_id,
                            &primary_bao_root,
                            &accused_root,
                            &meta_cbor,
                        )
                        .map_err(|e| {
                            UiError::InvalidIpcRequest(format!("ESP franking seal failed: {e}"))
                        })?,
                    )
                } else {
                    None
                };

            let sig_rec_id = derive_report_signal_record_id(
                &accused_root,
                &bundle.primary_entity_id,
                category.code(),
                &lrid,
            );
            let local_blind_vertex = derive_blind_vertex_from_sk(guard.identity.suite03_sk.as_bytes());
            let direct_contacts = all_known_direct_contacts_for_local(&guard);
            let reporter_blind_neighbors = collect_blind_neighbors_for_local_in_rel(
                &guard.rel,
                lrid,
                local_blind_vertex,
                &direct_contacts,
                Some(accused_root),
            );
            let purge_entity_ids: Vec<[u8; 32]> =
                purge_targets.iter().map(|t| t.entity_id).collect();
            let sig = ReportSignalFacet {
                report_id: sig_rec_id,
                category_code: category.code(),
                track_code: track.code(),
                target_kind,
                target_entity_id: bundle.primary_entity_id,
                accused_root,
                reporter_root: lrid,
                provenance_cluster_id: provenance_cluster_id_for_root(&guard, &lrid),
                reporter_blind_vertex: local_blind_vertex,
                reporter_blind_neighbors,
                discovery_preview: Some(bundle.to_juror_discovery_view()),
                purge_entity_ids,
                created_ms: now_ms,
                reporter_sig_vk: Vec::new(),
                report_sig: Vec::new(),
            }
            .sign(
                guard.identity.suite03_vk.as_bytes().to_vec(),
                guard.identity.suite03_sk.as_bytes(),
            )?;
            let sig_wf = build_report_signal_fact(&sig)?;
            let mut targets = all_connected_non_self_peer_roots(&guard);
            let typed_accused = RootId::from_raw_bytes(accused_root);
            targets.retain(|r| *r != typed_accused);
            (
                bundle,
                franked_esp,
                local_bao_roots,
                local_cids,
                sig_rec_id,
                encode_rel_wire_fact(&sig_wf)?,
                ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                targets,
                emit_signal,
                now_ms,
                prev_last_sig_ms,
            )
        };

        // Track A: spool `FrankedEspReportEnvelope` strictly to local encrypted vault `"esp_2258a_outbox_v1"`,
        // mark `ATTR_SELF_PURGED_ENTITY` locally (`SelfOnly`), and zeroize local CAS!
        if let Some(ref env) = franked_esp_opt {
            let _persist_guard = self.persist_mutex.lock().await;
            let ns = StateNamespace::try_from_str(ESP_2258A_OUTBOX_NAMESPACE)?;
            let mut outbox: Vec<FrankedEspReportEnvelope> = self
                .backend
                .load_app_state(&ns)
                .await?
                .and_then(|raw| ciborium::from_reader(raw.as_bytes()).ok())
                .unwrap_or_default();
            outbox.push(env.clone());
            let mut enc = Vec::new();
            ciborium::into_writer(&outbox, &mut enc).map_err(|e| {
                UiError::InvalidIpcRequest(format!("ESP outbox encode failed: {e}"))
            })?;
            self.backend
                .save_app_state(&ns, &AppStatePlaintext::from_vec(enc))
                .await?;
        }
        if track == ReportTrack::TrackAStatutoryContraband {
            if bundle.primary_entity_id != [0u8; 32] {
                if let Ok(mut pf) = self.social.lock().await.purged_filter.write() {
                    pf.purged_entities.insert(bundle.primary_entity_id);
                }
                let pwf = build_self_purged_entity_fact(
                    bundle.primary_entity_id,
                    &SelfPurgedEntity { purged: true },
                )?;
                let _ = self
                    .put_self_fact(
                        derive_self_purged_entity_record_id(&bundle.primary_entity_id),
                        pwf,
                        false,
                    )
                    .await;
            }
            for cid_b in &local_track_a_cids {
                let _ = self.backend.blob_streamer().delete_cas_blob(cid_b);
            }
            if !local_track_a_bao_roots.is_empty() {
                let _ = self
                    .backend
                    .blob_streamer()
                    .silent_purge_bao_roots(&local_track_a_bao_roots);
            }
        }

        // Publish `ATTR_REPORT_SIGNAL` ONLY when 48h per-`(reporter, accused)` pair anti-bombing cooldown permits!
        if emit_report_signal {
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id: foaf_scope,
                        entity_id: EntityId::from_raw_bytes(sig_rec_id),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy: ScopePolicy::Contacts2HopFoaf,
                        payload: OpaqueRecordPayload::from_vec(sig_encoded),
                        custody_targets: Vec::new(),
                        extra_direct_peers: gossip_targets.clone(),
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Immediate,
                    false,
                )
                .await?;
        }

        // Check whether accumulated eligible signed signals for `(accused_root, primary_entity_id)` satisfy:
        // 1) Verus-verified epistemic bundle admissibility (`is_epistemically_admissible_for_civilian_tribunal`),
        // 2) Single concurrent open tribunal per `accused_root`,
        // 3) 48h pair-report cooldown (`emit_report_signal`),
        // 4) `qualifies_blind_independent_reports` across non-burned-out reporters (`standing >= 32_768`) in `g_excl = G_blind \ {V(accused)}`.
        let case_scope_bytes = blake3::derive_key(TRIBUNAL_CASE_SCOPE_CONTEXT, &case_id);
        let maybe_dossier_to_publish = if !emit_report_signal {
            None
        } else {
            let guard = self.social.lock().await;
            let finalized_cases = collect_finalized_indictment_case_ids_in_rel(&guard.rel);
            let case_already_concluded =
                !project_dossier_status_in_rel(&guard.rel, &case_id, Some(&finalized_cases))
                    .is_open();
            let has_existing_open_tribunal_for_accused = case_already_concluded
                || guard
                    .rel
                    .attr_facts(ATTR_TRIBUNAL_DOSSIER)
                    .into_iter()
                    .filter(|f| !f.is_tombstone)
                    .filter_map(|f| f.decode_value::<TribunalDossierFacet>().ok())
                    .any(|d| {
                        d.accused_root == accused_root
                            && project_dossier_status_in_rel(
                                &guard.rel,
                                &d.case_id,
                                Some(&finalized_cases),
                            )
                            .is_open()
                    });
            let bundle_admissible = bundle.is_epistemically_admissible_for_civilian_tribunal();
            if has_existing_open_tribunal_for_accused || !bundle_admissible {
                None
            } else {
                let mut signals: Vec<ReportSignalFacet> = guard
                    .rel
                    .entity_attr_facts(&accused_root, ATTR_REPORT_SIGNAL)
                    .into_iter()
                    .filter(|f| !f.is_tombstone)
                    .filter_map(|f| f.decode_value::<ReportSignalFacet>().ok())
                    .filter(|s| {
                        s.target_entity_id == bundle.primary_entity_id
                            && s.verify_signature()
                            && is_reporter_eligible_for_tribunal_trigger_kernel(
                                reporter_standing_for_root(&guard, &s.reporter_root),
                            )
                    })
                    .collect();
                signals.sort_by(|a, b| {
                    a.created_ms
                        .cmp(&b.created_ms)
                        .then_with(|| a.reporter_root.cmp(&b.reporter_root))
                });

                let (g_excl, _) = build_observed_blind_graph(&guard, Some(accused_root));
                let (_, root_to_blind_full) = build_observed_blind_graph(&guard, None);
                let mut prior_reporters: Vec<[u8; 32]> = Vec::new();
                let mut reporter_blind_vertices: Vec<[u8; 16]> = Vec::new();
                let mut trigger_proofs: Vec<SignedReportTriggerProof> = Vec::new();
                let mut cat_hist: BTreeMap<u8, u32> = BTreeMap::new();
                for s in &signals {
                    *cat_hist.entry(s.category_code).or_insert(0) += 1;
                    if !prior_reporters.contains(&s.reporter_root) {
                        prior_reporters.push(s.reporter_root);
                        reporter_blind_vertices.push(s.reporter_blind_vertex);
                        trigger_proofs.push(s.to_trigger_proof());
                    }
                }

                let eligible_clusters_ok =
                    qualifies_blind_independent_reports(&trigger_proofs, &g_excl);
                let (_, open_tribunal) =
                    authorize_pair_report_submission_and_tribunal_open_kernel(
                        category.code(),
                        signal_now_ms,
                        prev_last_report_signal_ms,
                        has_existing_open_tribunal_for_accused,
                        bundle_admissible,
                        eligible_clusters_ok,
                    );
                if open_tribunal {
                    let (drafted_jurors, draft_tickets) = draft_eligible_jurors_locked(
                        &guard,
                        case_id,
                        0,
                        SPRT_INITIAL_PANEL_SIZE as usize,
                        accused_root,
                        &prior_reporters,
                        &reporter_blind_vertices,
                        &[],
                    );
                    let panel_target = (drafted_jurors.len() as u8).max(SPRT_INITIAL_PANEL_SIZE);
                    let accused_bv = root_to_blind_full
                        .get(&accused_root)
                        .copied()
                        .unwrap_or([0u8; 16]);
                    let dossier = TribunalDossierFacet::from_evidence_bundle(
                        accused_root,
                        cat_hist.into_iter().collect(),
                        prior_reporters,
                        trigger_proofs,
                        &bundle,
                        drafted_jurors.clone(),
                        draft_tickets,
                        0,
                        panel_target.min(SPRT_INITIAL_PANEL_SIZE),
                        spacetime_now_ms(&guard),
                    )
                    .with_accused_blind_vertex(accused_bv);
                    let dwf = build_tribunal_dossier_fact(lrid, &dossier)?;
                    let mut d_targets = gossip_targets.clone();
                    let typed_accused = RootId::from_raw_bytes(accused_root);
                    if !d_targets.contains(&typed_accused) {
                        d_targets.push(typed_accused);
                    }
                    for &jr in &drafted_jurors {
                        let tjr = RootId::from_raw_bytes(jr);
                        if !d_targets.contains(&tjr) {
                            d_targets.push(tjr);
                        }
                    }
                    let d_writers: Vec<RootId> = drafted_jurors
                        .iter()
                        .copied()
                        .chain(std::iter::once(lrid))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .map(RootId::from_raw_bytes)
                        .collect();
                    Some((encode_rel_wire_fact(&dwf)?, d_targets, d_writers))
                } else {
                    None
                }
            }
        };

        let tribunal_triggered = maybe_dossier_to_publish.is_some();
        if let Some((dossier_enc, d_targets, d_writers)) = maybe_dossier_to_publish {
            let case_scope = ScopeId::from_raw_bytes(case_scope_bytes);
            self.ensure_det_scope(case_scope, d_writers).await;
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id: case_scope,
                        entity_id: EntityId::from_raw_bytes(case_id),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Genesis,
                        policy: ScopePolicy::Contacts2HopFoaf,
                        payload: OpaqueRecordPayload::from_vec(dossier_enc),
                        custody_targets: Vec::new(),
                        extra_direct_peers: d_targets,
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Immediate,
                    false,
                )
                .await?;
        }

        // Finally, apply implicit local Rung-4 Block against `accused_root` (cooldown bypass strictly Track A!).
        let _ = self
            .execute_account_block_inner(
                accused_root,
                explicit_actor_opt,
                bypass_cooldown,
                emit_report_signal.then_some(signal_now_ms),
            )
            .await?;
        let indep_clusters = {
            let guard = self.social.lock().await;
            let (g_blind, _) = build_observed_blind_graph(&guard, Some(accused_root));
            let mut sigs: Vec<ReportSignalFacet> = guard
                .rel
                .entity_attr_facts(&accused_root, ATTR_REPORT_SIGNAL)
                .into_iter()
                .filter(|f| !f.is_tombstone)
                .filter_map(|f| f.decode_value::<ReportSignalFacet>().ok())
                .filter(|s| {
                    s.target_entity_id == bundle.primary_entity_id && s.verify_signature()
                })
                .collect();
            sigs.sort_by(|a, b| {
                a.created_ms
                    .cmp(&b.created_ms)
                    .then_with(|| a.reporter_root.cmp(&b.reporter_root))
            });
            let proofs: Vec<SignedReportTriggerProof> =
                sigs.iter().map(ReportSignalFacet::to_trigger_proof).collect();
            count_blind_independent_report_clusters(&proofs, &g_blind)
        };

        emit_wrapped(
            &self.events_tx,
            "contacts_changed",
            json!({ "blockedRootId": hex::encode(accused_root), "isBlocked": true }),
        );
        Ok(json!({
            "ok": true,
            "track": report_track_letter(track),
            "category": report_category_slug(category),
            "blocked": true,
            "caseId": hex::encode(case_id),
            "tribunalTriggered": tribunal_triggered,
            "pairCooldownActive": !emit_report_signal,
            "independentClusterCount": indep_clusters,
            "frankedEspSealed": franked_esp_opt.is_some(),
            "egressMediaBytes": 0,
            "hasBlobMediaKey": false,
        }))
    }

    pub(super) async fn cmd_review_opt_in_set(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let enabled = payload
            .get("enabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing boolean `enabled`".into()))?;

        let (prefs_wf, roll_eid, roll_enc, foaf_scope, targets, standing_pct) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let now_ms = spacetime_now_ms(&guard);
            let mut prefs = get_self_prefs(&guard.rel);
            prefs.civic_review_opted_in = enabled;
            if prefs.civic_evaluator_standing.is_none() {
                prefs.civic_evaluator_standing = Some(CivicEvaluatorStanding::default());
            }
            let st_q16 = prefs
                .civic_evaluator_standing
                .map_or(DEFAULT_CIVIC_STANDING_Q16, |s| s.standing_q16);
            let kp = derive_local_juror_ecvrf_keypair(&guard);
            let existing_roll = guard
                .rel
                .first_entity_attr_fact(&lrid, ATTR_CIVIC_JUROR_ROLL)
                .filter(|f| !f.is_tombstone)
                .and_then(|f| f.decode_value::<CivicJurorRollFacet>().ok());
            let vrf_pk = existing_roll.as_ref().map_or(*kp.public_key(), |r| r.vrf_pk);
            let registered_ms = existing_roll.as_ref().map_or(now_ms, |r| r.registered_ms);
            let local_blind_vertex =
                derive_blind_vertex_from_sk(guard.identity.suite03_sk.as_bytes());
            let direct_contacts = all_known_direct_contacts_for_local(&guard);
            let blind_neighbor_vertices = collect_blind_neighbors_for_local_in_rel(
                &guard.rel,
                lrid,
                local_blind_vertex,
                &direct_contacts,
                None,
            );
            let roll = CivicJurorRollFacet {
                juror_root: lrid,
                opted_in: enabled,
                vrf_pk,
                standing_q16: st_q16,
                cluster_id: provenance_cluster_id_for_root(&guard, &lrid),
                blind_vertex: local_blind_vertex,
                blind_neighbor_vertices,
                registered_ms,
                updated_ms: now_ms,
                juror_sig_vk: Vec::new(),
                roll_sig: Vec::new(),
            }
            .sign(
                guard.identity.suite03_vk.as_bytes().to_vec(),
                guard.identity.suite03_sk.as_bytes(),
            )?;
            let roll_wf = build_civic_juror_roll_fact(&roll)?;
            (
                build_self_prefs_fact(&prefs)?,
                derive_civic_juror_roll_record_id(&lrid),
                encode_rel_wire_fact(&roll_wf)?,
                ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                all_connected_non_self_peer_roots(&guard),
                evaluator_standing_pct(st_q16),
            )
        };

        self.put_self_fact(derive_self_prefs_record_id(), prefs_wf, true)
            .await?;
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: foaf_scope,
                    entity_id: EntityId::from_raw_bytes(roll_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Contacts2HopFoaf,
                    payload: OpaqueRecordPayload::from_vec(roll_enc),
                    custody_targets: Vec::new(),
                    extra_direct_peers: targets,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        self.reconcile_open_tribunal_panels().await;

        Ok(json!({
            "ok": true,
            "reviewOptedIn": enabled,
            "evaluatorStandingPct": standing_pct,
        }))
    }

    pub(crate) async fn reconcile_open_tribunal_panels(&self) {
        let _ = top_up_and_reconcile_open_tribunal_panels_with(&self.backend, &self.social).await;
    }

    pub(super) async fn cmd_tribunal_inbox_list(&self, _payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        self.reconcile_open_tribunal_panels().await;
        let guard = self.social.lock().await;
        let (review_opted_in, standing_pct, discovery_notices, pending_ballots) =
            collect_tribunal_inbox_views(&guard);
        Ok(json!({
            "ok": true,
            "reviewOptedIn": review_opted_in,
            "evaluatorStandingPct": standing_pct,
            "discoveryNotices": discovery_notices,
            "pendingBallots": pending_ballots,
        }))
    }

    pub(super) async fn cmd_tribunal_vote_commit(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let case_id = parse_bao_root_hex(
            payload
                .get("caseId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `caseId`".into()))?,
        )?;
        let phase = payload
            .get("phase")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                UiError::InvalidIpcRequest(
                    "Missing review stage (1 for fact review or 2 for restriction vote)".into(),
                )
            })?;
        if phase != 1 && phase != 2 {
            return Err(UiError::InvalidIpcRequest(
                "Review stage must be 1 (fact review) or 2 (restriction vote)".into(),
            ));
        }

        let (
            dossier,
            ballot_eid,
            ballot_enc,
            foaf_scope,
            gossip_targets,
            choice_code,
        ) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let now_ms = spacetime_now_ms(&guard);
            let prefs = get_self_prefs(&guard.rel);
            if !prefs.civic_review_opted_in {
                return Err(UiError::InvalidIpcRequest(
                    "Enable community review in Settings before voting.".into(),
                ));
            }
            if !project_dossier_status_in_rel(&guard.rel, &case_id, None).is_open() {
                return Err(UiError::InvalidIpcRequest(
                    "This community review has already concluded".into(),
                ));
            }
            let dossier_fact = guard
                .rel
                .first_entity_attr_fact(&case_id, ATTR_TRIBUNAL_DOSSIER)
                .filter(|f| !f.is_tombstone)
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest("Community review case not found".into())
                })?;
            let dossier = dossier_fact
                .decode_value::<TribunalDossierFacet>()
                .map_err(|_| {
                    UiError::InvalidIpcRequest("Invalid community review record".into())
                })?;
            if !dossier.drafted_jurors.contains(&lrid) {
                return Err(UiError::InvalidIpcRequest(
                    "Local account is not a drafted reviewer for this community review".into(),
                ));
            }

            let ballot_eid = derive_tribunal_ballot_record_id(&case_id, &lrid);
            let existing_ballot: Option<TribunalBallotFacet> = guard
                .rel
                .entity_attr_facts(&case_id, ATTR_TRIBUNAL_BALLOT)
                .into_iter()
                .find(|bf| !bf.is_tombstone && bf.record_id == ballot_eid)
                .and_then(|bf| bf.decode_value::<TribunalBallotFacet>().ok());

            let ca_standing_q16 = prefs
                .civic_evaluator_standing
                .map_or(DEFAULT_CIVIC_STANDING_Q16, |s| s.standing_q16);
            let cluster_id = provenance_cluster_id_for_root(&guard, &lrid);
            let kp = derive_local_juror_ecvrf_keypair(&guard);
            let embedded_roll: CivicJurorRollFacet = match guard
                .rel
                .first_entity_attr_fact(&lrid, ATTR_CIVIC_JUROR_ROLL)
                .filter(|f| !f.is_tombstone)
                .and_then(|f| f.decode_value::<CivicJurorRollFacet>().ok())
                .filter(|r| r.opted_in && r.verify_signature())
            {
                Some(r) if r.standing_q16 == ca_standing_q16 && r.cluster_id == cluster_id => r,
                Some(r) => {
                    let local_bv =
                        derive_blind_vertex_from_sk(guard.identity.suite03_sk.as_bytes());
                    let direct = all_known_direct_contacts_for_local(&guard);
                    let blind_nbs = collect_blind_neighbors_for_local_in_rel(
                        &guard.rel, lrid, local_bv, &direct, None,
                    );
                    CivicJurorRollFacet {
                        juror_root: lrid,
                        opted_in: true,
                        vrf_pk: r.vrf_pk,
                        standing_q16: ca_standing_q16,
                        cluster_id,
                        blind_vertex: r.blind_vertex,
                        blind_neighbor_vertices: if blind_nbs.is_empty() {
                            r.blind_neighbor_vertices
                        } else {
                            blind_nbs
                        },
                        registered_ms: r.registered_ms,
                        updated_ms: now_ms,
                        juror_sig_vk: Vec::new(),
                        roll_sig: Vec::new(),
                    }
                    .sign(
                        guard.identity.suite03_vk.as_bytes().to_vec(),
                        guard.identity.suite03_sk.as_bytes(),
                    )?
                }
                None => {
                    let local_bv =
                        derive_blind_vertex_from_sk(guard.identity.suite03_sk.as_bytes());
                    let direct = all_known_direct_contacts_for_local(&guard);
                    let blind_nbs = collect_blind_neighbors_for_local_in_rel(
                        &guard.rel, lrid, local_bv, &direct, None,
                    );
                    CivicJurorRollFacet {
                        juror_root: lrid,
                        opted_in: true,
                        vrf_pk: *kp.public_key(),
                        standing_q16: ca_standing_q16,
                        cluster_id,
                        blind_vertex: local_bv,
                        blind_neighbor_vertices: blind_nbs,
                        registered_ms: now_ms,
                        updated_ms: now_ms,
                        juror_sig_vk: Vec::new(),
                        roll_sig: Vec::new(),
                    }
                    .sign(
                        guard.identity.suite03_vk.as_bytes().to_vec(),
                        guard.identity.suite03_sk.as_bytes(),
                    )?
                }
            };

            let ballot = if phase == 1 {
                let choice_raw = payload
                    .get("choice")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        UiError::InvalidIpcRequest("Missing fact review vote choice".into())
                    })?;
                let (choice_code, _) = parse_ballot_choice(choice_raw)?;
                if let Some(ref prev) = existing_ballot
                    && !authorize_tribunal_ballot_progression_kernel(
                        true,
                        prev.phase1_choice_code,
                        prev.phase2_sentence.is_some(),
                        prev.committed_ms,
                        choice_code,
                        false,
                        now_ms,
                    )
                {
                    return Err(UiError::InvalidIpcRequest(
                        "Fact review vote is locked and cannot be changed.".into(),
                    ));
                }
                let draft_ticket = match dossier
                    .draft_tickets
                    .iter()
                    .find(|t| t.juror_vrf_pk == embedded_roll.vrf_pk)
                    .cloned()
                {
                    Some(t) => t,
                    None => prove_juror_draft_ticket(&kp, &case_id, dossier.panel_round)
                        .map_err(|e| {
                            UiError::InvalidIpcRequest(format!("review ticket failed: {e}"))
                        })?,
                };
                TribunalBallotFacet {
                    case_id,
                    juror_root: lrid,
                    cluster_id,
                    ca_standing_q16,
                    phase1_choice_code: choice_code,
                    phase2_sentence: None,
                    draft_ticket,
                    discovery_view_digest: dossier.discovery_view.canonical_digest(),
                    juror_roll: Some(embedded_roll),
                    committed_ms: now_ms,
                    juror_sig_vk: Vec::new(),
                    ballot_sig: Vec::new(),
                }
                .sign(
                    guard.identity.suite03_vk.as_bytes().to_vec(),
                    guard.identity.suite03_sk.as_bytes(),
                )?
            } else {
                let prev = existing_ballot.ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "Submit your fact review vote before setting a restriction".into(),
                    )
                })?;
                if prev.phase1_choice_code != BALLOT_CHOICE_INDICT {
                    return Err(UiError::InvalidIpcRequest(
                        "Restrictions can only be set after voting that a violation occurred"
                            .into(),
                    ));
                }
                if prev.phase2_sentence.is_some()
                    || !authorize_tribunal_ballot_progression_kernel(
                        true,
                        prev.phase1_choice_code,
                        prev.phase2_sentence.is_some(),
                        prev.committed_ms,
                        BALLOT_CHOICE_INDICT,
                        true,
                        prev.committed_ms,
                    )
                {
                    return Err(UiError::InvalidIpcRequest(
                        "Restriction vote is locked and cannot be changed.".into(),
                    ));
                }
                let is_permanent = payload
                    .get("isPermanent")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let min_hours = payload
                    .get("minDurationHours")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let max_hours = payload
                    .get("maxDurationHours")
                    .and_then(Value::as_u64)
                    .unwrap_or(min_hours);
                if !is_permanent && min_hours > max_hours {
                    return Err(UiError::InvalidIpcRequest(
                        "`minDurationHours` cannot exceed `maxDurationHours`".into(),
                    ));
                }
                let reach_code = payload
                    .get("reachTier")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| UiError::InvalidIpcRequest("missing `reachTier` (1..=3)".into()))?;
                let reach_tier = parse_reach_tier(u8::try_from(reach_code).unwrap_or(0))?;
                let min_log_q16 = if is_permanent && min_hours == 0 {
                    LOG_DURATION_ETERNITY_Q16
                } else {
                    hours_to_log_duration_q16(min_hours, false)
                };
                let max_log_q16 = hours_to_log_duration_q16(max_hours, is_permanent);
                let sentence = TribunalSentenceVote {
                    min_duration_hours: min_hours,
                    max_duration_hours: max_hours,
                    min_log_duration_q16: min_log_q16,
                    max_log_duration_q16: max_log_q16.max(min_log_q16),
                    is_permanent,
                    reach_tier: reach_tier.code(),
                };
                if !sentence.is_coherent() {
                    return Err(UiError::InvalidIpcRequest(
                        "Incoherent restriction duration interval".into(),
                    ));
                }
                TribunalBallotFacet {
                    case_id,
                    juror_root: lrid,
                    cluster_id: prev.cluster_id,
                    ca_standing_q16: prev.ca_standing_q16,
                    phase1_choice_code: BALLOT_CHOICE_INDICT,
                    phase2_sentence: Some(sentence),
                    draft_ticket: prev.draft_ticket,
                    discovery_view_digest: if prev.discovery_view_digest != [0u8; 32] {
                        prev.discovery_view_digest
                    } else {
                        dossier.discovery_view.canonical_digest()
                    },
                    juror_roll: prev.juror_roll.or(Some(embedded_roll)),
                    committed_ms: prev.committed_ms,
                    juror_sig_vk: Vec::new(),
                    ballot_sig: Vec::new(),
                }
                .sign(
                    guard.identity.suite03_vk.as_bytes().to_vec(),
                    guard.identity.suite03_sk.as_bytes(),
                )?
            };

            let choice_code = ballot.phase1_choice_code;
            let bwf = build_tribunal_ballot_fact(&ballot)?;
            let mut targets = all_connected_non_self_peer_roots(&guard);
            for &jr in &dossier.drafted_jurors {
                if jr != lrid {
                    let tjr = RootId::from_raw_bytes(jr);
                    if !targets.contains(&tjr) {
                        targets.push(tjr);
                    }
                }
            }
            let t_acc = RootId::from_raw_bytes(dossier.accused_root);
            if dossier.accused_root != lrid && !targets.contains(&t_acc) {
                targets.push(t_acc);
            }
            (
                dossier,
                ballot_eid,
                encode_rel_wire_fact(&bwf)?,
                ScopeId::from_raw_bytes(SpacetimeScope::feed(&lrid, SCOPE_RING_FOAF)),
                targets,
                choice_code,
            )
        };

        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: foaf_scope,
                    entity_id: EntityId::from_raw_bytes(ballot_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Contacts2HopFoaf,
                    payload: OpaqueRecordPayload::from_vec(ballot_enc),
                    custody_targets: Vec::new(),
                    extra_direct_peers: gossip_targets.clone(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        // Phase 1 `indict` immediately unlocks `priorSummary` for Phase 2 sentencing!
        if phase == 1 && choice_code == BALLOT_CHOICE_INDICT {
            let prior_dto = {
                let guard = self.social.lock().await;
                build_prior_indictment_summary_for_accused(
                    &guard,
                    dossier.accused_root,
                    Some(case_id),
                )
                .1
            };
            return Ok(json!({
                "ok": true,
                "caseId": hex::encode(case_id),
                "phase": 1,
                "phase1Locked": true,
                "myPhase1Choice": "indict",
                "requiresPhase2": true,
                "priorSummary": prior_dto,
                "verdict": "pending_phase2",
            }));
        }

        if let Some(resolved_json) =
            maybe_resolve_tribunal_case_with(&self.backend, &self.social, case_id, phase, false)
                .await?
        {
            return Ok(resolved_json);
        }
        let (votes_cast, target) = {
            let guard = self.social.lock().await;
            let mut ballots: Vec<[u8; 32]> = guard
                .rel
                .entity_attr_facts(&case_id, ATTR_TRIBUNAL_BALLOT)
                .into_iter()
                .filter(|bf| !bf.is_tombstone)
                .filter_map(|bf| bf.decode_value::<TribunalBallotFacet>().ok())
                .filter(|b| dossier.drafted_jurors.contains(&b.juror_root))
                .map(|b| b.juror_root)
                .collect();
            ballots.sort();
            ballots.dedup();
            let target_votes = (dossier.panel_target_size as usize)
                .min(dossier.drafted_jurors.len())
                .max(1);
            (ballots.len(), target_votes)
        };
        Ok(json!({
            "ok": true,
            "caseId": hex::encode(case_id),
            "phase": phase,
            "phase1Locked": true,
            "myPhase1Choice": ballot_choice_as_str(choice_code),
            "requiresPhase2": false,
            "verdict": "pending_panel",
            "votesCast": votes_cast,
            "panelTargetSize": target,
        }))
    }
}
