// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure Factorized-6NF Blind Bridging Tribunal Panel Drafting, `G_blind` Social-Distance BFS,
//! Symmetric Sortition Ranking, Under-Filled Dossier Top-Up Planning, and Sequential Wald SPRT
//! (`J_0 = 7 -> J_1 = 15 -> J_2 = 23`) / Bifurcated Sentence Evaluation
//! (`mycelium-ui::domain::tribunal_panel`).
//!
//! Strictly pure Frontend domain logic (`domain::tribunal_panel -> domain::{social_schema, tribunal_schema}`),
//! keeping `runtime.rs` thin and completely decoupled from backend transport mechanics.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashMap};

use mycelium_caps::CapGrant;
use mycelium_crypto::{
    EcvrfKeypair, JurorDraftTicket, PeerId, TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS,
    prove_juror_draft_ticket, verify_juror_draft_ticket,
};
use mycelium_data::SpacetimeScope;
use mycelium_data::relational::{RelWireFact, SpacetimeRelStore};
use mycelium_trust::{
    CivicEvaluatorStanding, DEFAULT_CIVIC_STANDING_Q16, DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    DEFAULT_SPRT_BOUND_A_Q16, DEFAULT_SPRT_BOUND_B_Q16, IndictmentCert, JurorSentenceBallot,
    LOG_DURATION_1_DAY_Q16, ReachTier, SPRT_INITIAL_PANEL_SIZE, SPRT_MAX_PANEL_SIZE,
    SprtJurorBallot, SprtVerdict, TAU_TRUSTED_Q32, TribunalVoteChoice,
    effective_prior_strike_count, evaluate_wald_sprt_panel, score_panel_correlated_agreement,
    solve_adaptive_sentence,
};

use super::social_schema::*;
use super::tribunal_schema::*;
use super::visibility::SCOPE_RING_FOAF;
use crate::error::UiError;
use crate::verified_kernels::{INTRO_STATUS_ACCEPTED, authorize_tribunal_panel_expansion_kernel};

pub use super::tribunal_schema::TRIBUNAL_CASE_SCOPE_CONTEXT;

#[must_use]
pub fn build_voucher_chain_from_rel(
    rel: &SpacetimeRelStore,
    accused_root: [u8; 32],
) -> Vec<[u8; 32]> {
    let mut known_vks: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    for f in rel.attr_facts(ATTR_CIVIC_JUROR_ROLL) {
        if !f.is_tombstone
            && let Ok(roll) = f.decode_value::<CivicJurorRollFacet>()
            && !roll.juror_sig_vk.is_empty()
            && *blake3::hash(&roll.juror_sig_vk).as_bytes() == roll.juror_root
        {
            known_vks.entry(roll.juror_root).or_insert(roll.juror_sig_vk);
        }
    }
    for f in rel.attr_facts(ATTR_REPORT_SIGNAL) {
        if !f.is_tombstone
            && let Ok(sig) = f.decode_value::<ReportSignalFacet>()
            && !sig.reporter_sig_vk.is_empty()
            && *blake3::hash(&sig.reporter_sig_vk).as_bytes() == sig.reporter_root
        {
            known_vks
                .entry(sig.reporter_root)
                .or_insert(sig.reporter_sig_vk);
        }
    }
    for f in rel.attr_facts(ATTR_EVENT_ANCHOR) {
        if !f.is_tombstone
            && let Ok(ev) = f.decode_value::<EventAnchor>()
        {
            for (rid, vk) in ev.signer_certs {
                if !vk.is_empty() && *blake3::hash(&vk).as_bytes() == rid {
                    known_vks.entry(rid).or_insert(vk);
                }
            }
        }
    }

    let mut parent_map: BTreeMap<[u8; 32], ((u8, u64, u32, [u8; 32]), [u8; 32])> = BTreeMap::new();
    let mut record_candidate_parent =
        |child: [u8; 32], rank: (u8, u64, u32, [u8; 32]), parent: [u8; 32]| {
            if parent == [0u8; 32] || parent == child {
                return;
            }
            match parent_map.get_mut(&child) {
                Some(slot) => {
                    if rank < slot.0 {
                        *slot = (rank, parent);
                    }
                }
                None => {
                    parent_map.insert(child, (rank, parent));
                }
            }
        };
    for (rid, edge) in all_self_peer_edges(rel) {
        if let Some(ib) = edge.introduced_by_root {
            record_candidate_parent(rid, (0, 0, 0, ib), ib);
        }
    }
    for f in rel.attr_facts(ATTR_INTRODUCTION) {
        if !f.is_tombstone
            && let Ok(intro) = f.decode_value::<IntroductionFacet>()
            && intro.introducer_root != [0u8; 32]
        {
            let authentic_intro = f.author_root == intro.introducer_root
                || (intro.status_code == INTRO_STATUS_ACCEPTED
                    && (f.author_root == intro.party_a_root
                        || f.author_root == intro.party_b_root));
            if authentic_intro {
                let rank = (1, f.hlc_ms, f.hlc_logical, intro.introducer_root);
                record_candidate_parent(intro.party_a_root, rank, intro.introducer_root);
                record_candidate_parent(intro.party_b_root, rank, intro.introducer_root);
            }
        }
    }
    for f in rel.attr_facts(ATTR_GROUP_MEMBER) {
        if !f.is_tombstone
            && let Ok(gm) = f.decode_value::<GroupMemberFacet>()
            && gm.vouched_by_root != [0u8; 32]
            && gm.vouched_by_root != gm.member_root
        {
            let v = gm.vouched_by_root;
            let authentic_voucher = f.author_root == v
                || (!gm.cap_grant_cbor.is_empty()
                    && ciborium::from_reader::<CapGrant, _>(gm.cap_grant_cbor.as_slice())
                        .ok()
                        .is_some_and(|grant| {
                            grant.issuer_id == v
                                && grant.grantee_id == gm.member_root
                                && known_vks
                                    .get(&v)
                                    .is_some_and(|vk| grant.verify_signature(vk).is_ok())
                        }));
            if authentic_voucher {
                let rank = (2, f.hlc_ms, f.hlc_logical, v);
                record_candidate_parent(gm.member_root, rank, v);
            }
        }
    }
    let mut chain = Vec::new();
    let mut cur = accused_root;
    for _ in 0..3 {
        let Some(&(_, v)) = parent_map.get(&cur) else {
            break;
        };
        if v == [0u8; 32] || v == accused_root || chain.contains(&v) {
            break;
        }
        chain.push(v);
        cur = v;
    }
    chain
}

#[must_use]
pub fn derive_juror_ecvrf_keypair_from_sk(suite03_sk: &[u8]) -> EcvrfKeypair {
    let seed = blake3::derive_key("mycelium-juror-ecvrf-master-seed-v1", suite03_sk);
    EcvrfKeypair::from_device_master_seed(&seed)
}

/// Symmetric deterministic candidate sortition rank computed identically on every node
/// from `(vrf_pk, case_id, panel_round)`.
#[must_use]
pub fn candidate_sortition_rank_u64(
    vrf_pk: &[u8; 32],
    case_id: &[u8; 32],
    panel_round: u8,
) -> u64 {
    let mut h = blake3::Hasher::new_derive_key("mycelium-juror-sortition-rank-v1");
    h.update(vrf_pk);
    h.update(case_id);
    h.update(&[panel_round.min(2)]);
    let d = h.finalize();
    let b = d.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Collects sorted deduplicated 16-byte blinded neighbor vertices `V(n)` for `local_root_id`'s
/// 1-hop contacts, strictly excluding `excluded_root` and `V(excluded_root)` (`G \ {V(accused)}`).
#[must_use]
pub fn collect_blind_neighbors_for_local_in_rel(
    rel: &SpacetimeRelStore,
    local_root_id: [u8; 32],
    local_blind_vertex: [u8; 16],
    local_direct_contacts: &[[u8; 32]],
    excluded_root: Option<[u8; 32]>,
) -> Vec<[u8; 16]> {
    let excluded_blind = excluded_root.and_then(|ex| lookup_peer_blind_vertex_in_rel(rel, &ex));
    let mut out = BTreeSet::new();
    for &c in local_direct_contacts {
        if c == [0u8; 32] || c == local_root_id || excluded_root == Some(c) {
            continue;
        }
        if let Some(bv) = lookup_peer_blind_vertex_in_rel(rel, &c)
            && bv != [0u8; 16]
            && bv != local_blind_vertex
            && excluded_blind != Some(bv)
        {
            out.insert(bv);
        }
    }
    out.into_iter().collect()
}

/// Builds the privacy-preserving blinded social graph `G_blind` (`[u8; 16]` vertices) alongside
/// the locally known `RootId -> [u8; 16]` index from 1-hop `ATTR_PEER_BLIND_VERTEX`,
/// `ATTR_REPORT_SIGNAL`, and `ATTR_CIVIC_JUROR_ROLL` tuples, optionally excluding `excluded_root`.
#[must_use]
pub fn build_observed_blind_graph_from_rel(
    rel: &SpacetimeRelStore,
    local_root_id: [u8; 32],
    local_blind_vertex: [u8; 16],
    local_direct_contacts: &[[u8; 32]],
    contact_active_edges: &[([u8; 32], Vec<[u8; 32]>)],
    excluded_root: Option<[u8; 32]>,
) -> (
    HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    HashMap<[u8; 32], [u8; 16]>,
) {
    let mut root_to_blind: HashMap<[u8; 32], [u8; 16]> = HashMap::new();
    if local_root_id != [0u8; 32] && local_blind_vertex != [0u8; 16] {
        root_to_blind.insert(local_root_id, local_blind_vertex);
    }
    for f in rel.attr_facts(ATTR_PEER_BLIND_VERTEX) {
        if !f.is_tombstone
            && let Ok(pbv) = f.decode_value::<PeerBlindVertexFacet>()
            && pbv.owner_root != [0u8; 32]
            && pbv.blind_vertex != [0u8; 16]
        {
            root_to_blind.insert(pbv.owner_root, pbv.blind_vertex);
        }
    }
    for f in rel.attr_facts(ATTR_CIVIC_JUROR_ROLL) {
        if !f.is_tombstone
            && let Ok(roll) = f.decode_value::<CivicJurorRollFacet>()
            && roll.juror_root != [0u8; 32]
            && roll.blind_vertex != [0u8; 16]
        {
            root_to_blind
                .entry(roll.juror_root)
                .or_insert(roll.blind_vertex);
        }
    }
    for f in rel.attr_facts(ATTR_REPORT_SIGNAL) {
        if !f.is_tombstone
            && let Ok(sig) = f.decode_value::<ReportSignalFacet>()
            && sig.reporter_root != [0u8; 32]
            && sig.reporter_blind_vertex != [0u8; 16]
        {
            root_to_blind
                .entry(sig.reporter_root)
                .or_insert(sig.reporter_blind_vertex);
        }
    }

    let excluded_blind = excluded_root.and_then(|ex| root_to_blind.get(&ex).copied());
    let mut adj: HashMap<[u8; 16], BTreeSet<[u8; 16]>> = HashMap::new();

    for f in rel.attr_facts(ATTR_REPORT_SIGNAL) {
        if !f.is_tombstone
            && let Ok(sig) = f.decode_value::<ReportSignalFacet>()
            && excluded_root != Some(sig.reporter_root)
        {
            for &nb in &sig.reporter_blind_neighbors {
                insert_blind_edge(&mut adj, sig.reporter_blind_vertex, nb, excluded_blind);
            }
        }
    }
    for f in rel.attr_facts(ATTR_CIVIC_JUROR_ROLL) {
        if !f.is_tombstone
            && let Ok(roll) = f.decode_value::<CivicJurorRollFacet>()
            && excluded_root != Some(roll.juror_root)
        {
            for &nb in &roll.blind_neighbor_vertices {
                insert_blind_edge(&mut adj, roll.blind_vertex, nb, excluded_blind);
            }
        }
    }

    let mut add_known_root_edge = |a: [u8; 32], b: [u8; 32]| {
        if excluded_root.is_some_and(|ex| a == ex || b == ex) {
            return;
        }
        if let (Some(&va), Some(&vb)) = (root_to_blind.get(&a), root_to_blind.get(&b)) {
            insert_blind_edge(&mut adj, va, vb, excluded_blind);
        }
    };
    for &c in local_direct_contacts {
        add_known_root_edge(local_root_id, c);
    }
    for (r, edges) in contact_active_edges {
        for &c in edges {
            add_known_root_edge(*r, c);
        }
    }
    for (rid, edge) in all_self_peer_edges(rel) {
        if let Some(intro_by) = edge.introduced_by_root {
            add_known_root_edge(rid, intro_by);
        }
    }
    for f in rel.attr_facts(ATTR_INTRODUCTION) {
        if !f.is_tombstone
            && let Ok(intro) = f.decode_value::<IntroductionFacet>()
        {
            add_known_root_edge(intro.introducer_root, intro.party_a_root);
            add_known_root_edge(intro.introducer_root, intro.party_b_root);
            if intro.status_code == INTRO_STATUS_ACCEPTED {
                add_known_root_edge(intro.party_a_root, intro.party_b_root);
            }
        }
    }

    (adj, root_to_blind)
}

/// Drafts ECVRF-eligible civic jurors (`d >= 4` in `G_blind` from all reporters and known accused
/// blind vertex, opted-in, Suite-`0x03`-verified roll) up to `target_size` (`7`, `15`, or `23`)
/// using symmetric sortition ranking across all nodes.
pub fn draft_eligible_jurors_from_rel<F>(
    rel: &SpacetimeRelStore,
    g_blind: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    root_to_blind: &HashMap<[u8; 32], [u8; 16]>,
    local_root_id: [u8; 32],
    suite03_vk: &[u8],
    suite03_sk: &[u8],
    local_direct_contacts: &[[u8; 32]],
    now_ms: u64,
    case_id: [u8; 32],
    panel_round: u8,
    target_size: usize,
    accused_root: [u8; 32],
    reporter_roots: &[[u8; 32]],
    reporter_blind_vertices: &[[u8; 16]],
    existing_jurors: &[[u8; 32]],
    is_restricted: F,
) -> (Vec<[u8; 32]>, Vec<JurorDraftTicket>)
where
    F: Fn(&[u8; 32]) -> bool,
{
    let mut drafted: Vec<[u8; 32]> = existing_jurors.to_vec();
    let mut tickets: Vec<JurorDraftTicket> = Vec::new();
    let clamped_round = panel_round.min(2);

    let mut candidates: BTreeMap<[u8; 32], CivicJurorRollFacet> = BTreeMap::new();
    for f in rel.attr_facts(ATTR_CIVIC_JUROR_ROLL) {
        if !f.is_tombstone
            && let Ok(roll) = f.decode_value::<CivicJurorRollFacet>()
            && roll.opted_in
            && roll.verify_signature()
        {
            candidates.insert(roll.juror_root, roll);
        }
    }
    let local_prefs = get_self_prefs(rel);
    if local_prefs.civic_review_opted_in && !candidates.contains_key(&local_root_id) {
        let kp = derive_juror_ecvrf_keypair_from_sk(suite03_sk);
        let st_q16 = local_prefs
            .civic_evaluator_standing
            .map_or(DEFAULT_CIVIC_STANDING_Q16, |s| s.standing_q16);
        let local_bv = derive_blind_vertex_from_sk(suite03_sk);
        let local_nbs = collect_blind_neighbors_for_local_in_rel(
            rel,
            local_root_id,
            local_bv,
            local_direct_contacts,
            None,
        );
        if let Ok(signed_local) = (CivicJurorRollFacet {
            juror_root: local_root_id,
            opted_in: true,
            vrf_pk: *kp.public_key(),
            standing_q16: st_q16,
            cluster_id: local_root_id,
            blind_vertex: local_bv,
            blind_neighbor_vertices: local_nbs,
            registered_ms: now_ms,
            updated_ms: now_ms,
            juror_sig_vk: Vec::new(),
            roll_sig: Vec::new(),
        })
        .sign(suite03_vk.to_vec(), suite03_sk)
        {
            candidates.insert(local_root_id, signed_local);
        }
    }

    let accused_bv_opt = root_to_blind.get(&accused_root).copied();
    let mut rep_bvs: Vec<[u8; 16]> = reporter_blind_vertices
        .iter()
        .copied()
        .filter(|v| *v != [0u8; 16])
        .collect();
    for &rep_r in reporter_roots {
        if let Some(&bv) = root_to_blind.get(&rep_r)
            && bv != [0u8; 16]
            && !rep_bvs.contains(&bv)
        {
            rep_bvs.push(bv);
        }
    }

    let mut scored_candidates: Vec<(u64, [u8; 32], Option<JurorDraftTicket>)> = Vec::new();
    for (j_root, roll) in candidates {
        if j_root == accused_root
            || reporter_roots.contains(&j_root)
            || drafted.contains(&j_root)
            || is_restricted(&j_root)
        {
            continue;
        }
        let dist_accused = accused_bv_opt
            .map_or(u8::MAX, |abv| bfs_blind_distance(g_blind, roll.blind_vertex, abv, 4));
        let min_dist_reporters = rep_bvs
            .iter()
            .map(|&rbv| bfs_blind_distance(g_blind, roll.blind_vertex, rbv, 4))
            .min()
            .unwrap_or(u8::MAX);
        let min_social_dist = dist_accused.min(min_dist_reporters);
        if min_social_dist < TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS {
            continue;
        }

        // Symmetric sortition rank across ALL nodes!
        let sort_key = candidate_sortition_rank_u64(&roll.vrf_pk, &case_id, clamped_round);
        let mut ticket_opt = None;
        if j_root == local_root_id {
            let kp = derive_juror_ecvrf_keypair_from_sk(suite03_sk);
            if let Ok(t) = prove_juror_draft_ticket(&kp, &case_id, clamped_round)
                && verify_juror_draft_ticket(
                    &t,
                    min_social_dist,
                    u64::from(TAU_TRUSTED_Q32),
                    u64::from(TAU_TRUSTED_Q32),
                    u64::MAX,
                )
                .is_ok()
            {
                ticket_opt = Some(t);
            } else {
                continue;
            }
        }
        scored_candidates.push((sort_key, j_root, ticket_opt));
    }

    scored_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, j_root, ticket_opt) in scored_candidates {
        if drafted.len() >= target_size {
            break;
        }
        drafted.push(j_root);
        if let Some(t) = ticket_opt {
            tickets.push(t);
        }
    }
    (drafted, tickets)
}

#[must_use]
pub fn has_indict_quorum_for_case_in_rel(
    rel: &SpacetimeRelStore,
    dossier: &TribunalDossierFacet,
) -> bool {
    if rel.attr_facts(ATTR_INDICTMENT_CERT).into_iter().any(|f| {
        !f.is_tombstone
            && f.decode_value::<IndictmentCertFacet>()
                .is_ok_and(|ic| ic.cert.case_id == dossier.case_id)
    }) {
        return true;
    }
    let expected_dv = dossier.discovery_view.canonical_digest();
    let mut ballots: Vec<TribunalBallotFacet> = rel
        .entity_attr_facts(&dossier.case_id, ATTR_TRIBUNAL_BALLOT)
        .into_iter()
        .filter(|bf| !bf.is_tombstone)
        .filter_map(|bf| bf.decode_value::<TribunalBallotFacet>().ok())
        .filter(|b| {
            dossier.drafted_jurors.contains(&b.juror_root)
                && b.verify_signature()
                && (b.phase1_choice_code != BALLOT_CHOICE_INDICT
                    || b.discovery_view_digest == expected_dv)
        })
        .collect();
    ballots.sort_by_key(|b| b.juror_root);
    ballots.dedup_by_key(|b| b.juror_root);
    let sprt_in: Vec<SprtJurorBallot> = ballots
        .iter()
        .filter_map(|b| {
            Some(SprtJurorBallot {
                juror_id: b.juror_root,
                cluster_id: b.cluster_id,
                ca_standing_q16: b.ca_standing_q16,
                choice: ballot_choice_from_code(b.phase1_choice_code)?,
            })
        })
        .collect();
    evaluate_wald_sprt_panel(
        &sprt_in,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    )
    .verdict
        == SprtVerdict::Indict
}

pub fn purge_stale_report_signals_for_case_in_rel(
    rel: &mut SpacetimeRelStore,
    case_id: [u8; 32],
    tomb_ms: u64,
) -> Vec<([u8; 32], [u8; 32])> {
    let stale: Vec<([u8; 32], [u8; 32], [u8; 32], u64)> = rel
        .attr_facts(ATTR_REPORT_SIGNAL)
        .into_iter()
        .filter(|f| !f.is_tombstone)
        .filter_map(|f| {
            let sig = f.decode_value::<ReportSignalFacet>().ok()?;
            (derive_tribunal_case_id(&sig.accused_root, &sig.target_entity_id) == case_id)
                .then_some((f.scope_id, f.record_id, f.author_root, f.hlc_ms))
        })
        .collect();
    let mut purged = Vec::with_capacity(stale.len());
    for (s_id, r_id, author, prev_ms) in stale {
        let _ = rel.apply_record_with_authority(
            s_id,
            r_id,
            author,
            tomb_ms.max(prev_ms).saturating_add(1),
            0,
            true,
            0,
            None,
            true,
            &[],
        );
        purged.push((s_id, r_id));
    }
    purged
}

pub struct TribunalPanelTopUpItem {
    pub case_scope_bytes: [u8; 32],
    pub case_id: [u8; 32],
    pub dossier_enc: Vec<u8>,
    pub target_roots: Vec<[u8; 32]>,
    pub writer_roots: Vec<[u8; 32]>,
}

pub fn plan_underfilled_tribunal_top_ups<F>(
    rel: &SpacetimeRelStore,
    g_blind: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    root_to_blind: &HashMap<[u8; 32], [u8; 16]>,
    local_root_id: [u8; 32],
    suite03_vk: &[u8],
    suite03_sk: &[u8],
    local_direct_contacts: &[[u8; 32]],
    base_targets: &[[u8; 32]],
    now_ms: u64,
    is_restricted: F,
) -> Vec<TribunalPanelTopUpItem>
where
    F: Fn(&[u8; 32]) -> bool,
{
    let dossiers = rel.attr_facts(ATTR_TRIBUNAL_DOSSIER);
    if dossiers.is_empty() {
        return Vec::new();
    }
    let finalized_cases = collect_finalized_indictment_case_ids_in_rel(rel);
    let mut out = Vec::new();
    for df in dossiers {
        if df.is_tombstone || df.author_root != local_root_id {
            continue;
        }
        let Ok(mut dossier) = df.decode_value::<TribunalDossierFacet>() else {
            continue;
        };
        let case_scope_bytes = if df.scope_id != [0u8; 32] {
            df.scope_id
        } else {
            blake3::derive_key(TRIBUNAL_CASE_SCOPE_CONTEXT, &dossier.case_id)
        };
        if !project_dossier_status_in_rel(rel, &dossier.case_id, Some(&finalized_cases)).is_open()
            || dossier.drafted_jurors.len() >= usize::from(dossier.panel_target_size)
        {
            continue;
        }
        let rep_bvs: Vec<[u8; 16]> = dossier
            .trigger_reports
            .iter()
            .map(|r| r.reporter_blind_vertex)
            .collect();
        let (new_drafted, new_tickets) = draft_eligible_jurors_from_rel(
            rel,
            g_blind,
            root_to_blind,
            local_root_id,
            suite03_vk,
            suite03_sk,
            local_direct_contacts,
            now_ms,
            dossier.case_id,
            dossier.panel_round,
            usize::from(dossier.panel_target_size),
            dossier.accused_root,
            &dossier.reporter_roots,
            &rep_bvs,
            &dossier.drafted_jurors,
            &is_restricted,
        );
        if new_drafted.len() > dossier.drafted_jurors.len() {
            if dossier.accused_blind_vertex == [0u8; 16]
                && let Some(&abv) = root_to_blind.get(&dossier.accused_root)
            {
                dossier.accused_blind_vertex = abv;
            }
            dossier.drafted_jurors = new_drafted;
            for t in new_tickets {
                if !dossier.draft_tickets.contains(&t) {
                    dossier.draft_tickets.push(t);
                }
            }
            let Ok(dwf) = build_tribunal_dossier_fact(local_root_id, &dossier) else {
                continue;
            };
            let Ok(dossier_enc) = encode_rel_wire_fact(&dwf) else {
                continue;
            };
            let mut target_roots = base_targets.to_vec();
            for &jr in dossier
                .drafted_jurors
                .iter()
                .chain(dossier.reporter_roots.iter())
                .chain(std::iter::once(&dossier.accused_root))
            {
                if jr != local_root_id && jr != [0u8; 32] && !target_roots.contains(&jr) {
                    target_roots.push(jr);
                }
            }
            let writer_roots: Vec<[u8; 32]> = dossier
                .drafted_jurors
                .iter()
                .copied()
                .chain(std::iter::once(local_root_id))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            out.push(TribunalPanelTopUpItem {
                case_scope_bytes,
                case_id: dossier.case_id,
                dossier_enc,
                target_roots,
                writer_roots,
            });
        }
    }
    out
}

pub enum TribunalResolutionPlan {
    Wait,
    ExpandPanel {
        case_scope_bytes: [u8; 32],
        case_id: [u8; 32],
        next_round: u8,
        next_target_size: u8,
        dossier_enc: Vec<u8>,
        dossier_writers: Vec<[u8; 32]>,
        target_roots: Vec<[u8; 32]>,
    },
    Exonerate {
        prefs_wf: Option<RelWireFact>,
        dossier_scope_bytes: [u8; 32],
        dossier_writers: Vec<[u8; 32]>,
        target_roots: Vec<[u8; 32]>,
    },
    Indict {
        prefs_wf: Option<RelWireFact>,
        cert_eid: [u8; 32],
        cert_enc: Vec<u8>,
        reach_tier: u8,
        is_perm: bool,
        exp_ms: u64,
        log_dur_q16: u32,
        foaf_scope_bytes: [u8; 32],
        target_roots: Vec<[u8; 32]>,
    },
}

pub fn plan_tribunal_case_resolution_from_rel<F>(
    rel: &SpacetimeRelStore,
    g_blind: &HashMap<[u8; 16], BTreeSet<[u8; 16]>>,
    root_to_blind: &HashMap<[u8; 32], [u8; 16]>,
    local_root_id: [u8; 32],
    suite03_vk: &[u8],
    suite03_sk: &[u8],
    local_direct_contacts: &[[u8; 32]],
    now_ms: u64,
    case_id: [u8; 32],
    require_local_complete_vote: bool,
    initial_targets: &[[u8; 32]],
    is_restricted: F,
) -> Result<TribunalResolutionPlan, UiError>
where
    F: Fn(&[u8; 32]) -> bool,
{
    let Some(df) = rel
        .first_entity_attr_fact(&case_id, ATTR_TRIBUNAL_DOSSIER)
        .filter(|f| !f.is_tombstone)
    else {
        return Ok(TribunalResolutionPlan::Wait);
    };
    let case_scope_bytes = if df.scope_id != [0u8; 32] {
        df.scope_id
    } else {
        blake3::derive_key(TRIBUNAL_CASE_SCOPE_CONTEXT, &case_id)
    };
    let Ok(mut dossier) = df.decode_value::<TribunalDossierFacet>() else {
        return Ok(TribunalResolutionPlan::Wait);
    };
    if !project_dossier_status_in_rel(rel, &case_id, None).is_open()
        || !dossier.drafted_jurors.contains(&local_root_id)
        || !dossier
            .discovery_view
            .is_epistemically_admissible_for_civilian_tribunal()
    {
        return Ok(TribunalResolutionPlan::Wait);
    }

    let expected_dv_digest = dossier.discovery_view.canonical_digest();
    let mut ballots: Vec<TribunalBallotFacet> = rel
        .entity_attr_facts(&case_id, ATTR_TRIBUNAL_BALLOT)
        .into_iter()
        .filter(|bf| !bf.is_tombstone)
        .filter_map(|bf| bf.decode_value::<TribunalBallotFacet>().ok())
        .filter(|b| {
            dossier.drafted_jurors.contains(&b.juror_root)
                && b.verify_signature()
                && if b.phase1_choice_code == BALLOT_CHOICE_INDICT {
                    b.discovery_view_digest == expected_dv_digest
                } else {
                    b.discovery_view_digest == expected_dv_digest
                        || b.discovery_view_digest == [0u8; 32]
                }
        })
        .collect();
    ballots.sort_by_key(|b| b.juror_root);
    ballots.dedup_by_key(|b| b.juror_root);

    if require_local_complete_vote
        && !ballots.iter().any(|b| {
            b.juror_root == local_root_id
                && (b.phase1_choice_code != BALLOT_CHOICE_INDICT || b.phase2_sentence.is_some())
        })
    {
        return Ok(TribunalResolutionPlan::Wait);
    }

    let round_target = usize::from(dossier.panel_target_size).max(SPRT_INITIAL_PANEL_SIZE as usize);
    let all_p2 = ballots.iter().all(|b| {
        b.phase1_choice_code != BALLOT_CHOICE_INDICT
            || b.phase2_sentence.is_some()
            || b.committed_ms.saturating_add(PHASE2_SENTENCE_TIMEOUT_MS) <= now_ms
    });
    let sprt_in: Vec<SprtJurorBallot> = ballots
        .iter()
        .filter_map(|b| {
            Some(SprtJurorBallot {
                juror_id: b.juror_root,
                cluster_id: b.cluster_id,
                ca_standing_q16: b.ca_standing_q16,
                choice: ballot_choice_from_code(b.phase1_choice_code)?,
            })
        })
        .collect();
    let eval = evaluate_wald_sprt_panel(
        &sprt_in,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );

    let build_targets_and_writers = |jurors: &[[u8; 32]]| -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let mut target_roots = initial_targets.to_vec();
        for &jr in jurors.iter().chain([dossier.accused_root].iter()) {
            if jr != local_root_id && jr != [0u8; 32] && !target_roots.contains(&jr) {
                target_roots.push(jr);
            }
        }
        let dossier_writers: Vec<[u8; 32]> = jurors
            .iter()
            .copied()
            .chain([local_root_id])
            .filter(|r| {
                *r != [0u8; 32]
                    && *r != dossier.accused_root
                    && !dossier.reporter_roots.contains(r)
                    && *r != df.author_root
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        (target_roots, dossier_writers)
    };

    let update_ca = || -> Option<RelWireFact> {
        let mut prefs = get_self_prefs(rel);
        let my_st = prefs.civic_evaluator_standing.unwrap_or_default();
        let mut panel_ca: Vec<(PeerId, CivicEvaluatorStanding, TribunalVoteChoice)> = ballots
            .iter()
            .filter_map(|b| {
                let ch = ballot_choice_from_code(b.phase1_choice_code)?;
                let st = if b.juror_root == local_root_id {
                    my_st
                } else {
                    CivicEvaluatorStanding {
                        standing_q16: b.ca_standing_q16,
                        ..CivicEvaluatorStanding::default()
                    }
                };
                Some((PeerId(b.juror_root), st, ch))
            })
            .collect();
        score_panel_correlated_agreement(&mut panel_ca);
        panel_ca
            .into_iter()
            .find(|(p, _, _)| p.0 == local_root_id)
            .and_then(|(_, st, _)| {
                prefs.civic_evaluator_standing = Some(st);
                build_self_prefs_fact_in_rel(rel, &prefs).ok()
            })
    };

    let juror_rank = dossier
        .drafted_jurors
        .iter()
        .position(|&r| r == local_root_id)
        .unwrap_or(0);
    let latest_ballot_ms = ballots.iter().map(|b| b.committed_ms).max().unwrap_or(0);
    let foreperson_turn_ready = juror_rank == 0
        || now_ms >= latest_ballot_ms.saturating_add((juror_rank as u64).min(6).saturating_mul(12_000));

    if ballots.len() < round_target || !all_p2 {
        if dossier.panel_round == 0
            && eval.verdict == SprtVerdict::Exonerate
            && ballots.len() >= SPRT_INITIAL_PANEL_SIZE as usize
            && foreperson_turn_ready
        {
            let (target_roots, dossier_writers) = build_targets_and_writers(&dossier.drafted_jurors);
            return Ok(TribunalResolutionPlan::Exonerate {
                prefs_wf: update_ca(),
                dossier_scope_bytes: case_scope_bytes,
                dossier_writers,
                target_roots,
            });
        }
        return Ok(TribunalResolutionPlan::Wait);
    }

    if !foreperson_turn_ready {
        return Ok(TribunalResolutionPlan::Wait);
    }

    match eval.verdict {
        SprtVerdict::Exonerate => {
            let (target_roots, dossier_writers) = build_targets_and_writers(&dossier.drafted_jurors);
            Ok(TribunalResolutionPlan::Exonerate {
                prefs_wf: update_ca(),
                dossier_scope_bytes: case_scope_bytes,
                dossier_writers,
                target_roots,
            })
        }
        SprtVerdict::ExpandPanel { next_target_jurors } => {
            let next_round = dossier.panel_round.saturating_add(1);
            if authorize_tribunal_panel_expansion_kernel(
                dossier.panel_round,
                next_round,
                dossier.panel_target_size,
                next_target_jurors,
                true,
            ) {
                let rep_bvs: Vec<[u8; 16]> = dossier
                    .trigger_reports
                    .iter()
                    .map(|r| r.reporter_blind_vertex)
                    .collect();
                let (expanded_jurors, new_tickets) = draft_eligible_jurors_from_rel(
                    rel,
                    g_blind,
                    root_to_blind,
                    local_root_id,
                    suite03_vk,
                    suite03_sk,
                    local_direct_contacts,
                    now_ms,
                    case_id,
                    next_round,
                    usize::from(next_target_jurors),
                    dossier.accused_root,
                    &dossier.reporter_roots,
                    &rep_bvs,
                    &dossier.drafted_jurors,
                    &is_restricted,
                );
                dossier.panel_round = next_round;
                dossier.panel_target_size = next_target_jurors;
                dossier.drafted_jurors = expanded_jurors;
                for t in new_tickets {
                    if !dossier.draft_tickets.contains(&t) {
                        dossier.draft_tickets.push(t);
                    }
                }
                let dwf = build_tribunal_dossier_fact(local_root_id, &dossier)?;
                let (target_roots, mut dossier_writers) =
                    build_targets_and_writers(&dossier.drafted_jurors);
                if df.author_root != [0u8; 32]
                    && df.author_root != dossier.accused_root
                    && !dossier_writers.contains(&df.author_root)
                {
                    dossier_writers.push(df.author_root);
                    dossier_writers.sort_unstable();
                }
                Ok(TribunalResolutionPlan::ExpandPanel {
                    case_scope_bytes,
                    case_id,
                    next_round,
                    next_target_size: next_target_jurors,
                    dossier_enc: encode_rel_wire_fact(&dwf)?,
                    dossier_writers,
                    target_roots,
                })
            } else if dossier.panel_round >= 2 && ballots.len() >= SPRT_MAX_PANEL_SIZE as usize {
                let (target_roots, dossier_writers) =
                    build_targets_and_writers(&dossier.drafted_jurors);
                Ok(TribunalResolutionPlan::Exonerate {
                    prefs_wf: update_ca(),
                    dossier_scope_bytes: case_scope_bytes,
                    dossier_writers,
                    target_roots,
                })
            } else {
                Ok(TribunalResolutionPlan::Wait)
            }
        }
        SprtVerdict::Indict => {
            let mut certified_ballots = Vec::with_capacity(ballots.len());
            for b in &ballots {
                let roll_opt = b.juror_roll.clone().or_else(|| {
                    rel.first_entity_attr_fact(&b.juror_root, ATTR_CIVIC_JUROR_ROLL)
                        .filter(|f| !f.is_tombstone)
                        .and_then(|f| f.decode_value::<CivicJurorRollFacet>().ok())
                });
                let Some(roll) = roll_opt.filter(|r| r.opted_in && r.verify_signature()) else {
                    return Ok(TribunalResolutionPlan::Wait);
                };
                certified_ballots.push(CertifiedJurorBallot {
                    roll,
                    ballot: b.without_embedded_roll(),
                });
            }

            let mut trigger_map: BTreeMap<[u8; 32], SignedReportTriggerProof> = BTreeMap::new();
            for tr in &dossier.trigger_reports {
                if tr.accused_root == dossier.accused_root
                    && tr.target_entity_id == dossier.primary_entity_id
                    && tr.verify()
                {
                    trigger_map.entry(tr.reporter_root).or_insert_with(|| tr.clone());
                }
            }
            for sf in rel.entity_attr_facts(&dossier.accused_root, ATTR_REPORT_SIGNAL) {
                if !sf.is_tombstone
                    && let Ok(sig) = sf.decode_value::<ReportSignalFacet>()
                    && sig.target_entity_id == dossier.primary_entity_id
                {
                    let tr = sig.to_trigger_proof();
                    if tr.verify() {
                        trigger_map.entry(tr.reporter_root).or_insert(tr);
                    }
                }
            }
            let mut trigger_reports: Vec<SignedReportTriggerProof> =
                trigger_map.into_values().collect();
            trigger_reports.sort_by(|a, b| {
                a.created_ms
                    .cmp(&b.created_ms)
                    .then_with(|| a.reporter_root.cmp(&b.reporter_root))
            });
            let accused_bv = if dossier.accused_blind_vertex != [0u8; 16] {
                dossier.accused_blind_vertex
            } else {
                root_to_blind
                    .get(&dossier.accused_root)
                    .copied()
                    .unwrap_or([0u8; 16])
            };
            let proof_g_excl = build_blind_graph_from_proofs_with_excluded(
                &trigger_reports,
                &certified_ballots,
                (accused_bv != [0u8; 16]).then_some(accused_bv),
            );
            if !qualifies_blind_independent_reports(&trigger_reports, &proof_g_excl) {
                return Ok(TribunalResolutionPlan::Wait);
            }
            let proof_g_full = build_blind_graph_from_proofs(&trigger_reports, &certified_ballots);
            if accused_bv != [0u8; 16]
                && certified_ballots.iter().any(|cb| {
                    bfs_blind_distance(&proof_g_full, cb.roll.blind_vertex, accused_bv, 4)
                        < TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS
                })
            {
                return Ok(TribunalResolutionPlan::Wait);
            }

            let prior_certs: Vec<IndictmentCert> =
                collect_prior_indictment_certs(rel, dossier.accused_root, Some(case_id))
                    .into_iter()
                    .filter(|c| c.verdict_hlc_ms <= now_ms)
                    .collect();
            let prior_k = effective_prior_strike_count(&prior_certs, now_ms);
            let mut s_ballots = Vec::new();
            let mut clusters = BTreeSet::new();
            for cb in &certified_ballots {
                let b = &cb.ballot;
                if b.phase1_choice_code == BALLOT_CHOICE_INDICT {
                    if let Some(sv) = b.phase2_sentence
                        && let Ok(rt) = parse_reach_tier(sv.reach_tier)
                    {
                        clusters.insert(cb.roll.cluster_id);
                        s_ballots.push(JurorSentenceBallot {
                            ca_weight_q16: b.ca_standing_q16,
                            min_log_duration_q16: sv.min_log_duration_q16,
                            max_log_duration_q16: sv.max_log_duration_q16,
                            reach_tier: rt,
                        });
                    } else if b
                        .committed_ms
                        .saturating_add(PHASE2_SENTENCE_TIMEOUT_MS)
                        <= now_ms
                    {
                        clusters.insert(cb.roll.cluster_id);
                        s_ballots.push(JurorSentenceBallot {
                            ca_weight_q16: b.ca_standing_q16,
                            min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                            max_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                            reach_tier: ReachTier::Tier1CommonsQuarantine,
                        });
                    }
                }
            }
            let n_clusters = u32::try_from(clusters.len()).unwrap_or(u32::MAX);
            let fin = solve_adaptive_sentence(&s_ballots, prior_k, n_clusters);
            let dur_opt = log_duration_q16_to_duration_ms(fin.log_duration_q16, fin.is_permanent);
            let exp_ms = dur_opt.map_or(u64::MAX, |d| now_ms.saturating_add(d));
            let purge_entity_ids = collect_indictment_purge_entity_ids_from_rel(rel, &dossier);
            let cert = IndictmentCert {
                case_id,
                accused_peer_id: PeerId(dossier.accused_root),
                category_code: u16::from(dossier.category_code),
                verdict_hlc_ms: now_ms,
                reach_tier: fin.reach_tier,
                log_duration_q16: fin.log_duration_q16,
                verified_excerpt_digests: dossier.discovery_view.excerpt_auth_digests.clone(),
                withheld_nullifier_digests: dossier.discovery_view.absence_commitments.clone(),
                distinct_indicting_clusters: n_clusters,
            };
            let cf = IndictmentCertFacet {
                cert,
                primary_entity_id: dossier.primary_entity_id,
                is_permanent: fin.is_permanent,
                duration_ms: dur_opt.unwrap_or(u64::MAX),
                expires_at_ms: exp_ms,
                panel_round: dossier.panel_round,
                panel_target_size: dossier.panel_target_size,
                prior_indictments_k: prior_k,
                prior_certs,
                trigger_reports,
                drafted_jurors: dossier.drafted_jurors.clone(),
                certified_ballots,
                purge_entity_ids,
                accused_blind_vertex: accused_bv,
                discovery_view: Some(dossier.discovery_view.clone()),
                council_attestation: None,
            };
            let cert_eid = derive_indictment_cert_record_id(&case_id);
            let cwf = build_indictment_cert_fact(local_root_id, &cf)?;
            let (target_roots, _) = build_targets_and_writers(&dossier.drafted_jurors);
            Ok(TribunalResolutionPlan::Indict {
                prefs_wf: update_ca(),
                cert_eid,
                cert_enc: encode_rel_wire_fact(&cwf)?,
                reach_tier: fin.reach_tier.code(),
                is_perm: fin.is_permanent,
                exp_ms,
                log_dur_q16: fin.log_duration_q16,
                foaf_scope_bytes: SpacetimeScope::feed(&local_root_id, SCOPE_RING_FOAF),
                target_roots,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
    use mycelium_data::{ReportCategoryCode, TribunalJurorDiscoveryView};

    use super::*;

    fn mk_suite03_identity(seed_byte: u8) -> ([u8; 32], Vec<u8>, Vec<u8>) {
        let (vk, sk) = Suite03MlKem1024MlDsa87
            .sig_keygen(&[seed_byte; 64])
            .unwrap();
        let root_id = *blake3::hash(&vk).as_bytes();
        (root_id, vk, sk.to_vec())
    }

    fn apply_wf(
        rel: &mut SpacetimeRelStore,
        scope_id: [u8; 32],
        record_id: [u8; 32],
        author: [u8; 32],
        hlc_ms: u64,
        wf: RelWireFact,
    ) {
        let _ = rel.apply_record(scope_id, record_id, author, hlc_ms, 0, false, 0, Some(wf));
    }

    #[test]
    fn voucher_chain_and_excluded_accused_blind_distance_bfs() {
        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);

        let alice = [0x01u8; 32];
        let v1 = [0x02u8; 32];
        let v2 = [0x03u8; 32];
        let accused = [0x09u8; 32];
        let victim_a = [0x0Au8; 32];
        let victim_b = [0x0Bu8; 32];

        for (r, b) in [
            (alice, 1u8),
            (v1, 2u8),
            (v2, 3u8),
            (accused, 9u8),
            (victim_a, 10u8),
            (victim_b, 11u8),
        ] {
            apply_wf(
                &mut rel,
                [0x40u8; 32],
                derive_peer_blind_vertex_record_id(&r),
                r,
                50,
                build_peer_blind_vertex_fact(&PeerBlindVertexFacet {
                    owner_root: r,
                    blind_vertex: [b; 16],
                })
                .unwrap(),
            );
        }

        apply_wf(
            &mut rel,
            [0x50u8; 32],
            [0x51u8; 32],
            v2,
            100,
            build_introduction_fact(
                [0x51u8; 32],
                &IntroductionFacet {
                    introducer_root: v2,
                    party_a_root: v1,
                    party_a_peer: v1,
                    party_a_ticket_uri: String::new(),
                    party_a_handle_hint: "@v1.myc".into(),
                    party_a_display_hint: "V1".into(),
                    party_a_bio_hint: String::new(),
                    party_b_root: alice,
                    party_b_peer: alice,
                    party_b_ticket_uri: String::new(),
                    party_b_handle_hint: "@alice.myc".into(),
                    party_b_display_hint: "Alice".into(),
                    party_b_bio_hint: String::new(),
                    note: String::new(),
                    status_code: INTRO_STATUS_ACCEPTED,
                    external_id: None,
                },
            )
            .unwrap(),
        );
        apply_wf(
            &mut rel,
            [0x52u8; 32],
            derive_self_peer_edge_record_id(&accused),
            alice,
            200,
            build_self_peer_edge_fact(
                accused,
                &SelfPeerEdge {
                    introduced_by_root: Some(v1),
                    ..SelfPeerEdge::default()
                },
            )
            .unwrap(),
        );

        assert_eq!(build_voucher_chain_from_rel(&rel, accused), vec![v1, v2]);

        // Unauthenticated third-party `ATTR_GROUP_MEMBER` framing attempt MUST NOT implicate innocent `v2`!
        let attacker = [0xEEu8; 32];
        let framed_victim = [0x44u8; 32];
        let gid = [0x71u8; 32];
        apply_wf(
            &mut rel,
            [0x71u8; 32],
            group_member_entity_id(gid, attacker),
            attacker,
            250,
            build_group_member_fact(&GroupMemberFacet {
                group_id: gid,
                member_root: attacker,
                role: GroupRole::Member,
                vouched_by_root: framed_victim,
                active: true,
                cap_grant_cbor: Vec::new(),
            })
            .unwrap(),
        );
        assert!(
            build_voucher_chain_from_rel(&rel, attacker).is_empty(),
            "attacker-authored GroupMemberFacet must never frame an unauthenticated vouched_by_root"
        );

        // Even when multiple authentic `ATTR_INTRODUCTION` and `ATTR_GROUP_MEMBER` facts exist for the
        // same principal (without any `SelfPeerEdge`), causal priority (`earliest intro < group induction`)
        // deterministically selects the originating voucher regardless of insertion or `HashMap` seed order!
        let mut rel_multi = SpacetimeRelStore::new();
        register_social_schema(&mut rel_multi);
        let target_m = [0x91u8; 32];
        let orig_voucher = [0x92u8; 32];
        let later_intro_voucher = [0x93u8; 32];
        let group_inductor = [0x94u8; 32];
        // Insert later group induction FIRST and later introduction SECOND, then earliest introduction LAST:
        apply_wf(
            &mut rel_multi,
            [0x81u8; 32],
            group_member_entity_id([0x81u8; 32], target_m),
            group_inductor,
            50,
            build_group_member_fact(&GroupMemberFacet {
                group_id: [0x81u8; 32],
                member_root: target_m,
                role: GroupRole::Member,
                vouched_by_root: group_inductor,
                active: true,
                cap_grant_cbor: Vec::new(),
            })
            .unwrap(),
        );
        apply_wf(
            &mut rel_multi,
            [0x82u8; 32],
            [0x82u8; 32],
            later_intro_voucher,
            200,
            build_introduction_fact(
                [0x82u8; 32],
                &IntroductionFacet {
                    introducer_root: later_intro_voucher,
                    party_a_root: target_m,
                    party_a_peer: target_m,
                    party_a_ticket_uri: String::new(),
                    party_a_handle_hint: "@tm.myc".into(),
                    party_a_display_hint: "TM".into(),
                    party_a_bio_hint: String::new(),
                    party_b_root: alice,
                    party_b_peer: alice,
                    party_b_ticket_uri: String::new(),
                    party_b_handle_hint: "@alice.myc".into(),
                    party_b_display_hint: "Alice".into(),
                    party_b_bio_hint: String::new(),
                    note: String::new(),
                    status_code: INTRO_STATUS_ACCEPTED,
                    external_id: None,
                },
            )
            .unwrap(),
        );
        apply_wf(
            &mut rel_multi,
            [0x83u8; 32],
            [0x83u8; 32],
            orig_voucher,
            100,
            build_introduction_fact(
                [0x83u8; 32],
                &IntroductionFacet {
                    introducer_root: orig_voucher,
                    party_a_root: target_m,
                    party_a_peer: target_m,
                    party_a_ticket_uri: String::new(),
                    party_a_handle_hint: "@tm.myc".into(),
                    party_a_display_hint: "TM".into(),
                    party_a_bio_hint: String::new(),
                    party_b_root: victim_a,
                    party_b_peer: victim_a,
                    party_b_ticket_uri: String::new(),
                    party_b_handle_hint: "@va.myc".into(),
                    party_b_display_hint: "VA".into(),
                    party_b_bio_hint: String::new(),
                    note: String::new(),
                    status_code: INTRO_STATUS_ACCEPTED,
                    external_id: None,
                },
            )
            .unwrap(),
        );
        assert_eq!(
            build_voucher_chain_from_rel(&rel_multi, target_m),
            vec![orig_voucher]
        );

        let contact_edges = vec![(accused, vec![victim_a, victim_b])];
        let (adj_with, _) =
            build_observed_blind_graph_from_rel(&rel, alice, [1u8; 16], &[], &contact_edges, None);
        assert_eq!(bfs_blind_distance(&adj_with, [10u8; 16], [11u8; 16], 4), 2);

        let (adj_excl, _) = build_observed_blind_graph_from_rel(
            &rel,
            alice,
            [1u8; 16],
            &[],
            &contact_edges,
            Some(accused),
        );
        assert_eq!(
            bfs_blind_distance(&adj_excl, [10u8; 16], [11u8; 16], 4),
            u8::MAX
        );
    }

    #[test]
    fn symmetric_sortition_enforces_4_hop_blind_distance_and_top_up_fills_panel() {
        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);

        let (reporter, rep_vk, rep_sk) = mk_suite03_identity(0x11);
        let (accused, _, _) = mk_suite03_identity(0x22);
        let (near_juror, near_vk, near_sk) = mk_suite03_identity(0x33);
        let (far_juror, far_vk, far_sk) = mk_suite03_identity(0x44);
        let h1_bv = [0x91u8; 16];
        let case_id = [0x77u8; 32];

        let rep_bv = derive_blind_vertex_from_sk(&rep_sk);
        apply_wf(
            &mut rel,
            [0x80u8; 32],
            derive_peer_blind_vertex_record_id(&reporter),
            reporter,
            100,
            build_peer_blind_vertex_fact(&PeerBlindVertexFacet {
                owner_root: reporter,
                blind_vertex: rep_bv,
            })
            .unwrap(),
        );

        for (jr, jvk, jsk, nbs) in [
            (near_juror, near_vk, near_sk, vec![h1_bv]),
            (far_juror, far_vk, far_sk, Vec::new()),
        ] {
            let kp = derive_juror_ecvrf_keypair_from_sk(&jsk);
            let bv = derive_blind_vertex_from_sk(&jsk);
            let roll = CivicJurorRollFacet {
                juror_root: jr,
                opted_in: true,
                vrf_pk: *kp.public_key(),
                standing_q16: DEFAULT_CIVIC_STANDING_Q16,
                cluster_id: jr,
                blind_vertex: bv,
                blind_neighbor_vertices: nbs,
                registered_ms: 500,
                updated_ms: 500,
                juror_sig_vk: Vec::new(),
                roll_sig: Vec::new(),
            }
            .sign(jvk, &jsk)
            .unwrap();
            apply_wf(
                &mut rel,
                [0x88u8; 32],
                derive_civic_juror_roll_record_id(&jr),
                jr,
                500,
                build_civic_juror_roll_fact(&roll).unwrap(),
            );
        }

        let (mut g_blind, root_to_blind) =
            build_observed_blind_graph_from_rel(&rel, reporter, rep_bv, &[], &[], Some(accused));
        insert_blind_edge(&mut g_blind, rep_bv, h1_bv, None);

        let (drafted, _) = draft_eligible_jurors_from_rel(
            &rel,
            &g_blind,
            &root_to_blind,
            reporter,
            &rep_vk,
            &rep_sk,
            &[],
            1_000,
            case_id,
            0,
            7,
            accused,
            &[reporter],
            &[rep_bv],
            &[],
            |_| false,
        );
        assert_eq!(
            drafted,
            vec![far_juror],
            "near_juror (2 hops via h1_bv) must be excluded"
        );

        let cat_c = ReportCategoryCode::AbuseHarassmentHate;
        let dossier = TribunalDossierFacet {
            case_id,
            accused_root: accused,
            primary_entity_id: [0x99u8; 32],
            category_code: cat_c.code(),
            track_code: cat_c.track().code(),
            category_counts: vec![(cat_c.code(), 3)],
            reporter_roots: vec![reporter],
            trigger_reports: Vec::new(),
            discovery_view: TribunalJurorDiscoveryView {
                case_id,
                primary_entity_id: [0x99u8; 32],
                category_code: cat_c.code(),
                track: cat_c.track(),
                entries: Vec::new(),
                absence_commitments: Vec::new(),
                excerpt_auth_digests: Vec::new(),
                is_account_level_target: false,
            },
            purge_entity_ids: vec![[0x99u8; 32]],
            drafted_jurors: Vec::new(),
            draft_tickets: Vec::new(),
            panel_round: 0,
            panel_target_size: 7,
            status_code: DOSSIER_STATUS_OPEN,
            created_ms: 900,
            accused_blind_vertex: [0u8; 16],
        };
        apply_wf(
            &mut rel,
            [0x66u8; 32],
            case_id,
            reporter,
            900,
            build_tribunal_dossier_fact(reporter, &dossier).unwrap(),
        );
        let top_ups = plan_underfilled_tribunal_top_ups(
            &rel,
            &g_blind,
            &root_to_blind,
            reporter,
            &rep_vk,
            &rep_sk,
            &[],
            &[],
            1_000,
            |_| false,
        );
        assert_eq!(top_ups.len(), 1);
        let updated_wf = decode_rel_wire_fact(&top_ups[0].dossier_enc).unwrap();
        let updated_d: TribunalDossierFacet = updated_wf.decode_value().unwrap();
        assert_eq!(updated_d.drafted_jurors, vec![far_juror]);
    }
}
