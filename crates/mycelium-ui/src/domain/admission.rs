// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure 6NF Relational Wire-Fact Schema, Key-Binding, & Sovereignty Admission Kernel
//! (`mycelium-ui::domain::admission`).
//!
//! Decouples all domain-level `RelWireFact` schema validation, dual-authority tombstone
//! sovereignty, anti-resurrection DM purge filtering, and deterministic facet key-binding
//! checks from `fabric` and `runtime`.

use std::collections::{BTreeMap, BTreeSet};

use mycelium_caps::{CapGrant, derive_resource_id};
use mycelium_crypto::{TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS, verify_juror_draft_ticket};
use mycelium_data::relational::{REL_WIRE_MAGIC, RelWireFact};
use mycelium_data::{Cid, ReportCategoryCode, SpacetimeScope};
use mycelium_trust::{
    DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16, DEFAULT_SPRT_BOUND_A_Q16, DEFAULT_SPRT_BOUND_B_Q16,
    JurorSentenceBallot, LOG_DURATION_1_DAY_Q16, LOG_DURATION_ETERNITY_Q16, ReachTier,
    SprtJurorBallot, SprtVerdict, TAU_TRUSTED_Q32, effective_prior_strike_count,
    evaluate_wald_sprt_panel, solve_adaptive_sentence,
};

use super::gatherings::{
    can_member_invite_or_vouch, is_authorized_event_anchor_transition, verify_event_anchor_grants,
};
use super::social_schema::*;
use super::tribunal_schema::*;
use super::visibility::{SCOPE_RING_FOAF, SCOPE_RING_PUBLIC};
use crate::media_webp::check_no_prohibited_audio;
use crate::verified_kernels::{
    CONTENT_SURFACE_CHAT, CONTENT_SURFACE_EVENT_ANCHOR, CONTENT_SURFACE_FEED_OR_COMMENT,
    CONTENT_SURFACE_WALL_NOTE, DM_CUSTODY_DROP_PURGED, authorize_content_tombstone_kernel,
    authorize_indictment_enforcement_path_kernel, authorize_tribunal_ballot_progression_kernel,
    authorize_tribunal_panel_expansion_kernel, decide_dm_custody_mutation,
    merge_introduction_status,
};

/// Active reach-restriction window mirrored into wire admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionReachRestriction {
    pub reach_tier: u8,
    pub verdict_hlc_ms: u64,
    pub expires_at_ms: u64,
    pub is_permanent: bool,
}

/// Maximum allowed future HLC skew (`5 minutes`) between an incoming `ATTR_INDICTMENT_CERT`
/// envelope timestamp and its embedded `cert.verdict_hlc_ms`.
pub const MAX_INDICTMENT_VERDICT_HLC_SKEW_MS: u64 = 300_000;

/// Anti-resurrection chat purge, group authority, tribunal discovery, and reach-restriction admission filter.
#[derive(Clone, Debug, Default)]
pub struct PurgedChatFilter {
    pub purged_entities: BTreeSet<[u8; 32]>,
    pub channel_clear_watermarks: BTreeMap<[u8; 32], (u64, u32)>,
    pub statutory_council_vks: [Vec<u8>; 3],
    pub reach_restrictions: BTreeMap<[u8; 32], Vec<AdmissionReachRestriction>>,
    pub group_anchors: BTreeMap<[u8; 32], GroupAnchor>,
    pub group_members: BTreeMap<([u8; 32], [u8; 32]), GroupMemberFacet>,
    pub known_root_sig_vks: BTreeMap<[u8; 32], Vec<u8>>,
    pub dossier_discovery_digests: BTreeMap<[u8; 32], [u8; 32]>,
    pub dossier_has_indict_quorum: BTreeSet<[u8; 32]>,
    pub accused_blind_vertices: BTreeMap<[u8; 32], [u8; 16]>,
    pub blocked_or_revoked_roots: BTreeSet<[u8; 32]>,
    pub non_standing_quarantined_roots: BTreeSet<[u8; 32]>,
}

impl PurgedChatFilter {
    /// Returns the highest active reach-restriction tier (`0..=3`) for `author_root` at `record_hlc_ms`
    /// (`0` for historical pre-verdict records `record_hlc_ms < verdict_hlc_ms` or expired restrictions).
    #[must_use]
    pub fn active_reach_tier_at(&self, author_root: &[u8; 32], record_hlc_ms: u64) -> u8 {
        self.reach_restrictions
            .get(author_root)
            .map_or(0, |entries| {
                entries
                    .iter()
                    .filter(|r| {
                        record_hlc_ms >= r.verdict_hlc_ms
                            && (r.is_permanent || record_hlc_ms < r.expires_at_ms)
                    })
                    .map(|r| r.reach_tier)
                    .max()
                    .unwrap_or(0)
            })
    }
}

/// Transport-ignorant scope policy classification for domain admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionScopeKind {
    SystemControl,
    ProximityBlindCustody,
    ProximityIsland,
    SelfOnly,
    General,
}

/// Transport-ignorant view of an existing or incoming record envelope.
#[derive(Clone, Copy, Debug)]
pub struct AdmissionRecordView<'a> {
    pub scope_id: [u8; 32],
    pub entity_id: [u8; 32],
    pub author_root: [u8; 32],
    pub hlc_ms: u64,
    pub hlc_logical: u32,
    pub scope_kind: AdmissionScopeKind,
    pub is_tombstone: bool,
    pub payload: &'a [u8],
}

/// Pure domain admission decision (`DelegateSingleAuthor` defers to single-author lattice check).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainAdmissionOutcome {
    Accept,
    Reject,
    DelegateSingleAuthor,
}

/// Verus-backed content-surface tombstone authorization (`Chat` & `Feed/Comment` strictly author-only;
/// `WallNote` dual-authorized for author OR `wall_owner`).
#[must_use]
pub fn content_surface_tombstone_auth(
    anchor: &ContentAnchor,
    content_author: [u8; 32],
    tombstone_author: [u8; 32],
) -> bool {
    let author_matches = u8::from(tombstone_author == content_author);
    let (surface_kind, dual_owner_matches) = match anchor.surface {
        ContentSurface::ChatMsg { .. } => (CONTENT_SURFACE_CHAT, 0u8),
        ContentSurface::FeedPost { .. }
        | ContentSurface::Comment { .. }
        | ContentSurface::Unknown { .. } => (CONTENT_SURFACE_FEED_OR_COMMENT, 0u8),
        ContentSurface::WallNote { wall_owner } => (
            CONTENT_SURFACE_WALL_NOTE,
            u8::from(tombstone_author == wall_owner),
        ),
    };
    authorize_content_tombstone_kernel(surface_kind, author_matches, dual_owner_matches) == 1
}

/// Verus-backed event-anchor tombstone authorization (strictly `ev.host_root`, so neither
/// delegated inviters nor non-host group members who re-keyed a Group Event onto a new
/// TreeKEM epoch can delete the host's gathering).
#[must_use]
pub fn event_anchor_tombstone_auth(
    ev: &EventAnchor,
    _content_author: [u8; 32],
    tombstone_author: [u8; 32],
) -> bool {
    authorize_content_tombstone_kernel(
        CONTENT_SURFACE_EVENT_ANCHOR,
        0,
        u8::from(tombstone_author == ev.host_root),
    ) == 1
}

/// Evaluates whether `tombstone_author` is authorized to apply a cross-author tombstone over `existing`.
#[must_use]
pub fn is_cross_author_tombstone_authorized(
    existing: &mycelium_data::relational::StoredRelFact,
    tombstone_author: [u8; 32],
) -> bool {
    if existing.attr == ATTR_CONTENT_ANCHOR {
        existing
            .decode_value::<ContentAnchor>()
            .is_ok_and(|anchor| content_surface_tombstone_auth(&anchor, existing.author_root, tombstone_author))
    } else if existing.attr == ATTR_EVENT_ANCHOR {
        existing
            .decode_value::<EventAnchor>()
            .is_ok_and(|ev| event_anchor_tombstone_auth(&ev, existing.author_root, tombstone_author))
    } else if existing.attr == ATTR_TRIBUNAL_DOSSIER {
        existing
            .decode_value::<TribunalDossierFacet>()
            .is_ok_and(|d| {
                tombstone_author != d.accused_root
                    && tombstone_author != existing.author_root
                    && !d.reporter_roots.contains(&tombstone_author)
                    && d.drafted_jurors.contains(&tombstone_author)
            })
    } else {
        false
    }
}

/// Collects additional dual-sovereignty roots authorized to tombstone `wire_fact` in `SpacetimeRelStore`.
#[must_use]
pub fn authorized_tombstone_owners_for_wire_fact(wire_fact: &RelWireFact) -> Vec<[u8; 32]> {
    let mut owners = Vec::new();
    if wire_fact.attr == ATTR_CONTENT_ANCHOR {
        if let Ok(anchor) = wire_fact.decode_value::<ContentAnchor>()
            && let ContentSurface::WallNote { wall_owner } = anchor.surface
            && authorize_content_tombstone_kernel(CONTENT_SURFACE_WALL_NOTE, 0, 1) == 1
        {
            owners.push(wall_owner);
        }
    } else if wire_fact.attr == ATTR_EVENT_ANCHOR {
        if let Ok(ev) = wire_fact.decode_value::<EventAnchor>()
            && authorize_content_tombstone_kernel(CONTENT_SURFACE_EVENT_ANCHOR, 0, 1) == 1
        {
            owners.push(ev.host_root);
        }
    } else if wire_fact.attr == ATTR_TRIBUNAL_DOSSIER
        && let Ok(d) = wire_fact.decode_value::<TribunalDossierFacet>()
    {
        owners.extend(
            d.drafted_jurors
                .into_iter()
                .filter(|j| *j != d.accused_root && !d.reporter_roots.contains(j)),
        );
    }
    owners
}

#[inline]
const fn allow_if(cond: bool) -> DomainAdmissionOutcome {
    if cond {
        DomainAdmissionOutcome::Accept
    } else {
        DomainAdmissionOutcome::Reject
    }
}

/// Pure Factorized-6NF social wire-fact schema, key-binding, and sovereignty admission validator.
#[must_use]
pub fn validate_social_wire_fact_admission(
    existing: Option<AdmissionRecordView<'_>>,
    incoming: AdmissionRecordView<'_>,
    local_root: [u8; 32],
    local_board_opted_in: bool,
    purged_chats: Option<&PurgedChatFilter>,
) -> DomainAdmissionOutcome {
    let incoming_author = incoming.author_root;
    if incoming.scope_kind == AdmissionScopeKind::SystemControl {
        return DomainAdmissionOutcome::Accept;
    }
    if incoming.scope_kind == AdmissionScopeKind::ProximityBlindCustody {
        return DomainAdmissionOutcome::Reject;
    }
    if incoming.scope_kind == AdmissionScopeKind::ProximityIsland && !local_board_opted_in {
        return DomainAdmissionOutcome::Reject;
    }
    if incoming.is_tombstone {
        let Some(cur) = existing else {
            return DomainAdmissionOutcome::Accept;
        };
        if cur.is_tombstone {
            return allow_if(incoming_author == cur.author_root);
        }
        if let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) {
            if cur_wf.attr == ATTR_CONTENT_ANCHOR {
                let Ok(anchor) = cur_wf.decode_value::<ContentAnchor>() else {
                    return DomainAdmissionOutcome::Reject;
                };
                return allow_if(content_surface_tombstone_auth(
                    &anchor,
                    cur.author_root,
                    incoming_author,
                ));
            }
            if cur_wf.attr == ATTR_EVENT_ANCHOR {
                let Ok(ev) = cur_wf.decode_value::<EventAnchor>() else {
                    return DomainAdmissionOutcome::Reject;
                };
                return allow_if(event_anchor_tombstone_auth(&ev, cur.author_root, incoming_author));
            }
            if cur_wf.attr == ATTR_TRIBUNAL_DOSSIER {
                let Ok(dossier) = cur_wf.decode_value::<TribunalDossierFacet>() else {
                    return DomainAdmissionOutcome::Reject;
                };
                let quorum_blocks_exoneration = purged_chats
                    .is_some_and(|f| f.dossier_has_indict_quorum.contains(&dossier.case_id));
                return allow_if(
                    !quorum_blocks_exoneration
                        && incoming_author != dossier.accused_root
                        && incoming_author != cur.author_root
                        && !dossier.reporter_roots.contains(&incoming_author)
                        && dossier.drafted_jurors.contains(&incoming_author),
                );
            }
        }
        return allow_if(incoming_author == cur.author_root);
    }

    if !incoming.payload.starts_with(REL_WIRE_MAGIC) {
        return DomainAdmissionOutcome::Reject;
    }
    let Ok(inc_wf) = RelWireFact::decode_wire(incoming.payload) else {
        return DomainAdmissionOutcome::Reject;
    };

    if matches!(
        inc_wf.attr,
        ATTR_SELF_PEER_EDGE
            | ATTR_SELF_CHANNEL_EDGE
            | ATTR_SELF_PURGED_ENTITY
            | ATTR_SELF_PREFS
            | ATTR_SELF_SCOPE_AUTH
            | ATTR_SELF_PEER_CLOSENESS
            | ATTR_SELF_ROTATED_PSK
    ) {
        return allow_if(
            incoming_author == local_root && incoming.scope_kind == AdmissionScopeKind::SelfOnly,
        );
    }

    let author_reach_tier =
        purged_chats.map_or(0, |f| f.active_reach_tier_at(&incoming_author, incoming.hlc_ms));
    if author_reach_tier >= 3 {
        return DomainAdmissionOutcome::Reject;
    }

    if inc_wf.attr == ATTR_GROUP_ANCHOR {
        let Ok(inc_grp) = inc_wf.decode_value::<GroupAnchor>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming.entity_id != inc_wf.primary_entity {
            return DomainAdmissionOutcome::Reject;
        }
        if existing.is_none()
            && (author_reach_tier >= 2
                || (author_reach_tier >= 1
                    && (incoming.scope_kind == AdmissionScopeKind::ProximityIsland
                        || matches!(inc_grp.join_policy, GroupJoinPolicy::LocalProximityOpen))))
        {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return allow_if(cur.author_root != inc_grp.founder_root);
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_grp) = cur_wf.decode_value::<GroupAnchor>() else {
                return DomainAdmissionOutcome::Reject;
            };
            return allow_if(
                cur_grp.founder_root == inc_grp.founder_root && incoming.scope_id == cur.scope_id,
            );
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_GROUP_MEMBER {
        let Ok(inc_gm) = inc_wf.decode_value::<GroupMemberFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let expected_eid = group_member_entity_id(inc_gm.group_id, inc_gm.member_root);
        if incoming.entity_id != expected_eid
            || inc_wf.primary_entity != expected_eid
            || matches!(inc_gm.role, GroupRole::Unknown { .. })
        {
            return DomainAdmissionOutcome::Reject;
        }
        let cur_gm_opt = existing
            .filter(|c| !c.is_tombstone)
            .and_then(|c| RelWireFact::decode_wire(c.payload).ok())
            .filter(|wf| wf.attr == ATTR_GROUP_MEMBER)
            .and_then(|wf| wf.decode_value::<GroupMemberFacet>().ok());
        if let Some(ref cur_gm) = cur_gm_opt
            && (cur_gm.group_id != inc_gm.group_id || cur_gm.member_root != inc_gm.member_root)
        {
            return DomainAdmissionOutcome::Reject;
        }

        let verify_grant_from = |issuer: [u8; 32], founder_opt: Option<[u8; 32]>| -> bool {
            if inc_gm.cap_grant_cbor.is_empty() {
                return false;
            }
            let Ok(grant) = ciborium::from_reader::<CapGrant, _>(inc_gm.cap_grant_cbor.as_slice())
            else {
                return false;
            };
            if grant.issuer_id != issuer
                || grant.grantee_id != inc_gm.member_root
                || grant.composite_sig.len() < 64
                || founder_opt.is_some_and(|fr| {
                    grant.resource_id != derive_resource_id(&fr, &inc_gm.group_id)
                })
            {
                return false;
            }
            if let Some(vk) = purged_chats.and_then(|f| f.known_root_sig_vks.get(&issuer)) {
                return grant.verify_signature(vk).is_ok();
            }
            true
        };

        if inc_gm.vouched_by_root != [0u8; 32]
            && inc_gm.vouched_by_root != incoming_author
            && cur_gm_opt
                .as_ref()
                .is_none_or(|c| c.vouched_by_root != inc_gm.vouched_by_root)
        {
            let founder_hint = purged_chats
                .and_then(|f| f.group_anchors.get(&inc_gm.group_id))
                .map(|a| a.founder_root);
            if !verify_grant_from(inc_gm.vouched_by_root, founder_hint) {
                return DomainAdmissionOutcome::Reject;
            }
        }

        if let Some(filter) = purged_chats
            && let Some(anchor) = filter.group_anchors.get(&inc_gm.group_id)
        {
            if inc_gm.member_root == anchor.founder_root {
                if !inc_gm.active
                    || inc_gm.role != GroupRole::Founder
                    || (inc_gm.vouched_by_root != [0u8; 32]
                        && inc_gm.vouched_by_root != anchor.founder_root)
                {
                    return DomainAdmissionOutcome::Reject;
                }
                return DomainAdmissionOutcome::Accept;
            } else if inc_gm.role == GroupRole::Founder {
                return DomainAdmissionOutcome::Reject;
            }

            let active_members: Vec<GroupMemberFacet> = filter
                .group_members
                .iter()
                .filter(|&(&(gid, _), m)| gid == inc_gm.group_id && m.active)
                .map(|(_, m)| m.clone())
                .collect();
            let caller_entry = filter.group_members.get(&(inc_gm.group_id, incoming_author));
            let caller_member = caller_entry.filter(|m| m.active);
            let is_founder = incoming_author == anchor.founder_root;
            let is_active_steward =
                is_founder || caller_member.is_some_and(|m| m.role.is_steward_or_founder());

            if cur_gm_opt.as_ref() == Some(&inc_gm) && (is_founder || caller_member.is_some()) {
                return DomainAdmissionOutcome::Accept;
            }

            if incoming_author == inc_gm.member_root && !inc_gm.active {
                let no_role_escalation = match cur_gm_opt {
                    Some(ref cur) => {
                        inc_gm.role == cur.role && inc_gm.vouched_by_root == cur.vouched_by_root
                    }
                    None => inc_gm.role == GroupRole::Member,
                };
                return allow_if(no_role_escalation);
            }

            if is_active_steward {
                return DomainAdmissionOutcome::Accept;
            }

            if inc_gm.active
                && inc_gm.role == GroupRole::Member
                && inc_gm.vouched_by_root == anchor.founder_root
                && cur_gm_opt.as_ref().is_none_or(|c| !c.active || c == &inc_gm)
                && verify_grant_from(anchor.founder_root, Some(anchor.founder_root))
            {
                return DomainAdmissionOutcome::Accept;
            }

            if matches!(anchor.join_policy, GroupJoinPolicy::LocalProximityOpen)
                && incoming_author == inc_gm.member_root
                && inc_gm.active
                && inc_gm.role == GroupRole::Member
                && cur_gm_opt.as_ref().is_none_or(|c| !c.active)
            {
                return DomainAdmissionOutcome::Accept;
            }

            if let Some(cm) = caller_member
                && inc_gm.active
                && inc_gm.role == GroupRole::Member
                && inc_gm.vouched_by_root == incoming_author
                && cur_gm_opt.as_ref().is_none_or(|c| !c.active)
                && can_member_invite_or_vouch(
                    anchor,
                    &active_members,
                    incoming_author,
                    cm.role.clone(),
                )
                && verify_grant_from(incoming_author, Some(anchor.founder_root))
            {
                return DomainAdmissionOutcome::Accept;
            }

            if caller_entry.is_none()
                && matches!(
                    anchor.join_policy,
                    GroupJoinPolicy::MemberVouched {
                        max_delegation_depth
                    } if max_delegation_depth > 0
                )
                && inc_gm.active
                && inc_gm.role == GroupRole::Member
                && inc_gm.vouched_by_root != [0u8; 32]
                && incoming.scope_id == SpacetimeScope::group(&inc_gm.group_id, 0)
                && cur_gm_opt.as_ref().is_none_or(|c| !c.active || c == &inc_gm)
                && verify_grant_from(inc_gm.vouched_by_root, Some(anchor.founder_root))
            {
                return DomainAdmissionOutcome::Accept;
            }

            return DomainAdmissionOutcome::Reject;
        }

        if inc_gm.role == GroupRole::Founder
            && (incoming_author != inc_gm.member_root || !inc_gm.active)
        {
            return DomainAdmissionOutcome::Reject;
        }
        if !inc_gm.active
            && incoming_author == inc_gm.member_root
            && let Some(ref cur) = cur_gm_opt
            && inc_gm.role != cur.role
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_CHANNEL_META
        && let Ok(inc_meta) = inc_wf.decode_value::<ChannelMetaFacet>()
        && let ChannelKind::Group(inc_gid) = inc_meta.kind
    {
        if incoming.entity_id != derive_channel_meta_record_id(&inc_wf.primary_entity) {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return DomainAdmissionOutcome::Accept;
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_meta) = cur_wf.decode_value::<ChannelMetaFacet>() else {
                return DomainAdmissionOutcome::Reject;
            };
            return allow_if(
                cur_meta.kind == ChannelKind::Group(inc_gid) && incoming.scope_id == cur.scope_id,
            );
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_CAS_BLOB {
        let Ok(blob) = inc_wf.decode_value::<CasBlobWire>() else {
            return DomainAdmissionOutcome::Reject;
        };
        return allow_if(
            incoming.entity_id == cas_blob_record_id(&blob.cid)
                && inc_wf.primary_entity == blob.cid.0
                && Cid::from_mime_and_bytes(&blob.mime, &blob.bytes) == blob.cid
                && check_no_prohibited_audio(&blob.bytes, None, Some(&blob.mime)).is_ok(),
        );
    }

    if inc_wf.attr == ATTR_REACTION {
        let Ok(r) = inc_wf.decode_value::<ReactionFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming.entity_id
            != derive_reaction_record_id(&inc_wf.primary_entity, &incoming_author, &r.emoji)
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_RECEIPT_WATERMARK {
        if inc_wf.decode_value::<ReceiptWatermark>().is_err()
            || incoming.entity_id
                != derive_receipt_record_id(&inc_wf.primary_entity, &incoming_author)
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_EVENT_RSVP {
        if inc_wf.decode_value::<EventRsvpFacet>().is_err()
            || incoming.entity_id != derive_rsvp_record_id(&inc_wf.primary_entity, &incoming_author)
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_EVENT_CHECKIN {
        let Ok(facet) = inc_wf.decode_value::<EventCheckInFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if facet.proof_sig.len() != 64
            || incoming_author != facet.attendee_root
            || inc_wf.primary_entity != facet.event_id
            || incoming.entity_id
                != derive_checkin_record_id(&facet.event_id, &facet.attendee_root)
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_GROUP_INDUCTION {
        let Ok(facet) = inc_wf.decode_value::<GroupInductionFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let is_party = |r: [u8; 32]| r == facet.inductor_root || r == facet.candidate_root;
        if incoming.entity_id != derive_group_induction_record_id(&facet.induction_id)
            || inc_wf.primary_entity != facet.induction_id
            || facet.inductor_root == facet.candidate_root
            || matches!(facet.role, GroupRole::Founder | GroupRole::Unknown { .. })
            || !is_party(incoming_author)
            || !is_party(local_root)
        {
            return DomainAdmissionOutcome::Reject;
        }
        let other_party = if local_root == facet.inductor_root {
            facet.candidate_root
        } else {
            facet.inductor_root
        };
        let (
            inductor_authorized,
            candidate_is_standing_friend,
            candidate_not_blocked_or_revoked,
            candidate_already_active_member,
        ) = if let Some(filter) = purged_chats {
            let inductor_tier = filter.active_reach_tier_at(&facet.inductor_root, incoming.hlc_ms);
            let candidate_tier = filter.active_reach_tier_at(&facet.candidate_root, incoming.hlc_ms);
            let not_blocked = !filter.blocked_or_revoked_roots.contains(&facet.candidate_root)
                && !filter.blocked_or_revoked_roots.contains(&facet.inductor_root)
                && !filter.blocked_or_revoked_roots.contains(&other_party);
            let standing_friend = not_blocked
                && !filter
                    .non_standing_quarantined_roots
                    .contains(&other_party);
            let already_active = filter
                .group_members
                .get(&(facet.group_id, facet.candidate_root))
                .is_some_and(|m| m.active);
            let (group_auth, mv_tier_ok) =
                if let Some(anchor) = filter.group_anchors.get(&facet.group_id) {
                    let is_founder = facet.inductor_root == anchor.founder_root;
                    let ind_member = filter
                        .group_members
                        .get(&(facet.group_id, facet.inductor_root))
                        .filter(|m| m.active);
                    let active_members: Vec<GroupMemberFacet> = filter
                        .group_members
                        .iter()
                        .filter(|&(&(gid, _), m)| gid == facet.group_id && m.active)
                        .map(|(_, m)| m.clone())
                        .collect();
                    let role_auth = if facet.role == GroupRole::Steward {
                        is_founder || ind_member.is_some_and(|m| m.role.is_steward_or_founder())
                    } else {
                        is_founder
                            || ind_member.is_some_and(|m| {
                                can_member_invite_or_vouch(
                                    anchor,
                                    &active_members,
                                    facet.inductor_root,
                                    m.role.clone(),
                                )
                            })
                    };
                    let cand_policy_ok = !matches!(
                        anchor.join_policy,
                        GroupJoinPolicy::MemberVouched { .. }
                    ) || candidate_tier < 2;
                    (role_auth, cand_policy_ok)
                } else {
                    (true, true)
                };
            let reach_ok = existing.is_some() || inductor_tier < 2;
            (
                group_auth && reach_ok,
                standing_friend,
                not_blocked && mv_tier_ok,
                already_active,
            )
        } else {
            (existing.is_some() || author_reach_tier < 2, true, true, false)
        };

        if let Some(cur) = existing {
            if cur.is_tombstone {
                return allow_if(!is_party(cur.author_root));
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_f) = cur_wf.decode_value::<GroupInductionFacet>() else {
                return DomainAdmissionOutcome::Reject;
            };
            let immutable_match = cur_wf.primary_entity == inc_wf.primary_entity
                && cur_f.induction_id == facet.induction_id
                && cur_f.group_id == facet.group_id
                && cur_f.inductor_root == facet.inductor_root
                && cur_f.candidate_root == facet.candidate_root
                && cur_f.role == facet.role;
            let (allowed, is_accept) = mycelium_data::authorize_group_induction_transition_kernel(
                true,
                cur_f.status_code,
                facet.status_code,
                incoming_author == cur_f.inductor_root,
                incoming_author == cur_f.candidate_root,
                inductor_authorized,
                candidate_is_standing_friend,
                candidate_not_blocked_or_revoked,
                candidate_already_active_member,
            );
            let accept_still_valid =
                !is_accept || (inductor_authorized && !candidate_already_active_member);
            return allow_if(immutable_match && allowed && accept_still_valid);
        }
        let (allowed, _) = mycelium_data::authorize_group_induction_transition_kernel(
            false,
            0,
            facet.status_code,
            incoming_author == facet.inductor_root,
            incoming_author == facet.candidate_root,
            inductor_authorized,
            candidate_is_standing_friend,
            candidate_not_blocked_or_revoked,
            candidate_already_active_member,
        );
        return allow_if(allowed);
    }

    if inc_wf.attr == ATTR_FRIENDSHIP_DISSOLUTION {
        let Ok(fs) = inc_wf.decode_value::<FriendshipDissolutionFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let expected_scope = SpacetimeScope::pair(&fs.initiator_root, &fs.target_root);
        let expected_eid = derive_friendship_state_record_id(&fs.initiator_root, &fs.target_root);
        return allow_if(
            incoming_author == fs.initiator_root
                && fs.initiator_root != fs.target_root
                && incoming.scope_id == expected_scope
                && incoming.entity_id == expected_eid
                && (local_root == fs.initiator_root || local_root == fs.target_root),
        );
    }

    if inc_wf.attr == ATTR_INTRODUCTION {
        let Ok(inc_i) = inc_wf.decode_value::<IntroductionFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let is_member = |r: [u8; 32]| {
            r == inc_i.introducer_root || r == inc_i.party_a_root || r == inc_i.party_b_root
        };
        if !is_member(incoming_author) || !is_member(local_root) {
            return DomainAdmissionOutcome::Reject;
        }
        if existing.is_none()
            && author_reach_tier >= 2
            && incoming_author == inc_i.introducer_root
        {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return allow_if(!is_member(cur.author_root));
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_i) = cur_wf.decode_value::<IntroductionFacet>() else {
                return DomainAdmissionOutcome::Reject;
            };
            return allow_if(
                cur_wf.primary_entity == inc_wf.primary_entity
                    && cur_i.introducer_root == inc_i.introducer_root
                    && cur_i.party_a_root == inc_i.party_a_root
                    && cur_i.party_b_root == inc_i.party_b_root
                    && (incoming_author == cur_i.party_a_root
                        || incoming_author == cur_i.party_b_root)
                    && merge_introduction_status(cur_i.status_code, inc_i.status_code)
                        == inc_i.status_code,
            );
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_EVENT_ANCHOR {
        let Ok(inc_ev) = inc_wf.decode_value::<EventAnchor>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let is_commons_event = inc_ev.is_local_island
            || incoming.scope_kind == AdmissionScopeKind::ProximityIsland
            || (inc_ev.parent_group.is_none()
                && (inc_ev.ring == SCOPE_RING_FOAF || inc_ev.ring == SCOPE_RING_PUBLIC));
        if author_reach_tier >= 1 && is_commons_event {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                if event_anchor_tombstone_auth(&inc_ev, incoming_author, cur.author_root) {
                    return DomainAdmissionOutcome::Reject;
                }
                return allow_if(verify_event_anchor_grants(&inc_ev, inc_ev.host_root));
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_ev) = cur_wf.decode_value::<EventAnchor>() else {
                return DomainAdmissionOutcome::Reject;
            };
            return allow_if(is_authorized_event_anchor_transition(
                cur_wf.primary_entity,
                &cur_ev,
                inc_wf.primary_entity,
                incoming_author,
                &inc_ev,
            ));
        }
        return allow_if(verify_event_anchor_grants(&inc_ev, inc_ev.host_root));
    }

    if inc_wf.attr == ATTR_CONTENT_ANCHOR {
        if incoming.entity_id != inc_wf.primary_entity {
            return DomainAdmissionOutcome::Reject;
        }
        let Ok(inc_anchor) = inc_wf.decode_value::<ContentAnchor>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if let ContentSurface::FeedPost {
            ring,
            group_id,
            is_local_island,
            ..
        } = inc_anchor.surface
        {
            let is_commons_post = is_local_island
                || incoming.scope_kind == AdmissionScopeKind::ProximityIsland
                || (group_id.is_none()
                    && (ring == SCOPE_RING_FOAF || ring == SCOPE_RING_PUBLIC));
            if author_reach_tier >= 1 && is_commons_post {
                return DomainAdmissionOutcome::Reject;
            }
        }
        if let ContentSurface::ChatMsg {
            channel_scope,
            ref channel_kind,
            ..
        } = inc_anchor.surface
        {
            if let ChannelKind::DmPair(a, b) = *channel_kind
                && incoming_author != a
                && incoming_author != b
            {
                return DomainAdmissionOutcome::Reject;
            }
            if let Some(filter) = purged_chats {
                let purged = filter.purged_entities.contains(&incoming.entity_id)
                    || filter
                        .channel_clear_watermarks
                        .get(&channel_scope)
                        .is_some_and(|&(wms, wlog)| {
                            (incoming.hlc_ms, incoming.hlc_logical) <= (wms, wlog)
                        });
                if decide_dm_custody_mutation(true, true, false, purged, true)
                    == DM_CUSTODY_DROP_PURGED
                {
                    return DomainAdmissionOutcome::Reject;
                }
            }
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return allow_if(!content_surface_tombstone_auth(
                    &inc_anchor,
                    incoming_author,
                    cur.author_root,
                ));
            }
            if cur.author_root != incoming_author {
                return DomainAdmissionOutcome::Reject;
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            if cur_wf.attr != ATTR_CONTENT_ANCHOR {
                return DomainAdmissionOutcome::Reject;
            }
            let Ok(cur_a) = cur_wf.decode_value::<ContentAnchor>() else {
                return DomainAdmissionOutcome::Reject;
            };
            let surface_compatible = match (&cur_a.surface, &inc_anchor.surface) {
                (
                    ContentSurface::ChatMsg {
                        channel_scope: cs1,
                        channel_id: cid1,
                        channel_kind: ck1,
                        ..
                    },
                    ContentSurface::ChatMsg {
                        channel_scope: cs2,
                        channel_id: cid2,
                        channel_kind: ck2,
                        ..
                    },
                ) => cs1 == cs2 && cid1 == cid2 && ck1 == ck2,
                (ContentSurface::FeedPost { .. }, ContentSurface::FeedPost { .. }) => true,
                (
                    ContentSurface::Comment {
                        root_post_id: r1,
                        parent_id: p1,
                    },
                    ContentSurface::Comment {
                        root_post_id: r2,
                        parent_id: p2,
                    },
                ) => r1 == r2 && p1 == p2,
                (
                    ContentSurface::WallNote { wall_owner: w1 },
                    ContentSurface::WallNote { wall_owner: w2 },
                ) => w1 == w2,
                (ContentSurface::Unknown { .. }, ContentSurface::Unknown { .. }) => true,
                _ => false,
            };
            return allow_if(surface_compatible);
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_PAIR_NO_CONTACT {
        let Ok(pnc) = inc_wf.decode_value::<PairNoContactFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let expected_scope = SpacetimeScope::pair(&pnc.initiator_root, &pnc.target_root);
        let expected_eid = derive_pair_no_contact_record_id(&pnc.initiator_root, &pnc.target_root);
        if incoming_author != pnc.initiator_root
            || pnc.initiator_root == pnc.target_root
            || incoming.scope_id != expected_scope
            || incoming.entity_id != expected_eid
            || (local_root != pnc.initiator_root && local_root != pnc.target_root)
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_CONTEXT_NOTE {
        let Ok(note) = inc_wf.decode_value::<ContextNoteFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let expected_eid =
            derive_context_note_record_id(&note.post_id, &note.author_root, note.created_ms);
        if incoming_author != note.author_root
            || incoming.entity_id != expected_eid
            || inc_wf.primary_entity != note.post_id
            || note.body.trim().is_empty()
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_CONTEXT_NOTE_RATING {
        let Ok(r) = inc_wf.decode_value::<ContextNoteRatingFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming_author != r.rater_root
            || incoming.entity_id != derive_context_note_rating_record_id(&r.note_id, &r.rater_root)
            || inc_wf.primary_entity != r.note_id
            || rating_code_to_enum(r.rating_code).is_none()
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_PEER_BLIND_VERTEX {
        let Ok(pbv) = inc_wf.decode_value::<PeerBlindVertexFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming_author != pbv.owner_root
            || incoming.entity_id != derive_peer_blind_vertex_record_id(&pbv.owner_root)
            || inc_wf.primary_entity != pbv.owner_root
            || pbv.blind_vertex == [0u8; 16]
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_MEDIA_LABEL {
        let Ok(ml) = inc_wf.decode_value::<MediaLabelFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming_author != ml.reporter_root
            || incoming.entity_id
                != derive_media_label_record_id(&ml.target_entity_id, &ml.reporter_root)
            || inc_wf.primary_entity != ml.target_entity_id
            || ml.label != "mature"
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_REPORT_SIGNAL {
        let Ok(sig) = inc_wf.decode_value::<ReportSignalFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let expected_eid = derive_report_signal_record_id(
            &sig.accused_root,
            &sig.target_entity_id,
            sig.category_code,
            &sig.reporter_root,
        );
        if incoming_author != sig.reporter_root
            || sig.reporter_root == sig.accused_root
            || incoming.entity_id != expected_eid
            || inc_wf.primary_entity != sig.accused_root
            || ReportCategoryCode::from_code(sig.category_code).is_none()
            || !sig.verify_signature()
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_TRIBUNAL_DOSSIER {
        let Ok(inc_d) = inc_wf.decode_value::<TribunalDossierFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let expected_acct_target =
            derive_account_report_target_id(&inc_d.accused_root, inc_d.category_code);
        let account_target_consistent = inc_d.discovery_view.is_account_level_target
            == (inc_d.primary_entity_id == expected_acct_target);
        let allowed_purge = allowed_discovery_purge_entity_ids(
            &inc_d.accused_root,
            &inc_d.primary_entity_id,
            &inc_d.discovery_view,
        );
        let known_abv = if inc_d.accused_blind_vertex != [0u8; 16] {
            Some(inc_d.accused_blind_vertex)
        } else {
            purged_chats
                .and_then(|f| f.accused_blind_vertices.get(&inc_d.accused_root).copied())
                .filter(|v| *v != [0u8; 16])
        };
        let dossier_g_excl =
            build_blind_graph_from_proofs_with_excluded(&inc_d.trigger_reports, &[], known_abv);
        if incoming.entity_id != inc_d.case_id
            || inc_wf.primary_entity != inc_d.case_id
            || inc_d.case_id != derive_tribunal_case_id(&inc_d.accused_root, &inc_d.primary_entity_id)
            || inc_d.discovery_view.case_id != inc_d.case_id
            || inc_d.discovery_view.primary_entity_id != inc_d.primary_entity_id
            || inc_d.discovery_view.category_code != inc_d.category_code
            || !account_target_consistent
            || !inc_d
                .discovery_view
                .is_epistemically_admissible_for_civilian_tribunal()
            || inc_d.accused_root == [0u8; 32]
            || incoming_author == inc_d.accused_root
            || inc_d.drafted_jurors.contains(&inc_d.accused_root)
            || inc_d.panel_round > 2
            || !matches!(inc_d.panel_target_size, 7 | 15 | 23)
            || inc_d.drafted_jurors.len() > usize::from(inc_d.panel_target_size)
            || inc_d.trigger_reports.len() < 3
            || !inc_d.trigger_reports.iter().all(|tr| {
                tr.accused_root == inc_d.accused_root
                    && tr.target_entity_id == inc_d.primary_entity_id
                    && !inc_d.drafted_jurors.contains(&tr.reporter_root)
                    && tr.verify()
            })
            || !qualifies_blind_independent_reports(&inc_d.trigger_reports, &dossier_g_excl)
            || !inc_d
                .purge_entity_ids
                .iter()
                .all(|eid| allowed_purge.contains(eid))
        {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return DomainAdmissionOutcome::Reject;
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_d) = cur_wf.decode_value::<TribunalDossierFacet>() else {
                return DomainAdmissionOutcome::Reject;
            };
            let authorized = incoming_author == cur.author_root
                || cur_d.drafted_jurors.contains(&incoming_author);
            let prefix_preserved = inc_d.drafted_jurors.starts_with(&cur_d.drafted_jurors)
                && inc_d.drafted_jurors.len() <= usize::from(inc_d.panel_target_size);
            let same_round_top_up = cur_d.panel_round == inc_d.panel_round
                && cur_d.panel_target_size == inc_d.panel_target_size
                && prefix_preserved;
            let valid_panel_step = same_round_top_up
                || authorize_tribunal_panel_expansion_kernel(
                    cur_d.panel_round,
                    inc_d.panel_round,
                    cur_d.panel_target_size,
                    inc_d.panel_target_size,
                    prefix_preserved,
                );
            return allow_if(
                authorized
                    && valid_panel_step
                    && cur_d.case_id == inc_d.case_id
                    && cur_d.accused_root == inc_d.accused_root
                    && cur_d.primary_entity_id == inc_d.primary_entity_id
                    && cur_d.category_code == inc_d.category_code
                    && cur_d.track_code == inc_d.track_code
                    && cur_d.discovery_view == inc_d.discovery_view,
            );
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_TRIBUNAL_BALLOT {
        let Ok(b) = inc_wf.decode_value::<TribunalBallotFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        let mismatched_known_digest = purged_chats
            .and_then(|f| f.dossier_discovery_digests.get(&b.case_id))
            .is_some_and(|expected| {
                if b.phase1_choice_code == BALLOT_CHOICE_INDICT {
                    b.discovery_view_digest != *expected
                } else {
                    b.discovery_view_digest != [0u8; 32] && b.discovery_view_digest != *expected
                }
            });
        if incoming_author != b.juror_root
            || incoming.entity_id != derive_tribunal_ballot_record_id(&b.case_id, &b.juror_root)
            || inc_wf.primary_entity != b.case_id
            || ballot_choice_from_code(b.phase1_choice_code).is_none()
            || (b.phase1_choice_code == BALLOT_CHOICE_INDICT
                && b.discovery_view_digest == [0u8; 32])
            || mismatched_known_digest
            || !b.verify_signature()
            || verify_juror_draft_ticket(
                &b.draft_ticket,
                TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS,
                u64::from(TAU_TRUSTED_Q32),
                u64::from(TAU_TRUSTED_Q32),
                u64::MAX,
            )
            .is_err()
        {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return DomainAdmissionOutcome::Reject;
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_b) = cur_wf.decode_value::<TribunalBallotFacet>() else {
                return DomainAdmissionOutcome::Reject;
            };
            if !authorize_tribunal_ballot_progression_kernel(
                true,
                cur_b.phase1_choice_code,
                cur_b.phase2_sentence.is_some(),
                cur_b.committed_ms,
                b.phase1_choice_code,
                b.phase2_sentence.is_some(),
                b.committed_ms,
            ) {
                return DomainAdmissionOutcome::Reject;
            }
        } else if !authorize_tribunal_ballot_progression_kernel(
            false,
            0,
            false,
            0,
            b.phase1_choice_code,
            b.phase2_sentence.is_some(),
            b.committed_ms,
        ) {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    if inc_wf.attr == ATTR_INDICTMENT_CERT {
        let Ok(ic) = inc_wf.decode_value::<IndictmentCertFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming.entity_id != derive_indictment_cert_record_id(&ic.cert.case_id)
            || inc_wf.primary_entity != ic.cert.accused_peer_id.0
            || !validate_indictment_cert_facet_with_context(
                incoming_author,
                incoming.hlc_ms,
                &ic,
                purged_chats,
            )
        {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing {
            if cur.is_tombstone {
                return DomainAdmissionOutcome::Reject;
            }
            let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload) else {
                return DomainAdmissionOutcome::Reject;
            };
            let Ok(cur_ic) = cur_wf.decode_value::<IndictmentCertFacet>() else {
                return DomainAdmissionOutcome::Reject;
            };
            return allow_if(
                cur_ic.cert.case_id == ic.cert.case_id
                    && cur_ic.cert.accused_peer_id == ic.cert.accused_peer_id,
            );
        }
        return DomainAdmissionOutcome::Accept;
    }

    if inc_wf.attr == ATTR_CIVIC_JUROR_ROLL {
        let Ok(jr) = inc_wf.decode_value::<CivicJurorRollFacet>() else {
            return DomainAdmissionOutcome::Reject;
        };
        if incoming_author != jr.juror_root
            || incoming.entity_id != derive_civic_juror_roll_record_id(&jr.juror_root)
            || inc_wf.primary_entity != jr.juror_root
            || !jr.verify_signature()
        {
            return DomainAdmissionOutcome::Reject;
        }
        if let Some(cur) = existing
            && !cur.is_tombstone
            && let Ok(cur_wf) = RelWireFact::decode_wire(cur.payload)
            && let Ok(cur_jr) = cur_wf.decode_value::<CivicJurorRollFacet>()
            && (cur_jr.vrf_pk != jr.vrf_pk || cur_jr.registered_ms != jr.registered_ms)
        {
            return DomainAdmissionOutcome::Reject;
        }
        return DomainAdmissionOutcome::DelegateSingleAuthor;
    }

    DomainAdmissionOutcome::DelegateSingleAuthor
}

/// Stateless self-verifying quorum indictment validator (`S3` cryptographic moderation hardening):
/// - `incoming_author != accused` and `drafted_jurors.contains(&incoming_author)`
/// - `>= 3` Suite-`0x03`-verified [`SignedReportTriggerProof`]s across `>= 3` `G_blind` clusters (`d >= 3`)
/// - `7..=23` [`CertifiedJurorBallot`]s (`d >= 4` in `G_blind`, valid `roll_sig`, valid ECVRF
///   `verify_juror_draft_ticket`, valid `ballot_sig`)
/// - Deterministic `evaluate_wald_sprt_panel == SprtVerdict::Indict` and `solve_adaptive_sentence` match
#[must_use]
pub fn validate_indictment_cert_facet(
    incoming_author: [u8; 32],
    ic: &IndictmentCertFacet,
) -> bool {
    validate_indictment_cert_facet_with_context(
        incoming_author,
        ic.cert.verdict_hlc_ms,
        ic,
        None,
    )
}

#[must_use]
pub fn validate_indictment_cert_facet_with_context(
    incoming_author: [u8; 32],
    incoming_hlc_ms: u64,
    ic: &IndictmentCertFacet,
    filter: Option<&PurgedChatFilter>,
) -> bool {
    let accused = ic.cert.accused_peer_id.0;
    let case_id = ic.cert.case_id;
    let Ok(cat_u8) = u8::try_from(ic.cert.category_code) else {
        return false;
    };
    if accused == [0u8; 32]
        || incoming_author == [0u8; 32]
        || incoming_author == accused
        || case_id != derive_tribunal_case_id(&accused, &ic.primary_entity_id)
        || ic.cert.verdict_hlc_ms == 0
        || ic.cert.verdict_hlc_ms > incoming_hlc_ms.saturating_add(MAX_INDICTMENT_VERDICT_HLC_SKEW_MS)
        || !ic
            .purge_entity_ids
            .iter()
            .all(|&eid| eid != [0u8; 32] && eid != accused)
    {
        return false;
    }

    if cat_u8 == 1 || cat_u8 == 2 {
        let Some(ref att) = ic.council_attestation else {
            return false;
        };
        let Some(council_vks) = filter.map(|f| &f.statutory_council_vks) else {
            return false;
        };
        if att.case_id != case_id
            || att.accused_root != accused
            || att.primary_entity_id != ic.primary_entity_id
            || att.category_code != cat_u8
            || att.verdict_hlc_ms != ic.cert.verdict_hlc_ms
            || att.reach_tier != ic.cert.reach_tier.code()
            || att.is_permanent != ic.is_permanent
            || (att.is_permanent && ic.cert.log_duration_q16 != LOG_DURATION_ETERNITY_Q16)
            || (!att.is_permanent && att.log_duration_q16 != ic.cert.log_duration_q16)
            || att.purge_entity_ids != ic.purge_entity_ids
            || att.withheld_nullifier_digests != ic.cert.withheld_nullifier_digests
        {
            return false;
        }
        let dur_opt = log_duration_q16_to_duration_ms(ic.cert.log_duration_q16, ic.is_permanent);
        let expected_dur_ms = dur_opt.unwrap_or(u64::MAX);
        let expected_exp_ms =
            dur_opt.map_or(u64::MAX, |d| ic.cert.verdict_hlc_ms.saturating_add(d));
        if ic.duration_ms != expected_dur_ms || ic.expires_at_ms != expected_exp_ms {
            return false;
        }
        let valid_sigs = att.count_valid_council_signatures(council_vks);
        return authorize_indictment_enforcement_path_kernel(cat_u8, valid_sigs, false, false);
    }

    let Some(ref dv) = ic.discovery_view else {
        return false;
    };
    let expected_acct_target = derive_account_report_target_id(&accused, cat_u8);
    let account_target_consistent =
        dv.is_account_level_target == (ic.primary_entity_id == expected_acct_target);
    let bundle_admissible = dv.case_id == case_id
        && dv.primary_entity_id == ic.primary_entity_id
        && dv.category_code == cat_u8
        && account_target_consistent
        && dv.is_epistemically_admissible_for_civilian_tribunal()
        && ic.cert.verified_excerpt_digests == dv.excerpt_auth_digests
        && ic.cert.withheld_nullifier_digests == dv.absence_commitments;
    if !authorize_indictment_enforcement_path_kernel(cat_u8, 0, true, bundle_admissible) {
        return false;
    }

    let allowed_purge = allowed_discovery_purge_entity_ids(&accused, &ic.primary_entity_id, dv);
    if !ic
        .purge_entity_ids
        .iter()
        .all(|eid| allowed_purge.contains(eid))
    {
        return false;
    }

    let expected_round_target: u8 = match ic.panel_round {
        0 => 7,
        1 => 15,
        2 => 23,
        _ => return false,
    };
    if ic.panel_target_size != expected_round_target
        || ic.drafted_jurors.len() < 7
        || ic.drafted_jurors.len() > usize::from(ic.panel_target_size)
        || !ic.drafted_jurors.contains(&incoming_author)
    {
        return false;
    }
    let mut unique_drafted = BTreeSet::new();
    for &dj in &ic.drafted_jurors {
        if dj == [0u8; 32] || dj == accused || !unique_drafted.insert(dj) {
            return false;
        }
    }

    if ic.trigger_reports.len() < 3 {
        return false;
    }
    let mut latest_causal_input_ms = 0u64;
    for rep in &ic.trigger_reports {
        if rep.accused_root != accused
            || rep.target_entity_id != ic.primary_entity_id
            || unique_drafted.contains(&rep.reporter_root)
            || !rep.verify()
        {
            return false;
        }
        latest_causal_input_ms = latest_causal_input_ms.max(rep.created_ms);
    }

    let n_ballots = ic.certified_ballots.len();
    if !(7..=23).contains(&n_ballots) || n_ballots > ic.drafted_jurors.len() {
        return false;
    }
    if ic.panel_target_size > 7
        && ic.drafted_jurors.len() >= usize::from(ic.panel_target_size)
        && n_ballots < usize::from(ic.panel_target_size)
    {
        return false;
    }

    let known_abv = if ic.accused_blind_vertex != [0u8; 16] {
        if let Some(expected_abv) = filter
            .and_then(|f| f.accused_blind_vertices.get(&accused).copied())
            .filter(|v| *v != [0u8; 16])
            && expected_abv != ic.accused_blind_vertex
        {
            return false;
        }
        Some(ic.accused_blind_vertex)
    } else {
        filter
            .and_then(|f| f.accused_blind_vertices.get(&accused).copied())
            .filter(|v| *v != [0u8; 16])
    };
    let g_excl = build_blind_graph_from_proofs_with_excluded(
        &ic.trigger_reports,
        &ic.certified_ballots,
        known_abv,
    );
    if !qualifies_blind_independent_reports(&ic.trigger_reports, &g_excl) {
        return false;
    }
    let g_full = build_blind_graph_from_proofs(&ic.trigger_reports, &ic.certified_ballots);

    let expected_dv_digest = dv.canonical_digest();
    if let Some(known_digest) = filter.and_then(|f| f.dossier_discovery_digests.get(&case_id))
        && *known_digest != expected_dv_digest
    {
        return false;
    }

    let mut seen_jurors = BTreeSet::new();
    let mut seen_blind_vertices = BTreeSet::new();
    for rep in &ic.trigger_reports {
        seen_blind_vertices.insert(rep.reporter_blind_vertex);
    }
    if let Some(abv) = known_abv {
        seen_blind_vertices.insert(abv);
    }

    let mut canonical_ballots: Vec<&CertifiedJurorBallot> = ic.certified_ballots.iter().collect();
    canonical_ballots.sort_by_key(|cb| cb.ballot.juror_root);

    let mut sprt_in = Vec::with_capacity(n_ballots);
    let mut s_ballots = Vec::new();
    let mut indicting_clusters = BTreeSet::new();

    for cb in canonical_ballots {
        let j_root = cb.ballot.juror_root;
        latest_causal_input_ms = latest_causal_input_ms.max(cb.ballot.committed_ms);
        if j_root == [0u8; 32]
            || j_root == accused
            || !unique_drafted.contains(&j_root)
            || !seen_jurors.insert(j_root)
            || !seen_blind_vertices.insert(cb.roll.blind_vertex)
            || ic.trigger_reports.iter().any(|r| r.reporter_root == j_root)
            || cb.roll.juror_root != j_root
            || !cb.roll.opted_in
            || !cb.roll.verify_signature()
            || cb.ballot.case_id != case_id
            || cb.ballot.cluster_id != cb.roll.cluster_id
            || cb.ballot.ca_standing_q16 != cb.roll.standing_q16
            || cb.ballot.draft_ticket.case_id != case_id
            || cb.ballot.draft_ticket.juror_vrf_pk != cb.roll.vrf_pk
            || cb.ballot.draft_ticket.panel_round > ic.panel_round
            || !cb.ballot.verify_signature()
        {
            return false;
        }
        let dist_accused = known_abv.map_or(u8::MAX, |abv| {
            bfs_blind_distance(&g_full, cb.roll.blind_vertex, abv, 4)
        });
        let min_dist_reporters = ic
            .trigger_reports
            .iter()
            .map(|rep| {
                bfs_blind_distance(&g_full, cb.roll.blind_vertex, rep.reporter_blind_vertex, 4)
            })
            .min()
            .unwrap_or(0);
        let min_dist = dist_accused.min(min_dist_reporters);
        if min_dist < TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS
            || verify_juror_draft_ticket(
                &cb.ballot.draft_ticket,
                min_dist,
                u64::from(TAU_TRUSTED_Q32),
                u64::from(TAU_TRUSTED_Q32),
                u64::MAX,
            )
            .is_err()
        {
            return false;
        }

        let Some(choice) = ballot_choice_from_code(cb.ballot.phase1_choice_code) else {
            return false;
        };
        sprt_in.push(SprtJurorBallot {
            juror_id: j_root,
            cluster_id: cb.roll.cluster_id,
            ca_standing_q16: cb.ballot.ca_standing_q16,
            choice,
        });
        if cb.ballot.phase1_choice_code == BALLOT_CHOICE_INDICT {
            if cb.ballot.discovery_view_digest != expected_dv_digest {
                return false;
            }
            if let Some(sv) = cb.ballot.phase2_sentence {
                if sv.min_log_duration_q16 > sv.max_log_duration_q16 {
                    return false;
                }
                let Ok(rt) = parse_reach_tier(sv.reach_tier) else {
                    return false;
                };
                indicting_clusters.insert(cb.roll.cluster_id);
                s_ballots.push(JurorSentenceBallot {
                    ca_weight_q16: cb.ballot.ca_standing_q16,
                    min_log_duration_q16: sv.min_log_duration_q16,
                    max_log_duration_q16: sv.max_log_duration_q16,
                    reach_tier: rt,
                });
            } else if cb
                .ballot
                .committed_ms
                .saturating_add(PHASE2_SENTENCE_TIMEOUT_MS)
                <= ic.cert.verdict_hlc_ms
            {
                indicting_clusters.insert(cb.roll.cluster_id);
                s_ballots.push(JurorSentenceBallot {
                    ca_weight_q16: cb.ballot.ca_standing_q16,
                    min_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                    max_log_duration_q16: LOG_DURATION_1_DAY_Q16,
                    reach_tier: ReachTier::Tier1CommonsQuarantine,
                });
            } else {
                return false;
            }
        } else if cb.ballot.discovery_view_digest != [0u8; 32]
            && cb.ballot.discovery_view_digest != expected_dv_digest
        {
            return false;
        }
    }

    if ic.cert.verdict_hlc_ms < latest_causal_input_ms {
        return false;
    }

    let eval = evaluate_wald_sprt_panel(
        &sprt_in,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    let quorum_ok = eval.verdict == SprtVerdict::Indict && !s_ballots.is_empty();
    if !authorize_indictment_enforcement_path_kernel(cat_u8, 0, quorum_ok, bundle_admissible) {
        return false;
    }

    let mut seen_prior_cases = BTreeSet::new();
    for pc in &ic.prior_certs {
        if pc.accused_peer_id.0 != accused
            || pc.case_id == case_id
            || pc.verdict_hlc_ms > ic.cert.verdict_hlc_ms
            || !seen_prior_cases.insert(pc.case_id)
        {
            return false;
        }
    }
    let expected_prior_k = effective_prior_strike_count(&ic.prior_certs, ic.cert.verdict_hlc_ms);
    if ic.prior_indictments_k != expected_prior_k {
        return false;
    }

    let n_clusters = u32::try_from(indicting_clusters.len()).unwrap_or(u32::MAX);
    let fin = solve_adaptive_sentence(&s_ballots, expected_prior_k, n_clusters);
    let dur_opt = log_duration_q16_to_duration_ms(fin.log_duration_q16, fin.is_permanent);
    let expected_dur_ms = dur_opt.unwrap_or(u64::MAX);
    let expected_exp_ms = dur_opt.map_or(u64::MAX, |d| ic.cert.verdict_hlc_ms.saturating_add(d));

    ic.cert.reach_tier == fin.reach_tier
        && ic.cert.log_duration_q16 == fin.log_duration_q16
        && ic.cert.distinct_indicting_clusters == n_clusters
        && ic.is_permanent == fin.is_permanent
        && ic.duration_ms == expected_dur_ms
        && ic.expires_at_ms == expected_exp_ms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_view<'a>(
        scope_id: [u8; 32],
        entity_id: [u8; 32],
        author_root: [u8; 32],
        hlc_ms: u64,
        scope_kind: AdmissionScopeKind,
        is_tombstone: bool,
        payload: &'a [u8],
    ) -> AdmissionRecordView<'a> {
        AdmissionRecordView {
            scope_id,
            entity_id,
            author_root,
            hlc_ms,
            hlc_logical: 0,
            scope_kind,
            is_tombstone,
            payload,
        }
    }

    #[test]
    fn blind_proximity_and_opted_out_local_board_fail_closed() {
        let lrid = [0x11u8; 32];
        let scope = [0x22u8; 32];
        let eid = [0x33u8; 32];
        let blind = make_view(scope, eid, lrid, 100, AdmissionScopeKind::ProximityBlindCustody, false, b"");
        assert_eq!(
            validate_social_wire_fact_admission(None, blind, lrid, true, None),
            DomainAdmissionOutcome::Reject
        );

        let local_isl = make_view(scope, eid, lrid, 100, AdmissionScopeKind::ProximityIsland, false, b"non-myr5");
        assert_eq!(
            validate_social_wire_fact_admission(None, local_isl, lrid, false, None),
            DomainAdmissionOutcome::Reject
        );
        // Non-MYR5 live payload always fails closed
        assert_eq!(
            validate_social_wire_fact_admission(None, local_isl, lrid, true, None),
            DomainAdmissionOutcome::Reject
        );
    }

    #[test]
    fn dual_authority_wall_tombstone_vs_author_only_chat_and_anti_resurrection_dm_purge() {
        let alice = [0xA1u8; 32];
        let bob = [0xB2u8; 32];
        let mallory = [0xC3u8; 32];
        let wall_eid = [0xD4u8; 32];
        let wall_scope = derive_wall_pair_scope(&alice, &bob);

        // Bob writes a wall note on Alice's wall: Alice (wall_owner) OR Bob (author) may tombstone; Mallory rejected.
        let wall_anchor = ContentAnchor {
            surface: ContentSurface::WallNote { wall_owner: alice },
            body: "Happy birthday!".into(),
            external_id: None,
            repost_of: None,
            quote_of: None,
            media: None,
            mentions: Vec::new(),
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let wall_bytes = encode_rel_wire_fact(&build_content_anchor_fact(wall_eid, bob, &wall_anchor).unwrap()).unwrap();
        let live_wall = make_view(wall_scope, wall_eid, bob, 100, AdmissionScopeKind::General, false, &wall_bytes);

        let alice_tomb = make_view(wall_scope, wall_eid, alice, 200, AdmissionScopeKind::General, true, b"");
        let mallory_tomb = make_view(wall_scope, wall_eid, mallory, 200, AdmissionScopeKind::General, true, b"");
        assert_eq!(
            validate_social_wire_fact_admission(Some(live_wall), alice_tomb, alice, true, None),
            DomainAdmissionOutcome::Accept
        );
        assert_eq!(
            validate_social_wire_fact_admission(Some(live_wall), mallory_tomb, alice, true, None),
            DomainAdmissionOutcome::Reject
        );

        // DM chat message: strictly author-only tombstone + anti-resurrection purge watermark drop
        let (lo, hi) = sorted_root_pair(alice, bob);
        let dm_scope = SpacetimeScope::pair(&alice, &bob);
        let dm_eid = [0xE5u8; 32];
        let dm_anchor = ContentAnchor {
            surface: ContentSurface::ChatMsg {
                channel_scope: dm_scope,
                channel_id: "dm:test".into(),
                channel_kind: ChannelKind::DmPair(lo, hi),
                reply_to: None,
            },
            body: "Secret DM".into(),
            external_id: None,
            repost_of: None,
            quote_of: None,
            media: None,
            mentions: Vec::new(),
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let dm_bytes = encode_rel_wire_fact(&build_content_anchor_fact(dm_eid, bob, &dm_anchor).unwrap()).unwrap();
        let live_dm = make_view(dm_scope, dm_eid, bob, 500, AdmissionScopeKind::General, false, &dm_bytes);

        // Recipient Alice cannot author a remote tombstone over Bob's DM
        let alice_dm_tomb = make_view(dm_scope, dm_eid, alice, 600, AdmissionScopeKind::General, true, b"");
        assert_eq!(
            validate_social_wire_fact_admission(Some(live_dm), alice_dm_tomb, alice, true, None),
            DomainAdmissionOutcome::Reject
        );

        // Anti-resurrection filter drops DM at or below channel_clear_watermark
        let mut filter = PurgedChatFilter::default();
        filter.channel_clear_watermarks.insert(dm_scope, (500, 0));
        assert_eq!(
            validate_social_wire_fact_admission(None, live_dm, alice, true, Some(&filter)),
            DomainAdmissionOutcome::Reject
        );
        let newer_dm = make_view(dm_scope, dm_eid, bob, 501, AdmissionScopeKind::General, false, &dm_bytes);
        assert_eq!(
            validate_social_wire_fact_admission(None, newer_dm, alice, true, Some(&filter)),
            DomainAdmissionOutcome::Accept
        );
    }

    #[test]
    fn self_only_and_tribunal_ballot_phase1_lock_enforced() {
        let alice = [0x11u8; 32];
        let bob = [0x22u8; 32];
        let prefs_bytes = encode_rel_wire_fact(&build_self_prefs_fact(&SelfPrefs::default()).unwrap()).unwrap();
        let eid = derive_self_prefs_record_id();
        let foreign_self = make_view([0x99u8; 32], eid, bob, 100, AdmissionScopeKind::SelfOnly, false, &prefs_bytes);
        assert_eq!(
            validate_social_wire_fact_admission(None, foreign_self, alice, true, None),
            DomainAdmissionOutcome::Reject
        );
        let own_self = make_view([0x99u8; 32], eid, alice, 100, AdmissionScopeKind::SelfOnly, false, &prefs_bytes);
        assert_eq!(
            validate_social_wire_fact_admission(None, own_self, alice, true, None),
            DomainAdmissionOutcome::Accept
        );

        // Tribunal ballot Phase 1 choice is immutable once committed, and Indict requires non-zero discovery_view_digest
        let (alice_vk, alice_sk) =
            mycelium_crypto::CryptoSubstrate::sig_keygen(&mycelium_crypto::Suite03MlKem1024MlDsa87, &[0xA5u8; 64])
                .unwrap();
        let alice_juror = *blake3::hash(&alice_vk).as_bytes();
        let kp = crate::domain::tribunal_panel::derive_juror_ecvrf_keypair_from_sk(&alice_sk);
        let case_id = [0x77u8; 32];
        let ticket = mycelium_crypto::prove_juror_draft_ticket(&kp, &case_id, 0).unwrap();
        let ballot_eid = derive_tribunal_ballot_record_id(&case_id, &alice_juror);
        let b1 = TribunalBallotFacet {
            case_id,
            juror_root: alice_juror,
            cluster_id: [0x01u8; 32],
            ca_standing_q16: 65_536,
            phase1_choice_code: BALLOT_CHOICE_INDICT,
            phase2_sentence: None,
            draft_ticket: ticket,
            discovery_view_digest: [0x99u8; 32],
            juror_roll: None,
            committed_ms: 1_000,
            juror_sig_vk: Vec::new(),
            ballot_sig: Vec::new(),
        }
        .sign(alice_vk.clone(), &alice_sk)
        .unwrap();
        let b1_bytes = encode_rel_wire_fact(&build_tribunal_ballot_fact(&b1).unwrap()).unwrap();
        let cur_b = make_view(
            case_id,
            ballot_eid,
            alice_juror,
            1_000,
            AdmissionScopeKind::General,
            false,
            &b1_bytes,
        );
        assert_eq!(
            validate_social_wire_fact_admission(None, cur_b, alice_juror, true, None),
            DomainAdmissionOutcome::DelegateSingleAuthor
        );

        let b_zero_dv = TribunalBallotFacet {
            discovery_view_digest: [0u8; 32],
            ..b1.clone()
        }
        .sign(alice_vk.clone(), &alice_sk)
        .unwrap();
        let b_zero_bytes =
            encode_rel_wire_fact(&build_tribunal_ballot_fact(&b_zero_dv).unwrap()).unwrap();
        let inc_zero = make_view(
            case_id,
            ballot_eid,
            alice_juror,
            1_000,
            AdmissionScopeKind::General,
            false,
            &b_zero_bytes,
        );
        assert_eq!(
            validate_social_wire_fact_admission(None, inc_zero, alice_juror, true, None),
            DomainAdmissionOutcome::Reject
        );

        let b_flip = TribunalBallotFacet {
            phase1_choice_code: BALLOT_CHOICE_EXONERATE,
            ..b1.clone()
        }
        .sign(alice_vk, &alice_sk)
        .unwrap();
        let b_flip_bytes = encode_rel_wire_fact(&build_tribunal_ballot_fact(&b_flip).unwrap()).unwrap();
        let inc_flip = make_view(
            case_id,
            ballot_eid,
            alice_juror,
            1_001,
            AdmissionScopeKind::General,
            false,
            &b_flip_bytes,
        );
        assert_eq!(
            validate_social_wire_fact_admission(Some(cur_b), inc_flip, alice_juror, true, None),
            DomainAdmissionOutcome::Reject
        );
    }

    #[test]
    fn group_event_non_host_rekey_preserves_host_edit_and_tombstone_sovereignty() {
        let alice = [0xA1u8; 32];
        let bob = [0xB2u8; 32];
        let gid = [0x77u8; 32];
        let ev_id = [0xEEu8; 32];
        let group_scope = SpacetimeScope::group(&gid, 0);
        let ev = EventAnchor {
            host_root: alice,
            title: "Forest Walk".into(),
            description: "Meet at trailhead".into(),
            starts_unix_s: 20_000,
            ends_unix_s: Some(24_000),
            timezone_name: Some("UTC".into()),
            public_area_hint: "North Woods".into(),
            ring: 1,
            rsvp_deadline_mode: 0,
            rsvp_deadline_value: 0,
            invited_roots: Vec::new(),
            can_invite_roots: Vec::new(),
            cap_grants_cbor: Vec::new(),
            signer_certs: Vec::new(),
            mentions: Vec::new(),
            parent_group: Some(gid),
            is_local_island: false,
            checkin_enabled: false,
            checkin_vk: None,
        };
        let ev_bytes = encode_rel_wire_fact(&build_event_anchor_fact(ev_id, &ev).unwrap()).unwrap();
        let alice_live = make_view(group_scope, ev_id, alice, 100, AdmissionScopeKind::General, false, &ev_bytes);
        let bob_reemit = make_view(group_scope, ev_id, bob, 200, AdmissionScopeKind::General, false, &ev_bytes);

        // Bob's exact unchanged re-emit over Alice's live Group Event is accepted (TreeKEM epoch re-key).
        assert_eq!(
            validate_social_wire_fact_admission(Some(alice_live), bob_reemit, bob, true, None),
            DomainAdmissionOutcome::Accept
        );

        // Bob attempting to mutate any field on re-emit is strictly rejected.
        let mut mutated_ev = ev.clone();
        mutated_ev.title = "Hijacked Walk".into();
        let mut_bytes = encode_rel_wire_fact(&build_event_anchor_fact(ev_id, &mutated_ev).unwrap()).unwrap();
        let bob_mut = make_view(group_scope, ev_id, bob, 201, AdmissionScopeKind::General, false, &mut_bytes);
        assert_eq!(
            validate_social_wire_fact_admission(Some(alice_live), bob_mut, bob, true, None),
            DomainAdmissionOutcome::Reject
        );

        // Even after Bob's re-emit occupies `(group_scope, ev_id)` with `author_root == bob`:
        // 1. Bob CANNOT tombstone Alice's Group Event!
        let bob_tomb = make_view(group_scope, ev_id, bob, 300, AdmissionScopeKind::General, true, b"");
        assert_eq!(
            validate_social_wire_fact_admission(Some(bob_reemit), bob_tomb, alice, true, None),
            DomainAdmissionOutcome::Reject
        );
        // 2. Host Alice CAN still tombstone her Group Event!
        let alice_tomb = make_view(group_scope, ev_id, alice, 300, AdmissionScopeKind::General, true, b"");
        assert_eq!(
            validate_social_wire_fact_admission(Some(bob_reemit), alice_tomb, bob, true, None),
            DomainAdmissionOutcome::Accept
        );
        // 3. Bob CANNOT un-tombstone Alice's deleted Group Event via delayed re-emit!
        let bob_late_reemit = make_view(group_scope, ev_id, bob, 400, AdmissionScopeKind::General, false, &ev_bytes);
        assert_eq!(
            validate_social_wire_fact_admission(Some(alice_tomb), bob_late_reemit, alice, true, None),
            DomainAdmissionOutcome::Reject
        );
    }
}
