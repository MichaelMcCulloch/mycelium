// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure Gatherings & Events Bounded Context (`mycelium-ui::domain::gatherings`).
//!
//! Houses pure gathering capability verification, delegated-inviter transition authorization,
//! Tier-1 venue resolution, schedule/deadline parsing, and the unified authoritative
//! RSVP status evaluator shared across projections, notifications, and runtime triggers.

use std::collections::{HashMap, HashSet};

use mycelium_caps::{CapGrant, RIGHT_COMMENT, RIGHT_READ, RIGHT_RESHARE, derive_resource_id};
use mycelium_crypto::SuiteId;
use mycelium_data::SpacetimeScope;
use mycelium_data::relational::{EDGE_EVENT, EDGE_GROUP, SpacetimeRelStore, StoredRelFact};
use serde_json::Value;

use super::social_schema::{
    ATTR_EVENT_ANCHOR, ATTR_EVENT_CHECKIN, ATTR_EVENT_RSVP, ATTR_EVENT_VENUE, ATTR_GROUP_INDUCTION,
    ATTR_GROUP_MEMBER, EventAnchor, EventCheckInFacet, EventRsvpFacet, EventVenueFacet,
    GroupAnchor, GroupInductionFacet, GroupJoinPolicy, GroupMemberFacet, GroupRole,
    build_group_member_fact, derive_rsvp_record_id, get_active_group_members, get_group_anchor,
    get_group_member_role, group_member_entity_id, has_active_inbound_pair_no_contact,
    has_superseding_group_member_fact, is_active_group_member,
    is_member_evicted_by_tier2_indictment_at_hlc, is_peer_blocked,
};
use crate::error::UiError;
use crate::verified_kernels::{
    GATHERING_SCHEDULE_ERR_DEADLINE_AFTER_START, GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST,
    GATHERING_SCHEDULE_ERR_DEADLINE_MISSING, GATHERING_SCHEDULE_ERR_END_BEFORE_START,
    GATHERING_SCHEDULE_ERR_INVALID_DEADLINE_MODE, GATHERING_SCHEDULE_ERR_START_IN_PAST,
    GATHERING_SCHEDULE_ERR_START_TOO_FAR, RSVP_DEADLINE_MODE_ABSOLUTE, RSVP_DEADLINE_MODE_NONE,
    RSVP_DEADLINE_MODE_RELATIVE, RSVP_STATUS_NONE, authorize_gathering_invite_mutation,
    authorize_gathering_update, authorize_group_event_epoch_rekey,
    compute_dominating_deactivation_hlc_kernel, effective_rsvp_status, resolve_rsvp_deadline_ms,
    rsvp_lww_supersedes,
};

/// Verifies all embedded `CapGrant` signatures authored by `expected_root` on an [`EventAnchor`].
#[must_use]
pub fn verify_event_anchor_grants(ev: &EventAnchor, expected_root: [u8; 32]) -> bool {
    let mut key_lookup: HashMap<[u8; 32], (u8, Vec<u8>)> = HashMap::new();
    for (rid, vk) in &ev.signer_certs {
        if *blake3::hash(vk).as_bytes() == *rid {
            key_lookup.insert(*rid, (SuiteId::MlKem1024MlDsa87.as_byte(), vk.clone()));
        }
    }
    for raw in &ev.cap_grants_cbor {
        if let Ok(grant) = ciborium::from_reader::<CapGrant, _>(raw.as_slice())
            && grant.issuer_id == expected_root
            && let Some((_, vk)) = key_lookup.get(&expected_root)
            && grant.verify_signature(vk).is_err()
        {
            return false;
        }
    }
    true
}

/// Returns `true` iff `actor_root` is authorized to invite new guests to `ev`.
/// Always returns `false` for Group Events (`ev.parent_group.is_some()`).
#[must_use]
pub fn can_invite_to_event_anchor(ev: &EventAnchor, actor_root: &[u8; 32]) -> bool {
    authorize_gathering_invite_mutation(
        ev.parent_group.is_some(),
        ev.host_root == *actor_root,
        ev.can_invite_roots.contains(actor_root),
        false,
    )
}

/// Authorizes an [`EventAnchor`] update transition via [`authorize_gathering_update`],
/// [`authorize_gathering_invite_mutation`], and [`authorize_group_event_epoch_rekey`]:
/// host may edit all fields (without changing `host_root`), while delegated inviters may only
/// append invitees monotonically without modifying host fields or permissions.
/// On Group Events (`parent_group.is_some()`), invitee and delegation mutations are strictly
/// forbidden and `invited_roots` / `can_invite_roots` may never become non-empty; however, any
/// active member of the parent group scope may re-emit an exact unchanged copy of the Group Event
/// so it is re-keyed onto a new PQ TreeKEM epoch when inducting a late joiner.
#[must_use]
pub fn is_authorized_event_anchor_transition(
    cur_event_id: [u8; 32],
    cur: &EventAnchor,
    inc_event_id: [u8; 32],
    incoming_author: [u8; 32],
    inc: &EventAnchor,
) -> bool {
    let is_host = incoming_author == cur.host_root;
    let is_delegated_inviter = cur.can_invite_roots.contains(&incoming_author);
    let host_unchanged = inc.host_root == cur.host_root;
    let host_fields_unchanged = inc_event_id == cur_event_id
        && inc.title == cur.title
        && inc.description == cur.description
        && inc.starts_unix_s == cur.starts_unix_s
        && inc.ends_unix_s == cur.ends_unix_s
        && inc.timezone_name == cur.timezone_name
        && inc.public_area_hint == cur.public_area_hint
        && inc.ring == cur.ring
        && inc.rsvp_deadline_mode == cur.rsvp_deadline_mode
        && inc.rsvp_deadline_value == cur.rsvp_deadline_value
        && inc.cap_grants_cbor == cur.cap_grants_cbor
        && inc.signer_certs == cur.signer_certs
        && inc.mentions == cur.mentions
        && inc.parent_group == cur.parent_group
        && inc.is_local_island == cur.is_local_island
        && inc.checkin_enabled == cur.checkin_enabled
        && inc.checkin_vk == cur.checkin_vk;
    let permissions_unchanged = inc.can_invite_roots == cur.can_invite_roots;
    let invitees_unchanged = inc.invited_roots == cur.invited_roots;
    let invitees_monotonic = cur
        .invited_roots
        .iter()
        .all(|r| inc.invited_roots.contains(r));

    let is_group_event = cur.parent_group.is_some();
    let parent_group_unchanged = inc.parent_group == cur.parent_group;
    let invite_lists_empty = inc.invited_roots.is_empty() && inc.can_invite_roots.is_empty();

    if is_group_event && (!parent_group_unchanged || !invite_lists_empty) {
        return false;
    }
    if !is_host
        && authorize_group_event_epoch_rekey(
            is_group_event,
            parent_group_unchanged,
            host_unchanged,
            host_fields_unchanged,
            permissions_unchanged,
            invitees_unchanged,
            invite_lists_empty,
        )
    {
        return true;
    }
    let mutates_invites = !invitees_unchanged || !permissions_unchanged;
    if mutates_invites
        && !authorize_gathering_invite_mutation(
            is_group_event,
            is_host,
            is_delegated_inviter,
            !permissions_unchanged,
        )
    {
        return false;
    }
    authorize_gathering_update(
        is_host,
        is_delegated_inviter,
        host_unchanged,
        host_fields_unchanged,
        permissions_unchanged,
        invitees_monotonic,
    )
}

/// Resolves the latest Tier-1 exact venue address stored for `event_id` in `rel`.
#[must_use]
pub fn find_host_exact_venue_in_rel(rel: &SpacetimeRelStore, event_id: &[u8; 32]) -> Option<String> {
    rel.entity_attr_facts(event_id, ATTR_EVENT_VENUE)
        .into_iter()
        .filter(|f| !f.is_tombstone)
        .filter_map(|f| {
            f.decode_value::<EventVenueFacet>()
                .ok()
                .map(|v| ((f.hlc_ms, f.hlc_logical), v.exact_venue_address))
        })
        .max_by_key(|(h, _)| *h)
        .map(|(_, addr)| addr)
}

/// Unified authoritative RSVP status evaluator for `root_id` on `event_id`:
/// - Hosts always evaluate to `RSVP_STATUS_GOING` (`1`).
/// - Combines fast O(1) deterministic record lookup (`get_record`) with reverse-FK fallback
///   resolved under [`rsvp_lww_supersedes`], then applies spacetime deadline `Maybe -> NotGoing`
///   collapse via [`effective_rsvp_status`].
#[must_use]
pub fn evaluate_effective_rsvp_in_rel(
    rel: &SpacetimeRelStore,
    local_board_scope: [u8; 32],
    event_id: &[u8; 32],
    ev: &EventAnchor,
    root_id: &[u8; 32],
    now_spacetime_ms: u64,
) -> u8 {
    let is_host = *root_id == ev.host_root;
    let deadline_ms = resolve_rsvp_deadline_ms(
        ev.starts_unix_s,
        ev.rsvp_deadline_mode,
        ev.rsvp_deadline_value,
        ev.rsvp_deadline_value,
    );
    if is_host {
        return effective_rsvp_status(true, RSVP_STATUS_NONE, 0, deadline_ms, now_spacetime_ms);
    }
    let event_scope = if ev.is_local_island {
        local_board_scope
    } else if let Some(gid) = ev.parent_group {
        SpacetimeScope::group(&gid, 0)
    } else {
        SpacetimeScope::group(event_id, 0)
    };
    let rsvp_eid = derive_rsvp_record_id(event_id, root_id);
    if let Some(fact) = rel
        .get_record(&event_scope, &rsvp_eid)
        .filter(|f| !f.is_tombstone && f.author_root == *root_id)
        && let Ok(rsvp) = fact.decode_value::<EventRsvpFacet>()
    {
        return effective_rsvp_status(false, rsvp.status_code, fact.hlc_ms, deadline_ms, now_spacetime_ms);
    }
    let mut best: Option<(u64, u32, u8)> = None;
    for f in rel.reverse_fk_facts(event_id, EDGE_EVENT, Some(ATTR_EVENT_RSVP)) {
        if !f.is_tombstone
            && f.author_root == *root_id
            && let Ok(r) = f.decode_value::<EventRsvpFacet>()
        {
            let take = match best {
                None => true,
                Some((bm, bl, bc)) => {
                    rsvp_lww_supersedes(bm, bl, bc, 0, f.hlc_ms, f.hlc_logical, r.status_code, 1)
                }
            };
            if take {
                best = Some((f.hlc_ms, f.hlc_logical, r.status_code));
            }
        }
    }
    let (raw_ms, _, raw_code) = best.unwrap_or((0, 0, RSVP_STATUS_NONE));
    effective_rsvp_status(false, raw_code, raw_ms, deadline_ms, now_spacetime_ms)
}

/// Parses an optional JSON RSVP deadline mode (`"none"`/`0`, `"relative"`/`1`, `"absolute"`/`2`).
pub fn parse_rsvp_deadline_mode(val: Option<&Value>) -> Result<u8, UiError> {
    match val {
        None | Some(Value::Null) => Ok(RSVP_DEADLINE_MODE_NONE),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) if v <= u64::from(RSVP_DEADLINE_MODE_ABSOLUTE) => Ok(v as u8),
            _ => Err(UiError::InvalidIpcRequest("Invalid RSVP deadline mode".into())),
        },
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "0" => Ok(RSVP_DEADLINE_MODE_NONE),
            "relative" | "1" => Ok(RSVP_DEADLINE_MODE_RELATIVE),
            "absolute" | "2" => Ok(RSVP_DEADLINE_MODE_ABSOLUTE),
            _ => Err(UiError::InvalidIpcRequest("Invalid RSVP deadline mode".into())),
        },
        Some(_) => Err(UiError::InvalidIpcRequest("Invalid RSVP deadline mode".into())),
    }
}

/// Consumer-clear error message corresponding to a [`crate::verified_kernels::validate_gathering_schedule`] error code.
#[must_use]
pub const fn gathering_schedule_error_message(code: u8) -> &'static str {
    match code {
        GATHERING_SCHEDULE_ERR_START_IN_PAST => "Event start time cannot be in the past",
        GATHERING_SCHEDULE_ERR_START_TOO_FAR => "Event time is too far in the future",
        GATHERING_SCHEDULE_ERR_END_BEFORE_START => "Event end time cannot be before the start time",
        GATHERING_SCHEDULE_ERR_INVALID_DEADLINE_MODE => "Invalid RSVP deadline mode",
        GATHERING_SCHEDULE_ERR_DEADLINE_MISSING => "RSVP deadline is required for the selected mode",
        GATHERING_SCHEDULE_ERR_DEADLINE_IN_PAST => "RSVP deadline cannot be in the past",
        GATHERING_SCHEDULE_ERR_DEADLINE_AFTER_START => "RSVP deadline must be before the event starts",
        _ => "Invalid event schedule",
    }
}

fn delegation_depth_of(
    members: &[GroupMemberFacet],
    founder_root: [u8; 32],
    target_root: [u8; 32],
) -> u8 {
    let mut cur = target_root;
    let mut depth = 0u8;
    let mut visited = HashSet::new();
    while cur != founder_root && depth < 16 {
        if !visited.insert(cur) {
            break;
        }
        let Some(m) = members.iter().find(|x| x.member_root == cur && x.active) else {
            break;
        };
        if m.role.is_steward_or_founder() {
            return depth;
        }
        if m.vouched_by_root == cur {
            break;
        }
        cur = m.vouched_by_root;
        depth = depth.saturating_add(1);
    }
    depth
}

#[must_use]
pub fn can_member_invite_or_vouch(
    anchor: &GroupAnchor,
    members: &[GroupMemberFacet],
    caller_root: [u8; 32],
    caller_role: GroupRole,
) -> bool {
    match anchor.join_policy {
        GroupJoinPolicy::StewardInviteOnly | GroupJoinPolicy::Unknown { .. } => {
            caller_role.is_steward_or_founder()
        }
        GroupJoinPolicy::MemberVouched {
            max_delegation_depth,
        } => {
            caller_role.is_steward_or_founder()
                || delegation_depth_of(members, anchor.founder_root, caller_root)
                    < max_delegation_depth
        }
        GroupJoinPolicy::LocalProximityOpen => true,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn issue_group_cap_grant_cbor(
    founder_root: [u8; 32],
    group_id: [u8; 32],
    issuer_root: [u8; 32],
    grantee_root: [u8; 32],
    max_depth: u8,
    expires_unix_s: u64,
    issuer_sk: &[u8],
) -> Result<Vec<u8>, UiError> {
    let grant = CapGrant::issue_root(
        derive_resource_id(&founder_root, &group_id),
        issuer_root,
        grantee_root,
        RIGHT_READ | RIGHT_COMMENT | RIGHT_RESHARE,
        max_depth,
        0,
        expires_unix_s,
        SuiteId::MlKem1024MlDsa87.as_byte(),
        issuer_sk,
    )?;
    let mut cbor = Vec::with_capacity(256);
    ciborium::into_writer(&grant, &mut cbor)
        .map_err(|e| UiError::InvalidIpcRequest(format!("encode group CapGrant: {e}")))?;
    Ok(cbor)
}

pub type GroupEventPropagationItem = (
    [u8; 32],
    EventAnchor,
    Option<EventRsvpFacet>,
    Option<EventCheckInFacet>,
);

pub struct PendingGroupInductionAdmission {
    pub induction: GroupInductionFacet,
    pub anchor: GroupAnchor,
    pub group_events: Vec<GroupEventPropagationItem>,
}

#[must_use]
pub fn is_unreconciled_accepted_group_induction_in_rel<FRev, FTier>(
    rel: &SpacetimeRelStore,
    lrid: &[u8; 32],
    inductor_reach_tier: u8,
    fact: &StoredRelFact,
    ind: &GroupInductionFacet,
    is_candidate_revoked: FRev,
    candidate_reach_tier: FTier,
) -> bool
where
    FRev: Fn([u8; 32]) -> bool,
    FTier: Fn([u8; 32]) -> u8,
{
    if fact.is_tombstone
        || ind.status_code != mycelium_data::GROUP_INDUCTION_STATUS_ACCEPTED
        || ind.inductor_root != *lrid
        || inductor_reach_tier >= 2
    {
        return false;
    }
    if has_superseding_group_member_fact(
        rel,
        &ind.group_id,
        &ind.candidate_root,
        (fact.hlc_ms, fact.hlc_logical),
    ) || is_active_group_member(rel, &ind.group_id, &ind.candidate_root)
        || is_peer_blocked(rel, &ind.candidate_root)
        || has_active_inbound_pair_no_contact(rel, lrid, &ind.candidate_root)
        || is_candidate_revoked(ind.candidate_root)
    {
        return false;
    }
    let Some((_, anchor)) = get_group_anchor(rel, &ind.group_id) else {
        return false;
    };
    if matches!(anchor.join_policy, GroupJoinPolicy::MemberVouched { .. })
        && (candidate_reach_tier(ind.candidate_root) >= 2
            || is_member_evicted_by_tier2_indictment_at_hlc(rel, &ind.candidate_root, fact.hlc_ms))
    {
        return false;
    }
    let Some(caller_role) = get_group_member_role(rel, &ind.group_id, lrid) else {
        return false;
    };
    if ind.role == GroupRole::Steward {
        caller_role.is_steward_or_founder()
    } else {
        let existing_members = get_active_group_members(rel, &ind.group_id);
        can_member_invite_or_vouch(&anchor, &existing_members, *lrid, caller_role)
    }
}

#[must_use]
pub fn collect_pending_group_induction_admissions_in_rel<FRev, FTier>(
    rel: &SpacetimeRelStore,
    lrid: [u8; 32],
    inductor_reach_tier: u8,
    is_candidate_revoked: FRev,
    candidate_reach_tier: FTier,
) -> Vec<PendingGroupInductionAdmission>
where
    FRev: Fn([u8; 32]) -> bool,
    FTier: Fn([u8; 32]) -> u8,
{
    if inductor_reach_tier >= 2 {
        return Vec::new();
    }
    let mut dedupe_keys: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
    let mut pending = Vec::new();
    for fact in rel.attr_facts(ATTR_GROUP_INDUCTION) {
        if fact.is_tombstone {
            continue;
        }
        let Ok(ind) = fact.decode_value::<GroupInductionFacet>() else {
            continue;
        };
        if !is_unreconciled_accepted_group_induction_in_rel(
            rel,
            &lrid,
            inductor_reach_tier,
            fact,
            &ind,
            &is_candidate_revoked,
            &candidate_reach_tier,
        ) {
            continue;
        }
        let Some((_, anchor)) = get_group_anchor(rel, &ind.group_id) else {
            continue;
        };
        if !dedupe_keys.insert((ind.group_id, ind.candidate_root)) {
            continue;
        }
        let group_events = rel
            .attr_facts(ATTR_EVENT_ANCHOR)
            .into_iter()
            .filter(|f| !f.is_tombstone)
            .filter_map(|ev_fact| {
                let ev = ev_fact.decode_value::<EventAnchor>().ok()?;
                if ev.parent_group != Some(ind.group_id) {
                    return None;
                }
                let ev_id = ev_fact.primary_entity;
                let my_rsvp = rel
                    .reverse_fk_facts(&ev_id, EDGE_EVENT, Some(ATTR_EVENT_RSVP))
                    .into_iter()
                    .filter(|f| !f.is_tombstone && f.author_root == lrid)
                    .max_by_key(|f| (f.hlc_ms, f.hlc_logical))
                    .and_then(|f| f.decode_value::<EventRsvpFacet>().ok());
                let my_checkin = rel
                    .attr_facts(ATTR_EVENT_CHECKIN)
                    .into_iter()
                    .filter(|f| !f.is_tombstone && f.author_root == lrid)
                    .filter_map(|f| {
                        let ci = f.decode_value::<EventCheckInFacet>().ok()?;
                        (ci.event_id == ev_id && ci.attendee_root == lrid)
                            .then_some(((f.hlc_ms, f.hlc_logical), ci))
                    })
                    .max_by_key(|(h, _)| *h)
                    .map(|(_, ci)| ci);
                Some((ev_id, ev, my_rsvp, my_checkin))
            })
            .collect();
        pending.push(PendingGroupInductionAdmission {
            induction: ind,
            anchor,
            group_events,
        });
    }
    pending
}

#[must_use]
pub fn collect_tier2_evicted_members_for_group_in_rel(
    rel: &SpacetimeRelStore,
    gid: [u8; 32],
) -> Vec<([u8; 32], u64, u32)> {
    rel.reverse_fk_facts(&gid, EDGE_GROUP, Some(ATTR_GROUP_MEMBER))
        .into_iter()
        .filter(|f| !f.is_tombstone)
        .filter_map(|f| {
            let gm = f.decode_value::<GroupMemberFacet>().ok()?;
            (gm.group_id == gid
                && gm.active
                && is_member_evicted_by_tier2_indictment_at_hlc(rel, &gm.member_root, f.hlc_ms))
            .then_some((gm.member_root, f.hlc_ms, f.hlc_logical))
        })
        .collect()
}

pub fn deactivate_group_member_in_rel(
    rel: &mut SpacetimeRelStore,
    gid: [u8; 32],
    accused_root: [u8; 32],
    cause_hlc_ms: u64,
    cause_hlc_log: u32,
) -> Option<StoredRelFact> {
    let gm_eid = group_member_entity_id(gid, accused_root);
    let gm_fact = rel.first_entity_attr_fact(&gm_eid, ATTR_GROUP_MEMBER)?.clone();
    if gm_fact.is_tombstone {
        return None;
    }
    let mut gm = gm_fact.decode_value::<GroupMemberFacet>().ok()?;
    if !gm.active {
        return None;
    }
    gm.active = false;
    let (evict_ms, evict_log) = compute_dominating_deactivation_hlc_kernel(
        gm_fact.hlc_ms,
        gm_fact.hlc_logical,
        cause_hlc_ms,
        cause_hlc_log,
    );
    let wf = build_group_member_fact(&gm).ok()?;
    let _ = rel.apply_record(
        gm_fact.scope_id,
        gm_eid,
        gm_fact.author_root,
        evict_ms,
        evict_log,
        false,
        0,
        Some(wf),
    );
    rel.get_record(&gm_fact.scope_id, &gm_eid).cloned()
}

fn escape_ics_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push_str("\\n");
            }
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Converts Unix timestamp seconds to RFC 5545 UTC `"YYYYMMDDTHHMMSSZ"` (Howard Hinnant civil-from-days).
#[must_use]
pub fn format_ics_utc(unix_s: u64) -> String {
    let days = (unix_s / 86_400) as i64;
    let sod = unix_s % 86_400;
    let hh = sod / 3_600;
    let mm = (sod % 3_600) / 60;
    let ss = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Builds an RFC 5545 `VCALENDAR` / `VEVENT` invite string, including `LOCATION` strictly when
/// `revealed_venue` is `Some` (unlocked for host or `Going` attendees).
#[must_use]
pub fn format_event_ics_calendar(
    event_id_hex: &str,
    ev: &EventAnchor,
    now_unix_s: u64,
    revealed_venue: Option<&str>,
) -> String {
    let start_s = if ev.starts_unix_s > 0 { ev.starts_unix_s } else { now_unix_s };
    let end_s = ev
        .ends_unix_s
        .filter(|&e| e > start_s)
        .unwrap_or_else(|| start_s.saturating_add(7_200));
    let title = if ev.title.trim().is_empty() {
        "Mycelium Event"
    } else {
        ev.title.trim()
    };
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".to_string(),
        "PRODID:-//Mycelium//Events//EN".to_string(),
        "CALSCALE:GREGORIAN".to_string(),
        "METHOD:PUBLISH".to_string(),
        "BEGIN:VEVENT".to_string(),
        format!("UID:{}@mycelium", escape_ics_text(event_id_hex)),
        format!("DTSTAMP:{}", format_ics_utc(now_unix_s)),
        format!("DTSTART:{}", format_ics_utc(start_s)),
        format!("DTEND:{}", format_ics_utc(end_s)),
        format!("SUMMARY:{}", escape_ics_text(title)),
    ];
    let desc = ev.description.trim();
    if !desc.is_empty() {
        lines.push(format!("DESCRIPTION:{}", escape_ics_text(desc)));
    }
    if let Some(loc) = revealed_venue.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("LOCATION:{}", escape_ics_text(loc)));
    }
    lines.push("END:VEVENT".to_string());
    lines.push("END:VCALENDAR".to_string());
    format!("{}\r\n", lines.join("\r\n"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::domain::social_schema::{
        build_event_anchor_fact, build_event_rsvp_fact, build_event_venue_fact,
        derive_event_venue_record_id, register_social_schema,
    };
    use crate::domain::visibility::SCOPE_RING_FRIENDS;
    use crate::verified_kernels::{RSVP_STATUS_GOING, RSVP_STATUS_MAYBE, RSVP_STATUS_NOT_GOING};

    fn base_event(host: [u8; 32], deleg: [u8; 32], guest: [u8; 32]) -> EventAnchor {
        EventAnchor {
            host_root: host,
            title: "Roof Dinner".into(),
            description: "Bring dessert".into(),
            starts_unix_s: 10_000,
            ends_unix_s: Some(14_000),
            timezone_name: Some("America/Chicago".into()),
            public_area_hint: "Downtown".into(),
            ring: SCOPE_RING_FRIENDS,
            rsvp_deadline_mode: RSVP_DEADLINE_MODE_RELATIVE,
            rsvp_deadline_value: 2_000, // deadline at 8_000s = 8_000_000ms
            invited_roots: vec![deleg, guest],
            can_invite_roots: vec![deleg],
            cap_grants_cbor: Vec::new(),
            signer_certs: Vec::new(),
            mentions: Vec::new(),
            parent_group: None,
            is_local_island: false,
            checkin_enabled: false,
            checkin_vk: None,
        }
    }

    #[test]
    fn delegated_inviter_transition_and_schedule_mode_parsing() {
        let host = [0x11u8; 32];
        let deleg = [0x22u8; 32];
        let guest1 = [0x33u8; 32];
        let guest2 = [0x44u8; 32];
        let ev_id = [0xAAu8; 32];
        let cur = base_event(host, deleg, guest1);

        // Delegated inviter appending guest2 monotonically succeeds
        let mut inc_ok = cur.clone();
        inc_ok.invited_roots.push(guest2);
        assert!(is_authorized_event_anchor_transition(ev_id, &cur, ev_id, deleg, &inc_ok));

        // Delegated inviter mutating title or dropping guest1 fails
        let mut inc_bad_title = inc_ok.clone();
        inc_bad_title.title = "Hijacked".into();
        assert!(!is_authorized_event_anchor_transition(ev_id, &cur, ev_id, deleg, &inc_bad_title));

        let mut inc_drop = cur.clone();
        inc_drop.invited_roots = vec![deleg];
        assert!(!is_authorized_event_anchor_transition(ev_id, &cur, ev_id, deleg, &inc_drop));

        // Host editing title succeeds, but changing host_root fails
        assert!(is_authorized_event_anchor_transition(ev_id, &cur, ev_id, host, &inc_bad_title));
        let mut inc_host_swap = cur.clone();
        inc_host_swap.host_root = deleg;
        assert!(!is_authorized_event_anchor_transition(ev_id, &cur, ev_id, host, &inc_host_swap));

        // Group event: host may edit title, but invite/delegation mutations are strictly forbidden!
        let mut grp_cur = cur.clone();
        grp_cur.parent_group = Some([0x77u8; 32]);
        grp_cur.invited_roots.clear();
        grp_cur.can_invite_roots.clear();
        assert!(!can_invite_to_event_anchor(&grp_cur, &host));
        assert!(can_invite_to_event_anchor(&cur, &host));
        assert!(can_invite_to_event_anchor(&cur, &deleg));
        let mut grp_title = grp_cur.clone();
        grp_title.title = "Updated Group Event".into();
        assert!(is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, host, &grp_title));
        let mut grp_invite_add = grp_cur.clone();
        grp_invite_add.invited_roots.push(guest2);
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, host, &grp_invite_add));
        let mut grp_deleg_add = grp_cur.clone();
        grp_deleg_add.can_invite_roots.push(deleg);
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, host, &grp_deleg_add));

        // Non-host group member exact unchanged re-emit (TreeKEM epoch re-key on late-joiner induction) succeeds!
        let member_bob = [0x55u8; 32];
        assert!(is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_cur));
        // Exact unchanged re-emit on a non-group event by an unauthorized non-host STILL fails!
        assert!(!is_authorized_event_anchor_transition(ev_id, &cur, ev_id, member_bob, &cur));
        // Non-host member attempting to mutate ANY field of a Group Event is strictly rejected!
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, [0xCCu8; 32], member_bob, &grp_cur));
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_title));
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_invite_add));
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_deleg_add));
        let mut grp_bad_host = grp_cur.clone();
        grp_bad_host.host_root = member_bob;
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_host));
        let mut grp_bad_desc = grp_cur.clone();
        grp_bad_desc.description = "Edited by Bob".into();
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_desc));
        let mut grp_bad_start = grp_cur.clone();
        grp_bad_start.starts_unix_s += 60;
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_start));
        let mut grp_bad_end = grp_cur.clone();
        grp_bad_end.ends_unix_s = None;
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_end));
        let mut grp_bad_tz = grp_cur.clone();
        grp_bad_tz.timezone_name = Some("UTC".into());
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_tz));
        let mut grp_bad_hint = grp_cur.clone();
        grp_bad_hint.public_area_hint = "Elsewhere".into();
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_hint));
        let mut grp_bad_parent = grp_cur.clone();
        grp_bad_parent.parent_group = Some([0x88u8; 32]);
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_parent));
        let mut grp_bad_no_parent = grp_cur.clone();
        grp_bad_no_parent.parent_group = None;
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_no_parent));
        let mut grp_bad_checkin = grp_cur.clone();
        grp_bad_checkin.checkin_enabled = true;
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_checkin));
        let mut grp_bad_mentions = grp_cur.clone();
        grp_bad_mentions.mentions.push(crate::domain::social_schema::MentionRef {
            start_char: 0,
            end_char: 4,
            target_root: member_bob,
        });
        assert!(!is_authorized_event_anchor_transition(ev_id, &grp_cur, ev_id, member_bob, &grp_bad_mentions));

        assert_eq!(parse_rsvp_deadline_mode(None).unwrap(), RSVP_DEADLINE_MODE_NONE);
        assert_eq!(parse_rsvp_deadline_mode(Some(&json!("relative"))).unwrap(), RSVP_DEADLINE_MODE_RELATIVE);
        assert_eq!(parse_rsvp_deadline_mode(Some(&json!(2))).unwrap(), RSVP_DEADLINE_MODE_ABSOLUTE);
        assert!(parse_rsvp_deadline_mode(Some(&json!("bogus"))).is_err());
        assert!(gathering_schedule_error_message(GATHERING_SCHEDULE_ERR_START_IN_PAST).contains("past"));
    }

    #[test]
    fn unified_rsvp_evaluator_host_going_maybe_collapse_and_venue_lookup() {
        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);
        let host = [0x11u8; 32];
        let deleg = [0x22u8; 32];
        let guest = [0x33u8; 32];
        let ev_id = [0xBBu8; 32];
        let local_board = [0xEEu8; 32];
        let ev = base_event(host, deleg, guest);
        let ev_scope = SpacetimeScope::group(&ev_id, 0);

        let _ = rel.apply_record(
            ev_scope,
            ev_id,
            host,
            1_000,
            0,
            false,
            0,
            Some(build_event_anchor_fact(ev_id, &ev).unwrap()),
        );
        // Host always evaluates to Going even without an RSVP record
        assert_eq!(
            evaluate_effective_rsvp_in_rel(&rel, local_board, &ev_id, &ev, &host, 5_000_000),
            RSVP_STATUS_GOING
        );
        assert_eq!(
            evaluate_effective_rsvp_in_rel(&rel, local_board, &ev_id, &ev, &guest, 5_000_000),
            RSVP_STATUS_NONE
        );

        // Guest RSVPs Maybe at t = 5_000_000ms (< 8_000_000ms deadline)
        let rsvp_eid = derive_rsvp_record_id(&ev_id, &guest);
        let _ = rel.apply_record(
            ev_scope,
            rsvp_eid,
            guest,
            5_000_000,
            0,
            false,
            0,
            Some(
                build_event_rsvp_fact(
                    ev_id,
                    guest,
                    &EventRsvpFacet {
                        status_code: RSVP_STATUS_MAYBE,
                        cap_proof_cbor: None,
                        signer_certs: Vec::new(),
                    },
                )
                .unwrap(),
            ),
        );
        assert_eq!(
            evaluate_effective_rsvp_in_rel(&rel, local_board, &ev_id, &ev, &guest, 7_999_999),
            RSVP_STATUS_MAYBE
        );
        // At/after 8_000_000ms deadline, Maybe collapses automatically to NotGoing!
        assert_eq!(
            evaluate_effective_rsvp_in_rel(&rel, local_board, &ev_id, &ev, &guest, 8_000_000),
            RSVP_STATUS_NOT_GOING
        );

        // Exact venue LWW resolution
        let venue_eid = derive_event_venue_record_id(&ev_id);
        let _ = rel.apply_record(
            ev_scope,
            venue_eid,
            host,
            1_000,
            0,
            false,
            0,
            Some(
                build_event_venue_fact(
                    ev_id,
                    &EventVenueFacet {
                        exact_venue_address: "123 Oak St Apt 4B".into(),
                    },
                )
                .unwrap(),
            ),
        );
        assert_eq!(
            find_host_exact_venue_in_rel(&rel, &ev_id).as_deref(),
            Some("123 Oak St Apt 4B")
        );
    }
}
