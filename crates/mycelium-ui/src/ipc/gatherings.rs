// SPDX-License-Identifier: AGPL-3.0-or-later
//! Two-tier gatherings (create, invite, edit, delete, RSVP) IPC handlers.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeSet, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mycelium_caps::{
    CapGrant, RIGHT_COMMENT, RIGHT_READ, RIGHT_RESHARE, derive_resource_id,
};
use mycelium_crypto::SuiteId;
use mycelium_data::relational::EDGE_EVENT;
use mycelium_data::{
    ScopePolicy, SpacetimeScope,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::domain::conversations::{
    parse_rsvp_status, rsvp_status_to_code,
};
use crate::domain::gatherings::{
    format_event_ics_calendar, gathering_schedule_error_message, parse_rsvp_deadline_mode,
};
use crate::domain::social_schema::*;
use crate::error::UiError;
use crate::fabric::port::PutRecordRequest;
use crate::fabric::types::{
    CustodyAckTracking, EntityId, OpaqueRecordPayload, ParentFold, PersistMode, RecordEditKind,
    RootId, ScopeId,
};
use crate::mycblob::parse_bao_root_hex;
use crate::runtime::*;
use crate::verified_kernels::{
    GATHERING_SCHEDULE_ERR_END_BEFORE_START, GATHERING_SCHEDULE_ERR_START_IN_PAST,
    GATHERING_SCHEDULE_ERR_START_TOO_FAR, GATHERING_SCHEDULE_OK, MAX_EVENT_UNIX_S,
    RSVP_DEADLINE_MODE_ABSOLUTE, RSVP_DEADLINE_MODE_NONE, RSVP_DEADLINE_MODE_RELATIVE,
    RSVP_STATUS_GOING, RSVP_STATUS_NONE, authorize_event_venue_checkin,
    authorize_gathering_invite_mutation, is_rsvp_transition_allowed, resolve_rsvp_deadline_ms,
    validate_gathering_schedule,
};

use super::projections::*;

/// Canonical URI prefix for host-presented physical venue check-in QR codes.
pub const EVENT_CHECKIN_URI_PREFIX: &str = "myc://checkin/v1/";

fn fallback_event_scope_policy(ev: &EventAnchor) -> ScopePolicy {
    if ev.is_local_island {
        ScopePolicy::ProximityIsland
    } else if ev.parent_group.is_some() {
        ScopePolicy::ExplicitRatchetMembers
    } else {
        ScopePolicy::ExplicitRoots(ev.invited_roots.clone())
    }
}

impl SovereignUiRuntime {
    /// Exports an RFC 5545 `VCALENDAR` / `VEVENT` `.ics` file for `event_id_raw`, including
    /// `LOCATION` strictly when the local viewer has unlocked `revealed_venue` (host or `Going`).
    pub async fn export_event_ics(&self, event_id_raw: &str) -> Result<String, UiError> {
        self.sync_backend_caches().await;
        let trimmed = event_id_raw.trim();
        let no_prefix = match ConversationKind::from_conversation_id(trimmed) {
            Some((ConversationKind::Event, rest)) => rest,
            Some(_) => {
                return Err(UiError::InvalidIpcRequest(
                    "invalid event identifier".into(),
                ));
            }
            None => trimmed,
        };
        let clean_hex = no_prefix.strip_suffix(".ics").unwrap_or(no_prefix);
        let event_id = parse_bao_root_hex(clean_hex)?;
        let guard = self.social.lock().await;
        let lrid = guard.identity.local_root_id.into_bytes();
        let (_, ev) = get_event_anchor(&guard.rel, &event_id)
            .ok_or_else(|| UiError::InvalidIpcRequest("event not found".into()))?;
        if (ev.is_local_island && !get_self_prefs(&guard.rel).local_board_opted_in)
            || (ev.host_root != lrid && is_peer_blocked(&guard.rel, &ev.host_root))
        {
            return Err(UiError::InvalidIpcRequest("event not found".into()));
        }
        let is_host = ev.host_root == lrid;
        let eff_local = compute_effective_rsvp_for_root_fast(&guard, &event_id, &ev, &lrid);
        let can_view_venue = is_host || eff_local == RSVP_STATUS_GOING;
        let revealed_venue = can_view_venue
            .then(|| find_host_exact_venue(&guard, &event_id))
            .flatten();
        let now_s = spacetime_now_s(&guard);
        Ok(format_event_ics_calendar(
            &hex::encode(event_id),
            &ev,
            now_s,
            revealed_venue.as_deref(),
        ))
    }

    async fn project_single_gathering_json(&self, ev_hex: &str) -> Value {
        let guard = self.social.lock().await;
        parse_bao_root_hex(ev_hex)
            .ok()
            .and_then(|eid| {
                project_single_gathering_by_id(
                    &guard,
                    self.backend.blob_streamer(),
                    &eid,
                    &HashSet::new(),
                    &HashSet::new(),
                )
            })
            .unwrap_or_else(|| json!({ "eventId": ev_hex }))
    }
    pub(super) async fn cmd_gathering_create(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let title = req_str(&payload, &["title"], "missing `title`")?.to_string();
        let description = opt_str(&payload, &["description"])
            .unwrap_or("")
            .to_string();
        let now_s = now_unix_secs();
        let starts_unix_s = match payload.get("startsUnixS") {
            None | Some(Value::Null) => now_s + 3_600,
            Some(v) => v.as_u64().ok_or_else(|| {
                UiError::InvalidIpcRequest("Event start time must be a valid timestamp".into())
            })?,
        };
        let ends_unix_s = match payload.get("endsUnixS") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                UiError::InvalidIpcRequest("Event end time must be a valid timestamp".into())
            })?),
        };
        let timezone_name = opt_str(&payload, &["timezoneName"]).map(ToString::to_string);
        let public_area_hint = opt_str(&payload, &["publicAreaHint"])
            .unwrap_or("")
            .to_string();
        let exact_venue = opt_str(
            &payload,
            &["exactVenueAddress", "secretVenue", "venueAddress", "location"],
        )
        .map(ToString::to_string);
        let ring = parse_ring_to_byte(
            payload
                .get("ring")
                .and_then(Value::as_str)
                .unwrap_or("RING_FRIENDS"),
        );
        let rsvp_deadline_mode = parse_rsvp_deadline_mode(payload.get("rsvpDeadlineMode"))?;
        let rsvp_deadline_value = payload
            .get("rsvpDeadlineValue")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| match rsvp_deadline_mode {
                RSVP_DEADLINE_MODE_RELATIVE => payload
                    .get("rsvpDeadlineOffsetS")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                RSVP_DEADLINE_MODE_ABSOLUTE => payload
                    .get("rsvpDeadlineUnixS")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                _ => 0,
            });
        let rsvp_deadline_value = if rsvp_deadline_mode == RSVP_DEADLINE_MODE_NONE {
            0
        } else {
            rsvp_deadline_value
        };
        let sched_code = validate_gathering_schedule(
            starts_unix_s,
            ends_unix_s.is_some(),
            ends_unix_s.unwrap_or(0),
            rsvp_deadline_mode,
            rsvp_deadline_value,
            now_s,
        );
        if sched_code != GATHERING_SCHEDULE_OK {
            return Err(UiError::InvalidIpcRequest(
                gathering_schedule_error_message(sched_code).into(),
            ));
        }

        let parent_group: Option<[u8; 32]> = opt_hex32(&payload, &["parentGroupId"])?;
        let is_local = payload
            .get("isLocal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let checkin_enabled = payload
            .get("checkinEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if parent_group.is_some() && is_local {
            return Err(UiError::InvalidIpcRequest(
                "An event cannot be both a Group event and a Local board event".into(),
            ));
        }

        let event_id = random_bytes::<32>()?;
        let tier0_scope = if is_local {
            ScopeId::local_board().into_bytes()
        } else if let Some(gid) = parent_group {
            SpacetimeScope::group(&gid, 0)
        } else {
            SpacetimeScope::group(&event_id, 0)
        };
        let invited_specs: Vec<([u8; 32], bool)> = payload
            .get("invitedPeerIds")
            .or_else(|| payload.get("invitedRoots"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| parse_bao_root_hex(s).ok().map(|id| (id, false)))
                    .collect()
            })
            .or_else(|| {
                payload.get("invitees").and_then(Value::as_array).map(|a| {
                    a.iter()
                        .filter_map(|item| {
                            let id = item
                                .as_str()
                                .or_else(|| {
                                    item.get("rootId")
                                        .or_else(|| item.get("peerId"))
                                        .and_then(Value::as_str)
                                })
                                .and_then(|s| parse_bao_root_hex(s).ok())?;
                            let can_inv = item
                                .get("canInvite")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            Some((id, can_inv))
                        })
                        .collect()
                })
            })
            .unwrap_or_default();
        let can_invite_specs_present = invited_specs.iter().any(|(_, can_inv)| *can_inv)
            || payload
                .get("canInviteRoots")
                .or_else(|| payload.get("canInvitePeerIds"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
        if parent_group.is_some() && (!invited_specs.is_empty() || can_invite_specs_present) {
            return Err(UiError::InvalidIpcRequest(
                "group events invite all group members automatically and cannot customize invitees or invite permissions".into(),
            ));
        }

        let (lrid, invited_roots, can_invite_roots, group_custody_roots) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            if is_local && !get_self_prefs(&guard.rel).local_board_opted_in {
                return Err(UiError::InvalidIpcRequest(
                    "Turn on the Local board before creating a nearby event".into(),
                ));
            }
            if let Some(gid) = parent_group {
                if get_group_anchor(&guard.rel, &gid).is_none()
                    || !is_active_group_member(&guard.rel, &gid, &lrid)
                {
                    return Err(UiError::InvalidIpcRequest(
                        "You must be an active member of the group to create a group event".into(),
                    ));
                }
                let grp_members: Vec<[u8; 32]> = get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .collect();
                // Group Events inherit the Group's PQ TreeKEM audience in O(1) without copying `invited_roots`!
                (lrid, Vec::new(), Vec::new(), grp_members)
            } else if is_local {
                super::tribunal::enforce_commons_reach_unrestricted(&guard)?;
                (lrid, Vec::new(), Vec::new(), Vec::new())
            } else {
                if ring == SCOPE_RING_PUBLIC || ring == SCOPE_RING_FOAF {
                    super::tribunal::enforce_commons_reach_unrestricted(&guard)?;
                }
                let mut r_set: BTreeSet<[u8; 32]> = BTreeSet::from([lrid]);
                let mut ci_set: BTreeSet<[u8; 32]> = BTreeSet::new();
                for (c, can_inv) in invited_specs {
                    let res = resolve_id_to_root(&guard, &c);
                    if is_peer_blocked(&guard.rel, &res) {
                        continue;
                    }
                    r_set.insert(res);
                    if can_inv && res != lrid {
                        ci_set.insert(res);
                    }
                }
                let invited_vec: Vec<[u8; 32]> = r_set.into_iter().collect();
                (
                    lrid,
                    invited_vec.clone(),
                    ci_set.into_iter().collect::<Vec<_>>(),
                    invited_vec,
                )
            }
        };

        let typed_scope = ScopeId::from_raw_bytes(tier0_scope);
        if parent_group.is_none() && !is_local {
            let typed_invited: Vec<RootId> = invited_roots
                .iter()
                .copied()
                .map(RootId::from_raw_bytes)
                .collect();
            self.ensure_det_scope(typed_scope, typed_invited).await;
        }

        let (g_encoded, self_auth_fact, venue_req_opt) = {
            let guard = self.social.lock().await;
            let now_s = spacetime_now_s(&guard);
            let rvk = guard.identity.suite03_vk.as_bytes().to_vec();
            let root_grant = CapGrant::issue_root(
                derive_resource_id(&lrid, &event_id),
                lrid,
                lrid,
                RIGHT_READ | RIGHT_COMMENT | RIGHT_RESHARE,
                0,
                0,
                now_s + 30 * 86_400,
                SuiteId::MlKem1024MlDsa87.as_byte(),
                guard.identity.suite03_sk.as_bytes(),
            )?;
            let mut grant_cbor = Vec::new();
            let _ = ciborium::into_writer(&root_grant, &mut grant_cbor);
            let tier1_secret = if exact_venue.is_some() {
                Some(random_bytes::<32>()?)
            } else {
                None
            };
            let (checkin_seed, checkin_vk) = if checkin_enabled {
                let seed = random_bytes::<32>()?;
                let vk = mycelium_crypto::derive_venue_checkin_vk(&seed);
                (Some(seed), Some(vk))
            } else {
                (None, None)
            };
            let self_auth = SelfScopeAuth {
                local_cap_proof_cbor: None,
                cap_grants_cbor: vec![grant_cbor.clone()],
                signer_certs: vec![(lrid, rvk.clone())],
                tier1_secret,
                is_group: false,
                checkin_seed,
            };
            let self_auth_wf = build_self_scope_auth_fact(event_id, &self_auth)?;
            let mentions = pin_mentions_with_payload(
                &guard,
                self.backend.blob_streamer(),
                &payload,
                &description,
            );
            let ev_anchor = EventAnchor {
                host_root: lrid,
                title,
                description,
                starts_unix_s,
                ends_unix_s,
                timezone_name,
                public_area_hint,
                ring,
                rsvp_deadline_mode,
                rsvp_deadline_value,
                invited_roots: invited_roots.clone(),
                can_invite_roots,
                cap_grants_cbor: vec![grant_cbor],
                signer_certs: vec![(lrid, rvk)],
                mentions,
                parent_group,
                is_local_island: is_local,
                checkin_enabled,
                checkin_vk,
            };
            let ev_wf = build_event_anchor_fact(event_id, &ev_anchor)?;
            let venue_req = if let Some(addr) = exact_venue {
                let self_scope = SpacetimeScope::self_root(&lrid);
                let veid = derive_event_venue_record_id(&event_id);
                let v_wf = build_event_venue_fact(
                    event_id,
                    &EventVenueFacet {
                        exact_venue_address: addr,
                    },
                )?;
                let v_payload = encode_rel_wire_fact(&v_wf)?;
                Some(PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(self_scope),
                    entity_id: EntityId::from_raw_bytes(veid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::SelfOnly,
                    payload: OpaqueRecordPayload::from_vec(v_payload),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
            } else {
                None
            };
            (encode_rel_wire_fact(&ev_wf)?, self_auth_wf, venue_req)
        };

        self.put_self_fact(
            derive_self_scope_auth_record_id(&event_id),
            self_auth_fact,
            false,
        )
        .await?;

        let tier0_policy = if is_local {
            ScopePolicy::ProximityIsland
        } else if parent_group.is_some() {
            ScopePolicy::ExplicitRatchetMembers
        } else {
            ScopePolicy::ExplicitRoots(invited_roots.clone())
        };
        let custody_targets: Vec<RootId> = group_custody_roots
            .iter()
            .copied()
            .filter(|&r| r != lrid)
            .map(RootId::from_raw_bytes)
            .collect();
        let track_custody = !custody_targets.is_empty();
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(tier0_scope),
                    entity_id: EntityId::from_raw_bytes(event_id),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: tier0_policy,
                    payload: OpaqueRecordPayload::from_vec(g_encoded),
                    custody_targets: custody_targets.clone(),
                    extra_direct_peers: custody_targets,
                    custody_ack: if track_custody {
                        CustodyAckTracking::Tracked
                    } else {
                        CustodyAckTracking::Untracked
                    },
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        if let Some(vreq) = venue_req_opt {
            let _ = self.commit_record(vreq, PersistMode::Immediate, false).await?;
        }
        let ev_hex = hex::encode(event_id);
        let ev_json = self.project_single_gathering_json(&ev_hex).await;
        self.backend.flush_pending_persistence().await;
        emit_wrapped(&self.events_tx, "gathering_created", ev_json.clone());
        Ok(json!({ "ok": true, "gathering": ev_json }))
    }

    pub(super) async fn cmd_gathering_invite(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let ev_hex = payload
            .get("eventId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `eventId`".into()))?;
        let event_id = parse_bao_root_hex(ev_hex)?;
        let tier0_scope = SpacetimeScope::group(&event_id, 0);
        let invitees: Vec<([u8; 32], bool)> = payload
            .get("invitees")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|item| {
                        let id = item
                            .as_str()
                            .or_else(|| {
                                item.get("rootId")
                                    .or_else(|| item.get("peerId"))
                                    .and_then(Value::as_str)
                            })
                            .and_then(|s| parse_bao_root_hex(s).ok())?;
                        let can_inv = item
                            .get("canInvite")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        Some((id, can_inv))
                    })
                    .collect()
            })
            .or_else(|| {
                payload
                    .get("invitedPeerIds")
                    .or_else(|| payload.get("invitedRoots"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .filter_map(|s| parse_bao_root_hex(s).ok().map(|id| (id, false)))
                            .collect()
                    })
            })
            .unwrap_or_default();

        let (lrid, scope_roots, added_count, orig_edited, encoded) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (orig_fact, mut ev) = get_event_anchor(&guard.rel, &event_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("gathering not found".into()))?;
            let orig_edited = guard
                .record_envelopes
                .get(&(orig_fact.scope_id, orig_fact.record_id))
                .is_some_and(|e| e.is_edited);
            let host_root = ev.host_root;
            let is_host = host_root == lrid;
            if !is_host && is_peer_blocked(&guard.rel, &host_root) {
                return Err(UiError::InvalidIpcRequest(
                    "This account is blocked. Unblock in Settings first.".into(),
                ));
            }
            let is_group_event = ev.parent_group.is_some();
            let is_delegated = ev.can_invite_roots.contains(&lrid);
            let modifies_delegation = invitees.iter().any(|(_, can_inv)| *can_inv);
            if !authorize_gathering_invite_mutation(
                is_group_event,
                is_host,
                is_delegated,
                modifies_delegation,
            ) {
                let msg = if is_group_event {
                    "group events invite all group members automatically and cannot modify invitees or invite permissions"
                } else if modifies_delegation && !is_host {
                    "only the event host can grant invite permissions"
                } else {
                    "not authorized to invite others"
                };
                return Err(UiError::InvalidIpcRequest(msg.into()));
            }
            let mut invited_set: BTreeSet<[u8; 32]> = ev.invited_roots.iter().copied().collect();
            let mut can_inv_set: BTreeSet<[u8; 32]> = ev.can_invite_roots.iter().copied().collect();
            let mut added_count = 0usize;
            for (c, can_inv) in invitees {
                let res = resolve_id_to_root(&guard, &c);
                if is_peer_blocked(&guard.rel, &res) {
                    return Err(UiError::InvalidIpcRequest(
                        "This account is blocked. Unblock in Settings first.".into(),
                    ));
                }
                if invited_set.insert(res) {
                    added_count += 1;
                }
                if is_host && can_inv && res != host_root {
                    can_inv_set.insert(res);
                }
            }
            invited_set.insert(host_root);
            ev.invited_roots = invited_set.into_iter().collect();
            if is_host {
                ev.can_invite_roots = can_inv_set.into_iter().collect();
            }
            let scope_roots = ev.invited_roots.clone();
            let wf = build_event_anchor_fact(event_id, &ev)?;
            (
                lrid,
                scope_roots,
                added_count,
                orig_edited,
                encode_rel_wire_fact(&wf)?,
            )
        };

        let typed_scope = ScopeId::from_raw_bytes(tier0_scope);
        let typed_roots: Vec<RootId> = scope_roots
            .iter()
            .copied()
            .map(RootId::from_raw_bytes)
            .collect();
        self.ensure_det_scope(typed_scope, typed_roots).await;
        let custody: Vec<RootId> = scope_roots
            .iter()
            .copied()
            .filter(|&r| r != lrid)
            .map(RootId::from_raw_bytes)
            .collect();
        let track_custody = !custody.is_empty();
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: typed_scope,
                    entity_id: EntityId::from_raw_bytes(event_id),
                    parent_fold: ParentFold::zero(),
                    edit_kind: if orig_edited {
                        RecordEditKind::Edit
                    } else {
                        RecordEditKind::Genesis
                    },
                    policy: ScopePolicy::ExplicitRoots(scope_roots),
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: if track_custody {
                        CustodyAckTracking::Tracked
                    } else {
                        CustodyAckTracking::Untracked
                    },
                },
                PersistMode::Immediate,
                false,
            )
            .await?;

        let ev_json = self.project_single_gathering_json(ev_hex).await;
        emit_wrapped(&self.events_tx, "gathering_edited", ev_json.clone());
        Ok(json!({
            "ok": true,
            "eventId": ev_hex,
            "invitedCount": added_count,
            "gathering": ev_json
        }))
    }

    pub(super) async fn cmd_gathering_edit(&self, payload: Value) -> Result<Value, UiError> {
        let ev_hex = payload
            .get("eventId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `eventId`".into()))?;
        let event_id = parse_bao_root_hex(ev_hex)?;
        let new_venue = payload
            .get("exactVenueAddress")
            .or_else(|| payload.get("secretVenue"))
            .or_else(|| payload.get("venueAddress"))
            .or_else(|| payload.get("location"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let req_checkin_enabled = payload
            .get("checkinEnabled")
            .or_else(|| payload.get("venueCheckInEnabled"))
            .and_then(Value::as_bool);

        let (
            lrid,
            tier0_scope,
            g_policy,
            g_encoded,
            custody,
            self_auth_upd,
            venue_req_opt,
            going_roots_and_addr,
        ) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (orig_fact, mut ev) = get_event_anchor(&guard.rel, &event_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("gathering not found".into()))?;
            let orig_scope = orig_fact.scope_id;
            let orig_policy = guard
                .record_envelopes
                .get(&(orig_fact.scope_id, orig_fact.record_id))
                .map(|e| e.policy.clone())
                .unwrap_or_else(|| fallback_event_scope_policy(&ev));
            if ev.host_root != lrid {
                return Err(UiError::InvalidIpcRequest(
                    "only host can edit gathering".into(),
                ));
            }
            if let Some(t) = payload.get("title").and_then(Value::as_str) {
                if !t.trim().is_empty() {
                    ev.title = t.trim().to_string();
                }
            }
            if let Some(d) = payload.get("description").and_then(Value::as_str) {
                ev.description = d.trim().to_string();
                ev.mentions = pin_mentions_with_payload(
                    &guard,
                    self.backend.blob_streamer(),
                    &payload,
                    &ev.description,
                );
            }
            let now_s = now_unix_secs();
            let mut starts_changed = false;
            if let Some(s_val) = payload.get("startsUnixS").filter(|v| !v.is_null()) {
                let s = s_val.as_u64().ok_or_else(|| {
                    UiError::InvalidIpcRequest("Event start time must be a valid timestamp".into())
                })?;
                if s != ev.starts_unix_s {
                    if s < now_s {
                        return Err(UiError::InvalidIpcRequest(
                            gathering_schedule_error_message(GATHERING_SCHEDULE_ERR_START_IN_PAST)
                                .into(),
                        ));
                    }
                    if s > MAX_EVENT_UNIX_S {
                        return Err(UiError::InvalidIpcRequest(
                            gathering_schedule_error_message(GATHERING_SCHEDULE_ERR_START_TOO_FAR)
                                .into(),
                        ));
                    }
                    ev.starts_unix_s = s;
                    starts_changed = true;
                }
            }
            if let Some(e_val) = payload.get("endsUnixS") {
                if e_val.is_null() {
                    ev.ends_unix_s = None;
                } else {
                    let e = e_val.as_u64().ok_or_else(|| {
                        UiError::InvalidIpcRequest("Event end time must be a valid timestamp".into())
                    })?;
                    if e < ev.starts_unix_s {
                        return Err(UiError::InvalidIpcRequest(
                            gathering_schedule_error_message(
                                GATHERING_SCHEDULE_ERR_END_BEFORE_START,
                            )
                            .into(),
                        ));
                    }
                    if e > MAX_EVENT_UNIX_S {
                        return Err(UiError::InvalidIpcRequest(
                            gathering_schedule_error_message(GATHERING_SCHEDULE_ERR_START_TOO_FAR)
                                .into(),
                        ));
                    }
                    ev.ends_unix_s = Some(e);
                }
            } else if starts_changed {
                if let Some(e) = ev.ends_unix_s {
                    if e < ev.starts_unix_s {
                        return Err(UiError::InvalidIpcRequest(
                            gathering_schedule_error_message(
                                GATHERING_SCHEDULE_ERR_END_BEFORE_START,
                            )
                            .into(),
                        ));
                    }
                }
            }
            if let Some(tz_val) = payload.get("timezoneName") {
                if tz_val.is_null() {
                    ev.timezone_name = None;
                } else if let Some(tz) = tz_val.as_str() {
                    let trimmed = tz.trim();
                    ev.timezone_name = (!trimmed.is_empty()).then(|| trimmed.to_string());
                }
            }
            if let Some(h) = payload.get("publicAreaHint").and_then(Value::as_str) {
                ev.public_area_hint = h.trim().to_string();
            }
            let prev_mode = ev.rsvp_deadline_mode;
            let prev_val = ev.rsvp_deadline_value;
            let deadline_touched = payload.get("rsvpDeadlineMode").is_some()
                || payload.get("rsvpDeadlineValue").is_some()
                || payload.get("rsvpDeadlineOffsetS").is_some()
                || payload.get("rsvpDeadlineUnixS").is_some();
            if deadline_touched {
                let new_mode = if let Some(mode_val) = payload.get("rsvpDeadlineMode") {
                    parse_rsvp_deadline_mode(Some(mode_val))?
                } else {
                    prev_mode
                };
                let new_val = payload
                    .get("rsvpDeadlineValue")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| match new_mode {
                        RSVP_DEADLINE_MODE_RELATIVE => payload
                            .get("rsvpDeadlineOffsetS")
                            .and_then(Value::as_u64)
                            .unwrap_or(if new_mode == prev_mode { prev_val } else { 0 }),
                        RSVP_DEADLINE_MODE_ABSOLUTE => payload
                            .get("rsvpDeadlineUnixS")
                            .and_then(Value::as_u64)
                            .unwrap_or(if new_mode == prev_mode { prev_val } else { 0 }),
                        _ => 0,
                    });
                ev.rsvp_deadline_mode = new_mode;
                ev.rsvp_deadline_value = if new_mode == RSVP_DEADLINE_MODE_NONE {
                    0
                } else {
                    new_val
                };
            }
            let deadline_changed =
                ev.rsvp_deadline_mode != prev_mode || ev.rsvp_deadline_value != prev_val;
            if deadline_changed
                || (starts_changed && ev.rsvp_deadline_mode != RSVP_DEADLINE_MODE_NONE)
            {
                let code = validate_gathering_schedule(
                    ev.starts_unix_s,
                    ev.ends_unix_s.is_some(),
                    ev.ends_unix_s.unwrap_or(0),
                    ev.rsvp_deadline_mode,
                    ev.rsvp_deadline_value,
                    now_s,
                );
                if code != GATHERING_SCHEDULE_OK
                    && !(code == GATHERING_SCHEDULE_ERR_START_IN_PAST
                        && !starts_changed
                        && ev.rsvp_deadline_mode == RSVP_DEADLINE_MODE_NONE)
                {
                    return Err(UiError::InvalidIpcRequest(
                        gathering_schedule_error_message(code).into(),
                    ));
                }
            }
            let mut auth = get_self_scope_auth(&guard.rel, &event_id).unwrap_or_default();
            let mut auth_dirty = false;
            if let Some(enable_ci) = req_checkin_enabled {
                if enable_ci {
                    ev.checkin_enabled = true;
                    if ev.checkin_vk.is_none() || auth.checkin_seed.is_none() {
                        let seed = random_bytes::<32>()?;
                        ev.checkin_vk = Some(mycelium_crypto::derive_venue_checkin_vk(&seed));
                        auth.checkin_seed = Some(seed);
                        auth_dirty = true;
                    }
                } else {
                    ev.checkin_enabled = false;
                    ev.checkin_vk = None;
                    if auth.checkin_seed.take().is_some() {
                        auth_dirty = true;
                    }
                }
            }
            let audience_roots: Vec<[u8; 32]> = if let Some(gid) = ev.parent_group {
                get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .collect()
            } else {
                ev.invited_roots.clone()
            };
            let custody: Vec<RootId> = audience_roots
                .iter()
                .copied()
                .filter(|&r| r != lrid)
                .map(RootId::from_raw_bytes)
                .collect();
            let (vreq, grant_spec) = if let Some(addr) = new_venue {
                if auth.tier1_secret.is_none() {
                    auth.tier1_secret = Some(random_bytes::<32>()?);
                    auth_dirty = true;
                }
                let self_scope = SpacetimeScope::self_root(&lrid);
                let veid = derive_event_venue_record_id(&event_id);
                let v_wf = build_event_venue_fact(
                    event_id,
                    &EventVenueFacet {
                        exact_venue_address: addr.clone(),
                    },
                )?;
                let vp = encode_rel_wire_fact(&v_wf)?;
                let candidate_roots: BTreeSet<[u8; 32]> = audience_roots
                    .iter()
                    .copied()
                    .chain(
                        guard
                            .rel
                            .reverse_fk_facts(&event_id, EDGE_EVENT, Some(ATTR_EVENT_RSVP))
                            .into_iter()
                            .map(|f| f.author_root),
                    )
                    .collect();
                let going: Vec<[u8; 32]> = candidate_roots
                    .into_iter()
                    .filter(|&rid| {
                        rid != lrid
                            && compute_effective_rsvp_for_root_fast(&guard, &event_id, &ev, &rid)
                                == RSVP_STATUS_GOING
                    })
                    .collect();
                (
                    Some(PutRecordRequest {
                        scope_id: ScopeId::from_raw_bytes(self_scope),
                        entity_id: EntityId::from_raw_bytes(veid),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy: ScopePolicy::SelfOnly,
                        payload: OpaqueRecordPayload::from_vec(vp),
                        custody_targets: Vec::new(),
                        extra_direct_peers: Vec::new(),
                        custody_ack: CustodyAckTracking::Untracked,
                    }),
                    Some((going, addr)),
                )
            } else {
                (None, None)
            };
            let self_auth_upd = if auth_dirty {
                Some(build_self_scope_auth_fact(event_id, &auth)?)
            } else {
                None
            };
            let wf = build_event_anchor_fact(event_id, &ev)?;
            (
                lrid,
                orig_scope,
                orig_policy,
                encode_rel_wire_fact(&wf)?,
                custody,
                self_auth_upd,
                vreq,
                grant_spec,
            )
        };

        if let Some(auth_wf) = self_auth_upd {
            self.put_self_fact(
                derive_self_scope_auth_record_id(&event_id),
                auth_wf,
                false,
            )
            .await?;
        }
        let track_custody = !custody.is_empty();
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(tier0_scope),
                    entity_id: EntityId::from_raw_bytes(event_id),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: g_policy,
                    payload: OpaqueRecordPayload::from_vec(g_encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: if track_custody {
                        CustodyAckTracking::Tracked
                    } else {
                        CustodyAckTracking::Untracked
                    },
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        if let Some(vreq) = venue_req_opt {
            let _ = self.commit_record(vreq, PersistMode::Immediate, false).await?;
        }
        if let Some((going_roots, addr)) = going_roots_and_addr {
            for guest_root in going_roots {
                let _ = grant_tier1_venue_for_guest_with(
                    &self.backend,
                    &self.social,
                    lrid,
                    event_id,
                    guest_root,
                    addr.clone(),
                    PersistMode::Batched,
                )
                .await;
            }
        }
        let ev_json = self.project_single_gathering_json(ev_hex).await;
        self.backend.flush_pending_persistence().await;
        emit_wrapped(&self.events_tx, "gathering_edited", ev_json.clone());
        Ok(json!({ "ok": true, "gathering": ev_json }))
    }

    pub(super) async fn cmd_gathering_delete(&self, payload: Value) -> Result<Value, UiError> {
        let ev_hex = payload
            .get("eventId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `eventId`".into()))?;
        let event_id = parse_bao_root_hex(ev_hex)?;
        let (tier0_scope, policy, custody) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (orig_fact, ev) = get_event_anchor(&guard.rel, &event_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("gathering not found".into()))?;
            if ev.host_root != lrid {
                return Err(UiError::InvalidIpcRequest(
                    "only host can delete gathering".into(),
                ));
            }
            let policy = guard
                .record_envelopes
                .get(&(orig_fact.scope_id, orig_fact.record_id))
                .map(|e| e.policy.clone())
                .unwrap_or_else(|| fallback_event_scope_policy(&ev));
            let custody: Vec<RootId> = if let Some(gid) = ev.parent_group {
                get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root)
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect()
            } else {
                ev.invited_roots
                    .iter()
                    .copied()
                    .filter(|&r| r != lrid)
                    .map(RootId::from_raw_bytes)
                    .collect()
            };
            (orig_fact.scope_id, policy, custody)
        };
        self.delete_and_apply(
            ScopeId::from_raw_bytes(tier0_scope),
            EntityId::from_raw_bytes(event_id),
            ParentFold::zero(),
            policy,
            custody,
        )
        .await?;
        emit_wrapped(&self.events_tx, "gathering_deleted", json!({ "eventId": ev_hex }));
        Ok(json!({ "ok": true, "eventId": ev_hex }))
    }

    pub(super) async fn cmd_gathering_rsvp(&self, payload: Value) -> Result<Value, UiError> {
        let ev_hex = payload
            .get("eventId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `eventId`".into()))?;
        let event_id = parse_bao_root_hex(ev_hex)?;
        let status_code = parse_rsvp_status(
            payload
                .get("status")
                .and_then(Value::as_str)
                .ok_or_else(|| UiError::InvalidIpcRequest("missing `status`".into()))?,
        )?
        .map_or(RSVP_STATUS_NONE, rsvp_status_to_code);
        let (tier0_scope, lrid, host_root, policy, rsvp_eid, custody, encoded, host_venue_opt) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (orig_fact, ev) = get_event_anchor(&guard.rel, &event_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("gathering not found".into()))?;
            let orig_scope = orig_fact.scope_id;
            let orig_policy = guard
                .record_envelopes
                .get(&(orig_fact.scope_id, orig_fact.record_id))
                .map(|e| e.policy.clone())
                .unwrap_or_else(|| fallback_event_scope_policy(&ev));
            let host_root = ev.host_root;
            let is_host = host_root == lrid;
            if !is_host && is_peer_blocked(&guard.rel, &host_root) {
                return Err(UiError::InvalidIpcRequest(
                    "This account is blocked. Unblock in Settings first.".into(),
                ));
            }
            let deadline_ms = resolve_rsvp_deadline_ms(
                ev.starts_unix_s,
                ev.rsvp_deadline_mode,
                ev.rsvp_deadline_value,
                ev.rsvp_deadline_value,
            );
            let now_ms = spacetime_now_ms(&guard);
            if !is_rsvp_transition_allowed(is_host, false, status_code, now_ms, deadline_ms) {
                return Err(UiError::InvalidIpcRequest(
                    "RSVP deadline has closed or transition disallowed".into(),
                ));
            }
            let rsvp_eid = derive_rsvp_record_id(&event_id, &lrid);
            let proof_cbor = get_self_scope_auth(&guard.rel, &event_id)
                .and_then(|a| a.local_cap_proof_cbor);
            let rsvp_wf = build_event_rsvp_fact(
                event_id,
                lrid,
                &EventRsvpFacet {
                    status_code,
                    cap_proof_cbor: proof_cbor,
                    signer_certs: vec![(lrid, guard.identity.suite03_vk.as_bytes().to_vec())],
                },
            )?;
            let mut custody_set: BTreeSet<[u8; 32]> = ev.invited_roots.iter().copied().collect();
            custody_set.insert(host_root);
            if let Some(gid) = ev.parent_group {
                for m in get_active_group_members(&guard.rel, &gid) {
                    custody_set.insert(m.member_root);
                }
            }
            let custody: Vec<RootId> = custody_set
                .into_iter()
                .filter(|&r| r != lrid)
                .map(RootId::from_raw_bytes)
                .collect();
            let host_venue = if is_host && status_code == RSVP_STATUS_GOING {
                find_host_exact_venue(&guard, &event_id)
            } else {
                None
            };
            (
                orig_scope,
                lrid,
                host_root,
                orig_policy,
                rsvp_eid,
                custody,
                encode_rel_wire_fact(&rsvp_wf)?,
                host_venue,
            )
        };

        let typed_scope = ScopeId::from_raw_bytes(tier0_scope);
        if !matches!(
            policy,
            ScopePolicy::ExplicitRatchetMembers | ScopePolicy::ProximityIsland
        ) {
            self.ensure_det_scope(
                typed_scope,
                vec![
                    RootId::from_raw_bytes(lrid),
                    RootId::from_raw_bytes(host_root),
                ],
            )
            .await;
        }
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: typed_scope,
                    entity_id: EntityId::from_raw_bytes(rsvp_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                false,
            )
            .await?;

        if let Some(addr) = host_venue_opt {
            let _ = grant_tier1_venue_for_guest_with(
                &self.backend,
                &self.social,
                lrid,
                event_id,
                lrid,
                addr,
                PersistMode::Batched,
            )
            .await;
        }
        let ev_json = self.project_single_gathering_json(ev_hex).await;
        let _ = reconcile_missing_tier1_venue_grants_with(&self.backend, &self.social, false).await;
        self.backend.flush_pending_persistence().await;
        emit_wrapped(&self.events_tx, "gathering_edited", ev_json.clone());
        Ok(json!({ "ok": true, "gathering": ev_json }))
    }

    pub(super) async fn cmd_gathering_checkin_qr(&self, payload: Value) -> Result<Value, UiError> {
        let ev_hex = payload
            .get("eventId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `eventId`".into()))?;
        let event_id = parse_bao_root_hex(ev_hex)?;
        let (title, checkin_seed) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (_, ev) = get_event_anchor(&guard.rel, &event_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("gathering not found".into()))?;
            if ev.host_root != lrid {
                return Err(UiError::InvalidIpcRequest(
                    "only the event host can present the venue check-in code".into(),
                ));
            }
            if !ev.checkin_enabled {
                return Err(UiError::InvalidIpcRequest(
                    "check-in is not enabled for this event".into(),
                ));
            }
            let seed = get_self_scope_auth(&guard.rel, &event_id)
                .and_then(|a| a.checkin_seed)
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "venue check-in key unavailable on this device".into(),
                    )
                })?;
            let derived_vk = mycelium_crypto::derive_venue_checkin_vk(&seed);
            if ev.checkin_vk != Some(derived_vk) {
                return Err(UiError::InvalidIpcRequest(
                    "venue check-in key does not match this event".into(),
                ));
            }
            (ev.title, Zeroizing::new(seed))
        };
        let mut raw_buf = Zeroizing::new([0u8; 64]);
        raw_buf[..32].copy_from_slice(&event_id);
        raw_buf[32..64].copy_from_slice(&*checkin_seed);
        let uri = format!("{EVENT_CHECKIN_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(*raw_buf));
        let qr_svg = crate::qr_svg::render_qr_svg(uri.as_bytes(), 280)?;
        Ok(json!({
            "ok": true,
            "eventId": hex::encode(event_id),
            "title": title,
            "uri": uri,
            "qrSvg": qr_svg,
        }))
    }

    pub(super) async fn cmd_gathering_checkin_scan(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let raw_uri = req_str(&payload, &["uri"], "missing `uri`")?;
        let b64 = raw_uri.strip_prefix(EVENT_CHECKIN_URI_PREFIX).ok_or_else(|| {
            UiError::InvalidIpcRequest("invalid venue check-in code".into())
        })?;
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| UiError::InvalidIpcRequest("invalid venue check-in code".into()))?,
        );
        if decoded.len() != 64 {
            return Err(UiError::InvalidIpcRequest(
                "invalid venue check-in code".into(),
            ));
        }
        let mut event_id = [0u8; 32];
        event_id.copy_from_slice(&decoded[..32]);
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(&decoded[32..64]);
        drop(decoded);
        let checkin_seed = Zeroizing::new(seed_arr);

        let (orig_scope, orig_policy, lrid, host_root, ev_title, custody, checkin_eid, encoded) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (orig_fact, ev) = get_event_anchor(&guard.rel, &event_id)
                .ok_or_else(|| UiError::InvalidIpcRequest("you are not invited to this event".into()))?;
            let is_host = ev.host_root == lrid;
            let is_invited = !is_host
                && (ev.invited_roots.contains(&lrid)
                    || ev.parent_group.is_some_and(|gid| {
                        is_active_group_member(&guard.rel, &gid, &lrid)
                    })
                    || ev.is_local_island);
            let derived_vk = mycelium_crypto::derive_venue_checkin_vk(&checkin_seed);
            let proof_sig = mycelium_crypto::sign_venue_checkin_proof(&checkin_seed, &event_id, &lrid);
            drop(checkin_seed);
            let vk_matches_and_sig_ok = ev.checkin_vk.is_some_and(|vk| {
                vk == derived_vk
                    && mycelium_crypto::verify_venue_checkin_proof(&vk, &event_id, &lrid, &proof_sig)
            });
            if !authorize_event_venue_checkin(
                ev.checkin_enabled,
                ev.checkin_vk.is_some(),
                is_host,
                is_invited,
                vk_matches_and_sig_ok,
            ) {
                let msg = if is_host {
                    "the host cannot check in as a guest"
                } else if !ev.checkin_enabled || ev.checkin_vk.is_none() {
                    "check-in is not enabled for this event"
                } else if !is_invited {
                    "only invited guests can check in to this event"
                } else {
                    "invalid venue check-in code"
                };
                return Err(UiError::InvalidIpcRequest(msg.into()));
            }
            let orig_policy = guard
                .record_envelopes
                .get(&(orig_fact.scope_id, orig_fact.record_id))
                .map(|e| e.policy.clone())
                .unwrap_or_else(|| fallback_event_scope_policy(&ev));
            let mut custody_set: BTreeSet<[u8; 32]> = BTreeSet::new();
            if let Some(gid) = ev.parent_group {
                for m in get_active_group_members(&guard.rel, &gid) {
                    custody_set.insert(m.member_root);
                }
            } else {
                custody_set.extend(ev.invited_roots.iter().copied());
            }
            custody_set.insert(ev.host_root);
            let custody: Vec<RootId> = custody_set
                .into_iter()
                .filter(|&r| r != lrid)
                .map(RootId::from_raw_bytes)
                .collect();
            let checkin_eid = derive_checkin_record_id(&event_id, &lrid);
            let checkin_wf = build_event_checkin_fact(event_id, lrid, proof_sig.to_vec())?;
            (
                orig_fact.scope_id,
                orig_policy,
                lrid,
                ev.host_root,
                ev.title,
                custody,
                checkin_eid,
                encode_rel_wire_fact(&checkin_wf)?,
            )
        };

        let typed_scope = ScopeId::from_raw_bytes(orig_scope);
        if !matches!(
            orig_policy,
            ScopePolicy::ExplicitRatchetMembers | ScopePolicy::ProximityIsland
        ) {
            self.ensure_det_scope(
                typed_scope,
                vec![
                    RootId::from_raw_bytes(lrid),
                    RootId::from_raw_bytes(host_root),
                ],
            )
            .await;
        }
        let track_custody = !custody.is_empty();
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: typed_scope,
                    entity_id: EntityId::from_raw_bytes(checkin_eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: orig_policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: custody.clone(),
                    extra_direct_peers: custody,
                    custody_ack: if track_custody {
                        CustodyAckTracking::Tracked
                    } else {
                        CustodyAckTracking::Untracked
                    },
                },
                PersistMode::Immediate,
                false,
            )
            .await?;
        let ev_hex = hex::encode(event_id);
        let ev_json = self.project_single_gathering_json(&ev_hex).await;
        self.backend.flush_pending_persistence().await;
        emit_wrapped(
            &self.events_tx,
            "feed_updated",
            json!({ "source": "gathering_checkin_scan", "eventId": ev_hex }),
        );
        Ok(json!({
            "ok": true,
            "status": "checked_in",
            "eventId": ev_hex,
            "title": ev_title,
            "gathering": ev_json,
        }))
    }

}
