// SPDX-License-Identifier: AGPL-3.0-or-later
//! Direct messages, group/event chat, reactions, and conversation inbox IPC handlers.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]


use std::collections::BTreeSet;

use mycelium_data::{
    ScopePolicy, SpacetimeScope,
    derive_canonical_pair_dm_channel,
};
use serde_json::{Value, json};

use crate::domain::contacts_view::{
    active_intro_other_party, find_active_intro_partner_in_rel, is_active_standing_edge,
};
use crate::domain::conversations::{
    ConversationRecord, derive_conversation_id, normalize_handle_key,
};
use crate::domain::posts::compute_reaction_summary;
use crate::domain::social_schema::*;
use crate::error::UiError;
use crate::fabric::port::PutRecordRequest;
use crate::fabric::types::{
    AssetFilename, BlobPlaintext, CustodyAckTracking, EntityId, MimeType, OpaqueRecordPayload,
    PairModeKind, ParentFold, PersistMode, RecordEditKind, RootId, ScopeId,
};
use crate::transport::LivePairTicket;
use crate::media_webp::{PreparedAttachment, compressed_wire_size_ok};
use crate::mycblob::parse_bao_root_hex;
use crate::runtime::*;
use crate::verified_kernels::{
    CONTENT_SURFACE_CHAT, INTRO_STATUS_ACCEPTED, MEDIA_KIND_NONE, admit_attachment_payload,
    authorize_content_tombstone_kernel, decide_chat_send_persistence_and_dial,
};

use super::projections::*;

fn resolve_group_chat_route_members(
    guard: &SocialState,
    lrid: [u8; 32],
    gid: &[u8; 32],
    gscope: &[u8; 32],
    explicit_parts: &[[u8; 32]],
) -> Result<Vec<[u8; 32]>, UiError> {
    if let Some((_, ga)) = get_group_anchor(&guard.rel, gid) {
        if !ga.chat_enabled {
            return Err(UiError::InvalidIpcRequest(
                "Chat is disabled for this group".into(),
            ));
        }
        if !is_active_group_member(&guard.rel, gid, &lrid) {
            return Err(UiError::InvalidIpcRequest(
                "You are not an active member of this group".into(),
            ));
        }
        return Ok(std::iter::once(lrid)
            .chain(
                get_active_group_members(&guard.rel, gid)
                    .into_iter()
                    .map(|m| resolve_id_to_root(guard, &m.member_root)),
            )
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect());
    }
    let base_members = get_channel_meta(&guard.rel, gscope)
        .map(|(_, cm)| cm.member_roots)
        .unwrap_or_else(|| explicit_parts.to_vec());
    Ok(std::iter::once(lrid)
        .chain(
            base_members
                .into_iter()
                .chain(explicit_parts.iter().copied())
                .map(|r| resolve_id_to_root(guard, &r)),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn derive_chat_receipt_target_from_record(
    guard: &SocialState,
    channel_scope: [u8; 32],
    scope_id: ScopeId,
    record_policy: &ScopePolicy,
    peer_authors: &[[u8; 32]],
    event_id_opt: Option<[u8; 32]>,
    participant_roots: &[[u8; 32]],
) -> (ScopePolicy, ReceiptScopeInit, Vec<RootId>, Vec<RootId>) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let custody_targets: Vec<RootId> = peer_authors
        .iter()
        .copied()
        .filter(|&r| r != lrid)
        .map(RootId::from_raw_bytes)
        .collect();

    let mut root_set: BTreeSet<[u8; 32]> = BTreeSet::from([lrid]);
    match record_policy {
        ScopePolicy::Pair(a, b) => {
            root_set.insert(*a);
            root_set.insert(*b);
        }
        ScopePolicy::ExplicitRoots(rs) => {
            root_set.extend(rs.iter().copied());
        }
        _ => {}
    }
    if let Some((_, cm)) = get_channel_meta(&guard.rel, &channel_scope) {
        let is_formal_group = matches!(
            cm.kind,
            ChannelKind::Group(gid) if get_group_anchor(&guard.rel, &gid).is_some()
        );
        if !is_formal_group {
            root_set.extend(cm.member_roots);
        }
    }
    if let Some(ev_id) = event_id_opt
        && let Some((_, ev)) = get_event_anchor(&guard.rel, &ev_id)
    {
        root_set.insert(ev.host_root);
        root_set.extend(ev.invited_roots);
        if let Some(gid) = ev.parent_group {
            root_set.extend(
                get_active_group_members(&guard.rel, &gid)
                    .into_iter()
                    .map(|m| m.member_root),
            );
        }
    }
    root_set.extend(participant_roots.iter().chain(peer_authors.iter()).copied());
    let roots: Vec<[u8; 32]> = root_set.into_iter().collect();
    let extra_direct_peers: Vec<RootId> = roots
        .iter()
        .copied()
        .filter(|&r| r != lrid)
        .map(RootId::from_raw_bytes)
        .collect();
    let typed_roots: Vec<RootId> = roots.iter().copied().map(RootId::from_raw_bytes).collect();

    let (policy, init) = match record_policy {
        ScopePolicy::Pair(a, b) => {
            let (min_r, max_r) = sorted_root_pair(*a, *b);
            (
                ScopePolicy::Pair(min_r, max_r),
                ReceiptScopeInit::Deterministic {
                    scope_id,
                    writers: vec![
                        RootId::from_raw_bytes(min_r),
                        RootId::from_raw_bytes(max_r),
                    ],
                },
            )
        }
        ScopePolicy::ExplicitRatchetMembers => (
            ScopePolicy::ExplicitRatchetMembers,
            ReceiptScopeInit::ExplicitRatchet {
                scope_id,
                members: typed_roots,
            },
        ),
        ScopePolicy::ExplicitRoots(_) => (
            ScopePolicy::ExplicitRoots(roots),
            ReceiptScopeInit::Deterministic {
                scope_id,
                writers: typed_roots,
            },
        ),
        ScopePolicy::ProximityIsland => (ScopePolicy::ProximityIsland, ReceiptScopeInit::Skip),
        other => (
            other.clone(),
            ReceiptScopeInit::Deterministic {
                scope_id,
                writers: typed_roots,
            },
        ),
    };
    (policy, init, custody_targets, extra_direct_peers)
}

impl SovereignUiRuntime {
    pub(super) async fn cmd_chat_send(&self, payload: Value) -> Result<Value, UiError> {
        self.sync_backend_caches().await;
        let body = payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let reply_to_id = payload
            .get("replyToId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let (local_rid, now_s_pre, quote_cand) = {
            let g = self.social.lock().await;
            (
                g.identity.local_root_id.into_bytes(),
                spacetime_now_s(&g),
                resolve_shared_post_from_payload(&g, &payload),
            )
        };
        let media = decode_media_payload(
            self.backend.blob_streamer(),
            &payload,
            true,
            local_rid,
            now_s_pre,
        )?;
        let comp_len = media
            .as_ref()
            .map(|m| compressed_wire_size_ok(&m.bytes))
            .transpose()?
            .unwrap_or(0);
        let media_code = media
            .as_ref()
            .map_or(MEDIA_KIND_NONE, PreparedAttachment::kind_code);
        if !admit_attachment_payload(
            body.len(),
            comp_len,
            quote_cand.is_some(),
            false,
            media_code,
            true,
        ) {
            return Err(UiError::InvalidIpcRequest(
                if body.is_empty() && media.is_none() && quote_cand.is_none() {
                    "message body empty".into()
                } else {
                    "Compressed attachment exceeds 12 MB network limit".into()
                },
            ));
        }

        let explicit_ch = payload
            .get("conversationId")
            .or_else(|| payload.get("channel"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let recipient_pid = payload
            .get("recipientPeerId")
            .or_else(|| payload.get("peerId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let event_id_opt = payload
            .get("eventId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_bao_root_hex)
            .transpose()?;
        let group_id_opt = payload
            .get("groupId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_bao_root_hex)
            .transpose()?;
        let explicit_parts: Vec<[u8; 32]> = payload
            .get("participantPeerIds")
            .or_else(|| payload.get("participantRootIds"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| parse_bao_root_hex(s).ok())
                    .collect()
            })
            .unwrap_or_default();
        let participant_handles: Vec<String> = payload
            .get("participantHandles")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let conv_title = payload
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        struct DmDialPlan {
            do_inline_promo: bool,
            bg_dial: Option<(String, PairModeKind)>,
        }
        enum ChatRoute {
            Event([u8; 32]),
            Group(String, Vec<[u8; 32]>),
            Dm([u8; 32], DmDialPlan),
        }

        let route = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let lrid = guard.identity.local_root_id.into_bytes();
            let _typed_lrid = guard.identity.local_root_id;
            if let Some(ev_id) = event_id_opt {
                ChatRoute::Event(ev_id)
            } else if let Some(gid) = group_id_opt {
                let ch = format!("grp:{}", hex::encode(gid));
                let (_, gscope) = derive_group_scope(&ch);
                let final_roots =
                    resolve_group_chat_route_members(&guard, lrid, &gid, &gscope, &explicit_parts)?;
                ChatRoute::Group(ch, final_roots)
            } else if let Some((ConversationKind::Event, ev_hex)) =
                explicit_ch.as_deref().and_then(ConversationKind::from_conversation_id)
            {
                let ev_id = parse_bao_root_hex(ev_hex)?;
                ChatRoute::Event(ev_id)
            } else if let Some(ch) = explicit_ch.as_deref().filter(|c| {
                matches!(
                    ConversationKind::from_conversation_id(c),
                    Some((ConversationKind::Group, _))
                )
            }) {
                let (gid, gscope) = derive_group_scope(ch);
                let final_roots =
                    resolve_group_chat_route_members(&guard, lrid, &gid, &gscope, &explicit_parts)?;
                ChatRoute::Group(ch.to_string(), final_roots)
            } else {
                let distinct_other_roots: BTreeSet<[u8; 32]> = explicit_parts
                    .iter()
                    .map(|r| resolve_id_to_root(&guard, r))
                    .filter(|&resolved| resolved != lrid)
                    .collect();
                if distinct_other_roots.len() >= 2 {
                    let sorted: Vec<[u8; 32]> = std::iter::once(lrid)
                        .chain(distinct_other_roots)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let group_keys: Vec<String> = sorted.iter().map(hex::encode).collect();
                    let ch = derive_conversation_id(&group_keys, None);
                    ChatRoute::Group(ch, sorted)
                } else {
                    let convs = derive_conversation_records(&guard, mycblob);
                    let followed = collect_followed_authors_list(&guard, mycblob);
                    let partner_root = explicit_ch
                        .as_deref()
                        .and_then(|ch| {
                            convs
                                .iter()
                                .find(|(c, _, _)| c.id == ch)
                                .and_then(|(c, _, _)| c.partner_peer_id.as_deref())
                                .and_then(|h| parse_bao_root_hex(h).ok())
                                .map(|pid| resolve_id_to_root(&guard, &pid))
                                .or_else(|| {
                                    guard
                                        .rel
                                        .attr_facts(ATTR_CONTENT_ANCHOR)
                                        .into_iter()
                                        .find_map(|f| {
                                            let a = f.decode_value::<ContentAnchor>().ok()?;
                                            if let ContentSurface::ChatMsg {
                                                channel_id,
                                                channel_kind: ChannelKind::DmPair(r1, r2),
                                                ..
                                            } = a.surface
                                            {
                                                if channel_id == ch {
                                                    return (r1 != lrid)
                                                        .then_some(r1)
                                                        .or_else(|| (r2 != lrid).then_some(r2));
                                                }
                                            }
                                            None
                                        })
                                })
                                .or_else(|| {
                                    join_state_contacts_6nf(&guard)
                                        .into_iter()
                                        .find(|row| {
                                            row.root_id != lrid
                                                && derive_canonical_pair_dm_channel(
                                                    &lrid,
                                                    &row.root_id,
                                                ) == ch
                                        })
                                        .map(|row| row.root_id)
                                })
                                .or_else(|| {
                                    find_active_intro_partner_in_rel(&guard.rel, &lrid, |r, _, _, _| {
                                        derive_canonical_pair_dm_channel(&lrid, &r) == ch
                                    })
                                })
                        })
                        .or_else(|| {
                            recipient_pid
                                .as_deref()
                                .and_then(|h| parse_bao_root_hex(h).ok())
                                .map(|pid| resolve_id_to_root(&guard, &pid))
                                .filter(|r| *r != lrid)
                        })
                        .or_else(|| {
                            explicit_parts
                                .iter()
                                .map(|id| resolve_id_to_root(&guard, id))
                                .find(|r| *r != lrid)
                        })
                        .or_else(|| {
                            participant_handles.iter().find_map(|hdl| {
                                let norm = normalize_handle_key(hdl);
                                if norm.is_empty() {
                                    return None;
                                }
                                join_state_contacts_6nf(&guard)
                                    .into_iter()
                                    .find(|row| {
                                        row.root_id != lrid
                                            && normalize_handle_key(&row.handle) == norm
                                    })
                                    .map(|row| row.root_id)
                                    .or_else(|| {
                                        followed
                                            .iter()
                                            .find(|(rid, fa)| {
                                                *rid != lrid && normalize_handle_key(&fa.handle) == norm
                                            })
                                            .map(|(rid, _)| *rid)
                                    })
                                    .or_else(|| {
                                        find_active_intro_partner_in_rel(
                                            &guard.rel,
                                            &lrid,
                                            |_, _, h, _| normalize_handle_key(h) == norm,
                                        )
                                    })
                            })
                        })
                        .or_else(|| {
                            explicit_ch
                                .as_deref()
                                .and_then(|ch| match ConversationKind::from_conversation_id(ch) {
                                    Some((ConversationKind::Dm, rest)) => Some(rest),
                                    _ => None,
                                })
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .and_then(|suffix| {
                                    let norm_suffix = normalize_handle_key(suffix);
                                    let suffix_lower = suffix.to_ascii_lowercase();
                                    join_state_contacts_6nf(&guard)
                                        .into_iter()
                                        .find(|row| {
                                            row.root_id != lrid
                                                && ((!norm_suffix.is_empty()
                                                    && normalize_handle_key(&row.handle)
                                                        == norm_suffix)
                                                    || hex::encode(row.primary_device_id)
                                                        .starts_with(&suffix_lower)
                                                    || hex::encode(row.root_id)
                                                        .starts_with(&suffix_lower))
                                        })
                                        .map(|row| row.root_id)
                                        .or_else(|| {
                                            find_active_intro_partner_in_rel(
                                                &guard.rel,
                                                &lrid,
                                                |r, p, h, _| {
                                                    (!norm_suffix.is_empty()
                                                        && normalize_handle_key(h) == norm_suffix)
                                                        || hex::encode(p).starts_with(&suffix_lower)
                                                        || hex::encode(r).starts_with(&suffix_lower)
                                                },
                                            )
                                        })
                                })
                        })
                        .ok_or_else(|| {
                            UiError::InvalidIpcRequest("missing recipient or conversation".into())
                        })?;

                    let typed_partner = RootId::from_raw_bytes(partner_root);
                    let partner_edge = get_self_peer_edge(&guard.rel, &partner_root);
                    if partner_edge.is_blocked() || is_peer_blocked(&guard.rel, &partner_root) {
                        return Err(UiError::InvalidIpcRequest(
                            "This account is blocked. Unblock in Settings first.".into(),
                        ));
                    }
                    if has_active_inbound_pair_no_contact(&guard.rel, &lrid, &partner_root) {
                        return Err(UiError::InvalidIpcRequest(
                            "Messages cannot be sent to this account.".into(),
                        ));
                    }
                    let is_standing_contact = is_active_standing_edge(&partner_edge)
                        || guard.presence.get(&typed_partner).is_some_and(|p| {
                            p.online.is_online()
                                && !p.revocation.is_revoked()
                                && !p.mode.is_soft_bridge()
                        });
                    let mut matched_intro_uri: Option<String> =
                        partner_edge.standing_ticket_hint().map(ToString::to_string);
                    let mut any_intro_accepted = partner_edge.is_intro_accepted();
                    for f in guard.rel.attr_facts(ATTR_INTRODUCTION) {
                        let Ok(intro) = f.decode_value::<IntroductionFacet>() else {
                            continue;
                        };
                        if let Some((r, _, _, uri)) = active_intro_other_party(&intro, &lrid) {
                            if r == partner_root {
                                if intro.status_code == INTRO_STATUS_ACCEPTED {
                                    any_intro_accepted = true;
                                }
                                if !uri.is_empty()
                                    && (matched_intro_uri.is_none()
                                        || intro.status_code == INTRO_STATUS_ACCEPTED)
                                {
                                    matched_intro_uri = Some(uri.to_string());
                                }
                            }
                        }
                    }
                    let desired_mode = if is_standing_contact || any_intro_accepted {
                        PairModeKind::StandingContact
                    } else {
                        PairModeKind::SoftBridge
                    };
                    let active_presence = guard
                        .presence
                        .get(&typed_partner)
                        .filter(|p| !p.revocation.is_revoked());
                    let needs_online_mode_promotion = active_presence.is_some_and(|p| {
                        p.online.is_online()
                            && p.mode.is_soft_bridge()
                            && !desired_mode.is_soft_bridge()
                    });
                    let already_online_with_desired_mode = active_presence.is_some_and(|p| {
                        p.online.is_online()
                            && (!p.mode.is_soft_bridge() || desired_mode.is_soft_bridge())
                    });
                    let (do_inline_promo, spawn_bg_dial, _) = decide_chat_send_persistence_and_dial(
                        already_online_with_desired_mode,
                        needs_online_mode_promotion,
                        matched_intro_uri.is_some(),
                        false,
                    );
                    let dial_plan = DmDialPlan {
                        do_inline_promo,
                        bg_dial: spawn_bg_dial
                            .then_some(matched_intro_uri)
                            .flatten()
                            .map(|uri| (uri, desired_mode)),
                    };
                    ChatRoute::Dm(partner_root, dial_plan)
                }
            }
        };

        // Enforce private-group quote-leak prohibition BEFORE promoting/dialing peers or mutating scopes (`SM-39`).
        if let Some(src_gid) = quote_cand.as_ref().and_then(|q| q.source_group_id) {
            let target_group_matches = match &route {
                ChatRoute::Group(ch, _) => derive_group_scope(ch).0 == src_gid,
                ChatRoute::Dm(..) | ChatRoute::Event(..) => false,
            };
            if !target_group_matches {
                return Err(UiError::InvalidIpcRequest(
                    "Private group posts cannot be shared outside their group".into(),
                ));
            }
        }

        let eid = random_bytes::<32>()?;
        let msg_id = hex::encode(eid);
        let (
            scope_id,
            channel_scope_id,
            channel,
            channel_kind,
            participants,
            policy,
            custody_targets,
            maybe_group_meta,
        ) = match route {
            ChatRoute::Event(ev_id) => {
                let (ev, group_members) = {
                    let guard = self.social.lock().await;
                    let ev = get_event_anchor(&guard.rel, &ev_id)
                        .map(|(_, e)| e)
                        .ok_or_else(|| UiError::InvalidIpcRequest("event not found".into()))?;
                    let members = ev.parent_group.map(|gid| {
                        get_active_group_members(&guard.rel, &gid)
                            .into_iter()
                            .map(|m| m.member_root)
                            .collect::<Vec<_>>()
                    });
                    (ev, members)
                };
                let channel_scope_id = SpacetimeScope::group(&ev_id, 0);
                if let Some(gid) = ev.parent_group {
                    let tier0_scope = SpacetimeScope::group(&gid, 0);
                    let writers: Vec<[u8; 32]> = group_members
                        .unwrap_or_default()
                        .into_iter()
                        .chain(std::iter::once(ev.host_root))
                        .chain(std::iter::once(local_rid))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let custody: Vec<[u8; 32]> = writers
                        .iter()
                        .copied()
                        .filter(|&r| r != local_rid)
                        .collect();
                    (
                        tier0_scope,
                        channel_scope_id,
                        format!("evt:{}", hex::encode(ev_id)),
                        ChannelKind::Event(ev_id),
                        writers,
                        ScopePolicy::ExplicitRatchetMembers,
                        custody,
                        None,
                    )
                } else if ev.is_local_island {
                    let tier0_scope = ScopeId::local_board().into_bytes();
                    (
                        tier0_scope,
                        channel_scope_id,
                        format!("evt:{}", hex::encode(ev_id)),
                        ChannelKind::Event(ev_id),
                        vec![local_rid],
                        ScopePolicy::ProximityIsland,
                        Vec::new(),
                        None,
                    )
                } else {
                    let tier0_scope = channel_scope_id;
                    let writers: Vec<[u8; 32]> = ev
                        .invited_roots
                        .iter()
                        .copied()
                        .chain(std::iter::once(ev.host_root))
                        .chain(std::iter::once(local_rid))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let typed_scope = ScopeId::from_raw_bytes(tier0_scope);
                    let typed_writers: Vec<RootId> =
                        writers.iter().copied().map(RootId::from_raw_bytes).collect();
                    self.ensure_det_scope(typed_scope, typed_writers).await;
                    let custody: Vec<[u8; 32]> = writers
                        .iter()
                        .copied()
                        .filter(|&r| r != local_rid)
                        .collect();
                    (
                        tier0_scope,
                        channel_scope_id,
                        format!("evt:{}", hex::encode(ev_id)),
                        ChannelKind::Event(ev_id),
                        writers.clone(),
                        ScopePolicy::ExplicitRoots(writers),
                        custody,
                        None,
                    )
                }
            }
            ChatRoute::Group(ch, mut parts) => {
                parts.sort();
                parts.dedup();
                let (gid, gscope) = derive_group_scope(&ch);
                let typed_gscope = ScopeId::from_raw_bytes(gscope);
                let is_formal_group = {
                    let guard = self.social.lock().await;
                    get_group_anchor(&guard.rel, &gid).is_some()
                };
                let cur_ep = self.backend.current_scope_epoch(typed_gscope).await.get();
                if !is_formal_group && cur_ep == 0 {
                    let typed_parts: Vec<RootId> =
                        parts.iter().copied().map(RootId::from_raw_bytes).collect();
                    self.backend
                        .ensure_explicit_ratchet_scope(
                            typed_gscope,
                            typed_parts,
                            Vec::new(),
                        )
                        .await?;
                }
                let needs_meta_update = {
                    let guard = self.social.lock().await;
                    match get_channel_meta(&guard.rel, &gscope) {
                        None => true,
                        Some((_, cur)) => {
                            let title_changed = conv_title.is_some() && cur.title != conv_title;
                            let members_changed = cur.member_roots.len() != parts.len()
                                || parts.iter().any(|r| !cur.member_roots.contains(r));
                            title_changed || members_changed
                        }
                    }
                };
                let meta_opt = needs_meta_update.then(|| ChannelMetaFacet {
                    channel_id: ch.clone(),
                    kind: ChannelKind::Group(gid),
                    title: conv_title.clone(),
                    member_roots: parts.clone(),
                });
                let custody: Vec<[u8; 32]> =
                    parts.iter().copied().filter(|&r| r != local_rid).collect();
                (
                    gscope,
                    gscope,
                    ch,
                    ChannelKind::Group(gid),
                    parts,
                    ScopePolicy::ExplicitRatchetMembers,
                    custody,
                    meta_opt,
                )
            }
            ChatRoute::Dm(partner_root, dial_plan) => {
                if dial_plan.do_inline_promo {
                    self.backend
                        .promote_peer_to_standing(RootId::from_raw_bytes(partner_root))
                        .await;
                }
                if let Some((ticket_uri, mode)) = dial_plan.bg_dial
                    && let Ok(ticket) = LivePairTicket::decode_uri(&ticket_uri)
                {
                    self.backend.spawn_dial_ticket(ticket, mode);
                }
                let scope = SpacetimeScope::pair(&local_rid, &partner_root);
                let typed_scope = ScopeId::from_raw_bytes(scope);
                self.ensure_det_scope(
                    typed_scope,
                    vec![
                        RootId::from_raw_bytes(local_rid),
                        RootId::from_raw_bytes(partner_root),
                    ],
                )
                .await;
                let (min_r, max_r) = sorted_root_pair(local_rid, partner_root);
                (
                    scope,
                    scope,
                    derive_canonical_pair_dm_channel(&local_rid, &partner_root),
                    ChannelKind::DmPair(min_r, max_r),
                    vec![local_rid, partner_root],
                    ScopePolicy::Pair(min_r, max_r),
                    vec![partner_root],
                    None,
                )
            }
        };

        let typed_custody: Vec<RootId> = custody_targets
            .into_iter()
            .map(RootId::from_raw_bytes)
            .collect();

        // 6NF Channel Metadata: publish once per group channel (never repeated per message!)
        if let Some(meta) = maybe_group_meta {
            let meta_eid = derive_channel_meta_record_id(&scope_id);
            let meta_wf = build_channel_meta_fact(scope_id, &meta)?;
            let meta_encoded = encode_rel_wire_fact(&meta_wf)?;
            let _ = self
                .commit_record(
                    PutRecordRequest {
                        scope_id: ScopeId::from_raw_bytes(scope_id),
                        entity_id: EntityId::from_raw_bytes(meta_eid),
                        parent_fold: ParentFold::zero(),
                        edit_kind: RecordEditKind::Edit,
                        policy: policy.clone(),
                        payload: OpaqueRecordPayload::from_vec(meta_encoded),
                        custody_targets: typed_custody.clone(),
                        extra_direct_peers: typed_custody.clone(),
                        custody_ack: CustodyAckTracking::Untracked,
                    },
                    PersistMode::Batched,
                    true,
                )
                .await;
        }

        // CAS Media & Quoted Fallback Media (published once per scope by content-addressed `Cid`)
        let media_ref = if let Some(ref att) = media {
            if let (Ok(fname), Ok(mtype)) = (
                AssetFilename::try_from_str(&att.filename),
                MimeType::try_from_str(&att.mime),
            ) {
                let _ = self.backend.put_blob(
                    &fname,
                    &mtype,
                    &BlobPlaintext::from_slice(&att.bytes),
                );
            }
            Some(
                self.publish_media_cas_if_needed(
                    scope_id,
                    policy.clone(),
                    typed_custody.clone(),
                    typed_custody.clone(),
                    att,
                )
                .await?,
            )
        } else {
            None
        };
        if let Some(ref qc) = quote_cand {
            self.ensure_quote_fallback_media_in_scope(
                scope_id,
                policy.clone(),
                typed_custody.clone(),
                typed_custody.clone(),
                qc,
            )
            .await?;
        }

        let encoded = {
            let guard = self.social.lock().await;
            let mentions =
                pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, &body);
            let anchor = ContentAnchor {
                surface: ContentSurface::ChatMsg {
                    channel_scope: channel_scope_id,
                    channel_id: channel.clone(),
                    channel_kind,
                    reply_to: reply_to_id.as_deref().map(derive_entity_id),
                },
                body,
                repost_of: None,
                quote_of: quote_cand.map(|q| q.quote_ref),
                media: media_ref,
                mentions,
                external_id: None,
                pseudonym_seal_cbor: None,
                pseudonym_label: None,
            };
            let wf = build_content_anchor_fact(eid, local_rid, &anchor)?;
            encode_rel_wire_fact(&wf)?
        };

        let track_custody = !typed_custody.is_empty();
        let sent_rec = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets: typed_custody.clone(),
                    extra_direct_peers: typed_custody,
                    custody_ack: if track_custody {
                        CustodyAckTracking::Tracked
                    } else {
                        CustodyAckTracking::Untracked
                    },
                },
                PersistMode::Batched,
                false,
            )
            .await?;
        let sent_stamp = (sent_rec.hlc.physical.get(), sent_rec.hlc.logical.get());

        let (msg_json, closeness_updates, read_wm_edge_opt) = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let updates: Vec<([u8; 32], SelfPeerClosenessFacet)> = participants
                .iter()
                .copied()
                .filter(|&pr| pr != local_rid)
                .filter_map(|pr| {
                    compute_closeness_impulse_facet(&guard, &pr, true, 65_536).map(|f| (pr, f))
                })
                .collect();
            let mut ch_edge = get_self_channel_edge(&guard.rel, &channel_scope_id);
            let wm_advanced = ch_edge
                .local_read_watermark
                .is_none_or(|prev| sent_stamp > prev);
            let read_wm_edge_opt = wm_advanced.then(|| {
                if ch_edge.channel_id.is_empty() {
                    ch_edge.channel_id = channel.clone();
                }
                ch_edge.local_read_watermark = Some(sent_stamp);
                ch_edge
            });
            let now_s = spacetime_now_s(&guard);
            let mj = project_single_chat_message_json(&guard, mycblob, &eid, now_s)
                .unwrap_or_else(|| json!({ "id": msg_id, "channel": channel }));
            (mj, updates, read_wm_edge_opt)
        };
        let policy_dirty = !closeness_updates.is_empty();
        for (pr, facet) in closeness_updates {
            if let Ok(wf) = build_self_peer_closeness_fact(pr, &facet) {
                let _ = self
                    .put_self_fact(derive_self_peer_closeness_record_id(&pr), wf, false)
                    .await;
            }
        }
        if let Some(ch_edge) = read_wm_edge_opt
            && let Ok(wf) = build_self_channel_edge_fact(channel_scope_id, &ch_edge)
        {
            let _ = self
                .put_self_fact(
                    derive_self_channel_edge_record_id(&channel_scope_id),
                    wf,
                    false,
                )
                .await;
        }
        if policy_dirty {
            self.push_contact_policy(PersistMode::Batched).await;
        }
        self.backend.flush_pending_persistence().await;
        emit_wrapped(&self.events_tx, "chat_message", msg_json.clone());
        Ok(json!({
            "ok": true,
            "conversationId": channel,
            "conversation": { "id": channel },
            "message": msg_json
        }))
    }

    pub(super) async fn cmd_chat_edit(&self, payload: Value) -> Result<Value, UiError> {
        let msg_id = payload
            .get("messageId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `messageId`".into()))?;
        let new_body = payload
            .get("body")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("edited message body empty".into()))?;
        let eid = derive_entity_id(msg_id);
        let (scope_id, ch, policy, custody_targets, encoded) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (fact, mut anchor) = get_content_anchor(&guard.rel, &eid)
                .filter(|(_, a)| matches!(a.surface, ContentSurface::ChatMsg { .. }))
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("chat `{msg_id}` not found")))?;
            if fact.author_root != lrid {
                return Err(UiError::InvalidIpcRequest(
                    "only author can edit message".into(),
                ));
            }
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, eid))
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest("chat record missing".into()))?;
            let (ch_scope, ch_id, ch_kind) = match &anchor.surface {
                ContentSurface::ChatMsg {
                    channel_scope,
                    channel_id,
                    channel_kind,
                    ..
                } => (*channel_scope, channel_id.clone(), channel_kind.clone()),
                _ => unreachable!(),
            };
            let mut parts: Vec<[u8; 32]> = Vec::new();
            match ch_kind {
                ChannelKind::DmPair(r1, r2) => {
                    parts.push(r1);
                    parts.push(r2);
                }
                ChannelKind::Group(gid) => {
                    if get_group_anchor(&guard.rel, &gid).is_some() {
                        if !is_active_group_member(&guard.rel, &gid, &lrid) {
                            return Err(UiError::InvalidIpcRequest(
                                "You are not an active member of this group".into(),
                            ));
                        }
                        parts.extend(
                            get_active_group_members(&guard.rel, &gid)
                                .into_iter()
                                .map(|m| m.member_root),
                        );
                    } else if let Some((_, cm)) = get_channel_meta(&guard.rel, &ch_scope) {
                        parts.extend(cm.member_roots);
                    }
                }
                ChannelKind::Event(ev_id) => {
                    if let Some((_, ev)) = get_event_anchor(&guard.rel, &ev_id) {
                        parts.push(ev.host_root);
                        parts.extend(ev.invited_roots);
                        if let Some(gid) = ev.parent_group {
                            parts.extend(
                                get_active_group_members(&guard.rel, &gid)
                                    .into_iter()
                                    .map(|m| m.member_root),
                            );
                        }
                    }
                }
                ChannelKind::Unknown { .. } => {
                    if let Some((_, cm)) = get_channel_meta(&guard.rel, &ch_scope) {
                        parts.extend(cm.member_roots);
                    }
                }
            }
            parts.sort();
            parts.dedup();
            anchor.body = new_body.to_string();
            anchor.mentions =
                pin_mentions_with_payload(&guard, self.backend.blob_streamer(), &payload, new_body);
            let custody: Vec<RootId> = parts
                .into_iter()
                .filter(|&r| r != lrid)
                .map(RootId::from_raw_bytes)
                .collect();
            let wf = build_content_anchor_fact(eid, lrid, &anchor)?;
            (fact.scope_id, ch_id, env.policy, custody, encode_rel_wire_fact(&wf)?)
        };
        let _ = self
            .commit_record(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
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
        let msg_json = {
            let guard = self.social.lock().await;
            let mycblob = self.backend.blob_streamer();
            let now_s = spacetime_now_s(&guard);
            let _ = &ch;
            project_single_chat_message_json(&guard, mycblob, &eid, now_s)
                .unwrap_or_else(|| json!({ "id": msg_id, "body": new_body, "isEdited": true }))
        };
        emit_wrapped(&self.events_tx, "chat_edited", msg_json.clone());
        Ok(json!({ "ok": true, "message": msg_json }))
    }

    pub(super) async fn cmd_chat_delete(&self, payload: Value) -> Result<Value, UiError> {
        let msg_id = payload
            .get("messageId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `messageId`".into()))?;
        let eid = derive_entity_id(msg_id);
        let (scope_id, policy, custody) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let (fact, anchor) = get_content_anchor(&guard.rel, &eid)
                .filter(|(_, a)| matches!(a.surface, ContentSurface::ChatMsg { .. }))
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("chat `{msg_id}` not found")))?;
            if authorize_content_tombstone_kernel(
                CONTENT_SURFACE_CHAT,
                u8::from(fact.author_root == lrid),
                0,
            ) != 1
            {
                return Err(UiError::InvalidIpcRequest(
                    "only author can delete message".to_string(),
                ));
            }
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, eid))
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("chat `{msg_id}` not found")))?;
            let (ch_scope, ch_kind) = match &anchor.surface {
                ContentSurface::ChatMsg {
                    channel_scope,
                    channel_kind,
                    ..
                } => (*channel_scope, channel_kind),
                _ => unreachable!(),
            };
            let mut parts: Vec<[u8; 32]> = Vec::new();
            match ch_kind {
                ChannelKind::DmPair(r1, r2) => {
                    parts.push(*r1);
                    parts.push(*r2);
                }
                ChannelKind::Group(gid) => {
                    if get_group_anchor(&guard.rel, gid).is_some() {
                        parts.extend(
                            get_active_group_members(&guard.rel, gid)
                                .into_iter()
                                .map(|m| m.member_root),
                        );
                    } else if let Some((_, cm)) = get_channel_meta(&guard.rel, &ch_scope) {
                        parts.extend(cm.member_roots);
                    }
                }
                ChannelKind::Event(ev_id) => {
                    if let Some((_, ev)) = get_event_anchor(&guard.rel, ev_id) {
                        parts.push(ev.host_root);
                        parts.extend(ev.invited_roots);
                        if let Some(gid) = ev.parent_group {
                            parts.extend(
                                get_active_group_members(&guard.rel, &gid)
                                    .into_iter()
                                    .map(|m| m.member_root),
                            );
                        }
                    }
                }
                ChannelKind::Unknown { .. } => {
                    if let Some((_, cm)) = get_channel_meta(&guard.rel, &ch_scope) {
                        parts.extend(cm.member_roots);
                    }
                }
            }
            parts.sort();
            parts.dedup();
            let custody: Vec<RootId> = parts
                .into_iter()
                .filter(|&r| r != lrid)
                .map(RootId::from_raw_bytes)
                .collect();
            (fact.scope_id, env.policy, custody)
        };
        self.delete_and_apply(
            ScopeId::from_raw_bytes(scope_id),
            EntityId::from_raw_bytes(eid),
            ParentFold::zero(),
            policy,
            custody,
        )
        .await?;
        emit_wrapped(&self.events_tx, "chat_deleted", json!({ "messageId": msg_id }));
        Ok(json!({ "ok": true, "messageId": msg_id }))
    }

    pub(super) async fn cmd_chat_react(&self, payload: Value) -> Result<Value, UiError> {
        let msg_id = payload
            .get("messageId")
            .or_else(|| payload.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `messageId`".into()))?
            .to_string();
        let target_eid = derive_entity_id(&msg_id);
        let emoji = parse_reaction_emoji(&payload)?;
        let explicit_added = payload.get("added").and_then(Value::as_bool);
        let (
            scope_id,
            ch_for_event,
            eid,
            policy,
            init,
            custody_targets,
            extra_direct_peers,
            encoded,
        ) = {
            let guard = self.social.lock().await;
            let lrid = guard.identity.local_root_id.into_bytes();
            let lhex = hex::encode(lrid);
            let (fact, anchor) = get_content_anchor(&guard.rel, &target_eid)
                .filter(|(_, a)| matches!(a.surface, ContentSurface::ChatMsg { .. }))
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("chat `{msg_id}` not found")))?;
            let env = guard
                .record_envelopes
                .get(&(fact.scope_id, target_eid))
                .cloned()
                .ok_or_else(|| UiError::InvalidIpcRequest(format!("chat `{msg_id}` not found")))?;
            let (ch_scope, ch_id, ch_kind) = match anchor.surface {
                ContentSurface::ChatMsg {
                    channel_scope,
                    channel_id,
                    channel_kind,
                    ..
                } => (channel_scope, channel_id, channel_kind),
                _ => unreachable!(),
            };
            let (ev_opt, parts) = match ch_kind {
                ChannelKind::DmPair(r1, r2) => (None, vec![r1, r2]),
                ChannelKind::Group(gid) => {
                    let members = if get_group_anchor(&guard.rel, &gid).is_some() {
                        if !is_active_group_member(&guard.rel, &gid, &lrid) {
                            return Err(UiError::InvalidIpcRequest(
                                "You are not an active member of this group".into(),
                            ));
                        }
                        get_active_group_members(&guard.rel, &gid)
                            .into_iter()
                            .map(|m| m.member_root)
                            .collect()
                    } else {
                        get_channel_meta(&guard.rel, &ch_scope)
                            .map(|(_, cm)| cm.member_roots)
                            .unwrap_or_default()
                    };
                    (None, members)
                }
                ChannelKind::Event(ev_id) => (
                    Some(ev_id),
                    get_event_anchor(&guard.rel, &ev_id)
                        .map(|(_, ev)| {
                            let mut roots = ev.invited_roots;
                            roots.push(ev.host_root);
                            if let Some(gid) = ev.parent_group {
                                roots.extend(
                                    get_active_group_members(&guard.rel, &gid)
                                        .into_iter()
                                        .map(|m| m.member_root),
                                );
                            }
                            roots
                        })
                        .unwrap_or_default(),
                ),
                ChannelKind::Unknown { .. } => (
                    None,
                    get_channel_meta(&guard.rel, &ch_scope)
                        .map(|(_, cm)| cm.member_roots)
                        .unwrap_or_default(),
                ),
            };
            let active = explicit_added.unwrap_or_else(|| {
                !reaction_actors_for_target(&guard, &target_eid, true)
                    .get(&emoji)
                    .is_some_and(|s| s.contains(&lhex))
            });
            let eid = derive_reaction_record_id(&target_eid, &lrid, &emoji);
            let (policy, init, base_custody, extra_direct_peers) =
                derive_chat_receipt_target_from_record(
                    &guard,
                    ch_scope,
                    ScopeId::from_raw_bytes(fact.scope_id),
                    &env.policy,
                    &[fact.author_root],
                    ev_opt,
                    &parts,
                );
            let custody_targets: Vec<RootId> = base_custody
                .into_iter()
                .chain(extra_direct_peers.iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let wf = build_reaction_fact(
                target_eid,
                lrid,
                &ReactionFacet {
                    emoji,
                    is_chat: true,
                    channel_scope: Some(ch_scope),
                    active,
                },
            )?;
            (
                fact.scope_id,
                ch_id,
                eid,
                policy,
                init,
                custody_targets,
                extra_direct_peers,
                encode_rel_wire_fact(&wf)?,
            )
        };
        match init {
            ReceiptScopeInit::Deterministic { scope_id, writers } => {
                self.ensure_det_scope(scope_id, writers).await;
            }
            ReceiptScopeInit::ExplicitRatchet { scope_id, members } => {
                let _ = self
                    .backend
                    .ensure_explicit_ratchet_scope(scope_id, members, Vec::new())
                    .await;
            }
            ReceiptScopeInit::Skip => {}
        }
        let _ = self
            .commit_record_and_flush(
                PutRecordRequest {
                    scope_id: ScopeId::from_raw_bytes(scope_id),
                    entity_id: EntityId::from_raw_bytes(eid),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy,
                    payload: OpaqueRecordPayload::from_vec(encoded),
                    custody_targets,
                    extra_direct_peers,
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
                false,
            )
            .await?;
        let (reactions_json, my_reactions_json) = {
            let guard = self.social.lock().await;
            let lhex = hex::encode(guard.identity.local_root_id.as_bytes());
            let (summary, my_reacts, _, _) = compute_reaction_summary(
                &reaction_actors_for_target(&guard, &target_eid, true),
                &lhex,
            );
            (json!(summary), json!(my_reacts))
        };
        emit_wrapped(
            &self.events_tx,
            "chat_reacted",
            json!({
                "messageId": msg_id,
                "channel": ch_for_event,
                "reactions": reactions_json,
                "myReactions": my_reactions_json,
            }),
        );
        Ok(json!({
            "ok": true,
            "messageId": msg_id,
            "reactions": reactions_json,
            "myReactions": my_reactions_json,
        }))
    }

    pub(super) async fn cmd_conversation_pin_toggle(&self, payload: Value) -> Result<Value, UiError> {
        let ch = payload
            .get("conversationId")
            .or_else(|| payload.get("channel"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `conversationId`".into()))?;
        let (ch_scope, edge) = {
            let guard = self.social.lock().await;
            let convs = derive_conversation_records(&guard, self.backend.blob_streamer());
            let (rec, ch_scope, _) = convs
                .iter()
                .find(|(c, _, _)| c.id == ch)
                .ok_or_else(|| UiError::InvalidIpcRequest("conversation not found".into()))?;
            let now_s = spacetime_now_s(&guard);
            let ch_scope = if *ch_scope != [0u8; 32] {
                *ch_scope
            } else {
                resolve_channel_scope_for_id(&guard, ch, Some(rec))
            };
            let mut edge = get_self_channel_edge(&guard.rel, &ch_scope);
            edge.channel_id = ch.to_string();
            edge.pinned = !edge.pinned;
            edge.pinned_unix_s = edge.pinned.then_some(now_s);
            (ch_scope, edge)
        };
        let pinned = edge.pinned;
        let wf = build_self_channel_edge_fact(ch_scope, &edge)?;
        self.put_self_fact(derive_self_channel_edge_record_id(&ch_scope), wf, true)
            .await?;
        Ok(json!({ "ok": true, "conversationId": ch, "pinned": pinned, "isPinned": pinned }))
    }

    pub(super) async fn cmd_conversation_archive_toggle(&self, payload: Value) -> Result<Value, UiError> {
        let ch = payload
            .get("conversationId")
            .or_else(|| payload.get("channel"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `conversationId`".into()))?;
        let (ch_scope, edge) = {
            let guard = self.social.lock().await;
            let convs = derive_conversation_records(&guard, self.backend.blob_streamer());
            let (rec, ch_scope, _) = convs
                .iter()
                .find(|(c, _, _)| c.id == ch)
                .ok_or_else(|| UiError::InvalidIpcRequest("conversation not found".into()))?;
            let now_s = spacetime_now_s(&guard);
            let ch_scope = if *ch_scope != [0u8; 32] {
                *ch_scope
            } else {
                resolve_channel_scope_for_id(&guard, ch, Some(rec))
            };
            let mut edge = get_self_channel_edge(&guard.rel, &ch_scope);
            edge.channel_id = ch.to_string();
            edge.archived = !edge.archived;
            edge.archived_unix_s = edge.archived.then_some(now_s);
            (ch_scope, edge)
        };
        let archived = edge.archived;
        let wf = build_self_channel_edge_fact(ch_scope, &edge)?;
        self.put_self_fact(derive_self_channel_edge_record_id(&ch_scope), wf, true)
            .await?;
        Ok(json!({ "ok": true, "conversationId": ch, "archived": archived, "isArchived": archived }))
    }

    pub(super) async fn cmd_conversation_delete(&self, payload: Value) -> Result<Value, UiError> {
        let ch = payload
            .get("conversationId")
            .or_else(|| payload.get("channel"))
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `conversationId`".into()))?;
        let (ch_scope, wm, edge_wf, purged_facts, planned_keys) = {
            let guard = self.social.lock().await;
            let convs = derive_conversation_records(&guard, self.backend.blob_streamer());
            let ch_scope = convs
                .iter()
                .find(|(c, _, _)| c.id == ch)
                .map(|(c, s, _)| {
                    if *s != [0u8; 32] {
                        *s
                    } else {
                        resolve_channel_scope_for_id(&guard, ch, Some(c))
                    }
                })
                .unwrap_or_else(|| resolve_channel_scope_for_id(&guard, ch, None));
            let wm = (spacetime_now_ms(&guard), u32::MAX);
            let mut edge = get_self_channel_edge(&guard.rel, &ch_scope);
            edge.channel_id = ch.to_string();
            edge.pinned = false;
            edge.pinned_unix_s = None;
            edge.archived = false;
            edge.archived_unix_s = None;
            edge.clear_watermark = Some(wm);
            edge.local_read_watermark = Some(wm);
            let keys: Vec<([u8; 32], [u8; 32])> = guard
                .rel
                .attr_facts(ATTR_CONTENT_ANCHOR)
                .into_iter()
                .filter_map(|f| {
                    let a = f.decode_value::<ContentAnchor>().ok()?;
                    match a.surface {
                        ContentSurface::ChatMsg {
                            channel_id,
                            channel_scope,
                            ..
                        } if channel_id == ch || channel_scope == ch_scope => {
                            Some((f.scope_id, f.record_id))
                        }
                        _ => None,
                    }
                })
                .collect();
            let mut purged_facts = Vec::with_capacity(keys.len());
            for &(_, eid) in &keys {
                let pwf = build_self_purged_entity_fact(eid, &SelfPurgedEntity { purged: true })?;
                purged_facts.push((eid, pwf));
            }
            let edge_wf = build_self_channel_edge_fact(ch_scope, &edge)?;
            (ch_scope, wm, edge_wf, purged_facts, keys)
        };
        // Commit durable `SelfPurgedEntity` & `SelfChannelEdge` records BEFORE purging in-RAM conversation state (`SM-39`).
        for (eid, pwf) in purged_facts {
            self.put_self_fact(derive_self_purged_entity_record_id(&eid), pwf, false)
                .await?;
        }
        self.put_self_fact(derive_self_channel_edge_record_id(&ch_scope), edge_wf, false)
            .await?;
        let (keys_to_purge, cas_purge) = {
            let mut guard = self.social.lock().await;
            if let Ok(mut pf) = guard.purged_filter.write() {
                pf.channel_clear_watermarks.insert(ch_scope, wm);
                for &(_, eid) in &planned_keys {
                    pf.purged_entities.insert(eid);
                }
            }
            let mut all_orphaned = Vec::new();
            for &(sid, eid) in &planned_keys {
                all_orphaned.extend(guard.rel.purge_record(&sid, &eid).orphaned_cids);
                guard.record_envelopes.remove(&(sid, eid));
            }
            let cas_purge =
                gc_orphaned_cids(&mut guard, self.backend.blob_streamer(), &all_orphaned);
            (planned_keys, cas_purge)
        };
        let mut typed_keys: Vec<(ScopeId, EntityId)> = keys_to_purge
            .into_iter()
            .map(|(s, e)| (ScopeId::from_raw_bytes(s), EntityId::from_raw_bytes(e)))
            .collect();
        typed_keys.extend(cas_purge);
        self.backend
            .purge_local_records(typed_keys, Vec::new())
            .await;
        self.backend.flush_pending_persistence().await;
        Ok(json!({ "ok": true, "conversationId": ch }))
    }

}

pub(crate) fn resolve_channel_scope_for_id(
    guard: &SocialState,
    ch: &str,
    conv_opt: Option<&ConversationRecord>,
) -> [u8; 32] {
    let lrid = guard.identity.local_root_id.into_bytes();
    match ConversationKind::from_conversation_id(ch) {
        Some((ConversationKind::Event, ev_hex)) => {
            if let Ok(ev_id) = parse_bao_root_hex(ev_hex) {
                return SpacetimeScope::group(&ev_id, 0);
            }
        }
        Some((ConversationKind::Group, _)) => {
            return derive_group_scope(ch).1;
        }
        Some((ConversationKind::Dm, _)) | None => {}
    }
    if let Some(partner_hex) = conv_opt.and_then(|c| c.partner_peer_id.as_deref()) {
        if let Ok(raw) = parse_bao_root_hex(partner_hex) {
            let partner_root = resolve_id_to_root(guard, &raw);
            return SpacetimeScope::pair(&lrid, &partner_root);
        }
    }
    for f in guard.rel.attr_facts(ATTR_CONTENT_ANCHOR) {
        if let Ok(a) = f.decode_value::<ContentAnchor>() {
            if let ContentSurface::ChatMsg {
                channel_scope,
                channel_id,
                ..
            } = a.surface
            {
                if channel_id == ch {
                    return channel_scope;
                }
            }
        }
    }
    derive_entity_id(ch)
}
