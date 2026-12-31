// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure 6NF view projections and media decoding helpers for IPC handlers.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_data::relational::{
    Cid, EDGE_CHANNEL, EDGE_EVENT, EDGE_PARENT, EDGE_QUOTE, EDGE_ROOT,
    SpacetimeRelStore, StoredRelFact, left_outer_join_with_fallback,
};
use mycelium_data::{
    GROUP_INDUCTION_STATUS_PENDING, ScopePolicy, SpacetimeScope,
};
use serde_json::{Value, json};

use crate::domain::contacts_view::{
    PeerCardEnrichment, compute_mutual_friend_roots, is_active_standing_edge,
};
use crate::domain::conversations::{
    ConversationParticipantDto, ConversationRecord, avatar_color_hex_for_seed, format_chat_message_preview_with_media, normalize_handle_key, project_conversation_json, rsvp_code_to_label,
    short_tag_for_root, short_tag_for_root_hex, sort_conversations_archived,
    sort_conversations_inbox,
};
use crate::domain::posts::{
    FeedPostJson, PostCommentJson, QuotedPostPreviewJson, ResolvedMentionTarget, WallPostJson,
    compute_reaction_summary, extract_data_url_bytes, extract_mention_spans_with_offsets,
    format_relative_timestamp, initials_for_name, normalize_mention_token, parse_shared_post_input,
    project_body_spans, project_post_card_json, truncate_preview,
};
use crate::domain::social_graph::FollowedAuthorJson;
use crate::domain::social_schema::*;
use crate::domain::tribunal_schema::*;
use crate::error::UiError;
use crate::fabric::types::RootId;
use crate::transport::SignedDhtAuthorRecord;
use crate::media_webp::{
    PreparedAttachment, prepare_uploaded_attachment,
};
use crate::mycblob::{MycblobStreamer, parse_bao_root_hex};
use crate::runtime::*;
use crate::verified_client_fsm::{
    VerifiedNotifReceiptSemilattice, within_ipc_tree_walk_bound,
};
use crate::verified_kernels::{
    CONTENT_SURFACE_CHAT, INTRO_STATUS_ACCEPTED, INTRO_STATUS_REJECTED, MAX_MENTIONS_PER_ARTIFACT, RECEIPT_STATE_READ,
    RECEIPT_STATE_RECEIVED, RECEIPT_STATE_SENT, RSVP_DEADLINE_MODE_ABSOLUTE, RSVP_DEADLINE_MODE_RELATIVE, RSVP_STATUS_GOING, RSVP_STATUS_MAYBE,
    RSVP_STATUS_NONE, RSVP_STATUS_NOT_GOING,
    authorize_content_tombstone_kernel, authorize_event_venue_checkin,
    authorize_gathering_invite_mutation, authorize_media_label_projection_kernel,
    classify_message_receipt_state, effective_rsvp_status,
    event_chat_title_tap_step, gathering_stack_tier,
    is_event_chat_member,
    resolve_rsvp_deadline_ms,
};

#[must_use]
pub(crate) fn canonical_handle_or_empty(raw: &str) -> String {
    if raw.trim().is_empty() {
        String::new()
    } else {
        crate::identity_text::format_canonical_handle(raw, Some("@local-node.myc"))
    }
}

/// Extract a non-empty trimmed string from the first matching key in `keys`.
pub(crate) fn req_str<'a>(payload: &'a Value, keys: &[&str], err_msg: &str) -> Result<&'a str, UiError> {
    keys.iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| UiError::InvalidIpcRequest(err_msg.into()))
}

/// Extract an optional non-empty trimmed string from the first matching key in `keys`.
#[must_use]
pub(crate) fn opt_str<'a>(payload: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Extract a required 32-byte hex identifier from the first matching key in `keys`.
pub(crate) fn req_hex32(payload: &Value, keys: &[&str], err_msg: &str) -> Result<[u8; 32], UiError> {
    parse_bao_root_hex(req_str(payload, keys, err_msg)?)
}

/// Extract an optional 32-byte hex identifier from the first matching key in `keys`.
pub(crate) fn opt_hex32(payload: &Value, keys: &[&str]) -> Result<Option<[u8; 32]>, UiError> {
    opt_str(payload, keys).map(parse_bao_root_hex).transpose()
}

pub(crate) fn wall_owner_for_content_target(
    rel: &SpacetimeRelStore,
    target_eid: &[u8; 32],
) -> Option<[u8; 32]> {
    let (_, anchor) = get_content_anchor(rel, target_eid)?;
    match anchor.surface {
        ContentSurface::WallNote { wall_owner } => Some(wall_owner),
        ContentSurface::Comment { root_post_id, .. } => {
            let (_, root_anchor) = get_content_anchor(rel, &root_post_id)?;
            match root_anchor.surface {
                ContentSurface::WallNote { wall_owner } => Some(wall_owner),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(crate) fn push_unique_remote_root(list: &mut Vec<RootId>, local_rid: [u8; 32], root: [u8; 32]) {
    if root != local_rid {
        let rid = RootId::from_raw_bytes(root);
        if !list.contains(&rid) {
            list.push(rid);
        }
    }
}

pub(crate) fn push_ring_authorized_mention_custody(
    guard: &SocialState,
    list: &mut Vec<RootId>,
    local_rid: [u8; 32],
    ring: u8,
    mentions: &[MentionRef],
) {
    mentions
        .iter()
        .filter(|m| match ring {
            crate::domain::visibility::SCOPE_RING_SELF => false,
            crate::domain::visibility::SCOPE_RING_FRIENDS => {
                is_known_friend_root(guard, &m.target_root)
            }
            _ => true,
        })
        .for_each(|m| push_unique_remote_root(list, local_rid, m.target_root));
}


pub(crate) fn resolve_mention_target_in_state(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    pinned_root: Option<&[u8; 32]>,
    norm_handle: &str,
) -> Option<ResolvedMentionTarget> {
    let lrid = guard.identity.local_root_id.into_bytes();
    if let Some(rid) = pinned_root {
        let rev = is_root_revoked(guard, rid);
        if *rid == lrid
            || guard.presence.contains_key(&RootId::from_raw_bytes(*rid))
            || guard
                .rel
                .first_entity_attr_fact(rid, ATTR_PROFILE_META)
                .is_some()
            || get_self_peer_edge(&guard.rel, rid).follow_state == FOLLOW_STATE_FOLLOWED
            || is_active_standing_edge(&get_self_peer_edge(&guard.rel, rid))
        {
            let proj = resolve_identity_projection(guard, mycblob, rid);
            return Some(ResolvedMentionTarget {
                root_id: *rid,
                peer_id: proj.root_hex,
                handle: proj.handle,
                display_name: proj.display_name,
                is_revoked: rev,
            });
        }
    }
    let clean = normalize_handle_key(norm_handle);
    if clean.is_empty() {
        return None;
    }
    if normalize_handle_key(guard.identity.handle.as_str()) == clean {
        let proj = resolve_identity_projection(guard, mycblob, &lrid);
        return Some(ResolvedMentionTarget {
            root_id: lrid,
            peer_id: proj.root_hex,
            handle: proj.handle,
            display_name: proj.display_name,
            is_revoked: false,
        });
    }
    if let Some(rid) = guard
        .lookup_roots_by_handle_key(&clean)
        .and_then(|roots| roots.iter().copied().find(|r| !is_root_revoked(guard, r)).or_else(|| roots.iter().copied().next()))
    {
        let proj = resolve_identity_projection(guard, mycblob, &rid);
        return Some(ResolvedMentionTarget {
            root_id: rid,
            peer_id: proj.root_hex,
            handle: proj.handle,
            display_name: proj.display_name,
            is_revoked: is_root_revoked(guard, &rid),
        });
    }
    join_state_contacts_6nf(guard)
        .into_iter()
        .find(|row| normalize_handle_key(&row.handle) == clean)
        .map(|row| {
            let proj = resolve_identity_projection(guard, mycblob, &row.root_id);
            ResolvedMentionTarget {
                root_id: row.root_id,
                peer_id: proj.root_hex,
                handle: proj.handle,
                display_name: proj.display_name,
                is_revoked: is_root_revoked(guard, &row.root_id),
            }
        })
}

pub(crate) fn pin_mentions_with_payload(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    payload: &Value,
    body: &str,
) -> Vec<MentionRef> {
    let text_spans = extract_mention_spans_with_offsets(body);
    let payload_candidates = payload
        .get("mentions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let root_hex = item
                .get("rootId")
                .or_else(|| item.get("targetRootId"))
                .or_else(|| item.get("peerId"))
                .and_then(Value::as_str)?;
            let raw_id = parse_bao_root_hex(root_hex.trim()).ok()?;
            let rid = resolve_id_to_root(guard, &raw_id);
            (!is_root_revoked(guard, &rid)).then(|| {
                let handle_hint_norm = item
                    .get("handle")
                    .and_then(Value::as_str)
                    .map(|s| s.split('#').next().unwrap_or(s))
                    .map(normalize_mention_token)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        normalize_mention_token(
                            &resolve_identity_projection(guard, mycblob, &rid).handle,
                        )
                    });
                let (start_char, end_char) = text_spans
                    .iter()
                    .find(|(_, _, n)| *n == handle_hint_norm)
                    .map_or((0, 0), |&(s, e, _)| (s, e));
                MentionRef {
                    start_char,
                    end_char,
                    target_root: rid,
                }
            })
        });

    let (out, seen_roots) = payload_candidates.fold(
        (Vec::new(), HashSet::new()),
        |(mut acc, mut seen), m| {
            if acc.len() < MAX_MENTIONS_PER_ARTIFACT && seen.insert(m.target_root) {
                acc.push(m);
            }
            (acc, seen)
        },
    );

    text_spans
        .into_iter()
        .fold((out, seen_roots), |(mut acc, mut seen), (start_char, end_char, norm)| {
            if acc.len() < MAX_MENTIONS_PER_ARTIFACT
                && !acc.iter().any(|m| {
                    m.end_char > m.start_char
                        && m.start_char == start_char
                        && m.end_char == end_char
                })
                && let Some(tgt) = resolve_mention_target_in_state(guard, mycblob, None, &norm)
                && !tgt.is_revoked
                && seen.insert(tgt.root_id)
            {
                acc.push(MentionRef {
                    start_char,
                    end_char,
                    target_root: tgt.root_id,
                });
            }
            (acc, seen)
        })
        .0
}

/// O(log N + k) reverse-FK `VAE` reaction aggregation for `target_entity_id`.
pub(crate) fn reaction_actors_for_target(
    guard: &SocialState,
    target_entity_id: &[u8; 32],
    is_chat: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut latest: HashMap<([u8; 32], String), (u64, u32, bool)> = HashMap::new();
    for fact in guard
        .rel
        .reverse_fk_facts(target_entity_id, EDGE_PARENT, Some(ATTR_REACTION))
    {
        if is_peer_blocked(&guard.rel, &fact.author_root) {
            continue;
        }
        let Ok(r) = fact.decode_value::<ReactionFacet>() else {
            continue;
        };
        if r.is_chat != is_chat {
            continue;
        }
        let key = (fact.author_root, r.emoji);
        if latest
            .get(&key)
            .is_none_or(|&(ms, log, _)| (fact.hlc_ms, fact.hlc_logical) > (ms, log))
        {
            latest.insert(key, (fact.hlc_ms, fact.hlc_logical, r.active));
        }
    }
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ((rid, emoji), (_, _, active)) in latest {
        if active {
            out.entry(emoji).or_default().insert(hex::encode(rid));
        }
    }
    out
}

pub(crate) fn is_following_contact_root(guard: &SocialState, root_id: &[u8; 32]) -> bool {
    let edge = get_self_peer_edge(&guard.rel, root_id);
    match edge.follow_state {
        FOLLOW_STATE_FOLLOWED => true,
        FOLLOW_STATE_UNFOLLOWED => false,
        _ => {
            if is_active_standing_edge(&edge) {
                return true;
            }
            let rid = RootId::from_raw_bytes(*root_id);
            guard
                .presence
                .get(&rid)
                .is_some_and(|p| !p.revocation.is_revoked())
        }
    }
}

pub(crate) fn collect_followed_authors_list(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
) -> Vec<([u8; 32], FollowedAuthorJson)> {
    let mut out = Vec::new();
    for (rid, edge) in all_self_peer_edges(&guard.rel) {
        if edge.follow_state != FOLLOW_STATE_FOLLOWED || edge.is_dissolved() || edge.is_blocked() {
            continue;
        }
        let proj = resolve_identity_projection(guard, mycblob, &rid);
        out.push((
            rid,
            FollowedAuthorJson {
                root_id: proj.root_hex,
                peer_id: proj.peer_id_hex,
                handle: proj.handle,
                display_name: proj.display_name,
                bio: proj.bio,
                avatar_data_url: proj.avatar_data_url,
            },
        ));
    }
    out
}

pub(crate) fn build_peer_card_enrichment(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    all_rows: &[crate::domain::contacts_view::ContactJoinRow],
    row: &crate::domain::contacts_view::ContactJoinRow,
    include_walls: bool,
) -> PeerCardEnrichment {
    let avatar_data_url = hydrate_cas_data_url(mycblob, row.preferred_avatar_ref());
    let banner_data_url = hydrate_cas_data_url(mycblob, row.preferred_banner_ref());
    let is_muted = is_peer_muted(guard, &row.root_id, &row.handle);
    let now_ms = spacetime_now_ms(guard);
    let rem_ms = mycelium_trust::remaining_reblock_cooldown_ms(now_ms, row.edge.unblocked_at_ms);
    let reblock_available_at_ms = if rem_ms > 0 {
        now_ms.saturating_add(rem_ms)
    } else {
        0
    };
    let (restriction_tier, _) = active_reach_restriction_for_root(guard, &row.root_id);
    if !include_walls {
        return PeerCardEnrichment {
            avatar_data_url,
            banner_data_url,
            is_muted,
            reblock_available_at_ms,
            restriction_tier,
            ..PeerCardEnrichment::default()
        };
    }
    let mutual_roots = compute_mutual_friend_roots(all_rows, row);
    let mutual_friend_names: Vec<String> = mutual_roots
        .iter()
        .map(|r| resolve_identity_projection(guard, mycblob, r).display_name)
        .collect();
    let wall_posts = collect_wall_posts_for_target(guard, mycblob, &row.root_id);
    let is_close_friend = is_close_friend_root(guard, &row.root_id);
    let introduced_by = row.edge.introduced_by_root.map(|ib_rid| {
        let ib_proj = resolve_identity_projection(guard, mycblob, &ib_rid);
        (
            ib_proj.peer_id_hex,
            ib_proj.root_hex,
            ib_proj.handle,
            ib_proj.display_name,
        )
    });
    PeerCardEnrichment {
        avatar_data_url,
        banner_data_url,
        is_muted,
        is_close_friend,
        reblock_available_at_ms,
        restriction_tier,
        wall_posts,
        mutual_friend_names,
        introduced_by,
    }
}

/// Projects a normalized [`QuoteRef`] via live relational join:
/// 1. If `target_id` is dominated by a tombstone -> projects unavailable/deleted placeholder.
/// 2. If `target_id` is live locally -> joins live `ContentAnchor(target_id)` + live `ProfileMeta`.
/// 3. Otherwise (out-of-scope, e.g. shared into DM) -> uses `fallback_body`/`fallback_media` + live `ProfileMeta`.
pub(crate) fn project_quote_ref(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    q: &QuoteRef,
) -> QuotedPostPreviewJson {
    let author = resolve_identity_projection(guard, mycblob, &q.target_author);
    if guard.rel.is_entity_dominated(&q.target_id) {
        return QuotedPostPreviewJson {
            id: hex::encode(q.target_id),
            peer_id: author.root_hex.clone(),
            root_id: author.root_hex,
            handle: author.handle,
            display_name: author.display_name,
            body: "Post unavailable".to_string(),
            timestamp_unix_s: q.target_hlc_ms / 1000,
            media_data_url: None,
            media_mime: None,
            animated: false,
            body_spans: Vec::new(),
            mentions: Vec::new(),
            avatar_color_hex: author.avatar_color_hex,
            short_tag: author.short_tag,
            is_deleted: true,
        };
    }
    if let Some((live_fact, live_anchor)) = get_content_anchor(&guard.rel, &q.target_id) {
        let live_author = resolve_identity_projection(guard, mycblob, &live_fact.author_root);
        let id_str = content_id_str(&live_fact.record_id, &live_anchor);
        let (body_spans, mentions) =
            project_body_spans(&live_anchor.body, &live_anchor.mentions, |p, t| {
                resolve_mention_target_in_state(guard, mycblob, p, t)
            });
        let (media_data_url, media_mime, animated) = if let Some(ref m) = live_anchor.media {
            let (_, _, _, durl, _, anim) = hydrate_media_ref(mycblob, m, "quote");
            (durl, Some(m.mime.clone()), anim)
        } else {
            (None, None, false)
        };
        return QuotedPostPreviewJson {
            id: id_str,
            peer_id: live_author.root_hex.clone(),
            root_id: live_author.root_hex,
            handle: live_author.handle,
            display_name: live_author.display_name,
            body: live_anchor.body,
            timestamp_unix_s: live_fact.hlc_ms / 1000,
            media_data_url,
            media_mime,
            animated,
            body_spans,
            mentions,
            avatar_color_hex: live_author.avatar_color_hex,
            short_tag: live_author.short_tag,
            is_deleted: false,
        };
    }
    let body = q.fallback_body.clone().unwrap_or_default();
    let (body_spans, mentions) = project_body_spans(&body, &[], |p, t| {
        resolve_mention_target_in_state(guard, mycblob, p, t)
    });
    let (media_data_url, media_mime, animated) = if let Some(ref fm) = q.fallback_media {
        let (_, _, _, durl, _, anim) = hydrate_media_ref(mycblob, fm, "quote");
        (durl, Some(fm.mime.clone()), anim)
    } else {
        (None, None, false)
    };
    QuotedPostPreviewJson {
        id: hex::encode(q.target_id),
        peer_id: author.root_hex.clone(),
        root_id: author.root_hex,
        handle: author.handle,
        display_name: author.display_name,
        body,
        timestamp_unix_s: q.target_hlc_ms / 1000,
        media_data_url,
        media_mime,
        animated,
        body_spans,
        mentions,
        avatar_color_hex: author.avatar_color_hex,
        short_tag: author.short_tag,
        is_deleted: false,
    }
}

pub(crate) fn project_comment_dto(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    fact: &StoredRelFact,
    anchor: &ContentAnchor,
    root_post_id: &[u8; 32],
    parent_id: &[u8; 32],
) -> PostCommentJson {
    let lrid = guard.identity.local_root_id.into_bytes();
    let author = resolve_identity_projection(guard, mycblob, &fact.author_root);
    let (body_spans, mentions) = project_body_spans(&anchor.body, &anchor.mentions, |p, t| {
        resolve_mention_target_in_state(guard, mycblob, p, t)
    });
    let (media_data_url, media_mime, animated) = if let Some(ref m) = anchor.media {
        let (_, _, _, durl, _, anim) = hydrate_media_ref(mycblob, m, "comment");
        (durl, Some(m.mime.clone()), anim)
    } else {
        (None, None, false)
    };
    let is_edited = guard
        .record_envelopes
        .get(&(fact.scope_id, fact.record_id))
        .is_some_and(|e| e.is_edited);
    let post_id_str = resolve_content_id_str(&guard.rel, root_post_id);
    let parent_comment_id = (parent_id != root_post_id)
        .then(|| resolve_content_id_str(&guard.rel, parent_id));
    PostCommentJson {
        id: content_id_str(&fact.record_id, anchor),
        post_id: post_id_str,
        parent_comment_id,
        author_peer_id: author.root_hex.clone(),
        root_id: author.root_hex.clone(),
        author_root_id: author.root_hex,
        author_handle: author.handle.clone(),
        handle: author.handle,
        author_display_name: Some(author.display_name.clone()),
        display_name: Some(author.display_name),
        avatar_data_url: author.avatar_data_url,
        avatar_color_hex: author.avatar_color_hex,
        short_tag: author.short_tag,
        body: anchor.body.clone(),
        timestamp_unix_s: fact.hlc_ms / 1000,
        media_data_url,
        media_mime,
        animated,
        edited_at_ms: if is_edited { fact.hlc_ms } else { 0 },
        is_edited,
        can_edit: fact.author_root == lrid,
        deleted_at_ms: 0,
        is_deleted: false,
        can_delete: fact.author_root == lrid,
        body_spans,
        mentions,
    }
}

pub(crate) fn collect_feed_posts_ui(guard: &SocialState, mycblob: &MycblobStreamer) -> Vec<FeedPostJson> {
    collect_feed_posts_for_view(guard, mycblob, false)
}

fn is_feed_post_visible_under_friendship_dissolution(
    guard: &SocialState,
    local_root: &[u8; 32],
    fact: &StoredRelFact,
    ring: u8,
    group_id: Option<[u8; 32]>,
) -> bool {
    let edge = get_self_peer_edge(&guard.rel, &fact.author_root);
    let (has_wm, wm_ms, wm_log) = match edge.friendship_watermark {
        Some((ms, log)) => (true, ms, log),
        None => (false, 0, 0),
    };
    crate::verified_kernels::authorize_friends_ring_post_under_dissolution_kernel(
        fact.author_root == *local_root,
        group_id.is_some(),
        ring == crate::domain::visibility::SCOPE_RING_FRIENDS,
        edge.is_dissolved(),
        has_wm,
        wm_ms,
        wm_log,
        fact.hlc_ms,
        fact.hlc_logical,
    )
}

pub(crate) fn collect_feed_posts_for_view(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    include_muted: bool,
) -> Vec<FeedPostJson> {
    let now_s = spacetime_now_s(guard);
    let lrid = guard.identity.local_root_id.into_bytes();
    let local_root_hex = hex::encode(lrid);
    let local_opted_in = get_self_prefs(&guard.rel).local_board_opted_in;

    // Collect all live FeedPosts from `AVE` (`ATTR_CONTENT_ANCHOR`) via Left-Outer-Join with live ProfileMeta.
    let raw_posts: Vec<(
        &StoredRelFact,
        ContentAnchor,
        u8,
        Option<[u8; 32]>,
        Option<[u8; 32]>,
        bool,
    )> = guard
        .rel
        .attr_facts(ATTR_CONTENT_ANCHOR)
        .into_iter()
        .filter_map(|fact| {
            let anchor = fact.decode_value::<ContentAnchor>().ok()?;
            let ContentSurface::FeedPost {
                ring,
                reply_to,
                group_id,
                is_local_island,
            } = anchor.surface
            else {
                return None;
            };
            if (is_local_island && !local_opted_in)
                || !is_feed_post_visible_under_friendship_dissolution(guard, &lrid, fact, ring, group_id)
            {
                return None;
            }
            Some((fact, anchor, ring, reply_to, group_id, is_local_island))
        })
        .collect();

    let joined_posts = left_outer_join_with_fallback(
        raw_posts,
        |(fact, _, _, _, _, _)| fact.author_root,
        |author_root| Some(resolve_identity_projection(guard, mycblob, author_root)),
        |(fact, anchor, ring, reply_to, group_id, is_local_island), author_opt| {
            let author = author_opt.unwrap_or_else(|| {
                resolve_identity_projection(guard, mycblob, &fact.author_root)
            });
            (fact, anchor, ring, reply_to, group_id, is_local_island, author)
        },
    );

    let mut repost_counts: HashMap<[u8; 32], usize> = HashMap::new();
    let mut my_reposted_targets: HashSet<[u8; 32]> = HashSet::new();
    for (fact, anchor, _, _, _, _, author) in &joined_posts {
        if (!include_muted && is_peer_muted(guard, &fact.author_root, &author.handle))
            || is_peer_blocked(&guard.rel, &fact.author_root)
        {
            continue;
        }
        if let Some(orig_eid) = anchor.repost_of {
            *repost_counts.entry(orig_eid).or_insert(0) += 1;
            if fact.author_root == lrid && anchor.body.trim().is_empty() {
                my_reposted_targets.insert(orig_eid);
            }
        }
    }

    let mut out = Vec::new();
    for (fact, anchor, ring, reply_to, group_id, is_local_island, author) in joined_posts {
        let author_root = fact.author_root;
        if (!include_muted && is_peer_muted(guard, &author_root, &author.handle))
            || is_peer_blocked(&guard.rel, &author_root)
        {
            continue;
        }
        let post_eid = fact.record_id;
        let is_from_me = author_root == lrid;
        let is_pure_repost = anchor.repost_of.is_some() && anchor.body.trim().is_empty();
        let repost_count_key = if is_pure_repost {
            anchor.repost_of.unwrap_or(post_eid)
        } else {
            post_eid
        };
        let is_reposted_by_me = my_reposted_targets.contains(&post_eid)
            || (is_pure_repost
                && (is_from_me
                    || anchor
                        .repost_of
                        .is_some_and(|oid| my_reposted_targets.contains(&oid))));
        out.push(project_feed_post_dto(
            guard,
            mycblob,
            fact,
            &anchor,
            ring,
            reply_to,
            group_id,
            is_local_island,
            &author,
            *repost_counts.get(&repost_count_key).unwrap_or(&0),
            is_reposted_by_me,
            include_muted,
            now_s,
            &local_root_hex,
        ));
    }

    out.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.hlc_logical.cmp(&a.hlc_logical))
            .then_with(|| b.id.cmp(&a.id))
    });
    out
}

fn project_feed_post_dto(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    fact: &StoredRelFact,
    anchor: &ContentAnchor,
    ring: u8,
    reply_to: Option<[u8; 32]>,
    group_id: Option<[u8; 32]>,
    is_local_island: bool,
    author: &ProjectedIdentity,
    repost_count: usize,
    is_reposted_by_me: bool,
    include_muted: bool,
    now_s: u64,
    local_root_hex: &str,
) -> FeedPostJson {
    let lrid = guard.identity.local_root_id.into_bytes();
    let author_root = fact.author_root;
    let post_eid = fact.record_id;
    let post_id_s = content_id_str(&post_eid, anchor);
    let (rec_ms, rec_log) = (fact.hlc_ms, fact.hlc_logical);
    let is_edited = guard
        .record_envelopes
        .get(&(fact.scope_id, post_eid))
        .is_some_and(|e| e.is_edited);
    let is_from_me = author_root == lrid;
    let is_pure_repost = anchor.repost_of.is_some() && anchor.body.trim().is_empty();
    let engagement_target_eid = if is_pure_repost {
        anchor.repost_of.unwrap_or(post_eid)
    } else {
        post_eid
    };

    let mut comments: Vec<PostCommentJson> = guard
        .rel
        .reverse_fk_facts(&engagement_target_eid, EDGE_ROOT, Some(ATTR_CONTENT_ANCHOR))
        .into_iter()
        .filter_map(|cf| {
            let ca = cf.decode_value::<ContentAnchor>().ok()?;
            let ContentSurface::Comment {
                root_post_id,
                parent_id,
            } = ca.surface
            else {
                return None;
            };
            if root_post_id != engagement_target_eid {
                return None;
            }
            let c_author = resolve_identity_projection(guard, mycblob, &cf.author_root);
            if (!include_muted && is_peer_muted(guard, &cf.author_root, &c_author.handle))
                || is_peer_blocked(&guard.rel, &cf.author_root)
            {
                return None;
            }
            Some(project_comment_dto(
                guard,
                mycblob,
                cf,
                &ca,
                &root_post_id,
                &parent_id,
            ))
        })
        .collect();
    comments.sort_by(|a, b| {
        a.timestamp_unix_s
            .cmp(&b.timestamp_unix_s)
            .then_with(|| a.id.cmp(&b.id))
    });

    let react_map = reaction_actors_for_target(guard, &engagement_target_eid, false);
    let (reactions, mut my_reactions, like_count, _) =
        compute_reaction_summary(&react_map, local_root_hex);
    if is_reposted_by_me && !my_reactions.contains(&"🔁".to_string()) {
        my_reactions.push("🔁".to_string());
    }

    let quoted_dto = anchor
        .quote_of
        .as_ref()
        .map(|q| project_quote_ref(guard, mycblob, q));

    let (
        card_author,
        card_body,
        card_ts_unix_s,
        card_media_kind,
        card_media_filename,
        card_media_uri,
        card_media_data_url,
        card_media_mime,
        card_media_size_bytes,
        card_animated,
        card_body_spans,
        card_mentions,
    ) = if let Some(orig_eid) = is_pure_repost.then_some(anchor.repost_of).flatten() {
        if let Some((orig_fact, orig_anchor)) = get_content_anchor(&guard.rel, &orig_eid) {
            let orig_author = resolve_identity_projection(guard, mycblob, &orig_fact.author_root);
            let (mk, mf, mu, md, msz, manim) = orig_anchor.media.as_ref().map_or(
                (None, None, None, None, None, false),
                |m| hydrate_media_ref(mycblob, m, &format!("post-{}", &hex::encode(orig_eid)[..8])),
            );
            let (spans, mentions) =
                project_body_spans(&orig_anchor.body, &orig_anchor.mentions, |p, t| {
                    resolve_mention_target_in_state(guard, mycblob, p, t)
                });
            (
                orig_author,
                orig_anchor.body,
                orig_fact.hlc_ms / 1000,
                mk,
                mf,
                mu,
                md,
                orig_anchor.media.as_ref().map(|m| m.mime.clone()),
                msz,
                manim,
                spans,
                mentions,
            )
        } else if let Some(ref q) = anchor.quote_of {
            let q_author = resolve_identity_projection(guard, mycblob, &q.target_author);
            let q_body = if guard.rel.is_entity_dominated(&q.target_id) {
                "Post unavailable".to_string()
            } else {
                q.fallback_body.clone().unwrap_or_default()
            };
            let (mk, mf, mu, md, msz, manim) = if guard.rel.is_entity_dominated(&q.target_id) {
                (None, None, None, None, None, false)
            } else {
                q.fallback_media
                    .as_ref()
                    .map_or((None, None, None, None, None, false), |m| {
                        hydrate_media_ref(
                            mycblob,
                            m,
                            &format!("post-{}", &hex::encode(q.target_id)[..8]),
                        )
                    })
            };
            let (spans, mentions) = project_body_spans(&q_body, &[], |p, t| {
                resolve_mention_target_in_state(guard, mycblob, p, t)
            });
            (
                q_author,
                q_body,
                q.target_hlc_ms / 1000,
                mk,
                mf,
                mu,
                md,
                q.fallback_media.as_ref().map(|m| m.mime.clone()),
                msz,
                manim,
                spans,
                mentions,
            )
        } else {
            let (mk, mf, mu, md, msz, manim) = anchor.media.as_ref().map_or(
                (None, None, None, None, None, false),
                |m| {
                    hydrate_media_ref(
                        mycblob,
                        m,
                        &format!("post-{}", &post_id_s[..8.min(post_id_s.len())]),
                    )
                },
            );
            let (spans, mentions) =
                project_body_spans(&anchor.body, &anchor.mentions, |p, t| {
                    resolve_mention_target_in_state(guard, mycblob, p, t)
                });
            (
                author.clone(),
                anchor.body.clone(),
                rec_ms / 1000,
                mk,
                mf,
                mu,
                md,
                anchor.media.as_ref().map(|m| m.mime.clone()),
                msz,
                manim,
                spans,
                mentions,
            )
        }
    } else {
        let (mk, mf, mu, md, msz, manim) = anchor.media.as_ref().map_or(
            (None, None, None, None, None, false),
            |m| {
                hydrate_media_ref(
                    mycblob,
                    m,
                    &format!("post-{}", &post_id_s[..8.min(post_id_s.len())]),
                )
            },
        );
        let (spans, mentions) = project_body_spans(&anchor.body, &anchor.mentions, |p, t| {
            resolve_mention_target_in_state(guard, mycblob, p, t)
        });
        (
            author.clone(),
            anchor.body.clone(),
            rec_ms / 1000,
            mk,
            mf,
            mu,
            md,
            anchor.media.as_ref().map(|m| m.mime.clone()),
            msz,
            manim,
            spans,
            mentions,
        )
    };

    let card_is_from_me = card_author.root_id == lrid;
    let card_is_friend = is_known_friend_root(guard, &card_author.root_id);
    let card_is_following = is_following_contact_root(guard, &card_author.root_id);
    let reply_count = comments.len();
    let repost_of_str = anchor
        .repost_of
        .map(|oid| resolve_content_id_str(&guard.rel, &oid));
    let parent_post_str = reply_to.map(|pid| resolve_content_id_str(&guard.rel, &pid));
    let target_wall_owner = anchor
        .repost_of
        .and_then(|oid| wall_owner_for_content_target(&guard.rel, &oid))
        .or_else(|| {
            anchor
                .quote_of
                .as_ref()
                .and_then(|q| wall_owner_for_content_target(&guard.rel, &q.target_id))
        })
        .or_else(|| reply_to.and_then(|pid| wall_owner_for_content_target(&guard.rel, &pid)));
    let (target_wall_peer_id, target_wall_handle, target_wall_display_name) =
        target_wall_owner.map_or((None, None, None), |wo| {
            let wall_proj = resolve_identity_projection(guard, mycblob, &wo);
            (
                Some(wall_proj.root_hex),
                Some(wall_proj.handle),
                Some(wall_proj.display_name),
            )
        });

    let group_id_hex = group_id.map(hex::encode);
    let group_title = group_id
        .and_then(|gid| get_group_anchor(&guard.rel, &gid).map(|(_, g)| g.title));
    let pseudonym_principal_id = anchor.pseudonym_seal_cbor.as_deref().and_then(|cbor| {
        ciborium::from_reader::<mycelium_crypto::pseudonym::LocalPseudonymSeal, _>(cbor)
            .ok()
            .map(|s| s.principal_id().to_hex())
    });
    let is_pseudonymous = is_local_island && pseudonym_principal_id.is_some();
    let (
        proj_peer_id,
        proj_root_id,
        proj_handle,
        proj_display_name,
        proj_author_name,
        proj_avatar_data_url,
        proj_avatar_color_hex,
        proj_short_tag,
    ) = if is_pseudonymous {
        let pid = pseudonym_principal_id
            .clone()
            .unwrap_or_else(|| card_author.root_hex.clone());
        let label = anchor
            .pseudonym_label
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Nearby neighbor".to_string());
        (
            pid.clone(),
            Some(pid.clone()),
            String::new(),
            Some(label.clone()),
            Some(label),
            None,
            avatar_color_hex_for_seed(&pid),
            short_tag_for_root_hex(&pid),
        )
    } else {
        (
            card_author.root_hex.clone(),
            Some(card_author.root_hex),
            card_author.handle,
            Some(card_author.display_name.clone()),
            Some(card_author.display_name),
            card_author.avatar_data_url,
            card_author.avatar_color_hex,
            card_author.short_tag,
        )
    };

    FeedPostJson {
        id: post_id_s,
        peer_id: proj_peer_id,
        root_id: proj_root_id,
        handle: proj_handle,
        display_name: proj_display_name,
        ring: ring_byte_to_ui_str(ring),
        timestamp: format_relative_timestamp(card_ts_unix_s, now_s),
        timestamp_unix_s: card_ts_unix_s,
        body: card_body.clone(),
        trigrams: truncate_preview(&card_body, 80),
        foaf_banner: (!card_is_from_me
            && !card_is_friend
            && ring == SCOPE_RING_FOAF
            && !is_local_island
            && group_id.is_none())
            .then(|| "Friend-of-a-Friend post".to_string()),
        aura: json!({}),
        voucher: None,
        media_uri: card_media_uri,
        media_mime: card_media_mime,
        media_kind: card_media_kind,
        media_filename: card_media_filename,
        media_size_bytes: card_media_size_bytes,
        scrubbed_exif_count: 0,
        reactions,
        media_data_url: card_media_data_url,
        animated: card_animated,
        my_reactions,
        like_count,
        repost_count,
        reply_count,
        comments,
        repost_of_id: repost_of_str,
        is_pure_repost,
        reposted_by_peer_id: is_pure_repost.then(|| author.root_hex.clone()),
        reposted_by_handle: is_pure_repost.then(|| author.handle.clone()),
        reposted_by_display_name: is_pure_repost.then(|| author.display_name.clone()),
        quoted_post: quoted_dto,
        target_wall_peer_id,
        target_wall_handle,
        target_wall_display_name,
        avatar_data_url: proj_avatar_data_url,
        avatar_color_hex: proj_avatar_color_hex,
        short_tag: proj_short_tag,
        is_public: ring == SCOPE_RING_PUBLIC,
        is_friend: card_is_friend,
        is_following_author: card_is_following,
        parent_post_id: parent_post_str,
        root_post_id: None,
        timestamp_ms: rec_ms,
        hlc_logical: rec_log,
        is_from_me,
        edited_at_ms: if is_edited { rec_ms } else { 0 },
        is_edited,
        can_edit: is_from_me && !is_pure_repost,
        deleted_at_ms: 0,
        is_deleted: false,
        can_delete: is_from_me,
        body_spans: card_body_spans,
        mentions: card_mentions,
        group_id: group_id_hex,
        group_title,
        is_local: is_local_island,
        is_pseudonymous,
        pseudonym_principal_id,
        author_name: proj_author_name,
    }
}

/// O(log N) single-post DTO projection (supports both `FeedPost` and `WallNote` anchors).
pub(crate) fn project_single_feed_post_dto_by_id(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    post_id: &str,
    now_s: u64,
) -> Option<FeedPostJson> {
    let eid = derive_entity_id(post_id);
    let (fact, anchor) = get_content_anchor(&guard.rel, &eid)?;
    if is_peer_blocked(&guard.rel, &fact.author_root) {
        return None;
    }
    match anchor.surface {
        ContentSurface::WallNote { wall_owner } => Some(project_wall_note_as_feed_post_json(
            guard, mycblob, fact, &anchor, wall_owner,
        )),
        ContentSurface::FeedPost {
            ring,
            reply_to,
            group_id,
            is_local_island,
        } => {
            let lrid = guard.identity.local_root_id.into_bytes();
            if (is_local_island && !get_self_prefs(&guard.rel).local_board_opted_in)
                || !is_feed_post_visible_under_friendship_dissolution(guard, &lrid, fact, ring, group_id)
            {
                return None;
            }
            let author = resolve_identity_projection(guard, mycblob, &fact.author_root);
            if is_peer_muted(guard, &fact.author_root, &author.handle) {
                return None;
            }
            let local_root_hex = hex::encode(lrid);
            let is_pure_repost = anchor.repost_of.is_some() && anchor.body.trim().is_empty();
            let engagement_target_eid = if is_pure_repost {
                anchor.repost_of.unwrap_or(eid)
            } else {
                eid
            };
            let (repost_count, target_reposted_by_me) =
                compute_repost_stats_for_target(guard, mycblob, &engagement_target_eid);
            let is_reposted_by_me =
                target_reposted_by_me || (is_pure_repost && fact.author_root == lrid);
            let mut fp = project_feed_post_dto(
                guard,
                mycblob,
                fact,
                &anchor,
                ring,
                reply_to,
                group_id,
                is_local_island,
                &author,
                repost_count,
                is_reposted_by_me,
                false,
                now_s,
                &local_root_hex,
            );
            fp.reply_count = count_recursive_replies_for_entity(guard, mycblob, &engagement_target_eid);
            Some(fp)
        }
        _ => None,
    }
}

/// O(log N) single-post card JSON projection.
pub(crate) fn project_single_feed_post_card_by_id(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    post_id: &str,
    online_pids: &HashSet<[u8; 32]>,
    online_rids: &HashSet<[u8; 32]>,
    now_s: u64,
) -> Option<Value> {
    let fp = project_single_feed_post_dto_by_id(guard, mycblob, post_id, now_s)?;
    Some(project_post_card_with_state(
        guard,
        &fp,
        &HashMap::new(),
        online_pids,
        online_rids,
        now_s,
    ))
}

pub(crate) fn compute_recursive_reply_counts(
    posts: &[FeedPostJson],
    guard: &SocialState,
) -> HashMap<String, usize> {
    compute_recursive_reply_counts_for_view(posts, guard, false)
}

pub(crate) fn compute_recursive_reply_counts_for_view(
    posts: &[FeedPostJson],
    guard: &SocialState,
    include_muted: bool,
) -> HashMap<String, usize> {
    let prefs = get_self_prefs(&guard.rel);
    let mut children: HashMap<&str, Vec<&FeedPostJson>> = HashMap::new();
    for p in posts {
        let author_rid = p
            .root_id
            .as_deref()
            .and_then(|h| parse_bao_root_hex(h).ok())
            .or_else(|| parse_bao_root_hex(&p.peer_id).ok());
        let muted = !include_muted
            && author_rid.map_or_else(
                || is_handle_muted(&prefs, &p.handle),
                |rid| is_peer_muted(guard, &rid, &p.handle),
            );
        if !p.is_deleted && !muted {
            if let Some(ref pid) = p.parent_post_id {
                children.entry(pid.as_str()).or_default().push(p);
            }
        }
    }
    fn count_sub(
        root_id: &str,
        children: &HashMap<&str, Vec<&FeedPostJson>>,
    ) -> usize {
        let mut seen: HashSet<&str> = HashSet::new();
        seen.insert(root_id);
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(root_id);
        let mut total = 0usize;
        let mut steps = 0usize;
        while let Some(cur) = queue.pop_front() {
            if !within_ipc_tree_walk_bound(steps, seen.len()) {
                break;
            }
            steps += 1;
            let Some(list) = children.get(cur) else {
                continue;
            };
            for c in list {
                if !within_ipc_tree_walk_bound(steps, seen.len()) {
                    break;
                }
                if seen.insert(c.id.as_str()) {
                    let c_comments = c.comments.iter().filter(|cm| !cm.is_deleted).count();
                    total += 1 + c_comments;
                    queue.push_back(c.id.as_str());
                }
            }
        }
        total
    }
    let mut counts: HashMap<String, usize> = posts
        .iter()
        .map(|p| {
            let target_id = if p.is_pure_repost {
                p.repost_of_id.as_deref().unwrap_or(p.id.as_str())
            } else {
                p.id.as_str()
            };
            let cnt = count_sub(target_id, &children)
                + p.comments.iter().filter(|c| !c.is_deleted).count();
            (p.id.clone(), cnt)
        })
        .collect();
    for &parent_id in children.keys() {
        if counts.contains_key(parent_id) {
            continue;
        }
        let peid = derive_entity_id(parent_id);
        let direct_comments = guard
            .rel
            .reverse_fk_facts(&peid, EDGE_ROOT, Some(ATTR_CONTENT_ANCHOR))
            .into_iter()
            .filter(|cf| {
                if cf.is_tombstone || is_peer_blocked(&guard.rel, &cf.author_root) {
                    return false;
                }
                let handle = guard
                    .rel
                    .first_entity_attr_fact(&cf.author_root, ATTR_PROFILE_META)
                    .and_then(|f| f.decode_value::<ProfileMetaFacet>().ok())
                    .map(|pm| pm.handle)
                    .unwrap_or_default();
                if !include_muted && is_peer_muted(guard, &cf.author_root, &handle) {
                    return false;
                }
                cf.decode_value::<ContentAnchor>().is_ok_and(|ca| {
                    matches!(
                        ca.surface,
                        ContentSurface::Comment { root_post_id, .. } if root_post_id == peid
                    )
                })
            })
            .count();
        let cnt = count_sub(parent_id, &children) + direct_comments;
        counts.insert(parent_id.to_string(), cnt);
    }
    counts
}

pub(crate) fn resolve_entity_media_label(
    guard: &SocialState,
    entity_id: &[u8; 32],
) -> &'static str {
    if is_entity_locally_purged(&guard.rel, entity_id) {
        return "withheld";
    }
    let lrid = guard.identity.local_root_id.into_bytes();
    let (content_author_opt, has_media, has_nonempty_text) =
        get_content_anchor(&guard.rel, entity_id).map_or(
            (None, false, false),
            |(fact, anchor)| {
                let direct_media = anchor.media.is_some();
                let quote_media = anchor
                    .quote_of
                    .as_ref()
                    .is_some_and(|q| q.fallback_media.is_some());
                let repost_media = anchor
                    .repost_of
                    .and_then(|oid| get_content_anchor(&guard.rel, &oid))
                    .is_some_and(|(_, oa)| oa.media.is_some());
                (
                    Some(fact.author_root),
                    direct_media || quote_media || repost_media,
                    !anchor.body.trim().is_empty(),
                )
            },
        );

    let (mut labelers, clusters) = guard
        .rel
        .entity_attr_facts(entity_id, ATTR_MEDIA_LABEL)
        .into_iter()
        .filter(|f| !f.is_tombstone && !is_peer_blocked(&guard.rel, &f.author_root))
        .filter_map(|f| {
            let ml = f.decode_value::<MediaLabelFacet>().ok()?;
            (f.author_root == ml.reporter_root && ml.label == "mature").then_some(f.author_root)
        })
        .fold(
            (BTreeSet::new(), BTreeSet::new()),
            |(mut labelers, mut clusters), author_root| {
                labelers.insert(author_root);
                clusters.insert(provenance_cluster_id_for_root(guard, &author_root));
                (labelers, clusters)
            },
        );

    let mut report_blur_clusters = 0u32;
    if has_media
        && let Some(author_root) = content_author_opt
    {
        let mut unpresentable_sigs: Vec<ReportSignalFacet> = guard
            .rel
            .entity_attr_facts(&author_root, ATTR_REPORT_SIGNAL)
            .into_iter()
            .filter(|f| !f.is_tombstone)
            .filter_map(|f| f.decode_value::<ReportSignalFacet>().ok())
            .filter(|s| {
                let is_named_1_to_4 = mycelium_data::ReportCategoryCode::from_code(s.category_code)
                    .is_some_and(mycelium_data::ReportCategoryCode::is_named_2252a_or_trauma_channel);
                s.target_entity_id == *entity_id
                    && (is_named_1_to_4 || !has_nonempty_text)
                    && s.verify_signature()
            })
            .collect();
        if !unpresentable_sigs.is_empty() {
            unpresentable_sigs.sort_by(|a, b| {
                a.created_ms
                    .cmp(&b.created_ms)
                    .then_with(|| a.reporter_root.cmp(&b.reporter_root))
            });
            for s in &unpresentable_sigs {
                if s.reporter_root == lrid {
                    labelers.insert(lrid);
                }
            }
            let (g_excl, _) = build_observed_blind_graph(guard, Some(author_root));
            let proofs: Vec<SignedReportTriggerProof> = unpresentable_sigs
                .iter()
                .map(ReportSignalFacet::to_trigger_proof)
                .collect();
            report_blur_clusters = count_blind_independent_report_clusters(&proofs, &g_excl);
        }
    }

    if labelers.is_empty() && report_blur_clusters == 0 {
        return "normal";
    }
    let author_self_tagged = content_author_opt.is_some_and(|ca| labelers.contains(&ca));
    let local_viewer_tagged = labelers.contains(&lrid);
    let distinct_clusters = u32::try_from(clusters.len())
        .unwrap_or(u32::MAX)
        .max(report_blur_clusters);
    if authorize_media_label_projection_kernel(
        author_self_tagged,
        local_viewer_tagged,
        has_media,
        distinct_clusters,
    ) {
        "mature"
    } else {
        "normal"
    }
}

pub(crate) fn provenance_cluster_id_for_root(guard: &SocialState, root_id: &[u8; 32]) -> [u8; 32] {
    let lrid = guard.identity.local_root_id.into_bytes();
    if *root_id == lrid {
        return lrid;
    }
    let mut cur = *root_id;
    let mut visited: BTreeSet<[u8; 32]> = BTreeSet::new();
    for _ in 0..16 {
        if !visited.insert(cur) {
            break;
        }
        let edge = get_self_peer_edge(&guard.rel, &cur);
        if let Some(intro_root) = edge.introduced_by_root
            && intro_root != [0u8; 32]
            && !visited.contains(&intro_root)
        {
            cur = intro_root;
            continue;
        }
        if is_active_standing_edge(&edge)
            || guard
                .presence
                .get(&RootId::from_raw_bytes(cur))
                .is_some_and(|p| p.online.is_online())
        {
            break;
        }
        let accepted_introducer = guard.rel.attr_facts(ATTR_INTRODUCTION).into_iter().find_map(|f| {
            if f.is_tombstone {
                return None;
            }
            let intro = f.decode_value::<IntroductionFacet>().ok()?;
            (intro.status_code == INTRO_STATUS_ACCEPTED
                && intro.introducer_root != [0u8; 32]
                && intro.introducer_root != lrid
                && (intro.party_a_root == cur || intro.party_b_root == cur)
                && !visited.contains(&intro.introducer_root))
            .then_some(intro.introducer_root)
        });
        if let Some(next_root) = accepted_introducer {
            cur = next_root;
        } else {
            break;
        }
    }
    cur
}

fn cached_notes_mf_solution(guard: &SocialState) -> Arc<mycelium_trust::BridgingMfSolution> {
    let seq = guard.rel.mutation_seq();
    if let Ok(r) = guard.cached_notes_mf.read()
        && let Some((cached_seq, ref sol)) = *r
        && cached_seq == seq
    {
        return Arc::clone(sol);
    }

    let observations: Vec<mycelium_trust::BridgingRatingObservation> = guard
        .rel
        .attr_facts(ATTR_CONTEXT_NOTE)
        .into_iter()
        .filter(|nf| !nf.is_tombstone && !is_peer_blocked(&guard.rel, &nf.author_root))
        .filter_map(|nf| {
            let note = nf.decode_value::<ContextNoteFacet>().ok()?;
            (nf.author_root == note.author_root).then_some((nf.record_id, note))
        })
        .flat_map(|(note_id, note)| {
            let post_author_opt =
                get_content_anchor(&guard.rel, &note.post_id).map(|(pf, _)| pf.author_root);
            let note_author = note.author_root;
            let author_cluster = provenance_cluster_id_for_root(guard, &note_author);
            let ratings: Vec<mycelium_trust::BridgingRatingObservation> = guard
                .rel
                .entity_attr_facts(&note_id, ATTR_CONTEXT_NOTE_RATING)
                .into_iter()
                .filter(|rf| !rf.is_tombstone && !is_peer_blocked(&guard.rel, &rf.author_root))
                .filter_map(|rf| {
                    let r = rf.decode_value::<ContextNoteRatingFacet>().ok()?;
                    let is_post_author_veto = Some(r.rater_root) == post_author_opt
                        && r.rating_code != NOTE_RATING_CODE_HELPFUL;
                    if rf.author_root != r.rater_root
                        || r.rater_root == note_author
                        || is_post_author_veto
                    {
                        return None;
                    }
                    let enum_r = rating_code_to_enum(r.rating_code)?;
                    Some(mycelium_trust::BridgingRatingObservation {
                        rater_id: r.rater_root,
                        rater_cluster_id: provenance_cluster_id_for_root(guard, &r.rater_root),
                        item_id: note_id,
                        rating_q16: enum_r.to_q16(),
                    })
                })
                .collect();
            let has_distinct_external_cluster = ratings
                .iter()
                .any(|obs| obs.rater_cluster_id != author_cluster);
            let mut out =
                Vec::with_capacity(ratings.len() + usize::from(has_distinct_external_cluster));
            if has_distinct_external_cluster {
                out.push(mycelium_trust::BridgingRatingObservation {
                    rater_id: note_author,
                    rater_cluster_id: author_cluster,
                    item_id: note_id,
                    rating_q16: mycelium_trust::NOTE_RATING_HELPFUL_Q16,
                });
            }
            out.extend(ratings);
            out
        })
        .collect();

    let sol = Arc::new(mycelium_trust::solve_bridging_matrix_factorization(
        &observations,
        mycelium_trust::BridgingMfConfig::default(),
    ));
    if let Ok(mut w) = guard.cached_notes_mf.write() {
        *w = Some((seq, Arc::clone(&sol)));
    }
    sol
}

pub(crate) fn evaluate_post_context_notes_json(
    guard: &SocialState,
    post_eid: &[u8; 32],
) -> (Value, Vec<Value>) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut notes_for_post: Vec<([u8; 32], ContextNoteFacet)> = guard
        .rel
        .entity_attr_facts(post_eid, ATTR_CONTEXT_NOTE)
        .into_iter()
        .filter(|f| !f.is_tombstone && !is_peer_blocked(&guard.rel, &f.author_root))
        .filter_map(|f| {
            let n = f.decode_value::<ContextNoteFacet>().ok()?;
            (f.author_root == n.author_root).then_some((f.record_id, n))
        })
        .collect();
    if notes_for_post.is_empty() {
        return (Value::Null, Vec::new());
    }
    notes_for_post.sort_by(|a, b| a.1.created_ms.cmp(&b.1.created_ms).then_with(|| a.0.cmp(&b.0)));

    let post_author_opt = get_content_anchor(&guard.rel, post_eid).map(|(pf, _)| pf.author_root);
    let solution = cached_notes_mf_solution(guard);

    let mut best_bridged: Option<(i32, Value)> = None;
    let mut proposed = Vec::new();
    for (note_id, note) in notes_for_post {
        let mut helpful_count = 0u64;
        let mut somewhat_count = 0u64;
        let mut not_helpful_count = 0u64;
        let mut my_rating: Option<&'static str> = None;
        for rf in guard
            .rel
            .entity_attr_facts(&note_id, ATTR_CONTEXT_NOTE_RATING)
        {
            if rf.is_tombstone || is_peer_blocked(&guard.rel, &rf.author_root) {
                continue;
            }
            if let Ok(r) = rf.decode_value::<ContextNoteRatingFacet>() {
                if rf.author_root != r.rater_root {
                    continue;
                }
                if r.rater_root == lrid {
                    my_rating = rating_code_as_str(r.rating_code);
                }
                let is_post_author_veto = Some(r.rater_root) == post_author_opt
                    && r.rating_code != NOTE_RATING_CODE_HELPFUL;
                if r.rater_root == note.author_root || is_post_author_veto {
                    continue;
                }
                match r.rating_code {
                    NOTE_RATING_CODE_HELPFUL => helpful_count += 1,
                    NOTE_RATING_CODE_SOMEWHAT => somewhat_count += 1,
                    NOTE_RATING_CODE_NOT_HELPFUL => not_helpful_count += 1,
                    _ => continue,
                }
            }
        }
        let (intercept_q16, is_bridged) = solution
            .items
            .get(&note_id)
            .map_or((0, false), |est| (est.intercept_iota_q16, est.consensus_reached));
        let dto = json!({
            "noteId": hex::encode(note_id),
            "body": note.body,
            "sourceUrl": note.source_url,
            "interceptQ16": intercept_q16,
            "helpfulCount": helpful_count,
            "somewhatCount": somewhat_count,
            "notHelpfulCount": not_helpful_count,
            "myRating": my_rating,
            "isBridged": is_bridged,
        });
        if is_bridged {
            match best_bridged {
                None => best_bridged = Some((intercept_q16, dto)),
                Some((prev_iota, ref prev_dto)) if intercept_q16 > prev_iota => {
                    let mut demoted = prev_dto.clone();
                    if let Some(o) = demoted.as_object_mut() {
                        o.insert("isBridged".into(), json!(false));
                    }
                    proposed.push(demoted);
                    best_bridged = Some((intercept_q16, dto));
                }
                Some(_) => {
                    let mut demoted = dto;
                    if let Some(o) = demoted.as_object_mut() {
                        o.insert("isBridged".into(), json!(false));
                    }
                    proposed.push(demoted);
                }
            }
        } else {
            proposed.push(dto);
        }
    }

    (
        best_bridged.map_or(Value::Null, |(_, dto)| dto),
        proposed,
    )
}

pub(crate) fn attach_safety_post_dto_fields(
    guard: &SocialState,
    post_eid: &[u8; 32],
    is_deleted: bool,
    is_local: bool,
    obj: &mut serde_json::Map<String, Value>,
) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let (my_tier, _) = active_reach_restriction_for_root(guard, &lrid);
    let media_label = resolve_entity_media_label(guard, post_eid);
    let can_author_note = !is_deleted && !is_local && my_tier == 0;
    let (bridged_note, proposed_notes) = if is_deleted {
        (Value::Null, Vec::new())
    } else {
        evaluate_post_context_notes_json(guard, post_eid)
    };
    obj.insert("mediaLabel".into(), json!(media_label));
    obj.insert("canAuthorContextNote".into(), json!(can_author_note));
    obj.insert("contextNote".into(), bridged_note);
    obj.insert("proposedContextNotes".into(), json!(proposed_notes));
}

pub(crate) fn project_post_card_with_state(
    guard: &SocialState,
    p: &FeedPostJson,
    reply_counts: &HashMap<String, usize>,
    online_pids: &HashSet<[u8; 32]>,
    online_rids: &HashSet<[u8; 32]>,
    now_s: u64,
) -> Value {
    let author_rid = p
        .root_id
        .as_deref()
        .and_then(|s| parse_bao_root_hex(s).ok())
        .or_else(|| parse_bao_root_hex(&p.peer_id).ok())
        .unwrap_or([0u8; 32]);
    let is_on = online_pids.contains(&author_rid) || online_rids.contains(&author_rid);
    let is_following = is_following_contact_root(guard, &author_rid);
    let is_f_and_f = is_known_friend_root(guard, &author_rid) && is_following;
    let mut card = project_post_card_json(p, is_on, is_f_and_f, now_s);
    let target_id_str = if p.is_pure_repost {
        p.repost_of_id.as_deref().unwrap_or(p.id.as_str())
    } else {
        p.id.as_str()
    };
    let target_eid = derive_entity_id(target_id_str);
    if let Some(obj) = card.as_object_mut() {
        obj.insert(
            "canonicalHandle".into(),
            json!(if p.is_pseudonymous {
                String::new()
            } else {
                canonical_handle_or_empty(&p.handle)
            }),
        );
        if let Some(arr) = obj.get_mut("comments").and_then(Value::as_array_mut) {
            for cm in arr.iter_mut() {
                if let Some(co) = cm.as_object_mut() {
                    let h = co
                        .get("handle")
                        .or_else(|| co.get("authorHandle"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let ch = canonical_handle_or_empty(h);
                    co.insert("canonicalHandle".into(), json!(ch));
                    co.insert("authorCanonicalHandle".into(), json!(ch));
                }
            }
        }
        if let Some(qo) = obj.get_mut("quotedPost").and_then(Value::as_object_mut) {
            let h = qo.get("handle").and_then(Value::as_str).unwrap_or("");
            qo.insert("canonicalHandle".into(), json!(canonical_handle_or_empty(h)));
        }
        obj.insert(
            "replyCount".into(),
            json!(*reply_counts.get(&p.id).unwrap_or(&p.reply_count)),
        );
        attach_safety_post_dto_fields(guard, &target_eid, p.is_deleted, p.is_local, obj);
    }
    card
}

/// Resolved quote candidate prior to optional cross-scope CAS blob replication.
pub(crate) struct ResolvedQuoteCandidate {
    pub(crate) repost_of_id: Option<[u8; 32]>,
    pub(crate) quote_ref: QuoteRef,
    pub(crate) inline_fallback_bytes: Option<(String, Vec<u8>)>,
    pub(crate) source_group_id: Option<[u8; 32]>,
}

pub(crate) fn source_group_id_for_entity(guard: &SocialState, eid: &[u8; 32]) -> Option<[u8; 32]> {
    let (_, anchor) = get_content_anchor(&guard.rel, eid)?;
    match anchor.surface {
        ContentSurface::FeedPost { group_id: Some(gid), .. } => Some(gid),
        ContentSurface::Comment { root_post_id, .. } => {
            get_content_anchor(&guard.rel, &root_post_id).and_then(|(_, ra)| match ra.surface {
                ContentSurface::FeedPost { group_id, .. } => group_id,
                _ => None,
            })
        }
        _ => None,
    }
}

pub(crate) fn resolve_shared_post_by_id(guard: &SocialState, pid: &str) -> Option<ResolvedQuoteCandidate> {
    let target_eid = derive_entity_id(pid);
    let (fact, anchor) = get_content_anchor(&guard.rel, &target_eid)?;
    let outer_group_id = source_group_id_for_entity(guard, &target_eid);
    if anchor.body.trim().is_empty() && anchor.repost_of.is_some() {
        if let Some(inner) = anchor.quote_of {
            let inner_group_id = source_group_id_for_entity(guard, &inner.target_id).or(outer_group_id);
            return Some(ResolvedQuoteCandidate {
                repost_of_id: Some(inner.target_id),
                quote_ref: inner,
                inline_fallback_bytes: None,
                source_group_id: inner_group_id,
            });
        }
    }
    Some(ResolvedQuoteCandidate {
        repost_of_id: Some(fact.record_id),
        quote_ref: QuoteRef {
            target_id: fact.record_id,
            target_author: fact.author_root,
            target_hlc_ms: fact.hlc_ms,
            fallback_body: Some(anchor.body),
            fallback_media: anchor.media,
        },
        inline_fallback_bytes: None,
        source_group_id: outer_group_id,
    })
}

pub(crate) fn resolve_shared_post_from_payload(
    guard: &SocialState,
    payload: &Value,
) -> Option<ResolvedQuoteCandidate> {
    if let Some(obj) = payload.get("sharedPost").filter(|v| v.is_object()) {
        let parsed = parse_shared_post_input(obj);
        let explicit_group_id = obj
            .get("groupId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| parse_bao_root_hex(s).ok());
        let id_str = if !parsed.id.trim().is_empty() {
            parsed.id.clone()
        } else {
            payload
                .get("repostOfId")
                .or_else(|| payload.get("sharedPostId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_string()
        };
        if !id_str.is_empty() {
            if let Some(mut live) = resolve_shared_post_by_id(guard, &id_str) {
                if live.source_group_id.is_none() {
                    live.source_group_id = explicit_group_id;
                }
                return Some(live);
            }
        }
        let target_id = if !id_str.is_empty() {
            derive_entity_id(&id_str)
        } else {
            [0u8; 32]
        };
        let source_group_id = if target_id != [0u8; 32] {
            source_group_id_for_entity(guard, &target_id).or(explicit_group_id)
        } else {
            explicit_group_id
        };
        let inline_fallback_bytes = parsed
            .media_bytes
            .zip(parsed.media_mime.clone())
            .map(|(b, m)| (m, b));
        let fallback_media = inline_fallback_bytes.as_ref().map(|(m, b)| MediaRef {
            cid: Cid::from_mime_and_bytes(m, b),
            mime: m.clone(),
            filename: None,
            width: None,
            height: None,
            animated: parsed.animated,
        });
        return Some(ResolvedQuoteCandidate {
            repost_of_id: (!id_str.is_empty()).then_some(target_id),
            quote_ref: QuoteRef {
                target_id,
                target_author: parsed.author_root_id,
                target_hlc_ms: parsed.timestamp_unix_s.saturating_mul(1000),
                fallback_body: Some(parsed.body),
                fallback_media,
            },
            inline_fallback_bytes,
            source_group_id,
        });
    }
    let pid = payload
        .get("repostOfId")
        .or_else(|| payload.get("sharedPostId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    resolve_shared_post_by_id(guard, pid)
}

pub(crate) fn compute_repost_stats_for_target(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    target_eid: &[u8; 32],
) -> (usize, bool) {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut seen = HashSet::new();
    let mut repost_count = 0usize;
    let mut is_reposted_by_me = false;
    for fact in guard
        .rel
        .reverse_fk_facts(target_eid, EDGE_QUOTE, Some(ATTR_CONTENT_ANCHOR))
    {
        if fact.is_tombstone || !seen.insert(fact.record_id) {
            continue;
        }
        let Ok(anchor) = fact.decode_value::<ContentAnchor>() else {
            continue;
        };
        if !matches!(anchor.surface, ContentSurface::FeedPost { .. })
            || anchor.repost_of != Some(*target_eid)
        {
            continue;
        }
        let author = resolve_identity_projection(guard, mycblob, &fact.author_root);
        if is_peer_muted(guard, &fact.author_root, &author.handle)
            || is_peer_blocked(&guard.rel, &fact.author_root)
        {
            continue;
        }
        repost_count += 1;
        if fact.author_root == lrid && anchor.body.trim().is_empty() {
            is_reposted_by_me = true;
        }
    }
    (repost_count, is_reposted_by_me)
}

pub(crate) fn count_recursive_replies_for_entity(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    target_eid: &[u8; 32],
) -> usize {
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    seen.insert(*target_eid);
    let mut queue: VecDeque<[u8; 32]> = VecDeque::new();
    queue.push_back(*target_eid);
    let mut total = 0usize;
    let mut steps = 0usize;

    while let Some(cur_eid) = queue.pop_front() {
        if !within_ipc_tree_walk_bound(steps, seen.len()) {
            break;
        }
        steps += 1;
        for edge_kind in [EDGE_ROOT, EDGE_PARENT] {
            for fact in guard
                .rel
                .reverse_fk_facts(&cur_eid, edge_kind, Some(ATTR_CONTENT_ANCHOR))
            {
                if !within_ipc_tree_walk_bound(steps, seen.len()) {
                    break;
                }
                if fact.is_tombstone || seen.contains(&fact.record_id) {
                    continue;
                }
                let Ok(anchor) = fact.decode_value::<ContentAnchor>() else {
                    continue;
                };
                let is_child_reply = match anchor.surface {
                    ContentSurface::Comment {
                        root_post_id,
                        parent_id,
                    } => root_post_id == cur_eid || parent_id == cur_eid,
                    ContentSurface::FeedPost { reply_to, .. } => reply_to == Some(cur_eid),
                    _ => false,
                };
                if !is_child_reply {
                    continue;
                }
                let author = resolve_identity_projection(guard, mycblob, &fact.author_root);
                if is_peer_muted(guard, &fact.author_root, &author.handle)
                    || is_peer_blocked(&guard.rel, &fact.author_root)
                {
                    continue;
                }
                if seen.insert(fact.record_id) {
                    total += 1;
                    queue.push_back(fact.record_id);
                }
            }
        }
    }
    total
}

struct WallNoteCommonHydrated {
    id: String,
    author: ProjectedIdentity,
    ts_unix_s: u64,
    is_edited: bool,
    is_from_me: bool,
    can_delete: bool,
    reactions: BTreeMap<String, usize>,
    my_reactions: Vec<String>,
    like_count: usize,
    is_liked_by_me: bool,
    repost_count: usize,
    is_reposted_by_me: bool,
    reply_count: usize,
    media_kind: Option<String>,
    media_filename: Option<String>,
    media_uri: Option<String>,
    media_data_url: Option<String>,
    media_size_bytes: Option<usize>,
    animated: bool,
    media_mime: Option<String>,
    body_spans: Vec<crate::domain::posts::BodySpanDto>,
    mentions: Vec<crate::domain::posts::MentionDto>,
}

fn hydrate_wall_note_common(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    fact: &StoredRelFact,
    anchor: &ContentAnchor,
    wall_owner: [u8; 32],
    local_root_hex: &str,
) -> WallNoteCommonHydrated {
    let lrid = guard.identity.local_root_id.into_bytes();
    let author = resolve_identity_projection(guard, mycblob, &fact.author_root);
    let post_eid = fact.record_id;
    let id = content_id_str(&post_eid, anchor);
    let ts_unix_s = fact.hlc_ms / 1000;
    let is_edited = guard
        .record_envelopes
        .get(&(fact.scope_id, post_eid))
        .is_some_and(|e| e.is_edited);
    let is_from_me = fact.author_root == lrid;
    let can_delete = is_from_me || wall_owner == lrid;
    let react_map = reaction_actors_for_target(guard, &post_eid, false);
    let (reactions, mut my_reactions, like_count, _) =
        compute_reaction_summary(&react_map, local_root_hex);
    let is_liked_by_me = my_reactions.iter().any(|r| r == "❤️" || r == "❤");
    let (repost_count, is_reposted_by_me) =
        compute_repost_stats_for_target(guard, mycblob, &post_eid);
    if is_reposted_by_me && !my_reactions.contains(&"🔁".to_string()) {
        my_reactions.push("🔁".to_string());
    }
    let reply_count = count_recursive_replies_for_entity(guard, mycblob, &post_eid);
    let (media_kind, media_filename, media_uri, media_data_url, media_size_bytes, animated) =
        anchor
            .media
            .as_ref()
            .map_or((None, None, None, None, None, false), |m| {
                hydrate_media_ref(mycblob, m, "wall")
            });
    let media_mime = anchor.media.as_ref().map(|m| m.mime.clone());
    let (body_spans, mentions) = project_body_spans(&anchor.body, &anchor.mentions, |p, t| {
        resolve_mention_target_in_state(guard, mycblob, p, t)
    });
    WallNoteCommonHydrated {
        id,
        author,
        ts_unix_s,
        is_edited,
        is_from_me,
        can_delete,
        reactions,
        my_reactions,
        like_count,
        is_liked_by_me,
        repost_count,
        is_reposted_by_me,
        reply_count,
        media_kind,
        media_filename,
        media_uri,
        media_data_url,
        media_size_bytes,
        animated,
        media_mime,
        body_spans,
        mentions,
    }
}

pub(crate) fn project_wall_note_as_feed_post_json(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    fact: &StoredRelFact,
    anchor: &ContentAnchor,
    wall_owner: [u8; 32],
) -> FeedPostJson {
    let now_s = spacetime_now_s(guard);
    let lrid = guard.identity.local_root_id.into_bytes();
    let local_root_hex = hex::encode(lrid);
    let wall_proj = resolve_identity_projection(guard, mycblob, &wall_owner);
    let post_eid = fact.record_id;
    let h = hydrate_wall_note_common(guard, mycblob, fact, anchor, wall_owner, &local_root_hex);
    let is_friend = is_known_friend_root(guard, &fact.author_root);
    let is_following = is_following_contact_root(guard, &fact.author_root);

    let mut comments: Vec<PostCommentJson> = guard
        .rel
        .reverse_fk_facts(&post_eid, EDGE_ROOT, Some(ATTR_CONTENT_ANCHOR))
        .into_iter()
        .filter_map(|cf| {
            let ca = cf.decode_value::<ContentAnchor>().ok()?;
            let ContentSurface::Comment {
                root_post_id,
                parent_id,
            } = ca.surface
            else {
                return None;
            };
            if root_post_id != post_eid {
                return None;
            }
            let c_author = resolve_identity_projection(guard, mycblob, &cf.author_root);
            if is_peer_muted(guard, &cf.author_root, &c_author.handle)
                || is_peer_blocked(&guard.rel, &cf.author_root)
            {
                return None;
            }
            Some(project_comment_dto(
                guard,
                mycblob,
                cf,
                &ca,
                &root_post_id,
                &parent_id,
            ))
        })
        .collect();
    comments.sort_by(|a, b| {
        a.timestamp_unix_s
            .cmp(&b.timestamp_unix_s)
            .then_with(|| a.id.cmp(&b.id))
    });

    FeedPostJson {
        id: h.id,
        peer_id: h.author.root_hex.clone(),
        root_id: Some(h.author.root_hex),
        handle: h.author.handle,
        display_name: Some(h.author.display_name.clone()),
        ring: ring_byte_to_ui_str(SCOPE_RING_FRIENDS),
        timestamp: format_relative_timestamp(h.ts_unix_s, now_s),
        timestamp_unix_s: h.ts_unix_s,
        body: anchor.body.clone(),
        trigrams: truncate_preview(&anchor.body, 80),
        foaf_banner: None,
        aura: json!({}),
        voucher: None,
        media_uri: h.media_uri,
        media_mime: h.media_mime,
        media_kind: h.media_kind,
        media_filename: h.media_filename,
        media_size_bytes: h.media_size_bytes,
        scrubbed_exif_count: 0,
        reactions: h.reactions,
        media_data_url: h.media_data_url,
        animated: h.animated,
        my_reactions: h.my_reactions,
        like_count: h.like_count,
        repost_count: h.repost_count,
        reply_count: h.reply_count,
        comments,
        repost_of_id: None,
        is_pure_repost: false,
        reposted_by_peer_id: None,
        reposted_by_handle: None,
        reposted_by_display_name: None,
        quoted_post: None,
        target_wall_peer_id: Some(wall_proj.root_hex),
        target_wall_handle: Some(wall_proj.handle),
        target_wall_display_name: Some(wall_proj.display_name),
        avatar_data_url: h.author.avatar_data_url,
        avatar_color_hex: h.author.avatar_color_hex,
        short_tag: h.author.short_tag,
        is_public: false,
        is_friend,
        is_following_author: is_following,
        parent_post_id: None,
        root_post_id: None,
        timestamp_ms: fact.hlc_ms,
        hlc_logical: fact.hlc_logical,
        is_from_me: h.is_from_me,
        edited_at_ms: if h.is_edited { fact.hlc_ms } else { 0 },
        is_edited: h.is_edited,
        can_edit: h.is_from_me,
        deleted_at_ms: 0,
        is_deleted: false,
        can_delete: h.can_delete,
        body_spans: h.body_spans,
        mentions: h.mentions,
        group_id: None,
        group_title: None,
        is_local: false,
        is_pseudonymous: false,
        pseudonym_principal_id: None,
        author_name: Some(h.author.display_name),
    }
}

fn project_single_wall_post_dto(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    fact: &StoredRelFact,
    anchor: ContentAnchor,
    wall_owner: [u8; 32],
    target_proj: &ProjectedIdentity,
    local_root_hex: &str,
) -> WallPostJson {
    let h = hydrate_wall_note_common(guard, mycblob, fact, &anchor, wall_owner, local_root_hex);
    let rel_ts = format_relative_timestamp(h.ts_unix_s, spacetime_now_s(guard).max(h.ts_unix_s));
    WallPostJson {
        id: h.id,
        target_peer_id: target_proj.root_hex.clone(),
        target_root_id: Some(target_proj.root_hex.clone()),
        target_handle: target_proj.handle.clone(),
        target_display_name: Some(target_proj.display_name.clone()),
        author_peer_id: h.author.root_hex.clone(),
        author_root_id: Some(h.author.root_hex),
        author_handle: h.author.handle,
        author_display_name: Some(h.author.display_name),
        body: anchor.body,
        timestamp_unix_s: h.ts_unix_s,
        media_data_url: h.media_data_url,
        animated: h.animated,
        hlc_physical_ms: fact.hlc_ms,
        hlc_logical: fact.hlc_logical,
        create_nonce_hex: None,
        edited_at_ms: if h.is_edited { fact.hlc_ms } else { 0 },
        edited_hlc_logical: 0,
        edit_sig: None,
        is_edited: h.is_edited,
        can_edit: h.is_from_me,
        deleted_at_ms: 0,
        deleted_hlc_logical: 0,
        delete_sig: None,
        deleted_by_root_id: None,
        is_deleted: false,
        can_delete: h.can_delete,
        wire_mentions: anchor.mentions,
        body_spans: h.body_spans,
        mentions: h.mentions,
        avatar_color_hex: h.author.avatar_color_hex,
        initials: h.author.initials,
        short_tag: h.author.short_tag.clone(),
        author_short_tag: h.author.short_tag,
        timestamp: rel_ts.clone(),
        relative_time: rel_ts,
        avatar_data_url: h.author.avatar_data_url,
        media_mime: h.media_mime,
        media_kind: h.media_kind,
        media_uri: h.media_uri,
        media_filename: h.media_filename,
        media_size_bytes: h.media_size_bytes.map(|sz| sz as u64),
        reactions: h.reactions,
        my_reactions: h.my_reactions,
        like_count: h.like_count,
        is_liked_by_me: h.is_liked_by_me,
        can_react: true,
        reply_count: h.reply_count,
        repost_count: h.repost_count,
        is_reposted_by_me: h.is_reposted_by_me,
        created_at_unix_s: h.ts_unix_s,
    }
}

/// O(log N) single-wall-note projection by `wall_id`.
pub(crate) fn project_single_wall_post_by_id(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    target_root: &[u8; 32],
    wall_id: &str,
) -> Option<WallPostJson> {
    let eid = derive_entity_id(wall_id);
    let (fact, anchor) = get_content_anchor(&guard.rel, &eid)?;
    let ContentSurface::WallNote { wall_owner } = anchor.surface else {
        return None;
    };
    if wall_owner != *target_root || is_peer_blocked(&guard.rel, &fact.author_root) {
        return None;
    }
    let local_root_hex = hex::encode(guard.identity.local_root_id.as_bytes());
    let target_proj = resolve_identity_projection(guard, mycblob, target_root);
    Some(project_single_wall_post_dto(
        guard,
        mycblob,
        fact,
        anchor,
        wall_owner,
        &target_proj,
        &local_root_hex,
    ))
}

/// O(log N + k) reverse-FK `VAE` wall-note query for `target_root`.
pub(crate) fn collect_wall_posts_for_target(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    target_root: &[u8; 32],
) -> Vec<WallPostJson> {
    let local_root_hex = hex::encode(guard.identity.local_root_id.as_bytes());
    let target_proj = resolve_identity_projection(guard, mycblob, target_root);
    let mut list: Vec<WallPostJson> = guard
        .rel
        .reverse_fk_facts(target_root, EDGE_ROOT, Some(ATTR_CONTENT_ANCHOR))
        .into_iter()
        .filter_map(|fact| {
            let anchor = fact.decode_value::<ContentAnchor>().ok()?;
            let ContentSurface::WallNote { wall_owner } = anchor.surface else {
                return None;
            };
            if wall_owner != *target_root || is_peer_blocked(&guard.rel, &fact.author_root) {
                return None;
            }
            Some(project_single_wall_post_dto(
                guard,
                mycblob,
                fact,
                anchor,
                wall_owner,
                &target_proj,
                &local_root_hex,
            ))
        })
        .collect();
    list.sort_by(|a, b| {
        b.hlc_physical_ms
            .cmp(&a.hlc_physical_ms)
            .then_with(|| b.hlc_logical.cmp(&a.hlc_logical))
            .then_with(|| b.id.cmp(&a.id))
    });
    list
}

/// O(log N + k) reverse-FK `VAE` receipt watermark lookup for `channel_scope`.
/// Returns `(reader_root, delivered_up_to, read_up_to, deliv_rcpt_ts, read_rcpt_ts)`.
pub(crate) fn collect_receipt_watermarks_for_channel(
    guard: &SocialState,
    channel_scope: &[u8; 32],
) -> HashMap<[u8; 32], ((u64, u32), Option<(u64, u32)>, u64, Option<u64>)> {
    let mut best: HashMap<[u8; 32], ((u64, u32), Option<(u64, u32)>, u64, Option<u64>)> =
        HashMap::new();
    for fact in guard
        .rel
        .reverse_fk_facts(channel_scope, EDGE_CHANNEL, Some(ATTR_RECEIPT_WATERMARK))
    {
        let Ok(wm) = fact.decode_value::<ReceiptWatermark>() else {
            continue;
        };
        let reader = fact.author_root;
        let deliv_ts = wm.receipt_hlc_ms.max(wm.delivered_up_to.0);
        let read_ts = wm.read_up_to.map(|(rms, _)| {
            wm.read_receipt_hlc_ms
                .unwrap_or(wm.receipt_hlc_ms)
                .max(rms)
        });
        best.entry(reader)
            .and_modify(|(d_wm, r_wm, d_ts, r_ts)| {
                *d_wm = (*d_wm).max(wm.delivered_up_to);
                *d_ts = (*d_ts).max(deliv_ts);
                if let Some(nr) = wm.read_up_to {
                    *r_wm = Some(r_wm.map_or(nr, |pr| pr.max(nr)));
                }
                if let Some(nt) = read_ts {
                    *r_ts = Some(r_ts.map_or(nt, |pt| pt.max(nt)));
                }
            })
            .or_insert((wm.delivered_up_to, wm.read_up_to, deliv_ts, read_ts));
    }
    best
}

fn project_chat_fact_json<'a, F>(
    guard: &'a SocialState,
    mycblob: &MycblobStreamer,
    fact: &StoredRelFact,
    anchor: &ContentAnchor,
    now_s: u64,
    resolve_reply: F,
) -> Option<Value>
where
    F: Fn([u8; 32], [u8; 32]) -> Option<(&'a StoredRelFact, ContentAnchor)>,
{
    let lrid = guard.identity.local_root_id.into_bytes();
    let local_root_hex = hex::encode(lrid);
    let read_receipts_enabled = get_self_prefs(&guard.rel).read_receipts_enabled;

    let ContentSurface::ChatMsg {
        channel_scope,
        ref channel_id,
        ref channel_kind,
        reply_to,
    } = anchor.surface
    else {
        return None;
    };
    let (rec_ms, rec_log) = (fact.hlc_ms, fact.hlc_logical);
    let rec_author = fact.author_root;
    if is_peer_blocked(&guard.rel, &rec_author) {
        return None;
    }
    if let ChannelKind::DmPair(a, b) = channel_kind {
        let partner = if *a == lrid { *b } else { *a };
        if is_peer_blocked(&guard.rel, &partner) {
            return None;
        }
    }
    if is_entity_locally_purged(&guard.rel, &fact.record_id)
        || get_self_channel_edge(&guard.rel, &channel_scope)
            .clear_watermark
            .is_some_and(|(w, l)| (rec_ms, rec_log) <= (w, l))
    {
        return None;
    }
    let msg_id_s = content_id_str(&fact.record_id, anchor);
    let is_from_me = rec_author == lrid;
    let sender = resolve_identity_projection(guard, mycblob, &rec_author);
    let react_map = reaction_actors_for_target(guard, &fact.record_id, true);
    let (reactions, my_reactions, _, _) = compute_reaction_summary(&react_map, &local_root_hex);

    let (receipt_status, status_ts_ms, effective_recv_ms, peer_read_ms, recipient_receipts) =
        if !is_from_me {
            (None, 0u64, None, None, Vec::<Value>::new())
        } else {
            let mut expected_recipients: Vec<[u8; 32]> = Vec::new();
            let mut push_rcpt = |r: [u8; 32]| {
                if r != lrid && !expected_recipients.contains(&r) {
                    expected_recipients.push(r);
                }
            };
            match channel_kind {
                ChannelKind::DmPair(a, b) => {
                    push_rcpt(*a);
                    push_rcpt(*b);
                }
                ChannelKind::Group(gid) => {
                    if get_group_anchor(&guard.rel, gid).is_some() {
                        for m in get_active_group_members(&guard.rel, gid) {
                            push_rcpt(m.member_root);
                        }
                    } else if let Some((_, cm)) = get_channel_meta(&guard.rel, &channel_scope) {
                        for r in cm.member_roots {
                            push_rcpt(r);
                        }
                    }
                }
                ChannelKind::Event(ev_id) => {
                    if let Some((_, ev)) = get_event_anchor(&guard.rel, ev_id) {
                        push_rcpt(ev.host_root);
                        for r in ev.invited_roots {
                            push_rcpt(r);
                        }
                        if let Some(gid) = ev.parent_group {
                            for m in get_active_group_members(&guard.rel, &gid) {
                                push_rcpt(m.member_root);
                            }
                        }
                    }
                }
                ChannelKind::Unknown { .. } => {
                    if let Some((_, cm)) = get_channel_meta(&guard.rel, &channel_scope) {
                        for r in cm.member_roots {
                            push_rcpt(r);
                        }
                    }
                }
            }
            if let Some(env) = guard.record_envelopes.get(&(fact.scope_id, fact.record_id)) {
                match &env.policy {
                    ScopePolicy::Pair(a, b) => {
                        push_rcpt(*a);
                        push_rcpt(*b);
                    }
                    ScopePolicy::ExplicitRoots(rs) => {
                        for &r in rs {
                            push_rcpt(r);
                        }
                    }
                    _ => {}
                }
            }
            let watermarks = collect_receipt_watermarks_for_channel(guard, &channel_scope);
            let custody_recv_ms = guard.custody_acked_ms.get(&fact.record_id).copied();
            let mut recipient_receipts = Vec::with_capacity(expected_recipients.len());
            let mut all_recv = !expected_recipients.is_empty();
            let mut all_read = !expected_recipients.is_empty();
            let mut max_recv_ms: Option<u64> = None;
            let mut max_read_ms: Option<u64> = None;
            let single_recipient_custody =
                (expected_recipients.len() == 1).then_some(custody_recv_ms).flatten();

            for &rid in &expected_recipients {
                let wm_entry = watermarks.get(&rid);
                let read_ts = wm_entry.and_then(|(_, r_wm, _, r_ts)| {
                    r_wm.filter(|&(rms, rlog)| (rms, rlog) >= (rec_ms, rec_log))
                        .and(r_ts.or_else(|| r_wm.map(|(rms, _)| rms)))
                });
                let wm_recv_ts = wm_entry.and_then(|&(d_wm, r_wm, d_ts, r_ts)| {
                    let eff_wm = r_wm.map_or(d_wm, |rw| d_wm.max(rw));
                    ((eff_wm) >= (rec_ms, rec_log)).then(|| r_ts.map_or(d_ts, |rt| d_ts.max(rt)))
                });
                let recv_ts = match (wm_recv_ts, single_recipient_custody) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
                if let Some(t) = recv_ts {
                    max_recv_ms = Some(max_recv_ms.map_or(t, |p| p.max(t)));
                } else {
                    all_recv = false;
                }
                if let Some(t) = read_ts {
                    max_read_ms = Some(max_read_ms.map_or(t, |p| p.max(t)));
                } else {
                    all_read = false;
                }
                let (r_status, r_ts) = if read_receipts_enabled && read_ts.is_some() {
                    ("read", read_ts.unwrap_or(rec_ms))
                } else if let Some(t) = recv_ts {
                    ("received", t)
                } else {
                    ("sent", rec_ms)
                };
                let r_proj = resolve_identity_projection(guard, mycblob, &rid);
                let r_canon = canonical_handle_or_empty(&r_proj.handle);
                recipient_receipts.push(json!({
                    "rootId": r_proj.root_hex,
                    "peerId": r_proj.root_hex,
                    "handle": r_proj.handle,
                    "canonicalHandle": r_canon,
                    "shortTag": r_proj.short_tag,
                    "displayName": r_proj.display_name,
                    "initials": r_proj.initials,
                    "avatarDataUrl": r_proj.avatar_data_url,
                    "avatarColorHex": r_proj.avatar_color_hex,
                    "status": r_status,
                    "timestampMs": r_ts,
                }));
            }

            if expected_recipients.is_empty() {
                let wm_recv = watermarks
                    .iter()
                    .filter(|&(&r, &(d_wm, r_wm, _, _))| {
                        r != lrid && r_wm.map_or(d_wm, |rw| d_wm.max(rw)) >= (rec_ms, rec_log)
                    })
                    .map(|(_, &(_, _, d_ts, r_ts))| r_ts.map_or(d_ts, |rt| d_ts.max(rt)))
                    .max();
                let wm_read = watermarks
                    .iter()
                    .filter(|&(&r, &(_, r_wm, _, _))| {
                        r != lrid && r_wm.is_some_and(|rw| rw >= (rec_ms, rec_log))
                    })
                    .filter_map(|(_, &(_, _, _, r_ts))| r_ts)
                    .max();
                max_recv_ms = match (wm_recv, custody_recv_ms) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
                max_read_ms = wm_read;
                all_recv = max_recv_ms.is_some();
                all_read = max_read_ms.is_some();
            }

            let (receipt_code, status_ts_ms) = classify_message_receipt_state(
                rec_ms,
                rec_ms,
                all_recv,
                max_recv_ms.unwrap_or(0),
                all_read && read_receipts_enabled,
                max_read_ms.unwrap_or(0),
                read_receipts_enabled,
            );
            let status_str = match receipt_code {
                RECEIPT_STATE_READ => Some("read"),
                RECEIPT_STATE_RECEIVED => Some("received"),
                RECEIPT_STATE_SENT => Some("sent"),
                _ => None,
            };
            (
                status_str,
                status_ts_ms,
                max_recv_ms,
                max_read_ms.filter(|_| read_receipts_enabled),
                recipient_receipts,
            )
        };

    let (media_kind, media_filename, media_uri, media_data_url, media_size_bytes, animated) =
        anchor
            .media
            .as_ref()
            .map_or((None, None, None, None, None, false), |m| {
                hydrate_media_ref(mycblob, m, "attachment")
            });
    let (body_spans, mentions) = project_body_spans(&anchor.body, &anchor.mentions, |p, t| {
        resolve_mention_target_in_state(guard, mycblob, p, t)
    });

    let (
        reply_to_id_str,
        reply_author_is_me,
        reply_sender_opt,
        reply_handle_opt,
        reply_peer_opt,
        reply_preview_opt,
        reply_is_deleted,
    ) = if let Some(target_eid) = reply_to {
        let target_id_s = resolve_content_id_str(&guard.rel, &target_eid);
        if let Some((target_fact, target_a)) = resolve_reply(channel_scope, target_eid) {
            if !is_entity_locally_purged(&guard.rel, &target_eid)
                && !is_peer_blocked(&guard.rel, &target_fact.author_root)
            {
                let target_is_me = target_fact.author_root == lrid;
                let tgt_author =
                    resolve_identity_projection(guard, mycblob, &target_fact.author_root);
                let reply_sender_name = if target_is_me {
                    "You".to_string()
                } else {
                    tgt_author.display_name
                };
                let reply_preview_text = if !target_a.body.trim().is_empty() {
                    target_a.body
                } else if target_a.quote_of.is_some() {
                    "Shared post".to_string()
                } else if let Some(ref m) = target_a.media {
                    match media_kind_from_mime(&m.mime) {
                        "image" => "Photo".to_string(),
                        "video" => "Video".to_string(),
                        _ => m
                            .filename
                            .clone()
                            .unwrap_or_else(|| "Attachment".to_string()),
                    }
                } else {
                    "Attachment".to_string()
                };
                (
                    Some(target_id_s),
                    Some(target_is_me),
                    Some(reply_sender_name),
                    Some(tgt_author.handle),
                    Some(tgt_author.root_hex),
                    Some(reply_preview_text),
                    false,
                )
            } else {
                (
                    Some(target_id_s),
                    None,
                    Some("Message".to_string()),
                    None,
                    None,
                    Some("Message deleted".to_string()),
                    true,
                )
            }
        } else {
            (
                Some(target_id_s),
                None,
                Some("Message".to_string()),
                None,
                None,
                Some("Message deleted".to_string()),
                true,
            )
        }
    } else {
        (None, None, None, None, None, None, false)
    };

    let quoted_dto = anchor
        .quote_of
        .as_ref()
        .map(|q| project_quote_ref(guard, mycblob, q));
    let is_edited = guard
        .record_envelopes
        .get(&(fact.scope_id, fact.record_id))
        .is_some_and(|e| e.is_edited);
    let ts_s = rec_ms / 1000;

    let rel_ts = format_relative_timestamp(ts_s, now_s);
    let sender_canon = canonical_handle_or_empty(&sender.handle);
    let mut obj = serde_json::Map::with_capacity(52);
    obj.insert("id".into(), json!(msg_id_s));
    obj.insert("channel".into(), json!(channel_id));
    obj.insert("channelId".into(), json!(channel_id));
    obj.insert("conversationId".into(), json!(channel_id));
    obj.insert("senderPeerId".into(), json!(sender.root_hex));
    obj.insert("senderRootId".into(), json!(sender.root_hex));
    obj.insert("senderShortTag".into(), json!(sender.short_tag));
    obj.insert("shortTag".into(), json!(sender.short_tag));
    obj.insert("senderHandle".into(), json!(sender.handle));
    obj.insert("senderCanonicalHandle".into(), json!(sender_canon));
    obj.insert("canonicalHandle".into(), json!(sender_canon));
    obj.insert("senderDisplayName".into(), json!(sender.display_name));
    obj.insert("senderInitials".into(), json!(sender.initials));
    obj.insert("initials".into(), json!(sender.initials));
    obj.insert("avatarDataUrl".into(), json!(sender.avatar_data_url));
    obj.insert("avatarColorHex".into(), json!(sender.avatar_color_hex));
    obj.insert("body".into(), json!(anchor.body));
    obj.insert("timestamp".into(), json!(rel_ts));
    obj.insert("relativeTime".into(), json!(rel_ts));
    obj.insert("timestampUnixS".into(), json!(ts_s));
    obj.insert("timestampMs".into(), json!(rec_ms));
    obj.insert("hlcLogical".into(), json!(rec_log));
    obj.insert("isFromMe".into(), json!(is_from_me));
    obj.insert("replyToId".into(), json!(reply_to_id_str));
    obj.insert("replyAuthorIsMe".into(), json!(reply_author_is_me));
    obj.insert("replySenderDisplayName".into(), json!(reply_sender_opt));
    obj.insert("replySenderHandle".into(), json!(reply_handle_opt));
    obj.insert("replySenderPeerId".into(), json!(reply_peer_opt));
    obj.insert("replyPreviewText".into(), json!(reply_preview_opt));
    obj.insert("replyIsDeleted".into(), json!(reply_is_deleted));
    obj.insert("sharedPost".into(), json!(quoted_dto));
    obj.insert("mediaUri".into(), json!(media_uri));
    obj.insert("mediaMime".into(), json!(anchor.media.as_ref().map(|m| m.mime.clone())));
    obj.insert("mediaKind".into(), json!(media_kind));
    obj.insert("mediaFilename".into(), json!(media_filename));
    obj.insert("mediaSizeBytes".into(), json!(media_size_bytes));
    obj.insert("mediaDataUrl".into(), json!(media_data_url));
    obj.insert("animated".into(), json!(animated));
    obj.insert("reactions".into(), json!(reactions));
    obj.insert("myReactions".into(), json!(my_reactions));
    obj.insert("isEdited".into(), json!(is_edited));
    obj.insert("editedAtMs".into(), json!(if is_edited { rec_ms } else { 0 }));
    let can_delete = authorize_content_tombstone_kernel(
        CONTENT_SURFACE_CHAT,
        u8::from(is_from_me),
        0,
    ) == 1;
    obj.insert("canEdit".into(), json!(is_from_me));
    obj.insert("isDeleted".into(), json!(false));
    obj.insert("deletedAtMs".into(), json!(0));
    obj.insert("canDelete".into(), json!(can_delete));
    obj.insert("deliveryStatus".into(), json!(receipt_status));
    obj.insert("receiptStatus".into(), json!(receipt_status));
    obj.insert(
        "statusTimestampMs".into(),
        json!((is_from_me && status_ts_ms > 0).then_some(status_ts_ms)),
    );
    obj.insert("sentTimestampMs".into(), json!(rec_ms));
    obj.insert("receivedTimestampMs".into(), json!(effective_recv_ms));
    obj.insert("readTimestampMs".into(), json!(peer_read_ms));
    obj.insert("recipientReceipts".into(), json!(recipient_receipts));
    obj.insert("bodySpans".into(), json!(body_spans));
    obj.insert("mentions".into(), json!(mentions));
    obj.insert(
        "mediaLabel".into(),
        json!(resolve_entity_media_label(guard, &fact.record_id)),
    );
    Some(Value::Object(obj))
}

/// O(log N) single-chat-message JSON projection by `record_id`.
pub(crate) fn project_single_chat_message_json(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    record_id: &[u8; 32],
    now_s: u64,
) -> Option<Value> {
    let (fact, anchor) = get_content_anchor(&guard.rel, record_id)?;
    project_chat_fact_json(guard, mycblob, fact, &anchor, now_s, |cs, target_eid| {
        let (tf, ta) = get_content_anchor(&guard.rel, &target_eid)?;
        matches!(
            ta.surface,
            ContentSurface::ChatMsg { channel_scope, .. } if channel_scope == cs
        )
        .then_some((tf, ta))
    })
}

pub(crate) fn build_all_chat_messages_json(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    now_s: u64,
) -> Vec<Value> {
    // Channel-scoped lookup for reply previews (prevents cross-channel leakage!).
    let mut reply_lookup: HashMap<([u8; 32], [u8; 32]), (&StoredRelFact, ContentAnchor)> =
        HashMap::new();
    let mut chat_facts: Vec<(&StoredRelFact, ContentAnchor)> = Vec::new();
    for fact in guard.rel.attr_facts(ATTR_CONTENT_ANCHOR) {
        let Ok(anchor) = fact.decode_value::<ContentAnchor>() else {
            continue;
        };
        if let ContentSurface::ChatMsg { channel_scope, .. } = anchor.surface {
            reply_lookup.insert((channel_scope, fact.record_id), (fact, anchor.clone()));
            chat_facts.push((fact, anchor));
        }
    }

    let mut out: Vec<Value> = chat_facts
        .into_iter()
        .filter_map(|(fact, anchor)| {
            project_chat_fact_json(guard, mycblob, fact, &anchor, now_s, |cs, target_eid| {
                reply_lookup.get(&(cs, target_eid)).cloned()
            })
        })
        .collect();

    out.sort_by(|a, b| {
        a["timestampMs"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&b["timestampMs"].as_u64().unwrap_or(0))
            .then_with(|| a["hlcLogical"].as_u64().cmp(&b["hlcLogical"].as_u64()))
            .then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
    });
    out
}

/// Relational conversation projector: dynamically derives active & archived conversations
/// from `ATTR_CHANNEL_META`, `ATTR_CONTENT_ANCHOR(ChatMsg)`, `ATTR_EVENT_ANCHOR`, and
/// `ATTR_SELF_CHANNEL_EDGE` — zero stored `conversations` map!
pub(crate) fn derive_conversation_records(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
) -> Vec<(ConversationRecord, [u8; 32], ChannelKind)> {
    let lrid = guard.identity.local_root_id.into_bytes();
    struct ConvAgg {
        channel_id: String,
        kind: ChannelKind,
        explicit_title: Option<String>,
        member_roots: BTreeSet<[u8; 32]>,
        last_activity_ms: u64,
        hlc_logical: u32,
        last_preview: Option<String>,
        last_sender_root: Option<[u8; 32]>,
        has_live_messages: bool,
        is_event_member_channel: bool,
        is_group_member_channel: bool,
        inbound_msg_stamps: Vec<(u64, u32)>,
        own_sent_watermark: Option<(u64, u32)>,
    }
    let mut map: BTreeMap<[u8; 32], ConvAgg> = BTreeMap::new();

    // 1. Seed from `ATTR_CHANNEL_META`
    for fact in guard.rel.attr_facts(ATTR_CHANNEL_META) {
        let Ok(cm) = fact.decode_value::<ChannelMetaFacet>() else {
            continue;
        };
        if let ChannelKind::DmPair(a, b) = cm.kind {
            let partner = if a == lrid { b } else { a };
            if is_peer_blocked(&guard.rel, &partner) {
                continue;
            }
        }
        let formal_group_members: Option<Vec<[u8; 32]>> = match cm.kind {
            ChannelKind::Group(gid) if get_group_anchor(&guard.rel, &gid).is_some() => {
                if !is_active_group_member(&guard.rel, &gid, &lrid) {
                    continue;
                }
                Some(
                    get_active_group_members(&guard.rel, &gid)
                        .into_iter()
                        .map(|m| m.member_root)
                        .collect(),
                )
            }
            _ => None,
        };
        let cs = fact.primary_entity;
        let entry = map.entry(cs).or_insert_with(|| ConvAgg {
            channel_id: cm.channel_id.clone(),
            kind: cm.kind.clone(),
            explicit_title: cm.title.clone(),
            member_roots: BTreeSet::new(),
            last_activity_ms: fact.hlc_ms,
            hlc_logical: fact.hlc_logical,
            last_preview: None,
            last_sender_root: None,
            has_live_messages: false,
            is_event_member_channel: false,
            is_group_member_channel: formal_group_members.is_some(),
            inbound_msg_stamps: Vec::new(),
            own_sent_watermark: None,
        });
        if cm.title.as_deref().is_some_and(|t| !t.trim().is_empty()) {
            entry.explicit_title = cm.title;
        }
        if let Some(active_members) = formal_group_members {
            entry.is_group_member_channel = true;
            for m in active_members {
                entry.member_roots.insert(m);
            }
        } else {
            for m in cm.member_roots {
                entry.member_roots.insert(m);
            }
        }
    }

    // 1b. Seed formal PQ TreeKEM Group chats where `chat_enabled == true` and local user is an active member.
    for grp_fact in guard.rel.attr_facts(ATTR_GROUP_ANCHOR) {
        let Ok(ga) = grp_fact.decode_value::<GroupAnchor>() else {
            continue;
        };
        if !ga.chat_enabled {
            continue;
        }
        let group_id = grp_fact.primary_entity;
        if !is_active_group_member(&guard.rel, &group_id, &lrid) {
            continue;
        }
        let grp_scope = SpacetimeScope::group(&group_id, 0);
        let clear_wm = get_self_channel_edge(&guard.rel, &grp_scope).clear_watermark;
        if clear_wm.is_some_and(|(w, l)| (grp_fact.hlc_ms, grp_fact.hlc_logical) <= (w, l)) {
            continue;
        }
        let grp_ch = format!("grp:{}", hex::encode(group_id));
        let entry = map.entry(grp_scope).or_insert_with(|| ConvAgg {
            channel_id: grp_ch,
            kind: ChannelKind::Group(group_id),
            explicit_title: Some(ga.title.clone()),
            member_roots: BTreeSet::new(),
            last_activity_ms: grp_fact.hlc_ms,
            hlc_logical: grp_fact.hlc_logical,
            last_preview: None,
            last_sender_root: None,
            has_live_messages: false,
            is_event_member_channel: false,
            is_group_member_channel: true,
            inbound_msg_stamps: Vec::new(),
            own_sent_watermark: None,
        });
        entry.explicit_title = Some(ga.title);
        entry.is_group_member_channel = true;
        for m in get_active_group_members(&guard.rel, &group_id) {
            entry.member_roots.insert(m.member_root);
        }
        entry.member_roots.insert(lrid);
    }

    // 2. Seed event chats for events where local user is host or Going/Maybe
    for ev_fact in guard.rel.attr_facts(ATTR_EVENT_ANCHOR) {
        let Ok(ev) = ev_fact.decode_value::<EventAnchor>() else {
            continue;
        };
        if ev.is_local_island && !get_self_prefs(&guard.rel).local_board_opted_in {
            continue;
        }
        if let Some(gid) = ev.parent_group
            && !is_active_group_member(&guard.rel, &gid, &lrid)
        {
            continue;
        }
        let event_id = ev_fact.primary_entity;
        let is_host = ev.host_root == lrid;
        let eff = compute_effective_rsvp_for_root_fast(guard, &event_id, &ev, &lrid);
        if !is_event_chat_member(false, is_host, eff) {
            continue;
        }
        let tier0_scope = SpacetimeScope::group(&event_id, 0);
        let clear_wm = get_self_channel_edge(&guard.rel, &tier0_scope).clear_watermark;
        if clear_wm.is_some_and(|(w, l)| (ev_fact.hlc_ms, ev_fact.hlc_logical) <= (w, l)) {
            continue;
        }
        let ev_ch = format!("evt:{}", hex::encode(event_id));
        let entry = map.entry(tier0_scope).or_insert_with(|| ConvAgg {
            channel_id: ev_ch,
            kind: ChannelKind::Event(event_id),
            explicit_title: Some(ev.title.clone()),
            member_roots: BTreeSet::new(),
            last_activity_ms: ev_fact.hlc_ms,
            hlc_logical: ev_fact.hlc_logical,
            last_preview: None,
            last_sender_root: None,
            has_live_messages: false,
            is_event_member_channel: true,
            is_group_member_channel: false,
            inbound_msg_stamps: Vec::new(),
            own_sent_watermark: None,
        });
        entry.explicit_title = Some(ev.title);
        entry.is_event_member_channel = true;
        entry.member_roots.insert(ev.host_root);
        for r in ev.invited_roots {
            entry.member_roots.insert(r);
        }
        if let Some(gid) = ev.parent_group {
            for m in get_active_group_members(&guard.rel, &gid) {
                entry.member_roots.insert(m.member_root);
            }
        }
    }

    // 3. Fold all live non-purged, post-clear-watermark `ChatMsg` facts
    for fact in guard.rel.attr_facts(ATTR_CONTENT_ANCHOR) {
        let Ok(anchor) = fact.decode_value::<ContentAnchor>() else {
            continue;
        };
        let ContentSurface::ChatMsg {
            channel_scope,
            channel_id,
            channel_kind,
            ..
        } = anchor.surface
        else {
            continue;
        };
        if is_entity_locally_purged(&guard.rel, &fact.record_id)
            || is_peer_blocked(&guard.rel, &fact.author_root)
        {
            continue;
        }
        if let ChannelKind::DmPair(a, b) = channel_kind {
            let partner = if a == lrid { b } else { a };
            if is_peer_blocked(&guard.rel, &partner) {
                continue;
            }
        }
        let clear_wm = get_self_channel_edge(&guard.rel, &channel_scope).clear_watermark;
        if clear_wm.is_some_and(|(w, l)| (fact.hlc_ms, fact.hlc_logical) <= (w, l)) {
            continue;
        }
        // For formal group chats, verify local user is still an active group member.
        let mut is_formal_group = false;
        if let ChannelKind::Group(gid) = channel_kind
            && get_group_anchor(&guard.rel, &gid).is_some()
        {
            is_formal_group = true;
            if !is_active_group_member(&guard.rel, &gid, &lrid) {
                continue;
            }
        }
        // For event chats, verify local user is still an event chat member.
        if let ChannelKind::Event(ev_id) = channel_kind {
            let member_ok = get_event_anchor(&guard.rel, &ev_id).is_some_and(|(_, ev)| {
                let is_host = ev.host_root == lrid;
                let eff = compute_effective_rsvp_for_root_fast(guard, &ev_id, &ev, &lrid);
                is_event_chat_member(false, is_host, eff)
            });
            if !member_ok {
                continue;
            }
        }
        let media_kind = anchor.media.as_ref().map(|m| media_kind_from_mime(&m.mime));
        let preview = format_chat_message_preview_with_media(
            &anchor.body,
            anchor.quote_of.is_some(),
            media_kind,
            anchor.media.as_ref().and_then(|m| m.filename.as_deref()),
        );
        let entry = map.entry(channel_scope).or_insert_with(|| ConvAgg {
            channel_id: channel_id.clone(),
            kind: channel_kind.clone(),
            explicit_title: None,
            member_roots: BTreeSet::new(),
            last_activity_ms: 0,
            hlc_logical: 0,
            last_preview: None,
            last_sender_root: None,
            has_live_messages: false,
            is_event_member_channel: false,
            is_group_member_channel: is_formal_group,
            inbound_msg_stamps: Vec::new(),
            own_sent_watermark: None,
        });
        entry.has_live_messages = true;
        if !is_formal_group {
            entry.member_roots.insert(fact.author_root);
        }
        if fact.author_root == lrid {
            let stamp = (fact.hlc_ms, fact.hlc_logical);
            entry.own_sent_watermark =
                Some(entry.own_sent_watermark.map_or(stamp, |prev| prev.max(stamp)));
        } else {
            entry.inbound_msg_stamps.push((fact.hlc_ms, fact.hlc_logical));
        }
        if let ChannelKind::DmPair(a, b) = channel_kind {
            entry.member_roots.insert(a);
            entry.member_roots.insert(b);
        }
        if (fact.hlc_ms, fact.hlc_logical) >= (entry.last_activity_ms, entry.hlc_logical) {
            entry.last_activity_ms = fact.hlc_ms;
            entry.hlc_logical = fact.hlc_logical;
            entry.last_preview = preview;
            entry.last_sender_root = Some(fact.author_root);
        }
    }

    let mut results = Vec::new();
    for (cs, agg) in map {
        if !agg.has_live_messages && !agg.is_event_member_channel && !agg.is_group_member_channel {
            continue;
        }
        let self_edge = get_self_channel_edge(&guard.rel, &cs);
        let unread_count = if agg.inbound_msg_stamps.is_empty() {
            0
        } else {
            let local_receipt_read_wm = guard
                .rel
                .reverse_fk_facts(&cs, EDGE_CHANNEL, Some(ATTR_RECEIPT_WATERMARK))
                .into_iter()
                .filter(|f| !f.is_tombstone && f.author_root == lrid)
                .filter_map(|f| f.decode_value::<ReceiptWatermark>().ok()?.read_up_to)
                .max();
            let effective_read_wm = [
                self_edge.local_read_watermark,
                self_edge.clear_watermark,
                local_receipt_read_wm,
                agg.own_sent_watermark,
            ]
            .into_iter()
            .flatten()
            .max();
            agg.inbound_msg_stamps
                .iter()
                .filter(|&&stamp| effective_read_wm.is_none_or(|wm| stamp > wm))
                .count()
        };
        let (kind_str, partner_root, event_id_hex, group_id_hex) = match &agg.kind {
            ChannelKind::DmPair(a, b) => {
                let partner = if *a == lrid { *b } else { *a };
                if is_peer_blocked(&guard.rel, &partner) {
                    continue;
                }
                ("dm", Some(partner), None, None)
            }
            ChannelKind::Group(gid) => {
                let formal = get_group_anchor(&guard.rel, gid)
                    .map(|_| hex::encode(gid));
                ("group", None, None, formal)
            }
            ChannelKind::Event(eid) => ("event", None, Some(hex::encode(eid)), None),
            ChannelKind::Unknown { .. } => ("group", None, None, None),
        };
        let partner_proj =
            partner_root.map(|r| resolve_identity_projection(guard, mycblob, &r));
        let last_sender_proj = agg
            .last_sender_root
            .map(|r| resolve_identity_projection(guard, mycblob, &r));
        let last_sender_handle = last_sender_proj.as_ref().map(|p| p.handle.clone());
        let last_sender_display_name = last_sender_proj.map(|p| p.display_name);
        let title = if let Some(ref p) = partner_proj {
            p.display_name.clone()
        } else if let Some(t) = agg.explicit_title.as_deref().filter(|s| !s.trim().is_empty()) {
            t.to_string()
        } else {
            String::new()
        };
        let conv = ConversationRecord {
            id: agg.channel_id,
            title,
            participant_handles: Vec::new(),
            participant_peer_ids: agg.member_roots.iter().map(hex::encode).collect(),
            event_id: event_id_hex,
            group_id: group_id_hex,
            last_activity_unix_s: agg.last_activity_ms / 1000,
            kind: kind_str.to_string(),
            partner_peer_id: partner_root.map(hex::encode),
            partner_handle: partner_proj.map(|p| p.handle),
            last_activity_ms: agg.last_activity_ms,
            hlc_logical: agg.hlc_logical,
            is_pinned: self_edge.pinned,
            pinned_unix_s: self_edge.pinned_unix_s,
            is_archived: self_edge.archived,
            archived_unix_s: self_edge.archived_unix_s,
            last_message_preview: agg.last_preview,
            last_sender_handle,
            last_sender_display_name,
            unread_count,
        };
        results.push((conv, cs, agg.kind));
    }
    results
}

pub(crate) fn build_split_conversations_json(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    online_pids: &HashSet<[u8; 32]>,
    online_rids: &HashSet<[u8; 32]>,
    now_s: u64,
) -> (Vec<Value>, Vec<Value>) {
    let all = derive_conversation_records(guard, mycblob);
    let scope_by_id: HashMap<String, [u8; 32]> =
        all.iter().map(|(c, cs, _)| (c.id.clone(), *cs)).collect();
    let (mut active, mut archived): (Vec<ConversationRecord>, Vec<ConversationRecord>) = all
        .into_iter()
        .map(|(c, _, _)| c)
        .partition(|c| !c.is_archived);
    sort_conversations_inbox(&mut active);
    sort_conversations_archived(&mut archived);

    let lrid = guard.identity.local_root_id.into_bytes();
    let make_participant_dto = |rid: &[u8; 32]| -> ConversationParticipantDto {
        let proj = resolve_identity_projection(guard, mycblob, rid);
        let is_me = *rid == lrid;
        let is_online = is_me
            || proj.is_online
            || online_rids.contains(rid)
            || online_pids.contains(rid);
        ConversationParticipantDto {
            peer_id: proj.peer_id_hex,
            root_id: proj.root_hex,
            handle: proj.handle,
            display_name: proj.display_name,
            avatar_data_url: proj.avatar_data_url,
            avatar_color_hex: proj.avatar_color_hex,
            short_tag: proj.short_tag,
            is_online,
            is_me,
        }
    };

    let project = |conv: &ConversationRecord| -> Value {
        let is_dm = conv.conversation_kind() == Some(ConversationKind::Dm);
        let dm_partner = is_dm
            .then(|| {
                conv.partner_peer_id
                    .as_deref()
                    .and_then(|h| parse_bao_root_hex(h).ok())
                    .map(|rid| {
                        let dto = make_participant_dto(&rid);
                        (
                            dto.display_name.clone(),
                            dto.handle.clone(),
                            dto.avatar_data_url.clone(),
                            dto.is_online,
                            dto.avatar_color_hex.clone(),
                            dto,
                        )
                    })
            })
            .flatten();
        let going_list: Option<Vec<ConversationParticipantDto>> = conv
            .event_id
            .as_deref()
            .and_then(|h| parse_bao_root_hex(h).ok())
            .and_then(|eid| get_event_anchor(&guard.rel, &eid).map(|(_, ev)| (eid, ev)))
            .map(|(eid, ev)| {
                let mut candidate_roots: BTreeSet<[u8; 32]> =
                    ev.invited_roots.iter().copied().collect();
                candidate_roots.insert(ev.host_root);
                if let Some(gid) = ev.parent_group {
                    for m in get_active_group_members(&guard.rel, &gid) {
                        candidate_roots.insert(m.member_root);
                    }
                }
                candidate_roots
                    .iter()
                    .filter(|r| {
                        !is_peer_blocked(&guard.rel, r)
                            && compute_effective_rsvp_for_root_fast(guard, &eid, &ev, r)
                                == RSVP_STATUS_GOING
                    })
                    .map(make_participant_dto)
                    .collect()
            });
        let participants: Vec<ConversationParticipantDto> =
            if let Some((_, _, _, _, _, ref dto)) = dm_partner {
                vec![dto.clone()]
            } else if conv.event_id.is_none() {
                let mut canonical_roots: BTreeSet<[u8; 32]> = BTreeSet::new();
                if let Some(cs) = scope_by_id.get(&conv.id) {
                    if let Some((_, cm)) = get_channel_meta(&guard.rel, cs) {
                        for r in cm.member_roots {
                            canonical_roots.insert(resolve_id_to_root(guard, &r));
                        }
                    }
                }
                for raw_hex in &conv.participant_peer_ids {
                    if let Ok(r) = parse_bao_root_hex(raw_hex) {
                        canonical_roots.insert(resolve_id_to_root(guard, &r));
                    }
                }
                if conv.conversation_kind() == Some(ConversationKind::Group) {
                    canonical_roots.insert(lrid);
                }
                canonical_roots
                    .retain(|r| *r == lrid || !is_peer_blocked(&guard.rel, r));
                canonical_roots.iter().map(make_participant_dto).collect()
            } else {
                Vec::new()
            };
        let title = if let Some((ref dname, ref hdl, _, _, _, _)) = dm_partner {
            if !dname.is_empty() {
                dname.clone()
            } else {
                hdl.clone()
            }
        } else if conv.title.is_empty() {
            conv.event_id
                .as_deref()
                .and_then(|h| parse_bao_root_hex(h).ok())
                .and_then(|eid| get_event_anchor(&guard.rel, &eid).map(|(_, e)| e.title))
                .unwrap_or_else(|| {
                    participants
                        .iter()
                        .filter(|p| !p.is_me)
                        .map(|p| p.display_name.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
        } else {
            conv.title.clone()
        };
        let subtitle = conv
            .last_message_preview
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                dm_partner.as_ref().map(|(dname, hdl, _, _, _, _)| {
                    if !dname.trim().is_empty() {
                        dname.clone()
                    } else {
                        hdl.clone()
                    }
                })
            })
            .unwrap_or_default();
        let avatar = dm_partner.as_ref().and_then(|(_, _, av, _, _, _)| av.clone());
        let is_online = dm_partner.as_ref().is_some_and(|(_, _, _, on, _, _)| *on);
        let dm_short_tag = dm_partner.as_ref().map(|(_, _, _, _, _, dto)| dto.short_tag.clone());
        let dm_display_name = dm_partner
            .as_ref()
            .map(|(dname, _, _, _, _, _)| dname.clone())
            .filter(|s| !s.trim().is_empty());
        let dm_handle = dm_partner.as_ref().map(|(_, hdl, _, _, _, _)| hdl.clone()).unwrap_or_default();
        let dm_avatar_color_hex = dm_partner.map(|(_, _, _, _, c, _)| c);
        let conv_initials = initials_for_name(&title, &dm_handle);
        let conv_rel_time = format_relative_timestamp(conv.last_activity_unix_s, now_s);
        let mut v = project_conversation_json(
            conv,
            title,
            subtitle,
            avatar,
            is_online,
            participants,
            going_list.as_deref(),
            conv_rel_time.clone(),
        );
        if let Some(obj) = v.as_object_mut() {
            let hstate = *guard.event_header_states.get(&conv.id).unwrap_or(&0);
            let (_, tap_act) = event_chat_title_tap_step(hstate);
            let partner_restriction_tier = if is_dm {
                conv.partner_peer_id
                    .as_deref()
                    .and_then(|h| parse_bao_root_hex(h).ok())
                    .map_or(0, |rid| active_reach_restriction_for_root(guard, &rid).0)
            } else {
                0
            };
            obj.insert("headerState".into(), json!(hstate));
            obj.insert("nextTitleTapAction".into(), json!(tap_act));
            obj.insert("partnerRootId".into(), json!(conv.partner_peer_id));
            obj.insert("partnerDisplayName".into(), json!(dm_display_name));
            obj.insert(
                "lastSenderDisplayName".into(),
                json!(conv.last_sender_display_name),
            );
            obj.insert(
                "partnerRestrictionTier".into(),
                json!(partner_restriction_tier),
            );
            obj.insert("partnerShortTag".into(), json!(dm_short_tag));
            obj.insert("shortTag".into(), json!(dm_short_tag.unwrap_or_default()));
            obj.insert(
                "avatarColorHex".into(),
                json!(dm_avatar_color_hex.unwrap_or_else(|| avatar_color_hex_for_seed(&conv.id))),
            );
            if !dm_handle.is_empty() {
                obj.insert(
                    "partnerCanonicalHandle".into(),
                    json!(canonical_handle_or_empty(&dm_handle)),
                );
            }
            obj.insert("initials".into(), json!(conv_initials));
            obj.insert("timestamp".into(), json!(conv_rel_time));
            for key in ["participants", "goingAttendees"] {
                if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) {
                    for p in arr.iter_mut() {
                        if let Some(po) = p.as_object_mut() {
                            let dn = po.get("displayName").and_then(Value::as_str).unwrap_or("");
                            let hdl = po.get("handle").and_then(Value::as_str).unwrap_or("");
                            let ch = canonical_handle_or_empty(hdl);
                            po.insert("initials".into(), json!(initials_for_name(dn, hdl)));
                            po.insert("canonicalHandle".into(), json!(ch));
                        }
                    }
                }
            }
        }
        v
    };
    (active.iter().map(project).collect(), archived.iter().map(project).collect())
}

/// O(log N) single-gathering JSON projection by `event_id`.
pub(crate) fn project_single_gathering_by_id(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    event_id: &[u8; 32],
    online_pids: &HashSet<[u8; 32]>,
    online_rids: &HashSet<[u8; 32]>,
) -> Option<Value> {
    let ev_fact = guard
        .rel
        .first_entity_attr_fact(event_id, ATTR_EVENT_ANCHOR)
        .filter(|f| !f.is_tombstone)?;
    let now_ms = spacetime_now_ms(guard);
    let local_opted_in = get_self_prefs(&guard.rel).local_board_opted_in;
    project_gathering_fact_with_tier(
        guard,
        mycblob,
        ev_fact,
        online_pids,
        online_rids,
        local_opted_in,
        now_ms,
    )
    .map(|(_, _, _, v)| v)
}

fn project_gathering_fact_with_tier(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    ev_fact: &StoredRelFact,
    online_pids: &HashSet<[u8; 32]>,
    online_rids: &HashSet<[u8; 32]>,
    local_opted_in: bool,
    now_ms: u64,
) -> Option<(u8, u64, [u8; 32], Value)> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let ev = ev_fact.decode_value::<EventAnchor>().ok()?;
    if ev.is_local_island && !local_opted_in {
        return None;
    }
    let event_id = ev_fact.primary_entity;
    let host_root = ev.host_root;
    if host_root != lrid && is_peer_blocked(&guard.rel, &host_root) {
        return None;
    }
    let is_edited = guard
        .record_envelopes
        .get(&(ev_fact.scope_id, ev_fact.record_id))
        .is_some_and(|e| e.is_edited);

    let mut rsvp_map: HashMap<[u8; 32], (u64, u32, u8)> = HashMap::new();
    for rf in guard
        .rel
        .reverse_fk_facts(&event_id, EDGE_EVENT, Some(ATTR_EVENT_RSVP))
    {
        let Ok(r) = rf.decode_value::<EventRsvpFacet>() else {
            continue;
        };
        let guest = rf.author_root;
        if guest != lrid && is_peer_blocked(&guard.rel, &guest) {
            continue;
        };
        let entry = rsvp_map.entry(guest).or_insert((0, 0, RSVP_STATUS_NONE));
        if (rf.hlc_ms, rf.hlc_logical) >= (entry.0, entry.1) {
            *entry = (rf.hlc_ms, rf.hlc_logical, r.status_code);
        }
    }

    let deadline_ms = resolve_rsvp_deadline_ms(
        ev.starts_unix_s,
        ev.rsvp_deadline_mode,
        ev.rsvp_deadline_value,
        ev.rsvp_deadline_value,
    );
    let is_host = host_root == lrid;
    let is_delegated_inviter = ev.can_invite_roots.contains(&lrid);
    let (local_code, local_rsvp_ms) = rsvp_map
        .get(&lrid)
        .map_or((RSVP_STATUS_NONE, 0), |&(ms, _, code)| (code, ms));
    let eff_local =
        effective_rsvp_status(is_host, local_code, local_rsvp_ms, deadline_ms, now_ms);
    let stack_tier = gathering_stack_tier(false, is_host, eff_local);
    let can_view_venue = is_host || eff_local == RSVP_STATUS_GOING;
    let _ = is_peer_authorized_for_event(guard, &event_id, &host_root);
    let exact_venue = can_view_venue
        .then(|| find_host_exact_venue(guard, &event_id))
        .flatten();

    let mut going_handles = Vec::new();
    let mut maybe_handles = Vec::new();
    let mut going_attendees = Vec::new();
    let mut maybe_attendees = Vec::new();
    let mut not_going_attendees = Vec::new();
    let mut invited_attendees = Vec::new();
    let mut seen_roots = HashSet::new();

    let inv_scope = derive_invite_channel_scope(&event_id);
    let inv_watermarks = collect_receipt_watermarks_for_channel(guard, &inv_scope);
    let sole_invitee_custody_ms = (is_host
        && ev.invited_roots.iter().filter(|&&r| r != host_root).count() == 1)
        .then(|| guard.custody_acked_ms.get(&event_id).copied())
        .flatten();

    let invite_status_label = |rid: &[u8; 32]| -> &'static str {
        let peer_ack_ms = inv_watermarks
            .get(rid)
            .map(|x| x.2)
            .or(if *rid != host_root {
                sole_invitee_custody_ms
            } else {
                None
            });
        let (code, _) = VerifiedNotifReceiptSemilattice::classify_invite_delivery(
            ev_fact.hlc_ms,
            *rid == host_root || peer_ack_ms.is_some(),
            peer_ack_ms.unwrap_or(0),
        );
        if code == RECEIPT_STATE_RECEIVED {
            "Delivered"
        } else {
            "Invited"
        }
    };

    let mut checked_in_map: HashMap<[u8; 32], (u64, u32)> = HashMap::new();
    if ev.checkin_enabled
        && let Some(vk) = ev.checkin_vk
    {
        for cf in guard.rel.attr_facts(ATTR_EVENT_CHECKIN) {
            if cf.is_tombstone {
                continue;
            }
            let Ok(ci) = cf.decode_value::<EventCheckInFacet>() else {
                continue;
            };
            if ci.event_id != event_id || cf.author_root != ci.attendee_root {
                continue;
            }
            let attendee = ci.attendee_root;
            if attendee != lrid && is_peer_blocked(&guard.rel, &attendee) {
                continue;
            }
            let attendee_is_host = attendee == host_root;
            let attendee_is_invited = !attendee_is_host
                && (ev.invited_roots.contains(&attendee)
                    || ev.parent_group.is_some_and(|gid| {
                        is_active_group_member(&guard.rel, &gid, &attendee)
                    })
                    || ev.is_local_island);
            let sig_ok = <[u8; 64]>::try_from(ci.proof_sig.as_slice()).is_ok_and(|sig_arr| {
                mycelium_crypto::verify_venue_checkin_proof(&vk, &event_id, &attendee, &sig_arr)
            });
            if !authorize_event_venue_checkin(
                ev.checkin_enabled,
                true,
                attendee_is_host,
                attendee_is_invited,
                sig_ok,
            ) {
                continue;
            }
            let entry = checked_in_map.entry(attendee).or_insert((0, 0));
            if (cf.hlc_ms, cf.hlc_logical) >= *entry {
                *entry = (cf.hlc_ms, cf.hlc_logical);
            }
        }
    }
    let my_checked_in = checked_in_map.contains_key(&lrid);

    let make_attendee = |rid: [u8; 32], status: &str, status_label: &str| -> Value {
        let proj = resolve_identity_projection(guard, mycblob, &rid);
        let is_on = rid == lrid
            || proj.is_online
            || online_rids.contains(&rid)
            || online_pids.contains(&rid);
        let peer_ack_ms = inv_watermarks
            .get(&rid)
            .map(|x| x.2)
            .or(if rid != host_root {
                sole_invitee_custody_ms
            } else {
                None
            });
        let (inv_state_code, inv_delivery_ts_ms) =
            VerifiedNotifReceiptSemilattice::classify_invite_delivery(
                ev_fact.hlc_ms,
                rid == host_root || peer_ack_ms.is_some(),
                peer_ack_ms.unwrap_or(0),
            );
        let delivered = inv_state_code == RECEIPT_STATE_RECEIVED || status != "invited";
        let checked_in_at_ms = checked_in_map.get(&rid).map(|&(ms, _)| ms);
        let canon = canonical_handle_or_empty(&proj.handle);
        json!({
            "rootId": proj.root_hex,
            "peerId": proj.root_hex,
            "shortTag": proj.short_tag,
            "handle": proj.handle,
            "canonicalHandle": canon,
            "displayName": proj.display_name,
            "initials": proj.initials,
            "avatarDataUrl": proj.avatar_data_url,
            "avatarColorHex": proj.avatar_color_hex,
            "status": status,
            "statusLabel": status_label,
            "bringingItem": Value::Null,
            "isHost": rid == host_root,
            "canInvite": authorize_gathering_invite_mutation(
                ev.parent_group.is_some(),
                rid == host_root,
                ev.can_invite_roots.contains(&rid),
                false,
            ),
            "isMe": rid == lrid,
            "isOnline": is_on,
            "checkedIn": checked_in_at_ms.is_some(),
            "checkedInAtMs": checked_in_at_ms,
            "inviteDelivered": delivered,
            "deliveryStatus": if delivered { "received" } else { "sent" },
            "deliveryTimestampMs": inv_delivery_ts_ms,
        })
    };

    for (&rid, &(ms, _, raw_code)) in &rsvp_map {
        seen_roots.insert(rid);
        let eff = effective_rsvp_status(rid == host_root, raw_code, ms, deadline_ms, now_ms);
        let proj = resolve_identity_projection(guard, mycblob, &rid);
        match eff {
            RSVP_STATUS_GOING => {
                going_handles.push(proj.handle);
                going_attendees.push(make_attendee(rid, "going", "Going"));
            }
            RSVP_STATUS_MAYBE => {
                maybe_handles.push(proj.handle);
                maybe_attendees.push(make_attendee(rid, "maybe", "Maybe"));
            }
            RSVP_STATUS_NOT_GOING => {
                not_going_attendees.push(make_attendee(rid, "not_going", "Can't Go"));
            }
            _ => {
                invited_attendees.push(make_attendee(rid, "invited", invite_status_label(&rid)));
            }
        }
    }
    if seen_roots.insert(host_root) {
        let host_proj = resolve_identity_projection(guard, mycblob, &host_root);
        going_handles.push(host_proj.handle);
        going_attendees.push(make_attendee(host_root, "going", "Going"));
    }
    for &rid in &ev.invited_roots {
        if rid != lrid && is_peer_blocked(&guard.rel, &rid) {
            continue;
        }
        if seen_roots.insert(rid) {
            invited_attendees.push(make_attendee(rid, "invited", invite_status_label(&rid)));
        }
    }
    if let Some(gid) = ev.parent_group {
        for m in get_active_group_members(&guard.rel, &gid) {
            if m.member_root != lrid && is_peer_blocked(&guard.rel, &m.member_root) {
                continue;
            }
            if seen_roots.insert(m.member_root) {
                invited_attendees.push(make_attendee(
                    m.member_root,
                    "invited",
                    invite_status_label(&m.member_root),
                ));
            }
        }
    }

    let mut checked_in_entries: Vec<(u64, [u8; 32])> = checked_in_map
        .iter()
        .map(|(&rid, &(ms, _))| (ms, rid))
        .collect();
    checked_in_entries.sort_by_key(|&(ms, rid)| (ms, rid));
    let checked_in_attendees: Vec<Value> = checked_in_entries
        .into_iter()
        .map(|(_, rid)| {
            let (raw_code, ms) = rsvp_map
                .get(&rid)
                .map_or((RSVP_STATUS_NONE, 0), |&(ms, _, code)| (code, ms));
            let eff = effective_rsvp_status(rid == host_root, raw_code, ms, deadline_ms, now_ms);
            let (st, lbl) = match eff {
                RSVP_STATUS_GOING => ("going", "Going"),
                RSVP_STATUS_MAYBE => ("maybe", "Maybe"),
                RSVP_STATUS_NOT_GOING => ("not_going", "Can't Go"),
                _ => ("invited", invite_status_label(&rid)),
            };
            make_attendee(rid, st, lbl)
        })
        .collect();

    let attendees: Vec<Value> = going_attendees
        .iter()
        .chain(&maybe_attendees)
        .chain(&not_going_attendees)
        .chain(&invited_attendees)
        .cloned()
        .collect();
    let my_rsvp_str = match eff_local {
        RSVP_STATUS_GOING => "going",
        RSVP_STATUS_MAYBE => "maybe",
        RSVP_STATUS_NOT_GOING => "not_going",
        _ => "invited",
    };
    let deadline_passed = deadline_ms.is_some_and(|d| d > 0 && now_ms >= d);
    let can_rsvp_maybe = !deadline_passed;
    let is_event_chat_member_flag =
        is_host || eff_local == RSVP_STATUS_GOING || eff_local == RSVP_STATUS_MAYBE;
    let host_proj = resolve_identity_projection(guard, mycblob, &host_root);

    let mut obj = serde_json::Map::with_capacity(44);
    obj.insert("eventId".into(), json!(hex::encode(event_id)));
    obj.insert(
        "conversationId".into(),
        json!(format!("evt:{}", hex::encode(event_id))),
    );
    obj.insert("title".into(), json!(ev.title));
    obj.insert("description".into(), json!(ev.description));
    obj.insert("startsUnixS".into(), json!(ev.starts_unix_s));
    obj.insert("endsUnixS".into(), json!(ev.ends_unix_s));
    obj.insert("timezoneName".into(), json!(ev.timezone_name));
    obj.insert("publicAreaHint".into(), json!(ev.public_area_hint));
    obj.insert("exactVenueAddress".into(), json!(exact_venue));
    obj.insert("revealedVenue".into(), json!(exact_venue));
    obj.insert(
        "venueUnlocked".into(),
        json!(can_view_venue && exact_venue.is_some()),
    );
    obj.insert("hostRootId".into(), json!(host_proj.root_hex));
    obj.insert("hostPeerId".into(), json!(host_proj.root_hex));
    obj.insert("hostShortTag".into(), json!(host_proj.short_tag));
    obj.insert("shortTag".into(), json!(host_proj.short_tag));
    let host_canon = canonical_handle_or_empty(&host_proj.handle);
    obj.insert("hostHandle".into(), json!(host_proj.handle));
    obj.insert("hostCanonicalHandle".into(), json!(host_canon));
    obj.insert("canonicalHandle".into(), json!(host_canon));
    obj.insert("hostDisplayName".into(), json!(host_proj.display_name));
    obj.insert("hostInitials".into(), json!(host_proj.initials));
    obj.insert("initials".into(), json!(host_proj.initials));
    obj.insert("hostAvatarColorHex".into(), json!(host_proj.avatar_color_hex));
    obj.insert("avatarColorHex".into(), json!(host_proj.avatar_color_hex));
    obj.insert("ring".into(), json!(ring_byte_to_ui_str(ev.ring)));
    obj.insert("createdUnixS".into(), json!(ev_fact.hlc_ms / 1000));
    let rsvp_deadline_mode_str = match ev.rsvp_deadline_mode {
        RSVP_DEADLINE_MODE_RELATIVE => "relative",
        RSVP_DEADLINE_MODE_ABSOLUTE => "absolute",
        _ => "none",
    };
    obj.insert("rsvpDeadlineMode".into(), json!(rsvp_deadline_mode_str));
    obj.insert("rsvpDeadlineModeCode".into(), json!(ev.rsvp_deadline_mode));
    obj.insert("rsvpDeadlineValue".into(), json!(ev.rsvp_deadline_value));
    obj.insert(
        "rsvpDeadlineOffsetS".into(),
        json!((ev.rsvp_deadline_mode == RSVP_DEADLINE_MODE_RELATIVE)
            .then_some(ev.rsvp_deadline_value)),
    );
    obj.insert("rsvpDeadlineUnixS".into(), json!(deadline_ms.map(|ms| ms / 1000)));
    obj.insert("rsvpDeadlineMs".into(), json!(deadline_ms));
    obj.insert("deadlinePassed".into(), json!(deadline_passed));
    obj.insert("canRsvpMaybe".into(), json!(can_rsvp_maybe));
    obj.insert(
        "canInvite".into(),
        json!(authorize_gathering_invite_mutation(
            ev.parent_group.is_some(),
            is_host,
            is_delegated_inviter,
            false,
        )),
    );
    obj.insert("isEventChatMember".into(), json!(is_event_chat_member_flag));
    obj.insert("myRsvp".into(), json!(my_rsvp_str));
    obj.insert("myRsvpLabel".into(), json!(rsvp_code_to_label(eff_local)));
    obj.insert("goingCount".into(), json!(going_attendees.len()));
    obj.insert("maybeCount".into(), json!(maybe_attendees.len()));
    obj.insert("notGoingCount".into(), json!(not_going_attendees.len()));
    obj.insert("invitedCount".into(), json!(invited_attendees.len()));
    obj.insert("goingHandles".into(), json!(going_handles));
    obj.insert("maybeHandles".into(), json!(maybe_handles));
    obj.insert("goingAttendees".into(), json!(going_attendees));
    obj.insert("maybeAttendees".into(), json!(maybe_attendees));
    obj.insert("notGoingAttendees".into(), json!(not_going_attendees));
    obj.insert("invitedAttendees".into(), json!(invited_attendees));
    obj.insert("attendees".into(), json!(attendees));
    obj.insert(
        "invitedRoots".into(),
        json!(ev.invited_roots.iter().map(hex::encode).collect::<Vec<_>>()),
    );
    obj.insert("potluckItems".into(), json!(Vec::<Value>::new()));
    obj.insert("isHost".into(), json!(is_host));
    obj.insert("showRsvpChoices".into(), json!(!is_host));
    obj.insert("canEdit".into(), json!(is_host));
    obj.insert("canDelete".into(), json!(is_host));
    obj.insert("isEdited".into(), json!(is_edited));
    obj.insert(
        "editedAtMs".into(),
        json!(if is_edited { ev_fact.hlc_ms } else { 0 }),
    );
    let parent_group_title = ev
        .parent_group
        .and_then(|gid| get_group_anchor(&guard.rel, &gid).map(|(_, g)| g.title));
    obj.insert("parentGroupId".into(), json!(ev.parent_group.map(hex::encode)));
    obj.insert("parentGroupTitle".into(), json!(parent_group_title));
    obj.insert("isLocal".into(), json!(ev.is_local_island));
    obj.insert(
        "checkinEnabled".into(),
        json!(ev.checkin_enabled && ev.checkin_vk.is_some()),
    );
    obj.insert("myCheckedIn".into(), json!(my_checked_in));
    obj.insert("checkedInCount".into(), json!(checked_in_attendees.len()));
    obj.insert("checkedInAttendees".into(), json!(checked_in_attendees));
    Some((stack_tier, ev.starts_unix_s, event_id, Value::Object(obj)))
}

pub(crate) fn build_gatherings_json_list(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
    online_pids: &HashSet<[u8; 32]>,
    online_rids: &HashSet<[u8; 32]>,
) -> Vec<Value> {
    let now_ms = spacetime_now_ms(guard);
    let local_opted_in = get_self_prefs(&guard.rel).local_board_opted_in;
    let mut sorted: Vec<(u8, u64, [u8; 32], Value)> = guard
        .rel
        .attr_facts(ATTR_EVENT_ANCHOR)
        .into_iter()
        .filter_map(|ev_fact| {
            project_gathering_fact_with_tier(
                guard,
                mycblob,
                ev_fact,
                online_pids,
                online_rids,
                local_opted_in,
                now_ms,
            )
        })
        .collect();
    sorted.sort_by_key(|a| (a.0, a.1, a.2));
    sorted.into_iter().map(|(_, _, _, v)| v).collect()
}

pub(crate) fn build_introductions_json_list(guard: &SocialState, mycblob: &MycblobStreamer) -> Vec<Value> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut list: Vec<Value> = guard
        .rel
        .attr_facts(ATTR_INTRODUCTION)
        .into_iter()
        .filter_map(|fact| {
            let intro = fact.decode_value::<IntroductionFacet>().ok()?;
            let status = match intro.status_code {
                INTRO_STATUS_ACCEPTED => "accepted",
                INTRO_STATUS_REJECTED => "rejected",
                _ => "pending",
            };
            let is_introducer = intro.introducer_root == lrid;
            let (other_root, other_peer_hint, other_bio_hint) = if intro.party_a_root == lrid {
                (intro.party_b_root, intro.party_b_peer, &intro.party_b_bio_hint)
            } else {
                (intro.party_a_root, intro.party_a_peer, &intro.party_a_bio_hint)
            };
            if is_peer_blocked(&guard.rel, &other_root) {
                return None;
            }
            let introducer_proj =
                resolve_identity_projection(guard, mycblob, &intro.introducer_root);
            let other_proj = resolve_identity_projection(guard, mycblob, &other_root);
            let party_a_proj = resolve_identity_projection(guard, mycblob, &intro.party_a_root);
            let party_b_proj = resolve_identity_projection(guard, mycblob, &intro.party_b_root);
            let other_peer_id = if other_proj.peer_id_hex != other_proj.root_hex {
                other_proj.peer_id_hex
            } else {
                hex::encode(other_peer_hint)
            };
            let other_bio = if !other_proj.bio.is_empty() {
                other_proj.bio
            } else {
                other_bio_hint.clone()
            };
            let id_s = intro_id_str(&fact.record_id, &intro);
            let created_s = fact.hlc_ms / 1000;
            let can_act = status == "pending" && !is_introducer;
            Some(json!({
                "id": id_s,
                "introId": id_s,
                "isIntroducer": is_introducer,
                "introducerPeerId": introducer_proj.peer_id_hex,
                "introducerRootId": introducer_proj.root_hex,
                "introducerShortTag": introducer_proj.short_tag,
                "introducerHandle": introducer_proj.handle,
                "introducerDisplayName": introducer_proj.display_name,
                "introducerInitials": introducer_proj.initials,
                "introducerAvatarColorHex": introducer_proj.avatar_color_hex,
                "otherPeerId": other_peer_id,
                "otherRootId": other_proj.root_hex,
                "otherHandle": other_proj.handle,
                "otherShortTag": other_proj.short_tag,
                "otherDisplayName": other_proj.display_name,
                "otherInitials": other_proj.initials,
                "initials": other_proj.initials,
                "otherBio": other_bio,
                "otherAvatarDataUrl": other_proj.avatar_data_url,
                "otherAvatarColorHex": other_proj.avatar_color_hex,
                "avatarColorHex": other_proj.avatar_color_hex,
                "partyA": {
                    "rootId": party_a_proj.root_hex,
                    "peerId": hex::encode(intro.party_a_peer),
                    "shortTag": party_a_proj.short_tag,
                    "handle": party_a_proj.handle,
                    "displayName": party_a_proj.display_name,
                    "initials": party_a_proj.initials,
                    "bio": if !party_a_proj.bio.is_empty() { party_a_proj.bio } else { intro.party_a_bio_hint },
                    "avatarColorHex": party_a_proj.avatar_color_hex
                },
                "partyB": {
                    "rootId": party_b_proj.root_hex,
                    "peerId": hex::encode(intro.party_b_peer),
                    "shortTag": party_b_proj.short_tag,
                    "handle": party_b_proj.handle,
                    "displayName": party_b_proj.display_name,
                    "initials": party_b_proj.initials,
                    "bio": if !party_b_proj.bio.is_empty() { party_b_proj.bio } else { intro.party_b_bio_hint },
                    "avatarColorHex": party_b_proj.avatar_color_hex
                },
                "note": intro.note,
                "createdUnixS": created_s,
                "createdAtMs": fact.hlc_ms,
                "status": status,
                "statusCode": intro.status_code,
                "canAccept": can_act,
                "canReject": can_act,
            }))
        })
        .collect();
    list.sort_by(|a, b| b["createdUnixS"].as_u64().cmp(&a["createdUnixS"].as_u64()));
    list
}

pub(crate) fn build_pending_friend_invites_json(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
) -> Vec<Value> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut fs_meta: HashMap<[u8; 32], (u64, Option<String>, Option<String>)> = HashMap::new();
    let mut inbound_from_fs: HashSet<[u8; 32]> = HashSet::new();
    for fact in guard.rel.attr_facts(ATTR_FRIENDSHIP_DISSOLUTION) {
        if fact.is_tombstone {
            continue;
        }
        let Ok(fs) = fact.decode_value::<FriendshipDissolutionFacet>() else {
            continue;
        };
        if !fs.request_pending || fs.dissolved {
            continue;
        }
        let other = if fs.initiator_root == lrid {
            fs.target_root
        } else if fs.target_root == lrid {
            inbound_from_fs.insert(fs.initiator_root);
            fs.initiator_root
        } else {
            continue;
        };
        let entry = fs_meta.entry(other).or_insert((0, None, None));
        if fact.hlc_ms >= entry.0 {
            *entry = (
                fact.hlc_ms,
                fs.initiator_display_name
                    .filter(|s| !s.trim().is_empty()),
                fs.initiator_handle.filter(|s| !s.trim().is_empty()),
            );
        }
    }

    let mut rows: Vec<(bool, u64, String, Value)> = Vec::new();
    let mut seen_roots: HashSet<[u8; 32]> = HashSet::new();
    for (peer_root, edge) in all_self_peer_edges(&guard.rel) {
        if peer_root == lrid
            || edge.is_blocked()
            || edge.is_dissolved()
            || is_peer_blocked(&guard.rel, &peer_root)
        {
            continue;
        }
        let is_inbound = edge.is_pending_inbound_invite();
        let is_outbound = !is_inbound && edge.is_pending_outbound_invite();
        if !is_inbound && !is_outbound {
            continue;
        }
        seen_roots.insert(peer_root);
        let proj = resolve_identity_projection(guard, mycblob, &peer_root);
        let (created_ms, fs_dn, fs_hdl) = fs_meta
            .get(&peer_root)
            .cloned()
            .unwrap_or((0, None, None));
        let display_name = if !proj.display_name.trim().is_empty() && proj.display_name != proj.handle {
            proj.display_name.clone()
        } else {
            edge.display_name_hint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or(fs_dn)
                .unwrap_or_else(|| proj.display_name.clone())
        };
        let handle = if !proj.handle.trim().is_empty() {
            proj.handle.clone()
        } else {
            fs_hdl.unwrap_or_default()
        };
        let direction = if is_inbound { "inbound" } else { "outbound" };
        let dto = json!({
            "rootId": proj.root_hex,
            "peerId": proj.peer_id_hex,
            "shortTag": proj.short_tag,
            "handle": handle,
            "displayName": display_name,
            "initials": initials_for_name(&display_name, &handle),
            "avatarDataUrl": proj.avatar_data_url,
            "avatarColorHex": proj.avatar_color_hex,
            "direction": direction,
            "isInbound": is_inbound,
            "isOutbound": !is_inbound,
            "canAccept": is_inbound,
            "canDecline": true,
            "createdAtMs": created_ms,
            "createdUnixS": created_ms / 1000,
        });
        rows.push((is_inbound, created_ms, proj.root_hex, dto));
    }

    for peer_root in inbound_from_fs {
        if peer_root == lrid || seen_roots.contains(&peer_root) || is_peer_blocked(&guard.rel, &peer_root) {
            continue;
        }
        let edge = get_self_peer_edge(&guard.rel, &peer_root);
        if edge.is_blocked() || edge.is_dissolved() || edge.is_intro_accepted() {
            continue;
        }
        let proj = resolve_identity_projection(guard, mycblob, &peer_root);
        let (created_ms, fs_dn, fs_hdl) = fs_meta
            .get(&peer_root)
            .cloned()
            .unwrap_or((0, None, None));
        let display_name = fs_dn
            .or_else(|| {
                (!proj.display_name.trim().is_empty()).then(|| proj.display_name.clone())
            })
            .unwrap_or_else(|| proj.handle.clone());
        let handle = if !proj.handle.trim().is_empty() {
            proj.handle.clone()
        } else {
            fs_hdl.unwrap_or_default()
        };
        let dto = json!({
            "rootId": proj.root_hex,
            "peerId": proj.peer_id_hex,
            "shortTag": proj.short_tag,
            "handle": handle,
            "displayName": display_name,
            "initials": initials_for_name(&display_name, &handle),
            "avatarDataUrl": proj.avatar_data_url,
            "avatarColorHex": proj.avatar_color_hex,
            "direction": "inbound",
            "isInbound": true,
            "isOutbound": false,
            "canAccept": true,
            "canDecline": true,
            "createdAtMs": created_ms,
            "createdUnixS": created_ms / 1000,
        });
        rows.push((true, created_ms, proj.root_hex, dto));
    }

    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    rows.into_iter().map(|(_, _, _, v)| v).collect()
}

pub(crate) fn build_pending_group_inductions_json(
    guard: &SocialState,
    mycblob: &MycblobStreamer,
) -> Vec<Value> {
    let lrid = guard.identity.local_root_id.into_bytes();
    let mut rows: Vec<(u64, String, Value)> = Vec::new();
    for fact in guard.rel.attr_facts(ATTR_GROUP_INDUCTION) {
        if fact.is_tombstone {
            continue;
        }
        let Ok(ind) = fact.decode_value::<GroupInductionFacet>() else {
            continue;
        };
        if ind.status_code != GROUP_INDUCTION_STATUS_PENDING {
            continue;
        }
        if ind.candidate_root != lrid && ind.inductor_root != lrid {
            continue;
        }
        if is_active_group_member(&guard.rel, &ind.group_id, &ind.candidate_root) {
            continue;
        }
        let other = if ind.candidate_root == lrid {
            ind.inductor_root
        } else {
            ind.candidate_root
        };
        if is_peer_blocked(&guard.rel, &other) {
            continue;
        }
        let inductor_proj = resolve_identity_projection(guard, mycblob, &ind.inductor_root);
        let candidate_proj = resolve_identity_projection(guard, mycblob, &ind.candidate_root);
        let (group_title, group_description) = get_group_anchor(&guard.rel, &ind.group_id)
            .map_or_else(
                || (ind.group_title_hint.clone(), ind.group_description_hint.clone()),
                |(_, ga)| (ga.title, ga.description),
            );
        let ind_hex = hex::encode(ind.induction_id);
        let is_inbound = ind.candidate_root == lrid;
        let dto = json!({
            "id": ind_hex,
            "inductionId": ind_hex,
            "groupId": hex::encode(ind.group_id),
            "groupTitle": group_title,
            "groupDescription": group_description,
            "inductorRootId": inductor_proj.root_hex,
            "inductorHandle": inductor_proj.handle,
            "inductorDisplayName": inductor_proj.display_name,
            "inductorInitials": inductor_proj.initials,
            "inductorAvatarColorHex": inductor_proj.avatar_color_hex,
            "candidateRootId": candidate_proj.root_hex,
            "candidateHandle": candidate_proj.handle,
            "candidateDisplayName": candidate_proj.display_name,
            "candidateInitials": candidate_proj.initials,
            "candidateAvatarColorHex": candidate_proj.avatar_color_hex,
            "role": ind.role.as_str(),
            "note": ind.note,
            "status": "pending",
            "statusCode": ind.status_code,
            "direction": if is_inbound { "inbound" } else { "outbound" },
            "isInbound": is_inbound,
            "canAccept": is_inbound,
            "canDecline": is_inbound,
            "createdAtMs": fact.hlc_ms,
            "createdUnixS": fact.hlc_ms / 1000,
        });
        rows.push((fact.hlc_ms, ind_hex, dto));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    rows.into_iter().map(|(_, _, v)| v).collect()
}

pub(crate) fn build_linked_devices_json(guard: &SocialState) -> Vec<Value> {
    let (online_pids, _) = resolve_online_peer_sets(guard);
    let lpid = guard.identity.local_peer_id.into_bytes();
    guard
        .identity
        .device_manifest
        .devices
        .iter()
        .map(|d| {
            let is_current = d.device_id == lpid;
            let is_on = is_current || online_pids.contains(&d.device_id);
            let rights = crate::fabric::CapabilityRights::from_bits(d.cap_rights);
            json!({
                "deviceId": hex::encode(d.device_id),
                "label": d.label,
                "addedHlcMs": d.added_hlc_ms,
                "isCurrent": is_current,
                "canRevoke": !is_current,
                "online": is_on,
                "isOnline": is_on,
                "revoked": false,
                "capRights": d.cap_rights,
                "postureTier": d.posture_tier.as_u8(),
                "role": crate::constellation::SignedDeviceManifest::role_label(d.cap_rights),
                "canDecrypt": rights.holds_read_decrypt(),
                "canAuthor": rights.holds_author_content(),
                "canRelay": rights.holds_relay_transit(),
                "canCustody": rights.holds_blind_custody(),
            })
        })
        .collect()
}



pub(crate) fn project_followed_author_json(fa: &FollowedAuthorJson, is_muted: bool) -> Value {
    let mut v = serde_json::to_value(fa).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("canonicalHandle".into(), json!(canonical_handle_or_empty(&fa.handle)));
        obj.insert("shortTag".into(), json!(short_tag_for_root_hex(&fa.root_id)));
        obj.insert(
            "avatarColorHex".into(),
            json!(avatar_color_hex_for_seed(&fa.root_id)),
        );
        obj.insert(
            "initials".into(),
            json!(initials_for_name(&fa.display_name, &fa.handle)),
        );
        obj.insert("isMuted".into(), json!(is_muted));
        obj.insert("isFollowing".into(), json!(true));
        obj.insert("isFollowingAuthor".into(), json!(true));
        obj.insert("isFriend".into(), json!(false));
    }
    v
}

pub(crate) fn project_dht_author_json(
    rec: &SignedDhtAuthorRecord,
    is_muted: bool,
    is_following: bool,
) -> Value {
    let root_hex = hex::encode(rec.root_id);
    json!({
        "rootId": root_hex,
        "peerId": hex::encode(rec.peer_id),
        "shortTag": short_tag_for_root(&rec.root_id),
        "handle": rec.handle,
        "canonicalHandle": canonical_handle_or_empty(&rec.handle),
        "displayName": rec.display_name,
        "initials": initials_for_name(&rec.display_name, &rec.handle),
        "bio": rec.bio,
        "avatarDataUrl": hydrate_data_url_opt(rec.avatar_bytes.as_deref(), rec.avatar_mime.as_deref()),
        "avatarColorHex": avatar_color_hex_for_seed(&root_hex),
        "isMuted": is_muted,
        "isFollowing": is_following,
        "isFollowingAuthor": is_following,
        "isFriend": false,
    })
}


pub(crate) fn decode_media_payload(
    mycblob: &MycblobStreamer,
    payload: &Value,
    allow_any_file: bool,
    author_root_id: [u8; 32],
    now_s: u64,
) -> Result<Option<PreparedAttachment>, UiError> {
    let filename = payload
        .get("mediaFilename")
        .or_else(|| payload.get("filename"))
        .and_then(Value::as_str);
    let mime_hint = payload
        .get("mediaMime")
        .or_else(|| payload.get("mime"))
        .or_else(|| payload.get("mimeType"))
        .and_then(Value::as_str);
    if let Some(raw_uri) = payload
        .get("mediaUri")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = if let Some(rest) = raw_uri.strip_prefix("/mycblob/") {
            format!("mycblob://{rest}")
        } else {
            raw_uri.to_string()
        };
        let resp = mycblob
            .serve_uri(&normalized, None)
            .map_err(|e| UiError::InvalidIpcRequest(format!("media attachment unavailable: {e}")))?;
        let eff_mime = mime_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(resp.content_type.as_str())
            .to_string();
        let eff_name = filename
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| raw_uri.rsplit('/').next().filter(|s| !s.is_empty()))
            .unwrap_or("attachment.bin")
            .to_string();
        check_no_prohibited_audio(&resp.body, Some(&eff_name), Some(&eff_mime))?;
        let kind = media_kind_from_mime(&eff_mime);
        if !allow_any_file && kind == "file" {
            return Err(UiError::InvalidIpcRequest(
                "Only images and videos are supported here".into(),
            ));
        }
        let animated = kind == "video"
            || eff_mime.eq_ignore_ascii_case("image/gif")
            || crate::media_webp::extract_media_webp_metadata(&resp.body)
                .is_some_and(|m| m.animated);
        return Ok(Some(PreparedAttachment {
            bytes: resp.body,
            mime: eff_mime,
            filename: eff_name,
            kind: kind.to_string(),
            animated,
            scrubbed_exif_count: 0,
        }));
    }
    if let Some(durl) = payload
        .get("mediaDataUrl")
        .or_else(|| payload.get("dataUrl"))
        .and_then(Value::as_str)
    {
        if let Some((bytes, parsed_mime)) = extract_data_url_bytes(durl) {
            let eff_mime = mime_hint.or(parsed_mime.as_deref());
            check_no_prohibited_audio(&bytes, filename, eff_mime)?;
            return Ok(Some(prepare_uploaded_attachment(
                &bytes,
                filename,
                eff_mime,
                allow_any_file,
                author_root_id,
                now_s,
            )?));
        }
    }
    if let Some(b64) = payload
        .get("mediaBase64")
        .or_else(|| payload.get("dataBase64"))
        .and_then(Value::as_str)
    {
        let bytes = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| UiError::InvalidIpcRequest(format!("invalid base64: {e}")))?;
        check_no_prohibited_audio(&bytes, filename, mime_hint)?;
        return Ok(Some(prepare_uploaded_attachment(
            &bytes,
            filename,
            mime_hint,
            allow_any_file,
            author_root_id,
            now_s,
        )?));
    }
    Ok(None)
}

