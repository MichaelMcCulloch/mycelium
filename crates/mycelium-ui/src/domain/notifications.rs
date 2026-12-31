// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure Micro-DBSP Z-Set Single-Fire Notification Bounded Context (All 15 Categories).
//!
//! Strictly acyclic domain leaf: imports ONLY from `crate::domain::*`, `crate::verified_client_fsm`,
//! `crate::verified_kernels`, `mycelium_data`, `serde_json`, and `std`. MUST NEVER import `runtime`, `ipc`,
//! `fabric`, `transport`, `lifecycle`, or `server`.

use std::collections::VecDeque;

use mycelium_data::relational::{RelZDelta, SpacetimeRelStore, ZSetAccumulator};
use serde_json::{Value, json};

use crate::domain::conversations::format_chat_message_preview_with_media;
use crate::domain::posts::truncate_preview;
use crate::domain::social_schema::*;
use crate::domain::visibility::{SCOPE_RING_FRIENDS, SCOPE_RING_SELF};
use crate::verified_client_fsm::{VerifiedNotifCenterMealy, VerifiedNotifPermit};
use crate::verified_kernels::{
    INTRO_STATUS_ACCEPTED, INTRO_STATUS_PENDING, NOTIF_KIND_BROADCAST_POST,
    NOTIF_KIND_CHAT_REACTION, NOTIF_KIND_DIRECT_MESSAGE, NOTIF_KIND_EVENT_ADDRESS_UNLOCKED,
    NOTIF_KIND_EVENT_INVITE, NOTIF_KIND_EVENT_MESSAGE, NOTIF_KIND_EVENT_RSVP,
    NOTIF_KIND_EVENT_UPDATE, NOTIF_KIND_FRIEND_INTRODUCTION, NOTIF_KIND_GROUP_MESSAGE,
    NOTIF_KIND_MENTION, NOTIF_KIND_NEW_FRIEND, NOTIF_KIND_POST_REACTION, NOTIF_KIND_POST_REPLY,
    NOTIF_KIND_POST_REPOST_OR_QUOTE, NOTIF_KIND_WALL_NOTE, RSVP_STATUS_GOING, RSVP_STATUS_MAYBE,
    RSVP_STATUS_NOT_GOING, is_event_chat_member,
};

/// Maximum number of notification deduplication keys persisted in the bounded device-local ring.
pub const MAX_NOTIFIED_DEDUPE_KEYS: usize = 4_096;

/// Typed notification deduplication key preventing ad-hoc prefix drift across hydration and live dispatch (`SM-39`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotifDedupeKey(String);

impl NotifDedupeKey {
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[inline]
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    #[must_use]
    pub fn event_invite(event_id: &[u8; 32]) -> Self {
        Self(format!("evt-invite:{}", hex::encode(event_id)))
    }

    #[must_use]
    pub fn event_update(ev_hex: &str, hlc_ms: u64) -> Self {
        Self(format!("evt-update:{ev_hex}:{hlc_ms}"))
    }

    #[must_use]
    pub fn event_venue(event_id: &[u8; 32]) -> Self {
        Self(format!("evt-venue:{}", hex::encode(event_id)))
    }

    #[must_use]
    pub fn event_cancel(ev_hex: &str) -> Self {
        Self(format!("evt-cancel:{ev_hex}"))
    }

    #[must_use]
    pub fn event_rsvp(ev_hex: &str, guest_hex: &str, status_code: u8, hlc_ms: u64) -> Self {
        Self(format!("evt-rsvp:{ev_hex}:{guest_hex}:{status_code}:{hlc_ms}"))
    }

    #[must_use]
    pub fn intro_pending(intro_id_str: &str) -> Self {
        Self(format!("intro:{intro_id_str}"))
    }

    #[must_use]
    pub fn intro_accepted(intro_id_str: &str, actor_hex: &str) -> Self {
        Self(format!("intro-accepted:{intro_id_str}:{actor_hex}"))
    }

    #[must_use]
    pub fn dm(channel_id: &str, cid_s: &str) -> Self {
        Self(format!("dm:{channel_id}:{cid_s}"))
    }

    #[must_use]
    pub fn chat_mention(channel_id: &str, cid_s: &str) -> Self {
        Self(format!("mention:chat:{channel_id}:{cid_s}"))
    }

    #[must_use]
    pub fn wall(cid_s: &str) -> Self {
        Self(format!("wall:{cid_s}"))
    }

    #[must_use]
    pub fn comment(cid_s: &str) -> Self {
        Self(format!("comment:{cid_s}"))
    }

    #[must_use]
    pub fn reply(cid_s: &str) -> Self {
        Self(format!("reply:{cid_s}"))
    }

    #[must_use]
    pub fn repost(cid_s: &str) -> Self {
        Self(format!("repost:{cid_s}"))
    }

    #[must_use]
    pub fn mention(scope: &str, author_hex: &str) -> Self {
        Self(format!("mention:{scope}:{author_hex}"))
    }

    #[must_use]
    pub fn reaction(target_s: &str, reactor_hex: &str, emoji: &str) -> Self {
        Self(format!("react:{target_s}:{reactor_hex}:{emoji}"))
    }

    #[must_use]
    pub fn group_invite(group_id: &[u8; 32], member_root: &[u8; 32]) -> Self {
        Self(format!(
            "group-invite:{}:{}",
            hex::encode(group_id),
            hex::encode(member_root)
        ))
    }

    #[must_use]
    pub fn group_induction(induction_id: &[u8; 32]) -> Self {
        Self(format!("group-induction:{}", hex::encode(induction_id)))
    }

    #[must_use]
    pub fn friend_invite(initiator_root: &[u8; 32], hlc_ms: u64) -> Self {
        Self(format!("friend-invite:{}:{hlc_ms}", hex::encode(initiator_root)))
    }

    #[must_use]
    pub fn new_friend(peer_root: &[u8; 32]) -> Self {
        Self(format!("new-friend:{}", hex::encode(peer_root)))
    }

    #[must_use]
    pub fn airshare_offer(transfer_id_hex: &str) -> Self {
        Self(format!("airshare-offer:{transfer_id_hex}"))
    }
}

/// Minimal projected author/peer identity fields needed for notification copy and targeting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationIdentity {
    pub root_hex: String,
    pub handle: String,
    pub display_name: String,
}

/// Canonical notification dispatch candidate evaluated through the Verus-verified single-target gate.
#[derive(Clone, Debug)]
pub struct NotificationEvent<'a> {
    pub kind: u8,
    pub dedupe_key: String,
    pub title: String,
    pub body: String,
    pub conversation_id: &'a str,
    pub sender_display_name: &'a str,
    pub local_display_name: &'a str,
    pub post_id: &'a str,
    pub event_id: &'a str,
    pub target_peer_id: &'a str,
    pub timestamp_ms: u64,
    pub suppressed: bool,
    pub focused: bool,
}

impl<'a> NotificationEvent<'a> {
    #[must_use]
    pub fn new(
        kind: u8, dedupe_key: String, title: String, body: String,
        sender_display_name: &'a str, target_peer_id: &'a str, timestamp_ms: u64,
    ) -> Self {
        Self {
            kind, dedupe_key, title, body, sender_display_name, target_peer_id, timestamp_ms,
            local_display_name: "", conversation_id: "", post_id: "", event_id: "",
            suppressed: false, focused: false,
        }
    }
    #[must_use] pub const fn local_display(mut self, name: &'a str) -> Self { self.local_display_name = name; self }
    #[must_use] pub const fn conversation(mut self, id: &'a str) -> Self { self.conversation_id = id; self }
    #[must_use] pub const fn post(mut self, id: &'a str) -> Self { self.post_id = id; self }
    #[must_use] pub const fn event(mut self, id: &'a str) -> Self { self.event_id = id; self }
    #[must_use] pub const fn suppressed(mut self, v: bool) -> Self { self.suppressed = v; self }
    #[must_use] pub const fn focused(mut self, v: bool) -> Self { self.focused = v; self }
}

/// Read-only lookup port implemented by the runtime over its 6NF relational state.
pub trait NotificationLookup {
    fn local_root_id(&self) -> [u8; 32];
    fn local_display_name(&self) -> &str {
        ""
    }
    fn rel(&self) -> &SpacetimeRelStore;
    fn app_in_foreground(&self) -> bool;
    fn active_conversation_id(&self) -> Option<&str>;
    fn resolve_identity(&self, root_id: &[u8; 32]) -> NotificationIdentity;
    fn is_peer_blocked(&self, root_id: &[u8; 32]) -> bool;
    fn is_peer_muted(&self, root_id: &[u8; 32], handle: &str) -> bool;
    fn is_known_friend(&self, root_id: &[u8; 32]) -> bool;
    fn is_close_friend(&self, root_id: &[u8; 32]) -> bool;
    fn effective_rsvp_status(&self, event_id: &[u8; 32], ev: &EventAnchor, root_id: &[u8; 32]) -> u8;
    fn is_content_owned_by_local(&self, content_id: &[u8; 32]) -> bool;
    fn is_wall_note_on_local_wall(&self, content_id: &[u8; 32]) -> bool;
    fn find_local_chat_target(&self, msg_entity_id: &[u8; 32]) -> Option<([u8; 32], String, Option<[u8; 32]>)>;
    fn channel_archived(&self, channel_scope: &[u8; 32]) -> bool;
    fn channel_title(&self, channel_scope: &[u8; 32]) -> Option<String>;
    fn content_id_str_for(&self, content_id: &[u8; 32]) -> String;
    fn event_anchor(&self, event_id: &[u8; 32]) -> Option<EventAnchor>;
    fn local_board_opted_in(&self) -> bool {
        false
    }
    fn group_title(&self, _group_id: &[u8; 32]) -> Option<String> {
        None
    }
    fn is_active_group_member(&self, _group_id: &[u8; 32], _root_id: &[u8; 32]) -> bool {
        false
    }
}

/// Map a verified notification kind discriminant to its canonical client category string.
#[must_use]
pub const fn notification_category_for_kind(kind: u8) -> Option<&'static str> {
    match kind {
        NOTIF_KIND_DIRECT_MESSAGE => Some("direct_message"),
        NOTIF_KIND_GROUP_MESSAGE => Some("group_message"),
        NOTIF_KIND_EVENT_MESSAGE => Some("event_message"),
        NOTIF_KIND_CHAT_REACTION => Some("chat_reaction"),
        NOTIF_KIND_EVENT_INVITE => Some("event_invite"),
        NOTIF_KIND_EVENT_UPDATE => Some("event_update"),
        NOTIF_KIND_EVENT_RSVP => Some("event_rsvp"),
        NOTIF_KIND_EVENT_ADDRESS_UNLOCKED => Some("event_address_unlocked"),
        NOTIF_KIND_POST_REPLY => Some("post_reply"),
        NOTIF_KIND_MENTION => Some("mention"),
        NOTIF_KIND_WALL_NOTE => Some("wall_note"),
        NOTIF_KIND_POST_REACTION => Some("post_reaction"),
        NOTIF_KIND_POST_REPOST_OR_QUOTE => Some("post_repost"),
        NOTIF_KIND_FRIEND_INTRODUCTION => Some("friend_introduction"),
        NOTIF_KIND_NEW_FRIEND => Some("new_friend"),
        _ => None,
    }
}

/// Record a notification dedupe key in the Micro-DBSP Z-set and bounded ring; returns `true` only on first fire.
/// Evicts the oldest key from BOTH `ring` and `zset` when exceeding [`MAX_NOTIFIED_DEDUPE_KEYS`] so memory stays strictly bounded (`SM-39`).
pub fn fire_notif_zset(zset: &mut ZSetAccumulator<String>, ring: &mut VecDeque<String>, key: String) -> bool {
    if zset.is_present(&key) {
        return false;
    }
    let (_, fired) = zset.apply_weight_delta(key.clone(), 1);
    if !fired {
        return false;
    }
    ring.push_back(key);
    while ring.len() > MAX_NOTIFIED_DEDUPE_KEYS {
        if let Some(evicted) = ring.pop_front() {
            let w = zset.weight(&evicted);
            if w != 0 {
                let _ = zset.apply_weight_delta(evicted, -w);
            }
        }
    }
    true
}

fn build_dispatch_json_with_permit(
    permit: VerifiedNotifPermit,
    ev: &NotificationEvent<'_>,
    category: &str,
) -> Value {
    let _consumed = (permit.kind(), permit.msg_hlc(), permit.consume());
    json!({
        "type": "notification_dispatch",
        "dedupeKey": ev.dedupe_key,
        "category": category,
        "title": ev.title,
        "body": ev.body,
        "conversationId": ev.conversation_id,
        "senderDisplayName": ev.sender_display_name,
        "localDisplayName": ev.local_display_name,
        "postId": ev.post_id,
        "eventId": ev.event_id,
        "targetPeerId": ev.target_peer_id,
        "timestampMs": ev.timestamp_ms,
    })
}

fn is_raw_hex_handle_fallback(s: &str) -> bool {
    let t = s.trim();
    let Some(rest) = t.strip_prefix('@') else {
        return false;
    };
    rest.len() >= 6 && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn clean_notif_sender_name(name: &str, fallback: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() || is_raw_hex_handle_fallback(trimmed) {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Evaluate a [`NotificationEvent`] against an explicit [`VerifiedNotifCenterMealy`] HLC watermark
/// + Z-set single-fire dedupe, consuming a move-only [`VerifiedNotifPermit`].
pub fn try_build_notification_dispatch_with_center(
    center: &VerifiedNotifCenterMealy,
    zset: &mut ZSetAccumulator<String>,
    ring: &mut VecDeque<String>,
    ev: NotificationEvent<'_>,
    hlc_logical: u32,
) -> Option<Value> {
    let cat = notification_category_for_kind(ev.kind)?;
    let already = zset.is_present(&ev.dedupe_key);
    let focused_chat = ev.kind <= NOTIF_KIND_CHAT_REACTION && ev.focused;
    let permit = center.evaluate_notification_permit(
        ev.kind,
        ev.timestamp_ms,
        hlc_logical,
        false,
        ev.suppressed,
        already,
        focused_chat,
        true,
    )?;
    if !fire_notif_zset(zset, ring, ev.dedupe_key.clone()) {
        return None;
    }
    Some(build_dispatch_json_with_permit(permit, &ev, cat))
}

/// Evaluate a [`NotificationEvent`] through [`VerifiedNotifCenterMealy`] + Z-set single-fire dedupe.
pub fn try_build_notification_dispatch(
    zset: &mut ZSetAccumulator<String>, ring: &mut VecDeque<String>, ev: NotificationEvent<'_>,
) -> Option<Value> {
    let center = VerifiedNotifCenterMealy::new();
    let cat = notification_category_for_kind(ev.kind)?;
    let already = zset.is_present(&ev.dedupe_key);
    let focused_chat = ev.kind <= NOTIF_KIND_CHAT_REACTION && ev.focused;
    let permit = center.evaluate_notification_permit(
        ev.kind,
        ev.timestamp_ms.max(1),
        0,
        false,
        ev.suppressed,
        already,
        focused_chat,
        true,
    )?;
    if !fire_notif_zset(zset, ring, ev.dedupe_key.clone()) {
        return None;
    }
    Some(build_dispatch_json_with_permit(permit, &ev, cat))
}

fn preview_or(raw: &str, fallback: &str) -> String {
    let p = truncate_preview(raw, 140);
    if p.trim().is_empty() { fallback.to_string() } else { p }
}

use crate::domain::social_schema::{
    content_id_str, intro_id_str, resolve_content_id_str as resolve_id_str_in_rel,
};
use crate::media_webp::media_kind_from_mime as media_kind_for_mime;

fn event_body_preview(ev: &EventAnchor, fallback: &str) -> String {
    if !ev.public_area_hint.trim().is_empty() {
        truncate_preview(ev.public_area_hint.trim(), 140)
    } else if !ev.description.trim().is_empty() {
        truncate_preview(ev.description.trim(), 140)
    } else {
        fallback.to_string()
    }
}

/// Seed dedupe keys for all hydrated historical facts so restart/catch-up never replays notifications.
#[must_use]
pub fn collect_hydrated_notification_dedupe_keys(rel: &SpacetimeRelStore, lrid: [u8; 32]) -> Vec<String> {
    let mut keys = Vec::new();
    for f in rel.attr_facts(ATTR_EVENT_ANCHOR).into_iter().filter(|f| f.author_root != lrid) {
        keys.push(NotifDedupeKey::event_invite(&f.primary_entity).into_string());
    }
    for f in rel.attr_facts(ATTR_EVENT_VENUE).into_iter().filter(|f| f.author_root != lrid) {
        keys.push(NotifDedupeKey::event_venue(&f.primary_entity).into_string());
    }
    for f in rel.attr_facts(ATTR_EVENT_RSVP).into_iter().filter(|f| f.author_root != lrid) {
        if let Ok(r) = f.decode_value::<EventRsvpFacet>() {
            keys.push(
                NotifDedupeKey::event_rsvp(
                    &hex::encode(f.primary_entity),
                    &hex::encode(f.author_root),
                    r.status_code,
                    f.hlc_ms,
                )
                .into_string(),
            );
        }
    }
    for f in rel.attr_facts(ATTR_INTRODUCTION).into_iter().filter(|f| f.author_root != lrid) {
        if let Ok(intro) = f.decode_value::<IntroductionFacet>() {
            let id_s = intro_id_str(&f.record_id, &intro);
            if intro.status_code == INTRO_STATUS_PENDING {
                keys.push(NotifDedupeKey::intro_pending(&id_s).into_string());
            } else if intro.status_code == INTRO_STATUS_ACCEPTED {
                keys.push(
                    NotifDedupeKey::intro_accepted(&id_s, &hex::encode(f.author_root))
                        .into_string(),
                );
            }
        }
    }
    for f in rel.attr_facts(ATTR_CONTENT_ANCHOR).into_iter().filter(|f| f.author_root != lrid) {
        if let Ok(anchor) = f.decode_value::<ContentAnchor>() {
            let cid_s = content_id_str(&f.record_id, &anchor);
            let ahex = hex::encode(f.author_root);
            match &anchor.surface {
                ContentSurface::ChatMsg { channel_id, .. } => {
                    keys.push(NotifDedupeKey::dm(channel_id, &cid_s).into_string());
                    keys.push(NotifDedupeKey::chat_mention(channel_id, &cid_s).into_string());
                }
                ContentSurface::WallNote { .. } => {
                    let wall_key = NotifDedupeKey::wall(&cid_s).into_string();
                    keys.push(NotifDedupeKey::mention(&wall_key, &ahex).into_string());
                    keys.push(wall_key);
                }
                ContentSurface::Comment { .. } => {
                    let comment_key = NotifDedupeKey::comment(&cid_s).into_string();
                    keys.push(NotifDedupeKey::mention(&comment_key, &ahex).into_string());
                    keys.push(comment_key);
                }
                ContentSurface::FeedPost { reply_to, .. } => {
                    keys.push(NotifDedupeKey::repost(&cid_s).into_string());
                    if reply_to.is_some() {
                        keys.push(NotifDedupeKey::reply(&cid_s).into_string());
                    }
                    keys.push(NotifDedupeKey::mention(&cid_s, &ahex).into_string());
                }
                ContentSurface::Unknown { .. } => {}
            }
        }
    }
    for (peer_root, edge) in all_self_peer_edges(rel) {
        if peer_root != lrid && matches!(edge.relation, PeerRelation::Standing { .. }) {
            keys.push(NotifDedupeKey::new_friend(&peer_root).into_string());
        }
    }
    for f in rel.attr_facts(ATTR_REACTION).into_iter().filter(|f| f.author_root != lrid) {
        if let Ok(r) = f.decode_value::<ReactionFacet>() {
            let tgt_s = resolve_id_str_in_rel(rel, &f.primary_entity);
            keys.push(
                NotifDedupeKey::reaction(&tgt_s, &hex::encode(f.author_root), &r.emoji)
                    .into_string(),
            );
        }
    }
    for f in rel.attr_facts(ATTR_GROUP_MEMBER).into_iter().filter(|f| f.author_root != lrid) {
        if let Ok(gm) = f.decode_value::<GroupMemberFacet>() {
            if gm.member_root == lrid && gm.active {
                keys.push(NotifDedupeKey::group_invite(&gm.group_id, &lrid).into_string());
            }
        }
    }
    for f in rel.attr_facts(ATTR_FRIENDSHIP_DISSOLUTION) {
        if let Ok(fs) = f.decode_value::<FriendshipDissolutionFacet>() {
            if !fs.dissolved && fs.request_pending && fs.target_root == lrid && f.author_root != lrid {
                keys.push(
                    NotifDedupeKey::friend_invite(&fs.initiator_root, f.hlc_ms).into_string(),
                );
            } else if !fs.dissolved
                && !fs.request_pending
                && (fs.initiator_root == lrid || fs.target_root == lrid)
            {
                let other = if fs.initiator_root == lrid {
                    fs.target_root
                } else {
                    fs.initiator_root
                };
                if other != lrid && other != [0u8; 32] {
                    keys.push(NotifDedupeKey::new_friend(&other).into_string());
                }
            }
        }
    }
    for f in rel.attr_facts(ATTR_GROUP_INDUCTION).into_iter().filter(|f| f.author_root != lrid) {
        if let Ok(ind) = f.decode_value::<GroupInductionFacet>() {
            if ind.status_code == mycelium_data::GROUP_INDUCTION_STATUS_PENDING
                && ind.candidate_root == lrid
            {
                keys.push(NotifDedupeKey::group_induction(&ind.induction_id).into_string());
            }
        }
    }
    keys
}

/// Evaluate an inbound ephemeral AirShare offer for `airshare_offer` notification dispatch.
pub fn evaluate_airshare_offer_notification(
    zset: &mut ZSetAccumulator<String>,
    ring: &mut VecDeque<String>,
    transfer_id_hex: &str,
    sas_code: &str,
    item_count: usize,
    now_ms: u64,
) -> Option<Value> {
    let key = NotifDedupeKey::airshare_offer(transfer_id_hex).into_string();
    let already = zset.is_present(&key);
    let center = VerifiedNotifCenterMealy::new();
    let permit = center.evaluate_notification_permit(
        NOTIF_KIND_EVENT_INVITE,
        now_ms.max(1),
        0,
        false,
        false,
        already,
        false,
        true,
    )?;
    if !fire_notif_zset(zset, ring, key.clone()) {
        return None;
    }
    let noun = if item_count == 1 { "item" } else { "items" };
    let ev = NotificationEvent::new(
        NOTIF_KIND_EVENT_INVITE,
        key,
        format!("Nearby share ({sas_code})"),
        format!("{item_count} {noun} ready to accept"),
        sas_code,
        "",
        now_ms,
    );
    Some(build_dispatch_json_with_permit(permit, &ev, "airshare_offer"))
}

/// Evaluate a newly established bilateral friendship for `new_friend` notification dispatch.
pub fn evaluate_new_friend_notification(
    lookup: &impl NotificationLookup, zset: &mut ZSetAccumulator<String>,
    ring: &mut VecDeque<String>, rid: [u8; 32], now_ms: u64,
) -> Option<Value> {
    if rid == [0u8; 32] || rid == lookup.local_root_id() || lookup.is_peer_blocked(&rid) {
        return None;
    }
    let root_hex = hex::encode(rid);
    let proj = lookup.resolve_identity(&rid);
    let display = clean_notif_sender_name(&proj.display_name, "New contact");
    try_build_notification_dispatch(
        zset, ring,
        NotificationEvent::new(
            NOTIF_KIND_NEW_FRIEND, NotifDedupeKey::new_friend(&rid).into_string(),
            format!("{display} connected with you"), "You are now connected".into(),
            &display, &root_hex, now_ms,
        )
        .local_display(lookup.local_display_name())
        .suppressed(lookup.is_peer_muted(&rid, &proj.handle)),
    )
}

/// Evaluate a tombstoned gathering for `event_update` (cancellation) notification dispatch.
pub fn evaluate_gathering_cancel_notification(
    lookup: &impl NotificationLookup, zset: &mut ZSetAccumulator<String>,
    ring: &mut VecDeque<String>, event_id: [u8; 32], rec_author: [u8; 32],
    rec_ms: u64, prev_ev: &EventAnchor, was_target: bool,
) -> Option<Value> {
    if rec_author == lookup.local_root_id() || !was_target || lookup.is_peer_blocked(&rec_author) {
        return None;
    }
    let host = lookup.resolve_identity(&prev_ev.host_root);
    let muted = lookup.is_peer_muted(&rec_author, &host.handle) || lookup.is_peer_muted(&prev_ev.host_root, &host.handle);
    let (ev_hex, author_hex) = (hex::encode(event_id), hex::encode(rec_author));
    try_build_notification_dispatch(
        zset, ring,
        NotificationEvent::new(
            NOTIF_KIND_EVENT_UPDATE, NotifDedupeKey::event_cancel(&ev_hex).into_string(),
            format!("{} was cancelled", prev_ev.title), format!("{} cancelled this event", host.display_name),
            &host.display_name, &author_hex, rec_ms,
        )
        .local_display(lookup.local_display_name())
        .event(&ev_hex)
        .suppressed(muted),
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_mention_notifications(
    lookup: &impl NotificationLookup, zset: &mut ZSetAccumulator<String>, ring: &mut VecDeque<String>,
    mentions: &[MentionRef], author_root_id: [u8; 32], body: &str, dedupe_scope: &str,
    post_id: Option<&str>, target_peer_override: Option<&str>, ring_opt: Option<u8>,
    already_primary: bool, hlc_ms: u64, out: &mut Vec<Value>,
) {
    let lrid = lookup.local_root_id();
    let author = lookup.resolve_identity(&author_root_id);
    let Some(cat) = notification_category_for_kind(NOTIF_KIND_MENTION) else { return; };
    let center = VerifiedNotifCenterMealy::new();
    for _m in mentions.iter().filter(|m| m.target_root == lrid) {
        let visible = match ring_opt {
            Some(SCOPE_RING_SELF) => false,
            Some(SCOPE_RING_FRIENDS) => lookup.is_known_friend(&author_root_id),
            _ => true,
        };
        let muted = lookup.is_peer_muted(&author_root_id, &author.handle) || lookup.is_peer_blocked(&author_root_id);
        let key = NotifDedupeKey::mention(dedupe_scope, &author.root_hex).into_string();
        if let Some(permit) = center.evaluate_mention_permit(
            NOTIF_KIND_MENTION,
            hlc_ms.max(1),
            0,
            visible,
            true,
            true,
            false,
            false,
            author_root_id == lrid,
            muted,
            zset.is_present(&key),
            already_primary,
            false,
        ) && fire_notif_zset(zset, ring, key.clone())
        {
            let ev = NotificationEvent::new(
                NOTIF_KIND_MENTION, key, format!("{} mentioned you", author.display_name),
                preview_or(body, "Mentioned you"), &author.display_name,
                target_peer_override.unwrap_or(&author.root_hex), hlc_ms,
            )
            .local_display(lookup.local_display_name())
            .post(post_id.unwrap_or(""));
            out.push(build_dispatch_json_with_permit(permit, &ev, cat));
        }
    }
}

/// Evaluate a positive Micro-DBSP relational delta and return zero or more canonical
/// `notification_dispatch` JSON envelopes ready to broadcast on the UI event stream.
pub fn evaluate_delta_notifications(
    lookup: &impl NotificationLookup, zset: &mut ZSetAccumulator<String>,
    ring: &mut VecDeque<String>, delta: &RelZDelta, prev_event: Option<&EventAnchor>,
) -> Vec<Value> {
    let mut out = Vec::new();
    if delta.weight <= 0 || delta.fact.is_tombstone { return out; }
    let fact = &delta.fact;
    let (lrid, rec_author, rec_ms) = (lookup.local_root_id(), fact.author_root, fact.hlc_ms);
    if rec_author == lrid || lookup.is_peer_blocked(&rec_author) { return out; }

    let local_dn = lookup.local_display_name();
    match fact.attr {
        ATTR_CONTENT_ANCHOR => {
            let Ok(anchor) = fact.decode_value::<ContentAnchor>() else { return out; };
            let cid_s = content_id_str(&fact.record_id, &anchor);
            let author = lookup.resolve_identity(&rec_author);
            match &anchor.surface {
                ContentSurface::ChatMsg { channel_scope, channel_id, channel_kind, .. } => {
                    let (is_event, is_group) = (matches!(channel_kind, ChannelKind::Event(_)), matches!(channel_kind, ChannelKind::Group(_)));
                    let ev_id_opt = match channel_kind { ChannelKind::Event(eid) => Some(*eid), _ => None };
                    let ev_hex = ev_id_opt.map(hex::encode).unwrap_or_default();
                    let ev_opt = ev_id_opt.and_then(|eid| lookup.event_anchor(&eid));
                    let is_member = match (ev_id_opt, ev_opt.as_ref()) {
                        (Some(eid), Some(ev)) => is_event_chat_member(false, ev.host_root == lrid, lookup.effective_rsvp_status(&eid, ev, &lrid)),
                        (Some(_), None) => false,
                        (None, _) => true,
                    };
                    let suppressed = lookup.is_peer_muted(&rec_author, &author.handle) || lookup.channel_archived(channel_scope) || !is_member;
                    let focused = lookup.app_in_foreground() && lookup.active_conversation_id() == Some(channel_id.as_str());
                    let media_kind = anchor.media.as_ref().map(|m| media_kind_for_mime(&m.mime));
                    let body = format_chat_message_preview_with_media(
                        &anchor.body, anchor.quote_of.is_some(), media_kind,
                        anchor.media.as_ref().and_then(|m| m.filename.as_deref()),
                    ).map(|s| truncate_preview(&s, 140)).filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "Sent a message".into());

                    if (is_group || is_event) && anchor.mentions.iter().any(|m| m.target_root == lrid) {
                        let key = format!("mention:chat:{channel_id}:{cid_s}");
                        let center = VerifiedNotifCenterMealy::new();
                        if let Some(permit) = center.evaluate_mention_permit(
                            NOTIF_KIND_MENTION,
                            rec_ms.max(1),
                            0,
                            true,
                            true,
                            true,
                            false,
                            true,
                            false,
                            suppressed,
                            zset.is_present(&key),
                            false,
                            focused,
                        ) && fire_notif_zset(zset, ring, key.clone())
                        {
                            if let Some(cat) = notification_category_for_kind(NOTIF_KIND_MENTION) {
                                let ev = NotificationEvent::new(
                                    NOTIF_KIND_MENTION, key, format!("{} mentioned you", author.display_name),
                                    body, &author.display_name, &author.root_hex, rec_ms,
                                ).local_display(local_dn).conversation(channel_id).event(&ev_hex);
                                out.push(build_dispatch_json_with_permit(permit, &ev, cat));
                            }
                        }
                        return out;
                    }
                    let kind = if is_event { NOTIF_KIND_EVENT_MESSAGE } else if is_group { NOTIF_KIND_GROUP_MESSAGE } else { NOTIF_KIND_DIRECT_MESSAGE };
                    let title = if is_group || is_event {
                        lookup.channel_title(channel_scope).filter(|t| !t.trim().is_empty())
                            .or_else(|| ev_opt.map(|e| e.title).filter(|t| !t.trim().is_empty()))
                            .unwrap_or_else(|| author.display_name.clone())
                    } else { author.display_name.clone() };
                    out.extend(try_build_notification_dispatch(
                        zset, ring,
                        NotificationEvent::new(kind, format!("dm:{channel_id}:{cid_s}"), title, body, &author.display_name, &author.root_hex, rec_ms)
                            .local_display(local_dn).conversation(channel_id).event(&ev_hex).suppressed(suppressed).focused(focused),
                    ));
                }
                ContentSurface::WallNote { wall_owner } => {
                    if lookup.is_peer_muted(&rec_author, &author.handle) { return out; }
                    let targets_local = *wall_owner == lrid;
                    if targets_local {
                        out.extend(try_build_notification_dispatch(
                            zset, ring,
                            NotificationEvent::new(
                                NOTIF_KIND_WALL_NOTE, format!("wall:{cid_s}"),
                                format!("{} wrote on your wall", author.display_name),
                                preview_or(&anchor.body, "Posted on your wall"),
                                &author.display_name, "local", rec_ms,
                            ).local_display(local_dn),
                        ));
                    }
                    let owner_hex = hex::encode(wall_owner);
                    let target_override = if targets_local { "local" } else { owner_hex.as_str() };
                    evaluate_mention_notifications(
                        lookup, zset, ring, &anchor.mentions, rec_author, &anchor.body,
                        &format!("wall:{cid_s}"), None, Some(target_override), None, targets_local, rec_ms, &mut out,
                    );
                }
                ContentSurface::Comment { root_post_id, parent_id } => {
                    if lookup.is_peer_muted(&rec_author, &author.handle) { return out; }
                    let owns_root = lookup.is_content_owned_by_local(root_post_id);
                    let owns_parent = parent_id != root_post_id && lookup.is_content_owned_by_local(parent_id);
                    let is_primary = owns_root || owns_parent || lookup.is_wall_note_on_local_wall(root_post_id);
                    let root_str = lookup.content_id_str_for(root_post_id);
                    if is_primary {
                        let (verb, fallback) = if owns_root { ("replied to your post", "Replied to your post") }
                            else if owns_parent { ("replied to your comment", "Replied to your comment") }
                            else { ("replied on your wall", "Replied on your wall") };
                        out.extend(try_build_notification_dispatch(
                            zset, ring,
                            NotificationEvent::new(
                                NOTIF_KIND_POST_REPLY, format!("comment:{cid_s}"),
                                format!("{} {verb}", author.display_name), preview_or(&anchor.body, fallback),
                                &author.display_name, &author.root_hex, rec_ms,
                            ).local_display(local_dn).post(&root_str),
                        ));
                    }
                    evaluate_mention_notifications(
                        lookup, zset, ring, &anchor.mentions, rec_author, &anchor.body,
                        &format!("comment:{cid_s}"), Some(&root_str), None, None, is_primary, rec_ms, &mut out,
                    );
                }
                ContentSurface::FeedPost {
                    ring: post_ring,
                    reply_to,
                    is_local_island,
                    ..
                } => {
                    if *is_local_island && !lookup.local_board_opted_in() {
                        return out;
                    }
                    if lookup.is_peer_muted(&rec_author, &author.handle) { return out; }
                    let display_author = anchor
                        .pseudonym_label
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&author.display_name);
                    let mut is_primary = false;
                    if let Some(orig_eid) = anchor.repost_of {
                        let owns_orig = lookup.is_content_owned_by_local(&orig_eid);
                        if owns_orig || lookup.is_wall_note_on_local_wall(&orig_eid) {
                            is_primary = true;
                            let (verb, fallback) = if owns_orig { ("shared your post", "Shared your post") }
                                else { ("shared a post from your wall", "Shared a post from your wall") };
                            out.extend(try_build_notification_dispatch(
                                zset, ring,
                                NotificationEvent::new(
                                    NOTIF_KIND_POST_REPOST_OR_QUOTE, format!("repost:{cid_s}"),
                                    format!("{display_author} {verb}"), preview_or(&anchor.body, fallback),
                                    display_author, &author.root_hex, rec_ms,
                                ).local_display(local_dn).post(&cid_s),
                            ));
                        }
                    }
                    if let Some(parent_eid) = *reply_to {
                        let owns_parent = lookup.is_content_owned_by_local(&parent_eid);
                        if owns_parent || lookup.is_wall_note_on_local_wall(&parent_eid) {
                            is_primary = true;
                            let (verb, fallback) = if owns_parent { ("replied to your post", "Replied to your post") }
                                else { ("replied on your wall", "Replied on your wall") };
                            let parent_str = lookup.content_id_str_for(&parent_eid);
                            out.extend(try_build_notification_dispatch(
                                zset, ring,
                                NotificationEvent::new(
                                    NOTIF_KIND_POST_REPLY, format!("reply:{cid_s}"),
                                    format!("{display_author} {verb}"), preview_or(&anchor.body, fallback),
                                    display_author, &author.root_hex, rec_ms,
                                ).local_display(local_dn).post(&parent_str),
                            ));
                        }
                    }
                    evaluate_mention_notifications(
                        lookup, zset, ring, &anchor.mentions, rec_author, &anchor.body,
                        &cid_s, Some(&cid_s), None, Some(*post_ring), is_primary, rec_ms, &mut out,
                    );
                    let _ = VerifiedNotifCenterMealy::new().evaluate_notification_permit(
                        NOTIF_KIND_BROADCAST_POST,
                        rec_ms.max(1),
                        0,
                        false,
                        false,
                        false,
                        false,
                        true,
                    );
                }
                ContentSurface::Unknown { .. } => {}
            }
        }
        ATTR_REACTION => {
            let Ok(r) = fact.decode_value::<ReactionFacet>() else { return out; };
            if !r.active { return out; }
            let reactor = lookup.resolve_identity(&rec_author);
            let muted = lookup.is_peer_muted(&rec_author, &reactor.handle);
            let target_s = lookup.content_id_str_for(&fact.primary_entity);
            let key = format!("react:{target_s}:{}:{}", reactor.root_hex, r.emoji);
            let title = format!("{} reacted {}", reactor.display_name, r.emoji);
            if r.is_chat {
                let Some((ch_scope, conv_id, ev_id_opt)) = lookup.find_local_chat_target(&fact.primary_entity) else { return out; };
                let member_ok = ev_id_opt.is_none_or(|eid| lookup.event_anchor(&eid).is_some_and(|ev| {
                    is_event_chat_member(false, ev.host_root == lrid, lookup.effective_rsvp_status(&eid, &ev, &lrid))
                }));
                let ev_hex = ev_id_opt.map(hex::encode).unwrap_or_default();
                let focused = lookup.app_in_foreground() && lookup.active_conversation_id() == Some(conv_id.as_str());
                out.extend(try_build_notification_dispatch(
                    zset, ring,
                    NotificationEvent::new(NOTIF_KIND_CHAT_REACTION, key, title, "Reacted to your message".into(), &reactor.display_name, &reactor.root_hex, rec_ms)
                        .local_display(local_dn).conversation(&conv_id).event(&ev_hex).suppressed(muted || lookup.channel_archived(&ch_scope) || !member_ok).focused(focused),
                ));
            } else {
                let owns = lookup.is_content_owned_by_local(&fact.primary_entity);
                if owns || lookup.is_wall_note_on_local_wall(&fact.primary_entity) {
                    let body = if owns { "Reacted to your post" } else { "Reacted to a post on your wall" };
                    out.extend(try_build_notification_dispatch(
                        zset, ring,
                        NotificationEvent::new(NOTIF_KIND_POST_REACTION, key, title, body.into(), &reactor.display_name, &reactor.root_hex, rec_ms)
                            .local_display(local_dn).post(&target_s).suppressed(muted),
                    ));
                }
            }
        }
        ATTR_INTRODUCTION => {
            let Ok(intro) = fact.decode_value::<IntroductionFacet>() else { return out; };
            let intro_id_s = intro_id_str(&fact.record_id, &intro);
            if intro.status_code == INTRO_STATUS_PENDING && (intro.party_a_root == lrid || intro.party_b_root == lrid) {
                let introducer = lookup.resolve_identity(&intro.introducer_root);
                let muted = lookup.is_peer_muted(&intro.introducer_root, &introducer.handle) || lookup.is_peer_blocked(&intro.introducer_root);
                let other = lookup.resolve_identity(if intro.party_a_root == lrid { &intro.party_b_root } else { &intro.party_a_root });
                out.extend(try_build_notification_dispatch(
                    zset, ring,
                    NotificationEvent::new(
                        NOTIF_KIND_FRIEND_INTRODUCTION, format!("intro:{intro_id_s}"),
                        format!("{} introduced you to {}", introducer.display_name, other.display_name),
                        preview_or(&intro.note, "Tap to connect"), &introducer.display_name, &other.root_hex, rec_ms,
                    ).local_display(local_dn).suppressed(muted),
                ));
            } else if intro.status_code == INTRO_STATUS_ACCEPTED
                && (intro.introducer_root == lrid || intro.party_a_root == lrid || intro.party_b_root == lrid)
            {
                let actor = lookup.resolve_identity(&rec_author);
                let other_name = if rec_author == intro.party_a_root { lookup.resolve_identity(&intro.party_b_root).display_name }
                    else if rec_author == intro.party_b_root { lookup.resolve_identity(&intro.party_a_root).display_name }
                    else { "your introduction".into() };
                let (title, body) = if intro.introducer_root == lrid {
                    (format!("{} accepted your introduction", actor.display_name), format!("Connected with {other_name}"))
                } else {
                    (format!("{} accepted the introduction", actor.display_name), "You are now connected".into())
                };
                out.extend(try_build_notification_dispatch(
                    zset, ring,
                    NotificationEvent::new(
                        NOTIF_KIND_FRIEND_INTRODUCTION, format!("intro-accepted:{intro_id_s}:{}", actor.root_hex),
                        title, body, &actor.display_name, &actor.root_hex, rec_ms,
                    ).local_display(local_dn).suppressed(lookup.is_peer_muted(&rec_author, &actor.handle)),
                ));
            }
        }
        ATTR_EVENT_ANCHOR => {
            let Ok(ev) = fact.decode_value::<EventAnchor>() else { return out; };
            if ev.is_local_island && !lookup.local_board_opted_in() {
                return out;
            }
            let in_parent_group = ev
                .parent_group
                .is_some_and(|gid| lookup.is_active_group_member(&gid, &lrid));
            if ev.host_root == lrid || (!ev.invited_roots.contains(&lrid) && !in_parent_group) {
                return out;
            }
            let host = lookup.resolve_identity(&ev.host_root);
            let muted = lookup.is_peer_muted(&rec_author, &host.handle)
                || lookup.is_peer_muted(&ev.host_root, &host.handle)
                || lookup.is_peer_blocked(&ev.host_root);
            let ev_hex = hex::encode(fact.primary_entity);
            let invite_key = format!("evt-invite:{ev_hex}");
            if !zset.is_present(&invite_key) {
                out.extend(try_build_notification_dispatch(
                    zset, ring,
                    NotificationEvent::new(
                        NOTIF_KIND_EVENT_INVITE, invite_key, format!("{} invited you to {}", host.display_name, ev.title),
                        event_body_preview(&ev, "You're invited"), &host.display_name, &host.root_hex, rec_ms,
                    ).local_display(local_dn).event(&ev_hex).suppressed(muted),
                ));
            } else if let Some(prev) = prev_event {
                let changed = (prev.title.as_str(), prev.description.as_str(), prev.starts_unix_s, prev.ends_unix_s,
                               prev.timezone_name.as_deref(), prev.public_area_hint.as_str(), prev.rsvp_deadline_mode, prev.rsvp_deadline_value)
                    != (ev.title.as_str(), ev.description.as_str(), ev.starts_unix_s, ev.ends_unix_s,
                        ev.timezone_name.as_deref(), ev.public_area_hint.as_str(), ev.rsvp_deadline_mode, ev.rsvp_deadline_value);
                if changed {
                    out.extend(try_build_notification_dispatch(
                        zset, ring,
                        NotificationEvent::new(
                            NOTIF_KIND_EVENT_UPDATE, format!("evt-update:{ev_hex}:{rec_ms}"),
                            format!("{} updated {}", host.display_name, ev.title),
                            event_body_preview(&ev, "Event details changed"), &host.display_name, &host.root_hex, rec_ms,
                        ).local_display(local_dn).event(&ev_hex).suppressed(muted),
                    ));
                }
            }
        }
        ATTR_EVENT_RSVP => {
            let Ok(r) = fact.decode_value::<EventRsvpFacet>() else { return out; };
            let Some(ev) = lookup.event_anchor(&fact.primary_entity) else { return out; };
            if ev.host_root != lrid { return out; }
            let status_label = match r.status_code {
                RSVP_STATUS_GOING => "Going", RSVP_STATUS_MAYBE => "Maybe", RSVP_STATUS_NOT_GOING => "Not going", _ => return out,
            };
            let guest = lookup.resolve_identity(&rec_author);
            let ev_hex = hex::encode(fact.primary_entity);
            let body = if ev.title.trim().is_empty() { "Updated RSVP" } else { ev.title.as_str() };
            out.extend(try_build_notification_dispatch(
                zset, ring,
                NotificationEvent::new(
                    NOTIF_KIND_EVENT_RSVP, format!("evt-rsvp:{ev_hex}:{}:{}:{rec_ms}", guest.root_hex, r.status_code),
                    format!("{} RSVP'd {status_label}", guest.display_name), body.into(), &guest.display_name, &guest.root_hex, rec_ms,
                ).local_display(local_dn).event(&ev_hex).suppressed(lookup.is_peer_muted(&rec_author, &guest.handle)),
            ));
        }
        ATTR_EVENT_VENUE => {
            let Ok(v) = fact.decode_value::<EventVenueFacet>() else { return out; };
            let Some(ev) = lookup.event_anchor(&fact.primary_entity) else { return out; };
            let clean_venue = v.exact_venue_address.trim();
            if ev.host_root == lrid || rec_author != ev.host_root || clean_venue.is_empty()
                || lookup.effective_rsvp_status(&fact.primary_entity, &ev, &lrid) != RSVP_STATUS_GOING
            {
                return out;
            }
            let host = lookup.resolve_identity(&ev.host_root);
            let ev_hex = hex::encode(fact.primary_entity);
            out.extend(try_build_notification_dispatch(
                zset, ring,
                NotificationEvent::new(
                    NOTIF_KIND_EVENT_ADDRESS_UNLOCKED, format!("evt-venue:{ev_hex}"),
                    format!("Address unlocked for {}", ev.title), clean_venue.into(), &host.display_name, &host.root_hex, rec_ms,
                ).local_display(local_dn).event(&ev_hex).suppressed(lookup.is_peer_muted(&rec_author, &host.handle)),
            ));
        }
        ATTR_GROUP_MEMBER => {
            let Ok(gm) = fact.decode_value::<GroupMemberFacet>() else { return out; };
            if !gm.active || gm.member_root != lrid || gm.vouched_by_root == lrid {
                return out;
            }
            let voucher = lookup.resolve_identity(&gm.vouched_by_root);
            let muted = lookup.is_peer_muted(&gm.vouched_by_root, &voucher.handle)
                || lookup.is_peer_blocked(&gm.vouched_by_root);
            let group_hex = hex::encode(gm.group_id);
            let key = format!("group-invite:{group_hex}:{}", hex::encode(lrid));
            let already = zset.is_present(&key);
            if let Some(permit) = VerifiedNotifCenterMealy::new().evaluate_notification_permit(
                NOTIF_KIND_EVENT_INVITE,
                rec_ms.max(1),
                0,
                false,
                muted,
                already,
                false,
                true,
            ) && fire_notif_zset(zset, ring, key.clone())
            {
                let grp_title = lookup
                    .group_title(&gm.group_id)
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| "a group".to_string());
                let conv_id = format!("grp:{group_hex}");
                let ev = NotificationEvent::new(
                    NOTIF_KIND_EVENT_INVITE,
                    key,
                    format!("{} added you to {grp_title}", voucher.display_name),
                    "Tap to open group".into(),
                    &voucher.display_name,
                    &voucher.root_hex,
                    rec_ms,
                )
                .local_display(local_dn)
                .conversation(&conv_id);
                out.push(build_dispatch_json_with_permit(permit, &ev, "group_invite"));
            }
        }
        ATTR_FRIENDSHIP_DISSOLUTION => {
            let Ok(fs) = fact.decode_value::<FriendshipDissolutionFacet>() else { return out; };
            if fs.dissolved || fs.initiator_root == lrid || fs.target_root != lrid {
                return out;
            }
            let proj = lookup.resolve_identity(&rec_author);
            let muted = lookup.is_peer_muted(&rec_author, &proj.handle);
            let raw_name = if !proj.display_name.trim().is_empty()
                && proj.display_name != proj.handle
                && !is_raw_hex_handle_fallback(&proj.display_name)
            {
                proj.display_name.as_str()
            } else if let Some(dn) = fs
                .initiator_display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !is_raw_hex_handle_fallback(s))
            {
                dn
            } else {
                proj.display_name.as_str()
            };
            if fs.request_pending {
                let sender_name = clean_notif_sender_name(raw_name, "New contact");
                let key = NotifDedupeKey::friend_invite(&fs.initiator_root, rec_ms).into_string();
                let already = zset.is_present(&key);
                if let Some(permit) = VerifiedNotifCenterMealy::new().evaluate_notification_permit(
                    NOTIF_KIND_FRIEND_INTRODUCTION,
                    rec_ms.max(1),
                    0,
                    false,
                    muted,
                    already,
                    false,
                    true,
                ) && fire_notif_zset(zset, ring, key.clone())
                {
                    let ev = NotificationEvent::new(
                        NOTIF_KIND_FRIEND_INTRODUCTION,
                        key,
                        format!("{sender_name} sent you a friend request"),
                        "Tap to review".into(),
                        &sender_name,
                        &proj.root_hex,
                        rec_ms,
                    )
                    .local_display(local_dn);
                    out.push(build_dispatch_json_with_permit(permit, &ev, "friend_invite"));
                }
            } else {
                let sender_name = clean_notif_sender_name(raw_name, "A friend");
                let key = NotifDedupeKey::new_friend(&fs.initiator_root).into_string();
                out.extend(try_build_notification_dispatch(
                    zset,
                    ring,
                    NotificationEvent::new(
                        NOTIF_KIND_NEW_FRIEND,
                        key,
                        format!("{sender_name} accepted your friend request"),
                        "You are now connected".into(),
                        &sender_name,
                        &proj.root_hex,
                        rec_ms,
                    )
                    .local_display(local_dn)
                    .suppressed(muted),
                ));
            }
        }
        ATTR_GROUP_INDUCTION => {
            let Ok(ind) = fact.decode_value::<GroupInductionFacet>() else { return out; };
            if ind.status_code != mycelium_data::GROUP_INDUCTION_STATUS_PENDING
                || ind.candidate_root != lrid
                || ind.inductor_root == lrid
            {
                return out;
            }
            let inductor = lookup.resolve_identity(&ind.inductor_root);
            let muted = lookup.is_peer_muted(&ind.inductor_root, &inductor.handle)
                || lookup.is_peer_blocked(&ind.inductor_root);
            let key = NotifDedupeKey::group_induction(&ind.induction_id).into_string();
            let already = zset.is_present(&key);
            if let Some(permit) = VerifiedNotifCenterMealy::new().evaluate_notification_permit(
                NOTIF_KIND_EVENT_INVITE,
                rec_ms.max(1),
                0,
                false,
                muted,
                already,
                false,
                true,
            ) && fire_notif_zset(zset, ring, key.clone())
            {
                let inductor_name = clean_notif_sender_name(&inductor.display_name, "A friend");
                let grp_title = if !ind.group_title_hint.trim().is_empty() {
                    ind.group_title_hint.trim().to_string()
                } else {
                    lookup
                        .group_title(&ind.group_id)
                        .filter(|t| !t.trim().is_empty())
                        .unwrap_or_else(|| "a group".to_string())
                };
                let body = preview_or(&ind.note, "Tap to accept or decline");
                let ev = NotificationEvent::new(
                    NOTIF_KIND_EVENT_INVITE,
                    key,
                    format!("{inductor_name} invited you to {grp_title}"),
                    body,
                    &inductor_name,
                    &inductor.root_hex,
                    rec_ms,
                )
                .local_display(local_dn);
                out.push(build_dispatch_json_with_permit(permit, &ev, "group_induction"));
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_target_notification_fires_once_and_rejects_broadcast_posts() {
        let mut zset = ZSetAccumulator::new();
        let mut ring = VecDeque::new();
        let dm = NotificationEvent::new(
            NOTIF_KIND_DIRECT_MESSAGE, "dm:c1:m1".into(), "Alice".into(), "Hello!".into(),
            "Alice", "aaaa", 1_750_000_000_000,
        ).conversation("dm:c1");
        let first = try_build_notification_dispatch(&mut zset, &mut ring, dm.clone())
            .expect("first DM notification must emit");
        assert_eq!(first["type"], json!("notification_dispatch"));
        assert_eq!(first["category"], json!("direct_message"));
        assert_eq!(first["dedupeKey"], json!("dm:c1:m1"));
        assert!(try_build_notification_dispatch(&mut zset, &mut ring, dm).is_none());

        let broadcast = NotificationEvent::new(
            NOTIF_KIND_BROADCAST_POST, "post:p1".into(), "Broadcast".into(), "Noisy".into(),
            "Alice", "aaaa", 1_750_000_000_001,
        ).post("p1");
        assert!(try_build_notification_dispatch(&mut zset, &mut ring, broadcast).is_none());

        // Persistent HLC watermark suppresses historical HelloSnapshot catch-up notifications.
        let center_wm = VerifiedNotifCenterMealy::with_persisted_watermark(1_750_000_010_000, 3);
        let stale_dm = NotificationEvent::new(
            NOTIF_KIND_DIRECT_MESSAGE, "dm:c1:m_old".into(), "Alice".into(), "Old".into(),
            "Alice", "aaaa", 1_750_000_010_000,
        ).conversation("dm:c1");
        assert!(
            try_build_notification_dispatch_with_center(&center_wm, &mut zset, &mut ring, stale_dm, 3)
                .is_none()
        );
        let fresh_dm = NotificationEvent::new(
            NOTIF_KIND_DIRECT_MESSAGE, "dm:c1:m_new".into(), "Alice".into(), "New".into(),
            "Alice", "aaaa", 1_750_000_010_000,
        ).conversation("dm:c1");
        assert!(
            try_build_notification_dispatch_with_center(&center_wm, &mut zset, &mut ring, fresh_dm, 4)
                .is_some()
        );
    }

    #[test]
    fn fire_notif_zset_evicts_oldest_from_zset_and_profile_meta_never_preseeds_new_friend() {
        let mut zset = ZSetAccumulator::new();
        let mut ring = VecDeque::new();
        for idx in 0..=MAX_NOTIFIED_DEDUPE_KEYS {
            let key = format!("dm:c1:m{idx}");
            assert!(fire_notif_zset(&mut zset, &mut ring, key));
        }
        assert_eq!(ring.len(), MAX_NOTIFIED_DEDUPE_KEYS);
        assert!(
            !zset.is_present(&"dm:c1:m0".to_string()),
            "evicted ring key must also be removed from zset"
        );
        assert!(zset.is_present(&format!("dm:c1:m{MAX_NOTIFIED_DEDUPE_KEYS}")));

        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);
        let alice = [0xA1u8; 32];
        let bob = [0xB2u8; 32];
        let wf = build_profile_meta_fact(
            bob,
            &ProfileMetaFacet {
                handle: "@bob.myc".into(),
                display_name: "Bob".into(),
                bio: String::new(),
                profile_revision: 1,
            },
        )
        .unwrap();
        let _ = rel.apply_record(
            [0x33u8; 32],
            derive_profile_meta_record_id(&bob),
            bob,
            1_000,
            0,
            false,
            0,
            Some(wf),
        );
        let keys = collect_hydrated_notification_dedupe_keys(&rel, alice);
        assert!(
            !keys.contains(&NotifDedupeKey::new_friend(&bob).into_string()),
            "ATTR_PROFILE_META alone must never pre-seed new-friend dedupe key"
        );
    }
}
