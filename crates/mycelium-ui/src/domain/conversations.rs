// SPDX-License-Identifier: AGPL-3.0-or-later
//! Conversations & Gatherings Bounded Context.
//!
//! Holds view-projection [`ConversationRecord`], deterministic `dm:` / `grp:` / `evt:` ID
//! derivation, sorting, preview formatting, and RSVP status codecs.

use mycelium_data::RsvpStatus;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::domain::posts::truncate_preview;
pub use crate::domain::social_schema::ConversationKind;
use crate::error::UiError;
use crate::verified_kernels::{RSVP_STATUS_GOING, RSVP_STATUS_MAYBE, RSVP_STATUS_NOT_GOING};

pub use crate::domain::posts::{
    avatar_color_hex_for_seed, short_tag_for_root, short_tag_for_root_hex,
};
pub use crate::identity_text::normalize_handle_key;

/// Transient view-projection DTO for a 1:1 DM, 3+ person group, or Event-linked conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationRecord {
    /// Deterministic ID (`dm:<16-hex>`, `grp:<16-hex>`, or `evt:<16-hex>`).
    pub id: String,
    /// Human-readable title (friend display name, event title, or participant list).
    pub title: String,
    /// Canonical handle list of conversation participants.
    pub participant_handles: Vec<String>,
    /// Canonical hex peer IDs of participants.
    pub participant_peer_ids: Vec<String>,
    /// Linked gathering event ID hex if `evt:...`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// Linked formal Group ID hex if `grp:<64-hex>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Last activity Unix timestamp in seconds.
    pub last_activity_unix_s: u64,
    /// Conversation kind (`"dm"`, `"group"`, or `"event"`).
    #[serde(default)]
    pub kind: String,
    /// Canonical 64-hex peer ID of the DM partner when `kind == "dm"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner_peer_id: Option<String>,
    /// Canonical handle of the DM partner when `kind == "dm"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner_handle: Option<String>,
    /// Last activity effective HLC physical timestamp in Unix milliseconds.
    #[serde(default)]
    pub last_activity_ms: u64,
    /// Last activity HLC logical counter tie-breaker.
    #[serde(default)]
    pub hlc_logical: u32,
    /// Whether this conversation is pinned to the top of the inbox.
    #[serde(default)]
    pub is_pinned: bool,
    /// Unix timestamp in seconds when this conversation was pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_unix_s: Option<u64>,
    /// Whether this conversation is archived out of the primary inbox.
    #[serde(default)]
    pub is_archived: bool,
    /// Unix timestamp in seconds when this conversation was archived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_unix_s: Option<u64>,
    /// Cleanly truncated preview of the latest message in this conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_preview: Option<String>,
    /// Sender handle of the latest message in this conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sender_handle: Option<String>,
    /// Sender display name of the latest message in this conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sender_display_name: Option<String>,
    /// Authoritative unread inbound message count computed against local read watermark.
    #[serde(default)]
    pub unread_count: usize,
}

impl ConversationRecord {
    #[inline]
    #[must_use]
    pub fn conversation_kind(&self) -> Option<ConversationKind> {
        ConversationKind::classify(&self.kind, &self.id)
    }
}

fn effective_activity_ms(c: &ConversationRecord) -> u64 {
    if c.last_activity_ms > 0 {
        c.last_activity_ms
    } else {
        c.last_activity_unix_s.saturating_mul(1000)
    }
}

/// Sort inbox conversations deterministically: pinned first, then most recent HLC activity
/// `(effective_ms, hlc_logical)`, then most recently pinned, then by conversation ID.
pub fn sort_conversations_inbox(conversations: &mut [ConversationRecord]) {
    conversations.sort_by(|a, b| {
        b.is_pinned
            .cmp(&a.is_pinned)
            .then_with(|| effective_activity_ms(b).cmp(&effective_activity_ms(a)))
            .then_with(|| b.hlc_logical.cmp(&a.hlc_logical))
            .then_with(|| b.pinned_unix_s.cmp(&a.pinned_unix_s))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Sort archived conversations deterministically: most recently archived first (`archived_unix_s` desc),
/// then most recent HLC activity `(effective_ms, hlc_logical)`, then by conversation ID asc.
pub fn sort_conversations_archived(conversations: &mut [ConversationRecord]) {
    conversations.sort_by(|a, b| {
        b.archived_unix_s
            .cmp(&a.archived_unix_s)
            .then_with(|| effective_activity_ms(b).cmp(&effective_activity_ms(a)))
            .then_with(|| b.hlc_logical.cmp(&a.hlc_logical))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Build a 120-character inbox/notification preview from a chat message body,
/// optional attachment kind/filename, and `shared_post` presence.
#[must_use]
pub fn format_chat_message_preview_with_media(
    body: &str,
    has_shared_post: bool,
    media_kind: Option<&str>,
    media_filename: Option<&str>,
) -> Option<String> {
    let label: Option<String> = match media_kind {
        Some("image") => Some("Photo".to_string()),
        Some("video") => Some("Video".to_string()),
        Some("file") => Some(
            media_filename
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(|| "File".to_string(), ToString::to_string),
        ),
        _ => None,
    };
    let trimmed = body.trim();
    if let Some(lbl) = label {
        if trimmed.is_empty() {
            Some(truncate_preview(&lbl, 120))
        } else {
            Some(truncate_preview(&format!("{lbl} · {trimmed}"), 120))
        }
    } else if !trimmed.is_empty() {
        Some(truncate_preview(trimmed, 120))
    } else if has_shared_post {
        Some("Shared a post".to_string())
    } else {
        None
    }
}

/// Build a 120-character inbox preview from a chat message body and `shared_post` presence.
#[must_use]
pub fn format_chat_message_preview(body: &str, has_shared_post: bool) -> Option<String> {
    format_chat_message_preview_with_media(body, has_shared_post, None, None)
}

/// Derive a deterministic conversation ID:
/// - `evt:<first-16-chars>` when `event_id_hex` is `Some`
/// - `dm:<16-hex>` for `<= 2` sorted deduped lowercase participants
/// - `grp:<16-hex>` for `>= 3` sorted deduped lowercase participants
#[must_use]
pub fn derive_conversation_id(
    participant_peer_or_handle_keys: &[String],
    event_id_hex: Option<&str>,
) -> String {
    if let Some(eid) = event_id_hex {
        let clean = eid.trim();
        return format!(
            "{}{}",
            ConversationKind::Event.id_prefix(),
            &clean[..clean.len().min(16)]
        );
    }
    let mut keys: Vec<String> = participant_peer_or_handle_keys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    keys.sort();
    keys.dedup();
    let joined = keys.join("|");
    if keys.len() <= 2 {
        let digest = blake3::derive_key("mycelium-v1-dm-conv-id", joined.as_bytes());
        format!("{}{}", ConversationKind::Dm.id_prefix(), &hex::encode(digest)[..16])
    } else {
        let digest = blake3::derive_key("mycelium-v1-grp-conv-id", joined.as_bytes());
        format!("{}{}", ConversationKind::Group.id_prefix(), &hex::encode(digest)[..16])
    }
}

/// Parse a canonical UI/IPC RSVP status string (`"going"`, `"maybe"`, `"not_going"`, `"none"`, case-insensitive trimmed).
pub fn parse_rsvp_status(raw: &str) -> Result<Option<RsvpStatus>, UiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "going" => Ok(Some(RsvpStatus::Going)),
        "maybe" => Ok(Some(RsvpStatus::Maybe)),
        "not_going" => Ok(Some(RsvpStatus::NotGoing)),
        "none" => Ok(None),
        other => Err(UiError::InvalidIpcRequest(format!(
            "unsupported RSVP status `{other}`"
        ))),
    }
}

/// Format an [`RsvpStatus`] into its canonical UI string.
#[must_use]
pub const fn rsvp_status_to_str(status: RsvpStatus) -> &'static str {
    match status {
        RsvpStatus::Going => "going",
        RsvpStatus::Maybe => "maybe",
        RsvpStatus::NotGoing => "not_going",
    }
}

/// Convert an [`RsvpStatus`] into its verified kernel status code (`1 = Going`, `2 = Maybe`, `3 = NotGoing`).
#[must_use]
pub const fn rsvp_status_to_code(status: RsvpStatus) -> u8 {
    match status {
        RsvpStatus::Going => RSVP_STATUS_GOING,
        RsvpStatus::Maybe => RSVP_STATUS_MAYBE,
        RsvpStatus::NotGoing => RSVP_STATUS_NOT_GOING,
    }
}

/// Convert a verified kernel RSVP status code into an [`RsvpStatus`] (`None` for `0` or invalid).
#[must_use]
pub const fn rsvp_status_from_code(code: u8) -> Option<RsvpStatus> {
    match code {
        RSVP_STATUS_GOING => Some(RsvpStatus::Going),
        RSVP_STATUS_MAYBE => Some(RsvpStatus::Maybe),
        RSVP_STATUS_NOT_GOING => Some(RsvpStatus::NotGoing),
        _ => None,
    }
}

/// Format a verified kernel RSVP status code into its canonical lowercase UI value (`"going"`, `"maybe"`, `"not_going"`).
#[must_use]
pub const fn rsvp_code_to_ui_str(code: u8) -> Option<&'static str> {
    match code {
        RSVP_STATUS_GOING => Some("going"),
        RSVP_STATUS_MAYBE => Some("maybe"),
        RSVP_STATUS_NOT_GOING => Some("not_going"),
        _ => None,
    }
}

/// Format a verified kernel RSVP status code into its human-readable label (`"Going"`, `"Maybe"`, `"Not going"`, `"Invited"`).
#[must_use]
pub const fn rsvp_code_to_label(code: u8) -> &'static str {
    match code {
        RSVP_STATUS_GOING => "Going",
        RSVP_STATUS_MAYBE => "Maybe",
        RSVP_STATUS_NOT_GOING => "Not going",
        _ => "Invited",
    }
}

/// Structured participant DTO emitted in conversation JSON for all clients (Android, Apple, Web).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationParticipantDto {
    pub peer_id: String,
    #[serde(default)]
    pub root_id: String,
    pub handle: String,
    pub display_name: String,
    pub avatar_data_url: Option<String>,
    pub avatar_color_hex: String,
    #[serde(default)]
    pub short_tag: String,
    pub is_online: bool,
    pub is_me: bool,
}

/// Project a [`ConversationRecord`] and its resolved participant list into the canonical UI JSON object.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn project_conversation_json(
    conv: &ConversationRecord,
    title: String,
    subtitle: String,
    avatar_data_url: Option<String>,
    is_online: bool,
    participants: Vec<ConversationParticipantDto>,
    going_attendees: Option<&[ConversationParticipantDto]>,
    relative_time: String,
) -> Value {
    let (participant_handles, participant_peer_ids, participant_roots): (
        Vec<String>,
        Vec<String>,
        Vec<String>,
    ) = if participants.is_empty() {
        (
            conv.participant_handles.clone(),
            conv.participant_peer_ids.clone(),
            conv.participant_peer_ids.clone(),
        )
    } else {
        (
            participants.iter().map(|p| p.handle.clone()).collect(),
            participants.iter().map(|p| p.peer_id.clone()).collect(),
            participants
                .iter()
                .map(|p| {
                    if p.root_id.is_empty() {
                        p.peer_id.clone()
                    } else {
                        p.root_id.clone()
                    }
                })
                .collect(),
        )
    };
    let is_event_conv = conv.conversation_kind() == Some(ConversationKind::Event);
    let going_attendees_slice: &[ConversationParticipantDto] = if is_event_conv {
        going_attendees.unwrap_or(&[])
    } else {
        &[]
    };
    let partner_canonical_handle = conv.partner_handle.as_deref().and_then(|h| {
        let canonical = crate::identity_text::format_canonical_handle(h, None);
        (!canonical.is_empty()).then_some(canonical)
    });
    json!({
        "id": conv.id,
        "kind": conv.kind,
        "channelKind": conv.kind,
        "title": title,
        "subtitle": subtitle,
        "avatarDataUrl": avatar_data_url,
        "isOnline": is_online,
        "partnerPeerId": conv.partner_peer_id,
        "partnerHandle": conv.partner_handle,
        "partnerCanonicalHandle": partner_canonical_handle,
        "unreadCount": conv.unread_count,
        "eventId": conv.event_id,
        "groupId": conv.group_id,
        "participantHandles": participant_handles,
        "participantPeerIds": participant_peer_ids,
        "participantRoots": participant_roots,
        "participants": participants,
        "goingAttendees": going_attendees_slice,
        "isPinned": conv.is_pinned,
        "pinnedUnixS": conv.pinned_unix_s,
        "isArchived": conv.is_archived,
        "archivedUnixS": conv.archived_unix_s,
        "lastMessagePreview": conv.last_message_preview,
        "lastSenderHandle": conv.last_sender_handle,
        "lastSenderDisplayName": conv.last_sender_display_name,
        "relativeTime": relative_time,
        "lastActivityUnixS": conv.last_activity_unix_s,
        "lastActivityMs": conv.last_activity_ms,
        "hlcLogical": conv.hlc_logical,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conv(
        id: &str,
        kind: &str,
        archived_unix_s: Option<u64>,
        last_activity_ms: u64,
        hlc_logical: u32,
    ) -> ConversationRecord {
        ConversationRecord {
            id: id.into(),
            title: id.into(),
            participant_handles: vec!["@stale.myc".into()],
            participant_peer_ids: vec!["00".repeat(32)],
            event_id: (kind == "event").then(|| "abcd".into()),
            group_id: (kind == "group").then(|| "ef01".into()),
            last_activity_unix_s: last_activity_ms / 1000,
            kind: kind.into(),
            partner_peer_id: None,
            partner_handle: None,
            last_activity_ms,
            hlc_logical,
            is_pinned: false,
            pinned_unix_s: None,
            is_archived: archived_unix_s.is_some(),
            archived_unix_s,
            last_message_preview: None,
            last_sender_handle: None,
            last_sender_display_name: None,
            unread_count: 0,
        }
    }

    #[test]
    fn conversation_id_derivation_is_deterministic_and_prefix_typed() {
        let evt = derive_conversation_id(&[], Some("0123456789abcdef0123"));
        assert_eq!(evt, "evt:0123456789abcdef");

        let dm1 = derive_conversation_id(&["@Alice.myc".into(), "@bob.myc".into()], None);
        let dm2 = derive_conversation_id(&["@bob.myc".into(), "@alice.myc".into()], None);
        assert!(dm1.starts_with("dm:"));
        assert_eq!(dm1, dm2);

        let grp = derive_conversation_id(
            &["@alice.myc".into(), "@bob.myc".into(), "@carol.myc".into()],
            None,
        );
        assert!(grp.starts_with("grp:"));
    }

    #[test]
    fn normalize_handle_key_strips_at_myc_whitespace_and_case() {
        assert_eq!(normalize_handle_key(" @MelissaWhite.MYC "), "melissawhite");
        assert_eq!(normalize_handle_key("melissawhite.myc"), "melissawhite");
        assert_eq!(normalize_handle_key("@melissawhite"), "melissawhite");
        assert_eq!(normalize_handle_key("  MelissaWhite "), "melissawhite");
        assert_eq!(normalize_handle_key(""), "");
    }

    #[test]
    fn parse_rsvp_status_accepts_canonical_variants_case_insensitive() {
        for variant in ["going", "Going", "  GOING  "] {
            assert_eq!(parse_rsvp_status(variant).unwrap(), Some(RsvpStatus::Going));
        }
        for variant in ["maybe", "Maybe", "  mAyBe  "] {
            assert_eq!(parse_rsvp_status(variant).unwrap(), Some(RsvpStatus::Maybe));
        }
        for variant in ["not_going", "Not_Going", "  NOT_GOING  "] {
            assert_eq!(
                parse_rsvp_status(variant).unwrap(),
                Some(RsvpStatus::NotGoing),
                "failed for `{variant}`"
            );
        }
        for variant in ["none", "None", "  NONE  "] {
            assert_eq!(parse_rsvp_status(variant).unwrap(), None);
        }
        for rejected in ["not going", "invited", "unknown", ""] {
            assert!(parse_rsvp_status(rejected).is_err(), "expected err for `{rejected}`");
        }
    }

    #[test]
    fn sort_conversations_archived_orders_by_archived_ts_then_activity_then_id() {
        let mut convs = vec![
            sample_conv("dm:b", "dm", Some(100), 50_000, 1),
            sample_conv("dm:a", "dm", Some(100), 50_000, 1),
            sample_conv("dm:c", "dm", Some(200), 10_000, 0),
            sample_conv("dm:d", "dm", Some(100), 60_000, 0),
        ];
        sort_conversations_archived(&mut convs);
        let ids: Vec<&str> = convs.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["dm:c", "dm:d", "dm:a", "dm:b"]);
    }

    #[test]
    fn project_conversation_json_aligns_participants_and_gates_going_attendees() {
        let p1 = ConversationParticipantDto {
            peer_id: "aa".repeat(32),
            root_id: "aa".repeat(32),
            handle: "@alice.myc".into(),
            display_name: "Alice".into(),
            avatar_data_url: None,
            avatar_color_hex: "#1185FE".into(),
            short_tag: "aaaa".into(),
            is_online: true,
            is_me: false,
        };
        let p2 = ConversationParticipantDto {
            peer_id: "bb".repeat(32),
            root_id: "bb".repeat(32),
            handle: "@bob.myc".into(),
            display_name: "Bob".into(),
            avatar_data_url: None,
            avatar_color_hex: "#10B981".into(),
            short_tag: "bbbb".into(),
            is_online: false,
            is_me: true,
        };
        let evt = sample_conv("evt:1234", "event", Some(500), 500_000, 2);
        let evt_json = project_conversation_json(
            &evt,
            "Picnic".into(),
            "Event chat".into(),
            None,
            true,
            vec![p1.clone(), p2.clone()],
            Some(std::slice::from_ref(&p1)),
            "now".into(),
        );
        assert_eq!(evt_json["participantHandles"], json!(["@alice.myc", "@bob.myc"]));
        assert_eq!(evt_json["participantPeerIds"], json!(["aa".repeat(32), "bb".repeat(32)]));
        assert_eq!(evt_json["isArchived"], json!(true));
        assert_eq!(evt_json["archivedUnixS"], json!(500));
        assert_eq!(evt_json["goingAttendees"].as_array().unwrap().len(), 1);
        assert_eq!(evt_json["goingAttendees"][0]["handle"], json!("@alice.myc"));

        let dm = sample_conv("dm:1234", "dm", None, 500_000, 2);
        let dm_json = project_conversation_json(
            &dm,
            "Alice".into(),
            "@alice.myc".into(),
            None,
            true,
            vec![p1.clone()],
            Some(std::slice::from_ref(&p1)),
            "now".into(),
        );
        assert_eq!(dm_json["goingAttendees"], json!([]));
        assert_eq!(dm_json["isArchived"], json!(false));
        assert_eq!(dm_json["archivedUnixS"], Value::Null);
    }
}
