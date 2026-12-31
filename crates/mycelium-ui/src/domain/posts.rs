// SPDX-License-Identifier: AGPL-3.0-or-later
//! Posts & Threads Bounded Context (`FeedPostJson`, comments, wall notes, quoted previews,
//! reaction projections, media hydration, and canonical `myc://post/v1/` capsule codec).
//!
//! Pure domain layer: depends only on `crate::constellation`, `crate::domain::social_schema`,
//! `crate::error`, `crate::mycblob`, `crate::media_webp`, and `crate::verified_kernels`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::constellation::{compress_myz9_zeroizing, decompress_myz9_zeroizing};
use crate::domain::social_schema::{MediaRef, MentionRef};
use crate::error::UiError;
use crate::media_webp::{
    extract_media_webp_metadata, infer_media_kind_from_metadata, media_kind_from_mime,
};
use crate::mycblob::{MycblobStreamer, parse_bao_root_hex, validate_asset_path};
use crate::verified_kernels::MAX_MENTIONS_PER_ARTIFACT;

/// Canonical post capsule URI prefix.
pub const POST_CAPSULE_URI_PREFIX: &str = "myc://post/v1/";
/// Maximum inline media payload inside a quoted post preview (96 KiB).
pub const MAX_QUOTED_POST_MEDIA_BYTES: usize = 96 * 1024;
/// Maximum uncompressed CBOR size for a `myc://post/v1/` capsule.
pub const MAX_POST_LINK_CBOR_BYTES: usize = 16 * 1024;
/// Bounded deduplication capacity for seen comment IDs.
pub const MAX_SEEN_COMMENT_IDS: usize = 2_048;

/// Contiguous text or cryptographically-resolved `@mention` span projected by Rust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BodySpanDto {
    /// `"text"` or `"mention"`
    pub kind: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Deduplicated resolved `@mention` target summary emitted alongside `bodySpans`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MentionDto {
    pub root_id: String,
    pub peer_id: String,
    pub handle: String,
    pub display_name: String,
}

/// Local peer/identity resolution output supplied to [`project_body_spans`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedMentionTarget {
    pub root_id: [u8; 32],
    pub peer_id: String,
    pub handle: String,
    pub display_name: String,
    pub is_revoked: bool,
}

/// UI/JSON projection of a quoted post preview inside a feed post or chat message.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotedPostPreviewJson {
    pub id: String,
    pub peer_id: String,
    #[serde(default)]
    pub root_id: String,
    pub handle: String,
    pub display_name: String,
    pub body: String,
    pub timestamp_unix_s: u64,
    pub media_data_url: Option<String>,
    pub media_mime: Option<String>,
    pub animated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_spans: Vec<BodySpanDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<MentionDto>,
    #[serde(default)]
    pub avatar_color_hex: String,
    #[serde(default)]
    pub short_tag: String,
    #[serde(default)]
    pub is_deleted: bool,
}

/// UI/JSON projection of a post reply/comment.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostCommentJson {
    pub id: String,
    pub post_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_comment_id: Option<String>,
    pub author_peer_id: String,
    #[serde(default)]
    pub root_id: String,
    #[serde(default)]
    pub author_root_id: String,
    pub author_handle: String,
    #[serde(default)]
    pub handle: String,
    pub author_display_name: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_data_url: Option<String>,
    #[serde(default)]
    pub avatar_color_hex: String,
    #[serde(default)]
    pub short_tag: String,
    pub body: String,
    pub timestamp_unix_s: u64,
    pub media_data_url: Option<String>,
    pub media_mime: Option<String>,
    pub animated: bool,
    #[serde(default)]
    pub edited_at_ms: u64,
    #[serde(default)]
    pub is_edited: bool,
    #[serde(default)]
    pub can_edit: bool,
    #[serde(default)]
    pub deleted_at_ms: u64,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default)]
    pub can_delete: bool,
    #[serde(default)]
    pub body_spans: Vec<BodySpanDto>,
    #[serde(default)]
    pub mentions: Vec<MentionDto>,
}

/// UI/JSON projection and persisted record for a profile wall note.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WallPostJson {
    pub id: String,
    pub target_peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_root_id: Option<String>,
    pub target_handle: String,
    pub target_display_name: Option<String>,
    pub author_peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_root_id: Option<String>,
    pub author_handle: String,
    pub author_display_name: Option<String>,
    pub body: String,
    pub timestamp_unix_s: u64,
    pub media_data_url: Option<String>,
    pub animated: bool,
    #[serde(default)]
    pub hlc_physical_ms: u64,
    #[serde(default)]
    pub hlc_logical: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_nonce_hex: Option<String>,
    #[serde(default)]
    pub edited_at_ms: u64,
    #[serde(default)]
    pub edited_hlc_logical: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub edit_sig: Option<Vec<u8>>,
    #[serde(default)]
    pub is_edited: bool,
    #[serde(default)]
    pub can_edit: bool,
    #[serde(default)]
    pub deleted_at_ms: u64,
    #[serde(default)]
    pub deleted_hlc_logical: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub delete_sig: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_by_root_id: Option<String>,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default)]
    pub can_delete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wire_mentions: Vec<MentionRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_spans: Vec<BodySpanDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<MentionDto>,
    #[serde(default)]
    pub avatar_color_hex: String,
    #[serde(default)]
    pub initials: String,
    #[serde(default)]
    pub short_tag: String,
    #[serde(default)]
    pub author_short_tag: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub relative_time: String,
    #[serde(default)]
    pub avatar_data_url: Option<String>,
    #[serde(default)]
    pub media_mime: Option<String>,
    #[serde(default)]
    pub media_kind: Option<String>,
    #[serde(default)]
    pub media_uri: Option<String>,
    #[serde(default)]
    pub media_filename: Option<String>,
    #[serde(default)]
    pub media_size_bytes: Option<u64>,
    #[serde(default)]
    pub reactions: BTreeMap<String, usize>,
    #[serde(default)]
    pub my_reactions: Vec<String>,
    #[serde(default)]
    pub like_count: usize,
    #[serde(default)]
    pub is_liked_by_me: bool,
    #[serde(default)]
    pub can_react: bool,
    #[serde(default)]
    pub reply_count: usize,
    #[serde(default)]
    pub repost_count: usize,
    #[serde(default)]
    pub is_reposted_by_me: bool,
    #[serde(default)]
    pub created_at_unix_s: u64,
}

/// Compact CBOR payload encoded inside canonical `myc://post/v1/<base64url>` capsule links.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PostLinkCapsule {
    pub v: u8,
    pub id: String,
    pub peer_id: String,
    pub handle: String,
    pub display_name: String,
    pub ts: u64,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_post_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_post_id: Option<String>,
}

/// UI/JSON projection of a feed post (`FeedPostJson`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedPostJson {
    pub id: String,
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    pub handle: String,
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub ring: String,
    pub timestamp: String,
    #[serde(rename = "timestampUnixS")]
    pub timestamp_unix_s: u64,
    pub body: String,
    pub trigrams: String,
    pub foaf_banner: Option<String>,
    pub aura: Value,
    pub voucher: Option<String>,
    pub media_uri: Option<String>,
    pub media_mime: Option<String>,
    #[serde(default)]
    pub media_kind: Option<String>,
    #[serde(default)]
    pub media_filename: Option<String>,
    #[serde(default)]
    pub media_size_bytes: Option<usize>,
    pub scrubbed_exif_count: usize,
    pub reactions: BTreeMap<String, usize>,
    pub media_data_url: Option<String>,
    pub animated: bool,
    pub my_reactions: Vec<String>,
    pub like_count: usize,
    pub repost_count: usize,
    pub reply_count: usize,
    pub comments: Vec<PostCommentJson>,
    pub repost_of_id: Option<String>,
    pub is_pure_repost: bool,
    #[serde(default)]
    pub reposted_by_peer_id: Option<String>,
    pub reposted_by_handle: Option<String>,
    pub reposted_by_display_name: Option<String>,
    pub quoted_post: Option<QuotedPostPreviewJson>,
    pub target_wall_peer_id: Option<String>,
    pub target_wall_handle: Option<String>,
    pub target_wall_display_name: Option<String>,
    #[serde(default)]
    pub avatar_data_url: Option<String>,
    #[serde(default)]
    pub avatar_color_hex: String,
    #[serde(default)]
    pub short_tag: String,
    #[serde(default)]
    pub is_public: bool,
    #[serde(default)]
    pub is_friend: bool,
    #[serde(default)]
    pub is_following_author: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_post_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_post_id: Option<String>,
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub hlc_logical: u32,
    #[serde(default)]
    pub is_from_me: bool,
    #[serde(default)]
    pub edited_at_ms: u64,
    #[serde(default)]
    pub is_edited: bool,
    #[serde(default)]
    pub can_edit: bool,
    #[serde(default)]
    pub deleted_at_ms: u64,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default)]
    pub can_delete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_spans: Vec<BodySpanDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<MentionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_title: Option<String>,
    #[serde(default)]
    pub is_local: bool,
    #[serde(default)]
    pub is_pseudonymous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudonym_principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_name: Option<String>,
}

/// Derive a self-certifying wall post ID binding author, target profile, HLC timestamp, and nonce.
#[must_use]
pub fn derive_wall_id(
    author_root_id: &[u8; 32],
    target_root_id: &[u8; 32],
    created_ms: u64,
    created_log: u32,
    create_nonce: &[u8],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mycelium-wall-id\0");
    hasher.update(author_root_id);
    hasher.update(target_root_id);
    hasher.update(&created_ms.to_le_bytes());
    hasher.update(&created_log.to_le_bytes());
    hasher.update(create_nonce);
    let hash = hasher.finalize();
    format!("wall-{}", hex::encode(&hash.as_bytes()[..16]))
}

fn is_mention_preceding_boundary(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(c) => !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-',
    }
}

fn is_mention_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'
}

/// Normalize a mention handle token into ASCII-lowercase without leading `@`, trailing `.myc`,
/// or trailing `.`/`-` punctuation.
#[must_use]
pub fn normalize_mention_token(raw_token: &str) -> String {
    let trimmed = raw_token.trim().trim_start_matches('@').trim();
    let stripped_punct = trimmed.trim_end_matches(['.', '-']);
    let lower = stripped_punct.to_ascii_lowercase();
    lower
        .strip_suffix(".myc")
        .unwrap_or(&lower)
        .trim_end_matches(['.', '-'])
        .to_string()
}

fn scan_mention_at(body: &str, at_idx: usize) -> Option<(usize, &str, String)> {
    let prev = body[..at_idx].chars().next_back();
    if !is_mention_preceding_boundary(prev) {
        return None;
    }
    let after_at = at_idx + 1;
    let bytes = body.as_bytes();
    let mut run_end = after_at;
    while run_end < bytes.len() && is_mention_token_byte(bytes[run_end]) {
        run_end += 1;
    }
    while run_end > after_at && matches!(bytes[run_end - 1], b'.' | b'-') {
        run_end -= 1;
    }
    if run_end == after_at {
        return None;
    }
    let raw_token = &body[after_at..run_end];
    let norm = normalize_mention_token(raw_token);
    if norm.is_empty() {
        return None;
    }
    Some((run_end, raw_token, norm))
}

fn push_text_span(spans: &mut Vec<BodySpanDto>, s: &str) {
    if s.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut() {
        if last.kind == "text" {
            last.text.push_str(s);
            return;
        }
    }
    spans.push(BodySpanDto {
        kind: "text".to_string(),
        text: s.to_string(),
        target_peer_id: None,
        target_root_id: None,
        handle: None,
        display_name: None,
    });
}

/// Extract unique normalized mention handle tokens (ASCII-lowercase, without `@` or `.myc`)
/// from `body` in first-seen order, capped at [`MAX_MENTIONS_PER_ARTIFACT`].
#[must_use]
pub fn extract_mention_handle_tokens(body: &str) -> Vec<String> {
    extract_mention_spans_with_offsets(body)
        .into_iter()
        .map(|(_, _, norm)| norm)
        .collect()
}

/// Extract unique `@mention` tokens with their exact Unicode character offsets
/// `(start_char, end_char, normalized_handle)`, capped at [`MAX_MENTIONS_PER_ARTIFACT`].
#[must_use]
pub fn extract_mention_spans_with_offsets(body: &str) -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor = 0usize;
    while cursor < body.len() && out.len() < MAX_MENTIONS_PER_ARTIFACT {
        let Some(rel_at) = body[cursor..].find('@') else {
            break;
        };
        let at_idx = cursor + rel_at;
        if let Some((end_idx, _raw_token, norm)) = scan_mention_at(body, at_idx) {
            if seen.insert(norm.clone()) {
                let start_char = body[..at_idx].chars().count() as u32;
                let end_char = start_char.saturating_add(body[at_idx..end_idx].chars().count() as u32);
                out.push((start_char, end_char, norm));
            }
            cursor = end_idx;
        } else {
            cursor = at_idx + 1;
        }
    }
    out
}

fn target_to_mention_pair(target: ResolvedMentionTarget) -> (BodySpanDto, MentionDto) {
    let root_hex = hex::encode(target.root_id);
    let span = BodySpanDto {
        kind: "mention".to_string(),
        text: target.handle.clone(),
        target_peer_id: Some(target.peer_id.clone()),
        target_root_id: Some(root_hex.clone()),
        handle: Some(target.handle.clone()),
        display_name: Some(target.display_name.clone()),
    };
    let dto = MentionDto {
        root_id: root_hex,
        peer_id: target.peer_id,
        handle: target.handle,
        display_name: target.display_name,
    };
    (span, dto)
}

/// Partition `body` into contiguous [`BodySpanDto`] spans (merging adjacent `"text"` spans) and
/// deduplicated [`MentionDto`] summaries using normalized [`MentionRef`] character spans with
/// fallback handle resolution via `resolve`.
pub fn project_body_spans<F>(
    body: &str,
    pinned_mentions: &[MentionRef],
    mut resolve: F,
) -> (Vec<BodySpanDto>, Vec<MentionDto>)
where
    F: FnMut(Option<&[u8; 32]>, &str) -> Option<ResolvedMentionTarget>,
{
    if body.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut spans: Vec<BodySpanDto> = Vec::new();
    let mut mentions: Vec<MentionDto> = Vec::new();
    let mut seen_roots: HashSet<String> = HashSet::new();
    let mut cursor = 0usize;

    while cursor < body.len() {
        let Some(rel_at) = body[cursor..].find('@') else {
            push_text_span(&mut spans, &body[cursor..]);
            break;
        };
        let at_idx = cursor + rel_at;
        let Some((end_idx, _raw_token, norm)) = scan_mention_at(body, at_idx) else {
            push_text_span(&mut spans, &body[cursor..=at_idx]);
            cursor = at_idx + 1;
            continue;
        };

        let at_char = body[..at_idx].chars().count() as u32;
        let end_char = at_char.saturating_add(body[at_idx..end_idx].chars().count() as u32);
        let pinned = pinned_mentions
            .iter()
            .find(|m| {
                m.end_char > m.start_char && m.start_char <= at_char && m.end_char >= end_char
            })
            .or_else(|| {
                pinned_mentions
                    .iter()
                    .find(|m| m.start_char == 0 && m.end_char == 0 && {
                        resolve(Some(&m.target_root), &norm)
                            .is_some_and(|t| normalize_mention_token(&t.handle) == norm)
                    })
            });

        let resolved: Option<(BodySpanDto, MentionDto)> = if let Some(pm) = pinned {
            match resolve(Some(&pm.target_root), &norm) {
                Some(target) if target.is_revoked => None,
                Some(target) => Some(target_to_mention_pair(target)),
                None => {
                    let root_hex = hex::encode(pm.target_root);
                    let handle_str = format!("@{norm}");
                    Some((
                        BodySpanDto {
                            kind: "mention".to_string(),
                            text: handle_str.clone(),
                            target_peer_id: Some(root_hex.clone()),
                            target_root_id: Some(root_hex.clone()),
                            handle: Some(handle_str.clone()),
                            display_name: Some(handle_str.clone()),
                        },
                        MentionDto {
                            root_id: root_hex.clone(),
                            peer_id: root_hex,
                            handle: handle_str.clone(),
                            display_name: handle_str,
                        },
                    ))
                }
            }
        } else {
            match resolve(None, &norm) {
                Some(target) if !target.is_revoked => Some(target_to_mention_pair(target)),
                _ => None,
            }
        };

        if let Some((span, dto)) = resolved {
            let within_cap = seen_roots.contains(&dto.root_id)
                || seen_roots.len() < MAX_MENTIONS_PER_ARTIFACT;
            if within_cap {
                push_text_span(&mut spans, &body[cursor..at_idx]);
                spans.push(span);
                if seen_roots.insert(dto.root_id.clone()) {
                    mentions.push(dto);
                }
            } else {
                push_text_span(&mut spans, &body[cursor..end_idx]);
            }
        } else {
            push_text_span(&mut spans, &body[cursor..end_idx]);
        }
        cursor = end_idx;
    }

    (spans, mentions)
}

/// Format a relative compact timestamp (`now`, `5m`, `2h`, `3d`).
#[must_use]
pub fn format_relative_timestamp(ts_unix_s: u64, now_s: u64) -> String {
    let delta = now_s.saturating_sub(ts_unix_s);
    if delta < 60 {
        "now".to_string()
    } else if delta < 3_600 {
        format!("{}m", delta / 60)
    } else if delta < 86_400 {
        format!("{}h", delta / 3_600)
    } else {
        format!("{}d", delta / 86_400)
    }
}

/// Truncate a text preview to at most `max_chars` characters, appending `…` if truncated.
#[must_use]
pub fn truncate_preview(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

/// Derive a 4-character lowercase hex short discriminator tag from a canonical hex `root_id`.
#[must_use]
pub fn short_tag_for_root_hex(root_hex: &str) -> String {
    let clean = root_hex.trim().to_ascii_lowercase();
    clean.chars().take(4).collect()
}

/// Derive a 4-character lowercase hex short discriminator tag from a canonical 32-byte `root_id`.
#[must_use]
pub fn short_tag_for_root(root_id: &[u8; 32]) -> String {
    hex::encode(&root_id[..2])
}

/// Derive a canonical 1–2 uppercase character avatar initials string from a display name or handle.
///
/// Guarantees a non-empty string (`"?"` fallback) so thin clients never duplicate initials parsing.
#[must_use]
pub fn initials_for_name(display_name: &str, handle: &str) -> String {
    let pick = |raw: &str| -> Option<String> {
        let cleaned = raw.trim().trim_start_matches('@').trim();
        let cleaned = cleaned.strip_suffix(".myc").unwrap_or(cleaned).trim();
        if cleaned.is_empty() {
            return None;
        }
        let words: Vec<&str> = cleaned
            .split(|c: char| c.is_whitespace() || matches!(c, '_' | '-' | '.'))
            .filter(|w| w.chars().any(char::is_alphanumeric))
            .collect();
        if words.len() >= 2 {
            let first = words.first()?.chars().find(|c| c.is_alphanumeric())?;
            let last = words.last()?.chars().find(|c| c.is_alphanumeric())?;
            return Some(format!(
                "{}{}",
                first.to_uppercase(),
                last.to_uppercase()
            ));
        }
        let chars: Vec<char> = cleaned
            .chars()
            .filter(|c| c.is_alphanumeric())
            .take(2)
            .collect();
        if chars.is_empty() {
            None
        } else {
            Some(chars.into_iter().flat_map(char::to_uppercase).collect())
        }
    };
    pick(display_name)
        .or_else(|| pick(handle))
        .unwrap_or_else(|| "?".to_string())
}

fn hsl_to_srgb_u8(hue: f64, sat: f64, lightness: f64) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * lightness - 1.0).abs()) * sat;
    let hp = (hue.rem_euclid(360.0)) / 60.0;
    let x = c * (1.0 - ((hp % 2.0) - 1.0).abs());
    let (r1, g1, b1) = if hp < 1.0 {
        (c, x, 0.0)
    } else if hp < 2.0 {
        (x, c, 0.0)
    } else if hp < 3.0 {
        (0.0, c, x)
    } else if hp < 4.0 {
        (0.0, x, c)
    } else if hp < 5.0 {
        (x, 0.0, c)
    } else {
        (c, 0.0, x)
    };
    let m = lightness - c / 2.0;
    let to_u8 = |v: f64| ((v + m).clamp(0.0, 1.0) * 255.0).round() as u8;
    (to_u8(r1), to_u8(g1), to_u8(b1))
}

fn srgb_channel_to_linear(channel: u8) -> f64 {
    let cs = f64::from(channel) / 255.0;
    if cs <= 0.04045 {
        cs / 12.92
    } else {
        ((cs + 0.055) / 1.055).powf(2.4)
    }
}

fn wcag_relative_luminance(r: u8, g: u8, b: u8) -> f64 {
    0.2126 * srgb_channel_to_linear(r)
        + 0.7152 * srgb_channel_to_linear(g)
        + 0.0722 * srgb_channel_to_linear(b)
}

/// Deterministically derive a continuous WCAG-AA contrast-safe (`>= 4.5:1` against `#FFFFFF`)
/// `#RRGGBB` avatar hex color for a canonical `root_id` (or handle fallback).
#[must_use]
pub fn avatar_color_hex_for_seed(seed: &str) -> String {
    let clean = seed.trim();
    let hash = if clean.is_empty() {
        blake3::hash(b"mycelium-default")
    } else {
        blake3::hash(clean.as_bytes())
    };
    let b = hash.as_bytes();
    let hue = f64::from(u16::from_le_bytes([b[0], b[1]]) % 360);
    let sat = 0.62 + (f64::from(b[2]) / 255.0) * 0.16;
    let mut lightness = if (45.0..=195.0).contains(&hue) {
        0.30 + (f64::from(b[3]) / 255.0) * 0.06
    } else {
        0.38 + (f64::from(b[3]) / 255.0) * 0.08
    };
    let (mut r, mut g, mut b_ch) = hsl_to_srgb_u8(hue, sat, lightness);
    while wcag_relative_luminance(r, g, b_ch) > 0.175 && lightness > 0.0 {
        lightness = (lightness - 0.005).max(0.0);
        (r, g, b_ch) = hsl_to_srgb_u8(hue, sat, lightness);
    }
    format!("#{r:02X}{g:02X}{b_ch:02X}")
}

/// Parse `/mycblob/<hex>/<filename>` or `mycblob://<hex>/<filename>` into `(bao_root, clean_filename)`.
#[must_use]
pub fn parse_media_uri_parts(uri: &str) -> Option<([u8; 32], String)> {
    let rest = uri
        .strip_prefix("/mycblob/")
        .or_else(|| uri.strip_prefix("mycblob://"))?;
    let (hex_part, file_part) = rest.split_once('/')?;
    let bao_root = parse_bao_root_hex(hex_part).ok()?;
    let clean_name = validate_asset_path(file_part).ok()?;
    Some((bao_root, clean_name))
}

/// Encode raw media bytes + MIME into a `data:<mime>;base64,...` URL and detect WebP animation.
#[must_use]
pub fn hydrate_media_data_url_from_bytes(
    bytes: &[u8],
    mime: Option<&str>,
) -> Option<(String, bool)> {
    if bytes.is_empty() {
        return None;
    }
    let clean_mime = mime
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or("image/webp");
    let animated = clean_mime.starts_with("video/")
        || extract_media_webp_metadata(bytes).is_some_and(|m| m.animated);
    let data_url = format!("data:{clean_mime};base64,{}", BASE64_STANDARD.encode(bytes));
    Some((data_url, animated))
}

/// Read an encrypted blob from `MycblobStreamer` and hydrate it into a `data:` URL.
#[must_use]
pub fn hydrate_media_data_url_from_mycblob(
    mycblob: &MycblobStreamer,
    uri: &str,
    fallback_mime: Option<&str>,
) -> Option<(String, bool)> {
    let (bao_root, fname) = parse_media_uri_parts(uri)?;
    let resp = mycblob.serve_range(&bao_root, &fname, None).ok()?;
    let mime = fallback_mime
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(ToString::to_string)
        .or_else(|| mycblob.get_meta(&bao_root).ok().map(|m| m.content_type));
    hydrate_media_data_url_from_bytes(&resp.body, mime.as_deref())
}

/// Decode a `data:<mime>;base64,...` URL into raw bytes and optional MIME string.
#[must_use]
pub fn extract_data_url_bytes(data_url: &str) -> Option<(Vec<u8>, Option<String>)> {
    let rest = data_url.strip_prefix("data:")?;
    let (meta, b64) = rest.split_once(";base64,")?;
    let bytes = BASE64_STANDARD.decode(b64.trim()).ok()?;
    let mime = meta.trim();
    Some((bytes, (!mime.is_empty()).then(|| mime.to_string())))
}

/// Encode a [`FeedPostJson`] into a canonical `myc://post/v1/<base64url>` capsule URI.
pub fn encode_post_capsule_uri(post: &FeedPostJson) -> Result<String, UiError> {
    let capsule = PostLinkCapsule {
        v: 1,
        id: post.id.clone(),
        peer_id: post.peer_id.clone(),
        handle: post.handle.clone(),
        display_name: post
            .display_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| post.handle.clone()),
        ts: post.timestamp_unix_s,
        body: post.body.clone(),
        parent_post_id: post.parent_post_id.clone(),
        root_post_id: post.root_post_id.clone(),
    };
    let mut cbor = Vec::new();
    ciborium::into_writer(&capsule, &mut cbor).map_err(|_| {
        UiError::InvalidIpcRequest("Unable to create post link".into())
    })?;
    if cbor.len() > MAX_POST_LINK_CBOR_BYTES {
        return Err(UiError::InvalidIpcRequest(
            "Post link exceeds 16 KB limit".into(),
        ));
    }
    let compressed = compress_myz9_zeroizing(&cbor, MAX_POST_LINK_CBOR_BYTES)?;
    let token = URL_SAFE_NO_PAD.encode(compressed.as_slice());
    Ok(format!("{POST_CAPSULE_URI_PREFIX}{token}"))
}

/// Decode a canonical `myc://post/v1/<base64url>` capsule URI into [`PostLinkCapsule`].
pub fn decode_post_capsule_uri(uri: &str) -> Result<PostLinkCapsule, UiError> {
    let token = uri
        .trim()
        .strip_prefix(POST_CAPSULE_URI_PREFIX)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            UiError::InvalidIpcRequest(format!(
                "Post link must start with `{POST_CAPSULE_URI_PREFIX}`"
            ))
        })?;
    if token.len() > 32_768 {
        return Err(UiError::InvalidIpcRequest(
            "Post link exceeds maximum size".into(),
        ));
    }
    let compressed = URL_SAFE_NO_PAD.decode(token).map_err(|_| {
        UiError::InvalidIpcRequest("Invalid post link".into())
    })?;
    let raw_cbor = decompress_myz9_zeroizing(&compressed, MAX_POST_LINK_CBOR_BYTES)?;
    let capsule: PostLinkCapsule = ciborium::from_reader(raw_cbor.as_slice())
        .map_err(|_| UiError::InvalidIpcRequest("Invalid post link".into()))?;
    if capsule.v != 1 || capsule.id.trim().is_empty() {
        return Err(UiError::InvalidIpcRequest(
            "Unsupported or invalid post link".into(),
        ));
    }
    Ok(capsule)
}

/// Derive a canonical 32-byte entity ID from a 64-hex string or arbitrary string identifier.
#[must_use]
pub fn derive_entity_id(id: &str) -> [u8; 32] {
    parse_bao_root_hex(id).unwrap_or_else(|_| blake3::derive_key("mycelium-entity-id", id.as_bytes()))
}

#[must_use]
pub fn hydrate_data_url_opt(bytes: Option<&[u8]>, mime: Option<&str>) -> Option<String> {
    bytes
        .and_then(|b| hydrate_media_data_url_from_bytes(b, mime))
        .map(|(u, _)| u)
}

/// Hydrated media tuple: `(kind, filename, uri, data_url, size_bytes, animated)`.
pub type HydratedMediaFields = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<usize>,
    bool,
);

#[must_use]
pub fn hydrate_media_ref(
    mycblob: &MycblobStreamer,
    mref: &MediaRef,
    fallback_stem: &str,
) -> HydratedMediaFields {
    let kind = media_kind_from_mime(&mref.mime).to_string();
    let ext = mref.mime.split('/').nth(1).unwrap_or("bin");
    let fname = mref
        .filename
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{fallback_stem}.{ext}"));
    if let Ok(Some((mime, bytes, bao_root))) = mycblob.get_cas_blob(&mref.cid.0) {
        let uri = format!("/mycblob/{}/{fname}", hex::encode(bao_root));
        let (data_url, anim_from_bytes) = hydrate_media_data_url_from_bytes(&bytes, Some(&mime))
            .map_or((None, false), |(u, a)| (Some(u), a));
        return (
            Some(kind),
            Some(fname),
            Some(uri),
            data_url,
            Some(bytes.len()),
            mref.animated || anim_from_bytes,
        );
    }
    (Some(kind), Some(fname), None, None, None, mref.animated)
}

#[must_use]
pub fn hydrate_cas_data_url(mycblob: &MycblobStreamer, mref: Option<&MediaRef>) -> Option<String> {
    let m = mref?;
    let (mime, bytes, _) = mycblob.get_cas_blob(&m.cid.0).ok()??;
    hydrate_data_url_opt(Some(&bytes), Some(&mime))
}

/// Parse and validate an optional `"emoji"` field from an IPC JSON payload (defaults to `"❤️"` when absent).
pub fn parse_reaction_emoji(payload: &Value) -> Result<String, UiError> {
    match payload.get("emoji").and_then(Value::as_str) {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
                return Err(UiError::InvalidIpcRequest("Invalid reaction emoji".into()));
            }
            Ok(trimmed.to_string())
        }
        None => {
            if payload.get("emoji").is_some() {
                Err(UiError::InvalidIpcRequest("Invalid reaction emoji".into()))
            } else {
                Ok("❤️".to_string())
            }
        }
    }
}

/// Project `(counts, my_reactions, like_count, repost_count)` from a per-emoji reactor set map.
#[must_use]
pub fn compute_reaction_summary(
    emoji_map: &BTreeMap<String, BTreeSet<String>>,
    local_peer_hex: &str,
) -> (BTreeMap<String, usize>, Vec<String>, usize, usize) {
    let mut counts = BTreeMap::new();
    let mut my_reactions = Vec::new();
    let mut like_reactors: HashSet<&str> = HashSet::new();
    let mut repost_count = 0usize;

    for (emoji, set) in emoji_map {
        if set.is_empty() {
            continue;
        }
        counts.insert(emoji.clone(), set.len());
        if set.contains(local_peer_hex) {
            my_reactions.push(emoji.clone());
        }
        if emoji == "❤️" || emoji == "❤" {
            for r in set {
                like_reactors.insert(r.as_str());
            }
        }
        if emoji == "🔁" {
            repost_count = set.len();
        }
    }

    (counts, my_reactions, like_reactors.len(), repost_count)
}

/// Serialize a hydrated [`FeedPostJson`] with canonical PostCard fields.
#[must_use]
pub fn project_post_card_json(
    post: &FeedPostJson,
    is_author_online: bool,
    is_friend_and_followed: bool,
    now_s: u64,
) -> Value {
    let is_liked_by_me = post
        .my_reactions
        .iter()
        .any(|r| r == "❤️" || r == "❤");
    let is_reposted_by_me = post.my_reactions.iter().any(|r| r == "🔁");
    let is_top_level = post.parent_post_id.is_none();
    let is_group_post = post.group_id.is_some();
    let show_in_following = !post.is_local
        && (post.is_from_me || post.is_following_author || is_friend_and_followed || is_group_post);
    let show_in_friends = !post.is_local && (post.is_from_me || post.is_friend || is_group_post);
    let rel = format_relative_timestamp(post.timestamp_unix_s, now_s.max(post.timestamp_unix_s));
    let mut val = serde_json::to_value(post).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        let author_display = post
            .author_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| post.display_name.clone().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| post.handle.clone());
        let initials = initials_for_name(&author_display, &post.handle);
        obj.insert("authorName".into(), json!(author_display));
        obj.insert("authorDisplayName".into(), json!(author_display));
        obj.insert("authorHandle".into(), json!(post.handle.clone()));
        let author_root_seed = post
            .pseudonym_principal_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| post.root_id.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or(&post.peer_id);
        obj.insert("rootId".into(), json!(author_root_seed));
        obj.insert("authorRootId".into(), json!(author_root_seed));
        obj.insert(
            "avatarColorHex".into(),
            json!(avatar_color_hex_for_seed(author_root_seed)),
        );
        obj.insert("initials".into(), json!(initials));
        let short_tag = if post.short_tag.trim().is_empty() {
            short_tag_for_root_hex(author_root_seed)
        } else {
            post.short_tag.clone()
        };
        obj.insert("shortTag".into(), json!(short_tag));
        obj.insert("isAuthorOnline".into(), json!(is_author_online));
        obj.insert("timestamp".into(), json!(rel));
        obj.insert("relativeTime".into(), json!(rel));
        obj.insert("createdAtUnixS".into(), json!(post.timestamp_unix_s));
        obj.insert("isLikedByMe".into(), json!(is_liked_by_me));
        obj.insert("isRepostedByMe".into(), json!(is_reposted_by_me));
        obj.insert("isTopLevel".into(), json!(is_top_level));
        let reposted_by_peer_id = post.reposted_by_peer_id.clone().or_else(|| {
            (post.is_pure_repost && !post.peer_id.trim().is_empty())
                .then(|| post.peer_id.clone())
        });
        obj.insert("repostedByPeerId".into(), json!(reposted_by_peer_id));
        obj.insert("targetWallPeerId".into(), json!(post.target_wall_peer_id.clone()));
        obj.insert("targetWallHandle".into(), json!(post.target_wall_handle.clone()));
        obj.insert("showInForYou".into(), json!(!post.is_local));
        obj.insert("showInFollowing".into(), json!(show_in_following));
        obj.insert("showInFriends".into(), json!(show_in_friends));
        obj.insert("groupId".into(), json!(post.group_id));
        obj.insert("groupTitle".into(), json!(post.group_title));
        obj.insert("isLocal".into(), json!(post.is_local));
        obj.insert("isPseudonymous".into(), json!(post.is_pseudonymous));
        obj.insert("pseudonymPrincipalId".into(), json!(post.pseudonym_principal_id));
        let is_deleted = post.is_deleted || post.deleted_at_ms > 0;
        obj.insert("isDeleted".into(), json!(is_deleted));
        obj.insert("deletedAtMs".into(), json!(post.deleted_at_ms));
        obj.insert("canDelete".into(), json!(post.can_delete && !is_deleted));
        obj.insert("canReact".into(), json!(!is_deleted));
        if is_deleted {
            obj.insert("body".into(), json!(""));
            obj.insert("bodySpans".into(), json!([]));
            obj.insert("mentions".into(), json!([]));
            obj.insert("mediaUrl".into(), Value::Null);
            obj.insert("mediaUri".into(), Value::Null);
            obj.insert("mediaDataUrl".into(), Value::Null);
            obj.insert("mediaMime".into(), Value::Null);
            obj.insert("mediaKind".into(), Value::Null);
            obj.insert("mediaFilename".into(), Value::Null);
            obj.insert("mediaSizeBytes".into(), Value::Null);
            obj.insert("quotedPost".into(), Value::Null);
            obj.insert("reactions".into(), json!({}));
            obj.insert("myReactions".into(), json!([]));
            obj.insert("likeCount".into(), json!(0));
            obj.insert("repostCount".into(), json!(0));
            obj.insert("isEdited".into(), json!(false));
            obj.insert("editedAtMs".into(), json!(0));
            obj.insert("canEdit".into(), json!(false));
        } else {
            let derived_kind = post.media_kind.clone().or_else(|| {
                post.media_mime
                    .as_deref()
                    .or(post.media_uri.as_deref())
                    .map(|_| {
                        infer_media_kind_from_metadata(
                            post.media_mime.as_deref(),
                            post.media_filename.as_deref(),
                        )
                        .to_string()
                    })
            });
            obj.insert("bodySpans".into(), json!(post.body_spans));
            obj.insert("mentions".into(), json!(post.mentions));
            if let Some(ref qp) = post.quoted_post {
                if let Some(qp_obj) = obj.get_mut("quotedPost").and_then(Value::as_object_mut) {
                    let qp_root = if qp.root_id.trim().is_empty() {
                        qp.peer_id.as_str()
                    } else {
                        qp.root_id.as_str()
                    };
                    let qp_tag = if qp.short_tag.trim().is_empty() {
                        short_tag_for_root_hex(qp_root)
                    } else {
                        qp.short_tag.clone()
                    };
                    qp_obj.insert("rootId".into(), json!(qp_root));
                    qp_obj.insert("shortTag".into(), json!(qp_tag));
                    qp_obj.insert("avatarColorHex".into(), json!(avatar_color_hex_for_seed(qp_root)));
                    qp_obj.insert("initials".into(), json!(initials_for_name(&qp.display_name, &qp.handle)));
                    let qp_rel = format_relative_timestamp(qp.timestamp_unix_s, now_s.max(qp.timestamp_unix_s));
                    qp_obj.insert("timestamp".into(), json!(qp_rel));
                    qp_obj.insert("relativeTime".into(), json!(qp_rel));
                    qp_obj.insert("bodySpans".into(), json!(qp.body_spans));
                    qp_obj.insert("mentions".into(), json!(qp.mentions));
                }
            }
            if let Some(comments_arr) = obj.get_mut("comments").and_then(Value::as_array_mut) {
                for (idx, c_val) in comments_arr.iter_mut().enumerate() {
                    if let (Some(c_src), Some(c_obj)) = (post.comments.get(idx), c_val.as_object_mut()) {
                        let c_root = if !c_src.root_id.trim().is_empty() {
                            c_src.root_id.as_str()
                        } else if !c_src.author_root_id.trim().is_empty() {
                            c_src.author_root_id.as_str()
                        } else {
                            c_src.author_peer_id.as_str()
                        };
                        let c_tag = if c_src.short_tag.trim().is_empty() {
                            short_tag_for_root_hex(c_root)
                        } else {
                            c_src.short_tag.clone()
                        };
                        let c_display = c_src
                            .display_name
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .or_else(|| {
                                c_src
                                    .author_display_name
                                    .as_deref()
                                    .filter(|s| !s.trim().is_empty())
                            })
                            .unwrap_or(&c_src.author_handle);
                        let c_rel = format_relative_timestamp(c_src.timestamp_unix_s, now_s.max(c_src.timestamp_unix_s));
                        c_obj.insert("rootId".into(), json!(c_root));
                        c_obj.insert("authorRootId".into(), json!(c_root));
                        c_obj.insert("shortTag".into(), json!(c_tag));
                        c_obj.insert("avatarColorHex".into(), json!(avatar_color_hex_for_seed(c_root)));
                        c_obj.insert("initials".into(), json!(initials_for_name(c_display, &c_src.author_handle)));
                        c_obj.insert("timestamp".into(), json!(c_rel));
                        c_obj.insert("relativeTime".into(), json!(c_rel));
                    }
                }
            }
            obj.insert("mediaKind".into(), json!(derived_kind));
            obj.insert("mediaFilename".into(), json!(post.media_filename.clone()));
            obj.insert("mediaSizeBytes".into(), json!(post.media_size_bytes));
            obj.insert("isEdited".into(), json!(post.is_edited || post.edited_at_ms > 0));
            obj.insert("editedAtMs".into(), json!(post.edited_at_ms));
            obj.insert("canEdit".into(), json!(post.can_edit));
        }
    }
    val
}

/// Serialize a hydrated [`FeedPostJson`] with `authorDisplayName` and `authorHandle` SSE fields.
#[must_use]
pub fn build_feed_post_event_value(post: &FeedPostJson) -> Value {
    project_post_card_json(post, post.is_from_me, post.is_following_author, post.timestamp_unix_s)
}

/// Parsed `sharedPost` JSON payload from an IPC request (before CAS persistence into `QuoteRef`).
#[derive(Clone, Debug)]
pub struct ParsedSharedPost {
    pub id: String,
    pub author_root_id: [u8; 32],
    pub body: String,
    pub timestamp_unix_s: u64,
    pub media_bytes: Option<Vec<u8>>,
    pub media_mime: Option<String>,
    pub animated: bool,
}

/// Parse a `sharedPost` JSON object from an IPC payload into a [`ParsedSharedPost`].
#[must_use]
pub fn parse_shared_post_input(obj: &Value) -> ParsedSharedPost {
    let str_field = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let id = str_field("id");
    let peer_id = str_field("peerId");
    let root_hex = obj
        .get("rootId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&peer_id);
    let author_root_id = parse_bao_root_hex(root_hex).unwrap_or([0u8; 32]);
    let body = str_field("body");
    let timestamp_unix_s = obj
        .get("timestampUnixS")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let media_data_url = obj
        .get("mediaDataUrl")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let media_mime = obj
        .get("mediaMime")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let animated = obj.get("animated").and_then(Value::as_bool).unwrap_or(false);
    let (media_bytes, parsed_mime) = media_data_url
        .as_deref()
        .and_then(extract_data_url_bytes)
        .filter(|(b, _)| b.len() <= MAX_QUOTED_POST_MEDIA_BYTES)
        .map_or((None, None), |(b, m)| (Some(b), m));
    ParsedSharedPost {
        id,
        author_root_id,
        body,
        timestamp_unix_s,
        media_bytes,
        media_mime: media_mime.or(parsed_mime),
        animated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_post_capsule_roundtrips_and_rejects_legacy_scheme() {
        let post = FeedPostJson {
            id: "post-1".into(),
            peer_id: "aa".repeat(32),
            root_id: Some("aa".repeat(32)),
            handle: "@alice.myc".into(),
            display_name: Some("Alice".into()),
            ring: "RING_FRIENDS".into(),
            timestamp: "now".into(),
            timestamp_unix_s: 1_750_000_000,
            body: "Hello canonical post!".into(),
            trigrams: "hello canonical post!".into(),
            foaf_banner: None,
            aura: json!({}),
            voucher: None,
            media_uri: None,
            media_mime: None,
            media_kind: None,
            media_filename: None,
            media_size_bytes: None,
            scrubbed_exif_count: 0,
            reactions: BTreeMap::new(),
            media_data_url: None,
            animated: false,
            my_reactions: Vec::new(),
            like_count: 0,
            repost_count: 0,
            reply_count: 0,
            comments: Vec::new(),
            repost_of_id: None,
            is_pure_repost: false,
            reposted_by_peer_id: None,
            reposted_by_handle: None,
            reposted_by_display_name: None,
            quoted_post: None,
            target_wall_peer_id: None,
            target_wall_handle: None,
            target_wall_display_name: None,
            avatar_data_url: None,
            avatar_color_hex: avatar_color_hex_for_seed(&"aa".repeat(32)),
            short_tag: short_tag_for_root_hex(&"aa".repeat(32)),
            is_public: false,
            is_friend: true,
            is_following_author: false,
            parent_post_id: Some("post-root-0".into()),
            root_post_id: Some("post-root-0".into()),
            timestamp_ms: 1_750_000_000_000,
            hlc_logical: 1,
            is_from_me: true,
            edited_at_ms: 0,
            is_edited: false,
            can_edit: true,
            deleted_at_ms: 0,
            is_deleted: false,
            can_delete: true,
            body_spans: Vec::new(),
            mentions: Vec::new(),
            group_id: None,
            group_title: None,
            is_local: false,
            is_pseudonymous: false,
            pseudonym_principal_id: None,
            author_name: None,
        };
        let uri = encode_post_capsule_uri(&post).expect("encode");
        assert!(uri.starts_with("myc://post/v1/"));
        let decoded = decode_post_capsule_uri(&uri).expect("decode");
        assert_eq!(decoded.id, "post-1");
        assert_eq!(decoded.body, "Hello canonical post!");
        assert_eq!(decoded.parent_post_id.as_deref(), Some("post-root-0"));
        assert_eq!(decoded.root_post_id.as_deref(), Some("post-root-0"));

        let legacy = uri.replacen("myc://post/v1/", "myc://legacy/v1/", 1);
        assert!(decode_post_capsule_uri(&legacy).is_err());
    }

    #[test]
    fn project_post_card_emits_reposter_and_target_wall_identities() {
        let mut repost = FeedPostJson {
            id: "post-repost".into(),
            peer_id: "bb".repeat(32),
            root_id: Some("bb".repeat(32)),
            handle: "@bob.myc".into(),
            display_name: Some("Bob".into()),
            ring: "RING_FRIENDS".into(),
            timestamp: "now".into(),
            timestamp_unix_s: 1_750_000_000,
            body: String::new(),
            trigrams: String::new(),
            foaf_banner: None,
            aura: json!({}),
            voucher: None,
            media_uri: None,
            media_mime: None,
            media_kind: None,
            media_filename: None,
            media_size_bytes: None,
            scrubbed_exif_count: 0,
            reactions: BTreeMap::new(),
            media_data_url: None,
            animated: false,
            my_reactions: Vec::new(),
            like_count: 0,
            repost_count: 0,
            reply_count: 0,
            comments: Vec::new(),
            repost_of_id: Some("post-orig".into()),
            is_pure_repost: true,
            reposted_by_peer_id: None,
            reposted_by_handle: Some("@bob.myc".into()),
            reposted_by_display_name: Some("Bob".into()),
            quoted_post: None,
            target_wall_peer_id: Some("cc".repeat(32)),
            target_wall_handle: Some("@carol.myc".into()),
            target_wall_display_name: Some("Carol".into()),
            avatar_data_url: None,
            avatar_color_hex: avatar_color_hex_for_seed(&"bb".repeat(32)),
            short_tag: short_tag_for_root_hex(&"bb".repeat(32)),
            is_public: false,
            is_friend: true,
            is_following_author: true,
            parent_post_id: None,
            root_post_id: None,
            timestamp_ms: 1_750_000_000_000,
            hlc_logical: 0,
            is_from_me: false,
            edited_at_ms: 0,
            is_edited: false,
            can_edit: false,
            deleted_at_ms: 0,
            is_deleted: false,
            can_delete: false,
            body_spans: Vec::new(),
            mentions: Vec::new(),
            group_id: None,
            group_title: None,
            is_local: false,
            is_pseudonymous: false,
            pseudonym_principal_id: None,
            author_name: None,
        };
        let card = project_post_card_json(&repost, true, true, 1_750_000_010);
        assert_eq!(card["repostedByPeerId"], json!("bb".repeat(32)));
        assert_eq!(card["targetWallPeerId"], json!("cc".repeat(32)));
        assert_eq!(card["targetWallHandle"], json!("@carol.myc"));
        assert_eq!(card["bodySpans"], json!([]));
        assert_eq!(card["mentions"], json!([]));

        repost.reposted_by_peer_id = Some("dd".repeat(32));
        let card2 = project_post_card_json(&repost, true, true, 1_750_000_010);
        assert_eq!(card2["repostedByPeerId"], json!("dd".repeat(32)));
    }

    #[test]
    fn derive_wall_id_is_deterministic_128bit_and_domain_separated() {
        let author = [0x11u8; 32];
        let target = [0x22u8; 32];
        let nonce = [0x33u8; 16];
        let id1 = derive_wall_id(&author, &target, 1_750_000_000_000, 7, &nonce);
        let id2 = derive_wall_id(&author, &target, 1_750_000_000_000, 7, &nonce);
        let id_diff_target = derive_wall_id(&author, &[0x23u8; 32], 1_750_000_000_000, 7, &nonce);
        let id_diff_nonce = derive_wall_id(&author, &target, 1_750_000_000_000, 7, &[0x34u8; 16]);
        assert_eq!(id1, id2);
        assert!(id1.starts_with("wall-"));
        assert_eq!(id1.len(), "wall-".len() + 32);
        assert_ne!(id1, id_diff_target);
        assert_ne!(id1, id_diff_nonce);
    }

    #[test]
    fn extract_mention_handle_tokens_handles_boundaries_punctuation_dedupe_and_cap() {
        assert_eq!(
            extract_mention_handle_tokens("👋🎉 Hey @melissawhite.myc, @Bob. and @MELISSAWHITE!"),
            vec!["melissawhite".to_string(), "bob".to_string()]
        );
        assert!(extract_mention_handle_tokens("contact user@example.com not a tag").is_empty());
        assert_eq!(
            extract_mention_handle_tokens("Hi @melissawhite."),
            vec!["melissawhite".to_string()]
        );

        let mut many = String::new();
        for i in 0..24 {
            many.push_str(&format!("@peer{i} "));
        }
        let extracted = extract_mention_handle_tokens(&many);
        assert_eq!(extracted.len(), MAX_MENTIONS_PER_ARTIFACT);
        assert_eq!(extracted[0], "peer0");
        assert_eq!(extracted[MAX_MENTIONS_PER_ARTIFACT - 1], format!("peer{}", MAX_MENTIONS_PER_ARTIFACT - 1));
    }

    #[test]
    fn project_body_spans_handles_emoji_emails_pinned_renames_and_revoked_roots() {
        let root_melissa = [0xAAu8; 32];
        let peer_melissa = "bb".repeat(32);

        // 1. Emoji before mention + trailing punctuation stays plain text
        let (spans, mentions) = project_body_spans("👋🎉 Hey @melissawhite!", &[], |_root, token| {
            (token == "melissawhite").then(|| ResolvedMentionTarget {
                root_id: root_melissa,
                peer_id: peer_melissa.clone(),
                handle: "@melissawhite".into(),
                display_name: "Melissa White".into(),
                is_revoked: false,
            })
        });
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[0].kind, "text");
        assert_eq!(spans[0].text, "👋🎉 Hey ");
        assert_eq!(spans[1].kind, "mention");
        assert_eq!(spans[1].text, "@melissawhite");
        assert_eq!(spans[1].target_peer_id.as_deref(), Some(peer_melissa.as_str()));
        assert_eq!(spans[1].target_root_id.as_deref(), Some(hex::encode(root_melissa).as_str()));
        assert_eq!(spans[2].kind, "text");
        assert_eq!(spans[2].text, "!");
        assert_eq!(mentions.len(), 1);
        assert_eq!(mentions[0].handle, "@melissawhite");

        // 2. Email exclusion -> 1 plain text span, 0 mentions
        let (email_spans, email_mentions) =
            project_body_spans("contact user@example.com not a tag", &[], |_, _| {
                panic!("email must not invoke resolver")
            });
        assert_eq!(email_spans.len(), 1);
        assert_eq!(email_spans[0].kind, "text");
        assert_eq!(email_spans[0].text, "contact user@example.com not a tag");
        assert!(email_mentions.is_empty());

        // 3. Pinned root_id handle rename reflects new handle linked to root_X
        let root_x = [0xCCu8; 32];
        let peer_x = "dd".repeat(32);
        let wire_mentions = vec![MentionRef {
            start_char: 12,
            end_char: 22,
            target_root: root_x,
        }];
        let (renamed_spans, renamed_mentions) =
            project_body_spans("Shoutout to @oldhandle.", &wire_mentions, |root_opt, _tok| {
                (root_opt == Some(&root_x)).then(|| ResolvedMentionTarget {
                    root_id: root_x,
                    peer_id: peer_x.clone(),
                    handle: "@newhandle".into(),
                    display_name: "New Name".into(),
                    is_revoked: false,
                })
            });
        assert_eq!(renamed_spans.len(), 3);
        assert_eq!(renamed_spans[0].text, "Shoutout to ");
        assert_eq!(renamed_spans[1].kind, "mention");
        assert_eq!(renamed_spans[1].text, "@newhandle");
        assert_eq!(renamed_spans[1].handle.as_deref(), Some("@newhandle"));
        assert_eq!(renamed_spans[1].target_root_id.as_deref(), Some(hex::encode(root_x).as_str()));
        assert_eq!(renamed_spans[2].text, ".");
        assert_eq!(renamed_mentions.len(), 1);
        assert_eq!(renamed_mentions[0].root_id, hex::encode(root_x));
        assert_eq!(renamed_mentions[0].handle, "@newhandle");

        // 4. Revoked root suppression -> plain text, 0 mentions
        let rev_wire = vec![MentionRef {
            start_char: 3,
            end_char: 13,
            target_root: root_x,
        }];
        let (rev_spans, rev_mentions) =
            project_body_spans("Hi @oldhandle!", &rev_wire, |root_opt, _| {
                (root_opt == Some(&root_x)).then(|| ResolvedMentionTarget {
                    root_id: root_x,
                    peer_id: peer_x.clone(),
                    handle: "@newhandle".into(),
                    display_name: "Revoked Peer".into(),
                    is_revoked: true,
                })
            });
        assert_eq!(rev_spans.len(), 1);
        assert_eq!(rev_spans[0].kind, "text");
        assert_eq!(rev_spans[0].text, "Hi @oldhandle!");
        assert!(rev_mentions.is_empty());

        // 5. Stranger pinned in MentionRef (not in local peer cache) still links to pinned identity
        let stranger_wire = vec![MentionRef {
            start_char: 3,
            end_char: 13,
            target_root: root_x,
        }];
        let (stranger_spans, stranger_mentions) =
            project_body_spans("cc @oldhandle", &stranger_wire, |_, _| None);
        assert_eq!(stranger_spans.len(), 2);
        assert_eq!(stranger_spans[1].kind, "mention");
        assert_eq!(stranger_spans[1].text, "@oldhandle");
        assert_eq!(stranger_spans[1].target_root_id.as_deref(), Some(hex::encode(root_x).as_str()));
        assert_eq!(stranger_spans[1].target_peer_id.as_deref(), Some(hex::encode(root_x).as_str()));
        assert_eq!(stranger_mentions.len(), 1);
    }

    #[test]
    fn avatar_color_hex_meets_wcag_aa_across_all_hues_and_200_seeds() {
        let parse_hex_rgb = |hex_str: &str| -> (u8, u8, u8) {
            assert_eq!(hex_str.len(), 7);
            assert!(hex_str.starts_with('#'));
            let r = u8::from_str_radix(&hex_str[1..3], 16).unwrap();
            let g = u8::from_str_radix(&hex_str[3..5], 16).unwrap();
            let b = u8::from_str_radix(&hex_str[5..7], 16).unwrap();
            (r, g, b)
        };
        let contrast_vs_white = |r: u8, g: u8, b: u8| -> f64 {
            let y = wcag_relative_luminance(r, g, b);
            1.05 / (y + 0.05)
        };

        // 1. Check 200 distinct seeds for >= 4.5 WCAG AA contrast and >= 170 distinct colors
        let mut distinct = HashSet::new();
        for i in 0..200u32 {
            let seed = hex::encode(blake3::hash(format!("user-root-{i}").as_bytes()).as_bytes());
            let hex_color = avatar_color_hex_for_seed(&seed);
            let (r, g, b) = parse_hex_rgb(&hex_color);
            let ratio = contrast_vs_white(r, g, b);
            assert!(
                ratio >= 4.5,
                "seed {i} color {hex_color} has WCAG contrast {ratio:.3} < 4.5"
            );
            distinct.insert(hex_color);
        }
        assert!(
            distinct.len() >= 170,
            "expected >= 170 distinct colors across 200 seeds, got {}",
            distinct.len()
        );

        // 2. Exhaustively check all 360 hues with maximum saturation & lightness bounds
        for hue in 0..360u16 {
            let h = f64::from(hue);
            let sat = 0.78;
            let mut l = if (45.0..=195.0).contains(&h) { 0.36 } else { 0.46 };
            let (mut r, mut g, mut b) = hsl_to_srgb_u8(h, sat, l);
            while wcag_relative_luminance(r, g, b) > 0.175 && l > 0.0 {
                l = (l - 0.005).max(0.0);
                (r, g, b) = hsl_to_srgb_u8(h, sat, l);
            }
            let ratio = contrast_vs_white(r, g, b);
            assert!(
                ratio >= 4.5,
                "hue {hue} color #{r:02X}{g:02X}{b:02X} has WCAG contrast {ratio:.3} < 4.5"
            );
        }

        // 3. Empty seed fallback still deterministic and contrast-safe
        let empty_c = avatar_color_hex_for_seed("   ");
        let (er, eg, eb) = parse_hex_rgb(&empty_c);
        assert!(contrast_vs_white(er, eg, eb) >= 4.5);
    }
}
