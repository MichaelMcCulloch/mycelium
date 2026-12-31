// SPDX-License-Identifier: AGPL-3.0-or-later
//! Social Graph Bounded Context (`Friendship` ⊥ `Followship`).
//!
//! Holds friend records (`PeerRuntimeRecord`, `LivePeerRecord`), independent public followship
//! records (`FollowedAuthorJson`), handle normalization, profile image scrubbing, and peer card
//! projection helpers.

use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_caps::{CapChainProof, GrantHash, PeerRootId};
use mycelium_crypto::PeerId;
use mycelium_data::{
    PROHIBITED_AUDIO_ERR_MSG, SymbiosomeLedger, is_prohibited_audio_media, scrub_media_metadata,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::aura::{
    AttestationTier, MBML_GOOD_RATIO_Q16, PeerStanding, classify_symbiosis_aura,
};
use crate::constellation::MAX_PROFILE_IMAGE_BYTES;
use crate::domain::conversations::{
    avatar_color_hex_for_seed, short_tag_for_root, short_tag_for_root_hex,
};
use crate::domain::posts::{WallPostJson, initials_for_name};
use crate::error::UiError;

/// Tracked peer record inside `SovereignUiRuntime`.
#[derive(Clone, Debug)]
pub struct PeerRuntimeRecord {
    /// UI peer identifier.
    pub id: String,
    /// Social handle.
    pub handle: String,
    /// Display name.
    pub display_name: String,
    /// Short bio/tagline.
    pub tagline: String,
    /// Device-AS `PeerId`.
    pub peer_id: PeerId,
    /// Sovereign `PeerRootId`.
    pub root_id: PeerRootId,
    /// Suite `0x03` verifying key.
    pub suite03_vk: Vec<u8>,
    /// Suite `0x03` signing key.
    pub suite03_sk: Vec<u8>,
    /// BGP tier summary label.
    pub bgp_tier: String,
    /// Flap damper penalty seconds formatted.
    pub flap_penalty_secs: String,
    /// Hardware/mesh/software attestation tier.
    pub attestation: AttestationTier,
    /// Capability chain validity flag (flipped to `false` by `CapRevoke`).
    pub capchain_valid: bool,
    /// Whether this peer's feed is currently followed (`false` mutes feed without breaking friendship).
    pub following: bool,
    /// Capability grant hash for this peer.
    pub grant_hash: GrantHash,
    /// Capability proof chain.
    pub cap_proof: CapChainProof,
    /// Hop depth (`1` direct, `2` FoAF).
    pub hop_depth: u8,
    /// Optional 2-hop voucher handle.
    pub voucher_handle: Option<String>,
    /// Human-readable CapChain delegation path.
    pub capchain_path: String,
    /// Bio prose.
    pub bio: String,
    /// Verified `data:<mime>;base64,...` scrubbed profile avatar URL.
    pub avatar_data_url: Option<String>,
    /// Verified `data:<mime>;base64,...` scrubbed profile cover banner URL.
    pub banner_data_url: Option<String>,
}

/// Live paired 1-hop friend metadata projected for UI cards.
#[derive(Clone, Debug)]
pub struct LivePeerRecord {
    pub peer_id: PeerId,
    pub root_id: PeerRootId,
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub avatar_bytes: Option<Vec<u8>>,
    pub avatar_mime: Option<String>,
    pub avatar_data_url: Option<String>,
    pub banner_bytes: Option<Vec<u8>>,
    pub banner_mime: Option<String>,
    pub banner_data_url: Option<String>,
    pub udp_addr: String,
    pub grant_hash: GrantHash,
    pub revoked: bool,
    pub following: bool,
    pub wall_posts: Vec<WallPostJson>,
    pub known_profile_revision: u64,
    pub last_consensus_hello_req_at: Option<Instant>,
}

/// Public waveguide author followed independently of 1-hop Friendship.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FollowedAuthorJson {
    pub root_id: String,
    pub peer_id: String,
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub avatar_data_url: Option<String>,
}

/// Structured mutual-friend identity DTO emitted on peer profiles for clickable profile navigation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutualFriendDto {
    pub peer_id: String,
    pub handle: String,
    pub display_name: String,
    pub avatar_data_url: Option<String>,
    pub avatar_color_hex: String,
    #[serde(default)]
    pub initials: String,
    #[serde(default)]
    pub short_tag: String,
}

/// Normalize a social handle into canonical lowercase `@handle.myc` form (default `@local-node.myc`).
#[must_use]
pub fn normalize_social_handle(raw: &str) -> String {
    crate::identity_text::format_canonical_handle(raw, Some("@local-node.myc"))
}

/// Check whether a scrubbed profile image MIME type is supported.
#[must_use]
pub fn is_allowed_profile_image_mime(mime: &str) -> bool {
    matches!(mime, "image/jpeg" | "image/png" | "image/webp")
}

/// Scrub metadata and encode a profile avatar/banner into a verified `data:` URL.
pub fn scrub_and_encode_profile_image(
    raw_bytes: &[u8],
) -> Result<(Vec<u8>, String, String, usize), UiError> {
    if raw_bytes.is_empty() {
        return Err(UiError::InvalidIpcRequest(
            "profile image payload must not be empty".into(),
        ));
    }
    if is_prohibited_audio_media(raw_bytes, None) {
        return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into()));
    }
    if raw_bytes.len() > MAX_PROFILE_IMAGE_BYTES {
        return Err(UiError::InvalidIpcRequest(format!(
            "profile image {} bytes exceeds {} byte limit",
            raw_bytes.len(),
            MAX_PROFILE_IMAGE_BYTES
        )));
    }
    let scrubbed = scrub_media_metadata(raw_bytes)?;
    if !is_allowed_profile_image_mime(&scrubbed.detected_mime) {
        return Err(UiError::InvalidIpcRequest(format!(
            "unsupported profile image MIME `{}`; only image/jpeg, image/png, image/webp allowed",
            scrubbed.detected_mime
        )));
    }
    if scrubbed.clean_bytes.len() > MAX_PROFILE_IMAGE_BYTES {
        return Err(UiError::InvalidIpcRequest(format!(
            "scrubbed profile image {} bytes exceeds {} byte limit",
            scrubbed.clean_bytes.len(),
            MAX_PROFILE_IMAGE_BYTES
        )));
    }
    let data_url = format!(
        "data:{};base64,{}",
        scrubbed.detected_mime,
        BASE64_STANDARD.encode(&scrubbed.clean_bytes)
    );
    Ok((
        scrubbed.clean_bytes,
        scrubbed.detected_mime,
        data_url,
        scrubbed.stripped_segments,
    ))
}

/// Compute a peer's bilateral MBML exchange ratio in `Q16.16`.
#[must_use]
pub fn compute_peer_mbml_ratio_q16(ledger: &SymbiosomeLedger, peer_id: &PeerId) -> u32 {
    let bal = ledger.balance(peer_id);
    let ratio =
        mycelium_data::exchange_ratio_q16(bal.credit_remote_to_local, bal.credit_local_to_remote, 1);
    ratio.min(u32::MAX as u64) as u32
}

/// Project a [`LivePeerRecord`] into the canonical `PeerCard` JSON entry
/// used for both `peers` and `connectedPeers`.
#[must_use]
pub fn project_live_peer_json(
    lp: &LivePeerRecord,
    ledger: &SymbiosomeLedger,
    is_online: bool,
    is_muted: bool,
    is_following_author: bool,
) -> Value {
    let pid_hex = hex::encode(lp.peer_id.0);
    let rid_hex = hex::encode(lp.root_id);
    let short_tag = short_tag_for_root(&lp.root_id);
    let avatar_color_hex = avatar_color_hex_for_seed(&rid_hex);
    let initials = initials_for_name(&lp.display_name, &lp.handle);
    let ratio_q16 = compute_peer_mbml_ratio_q16(ledger, &PeerId(lp.root_id));
    let ratio_f64 = (ratio_q16 as f64) / 65536.0;
    let aura = classify_symbiosis_aura(
        AttestationTier::HardwareBacked,
        PeerStanding::Good,
        ratio_q16.max(MBML_GOOD_RATIO_Q16),
        true,
        1,
        None,
    );
    let wall_dtos: Vec<WallPostJson> = lp
        .wall_posts
        .iter()
        .filter(|w| !w.is_deleted && w.deleted_at_ms == 0)
        .map(|w| {
            let mut dto = w.clone();
            dto.edit_sig = None;
            dto.delete_sig = None;
            dto.is_edited = dto.is_edited || dto.edited_at_ms > 0;
            if dto.avatar_color_hex.is_empty() {
                let seed = dto.author_root_id.as_deref().unwrap_or(&dto.author_peer_id);
                dto.avatar_color_hex = avatar_color_hex_for_seed(seed);
            }
            if dto.initials.is_empty() {
                let display = dto
                    .author_display_name
                    .as_deref()
                    .unwrap_or(&dto.author_handle);
                dto.initials = initials_for_name(display, &dto.author_handle);
            }
            if dto.short_tag.is_empty() {
                let seed = dto.author_root_id.as_deref().unwrap_or(&dto.author_peer_id);
                dto.short_tag = short_tag_for_root_hex(seed);
            }
            if dto.author_short_tag.is_empty() {
                dto.author_short_tag = dto.short_tag.clone();
            }
            if dto.created_at_unix_s == 0 {
                dto.created_at_unix_s = dto.timestamp_unix_s;
            }
            if dto.relative_time.is_empty() && !dto.timestamp.is_empty() {
                dto.relative_time = dto.timestamp.clone();
            } else if dto.timestamp.is_empty() && !dto.relative_time.is_empty() {
                dto.timestamp = dto.relative_time.clone();
            }
            dto
        })
        .collect();
    let eff_following = lp.following || is_following_author;
    let canonical_handle = crate::identity_text::format_canonical_handle(&lp.handle, None);
    json!({
        "id": pid_hex,
        "peerId": pid_hex,
        "rootId": rid_hex,
        "shortTag": short_tag,
        "handle": lp.handle,
        "canonicalHandle": canonical_handle,
        "displayName": lp.display_name,
        "bio": lp.bio,
        "avatarDataUrl": lp.avatar_data_url,
        "avatarColorHex": avatar_color_hex,
        "initials": initials,
        "bannerDataUrl": lp.banner_data_url,
        "udpAddr": lp.udp_addr,
        "isOnline": is_online,
        "online": is_online,
        "isFollowing": eff_following,
        "following": eff_following,
        "isMuted": is_muted,
        "isFriend": true,
        "isFollowingAuthor": eff_following,
        "hopDepth": 1,
        "voucherHandle": Value::Null,
        "aura": aura,
        "mbmlRatio": ratio_f64,
        "mutualFriends": Vec::<String>::new(),
        "mutualFriendProfiles": Vec::<MutualFriendDto>::new(),
        "introducedByPeerId": Value::Null,
        "introducedByHandle": Value::Null,
        "introducedByDisplayName": Value::Null,
        "wallPosts": wall_dtos,
        "wallNotes": wall_dtos,
    })
}

/// Project an online [`LivePeerRecord`] into `connectedPeers`.
#[must_use]
pub fn project_connected_peer_json(
    lp: &LivePeerRecord,
    ledger: &SymbiosomeLedger,
    is_following_author: bool,
) -> Value {
    project_live_peer_json(lp, ledger, true, false, is_following_author)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_live_peer_json_filters_deleted_wall_posts_and_strips_sigs() {
        let active_wall = WallPostJson {
            id: "wall-active".into(),
            target_peer_id: "aa".repeat(32),
            target_root_id: Some("bb".repeat(32)),
            target_handle: "@alice.myc".into(),
            target_display_name: Some("Alice".into()),
            author_peer_id: "cc".repeat(32),
            author_root_id: Some("dd".repeat(32)),
            author_handle: "@bob.myc".into(),
            author_display_name: Some("Bob".into()),
            body: "Still visible".into(),
            timestamp_unix_s: 1_750_000_000,
            media_data_url: None,
            animated: false,
            hlc_physical_ms: 1_750_000_000_000,
            hlc_logical: 1,
            create_nonce_hex: Some("01020304".into()),
            edited_at_ms: 1_750_000_005_000,
            edited_hlc_logical: 2,
            edit_sig: Some(vec![0xEE; 64]),
            is_edited: false,
            can_edit: false,
            deleted_at_ms: 0,
            deleted_hlc_logical: 0,
            delete_sig: Some(vec![0xFF; 64]),
            deleted_by_root_id: None,
            is_deleted: false,
            can_delete: false,
            wire_mentions: Vec::new(),
            body_spans: Vec::new(),
            mentions: Vec::new(),
            avatar_color_hex: String::new(),
            initials: String::new(),
            short_tag: String::new(),
            author_short_tag: String::new(),
            timestamp: String::new(),
            relative_time: String::new(),
            avatar_data_url: Some("data:image/png;base64,AA==".into()),
            media_mime: Some("image/png".into()),
            media_kind: Some("image".into()),
            media_uri: Some("/mycblob/11/photo.png".into()),
            media_filename: Some("photo.png".into()),
            media_size_bytes: Some(1234),
            reactions: std::collections::BTreeMap::from([("❤️".to_string(), 2usize)]),
            my_reactions: vec!["❤️".to_string()],
            like_count: 2,
            is_liked_by_me: true,
            can_react: true,
            reply_count: 3,
            repost_count: 1,
            is_reposted_by_me: true,
            created_at_unix_s: 1_750_000_000,
        };
        let mut deleted_by_flag = active_wall.clone();
        deleted_by_flag.id = "wall-deleted-flag".into();
        deleted_by_flag.is_deleted = true;

        let mut deleted_by_ts = active_wall.clone();
        deleted_by_ts.id = "wall-deleted-ts".into();
        deleted_by_ts.deleted_at_ms = 1_750_000_010_000;

        let lp = LivePeerRecord {
            peer_id: PeerId([0xaa; 32]),
            root_id: [0xbb; 32],
            handle: "@alice.myc".into(),
            display_name: "Alice".into(),
            bio: String::new(),
            avatar_bytes: None,
            avatar_mime: None,
            avatar_data_url: None,
            banner_bytes: None,
            banner_mime: None,
            banner_data_url: None,
            udp_addr: "127.0.0.1:4000".into(),
            grant_hash: [0u8; 32],
            revoked: false,
            following: true,
            wall_posts: vec![active_wall, deleted_by_flag, deleted_by_ts],
            known_profile_revision: 1,
            last_consensus_hello_req_at: None,
        };
        let ledger = SymbiosomeLedger::new(PeerId([0x01; 32]));
        let projected = project_live_peer_json(&lp, &ledger, true, false, true);
        let wall_posts = projected["wallPosts"].as_array().expect("wallPosts array");
        assert_eq!(wall_posts.len(), 1);
        assert_eq!(wall_posts[0]["id"], json!("wall-active"));
        assert_eq!(wall_posts[0]["isEdited"], json!(true));
        assert!(wall_posts[0].get("editSig").is_none());
        assert!(wall_posts[0].get("deleteSig").is_none());
        assert_eq!(
            projected["avatarColorHex"],
            json!(avatar_color_hex_for_seed(&"bb".repeat(32)))
        );
        assert_eq!(projected["shortTag"], json!("bbbb"));
        assert_eq!(
            wall_posts[0]["avatarColorHex"],
            json!(avatar_color_hex_for_seed(&"dd".repeat(32)))
        );
        assert_eq!(wall_posts[0]["shortTag"], json!("dddd"));
        assert_eq!(wall_posts[0]["authorShortTag"], json!("dddd"));
        assert_eq!(wall_posts[0]["avatarDataUrl"], json!("data:image/png;base64,AA=="));
        assert_eq!(wall_posts[0]["mediaMime"], json!("image/png"));
        assert_eq!(wall_posts[0]["mediaKind"], json!("image"));
        assert_eq!(wall_posts[0]["mediaUri"], json!("/mycblob/11/photo.png"));
        assert_eq!(wall_posts[0]["mediaFilename"], json!("photo.png"));
        assert_eq!(wall_posts[0]["mediaSizeBytes"], json!(1234));
        assert_eq!(wall_posts[0]["reactions"], json!({ "❤️": 2 }));
        assert_eq!(wall_posts[0]["myReactions"], json!(["❤️"]));
        assert_eq!(wall_posts[0]["likeCount"], json!(2));
        assert_eq!(wall_posts[0]["isLikedByMe"], json!(true));
        assert_eq!(wall_posts[0]["canReact"], json!(true));
        assert_eq!(wall_posts[0]["replyCount"], json!(3));
        assert_eq!(wall_posts[0]["repostCount"], json!(1));
        assert_eq!(wall_posts[0]["isRepostedByMe"], json!(true));
        assert_eq!(wall_posts[0]["createdAtUnixS"], json!(1_750_000_000));
    }
}
