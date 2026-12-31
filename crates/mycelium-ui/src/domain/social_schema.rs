// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified Factorized-6NF Social Relational Schema (`mycelium-ui::domain::social_schema`).
//!
//! Strictly normalized 6NF attribute tuples over `mycelium_data::relational::SpacetimeRelStore`:
//! - Zero duplicated `handle`, `display_name`, `timestamp_unix_s`, `participant_handles`,
//!   `conversation_title`, `QuotedPostPreview`, or inline `media_bytes` anywhere in relational tuples.
//! - All binary media attachments are content-addressed via 32-byte `Cid` foreign keys (`EDGE_MEDIA_CID`).
//! - All `SelfOnly` user edges & preferences live in `SpacetimeScope::self_root(local_root)`.
//!
//! Pure acyclic domain layer: MUST NEVER import `runtime`, `transport`,
//! `ipc`, `server`, or `fabric`.

use mycelium_data::relational::{
    AttrTag, Cid, EDGE_AUTHOR, EDGE_CHANNEL, EDGE_EVENT, EDGE_GROUP, EDGE_LOCAL_WINDOW,
    EDGE_MEDIA_CID, EDGE_MENTION, EDGE_PARENT, EDGE_PEER, EDGE_QUOTE, EDGE_ROOT, EDGE_VOUCHER,
    REL_LATTICE_IMMUTABLE, REL_LATTICE_LWW_HLC, REL_LATTICE_MONOTONIC_MAX_U64, RelEdgeRef,
    RelWireFact, SpacetimeRelStore, derive_cas_blob_record_id, derive_facet_record_id,
};
use serde::{Deserialize, Serialize};

use crate::error::UiError;

// ---------------------------------------------------------------------------
// Factorized-6NF Attribute Tags
// ---------------------------------------------------------------------------

/// Unified content node: FeedPost, Comment, WallNote, or ChatMsg (`record_id == primary_entity == content_id`).
pub const ATTR_CONTENT_ANCHOR: AttrTag = AttrTag(1);
/// Author profile text metadata (`primary_entity = author_root`).
pub const ATTR_PROFILE_META: AttrTag = AttrTag(2);
/// Author profile avatar/banner CAS foreign keys (`primary_entity = author_root`).
pub const ATTR_PROFILE_MEDIA: AttrTag = AttrTag(3);
/// Channel title & membership metadata (`primary_entity = channel_scope`).
pub const ATTR_CHANNEL_META: AttrTag = AttrTag(4);
/// Reversible per-(target, reactor, emoji) reaction facet (`primary_entity = target_entity_id`).
pub const ATTR_REACTION: AttrTag = AttrTag(5);
/// Monotonic per-(channel, reader) delivered/read receipt watermark (`primary_entity = channel_scope`).
pub const ATTR_RECEIPT_WATERMARK: AttrTag = AttrTag(6);
/// Gathering event core metadata (`record_id == primary_entity == event_id`).
pub const ATTR_EVENT_ANCHOR: AttrTag = AttrTag(7);
/// Tier-1 Going-only exact venue address (`primary_entity = event_id`).
pub const ATTR_EVENT_VENUE: AttrTag = AttrTag(8);
/// Per-(event, guest) RSVP status facet (`primary_entity = event_id`).
pub const ATTR_EVENT_RSVP: AttrTag = AttrTag(9);
/// Monotonic 3-party friend introduction (`record_id == primary_entity == intro_id`).
pub const ATTR_INTRODUCTION: AttrTag = AttrTag(10);
/// Pairwise symmetric friendship dissolution state (`primary_entity = min(a, b)`).
pub const ATTR_FRIENDSHIP_DISSOLUTION: AttrTag = AttrTag(11);
/// Immutable content-addressed binary blob (`record_id = derive_cas_blob_record_id(&cid)`).
pub const ATTR_CAS_BLOB: AttrTag = AttrTag(12);
/// PQ TreeKEM Group core metadata (`record_id == primary_entity == group_id`).
pub const ATTR_GROUP_ANCHOR: AttrTag = AttrTag(13);
/// Per-(group, member) membership, role, voucher lineage & `CapGrant` facet
/// (`primary_entity = group_member_entity_id(group_id, member_root)`).
pub const ATTR_GROUP_MEMBER: AttrTag = AttrTag(14);
/// Physical venue QR proof-of-attendance check-in facet (`primary_entity = event_id`).
pub const ATTR_EVENT_CHECKIN: AttrTag = AttrTag(24);
/// Monotonic bilateral group induction offer/acceptance/decline facet (`primary_entity = induction_id`).
pub const ATTR_GROUP_INDUCTION: AttrTag = AttrTag(25);

/// Canonical covering-index edge target for all `EDGE_LOCAL_WINDOW` proximity board facts.
pub const LOCAL_BOARD_WINDOW_TARGET: [u8; 32] = *b"mycelium-local-board-window-slot";

// SelfOnly user edges & preferences (`SpacetimeScope::self_root(local_root)`, `ScopePolicy::SelfOnly`)

/// Per-peer follow/mute/block/dissolve/closeness/intro-provenance edge (`primary_entity = peer_root`).
pub const ATTR_SELF_PEER_EDGE: AttrTag = AttrTag(100);
/// Per-channel pin/archive/clear-watermark edge (`primary_entity = channel_scope`).
pub const ATTR_SELF_CHANNEL_EDGE: AttrTag = AttrTag(101);
/// Locally purged entity marker (`primary_entity = target_entity_id`).
pub const ATTR_SELF_PURGED_ENTITY: AttrTag = AttrTag(102);
/// Singleton local user preferences (`primary_entity = [0u8; 32]`).
pub const ATTR_SELF_PREFS: AttrTag = AttrTag(103);
/// Unified per-scope (Groups & Events Tier-0/Tier-1) local capability grants & Tier-1 secret
/// (`primary_entity = group_id | event_id`).
pub const ATTR_SELF_SCOPE_AUTH: AttrTag = AttrTag(104);
/// Vertical 6NF per-peer closeness conductance facet (`primary_entity = peer_root`).
pub const ATTR_SELF_PEER_CLOSENESS: AttrTag = AttrTag(105);
/// Vertical 6NF singleton rotated standing pairing invite PSK (`primary_entity = [0u8; 32]`).
pub const ATTR_SELF_ROTATED_PSK: AttrTag = AttrTag(106);

/// Follow-state codes inside [`SelfPeerEdge::follow_state`].
pub const FOLLOW_STATE_DEFAULT: u8 = 0;
pub const FOLLOW_STATE_FOLLOWED: u8 = 1;
pub const FOLLOW_STATE_UNFOLLOWED: u8 = 2;

/// Registers all Factorized-6NF MYR5 social attributes and their Verus-verified lattice join laws.
pub fn register_social_schema(store: &mut SpacetimeRelStore) {
    store.register_attr(ATTR_CONTENT_ANCHOR, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_PROFILE_META, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_PROFILE_MEDIA, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_CHANNEL_META, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_REACTION, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_RECEIPT_WATERMARK, REL_LATTICE_MONOTONIC_MAX_U64);
    store.register_attr(ATTR_EVENT_ANCHOR, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_EVENT_VENUE, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_EVENT_RSVP, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_INTRODUCTION, REL_LATTICE_MONOTONIC_MAX_U64);
    store.register_attr(ATTR_FRIENDSHIP_DISSOLUTION, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_CAS_BLOB, REL_LATTICE_IMMUTABLE);
    store.register_attr(ATTR_GROUP_ANCHOR, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_GROUP_MEMBER, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_EVENT_CHECKIN, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_GROUP_INDUCTION, REL_LATTICE_MONOTONIC_MAX_U64);

    store.register_attr(ATTR_SELF_PEER_EDGE, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_SELF_CHANNEL_EDGE, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_SELF_PURGED_ENTITY, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_SELF_PREFS, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_SELF_SCOPE_AUTH, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_SELF_PEER_CLOSENESS, REL_LATTICE_LWW_HLC);
    store.register_attr(ATTR_SELF_ROTATED_PSK, REL_LATTICE_LWW_HLC);

    super::tribunal_schema::register_tribunal_schema(store);
}

// ---------------------------------------------------------------------------
// Deterministic 6NF Primary-Key Derivations
// ---------------------------------------------------------------------------

#[must_use]
pub fn sorted_root_pair(a: [u8; 32], b: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    if a <= b { (a, b) } else { (b, a) }
}

#[must_use]
pub fn derive_profile_meta_record_id(author_root: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_PROFILE_META, author_root)
}

#[must_use]
pub fn derive_profile_media_record_id(author_root: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_PROFILE_MEDIA, author_root)
}

#[must_use]
pub fn derive_channel_meta_record_id(channel_scope: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_CHANNEL_META, channel_scope)
}

#[must_use]
pub fn derive_reaction_record_id(
    target_entity_id: &[u8; 32],
    reactor_root: &[u8; 32],
    emoji: &str,
) -> [u8; 32] {
    let emoji_hash = blake3::hash(emoji.as_bytes());
    let mut pk = [0u8; 96];
    pk[0..32].copy_from_slice(target_entity_id);
    pk[32..64].copy_from_slice(reactor_root);
    pk[64..96].copy_from_slice(emoji_hash.as_bytes());
    derive_facet_record_id(ATTR_REACTION, &pk)
}

#[must_use]
pub fn derive_receipt_record_id(channel_scope: &[u8; 32], reader_root: &[u8; 32]) -> [u8; 32] {
    let mut pk = [0u8; 64];
    pk[0..32].copy_from_slice(channel_scope);
    pk[32..64].copy_from_slice(reader_root);
    derive_facet_record_id(ATTR_RECEIPT_WATERMARK, &pk)
}

#[must_use]
pub fn derive_event_venue_record_id(event_id: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_EVENT_VENUE, event_id)
}

#[must_use]
pub fn derive_rsvp_record_id(event_id: &[u8; 32], guest_root: &[u8; 32]) -> [u8; 32] {
    let mut pk = [0u8; 64];
    pk[0..32].copy_from_slice(event_id);
    pk[32..64].copy_from_slice(guest_root);
    derive_facet_record_id(ATTR_EVENT_RSVP, &pk)
}

#[must_use]
pub fn derive_checkin_record_id(event_id: &[u8; 32], attendee_root: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(event_id);
    buf[32..64].copy_from_slice(attendee_root);
    blake3::derive_key("mycelium-event-checkin-record-v1", &buf)
}

#[must_use]
pub fn derive_group_induction_record_id(induction_id: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("mycelium-group-induction-record-v1", induction_id)
}

#[must_use]
pub fn derive_self_peer_edge_record_id(peer_root: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_PEER_EDGE, peer_root)
}

#[must_use]
pub fn derive_self_channel_edge_record_id(channel_scope: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_CHANNEL_EDGE, channel_scope)
}

#[must_use]
pub fn derive_self_purged_entity_record_id(target_entity_id: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_PURGED_ENTITY, target_entity_id)
}

#[must_use]
pub fn derive_self_prefs_record_id() -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_PREFS, b"prefs")
}

#[must_use]
pub fn derive_self_scope_auth_record_id(scope_entity_id: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_SCOPE_AUTH, scope_entity_id)
}

#[must_use]
pub fn derive_self_peer_closeness_record_id(peer_root: &[u8; 32]) -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_PEER_CLOSENESS, peer_root)
}

#[must_use]
pub fn derive_self_rotated_psk_record_id() -> [u8; 32] {
    derive_facet_record_id(ATTR_SELF_ROTATED_PSK, b"rotated_psk")
}

/// Deterministic `primary_entity` / `record_id` for `ATTR_GROUP_MEMBER`:
/// `BLAKE3("mycelium-group-member" || group_id || member_root)`.
#[must_use]
pub fn group_member_entity_id(group_id: [u8; 32], member_root: [u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"mycelium-group-member");
    h.update(&group_id);
    h.update(&member_root);
    *h.finalize().as_bytes()
}

/// Deterministic 32-byte digest bound into `LocalPseudonymSeal` for a pseudonymous Local board post.
#[must_use]
pub fn compute_local_post_seal_digest(
    entity_id: [u8; 32],
    body: &str,
    media: Option<&MediaRef>,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"mycelium-local-post-seal-digest");
    h.update(&entity_id);
    h.update(&(body.len() as u64).to_le_bytes());
    h.update(body.as_bytes());
    if let Some(m) = media {
        h.update(&[1u8]);
        h.update(&m.cid.0);
    } else {
        h.update(&[0u8]);
    }
    *h.finalize().as_bytes()
}

/// Consumer-friendly rotating pseudonym display label derived from a `PseudonymPrincipalId`
/// (e.g. `"Nearby neighbor · 4821"`, zero cryptographic jargon).
#[must_use]
pub fn format_pseudonym_neighbor_label(principal_bytes: &[u8; 32]) -> String {
    let digits = u16::from_le_bytes([principal_bytes[0], principal_bytes[1]]) % 10_000;
    format!("Nearby neighbor · {digits:04}")
}

#[must_use]
pub fn derive_invite_channel_scope(event_id: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("mycelium-event-invite-receipt-scope", event_id)
}

/// Feed subkey ring tags for deterministic profile & wall scopes.
pub const SCOPE_SUBKEY_WALL: u8 = 0x20;
pub const SCOPE_SUBKEY_PROFILE: u8 = 0x30;

/// Monotonic scalar encoding for `ATTR_RECEIPT_WATERMARK` (`REL_LATTICE_MONOTONIC_MAX_U64`).
/// Preserves both physical millisecond timestamps and HLC sub-millisecond logical counters
/// via [`crate::verified_kernels::pack_receipt_watermark_scalar_kernel`].
#[must_use]
pub const fn pack_receipt_watermark_scalar(
    delivered_up_to: (u64, u32),
    read_up_to: Option<(u64, u32)>,
) -> u64 {
    let (has_read, read_ms, read_log) = match read_up_to {
        Some((ms, log)) => (true, ms, log),
        None => (false, 0, 0),
    };
    crate::verified_kernels::pack_receipt_watermark_scalar_kernel(
        delivered_up_to.0,
        delivered_up_to.1,
        has_read,
        read_ms,
        read_log,
    )
}

#[inline]
#[must_use]
pub fn derive_friendship_state_record_id(root_a: &[u8; 32], root_b: &[u8; 32]) -> [u8; 32] {
    let pair_scope = mycelium_data::SpacetimeScope::pair(root_a, root_b);
    blake3::derive_key("mycelium-friendship-state", &pair_scope)
}

#[must_use]
pub fn derive_wall_pair_scope(root_a: &[u8; 32], root_b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if root_a <= root_b { (root_a, root_b) } else { (root_b, root_a) };
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(lo);
    buf[32..].copy_from_slice(hi);
    mycelium_data::SpacetimeScope::feed(&blake3::derive_key("mycelium-wall-pair", &buf), SCOPE_SUBKEY_WALL)
}

/// Typed conversation discriminator replacing ad-hoc `"dm:"` / `"grp:"` / `"evt:"` string slicing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConversationKind {
    Dm,
    Group,
    Event,
}

impl ConversationKind {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dm => "dm",
            Self::Group => "group",
            Self::Event => "event",
        }
    }

    #[inline]
    #[must_use]
    pub const fn id_prefix(self) -> &'static str {
        match self {
            Self::Dm => "dm:",
            Self::Group => "grp:",
            Self::Event => "evt:",
        }
    }

    #[inline]
    #[must_use]
    pub fn from_conversation_id(id: &str) -> Option<(Self, &str)> {
        let trimmed = id.trim();
        if let Some(rest) = trimmed.strip_prefix("dm:") {
            Some((Self::Dm, rest))
        } else if let Some(rest) = trimmed.strip_prefix("grp:") {
            Some((Self::Group, rest))
        } else if let Some(rest) = trimmed.strip_prefix("evt:") {
            Some((Self::Event, rest))
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub fn classify(kind_field: &str, id: &str) -> Option<Self> {
        match kind_field.trim().to_ascii_lowercase().as_str() {
            "dm" => Some(Self::Dm),
            "group" => Some(Self::Group),
            "event" => Some(Self::Event),
            _ => Self::from_conversation_id(id).map(|(k, _)| k),
        }
    }
}

#[must_use]
pub fn derive_group_scope(channel: &str) -> ([u8; 32], [u8; 32]) {
    if let Some((ConversationKind::Group, hex_part)) =
        ConversationKind::from_conversation_id(channel)
        && let Ok(gid) = crate::mycblob::parse_bao_root_hex(hex_part)
    {
        return (gid, mycelium_data::SpacetimeScope::group(&gid, 0));
    }
    let gid = blake3::derive_key("mycelium-group-scope", channel.as_bytes());
    (gid, mycelium_data::SpacetimeScope::group(&gid, 0))
}

#[must_use]
pub fn derive_intro_scope(intro_id: &str) -> ([u8; 32], [u8; 32]) {
    let iid = blake3::derive_key("mycelium-intro-scope", intro_id.as_bytes());
    (iid, mycelium_data::SpacetimeScope::group(&iid, 0))
}

#[must_use]
pub fn derive_venue_grant_scope(event_id: &[u8; 32], target_root: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(event_id);
    buf[32..].copy_from_slice(target_root);
    mycelium_data::SpacetimeScope::group(&blake3::derive_key("mycelium-venue-guest", &buf), 1)
}

#[inline]
#[must_use]
pub fn payload_tiebreak_u64(payload: &[u8]) -> u64 {
    let h = blake3::hash(payload);
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// 6NF Domain Tuple Types
// ---------------------------------------------------------------------------

fn serialize_unknown_cbor<S: serde::Serializer>(
    raw_cbor: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let val: ciborium::Value =
        ciborium::from_reader(raw_cbor).map_err(serde::ser::Error::custom)?;
    val.serialize(serializer)
}

fn encode_unknown_cbor<E: serde::de::Error>(val: &ciborium::Value) -> Result<Vec<u8>, E> {
    let mut raw_cbor = Vec::new();
    ciborium::into_writer(val, &mut raw_cbor).map_err(E::custom)?;
    Ok(raw_cbor)
}

/// Fixed binary conversation classifier (zero duplicated handles or titles).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    /// Sorted `(min_root, max_root)` pairwise 1:1 DM.
    DmPair([u8; 32], [u8; 32]),
    /// Explicit multi-party group identified by its 32-byte `group_id`.
    Group([u8; 32]),
    /// Gathering-linked event chat identified by `event_id`.
    Event([u8; 32]),
    /// Lossless forward-compatible unknown `ChannelKind` variant.
    Unknown { raw_cbor: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
enum KnownChannelKind {
    DmPair([u8; 32], [u8; 32]),
    Group([u8; 32]),
    Event([u8; 32]),
}

impl Serialize for ChannelKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::DmPair(a, b) => KnownChannelKind::DmPair(*a, *b).serialize(serializer),
            Self::Group(g) => KnownChannelKind::Group(*g).serialize(serializer),
            Self::Event(e) => KnownChannelKind::Event(*e).serialize(serializer),
            Self::Unknown { raw_cbor } => serialize_unknown_cbor(raw_cbor, serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ChannelKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?;
        match val.deserialized::<KnownChannelKind>() {
            Ok(KnownChannelKind::DmPair(a, b)) => Ok(Self::DmPair(a, b)),
            Ok(KnownChannelKind::Group(g)) => Ok(Self::Group(g)),
            Ok(KnownChannelKind::Event(e)) => Ok(Self::Event(e)),
            Err(_) => Ok(Self::Unknown {
                raw_cbor: encode_unknown_cbor(&val)?,
            }),
        }
    }
}

/// Membership admission policy for a PQ TreeKEM Group (`ATTR_GROUP_ANCHOR`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GroupJoinPolicy {
    /// Only the Founder or Stewards may invite/vouch new members.
    #[default]
    StewardInviteOnly,
    /// Active members may vouch new members up to `max_delegation_depth` hops from a Steward.
    MemberVouched { max_delegation_depth: u8 },
    /// Anyone within physical proximity may join the group.
    LocalProximityOpen,
    /// Lossless forward-compatible unknown `GroupJoinPolicy` variant.
    Unknown { raw_cbor: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
enum KnownGroupJoinPolicy {
    StewardInviteOnly,
    MemberVouched { max_delegation_depth: u8 },
    LocalProximityOpen,
}

impl Serialize for GroupJoinPolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::StewardInviteOnly => KnownGroupJoinPolicy::StewardInviteOnly.serialize(serializer),
            Self::MemberVouched {
                max_delegation_depth,
            } => KnownGroupJoinPolicy::MemberVouched {
                max_delegation_depth: *max_delegation_depth,
            }
            .serialize(serializer),
            Self::LocalProximityOpen => {
                KnownGroupJoinPolicy::LocalProximityOpen.serialize(serializer)
            }
            Self::Unknown { raw_cbor } => serialize_unknown_cbor(raw_cbor, serializer),
        }
    }
}

impl<'de> Deserialize<'de> for GroupJoinPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?;
        match val.deserialized::<KnownGroupJoinPolicy>() {
            Ok(KnownGroupJoinPolicy::StewardInviteOnly) => Ok(Self::StewardInviteOnly),
            Ok(KnownGroupJoinPolicy::MemberVouched {
                max_delegation_depth,
            }) => Ok(Self::MemberVouched {
                max_delegation_depth,
            }),
            Ok(KnownGroupJoinPolicy::LocalProximityOpen) => Ok(Self::LocalProximityOpen),
            Err(_) => Ok(Self::Unknown {
                raw_cbor: encode_unknown_cbor(&val)?,
            }),
        }
    }
}

/// Role of a member inside a PQ TreeKEM Group (`ATTR_GROUP_MEMBER`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupRole {
    Founder,
    Steward,
    Member,
    Unknown { raw_cbor: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
enum KnownGroupRole {
    Founder,
    Steward,
    Member,
}

impl Serialize for GroupRole {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Founder => KnownGroupRole::Founder.serialize(serializer),
            Self::Steward => KnownGroupRole::Steward.serialize(serializer),
            Self::Member => KnownGroupRole::Member.serialize(serializer),
            Self::Unknown { raw_cbor } => serialize_unknown_cbor(raw_cbor, serializer),
        }
    }
}

impl<'de> Deserialize<'de> for GroupRole {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?;
        match val.deserialized::<KnownGroupRole>() {
            Ok(KnownGroupRole::Founder) => Ok(Self::Founder),
            Ok(KnownGroupRole::Steward) => Ok(Self::Steward),
            Ok(KnownGroupRole::Member) => Ok(Self::Member),
            Err(_) => Ok(Self::Unknown {
                raw_cbor: encode_unknown_cbor(&val)?,
            }),
        }
    }
}

impl GroupRole {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Founder => "founder",
            Self::Steward => "steward",
            Self::Member => "member",
            Self::Unknown { .. } => "unknown",
        }
    }

    #[must_use]
    pub const fn is_steward_or_founder(&self) -> bool {
        matches!(self, Self::Founder | Self::Steward)
    }

    pub fn parse(raw: &str) -> Result<Self, UiError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "founder" => Ok(Self::Founder),
            "steward" | "admin" => Ok(Self::Steward),
            "member" => Ok(Self::Member),
            other => Err(UiError::InvalidIpcRequest(format!("unsupported group role `{other}`"))),
        }
    }
}

/// `ATTR_GROUP_ANCHOR`: Core PQ TreeKEM Group metadata (`record_id == primary_entity == group_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAnchor {
    pub founder_root: [u8; 32],
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<MediaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<MediaRef>,
    pub join_policy: GroupJoinPolicy,
    pub chat_enabled: bool,
}

/// `ATTR_GROUP_MEMBER`: Per-(group, member) membership, role, voucher lineage & `CapGrant` CBOR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberFacet {
    pub group_id: [u8; 32],
    pub member_root: [u8; 32],
    pub role: GroupRole,
    pub vouched_by_root: [u8; 32],
    pub active: bool,
    #[serde(default, with = "serde_bytes")]
    pub cap_grant_cbor: Vec<u8>,
}

/// Surface placement for a unified [`ContentAnchor`] node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentSurface {
    FeedPost {
        ring: u8,
        reply_to: Option<[u8; 32]>,
        group_id: Option<[u8; 32]>,
        is_local_island: bool,
    },
    Comment {
        root_post_id: [u8; 32],
        parent_id: [u8; 32],
    },
    WallNote {
        wall_owner: [u8; 32],
    },
    ChatMsg {
        channel_scope: [u8; 32],
        channel_id: String,
        channel_kind: ChannelKind,
        reply_to: Option<[u8; 32]>,
    },
    Unknown {
        raw_cbor: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize)]
enum KnownContentSurface {
    FeedPost {
        ring: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<[u8; 32]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<[u8; 32]>,
        #[serde(default)]
        is_local_island: bool,
    },
    Comment {
        root_post_id: [u8; 32],
        parent_id: [u8; 32],
    },
    WallNote {
        wall_owner: [u8; 32],
    },
    ChatMsg {
        channel_scope: [u8; 32],
        channel_id: String,
        channel_kind: ChannelKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<[u8; 32]>,
    },
}

impl Serialize for ContentSurface {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::FeedPost {
                ring,
                reply_to,
                group_id,
                is_local_island,
            } => KnownContentSurface::FeedPost {
                ring: *ring,
                reply_to: *reply_to,
                group_id: *group_id,
                is_local_island: *is_local_island,
            }
            .serialize(serializer),
            Self::Comment {
                root_post_id,
                parent_id,
            } => KnownContentSurface::Comment {
                root_post_id: *root_post_id,
                parent_id: *parent_id,
            }
            .serialize(serializer),
            Self::WallNote { wall_owner } => KnownContentSurface::WallNote {
                wall_owner: *wall_owner,
            }
            .serialize(serializer),
            Self::ChatMsg {
                channel_scope,
                channel_id,
                channel_kind,
                reply_to,
            } => KnownContentSurface::ChatMsg {
                channel_scope: *channel_scope,
                channel_id: channel_id.clone(),
                channel_kind: channel_kind.clone(),
                reply_to: *reply_to,
            }
            .serialize(serializer),
            Self::Unknown { raw_cbor } => serialize_unknown_cbor(raw_cbor, serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ContentSurface {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = ciborium::Value::deserialize(deserializer)?;
        match val.deserialized::<KnownContentSurface>() {
            Ok(KnownContentSurface::FeedPost {
                ring,
                reply_to,
                group_id,
                is_local_island,
            }) => Ok(Self::FeedPost {
                ring,
                reply_to,
                group_id,
                is_local_island,
            }),
            Ok(KnownContentSurface::Comment {
                root_post_id,
                parent_id,
            }) => Ok(Self::Comment {
                root_post_id,
                parent_id,
            }),
            Ok(KnownContentSurface::WallNote { wall_owner }) => Ok(Self::WallNote { wall_owner }),
            Ok(KnownContentSurface::ChatMsg {
                channel_scope,
                channel_id,
                channel_kind,
                reply_to,
            }) => Ok(Self::ChatMsg {
                channel_scope,
                channel_id,
                channel_kind,
                reply_to,
            }),
            Err(_) => Ok(Self::Unknown {
                raw_cbor: encode_unknown_cbor(&val)?,
            }),
        }
    }
}

/// Content-addressed media foreign key (32-byte `Cid` only — zero inline `Vec<u8>`!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRef {
    pub cid: Cid,
    pub mime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default)]
    pub animated: bool,
}

/// Normalized `@mention` span (character range + target `root_id` FK — zero `handle_at_post_time`!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MentionRef {
    pub start_char: u32,
    pub end_char: u32,
    pub target_root: [u8; 32],
}

/// Normalized quote/share reference (zero `handle`, zero `display_name`, zero inline `media_bytes`!).
///
/// At view time, joined live against `ContentAnchor(target_id)` (hiding if entity-dominated)
/// and `ProfileMeta(target_author)`. `fallback_body`/`fallback_media` (`Cid` FK) are used only
/// when `target_id` is out-of-scope (e.g. a post shared into a 1:1 DM).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteRef {
    pub target_id: [u8; 32],
    pub target_author: [u8; 32],
    pub target_hlc_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_media: Option<MediaRef>,
}

/// `ATTR_CONTENT_ANCHOR`: Unified attributed node for Feed Posts, Comments, Wall Notes, and Chat Messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentAnchor {
    pub surface: ContentSurface,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repost_of: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote_of: Option<QuoteRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<MentionRef>,
    /// Optional non-hex external string identifier (unset for canonical 32-byte IDs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Optional CBOR-encoded epoch-scoped 1-of-M `bLSAG` + RLN [`LocalPseudonymSeal`] for Local board posts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudonym_seal_cbor: Option<Vec<u8>>,
    /// Consumer-friendly pseudonym display label (e.g. `"Nearby neighbor · 4821"`, zero crypto jargon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudonym_label: Option<String>,
}

/// `ATTR_PROFILE_META`: Author identity text attributes (vertical 6NF split from media).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMetaFacet {
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub profile_revision: u64,
}

/// `ATTR_PROFILE_MEDIA`: Author avatar & banner CAS foreign keys.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMediaFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<MediaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<MediaRef>,
}

/// `ATTR_CHANNEL_META`: Stored once per channel (never duplicated per chat message).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMetaFacet {
    pub channel_id: String,
    pub kind: ChannelKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub member_roots: Vec<[u8; 32]>,
}

/// `ATTR_REACTION`: Reversible per-(target, reactor, emoji) reaction facet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionFacet {
    pub emoji: String,
    pub is_chat: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_scope: Option<[u8; 32]>,
    pub active: bool,
}

/// `ATTR_RECEIPT_WATERMARK`: Monotonic per-(channel, reader) delivery & read watermark.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptWatermark {
    pub channel_id: String,
    pub delivered_up_to: (u64, u32),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_up_to: Option<(u64, u32)>,
    pub receipt_hlc_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_receipt_hlc_ms: Option<u64>,
}

/// `ATTR_EVENT_ANCHOR`: Normalized gathering event anchor (zero `host_handle`/`host_display_name`/`potluck_items`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventAnchor {
    pub host_root: [u8; 32],
    pub title: String,
    pub description: String,
    pub starts_unix_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_unix_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone_name: Option<String>,
    pub public_area_hint: String,
    pub ring: u8,
    pub rsvp_deadline_mode: u8,
    pub rsvp_deadline_value: u64,
    pub invited_roots: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub can_invite_roots: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_grants_cbor: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_certs: Vec<([u8; 32], Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<MentionRef>,
    /// Optional parent Group ID whose PQ TreeKEM audience this Event inherits in O(1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_group: Option<[u8; 32]>,
    /// Whether this Event is broadcast strictly on the local proximity island (`ScopePolicy::ProximityIsland`).
    #[serde(default)]
    pub is_local_island: bool,
    /// Whether physical venue QR check-in is enabled by the host.
    #[serde(default)]
    pub checkin_enabled: bool,
    /// Host Ed25519 verifying key committed for physical venue QR check-in proofs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkin_vk: Option<[u8; 32]>,
}

/// `ATTR_EVENT_CHECKIN`: Physical venue QR proof-of-attendance check-in facet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCheckInFacet {
    pub event_id: [u8; 32],
    pub attendee_root: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub proof_sig: Vec<u8>,
}

/// `ATTR_GROUP_INDUCTION`: Monotonic bilateral group induction offer/acceptance/decline facet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInductionFacet {
    pub induction_id: [u8; 32],
    pub group_id: [u8; 32],
    pub group_title_hint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_description_hint: String,
    pub inductor_root: [u8; 32],
    pub candidate_root: [u8; 32],
    pub role: GroupRole,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub status_code: u8,
}

/// `ATTR_EVENT_VENUE`: Cryptographic 6NF vertical split onto the exact same `event_id` (Tier-1 Going-only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventVenueFacet {
    pub exact_venue_address: String,
}

/// `ATTR_EVENT_RSVP`: Per-(event, guest) RSVP status code (zero duplicated handles/names/potluck).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRsvpFacet {
    pub status_code: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_proof_cbor: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_certs: Vec<([u8; 32], Vec<u8>)>,
}

/// `ATTR_INTRODUCTION`: Monotonic 3-party introduction (`hints` are outer-join fallbacks only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionFacet {
    pub introducer_root: [u8; 32],
    pub party_a_root: [u8; 32],
    pub party_a_peer: [u8; 32],
    pub party_a_ticket_uri: String,
    pub party_a_handle_hint: String,
    pub party_a_display_hint: String,
    pub party_a_bio_hint: String,
    pub party_b_root: [u8; 32],
    pub party_b_peer: [u8; 32],
    pub party_b_ticket_uri: String,
    pub party_b_handle_hint: String,
    pub party_b_display_hint: String,
    pub party_b_bio_hint: String,
    pub note: String,
    pub status_code: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
}

/// `ATTR_FRIENDSHIP_DISSOLUTION`: Symmetric bilateral friendship invite / accept / dissolve facet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriendshipDissolutionFacet {
    pub initiator_root: [u8; 32],
    pub target_root: [u8; 32],
    pub dissolved: bool,
    #[serde(default)]
    pub request_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_ticket_uri: Option<String>,
}

/// `ATTR_CAS_BLOB` wire representation carrying the binary payload once per scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasBlobWire {
    pub cid: Cid,
    pub mime: String,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

/// `ATTR_CAS_BLOB` in-RAM lightweight stub stored in `SpacetimeRelStore` after persisting bytes to disk CAS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasBlobStub {
    pub cid: Cid,
    pub mime: String,
    pub byte_len: u32,
}

/// Mutually exclusive contact lifecycle relation in [`SelfPeerEdge`] (`SM-22`).
///
/// Makes contradictory boolean combinations (`blocked && pending_inbound_invite`,
/// `pending_inbound_invite && pending_outbound_invite`, `dissolved != watermark.2`, or
/// lingering `standing_ticket_hint` across `Dissolved` / `Blocked`) structurally unrepresentable.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerRelation {
    #[default]
    None,
    SoftFollowed,
    PendingInboundInvite {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket_hint: Option<String>,
    },
    PendingOutboundInvite {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket_hint: Option<String>,
    },
    Standing {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket_hint: Option<String>,
    },
    Dissolved {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        devices: Vec<[u8; 32]>,
    },
    Blocked {
        blocked_at_ms: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        devices: Vec<[u8; 32]>,
        #[serde(default)]
        was_dissolved: bool,
    },
}

/// Wire/persistence envelope for [`SelfPeerEdge`] providing 100% lossless `1.1.1 -> 1.1.2` vault
/// migration and bidirectional `SelfOnly` constellation compatibility.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SelfPeerEdgeWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relation: Option<PeerRelation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    friendship_watermark: Option<(u64, u32)>,
    #[serde(default)]
    follow_state: u8,
    #[serde(default)]
    muted: bool,
    #[serde(default)]
    blocked: bool,
    #[serde(default)]
    dissolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dissolved_watermark: Option<(u64, u32, bool)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dissolved_devices: Vec<[u8; 32]>,
    #[serde(default)]
    unblocked_at_ms: u64,
    #[serde(default)]
    blocked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocked_devices: Vec<[u8; 32]>,
    #[serde(default)]
    closeness_q16: u64,
    #[serde(default)]
    closeness_updated_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    introduced_by_root: Option<[u8; 32]>,
    #[serde(default)]
    soft_followed: bool,
    #[serde(default)]
    intro_accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handle_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    avatar_cid_hint: Option<MediaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bio_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    standing_ticket_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    primary_device_hint: Option<[u8; 32]>,
    #[serde(default)]
    pending_inbound_invite: bool,
    #[serde(default)]
    pending_outbound_invite: bool,
    #[serde(default)]
    last_report_signal_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reporter_standing_q16: Option<u32>,
}

/// `ATTR_SELF_PEER_EDGE`: Local user's relational edge to a peer (`SelfOnly` scope).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SelfPeerEdgeWire", into = "SelfPeerEdgeWire")]
pub struct SelfPeerEdge {
    pub relation: PeerRelation,
    pub friendship_watermark: Option<(u64, u32)>,
    /// `0 = Default`, `1 = Followed`, `2 = Unfollowed`
    pub follow_state: u8,
    pub muted: bool,
    pub unblocked_at_ms: u64,
    pub closeness_q16: u64,
    pub closeness_updated_s: u64,
    pub introduced_by_root: Option<[u8; 32]>,
    pub handle_hint: Option<String>,
    pub display_name_hint: Option<String>,
    pub avatar_cid_hint: Option<MediaRef>,
    pub bio_hint: Option<String>,
    /// Stable primary device ID hint so `peers` JSON map keys never flip between offline and online.
    pub primary_device_hint: Option<[u8; 32]>,
    pub last_report_signal_ms: u64,
    pub reporter_standing_q16: Option<u32>,
}

impl From<SelfPeerEdgeWire> for SelfPeerEdge {
    fn from(w: SelfPeerEdgeWire) -> Self {
        let friendship_watermark = w
            .friendship_watermark
            .or_else(|| w.dissolved_watermark.map(|(ms, log, _)| (ms, log)));
        let relation = if let Some(rel) = w.relation {
            rel
        } else if w.blocked {
            PeerRelation::Blocked {
                blocked_at_ms: w.blocked_at_ms,
                devices: w.blocked_devices,
                was_dissolved: w.dissolved || w.dissolved_watermark.is_some_and(|wm| wm.2),
            }
        } else if w.dissolved || w.dissolved_watermark.is_some_and(|wm| wm.2) {
            PeerRelation::Dissolved {
                devices: w.dissolved_devices,
            }
        } else if w.pending_inbound_invite {
            PeerRelation::PendingInboundInvite {
                ticket_hint: w.standing_ticket_hint,
            }
        } else if w.pending_outbound_invite {
            PeerRelation::PendingOutboundInvite {
                ticket_hint: w.standing_ticket_hint,
            }
        } else if w.intro_accepted || w.standing_ticket_hint.is_some() {
            PeerRelation::Standing {
                ticket_hint: w.standing_ticket_hint,
            }
        } else if w.soft_followed {
            PeerRelation::SoftFollowed
        } else {
            PeerRelation::None
        };
        Self {
            relation,
            friendship_watermark,
            follow_state: w.follow_state,
            muted: w.muted,
            unblocked_at_ms: w.unblocked_at_ms,
            closeness_q16: w.closeness_q16,
            closeness_updated_s: w.closeness_updated_s,
            introduced_by_root: w.introduced_by_root,
            handle_hint: w.handle_hint,
            display_name_hint: w.display_name_hint,
            avatar_cid_hint: w.avatar_cid_hint,
            bio_hint: w.bio_hint,
            primary_device_hint: w.primary_device_hint,
            last_report_signal_ms: w.last_report_signal_ms,
            reporter_standing_q16: w.reporter_standing_q16,
        }
    }
}

impl From<SelfPeerEdge> for SelfPeerEdgeWire {
    fn from(e: SelfPeerEdge) -> Self {
        let is_blocked = e.is_blocked();
        let is_dissolved = e.is_dissolved();
        let wm_flag = match e.relation {
            PeerRelation::Dissolved { .. } => true,
            PeerRelation::Blocked { was_dissolved, .. } => was_dissolved,
            _ => false,
        };
        let dissolved_watermark = e
            .friendship_watermark
            .map(|(ms, log)| (ms, log, wm_flag));
        let blocked_at_ms = e.blocked_at_ms();
        let blocked_devices = e.blocked_devices().to_vec();
        let dissolved_devices = e.dissolved_devices().to_vec();
        let soft_followed = e.is_soft_followed();
        let intro_accepted = e.is_intro_accepted();
        let pending_inbound_invite = e.is_pending_inbound_invite();
        let pending_outbound_invite = e.is_pending_outbound_invite();
        let standing_ticket_hint = e.standing_ticket_hint().map(ToString::to_string);
        Self {
            relation: Some(e.relation),
            friendship_watermark: e.friendship_watermark,
            follow_state: e.follow_state,
            muted: e.muted,
            blocked: is_blocked,
            dissolved: is_dissolved,
            dissolved_watermark,
            dissolved_devices,
            unblocked_at_ms: e.unblocked_at_ms,
            blocked_at_ms,
            blocked_devices,
            closeness_q16: e.closeness_q16,
            closeness_updated_s: e.closeness_updated_s,
            introduced_by_root: e.introduced_by_root,
            soft_followed,
            intro_accepted,
            handle_hint: e.handle_hint,
            display_name_hint: e.display_name_hint,
            avatar_cid_hint: e.avatar_cid_hint,
            bio_hint: e.bio_hint,
            standing_ticket_hint,
            primary_device_hint: e.primary_device_hint,
            pending_inbound_invite,
            pending_outbound_invite,
            last_report_signal_ms: e.last_report_signal_ms,
            reporter_standing_q16: e.reporter_standing_q16,
        }
    }
}

impl SelfPeerEdge {
    #[inline]
    #[must_use]
    pub const fn relation_tag(&self) -> u8 {
        match self.relation {
            PeerRelation::None => crate::verified_kernels::PEER_REL_NONE,
            PeerRelation::SoftFollowed => crate::verified_kernels::PEER_REL_SOFT_FOLLOWED,
            PeerRelation::PendingInboundInvite { .. } => {
                crate::verified_kernels::PEER_REL_PENDING_INBOUND
            }
            PeerRelation::PendingOutboundInvite { .. } => {
                crate::verified_kernels::PEER_REL_PENDING_OUTBOUND
            }
            PeerRelation::Standing { .. } => crate::verified_kernels::PEER_REL_STANDING,
            PeerRelation::Dissolved { .. } => crate::verified_kernels::PEER_REL_DISSOLVED,
            PeerRelation::Blocked { .. } => crate::verified_kernels::PEER_REL_BLOCKED,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self.relation, PeerRelation::Blocked { .. })
    }

    #[inline]
    #[must_use]
    pub const fn is_dissolved(&self) -> bool {
        matches!(self.relation, PeerRelation::Dissolved { .. })
    }

    #[inline]
    #[must_use]
    pub const fn is_soft_followed(&self) -> bool {
        matches!(self.relation, PeerRelation::SoftFollowed)
    }

    #[inline]
    #[must_use]
    pub const fn is_intro_accepted(&self) -> bool {
        matches!(self.relation, PeerRelation::Standing { .. })
    }

    #[inline]
    #[must_use]
    pub const fn is_pending_inbound_invite(&self) -> bool {
        matches!(self.relation, PeerRelation::PendingInboundInvite { .. })
    }

    #[inline]
    #[must_use]
    pub const fn is_pending_outbound_invite(&self) -> bool {
        matches!(self.relation, PeerRelation::PendingOutboundInvite { .. })
    }

    #[inline]
    #[must_use]
    pub const fn is_quarantined_or_non_standing(&self) -> bool {
        !matches!(self.relation, PeerRelation::None | PeerRelation::Standing { .. })
    }

    #[inline]
    #[must_use]
    pub fn standing_ticket_hint(&self) -> Option<&str> {
        match &self.relation {
            PeerRelation::Standing { ticket_hint }
            | PeerRelation::PendingInboundInvite { ticket_hint }
            | PeerRelation::PendingOutboundInvite { ticket_hint } => ticket_hint.as_deref(),
            _ => None,
        }
    }

    pub fn set_ticket_hint_if_none(&mut self, hint: Option<String>) -> bool {
        let Some(clean) = hint else {
            return false;
        };
        match &mut self.relation {
            PeerRelation::Standing { ticket_hint }
            | PeerRelation::PendingInboundInvite { ticket_hint }
            | PeerRelation::PendingOutboundInvite { ticket_hint } => {
                if ticket_hint.is_none() {
                    *ticket_hint = Some(clean);
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    pub fn set_ticket_hint(&mut self, hint: Option<String>) {
        if let Some(clean) = hint {
            match &mut self.relation {
                PeerRelation::Standing { ticket_hint }
                | PeerRelation::PendingInboundInvite { ticket_hint }
                | PeerRelation::PendingOutboundInvite { ticket_hint } => {
                    *ticket_hint = Some(clean);
                }
                _ => {}
            }
        }
    }

    #[inline]
    #[must_use]
    pub const fn blocked_at_ms(&self) -> u64 {
        match self.relation {
            PeerRelation::Blocked { blocked_at_ms, .. } => blocked_at_ms,
            _ => 0,
        }
    }

    #[inline]
    #[must_use]
    pub fn blocked_devices(&self) -> &[[u8; 32]] {
        match &self.relation {
            PeerRelation::Blocked { devices, .. } => devices.as_slice(),
            _ => &[],
        }
    }

    #[inline]
    #[must_use]
    pub fn dissolved_devices(&self) -> &[[u8; 32]] {
        match &self.relation {
            PeerRelation::Dissolved { devices } => devices.as_slice(),
            _ => &[],
        }
    }

    #[inline]
    #[must_use]
    pub fn dissolved_watermark_tuple(&self) -> Option<(u64, u32, bool)> {
        let flag = match self.relation {
            PeerRelation::Dissolved { .. } => true,
            PeerRelation::Blocked { was_dissolved, .. } => was_dissolved,
            _ => false,
        };
        self.friendship_watermark.map(|(ms, log)| (ms, log, flag))
    }

    pub fn transition_to_standing(&mut self, new_ticket_hint: Option<String>) -> bool {
        if self.is_blocked() {
            return false;
        }
        let merged_hint = new_ticket_hint.or_else(|| self.standing_ticket_hint().map(ToString::to_string));
        let next = PeerRelation::Standing {
            ticket_hint: merged_hint,
        };
        let changed = self.relation != next;
        self.relation = next;
        changed
    }

    pub fn transition_to_pending_inbound(&mut self, new_ticket_hint: Option<String>) -> bool {
        if self.is_blocked() {
            return false;
        }
        let merged_hint = new_ticket_hint.or_else(|| self.standing_ticket_hint().map(ToString::to_string));
        let next = PeerRelation::PendingInboundInvite {
            ticket_hint: merged_hint,
        };
        let changed = self.relation != next;
        self.relation = next;
        changed
    }

    pub fn transition_to_pending_outbound(&mut self, new_ticket_hint: Option<String>) -> bool {
        if self.is_blocked() {
            return false;
        }
        let merged_hint = new_ticket_hint.or_else(|| self.standing_ticket_hint().map(ToString::to_string));
        let next = PeerRelation::PendingOutboundInvite {
            ticket_hint: merged_hint,
        };
        let changed = self.relation != next;
        self.relation = next;
        changed
    }

    pub fn transition_to_soft_followed(&mut self) -> bool {
        if self.is_blocked() || self.is_intro_accepted() {
            return false;
        }
        let changed = self.relation != PeerRelation::SoftFollowed;
        self.relation = PeerRelation::SoftFollowed;
        changed
    }

    pub fn clear_soft_followed(&mut self) -> bool {
        if self.is_soft_followed() {
            self.relation = PeerRelation::None;
            true
        } else {
            false
        }
    }

    /// Deterministically transitions to `Dissolved`, clearing all standing/invite/soft/ticket state.
    pub fn transition_to_dissolved<I: IntoIterator<Item = [u8; 32]>>(&mut self, extra_devices: I) {
        if self.is_blocked() {
            if let PeerRelation::Blocked {
                ref mut was_dissolved,
                ..
            } = self.relation
            {
                *was_dissolved = true;
            }
            self.follow_state = FOLLOW_STATE_UNFOLLOWED;
            return;
        }
        let mut dev_set: std::collections::BTreeSet<[u8; 32]> =
            self.dissolved_devices().iter().copied().collect();
        dev_set.extend(extra_devices);
        self.relation = PeerRelation::Dissolved {
            devices: dev_set.into_iter().collect(),
        };
        self.follow_state = FOLLOW_STATE_UNFOLLOWED;
    }

    /// Clears `Dissolved` state (e.g. after a fresh re-pair or accepted invite), leaving `None` if dissolved.
    pub fn clear_dissolved(&mut self) -> bool {
        if self.is_dissolved() {
            self.relation = PeerRelation::None;
            true
        } else {
            false
        }
    }

    /// Deterministically transitions to `Blocked`, clearing all `Standing`, `Pending*Invite`,
    /// `SoftFollowed`, and `standing_ticket_hint` state so `unblock` never resurrects old relationships.
    pub fn transition_to_blocked<I: IntoIterator<Item = [u8; 32]>>(
        &mut self,
        now_ms: u64,
        extra_devices: I,
    ) {
        let was_dissolved = match self.relation {
            PeerRelation::Dissolved { .. } => true,
            PeerRelation::Blocked { was_dissolved, .. } => was_dissolved,
            _ => false,
        };
        let mut dev_set: std::collections::BTreeSet<[u8; 32]> =
            self.blocked_devices().iter().copied().collect();
        dev_set.extend(extra_devices);
        self.relation = PeerRelation::Blocked {
            blocked_at_ms: now_ms,
            devices: dev_set.into_iter().collect(),
            was_dissolved,
        };
        self.follow_state = FOLLOW_STATE_UNFOLLOWED;
    }

    /// Transitions out of `Blocked` into `Dissolved` (if previously dissolved) or `None`,
    /// returning the prior blocked device IDs without resurrecting any old invites or standing state.
    pub fn transition_unblock(&mut self, now_ms: u64) -> Vec<[u8; 32]> {
        self.unblocked_at_ms = now_ms;
        match std::mem::take(&mut self.relation) {
            PeerRelation::Blocked {
                devices,
                was_dissolved,
                ..
            } => {
                self.relation = if was_dissolved {
                    PeerRelation::Dissolved {
                        devices: Vec::new(),
                    }
                } else {
                    PeerRelation::None
                };
                devices
            }
            other => {
                self.relation = other;
                Vec::new()
            }
        }
    }
}

/// 3-way causal `(base, staged)` snapshot for deferred `ATTR_SELF_PEER_EDGE` persistence
/// across unlocked async boundaries (`SM-22`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredSelfPeerEdge {
    pub base_rel_tag: u8,
    pub base_watermark: Option<(u64, u32)>,
    pub base_reporter_standing_q16: Option<u32>,
    pub staged: SelfPeerEdge,
}

impl DeferredSelfPeerEdge {
    #[inline]
    #[must_use]
    pub fn new(base: &SelfPeerEdge, staged: SelfPeerEdge) -> Self {
        Self {
            base_rel_tag: base.relation_tag(),
            base_watermark: base.friendship_watermark,
            base_reporter_standing_q16: base.reporter_standing_q16,
            staged,
        }
    }

    /// Composes a subsequent deferred transition computed within the same locked ingest batch
    /// on top of `self.staged` while preserving the original `base` snapshot.
    pub fn chain_in_batch(&mut self, next: Self) {
        self.staged = next.reconcile_with_live(&self.staged);
    }

    /// Reconciles `self.staged` against the current `live` [`SelfPeerEdge`] via
    /// [`crate::verified_kernels::reconcile_deferred_self_peer_edge_relation_kernel`],
    /// preserving concurrent foreground user mutations (`Standing`, `Blocked`, `Unblocked`,
    /// `Dissolved`, `muted`, `follow_state`, `closeness_q16`).
    #[must_use]
    pub fn reconcile_with_live(&self, live: &SelfPeerEdge) -> SelfPeerEdge {
        let (has_base_wm, base_wm_ms, base_wm_log) = match self.base_watermark {
            Some((ms, log)) => (true, ms, log),
            None => (false, 0, 0),
        };
        let (has_live_wm, live_wm_ms, live_wm_log) = match live.friendship_watermark {
            Some((ms, log)) => (true, ms, log),
            None => (false, 0, 0),
        };
        let (has_staged_wm, staged_wm_ms, staged_wm_log) = match self.staged.friendship_watermark {
            Some((ms, log)) => (true, ms, log),
            None => (false, 0, 0),
        };
        let (win_rel_tag, win_has_wm, win_wm_ms, win_wm_log) =
            crate::verified_kernels::reconcile_deferred_self_peer_edge_relation_kernel(
                self.base_rel_tag,
                has_base_wm,
                base_wm_ms,
                base_wm_log,
                live.relation_tag(),
                has_live_wm,
                live_wm_ms,
                live_wm_log,
                self.staged.relation_tag(),
                has_staged_wm,
                staged_wm_ms,
                staged_wm_log,
            );

        let staged_wm_newer = has_staged_wm
            && (!has_live_wm || (staged_wm_ms, staged_wm_log) > (live_wm_ms, live_wm_log));
        let mut out = live.clone();
        out.friendship_watermark = win_has_wm.then_some((win_wm_ms, win_wm_log));
        let merged_hint = if staged_wm_newer {
            self.staged
                .standing_ticket_hint()
                .or_else(|| live.standing_ticket_hint())
        } else {
            live.standing_ticket_hint()
                .or_else(|| self.staged.standing_ticket_hint())
        }
        .map(ToString::to_string);

        match win_rel_tag {
            crate::verified_kernels::PEER_REL_NONE => {
                out.relation = PeerRelation::None;
            }
            crate::verified_kernels::PEER_REL_SOFT_FOLLOWED => {
                out.relation = PeerRelation::SoftFollowed;
            }
            crate::verified_kernels::PEER_REL_PENDING_INBOUND => {
                out.relation = PeerRelation::PendingInboundInvite {
                    ticket_hint: merged_hint,
                };
            }
            crate::verified_kernels::PEER_REL_PENDING_OUTBOUND => {
                out.relation = PeerRelation::PendingOutboundInvite {
                    ticket_hint: merged_hint,
                };
            }
            crate::verified_kernels::PEER_REL_STANDING => {
                out.relation = PeerRelation::Standing {
                    ticket_hint: merged_hint,
                };
            }
            crate::verified_kernels::PEER_REL_DISSOLVED => {
                let mut devs: std::collections::BTreeSet<[u8; 32]> =
                    live.dissolved_devices().iter().copied().collect();
                devs.extend(self.staged.dissolved_devices().iter().copied());
                out.relation = PeerRelation::Dissolved {
                    devices: devs.into_iter().collect(),
                };
                out.follow_state = FOLLOW_STATE_UNFOLLOWED;
            }
            _ => {
                let staged_dissolved = matches!(
                    self.staged.relation,
                    PeerRelation::Dissolved { .. }
                        | PeerRelation::Blocked {
                            was_dissolved: true,
                            ..
                        }
                ) && (!has_live_wm
                    || (has_staged_wm
                        && (staged_wm_ms, staged_wm_log) >= (live_wm_ms, live_wm_log)));
                if let PeerRelation::Blocked {
                    ref mut was_dissolved,
                    ..
                } = out.relation
                    && staged_dissolved
                {
                    *was_dissolved = true;
                    out.follow_state = FOLLOW_STATE_UNFOLLOWED;
                }
            }
        }

        if out.introduced_by_root.is_none() {
            out.introduced_by_root = self.staged.introduced_by_root;
        }
        if out.primary_device_hint.is_none() {
            out.primary_device_hint = self.staged.primary_device_hint;
        }
        if out.handle_hint.is_none() || (staged_wm_newer && self.staged.handle_hint.is_some()) {
            out.handle_hint = self.staged.handle_hint.clone().or(out.handle_hint);
        }
        if out.display_name_hint.is_none()
            || (staged_wm_newer && self.staged.display_name_hint.is_some())
        {
            out.display_name_hint = self
                .staged
                .display_name_hint
                .clone()
                .or(out.display_name_hint);
        }
        if out.avatar_cid_hint.is_none() {
            out.avatar_cid_hint = self.staged.avatar_cid_hint.clone();
        }
        if out.bio_hint.is_none() {
            out.bio_hint = self.staged.bio_hint.clone();
        }
        if self.staged.reporter_standing_q16 != self.base_reporter_standing_q16 {
            out.reporter_standing_q16 = self.staged.reporter_standing_q16;
        }
        out
    }
}

/// Pure domain transition outcome for an admitted `ATTR_FRIENDSHIP_DISSOLUTION` tuple (`SM-22`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FriendshipDissolutionEvalOutcome {
    pub policy_dirty: bool,
    pub remove_presence_root: Option<[u8; 32]>,
    pub dissolved_devices_to_purge: Vec<[u8; 32]>,
    pub promote_to_standing_root: Option<[u8; 32]>,
    pub edges_to_persist: Vec<([u8; 32], DeferredSelfPeerEdge)>,
}

/// Evaluates an admitted `ATTR_FRIENDSHIP_DISSOLUTION` tuple against `rel` via the Verus-proven
/// [`crate::verified_kernels::decide_symmetric_friendship_dissolve`] and
/// [`crate::verified_kernels::decide_friendship_state_relation_transition_kernel`] kernels.
#[must_use]
pub fn evaluate_friendship_dissolution_fact_in_rel<F>(
    rel: &SpacetimeRelStore,
    lrid: [u8; 32],
    rec_author: [u8; 32],
    scope_bytes: [u8; 32],
    entity_bytes: [u8; 32],
    rec_ms: u64,
    rec_log: u32,
    fs: &FriendshipDissolutionFacet,
    other_presence_devices: &[[u8; 32]],
    sanitize_ticket: F,
) -> FriendshipDissolutionEvalOutcome
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = FriendshipDissolutionEvalOutcome::default();
    let pair_scope = mycelium_data::SpacetimeScope::pair(&fs.initiator_root, &fs.target_root);
    let expected_eid = derive_friendship_state_record_id(&fs.initiator_root, &fs.target_root);
    let valid_scope_and_author = rec_author == fs.initiator_root
        && fs.initiator_root != fs.target_root
        && scope_bytes == pair_scope
        && entity_bytes == expected_eid;
    let (author_is_pair_member, target_is_other_pair_member, other_root) =
        if valid_scope_and_author && fs.initiator_root == lrid {
            (true, true, fs.target_root)
        } else if valid_scope_and_author && fs.target_root == lrid {
            (true, true, fs.initiator_root)
        } else {
            return out;
        };
    let base = get_self_peer_edge(rel, &other_root);
    let mut edge = base.clone();
    let prior = edge.dissolved_watermark_tuple();
    let (has_prior, prior_ms, prior_log) = match prior {
        Some((ms, log, _)) => (true, ms, log),
        None => (false, 0, 0),
    };
    let (apply, is_dissolved_after) =
        crate::verified_kernels::decide_symmetric_friendship_dissolve(
            author_is_pair_member,
            target_is_other_pair_member,
            has_prior,
            prior_ms,
            prior_log,
            rec_ms,
            rec_log,
            fs.dissolved,
        );
    if !apply {
        return out;
    }
    let state_changed = prior.is_none_or(|(pms, plog, pd)| {
        (pms, plog, pd) != (rec_ms, rec_log, is_dissolved_after)
    });
    let apply_initiator_hints = |e: &mut SelfPeerEdge| {
        if fs.initiator_root != lrid {
            if let Some(ref dn) = fs.initiator_display_name {
                let t = dn.trim();
                if !t.is_empty() {
                    e.display_name_hint = Some(t.to_string());
                }
            }
            if let Some(ref h) = fs.initiator_handle {
                let t = h.trim();
                if !t.is_empty() {
                    e.handle_hint = Some(t.to_string());
                }
            }
            if let Some(ref u) = fs.initiator_ticket_uri
                && let Some(hint) = sanitize_ticket(u)
            {
                e.set_ticket_hint(Some(hint));
            }
        }
    };
    let local_is_target = fs.target_root == lrid && fs.initiator_root != lrid;
    let local_is_initiator = fs.initiator_root == lrid && fs.target_root != lrid;
    let (next_rel_tag, persist_edge) =
        crate::verified_kernels::decide_friendship_state_relation_transition_kernel(
            edge.relation_tag(),
            is_dissolved_after,
            fs.request_pending,
            local_is_target,
            local_is_initiator,
        );
    if persist_edge {
        edge.friendship_watermark = Some((rec_ms, rec_log));
    }
    match next_rel_tag {
        crate::verified_kernels::PEER_REL_DISSOLVED
        | crate::verified_kernels::PEER_REL_BLOCKED
            if persist_edge && is_dissolved_after =>
        {
            let had_pending =
                edge.is_pending_inbound_invite() || edge.is_pending_outbound_invite();
            out.policy_dirty = !edge.is_dissolved() || had_pending;
            let mut purge_set: std::collections::BTreeSet<[u8; 32]> =
                other_presence_devices.iter().copied().collect();
            let had_contact = !purge_set.is_empty();
            purge_set.insert(other_root);
            edge.transition_to_dissolved(purge_set.iter().copied());
            out.remove_presence_root = Some(other_root);
            if state_changed || had_contact {
                out.dissolved_devices_to_purge.extend(purge_set);
            }
            out.edges_to_persist
                .push((other_root, DeferredSelfPeerEdge::new(&base, edge)));
        }
        crate::verified_kernels::PEER_REL_PENDING_INBOUND if persist_edge => {
            let _ = edge.transition_to_pending_inbound(None);
            apply_initiator_hints(&mut edge);
            out.policy_dirty = true;
            out.edges_to_persist
                .push((other_root, DeferredSelfPeerEdge::new(&base, edge)));
        }
        crate::verified_kernels::PEER_REL_PENDING_OUTBOUND if persist_edge => {
            let _ = edge.transition_to_pending_outbound(None);
            out.policy_dirty = true;
            out.edges_to_persist
                .push((other_root, DeferredSelfPeerEdge::new(&base, edge)));
        }
        crate::verified_kernels::PEER_REL_STANDING if persist_edge => {
            if fs.request_pending {
                apply_initiator_hints(&mut edge);
                out.edges_to_persist
                    .push((other_root, DeferredSelfPeerEdge::new(&base, edge)));
            } else {
                out.policy_dirty =
                    edge.is_quarantined_or_non_standing() || !edge.is_intro_accepted();
                let _ = edge.transition_to_standing(None);
                apply_initiator_hints(&mut edge);
                out.promote_to_standing_root = Some(other_root);
                for (sr, se_base) in all_self_peer_edges(rel) {
                    if sr != other_root && se_base.dissolved_devices().contains(&other_root) {
                        let mut se = se_base.clone();
                        se.clear_dissolved();
                        out.edges_to_persist
                            .push((sr, DeferredSelfPeerEdge::new(&se_base, se)));
                    }
                }
                out.edges_to_persist
                    .push((other_root, DeferredSelfPeerEdge::new(&base, edge)));
            }
        }
        _ => {}
    }
    out
}

/// `ATTR_SELF_PEER_CLOSENESS`: Vertical 6NF closeness conductance facet (`SelfOnly` scope).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfPeerClosenessFacet {
    pub closeness_q16: u64,
    pub closeness_updated_s: u64,
}

/// `ATTR_SELF_ROTATED_PSK`: Vertical 6NF rotated standing pairing invite PSK (`SelfOnly` scope).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfRotatedPskFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_invite_psk: Option<[u8; 32]>,
}

/// `ATTR_SELF_CHANNEL_EDGE`: Local user's per-channel pin, archive, clear, and read watermarks (`SelfOnly` scope).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfChannelEdge {
    pub channel_id: String,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_unix_s: Option<u64>,
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_unix_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_watermark: Option<(u64, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_read_watermark: Option<(u64, u32)>,
}

/// `ATTR_SELF_PURGED_ENTITY`: Local user's hard-purge marker for a specific entity (`SelfOnly` scope).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfPurgedEntity {
    pub purged: bool,
}

const fn default_true() -> bool {
    true
}

/// `ATTR_SELF_PREFS`: Singleton local user preferences (`SelfOnly` scope).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfPrefs {
    pub read_receipts_enabled: bool,
    pub emoji_sex_code: u8,
    pub emoji_skin_tone_code: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exodus_contacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub muted_handles: Vec<String>,
    /// Ambient Local proximity board opt-in (`true` by default; users may opt out).
    #[serde(default = "default_true")]
    pub local_board_opted_in: bool,
    /// Whether Local board posts default to accountable pseudonymity (`true` by default).
    #[serde(default = "default_true")]
    pub local_default_pseudonymous: bool,
    /// Opt-in civic tribunal evaluator enrollment (strictly `false` by default).
    #[serde(default)]
    pub civic_review_opted_in: bool,
    /// Orthogonal non-transferable Correlated Agreement (`CA`) standing state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub civic_evaluator_standing: Option<mycelium_trust::CivicEvaluatorStanding>,
    /// Optional rotated standing pairing invite PSK persisted across sibling devices (`SelfOnly`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_invite_psk: Option<[u8; 32]>,
    /// Local user's own 2-strike tribunal reporter standing (`Q16`, `None => 65_536`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_reporter_standing_q16: Option<u32>,
    /// Persisted finalized tribunal case IDs already accounted toward reporter standing (`SM-22`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounted_verdict_cases: Vec<[u8; 32]>,
    /// Persisted per-group monotonic governance epochs (`SM-39`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_governance_epochs: Vec<([u8; 32], u64)>,
}

impl Default for SelfPrefs {
    fn default() -> Self {
        Self {
            read_receipts_enabled: true,
            emoji_sex_code: 0,
            emoji_skin_tone_code: 0,
            exodus_contacts: Vec::new(),
            muted_handles: Vec::new(),
            local_board_opted_in: true,
            local_default_pseudonymous: true,
            civic_review_opted_in: false,
            civic_evaluator_standing: None,
            rotated_invite_psk: None,
            local_reporter_standing_q16: None,
            accounted_verdict_cases: Vec::new(),
            group_governance_epochs: Vec::new(),
        }
    }
}

impl SelfPrefs {
    #[must_use]
    pub fn has_accounted_verdict(&self, case_id: &[u8; 32]) -> bool {
        self.accounted_verdict_cases.contains(case_id)
    }

    pub fn record_accounted_verdict(&mut self, case_id: [u8; 32]) -> bool {
        if self.accounted_verdict_cases.contains(&case_id) {
            return false;
        }
        if self.accounted_verdict_cases.len() >= 4_096 {
            self.accounted_verdict_cases.remove(0);
        }
        self.accounted_verdict_cases.push(case_id);
        true
    }

    #[must_use]
    pub fn governance_epoch_for_group(&self, group_id: &[u8; 32]) -> Option<u64> {
        self.group_governance_epochs
            .iter()
            .find_map(|(gid, ep)| (gid == group_id).then_some(*ep))
    }

    pub fn set_governance_epoch_for_group(&mut self, group_id: [u8; 32], epoch: u64) -> bool {
        if let Some((_, existing)) = self
            .group_governance_epochs
            .iter_mut()
            .find(|(gid, _)| *gid == group_id)
        {
            let next = (*existing).max(epoch);
            let changed = next != *existing;
            *existing = next;
            return changed;
        }
        self.group_governance_epochs.push((group_id, epoch));
        true
    }
}

/// `ATTR_SELF_SCOPE_AUTH`: Unified local user capability grants and Tier-1 secret
/// for both Groups and Events (`SelfOnly` scope).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfScopeAuth {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cap_proof_cbor: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_grants_cbor: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_certs: Vec<([u8; 32], Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1_secret: Option<[u8; 32]>,
    #[serde(default)]
    pub is_group: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkin_seed: Option<[u8; 32]>,
}

// ---------------------------------------------------------------------------
// Typed `RelWireFact` Builders with Automatic Covering-Index Edge Attachment
// ---------------------------------------------------------------------------

use super::rel_codec::{finalize_rel_fact, finalize_rel_fact_preserving, map_rel_err};

pub const PROFILE_META_KNOWN_KEYS: &[&str] = &["handle", "display_name", "bio", "profile_revision"];

pub const SELF_PEER_EDGE_KNOWN_KEYS: &[&str] = &[
    "relation",
    "friendship_watermark",
    "follow_state",
    "muted",
    "blocked",
    "dissolved",
    "dissolved_watermark",
    "dissolved_devices",
    "unblocked_at_ms",
    "blocked_at_ms",
    "blocked_devices",
    "closeness_q16",
    "closeness_updated_s",
    "introduced_by_root",
    "soft_followed",
    "intro_accepted",
    "handle_hint",
    "display_name_hint",
    "avatar_cid_hint",
    "bio_hint",
    "standing_ticket_hint",
    "primary_device_hint",
    "pending_inbound_invite",
    "pending_outbound_invite",
    "last_report_signal_ms",
    "reporter_standing_q16",
];

pub const SELF_CHANNEL_EDGE_KNOWN_KEYS: &[&str] = &[
    "channel_id",
    "pinned",
    "pinned_unix_s",
    "archived",
    "archived_unix_s",
    "clear_watermark",
    "local_read_watermark",
];

pub const SELF_PREFS_KNOWN_KEYS: &[&str] = &[
    "read_receipts_enabled",
    "emoji_sex_code",
    "emoji_skin_tone_code",
    "exodus_contacts",
    "muted_handles",
    "local_board_opted_in",
    "local_default_pseudonymous",
    "civic_review_opted_in",
    "civic_evaluator_standing",
    "rotated_invite_psk",
    "local_reporter_standing_q16",
    "accounted_verdict_cases",
    "group_governance_epochs",
];

pub fn build_content_anchor_fact(
    content_id: [u8; 32],
    author_root: [u8; 32],
    anchor: &ContentAnchor,
) -> Result<RelWireFact, UiError> {
    let mut edges = Vec::with_capacity(8 + anchor.mentions.len());
    edges.push(RelEdgeRef {
        kind: EDGE_AUTHOR,
        target: author_root,
    });
    match &anchor.surface {
        ContentSurface::FeedPost {
            reply_to,
            group_id,
            is_local_island,
            ..
        } => {
            if let Some(pid) = reply_to {
                edges.push(RelEdgeRef {
                    kind: EDGE_PARENT,
                    target: *pid,
                });
            }
            if let Some(gid) = group_id {
                edges.push(RelEdgeRef {
                    kind: EDGE_GROUP,
                    target: *gid,
                });
            }
            if *is_local_island {
                edges.push(RelEdgeRef {
                    kind: EDGE_LOCAL_WINDOW,
                    target: LOCAL_BOARD_WINDOW_TARGET,
                });
            }
        }
        ContentSurface::Comment {
            root_post_id,
            parent_id,
        } => {
            edges.push(RelEdgeRef {
                kind: EDGE_ROOT,
                target: *root_post_id,
            });
            edges.push(RelEdgeRef {
                kind: EDGE_PARENT,
                target: *parent_id,
            });
        }
        ContentSurface::WallNote { wall_owner } => {
            edges.push(RelEdgeRef {
                kind: EDGE_ROOT,
                target: *wall_owner,
            });
        }
        ContentSurface::ChatMsg {
            channel_scope,
            channel_kind,
            reply_to,
            ..
        } => {
            edges.push(RelEdgeRef {
                kind: EDGE_CHANNEL,
                target: *channel_scope,
            });
            if let ChannelKind::Event(event_id) = channel_kind {
                edges.push(RelEdgeRef {
                    kind: EDGE_EVENT,
                    target: *event_id,
                });
            } else if let ChannelKind::Group(group_id) = channel_kind {
                edges.push(RelEdgeRef {
                    kind: EDGE_GROUP,
                    target: *group_id,
                });
            }
            if let Some(rid) = reply_to {
                edges.push(RelEdgeRef {
                    kind: EDGE_PARENT,
                    target: *rid,
                });
            }
        }
        ContentSurface::Unknown { .. } => {}
    }
    if let Some(rid) = anchor.repost_of {
        edges.push(RelEdgeRef {
            kind: EDGE_QUOTE,
            target: rid,
        });
    }
    if let Some(ref q) = anchor.quote_of {
        edges.push(RelEdgeRef {
            kind: EDGE_QUOTE,
            target: q.target_id,
        });
        if let Some(ref fm) = q.fallback_media {
            edges.push(RelEdgeRef {
                kind: EDGE_MEDIA_CID,
                target: fm.cid.0,
            });
        }
    }
    if let Some(ref m) = anchor.media {
        edges.push(RelEdgeRef {
            kind: EDGE_MEDIA_CID,
            target: m.cid.0,
        });
    }
    for m in &anchor.mentions {
        edges.push(RelEdgeRef {
            kind: EDGE_MENTION,
            target: m.target_root,
        });
    }
    finalize_rel_fact(ATTR_CONTENT_ANCHOR, content_id, 0, edges, anchor)
}

pub fn build_profile_meta_fact(
    author_root: [u8; 32],
    meta: &ProfileMetaFacet,
) -> Result<RelWireFact, UiError> {
    build_profile_meta_fact_preserving(None, author_root, meta)
}

pub fn build_profile_meta_fact_preserving(
    prev_cbor: Option<&[u8]>,
    author_root: [u8; 32],
    meta: &ProfileMetaFacet,
) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef { kind: EDGE_AUTHOR, target: author_root }];
    finalize_rel_fact_preserving(
        ATTR_PROFILE_META,
        author_root,
        meta.profile_revision,
        edges,
        prev_cbor,
        PROFILE_META_KNOWN_KEYS,
        meta,
    )
}

pub fn build_profile_meta_fact_in_rel(
    rel: &SpacetimeRelStore,
    author_root: [u8; 32],
    meta: &ProfileMetaFacet,
) -> Result<RelWireFact, UiError> {
    let prev = rel
        .first_entity_attr_fact(&author_root, ATTR_PROFILE_META)
        .map(|f| &*f.value_bytes);
    build_profile_meta_fact_preserving(prev, author_root, meta)
}

pub fn build_profile_media_fact(
    author_root: [u8; 32],
    media: &ProfileMediaFacet,
) -> Result<RelWireFact, UiError> {
    let mut edges = vec![RelEdgeRef { kind: EDGE_AUTHOR, target: author_root }];
    if let Some(ref av) = media.avatar {
        edges.push(RelEdgeRef { kind: EDGE_MEDIA_CID, target: av.cid.0 });
    }
    if let Some(ref bn) = media.banner {
        edges.push(RelEdgeRef { kind: EDGE_MEDIA_CID, target: bn.cid.0 });
    }
    finalize_rel_fact(ATTR_PROFILE_MEDIA, author_root, 0, edges, media)
}

pub fn build_channel_meta_fact(
    channel_scope: [u8; 32],
    meta: &ChannelMetaFacet,
) -> Result<RelWireFact, UiError> {
    let mut edges = Vec::with_capacity(2 + meta.member_roots.len());
    edges.push(RelEdgeRef { kind: EDGE_CHANNEL, target: channel_scope });
    if let ChannelKind::Event(event_id) = meta.kind {
        edges.push(RelEdgeRef { kind: EDGE_EVENT, target: event_id });
    } else if let ChannelKind::Group(group_id) = meta.kind {
        edges.push(RelEdgeRef { kind: EDGE_GROUP, target: group_id });
    }
    for &m in &meta.member_roots {
        edges.push(RelEdgeRef { kind: EDGE_PEER, target: m });
    }
    finalize_rel_fact(ATTR_CHANNEL_META, channel_scope, 0, edges, meta)
}

pub fn build_reaction_fact(
    target_entity_id: [u8; 32],
    reactor_root: [u8; 32],
    reaction: &ReactionFacet,
) -> Result<RelWireFact, UiError> {
    let mut edges = vec![
        RelEdgeRef { kind: EDGE_PARENT, target: target_entity_id },
        RelEdgeRef { kind: EDGE_AUTHOR, target: reactor_root },
    ];
    if let Some(cs) = reaction.channel_scope {
        edges.push(RelEdgeRef { kind: EDGE_CHANNEL, target: cs });
    }
    finalize_rel_fact(ATTR_REACTION, target_entity_id, 0, edges, reaction)
}

pub fn build_receipt_watermark_fact(
    channel_scope: [u8; 32],
    reader_root: [u8; 32],
    wm: &ReceiptWatermark,
) -> Result<RelWireFact, UiError> {
    let scalar = pack_receipt_watermark_scalar(wm.delivered_up_to, wm.read_up_to);
    let edges = vec![
        RelEdgeRef { kind: EDGE_CHANNEL, target: channel_scope },
        RelEdgeRef { kind: EDGE_AUTHOR, target: reader_root },
    ];
    finalize_rel_fact(ATTR_RECEIPT_WATERMARK, channel_scope, scalar, edges, wm)
        .map(|wf| wf.with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64))
}

pub fn build_event_anchor_fact(
    event_id: [u8; 32],
    ev: &EventAnchor,
) -> Result<RelWireFact, UiError> {
    let mut edges = Vec::with_capacity(2 + ev.invited_roots.len() + ev.mentions.len());
    edges.push(RelEdgeRef { kind: EDGE_AUTHOR, target: ev.host_root });
    for &inv in &ev.invited_roots {
        edges.push(RelEdgeRef { kind: EDGE_PEER, target: inv });
    }
    for m in &ev.mentions {
        edges.push(RelEdgeRef { kind: EDGE_MENTION, target: m.target_root });
    }
    if let Some(gid) = ev.parent_group {
        edges.push(RelEdgeRef { kind: EDGE_GROUP, target: gid });
    }
    if ev.is_local_island {
        edges.push(RelEdgeRef { kind: EDGE_LOCAL_WINDOW, target: LOCAL_BOARD_WINDOW_TARGET });
    }
    finalize_rel_fact(ATTR_EVENT_ANCHOR, event_id, 0, edges, ev)
}

pub fn build_event_venue_fact(
    event_id: [u8; 32],
    venue: &EventVenueFacet,
) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef { kind: EDGE_EVENT, target: event_id }];
    RelWireFact::new_cbor(ATTR_EVENT_VENUE, event_id, 0, edges, venue).map_err(map_rel_err)
}

pub fn build_event_rsvp_fact(
    event_id: [u8; 32],
    guest_root: [u8; 32],
    rsvp: &EventRsvpFacet,
) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef { kind: EDGE_EVENT, target: event_id },
        RelEdgeRef { kind: EDGE_AUTHOR, target: guest_root },
    ];
    finalize_rel_fact(ATTR_EVENT_RSVP, event_id, u64::from(rsvp.status_code), edges, rsvp)
}

pub fn build_event_checkin_fact(
    event_id: [u8; 32],
    attendee_root: [u8; 32],
    proof_sig: Vec<u8>,
) -> Result<RelWireFact, UiError> {
    let facet = EventCheckInFacet {
        event_id,
        attendee_root,
        proof_sig,
    };
    let edges = vec![
        RelEdgeRef { kind: EDGE_EVENT, target: event_id },
        RelEdgeRef { kind: EDGE_AUTHOR, target: attendee_root },
    ];
    finalize_rel_fact(ATTR_EVENT_CHECKIN, event_id, 0, edges, &facet)
}

pub fn build_group_induction_fact(f: &GroupInductionFacet) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef { kind: EDGE_GROUP, target: f.group_id },
        RelEdgeRef { kind: EDGE_AUTHOR, target: f.inductor_root },
        RelEdgeRef { kind: EDGE_PEER, target: f.candidate_root },
    ];
    finalize_rel_fact(
        ATTR_GROUP_INDUCTION,
        f.induction_id,
        u64::from(f.status_code),
        edges,
        f,
    )
    .map(|wf| wf.with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64))
}

pub fn build_introduction_fact(
    intro_id: [u8; 32],
    intro: &IntroductionFacet,
) -> Result<RelWireFact, UiError> {
    let edges = vec![
        RelEdgeRef { kind: EDGE_AUTHOR, target: intro.introducer_root },
        RelEdgeRef { kind: EDGE_PEER, target: intro.party_a_root },
        RelEdgeRef { kind: EDGE_PEER, target: intro.party_b_root },
    ];
    finalize_rel_fact(ATTR_INTRODUCTION, intro_id, u64::from(intro.status_code), edges, intro)
        .map(|wf| wf.with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64))
}

pub fn build_friendship_dissolution_fact(
    fs: &FriendshipDissolutionFacet,
) -> Result<RelWireFact, UiError> {
    let (min_r, max_r) = sorted_root_pair(fs.initiator_root, fs.target_root);
    let edges = vec![
        RelEdgeRef { kind: EDGE_PEER, target: min_r },
        RelEdgeRef { kind: EDGE_PEER, target: max_r },
    ];
    finalize_rel_fact(ATTR_FRIENDSHIP_DISSOLUTION, min_r, u64::from(fs.dissolved), edges, fs)
}

/// Builds the wire `ATTR_CAS_BLOB` fact carrying raw bytes (zero `EDGE_MEDIA_CID` edges so CAS GC
/// refcounts track only live content/profile/edge references).
pub fn build_cas_blob_wire_fact(blob: &CasBlobWire) -> Result<RelWireFact, UiError> {
    RelWireFact::new_cbor(ATTR_CAS_BLOB, blob.cid.0, blob.bytes.len() as u64, Vec::new(), blob)
        .map(|wf| wf.with_lattice_law(REL_LATTICE_IMMUTABLE))
        .map_err(map_rel_err)
}

/// Builds the lightweight in-RAM `ATTR_CAS_BLOB` stub stored in `SpacetimeRelStore` after
/// persisting bytes into `<vault_dir>/cas_store/`.
pub fn build_cas_blob_stub_fact(
    cid: Cid,
    mime: String,
    byte_len: u32,
) -> Result<RelWireFact, UiError> {
    let stub = CasBlobStub {
        cid,
        mime,
        byte_len,
    };
    RelWireFact::new_cbor(ATTR_CAS_BLOB, cid.0, u64::from(byte_len), Vec::new(), &stub)
        .map(|wf| wf.with_lattice_law(REL_LATTICE_IMMUTABLE))
        .map_err(map_rel_err)
}

pub fn build_self_peer_edge_fact(
    peer_root: [u8; 32],
    edge: &SelfPeerEdge,
) -> Result<RelWireFact, UiError> {
    build_self_peer_edge_fact_preserving(None, peer_root, edge)
}

pub fn build_self_peer_edge_fact_preserving(
    prev_cbor: Option<&[u8]>,
    peer_root: [u8; 32],
    edge: &SelfPeerEdge,
) -> Result<RelWireFact, UiError> {
    let mut edges = vec![RelEdgeRef { kind: EDGE_PEER, target: peer_root }];
    if let Some(ref av) = edge.avatar_cid_hint {
        edges.push(RelEdgeRef { kind: EDGE_MEDIA_CID, target: av.cid.0 });
    }
    finalize_rel_fact_preserving(
        ATTR_SELF_PEER_EDGE,
        peer_root,
        0,
        edges,
        prev_cbor,
        SELF_PEER_EDGE_KNOWN_KEYS,
        edge,
    )
}

pub fn build_self_peer_edge_fact_in_rel(
    rel: &SpacetimeRelStore,
    peer_root: [u8; 32],
    edge: &SelfPeerEdge,
) -> Result<RelWireFact, UiError> {
    let prev = rel
        .first_entity_attr_fact(&peer_root, ATTR_SELF_PEER_EDGE)
        .map(|f| &*f.value_bytes);
    build_self_peer_edge_fact_preserving(prev, peer_root, edge)
}

pub fn build_self_peer_closeness_fact(
    peer_root: [u8; 32],
    facet: &SelfPeerClosenessFacet,
) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef {
        kind: EDGE_PEER,
        target: peer_root,
    }];
    finalize_rel_fact(
        ATTR_SELF_PEER_CLOSENESS,
        peer_root,
        facet.closeness_q16,
        edges,
        facet,
    )
}

pub fn build_self_rotated_psk_fact(facet: &SelfRotatedPskFacet) -> Result<RelWireFact, UiError> {
    RelWireFact::new_cbor(ATTR_SELF_ROTATED_PSK, [0u8; 32], 0, Vec::new(), facet)
        .map_err(map_rel_err)
}

pub fn build_self_channel_edge_fact(
    channel_scope: [u8; 32],
    edge: &SelfChannelEdge,
) -> Result<RelWireFact, UiError> {
    build_self_channel_edge_fact_preserving(None, channel_scope, edge)
}

pub fn build_self_channel_edge_fact_preserving(
    prev_cbor: Option<&[u8]>,
    channel_scope: [u8; 32],
    edge: &SelfChannelEdge,
) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef {
        kind: EDGE_CHANNEL,
        target: channel_scope,
    }];
    finalize_rel_fact_preserving(
        ATTR_SELF_CHANNEL_EDGE,
        channel_scope,
        0,
        edges,
        prev_cbor,
        SELF_CHANNEL_EDGE_KNOWN_KEYS,
        edge,
    )
}

pub fn build_self_channel_edge_fact_in_rel(
    rel: &SpacetimeRelStore,
    channel_scope: [u8; 32],
    edge: &SelfChannelEdge,
) -> Result<RelWireFact, UiError> {
    let prev = rel
        .first_entity_attr_fact(&channel_scope, ATTR_SELF_CHANNEL_EDGE)
        .map(|f| &*f.value_bytes);
    build_self_channel_edge_fact_preserving(prev, channel_scope, edge)
}

pub fn build_self_purged_entity_fact(
    target_entity_id: [u8; 32],
    purged: &SelfPurgedEntity,
) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef {
        kind: EDGE_PARENT,
        target: target_entity_id,
    }];
    RelWireFact::new_cbor(
        ATTR_SELF_PURGED_ENTITY,
        target_entity_id,
        u64::from(purged.purged),
        edges,
        purged,
    )
    .map_err(map_rel_err)
}

pub fn build_self_prefs_fact(prefs: &SelfPrefs) -> Result<RelWireFact, UiError> {
    build_self_prefs_fact_preserving(None, prefs)
}

pub fn build_self_prefs_fact_preserving(
    prev_cbor: Option<&[u8]>,
    prefs: &SelfPrefs,
) -> Result<RelWireFact, UiError> {
    finalize_rel_fact_preserving(
        ATTR_SELF_PREFS,
        [0u8; 32],
        0,
        Vec::new(),
        prev_cbor,
        SELF_PREFS_KNOWN_KEYS,
        prefs,
    )
}

pub fn build_self_prefs_fact_in_rel(
    rel: &SpacetimeRelStore,
    prefs: &SelfPrefs,
) -> Result<RelWireFact, UiError> {
    let prev = rel
        .first_entity_attr_fact(&[0u8; 32], ATTR_SELF_PREFS)
        .map(|f| &*f.value_bytes);
    build_self_prefs_fact_preserving(prev, prefs)
}

/// Losslessly merges any unknown CBOR map fields from an existing tuple in `rel` onto `wf`
/// when `wf.attr` is `ATTR_SELF_PEER_EDGE`, `ATTR_SELF_PREFS`, `ATTR_SELF_CHANNEL_EDGE`, or `ATTR_PROFILE_META`.
pub fn preserve_unknown_fields_in_rel(rel: &SpacetimeRelStore, wf: &mut RelWireFact) {
    let known_keys: &[&str] = if wf.attr == ATTR_SELF_PEER_EDGE {
        SELF_PEER_EDGE_KNOWN_KEYS
    } else if wf.attr == ATTR_SELF_PREFS {
        SELF_PREFS_KNOWN_KEYS
    } else if wf.attr == ATTR_SELF_CHANNEL_EDGE {
        SELF_CHANNEL_EDGE_KNOWN_KEYS
    } else if wf.attr == ATTR_PROFILE_META {
        PROFILE_META_KNOWN_KEYS
    } else {
        return;
    };
    let Some(prev) = rel
        .first_entity_attr_fact(&wf.primary_entity, wf.attr)
        .filter(|f| !f.is_tombstone && !f.value_bytes.is_empty())
    else {
        return;
    };
    if let Ok(cur_val) = ciborium::from_reader::<ciborium::Value, _>(wf.value_bytes.as_slice())
        && let Ok(merged) = mycelium_data::relational::cbor_encode_preserving_unknown_map_fields(
            Some(&*prev.value_bytes),
            known_keys,
            &cur_val,
        )
    {
        wf.value_bytes = merged;
    }
}

pub fn build_group_anchor_fact(
    group_id: [u8; 32],
    anchor: &GroupAnchor,
) -> Result<RelWireFact, UiError> {
    let mut edges = vec![
        RelEdgeRef { kind: EDGE_GROUP, target: group_id },
        RelEdgeRef { kind: EDGE_AUTHOR, target: anchor.founder_root },
    ];
    if let Some(ref av) = anchor.avatar {
        edges.push(RelEdgeRef { kind: EDGE_MEDIA_CID, target: av.cid.0 });
    }
    if let Some(ref bn) = anchor.banner {
        edges.push(RelEdgeRef { kind: EDGE_MEDIA_CID, target: bn.cid.0 });
    }
    finalize_rel_fact(ATTR_GROUP_ANCHOR, group_id, 0, edges, anchor)
}

pub fn build_group_member_fact(member: &GroupMemberFacet) -> Result<RelWireFact, UiError> {
    let primary_entity = group_member_entity_id(member.group_id, member.member_root);
    let edges = vec![
        RelEdgeRef { kind: EDGE_GROUP, target: member.group_id },
        RelEdgeRef { kind: EDGE_PEER, target: member.member_root },
        RelEdgeRef { kind: EDGE_VOUCHER, target: member.vouched_by_root },
    ];
    finalize_rel_fact(ATTR_GROUP_MEMBER, primary_entity, u64::from(member.active), edges, member)
}

pub fn build_self_scope_auth_fact(
    scope_entity_id: [u8; 32],
    auth: &SelfScopeAuth,
) -> Result<RelWireFact, UiError> {
    let edges = vec![RelEdgeRef {
        kind: if auth.is_group { EDGE_GROUP } else { EDGE_EVENT },
        target: scope_entity_id,
    }];
    RelWireFact::new_cbor(ATTR_SELF_SCOPE_AUTH, scope_entity_id, 0, edges, auth).map_err(map_rel_err)
}

/// Encode a `RelWireFact` into the `MYR5` binary wire envelope.
pub fn encode_rel_wire_fact(fact: &RelWireFact) -> Result<Vec<u8>, UiError> {
    fact.encode_wire().map_err(map_rel_err)
}

/// Decode a `MYR5` binary wire envelope into a `RelWireFact`.
pub fn decode_rel_wire_fact(bytes: &[u8]) -> Result<RelWireFact, UiError> {
    RelWireFact::decode_wire(bytes).map_err(map_rel_err)
}

/// Returns the deterministic CAS blob record ID for a `Cid`.
#[must_use]
pub fn cas_blob_record_id(cid: &Cid) -> [u8; 32] {
    derive_cas_blob_record_id(cid)
}

#[must_use]
pub fn get_self_prefs(rel: &SpacetimeRelStore) -> SelfPrefs {
    let prefs_fact = rel
        .first_entity_attr_fact(&[0u8; 32], ATTR_SELF_PREFS)
        .filter(|f| !f.is_tombstone);
    let mut prefs: SelfPrefs = prefs_fact
        .and_then(|f| f.decode_value().ok())
        .unwrap_or_default();
    if let Some(psk_fact) = rel
        .first_entity_attr_fact(&[0u8; 32], ATTR_SELF_ROTATED_PSK)
        .filter(|f| !f.is_tombstone)
        && let Ok(psk_facet) = psk_fact.decode_value::<SelfRotatedPskFacet>()
        && prefs_fact.is_none_or(|pf| {
            prefs.rotated_invite_psk.is_none()
                || (psk_fact.hlc_ms, psk_fact.hlc_logical) >= (pf.hlc_ms, pf.hlc_logical)
        })
    {
        prefs.rotated_invite_psk = psk_facet.rotated_invite_psk;
    }
    prefs
}

#[must_use]
pub fn get_self_peer_edge(rel: &SpacetimeRelStore, peer_root: &[u8; 32]) -> SelfPeerEdge {
    let edge_fact = rel
        .first_entity_attr_fact(peer_root, ATTR_SELF_PEER_EDGE)
        .filter(|f| !f.is_tombstone);
    let mut edge: SelfPeerEdge = edge_fact
        .and_then(|f| f.decode_value().ok())
        .unwrap_or_default();
    if let Some(cf_fact) = rel
        .first_entity_attr_fact(peer_root, ATTR_SELF_PEER_CLOSENESS)
        .filter(|f| !f.is_tombstone)
        && let Ok(cf) = cf_fact.decode_value::<SelfPeerClosenessFacet>()
        && (cf.closeness_updated_s >= edge.closeness_updated_s
            || edge_fact.is_none_or(|ef| {
                (cf_fact.hlc_ms, cf_fact.hlc_logical) >= (ef.hlc_ms, ef.hlc_logical)
            }))
    {
        edge.closeness_q16 = cf.closeness_q16;
        edge.closeness_updated_s = cf.closeness_updated_s;
    }
    edge
}

#[must_use]
pub fn all_self_peer_edges(rel: &SpacetimeRelStore) -> Vec<([u8; 32], SelfPeerEdge)> {
    let mut roots: std::collections::BTreeSet<[u8; 32]> = rel
        .attr_facts(ATTR_SELF_PEER_EDGE)
        .into_iter()
        .filter(|f| !f.is_tombstone)
        .map(|f| f.primary_entity)
        .collect();
    for f in rel.attr_facts(ATTR_SELF_PEER_CLOSENESS) {
        if !f.is_tombstone {
            roots.insert(f.primary_entity);
        }
    }
    roots
        .into_iter()
        .map(|rid| (rid, get_self_peer_edge(rel, &rid)))
        .collect()
}

#[must_use]
pub fn content_id_str(record_id: &[u8; 32], anchor: &ContentAnchor) -> String {
    anchor.external_id.clone().unwrap_or_else(|| hex::encode(record_id))
}

#[must_use]
pub fn intro_id_str(record_id: &[u8; 32], intro: &IntroductionFacet) -> String {
    intro.external_id.clone().unwrap_or_else(|| hex::encode(record_id))
}

#[must_use]
pub fn resolve_content_id_str(rel: &SpacetimeRelStore, entity_id: &[u8; 32]) -> String {
    get_content_anchor(rel, entity_id)
        .and_then(|(_, a)| a.external_id)
        .unwrap_or_else(|| hex::encode(entity_id))
}

#[must_use]
pub fn get_self_channel_edge(rel: &SpacetimeRelStore, channel_scope: &[u8; 32]) -> SelfChannelEdge {
    rel.first_entity_attr_fact(channel_scope, ATTR_SELF_CHANNEL_EDGE)
        .and_then(|f| f.decode_value().ok())
        .unwrap_or_default()
}

#[must_use]
pub fn is_entity_locally_purged(rel: &SpacetimeRelStore, entity_id: &[u8; 32]) -> bool {
    rel.first_entity_attr_fact(entity_id, ATTR_SELF_PURGED_ENTITY)
        .and_then(|f| f.decode_value::<SelfPurgedEntity>().ok())
        .is_some_and(|p| p.purged)
}

#[must_use]
pub fn get_self_scope_auth(rel: &SpacetimeRelStore, scope_entity_id: &[u8; 32]) -> Option<SelfScopeAuth> {
    rel.first_entity_attr_fact(scope_entity_id, ATTR_SELF_SCOPE_AUTH)
        .and_then(|f| f.decode_value().ok())
}

#[must_use]
pub fn get_group_anchor<'a>(
    rel: &'a SpacetimeRelStore,
    group_id: &[u8; 32],
) -> Option<(&'a mycelium_data::relational::StoredRelFact, GroupAnchor)> {
    rel.first_entity_attr_fact(group_id, ATTR_GROUP_ANCHOR)
        .and_then(|f| f.decode_value().ok().map(|g| (f, g)))
}

#[must_use]
pub fn is_member_evicted_by_tier2_indictment_at_hlc(
    rel: &SpacetimeRelStore,
    member_root: &[u8; 32],
    gm_hlc_ms: u64,
) -> bool {
    rel.entity_attr_facts(member_root, super::tribunal_schema::ATTR_INDICTMENT_CERT)
        .into_iter()
        .any(|f| {
            f.decode_value::<super::tribunal_schema::IndictmentCertFacet>()
                .is_ok_and(|ic| {
                    crate::verified_kernels::evaluate_tier2_member_vouched_eviction_kernel(
                        f.is_tombstone,
                        ic.cert.accused_peer_id.0 == *member_root,
                        ic.cert.reach_tier.code(),
                        ic.is_permanent,
                        f.hlc_ms,
                        ic.cert.verdict_hlc_ms,
                        ic.expires_at_ms,
                        gm_hlc_ms,
                    )
                })
        })
}

#[must_use]
pub fn has_superseding_group_member_fact(
    rel: &SpacetimeRelStore,
    group_id: &[u8; 32],
    candidate_root: &[u8; 32],
    induction_hlc: (u64, u32),
) -> bool {
    let gm_eid = group_member_entity_id(*group_id, *candidate_root);
    rel.entity_attr_facts(&gm_eid, ATTR_GROUP_MEMBER)
        .into_iter()
        .any(|f| {
            crate::verified_kernels::does_group_member_fact_supersede_induction_kernel(
                f.is_tombstone,
                f.hlc_ms,
                f.hlc_logical,
                induction_hlc.0,
                induction_hlc.1,
            )
        })
}

#[must_use]
pub fn get_active_group_members(rel: &SpacetimeRelStore, group_id: &[u8; 32]) -> Vec<GroupMemberFacet> {
    let is_member_vouched = get_group_anchor(rel, group_id)
        .is_some_and(|(_, ga)| matches!(ga.join_policy, GroupJoinPolicy::MemberVouched { .. }));
    let mut by_member: std::collections::BTreeMap<[u8; 32], ((u64, u32), GroupMemberFacet)> =
        std::collections::BTreeMap::new();
    for f in rel.reverse_fk_facts(group_id, EDGE_GROUP, Some(ATTR_GROUP_MEMBER)) {
        if !f.is_tombstone
            && let Ok(gm) = f.decode_value::<GroupMemberFacet>()
            && gm.group_id == *group_id
        {
            let h = (f.hlc_ms, f.hlc_logical);
            if by_member.get(&gm.member_root).is_none_or(|(prev, _)| h >= *prev) {
                by_member.insert(gm.member_root, (h, gm));
            }
        }
    }
    by_member
        .into_values()
        .filter_map(|(h, gm)| {
            (gm.active
                && (!is_member_vouched
                    || !is_member_evicted_by_tier2_indictment_at_hlc(rel, &gm.member_root, h.0)))
            .then_some(gm)
        })
        .collect()
}

#[must_use]
pub fn get_group_member_role(
    rel: &SpacetimeRelStore,
    group_id: &[u8; 32],
    root_id: &[u8; 32],
) -> Option<GroupRole> {
    let anchor_opt = get_group_anchor(rel, group_id);
    let is_member_vouched = anchor_opt
        .as_ref()
        .is_some_and(|(_, ga)| matches!(ga.join_policy, GroupJoinPolicy::MemberVouched { .. }));
    let eid = group_member_entity_id(*group_id, *root_id);
    if let Some((f, gm)) = rel
        .first_entity_attr_fact(&eid, ATTR_GROUP_MEMBER)
        .filter(|f| !f.is_tombstone)
        .and_then(|f| f.decode_value::<GroupMemberFacet>().ok().map(|gm| (f, gm)))
    {
        return (gm.active
            && (!is_member_vouched
                || !is_member_evicted_by_tier2_indictment_at_hlc(rel, root_id, f.hlc_ms)))
        .then_some(gm.role);
    }
    if let Some((af, ga)) = anchor_opt
        && ga.founder_root == *root_id
        && (!is_member_vouched
            || !is_member_evicted_by_tier2_indictment_at_hlc(rel, root_id, af.hlc_ms))
    {
        return Some(GroupRole::Founder);
    }
    None
}

#[must_use]
pub fn is_active_group_member(rel: &SpacetimeRelStore, group_id: &[u8; 32], root_id: &[u8; 32]) -> bool {
    get_group_member_role(rel, group_id, root_id).is_some()
}

#[must_use]
pub fn get_content_anchor<'a>(
    rel: &'a SpacetimeRelStore,
    content_id: &[u8; 32],
) -> Option<(&'a mycelium_data::relational::StoredRelFact, ContentAnchor)> {
    rel.first_entity_attr_fact(content_id, ATTR_CONTENT_ANCHOR)
        .and_then(|f| f.decode_value().ok().map(|a| (f, a)))
}

#[must_use]
pub fn get_event_anchor<'a>(
    rel: &'a SpacetimeRelStore,
    event_id: &[u8; 32],
) -> Option<(&'a mycelium_data::relational::StoredRelFact, EventAnchor)> {
    rel.first_entity_attr_fact(event_id, ATTR_EVENT_ANCHOR)
        .and_then(|f| f.decode_value().ok().map(|e| (f, e)))
}

#[must_use]
pub fn get_channel_meta<'a>(
    rel: &'a SpacetimeRelStore,
    channel_scope: &[u8; 32],
) -> Option<(&'a mycelium_data::relational::StoredRelFact, ChannelMetaFacet)> {
    rel.first_entity_attr_fact(channel_scope, ATTR_CHANNEL_META)
        .and_then(|f| f.decode_value().ok().map(|m| (f, m)))
}

#[must_use]
pub fn is_peer_blocked(rel: &SpacetimeRelStore, root_or_device: &[u8; 32]) -> bool {
    if get_self_peer_edge(rel, root_or_device).is_blocked() {
        return true;
    }
    all_self_peer_edges(rel)
        .into_iter()
        .any(|(_, e)| e.is_blocked() && e.blocked_devices().contains(root_or_device))
}

#[must_use]
pub fn has_active_inbound_pair_no_contact(
    rel: &SpacetimeRelStore,
    local_root: &[u8; 32],
    peer_root: &[u8; 32],
) -> bool {
    let latest_peer_invite_hlc = rel
        .attr_facts(ATTR_FRIENDSHIP_DISSOLUTION)
        .into_iter()
        .filter(|f| !f.is_tombstone && f.author_root == *peer_root)
        .filter_map(|f| {
            let fs = f.decode_value::<FriendshipDissolutionFacet>().ok()?;
            (fs.initiator_root == *peer_root && fs.target_root == *local_root && !fs.dissolved)
                .then_some((f.hlc_ms, f.hlc_logical))
        })
        .max();
    rel.attr_facts(super::tribunal_schema::ATTR_PAIR_NO_CONTACT)
        .into_iter()
        .any(|f| {
            !f.is_tombstone
                && latest_peer_invite_hlc.is_none_or(|h_inv| (f.hlc_ms, f.hlc_logical) >= h_inv)
                && f.decode_value::<super::tribunal_schema::PairNoContactFacet>()
                    .is_ok_and(|p| p.initiator_root == *peer_root && p.target_root == *local_root && p.active)
        })
}

#[must_use]
pub fn get_receipt_watermark_in_rel(
    rel: &SpacetimeRelStore,
    scope_id: &[u8; 32],
    channel_scope: &[u8; 32],
    reader_root: &[u8; 32],
) -> Option<ReceiptWatermark> {
    let eid = derive_receipt_record_id(channel_scope, reader_root);
    rel.get_record(scope_id, &eid)
        .filter(|f| !f.is_tombstone)
        .and_then(|f| f.decode_value().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_registration_and_automatic_edge_wiring() {
        let mut store = SpacetimeRelStore::new();
        register_social_schema(&mut store);
        assert_eq!(store.attr_law(ATTR_CAS_BLOB), REL_LATTICE_IMMUTABLE);
        assert_eq!(store.attr_law(ATTR_RECEIPT_WATERMARK), REL_LATTICE_MONOTONIC_MAX_U64);
        assert_eq!(store.attr_law(ATTR_INTRODUCTION), REL_LATTICE_MONOTONIC_MAX_U64);
        assert_eq!(store.attr_law(ATTR_CONTENT_ANCHOR), REL_LATTICE_LWW_HLC);
        assert_eq!(store.attr_law(ATTR_EVENT_CHECKIN), REL_LATTICE_LWW_HLC);
        assert_eq!(store.attr_law(ATTR_GROUP_INDUCTION), REL_LATTICE_MONOTONIC_MAX_U64);

        let cid = Cid::from_mime_and_bytes("image/png", b"png-bytes");
        let author = [0x11u8; 32];
        let post_id = [0x22u8; 32];
        let mentioned = [0x33u8; 32];
        let quoted_id = [0x44u8; 32];
        let anchor = ContentAnchor {
            surface: ContentSurface::FeedPost {
                ring: 1,
                reply_to: None,
                group_id: None,
                is_local_island: false,
            },
            body: "Hello @bob".into(),
            repost_of: None,
            quote_of: Some(QuoteRef {
                target_id: quoted_id,
                target_author: mentioned,
                target_hlc_ms: 1_000,
                fallback_body: Some("Quoted".into()),
                fallback_media: Some(MediaRef {
                    cid,
                    mime: "image/png".into(),
                    filename: Some("a.png".into()),
                    width: Some(1),
                    height: Some(1),
                    animated: false,
                }),
            }),
            media: Some(MediaRef {
                cid,
                mime: "image/png".into(),
                filename: Some("a.png".into()),
                width: Some(1),
                height: Some(1),
                animated: false,
            }),
            mentions: vec![MentionRef {
                start_char: 6,
                end_char: 10,
                target_root: mentioned,
            }],
            external_id: None,
            pseudonym_seal_cbor: None,
            pseudonym_label: None,
        };
        let wf = build_content_anchor_fact(post_id, author, &anchor).unwrap();
        let encoded = encode_rel_wire_fact(&wf).unwrap();
        let decoded = decode_rel_wire_fact(&encoded).unwrap();
        assert_eq!(decoded, wf);
        assert!(decoded.edges.contains(&RelEdgeRef { kind: EDGE_AUTHOR, target: author }));
        assert!(decoded.edges.contains(&RelEdgeRef { kind: EDGE_QUOTE, target: quoted_id }));
        assert!(decoded.edges.contains(&RelEdgeRef { kind: EDGE_MENTION, target: mentioned }));
        assert!(decoded.edges.contains(&RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid.0 }));
        // Deduplicated: `cid` appears once in `edges` even when referenced by both `media` and `quote_of.fallback_media`!
        assert_eq!(
            decoded.edges.iter().filter(|e| e.kind == EDGE_MEDIA_CID).count(),
            1
        );

        // Receipt watermark monotonicity (including same-millisecond HLC logical advances & None -> Some((0, 0)))
        let s0 = pack_receipt_watermark_scalar((1_000, 0), None);
        let s0b = pack_receipt_watermark_scalar((1_000, 1), None);
        let s1 = pack_receipt_watermark_scalar((1_000, 1), Some((0, 0)));
        let s2 = pack_receipt_watermark_scalar((1_000, 1), Some((1_000, 0)));
        let s2b = pack_receipt_watermark_scalar((1_000, 1), Some((1_000, 1)));
        let s3 = pack_receipt_watermark_scalar((2_000, 0), Some((1_000, 1)));
        let s4 = pack_receipt_watermark_scalar((2_000, 0), Some((2_000, 0)));
        assert!(s0 < s0b && s0b < s1 && s1 < s2 && s2 < s2b && s2b < s3 && s3 < s4);

        // MYR5 Group, Local Board, and SelfPrefs invariants
        let prefs = SelfPrefs::default();
        assert!(prefs.local_board_opted_in);
        assert!(prefs.local_default_pseudonymous);

        let gid = [0x55u8; 32];
        let member = [0x66u8; 32];
        let voucher = [0x77u8; 32];
        let ga_wf = build_group_anchor_fact(
            gid,
            &GroupAnchor {
                founder_root: author,
                title: "Neighborhood Garden".into(),
                description: "Seed swaps & tool lending".into(),
                avatar: None,
                banner: None,
                join_policy: GroupJoinPolicy::MemberVouched {
                    max_delegation_depth: 2,
                },
                chat_enabled: true,
            },
        )
        .unwrap();
        assert!(ga_wf.edges.contains(&RelEdgeRef { kind: EDGE_GROUP, target: gid }));
        assert!(ga_wf.edges.contains(&RelEdgeRef { kind: EDGE_AUTHOR, target: author }));

        let gm_wf = build_group_member_fact(&GroupMemberFacet {
            group_id: gid,
            member_root: member,
            role: GroupRole::Member,
            vouched_by_root: voucher,
            active: true,
            cap_grant_cbor: vec![1, 2, 3],
        })
        .unwrap();
        assert_eq!(gm_wf.primary_entity, group_member_entity_id(gid, member));
        assert!(gm_wf.edges.contains(&RelEdgeRef { kind: EDGE_GROUP, target: gid }));
        assert!(gm_wf.edges.contains(&RelEdgeRef { kind: EDGE_PEER, target: member }));
        assert!(gm_wf.edges.contains(&RelEdgeRef { kind: EDGE_VOUCHER, target: voucher }));

        let local_wf = build_content_anchor_fact(
            [0x88u8; 32],
            author,
            &ContentAnchor {
                surface: ContentSurface::FeedPost {
                    ring: 1,
                    reply_to: None,
                    group_id: Some(gid),
                    is_local_island: true,
                },
                body: "Free zucchini by the park gate".into(),
                repost_of: None,
                quote_of: None,
                media: None,
                mentions: Vec::new(),
                external_id: None,
                pseudonym_seal_cbor: Some(vec![0xaa]),
                pseudonym_label: Some(format_pseudonym_neighbor_label(&[0x12; 32])),
            },
        )
        .unwrap();
        assert!(local_wf.edges.contains(&RelEdgeRef { kind: EDGE_GROUP, target: gid }));
        assert!(local_wf.edges.contains(&RelEdgeRef {
            kind: EDGE_LOCAL_WINDOW,
            target: LOCAL_BOARD_WINDOW_TARGET
        }));
    }

    #[test]
    fn sm22_legacy_1_1_1_self_peer_edge_migration_and_contradiction_elimination() {
        let peer = [0x33u8; 32];
        // 1. Legacy 1.1.1 CBOR map with contradictory flags (`blocked && pending_inbound_invite && intro_accepted`)
        let legacy_val = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("blocked".into()),
                ciborium::Value::Bool(true),
            ),
            (
                ciborium::Value::Text("blocked_at_ms".into()),
                ciborium::Value::Integer(5_000.into()),
            ),
            (
                ciborium::Value::Text("pending_inbound_invite".into()),
                ciborium::Value::Bool(true),
            ),
            (
                ciborium::Value::Text("intro_accepted".into()),
                ciborium::Value::Bool(true),
            ),
            (
                ciborium::Value::Text("standing_ticket_hint".into()),
                ciborium::Value::Text("myc://pair/legacy-hint".into()),
            ),
            (
                ciborium::Value::Text("dissolved_watermark".into()),
                ciborium::Value::Array(vec![
                    ciborium::Value::Integer(1_234.into()),
                    ciborium::Value::Integer(7.into()),
                    ciborium::Value::Bool(false),
                ]),
            ),
        ]);
        let mut legacy_cbor = Vec::new();
        ciborium::into_writer(&legacy_val, &mut legacy_cbor).unwrap();

        let mut migrated: SelfPeerEdge = ciborium::from_reader(legacy_cbor.as_slice()).unwrap();
        assert!(migrated.is_blocked());
        assert_eq!(migrated.blocked_at_ms(), 5_000);
        assert!(!migrated.is_pending_inbound_invite());
        assert!(!migrated.is_intro_accepted());
        assert_eq!(migrated.standing_ticket_hint(), None);
        assert_eq!(migrated.friendship_watermark, Some((1_234, 7)));

        // Unblocking transitions cleanly to `PeerRelation::None`, NEVER resurrecting old invites or friendship,
        // and `build_self_peer_edge_fact_preserving` overwrites all legacy 1.1.1 boolean keys!
        let _ = migrated.transition_unblock(9_000);
        assert_eq!(migrated.relation, PeerRelation::None);
        assert!(!migrated.is_blocked());
        assert!(!migrated.is_intro_accepted());
        assert!(!migrated.is_pending_inbound_invite());
        let preserved =
            build_self_peer_edge_fact_preserving(Some(&legacy_cbor), peer, &migrated).unwrap();
        let redecoded: SelfPeerEdge =
            ciborium::from_reader(preserved.value_bytes.as_slice()).unwrap();
        assert_eq!(redecoded.relation, PeerRelation::None);
        assert_eq!(redecoded.unblocked_at_ms, 9_000);
        assert_eq!(redecoded.standing_ticket_hint(), None);
    }

    #[test]
    fn tier2_indictment_member_vouched_group_eviction_commutes_and_supersedes_induction() {
        use crate::domain::tribunal_schema::{IndictmentCertFacet, build_indictment_cert_fact};
        use mycelium_crypto::PeerId;
        use mycelium_trust::{IndictmentCert, ReachTier};

        let founder = [0xA1u8; 32];
        let accused = [0xB2u8; 32];
        let mv_gid = [0xC3u8; 32];
        let io_gid = [0xD4u8; 32];
        let scope = [0xE5u8; 32];

        let mv_anchor = build_group_anchor_fact(
            mv_gid,
            &GroupAnchor {
                founder_root: founder,
                title: "Vouched Circle".into(),
                description: String::new(),
                avatar: None,
                banner: None,
                join_policy: GroupJoinPolicy::MemberVouched { max_delegation_depth: 4 },
                chat_enabled: true,
            },
        )
        .unwrap();
        let io_anchor = build_group_anchor_fact(
            io_gid,
            &GroupAnchor {
                founder_root: founder,
                title: "Steward Only".into(),
                description: String::new(),
                avatar: None,
                banner: None,
                join_policy: GroupJoinPolicy::StewardInviteOnly,
                chat_enabled: true,
            },
        )
        .unwrap();
        let mv_member = build_group_member_fact(&GroupMemberFacet {
            group_id: mv_gid,
            member_root: accused,
            role: GroupRole::Member,
            vouched_by_root: founder,
            active: true,
            cap_grant_cbor: Vec::new(),
        })
        .unwrap();
        let io_member = build_group_member_fact(&GroupMemberFacet {
            group_id: io_gid,
            member_root: accused,
            role: GroupRole::Member,
            vouched_by_root: founder,
            active: true,
            cap_grant_cbor: Vec::new(),
        })
        .unwrap();
        let cert_facet = IndictmentCertFacet {
            cert: IndictmentCert {
                case_id: [0x11u8; 32],
                accused_peer_id: PeerId(accused),
                category_code: 301,
                verdict_hlc_ms: 10_000,
                reach_tier: ReachTier::Tier2SocialFreeze,
                log_duration_q16: 65_536,
                verified_excerpt_digests: Vec::new(),
                withheld_nullifier_digests: Vec::new(),
                distinct_indicting_clusters: 3,
            },
            primary_entity_id: [0x22u8; 32],
            is_permanent: false,
            duration_ms: 60_000,
            expires_at_ms: 70_000,
            panel_round: 0,
            panel_target_size: 7,
            prior_indictments_k: 0,
            prior_certs: Vec::new(),
            trigger_reports: Vec::new(),
            drafted_jurors: Vec::new(),
            certified_ballots: Vec::new(),
            purge_entity_ids: Vec::new(),
            accused_blind_vertex: [0u8; 16],
            discovery_view: None,
            council_attestation: None,
        };
        let cert_fact = build_indictment_cert_fact(founder, &cert_facet).unwrap();

        let items = [
            ([0x01u8; 32], 5_000u64, mv_anchor),
            (group_member_entity_id(mv_gid, accused), 6_000u64, mv_member.clone()),
            ([0x02u8; 32], 10_000u64, cert_fact),
            ([0x03u8; 32], 5_000u64, io_anchor),
            (group_member_entity_id(io_gid, accused), 6_000u64, io_member),
        ];

        // All 6 permutations of (mv_anchor, mv_member, cert_fact) commute identically!
        for perm in [
            [0usize, 1, 2, 3, 4],
            [0, 2, 1, 3, 4],
            [1, 0, 2, 3, 4],
            [1, 2, 0, 3, 4],
            [2, 0, 1, 3, 4],
            [2, 1, 0, 3, 4],
        ] {
            let mut rel = SpacetimeRelStore::new();
            for idx in perm {
                let (rid, hlc_ms, ref wf) = items[idx];
                let _ = rel.apply_record(scope, rid, founder, hlc_ms, 0, false, 0, Some(wf.clone()));
            }
            assert!(
                !is_active_group_member(&rel, &mv_gid, &accused),
                "Tier-2 SocialFreeze must exclude accused from MemberVouched group regardless of arrival order"
            );
            assert!(
                get_active_group_members(&rel, &mv_gid)
                    .iter()
                    .all(|m| m.member_root != accused)
            );
            assert!(
                is_active_group_member(&rel, &io_gid, &accused),
                "InviteOnly group membership must remain intact under Tier-2 SocialFreeze"
            );
            assert!(has_superseding_group_member_fact(&rel, &mv_gid, &accused, (5_500, 0)));
            assert!(!has_superseding_group_member_fact(&rel, &mv_gid, &accused, (6_000, 1)));
        }

        // Post-expiry re-induction (`hlc_ms >= expires_at_ms && hlc_ms > verdict_hlc_ms`) succeeds cleanly.
        let mut rel = SpacetimeRelStore::new();
        for &(rid, hlc_ms, ref wf) in &items {
            let _ = rel.apply_record(scope, rid, founder, hlc_ms, 0, false, 0, Some(wf.clone()));
        }
        let _ = rel.apply_record(
            scope,
            group_member_entity_id(mv_gid, accused),
            founder,
            75_000,
            0,
            false,
            0,
            Some(mv_member),
        );
        assert!(is_active_group_member(&rel, &mv_gid, &accused));
    }
}
