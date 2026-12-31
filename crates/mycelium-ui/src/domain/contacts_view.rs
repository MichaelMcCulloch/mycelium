// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure 6NF Friends & Peers View Authority (`mycelium-ui::domain::contacts_view`).
//!
//! Computes the canonical Friends / Peers projection strictly via Leapfrog relational join:
//!   `σ_active(ATTR_SELF_PEER_EDGE) ⋈ ATTR_PROFILE_META ⋈ ATTR_PROFILE_MEDIA ⋈ DomainPrincipalPresence`
//!
//! Strictly acyclic domain leaf: imports ONLY from `crate::domain::*`, `crate::aura`,
//! `mycelium_crypto`, `mycelium_data`, and standard types. MUST NEVER import `fabric`,
//! `transport`, `runtime`, `ipc`, `lifecycle`, or `server`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::Engine as _;
use mycelium_crypto::PeerId;
use mycelium_data::{SymbiosomeLedger, derive_canonical_pair_dm_channel};
use mycelium_data::relational::{SpacetimeRelStore, gallop_intersect};
use serde_json::{Map, Value, json};

use crate::domain::conversations::{
    avatar_color_hex_for_seed, normalize_handle_key, short_tag_for_root,
};
use crate::domain::posts::{WallPostJson, initials_for_name};
use crate::domain::social_graph::{
    LivePeerRecord, project_connected_peer_json, project_live_peer_json,
};
use crate::domain::social_schema::{
    ATTR_INTRODUCTION, ATTR_PROFILE_MEDIA, ATTR_PROFILE_META, ATTR_SELF_PEER_CLOSENESS,
    ATTR_SELF_PEER_EDGE, FOLLOW_STATE_FOLLOWED, FOLLOW_STATE_UNFOLLOWED, IntroductionFacet,
    MediaRef, PeerRelation, ProfileMediaFacet, ProfileMetaFacet, SelfPeerClosenessFacet,
    SelfPeerEdge, all_self_peer_edges, get_self_peer_edge, is_peer_blocked,
};
use crate::verified_kernels::{
    INTRO_STATUS_ACCEPTED, INTRO_STATUS_REJECTED, decay_closeness_q16,
    deposit_closeness_impulse_q16, is_emergent_close_friend_q16,
    should_admit_contact_candidate_6nf,
};

/// Pure CBOR extractor for the 32-byte responder `peer_id` (`"p"`) inside a `myc://pair/v1/<b64>`
/// or `#pair/v1/<b64>` URI without coupling `domain` to transport modules.
#[must_use]
pub fn extract_pair_ticket_peer_id(uri: &str) -> Option<[u8; 32]> {
    let trimmed = uri.trim();
    let b64 = trimmed
        .strip_prefix("myc://pair/v1/")
        .or_else(|| trimmed.split_once("#pair/v1/").map(|(_, rest)| rest))?;
    let token = b64
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '>' | ')'))
        .next()?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()?;
    let ciborium::Value::Map(entries) =
        ciborium::from_reader::<ciborium::Value, _>(raw.as_slice()).ok()?
    else {
        return None;
    };
    entries.into_iter().find_map(|(k, v)| match (k, v) {
        (ciborium::Value::Text(s), ciborium::Value::Bytes(b)) if s == "p" && b.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&b);
            (out != [0u8; 32]).then_some(out)
        }
        _ => None,
    })
}

/// Pure domain representation of a principal's live transport presence (decoupled from fabric).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainPrincipalPresence {
    pub root_id: [u8; 32],
    pub primary_device_id: [u8; 32],
    pub device_ids: Vec<[u8; 32]>,
    pub udp_addr: String,
    pub online: bool,
    pub is_soft_bridge: bool,
    pub revoked: bool,
    pub active_device_count: usize,
    pub active_contact_roots: Vec<[u8; 32]>,
    pub mbml_ratio_q16: u32,
    pub display_name_hint: Option<String>,
}

/// Outer-join fallback hints recovered from `ATTR_INTRODUCTION` for offline intro peers
/// whose `ATTR_PROFILE_META` capsule has not yet synchronized.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntroPartyFallback {
    pub peer_id: [u8; 32],
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub ticket_uri: String,
}

/// Shared 6NF outer-join identity projection core:
/// `ProfileMeta ⟕ ProfileMedia ⟕ Presence ⟕ SelfPeerEdge ⟕ IntroHints ⟕ Fallback`.
///
/// Guarantees every projected identity carries canonical non-empty `short_tag`,
/// WCAG-AA `#RRGGBB` `avatar_color_hex`, and 1–2 char `initials`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedIdentityCore {
    pub root_id: [u8; 32],
    pub root_hex: String,
    pub primary_device_id: [u8; 32],
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub short_tag: String,
    pub avatar_color_hex: String,
    pub initials: String,
    pub profile_revision: u64,
    pub is_online: bool,
    pub avatar_ref: Option<MediaRef>,
    pub banner_ref: Option<MediaRef>,
}

/// Resolve a remote principal's canonical identity via the shared 6NF outer-join core.
#[must_use]
pub fn resolve_remote_identity_core(
    root_id: [u8; 32],
    profile_meta: Option<&ProfileMetaFacet>,
    profile_media: Option<&ProfileMediaFacet>,
    edge: &SelfPeerEdge,
    presence: Option<&DomainPrincipalPresence>,
    intro_fallback: Option<&IntroPartyFallback>,
) -> ResolvedIdentityCore {
    let root_hex = hex::encode(root_id);
    let short_tag = short_tag_for_root(&root_id);
    let avatar_color_hex = avatar_color_hex_for_seed(&root_hex);

    let primary_device_id = presence
        .map(|p| p.primary_device_id)
        .filter(|d| *d != [0u8; 32])
        .or_else(|| edge.primary_device_hint.filter(|d| *d != [0u8; 32]))
        .or_else(|| intro_fallback.map(|i| i.peer_id).filter(|d| *d != [0u8; 32]))
        .or_else(|| {
            edge.standing_ticket_hint()
                .and_then(extract_pair_ticket_peer_id)
        })
        .or_else(|| {
            intro_fallback
                .map(|i| i.ticket_uri.as_str())
                .and_then(extract_pair_ticket_peer_id)
        })
        .unwrap_or(root_id);

    let handle = profile_meta
        .map(|m| m.handle.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| edge.handle_hint.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .or_else(|| intro_fallback.map(|i| i.handle.trim()).filter(|s| !s.is_empty()))
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("@{}", &root_hex[..8]));

    let display_name = profile_meta
        .map(|m| m.display_name.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            edge.display_name_hint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            presence
                .and_then(|p| p.display_name_hint.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            intro_fallback
                .map(|i| i.display_name.trim())
                .filter(|s| !s.is_empty())
        })
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if !handle.is_empty() {
                handle.clone()
            } else {
                format!("#{short_tag}")
            }
        });

    let bio = profile_meta
        .map(|m| m.bio.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| edge.bio_hint.as_deref().filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            intro_fallback
                .map(|i| i.bio.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("")
        .to_string();

    let initials = initials_for_name(&display_name, &handle);
    let profile_revision = profile_meta.map_or(0, |m| m.profile_revision);
    let is_online = presence.is_some_and(|p| p.online);
    let avatar_ref = profile_media
        .and_then(|m| m.avatar.clone())
        .or_else(|| edge.avatar_cid_hint.clone());
    let banner_ref = profile_media.and_then(|m| m.banner.clone());

    ResolvedIdentityCore {
        root_id,
        root_hex,
        primary_device_id,
        handle,
        display_name,
        bio,
        short_tag,
        avatar_color_hex,
        initials,
        profile_revision,
        is_online,
        avatar_ref,
        banner_ref,
    }
}

/// Find non-rejected `ATTR_INTRODUCTION` fallback hints for a single `root_id`.
#[must_use]
pub fn find_intro_party_fallback(
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
) -> Option<IntroPartyFallback> {
    rel.attr_facts(ATTR_INTRODUCTION).into_iter().find_map(|f| {
        if f.is_tombstone {
            return None;
        }
        let intro = f.decode_value::<IntroductionFacet>().ok()?;
        if intro.status_code == INTRO_STATUS_REJECTED {
            return None;
        }
        if intro.party_a_root == *root_id {
            Some(IntroPartyFallback {
                peer_id: intro.party_a_peer,
                handle: intro.party_a_handle_hint,
                display_name: intro.party_a_display_hint,
                bio: intro.party_a_bio_hint,
                ticket_uri: intro.party_a_ticket_uri,
            })
        } else if intro.party_b_root == *root_id {
            Some(IntroPartyFallback {
                peer_id: intro.party_b_peer,
                handle: intro.party_b_handle_hint,
                display_name: intro.party_b_display_hint,
                bio: intro.party_b_bio_hint,
                ticket_uri: intro.party_b_ticket_uri,
            })
        } else {
            None
        }
    })
}

/// Point-lookup 6NF identity outer-join for a single remote `root_id` from [`SpacetimeRelStore`].
#[must_use]
pub fn resolve_remote_identity_from_store(
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
    presence: Option<&DomainPrincipalPresence>,
) -> ResolvedIdentityCore {
    let profile_meta = rel
        .first_entity_attr_fact(root_id, ATTR_PROFILE_META)
        .and_then(|f| f.decode_value::<ProfileMetaFacet>().ok());
    let profile_media = rel
        .first_entity_attr_fact(root_id, ATTR_PROFILE_MEDIA)
        .and_then(|f| f.decode_value::<ProfileMediaFacet>().ok());
    let edge = get_self_peer_edge(rel, root_id);
    let need_intro = presence.is_none()
        || profile_meta.as_ref().is_none_or(|m| {
            m.handle.trim().is_empty()
                || m.display_name.trim().is_empty()
                || m.bio.trim().is_empty()
        });
    let intro_fb = need_intro.then(|| find_intro_party_fallback(rel, root_id)).flatten();
    resolve_remote_identity_core(
        *root_id,
        profile_meta.as_ref(),
        profile_media.as_ref(),
        &edge,
        presence,
        intro_fb.as_ref(),
    )
}

/// Single projected contact row produced by the pure 6NF Leapfrog join:
/// `σ_active(ATTR_SELF_PEER_EDGE) ⋈ ATTR_PROFILE_META ⋈ ATTR_PROFILE_MEDIA ⋈ DomainPrincipalPresence`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactJoinRow {
    pub root_id: [u8; 32],
    pub primary_device_id: [u8; 32],
    pub device_ids: Vec<[u8; 32]>,
    pub edge: SelfPeerEdge,
    pub profile_meta: Option<ProfileMetaFacet>,
    pub profile_media: Option<ProfileMediaFacet>,
    pub presence: Option<DomainPrincipalPresence>,
    pub is_friend: bool,
    pub is_soft_intro: bool,
    pub online: bool,
    pub following: bool,
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub short_tag: String,
    pub avatar_color_hex: String,
    pub initials: String,
    pub profile_revision: u64,
    pub udp_addr: String,
    pub active_device_count: usize,
    pub active_contact_roots: Vec<[u8; 32]>,
    pub standing_ticket_hint: Option<String>,
}

impl ContactJoinRow {
    /// Returns the preferred avatar `MediaRef` (live `ATTR_PROFILE_MEDIA` with `SelfPeerEdge` hint fallback).
    #[must_use]
    pub fn preferred_avatar_ref(&self) -> Option<&MediaRef> {
        self.profile_media
            .as_ref()
            .and_then(|m| m.avatar.as_ref())
            .or(self.edge.avatar_cid_hint.as_ref())
    }

    /// Returns the preferred banner `MediaRef` from `ATTR_PROFILE_MEDIA`.
    #[must_use]
    pub fn preferred_banner_ref(&self) -> Option<&MediaRef> {
        self.profile_media.as_ref().and_then(|m| m.banner.as_ref())
    }

    /// Converts this 6NF joined row into a [`LivePeerRecord`] for UI card projection.
    #[must_use]
    pub fn to_live_peer_record(
        &self,
        avatar_data_url: Option<String>,
        banner_data_url: Option<String>,
    ) -> LivePeerRecord {
        LivePeerRecord {
            peer_id: PeerId(self.primary_device_id),
            root_id: self.root_id,
            handle: self.handle.clone(),
            display_name: self.display_name.clone(),
            bio: self.bio.clone(),
            avatar_bytes: None,
            avatar_mime: None,
            avatar_data_url,
            banner_bytes: None,
            banner_mime: None,
            banner_data_url,
            udp_addr: self.udp_addr.clone(),
            grant_hash: [0u8; 32],
            revoked: false,
            following: self.following,
            wall_posts: Vec::new(),
            known_profile_revision: self.profile_revision,
            last_consensus_hello_req_at: None,
        }
    }
}

/// Returns `true` iff `edge` represents an active standing friend persisted in 6NF `ATTR_SELF_PEER_EDGE`
/// (even while offline / absent from live transport `DomainPrincipalPresence`).
#[must_use]
pub const fn is_active_standing_edge(edge: &SelfPeerEdge) -> bool {
    matches!(edge.relation, PeerRelation::Standing { .. })
}

fn collect_intro_fallbacks(rel: &SpacetimeRelStore) -> BTreeMap<[u8; 32], IntroPartyFallback> {
    let mut out: BTreeMap<[u8; 32], IntroPartyFallback> = BTreeMap::new();
    for f in rel.attr_facts(ATTR_INTRODUCTION) {
        if f.is_tombstone {
            continue;
        }
        let Ok(intro) = f.decode_value::<IntroductionFacet>() else {
            continue;
        };
        for (root, peer, handle, display, bio, uri) in [
            (
                intro.party_a_root,
                intro.party_a_peer,
                intro.party_a_handle_hint,
                intro.party_a_display_hint,
                intro.party_a_bio_hint,
                intro.party_a_ticket_uri,
            ),
            (
                intro.party_b_root,
                intro.party_b_peer,
                intro.party_b_handle_hint,
                intro.party_b_display_hint,
                intro.party_b_bio_hint,
                intro.party_b_ticket_uri,
            ),
        ] {
            if root == [0u8; 32] {
                continue;
            }
            let entry = out.entry(root).or_default();
            if entry.peer_id == [0u8; 32] && peer != [0u8; 32] {
                entry.peer_id = peer;
            }
            if entry.handle.is_empty() && !handle.trim().is_empty() {
                entry.handle = handle;
            }
            if entry.display_name.is_empty() && !display.trim().is_empty() {
                entry.display_name = display;
            }
            if entry.bio.is_empty() && !bio.trim().is_empty() {
                entry.bio = bio;
            }
            if entry.ticket_uri.is_empty() && !uri.trim().is_empty() {
                entry.ticket_uri = uri;
            }
        }
    }
    out
}

/// Pure 6NF Leapfrog join over `SpacetimeRelStore`:
/// `σ_active(ATTR_SELF_PEER_EDGE) ⋈ ATTR_PROFILE_META ⋈ ATTR_PROFILE_MEDIA ⋈ DomainPrincipalPresence`.
///
/// Offline standing friends (e.g., an intro-accepted `Carol` or a sibling-replicated
/// `ATTR_SELF_PEER_EDGE` with `standing_ticket_hint`) project cleanly with `is_friend = true`
/// and `online = false`. Dissolved, blocked, revoked, and local-self roots are strictly excluded.
#[must_use]
pub fn join_contacts_6nf(
    rel: &SpacetimeRelStore,
    local_root_id: &[u8; 32],
    revoked_roots: &HashSet<[u8; 32]>,
    presence: &BTreeMap<[u8; 32], DomainPrincipalPresence>,
) -> Vec<ContactJoinRow> {
    let mut edges: BTreeMap<[u8; 32], SelfPeerEdge> = BTreeMap::new();
    let mut blocked_ids: HashSet<[u8; 32]> = HashSet::new();
    let mut dissolved_ids: HashSet<[u8; 32]> = HashSet::new();
    for f in rel.attr_facts(ATTR_SELF_PEER_EDGE) {
        if f.is_tombstone {
            continue;
        }
        let e = get_self_peer_edge(rel, &f.primary_entity);
        if e.is_blocked() {
            blocked_ids.insert(f.primary_entity);
            for &d in e.blocked_devices() {
                blocked_ids.insert(d);
            }
        }
        if e.is_dissolved() {
            dissolved_ids.insert(f.primary_entity);
            for &d in e.dissolved_devices() {
                dissolved_ids.insert(d);
            }
        }
        edges.insert(f.primary_entity, e);
    }
    for f in rel.attr_facts(ATTR_SELF_PEER_CLOSENESS) {
        if !f.is_tombstone && !edges.contains_key(&f.primary_entity) {
            edges.insert(f.primary_entity, get_self_peer_edge(rel, &f.primary_entity));
        }
    }

    let mut profile_metas: BTreeMap<[u8; 32], ProfileMetaFacet> = BTreeMap::new();
    for f in rel.attr_facts(ATTR_PROFILE_META) {
        if f.is_tombstone {
            continue;
        }
        if let Ok(pm) = f.decode_value::<ProfileMetaFacet>() {
            profile_metas.insert(f.primary_entity, pm);
        }
    }

    let mut profile_medias: BTreeMap<[u8; 32], ProfileMediaFacet> = BTreeMap::new();
    for f in rel.attr_facts(ATTR_PROFILE_MEDIA) {
        if f.is_tombstone {
            continue;
        }
        if let Ok(pm) = f.decode_value::<ProfileMediaFacet>() {
            profile_medias.insert(f.primary_entity, pm);
        }
    }

    let intro_fallbacks = collect_intro_fallbacks(rel);
    // Track per-partner introduction states `(has_accepted, has_pending, has_rejected)` so
    // rejected or unaccepted introductions can never project as `is_friend = true` via stray transport sessions.
    let mut intro_states: BTreeMap<[u8; 32], (bool, bool, bool)> = BTreeMap::new();
    for f in rel.attr_facts(ATTR_INTRODUCTION) {
        if f.is_tombstone {
            continue;
        }
        if let Ok(intro) = f.decode_value::<IntroductionFacet>() {
            let other_opt = if intro.party_a_root == *local_root_id {
                Some(intro.party_b_root)
            } else if intro.party_b_root == *local_root_id {
                Some(intro.party_a_root)
            } else {
                None
            };
            if let Some(other_root) = other_opt
                && other_root != *local_root_id
            {
                let st = intro_states.entry(other_root).or_default();
                if intro.status_code == INTRO_STATUS_ACCEPTED {
                    st.0 = true;
                } else if intro.status_code == INTRO_STATUS_REJECTED {
                    st.2 = true;
                } else {
                    st.1 = true;
                }
            }
        }
    }

    let mut claimed_constellation_devices: BTreeMap<[u8; 32], ([u8; 32], bool)> = BTreeMap::new();
    for (&owner_rid, p) in presence {
        if p.revoked || owner_rid == [0u8; 32] {
            continue;
        }
        for dev in std::iter::once(p.primary_device_id).chain(p.device_ids.iter().copied()) {
            if dev == [0u8; 32] {
                continue;
            }
            match claimed_constellation_devices.get(&dev) {
                Some(&(_, prev_online)) if prev_online && !p.online => {}
                _ => {
                    claimed_constellation_devices.insert(dev, (owner_rid, p.online));
                }
            }
        }
    }

    // Candidate active root set gated by `should_admit_contact_candidate_6nf`:
    //   1) σ_active(ATTR_SELF_PEER_EDGE) — standing friends (online OR offline!)
    //   2) Soft-followed edges (`edge.soft_followed`)
    //   3) Live online verified `DomainPrincipalPresence` sessions (`p.online == true`)
    // Offline cached 2-hop FOAF manifests (`!p.online && !standing_edge && !soft_followed`) are excluded.
    let mut all_candidate_keys: BTreeSet<[u8; 32]> = edges.keys().copied().collect();
    all_candidate_keys.extend(presence.keys().copied());

    let mut rows = Vec::with_capacity(all_candidate_keys.len());
    for rid in all_candidate_keys {
        let edge = edges.get(&rid).cloned().unwrap_or_default();
        let pres = presence.get(&rid).cloned();
        let is_self_or_zero = rid == [0u8; 32] || rid == *local_root_id;
        let is_blocked_or_revoked = edge.is_blocked()
            || revoked_roots.contains(&rid)
            || blocked_ids.contains(&rid)
            || pres.as_ref().is_some_and(|p| {
                p.revoked
                    || blocked_ids.contains(&p.primary_device_id)
                    || p.device_ids.iter().any(|d| blocked_ids.contains(d))
            });
        let is_dissolved_or_pending = edge.is_dissolved()
            || edge.is_pending_inbound_invite()
            || edge.is_pending_outbound_invite()
            || dissolved_ids.contains(&rid)
            || pres.as_ref().is_some_and(|p| {
                dissolved_ids.contains(&p.primary_device_id)
                    || p.device_ids.iter().any(|d| dissolved_ids.contains(d))
            });
        let standing_edge = is_active_standing_edge(&edge);
        let soft_followed = edge.is_soft_followed();
        let has_live_online_session = pres.as_ref().is_some_and(|p| p.online);
        if !should_admit_contact_candidate_6nf(
            is_self_or_zero,
            is_blocked_or_revoked,
            is_dissolved_or_pending,
            standing_edge,
            soft_followed,
            has_live_online_session,
        ) {
            continue;
        }
        let (has_acc_intro, has_pend_intro, has_rej_intro) =
            intro_states.get(&rid).copied().unwrap_or((false, false, false));
        if !standing_edge && !soft_followed && !has_acc_intro && !has_pend_intro && has_rej_intro
        {
            continue;
        }
        let pm = profile_metas.get(&rid).cloned();
        let pmedia = profile_medias.get(&rid).cloned();
        let intro_fb = intro_fallbacks.get(&rid);

        let mut core = resolve_remote_identity_core(
            rid,
            pm.as_ref(),
            pmedia.as_ref(),
            &edge,
            pres.as_ref(),
            intro_fb,
        );
        if !has_live_online_session
            && let Some(&(owner_rid, owner_online)) =
                claimed_constellation_devices.get(&core.primary_device_id)
            && owner_rid != rid
        {
            let all_devices_superseded = pres.as_ref().is_none_or(|p| {
                p.device_ids.iter().all(|d| {
                    claimed_constellation_devices
                        .get(d)
                        .is_some_and(|&(o, _)| o != rid)
                })
            });
            let owner_is_active_contact =
                owner_online || edges.get(&owner_rid).is_some_and(is_active_standing_edge);
            if all_devices_superseded && owner_is_active_contact {
                continue;
            }
            core.primary_device_id = rid;
        }
        let has_unaccepted_intro = !has_acc_intro && (has_pend_intro || has_rej_intro);
        let is_soft_intro = !standing_edge
            && (pres.as_ref().is_some_and(|p| p.is_soft_bridge)
                || soft_followed
                || has_unaccepted_intro);
        let is_friend = !is_soft_intro;
        let device_ids = pres
            .as_ref()
            .filter(|p| !p.device_ids.is_empty())
            .map_or_else(|| vec![core.primary_device_id], |p| p.device_ids.clone());
        let udp_addr = pres.as_ref().map_or_else(String::new, |p| p.udp_addr.clone());
        let active_device_count = pres.as_ref().map_or(1, |p| p.active_device_count.max(1));
        let active_contact_roots = pres
            .as_ref()
            .map_or_else(Vec::new, |p| p.active_contact_roots.clone());
        let standing_ticket_hint = edge
            .standing_ticket_hint()
            .map(ToString::to_string)
            .or_else(|| intro_fb.filter(|i| !i.ticket_uri.is_empty()).map(|i| i.ticket_uri.clone()));

        let following = match edge.follow_state {
            FOLLOW_STATE_FOLLOWED => true,
            FOLLOW_STATE_UNFOLLOWED => false,
            _ => true,
        };

        rows.push(ContactJoinRow {
            root_id: rid,
            primary_device_id: core.primary_device_id,
            device_ids,
            edge,
            profile_meta: pm,
            profile_media: pmedia,
            presence: pres,
            is_friend,
            is_soft_intro,
            online: core.is_online,
            following,
            handle: core.handle,
            display_name: core.display_name,
            bio: core.bio,
            short_tag: core.short_tag,
            avatar_color_hex: core.avatar_color_hex,
            initials: core.initials,
            profile_revision: core.profile_revision,
            udp_addr,
            active_device_count,
            active_contact_roots,
            standing_ticket_hint,
        });
    }

    rows
}

/// Pure Leapfrog galloping intersection (`gallop_intersect`) computing mutual friend roots
/// between the local node's active 6NF contacts and `target_row.active_contact_roots`.
#[must_use]
pub fn compute_mutual_friend_roots(
    all_rows: &[ContactJoinRow],
    target_row: &ContactJoinRow,
) -> Vec<[u8; 32]> {
    let mut local_friends: Vec<[u8; 32]> = all_rows
        .iter()
        .filter(|r| r.root_id != target_row.root_id)
        .map(|r| r.root_id)
        .collect();
    local_friends.sort();
    local_friends.dedup();
    let mut peer_friends = target_row.active_contact_roots.clone();
    peer_friends.sort();
    peer_friends.dedup();
    gallop_intersect(&local_friends, &peer_friends)
}

/// Optional runtime enrichment fields attached to a projected peer DTO card.
#[derive(Clone, Debug, Default)]
pub struct PeerCardEnrichment {
    pub avatar_data_url: Option<String>,
    pub banner_data_url: Option<String>,
    pub is_muted: bool,
    pub is_close_friend: bool,
    pub reblock_available_at_ms: u64,
    pub restriction_tier: u8,
    pub wall_posts: Vec<WallPostJson>,
    pub mutual_friend_names: Vec<String>,
    pub introduced_by: Option<(String, String, String, String)>,
}

/// Attaches canonical 6NF runtime fields (`dmChannelId`, `isFriend`, `isSoftIntro`, `mutualFriends`,
/// `activeDeviceCount`, `wallPosts`, `closenessScoreQ16`, `isCloseFriend`, `isBlocked`,
/// `reblockAvailableAtMs`, `restrictionTier`, `introducedBy*`, `standingTicketHint`)
/// onto a projected peer JSON object.
pub fn attach_contact_row_fields(
    local_root_id: &[u8; 32],
    row: &ContactJoinRow,
    enrichment: &PeerCardEnrichment,
    pv: &mut Value,
    include_walls: bool,
) {
    if let Some(obj) = pv.as_object_mut() {
        obj.insert(
            "dmChannelId".into(),
            json!(derive_canonical_pair_dm_channel(local_root_id, &row.root_id)),
        );
        obj.insert(
            "isFriend".into(),
            json!(row.is_friend && !row.edge.is_dissolved() && !row.edge.is_blocked()),
        );
        obj.insert("isBlocked".into(), json!(row.edge.is_blocked()));
        obj.insert(
            "reblockAvailableAtMs".into(),
            json!(enrichment.reblock_available_at_ms),
        );
        obj.insert("restrictionTier".into(), json!(enrichment.restriction_tier));
        if row.is_soft_intro {
            obj.insert("isFriend".into(), json!(false));
            obj.insert("isFollowing".into(), json!(true));
            obj.insert("following".into(), json!(true));
            obj.insert("isSoftIntro".into(), json!(true));
        }
        if let Some(ref hint) = row.standing_ticket_hint {
            obj.insert("standingTicketHint".into(), json!(hint));
        }
        if include_walls {
            if !enrichment.mutual_friend_names.is_empty() {
                obj.insert("mutualFriends".into(), json!(enrichment.mutual_friend_names));
            }
            obj.insert("activeDeviceCount".into(), json!(row.active_device_count.max(1)));
            obj.insert("wallPosts".into(), json!(enrichment.wall_posts));
            obj.insert("wallNotes".into(), json!(enrichment.wall_posts));
            obj.insert("closenessScoreQ16".into(), json!(row.edge.closeness_q16));
            obj.insert("isCloseFriend".into(), json!(enrichment.is_close_friend));
            if let Some((ref pid_hex, ref rid_hex, ref hdl, ref dn)) = enrichment.introduced_by {
                obj.insert("introducedByPeerId".into(), json!(pid_hex));
                obj.insert("introducedByRootId".into(), json!(rid_hex));
                obj.insert("introducedByHandle".into(), json!(hdl));
                obj.insert("introducedByDisplayName".into(), json!(dn));
            }
        }
    }
}

/// Projects a single [`ContactJoinRow`] into a `PeerCard` JSON object.
#[must_use]
pub fn project_contact_row_json(
    local_root_id: &[u8; 32],
    row: &ContactJoinRow,
    ledger: &SymbiosomeLedger,
    enrichment: &PeerCardEnrichment,
    include_walls: bool,
) -> Value {
    let lp = row.to_live_peer_record(
        enrichment.avatar_data_url.clone(),
        enrichment.banner_data_url.clone(),
    );
    let mut pv = project_live_peer_json(
        &lp,
        ledger,
        row.online,
        enrichment.is_muted,
        row.following,
    );
    attach_contact_row_fields(local_root_id, row, enrichment, &mut pv, include_walls);
    pv
}

/// Projects the full `(peers_map, connected_peers)` DTOs from 6NF [`ContactJoinRow`]s.
#[must_use]
pub fn project_contacts_dto_maps<F>(
    local_root_id: &[u8; 32],
    rows: &[ContactJoinRow],
    ledger: &SymbiosomeLedger,
    mut enrich: F,
) -> (Map<String, Value>, Vec<Value>)
where
    F: FnMut(&ContactJoinRow) -> PeerCardEnrichment,
{
    let mut peers_map = Map::with_capacity(rows.len());
    let mut connected_peers = Vec::new();
    for row in rows {
        let enr = enrich(row);
        let lp = row.to_live_peer_record(
            enr.avatar_data_url.clone(),
            enr.banner_data_url.clone(),
        );
        let mut pv = project_live_peer_json(&lp, ledger, row.online, enr.is_muted, row.following);
        attach_contact_row_fields(local_root_id, row, &enr, &mut pv, true);
        let dev_key = hex::encode(row.primary_device_id);
        let root_key = hex::encode(row.root_id);
        if let Some(existing) = peers_map.get(&dev_key) {
            let existing_offline = existing.get("online").and_then(Value::as_bool) == Some(false);
            if row.online && existing_offline {
                if let Some(prev) = peers_map.remove(&dev_key) {
                    let prev_root = prev
                        .get("rootId")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| dev_key.clone());
                    peers_map.insert(prev_root, prev);
                }
                peers_map.insert(dev_key, pv);
            } else {
                peers_map.insert(root_key, pv);
            }
        } else {
            peers_map.insert(dev_key, pv);
        }

        if row.online {
            let mut cv = project_connected_peer_json(&lp, ledger, row.following);
            if let Some(obj) = cv.as_object_mut() {
                obj.insert("isMuted".into(), json!(enr.is_muted));
            }
            attach_contact_row_fields(local_root_id, row, &enr, &mut cv, true);
            connected_peers.push(cv);
        }
    }
    (peers_map, connected_peers)
}

/// Returns `true` iff `root_id` (or one of its devices) is revoked in the local manifest or live presence.
#[must_use]
pub fn is_root_revoked_in_domain(
    revoked_device_ids: &[[u8; 32]],
    presence: &BTreeMap<[u8; 32], DomainPrincipalPresence>,
    root_id: &[u8; 32],
) -> bool {
    revoked_device_ids.contains(root_id)
        || presence.values().any(|p| {
            p.revoked
                && (p.root_id == *root_id
                    || p.primary_device_id == *root_id
                    || p.device_ids.contains(root_id))
        })
}

/// Pure 6NF bilateral friend predicate across `SpacetimeRelStore` and `DomainPrincipalPresence`.
#[must_use]
pub fn is_known_friend_in_domain(
    lrid: &[u8; 32],
    revoked_device_ids: &[[u8; 32]],
    presence: &BTreeMap<[u8; 32], DomainPrincipalPresence>,
    rel: &SpacetimeRelStore,
    root_id: &[u8; 32],
) -> bool {
    if *root_id == *lrid {
        return true;
    }
    let edge = get_self_peer_edge(rel, root_id);
    if edge.is_blocked()
        || edge.is_dissolved()
        || edge.is_pending_inbound_invite()
        || edge.is_pending_outbound_invite()
        || is_root_revoked_in_domain(revoked_device_ids, presence, root_id)
    {
        return false;
    }
    if edge.is_soft_followed() {
        return false;
    }
    if is_active_standing_edge(&edge) {
        return true;
    }
    if presence
        .get(root_id)
        .is_some_and(|p| p.online && !p.revoked && (!p.is_soft_bridge || edge.is_intro_accepted()))
    {
        let has_unaccepted_intro = !edge.is_intro_accepted()
            && rel.attr_facts(ATTR_INTRODUCTION).iter().any(|f| {
                !f.is_tombstone
                    && f.decode_value::<IntroductionFacet>().is_ok_and(|intro| {
                        intro.status_code != INTRO_STATUS_ACCEPTED
                            && ((intro.party_a_root == *lrid && intro.party_b_root == *root_id)
                                || (intro.party_b_root == *lrid && intro.party_a_root == *root_id))
                    })
            });
        return !has_unaccepted_intro;
    }
    false
}

/// Computes `(sum_decayed_closeness_q16, active_friend_count.max(1))` across active friends.
#[must_use]
pub fn closeness_totals_in_domain(
    lrid: &[u8; 32],
    presence: &BTreeMap<[u8; 32], DomainPrincipalPresence>,
    rel: &SpacetimeRelStore,
    now_s: u64,
) -> (u64, usize) {
    let mut active_roots = HashSet::new();
    for (&rid, p) in presence {
        let edge = get_self_peer_edge(rel, &rid);
        if p.online
            && !p.revoked
            && !p.is_soft_bridge
            && rid != *lrid
            && !is_peer_blocked(rel, &rid)
            && !edge.is_dissolved()
            && !edge.is_pending_inbound_invite()
            && !edge.is_pending_outbound_invite()
        {
            active_roots.insert(rid);
        }
    }
    for (rid, edge) in all_self_peer_edges(rel) {
        if rid != *lrid && is_active_standing_edge(&edge) {
            active_roots.insert(rid);
        }
    }
    let sum: u64 = active_roots
        .iter()
        .map(|r| {
            let edge = get_self_peer_edge(rel, r);
            decay_closeness_q16(edge.closeness_q16, now_s.saturating_sub(edge.closeness_updated_s))
        })
        .sum();
    (sum, active_roots.len().max(1))
}

/// Pure emergent Close Friends predicate (`peer_score >= mean` across active friends).
#[must_use]
pub fn is_close_friend_in_domain(
    lrid: &[u8; 32],
    presence: &BTreeMap<[u8; 32], DomainPrincipalPresence>,
    rel: &SpacetimeRelStore,
    now_s: u64,
    root_id: &[u8; 32],
) -> bool {
    if *root_id == *lrid {
        return true;
    }
    let (sum, count) = closeness_totals_in_domain(lrid, presence, rel, now_s);
    let edge = get_self_peer_edge(rel, root_id);
    let score = decay_closeness_q16(
        edge.closeness_q16,
        now_s.saturating_sub(edge.closeness_updated_s),
    );
    is_emergent_close_friend_q16(score, sum, count)
}

/// Collects authenticated bilateral friend roots from live online presence & `SelfPeerEdge`.
#[must_use]
pub fn collect_active_bilateral_friend_roots_in_domain(
    lrid: &[u8; 32],
    presence: &BTreeMap<[u8; 32], DomainPrincipalPresence>,
    rel: &SpacetimeRelStore,
) -> HashSet<[u8; 32]> {
    let mut out: HashSet<[u8; 32]> = presence
        .values()
        .filter_map(|p| {
            let rid = p.root_id;
            if !p.online || rid == [0u8; 32] || rid == p.primary_device_id || rid == *lrid {
                return None;
            }
            let edge = get_self_peer_edge(rel, &rid);
            if p.revoked
                || p.is_soft_bridge
                || edge.is_blocked()
                || edge.is_dissolved()
                || edge.is_pending_inbound_invite()
                || edge.is_pending_outbound_invite()
                || edge.is_soft_followed()
            {
                None
            } else {
                Some(rid)
            }
        })
        .collect();
    for (rid, edge) in all_self_peer_edges(rel) {
        if rid != [0u8; 32] && rid != *lrid && is_active_standing_edge(&edge) {
            out.insert(rid);
        }
    }
    out
}

/// Deposits a continuous closeness conductance impulse onto `peer_root_id`'s vertical
/// [`SelfPeerClosenessFacet`] (`ATTR_SELF_PEER_CLOSENESS`), reading prior closeness via
/// `get_self_peer_edge` (`⟕` left-outer-join).
#[must_use]
pub fn compute_closeness_impulse_facet_in_rel(
    lrid: &[u8; 32],
    rel: &SpacetimeRelStore,
    now_s: u64,
    peer_root_id: &[u8; 32],
    is_outbound: bool,
    impulse_q16: u64,
) -> Option<SelfPeerClosenessFacet> {
    if *peer_root_id == *lrid || *peer_root_id == [0u8; 32] {
        return None;
    }
    let edge = get_self_peer_edge(rel, peer_root_id);
    let decayed = decay_closeness_q16(
        edge.closeness_q16,
        now_s.saturating_sub(edge.closeness_updated_s),
    );
    Some(SelfPeerClosenessFacet {
        closeness_q16: deposit_closeness_impulse_q16(decayed, impulse_q16, !is_outbound),
        closeness_updated_s: now_s,
    })
}

/// Deposits a continuous closeness conductance impulse onto `peer_root_id`'s `SelfPeerEdge`.
#[must_use]
pub fn compute_closeness_impulse_edge_in_rel(
    lrid: &[u8; 32],
    rel: &SpacetimeRelStore,
    now_s: u64,
    peer_root_id: &[u8; 32],
    is_outbound: bool,
    impulse_q16: u64,
) -> Option<SelfPeerEdge> {
    if *peer_root_id == *lrid {
        return None;
    }
    let mut edge = get_self_peer_edge(rel, peer_root_id);
    let decayed = decay_closeness_q16(
        edge.closeness_q16,
        now_s.saturating_sub(edge.closeness_updated_s),
    );
    edge.closeness_q16 = deposit_closeness_impulse_q16(decayed, impulse_q16, !is_outbound);
    edge.closeness_updated_s = now_s;
    Some(edge)
}

/// Extracts `(other_root, other_peer, other_handle_hint, other_ticket_uri)` for an active non-rejected introduction involving `lrid`.
#[must_use]
pub fn active_intro_other_party<'a>(
    intro: &'a IntroductionFacet,
    lrid: &[u8; 32],
) -> Option<([u8; 32], [u8; 32], &'a str, &'a str)> {
    if intro.status_code == INTRO_STATUS_REJECTED {
        return None;
    }
    if intro.party_a_root == *lrid {
        Some((
            intro.party_b_root,
            intro.party_b_peer,
            &intro.party_b_handle_hint,
            &intro.party_b_ticket_uri,
        ))
    } else if intro.party_b_root == *lrid {
        Some((
            intro.party_a_root,
            intro.party_a_peer,
            &intro.party_a_handle_hint,
            &intro.party_a_ticket_uri,
        ))
    } else {
        None
    }
}

/// Finds the first non-rejected introduction partner matching `pred(other_root, other_peer, other_handle_hint, other_ticket_uri)`.
pub fn find_active_intro_partner_in_rel<F>(
    rel: &SpacetimeRelStore,
    lrid: &[u8; 32],
    mut pred: F,
) -> Option<[u8; 32]>
where
    F: FnMut([u8; 32], [u8; 32], &str, &str) -> bool,
{
    rel.attr_facts(ATTR_INTRODUCTION).into_iter().find_map(|f| {
        let intro = f.decode_value::<IntroductionFacet>().ok()?;
        let (other_root, other_peer, handle_hint, ticket_uri) =
            active_intro_other_party(&intro, lrid)?;
        (other_root != *lrid && pred(other_root, other_peer, handle_hint, ticket_uri))
            .then_some(other_root)
    })
}

/// Resolves an introduced partner's canonical `RootId` from either their `RootId` or `PeerId` across active introductions.
#[must_use]
pub fn resolve_intro_partner_root_in_rel(
    rel: &SpacetimeRelStore,
    lrid: &[u8; 32],
    id: &[u8; 32],
) -> Option<[u8; 32]> {
    find_active_intro_partner_in_rel(rel, lrid, |other_root, other_peer, _, _| {
        other_root == *id || other_peer == *id
    })
}

#[must_use]
pub fn is_handle_muted(prefs: & crate::domain::social_schema::SelfPrefs, handle: &str) -> bool {
    let norm = normalize_handle_key(handle);
    !norm.is_empty() && prefs.muted_handles.iter().any(|h| h == &norm)
}

#[must_use]
pub fn is_peer_muted_in_rel(rel: &SpacetimeRelStore, root_id: &[u8; 32], handle: &str) -> bool {
    get_self_peer_edge(rel, root_id).muted
        || is_handle_muted(&crate::domain::social_schema::get_self_prefs(rel), handle)
}

#[cfg(test)]
mod tests {
    use mycelium_data::relational::SpacetimeRelStore;

    use super::*;
    use crate::domain::social_schema::{
        build_profile_meta_fact, build_self_peer_edge_fact, derive_profile_meta_record_id,
        derive_self_peer_edge_record_id, register_social_schema,
    };

    fn insert_fact(
        store: &mut SpacetimeRelStore,
        scope_id: [u8; 32],
        record_id: [u8; 32],
        author_root: [u8; 32],
        hlc_ms: u64,
        wf: mycelium_data::relational::RelWireFact,
    ) {
        let _ = store.apply_record(
            scope_id,
            record_id,
            author_root,
            hlc_ms,
            0,
            false,
            0,
            Some(wf),
        );
    }

    #[test]
    fn leapfrog_6nf_join_projects_offline_intro_accepted_friend_and_online_friends() {
        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);

        let alice = [0xA1u8; 32];
        let bob = [0xB2u8; 32];
        let bob_dev = [0xB9u8; 32];
        let carol = [0xC3u8; 32];
        let dave_soft = [0xD4u8; 32];
        let eve_dissolved = [0xE5u8; 32];
        let self_scope = [0x11u8; 32];
        let prof_scope = [0x22u8; 32];

        // Bob: online standing friend with 6NF ProfileMeta
        insert_fact(
            &mut rel,
            prof_scope,
            derive_profile_meta_record_id(&bob),
            bob,
            1_000,
            build_profile_meta_fact(
                bob,
                &ProfileMetaFacet {
                    handle: "@bob.myc".into(),
                    display_name: "Bob".into(),
                    bio: "Online friend".into(),
                    profile_revision: 3,
                },
            )
            .unwrap(),
        );

        // Carol: OFFLINE intro-accepted standing friend with ATTR_SELF_PEER_EDGE + standing_ticket_hint
        insert_fact(
            &mut rel,
            self_scope,
            derive_self_peer_edge_record_id(&carol),
            alice,
            2_000,
            build_self_peer_edge_fact(
                carol,
                &SelfPeerEdge {
                    relation: PeerRelation::Standing {
                        ticket_hint: Some("myc://pair/v1/carol-standing".into()),
                    },
                    introduced_by_root: Some(bob),
                    handle_hint: Some("@carol.myc".into()),
                    display_name_hint: Some("Carol".into()),
                    bio_hint: Some("Introduced offline friend".into()),
                    ..SelfPeerEdge::default()
                },
            )
            .unwrap(),
        );

        // Eve: dissolved friend (must be excluded even if present in live presence)
        insert_fact(
            &mut rel,
            self_scope,
            derive_self_peer_edge_record_id(&eve_dissolved),
            alice,
            3_000,
            build_self_peer_edge_fact(
                eve_dissolved,
                &SelfPeerEdge {
                    relation: PeerRelation::Dissolved {
                        devices: Vec::new(),
                    },
                    ..SelfPeerEdge::default()
                },
            )
            .unwrap(),
        );

        let mut presence = BTreeMap::new();
        presence.insert(
            bob,
            DomainPrincipalPresence {
                root_id: bob,
                primary_device_id: bob_dev,
                device_ids: vec![bob_dev],
                udp_addr: "127.0.0.1:42001".into(),
                online: true,
                is_soft_bridge: false,
                revoked: false,
                active_device_count: 2,
                active_contact_roots: vec![carol],
                mbml_ratio_q16: 65_536,
                display_name_hint: None,
            },
        );
        presence.insert(
            dave_soft,
            DomainPrincipalPresence {
                root_id: dave_soft,
                primary_device_id: dave_soft,
                device_ids: vec![dave_soft],
                udp_addr: "127.0.0.1:42002".into(),
                online: true,
                is_soft_bridge: true,
                revoked: false,
                active_device_count: 1,
                active_contact_roots: Vec::new(),
                mbml_ratio_q16: 65_536,
                display_name_hint: None,
            },
        );
        presence.insert(
            eve_dissolved,
            DomainPrincipalPresence {
                root_id: eve_dissolved,
                primary_device_id: eve_dissolved,
                device_ids: vec![eve_dissolved],
                udp_addr: "127.0.0.1:42003".into(),
                online: true,
                is_soft_bridge: false,
                revoked: false,
                active_device_count: 1,
                active_contact_roots: Vec::new(),
                mbml_ratio_q16: 65_536,
                display_name_hint: None,
            },
        );

        let rows = join_contacts_6nf(&rel, &alice, &HashSet::new(), &presence);
        assert_eq!(rows.len(), 3, "Bob + offline Carol + soft Dave; Eve excluded");

        let bob_row = rows.iter().find(|r| r.root_id == bob).unwrap();
        assert!(bob_row.is_friend && bob_row.online && !bob_row.is_soft_intro);
        assert_eq!(bob_row.handle, "@bob.myc");
        assert_eq!(bob_row.display_name, "Bob");
        assert_eq!(bob_row.active_device_count, 2);

        let carol_row = rows.iter().find(|r| r.root_id == carol).unwrap();
        assert!(carol_row.is_friend, "offline intro-accepted Carol must have isFriend = true");
        assert!(!carol_row.online, "offline Carol must have online = false");
        assert!(!carol_row.is_soft_intro);
        assert_eq!(carol_row.handle, "@carol.myc");
        assert_eq!(carol_row.display_name, "Carol");
        assert_eq!(
            carol_row.standing_ticket_hint.as_deref(),
            Some("myc://pair/v1/carol-standing")
        );

        let dave_row = rows.iter().find(|r| r.root_id == dave_soft).unwrap();
        assert!(!dave_row.is_friend && dave_row.is_soft_intro && dave_row.online);

        assert!(rows.iter().all(|r| r.root_id != eve_dissolved));

        // Mutual friend Leapfrog gallop_intersect: Bob's active_contact_roots includes Carol
        let mutuals = compute_mutual_friend_roots(&rows, bob_row);
        assert_eq!(mutuals, vec![carol]);

        let ledger = SymbiosomeLedger::new(PeerId(alice));
        let (peers_map, connected) =
            project_contacts_dto_maps(&alice, &rows, &ledger, |_| PeerCardEnrichment::default());
        assert_eq!(peers_map.len(), 3);
        assert_eq!(connected.len(), 2, "only Bob & Dave are online; offline Carol not in connectedPeers");
        let carol_dto = peers_map.get(&hex::encode(carol)).expect("Carol in peers map");
        assert_eq!(carol_dto["isFriend"], json!(true));
        assert_eq!(carol_dto["online"], json!(false));
        assert_eq!(carol_dto["standingTicketHint"], json!("myc://pair/v1/carol-standing"));
    }

    #[test]
    fn superseded_pre_recovery_temp_root_never_clobbers_recovered_constellation_friend() {
        let mut rel = SpacetimeRelStore::new();
        register_social_schema(&mut rel);

        let bob_local = [0x10u8; 32];
        let self_scope = [0x20u8; 32];
        // Choose `alice2_dev < alice1_dev` and `alice2_temp_root > alice1_root` — the exact
        // lexicographic ordering where an un-superseded offline temp root previously collided on
        // `peers_map[hex(alice2_dev)]` and overwrote the live recovered constellation!
        let alice1_root = [0x63u8; 32];
        let alice2_temp_root = [0xCFu8; 32];
        let alice2_dev = [0x36u8; 32];
        let alice1_dev = [0x3Cu8; 32];

        insert_fact(
            &mut rel,
            self_scope,
            derive_self_peer_edge_record_id(&alice1_root),
            bob_local,
            1_000,
            build_self_peer_edge_fact(
                alice1_root,
                &SelfPeerEdge {
                    relation: PeerRelation::Standing { ticket_hint: None },
                    primary_device_hint: Some(alice1_dev),
                    handle_hint: Some("@alice-const.myc".into()),
                    display_name_hint: Some("AliceConst".into()),
                    ..SelfPeerEdge::default()
                },
            )
            .unwrap(),
        );
        insert_fact(
            &mut rel,
            self_scope,
            derive_self_peer_edge_record_id(&alice2_temp_root),
            bob_local,
            2_000,
            build_self_peer_edge_fact(
                alice2_temp_root,
                &SelfPeerEdge {
                    relation: PeerRelation::Standing { ticket_hint: None },
                    primary_device_hint: Some(alice2_dev),
                    handle_hint: Some("@alice2-tmp.myc".into()),
                    display_name_hint: Some("Alice2".into()),
                    ..SelfPeerEdge::default()
                },
            )
            .unwrap(),
        );

        let mut presence = BTreeMap::new();
        presence.insert(
            alice1_root,
            DomainPrincipalPresence {
                root_id: alice1_root,
                primary_device_id: alice2_dev,
                device_ids: vec![alice2_dev, alice1_dev],
                udp_addr: "127.0.0.1:42010".into(),
                online: true,
                is_soft_bridge: false,
                revoked: false,
                active_device_count: 2,
                active_contact_roots: vec![bob_local],
                mbml_ratio_q16: 65_536,
                display_name_hint: Some("AliceConst".into()),
            },
        );

        let rows = join_contacts_6nf(&rel, &bob_local, &HashSet::new(), &presence);
        assert_eq!(rows.len(), 1, "superseded pre-recovery temp root excluded from contacts");
        assert_eq!(rows[0].root_id, alice1_root);

        let ledger = SymbiosomeLedger::new(PeerId(bob_local));
        let (peers_map, connected) =
            project_contacts_dto_maps(&bob_local, &rows, &ledger, |_| PeerCardEnrichment::default());
        assert_eq!(peers_map.len(), 1);
        assert_eq!(connected.len(), 1);
        assert!(
            peers_map
                .values()
                .any(|p| p["rootId"] == json!(hex::encode(alice1_root)) && p["isFriend"] == json!(true))
        );
    }
}
