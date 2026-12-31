// SPDX-License-Identifier: AGPL-3.0-or-later
//! Succinct Absorbing `SpacetimeCapsule` + $O(1)$ Incremental Rateless IBLT (`mycelium-data::spacetime_capsule`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::algebraic_consensus::{SketchCell, gf64_frobenius_tag, sketch_cell_indices};
use crate::verified_frontier_data::{
    CAPSULE_HEADER_BYTES, CAPSULE_JOIN_ACCEPT_REMOTE, MAX_HLC_FUTURE_DRIFT_MS,
    RATELESS_INITIAL_PREFIX_CELLS, SCOPE_POLICY_AUTHOR_CONTACTS_1HOP,
    SCOPE_POLICY_BLIND_CUSTODY, SCOPE_POLICY_CLOSE_CONTACTS, SCOPE_POLICY_CONTACTS_2HOP_FOAF,
    SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE, SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS,
    SCOPE_POLICY_EXPLICIT_ROOTS, SCOPE_POLICY_PAIR, SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY,
    SCOPE_POLICY_PROXIMITY_ISLAND, SCOPE_POLICY_SELF_ONLY, SCOPE_POLICY_SYSTEM_CONTROL,
    SCOPE_POLICY_UNKNOWN, attenuate_proximity_conductance_kernel,
    authorize_capsule_link_egress_kernel, authorize_group_induction_transition_kernel,
    authorize_scope_policy_kernel, einstein_poincare_radar_sample, entangled_hlc_observe_remote,
    entangled_hlc_tick_send, hlc_causal_tick_and_observe, rateless_harmonic_density_params,
    rateless_store_can_admit_digest, retained_capsule_payload_bytes,
    verify_capsule_join_commutativity_step, verify_spacetime_header_well_formed,
};
pub use crate::verified_frontier_data::{
    GROUP_INDUCTION_STATUS_ACCEPTED, GROUP_INDUCTION_STATUS_PENDING,
    GROUP_INDUCTION_STATUS_REJECTED, LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST,
    LINK_MEDIUM_WAN_OVERLAY, LINK_MEDIUM_WIFI_PROXIMITY, MAX_ENTANGLED_HLC_PHYS_MS,
    MAX_ENTANGLED_HLC_PROPER_MS, MAX_RATELESS_DIGESTS, PROXIMITY_BASE_LOSS_Q16,
    PROXIMITY_CORROBORATION_BETA_Q16, PROXIMITY_DENSITY_ALPHA_Q16, VerifiedEntangledHlcMachine,
};

const _: () = {
    assert!(CAPSULE_HEADER_BYTES == 96);
    assert!(RATELESS_INITIAL_PREFIX_CELLS == 64);
    assert!(MAX_RATELESS_DIGESTS == 65_536);
};

/// Capsule header bitflag marking an absorbing deletion tombstone ($\top$).
pub const CAPSULE_FLAG_TOMBSTONE: u32 = 1 << 0;
/// Capsule header bitflag marking a live capsule whose payload has been edited.
pub const CAPSULE_FLAG_EDITED: u32 = 1 << 1;
/// Capsule header bitflag marking an Oblivious Spacetime Custody (OSC) cloaked capsule.
pub const CAPSULE_FLAG_CLOAKED_CUSTODY: u32 = 1 << 2;
/// Capsule header bitflag marking an absorbing BLAKE3 preimage custody nullifier.
pub const CAPSULE_FLAG_CUSTODY_NULLIFIER: u32 = 1 << 3;

/// Magic prefix bytes for the 64-byte L2/multicast custody beacon (`"MY"`).
pub const L2_BEACON_MAGIC: [u8; 2] = *b"MY";
/// L2 beacon capability flag: peer supports Wi-Fi Aware (NAN) Service Specific Info / data path.
pub const L2_CAP_WIFI_AWARE_NAN: u8 = 1 << 0;
/// L2 beacon capability flag: peer supports BLE 5 Extended Advertising / APCF.
pub const L2_CAP_BLE5_EXT_ADV: u8 = 1 << 1;
/// L2 beacon capability flag: peer is reachable on a link-local unicast UDP port.
pub const L2_CAP_LINK_UNICAST: u8 = 1 << 2;

/// Canonical BLAKE3 domain separation namespace derivations for spacetime scopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SpacetimeScope;

impl SpacetimeScope {
    /// Derives the personal self-root scope identifier for `root_id`.
    #[must_use] pub fn self_root(root_id: &[u8; 32]) -> [u8; 32] { blake3::derive_key("mycelium-scope-self-root", root_id) }

    /// Derives `(recovery_scope_id, epoch0_secret)` for deterministic SelfRoot backup & recovery.
    #[must_use] pub fn self_recovery(recovery_secret_32: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        (blake3::derive_key("mycelium-self-recovery-scope-id", recovery_secret_32), blake3::derive_key("mycelium-self-recovery-epoch0-key", recovery_secret_32))
    }

    /// Derives the order-independent pairwise 1:1 scope identifier for `(root_a, root_b)`.
    #[must_use] pub fn pair(root_a: &[u8; 32], root_b: &[u8; 32]) -> [u8; 32] {
        let (first, second) = if root_a <= root_b { (root_a, root_b) } else { (root_b, root_a) };
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(first);
        buf[32..].copy_from_slice(second);
        blake3::derive_key("mycelium-scope-pair", &buf)
    }

    /// Derives a tiered group/event scope identifier (`tier = 0` base, `tier = 1` `Going`-only venue).
    #[must_use] pub fn group(genesis_cid: &[u8; 32], tier: u8) -> [u8; 32] {
        let mut buf = [0u8; 33];
        buf[..32].copy_from_slice(genesis_cid);
        buf[32] = tier;
        blake3::derive_key("mycelium-scope-group", &buf)
    }

    /// Derives a ring-scoped feed identifier for `(author_root, ring)`.
    #[must_use] pub fn feed(author_root: &[u8; 32], ring: u8) -> [u8; 32] {
        let mut buf = [0u8; 33];
        buf[..32].copy_from_slice(author_root);
        buf[32] = ring;
        blake3::derive_key("mycelium-scope-feed", &buf)
    }

    /// Derives the system-control scope identifier for `author_root`.
    #[must_use] pub fn system_control(author_root: &[u8; 32]) -> [u8; 32] {
        blake3::derive_key("mycelium-scope-system-control", author_root)
    }
}

/// Application-blind replication & delivery scope policy carried by each [`SpacetimeCapsule`].
///
/// Known variants serialize and deserialize identically to serde's externally-tagged CBOR
/// representation (100% wire and vault backward-compatible), while any unrecognized future
/// variant is captured into [`Self::Unknown`] (`raw_cbor`) and re-emitted verbatim on serialize.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum ScopePolicy {
    SelfOnly,
    Pair([u8; 32], [u8; 32]),
    CloseContacts,
    #[default]
    AuthorContacts1Hop,
    Contacts2HopFoaf,
    ContactsOrSoftBridge,
    ExplicitRatchetMembers,
    ExplicitRoots(Vec<[u8; 32]>),
    SystemControl,
    BlindCustody,
    ProximityIsland,
    ProximityBlindCustody,
    Unknown { raw_cbor: Vec<u8> },
}

#[derive(Serialize)]
enum KnownScopePolicyRef<'a> {
    SelfOnly,
    Pair(&'a [u8; 32], &'a [u8; 32]),
    CloseContacts,
    AuthorContacts1Hop,
    Contacts2HopFoaf,
    ContactsOrSoftBridge,
    ExplicitRatchetMembers,
    ExplicitRoots(&'a [[u8; 32]]),
    SystemControl,
    BlindCustody,
    ProximityIsland,
    ProximityBlindCustody,
}

#[derive(Deserialize)]
enum KnownScopePolicyOwned {
    SelfOnly,
    Pair([u8; 32], [u8; 32]),
    CloseContacts,
    AuthorContacts1Hop,
    Contacts2HopFoaf,
    ContactsOrSoftBridge,
    ExplicitRatchetMembers,
    ExplicitRoots(Vec<[u8; 32]>),
    SystemControl,
    BlindCustody,
    ProximityIsland,
    ProximityBlindCustody,
}

impl From<KnownScopePolicyOwned> for ScopePolicy {
    fn from(v: KnownScopePolicyOwned) -> Self {
        match v {
            KnownScopePolicyOwned::SelfOnly => Self::SelfOnly,
            KnownScopePolicyOwned::Pair(a, b) => Self::Pair(a, b),
            KnownScopePolicyOwned::CloseContacts => Self::CloseContacts,
            KnownScopePolicyOwned::AuthorContacts1Hop => Self::AuthorContacts1Hop,
            KnownScopePolicyOwned::Contacts2HopFoaf => Self::Contacts2HopFoaf,
            KnownScopePolicyOwned::ContactsOrSoftBridge => Self::ContactsOrSoftBridge,
            KnownScopePolicyOwned::ExplicitRatchetMembers => Self::ExplicitRatchetMembers,
            KnownScopePolicyOwned::ExplicitRoots(r) => Self::ExplicitRoots(r),
            KnownScopePolicyOwned::SystemControl => Self::SystemControl,
            KnownScopePolicyOwned::BlindCustody => Self::BlindCustody,
            KnownScopePolicyOwned::ProximityIsland => Self::ProximityIsland,
            KnownScopePolicyOwned::ProximityBlindCustody => Self::ProximityBlindCustody,
        }
    }
}

impl Serialize for ScopePolicy {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let known_ref = match self {
            Self::SelfOnly => Some(KnownScopePolicyRef::SelfOnly),
            Self::Pair(a, b) => Some(KnownScopePolicyRef::Pair(a, b)),
            Self::CloseContacts => Some(KnownScopePolicyRef::CloseContacts),
            Self::AuthorContacts1Hop => Some(KnownScopePolicyRef::AuthorContacts1Hop),
            Self::Contacts2HopFoaf => Some(KnownScopePolicyRef::Contacts2HopFoaf),
            Self::ContactsOrSoftBridge => Some(KnownScopePolicyRef::ContactsOrSoftBridge),
            Self::ExplicitRatchetMembers => Some(KnownScopePolicyRef::ExplicitRatchetMembers),
            Self::ExplicitRoots(roots) => Some(KnownScopePolicyRef::ExplicitRoots(roots)),
            Self::SystemControl => Some(KnownScopePolicyRef::SystemControl),
            Self::BlindCustody => Some(KnownScopePolicyRef::BlindCustody),
            Self::ProximityIsland => Some(KnownScopePolicyRef::ProximityIsland),
            Self::ProximityBlindCustody => Some(KnownScopePolicyRef::ProximityBlindCustody),
            Self::Unknown { .. } => None,
        };
        match (known_ref, self) {
            (Some(known), _) => known.serialize(serializer),
            (None, Self::Unknown { raw_cbor }) => {
                let val: ciborium::Value = ciborium::from_reader(raw_cbor.as_slice())
                    .map_err(serde::ser::Error::custom)?;
                val.serialize(serializer)
            }
            (None, _) => unreachable!(),
        }
    }
}

impl<'de> Deserialize<'de> for ScopePolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let val = ciborium::Value::deserialize(deserializer)?;
        if let Ok(known) = val.deserialized::<KnownScopePolicyOwned>() {
            return Ok(Self::from(known));
        }
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&val, &mut raw_cbor).map_err(serde::de::Error::custom)?;
        Ok(Self::Unknown { raw_cbor })
    }
}

impl ScopePolicy {
    /// Returns the canonical numeric tag for this [`ScopePolicy`] variant.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::SelfOnly => SCOPE_POLICY_SELF_ONLY,
            Self::Pair(_, _) => SCOPE_POLICY_PAIR,
            Self::CloseContacts => SCOPE_POLICY_CLOSE_CONTACTS,
            Self::AuthorContacts1Hop => SCOPE_POLICY_AUTHOR_CONTACTS_1HOP,
            Self::Contacts2HopFoaf => SCOPE_POLICY_CONTACTS_2HOP_FOAF,
            Self::ContactsOrSoftBridge => SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE,
            Self::ExplicitRatchetMembers => SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS,
            Self::ExplicitRoots(_) => SCOPE_POLICY_EXPLICIT_ROOTS,
            Self::SystemControl => SCOPE_POLICY_SYSTEM_CONTROL,
            Self::BlindCustody => SCOPE_POLICY_BLIND_CUSTODY,
            Self::ProximityIsland => SCOPE_POLICY_PROXIMITY_ISLAND,
            Self::ProximityBlindCustody => SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY,
            Self::Unknown { .. } => SCOPE_POLICY_UNKNOWN,
        }
    }

    /// Returns `true` iff this policy restricts capsule replication strictly to proximity links.
    #[must_use]
    pub const fn is_proximity_only(&self) -> bool {
        matches!(self, Self::ProximityIsland | Self::ProximityBlindCustody)
    }

    /// Evaluates whether a capsule governed by this policy may egress over `link_medium_tag`.
    #[must_use]
    pub const fn allows_link_medium(&self, link_medium_tag: u8) -> bool {
        authorize_capsule_link_egress(self, link_medium_tag)
    }

    /// Evaluates whether a capsule governed by this policy may be delivered to `peer_root_id`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn authorize_for_peer(
        &self,
        peer_root_id: &[u8; 32],
        local_root_id: &[u8; 32],
        author_root_id: &[u8; 32],
        peer_is_blocked_or_revoked: bool,
        peer_is_standing_contact: bool,
        peer_is_close_contact: bool,
        peer_is_author_attested_contact: bool,
        peer_is_foaf_2hop: bool,
        peer_is_soft_bridge: bool,
        peer_in_explicit_ratchet: bool,
    ) -> bool {
        let peer_is_sibling_device = peer_root_id == local_root_id;
        let local_is_author = local_root_id == author_root_id;
        let peer_is_author = peer_root_id == author_root_id;
        let peer_is_pair_endpoint = match self {
            Self::Pair(a, b) => peer_root_id == a || peer_root_id == b,
            _ => false,
        };
        let peer_in_explicit_roots = match self {
            Self::ExplicitRoots(roots) => roots.iter().any(|r| r == peer_root_id),
            _ => false,
        };
        authorize_scope_policy_kernel(
            self.tag(),
            peer_is_blocked_or_revoked,
            peer_is_sibling_device,
            peer_is_pair_endpoint,
            local_is_author,
            peer_is_author,
            peer_is_standing_contact,
            peer_is_close_contact,
            peer_is_author_attested_contact,
            peer_is_foaf_2hop,
            peer_is_soft_bridge,
            peer_in_explicit_ratchet,
            peer_in_explicit_roots,
        )
    }
}

/// Evaluates whether a capsule governed by `policy` may egress over `link_medium_tag`
/// via the Verus-verified [`authorize_capsule_link_egress_kernel`].
#[must_use]
pub const fn authorize_capsule_link_egress(policy: &ScopePolicy, link_medium_tag: u8) -> bool {
    authorize_capsule_link_egress_kernel(policy.tag(), link_medium_tag)
}

/// Computes the attenuated proximity conductance after one local hop via the Verus-verified
/// [`attenuate_proximity_conductance_kernel`].
///
/// `local_density` is the observed local neighbor count; its floor base-2 logarithm drives
/// logarithmic crowd damping so dense proximity islands attenuate tightly.
#[must_use]
pub const fn attenuate_proximity_conductance(
    remaining_q16: u16,
    local_density: u16,
    fresh_corroborations: u16,
) -> u16 {
    let density_log2: u16 = if local_density <= 1 {
        0
    } else {
        (15 - local_density.leading_zeros()) as u16
    };
    attenuate_proximity_conductance_kernel(
        remaining_q16,
        PROXIMITY_BASE_LOSS_Q16,
        density_log2,
        PROXIMITY_DENSITY_ALPHA_Q16,
        fresh_corroborations,
        PROXIMITY_CORROBORATION_BETA_Q16,
    )
}

/// Transition inputs for validating a zero-grace-period 6NF group induction state change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GroupInductionTransitionCheck {
    pub has_existing: bool,
    pub current_status: u8,
    pub next_status: u8,
    pub actor_is_inductor: bool,
    pub actor_is_candidate: bool,
    pub inductor_authorized: bool,
    pub candidate_is_standing_friend: bool,
    pub candidate_not_blocked_or_revoked: bool,
    pub candidate_already_active_member: bool,
}

impl GroupInductionTransitionCheck {
    /// Evaluates `(transition_allowed, admit_to_group_ratchet_now)` via the Verus-verified
    /// [`authorize_group_induction_transition_kernel`].
    #[must_use]
    pub fn evaluate(&self) -> (bool, bool) {
        authorize_group_induction_transition(self)
    }
}

/// Evaluates whether a group induction transition is permitted and whether the candidate
/// is admitted to the group ratchet immediately (`(transition_allowed, admit_to_group_ratchet_now)`)
/// via the Verus-verified [`authorize_group_induction_transition_kernel`].
#[must_use]
pub fn authorize_group_induction_transition(check: &GroupInductionTransitionCheck) -> (bool, bool) {
    authorize_group_induction_transition_kernel(
        check.has_existing,
        check.current_status,
        check.next_status,
        check.actor_is_inductor,
        check.actor_is_candidate,
        check.inductor_authorized,
        check.candidate_is_standing_friend,
        check.candidate_not_blocked_or_revoked,
        check.candidate_already_active_member,
    )
}

/// Derives a pure `RootId`-canonical 1:1 DM channel ID invariant across handle renames.
#[must_use] pub fn derive_canonical_pair_dm_channel(root_a: &[u8; 32], root_b: &[u8; 32]) -> String {
    format!("dm:{}", hex::encode(&SpacetimeScope::pair(root_a, root_b)[..16]))
}

/// Derives the blind witness rendezvous tag for `recovery_scope_id` without revealing `recovery_secret_32` or `root_id`.
#[must_use] pub fn derive_self_recovery_rendezvous_tag(recovery_scope_id: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("mycelium-self-recovery-blind-tag", recovery_scope_id)
}

/// Verifies in constant time that `recovery_scope_id` is the preimage of `blind_tag`.
#[must_use] pub fn verify_self_recovery_tag_preimage(blind_tag: &[u8; 32], recovery_scope_id: &[u8; 32]) -> bool {
    derive_self_recovery_rendezvous_tag(recovery_scope_id).ct_eq(blind_tag).into()
}

/// Fixed 96-byte canonical header of a [`SpacetimeCapsule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpacetimeCapsuleHeader {
    pub scope_id: [u8; 32], pub entity_id: [u8; 32], pub parent_fold: [u8; 16],
    pub hlc_ms: u64, pub hlc_logical: u32, pub flags: u32,
}

impl SpacetimeCapsuleHeader {
    /// Serializes the header to its canonical 96-byte little-endian layout.
    #[must_use] pub fn to_bytes(&self) -> [u8; CAPSULE_HEADER_BYTES] {
        let mut out = [0u8; CAPSULE_HEADER_BYTES];
        out[0..32].copy_from_slice(&self.scope_id);
        out[32..64].copy_from_slice(&self.entity_id);
        out[64..80].copy_from_slice(&self.parent_fold);
        out[80..88].copy_from_slice(&self.hlc_ms.to_le_bytes());
        out[88..92].copy_from_slice(&self.hlc_logical.to_le_bytes());
        out[92..96].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Deserializes a header from its canonical 96-byte little-endian layout.
    #[must_use] pub fn from_bytes(b: &[u8; CAPSULE_HEADER_BYTES]) -> Self {
        Self {
            scope_id: core::array::from_fn(|i| b[i]),
            entity_id: core::array::from_fn(|i| b[32 + i]),
            parent_fold: core::array::from_fn(|i| b[64 + i]),
            hlc_ms: u64::from_le_bytes([b[80], b[81], b[82], b[83], b[84], b[85], b[86], b[87]]),
            hlc_logical: u32::from_le_bytes([b[88], b[89], b[90], b[91]]),
            flags: u32::from_le_bytes([b[92], b[93], b[94], b[95]]),
        }
    }

    /// Returns `true` iff this capsule is an absorbing deletion tombstone ($\top$).
    #[must_use] pub const fn is_tombstone(&self) -> bool { (self.flags & CAPSULE_FLAG_TOMBSTONE) != 0 }
    /// Returns `true` iff this capsule has been edited.
    #[must_use] pub const fn is_edited(&self) -> bool { (self.flags & CAPSULE_FLAG_EDITED) != 0 }
    /// Returns `true` iff this capsule is an Oblivious Spacetime Custody (OSC) cloaked capsule.
    #[must_use] pub const fn is_cloaked_custody(&self) -> bool { (self.flags & CAPSULE_FLAG_CLOAKED_CUSTODY) != 0 }
    /// Returns `true` iff this capsule carries a custody preimage nullifier.
    #[must_use] pub const fn is_custody_nullifier(&self) -> bool { (self.flags & CAPSULE_FLAG_CUSTODY_NULLIFIER) != 0 }

    /// Validates core header bitflags (`0..=3`), tombstone/cloaked/nullifier mutual exclusion,
    /// and payload length bounds while keeping additive future flag bits (`4..=31`) forward-compatible.
    #[must_use]
    pub const fn is_well_formed(&self, payload_len: usize, max_payload_len: usize) -> bool {
        verify_spacetime_header_well_formed(
            self.flags,
            self.is_tombstone(),
            self.is_cloaked_custody(),
            self.is_custody_nullifier(),
            payload_len,
            max_payload_len,
        )
    }

    /// Advances or observes a causal HLC `(hlc_ms, hlc_logical)` pair via the Verus-verified HLC law.
    #[must_use]
    pub const fn causal_tick_and_observe(
        local_ms: u64,
        local_log: u32,
        wall_ms: u64,
        remote_ms: u64,
        remote_log: u32,
        is_remote: bool,
    ) -> (u64, u32) {
        hlc_causal_tick_and_observe(local_ms, local_log, wall_ms, remote_ms, remote_log, is_remote)
    }

    /// Returns the next strictly causal `(hlc_ms, hlc_logical)` pair from this header's clock.
    #[must_use]
    pub const fn next_causal_hlc(&self, wall_ms: u64, remote_opt: Option<(u64, u32)>) -> (u64, u32) {
        match remote_opt {
            Some((r_ms, r_log)) => Self::causal_tick_and_observe(
                self.hlc_ms,
                self.hlc_logical,
                wall_ms,
                r_ms,
                r_log,
                true,
            ),
            None => Self::causal_tick_and_observe(
                self.hlc_ms,
                self.hlc_logical,
                wall_ms,
                0,
                0,
                false,
            ),
        }
    }

    /// Advances a local `(hlc_ms, hlc_logical)` pair using the Verus-verified `EntangledHlc` send law.
    #[must_use]
    pub fn tick_hlc(prev_ms: u64, prev_logical: u32, proper_now_ms: u64) -> (u64, u32) {
        entangled_hlc_tick_send(
            prev_ms.min(u64::MAX - 2),
            prev_logical,
            proper_now_ms.min(u64::MAX - 2),
        )
    }

    /// Merges a remote `(remote_ms, remote_logical)` timestamp with bounded future drift.
    #[must_use]
    pub fn observe_remote_hlc(
        local_ms: u64,
        local_logical: u32,
        remote_ms: u64,
        remote_logical: u32,
        proper_now_ms: u64,
    ) -> (u64, u32) {
        let cap_now = proper_now_ms.min(u64::MAX - MAX_HLC_FUTURE_DRIFT_MS - 4);
        entangled_hlc_observe_remote(
            local_ms.min(u64::MAX - 4),
            local_logical,
            remote_ms,
            remote_logical,
            cap_now,
            MAX_HLC_FUTURE_DRIFT_MS,
        )
    }

    /// Computes a bounded Einstein-Poincare radar clock offset and RTT sample `(theta_ms, rtt_ms)`.
    #[must_use]
    pub fn radar_clock_sample(t1_ms: u64, t3_ms: u64, hold_ms: u64, t4_ms: u64) -> Option<(i64, u64)> {
        einstein_poincare_radar_sample(t1_ms, t3_ms, hold_ms, t4_ms)
    }
}

/// Stateful Entangled Hybrid Logical Clock backed by the Verus-proven
/// [`VerifiedEntangledHlcMachine`] linear Mealy machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntangledHlc {
    physical_ms: u64,
    logical: u32,
    radar_offset_ms: i64,
    simulated_skew_ms: i64,
}

impl EntangledHlc {
    /// Creates an [`EntangledHlc`] initialized at `(physical_ms, logical)`.
    #[inline]
    #[must_use]
    pub const fn new(physical_ms: u64, logical: u32) -> Self {
        let machine = VerifiedEntangledHlcMachine::new(physical_ms, logical, 0);
        Self {
            physical_ms: machine.physical_ms(),
            logical: machine.logical(),
            radar_offset_ms: machine.radar_offset_ms(),
            simulated_skew_ms: 0,
        }
    }

    #[inline]
    const fn verified_machine(&self) -> VerifiedEntangledHlcMachine {
        VerifiedEntangledHlcMachine::new(self.physical_ms, self.logical, self.radar_offset_ms)
    }

    #[inline]
    fn commit_machine(&mut self, machine: VerifiedEntangledHlcMachine) {
        debug_assert!(machine.wf());
        self.physical_ms = machine.physical_ms();
        self.logical = machine.logical();
        self.radar_offset_ms = machine.radar_offset_ms();
    }

    /// Returns the current `(physical_ms, logical)` clock state.
    #[inline]
    #[must_use]
    pub const fn current(&self) -> (u64, u32) {
        let machine = self.verified_machine();
        (machine.physical_ms(), machine.logical())
    }

    /// Returns the bounded Einstein–Poincaré radar offset in milliseconds.
    #[inline]
    #[must_use]
    pub const fn radar_offset_ms(&self) -> i64 {
        self.verified_machine().radar_offset_ms()
    }

    /// Returns the simulated test skew offset in milliseconds.
    #[inline]
    #[must_use]
    pub const fn simulated_skew_ms(&self) -> i64 {
        self.simulated_skew_ms
    }

    /// Sets the bounded radar clock offset clamped to `[-MAX_PROPER_TIME_OFFSET_MS, MAX_PROPER_TIME_OFFSET_MS]`.
    #[inline]
    pub fn set_radar_offset_ms(&mut self, offset_ms: i64) {
        let next = self.verified_machine().set_clamped_radar_offset(offset_ms);
        self.commit_machine(next);
    }

    /// Sets an explicit simulated clock skew in milliseconds (for deterministic testing).
    #[inline]
    pub fn set_simulated_skew_ms(&mut self, skew_ms: i64) {
        self.simulated_skew_ms = skew_ms;
    }

    /// Computes proper physical wall time in milliseconds after applying radar and simulated skew offsets.
    #[inline]
    #[must_use]
    pub fn proper_time_ms(&self, wall_now_ms: u64) -> u64 {
        self.verified_machine()
            .proper_time_ms(wall_now_ms, self.simulated_skew_ms)
    }

    /// Advances the clock strictly monotonically for a local send/write event.
    pub fn tick_local(&mut self, wall_now_ms: u64) -> (u64, u32) {
        let (next, out) = self
            .verified_machine()
            .tick_local(wall_now_ms, self.simulated_skew_ms);
        self.commit_machine(next);
        out
    }

    /// Observes a remote peer's HLC timestamp with an RTT sample (ms), applying half-RTT
    /// flight compensation when `rtt_ms <= MAX_RADAR_RTT_MS` and bounded future drift clamping.
    pub fn observe_remote(
        &mut self,
        wall_now_ms: u64,
        remote_ms: u64,
        remote_logical: u32,
        rtt_ms: u32,
    ) -> (u64, u32) {
        let (next, out) = self.verified_machine().observe_remote(
            wall_now_ms,
            self.simulated_skew_ms,
            remote_ms,
            remote_logical,
            rtt_ms,
        );
        self.commit_machine(next);
        out
    }

    /// Ingests an Einstein–Poincaré radar RTT sample `(t1, t3, hold, t4)` and updates `radar_offset_ms`.
    pub fn observe_radar_sample(
        &mut self,
        t1_ms: u64,
        t3_ms: u64,
        hold_ms: u64,
        t4_ms: u64,
    ) -> Option<(i64, u64)> {
        let (next, sample) = self
            .verified_machine()
            .observe_radar_sample(t1_ms, t3_ms, hold_ms, t4_ms);
        self.commit_machine(next);
        sample
    }
}

/// Succinct absorbing-tombstone lattice capsule representing a mutable or deleted entity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpacetimeCapsule {
    pub header: SpacetimeCapsuleHeader,
    pub author_root_id: [u8; 32], pub sender_device_id: [u8; 32], pub bao_payload_root: [u8; 32],
    #[serde(with = "serde_bytes")] pub encrypted_payload: Vec<u8>,
    #[serde(with = "serde_bytes")] pub auth_envelope_56: [u8; 56],
    #[serde(default)] pub policy: ScopePolicy,
}

impl SpacetimeCapsule {
    /// Overrides the application-blind [`ScopePolicy`] attached to this capsule.
    #[must_use]
    pub fn with_policy(mut self, policy: ScopePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Constructs a live (non-tombstone) [`SpacetimeCapsule`].
    #[allow(clippy::too_many_arguments)] #[must_use]
    pub fn new_live(
        scope_id: [u8; 32], entity_id: [u8; 32], parent_fold: [u8; 16], hlc_ms: u64, hlc_logical: u32,
        edited: bool, author_root_id: [u8; 32], sender_device_id: [u8; 32],
        bao_payload_root: [u8; 32], encrypted_payload: Vec<u8>, auth_envelope_56: [u8; 56],
    ) -> Self {
        let flags = if edited { CAPSULE_FLAG_EDITED } else { 0 };
        Self {
            header: SpacetimeCapsuleHeader { scope_id, entity_id, parent_fold, hlc_ms, hlc_logical, flags },
            author_root_id, sender_device_id, bao_payload_root, encrypted_payload, auth_envelope_56,
            policy: ScopePolicy::AuthorContacts1Hop,
        }
    }

    /// Constructs an absorbing tombstone (`0 B` payload) [`SpacetimeCapsule`].
    #[allow(clippy::too_many_arguments)] #[must_use]
    pub fn new_tombstone(
        scope_id: [u8; 32], entity_id: [u8; 32], parent_fold: [u8; 16], hlc_ms: u64, hlc_logical: u32,
        author_root_id: [u8; 32], sender_device_id: [u8; 32], auth_envelope_56: [u8; 56],
    ) -> Self {
        Self {
            header: SpacetimeCapsuleHeader {
                scope_id, entity_id, parent_fold, hlc_ms, hlc_logical, flags: CAPSULE_FLAG_TOMBSTONE,
            },
            author_root_id,
            sender_device_id,
            bao_payload_root: [0u8; 32],
            encrypted_payload: Vec::new(),
            auth_envelope_56,
            policy: ScopePolicy::AuthorContacts1Hop,
        }
    }

    /// Constructs an Oblivious Spacetime Custody (OSC) cloaked capsule with zero sender metadata.
    #[allow(clippy::too_many_arguments)] #[must_use]
    pub fn new_cloaked_custody(
        drop_tag: [u8; 32],
        entity_id: [u8; 32],
        parent_fold: [u8; 16],
        coarse_hlc_ms: u64,
        spray_quota: u32,
        encrypted_payload: Vec<u8>,
        auth_envelope_56: [u8; 56],
    ) -> Self {
        let bao_payload_root = *blake3::hash(&encrypted_payload).as_bytes();
        Self {
            header: SpacetimeCapsuleHeader {
                scope_id: drop_tag,
                entity_id,
                parent_fold,
                hlc_ms: coarse_hlc_ms,
                hlc_logical: spray_quota,
                flags: CAPSULE_FLAG_CLOAKED_CUSTODY,
            },
            author_root_id: [0u8; 32],
            sender_device_id: [0u8; 32],
            bao_payload_root,
            encrypted_payload,
            auth_envelope_56,
            policy: ScopePolicy::BlindCustody,
        }
    }

    /// Constructs an absorbing preimage custody nullifier capsule (`0 B` payload).
    #[must_use]
    pub fn new_custody_nullifier(
        drop_tag: [u8; 32],
        nullifier_preimage: [u8; 32],
        parent_fold: [u8; 16],
        coarse_hlc_ms: u64,
    ) -> Self {
        let entity_id = *blake3::hash(&nullifier_preimage).as_bytes();
        Self {
            header: SpacetimeCapsuleHeader {
                scope_id: drop_tag,
                entity_id,
                parent_fold,
                hlc_ms: coarse_hlc_ms,
                hlc_logical: 0,
                flags: CAPSULE_FLAG_TOMBSTONE | CAPSULE_FLAG_CLOAKED_CUSTODY | CAPSULE_FLAG_CUSTODY_NULLIFIER,
            },
            author_root_id: nullifier_preimage,
            sender_device_id: [0u8; 32],
            bao_payload_root: [0u8; 32],
            encrypted_payload: Vec::new(),
            auth_envelope_56: [0u8; 56],
            policy: ScopePolicy::BlindCustody,
        }
    }

    /// Returns `true` iff this capsule is a verified custody preimage nullifier tombstone.
    #[must_use]
    pub fn has_valid_custody_nullifier(&self) -> bool {
        self.header.is_custody_nullifier()
            && self.header.is_tombstone()
            && *blake3::hash(&self.author_root_id).as_bytes() == self.header.entity_id
    }

    /// Transitions a cloaked custody capsule in-place into a zeroized preimage nullifier tombstone.
    pub fn apply_custody_nullifier(&mut self, nullifier_preimage: [u8; 32], coarse_hlc_ms: u64) -> bool {
        if !self.header.is_cloaked_custody()
            || *blake3::hash(&nullifier_preimage).as_bytes() != self.header.entity_id
        {
            return false;
        }
        if self.has_valid_custody_nullifier() {
            return false;
        }
        self.header.flags |= CAPSULE_FLAG_TOMBSTONE | CAPSULE_FLAG_CUSTODY_NULLIFIER;
        self.header.hlc_ms = self.header.hlc_ms.max(coarse_hlc_ms);
        self.header.hlc_logical = 0;
        self.author_root_id = nullifier_preimage;
        self.auth_envelope_56 = [0u8; 56];
        self.shed_tombstone_payload();
        true
    }

    fn shed_tombstone_payload(&mut self) {
        if self.header.is_tombstone() && retained_capsule_payload_bytes(true, self.encrypted_payload.len()) == 0 {
            if !self.encrypted_payload.is_empty() || self.encrypted_payload.capacity() > 0 {
                self.encrypted_payload.zeroize();
                self.encrypted_payload.clear();
                self.encrypted_payload.shrink_to_fit();
            }
            self.bao_payload_root.zeroize();
        }
    }

    /// Transitions this capsule into an absorbing tombstone ($\top$), zeroizing and freeing payload bytes.
    pub fn into_tombstone(&mut self, delete_hlc_ms: u64, delete_hlc_logical: u32, delete_auth_56: [u8; 56]) {
        self.header.hlc_ms = delete_hlc_ms;
        self.header.hlc_logical = delete_hlc_logical;
        self.header.flags |= CAPSULE_FLAG_TOMBSTONE;
        self.auth_envelope_56 = delete_auth_56;
        self.shed_tombstone_payload();
    }

    /// Canonical BLAKE3 derived digest over `(header.to_bytes(), author_root_id, bao_payload_root, &auth_envelope_56[..16])`.
    #[must_use] pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key("mycelium-capsule-state-digest");
        hasher.update(&self.header.to_bytes());
        hasher.update(&self.author_root_id);
        hasher.update(&self.bao_payload_root);
        hasher.update(&self.auth_envelope_56[..16]);
        *hasher.finalize().as_bytes()
    }

    fn tiebreak_u64(&self) -> u64 {
        let d = self.state_digest();
        u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
    }

    /// Validates that this capsule satisfies header flag, tombstone, nullifier, and payload size invariants.
    #[must_use]
    pub fn is_well_formed(&self, max_payload_len: usize) -> bool {
        self.header
            .is_well_formed(self.encrypted_payload.len(), max_payload_len)
            && (!self.header.is_custody_nullifier() || self.has_valid_custody_nullifier())
    }

    /// Evaluates the Verus-verified CRDT lattice join decision against `incoming`.
    #[must_use]
    pub fn crdt_join_decision(&self, incoming: &SpacetimeCapsule) -> u8 {
        verify_capsule_join_commutativity_step(
            self.has_valid_custody_nullifier(),
            self.header.is_tombstone(),
            self.header.hlc_ms,
            self.header.hlc_logical,
            self.tiebreak_u64(),
            incoming.has_valid_custody_nullifier(),
            incoming.header.is_tombstone(),
            incoming.header.hlc_ms,
            incoming.header.hlc_logical,
            incoming.tiebreak_u64(),
        )
    }

    /// Joins `incoming` into `self` according to the Verus-verified absorbing tombstone lattice law.
    pub fn join_in_place(&mut self, incoming: SpacetimeCapsule) -> bool {
        if incoming.header.is_custody_nullifier() && !incoming.has_valid_custody_nullifier() {
            return false;
        }
        if self.header.is_cloaked_custody()
            && incoming.has_valid_custody_nullifier()
            && incoming.header.entity_id == self.header.entity_id
        {
            return self.apply_custody_nullifier(incoming.author_root_id, incoming.header.hlc_ms);
        }
        let decision = self.crdt_join_decision(&incoming);
        if decision == CAPSULE_JOIN_ACCEPT_REMOTE {
            let preserved_policy = if incoming.header.is_tombstone()
                && incoming.policy == ScopePolicy::AuthorContacts1Hop
                && self.policy != ScopePolicy::AuthorContacts1Hop
            {
                Some(self.policy.clone())
            } else {
                None
            };
            *self = incoming;
            if let Some(p) = preserved_policy {
                self.policy = p;
            }
            self.shed_tombstone_payload();
            true
        } else {
            self.shed_tombstone_payload();
            false
        }
    }
}

/// Compact 64-byte L2 custody beacon for BLE 5 Extended Advertising APCF, Wi-Fi Aware NAN SSI,
/// and link-local multicast wakeup impulses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct L2CustodyBeacon64 {
    pub cap_flags: u8,
    pub aperture_k: u8,
    pub iblt_root_8b: [u8; 8],
    pub locus_prefix_4b: [u8; 4],
    pub unicast_port: u16,
    #[serde(with = "serde_bytes")]
    pub mailbox_bloom_40b: [u8; 40],
}

impl Default for L2CustodyBeacon64 {
    fn default() -> Self {
        Self {
            cap_flags: 0,
            aperture_k: 0,
            iblt_root_8b: [0u8; 8],
            locus_prefix_4b: [0u8; 4],
            unicast_port: 0,
            mailbox_bloom_40b: [0u8; 40],
        }
    }
}

impl L2CustodyBeacon64 {
    fn bloom_bit_positions(tag: &[u8; 32]) -> [usize; 3] {
        let digest = blake3::derive_key("mycelium-l2-beacon-bloom", tag);
        [
            (u16::from_le_bytes([digest[0], digest[1]]) as usize) % 320,
            (u16::from_le_bytes([digest[2], digest[3]]) as usize) % 320,
            (u16::from_le_bytes([digest[4], digest[5]]) as usize) % 320,
        ]
    }

    /// Serializes the beacon to its canonical 64-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..2].copy_from_slice(&L2_BEACON_MAGIC);
        out[2] = self.cap_flags;
        out[3] = self.aperture_k;
        out[4..12].copy_from_slice(&self.iblt_root_8b);
        out[12..16].copy_from_slice(&self.locus_prefix_4b);
        out[16..18].copy_from_slice(&self.unicast_port.to_le_bytes());
        out[18..58].copy_from_slice(&self.mailbox_bloom_40b);
        out
    }

    /// Deserializes a 64-byte wire buffer into an [`L2CustodyBeacon64`].
    #[must_use]
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() != 64 || buf[0..2] != L2_BEACON_MAGIC {
            return None;
        }
        Some(Self {
            cap_flags: buf[2],
            aperture_k: buf[3],
            iblt_root_8b: core::array::from_fn(|i| buf[4 + i]),
            locus_prefix_4b: core::array::from_fn(|i| buf[12 + i]),
            unicast_port: u16::from_le_bytes([buf[16], buf[17]]),
            mailbox_bloom_40b: core::array::from_fn(|i| buf[18 + i]),
        })
    }

    /// Inserts 3 deterministic Bloom bit hints derived from `tag` into `mailbox_bloom_40b` (`320` bits).
    pub fn insert_tag_hint(&mut self, tag: &[u8; 32]) {
        for bit in Self::bloom_bit_positions(tag) {
            self.mailbox_bloom_40b[bit / 8] |= 1u8 << (bit % 8);
        }
    }

    /// Returns `true` iff all 3 deterministic Bloom bit positions for `tag` are set.
    #[must_use]
    pub fn might_contain_tag(&self, tag: &[u8; 32]) -> bool {
        Self::bloom_bit_positions(tag)
            .into_iter()
            .all(|bit| (self.mailbox_bloom_40b[bit / 8] & (1u8 << (bit % 8))) != 0)
    }

    /// Returns `true` iff the peer beacon advertises a differing IBLT root or matches any watched drop tag.
    #[must_use]
    pub fn should_wake_for_peer(&self, peer: &Self, watched_tags: &[[u8; 32]]) -> bool {
        self.iblt_root_8b != peer.iblt_root_8b || watched_tags.iter().any(|t| peer.might_contain_tag(t))
    }
}

#[inline]
fn le_u64(d: &[u8; 32], off: usize) -> u64 {
    u64::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3], d[off + 4], d[off + 5], d[off + 6], d[off + 7]])
}

#[inline]
const fn fmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn mix64(symbol_idx: u32, digest: &[u8; 32]) -> u64 {
    let (w0, w1, w2, w3) = (le_u64(digest, 0), le_u64(digest, 8), le_u64(digest, 16), le_u64(digest, 24));
    let idx = u64::from(symbol_idx).wrapping_add(1);
    let x = fmix64(w0 ^ w1.rotate_left(17) ^ w2.rotate_left(33) ^ w3.rotate_left(49) ^ idx.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let y = (w1 ^ w3.rotate_left(19)).wrapping_add(idx.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    fmix64(x ^ y.rotate_left((symbol_idx % 63) + 1))
}

/// Deterministic rateless IBLT membership mapping for `symbol_idx` and `digest`.
#[must_use] pub fn rateless_symbol_maps_digest(symbol_idx: u32, digest: &[u8; 32]) -> bool {
    if symbol_idx == 0 { return true; }
    if (symbol_idx as usize) < RATELESS_INITIAL_PREFIX_CELLS {
        let raw = sketch_cell_indices(digest);
        let s = symbol_idx as usize;
        if s == 1 + (raw[0] % 63) || s == 1 + (raw[1] % 63) || s == 1 + (raw[2] % 63) { return true; }
    }
    let (numer, denom) = rateless_harmonic_density_params(symbol_idx);
    (mix64(symbol_idx, digest) % denom) < numer
}

#[inline]
fn xor_into_cell(cell: &mut SketchCell, delta: i32, digest: &[u8; 32], tag: u64) {
    cell.count = cell.count.saturating_add(delta);
    for (dst, &src) in cell.id_xor.iter_mut().zip(digest.iter()) { *dst ^= src; }
    cell.check_xor ^= tag;
}

/// Incremental $O(1)$-maintained Rateless IBLT store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalRatelessStore {
    digests: BTreeSet<[u8; 32]>,
    prefix_cells: [SketchCell; RATELESS_INITIAL_PREFIX_CELLS],
}

impl Default for IncrementalRatelessStore { fn default() -> Self { Self::new() } }

impl IncrementalRatelessStore {
    /// Creates an empty [`IncrementalRatelessStore`].
    #[must_use] pub fn new() -> Self {
        Self { digests: BTreeSet::new(), prefix_cells: [SketchCell::default(); RATELESS_INITIAL_PREFIX_CELLS] }
    }

    /// Builds a store from an iterator of digests.
    #[must_use] pub fn from_digests<I: IntoIterator<Item = [u8; 32]>>(iter: I) -> Self {
        let mut store = Self::new();
        for d in iter { store.insert(d); }
        store
    }

    fn apply_prefix_signed(&mut self, digest: &[u8; 32], delta: i32) {
        let tag = gf64_frobenius_tag(digest);
        for (idx, cell) in self.prefix_cells.iter_mut().enumerate() {
            if rateless_symbol_maps_digest(idx as u32, digest) { xor_into_cell(cell, delta, digest, tag); }
        }
    }

    /// Inserts `digest` in $O(1)$ time (fixed 64-cell prefix update), failing closed once
    /// [`MAX_RATELESS_DIGESTS`] (`65,536`) digests are resident.
    pub fn insert(&mut self, digest: [u8; 32]) -> bool {
        let already_present = self.digests.contains(&digest);
        if !rateless_store_can_admit_digest(self.digests.len(), already_present) {
            return false;
        }
        let inserted = self.digests.insert(digest);
        debug_assert!(inserted);
        self.apply_prefix_signed(&digest, 1);
        true
    }

    /// Removes `digest` in $O(1)$ time (XOR-unrolling mapped cells in `0..64`).
    pub fn remove(&mut self, digest: &[u8; 32]) -> bool {
        if !self.digests.remove(digest) { return false; }
        self.apply_prefix_signed(digest, -1);
        true
    }

    /// Atomically replaces `old` (if `Some`) with `new` in $O(1)$ time.
    pub fn replace(&mut self, old: Option<[u8; 32]>, new: [u8; 32]) {
        if old == Some(new) && self.digests.contains(&new) { return; }
        if let Some(prev) = old { self.remove(&prev); }
        self.insert(new);
    }

    #[must_use] pub fn len(&self) -> usize { self.digests.len() }
    #[must_use] pub fn is_empty(&self) -> bool { self.digests.is_empty() }
    #[must_use] pub fn contains(&self, d: &[u8; 32]) -> bool { self.digests.contains(d) }
    #[must_use] pub fn digests(&self) -> &BTreeSet<[u8; 32]> { &self.digests }
    #[must_use] pub fn origin_cell(&self) -> SketchCell { self.prefix_cells[0] }
    #[must_use] pub fn matches_remote_origin(&self, remote_cell0: &SketchCell) -> bool { self.prefix_cells[0] == *remote_cell0 }
    #[must_use] pub fn prefix_cells(&self) -> &[SketchCell; RATELESS_INITIAL_PREFIX_CELLS] { &self.prefix_cells }

    /// Encodes `count` symbols starting at `start_idx`, reading `< 64` from `prefix_cells` in $O(1)$.
    #[must_use] pub fn encode_symbols(&self, start_idx: u32, count: usize) -> Vec<SketchCell> {
        let mut out = Vec::with_capacity(count);
        if count == 0 { return out; }
        let mut next_idx = u64::from(start_idx);
        let end_idx = next_idx.saturating_add(count as u64);
        while next_idx < RATELESS_INITIAL_PREFIX_CELLS as u64 && next_idx < end_idx {
            out.push(self.prefix_cells[next_idx as usize]);
            next_idx += 1;
        }
        let (ext_start, ext_end) = (next_idx, end_idx.min(u64::from(u32::MAX).saturating_add(1)));
        if ext_start >= ext_end { return out; }
        let mut ext_cells = vec![SketchCell::default(); (ext_end - ext_start) as usize];
        for digest in &self.digests {
            let tag = gf64_frobenius_tag(digest);
            for (offset, cell) in ext_cells.iter_mut().enumerate() {
                if rateless_symbol_maps_digest((ext_start + offset as u64) as u32, digest) {
                    xor_into_cell(cell, 1, digest, tag);
                }
            }
        }
        out.extend(ext_cells);
        out
    }

    /// Emits a single coded symbol at `symbol_idx` without heap allocation.
    #[must_use]
    pub fn encode_symbol(&self, symbol_idx: u32) -> SketchCell {
        if (symbol_idx as usize) < RATELESS_INITIAL_PREFIX_CELLS {
            return self.prefix_cells[symbol_idx as usize];
        }
        let mut cell = SketchCell::default();
        for digest in &self.digests {
            if rateless_symbol_maps_digest(symbol_idx, digest) {
                xor_into_cell(&mut cell, 1, digest, gf64_frobenius_tag(digest));
            }
        }
        cell
    }
}

/// Narrow algebraic port for incremental set reconciliation (`IncrementalRatelessStore`).
///
/// Decouples symmetric-difference discovery over opaque digests from transport sockets,
/// wire framing, and application payloads.
pub trait SetReconcilerPort {
    /// Digest key tracked in the reconciliation set.
    type Digest: Copy + Eq;
    /// Coded symbol emitted for rateless streaming.
    type Symbol: Clone;
    /// Outcome produced when peeling local vs. remote coded symbols.
    type PeelOutcome;

    /// Inserts `digest` into the reconciler, returning `true` if newly inserted.
    fn insert_digest(&mut self, digest: Self::Digest) -> bool;

    /// Removes `digest` from the reconciler, returning `true` if previously present.
    fn remove_digest(&mut self, digest: &Self::Digest) -> bool;

    /// Emits the coded symbol at zero-based stream index `symbol_idx`.
    fn emit_coded_symbol(&self, symbol_idx: u32) -> Self::Symbol;

    /// Emits `count` contiguous coded symbols starting at `start_idx`.
    fn emit_coded_symbols(&self, start_idx: u32, count: usize) -> Vec<Self::Symbol> {
        (0..count)
            .map(|offset| self.emit_coded_symbol(start_idx.saturating_add(offset as u32)))
            .collect()
    }

    /// Peels the symmetric difference against `remote_symbols`.
    fn peel_difference(&self, remote_symbols: &[Self::Symbol]) -> Self::PeelOutcome;

    /// Returns the number of tracked digests.
    fn len(&self) -> usize;

    /// Returns `true` if no digests are tracked.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SetReconcilerPort for IncrementalRatelessStore {
    type Digest = [u8; 32];
    type Symbol = SketchCell;
    type PeelOutcome = RatelessPeelOutcome;

    #[inline]
    fn insert_digest(&mut self, digest: [u8; 32]) -> bool {
        self.insert(digest)
    }

    #[inline]
    fn remove_digest(&mut self, digest: &[u8; 32]) -> bool {
        self.remove(digest)
    }

    #[inline]
    fn emit_coded_symbol(&self, symbol_idx: u32) -> SketchCell {
        self.encode_symbol(symbol_idx)
    }

    #[inline]
    fn emit_coded_symbols(&self, start_idx: u32, count: usize) -> Vec<SketchCell> {
        self.encode_symbols(start_idx, count)
    }

    #[inline]
    fn peel_difference(&self, remote_symbols: &[SketchCell]) -> RatelessPeelOutcome {
        let local_symbols = self.encode_symbols(0, remote_symbols.len());
        peel_rateless_difference(&local_symbols, remote_symbols)
    }

    #[inline]
    fn len(&self) -> usize {
        IncrementalRatelessStore::len(self)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        IncrementalRatelessStore::is_empty(self)
    }
}

/// Outcome of peeling a rateless symbol stream difference between local and remote peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatelessPeelOutcome {
    pub origin_equal: bool, pub complete: bool,
    pub local_only: Vec<[u8; 32]>, pub remote_only: Vec<[u8; 32]>, pub unpeeled_cells: usize,
}

/// Subtracts `local_symbols - remote_symbols` across `0..min_len` and peels pure cells iteratively.
#[must_use] pub fn peel_rateless_difference(local_symbols: &[SketchCell], remote_symbols: &[SketchCell]) -> RatelessPeelOutcome {
    let min_len = local_symbols.len().min(remote_symbols.len());
    if min_len == 0 {
        let both_empty = local_symbols.is_empty() && remote_symbols.is_empty();
        return RatelessPeelOutcome { origin_equal: both_empty, complete: both_empty, ..Default::default() };
    }
    let mut diff: Vec<SketchCell> = local_symbols[..min_len].iter().zip(&remote_symbols[..min_len])
        .map(|(l, r)| SketchCell {
            count: l.count.saturating_sub(r.count),
            id_xor: core::array::from_fn(|k| l.id_xor[k] ^ r.id_xor[k]),
            check_xor: l.check_xor ^ r.check_xor,
        }).collect();
    let is_zero = |c: &SketchCell| c.count == 0 && c.id_xor == [0u8; 32] && c.check_xor == 0;
    if diff.iter().all(is_zero) { return RatelessPeelOutcome { origin_equal: true, complete: true, ..Default::default() }; }
    let origin_equal = is_zero(&diff[0]);
    let (mut local_set, mut remote_set) = (BTreeSet::new(), BTreeSet::new());
    loop {
        let mut progress = false;
        for idx in (0..min_len).rev() {
            let cell = diff[idx];
            if (cell.count == 1 || cell.count == -1) && gf64_frobenius_tag(&cell.id_xor) == cell.check_xor {
                let (digest, sign, tag) = (cell.id_xor, cell.count, cell.check_xor);
                let inserted = if sign == 1 { local_set.insert(digest) } else { remote_set.insert(digest) };
                if !inserted { continue; }
                for (j, target) in diff.iter_mut().enumerate() {
                    if rateless_symbol_maps_digest(j as u32, &digest) { xor_into_cell(target, -sign, &digest, tag); }
                }
                progress = true;
            }
        }
        if !progress { break; }
    }
    let unpeeled_cells = diff.iter().filter(|c| !is_zero(c)).count();
    RatelessPeelOutcome {
        origin_equal, complete: unpeeled_cells == 0,
        local_only: local_set.into_iter().collect(), remote_only: remote_set.into_iter().collect(), unpeeled_cells,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_digest(label: &str, idx: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(label.as_bytes());
        h.update(&idx.to_le_bytes());
        *h.finalize().as_bytes()
    }

    #[test]
    fn scope_derivations_and_canonical_dm_channel_are_symmetric_and_domain_separated() {
        let (a, b) = ([0x11u8; 32], [0x99u8; 32]);
        assert_eq!(SpacetimeScope::pair(&a, &b), SpacetimeScope::pair(&b, &a));
        assert_eq!(derive_canonical_pair_dm_channel(&a, &b), derive_canonical_pair_dm_channel(&b, &a));
        assert!(derive_canonical_pair_dm_channel(&a, &b).starts_with("dm:"));
        assert_eq!(derive_canonical_pair_dm_channel(&a, &b).len(), 3 + 32);
        assert_ne!(SpacetimeScope::self_root(&a), SpacetimeScope::self_root(&b));
        assert_ne!(SpacetimeScope::group(&a, 0), SpacetimeScope::group(&a, 1));
        assert_ne!(SpacetimeScope::feed(&a, 0), SpacetimeScope::feed(&a, 1));
        assert_ne!(SpacetimeScope::group(&a, 0), SpacetimeScope::feed(&a, 0));
        let (rec_scope, epoch0_key) = SpacetimeScope::self_recovery(&a);
        assert_ne!(rec_scope, epoch0_key);
        assert_ne!(rec_scope, SpacetimeScope::self_root(&a));
        let blind_tag = derive_self_recovery_rendezvous_tag(&rec_scope);
        assert_ne!(blind_tag, rec_scope);
        assert!(verify_self_recovery_tag_preimage(&blind_tag, &rec_scope));
        let mut bad_scope = rec_scope;
        bad_scope[0] ^= 1;
        assert!(!verify_self_recovery_tag_preimage(&blind_tag, &bad_scope));
    }

    #[test]
    fn capsule_header_roundtrip_absorbing_tombstone_and_lattice_commutativity() {
        let hdr = SpacetimeCapsuleHeader {
            scope_id: [0x22u8; 32], entity_id: [0x33u8; 32], parent_fold: [0x44u8; 16],
            hlc_ms: 1_700_000_123_456, hlc_logical: 42, flags: CAPSULE_FLAG_EDITED,
        };
        let raw = hdr.to_bytes();
        assert_eq!(raw.len(), 96);
        let decoded = SpacetimeCapsuleHeader::from_bytes(&raw);
        assert_eq!(decoded, hdr);
        assert!(decoded.is_edited() && !decoded.is_tombstone());
        let cap = |ms, log, edited, bao, pay, auth| SpacetimeCapsule::new_live(
            hdr.scope_id, hdr.entity_id, hdr.parent_fold, ms, log, edited, [0x55u8; 32], [0x66u8; 32], bao, pay, auth,
        );
        let live_v1 = cap(1_000, 0, false, [0x77u8; 32], vec![0xAB; 256], [0x88u8; 56]);
        let live_v2_edit = cap(2_000, 1, true, [0x79u8; 32], vec![0xCD; 512], [0x89u8; 56]);
        let (mut ab, mut ba) = (live_v1.clone(), live_v2_edit.clone());
        assert!(ab.join_in_place(live_v2_edit.clone()));
        assert!(!ba.join_in_place(live_v1.clone()));
        assert_eq!(ab, ba);
        assert_eq!(ab.header.hlc_ms, 2_000);
        assert!(ab.header.is_edited() && !ab.join_in_place(live_v2_edit));
        let mut tomb = live_v1;
        tomb.into_tombstone(1_100, 0, [0x99u8; 56]);
        assert!(tomb.header.is_tombstone() && tomb.encrypted_payload.is_empty());
        assert_eq!((tomb.encrypted_payload.capacity(), tomb.bao_payload_root), (0, [0u8; 32]));
        let live_future = cap(9_999_999, 99, true, [0x7Au8; 32], vec![0xEF; 128], [0xAAu8; 56]);
        let (mut tomb_then_future, mut future_then_tomb) = (tomb.clone(), live_future.clone());
        assert!(!tomb_then_future.join_in_place(live_future));
        assert!(future_then_tomb.join_in_place(tomb));
        assert_eq!(tomb_then_future, future_then_tomb);
        assert!(future_then_tomb.header.is_tombstone() && future_then_tomb.encrypted_payload.is_empty());
        assert_eq!(future_then_tomb.encrypted_payload.capacity(), 0);
    }

    #[test]
    fn incremental_rateless_store_matches_rebuild_and_peels_small_and_large_diffs() {
        let mut store = IncrementalRatelessStore::new();
        let items: Vec<[u8; 32]> = (0..120u64).map(|i| test_digest("item", i)).collect();
        for &d in &items { assert!(store.insert(d)); }
        assert!(!store.insert(items[0]));
        for d in &items[10..40] { assert!(store.remove(d)); }
        assert!(!store.remove(&items[10]));
        for i in 0..10u64 { store.replace(Some(items[50 + i as usize]), test_digest("replaced", i)); }
        let rebuilt = IncrementalRatelessStore::from_digests(store.digests().iter().copied());
        assert_eq!(store.prefix_cells(), rebuilt.prefix_cells());
        assert!(store.matches_remote_origin(&rebuilt.origin_cell()));
        let zero_outcome = peel_rateless_difference(&[store.origin_cell()], &[rebuilt.origin_cell()]);
        assert!(zero_outcome.origin_equal && zero_outcome.complete && zero_outcome.local_only.is_empty() && zero_outcome.remote_only.is_empty());

        let check_diff = |base_n: u64, delta_n: u64, tag: &str, ext: usize| {
            let shared: Vec<[u8; 32]> = (0..base_n).map(|i| test_digest(tag, i)).collect();
            let (mut loc, mut rem) = (IncrementalRatelessStore::from_digests(shared.iter().copied()), IncrementalRatelessStore::from_digests(shared.iter().copied()));
            let (mut exp_l, mut exp_r) = (BTreeSet::new(), BTreeSet::new());
            for i in 0..delta_n {
                let (dl, dr) = (test_digest(&format!("{tag}-l"), i), test_digest(&format!("{tag}-r"), i));
                loc.insert(dl); rem.insert(dr); exp_l.insert(dl); exp_r.insert(dr);
            }
            assert!(!loc.matches_remote_origin(&rem.origin_cell()));
            let (mut ls, mut rs) = (loc.prefix_cells().to_vec(), rem.prefix_cells().to_vec());
            if ext > 0 { ls.extend(loc.encode_symbols(64, ext)); rs.extend(rem.encode_symbols(64, ext)); assert_eq!(ls, loc.encode_symbols(0, 64 + ext)); }
            let out = peel_rateless_difference(&ls, &rs);
            assert!(!out.origin_equal && out.complete && out.unpeeled_cells == 0);
            assert_eq!(out.local_only.into_iter().collect::<BTreeSet<_>>(), exp_l);
            assert_eq!(out.remote_only.into_iter().collect::<BTreeSet<_>>(), exp_r);
        };
        check_diff(300, 10, "base", 0);
        check_diff(2_000, 90, "shared-2k", 320);
    }

    #[test]
    fn cloaked_custody_preimage_nullifier_and_forged_rejection() {
        let drop_tag = test_digest("drop-tag", 1);
        let preimage = test_digest("nullifier-preimage", 42);
        let forged_preimage = test_digest("forged-preimage", 99);
        let entity_id = *blake3::hash(&preimage).as_bytes();
        let parent_fold = [0x12u8; 16];
        let payload = vec![0xDEu8; 2_048];
        let expected_bao = *blake3::hash(&payload).as_bytes();

        let mut cloaked = SpacetimeCapsule::new_cloaked_custody(
            drop_tag,
            entity_id,
            parent_fold,
            1_700_000_000_000,
            8,
            payload,
            [0xAAu8; 56],
        );
        assert!(cloaked.header.is_cloaked_custody());
        assert!(!cloaked.header.is_tombstone());
        assert!(!cloaked.header.is_custody_nullifier());
        assert!(!cloaked.has_valid_custody_nullifier());
        assert_eq!(cloaked.header.hlc_logical, 8);
        assert_eq!(cloaked.author_root_id, [0u8; 32]);
        assert_eq!(cloaked.sender_device_id, [0u8; 32]);
        assert_eq!(cloaked.bao_payload_root, expected_bao);

        // Forged preimage must be rejected both directly and via join_in_place
        assert!(!cloaked.apply_custody_nullifier(forged_preimage, 1_700_000_001_000));
        assert!(!cloaked.header.is_tombstone());
        assert_eq!(cloaked.encrypted_payload.len(), 2_048);

        let mut forged_nullifier =
            SpacetimeCapsule::new_custody_nullifier(drop_tag, forged_preimage, parent_fold, 1_700_000_001_000);
        forged_nullifier.header.entity_id = entity_id;
        assert!(!forged_nullifier.has_valid_custody_nullifier());
        assert!(!cloaked.join_in_place(forged_nullifier));
        assert!(!cloaked.header.is_tombstone());
        assert_eq!(cloaked.encrypted_payload.len(), 2_048);

        // Valid preimage nullifier transitions in-place, zeroizes, and frees payload (0 B)
        let nullifier = SpacetimeCapsule::new_custody_nullifier(
            drop_tag,
            preimage,
            parent_fold,
            1_700_000_005_000,
        );
        assert!(nullifier.has_valid_custody_nullifier());
        assert!(nullifier.header.is_cloaked_custody());
        assert!(nullifier.header.is_tombstone());
        assert!(nullifier.header.is_custody_nullifier());

        let mut joined = cloaked.clone();
        assert!(joined.join_in_place(nullifier.clone()));
        assert!(joined.has_valid_custody_nullifier());
        assert!(joined.header.is_tombstone());
        assert_eq!(joined.header.hlc_ms, 1_700_000_005_000);
        assert_eq!(joined.header.hlc_logical, 0);
        assert_eq!(joined.author_root_id, preimage);
        assert_eq!(joined.auth_envelope_56, [0u8; 56]);
        assert_eq!(joined.bao_payload_root, [0u8; 32]);
        assert!(joined.encrypted_payload.is_empty());
        assert_eq!(joined.encrypted_payload.capacity(), 0);

        // Idempotent re-application returns false
        assert!(!joined.apply_custody_nullifier(preimage, 1_700_000_009_000));
        assert!(!joined.join_in_place(nullifier));

        // Absorbing nullifier semilattice: live ciphertext with higher HLC cannot resurrect nullified entry
        let live_future = SpacetimeCapsule::new_cloaked_custody(
            drop_tag,
            entity_id,
            parent_fold,
            9_999_999_999_999,
            16,
            vec![0xEFu8; 512],
            [0xBBu8; 56],
        );
        assert!(!joined.join_in_place(live_future));
        assert!(joined.has_valid_custody_nullifier());
        assert!(joined.encrypted_payload.is_empty());
        assert_eq!(joined.encrypted_payload.capacity(), 0);
    }

    #[test]
    fn l2_custody_beacon64_roundtrip_bloom_and_wakeup() {
        let tag_a = test_digest("watch-tag", 1);
        let tag_b = test_digest("watch-tag", 2);
        let tag_other = test_digest("other-tag", 3);

        let mut beacon = L2CustodyBeacon64 {
            cap_flags: L2_CAP_WIFI_AWARE_NAN | L2_CAP_BLE5_EXT_ADV | L2_CAP_LINK_UNICAST,
            aperture_k: 4,
            iblt_root_8b: [1, 2, 3, 4, 5, 6, 7, 8],
            locus_prefix_4b: [0xAA, 0xBB, 0xCC, 0xDD],
            unicast_port: 49_152,
            mailbox_bloom_40b: [0u8; 40],
        };
        beacon.insert_tag_hint(&tag_a);
        assert!(beacon.might_contain_tag(&tag_a));
        assert!(!beacon.might_contain_tag(&tag_other));

        let wire = beacon.to_bytes();
        assert_eq!(wire.len(), 64);
        assert_eq!(&wire[0..2], &L2_BEACON_MAGIC);
        let decoded = L2CustodyBeacon64::from_bytes(&wire).expect("valid 64-byte beacon");
        assert_eq!(decoded, beacon);
        assert!(decoded.might_contain_tag(&tag_a));

        // Bad magic or wrong length rejected
        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert!(L2CustodyBeacon64::from_bytes(&bad_magic).is_none());
        assert!(L2CustodyBeacon64::from_bytes(&wire[..63]).is_none());

        // Same IBLT root + no watched tag -> no wakeup
        let local_same = beacon;
        assert!(!local_same.should_wake_for_peer(&decoded, &[tag_b]));
        // Same IBLT root + watched tag present in peer bloom -> wakeup
        assert!(local_same.should_wake_for_peer(&decoded, &[tag_b, tag_a]));
        // Different IBLT root -> wakeup even without watched tag match
        let mut peer_diff_root = decoded;
        peer_diff_root.iblt_root_8b[0] ^= 0xFF;
        assert!(local_same.should_wake_for_peer(&peer_diff_root, &[tag_other]));
    }

    #[test]
    fn scope_policy_authorization_and_tombstone_preservation() {
        let local = [0x11u8; 32];
        let author = [0x22u8; 32];
        let peer = [0x33u8; 32];
        let other = [0x44u8; 32];

        assert_ne!(SpacetimeScope::system_control(&local), SpacetimeScope::self_root(&local));

        assert!(ScopePolicy::SelfOnly.authorize_for_peer(&local, &local, &local, false, false, false, false, false, false, false));
        assert!(!ScopePolicy::SelfOnly.authorize_for_peer(&peer, &local, &local, false, true, true, true, true, true, true));

        let pair_pol = ScopePolicy::Pair(local, peer);
        assert!(pair_pol.authorize_for_peer(&peer, &local, &local, false, false, false, false, false, false, false));
        assert!(!pair_pol.authorize_for_peer(&other, &local, &local, false, true, true, true, true, true, true));

        assert!(ScopePolicy::CloseContacts.authorize_for_peer(&peer, &local, &local, false, true, true, false, false, false, false));
        assert!(!ScopePolicy::CloseContacts.authorize_for_peer(&peer, &local, &local, false, true, false, false, false, false, false));
        assert!(!ScopePolicy::CloseContacts.authorize_for_peer(&peer, &local, &author, false, true, true, false, false, false, false));

        assert!(ScopePolicy::AuthorContacts1Hop.authorize_for_peer(&author, &local, &author, false, false, false, false, false, false, false));
        assert!(ScopePolicy::AuthorContacts1Hop.authorize_for_peer(&peer, &local, &author, false, false, false, true, false, false, false));
        assert!(!ScopePolicy::AuthorContacts1Hop.authorize_for_peer(&peer, &local, &author, false, true, false, false, false, false, false));

        assert!(ScopePolicy::Contacts2HopFoaf.authorize_for_peer(&peer, &local, &author, false, false, false, false, true, false, false));
        assert!(ScopePolicy::ContactsOrSoftBridge.authorize_for_peer(&peer, &local, &author, false, false, false, false, false, true, false));
        assert!(ScopePolicy::ExplicitRatchetMembers.authorize_for_peer(&peer, &local, &author, false, false, false, false, false, false, true));
        assert!(ScopePolicy::ExplicitRoots(vec![peer]).authorize_for_peer(&peer, &local, &author, false, false, false, false, false, false, false));
        assert!(ScopePolicy::SystemControl.authorize_for_peer(&peer, &local, &author, false, false, false, false, false, true, false));
        assert!(ScopePolicy::BlindCustody.authorize_for_peer(&other, &local, &author, false, false, false, false, false, false, false));
        assert!(!ScopePolicy::BlindCustody.authorize_for_peer(&local, &local, &author, true, true, true, true, true, true, true));

        let mut live = SpacetimeCapsule::new_live(
            [0x01; 32], [0x02; 32], [0u8; 16], 100, 0, false, local, local, [0x03; 32], vec![1, 2, 3], [0u8; 56],
        )
        .with_policy(ScopePolicy::Pair(local, peer));
        let tomb_default = SpacetimeCapsule::new_tombstone(
            [0x01; 32], [0x02; 32], [0u8; 16], 200, 0, local, local, [0u8; 56],
        );
        assert!(live.join_in_place(tomb_default));
        assert!(live.header.is_tombstone());
        assert_eq!(live.policy, ScopePolicy::Pair(local, peer));
    }

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn make_root(seed: u64) -> [u8; 32] {
        test_digest("root-seed", seed)
    }

    fn make_capsule_variant(
        seed: u64,
        hlc_ms: u64,
        hlc_logical: u32,
        kind: u8,
    ) -> SpacetimeCapsule {
        let scope_id = test_digest("scope", seed);
        let entity_id = test_digest("entity", seed & 0x0F);
        let parent_fold = [((seed & 0xFF) as u8); 16];
        let author = make_root(seed + 100);
        let sender = make_root(seed + 200);
        let auth = [((seed.wrapping_mul(13) & 0xFF) as u8); 56];
        match kind {
            0 => SpacetimeCapsule::new_live(
                scope_id,
                entity_id,
                parent_fold,
                hlc_ms,
                hlc_logical,
                false,
                author,
                sender,
                test_digest("bao", seed),
                vec![(seed as u8) ^ 0x5A; (seed as usize % 64) + 1],
                auth,
            ),
            1 => SpacetimeCapsule::new_live(
                scope_id,
                entity_id,
                parent_fold,
                hlc_ms,
                hlc_logical,
                true,
                author,
                sender,
                test_digest("bao-edit", seed),
                vec![(seed as u8) ^ 0xA5; (seed as usize % 48) + 8],
                auth,
            ),
            2 => SpacetimeCapsule::new_tombstone(
                scope_id,
                entity_id,
                parent_fold,
                hlc_ms,
                hlc_logical,
                author,
                sender,
                auth,
            ),
            3 => SpacetimeCapsule::new_cloaked_custody(
                scope_id,
                entity_id,
                parent_fold,
                hlc_ms,
                hlc_logical,
                vec![(seed as u8) ^ 0x3C; (seed as usize % 32) + 16],
                auth,
            ),
            _ => {
                let preimage = test_digest("preimage", seed);
                SpacetimeCapsule::new_custody_nullifier(scope_id, preimage, parent_fold, hlc_ms)
            }
        }
    }

    // Minimal deterministic RFC 8949 CBOR encoder/decoder for SpacetimeCapsule wire corruption & truncation tests.
    fn cbor_push_uint(out: &mut Vec<u8>, major: u8, val: u64) {
        let prefix = major << 5;
        if val < 24 {
            out.push(prefix | (val as u8));
        } else if val <= u64::from(u8::MAX) {
            out.push(prefix | 24);
            out.push(val as u8);
        } else if val <= u64::from(u16::MAX) {
            out.push(prefix | 25);
            out.extend_from_slice(&(val as u16).to_be_bytes());
        } else if val <= u64::from(u32::MAX) {
            out.push(prefix | 26);
            out.extend_from_slice(&(val as u32).to_be_bytes());
        } else {
            out.push(prefix | 27);
            out.extend_from_slice(&val.to_be_bytes());
        }
    }

    fn cbor_push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        cbor_push_uint(out, 2, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }

    fn cbor_encode_policy(out: &mut Vec<u8>, policy: &ScopePolicy) {
        match policy {
            ScopePolicy::SelfOnly => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_SELF_ONLY));
            }
            ScopePolicy::Pair(a, b) => {
                cbor_push_uint(out, 4, 3);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_PAIR));
                cbor_push_bytes(out, a);
                cbor_push_bytes(out, b);
            }
            ScopePolicy::CloseContacts => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_CLOSE_CONTACTS));
            }
            ScopePolicy::AuthorContacts1Hop => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_AUTHOR_CONTACTS_1HOP));
            }
            ScopePolicy::Contacts2HopFoaf => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_CONTACTS_2HOP_FOAF));
            }
            ScopePolicy::ContactsOrSoftBridge => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE));
            }
            ScopePolicy::ExplicitRatchetMembers => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS));
            }
            ScopePolicy::ExplicitRoots(roots) => {
                cbor_push_uint(out, 4, 2);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_EXPLICIT_ROOTS));
                cbor_push_uint(out, 4, roots.len() as u64);
                for root in roots {
                    cbor_push_bytes(out, root);
                }
            }
            ScopePolicy::SystemControl => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_SYSTEM_CONTROL));
            }
            ScopePolicy::BlindCustody => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_BLIND_CUSTODY));
            }
            ScopePolicy::ProximityIsland => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_PROXIMITY_ISLAND));
            }
            ScopePolicy::ProximityBlindCustody => {
                cbor_push_uint(out, 4, 1);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY));
            }
            ScopePolicy::Unknown { raw_cbor } => {
                cbor_push_uint(out, 4, 2);
                cbor_push_uint(out, 0, u64::from(SCOPE_POLICY_UNKNOWN));
                cbor_push_bytes(out, raw_cbor);
            }
        }
    }

    fn cbor_encode_capsule(cap: &SpacetimeCapsule) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + cap.encrypted_payload.len());
        cbor_push_uint(&mut out, 4, 6);
        cbor_push_bytes(&mut out, &cap.header.to_bytes());
        cbor_push_bytes(&mut out, &cap.author_root_id);
        cbor_push_bytes(&mut out, &cap.sender_device_id);
        cbor_push_bytes(&mut out, &cap.bao_payload_root);
        cbor_push_bytes(&mut out, &cap.encrypted_payload);
        cbor_push_bytes(&mut out, &cap.auth_envelope_56);
        cbor_encode_policy(&mut out, &cap.policy);
        // Wrap outer [capsule_fields, policy] in deterministic container (fix: 7 elements)
        out[0] = (4 << 5) | 7;
        out
    }

    fn cbor_read_uint(buf: &mut &[u8], expected_major: u8) -> Result<u64, &'static str> {
        let (&head, rest) = buf.split_first().ok_or("truncated cbor head")?;
        *buf = rest;
        let major = head >> 5;
        let ai = head & 0x1F;
        if major != expected_major {
            return Err("unexpected cbor major type");
        }
        if ai < 24 {
            Ok(u64::from(ai))
        } else if ai == 24 {
            let (&b, r) = buf.split_first().ok_or("truncated u8 arg")?;
            *buf = r;
            if b < 24 {
                return Err("non-canonical cbor u8");
            }
            Ok(u64::from(b))
        } else if ai == 25 {
            if buf.len() < 2 {
                return Err("truncated u16 arg");
            }
            let (raw, r) = buf.split_at(2);
            *buf = r;
            let v = u16::from_be_bytes([raw[0], raw[1]]);
            if v <= u16::from(u8::MAX) {
                return Err("non-canonical cbor u16");
            }
            Ok(u64::from(v))
        } else if ai == 26 {
            if buf.len() < 4 {
                return Err("truncated u32 arg");
            }
            let (raw, r) = buf.split_at(4);
            *buf = r;
            let v = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if v <= u32::from(u16::MAX) {
                return Err("non-canonical cbor u32");
            }
            Ok(u64::from(v))
        } else if ai == 27 {
            if buf.len() < 8 {
                return Err("truncated u64 arg");
            }
            let (raw, r) = buf.split_at(8);
            *buf = r;
            let v = u64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            if v <= u64::from(u32::MAX) {
                return Err("non-canonical cbor u64");
            }
            Ok(v)
        } else {
            Err("indefinite or reserved cbor additional info")
        }
    }

    fn cbor_read_bytes(buf: &mut &[u8], max_len: usize) -> Result<Vec<u8>, &'static str> {
        let len_u64 = cbor_read_uint(buf, 2)?;
        let len = usize::try_from(len_u64).map_err(|_| "length overflow")?;
        if len > max_len || len > buf.len() {
            return Err("oversized or truncated cbor byte string");
        }
        let (slice, rest) = buf.split_at(len);
        *buf = rest;
        Ok(slice.to_vec())
    }

    fn cbor_read_fixed_32(buf: &mut &[u8]) -> Result<[u8; 32], &'static str> {
        let raw = cbor_read_bytes(buf, 32)?;
        raw.try_into().map_err(|_| "expected 32 bytes")
    }

    fn cbor_decode_policy(buf: &mut &[u8]) -> Result<ScopePolicy, &'static str> {
        let arr_len = cbor_read_uint(buf, 4)?;
        if arr_len == 0 || arr_len > 3 {
            return Err("invalid policy array length");
        }
        let tag = u8::try_from(cbor_read_uint(buf, 0)?).map_err(|_| "policy tag overflow")?;
        match tag {
            SCOPE_POLICY_SELF_ONLY if arr_len == 1 => Ok(ScopePolicy::SelfOnly),
            SCOPE_POLICY_PAIR if arr_len == 3 => {
                Ok(ScopePolicy::Pair(cbor_read_fixed_32(buf)?, cbor_read_fixed_32(buf)?))
            }
            SCOPE_POLICY_CLOSE_CONTACTS if arr_len == 1 => Ok(ScopePolicy::CloseContacts),
            SCOPE_POLICY_AUTHOR_CONTACTS_1HOP if arr_len == 1 => Ok(ScopePolicy::AuthorContacts1Hop),
            SCOPE_POLICY_CONTACTS_2HOP_FOAF if arr_len == 1 => Ok(ScopePolicy::Contacts2HopFoaf),
            SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE if arr_len == 1 => {
                Ok(ScopePolicy::ContactsOrSoftBridge)
            }
            SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS if arr_len == 1 => {
                Ok(ScopePolicy::ExplicitRatchetMembers)
            }
            SCOPE_POLICY_EXPLICIT_ROOTS if arr_len == 2 => {
                let count_u64 = cbor_read_uint(buf, 4)?;
                let count = usize::try_from(count_u64).map_err(|_| "roots count overflow")?;
                if count > 64 {
                    return Err("too many explicit roots");
                }
                let mut roots = Vec::with_capacity(count);
                for _ in 0..count {
                    roots.push(cbor_read_fixed_32(buf)?);
                }
                Ok(ScopePolicy::ExplicitRoots(roots))
            }
            SCOPE_POLICY_SYSTEM_CONTROL if arr_len == 1 => Ok(ScopePolicy::SystemControl),
            SCOPE_POLICY_BLIND_CUSTODY if arr_len == 1 => Ok(ScopePolicy::BlindCustody),
            SCOPE_POLICY_PROXIMITY_ISLAND if arr_len == 1 => Ok(ScopePolicy::ProximityIsland),
            SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY if arr_len == 1 => {
                Ok(ScopePolicy::ProximityBlindCustody)
            }
            SCOPE_POLICY_UNKNOWN if arr_len == 2 => Ok(ScopePolicy::Unknown {
                raw_cbor: cbor_read_bytes(buf, 4_096)?,
            }),
            _ => Err("unknown policy tag or arity mismatch"),
        }
    }

    fn cbor_decode_capsule(input: &[u8], max_payload_len: usize) -> Result<SpacetimeCapsule, &'static str> {
        let mut cursor = input;
        if cbor_read_uint(&mut cursor, 4)? != 7 {
            return Err("expected 7-element capsule array");
        }
        let hdr_raw = cbor_read_bytes(&mut cursor, CAPSULE_HEADER_BYTES)?;
        let hdr_arr: [u8; CAPSULE_HEADER_BYTES] =
            hdr_raw.try_into().map_err(|_| "invalid header length")?;
        let header = SpacetimeCapsuleHeader::from_bytes(&hdr_arr);
        let author_root_id = cbor_read_fixed_32(&mut cursor)?;
        let sender_device_id = cbor_read_fixed_32(&mut cursor)?;
        let bao_payload_root = cbor_read_fixed_32(&mut cursor)?;
        let encrypted_payload = cbor_read_bytes(&mut cursor, max_payload_len)?;
        let auth_raw = cbor_read_bytes(&mut cursor, 56)?;
        let auth_envelope_56: [u8; 56] =
            auth_raw.try_into().map_err(|_| "invalid auth envelope length")?;
        let policy = cbor_decode_policy(&mut cursor)?;
        if !cursor.is_empty() {
            return Err("trailing cbor bytes");
        }
        let cap = SpacetimeCapsule {
            header,
            author_root_id,
            sender_device_id,
            bao_payload_root,
            encrypted_payload,
            auth_envelope_56,
            policy,
        };
        if !cap.is_well_formed(max_payload_len) {
            return Err("capsule invariants violated");
        }
        Ok(cap)
    }

    #[test]
    fn scope_policy_exhaustive_matrix_and_tags_across_all_ten_variants() {
        let local = make_root(1);
        let author = make_root(2);
        let peer = make_root(3);
        let pair_b = make_root(4);
        let stranger = make_root(5);

        let all_policies = [
            ScopePolicy::SelfOnly,
            ScopePolicy::Pair(local, pair_b),
            ScopePolicy::CloseContacts,
            ScopePolicy::AuthorContacts1Hop,
            ScopePolicy::Contacts2HopFoaf,
            ScopePolicy::ContactsOrSoftBridge,
            ScopePolicy::ExplicitRatchetMembers,
            ScopePolicy::ExplicitRoots(vec![peer, pair_b]),
            ScopePolicy::SystemControl,
            ScopePolicy::BlindCustody,
            ScopePolicy::ProximityIsland,
            ScopePolicy::ProximityBlindCustody,
        ];

        // Tags must be unique and match canonical constants 0..=11
        let tags: Vec<u8> = all_policies.iter().map(ScopePolicy::tag).collect();
        assert_eq!(
            tags,
            vec![
                SCOPE_POLICY_SELF_ONLY,
                SCOPE_POLICY_PAIR,
                SCOPE_POLICY_CLOSE_CONTACTS,
                SCOPE_POLICY_AUTHOR_CONTACTS_1HOP,
                SCOPE_POLICY_CONTACTS_2HOP_FOAF,
                SCOPE_POLICY_CONTACTS_OR_SOFT_BRIDGE,
                SCOPE_POLICY_EXPLICIT_RATCHET_MEMBERS,
                SCOPE_POLICY_EXPLICIT_ROOTS,
                SCOPE_POLICY_SYSTEM_CONTROL,
                SCOPE_POLICY_BLIND_CUSTODY,
                SCOPE_POLICY_PROXIMITY_ISLAND,
                SCOPE_POLICY_PROXIMITY_BLIND_CUSTODY,
            ]
        );
        assert_eq!(ScopePolicy::default(), ScopePolicy::AuthorContacts1Hop);

        // Blocked/revoked peers are ALWAYS denied for every ScopePolicy variant, even if sibling/author/all-flags-true.
        for pol in &all_policies {
            assert!(!pol.authorize_for_peer(
                &local, &local, &local, true, true, true, true, true, true, true
            ));
            assert!(!pol.authorize_for_peer(
                &peer, &local, &author, true, true, true, true, true, true, true
            ));
            assert!(!pol.authorize_for_peer(
                &pair_b, &local, &local, true, true, true, true, true, true, true
            ));
        }

        // Sibling devices (peer == local) are ALWAYS allowed when not blocked/revoked.
        for pol in &all_policies {
            assert!(pol.authorize_for_peer(
                &local, &local, &author, false, false, false, false, false, false, false
            ));
        }

        // Pair symmetry and strict endpoint isolation
        let pair_ab = ScopePolicy::Pair(local, pair_b);
        let pair_ba = ScopePolicy::Pair(pair_b, local);
        for p in [&pair_ab, &pair_ba] {
            assert!(p.authorize_for_peer(
                &pair_b, &local, &author, false, false, false, false, false, false, false
            ));
            assert!(p.authorize_for_peer(
                &local, &stranger, &author, false, false, false, false, false, false, false
            ));
            assert!(!p.authorize_for_peer(
                &peer, &local, &author, false, true, true, true, true, true, true
            ));
        }

        // CloseContacts exhaustive truth table for non-sibling peers
        for local_is_auth in [false, true] {
            let eff_author = if local_is_auth { local } else { author };
            for standing in [false, true] {
                for close in [false, true] {
                    for extra in [false, true] {
                        let expected = local_is_auth && standing && close;
                        let actual = ScopePolicy::CloseContacts.authorize_for_peer(
                            &peer, &local, &eff_author, false, standing, close, extra, extra,
                            extra, extra,
                        );
                        assert_eq!(actual, expected);
                    }
                }
            }
        }

        // AuthorContacts1Hop exhaustive truth table for non-sibling peers
        for local_is_auth in [false, true] {
            let eff_author = if local_is_auth { local } else { author };
            for peer_is_auth in [false, true] {
                let target_peer = if peer_is_auth { eff_author } else { peer };
                for standing in [false, true] {
                    for attested in [false, true] {
                        let expected = (local_is_auth && target_peer == local)
                            || peer_is_auth
                            || (local_is_auth && standing)
                            || (!local_is_auth && attested);
                        let actual = ScopePolicy::AuthorContacts1Hop.authorize_for_peer(
                            &target_peer,
                            &local,
                            &eff_author,
                            false,
                            standing,
                            false,
                            attested,
                            true,
                            true,
                            true,
                        );
                        assert_eq!(actual, expected);
                    }
                }
            }
        }

        // Contacts2HopFoaf vs ContactsOrSoftBridge vs SystemControl vs ExplicitRatchetMembers vs ExplicitRoots
        for standing in [false, true] {
            for foaf in [false, true] {
                for bridge in [false, true] {
                    for ratchet in [false, true] {
                        assert_eq!(
                            ScopePolicy::Contacts2HopFoaf.authorize_for_peer(
                                &peer, &local, &author, false, standing, false, false, foaf, bridge, ratchet
                            ),
                            standing || foaf
                        );
                        assert_eq!(
                            ScopePolicy::ContactsOrSoftBridge.authorize_for_peer(
                                &peer, &local, &author, false, standing, false, false, foaf, bridge, ratchet
                            ),
                            standing || bridge
                        );
                        assert_eq!(
                            ScopePolicy::SystemControl.authorize_for_peer(
                                &peer, &local, &author, false, standing, false, false, foaf, bridge, ratchet
                            ),
                            standing || bridge
                        );
                        assert_eq!(
                            ScopePolicy::ExplicitRatchetMembers.authorize_for_peer(
                                &peer, &local, &author, false, standing, false, false, foaf, bridge, ratchet
                            ),
                            ratchet
                        );
                    }
                }
            }
        }

        // ExplicitRoots empty and multi-root edge cases
        let empty_roots = ScopePolicy::ExplicitRoots(Vec::new());
        assert!(!empty_roots.authorize_for_peer(
            &peer, &local, &author, false, true, true, true, true, true, true
        ));
        let multi_roots = ScopePolicy::ExplicitRoots(vec![peer, pair_b]);
        assert!(multi_roots.authorize_for_peer(
            &pair_b, &local, &author, false, false, false, false, false, false, false
        ));
        assert!(!multi_roots.authorize_for_peer(
            &stranger, &local, &author, false, true, true, true, true, true, true
        ));

        // Unknown tag passed directly to verified kernel must fail closed
        assert!(!authorize_scope_policy_kernel(
            255, false, false, true, true, true, true, true, true, true, true, true, true
        ));
    }

    #[test]
    fn header_flag_bitflips_exhaustively_validate_invariants_and_roundtrip() {
        // Exhaustively check all 256 possible low-byte flags against verify_spacetime_header_well_formed
        for flags_u8 in 0u8..=u8::MAX {
            let flags = u32::from(flags_u8);
            let is_tomb = (flags & 0x01) != 0;
            let is_cloaked = (flags & 0x04) != 0;
            let is_nullifier = (flags & 0x08) != 0;

            let expected_zero_payload = !is_nullifier || (is_cloaked && is_tomb);
            assert_eq!(
                verify_spacetime_header_well_formed(
                    flags,
                    is_tomb,
                    is_cloaked,
                    is_nullifier,
                    0,
                    1_024
                ),
                expected_zero_payload
            );

            let expected_nonzero_payload = !is_tomb && !is_nullifier;
            assert_eq!(
                verify_spacetime_header_well_formed(
                    flags,
                    is_tomb,
                    is_cloaked,
                    is_nullifier,
                    128,
                    1_024
                ),
                expected_nonzero_payload
            );

            // Oversized payload is always rejected
            assert!(!verify_spacetime_header_well_formed(
                flags,
                is_tomb,
                is_cloaked,
                is_nullifier,
                1_025,
                1_024
            ));

            // Desynchronized boolean flags must always be rejected
            assert!(!verify_spacetime_header_well_formed(
                flags,
                !is_tomb,
                is_cloaked,
                is_nullifier,
                0,
                1_024
            ));
            assert!(!verify_spacetime_header_well_formed(
                flags,
                is_tomb,
                !is_cloaked,
                is_nullifier,
                0,
                1_024
            ));
            assert!(!verify_spacetime_header_well_formed(
                flags,
                is_tomb,
                is_cloaked,
                !is_nullifier,
                0,
                1_024
            ));
        }

        // Check all 32 bit positions on SpacetimeCapsuleHeader::is_well_formed
        let base_hdr = SpacetimeCapsuleHeader {
            scope_id: make_root(10),
            entity_id: make_root(11),
            parent_fold: [0x55; 16],
            hlc_ms: 1_750_000_000_000,
            hlc_logical: 7,
            flags: 0,
        };
        assert!(base_hdr.is_well_formed(64, 1_024));
        assert!(SpacetimeCapsuleHeader {
            flags: CAPSULE_FLAG_EDITED,
            ..base_hdr
        }
        .is_well_formed(64, 1_024));
        assert!(SpacetimeCapsuleHeader {
            flags: CAPSULE_FLAG_TOMBSTONE | CAPSULE_FLAG_EDITED,
            ..base_hdr
        }
        .is_well_formed(0, 1_024));
        assert!(!SpacetimeCapsuleHeader {
            flags: CAPSULE_FLAG_TOMBSTONE,
            ..base_hdr
        }
        .is_well_formed(1, 1_024));
        assert!(!SpacetimeCapsuleHeader {
            flags: CAPSULE_FLAG_CUSTODY_NULLIFIER | CAPSULE_FLAG_TOMBSTONE,
            ..base_hdr
        }
        .is_well_formed(0, 1_024));
        assert!(!SpacetimeCapsuleHeader {
            flags: CAPSULE_FLAG_CUSTODY_NULLIFIER | CAPSULE_FLAG_CLOAKED_CUSTODY,
            ..base_hdr
        }
        .is_well_formed(0, 1_024));
        assert!(SpacetimeCapsuleHeader {
            flags: CAPSULE_FLAG_CUSTODY_NULLIFIER
                | CAPSULE_FLAG_CLOAKED_CUSTODY
                | CAPSULE_FLAG_TOMBSTONE,
            ..base_hdr
        }
        .is_well_formed(0, 1_024));

        // Additive future bits 4..32 (e.g. 0x10) remain forward-compatible in is_well_formed
        // while preserving exact to_bytes() and state_digest() binding.
        for bit in 4..32u32 {
            let additive = SpacetimeCapsuleHeader {
                flags: 1u32 << bit,
                ..base_hdr
            };
            assert!(additive.is_well_formed(0, 1_024));
            assert!(additive.is_well_formed(64, 1_024));
            assert_eq!(SpacetimeCapsuleHeader::from_bytes(&additive.to_bytes()), additive);
        }

        // Every single byte flip in the 96-byte serialized header must produce a distinct header
        let raw = base_hdr.to_bytes();
        for idx in 0..CAPSULE_HEADER_BYTES {
            let mut mutated = raw;
            mutated[idx] ^= 0x01;
            let decoded = SpacetimeCapsuleHeader::from_bytes(&mutated);
            assert_ne!(decoded, base_hdr);
            assert_eq!(decoded.to_bytes(), mutated);
        }
    }

    #[test]
    fn tombstone_payload_zeroization_and_edited_flag_preservation() {
        assert_eq!(retained_capsule_payload_bytes(true, 0), 0);
        assert_eq!(retained_capsule_payload_bytes(true, 4_096), 0);
        assert_eq!(retained_capsule_payload_bytes(true, usize::MAX), 0);
        assert_eq!(retained_capsule_payload_bytes(false, 4_096), 4_096);

        let mut cap = make_capsule_variant(7, 1_000, 3, 1);
        assert!(cap.header.is_edited());
        assert!(!cap.header.is_tombstone());
        assert!(cap.is_well_formed(4_096));
        assert!(!cap.encrypted_payload.is_empty());

        cap.into_tombstone(2_000, 0, [0x77u8; 56]);
        assert!(cap.header.is_tombstone());
        assert!(cap.header.is_edited());
        assert_eq!(cap.encrypted_payload.len(), 0);
        assert_eq!(cap.encrypted_payload.capacity(), 0);
        assert_eq!(cap.bao_payload_root, [0u8; 32]);
        assert!(cap.is_well_formed(4_096));

        // Direct new_tombstone invariants
        let tomb = make_capsule_variant(8, 3_000, 1, 2);
        assert!(tomb.header.is_tombstone());
        assert_eq!(tomb.encrypted_payload.len(), 0);
        assert_eq!(tomb.encrypted_payload.capacity(), 0);
        assert_eq!(tomb.bao_payload_root, [0u8; 32]);
        assert!(tomb.is_well_formed(0));

        // Policy preservation across tombstone join holds for every non-default policy
        let a = make_root(10);
        let b = make_root(11);
        for pol in [
            ScopePolicy::SelfOnly,
            ScopePolicy::Pair(a, b),
            ScopePolicy::CloseContacts,
            ScopePolicy::Contacts2HopFoaf,
            ScopePolicy::ContactsOrSoftBridge,
            ScopePolicy::ExplicitRatchetMembers,
            ScopePolicy::ExplicitRoots(vec![a, b]),
            ScopePolicy::SystemControl,
            ScopePolicy::BlindCustody,
        ] {
            let mut live = make_capsule_variant(12, 100, 0, 0).with_policy(pol.clone());
            let default_tomb = make_capsule_variant(12, 200, 0, 2);
            assert!(live.join_in_place(default_tomb));
            assert!(live.header.is_tombstone());
            assert_eq!(live.encrypted_payload.capacity(), 0);
            assert_eq!(live.policy, pol);
        }
    }

    #[test]
    fn custody_nullifier_preimage_verification_and_adversarial_mutations() {
        let drop_tag = test_digest("custody-drop", 1);
        let preimage = test_digest("custody-preimage", 1);
        let entity_id = *blake3::hash(&preimage).as_bytes();
        let parent_fold = [0x33u8; 16];

        let valid_null = SpacetimeCapsule::new_custody_nullifier(drop_tag, preimage, parent_fold, 5_000);
        assert!(valid_null.has_valid_custody_nullifier());
        assert!(valid_null.is_well_formed(4_096));

        // Flipping any byte of entity_id or author_root_id invalidates the preimage verification
        for byte_idx in 0..32 {
            let mut bad_entity = valid_null.clone();
            bad_entity.header.entity_id[byte_idx] ^= 0x80;
            assert!(!bad_entity.has_valid_custody_nullifier());
            assert!(!bad_entity.is_well_formed(4_096));

            let mut bad_preimage = valid_null.clone();
            bad_preimage.author_root_id[byte_idx] ^= 0x01;
            assert!(!bad_preimage.has_valid_custody_nullifier());
            assert!(!bad_preimage.is_well_formed(4_096));
        }

        // Stripping any required flag invalidates nullifier or well-formedness
        for flag_to_strip in [
            CAPSULE_FLAG_TOMBSTONE,
            CAPSULE_FLAG_CLOAKED_CUSTODY,
            CAPSULE_FLAG_CUSTODY_NULLIFIER,
        ] {
            let mut stripped = valid_null.clone();
            stripped.header.flags &= !flag_to_strip;
            if flag_to_strip != CAPSULE_FLAG_CLOAKED_CUSTODY {
                assert!(!stripped.has_valid_custody_nullifier());
            } else {
                assert!(!stripped.is_well_formed(4_096));
            }
        }

        // Non-cloaked capsule cannot transition via apply_custody_nullifier
        let mut live_plain = make_capsule_variant(1, 1_000, 0, 0);
        live_plain.header.entity_id = entity_id;
        assert!(!live_plain.apply_custody_nullifier(preimage, 6_000));
        assert!(!live_plain.header.is_tombstone());

        // Cloaked capsule rejects nullifier with wrong entity_id in join_in_place
        let mut cloaked = SpacetimeCapsule::new_cloaked_custody(
            drop_tag,
            entity_id,
            parent_fold,
            7_000,
            4,
            vec![0xAB; 512],
            [0x11; 56],
        );
        assert!(cloaked.is_well_formed(4_096));
        let wrong_preimage = test_digest("wrong-preimage", 99);
        assert!(!cloaked.apply_custody_nullifier(wrong_preimage, 8_000));

        // Transition preserves max(existing_hlc, nullifier_hlc) when nullifier has older coarse HLC
        let mut cloaked_newer_hlc = cloaked.clone();
        assert!(cloaked_newer_hlc.apply_custody_nullifier(preimage, 4_000));
        assert_eq!(cloaked_newer_hlc.header.hlc_ms, 7_000);
        assert_eq!(cloaked_newer_hlc.header.hlc_logical, 0);
        assert!(cloaked_newer_hlc.has_valid_custody_nullifier());
        assert!(cloaked_newer_hlc.encrypted_payload.is_empty());
        assert_eq!(cloaked_newer_hlc.encrypted_payload.capacity(), 0);
        assert!(cloaked_newer_hlc.is_well_formed(4_096));

        // Nullifier dominates regular non-nullifier tombstones even with smaller HLC
        let mut regular_tomb = make_capsule_variant(5, 999_999_999, 99, 2);
        let small_null = SpacetimeCapsule::new_custody_nullifier(drop_tag, preimage, parent_fold, 1);
        assert!(regular_tomb.join_in_place(small_null.clone()));
        assert!(regular_tomb.has_valid_custody_nullifier());
        let mut null_first = small_null;
        let big_tomb = make_capsule_variant(5, 999_999_999, 99, 2);
        assert!(!null_first.join_in_place(big_tomb));
        assert!(null_first.has_valid_custody_nullifier());
    }

    #[test]
    fn hlc_causal_tick_observe_overflow_saturation_and_radar_bounds() {
        // Wall ahead resets logical counter to 0
        assert_eq!(SpacetimeCapsuleHeader::tick_hlc(1_000, 99, 1_500), (1_500, 0));
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(1_000, 99, 1_500, 0, 0, false),
            (1_500, 0)
        );
        // Wall behind increments logical counter
        assert_eq!(SpacetimeCapsuleHeader::tick_hlc(1_000, 99, 900), (1_000, 100));
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(1_000, 99, 900, 0, 0, false),
            (1_000, 100)
        );
        // Logical u32::MAX carries into ms + 1, logical 0
        assert_eq!(
            SpacetimeCapsuleHeader::tick_hlc(1_000, u32::MAX, 1_000),
            (1_001, 0)
        );
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(1_000, u32::MAX, 1_000, 0, 0, false),
            (1_001, 0)
        );
        // Saturation at (u64::MAX, u32::MAX) never panics or wraps
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(
                u64::MAX,
                u32::MAX,
                u64::MAX,
                u64::MAX,
                u32::MAX,
                true
            ),
            (u64::MAX, u32::MAX)
        );
        // Remote ahead in ms advances past remote
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(1_000, 2, 1_000, 2_000, 7, true),
            (2_000, 8)
        );
        // Equal ms takes max(local_log, remote_log) + 1
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(2_000, 5, 1_500, 2_000, 12, true),
            (2_000, 13)
        );
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(2_000, 19, 1_500, 2_000, 12, true),
            (2_000, 20)
        );
        // Wall strictly ahead of both local and remote resets logical to 0
        assert_eq!(
            SpacetimeCapsuleHeader::causal_tick_and_observe(2_000, 19, 2_500, 2_100, 12, true),
            (2_500, 0)
        );
        // Adversarial remote future drift clamped in observe_remote_hlc
        let (obs_ms, obs_log) = SpacetimeCapsuleHeader::observe_remote_hlc(
            1_000_000,
            3,
            u64::MAX,
            99,
            1_000_000,
        );
        assert!(obs_ms <= 1_000_000 + MAX_HLC_FUTURE_DRIFT_MS + 1);
        assert!((obs_ms, obs_log) > (1_000_000, 3));

        // 500-step pseudo-random property test for causal monotonicity via next_causal_hlc
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        let mut hdr = SpacetimeCapsuleHeader::default();
        for _ in 0..500 {
            let wall_ms = hdr.hlc_ms.saturating_add(splitmix64(&mut rng) % 500).saturating_sub(200);
            let is_remote = (splitmix64(&mut rng) & 1) == 1;
            let remote = if is_remote {
                let r_ms = hdr.hlc_ms.saturating_add(splitmix64(&mut rng) % 800).saturating_sub(300);
                let r_log = (splitmix64(&mut rng) % 16) as u32;
                Some((r_ms, r_log))
            } else {
                None
            };
            let prev = (hdr.hlc_ms, hdr.hlc_logical);
            let next = hdr.next_causal_hlc(wall_ms, remote);
            assert!(next > prev, "local HLC must strictly advance");
            assert!(next.0 >= wall_ms);
            if let Some(rem) = remote {
                assert!(next > rem, "observed HLC must strictly dominate remote");
            }
            hdr.hlc_ms = next.0;
            hdr.hlc_logical = next.1;
        }

        // Einstein-Poincare radar clock samples: valid symmetric, RTT bound, clamped theta, invalid rejections
        let sample = SpacetimeCapsuleHeader::radar_clock_sample(1_000, 1_120, 20, 1_060)
            .expect("valid radar sample");
        assert_eq!(sample.1, 40);
        assert_eq!(sample.0, 80);
        // Excessive RTT (> 10_000 ms) rejected
        assert!(SpacetimeCapsuleHeader::radar_clock_sample(1_000, 1_050, 10, 12_000).is_none());
        // Negative / backward t4 < t1 rejected
        assert!(SpacetimeCapsuleHeader::radar_clock_sample(2_000, 2_010, 5, 1_999).is_none());
        // Hold exceeds elapsed rejected
        assert!(SpacetimeCapsuleHeader::radar_clock_sample(1_000, 1_050, 50, 1_040).is_none());
        // Large offset clamped to [-300_000, 300_000]
        let clamped_hi = SpacetimeCapsuleHeader::radar_clock_sample(1_000, 5_000_000, 20, 1_060)
            .expect("clamped high theta");
        assert_eq!(clamped_hi.0, 300_000);
        let clamped_lo = SpacetimeCapsuleHeader::radar_clock_sample(5_000_000, 1_000, 20, 5_000_060)
            .expect("clamped low theta");
        assert_eq!(clamped_lo.0, -300_000);
    }

    #[test]
    fn cbor_capsule_roundtrip_truncation_corruption_and_anti_oom_rejection() {
        let a = make_root(1);
        let b = make_root(2);
        let variants = vec![
            make_capsule_variant(1, 10_000, 0, 0).with_policy(ScopePolicy::SelfOnly),
            make_capsule_variant(2, 10_001, 2, 1).with_policy(ScopePolicy::Pair(a, b)),
            make_capsule_variant(3, 10_002, 0, 2).with_policy(ScopePolicy::CloseContacts),
            make_capsule_variant(4, 10_003, 1, 0).with_policy(ScopePolicy::AuthorContacts1Hop),
            make_capsule_variant(5, 10_004, 3, 1).with_policy(ScopePolicy::Contacts2HopFoaf),
            make_capsule_variant(6, 10_005, 4, 0).with_policy(ScopePolicy::ContactsOrSoftBridge),
            make_capsule_variant(7, 10_006, 5, 1).with_policy(ScopePolicy::ExplicitRatchetMembers),
            make_capsule_variant(8, 10_007, 6, 0).with_policy(ScopePolicy::ExplicitRoots(vec![a, b])),
            make_capsule_variant(9, 10_008, 7, 2).with_policy(ScopePolicy::SystemControl),
            make_capsule_variant(10, 10_009, 8, 3).with_policy(ScopePolicy::BlindCustody),
            make_capsule_variant(11, 10_010, 0, 4).with_policy(ScopePolicy::BlindCustody),
        ];

        for cap in &variants {
            let encoded = cbor_encode_capsule(cap);
            let decoded = cbor_decode_capsule(&encoded, 65_536).expect("valid CBOR capsule");
            assert_eq!(&decoded, cap);
            assert_eq!(decoded.state_digest(), cap.state_digest());

            // Every strict prefix truncation must fail cleanly
            for trunc_len in 0..encoded.len() {
                assert!(
                    cbor_decode_capsule(&encoded[..trunc_len], 65_536).is_err(),
                    "truncated CBOR at {trunc_len}/{} must be rejected",
                    encoded.len()
                );
            }

            // Trailing garbage byte must fail cleanly
            let mut trailing = encoded.clone();
            trailing.push(0x00);
            assert!(cbor_decode_capsule(&trailing, 65_536).is_err());
        }

        // Systematic single-byte corruption across structural headers, flags, and preimage
        let null_cap = variants.last().expect("nullifier");
        let encoded_null = cbor_encode_capsule(null_cap);
        for idx in 0..encoded_null.len() {
            let mut corrupted = encoded_null.clone();
            corrupted[idx] ^= 0xFF;
            // Structural, digest, or nullifier preimage check must reject header/flag/nullifier corruption;
            // even if an unused field (parent_fold/sender_device_id) changed, decoded != null_cap.
            if let Ok(decoded) = cbor_decode_capsule(&corrupted, 65_536) {
                assert_ne!(&decoded, null_cap);
                assert!(
                    !decoded.header.is_custody_nullifier()
                        || decoded.has_valid_custody_nullifier()
                );
            }
        }

        // Adversarial CBOR frames: indefinite-length array (0x9F), indefinite bytes (0x5F),
        // non-canonical integer, and 1 GiB length prefix (anti-OOM guard)
        assert!(cbor_decode_capsule(&[0x9F, 0xFF], 65_536).is_err());
        assert!(cbor_decode_capsule(&[0x87, 0x5F, 0xFF], 65_536).is_err());
        assert!(cbor_decode_capsule(&[0x87, 0x58, 0x00], 65_536).is_err());
        let mut oom_frame = vec![0x87, 0x5A];
        oom_frame.extend_from_slice(&(1_073_741_824u32).to_be_bytes());
        assert!(cbor_decode_capsule(&oom_frame, 65_536).is_err());

        // Enforce payload ceiling in decoder
        let big_live = make_capsule_variant(99, 500, 0, 0);
        let big_bytes = cbor_encode_capsule(&big_live);
        assert!(cbor_decode_capsule(&big_bytes, big_live.encrypted_payload.len()).is_ok());
        assert!(cbor_decode_capsule(&big_bytes, big_live.encrypted_payload.len() - 1).is_err());
    }

    #[test]
    fn capsule_lattice_commutativity_associativity_idempotence_and_tiebreak_property_suite() {
        let mut rng = 0xCAFE_BABE_DEAD_BEEFu64;
        let mut ensemble = Vec::new();
        for i in 0..24u64 {
            let ms = 1_000 + (splitmix64(&mut rng) % 4) * 100;
            let log = (splitmix64(&mut rng) % 3) as u32;
            let kind = (i % 5) as u8;
            let cap = make_capsule_variant(i + 1, ms, log, kind);
            ensemble.push(cap);
        }
        // Add equal-(hlc_ms, hlc_logical) live pairs with distinct payloads to exercise tiebreak_u64
        ensemble.push(make_capsule_variant(100, 1_100, 1, 0));
        ensemble.push(make_capsule_variant(101, 1_100, 1, 0));
        ensemble.push(make_capsule_variant(102, 1_100, 1, 1));

        let join_pair = |x: &SpacetimeCapsule, y: &SpacetimeCapsule| -> SpacetimeCapsule {
            let mut out = x.clone();
            out.join_in_place(y.clone());
            out
        };

        // 1. Idempotence for every capsule in the ensemble
        for x in &ensemble {
            let mut copy = x.clone();
            assert!(!copy.join_in_place(x.clone()), "self-join must be idempotent");
            assert_eq!(&copy, x);
            assert_eq!(x.crdt_join_decision(x), 0);
        }

        // 2. Commutativity over all pairs within the same policy domain (standard CRDT capsules,
        //    and cloaked+nullifier matching-entity pairs)
        for i in 0..ensemble.len() {
            for j in (i + 1)..ensemble.len() {
                let a = &ensemble[i];
                let b = &ensemble[j];
                if a.header.is_cloaked_custody() != b.header.is_cloaked_custody() {
                    continue;
                }
                if a.has_valid_custody_nullifier() || b.has_valid_custody_nullifier() {
                    continue;
                }
                let ab = join_pair(a, b);
                let ba = join_pair(b, a);
                assert_eq!(
                    ab, ba,
                    "CRDT join must be commutative for pair ({i}, {j})"
                );
            }
        }

        // 2b. Commutativity for cloaked custody capsule paired with its matching preimage nullifier
        for k in 0..8u64 {
            let drop_tag = test_digest("comm-drop", k);
            let preimage = test_digest("comm-preimage", k);
            let entity_id = *blake3::hash(&preimage).as_bytes();
            let cloaked = SpacetimeCapsule::new_cloaked_custody(
                drop_tag,
                entity_id,
                [k as u8; 16],
                1_000 + k * 50,
                4,
                vec![0xCC; 64],
                [0x11; 56],
            );
            let nullifier = SpacetimeCapsule::new_custody_nullifier(
                drop_tag,
                preimage,
                [k as u8; 16],
                2_000 + k * 10,
            );
            let cn = join_pair(&cloaked, &nullifier);
            let nc = join_pair(&nullifier, &cloaked);
            assert_eq!(cn, nc);
            assert!(cn.has_valid_custody_nullifier());
            assert!(cn.encrypted_payload.is_empty());
            assert_eq!(cn.encrypted_payload.capacity(), 0);
        }

        // 3. Associativity over sampled triples sharing compatible entity/nullifier structure
        let compat: Vec<SpacetimeCapsule> = (0..12u64)
            .map(|k| {
                let ms = 2_000 + (k % 3) * 50;
                let log = (k % 2) as u32;
                let kind = (k % 3) as u8; // live, edited, tombstone
                make_capsule_variant(k + 50, ms, log, kind)
            })
            .collect();
        for a in &compat {
            for b in &compat {
                for c in &compat {
                    let ab_c = join_pair(&join_pair(a, b), c);
                    let a_bc = join_pair(a, &join_pair(b, c));
                    assert_eq!(ab_c, a_bc, "CRDT join must be associative");
                }
            }
        }

        // 4. Nullifier-with-nullifier vs live-with-nullifier verify_capsule_join_commutativity_step checks
        assert_eq!(
            verify_capsule_join_commutativity_step(true, true, 1, 0, 0, false, true, 999, 99, 99),
            0
        );
        assert_eq!(
            verify_capsule_join_commutativity_step(false, true, 999, 99, 99, true, true, 1, 0, 0),
            CAPSULE_JOIN_ACCEPT_REMOTE
        );
        assert_eq!(
            verify_capsule_join_commutativity_step(false, false, 100, 0, 10, false, false, 100, 0, 20),
            CAPSULE_JOIN_ACCEPT_REMOTE
        );
        assert_eq!(
            verify_capsule_join_commutativity_step(false, false, 100, 0, 20, false, false, 100, 0, 10),
            0
        );
    }

    #[test]
    fn incremental_rateless_store_edge_cases_and_corrupted_cell_rejection() {
        let empty = IncrementalRatelessStore::new();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.encode_symbols(0, 0).is_empty());
        assert_eq!(empty.encode_symbols(0, 64).len(), 64);

        let empty_peel = peel_rateless_difference(&[], &[]);
        assert!(empty_peel.origin_equal && empty_peel.complete && empty_peel.unpeeled_cells == 0);
        let asym_empty_peel = peel_rateless_difference(&[empty.origin_cell()], &[]);
        assert!(!asym_empty_peel.origin_equal && !asym_empty_peel.complete);

        let d1 = test_digest("edge", 1);
        let d2 = test_digest("edge", 2);
        let mut store = IncrementalRatelessStore::new();
        assert!(store.insert(d1));
        assert!(store.contains(&d1));
        assert_eq!(store.len(), 1);
        store.replace(Some(d1), d1);
        assert_eq!(store.len(), 1);
        store.replace(Some(d1), d2);
        assert!(!store.contains(&d1) && store.contains(&d2));

        // Corrupting check_xor or id_xor in a remote symbol prevents false peel admission
        let other = IncrementalRatelessStore::new();
        let ls = store.encode_symbols(0, 64);
        let mut rs = other.encode_symbols(0, 64);
        rs[0].check_xor ^= 0xDEAD_BEEF_CAFE_BABEu64;
        let corrupted = peel_rateless_difference(&ls, &rs);
        assert!(!corrupted.complete);
        assert!(corrupted.unpeeled_cells > 0);
        assert!(corrupted.local_only.is_empty() || !corrupted.complete);
    }

    #[test]
    fn l2_beacon_truncation_overlength_and_multi_tag_bloom_matrix() {
        let mut beacon = L2CustodyBeacon64::default();
        let tags: Vec<[u8; 32]> = (0..12u64).map(|i| test_digest("multi-bloom", i)).collect();
        for t in &tags[..6] {
            beacon.insert_tag_hint(t);
        }
        for t in &tags[..6] {
            assert!(beacon.might_contain_tag(t));
        }

        let wire = beacon.to_bytes();
        for len in 0..64 {
            assert!(L2CustodyBeacon64::from_bytes(&wire[..len]).is_none());
        }
        let mut overlong = wire.to_vec();
        overlong.push(0x42);
        assert!(L2CustodyBeacon64::from_bytes(&overlong).is_none());

        // Single-bit magic corruption in byte 0 or byte 1 must fail
        for i in 0..2 {
            let mut bad = wire;
            bad[i] ^= 0x01;
            assert!(L2CustodyBeacon64::from_bytes(&bad).is_none());
        }
    }

    #[test]
    fn spacetime_scope_domain_separation_and_256bit_preimage_sensitivity() {
        let mut rng = 0x55AA_1122_3344_5566u64;
        for _ in 0..32 {
            let a = make_root(splitmix64(&mut rng));
            let b = make_root(splitmix64(&mut rng));
            assert_eq!(SpacetimeScope::pair(&a, &b), SpacetimeScope::pair(&b, &a));
            assert_eq!(
                derive_canonical_pair_dm_channel(&a, &b),
                derive_canonical_pair_dm_channel(&b, &a)
            );
            let dm = derive_canonical_pair_dm_channel(&a, &b);
            assert!(dm.starts_with("dm:"));
            assert_eq!(dm.len(), 35);
            assert!(dm[3..].bytes().all(|ch| ch.is_ascii_hexdigit()));
        }

        // Identical 32-byte input across all scope namespaces must produce pairwise distinct keys
        let id = [0x42u8; 32];
        let (rec_scope, rec_epoch0) = SpacetimeScope::self_recovery(&id);
        let blind_tag = derive_self_recovery_rendezvous_tag(&rec_scope);
        let mut namespaces = BTreeSet::new();
        for k in [
            SpacetimeScope::self_root(&id),
            rec_scope,
            rec_epoch0,
            blind_tag,
            SpacetimeScope::pair(&id, &id),
            SpacetimeScope::group(&id, 0),
            SpacetimeScope::group(&id, 1),
            SpacetimeScope::group(&id, 255),
            SpacetimeScope::feed(&id, 0),
            SpacetimeScope::feed(&id, 1),
            SpacetimeScope::feed(&id, 2),
            SpacetimeScope::system_control(&id),
        ] {
            assert!(namespaces.insert(k), "scope namespaces must never collide");
        }

        // Every single bit-flip in blind_tag or rec_scope must fail constant-time preimage verification
        assert!(verify_self_recovery_tag_preimage(&blind_tag, &rec_scope));
        for byte_idx in 0..32 {
            for bit_idx in 0..8 {
                let mask = 1u8 << bit_idx;
                let mut flipped_tag = blind_tag;
                flipped_tag[byte_idx] ^= mask;
                assert!(!verify_self_recovery_tag_preimage(&flipped_tag, &rec_scope));

                let mut flipped_scope = rec_scope;
                flipped_scope[byte_idx] ^= mask;
                assert!(!verify_self_recovery_tag_preimage(&blind_tag, &flipped_scope));
            }
        }
    }

    #[test]
    fn canonical_wire_layouts_for_96b_header_and_64b_beacon() {
        let hdr = SpacetimeCapsuleHeader {
            scope_id: core::array::from_fn(|i| i as u8),
            entity_id: core::array::from_fn(|i| (32 + i) as u8),
            parent_fold: core::array::from_fn(|i| (64 + i) as u8),
            hlc_ms: 0x0102_0304_0506_0708,
            hlc_logical: 0x1122_3344,
            flags: CAPSULE_FLAG_EDITED | CAPSULE_FLAG_CLOAKED_CUSTODY,
        };
        let bytes = hdr.to_bytes();
        assert_eq!(&bytes[0..32], &hdr.scope_id);
        assert_eq!(&bytes[32..64], &hdr.entity_id);
        assert_eq!(&bytes[64..80], &hdr.parent_fold);
        assert_eq!(&bytes[80..88], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&bytes[88..92], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&bytes[92..96], &hdr.flags.to_le_bytes());
        assert_eq!(SpacetimeCapsuleHeader::from_bytes(&bytes), hdr);

        let beacon = L2CustodyBeacon64 {
            cap_flags: L2_CAP_WIFI_AWARE_NAN | L2_CAP_LINK_UNICAST,
            aperture_k: 9,
            iblt_root_8b: [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8],
            locus_prefix_4b: [0xB1, 0xB2, 0xB3, 0xB4],
            unicast_port: 51_820,
            mailbox_bloom_40b: [0x5C; 40],
        };
        let bwire = beacon.to_bytes();
        assert_eq!(&bwire[0..2], b"MY");
        assert_eq!(bwire[2], L2_CAP_WIFI_AWARE_NAN | L2_CAP_LINK_UNICAST);
        assert_eq!(bwire[3], 9);
        assert_eq!(&bwire[4..12], &beacon.iblt_root_8b);
        assert_eq!(&bwire[12..16], &beacon.locus_prefix_4b);
        assert_eq!(&bwire[16..18], &51_820u16.to_le_bytes());
        assert_eq!(&bwire[18..58], &[0x5C; 40]);
        assert_eq!(&bwire[58..64], &[0u8; 6]);
        assert_eq!(L2CustodyBeacon64::from_bytes(&bwire), Some(beacon));
    }

    #[test]
    fn incremental_rateless_store_250_op_equilibrium_and_progressive_peel() {
        let mut rng = 0x7777_8888_9999_AAAAu64;
        let pool: Vec<[u8; 32]> = (0..180u64).map(|i| test_digest("pool", i)).collect();
        let mut inc = IncrementalRatelessStore::new();
        let mut ref_set = BTreeSet::new();

        for step in 0..250 {
            let op = splitmix64(&mut rng) % 4;
            let idx = (splitmix64(&mut rng) as usize) % pool.len();
            let d = pool[idx];
            match op {
                0 | 1 => {
                    assert_eq!(inc.insert(d), ref_set.insert(d));
                }
                2 => {
                    assert_eq!(inc.remove(&d), ref_set.remove(&d));
                }
                _ => {
                    let old_idx = (splitmix64(&mut rng) as usize) % pool.len();
                    let old = pool[old_idx];
                    let use_old = ref_set.contains(&old) && (splitmix64(&mut rng) & 1) == 0;
                    if use_old {
                        inc.replace(Some(old), d);
                        if old != d {
                            ref_set.remove(&old);
                            ref_set.insert(d);
                        }
                    } else {
                        inc.replace(None, d);
                        ref_set.insert(d);
                    }
                }
            }
            assert_eq!(inc.len(), ref_set.len());
            assert_eq!(inc.is_empty(), ref_set.is_empty());
            if step % 10 == 9 {
                let rebuilt = IncrementalRatelessStore::from_digests(ref_set.iter().copied());
                assert_eq!(inc.prefix_cells(), rebuilt.prefix_cells());
                assert_eq!(inc.encode_symbols(0, 128), rebuilt.encode_symbols(0, 128));
                assert!(inc.matches_remote_origin(&rebuilt.origin_cell()));
            }
        }

        // Progressive cumulative window peeling (64 -> 128 -> 256) on 300 shared + 40 asymmetric deltas
        let shared: Vec<[u8; 32]> = (0..300u64).map(|i| test_digest("prog-s", i)).collect();
        let mut a = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let mut b = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let mut exp_a = BTreeSet::new();
        let mut exp_b = BTreeSet::new();
        for i in 0..25u64 {
            let da = test_digest("prog-a", i);
            a.insert(da);
            exp_a.insert(da);
        }
        for i in 0..15u64 {
            let db = test_digest("prog-b", i);
            b.insert(db);
            exp_b.insert(db);
        }
        let mut final_outcome = None;
        for window in [64usize, 128, 256] {
            let la = a.encode_symbols(0, window);
            let lb = b.encode_symbols(0, window);
            let outcome = peel_rateless_difference(&la, &lb);
            if outcome.complete {
                final_outcome = Some(outcome);
                break;
            }
        }
        let outcome = final_outcome.expect("progressive cumulative window must complete peel");
        assert!(!outcome.origin_equal);
        assert_eq!(outcome.unpeeled_cells, 0);
        assert_eq!(outcome.local_only.into_iter().collect::<BTreeSet<_>>(), exp_a);
        assert_eq!(outcome.remote_only.into_iter().collect::<BTreeSet<_>>(), exp_b);
    }

    #[test]
    fn capsule_lattice_equivalence_transitivity_and_state_digest_sensitivity() {
        use crate::verified_frontier_data::decide_capsule_lattice_join;

        let mut rng = 0xDEAD_C0DE_1234_5678u64;
        for _ in 0..200 {
            let a_tomb = (splitmix64(&mut rng) & 1) == 1;
            let b_tomb = (splitmix64(&mut rng) & 1) == 1;
            let a_ms = splitmix64(&mut rng) % 10;
            let b_ms = splitmix64(&mut rng) % 10;
            let a_log = (splitmix64(&mut rng) % 4) as u32;
            let b_log = (splitmix64(&mut rng) % 4) as u32;
            let a_tb = splitmix64(&mut rng) % 8;
            let b_tb = splitmix64(&mut rng) % 8;

            assert_eq!(
                verify_capsule_join_commutativity_step(
                    false, a_tomb, a_ms, a_log, a_tb, false, b_tomb, b_ms, b_log, b_tb
                ),
                decide_capsule_lattice_join(
                    true, a_tomb, a_ms, a_log, a_tb, b_tomb, b_ms, b_log, b_tb
                )
            );
        }

        // Verify transitivity of the CRDT join order across 200 triples with nullifiers, tombstones, and HLCs
        let join_key = |a: (bool, bool, u64, u32, u64), b: (bool, bool, u64, u32, u64)| {
            if verify_capsule_join_commutativity_step(
                a.0, a.1, a.2, a.3, a.4, b.0, b.1, b.2, b.3, b.4,
            ) == CAPSULE_JOIN_ACCEPT_REMOTE
            {
                b
            } else {
                a
            }
        };
        for _ in 0..200 {
            let mut sample = || {
                let is_null = (splitmix64(&mut rng) % 4) == 0;
                let is_tomb = is_null || (splitmix64(&mut rng) % 3) == 0;
                let ms = splitmix64(&mut rng) % 5;
                let log = (splitmix64(&mut rng) % 3) as u32;
                let tb = splitmix64(&mut rng) % 5;
                (is_null, is_tomb, ms, log, tb)
            };
            let (x, y, z) = (sample(), sample(), sample());
            assert_eq!(join_key(x, x), x);
            assert_eq!(join_key(x, y), join_key(y, x));
            assert_eq!(join_key(join_key(x, y), z), join_key(x, join_key(y, z)));
        }

        // state_digest must commit to header, author_root_id, bao_payload_root, and auth_envelope_56[..16]
        let base = make_capsule_variant(77, 12_345, 9, 0);
        let base_digest = base.state_digest();

        let mut mod_header = base.clone();
        mod_header.header.hlc_logical += 1;
        assert_ne!(mod_header.state_digest(), base_digest);

        let mut mod_author = base.clone();
        mod_author.author_root_id[0] ^= 1;
        assert_ne!(mod_author.state_digest(), base_digest);

        let mut mod_bao = base.clone();
        mod_bao.bao_payload_root[31] ^= 1;
        assert_ne!(mod_bao.state_digest(), base_digest);

        let mut mod_auth16 = base.clone();
        mod_auth16.auth_envelope_56[15] ^= 1;
        assert_ne!(mod_auth16.state_digest(), base_digest);

        let mut mod_sender = base.clone();
        mod_sender.sender_device_id[0] ^= 1;
        mod_sender.auth_envelope_56[16] ^= 1;
        assert_eq!(mod_sender.state_digest(), base_digest);
    }

    #[test]
    fn cbor_scope_policy_tag_and_arity_fuzz_rejections() {
        let a = make_root(1);
        let b = make_root(2);
        let valid_policies = [
            ScopePolicy::SelfOnly,
            ScopePolicy::Pair(a, b),
            ScopePolicy::CloseContacts,
            ScopePolicy::AuthorContacts1Hop,
            ScopePolicy::Contacts2HopFoaf,
            ScopePolicy::ContactsOrSoftBridge,
            ScopePolicy::ExplicitRatchetMembers,
            ScopePolicy::ExplicitRoots(vec![]),
            ScopePolicy::ExplicitRoots(vec![a, b]),
            ScopePolicy::SystemControl,
            ScopePolicy::BlindCustody,
            ScopePolicy::ProximityIsland,
            ScopePolicy::ProximityBlindCustody,
        ];
        for p in &valid_policies {
            let mut buf = Vec::new();
            cbor_encode_policy(&mut buf, p);
            let mut cursor = buf.as_slice();
            let decoded = cbor_decode_policy(&mut cursor).expect("valid policy");
            assert_eq!(&decoded, p);
            assert!(cursor.is_empty());
            for trunc in 0..buf.len() {
                let mut t = &buf[..trunc];
                assert!(cbor_decode_policy(&mut t).is_err());
            }
        }

        // Unknown tags 12..=30 must fail cleanly
        for bad_tag in 12u64..=30 {
            let mut buf = Vec::new();
            cbor_push_uint(&mut buf, 4, 1);
            cbor_push_uint(&mut buf, 0, bad_tag);
            let mut cursor = buf.as_slice();
            assert!(cbor_decode_policy(&mut cursor).is_err());
        }

        // Arity mismatches & oversized ExplicitRoots count (> 64) rejected
        let mut wrong_arity = Vec::new();
        cbor_push_uint(&mut wrong_arity, 4, 2);
        cbor_push_uint(&mut wrong_arity, 0, u64::from(SCOPE_POLICY_SELF_ONLY));
        cbor_push_uint(&mut wrong_arity, 0, 0);
        assert!(cbor_decode_policy(&mut wrong_arity.as_slice()).is_err());

        let mut too_many_roots = Vec::new();
        cbor_push_uint(&mut too_many_roots, 4, 2);
        cbor_push_uint(&mut too_many_roots, 0, u64::from(SCOPE_POLICY_EXPLICIT_ROOTS));
        cbor_push_uint(&mut too_many_roots, 4, 65);
        assert!(cbor_decode_policy(&mut too_many_roots.as_slice()).is_err());
    }

    #[test]
    fn header_next_causal_hlc_and_beacon_capability_edge_cases() {
        let mut hdr = SpacetimeCapsuleHeader {
            scope_id: make_root(10),
            entity_id: make_root(11),
            parent_fold: [0; 16],
            hlc_ms: 5_000,
            hlc_logical: 10,
            flags: 0,
        };
        assert_eq!(hdr.next_causal_hlc(4_000, None), (5_000, 11));
        assert_eq!(hdr.next_causal_hlc(6_000, None), (6_000, 0));
        assert_eq!(hdr.next_causal_hlc(4_000, Some((5_000, 20))), (5_000, 21));
        assert_eq!(hdr.next_causal_hlc(4_000, Some((8_000, 3))), (8_000, 4));
        assert_eq!(hdr.next_causal_hlc(9_000, Some((8_000, 3))), (9_000, 0));

        hdr.hlc_ms = u64::MAX - 1;
        hdr.hlc_logical = u32::MAX;
        assert_eq!(hdr.next_causal_hlc(0, None), (u64::MAX, 0));
        hdr.hlc_ms = u64::MAX;
        hdr.hlc_logical = u32::MAX - 1;
        assert_eq!(hdr.next_causal_hlc(0, None), (u64::MAX, u32::MAX));
        assert_eq!(
            hdr.next_causal_hlc(u64::MAX, Some((u64::MAX, u32::MAX))),
            (u64::MAX, u32::MAX)
        );

        // Beacon capability combinations and wakeup logic with empty/non-empty watched tag slices
        for cap_mask in 0u8..=7u8 {
            let mut b = L2CustodyBeacon64 {
                cap_flags: cap_mask,
                aperture_k: cap_mask,
                iblt_root_8b: [cap_mask; 8],
                locus_prefix_4b: [cap_mask ^ 0xFF; 4],
                unicast_port: 10_000 + u16::from(cap_mask),
                mailbox_bloom_40b: [0u8; 40],
            };
            let tag = test_digest("cap-tag", u64::from(cap_mask));
            b.insert_tag_hint(&tag);
            let decoded = L2CustodyBeacon64::from_bytes(&b.to_bytes()).expect("valid beacon");
            assert_eq!(decoded, b);
            assert!(!b.should_wake_for_peer(&decoded, &[]));
            assert!(b.should_wake_for_peer(&decoded, &[tag]));
        }
    }

    #[test]
    fn rateless_density_and_capsule_well_formed_constructor_contracts() {
        let (n0, d0) = rateless_harmonic_density_params(0);
        assert_eq!((n0, d0), (1, 1));
        for idx in 1..128u32 {
            let (n, d) = rateless_harmonic_density_params(idx);
            assert_eq!(n, 4);
            assert_eq!(d, 4 + u64::from(idx));
            assert!(n <= d);
        }

        let live = make_capsule_variant(1, 100, 0, 0);
        let edited = make_capsule_variant(2, 100, 1, 1);
        let tomb = make_capsule_variant(3, 100, 2, 2);
        let cloaked = make_capsule_variant(4, 100, 3, 3);
        let nullifier = make_capsule_variant(5, 100, 0, 4);

        for cap in [&live, &edited, &tomb, &cloaked, &nullifier] {
            assert!(cap.is_well_formed(4_096));
        }

        // Violating payload bound on non-empty capsules fails is_well_formed
        assert!(!live.is_well_formed(0));
        assert!(!edited.is_well_formed(0));
        assert!(!cloaked.is_well_formed(0));
        assert!(tomb.is_well_formed(0));
        assert!(nullifier.is_well_formed(0));

        // Direct mutation of tombstone payload without zeroization fails is_well_formed
        let mut corrupt_tomb = tomb.clone();
        corrupt_tomb.encrypted_payload.push(0x99);
        assert!(!corrupt_tomb.is_well_formed(4_096));

        // Direct mutation of nullifier flags fails is_well_formed
        let mut corrupt_null = nullifier.clone();
        corrupt_null.header.flags &= !CAPSULE_FLAG_CLOAKED_CUSTODY;
        assert!(!corrupt_null.is_well_formed(4_096));

        // crdt_join_decision respects nullifier > tombstone > live ordering
        assert_eq!(live.crdt_join_decision(&tomb), CAPSULE_JOIN_ACCEPT_REMOTE);
        assert_eq!(tomb.crdt_join_decision(&live), 0);
        assert_eq!(tomb.crdt_join_decision(&nullifier), CAPSULE_JOIN_ACCEPT_REMOTE);
        assert_eq!(nullifier.crdt_join_decision(&tomb), 0);
        assert_eq!(live.crdt_join_decision(&edited), CAPSULE_JOIN_ACCEPT_REMOTE);
        assert_eq!(edited.crdt_join_decision(&live), 0);
    }

    #[test]
    fn set_reconciler_port_and_entangled_hlc_contract() {
        fn sync_via_port<R: SetReconcilerPort<Digest = [u8; 32], Symbol = SketchCell, PeelOutcome = RatelessPeelOutcome>>(
            local: &mut R,
            remote: &mut R,
        ) -> RatelessPeelOutcome {
            let shared: Vec<[u8; 32]> = (0u64..12)
                .map(|i| *blake3::hash(&format!("shared-{i}").into_bytes()).as_bytes())
                .collect();
            for &d in &shared {
                assert!(local.insert_digest(d));
                assert!(remote.insert_digest(d));
            }
            let only_local = *blake3::hash(b"only-local-1").as_bytes();
            let only_remote = *blake3::hash(b"only-remote-1").as_bytes();
            let transient = *blake3::hash(b"transient-1").as_bytes();
            assert!(local.insert_digest(only_local));
            assert!(local.insert_digest(transient));
            assert!(local.remove_digest(&transient));
            assert!(!local.remove_digest(&transient));
            assert!(remote.insert_digest(only_remote));
            assert_eq!(local.len(), 13);
            assert!(!local.is_empty());

            // Prefix & extended (>64) single-symbol emission matches batch emission.
            assert_eq!(local.emit_coded_symbol(0), local.emit_coded_symbols(0, 1)[0]);
            assert_eq!(local.emit_coded_symbol(70), local.emit_coded_symbols(70, 1)[0]);

            let remote_syms = remote.emit_coded_symbols(0, RATELESS_INITIAL_PREFIX_CELLS);
            let outcome = local.peel_difference(&remote_syms);
            assert!(outcome.complete);
            assert_eq!(outcome.local_only, vec![only_local]);
            assert_eq!(outcome.remote_only, vec![only_remote]);
            outcome
        }

        let mut a = IncrementalRatelessStore::new();
        let mut b = IncrementalRatelessStore::new();
        assert!(SetReconcilerPort::is_empty(&a));
        let _ = sync_via_port(&mut a, &mut b);

        // EntangledHlc monotonicity, RTT-compensated observe, and radar sample bounds.
        let mut clk = EntangledHlc::new(1_700_000_000_000, 0);
        let t1 = clk.tick_local(1_700_000_000_000);
        let t2 = clk.tick_local(1_700_000_000_000);
        assert!(t2 > t1);
        let t3 = clk.observe_remote(1_700_000_000_000, 1_700_000_000_500, 4, 40);
        assert!(t3 > (1_700_000_000_520, 4));
        // Extreme future drift is strictly clamped by MAX_HLC_FUTURE_DRIFT_MS.
        let t4 = clk.observe_remote(1_700_000_000_000, u64::MAX - 10, 99, 10);
        assert!(t4.0 <= 1_700_000_000_000 + MAX_HLC_FUTURE_DRIFT_MS + 1);
        let radar = clk.observe_radar_sample(1_000_000, 1_000_250, 20, 1_000_120);
        assert!(radar.is_some());
        assert_eq!(clk.radar_offset_ms(), radar.unwrap().0);
    }

    #[test]
    fn proximity_link_egress_non_leakage_conductance_monotonicity_and_group_induction() {
        let local = [0x11u8; 32];
        let author = [0x22u8; 32];
        let stranger = [0x33u8; 32];

        // 1. Proximity policies strictly deny WAN overlay egress and allow BLE/Wi-Fi/LAN multicast.
        for pol in [ScopePolicy::ProximityIsland, ScopePolicy::ProximityBlindCustody] {
            assert!(pol.is_proximity_only());
            assert!(pol.allows_link_medium(LINK_MEDIUM_BLE_PROXIMITY));
            assert!(pol.allows_link_medium(LINK_MEDIUM_WIFI_PROXIMITY));
            assert!(pol.allows_link_medium(LINK_MEDIUM_LAN_MULTICAST));
            assert!(!pol.allows_link_medium(LINK_MEDIUM_WAN_OVERLAY));
            assert!(!authorize_capsule_link_egress(&pol, LINK_MEDIUM_WAN_OVERLAY));
            assert!(!authorize_capsule_link_egress(&pol, 0));
            assert!(!authorize_capsule_link_egress(&pol, 5));
            assert!(!authorize_capsule_link_egress(&pol, u8::MAX));

            // Peer authorization allows unblocked nearby peers, always denies blocked/revoked peers.
            assert!(pol.authorize_for_peer(&stranger, &local, &author, false, false, false, false, false, false, false));
            assert!(!pol.authorize_for_peer(&stranger, &local, &author, true, true, true, true, true, true, true));
        }

        // Non-proximity policies may egress over WAN overlay and proximity links, never invalid link tags.
        assert!(!ScopePolicy::AuthorContacts1Hop.is_proximity_only());
        assert!(ScopePolicy::AuthorContacts1Hop.allows_link_medium(LINK_MEDIUM_WAN_OVERLAY));
        assert!(ScopePolicy::BlindCustody.allows_link_medium(LINK_MEDIUM_WAN_OVERLAY));
        assert!(!ScopePolicy::AuthorContacts1Hop.allows_link_medium(0));

        // 2. Emergent proximity conductance: strictly monotone decrease without corroboration, finite termination.
        let mut cond = u16::MAX;
        let mut hops = 0u32;
        while cond > 0 {
            let next = attenuate_proximity_conductance(cond, 16, 0);
            assert!(next < cond, "conductance must strictly decrease when fresh_corroborations == 0");
            cond = next;
            hops += 1;
            assert!(hops <= 16, "dense proximity island should terminate rapidly");
        }
        assert_eq!(attenuate_proximity_conductance(0, 1, 0), 0);
        assert_eq!(attenuate_proximity_conductance(0, 1, 10), 0);

        // Higher crowd density attenuates strictly faster (or equal at 0 floor).
        let sparse = attenuate_proximity_conductance(40_000, 1, 0);
        let dense = attenuate_proximity_conductance(40_000, 32, 0);
        assert!(dense < sparse);

        // Fresh corroborations counteract attenuation (still bounded at u16::MAX).
        let corroborated = attenuate_proximity_conductance(40_000, 4, 3);
        assert!(corroborated > attenuate_proximity_conductance(40_000, 4, 0));

        // 3. GroupInductionTransitionCheck & authorize_group_induction_transition (zero grace period)
        let genesis_ok = GroupInductionTransitionCheck {
            has_existing: false,
            current_status: 0,
            next_status: GROUP_INDUCTION_STATUS_PENDING,
            actor_is_inductor: true,
            actor_is_candidate: false,
            inductor_authorized: true,
            candidate_is_standing_friend: true,
            candidate_not_blocked_or_revoked: true,
            candidate_already_active_member: false,
        };
        assert_eq!(genesis_ok.evaluate(), (true, false));

        // Genesis cannot bypass Pending directly to Accepted or Rejected.
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                next_status: GROUP_INDUCTION_STATUS_ACCEPTED,
                ..genesis_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                next_status: GROUP_INDUCTION_STATUS_REJECTED,
                ..genesis_ok
            }),
            (false, false),
        );
        // Genesis rejects unauthorized inductor, non-friend, blocked, or already-active candidate.
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                inductor_authorized: false,
                ..genesis_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                candidate_is_standing_friend: false,
                ..genesis_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                candidate_not_blocked_or_revoked: false,
                ..genesis_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                candidate_already_active_member: true,
                ..genesis_ok
            }),
            (false, false),
        );

        // Update: Candidate accepts Pending -> (true, true) (ratchet admission granted ONLY here).
        let accept_ok = GroupInductionTransitionCheck {
            has_existing: true,
            current_status: GROUP_INDUCTION_STATUS_PENDING,
            next_status: GROUP_INDUCTION_STATUS_ACCEPTED,
            actor_is_inductor: false,
            actor_is_candidate: true,
            inductor_authorized: false,
            candidate_is_standing_friend: true,
            candidate_not_blocked_or_revoked: true,
            candidate_already_active_member: false,
        };
        assert_eq!(accept_ok.evaluate(), (true, true));

        // Update: Candidate rejects Pending -> (true, false) (zero ratchet admission).
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                next_status: GROUP_INDUCTION_STATUS_REJECTED,
                ..accept_ok
            }),
            (true, false),
        );

        // Update: Inductor cannot self-accept on candidate's behalf; blocked candidate denied; terminal states immutable.
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                actor_is_inductor: true,
                actor_is_candidate: false,
                ..accept_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                candidate_not_blocked_or_revoked: false,
                ..accept_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                current_status: GROUP_INDUCTION_STATUS_REJECTED,
                ..accept_ok
            }),
            (false, false),
        );
        assert_eq!(
            authorize_group_induction_transition(&GroupInductionTransitionCheck {
                next_status: GROUP_INDUCTION_STATUS_PENDING,
                ..accept_ok
            }),
            (false, false),
        );
    }

    #[test]
    fn scope_policy_unknown_cbor_verbatim_roundtrip_and_additive_header_flag_0x10() {
        let a = make_root(21);
        let b = make_root(22);

        // 1. All 12 known variants encode byte-identically to externally-tagged serde CBOR.
        for known in [
            ScopePolicy::SelfOnly,
            ScopePolicy::Pair(a, b),
            ScopePolicy::CloseContacts,
            ScopePolicy::AuthorContacts1Hop,
            ScopePolicy::Contacts2HopFoaf,
            ScopePolicy::ContactsOrSoftBridge,
            ScopePolicy::ExplicitRatchetMembers,
            ScopePolicy::ExplicitRoots(vec![a, b]),
            ScopePolicy::SystemControl,
            ScopePolicy::BlindCustody,
            ScopePolicy::ProximityIsland,
            ScopePolicy::ProximityBlindCustody,
        ] {
            let mut bytes = Vec::new();
            ciborium::into_writer(&known, &mut bytes).unwrap();
            let decoded: ScopePolicy = ciborium::from_reader(bytes.as_slice()).unwrap();
            assert_eq!(decoded, known);
        }

        // 2. Future unrecognized externally-tagged CBOR variant {"FutureMeshRingV2": [42, "alpha"]}
        //    decodes into ScopePolicy::Unknown { raw_cbor }, re-emits verbatim CBOR on serialize,
        //    and authorizes sibling devices only (never strangers or blocked peers).
        let future_val = ciborium::Value::Map(vec![(
            ciborium::Value::Text("FutureMeshRingV2".into()),
            ciborium::Value::Array(vec![
                ciborium::Value::Integer(42.into()),
                ciborium::Value::Text("alpha".into()),
            ]),
        )]);
        let mut future_cbor = Vec::new();
        ciborium::into_writer(&future_val, &mut future_cbor).unwrap();

        let parsed: ScopePolicy = ciborium::from_reader(future_cbor.as_slice()).unwrap();
        assert_eq!(parsed.tag(), SCOPE_POLICY_UNKNOWN);
        assert_eq!(
            parsed,
            ScopePolicy::Unknown {
                raw_cbor: future_cbor.clone()
            }
        );

        let mut reencoded = Vec::new();
        ciborium::into_writer(&parsed, &mut reencoded).unwrap();
        assert_eq!(reencoded, future_cbor);

        // Sibling device allowed when not blocked; stranger & blocked sibling denied.
        assert!(parsed.authorize_for_peer(&a, &a, &a, false, false, false, false, false, false, false));
        assert!(!parsed.authorize_for_peer(&a, &a, &a, true, true, true, true, true, true, true));
        assert!(!parsed.authorize_for_peer(&b, &a, &a, false, true, true, true, true, true, true));

        // 3. Additive future header flag 0x10 inside SpacetimeCapsule passes is_well_formed
        //    and preserves to_bytes() and state_digest() integrity.
        let mut cap = make_capsule_variant(31, 55_000, 1, 0).with_policy(parsed.clone());
        let base_digest = cap.state_digest();
        cap.header.flags |= 0x10;
        assert!(cap.is_well_formed(4_096));
        assert_ne!(cap.state_digest(), base_digest);

        let mut cap_cbor = Vec::new();
        ciborium::into_writer(&cap, &mut cap_cbor).unwrap();
        let cap_dec: SpacetimeCapsule = ciborium::from_reader(cap_cbor.as_slice()).unwrap();
        assert_eq!(cap_dec, cap);
        assert_eq!(cap_dec.header.flags & 0x10, 0x10);
        assert_eq!(cap_dec.state_digest(), cap.state_digest());
    }
}
