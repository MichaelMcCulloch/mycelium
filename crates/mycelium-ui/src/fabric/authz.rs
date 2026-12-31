// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private-Field Typestate Pipeline (`Authentication -> Authorization -> Storage`).
//!
//! Enforces at compile time that no record or tombstone can enter storage in
//! [`super::kernel`], [`super::mesh::MeshSpacetimeBackend`], or
//! [`super::client_server::ClientServerSpacetimeBackend`] without first crossing:
//! 1. **Authentication Perimeter**: [`VerifiedAuthor`] -> [`VerifiedRecord`]
//! 2. **Authorization Gate**: [`AuthorizationGate::authorize`] /
//!    [`AuthorizationGate::authorize_with_seam`] -> [`AuthorizedTransition`] / [`AuthorizedRecord`]
//!
//! All inner fields of [`VerifiedAuthor`], [`VerifiedRecord`], and
//! [`AuthorizedRecord`] are strictly private to this module, making forged
//! storage writes unrepresentable outside `fabric::authz`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mycelium_caps::principal_holds_author_content;
use mycelium_crypto::pseudonym::{
    EpochDay, LocalFloodSlash, LocalPseudonymSeal, PseudonymPrincipalId, RlnBurstWindow, compute_ring_min_trust_q16,
    verify_local_pseudonym_seal,
};
use mycelium_data::{CAPSULE_JOIN_ACCEPT_REMOTE, ScopePolicy, decide_capsule_lattice_join};

use super::port::{DefaultSingleAuthorAdmission, RecordAdmissionDecision, RecordAdmissionHook, SpacetimeRecord};
use super::types::{
    CapabilityRights, CapsuleDigest, ConductanceQ16, DeviceId, KeyImage32, PrincipalId, ProximityConductanceQ16,
    RlnThresholdK, RootId, VerifiedDeviceManifest,
};
use crate::error::UiError;
use crate::verified_kernels::{
    admit_authenticated_capsule_seam, decide_live_vs_tombstone_sovereignty_kernel, decide_spacetime_delete_supersede,
    decide_spacetime_edit_supersede,
};

/// Typed purge status for [`AuthorizationGate::authorize_with_seam`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntityPurgeState {
    Active,
    Purged,
}

impl EntityPurgeState {
    #[inline]
    #[must_use]
    pub const fn is_purged(self) -> bool {
        matches!(self, Self::Purged)
    }
}

/// Typed seam attributes evaluated by the Verus-proven [`admit_authenticated_capsule_seam`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsuleSeamInputs {
    pub sender_blocked_or_revoked: bool,
    pub author_blocked_or_revoked: bool,
    pub sender_root_matches_author: bool,
    pub aead_and_preimage_valid: bool,
}

impl CapsuleSeamInputs {
    /// Seam inputs for an already-authenticated local sovereign write or delete.
    #[inline]
    #[must_use]
    pub const fn local_sovereign() -> Self {
        Self {
            sender_blocked_or_revoked: false,
            author_blocked_or_revoked: false,
            sender_root_matches_author: true,
            aead_and_preimage_valid: true,
        }
    }
}

/// Explicit denial reason returned by the Authentication Perimeter or [`AuthorizationGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzDenied {
    /// Record's `author_root_id` does not match the authenticated [`VerifiedAuthor`],
    /// or a non-local author was passed to `from_local_sovereign`.
    AuthorMismatch { verified_author: RootId, record_author: RootId },
    /// Sender/author is blocked or revoked, entity is purged, or AEAD/preimage seam failed.
    SeamRejected,
    /// Application-supplied [`RecordAdmissionHook`] rejected the record transition.
    AdmissionHookRejected,
    /// Incoming tombstone failed author/dual-authority sovereignty validation.
    UnauthorizedDelete,
    /// Leaf principal lacks `CAP_AUTHOR_CONTENT` in its attenuated `SpeaksFor` grant.
    MissingAuthorContentCapability,
    /// Pseudonymous author has been RLN-slashed or explicitly blocked by the local user.
    PseudonymSlashedOrBlocked,
    /// Cryptographic 1-of-M `bLSAG` + RLN [`LocalPseudonymSeal`] failed verification.
    InvalidPseudonymSeal,
}

impl fmt::Display for AuthzDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorMismatch { .. } => f.write_str("verified author does not match record author_root_id"),
            Self::SeamRejected => f.write_str("authenticated capsule seam rejected record"),
            Self::AdmissionHookRejected => f.write_str("admission hook rejected record transition"),
            Self::UnauthorizedDelete => f.write_str("only author can delete message"),
            Self::MissingAuthorContentCapability => f.write_str("leaf principal lacks CAP_AUTHOR_CONTENT capability"),
            Self::PseudonymSlashedOrBlocked => f.write_str("pseudonymous principal is slashed or blocked"),
            Self::InvalidPseudonymSeal => f.write_str("local pseudonym bLSAG/RLN seal verification failed"),
        }
    }
}

impl std::error::Error for AuthzDenied {}

impl From<AuthzDenied> for UiError {
    fn from(err: AuthzDenied) -> Self {
        Self::InvalidIpcRequest(err.to_string())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthorVerificationOrigin {
    LocalSovereign,
    VerifiedRemote,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifiedAuthorKind {
    Sovereign {
        root_id: RootId,
        origin: AuthorVerificationOrigin,
        leaf_rights: CapabilityRights,
        manifest_digest: Option<CapsuleDigest>,
    },
    Pseudonym {
        pseudonym_id: PseudonymPrincipalId,
        epoch_day: EpochDay,
        key_image: KeyImage32,
        ephem_post_vk: [u8; 32],
        ring_min_trust_q16: ConductanceQ16,
        seal_digest: CapsuleDigest,
        burst_window: RlnBurstWindow,
        rln_threshold_k: RlnThresholdK,
    },
}

fn compute_pseudonym_seal_digest(seal: &LocalPseudonymSeal) -> CapsuleDigest {
    let mut h = blake3::Hasher::new();
    h.update(b"mycelium-verified-pseudonym-seal");
    h.update(&seal.epoch_day.0.to_le_bytes());
    h.update(&seal.key_image);
    h.update(&seal.ephem_post_vk);
    h.update(&seal.c0);
    h.update(&seal.rln_share.x_scalar);
    h.update(&seal.rln_share.y_scalar);
    h.update(&seal.rln_share.a0_commitment);
    h.update(&seal.rln_share.burst_window.0.to_le_bytes());
    h.update(&[seal.rln_share.threshold_k]);
    CapsuleDigest::from_raw_bytes(*h.finalize().as_bytes())
}

/// Unforgeable authentication witness proving authorship attribution at the ingress perimeter
/// for either a sovereign [`RootId`] device or an epoch-scoped pseudonymous [`PseudonymPrincipalId`].
///
/// Inner fields are strictly private to `fabric::authz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedAuthor {
    kind: VerifiedAuthorKind,
}

impl VerifiedAuthor {
    /// Mints a [`VerifiedAuthor`] from the local sovereign node signing context
    /// with default primary-device capabilities.
    #[inline]
    #[must_use]
    pub const fn from_local_sovereign(local_root: RootId) -> Self {
        Self::from_local_sovereign_with_rights(local_root, CapabilityRights::primary_device())
    }

    /// Mints a [`VerifiedAuthor`] from the local sovereign node signing context
    /// bound to the local leaf principal's attenuated [`CapabilityRights`].
    #[inline]
    #[must_use]
    pub const fn from_local_sovereign_with_rights(local_root: RootId, leaf_rights: CapabilityRights) -> Self {
        Self {
            kind: VerifiedAuthorKind::Sovereign {
                root_id: local_root,
                origin: AuthorVerificationOrigin::LocalSovereign,
                leaf_rights,
                manifest_digest: None,
            },
        }
    }

    /// Mints a [`VerifiedAuthor`] ONLY after cryptographic signature + device constellation
    /// or scope-ratchet verification at the remote ingress perimeter.
    #[inline]
    #[must_use]
    pub const fn from_verified_remote(root_id: RootId) -> Self {
        Self::from_verified_remote_with_rights(root_id, CapabilityRights::primary_device())
    }

    /// Mints a [`VerifiedAuthor`] after cryptographic verification at the remote ingress
    /// perimeter, carrying the sender leaf principal's verified [`CapabilityRights`].
    #[inline]
    #[must_use]
    pub const fn from_verified_remote_with_rights(root_id: RootId, leaf_rights: CapabilityRights) -> Self {
        Self {
            kind: VerifiedAuthorKind::Sovereign {
                root_id,
                origin: AuthorVerificationOrigin::VerifiedRemote,
                leaf_rights,
                manifest_digest: None,
            },
        }
    }

    /// Mints a sovereign [`VerifiedAuthor`] directly from a verified [`VerifiedDeviceManifest`]
    /// and authoring `device_id`, enforcing active membership and `CAP_AUTHOR_CONTENT`.
    pub fn from_verified_manifest_remote(
        manifest: &VerifiedDeviceManifest, device_id: DeviceId,
    ) -> Result<Self, AuthzDenied> {
        if !manifest.is_device_active(device_id) || !manifest.is_device_authorized_for_author_content(device_id) {
            return Err(AuthzDenied::MissingAuthorContentCapability);
        }
        Ok(Self {
            kind: VerifiedAuthorKind::Sovereign {
                root_id: manifest.root_id(),
                origin: AuthorVerificationOrigin::VerifiedRemote,
                leaf_rights: manifest.effective_rights_for_device(device_id),
                manifest_digest: Some(manifest.manifest_digest()),
            },
        })
    }

    /// Mints a pseudonymous [`VerifiedAuthor`] ONLY after:
    /// 1. Checking `blocked_pseudonyms` and `slashed_pseudonyms` rejection,
    /// 2. Cryptographically verifying the 1-of-M `bLSAG` + prime-field Shamir RLN
    ///    [`LocalPseudonymSeal`] via [`verify_local_pseudonym_seal`],
    /// 3. Computing the Verus-proven minimum ring trust floor [`compute_ring_min_trust_q16`].
    pub fn from_verified_pseudonym(
        seal: &LocalPseudonymSeal,
        msg_digest: CapsuleDigest,
        ring_trusts_q16: &[ProximityConductanceQ16],
        blocked_pseudonyms: &BTreeSet<PseudonymPrincipalId>,
        slashed_pseudonyms: &BTreeMap<(KeyImage32, RlnBurstWindow), LocalFloodSlash>,
    ) -> Result<Self, AuthzDenied> {
        let candidate_principal = seal.principal_id();
        let key_image = KeyImage32::from_raw_bytes(seal.key_image);
        if blocked_pseudonyms.contains(&candidate_principal)
            || slashed_pseudonyms.contains_key(&(key_image, seal.rln_share.burst_window))
        {
            return Err(AuthzDenied::PseudonymSlashedOrBlocked);
        }
        let verified_principal =
            verify_local_pseudonym_seal(seal, msg_digest.as_bytes()).map_err(|_| AuthzDenied::InvalidPseudonymSeal)?;
        if blocked_pseudonyms.contains(&verified_principal) {
            return Err(AuthzDenied::PseudonymSlashedOrBlocked);
        }
        let raw_trusts: Vec<u16> = ring_trusts_q16.iter().map(|t| t.get()).collect();
        let ring_min = ConductanceQ16::new(u64::from(compute_ring_min_trust_q16(&raw_trusts)));
        let seal_digest = compute_pseudonym_seal_digest(seal);
        Ok(Self {
            kind: VerifiedAuthorKind::Pseudonym {
                pseudonym_id: verified_principal,
                epoch_day: seal.epoch_day,
                key_image,
                ephem_post_vk: seal.ephem_post_vk,
                ring_min_trust_q16: ring_min,
                seal_digest,
                burst_window: seal.rln_share.burst_window,
                rln_threshold_k: RlnThresholdK::new(seal.rln_share.threshold_k),
            },
        })
    }

    /// Returns the canonical 32-byte [`PrincipalId`] (`root_id` for Sovereign,
    /// `pseudonym_id.0` for Pseudonym).
    #[inline]
    #[must_use]
    pub const fn principal_id(&self) -> PrincipalId {
        match self.kind {
            VerifiedAuthorKind::Sovereign { root_id, .. } => PrincipalId::from_root_id(root_id),
            VerifiedAuthorKind::Pseudonym { pseudonym_id, .. } => PrincipalId::from_pseudonym_id(pseudonym_id),
        }
    }

    /// Returns the authenticated 32-byte author [`RootId`] (for sovereign authors, the root ID;
    /// for pseudonymous authors, the 32-byte [`PseudonymPrincipalId`] bytes).
    #[inline]
    #[must_use]
    pub const fn root_id(&self) -> RootId {
        match self.kind {
            VerifiedAuthorKind::Sovereign { root_id, .. } => root_id,
            VerifiedAuthorKind::Pseudonym { pseudonym_id, .. } => RootId::from_raw_bytes(pseudonym_id.0),
        }
    }

    /// Returns the [`PseudonymPrincipalId`] iff this witness represents a verified pseudonym.
    #[inline]
    #[must_use]
    pub const fn pseudonym_id(&self) -> Option<PseudonymPrincipalId> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { pseudonym_id, .. } => Some(pseudonym_id),
        }
    }

    /// Returns `true` iff this witness was authenticated via a [`LocalPseudonymSeal`].
    #[inline]
    #[must_use]
    pub const fn is_pseudonym(&self) -> bool {
        matches!(self.kind, VerifiedAuthorKind::Pseudonym { .. })
    }

    /// Returns the attenuated [`CapabilityRights`] held by the authoring principal.
    #[inline]
    #[must_use]
    pub const fn leaf_rights(&self) -> CapabilityRights {
        match self.kind {
            VerifiedAuthorKind::Sovereign { leaf_rights, .. } => leaf_rights,
            VerifiedAuthorKind::Pseudonym { .. } => CapabilityRights::restricted_device(),
        }
    }

    /// Returns `true` iff this witness originated from the local sovereign signing context.
    #[inline]
    #[must_use]
    pub const fn is_local_sovereign(&self) -> bool {
        matches!(self.kind, VerifiedAuthorKind::Sovereign { origin: AuthorVerificationOrigin::LocalSovereign, .. })
    }

    /// Returns the verified manifest digest if minted from a [`VerifiedDeviceManifest`].
    #[inline]
    #[must_use]
    pub const fn manifest_digest(&self) -> Option<CapsuleDigest> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { manifest_digest, .. } => manifest_digest,
            VerifiedAuthorKind::Pseudonym { .. } => None,
        }
    }

    /// Returns the verified minimum decoy-ring trust floor in `Q0.16` for pseudonymous authors.
    #[inline]
    #[must_use]
    pub const fn ring_min_trust_q16(&self) -> Option<ConductanceQ16> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { ring_min_trust_q16, .. } => Some(ring_min_trust_q16),
        }
    }

    /// Returns the verified epoch-ephemeral Ed25519 posting public key for pseudonymous authors.
    #[inline]
    #[must_use]
    pub const fn ephem_post_vk(&self) -> Option<[u8; 32]> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { ephem_post_vk, .. } => Some(ephem_post_vk),
        }
    }

    /// Returns the verified epoch key image for pseudonymous authors.
    #[inline]
    #[must_use]
    pub const fn key_image(&self) -> Option<KeyImage32> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { key_image, .. } => Some(key_image),
        }
    }

    /// Returns the canonical BLAKE3 digest of the verified [`LocalPseudonymSeal`].
    #[inline]
    #[must_use]
    pub const fn seal_digest(&self) -> Option<CapsuleDigest> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { seal_digest, .. } => Some(seal_digest),
        }
    }

    /// Returns the UTC [`EpochDay`] for pseudonymous authors.
    #[inline]
    #[must_use]
    pub const fn epoch_day(&self) -> Option<EpochDay> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { epoch_day, .. } => Some(epoch_day),
        }
    }

    /// Returns the RLN [`RlnBurstWindow`] and [`RlnThresholdK`] for pseudonymous authors.
    #[inline]
    #[must_use]
    pub const fn rln_window_and_threshold(&self) -> Option<(RlnBurstWindow, RlnThresholdK)> {
        match self.kind {
            VerifiedAuthorKind::Sovereign { .. } => None,
            VerifiedAuthorKind::Pseudonym { burst_window, rln_threshold_k, .. } => Some((burst_window, rln_threshold_k)),
        }
    }
}

/// Unforgeable authentication witness binding a [`SpacetimeRecord`] to its [`VerifiedAuthor`].
///
/// Inner fields are strictly private to `fabric::authz`. Construction strictly verifies
/// `record.author_root_id.as_bytes() == author.principal_id().as_bytes()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRecord {
    author: VerifiedAuthor,
    record: SpacetimeRecord,
}

impl VerifiedRecord {
    fn bind_checked(author: VerifiedAuthor, record: SpacetimeRecord) -> Result<Self, AuthzDenied> {
        if record.author_root_id.as_bytes() != author.principal_id().as_bytes() {
            return Err(AuthzDenied::AuthorMismatch {
                verified_author: RootId::from_raw_bytes(*author.principal_id().as_bytes()),
                record_author: record.author_root_id,
            });
        }
        if record.policy != ScopePolicy::SystemControl
            && !principal_holds_author_content(true, false, author.leaf_rights().bits())
        {
            return Err(AuthzDenied::MissingAuthorContentCapability);
        }
        Ok(Self { author, record })
    }

    /// Binds a locally authored [`SpacetimeRecord`] to its local sovereign [`VerifiedAuthor`].
    pub fn from_local_sovereign(author: VerifiedAuthor, record: SpacetimeRecord) -> Result<Self, AuthzDenied> {
        if !author.is_local_sovereign() {
            return Err(AuthzDenied::AuthorMismatch { verified_author: author.root_id(), record_author: record.author_root_id });
        }
        Self::bind_checked(author, record)
    }

    /// Binds a cryptographically verified remote [`SpacetimeRecord`] to its [`VerifiedAuthor`].
    pub fn from_verified_remote(author: VerifiedAuthor, record: SpacetimeRecord) -> Result<Self, AuthzDenied> {
        Self::bind_checked(author, record)
    }

    /// Binds a cryptographically verified pseudonymous `Local` [`SpacetimeRecord`]
    /// to its [`VerifiedAuthor`] (`VerifiedAuthor::is_pseudonym()`).
    pub fn from_verified_pseudonym(author: VerifiedAuthor, record: SpacetimeRecord) -> Result<Self, AuthzDenied> {
        if !author.is_pseudonym() {
            return Err(AuthzDenied::InvalidPseudonymSeal);
        }
        Self::bind_checked(author, record)
    }

    /// Returns the verified [`VerifiedAuthor`].
    #[inline]
    #[must_use]
    pub const fn author(&self) -> VerifiedAuthor {
        self.author
    }

    /// Read-only view of the authenticated [`SpacetimeRecord`].
    #[inline]
    #[must_use]
    pub const fn record(&self) -> &SpacetimeRecord {
        &self.record
    }
}

/// Unforgeable authorization witness produced EXCLUSIVELY by [`AuthorizationGate`].
///
/// Its inner `record` field is strictly private to `fabric::authz`. Storage mutators require
/// an [`AuthorizedTransition`] or [`AuthorizedRecord`], making unauthorized storage writes
/// a compile-time error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedRecord {
    record: SpacetimeRecord,
}

impl AuthorizedRecord {
    /// Read-only view of the authorized [`SpacetimeRecord`].
    #[inline]
    #[must_use]
    pub const fn record(&self) -> &SpacetimeRecord {
        &self.record
    }

    /// Consumes the authorization witness and yields the underlying [`SpacetimeRecord`].
    #[inline]
    #[must_use]
    pub fn into_record(self) -> SpacetimeRecord {
        self.record
    }
}

/// Compile-time state transition minted EXCLUSIVELY by [`AuthorizationGate`].
///
/// Every record-carrying variant wraps [`AuthorizedRecord`] (private to `fabric::authz`),
/// preventing any external module from forging a mutating storage transition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum AuthorizedTransition {
    /// No existing record at `(scope_id, entity_id)`: admit the new record.
    AdmitNew(AuthorizedRecord),
    /// Authorized lattice, edit, or tombstone supersession of an existing record.
    SupersedeExisting(AuthorizedRecord),
    /// Incoming authentic live record evicts a previously stored unauthorized tombstone
    /// (proven by [`decide_live_vs_tombstone_sovereignty_kernel`]).
    EvictUnauthorizedTombstoneWithLive(AuthorizedRecord),
    /// Existing state dominates the incoming record under the lattice law (no storage mutation).
    KeepExisting,
}

impl AuthorizedTransition {
    /// Returns `true` iff this transition mutates storage.
    #[inline]
    #[must_use]
    pub const fn is_mutating(&self) -> bool {
        !matches!(self, Self::KeepExisting)
    }

    /// Returns `true` iff this transition evicts an unauthorized tombstone with a live record.
    #[inline]
    #[must_use]
    pub const fn evicts_unauthorized_tombstone(&self) -> bool {
        matches!(self, Self::EvictUnauthorizedTombstoneWithLive(_))
    }

    /// Borrows the [`AuthorizedRecord`] if this transition mutates storage.
    #[inline]
    #[must_use]
    pub const fn authorized_record(&self) -> Option<&AuthorizedRecord> {
        match self {
            Self::AdmitNew(r) | Self::SupersedeExisting(r) | Self::EvictUnauthorizedTombstoneWithLive(r) => Some(r),
            Self::KeepExisting => None,
        }
    }

    /// Extracts the [`AuthorizedRecord`] if this transition mutates storage.
    #[inline]
    #[must_use]
    pub fn into_authorized_record(self) -> Option<AuthorizedRecord> {
        match self {
            Self::AdmitNew(r) | Self::SupersedeExisting(r) | Self::EvictUnauthorizedTombstoneWithLive(r) => Some(r),
            Self::KeepExisting => None,
        }
    }
}

/// Stateless authorization gate evaluating [`RecordAdmissionHook`] + Verus-proven
/// sovereignty and lattice kernels before minting an [`AuthorizedTransition`].
pub struct AuthorizationGate;

impl AuthorizationGate {
    /// Evaluates authorization policy and CRDT lattice sovereignty for an authenticated
    /// [`VerifiedRecord`], minting an [`AuthorizedTransition`] on success.
    pub fn authorize(
        existing: Option<&SpacetimeRecord>, verified: VerifiedRecord, hook: Option<&dyn RecordAdmissionHook>, local_root: &RootId,
    ) -> Result<AuthorizedTransition, AuthzDenied> {
        authorize_inner(existing, None, verified, None, hook, local_root, None)
    }

    /// Full capsule-seam authorization evaluating [`admit_authenticated_capsule_seam`],
    /// [`RecordAdmissionHook`], [`decide_live_vs_tombstone_sovereignty_kernel`],
    /// [`decide_spacetime_delete_supersede`], [`decide_spacetime_edit_supersede`], and
    /// [`decide_capsule_lattice_join`] with explicit capsule state digests.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_with_seam(
        existing: Option<&SpacetimeRecord>, existing_digest: Option<CapsuleDigest>, verified: VerifiedRecord,
        incoming_digest: CapsuleDigest, hook: Option<&dyn RecordAdmissionHook>, local_root: &RootId, seam: &CapsuleSeamInputs,
        entity_purged: EntityPurgeState,
    ) -> Result<AuthorizedTransition, AuthzDenied> {
        authorize_inner(existing, existing_digest, verified, Some(incoming_digest), hook, local_root, Some((seam, entity_purged)))
    }
}

fn classify_hook_denial(existing: Option<&SpacetimeRecord>, incoming: &SpacetimeRecord) -> AuthzDenied {
    if existing.is_some_and(|er| !er.is_tombstone) && incoming.is_tombstone {
        AuthzDenied::UnauthorizedDelete
    } else {
        AuthzDenied::AdmissionHookRejected
    }
}

fn record_tiebreak_u64(rec: &SpacetimeRecord) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(rec.scope_id.as_bytes());
    h.update(rec.entity_id.as_bytes());
    h.update(rec.author_root_id.as_bytes());
    h.update(&rec.hlc.physical.get().to_le_bytes());
    h.update(&rec.hlc.logical.get().to_le_bytes());
    h.update(&[u8::from(rec.is_tombstone), u8::from(rec.is_edited)]);
    h.update(rec.payload.as_bytes());
    let digest = h.finalize();
    u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or([0; 8]))
}

#[allow(clippy::too_many_arguments)]
fn authorize_inner(
    existing: Option<&SpacetimeRecord>, existing_digest: Option<CapsuleDigest>, verified: VerifiedRecord,
    incoming_digest: Option<CapsuleDigest>, hook: Option<&dyn RecordAdmissionHook>, local_root: &RootId,
    seam: Option<(&CapsuleSeamInputs, EntityPurgeState)>,
) -> Result<AuthorizedTransition, AuthzDenied> {
    let verified_author = verified.author;
    let incoming = verified.record;
    if incoming.author_root_id.as_bytes() != verified_author.principal_id().as_bytes() {
        return Err(AuthzDenied::AuthorMismatch {
            verified_author: RootId::from_raw_bytes(*verified_author.principal_id().as_bytes()),
            record_author: incoming.author_root_id,
        });
    }
    if let Some(er) = existing
        && (verified_author.is_pseudonym() || er.policy.is_proximity_only() || incoming.policy.is_proximity_only())
        && er.author_root_id.as_bytes() != verified_author.principal_id().as_bytes()
    {
        return Err(if incoming.is_tombstone {
            AuthzDenied::UnauthorizedDelete
        } else {
            AuthzDenied::AuthorMismatch {
                verified_author: RootId::from_raw_bytes(*verified_author.principal_id().as_bytes()),
                record_author: er.author_root_id,
            }
        });
    }
    let default_hook = DefaultSingleAuthorAdmission;
    let effective_hook: &dyn RecordAdmissionHook = hook.unwrap_or(&default_hook);
    let hook_accepted = effective_hook.validate_inbound(existing, &incoming, *local_root) == RecordAdmissionDecision::Accept;

    if let Some((s, entity_purged)) = seam {
        if !admit_authenticated_capsule_seam(
            s.sender_blocked_or_revoked,
            s.author_blocked_or_revoked,
            s.sender_root_matches_author,
            entity_purged.is_purged(),
            s.aead_and_preimage_valid,
            hook_accepted,
        ) {
            return Err(if !hook_accepted { classify_hook_denial(existing, &incoming) } else { AuthzDenied::SeamRejected });
        }
    } else if !hook_accepted {
        return Err(classify_hook_denial(existing, &incoming));
    }

    let Some(er) = existing else {
        return Ok(AuthorizedTransition::AdmitNew(AuthorizedRecord { record: incoming }));
    };

    let cur_tb = existing_digest
        .map_or_else(|| record_tiebreak_u64(er), |d| u64::from_le_bytes(d.as_bytes()[..8].try_into().unwrap_or([0; 8])));
    let in_tb = incoming_digest
        .map_or_else(|| record_tiebreak_u64(&incoming), |d| u64::from_le_bytes(d.as_bytes()[..8].try_into().unwrap_or([0; 8])));

    if er.is_tombstone && !incoming.is_tombstone {
        let tombstone_authorized = u8::from(!(er.author_root_id != incoming.author_root_id && hook_accepted));
        if decide_live_vs_tombstone_sovereignty_kernel(true, false, tombstone_authorized) == 1 {
            return Ok(AuthorizedTransition::EvictUnauthorizedTombstoneWithLive(AuthorizedRecord { record: incoming }));
        }
        return Ok(AuthorizedTransition::KeepExisting);
    }

    if incoming.is_tombstone {
        let author_matches = er.author_root_id == incoming.author_root_id;
        let cross = !author_matches && hook_accepted;
        if decide_spacetime_delete_supersede(
            true,
            author_matches,
            cross,
            er.hlc.physical.get(),
            er.hlc.logical.get(),
            0,
            0,
            0,
            incoming.hlc.physical.get(),
            incoming.hlc.logical.get(),
            0,
        ) != 1
        {
            return if !author_matches && !cross {
                Err(AuthzDenied::UnauthorizedDelete)
            } else {
                Ok(AuthorizedTransition::KeepExisting)
            };
        }
        if !er.is_tombstone {
            let tombstone_authorized = u8::from(author_matches || cross);
            if decide_live_vs_tombstone_sovereignty_kernel(false, true, tombstone_authorized) == 1 {
                return Ok(AuthorizedTransition::SupersedeExisting(AuthorizedRecord { record: incoming }));
            }
            return Err(AuthzDenied::UnauthorizedDelete);
        }
    } else if incoming.is_edited
        && decide_spacetime_edit_supersede(
            true,
            true,
            true,
            er.is_tombstone,
            0,
            0,
            er.hlc.physical.get(),
            er.hlc.logical.get(),
            cur_tb,
            incoming.hlc.physical.get(),
            incoming.hlc.logical.get(),
            in_tb,
        ) == 0
    {
        return Ok(AuthorizedTransition::KeepExisting);
    }

    if decide_capsule_lattice_join(
        true,
        er.is_tombstone,
        er.hlc.physical.get(),
        er.hlc.logical.get(),
        cur_tb,
        incoming.is_tombstone,
        incoming.hlc.physical.get(),
        incoming.hlc.logical.get(),
        in_tb,
    ) == CAPSULE_JOIN_ACCEPT_REMOTE
    {
        Ok(AuthorizedTransition::SupersedeExisting(AuthorizedRecord { record: incoming }))
    } else {
        Ok(AuthorizedTransition::KeepExisting)
    }
}

/// Relational evidence collected by either backend engine (`MeshSpacetimeBackend` or
/// `ClientServerSpacetimeBackend`) for unified peer authorization evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerAuthzEvidence {
    pub viewer_root: RootId,
    pub author_root: RootId,
    pub peer_root: RootId,
    pub is_revoked: bool,
    pub is_blocked: bool,
    pub is_friendship_dissolution_capsule: bool,
    pub is_purged: bool,
    pub is_standing_contact: bool,
    pub is_in_close_circle: bool,
    pub is_author_attested_friend: bool,
    pub has_mutual_foaf_bridge: bool,
    pub is_soft_bridge: bool,
    pub is_explicit_ratchet_member: bool,
}

/// Canonical relation flags derived by [`evaluate_peer_authz_relations`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvaluatedPeerRelations {
    pub is_blocked_or_revoked: bool,
    pub is_standing_contact: bool,
    pub is_close_contact: bool,
    pub is_author_attested_contact: bool,
    pub is_foaf_2hop: bool,
    pub is_soft_bridge: bool,
    pub is_explicit_ratchet_member: bool,
}

impl EvaluatedPeerRelations {
    #[must_use]
    pub fn authorize_policy(&self, policy: &ScopePolicy, peer_root: RootId, local_root: RootId, author_root: RootId) -> bool {
        policy.authorize_for_peer(
            peer_root.as_bytes(), local_root.as_bytes(), author_root.as_bytes(), self.is_blocked_or_revoked,
            self.is_standing_contact, self.is_close_contact, self.is_author_attested_contact, self.is_foaf_2hop,
            self.is_soft_bridge, self.is_explicit_ratchet_member,
        )
    }
}

/// Unified peer-authorization outcome shared by `MeshSpacetimeBackend` and `ClientServerSpacetimeBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAuthzDecision { Deny, AllowFriendshipDissolution, EvaluatePolicy(EvaluatedPeerRelations) }

/// Single source of truth for revoked/blocked/friendship-dissolution overrides and
/// canonical peer relation flags across both backend engines.
#[must_use]
pub fn evaluate_peer_authz_relations(ev: &PeerAuthzEvidence) -> PeerAuthzDecision {
    if ev.is_revoked || ev.is_purged { return PeerAuthzDecision::Deny; }
    if ev.is_blocked {
        return if ev.is_friendship_dissolution_capsule { PeerAuthzDecision::AllowFriendshipDissolution } else { PeerAuthzDecision::Deny };
    }
    let is_self_viewer = ev.peer_root == ev.viewer_root;
    let is_standing_contact = is_self_viewer || ev.is_standing_contact;
    PeerAuthzDecision::EvaluatePolicy(EvaluatedPeerRelations {
        is_blocked_or_revoked: false,
        is_standing_contact,
        is_close_contact: is_self_viewer || (is_standing_contact && ev.is_in_close_circle),
        is_author_attested_contact: ev.peer_root == ev.author_root || ev.is_author_attested_friend,
        is_foaf_2hop: is_standing_contact || ev.has_mutual_foaf_bridge,
        is_soft_bridge: ev.is_soft_bridge,
        is_explicit_ratchet_member: ev.is_explicit_ratchet_member,
    })
}

#[cfg(test)]
mod tests {
    use mycelium_data::ScopePolicy;

    use super::*;
    use crate::fabric::types::{
        DeviceId, EntityId, HlcInstant, HlcLogical, HlcPhysicalMs, OpaqueRecordPayload, ParentFold,
        ScopeId,
    };

    fn make_record(
        author: RootId,
        hlc_ms: u64,
        hlc_logical: u32,
        is_tombstone: bool,
        is_edited: bool,
        payload: &[u8],
    ) -> SpacetimeRecord {
        SpacetimeRecord {
            scope_id: ScopeId::from_raw_bytes([0x11; 32]),
            entity_id: EntityId::from_raw_bytes([0x22; 32]),
            parent_fold: ParentFold::zero(),
            hlc: HlcInstant::new(HlcPhysicalMs::new(hlc_ms), HlcLogical::new(hlc_logical)),
            is_tombstone,
            is_edited,
            author_root_id: author,
            sender_device_id: DeviceId::from_raw_bytes(*author.as_bytes()),
            policy: ScopePolicy::AuthorContacts1Hop,
            payload: OpaqueRecordPayload::from_slice(payload),
        }
    }

    struct DualAuthorityTestHook {
        owner: RootId,
    }

    impl RecordAdmissionHook for DualAuthorityTestHook {
        fn validate_inbound(
            &self,
            existing: Option<&SpacetimeRecord>,
            incoming: &SpacetimeRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            match existing {
                None => RecordAdmissionDecision::Accept,
                Some(cur) if incoming.is_tombstone && !cur.is_tombstone => {
                    if incoming.author_root_id == cur.author_root_id
                        || incoming.author_root_id == self.owner
                    {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
                Some(cur) if cur.is_tombstone && !incoming.is_tombstone => {
                    // Existing tombstone was unauthorized iff its author is neither the
                    // live author nor the dual-authority wall/event owner.
                    if cur.author_root_id == incoming.author_root_id
                        || cur.author_root_id == self.owner
                    {
                        RecordAdmissionDecision::Reject
                    } else {
                        RecordAdmissionDecision::Accept
                    }
                }
                Some(cur) => {
                    if incoming.author_root_id == cur.author_root_id {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
            }
        }
    }

    #[test]
    fn authentication_perimeter_blocks_author_spoofing() {
        let alice = RootId::from_raw_bytes([0xA1; 32]);
        let mallory = RootId::from_raw_bytes([0xB2; 32]);
        let alice_rec = make_record(alice, 1_000, 0, false, false, b"hello");

        // Mismatched local sovereign author is rejected.
        let bad_local = VerifiedAuthor::from_local_sovereign(mallory);
        assert_eq!(
            VerifiedRecord::from_local_sovereign(bad_local, alice_rec.clone()),
            Err(AuthzDenied::AuthorMismatch {
                verified_author: mallory,
                record_author: alice,
            })
        );

        // Remote author cannot masquerade as local sovereign.
        let remote_alice = VerifiedAuthor::from_verified_remote(alice);
        assert!(VerifiedRecord::from_local_sovereign(remote_alice, alice_rec.clone()).is_err());

        // Mismatched remote author is rejected.
        let remote_mallory = VerifiedAuthor::from_verified_remote(mallory);
        assert_eq!(
            VerifiedRecord::from_verified_remote(remote_mallory, alice_rec.clone()),
            Err(AuthzDenied::AuthorMismatch {
                verified_author: mallory,
                record_author: alice,
            })
        );

        // Matching local & remote witnesses succeed.
        let ok_local = VerifiedRecord::from_local_sovereign(
            VerifiedAuthor::from_local_sovereign(alice),
            alice_rec.clone(),
        )
        .unwrap();
        assert_eq!(ok_local.author().root_id(), alice);
        assert!(ok_local.author().is_local_sovereign());

        let ok_remote = VerifiedRecord::from_verified_remote(remote_alice, alice_rec).unwrap();
        assert_eq!(ok_remote.author().root_id(), alice);
        assert!(!ok_remote.author().is_local_sovereign());
    }

    #[test]
    fn authorization_gate_covers_all_four_transitions_and_denials() {
        let alice = RootId::from_raw_bytes([0xA1; 32]);
        let wall_owner = RootId::from_raw_bytes([0xC3; 32]);
        let mallory = RootId::from_raw_bytes([0xEE; 32]);
        let hook = DualAuthorityTestHook { owner: wall_owner };

        // 1. AdmitNew: fresh genesis record.
        let v1 = make_record(alice, 1_000, 0, false, false, b"v1");
        let vr1 = VerifiedRecord::from_local_sovereign(
            VerifiedAuthor::from_local_sovereign(alice),
            v1.clone(),
        )
        .unwrap();
        let t1 = AuthorizationGate::authorize(None, vr1, Some(&hook), &alice).unwrap();
        match t1 {
            AuthorizedTransition::AdmitNew(ar) => assert_eq!(ar.record(), &v1),
            other => panic!("expected AdmitNew, got {other:?}"),
        }

        // 2. SupersedeExisting: newer edit from author.
        let v2_edit = make_record(alice, 1_100, 0, false, true, b"v2");
        let vr2 = VerifiedRecord::from_local_sovereign(
            VerifiedAuthor::from_local_sovereign(alice),
            v2_edit.clone(),
        )
        .unwrap();
        let t2 = AuthorizationGate::authorize(Some(&v1), vr2, Some(&hook), &alice).unwrap();
        match t2 {
            AuthorizedTransition::SupersedeExisting(ar) => assert_eq!(ar.into_record(), v2_edit),
            other => panic!("expected SupersedeExisting, got {other:?}"),
        }

        // 3. KeepExisting: stale/older edit from author does not mutate.
        let v_stale = make_record(alice, 900, 0, false, true, b"stale");
        let vr_stale = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(alice),
            v_stale,
        )
        .unwrap();
        let t_stale =
            AuthorizationGate::authorize(Some(&v2_edit), vr_stale, Some(&hook), &alice).unwrap();
        assert_eq!(t_stale, AuthorizedTransition::KeepExisting);
        assert!(!t_stale.is_mutating());

        // 4. Denial: non-author Mallory cannot delete Alice's live record.
        let mallory_tomb = make_record(mallory, 2_000, 0, true, false, b"");
        let vr_mallory = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(mallory),
            mallory_tomb.clone(),
        )
        .unwrap();
        assert_eq!(
            AuthorizationGate::authorize(Some(&v2_edit), vr_mallory, Some(&hook), &alice),
            Err(AuthzDenied::UnauthorizedDelete)
        );

        // 5. SupersedeExisting: dual-authority wall owner CAN delete Alice's live record.
        let owner_tomb = make_record(wall_owner, 2_100, 0, true, false, b"");
        let vr_owner = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(wall_owner),
            owner_tomb.clone(),
        )
        .unwrap();
        let t_owner =
            AuthorizationGate::authorize(Some(&v2_edit), vr_owner, Some(&hook), &alice).unwrap();
        assert!(matches!(t_owner, AuthorizedTransition::SupersedeExisting(_)));

        // 6. EvictUnauthorizedTombstoneWithLive: out-of-order Mallory tombstone evicted by Alice's live record!
        let vr_alice_live = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(alice),
            v1.clone(),
        )
        .unwrap();
        let t_evict = AuthorizationGate::authorize(
            Some(&mallory_tomb),
            vr_alice_live,
            Some(&hook),
            &alice,
        )
        .unwrap();
        assert!(t_evict.evicts_unauthorized_tombstone());
        match t_evict {
            AuthorizedTransition::EvictUnauthorizedTombstoneWithLive(ar) => {
                assert_eq!(ar.record(), &v1);
            }
            other => panic!("expected EvictUnauthorizedTombstoneWithLive, got {other:?}"),
        }

        // 7. KeepExisting / Denial: authorized tombstone cannot be resurrected by live record.
        let alice_tomb = make_record(alice, 2_200, 0, true, false, b"");
        let vr_resurrect = VerifiedRecord::from_local_sovereign(
            VerifiedAuthor::from_local_sovereign(alice),
            make_record(alice, 3_000, 0, false, true, b"resurrect"),
        )
        .unwrap();
        // With DefaultSingleAuthorAdmission (hook = None), same-author tombstone dominates live -> KeepExisting.
        let t_keep = AuthorizationGate::authorize(
            Some(&alice_tomb),
            vr_resurrect,
            None,
            &alice,
        )
        .unwrap();
        assert_eq!(t_keep, AuthorizedTransition::KeepExisting);

        // 8. Seam denial: purged entity or revoked author is rejected even when hook accepts.
        let vr_purged = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(alice),
            v1.clone(),
        )
        .unwrap();
        assert_eq!(
            AuthorizationGate::authorize_with_seam(
                None,
                None,
                vr_purged,
                CapsuleDigest::from_raw_bytes([0x01; 32]),
                Some(&hook),
                &alice,
                &CapsuleSeamInputs::local_sovereign(),
                EntityPurgeState::Purged,
            ),
            Err(AuthzDenied::SeamRejected)
        );
    }

    #[test]
    fn capability_typestate_blocks_blind_infra_box_from_authoring_or_tombstoning_user_records() {
        let alice = RootId::from_raw_bytes([0xA1; 32]);
        let live_rec = make_record(alice, 1_000, 0, false, false, b"hello");
        let tomb_rec = make_record(alice, 2_000, 0, true, false, b"");
        let mut sys_rec = make_record(alice, 3_000, 0, false, false, b"manifest");
        sys_rec.policy = ScopePolicy::SystemControl;

        // Blind infra box (no CAP_AUTHOR_CONTENT) is rejected locally & remotely for live AND tombstone records.
        let local_box = VerifiedAuthor::from_local_sovereign_with_rights(
            alice,
            CapabilityRights::blind_infra_box(),
        );
        assert_eq!(local_box.leaf_rights(), CapabilityRights::blind_infra_box());
        assert_eq!(
            VerifiedRecord::from_local_sovereign(local_box, live_rec.clone()),
            Err(AuthzDenied::MissingAuthorContentCapability)
        );
        assert_eq!(
            VerifiedRecord::from_local_sovereign(local_box, tomb_rec.clone()),
            Err(AuthzDenied::MissingAuthorContentCapability)
        );
        // SystemControl capsules (manifests/commits/DampCerts) remain allowed.
        assert!(VerifiedRecord::from_local_sovereign(local_box, sys_rec.clone()).is_ok());

        let remote_box = VerifiedAuthor::from_verified_remote_with_rights(
            alice,
            CapabilityRights::blind_infra_box(),
        );
        assert_eq!(
            VerifiedRecord::from_verified_remote(remote_box, live_rec.clone()),
            Err(AuthzDenied::MissingAuthorContentCapability)
        );
        assert_eq!(
            VerifiedRecord::from_verified_remote(remote_box, tomb_rec.clone()),
            Err(AuthzDenied::MissingAuthorContentCapability)
        );
        assert!(VerifiedRecord::from_verified_remote(remote_box, sys_rec).is_ok());

        // Restricted secondary device (has CAP_AUTHOR_CONTENT) IS allowed to author and tombstone.
        let restricted = VerifiedAuthor::from_verified_remote_with_rights(
            alice,
            CapabilityRights::restricted_device(),
        );
        assert!(VerifiedRecord::from_verified_remote(restricted, live_rec).is_ok());
        assert!(VerifiedRecord::from_verified_remote(restricted, tomb_rec).is_ok());
    }

    #[test]
    fn pseudonymous_author_edit_delete_sovereignty_block_and_slash_enforcement() {
        use mycelium_crypto::pseudonym::{
            RLN_DEFAULT_BURST_THRESHOLD, recover_rln_secret_from_shares, seal_local_pseudonym,
        };
        use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
        use mycelium_crypto::composite_sig::{
            mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
        };

        let make_member = |tag: u8| {
            let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[tag; 64]).unwrap();
            let (ed_sk, _) = mldsa87_ed25519_extract_ed25519_keypair(&sk).unwrap();
            let ed_vk = mldsa87_ed25519_extract_ed25519_vk(&vk).unwrap();
            (ed_sk, ed_vk)
        };

        let (alice_sk, alice_vk) = make_member(0x11);
        let (bob_sk, bob_vk) = make_member(0x22);
        let (_, decoy_c) = make_member(0x33);
        let (_, decoy_d) = make_member(0x44);
        let (_, decoy_e) = make_member(0x55);

        let epoch = EpochDay(20_500);
        let window = RlnBurstWindow(100);
        let ring_1 = vec![alice_vk, decoy_c, decoy_d];
        let ring_2 = vec![decoy_e, alice_vk, bob_vk];
        let trusts = vec![
            ProximityConductanceQ16::new(40_000),
            ProximityConductanceQ16::new(25_000),
            ProximityConductanceQ16::new(50_000),
        ];

        let eid = [0x91; 32];
        let digest_v1 = CapsuleDigest::from_raw_bytes(*blake3::hash(b"local-post-v1").as_bytes());
        let seal_v1 = seal_local_pseudonym(
            &alice_sk,
            ring_1.clone(),
            0,
            epoch,
            window,
            RLN_DEFAULT_BURST_THRESHOLD,
            &eid,
            digest_v1.as_bytes(),
        )
        .unwrap();

        let empty_blocked = BTreeSet::new();
        let empty_slashed = BTreeMap::new();
        let author_a1 = VerifiedAuthor::from_verified_pseudonym(
            &seal_v1,
            digest_v1,
            &trusts,
            &empty_blocked,
            &empty_slashed,
        )
        .unwrap();
        assert!(author_a1.is_pseudonym());
        assert_eq!(author_a1.pseudonym_id(), Some(seal_v1.principal_id()));
        assert_eq!(author_a1.principal_id().as_bytes(), seal_v1.principal_id().as_bytes());
        assert_eq!(author_a1.ring_min_trust_q16(), Some(ConductanceQ16::new(25_000)));
        assert_eq!(author_a1.ephem_post_vk(), Some(seal_v1.ephem_post_vk));

        let local_root = RootId::from_raw_bytes([0x01; 32]);
        let alice_pseudo_root = RootId::from_raw_bytes(seal_v1.principal_id().0);
        let mut post_v1 = make_record(alice_pseudo_root, 1_000, 0, false, false, b"local-post-v1");
        post_v1.policy = ScopePolicy::ProximityIsland;

        // 1. Admit genesis Local post
        let vr_v1 = VerifiedRecord::from_verified_pseudonym(author_a1, post_v1.clone()).unwrap();
        let t_new = AuthorizationGate::authorize(None, vr_v1, None, &local_root).unwrap();
        assert!(matches!(t_new, AuthorizedTransition::AdmitNew(_)));

        // 2. Original pseudonymous author can edit & delete using a DIFFERENT decoy ring in the same epoch!
        let digest_v2 = CapsuleDigest::from_raw_bytes(*blake3::hash(b"local-post-v2").as_bytes());
        let seal_v2 = seal_local_pseudonym(
            &alice_sk,
            ring_2.clone(),
            1,
            epoch,
            window,
            RLN_DEFAULT_BURST_THRESHOLD,
            &[0x92; 32],
            digest_v2.as_bytes(),
        )
        .unwrap();
        assert_eq!(seal_v1.principal_id(), seal_v2.principal_id());
        let author_a2 = VerifiedAuthor::from_verified_pseudonym(
            &seal_v2,
            digest_v2,
            &trusts,
            &empty_blocked,
            &empty_slashed,
        )
        .unwrap();
        let mut post_v2 = make_record(alice_pseudo_root, 1_100, 0, false, true, b"local-post-v2");
        post_v2.policy = ScopePolicy::ProximityIsland;
        let vr_v2 = VerifiedRecord::from_verified_pseudonym(author_a2, post_v2.clone()).unwrap();
        let t_edit = AuthorizationGate::authorize(Some(&post_v1), vr_v2, None, &local_root).unwrap();
        assert!(matches!(t_edit, AuthorizedTransition::SupersedeExisting(_)));

        let mut tomb_a = make_record(alice_pseudo_root, 1_200, 0, true, false, b"");
        tomb_a.policy = ScopePolicy::ProximityIsland;
        let vr_tomb_a = VerifiedRecord::from_verified_pseudonym(author_a2, tomb_a).unwrap();
        let t_del = AuthorizationGate::authorize(Some(&post_v2), vr_tomb_a, None, &local_root).unwrap();
        assert!(matches!(t_del, AuthorizedTransition::SupersedeExisting(_)));

        // 3. Different pseudonymous author (Bob) CANNOT edit or delete Alice's Local post (even with permissive hook!)
        let digest_bob = CapsuleDigest::from_raw_bytes(*blake3::hash(b"bob-hijack").as_bytes());
        let seal_bob = seal_local_pseudonym(
            &bob_sk,
            ring_2.clone(),
            2,
            epoch,
            window,
            RLN_DEFAULT_BURST_THRESHOLD,
            &[0x93; 32],
            digest_bob.as_bytes(),
        )
        .unwrap();
        let author_bob = VerifiedAuthor::from_verified_pseudonym(
            &seal_bob,
            digest_bob,
            &trusts,
            &empty_blocked,
            &empty_slashed,
        )
        .unwrap();
        let bob_pseudo_root = RootId::from_raw_bytes(seal_bob.principal_id().0);
        let permissive_hook = DualAuthorityTestHook { owner: bob_pseudo_root };
        let mut bob_edit = make_record(bob_pseudo_root, 2_000, 0, false, true, b"hijacked");
        bob_edit.policy = ScopePolicy::ProximityIsland;
        let vr_bob_edit = VerifiedRecord::from_verified_pseudonym(author_bob, bob_edit).unwrap();
        assert!(matches!(
            AuthorizationGate::authorize(Some(&post_v1), vr_bob_edit, Some(&permissive_hook), &local_root),
            Err(AuthzDenied::AuthorMismatch { .. })
        ));
        let mut bob_tomb = make_record(bob_pseudo_root, 2_100, 0, true, false, b"");
        bob_tomb.policy = ScopePolicy::ProximityIsland;
        let vr_bob_tomb = VerifiedRecord::from_verified_pseudonym(author_bob, bob_tomb).unwrap();
        assert_eq!(
            AuthorizationGate::authorize(Some(&post_v1), vr_bob_tomb, Some(&permissive_hook), &local_root),
            Err(AuthzDenied::UnauthorizedDelete)
        );

        // 4. Tampered seal fails with InvalidPseudonymSeal
        let mut bad_seal = seal_v1.clone();
        bad_seal.c0[0] ^= 0xFF;
        assert_eq!(
            VerifiedAuthor::from_verified_pseudonym(&bad_seal, digest_v1, &trusts, &empty_blocked, &empty_slashed),
            Err(AuthzDenied::InvalidPseudonymSeal)
        );

        // 5. 1-tap PseudonymPrincipalId block rejects across DIFFERENT decoy rings!
        let mut blocked = BTreeSet::new();
        blocked.insert(seal_v1.principal_id());
        assert_eq!(
            VerifiedAuthor::from_verified_pseudonym(&seal_v2, digest_v2, &trusts, &blocked, &empty_slashed),
            Err(AuthzDenied::PseudonymSlashedOrBlocked)
        );

        // 6. RLN K+1 flood slash rejects subsequent posts in that burst window!
        let mut shares = Vec::new();
        for idx in 0u8..=(RLN_DEFAULT_BURST_THRESHOLD) {
            let s = seal_local_pseudonym(
                &alice_sk,
                ring_1.clone(),
                0,
                epoch,
                window,
                RLN_DEFAULT_BURST_THRESHOLD,
                &[0xA0 + idx; 32],
                &[0xB0 + idx; 32],
            )
            .unwrap();
            shares.push(s.rln_share);
        }
        let slash = recover_rln_secret_from_shares(&shares, seal_v1.key_image).unwrap().unwrap();
        let mut slashed = BTreeMap::new();
        slashed.insert((KeyImage32::from_raw_bytes(slash.key_image), slash.burst_window), slash);
        assert_eq!(
            VerifiedAuthor::from_verified_pseudonym(&seal_v2, digest_v2, &trusts, &empty_blocked, &slashed),
            Err(AuthzDenied::PseudonymSlashedOrBlocked)
        );
    }

    #[test]
    fn authorization_gate_seam_matrix_evicts_unauthorized_tombstone_blocks_purged_and_enforces_leaf_capabilities() {
        use mycelium_caps::{CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_READ_DECRYPT};
        use crate::fabric::types::CapabilityRights;

        let alice = RootId::from_raw_bytes([0xA1; 32]);
        let wall_owner = RootId::from_raw_bytes([0xB2; 32]);
        let intruder = RootId::from_raw_bytes([0xC3; 32]);
        let hook = DualAuthorityTestHook { owner: wall_owner };

        // 1. Companion limb lacking `CAP_AUTHOR_CONTENT` is rejected at `VerifiedRecord` construction
        //    for user content policies, while `ScopePolicy::SystemControl` remains admissible!
        let read_only_rights = CapabilityRights::from_bits(CAP_READ_DECRYPT | CAP_BLIND_CUSTODY);
        assert_eq!(read_only_rights.bits() & CAP_AUTHOR_CONTENT, 0);
        let ro_author = VerifiedAuthor::from_local_sovereign_with_rights(alice, read_only_rights);
        let user_post = make_record(alice, 1_000, 0, false, false, b"companion-unauthorized-post");
        assert_eq!(
            VerifiedRecord::from_local_sovereign(ro_author, user_post.clone()),
            Err(AuthzDenied::MissingAuthorContentCapability)
        );
        let mut sys_rec = user_post.clone();
        sys_rec.policy = ScopePolicy::SystemControl;
        assert!(VerifiedRecord::from_local_sovereign(ro_author, sys_rec).is_ok());

        // 2. Exhaustive `CapsuleSeamInputs` x `EntityPurgeState` fail-closed matrix:
        //    If ANY of `sender_blocked_or_revoked`, `author_blocked_or_revoked`, `!sender_root_matches_author`,
        //    `!aead_and_preimage_valid`, or `EntityPurgeState::Purged` triggers, `authorize_with_seam` MUST deny!
        let full_author = VerifiedAuthor::from_verified_remote(alice);
        let d_in = CapsuleDigest::from_raw_bytes([0x44; 32]);
        let vr_valid = VerifiedRecord::from_verified_remote(full_author, user_post.clone()).unwrap();

        let bad_seams = [
            CapsuleSeamInputs {
                sender_blocked_or_revoked: true,
                ..CapsuleSeamInputs::local_sovereign()
            },
            CapsuleSeamInputs {
                author_blocked_or_revoked: true,
                ..CapsuleSeamInputs::local_sovereign()
            },
            CapsuleSeamInputs {
                sender_root_matches_author: false,
                ..CapsuleSeamInputs::local_sovereign()
            },
            CapsuleSeamInputs {
                aead_and_preimage_valid: false,
                ..CapsuleSeamInputs::local_sovereign()
            },
        ];
        for bad in &bad_seams {
            assert_eq!(
                AuthorizationGate::authorize_with_seam(
                    None,
                    None,
                    vr_valid.clone(),
                    d_in,
                    Some(&hook),
                    &wall_owner,
                    bad,
                    EntityPurgeState::Active,
                ),
                Err(AuthzDenied::SeamRejected)
            );
        }
        assert_eq!(
            AuthorizationGate::authorize_with_seam(
                None,
                None,
                vr_valid.clone(),
                d_in,
                Some(&hook),
                &wall_owner,
                &CapsuleSeamInputs::local_sovereign(),
                EntityPurgeState::Purged,
            ),
            Err(AuthzDenied::SeamRejected),
            "locally purged entity must fail closed at AuthorizationGate::authorize_with_seam"
        );

        // 3. `EvictUnauthorizedTombstoneWithLive`: if an unauthorized intruder tombstone sits in storage
        //    (e.g. from legacy/corrupt state) and the authentic author's live record arrives (even at an OLDER HLC!),
        //    `decide_live_vs_tombstone_sovereignty_kernel` evicts the unauthorized tombstone!
        let unauth_tomb = make_record(intruder, 9_999, 5, true, false, b"");
        let auth_live_older = make_record(alice, 1_000, 0, false, false, b"authentic-live-post");
        let vr_live = VerifiedRecord::from_verified_remote(full_author, auth_live_older.clone()).unwrap();
        let evict_tx = AuthorizationGate::authorize_with_seam(
            Some(&unauth_tomb),
            Some(CapsuleDigest::from_raw_bytes([0x11; 32])),
            vr_live.clone(),
            d_in,
            Some(&hook),
            &wall_owner,
            &CapsuleSeamInputs::local_sovereign(),
            EntityPurgeState::Active,
        )
        .expect("authentic live record must evict unauthorized tombstone");
        assert!(evict_tx.is_mutating());
        assert!(evict_tx.evicts_unauthorized_tombstone());
        assert_eq!(evict_tx.into_authorized_record().unwrap().into_record(), auth_live_older);

        // Conversely, an AUTHORIZED tombstone (authored by `alice` OR dual-authority `wall_owner`)
        // dominates any live record (even a newer live edit at HLC 50,000 -> `KeepExisting` /hook reject)!
        for tomb_author in [alice, wall_owner] {
            let auth_tomb = make_record(tomb_author, 2_000, 0, true, false, b"");
            let late_live = make_record(alice, 50_000, 0, false, true, b"late-edit-after-delete");
            let vr_late = VerifiedRecord::from_verified_remote(full_author, late_live).unwrap();
            let res = AuthorizationGate::authorize_with_seam(
                Some(&auth_tomb),
                Some(CapsuleDigest::from_raw_bytes([0x22; 32])),
                vr_late,
                CapsuleDigest::from_raw_bytes([0x33; 32]),
                Some(&hook),
                &wall_owner,
                &CapsuleSeamInputs::local_sovereign(),
                EntityPurgeState::Active,
            );
            assert!(
                matches!(res, Ok(AuthorizedTransition::KeepExisting) | Err(AuthzDenied::AdmissionHookRejected)),
                "authorized tombstone by {tomb_author:?} must never be resurrected by a live edit: {res:?}"
            );
        }

        // 4. Deterministic digest tie-breaking on simultaneous equal-HLC edits (`hlc = (1_500, 0)`):
        //    Commutativity holds (`join(A, B)` and `join(B, A)` converge to the exact same winning digest).
        let edit_lo = make_record(alice, 1_500, 0, false, true, b"concurrent-edit-lo");
        let edit_hi = make_record(alice, 1_500, 0, false, true, b"concurrent-edit-hi");
        let d_lo = CapsuleDigest::from_raw_bytes([0x10; 32]);
        let d_hi = CapsuleDigest::from_raw_bytes([0xF0; 32]);
        let vr_lo = VerifiedRecord::from_verified_remote(full_author, edit_lo.clone()).unwrap();
        let vr_hi = VerifiedRecord::from_verified_remote(full_author, edit_hi.clone()).unwrap();

        let lo_then_hi = AuthorizationGate::authorize_with_seam(
            Some(&edit_lo),
            Some(d_lo),
            vr_hi,
            d_hi,
            None,
            &alice,
            &CapsuleSeamInputs::local_sovereign(),
            EntityPurgeState::Active,
        )
        .unwrap();
        let hi_then_lo = AuthorizationGate::authorize_with_seam(
            Some(&edit_hi),
            Some(d_hi),
            vr_lo,
            d_lo,
            None,
            &alice,
            &CapsuleSeamInputs::local_sovereign(),
            EntityPurgeState::Active,
        )
        .unwrap();
        assert_ne!(
            lo_then_hi.is_mutating(),
            hi_then_lo.is_mutating(),
            "strict digest tie-break on equal HLC must pick a unique commutative winner"
        );
    }

    #[test]
    fn evaluate_peer_authz_relations_enforces_revocation_block_dissolution_override_and_policy_visibility() {
        let viewer = RootId::from_raw_bytes([0x01; 32]);
        let author = RootId::from_raw_bytes([0x02; 32]);
        let peer = RootId::from_raw_bytes([0x03; 32]);

        let base = PeerAuthzEvidence {
            viewer_root: viewer,
            author_root: author,
            peer_root: peer,
            is_revoked: false,
            is_blocked: false,
            is_friendship_dissolution_capsule: false,
            is_purged: false,
            is_standing_contact: true,
            is_in_close_circle: true,
            is_author_attested_friend: true,
            has_mutual_foaf_bridge: false,
            is_soft_bridge: false,
            is_explicit_ratchet_member: false,
        };

        // 1. Revoked or purged evidence ALWAYS denies, even for friendship dissolution capsules!
        assert_eq!(
            evaluate_peer_authz_relations(&PeerAuthzEvidence {
                is_revoked: true,
                is_friendship_dissolution_capsule: true,
                ..base
            }),
            PeerAuthzDecision::Deny
        );
        assert_eq!(
            evaluate_peer_authz_relations(&PeerAuthzEvidence {
                is_purged: true,
                is_friendship_dissolution_capsule: true,
                ..base
            }),
            PeerAuthzDecision::Deny
        );

        // 2. Blocked peer denies normal records, but permits bilateral `AllowFriendshipDissolution`
        //    so clean symmetric unfriending converges before severing!
        assert_eq!(
            evaluate_peer_authz_relations(&PeerAuthzEvidence {
                is_blocked: true,
                is_friendship_dissolution_capsule: false,
                ..base
            }),
            PeerAuthzDecision::Deny
        );
        assert_eq!(
            evaluate_peer_authz_relations(&PeerAuthzEvidence {
                is_blocked: true,
                is_friendship_dissolution_capsule: true,
                ..base
            }),
            PeerAuthzDecision::AllowFriendshipDissolution
        );

        // 3. Standing close contact vs 2-hop FOAF vs soft-bridge policy evaluation.
        let PeerAuthzDecision::EvaluatePolicy(rel_close) = evaluate_peer_authz_relations(&base) else {
            panic!("expected EvaluatePolicy");
        };
        assert!(rel_close.is_standing_contact && rel_close.is_close_contact && rel_close.is_foaf_2hop);
        assert!(rel_close.authorize_policy(&ScopePolicy::CloseContacts, peer, viewer, viewer));
        assert!(rel_close.authorize_policy(&ScopePolicy::AuthorContacts1Hop, peer, viewer, author));
        assert!(!rel_close.authorize_policy(&ScopePolicy::SelfOnly, peer, viewer, viewer));

        let PeerAuthzDecision::EvaluatePolicy(rel_foaf_only) = evaluate_peer_authz_relations(&PeerAuthzEvidence {
            is_standing_contact: false,
            is_in_close_circle: true, // close flag without standing contact must NOT grant close_contact!
            is_author_attested_friend: false,
            has_mutual_foaf_bridge: true,
            is_soft_bridge: true,
            ..base
        }) else {
            panic!("expected EvaluatePolicy for FOAF");
        };
        assert!(!rel_foaf_only.is_standing_contact);
        assert!(!rel_foaf_only.is_close_contact);
        assert!(rel_foaf_only.is_foaf_2hop);
        assert!(rel_foaf_only.is_soft_bridge);
        assert!(!rel_foaf_only.authorize_policy(&ScopePolicy::CloseContacts, peer, viewer, viewer));
        assert!(rel_foaf_only.authorize_policy(&ScopePolicy::Contacts2HopFoaf, peer, viewer, author));
        assert!(rel_foaf_only.authorize_policy(&ScopePolicy::ContactsOrSoftBridge, peer, viewer, viewer));
    }
}
