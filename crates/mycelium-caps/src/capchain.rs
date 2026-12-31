// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delegated Capability DAG (`CapGrant`, `CapRevoke`, `RekeyTrigger`, `CapControlLog`).

use std::collections::{BTreeMap, BTreeSet};

use mycelium_crypto::substrate_for_suite;
use mycelium_vault::Zone1Db;
use serde::{Deserialize, Serialize};

use crate::error::CapsError;
use crate::verified_frontier_caps::{
    CAP_ATTENUATE_MISSING_RESHARE, CAP_ATTENUATE_OK, CAP_ATTENUATE_PRIVILEGE_ESCALATION,
    VerifiedScopeEpochSemilattice, admit_bounded_table_insert, attenuate_rights_decision,
    audience_ring_byte_valid, authorize_horizon_compaction_kernel, cap_delegated_step_bounds_ok,
    cap_grant_is_live,
};
pub use crate::verified_frontier_caps::{
    CAP_ADMIN_ROTATE, CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN, CAP_DELEGATE,
    CAP_PRESET_BLIND_INFRA_BOX, CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE,
    CAP_READ_DECRYPT, CAP_RELAY_TRANSIT, CAP_SOCIAL_PLAINTEXT_MASK, MAX_CAP_GRANTS,
    MAX_CAP_RECORDS, MAX_CAP_REKEY_TRIGGERS, MAX_CAP_TOMBSTONES, POSTURE_DEDICATED_HSM,
    POSTURE_HARDWARE_TEE, POSTURE_UNATTESTED_SOFTWARE, RIGHT_COMMENT, RIGHT_READ, RIGHT_RESHARE,
    RIGHT_ROTATE, RIGHT_WRITE,
};

/// 32-byte permanent resource identifier.
pub type ResourceId = [u8; 32];
/// 32-byte BLAKE3 hash of a canonical [`CapGrant`].
pub type GrantHash = [u8; 32];
/// 32-byte unified cryptographic principal identifier (`BLAKE3(suite_vk)`).
pub type PrincipalId = [u8; 32];
/// 32-byte sovereign peer root identity (`UserRootId`), aliased into [`PrincipalId`].
pub type PeerRootId = PrincipalId;

/// Four cryptographic Audience Rings for social feed and scope visibility.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AudienceRing {
    RingSelf,
    RingFriends,
    RingFoaf,
    RingCircle(u8),
}

impl AudienceRing {
    /// Parse a wire ring identifier byte.
    pub const fn from_byte(b: u8) -> Result<Self, CapsError> {
        if !audience_ring_byte_valid(b) {
            return Err(CapsError::InvalidAudienceRing(b));
        }
        match b {
            0x00 => Ok(Self::RingSelf),
            0x01 => Ok(Self::RingFriends),
            0x02 => Ok(Self::RingFoaf),
            _ => Ok(Self::RingCircle(b)),
        }
    }

    /// Encode this audience ring to its canonical wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::RingSelf => 0x00,
            Self::RingFriends => 0x01,
            Self::RingFoaf => 0x02,
            Self::RingCircle(id) => id,
        }
    }
}

/// Hardware attestation posture tier carried by leaf principals in the Unified Principal Arena.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum HardwarePostureTier {
    /// Unattested software key storage (clamped below trusted floor on Plane 2).
    UnattestedSoftware = 0,
    /// Hardware-backed Trusted Execution Environment (TEE).
    HardwareTee = 1,
    /// Dedicated HSM / StrongBox / Secure Enclave / discrete TPM2.
    DedicatedHsm = 2,
}

impl HardwarePostureTier {
    /// Return the canonical `u8` posture discriminant (`0`, `1`, or `2`).
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a `u8` posture discriminant, clamping any value `>= 2` to [`Self::DedicatedHsm`].
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            POSTURE_UNATTESTED_SOFTWARE => Self::UnattestedSoftware,
            POSTURE_HARDWARE_TEE => Self::HardwareTee,
            _ => Self::DedicatedHsm,
        }
    }

    /// Return `true` iff this principal is backed by hardware attestation (TEE or dedicated HSM).
    #[inline]
    #[must_use]
    pub const fn is_hardware_attested(self) -> bool {
        !matches!(self, Self::UnattestedSoftware)
    }
}

/// Domain separation prefix for [`derive_resource_id`].
pub const RESOURCE_ID_DOMAIN: &[u8] = b"mycelium-v1-resource";

/// Application signing context for [`CapGrant`] composite signatures.
pub const CAP_GRANT_APP_CTX: &[u8] = b"mycelium-v1-cap-grant";
/// Application signing context for [`CapRevoke`] composite signatures.
pub const CAP_REVOKE_APP_CTX: &[u8] = b"mycelium-v1-cap-revoke";
/// Application signing context for [`RekeyTrigger`] composite signatures.
pub const REKEY_TRIGGER_APP_CTX: &[u8] = b"mycelium-v1-rekey-trigger";

/// Derive a permanent 32-byte [`ResourceId`]:
#[must_use]
pub fn derive_resource_id(
    creator_root_id: &PeerRootId,
    genesis_nonce_32b: &[u8; 32],
) -> ResourceId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RESOURCE_ID_DOMAIN);
    hasher.update(creator_root_id);
    hasher.update(genesis_nonce_32b);
    *hasher.finalize().as_bytes()
}

/// Enforce strict monotonic right attenuation from `parent_rights` to `requested_rights`.
pub const fn attenuate_rights(parent_rights: u16, requested_rights: u16) -> Result<u16, CapsError> {
    match attenuate_rights_decision(parent_rights, requested_rights) {
        CAP_ATTENUATE_OK => Ok(requested_rights),
        CAP_ATTENUATE_MISSING_RESHARE => Err(CapsError::MissingReshareRight),
        CAP_ATTENUATE_PRIVILEGE_ESCALATION => {
            Err(CapsError::PrivilegeEscalation { parent_rights, child_rights: requested_rights })
        }
        _ => Err(CapsError::PrivilegeEscalation { parent_rights, child_rights: requested_rights }),
    }
}

pub(crate) fn cbor_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, CapsError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| CapsError::CborEncode(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn cbor_decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, CapsError> {
    ciborium::de::from_reader(bytes).map_err(|e| CapsError::CborDecode(e.to_string()))
}

/// Lookup callback returning `(suite_id, composite_vk)` for a given [`PeerRootId`].
pub type KeyLookupFn<'a> = dyn Fn(&PeerRootId) -> Option<(u8, Vec<u8>)> + 'a;

/// Delegated capability grant signed by `issuer_id` using an IETF LAMPS composite signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapGrant {
    pub resource_id: ResourceId,
    pub parent_grant_hash: GrantHash,
    pub issuer_id: PeerRootId,
    pub grantee_id: PeerRootId,
    pub rights: u16,
    pub depth: u8,
    pub max_depth: u8,
    pub created_epoch: u64,
    pub expires_unix_s: u64,
    pub suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub composite_sig: Vec<u8>,
}

#[derive(Serialize)]
struct CapGrantSignPayload<'a> {
    resource_id: &'a ResourceId,
    parent_grant_hash: &'a GrantHash,
    issuer_id: &'a PeerRootId,
    grantee_id: &'a PeerRootId,
    rights: u16,
    depth: u8,
    max_depth: u8,
    created_epoch: u64,
    expires_unix_s: u64,
    suite_id: u8,
}

impl CapGrant {
    /// Encode the unsigned canonical CBOR payload covered by `composite_sig`.
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, CapsError> {
        let payload = CapGrantSignPayload { resource_id: &self.resource_id,
            parent_grant_hash: &self.parent_grant_hash, issuer_id: &self.issuer_id,
            grantee_id: &self.grantee_id, rights: self.rights, depth: self.depth, max_depth: self.max_depth,
            created_epoch: self.created_epoch, expires_unix_s: self.expires_unix_s, suite_id: self.suite_id, };
        cbor_encode(&payload)
    }
    /// Compute the deterministic 32-byte [`GrantHash`] (`BLAKE3(canonical_cbor(self))`).
    pub fn grant_hash(&self) -> Result<GrantHash, CapsError> {
        let encoded = cbor_encode(self)?;
        Ok(*blake3::hash(&encoded).as_bytes())
    }
    /// Issue and sign a creator root grant (`depth == 0`, `parent_grant_hash == [0u8; 32]`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_root(resource_id: ResourceId, creator_root_id: PeerRootId, grantee_id: PeerRootId, rights: u16,
        max_depth: u8, created_epoch: u64, expires_unix_s: u64, suite_id: u8,
        creator_sk: &[u8]) -> Result<Self, CapsError> {
        let mut grant = Self {
            resource_id,
            parent_grant_hash: [0u8; 32],
            issuer_id: creator_root_id,
            grantee_id,
            rights,
            depth: 0,
            max_depth,
            created_epoch,
            expires_unix_s,
            suite_id,
            composite_sig: Vec::new(),
        };
        let sign_bytes = grant.canonical_sign_bytes()?;
        let sub = substrate_for_suite(suite_id)?;
        grant.composite_sig = sub.sig_sign(creator_sk, &sign_bytes, CAP_GRANT_APP_CTX)?;
        Ok(grant)
    }
    /// Delegate an attenuated child grant from `self` (`issuer_id = self.grantee_id`).
    #[allow(clippy::too_many_arguments)]
    pub fn delegate(&self, grantee_id: PeerRootId, requested_rights: u16, requested_max_depth: u8,
        created_epoch: u64, expires_unix_s: u64, now_unix_s: u64, issuer_suite_id: u8,
        issuer_sk: &[u8]) -> Result<Self, CapsError> {
        if !cap_grant_is_live(self.expires_unix_s, now_unix_s) {
            return Err(CapsError::GrantExpired { expires_unix_s: self.expires_unix_s, now_unix_s });
        }
        if !cap_grant_is_live(expires_unix_s, now_unix_s) {
            return Err(CapsError::GrantExpired { expires_unix_s, now_unix_s });
        }
        let rights = attenuate_rights(self.rights, requested_rights)?;
        let next_depth = self.depth.checked_add(1).ok_or(CapsError::MaxDepthExceeded {
            depth: u8::MAX,
            max_depth: self.max_depth,
        })?;
        if !cap_delegated_step_bounds_ok(self.depth, self.max_depth, next_depth, requested_max_depth) {
            if next_depth > self.max_depth {
                return Err(CapsError::MaxDepthExceeded { depth: next_depth, max_depth: self.max_depth });
            }
            return Err(CapsError::MaxDepthExceeded { depth: requested_max_depth, max_depth: self.max_depth });
        }
        let parent_hash = self.grant_hash()?;
        let mut child = Self {
            resource_id: self.resource_id,
            parent_grant_hash: parent_hash,
            issuer_id: self.grantee_id,
            grantee_id,
            rights,
            depth: next_depth,
            max_depth: requested_max_depth,
            created_epoch,
            expires_unix_s,
            suite_id: issuer_suite_id,
            composite_sig: Vec::new(),
        };
        let sign_bytes = child.canonical_sign_bytes()?;
        let sub = substrate_for_suite(issuer_suite_id)?;
        child.composite_sig = sub.sig_sign(issuer_sk, &sign_bytes, CAP_GRANT_APP_CTX)?;
        Ok(child)
    }
    /// Verify the composite signature of this grant against `issuer_vk`.
    pub fn verify_signature(&self, issuer_vk: &[u8]) -> Result<(), CapsError> {
        let sign_bytes = self.canonical_sign_bytes()?;
        let sub = substrate_for_suite(self.suite_id)?;
        if sub.sig_verify(issuer_vk, &sign_bytes, &self.composite_sig, CAP_GRANT_APP_CTX) {
            Ok(())
        } else { Err(CapsError::InvalidSignature("CapGrant")) }
    }
}

/// Tombstone revoking a target [`CapGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapRevoke {
    pub resource_id: ResourceId,
    pub target_grant_hash: GrantHash,
    pub revoker_id: PeerRootId,
    pub revoked_at_epoch: u64,
    pub revoked_unix_s: u64,
    pub reason: String,
    pub suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub composite_sig: Vec<u8>,
}

#[derive(Serialize)]
struct CapRevokeSignPayload<'a> {
    resource_id: &'a ResourceId,
    target_grant_hash: &'a GrantHash,
    revoker_id: &'a PeerRootId,
    revoked_at_epoch: u64,
    revoked_unix_s: u64,
    reason: &'a str,
    suite_id: u8,
}

impl CapRevoke {
    /// Encode the unsigned canonical CBOR payload covered by `composite_sig`.
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, CapsError> {
        let payload = CapRevokeSignPayload { resource_id: &self.resource_id,
            target_grant_hash: &self.target_grant_hash, revoker_id: &self.revoker_id,
            revoked_at_epoch: self.revoked_at_epoch, revoked_unix_s: self.revoked_unix_s, reason: &self.reason,
            suite_id: self.suite_id, };
        cbor_encode(&payload)
    }
    /// Issue and sign a [`CapRevoke`] record.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(resource_id: ResourceId, target_grant_hash: GrantHash, revoker_id: PeerRootId,
        revoked_at_epoch: u64, revoked_unix_s: u64, reason: impl Into<String>, suite_id: u8,
        revoker_sk: &[u8]) -> Result<Self, CapsError> {
        let mut rev = Self {
            resource_id,
            target_grant_hash,
            revoker_id,
            revoked_at_epoch,
            revoked_unix_s,
            reason: reason.into(), suite_id, composite_sig: Vec::new(),
        };
        let sign_bytes = rev.canonical_sign_bytes()?;
        let sub = substrate_for_suite(suite_id)?;
        rev.composite_sig = sub.sig_sign(revoker_sk, &sign_bytes, CAP_REVOKE_APP_CTX)?;
        Ok(rev)
    }
    /// Verify the composite signature against `revoker_vk`.
    pub fn verify_signature(&self, revoker_vk: &[u8]) -> Result<(), CapsError> {
        let sign_bytes = self.canonical_sign_bytes()?;
        let sub = substrate_for_suite(self.suite_id)?;
        if sub.sig_verify(revoker_vk, &sign_bytes, &self.composite_sig, CAP_REVOKE_APP_CTX) {
            Ok(())
        } else { Err(CapsError::InvalidSignature("CapRevoke")) }
    }
}

/// Signed request emitted when a `READ | RESHARE` delegator (without `WRITE` or
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyTrigger {
    pub resource_id: ResourceId,
    pub requester_id: PeerRootId,
    pub severed_grant_hash: GrantHash,
    pub current_epoch: u64,
    pub requested_next_epoch: u64,
    pub issued_unix_s: u64,
    pub suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub composite_sig: Vec<u8>,
}

#[derive(Serialize)]
struct RekeyTriggerSignPayload<'a> {
    resource_id: &'a ResourceId,
    requester_id: &'a PeerRootId,
    severed_grant_hash: &'a GrantHash,
    current_epoch: u64,
    requested_next_epoch: u64,
    issued_unix_s: u64,
    suite_id: u8,
}

impl RekeyTrigger {
    /// Encode the unsigned canonical CBOR payload covered by `composite_sig`.
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, CapsError> {
        let payload = RekeyTriggerSignPayload { resource_id: &self.resource_id,
            requester_id: &self.requester_id, severed_grant_hash: &self.severed_grant_hash,
            current_epoch: self.current_epoch, requested_next_epoch: self.requested_next_epoch,
            issued_unix_s: self.issued_unix_s, suite_id: self.suite_id, };
        cbor_encode(&payload)
    }
    /// Issue and sign a [`RekeyTrigger`] for `current_epoch -> current_epoch + 1`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(resource_id: ResourceId, requester_id: PeerRootId, severed_grant_hash: GrantHash,
        current_epoch: u64, issued_unix_s: u64, suite_id: u8, requester_sk: &[u8]) -> Result<Self, CapsError> {
        let mut trig = Self {
            resource_id,
            requester_id,
            severed_grant_hash,
            current_epoch,
            requested_next_epoch: current_epoch.saturating_add(1),
            issued_unix_s,
            suite_id,
            composite_sig: Vec::new(),
        };
        let sign_bytes = trig.canonical_sign_bytes()?;
        let sub = substrate_for_suite(suite_id)?;
        trig.composite_sig = sub.sig_sign(requester_sk, &sign_bytes, REKEY_TRIGGER_APP_CTX)?;
        Ok(trig)
    }
    /// Verify the composite signature against `requester_vk`.
    pub fn verify_signature(&self, requester_vk: &[u8]) -> Result<(), CapsError> {
        let sign_bytes = self.canonical_sign_bytes()?;
        let sub = substrate_for_suite(self.suite_id)?;
        if sub.sig_verify(requester_vk, &sign_bytes, &self.composite_sig, REKEY_TRIGGER_APP_CTX) {
            Ok(())
        } else { Err(CapsError::InvalidSignature("RekeyTrigger")) }
    }
}

/// Record stored inside [`CapControlLog`] and Zone 1 `cap_control_log` table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapControlRecord {
    Grant(CapGrant),
    Revoke(CapRevoke),
    Rekey(RekeyTrigger),
}

/// Self-contained ordered capability delegation chain from root (`depth == 0`) to presenter (`depth == k`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapChainProof {
    pub resource_id: ResourceId,
    pub creator_root_id: PeerRootId,
    pub grants: Vec<CapGrant>,
}

impl CapChainProof {
    /// Construct a [`CapChainProof`] from an ordered grant list.
    #[must_use]
    pub fn new(resource_id: ResourceId, creator_root_id: PeerRootId, grants: Vec<CapGrant>) -> Self {
        Self { resource_id, creator_root_id, grants }
    }
    /// Return the leaf grant hash (`BLAKE3(G_k)`), or error if the chain is empty.
    pub fn leaf_grant_hash(&self) -> Result<GrantHash, CapsError> {
        let leaf = self.grants.last().ok_or(CapsError::EmptyChain)?;
        leaf.grant_hash()
    }
    /// Return the presenter (`G_k.grantee_id`), or error if empty.
    pub fn presenter_id(&self) -> Result<PeerRootId, CapsError> {
        let leaf = self.grants.last().ok_or(CapsError::EmptyChain)?;
        Ok(leaf.grantee_id)
    }
    /// Verify this chain against a [`CapControlLog`], checking signatures, strict monotonic
    pub fn verify_against_log(&self, log: &CapControlLog, key_lookup: &KeyLookupFn<'_>,
        now_unix_s: u64) -> Result<u16, CapsError> {
        if self.resource_id != *log.resource_id() || self.creator_root_id != *log.creator_root_id() {
            return Err(CapsError::ResourceMismatch);
        }
        self.verify_with_tombstones(key_lookup, &log.tombstones, now_unix_s)
    }
    /// Verify this chain against an explicit set of tombstoned [`GrantHash`]es.
    pub fn verify_self_contained(&self, key_lookup: &KeyLookupFn<'_>, revoked_hashes: &BTreeSet<GrantHash>,
        now_unix_s: u64) -> Result<u16, CapsError> {
        if self.grants.is_empty() { return Err(CapsError::EmptyChain); }
        verify_chain_links_internal(&self.resource_id, &self.creator_root_id, &self.grants, key_lookup, |h| {
            revoked_hashes.contains(h)
        }, now_unix_s)
    }
    fn verify_with_tombstones(&self, key_lookup: &KeyLookupFn<'_>, tombstones: &BTreeMap<GrantHash, CapRevoke>,
        now_unix_s: u64) -> Result<u16, CapsError> {
        if self.grants.is_empty() { return Err(CapsError::EmptyChain); }
        verify_chain_links_internal(&self.resource_id, &self.creator_root_id, &self.grants, key_lookup, |h| {
            tombstones.contains_key(h)
        }, now_unix_s)
    }
}

fn verify_grant_signature_via_lookup(grant: &CapGrant, key_lookup: &KeyLookupFn<'_>) -> Result<(), CapsError> {
    let (expected_suite, vk) = key_lookup(&grant.issuer_id).ok_or(CapsError::UnknownSignerKey(grant.issuer_id))?;
    if expected_suite != grant.suite_id {
        return Err(CapsError::InvalidSignature("CapGrant suite mismatch"));
    }
    grant.verify_signature(&vk)
}

fn verify_chain_links_internal<F>(expected_resource: &ResourceId, expected_creator: &PeerRootId,
    grants: &[CapGrant], key_lookup: &KeyLookupFn<'_>, is_revoked: F,
    now_unix_s: u64) -> Result<u16, CapsError>
where
    F: Fn(&GrantHash) -> bool,
{
    let root = &grants[0];
    if root.resource_id != *expected_resource { return Err(CapsError::ResourceMismatch); }
    if root.depth != 0 { return Err(CapsError::InvalidRootGrant("root depth != 0")); }
    if root.parent_grant_hash != [0u8; 32] {
        return Err(CapsError::InvalidRootGrant("root parent_grant_hash != 0"));
    }
    if root.issuer_id != *expected_creator {
        return Err(CapsError::InvalidRootGrant("root issuer_id != creator_root_id"));
    }
    if !cap_grant_is_live(root.expires_unix_s, now_unix_s) {
        return Err(CapsError::GrantExpired { expires_unix_s: root.expires_unix_s, now_unix_s });
    }
    verify_grant_signature_via_lookup(root, key_lookup)?;
    let mut prev_hash = root.grant_hash()?;
    if is_revoked(&prev_hash) {
        return Err(CapsError::GrantRevoked { grant_hash: prev_hash });
    }
    for (idx, child) in grants.iter().enumerate().skip(1) {
        let parent = &grants[idx - 1];
        if child.resource_id != *expected_resource { return Err(CapsError::ResourceMismatch); }
        if child.parent_grant_hash != prev_hash { return Err(CapsError::InvalidParentLink); }
        if child.issuer_id != parent.grantee_id { return Err(CapsError::IssuerMismatch); }
        let expected_depth = parent.depth.checked_add(1).ok_or(CapsError::MaxDepthExceeded {
            depth: u8::MAX,
            max_depth: parent.max_depth,
        })?;
        if !cap_delegated_step_bounds_ok(parent.depth, parent.max_depth, child.depth, child.max_depth) {
            if child.depth != expected_depth {
                return Err(CapsError::InvalidDepth { expected: expected_depth, actual: child.depth });
            }
            if child.depth > parent.max_depth {
                return Err(CapsError::MaxDepthExceeded { depth: child.depth, max_depth: parent.max_depth });
            }
            return Err(CapsError::MaxDepthExceeded { depth: child.max_depth, max_depth: parent.max_depth });
        }
        let _ = attenuate_rights(parent.rights, child.rights)?;
        if !cap_grant_is_live(child.expires_unix_s, now_unix_s) {
            return Err(CapsError::GrantExpired { expires_unix_s: child.expires_unix_s, now_unix_s });
        }
        verify_grant_signature_via_lookup(child, key_lookup)?;
        let child_hash = child.grant_hash()?;
        if is_revoked(&child_hash) {
            return Err(CapsError::GrantRevoked { grant_hash: child_hash });
        }
        prev_hash = child_hash;
    }
    Ok(grants[grants.len() - 1].rights)
}

/// Append-only bounded Capability Control Log for a single resource.
#[derive(Clone, Debug)]
pub struct CapControlLog {
    resource_id: ResourceId,
    creator_root_id: PeerRootId,
    epoch_lattice: VerifiedScopeEpochSemilattice,
    records: Vec<CapControlRecord>,
    grants: BTreeMap<GrantHash, CapGrant>,
    tombstones: BTreeMap<GrantHash, CapRevoke>,
    rekey_triggers: Vec<RekeyTrigger>,
}

impl CapControlLog {
    /// Create an empty [`CapControlLog`] starting at epoch `1`.
    #[must_use]
    pub fn new(resource_id: ResourceId, creator_root_id: PeerRootId) -> Self {
        Self {
            resource_id,
            creator_root_id,
            epoch_lattice: VerifiedScopeEpochSemilattice::new(1, false, 0),
            records: Vec::new(),
            grants: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            rekey_triggers: Vec::new(),
        }
    }
    /// Return the permanent 32-byte [`ResourceId`] governed by this log.
    #[inline]
    #[must_use]
    pub const fn resource_id(&self) -> &ResourceId {
        &self.resource_id
    }
    /// Return the sovereign creator [`PeerRootId`] of this resource.
    #[inline]
    #[must_use]
    pub const fn creator_root_id(&self) -> &PeerRootId {
        &self.creator_root_id
    }
    /// Return the current monotonically advancing capability epoch (`>= 1`).
    #[inline]
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epoch_lattice.epoch_num()
    }
    /// Invariant-preserving monotonic epoch rotation (`e -> e + 1`), compacting satisfied rekey triggers.
    pub fn advance_epoch(&mut self) -> Result<u64, CapsError> {
        let next_epoch =
            self.epoch_lattice
                .advance_sequential_epoch()
                .ok_or(CapsError::CapacityExhausted {
                    collection: "cap_epoch",
                    max: usize::MAX,
                })?;
        self.rekey_triggers
            .retain(|t| t.requested_next_epoch > next_epoch);
        Ok(next_epoch)
    }
    /// BFT `>= 2/3` supermajority horizon compaction: advances epoch monotonically to
    /// `new_horizon_epoch`, evicts expired leaf grants (`expires_unix_s <= now_unix_s` with zero
    /// live child references), compacts satisfied rekey triggers, and rebuilds bounded `records`.
    pub fn compact_horizon(
        &mut self,
        valid_cosigners: usize,
        member_count: usize,
        new_horizon_epoch: u64,
        now_unix_s: u64,
    ) -> Result<usize, CapsError> {
        let prev_epoch = self.current_epoch();
        if new_horizon_epoch <= prev_epoch {
            return Err(CapsError::HorizonEpochNotMonotonic {
                prev_horizon_epoch: prev_epoch,
                new_horizon_epoch,
            });
        }
        if !authorize_horizon_compaction_kernel(
            valid_cosigners,
            member_count,
            new_horizon_epoch,
            prev_epoch,
        ) {
            return Err(CapsError::InsufficientHorizonQuorum {
                valid_cosigners,
                member_count,
            });
        }
        self.epoch_lattice = self.epoch_lattice.join(VerifiedScopeEpochSemilattice::new(
            new_horizon_epoch,
            self.epoch_lattice.has_revocation(),
            self.epoch_lattice.dominant_tag_be(),
        ));
        let before = self.records.len();
        self.rekey_triggers
            .retain(|t| t.requested_next_epoch > new_horizon_epoch);
        loop {
            let referenced_parents: BTreeSet<GrantHash> = self
                .grants
                .values()
                .filter(|g| g.depth > 0)
                .map(|g| g.parent_grant_hash)
                .collect();
            let expired_leaves: Vec<GrantHash> = self
                .grants
                .iter()
                .filter(|(h, g)| {
                    !cap_grant_is_live(g.expires_unix_s, now_unix_s)
                        && !referenced_parents.contains(*h)
                        && !self.tombstones.contains_key(*h)
                })
                .map(|(h, _)| *h)
                .collect();
            if expired_leaves.is_empty() {
                break;
            }
            for h in expired_leaves {
                self.grants.remove(&h);
            }
        }
        let mut compacted = Vec::with_capacity(
            self.grants.len() + self.tombstones.len() + self.rekey_triggers.len(),
        );
        for rec in self.records.drain(..) {
            match rec {
                CapControlRecord::Grant(g) => {
                    if let Ok(h) = g.grant_hash()
                        && self.grants.contains_key(&h)
                    {
                        compacted.push(CapControlRecord::Grant(g));
                    }
                }
                CapControlRecord::Revoke(r) => {
                    if self.tombstones.contains_key(&r.target_grant_hash) {
                        compacted.push(CapControlRecord::Revoke(r));
                    }
                }
                CapControlRecord::Rekey(t) => {
                    if t.requested_next_epoch > new_horizon_epoch {
                        compacted.push(CapControlRecord::Rekey(t));
                    }
                }
            }
        }
        self.records = compacted;
        Ok(before.saturating_sub(self.records.len()))
    }
    /// Return all ordered records appended to this log.
    #[must_use]
    pub fn records(&self) -> &[CapControlRecord] { &self.records }
    /// Return all indexed grants keyed by [`GrantHash`].
    #[must_use]
    pub fn grants(&self) -> &BTreeMap<GrantHash, CapGrant> { &self.grants }
    /// Return all active revocation tombstones keyed by target [`GrantHash`].
    #[must_use]
    pub fn tombstones(&self) -> &BTreeMap<GrantHash, CapRevoke> { &self.tombstones }
    /// Return all recorded [`RekeyTrigger`] requests.
    #[must_use]
    pub fn rekey_triggers(&self) -> &[RekeyTrigger] { &self.rekey_triggers }
    /// Append and validate a [`CapGrant`] (root or delegated).
    pub fn append_grant(&mut self, grant: CapGrant, key_lookup: &KeyLookupFn<'_>,
        now_unix_s: u64) -> Result<GrantHash, CapsError> {
        if grant.resource_id != self.resource_id { return Err(CapsError::ResourceMismatch); }
        let chain = if grant.depth == 0 {
            vec![grant.clone()]
        } else {
            let mut chain = self.build_chain_to_grant(&grant.parent_grant_hash)?;
            chain.push(grant.clone());
            chain
        };
        let _ = verify_chain_links_internal(
            &self.resource_id,
            &self.creator_root_id,
            &chain,
            key_lookup,
            |h| self.tombstones.contains_key(h),
            now_unix_s,
        )?;
        let hash = grant.grant_hash()?;
        let already = self.grants.contains_key(&hash);
        if !admit_bounded_table_insert(already, self.grants.len(), MAX_CAP_GRANTS) {
            return Err(CapsError::CapacityExhausted {
                collection: "cap_grants",
                max: MAX_CAP_GRANTS,
            });
        }
        if !admit_bounded_table_insert(false, self.records.len(), MAX_CAP_RECORDS) {
            return Err(CapsError::CapacityExhausted {
                collection: "cap_records",
                max: MAX_CAP_RECORDS,
            });
        }
        self.grants.insert(hash, grant.clone());
        self.records.push(CapControlRecord::Grant(grant));
        Ok(hash)
    }
    /// Append and validate a [`CapRevoke`].
    pub fn append_revoke(&mut self, revoke: CapRevoke, key_lookup: &KeyLookupFn<'_>) -> Result<(), CapsError> {
        if revoke.resource_id != self.resource_id { return Err(CapsError::ResourceMismatch); }
        let chain = self.build_chain_to_grant(&revoke.target_grant_hash)?;
        let authorized = chain.iter().any(|g| g.issuer_id == revoke.revoker_id);
        if !authorized { return Err(CapsError::UnauthorizedRevoker); }
        let (expected_suite, vk) =
            key_lookup(&revoke.revoker_id).ok_or(CapsError::UnknownSignerKey(revoke.revoker_id))?;
        if expected_suite != revoke.suite_id {
            return Err(CapsError::InvalidSignature("CapRevoke suite mismatch"));
        }
        revoke.verify_signature(&vk)?;
        let already = self.tombstones.contains_key(&revoke.target_grant_hash);
        if !admit_bounded_table_insert(already, self.tombstones.len(), MAX_CAP_TOMBSTONES) {
            return Err(CapsError::CapacityExhausted {
                collection: "cap_tombstones",
                max: MAX_CAP_TOMBSTONES,
            });
        }
        if !admit_bounded_table_insert(false, self.records.len(), MAX_CAP_RECORDS) {
            return Err(CapsError::CapacityExhausted {
                collection: "cap_records",
                max: MAX_CAP_RECORDS,
            });
        }
        self.tombstones.insert(revoke.target_grant_hash, revoke.clone());
        self.records.push(CapControlRecord::Revoke(revoke));
        Ok(())
    }
    /// Append and validate a [`RekeyTrigger`] emitted by a delegator requesting epoch rotation.
    pub fn append_rekey_trigger(&mut self, trigger: RekeyTrigger,
        key_lookup: &KeyLookupFn<'_>) -> Result<(), CapsError> {
        if trigger.resource_id != self.resource_id { return Err(CapsError::ResourceMismatch); }
        let chain = self.build_chain_to_grant(&trigger.severed_grant_hash)?;
        let valid_requester = chain.iter()
            .any(|g| g.issuer_id == trigger.requester_id || g.grantee_id == trigger.requester_id);
        if !valid_requester { return Err(CapsError::UnauthorizedRevoker); }
        let (expected_suite, vk) = key_lookup(&trigger.requester_id)
            .ok_or(CapsError::UnknownSignerKey(trigger.requester_id))?;
        if expected_suite != trigger.suite_id {
            return Err(CapsError::InvalidSignature("RekeyTrigger suite mismatch"));
        }
        trigger.verify_signature(&vk)?;
        if !admit_bounded_table_insert(false, self.rekey_triggers.len(), MAX_CAP_REKEY_TRIGGERS) {
            return Err(CapsError::CapacityExhausted {
                collection: "cap_rekey_triggers",
                max: MAX_CAP_REKEY_TRIGGERS,
            });
        }
        if !admit_bounded_table_insert(false, self.records.len(), MAX_CAP_RECORDS) {
            return Err(CapsError::CapacityExhausted {
                collection: "cap_records",
                max: MAX_CAP_RECORDS,
            });
        }
        self.rekey_triggers.push(trigger.clone());
        self.records.push(CapControlRecord::Rekey(trigger));
        Ok(())
    }
    /// Reconstruct the ordered [`CapChainProof`] from creator root to `leaf_grant_hash`.
    pub fn build_chain_proof(&self, leaf_grant_hash: &GrantHash) -> Result<CapChainProof, CapsError> {
        let grants = self.build_chain_to_grant(leaf_grant_hash)?;
        Ok(CapChainProof::new(self.resource_id, self.creator_root_id, grants))
    }
    /// Return `true` if `grant_hash` or any ancestor link on its chain is tombstoned.
    pub fn is_grant_or_ancestor_revoked(&self, grant_hash: &GrantHash) -> Result<bool, CapsError> {
        let chain = self.build_chain_to_grant(grant_hash)?;
        for g in &chain {
            let h = g.grant_hash()?;
            if self.tombstones.contains_key(&h) { return Ok(true); }
        }
        Ok(false)
    }
    /// Verify a [`CapChainProof`] against this log at `now_unix_s`.
    pub fn verify_chain(&self, proof: &CapChainProof, key_lookup: &KeyLookupFn<'_>,
        now_unix_s: u64) -> Result<u16, CapsError> { proof.verify_against_log(self, key_lookup, now_unix_s) }
    /// Persist all records in this [`CapControlLog`] to Zone 1's `cap_control_log` table.
    pub fn persist_to_zone1(&self, db: &Zone1Db) -> Result<(), CapsError> {
        for (seq, rec) in self.records.iter().enumerate() {
            let encoded = cbor_encode(rec)?;
            db.append_cap_record(&self.resource_id, seq as u64, &encoded)?;
        }
        Ok(())
    }
    /// Reconstruct and validate a [`CapControlLog`] from Zone 1's `cap_control_log` table.
    pub fn load_from_zone1(db: &Zone1Db, resource_id: ResourceId, creator_root_id: PeerRootId,
        key_lookup: &KeyLookupFn<'_>, now_unix_s: u64) -> Result<Self, CapsError> {
        let raw_records = db.list_cap_records(&resource_id)?;
        let mut log = Self::new(resource_id, creator_root_id);
        for (_seq, bytes) in raw_records {
            let rec: CapControlRecord = cbor_decode(&bytes)?;
            match rec {
                CapControlRecord::Grant(g) => {
                    let _ = log.append_grant(g, key_lookup, now_unix_s)?;
                }
                CapControlRecord::Revoke(r) => {
                    log.append_revoke(r, key_lookup)?;
                }
                CapControlRecord::Rekey(t) => {
                    log.append_rekey_trigger(t, key_lookup)?;
                }
            }
        }
        Ok(log)
    }
    fn build_chain_to_grant(&self, target_hash: &GrantHash) -> Result<Vec<CapGrant>, CapsError> {
        let mut rev = Vec::new();
        let mut cur_hash = *target_hash;
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(cur_hash) { return Err(CapsError::InvalidParentLink); }
            let grant = self.grants.get(&cur_hash).ok_or(CapsError::GrantNotFound)?;
            rev.push(grant.clone());
            if grant.depth == 0 { break; }
            cur_hash = grant.parent_grant_hash;
        }
        rev.reverse();
        Ok(rev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verified_frontier_caps::{
        authorize_principal_speaks_for_kernel, principal_holds_author_content,
        principal_holds_blind_infra_cap, principal_holds_read_decrypt_for_scope,
    };

    #[test]
    fn hardware_posture_tier_conversions_and_ordering() {
        assert_eq!(HardwarePostureTier::UnattestedSoftware.as_u8(), POSTURE_UNATTESTED_SOFTWARE);
        assert_eq!(HardwarePostureTier::HardwareTee.as_u8(), POSTURE_HARDWARE_TEE);
        assert_eq!(HardwarePostureTier::DedicatedHsm.as_u8(), POSTURE_DEDICATED_HSM);

        assert_eq!(HardwarePostureTier::from_u8(0), HardwarePostureTier::UnattestedSoftware);
        assert_eq!(HardwarePostureTier::from_u8(1), HardwarePostureTier::HardwareTee);
        assert_eq!(HardwarePostureTier::from_u8(2), HardwarePostureTier::DedicatedHsm);
        assert_eq!(HardwarePostureTier::from_u8(3), HardwarePostureTier::DedicatedHsm);
        assert_eq!(HardwarePostureTier::from_u8(u8::MAX), HardwarePostureTier::DedicatedHsm);

        assert!(!HardwarePostureTier::UnattestedSoftware.is_hardware_attested());
        assert!(HardwarePostureTier::HardwareTee.is_hardware_attested());
        assert!(HardwarePostureTier::DedicatedHsm.is_hardware_attested());

        assert!(HardwarePostureTier::UnattestedSoftware < HardwarePostureTier::HardwareTee);
        assert!(HardwarePostureTier::HardwareTee < HardwarePostureTier::DedicatedHsm);
    }

    #[test]
    fn blind_infra_box_has_zero_plaintext_and_zero_authorship_but_full_infra_rights() {
        assert_eq!(CAP_PRESET_BLIND_INFRA_BOX & CAP_SOCIAL_PLAINTEXT_MASK, 0);
        for posture in [
            POSTURE_UNATTESTED_SOFTWARE,
            POSTURE_HARDWARE_TEE,
            POSTURE_DEDICATED_HSM,
        ] {
            for floor in [
                POSTURE_UNATTESTED_SOFTWARE,
                POSTURE_HARDWARE_TEE,
                POSTURE_DEDICATED_HSM,
            ] {
                assert!(!principal_holds_read_decrypt_for_scope(
                    true,
                    false,
                    CAP_PRESET_BLIND_INFRA_BOX,
                    posture,
                    floor,
                ));
            }
        }
        assert!(!principal_holds_author_content(true, false, CAP_PRESET_BLIND_INFRA_BOX));
        assert!(principal_holds_blind_infra_cap(
            true,
            false,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN,
        ));
        assert!(principal_holds_blind_infra_cap(
            true,
            false,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_RELAY_TRANSIT,
        ));
        assert!(principal_holds_blind_infra_cap(
            true,
            false,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_BLIND_CUSTODY,
        ));
        assert!(principal_holds_blind_infra_cap(
            true,
            false,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_CAS_PIN,
        ));
        assert!(!principal_holds_blind_infra_cap(
            false,
            false,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_RELAY_TRANSIT,
        ));
        assert!(!principal_holds_blind_infra_cap(
            true,
            true,
            CAP_PRESET_BLIND_INFRA_BOX,
            CAP_RELAY_TRANSIT,
        ));
    }

    #[test]
    fn principal_speaks_for_kernel_enforces_liveness_revocation_rights_and_posture_floor() {
        assert!(authorize_principal_speaks_for_kernel(
            true,
            false,
            true,
            CAP_PRESET_PRIMARY_DEVICE,
            CAP_READ_DECRYPT | CAP_AUTHOR_CONTENT | CAP_ADMIN_ROTATE,
            HardwarePostureTier::DedicatedHsm.as_u8(),
            HardwarePostureTier::HardwareTee.as_u8(),
        ));
        // Expired
        assert!(!authorize_principal_speaks_for_kernel(
            false,
            false,
            true,
            CAP_PRESET_PRIMARY_DEVICE,
            CAP_READ_DECRYPT,
            POSTURE_DEDICATED_HSM,
            POSTURE_UNATTESTED_SOFTWARE,
        ));
        // Revoked
        assert!(!authorize_principal_speaks_for_kernel(
            true,
            true,
            true,
            CAP_PRESET_PRIMARY_DEVICE,
            CAP_READ_DECRYPT,
            POSTURE_DEDICATED_HSM,
            POSTURE_UNATTESTED_SOFTWARE,
        ));
        // Non-delegating issuer
        assert!(!authorize_principal_speaks_for_kernel(
            true,
            false,
            false,
            CAP_PRESET_PRIMARY_DEVICE,
            CAP_READ_DECRYPT,
            POSTURE_DEDICATED_HSM,
            POSTURE_UNATTESTED_SOFTWARE,
        ));
        // Missing required right
        assert!(!authorize_principal_speaks_for_kernel(
            true,
            false,
            true,
            CAP_PRESET_RESTRICTED_DEVICE,
            CAP_ADMIN_ROTATE,
            POSTURE_DEDICATED_HSM,
            POSTURE_UNATTESTED_SOFTWARE,
        ));
        // Posture below floor
        assert!(!authorize_principal_speaks_for_kernel(
            true,
            false,
            true,
            CAP_PRESET_PRIMARY_DEVICE,
            CAP_READ_DECRYPT,
            POSTURE_UNATTESTED_SOFTWARE,
            POSTURE_HARDWARE_TEE,
        ));
        assert!(!principal_holds_read_decrypt_for_scope(
            true,
            false,
            CAP_PRESET_RESTRICTED_DEVICE,
            POSTURE_HARDWARE_TEE,
            POSTURE_DEDICATED_HSM,
        ));
        assert!(principal_holds_read_decrypt_for_scope(
            true,
            false,
            CAP_PRESET_RESTRICTED_DEVICE,
            POSTURE_HARDWARE_TEE,
            POSTURE_HARDWARE_TEE,
        ));
        assert!(principal_holds_author_content(
            true,
            false,
            CAP_PRESET_RESTRICTED_DEVICE,
        ));
        assert!(!principal_holds_author_content(
            true,
            true,
            CAP_PRESET_RESTRICTED_DEVICE,
        ));
    }

    #[test]
    fn attenuate_rights_enforces_monotonic_attenuation_over_bits_0_to_7() {
        // Primary device can attenuate down to restricted device or blind infra box.
        assert_eq!(
            attenuate_rights(CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE).unwrap(),
            CAP_PRESET_RESTRICTED_DEVICE,
        );
        assert_eq!(
            attenuate_rights(CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_BLIND_INFRA_BOX).unwrap(),
            CAP_PRESET_BLIND_INFRA_BOX,
        );
        // Restricted device lacks CAP_DELEGATE -> cannot delegate even a subset.
        assert!(matches!(
            attenuate_rights(CAP_PRESET_RESTRICTED_DEVICE, CAP_READ_DECRYPT),
            Err(CapsError::MissingReshareRight),
        ));
        // Blind infra box lacks CAP_DELEGATE -> cannot sub-delegate.
        assert!(matches!(
            attenuate_rights(CAP_PRESET_BLIND_INFRA_BOX, CAP_RELAY_TRANSIT),
            Err(CapsError::MissingReshareRight),
        ));
        // Even with CAP_DELEGATE, cannot escalate into unheld social or infra bits.
        let infra_with_delegate = CAP_PRESET_BLIND_INFRA_BOX | CAP_DELEGATE;
        assert!(matches!(
            attenuate_rights(infra_with_delegate, CAP_RELAY_TRANSIT | CAP_READ_DECRYPT),
            Err(CapsError::PrivilegeEscalation { .. }),
        ));
        assert!(matches!(
            attenuate_rights(infra_with_delegate, CAP_AUTHOR_CONTENT),
            Err(CapsError::PrivilegeEscalation { .. }),
        ));
        assert_eq!(
            attenuate_rights(infra_with_delegate, CAP_RELAY_TRANSIT | CAP_CAS_PIN).unwrap(),
            CAP_RELAY_TRANSIT | CAP_CAS_PIN,
        );
        let social_only_with_delegate = CAP_SOCIAL_PLAINTEXT_MASK;
        assert!(matches!(
            attenuate_rights(social_only_with_delegate, CAP_READ_DECRYPT | CAP_BLIND_CUSTODY),
            Err(CapsError::PrivilegeEscalation { .. }),
        ));
        assert_eq!(
            attenuate_rights(social_only_with_delegate, CAP_READ_DECRYPT | CAP_AUTHOR_CONTENT)
                .unwrap(),
            CAP_READ_DECRYPT | CAP_AUTHOR_CONTENT,
        );
    }

    #[test]
    fn cap_control_log_encapsulates_epoch_enforces_finite_caps_and_compacts_horizon() {
        use mycelium_crypto::{SuiteId, substrate_for_suite};

        let suite = SuiteId::MlKem1024MlDsa87.as_byte();
        let (vk, sk) = substrate_for_suite(suite).unwrap().sig_keygen(&[0x5Cu8; 64]).unwrap();
        let alice: PeerRootId = *blake3::hash(&vk).as_bytes();
        let rid = derive_resource_id(&alice, &[0x11u8; 32]);
        let lookup = |id: &PeerRootId| (*id == alice).then(|| (suite, vk.clone()));
        let now = 1_700_000_000u64;

        let mut log = CapControlLog::new(rid, alice);
        assert_eq!(*log.resource_id(), rid);
        assert_eq!(*log.creator_root_id(), alice);
        assert_eq!(log.current_epoch(), 1);

        let g_exp = CapGrant::issue_root(
            rid,
            alice,
            alice,
            RIGHT_READ | RIGHT_RESHARE,
            2,
            1,
            now + 10,
            suite,
            &sk,
        )
        .unwrap();
        let h_exp = log.append_grant(g_exp, &lookup, now).unwrap();

        let g_live = CapGrant::issue_root(
            rid,
            alice,
            alice,
            RIGHT_READ | RIGHT_RESHARE,
            2,
            1,
            now + 10_000,
            suite,
            &sk,
        )
        .unwrap();
        let h_live = log.append_grant(g_live, &lookup, now).unwrap();

        // Fill `rekey_triggers` up to MAX_CAP_REKEY_TRIGGERS (512); 513th fails closed!
        for step in 0..MAX_CAP_REKEY_TRIGGERS {
            let trig =
                RekeyTrigger::issue(rid, alice, h_live, 1, now + step as u64, suite, &sk).unwrap();
            log.append_rekey_trigger(trig, &lookup).unwrap();
        }
        assert_eq!(log.rekey_triggers().len(), MAX_CAP_REKEY_TRIGGERS);
        let overflow_trig =
            RekeyTrigger::issue(rid, alice, h_live, 1, now + 9_999, suite, &sk).unwrap();
        assert!(matches!(
            log.append_rekey_trigger(overflow_trig, &lookup),
            Err(CapsError::CapacityExhausted {
                collection: "cap_rekey_triggers",
                max: MAX_CAP_REKEY_TRIGGERS,
            })
        ));

        // BFT horizon compaction to epoch 3 compacts expired grant `h_exp` and satisfied triggers!
        let reclaimed = log.compact_horizon(3, 4, 3, now + 20).unwrap();
        assert!(reclaimed > MAX_CAP_REKEY_TRIGGERS);
        assert_eq!(log.current_epoch(), 3);
        assert!(!log.grants().contains_key(&h_exp));
        assert!(log.grants().contains_key(&h_live));
        assert_eq!(log.rekey_triggers().len(), 0);
        assert_eq!(log.advance_epoch().unwrap(), 4);
        assert_eq!(log.current_epoch(), 4);
    }
}
