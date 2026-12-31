// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typestate Link-to-Principal Admission Barrier (`UnverifiedLink` -> `VerifiedPrincipalSession`).
//!
//! Strictly enforces that transport `PeerConnected` links remain quarantined in
//! [`UnverifiedLink`] until a cryptographically verified [`PrincipalHelloPayload`]
//! mints a move-only linear [`VerifiedManifestWitness`] consumed by
//! [`VerifiedSessionGateMachine`].
//!
//! Zero `RootId == DeviceId` guessing, zero `provisional_unverified_peers`,
//! zero OSC `prev_rid != rid` re-keying, and zero pre-6NF profile blobs.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use super::port::PrincipalPresence;
use super::types::{
    AttestationPosture, CapabilityRights, CapsuleDigest, DeviceCount, DeviceId, DisplayNameHint, EndpointSpec, EpochTag,
    HelloDirection, InboundInviteQuarantine, ManifestEpoch, MbmlRatioQ16, MlDsaVerifyingKey, OnlineStatus, OscPairSecret,
    PairModeKind, PreimageAnchor24, RecordCount, RevocationStatus, RootId, ScopeId, VerifiedDeviceManifest,
};
use crate::constellation::SignedDeviceManifest;
use crate::verified_fabric_fsm::{
    HELLO_BASE_BACKOFF_MS, HELLO_MAX_BACKOFF_MS, MAX_HELLO_RETRY_BUDGET, MAX_SESSION_GATE_PEERS,
    SESSION_RETRY_ACTION_EMIT_HELLO, SESSION_RETRY_ACTION_EVICT, SESSION_SLOT_ADMIT_FREE,
    SESSION_SLOT_EVICT_OLDEST_QUARANTINED, SESSION_SLOT_EVICT_OLDEST_REVOKED, VerifiedManifestWitness,
    VerifiedQuarantinedLinkMealy, VerifiedSessionGateMachine, hello_backoff_ms_for_attempt,
};

pub const UNVERIFIED_HELLO_INITIAL_RETRY_MS: u64 = HELLO_BASE_BACKOFF_MS;
pub const UNVERIFIED_HELLO_MAX_RETRY_MS: u64 = HELLO_MAX_BACKOFF_MS;
pub const UNVERIFIED_HELLO_MAX_RETRIES: u8 = MAX_HELLO_RETRY_BUDGET;

/// Bounded exponential backoff retry counter for a quarantined [`UnverifiedLink`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HelloRetryAttempt(u8);

impl HelloRetryAttempt {
    pub const ZERO: Self = Self(0);
    pub const PARKED_FLOOR: Self = Self(4);
    pub const MAX: Self = Self(UNVERIFIED_HELLO_MAX_RETRIES);

    #[inline] #[must_use] pub const fn get(self) -> u8 { self.0 }
}

#[inline]
#[must_use]
pub fn unverified_hello_retry_delay(attempt: HelloRetryAttempt) -> Duration {
    Duration::from_millis(hello_backoff_ms_for_attempt(attempt.get()))
}

/// Quarantined transport link created upon `InboundMeshEvent::PeerConnected`.
///
/// Inner fields are strictly private to `fabric::session_gate`. An `UnverifiedLink`
/// NEVER exposes a guessed `RootId`, NEVER enters `verified_sessions`, NEVER builds
/// a `peer_rateless_store`, NEVER keys OSC, and NEVER emits `PresenceChanged`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedLink {
    device_id: DeviceId,
    udp_addr: EndpointSpec,
    mode: PairModeKind,
    display_name_hint: Option<DisplayNameHint>,
    quarantined_since: Instant,
    last_step_at: Instant,
    mealy: VerifiedQuarantinedLinkMealy,
    next_retry_at: Instant,
    seq: u64,
}

impl UnverifiedLink {
    /// Places a newly connected transport `device_id` into quarantine until `PrincipalHello`
    /// cryptographically binds it to a sovereign `RootId`.
    #[inline]
    #[must_use]
    pub fn quarantine(device_id: DeviceId, udp_addr: EndpointSpec, mode: PairModeKind) -> Self {
        Self::quarantine_at(device_id, udp_addr, mode, Instant::now())
    }

    #[inline]
    #[must_use]
    pub fn quarantine_at(
        device_id: DeviceId,
        udp_addr: EndpointSpec,
        mode: PairModeKind,
        now: Instant,
    ) -> Self {
        let mealy = VerifiedQuarantinedLinkMealy::new();
        let initial_ms = mealy.current_backoff_ms();
        Self {
            device_id,
            udp_addr,
            mode,
            display_name_hint: None,
            quarantined_since: now,
            last_step_at: now,
            mealy,
            next_retry_at: now + Duration::from_millis(initial_ms),
            seq: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn quarantined_since(&self) -> Instant {
        self.quarantined_since
    }

    #[inline]
    #[must_use]
    pub const fn attempts(&self) -> HelloRetryAttempt {
        HelloRetryAttempt(self.mealy.attempts_made())
    }

    #[inline]
    #[must_use]
    pub const fn remaining_budget(&self) -> u8 {
        self.mealy.remaining_budget()
    }

    #[inline]
    #[must_use]
    pub const fn next_retry_at(&self) -> Instant {
        self.next_retry_at
    }

    pub fn reset_retry_schedule(&mut self, now: Instant) {
        let backoff_ms = self.mealy.reset_on_reconnect();
        self.quarantined_since = now;
        self.last_step_at = now;
        self.next_retry_at = now + Duration::from_millis(backoff_ms);
    }

    pub fn defer_parked_retry(&mut self, now: Instant) {
        let step = self.mealy.step_autonomous_hello_retry(false, true);
        debug_assert_eq!(step.emit_packets, 0);
        self.last_step_at = now;
        self.next_retry_at = now + Duration::from_millis(step.next_backoff_ms);
    }

    #[inline]
    #[must_use]
    pub fn with_display_name_hint(mut self, hint: Option<DisplayNameHint>) -> Self {
        self.display_name_hint = hint;
        self
    }

    #[inline]
    #[must_use]
    pub fn display_name_hint(&self) -> Option<&DisplayNameHint> {
        self.display_name_hint.as_ref()
    }

    #[inline]
    pub fn set_display_name_hint(&mut self, hint: Option<DisplayNameHint>) {
        if hint.is_some() {
            self.display_name_hint = hint;
        }
    }

    #[inline]
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[inline]
    #[must_use]
    pub fn udp_addr(&self) -> &EndpointSpec {
        &self.udp_addr
    }

    #[inline]
    #[must_use]
    pub const fn mode(&self) -> PairModeKind {
        self.mode
    }

    /// Updates observed transport address and pairing mode (never downgrading Standing -> SoftBridge).
    pub fn update_endpoint(&mut self, udp_addr: EndpointSpec, mode: PairModeKind) {
        self.udp_addr = udp_addr;
        if !mode.is_soft_bridge() {
            self.mode = PairModeKind::StandingContact;
        }
    }
}

/// Strongly typed inbound `MeshSyncFrame::PrincipalHello` payload.
#[derive(Clone, Debug)]
pub struct PrincipalHelloPayload {
    pub root_id: RootId,
    pub manifest_epoch: ManifestEpoch,
    pub manifest_digest: CapsuleDigest,
    pub inline_manifest: Option<SignedDeviceManifest>,
    pub active_friend_roots: Vec<RootId>,
    pub scope_preimage_anchors: Vec<(ScopeId, EpochTag, PreimageAnchor24)>,
    pub pair_osc_secret: Option<OscPairSecret>,
    pub active_bridges: Vec<EndpointSpec>,
    pub direction: HelloDirection,
    pub display_name: Option<DisplayNameHint>,
}

/// Cache-miss manifest pull request emitted when `PrincipalHello` omits `inline_manifest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WantManifestRequest {
    pub root_id: RootId,
    pub expected_epoch: ManifestEpoch,
    pub expected_digest: CapsuleDigest,
}

/// Explicit fail-closed rejection reason from [`VerifiedPrincipalSession::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionDeniedReason {
    NoQuarantinedLink,
    InvalidManifestSignature,
    DeviceNotActiveInManifest,
    RootIdMismatch,
    ManifestDigestMismatch,
    Revoked,
    Blocked,
    EpochRegression,
}

/// Result of evaluating [`VerifiedPrincipalSession::admit`].
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum SessionAdmitOutcome {
    Admitted { session: VerifiedPrincipalSession, verified_manifest: VerifiedDeviceManifest },
    NeedManifest(WantManifestRequest),
    Denied(SessionDeniedReason),
}

/// Policy context supplied to [`VerifiedPrincipalSession::admit`].
#[derive(Clone, Debug)]
pub struct SessionPolicyContext<'a> {
    pub local_root_id: RootId,
    pub local_device_manifest: &'a SignedDeviceManifest,
    pub blocked_roots: &'a BTreeSet<RootId>,
    pub revoked_roots: &'a HashSet<RootId>,
    pub soft_bridge_roots: &'a BTreeSet<RootId>,
}

impl SessionPolicyContext<'_> {
    #[must_use]
    pub fn is_revoked(&self, device_id: DeviceId, root_id: RootId) -> bool {
        let dev_as_root = RootId::from_raw_bytes(*device_id.as_bytes());
        self.revoked_roots.contains(&root_id)
            || self.revoked_roots.contains(&dev_as_root)
            || self.local_device_manifest.is_device_revoked(device_id.as_bytes())
    }

    #[must_use]
    pub fn is_blocked(&self, device_id: DeviceId, root_id: RootId) -> bool {
        let dev_as_root = RootId::from_raw_bytes(*device_id.as_bytes());
        self.blocked_roots.contains(&root_id) || self.blocked_roots.contains(&dev_as_root)
    }
}

/// Cryptographically verified link-to-principal session binding `device_id -> root_id`.
///
/// Inner fields are strictly private to `fabric::session_gate`, and ZERO pre-6NF
/// profile blobs (`display_name`, `bio`, `avatar_*`, `banner_*`) are stored here.
/// Revoked devices are transitioned out of `SessionEntry::Active` into `SessionEntry::Revoked`,
/// so an active `VerifiedPrincipalSession` is structurally guaranteed non-revoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPrincipalSession {
    device_id: DeviceId,
    root_id: RootId,
    sig_vk: MlDsaVerifyingKey,
    cap_rights: CapabilityRights,
    posture_tier: AttestationPosture,
    udp_addr: EndpointSpec,
    mode: PairModeKind,
    manifest_epoch: ManifestEpoch,
    manifest_digest: CapsuleDigest,
    display_name_hint: Option<DisplayNameHint>,
    last_sent_scope_anchor_count: usize,
}

impl VerifiedPrincipalSession {
    /// Admits an [`UnverifiedLink`] using `hello` and an inline or cached [`SignedDeviceManifest`],
    /// strictly requiring a move-only linear [`VerifiedManifestWitness`].
    #[must_use]
    pub fn admit(
        link: &UnverifiedLink, hello: &PrincipalHelloPayload, cached_manifest: Option<&SignedDeviceManifest>,
        policy: &SessionPolicyContext<'_>,
    ) -> SessionAdmitOutcome {
        match Self::admit_with_witness(link, hello, cached_manifest, policy) {
            Ok((session, verified_manifest, _witness)) => SessionAdmitOutcome::Admitted { session, verified_manifest },
            Err(Ok(want)) => SessionAdmitOutcome::NeedManifest(want),
            Err(Err(denied)) => SessionAdmitOutcome::Denied(denied),
        }
    }

    #[allow(clippy::type_complexity)]
    fn admit_with_witness(
        link: &UnverifiedLink, hello: &PrincipalHelloPayload, cached_manifest: Option<&SignedDeviceManifest>,
        policy: &SessionPolicyContext<'_>,
    ) -> Result<(Self, VerifiedDeviceManifest, VerifiedManifestWitness), Result<WantManifestRequest, SessionDeniedReason>> {
        let candidate_manifest = match &hello.inline_manifest {
            Some(inline) => inline.clone(),
            None => match cached_manifest {
                Some(cm)
                    if cm.epoch == hello.manifest_epoch.get() && cm.manifest_digest() == *hello.manifest_digest.as_bytes() =>
                {
                    cm.clone()
                }
                _ => {
                    return Err(Ok(WantManifestRequest {
                        root_id: hello.root_id,
                        expected_epoch: hello.manifest_epoch,
                        expected_digest: hello.manifest_digest,
                    }));
                }
            },
        };

        let verified_manifest = match VerifiedDeviceManifest::verify(candidate_manifest) {
            Ok(vm) => vm,
            Err(_) => {
                let unverified_witness = VerifiedManifestWitness::try_mint(
                    [0u8; 32], *link.device_id.as_bytes(), [0u8; 32], *hello.root_id.as_bytes(),
                    false, false, false, false, false, 0, 0,
                );
                assert!(unverified_witness.is_none(), "unverified manifest must never mint witness");
                return Err(Err(SessionDeniedReason::InvalidManifestSignature));
            }
        };

        let is_local_sibling = policy.local_device_manifest.is_device_active(link.device_id.as_bytes());
        let device_active_in_manifest = verified_manifest.is_device_active(link.device_id);
        let root_id_matches =
            verified_manifest.root_id() == hello.root_id && (!is_local_sibling || hello.root_id == policy.local_root_id);
        let digest_matches =
            verified_manifest.manifest_digest() == hello.manifest_digest && verified_manifest.epoch() == hello.manifest_epoch;
        let not_revoked = !verified_manifest.as_inner().is_device_revoked(link.device_id.as_bytes())
            && !policy.is_revoked(link.device_id, hello.root_id);
        let not_blocked = !policy.is_blocked(link.device_id, hello.root_id);
        let known_epoch = cached_manifest.map_or(0, |cm| cm.epoch);
        let manifest_epoch_raw = verified_manifest.epoch().get();
        let epoch_non_regressing = hello.manifest_epoch.get() >= known_epoch;

        let entry_opt = verified_manifest.as_inner().device_entry(link.device_id.as_bytes());
        let sig_vk_opt = entry_opt
            .and_then(|entry| MlDsaVerifyingKey::try_from_vec(entry.device_sig_vk.clone()).ok())
            .filter(|vk| vk.derive_device_id() == link.device_id);

        let verified_dev_bytes = sig_vk_opt
            .as_ref()
            .map_or([0u8; 32], |vk| *vk.derive_device_id().as_bytes());
        let verified_root_bytes = if is_local_sibling && hello.root_id != policy.local_root_id {
            *policy.local_root_id.as_bytes()
        } else {
            *verified_manifest.root_id().as_bytes()
        };

        let witness_opt = sig_vk_opt.as_ref().and_then(|_| {
            VerifiedManifestWitness::try_mint(
                verified_dev_bytes,
                *link.device_id.as_bytes(),
                verified_root_bytes,
                *hello.root_id.as_bytes(),
                true,
                device_active_in_manifest,
                digest_matches,
                not_revoked,
                not_blocked,
                if epoch_non_regressing { manifest_epoch_raw } else { 0 },
                known_epoch,
            )
        });

        let Some(witness) = witness_opt else {
            let reason = if !device_active_in_manifest || entry_opt.is_none() {
                SessionDeniedReason::DeviceNotActiveInManifest
            } else if !root_id_matches {
                SessionDeniedReason::RootIdMismatch
            } else if !digest_matches {
                SessionDeniedReason::ManifestDigestMismatch
            } else if !not_revoked {
                SessionDeniedReason::Revoked
            } else if !not_blocked {
                SessionDeniedReason::Blocked
            } else if !epoch_non_regressing || manifest_epoch_raw == 0 {
                SessionDeniedReason::EpochRegression
            } else {
                SessionDeniedReason::InvalidManifestSignature
            };
            return Err(Err(reason));
        };

        let entry = entry_opt.expect("verified witness guarantees active device entry");
        let sig_vk = sig_vk_opt.expect("verified witness guarantees matching MlDsaVerifyingKey");
        let effective_mode = if is_local_sibling || hello.root_id == policy.local_root_id {
            PairModeKind::StandingContact
        } else if link.mode.is_soft_bridge() || policy.soft_bridge_roots.contains(&hello.root_id) {
            PairModeKind::SoftBridge
        } else {
            PairModeKind::StandingContact
        };

        let display_name_hint = hello.display_name.clone().or_else(|| link.display_name_hint.clone());
        let session = Self {
            device_id: link.device_id,
            root_id: hello.root_id,
            sig_vk,
            cap_rights: CapabilityRights::from_bits(entry.cap_rights),
            posture_tier: AttestationPosture::from_tier(entry.posture_tier),
            udp_addr: link.udp_addr.clone(),
            mode: effective_mode,
            manifest_epoch: verified_manifest.epoch(),
            manifest_digest: verified_manifest.manifest_digest(),
            display_name_hint,
            last_sent_scope_anchor_count: 0,
        };
        Ok((session, verified_manifest, witness))
    }

    #[inline] #[must_use] pub const fn device_id(&self) -> DeviceId { self.device_id }
    #[inline] #[must_use] pub const fn root_id(&self) -> RootId { self.root_id }
    #[inline] #[must_use] pub fn sig_vk(&self) -> &MlDsaVerifyingKey { &self.sig_vk }
    #[inline] #[must_use] pub const fn cap_rights(&self) -> CapabilityRights { self.cap_rights }
    #[inline] #[must_use] pub const fn posture_tier(&self) -> AttestationPosture { self.posture_tier }
    #[inline] #[must_use] pub fn udp_addr(&self) -> &EndpointSpec { &self.udp_addr }
    #[inline] #[must_use] pub const fn mode(&self) -> PairModeKind { self.mode }
    #[inline] #[must_use] pub const fn manifest_epoch(&self) -> ManifestEpoch { self.manifest_epoch }
    #[inline] #[must_use] pub const fn manifest_digest(&self) -> CapsuleDigest { self.manifest_digest }
    #[inline] #[must_use] pub fn display_name_hint(&self) -> Option<&DisplayNameHint> { self.display_name_hint.as_ref() }

    #[must_use]
    pub fn to_unverified_link_template(&self) -> UnverifiedLink {
        UnverifiedLink::quarantine(self.device_id, self.udp_addr.clone(), self.mode)
            .with_display_name_hint(self.display_name_hint.clone())
    }

    pub(crate) fn update_endpoint(&mut self, udp_addr: EndpointSpec) {
        self.udp_addr = udp_addr;
    }

    pub(crate) fn update_display_name_hint(&mut self, hint: Option<DisplayNameHint>) {
        if hint.is_some() {
            self.display_name_hint = hint;
        }
    }

    pub(crate) fn set_mode(&mut self, mode: PairModeKind) { self.mode = mode; }

    /// Refreshes device capability/posture/key metadata from `manifest`.
    /// Returns `true` iff `manifest` revokes this device (caller transitions entry to `SessionEntry::Revoked`).
    pub(crate) fn refresh_from_verified_manifest(&mut self, manifest: &VerifiedDeviceManifest) -> bool {
        if manifest.root_id() != self.root_id {
            return false;
        }
        if manifest.as_inner().is_device_revoked(self.device_id.as_bytes()) {
            return true;
        }
        if let Some(entry) = manifest.as_inner().device_entry(self.device_id.as_bytes()) {
            self.cap_rights = CapabilityRights::from_bits(entry.cap_rights);
            self.posture_tier = AttestationPosture::from_tier(entry.posture_tier);
            if let Ok(vk) = MlDsaVerifyingKey::try_from_vec(entry.device_sig_vk.clone())
                && vk.derive_device_id() == self.device_id
            {
                self.sig_vk = vk;
            }
            if manifest.epoch() >= self.manifest_epoch {
                self.manifest_epoch = manifest.epoch();
                self.manifest_digest = manifest.manifest_digest();
            }
        }
        false
    }
}

/// Read-only presence projection metadata retained when a verified session transitions
/// into `SessionEntry::Revoked`, allowing `build_presence_snapshot` to report
/// `RevocationStatus::Revoked` without ever exposing a `VerifiedPrincipalSession`.
#[derive(Clone, Debug)]
struct RevokedPeerSnapshot {
    device_id: DeviceId,
    sig_vk: MlDsaVerifyingKey,
    udp_addr: EndpointSpec,
    mode: PairModeKind,
    display_name_hint: Option<DisplayNameHint>,
}

impl RevokedPeerSnapshot {
    fn from_session(sess: &VerifiedPrincipalSession) -> Self {
        Self {
            device_id: sess.device_id(),
            sig_vk: sess.sig_vk().clone(),
            udp_addr: sess.udp_addr().clone(),
            mode: sess.mode(),
            display_name_hint: sess.display_name_hint().cloned(),
        }
    }
}

/// Unified mutually-exclusive per-device session state (`Unverified | Active | Revoked`).
#[derive(Clone, Debug)]
enum SessionEntry {
    Unverified(UnverifiedLink),
    Active(VerifiedPrincipalSession),
    Revoked {
        root_id: Option<RootId>,
        snapshot: Option<RevokedPeerSnapshot>,
        seq: u64,
    },
}

/// Table enforcing the closed `Unverified -> Active -> Revoked` lifecycle (`<= 256` entries,
/// evicting oldest `Revoked` tombstone first when full) plus bounded (`<= 256`) 32-byte
/// manifest-digest short-circuit tracking for repeat reconnects.
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionGateTable {
    fsm: VerifiedSessionGateMachine,
    next_seq: u64,
    entries: HashMap<DeviceId, SessionEntry>,
    peer_known_local_manifest: HashMap<DeviceId, (ManifestEpoch, CapsuleDigest, u64)>,
}

impl SessionGateTable {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn remove_manifest_cache_entry(&mut self, device_id: DeviceId) {
        let was_present = self.peer_known_local_manifest.remove(&device_id).is_some();
        self.fsm.remove_manifest_cache_slot(was_present);
    }

    fn remove_entry_updating_fsm(&mut self, device_id: DeviceId) -> Option<SessionEntry> {
        self.remove_manifest_cache_entry(device_id);
        let removed = self.entries.remove(&device_id);
        match &removed {
            Some(SessionEntry::Unverified(_)) => self.fsm.remove_quarantined_slot(),
            Some(SessionEntry::Active(_)) => self.fsm.remove_active_slot(),
            Some(SessionEntry::Revoked { .. }) => self.fsm.remove_revoked_slot(),
            None => {}
        }
        debug_assert_eq!(self.entries.len(), self.fsm.total_entries());
        debug_assert!(self.entries.len() <= MAX_SESSION_GATE_PEERS);
        removed
    }

    /// Returns `true` iff `device_id` currently occupies any slot (`Unverified`, `Active`, or `Revoked`).
    #[inline]
    #[must_use]
    pub(crate) fn has_entry(&self, device_id: DeviceId) -> bool {
        self.entries.contains_key(&device_id)
    }

    /// Rolls back a tentative `Unverified` entry if a dial attempt failed or was cancelled
    /// before reaching `Active` or `Revoked`.
    pub(crate) fn rollback_unverified_if_unpromoted(&mut self, device_id: DeviceId) -> bool {
        if matches!(self.entries.get(&device_id), Some(SessionEntry::Unverified(_))) {
            let _ = self.remove_entry_updating_fsm(device_id);
            true
        } else {
            false
        }
    }

    /// Quarantines a newly connected device link or updates transport endpoint metadata
    /// on an already-verified session (never promoting `SoftBridge -> StandingContact`
    /// behind `apply_contact_policy`'s back, and never resurrecting a `Revoked` device).
    /// Returns `true` iff the device already has an `Active` verified session.
    pub(crate) fn on_link_connected(&mut self, device_id: DeviceId, udp_addr: EndpointSpec, mode: PairModeKind) -> bool {
        self.on_link_connected_with_name(device_id, udp_addr, mode, None)
    }

    pub(crate) fn on_link_connected_with_name(
        &mut self, device_id: DeviceId, udp_addr: EndpointSpec, mode: PairModeKind,
        display_name_hint: Option<DisplayNameHint>,
    ) -> bool {
        match self.entries.get_mut(&device_id) {
            Some(SessionEntry::Active(sess)) => {
                sess.update_endpoint(udp_addr);
                sess.update_display_name_hint(display_name_hint);
                true
            }
            Some(SessionEntry::Revoked { .. }) => false,
            Some(SessionEntry::Unverified(link)) => {
                link.update_endpoint(udp_addr, mode);
                link.set_display_name_hint(display_name_hint);
                link.reset_retry_schedule(Instant::now());
                false
            }
            None => {
                let verdict = self.fsm.admit_new_quarantined_slot();
                match verdict {
                    SESSION_SLOT_ADMIT_FREE => {}
                    SESSION_SLOT_EVICT_OLDEST_REVOKED => {
                        if let Some(victim) = self
                            .entries
                            .iter()
                            .filter_map(|(&did, e)| match e {
                                SessionEntry::Revoked { seq, .. } => Some((*seq, did)),
                                _ => None,
                            })
                            .min_by_key(|&(seq, did)| (seq, *did.as_bytes()))
                            .map(|(_, did)| did)
                        {
                            self.remove_manifest_cache_entry(victim);
                            self.entries.remove(&victim);
                        }
                    }
                    SESSION_SLOT_EVICT_OLDEST_QUARANTINED => {
                        if let Some(victim) = self
                            .entries
                            .iter()
                            .filter_map(|(&did, e)| match e {
                                SessionEntry::Unverified(l) => Some((l.seq, did)),
                                _ => None,
                            })
                            .min_by_key(|&(seq, did)| (seq, *did.as_bytes()))
                            .map(|(_, did)| did)
                        {
                            self.remove_manifest_cache_entry(victim);
                            self.entries.remove(&victim);
                        }
                    }
                    _ => return false,
                }
                let seq = self.alloc_seq();
                let mut link = UnverifiedLink::quarantine(device_id, udp_addr, mode)
                    .with_display_name_hint(display_name_hint);
                link.seq = seq;
                self.entries.insert(device_id, SessionEntry::Unverified(link));
                debug_assert_eq!(self.entries.len(), self.fsm.total_entries());
                debug_assert!(self.entries.len() <= MAX_SESSION_GATE_PEERS);
                false
            }
        }
    }

    /// Promotes a quarantined link (or upgrades an existing verified session) by minting
    /// and consuming a move-only linear [`VerifiedManifestWitness`] via [`VerifiedSessionGateMachine`].
    #[must_use]
    pub(crate) fn admit_hello(
        &mut self, device_id: DeviceId, hello: &PrincipalHelloPayload, cached_manifest: Option<&SignedDeviceManifest>,
        policy: &SessionPolicyContext<'_>,
    ) -> SessionAdmitOutcome {
        let (link, was_quarantined, was_active_standing, prev_sent) = match self.entries.get(&device_id) {
            Some(SessionEntry::Unverified(link)) => (link.clone(), true, false, 0),
            Some(SessionEntry::Active(sess)) => (
                sess.to_unverified_link_template(),
                false,
                !sess.mode().is_soft_bridge(),
                sess.last_sent_scope_anchor_count,
            ),
            Some(SessionEntry::Revoked { .. }) => {
                return SessionAdmitOutcome::Denied(SessionDeniedReason::Revoked);
            }
            None => {
                return SessionAdmitOutcome::Denied(SessionDeniedReason::NoQuarantinedLink);
            }
        };

        match VerifiedPrincipalSession::admit_with_witness(&link, hello, cached_manifest, policy) {
            Ok((mut session, verified_manifest, witness)) => {
                let ok = if was_quarantined {
                    self.fsm.promote_quarantined_with_witness(
                        *device_id.as_bytes(),
                        *session.root_id().as_bytes(),
                        witness,
                    )
                } else {
                    self.fsm.refresh_active_with_witness(
                        *device_id.as_bytes(),
                        *session.root_id().as_bytes(),
                        witness,
                    )
                };
                if !ok {
                    return SessionAdmitOutcome::Denied(SessionDeniedReason::NoQuarantinedLink);
                }
                session.last_sent_scope_anchor_count =
                    VerifiedSessionGateMachine::compute_post_transition_scope_anchor_watermark(
                        was_active_standing,
                        !session.mode().is_soft_bridge(),
                        prev_sent,
                    );
                self.entries.insert(device_id, SessionEntry::Active(session.clone()));
                debug_assert_eq!(self.entries.len(), self.fsm.total_entries());
                SessionAdmitOutcome::Admitted { session, verified_manifest }
            }
            Err(Ok(want)) => SessionAdmitOutcome::NeedManifest(want),
            Err(Err(denied)) => SessionAdmitOutcome::Denied(denied),
        }
    }

    /// Drives Law II `terminal_denial == true` on `device_id` (`0` packet emissions, immediate `Evict`)
    /// and removes the entry from `SessionGateTable`.
    pub(crate) fn evict_on_terminal_denial(&mut self, device_id: DeviceId) -> bool {
        let mut should_disconnect = true;
        if let Some(SessionEntry::Unverified(link)) = self.entries.get_mut(&device_id) {
            let step = link.mealy.step_autonomous_hello_retry(true, false);
            debug_assert_eq!(step.emit_packets, 0);
            should_disconnect = step.action == SESSION_RETRY_ACTION_EVICT;
        }
        let _ = self.remove_entry_updating_fsm(device_id);
        should_disconnect
    }

    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) fn has_quarantined_links(&self) -> bool {
        self.entries
            .values()
            .any(|e| matches!(e, SessionEntry::Unverified(_)))
    }

    #[must_use]
    pub(crate) fn next_quarantined_retry_instant(&self) -> Option<Instant> {
        self.entries
            .values()
            .filter_map(|e| match e {
                SessionEntry::Unverified(link) => Some(link.next_retry_at()),
                SessionEntry::Active(_) | SessionEntry::Revoked { .. } => None,
            })
            .min()
    }

    /// Evaluates all quarantined links at `now`, returning `(due_to_retry, stalled_to_disconnect)`.
    pub(crate) fn poll_due_quarantined_retries(
        &mut self,
        now: Instant,
        all_connected_pids: &HashSet<DeviceId>,
        active_unparked_pids: &HashSet<DeviceId>,
    ) -> (Vec<DeviceId>, Vec<DeviceId>) {
        let mut due_retries = Vec::new();
        let mut to_remove_disconnected = Vec::new();
        let mut stalled_to_disconnect = Vec::new();
        let mut clear_manifest_for = Vec::new();

        for (&did, entry) in &mut self.entries {
            let SessionEntry::Unverified(link) = entry else {
                continue;
            };
            if now < link.next_retry_at() {
                continue;
            }
            if !all_connected_pids.contains(&did) {
                if now.saturating_duration_since(link.quarantined_since()) > Duration::from_secs(45) {
                    to_remove_disconnected.push(did);
                } else {
                    link.defer_parked_retry(now);
                }
                continue;
            }
            let is_parked_cold = !active_unparked_pids.contains(&did);
            let step = link.mealy.step_autonomous_hello_retry(false, is_parked_cold);
            if step.action == SESSION_RETRY_ACTION_EVICT {
                stalled_to_disconnect.push(did);
            } else if step.action != SESSION_RETRY_ACTION_EMIT_HELLO || step.emit_packets == 0 {
                link.last_step_at = now;
                link.next_retry_at = now + Duration::from_millis(step.next_backoff_ms);
            } else {
                link.last_step_at = now;
                link.next_retry_at = now + Duration::from_millis(step.next_backoff_ms);
                if step.inline_full_manifest {
                    clear_manifest_for.push(did);
                }
                due_retries.push(did);
            }
        }

        for did in clear_manifest_for {
            self.remove_manifest_cache_entry(did);
        }
        for did in to_remove_disconnected {
            let _ = self.remove_entry_updating_fsm(did);
        }
        for &did in &stalled_to_disconnect {
            let _ = self.remove_entry_updating_fsm(did);
        }

        (due_retries, stalled_to_disconnect)
    }

    pub(crate) fn remove_link(&mut self, device_id: DeviceId) {
        let _ = self.remove_entry_updating_fsm(device_id);
    }

    #[inline]
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_quarantined(&self, device_id: DeviceId) -> bool {
        matches!(self.entries.get(&device_id), Some(SessionEntry::Unverified(_)))
    }

    #[inline]
    #[must_use]
    pub(crate) fn resolve_verified_root(&self, device_id: DeviceId) -> Option<RootId> {
        match self.entries.get(&device_id) {
            Some(SessionEntry::Active(sess)) => Some(sess.root_id()),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn verified_session(&self, device_id: DeviceId) -> Option<&VerifiedPrincipalSession> {
        match self.entries.get(&device_id) {
            Some(SessionEntry::Active(sess)) => Some(sess),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn verified_sessions(&self) -> impl Iterator<Item = (&DeviceId, &VerifiedPrincipalSession)> {
        self.entries.iter().filter_map(|(did, entry)| match entry {
            SessionEntry::Active(sess) => Some((did, sess)),
            SessionEntry::Unverified(_) | SessionEntry::Revoked { .. } => None,
        })
    }

    #[must_use]
    pub(crate) fn has_verified_device_root(&self, device_id: DeviceId, root_id: RootId) -> bool {
        self.verified_session(device_id)
            .is_some_and(|s| s.root_id() == root_id)
    }

    #[must_use]
    pub(crate) fn all_device_revocation_states(&self) -> Vec<(DeviceId, bool)> {
        self.entries
            .iter()
            .filter_map(|(&did, entry)| match entry {
                SessionEntry::Active(_) => Some((did, false)),
                SessionEntry::Revoked { .. } => Some((did, true)),
                SessionEntry::Unverified(_) => None,
            })
            .collect()
    }

    #[must_use]
    pub(crate) fn revoked_roots(&self) -> BTreeSet<RootId> {
        self.entries
            .values()
            .filter_map(|entry| match entry {
                SessionEntry::Revoked { root_id: Some(rid), .. } => Some(*rid),
                _ => None,
            })
            .collect()
    }

    /// Returns `true` iff `device_id` has not yet been confirmed to hold `(local_epoch, local_digest)`.
    #[must_use]
    pub(crate) fn should_inline_manifest(
        &self, device_id: DeviceId, local_epoch: ManifestEpoch, local_digest: CapsuleDigest,
    ) -> bool {
        self.peer_known_local_manifest
            .get(&device_id)
            .is_none_or(|&(ep, dg, _)| ep != local_epoch || dg != local_digest)
    }

    pub(crate) fn mark_local_manifest_sent(
        &mut self, device_id: DeviceId, local_epoch: ManifestEpoch, local_digest: CapsuleDigest,
    ) {
        let already = self.peer_known_local_manifest.contains_key(&device_id);
        let evict_one = self.fsm.admit_manifest_cache_slot(already);
        if evict_one {
            if let Some(victim) = self
                .peer_known_local_manifest
                .iter()
                .min_by_key(|&(&did, &(_, _, seq))| {
                    let is_active = matches!(self.entries.get(&did), Some(SessionEntry::Active(_)));
                    (is_active, seq, *did.as_bytes())
                })
                .map(|(&did, _)| did)
            {
                self.peer_known_local_manifest.remove(&victim);
            }
        }
        let seq = self.alloc_seq();
        self.peer_known_local_manifest.insert(device_id, (local_epoch, local_digest, seq));
        debug_assert!(self.peer_known_local_manifest.len() <= MAX_SESSION_GATE_PEERS);
    }

    /// Returns `true` via [`VerifiedSessionGateMachine::should_advertise_new_scope_anchor_hello`]
    /// iff `device_id` is non-revoked and holds fewer than `local_total_anchors` scope preimage anchors.
    #[must_use]
    pub(crate) fn should_advertise_scope_anchors(
        &self, device_id: DeviceId, local_total_anchors: RecordCount,
    ) -> bool {
        let sent = match self.entries.get(&device_id) {
            Some(SessionEntry::Active(s)) => s.last_sent_scope_anchor_count,
            Some(SessionEntry::Unverified(_)) | None => 0,
            Some(SessionEntry::Revoked { .. }) => return false,
        };
        VerifiedSessionGateMachine::should_advertise_new_scope_anchor_hello(sent, local_total_anchors.get())
    }

    pub(crate) fn mark_local_scope_anchors_sent(&mut self, device_id: DeviceId, sent_anchors: RecordCount) {
        if let Some(SessionEntry::Active(s)) = self.entries.get_mut(&device_id) {
            s.last_sent_scope_anchor_count = VerifiedSessionGateMachine::record_sent_scope_anchors_for_session(
                !s.mode().is_soft_bridge(),
                sent_anchors.get(),
            );
        }
    }

    pub(crate) fn clear_local_manifest_cache_for(&mut self, device_id: DeviceId) {
        self.remove_manifest_cache_entry(device_id);
        if let Some(SessionEntry::Active(s)) = self.entries.get_mut(&device_id) {
            s.last_sent_scope_anchor_count = 0;
        }
    }

    pub(crate) fn clear_all_local_manifest_caches(&mut self) {
        self.peer_known_local_manifest.clear();
        self.fsm.clear_manifest_cache();
    }

    pub(crate) fn promote_root_to_standing(&mut self, root_id: RootId) {
        for entry in self.entries.values_mut() {
            if let SessionEntry::Active(sess) = entry
                && sess.root_id() == root_id
            {
                let was_standing = !sess.mode().is_soft_bridge();
                sess.last_sent_scope_anchor_count =
                    VerifiedSessionGateMachine::compute_post_transition_scope_anchor_watermark(
                        was_standing,
                        true,
                        sess.last_sent_scope_anchor_count,
                    );
                sess.set_mode(PairModeKind::StandingContact);
            }
        }
    }

    pub(crate) fn apply_contact_policy(
        &mut self, soft_bridge_roots: &BTreeSet<RootId>, quarantine: InboundInviteQuarantine,
    ) -> Vec<DeviceId> {
        let mut promoted = Vec::new();
        for (&did, entry) in &mut self.entries {
            if let SessionEntry::Active(sess) = entry {
                let was_standing = !sess.mode().is_soft_bridge();
                let now_standing = VerifiedSessionGateMachine::reconcile_session_standing_on_policy_update(
                    was_standing,
                    soft_bridge_roots.contains(&sess.root_id()),
                    quarantine.is_quarantined(),
                );
                if now_standing != was_standing {
                    sess.set_mode(if now_standing {
                        PairModeKind::StandingContact
                    } else {
                        PairModeKind::SoftBridge
                    });
                    sess.last_sent_scope_anchor_count =
                        VerifiedSessionGateMachine::compute_post_transition_scope_anchor_watermark(
                            was_standing,
                            now_standing,
                            sess.last_sent_scope_anchor_count,
                        );
                    if now_standing {
                        promoted.push(did);
                    }
                }
            }
        }
        promoted
    }

    pub(crate) fn sync_with_verified_manifest(&mut self, verified: &VerifiedDeviceManifest) {
        let manifest_root = verified.root_id();
        for rev_id in &verified.as_inner().revoked_device_ids {
            let did = DeviceId::from_raw_bytes(*rev_id);
            self.remove_manifest_cache_entry(did);
            let next = match self.entries.get(&did) {
                Some(SessionEntry::Active(s)) => {
                    let root = s.root_id();
                    let snap = RevokedPeerSnapshot::from_session(s);
                    self.fsm.transition_active_to_revoked();
                    let seq = self.alloc_seq();
                    Some(SessionEntry::Revoked {
                        root_id: Some(root),
                        snapshot: Some(snap),
                        seq,
                    })
                }
                Some(SessionEntry::Revoked { root_id, snapshot, seq }) => Some(SessionEntry::Revoked {
                    root_id: root_id.or(Some(manifest_root)),
                    snapshot: snapshot.clone(),
                    seq: *seq,
                }),
                Some(SessionEntry::Unverified(_)) => {
                    self.fsm.transition_quarantined_to_revoked();
                    let seq = self.alloc_seq();
                    Some(SessionEntry::Revoked {
                        root_id: Some(manifest_root),
                        snapshot: None,
                        seq,
                    })
                }
                None => None,
            };
            if let Some(entry) = next {
                self.entries.insert(did, entry);
            }
        }
        let mut newly_revoked = Vec::new();
        for (&did, entry) in &mut self.entries {
            if let SessionEntry::Active(sess) = entry
                && sess.refresh_from_verified_manifest(verified)
            {
                newly_revoked.push((did, sess.root_id(), RevokedPeerSnapshot::from_session(sess)));
            }
        }
        for (did, rid, snap) in newly_revoked {
            self.remove_manifest_cache_entry(did);
            self.fsm.transition_active_to_revoked();
            let seq = self.alloc_seq();
            self.entries.insert(
                did,
                SessionEntry::Revoked {
                    root_id: Some(rid),
                    snapshot: Some(snap),
                    seq,
                },
            );
        }
        debug_assert_eq!(self.entries.len(), self.fsm.total_entries());
    }

    pub(crate) fn mark_device_revoked(&mut self, device_id: DeviceId) {
        self.remove_manifest_cache_entry(device_id);
        let next = match self.entries.get(&device_id) {
            Some(SessionEntry::Active(sess)) => {
                let rid = sess.root_id();
                let snap = RevokedPeerSnapshot::from_session(sess);
                self.fsm.transition_active_to_revoked();
                let seq = self.alloc_seq();
                Some(SessionEntry::Revoked {
                    root_id: Some(rid),
                    snapshot: Some(snap),
                    seq,
                })
            }
            Some(SessionEntry::Revoked { root_id, snapshot, seq }) => Some(SessionEntry::Revoked {
                root_id: *root_id,
                snapshot: snapshot.clone(),
                seq: *seq,
            }),
            Some(SessionEntry::Unverified(_)) => {
                self.fsm.transition_quarantined_to_revoked();
                let seq = self.alloc_seq();
                Some(SessionEntry::Revoked {
                    root_id: None,
                    snapshot: None,
                    seq,
                })
            }
            None => None,
        };
        if let Some(entry) = next {
            self.entries.insert(device_id, entry);
        }
        debug_assert_eq!(self.entries.len(), self.fsm.total_entries());
    }

    pub(crate) fn remove_device(&mut self, device_id: DeviceId) -> Option<VerifiedPrincipalSession> {
        match self.remove_entry_updating_fsm(device_id) {
            Some(SessionEntry::Active(sess)) => Some(sess),
            _ => None,
        }
    }

    pub(crate) fn active_standing_roots(
        &self, local_root_id: RootId, blocked_roots: &BTreeSet<RootId>, revoked_roots: &HashSet<RootId>,
        soft_bridge_roots: &BTreeSet<RootId>,
    ) -> BTreeSet<RootId> {
        self.verified_sessions()
            .filter_map(|(_, s)| {
                let rid = s.root_id();
                (rid != local_root_id
                    && !s.mode().is_soft_bridge()
                    && !soft_bridge_roots.contains(&rid)
                    && !blocked_roots.contains(&rid)
                    && !revoked_roots.contains(&rid))
                .then_some(rid)
            })
            .collect()
    }

    /// Projects all non-blocked active verified sessions into canonical [`PrincipalPresence`]
    /// records keyed by sovereign [`RootId`].
    #[must_use]
    pub(crate) fn build_presence_snapshot(
        &self, online_device_ids: &HashSet<DeviceId>, blocked_roots: &BTreeSet<RootId>, revoked_roots: &HashSet<RootId>,
        soft_bridge_roots: &BTreeSet<RootId>, peer_active_contact_roots: &HashMap<RootId, Vec<RootId>>,
        manifest_device_counts: &HashMap<RootId, DeviceCount>,
    ) -> BTreeMap<RootId, PrincipalPresence> {
        let mut by_root: BTreeMap<RootId, Vec<&VerifiedPrincipalSession>> = BTreeMap::new();
        for (_, sess) in self.verified_sessions() {
            let rid = sess.root_id();
            let pid_as_root = RootId::from_raw_bytes(*sess.device_id().as_bytes());
            if blocked_roots.contains(&rid) || blocked_roots.contains(&pid_as_root) {
                continue;
            }
            by_root.entry(rid).or_default().push(sess);
        }

        let mut out = BTreeMap::new();
        for (rid, mut sessions) in by_root {
            sessions.sort_by_key(|s| *s.device_id().as_bytes());
            let primary = sessions
                .iter()
                .copied()
                .find(|s| online_device_ids.contains(&s.device_id()))
                .unwrap_or(sessions[0]);
            let any_online = sessions.iter().any(|s| online_device_ids.contains(&s.device_id()));
            let root_revoked = revoked_roots.contains(&rid);
            let any_standing = VerifiedSessionGateMachine::classify_effective_presence_standing(
                sessions.iter().any(|s| !s.mode().is_soft_bridge()),
                soft_bridge_roots.contains(&rid),
            );
            let verified_active = sessions.len();
            let active_device_count =
                manifest_device_counts.get(&rid).copied().unwrap_or_else(|| DeviceCount::new(verified_active.max(1)));
            let device_ids: Vec<DeviceId> = sessions.iter().map(|s| s.device_id()).collect();
            let display_name_hint = primary
                .display_name_hint()
                .cloned()
                .or_else(|| sessions.iter().find_map(|s| s.display_name_hint().cloned()));
            out.insert(
                rid,
                PrincipalPresence {
                    root_id: rid,
                    primary_device_id: primary.device_id(),
                    device_ids,
                    sig_vk: primary.sig_vk().clone(),
                    udp_addr: primary.udp_addr().clone(),
                    online: if any_online && !root_revoked { OnlineStatus::Online } else { OnlineStatus::Offline },
                    mode: if any_standing { PairModeKind::StandingContact } else { PairModeKind::SoftBridge },
                    revocation: if root_revoked { RevocationStatus::Revoked } else { RevocationStatus::Active },
                    active_device_count,
                    active_contact_roots: peer_active_contact_roots.get(&rid).cloned().unwrap_or_default(),
                    mbml_ratio_q16: MbmlRatioQ16::new(65_536),
                    display_name_hint,
                },
            );
        }

        let mut revoked_by_root: BTreeMap<RootId, Vec<&RevokedPeerSnapshot>> = BTreeMap::new();
        for entry in self.entries.values() {
            if let SessionEntry::Revoked {
                root_id: Some(rid),
                snapshot: Some(snap),
                ..
            } = entry
            {
                let pid_as_root = RootId::from_raw_bytes(*snap.device_id.as_bytes());
                if !out.contains_key(rid) && !blocked_roots.contains(rid) && !blocked_roots.contains(&pid_as_root) {
                    revoked_by_root.entry(*rid).or_default().push(snap);
                }
            }
        }
        for (rid, mut snaps) in revoked_by_root {
            snaps.sort_by_key(|s| *s.device_id.as_bytes());
            let primary = snaps[0];
            let any_standing = snaps.iter().any(|s| !s.mode.is_soft_bridge()) && !soft_bridge_roots.contains(&rid);
            let active_device_count =
                manifest_device_counts.get(&rid).copied().unwrap_or_else(|| DeviceCount::new(snaps.len().max(1)));
            let device_ids: Vec<DeviceId> = snaps.iter().map(|s| s.device_id).collect();
            let display_name_hint = primary
                .display_name_hint
                .clone()
                .or_else(|| snaps.iter().find_map(|s| s.display_name_hint.clone()));
            out.insert(
                rid,
                PrincipalPresence {
                    root_id: rid,
                    primary_device_id: primary.device_id,
                    device_ids,
                    sig_vk: primary.sig_vk.clone(),
                    udp_addr: primary.udp_addr.clone(),
                    online: OnlineStatus::Offline,
                    mode: if any_standing { PairModeKind::StandingContact } else { PairModeKind::SoftBridge },
                    revocation: RevocationStatus::Revoked,
                    active_device_count,
                    active_contact_roots: peer_active_contact_roots.get(&rid).cloned().unwrap_or_default(),
                    mbml_ratio_q16: MbmlRatioQ16::new(65_536),
                    display_name_hint,
                },
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use mycelium_caps::{CAP_PRESET_PRIMARY_DEVICE, HardwarePostureTier};

    use super::*;
    use crate::constellation::ConstellationDeviceEntry;
    use crate::fabric::types::{generate_device_transport_keys, generate_suite03_identity_keys};

    fn make_signed_manifest(
        epoch: u64,
        include_device: bool,
        revoke_device: bool,
    ) -> (RootId, DeviceId, MlDsaVerifyingKey, SignedDeviceManifest) {
        let (root_vk, root_sk, _) = generate_suite03_identity_keys().unwrap();
        let root_id = root_vk.derive_root_id();
        let (dev_id, dev_vk, _) = generate_device_transport_keys().unwrap();
        let (other_id, other_vk, _) = generate_device_transport_keys().unwrap();
        let mut devices = vec![ConstellationDeviceEntry {
            device_id: *other_id.as_bytes(),
            device_sig_vk: other_vk.as_bytes().to_vec(),
            static_kem_ek: vec![0x11; 32],
            preimage_anchor_24: [0x22; 24],
            label: "Primary".into(),
            added_hlc_ms: 100,
            cap_rights: CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: HardwarePostureTier::UnattestedSoftware,
            platform_cred_cbor: None,
        }];
        let mut revoked = Vec::new();
        if include_device {
            devices.push(ConstellationDeviceEntry {
                device_id: *dev_id.as_bytes(),
                device_sig_vk: dev_vk.as_bytes().to_vec(),
                static_kem_ek: vec![0x33; 32],
                preimage_anchor_24: [0x44; 24],
                label: "Phone".into(),
                added_hlc_ms: 200,
                cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                posture_tier: HardwarePostureTier::HardwareTee,
                platform_cred_cbor: None,
            });
        }
        if revoke_device {
            revoked.push(*dev_id.as_bytes());
        }
        let manifest = SignedDeviceManifest::sign(
            *root_id.as_bytes(),
            root_vk.as_bytes().to_vec(),
            root_sk.as_bytes(),
            epoch,
            250,
            devices,
            revoked,
        )
        .unwrap();
        (root_id, dev_id, dev_vk, manifest)
    }

    fn make_local_manifest() -> (RootId, SignedDeviceManifest) {
        let (rid, _, _, m) = make_signed_manifest(1, true, false);
        (rid, m)
    }

    fn make_hello(
        root_id: RootId,
        manifest: &SignedDeviceManifest,
        inline: bool,
    ) -> PrincipalHelloPayload {
        PrincipalHelloPayload {
            root_id,
            manifest_epoch: ManifestEpoch::new(manifest.epoch),
            manifest_digest: CapsuleDigest::from_raw_bytes(manifest.manifest_digest()),
            inline_manifest: inline.then(|| manifest.clone()),
            active_friend_roots: Vec::new(),
            scope_preimage_anchors: Vec::new(),
            pair_osc_secret: None,
            active_bridges: Vec::new(),
            direction: HelloDirection::Initial,
            display_name: None,
        }
    }

    #[test]
    fn unverified_link_stays_quarantined_and_never_guesses_root_id() {
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(1, true, false);
        let ep = EndpointSpec::try_from_str("127.0.0.1:41001").unwrap();
        let mut table = SessionGateTable::new();

        // 1. PeerConnected quarantines link — NEVER resolves a root_id or enters presence_snapshot.
        assert!(!table.on_link_connected(peer_did, ep, PairModeKind::StandingContact));
        assert!(table.is_quarantined(peer_did));
        assert!(table.resolve_verified_root(peer_did).is_none());
        assert!(table.verified_session(peer_did).is_none());
        let blocked = BTreeSet::new();
        let revoked = HashSet::new();
        let soft = BTreeSet::new();
        let online: HashSet<DeviceId> = [peer_did].into_iter().collect();
        assert!(
            table
                .build_presence_snapshot(&online, &blocked, &revoked, &soft, &HashMap::new(), &HashMap::new())
                .is_empty()
        );

        // 2. PrincipalHello with inline manifest promotes atomically into verified_sessions.
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        let hello = make_hello(peer_rid, &peer_m, true);
        let outcome = table.admit_hello(peer_did, &hello, None, &policy);
        assert!(matches!(outcome, SessionAdmitOutcome::Admitted { .. }));
        assert!(!table.is_quarantined(peer_did));
        assert_eq!(table.resolve_verified_root(peer_did), Some(peer_rid));
        assert!(table.has_verified_device_root(peer_did, peer_rid));

        let sess = table.verified_session(peer_did).unwrap();
        assert_eq!(sess.posture_tier(), AttestationPosture::from_tier(HardwarePostureTier::HardwareTee));
        assert_eq!(sess.cap_rights(), CapabilityRights::from_bits(CAP_PRESET_PRIMARY_DEVICE));
        assert_eq!(sess.manifest_epoch(), ManifestEpoch::new(1));

        let pres = table.build_presence_snapshot(
            &online,
            &blocked,
            &revoked,
            &soft,
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(pres.len(), 1);
        assert_eq!(pres[&peer_rid].online, OnlineStatus::Online);
        assert_eq!(pres[&peer_rid].primary_device_id, peer_did);
    }

    #[test]
    fn digest_short_circuit_hits_cache_on_reconnect_and_pulls_want_manifest_on_miss() {
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(2, true, false);
        let ep = EndpointSpec::try_from_str("127.0.0.1:41002").unwrap();
        let link = UnverifiedLink::quarantine(peer_did, ep, PairModeKind::StandingContact);
        let (blocked, revoked, soft) = (BTreeSet::new(), HashSet::new(), BTreeSet::new());
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };

        // 1. Omitted inline_manifest with empty cache -> NeedManifest(WantManifestRequest)
        let hello_no_inline = make_hello(peer_rid, &peer_m, false);
        match VerifiedPrincipalSession::admit(&link, &hello_no_inline, None, &policy) {
            SessionAdmitOutcome::NeedManifest(req) => {
                assert_eq!(req.root_id, peer_rid);
                assert_eq!(req.expected_epoch, ManifestEpoch::new(2));
                assert_eq!(req.expected_digest, CapsuleDigest::from_raw_bytes(peer_m.manifest_digest()));
            }
            other => panic!("expected NeedManifest, got {other:?}"),
        }

        // 2. Omitted inline_manifest with matching cached manifest -> Admitted in 0 extra RTT!
        match VerifiedPrincipalSession::admit(&link, &hello_no_inline, Some(&peer_m), &policy) {
            SessionAdmitOutcome::Admitted { session, verified_manifest } => {
                assert_eq!(session.root_id(), peer_rid);
                assert_eq!(verified_manifest.epoch(), ManifestEpoch::new(2));
            }
            other => panic!("expected Admitted on cache hit, got {other:?}"),
        }
    }

    #[test]
    fn admit_rejects_forged_sig_missing_device_mismatch_digest_revoked_blocked_and_regression() {
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(3, true, false);
        let ep = EndpointSpec::try_from_str("127.0.0.1:41003").unwrap();
        let link = UnverifiedLink::quarantine(peer_did, ep, PairModeKind::StandingContact);
        let (mut blocked, mut revoked, soft) = (BTreeSet::new(), HashSet::new(), BTreeSet::new());

        // 1. Tampered signature -> InvalidManifestSignature
        let mut bad_sig = peer_m.clone();
        bad_sig.root_sig[0] ^= 0xFF;
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &make_hello(peer_rid, &bad_sig, true), None, &policy),
            SessionAdmitOutcome::Denied(SessionDeniedReason::InvalidManifestSignature)
        ));

        // 2. Device not active in manifest -> DeviceNotActiveInManifest
        let (other_rid, _, _, m_without_dev) = make_signed_manifest(1, false, false);
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &make_hello(other_rid, &m_without_dev, true), None, &policy),
            SessionAdmitOutcome::Denied(SessionDeniedReason::DeviceNotActiveInManifest)
        ));

        // 3. Claimed root_id != manifest.root_id -> RootIdMismatch
        let mut wrong_root_hello = make_hello(peer_rid, &peer_m, true);
        wrong_root_hello.root_id = RootId::from_raw_bytes([0x99; 32]);
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &wrong_root_hello, None, &policy),
            SessionAdmitOutcome::Denied(SessionDeniedReason::RootIdMismatch)
        ));

        // 4. Digest mismatch -> ManifestDigestMismatch
        let mut bad_digest_hello = make_hello(peer_rid, &peer_m, true);
        bad_digest_hello.manifest_digest = CapsuleDigest::from_raw_bytes([0xAA; 32]);
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &bad_digest_hello, None, &policy),
            SessionAdmitOutcome::Denied(SessionDeniedReason::ManifestDigestMismatch)
        ));

        // 5. Epoch regression against cached manifest -> EpochRegression
        let mut higher_cached = peer_m.clone();
        higher_cached.epoch = 5;
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &make_hello(peer_rid, &peer_m, true), Some(&higher_cached), &policy),
            SessionAdmitOutcome::Denied(SessionDeniedReason::EpochRegression)
        ));

        // 6. Revoked root -> Revoked
        revoked.insert(peer_rid);
        let policy_rev = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &make_hello(peer_rid, &peer_m, true), None, &policy_rev),
            SessionAdmitOutcome::Denied(SessionDeniedReason::Revoked)
        ));
        revoked.clear();

        // 7. Blocked root -> Blocked
        blocked.insert(peer_rid);
        let policy_blk = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        assert!(matches!(
            VerifiedPrincipalSession::admit(&link, &make_hello(peer_rid, &peer_m, true), None, &policy_blk),
            SessionAdmitOutcome::Denied(SessionDeniedReason::Blocked)
        ));
    }

    #[test]
    fn should_inline_manifest_tracks_sent_epoch_and_digest() {
        let mut table = SessionGateTable::new();
        let did = DeviceId::from_raw_bytes([0x42; 32]);
        let ep1 = ManifestEpoch::new(1);
        let ep2 = ManifestEpoch::new(2);
        let d1 = CapsuleDigest::from_raw_bytes([0x11; 32]);
        let d2 = CapsuleDigest::from_raw_bytes([0x22; 32]);

        assert!(table.should_inline_manifest(did, ep1, d1));
        let ep_addr = EndpointSpec::try_from_str("127.0.0.1:41008").unwrap();
        assert!(!table.on_link_connected(did, ep_addr, PairModeKind::StandingContact));
        // Quarantined UnverifiedLink must never optimistically advance standing anchor watermark.
        assert!(table.should_advertise_scope_anchors(did, RecordCount::new(2)));
        table.mark_local_scope_anchors_sent(did, RecordCount::new(2));
        assert!(table.should_advertise_scope_anchors(did, RecordCount::new(2)));
        table.mark_local_manifest_sent(did, ep1, d1);
        assert!(!table.should_inline_manifest(did, ep1, d1));
        assert!(table.should_inline_manifest(did, ep2, d2));
        table.clear_all_local_manifest_caches();
        assert!(table.should_inline_manifest(did, ep1, d1));
    }

    #[test]
    fn scope_anchor_watermark_preserved_across_hello_promotion_and_reset_on_disconnect_or_revoke() {
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(1, true, false);
        let ep = EndpointSpec::try_from_str("127.0.0.1:41010").unwrap();
        let mut table = SessionGateTable::new();
        assert!(!table.on_link_connected(peer_did, ep, PairModeKind::SoftBridge));
        table.mark_local_scope_anchors_sent(peer_did, RecordCount::new(3));
        assert!(table.should_advertise_scope_anchors(peer_did, RecordCount::new(3)));

        let blocked = BTreeSet::new();
        let revoked = HashSet::new();
        let soft = BTreeSet::from([peer_rid]);
        let policy_soft = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        // Unverified -> Active(SoftBridge) starts at 0 and SoftBridge never advances standing watermark.
        assert!(matches!(
            table.admit_hello(peer_did, &make_hello(peer_rid, &peer_m, true), None, &policy_soft),
            SessionAdmitOutcome::Admitted { .. }
        ));
        table.mark_local_scope_anchors_sent(peer_did, RecordCount::new(3));
        assert!(table.should_advertise_scope_anchors(peer_did, RecordCount::new(3)));

        // SoftBridge -> StandingContact promotion starts at 0, then advances and preserves across Active(Standing) refresh.
        table.promote_root_to_standing(peer_rid);
        assert!(table.should_advertise_scope_anchors(peer_did, RecordCount::new(3)));
        table.mark_local_scope_anchors_sent(peer_did, RecordCount::new(4));
        assert!(!table.should_advertise_scope_anchors(peer_did, RecordCount::new(4)));
        let empty_soft = BTreeSet::new();
        let policy_standing = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &empty_soft,
        };
        assert!(matches!(
            table.admit_hello(peer_did, &make_hello(peer_rid, &peer_m, true), None, &policy_standing),
            SessionAdmitOutcome::Admitted { .. }
        ));
        assert!(!table.should_advertise_scope_anchors(peer_did, RecordCount::new(4)));

        // Disconnect cache clear resets watermark to 0; device revocation suppresses advertisements.
        table.clear_local_manifest_cache_for(peer_did);
        assert!(table.should_advertise_scope_anchors(peer_did, RecordCount::new(1)));
        table.mark_device_revoked(peer_did);
        assert!(!table.should_advertise_scope_anchors(peer_did, RecordCount::new(4)));
    }

    #[test]
    fn display_name_hint_flows_from_unverified_link_and_principal_hello_into_presence() {
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(1, true, false);
        let ep = EndpointSpec::try_from_str("127.0.0.1:41009").unwrap();
        let mut table = SessionGateTable::new();
        let link_hint = DisplayNameHint::try_from_str("Link Hint Name").unwrap();
        let hello_hint = DisplayNameHint::try_from_str("Hello Authoritative Name").unwrap();
        assert!(!table.on_link_connected_with_name(
            peer_did,
            ep,
            PairModeKind::StandingContact,
            Some(link_hint.clone()),
        ));
        let blocked = BTreeSet::new();
        let revoked = HashSet::new();
        let soft = BTreeSet::new();
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        let hello_no_name = make_hello(peer_rid, &peer_m, true);
        let SessionAdmitOutcome::Admitted { session, .. } = table.admit_hello(peer_did, &hello_no_name, None, &policy) else {
            panic!("expected admission");
        };
        assert_eq!(session.display_name_hint(), Some(&link_hint));

        let mut hello_with_name = make_hello(peer_rid, &peer_m, true);
        hello_with_name.display_name = Some(hello_hint.clone());
        let SessionAdmitOutcome::Admitted { session: sess2, .. } =
            table.admit_hello(peer_did, &hello_with_name, Some(&peer_m), &policy)
        else {
            panic!("expected re-admission");
        };
        assert_eq!(sess2.display_name_hint(), Some(&hello_hint));
        let online: HashSet<DeviceId> = [peer_did].into_iter().collect();
        let snap = table.build_presence_snapshot(&online, &blocked, &revoked, &soft, &HashMap::new(), &HashMap::new());
        assert_eq!(snap.get(&peer_rid).and_then(|p| p.display_name_hint.as_ref()), Some(&hello_hint));
    }

    #[test]
    fn revoked_session_is_structurally_unreturnable_and_update_endpoint_preserves_soft_bridge() {
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(1, true, false);
        let ep1 = EndpointSpec::try_from_str("127.0.0.1:41010").unwrap();
        let ep2 = EndpointSpec::try_from_str("127.0.0.1:41011").unwrap();
        let mut table = SessionGateTable::new();
        assert!(!table.on_link_connected(peer_did, ep1.clone(), PairModeKind::SoftBridge));

        let blocked = BTreeSet::new();
        let revoked = HashSet::new();
        let soft = BTreeSet::from([peer_rid]);
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        let hello = make_hello(peer_rid, &peer_m, true);
        assert!(matches!(table.admit_hello(peer_did, &hello, None, &policy), SessionAdmitOutcome::Admitted { .. }));
        assert_eq!(table.verified_session(peer_did).unwrap().mode(), PairModeKind::SoftBridge);

        // Reconnect with StandingContact transport flag MUST NOT promote SoftBridge behind apply_contact_policy!
        assert!(table.on_link_connected(peer_did, ep2.clone(), PairModeKind::StandingContact));
        assert_eq!(table.verified_session(peer_did).unwrap().udp_addr(), &ep2);
        assert_eq!(table.verified_session(peer_did).unwrap().mode(), PairModeKind::SoftBridge);

        // Revoking device clears manifest cache and makes session structurally unreturnable!
        table.mark_local_manifest_sent(peer_did, ManifestEpoch::new(1), CapsuleDigest::from_raw_bytes([0xAB; 32]));
        table.mark_device_revoked(peer_did);
        assert!(table.should_inline_manifest(peer_did, ManifestEpoch::new(1), CapsuleDigest::from_raw_bytes([0xAB; 32])));
        assert!(table.resolve_verified_root(peer_did).is_none());
        assert!(table.verified_session(peer_did).is_none());
        assert_eq!(table.verified_sessions().count(), 0);
        assert!(table.revoked_roots().contains(&peer_rid));
        assert!(!table.on_link_connected(peer_did, ep1, PairModeKind::StandingContact));
        assert!(matches!(
            table.admit_hello(peer_did, &hello, Some(&peer_m), &policy),
            SessionAdmitOutcome::Denied(SessionDeniedReason::Revoked)
        ));

        // Revoked peer projects as Offline + Revoked in build_presence_snapshot while verified_sessions() stays empty.
        let online = HashSet::from([peer_did]);
        let snap = table.build_presence_snapshot(
            &online,
            &blocked,
            &revoked,
            &soft,
            &HashMap::new(),
            &HashMap::new(),
        );
        let p = snap.get(&peer_rid).expect("revoked contact presence snapshot");
        assert_eq!(p.revocation, RevocationStatus::Revoked);
        assert_eq!(p.online, OnlineStatus::Offline);
        assert_eq!(table.verified_sessions().count(), 0);

        // Tentative quarantine rollback removes unpromoted links without touching Active/Revoked entries.
        assert!(!table.rollback_unverified_if_unpromoted(peer_did));
        let tentative_did = DeviceId::from_raw_bytes([0xEE; 32]);
        let ep3 = EndpointSpec::try_from_str("127.0.0.1:41012").unwrap();
        assert!(!table.has_quarantined_links());
        assert!(!table.on_link_connected(tentative_did, ep3, PairModeKind::StandingContact));
        assert!(table.has_quarantined_links());
        assert!(table.rollback_unverified_if_unpromoted(tentative_did));
        assert!(!table.has_quarantined_links());
        assert!(!table.has_entry(tentative_did));
    }

    #[test]
    fn unverified_links_apply_exponential_backoff_skip_parked_cold_and_evict_after_six_retries() {
        assert_eq!(unverified_hello_retry_delay(HelloRetryAttempt(0)), Duration::from_millis(400));
        assert_eq!(unverified_hello_retry_delay(HelloRetryAttempt(1)), Duration::from_millis(800));
        assert_eq!(unverified_hello_retry_delay(HelloRetryAttempt(2)), Duration::from_millis(1600));
        assert_eq!(unverified_hello_retry_delay(HelloRetryAttempt(3)), Duration::from_millis(3200));
        assert_eq!(unverified_hello_retry_delay(HelloRetryAttempt(4)), Duration::from_millis(6400));
        assert_eq!(unverified_hello_retry_delay(HelloRetryAttempt(5)), Duration::from_millis(6400));

        let active_did = DeviceId::from_raw_bytes([0xA1; 32]);
        let parked_did = DeviceId::from_raw_bytes([0xB2; 32]);
        let ep_active = EndpointSpec::try_from_str("127.0.0.1:41020").unwrap();
        let ep_parked = EndpointSpec::try_from_str("127.0.0.1:41021").unwrap();

        let mut table = SessionGateTable::new();
        assert!(!table.on_link_connected(active_did, ep_active, PairModeKind::StandingContact));
        assert!(!table.on_link_connected(parked_did, ep_parked, PairModeKind::StandingContact));

        let all_connected: HashSet<DeviceId> = [active_did, parked_did].into_iter().collect();
        let active_unparked: HashSet<DeviceId> = [active_did].into_iter().collect();
        let m_epoch = ManifestEpoch::new(3);
        let m_digest = CapsuleDigest::from_raw_bytes([0x5C; 32]);

        let expected_delays = [
            Duration::from_millis(800),
            Duration::from_millis(1600),
            Duration::from_millis(3200),
            Duration::from_millis(6400),
            Duration::from_millis(6400),
            Duration::from_millis(6400),
        ];

        let mut cursor = table.next_quarantined_retry_instant().expect("initial retry instant");
        for (idx, &expected_next_delta) in expected_delays.iter().enumerate() {
            let attempt_num = idx + 1;
            table.mark_local_manifest_sent(active_did, m_epoch, m_digest);
            assert!(!table.should_inline_manifest(active_did, m_epoch, m_digest));

            let (due, stalled) =
                table.poll_due_quarantined_retries(cursor, &all_connected, &active_unparked);
            assert_eq!(due, vec![active_did], "attempt {attempt_num} must fire only for unparked link");
            assert!(stalled.is_empty(), "attempt {attempt_num} must not disconnect before limit");

            if attempt_num <= 1 {
                assert!(
                    table.should_inline_manifest(active_did, m_epoch, m_digest),
                    "first retry must clear local_manifest_cache so missing inline manifest recovers"
                );
            } else {
                assert!(
                    !table.should_inline_manifest(active_did, m_epoch, m_digest),
                    "attempt {attempt_num} must preserve local_manifest_cache instead of blasting 16 KiB manifests"
                );
            }

            let Some(SessionEntry::Unverified(active_link)) = table.entries.get(&active_did) else {
                panic!("active_did must remain Unverified during retry {attempt_num}");
            };
            assert_eq!(usize::from(active_link.attempts().get()), attempt_num);
            assert_eq!(active_link.next_retry_at(), cursor + expected_next_delta);

            let Some(SessionEntry::Unverified(parked_link)) = table.entries.get(&parked_did) else {
                panic!("parked_did must remain Unverified while parked_cold");
            };
            assert_eq!(
                parked_link.attempts(),
                HelloRetryAttempt::ZERO,
                "parked_cold link must never consume retry attempts or emit PrincipalHello"
            );

            cursor = active_link.next_retry_at();
        }

        // 7th poll after 6 exhausted retries evicts active_did and returns it for transport disconnect.
        let (due_final, stalled_final) =
            table.poll_due_quarantined_retries(cursor, &all_connected, &active_unparked);
        assert!(due_final.is_empty());
        assert_eq!(stalled_final, vec![active_did]);
        assert!(!table.has_entry(active_did));
        assert!(table.has_entry(parked_did));
    }

    #[test]
    fn session_gate_hard_caps_entries_at_256_evicting_oldest_revoked_first() {
        let mut table = SessionGateTable::new();
        let ep = EndpointSpec::try_from_str("127.0.0.1:41030").unwrap();
        let d_digest = CapsuleDigest::from_raw_bytes([0x77; 32]);
        let d_epoch = ManifestEpoch::new(1);

        let id_of = |i: u16| {
            let mut b = [0u8; 32];
            b[..2].copy_from_slice(&i.to_be_bytes());
            DeviceId::from_raw_bytes(b)
        };

        // Insert 256 links; mark devices 10 and 20 as Revoked (10 is older than 20).
        for i in 0u16..256 {
            let did = id_of(i);
            assert!(!table.on_link_connected(did, ep.clone(), PairModeKind::StandingContact));
            table.mark_local_manifest_sent(did, d_epoch, d_digest);
        }
        table.mark_device_revoked(id_of(10));
        table.mark_device_revoked(id_of(20));
        assert_eq!(table.entries.len(), MAX_SESSION_GATE_PEERS);

        // 257th link must evict oldest Revoked (10) first!
        let d256 = id_of(256);
        assert!(!table.on_link_connected(d256, ep.clone(), PairModeKind::StandingContact));
        table.mark_local_manifest_sent(d256, d_epoch, d_digest);
        assert_eq!(table.entries.len(), MAX_SESSION_GATE_PEERS);
        assert!(table.peer_known_local_manifest.len() <= MAX_SESSION_GATE_PEERS);
        assert!(!table.has_entry(id_of(10)), "oldest Revoked tombstone must be evicted first");
        assert!(table.has_entry(id_of(20)), "newer Revoked tombstone must remain until needed");

        // 258th link must evict remaining Revoked (20) before any Unverified!
        let d257 = id_of(257);
        assert!(!table.on_link_connected(d257, ep, PairModeKind::StandingContact));
        assert_eq!(table.entries.len(), MAX_SESSION_GATE_PEERS);
        assert!(!table.has_entry(id_of(20)));
        assert!(table.has_entry(id_of(0)));
    }

    #[test]
    fn verified_session_gate_terminal_denial_immediately_evicts_and_zeros_autonomous_retries() {
        let (local_rid, local_m) = make_local_manifest();
        let ep = EndpointSpec::try_from_str("127.0.0.1:41040").unwrap();
        let mut table = SessionGateTable::new();

        // Case 1: InvalidManifestSignature -> denied & evict_on_terminal_denial removes entry immediately.
        let (r1, d1, _, mut m1_bad_sig) = make_signed_manifest(1, true, false);
        m1_bad_sig.root_sig[0] ^= 0x55;
        // Case 2: DeviceNotActiveInManifest
        let (r2, d2_unlisted, _, m2_no_dev) = make_signed_manifest(1, false, false);
        // Case 3: RootIdMismatch
        let (_r3, d3, _, m3) = make_signed_manifest(1, true, false);
        let wrong_r3 = RootId::from_raw_bytes([0xC3; 32]);
        // Case 4: ManifestDigestMismatch
        let (r4, d4, _, m4) = make_signed_manifest(1, true, false);
        // Case 5: EpochRegression
        let (r5, d5, _, m5_ep2) = make_signed_manifest(2, true, false);
        let mut m5_cached_ep5 = m5_ep2.clone();
        m5_cached_ep5.epoch = 5;
        // Case 6: Revoked root
        let (r6, d6, _, m6) = make_signed_manifest(1, true, false);
        // Case 7: Blocked root
        let (r7, d7, _, m7) = make_signed_manifest(1, true, false);

        for did in [d1, d2_unlisted, d3, d4, d5, d6, d7] {
            assert!(!table.on_link_connected(did, ep.clone(), PairModeKind::StandingContact));
            table.mark_local_manifest_sent(
                did,
                ManifestEpoch::new(1),
                CapsuleDigest::from_raw_bytes([0x91; 32]),
            );
            assert!(table.is_quarantined(did));
        }

        let blocked = BTreeSet::from([r7]);
        let revoked = HashSet::from([r6]);
        let soft = BTreeSet::new();
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };

        let mut h4_bad_digest = make_hello(r4, &m4, true);
        h4_bad_digest.manifest_digest = CapsuleDigest::from_raw_bytes([0xFE; 32]);

        let cases: [(
            DeviceId,
            PrincipalHelloPayload,
            Option<&SignedDeviceManifest>,
            SessionDeniedReason,
        ); 7] = [
            (
                d1,
                make_hello(r1, &m1_bad_sig, true),
                None,
                SessionDeniedReason::InvalidManifestSignature,
            ),
            (
                d2_unlisted,
                make_hello(r2, &m2_no_dev, true),
                None,
                SessionDeniedReason::DeviceNotActiveInManifest,
            ),
            (
                d3,
                make_hello(wrong_r3, &m3, true),
                None,
                SessionDeniedReason::RootIdMismatch,
            ),
            (
                d4,
                h4_bad_digest,
                None,
                SessionDeniedReason::ManifestDigestMismatch,
            ),
            (
                d5,
                make_hello(r5, &m5_ep2, true),
                Some(&m5_cached_ep5),
                SessionDeniedReason::EpochRegression,
            ),
            (
                d6,
                make_hello(r6, &m6, true),
                None,
                SessionDeniedReason::Revoked,
            ),
            (
                d7,
                make_hello(r7, &m7, true),
                None,
                SessionDeniedReason::Blocked,
            ),
        ];

        for (did, hello, cached, expected_reason) in cases {
            match table.admit_hello(did, &hello, cached, &policy) {
                SessionAdmitOutcome::Denied(reason) => assert_eq!(reason, expected_reason),
                other => panic!("expected terminal denial {expected_reason:?}, got {other:?}"),
            }
            assert!(
                table.evict_on_terminal_denial(did),
                "evict_on_terminal_denial must report disconnect for {expected_reason:?}"
            );
            assert!(
                !table.has_entry(did),
                "terminal denial must immediately evict quarantined slot"
            );
            assert!(
                table.should_inline_manifest(
                    did,
                    ManifestEpoch::new(1),
                    CapsuleDigest::from_raw_bytes([0x91; 32]),
                ),
                "eviction on terminal denial must purge peer_known_local_manifest cache"
            );
        }

        assert!(!table.has_quarantined_links());
        assert!(table.next_quarantined_retry_instant().is_none());
        let all_connected: HashSet<DeviceId> = [d1, d2_unlisted, d3, d4, d5, d6, d7]
            .into_iter()
            .collect();
        let (due, stalled) = table.poll_due_quarantined_retries(
            Instant::now() + Duration::from_secs(60),
            &all_connected,
            &all_connected,
        );
        assert!(due.is_empty(), "evicted denied peers must emit 0 PrincipalHello retries");
        assert!(stalled.is_empty());
    }

    #[test]
    fn verified_manifest_witness_enforces_all_eleven_cryptographic_and_epoch_preconditions() {
        let dev_a = [0x11u8; 32];
        let dev_b = [0x12u8; 32];
        let root_a = [0x21u8; 32];
        let root_b = [0x22u8; 32];

        // 1. Device ID mismatch -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_b, root_a, root_a, true, true, true, true, true, 2, 1
            )
            .is_none()
        );
        // 2. Root ID mismatch -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_b, true, true, true, true, true, 2, 1
            )
            .is_none()
        );
        // 3. Invalid manifest signature -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, false, true, true, true, true, 2, 1
            )
            .is_none()
        );
        // 4. Device not active in manifest -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, true, false, true, true, true, 2, 1
            )
            .is_none()
        );
        // 5. Digest mismatch -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, true, true, false, true, true, 2, 1
            )
            .is_none()
        );
        // 6. Revoked principal -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, true, true, true, false, true, 2, 1
            )
            .is_none()
        );
        // 7. Blocked principal -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, true, true, true, true, false, 2, 1
            )
            .is_none()
        );
        // 8. Zero manifest epoch -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, true, true, true, true, true, 0, 0
            )
            .is_none()
        );
        // 9. Epoch regression (manifest_epoch < cached_min_epoch) -> None
        assert!(
            VerifiedManifestWitness::try_mint(
                dev_a, dev_a, root_a, root_a, true, true, true, true, true, 3, 4
            )
            .is_none()
        );

        // 10. Witness bound to `(dev_a, root_a)` CANNOT promote `(dev_b, root_a)` or `(dev_a, root_b)`!
        let mut fsm = VerifiedSessionGateMachine::new();
        assert_eq!(fsm.admit_new_quarantined_slot(), SESSION_SLOT_ADMIT_FREE);
        let w_wrong_dev = VerifiedManifestWitness::try_mint(
            dev_a, dev_a, root_a, root_a, true, true, true, true, true, 2, 2,
        )
        .expect("equal epoch witness valid");
        assert!(!fsm.promote_quarantined_with_witness(dev_b, root_a, w_wrong_dev));

        let w_wrong_root = VerifiedManifestWitness::try_mint(
            dev_a, dev_a, root_a, root_a, true, true, true, true, true, 3, 2,
        )
        .expect("monotonic epoch witness valid");
        assert!(!fsm.promote_quarantined_with_witness(dev_a, root_b, w_wrong_root));

        // 11. Matching `(dev_a, root_a)` witness promotes Quarantined -> Active and allows epoch refresh!
        let w_ok = VerifiedManifestWitness::try_mint(
            dev_a, dev_a, root_a, root_a, true, true, true, true, true, 3, 2,
        )
        .unwrap();
        assert!(fsm.promote_quarantined_with_witness(dev_a, root_a, w_ok));
        assert_eq!(fsm.total_entries(), 1);

        let w_refresh_bad = VerifiedManifestWitness::try_mint(
            dev_b, dev_b, root_a, root_a, true, true, true, true, true, 4, 3,
        )
        .unwrap();
        assert!(!fsm.refresh_active_with_witness(dev_a, root_a, w_refresh_bad));

        let w_refresh_ok = VerifiedManifestWitness::try_mint(
            dev_a, dev_a, root_a, root_a, true, true, true, true, true, 4, 3,
        )
        .unwrap();
        assert!(fsm.refresh_active_with_witness(dev_a, root_a, w_refresh_ok));
    }

    #[test]
    fn session_gate_256_all_active_saturation_protects_verified_peers_from_unverified_flood() {
        let mut fsm = VerifiedSessionGateMachine::new();
        let root_base = [0x55u8; 32];

        // Fill all 256 slots with Quarantined links and promote every single one to Active!
        for i in 0..MAX_SESSION_GATE_PEERS {
            let mut dev = [0u8; 32];
            dev[..2].copy_from_slice(&(i as u16).to_be_bytes());
            assert_eq!(fsm.admit_new_quarantined_slot(), SESSION_SLOT_ADMIT_FREE);
            let w = VerifiedManifestWitness::try_mint(
                dev, dev, root_base, root_base, true, true, true, true, true, 1, 0,
            )
            .unwrap();
            assert!(fsm.promote_quarantined_with_witness(dev, root_base, w));
        }
        assert_eq!(fsm.total_entries(), MAX_SESSION_GATE_PEERS);

        // Unauthenticated flood of 64 new quarantined connection attempts MUST be rejected
        // (`SESSION_SLOT_REJECT_ALL_ACTIVE = 3`) without evicting any verified Active session!
        for _ in 0..64 {
            assert_eq!(
                fsm.admit_new_quarantined_slot(),
                crate::verified_fabric_fsm::SESSION_SLOT_REJECT_ALL_ACTIVE
            );
            assert_eq!(fsm.total_entries(), MAX_SESSION_GATE_PEERS);
        }

        // Transitioning 1 Active slot to Revoked immediately allows 1 new Quarantined link by evicting that Revoked slot.
        fsm.transition_active_to_revoked();
        assert_eq!(
            fsm.admit_new_quarantined_slot(),
            SESSION_SLOT_EVICT_OLDEST_REVOKED
        );
        assert_eq!(fsm.total_entries(), MAX_SESSION_GATE_PEERS);

        // With 255 Active + 1 Quarantined and 0 Revoked, another new link evicts the Quarantined slot!
        assert_eq!(
            fsm.admit_new_quarantined_slot(),
            SESSION_SLOT_EVICT_OLDEST_QUARANTINED
        );
        assert_eq!(fsm.total_entries(), MAX_SESSION_GATE_PEERS);
    }

    #[test]
    fn session_gate_quarantine_fifo_eviction_and_disconnected_45s_reaper() {
        let mut table = SessionGateTable::new();
        let ep = EndpointSpec::try_from_str("127.0.0.1:41055").unwrap();
        let id_of = |i: u16| {
            let mut b = [0u8; 32];
            b[..2].copy_from_slice(&i.to_be_bytes());
            DeviceId::from_raw_bytes(b)
        };

        // Fill 256 quarantined slots (0..256) with zero revoked entries.
        for i in 0u16..256 {
            assert!(!table.on_link_connected(
                id_of(i),
                ep.clone(),
                PairModeKind::StandingContact
            ));
        }
        assert_eq!(table.entries.len(), MAX_SESSION_GATE_PEERS);

        // Connecting 256..260 with 0 revoked slots evicts 0..4 in exact FIFO order!
        for extra in 256u16..260 {
            assert!(!table.on_link_connected(
                id_of(extra),
                ep.clone(),
                PairModeKind::StandingContact
            ));
            let evicted_idx = extra - 256;
            assert!(!table.has_entry(id_of(evicted_idx)));
            assert!(table.has_entry(id_of(extra)));
            assert_eq!(table.entries.len(), MAX_SESSION_GATE_PEERS);
        }

        // Disconnected quarantined links defer before 45s and reap cleanly past 45s!
        let empty_connected: HashSet<DeviceId> = HashSet::new();
        let t_base = table.next_quarantined_retry_instant().unwrap();
        let (due_early, stalled_early) =
            table.poll_due_quarantined_retries(t_base + Duration::from_secs(10), &empty_connected, &empty_connected);
        assert!(due_early.is_empty() && stalled_early.is_empty());
        assert_eq!(table.entries.len(), MAX_SESSION_GATE_PEERS);

        let (due_reap, stalled_reap) =
            table.poll_due_quarantined_retries(t_base + Duration::from_secs(50), &empty_connected, &empty_connected);
        assert!(due_reap.is_empty() && stalled_reap.is_empty());
        assert_eq!(table.entries.len(), 0);
        assert!(!table.has_quarantined_links());
    }

    #[test]
    fn multi_device_constellation_presence_merges_limbs_and_respects_policy_overrides() {
        let (local_rid, local_m) = make_local_manifest();
        let (root_vk, root_sk, _) = generate_suite03_identity_keys().unwrap();
        let peer_rid = root_vk.derive_root_id();
        let (d_phone, vk_phone, _) = generate_device_transport_keys().unwrap();
        let (d_laptop, vk_laptop, _) = generate_device_transport_keys().unwrap();

        let manifest = SignedDeviceManifest::sign(
            *peer_rid.as_bytes(),
            root_vk.as_bytes().to_vec(),
            root_sk.as_bytes(),
            4,
            1_000,
            vec![
                ConstellationDeviceEntry {
                    device_id: *d_phone.as_bytes(),
                    device_sig_vk: vk_phone.as_bytes().to_vec(),
                    static_kem_ek: vec![0x21; 32],
                    preimage_anchor_24: [0x31; 24],
                    label: "Phone".into(),
                    added_hlc_ms: 500,
                    cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                    posture_tier: HardwarePostureTier::HardwareTee,
                    platform_cred_cbor: None,
                },
                ConstellationDeviceEntry {
                    device_id: *d_laptop.as_bytes(),
                    device_sig_vk: vk_laptop.as_bytes().to_vec(),
                    static_kem_ek: vec![0x22; 32],
                    preimage_anchor_24: [0x32; 24],
                    label: "Laptop".into(),
                    added_hlc_ms: 600,
                    cap_rights: mycelium_caps::CAP_PRESET_RESTRICTED_DEVICE,
                    posture_tier: HardwarePostureTier::UnattestedSoftware,
                    platform_cred_cbor: None,
                },
            ],
            Vec::new(),
        )
        .unwrap();

        let mut table = SessionGateTable::new();
        let ep_phone = EndpointSpec::try_from_str("127.0.0.1:41101").unwrap();
        let ep_laptop = EndpointSpec::try_from_str("127.0.0.1:41102").unwrap();
        assert!(!table.on_link_connected(d_phone, ep_phone, PairModeKind::SoftBridge));
        assert!(!table.on_link_connected(d_laptop, ep_laptop, PairModeKind::StandingContact));

        let blocked = BTreeSet::new();
        let revoked = HashSet::new();
        let mut soft = BTreeSet::new();
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &soft,
        };
        let hello = make_hello(peer_rid, &manifest, true);
        assert!(matches!(
            table.admit_hello(d_phone, &hello, None, &policy),
            SessionAdmitOutcome::Admitted { .. }
        ));
        assert!(matches!(
            table.admit_hello(d_laptop, &hello, Some(&manifest), &policy),
            SessionAdmitOutcome::Admitted { .. }
        ));

        let online: HashSet<DeviceId> = [d_phone].into_iter().collect();
        let mut contact_roots = HashMap::new();
        contact_roots.insert(peer_rid, vec![local_rid]);
        let mut manifest_dev_counts = HashMap::new();
        manifest_dev_counts.insert(peer_rid, DeviceCount::new(2));

        let snap = table.build_presence_snapshot(
            &online,
            &blocked,
            &revoked,
            &soft,
            &contact_roots,
            &manifest_dev_counts,
        );
        let pres = snap.get(&peer_rid).expect("merged principal presence");
        assert_eq!(pres.online, OnlineStatus::Online);
        assert_eq!(pres.mode, PairModeKind::StandingContact);
        assert_eq!(pres.device_ids.len(), 2);
        assert!(pres.device_ids.contains(&d_phone) && pres.device_ids.contains(&d_laptop));
        assert_eq!(pres.active_contact_roots, vec![local_rid]);

        // Applying contact policy with peer_rid in soft_bridge_roots downgrades mode; removing promotes.
        soft.insert(peer_rid);
        table.apply_contact_policy(&soft, InboundInviteQuarantine::AcceptAsStanding);
        assert_eq!(table.verified_session(d_phone).unwrap().mode(), PairModeKind::SoftBridge);
        assert_eq!(table.verified_session(d_laptop).unwrap().mode(), PairModeKind::SoftBridge);

        soft.clear();
        table.apply_contact_policy(&soft, InboundInviteQuarantine::AcceptAsStanding);
        assert_eq!(table.verified_session(d_phone).unwrap().mode(), PairModeKind::StandingContact);
        assert_eq!(table.verified_session(d_laptop).unwrap().mode(), PairModeKind::StandingContact);

        // Revoking all limbs of peer_rid immediately transitions both active limbs to terminal Revoked!
        table.mark_device_revoked(d_phone);
        table.mark_device_revoked(d_laptop);
        assert!(table.verified_session(d_phone).is_none());
        assert!(table.verified_session(d_laptop).is_none());
        assert_eq!(table.verified_sessions().count(), 0);
    }

    #[test]
    fn quarantined_soft_bridge_session_remains_soft_across_policy_flushes_until_explicit_promotion() {
        let mut table = SessionGateTable::new();
        let (local_rid, local_m) = make_local_manifest();
        let (peer_rid, peer_did, _peer_vk, peer_m) = make_signed_manifest(1, true, false);
        let ep = EndpointSpec::try_from_str("127.0.0.1:41201").unwrap();

        assert!(!table.on_link_connected(peer_did, ep, PairModeKind::SoftBridge));
        let blocked = BTreeSet::new();
        let revoked = HashSet::new();
        let empty_soft = BTreeSet::new();
        let policy = SessionPolicyContext {
            local_root_id: local_rid,
            local_device_manifest: &local_m,
            blocked_roots: &blocked,
            revoked_roots: &revoked,
            soft_bridge_roots: &empty_soft,
        };
        let hello = make_hello(peer_rid, &peer_m, true);
        assert!(matches!(
            table.admit_hello(peer_did, &hello, None, &policy),
            SessionAdmitOutcome::Admitted { .. }
        ));
        assert_eq!(
            table.verified_session(peer_did).unwrap().mode(),
            PairModeKind::SoftBridge
        );

        // Stale empty `soft_bridge_roots` policy flush under `QuarantineUntilAccepted` MUST NOT auto-promote!
        let promoted =
            table.apply_contact_policy(&empty_soft, InboundInviteQuarantine::QuarantineUntilAccepted);
        assert!(promoted.is_empty());
        assert_eq!(
            table.verified_session(peer_did).unwrap().mode(),
            PairModeKind::SoftBridge
        );

        let online: HashSet<DeviceId> = [peer_did].into_iter().collect();
        let snap_pre = table.build_presence_snapshot(
            &online,
            &blocked,
            &revoked,
            &empty_soft,
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(
            snap_pre.get(&peer_rid).map(|p| p.mode),
            Some(PairModeKind::SoftBridge)
        );

        // Explicit `promote_root_to_standing` promotes to `StandingContact`.
        table.promote_root_to_standing(peer_rid);
        let snap_post = table.build_presence_snapshot(
            &online,
            &blocked,
            &revoked,
            &empty_soft,
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(
            snap_post.get(&peer_rid).map(|p| p.mode),
            Some(PairModeKind::StandingContact)
        );
    }
}
