// SPDX-License-Identifier: AGPL-3.0-or-later
//! Decoupled Identity Sigchain (`UserRootId` vs `PeerId`) and 90-day

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CryptoError;
use crate::substrate::{SuiteId, substrate_for_suite};

/// 90-day rejuvenation cut in seconds (`90 * 24 * 60 * 60 = 7,776,000 s`).
pub use crate::verified_crypto::{
    MAX_ACTIVE_SIGCHAIN_DEVICES, MAX_SIGCHAIN_DEVICES, MAX_SIGCHAIN_LINKS, REJUVENATION_CUT_SECS,
    VerifiedSigchainMachine,
};

/// Application context string passed to `CryptoSubstrate::sig_sign` / `sig_verify`
pub const SIGCHAIN_LINK_APP_CTX: &[u8] = b"mycelium-v1-sigchain-link";

/// Sovereign Root Identity: `BLAKE3("mycelium-v1-user-root" || genesis_suite01_vk)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UserRootId(pub [u8; 32]);

impl UserRootId {
    /// Compute [`UserRootId`] from the genesis Suite `0x01` composite verifying key.
    #[must_use]
    pub fn from_genesis_vk(genesis_suite01_vk: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"mycelium-v1-user-root");
        hasher.update(genesis_suite01_vk);
        Self(*hasher.finalize().as_bytes())
    }
}

/// Autonomous Device-AS Identity: `BLAKE3("mycelium-v1-device-as" || device_genesis_vk)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    /// Compute [`PeerId`] from the device's genesis composite verifying key.
    #[must_use]
    pub fn from_device_vk(device_genesis_vk: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"mycelium-v1-device-as");
        hasher.update(device_genesis_vk);
        Self(*hasher.finalize().as_bytes())
    }
}

/// Lifecycle state of an enrolled sub-device at evaluation time.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStatus {
    Active,
    ReadOnlyArchival,
    Revoked,
}

impl DeviceStatus {
    const fn to_code(self) -> u8 {
        match self {
            Self::Active => crate::verified_crypto::DEVICE_STATUS_ACTIVE,
            Self::ReadOnlyArchival => crate::verified_crypto::DEVICE_STATUS_READ_ONLY_ARCHIVAL,
            Self::Revoked => crate::verified_crypto::DEVICE_STATUS_REVOKED,
        }
    }

    const fn from_code(code: u8) -> Self {
        match code {
            crate::verified_crypto::DEVICE_STATUS_READ_ONLY_ARCHIVAL => Self::ReadOnlyArchival,
            crate::verified_crypto::DEVICE_STATUS_REVOKED => Self::Revoked,
            _ => Self::Active,
        }
    }

    /// Absorbing semilattice join (`Active < ReadOnlyArchival < Revoked`).
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self::from_code(VerifiedSigchainMachine::join_device_status(
            self.to_code(),
            other.to_code(),
        ))
    }
}

/// Canonical sigchain enrollment state of a device (`Revoked` is absorbing; active vs archival
/// decay is derived purely from `last_endorsed_at` and evaluation timestamp via [`EnrolledDevice::status_at`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceEnrollmentState {
    Enrolled { last_endorsed_at: u64 },
    Revoked,
}

impl DeviceEnrollmentState {
    const fn to_status_code(self) -> u8 {
        match self {
            Self::Enrolled { .. } => crate::verified_crypto::DEVICE_STATUS_ACTIVE,
            Self::Revoked => crate::verified_crypto::DEVICE_STATUS_REVOKED,
        }
    }
}

/// Snapshot of an enrolled device derived from evaluating an [`IdentitySigchain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledDevice {
    pub device_id: PeerId,
    #[serde(with = "serde_bytes")]
    pub device_vk: Vec<u8>,
    pub device_suite_id: u8,
    pub label: String,
    pub enrolled_at: u64,
    pub enrollment: DeviceEnrollmentState,
}

impl EnrolledDevice {
    /// Derive [`DeviceStatus`] at `now_unix_s` without storing a desyncable cached status field.
    #[must_use]
    pub fn status_at(&self, now_unix_s: u64) -> DeviceStatus {
        let last_endorsed_at = match self.enrollment {
            DeviceEnrollmentState::Enrolled { last_endorsed_at } => last_endorsed_at,
            DeviceEnrollmentState::Revoked => self.enrolled_at,
        };
        let code = VerifiedSigchainMachine::eval_device_status(
            self.enrollment.to_status_code(),
            last_endorsed_at,
            now_unix_s,
        );
        DeviceStatus::from_code(code)
    }

    /// Returns `true` iff the device has been permanently revoked on the sigchain.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        matches!(self.enrollment, DeviceEnrollmentState::Revoked)
    }

    /// Returns the most recent endorsement timestamp if the device is not revoked.
    #[must_use]
    pub const fn last_endorsed_at(&self) -> Option<u64> {
        match self.enrollment {
            DeviceEnrollmentState::Enrolled { last_endorsed_at } => Some(last_endorsed_at),
            DeviceEnrollmentState::Revoked => None,
        }
    }
}

/// Action carried by a [`SigchainLink`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainAction {
    GenesisRoot {
        #[serde(with = "serde_bytes")]
        root_vk: Vec<u8>,
    },
    EnrollDevice {
        device_id: PeerId,
        #[serde(with = "serde_bytes")]
        device_vk: Vec<u8>,
        device_suite_id: u8,
        label: String,
    },
    RejuvenateDevice {
        device_id: PeerId,
    },
    RevokeDevice {
        device_id: PeerId,
        reason: String,
    },
    RotateSubstrate {
        new_suite_id: u8,
        #[serde(with = "serde_bytes")]
        new_root_vk: Vec<u8>,
    },
    SetRecoveryQuorum {
        threshold: u8,
        total_shares: u8,
        guardian_ids: Vec<UserRootId>,
    },
    PublishInboxKem {
        suite_id: u8,
        #[serde(with = "serde_bytes")]
        ek_inbox: Vec<u8>,
        valid_until_unix_s: u64,
    },
}

#[derive(Serialize)]
struct SigchainLinkPayload<'a> {
    seq: u64,
    prev_hash: &'a [u8; 32],
    timestamp: u64,
    suite_id: u8,
    action: &'a ChainAction,
}

/// A single signed link in an append-only CBOR [`IdentitySigchain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigchainLink {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub timestamp: u64,
    pub suite_id: u8,
    pub action: ChainAction,
    #[serde(with = "serde_bytes")]
    pub root_sig: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    pub device_cosig: Option<Vec<u8>>,
}

impl SigchainLink {
    /// Serialize the canonical unsigned payload of this link to CBOR bytes.
    pub fn canonical_payload_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let payload = SigchainLinkPayload { seq: self.seq, prev_hash: &self.prev_hash,
            timestamp: self.timestamp, suite_id: self.suite_id, action: &self.action, };
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&payload, &mut buf).map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        Ok(buf)
    }
    /// Encode the complete [`SigchainLink`] to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(self, &mut buf).map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        Ok(buf)
    }
    /// Decode a [`SigchainLink`] from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CryptoError> {
        ciborium::de::from_reader(bytes).map_err(|e| CryptoError::SerializationError(e.to_string()))
    }
    /// Compute the domain-separated BLAKE3 hash of this full CBOR-encoded link.
    pub fn link_hash(&self) -> Result<[u8; 32], CryptoError> {
        let cbor = self.to_cbor()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"mycelium-v1-sigchain-hash");
        hasher.update(&cbor);
        Ok(*hasher.finalize().as_bytes())
    }
}

fn count_active_devices(devices: &BTreeMap<PeerId, EnrolledDevice>, at_unix_s: u64) -> usize {
    devices
        .values()
        .filter(|d| d.status_at(at_unix_s) == DeviceStatus::Active)
        .count()
}

/// Verified state produced by [`IdentitySigchain::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedSigchain {
    pub root_id: UserRootId,
    active_root_suite: SuiteId,
    active_root_vk: Vec<u8>,
    head_seq: u64,
    head_hash: [u8; 32],
    evaluated_at_unix_s: u64,
    devices: BTreeMap<PeerId, EnrolledDevice>,
    recovery_quorum: Option<(u8, u8, Vec<UserRootId>)>,
    latest_inbox_kem: Option<(u8, Vec<u8>, u64)>,
}

impl EvaluatedSigchain {
    /// Return the sovereign [`UserRootId`] derived from the genesis link.
    #[inline]
    #[must_use]
    pub const fn root_id(&self) -> UserRootId {
        self.root_id
    }

    /// Return the active root cryptographic suite after evaluating all rotations.
    #[inline]
    #[must_use]
    pub const fn active_root_suite(&self) -> SuiteId {
        self.active_root_suite
    }

    /// Borrow the active root composite verifying key bytes.
    #[inline]
    #[must_use]
    pub fn active_root_vk(&self) -> &[u8] {
        &self.active_root_vk
    }

    /// Return the sequence number of the head sigchain link (`< MAX_SIGCHAIN_LINKS`).
    #[inline]
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Borrow the 32-byte BLAKE3 link hash of the head sigchain link.
    #[inline]
    #[must_use]
    pub const fn head_hash(&self) -> &[u8; 32] {
        &self.head_hash
    }

    /// Return the Unix timestamp at which this sigchain snapshot was evaluated.
    #[inline]
    #[must_use]
    pub const fn evaluated_at_unix_s(&self) -> u64 {
        self.evaluated_at_unix_s
    }

    /// Borrow the bounded map of enrolled devices (`<= MAX_SIGCHAIN_DEVICES = 64`).
    #[inline]
    #[must_use]
    pub const fn devices(&self) -> &BTreeMap<PeerId, EnrolledDevice> {
        &self.devices
    }

    /// Look up an enrolled device record by [`PeerId`].
    #[inline]
    #[must_use]
    pub fn device(&self, peer_id: &PeerId) -> Option<&EnrolledDevice> {
        self.devices.get(peer_id)
    }

    /// Return the number of currently active devices at `evaluated_at_unix_s` (`<= 16`).
    #[must_use]
    pub fn active_device_count(&self) -> usize {
        count_active_devices(&self.devices, self.evaluated_at_unix_s)
    }

    /// Borrow the active guardian recovery quorum `(threshold, total_shares, guardian_ids)`, if set.
    #[must_use]
    pub fn recovery_quorum(&self) -> Option<(u8, u8, &[UserRootId])> {
        self.recovery_quorum
            .as_ref()
            .map(|(k, n, ids)| (*k, *n, ids.as_slice()))
    }

    /// Borrow the latest published weekly inbox KEM `(suite_id, ek_inbox, valid_until_unix_s)`, if set.
    #[must_use]
    pub fn latest_inbox_kem(&self) -> Option<(u8, &[u8], u64)> {
        self.latest_inbox_kem
            .as_ref()
            .map(|(s, ek, until)| (*s, ek.as_slice(), *until))
    }

    /// Return the computed [`DeviceStatus`] for `peer_id` at `self.evaluated_at_unix_s`, or `None` if never enrolled.
    #[must_use]
    pub fn device_status(&self, peer_id: &PeerId) -> Option<DeviceStatus> {
        self.device_status_at(peer_id, self.evaluated_at_unix_s)
    }

    /// Return the derived [`DeviceStatus`] for `peer_id` at arbitrary timestamp `now_unix_s`.
    #[must_use]
    pub fn device_status_at(&self, peer_id: &PeerId, now_unix_s: u64) -> Option<DeviceStatus> {
        self.devices.get(peer_id).map(|d| d.status_at(now_unix_s))
    }
}

#[derive(Deserialize)]
struct IdentitySigchainRaw {
    links: Vec<SigchainLink>,
}

/// Append-only CBOR Identity Sigchain bounded to [`MAX_SIGCHAIN_LINKS`] (`1,024`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IdentitySigchain {
    links: Vec<SigchainLink>,
}

impl<'de> Deserialize<'de> for IdentitySigchain {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = IdentitySigchainRaw::deserialize(deserializer)?;
        if !VerifiedSigchainMachine::admit_raw_chain_capacity(raw.links.len()) {
            return Err(serde::de::Error::custom(format!(
                "sigchain length {} exceeds MAX_SIGCHAIN_LINKS ({MAX_SIGCHAIN_LINKS})",
                raw.links.len()
            )));
        }
        Ok(Self { links: raw.links })
    }
}

impl IdentitySigchain {
    /// Borrow the verified bounded slice of sigchain links (`<= MAX_SIGCHAIN_LINKS`).
    #[inline]
    #[must_use]
    pub fn links(&self) -> &[SigchainLink] {
        &self.links
    }

    /// Create a new [`IdentitySigchain`] with a signed `GenesisRoot` link (`Suite 0x01`).
    pub fn new_with_genesis(root_vk: Vec<u8>, root_sk: &[u8], timestamp: u64) -> Result<Self, CryptoError> {
        let substrate = substrate_for_suite(SuiteId::Frodo1344SlhSha2.as_byte())?;
        let mut link = SigchainLink {
            seq: 0,
            prev_hash: [0u8; 32],
            timestamp,
            suite_id: SuiteId::Frodo1344SlhSha2.as_byte(),
            action: ChainAction::GenesisRoot { root_vk },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        let payload = link.canonical_payload_cbor()?;
        link.root_sig = substrate.sig_sign(root_sk, &payload, SIGCHAIN_LINK_APP_CTX)?;
        Ok(Self { links: vec![link] })
    }
    /// Append a pre-built, signed link after verifying the resulting chain at `link.timestamp`.
    pub fn append_link(&mut self, link: SigchainLink) -> Result<(), CryptoError> {
        if !VerifiedSigchainMachine::admit_raw_chain_capacity(self.links.len().saturating_add(1)) {
            return Err(CryptoError::SigchainError(format!(
                "sigchain exceeds MAX_SIGCHAIN_LINKS ({MAX_SIGCHAIN_LINKS})"
            )));
        }
        let eval_time = link.timestamp;
        self.links.push(link);
        if let Err(e) = self.evaluate(eval_time) {
            self.links.pop();
            return Err(e);
        }
        Ok(())
    }
    /// Build, dual-sign, and append an `EnrollDevice` link.
    pub fn enroll_device(&mut self, root_sk: &[u8], device_vk: Vec<u8>, device_sk: &[u8],
        device_suite_id: SuiteId, label: impl Into<String>, timestamp: u64) -> Result<PeerId, CryptoError> {
        let state = self.evaluate(timestamp)?;
        let device_id = PeerId::from_device_vk(&device_vk);
        let mut link = SigchainLink {
            seq: state.head_seq + 1,
            prev_hash: state.head_hash,
            timestamp,
            suite_id: state.active_root_suite.as_byte(),
            action: ChainAction::EnrollDevice {
                device_id,
                device_vk,
                device_suite_id: device_suite_id.as_byte(), label: label.into(),
            },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        let payload = link.canonical_payload_cbor()?;
        let root_sub = substrate_for_suite(state.active_root_suite.as_byte())?;
        let dev_sub = substrate_for_suite(device_suite_id.as_byte())?;
        link.root_sig = root_sub.sig_sign(root_sk, &payload, SIGCHAIN_LINK_APP_CTX)?;
        link.device_cosig = Some(dev_sub.sig_sign(device_sk, &payload, SIGCHAIN_LINK_APP_CTX)?);
        self.append_link(link)?;
        Ok(device_id)
    }
    /// Build, sign, and append a `RejuvenateDevice` link.
    pub fn rejuvenate_device(&mut self, root_sk: &[u8], device_id: PeerId,
        timestamp: u64) -> Result<(), CryptoError> {
        self.append_root_signed_action(
            root_sk,
            ChainAction::RejuvenateDevice { device_id },
            timestamp,
        )
    }
    /// Build, sign, and append a `RevokeDevice` link.
    pub fn revoke_device(&mut self, root_sk: &[u8], device_id: PeerId, reason: impl Into<String>,
        timestamp: u64) -> Result<(), CryptoError> {
        self.append_root_signed_action(root_sk, ChainAction::RevokeDevice { device_id, reason: reason.into(),
            },
            timestamp,
        )
    }
    /// Build, dual-sign, and append a `RotateSubstrate` link.
    pub fn rotate_substrate(&mut self, old_root_sk: &[u8], new_suite_id: SuiteId, new_root_vk: Vec<u8>,
        new_root_sk: &[u8], timestamp: u64) -> Result<(), CryptoError> {
        let state = self.evaluate(timestamp)?;
        let mut link = SigchainLink {
            seq: state.head_seq + 1,
            prev_hash: state.head_hash,
            timestamp,
            suite_id: state.active_root_suite.as_byte(),
            action: ChainAction::RotateSubstrate { new_suite_id: new_suite_id.as_byte(), new_root_vk },
            root_sig: Vec::new(),
            device_cosig: None,
        };
        let payload = link.canonical_payload_cbor()?;
        let old_sub = substrate_for_suite(state.active_root_suite.as_byte())?;
        let new_sub = substrate_for_suite(new_suite_id.as_byte())?;
        link.root_sig = old_sub.sig_sign(old_root_sk, &payload, SIGCHAIN_LINK_APP_CTX)?;
        link.device_cosig = Some(new_sub.sig_sign(new_root_sk, &payload, SIGCHAIN_LINK_APP_CTX)?);
        self.append_link(link)
    }
    /// Build, sign, and append a `SetRecoveryQuorum` link.
    pub fn set_recovery_quorum(&mut self, root_sk: &[u8], threshold: u8, total_shares: u8,
        guardian_ids: Vec<UserRootId>, timestamp: u64) -> Result<(), CryptoError> {
        self.append_root_signed_action(
            root_sk,
            ChainAction::SetRecoveryQuorum { threshold, total_shares, guardian_ids },
            timestamp,
        )
    }
    /// Build, sign, and append a `PublishInboxKem` link.
    pub fn publish_inbox_kem(&mut self, root_sk: &[u8], suite_id: SuiteId, ek_inbox: Vec<u8>,
        valid_until_unix_s: u64, timestamp: u64) -> Result<(), CryptoError> {
        self.append_root_signed_action(root_sk, ChainAction::PublishInboxKem { suite_id: suite_id.as_byte(),
                ek_inbox,
                valid_until_unix_s,
            },
            timestamp,
        )
    }
    fn append_root_signed_action(&mut self, root_sk: &[u8], action: ChainAction,
        timestamp: u64) -> Result<(), CryptoError> {
        let state = self.evaluate(timestamp)?;
        let mut link = SigchainLink {
            seq: state.head_seq + 1,
            prev_hash: state.head_hash,
            timestamp,
            suite_id: state.active_root_suite.as_byte(), action, root_sig: Vec::new(),
            device_cosig: None,
        };
        let payload = link.canonical_payload_cbor()?;
        let root_sub = substrate_for_suite(state.active_root_suite.as_byte())?;
        link.root_sig = root_sub.sig_sign(root_sk, &payload, SIGCHAIN_LINK_APP_CTX)?;
        self.append_link(link)
    }
    /// Serialize the entire sigchain to CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(self, &mut buf).map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        Ok(buf)
    }
    /// Deserialize a sigchain from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CryptoError> {
        ciborium::de::from_reader(bytes).map_err(|e| CryptoError::SerializationError(e.to_string()))
    }
    /// Evaluate and cryptographically verify the entire sigchain as of `now_unix_s`.
    pub fn evaluate(&self, now_unix_s: u64) -> Result<EvaluatedSigchain, CryptoError> {
        if !VerifiedSigchainMachine::admit_raw_chain_capacity(self.links.len()) {
            return Err(CryptoError::SigchainError(format!(
                "sigchain length {} exceeds MAX_SIGCHAIN_LINKS ({MAX_SIGCHAIN_LINKS})",
                self.links.len()
            )));
        }
        let mut machine = VerifiedSigchainMachine::new_empty();
        debug_assert_eq!(machine.potential(), 0);
        let Some(genesis) = self.links.first() else {
            return Err(CryptoError::SigchainError("sigchain is empty".into()));
        };
        if genesis.seq != 0 || genesis.prev_hash != [0u8; 32] {
            return Err(CryptoError::SigchainError("genesis link must have seq == 0 and zero prev_hash".into(),
            ));
        }
        let genesis_suite = SuiteId::from_byte(genesis.suite_id)?;
        if !machine.admit_genesis(genesis.seq, genesis_suite.as_byte(), genesis.timestamp) {
            return Err(CryptoError::SigchainError("genesis link must use Suite 0x01".into(),
            ));
        }
        let ChainAction::GenesisRoot { root_vk } = &genesis.action else {
            return Err(CryptoError::SigchainError("link 0 must be GenesisRoot".into(),
            ));
        };
        let genesis_payload = genesis.canonical_payload_cbor()?;
        let genesis_sub = substrate_for_suite(genesis_suite.as_byte())?;
        if !genesis_sub.sig_verify(root_vk, &genesis_payload, &genesis.root_sig, SIGCHAIN_LINK_APP_CTX) {
            return Err(CryptoError::SigchainError("genesis root signature verification failed".into(),
            ));
        }
        let root_id = UserRootId::from_genesis_vk(root_vk);
        let mut active_root_suite = genesis_suite;
        let mut active_root_vk = root_vk.clone();
        let mut prev_hash = genesis.link_hash()?;
        let mut prev_timestamp = genesis.timestamp;
        let mut devices: BTreeMap<PeerId, EnrolledDevice> = BTreeMap::new();
        let mut recovery_quorum: Option<(u8, u8, Vec<UserRootId>)> = None;
        let mut latest_inbox_kem: Option<(u8, Vec<u8>, u64)> = None;
        for (idx, link) in self.links.iter().enumerate().skip(1) {
            let link_suite = SuiteId::from_byte(link.suite_id)?;
            if !machine.admit_next_link_header(link.seq, link.timestamp, link_suite.as_byte()) {
                if link.seq != idx as u64 {
                    return Err(CryptoError::SigchainError(format!(
                        "non-contiguous seq: expected {idx}, got {}",
                        link.seq
                    )));
                }
                if link.timestamp < prev_timestamp {
                    return Err(CryptoError::SigchainError(format!(
                        "timestamp regression at seq {}",
                        link.seq
                    )));
                }
                if link_suite != active_root_suite {
                    return Err(CryptoError::SigchainError(format!(
                        "suite_id mismatch at seq {}: expected {:?}, got {:?}",
                        link.seq, active_root_suite, link_suite
                    )));
                }
                return Err(CryptoError::SigchainError(format!(
                    "sigchain exceeds MAX_SIGCHAIN_LINKS ({MAX_SIGCHAIN_LINKS})"
                )));
            }
            if link.prev_hash != prev_hash {
                return Err(CryptoError::SigchainError(format!(
                    "prev_hash mismatch at seq {}",
                    link.seq
                )));
            }
            let payload = link.canonical_payload_cbor()?;
            let root_sub = substrate_for_suite(active_root_suite.as_byte())?;
            if !root_sub.sig_verify(&active_root_vk, &payload, &link.root_sig, SIGCHAIN_LINK_APP_CTX) {
                return Err(CryptoError::SigchainError(format!(
                    "invalid root_sig at seq {}",
                    link.seq
                )));
            }
            match &link.action {
                ChainAction::GenesisRoot { .. } => {
                    return Err(CryptoError::SigchainError("duplicate GenesisRoot action".into(),
                    ));
                }
                ChainAction::EnrollDevice {
                    device_id,
                    device_vk,
                    device_suite_id,
                    label,
                } => {
                    let expected_peer_id = PeerId::from_device_vk(device_vk);
                    if *device_id != expected_peer_id {
                        return Err(CryptoError::SigchainError(
                            "device_id does not match PeerId::from_device_vk(device_vk)".into(),
                        ));
                    }
                    if devices.contains_key(device_id) {
                        return Err(CryptoError::SigchainError("device already enrolled".into(),
                        ));
                    }
                    let active_before = count_active_devices(&devices, link.timestamp);
                    if !machine.admit_enroll_device(active_before) {
                        if devices.len() >= MAX_SIGCHAIN_DEVICES {
                            return Err(CryptoError::SigchainError(format!(
                                "sigchain exceeds MAX_SIGCHAIN_DEVICES ({MAX_SIGCHAIN_DEVICES})"
                            )));
                        }
                        return Err(CryptoError::SigchainError(format!(
                            "sigchain exceeds MAX_ACTIVE_SIGCHAIN_DEVICES ({MAX_ACTIVE_SIGCHAIN_DEVICES})"
                        )));
                    }
                    let dev_suite = SuiteId::from_byte(*device_suite_id)?;
                    let Some(cosig) = &link.device_cosig else {
                        return Err(CryptoError::SigchainError("EnrollDevice requires device_cosig".into(),
                        ));
                    };
                    let dev_sub = substrate_for_suite(dev_suite.as_byte())?;
                    if !dev_sub.sig_verify(device_vk, &payload, cosig, SIGCHAIN_LINK_APP_CTX) {
                        return Err(CryptoError::SigchainError(
                            "EnrollDevice device_cosig verification failed".into(),
                        ));
                    }
                    devices.insert(
                        *device_id,
                        EnrolledDevice {
                            device_id: *device_id,
                            device_vk: device_vk.clone(),
                            device_suite_id: *device_suite_id,
                            label: label.clone(),
                            enrolled_at: link.timestamp,
                            enrollment: DeviceEnrollmentState::Enrolled {
                                last_endorsed_at: link.timestamp,
                            },
                        },
                    );
                }
                ChainAction::RejuvenateDevice { device_id } => {
                    let active_before = count_active_devices(&devices, link.timestamp);
                    let Some(dev) = devices.get_mut(device_id) else {
                        return Err(CryptoError::SigchainError("cannot rejuvenate unknown device".into(),
                        ));
                    };
                    let status_code = dev.enrollment.to_status_code();
                    let was_active = dev.status_at(link.timestamp) == DeviceStatus::Active;
                    if !VerifiedSigchainMachine::can_rejuvenate_status(status_code) {
                        return Err(CryptoError::SigchainError("cannot rejuvenate a revoked device".into(),
                        ));
                    }
                    if !machine.admit_rejuvenate_device(status_code, active_before, was_active) {
                        return Err(CryptoError::SigchainError(format!(
                            "rejuvenation exceeds MAX_ACTIVE_SIGCHAIN_DEVICES ({MAX_ACTIVE_SIGCHAIN_DEVICES})"
                        )));
                    }
                    dev.enrollment = DeviceEnrollmentState::Enrolled {
                        last_endorsed_at: link.timestamp,
                    };
                }
                ChainAction::RevokeDevice { device_id, .. } => {
                    let Some(dev) = devices.get_mut(device_id) else {
                        return Err(CryptoError::SigchainError("cannot revoke unknown device".into(),
                        ));
                    };
                    dev.enrollment = DeviceEnrollmentState::Revoked;
                    let active_after = count_active_devices(&devices, link.timestamp);
                    if !machine.admit_revoke_device(active_after) {
                        return Err(CryptoError::SigchainError(
                            "sigchain device state invariant violated on RevokeDevice".into(),
                        ));
                    }
                }
                ChainAction::RotateSubstrate {
                    new_suite_id,
                    new_root_vk,
                } => {
                    let new_suite = SuiteId::from_byte(*new_suite_id)?;
                    let Some(cosig) = &link.device_cosig else {
                        return Err(CryptoError::SigchainError(
                            "RotateSubstrate requires new-root device_cosig".into(),
                        ));
                    };
                    let new_sub = substrate_for_suite(new_suite.as_byte())?;
                    if !new_sub.sig_verify(new_root_vk, &payload, cosig, SIGCHAIN_LINK_APP_CTX) {
                        return Err(CryptoError::SigchainError(
                            "RotateSubstrate new-root co-signature verification failed".into(),
                        ));
                    }
                    if !machine.admit_rotate_substrate(new_suite.as_byte()) {
                        return Err(CryptoError::SigchainError(
                            "RotateSubstrate rejected by VerifiedSigchainMachine".into(),
                        ));
                    }
                    active_root_suite = new_suite;
                    active_root_vk = new_root_vk.clone();
                }
                ChainAction::SetRecoveryQuorum {
                    threshold,
                    total_shares,
                    guardian_ids,
                } => {
                    if *threshold < 1 || *threshold > *total_shares || guardian_ids.len() != *total_shares as usize
                    {
                        return Err(CryptoError::SigchainError("invalid SetRecoveryQuorum parameters".into(),
                        ));
                    }
                    recovery_quorum = Some((*threshold, *total_shares, guardian_ids.clone()));
                }
                ChainAction::PublishInboxKem {
                    suite_id,
                    ek_inbox,
                    valid_until_unix_s,
                } => {
                    let _ = SuiteId::from_byte(*suite_id)?;
                    if ek_inbox.is_empty() {
                        return Err(CryptoError::SigchainError(
                            "PublishInboxKem ek_inbox must not be empty".into(),
                        ));
                    }
                    latest_inbox_kem = Some((*suite_id, ek_inbox.clone(), *valid_until_unix_s));
                }
            }
            prev_hash = link.link_hash()?;
            prev_timestamp = link.timestamp;
        }
        let final_active = count_active_devices(&devices, now_unix_s);
        if !machine.finalize_evaluation(devices.len(), final_active) {
            return Err(CryptoError::SigchainError(format!(
                "evaluated sigchain exceeds device limits (total={}, active={final_active})",
                devices.len()
            )));
        }
        debug_assert_eq!(machine.link_count(), self.links.len());
        debug_assert_eq!(machine.total_devices(), devices.len());
        debug_assert_eq!(machine.active_devices(), final_active);
        Ok(EvaluatedSigchain {
            root_id,
            active_root_suite,
            active_root_vk,
            head_seq: machine.head_seq(),
            head_hash: prev_hash,
            evaluated_at_unix_s: now_unix_s,
            devices,
            recovery_quorum,
            latest_inbox_kem,
        })
    }
}
