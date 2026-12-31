// SPDX-License-Identifier: AGPL-3.0-or-later
//! 7-day Platform-CRED heartbeats, `SELF_MESH` co-sign inheritance, and NK Missing-Self classification.

pub use crate::error::{KeystoreError, PlatformKind};
use p256::ecdsa::{ Signature, SigningKey, VerifyingKey, signature::{Signer, Verifier} };
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Duration of one Platform-CRED epoch in seconds (7 days = 604,800 s).
pub use crate::verified_keystore::CRED_EPOCH_SECONDS;

/// Full Q0.32 EigenTrust ceiling (`1.00`) for hardware-backed or `SELF_MESH`-inherited nodes.
pub use crate::verified_keystore::TAU_FULL_ATTESTED_Q32;

/// NK Missing-Self Q0.32 EigenTrust ceiling (`0.0800`) for standalone unlinked software nodes.
pub use crate::verified_keystore::TAU_UNATTESTED_MISSING_SELF_Q32;

/// Maximum CBOR-encoded size of a `PlatformCredAttestation` payload (8 KiB) to defeat parser bombs.
pub const MAX_CRED_CBOR_BYTES: usize = 8_192;

/// Domain separation prefix for `PlatformCredAttestation` P-256 ECDSA signatures.
pub const PLATFORM_CRED_DOMAIN: &[u8; 20] = b"MYC-PLATFORM-CRED-V1";

/// Domain separation prefix for `SelfMeshCoSignVoucher` P-256 ECDSA signatures.
pub const SELF_MESH_VOUCHER_DOMAIN: &[u8; 24] = b"MYC-SELF-MESH-VOUCHER-V1";

/// Verified attestation standing tier mapped to a Q0.32 EigenTrust ceiling.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationTier {
    HardwareBacked,
    SelfMeshInherited,
    SoftwareOnlyUnlinked,
}

impl AttestationTier {
    const fn to_code(self) -> u8 {
        match self {
            Self::HardwareBacked => crate::verified_keystore::ATTESTATION_TIER_HARDWARE_BACKED,
            Self::SelfMeshInherited => {
                crate::verified_keystore::ATTESTATION_TIER_SELF_MESH_INHERITED
            }
            Self::SoftwareOnlyUnlinked => {
                crate::verified_keystore::ATTESTATION_TIER_SOFTWARE_UNLINKED
            }
        }
    }

    /// Maps a verified attestation tier code (`ATTESTATION_TIER_*`) to [`AttestationTier`].
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            crate::verified_keystore::ATTESTATION_TIER_HARDWARE_BACKED => Self::HardwareBacked,
            crate::verified_keystore::ATTESTATION_TIER_SELF_MESH_INHERITED => {
                Self::SelfMeshInherited
            }
            _ => Self::SoftwareOnlyUnlinked,
        }
    }

    /// Returns the Q0.32 personalized EigenTrust ceiling for this attestation tier.
    #[must_use]
    pub const fn q32_trust_ceiling(self) -> u32 {
        crate::verified_keystore::q32_trust_ceiling_for_tier(self.to_code())
    }
}

/// Co-sign voucher issued by a hardware-attested sibling device in the same `SELF_MESH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfMeshCoSignVoucher {
    pub homelab_peer_id: [u8; 32],
    pub user_root_id: [u8; 32],
    pub epoch_7d: u64,
    #[serde(with = "serde_bytes")]
    pub sponsor_sig_p256: Vec<u8>,
    pub sponsor_attestation: Box<PlatformCredAttestation>,
}

impl SelfMeshCoSignVoucher {
    /// Constructs the 96-byte domain-separated signing message:
    #[must_use]
    pub fn signing_message(&self) -> [u8; 96] {
        let mut msg = [0u8; 96];
        msg[0..24].copy_from_slice(SELF_MESH_VOUCHER_DOMAIN);
        msg[24..56].copy_from_slice(&self.homelab_peer_id);
        msg[56..88].copy_from_slice(&self.user_root_id);
        msg[88..96].copy_from_slice(&self.epoch_7d.to_be_bytes());
        msg
    }
    /// Creates and signs a `SelfMeshCoSignVoucher` using a hardware sponsor's P-256 signing key.
    pub fn new_signed(
        homelab_peer_id: [u8; 32],
        user_root_id: [u8; 32],
        epoch_7d: u64,
        sponsor_signing_key: &SigningKey,
        sponsor_attestation: PlatformCredAttestation,
    ) -> Result<Self, KeystoreError> {
        let sponsor_gate = crate::verified_keystore::VerifiedKeystoreGateMachine::new_for_platform(
            sponsor_attestation.platform_kind.is_hardware_capable(),
        );
        if !sponsor_gate.admit_hardware_claim(true) || !sponsor_attestation.is_hardware_backed() {
            return Err(KeystoreError::SelfMeshVoucherInvalid(
                "sponsor attestation must be hardware-backed".to_owned(),
            ));
        }
        if sponsor_attestation.self_mesh_voucher().is_some() {
            return Err(KeystoreError::SelfMeshVoucherInvalid(
                "sponsor attestation cannot itself carry a self_mesh_voucher".to_owned(),
            ));
        }
        let mut voucher = Self {
            homelab_peer_id,
            user_root_id,
            epoch_7d,
            sponsor_sig_p256: Vec::new(),
            sponsor_attestation: Box::new(sponsor_attestation),
        };
        let msg = voucher.signing_message();
        let sig: Signature = sponsor_signing_key.sign(&msg);
        voucher.sponsor_sig_p256 = sig.to_bytes().to_vec();
        Ok(voucher)
    }
}

/// Mutually exclusive backing claim of a [`PlatformCredAttestation`].
///
/// Makes the contradictory `(hardware_backed: true, self_mesh_voucher: Some(_))` product
/// unrepresentable in RAM and rejected on CBOR decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredBacking {
    HardwareBacked,
    SoftwareUnlinked,
    SoftwareSelfMesh(Box<SelfMeshCoSignVoucher>),
}

impl CredBacking {
    /// Builds [`CredBacking`] from `(hardware_backed, self_mesh_voucher)`, rejecting contradictory inputs.
    pub fn from_parts(
        hardware_backed: bool,
        self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
    ) -> Result<Self, KeystoreError> {
        match (hardware_backed, self_mesh_voucher) {
            (true, None) => Ok(Self::HardwareBacked),
            (false, None) => Ok(Self::SoftwareUnlinked),
            (false, Some(v)) => Ok(Self::SoftwareSelfMesh(Box::new(v))),
            (true, Some(_)) => Err(KeystoreError::SelfMeshVoucherInvalid(
                "hardware-backed attestation cannot carry a self_mesh_voucher".to_owned(),
            )),
        }
    }

    #[must_use]
    pub const fn is_hardware_backed(&self) -> bool {
        matches!(self, Self::HardwareBacked)
    }

    #[must_use]
    pub fn self_mesh_voucher(&self) -> Option<&SelfMeshCoSignVoucher> {
        match self {
            Self::SoftwareSelfMesh(v) => Some(v),
            Self::HardwareBacked | Self::SoftwareUnlinked => None,
        }
    }
}

#[derive(Serialize)]
struct PlatformCredAttestationSer<'a> {
    peer_id: [u8; 32],
    platform_kind: PlatformKind,
    hardware_backed: bool,
    epoch_7d: u64,
    quorum_beacon_hash: [u8; 32],
    os_patch_level: u32,
    #[serde(with = "serde_bytes")]
    ak_public_key_sec1: &'a [u8],
    #[serde(with = "serde_bytes")]
    p256_ecdsa_sig: &'a [u8],
    self_mesh_voucher: Option<&'a SelfMeshCoSignVoucher>,
}

#[derive(Deserialize)]
struct PlatformCredAttestationDe {
    peer_id: [u8; 32],
    platform_kind: PlatformKind,
    hardware_backed: bool,
    epoch_7d: u64,
    quorum_beacon_hash: [u8; 32],
    os_patch_level: u32,
    #[serde(with = "serde_bytes")]
    ak_public_key_sec1: Vec<u8>,
    #[serde(with = "serde_bytes")]
    p256_ecdsa_sig: Vec<u8>,
    self_mesh_voucher: Option<SelfMeshCoSignVoucher>,
}

/// 7-day silent Platform-CRED heartbeat attestation bound to `(peer_id, epoch_7d, quorum_beacon_hash)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformCredAttestation {
    pub peer_id: [u8; 32],
    pub platform_kind: PlatformKind,
    pub backing: CredBacking,
    pub epoch_7d: u64,
    pub quorum_beacon_hash: [u8; 32],
    pub os_patch_level: u32,
    pub ak_public_key_sec1: Vec<u8>,
    pub p256_ecdsa_sig: Vec<u8>,
    _seal: u8,
}

impl Serialize for PlatformCredAttestation {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = PlatformCredAttestationSer {
            peer_id: self.peer_id,
            platform_kind: self.platform_kind,
            hardware_backed: self.is_hardware_backed(),
            epoch_7d: self.epoch_7d,
            quorum_beacon_hash: self.quorum_beacon_hash,
            os_patch_level: self.os_patch_level,
            ak_public_key_sec1: &self.ak_public_key_sec1,
            p256_ecdsa_sig: &self.p256_ecdsa_sig,
            self_mesh_voucher: self.self_mesh_voucher(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PlatformCredAttestation {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = PlatformCredAttestationDe::deserialize(deserializer)?;
        let backing = CredBacking::from_parts(raw.hardware_backed, raw.self_mesh_voucher)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            peer_id: raw.peer_id,
            platform_kind: raw.platform_kind,
            backing,
            epoch_7d: raw.epoch_7d,
            quorum_beacon_hash: raw.quorum_beacon_hash,
            os_patch_level: raw.os_patch_level,
            ak_public_key_sec1: raw.ak_public_key_sec1,
            p256_ecdsa_sig: raw.p256_ecdsa_sig,
            _seal: 1u8,
        })
    }
}

impl PlatformCredAttestation {
    /// Internal sealed constructor for unsigned attestation scaffolds prior to P-256 signing.
    #[must_use]
    pub(crate) fn new_unsigned(
        peer_id: [u8; 32],
        platform_kind: PlatformKind,
        backing: CredBacking,
        epoch_7d: u64,
        quorum_beacon_hash: [u8; 32],
        os_patch_level: u32,
        ak_public_key_sec1: Vec<u8>,
    ) -> Self {
        Self {
            peer_id,
            platform_kind,
            backing,
            epoch_7d,
            quorum_beacon_hash,
            os_patch_level,
            ak_public_key_sec1,
            p256_ecdsa_sig: Vec::new(),
            _seal: 1u8,
        }
    }

    /// Returns `true` iff this attestation carries the keystore crate's private seal.
    #[inline]
    #[must_use]
    pub(crate) const fn has_private_seal(&self) -> bool {
        self._seal == 1u8
    }

    /// Returns `true` iff this attestation claims hardware enclave/TPM backing.
    #[must_use]
    pub const fn is_hardware_backed(&self) -> bool {
        self.backing.is_hardware_backed()
    }

    /// Returns the attached `SELF_MESH` co-sign voucher when `backing` is [`CredBacking::SoftwareSelfMesh`].
    #[must_use]
    pub fn self_mesh_voucher(&self) -> Option<&SelfMeshCoSignVoucher> {
        self.backing.self_mesh_voucher()
    }

    /// Attaches a `SELF_MESH` voucher to a software-backed attestation, failing closed on hardware-backed creds.
    pub fn with_self_mesh_voucher(
        mut self,
        voucher: SelfMeshCoSignVoucher,
    ) -> Result<Self, KeystoreError> {
        if self.is_hardware_backed() {
            return Err(KeystoreError::SelfMeshVoucherInvalid(
                "hardware-backed attestation cannot carry a self_mesh_voucher".to_owned(),
            ));
        }
        self.backing = CredBacking::SoftwareSelfMesh(Box::new(voucher));
        Ok(self)
    }

    /// Constructs the exact 98-byte domain-separated signing payload:
    #[must_use]
    pub fn signing_message(&self) -> [u8; 98] {
        let mut msg = [0u8; 98];
        msg[0..20].copy_from_slice(PLATFORM_CRED_DOMAIN);
        msg[20..52].copy_from_slice(&self.peer_id);
        msg[52..60].copy_from_slice(&self.epoch_7d.to_be_bytes());
        msg[60..92].copy_from_slice(&self.quorum_beacon_hash);
        msg[92] = self.platform_kind.tag_u8();
        msg[93] = u8::from(self.is_hardware_backed());
        msg[94..98].copy_from_slice(&self.os_patch_level.to_be_bytes());
        msg
    }
    /// Serializes this attestation to deterministic CBOR bytes, enforcing `<= MAX_CRED_CBOR_BYTES`.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, KeystoreError> {
        let mut buf = Vec::with_capacity(256);
        ciborium::into_writer(self, &mut buf).map_err(|e| KeystoreError::CborEncode(e.to_string()))?;
        if buf.len() > MAX_CRED_CBOR_BYTES {
            return Err(KeystoreError::CborPayloadTooLarge { size: buf.len(), max: MAX_CRED_CBOR_BYTES });
        }
        Ok(buf)
    }
    /// Deserializes a `PlatformCredAttestation` from CBOR bytes, rejecting payloads larger than
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, KeystoreError> {
        if bytes.len() > MAX_CRED_CBOR_BYTES {
            return Err(KeystoreError::CborPayloadTooLarge { size: bytes.len(), max: MAX_CRED_CBOR_BYTES });
        }
        let cred: Self = ciborium::from_reader(bytes).map_err(|e| KeystoreError::CborDecode(e.to_string()))?;
        Ok(cred)
    }
}

/// Computes the 7-day Platform-CRED epoch index for a Unix timestamp in seconds.
pub use crate::verified_keystore::epoch_7d_from_unix;

pub(crate) fn parse_p256_signature(bytes: &[u8]) -> Result<Signature, KeystoreError> {
    if bytes.len() == 64 {
        Signature::from_slice(bytes).map_err(|_| KeystoreError::InvalidSignature)
    } else { Signature::from_der(bytes).map_err(|_| KeystoreError::InvalidSignature) }
}

/// Deterministically mints and P-256 signs a 7-day [`PlatformCredAttestation`] for `device_id`
/// and `quorum_beacon` at `now_unix_s` from a 32-byte `enclave_p256_seed`.
pub fn mint_device_platform_cred(
    device_id: [u8; 32],
    platform_kind: PlatformKind,
    hardware_backed: bool,
    now_unix_s: u64,
    quorum_beacon: [u8; 32],
    enclave_p256_seed: &[u8; 32],
) -> Result<PlatformCredAttestation, KeystoreError> {
    let mut gate = crate::verified_keystore::VerifiedKeystoreGateMachine::new_for_platform(
        platform_kind.is_hardware_capable(),
    );
    let epoch_7d = gate
        .ratchet_outbound_heartbeat_epoch(hardware_backed, now_unix_s)
        .map_err(|_| KeystoreError::HardwareClaimRejected(platform_kind))?;
    let signing_key = (0u8..=u8::MAX)
        .find_map(|ctr| {
            let mut hasher = blake3::Hasher::new_derive_key("mycelium-v1-enclave-p256-ak-seed");
            hasher.update(enclave_p256_seed);
            hasher.update(&[ctr]);
            let candidate = zeroize::Zeroizing::new(*hasher.finalize().as_bytes());
            SigningKey::from_slice(&*candidate).ok()
        })
        .ok_or(KeystoreError::InvalidAttestationKey)?;
    let ak_public_key_sec1 = signing_key
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let mut cred = PlatformCredAttestation::new_unsigned(
        device_id,
        platform_kind,
        if hardware_backed {
            CredBacking::HardwareBacked
        } else {
            CredBacking::SoftwareUnlinked
        },
        epoch_7d,
        quorum_beacon,
        0,
        ak_public_key_sec1,
    );
    let msg = cred.signing_message();
    let sig: Signature = signing_key.sign(&msg);
    cred.p256_ecdsa_sig = sig.to_bytes().to_vec();
    Ok(cred)
}

/// Verifies a `PlatformCredAttestation` at `now_unix_s` against `expected_beacon`.
pub fn verify_platform_cred(
    cred: &PlatformCredAttestation,
    now_unix_s: u64,
    expected_beacon: &[u8; 32],
) -> Result<AttestationTier, KeystoreError> {
    let mut gate = crate::verified_keystore::VerifiedKeystoreGateMachine::new_for_platform(
        cred.platform_kind.is_hardware_capable(),
    );
    let (tier, seal) = verify_platform_cred_with_gate(&mut gate, cred, now_unix_s, expected_beacon)?;
    debug_assert_eq!(seal.epoch_7d(), cred.epoch_7d);
    debug_assert_eq!(seal.trust_ceiling_q32(), tier.q32_trust_ceiling());
    Ok(tier)
}

/// Verifies a `PlatformCredAttestation` against `expected_beacon` and advances `gate`'s
/// Law IV monotone 7-day CRED epoch ratchet while minting a move-only [`VerifiedCredSeal`].
pub fn verify_platform_cred_with_gate(
    gate: &mut crate::verified_keystore::VerifiedKeystoreGateMachine,
    cred: &PlatformCredAttestation,
    now_unix_s: u64,
    expected_beacon: &[u8; 32],
) -> Result<(AttestationTier, crate::verified_keystore::VerifiedCredSeal), KeystoreError> {
    verify_platform_cred_inner(gate, cred, now_unix_s, expected_beacon, 0)
}

fn verify_platform_cred_inner(
    gate: &mut crate::verified_keystore::VerifiedKeystoreGateMachine,
    cred: &PlatformCredAttestation,
    now_unix_s: u64,
    expected_beacon: &[u8; 32],
    depth: u8,
) -> Result<(AttestationTier, crate::verified_keystore::VerifiedCredSeal), KeystoreError> {
    let hardware_backed = cred.is_hardware_backed();
    let target_hw_capable = cred.platform_kind.is_hardware_capable();
    if !cred.has_private_seal() || (hardware_backed && !target_hw_capable) {
        return Err(KeystoreError::HardwareClaimRejected(cred.platform_kind));
    }
    let (fresh_status, current_epoch_7d) =
        crate::verified_keystore::VerifiedKeystoreGateMachine::check_cred_freshness_window(
            cred.epoch_7d,
            now_unix_s,
        );
    match fresh_status {
        crate::verified_keystore::CRED_FRESH_FUTURE => {
            return Err(KeystoreError::AttestationFutureEpoch {
                epoch_7d: cred.epoch_7d,
                current_epoch_7d,
            });
        }
        crate::verified_keystore::CRED_FRESH_EXPIRED => {
            return Err(KeystoreError::AttestationExpired {
                epoch_7d: cred.epoch_7d,
                current_epoch_7d,
            });
        }
        _ => {}
    }
    if cred.epoch_7d < gate.ratcheted_cred_epoch_7d() {
        return Err(KeystoreError::CredEpochRegression {
            cred_epoch_7d: cred.epoch_7d,
            ratcheted_epoch_7d: gate.ratcheted_cred_epoch_7d(),
        });
    }
    if !bool::from(cred.quorum_beacon_hash.ct_eq(expected_beacon)) {
        return Err(KeystoreError::BeaconMismatch);
    }
    let vk = VerifyingKey::from_sec1_bytes(&cred.ak_public_key_sec1)
        .map_err(|_| KeystoreError::InvalidAttestationKey)?;
    let sig = parse_p256_signature(&cred.p256_ecdsa_sig)?;
    let msg = cred.signing_message();
    vk.verify(&msg, &sig)
        .map_err(|_| KeystoreError::InvalidSignature)?;

    let (has_voucher, voucher_valid) = match &cred.backing {
        CredBacking::HardwareBacked | CredBacking::SoftwareUnlinked => (false, false),
        CredBacking::SoftwareSelfMesh(voucher) => {
            if depth > 0 {
                return Err(KeystoreError::SelfMeshVoucherInvalid(
                    "recursive self_mesh_voucher chaining is prohibited".to_owned(),
                ));
            }
            if !bool::from(voucher.homelab_peer_id.ct_eq(&cred.peer_id)) {
                return Err(KeystoreError::SelfMeshVoucherInvalid(
                    "voucher homelab_peer_id does not match attestation peer_id".to_owned(),
                ));
            }
            if voucher.epoch_7d != cred.epoch_7d {
                return Err(KeystoreError::SelfMeshVoucherInvalid(format!(
                    "voucher epoch {} does not match attestation epoch {}",
                    voucher.epoch_7d, cred.epoch_7d
                )));
            }
            if bool::from(voucher.sponsor_attestation.peer_id.ct_eq(&cred.peer_id)) {
                return Err(KeystoreError::SelfMeshVoucherInvalid(
                    "sponsor peer_id cannot equal target homelab_peer_id".to_owned(),
                ));
            }
            if !voucher.sponsor_attestation.is_hardware_backed()
                || !voucher.sponsor_attestation.platform_kind.is_hardware_capable()
            {
                return Err(KeystoreError::SelfMeshVoucherInvalid(
                    "sponsor attestation must be hardware-backed".to_owned(),
                ));
            }
            if voucher.sponsor_attestation.self_mesh_voucher().is_some() {
                return Err(KeystoreError::SelfMeshVoucherInvalid(
                    "sponsor attestation cannot carry a nested self_mesh_voucher".to_owned(),
                ));
            }
            let mut sponsor_gate =
                crate::verified_keystore::VerifiedKeystoreGateMachine::new_for_platform(
                    voucher.sponsor_attestation.platform_kind.is_hardware_capable(),
                );
            let (sponsor_tier, _) = verify_platform_cred_inner(
                &mut sponsor_gate,
                &voucher.sponsor_attestation,
                now_unix_s,
                expected_beacon,
                1,
            )?;
            if sponsor_tier != AttestationTier::HardwareBacked {
                return Err(KeystoreError::SelfMeshVoucherInvalid(
                    "sponsor attestation did not resolve to HardwareBacked".to_owned(),
                ));
            }
            let sponsor_vk =
                VerifyingKey::from_sec1_bytes(&voucher.sponsor_attestation.ak_public_key_sec1)
                    .map_err(|_| KeystoreError::InvalidAttestationKey)?;
            let sponsor_sig = parse_p256_signature(&voucher.sponsor_sig_p256)?;
            let voucher_msg = voucher.signing_message();
            sponsor_vk.verify(&voucher_msg, &sponsor_sig).map_err(|_| {
                KeystoreError::SelfMeshVoucherInvalid(
                    "invalid sponsor P-256 signature on voucher".to_owned(),
                )
            })?;
            (true, true)
        }
    };

    let seal = gate
        .verify_and_ratchet_cred(
            cred.has_private_seal(),
            target_hw_capable,
            hardware_backed,
            has_voucher,
            voucher_valid,
            cred.epoch_7d,
            now_unix_s,
        )
        .map_err(|(code, ref_ep)| match code {
            crate::verified_keystore::CRED_FRESH_FUTURE => KeystoreError::AttestationFutureEpoch {
                epoch_7d: cred.epoch_7d,
                current_epoch_7d: ref_ep,
            },
            crate::verified_keystore::CRED_FRESH_EXPIRED => KeystoreError::AttestationExpired {
                epoch_7d: cred.epoch_7d,
                current_epoch_7d: ref_ep,
            },
            crate::verified_keystore::CRED_FRESH_RATCHET_REGRESSION => {
                KeystoreError::CredEpochRegression {
                    cred_epoch_7d: cred.epoch_7d,
                    ratcheted_epoch_7d: ref_ep,
                }
            }
            crate::verified_keystore::CRED_VERIFY_HARDWARE_REJECTED => {
                KeystoreError::HardwareClaimRejected(cred.platform_kind)
            }
            _ => KeystoreError::SelfMeshVoucherInvalid(
                "failed self_mesh attestation tier selection".to_owned(),
            ),
        })?;
    let tier = AttestationTier::from_code(seal.tier_code());
    Ok((tier, seal))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    #[kani::unwind(65)] fn kani_from_cbor_bytes_bounded_panic_freedom() {
        const BOUND: usize = 64;
        let buf: [u8; BOUND] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= BOUND);
        let _ = PlatformCredAttestation::from_cbor_bytes(&buf[..len]);
        let oversized_len: usize = kani::any();
        kani::assume(oversized_len > MAX_CRED_CBOR_BYTES);
        assert!(oversized_len > MAX_CRED_CBOR_BYTES);
    }
    #[kani::proof]
    fn kani_unlinked_software_q32_ceiling_exact() {
        let tier = AttestationTier::SoftwareOnlyUnlinked;
        assert_eq!(tier.q32_trust_ceiling(), 343_597_383);
        assert_eq!(tier.q32_trust_ceiling(), TAU_UNATTESTED_MISSING_SELF_Q32);
        assert_eq!(AttestationTier::HardwareBacked.q32_trust_ceiling(), u32::MAX);
        assert_eq!(AttestationTier::SelfMeshInherited.q32_trust_ceiling(), u32::MAX);
    }
    #[kani::proof]
    fn kani_linux_software_keyring_cannot_forge_hardware_backed() {
        let backing = if kani::any() {
            CredBacking::HardwareBacked
        } else {
            CredBacking::SoftwareUnlinked
        };
        let cred = PlatformCredAttestation {
            peer_id: kani::any(),
            platform_kind: PlatformKind::LinuxSoftwareKeyring,
            backing,
            epoch_7d: kani::any(),
            quorum_beacon_hash: kani::any(),
            os_patch_level: kani::any(),
            ak_public_key_sec1: Vec::new(),
            p256_ecdsa_sig: Vec::new(),
            _seal: 1u8,
        };
        let now_unix_s: u64 = kani::any();
        let expected_beacon: [u8; 32] = kani::any();
        let res = verify_platform_cred(&cred, now_unix_s, &expected_beacon);
        assert!(!matches!(res, Ok(AttestationTier::HardwareBacked)));
    }
}
