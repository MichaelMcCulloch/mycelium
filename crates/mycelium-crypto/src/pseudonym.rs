// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accountable Pseudonymity: Epoch-Scoped 1-of-M `bLSAG` Ring Signatures and
//! Prime-Field Shamir Rate-Limiting Nullifiers (`RLN`).
//!
//! Provides unlinkable cross-epoch pseudonyms (`PseudonymPrincipalId`) with
//! within-epoch linkability (`I_e = x_pi * H_p(P_pi, epoch_day)`), deterministic
//! per-epoch posting subkeys for sovereign edit/delete, and $O(1)$-verifiable
//! Shamir RLN flood slashing when a pseudonym exceeds $K$ distinct messages in a
//! `RLN_WINDOW_SECS` burst window.

use std::collections::BTreeMap;

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng, TryRng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::ecvrf::encode_to_curve_tai;
use crate::error::CryptoError;
use crate::verified_crypto::{
    PSEUDONYM_RING_MAX as VERIFIED_RING_MAX, PSEUDONYM_RING_MIN as VERIFIED_RING_MIN,
    key_image_epoch_context_valid_kernel, ring_min_trust_floor_kernel,
};
pub use crate::verified_crypto::{
    FloodSlashPermit, MAX_RLN_EPOCH_SHARES, RLN_LATTICE_CONFLICT_SLASHED, RLN_LATTICE_EMPTY,
    RLN_LATTICE_SINGLE, VerifiedRlnSlashSemilattice,
};

/// Minimum allowed bLSAG pseudonym ring size (`1`).
pub const PSEUDONYM_RING_MIN: usize = VERIFIED_RING_MIN;

/// Maximum allowed bLSAG pseudonym ring size (`16`).
pub const PSEUDONYM_RING_MAX: usize = VERIFIED_RING_MAX;

/// Default RLN burst allowance $K$ (up to 4 posts per window; 5th distinct post triggers slash).
pub const RLN_DEFAULT_BURST_THRESHOLD: u8 = 4;

/// Length of an RLN rate-limiting burst window in seconds (`600 s` = 10 minutes).
pub const RLN_WINDOW_SECS: u64 = 600;

/// Domain separator for epoch-scoped hash-to-curve key image basepoint $\mathcal{H}_p(P_j, e)$.
pub const KEY_IMAGE_DOMAIN: &[u8] = b"mycelium-local-key-image";

/// Domain separator for deriving `PseudonymPrincipalId` from the compressed key image `I_e`.
pub const PRINCIPAL_DOMAIN: &[u8] = b"mycelium-local-principal";

/// Domain separator for deriving the prime-field RLN Shamir secret $a_0$.
pub const RLN_A0_DOMAIN: &[u8] = b"mycelium-rln-a0";

/// Domain separator for deriving deterministic RLN polynomial coefficients $a_1 \dots a_K$.
pub const RLN_COEFF_DOMAIN: &[u8] = b"mycelium-rln-coeff";

/// Domain separator for deterministic per-epoch Ed25519 posting subkeys.
pub const AIRSHARE_CONTEXT_DOMAIN: &[u8] = b"mycelium-airshare-ephem";

/// Domain separator for physical venue check-in Ed25519 proof-of-possession signatures.
pub const VENUE_CHECKIN_CONTEXT_DOMAIN: &[u8] = b"mycelium-venue-checkin-pop-v1";

/// Domain separator for authenticated `RendezvousRegister` slot ownership Ed25519 proof-of-possession.
pub const RENDEZVOUS_SLOT_POP_DOMAIN: &[u8] = b"mycelium-rvz-slot-pop-v1";

const BLSAG_CHALLENGE_DOMAIN: &[u8] = b"mycelium-blsag-challenge";
const RLN_DLEQ_DOMAIN: &[u8] = b"mycelium-rln-dleq";
const RLN_X_DOMAIN: &[u8] = b"mycelium-rln-x";
const RLN_SHARE_DIGEST_DOMAIN: &[u8] = b"mycelium-rln-share-digest";

const KEY_IMAGE_DOMAIN_TAG: u8 = 0x01;
const AIRSHARE_DOMAIN_TAG: u8 = 0x02;

/// Epoch-scoped pseudonymous principal identifier: `BLAKE3(PRINCIPAL_DOMAIN || I_e)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PseudonymPrincipalId(pub [u8; 32]);

impl PseudonymPrincipalId {
    /// Derive the principal ID from a compressed 32-byte key image `I_e`.
    #[must_use]
    pub fn from_key_image(key_image: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PRINCIPAL_DOMAIN);
        hasher.update(key_image);
        Self(*hasher.finalize().as_bytes())
    }

    /// Borrow the underlying 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// UTC day-index epoch (`unix_secs / 86_400`) scoping pseudonym linkability.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EpochDay(pub u64);

impl EpochDay {
    /// Derive the UTC epoch day from a Unix timestamp in seconds.
    #[must_use]
    pub const fn from_unix_secs(unix_secs: u64) -> Self {
        Self(unix_secs / 86_400)
    }
}

/// 10-minute burst window index (`unix_secs / RLN_WINDOW_SECS`) scoping RLN Shamir polynomials.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RlnBurstWindow(pub u64);

impl RlnBurstWindow {
    /// Derive the RLN burst window from a Unix timestamp in seconds.
    #[must_use]
    pub const fn from_unix_secs(unix_secs: u64) -> Self {
        Self(unix_secs / RLN_WINDOW_SECS)
    }
}

/// Single prime-field Shamir RLN share emitted with a pseudonymous local post.
///
/// The share evaluates a degree-$K$ polynomial $f(u) = \sum_{j=0}^{K} a_j u^j \bmod \ell$
/// at $u = \mathcal{H}_s(\text{entity\_id}) \ne 0$, accompanied by $A_0 = a_0 G$ and a
/// Schnorr proof of knowledge `(dleq_c, dleq_s)` binding `(key_image, burst_window, threshold_k, A_0, u, y)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlnShare {
    pub x_scalar: [u8; 32],
    pub y_scalar: [u8; 32],
    pub a0_commitment: [u8; 32],
    pub dleq_c: [u8; 32],
    pub dleq_s: [u8; 32],
    pub threshold_k: u8,
    pub burst_window: RlnBurstWindow,
}

/// Complete epoch-scoped 1-of-M `bLSAG` ring seal with deterministic posting subkey and RLN share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPseudonymSeal {
    pub epoch_day: EpochDay,
    pub ring_pks: Vec<[u8; 32]>,
    pub key_image: [u8; 32],
    pub c0: [u8; 32],
    pub responses: Vec<[u8; 32]>,
    pub ephem_post_vk: [u8; 32],
    pub rln_share: RlnShare,
}

impl LocalPseudonymSeal {
    /// Compute the deterministic epoch-scoped `PseudonymPrincipalId` for this seal.
    #[must_use]
    pub fn principal_id(&self) -> PseudonymPrincipalId {
        PseudonymPrincipalId::from_key_image(&self.key_image)
    }
}

/// $O(1)$-verifiable cryptographic proof that `key_image` exceeded its RLN burst threshold
/// within `burst_window`, exposing `recovered_a0` such that `recovered_a0 * G == a0_commitment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalFloodSlash {
    pub key_image: [u8; 32],
    pub burst_window: RlnBurstWindow,
    pub recovered_a0: [u8; 32],
    pub a0_commitment: [u8; 32],
}

fn decompress_prime_order_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    let pt = CompressedEdwardsY(*bytes)
        .decompress_rfc8032()
        .ok_or(CryptoError::InvalidKeyFormat("non-canonical or invalid Edwards25519 point"))?;
    if pt.is_small_order() || !pt.is_torsion_free() {
        return Err(CryptoError::LowOrderPoint);
    }
    if !bool::from(pt.compress().to_bytes().ct_eq(bytes)) {
        return Err(CryptoError::InvalidKeyFormat("non-canonical Edwards25519 encoding"));
    }
    Ok(pt)
}

fn decode_canonical_scalar(bytes: &[u8; 32]) -> Result<Scalar, CryptoError> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes))
        .ok_or(CryptoError::InvalidKeyFormat("non-canonical Curve25519 scalar"))
}

fn scalar_from_clamped_bytes(clamped_scalar: &[u8; 32]) -> Result<Scalar, CryptoError> {
    let scalar = Scalar::from_bytes_mod_order(*clamped_scalar);
    if scalar == Scalar::ZERO {
        return Err(CryptoError::InvalidKeyFormat("zero Ed25519 clamped scalar"));
    }
    Ok(scalar)
}

fn hash_to_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    let mut wide = Zeroizing::new([0u8; 64]);
    hasher.finalize_xof().fill(&mut *wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn random_nonzero_scalar<R: CryptoRng + ?Sized>(rng: &mut R) -> Zeroizing<Scalar> {
    let mut wide = Zeroizing::new([0u8; 64]);
    loop {
        rng.fill_bytes(&mut *wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        if s != Scalar::ZERO {
            return Zeroizing::new(s);
        }
    }
}

fn os_chacha_rng() -> Result<ChaCha20Rng, CryptoError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(&mut *seed).map_err(|_| CryptoError::RngFailure)?;
    Ok(ChaCha20Rng::from_seed(*seed))
}

fn hash_to_point_for_epoch(
    pk_bytes: &[u8; 32],
    epoch_day: EpochDay,
) -> Result<EdwardsPoint, CryptoError> {
    // Enforce verified domain separation and epoch-context reflexivity in live execution.
    if !key_image_epoch_context_valid_kernel(
        KEY_IMAGE_DOMAIN_TAG,
        epoch_day.0,
        KEY_IMAGE_DOMAIN_TAG,
        epoch_day.0,
    ) || key_image_epoch_context_valid_kernel(
        KEY_IMAGE_DOMAIN_TAG,
        epoch_day.0,
        AIRSHARE_DOMAIN_TAG,
        epoch_day.0,
    ) {
        return Err(CryptoError::PseudonymError("key-image epoch context invariant violated".into()));
    }
    let mut alpha = Vec::with_capacity(KEY_IMAGE_DOMAIN.len() + 8);
    alpha.extend_from_slice(KEY_IMAGE_DOMAIN);
    alpha.extend_from_slice(&epoch_day.0.to_le_bytes());
    let h = encode_to_curve_tai(pk_bytes, &alpha)?;
    if h.is_small_order() || !h.is_torsion_free() {
        return Err(CryptoError::LowOrderPoint);
    }
    Ok(h)
}

/// Derive the epoch-scoped key image `I_e = x_pi * H_p(P_pi, epoch_day)` as compressed Edwards bytes.
pub fn derive_key_image(
    signer_clamped_scalar: &[u8; 32],
    signer_pk: &[u8; 32],
    epoch_day: EpochDay,
) -> Result<[u8; 32], CryptoError> {
    let x_pi = Zeroizing::new(scalar_from_clamped_bytes(signer_clamped_scalar)?);
    let pk_pt = decompress_prime_order_point(signer_pk)?;
    let derived_pk = EdwardsPoint::mul_base(&x_pi);
    if !bool::from(derived_pk.compress().to_bytes().ct_eq(&pk_pt.compress().to_bytes())) {
        return Err(CryptoError::InvalidKeyFormat(
            "signer clamped scalar does not match signer public key",
        ));
    }
    let h_pi = hash_to_point_for_epoch(signer_pk, epoch_day)?;
    let key_image_pt = *x_pi * h_pi;
    if key_image_pt.is_small_order() || !key_image_pt.is_torsion_free() {
        return Err(CryptoError::LowOrderPoint);
    }
    Ok(key_image_pt.compress().to_bytes())
}

/// Derive the deterministic epoch-scoped `PseudonymPrincipalId` for a signer on `epoch_day`.
pub fn derive_pseudonym_principal(
    signer_clamped_scalar: &[u8; 32],
    signer_pk: &[u8; 32],
    epoch_day: EpochDay,
) -> Result<PseudonymPrincipalId, CryptoError> {
    let key_image = derive_key_image(signer_clamped_scalar, signer_pk, epoch_day)?;
    Ok(PseudonymPrincipalId::from_key_image(&key_image))
}

/// Deterministically derive the epoch-scoped Ed25519 posting subkeypair
/// `(ephem_post_sk_seed, ephem_post_vk)` from `(x_pi_clamped, epoch_day)`.
///
/// The author derives the identical Ed25519 subkey across all posts within `epoch_day`
/// (allowing sovereign edits/deletes of their pseudonymous posts) while rotating unlinkably
/// across distinct `epoch_day` values.
#[must_use]
pub fn derive_epoch_ephemeral_posting_keypair(
    signer_clamped_scalar: &[u8; 32],
    epoch_day: EpochDay,
) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    debug_assert!(key_image_epoch_context_valid_kernel(
        AIRSHARE_DOMAIN_TAG,
        epoch_day.0,
        AIRSHARE_DOMAIN_TAG,
        epoch_day.0,
    ));
    debug_assert!(!key_image_epoch_context_valid_kernel(
        AIRSHARE_DOMAIN_TAG,
        epoch_day.0,
        KEY_IMAGE_DOMAIN_TAG,
        epoch_day.0,
    ));
    let mut hasher = blake3::Hasher::new();
    hasher.update(AIRSHARE_CONTEXT_DOMAIN);
    hasher.update(signer_clamped_scalar);
    hasher.update(&epoch_day.0.to_le_bytes());
    let sk_seed = Zeroizing::new(*hasher.finalize().as_bytes());
    let signing_key = EdSigningKey::from_bytes(&sk_seed);
    let vk = signing_key.verifying_key().to_bytes();
    (sk_seed, vk)
}

/// Sign an edit/delete authorization payload with the epoch-scoped ephemeral Ed25519 posting key.
#[must_use]
pub fn sign_with_ephemeral_post_key(ephem_post_sk_seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let signing_key = EdSigningKey::from_bytes(ephem_post_sk_seed);
    let mut prehash = Vec::with_capacity(AIRSHARE_CONTEXT_DOMAIN.len() + msg.len());
    prehash.extend_from_slice(AIRSHARE_CONTEXT_DOMAIN);
    prehash.extend_from_slice(msg);
    signing_key.sign(&prehash).to_bytes()
}

/// Verify an edit/delete authorization signature against `LocalPseudonymSeal::ephem_post_vk`.
#[must_use]
pub fn verify_ephemeral_post_signature(
    ephem_post_vk: &[u8; 32],
    msg: &[u8],
    sig: &[u8; 64],
) -> bool {
    if decompress_prime_order_point(ephem_post_vk).is_err() {
        return false;
    }
    let Ok(vk) = EdVerifyingKey::from_bytes(ephem_post_vk) else {
        return false;
    };
    let ed_sig = EdSignature::from_bytes(sig);
    let mut prehash = Vec::with_capacity(AIRSHARE_CONTEXT_DOMAIN.len() + msg.len());
    prehash.extend_from_slice(AIRSHARE_CONTEXT_DOMAIN);
    prehash.extend_from_slice(msg);
    vk.verify_strict(&prehash, &ed_sig).is_ok()
}

const _: () = assert!(VENUE_CHECKIN_CONTEXT_DOMAIN.len() == 29);

fn venue_checkin_message(event_id: &[u8; 32], attendee_root: &[u8; 32]) -> [u8; 93] {
    let mut msg = [0u8; 93];
    msg[..29].copy_from_slice(VENUE_CHECKIN_CONTEXT_DOMAIN);
    msg[29..61].copy_from_slice(event_id);
    msg[61..93].copy_from_slice(attendee_root);
    msg
}

/// Derive the Ed25519 verifying key committed into an event anchor from the 32-byte venue check-in seed.
#[must_use]
pub fn derive_venue_checkin_vk(checkin_seed: &[u8; 32]) -> [u8; 32] {
    EdSigningKey::from_bytes(checkin_seed)
        .verifying_key()
        .to_bytes()
}

/// Sign a physical venue check-in Ed25519 proof-of-possession binding `(event_id, attendee_root)`.
#[must_use]
pub fn sign_venue_checkin_proof(
    checkin_seed: &[u8; 32],
    event_id: &[u8; 32],
    attendee_root: &[u8; 32],
) -> [u8; 64] {
    let signing_key = EdSigningKey::from_bytes(checkin_seed);
    let msg = venue_checkin_message(event_id, attendee_root);
    signing_key.sign(&msg).to_bytes()
}

/// Verify a physical venue check-in Ed25519 proof-of-possession over `(event_id, attendee_root)`.
///
/// Rejects non-canonical, small-order, torsion-tainted, and weak Ed25519 verifying keys,
/// and enforces strict Ed25519 signature verification.
#[must_use]
pub fn verify_venue_checkin_proof(
    checkin_vk: &[u8; 32],
    event_id: &[u8; 32],
    attendee_root: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> bool {
    if decompress_prime_order_point(checkin_vk).is_err() {
        return false;
    }
    let Ok(vk) = EdVerifyingKey::from_bytes(checkin_vk) else {
        return false;
    };
    if vk.is_weak() {
        return false;
    }
    let ed_sig = EdSignature::from_bytes(sig_bytes);
    let msg = venue_checkin_message(event_id, attendee_root);
    vk.verify_strict(&msg, &ed_sig).is_ok()
}

const _: () = assert!(RENDEZVOUS_SLOT_POP_DOMAIN.len() == 24);

fn rendezvous_register_pop_message(
    blinded_target_tag: &[u8; 32],
    timestamp_s: u64,
    reflect_req: bool,
) -> [u8; 65] {
    let mut msg = [0u8; 65];
    msg[..24].copy_from_slice(RENDEZVOUS_SLOT_POP_DOMAIN);
    msg[24..56].copy_from_slice(blinded_target_tag);
    msg[56..64].copy_from_slice(&timestamp_s.to_be_bytes());
    msg[64] = u8::from(reflect_req);
    msg
}

/// Deterministically derive an isolated per-slot Ed25519 `(slot_seed, slot_vk)` keypair from
/// `(rvz_master_secret, blinded_target_tag)` for `RendezvousRegister` slot ownership PoP.
#[must_use]
pub fn derive_rendezvous_slot_keypair(
    rvz_master_secret: &[u8; 32],
    blinded_target_tag: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut hasher = blake3::Hasher::new_keyed(rvz_master_secret);
    hasher.update(RENDEZVOUS_SLOT_POP_DOMAIN);
    hasher.update(blinded_target_tag);
    let slot_seed = Zeroizing::new(*hasher.finalize().as_bytes());
    let slot_vk = EdSigningKey::from_bytes(&slot_seed)
        .verifying_key()
        .to_bytes();
    (slot_seed, slot_vk)
}

/// Sign an authenticated `RendezvousRegister` slot ownership proof-of-possession binding
/// `(blinded_target_tag, timestamp_s, reflect_req)`, returning `(sig_r, sig_s)`.
#[must_use]
pub fn sign_rendezvous_register_proof(
    slot_seed: &[u8; 32],
    blinded_target_tag: &[u8; 32],
    timestamp_s: u64,
    reflect_req: bool,
) -> ([u8; 32], [u8; 32]) {
    let signing_key = EdSigningKey::from_bytes(slot_seed);
    let msg = rendezvous_register_pop_message(blinded_target_tag, timestamp_s, reflect_req);
    let sig = signing_key.sign(&msg);
    (*sig.r_bytes(), *sig.s_bytes())
}

/// Verify an authenticated `RendezvousRegister` slot ownership proof-of-possession, rejecting
/// non-canonical, small-order, torsion-tainted, or weak `slot_vk` public keys.
#[must_use]
pub fn verify_rendezvous_register_proof(
    slot_vk: &[u8; 32],
    blinded_target_tag: &[u8; 32],
    timestamp_s: u64,
    reflect_req: bool,
    sig_r: &[u8; 32],
    sig_s: &[u8; 32],
) -> bool {
    if decompress_prime_order_point(slot_vk).is_err() {
        return false;
    }
    let Ok(vk) = EdVerifyingKey::from_bytes(slot_vk) else {
        return false;
    };
    if vk.is_weak() {
        return false;
    }
    let ed_sig = EdSignature::from_components(*sig_r, *sig_s);
    let msg = rendezvous_register_pop_message(blinded_target_tag, timestamp_s, reflect_req);
    vk.verify_strict(&msg, &ed_sig).is_ok()
}

fn derive_rln_a0_scalar(
    signer_clamped_scalar: &[u8; 32],
    burst_window: RlnBurstWindow,
) -> Zeroizing<Scalar> {
    let win_bytes = burst_window.0.to_le_bytes();
    let s = hash_to_scalar(RLN_A0_DOMAIN, &[signer_clamped_scalar, &win_bytes]);
    Zeroizing::new(if s == Scalar::ZERO { Scalar::ONE } else { s })
}

fn derive_rln_coeff(
    signer_clamped_scalar: &[u8; 32],
    burst_window: RlnBurstWindow,
    coeff_index: u8,
) -> Zeroizing<Scalar> {
    let win_bytes = burst_window.0.to_le_bytes();
    let idx_bytes = [coeff_index];
    Zeroizing::new(hash_to_scalar(
        RLN_COEFF_DOMAIN,
        &[signer_clamped_scalar, &win_bytes, &idx_bytes],
    ))
}

fn derive_rln_x_scalar(entity_id: &[u8]) -> Scalar {
    let x = hash_to_scalar(RLN_X_DOMAIN, &[entity_id]);
    if x == Scalar::ZERO { Scalar::ONE } else { x }
}

fn rln_dleq_challenge(
    key_image: &[u8; 32],
    burst_window: RlnBurstWindow,
    threshold_k: u8,
    a0_commitment: &[u8; 32],
    x_scalar: &[u8; 32],
    y_scalar: &[u8; 32],
    nonce_commitment: &[u8; 32],
) -> Scalar {
    let win_bytes = burst_window.0.to_le_bytes();
    let k_bytes = [threshold_k];
    hash_to_scalar(
        RLN_DLEQ_DOMAIN,
        &[
            key_image,
            &win_bytes,
            &k_bytes,
            a0_commitment,
            x_scalar,
            y_scalar,
            nonce_commitment,
        ],
    )
}

fn hash_rln_share(share: &RlnShare) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RLN_SHARE_DIGEST_DOMAIN);
    hasher.update(&share.x_scalar);
    hasher.update(&share.y_scalar);
    hasher.update(&share.a0_commitment);
    hasher.update(&share.dleq_c);
    hasher.update(&share.dleq_s);
    hasher.update(&[share.threshold_k]);
    hasher.update(&share.burst_window.0.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive the public RLN secret commitment `A_0 = a_0 * G` for `(signer_clamped_scalar, burst_window)`.
#[must_use]
pub fn derive_rln_a0_commitment(
    signer_clamped_scalar: &[u8; 32],
    burst_window: RlnBurstWindow,
) -> [u8; 32] {
    let a0 = derive_rln_a0_scalar(signer_clamped_scalar, burst_window);
    EdwardsPoint::mul_base(&a0).compress().to_bytes()
}

/// Construct a prime-field Shamir RLN share using OS CSPRNG for the Schnorr PoK nonce.
pub fn create_rln_share(
    signer_clamped_scalar: &[u8; 32],
    key_image: &[u8; 32],
    burst_window: RlnBurstWindow,
    threshold_k: u8,
    entity_id: &[u8],
) -> Result<RlnShare, CryptoError> {
    let mut rng = os_chacha_rng()?;
    create_rln_share_with_rng(
        signer_clamped_scalar,
        key_image,
        burst_window,
        threshold_k,
        entity_id,
        &mut rng,
    )
}

/// Construct a prime-field Shamir RLN share with an explicit [`CryptoRng`].
///
/// Uses a degree-$K$ polynomial $f(u) = a_0 + \sum_{j=1}^{K} a_j u^j \bmod \ell$ so that
/// $\le K$ shares reveal zero information about $a_0$, while $K + 1$ distinct-$u$ shares
/// uniquely recover $a_0$ via Lagrange interpolation at $0$.
pub fn create_rln_share_with_rng<R: CryptoRng + ?Sized>(
    signer_clamped_scalar: &[u8; 32],
    key_image: &[u8; 32],
    burst_window: RlnBurstWindow,
    threshold_k: u8,
    entity_id: &[u8],
    rng: &mut R,
) -> Result<RlnShare, CryptoError> {
    if !VerifiedRlnSlashSemilattice::valid_ring_and_threshold(PSEUDONYM_RING_MIN, threshold_k) {
        return Err(CryptoError::PseudonymError("RLN threshold_k must be >= 1".into()));
    }
    let _ = decompress_prime_order_point(key_image)?;
    let _ = scalar_from_clamped_bytes(signer_clamped_scalar)?;

    let a0 = derive_rln_a0_scalar(signer_clamped_scalar, burst_window);
    let a0_commitment = EdwardsPoint::mul_base(&a0).compress().to_bytes();
    let u = derive_rln_x_scalar(entity_id);

    // Evaluate degree-K polynomial f(u) = a_0 + a_1*u + ... + a_K*u^K using Horner's rule.
    let y = (1..=threshold_k).rev().fold(Scalar::ZERO, |acc, j| {
        let a_j = derive_rln_coeff(signer_clamped_scalar, burst_window, j);
        (acc + *a_j) * u
    }) + *a0;

    let x_scalar = u.to_bytes();
    let y_scalar = y.to_bytes();

    // Schnorr proof of knowledge of a_0 binding (key_image, burst_window, threshold_k, A_0, u, y).
    let r = random_nonzero_scalar(rng);
    let r_pt = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let c = rln_dleq_challenge(
        key_image,
        burst_window,
        threshold_k,
        &a0_commitment,
        &x_scalar,
        &y_scalar,
        &r_pt,
    );
    let s = *r + c * *a0;

    Ok(RlnShare {
        x_scalar,
        y_scalar,
        a0_commitment,
        dleq_c: c.to_bytes(),
        dleq_s: s.to_bytes(),
        threshold_k,
        burst_window,
    })
}

/// Verify an [`RlnShare`] and its Schnorr PoK bound to `key_image`.
#[must_use]
pub fn verify_rln_share(share: &RlnShare, key_image: &[u8; 32]) -> bool {
    if !VerifiedRlnSlashSemilattice::valid_ring_and_threshold(
        PSEUDONYM_RING_MIN,
        share.threshold_k,
    ) {
        return false;
    }
    if decompress_prime_order_point(key_image).is_err() {
        return false;
    }
    let Ok(a0_pt) = decompress_prime_order_point(&share.a0_commitment) else {
        return false;
    };
    let Ok(x) = decode_canonical_scalar(&share.x_scalar) else {
        return false;
    };
    if x == Scalar::ZERO {
        return false;
    }
    if decode_canonical_scalar(&share.y_scalar).is_err() {
        return false;
    }
    let Ok(c) = decode_canonical_scalar(&share.dleq_c) else {
        return false;
    };
    let Ok(s) = decode_canonical_scalar(&share.dleq_s) else {
        return false;
    };

    let r_pt = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-c), &a0_pt, &s);
    let c_prime = rln_dleq_challenge(
        key_image,
        share.burst_window,
        share.threshold_k,
        &share.a0_commitment,
        &share.x_scalar,
        &share.y_scalar,
        &r_pt.compress().to_bytes(),
    );
    bool::from(c_prime.to_bytes().ct_eq(&share.dleq_c))
}

fn compute_blsag_binding_hash(
    epoch_day: EpochDay,
    ring_pks: &[[u8; 32]],
    key_image: &[u8; 32],
    ephem_post_vk: &[u8; 32],
    rln_share_digest: &[u8; 32],
    msg_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BLSAG_CHALLENGE_DOMAIN);
    hasher.update(&epoch_day.0.to_le_bytes());
    hasher.update(&(ring_pks.len() as u32).to_le_bytes());
    for pk in ring_pks {
        hasher.update(pk);
    }
    hasher.update(key_image);
    hasher.update(ephem_post_vk);
    hasher.update(rln_share_digest);
    hasher.update(msg_digest);
    *hasher.finalize().as_bytes()
}

fn blsag_step_challenge(binding_hash: &[u8; 32], l_pt: &EdwardsPoint, r_pt: &EdwardsPoint) -> Scalar {
    let l_bytes = l_pt.compress().to_bytes();
    let r_bytes = r_pt.compress().to_bytes();
    hash_to_scalar(BLSAG_CHALLENGE_DOMAIN, &[binding_hash, &l_bytes, &r_bytes])
}

fn validate_and_decompress_ring(ring_pks: &[[u8; 32]]) -> Result<Vec<EdwardsPoint>, CryptoError> {
    if !VerifiedRlnSlashSemilattice::valid_ring_and_threshold(ring_pks.len(), 1) {
        return Err(CryptoError::PseudonymError(format!(
            "ring size {} outside [{}, {}]",
            ring_pks.len(),
            PSEUDONYM_RING_MIN,
            PSEUDONYM_RING_MAX
        )));
    }
    for i in 0..ring_pks.len() {
        for j in (i + 1)..ring_pks.len() {
            if ring_pks[i] == ring_pks[j] {
                return Err(CryptoError::PseudonymError(
                    "duplicate public key in bLSAG ring".into(),
                ));
            }
        }
    }
    ring_pks.iter().map(decompress_prime_order_point).collect()
}

/// Produce an epoch-scoped 1-of-M `bLSAG` [`LocalPseudonymSeal`] using OS CSPRNG.
#[allow(clippy::too_many_arguments)]
pub fn seal_local_pseudonym(
    signer_clamped_scalar: &[u8; 32],
    ring_pks: Vec<[u8; 32]>,
    signer_index: usize,
    epoch_day: EpochDay,
    burst_window: RlnBurstWindow,
    threshold_k: u8,
    entity_id: &[u8],
    msg_digest: &[u8; 32],
) -> Result<LocalPseudonymSeal, CryptoError> {
    let mut rng = os_chacha_rng()?;
    seal_local_pseudonym_with_rng(
        signer_clamped_scalar,
        ring_pks,
        signer_index,
        epoch_day,
        burst_window,
        threshold_k,
        entity_id,
        msg_digest,
        &mut rng,
    )
}

/// Produce an epoch-scoped 1-of-M `bLSAG` [`LocalPseudonymSeal`] with an explicit [`CryptoRng`].
#[allow(clippy::too_many_arguments)]
pub fn seal_local_pseudonym_with_rng<R: CryptoRng + ?Sized>(
    signer_clamped_scalar: &[u8; 32],
    ring_pks: Vec<[u8; 32]>,
    signer_index: usize,
    epoch_day: EpochDay,
    burst_window: RlnBurstWindow,
    threshold_k: u8,
    entity_id: &[u8],
    msg_digest: &[u8; 32],
    rng: &mut R,
) -> Result<LocalPseudonymSeal, CryptoError> {
    if !VerifiedRlnSlashSemilattice::valid_ring_and_threshold(ring_pks.len(), threshold_k) {
        return Err(CryptoError::PseudonymError(format!(
            "invalid ring size ({}) or RLN threshold ({})",
            ring_pks.len(),
            threshold_k
        )));
    }
    if signer_index >= ring_pks.len() {
        return Err(CryptoError::PseudonymError("signer_index out of ring bounds".into()));
    }
    let ring_pts = validate_and_decompress_ring(&ring_pks)?;
    let x_pi = Zeroizing::new(scalar_from_clamped_bytes(signer_clamped_scalar)?);
    let expected_pk = EdwardsPoint::mul_base(&x_pi).compress().to_bytes();
    if !bool::from(expected_pk.ct_eq(&ring_pks[signer_index])) {
        return Err(CryptoError::InvalidKeyFormat(
            "signer scalar does not match ring_pks[signer_index]",
        ));
    }

    let m = ring_pks.len();
    let h_pts: Vec<EdwardsPoint> = ring_pks
        .iter()
        .map(|pk| hash_to_point_for_epoch(pk, epoch_day))
        .collect::<Result<_, _>>()?;
    let key_image_pt = *x_pi * h_pts[signer_index];
    if key_image_pt.is_small_order() || !key_image_pt.is_torsion_free() {
        return Err(CryptoError::LowOrderPoint);
    }
    let key_image = key_image_pt.compress().to_bytes();

    let (_ephem_sk, ephem_post_vk) =
        derive_epoch_ephemeral_posting_keypair(signer_clamped_scalar, epoch_day);
    let rln_share = create_rln_share_with_rng(
        signer_clamped_scalar,
        &key_image,
        burst_window,
        threshold_k,
        entity_id,
        rng,
    )?;
    let rln_share_digest = hash_rln_share(&rln_share);
    let binding_hash = compute_blsag_binding_hash(
        epoch_day,
        &ring_pks,
        &key_image,
        &ephem_post_vk,
        &rln_share_digest,
        msg_digest,
    );

    let alpha = random_nonzero_scalar(rng);
    let l_pi = EdwardsPoint::mul_base(&alpha);
    let r_pi = *alpha * h_pts[signer_index];

    let mut challenges = vec![Scalar::ZERO; m];
    let mut responses = vec![Scalar::ZERO; m];
    let mut c_cur = blsag_step_challenge(&binding_hash, &l_pi, &r_pi);
    challenges[(signer_index + 1) % m] = c_cur;

    for offset in 1..m {
        let j = (signer_index + offset) % m;
        let s_j = *random_nonzero_scalar(rng);
        responses[j] = s_j;
        let l_j = EdwardsPoint::vartime_double_scalar_mul_basepoint(&c_cur, &ring_pts[j], &s_j);
        let r_j = s_j * h_pts[j] + c_cur * key_image_pt;
        c_cur = blsag_step_challenge(&binding_hash, &l_j, &r_j);
        challenges[(j + 1) % m] = c_cur;
    }

    // Close the ring at signer_index: s_pi = alpha - c_pi * x_pi (mod ell).
    responses[signer_index] = *alpha - challenges[signer_index] * *x_pi;

    Ok(LocalPseudonymSeal {
        epoch_day,
        ring_pks,
        key_image,
        c0: challenges[0].to_bytes(),
        responses: responses.iter().map(Scalar::to_bytes).collect(),
        ephem_post_vk,
        rln_share,
    })
}

/// Verify an epoch-scoped 1-of-M `bLSAG` [`LocalPseudonymSeal`] against `msg_digest`.
///
/// Rejects invalid ring bounds, duplicate or small-order/torsion ring keys, invalid
/// key images, non-canonical scalars, invalid RLN shares, and tampered challenges/responses.
/// Returns the verified [`PseudonymPrincipalId`] on success.
pub fn verify_local_pseudonym_seal(
    seal: &LocalPseudonymSeal,
    msg_digest: &[u8; 32],
) -> Result<PseudonymPrincipalId, CryptoError> {
    if !VerifiedRlnSlashSemilattice::valid_ring_and_threshold(
        seal.ring_pks.len(),
        seal.rln_share.threshold_k,
    ) {
        return Err(CryptoError::PseudonymError(
            "invalid ring size or RLN threshold in seal".into(),
        ));
    }
    if seal.responses.len() != seal.ring_pks.len() {
        return Err(CryptoError::PseudonymError(
            "responses length does not match ring_pks length".into(),
        ));
    }
    let ring_pts = validate_and_decompress_ring(&seal.ring_pks)?;
    let key_image_pt = decompress_prime_order_point(&seal.key_image)?;
    let _ = decompress_prime_order_point(&seal.ephem_post_vk)?;

    if !verify_rln_share(&seal.rln_share, &seal.key_image) {
        return Err(CryptoError::SignatureFailure("RLN share verification failed".into()));
    }

    let c0 = decode_canonical_scalar(&seal.c0)?;
    let responses: Vec<Scalar> = seal
        .responses
        .iter()
        .map(decode_canonical_scalar)
        .collect::<Result<_, _>>()?;

    let rln_share_digest = hash_rln_share(&seal.rln_share);
    let binding_hash = compute_blsag_binding_hash(
        seal.epoch_day,
        &seal.ring_pks,
        &seal.key_image,
        &seal.ephem_post_vk,
        &rln_share_digest,
        msg_digest,
    );

    let c_final = seal
        .ring_pks
        .iter()
        .zip(ring_pts.iter())
        .zip(responses.iter())
        .try_fold(c0, |c_cur, ((pk_bytes, pk_pt), s_j)| {
            let h_j = hash_to_point_for_epoch(pk_bytes, seal.epoch_day)?;
            let l_j = EdwardsPoint::vartime_double_scalar_mul_basepoint(&c_cur, pk_pt, s_j);
            let r_j = *s_j * h_j + c_cur * key_image_pt;
            Ok::<Scalar, CryptoError>(blsag_step_challenge(&binding_hash, &l_j, &r_j))
        })?;

    if !bool::from(c_final.to_bytes().ct_eq(&seal.c0)) {
        return Err(CryptoError::SignatureFailure("bLSAG ring verification failed".into()));
    }

    Ok(seal.principal_id())
}

fn lagrange_interpolate_at_zero(points: &[(Scalar, Scalar)]) -> Result<Scalar, CryptoError> {
    let mut a0 = Scalar::ZERO;
    for (i, &(x_i, y_i)) in points.iter().enumerate() {
        let (num, den) = points
            .iter()
            .enumerate()
            .filter(|&(j, _)| j != i)
            .fold((Scalar::ONE, Scalar::ONE), |(n, d), (_, &(x_j, _))| {
                (n * x_j, d * (x_j - x_i))
            });
        if den == Scalar::ZERO {
            return Err(CryptoError::ShamirError(
                "duplicate x-coordinate in RLN Lagrange interpolation".into(),
            ));
        }
        a0 += y_i * (num * den.invert());
    }
    Ok(a0)
}

fn rln_x_tag64(x_scalar: &[u8; 32]) -> u64 {
    let mut folded = [0u8; 8];
    for (idx, &b) in x_scalar.iter().enumerate() {
        folded[idx & 7] ^= b;
    }
    u64::from_le_bytes(folded)
}

impl LocalFloodSlash {
    /// Construct an authorized [`LocalFloodSlash`] proof by consuming a single-fire
    /// move-only [`FloodSlashPermit`] minted by [`VerifiedRlnSlashSemilattice`].
    #[must_use]
    pub fn from_verified_permit(
        permit: FloodSlashPermit,
        key_image: [u8; 32],
        burst_window: RlnBurstWindow,
        recovered_a0: [u8; 32],
        a0_commitment: [u8; 32],
    ) -> Self {
        debug_assert_eq!(permit.epoch_id(), burst_window.0);
        let consumed_epoch = permit.consume_for_slash();
        assert_eq!(
            consumed_epoch, burst_window.0,
            "FloodSlashPermit epoch must match LocalFloodSlash burst_window"
        );
        Self {
            key_image,
            burst_window,
            recovered_a0,
            a0_commitment,
        }
    }
}

/// Bounded (`<= 4,096` shares) stateful RLN epoch share tracker backed by [`VerifiedRlnSlashSemilattice`].
#[derive(Clone, Debug)]
pub struct RlnEpochShareTracker {
    key_image: [u8; 32],
    burst_window: RlnBurstWindow,
    a0_commitment: [u8; 32],
    threshold_k: u8,
    semilattice: VerifiedRlnSlashSemilattice,
    distinct_points: BTreeMap<[u8; 32], (Scalar, Scalar)>,
    first_tag64: Option<u64>,
}

impl RlnEpochShareTracker {
    /// Create a canonical rate-1 (`threshold_k = 1`) RLN epoch tracker where a duplicate share
    /// emits `0` permits and a distinct 2nd share mints a single-fire [`FloodSlashPermit`].
    pub fn new_rate1(
        key_image: [u8; 32],
        burst_window: RlnBurstWindow,
        a0_commitment: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let _ = decompress_prime_order_point(&key_image)?;
        let _ = decompress_prime_order_point(&a0_commitment)?;
        let semilattice = VerifiedRlnSlashSemilattice::new_epoch(burst_window.0);
        debug_assert_eq!(semilattice.potential(), 0);
        debug_assert_eq!(semilattice.epoch_id(), burst_window.0);
        Ok(Self {
            key_image,
            burst_window,
            a0_commitment,
            threshold_k: 1,
            semilattice,
            distinct_points: BTreeMap::new(),
            first_tag64: None,
        })
    }

    /// Create a threshold-`K` (`K >= 1`) RLN epoch tracker bounded to `MAX_RLN_EPOCH_SHARES` (`4,096`).
    pub fn with_threshold(
        key_image: [u8; 32],
        burst_window: RlnBurstWindow,
        a0_commitment: [u8; 32],
        threshold_k: u8,
    ) -> Result<Self, CryptoError> {
        let _ = decompress_prime_order_point(&key_image)?;
        let _ = decompress_prime_order_point(&a0_commitment)?;
        let semilattice = VerifiedRlnSlashSemilattice::with_threshold(burst_window.0, threshold_k)
            .ok_or_else(|| CryptoError::PseudonymError("RLN threshold_k must be >= 1".into()))?;
        debug_assert_eq!(semilattice.potential(), 0);
        Ok(Self {
            key_image,
            burst_window,
            a0_commitment,
            threshold_k,
            semilattice,
            distinct_points: BTreeMap::new(),
            first_tag64: None,
        })
    }

    /// Borrow the underlying formally verified join-semilattice state machine.
    #[inline]
    #[must_use]
    pub const fn semilattice(&self) -> &VerifiedRlnSlashSemilattice {
        &self.semilattice
    }

    /// Merge two canonical rate-1 RLN epoch semilattice states (`a ⊔ b == b ⊔ a`, `a ⊔ a == a`).
    #[must_use]
    pub fn join_rate1_state(&self, other: &Self) -> Option<VerifiedRlnSlashSemilattice> {
        if self.threshold_k != 1 || other.threshold_k != 1 {
            return None;
        }
        self.semilattice.join_rate1(&other.semilattice)
    }

    /// Ingest a verified [`RlnShare`] into this epoch tracker:
    /// - Duplicate shares are quiescently absorbed (`delta == false`, `None`).
    /// - On the `(K + 1)`-th distinct share (`2nd` distinct share for rate-1), recovers `a_0`
    ///   and consumes the single-fire [`FloodSlashPermit`] to emit `Some(LocalFloodSlash)`.
    pub fn ingest_share(
        &mut self,
        share: &RlnShare,
    ) -> Result<(bool, Option<LocalFloodSlash>), CryptoError> {
        if share.burst_window != self.burst_window
            || share.threshold_k != self.threshold_k
            || !bool::from(share.a0_commitment.ct_eq(&self.a0_commitment))
        {
            return Ok((false, None));
        }
        if !verify_rln_share(share, &self.key_image) {
            return Ok((false, None));
        }
        let x = decode_canonical_scalar(&share.x_scalar)?;
        let y = decode_canonical_scalar(&share.y_scalar)?;
        let is_new_distinct = !self.distinct_points.contains_key(&share.x_scalar);
        let mut tag64 = rln_x_tag64(&share.x_scalar);
        if is_new_distinct && self.first_tag64 == Some(tag64) {
            tag64 ^= 1;
        }
        if is_new_distinct
            && !self.semilattice.slash_emitted()
            && !VerifiedRlnSlashSemilattice::can_admit_epoch_share_slot(
                self.semilattice.epoch_share_count() as usize,
            )
        {
            return Err(CryptoError::PseudonymError(format!(
                "RLN epoch share tracker exceeds MAX_RLN_EPOCH_SHARES ({MAX_RLN_EPOCH_SHARES})"
            )));
        }
        let (delta, maybe_permit) =
            self.semilattice
                .observe_share(share.burst_window.0, tag64, is_new_distinct);
        if !delta {
            return Ok((false, None));
        }
        if self.first_tag64.is_none() {
            self.first_tag64 = Some(tag64);
        }
        self.distinct_points.insert(share.x_scalar, (x, y));
        debug_assert_eq!(
            self.distinct_points.len(),
            self.semilattice.distinct_share_count() as usize
        );
        if let Some(permit) = maybe_permit {
            debug_assert_eq!(
                self.semilattice.lattice_phase(),
                RLN_LATTICE_CONFLICT_SLASHED
            );
            let needed = (self.threshold_k as usize) + 1;
            let points: Vec<(Scalar, Scalar)> =
                self.distinct_points.values().take(needed).copied().collect();
            let a0 = Zeroizing::new(lagrange_interpolate_at_zero(&points)?);
            if *a0 != Scalar::ZERO {
                let recomputed = EdwardsPoint::mul_base(&a0).compress().to_bytes();
                if bool::from(recomputed.ct_eq(&self.a0_commitment)) {
                    let slash = LocalFloodSlash::from_verified_permit(
                        permit,
                        self.key_image,
                        self.burst_window,
                        a0.to_bytes(),
                        self.a0_commitment,
                    );
                    return Ok((true, Some(slash)));
                }
            }
        }
        Ok((true, None))
    }
}

/// Attempt prime-field Shamir RLN secret recovery from a collection of shares for `key_image`.
///
/// Groups verified shares by `(burst_window, a0_commitment, threshold_k)` through bounded
/// [`RlnEpochShareTracker`]s (`<= 4,096` epoch shares), quiescently absorbing duplicate
/// `x_scalar` shares with `0` slash permits and consuming the single-fire [`FloodSlashPermit`]
/// as soon as a group reaches `K + 1` distinct valid shares.
pub fn recover_rln_secret_from_shares(
    shares: &[RlnShare],
    key_image: [u8; 32],
) -> Result<Option<LocalFloodSlash>, CryptoError> {
    let _ = decompress_prime_order_point(&key_image)?;

    type GroupKey = (RlnBurstWindow, [u8; 32], u8);
    let mut trackers: BTreeMap<GroupKey, RlnEpochShareTracker> = BTreeMap::new();
    let mut total_admitted_shares: usize = 0;

    for share in shares {
        if !verify_rln_share(share, &key_image) {
            continue;
        }
        let key = (share.burst_window, share.a0_commitment, share.threshold_k);
        let tracker = match trackers.get_mut(&key) {
            Some(existing) => existing,
            None => {
                if !VerifiedRlnSlashSemilattice::can_admit_epoch_share_slot(total_admitted_shares) {
                    return Err(CryptoError::PseudonymError(format!(
                        "RLN epoch share batch exceeds MAX_RLN_EPOCH_SHARES ({MAX_RLN_EPOCH_SHARES})"
                    )));
                }
                let created = if share.threshold_k == 1 {
                    RlnEpochShareTracker::new_rate1(key_image, share.burst_window, share.a0_commitment)?
                } else {
                    RlnEpochShareTracker::with_threshold(
                        key_image,
                        share.burst_window,
                        share.a0_commitment,
                        share.threshold_k,
                    )?
                };
                trackers.entry(key).or_insert(created)
            }
        };
        if !tracker.distinct_points.contains_key(&share.x_scalar)
            && !tracker.semilattice.slash_emitted()
            && !VerifiedRlnSlashSemilattice::can_admit_epoch_share_slot(total_admitted_shares)
        {
            return Err(CryptoError::PseudonymError(format!(
                "RLN epoch share batch exceeds MAX_RLN_EPOCH_SHARES ({MAX_RLN_EPOCH_SHARES})"
            )));
        }
        let (delta, maybe_slash) = tracker.ingest_share(share)?;
        if delta {
            total_admitted_shares += 1;
        }
        if let Some(slash) = maybe_slash {
            return Ok(Some(slash));
        }
    }

    Ok(None)
}

/// Verify a [`LocalFloodSlash`] in $O(1)$ time by checking `recovered_a0 * G == a0_commitment`.
#[must_use]
pub fn verify_flood_slash(slash: &LocalFloodSlash) -> bool {
    if decompress_prime_order_point(&slash.key_image).is_err() {
        return false;
    }
    let Ok(a0_pt) = decompress_prime_order_point(&slash.a0_commitment) else {
        return false;
    };
    let Ok(a0) = decode_canonical_scalar(&slash.recovered_a0) else {
        return false;
    };
    if a0 == Scalar::ZERO {
        return false;
    }
    let recomputed = EdwardsPoint::mul_base(&a0);
    bool::from(recomputed.compress().to_bytes().ct_eq(&a0_pt.compress().to_bytes()))
}

/// Compute the emergent signal-energy trust floor $\min_{j \in R} \tau(P_j)$ in Q16 fixed-point,
/// returning `0` if `ring_trusts_q16` is empty.
///
/// Delegates to the Verus-verified [`ring_min_trust_floor_kernel`] so adding a low-trust Sybil
/// decoy to a ring can never raise the ring's trust score.
#[must_use]
pub fn compute_ring_min_trust_q16(ring_trusts_q16: &[u16]) -> u16 {
    let Some((&first, rest)) = ring_trusts_q16.split_first() else {
        return 0;
    };
    rest.iter().copied().fold(first, ring_min_trust_floor_kernel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite_sig::{
        mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
    };
    use crate::substrate::{CryptoSubstrate, Suite03MlKem1024MlDsa87};

    fn suite03_ed_member(tag: u8) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let seed = [tag; 64];
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed).unwrap();
        let (clamped, pk_from_sk) = mldsa87_ed25519_extract_ed25519_keypair(&sk).unwrap();
        let pk_from_vk = mldsa87_ed25519_extract_ed25519_vk(&vk).unwrap();
        assert_eq!(pk_from_sk, pk_from_vk);
        assert_eq!(
            Suite03MlKem1024MlDsa87.extract_ed25519_keypair(&sk).unwrap().1,
            Suite03MlKem1024MlDsa87.extract_ed25519_vk(&vk).unwrap()
        );
        // Verify clamped scalar * G == Ed25519 compressed public key.
        let s = Scalar::from_bytes_mod_order(*clamped);
        assert_eq!(EdwardsPoint::mul_base(&s).compress().to_bytes(), pk_from_sk);
        (clamped, pk_from_sk)
    }

    #[test]
    fn blsag_ring_sizes_1_4_16_and_tamper_rejection() {
        let members: Vec<_> = (1u8..=16u8).map(suite03_ed_member).collect();
        let epoch = EpochDay(20_500);
        let window = RlnBurstWindow(123_456);
        let msg_digest = *blake3::hash(b"local pseudonymous post payload").as_bytes();
        let mut rng = ChaCha20Rng::from_seed([0x42u8; 32]);

        for &(ring_size, signer_idx) in &[(1usize, 0usize), (4, 2), (16, 11)] {
            let ring_pks: Vec<[u8; 32]> =
                members[..ring_size].iter().map(|(_, pk)| *pk).collect();
            let (ref signer_sk, _) = members[signer_idx];

            let seal = seal_local_pseudonym_with_rng(
                signer_sk,
                ring_pks,
                signer_idx,
                epoch,
                window,
                RLN_DEFAULT_BURST_THRESHOLD,
                format!("entity-size-{ring_size}").as_bytes(),
                &msg_digest,
                &mut rng,
            )
            .unwrap();

            let principal = verify_local_pseudonym_seal(&seal, &msg_digest).unwrap();
            assert_eq!(principal, seal.principal_id());

            // Tampering with msg_digest must fail.
            let mut bad_msg = msg_digest;
            bad_msg[0] ^= 0x01;
            assert!(verify_local_pseudonym_seal(&seal, &bad_msg).is_err());

            // Tampering with c0 must fail.
            let mut bad_c0 = seal.clone();
            bad_c0.c0[0] ^= 0x01;
            assert!(verify_local_pseudonym_seal(&bad_c0, &msg_digest).is_err());

            // Tampering with a response must fail.
            let mut bad_resp = seal.clone();
            bad_resp.responses[0][0] ^= 0x01;
            assert!(verify_local_pseudonym_seal(&bad_resp, &msg_digest).is_err());

            // Tampering with key_image must fail.
            let mut bad_ki = seal.clone();
            bad_ki.key_image = members[15].1;
            assert!(verify_local_pseudonym_seal(&bad_ki, &msg_digest).is_err());

            // Tampering with epoch_day must fail.
            let mut bad_epoch = seal.clone();
            bad_epoch.epoch_day = EpochDay(epoch.0 + 1);
            assert!(verify_local_pseudonym_seal(&bad_epoch, &msg_digest).is_err());

            // Tampering with ephem_post_vk must fail.
            let mut bad_ephem = seal.clone();
            bad_ephem.ephem_post_vk = members[0].1;
            if bad_ephem.ephem_post_vk != seal.ephem_post_vk {
                assert!(verify_local_pseudonym_seal(&bad_ephem, &msg_digest).is_err());
            }

            // Tampering with RLN share y_scalar must fail.
            let mut bad_rln = seal.clone();
            bad_rln.rln_share.y_scalar[0] ^= 0x01;
            assert!(verify_local_pseudonym_seal(&bad_rln, &msg_digest).is_err());
        }

        // Reject out-of-bounds ring sizes (0 and 17).
        assert!(
            seal_local_pseudonym_with_rng(
                &members[0].0,
                vec![],
                0,
                epoch,
                window,
                RLN_DEFAULT_BURST_THRESHOLD,
                b"empty",
                &msg_digest,
                &mut rng,
            )
            .is_err()
        );
        let extra = suite03_ed_member(17);
        let mut ring17: Vec<[u8; 32]> = members.iter().map(|(_, pk)| *pk).collect();
        ring17.push(extra.1);
        assert!(
            seal_local_pseudonym_with_rng(
                &members[0].0,
                ring17,
                0,
                epoch,
                window,
                RLN_DEFAULT_BURST_THRESHOLD,
                b"too-big",
                &msg_digest,
                &mut rng,
            )
            .is_err()
        );

        // Reject small-order point (identity) in ring.
        let mut identity_pt = [0u8; 32];
        identity_pt[0] = 1;
        assert!(
            seal_local_pseudonym_with_rng(
                &members[0].0,
                vec![members[0].1, identity_pt],
                0,
                epoch,
                window,
                RLN_DEFAULT_BURST_THRESHOLD,
                b"low-order",
                &msg_digest,
                &mut rng,
            )
            .is_err()
        );
    }

    #[test]
    fn pseudonym_linkable_across_rings_same_epoch_and_unlinkable_across_epochs() {
        let members: Vec<_> = (20u8..=26u8).map(suite03_ed_member).collect();
        let (ref alice_sk, alice_pk) = members[0];
        let epoch_a = EpochDay(20_600);
        let epoch_b = EpochDay(20_601);
        let window = RlnBurstWindow(50_000);
        let digest1 = *blake3::hash(b"post-1").as_bytes();
        let digest2 = *blake3::hash(b"post-2").as_bytes();
        let digest3 = *blake3::hash(b"post-3").as_bytes();
        let mut rng = ChaCha20Rng::from_seed([0x99u8; 32]);

        // Ring 1: Alice at index 1 with decoys [1, 2, 3] on epoch_a.
        let ring1 = vec![members[1].1, alice_pk, members[2].1, members[3].1];
        let seal1 = seal_local_pseudonym_with_rng(
            alice_sk,
            ring1,
            1,
            epoch_a,
            window,
            RLN_DEFAULT_BURST_THRESHOLD,
            b"entity-1",
            &digest1,
            &mut rng,
        )
        .unwrap();

        // Ring 2: Completely different decoy set [4, 5, 6] with Alice at index 3 on same epoch_a.
        let ring2 = vec![members[4].1, members[5].1, members[6].1, alice_pk];
        let seal2 = seal_local_pseudonym_with_rng(
            alice_sk,
            ring2,
            3,
            epoch_a,
            window,
            RLN_DEFAULT_BURST_THRESHOLD,
            b"entity-2",
            &digest2,
            &mut rng,
        )
        .unwrap();

        let p1 = verify_local_pseudonym_seal(&seal1, &digest1).unwrap();
        let p2 = verify_local_pseudonym_seal(&seal2, &digest2).unwrap();
        assert_eq!(seal1.key_image, seal2.key_image);
        assert_eq!(p1, p2);
        assert_eq!(p1, derive_pseudonym_principal(alice_sk, &alice_pk, epoch_a).unwrap());
        assert_eq!(seal1.ephem_post_vk, seal2.ephem_post_vk);

        // Sovereign edit/delete proof using deterministic per-epoch posting subkey.
        let (ephem_sk_a, ephem_vk_a) = derive_epoch_ephemeral_posting_keypair(alice_sk, epoch_a);
        assert_eq!(ephem_vk_a, seal1.ephem_post_vk);
        let edit_sig = sign_with_ephemeral_post_key(&ephem_sk_a, b"delete:entity-1");
        assert!(verify_ephemeral_post_signature(&seal1.ephem_post_vk, b"delete:entity-1", &edit_sig));
        assert!(!verify_ephemeral_post_signature(&seal1.ephem_post_vk, b"delete:entity-2", &edit_sig));

        // Next epoch_day (epoch_b = epoch_a + 1): unlinkable key image, principal, and ephem_post_vk!
        let ring3 = vec![members[1].1, alice_pk, members[2].1, members[3].1];
        let seal3 = seal_local_pseudonym_with_rng(
            alice_sk,
            ring3,
            1,
            epoch_b,
            window,
            RLN_DEFAULT_BURST_THRESHOLD,
            b"entity-3",
            &digest3,
            &mut rng,
        )
        .unwrap();
        let p3 = verify_local_pseudonym_seal(&seal3, &digest3).unwrap();
        assert_ne!(seal1.key_image, seal3.key_image);
        assert_ne!(p1, p3);
        assert_ne!(seal1.ephem_post_vk, seal3.ephem_post_vk);
    }

    #[test]
    fn rln_threshold_recovery_duplicate_u_and_slash_verification() {
        let (alice_sk, alice_pk) = suite03_ed_member(31);
        let epoch = EpochDay(20_700);
        let window = RlnBurstWindow(88_888);
        let k = RLN_DEFAULT_BURST_THRESHOLD; // 4
        let key_image = derive_key_image(&alice_sk, &alice_pk, epoch).unwrap();
        let expected_a0 = derive_rln_a0_scalar(&alice_sk, window);
        let expected_a0_commit = derive_rln_a0_commitment(&alice_sk, window);
        let mut rng = ChaCha20Rng::from_seed([0xABu8; 32]);

        let mut shares = Vec::new();
        for i in 0..(k as usize) {
            let share = create_rln_share_with_rng(
                &alice_sk,
                &key_image,
                window,
                k,
                format!("msg-{i}").as_bytes(),
                &mut rng,
            )
            .unwrap();
            assert!(verify_rln_share(&share, &key_image));
            shares.push(share);
            // <= K distinct shares must NEVER trigger recovery.
            assert_eq!(recover_rln_secret_from_shares(&shares, key_image).unwrap(), None);
        }

        // Adding duplicate-u shares (same entity_id "msg-0" replayed) must NOT trigger a false slash!
        let mut with_dups = shares.clone();
        for _ in 0..3 {
            let replay = create_rln_share_with_rng(
                &alice_sk,
                &key_image,
                window,
                k,
                b"msg-0",
                &mut rng,
            )
            .unwrap();
            assert!(verify_rln_share(&replay, &key_image));
            with_dups.push(replay);
        }
        assert_eq!(recover_rln_secret_from_shares(&with_dups, key_image).unwrap(), None);

        // Verify that offline Lagrange interpolation on only K points CANNOT recover a_0
        // (information-theoretic security of degree-K polynomial).
        let k_pts: Vec<(Scalar, Scalar)> = shares
            .iter()
            .map(|s| {
                (
                    decode_canonical_scalar(&s.x_scalar).unwrap(),
                    decode_canonical_scalar(&s.y_scalar).unwrap(),
                )
            })
            .collect();
        let wrong_a0 = lagrange_interpolate_at_zero(&k_pts).unwrap();
        assert_ne!(wrong_a0, *expected_a0);

        // The (K + 1)-th distinct share triggers unique recovery of exact a_0!
        let share_k_plus_1 = create_rln_share_with_rng(
            &alice_sk,
            &key_image,
            window,
            k,
            b"msg-overflow",
            &mut rng,
        )
        .unwrap();
        shares.push(share_k_plus_1);

        let slash = recover_rln_secret_from_shares(&shares, key_image)
            .unwrap()
            .expect("K + 1 distinct shares must recover RLN secret");
        assert_eq!(slash.key_image, key_image);
        assert_eq!(slash.burst_window, window);
        assert_eq!(slash.recovered_a0, expected_a0.to_bytes());
        assert_eq!(slash.a0_commitment, expected_a0_commit);
        assert!(verify_flood_slash(&slash));

        // Tampering with recovered_a0 must fail verify_flood_slash.
        let mut tampered = slash.clone();
        tampered.recovered_a0[0] ^= 0x01;
        assert!(!verify_flood_slash(&tampered));
    }

    #[test]
    fn ring_min_trust_sybil_floor() {
        assert_eq!(compute_ring_min_trust_q16(&[]), 0);
        assert_eq!(compute_ring_min_trust_q16(&[54_321]), 54_321);
        assert_eq!(compute_ring_min_trust_q16(&[60_000, 48_000, 52_000]), 48_000);
        // Adding a zero-trust Sybil decoy collapses the ring floor to 0.
        assert_eq!(compute_ring_min_trust_q16(&[65_000, 62_000, 0, 59_000]), 0);
        assert_eq!(compute_ring_min_trust_q16(&[65_000, 12_345, 64_999]), 12_345);
    }

    #[test]
    fn pseudonym_edge_cases_k1_torsion_dups_windows_and_cbor_roundtrip() {
        let (alice_sk, alice_pk) = suite03_ed_member(41);
        let (_bob_sk, bob_pk) = suite03_ed_member(42);
        let epoch = EpochDay::from_unix_secs(1_770_000_000);
        let win1 = RlnBurstWindow::from_unix_secs(1_770_000_000);
        let win2 = RlnBurstWindow(win1.0 + 1);
        let msg_digest = *blake3::hash(b"os-rng-seal-test").as_bytes();

        // Exercise OS-CSPRNG entry points + CBOR roundtrip.
        let seal = seal_local_pseudonym(
            &alice_sk,
            vec![alice_pk, bob_pk],
            0,
            epoch,
            win1,
            1, // K = 1: 1 share safe, 2nd distinct share recovers a_0
            b"k1-entity-1",
            &msg_digest,
        )
        .unwrap();
        let mut cbor = Vec::new();
        ciborium::into_writer(&seal, &mut cbor).unwrap();
        let decoded: LocalPseudonymSeal = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(decoded, seal);
        let pid = verify_local_pseudonym_seal(&decoded, &msg_digest).unwrap();
        assert_eq!(pid.to_hex().len(), 64);
        assert_eq!(pid.as_bytes(), &seal.principal_id().0);

        // Share in win2 must NOT combine with share in win1 to trigger a false slash.
        let share_win2 = create_rln_share(&alice_sk, &seal.key_image, win2, 1, b"k1-entity-2").unwrap();
        assert_eq!(
            recover_rln_secret_from_shares(&[seal.rln_share.clone(), share_win2], seal.key_image)
                .unwrap(),
            None
        );

        // Second distinct share in win1 (K + 1 = 2) triggers exact recovery.
        let share_win1_b = create_rln_share(&alice_sk, &seal.key_image, win1, 1, b"k1-entity-2").unwrap();
        let slash = recover_rln_secret_from_shares(
            &[seal.rln_share.clone(), share_win1_b],
            seal.key_image,
        )
        .unwrap()
        .expect("K=1 must recover at 2 distinct shares");
        assert!(verify_flood_slash(&slash));

        // Reject duplicate public keys in ring.
        assert!(
            seal_local_pseudonym(
                &alice_sk,
                vec![alice_pk, alice_pk],
                0,
                epoch,
                win1,
                RLN_DEFAULT_BURST_THRESHOLD,
                b"dup-ring",
                &msg_digest,
            )
            .is_err()
        );

        // Reject non-torsion-free point (prime-order pk + 8-torsion point) in ring.
        let torsion_order_8 = CompressedEdwardsY([
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
            0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
            0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
            0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa,
        ])
        .decompress()
        .unwrap();
        let bob_pt = CompressedEdwardsY(bob_pk).decompress_rfc8032().unwrap();
        let tainted_pk = (bob_pt + torsion_order_8).compress().to_bytes();
        assert!(
            seal_local_pseudonym(
                &alice_sk,
                vec![alice_pk, tainted_pk],
                0,
                epoch,
                win1,
                RLN_DEFAULT_BURST_THRESHOLD,
                b"torsion-ring",
                &msg_digest,
            )
            .is_err()
        );

        // Reject non-canonical scalar bytes in seal and slash.
        let mut bad_c0 = seal.clone();
        bad_c0.c0 = [0xFFu8; 32];
        assert!(verify_local_pseudonym_seal(&bad_c0, &msg_digest).is_err());

        let mut bad_slash = slash.clone();
        bad_slash.recovered_a0 = [0xFFu8; 32];
        assert!(!verify_flood_slash(&bad_slash));
    }

    #[test]
    fn venue_checkin_proof_of_possession_roundtrip_and_rejection() {
        let seed_a = [0x3Au8; 32];
        let seed_b = [0x7Bu8; 32];
        let vk_a = derive_venue_checkin_vk(&seed_a);
        let vk_b = derive_venue_checkin_vk(&seed_b);
        assert_ne!(vk_a, vk_b);

        let event_1 = [0x11u8; 32];
        let event_2 = [0x22u8; 32];
        let alice_root = [0xAAu8; 32];
        let bob_root = [0xBBu8; 32];

        // Valid proof roundtrip for Alice at event_1.
        let alice_sig = sign_venue_checkin_proof(&seed_a, &event_1, &alice_root);
        assert!(verify_venue_checkin_proof(&vk_a, &event_1, &alice_root, &alice_sig));

        // Attendee substitution rejection: Alice's proof fails for Bob's attendee_root (zero remote replay).
        assert!(!verify_venue_checkin_proof(&vk_a, &event_1, &bob_root, &alice_sig));

        // Event substitution rejection: proof for event_1 fails for event_2.
        assert!(!verify_venue_checkin_proof(&vk_a, &event_2, &alice_root, &alice_sig));

        // Wrong verifying key rejection.
        assert!(!verify_venue_checkin_proof(&vk_b, &event_1, &alice_root, &alice_sig));

        // Weak / small-order verifying keys (identity point and all-zero) must be rejected.
        let mut identity_vk = [0u8; 32];
        identity_vk[0] = 1;
        assert!(!verify_venue_checkin_proof(&identity_vk, &event_1, &alice_root, &alice_sig));
        assert!(!verify_venue_checkin_proof(&[0u8; 32], &event_1, &alice_root, &alice_sig));

        // Signature bitflip rejection across both R and S halves.
        let mut flipped_r = alice_sig;
        flipped_r[0] ^= 0x01;
        assert!(!verify_venue_checkin_proof(&vk_a, &event_1, &alice_root, &flipped_r));

        let mut flipped_s = alice_sig;
        flipped_s[63] ^= 0x01;
        assert!(!verify_venue_checkin_proof(&vk_a, &event_1, &alice_root, &flipped_s));
    }

    #[test]
    fn rendezvous_register_slot_pop_roundtrip_and_adversarial_rejection() {
        let master_a = [0x41u8; 32];
        let master_b = [0x52u8; 32];
        let tag_1 = [0x91u8; 32];
        let tag_2 = [0x92u8; 32];
        let ts = 1_760_123_456u64;

        let (seed_a1, vk_a1) = derive_rendezvous_slot_keypair(&master_a, &tag_1);
        let (seed_a2, vk_a2) = derive_rendezvous_slot_keypair(&master_a, &tag_2);
        let (_seed_b1, vk_b1) = derive_rendezvous_slot_keypair(&master_b, &tag_1);
        assert_ne!(vk_a1, vk_a2, "distinct tags must derive unlinkable slot keys");
        assert_ne!(vk_a1, vk_b1);
        let _ = seed_a2;

        let (sig_r, sig_s) = sign_rendezvous_register_proof(&seed_a1, &tag_1, ts, true);
        assert!(verify_rendezvous_register_proof(
            &vk_a1, &tag_1, ts, true, &sig_r, &sig_s
        ));

        // Parameter substitution fails closed.
        assert!(!verify_rendezvous_register_proof(
            &vk_a1,
            &tag_2,
            ts,
            true,
            &sig_r,
            &sig_s
        ));
        assert!(!verify_rendezvous_register_proof(
            &vk_a1,
            &tag_1,
            ts + 1,
            true,
            &sig_r,
            &sig_s
        ));
        assert!(!verify_rendezvous_register_proof(
            &vk_a1, &tag_1, ts, false, &sig_r, &sig_s
        ));
        assert!(!verify_rendezvous_register_proof(
            &vk_b1, &tag_1, ts, true, &sig_r, &sig_s
        ));

        // Small-order & non-canonical slot_vk rejected.
        let mut id_vk = [0u8; 32];
        id_vk[0] = 1;
        assert!(!verify_rendezvous_register_proof(
            &id_vk, &tag_1, ts, true, &sig_r, &sig_s
        ));
        assert!(!verify_rendezvous_register_proof(
            &[0u8; 32], &tag_1, ts, true, &sig_r, &sig_s
        ));
        assert!(!verify_rendezvous_register_proof(
            &[0xFFu8; 32],
            &tag_1,
            ts,
            true,
            &sig_r,
            &sig_s
        ));

        // Tampered R or S fails closed.
        let mut bad_r = sig_r;
        bad_r[0] ^= 0x01;
        assert!(!verify_rendezvous_register_proof(
            &vk_a1, &tag_1, ts, true, &bad_r, &sig_s
        ));
        let mut bad_s = sig_s;
        bad_s[31] ^= 0x01;
        assert!(!verify_rendezvous_register_proof(
            &vk_a1, &tag_1, ts, true, &sig_r, &bad_s
        ));
    }

    #[test]
    fn rln_semilattice_commutativity_idempotence_and_quiescent_zero_delta_single_fire() {
        let (alice_sk, alice_pk) = suite03_ed_member(77);
        let epoch = EpochDay(21_000);
        let window = RlnBurstWindow(99_999);
        let key_image = derive_key_image(&alice_sk, &alice_pk, epoch).unwrap();
        let a0_commit = derive_rln_a0_commitment(&alice_sk, window);
        let mut rng = ChaCha20Rng::from_seed([0xCDu8; 32]);

        let share_a =
            create_rln_share_with_rng(&alice_sk, &key_image, window, 1, b"post-a", &mut rng)
                .unwrap();
        let share_a_dup =
            create_rln_share_with_rng(&alice_sk, &key_image, window, 1, b"post-a", &mut rng)
                .unwrap();
        let share_b =
            create_rln_share_with_rng(&alice_sk, &key_image, window, 1, b"post-b", &mut rng)
                .unwrap();
        let share_c =
            create_rln_share_with_rng(&alice_sk, &key_image, window, 1, b"post-c", &mut rng)
                .unwrap();

        let mut tracker_a = RlnEpochShareTracker::new_rate1(key_image, window, a0_commit).unwrap();
        let mut tracker_b = RlnEpochShareTracker::new_rate1(key_image, window, a0_commit).unwrap();
        assert_eq!(tracker_a.semilattice().lattice_phase(), RLN_LATTICE_EMPTY);

        // 1st share transitions EMPTY -> SINGLE, 0 slash permits.
        let (d1, s1) = tracker_a.ingest_share(&share_a).unwrap();
        assert!(d1 && s1.is_none());
        assert_eq!(tracker_a.semilattice().lattice_phase(), RLN_LATTICE_SINGLE);

        // Duplicate share is quiescently absorbed with zero delta and 0 slash permits!
        let (d_dup, s_dup) = tracker_a.ingest_share(&share_a_dup).unwrap();
        assert!(!d_dup && s_dup.is_none());
        assert_eq!(tracker_a.semilattice().distinct_share_count(), 1);

        let (db1, sb1) = tracker_b.ingest_share(&share_b).unwrap();
        assert!(db1 && sb1.is_none());

        // Semilattice idempotence & commutativity on rate-1 states:
        assert_eq!(
            tracker_a.join_rate1_state(&tracker_a).as_ref(),
            Some(tracker_a.semilattice())
        );
        let join_ab = tracker_a.join_rate1_state(&tracker_b).unwrap();
        let join_ba = tracker_b.join_rate1_state(&tracker_a).unwrap();
        assert_eq!(join_ab, join_ba);
        assert_eq!(join_ab.lattice_phase(), RLN_LATTICE_CONFLICT_SLASHED);
        assert!(join_ab.slash_emitted());

        // Distinct 2nd share in same epoch mints single-fire FloodSlashPermit -> LocalFloodSlash!
        let (d2, s2) = tracker_a.ingest_share(&share_b).unwrap();
        assert!(d2);
        let slash = s2.expect("2nd distinct share in rate-1 epoch must slash");
        assert!(verify_flood_slash(&slash));

        // 3rd distinct share is quiescently absorbed at top (single-fire: 0 extra slashes!).
        let (d3, s3) = tracker_a.ingest_share(&share_c).unwrap();
        assert!(!d3 && s3.is_none());
    }
}
