// SPDX-License-Identifier: AGPL-3.0-or-later
//! RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI` on an isolated BLAKE3-derived subkey.

use core::fmt;
use curve25519_dalek::{ edwards::{CompressedEdwardsY, EdwardsPoint}, scalar::{Scalar, clamp_integer} };
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
pub use crate::verified_crypto::{
    TRIBUNAL_MAX_PANEL_ROUND, TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS,
};
use crate::verified_crypto::verify_ecvrf_juror_eligibility_kernel;

/// RFC 9381 ciphersuite string for `ECVRF-EDWARDS25519-SHA512-TAI`.
pub const ECVRF_SUITE_STRING: u8 = 0x03;

/// Length of an ECVRF proof in bytes (`Gamma (32 B) || c (16 B) || s (32 B)`).
pub const ECVRF_PROOF_LEN: usize = 80;

/// Length of an ECVRF public key in bytes.
pub const ECVRF_PK_LEN: usize = 32;

/// Length of an ECVRF output hash `beta` in bytes.
pub const ECVRF_HASH_LEN: usize = 64;

/// Context string used to isolate the ECVRF subkey from the device Ed25519 key.
pub const ECVRF_SUBKEY_CONTEXT: &str = "mycelium-v1-ecvrf-subkey";

/// Domain-separation prefix for blind-tribunal ECVRF juror drafting lottery `alpha`.
pub const TRIBUNAL_ECVRF_DRAFT_DOMAIN: &[u8] = b"mycelium-tribunal-ecvrf-draft";

/// Fixed byte width of a domain-separated tribunal juror lottery input `alpha` (`29 + 32 + 1 = 62 B`).
pub const TRIBUNAL_ECVRF_ALPHA_LEN: usize = 62;

const _: () = assert!(TRIBUNAL_ECVRF_DRAFT_DOMAIN.len() + 32 + 1 == TRIBUNAL_ECVRF_ALPHA_LEN);

/// RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI` keypair.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EcvrfKeypair {
    secret_seed: Zeroizing<[u8; 32]>,
    secret_scalar: Zeroizing<Scalar>,
    #[zeroize(skip)]
    public_key: [u8; ECVRF_PK_LEN],
}

impl fmt::Debug for EcvrfKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcvrfKeypair").field("public_key", &hex::encode(self.public_key))
            .field("secret", &"[REDACTED]").finish()
    }
}

impl EcvrfKeypair {
    /// Derive an isolated ECVRF keypair from a 32-byte `device_master_seed`.
    #[must_use]
    pub fn from_device_master_seed(device_master_seed: &[u8; 32]) -> Self {
        let isolated = blake3::derive_key(ECVRF_SUBKEY_CONTEXT, device_master_seed);
        Self::from_isolated_seed_internal(isolated)
    }
    fn from_isolated_seed_internal(secret_seed: [u8; 32]) -> Self {
        let h = Zeroizing::new(Sha512::digest(secret_seed));
        let mut x_bytes = Zeroizing::new([0u8; 32]);
        x_bytes.copy_from_slice(&h[..32]);
        let clamped = Zeroizing::new(clamp_integer(*x_bytes));
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*clamped));
        let public_point = EdwardsPoint::mul_base(&scalar);
        let public_key = public_point.compress().to_bytes();
        Self { secret_seed: Zeroizing::new(secret_seed), secret_scalar: scalar, public_key }
    }
    /// Return the 32-byte compressed Edwards25519 public key `Y`.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; ECVRF_PK_LEN] { &self.public_key }
    /// Generate an 80-byte RFC 9381 proof `pi` and 64-byte VRF hash output `beta`
    pub fn prove(&self, alpha: &[u8]) -> Result<([u8; ECVRF_PROOF_LEN], [u8; ECVRF_HASH_LEN]), CryptoError> {
        let h_point = encode_to_curve_tai(&self.public_key, alpha)?;
        let h_bytes = h_point.compress().to_bytes();
        let gamma = *self.secret_scalar * h_point;
        let gamma_bytes = gamma.compress().to_bytes();
        let k = Zeroizing::new(nonce_generation_rfc8032(&self.secret_seed, &h_bytes));
        let u_point = EdwardsPoint::mul_base(&k);
        let v_point = *k * h_point;
        let c_bytes = challenge_generation(&self.public_key, &h_bytes, &gamma_bytes,
            &u_point.compress().to_bytes(), &v_point.compress().to_bytes());
        let c_scalar = challenge_bytes_to_scalar(&c_bytes);
        let s = *k + c_scalar * *self.secret_scalar;
        let mut pi = [0u8; ECVRF_PROOF_LEN];
        pi[..32].copy_from_slice(&gamma_bytes);
        pi[32..48].copy_from_slice(&c_bytes);
        pi[48..80].copy_from_slice(&s.to_bytes());
        let beta = proof_to_hash_from_gamma(&gamma);
        Ok((pi, beta))
    }
}

/// Check whether `pk` is a canonical RFC 8032 compressed Edwards25519 point of non-small order.
#[must_use]
pub fn is_valid_ecvrf_public_key(pk: &[u8; ECVRF_PK_LEN]) -> bool {
    CompressedEdwardsY(*pk)
        .decompress_rfc8032()
        .is_some_and(|point| !point.is_small_order())
}

/// Verify an RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI` proof `pi` on input `alpha`
pub fn ecvrf_verify(
    pk: &[u8; ECVRF_PK_LEN],
    alpha: &[u8],
    pi: &[u8; ECVRF_PROOF_LEN],
) -> Result<[u8; ECVRF_HASH_LEN], CryptoError> {
    if !is_valid_ecvrf_public_key(pk) {
        return Err(CryptoError::InvalidVrfPublicKey);
    }
    let y_point = CompressedEdwardsY(*pk)
        .decompress_rfc8032()
        .ok_or(CryptoError::InvalidVrfPublicKey)?;
    let (gamma, c_bytes, s_scalar) = decode_proof(pi)?;
    let c_scalar = challenge_bytes_to_scalar(&c_bytes);
    let h_point = encode_to_curve_tai(pk, alpha)?;
    let h_bytes = h_point.compress().to_bytes();
    let u_point = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-c_scalar), &y_point, &s_scalar);
    let v_point = s_scalar * h_point - c_scalar * gamma;
    let c_prime = challenge_generation(pk, &h_bytes, &gamma.compress().to_bytes(),
        &u_point.compress().to_bytes(), &v_point.compress().to_bytes(),
    );
    if !bool::from(c_prime.ct_eq(&c_bytes)) { return Err(CryptoError::VrfVerificationFailed); }
    Ok(proof_to_hash_from_gamma(&gamma))
}

/// Compute the 64-byte RFC 9381 VRF output `beta = ECVRF_proof_to_hash(pi)`
pub fn ecvrf_proof_to_hash(pi: &[u8; ECVRF_PROOF_LEN]) -> Result<[u8; ECVRF_HASH_LEN], CryptoError> {
    let (gamma, _, _) = decode_proof(pi)?;
    Ok(proof_to_hash_from_gamma(&gamma))
}

fn serialize_vrf_proof_80<S: Serializer>(
    bytes: &[u8; ECVRF_PROOF_LEN],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde_bytes::serialize(bytes.as_slice(), serializer)
}

fn deserialize_vrf_proof_80<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; ECVRF_PROOF_LEN], D::Error> {
    let buf: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
    buf.as_slice()
        .try_into()
        .map_err(|_| D::Error::invalid_length(buf.len(), &"80-byte ECVRF proof"))
}

/// Construct the 62-byte domain-separated ECVRF input `alpha` for a blind-tribunal
/// juror lottery (`b"mycelium-tribunal-ecvrf-draft" || case_id || panel_round`).
#[must_use]
pub fn build_juror_draft_alpha(
    case_id: &[u8; 32],
    panel_round: u8,
) -> [u8; TRIBUNAL_ECVRF_ALPHA_LEN] {
    const DLEN: usize = TRIBUNAL_ECVRF_DRAFT_DOMAIN.len();
    let mut alpha = [0u8; TRIBUNAL_ECVRF_ALPHA_LEN];
    alpha[..DLEN].copy_from_slice(TRIBUNAL_ECVRF_DRAFT_DOMAIN);
    alpha[DLEN..DLEN + 32].copy_from_slice(case_id);
    alpha[DLEN + 32] = panel_round;
    alpha
}

/// Project the leading 8 bytes of a 64-byte RFC 9381 VRF output `beta` into a
/// canonical little-endian `u64` juror selection rank score.
#[inline]
#[must_use]
pub fn vrf_hash_to_rank_score_u64(beta: &[u8; ECVRF_HASH_LEN]) -> u64 {
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&beta[..8]);
    u64::from_le_bytes(prefix)
}

/// Self-verifying RFC 9381 ECVRF blind-tribunal juror drafting lottery ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurorDraftTicket {
    pub juror_vrf_pk: [u8; ECVRF_PK_LEN],
    pub case_id: [u8; 32],
    pub panel_round: u8,
    #[serde(
        serialize_with = "serialize_vrf_proof_80",
        deserialize_with = "deserialize_vrf_proof_80"
    )]
    pub vrf_proof: [u8; ECVRF_PROOF_LEN],
    pub rank_score_u64: u64,
}

impl JurorDraftTicket {
    /// Encode this ticket as canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)
            .map_err(|e| CryptoError::SerializationError(format!("JurorDraftTicket CBOR encode: {e}")))?;
        Ok(out)
    }

    /// Decode a [`JurorDraftTicket`] from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CryptoError> {
        ciborium::from_reader(bytes)
            .map_err(|e| CryptoError::SerializationError(format!("JurorDraftTicket CBOR decode: {e}")))
    }
}

/// Prove a deterministic RFC 9381 ECVRF [`JurorDraftTicket`] for `(case_id, panel_round)`.
pub fn prove_juror_draft_ticket(
    keypair: &EcvrfKeypair,
    case_id: &[u8; 32],
    panel_round: u8,
) -> Result<JurorDraftTicket, CryptoError> {
    let alpha = build_juror_draft_alpha(case_id, panel_round);
    let (vrf_proof, beta) = keypair.prove(&alpha)?;
    let rank_score_u64 = vrf_hash_to_rank_score_u64(&beta);
    Ok(JurorDraftTicket {
        juror_vrf_pk: *keypair.public_key(),
        case_id: *case_id,
        panel_round,
        vrf_proof,
        rank_score_u64,
    })
}

/// Verify an RFC 9381 ECVRF [`JurorDraftTicket`] alongside the Verus-proven tribunal
/// eligibility invariants (`social_distance_hops >= 4`, `panel_round <= 2`,
/// `juror_tau_q32 >= min_tau_q32`, and `rank_score_u64 <= selection_cutoff_u64`).
///
/// Returns the cryptographically verified `rank_score_u64` on success.
pub fn verify_juror_draft_ticket(
    ticket: &JurorDraftTicket,
    social_distance_hops: u8,
    juror_tau_q32: u64,
    min_tau_q32: u64,
    selection_cutoff_u64: u64,
) -> Result<u64, CryptoError> {
    if !verify_ecvrf_juror_eligibility_kernel(
        social_distance_hops,
        ticket.panel_round,
        juror_tau_q32,
        min_tau_q32,
        ticket.rank_score_u64,
        selection_cutoff_u64,
    ) {
        if social_distance_hops < TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS {
            return Err(CryptoError::JurorDraftIneligible(
                "social distance below 4-hop tribunal independence floor",
            ));
        }
        if ticket.panel_round > TRIBUNAL_MAX_PANEL_ROUND {
            return Err(CryptoError::JurorDraftIneligible(
                "panel_round exceeds Wald SPRT maximum round (2)",
            ));
        }
        if juror_tau_q32 < min_tau_q32 {
            return Err(CryptoError::JurorDraftIneligible(
                "juror EigenTrust tau below tribunal standing floor",
            ));
        }
        return Err(CryptoError::JurorDraftIneligible(
            "ECVRF rank score exceeds panel selection cutoff",
        ));
    }
    let alpha = build_juror_draft_alpha(&ticket.case_id, ticket.panel_round);
    let beta = ecvrf_verify(&ticket.juror_vrf_pk, &alpha, &ticket.vrf_proof)?;
    let actual_rank_score = vrf_hash_to_rank_score_u64(&beta);
    if actual_rank_score != ticket.rank_score_u64 {
        return Err(CryptoError::VrfVerificationFailed);
    }
    if !verify_ecvrf_juror_eligibility_kernel(
        social_distance_hops,
        ticket.panel_round,
        juror_tau_q32,
        min_tau_q32,
        actual_rank_score,
        selection_cutoff_u64,
    ) {
        return Err(CryptoError::JurorDraftIneligible(
            "verified ECVRF rank score exceeds panel selection cutoff",
        ));
    }
    Ok(actual_rank_score)
}

fn proof_to_hash_from_gamma(gamma: &EdwardsPoint) -> [u8; ECVRF_HASH_LEN] {
    let cofactor_gamma = gamma.mul_by_cofactor();
    let mut hasher = Sha512::new();
    hasher.update([ECVRF_SUITE_STRING, 0x03]);
    hasher.update(cofactor_gamma.compress().to_bytes());
    hasher.update([0x00]);
    let digest = hasher.finalize();
    let mut beta = [0u8; ECVRF_HASH_LEN];
    beta.copy_from_slice(&digest);
    beta
}

fn decode_proof(pi: &[u8; ECVRF_PROOF_LEN]) -> Result<(EdwardsPoint, [u8; 16], Scalar), CryptoError> {
    let mut gamma_bytes = [0u8; 32];
    gamma_bytes.copy_from_slice(&pi[..32]);
    let gamma = CompressedEdwardsY(gamma_bytes).decompress_rfc8032().ok_or(CryptoError::InvalidVrfProof)?;
    let mut c_bytes = [0u8; 16];
    c_bytes.copy_from_slice(&pi[32..48]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&pi[48..80]);
    let s_scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)).ok_or(CryptoError::InvalidVrfProof)?;
    Ok((gamma, c_bytes, s_scalar))
}

pub(crate) fn encode_to_curve_tai(pk_bytes: &[u8; 32], alpha: &[u8]) -> Result<EdwardsPoint, CryptoError> {
    for ctr in 0u8..=255u8 {
        let mut hasher = Sha512::new();
        hasher.update([ECVRF_SUITE_STRING, 0x01]);
        hasher.update(pk_bytes);
        hasher.update(alpha);
        hasher.update([ctr, 0x00]);
        let digest = hasher.finalize();
        let mut candidate = [0u8; 32];
        candidate.copy_from_slice(&digest[..32]);
        if let Some(pt) = CompressedEdwardsY(candidate).decompress_rfc8032() {
            return Ok(pt.mul_by_cofactor());
        }
    }
    Err(CryptoError::VrfEncodeToCurveFailed)
}

fn nonce_generation_rfc8032(sk_seed: &[u8; 32], h_string: &[u8; 32]) -> Scalar {
    let hashed_sk = Zeroizing::new(Sha512::digest(sk_seed));
    let truncated = &hashed_sk[32..64];
    let mut hasher = Sha512::new();
    hasher.update(truncated);
    hasher.update(h_string);
    let k_digest = Zeroizing::new(hasher.finalize());
    let mut k_wide = Zeroizing::new([0u8; 64]);
    k_wide.copy_from_slice(&k_digest);
    Scalar::from_bytes_mod_order_wide(&k_wide)
}

fn challenge_generation(
    p1: &[u8; 32],
    p2: &[u8; 32],
    p3: &[u8; 32],
    p4: &[u8; 32],
    p5: &[u8; 32],
) -> [u8; 16] {
    let mut hasher = Sha512::new();
    hasher.update([ECVRF_SUITE_STRING, 0x02]);
    hasher.update(p1);
    hasher.update(p2);
    hasher.update(p3);
    hasher.update(p4);
    hasher.update(p5);
    hasher.update([0x00]);
    let digest = hasher.finalize();
    let mut c = [0u8; 16];
    c.copy_from_slice(&digest[..16]);
    c
}

fn challenge_bytes_to_scalar(c_bytes: &[u8; 16]) -> Scalar {
    let mut padded = [0u8; 32];
    padded[..16].copy_from_slice(c_bytes);
    Scalar::from_bytes_mod_order(padded)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex_arr<const N: usize>(s: &str) -> [u8; N] { hex::decode(s).unwrap().try_into().unwrap() }
    #[test]
    fn rfc9381_kat_and_tamper_rejection() {
        let kats = [
            ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
                "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
                "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae"),
            ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
                "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
                "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848a0bef4553a41befc57663b56373a5031"),
            ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
                "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e",
                "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c452118fec1219202a0edcf038bb6373241578be7217ba85a2687f7a0310b2df19f"),
        ];
        for (sk_h, pk_h, alpha_h, pi_h, beta_h) in kats {
            let pk = hex_arr(pk_h);
            let alpha = hex::decode(alpha_h).unwrap();
            let kp = EcvrfKeypair::from_isolated_seed_internal(hex_arr(sk_h));
            assert_eq!(kp.public_key(), &pk);
            let (pi, beta) = kp.prove(&alpha).unwrap();
            assert_eq!(pi, hex_arr(pi_h));
            assert_eq!(beta, hex_arr(beta_h));
            assert_eq!(ecvrf_verify(&pk, &alpha, &pi).unwrap(), beta);
            assert_eq!(ecvrf_proof_to_hash(&pi).unwrap(), beta);
        }
        let kp = EcvrfKeypair::from_device_master_seed(&[0x99u8; 32]);
        let (pi, _) = kp.prove(b"audit").unwrap();
        assert_eq!(ecvrf_verify(kp.public_key(), b"wrong", &pi), Err(CryptoError::VrfVerificationFailed));
        let mut id_pk = [0u8; 32];
        id_pk[0] = 1;
        assert!(!is_valid_ecvrf_public_key(&id_pk));
        assert!(!is_valid_ecvrf_public_key(&[0u8; 32]));
        assert!(!is_valid_ecvrf_public_key(&[0xFFu8; 32]));
        assert!(is_valid_ecvrf_public_key(kp.public_key()));
        assert_eq!(ecvrf_verify(&id_pk, b"audit", &pi), Err(CryptoError::InvalidVrfPublicKey));
    }
}
