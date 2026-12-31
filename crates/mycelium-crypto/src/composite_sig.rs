// SPDX-License-Identifier: AGPL-3.0-or-later
//! IETF LAMPS Pre-Hashed Composite Signatures (`draft-ietf-lamps-pq-composite-sigs-19`).

use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::clamp_integer};
use ed25519_dalek::{
    PUBLIC_KEY_LENGTH as ED25519_VK_LEN, SECRET_KEY_LENGTH as ED25519_SK_LEN,
    SIGNATURE_LENGTH as ED25519_SIG_LEN, Signature as EdSignature, Signer as _,
    SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use libcrux_ml_dsa::ml_dsa_87::{ self, MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey };
use libcrux_ml_dsa::{KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE};
use rand::rngs::SysRng;
use rand_core::TryRng;
use sha2::Sha512;
use sha3::{Digest, Sha3_512};
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_256f, Shake256f, signature::Keypair as _};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// 32-byte ASCII domain prefix mandated by IETF LAMPS composite signatures.
pub const COMPOSITE_SIG_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Composite signature label for Suite `0x01` root identity (`SLH-DSA-SHA2-256f + Ed25519`).
pub const SUITE01_ROOT_SIG_LABEL: &[u8] = b"COMPSIG-MYC1-SLH256F-Ed25519-SHA512";

/// Composite signature label for Suite `0x01` fast ticket (`SLH-DSA-SHA2-128f + Ed25519`).
pub const SUITE01_TICKET_SIG_LABEL: &[u8] = b"COMPSIG-MYC1-SLH128F-Ed25519-SHA512";

/// Composite signature label for Suite `0x02` (`SLH-DSA-SHAKE-256f + Ed25519`).
pub const SUITE02_SIG_LABEL: &[u8] = b"COMPSIG-MYC1-SLHSHAKE256F-Ed25519-SHA512";

/// Composite signature label for Suite `0x03` (`ML-DSA-87 + Ed25519`).
pub const SUITE03_SIG_LABEL: &[u8] = b"COMPSIG-MYC1-MLDSA87-Ed25519-SHA512";

/// ML-DSA-87 verifying key length in bytes.
pub const MLDSA87_VK_LEN: usize = MLDSA87VerificationKey::len();
/// ML-DSA-87 signing key length in bytes.
pub const MLDSA87_SK_LEN: usize = MLDSA87SigningKey::len();
/// ML-DSA-87 signature length in bytes.
pub const MLDSA87_SIG_LEN: usize = MLDSA87Signature::len();

/// Build the LAMPS pre-hashed composite signature envelope `M'`.
pub fn build_composite_prehash(label_sig: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let ctx_len = crate::verified_crypto::exec_check_lamps_ctx_len(app_ctx.len())
        .map_err(|_| CryptoError::ContextTooLong)?;
    let digest = Sha3_512::digest(msg);
    let cap = crate::verified_crypto::lamps_prehash_capacity(
        COMPOSITE_SIG_PREFIX.len(),
        label_sig.len(),
        app_ctx.len(),
        digest.len(),
    )
    .ok_or(CryptoError::ContextTooLong)?;
    let mut m_prime = Vec::with_capacity(cap);
    m_prime.extend_from_slice(COMPOSITE_SIG_PREFIX);
    m_prime.extend_from_slice(label_sig);
    m_prime.push(ctx_len);
    m_prime.extend_from_slice(app_ctx);
    m_prime.extend_from_slice(&digest);
    Ok(m_prime)
}

/// Sealed parameter metadata for FIPS 205 SLH-DSA composite signers.
pub trait SlhCompositeParams: ParameterSet {
    const N_BYTES: usize;
    const PQ_VK_LEN: usize;
    const PQ_SK_LEN: usize;
    const PQ_SIG_LEN: usize;
    const LABEL_SIG: &'static [u8];
}

impl SlhCompositeParams for Sha2_256f {
    const N_BYTES: usize = 32;
    const PQ_VK_LEN: usize = 64;
    const PQ_SK_LEN: usize = 128;
    const PQ_SIG_LEN: usize = 49_856;
    const LABEL_SIG: &'static [u8] = SUITE01_ROOT_SIG_LABEL;
}

impl SlhCompositeParams for Sha2_128f {
    const N_BYTES: usize = 16;
    const PQ_VK_LEN: usize = 32;
    const PQ_SK_LEN: usize = 64;
    const PQ_SIG_LEN: usize = 17_088;
    const LABEL_SIG: &'static [u8] = SUITE01_TICKET_SIG_LABEL;
}

impl SlhCompositeParams for Shake256f {
    const N_BYTES: usize = 32;
    const PQ_VK_LEN: usize = 64;
    const PQ_SK_LEN: usize = 128;
    const PQ_SIG_LEN: usize = 49_856;
    const LABEL_SIG: &'static [u8] = SUITE02_SIG_LABEL;
}

/// Deterministically generate an `(slh_dsa || Ed25519)` composite signing keypair
pub fn slh_ed25519_keygen<P: SlhCompositeParams>(
    seed_64b: &[u8; 64],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let mut xof = blake3::Hasher::new_derive_key("mycelium-v1-slh-ed25519-keygen");
    xof.update(P::LABEL_SIG);
    xof.update(seed_64b);
    let mut reader = xof.finalize_xof();
    let mut sk_seed = Zeroizing::new(vec![0u8; P::N_BYTES]);
    let mut sk_prf = Zeroizing::new(vec![0u8; P::N_BYTES]);
    let mut pk_seed = vec![0u8; P::N_BYTES];
    let mut ed_seed = Zeroizing::new([0u8; ED25519_SK_LEN]);
    reader.fill(&mut sk_seed);
    reader.fill(&mut sk_prf);
    reader.fill(&mut pk_seed);
    reader.fill(&mut *ed_seed);
    let pq_sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    let pq_vk = pq_sk.verifying_key();
    let pq_sk_bytes = Zeroizing::new(pq_sk.to_vec());
    let pq_vk_bytes = pq_vk.to_vec();
    debug_assert_eq!(pq_vk_bytes.len(), P::PQ_VK_LEN);
    debug_assert_eq!(pq_sk_bytes.len(), P::PQ_SK_LEN);
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    let ed_vk = ed_sk.verifying_key();
    let mut vk = Vec::with_capacity(P::PQ_VK_LEN + ED25519_VK_LEN);
    vk.extend_from_slice(&pq_vk_bytes);
    vk.extend_from_slice(ed_vk.as_bytes());
    let mut sk = Zeroizing::new(Vec::with_capacity(P::PQ_SK_LEN + ED25519_SK_LEN));
    sk.extend_from_slice(&pq_sk_bytes);
    sk.extend_from_slice(&ed_sk.to_bytes());
    Ok((vk, sk))
}

/// Sign `msg` with context `app_ctx` using an `(slh_dsa || Ed25519)` composite signing key.
pub fn slh_ed25519_sign<P: SlhCompositeParams>(sk: &[u8], msg: &[u8],
    app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let expected_sk_len = P::PQ_SK_LEN + ED25519_SK_LEN;
    if sk.len() != expected_sk_len {
        return Err(CryptoError::InvalidSecretKeyLength { expected: expected_sk_len, got: sk.len() });
    }
    let m_prime = build_composite_prehash(P::LABEL_SIG, msg, app_ctx)?;
    let (pq_sk_bytes, ed_sk_bytes) = sk.split_at(P::PQ_SK_LEN);
    let pq_sk = slh_dsa::SigningKey::<P>::try_from(pq_sk_bytes)
        .map_err(|_| CryptoError::InvalidKeyFormat("malformed SLH-DSA signing key"))?;
    let mut opt_rand = Zeroizing::new(vec![0u8; P::N_BYTES]);
    SysRng.try_fill_bytes(&mut opt_rand).map_err(|_| CryptoError::RngFailure)?;
    let pq_sig = pq_sk.try_sign_with_context(&m_prime, P::LABEL_SIG, Some(&opt_rand))
        .map_err(|e| CryptoError::SignatureFailure(format!("SLH-DSA sign failed: {e}")))?;
    let pq_sig_bytes = pq_sig.to_vec();
    debug_assert_eq!(pq_sig_bytes.len(), P::PQ_SIG_LEN);
    let ed_sk_arr: [u8; ED25519_SK_LEN] = ed_sk_bytes
        .try_into().map_err(|_| CryptoError::InvalidKeyFormat("malformed Ed25519 signing key"))?;
    let ed_sk = EdSigningKey::from_bytes(&ed_sk_arr);
    let ed_sig = ed_sk.sign(&m_prime);
    let mut sig = Vec::with_capacity(P::PQ_SIG_LEN + ED25519_SIG_LEN);
    sig.extend_from_slice(&pq_sig_bytes);
    sig.extend_from_slice(&ed_sig.to_bytes());
    Ok(sig)
}

/// Verify an `(slh_dsa || Ed25519)` composite signature without short-circuiting.
#[must_use]
pub fn slh_ed25519_verify<P: SlhCompositeParams>(vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
    let expected_vk_len = P::PQ_VK_LEN + ED25519_VK_LEN;
    let expected_sig_len = P::PQ_SIG_LEN + ED25519_SIG_LEN;
    if vk.len() != expected_vk_len || sig.len() != expected_sig_len { return false; }
    let Ok(m_prime) = build_composite_prehash(P::LABEL_SIG, msg, app_ctx) else {
        return false;
    };
    let (pq_vk_bytes, ed_vk_bytes) = vk.split_at(P::PQ_VK_LEN);
    let (pq_sig_bytes, ed_sig_bytes) = sig.split_at(P::PQ_SIG_LEN);
    let ok_pq: u8 = match (slh_dsa::VerifyingKey::<P>::try_from(pq_vk_bytes),
        slh_dsa::Signature::<P>::try_from(pq_sig_bytes)) {
        (Ok(pq_vk), Ok(pq_sig)) => {
            u8::from(pq_vk.try_verify_with_context(&m_prime, P::LABEL_SIG, &pq_sig).is_ok())
        }
        _ => 0,
    };
    let ok_ed: u8 = match (
        <[u8; ED25519_VK_LEN]>::try_from(ed_vk_bytes)
            .ok().and_then(|arr| EdVerifyingKey::from_bytes(&arr).ok()), EdSignature::from_slice(ed_sig_bytes).ok(),
    ) { (Some(ed_vk), Some(ed_sig)) => u8::from(ed_vk.verify_strict(&m_prime, &ed_sig).is_ok()), _ => 0 };
    crate::verified_crypto::exec_strict_and_verify(ok_pq, ok_ed)
}

/// Deterministically generate an `(ML-DSA-87 || Ed25519)` composite signing keypair
pub fn mldsa87_ed25519_keygen(
    seed_64b: &[u8; 64],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let mut xof = blake3::Hasher::new_derive_key("mycelium-v1-mldsa87-ed25519-keygen");
    xof.update(SUITE03_SIG_LABEL);
    xof.update(seed_64b);
    let mut reader = xof.finalize_xof();
    let mut pq_seed = Zeroizing::new([0u8; KEY_GENERATION_RANDOMNESS_SIZE]);
    let mut ed_seed = Zeroizing::new([0u8; ED25519_SK_LEN]);
    reader.fill(&mut *pq_seed);
    reader.fill(&mut *ed_seed);
    let pq_kp = ml_dsa_87::generate_key_pair(*pq_seed);
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    let ed_vk = ed_sk.verifying_key();
    let mut vk = Vec::with_capacity(MLDSA87_VK_LEN + ED25519_VK_LEN);
    vk.extend_from_slice(pq_kp.verification_key.as_slice());
    vk.extend_from_slice(ed_vk.as_bytes());
    let mut sk = Zeroizing::new(Vec::with_capacity(MLDSA87_SK_LEN + ED25519_SK_LEN));
    sk.extend_from_slice(pq_kp.signing_key.as_slice());
    sk.extend_from_slice(&ed_sk.to_bytes());
    Ok((vk, sk))
}

/// Sign `msg` with context `app_ctx` using an `(ML-DSA-87 || Ed25519)` composite signing key.
pub fn mldsa87_ed25519_sign(sk: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let expected_sk_len = MLDSA87_SK_LEN + ED25519_SK_LEN;
    if sk.len() != expected_sk_len {
        return Err(CryptoError::InvalidSecretKeyLength { expected: expected_sk_len, got: sk.len() });
    }
    let m_prime = build_composite_prehash(SUITE03_SIG_LABEL, msg, app_ctx)?;
    let (pq_sk_bytes, ed_sk_bytes) = sk.split_at(MLDSA87_SK_LEN);
    let pq_sk_arr: [u8; MLDSA87_SK_LEN] = pq_sk_bytes
        .try_into().map_err(|_| CryptoError::InvalidKeyFormat("malformed ML-DSA-87 signing key"))?;
    let pq_sk = MLDSA87SigningKey::new(pq_sk_arr);
    let mut signing_rand = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
    SysRng.try_fill_bytes(&mut *signing_rand).map_err(|_| CryptoError::RngFailure)?;
    let pq_sig = ml_dsa_87::sign(&pq_sk, &m_prime, SUITE03_SIG_LABEL, *signing_rand)
        .map_err(|e| CryptoError::SignatureFailure(format!("ML-DSA-87 sign failed: {e:?}")))?;
    let ed_sk_arr: [u8; ED25519_SK_LEN] = ed_sk_bytes
        .try_into().map_err(|_| CryptoError::InvalidKeyFormat("malformed Ed25519 signing key"))?;
    let ed_sk = EdSigningKey::from_bytes(&ed_sk_arr);
    let ed_sig = ed_sk.sign(&m_prime);
    let mut sig = Vec::with_capacity(MLDSA87_SIG_LEN + ED25519_SIG_LEN);
    sig.extend_from_slice(pq_sig.as_slice());
    sig.extend_from_slice(&ed_sig.to_bytes());
    Ok(sig)
}

/// Verify an `(ML-DSA-87 || Ed25519)` composite signature without short-circuiting.
#[must_use]
pub fn mldsa87_ed25519_verify(vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
    let expected_vk_len = MLDSA87_VK_LEN + ED25519_VK_LEN;
    let expected_sig_len = MLDSA87_SIG_LEN + ED25519_SIG_LEN;
    if vk.len() != expected_vk_len || sig.len() != expected_sig_len { return false; }
    let Ok(m_prime) = build_composite_prehash(SUITE03_SIG_LABEL, msg, app_ctx) else {
        return false;
    };
    let (pq_vk_bytes, ed_vk_bytes) = vk.split_at(MLDSA87_VK_LEN);
    let (pq_sig_bytes, ed_sig_bytes) = sig.split_at(MLDSA87_SIG_LEN);
    let ok_pq: u8 = match (
        <[u8; MLDSA87_VK_LEN]>::try_from(pq_vk_bytes),
        <[u8; MLDSA87_SIG_LEN]>::try_from(pq_sig_bytes)) {
        (Ok(vk_arr), Ok(sig_arr)) => {
            let pq_vk = MLDSA87VerificationKey::new(vk_arr);
            let pq_sig = MLDSA87Signature::new(sig_arr);
            u8::from(ml_dsa_87::verify(&pq_vk, &m_prime, SUITE03_SIG_LABEL, &pq_sig).is_ok())
        }
        _ => 0,
    };
    let ok_ed: u8 = match (
        <[u8; ED25519_VK_LEN]>::try_from(ed_vk_bytes)
            .ok().and_then(|arr| EdVerifyingKey::from_bytes(&arr).ok()), EdSignature::from_slice(ed_sig_bytes).ok(),
    ) { (Some(ed_vk), Some(ed_sig)) => u8::from(ed_vk.verify_strict(&m_prime, &ed_sig).is_ok()), _ => 0 };
    crate::verified_crypto::exec_strict_and_verify(ok_pq, ok_ed)
}

/// Extract the deterministic 32-byte Ed25519 clamped scalar and 32-byte compressed
/// Edwards25519 public key from a Suite `0x03` (`ML-DSA-87 || Ed25519`) signing key.
pub fn mldsa87_ed25519_extract_ed25519_keypair(
    sk: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), CryptoError> {
    let expected_sk_len = MLDSA87_SK_LEN + ED25519_SK_LEN;
    if sk.len() != expected_sk_len {
        return Err(CryptoError::InvalidSecretKeyLength { expected: expected_sk_len, got: sk.len() });
    }
    let ed_sk_arr = Zeroizing::new(
        <[u8; ED25519_SK_LEN]>::try_from(&sk[MLDSA87_SK_LEN..])
            .map_err(|_| CryptoError::InvalidKeyFormat("malformed Ed25519 signing key"))?,
    );
    let digest = Zeroizing::new(Sha512::digest(*ed_sk_arr));
    let mut raw_scalar = Zeroizing::new([0u8; 32]);
    raw_scalar.copy_from_slice(&digest[..32]);
    let clamped_scalar = Zeroizing::new(clamp_integer(*raw_scalar));
    let ed_sk = EdSigningKey::from_bytes(&ed_sk_arr);
    let ed_vk = ed_sk.verifying_key().to_bytes();
    Ok((clamped_scalar, ed_vk))
}

/// Extract and validate the 32-byte compressed Edwards25519 public key from a
/// Suite `0x03` (`ML-DSA-87 || Ed25519`) verifying key.
pub fn mldsa87_ed25519_extract_ed25519_vk(vk: &[u8]) -> Result<[u8; 32], CryptoError> {
    let expected_vk_len = MLDSA87_VK_LEN + ED25519_VK_LEN;
    if vk.len() != expected_vk_len {
        return Err(CryptoError::InvalidPublicKeyLength { expected: expected_vk_len, got: vk.len() });
    }
    let ed_vk_arr: [u8; ED25519_VK_LEN] = vk[MLDSA87_VK_LEN..]
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyFormat("malformed Ed25519 verifying key"))?;
    let pt = CompressedEdwardsY(ed_vk_arr)
        .decompress_rfc8032()
        .ok_or(CryptoError::InvalidKeyFormat("non-canonical Edwards25519 verifying key"))?;
    if pt.is_small_order() || !pt.is_torsion_free() {
        return Err(CryptoError::LowOrderPoint);
    }
    Ok(ed_vk_arr)
}
