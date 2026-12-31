// SPDX-License-Identifier: AGPL-3.0-or-later
//! Post-Quantum Agility Registry and `CryptoSubstrate` trait.

use core::fmt;
use frodo_kem_rs::Algorithm as FrodoAlgorithm;
use hqc_kem::hqc256;
use libcrux_ml_kem::mlkem1024::{ self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey };
use libcrux_ml_kem::{KEY_GENERATION_SEED_SIZE as MLKEM_KEYGEN_SEED_LEN, SHARED_SECRET_SIZE as MLKEM_SS_LEN};
use rand::rngs::SysRng;
use rand_core::{CryptoRng, TryRng};
use serde::{Deserialize, Serialize};
use slh_dsa::{Sha2_128f, Sha2_256f, Shake256f};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::combiner::{ SUITE01_KEM_LABEL, SUITE02_KEM_LABEL, SUITE03_KEM_LABEL, universal_combine };
use crate::composite_sig::{
    mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
    mldsa87_ed25519_keygen, mldsa87_ed25519_sign, mldsa87_ed25519_verify, slh_ed25519_keygen,
    slh_ed25519_sign, slh_ed25519_verify,
};
use crate::elligator_dirty::{
    DirtyX25519Keypair, X25519_LEN, decode_elligator2_representative, dirty_x25519_dh,
};
use crate::error::CryptoError;

/// Standardized Mycelium cryptographic suite identifiers.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SuiteId {
    Frodo1344SlhSha2 = 0x01,
    Hqc256SlhShake = 0x02,
    MlKem1024MlDsa87 = 0x03,
}

impl SuiteId {
    /// Parse a wire suite byte, rejecting `0xFF` (Classic McEliece / binary Goppa
    pub const fn from_byte(b: u8) -> Result<Self, CryptoError> {
        match crate::verified_crypto::decode_suite_byte(b) {
            Ok(crate::verified_crypto::SUITE_FRODO_BYTE) => Ok(Self::Frodo1344SlhSha2),
            Ok(crate::verified_crypto::SUITE_HQC_BYTE) => Ok(Self::Hqc256SlhShake),
            Ok(crate::verified_crypto::SUITE_MLKEM_BYTE) => Ok(Self::MlKem1024MlDsa87),
            Ok(other) => Err(CryptoError::UnsupportedSuite(other)),
            Err(crate::verified_crypto::SUITE_DEPRECATED_BYTE) => Err(CryptoError::SuiteDeprecated),
            Err(other) => Err(CryptoError::UnsupportedSuite(other)),
        }
    }
    /// Return the canonical `u8` wire identifier for this suite.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        crate::verified_crypto::encode_suite_byte(self as u8)
    }
}

/// 32-byte hybrid shared secret, zeroized on drop and compared in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret(pub [u8; 32]);

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice { self.0.ct_eq(&other.0) }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool { bool::from(self.ct_eq(other)) }
}

impl Eq for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("SharedSecret([REDACTED])") }
}

/// Swappable Layer 0 cryptographic substrate enforcing strict-AND PQ/T hybrid
pub trait CryptoSubstrate: Send + Sync + 'static {
    fn suite_id(&self) -> SuiteId;
    fn kem_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>;
    fn kem_encaps_deterministic(
        &self,
        ek_wire: &[u8],
        encaps_seed_64b: &[u8; 64],
    ) -> Result<(Vec<u8>, SharedSecret), CryptoError>;
    fn kem_encaps(&self, ek_wire: &[u8]) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        let mut seed = Zeroizing::new([0u8; 64]);
        SysRng.try_fill_bytes(&mut *seed).map_err(|_| CryptoError::RngFailure)?;
        self.kem_encaps_deterministic(ek_wire, &seed)
    }
    fn kem_encaps_with_rng(&self, ek_wire: &[u8],
        rng: &mut dyn CryptoRng) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        let mut seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *seed);
        self.kem_encaps_deterministic(ek_wire, &seed)
    }
    fn kem_decaps(&self, dk: &[u8], ek_wire: &[u8], ct_wire: &[u8]) -> Result<SharedSecret, CryptoError>;
    fn sig_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>;
    fn sig_sign(&self, sk: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool;
}

/// Look up the static [`CryptoSubstrate`] implementation for a wire suite byte.
pub fn substrate_for_suite(id: u8) -> Result<&'static dyn CryptoSubstrate, CryptoError> {
    match SuiteId::from_byte(id)? {
        SuiteId::Frodo1344SlhSha2 => Ok(&Suite01Frodo1344SlhSha2),
        SuiteId::Hqc256SlhShake => Ok(&Suite02Hqc256SlhShake),
        SuiteId::MlKem1024MlDsa87 => Ok(&Suite03MlKem1024MlDsa87),
    }
}

fn derive_hybrid_seeds(
    pq_ctx: &str,
    t_ctx: &str,
    suite: SuiteId,
    seed_64b: &[u8; 64],
    pq_seed_len: usize,
) -> (Zeroizing<Vec<u8>>, Zeroizing<[u8; 64]>) {
    let mut pq_xof = blake3::Hasher::new_derive_key(pq_ctx);
    pq_xof.update(&[suite.as_byte()]);
    pq_xof.update(seed_64b);
    let mut pq_seed = Zeroizing::new(vec![0u8; pq_seed_len]);
    pq_xof.finalize_xof().fill(&mut pq_seed);
    let mut t_xof = blake3::Hasher::new_derive_key(t_ctx);
    t_xof.update(&[suite.as_byte()]);
    t_xof.update(seed_64b);
    let mut t_seed = Zeroizing::new([0u8; 64]);
    t_xof.finalize_xof().fill(&mut *t_seed);
    (pq_seed, t_seed)
}

fn pack_hybrid_wire(pq: &[u8], t: &[u8; X25519_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pq.len() + X25519_LEN);
    out.extend_from_slice(pq);
    out.extend_from_slice(t);
    out
}

fn pack_hybrid_dk(pq: &[u8], t: &[u8; X25519_LEN]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(pq.len() + X25519_LEN));
    out.extend_from_slice(pq);
    out.extend_from_slice(t);
    out
}

fn combine_kem_dh(
    pq_ss: &[u8],
    t_sk: &[u8; X25519_LEN],
    is_encaps: bool,
    ct: (&[u8], &[u8; 32]),
    ek: (&[u8], &[u8; 32]), label: &[u8]) -> Result<SharedSecret, CryptoError> {
    let ss_t = dirty_x25519_dh(t_sk, if is_encaps { ek.1 } else { ct.1 })?;
    Ok(SharedSecret(universal_combine(pq_ss, &ss_t, ct.0, ct.1, ek.0, ek.1, label)))
}

fn split_wire_hybrid(bytes: &[u8], expected_pq_len: usize,
    is_ciphertext: bool) -> Result<(&[u8], [u8; X25519_LEN]), CryptoError> {
    let expected = expected_pq_len + X25519_LEN;
    if bytes.len() != expected {
        return Err(if is_ciphertext { CryptoError::InvalidCiphertextLength { expected, got: bytes.len() }
        } else { CryptoError::InvalidPublicKeyLength { expected, got: bytes.len() }
        });
    }
    let (pq_part, t_rep_slice) = bytes.split_at(expected_pq_len);
    let t_rep: [u8; X25519_LEN] = t_rep_slice
        .try_into().map_err(|_| CryptoError::InvalidKeyFormat("invalid X25519 representative length"))?;
    Ok((pq_part, t_rep))
}

fn split_hybrid_dk(dk: &[u8], expected_pq_dk_len: usize) -> Result<(&[u8], [u8; X25519_LEN]), CryptoError> {
    let expected = expected_pq_dk_len + X25519_LEN;
    if dk.len() != expected {
        return Err(CryptoError::InvalidSecretKeyLength { expected, got: dk.len() });
    }
    let (pq_dk, t_sk_slice) = dk.split_at(expected_pq_dk_len);
    let mut t_sk = [0u8; X25519_LEN];
    t_sk.copy_from_slice(t_sk_slice);
    Ok((pq_dk, t_sk))
}

fn suite01_kem_keygen(seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let alg = FrodoAlgorithm::FrodoKem1344Shake;
    let params = alg.params();
    let (pq_seed, t_seed) = derive_hybrid_seeds("mycelium-v1-kem-pq-keygen", "mycelium-v1-kem-t-keygen",
        SuiteId::Frodo1344SlhSha2, seed_64b, params.key_seed_length);
    let (pq_ek, pq_dk) = alg .generate_keypair_from_seed(&*pq_seed)
        .map_err(|e| CryptoError::KemFailure(format!("FrodoKEM-1344-SHAKE keygen: {e}")))?;
    let t_kp = DirtyX25519Keypair::from_seed(&t_seed)?;
    Ok((pack_hybrid_wire(pq_ek.value(), &t_kp.wire_representative),
        pack_hybrid_dk(pq_dk.value(), &t_kp.clamped_secret)))
}

fn suite01_kem_encaps_deterministic(
    ek_wire: &[u8],
    encaps_seed_64b: &[u8; 64],
) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
    let alg = FrodoAlgorithm::FrodoKem1344Shake;
    let params = alg.params();
    let (ek_pq_bytes, ek_t_rep) = split_wire_hybrid(ek_wire, params.encryption_key_length, false)?;
    let ek_t_pt = decode_elligator2_representative(&ek_t_rep);
    let pq_ek = alg.encryption_key_from_bytes(ek_pq_bytes)
        .map_err(|e| CryptoError::KemFailure(format!("FrodoKEM-1344-SHAKE ek parse: {e}")))?;
    let (pq_seed, t_seed) = derive_hybrid_seeds("mycelium-v1-kem-pq-encaps", "mycelium-v1-kem-t-encaps",
        SuiteId::Frodo1344SlhSha2, encaps_seed_64b, params.message_length + params.salt_length);
    let (msg, salt) = pq_seed.split_at(params.message_length);
    let (pq_ct, pq_ss) = alg .encapsulate(&pq_ek, msg, salt)
        .map_err(|e| CryptoError::KemFailure(format!("FrodoKEM-1344-SHAKE encaps: {e}")))?;
    let ephem_t = DirtyX25519Keypair::from_seed(&t_seed)?;
    let ss_h = combine_kem_dh(pq_ss.value(),
        &ephem_t.clamped_secret,
        true,
        (pq_ct.value(), &ephem_t.decoded_u_point), (ek_pq_bytes, &ek_t_pt),
        SUITE01_KEM_LABEL,
    )?;
    Ok((pack_hybrid_wire(pq_ct.value(), &ephem_t.wire_representative), ss_h))
}

fn suite01_kem_decaps(dk: &[u8], ek_wire: &[u8], ct_wire: &[u8]) -> Result<SharedSecret, CryptoError> {
    let alg = FrodoAlgorithm::FrodoKem1344Shake;
    let params = alg.params();
    let (dk_pq_bytes, mut t_sk) = split_hybrid_dk(dk, params.decryption_key_length)?;
    let res = (|| {
        let (ek_pq_bytes, ek_t_rep) = split_wire_hybrid(ek_wire, params.encryption_key_length, false)?;
        let (ct_pq_bytes, ct_t_rep) = split_wire_hybrid(ct_wire, params.ciphertext_length, true)?;
        let pq_dk = alg.decryption_key_from_bytes(dk_pq_bytes)
            .map_err(|e| CryptoError::KemFailure(format!("FrodoKEM-1344-SHAKE dk parse: {e}")))?;
        let pq_ct = alg.ciphertext_from_bytes(ct_pq_bytes)
            .map_err(|e| CryptoError::KemFailure(format!("FrodoKEM-1344-SHAKE ct parse: {e}")))?;
        let pq_ss = pq_dk.decapsulate_shared_secret(&pq_ct)
            .map_err(|e| CryptoError::KemFailure(format!("FrodoKEM-1344-SHAKE decap: {e}")))?;
        combine_kem_dh(pq_ss.value(),
            &t_sk,
            false,
            (ct_pq_bytes, &decode_elligator2_representative(&ct_t_rep)),
            (ek_pq_bytes, &decode_elligator2_representative(&ek_t_rep)), SUITE01_KEM_LABEL)
    })();
    t_sk.zeroize();
    res
}

/// Suite `0x01` substrate: Salted FrodoKEM-1344-SHAKE + Dirty Elligator2-X25519;
#[derive(Copy, Clone, Debug, Default)]
pub struct Suite01Frodo1344SlhSha2;

impl CryptoSubstrate for Suite01Frodo1344SlhSha2 {
    fn suite_id(&self) -> SuiteId { SuiteId::Frodo1344SlhSha2 }
    fn kem_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        suite01_kem_keygen(seed_64b)
    }
    fn kem_encaps_deterministic(
        &self,
        ek_wire: &[u8],
        encaps_seed_64b: &[u8; 64],
    ) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        suite01_kem_encaps_deterministic(ek_wire, encaps_seed_64b)
    }
    fn kem_decaps(&self, dk: &[u8], ek_wire: &[u8], ct_wire: &[u8]) -> Result<SharedSecret, CryptoError> {
        suite01_kem_decaps(dk, ek_wire, ct_wire)
    }
    fn sig_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        slh_ed25519_keygen::<Sha2_256f>(seed_64b)
    }
    fn sig_sign(&self, sk: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
        slh_ed25519_sign::<Sha2_256f>(sk, msg, app_ctx)
    }
    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
        slh_ed25519_verify::<Sha2_256f>(vk, msg, sig, app_ctx)
    }
}

/// Fast ticket signer helper for Suite `0x01`: Salted FrodoKEM-1344-SHAKE +
#[derive(Copy, Clone, Debug, Default)]
pub struct Suite01TicketSlh128f;

impl CryptoSubstrate for Suite01TicketSlh128f {
    fn suite_id(&self) -> SuiteId { SuiteId::Frodo1344SlhSha2 }
    fn kem_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        suite01_kem_keygen(seed_64b)
    }
    fn kem_encaps_deterministic(
        &self,
        ek_wire: &[u8],
        encaps_seed_64b: &[u8; 64],
    ) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        suite01_kem_encaps_deterministic(ek_wire, encaps_seed_64b)
    }
    fn kem_decaps(&self, dk: &[u8], ek_wire: &[u8], ct_wire: &[u8]) -> Result<SharedSecret, CryptoError> {
        suite01_kem_decaps(dk, ek_wire, ct_wire)
    }
    fn sig_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        slh_ed25519_keygen::<Sha2_128f>(seed_64b)
    }
    fn sig_sign(&self, sk: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
        slh_ed25519_sign::<Sha2_128f>(sk, msg, app_ctx)
    }
    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
        slh_ed25519_verify::<Sha2_128f>(vk, msg, sig, app_ctx)
    }
}

/// Suite `0x02` substrate: HQC-256 + Dirty Elligator2-X25519;
#[derive(Copy, Clone, Debug, Default)]
pub struct Suite02Hqc256SlhShake;

impl CryptoSubstrate for Suite02Hqc256SlhShake {
    fn suite_id(&self) -> SuiteId { SuiteId::Hqc256SlhShake }
    fn kem_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let (pq_seed, t_seed) = derive_hybrid_seeds("mycelium-v1-kem-pq-keygen", "mycelium-v1-kem-t-keygen",
            SuiteId::Hqc256SlhShake, seed_64b, 32);
        let pq_seed_arr: [u8; 32] = pq_seed
            .as_slice().try_into().map_err(|_| CryptoError::KemFailure("HQC-256 seed length".into()))?;
        let (pq_ek, pq_dk) = hqc256::generate_key_deterministic(&pq_seed_arr);
        let t_kp = DirtyX25519Keypair::from_seed(&t_seed)?;
        Ok((pack_hybrid_wire(pq_ek.as_ref(), &t_kp.wire_representative),
            pack_hybrid_dk(pq_dk.as_ref(), &t_kp.clamped_secret)))
    }
    fn kem_encaps_deterministic(
        &self,
        ek_wire: &[u8],
        encaps_seed_64b: &[u8; 64],
    ) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        let (ek_pq_bytes, ek_t_rep) = split_wire_hybrid(ek_wire, hqc256::PUBLIC_KEY_SIZE, false)?;
        let pq_ek = hqc256::EncapsulationKey::try_from(ek_pq_bytes)
            .map_err(|e| CryptoError::KemFailure(format!("HQC-256 ek parse: {e:?}")))?;
        let (pq_seed, t_seed) = derive_hybrid_seeds("mycelium-v1-kem-pq-encaps", "mycelium-v1-kem-t-encaps",
            SuiteId::Hqc256SlhShake, encaps_seed_64b, hqc256::MESSAGE_SIZE + hqc256::SALT_SIZE);
        let (msg, salt_slice) = pq_seed.split_at(hqc256::MESSAGE_SIZE);
        let salt: [u8; hqc256::SALT_SIZE] = salt_slice
            .try_into().map_err(|_| CryptoError::KemFailure("HQC-256 salt length".into()))?;
        let (pq_ct, pq_ss) = pq_ek .encapsulate_deterministic(msg, &salt)
            .map_err(|e| CryptoError::KemFailure(format!("HQC-256 encaps: {e:?}")))?;
        let ephem_t = DirtyX25519Keypair::from_seed(&t_seed)?;
        let ss_h = combine_kem_dh(pq_ss.as_ref(),
            &ephem_t.clamped_secret,
            true,
            (pq_ct.as_ref(), &ephem_t.decoded_u_point),
            (ek_pq_bytes, &decode_elligator2_representative(&ek_t_rep)),
            SUITE02_KEM_LABEL,
        )?;
        Ok((pack_hybrid_wire(pq_ct.as_ref(), &ephem_t.wire_representative), ss_h))
    }
    fn kem_decaps(&self, dk: &[u8], ek_wire: &[u8], ct_wire: &[u8]) -> Result<SharedSecret, CryptoError> {
        let (dk_pq_bytes, mut t_sk) = split_hybrid_dk(dk, hqc256::SECRET_KEY_SIZE)?;
        let res = (|| {
            let (ek_pq_bytes, ek_t_rep) = split_wire_hybrid(ek_wire, hqc256::PUBLIC_KEY_SIZE, false)?;
            let (ct_pq_bytes, ct_t_rep) = split_wire_hybrid(ct_wire, hqc256::CIPHERTEXT_SIZE, true)?;
            let pq_dk = hqc256::DecapsulationKey::try_from(dk_pq_bytes)
                .map_err(|e| CryptoError::KemFailure(format!("HQC-256 dk parse: {e:?}")))?;
            let pq_ct = hqc256::Ciphertext::try_from(ct_pq_bytes)
                .map_err(|e| CryptoError::KemFailure(format!("HQC-256 ct parse: {e:?}")))?;
            let pq_ss = pq_dk.decapsulate(&pq_ct);
            combine_kem_dh(pq_ss.as_ref(),
                &t_sk,
                false,
                (ct_pq_bytes, &decode_elligator2_representative(&ct_t_rep)),
                (ek_pq_bytes, &decode_elligator2_representative(&ek_t_rep)), SUITE02_KEM_LABEL)
        })();
        t_sk.zeroize();
        res
    }
    fn sig_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        slh_ed25519_keygen::<Shake256f>(seed_64b)
    }
    fn sig_sign(&self, sk: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
        slh_ed25519_sign::<Shake256f>(sk, msg, app_ctx)
    }
    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
        slh_ed25519_verify::<Shake256f>(vk, msg, sig, app_ctx)
    }
}

/// Suite `0x03` substrate: ML-KEM-1024 + Dirty Elligator2-X25519;
#[derive(Copy, Clone, Debug, Default)]
pub struct Suite03MlKem1024MlDsa87;

impl CryptoSubstrate for Suite03MlKem1024MlDsa87 {
    fn suite_id(&self) -> SuiteId { SuiteId::MlKem1024MlDsa87 }
    fn kem_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let (pq_seed, t_seed) = derive_hybrid_seeds("mycelium-v1-kem-pq-keygen", "mycelium-v1-kem-t-keygen",
            SuiteId::MlKem1024MlDsa87, seed_64b, MLKEM_KEYGEN_SEED_LEN);
        let pq_seed_arr: [u8; MLKEM_KEYGEN_SEED_LEN] = pq_seed
            .as_slice().try_into().map_err(|_| CryptoError::KemFailure("ML-KEM-1024 seed length".into()))?;
        let kp = mlkem1024::generate_key_pair(pq_seed_arr);
        let t_kp = DirtyX25519Keypair::from_seed(&t_seed)?;
        Ok((pack_hybrid_wire(kp.pk(), &t_kp.wire_representative),
            pack_hybrid_dk(kp.sk(), &t_kp.clamped_secret)))
    }
    fn kem_encaps_deterministic(
        &self,
        ek_wire: &[u8],
        encaps_seed_64b: &[u8; 64],
    ) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        let (ek_pq_bytes, ek_t_rep) = split_wire_hybrid(ek_wire, MlKem1024PublicKey::len(), false)?;
        let pq_ek = MlKem1024PublicKey::try_from(ek_pq_bytes)
            .map_err(|_| CryptoError::InvalidKeyFormat("ML-KEM-1024 ek length"))?;
        if !mlkem1024::validate_public_key(&pq_ek) {
            return Err(CryptoError::InvalidKeyFormat(
                "ML-KEM-1024 public key failed FIPS 203 validation",
            ));
        }
        let (pq_seed, t_seed) = derive_hybrid_seeds("mycelium-v1-kem-pq-encaps", "mycelium-v1-kem-t-encaps",
            SuiteId::MlKem1024MlDsa87, encaps_seed_64b, MLKEM_SS_LEN);
        let pq_rand: [u8; MLKEM_SS_LEN] = pq_seed
            .as_slice().try_into().map_err(|_| CryptoError::KemFailure("ML-KEM-1024 encaps rand length".into()))?;
        let (pq_ct, mut pq_ss) = mlkem1024::encapsulate(&pq_ek, pq_rand);
        let ephem_t = DirtyX25519Keypair::from_seed(&t_seed)?;
        let ss_h = combine_kem_dh(pq_ss.as_slice(),
            &ephem_t.clamped_secret,
            true,
            (pq_ct.as_slice(), &ephem_t.decoded_u_point),
            (ek_pq_bytes, &decode_elligator2_representative(&ek_t_rep)),
            SUITE03_KEM_LABEL,
        );
        pq_ss.zeroize();
        Ok((pack_hybrid_wire(pq_ct.as_slice(), &ephem_t.wire_representative), ss_h?))
    }
    fn kem_decaps(&self, dk: &[u8], ek_wire: &[u8], ct_wire: &[u8]) -> Result<SharedSecret, CryptoError> {
        let (dk_pq_bytes, mut t_sk) = split_hybrid_dk(dk, MlKem1024PrivateKey::len())?;
        let res = (|| {
            let (ek_pq_bytes, ek_t_rep) = split_wire_hybrid(ek_wire, MlKem1024PublicKey::len(), false)?;
            let (ct_pq_bytes, ct_t_rep) = split_wire_hybrid(ct_wire, MlKem1024Ciphertext::len(), true)?;
            let pq_dk = MlKem1024PrivateKey::try_from(dk_pq_bytes)
                .map_err(|_| CryptoError::InvalidKeyFormat("ML-KEM-1024 dk length"))?;
            let pq_ct = MlKem1024Ciphertext::try_from(ct_pq_bytes)
                .map_err(|_| CryptoError::InvalidKeyFormat("ML-KEM-1024 ct length"))?;
            let mut pq_ss = mlkem1024::decapsulate(&pq_dk, &pq_ct);
            let res = combine_kem_dh(pq_ss.as_slice(),
                &t_sk,
                false,
                (ct_pq_bytes, &decode_elligator2_representative(&ct_t_rep)),
                (ek_pq_bytes, &decode_elligator2_representative(&ek_t_rep)),
                SUITE03_KEM_LABEL,
            );
            pq_ss.zeroize();
            res
        })();
        t_sk.zeroize();
        res
    }
    fn sig_keygen(&self, seed_64b: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        mldsa87_ed25519_keygen(seed_64b)
    }
    fn sig_sign(&self, sk: &[u8], msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
        mldsa87_ed25519_sign(sk, msg, app_ctx)
    }
    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
        mldsa87_ed25519_verify(vk, msg, sig, app_ctx)
    }
}

impl Suite03MlKem1024MlDsa87 {
    /// Extract the deterministic 32-byte Ed25519 clamped scalar and 32-byte compressed
    /// Edwards25519 public key from a Suite `0x03` (`ML-DSA-87 || Ed25519`) signing key.
    pub fn extract_ed25519_keypair(
        &self,
        sk: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), CryptoError> {
        mldsa87_ed25519_extract_ed25519_keypair(sk)
    }

    /// Extract and validate the 32-byte compressed Edwards25519 public key from a
    /// Suite `0x03` (`ML-DSA-87 || Ed25519`) verifying key.
    pub fn extract_ed25519_vk(&self, vk: &[u8]) -> Result<[u8; 32], CryptoError> {
        mldsa87_ed25519_extract_ed25519_vk(vk)
    }
}
