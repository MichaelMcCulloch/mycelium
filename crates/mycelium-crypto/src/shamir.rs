// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shamir Secret Sharing over GF(2^8) via `vsss-rs` with Suite `0x01`

use rand::rngs::SysRng;
use rand_core::{CryptoRng, TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use vsss_rs::Gf256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::substrate::{CryptoSubstrate, Suite01Frodo1344SlhSha2};
use crate::symmetric::{ derive_key, xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt };

/// Default Shamir recovery threshold `k = 3`.
pub const DEFAULT_RECOVERY_THRESHOLD: u8 = 3;

/// Default total Shamir guardian shares `n = 5`.
pub const DEFAULT_RECOVERY_SHARES: u8 = 5;

/// Length of a raw Shamir share over GF(2^8) for a 64-byte root seed
pub use crate::verified_crypto::ROOT_SEED_SHARE_LEN;

/// An encrypted Shamir recovery share encapsulated under a guardian's
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianEncryptedShare {
    pub guardian_index: u8,
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub encrypted_share: Vec<u8>,
}

fn share_aad(guardian_index: u8) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[..27].copy_from_slice(b"mycelium-v1-shamir-share-v1");
    aad[27] = guardian_index;
    aad
}

/// Split a 64-byte root seed over `GF(2^8)` into `n` shares with threshold `k`
pub fn split_and_encapsulate_root_seed(
    root_seed_64b: &[u8; 64],
    threshold_k: u8,
    guardian_ek_wires: &[&[u8]],
) -> Result<Vec<GuardianEncryptedShare>, CryptoError> {
    let mut rng = UnwrapErr(SysRng);
    split_and_encapsulate_root_seed_with_rng(root_seed_64b, threshold_k, guardian_ek_wires, &mut rng)
}

/// Split a 64-byte root seed over `GF(2^8)` into `n` shares with threshold `k`
pub fn split_and_encapsulate_root_seed_with_rng<R: CryptoRng + ?Sized>(
    root_seed_64b: &[u8; 64],
    threshold_k: u8,
    guardian_ek_wires: &[&[u8]],
    rng: &mut R,
) -> Result<Vec<GuardianEncryptedShare>, CryptoError> {
    let total_n = guardian_ek_wires.len();
    if !crate::verified_crypto::validate_shamir_split_params(threshold_k, total_n) {
        if threshold_k < crate::verified_crypto::SHAMIR_MIN_THRESHOLD {
            return Err(CryptoError::ShamirError(
                "Shamir threshold k must be at least 2".into(),
            ));
        }
        return Err(CryptoError::ShamirError(format!(
            "invalid Shamir parameters: threshold {threshold_k}, guardians {total_n}"
        )));
    }
    let raw_shares = Zeroizing::new(
        Gf256::split_bytes(threshold_k as usize, total_n, root_seed_64b.as_slice(), &mut *rng)
            .map_err(|e| CryptoError::ShamirError(format!("vsss-rs split failed: {e:?}")))?,
    );
    let suite01 = Suite01Frodo1344SlhSha2;
    let mut encrypted = Vec::with_capacity(total_n);
    for (idx, (raw_share, ek_wire)) in raw_shares.iter().zip(guardian_ek_wires.iter()).enumerate() {
        let guardian_index = (idx + 1) as u8;
        let mut encaps_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *encaps_seed);
        let (kem_ciphertext, ss) = suite01.kem_encaps_deterministic(ek_wire, &encaps_seed)?;
        let aead_key = Zeroizing::new(derive_key("mycelium-v1-shamir-share-aead", &ss.0));
        let mut nonce = [0u8; 24];
        SysRng.try_fill_bytes(&mut nonce).map_err(|_| CryptoError::RngFailure)?;
        let aad = share_aad(guardian_index);
        let encrypted_share = xchacha20_poly1305_encrypt(&aead_key, &nonce, &aad, raw_share)?;
        encrypted.push(GuardianEncryptedShare { guardian_index, kem_ciphertext, nonce, encrypted_share });
    }
    Ok(encrypted)
}

/// Decapsulate and decrypt a single [`GuardianEncryptedShare`] using the
pub fn decapsulate_guardian_share(share: &GuardianEncryptedShare, guardian_dk: &[u8],
    guardian_ek_wire: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let ss = Suite01Frodo1344SlhSha2.kem_decaps(guardian_dk, guardian_ek_wire, &share.kem_ciphertext)?;
    let aead_key = Zeroizing::new(derive_key("mycelium-v1-shamir-share-aead", &ss.0));
    let aad = share_aad(share.guardian_index);
    let plaintext = xchacha20_poly1305_decrypt_zeroizing(&aead_key, &share.nonce, &aad,
        &share.encrypted_share)?;
    if !crate::verified_crypto::validate_shamir_share_len(plaintext.len()) {
        return Err(CryptoError::ShamirError(format!(
            "decrypted share length mismatch: expected {ROOT_SEED_SHARE_LEN}, got {}",
            plaintext.len()
        )));
    }
    Ok(plaintext)
}

/// Reconstruct a 64-byte root seed from `>= threshold_k` decrypted GF(2^8) shares.
pub fn reconstruct_root_seed(threshold_k: u8,
    decrypted_shares: &[Zeroizing<Vec<u8>>]) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    if !crate::verified_crypto::validate_shamir_quorum_len(threshold_k, decrypted_shares.len()) {
        if threshold_k < crate::verified_crypto::SHAMIR_MIN_THRESHOLD {
            return Err(CryptoError::ShamirError(
                "Shamir threshold k must be at least 2".into(),
            ));
        }
        return Err(CryptoError::ShamirError(format!(
            "insufficient shares: need {threshold_k}, got {}",
            decrypted_shares.len()
        )));
    }
    for share in &decrypted_shares[..threshold_k as usize] {
        if !crate::verified_crypto::validate_shamir_share_len(share.len()) {
            return Err(CryptoError::ShamirError(format!(
                "invalid share length: expected {ROOT_SEED_SHARE_LEN}, got {}",
                share.len()
            )));
        }
    }
    let mut slice_copy: Zeroizing<Vec<Vec<u8>>> = Zeroizing::new(
        decrypted_shares[..threshold_k as usize].iter().map(|s| s.to_vec()).collect(),
    );
    let mut recovered = Gf256::combine_bytes(slice_copy.as_slice())
        .map_err(|e| CryptoError::ShamirError(format!("vsss-rs combine failed: {e:?}")))?;
    slice_copy.zeroize();
    if recovered.len() != crate::verified_crypto::ROOT_SEED_LEN {
        recovered.zeroize();
        return Err(CryptoError::ShamirError(format!(
            "reconstructed seed length mismatch: expected {}, got {}",
            crate::verified_crypto::ROOT_SEED_LEN,
            recovered.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&recovered);
    recovered.zeroize();
    Ok(out)
}

/// Decapsulate a threshold quorum of `(GuardianEncryptedShare, guardian_dk, guardian_ek_wire)`
pub fn recover_root_seed_from_guardian_shares(threshold_k: u8,
    guardian_packages: &[(&GuardianEncryptedShare, &[u8], &[u8])]) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    if !crate::verified_crypto::validate_shamir_quorum_len(threshold_k, guardian_packages.len()) {
        return Err(CryptoError::ShamirError(format!(
            "insufficient guardian packages: need {threshold_k}, got {}",
            guardian_packages.len()
        )));
    }
    let mut shares = Vec::with_capacity(threshold_k as usize);
    for (pkg, dk, ek) in &guardian_packages[..threshold_k as usize] {
        shares.push(decapsulate_guardian_share(pkg, dk, ek)?);
    }
    reconstruct_root_seed(threshold_k, &shares)
}
