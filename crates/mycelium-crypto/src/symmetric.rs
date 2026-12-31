// SPDX-License-Identifier: AGPL-3.0-or-later
//! Symmetric primitives: BLAKE3 KDF/MAC/Merkle Tree, XChaCha20-Poly1305,

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Domain-separation prefix byte for BLAKE3 Merkle leaf hashes (`0x00 || item`).
pub use crate::verified_crypto::MERKLE_LEAF_DOMAIN;

/// Domain-separation prefix byte for BLAKE3 Merkle internal node hashes (`0x01 || left || right`).
pub use crate::verified_crypto::MERKLE_NODE_DOMAIN;

/// Derive a 32-byte key from `ikm` and a domain-separation `context` string using BLAKE3.
#[must_use]
pub fn derive_key(context: &str, ikm: &[u8]) -> [u8; 32] { blake3::derive_key(context, ikm) }

/// Compute a 32-byte keyed BLAKE3 MAC over `data`.
#[must_use]
pub fn keyed_mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] { *blake3::keyed_hash(key, data).as_bytes() }

/// Verify a 32-byte keyed BLAKE3 MAC in constant time.
#[must_use]
pub fn verify_keyed_mac(key: &[u8; 32], data: &[u8], expected_mac: &[u8; 32]) -> bool {
    let actual = keyed_mac(key, data);
    bool::from(actual.ct_eq(expected_mac))
}

/// Encrypt `plaintext` with `XChaCha20-Poly1305` (24-byte nonce, AAD, 16-byte tag).
pub fn xchacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if !crate::verified_crypto::check_aead_and_merkle_domain(
        key.len(),
        nonce.len(),
        MERKLE_LEAF_DOMAIN,
        MERKLE_NODE_DOMAIN,
    ) {
        return Err(CryptoError::AeadFailure);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from(*nonce);
    cipher.encrypt(&xnonce, Payload { msg: plaintext, aad, }).map_err(|_| CryptoError::AeadFailure)
}

/// Decrypt `ciphertext_and_tag` with `XChaCha20-Poly1305` (24-byte nonce, AAD, 16-byte tag).
pub fn xchacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if !crate::verified_crypto::check_aead_ciphertext_min_len(ciphertext_and_tag.len()) {
        return Err(CryptoError::AeadFailure);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from(*nonce);
    cipher.decrypt(&xnonce, Payload { msg: ciphertext_and_tag, aad, }).map_err(|_| CryptoError::AeadFailure)
}

/// Decrypt `ciphertext_and_tag` with `XChaCha20-Poly1305` into a [`Zeroizing`] buffer.
pub fn xchacha20_poly1305_decrypt_zeroizing(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let pt = xchacha20_poly1305_decrypt(key, nonce, aad, ciphertext_and_tag)?;
    Ok(Zeroizing::new(pt))
}

/// Mask or unmask a 16-byte wire header in-place using ChaCha20 with `hp_key`
pub fn chacha20_header_protect(
    hp_key: &[u8; 32],
    iv_12b: &[u8; 12],
    header_16b: &mut [u8; 16],
) {
    let mut cipher = ChaCha20::new(hp_key.into(), iv_12b.into());
    cipher.apply_keystream(header_16b);
}

/// Compute the domain-separated BLAKE3 leaf hash `BLAKE3(0x00 || item_bytes)`.
#[must_use]
pub fn merkle_leaf_hash(item_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[MERKLE_LEAF_DOMAIN]);
    hasher.update(item_bytes);
    *hasher.finalize().as_bytes()
}

/// Compute the domain-separated BLAKE3 internal node hash `BLAKE3(0x01 || left || right)`.
#[must_use]
pub fn merkle_node_hash(left_32b: &[u8; 32], right_32b: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[MERKLE_NODE_DOMAIN]);
    hasher.update(left_32b);
    hasher.update(right_32b);
    *hasher.finalize().as_bytes()
}

/// Compact BLAKE3 Merkle tree inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub siblings: Vec<[u8; 32]>,
}

/// Binary BLAKE3 Merkle tree with domain-separated leaf (`0x00`) and internal
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake3MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl Blake3MerkleTree {
    /// Build a binary BLAKE3 Merkle tree from raw item byte slices.
    pub fn from_items<I, B>(items: I) -> Result<Self, CryptoError>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let leaves: Vec<[u8; 32]> = items
            .into_iter().map(|item| merkle_leaf_hash(item.as_ref())).collect();
        Self::from_leaf_hashes(leaves)
    }
    /// Build a binary BLAKE3 Merkle tree from precomputed leaf hashes.
    pub fn from_leaf_hashes(leaf_hashes: Vec<[u8; 32]>) -> Result<Self, CryptoError> {
        if leaf_hashes.is_empty() { return Err(CryptoError::MerkleProofInvalid); }
        let mut levels = Vec::new();
        levels.push(leaf_hashes);
        while levels.last().map_or(0, Vec::len) > 1 {
            let prev = levels.last().expect("non-empty levels");
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            let mut i = 0;
            while i < prev.len() {
                if i + 1 < prev.len() {
                    next.push(merkle_node_hash(&prev[i], &prev[i + 1]));
                } else {
                    next.push(prev[i]);
                }
                i += 2;
            }
            levels.push(next);
        }
        Ok(Self { levels })
    }
    /// Return the 32-byte Merkle root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.levels.last().and_then(|top| top.first()).copied().unwrap_or([0u8; 32])
    }
    /// Return the number of leaves in the tree.
    #[must_use]
    pub fn total_leaves(&self) -> usize { self.levels.first().map_or(0, Vec::len) }
    /// Construct a compact [`MerkleInclusionProof`] for `leaf_index`.
    pub fn inclusion_proof(&self, leaf_index: usize) -> Result<MerkleInclusionProof, CryptoError> {
        let total_leaves = self.total_leaves();
        if leaf_index >= total_leaves { return Err(CryptoError::MerkleProofInvalid); }
        let mut siblings = Vec::new();
        let mut idx = leaf_index;
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            if idx % 2 == 1 {
                siblings.push(level[idx - 1]);
            } else if idx + 1 < level.len() {
                siblings.push(level[idx + 1]);
            }
            idx /= 2;
        }
        Ok(MerkleInclusionProof { leaf_index, total_leaves, siblings }) }
}

/// Verify a [`MerkleInclusionProof`] for raw `item_bytes` against `expected_root`.
#[must_use]
pub fn verify_inclusion_proof(
    expected_root: &[u8; 32],
    item_bytes: &[u8],
    proof: &MerkleInclusionProof,
) -> bool {
    let leaf_hash = merkle_leaf_hash(item_bytes);
    verify_inclusion_proof_hash(expected_root, &leaf_hash, proof)
}

/// Verify a [`MerkleInclusionProof`] for a precomputed `leaf_hash` against
#[must_use]
pub fn verify_inclusion_proof_hash(
    expected_root: &[u8; 32],
    leaf_hash: &[u8; 32],
    proof: &MerkleInclusionProof,
) -> bool {
    if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves { return false; }
    let mut cur = *leaf_hash;
    let mut idx = proof.leaf_index;
    let mut level_len = proof.total_leaves;
    let mut sib_iter = proof.siblings.iter();
    while level_len > 1 {
        if idx % 2 == 1 {
            let Some(left_sib) = sib_iter.next() else {
                return false;
            };
            cur = merkle_node_hash(left_sib, &cur);
        } else if idx + 1 < level_len {
            let Some(right_sib) = sib_iter.next() else {
                return false;
            };
            cur = merkle_node_hash(&cur, right_sib);
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    if sib_iter.next().is_some() { return false; }
    bool::from(cur.ct_eq(expected_root))
}
