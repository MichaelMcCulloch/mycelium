// SPDX-License-Identifier: AGPL-3.0-or-later
//! 72-byte `EdgeKeyWrapBox`, forward-secure intra-epoch symmetric hash ratchet,

use core::fmt;

use mycelium_crypto::{derive_key, xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::capchain::{CapChainProof, CapControlLog, GrantHash, KeyLookupFn, PeerRootId, ResourceId};
use crate::error::CapsError;

/// Exact wire size of [`EdgeKeyWrapBox`] in bytes.
pub const EDGE_KEY_WRAP_BOX_BYTES: usize = 72;

/// Exact AAD size for [`EdgeKeyWrapBox`] encryption (`32 + 8 + 32 = 72` bytes).
pub const WRAP_BOX_AAD_BYTES: usize = 72;

/// BLAKE3 KDF context for stepping the intra-epoch forward-secure ratchet chain.
pub const RATCHET_STEP_CONTEXT: &str = "myc-v1-ratchet-step";

/// BLAKE3 KDF context for deriving per-item encryption keys from the ratchet state.
pub const RATCHET_ITEM_CONTEXT: &str = "myc-v1-ratchet-item";

/// 72-byte Symmetric Edge Key-Wrap Box (`Nonce_24 || Ciphertext_32 || Poly1305Tag_16`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeKeyWrapBox {
    pub nonce: [u8; 24],
    pub wrapped_epoch_key: [u8; 32],
    pub poly1305_tag: [u8; 16],
}

const _: () = {
    assert!(core::mem::size_of::<EdgeKeyWrapBox>() == EDGE_KEY_WRAP_BOX_BYTES);
};

/// 32-byte Epoch Content Root Key (`K_content[e]`), zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochContentKey(pub [u8; 32]);

impl EpochContentKey {
    /// Generate a fresh random 32-byte [`EpochContentKey`] from the OS CSPRNG.
    pub fn random() -> Result<Self, CapsError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        SysRng.try_fill_bytes(&mut *bytes).map_err(|_| mycelium_crypto::CryptoError::RngFailure)?;
        Ok(Self(*bytes))
    }
}

impl ConstantTimeEq for EpochContentKey {
    fn ct_eq(&self, other: &Self) -> Choice { self.0.ct_eq(&other.0) }
}

impl PartialEq for EpochContentKey {
    fn eq(&self, other: &Self) -> bool { bool::from(self.ct_eq(other)) }
}

impl Eq for EpochContentKey {}

impl fmt::Debug for EpochContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("EpochContentKey([REDACTED])") }
}

/// Build the exact 72-byte Associated Authenticated Data (AAD) for [`EdgeKeyWrapBox`]:
#[must_use]
pub fn wrap_box_aad(resource_id: &ResourceId, epoch: u64, grant_hash: &GrantHash) -> [u8; WRAP_BOX_AAD_BYTES] {
    let mut aad = [0u8; WRAP_BOX_AAD_BYTES];
    aad[..32].copy_from_slice(resource_id);
    aad[32..40].copy_from_slice(&epoch.to_be_bytes());
    aad[40..72].copy_from_slice(grant_hash);
    aad
}

impl EdgeKeyWrapBox {
    /// Seal a 32-byte key (`k_content`) under pairwise friendship edge key `k_edge`
    pub fn seal(
        k_edge: &[u8; 32],
        k_content: &EpochContentKey,
        resource_id: &ResourceId,
        epoch: u64,
        grant_hash: &GrantHash,
    ) -> Result<Self, CapsError> {
        let mut nonce = [0u8; 24];
        SysRng.try_fill_bytes(&mut nonce).map_err(|_| mycelium_crypto::CryptoError::RngFailure)?;
        Self::seal_with_nonce(k_edge, &nonce, k_content, resource_id, epoch, grant_hash)
    }
    /// Seal a 32-byte key (`k_content`) under `k_edge` with a caller-supplied 24-byte `nonce`.
    pub fn seal_with_nonce(
        k_edge: &[u8; 32],
        nonce: &[u8; 24],
        k_content: &EpochContentKey,
        resource_id: &ResourceId,
        epoch: u64,
        grant_hash: &GrantHash,
    ) -> Result<Self, CapsError> {
        let aad = wrap_box_aad(resource_id, epoch, grant_hash);
        let ct_and_tag = xchacha20_poly1305_encrypt(k_edge, nonce, &aad, &k_content.0)?;
        if ct_and_tag.len() != 48 { return Err(CapsError::WrapBoxDecryptFailed); }
        let mut wrapped_epoch_key = [0u8; 32];
        let mut poly1305_tag = [0u8; 16];
        wrapped_epoch_key.copy_from_slice(&ct_and_tag[..32]);
        poly1305_tag.copy_from_slice(&ct_and_tag[32..48]);
        Ok(Self { nonce: *nonce, wrapped_epoch_key, poly1305_tag }) }
    /// Open and authenticate this 72-byte wrap box using `k_edge` and the binding
    pub fn open(
        &self,
        k_edge: &[u8; 32],
        resource_id: &ResourceId,
        epoch: u64,
        grant_hash: &GrantHash,
    ) -> Result<EpochContentKey, CapsError> {
        let aad = wrap_box_aad(resource_id, epoch, grant_hash);
        let mut ct_and_tag = [0u8; 48];
        ct_and_tag[..32].copy_from_slice(&self.wrapped_epoch_key);
        ct_and_tag[32..48].copy_from_slice(&self.poly1305_tag);
        let pt = xchacha20_poly1305_decrypt_zeroizing(k_edge, &self.nonce, &aad, &ct_and_tag)
            .map_err(|_| CapsError::WrapBoxDecryptFailed)?;
        if pt.len() != 32 { return Err(CapsError::WrapBoxDecryptFailed); }
        let mut key = [0u8; 32];
        key.copy_from_slice(&pt);
        Ok(EpochContentKey(key))
    }
    /// Serialize this wrap box into its exact 72-byte wire representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; EDGE_KEY_WRAP_BOX_BYTES] {
        let mut out = [0u8; EDGE_KEY_WRAP_BOX_BYTES];
        out[..24].copy_from_slice(&self.nonce);
        out[24..56].copy_from_slice(&self.wrapped_epoch_key);
        out[56..72].copy_from_slice(&self.poly1305_tag);
        out
    }
    /// Parse an [`EdgeKeyWrapBox`] from its 72-byte wire representation.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; EDGE_KEY_WRAP_BOX_BYTES]) -> Self {
        let mut nonce = [0u8; 24];
        let mut wrapped_epoch_key = [0u8; 32];
        let mut poly1305_tag = [0u8; 16];
        nonce.copy_from_slice(&bytes[..24]);
        wrapped_epoch_key.copy_from_slice(&bytes[24..56]);
        poly1305_tag.copy_from_slice(&bytes[56..72]);
        Self { nonce, wrapped_epoch_key, poly1305_tag }
    }
}

/// Step the forward-secure intra-epoch symmetric hash ratchet:
#[must_use]
pub fn step_ratchet(k_step: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let k_next = Zeroizing::new(derive_key(RATCHET_STEP_CONTEXT, k_step));
    let k_item = Zeroizing::new(derive_key(RATCHET_ITEM_CONTEXT, k_step));
    (k_next, k_item)
}

/// Forward-secure intra-epoch ratchet state seeded from `K_content[e]`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RatchetState {
    epoch: u64,
    step_index: u64,
    k_step: [u8; 32],
}

impl RatchetState {
    /// Initialize a ratchet at step `0` from `k_content`.
    #[must_use]
    pub fn new(epoch: u64, k_content: &EpochContentKey) -> Self {
        Self { epoch, step_index: 0, k_step: k_content.0 }
    }
    /// Return the current epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 { self.epoch }
    /// Return the current step counter.
    #[must_use]
    pub const fn step_index(&self) -> u64 { self.step_index }
    /// Advance the ratchet one step, returning the item encryption key `K_item[e, s]`
    pub fn advance(&mut self) -> Zeroizing<[u8; 32]> {
        let (k_next, k_item) = step_ratchet(&self.k_step);
        self.k_step.copy_from_slice(&*k_next);
        self.step_index = self.step_index.saturating_add(1);
        k_item
    }
}

/// Candidate recipient edge for epoch rotation wrap-box distribution.
#[derive(Clone)]
pub struct EdgeWrapRecipient {
    pub chain_proof: CapChainProof,
    pub k_edge: Zeroizing<[u8; 32]>,
}

/// Output wrap box bound to a recipient peer and leaf grant hash for a rotated epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedEdgeWrap {
    pub recipient_id: PeerRootId,
    pub epoch: u64,
    pub grant_hash: GrantHash,
    pub wrap_box: EdgeKeyWrapBox,
}

/// Rotate `log` from `Epoch e` to `Epoch e + 1` with fresh `k_content_next`,
pub fn rotate_epoch_and_wrap(log: &mut CapControlLog, k_content_next: &EpochContentKey,
    candidates: &[EdgeWrapRecipient], key_lookup: &KeyLookupFn<'_>,
    now_unix_s: u64) -> Result<(u64, Vec<PublishedEdgeWrap>), CapsError> {
    let next_epoch = log.advance_epoch()?;
    let resource_id = *log.resource_id();
    let mut wraps = Vec::new();
    for candidate in candidates {
        if candidate.chain_proof.verify_against_log(log, key_lookup, now_unix_s).is_ok()
        {
            let grant_hash = candidate.chain_proof.leaf_grant_hash()?;
            let recipient_id = candidate.chain_proof.presenter_id()?;
            let wrap_box = EdgeKeyWrapBox::seal(&candidate.k_edge, k_content_next, &resource_id, next_epoch,
                &grant_hash)?;
            wraps.push(PublishedEdgeWrap { recipient_id, epoch: next_epoch, grant_hash, wrap_box });
        }
    }
    Ok((next_epoch, wraps))
}
