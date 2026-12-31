// SPDX-License-Identifier: AGPL-3.0-or-later
//! Content-addressed `XChaCha20-Bao` `VerifiedBlobStore` (`mycelium-data::blob_store`).

use std::collections::BTreeMap;

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::encode_ranges_validated;
use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
use mycelium_vault::{
    CAS_BAO_CHUNK_LOG, CAS_PLAINTEXT_CHUNK_BYTES, VaultError, encrypt_cas_chunks,
    verify_and_decrypt_cas_slice,
};
use zeroize::Zeroize;

use crate::error::DataError;
use crate::verified_frontier_data::media_slice_range_valid;
pub use crate::verified_frontier_data::DEFAULT_BLOB_OSMOTIC_EQUILIBRIUM_BYTES;

/// Explicit admission outcome of [`VerifiedBlobStore::put_media_with_potential_outcome`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutMediaOutcome {
    /// Encrypted `XChaCha20-Bao` object is resident in [`VerifiedBlobStore`].
    Stored {
        bao_root: [u8; 32],
        ciphertext_len: usize,
    },
    /// Encrypted `XChaCha20-Bao` root was computed, but the object exceeded the osmotic
    /// equilibrium budget (or had lower Gibbs binding potential than resident objects) and was
    /// zeroized and dropped without admission.
    DroppedOverBudget {
        bao_root: [u8; 32],
        ciphertext_len: usize,
    },
}

impl PutMediaOutcome {
    /// Content-addressed 32-byte Bao Merkle root of the encrypted object.
    #[inline]
    #[must_use]
    pub const fn bao_root(&self) -> [u8; 32] {
        match *self {
            Self::Stored { bao_root, .. } | Self::DroppedOverBudget { bao_root, .. } => bao_root,
        }
    }

    /// Byte length of the encrypted CAS chunk stream.
    #[inline]
    #[must_use]
    pub const fn ciphertext_len(&self) -> usize {
        match *self {
            Self::Stored { ciphertext_len, .. }
            | Self::DroppedOverBudget { ciphertext_len, .. } => ciphertext_len,
        }
    }

    /// Whether the encrypted object is stored in [`VerifiedBlobStore`].
    #[inline]
    #[must_use]
    pub const fn is_stored(&self) -> bool {
        matches!(self, Self::Stored { .. })
    }

    /// Unwrap `(bao_root, ciphertext_len)`.
    #[inline]
    #[must_use]
    pub const fn into_parts(self) -> ([u8; 32], usize) {
        (self.bao_root(), self.ciphertext_len())
    }
}

#[derive(Clone, Debug)]
struct StoredMediaObject {
    total_plaintext_len: u64,
    ciphertext: Vec<u8>,
    outboard: PostOrderMemOutboard,
    author_trust_q16: u32,
    has_recovery_anchor: bool,
    admitted_tick: u64,
}

impl Drop for StoredMediaObject {
    fn drop(&mut self) {
        self.ciphertext.zeroize();
    }
}

const fn gibbs_binding_potential(
    has_recovery_anchor: bool,
    author_trust_q16: u32,
    age_ticks: u64,
) -> u64 {
    let base = if has_recovery_anchor { 500_000u64 } else { 0u64 }
        .saturating_add((author_trust_q16 as u64).saturating_mul(8));
    base.saturating_sub(age_ticks.saturating_mul(4))
}

#[derive(Debug)]
pub struct VerifiedBlobStore {
    objects: BTreeMap<[u8; 32], StoredMediaObject>,
    equilibrium_bytes: u64,
    total_stored_bytes: u64,
    clock_tick: u64,
}

impl Default for VerifiedBlobStore {
    fn default() -> Self {
        Self::with_equilibrium_bytes(DEFAULT_BLOB_OSMOTIC_EQUILIBRIUM_BYTES)
    }
}

impl VerifiedBlobStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_equilibrium_bytes(equilibrium_bytes: u64) -> Self {
        Self {
            objects: BTreeMap::new(),
            equilibrium_bytes,
            total_stored_bytes: 0,
            clock_tick: 0,
        }
    }

    #[must_use]
    pub const fn equilibrium_bytes(&self) -> u64 {
        self.equilibrium_bytes
    }

    #[must_use]
    pub const fn total_stored_bytes(&self) -> u64 {
        self.total_stored_bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    #[must_use]
    pub fn contains(&self, bao_root: &[u8; 32]) -> bool {
        self.objects.contains_key(bao_root)
    }

    pub fn remove_media(&mut self, bao_root: &[u8; 32]) -> bool {
        if let Some(mut obj) = self.objects.remove(bao_root) {
            self.total_stored_bytes =
                self.total_stored_bytes.saturating_sub(obj.ciphertext.len() as u64);
            obj.ciphertext.zeroize();
            true
        } else {
            false
        }
    }

    /// Quietly purges and zeroizes all stored CAS ciphertexts matching `bao_roots`,
    /// returning the exact count of removed objects (`0` errors or notifications on absent roots).
    pub fn silent_purge_bao_roots(&mut self, bao_roots: &[[u8; 32]]) -> usize {
        bao_roots
            .iter()
            .filter(|root| self.remove_media(root))
            .count()
    }

    pub fn put_media(
        &mut self,
        k_media: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<([u8; 32], u64), DataError> {
        let (bao_root, ct_len) = self.put_media_outcome(k_media, plaintext)?.into_parts();
        Ok((bao_root, ct_len as u64))
    }

    pub fn put_media_outcome(
        &mut self,
        k_media: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<PutMediaOutcome, DataError> {
        self.put_media_with_potential_outcome(k_media, plaintext, 65_536, false)
    }

    pub fn put_media_with_potential_outcome(
        &mut self,
        k_media: &[u8; 32],
        plaintext: &[u8],
        author_trust_q16: u32,
        has_recovery_anchor: bool,
    ) -> Result<PutMediaOutcome, DataError> {
        let total_pt_len = plaintext.len() as u64;
        let mut ciphertext = encrypt_cas_chunks(k_media, plaintext).map_err(|e| match e {
            VaultError::Crypto(ce) => DataError::Crypto(ce),
            other => DataError::Vault(other),
        })?;
        let outboard =
            PostOrderMemOutboard::create(&ciphertext, BlockSize::from_chunk_log(CAS_BAO_CHUNK_LOG));
        let ciphertext_len = ciphertext.len();
        let (bao_root, ct_len) = (*outboard.root.as_bytes(), ciphertext_len as u64);
        self.clock_tick = self.clock_tick.saturating_add(1);
        let now_tick = self.clock_tick;

        if let Some(existing) = self.objects.get_mut(&bao_root) {
            existing.author_trust_q16 = existing.author_trust_q16.max(author_trust_q16);
            existing.has_recovery_anchor |= has_recovery_anchor;
            existing.admitted_tick = now_tick;
            ciphertext.zeroize();
            return Ok(PutMediaOutcome::Stored {
                bao_root,
                ciphertext_len,
            });
        }
        if self.total_stored_bytes.saturating_add(ct_len) > self.equilibrium_bytes {
            if ct_len > self.equilibrium_bytes {
                ciphertext.zeroize();
                return Ok(PutMediaOutcome::DroppedOverBudget {
                    bao_root,
                    ciphertext_len,
                });
            }
            let incoming_pot = gibbs_binding_potential(has_recovery_anchor, author_trust_q16, 0);
            let mut victims: Vec<(u64, u64, [u8; 32], u64)> = self
                .objects
                .iter()
                .filter_map(|(root, obj)| {
                    let v = gibbs_binding_potential(
                        obj.has_recovery_anchor,
                        obj.author_trust_q16,
                        now_tick.saturating_sub(obj.admitted_tick),
                    );
                    (v < incoming_pot)
                        .then_some((v, obj.admitted_tick, *root, obj.ciphertext.len() as u64))
                })
                .collect();
            victims.sort_unstable();
            let (mut proj, mut evict_n) = (self.total_stored_bytes, 0usize);
            for (_, _, _, vb) in &victims {
                if proj.saturating_add(ct_len) <= self.equilibrium_bytes {
                    break;
                }
                proj = proj.saturating_sub(*vb);
                evict_n += 1;
            }
            if proj.saturating_add(ct_len) > self.equilibrium_bytes {
                ciphertext.zeroize();
                return Ok(PutMediaOutcome::DroppedOverBudget {
                    bao_root,
                    ciphertext_len,
                });
            }
            for (_, _, vroot, _) in victims.into_iter().take(evict_n) {
                if let Some(mut rem) = self.objects.remove(&vroot) {
                    self.total_stored_bytes =
                        self.total_stored_bytes.saturating_sub(rem.ciphertext.len() as u64);
                    rem.ciphertext.zeroize();
                }
            }
        }
        self.total_stored_bytes = self.total_stored_bytes.saturating_add(ct_len);
        self.objects.insert(
            bao_root,
            StoredMediaObject {
                total_plaintext_len: total_pt_len,
                ciphertext,
                outboard,
                author_trust_q16,
                has_recovery_anchor,
                admitted_tick: now_tick,
            },
        );
        Ok(PutMediaOutcome::Stored {
            bao_root,
            ciphertext_len,
        })
    }

    pub fn encode_verified_media_range(
        &self,
        bao_root: &[u8; 32],
        pt_start: u64,
        pt_end: u64,
    ) -> Result<(u64, Vec<u8>), DataError> {
        let obj = self
            .objects
            .get(bao_root)
            .ok_or_else(|| DataError::VerifiedMedia("media object not found".into()))?;
        if !media_slice_range_valid(pt_start, pt_end, obj.total_plaintext_len) {
            return Err(DataError::VerifiedMedia("invalid media range".into()));
        }
        if pt_start == pt_end {
            return Ok((obj.ciphertext.len() as u64, Vec::new()));
        }
        let (group_pt, group_chunks) =
            (CAS_PLAINTEXT_CHUNK_BYTES as u64, 1u64 << CAS_BAO_CHUNK_LOG);
        let ranges = ChunkRanges::from(
            ChunkNum((pt_start / group_pt) * group_chunks)
                ..ChunkNum(pt_end.div_ceil(group_pt) * group_chunks),
        );
        let mut encoded = Vec::new();
        encode_ranges_validated(&obj.ciphertext, &obj.outboard, &ranges, &mut encoded)
            .map_err(|e| DataError::VerifiedMedia(e.to_string()))?;
        Ok((obj.ciphertext.len() as u64, encoded))
    }

    pub fn inject_corruption_for_test(&mut self, bao_root: &[u8; 32], byte_offset: usize) -> bool {
        if let Some(obj) = self.objects.get_mut(bao_root) {
            if let Some(b) = obj.ciphertext.get_mut(byte_offset) {
                *b ^= 0xFF;
                return true;
            }
        }
        false
    }

    pub fn read_verified_media_slice(
        &self,
        bao_root: &[u8; 32],
        k_media: &[u8; 32],
        total_plaintext_len: u64,
        pt_start: u64,
        pt_end: u64,
    ) -> Result<Vec<u8>, DataError> {
        let (total_ct_len, slice) = self.encode_verified_media_range(bao_root, pt_start, pt_end)?;
        verify_and_decrypt_media_slice(
            bao_root,
            k_media,
            total_plaintext_len,
            total_ct_len,
            pt_start,
            pt_end,
            &slice,
        )
    }
}

pub fn verify_and_decrypt_media_slice(
    bao_root: &[u8; 32],
    k_media: &[u8; 32],
    total_plaintext_len: u64,
    total_ciphertext_len: u64,
    pt_start: u64,
    pt_end: u64,
    bao_encoded_slice: &[u8],
) -> Result<Vec<u8>, DataError> {
    if !media_slice_range_valid(pt_start, pt_end, total_plaintext_len) {
        return Err(DataError::VerifiedMedia("invalid media slice".into()));
    }
    if pt_start == pt_end {
        return Ok(Vec::new());
    }
    let group_pt = CAS_PLAINTEXT_CHUNK_BYTES as u64;
    let (start_group, end_group) = (pt_start / group_pt, pt_end.div_ceil(group_pt));
    let plaintext_groups = verify_and_decrypt_cas_slice(
        bao_root,
        k_media,
        total_plaintext_len,
        total_ciphertext_len,
        start_group,
        end_group,
        bao_encoded_slice,
    )
    .map_err(|e| match e {
        VaultError::BaoDecode(msg) => DataError::VerifiedMedia(format!("Bao Merkle failure: {msg}")),
        VaultError::Crypto(ce) => DataError::Crypto(ce),
        other => DataError::Vault(other),
    })?;
    let base_pt = start_group * group_pt;
    let (rel_start, rel_end) = ((pt_start - base_pt) as usize, (pt_end - base_pt) as usize);
    if plaintext_groups.len() < rel_end {
        return Err(DataError::VerifiedMedia("decrypted slice shorter than range".into()));
    }
    Ok(plaintext_groups[rel_start..rel_end].to_vec())
}

#[cfg(test)]
mod blob_zeroizing_purge_tests {
    use super::*;

    #[test]
    fn silent_purge_bao_roots_removes_and_zeroizes_all_targeted_blobs_idempotently() {
        let mut store = VerifiedBlobStore::new();
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let k3 = [0x33u8; 32];

        let pt1 = vec![0xA1u8; 4_096];
        let pt2 = vec![0xB2u8; 8_192];
        let pt3 = vec![0xC3u8; 2_048];

        let (root1, ct1_len) = store.put_media(&k1, &pt1).unwrap();
        let (root2, ct2_len) = store.put_media(&k2, &pt2).unwrap();
        let (root3, ct3_len) = store.put_media(&k3, &pt3).unwrap();
        assert_eq!(store.len(), 3);
        assert_eq!(store.total_stored_bytes(), ct1_len + ct2_len + ct3_len);

        // Include duplicate `root1` and unknown `[0xFF; 32]`: only 2 distinct live roots purged.
        let purged = store.silent_purge_bao_roots(&[root1, root2, root1, [0xFFu8; 32]]);
        assert_eq!(purged, 2);
        assert!(!store.contains(&root1));
        assert!(!store.contains(&root2));
        assert!(store.contains(&root3));
        assert_eq!(store.len(), 1);
        assert_eq!(store.total_stored_bytes(), ct3_len);
        assert!(store.encode_verified_media_range(&root1, 0, 128).is_err());
        assert!(store.encode_verified_media_range(&root2, 0, 128).is_err());
        assert_eq!(
            store
                .read_verified_media_slice(&root3, &k3, pt3.len() as u64, 0, pt3.len() as u64)
                .unwrap(),
            pt3
        );

        // Purging remaining root brings byte accounting strictly to 0.
        assert_eq!(store.silent_purge_bao_roots(&[root3]), 1);
        assert!(store.is_empty());
        assert_eq!(store.total_stored_bytes(), 0);
    }

    #[test]
    fn gibbs_victim_eviction_zeroizes_and_reclaims_capacity_cleanly() {
        let k_low = [0x10u8; 32];
        let k_high = [0x20u8; 32];
        let pt_low = vec![0x77u8; 1_024];
        let pt_high = vec![0x88u8; 1_024];

        let mut probe = VerifiedBlobStore::new();
        let (_, single_ct_len) = probe.put_media(&k_low, &pt_low).unwrap();

        // Cap equilibrium to hold strictly 1 object so inserting higher-potential evicts the first.
        let mut store = VerifiedBlobStore::with_equilibrium_bytes(single_ct_len + 16);
        let low = store
            .put_media_with_potential_outcome(&k_low, &pt_low, 1_000, false)
            .unwrap();
        assert!(low.is_stored());
        let root_low = low.bao_root();
        assert!(store.contains(&root_low));

        let high = store
            .put_media_with_potential_outcome(&k_high, &pt_high, 65_536, true)
            .unwrap();
        assert!(high.is_stored());
        let root_high = high.bao_root();
        assert!(!store.contains(&root_low));
        assert!(store.contains(&root_high));
        assert_eq!(store.len(), 1);
        assert_eq!(store.total_stored_bytes(), single_ct_len);

        // Lower-potential incoming object cannot evict higher-potential resident -> DroppedOverBudget!
        let k_rejected = [0x30u8; 32];
        let pt_rejected = vec![0x99u8; 1_024];
        let dropped = store
            .put_media_with_potential_outcome(&k_rejected, &pt_rejected, 500, false)
            .unwrap();
        assert!(!dropped.is_stored());
        assert!(matches!(dropped, PutMediaOutcome::DroppedOverBudget { .. }));
        assert!(!store.contains(&dropped.bao_root()));
        assert_eq!(dropped.ciphertext_len() as u64, single_ct_len);

        // Object larger than equilibrium_bytes also returns DroppedOverBudget explicitly!
        let mut tiny = VerifiedBlobStore::with_equilibrium_bytes(64);
        let over = tiny.put_media_outcome(&k_low, &pt_low).unwrap();
        assert!(!over.is_stored());
        assert!(matches!(over, PutMediaOutcome::DroppedOverBudget { .. }));
        assert!(tiny.is_empty());
    }
}
