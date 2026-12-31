// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zone 2 — HMAC-masked & dyadic bucket-padded personal `XChaCha20-Bao` CAS (`cas/`).

use std::fs::{File, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use bao_tree::io::BaoContentItem;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{DecodeResponseIter, encode_ranges_validated};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use mycelium_crypto::{ derive_key, keyed_mac, xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt };
use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::verified_vault::Zone012AccessPermit;
use crate::zone1_db::{ExternalCasMeta, InlineCasEntry, Zone1Db};

/// Threshold below which CAS objects pack inline inside Zone-1 `redb` (`64 KiB`).
pub use crate::verified_vault::CAS_INLINE_THRESHOLD;

/// `bao-tree` chunk log fixing 16 KiB chunk groups (`1024 << 4 = 16,384 B`).
pub const CAS_BAO_CHUNK_LOG: u8 = 4;

/// Physical ciphertext chunk-group size aligned to `bao-tree` (`16,384 B`).
pub use crate::verified_vault::CAS_CIPHERTEXT_GROUP_BYTES;

/// Poly1305 tag size appended to each encrypted CAS chunk.
pub use crate::verified_vault::CAS_AEAD_TAG_BYTES;

/// Plaintext payload bytes per 16 KiB ciphertext chunk (`16,368 B`).
pub use crate::verified_vault::CAS_PLAINTEXT_CHUNK_BYTES;

/// KDF context string for Zone 2 filename masking key `K_filename_mask`.
pub const ZONE2_FILENAME_MASK_CONTEXT: &str = "mycelium-v1-vault-zone2-filename-mask";

/// KDF context string for deterministic per-object CAS chunk nonces.
pub const CAS_CHUNK_NONCE_CONTEXT: &str = "mycelium-v1-cas-chunk-nonce";

/// Compute the next dyadic size tier in `{2^k, 1.5 * 2^k}` that is `>= len`.
#[must_use]
pub const fn next_dyadic_tier(len: u64) -> u64 {
    if len > crate::verified_vault::MAX_DYADIC_INPUT_LEN {
        let floor_pow2 = 1u64 << (63 - len.leading_zeros());
        if floor_pow2 == len {
            len
        } else {
            let mid_tier = floor_pow2 + (floor_pow2 >> 1);
            if len <= mid_tier {
                mid_tier
            } else {
                floor_pow2.saturating_mul(2)
            }
        }
    } else {
        crate::verified_vault::exec_next_dyadic_tier(len)
    }
}

/// Summary returned after storing a Zone-2 CAS object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasPutOutcome {
    pub bao_root: [u8; 32],
    pub actual_ciphertext_len: u64,
    pub padded_tier_len: u64,
    pub stored_inline: bool,
    pub disk_path: Option<PathBuf>,
}

/// Derive the deterministic 24-byte `XChaCha20-Poly1305` nonce for chunk `chunk_idx` of a CAS object.
#[must_use]
pub fn cas_chunk_nonce(k_obj: &[u8; 32], chunk_idx: u64) -> [u8; 24] {
    let prefix = derive_key(CAS_CHUNK_NONCE_CONTEXT, k_obj);
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(&prefix[..16]);
    nonce[16..24].copy_from_slice(&chunk_idx.to_le_bytes());
    nonce
}

/// Build the 16-byte AAD binding `chunk_idx` and `total_plaintext_len` for a CAS chunk.
#[must_use]
pub fn cas_chunk_aad(chunk_idx: u64, total_plaintext_len: u64) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&chunk_idx.to_le_bytes());
    aad[8..16].copy_from_slice(&total_plaintext_len.to_le_bytes());
    aad
}

/// Encrypt `plaintext` into 16 KiB `XChaCha20-Poly1305` chunk groups aligned to `bao-tree` (`chunk_log = 4`).
pub fn encrypt_cas_chunks(k_obj: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    let total_pt_len = plaintext.len() as u64;
    if plaintext.is_empty() {
        let nonce = cas_chunk_nonce(k_obj, 0);
        let aad = cas_chunk_aad(0, 0);
        return Ok(xchacha20_poly1305_encrypt(k_obj, &nonce, &aad, &[])?);
    }
    let num_chunks = plaintext.len().div_ceil(CAS_PLAINTEXT_CHUNK_BYTES);
    let mut ciphertext = Vec::with_capacity(plaintext.len() + num_chunks * CAS_AEAD_TAG_BYTES);
    for (idx, pt_chunk) in plaintext.chunks(CAS_PLAINTEXT_CHUNK_BYTES).enumerate() {
        let chunk_idx = idx as u64;
        let nonce = cas_chunk_nonce(k_obj, chunk_idx);
        let aad = cas_chunk_aad(chunk_idx, total_pt_len);
        let ct_chunk = xchacha20_poly1305_encrypt(k_obj, &nonce, &aad, pt_chunk)?;
        ciphertext.extend_from_slice(&ct_chunk);
    }
    Ok(ciphertext)
}

/// Verify a `bao-tree` (`chunk_log = 4`) encoded slice covering half-open chunk groups
/// `[c_start, c_end_exclusive)` against `bao_root` and decrypt each 16 KiB chunk group.
pub fn verify_and_decrypt_cas_slice(
    bao_root: &[u8; 32],
    k_obj: &[u8; 32],
    total_plaintext_len: u64,
    total_ciphertext_len: u64,
    c_start: u64,
    c_end_exclusive: u64,
    bao_encoded_slice: &[u8],
) -> Result<Vec<u8>, VaultError> {
    if c_start >= c_end_exclusive {
        return Ok(Vec::new());
    }
    let group_chunks = 1u64 << CAS_BAO_CHUNK_LOG;
    let start_1k = ChunkNum(
        c_start
            .checked_mul(group_chunks)
            .ok_or_else(|| VaultError::InvalidArgument("chunk range overflow".into()))?,
    );
    let end_1k = ChunkNum(
        c_end_exclusive
            .checked_mul(group_chunks)
            .ok_or_else(|| VaultError::InvalidArgument("chunk range overflow".into()))?,
    );
    let tree = BaoTree::new(total_ciphertext_len, BlockSize::from_chunk_log(CAS_BAO_CHUNK_LOG));
    let root_hash = bao_tree::blake3::Hash::from(*bao_root);
    let chunk_ranges = ChunkRanges::from(start_1k..end_1k);
    let verified_ct = DecodeResponseIter::new(
        root_hash,
        tree,
        Cursor::new(bao_encoded_slice),
        &chunk_ranges,
    )
    .try_fold(Vec::new(), |mut acc, item| -> Result<Vec<u8>, VaultError> {
        match item.map_err(|e| VaultError::BaoDecode(e.to_string()))? {
            BaoContentItem::Parent(_) => Ok(acc),
            BaoContentItem::Leaf(leaf) => {
                acc.extend_from_slice(&leaf.data);
                Ok(acc)
            }
        }
    })?;
    let (decrypted, _) = (c_start..c_end_exclusive).try_fold(
        (Vec::new(), 0usize),
        |(mut out, ct_pos), chunk_idx| -> Result<(Vec<u8>, usize), VaultError> {
            let ct_rem = verified_ct.len().saturating_sub(ct_pos);
            let take = ct_rem.min(CAS_CIPHERTEXT_GROUP_BYTES);
            let ct_slice = &verified_ct[ct_pos..ct_pos + take];
            let nonce = cas_chunk_nonce(k_obj, chunk_idx);
            let aad = cas_chunk_aad(chunk_idx, total_plaintext_len);
            let pt_chunk = xchacha20_poly1305_decrypt(k_obj, &nonce, &aad, ct_slice)?;
            out.extend_from_slice(&pt_chunk);
            Ok((out, ct_pos + take))
        },
    )?;
    Ok(decrypted)
}

static CAS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Zone 2 HMAC-masked & dyadic bucket-padded personal `XChaCha20-Bao` CAS.
pub struct Zone2Cas {
    cas_dir: PathBuf,
    k_filename_mask: Zeroizing<[u8; 32]>,
    used_bytes: Mutex<u64>,
    budget_bytes: u64,
}

impl std::fmt::Debug for Zone2Cas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zone2Cas")
            .field("cas_dir", &self.cas_dir)
            .field("budget_bytes", &self.budget_bytes)
            .finish_non_exhaustive()
    }
}

impl Zone2Cas {
    /// Mount Zone 2 CAS directory at `cas_dir` using `k_vault_master`.
    pub fn open(cas_dir: impl AsRef<Path>, k_vault_master: &[u8; 32]) -> Result<Self, VaultError> {
        let cas_dir = cas_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&cas_dir)?;
        let mut initial_used = 0u64;
        for entry in std::fs::read_dir(&cas_dir)? {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(|s| s.ends_with(".tmp")) {
                continue;
            }
            let meta = entry.metadata()?;
            if meta.is_file() {
                initial_used = initial_used.saturating_add(meta.len());
            }
        }
        let k_filename_mask = Zeroizing::new(derive_key(ZONE2_FILENAME_MASK_CONTEXT, k_vault_master));
        Ok(Self {
            cas_dir,
            k_filename_mask,
            used_bytes: Mutex::new(initial_used),
            budget_bytes: crate::verified_vault::CAS_DEFAULT_LRU_BUDGET_BYTES,
        })
    }
    /// Override the cumulative external CAS byte ceiling enforced by `cas_lru_budget_admit`.
    #[must_use]
    pub fn with_lru_budget_bytes(mut self, budget_bytes: u64) -> Self {
        self.budget_bytes = budget_bytes;
        self
    }
    /// Return cumulative padded external CAS bytes currently tracked on disk.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        *self.used_bytes.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Return the `cas/` directory path.
    #[must_use]
    pub fn cas_dir(&self) -> &Path { &self.cas_dir }
    /// Compute the HMAC-masked filename `hex(BLAKE3::keyed_hash(K_filename_mask, bao_root))`.
    #[must_use]
    pub fn masked_cas_filename(&self, bao_root: &[u8; 32]) -> String {
        hex::encode(keyed_mac(&self.k_filename_mask, bao_root))
    }
    /// Permitted internal Zone-2 CAS put entry point consuming a linear [`Zone012AccessPermit`].
    pub(crate) fn put_object_with_permit(
        &self,
        permit: Zone012AccessPermit,
        zone1: &Zone1Db,
        k_obj: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<CasPutOutcome, VaultError> {
        zone1.verify_access_permit(permit)?;
        self.put_object(zone1, k_obj, plaintext)
    }
    /// Permitted internal Zone-2 CAS verified range read consuming a linear [`Zone012AccessPermit`].
    pub(crate) fn read_verified_range_with_permit(
        &self,
        permit: Zone012AccessPermit,
        zone1: &Zone1Db,
        bao_root: &[u8; 32],
        k_obj: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, VaultError> {
        zone1.verify_access_permit(permit)?;
        self.read_verified_range(zone1, bao_root, k_obj, offset, len)
    }
    /// Permitted internal Zone-2 CAS delete consuming a linear [`Zone012AccessPermit`].
    pub(crate) fn delete_object_with_permit(
        &self,
        permit: Zone012AccessPermit,
        zone1: &Zone1Db,
        bao_root: &[u8; 32],
    ) -> Result<bool, VaultError> {
        zone1.verify_access_permit(permit)?;
        self.delete_object(zone1, bao_root)
    }
    /// Encrypt `plaintext` under `k_obj`, compute its `bao-tree` (`chunk_log = 4`) post-order
    pub fn put_object(
        &self,
        zone1: &Zone1Db,
        k_obj: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<CasPutOutcome, VaultError> {
        let ciphertext = encrypt_cas_chunks(k_obj, plaintext)?;
        let actual_ciphertext_len = ciphertext.len() as u64;
        let actual_plaintext_len = plaintext.len() as u64;
        let ob = PostOrderMemOutboard::create(&ciphertext, BlockSize::from_chunk_log(CAS_BAO_CHUNK_LOG),
        );
        let bao_root: [u8; 32] = *ob.root.as_bytes();
        if crate::verified_vault::cas_is_inline_object(ciphertext.len()) {
            let entry = InlineCasEntry { bao_root, actual_ciphertext_len, actual_plaintext_len, ciphertext,
                outboard_bytes: ob.data, };
            zone1.put_inline_cas(&entry)?;
            Ok(CasPutOutcome {
                bao_root,
                actual_ciphertext_len,
                padded_tier_len: actual_ciphertext_len,
                stored_inline: true,
                disk_path: None,
            })
        } else {
            let tier_len = next_dyadic_tier(actual_ciphertext_len);
            let filename = self.masked_cas_filename(&bao_root);
            let disk_path = self.cas_dir.join(&filename);
            let disk_meta = std::fs::metadata(&disk_path).ok().filter(|m| m.is_file());
            let existed_on_disk = disk_meta.is_some();
            let existing_len = match disk_meta {
                Some(m) => m.len(),
                None => zone1
                    .get_external_cas_meta(&bao_root)?
                    .map_or(0, |m| m.padded_tier_len),
            };
            {
                let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
                let base_used = used.saturating_sub(existing_len);
                if !crate::verified_vault::cas_lru_budget_admit(
                    base_used,
                    tier_len,
                    self.budget_bytes,
                ) {
                    return Err(VaultError::InvalidArgument(
                        "CAS object exceeds LRU budget ceiling".into(),
                    ));
                }
                *used = base_used.saturating_add(tier_len);
            }
            let rollback_budget = || {
                let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
                *used = used.saturating_sub(tier_len).saturating_add(existing_len);
            };
            let pad_len = match usize::try_from(tier_len - actual_ciphertext_len) {
                Ok(n) => n,
                Err(_) => {
                    rollback_budget();
                    return Err(VaultError::InvalidArgument("dyadic padding overflow".into()));
                }
            };
            let tmp_seq = CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self
                .cas_dir
                .join(format!("{filename}.{}.{tmp_seq}.tmp", std::process::id()));
            let persist_res = (|| -> Result<(), VaultError> {
                let write_res = (|| -> Result<(), VaultError> {
                    let mut file = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&tmp_path)?;
                    file.write_all(&ciphertext)?;
                    if pad_len > 0 {
                        let mut pad_buf = vec![0u8; pad_len.min(65_536)];
                        let mut rem = pad_len;
                        while rem > 0 {
                            let n = rem.min(pad_buf.len());
                            SysRng.try_fill_bytes(&mut pad_buf[..n]).map_err(|_| {
                                VaultError::Crypto(mycelium_crypto::CryptoError::RngFailure)
                            })?;
                            file.write_all(&pad_buf[..n])?;
                            rem -= n;
                        }
                    }
                    file.sync_all()?;
                    Ok(())
                })();
                if let Err(e) = write_res {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp_path, &disk_path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e.into());
                }
                let post_rename_res = (|| -> Result<(), VaultError> {
                    crate::chained_wal::sync_parent_dir(&disk_path)?;
                    let meta = ExternalCasMeta {
                        bao_root,
                        actual_ciphertext_len,
                        actual_plaintext_len,
                        padded_tier_len: tier_len,
                        outboard_bytes: ob.data,
                    };
                    zone1.put_external_cas_meta(&meta)?;
                    Ok(())
                })();
                if let Err(e) = post_rename_res {
                    if !existed_on_disk {
                        let _ = std::fs::remove_file(&disk_path);
                    }
                    return Err(e);
                }
                Ok(())
            })();
            if let Err(e) = persist_res {
                rollback_budget();
                return Err(e);
            }
            Ok(CasPutOutcome {
                bao_root,
                actual_ciphertext_len,
                padded_tier_len: tier_len,
                stored_inline: false,
                disk_path: Some(disk_path),
            })
        }
    }
    /// Read and cryptographically verify a plaintext byte range `[offset .. offset + len]`
    pub fn read_verified_range(
        &self,
        zone1: &Zone1Db,
        bao_root: &[u8; 32],
        k_obj: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, VaultError> {
        let inline_opt = zone1.get_inline_cas(bao_root)?;
        let (actual_ct_len, actual_pt_len, outboard_bytes, inline_ct) = match inline_opt {
            Some(entry) => (
                entry.actual_ciphertext_len,
                entry.actual_plaintext_len,
                entry.outboard_bytes,
                Some(entry.ciphertext)),
            None => {
                let meta = zone1.get_external_cas_meta(bao_root)?.ok_or(VaultError::ObjectNotFound(*bao_root))?;
                (meta.actual_ciphertext_len, meta.actual_plaintext_len, meta.outboard_bytes, None)
            }
        };
        let end_pt = offset.checked_add(len as u64)
            .ok_or_else(|| VaultError::InvalidArgument("range offset overflow".into()))?;
        if end_pt > actual_pt_len {
            return Err(VaultError::InvalidArgument(format!(
                "requested range [{offset}..{end_pt}) exceeds plaintext length {actual_pt_len}"
            )));
        }
        if len == 0 {
            if actual_pt_len == 0 {
                return self.verify_and_decrypt_chunks(bao_root, k_obj, actual_ct_len, actual_pt_len,
                    outboard_bytes, inline_ct.as_deref(), 0, 0).map(|_| Vec::new());
            }
            return Ok(Vec::new());
        }
        let chunk_sz = CAS_PLAINTEXT_CHUNK_BYTES as u64;
        let c_start = offset / chunk_sz;
        let c_end = (end_pt - 1) / chunk_sz;
        let decrypted_span = self.verify_and_decrypt_chunks(bao_root, k_obj, actual_ct_len, actual_pt_len,
            outboard_bytes, inline_ct.as_deref(), c_start, c_end)?;
        let local_start = usize::try_from(offset - c_start * chunk_sz)
            .map_err(|_| VaultError::InvalidArgument("local slice start overflow".into()))?;
        Ok(decrypted_span[local_start..local_start + len].to_vec())
    }
    /// Verify and decrypt the entire CAS object matching `bao_root`.
    pub fn read_all_verified(
        &self,
        zone1: &Zone1Db,
        bao_root: &[u8; 32],
        k_obj: &[u8; 32],
    ) -> Result<Vec<u8>, VaultError> {
        let pt_len = if let Some(entry) = zone1.get_inline_cas(bao_root)? {
            entry.actual_plaintext_len
        } else if let Some(meta) = zone1.get_external_cas_meta(bao_root)? {
            meta.actual_plaintext_len
        } else {
            return Err(VaultError::ObjectNotFound(*bao_root));
        };
        let len = usize::try_from(pt_len).map_err(|_| VaultError::InvalidArgument("object too large for Vec".into()))?;
        self.read_verified_range(zone1, bao_root, k_obj, 0, len)
    }
    /// Remove a Zone-2 CAS object from inline Zone-1 storage or external masked disk storage.
    pub fn delete_object(&self, zone1: &Zone1Db, bao_root: &[u8; 32]) -> Result<bool, VaultError> {
        if zone1.remove_inline_cas(bao_root)? {
            return Ok(true);
        }
        if let Some(meta) = zone1.get_external_cas_meta(bao_root)? {
            let disk_path = self.cas_dir.join(self.masked_cas_filename(bao_root));
            let disk_len = std::fs::metadata(&disk_path)
                .ok()
                .filter(|m| m.is_file())
                .map_or(meta.padded_tier_len, |m| m.len());
            let _ = zone1.remove_external_cas_meta(bao_root)?;
            match std::fs::remove_file(disk_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
            *used = used.saturating_sub(disk_len);
            return Ok(true);
        }
        Ok(false)
    }
    #[allow(clippy::too_many_arguments)]
    fn verify_and_decrypt_chunks(
        &self,
        bao_root: &[u8; 32],
        k_obj: &[u8; 32],
        actual_ct_len: u64,
        actual_pt_len: u64,
        outboard_bytes: Vec<u8>,
        inline_ct: Option<&[u8]>,
        c_start: u64,
        c_end: u64,
    ) -> Result<Vec<u8>, VaultError> {
        let tree = BaoTree::new(actual_ct_len, BlockSize::from_chunk_log(CAS_BAO_CHUNK_LOG),
        );
        let root_hash = bao_tree::blake3::Hash::from(*bao_root);
        let ob = PostOrderMemOutboard { root: root_hash, tree, data: outboard_bytes };
        let start_1k = ChunkNum(c_start * 16);
        let end_1k = ChunkNum((c_end + 1) * 16);
        let chunk_ranges = ChunkRanges::from(start_1k..end_1k);
        let mut encoded_stream = Vec::new();
        match inline_ct {
            Some(bytes) => {
                encode_ranges_validated(bytes, &ob, &chunk_ranges, &mut encoded_stream)
                    .map_err(|e| VaultError::BaoEncode(e.to_string()))?;
            }
            None => {
                let disk_path = self.cas_dir.join(self.masked_cas_filename(bao_root));
                let file = File::open(&disk_path)?;
                encode_ranges_validated(&file, &ob, &chunk_ranges, &mut encoded_stream)
                    .map_err(|e| VaultError::BaoEncode(e.to_string()))?;
            }
        }
        verify_and_decrypt_cas_slice(
            bao_root,
            k_obj,
            actual_pt_len,
            actual_ct_len,
            c_start,
            c_end.checked_add(1).ok_or_else(|| VaultError::InvalidArgument("chunk range overflow".into()))?,
            &encoded_stream,
        )
    }
}

#[cfg(test)]
mod zone2_budget_tests {
    use super::*;

    #[test]
    fn cumulative_stored_bytes_enforces_lru_budget_across_put_dedup_delete_and_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "myc-z2-budget-{}-{}",
            std::process::id(),
            CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let master = [0x42u8; 32];
        let z1 = Zone1Db::open_or_create(dir.join("zone1.mycenc"), &master, 1).unwrap();
        // External CAS objects > 64 KiB pad to 96 KiB (98,304 B). Budget = 150 KiB admits 1 external object, rejects 2nd distinct object.
        let cas = Zone2Cas::open(dir.join("cas"), &master)
            .unwrap()
            .with_lru_budget_bytes(150 * 1024);
        assert_eq!(cas.used_bytes(), 0);

        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let pt1 = vec![0xA5u8; 70_000];
        let pt2 = vec![0x5Au8; 70_000];

        let out1 = cas.put_object(&z1, &k1, &pt1).unwrap();
        assert!(!out1.stored_inline);
        assert_eq!(cas.used_bytes(), out1.padded_tier_len);

        // Deduplicated re-put of the exact same object does not double-count used_bytes.
        let out1_dup = cas.put_object(&z1, &k1, &pt1).unwrap();
        assert_eq!(out1_dup.bao_root, out1.bao_root);
        assert_eq!(cas.used_bytes(), out1.padded_tier_len);

        // Second distinct object exceeds cumulative 150 KiB ceiling and is rejected cleanly.
        let err = cas.put_object(&z1, &k2, &pt2).unwrap_err();
        assert!(err.to_string().contains("LRU budget"));
        assert_eq!(cas.used_bytes(), out1.padded_tier_len);

        // Reopen Zone2Cas from disk: used_bytes is reconstructed from stored CAS files.
        let reopened = Zone2Cas::open(dir.join("cas"), &master)
            .unwrap()
            .with_lru_budget_bytes(150 * 1024);
        assert_eq!(reopened.used_bytes(), out1.padded_tier_len);
        assert!(reopened.put_object(&z1, &k2, &pt2).is_err());

        // Deleting object 1 reclaims budget so object 2 can now be admitted.
        assert!(reopened.delete_object(&z1, &out1.bao_root).unwrap());
        assert_eq!(reopened.used_bytes(), 0);
        let out2 = reopened.put_object(&z1, &k2, &pt2).unwrap();
        assert_eq!(reopened.used_bytes(), out2.padded_tier_len);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
