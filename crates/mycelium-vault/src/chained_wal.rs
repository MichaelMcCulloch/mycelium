// SPDX-License-Identifier: AGPL-3.0-or-later
//! Chained Quantum-Padded AEAD Write-Ahead Log (`ChainedAeadWal`) & Atomic Directory-Synced I/O.
//!
//! Eliminates O(N) full-vault rewrite amplification by appending quantum-padded,
//! sequence-chained `XChaCha20-Poly1305` frames bound cryptographically via AAD
//! to the exact BLAKE3 digest of the base `.mycenc` checkpoint file.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mycelium_crypto::{xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt};
use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::verified_vault::{
    VerifiedChainedWalMachine, WAL_HEADER_BASE_BYTES, wal_admit_replay_frame,
    wal_quantum_padded_len, wal_verify_monotonic_seq,
};
pub use crate::verified_vault::{MAX_WAL_REPLAY_BYTES, MAX_WAL_REPLAY_FRAMES};

/// 4-byte file header magic at offset 0 of `.mycwal` (`MYWH || base_checkpoint_digest_32`).
pub const WAL_FILE_HEADER_MAGIC: [u8; 4] = *b"MYWH";
/// Total file header size in bytes (`4B magic + 32B BLAKE3 base checkpoint digest`).
pub const WAL_FILE_HEADER_BYTES: usize = 36;
const _: () = assert!(WAL_FILE_HEADER_BYTES as u64 == WAL_HEADER_BASE_BYTES);
/// 4-byte per-frame magic (`MYCW`).
pub const WAL_MAGIC: [u8; 4] = *b"MYCW";
/// Per-frame header size in bytes (`4B magic + 8B seq + 4B logical_len + 4B padded_len + 24B nonce`).
pub const WAL_FRAME_HEADER_BYTES: usize = 44;
/// Poly1305 authentication tag length appended to each encrypted WAL frame.
pub const WAL_TAG_BYTES: usize = 16;
/// Domain separation prefix for per-frame AEAD Additional Authenticated Data.
pub const WAL_AAD_DOMAIN: &[u8] = b"mycelium-chained-wal-aad";
const WAL_AAD_LEN: usize = WAL_AAD_DOMAIN.len() + 32 + 8 + 4 + 4;
const _: () = assert!(WAL_AAD_LEN == 72);
/// Default frame-count compaction trigger (`256` frames).
pub const DEFAULT_WAL_MAX_FRAMES: u64 = 256;
/// Default WAL byte-size compaction trigger (`8 MiB`).
pub const DEFAULT_WAL_MAX_BYTES: u64 = 8 * 1024 * 1024;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Fsync the parent directory of `path` on Unix platforms so directory entries
/// (rename / create) survive abrupt power loss.
pub fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir_file = File::open(dir)?;
        match dir_file.sync_all() {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Write `bytes` atomically to `path` via sibling `.tmp` + `file.sync_all()` +
/// `fs::rename()` + parent directory `sync_all()` (on Unix).
pub fn write_atomic_with_dir_sync(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{file_name}.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    sync_parent_dir(path)?;
    Ok(())
}

fn zeroize_file_bytes_in_place(path: &Path) -> std::io::Result<u64> {
    static ZERO_BUF: [u8; 65_536] = [0u8; 65_536];
    let mut f = OpenOptions::new().write(true).open(path)?;
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(0))?;
    let mut rem = len;
    while rem > 0 {
        let chunk = (rem.min(ZERO_BUF.len() as u64)) as usize;
        f.write_all(&ZERO_BUF[..chunk])?;
        rem -= chunk as u64;
    }
    f.sync_all()?;
    Ok(len)
}

/// Overwrite an on-disk file across its full byte length using a fixed 64 KiB stack zero
/// buffer (`0` heap allocations, `0` OOM risk on multi-GiB files), `sync_all()`, remove the
/// file, and `sync_parent_dir()`.
pub fn zeroize_and_remove_file(path: &Path) {
    let _ = zeroize_file_bytes_in_place(path);
    if std::fs::remove_file(path).is_ok() {
        let _ = sync_parent_dir(path);
    }
}

fn build_wal_frame_aad(
    base_checkpoint_digest: &[u8; 32],
    seq: u64,
    logical_len: u32,
    padded_plaintext_len: u32,
) -> [u8; WAL_AAD_LEN] {
    const DLEN: usize = WAL_AAD_DOMAIN.len();
    let mut aad = [0u8; WAL_AAD_LEN];
    aad[0..DLEN].copy_from_slice(WAL_AAD_DOMAIN);
    aad[DLEN..DLEN + 32].copy_from_slice(base_checkpoint_digest);
    aad[DLEN + 32..DLEN + 40].copy_from_slice(&seq.to_le_bytes());
    aad[DLEN + 40..DLEN + 44].copy_from_slice(&logical_len.to_le_bytes());
    aad[DLEN + 44..DLEN + 48].copy_from_slice(&padded_plaintext_len.to_le_bytes());
    aad
}

fn encode_wal_file_header(base_checkpoint_digest: &[u8; 32]) -> [u8; WAL_FILE_HEADER_BYTES] {
    let mut hdr = [0u8; WAL_FILE_HEADER_BYTES];
    hdr[0..4].copy_from_slice(&WAL_FILE_HEADER_MAGIC);
    hdr[4..36].copy_from_slice(base_checkpoint_digest);
    hdr
}

/// Proof token returned by [`ChainedAeadWal::replay_for_append`] witnessing that an on-disk
/// `.mycwal` has been replayed, authenticated, and torn-tail-healed before opening for append.
pub struct ReplayedWalToken {
    wal_path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    base_checkpoint_digest: [u8; 32],
    frame_count: u64,
    valid_wal_bytes: u64,
}

impl ReplayedWalToken {
    /// Number of valid replayed frames represented by this token.
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }

    /// Valid byte length of the replayed WAL file (`0` if absent/empty/obsolete).
    #[must_use]
    pub const fn valid_wal_bytes(&self) -> u64 {
        self.valid_wal_bytes
    }
}

/// Chained Quantum-Padded AEAD Write-Ahead Log bound to a base `.mycenc` checkpoint.
pub struct ChainedAeadWal {
    wal_path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    base_checkpoint_digest: [u8; 32],
    file: File,
    machine: VerifiedChainedWalMachine,
}

impl std::fmt::Debug for ChainedAeadWal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainedAeadWal")
            .field("wal_path", &self.wal_path)
            .field("next_seq", &self.machine.next_seq())
            .field("frame_count", &self.machine.frame_count())
            .field("wal_bytes", &self.machine.byte_count())
            .field("max_frames", &self.machine.max_frames())
            .field("max_bytes", &self.machine.max_bytes())
            .field("compact_frames", &self.machine.compact_frames())
            .field("compact_bytes", &self.machine.compact_bytes())
            .field("poisoned", &self.machine.is_poisoned())
            .finish_non_exhaustive()
    }
}

impl ChainedAeadWal {
    /// Replay all valid frames from `wal_path` authenticated under `key_32` and
    /// `base_checkpoint_digest_32`, automatically healing a torn trailing frame
    /// caused by abrupt power loss while strictly enforcing `MAX_WAL_REPLAY_FRAMES`
    /// (`16,384`) and `MAX_WAL_REPLAY_BYTES` (`64 MiB`).
    pub fn replay_and_heal(
        wal_path: &Path,
        key_32: &[u8; 32],
        base_checkpoint_digest_32: &[u8; 32],
    ) -> Result<(Vec<Vec<u8>>, u64, u64), VaultError> {
        if !wal_path.exists() {
            return Ok((Vec::new(), 0, 0));
        }
        let mut file = OpenOptions::new().read(true).write(true).open(wal_path)?;
        let disk_len = file.metadata()?.len();
        if disk_len == 0 {
            return Ok((Vec::new(), 0, 0));
        }
        // Hard pre-read ceiling: valid WALs are capped at MAX_WAL_REPLAY_BYTES (64 MiB);
        // allow up to one additional max-padded trailing torn frame (+24 MiB) before rejecting.
        let max_on_disk_read = MAX_WAL_REPLAY_BYTES.saturating_add(24 * 1024 * 1024 + 4_096);
        if disk_len > max_on_disk_read {
            return Err(VaultError::CorruptedMetadata(format!(
                "WAL file size {disk_len} B exceeds MAX_WAL_REPLAY_BYTES ({MAX_WAL_REPLAY_BYTES} B) ceiling"
            )));
        }
        let mut buf = Vec::with_capacity(usize::try_from(disk_len).unwrap_or(0));
        file.read_to_end(&mut buf)?;
        let file_len = buf.len();
        if file_len == 0 {
            return Ok((Vec::new(), 0, 0));
        }
        if file_len < WAL_FILE_HEADER_BYTES {
            let prefix_len = file_len.min(WAL_FILE_HEADER_MAGIC.len());
            if buf[..prefix_len] == WAL_FILE_HEADER_MAGIC[..prefix_len] {
                file.set_len(0)?;
                file.sync_data()?;
                return Ok((Vec::new(), 0, 0));
            }
            return Err(VaultError::CorruptedMetadata(
                "truncated WAL header with invalid magic".into(),
            ));
        }
        if buf[0..4] != WAL_FILE_HEADER_MAGIC {
            return Err(VaultError::CorruptedMetadata(
                "invalid WAL file header magic".into(),
            ));
        }
        let mut hdr_digest = [0u8; 32];
        hdr_digest.copy_from_slice(&buf[4..36]);
        if hdr_digest != *base_checkpoint_digest_32 {
            // Deterministic post-compaction stale WAL: base .mycenc was atomically
            // replaced before the old .mycwal could be reset. Discard cleanly.
            drop(file);
            let _ = std::fs::remove_file(wal_path);
            let _ = sync_parent_dir(wal_path);
            return Ok((Vec::new(), 0, 0));
        }

        let mut frames = Vec::new();
        let mut offset = WAL_FILE_HEADER_BYTES;
        let mut expected_seq = 1u64;
        let mut replayed_frames = 0u64;
        let mut replayed_bytes = WAL_FILE_HEADER_BYTES as u64;
        let mut truncated = false;

        while offset < file_len {
            let rem = file_len - offset;
            if rem < WAL_FRAME_HEADER_BYTES {
                // Mid-frame-header EOF on the trailing frame: power loss mid-append.
                truncated = true;
                break;
            }
            let hdr = &buf[offset..offset + WAL_FRAME_HEADER_BYTES];
            if hdr[0..4] != WAL_MAGIC {
                return Err(VaultError::CorruptedMetadata(format!(
                    "invalid WAL frame magic at offset {offset}"
                )));
            }
            let frame_seq = u64::from_le_bytes(hdr[4..12].try_into().unwrap());
            if !wal_verify_monotonic_seq(expected_seq, frame_seq) {
                return Err(VaultError::CorruptedMetadata(format!(
                    "WAL sequence mismatch at offset {offset}: expected {expected_seq}, got {frame_seq}"
                )));
            }
            let logical_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
            let padded_len = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
            let expected_padded = wal_quantum_padded_len(logical_len).ok_or_else(|| {
                VaultError::CorruptedMetadata(format!(
                    "WAL frame {frame_seq} logical_len {logical_len} exceeds ceiling"
                ))
            })?;
            if padded_len != expected_padded {
                return Err(VaultError::CorruptedMetadata(format!(
                    "WAL frame {frame_seq} padded_len {padded_len} != quantum {expected_padded}"
                )));
            }
            let ct_len = (padded_len as usize)
                .checked_add(WAL_TAG_BYTES)
                .ok_or_else(|| VaultError::CorruptedMetadata("WAL frame size overflow".into()))?;
            let frame_total = WAL_FRAME_HEADER_BYTES
                .checked_add(ct_len)
                .ok_or_else(|| VaultError::CorruptedMetadata("WAL frame total overflow".into()))?;
            if rem < frame_total {
                // Mid-frame-ciphertext EOF on the trailing frame: power loss mid-append.
                truncated = true;
                break;
            }

            // Enforce explicit replay memory budget (`MAX_WAL_REPLAY_FRAMES = 16_384`,
            // `MAX_WAL_REPLAY_BYTES = 64 MiB`) BEFORE decrypting or pushing into `Vec<Vec<u8>>`!
            let (next_frames, next_bytes) =
                wal_admit_replay_frame(replayed_frames, replayed_bytes, frame_total as u64)
                    .ok_or_else(|| {
                        VaultError::CorruptedMetadata(format!(
                            "WAL replay budget exceeded at frame {frame_seq} (max_frames={MAX_WAL_REPLAY_FRAMES}, max_bytes={MAX_WAL_REPLAY_BYTES})"
                        ))
                    })?;

            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&hdr[20..44]);
            let aad = build_wal_frame_aad(
                base_checkpoint_digest_32,
                frame_seq,
                logical_len,
                padded_len,
            );
            let ct = &buf[offset + WAL_FRAME_HEADER_BYTES..offset + frame_total];
            let pt = Zeroizing::new(
                xchacha20_poly1305_decrypt(key_32, &nonce, &aad, ct).map_err(|_| {
                    VaultError::CorruptedMetadata(format!(
                        "WAL frame {frame_seq} AEAD authentication failed"
                    ))
                })?,
            );
            if pt.len() != padded_len as usize || (logical_len as usize) > pt.len() {
                return Err(VaultError::CorruptedMetadata(format!(
                    "WAL frame {frame_seq} decrypted length mismatch"
                )));
            }
            frames.push(pt[..logical_len as usize].to_vec());
            replayed_frames = next_frames;
            replayed_bytes = next_bytes;
            offset += frame_total;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| VaultError::CorruptedMetadata("WAL sequence overflow".into()))?;
        }

        if truncated {
            file.set_len(offset as u64)?;
            file.sync_data()?;
        }

        debug_assert_eq!(replayed_frames, expected_seq - 1);
        debug_assert_eq!(replayed_bytes, offset as u64);
        Ok((frames, replayed_frames, replayed_bytes))
    }

    /// Replay and heal `wal_path`, returning the recovered frames paired with a consuming
    /// [`ReplayedWalToken`] that statically enforces replay-before-append ordering.
    pub fn replay_for_append(
        wal_path: &Path,
        key_32: &[u8; 32],
        base_checkpoint_digest_32: &[u8; 32],
    ) -> Result<(Vec<Vec<u8>>, ReplayedWalToken), VaultError> {
        let (frames, frame_count, valid_wal_bytes) =
            Self::replay_and_heal(wal_path, key_32, base_checkpoint_digest_32)?;
        Ok((
            frames,
            ReplayedWalToken {
                wal_path: wal_path.to_path_buf(),
                key: Zeroizing::new(*key_32),
                base_checkpoint_digest: *base_checkpoint_digest_32,
                frame_count,
                valid_wal_bytes,
            },
        ))
    }

    /// Open a [`ChainedAeadWal`] for append directly from a verified [`ReplayedWalToken`].
    pub fn open_replayed(token: ReplayedWalToken) -> Result<Self, VaultError> {
        Self::open_for_append(
            &token.wal_path,
            &token.key,
            &token.base_checkpoint_digest,
            token.frame_count,
            token.valid_wal_bytes,
        )
    }

    /// Create or atomically reset a fresh `.mycwal` bound to `new_base_digest_32`.
    pub fn reset_for_new_checkpoint(
        wal_path: &Path,
        key_32: &[u8; 32],
        new_base_digest_32: &[u8; 32],
    ) -> Result<Self, VaultError> {
        let hdr = encode_wal_file_header(new_base_digest_32);
        write_atomic_with_dir_sync(wal_path, &hdr)?;
        let mut file = OpenOptions::new().read(true).write(true).open(wal_path)?;
        file.seek(SeekFrom::End(0))?;
        let mut machine =
            VerifiedChainedWalMachine::new_fresh(DEFAULT_WAL_MAX_FRAMES, DEFAULT_WAL_MAX_BYTES);
        machine.reset_for_checkpoint();
        Ok(Self {
            wal_path: wal_path.to_path_buf(),
            key: Zeroizing::new(*key_32),
            base_checkpoint_digest: *new_base_digest_32,
            file,
            machine,
        })
    }

    /// Atomically reset an existing [`ChainedAeadWal`] handle in place for `new_base_digest_32`,
    /// clearing any poisoned state and restarting sequence numbering at `1`.
    pub fn reset_in_place_for_checkpoint(
        &mut self,
        new_base_digest_32: &[u8; 32],
    ) -> Result<(), VaultError> {
        let hdr = encode_wal_file_header(new_base_digest_32);
        write_atomic_with_dir_sync(&self.wal_path, &hdr)?;
        let mut file = OpenOptions::new().read(true).write(true).open(&self.wal_path)?;
        file.seek(SeekFrom::End(0))?;
        self.file = file;
        self.base_checkpoint_digest = *new_base_digest_32;
        self.machine.reset_for_checkpoint();
        Ok(())
    }

    /// Open an already-replayed `.mycwal` for subsequent appends, or initialize a
    /// fresh WAL header if no valid WAL existed on disk.
    ///
    /// Verifies the on-disk 36-byte `MYWH` file header and checkpoint anchor before
    /// positioning the append cursor at `existing_wal_bytes`.
    pub fn open_for_append(
        wal_path: &Path,
        key_32: &[u8; 32],
        base_checkpoint_digest_32: &[u8; 32],
        existing_frame_count: u64,
        existing_wal_bytes: u64,
    ) -> Result<Self, VaultError> {
        if !wal_path.exists() || existing_wal_bytes < WAL_FILE_HEADER_BYTES as u64 {
            return Self::reset_for_new_checkpoint(wal_path, key_32, base_checkpoint_digest_32);
        }
        let machine = VerifiedChainedWalMachine::from_replayed(
            existing_frame_count,
            existing_wal_bytes,
            DEFAULT_WAL_MAX_FRAMES,
            DEFAULT_WAL_MAX_BYTES,
        )
        .ok_or_else(|| {
            VaultError::InvalidArgument(format!(
                "WAL watermark ({existing_frame_count} frames, {existing_wal_bytes} B) exceeds hard bounds ({MAX_WAL_REPLAY_FRAMES} frames, {MAX_WAL_REPLAY_BYTES} B)"
            ))
        })?;
        let mut file = OpenOptions::new().read(true).write(true).open(wal_path)?;
        let actual_len = file.seek(SeekFrom::End(0))?;
        if actual_len < existing_wal_bytes {
            return Err(VaultError::CorruptedMetadata(format!(
                "WAL file shorter ({actual_len} B) than replayed watermark ({existing_wal_bytes} B)"
            )));
        }
        let mut hdr = [0u8; WAL_FILE_HEADER_BYTES];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr)?;
        if hdr[0..4] != WAL_FILE_HEADER_MAGIC {
            return Err(VaultError::CorruptedMetadata(
                "invalid WAL file header magic on open_for_append".into(),
            ));
        }
        if hdr[4..36] != *base_checkpoint_digest_32 {
            return Err(VaultError::CorruptedMetadata(
                "WAL base checkpoint digest mismatch on open_for_append; replay_and_heal required"
                    .into(),
            ));
        }
        if actual_len != existing_wal_bytes {
            file.set_len(existing_wal_bytes)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::Start(existing_wal_bytes))?;
        Ok(Self {
            wal_path: wal_path.to_path_buf(),
            key: Zeroizing::new(*key_32),
            base_checkpoint_digest: *base_checkpoint_digest_32,
            file,
            machine,
        })
    }

    /// Override the default soft compaction thresholds (`compact_frames`, `compact_bytes`).
    #[must_use]
    pub fn with_compaction_limits(mut self, max_frames: u64, max_bytes: u64) -> Self {
        self.machine.set_compaction_limits(max_frames, max_bytes);
        self
    }

    /// Append a quantum-padded, sequence-chained AEAD frame and `sync_data()`.
    ///
    /// Returns `true` iff [`VerifiedChainedWalMachine::should_compact`] indicates the WAL
    /// should now be compacted into a fresh `.mycenc` checkpoint.
    pub fn append_frame(&mut self, payload: &[u8]) -> Result<bool, VaultError> {
        self.append_frames_batch(&[payload])
    }

    /// Append a batch of quantum-padded, sequence-chained AEAD frames in a single
    /// contiguous write + single `sync_data()` syscall.
    pub fn append_frames_batch<B: AsRef<[u8]>>(
        &mut self,
        payloads: &[B],
    ) -> Result<bool, VaultError> {
        if self.machine.is_poisoned() {
            return Err(VaultError::CorruptedMetadata(
                "WAL handle poisoned after failed I/O; reset via atomic checkpoint".into(),
            ));
        }
        if payloads.is_empty() {
            return Ok(self.should_compact());
        }
        let mut batch_buf = Vec::new();
        let mut seq = self.machine.next_seq();
        let mut added_frames = 0u64;
        for payload_ref in payloads {
            let payload = payload_ref.as_ref();
            let logical_len = u32::try_from(payload.len()).map_err(|_| {
                VaultError::InvalidArgument("WAL payload length exceeds u32".into())
            })?;
            let padded_len = wal_quantum_padded_len(logical_len).ok_or_else(|| {
                VaultError::InvalidArgument(format!(
                    "WAL payload length {logical_len} exceeds max frame plaintext bytes"
                ))
            })?;
            let next_seq = seq
                .checked_add(1)
                .ok_or_else(|| VaultError::InvalidArgument("WAL sequence exhausted".into()))?;

            let mut padded_pt = Zeroizing::new(vec![0u8; padded_len as usize]);
            padded_pt[..payload.len()].copy_from_slice(payload);

            let mut nonce = [0u8; 24];
            SysRng
                .try_fill_bytes(&mut nonce)
                .map_err(|_| VaultError::Crypto(mycelium_crypto::CryptoError::RngFailure))?;

            let aad =
                build_wal_frame_aad(&self.base_checkpoint_digest, seq, logical_len, padded_len);
            let ct = xchacha20_poly1305_encrypt(&self.key, &nonce, &aad, &padded_pt)?;

            batch_buf.reserve(WAL_FRAME_HEADER_BYTES + ct.len());
            batch_buf.extend_from_slice(&WAL_MAGIC);
            batch_buf.extend_from_slice(&seq.to_le_bytes());
            batch_buf.extend_from_slice(&logical_len.to_le_bytes());
            batch_buf.extend_from_slice(&padded_len.to_le_bytes());
            batch_buf.extend_from_slice(&nonce);
            batch_buf.extend_from_slice(&ct);

            seq = next_seq;
            added_frames = added_frames.saturating_add(1);
        }

        let added_bytes = batch_buf.len() as u64;
        if !self.machine.can_append_batch(added_frames, added_bytes) {
            return Err(VaultError::InvalidArgument(format!(
                "WAL batch ({added_frames} frames, {added_bytes} B) exceeds hard replay ceiling ({MAX_WAL_REPLAY_FRAMES} frames, {MAX_WAL_REPLAY_BYTES} B)"
            )));
        }

        let cur_wal_bytes = self.machine.byte_count();
        let io_res = (|| -> std::io::Result<()> {
            self.file.seek(SeekFrom::Start(cur_wal_bytes))?;
            self.file.write_all(&batch_buf)?;
            self.file.sync_data()?;
            Ok(())
        })();
        if let Err(io_err) = io_res {
            self.rollback_tail_or_poison();
            return Err(io_err.into());
        }

        self.machine
            .commit_append_batch(added_frames, added_bytes)
            .ok_or_else(|| {
                VaultError::CorruptedMetadata(
                    "WAL state machine rejected commit after pre-check".into(),
                )
            })
    }

    fn rollback_tail_or_poison(&mut self) {
        let cur_wal_bytes = self.machine.byte_count();
        let healed = self.file.set_len(cur_wal_bytes).is_ok()
            && self.file.sync_data().is_ok()
            && self.file.seek(SeekFrom::Start(cur_wal_bytes)).is_ok();
        if !healed {
            self.machine.mark_poisoned();
        }
    }

    /// Poison this WAL handle explicitly for deterministic fault-injection testing.
    #[cfg(test)]
    fn poison_for_test(&mut self) {
        self.machine.mark_poisoned();
    }

    /// Return `true` iff this WAL handle failed to heal after a partial write/sync error.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.machine.is_poisoned()
    }

    /// Return the number of frames currently appended in this WAL generation.
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.machine.frame_count()
    }

    /// Return the total byte length of the active WAL file.
    #[must_use]
    pub const fn wal_bytes(&self) -> u64 {
        self.machine.byte_count()
    }

    /// Return the 32-byte BLAKE3 base checkpoint digest bound to this WAL.
    #[must_use]
    pub const fn base_checkpoint_digest(&self) -> &[u8; 32] {
        &self.base_checkpoint_digest
    }

    /// Return the path to the `.mycwal` file.
    #[must_use]
    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    /// Return whether the WAL currently meets compaction thresholds.
    #[must_use]
    pub const fn should_compact(&self) -> bool {
        self.machine.should_compact()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verified_vault::{
        WAL_MAX_FRAME_PLAINTEXT_BYTES, WAL_MIN_QUANTUM_BYTES, wal_should_compact,
    };

    struct TempWalDir(PathBuf);
    impl TempWalDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "mycelium-wal-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempWalDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn quantum_padding_and_monotonic_verus_kernels_behave_as_proven() {
        assert_eq!(wal_quantum_padded_len(0), Some(WAL_MIN_QUANTUM_BYTES));
        assert_eq!(wal_quantum_padded_len(1), Some(WAL_MIN_QUANTUM_BYTES));
        assert_eq!(wal_quantum_padded_len(256), Some(256));
        assert_eq!(wal_quantum_padded_len(257), Some(512));
        assert_eq!(wal_quantum_padded_len(65_535), Some(65_536));
        assert_eq!(wal_quantum_padded_len(65_536), Some(65_536));
        assert_eq!(wal_quantum_padded_len(65_537), Some(98_304));
        assert_eq!(
            wal_quantum_padded_len(WAL_MAX_FRAME_PLAINTEXT_BYTES),
            Some(WAL_MAX_FRAME_PLAINTEXT_BYTES)
        );
        assert_eq!(
            wal_quantum_padded_len(WAL_MAX_FRAME_PLAINTEXT_BYTES + 1),
            None
        );

        assert!(!wal_verify_monotonic_seq(0, 0));
        assert!(wal_verify_monotonic_seq(1, 1));
        assert!(!wal_verify_monotonic_seq(2, 1));
        assert!(!wal_verify_monotonic_seq(2, 3));

        assert!(!wal_should_compact(10, 1024, 256, 8 * 1024 * 1024));
        assert!(wal_should_compact(256, 1024, 256, 8 * 1024 * 1024));
        assert!(wal_should_compact(1, 8 * 1024 * 1024, 256, 8 * 1024 * 1024));
    }

    #[test]
    fn wal_append_replay_and_quantum_padding_roundtrip() {
        let dir = TempWalDir::new("roundtrip");
        let wal_path = dir.path().join("state.mycwal");
        let key = [0x42u8; 32];
        let base_digest = *blake3::hash(b"base-checkpoint-v1").as_bytes();

        let mut wal = ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &key, &base_digest)
            .unwrap();
        assert_eq!(wal.frame_count(), 0);
        assert_eq!(wal.wal_bytes(), WAL_FILE_HEADER_BYTES as u64);

        let p1 = b"tiny".to_vec();
        let p2 = vec![0xABu8; 300];
        let p3 = vec![0xCDu8; 70_000];
        assert!(!wal.append_frame(&p1).unwrap());
        assert!(!wal.append_frame(&p2).unwrap());
        assert!(!wal.append_frame(&p3).unwrap());
        assert_eq!(wal.frame_count(), 3);
        let expected_bytes = wal.wal_bytes();
        drop(wal);

        // Verify raw file contains no plaintext leakage
        let raw = std::fs::read(&wal_path).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"tiny"));

        let (frames, count, valid_bytes) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).unwrap();
        assert_eq!(count, 3);
        assert_eq!(valid_bytes, expected_bytes);
        assert_eq!(frames, vec![p1.clone(), p2.clone(), p3.clone()]);

        // Reopen for append and add frame 4
        let mut wal2 =
            ChainedAeadWal::open_for_append(&wal_path, &key, &base_digest, count, valid_bytes)
                .unwrap();
        let p4 = b"frame-four".to_vec();
        assert!(!wal2.append_frame(&p4).unwrap());
        drop(wal2);

        let (frames2, count2, _) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).unwrap();
        assert_eq!(count2, 4);
        assert_eq!(frames2, vec![p1, p2, p3, p4]);
    }

    #[test]
    fn wal_heals_mid_frame_power_loss_truncation_cleanly() {
        let dir = TempWalDir::new("power-loss");
        let wal_path = dir.path().join("state.mycwal");
        let key = [0x17u8; 32];
        let base_digest = *blake3::hash(b"base-checkpoint-power").as_bytes();

        let mut wal = ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &key, &base_digest)
            .unwrap();
        wal.append_frame(b"frame-1").unwrap();
        let bytes_after_1 = wal.wal_bytes();
        wal.append_frame(b"frame-2").unwrap();
        let bytes_after_2 = wal.wal_bytes();
        wal.append_frame(b"frame-3-torn").unwrap();
        let bytes_after_3 = wal.wal_bytes();
        drop(wal);

        // Case A: Truncate mid-ciphertext of frame 3
        {
            let f = OpenOptions::new().write(true).open(&wal_path).unwrap();
            f.set_len(bytes_after_2 + WAL_FRAME_HEADER_BYTES as u64 + 40)
                .unwrap();
            f.sync_all().unwrap();
        }
        assert!(std::fs::metadata(&wal_path).unwrap().len() < bytes_after_3);

        let (frames, count, valid_bytes) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).unwrap();
        assert_eq!(count, 2);
        assert_eq!(valid_bytes, bytes_after_2);
        assert_eq!(frames, vec![b"frame-1".to_vec(), b"frame-2".to_vec()]);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), bytes_after_2);

        // Case B: Truncate mid-header of frame 2 (after 10 header bytes)
        {
            let f = OpenOptions::new().write(true).open(&wal_path).unwrap();
            f.set_len(bytes_after_1 + 10).unwrap();
            f.sync_all().unwrap();
        }
        let (frames_b, count_b, valid_bytes_b) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).unwrap();
        assert_eq!(count_b, 1);
        assert_eq!(valid_bytes_b, bytes_after_1);
        assert_eq!(frames_b, vec![b"frame-1".to_vec()]);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), bytes_after_1);
    }

    #[test]
    fn wal_rejects_interior_tamper_reorder_splice_and_wrong_key() {
        let dir = TempWalDir::new("tamper");
        let wal_path = dir.path().join("state.mycwal");
        let key = [0x5Au8; 32];
        let wrong_key = [0xA5u8; 32];
        let base_digest = *blake3::hash(b"base-checkpoint-tamper").as_bytes();

        let mut wal = ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &key, &base_digest)
            .unwrap();
        wal.append_frame(b"first-entry").unwrap();
        let off_after_1 = wal.wal_bytes() as usize;
        wal.append_frame(b"second-entry").unwrap();
        let off_after_2 = wal.wal_bytes() as usize;
        drop(wal);

        let orig = std::fs::read(&wal_path).unwrap();

        // 1. Wrong key fails AEAD
        assert!(ChainedAeadWal::replay_and_heal(&wal_path, &wrong_key, &base_digest).is_err());

        // 2. Interior ciphertext bitflip fails AEAD
        let mut flipped = orig.clone();
        flipped[WAL_FILE_HEADER_BYTES + WAL_FRAME_HEADER_BYTES + 5] ^= 0x01;
        std::fs::write(&wal_path, &flipped).unwrap();
        assert!(ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).is_err());

        // 3. Reordered frames (swap frame 1 and frame 2) fail monotonic sequence check
        let mut swapped = Vec::with_capacity(orig.len());
        swapped.extend_from_slice(&orig[..WAL_FILE_HEADER_BYTES]);
        swapped.extend_from_slice(&orig[off_after_1..off_after_2]);
        swapped.extend_from_slice(&orig[WAL_FILE_HEADER_BYTES..off_after_1]);
        std::fs::write(&wal_path, &swapped).unwrap();
        assert!(ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).is_err());

        // 4. Bad frame magic fails
        let mut bad_magic = orig.clone();
        bad_magic[off_after_1] = b'X';
        std::fs::write(&wal_path, &bad_magic).unwrap();
        assert!(ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).is_err());

        // 5. Cross-checkpoint frame splice: take frame 1 from base_digest and splice
        //    it onto a WAL whose header advertises a different checkpoint digest.
        let new_digest = *blake3::hash(b"base-checkpoint-new").as_bytes();
        let mut spliced = orig.clone();
        spliced[4..36].copy_from_slice(&new_digest);
        std::fs::write(&wal_path, &spliced).unwrap();
        assert!(ChainedAeadWal::replay_and_heal(&wal_path, &key, &new_digest).is_err());
    }

    #[test]
    fn wal_discards_obsolete_wal_after_base_checkpoint_rename_and_compaction_reset() {
        let dir = TempWalDir::new("compaction");
        let wal_path = dir.path().join("state.mycwal");
        let key = [0x88u8; 32];
        let d1 = *blake3::hash(b"checkpoint-1").as_bytes();
        let d2 = *blake3::hash(b"checkpoint-2").as_bytes();

        let mut wal = ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &key, &d1)
            .unwrap()
            .with_compaction_limits(3, 8 * 1024 * 1024);
        assert!(!wal.append_frame(b"a").unwrap());
        assert!(!wal.append_frame(b"b").unwrap());
        assert!(wal.append_frame(b"c").unwrap(), "3rd frame triggers compaction");
        drop(wal);

        // Simulate crash right after atomic .mycenc rename to d2, before .mycwal reset:
        // replay_and_heal sees hdr_digest(d1) != current_base(d2) and discards stale WAL cleanly.
        let (frames, count, valid_bytes) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &d2).unwrap();
        assert!(frames.is_empty());
        assert_eq!(count, 0);
        assert_eq!(valid_bytes, 0);
        assert!(!wal_path.exists());

        // Normal compaction reset binds new WAL to d2 starting at seq 1
        let mut wal2 =
            ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &key, &d2).unwrap();
        assert!(!wal2.append_frame(b"post-compact").unwrap());
        drop(wal2);
        let (frames2, count2, _) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &d2).unwrap();
        assert_eq!(count2, 1);
        assert_eq!(frames2, vec![b"post-compact".to_vec()]);
    }

    #[test]
    fn streaming_zeroize_and_remove_file_wipes_multi_chunk_payload_without_heap_alloc() {
        let dir = TempWalDir::new("zeroize");
        let target = dir.path().join("contraband_blob.mycenc");
        // 2 full 64 KiB chunks + 13,579 trailing bytes = 144,651 bytes
        let len = 65_536 * 2 + 13_579;
        let non_zero: Vec<u8> = (0..len).map(|i| ((i % 251) as u8).max(1)).collect();
        std::fs::write(&target, &non_zero).unwrap();

        // First verify the streaming zeroizer overwrites every single byte across chunk boundaries.
        let wiped_len = zeroize_file_bytes_in_place(&target).unwrap();
        assert_eq!(wiped_len, len as u64);
        let after_wipe = std::fs::read(&target).unwrap();
        assert_eq!(after_wipe.len(), len);
        assert!(after_wipe.iter().all(|&b| b == 0));

        // Now refill with non-zero bytes and execute full zeroize_and_remove_file.
        std::fs::write(&target, &non_zero).unwrap();
        assert!(target.exists());
        zeroize_and_remove_file(&target);
        assert!(!target.exists());

        // Calling on an already-removed / non-existent file is a safe no-op.
        zeroize_and_remove_file(&target);
    }

    #[test]
    fn wal_replay_token_and_torn_tail_seek_healing() {
        let dir = TempWalDir::new("replay-token");
        let wal_path = dir.path().join("state.mycwal");
        let key = [0x6Bu8; 32];
        let base_digest = *blake3::hash(b"checkpoint-token").as_bytes();
        let wrong_digest = *blake3::hash(b"checkpoint-wrong").as_bytes();

        let (empty_frames, tok0) =
            ChainedAeadWal::replay_for_append(&wal_path, &key, &base_digest).unwrap();
        assert!(empty_frames.is_empty());
        assert_eq!(tok0.frame_count(), 0);
        let mut wal = ChainedAeadWal::open_replayed(tok0).unwrap();
        wal.append_frame(b"one").unwrap();
        let valid_after_one = wal.wal_bytes();

        // Simulate external torn tail bytes appended past wal.wal_bytes: next append seeks back to wal_bytes!
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(&[0xFFu8; 37]).unwrap();
            f.sync_data().unwrap();
        }
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            valid_after_one + 37
        );
        wal.append_frame(b"two").unwrap();
        assert!(!wal.is_poisoned());
        drop(wal);

        // open_for_append with wrong checkpoint digest must fail closed rather than appending onto mismatched WAL.
        assert!(
            ChainedAeadWal::open_for_append(&wal_path, &key, &wrong_digest, 1, valid_after_one)
                .is_err()
        );

        // Note: frame 2 overwrote the 37 torn bytes at valid_after_one cleanly; replay recovers both frames!
        let (replayed, tok2) =
            ChainedAeadWal::replay_for_append(&wal_path, &key, &base_digest).unwrap();
        assert_eq!(tok2.frame_count(), 2);
        assert_eq!(replayed, vec![b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn wal_poison_rejects_appends_until_atomic_checkpoint_reset_and_enforces_replay_caps() {
        let dir = TempWalDir::new("poison-and-caps");
        let wal_path = dir.path().join("state.mycwal");
        let key = [0x93u8; 32];
        let d1 = *blake3::hash(b"cp-1").as_bytes();
        let d2 = *blake3::hash(b"cp-2").as_bytes();

        let mut wal = ChainedAeadWal::reset_for_new_checkpoint(&wal_path, &key, &d1).unwrap();
        wal.append_frame(b"before-poison").unwrap();
        wal.poison_for_test();
        assert!(wal.is_poisoned());
        assert!(wal.append_frame(b"must-be-rejected-while-poisoned").is_err());
        assert_eq!(wal.frame_count(), 1);

        // Atomic checkpoint reset clears poison and restarts sequence numbering at 1.
        wal.reset_in_place_for_checkpoint(&d2).unwrap();
        assert!(!wal.is_poisoned());
        assert_eq!(wal.frame_count(), 0);
        wal.append_frame(b"after-checkpoint-reset").unwrap();
        assert_eq!(wal.frame_count(), 1);
        drop(wal);

        let (frames, count, _) =
            ChainedAeadWal::replay_and_heal(&wal_path, &key, &d2).unwrap();
        assert_eq!(count, 1);
        assert_eq!(frames, vec![b"after-checkpoint-reset".to_vec()]);

        // Verify VerifiedChainedWalMachine & wal_admit_replay_frame enforce MAX_WAL_REPLAY_FRAMES / MAX_WAL_REPLAY_BYTES.
        assert!(wal_admit_replay_frame(MAX_WAL_REPLAY_FRAMES, 36, 316).is_none());
        assert!(wal_admit_replay_frame(0, MAX_WAL_REPLAY_BYTES - 100, 101).is_none());
        assert_eq!(
            wal_admit_replay_frame(0, MAX_WAL_REPLAY_BYTES - 100, 100),
            Some((1, MAX_WAL_REPLAY_BYTES))
        );
        assert!(
            ChainedAeadWal::open_for_append(
                &wal_path,
                &key,
                &d2,
                MAX_WAL_REPLAY_FRAMES + 1,
                WAL_FILE_HEADER_BYTES as u64,
            )
            .is_err()
        );
    }
}
