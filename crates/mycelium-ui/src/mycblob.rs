//! Verified `mycblob:` Bao Range Streamer & Bounded HTTP Byte Range Parser. Resolves `mycblob://<bao_root_hex>/<asset_path>` and HTTP `Range:...
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use bao_tree::io::BaoContentItem;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{DecodeResponseIter, encode_ranges_validated};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use http::StatusCode;
use mycelium_crypto::{derive_key, xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt};
use mycelium_data::VerifiedBlobStore;
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
use crate::error::UiError;
use crate::verified_kernels::{
    GIBBS_Q16_ONE, OsmoticSlotObject, gibbs_binding_energy_exec,
};

pub use mycelium_vault::{
    MYCBAO11_CHUNK_GROUP_BYTES, MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC,
    MYCBAO11_MAX_TOTAL_LEN,
};

/// Compute the canonical `16 KiB` (`chunk_log = 4`) BLAKE3 Bao root and post-order outboard bytes.
#[must_use]
pub fn compute_mycb_root_and_outboard(raw_bytes: &[u8]) -> ([u8; 32], Vec<u8>) {
    let block_size = BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG);
    let outboard = PostOrderMemOutboard::create(raw_bytes, block_size);
    (*outboard.root.as_bytes(), outboard.data)
}

fn mycb_slice_bounds(
    total_len: u64,
    chunk_group_idx: u64,
    max_total_bytes: u64,
) -> Result<(u64, u64, ChunkRanges), UiError> {
    if total_len == 0 || total_len > max_total_bytes {
        return Err(UiError::BaoVerificationFailed(format!(
            "MYCBAO11 blob size {total_len} out of bounds (1..={max_total_bytes})"
        )));
    }
    let group_bytes = MYCBAO11_CHUNK_GROUP_BYTES as u64;
    let start_byte = chunk_group_idx
        .checked_mul(group_bytes)
        .ok_or_else(|| UiError::BaoVerificationFailed("chunk_group_idx overflow".into()))?;
    if start_byte >= total_len {
        return Err(UiError::BaoVerificationFailed(format!(
            "chunk_group_idx {chunk_group_idx} out of range for total_len={total_len}"
        )));
    }
    let end_byte = start_byte.saturating_add(group_bytes).min(total_len);
    let start_1k = chunk_group_idx
        .checked_mul(16)
        .ok_or_else(|| UiError::BaoVerificationFailed("chunk_group_idx 1 KiB offset overflow".into()))?;
    let chunk_ranges = ChunkRanges::from(ChunkNum(start_1k)..ChunkNum(end_byte.div_ceil(1_024)));
    Ok((start_byte, end_byte, chunk_ranges))
}

/// Extract a self-contained `16 KiB` `MYCBAO11` Bao-encoded chunk group slice + Merkle parent hashes
/// using a precomputed [`PostOrderMemOutboard`] (avoids recomputing the tree when slicing many chunks).
pub fn extract_mycb_chunk_slice_with_outboard(
    raw_bytes: &[u8],
    outboard: &PostOrderMemOutboard,
    chunk_group_idx: u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, UiError> {
    let total_len = raw_bytes.len() as u64;
    let (_, _, chunk_ranges) = mycb_slice_bounds(total_len, chunk_group_idx, max_total_bytes)?;
    let header = mycelium_vault::encode_mycb_header(total_len, MYCBAO11_CHUNK_LOG)
        .map_err(|e| UiError::BaoVerificationFailed(format!("MYCBAO11 header encode failed: {e}")))?;
    let mut wire = Vec::with_capacity(MYCBAO11_HEADER_LEN + MYCBAO11_CHUNK_GROUP_BYTES + 1024);
    wire.extend_from_slice(&header);
    encode_ranges_validated(raw_bytes, outboard, &chunk_ranges, &mut wire)
        .map_err(|e| UiError::BaoVerificationFailed(format!("Bao encode slice failed: {e}")))?;
    Ok(wire)
}

/// Extract a self-contained `16 KiB` `MYCBAO11` Bao-encoded chunk group slice + Merkle parent hashes.
pub fn extract_mycb_chunk_slice(
    raw_bytes: &[u8],
    chunk_group_idx: u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, UiError> {
    let total_len = raw_bytes.len() as u64;
    let _ = mycb_slice_bounds(total_len, chunk_group_idx, max_total_bytes)?;
    let outboard = PostOrderMemOutboard::create(raw_bytes, BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG));
    extract_mycb_chunk_slice_with_outboard(raw_bytes, &outboard, chunk_group_idx, max_total_bytes)
}

/// Split a `16 KiB` `MYCBAO11` chunk group slice into `(outboard_proof, chunk_payload)` where
/// `outboard_proof` holds the `16 B` `MYCBAO11` header + Merkle parent hashes and `chunk_payload`
/// holds the exact leaf bytes for `chunk_group_idx`.
pub fn split_mycb_chunk_slice_with_outboard(
    raw_bytes: &[u8],
    outboard: &PostOrderMemOutboard,
    chunk_group_idx: u64,
    max_total_bytes: u64,
) -> Result<(Vec<u8>, Vec<u8>), UiError> {
    let total_len = raw_bytes.len() as u64;
    let (start_byte, end_byte, _) = mycb_slice_bounds(total_len, chunk_group_idx, max_total_bytes)?;
    let wire = extract_mycb_chunk_slice_with_outboard(raw_bytes, outboard, chunk_group_idx, max_total_bytes)?;
    let leaf_len = usize::try_from(end_byte - start_byte)
        .map_err(|_| UiError::BaoVerificationFailed("chunk payload length overflow".into()))?;
    if wire.len() < MYCBAO11_HEADER_LEN + leaf_len {
        return Err(UiError::BaoVerificationFailed("MYCBAO11 encoded slice shorter than leaf".into()));
    }
    let split_at = wire.len() - leaf_len;
    let proof = wire[..split_at].to_vec();
    let payload = wire[split_at..].to_vec();
    Ok((proof, payload))
}

/// Verify a self-contained `16 KiB` `MYCBAO11` Bao-encoded slice against `expected_bao_root`
/// BEFORE returning any authenticated bytes.
pub fn verify_mycb_chunk_slice(
    total_len: u64,
    expected_bao_root: &[u8; 32],
    chunk_group_idx: u64,
    encoded_slice: &[u8],
    max_total_bytes: u64,
) -> Result<Vec<u8>, UiError> {
    let (start_byte, end_byte, chunk_ranges) = mycb_slice_bounds(total_len, chunk_group_idx, max_total_bytes)?;
    let hdr_arr: &[u8; MYCBAO11_HEADER_LEN] = encoded_slice
        .get(..MYCBAO11_HEADER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            UiError::BaoVerificationFailed(format!(
                "MYCBAO11 slice too short: {} < {MYCBAO11_HEADER_LEN}",
                encoded_slice.len()
            ))
        })?;
    let (wire_total_len, wire_chunk_log) = mycelium_vault::decode_mycb_header(hdr_arr)
        .map_err(|e| UiError::BaoVerificationFailed(format!("MYCBAO11 header decode failed: {e}")))?;
    if wire_chunk_log != MYCBAO11_CHUNK_LOG {
        return Err(UiError::BaoVerificationFailed(format!(
            "MYCBAO11 chunk_log mismatch: {wire_chunk_log} != {MYCBAO11_CHUNK_LOG}"
        )));
    }
    if wire_total_len != total_len {
        return Err(UiError::BaoVerificationFailed(format!(
            "MYCBAO11 slice total_len {wire_total_len} != expected {total_len}"
        )));
    }
    let expected_len = usize::try_from(end_byte - start_byte)
        .map_err(|_| UiError::BaoVerificationFailed("slice length overflow".into()))?;
    let tree = BaoTree::new(total_len, BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG));
    let root_hash = bao_tree::blake3::Hash::from(*expected_bao_root);
    let mut verified_bytes = Vec::with_capacity(expected_len);
    for item in DecodeResponseIter::new(
        root_hash,
        tree,
        Cursor::new(&encoded_slice[MYCBAO11_HEADER_LEN..]),
        &chunk_ranges,
    ) {
        match item.map_err(|e| UiError::BaoVerificationFailed(format!("Bao Merkle failure: {e}")))? {
            BaoContentItem::Parent(_) => {}
            BaoContentItem::Leaf(leaf) => {
                verified_bytes.extend_from_slice(&leaf.data);
            }
        }
    }
    if verified_bytes.len() != expected_len {
        return Err(UiError::BaoVerificationFailed(format!(
            "verified Bao slice length {} != expected {expected_len}",
            verified_bytes.len()
        )));
    }
    Ok(verified_bytes)
}

/// Verify a split `(outboard_proof, chunk_payload)` `MYCBAO11` slice against `expected_bao_root`
/// BEFORE accepting or persisting any bytes.
pub fn verify_split_mycb_chunk_slice(
    total_len: u64,
    expected_bao_root: &[u8; 32],
    chunk_group_idx: u64,
    outboard_proof: &[u8],
    chunk_payload: &[u8],
    max_total_bytes: u64,
) -> Result<Vec<u8>, UiError> {
    let (start_byte, end_byte, _) = mycb_slice_bounds(total_len, chunk_group_idx, max_total_bytes)?;
    let expected_len = usize::try_from(end_byte - start_byte)
        .map_err(|_| UiError::BaoVerificationFailed("slice length overflow".into()))?;
    if outboard_proof.len() < MYCBAO11_HEADER_LEN {
        return Err(UiError::BaoVerificationFailed(format!(
            "MYCBAO11 outboard_proof too short: {} < {MYCBAO11_HEADER_LEN}",
            outboard_proof.len()
        )));
    }
    if chunk_payload.len() != expected_len {
        return Err(UiError::BaoVerificationFailed(format!(
            "MYCBAO11 chunk_payload len {} != expected {expected_len}",
            chunk_payload.len()
        )));
    }
    let mut combined = Vec::with_capacity(outboard_proof.len() + chunk_payload.len());
    combined.extend_from_slice(outboard_proof);
    combined.extend_from_slice(chunk_payload);
    let verified = verify_mycb_chunk_slice(
        total_len,
        expected_bao_root,
        chunk_group_idx,
        &combined,
        max_total_bytes,
    )?;
    if verified.as_slice() != chunk_payload {
        return Err(UiError::BaoVerificationFailed(
            "verified Bao leaf did not match chunk_payload bytes".into(),
        ));
    }
    Ok(verified)
}

/// 4-byte file magic for persistent encrypted dyadic-padded CAS files (`<cas_dir>/<masked_hex>.mycenc`).
pub const PERSISTENT_CAS_MAGIC: [u8; 4] = *b"MYCB";
/// BLAKE3 derive-key context for content-addressed CAS CIDs.
pub const PERSISTENT_CAS_CID_KDF_CONTEXT: &str = "mycelium-cas-cid";
/// AEAD AAD domain prefix for persistent encrypted CAS files.
pub const PERSISTENT_CAS_AAD_DOMAIN: &[u8] = b"mycelium-persistent-cas-aad";
const PERSISTENT_CAS_FILENAME_MASK_CONTEXT: &str = "mycelium-persistent-cas-filename-mask";
const PERSISTENT_CAS_FILE_KEY_CONTEXT: &str = "mycelium-persistent-cas-file-key";
const PERSISTENT_CAS_MIN_TIER_BYTES: u64 = 256;

/// Verified CAS blob payload returned by [`MycblobStreamer::get_cas_blob`]: `(mime, bytes, bao_root)`.
pub type CasBlobFetch = (String, Arc<[u8]>, [u8; 32]);

/// Compute the deterministic 32-byte content-addressed CID for `(mime, plaintext)`.
#[must_use]
pub fn compute_cas_cid(mime: &str, plaintext: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(PERSISTENT_CAS_CID_KDF_CONTEXT);
    hasher.update(&(mime.len() as u32).to_le_bytes());
    hasher.update(mime.as_bytes());
    hasher.update(plaintext);
    *hasher.finalize().as_bytes()
}

const PERSISTENT_CAS_AAD_LEN: usize = PERSISTENT_CAS_AAD_DOMAIN.len() + 32;

fn build_persistent_cas_aad(cid: &[u8; 32]) -> [u8; PERSISTENT_CAS_AAD_LEN] {
    const DLEN: usize = PERSISTENT_CAS_AAD_DOMAIN.len();
    let mut aad = [0u8; PERSISTENT_CAS_AAD_LEN];
    aad[..DLEN].copy_from_slice(PERSISTENT_CAS_AAD_DOMAIN);
    aad[DLEN..].copy_from_slice(cid);
    aad
}

fn cas_asset_filename(cid: &[u8; 32], mime: &str) -> String {
    let ext = match mime {
        "image/webp" => "webp",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "audio/ogg" => "ogg",
        "audio/mpeg" => "mp3",
        "audio/flac" => "flac",
        "application/pdf" => "pdf",
        "text/plain" => "txt",
        _ => "bin",
    };
    format!("cas_{}.{ext}", &hex::encode(cid)[..16])
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedCasBlobPayload {
    mime: String,
    bao_root: [u8; 32],
    #[serde(with = "serde_bytes")]
    plaintext: Vec<u8>,
}

struct PersistentCasConfig {
    cas_dir: PathBuf,
    vault_key: Zeroizing<[u8; 32]>,
    filename_mask_key: Zeroizing<[u8; 32]>,
    file_aead_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for PersistentCasConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentCasConfig")
            .field("cas_dir", &self.cas_dir)
            .finish_non_exhaustive()
    }
}

impl PersistentCasConfig {
    fn new(cas_dir: PathBuf, vault_key: [u8; 32]) -> Result<Self, UiError> {
        std::fs::create_dir_all(&cas_dir)?;
        let filename_mask_key = Zeroizing::new(derive_key(
            PERSISTENT_CAS_FILENAME_MASK_CONTEXT,
            &vault_key,
        ));
        let file_aead_key = Zeroizing::new(derive_key(
            PERSISTENT_CAS_FILE_KEY_CONTEXT,
            &vault_key,
        ));
        Ok(Self {
            cas_dir,
            vault_key: Zeroizing::new(vault_key),
            filename_mask_key,
            file_aead_key,
        })
    }

    fn masked_filename(&self, cid: &[u8; 32]) -> String {
        let mac = blake3::keyed_hash(&self.filename_mask_key, cid);
        format!("{}.mycenc", hex::encode(mac.as_bytes()))
    }

    fn disk_path(&self, cid: &[u8; 32]) -> PathBuf {
        self.cas_dir.join(self.masked_filename(cid))
    }
}

/// Hard upper cap (`64 MiB`) on unencrypted `Arc<[u8]>` bytes cached inside [`MycblobStreamer::cas_index`].
/// Cold entries evict their in-RAM `bytes` in strict LRU order and re-hydrate on demand from
/// [`VerifiedBlobStore`] or encrypted on-disk `.mycenc` CAS.
pub const MAX_CAS_RAM_CACHE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
struct CachedCasEntry {
    mime: String,
    bytes: Option<Arc<[u8]>>,
    byte_len: u64,
    bao_root: [u8; 32],
    last_access_tick: u64,
}

fn evict_cas_ram_lru_locked(
    idx: &mut BTreeMap<[u8; 32], CachedCasEntry>,
    budget_bytes: u64,
    protected_cid: Option<[u8; 32]>,
) {
    let mut resident: u64 = idx
        .values()
        .filter_map(|e| e.bytes.as_ref().map(|b| b.len() as u64))
        .sum();
    if resident <= budget_bytes {
        return;
    }
    let mut candidates: Vec<(u64, [u8; 32], u64)> = idx
        .iter()
        .filter_map(|(&cid, e)| {
            if Some(cid) == protected_cid {
                return None;
            }
            e.bytes
                .as_ref()
                .map(|b| (e.last_access_tick, cid, b.len() as u64))
        })
        .collect();
    candidates.sort_unstable_by_key(|c| (c.0, c.1));
    for (_, victim_cid, sz) in candidates {
        if resident <= budget_bytes {
            break;
        }
        if let Some(entry) = idx.get_mut(&victim_cid) {
            entry.bytes = None;
            resident = resident.saturating_sub(sz);
        }
    }
    if resident > budget_bytes
        && let Some(p_cid) = protected_cid
        && let Some(entry) = idx.get_mut(&p_cid)
        && let Some(ref b) = entry.bytes
        && (b.len() as u64) > budget_bytes
    {
        entry.bytes = None;
    }
}

fn generate_ram_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut secret)
        .expect("OS CSPRNG unavailable for in-memory CAS key");
    secret
}
/// Soft storage-capacitance byte budget for raw `mycblob` payloads (`64 MiB` mobile, `512 MiB` desktop/server).
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_BLOB_CAPACITANCE_BYTES: u64 = 64 * 1024 * 1024;
/// Soft storage-capacitance byte budget for raw `mycblob` payloads (`64 MiB` mobile, `512 MiB` desktop/server).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_BLOB_CAPACITANCE_BYTES: u64 = 512 * 1024 * 1024;
/// Inclusive HTTP byte range (`start..=end`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// Inclusive starting byte offset.
    pub start: u64,
    /// Inclusive ending byte offset (`start <= end < total_len`).
    pub end: u64,
}

impl ByteRange {
    /// Exact number of bytes covered (`end - start + 1`).
    #[must_use]
    pub const fn len(&self) -> u64 {
        (self.end - self.start) + 1
    }

    /// Always non-empty when constructed via [`parse_http_byte_range`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Exclusive upper bound (`end + 1`) for `VerifiedBlobStore::read_verified_media_slice`.
    #[must_use]
    pub const fn end_exclusive(&self) -> u64 {
        self.end + 1
    }

    /// Format canonical HTTP `Content-Range` header value (`bytes start-end/total_len`).
    #[must_use]
    pub fn content_range_header(&self, total_len: u64) -> String {
        format!("bytes {}-{}/{total_len}", self.start, self.end)
    }
}

/// Parsed `mycblob://<bao_root_hex>/<asset_path>` URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MycblobUri {
    /// 32-byte BLAKE3 Bao Merkle root.
    pub bao_root: [u8; 32],
    /// Normalized relative asset path (no traversal or control bytes).
    pub asset_path: String,
}

/// HTTP response produced by [`MycblobStreamer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MycblobResponse {
    /// `200 OK` for full object or `206 Partial Content` for valid byte range.
    pub status: StatusCode,
    /// Explicit MIME content type (`X-Content-Type-Options: nosniff` enforced).
    pub content_type: String,
    /// Canonical `Content-Range: bytes start-end/total` when `status == 206`.
    pub content_range: Option<String>,
    /// Verified decrypted payload bytes.
    pub body: Vec<u8>,
}

/// Metadata tracked per verified blob in [`MycblobStreamer`].
#[derive(Clone, Debug)]
pub struct RegisteredBlobMeta {
    /// Asset filename or relative path.
    pub asset_name: String,
    /// Explicit MIME type.
    pub content_type: String,
    /// Per-object 32-byte `XChaCha20-Poly1305` media key `K_media`.
    pub k_media: [u8; 32],
    /// Unencrypted plaintext byte length.
    pub total_plaintext_len: u64,
}

/// Decode a 64-character lowercase/uppercase hex string into `[u8; 32]`.
pub fn parse_bao_root_hex(hex_str: &str) -> Result<[u8; 32], UiError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(UiError::InvalidMycblobUri(format!(
            "expected 64-char hex Bao root, got len {}",
            trimmed.len()
        )));
    }
    let decoded = hex::decode(trimmed)
        .map_err(|e| UiError::InvalidMycblobUri(format!("invalid Bao hex: {e}")))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| UiError::InvalidMycblobUri("Bao root must be 32 bytes".into()))?;
    Ok(arr)
}

/// Validate a relative asset path segment (rejects empty paths, `..`, `\`, and NUL/controls).
pub fn validate_asset_path(raw_path: &str) -> Result<String, UiError> {
    let trimmed = raw_path.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(UiError::InvalidMycblobUri("asset path must be 1..=256 bytes".into()));
    }
    if trimmed.contains('\\') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(UiError::InvalidMycblobUri(
            "asset path contains forbidden control or backslash characters".into(),
        ));
    }
    if trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return Err(UiError::InvalidMycblobUri("asset path traversal segment forbidden".into()));
    }
    Ok(trimmed.to_string())
}

fn parse_root_and_path(rest: &str) -> Result<([u8; 32], String), UiError> {
    let (root_hex, asset_raw) = rest
        .split_once('/')
        .ok_or_else(|| UiError::InvalidMycblobUri("mycblob URI must include `<bao_root_hex>/<asset_path>`".into()))?;
    Ok((parse_bao_root_hex(root_hex)?, validate_asset_path(asset_raw)?))
}

/// Parse `mycblob://<bao_root_hex>/<asset_path>`.
pub fn parse_mycblob_uri(uri: &str) -> Result<MycblobUri, UiError> {
    let rest = uri
        .strip_prefix("mycblob://")
        .ok_or_else(|| UiError::InvalidMycblobUri("URI must begin with `mycblob://`".into()))?;
    let (bao_root, asset_path) = parse_root_and_path(rest)?;
    Ok(MycblobUri { bao_root, asset_path })
}

/// Parse an ASCII decimal `u64` without leading/trailing whitespace or overflow (Kani-friendly).
#[must_use]
pub fn parse_ascii_u64_strict(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let mut acc: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
        i += 1;
    }
    Some(acc)
}

/// Zero-allocation scalar HTTP `Range: bytes=...` parser for bounded formal verification.
#[must_use]
pub fn parse_http_byte_range_scalar(raw: &[u8], total_len: u64) -> Option<ByteRange> {
    if total_len == 0 || raw.len() < 7 {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = raw.len();
    while lo < hi && raw[lo] == b' ' {
        lo += 1;
    }
    while hi > lo && raw[hi - 1] == b' ' {
        hi -= 1;
    }
    let s = &raw[lo..hi];
    if s.len() < 7 || !s[..6].eq_ignore_ascii_case(b"bytes=") {
        return None;
    }
    let spec = &s[6..];
    let mut dash_idx = None;
    let mut i = 0usize;
    while i < spec.len() {
        if spec[i] == b',' {
            return None;
        }
        if spec[i] == b'-' {
            if dash_idx.is_some() {
                return None;
            }
            dash_idx = Some(i);
        }
        i += 1;
    }
    let dash = dash_idx?;
    let (lhs, rhs) = (&spec[..dash], &spec[dash + 1..]);
    if lhs.is_empty() {
        let suffix = parse_ascii_u64_strict(rhs)?;
        if suffix == 0 {
            return None;
        }
        return Some(ByteRange {
            start: total_len.saturating_sub(suffix),
            end: total_len - 1,
        });
    }
    let start = parse_ascii_u64_strict(lhs)?;
    if start >= total_len {
        return None;
    }
    if rhs.is_empty() {
        return Some(ByteRange {
            start,
            end: total_len - 1,
        });
    }
    let req_end = parse_ascii_u64_strict(rhs)?;
    if start > req_end {
        return None;
    }
    let end = req_end.min(total_len - 1);
    Some(ByteRange { start, end })
}

/// Parse an optional HTTP `Range` header against `total_len`.
pub fn parse_http_byte_range(header: Option<&str>, total_len: u64) -> Result<Option<ByteRange>, UiError> {
    let Some(raw) = header else {
        return Ok(None);
    };
    parse_http_byte_range_scalar(raw.as_bytes(), total_len)
        .map(Some)
        .ok_or_else(|| UiError::InvalidByteRange(format!("invalid or unsatisfiable Range `{raw}` for len={total_len}")))
}

/// Infer a safe MIME type from an asset extension (paired with `X-Content-Type-Options: nosniff`).
#[must_use]
pub fn infer_safe_mime_for_path(asset_path: &str) -> &'static str {
    const MIME_TABLE: &[(&str, &str)] = &[
        (".flac", "audio/flac"),
        (".ogg", "audio/ogg"),
        (".opus", "audio/ogg"),
        (".wav", "audio/wav"),
        (".mp3", "audio/mpeg"),
        (".m4a", "audio/mp4"),
        (".webp", "image/webp"),
        (".jpg", "image/jpeg"),
        (".jpeg", "image/jpeg"),
        (".png", "image/png"),
        (".gif", "image/gif"),
        (".heic", "image/heic"),
        (".heif", "image/heic"),
        (".avif", "image/avif"),
        (".bmp", "image/bmp"),
        (".svg", "image/svg+xml"),
        (".mp4", "video/mp4"),
        (".m4v", "video/mp4"),
        (".mov", "video/quicktime"),
        (".webm", "video/webm"),
        (".mkv", "video/x-matroska"),
        (".3gp", "video/3gpp"),
        (".avi", "video/x-msvideo"),
        (".pdf", "application/pdf"),
        (".txt", "text/plain"),
        (".log", "text/plain"),
        (".md", "text/plain"),
        (".zip", "application/zip"),
        (".json", "application/json"),
    ];
    let b = asset_path.as_bytes();
    MIME_TABLE
        .iter()
        .find(|(ext, _)| b.len() >= ext.len() && b[b.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes()))
        .map_or("application/octet-stream", |(_, mime)| *mime)
}
type OsmoticSlotMap = Arc<RwLock<BTreeMap<[u8; 32], (bool, u64, u64, u64)>>>;
type CasIndexMap = Arc<RwLock<BTreeMap<[u8; 32], CachedCasEntry>>>;
/// Thread-safe Bao-verified range media streamer backed by [`mycelium_data::VerifiedBlobStore`]
/// and optional persistent encrypted on-disk CAS (`<cas_dir>/<masked_hex>.mycenc`).
#[derive(Clone, Debug)]
pub struct MycblobStreamer {
    store: Arc<Mutex<VerifiedBlobStore>>,
    metadata: Arc<RwLock<BTreeMap<[u8; 32], RegisteredBlobMeta>>>,
    osmotic_slots: OsmoticSlotMap,
    osmotic_epoch: Arc<AtomicU64>,
    capacitance_budget: Arc<AtomicU64>,
    ram_secret: Arc<Zeroizing<[u8; 32]>>,
    persistent_cas: Arc<RwLock<Option<PersistentCasConfig>>>,
    cas_index: CasIndexMap,
    cas_access_clock: Arc<AtomicU64>,
    cas_ram_budget_bytes: Arc<AtomicU64>,
    purged_bao_roots: Arc<RwLock<BTreeSet<[u8; 32]>>>,
}
impl MycblobStreamer {
    fn from_parts(store: Arc<Mutex<VerifiedBlobStore>>, budget_bytes: u64) -> Self {
        Self {
            store,
            metadata: Arc::new(RwLock::new(BTreeMap::new())),
            osmotic_slots: Arc::new(RwLock::new(BTreeMap::new())),
            osmotic_epoch: Arc::new(AtomicU64::new(0)),
            capacitance_budget: Arc::new(AtomicU64::new(budget_bytes)),
            ram_secret: Arc::new(Zeroizing::new(generate_ram_secret())),
            persistent_cas: Arc::new(RwLock::new(None)),
            cas_index: Arc::new(RwLock::new(BTreeMap::new())),
            cas_access_clock: Arc::new(AtomicU64::new(0)),
            cas_ram_budget_bytes: Arc::new(AtomicU64::new(MAX_CAS_RAM_CACHE_BYTES)),
            purged_bao_roots: Arc::new(RwLock::new(BTreeSet::new())),
        }
    }
    /// Construct a new [`MycblobStreamer`] wrapping `store` with [`DEFAULT_BLOB_CAPACITANCE_BYTES`].
    #[must_use]
    pub fn new(store: Arc<Mutex<VerifiedBlobStore>>) -> Self {
        if let Ok(mut guard) = store.lock() && guard.is_empty() && guard.equilibrium_bytes() != DEFAULT_BLOB_CAPACITANCE_BYTES {
            *guard = VerifiedBlobStore::with_equilibrium_bytes(DEFAULT_BLOB_CAPACITANCE_BYTES);
        }
        Self::from_parts(store, DEFAULT_BLOB_CAPACITANCE_BYTES)
    }
    /// Construct a [`MycblobStreamer`] with an explicit soft storage-capacitance budget in bytes.
    #[must_use]
    pub fn with_capacitance_budget(budget_bytes: u64) -> Self {
        Self::from_parts(Arc::new(Mutex::new(VerifiedBlobStore::with_equilibrium_bytes(budget_bytes))), budget_bytes)
    }
    /// Construct a [`MycblobStreamer`] backed by persistent encrypted on-disk CAS at `cas_dir`.
    pub fn with_persistent_cas(
        budget_bytes: u64,
        cas_dir: PathBuf,
        vault_key: [u8; 32],
    ) -> Result<Self, UiError> {
        let streamer = Self::with_capacitance_budget(budget_bytes);
        streamer.configure_persistent_cas(cas_dir, vault_key)?;
        Ok(streamer)
    }
    /// Construct a [`MycblobStreamer`] sharing `shared`'s in-memory `VerifiedBlobStore` and
    /// metadata while attaching an isolated persistent encrypted on-disk CAS at `cas_dir`.
    pub fn with_shared_store_and_persistent_cas(
        shared: &Self,
        cas_dir: PathBuf,
        vault_key: [u8; 32],
    ) -> Result<Self, UiError> {
        let cfg = PersistentCasConfig::new(cas_dir, vault_key)?;
        Ok(Self {
            store: Arc::clone(&shared.store),
            metadata: Arc::clone(&shared.metadata),
            osmotic_slots: Arc::clone(&shared.osmotic_slots),
            osmotic_epoch: Arc::clone(&shared.osmotic_epoch),
            capacitance_budget: Arc::clone(&shared.capacitance_budget),
            ram_secret: Arc::clone(&shared.ram_secret),
            persistent_cas: Arc::new(RwLock::new(Some(cfg))),
            cas_index: Arc::new(RwLock::new(BTreeMap::new())),
            cas_access_clock: Arc::new(AtomicU64::new(0)),
            cas_ram_budget_bytes: Arc::new(AtomicU64::new(MAX_CAS_RAM_CACHE_BYTES)),
            purged_bao_roots: Arc::clone(&shared.purged_bao_roots),
        })
    }
    /// Override the `cas_index` in-RAM plaintext cache budget (`MAX_CAS_RAM_CACHE_BYTES` by default).
    pub fn set_cas_ram_cache_budget(&self, budget_bytes: u64) {
        self.cas_ram_budget_bytes
            .store(budget_bytes, Ordering::Relaxed);
        if let Ok(mut idx) = self.cas_index.write() {
            evict_cas_ram_lru_locked(&mut idx, budget_bytes, None);
        }
    }
    /// Total unencrypted plaintext bytes currently resident in `cas_index` RAM cache.
    #[must_use]
    pub fn cas_resident_ram_bytes(&self) -> u64 {
        self.cas_index.read().map_or(0, |idx| {
            idx.values()
                .filter_map(|e| e.bytes.as_ref().map(|b| b.len() as u64))
                .sum()
        })
    }
    /// Configure or reconfigure persistent encrypted on-disk CAS backing at `cas_dir`.
    pub fn configure_persistent_cas(
        &self,
        cas_dir: PathBuf,
        vault_key: [u8; 32],
    ) -> Result<(), UiError> {
        let cfg = PersistentCasConfig::new(cas_dir, vault_key)?;
        let mut guard = self
            .persistent_cas
            .write()
            .map_err(|_| UiError::BaoVerificationFailed("persistent CAS lock poisoned".into()))?;
        *guard = Some(cfg);
        Ok(())
    }
    fn derive_cas_media_key(&self, cid: &[u8; 32]) -> [u8; 32] {
        if let Ok(guard) = self.persistent_cas.read() {
            if let Some(ref cfg) = *guard {
                return *blake3::keyed_hash(&cfg.vault_key, cid).as_bytes();
            }
        }
        *blake3::keyed_hash(&self.ram_secret, cid).as_bytes()
    }
    /// Store `(mime, plaintext)` in content-addressed encrypted CAS (deduplicated across RAM and disk).
    ///
    /// Returns `(cid, bao_root)` deterministically so identical `(mime, plaintext)` maps to
    /// the exact same `(cid, bao_root)` without duplicate RAM or disk writes.
    pub fn put_cas_blob(
        &self,
        mime: &str,
        plaintext: &[u8],
    ) -> Result<([u8; 32], [u8; 32]), UiError> {
        let cid = compute_cas_cid(mime, plaintext);
        if let Ok(mut idx) = self.cas_index.write()
            && let Some(entry) = idx.get_mut(&cid)
            && self.has_raw_payload(&entry.bao_root)
        {
            entry.last_access_tick = self.cas_access_clock.fetch_add(1, Ordering::Relaxed) + 1;
            let bao_root = entry.bao_root;
            if entry.bytes.is_none() {
                entry.bytes = Some(Arc::from(plaintext));
                let budget = self.cas_ram_budget_bytes.load(Ordering::Relaxed);
                evict_cas_ram_lru_locked(&mut idx, budget, Some(cid));
            }
            return Ok((cid, bao_root));
        }
        let k_media = self.derive_cas_media_key(&cid);
        let asset_name = cas_asset_filename(&cid, mime);
        let bao_root = self.put_asset(&asset_name, mime, k_media, plaintext)?;

        if let Ok(cfg_guard) = self.persistent_cas.read() {
            if let Some(ref cfg) = *cfg_guard {
                let disk_path = cfg.disk_path(&cid);
                if !disk_path.exists() {
                    let payload = PersistedCasBlobPayload {
                        mime: mime.to_string(),
                        bao_root,
                        plaintext: plaintext.to_vec(),
                    };
                    let mut cbor = Zeroizing::new(Vec::with_capacity(plaintext.len() + 128));
                    ciborium::into_writer(&payload, &mut *cbor).map_err(|e| {
                        UiError::InvalidIpcRequest(format!("encode persistent CAS CBOR: {e}"))
                    })?;
                    let logical_len = u32::try_from(cbor.len()).map_err(|_| {
                        UiError::InvalidIpcRequest("persistent CAS payload exceeds u32".into())
                    })?;
                    let raw_len = 4u64.saturating_add(u64::from(logical_len));
                    let tier_len =
                        mycelium_vault::next_dyadic_tier(raw_len.max(PERSISTENT_CAS_MIN_TIER_BYTES));
                    let padded_len = usize::try_from(tier_len).map_err(|_| {
                        UiError::InvalidIpcRequest("persistent CAS dyadic tier overflow".into())
                    })?;
                    let mut padded_pt = Zeroizing::new(vec![0u8; padded_len]);
                    padded_pt[0..4].copy_from_slice(&logical_len.to_le_bytes());
                    padded_pt[4..4 + cbor.len()].copy_from_slice(&cbor);

                    let mut nonce = [0u8; 24];
                    SysRng
                        .try_fill_bytes(&mut nonce)
                        .map_err(|e| UiError::LiveMesh(format!("CAS CSPRNG: {e}")))?;
                    let aad = build_persistent_cas_aad(&cid);
                    let ct = xchacha20_poly1305_encrypt(
                        &cfg.file_aead_key,
                        &nonce,
                        &aad,
                        &padded_pt,
                    )?;
                    let mut out = Vec::with_capacity(4 + 24 + ct.len());
                    out.extend_from_slice(&PERSISTENT_CAS_MAGIC);
                    out.extend_from_slice(&nonce);
                    out.extend_from_slice(&ct);
                    mycelium_vault::write_atomic_with_dir_sync(&disk_path, &out)?;
                }
            }
        }

        if let Ok(mut idx) = self.cas_index.write() {
            let tick = self.cas_access_clock.fetch_add(1, Ordering::Relaxed) + 1;
            let budget = self.cas_ram_budget_bytes.load(Ordering::Relaxed);
            idx.insert(
                cid,
                CachedCasEntry {
                    mime: mime.to_string(),
                    bytes: Some(Arc::from(plaintext)),
                    byte_len: plaintext.len() as u64,
                    bao_root,
                    last_access_tick: tick,
                },
            );
            evict_cas_ram_lru_locked(&mut idx, budget, Some(cid));
        }
        Ok((cid, bao_root))
    }
    /// Fetch and verify a CAS blob by its 32-byte `cid`, loading from `VerifiedBlobStore` or
    /// persistent encrypted disk CAS on `cas_index` LRU cache miss and re-hydrating
    /// `VerifiedBlobStore` on cold restart so `/mycblob/{bao_root}/...` range streaming works immediately.
    pub fn get_cas_blob(&self, cid: &[u8; 32]) -> Result<Option<CasBlobFetch>, UiError> {
        let cached = self.cas_index.write().ok().and_then(|mut idx| {
            let entry = idx.get_mut(cid)?;
            entry.last_access_tick = self.cas_access_clock.fetch_add(1, Ordering::Relaxed) + 1;
            Some(entry.clone())
        });
        if let Some(entry) = cached {
            if let Some(bytes) = entry.bytes {
                if !self.has_raw_payload(&entry.bao_root) {
                    let k_media = self.derive_cas_media_key(cid);
                    let asset_name = cas_asset_filename(cid, &entry.mime);
                    let _ = self.put_asset(&asset_name, &entry.mime, k_media, &bytes)?;
                }
                return Ok(Some((entry.mime, bytes, entry.bao_root)));
            }
            // LRU-evicted RAM entry: try decrypting directly from `VerifiedBlobStore` before hitting disk!
            if self.has_raw_payload(&entry.bao_root) {
                let asset_name = cas_asset_filename(cid, &entry.mime);
                if let Ok(resp) = self.serve_range(&entry.bao_root, &asset_name, None)
                    && compute_cas_cid(&entry.mime, &resp.body) == *cid
                {
                    let arc_bytes: Arc<[u8]> = Arc::from(resp.body);
                    if let Ok(mut idx) = self.cas_index.write() {
                        let tick = self.cas_access_clock.fetch_add(1, Ordering::Relaxed) + 1;
                        let budget = self.cas_ram_budget_bytes.load(Ordering::Relaxed);
                        if let Some(slot) = idx.get_mut(cid) {
                            slot.bytes = Some(Arc::clone(&arc_bytes));
                            slot.byte_len = arc_bytes.len() as u64;
                            slot.last_access_tick = tick;
                        }
                        evict_cas_ram_lru_locked(&mut idx, budget, Some(*cid));
                    }
                    return Ok(Some((entry.mime, arc_bytes, entry.bao_root)));
                }
            }
        }

        let loaded = {
            let cfg_guard = self
                .persistent_cas
                .read()
                .map_err(|_| UiError::BaoVerificationFailed("persistent CAS lock poisoned".into()))?;
            let Some(ref cfg) = *cfg_guard else {
                return Ok(None);
            };
            let disk_path = cfg.disk_path(cid);
            if !disk_path.exists() {
                return Ok(None);
            }
            let raw = std::fs::read(&disk_path)?;
            if raw.len() < 4 + 24 + 16 || raw[0..4] != PERSISTENT_CAS_MAGIC {
                return Err(UiError::BaoVerificationFailed(
                    "invalid persistent CAS MYCB header".into(),
                ));
            }
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&raw[4..28]);
            let aad = build_persistent_cas_aad(cid);
            let pt = Zeroizing::new(
                xchacha20_poly1305_decrypt(&cfg.file_aead_key, &nonce, &aad, &raw[28..]).map_err(
                    |_| UiError::BaoVerificationFailed("persistent CAS AEAD verification failed".into()),
                )?,
            );
            if pt.len() < 4 {
                return Err(UiError::BaoVerificationFailed(
                    "persistent CAS plaintext truncated".into(),
                ));
            }
            let logical_len = u32::from_le_bytes(pt[0..4].try_into().unwrap()) as usize;
            if 4usize.saturating_add(logical_len) > pt.len() {
                return Err(UiError::BaoVerificationFailed(
                    "persistent CAS logical length exceeds padded tier".into(),
                ));
            }
            let decoded: PersistedCasBlobPayload =
                ciborium::from_reader(&pt[4..4 + logical_len]).map_err(|e| {
                    UiError::BaoVerificationFailed(format!("persistent CAS CBOR decode: {e}"))
                })?;
            if compute_cas_cid(&decoded.mime, &decoded.plaintext) != *cid {
                return Err(UiError::BaoVerificationFailed(
                    "persistent CAS CID integrity mismatch".into(),
                ));
            }
            decoded
        };

        if self.purged_bao_roots.read().is_ok_and(|p| p.contains(&loaded.bao_root)) {
            self.zeroize_and_remove_disk_cas_cid(cid);
            return Ok(None);
        }

        let k_media = self.derive_cas_media_key(cid);
        let asset_name = cas_asset_filename(cid, &loaded.mime);
        let re_bao_root = self.put_asset(&asset_name, &loaded.mime, k_media, &loaded.plaintext)?;
        if re_bao_root != loaded.bao_root {
            return Err(UiError::BaoVerificationFailed(
                "persistent CAS Bao root mismatch on re-hydration".into(),
            ));
        }
        let arc_bytes: Arc<[u8]> = Arc::from(loaded.plaintext);
        if let Ok(mut idx) = self.cas_index.write() {
            let tick = self.cas_access_clock.fetch_add(1, Ordering::Relaxed) + 1;
            let budget = self.cas_ram_budget_bytes.load(Ordering::Relaxed);
            idx.insert(
                *cid,
                CachedCasEntry {
                    mime: loaded.mime.clone(),
                    bytes: Some(Arc::clone(&arc_bytes)),
                    byte_len: arc_bytes.len() as u64,
                    bao_root: loaded.bao_root,
                    last_access_tick: tick,
                },
            );
            evict_cas_ram_lru_locked(&mut idx, budget, Some(*cid));
        }
        Ok(Some((loaded.mime, arc_bytes, loaded.bao_root)))
    }
    /// Return `true` iff the CAS blob for `cid` exists in RAM cache, `VerifiedBlobStore`, or persistent encrypted disk CAS.
    #[must_use]
    pub fn has_cas_blob(&self, cid: &[u8; 32]) -> bool {
        if let Ok(idx) = self.cas_index.read()
            && let Some(entry) = idx.get(cid)
            && (entry.bytes.is_some() || self.has_raw_payload(&entry.bao_root))
        {
            return true;
        }
        if let Ok(cfg_guard) = self.persistent_cas.read() {
            if let Some(ref cfg) = *cfg_guard {
                return cfg.disk_path(cid).exists();
            }
        }
        false
    }
    /// Delete a CAS blob from RAM cache, `VerifiedBlobStore`, and persistent encrypted disk CAS.
    pub fn delete_cas_blob(&self, cid: &[u8; 32]) -> Result<(), UiError> {
        let removed_entry = self
            .cas_index
            .write()
            .ok()
            .and_then(|mut idx| idx.remove(cid));
        if let Some(entry) = removed_entry {
            let _ = self.remove_asset(&entry.bao_root);
        }
        if let Ok(cfg_guard) = self.persistent_cas.read() {
            if let Some(ref cfg) = *cfg_guard {
                let disk_path = cfg.disk_path(cid);
                match std::fs::remove_file(&disk_path) {
                    Ok(()) => {
                        let _ = mycelium_vault::sync_parent_dir(&disk_path);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }
    fn zeroize_and_remove_disk_cas_cid(&self, cid: &[u8; 32]) {
        let Ok(cfg_guard) = self.persistent_cas.read() else { return; };
        let Some(ref cfg) = *cfg_guard else { return; };
        let disk_path = cfg.disk_path(cid);
        mycelium_vault::zeroize_and_remove_file(&disk_path);
    }
    /// Quietly purges and zeroizes all in-memory and persistent on-disk CAS blobs matching
    /// `roots`, overwriting on-disk `.mycenc` files with zeros before `remove_file` and
    /// blocking re-admission/re-hydration (`0` errors or notifications on absent roots).
    pub fn silent_purge_bao_roots(&self, roots: &[[u8; 32]]) -> usize {
        let target_set: BTreeSet<[u8; 32]> =
            roots.iter().copied().filter(|r| *r != [0u8; 32]).collect();
        if target_set.is_empty() {
            return 0;
        }
        let target_vec: Vec<[u8; 32]> = target_set.iter().copied().collect();
        if let Ok(mut purged) = self.purged_bao_roots.write() {
            purged.extend(target_set.iter().copied());
        }
        let mut evicted_roots = BTreeSet::new();
        let store_removed = self
            .store
            .lock()
            .map_or(0, |mut guard| guard.silent_purge_bao_roots(&target_vec));
        let matching_cids: Vec<([u8; 32], [u8; 32])> = self
            .cas_index
            .write()
            .map(|mut idx| {
                let hits: Vec<([u8; 32], [u8; 32])> = idx
                    .iter()
                    .filter(|(_, entry)| target_set.contains(&entry.bao_root))
                    .map(|(&cid, entry)| (cid, entry.bao_root))
                    .collect();
                for &(cid, _) in &hits {
                    idx.remove(&cid);
                }
                hits
            })
            .unwrap_or_default();
        for (cid, broot) in matching_cids {
            evicted_roots.insert(broot);
            self.zeroize_and_remove_disk_cas_cid(&cid);
        }
        if let Ok(mut meta_guard) = self.metadata.write() {
            for &root in &target_vec {
                if let Some(mut removed_meta) = meta_guard.remove(&root) {
                    removed_meta.k_media.zeroize();
                    evicted_roots.insert(root);
                }
            }
        }
        if let Ok(mut slots) = self.osmotic_slots.write() {
            for &root in &target_vec {
                if slots.remove(&root).is_some() {
                    evicted_roots.insert(root);
                }
            }
        }
        evicted_roots.len().max(store_removed)
    }
    /// Update the soft storage-capacitance budget (reconfiguring the underlying store when empty).
    pub fn set_capacitance_budget(&self, budget_bytes: u64) {
        self.capacitance_budget.store(budget_bytes, Ordering::Relaxed);
        if let Ok(mut guard) = self.store.lock() && guard.is_empty() {
            *guard = VerifiedBlobStore::with_equilibrium_bytes(budget_bytes);
        }
    }
    /// Return the configured storage-capacitance byte budget.
    #[must_use]
    pub fn capacitance_budget(&self) -> u64 {
        self.capacitance_budget.load(Ordering::Relaxed)
    }
    /// Return current raw ciphertext bytes resident in the underlying [`VerifiedBlobStore`].
    #[must_use]
    pub fn stored_raw_bytes(&self) -> u64 {
        self.store.lock().map_or(0, |g| g.total_stored_bytes())
    }
    /// Return `true` iff raw encrypted bytes for `bao_root` are currently resident in memory.
    #[must_use]
    pub fn has_raw_payload(&self, bao_root: &[u8; 32]) -> bool {
        self.store.lock().is_ok_and(|g| g.contains(bao_root))
    }
    /// Borrow the underlying [`VerifiedBlobStore`] mutex handle.
    #[must_use]
    pub fn blob_store(&self) -> &Arc<Mutex<VerifiedBlobStore>> {
        &self.store
    }

    /// Encrypt and store `plaintext` as 16 KiB `XChaCha20-Bao` chunk groups.
    pub fn put_asset(
        &self,
        asset_name: impl Into<String>,
        content_type: impl Into<String>,
        k_media: [u8; 32],
        plaintext: &[u8],
    ) -> Result<[u8; 32], UiError> {
        self.put_asset_with_potential(asset_name, content_type, k_media, plaintext, GIBBS_Q16_ONE as u32, false)
    }
    /// Encrypt and store `plaintext` with Langmuir-Gibbs osmotic custody potential so friend-anchored
    /// recovery blobs (`has_recovery_anchor == true`) are protected over cold untrusted spam.
    pub fn put_asset_with_potential(
        &self,
        asset_name: impl Into<String>,
        content_type: impl Into<String>,
        k_media: [u8; 32],
        plaintext: &[u8],
        author_trust_q16: u32,
        has_recovery_anchor: bool,
    ) -> Result<[u8; 32], UiError> {
        let asset_name = validate_asset_path(&asset_name.into())?;
        let content_type = content_type.into();
        let total_plaintext_len = plaintext.len() as u64;
        let now_epoch = self.osmotic_epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let trust_clamped = (author_trust_q16 as u64).min(GIBBS_Q16_ONE);
        let est_ct_bytes = total_plaintext_len.saturating_add(16);
        let budget = self.capacitance_budget();
        let incoming_energy = gibbs_binding_energy_exec(&OsmoticSlotObject {
            object_id: u64::from_le_bytes(k_media[..8].try_into().unwrap()),
            has_recovery_counterpart: has_recovery_anchor,
            trust_q16: trust_clamped,
            age_epochs: 0,
        });
        let mut evicted_roots = Vec::new();
        let outcome = {
            let mut guard = self.store.lock().map_err(|_| UiError::BaoVerificationFailed("blob store lock poisoned".into()))?;
            if guard.total_stored_bytes().saturating_add(est_ct_bytes) > budget
                && let Ok(slots) = self.osmotic_slots.read()
            {
                let mut victims: Vec<(i64, [u8; 32], u64)> = slots
                    .iter()
                    .filter_map(|(root, &(anchor, trust, admitted_ep, stored_sz))| {
                        if !guard.contains(root) { return None; }
                        let energy = gibbs_binding_energy_exec(&OsmoticSlotObject {
                            object_id: u64::from_le_bytes(root[..8].try_into().unwrap()),
                            has_recovery_counterpart: anchor,
                            trust_q16: trust.min(GIBBS_Q16_ONE),
                            age_epochs: now_epoch.saturating_sub(admitted_ep).min(100_000_000),
                        });
                        (energy < incoming_energy).then_some((energy, *root, stored_sz))
                    })
                    .collect();
                victims.sort_unstable_by_key(|v| (v.0, v.1));
                let mut proj = guard.total_stored_bytes();
                for (_, vroot, vsz) in victims {
                    if proj.saturating_add(est_ct_bytes) <= budget { break; }
                    if guard.remove_media(&vroot) {
                        proj = proj.saturating_sub(vsz);
                        evicted_roots.push(vroot);
                    }
                }
            }
            guard.put_media_with_potential_outcome(
                &k_media,
                plaintext,
                author_trust_q16,
                has_recovery_anchor,
            )?
        };
        if !evicted_roots.is_empty()
            && let Ok(mut slots) = self.osmotic_slots.write()
        {
            for r in evicted_roots {
                slots.remove(&r);
            }
        }
        if !outcome.is_stored() {
            return Err(UiError::BaoVerificationFailed(
                "blob dropped over storage capacitance budget".into(),
            ));
        }
        let (bao_root, ct_len_usize) = outcome.into_parts();
        let ct_len = ct_len_usize as u64;
        if self.purged_bao_roots.read().is_ok_and(|p| p.contains(&bao_root)) {
            if let Ok(mut guard) = self.store.lock() {
                let _ = guard.remove_media(&bao_root);
            }
            return Err(UiError::BaoVerificationFailed(
                "indicted Bao root is permanently purged from CAS".into(),
            ));
        }
        let meta = RegisteredBlobMeta { asset_name, content_type, k_media, total_plaintext_len };
        let mut meta_guard = self.metadata.write().map_err(|_| UiError::BaoVerificationFailed("blob metadata lock poisoned".into()))?;
        meta_guard.insert(bao_root, meta);
        if let Ok(mut slots) = self.osmotic_slots.write() {
            slots.insert(bao_root, (has_recovery_anchor, trust_clamped, now_epoch, ct_len));
        }
        Ok(bao_root)
    }
    /// Look up registered metadata for `bao_root`.
    pub fn get_meta(&self, bao_root: &[u8; 32]) -> Result<RegisteredBlobMeta, UiError> {
        let guard = self.metadata.read().map_err(|_| UiError::BaoVerificationFailed("blob metadata lock poisoned".into()))?;
        guard.get(bao_root).cloned().ok_or_else(|| UiError::BlobNotFound(hex::encode(bao_root)))
    }
    /// Look up and decrypt a registered asset directly by its 32-byte `bao_root` (fallback for
    /// `media_upload_scrub` uploads that registered via `put_asset`/`put_blob` by `bao_root`).
    pub fn get_asset_by_bao_root(&self, bao_root: &[u8; 32]) -> Result<Option<CasBlobFetch>, UiError> {
        let Ok(meta) = self.get_meta(bao_root) else {
            return Ok(None);
        };
        if !self.has_raw_payload(bao_root) {
            return Ok(None);
        }
        let asset_name = if meta.asset_name.trim().is_empty() {
            "asset.bin"
        } else {
            meta.asset_name.as_str()
        };
        let resp = self.serve_range(bao_root, asset_name, None)?;
        Ok(Some((resp.content_type, Arc::from(resp.body), *bao_root)))
    }
    /// Resolve a `/mycblob/<bao_root_hex>/<asset_path>` or `mycblob://<bao_root_hex>/<asset_path>` URI
    /// into verified `(bytes, content_type, asset_name)`.
    #[must_use]
    pub fn get_asset_by_uri_or_path(&self, uri: &str) -> Option<(Vec<u8>, String, String)> {
        let trimmed = uri.trim();
        let rest = trimmed.strip_prefix("/mycblob/").or_else(|| trimmed.strip_prefix("mycblob://"))?;
        let (bao_root, clean_path) = parse_root_and_path(rest).ok()?;
        let meta = self.get_meta(&bao_root).ok()?;
        let resp = self.serve_range(&bao_root, &clean_path, None).ok()?;
        let asset_name = if meta.asset_name.trim().is_empty() { clean_path } else { meta.asset_name };
        Some((resp.body, resp.content_type, asset_name))
    }
    /// Remove raw encrypted blob and metadata for `bao_root` if present.
    pub fn remove_asset(&self, bao_root: &[u8; 32]) -> bool {
        let removed_store = self.store.lock().is_ok_and(|mut guard| guard.remove_media(bao_root));
        let removed_meta = self.metadata.write().is_ok_and(|mut guard| guard.remove(bao_root).is_some());
        if let Ok(mut slots) = self.osmotic_slots.write() {
            slots.remove(bao_root);
        }
        removed_store || removed_meta
    }

    /// Corrupt a ciphertext byte in `VerifiedBlobStore` for adversarial Bao verification testing.
    pub fn inject_corruption_for_test(&self, bao_root: &[u8; 32], byte_offset: usize) -> bool {
        self.store
            .lock()
            .is_ok_and(|mut guard| guard.inject_corruption_for_test(bao_root, byte_offset))
    }

    /// Resolve a `mycblob://<bao_root_hex>/<asset_path>` URI and optional HTTP `Range` header.
    pub fn serve_uri(&self, uri: &str, range_header: Option<&str>) -> Result<MycblobResponse, UiError> {
        let parsed = parse_mycblob_uri(uri)?;
        self.serve_range(&parsed.bao_root, &parsed.asset_path, range_header)
    }

    /// Serve a verified `200 OK` or `206 Partial Content` slice for `(bao_root, asset_path)`.
    pub fn serve_range(
        &self,
        bao_root: &[u8; 32],
        asset_path: &str,
        range_header: Option<&str>,
    ) -> Result<MycblobResponse, UiError> {
        let clean_path = validate_asset_path(asset_path)?;
        let meta = self.get_meta(bao_root)?;
        let content_type = if meta.content_type.is_empty() {
            infer_safe_mime_for_path(&clean_path).to_string()
        } else {
            meta.content_type.clone()
        };
        let parsed_range = parse_http_byte_range(range_header, meta.total_plaintext_len)?;
        if meta.total_plaintext_len == 0 {
            return Ok(MycblobResponse {
                status: StatusCode::OK,
                content_type,
                content_range: None,
                body: Vec::new(),
            });
        }
        let (pt_start, pt_end_excl, status, content_range) = match parsed_range {
            Some(r) => (
                r.start,
                r.end_exclusive(),
                StatusCode::PARTIAL_CONTENT,
                Some(r.content_range_header(meta.total_plaintext_len)),
            ),
            None => (0, meta.total_plaintext_len, StatusCode::OK, None),
        };
        let body = {
            let guard = self
                .store
                .lock()
                .map_err(|_| UiError::BaoVerificationFailed("blob store lock poisoned".into()))?;
            guard
                .read_verified_media_slice(bao_root, &meta.k_media, meta.total_plaintext_len, pt_start, pt_end_excl)
                .map_err(|e| UiError::BaoVerificationFailed(e.to_string()))?
        };
        Ok(MycblobResponse {
            status,
            content_type,
            content_range,
            body,
        })
    }
    /// Store `(mime, plaintext)` into CAS after verifying `compute_cas_cid(mime, plaintext) == expected_cid`.
    pub fn put_verified_cas_blob(
        &self,
        mime: &str,
        expected_cid: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<[u8; 32], UiError> {
        let actual_cid = compute_cas_cid(mime, plaintext);
        if !bool::from(actual_cid.ct_eq(expected_cid)) {
            return Err(UiError::BaoVerificationFailed(
                "CAS CID integrity check failed before persistence".into(),
            ));
        }
        let (_, bao_root) = self.put_cas_blob(mime, plaintext)?;
        Ok(bao_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verified_kernels::{GIBBS_FRIEND_MIN_TRUST_Q16, GIBBS_SPAM_MAX_TRUST_Q16};

    #[test]
    fn parse_bao_root_hex_accepts_upper_lower_trimmed_and_rejects_invalid() {
        let raw = [0xA5u8; 32];
        let lower = hex::encode(raw);
        let upper = lower.to_ascii_uppercase();
        assert_eq!(parse_bao_root_hex(&lower).unwrap(), raw);
        assert_eq!(parse_bao_root_hex(&upper).unwrap(), raw);
        assert_eq!(parse_bao_root_hex(&format!("  {lower}\n\t ")).unwrap(), raw);

        let mixed = format!("{}AbCd", &lower[..60]);
        let mut expected_mixed = raw;
        expected_mixed[30] = 0xAB;
        expected_mixed[31] = 0xCD;
        assert_eq!(parse_bao_root_hex(&mixed).unwrap(), expected_mixed);

        assert!(parse_bao_root_hex("").is_err());
        assert!(parse_bao_root_hex(&lower[..63]).is_err());
        assert!(parse_bao_root_hex(&format!("{lower}00")).is_err());
        assert!(parse_bao_root_hex(&format!("{}zz", &lower[..62])).is_err());
        assert!(parse_bao_root_hex(&format!("{} {}", &lower[..32], &lower[33..])).is_err());
    }

    #[test]
    fn validate_asset_path_enforces_traversal_control_and_length_bounds() {
        assert_eq!(validate_asset_path("avatar.webp").unwrap(), "avatar.webp");
        assert_eq!(validate_asset_path("/nested/dir/clip.mp4").unwrap(), "nested/dir/clip.mp4");
        assert_eq!(validate_asset_path("///a/b/c.bin").unwrap(), "a/b/c.bin");

        let exact_256 = "a".repeat(256);
        assert_eq!(validate_asset_path(&exact_256).unwrap(), exact_256);
        let over_256 = "a".repeat(257);
        assert!(validate_asset_path(&over_256).is_err());

        for bad in [
            "",
            "/",
            "///",
            ".",
            "..",
            "./file.png",
            "../secret",
            "a/../b",
            "a/./b",
            "a/",
            "a//b",
            "dir\\file.png",
            "bad\0name.png",
            "bad\nname.png",
            "bad\rname.png",
            "bad\x1fname.png",
            "bad\x7fname.png",
        ] {
            assert!(validate_asset_path(bad).is_err(), "expected rejection for `{bad:?}`");
        }
    }

    #[test]
    fn parse_mycblob_uri_valid_and_malformed_cases() {
        let root = [0x3Cu8; 32];
        let hex_root = hex::encode(root);
        let parsed = parse_mycblob_uri(&format!("mycblob://{hex_root}/media/photo.png")).unwrap();
        assert_eq!(parsed.bao_root, root);
        assert_eq!(parsed.asset_path, "media/photo.png");

        let parsed_upper = parse_mycblob_uri(&format!("mycblob://{}/clip.webm", hex_root.to_ascii_uppercase())).unwrap();
        assert_eq!(parsed_upper.bao_root, root);
        assert_eq!(parsed_upper.asset_path, "clip.webm");

        for bad in [
            "",
            &format!("/mycblob/{hex_root}/media/photo.png"),
            &format!("http://{hex_root}/media/photo.png"),
            &format!("mycblob://{hex_root}"),
            &format!("mycblob://{hex_root}/"),
            &format!("mycblob://{}/photo.png", &hex_root[..62]),
            &format!("mycblob://{hex_root}/../escape.png"),
            &format!("mycblob://{hex_root}/bad\\path.png"),
        ] {
            assert!(parse_mycblob_uri(bad).is_err(), "expected URI error for `{bad}`");
        }
    }

    #[test]
    fn parse_ascii_u64_strict_boundary_and_overflow_checks() {
        assert_eq!(parse_ascii_u64_strict(b"0"), Some(0));
        assert_eq!(parse_ascii_u64_strict(b"1"), Some(1));
        assert_eq!(parse_ascii_u64_strict(b"00042"), Some(42));
        assert_eq!(parse_ascii_u64_strict(u64::MAX.to_string().as_bytes()), Some(u64::MAX));

        for bad in [
            &b""[..],
            b"18446744073709551616",
            b"99999999999999999999",
            b"000000000000000000001",
            b" 12",
            b"12 ",
            b"+12",
            b"-12",
            b"12a",
        ] {
            assert_eq!(parse_ascii_u64_strict(bad), None, "expected None for {:?}", bad);
        }
    }

    #[test]
    fn parse_http_byte_range_and_scalar_cover_all_rfc_and_error_paths() {
        assert_eq!(parse_http_byte_range(None, 100).unwrap(), None);
        assert_eq!(parse_http_byte_range(None, 0).unwrap(), None);

        // Exact inclusive ranges.
        let r0 = parse_http_byte_range(Some("bytes=0-0"), 100).unwrap().unwrap();
        assert_eq!((r0.start, r0.end, r0.len(), r0.end_exclusive(), r0.is_empty()), (0, 0, 1, 1, false));
        assert_eq!(r0.content_range_header(100), "bytes 0-0/100");

        let r_mid = parse_http_byte_range(Some("  BYTES=10-25 "), 100).unwrap().unwrap();
        assert_eq!((r_mid.start, r_mid.end, r_mid.len()), (10, 25, 16));
        assert_eq!(r_mid.content_range_header(100), "bytes 10-25/100");

        // Clamped end >= total_len.
        let r_clamp = parse_http_byte_range(Some("bytes=90-500"), 100).unwrap().unwrap();
        assert_eq!((r_clamp.start, r_clamp.end, r_clamp.len()), (90, 99, 10));

        // Suffix ranges.
        let r_suf = parse_http_byte_range(Some("bytes=-12"), 100).unwrap().unwrap();
        assert_eq!((r_suf.start, r_suf.end), (88, 99));
        let r_suf_all = parse_http_byte_range(Some("bytes=-500"), 100).unwrap().unwrap();
        assert_eq!((r_suf_all.start, r_suf_all.end), (0, 99));

        // Open-ended ranges.
        let r_open = parse_http_byte_range(Some("bytes=75-"), 100).unwrap().unwrap();
        assert_eq!((r_open.start, r_open.end), (75, 99));
        let r_last = parse_http_byte_range(Some("bytes=99-"), 100).unwrap().unwrap();
        assert_eq!((r_last.start, r_last.end), (99, 99));

        // Multi-range, inverted, out-of-bounds, overflow, zero-length, and malformed headers rejected.
        for (hdr, total) in [
            ("bytes=0-1,2-3", 100u64),
            ("bytes=20-10", 100),
            ("bytes=100-100", 100),
            ("bytes=101-", 100),
            ("bytes=-0", 100),
            ("bytes=-", 100),
            ("bytes=", 100),
            ("bytes=0-1-2", 100),
            ("bytes=0-0", 0),
            ("bytes=-1", 0),
            ("bytes=0-", 0),
            ("items=0-5", 100),
            ("bytes=18446744073709551616-", 100),
            ("bytes=0-18446744073709551616", 100),
            ("bytes=0-a", 100),
            ("bytes", 100),
        ] {
            assert_eq!(parse_http_byte_range_scalar(hdr.as_bytes(), total), None, "scalar failed to reject `{hdr}` len={total}");
            assert!(parse_http_byte_range(Some(hdr), total).is_err(), "range parser failed to reject `{hdr}` len={total}");
        }
    }

    #[test]
    fn infer_safe_mime_covers_all_supported_extensions_and_fallbacks() {
        let cases = [
            ("track.flac", "audio/flac"),
            ("voice.OGG", "audio/ogg"),
            ("voice.opus", "audio/ogg"),
            ("clip.wav", "audio/wav"),
            ("song.mp3", "audio/mpeg"),
            ("note.m4a", "audio/mp4"),
            ("pic.webp", "image/webp"),
            ("pic.jpg", "image/jpeg"),
            ("pic.JPEG", "image/jpeg"),
            ("pic.png", "image/png"),
            ("anim.gif", "image/gif"),
            ("photo.heic", "image/heic"),
            ("photo.heif", "image/heic"),
            ("photo.avif", "image/avif"),
            ("icon.bmp", "image/bmp"),
            ("vector.svg", "image/svg+xml"),
            ("vid.mp4", "video/mp4"),
            ("vid.m4v", "video/mp4"),
            ("vid.mov", "video/quicktime"),
            ("vid.webm", "video/webm"),
            ("vid.mkv", "video/x-matroska"),
            ("vid.3gp", "video/3gpp"),
            ("vid.avi", "video/x-msvideo"),
            ("doc.pdf", "application/pdf"),
            ("notes.txt", "text/plain"),
            ("debug.log", "text/plain"),
            ("README.MD", "text/plain"),
            ("bundle.zip", "application/zip"),
            ("manifest.json", "application/json"),
            ("archive.tar.gz", "application/octet-stream"),
            ("no_extension", "application/octet-stream"),
            ("", "application/octet-stream"),
        ];
        for (path, expected) in cases {
            assert_eq!(infer_safe_mime_for_path(path), expected, "MIME mismatch for `{path}`");
        }
    }

    #[test]
    fn streamer_full_subchunk_cross_chunk_bao_slices_and_uri_resolution() {
        let streamer = MycblobStreamer::with_capacitance_budget(8 * 1024 * 1024);
        let k_media = [0x42u8; 32];
        // 50,000 bytes spans four 16 KiB (16,384 B) Bao chunk groups: [0..16384), [16384..32768), [32768..49152), [49152..50000).
        let payload: Vec<u8> = (0..50_000usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let root = streamer.put_asset("dir/movie.mp4", "", k_media, &payload).unwrap();
        assert!(streamer.has_raw_payload(&root));
        assert!(streamer.stored_raw_bytes() >= payload.len() as u64);

        // Full 200 OK via serve_uri (empty content_type falls back to safe MIME inference).
        let hex_root = hex::encode(root);
        let uri = format!("mycblob://{hex_root}/dir/movie.mp4");
        let full = streamer.serve_uri(&uri, None).unwrap();
        assert_eq!(full.status, StatusCode::OK);
        assert_eq!(full.content_type, "video/mp4");
        assert_eq!(full.content_range, None);
        assert_eq!(full.body, payload);

        // Sub-chunk 206 Partial Content inside chunk group 0.
        let sub = streamer.serve_uri(&uri, Some("bytes=100-355")).unwrap();
        assert_eq!(sub.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(sub.content_range.as_deref(), Some("bytes 100-355/50000"));
        assert_eq!(sub.body, &payload[100..=355]);

        // Cross-chunk-boundary 206 spanning group 0 -> group 1 (16,384) and group 1 -> group 2 (32,768).
        let cross1 = streamer.serve_range(&root, "dir/movie.mp4", Some("bytes=16370-16410")).unwrap();
        assert_eq!(cross1.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(cross1.content_range.as_deref(), Some("bytes 16370-16410/50000"));
        assert_eq!(cross1.body, &payload[16_370..=16_410]);

        let cross_multi = streamer.serve_range(&root, "dir/movie.mp4", Some("bytes=16000-49500")).unwrap();
        assert_eq!(cross_multi.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(cross_multi.body, &payload[16_000..=49_500]);

        // Suffix and open-ended ranges in tail group 3.
        let tail_suf = streamer.serve_range(&root, "dir/movie.mp4", Some("bytes=-25")).unwrap();
        assert_eq!(tail_suf.content_range.as_deref(), Some("bytes 49975-49999/50000"));
        assert_eq!(tail_suf.body, &payload[49_975..]);

        let tail_open = streamer.serve_range(&root, "dir/movie.mp4", Some("bytes=49990-")).unwrap();
        assert_eq!(tail_open.content_range.as_deref(), Some("bytes 49990-49999/50000"));
        assert_eq!(tail_open.body, &payload[49_990..]);

        // Resolve via both `/mycblob/` and `mycblob://` paths.
        let (b1, ct1, name1) = streamer.get_asset_by_uri_or_path(&format!("  /mycblob/{hex_root}/dir/movie.mp4  ")).unwrap();
        let (b2, ct2, name2) = streamer.get_asset_by_uri_or_path(&uri).unwrap();
        assert_eq!(b1, payload);
        assert_eq!(b2, payload);
        assert_eq!(ct1, "video/mp4");
        assert_eq!(ct2, "video/mp4");
        assert_eq!(name1, "dir/movie.mp4");
        assert_eq!(name2, "dir/movie.mp4");

        // Remove asset cleans up store and metadata.
        assert!(streamer.remove_asset(&root));
        assert!(!streamer.remove_asset(&root));
        assert!(!streamer.has_raw_payload(&root));
        assert!(streamer.get_meta(&root).is_err());
        assert!(streamer.get_asset_by_uri_or_path(&uri).is_none());
    }

    #[test]
    fn streamer_empty_payload_and_tampered_bao_ciphertext_detection() {
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        let empty_root = streamer.put_asset("empty.txt", "text/plain", [0x01u8; 32], &[]).unwrap();
        let empty_resp = streamer.serve_range(&empty_root, "empty.txt", None).unwrap();
        assert_eq!(empty_resp.status, StatusCode::OK);
        assert!(empty_resp.body.is_empty());
        assert_eq!(empty_resp.content_range, None);
        assert!(streamer.serve_range(&empty_root, "empty.txt", Some("bytes=0-0")).is_err());

        // Multi-chunk asset corruption at first chunk and second chunk must both fail Bao/AEAD verification.
        let data = vec![0x7Au8; 24_000];
        let root = streamer.put_asset("corrupt.bin", "application/octet-stream", [0x09u8; 32], &data).unwrap();
        let uri = format!("mycblob://{}/corrupt.bin", hex::encode(root));
        assert!(streamer.inject_corruption_for_test(&root, 18_000));
        let err_second_chunk = streamer.serve_range(&root, "corrupt.bin", Some("bytes=16384-20000"));
        assert!(matches!(err_second_chunk, Err(UiError::BaoVerificationFailed(_))));
        assert!(streamer.serve_uri(&uri, None).is_err());
        assert!(streamer.get_asset_by_uri_or_path(&uri).is_none());

        assert!(streamer.inject_corruption_for_test(&root, 8));
        assert!(matches!(
            streamer.serve_range(&root, "corrupt.bin", Some("bytes=0-63")),
            Err(UiError::BaoVerificationFailed(_))
        ));
    }

    #[test]
    fn streamer_store_constructor_and_budget_reconfiguration() {
        let custom_store = Arc::new(Mutex::new(VerifiedBlobStore::with_equilibrium_bytes(1234)));
        let streamer = MycblobStreamer::new(Arc::clone(&custom_store));
        assert_eq!(streamer.capacitance_budget(), DEFAULT_BLOB_CAPACITANCE_BYTES);
        assert_eq!(streamer.blob_store().lock().unwrap().equilibrium_bytes(), DEFAULT_BLOB_CAPACITANCE_BYTES);

        streamer.set_capacitance_budget(2_048_000);
        assert_eq!(streamer.capacitance_budget(), 2_048_000);
        assert_eq!(streamer.blob_store().lock().unwrap().equilibrium_bytes(), 2_048_000);

        // Once populated, set_capacitance_budget updates budget without wiping resident blobs.
        let root = streamer.put_asset("keep.png", "image/png", [0x77u8; 32], b"png-bytes").unwrap();
        streamer.set_capacitance_budget(4_096_000);
        assert!(streamer.has_raw_payload(&root));
        assert_eq!(streamer.serve_range(&root, "keep.png", None).unwrap().body, b"png-bytes");
    }

    #[test]
    fn capacitance_shedding_evicts_oldest_cold_payload_while_retaining_bao_meta() {
        let streamer = MycblobStreamer::with_capacitance_budget(9_000);
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let k3 = [0x33u8; 32];
        let b1 = vec![0xAAu8; 4_000];
        let b2 = vec![0xBBu8; 4_000];
        let b3 = vec![0xCCu8; 4_000];

        let r1 = streamer.put_asset("cold.webp", "image/webp", k1, &b1).unwrap();
        let r2 = streamer.put_asset("warm.webp", "image/webp", k2, &b2).unwrap();
        assert!(streamer.has_raw_payload(&r1));
        assert!(streamer.has_raw_payload(&r2));

        let r3 = streamer.put_asset("hot.webp", "image/webp", k3, &b3).unwrap();
        assert!(streamer.stored_raw_bytes() <= 9_000);
        assert!(!streamer.has_raw_payload(&r1), "oldest cold blob raw bytes must be shed");
        assert!(streamer.has_raw_payload(&r2));
        assert!(streamer.has_raw_payload(&r3));

        // RegisteredBlobMeta (Bao root & length) remains intact for cold blobs!
        let meta1 = streamer.get_meta(&r1).expect("cold blob metadata retained");
        assert_eq!(meta1.total_plaintext_len, 4_000);
        assert_eq!(meta1.k_media, k1);

        // Re-streaming the cold blob restores the exact same Bao root and verifies slices!
        let r1_re = streamer.put_asset("cold.webp", "image/webp", k1, &b1).unwrap();
        assert_eq!(r1_re, r1);
        let resp = streamer.serve_range(&r1, "cold.webp", Some("bytes=0-15")).unwrap();
        assert_eq!(resp.body, &b1[..16]);
    }

    #[test]
    fn gibbs_custody_shedding_protects_friend_anchor_over_cold_untrusted_spam() {
        let streamer = MycblobStreamer::with_capacitance_budget(9_000);
        let friend_root = streamer
            .put_asset_with_potential(
                "friend_anchor.webp",
                "image/webp",
                [0x44u8; 32],
                &vec![0xDDu8; 4_000],
                GIBBS_FRIEND_MIN_TRUST_Q16 as u32,
                true,
            )
            .unwrap();
        let spam1_root = streamer
            .put_asset_with_potential(
                "spam1.webp",
                "image/webp",
                [0x55u8; 32],
                &vec![0xEEu8; 4_000],
                GIBBS_SPAM_MAX_TRUST_Q16 as u32,
                false,
            )
            .unwrap();
        assert!(streamer.has_raw_payload(&friend_root));
        assert!(streamer.has_raw_payload(&spam1_root));

        // Incoming spam #2 cannot displace the friend-anchored custody object, and sheds spam1 instead.
        let spam2_root = streamer
            .put_asset_with_potential(
                "spam2.webp",
                "image/webp",
                [0x66u8; 32],
                &vec![0xFFu8; 4_000],
                GIBBS_SPAM_MAX_TRUST_Q16 as u32,
                false,
            )
            .unwrap();
        assert!(streamer.stored_raw_bytes() <= 9_000);
        assert!(streamer.has_raw_payload(&friend_root), "friend-anchored custody object must survive spam flood");
        assert!(!streamer.has_raw_payload(&spam1_root), "unanchored cold spam must be shed first");
        assert!(streamer.has_raw_payload(&spam2_root));
    }

    #[test]
    fn sliding_window_ranges_across_multiple_16kib_bao_boundaries() {
        let streamer = MycblobStreamer::with_capacitance_budget(8 * 1024 * 1024);
        // 65,536 + 513 bytes covers 5 Bao chunk groups (0..4 full 16 KiB groups + partial tail).
        let total = 66_049usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let k_media = [0x91u8; 32];
        let root = streamer.put_asset("audio/suite.flac", "audio/flac", k_media, &payload).unwrap();

        let windows = [
            (0usize, 0usize),
            (0, 1023),
            (1023, 1025),
            (16_383, 16_384),
            (16_384, 16_385),
            (32_767, 32_769),
            (49_150, 49_160),
            (65_530, 66_048),
            (66_048, 66_048),
            (15_000, 50_000),
        ];
        for (start, end) in windows {
            let hdr = format!("bytes={start}-{end}");
            let resp = streamer.serve_range(&root, "audio/suite.flac", Some(&hdr)).unwrap();
            assert_eq!(resp.status, StatusCode::PARTIAL_CONTENT);
            assert_eq!(resp.content_type, "audio/flac");
            assert_eq!(resp.content_range.as_deref(), Some(format!("bytes {start}-{end}/{total}").as_str()));
            assert_eq!(resp.body, &payload[start..=end]);
        }

        // Open-ended and suffix reads straddling the final chunk boundary.
        let suf = streamer.serve_range(&root, "audio/suite.flac", Some("bytes=-600")).unwrap();
        assert_eq!(suf.content_range.as_deref(), Some("bytes 65449-66048/66049"));
        assert_eq!(suf.body, &payload[65_449..]);

        let open = streamer.serve_range(&root, "audio/suite.flac", Some("bytes=65535-")).unwrap();
        assert_eq!(open.content_range.as_deref(), Some("bytes 65535-66048/66049"));
        assert_eq!(open.body, &payload[65_535..]);
    }

    #[test]
    fn u64_max_virtual_range_bounds_and_whitespace_matrix() {
        let huge = u64::MAX;
        let last = huge - 1;
        let max_open = parse_http_byte_range(Some(&format!("bytes={last}-")), huge).unwrap().unwrap();
        assert_eq!(max_open.start, last);
        assert_eq!(max_open.end, last);
        assert_eq!(max_open.len(), 1);

        let max_suf = parse_http_byte_range(Some("bytes=-1024"), huge).unwrap().unwrap();
        assert_eq!(max_suf.start, huge - 1024);
        assert_eq!(max_suf.end, last);
        assert_eq!(max_suf.len(), 1024);

        let max_exact = parse_http_byte_range(Some(&format!("bytes={}-{}", huge - 10, last)), huge).unwrap().unwrap();
        assert_eq!(max_exact.start, huge - 10);
        assert_eq!(max_exact.end, last);
        assert_eq!(max_exact.len(), 10);
        assert_eq!(max_exact.content_range_header(huge), format!("bytes {}-{last}/{huge}", huge - 10));

        // Outer ASCII spaces are trimmed and accepted; internal spaces or control whitespace fail.
        assert_eq!(parse_http_byte_range(Some("  bytes=0-1 "), 100).unwrap().unwrap(), ByteRange { start: 0, end: 1 });
        for bad in [
            "bytes=0 -1",
            "bytes=0- 1",
            "bytes= 0-1",
            "bytes=\t0-1",
            "bytes=0-1\r\n",
            "bytes=00-01-02",
            "bytes=--1",
        ] {
            assert!(parse_http_byte_range(Some(bad), 100).is_err(), "expected strict rejection for `{bad:?}`");
        }
    }

    #[test]
    fn streamer_error_paths_unknown_blobs_and_uri_fallbacks() {
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        let missing = [0xEEu8; 32];
        assert!(!streamer.has_raw_payload(&missing));
        assert!(!streamer.inject_corruption_for_test(&missing, 0));
        assert!(matches!(streamer.get_meta(&missing), Err(UiError::BlobNotFound(_))));
        assert!(matches!(streamer.serve_range(&missing, "missing.bin", None), Err(UiError::BlobNotFound(_))));

        let hex_missing = hex::encode(missing);
        assert!(streamer.get_asset_by_uri_or_path(&format!("/mycblob/{hex_missing}/missing.bin")).is_none());
        assert!(streamer.get_asset_by_uri_or_path(&format!("mycblob://{hex_missing}/missing.bin")).is_none());
        assert!(streamer.get_asset_by_uri_or_path("http://invalid/path").is_none());
        assert!(streamer.get_asset_by_uri_or_path(&format!("/mycblob/{hex_missing}/../bad")).is_none());

        // Registered asset with empty content_type infers MIME from the requested asset path.
        let data = b"{\"ok\":true}".to_vec();
        let root = streamer.put_asset("config.json", "", [0x51u8; 32], &data).unwrap();
        let uri = format!("mycblob://{}/config.json", hex::encode(root));
        let resp = streamer.serve_uri(&uri, None).unwrap();
        assert_eq!(resp.content_type, "application/json");
        assert_eq!(resp.body, data);

        // Explicit content_type overrides path extension inference.
        let root_explicit = streamer.put_asset("blob.bin", "image/webp", [0x52u8; 32], b"RIFFWEBP").unwrap();
        let resp_explicit = streamer.serve_range(&root_explicit, "blob.bin", None).unwrap();
        assert_eq!(resp_explicit.content_type, "image/webp");
        assert_eq!(resp_explicit.body, b"RIFFWEBP");

        // Invalid path in serve_range is rejected before store lookup.
        assert!(matches!(
            streamer.serve_range(&root_explicit, "../traversal", None),
            Err(UiError::InvalidMycblobUri(_))
        ));
    }

    #[test]
    fn streamer_reinsert_idempotence_and_eviction_cleans_slots_under_tight_budget() {
        let streamer = MycblobStreamer::with_capacitance_budget(6_000);
        let k_low = [0x10u8; 32];
        let k_high = [0x20u8; 32];
        let k_mid = [0x30u8; 32];

        let p_low = vec![0x11u8; 2_500];
        let p_high = vec![0x22u8; 2_500];
        let p_mid = vec![0x33u8; 2_500];

        let r_low = streamer
            .put_asset_with_potential("low.bin", "application/octet-stream", k_low, &p_low, 0, false)
            .unwrap();
        let r_high = streamer
            .put_asset_with_potential(
                "high.bin",
                "application/octet-stream",
                k_high,
                &p_high,
                GIBBS_Q16_ONE as u32,
                true,
            )
            .unwrap();
        assert!(streamer.has_raw_payload(&r_low));
        assert!(streamer.has_raw_payload(&r_high));

        // Mid-priority blob fits by evicting low-priority blob while preserving high-priority blob.
        let r_mid = streamer
            .put_asset_with_potential(
                "mid.bin",
                "application/octet-stream",
                k_mid,
                &p_mid,
                (GIBBS_Q16_ONE / 2) as u32,
                false,
            )
            .unwrap();
        assert!(streamer.stored_raw_bytes() <= 6_000);
        assert!(!streamer.has_raw_payload(&r_low));
        assert!(streamer.has_raw_payload(&r_high));
        assert!(streamer.has_raw_payload(&r_mid));
        assert!(!streamer.osmotic_slots.read().unwrap().contains_key(&r_low));

        // Re-inserting identical asset produces identical Bao root and keeps serving ranges.
        let r_high_dup = streamer
            .put_asset_with_potential(
                "high.bin",
                "application/octet-stream",
                k_high,
                &p_high,
                GIBBS_Q16_ONE as u32,
                true,
            )
            .unwrap();
        assert_eq!(r_high_dup, r_high);
        assert_eq!(streamer.serve_range(&r_high, "high.bin", Some("bytes=10-19")).unwrap().body, &p_high[10..=19]);
    }

    #[test]
    fn streamer_concurrent_reads_and_writes_stay_consistent() {
        let streamer = MycblobStreamer::with_capacitance_budget(4 * 1024 * 1024);
        let mut handles = Vec::new();
        for t in 0..4u8 {
            let s = streamer.clone();
            handles.push(std::thread::spawn(move || {
                let mut key = [0u8; 32];
                key[0] = t + 1;
                let data: Vec<u8> = (0..20_000usize).map(|i| ((i + usize::from(t)) & 0xFF) as u8).collect();
                let root = s.put_asset(format!("thread_{t}.bin"), "application/octet-stream", key, &data).unwrap();
                for (start, end) in [(0usize, 127usize), (16_380, 16_420), (19_900, 19_999)] {
                    let resp = s.serve_range(&root, &format!("thread_{t}.bin"), Some(&format!("bytes={start}-{end}"))).unwrap();
                    assert_eq!(resp.body, &data[start..=end]);
                }
                let full = s.serve_uri(&format!("mycblob://{}/thread_{t}.bin", hex::encode(root)), None).unwrap();
                assert_eq!(full.body, data);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn mycblob_uri_and_path_parser_exhaustive_edge_cases() {
        let root = [0x0Fu8; 32];
        let hex_root = hex::encode(root);

        // Nested subpaths with dots/hyphens/underscores are valid; only `.` and `..` segments fail.
        let valid_paths = [
            "a",
            "file.v1.2-beta_final.webp",
            ".hidden",
            "..not-parent",
            "dir/.dotfile/clip..mov",
            "a/b/c/d/e/f/g.png",
        ];
        for p in valid_paths {
            assert_eq!(validate_asset_path(p).unwrap(), p);
            let uri = format!("mycblob://{hex_root}/{p}");
            let parsed = parse_mycblob_uri(&uri).unwrap();
            assert_eq!(parsed.bao_root, root);
            assert_eq!(parsed.asset_path, p);
        }

        // Root hex with leading/trailing spaces inside `mycblob://` fails because `parse_bao_root_hex` trims,
        // wait: verify whether `parse_mycblob_uri` rejects internal slashes or empty root hex.
        assert!(parse_mycblob_uri("mycblob:///file.png").is_err());
        assert!(parse_mycblob_uri(&format!("mycblob://{}/file.png", "0".repeat(63))).is_err());
        assert!(parse_mycblob_uri(&format!("mycblob://{}/file.png", "0".repeat(65))).is_err());
        assert!(parse_mycblob_uri(&format!("mycblob://{hex_root}/a/./b")).is_err());
        assert!(parse_mycblob_uri(&format!("mycblob://{hex_root}/a/../b")).is_err());
    }

    #[test]
    fn new_preserves_non_empty_external_store_and_reads_existing_blobs() {
        let store = Arc::new(Mutex::new(VerifiedBlobStore::with_equilibrium_bytes(64_000)));
        let k_ext = [0xABu8; 32];
        let payload = vec![0xCDu8; 2_048];
        let ext_root = {
            let mut g = store.lock().unwrap();
            let outcome = g
                .put_media_with_potential_outcome(&k_ext, &payload, GIBBS_Q16_ONE as u32, false)
                .unwrap();
            assert!(outcome.is_stored());
            outcome.bao_root()
        };
        // Constructing MycblobStreamer on a non-empty store must NOT wipe the store.
        let streamer = MycblobStreamer::new(Arc::clone(&store));
        assert!(streamer.has_raw_payload(&ext_root));
        assert_eq!(streamer.blob_store().lock().unwrap().equilibrium_bytes(), 64_000);
        assert!(streamer.stored_raw_bytes() >= 2_048);

        // Registering via put_asset makes it servable through MycblobStreamer.
        let reg_root = streamer.put_asset("ext.bin", "application/octet-stream", k_ext, &payload).unwrap();
        assert_eq!(reg_root, ext_root);
        let resp = streamer.serve_range(&ext_root, "ext.bin", Some("bytes=512-1023")).unwrap();
        assert_eq!(resp.body, &payload[512..=1023]);
    }

    #[test]
    fn byte_range_properties_and_clamping_across_chunk_sizes() {
        for total in [1u64, 2, 16_383, 16_384, 16_385, 1_000_000] {
            let full_open = parse_http_byte_range(Some("bytes=0-"), total).unwrap().unwrap();
            assert_eq!(full_open.start, 0);
            assert_eq!(full_open.end, total - 1);
            assert_eq!(full_open.len(), total);
            assert_eq!(full_open.end_exclusive(), total);
            assert!(!full_open.is_empty());

            let clamped = parse_http_byte_range(Some(&format!("bytes=0-{}", total + 500)), total).unwrap().unwrap();
            assert_eq!(clamped, full_open);

            let last_byte = parse_http_byte_range(Some("bytes=-1"), total).unwrap().unwrap();
            assert_eq!(last_byte.start, total - 1);
            assert_eq!(last_byte.end, total - 1);
            assert_eq!(last_byte.len(), 1);
        }
    }

    #[test]
    fn parse_bao_root_hex_rejects_non_ascii_and_partial_bytes() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(parse_bao_root_hex(&valid).is_ok());
        assert!(parse_bao_root_hex(&format!("{}é", &valid[..63])).is_err());
        assert!(parse_bao_root_hex(&format!("{}0g", &valid[..62])).is_err());
        assert!(parse_bao_root_hex("   ").is_err());
        assert!(parse_bao_root_hex(&format!("{valid}ff")).is_err());
    }

    #[test]
    fn validate_asset_path_checks_all_control_bytes_individually() {
        for ctrl in (0u8..0x20).chain(std::iter::once(0x7F)) {
            let s = format!("prefix{}suffix", ctrl as char);
            assert!(validate_asset_path(&s).is_err(), "control byte {ctrl:#x} was not rejected");
        }
        assert!(validate_asset_path("clean_0123-file.webp").is_ok());
    }

    #[test]
    fn exhaustive_pairwise_byte_range_sweep_on_65_byte_blob() {
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        let data: Vec<u8> = (0..65u8).map(|i| i.wrapping_mul(3).wrapping_add(11)).collect();
        let root = streamer.put_asset("sweep.bin", "application/octet-stream", [0xC3u8; 32], &data).unwrap();
        for start in (0..data.len()).step_by(8) {
            for end in (start..data.len()).step_by(8) {
                let hdr = format!("bytes={start}-{end}");
                let resp = streamer.serve_range(&root, "sweep.bin", Some(&hdr)).unwrap();
                assert_eq!(resp.status, StatusCode::PARTIAL_CONTENT);
                assert_eq!(resp.content_range.as_deref(), Some(format!("bytes {start}-{end}/65").as_str()));
                assert_eq!(resp.body, &data[start..=end]);
            }
        }
        // Inverted pairs must all fail.
        for start in (1..data.len()).step_by(8) {
            let hdr = format!("bytes={start}-{}", start - 1);
            assert!(streamer.serve_range(&root, "sweep.bin", Some(&hdr)).is_err());
        }
    }

    #[test]
    fn registered_meta_empty_asset_name_falls_back_to_uri_path_and_reput_after_remove() {
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        let k = [0x88u8; 32];
        let payload = b"reput-test-payload".to_vec();
        let root = streamer.put_asset("initial.txt", "text/plain", k, &payload).unwrap();

        // Simulate metadata entry with blank `asset_name` to exercise `get_asset_by_uri_or_path` fallback.
        {
            let mut meta_g = streamer.metadata.write().unwrap();
            meta_g.get_mut(&root).unwrap().asset_name = "   ".to_string();
        }
        let hex_root = hex::encode(root);
        let (bytes, ct, name) = streamer.get_asset_by_uri_or_path(&format!("/mycblob/{hex_root}/fallback/doc.txt")).unwrap();
        assert_eq!(bytes, payload);
        assert_eq!(ct, "text/plain");
        assert_eq!(name, "fallback/doc.txt");

        // Remove and re-put restores identical root and fresh metadata.
        assert!(streamer.remove_asset(&root));
        assert!(!streamer.has_raw_payload(&root));
        let root2 = streamer.put_asset("restored.txt", "text/plain", k, &payload).unwrap();
        assert_eq!(root2, root);
        assert_eq!(streamer.get_meta(&root).unwrap().asset_name, "restored.txt");
    }

    #[test]
    fn put_asset_rejects_invalid_path_before_mutating_store_and_preserves_zero_budget_bounds() {
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        assert!(matches!(
            streamer.put_asset("../evil.bin", "application/octet-stream", [0x11u8; 32], b"abc"),
            Err(UiError::InvalidMycblobUri(_))
        ));
        assert_eq!(streamer.stored_raw_bytes(), 0);

        // Zero-budget streamer accepts incoming item only after attempting to shed any lower-energy residents.
        let tight = MycblobStreamer::with_capacitance_budget(2_000);
        let r_spam = tight
            .put_asset_with_potential("spam.bin", "application/octet-stream", [0x01u8; 32], &vec![1u8; 1_500], 0, false)
            .unwrap();
        let r_friend = tight
            .put_asset_with_potential(
                "friend.bin",
                "application/octet-stream",
                [0x02u8; 32],
                &vec![2u8; 1_500],
                GIBBS_FRIEND_MIN_TRUST_Q16 as u32,
                true,
            )
            .unwrap();
        assert!(!tight.has_raw_payload(&r_spam));
        assert!(tight.has_raw_payload(&r_friend));
        assert!(tight.stored_raw_bytes() <= 2_000);
    }

    #[test]
    fn max_256_byte_asset_path_roundtrip_via_uri_and_serve_range() {
        let streamer = MycblobStreamer::with_capacitance_budget(1024 * 1024);
        let seg = "x".repeat(60);
        let path = format!("{seg}/{seg}/{seg}/{}.webp", "y".repeat(68));
        assert_eq!(path.len(), 256);
        let data = vec![0x55u8; 512];
        let root = streamer.put_asset(&path, "", [0x7Fu8; 32], &data).unwrap();
        let uri = format!("mycblob://{}/{}", hex::encode(root), path);
        let resp = streamer.serve_uri(&uri, Some("bytes=100-199")).unwrap();
        assert_eq!(resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.content_type, "image/webp");
        assert_eq!(resp.body, &data[100..=199]);

        let too_long = format!("{path}z");
        assert!(streamer.serve_range(&root, &too_long, None).is_err());
    }

    #[test]
    fn osmotic_age_escalation_and_boundary_range_lengths() {
        let streamer = MycblobStreamer::with_capacitance_budget(6_000);
        let old_friend = streamer
            .put_asset_with_potential(
                "old_friend.bin",
                "application/octet-stream",
                [0xA1u8; 32],
                &vec![0x11u8; 2_500],
                GIBBS_FRIEND_MIN_TRUST_Q16 as u32,
                true,
            )
            .unwrap();
        // Advance osmotic_epoch with several small low-trust blobs.
        for i in 0..5u8 {
            let mut k = [0xB0u8; 32];
            k[0] = i;
            let _ = streamer.put_asset_with_potential(
                format!("ephemeral_{i}.bin"),
                "application/octet-stream",
                k,
                &vec![i; 400],
                0,
                false,
            );
        }
        // Aged friend-anchored blob survives influx of cold unanchored data.
        let new_cold = streamer
            .put_asset_with_potential(
                "new_cold.bin",
                "application/octet-stream",
                [0xA2u8; 32],
                &vec![0x22u8; 2_500],
                GIBBS_SPAM_MAX_TRUST_Q16 as u32,
                false,
            )
            .unwrap();
        assert!(streamer.has_raw_payload(&old_friend));
        assert!(streamer.has_raw_payload(&new_cold));
        assert!(streamer.stored_raw_bytes() <= 6_000);

        // Single-byte asset exact range & suffix verification.
        let one = streamer.put_asset("one.bin", "application/octet-stream", [0xF9u8; 32], &[0x7Eu8]).unwrap();
        let r_one = streamer.serve_range(&one, "one.bin", Some("bytes=0-0")).unwrap();
        assert_eq!(r_one.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(r_one.content_range.as_deref(), Some("bytes 0-0/1"));
        assert_eq!(r_one.body, vec![0x7Eu8]);
        assert!(streamer.serve_range(&one, "one.bin", Some("bytes=1-1")).is_err());
    }

    #[test]
    fn persistent_cas_deduplication_cold_restart_range_streaming_and_deletion() {
        static CAS_TEST_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = CAS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let cas_dir = std::env::temp_dir().join(format!(
            "mycelium-persistent-cas-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&cas_dir);
        let vault_key = [0x3Cu8; 32];
        let payload: Vec<u8> = (0..40_000usize).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
        let mime = "image/webp";

        let (cid, bao_root) = {
            let s1 = MycblobStreamer::with_persistent_cas(
                8 * 1024 * 1024,
                cas_dir.clone(),
                vault_key,
            )
            .unwrap();
            let (cid1, bao1) = s1.put_cas_blob(mime, &payload).unwrap();
            assert!(s1.has_cas_blob(&cid1));
            assert_eq!(cid1, compute_cas_cid(mime, &payload));

            // Exact deduplication: identical (mime, plaintext) returns identical (cid, bao_root)
            // without duplicating files on disk.
            let files_before: Vec<_> = std::fs::read_dir(&cas_dir).unwrap().collect();
            assert_eq!(files_before.len(), 1);
            let (cid2, bao2) = s1.put_cas_blob(mime, &payload).unwrap();
            assert_eq!((cid1, bao1), (cid2, bao2));
            let files_after: Vec<_> = std::fs::read_dir(&cas_dir).unwrap().collect();
            assert_eq!(files_after.len(), 1);

            // Verify raw on-disk file is encrypted (no plaintext leakage) and has MYCB magic
            let on_disk_path = std::fs::read_dir(&cas_dir)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let on_disk_bytes = std::fs::read(&on_disk_path).unwrap();
            assert_eq!(&on_disk_bytes[..4], &PERSISTENT_CAS_MAGIC);
            assert!(!on_disk_bytes.windows(32).any(|w| w == &payload[..32]));
            (cid1, bao1)
        };

        // Cold restart: fresh MycblobStreamer pointing at the same encrypted CAS directory
        let s2 = MycblobStreamer::with_persistent_cas(
            8 * 1024 * 1024,
            cas_dir.clone(),
            vault_key,
        )
        .unwrap();
        assert!(s2.has_cas_blob(&cid));
        assert!(!s2.has_raw_payload(&bao_root), "not yet hydrated in RAM before get_cas_blob");

        let (got_mime, got_bytes, got_bao) = s2.get_cas_blob(&cid).unwrap().unwrap();
        assert_eq!(got_mime, mime);
        assert_eq!(got_bytes.as_ref(), payload.as_slice());
        assert_eq!(got_bao, bao_root);
        assert!(s2.has_raw_payload(&bao_root), "re-hydrated in VerifiedBlobStore");

        // Verify /mycblob range streaming works immediately after cold-restart hydration!
        let partial = s2
            .serve_range(&bao_root, "photo.webp", Some("bytes=16370-16420"))
            .unwrap();
        assert_eq!(partial.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.content_type, mime);
        assert_eq!(partial.body, &payload[16_370..=16_420]);

        // Wrong vault key fails to decrypt on cold restart
        let s_wrong = MycblobStreamer::with_persistent_cas(
            8 * 1024 * 1024,
            cas_dir.clone(),
            [0x99u8; 32],
        )
        .unwrap();
        assert!(!s_wrong.has_cas_blob(&cid), "masked filename differs under wrong key");

        // Deletion removes from RAM and unlinks disk file
        s2.delete_cas_blob(&cid).unwrap();
        assert!(!s2.has_cas_blob(&cid));
        assert!(s2.get_cas_blob(&cid).unwrap().is_none());
        assert_eq!(std::fs::read_dir(&cas_dir).unwrap().count(), 0);

        let _ = std::fs::remove_dir_all(&cas_dir);
    }

    #[test]
    fn cas_index_lru_evicts_ram_bytes_within_budget_and_rehydrates_on_miss() {
        let streamer = MycblobStreamer::with_capacitance_budget(8 * 1024 * 1024);
        streamer.set_cas_ram_cache_budget(96 * 1024); // 96 KiB RAM cap for deterministic LRU test

        let b1 = vec![0x11u8; 40 * 1024];
        let b2 = vec![0x22u8; 40 * 1024];
        let b3 = vec![0x33u8; 40 * 1024];

        let (cid1, _) = streamer.put_cas_blob("image/webp", &b1).unwrap();
        let (cid2, _) = streamer.put_cas_blob("image/webp", &b2).unwrap();
        assert!(streamer.cas_resident_ram_bytes() <= 96 * 1024);

        // Touch `cid1` so `cid2` becomes the LRU victim when `cid3` arrives.
        let _ = streamer.get_cas_blob(&cid1).unwrap().unwrap();
        let (_cid3, _) = streamer.put_cas_blob("image/webp", &b3).unwrap();
        assert!(
            streamer.cas_resident_ram_bytes() <= 96 * 1024,
            "resident CAS RAM {} exceeded 96 KiB cap",
            streamer.cas_resident_ram_bytes()
        );

        // `cid2` was evicted from `cas_index` RAM, yet re-reads seamlessly from VerifiedBlobStore!
        let (m2, got2, _) = streamer.get_cas_blob(&cid2).unwrap().unwrap();
        assert_eq!(m2, "image/webp");
        assert_eq!(got2.as_ref(), b2.as_slice());
        assert!(streamer.cas_resident_ram_bytes() <= 96 * 1024);
    }

    #[test]
    fn put_asset_and_cas_reject_dropped_over_budget_outcomes_without_ghost_metadata() {
        let streamer = MycblobStreamer::with_capacitance_budget(512);
        let oversized = vec![0xABu8; 4_096];
        assert!(streamer
            .put_asset("too_big.bin", "application/octet-stream", [0x11; 32], &oversized)
            .is_err());
        assert_eq!(streamer.stored_raw_bytes(), 0);
        assert!(streamer.metadata.read().unwrap().is_empty());
        assert!(streamer.osmotic_slots.read().unwrap().is_empty());
        assert!(streamer.put_cas_blob("application/octet-stream", &oversized).is_err());
        assert!(streamer.cas_index.read().unwrap().is_empty());
    }

    #[test]
    fn silent_purge_bao_roots_zeroizes_ram_and_persistent_cas_and_blocks_resurrection() {
        static PURGE_CAS_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = PURGE_CAS_SEQ.fetch_add(1, Ordering::Relaxed);
        let cas_dir_a = std::env::temp_dir().join(format!(
            "mycelium-purge-cas-a-{}-{seq}",
            std::process::id()
        ));
        let cas_dir_b = std::env::temp_dir().join(format!(
            "mycelium-purge-cas-b-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&cas_dir_a);
        let _ = std::fs::remove_dir_all(&cas_dir_b);
        let vault_key = [0x6Bu8; 32];

        let primary = MycblobStreamer::with_persistent_cas(
            8 * 1024 * 1024,
            cas_dir_a.clone(),
            vault_key,
        )
        .unwrap();
        let sibling = MycblobStreamer::with_shared_store_and_persistent_cas(
            &primary,
            cas_dir_b.clone(),
            vault_key,
        )
        .unwrap();

        // Null / absent roots produce 0 evictions and 0 errors.
        assert_eq!(primary.silent_purge_bao_roots(&[]), 0);
        assert_eq!(primary.silent_purge_bao_roots(&[[0u8; 32]]), 0);

        let indicted_bytes: Vec<u8> = (0..18_500usize).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let innocent_bytes: Vec<u8> = (0..9_200usize).map(|i| ((i * 43 + 9) & 0xFF) as u8).collect();
        let indicted_cid = compute_cas_cid("image/webp", &indicted_bytes);
        let wrong_cid = [0xEEu8; 32];

        // put_verified_cas_blob rejects mismatched expected CID before any disk or RAM persistence.
        assert!(matches!(
            primary.put_verified_cas_blob("image/webp", &wrong_cid, &indicted_bytes),
            Err(UiError::BaoVerificationFailed(_))
        ));
        assert!(!primary.has_cas_blob(&indicted_cid));

        let indicted_root = primary
            .put_verified_cas_blob("image/webp", &indicted_cid, &indicted_bytes)
            .unwrap();
        let (innocent_cid, innocent_root) = primary
            .put_cas_blob("image/png", &innocent_bytes)
            .unwrap();

        // Also persist the indicted blob into `cas_dir_b` via `sibling` so we can verify
        // lazy on-disk zeroize-on-read if a stale encrypted `.mycenc` file lingers on a second dir.
        let (sib_cid, sib_root) = sibling
            .put_cas_blob("image/webp", &indicted_bytes)
            .unwrap();
        assert_eq!((sib_cid, sib_root), (indicted_cid, indicted_root));
        assert_eq!(std::fs::read_dir(&cas_dir_a).unwrap().count(), 2);
        assert_eq!(std::fs::read_dir(&cas_dir_b).unwrap().count(), 1);

        // Verify `get_asset_by_bao_root` works (including blank `asset_name` fallback) prior to purge.
        {
            let mut mg = primary.metadata.write().unwrap();
            mg.get_mut(&indicted_root).unwrap().asset_name = "  ".to_string();
        }
        let (fetched_mime, fetched_body, fetched_root) = primary
            .get_asset_by_bao_root(&indicted_root)
            .unwrap()
            .expect("registered asset resolves by bao_root before purge");
        assert_eq!(fetched_mime, "image/webp");
        assert_eq!(fetched_body.as_ref(), indicted_bytes.as_slice());
        assert_eq!(fetched_root, indicted_root);

        // Execute silent indictment purge on `primary`: RAM store, metadata, osmotic_slots,
        // cas_index, and `cas_dir_a` on-disk `.mycenc` file for `indicted_root` are wiped,
        // while `innocent_root` remains intact!
        let purged_count = primary.silent_purge_bao_roots(&[[0u8; 32], indicted_root]);
        assert!(purged_count >= 1);
        assert!(!primary.has_raw_payload(&indicted_root));
        assert!(!primary.has_cas_blob(&indicted_cid));
        assert!(primary.get_meta(&indicted_root).is_err());
        assert!(!primary.osmotic_slots.read().unwrap().contains_key(&indicted_root));
        assert!(primary.get_asset_by_bao_root(&indicted_root).unwrap().is_none());
        assert!(primary.get_cas_blob(&indicted_cid).unwrap().is_none());
        assert_eq!(
            std::fs::read_dir(&cas_dir_a).unwrap().count(),
            1,
            "indicted .mycenc file unlinked from cas_dir_a while innocent .mycenc survives"
        );

        // Innocent blob remains readable in RAM and on disk.
        assert!(primary.has_cas_blob(&innocent_cid));
        assert!(primary.has_raw_payload(&innocent_root));
        let (ok_mime, ok_bytes, ok_root) = primary.get_cas_blob(&innocent_cid).unwrap().unwrap();
        assert_eq!(ok_mime, "image/png");
        assert_eq!(ok_bytes.as_ref(), innocent_bytes.as_slice());
        assert_eq!(ok_root, innocent_root);

        // Anti-resurrection: re-putting the indicted CAS payload or raw asset with the same media key
        // is rejected fail-closed without leaving disk files or ghost metadata!
        assert!(primary.put_cas_blob("image/webp", &indicted_bytes).is_err());
        assert!(!primary.has_cas_blob(&indicted_cid));
        assert_eq!(std::fs::read_dir(&cas_dir_a).unwrap().count(), 1);

        // Reading `indicted_cid` through `sibling` (after clearing its local `cas_index` cache entry
        // to force disk load from `cas_dir_b`) hits the shared `purged_bao_roots` tombstone,
        // zeroizes and unlinks the stale `.mycenc` file in `cas_dir_b`, and returns `Ok(None)`.
        sibling.cas_index.write().unwrap().clear();
        assert_eq!(std::fs::read_dir(&cas_dir_b).unwrap().count(), 1);
        assert!(sibling.get_cas_blob(&indicted_cid).unwrap().is_none());
        assert_eq!(
            std::fs::read_dir(&cas_dir_b).unwrap().count(),
            0,
            "stale on-disk .mycenc for purged bao_root must be zeroized and unlinked on cold read"
        );

        let _ = std::fs::remove_dir_all(&cas_dir_a);
        let _ = std::fs::remove_dir_all(&cas_dir_b);
    }

    #[test]
    fn split_and_verify_mycb_chunk_slices_enforce_merkle_bounds_and_tamper_rejection() {
        // 35,000 bytes spans 3 16 KiB MYCBAO11 chunk groups: 16,384 + 16,384 + 2,232.
        let raw: Vec<u8> = (0..35_000usize).map(|i| ((i * 53 + 19) & 0xFF) as u8).collect();
        let total_len = raw.len() as u64;
        let max_cap = 64 * 1024;
        let outboard = PostOrderMemOutboard::create(
            &raw,
            BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG),
        );
        let expected_root = *outboard.root.as_bytes();

        let mut reconstructed = Vec::with_capacity(raw.len());
        for grp in 0..3u64 {
            let (proof, payload) =
                split_mycb_chunk_slice_with_outboard(&raw, &outboard, grp, max_cap).unwrap();
            assert!(proof.len() >= MYCBAO11_HEADER_LEN);
            let expected_grp_len = if grp < 2 { 16_384 } else { 2_232 };
            assert_eq!(payload.len(), expected_grp_len);

            let verified = verify_split_mycb_chunk_slice(
                total_len,
                &expected_root,
                grp,
                &proof,
                &payload,
                max_cap,
            )
            .unwrap();
            assert_eq!(verified, payload);
            reconstructed.extend_from_slice(&verified);

            // Tampering 1 bit of chunk_payload fails Bao leaf Merkle verification.
            let mut bad_payload = payload.clone();
            bad_payload[payload.len() / 2] ^= 0x04;
            assert!(matches!(
                verify_split_mycb_chunk_slice(
                    total_len,
                    &expected_root,
                    grp,
                    &proof,
                    &bad_payload,
                    max_cap,
                ),
                Err(UiError::BaoVerificationFailed(_))
            ));

            // Tampering 1 bit of Merkle parent hash inside outboard_proof fails verification.
            let mut bad_proof = proof.clone();
            let last_proof_idx = bad_proof.len() - 1;
            bad_proof[last_proof_idx] ^= 0x01;
            assert!(matches!(
                verify_split_mycb_chunk_slice(
                    total_len,
                    &expected_root,
                    grp,
                    &bad_proof,
                    &payload,
                    max_cap,
                ),
                Err(UiError::BaoVerificationFailed(_))
            ));

            // Truncated outboard_proof (< 16 B header) and truncated chunk_payload fail fast.
            assert!(verify_split_mycb_chunk_slice(
                total_len,
                &expected_root,
                grp,
                &proof[..MYCBAO11_HEADER_LEN - 1],
                &payload,
                max_cap,
            )
            .is_err());
            assert!(verify_split_mycb_chunk_slice(
                total_len,
                &expected_root,
                grp,
                &proof,
                &payload[..payload.len() - 1],
                max_cap,
            )
            .is_err());
        }
        assert_eq!(reconstructed, raw);

        // Out-of-range chunk_group_idx, empty blob, and max_total_bytes ceiling enforcement.
        assert!(split_mycb_chunk_slice_with_outboard(&raw, &outboard, 3, max_cap).is_err());
        assert!(split_mycb_chunk_slice_with_outboard(&raw, &outboard, u64::MAX, max_cap).is_err());
        assert!(split_mycb_chunk_slice_with_outboard(&raw, &outboard, 0, total_len - 1).is_err());
        let empty_ob = PostOrderMemOutboard::create([], BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG));
        assert!(split_mycb_chunk_slice_with_outboard(&[], &empty_ob, 0, max_cap).is_err());
    }
}
