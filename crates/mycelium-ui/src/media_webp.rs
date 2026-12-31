#![forbid(unsafe_code)]
//! Media WebP Rate-Distortion Transcoder, Signal-Style Metadata Stripper & `MYCM` RIFF Chunk. - Blocks all audio uploads (`is_prohibited_audio...
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use mycelium_data::{PROHIBITED_AUDIO_ERR_MSG, scrub_media_metadata};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use crate::error::UiError;
use crate::mycblob::validate_asset_path;
use crate::verified_kernels::{
    MAX_ATTACHMENT_SYNC_BYTES_KERNEL, MAX_MEDIA_WEBP_DIM, MEDIA_KIND_FILE, MEDIA_KIND_IMAGE,
    MEDIA_KIND_VIDEO, admit_attachment_payload, compute_optimal_webp_pareto_plan,
};
pub use crate::verified_kernels::MAX_RAW_UPLOAD_INPUT_BYTES;
/// RIFF FourCC tag for the authenticated Mycelium Media WebP metadata chunk.
pub const MEDIA_RIFF_FOURCC: [u8; 4] = *b"MYCM";
/// Default rate-distortion byte budget for still Media WebP images (`256 KiB`).
pub const DEFAULT_MEDIA_STILL_TARGET_BYTES: u32 = 262_144;
/// Default rate-distortion byte budget for animated Media WebP clips (`1 MiB`).
pub const DEFAULT_MEDIA_ANIM_TARGET_BYTES: u32 = 1_048_576;
static BUNDLED_FFMPEG_PATH: RwLock<Option<PathBuf>> = RwLock::new(None);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
/// Authenticated `MYCM` RIFF chunk payload embedded in every Media WebP asset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct MediaWebpMetadata {
    /// Format version (`1`).
    pub version: u8,
    /// `BLAKE3` digest over the canonical visual chunks (`"VP8 "`, `"VP8L"`, `"ANIM"`, `"ANMF"`, `"ALPH"`).
    pub visual_blake3: [u8; 32],
    /// Author's sovereign `PeerRootId` (`BLAKE3(suite03_vk)`).
    pub author_root_id: [u8; 32],
    /// Unix timestamp in seconds when the Media WebP asset was sealed.
    pub timestamp_unix_s: u64,
    /// Sanitized canvas width in pixels.
    pub width: u16,
    /// Sanitized canvas height in pixels.
    pub height: u16,
    /// `true` when the WebP carries `ANIM`/`ANMF` animation frames.
    pub animated: bool,
}
/// Result returned by [`transcode_to_media_webp`].
#[derive(Clone, Debug, PartialEq, Eq)] pub struct MediaTranscodeOutput {
    /// Final sanitized WebP container bytes with `MYCM` chunk embedded.
    pub webp_bytes: Vec<u8>,
    /// Extracted/embedded [`MediaWebpMetadata`].
    pub metadata: MediaWebpMetadata,
    /// Final canvas width in pixels (`< 3000`).
    pub width: u32,
    /// Final canvas height in pixels (`< 3000`).
    pub height: u32,
    /// Whether the WebP is animated.
    pub animated: bool,
    /// Lagrangian quality factor (`56..=88`).
    pub quality: u8,
    /// Number of stripped metadata segments/chunks (`EXIF`, `XMP `, `ICCP`, etc.).
    pub stripped_chunks: usize,
    /// Total metadata + redundant pixel bytes removed relative to raw input.
    pub bytes_removed: usize,
    /// Whether native `ffmpeg` executed the transcode.
    pub ffmpeg_used: bool,
}
/// Processed image upload returned by [`scrub_or_transcode_image_for_upload`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessedUploadMedia {
    /// Final sanitized WebP or pre-scrubbed image bytes.
    pub bytes: Vec<u8>,
    /// Detected MIME type (e.g. `"image/webp"`, `"image/jpeg"`, `"image/png"`, `"image/gif"`).
    pub mime: String,
    /// `true` when the image is animated (WebP `ANIM`/`ANMF` or multi-frame GIF).
    pub animated: bool,
    /// Number of stripped metadata segments/chunks.
    pub stripped_chunks: usize,
}
/// Canonical attachment output produced by [`prepare_uploaded_attachment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedAttachment {
    /// Final validated/scrubbed (or transcoded WebP) payload bytes.
    pub bytes: Vec<u8>,
    /// Canonical MIME type.
    pub mime: String,
    /// Sanitized attachment filename (max 128 chars, basename only).
    pub filename: String,
    /// Attachment category: `"image"`, `"video"`, or `"file"`.
    pub kind: String,
    /// `true` for video or animated images.
    pub animated: bool,
    /// Number of stripped metadata segments/chunks.
    pub scrubbed_exif_count: usize,
}
impl PreparedAttachment {
    /// Map `kind` to the Verus-proven scalar kernel media-kind code.
    #[must_use]
    pub fn kind_code(&self) -> u8 {
        match self.kind.as_str() {
            "image" => MEDIA_KIND_IMAGE,
            "video" => MEDIA_KIND_VIDEO,
            _ => MEDIA_KIND_FILE,
        }
    }
}
/// Register a bundled `ffmpeg` executable path (e.g. Android `nativeLibraryDir/libffmpeg.so`).
pub fn set_bundled_ffmpeg_path(path: PathBuf) { if let Ok(mut guard) = BUNDLED_FFMPEG_PATH.write() { *guard = Some(path); } }
/// Resolve the machine-native `ffmpeg` binary following priority order:
#[must_use] pub fn resolve_ffmpeg_binary() -> Option<PathBuf> {
    if let Ok(guard) = BUNDLED_FFMPEG_PATH.read() { if let Some(ref p) = *guard { if p.is_file() { return Some(p.clone()); } } }
    if let Ok(env_bin) = std::env::var("MYCELIUM_FFMPEG_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() { let p = PathBuf::from(trimmed); if p.is_file() { return Some(p); } }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["ffmpeg", "ffmpeg.exe"] { let sibling = dir.join(name); if sibling.is_file() { return Some(sibling); } }
            if let Some(parent) = dir.parent() {
                for name in ["ffmpeg", "ffmpeg.exe"] {
                    let lib_bin = parent.join("lib").join("mycelium").join("bin").join(name);
                    if lib_bin.is_file() { return Some(lib_bin); }
                }
            }
        }
    }
    let opt_bin = Path::new("/opt/mycelium-ffmpeg/linux-x86_64/ffmpeg");
    if opt_bin.is_file() { return Some(opt_bin.to_path_buf()); }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            for name in ["ffmpeg", "ffmpeg.exe"] { let cand = dir.join(name); if cand.is_file() { return Some(cand); } }
        }
    }
    None
}
/// Re-export of [`mycelium_data::is_prohibited_audio_media`].
#[must_use] pub fn is_prohibited_audio_media(bytes: &[u8], filename_hint: Option<&str>) -> bool {
    mycelium_data::is_prohibited_audio_media(bytes, filename_hint)
}
/// Rejects prohibited audio media bytes, filename extensions, or `audio/*` MIME prefixes.
pub fn check_no_prohibited_audio(bytes: &[u8], filename: Option<&str>, mime: Option<&str>) -> Result<(), UiError> {
    if is_prohibited_audio_media(bytes, filename)
        || mime.is_some_and(|m| m.trim().to_ascii_lowercase().starts_with("audio/"))
    {
        return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into()));
    }
    Ok(())
}
/// Classify a MIME string into `"image"`, `"video"`, or `"file"`.
#[inline] #[must_use] pub fn media_kind_from_mime(mime: &str) -> &'static str {
    if mime.starts_with("image/") { "image" } else if mime.starts_with("video/") { "video" } else { "file" }
}
/// Normalize any media filename extension to `.webp`.
#[must_use] pub fn normalize_filename_to_webp(filename: &str) -> String {
    let trimmed = filename.trim();
    if trimmed.is_empty() { return "post.webp".to_string(); }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".webp") { return trimmed.to_string(); }
    if let Some((stem, ext)) = trimmed.rsplit_once('.') {
        if !stem.is_empty() && !ext.contains('/') && !ext.contains('\\') && ext.len() <= 8 { return format!("{stem}.webp"); }
    }
    format!("{trimmed}.webp")
}
fn compute_visual_chunks_blake3(chunks: &[([u8; 4], &[u8])]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mycelium-media-webp-visual-v1");
    for (tag, payload) in chunks { hasher.update(tag); hasher.update(&(payload.len() as u32).to_le_bytes()); hasher.update(payload); }
    *hasher.finalize().as_bytes()
}
fn parse_vp8_dimensions(payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() >= 10 && (payload[0] & 0x01) == 0 && payload[3] == 0x9D && payload[4] == 0x01 && payload[5] == 0x2A
    {
        let w = u16::from_le_bytes([payload[6], payload[7]]) & 0x3FFF;
        let h = u16::from_le_bytes([payload[8], payload[9]]) & 0x3FFF;
        if w > 0 && h > 0 { return Some((w, h)); }
    }
    None
}
fn parse_vp8l_dimensions(payload: &[u8]) -> Option<(u16, u16, bool)> {
    if payload.len() >= 5 && payload[0] == 0x2F {
        let bits = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
        let w = ((bits & 0x3FFF) + 1) as u16;
        let h = (((bits >> 14) & 0x3FFF) + 1) as u16;
        let alpha_used = ((bits >> 28) & 1) != 0;
        if w > 0 && h > 0 { return Some((w, h, alpha_used)); }
    }
    None
}
fn parse_vp8x_header(payload: &[u8]) -> Option<(u8, u16, u16)> {
    if payload.len() < 10 { return None; }
    let flags = payload[0];
    let w_minus_1 = u32::from_le_bytes([payload[4], payload[5], payload[6], 0]);
    let h_minus_1 = u32::from_le_bytes([payload[7], payload[8], payload[9], 0]);
    let w = u16::try_from(w_minus_1.saturating_add(1)).ok()?;
    let h = u16::try_from(h_minus_1.saturating_add(1)).ok()?;
    Some((flags, w, h))
}
fn is_visual_webp_chunk(tag: &[u8; 4]) -> bool { matches!(tag, b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ANMF") }
/// Strip all `EXIF`, `XMP `, `ICCP`, prior `MYCM`, and unknown RIFF chunks from `webp_bytes`,
pub fn sanitize_webp_and_embed_media_metadata(
    webp_bytes: &[u8], author_root_id: [u8; 32], timestamp_unix_s: u64,
) -> Result<(Vec<u8>, MediaWebpMetadata, usize), UiError> {
    if webp_bytes.len() < 12 || &webp_bytes[0..4] != b"RIFF" || &webp_bytes[8..12] != b"WEBP" {
        return Err(UiError::InvalidIpcRequest("expected valid RIFF....WEBP container".into()));
    }
    let riff_size = u32::from_le_bytes([webp_bytes[4], webp_bytes[5], webp_bytes[6], webp_bytes[7]]) as usize;
    if riff_size < 4 { return Err(UiError::InvalidIpcRequest("WebP RIFF size smaller than WEBP header".into())); }
    let riff_end = 8usize.checked_add(riff_size).filter(|&end| end <= webp_bytes.len())
        .ok_or_else(|| UiError::InvalidIpcRequest("truncated WebP RIFF container".into()))?;
    let mut visual_chunks: Vec<([u8; 4], &[u8])> = Vec::new();
    let mut stripped_chunks = 0usize;
    let mut vp8x_flags: u8 = 0;
    let mut width: u16 = 0;
    let mut height: u16 = 0;
    let mut animated = false;
    let mut pos = 12usize;
    while pos + 8 <= riff_end {
        let tag: [u8; 4] = [webp_bytes[pos], webp_bytes[pos + 1], webp_bytes[pos + 2], webp_bytes[pos + 3]];
        let chunk_len = u32::from_le_bytes([webp_bytes[pos + 4], webp_bytes[pos + 5], webp_bytes[pos + 6], webp_bytes[pos + 7]]) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start.checked_add(chunk_len).filter(|&end| end <= riff_end)
            .ok_or_else(|| UiError::InvalidIpcRequest("truncated WebP RIFF chunk".into()))?;
        let payload = &webp_bytes[payload_start..payload_end];
        if &tag == b"VP8X" {
            if let Some((flags, w, h)) = parse_vp8x_header(payload) { vp8x_flags |= flags & 0x12; if w > 0 && h > 0 { width = w; height = h; } }
        } else if is_visual_webp_chunk(&tag) {
            if &tag == b"ANIM" || &tag == b"ANMF" {
                animated = true;
                vp8x_flags |= 0x02;
            } else if &tag == b"ALPH" { vp8x_flags |= 0x10; } else if &tag == b"VP8 " && (width == 0 || height == 0) {
                if let Some((w, h)) = parse_vp8_dimensions(payload) { width = w; height = h; }
            } else if &tag == b"VP8L" {
                if let Some((w, h, alpha_used)) = parse_vp8l_dimensions(payload) {
                    if width == 0 || height == 0 { width = w; height = h; }
                    if alpha_used { vp8x_flags |= 0x10; }
                }
            }
            visual_chunks.push((tag, payload));
        } else { stripped_chunks += 1; }
        let padded_end = payload_end.saturating_add(chunk_len & 1);
        pos = padded_end.min(riff_end);
    }
    if visual_chunks.is_empty() { return Err(UiError::InvalidIpcRequest("WebP container has no visual chunks".into())); }
    if width == 0 || height == 0 { width = 2; height = 2; }
    if animated { vp8x_flags |= 0x02; }
    vp8x_flags &= 0x12;
    let visual_blake3 = compute_visual_chunks_blake3(&visual_chunks);
    let metadata = MediaWebpMetadata { version: 1, visual_blake3, author_root_id, timestamp_unix_s, width, height, animated, };
    let mut media_cbor = Vec::new();
    ciborium::into_writer(&metadata, &mut media_cbor).map_err(|e| UiError::InvalidIpcRequest(format!("encode MYCM metadata: {e}")))?;
    let mut out = Vec::with_capacity(webp_bytes.len() + media_cbor.len() + 32);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(b"WEBP");
    let w_m1 = (u32::from(width.saturating_sub(1))).to_le_bytes();
    let h_m1 = (u32::from(height.saturating_sub(1))).to_le_bytes();
    out.extend_from_slice(b"VP8X");
    out.extend_from_slice(&10u32.to_le_bytes());
    out.push(vp8x_flags);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&w_m1[..3]);
    out.extend_from_slice(&h_m1[..3]);
    for (tag, payload) in &visual_chunks {
        out.extend_from_slice(tag);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if (payload.len() & 1) == 1 { out.push(0); }
    }
    out.extend_from_slice(&MEDIA_RIFF_FOURCC);
    out.extend_from_slice(&(media_cbor.len() as u32).to_le_bytes());
    out.extend_from_slice(&media_cbor);
    if (media_cbor.len() & 1) == 1 { out.push(0); }
    let riff_payload_len = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&riff_payload_len.to_le_bytes());
    Ok((out, metadata, stripped_chunks))
}
/// Extract and verify [`MediaWebpMetadata`] from a RIFF `WEBP` byte stream.
#[must_use] pub fn extract_media_webp_metadata(webp_bytes: &[u8]) -> Option<MediaWebpMetadata> {
    if webp_bytes.len() < 12 || &webp_bytes[0..4] != b"RIFF" || &webp_bytes[8..12] != b"WEBP" { return None; }
    let riff_size = u32::from_le_bytes([webp_bytes[4], webp_bytes[5], webp_bytes[6], webp_bytes[7]]) as usize;
    if riff_size < 4 { return None; }
    let riff_end = 8usize.checked_add(riff_size)?;
    if riff_end > webp_bytes.len() { return None; }
    let mut visual_chunks: Vec<([u8; 4], &[u8])> = Vec::new();
    let mut media_payload: Option<&[u8]> = None;
    let mut pos = 12usize;
    while pos + 8 <= riff_end {
        let tag: [u8; 4] = [webp_bytes[pos], webp_bytes[pos + 1], webp_bytes[pos + 2], webp_bytes[pos + 3]];
        let chunk_len = u32::from_le_bytes([webp_bytes[pos + 4], webp_bytes[pos + 5], webp_bytes[pos + 6], webp_bytes[pos + 7]]) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start.checked_add(chunk_len)?;
        if payload_end > riff_end { return None; }
        let payload = &webp_bytes[payload_start..payload_end];
        if is_visual_webp_chunk(&tag) { visual_chunks.push((tag, payload)); } else if tag == MEDIA_RIFF_FOURCC { media_payload = Some(payload); }
        let padded_end = payload_end.saturating_add(chunk_len & 1);
        pos = padded_end.min(riff_end);
    }
    let media_bytes = media_payload?;
    if visual_chunks.is_empty() { return None; }
    let meta: MediaWebpMetadata = ciborium::from_reader(media_bytes).ok()?;
    let recomputed = compute_visual_chunks_blake3(&visual_chunks);
    if !bool::from(recomputed.ct_eq(&meta.visual_blake3)) { return None; }
    Some(meta)
}
fn inspect_webp_info(bytes: &[u8]) -> Option<(u32, u32, bool)> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" { return None; }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let riff_end = 8usize.checked_add(riff_size)?.min(bytes.len());
    let mut w = 0u32;
    let mut h = 0u32;
    let mut animated = false;
    let mut pos = 12usize;
    while pos + 8 <= riff_end {
        let tag = &bytes[pos..pos + 4];
        let chunk_len = u32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]]) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start.checked_add(chunk_len)?;
        if payload_end > riff_end { break; }
        let payload = &bytes[payload_start..payload_end];
        if tag == b"VP8X" {
            if let Some((flags, vw, vh)) = parse_vp8x_header(payload) { if (flags & 0x02) != 0 { animated = true; } w = u32::from(vw); h = u32::from(vh); }
        } else if tag == b"ANIM" || tag == b"ANMF" { animated = true; } else if tag == b"VP8 " && (w == 0 || h == 0) {
            if let Some((vw, vh)) = parse_vp8_dimensions(payload) { w = u32::from(vw); h = u32::from(vh); }
        } else if tag == b"VP8L" && (w == 0 || h == 0) {
            if let Some((vw, vh, _)) = parse_vp8l_dimensions(payload) { w = u32::from(vw); h = u32::from(vh); }
        }
        pos = payload_end.saturating_add(chunk_len & 1).min(riff_end);
    }
    if w > 0 && h > 0 { Some((w, h, animated)) } else { None }
}
fn inspect_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    const PNG_SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() >= 24 && bytes[..8] == PNG_SIG && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if w > 0 && h > 0 { return Some((w, h)); }
    }
    None
}
fn inspect_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 { return None; }
    let mut pos = 2usize;
    while pos + 1 < bytes.len() {
        while pos < bytes.len() && bytes[pos] != 0xFF { pos += 1; }
        while pos < bytes.len() && bytes[pos] == 0xFF { pos += 1; }
        if pos >= bytes.len() { break; }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 || marker == 0xDA { break; }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) { continue; }
        if pos + 2 > bytes.len() { break; }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > bytes.len() { break; }
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && seg_len >= 7
        {
            let h = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
            let w = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
            if w > 0 && h > 0 { return Some((w, h)); }
        }
        pos += seg_len;
    }
    None
}
fn inspect_gif_info(bytes: &[u8]) -> Option<(u32, u32, bool)> {
    if bytes.len() < 10 || (&bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a") { return None; }
    let w = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    let h = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    if w == 0 || h == 0 { return None; }
    let frames = bytes.iter().filter(|&&b| b == 0x2C).count();
    Some((w, h, frames > 1))
}
fn inspect_bmp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 26 && &bytes[..2] == b"BM" {
        let w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
        let h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
        if w > 0 && h > 0 { return Some((w, h)); }
    }
    None
}
fn is_video_container(bytes: &[u8], filename_hint: Option<&str>) -> bool {
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" { return true; }
    if bytes.len() >= 4 && bytes[..4] == [0x1A, 0x45, 0xDF, 0xA3] { return true; }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"AVI " { return true; }
    if let Some(hint) = filename_hint {
        let clean = hint.trim().split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
        for ext in [".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"] { if clean.ends_with(ext) { return true; } }
    }
    false
}
fn estimate_gradient_entropy_q16(bytes: &[u8], src_w: u32, src_h: u32) -> u32 {
    if bytes.len() < 32 { return 16_384; }
    let start = 32.min(bytes.len() / 4);
    let sample_slice = &bytes[start..];
    let step = (sample_slice.len() / 65_536).max(1);
    let mut diff_sum: u64 = 0;
    let mut count: u64 = 0;
    let mut prev = sample_slice[0];
    let mut idx = step;
    while idx < sample_slice.len() { let cur = sample_slice[idx]; diff_sum += u64::from(cur.abs_diff(prev)); prev = cur; count += 1; idx += step; }
    if count == 0 { return 16_384; }
    let mean_diff_q8 = (diff_sum * 256) / count;
    let l1_score = ((mean_diff_q8 * 65_535) / (85 * 256)).min(65_535);
    let pixels = u64::from(src_w.max(2)) * u64::from(src_h.max(2));
    let bpp_q8 = ((bytes.len() as u64) * 256 * 8) / pixels;
    if bpp_q8 <= 64 { (l1_score / 2) as u32 } else { l1_score as u32 }
}
struct TempMediaDir { dir: PathBuf, }
impl TempMediaDir {
    fn create() -> Result<Self, UiError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mycelium-media-webp-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| UiError::InvalidIpcRequest(format!("create media temp dir: {e}")))?;
        Ok(Self { dir })
    }
}
impl Drop for TempMediaDir {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            entries.flatten().for_each(|entry| {
                let p = entry.path();
                if p.is_file() {
                    mycelium_vault::zeroize_and_remove_file(&p);
                }
            });
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
fn input_extension_for_temp(bytes: &[u8], filename_hint: Option<&str>) -> &'static str {
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" { return "mp4"; }
    if bytes.len() >= 4 && bytes[..4] == [0x1A, 0x45, 0xDF, 0xA3] { return "webm"; }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"AVI " { return "avi"; }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" { return "webp"; }
    if bytes.len() >= 8 && bytes[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] { return "png"; }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 { return "jpg"; }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") { return "gif"; }
    if bytes.len() >= 2 && &bytes[..2] == b"BM" { return "bmp"; }
    if let Some(hint) = filename_hint {
        let lower = hint.trim().to_ascii_lowercase();
        if lower.ends_with(".mp4") || lower.ends_with(".m4v") { return "mp4"; }
        if lower.ends_with(".mov") { return "mov"; }
        if lower.ends_with(".webm") { return "webm"; }
        if lower.ends_with(".mkv") { return "mkv"; }
        if lower.ends_with(".gif") { return "gif"; }
        if lower.ends_with(".png") { return "png"; }
        if lower.ends_with(".jpg") || lower.ends_with(".jpeg") { return "jpg"; }
        if lower.ends_with(".webp") { return "webp"; }
    }
    "bin"
}
fn parse_ffmpeg_video_probe(stderr: &str) -> (bool, bool, Option<(u32, u32)>) {
    let mut has_video = false;
    let mut has_audio = false;
    let mut dims: Option<(u32, u32)> = None;
    for line in stderr.lines() {
        if !line.contains("Stream #") { continue; }
        if line.contains("Video:") {
            has_video = true;
            if dims.is_none() {
                for token in line.split([',', ' ']) {
                    let clean = token.trim();
                    if let Some((w_str, h_str)) = clean.split_once('x') {
                        if let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), h_str.parse::<u32>()) {
                            if w >= 2 && h >= 2 && w <= 65_535 && h <= 65_535 { dims = Some((w, h)); break; }
                        }
                    }
                }
            }
        }
        if line.contains("Audio:") { has_audio = true; }
    }
    (has_video, has_audio, dims)
}
fn probe_media_with_ffmpeg(ffmpeg_bin: &Path, in_path: &Path) -> (bool, bool, Option<(u32, u32)>) {
    let Ok(output) = Command::new(ffmpeg_bin).arg("-nostdin").arg("-hide_banner").arg("-i").arg(in_path).output() else { return (false, false, None); };
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_ffmpeg_video_probe(&stderr)
}
#[allow(clippy::too_many_arguments)] fn run_ffmpeg_webp_pass(
    ffmpeg_bin: &Path, in_path: &Path, out_path: &Path, out_w: u32, out_h: u32, quality: u8, animated: bool, is_webp_input: bool,
) -> Result<Vec<u8>, String> {
    let scale_even = format!(
        "scale='max(2,trunc(iw*min(1,min({out_w}/iw,{out_h}/ih))/2)*2)':'max(2,trunc(ih*min(1,min({out_w}/iw,{out_h}/ih))/2)*2)':flags=lanczos"
    );
    let vf_still = scale_even.clone();
    let vf_anim = format!("fps=12,{scale_even}");
    let q_str = quality.to_string();
    let encoders: &[&str] = if animated { &["libwebp", "libwebp_anim"] } else { &["libwebp"] };
    let mut last_err = String::new();
    for encoder in encoders {
        mycelium_vault::zeroize_and_remove_file(out_path);
        let mut cmd = Command::new(ffmpeg_bin);
        cmd.arg("-nostdin").arg("-hide_banner").arg("-loglevel").arg("error").arg("-y");
        if animated { cmd.arg("-t").arg("6"); }
        if is_webp_input && !animated { cmd.arg("-f").arg("webp_pipe").arg("-c:v").arg("webp"); }
        cmd.arg("-i").arg(in_path).arg("-an").arg("-sn").arg("-dn").arg("-map_metadata").arg("-1");
        if !animated { cmd.arg("-frames:v").arg("1"); }
        cmd.arg("-vf").arg(if animated { &vf_anim } else { &vf_still }).arg("-c:v").arg(encoder).arg("-lossless")
            .arg("0").arg("-compression_level").arg("4").arg("-quality").arg(&q_str);
        if animated { cmd.arg("-loop").arg("0"); }
        cmd.arg("-f").arg("webp").arg(out_path);
        match cmd.output() {
            Ok(out) if out.status.success() => {
                if let Ok(bytes) = std::fs::read(out_path) { if !bytes.is_empty() { return Ok(bytes); } }
                last_err = "ffmpeg produced empty WebP output".to_string();
            }
            Ok(out) => { last_err = String::from_utf8_lossy(&out.stderr).trim().to_string(); }
            Err(e) => { last_err = e.to_string(); }
        }
    }
    Err(last_err)
}
fn finalize_media_output(
    webp_src: &[u8], raw_len: usize, author_root_id: [u8; 32], timestamp_unix_s: u64,
    quality: u8, extra_chunks: usize, pre_removed: usize, ffmpeg_used: bool,
) -> Result<MediaTranscodeOutput, UiError> {
    let (webp_bytes, meta, chunks) = sanitize_webp_and_embed_media_metadata(webp_src, author_root_id, timestamp_unix_s)?;
    let (width, height, animated) = (u32::from(meta.width), u32::from(meta.height), meta.animated);
    let bytes_removed = pre_removed.max(raw_len.saturating_sub(webp_bytes.len()));
    Ok(MediaTranscodeOutput { webp_bytes, metadata: meta, width, height, animated, quality, stripped_chunks: chunks.saturating_add(extra_chunks), bytes_removed, ffmpeg_used })
}
/// Transcode any supported image or silent/short video into a rate-distortion-optimal,
pub fn transcode_to_media_webp(
    raw_bytes: &[u8], filename_hint: Option<&str>, author_root_id: [u8; 32], timestamp_unix_s: u64,
    target_bytes_override: Option<u32>,
) -> Result<MediaTranscodeOutput, UiError> {
    if raw_bytes.is_empty() { return Err(UiError::InvalidIpcRequest("media payload must not be empty".into())); }
    if is_prohibited_audio_media(raw_bytes, filename_hint) { return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into())); }
    let is_webp_container = raw_bytes.len() >= 12 && &raw_bytes[0..4] == b"RIFF" && &raw_bytes[8..12] == b"WEBP";
    let webp_info = if is_webp_container { inspect_webp_info(raw_bytes) } else { None };
    if let Some((w, h, anim)) = webp_info {
        let effective_target_bytes = target_bytes_override.unwrap_or(if anim { DEFAULT_MEDIA_ANIM_TARGET_BYTES } else { DEFAULT_MEDIA_STILL_TARGET_BYTES });
        if w > 0 && h > 0 && w <= MAX_MEDIA_WEBP_DIM && h <= MAX_MEDIA_WEBP_DIM && raw_bytes.len() <= effective_target_bytes as usize
        {
            let (final_webp, meta, stripped_chunks) = sanitize_webp_and_embed_media_metadata(
                raw_bytes, author_root_id, timestamp_unix_s,
            )?;
            let bytes_removed = raw_bytes.len().saturating_sub(final_webp.len());
            return Ok(MediaTranscodeOutput {
                webp_bytes: final_webp, width: u32::from(meta.width), height: u32::from(meta.height), animated: meta.animated, quality: 80, stripped_chunks,
                bytes_removed, metadata: meta, ffmpeg_used: false,
            });
        }
    }
    let video_container = is_video_container(raw_bytes, filename_hint);
    let gif_info = inspect_gif_info(raw_bytes);
    let png_dims = inspect_png_dimensions(raw_bytes);
    let jpeg_dims = inspect_jpeg_dimensions(raw_bytes);
    let bmp_dims = inspect_bmp_dimensions(raw_bytes);
    let pre_scrubbed = if !video_container { scrub_media_metadata(raw_bytes).ok() } else { None };
    if let Some(ref sc) = pre_scrubbed {
        if sc.detected_mime.starts_with("audio/") { return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into())); }
    }
    let is_animated = video_container || gif_info.is_some_and(|(_, _, anim)| anim) || webp_info.is_some_and(|(_, _, anim)| anim);
    let mut header_dims: Option<(u32, u32)> = webp_info.map(|(w, h, _)| (w, h)).or(png_dims).or(jpeg_dims)
        .or_else(|| gif_info.map(|(w, h, _)| (w, h))).or(bmp_dims);
    let ffmpeg_opt = resolve_ffmpeg_binary();
    if let Some(ref ffmpeg_bin) = ffmpeg_opt {
        let tmp = TempMediaDir::create()?;
        let ext = input_extension_for_temp(raw_bytes, filename_hint);
        let in_path = tmp.dir.join(format!("input.{ext}"));
        let out_path = tmp.dir.join("output.webp");
        let input_for_ffmpeg = pre_scrubbed.as_ref().map_or(raw_bytes, |s| s.clean_bytes.as_slice());
        std::fs::write(&in_path, input_for_ffmpeg).map_err(|e| UiError::InvalidIpcRequest(format!("write media temp input: {e}")))?;
        if video_container || header_dims.is_none() {
            let (has_video, has_audio, probed_dims) = probe_media_with_ffmpeg(ffmpeg_bin, &in_path);
            if video_container && !has_video && has_audio { return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into())); }
            if video_container && !has_video { return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into())); }
            if header_dims.is_none() { header_dims = probed_dims; }
        }
        let (src_w, src_h) = header_dims.unwrap_or((1280, 720));
        let target_bytes = target_bytes_override.unwrap_or(if is_animated { DEFAULT_MEDIA_ANIM_TARGET_BYTES } else { DEFAULT_MEDIA_STILL_TARGET_BYTES });
        let gradient_entropy_q16 = estimate_gradient_entropy_q16(raw_bytes, src_w, src_h);
        let (mut plan_w, mut plan_h, mut plan_q) = compute_optimal_webp_pareto_plan(src_w, src_h, target_bytes, gradient_entropy_q16);
        let ffmpeg_res = run_ffmpeg_webp_pass(ffmpeg_bin, &in_path, &out_path, plan_w, plan_h, plan_q, is_animated, is_webp_container);
        if let Ok(mut encoded_webp) = ffmpeg_res {
            let limit_115 = (u64::from(target_bytes) * 115) / 100;
            let mut curr_target = target_bytes;
            for _ in 0..2 {
                if (encoded_webp.len() as u64) <= limit_115 { break; }
                let out_len = encoded_webp.len().max(1) as u64;
                let upper_target = u64::from(curr_target).max(16_384);
                let effective_target = ((u64::from(curr_target) * u64::from(target_bytes)) / out_len)
                    .clamp(16_384, upper_target) as u32;
                let (next_w, next_h, next_q) = compute_optimal_webp_pareto_plan(src_w, src_h, effective_target, gradient_entropy_q16);
                if next_w == plan_w && next_h == plan_h && next_q == plan_q { break; }
                curr_target = effective_target;
                plan_w = next_w;
                plan_h = next_h;
                plan_q = next_q;
                if let Ok(refined) = run_ffmpeg_webp_pass(
                    ffmpeg_bin, &in_path, &out_path, plan_w, plan_h, plan_q, is_animated, is_webp_container,
                ) { encoded_webp = refined; } else { break; }
            }
            return finalize_media_output(
                &encoded_webp, raw_bytes.len(), author_root_id, timestamp_unix_s,
                plan_q, pre_scrubbed.as_ref().map_or(0, |s| s.stripped_segments), pre_scrubbed.as_ref().map_or(0, |s| s.bytes_removed), true,
            );
        }
    }
    if let Some((w, h, _anim)) = webp_info {
        if w < 3000 && h < 3000 && w <= MAX_MEDIA_WEBP_DIM && h <= MAX_MEDIA_WEBP_DIM {
            return finalize_media_output(raw_bytes, raw_bytes.len(), author_root_id, timestamp_unix_s, 80, 0, 0, false);
        }
    }
    if video_container { return Err(UiError::InvalidIpcRequest("Unable to transcode video clip to Post WebP (verify video stream and ffmpeg).".into())); }
    Err(UiError::InvalidIpcRequest("Unrecognized or unsupported media format; share images or silent video clips.".into()))
}

/// Scrub metadata from JPEG, PNG, or WebP bytes in pure Rust without substituting dummy pixels.
#[must_use]
pub fn prescrub_image_bytes(raw_bytes: &[u8]) -> Option<(Vec<u8>, String, usize)> {
    let sc = scrub_media_metadata(raw_bytes).ok()?;
    if sc.detected_mime.starts_with("image/") && !sc.clean_bytes.is_empty() {
        Some((sc.clean_bytes, sc.detected_mime, sc.stripped_segments))
    } else {
        None
    }
}

fn detect_image_mime_from_magic(bytes: &[u8]) -> Option<(&'static str, bool)> {
    if bytes.len() >= 8 && bytes[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(("image/png", false));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        return Some(("image/jpeg", false));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let anim = inspect_webp_info(bytes).is_some_and(|(_, _, a)| a);
        return Some(("image/webp", anim));
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        let anim = inspect_gif_info(bytes).is_some_and(|(_, _, a)| a);
        return Some(("image/gif", anim));
    }
    if bytes.len() >= 2 && &bytes[..2] == b"BM" {
        return Some(("image/bmp", false));
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let brand = &bytes[8..12];
        if matches!(brand, b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1") {
            return Some(("image/heic", false));
        }
        if matches!(brand, b"avif" | b"avis") {
            return Some(("image/avif", false));
        }
    }
    None
}

fn clean_mime_hint(mime_hint: Option<&str>) -> Option<String> {
    let raw = mime_hint?.split(';').next()?.trim().to_ascii_lowercase();
    if raw.is_empty() || !raw.contains('/') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        None
    } else {
        Some(raw)
    }
}

fn extract_clean_extension(filename: Option<&str>) -> Option<String> {
    let base = filename?
        .trim()
        .split(['?', '#'])
        .next()?
        .rsplit(['/', '\\'])
        .next()?
        .trim();
    let (_, ext) = base.rsplit_once('.')?;
    let clean: String = ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 10 {
        None
    } else {
        Some(clean)
    }
}

fn infer_mime_from_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "heic" | "heif" => Some("image/heic"),
        "avif" => Some("image/avif"),
        "bmp" => Some("image/bmp"),
        "mp4" | "m4v" => Some("video/mp4"),
        "mov" => Some("video/quicktime"),
        "webm" => Some("video/webm"),
        "mkv" => Some("video/x-matroska"),
        "3gp" => Some("video/3gpp"),
        "avi" => Some("video/x-msvideo"),
        "pdf" => Some("application/pdf"),
        "txt" | "log" | "md" => Some("text/plain"),
        "csv" => Some("text/csv"),
        "json" => Some("application/json"),
        "zip" => Some("application/zip"),
        "gz" => Some("application/gzip"),
        "doc" => Some("application/msword"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xls" => Some("application/vnd.ms-excel"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "ppt" => Some("application/vnd.ms-powerpoint"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "flac" => Some("audio/flac"),
        "ogg" | "opus" => Some("audio/ogg"),
        "m4a" => Some("audio/mp4"),
        _ => None,
    }
}

/// Infer `"image" | "video" | "file"` from already-validated MIME / filename metadata when raw bytes are absent.
#[must_use]
pub fn infer_media_kind_from_metadata(mime: Option<&str>, filename: Option<&str>) -> &'static str {
    if let Some(m) = clean_mime_hint(mime) {
        if m.starts_with("image/") {
            return "image";
        }
        if m.starts_with("video/") {
            return "video";
        }
    }
    if let Some(ext) = extract_clean_extension(filename) {
        if let Some(m) = infer_mime_from_extension(&ext) {
            if m.starts_with("image/") {
                return "image";
            }
            if m.starts_with("video/") {
                return "video";
            }
        }
    }
    "file"
}

/// Classify an attachment into `("image" | "video" | "file", mime, animated)` from magic bytes,
/// optional MIME hint, and optional filename extension.
#[must_use]
pub fn classify_attachment_kind(
    bytes: &[u8],
    filename_hint: Option<&str>,
    mime_hint: Option<&str>,
) -> (&'static str, String, bool) {
    let hint_mime = clean_mime_hint(mime_hint);
    let ext = extract_clean_extension(filename_hint);
    let ext_mime = ext.as_deref().and_then(infer_mime_from_extension);

    // 1. Authoritative image magic bytes.
    if let Some((img_mime, anim)) = detect_image_mime_from_magic(bytes) {
        return ("image", img_mime.to_string(), anim);
    }

    // 2. ISO BMFF (`ftyp`): distinguish HEIC/AVIF (handled above), M4A audio, and MP4/MOV/3GP video.
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let brand = &bytes[8..12];
        if matches!(brand, b"M4A " | b"M4B ") {
            return ("file", "audio/mp4".to_string(), false);
        }
        if brand == b"qt  " || hint_mime.as_deref() == Some("video/quicktime") || ext.as_deref() == Some("mov") {
            return ("video", "video/quicktime".to_string(), true);
        }
        if matches!(brand, b"3gp4" | b"3gp5" | b"3gp6" | b"3g2a" | b"3g2b")
            || hint_mime.as_deref() == Some("video/3gpp")
            || ext.as_deref() == Some("3gp")
        {
            return ("video", "video/3gpp".to_string(), true);
        }
        if hint_mime.as_deref() == Some("audio/mp4") || ext.as_deref() == Some("m4a") {
            return ("file", "audio/mp4".to_string(), false);
        }
        return ("video", "video/mp4".to_string(), true);
    }

    // 3. EBML (WebM / Matroska) and AVI video containers.
    if bytes.len() >= 4 && bytes[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        let is_webm = hint_mime.as_deref() == Some("video/webm")
            || ext.as_deref() == Some("webm")
            || bytes[..bytes.len().min(96)]
                .windows(4)
                .any(|w| w.eq_ignore_ascii_case(b"webm"));
        let mime = if is_webm { "video/webm" } else { "video/x-matroska" };
        return ("video", mime.to_string(), true);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return ("video", "video/x-msvideo".to_string(), true);
    }

    // 4. Audio-only magic signatures -> "file" (rejected in posts, allowed in Messages).
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return ("file", "audio/wav".to_string(), false);
    }
    if bytes.len() >= 4 && &bytes[..4] == b"fLaC" {
        return ("file", "audio/flac".to_string(), false);
    }
    if bytes.len() >= 4 && &bytes[..4] == b"OggS" {
        return ("file", "audio/ogg".to_string(), false);
    }
    if bytes.len() >= 3 && &bytes[..3] == b"ID3" {
        return ("file", "audio/mpeg".to_string(), false);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"FORM" && (&bytes[8..12] == b"AIFF" || &bytes[8..12] == b"AIFC") {
        return ("file", "audio/aiff".to_string(), false);
    }

    // 5. Common document / archive magic signatures -> "file".
    if bytes.len() >= 5 && &bytes[..5] == b"%PDF-" {
        return ("file", "application/pdf".to_string(), false);
    }
    if bytes.len() >= 4 && (&bytes[..4] == b"PK\x03\x04" || &bytes[..4] == b"PK\x05\x06") {
        let mime = hint_mime
            .filter(|m| !m.starts_with("image/") && !m.starts_with("video/"))
            .or_else(|| ext_mime.map(ToString::to_string))
            .unwrap_or_else(|| "application/zip".to_string());
        return ("file", mime, false);
    }
    if bytes.len() >= 2 && bytes[..2] == [0x1F, 0x8B] {
        return ("file", "application/gzip".to_string(), false);
    }

    // 6. Video MIME/extension fallback (for synthetic/unusual video streams without standard ftyp).
    let is_video_hint = hint_mime.as_deref().is_some_and(|m| m.starts_with("video/"))
        || matches!(ext.as_deref(), Some("mp4" | "mov" | "webm" | "mkv" | "3gp" | "avi" | "m4v"));
    if is_video_hint {
        let mime = hint_mime
            .filter(|m| m.starts_with("video/"))
            .or_else(|| ext_mime.filter(|m| m.starts_with("video/")).map(ToString::to_string))
            .unwrap_or_else(|| "video/mp4".to_string());
        return ("video", mime, true);
    }

    // 7. Anything else is a general "file" (never let non-image bytes masquerade as "image").
    let file_mime = hint_mime
        .filter(|m| !m.starts_with("image/") && !m.starts_with("video/"))
        .or_else(|| ext_mime.filter(|m| !m.starts_with("image/") && !m.starts_with("video/")).map(ToString::to_string))
        .unwrap_or_else(|| {
            if std::str::from_utf8(bytes).is_ok() {
                "text/plain".to_string()
            } else {
                "application/octet-stream".to_string()
            }
        });
    ("file", file_mime, false)
}

fn default_filename_for_kind_mime(kind: &str, mime: &str) -> &'static str {
    match kind {
        "image" => match mime {
            "image/jpeg" => "photo.jpg",
            "image/png" => "photo.png",
            "image/gif" => "photo.gif",
            "image/heic" | "image/heif" => "photo.heic",
            "image/avif" => "photo.avif",
            "image/bmp" => "photo.bmp",
            _ => "photo.webp",
        },
        "video" => match mime {
            "video/webm" => "video.webm",
            "video/quicktime" => "video.mov",
            "video/x-matroska" => "video.mkv",
            "video/3gpp" => "video.3gp",
            "video/x-msvideo" => "video.avi",
            _ => "video.mp4",
        },
        _ => match mime {
            "application/pdf" => "attachment.pdf",
            "text/plain" => "attachment.txt",
            "application/zip" => "attachment.zip",
            "application/json" => "attachment.json",
            _ => "attachment.bin",
        },
    }
}

/// Sanitize an untrusted attachment filename (basename only, strip separators/controls, max 128 chars).
#[must_use]
pub fn sanitize_attachment_filename(raw: Option<&str>, kind: &str, mime: &str) -> String {
    let fallback = default_filename_for_kind_mime(kind, mime);
    let candidate = raw
        .unwrap_or("")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let mut cleaned: String = candidate
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '\0')
        .collect();
    cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        cleaned = fallback.to_string();
    }
    if kind == "image" && mime == "image/webp" {
        cleaned = normalize_filename_to_webp(&cleaned);
    }
    if cleaned.chars().count() > 128 {
        if let Some((stem, ext)) = cleaned.rsplit_once('.') {
            if !stem.is_empty() && ext.chars().count() <= 12 {
                let keep_stem = 128usize.saturating_sub(ext.chars().count() + 1);
                let trunc_stem: String = stem.chars().take(keep_stem.max(1)).collect();
                cleaned = format!("{trunc_stem}.{ext}");
            } else {
                cleaned = cleaned.chars().take(128).collect();
            }
        } else {
            cleaned = cleaned.chars().take(128).collect();
        }
    }
    if validate_asset_path(&cleaned).is_ok() {
        cleaned
    } else {
        fallback.to_string()
    }
}

/// Verify that `bytes` fits within the post-compression `12 MiB` (`MAX_INLINE_MEDIA_SYNC_BYTES`)
/// network wire ceiling using `MYZ9` compression, returning the compressed wire length on success.
pub fn compressed_wire_size_ok(bytes: &[u8]) -> Result<usize, UiError> {
    let compressed = crate::constellation::compress_myz9_zeroizing(
        bytes,
        crate::constellation::MAX_SYNC_FRAME_DECOMPRESSED_BYTES,
    )
    .map_err(|_| {
        UiError::InvalidIpcRequest("Compressed attachment exceeds 12 MB network limit".into())
    })?;
    if compressed.len() > MAX_ATTACHMENT_SYNC_BYTES_KERNEL {
        return Err(UiError::InvalidIpcRequest(
            "Compressed attachment exceeds 12 MB network limit".into(),
        ));
    }
    Ok(compressed.len())
}

/// Try Media WebP transcode for an image upload; if FFmpeg is missing or fails, fall back
/// cleanly to pure-Rust pre-scrubbed (or validated raw) image bytes — NEVER `MINIMAL_VALID_VP8L_WEBP_2X2`.
pub fn scrub_or_transcode_image_for_upload(
    raw_bytes: &[u8],
    filename_hint: Option<&str>,
    mime_hint: Option<&str>,
    author_root_id: [u8; 32],
    timestamp_unix_s: u64,
) -> Result<ProcessedUploadMedia, UiError> {
    if raw_bytes.is_empty() {
        return Err(UiError::InvalidIpcRequest("Attachment is empty".into()));
    }
    if raw_bytes.len() > MAX_RAW_UPLOAD_INPUT_BYTES {
        return Err(UiError::InvalidIpcRequest("Attachment exceeds 64 MB input limit".into()));
    }
    if is_prohibited_audio_media(raw_bytes, filename_hint)
        || clean_mime_hint(mime_hint).is_some_and(|m| m.starts_with("audio/"))
    {
        return Err(UiError::InvalidIpcRequest(PROHIBITED_AUDIO_ERR_MSG.into()));
    }
    if let Ok(out) = transcode_to_media_webp(raw_bytes, filename_hint, author_root_id, timestamp_unix_s, None) {
        if !out.webp_bytes.is_empty()
            && out.webp_bytes.len() <= crate::constellation::MAX_SYNC_FRAME_DECOMPRESSED_BYTES
            && compressed_wire_size_ok(&out.webp_bytes).is_ok()
        {
            return Ok(ProcessedUploadMedia {
                bytes: out.webp_bytes,
                mime: "image/webp".to_string(),
                animated: out.animated,
                stripped_chunks: out.stripped_chunks,
            });
        }
        if let Ok(bounded) = transcode_to_media_webp(
            raw_bytes,
            filename_hint,
            author_root_id,
            timestamp_unix_s,
            Some(MAX_ATTACHMENT_SYNC_BYTES_KERNEL as u32),
        ) {
            if !bounded.webp_bytes.is_empty()
                && bounded.webp_bytes.len() <= crate::constellation::MAX_SYNC_FRAME_DECOMPRESSED_BYTES
            {
                return Ok(ProcessedUploadMedia {
                    bytes: bounded.webp_bytes,
                    mime: "image/webp".to_string(),
                    animated: bounded.animated,
                    stripped_chunks: bounded.stripped_chunks,
                });
            }
        }
    }
    if let Some((clean_bytes, detected_mime, stripped_chunks)) = prescrub_image_bytes(raw_bytes) {
        if clean_bytes.len() <= crate::constellation::MAX_SYNC_FRAME_DECOMPRESSED_BYTES {
            let animated = detected_mime == "image/webp"
                && inspect_webp_info(&clean_bytes).is_some_and(|(_, _, a)| a);
            return Ok(ProcessedUploadMedia {
                bytes: clean_bytes,
                mime: detected_mime,
                animated,
                stripped_chunks,
            });
        }
    }
    if let Some((magic_mime, animated)) = detect_image_mime_from_magic(raw_bytes) {
        return Ok(ProcessedUploadMedia {
            bytes: raw_bytes.to_vec(),
            mime: magic_mime.to_string(),
            animated,
            stripped_chunks: 0,
        });
    }
    Err(UiError::InvalidIpcRequest("Unsupported or unreadable image format.".into()))
}

/// Canonical upload processor for photos, videos, and (when `allow_any_file`) arbitrary files.
pub fn prepare_uploaded_attachment(
    bytes: &[u8],
    filename: Option<&str>,
    mime_hint: Option<&str>,
    allow_any_file: bool,
    author_root_id: [u8; 32],
    now_s: u64,
) -> Result<PreparedAttachment, UiError> {
    if bytes.is_empty() {
        return Err(UiError::InvalidIpcRequest("Attachment is empty".into()));
    }
    if bytes.len() > MAX_RAW_UPLOAD_INPUT_BYTES {
        return Err(UiError::InvalidIpcRequest("Attachment exceeds 64 MB input limit".into()));
    }
    let (kind, detected_mime, _) = classify_attachment_kind(bytes, filename, mime_hint);
    let att = match kind {
        "image" => {
            let proc_img = scrub_or_transcode_image_for_upload(
                bytes, filename, mime_hint, author_root_id, now_s,
            )?;
            let clean_name = sanitize_attachment_filename(filename, "image", &proc_img.mime);
            PreparedAttachment {
                bytes: proc_img.bytes,
                mime: proc_img.mime,
                filename: clean_name,
                kind: "image".to_string(),
                animated: proc_img.animated,
                scrubbed_exif_count: proc_img.stripped_chunks,
            }
        }
        "video" => {
            let clean_name = sanitize_attachment_filename(filename, "video", &detected_mime);
            PreparedAttachment {
                bytes: bytes.to_vec(),
                mime: detected_mime,
                filename: clean_name,
                kind: "video".to_string(),
                animated: true,
                scrubbed_exif_count: 0,
            }
        }
        _ => {
            if !allow_any_file {
                return Err(UiError::InvalidIpcRequest(
                    "Posts support photos and videos. Send files in Messages.".into(),
                ));
            }
            let clean_name = sanitize_attachment_filename(filename, "file", &detected_mime);
            PreparedAttachment {
                bytes: bytes.to_vec(),
                mime: detected_mime,
                filename: clean_name,
                kind: "file".to_string(),
                animated: false,
                scrubbed_exif_count: 0,
            }
        }
    };
    let compressed_len = compressed_wire_size_ok(&att.bytes)?;
    if !admit_attachment_payload(1, compressed_len, false, false, att.kind_code(), allow_any_file) {
        return Err(UiError::InvalidIpcRequest("Compressed attachment exceeds 12 MB network limit".into()));
    }
    Ok(att)
}
#[cfg(test)] mod tests {
    use super::*;
    fn extract_vp8_or_vp8l_chunks(webp: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
        let mut out = Vec::new();
        let riff_size = u32::from_le_bytes([webp[4], webp[5], webp[6], webp[7]]) as usize;
        let riff_end = (8 + riff_size).min(webp.len());
        let mut pos = 12usize;
        while pos + 8 <= riff_end {
            let tag = [webp[pos], webp[pos + 1], webp[pos + 2], webp[pos + 3]];
            let len = u32::from_le_bytes([webp[pos + 4], webp[pos + 5], webp[pos + 6], webp[pos + 7]]) as usize;
            let end = (pos + 8 + len).min(riff_end);
            if &tag == b"VP8 " || &tag == b"VP8L" { out.push((tag, webp[pos + 8..end].to_vec())); }
            pos = end.saturating_add(len & 1);
        }
        out
    }
    fn build_synthetic_png_rgb24(width: u32, height: u32, mut fill_row: impl FnMut(u32, &mut [u8]),) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write as _;
        fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(data);
            let mut crc = flate2::Crc::new();
            crc.update(tag);
            crc.update(data);
            out.extend_from_slice(&crc.sum().to_be_bytes());
        }
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&height.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = 2;
        push_png_chunk(&mut png, b"IHDR", &ihdr);
        let row_bytes = (width as usize) * 3;
        let mut row_buf = vec![0u8; 1 + row_bytes];
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        for y in 0..height { row_buf[0] = 0; fill_row(y, &mut row_buf[1..]); enc.write_all(&row_buf).expect("compress png row"); }
        let idat = enc.finish().expect("finish png zlib");
        push_png_chunk(&mut png, b"IDAT", &idat);
        push_png_chunk(&mut png, b"IEND", &[]);
        png
    }
    #[test] fn high_res_odd_height_2560x1957_webp_fast_path_and_rescaled_are_uncorrupted() {
        let Some(ffmpeg_bin) = resolve_ffmpeg_binary() else { return; };
        let tmp = TempMediaDir::create().expect("temp dir");
        let png_path = tmp.dir.join("odd_2560x1957.png");
        let webp_path = tmp.dir.join("odd_2560x1957.webp");
        let w = 2560u32;
        let h = 1957u32;
        let png = build_synthetic_png_rgb24(w, h, |y, row| {
            let r = ((y * 255) / h) as u8;
            let g = 180u8;
            let b = 96u8;
            for x in 0..w as usize {
                let dx = ((x / 64) ^ ((y as usize) / 64)) & 1;
                let off = x * 3;
                if dx == 0 { row[off] = r; row[off + 1] = g; row[off + 2] = b; } else { row[off] = r / 2; row[off + 1] = g / 2; row[off + 2] = b / 2; }
            }
        });
        std::fs::write(&png_path, &png).expect("write png");
        let enc = Command::new(&ffmpeg_bin).args(["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i"]).arg(&png_path)
            .args(["-c:v", "libwebp", "-lossless", "0", "-quality", "80", "-f", "webp"]).arg(&webp_path).output().expect("run ffmpeg");
        assert!(enc.status.success(), "ffmpeg failed to encode 2560x1957 webp: {}", String::from_utf8_lossy(&enc.stderr));
        let raw_webp = std::fs::read(&webp_path).expect("read encoded webp");
        let (parsed_w, parsed_h, parsed_anim) = inspect_webp_info(&raw_webp).expect("valid RIFF....WEBP");
        assert_eq!((parsed_w, parsed_h, parsed_anim), (2560, 1957, false));
        let orig_visual = extract_vp8_or_vp8l_chunks(&raw_webp);
        assert!(!orig_visual.is_empty());
        let out = transcode_to_media_webp(&raw_webp, Some("odd-photo.webp"), [0x11u8; 32], 1_750_000_000, None)
        .expect("fast-path transcode must succeed");
        assert!(!out.ffmpeg_used, "must use pure-Rust zero-generation-loss fast-path");
        assert_eq!((out.width, out.height, out.animated), (2560, 1957, false));
        assert_eq!(&out.webp_bytes[0..4], b"RIFF");
        assert_eq!(&out.webp_bytes[8..12], b"WEBP");
        assert_eq!(extract_vp8_or_vp8l_chunks(&out.webp_bytes), orig_visual, "visual chunk bytes must remain 100% intact with zero re-encoding corruption");
        let meta = extract_media_webp_metadata(&out.webp_bytes).expect("MYCM chunk present");
        assert_eq!(meta.width, 2560);
        assert_eq!(meta.height, 1957);
        let rescaled = transcode_to_media_webp(
            &raw_webp, Some("odd-photo.webp"), [0x22u8; 32], 1_750_000_001, Some(8_192),
        ).expect("rescaled odd-height webp transcode must succeed");
        assert!(rescaled.ffmpeg_used);
        assert_eq!(rescaled.width % 2, 0);
        assert_eq!(rescaled.height % 2, 0);
        assert!(rescaled.width <= MAX_MEDIA_WEBP_DIM && rescaled.height <= MAX_MEDIA_WEBP_DIM);
        assert!(extract_media_webp_metadata(&rescaled.webp_bytes).is_some());
    }

    #[test]
    fn prepare_uploaded_attachment_handles_images_videos_files_and_sanitization() {
        let png = build_synthetic_png_rgb24(16, 16, |y, row| {
            for x in 0..16usize {
                let off = x * 3;
                row[off] = (x * 15) as u8;
                row[off + 1] = (y * 15) as u8;
                row[off + 2] = 200;
            }
        });
        let img = prepare_uploaded_attachment(&png, Some("../photos/beach.png"), Some("image/png"), false, [0x33u8; 32], 1_750_000_000)
            .expect("image upload must succeed");
        assert_eq!(img.kind, "image");
        assert!(img.bytes.len() > 38, "must never substitute 38-byte 2x2 placeholder");
        assert!(matches!(img.mime.as_str(), "image/webp" | "image/png"));

        // Video bypasses FFmpeg image transcode and stays intact with real MIME.
        let mut mp4 = Vec::from(&b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x10mdat"[..]);
        mp4.extend_from_slice(b"SYNTHETIC_VIDEO_PAYLOAD");
        let vid = prepare_uploaded_attachment(&mp4, Some("C:\\Movies\\clip.mp4"), Some("video/mp4"), false, [0x33u8; 32], 1_750_000_000)
            .expect("video upload must succeed for posts");
        assert_eq!(vid.kind, "video");
        assert_eq!(vid.mime, "video/mp4");
        assert_eq!(vid.filename, "clip.mp4");
        assert!(vid.animated);
        assert_eq!(vid.bytes, mp4);

        // Arbitrary files are rejected for posts, accepted for messages, and filenames sanitized.
        let pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n";
        let post_err = prepare_uploaded_attachment(pdf, Some("../../secret/report\n.pdf"), Some("application/pdf"), false, [0x33u8; 32], 1_750_000_000)
            .unwrap_err();
        assert!(post_err.to_string().contains("Posts support photos and videos"));

        let chat_file = prepare_uploaded_attachment(pdf, Some("../../secret/report\n.pdf"), Some("application/pdf"), true, [0x33u8; 32], 1_750_000_000)
            .expect("file upload must succeed for messages");
        assert_eq!(chat_file.kind, "file");
        assert_eq!(chat_file.mime, "application/pdf");
        assert_eq!(chat_file.filename, "report.pdf");
        assert!(!chat_file.animated);
        assert_eq!(chat_file.bytes, pdf);

        // Empty, compressible > 12 MiB (accepted), incompressible > 12 MiB (rejected), and > 64 MiB raw (rejected).
        assert!(prepare_uploaded_attachment(&[], Some("a.png"), None, true, [0; 32], 1).is_err());
        let compressible_14mib = vec![0x42u8; 14 * 1024 * 1024];
        let comp_att = prepare_uploaded_attachment(&compressible_14mib, Some("big-zeros.bin"), None, true, [0; 32], 1)
            .expect("highly compressible >12 MiB attachment must pass post-compression 12 MiB wire check");
        assert_eq!(comp_att.bytes.len(), 14 * 1024 * 1024);

        let mut incompressible = vec![0u8; 13 * 1024 * 1024];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for b in &mut incompressible {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        let incomp_err = prepare_uploaded_attachment(&incompressible, Some("random.bin"), None, true, [0; 32], 1)
            .unwrap_err();
        assert!(incomp_err.to_string().contains("Compressed attachment exceeds 12 MB network limit"));

        let over_raw = vec![0x42u8; MAX_RAW_UPLOAD_INPUT_BYTES + 1];
        let raw_err = prepare_uploaded_attachment(&over_raw, Some("huge.bin"), None, true, [0; 32], 1)
            .unwrap_err();
        assert!(raw_err.to_string().contains("Attachment exceeds 64 MB input limit"));
    }
}
