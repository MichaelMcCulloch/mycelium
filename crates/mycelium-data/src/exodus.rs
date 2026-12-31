// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vampire Migration & Privacy Detox Engine (`mycelium-data::exodus`).

use std::collections::BTreeSet;

use mycelium_crypto::keyed_mac;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::blob_store::VerifiedBlobStore;
use crate::error::DataError;
use crate::verified_frontier_data::{
    exodus_blob_egress_safe_kernel, exodus_streaming_limits_ok, is_forbidden_jpeg_marker_kernel,
    is_forbidden_png_chunk_kernel, is_forbidden_webp_chunk_kernel,
};
pub use crate::verified_frontier_data::{
    MAX_EXODUS_CONTACTS, MAX_EXODUS_MEDIA_TOTAL_BYTES, MAX_EXODUS_POSTS,
};

const _: () = {
    assert!(MAX_EXODUS_CONTACTS == 16_384);
    assert!(MAX_EXODUS_POSTS == 65_536);
    assert!(MAX_EXODUS_MEDIA_TOTAL_BYTES == 64 * 1024 * 1024);
};

pub const SURVEILLANCE_QUERY_PARAMS: [&str; 10] = [
    "fbclid", "igshid", "igsh", "utm_source", "utm_medium", "utm_campaign", "utm_term",
    "utm_content", "si", "mibextid",
];
pub const PROHIBITED_AUDIO_ERR_MSG: &str =
    "Audio uploads are not supported; share images or silent video clips.";

const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const TAG_RIFF: u32 = u32::from_be_bytes(*b"RIFF");
const TAG_WEBP: u32 = u32::from_be_bytes(*b"WEBP");
const TAG_WAVE: u32 = u32::from_be_bytes(*b"WAVE");
const TAG_FLAC: u32 = u32::from_be_bytes(*b"fLaC");
const TAG_OGGS: u32 = u32::from_be_bytes(*b"OggS");
const TAG_FORM: u32 = u32::from_be_bytes(*b"FORM");
const TAG_AIFF: u32 = u32::from_be_bytes(*b"AIFF");
const TAG_AIFC: u32 = u32::from_be_bytes(*b"AIFC");
const TAG_FTYP: u32 = u32::from_be_bytes(*b"ftyp");
const TAG_M4A: u32 = u32::from_be_bytes(*b"M4A ");
const TAG_M4B: u32 = u32::from_be_bytes(*b"M4B ");
const ID3_MAGIC: [u8; 3] = *b"ID3";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExodusPlatform { Instagram, Facebook, Threads, WhatsApp, Mastodon }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubbedMedia {
    #[serde(with = "serde_bytes")]
    pub clean_bytes: Vec<u8>,
    pub detected_mime: String,
    pub stripped_segments: usize,
    pub bytes_removed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiberatedPost {
    pub platform: ExodusPlatform,
    pub author_handle: String,
    pub caption: String,
    pub timestamp_unix_s: u64,
    pub stripped_tracking_params: usize,
    pub mojibake_healed: bool,
    pub media_uris: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiberatedContact {
    pub handle: String,
    pub profile_url: Option<String>,
    pub timestamp_unix_s: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurveillanceDetoxReport {
    pub posts_liberated: usize,
    pub media_items_encrypted: usize,
    pub exif_gps_segments_stripped: usize,
    pub tracking_url_params_destroyed: usize,
    pub mojibake_strings_healed: usize,
    pub blinded_friend_matches: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsiMatchedFriend {
    pub contact: String,
    pub blinded_token: [u8; 32],
}

#[must_use]
pub fn fix_meta_mojibake(s: &str) -> String { fix_meta_mojibake_with_flag(s).0 }

fn fix_meta_mojibake_with_flag(s: &str) -> (String, bool) {
    let mut has_high = false;
    for ch in s.chars() {
        let code = ch as u32;
        if code > 0xFF { return (s.to_owned(), false); }
        has_high |= (0x80..=0xFF).contains(&code);
    }
    if !has_high { return (s.to_owned(), false); }
    let bytes: Vec<u8> = s.chars().map(|ch| ch as u8).collect();
    match std::str::from_utf8(&bytes) {
        Ok(healed) => (healed.to_owned(), healed != s),
        Err(_) => (s.to_owned(), false),
    }
}

#[must_use]
pub fn strip_surveillance_query_params(text: &str) -> (String, usize) {
    let (mut out, mut total_stripped, mut cursor) = (String::with_capacity(text.len()), 0usize, 0usize);
    while cursor < text.len() {
        let rest = &text[cursor..];
        let Some(rel_start) = find_http_scheme_offset(rest) else { out.push_str(rest); break; };
        out.push_str(&rest[..rel_start]);
        let url_start = cursor + rel_start;
        let after_start = &text[url_start..];
        let raw_end = after_start.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}')).unwrap_or(after_start.len());
        let (mut url_slice, mut trailing) = (&after_start[..raw_end], "");
        while let Some(last) = url_slice.chars().next_back() {
            if matches!(last, '.' | ',' | '!' | ';' | ':') {
                let split_at = url_slice.len() - last.len_utf8();
                trailing = &after_start[split_at..raw_end];
                url_slice = &url_slice[..split_at];
            } else { break; }
        }
        let (clean_url, stripped) = sanitize_single_url(url_slice);
        total_stripped += stripped;
        out.push_str(&clean_url);
        out.push_str(trailing);
        cursor = url_start + raw_end;
    }
    (out, total_stripped)
}

fn find_http_scheme_offset(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 7 <= bytes.len() {
        if (bytes[i..].len() >= 8 && bytes[i..i + 8].eq_ignore_ascii_case(b"https://")) || bytes[i..i + 7].eq_ignore_ascii_case(b"http://") {
            return Some(i);
        }
        i += 1;
        while i < bytes.len() && !s.is_char_boundary(i) { i += 1; }
    }
    None
}

fn sanitize_single_url(url: &str) -> (String, usize) {
    let Some(q_idx) = url.find('?') else { return (url.to_owned(), 0); };
    let (base, after_q) = (&url[..q_idx], &url[q_idx + 1..]);
    let (query, fragment) = after_q.find('#').map_or((after_q, ""), |f| (&after_q[..f], &after_q[f..]));
    let (mut kept, mut stripped) = (Vec::new(), 0usize);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        if SURVEILLANCE_QUERY_PARAMS.contains(&key.as_str()) { stripped += 1; } else { kept.push(pair); }
    }
    let mut rebuilt = String::with_capacity(url.len());
    rebuilt.push_str(base);
    if !kept.is_empty() { rebuilt.push('?'); rebuilt.push_str(&kept.join("&")); }
    rebuilt.push_str(fragment);
    (rebuilt, stripped)
}

#[inline] fn read_u32_be(b: &[u8], off: usize) -> u32 { u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) }
#[inline] fn read_u32_le(b: &[u8], off: usize) -> u32 { u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) }

pub fn scrub_media_into_checked(raw: &[u8], out: &mut [u8]) -> Option<(&'static str, usize, usize)> {
    scrub_media_into(raw, out).ok()
}

pub fn scrub_media_into(raw: &[u8], out: &mut [u8]) -> Result<(&'static str, usize, usize), &'static str> {
    if out.len() < raw.len() { return Err("output buffer smaller than input media"); }
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xD8 {
        if raw.len() < 4 { return Err("invalid JPEG SOI header"); }
        let (len, stripped) = scrub_jpeg_into(raw, out)?;
        return Ok(("image/jpeg", len, stripped));
    }
    if raw.starts_with(&PNG_MAGIC) {
        let (len, stripped) = scrub_png_into(raw, out)?;
        return Ok(("image/png", len, stripped));
    }
    if raw.len() >= 12 && read_u32_be(raw, 0) == TAG_RIFF && read_u32_be(raw, 8) == TAG_WEBP {
        let riff_size = read_u32_le(raw, 4) as usize;
        if riff_size < 4 { return Err("WebP RIFF size < 4"); }
        let riff_end = 8usize.checked_add(riff_size).ok_or("WebP RIFF size overflow")?;
        if riff_end > raw.len() { return Err("truncated WebP RIFF container"); }
        let (len, stripped) = scrub_webp_into(raw, riff_end, out)?;
        return Ok(("image/webp", len, stripped));
    }
    Err("unrecognized or unsupported raster media header")
}

#[must_use]
pub fn is_prohibited_audio_media(bytes: &[u8], filename_hint: Option<&str>) -> bool {
    if let Some(hint) = filename_hint {
        let clean = hint.trim().split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
        if [".mp3", ".wav", ".flac", ".ogg", ".opus", ".m4a", ".aac", ".wma", ".aiff"].iter().any(|ext| clean.ends_with(ext)) {
            return true;
        }
    }
    (bytes.len() >= 12 && read_u32_be(bytes, 0) == TAG_RIFF && read_u32_be(bytes, 8) == TAG_WAVE)
        || (bytes.len() >= 4 && matches!(read_u32_be(bytes, 0), TAG_FLAC | TAG_OGGS))
        || bytes.starts_with(&ID3_MAGIC)
        || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0 && bytes[1] != 0xD8)
        || (bytes.len() >= 12 && read_u32_be(bytes, 0) == TAG_FORM && matches!(read_u32_be(bytes, 8), TAG_AIFF | TAG_AIFC))
        || (bytes.len() >= 12 && read_u32_be(bytes, 4) == TAG_FTYP && matches!(read_u32_be(bytes, 8), TAG_M4A | TAG_M4B))
}

pub fn scrub_media_metadata(raw: &[u8]) -> Result<ScrubbedMedia, DataError> {
    if (raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xD8)
        || raw.starts_with(&PNG_MAGIC)
        || (raw.len() >= 12 && read_u32_be(raw, 0) == TAG_RIFF && read_u32_be(raw, 8) == TAG_WEBP)
    {
        let mut buf = vec![0u8; raw.len()];
        let (mime, out_len, stripped_segments) = scrub_media_into(raw, &mut buf).map_err(|m| DataError::MediaScrub(m.to_owned()))?;
        buf.truncate(out_len);
        return Ok(ScrubbedMedia { clean_bytes: buf, detected_mime: mime.to_owned(), stripped_segments, bytes_removed: raw.len().saturating_sub(out_len) });
    }
    let audio_mime = if raw.len() >= 12 && read_u32_be(raw, 0) == TAG_RIFF && read_u32_be(raw, 8) == TAG_WAVE { Some("audio/wav") }
        else if raw.len() >= 4 && read_u32_be(raw, 0) == TAG_FLAC { Some("audio/flac") }
        else if raw.len() >= 4 && read_u32_be(raw, 0) == TAG_OGGS { Some("audio/ogg") }
        else { None };
    if let Some(mime) = audio_mime {
        return Ok(ScrubbedMedia { clean_bytes: raw.to_vec(), detected_mime: mime.to_owned(), stripped_segments: 0, bytes_removed: 0 });
    }
    let mut trimmed = raw;
    while let Some((first, rest)) = trimmed.split_first() { if first.is_ascii_whitespace() { trimmed = rest; } else { break; } }
    let starts_ci = |p: &[u8]| trimmed.len() >= p.len() && trimmed[..p.len()].eq_ignore_ascii_case(p);
    if (starts_ci(b"<svg") || starts_ci(b"<?xml")) && find_ascii_ci(trimmed, b"<svg").is_some() && std::str::from_utf8(raw).is_ok() {
        return Ok(scrub_svg(raw));
    }
    Err(DataError::MediaScrub("unrecognized or unsupported media header".into()))
}

fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() { return Some(0); }
    if haystack.len() < needle.len() { return None; }
    (0..=haystack.len() - needle.len()).find(|&i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

fn push_bytes(out: &mut [u8], out_len: &mut usize, bytes: &[u8], err: &'static str) -> Result<(), &'static str> {
    if *out_len + bytes.len() > out.len() { return Err(err); }
    out[*out_len..*out_len + bytes.len()].copy_from_slice(bytes);
    *out_len += bytes.len();
    Ok(())
}

fn scrub_jpeg_into(raw: &[u8], out: &mut [u8]) -> Result<(usize, usize), &'static str> {
    out[0..2].copy_from_slice(&[0xFF, 0xD8]);
    let (mut out_len, mut pos, mut stripped, mut saw_eoi, mut in_scan, mut copy_rem) = (2usize, 2usize, 0usize, false, false, 0usize);
    while pos < raw.len() {
        if copy_rem > 0 {
            push_bytes(out, &mut out_len, &[raw[pos]], "JPEG overflow")?;
            pos += 1; copy_rem -= 1; continue;
        }
        if in_scan {
            let b = raw[pos];
            if b != 0xFF { push_bytes(out, &mut out_len, &[b], "JPEG overflow")?; pos += 1; continue; }
            let next_pos = pos.checked_add(1).ok_or("JPEG offset overflow")?;
            if next_pos >= raw.len() { return Err("truncated JPEG entropy scan"); }
            let next = raw[next_pos];
            if next == 0x00 || (0xD0..=0xD7).contains(&next) { push_bytes(out, &mut out_len, &[0xFF, next], "JPEG overflow")?; pos += 2; }
            else if next == 0xFF { push_bytes(out, &mut out_len, &[0xFF], "JPEG overflow")?; pos += 1; }
            else if next == 0xD9 { push_bytes(out, &mut out_len, &[0xFF, 0xD9], "JPEG overflow")?; saw_eoi = true; break; }
            else { in_scan = false; }
            continue;
        }
        if raw[pos] != 0xFF { return Err("expected JPEG 0xFF marker"); }
        pos += 1;
        if pos >= raw.len() { return Err("truncated JPEG marker"); }
        if raw[pos] == 0xFF { continue; }
        let marker = raw[pos]; pos += 1;
        if marker == 0xD9 { push_bytes(out, &mut out_len, &[0xFF, 0xD9], "JPEG overflow")?; saw_eoi = true; break; }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            push_bytes(out, &mut out_len, &[0xFF, marker], "JPEG overflow")?; continue;
        }
        if pos.checked_add(2).is_none_or(|e| e > raw.len()) { return Err("truncated JPEG segment len"); }
        let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if seg_len < 2 || pos.checked_add(seg_len).is_none_or(|e| e > raw.len()) { return Err("invalid or truncated JPEG segment"); }
        if marker == 0xDA {
            push_bytes(out, &mut out_len, &[0xFF, 0xDA], "JPEG overflow")?; copy_rem = seg_len; in_scan = true;
        } else if is_forbidden_jpeg_marker_kernel(marker) {
            stripped += 1; pos += seg_len;
        } else {
            push_bytes(out, &mut out_len, &[0xFF, marker], "JPEG overflow")?; copy_rem = seg_len;
        }
    }
    if !saw_eoi { return Err("JPEG missing EOI"); }
    Ok((out_len, stripped))
}

fn scrub_png_into(raw: &[u8], out: &mut [u8]) -> Result<(usize, usize), &'static str> {
    out[..8].copy_from_slice(&PNG_MAGIC);
    let (mut out_len, mut pos, mut stripped, mut saw_ihdr, mut saw_iend, mut copy_rem) = (8usize, 8usize, 0usize, false, false, 0usize);
    while pos < raw.len() {
        if copy_rem > 0 {
            push_bytes(out, &mut out_len, &[raw[pos]], "PNG overflow")?;
            pos += 1; copy_rem -= 1;
            if copy_rem == 0 && saw_iend { break; }
            continue;
        }
        if pos.checked_add(8).is_none_or(|e| e > raw.len()) { return Err("truncated PNG chunk header"); }
        let (chunk_len, chunk_tag) = (read_u32_be(raw, pos) as usize, read_u32_be(raw, pos + 4));
        let total = chunk_len.checked_add(12).ok_or("PNG size overflow")?;
        let chunk_end = pos.checked_add(total).ok_or("PNG end overflow")?;
        if chunk_end > raw.len() { return Err("truncated PNG payload"); }
        if !saw_ihdr {
            if chunk_tag != u32::from_be_bytes(*b"IHDR") { return Err("PNG missing leading IHDR"); }
            saw_ihdr = true;
        }
        if chunk_tag == u32::from_be_bytes(*b"IEND") { saw_iend = true; }
        if is_forbidden_png_chunk_kernel(chunk_tag) {
            stripped += 1; pos = chunk_end; if saw_iend { break; }
        } else { copy_rem = total; }
    }
    if !saw_ihdr || !saw_iend || copy_rem > 0 { return Err("PNG missing IHDR or IEND"); }
    Ok((out_len, stripped))
}

fn scrub_webp_into(raw: &[u8], riff_end: usize, out: &mut [u8]) -> Result<(usize, usize), &'static str> {
    out[..4].copy_from_slice(&TAG_RIFF.to_be_bytes());
    out[8..12].copy_from_slice(&TAG_WEBP.to_be_bytes());
    let (mut out_len, mut pos, mut stripped, mut copy_rem, mut vp8x_off) = (12usize, 12usize, 0usize, 0usize, None);
    while pos < riff_end {
        if copy_rem > 0 {
            if out_len >= out.len() { return Err("WebP overflow"); }
            out[out_len] = raw[pos];
            if vp8x_off == Some(out_len) { out[out_len] &= !(0x08 | 0x04); vp8x_off = None; }
            out_len += 1; pos += 1; copy_rem -= 1; continue;
        }
        let hdr_end = pos.checked_add(8).ok_or("WebP header overflow")?;
        if hdr_end > riff_end { return Err("truncated WebP chunk header"); }
        let (tag, sz) = (read_u32_be(raw, pos), read_u32_le(raw, pos + 4) as usize);
        let padded = sz.checked_add(sz & 1).ok_or("WebP padding overflow")?;
        let chunk_end = hdr_end.checked_add(padded).ok_or("WebP end overflow")?;
        if chunk_end > riff_end { return Err("truncated WebP chunk payload"); }
        if is_forbidden_webp_chunk_kernel(tag) { stripped += 1; pos = chunk_end; }
        else {
            if tag == u32::from_be_bytes(*b"VP8X") && sz >= 1 { vp8x_off = Some(out_len + 8); }
            copy_rem = 8 + padded;
        }
    }
    let new_riff = u32::try_from(out_len.saturating_sub(8)).map_err(|_| "WebP RIFF overflow")?;
    out[4..8].copy_from_slice(&new_riff.to_le_bytes());
    Ok((out_len, stripped))
}

fn scrub_svg(raw: &[u8]) -> ScrubbedMedia {
    let (mut out, mut stripped, mut cursor) = (Vec::with_capacity(raw.len()), 0usize, 0usize);
    while cursor < raw.len() {
        let Some(rel) = find_ascii_ci(&raw[cursor..], b"<metadata") else { out.extend_from_slice(&raw[cursor..]); break; };
        let abs = cursor + rel;
        out.extend_from_slice(&raw[cursor..abs]);
        stripped += 1;
        if let Some(end) = find_ascii_ci(&raw[abs..], b"</metadata>") { cursor = abs + end + 11; }
        else if let Some(sc) = find_ascii_ci(&raw[abs..], b"/>") { cursor = abs + sc + 2; }
        else { break; }
    }
    ScrubbedMedia { bytes_removed: raw.len().saturating_sub(out.len()), clean_bytes: out, detected_mime: "image/svg+xml".to_owned(), stripped_segments: stripped }
}

#[must_use] pub fn normalize_psi_identifier(s: &str) -> String { s.trim().trim_start_matches('@').to_lowercase() }

#[must_use]
pub fn compute_blinded_friend_token(k_cohort_psi: &[u8; 32], handle_or_contact: &str) -> [u8; 32] {
    keyed_mac(k_cohort_psi, normalize_psi_identifier(handle_or_contact).as_bytes())
}

#[derive(Clone)]
pub struct CohortRendezvousPsi { k_cohort_psi: Zeroizing<[u8; 32]> }

impl CohortRendezvousPsi {
    #[must_use] pub fn new(k_cohort_psi: [u8; 32]) -> Self { Self { k_cohort_psi: Zeroizing::new(k_cohort_psi) } }
    #[must_use] pub fn compute_token(&self, h: &str) -> [u8; 32] { compute_blinded_friend_token(&self.k_cohort_psi, h) }
    #[must_use] pub fn match_migrating_friends(&self, local: &[String], peer_tokens: &[[u8; 32]]) -> Vec<PsiMatchedFriend> {
        match_migrating_friends(&self.k_cohort_psi, local, peer_tokens)
    }
}

#[must_use]
pub fn match_migrating_friends(k_cohort_psi: &[u8; 32], local_contacts: &[String], peer_tokens: &[[u8; 32]]) -> Vec<PsiMatchedFriend> {
    let peer_set: BTreeSet<[u8; 32]> = peer_tokens.iter().copied().collect();
    let (mut matched, mut seen) = (Vec::new(), BTreeSet::new());
    for c in local_contacts {
        let token = compute_blinded_friend_token(k_cohort_psi, c);
        if peer_set.contains(&token) && seen.insert(token) { matched.push(PsiMatchedFriend { contact: c.clone(), blinded_token: token }); }
    }
    matched
}

#[derive(Clone, Debug, Default)]
pub struct ExodusImporter {
    posts: Vec<LiberatedPost>,
    contacts: Vec<LiberatedContact>,
    scrubbed_media: Vec<ScrubbedMedia>,
    encrypted_media_roots: Vec<[u8; 32]>,
    total_media_bytes: usize,
    report: SurveillanceDetoxReport,
}

impl ExodusImporter {
    #[must_use] pub fn new() -> Self { Self::default() }
    #[must_use] pub fn report(&self) -> &SurveillanceDetoxReport { &self.report }
    #[must_use] pub fn posts(&self) -> &[LiberatedPost] { &self.posts }
    #[must_use] pub fn contacts(&self) -> &[LiberatedContact] { &self.contacts }
    #[must_use] pub fn scrubbed_media(&self) -> &[ScrubbedMedia] { &self.scrubbed_media }
    #[must_use] pub fn encrypted_media_roots(&self) -> &[[u8; 32]] { &self.encrypted_media_roots }
    #[must_use] pub const fn total_media_bytes(&self) -> usize { self.total_media_bytes }

    #[must_use]
    pub fn is_within_limits(&self) -> bool {
        exodus_streaming_limits_ok(
            self.contacts.len(),
            self.posts.len(),
            self.total_media_bytes,
        )
    }

    fn sanitize_text(&mut self, raw: &str) -> (String, usize, bool) {
        let (healed, mojibake_healed) = fix_meta_mojibake_with_flag(raw);
        if mojibake_healed { self.report.mojibake_strings_healed += 1; }
        let (clean, stripped_params) = strip_surveillance_query_params(&healed);
        self.report.tracking_url_params_destroyed += stripped_params;
        (clean, stripped_params, mojibake_healed)
    }

    pub fn import_meta_json(&mut self, json_str: &str, platform: ExodusPlatform) -> Result<(Vec<LiberatedPost>, Vec<LiberatedContact>), DataError> {
        let val: serde_json::Value = serde_json::from_str(json_str).map_err(|e| DataError::ExodusImport(format!("invalid Meta JSON: {e}")))?;
        let saved_report = self.report.clone();
        let (mut posts_out, mut contacts_out) = (Vec::new(), Vec::new());
        let def_author = val.get("username").or_else(|| val.get("author")).and_then(|v| v.as_str())
            .map(|s| self.sanitize_text(s).0).unwrap_or_else(|| "self".to_owned());
        let res: Result<(), DataError> = match &val {
            serde_json::Value::Array(items) => items.iter().try_for_each(|it| {
                self.extract_meta_item(it, platform, &def_author, &mut posts_out, &mut contacts_out)
            }),
            serde_json::Value::Object(map) => {
                let mut ok = Ok(());
                for k in ["posts", "ig_profile_picture", "relationships_followers", "relationships_following", "followers"] {
                    if let Some(arr) = map.get(k).and_then(|v| v.as_array()) {
                        for it in arr {
                            if let Err(e) = self.extract_meta_item(it, platform, &def_author, &mut posts_out, &mut contacts_out) {
                                ok = Err(e);
                                break;
                            }
                        }
                    }
                    if ok.is_err() {
                        break;
                    }
                }
                if ok.is_ok() && (map.contains_key("media") || map.contains_key("title") || map.contains_key("string_list_data")) {
                    ok = self.extract_meta_item(&val, platform, &def_author, &mut posts_out, &mut contacts_out);
                }
                ok
            }
            _ => Err(DataError::ExodusImport("Meta JSON root must be array or object".into())),
        };
        if let Err(err) = res {
            self.report = saved_report;
            return Err(err);
        }
        self.report.posts_liberated += posts_out.len();
        self.posts.extend(posts_out.clone());
        self.contacts.extend(contacts_out.clone());
        Ok((posts_out, contacts_out))
    }

    fn extract_meta_item(
        &mut self,
        item: &serde_json::Value,
        platform: ExodusPlatform,
        def_author: &str,
        posts_out: &mut Vec<LiberatedPost>,
        contacts_out: &mut Vec<LiberatedContact>,
    ) -> Result<(), DataError> {
        if let Some(sld) = item.get("string_list_data").and_then(|v| v.as_array()) {
            for e in sld {
                if let Some(raw_h) = e.get("value").and_then(|v| v.as_str()) {
                    let next_contacts = self
                        .contacts
                        .len()
                        .saturating_add(contacts_out.len())
                        .saturating_add(1);
                    let cur_posts = self.posts.len().saturating_add(posts_out.len());
                    if !exodus_streaming_limits_ok(next_contacts, cur_posts, self.total_media_bytes) {
                        return Err(DataError::ExodusImport(format!(
                            "Exodus contact import exceeds MAX_EXODUS_CONTACTS ({MAX_EXODUS_CONTACTS})"
                        )));
                    }
                    contacts_out.push(LiberatedContact {
                        handle: self.sanitize_text(raw_h).0,
                        profile_url: e.get("href").and_then(|v| v.as_str()).map(|u| self.sanitize_text(u).0),
                        timestamp_unix_s: e.get("timestamp").and_then(|v| v.as_u64()),
                    });
                }
            }
        }
        let author = item.get("author").and_then(|v| v.as_str()).map(|a| self.sanitize_text(a).0).unwrap_or_else(|| def_author.to_owned());
        let (mut media_uris, mut fb_title, mut fb_ts) = (Vec::new(), None, None);
        if let Some(media) = item.get("media").and_then(|v| v.as_array()) {
            for m in media {
                if let Some(u) = m.get("uri").and_then(|v| v.as_str()) { media_uris.push(u.to_owned()); }
                fb_title = fb_title.or_else(|| m.get("title").and_then(|v| v.as_str()));
                fb_ts = fb_ts.or_else(|| m.get("creation_timestamp").and_then(|v| v.as_u64()));
            }
        }
        let ts = item.get("creation_timestamp").and_then(|v| v.as_u64()).or(fb_ts).unwrap_or(0);
        let raw_cap_opt = item.get("title").and_then(|v| v.as_str()).or(fb_title);
        if raw_cap_opt.is_some() || !media_uris.is_empty() {
            let cur_contacts = self.contacts.len().saturating_add(contacts_out.len());
            let next_posts = self
                .posts
                .len()
                .saturating_add(posts_out.len())
                .saturating_add(1);
            if !exodus_streaming_limits_ok(cur_contacts, next_posts, self.total_media_bytes) {
                return Err(DataError::ExodusImport(format!(
                    "Exodus post import exceeds MAX_EXODUS_POSTS ({MAX_EXODUS_POSTS})"
                )));
            }
            if let Some(raw_cap) = raw_cap_opt {
                let (caption, stripped_tracking_params, mojibake_healed) = self.sanitize_text(raw_cap);
                posts_out.push(LiberatedPost { platform, author_handle: author, caption, timestamp_unix_s: ts, stripped_tracking_params, mojibake_healed, media_uris });
            } else {
                posts_out.push(LiberatedPost { platform, author_handle: author, caption: String::new(), timestamp_unix_s: ts, stripped_tracking_params: 0, mojibake_healed: false, media_uris });
            }
        }
        Ok(())
    }

    pub fn import_whatsapp_txt(&mut self, txt: &str) -> Result<Vec<LiberatedPost>, DataError> {
        let mut raw_entries: Vec<(u64, String, String)> = Vec::new();
        for line in txt.lines().map(|l| l.trim_end_matches('\r')) {
            if let Some(parsed) = parse_whatsapp_line(line) {
                let next_posts = self
                    .posts
                    .len()
                    .saturating_add(raw_entries.len())
                    .saturating_add(1);
                if !exodus_streaming_limits_ok(
                    self.contacts.len(),
                    next_posts,
                    self.total_media_bytes,
                ) {
                    return Err(DataError::ExodusImport(format!(
                        "Exodus WhatsApp import exceeds MAX_EXODUS_POSTS ({MAX_EXODUS_POSTS})"
                    )));
                }
                raw_entries.push(parsed);
            } else if !line.is_empty()
                && let Some(last) = raw_entries.last_mut()
            {
                last.2.push('\n');
                last.2.push_str(line);
            }
        }
        if raw_entries.is_empty() { return Err(DataError::ExodusImport("no WhatsApp chat messages recognized".into())); }
        let mut posts_out = Vec::with_capacity(raw_entries.len());
        for (ts, raw_a, raw_b) in raw_entries {
            let (author_handle, _, ah) = self.sanitize_text(&raw_a);
            let (caption, stripped_tracking_params, bh) = self.sanitize_text(&raw_b);
            posts_out.push(LiberatedPost { platform: ExodusPlatform::WhatsApp, author_handle, caption, timestamp_unix_s: ts, stripped_tracking_params, mojibake_healed: ah || bh, media_uris: Vec::new() });
        }
        self.report.posts_liberated += posts_out.len();
        self.posts.extend(posts_out.clone());
        Ok(posts_out)
    }

    pub fn import_mastodon_outbox_json(&mut self, json_str: &str) -> Result<Vec<LiberatedPost>, DataError> {
        let val: serde_json::Value = serde_json::from_str(json_str).map_err(|e| DataError::ExodusImport(format!("invalid Mastodon JSON: {e}")))?;
        let items = val.get("orderedItems").and_then(|v| v.as_array()).ok_or_else(|| DataError::ExodusImport("missing orderedItems".into()))?;
        let saved_report = self.report.clone();
        let mut posts_out = Vec::new();
        for item in items {
            if item.get("type").and_then(|v| v.as_str()) != Some("Create") { continue; }
            let Some(obj) = item.get("object").and_then(|v| v.as_object()) else { continue; };
            if !matches!(obj.get("type").and_then(|v| v.as_str()).unwrap_or("Note"), "Note" | "Article") { continue; }
            let next_posts = self
                .posts
                .len()
                .saturating_add(posts_out.len())
                .saturating_add(1);
            if !exodus_streaming_limits_ok(
                self.contacts.len(),
                next_posts,
                self.total_media_bytes,
            ) {
                self.report = saved_report;
                return Err(DataError::ExodusImport(format!(
                    "Exodus Mastodon import exceeds MAX_EXODUS_POSTS ({MAX_EXODUS_POSTS})"
                )));
            }
            let stripped_html = strip_basic_html_preserving_links(obj.get("content").and_then(|v| v.as_str()).unwrap_or(""));
            let (caption, stripped_tracking_params, mojibake_healed) = self.sanitize_text(&stripped_html);
            let author_handle = self.sanitize_text(obj.get("attributedTo").or_else(|| item.get("actor")).and_then(|v| v.as_str()).unwrap_or("mastodon-user")).0;
            let published = obj.get("published").or_else(|| item.get("published")).and_then(|v| v.as_str()).unwrap_or("");
            let media_uris = obj.get("attachment").and_then(|v| v.as_array()).into_iter().flatten()
                .filter_map(|a| a.get("url").and_then(|v| v.as_str())).map(|u| self.sanitize_text(u).0).collect();
            posts_out.push(LiberatedPost {
                platform: ExodusPlatform::Mastodon, author_handle, caption,
                timestamp_unix_s: parse_iso8601_utc_unix(published).unwrap_or(0), stripped_tracking_params, mojibake_healed, media_uris,
            });
        }
        self.report.posts_liberated += posts_out.len();
        self.posts.extend(posts_out.clone());
        Ok(posts_out)
    }

    pub fn scrub_and_encrypt_media(&mut self, raw_media: &[u8], blob_store: &mut VerifiedBlobStore, k_media: &[u8; 32]) -> Result<(ScrubbedMedia, [u8; 32], u64), DataError> {
        if raw_media.len() > MAX_EXODUS_MEDIA_TOTAL_BYTES {
            return Err(DataError::ExodusImport(format!(
                "Exodus media item ({} B) exceeds MAX_EXODUS_MEDIA_TOTAL_BYTES ({MAX_EXODUS_MEDIA_TOTAL_BYTES})",
                raw_media.len()
            )));
        }
        let scrubbed = scrub_media_metadata(raw_media)?;
        let Some(next_media_bytes) = self.total_media_bytes.checked_add(scrubbed.clean_bytes.len()) else {
            return Err(DataError::ExodusImport("Exodus total media bytes overflow".into()));
        };
        if !exodus_streaming_limits_ok(
            self.contacts.len(),
            self.posts.len(),
            next_media_bytes,
        ) {
            return Err(DataError::ExodusImport(format!(
                "Exodus cumulative media ({next_media_bytes} B) exceeds MAX_EXODUS_MEDIA_TOTAL_BYTES ({MAX_EXODUS_MEDIA_TOTAL_BYTES})"
            )));
        }
        if !exodus_blob_egress_safe_kernel(
            false,
            false,
            false,
            false,
            true,
            scrubbed.clean_bytes.len(),
        ) {
            return Err(DataError::MediaScrub("scrubbed media failed egress safety gate".into()));
        }
        let (bao_root, ct_len) = blob_store.put_media(k_media, &scrubbed.clean_bytes)?;
        self.total_media_bytes = next_media_bytes;
        self.report.media_items_encrypted += 1;
        self.report.exif_gps_segments_stripped += scrubbed.stripped_segments;
        self.scrubbed_media.push(scrubbed.clone());
        self.encrypted_media_roots.push(bao_root);
        Ok((scrubbed, bao_root, ct_len))
    }

    pub fn match_blinded_friends(&mut self, k_cohort_psi: &[u8; 32], local_contacts: &[String], peer_tokens: &[[u8; 32]]) -> Vec<PsiMatchedFriend> {
        let matches = match_migrating_friends(k_cohort_psi, local_contacts, peer_tokens);
        self.report.blinded_friend_matches += matches.len();
        matches
    }
}

fn strip_basic_html_preserving_links(html: &str) -> String {
    let (mut out, mut chars) = (String::with_capacity(html.len()), html.chars());
    while let Some(c) = chars.next() {
        if c != '<' { out.push(c); continue; }
        let tag: String = chars.by_ref().take_while(|&tc| tc != '>').collect();
        let lower = tag.trim().to_ascii_lowercase();
        if lower.starts_with("br") || lower == "/p" {
            if !out.ends_with('\n') && !out.is_empty() { out.push(' '); }
        } else if lower.starts_with("a ") {
            if let Some(pos) = lower.find("href=\"") {
                if let Some(end_q) = tag[pos + 6..].find('"') {
                    if !out.ends_with(' ') && !out.is_empty() { out.push(' '); }
                    out.push_str(&tag[pos + 6..pos + 6 + end_q]);
                    out.push(' ');
                }
            }
        }
    }
    out.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").trim().to_owned()
}

fn parse_whatsapp_line(line: &str) -> Option<(u64, String, String)> {
    if let Some(after) = line.strip_prefix('[') {
        let close = after.find(']')?;
        let rest = after[close + 1..].trim_start();
        let colon = rest.find(": ")?;
        return Some((parse_whatsapp_datetime(after[..close].trim()).unwrap_or(0), rest[..colon].trim().to_owned(), rest[colon + 2..].to_owned()));
    }
    let dash = line.find(" - ")?;
    let ts = parse_whatsapp_datetime(line[..dash].trim())?;
    let rest = &line[dash + 3..];
    let colon = rest.find(": ")?;
    Some((ts, rest[..colon].trim().to_owned(), rest[colon + 2..].to_owned()))
}

fn parse_whatsapp_datetime(s: &str) -> Option<u64> {
    let (dp, tp_raw) = s.split_once(',')?;
    let (dp, tp) = (dp.trim(), tp_raw.trim());
    let (year, month, day) = if dp.contains('-') {
        let mut p = dp.split('-');
        (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?)
    } else if dp.contains('/') {
        let mut p = dp.split('/');
        let (p1, p2, yr): (u8, u8, i64) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?);
        let y = if yr < 100 { 2000 + yr } else { yr };
        if p1 > 12 { (y, p2, p1) } else { (y, p1, p2) }
    } else { return None; };
    let upper = tp.to_ascii_uppercase();
    let (clock, is_pm, has_ampm) = upper.strip_suffix("PM").map(|s| (s.trim(), true, true))
        .or_else(|| upper.strip_suffix("AM").map(|s| (s.trim(), false, true))).unwrap_or((tp, false, false));
    let mut t = clock.split(':');
    let (mut h, m, sec): (u64, u64, u64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?, t.next().and_then(|v| v.parse().ok()).unwrap_or(0));
    if has_ampm { if is_pm && h < 12 { h += 12; } else if !is_pm && h == 12 { h = 0; } }
    civil_to_unix_s(year, month, day, h, m, sec)
}

fn parse_iso8601_utc_unix(s: &str) -> Option<u64> {
    let (dp, tp) = s.trim().trim_end_matches('Z').split_once('T')?;
    let (mut d, mut t) = (dp.split('-'), tp.split(['.', '+', '-']).next()?.split(':'));
    civil_to_unix_s(d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?, t.next()?.parse().ok()?, t.next()?.parse().ok()?, t.next()?.parse().ok()?)
}

fn civil_to_unix_s(year: i64, month: u8, day: u8, hour: u64, min: u64, sec: u64) -> Option<u64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 { return None; }
    let (m, d) = (i64::from(month), i64::from(day));
    let y = year - i64::from(m <= 2);
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719_468;
    if days < 0 { None } else { Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec) }
}
