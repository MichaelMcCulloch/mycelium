// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! Canonical Handle Normalization, Validation & Display-Name Sanitization Leaf (`identity_text`).
//!
//! Pure leaf module importing ONLY `std` and [`crate::error::UiError`] so `fabric`, `domain`,
//! `ipc`, and native FFI bridges share a single canonical implementation with zero cycles.

use crate::error::UiError;

/// Maximum byte length of the normalized handle key `<key>` inside `@<key>.myc` (`59 B` -> `64 B` total).
pub const MAX_CANONICAL_HANDLE_KEY_BYTES: usize = 59;

/// Extracts the normalized lowercase handle key (`"@Alice.MYC"` -> `"alice"`, `"bob"` -> `"bob"`).
///
/// Strips leading/trailing whitespace, an optional leading `@`, and an optional trailing `.myc`
/// suffix (ASCII case-insensitively).
#[must_use]
pub fn normalize_handle_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed).trim();
    let lowered = without_at.to_ascii_lowercase();
    lowered
        .strip_suffix(".myc")
        .unwrap_or(&lowered)
        .trim()
        .to_string()
}

/// Formats `raw` as a canonical `"@<key>.myc"` handle, falling back to `default_if_empty`
/// when `raw` normalizes to an empty key (or returning `String::new()` if both are empty).
#[must_use]
pub fn format_canonical_handle(raw: &str, default_if_empty: Option<&str>) -> String {
    let key = normalize_handle_key(raw);
    if !key.is_empty() {
        return format!("@{key}.myc");
    }
    if let Some(fallback) = default_if_empty {
        let fb_key = normalize_handle_key(fallback);
        if !fb_key.is_empty() {
            return format!("@{fb_key}.myc");
        }
    }
    String::new()
}

fn parse_validated_handle_parts(raw: &str) -> Result<(String, bool), UiError> {
    let trimmed = raw.trim();
    let without_at = trimmed.strip_prefix('@').unwrap_or(trimmed).trim();
    let lowered = without_at.to_ascii_lowercase();
    let had_myc = lowered.ends_with(".myc");
    let key = lowered.strip_suffix(".myc").unwrap_or(&lowered).trim();
    if key.is_empty() {
        return Err(UiError::InvalidIpcRequest(
            "handle must not be empty".into(),
        ));
    }
    if key.len() > MAX_CANONICAL_HANDLE_KEY_BYTES {
        return Err(UiError::InvalidIpcRequest(format!(
            "handle key exceeds {MAX_CANONICAL_HANDLE_KEY_BYTES} bytes"
        )));
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(UiError::InvalidIpcRequest(
            "handle must not have leading, trailing, or consecutive dots".into(),
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(UiError::InvalidIpcRequest(
            "handle may only contain `[a-z0-9_.-]` characters".into(),
        ));
    }
    Ok((key.to_string(), had_myc))
}

/// Validates a user-facing social handle, normalizing to lowercase `@<key>` (or `@<key>.myc`
/// only when the input explicitly carried `.myc`) so consumer UI handles stay `"Mycelium Clear"`.
pub fn validate_social_handle(raw: &str) -> Result<String, UiError> {
    let (key, had_myc) = parse_validated_handle_parts(raw)?;
    if had_myc {
        Ok(format!("@{key}.myc"))
    } else {
        Ok(format!("@{key}"))
    }
}

/// Validates `raw` and returns its canonical `"@<key>.myc"` form (`len <= 64`), rejecting empty keys,
/// keys longer than `59` bytes, leading/trailing/consecutive dots, internal whitespace, or bytes
/// outside `[a-z0-9_.-]`.
pub fn validate_canonical_handle(raw: &str) -> Result<String, UiError> {
    let (key, _) = parse_validated_handle_parts(raw)?;
    Ok(format!("@{key}.myc"))
}

/// Strips Unicode control characters from `raw`, trims surrounding whitespace, and truncates cleanly
/// on UTF-8 character boundaries to at most `max_bytes` bytes and `max_chars` Unicode scalar values.
#[must_use]
pub fn sanitize_display_name(raw: &str, max_bytes: usize, max_chars: usize) -> String {
    if max_bytes == 0 || max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut char_count = 0usize;
    for ch in raw.trim().chars() {
        if ch.is_control() {
            continue;
        }
        let ch_bytes = ch.len_utf8();
        if char_count >= max_chars || out.len().saturating_add(ch_bytes) > max_bytes {
            break;
        }
        out.push(ch);
        char_count += 1;
    }
    let trimmed_len = out.trim_end().len();
    out.truncate(trimmed_len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_handle_normalization_and_validation() {
        assert_eq!(normalize_handle_key("  @Alice.MYC "), "alice");
        assert_eq!(normalize_handle_key("bob_dev"), "bob_dev");
        assert_eq!(format_canonical_handle("Alice", None), "@alice.myc");
        assert_eq!(
            format_canonical_handle("   ", Some("@local-node.myc")),
            "@local-node.myc"
        );
        assert_eq!(format_canonical_handle("   ", None), "");

        assert_eq!(
            validate_canonical_handle("  @Bob_99-dev.test.myc  ").unwrap(),
            "@bob_99-dev.test.myc"
        );
        assert!(validate_canonical_handle("").is_err());
        assert!(validate_canonical_handle("@.myc").is_err());
        assert!(validate_canonical_handle(".leading").is_err());
        assert!(validate_canonical_handle("trailing.").is_err());
        assert!(validate_canonical_handle("a..b").is_err());
        assert!(validate_canonical_handle("bad space").is_err());
        assert!(validate_canonical_handle(&"a".repeat(60)).is_err());
        assert_eq!(
            validate_canonical_handle(&"a".repeat(59)).unwrap().len(),
            64
        );
    }

    #[test]
    fn display_name_sanitization_respects_controls_bytes_and_chars() {
        assert_eq!(
            sanitize_display_name("  Alice\n\x00\tWonderland  ", 512, 128),
            "AliceWonderland"
        );
        assert_eq!(sanitize_display_name("abcdef", 10, 3), "abc");
        // Multi-byte UTF-8 boundary safety (`é` = 2 bytes, `🌿` = 4 bytes)
        assert_eq!(sanitize_display_name("A🌿B", 4, 10), "A");
        assert_eq!(sanitize_display_name("A🌿B", 5, 10), "A🌿");
    }
}
