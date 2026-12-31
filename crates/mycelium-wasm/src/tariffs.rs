// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deterministic pre-execution host-call fuel tariffs and declarative UI diff validation.
//!
//! All tariff arithmetic delegates directly to single-AST Verus-verified kernels in
//! [`crate::verified_wasm`], eliminating duplicate unverified tariff formulas.

use crate::error::WasmError;
use crate::verified_wasm::{
    deduct_caller_fuel_opt_kernel, linear_tariff_opt_kernel, tariff_blake3_opt_kernel,
    tariff_gossip_pub_opt_kernel, tariff_mem_copy_opt_kernel, tariff_rel_read_opt_kernel,
    tariff_ui_diff_opt_kernel, ui_diff_len_within_limit,
};
pub use crate::verified_wasm::{
    MAX_APPLET_BLOB_HANDLES, MAX_APPLET_PUBLISHED_GOSSIP, MAX_APPLET_UI_DIFFS,
    MAX_HOST_CALLS_PER_TURN, MAX_HOST_IO_BYTES, MAX_REGISTERED_APPLETS,
    MAX_UI_VIEWMODEL_DIFF_BYTES, MIN_HOST_CALL_TARIFF, TARIFF_BLAKE3_BASE, TARIFF_BLAKE3_PER_BYTE,
    TARIFF_GOSSIP_PUB_BASE, TARIFF_GOSSIP_PUB_PER_BYTE, TARIFF_MEM_COPY_BASE,
    TARIFF_MEM_COPY_PER_BYTE, TARIFF_REL_READ_BASE, TARIFF_REL_READ_PER_NODE, TARIFF_UI_DIFF_BASE,
    TARIFF_UI_DIFF_PER_BYTE, TURN_FUEL_BUDGET,
};

/// Pure `Copy` linear fuel tariff helper (`None` on `u64` overflow; zero `WasmError` drop glue).
#[must_use]
pub const fn linear_tariff_opt(count: u64, per_unit: u64, base: u64) -> Option<u64> {
    linear_tariff_opt_kernel(count, per_unit, base)
}

/// Pure `Copy` fuel deduction (`None` when `current_fuel < tariff`; zero `WasmError` drop glue).
#[must_use]
pub const fn deduct_caller_fuel_opt(current_fuel: u64, tariff: u64) -> Option<u64> {
    deduct_caller_fuel_opt_kernel(current_fuel, tariff)
}

/// Pre-execution fuel tariff for bounds-checked guest linear memory reads/writes (`50 + 2 * len`).
pub const fn tariff_mem_copy(len: u64) -> Result<u64, WasmError> {
    match tariff_mem_copy_opt_kernel(len) {
        Some(total) => Ok(total),
        None => Err(WasmError::FuelOverflow),
    }
}

/// Pre-execution fuel tariff for host `BLAKE3` hashing (`200 + 6 * len`).
pub const fn tariff_blake3(len: u64) -> Result<u64, WasmError> {
    match tariff_blake3_opt_kernel(len) {
        Some(total) => Ok(total),
        None => Err(WasmError::FuelOverflow),
    }
}

/// Pre-execution fuel tariff for scoped 6NF relational attribute reads (`500 + 25 * nodes`).
pub const fn tariff_rel_read(nodes: u64) -> Result<u64, WasmError> {
    match tariff_rel_read_opt_kernel(nodes) {
        Some(total) => Ok(total),
        None => Err(WasmError::FuelOverflow),
    }
}

/// Pre-execution fuel tariff for scoped gossip publication (`300 + 4 * len`).
pub const fn tariff_gossip_pub(len: u64) -> Result<u64, WasmError> {
    match tariff_gossip_pub_opt_kernel(len) {
        Some(total) => Ok(total),
        None => Err(WasmError::FuelOverflow),
    }
}

/// Pre-execution fuel tariff for declarative UI view-model diff emission (`250 + 4 * len`).
pub const fn tariff_ui_diff(len: u64) -> Result<u64, WasmError> {
    match tariff_ui_diff_opt_kernel(len) {
        Some(total) => Ok(total),
        None => Err(WasmError::FuelOverflow),
    }
}

/// Deduct `tariff` from `current_fuel` **before** executing any host code.
pub const fn deduct_caller_fuel(current_fuel: u64, tariff: u64) -> Result<u64, WasmError> {
    match deduct_caller_fuel_opt(current_fuel, tariff) {
        Some(rem) => Ok(rem),
        None => Err(WasmError::OutOfFuel {
            remaining: current_fuel,
            required: tariff,
        }),
    }
}

#[inline]
const fn eq_ascii_ignore_case(a: u8, b_lower: u8) -> bool {
    a.to_ascii_lowercase() == b_lower
}

const fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let limit = haystack.len() - needle_lower.len();
    let mut i = 0;
    while i <= limit {
        let mut j = 0;
        let mut matched = true;
        while j < needle_lower.len() {
            if !eq_ascii_ignore_case(haystack[i + j], needle_lower[j]) {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

const fn contains_event_handler_attr(bytes: &[u8]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    while i + 4 < n {
        let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_boundary && eq_ascii_ignore_case(bytes[i], b'o') && eq_ascii_ignore_case(bytes[i + 1], b'n')
        {
            let mut j = i + 2;
            let mut alpha_count = 0usize;
            while j < n && bytes[j].is_ascii_alphabetic() {
                alpha_count += 1;
                j += 1;
            }
            if alpha_count >= 2 {
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && bytes[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Pure allocation-free check for forbidden HTML/script/handler patterns in UI view-model diffs.
pub const fn detect_forbidden_ui_markup(bytes: &[u8]) -> Option<&'static str> {
    if contains_ascii_ignore_case(bytes, b"<script") {
        return Some("<script");
    }
    if contains_ascii_ignore_case(bytes, b"javascript:") {
        return Some("javascript:");
    }
    if contains_ascii_ignore_case(bytes, b"<iframe") {
        return Some("<iframe");
    }
    if contains_ascii_ignore_case(bytes, b"vbscript:") {
        return Some("vbscript:");
    }
    if contains_ascii_ignore_case(bytes, b"data:text/html") {
        return Some("data:text/html");
    }
    if contains_event_handler_attr(bytes) {
        return Some("event-handler attribute");
    }
    None
}

/// Allocation-free, `WasmError`-free scalar validator for UI view-model diffs.
pub const fn is_safe_ui_diff_scalar(bytes: &[u8]) -> Result<(), &'static str> {
    if !ui_diff_len_within_limit(bytes.len()) {
        return Err("payload too large");
    }
    if let Some(tag) = detect_forbidden_ui_markup(bytes) {
        return Err(tag);
    }
    Ok(())
}

/// Scalar, allocation-free byte validator for UI view-model diffs (`<= 32 KiB` and no forbidden markup).
pub fn validate_ui_diff_bytes_scalar(bytes: &[u8]) -> Result<(), WasmError> {
    if !ui_diff_len_within_limit(bytes.len()) {
        return Err(WasmError::UiDiffTooLarge {
            len: bytes.len(),
            max: MAX_UI_VIEWMODEL_DIFF_BYTES,
        });
    }
    if let Some(tag) = detect_forbidden_ui_markup(bytes) {
        return Err(WasmError::UiDiffForbiddenContent(tag));
    }
    Ok(())
}

fn inspect_json_value_for_forbidden_markup(val: &serde_json::Value) -> Result<(), WasmError> {
    match val {
        serde_json::Value::String(s) => {
            if let Some(tag) = detect_forbidden_ui_markup(s.as_bytes()) {
                return Err(WasmError::UiDiffForbiddenContent(tag));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                inspect_json_value_for_forbidden_markup(item)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let Some(tag) = detect_forbidden_ui_markup(k.as_bytes()) {
                    return Err(WasmError::UiDiffForbiddenContent(tag));
                }
                inspect_json_value_for_forbidden_markup(v)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

/// Validate a declarative UI view-model diff (`<= 32 KiB`, valid JSON, and free of script markup).
pub fn validate_ui_viewmodel_diff(bytes: &[u8]) -> Result<serde_json::Value, WasmError> {
    validate_ui_diff_bytes_scalar(bytes)?;
    let parsed: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| WasmError::UiDiffInvalidJson(e.to_string()))?;
    inspect_json_value_for_forbidden_markup(&parsed)?;
    Ok(parsed)
}
