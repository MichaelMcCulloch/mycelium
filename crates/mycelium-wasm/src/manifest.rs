// SPDX-License-Identifier: AGPL-3.0-or-later
//! Applet `capabilities.toml` manifest, zero-WASI ambient authority gate,

use std::collections::BTreeSet;

use bao_tree::BlockSize;
use bao_tree::io::outboard::PostOrderMemOutboard;
use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2};
use serde::{Deserialize, Serialize};

use crate::error::WasmError;
use crate::verified_wasm::{is_valid_memory_mib_kernel, package_gate_passes_kernel};
pub use crate::verified_wasm::{MAX_APPLET_MEMORY_MIB, MIN_APPLET_MEMORY_MIB};

/// `bao-tree` chunk group exponent (`2^4 = 16` chunks = `16 KiB` chunk groups).
pub const WASM_BAO_CHUNK_LOG: u8 = 4;

/// Domain prefix & composite signature `app_ctx` for signed applet bundles.
pub const APPLET_BUNDLE_SIG_CTX: &[u8] = b"MYC-WASM-APPLET-V1";

/// Forbidden ambient WASI / host capability key tokens.
pub const FORBIDDEN_AMBIENT_KEYS: &[&str] = &[
    "wasi",
    "filesystem",
    "sockets",
    "socket",
    "env",
    "clocks",
    "clock",
    "subprocesses",
    "subprocess",
    "process",
    "ambient",
];

/// Pure `Copy` bounds check testing whether `memory_mib` is within `[16, 64]` MiB.
#[must_use]
pub const fn is_valid_memory_mib(memory_mib: u32) -> bool {
    is_valid_memory_mib_kernel(memory_mib)
}

/// Validate that a requested memory limit falls strictly within `[16, 64]` MiB.
pub const fn validate_memory_mib(memory_mib: u32) -> Result<u32, WasmError> {
    if !is_valid_memory_mib(memory_mib) {
        return Err(WasmError::MemoryLimitOutOfBounds { requested_mib: memory_mib,
            min_mib: MIN_APPLET_MEMORY_MIB, max_mib: MAX_APPLET_MEMORY_MIB, });
    }
    Ok(memory_mib)
}

#[inline]
const fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() { return true; }
    if haystack.len() < needle_lower.len() { return false; }
    let limit = haystack.len() - needle_lower.len();
    let mut i = 0;
    while i <= limit {
        let mut j = 0;
        let mut ok = true;
        while j < needle_lower.len() {
            if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok { return true; }
        i += 1;
    }
    false
}

#[inline]
const fn is_delim(b: u8) -> bool { b == b'_' || b == b':' || b == b'-' }

const fn eq_bytes_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut i = 0;
    while i < a.len() {
        if !a[i].eq_ignore_ascii_case(&b[i]) { return false; }
        i += 1;
    }
    true
}

const fn slice_range(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    bytes.split_at(end).0.split_at(start).1
}

const fn matches_token_boundary_ci(bytes: &[u8], tok_lower: &[u8]) -> bool {
    if bytes.len() < tok_lower.len() { return false; }
    if bytes.len() == tok_lower.len() { return eq_bytes_ci(bytes, tok_lower); }
    if eq_bytes_ci(slice_range(bytes, 0, tok_lower.len()), tok_lower) && is_delim(bytes[tok_lower.len()]) {
        return true;
    }
    let start = bytes.len() - tok_lower.len();
    is_delim(bytes[start - 1]) && eq_bytes_ci(slice_range(bytes, start, bytes.len()), tok_lower)
}

#[inline]
const fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Pure scalar, zero-allocation byte check identifying forbidden ambient WASI / host permission tokens.
#[must_use]
pub const fn is_forbidden_ambient_key_bytes(raw_bytes: &[u8]) -> bool {
    let bytes = trim_ascii_ws(raw_bytes);
    contains_ascii_ci(bytes, b"wasi")
        || contains_ascii_ci(bytes, b"filesystem")
        || contains_ascii_ci(bytes, b"socket")
        || contains_ascii_ci(bytes, b"subprocess")
        || matches_token_boundary_ci(bytes, b"env")
        || matches_token_boundary_ci(bytes, b"clocks")
        || matches_token_boundary_ci(bytes, b"clock")
        || matches_token_boundary_ci(bytes, b"process")
        || matches_token_boundary_ci(bytes, b"ambient")
}

/// Pure scalar, zero-allocation check identifying forbidden ambient WASI / host permission tokens.
#[must_use]
pub const fn is_forbidden_ambient_key(key: &str) -> bool { is_forbidden_ambient_key_bytes(key.as_bytes()) }

/// Check a single manifest key against the zero-WASI gate.
pub fn check_manifest_key_zero_wasi(key: &str) -> Result<(), WasmError> {
    if is_forbidden_ambient_key(key) { return Err(WasmError::AmbientAuthorityForbidden(key.to_owned())); }
    Ok(())
}

fn scan_toml_for_ambient_authority(value: &toml::Value) -> Result<(), WasmError> {
    match value {
        toml::Value::Table(map) => {
            for (k, v) in map {
                check_manifest_key_zero_wasi(k)?;
                if k.eq_ignore_ascii_case("permissions") || k.eq_ignore_ascii_case("capabilities")
                {
                    if let toml::Value::Array(items) = v {
                        for item in items {
                            if let toml::Value::String(s) = item { check_manifest_key_zero_wasi(s)?; }
                        }
                    }
                }
                scan_toml_for_ambient_authority(v)?;
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                scan_toml_for_ambient_authority(item)?;
            }
        }
        toml::Value::String(_)
        | toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => {} } Ok(())
}

/// Decode a 64-character hex string into a 32-byte Bao root.
pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], WasmError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(WasmError::InvalidBaoRootHex(format!(
            "expected 64 hex chars, got {}",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|_| WasmError::InvalidBaoRootHex(trimmed.to_owned()))?;
    Ok(out)
}

/// Encode a 32-byte digest as lowercase hex.
#[must_use]
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

/// Explicit capability manifest parsed from `capabilities.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletCapabilities {
    pub applet_id: String,
    pub name: String,
    pub version: String,
    pub memory_mib: u32,
    #[serde(default)]
    pub allowed_rel_attrs: Vec<String>,
    #[serde(default)]
    pub allowed_bao_roots_hex: Vec<String>,
    #[serde(default)]
    pub allowed_gossip_subtopics: Vec<String>,
    #[serde(default)]
    pub allow_ui_viewmodel_diff: bool,
}

impl AppletCapabilities {
    /// Parse and validate `capabilities.toml`, rejecting any WASI/ambient authority
    pub fn from_toml(toml_str: &str) -> Result<Self, WasmError> {
        let raw_val: toml::Value = toml::from_str(toml_str).map_err(|e| WasmError::InvalidManifest(e.to_string()))?;
        scan_toml_for_ambient_authority(&raw_val)?;
        let caps: Self = toml::from_str(toml_str).map_err(|e| WasmError::InvalidManifest(e.to_string()))?;
        caps.validate()?;
        Ok(caps)
    }
    /// Validate structural invariants and zero-ambient-authority rules on an in-memory manifest.
    #[must_use]
    pub fn has_nonempty_identity(&self) -> bool {
        !self.applet_id.trim().is_empty()
            && !self.name.trim().is_empty()
            && !self.version.trim().is_empty()
    }
    /// Validate structural invariants and zero-ambient-authority rules on an in-memory manifest.
    pub fn validate(&self) -> Result<(), WasmError> {
        if self.applet_id.trim().is_empty() {
            return Err(WasmError::InvalidManifest("applet_id must not be empty".into()));
        }
        if self.name.trim().is_empty() {
            return Err(WasmError::InvalidManifest("name must not be empty".into()));
        }
        if self.version.trim().is_empty() {
            return Err(WasmError::InvalidManifest("version must not be empty".into()));
        }
        validate_memory_mib(self.memory_mib)?;
        let _ = self.parsed_bao_roots()?;
        Ok(())
    }
    /// Parse all declared `allowed_bao_roots_hex` strings into `[u8; 32]` roots.
    pub fn parsed_bao_roots(&self) -> Result<BTreeSet<[u8; 32]>, WasmError> {
        let mut roots = BTreeSet::new();
        for hex_str in &self.allowed_bao_roots_hex {
            roots.insert(decode_hex_32(hex_str)?);
        }
        Ok(roots)
    }
}

/// Compute the deterministic `bao-tree` (`chunk_log = 4`) Merkle root of a `.wasm` binary.
#[must_use]
pub fn compute_wasm_bao_root(wasm_bytes: &[u8]) -> [u8; 32] {
    let outboard = PostOrderMemOutboard::create(wasm_bytes, BlockSize::from_chunk_log(WASM_BAO_CHUNK_LOG));
    *outboard.root.as_bytes()
}

/// Verified applet package ready for background AOT compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAppletPackage {
    pub capabilities: AppletCapabilities,
    pub allowed_bao_roots: BTreeSet<[u8; 32]>,
    pub wasm_bao_root: [u8; 32],
    pub wasm_bytes: Vec<u8>,
}

/// Suite `0x01` (`SLH-DSA-SHA2-256f + Ed25519`) signed applet bundle carrying a `.wasm` binary
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAppletBundle {
    pub capabilities_toml: String,
    #[serde(with = "serde_bytes")]
    pub wasm_bytes: Vec<u8>,
    pub expected_bao_root: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub author_suite01_vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub suite01_signature: Vec<u8>,
}

impl SignedAppletBundle {
    /// Construct the canonical message signed by Suite `0x01`:
    #[must_use]
    pub fn bundle_signing_message(wasm_bao_root: &[u8; 32], capabilities_toml: &str) -> Vec<u8> {
        let manifest_hash = *blake3::hash(capabilities_toml.as_bytes()).as_bytes();
        let mut msg = Vec::with_capacity(APPLET_BUNDLE_SIG_CTX.len() + 32 + 32);
        msg.extend_from_slice(APPLET_BUNDLE_SIG_CTX);
        msg.extend_from_slice(wasm_bao_root);
        msg.extend_from_slice(&manifest_hash);
        msg
    }
    /// Sign a `.wasm` binary + `capabilities.toml` bundle using Suite `0x01`
    pub fn sign_with_suite01(capabilities_toml: String, wasm_bytes: Vec<u8>, author_suite01_vk: Vec<u8>,
        author_suite01_sk: &[u8]) -> Result<Self, WasmError> {
        let _caps = AppletCapabilities::from_toml(&capabilities_toml)?;
        let expected_bao_root = compute_wasm_bao_root(&wasm_bytes);
        let msg = Self::bundle_signing_message(&expected_bao_root, &capabilities_toml);
        let suite01_signature = Suite01Frodo1344SlhSha2.sig_sign(author_suite01_sk, &msg, APPLET_BUNDLE_SIG_CTX)?;
        Ok(Self { capabilities_toml, wasm_bytes, expected_bao_root, author_suite01_vk, suite01_signature }) }
    /// Verify:
    pub fn verify(&self) -> Result<VerifiedAppletPackage, WasmError> {
        let capabilities = AppletCapabilities::from_toml(&self.capabilities_toml)?;
        let allowed_bao_roots = capabilities.parsed_bao_roots()?;
        let actual_bao_root = compute_wasm_bao_root(&self.wasm_bytes);
        let bao_ok = actual_bao_root == self.expected_bao_root;
        if !package_gate_passes_kernel(true, bao_ok, false) {
            return Err(WasmError::BaoRootMismatch {
                expected: encode_hex_32(&self.expected_bao_root), actual: encode_hex_32(&actual_bao_root),
            });
        }
        let msg = Self::bundle_signing_message(&actual_bao_root, &self.capabilities_toml);
        let sig_ok = Suite01Frodo1344SlhSha2.sig_verify(
            &self.author_suite01_vk,
            &msg,
            &self.suite01_signature,
            APPLET_BUNDLE_SIG_CTX,
        );
        if !package_gate_passes_kernel(sig_ok, bao_ok, false) {
            return Err(WasmError::InvalidSuite01Signature);
        }
        Ok(VerifiedAppletPackage { capabilities, allowed_bao_roots, wasm_bao_root: actual_bao_root,
            wasm_bytes: self.wasm_bytes.clone(), }) }
}
