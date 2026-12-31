// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified Layer 7 Sovereign Perceptual UI error surface.

use thiserror::Error;

/// Errors returned by Layer 7 UI validation, capability isolation, Bao media streaming,
/// and Sovereign IPC runtime operations.
#[derive(Debug, Error)]
pub enum UiError {
    /// CSS AST validation rejected an unsafe stylesheet or exceeding the 16 KiB bound.
    #[error("Room CSS AST validation failed: {0}")]
    CssAstRejected(String),

    /// Tauri v2 zero-iframe CSP or single-capability-file-per-window invariant failed.
    #[error("Tauri security manifest verification failed: {0}")]
    SecurityManifestInvalid(String),

    /// Cross-window IPC invocation violated single-window capability isolation.
    #[error("IPC capability denied for window `{window}` on command `{cmd}`")]
    CapabilityDenied {
        /// Originating UI window label.
        window: &'static str,
        /// Attempted IPC command name.
        cmd: String,
    },

    /// Unknown or malformed IPC command or JSON payload.
    #[error("{0}")]
    InvalidIpcRequest(String),

    /// Malformed `mycblob:` URI or path traversal attempt.
    #[error("invalid mycblob URI: {0}")]
    InvalidMycblobUri(String),

    /// HTTP `Range` header could not be parsed or is unsatisfiable against object length.
    #[error("unsatisfiable or malformed HTTP byte range: {0}")]
    InvalidByteRange(String),

    /// Requested media object was not found in the verified blob store.
    #[error("mycblob object not found: {0}")]
    BlobNotFound(String),

    /// Bao Merkle branch verification failed before emitting any unauthenticated bytes.
    #[error("XChaCha20-Bao verification failed: {0}")]
    BaoVerificationFailed(String),

    /// Lower-layer cryptographic failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] mycelium_crypto::CryptoError),

    /// Lower-layer vault failure.
    #[error("vault error: {0}")]
    Vault(#[from] mycelium_vault::VaultError),

    /// Lower-layer capability graph failure.
    #[error("capability error: {0}")]
    Caps(#[from] mycelium_caps::CapsError),

    /// Lower-layer social data plane failure.
    #[error("data plane error: {0}")]
    Data(#[from] mycelium_data::DataError),

    /// Lower-layer Wasmtime applet sandbox failure.
    #[error("wasm applet error: {0}")]
    Wasm(#[from] mycelium_wasm::WasmError),

    /// Lower-layer EigenTrust failure.
    #[error("trust engine error: {0}")]
    Trust(#[from] mycelium_trust::TrustError),

    /// Lower-layer wire / PQ SomaticGate / Stealth Envelope failure.
    #[error("wire error: {0}")]
    Wire(#[from] mycelium_wire::WireError),

    /// Live UDP mesh sync / QR pairing failure.
    #[error("live mesh error: {0}")]
    LiveMesh(String),

    /// QR encoding / SVG rendering failure.
    #[error("QR error: {0}")]
    Qr(#[from] crate::qr_svg::QrError),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonical consumer error copy when account recovery cannot reach another device or friend.
pub const RECOVERY_UNREACHABLE_ERROR: &str = "Couldn't reach your other device or a friend to restore your account. Make sure another device is online and try again.";

/// Canonical consumer error copy when a recovery key is malformed or unrecognized.
pub const RECOVERY_INVALID_KEY_ERROR: &str =
    "Couldn't sign in with that Recovery Key. Check for typos and try again.";

/// Canonical consumer error copy when a Home Relay address is invalid.
pub const RELAY_INVALID_ADDR_ERROR: &str =
    "That Home Relay address couldn't be used. Please check it and try again.";

/// Default consumer fallback error copy when raw text contains internal jargon.
pub const DEFAULT_USER_FACING_ERROR: &str = "Something went wrong on this device. Please try again.";

fn contains_hex_dump(s: &str) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= 16 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn contains_internal_jargon(lower: &str) -> bool {
    const PHRASE_JARGON: &[&str] = &[
        "channel closed",
        "null pointer",
        "malformed json",
        "interior nul",
        "panic caught",
        "data plane error",
        "live mesh error",
        "wire error",
        "vault error",
        "crypto error",
        "capability error",
        "trust engine error",
        "wasm applet error",
        "json error",
        "i/o error",
        "room css ast",
        "tauri security manifest",
        "ipc capability denied",
        "xchacha20",
        "ml-kem",
        "ml-dsa",
    ];
    if PHRASE_JARGON.iter().any(|p| lower.contains(p)) {
        return true;
    }

    const TOKEN_JARGON: &[&str] = &[
        "serde",
        "tokio",
        "capsule",
        "capsules",
        "shard",
        "shards",
        "somatic",
        "somaticgate",
        "bao",
        "crdt",
        "stun",
        "mfsk",
        "pq",
        "spore",
        "spores",
        "cbor",
        "json",
        "mutex",
        "rwlock",
        "mycblob",
        "ffi",
        "jni",
        "ipc",
        "sovereignuiruntime",
        "payloadjson",
        "capabilitydenied",
        "iblt",
        "wal",
        "myr4",
        "myz9",
        "csprng",
        "base64",
        "base64url",
        "utf8",
        "mutf",
        "pseudonym",
        "foaf",
        "kem",
        "treekem",
        "ecvrf",
        "rln",
        "hlc",
        "dht",
        "bgp",
    ];
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| !tok.is_empty() && TOKEN_JARGON.contains(&tok))
}

fn is_reachability_error(lower: &str) -> bool {
    const TERMS: &[&str] = &[
        "timeout",
        "timed out",
        "unreachable",
        "offline",
        "no route",
        "refused",
    ];
    TERMS.iter().any(|t| lower.contains(t))
}

/// Sanitize an arbitrary internal error string into consumer-safe "Mycelium Clear" copy.
///
/// Strips crypto, wire-protocol, runtime, and codename jargon (`serde`, `tokio`, `capsule`,
/// `shard`, `somatic`, `bao`, `crdt`, `stun`, `mfsk`, `pq`, `spore`, `cbor`,
/// `json`, `mutex`, `channel closed`, and raw `>=16`-char hex dumps).
#[must_use]
pub fn sanitize_user_facing_error(raw: &str, context_fallback: &str) -> String {
    let trimmed = raw.trim();
    let fallback = context_fallback.trim();
    if trimmed.is_empty() {
        return if fallback.is_empty() {
            DEFAULT_USER_FACING_ERROR.to_string()
        } else {
            fallback.to_string()
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    if (lower.contains("recovery") || lower.contains("backup") || lower.contains("capsule"))
        && is_reachability_error(&lower)
    {
        return RECOVERY_UNREACHABLE_ERROR.to_string();
    }

    if contains_internal_jargon(&lower) || contains_hex_dump(trimmed) {
        if !fallback.is_empty() {
            return fallback.to_string();
        }
        if lower.contains("relay") || lower.contains("socket") || lower.contains("bridge") {
            return RELAY_INVALID_ADDR_ERROR.to_string();
        }
        if lower.contains("backup") || lower.contains("recovery") || lower.contains("shard") {
            return RECOVERY_INVALID_KEY_ERROR.to_string();
        }
        if lower.contains("pair") || lower.contains("invite") || lower.contains("ticket") {
            return "That invite link couldn't be used. Ask your friend for a fresh one."
                .to_string();
        }
        return DEFAULT_USER_FACING_ERROR.to_string();
    }

    trimmed.to_string()
}

/// Format an account-recovery / backup-restore error into consumer-safe "Mycelium Clear" copy.
#[must_use]
pub fn friendly_recovery_error(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if is_reachability_error(&lower) {
        RECOVERY_UNREACHABLE_ERROR.to_string()
    } else {
        RECOVERY_INVALID_KEY_ERROR.to_string()
    }
}

/// Format a friend-pairing / invite-link error into consumer-safe "Mycelium Clear" copy.
#[must_use]
pub fn friendly_pair_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Could not connect right now. Please try again.".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_reachability_error(&lower)
        || lower.contains("handshake")
        || lower.contains("network")
        || lower.contains("relay")
        || lower.contains("dial")
        || lower.contains("connect")
    {
        return "Couldn't reach your friend right now. Make sure they're online and try again."
            .to_string();
    }
    if lower.contains("revoked") || lower.contains("blocked") || lower.contains("expired") {
        return "This invite link is no longer valid. Ask your friend for a fresh one.".to_string();
    }
    if lower.contains("self") || lower.contains("own") {
        return "That's your own invite link.".to_string();
    }
    if lower.contains("invalid")
        || lower.contains("malformed")
        || lower.contains("decode")
        || lower.contains("missing")
        || lower.contains("prefix")
        || lower.contains("checksum")
        || lower.contains("base64")
        || lower.contains("uri")
    {
        return "That invite link didn't look right. Ask your friend for a fresh one.".to_string();
    }
    sanitize_user_facing_error(trimmed, "Could not connect right now. Please try again.")
}

impl UiError {
    /// Convert this error into a consumer-safe "Mycelium Clear" string with zero internal jargon.
    #[must_use]
    pub fn user_facing_message(&self) -> String {
        match self {
            Self::InvalidIpcRequest(msg) => sanitize_user_facing_error(
                msg,
                "Something went wrong. Please check your input and try again.",
            ),
            Self::LiveMesh(msg) => sanitize_user_facing_error(
                msg,
                "Couldn't reach the network right now. Please try again.",
            ),
            Self::CapabilityDenied { .. } => {
                "This action isn't available from this screen.".to_string()
            }
            Self::CssAstRejected(_) | Self::SecurityManifestInvalid(_) => {
                DEFAULT_USER_FACING_ERROR.to_string()
            }
            Self::InvalidMycblobUri(_)
            | Self::InvalidByteRange(_)
            | Self::BlobNotFound(_)
            | Self::BaoVerificationFailed(_) => {
                "That media attachment couldn't be loaded.".to_string()
            }
            Self::Crypto(_) | Self::Caps(_) | Self::Trust(_) | Self::Wasm(_) => {
                "Couldn't verify that request on this device. Please try again.".to_string()
            }
            Self::Vault(_) => {
                "Couldn't access your local encrypted storage. Please try again.".to_string()
            }
            Self::Data(err) => sanitize_user_facing_error(
                &err.to_string(),
                "Couldn't process that item. Please try again.",
            ),
            Self::Wire(_) => {
                "Couldn't reach your friend right now. Please check your connection and try again."
                    .to_string()
            }
            Self::Qr(_) => "Couldn't read that QR code. Please try again.".to_string(),
            Self::Json(_) => {
                "Something went wrong processing that request. Please try again.".to_string()
            }
            Self::Io(_) => {
                "Couldn't read or save data on this device. Please try again.".to_string()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_all_jargon_and_hex_dumps_while_preserving_clear_copy() {
        let jargon_samples = [
            "serde failed to parse field",
            "tokio channel closed unexpectedly",
            "failed to verify capsule shard",
            "PQ SomaticGate handshake error",
            "XChaCha20-Bao verification failed",
            "CRDT merge conflict",
            "STUN probe failed",
            "MFSK decode error",
            "Spore relay timeout",
            "invalid CBOR frame",
            "malformed JSON payload",
            "mutex poisoned",
            "failed on peer a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "local pseudonym seal error",
            "FoAF ring sync failure",
            "KEM encapsulation failed",
            "TreeKEM ratchet epoch mismatch",
            "ECVRF panel ticket invalid",
            "RLN flood proof rejected",
            "HLC clock regression",
            "DHT lease lookup failed",
            "BGP route flap",
        ];
        for sample in jargon_samples {
            let out = sanitize_user_facing_error(sample, "Please try again.");
            assert_eq!(out, "Please try again.", "failed to sanitize `{sample}` -> `{out}`");
        }

        let clean = "Audio files and voice notes are not supported";
        assert_eq!(sanitize_user_facing_error(clean, "fallback"), clean);
    }

    #[test]
    fn friendly_recovery_and_pair_errors_classify_cleanly() {
        assert_eq!(
            friendly_recovery_error("recovery capsule timeout"),
            RECOVERY_UNREACHABLE_ERROR
        );
        assert_eq!(
            friendly_recovery_error("invalid recovery code checksum"),
            RECOVERY_INVALID_KEY_ERROR
        );
        assert!(friendly_pair_error("SomaticGate handshake timeout").contains("reach your friend"));
        assert!(friendly_pair_error("ticket revoked").contains("no longer valid"));
        assert!(friendly_pair_error("cannot pair with self").contains("your own invite link"));
        assert!(friendly_pair_error("invalid base64url prefix").contains("didn't look right"));
    }

    #[test]
    fn ui_error_user_facing_message_hides_low_level_internals() {
        let err = UiError::BaoVerificationFailed("bad merkle root 0123456789abcdef".into());
        let msg = err.user_facing_message();
        assert!(!msg.to_ascii_lowercase().contains("bao"));
        assert!(!msg.contains("0123456789abcdef"));

        let clear = UiError::InvalidIpcRequest("Event title is required".into());
        assert_eq!(clear.user_facing_message(), "Event title is required");
    }
}
