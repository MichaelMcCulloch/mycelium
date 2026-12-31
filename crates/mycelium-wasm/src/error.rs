// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for the `mycelium-wasm` capability-sandboxed Wasmtime runtime.

use thiserror::Error;

/// Errors returned during applet verification, compilation, fuel metering,
#[derive(Debug, Error)]
pub enum WasmError {
    #[error("out of fuel: remaining={remaining}, required={required}")]
    OutOfFuel { remaining: u64, required: u64 },
    #[error("host-call fuel tariff arithmetic overflow")]
    FuelOverflow,
    #[error("invalid applet manifest: {0}")] InvalidManifest(String),
    #[error("ambient authority forbidden (zero-WASI sandbox): {0}")] AmbientAuthorityForbidden(String),
    #[error("applet memory limit {requested_mib} MiB out of bounds [{min_mib}, {max_mib}] MiB")]
    MemoryLimitOutOfBounds { requested_mib: u32, min_mib: u32, max_mib: u32 },
    #[error("invalid Bao root hex in manifest: {0}")] InvalidBaoRootHex(String),
    #[error("Wasm Bao Merkle root mismatch: expected={expected}, actual={actual}")]
    BaoRootMismatch { expected: String, actual: String },
    #[error("Suite 0x01 composite signature verification failed")]
    InvalidSuite01Signature,
    #[error("crypto error: {0}")] Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("capability error: {0}")] Caps(String),
    #[error("data plane error: {0}")] Data(String),
    #[error("UI view-model diff too large: {len} bytes (max {max} bytes)")]
    UiDiffTooLarge { len: usize, max: usize },
    #[error("invalid UI view-model diff JSON: {0}")] UiDiffInvalidJson(String),
    #[error("forbidden markup/script in UI view-model diff: {0}")] UiDiffForbiddenContent(&'static str),
    #[error("6NF relational attribute '{0}' is not allowed by applet manifest")] UnauthorizedRelAttr(String),
    #[error("Bao root '{0}' is not allowed by applet manifest")] UnauthorizedBaoRoot(String),
    #[error("gossip sub-topic '{0}' is not allowed by applet manifest")] UnauthorizedGossipTopic(String),
    #[error("UI view-model diff emission is not permitted by applet manifest")]
    UiDiffNotAllowed,
    #[error("capability denied: {0}")] CapabilityDenied(String),
    #[error("guest memory out of bounds: ptr={ptr}, len={len}, mem_size={mem_size}")]
    GuestMemoryOutOfBounds { ptr: u32, len: u32, mem_size: usize },
    #[error("guest output buffer too small: needed={needed}, capacity={capacity}")]
    BufferTooSmall { needed: usize, capacity: usize },
    #[error("applet is not registered/precompiled: {0}")] NotPrecompiled(String),
    #[error("pooling allocator capacity exhausted (max {max_instances} active instances)")]
    PoolCapacityExhausted { max_instances: u32 },
    #[error("applet execution exceeded epoch deadline")]
    EpochDeadlineExceeded,
    #[error("precompiled .cwasm AOT MAC verification failed for Bao root {0}")]
    InvalidAotMac(String),
    #[error("host-call limit exceeded ({max_calls} calls per turn)")]
    HostCallLimitExceeded { max_calls: u64 },
    #[error("applet sandbox capacity exceeded for {collection}: {len} > max {max}")]
    CapacityExceeded {
        collection: &'static str,
        len: usize,
        max: usize,
    },
    #[error("wasmtime error: {0}")] Wasmtime(String),
    #[error("background compilation task failed: {0}")] TaskJoin(String),
}

impl From<mycelium_caps::CapsError> for WasmError {
    fn from(err: mycelium_caps::CapsError) -> Self { Self::Caps(err.to_string()) }
}

impl From<mycelium_data::DataError> for WasmError {
    fn from(err: mycelium_data::DataError) -> Self { Self::Data(err.to_string()) }
}
