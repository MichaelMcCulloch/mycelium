// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified error type for `mycelium-node`.

use thiserror::Error;

/// Top-level error returned by `mycelium-node` orchestration, CLI, benchmark,
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("enclave error: {0}")] Enclave(#[from] mycelium_sys_enclave::EnclaveError),
    #[error("crypto error: {0}")] Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("keystore error: {0}")] Keystore(#[from] mycelium_keystore::KeystoreError),
    #[error("vault error: {0}")] Vault(#[from] mycelium_vault::VaultError),
    #[error("wire error: {0}")] Wire(#[from] mycelium_wire::WireError),
    #[error("dht error: {0}")] Dht(#[from] mycelium_dht::DhtError),
    #[error("trust error: {0}")] Trust(#[from] mycelium_trust::TrustError),
    #[error("bgp error: {0}")] Bgp(#[from] mycelium_bgp::BgpError),
    #[error("netstack error: {0}")] Netstack(#[from] mycelium_netstack::NetstackError),
    #[error("caps error: {0}")] Caps(#[from] mycelium_caps::CapsError),
    #[error("data error: {0}")] Data(#[from] mycelium_data::DataError),
    #[error("wasm error: {0}")] Wasm(#[from] mycelium_wasm::WasmError),
    #[error("ui error: {0}")] Ui(#[from] mycelium_ui::UiError),
    #[error("i/o error: {0}")] Io(#[from] std::io::Error),
    #[error("json serialization error: {0}")] Json(#[from] serde_json::Error),
    #[error("cbor codec error: {0}")] Cbor(String),
    #[error("cli argument error: {0}")] Cli(String),
    #[error("lifecycle transition rejected: {0}")] InvalidLifecycleTransition(String),
    #[error("capability control log capacity exceeded (max {0} resources)")] CapLogCapacityExceeded(usize),
    #[error("node not initialized at {0}")] NotInitialized(String),
    #[error("simulation invariant violated: {0}")] SimulationInvariant(String),
}
