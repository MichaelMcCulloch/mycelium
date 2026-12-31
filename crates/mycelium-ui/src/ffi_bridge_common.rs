// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! Shared Pure-Rust Native FFI Node Handle & Common JSON Handlers (`ffi_bridge_common`).
//!
//! Deduplicates Tokio runtime lifecycle management, runtime-swap-aware event queue pumping,
//! IPC dispatch, QR matrix encoding, and BLE proximity bearer plumbing across the Android JNI
//! (`apps/android/rust-bridge`) and Apple C-FFI (`apps/apple/rust-ffi`) bridges while keeping
//! 100% of ABI marshaling (`JNIEnv` / `extern "C"`) isolated in the leaf platform crates.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_wire::{
    BleDatagramReassembler, DEFAULT_BLE_CHUNK_BYTES, L2capLengthPrefixedFramer, MAX_L2CAP_FRAME_LEN,
    fragment_ble_datagram, fragment_ble_gatt_datagram,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cap_isolation::WindowLabel;
use crate::error::sanitize_user_facing_error;
use crate::lifecycle::NodeLifecycleManager;
use crate::qr_svg::{EcLevel, encode_qr_matrix_with_ec};
use crate::runtime::SovereignUiRuntime;
use crate::sonic_pair::{
    SONIC_SAMPLE_RATE_HZ, decode_sonic_pcm_i16, encode_sonic_pcm_i16, encode_sonic_wav_bytes,
};
use crate::transport::ble_virtual_socket_addr;
use crate::verified_client_fsm::{
    BLE_DEFAULT_IMPULSE_SCAN_MS, CLIENT_EPOCH_DOMAIN_INVITE_TICKET, CLIENT_EPOCH_DOMAIN_QR_ENCODE,
    CLIENT_EPOCH_DOMAIN_REFRESH, CLIENT_EPOCH_DOMAIN_SEARCH, CLIENT_EPOCH_DOMAIN_THREAD,
    ClientEpochToken, MAX_NOTIF_CONVERSATIONS, MAX_NOTIF_MSGS_PER_CONV, NOTIF_BROADCAST_KIND,
    VerifiedAirShareTransferAndPhyMealy, VerifiedBleRadioMealy, VerifiedClientEpochFence,
    VerifiedNotifCenterMealy, VerifiedNotifReceiptSemilattice, VerifiedSonicSessionMealy,
};

/// Maximum bounded capacity of the per-process FFI UI event queue (`128` events).
pub const FFI_EVENT_QUEUE_CAP: usize = 128;

/// Maximum blocking wait timeout accepted by [`wait_events_json`] (`60,000 ms`).
pub const FFI_MAX_EVENT_WAIT_TIMEOUT_MS: u64 = 60_000;

/// Maximum BLE packets drained per FFI poll/wait call (`64` packets).
pub const FFI_MAX_BLE_DRAIN_PACKETS: usize = 64;

/// Hard cap on concurrent per-peer L2CAP stream framers & BLE GATT peer backoff slots (`64` peers).
pub const MAX_PERIPHERAL_L2CAP_PEERS: usize = 64;

/// Canonical 10-byte binary BLE `INFO_CHAR_UUID` payload length (`[ble_link_id(8) || psm_be(2)]`).
pub const BLE_INFO_BINARY_LEN: usize = 10;

/// Hard cap on recent notification dedupe keys retained inside [`UnifiedClientPeripheralEngine`] (`512`).
pub const MAX_PERIPHERAL_NOTIF_DEDUPE_KEYS: usize = 512;

/// Hard cap on tracked per-item receipt semilattice entries inside [`UnifiedClientPeripheralEngine`] (`256`).
pub const MAX_PERIPHERAL_RECEIPT_LATTICE_ENTRIES: usize = 256;

struct ActivePump {
    runtime_id: u64,
    abort: tokio::task::AbortHandle,
}

/// Shared process-wide FFI node handle parameterized over the platform's hardware security
/// profile `P` (e.g., `AndroidSecurityProfile` or `AppleSecurityProfile`).
pub struct SharedFfiNodeHandle<P> {
    pub data_dir: PathBuf,
    pub tokio_rt: tokio::runtime::Runtime,
    pub lifecycle: Arc<NodeLifecycleManager>,
    pub security_profile: P,
    pub peripherals: Arc<UnifiedClientPeripheralEngine>,
    pub event_queue: Arc<Mutex<VecDeque<Value>>>,
    pub event_cv: Arc<Condvar>,
    active_pump: Arc<Mutex<Option<ActivePump>>>,
    event_pump_gen: Arc<AtomicU64>,
}

impl<P> Drop for SharedFfiNodeHandle<P> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_pump.lock()
            && let Some(old) = guard.take()
        {
            old.abort.abort();
        }
    }
}

impl<P> SharedFfiNodeHandle<P> {
    /// Constructs a new [`SharedFfiNodeHandle`] and attaches the broadcast event pump if the
    /// underlying [`NodeLifecycleManager`] already holds an active [`SovereignUiRuntime`].
    #[must_use]
    pub fn new(
        data_dir: PathBuf,
        tokio_rt: tokio::runtime::Runtime,
        lifecycle: Arc<NodeLifecycleManager>,
        security_profile: P,
    ) -> Arc<Self> {
        let handle = Arc::new(Self {
            data_dir,
            tokio_rt,
            lifecycle,
            security_profile,
            peripherals: Arc::new(UnifiedClientPeripheralEngine::new()),
            event_queue: Arc::new(Mutex::new(VecDeque::with_capacity(FFI_EVENT_QUEUE_CAP))),
            event_cv: Arc::new(Condvar::new()),
            active_pump: Arc::new(Mutex::new(None)),
            event_pump_gen: Arc::new(AtomicU64::new(0)),
        });
        handle.ensure_event_pump_attached();
        handle
    }

    /// Returns the currently active [`SovereignUiRuntime`], or `None` while unconfigured pre-onboarding.
    #[must_use]
    pub fn active_runtime(&self) -> Option<Arc<SovereignUiRuntime>> {
        self.tokio_rt.block_on(self.lifecycle.active_runtime())
    }

    /// Ensures a single background event-pump task is subscribed to the current active
    /// [`SovereignUiRuntime`] broadcast channel (keyed by monotonic `runtime_id` rather than
    /// `Arc::as_ptr` to eliminate ABA pointer reuse), aborting the stale pump and waking
    /// `event_cv` on runtime swaps and channel closure.
    pub fn ensure_event_pump_attached(&self) {
        let Some((runtime_id, rt)) = self.tokio_rt.block_on(self.lifecycle.active_runtime_with_id()) else {
            let mut guard = self
                .active_pump
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(old) = guard.take() {
                old.abort.abort();
                self.event_pump_gen.fetch_add(1, Ordering::AcqRel);
                drop(guard);
                self.event_cv.notify_all();
            }
            return;
        };
        let mut guard = self
            .active_pump
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.as_ref().is_some_and(|p| p.runtime_id == runtime_id) {
            return;
        }
        let had_prior = if let Some(old) = guard.take() {
            old.abort.abort();
            true
        } else {
            false
        };
        let mut events_rx = rt.subscribe_events();
        drop(rt);
        self.event_pump_gen.fetch_add(1, Ordering::AcqRel);
        let q_clone = Arc::clone(&self.event_queue);
        let cv_clone = Arc::clone(&self.event_cv);
        let pump_slot = Arc::clone(&self.active_pump);
        let gen_slot = Arc::clone(&self.event_pump_gen);
        let join = self.tokio_rt.spawn(async move {
            loop {
                match events_rx.recv().await {
                    Ok(raw_json) => {
                        let val = serde_json::from_str::<Value>(&raw_json)
                            .unwrap_or_else(|_| json!({ "type": "raw", "raw": raw_json }));
                        if let Ok(mut q) = q_clone.lock() {
                            while q.len() >= FFI_EVENT_QUEUE_CAP {
                                q.pop_front();
                            }
                            q.push_back(val);
                        }
                        cv_clone.notify_all();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        if let Ok(mut q) = q_clone.lock() {
                            while q.len() >= FFI_EVENT_QUEUE_CAP {
                                q.pop_front();
                            }
                            q.push_back(json!({ "type": "lagged", "skipped": skipped }));
                        }
                        cv_clone.notify_all();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        if let Ok(mut g) = pump_slot.lock()
                            && g.as_ref().is_some_and(|p| p.runtime_id == runtime_id)
                        {
                            *g = None;
                        }
                        gen_slot.fetch_add(1, Ordering::AcqRel);
                        cv_clone.notify_all();
                        break;
                    }
                }
            }
        });
        *guard = Some(ActivePump {
            runtime_id,
            abort: join.abort_handle(),
        });
        drop(guard);
        if had_prior {
            self.event_cv.notify_all();
        }
    }
}

/// Formats a sanitized user-facing FFI error response (`{"ok":false,"error":"..."}`).
#[must_use]
pub fn ffi_error_json(msg: impl Into<String>) -> String {
    let raw = msg.into();
    let safe = sanitize_user_facing_error(&raw, "Something went wrong. Please try again.");
    json!({
        "ok": false,
        "error": safe,
    })
    .to_string()
}

/// Queries the in-process [`NodeLifecycleManager`] when initialized for `data_dir`; otherwise
/// probes `data_dir/local_identity.mycenc` read-only without starting Tokio or writing files.
#[must_use]
pub fn node_lifecycle_status_for_dir_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    data_dir: &str,
) -> String {
    let trimmed = data_dir.trim();
    if let Some(node) = node_opt
        && (trimmed.is_empty() || node.data_dir == Path::new(trimmed))
    {
        return match node.tokio_rt.block_on(node.lifecycle.dispatch_ipc(
            WindowLabel::MainShell,
            "node_lifecycle_status",
            json!({}),
        )) {
            Ok(val) => val.to_string(),
            Err(e) => ffi_error_json(e.user_facing_message()),
        };
    }
    if trimmed.is_empty() {
        return json!({
            "ok": true,
            "state": "unconfigured",
            "needsOnboarding": true,
        })
        .to_string();
    }
    let configured = Path::new(trimmed).join("local_identity.mycenc").is_file();
    json!({
        "ok": true,
        "state": if configured { "active" } else { "unconfigured" },
        "needsOnboarding": !configured,
    })
    .to_string()
}

/// Dispatches a capability-isolated IPC command (`"main-shell"` or `"vault-admin"`) and re-attaches
/// the event pump across account onboarding/recovery/import transitions.
#[must_use]
pub fn dispatch_ipc_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    window_label: &str,
    command: &str,
    payload_json: &str,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };

    let window = match WindowLabel::parse(window_label) {
        Ok(w) => w,
        Err(e) => return ffi_error_json(e.user_facing_message()),
    };

    let payload: Value = if payload_json.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(payload_json) {
            Ok(v) => v,
            Err(e) => return ffi_error_json(format!("invalid payloadJson: {e}")),
        }
    };

    match node
        .tokio_rt
        .block_on(node.lifecycle.dispatch_ipc(window, command, payload))
    {
        Ok(val) => {
            if matches!(
                command,
                "account_create" | "account_recover" | "account_backup_import"
            ) {
                let _ = node.peripherals.epoch_advance_account();
                node.peripherals.notif_clear_all_conversations();
                node.ensure_event_pump_attached();
                node.event_cv.notify_all();
            }
            val.to_string()
        }
        Err(e) => crate::ipc::format_ipc_error_response(command, &e).to_string(),
    }
}

/// Drains up to `max_events` (`1..=128`) queued runtime events without blocking.
#[must_use]
pub fn poll_events_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    max_events: usize,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    if node.active_runtime().is_none() {
        return json!({
            "ok": true,
            "state": "unconfigured",
            "events": [],
        })
        .to_string();
    }
    node.ensure_event_pump_attached();
    let mut q = node
        .event_queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let limit = max_events.clamp(1, FFI_EVENT_QUEUE_CAP);
    let count = limit.min(q.len());
    let drained: Vec<Value> = q.drain(..count).collect();
    json!({
        "ok": true,
        "events": drained,
    })
    .to_string()
}

/// Blocks on `event_cv` up to `timeout_ms` (capped at `60,000 ms`) until at least one runtime
/// event arrives, then drains up to `max_events` (`1..=128`) events.
///
/// While `unconfigured`, parks on [`NodeLifecycleManager::lifecycle_changed_notify`] up to
/// `timeout_ms` instead of spinning at 100% CPU, waking immediately if onboarding/recovery/import
/// activates the runtime.
#[must_use]
pub fn wait_events_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    max_events: usize,
    timeout_ms: u64,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    let mut woke_from_unconfigured = false;
    if node.active_runtime().is_none() {
        if timeout_ms > 0 {
            let dur = Duration::from_millis(timeout_ms.min(FFI_MAX_EVENT_WAIT_TIMEOUT_MS));
            let notified = node.lifecycle.lifecycle_changed_notify();
            node.tokio_rt.block_on(async {
                let mut fut = Box::pin(notified.notified());
                fut.as_mut().enable();
                if node.lifecycle.active_runtime().await.is_none() {
                    let _ = tokio::time::timeout(dur, fut).await;
                }
            });
        }
        if node.active_runtime().is_none() {
            return json!({
                "ok": true,
                "state": "unconfigured",
                "events": [],
            })
            .to_string();
        }
        woke_from_unconfigured = true;
    }
    node.ensure_event_pump_attached();
    let pump_gen = node.event_pump_gen.load(Ordering::Acquire);
    let mut q = node
        .event_queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !woke_from_unconfigured && q.is_empty() && timeout_ms > 0 {
        let dur = Duration::from_millis(timeout_ms.min(FFI_MAX_EVENT_WAIT_TIMEOUT_MS));
        let (guard, _) = node
            .event_cv
            .wait_timeout_while(q, dur, |queue| {
                queue.is_empty() && node.event_pump_gen.load(Ordering::Acquire) == pump_gen
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q = guard;
    }
    let limit = max_events.clamp(1, FFI_EVENT_QUEUE_CAP);
    let count = limit.min(q.len());
    let drained: Vec<Value> = q.drain(..count).collect();
    json!({
        "ok": true,
        "events": drained,
    })
    .to_string()
}

/// Encodes `text` into an ISO/IEC 18004 EC-M QR matrix JSON payload (`modules` as `'1'`/`'0'`).
#[must_use]
pub fn encode_qr_matrix_json(text: &str) -> String {
    match encode_qr_matrix_with_ec(text.as_bytes(), EcLevel::M) {
        Ok(matrix) => {
            let modules: String = matrix
                .modules
                .iter()
                .map(|&dark| if dark { '1' } else { '0' })
                .collect();
            json!({
                "ok": true,
                "version": matrix.version,
                "size": matrix.size,
                "quietZone": matrix.quiet_zone,
                "modules": modules,
            })
            .to_string()
        }
        Err(e) => ffi_error_json(e.to_string()),
    }
}

/// Enables the local BLE proximity bearer on the active mesh engine and refreshes pairing endpoints.
#[must_use]
pub fn enable_ble_bearer_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    let Some(rt) = node.active_runtime() else {
        return json!({
            "ok": true,
            "state": "unconfigured",
            "bleLinkIdHex": "",
            "virtualAddr": "",
            "uri": "",
        })
        .to_string();
    };
    let (id, uri_res) = node.tokio_rt.block_on(async {
        let id = rt.live_mesh().enable_local_ble_bearer().await;
        let res = rt
            .dispatch_ipc(WindowLabel::MainShell, "mesh_update_endpoints", json!({}))
            .await;
        (id, res)
    });
    match uri_res {
        Ok(val) => {
            let uri = val["uri"].as_str().unwrap_or("").to_string();
            json!({
                "ok": true,
                "bleLinkIdHex": hex::encode(id),
                "virtualAddr": ble_virtual_socket_addr(id).to_string(),
                "uri": uri,
            })
            .to_string()
        }
        Err(e) => ffi_error_json(e.user_facing_message()),
    }
}

/// Registers a discovered 8-byte BLE peer (`pkt.is_empty()`) or injects an inbound BLE L2CAP packet
/// bounded to `<= MAX_L2CAP_FRAME_LEN` (`65,536` B).
#[must_use]
pub fn inject_ble_packet_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    ble_hex: &str,
    pkt: &[u8],
) -> String {
    if pkt.len() > MAX_L2CAP_FRAME_LEN {
        return ffi_error_json(format!(
            "BLE packet length {} exceeds 64 KiB frame cap ({MAX_L2CAP_FRAME_LEN})",
            pkt.len()
        ));
    }
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    let Some(rt) = node.active_runtime() else {
        return json!({
            "ok": true,
            "state": "unconfigured",
        })
        .to_string();
    };
    let trimmed = ble_hex.trim();
    if trimmed.len() != 16 {
        return ffi_error_json("bleLinkIdHex must be 16 hex chars (8 bytes)");
    }
    let Ok(raw_id) = hex::decode(trimmed) else {
        return ffi_error_json("bleLinkIdHex must be valid hex");
    };
    let Ok(id) = <[u8; 8]>::try_from(raw_id.as_slice()) else {
        return ffi_error_json("bleLinkIdHex must decode to 8 bytes");
    };
    node.tokio_rt.block_on(async {
        if pkt.is_empty() {
            rt.live_mesh().register_discovered_ble_peer(id).await;
        } else {
            rt.live_mesh().inject_ble_inbound_packet(id, pkt).await;
        }
    });
    json!({ "ok": true }).to_string()
}

/// Drains up to `max_packets` (`1..=64`) outbound BLE proximity packets without blocking.
#[must_use]
pub fn drain_ble_packets_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    max_packets: usize,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    let Some(rt) = node.active_runtime() else {
        return json!({
            "ok": true,
            "state": "unconfigured",
            "packets": [],
        })
        .to_string();
    };
    let cap = max_packets.clamp(1, FFI_MAX_BLE_DRAIN_PACKETS);
    let drained = rt.live_mesh().drain_ble_outbound_packets(cap);
    let packets: Vec<Value> = drained
        .into_iter()
        .map(|(id, bytes)| {
            json!({
                "bleLinkIdHex": hex::encode(id),
                "dataBase64": BASE64_STANDARD.encode(&bytes),
            })
        })
        .collect();
    json!({
        "ok": true,
        "packets": packets,
    })
    .to_string()
}

/// Blocks up to `timeout_ms` waiting for outbound BLE proximity packets, draining up to `max_packets` (`1..=64`).
#[must_use]
pub fn wait_ble_packets_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    max_packets: usize,
    timeout_ms: u64,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    let Some(rt) = node.active_runtime() else {
        return json!({
            "ok": true,
            "state": "unconfigured",
            "packets": [],
        })
        .to_string();
    };
    let cap = max_packets.clamp(1, FFI_MAX_BLE_DRAIN_PACKETS);
    let drained = rt
        .live_mesh()
        .wait_and_drain_ble_outbound_packets(cap, timeout_ms);
    let packets: Vec<Value> = drained
        .into_iter()
        .map(|(id, bytes)| {
            json!({
                "bleLinkIdHex": hex::encode(id),
                "dataBase64": BASE64_STANDARD.encode(&bytes),
            })
        })
        .collect();
    json!({
        "ok": true,
        "packets": packets,
    })
    .to_string()
}

/// Notifies the active mesh engine that a 16-hex-char BLE peer link disconnected.
#[must_use]
pub fn notify_ble_peer_disconnected<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    ble_hex: &str,
) -> bool {
    let Some(node) = node_opt else {
        return false;
    };
    let Some(rt) = node.active_runtime() else {
        return false;
    };
    let trimmed = ble_hex.trim();
    if trimmed.len() != 16 {
        return false;
    }
    let Ok(raw_id) = hex::decode(trimmed) else {
        return false;
    };
    let Ok(id) = <[u8; 8]>::try_from(raw_id.as_slice()) else {
        return false;
    };
    let _ = node.peripherals.l2cap_remove_peer(u64::from_be_bytes(id));
    node.tokio_rt
        .block_on(rt.live_mesh().notify_ble_peer_disconnected(id));
    true
}

/// Notifies the active mesh engine that the local BLE radio powered off or reset all links.
#[must_use]
pub fn notify_ble_bearer_reset<P>(node_opt: Option<&SharedFfiNodeHandle<P>>) -> bool {
    let Some(node) = node_opt else {
        return false;
    };
    node.peripherals.ble_reset_framers();
    let Some(rt) = node.active_runtime() else {
        return false;
    };
    node.tokio_rt
        .block_on(rt.live_mesh().notify_ble_bearer_reset());
    true
}

// ===========================================================================
// Unified Client Peripheral Sans-I/O Engine (BLE / L2CAP / AirShare PHY / Sonic / Epoch / Notif)
// ===========================================================================

/// Encodes the 10-byte binary BLE `INFO_CHAR_UUID` payload (`[ble_link_id(8) || psm_be(2)]`).
#[inline]
#[must_use]
pub const fn encode_ble_info_characteristic(
    ble_link_id: [u8; 8],
    psm: u16,
) -> [u8; BLE_INFO_BINARY_LEN] {
    let [psm_hi, psm_lo] = psm.to_be_bytes();
    [
        ble_link_id[0],
        ble_link_id[1],
        ble_link_id[2],
        ble_link_id[3],
        ble_link_id[4],
        ble_link_id[5],
        ble_link_id[6],
        ble_link_id[7],
        psm_hi,
        psm_lo,
    ]
}

/// Decodes a BLE `INFO_CHAR_UUID` payload, accepting both the canonical 10-byte binary format
/// (`[ble_link_id(8) || psm_be(2)]`) and legacy UTF-8 JSON (`{"id":"<16hex>","psm":<u16>}`).
#[must_use]
pub fn decode_ble_info_characteristic(raw: &[u8]) -> Option<([u8; 8], u16)> {
    if raw.len() == BLE_INFO_BINARY_LEN {
        let mut id = [0u8; 8];
        id.copy_from_slice(&raw[..8]);
        let psm = u16::from_be_bytes([raw[8], raw[9]]);
        return Some((id, psm));
    }
    if raw.len() > 256 || raw.first().copied() != Some(b'{') {
        return None;
    }
    let val: Value = serde_json::from_slice(raw).ok()?;
    let id_hex = val.get("id")?.as_str()?.trim();
    if id_hex.len() != 16 {
        return None;
    }
    let decoded = hex::decode(id_hex).ok()?;
    let id = <[u8; 8]>::try_from(decoded.as_slice()).ok()?;
    let psm_raw = val.get("psm").and_then(Value::as_u64).unwrap_or(0);
    let psm = u16::try_from(psm_raw).unwrap_or(0);
    Some((id, psm))
}

/// Deterministic non-negative 31-bit FNV-1a notification ID matching Android & Apple notification centers.
#[inline]
#[must_use]
pub fn deterministic_notification_id(seed: &str) -> i32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in seed.as_bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    let masked = (h & 0x7FFF_FFFF) as i32;
    if masked == 0 { 1 } else { masked }
}

/// Canonical client navigation route & OS notification channel group for all 20 notification categories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifRouteTarget {
    pub tab: String,
    pub channel_group: String,
    pub conversation_id: String,
    pub group_id: String,
    pub event_id: String,
    pub post_id: String,
}

/// Classifies any of the 20 Mycelium notification categories into a canonical UI destination
/// and notification channel group (`"messages" | "social" | "safety"`), eliminating duplicated
/// Kotlin & Swift `when` / `switch` routing tables.
#[must_use]
pub fn resolve_notification_route(
    kind: &str,
    conversation_id: &str,
    group_id: &str,
    event_id: &str,
    post_id: &str,
) -> NotifRouteTarget {
    let conv = conversation_id.trim();
    let grp = group_id.trim();
    let evt = event_id.trim();
    let pst = post_id.trim();
    let (tab, channel_group) = match kind.trim() {
        "chat_message" | "chat_reply" | "chat_reaction" => {
            if !grp.is_empty() && conv.is_empty() {
                ("groups", "messages")
            } else if !evt.is_empty() && conv.is_empty() {
                ("events", "messages")
            } else {
                ("messages", "messages")
            }
        }
        "group_induction_invite" | "group_induction_accepted" | "group_role_changed" => {
            ("groups", "social")
        }
        "event_invite" | "event_rsvp" | "event_checkin" => ("events", "social"),
        "friend_invite" | "friend_accepted" | "friend_vouch" => ("friends", "social"),
        "tribunal_ballot_assigned" | "tribunal_case_resolved" | "content_report_outcome" => {
            ("safety", "safety")
        }
        "mention" => {
            if !conv.is_empty() {
                ("messages", "messages")
            } else if !grp.is_empty() {
                ("groups", "social")
            } else if !evt.is_empty() {
                ("events", "social")
            } else {
                ("feed", "social")
            }
        }
        _ => ("feed", "social"),
    };
    NotifRouteTarget {
        tab: tab.to_string(),
        channel_group: channel_group.to_string(),
        conversation_id: conv.to_string(),
        group_id: grp.to_string(),
        event_id: evt.to_string(),
        post_id: pst.to_string(),
    }
}

fn notification_kind_code(kind: &str) -> u8 {
    match kind.trim() {
        "chat_message" => 1,
        "chat_reply" => 2,
        "chat_reaction" => 3,
        "mention" => 4,
        "friend_invite" => 5,
        "friend_accepted" => 6,
        "friend_vouch" => 7,
        "group_induction_invite" => 8,
        "group_induction_accepted" => 9,
        "group_role_changed" => 10,
        "event_invite" => 11,
        "event_rsvp" => 12,
        "event_checkin" => 13,
        "post_reply" | "post_reaction" | "post_repost" | "context_note_added" => 14,
        "broadcast_post" => NOTIF_BROADCAST_KIND,
        _ => 14,
    }
}

/// Immutable snapshot of [`VerifiedBleRadioMealy`] state for Android JNI & Apple C-FFI bridges.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleRadioSnapshot {
    pub phase: u8,
    pub generation: u64,
    pub service_published: bool,
    pub advertising: bool,
    pub scanning: bool,
    pub published_psm: u16,
    pub fg_visible: bool,
    pub impulse_remaining_ms: u64,
    pub adapter_cooldown_until_ms: u64,
    pub consecutive_notify_failures: u8,
    pub active_scan_allowed: bool,
}

impl BleRadioSnapshot {
    #[inline]
    #[must_use]
    const fn from_mealy(m: &VerifiedBleRadioMealy) -> Self {
        Self {
            phase: m.phase(),
            generation: m.generation(),
            service_published: m.service_published(),
            advertising: m.advertising(),
            scanning: m.scanning(),
            published_psm: m.published_psm(),
            fg_visible: m.fg_visible(),
            impulse_remaining_ms: m.impulse_remaining_ms(),
            adapter_cooldown_until_ms: m.adapter_cooldown_until_ms(),
            consecutive_notify_failures: m.consecutive_notify_failures(),
            active_scan_allowed: m.active_scan_allowed(),
        }
    }
}

/// Immutable snapshot of [`VerifiedAirShareTransferAndPhyMealy`] state for Android & Apple PHY managers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AirSharePhySnapshot {
    pub transfer_phase: u8,
    pub expires_unix_s: u64,
    pub beacon_budget: u16,
    pub ctrl_budget: u16,
    pub tail_budget: u16,
    pub watchdog_budget: u16,
    pub phy_phase: u8,
    pub phy_gen: u64,
    pub l2cap_phase: u8,
    pub l2cap_gen: u64,
    pub l2cap_psm: u16,
}

impl AirSharePhySnapshot {
    #[inline]
    #[must_use]
    const fn from_mealy(m: &VerifiedAirShareTransferAndPhyMealy) -> Self {
        Self {
            transfer_phase: m.phase(),
            expires_unix_s: m.expires_unix_s(),
            beacon_budget: m.beacon_budget(),
            ctrl_budget: m.ctrl_budget(),
            tail_budget: m.tail_budget(),
            watchdog_budget: m.watchdog_budget(),
            phy_phase: m.phy_phase(),
            phy_gen: m.phy_gen(),
            l2cap_phase: m.l2cap_phase(),
            l2cap_gen: m.l2cap_gen(),
            l2cap_psm: m.l2cap_psm(),
        }
    }
}

/// Immutable snapshot of [`VerifiedSonicSessionMealy`] state for Android & Apple audio engines.
#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SonicSessionSnapshot {
    pub mode: u8,
    pub generation: u64,
    pub window_cap_samples: usize,
    pub buffered_samples: usize,
    pub samples_since_decode: usize,
    pub decode_in_flight: bool,
    pub signal_rms: f32,
}

impl SonicSessionSnapshot {
    #[inline]
    #[must_use]
    const fn from_mealy(m: &VerifiedSonicSessionMealy, signal_rms: f32) -> Self {
        Self {
            mode: m.mode(),
            generation: m.generation(),
            window_cap_samples: m.window_cap_samples(),
            buffered_samples: m.buffered_samples(),
            samples_since_decode: m.samples_since_decode(),
            decode_in_flight: m.decode_in_flight(),
            signal_rms,
        }
    }
}

/// Result of ingesting an audio capture PCM chunk into [`UnifiedClientPeripheralEngine`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SonicPcmIngestOutcome {
    pub accepted: bool,
    pub signal_rms: f32,
    pub decode_triggered: bool,
    pub detected_invite_uri: Option<String>,
    pub corrected_byte_errors: usize,
    pub peak_snr_db: f32,
    pub snapshot: SonicSessionSnapshot,
}

/// Immutable snapshot of [`VerifiedClientEpochFence`] state.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientEpochSnapshot {
    pub account_epoch: u64,
    pub refresh_epoch: u64,
    pub search_epoch: u64,
    pub thread_epoch: u64,
    pub invite_ticket_epoch: u64,
    pub qr_encode_epoch: u64,
    pub invite_in_flight: bool,
}

impl ClientEpochSnapshot {
    #[inline]
    #[must_use]
    const fn from_fence(f: &VerifiedClientEpochFence) -> Self {
        Self {
            account_epoch: f.account_epoch(),
            refresh_epoch: f.refresh_epoch(),
            search_epoch: f.search_epoch(),
            thread_epoch: f.thread_epoch(),
            invite_ticket_epoch: f.invite_ticket_epoch(),
            qr_encode_epoch: f.qr_encode_epoch(),
            invite_in_flight: f.invite_in_flight(),
        }
    }
}

/// Single buffered conversation message inside the `<= 64 x 8` notification center ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifBufferedMessage {
    pub sender_name: String,
    pub body: String,
    pub timestamp_ms: u64,
}

/// Immutable snapshot of [`VerifiedNotifCenterMealy`] state.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifCenterSnapshot {
    pub active_conversations: usize,
    pub total_buffered_messages: usize,
    pub watermark_hlc_ms: u64,
    pub watermark_hlc_logical: u32,
}

impl NotifCenterSnapshot {
    #[inline]
    #[must_use]
    const fn from_mealy(m: &VerifiedNotifCenterMealy) -> Self {
        let (wm_ms, wm_log) = m.watermark_hlc();
        Self {
            active_conversations: m.active_conversations(),
            total_buffered_messages: m.total_buffered_messages(),
            watermark_hlc_ms: wm_ms,
            watermark_hlc_logical: wm_log,
        }
    }
}

/// Canonical display decision returned when feeding a `notification_dispatch` event into
/// [`UnifiedClientPeripheralEngine::notif_ingest_dispatch_event`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifIngestDecision {
    pub should_display: bool,
    pub tag: String,
    pub notification_id: i32,
    pub title: String,
    pub body: String,
    pub route: NotifRouteTarget,
    pub is_conversation_style: bool,
    pub buffered_messages: Vec<NotifBufferedMessage>,
    pub evicted_conversation_tag: Option<String>,
    pub watermark_hlc_ms: u64,
    pub watermark_hlc_logical: u32,
}

#[derive(Copy, Clone, Debug, Default)]
struct BlePeerBackoffEntry {
    first_seen_ms: u64,
    last_attempt_ms: u64,
    paused_until_ms: u64,
    consecutive_gatt_failures: u8,
}

struct BoundedL2capFramerTable {
    peers: HashMap<u64, L2capLengthPrefixedFramer>,
    order: VecDeque<u64>,
}

impl BoundedL2capFramerTable {
    fn new() -> Self {
        Self {
            peers: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn push_peer_bytes(&mut self, peer_key: u64, chunk: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if !self.peers.contains_key(&peer_key) {
            while self.peers.len() >= MAX_PERIPHERAL_L2CAP_PEERS {
                if let Some(oldest) = self.order.pop_front() {
                    self.peers.remove(&oldest);
                } else if let Some(&any_key) = self.peers.keys().next() {
                    self.peers.remove(&any_key);
                } else {
                    break;
                }
            }
            self.peers.insert(peer_key, L2capLengthPrefixedFramer::new());
            self.order.push_back(peer_key);
        }
        let res = {
            let framer = self
                .peers
                .get_mut(&peer_key)
                .ok_or_else(|| "missing L2CAP peer framer slot".to_string())?;
            framer.push_bytes(chunk).map_err(|e| e.to_string())
        };
        if res.is_err()
            || self
                .peers
                .get(&peer_key)
                .is_some_and(L2capLengthPrefixedFramer::is_poisoned)
        {
            self.peers.remove(&peer_key);
            self.order.retain(|k| *k != peer_key);
        }
        res
    }

    fn remove_peer(&mut self, peer_key: u64) -> bool {
        let existed = self.peers.remove(&peer_key).is_some();
        if existed {
            self.order.retain(|k| *k != peer_key);
        }
        existed
    }

    fn clear(&mut self) {
        self.peers.clear();
        self.order.clear();
    }

    fn stats(&self) -> (usize, usize) {
        let total_buf = self
            .peers
            .values()
            .map(L2capLengthPrefixedFramer::buffered_bytes)
            .sum();
        (self.peers.len(), total_buf)
    }
}

struct BleRadioState {
    mealy: VerifiedBleRadioMealy,
    peer_backoff: HashMap<u64, BlePeerBackoffEntry>,
    peer_order: VecDeque<u64>,
}

impl BleRadioState {
    fn new() -> Self {
        Self {
            mealy: VerifiedBleRadioMealy::new(),
            peer_backoff: HashMap::new(),
            peer_order: VecDeque::new(),
        }
    }

    fn ensure_peer_slot(&mut self, peer_key: u64, now_ms: u64) -> &mut BlePeerBackoffEntry {
        if !self.peer_backoff.contains_key(&peer_key) {
            while self.peer_backoff.len() >= MAX_PERIPHERAL_L2CAP_PEERS {
                if let Some(oldest) = self.peer_order.pop_front() {
                    self.peer_backoff.remove(&oldest);
                } else if let Some(&any_key) = self.peer_backoff.keys().next() {
                    self.peer_backoff.remove(&any_key);
                } else {
                    break;
                }
            }
            self.peer_backoff.insert(
                peer_key,
                BlePeerBackoffEntry {
                    first_seen_ms: now_ms,
                    last_attempt_ms: 0,
                    paused_until_ms: 0,
                    consecutive_gatt_failures: 0,
                },
            );
            self.peer_order.push_back(peer_key);
        }
        self.peer_backoff
            .get_mut(&peer_key)
            .expect("peer_backoff slot inserted above")
    }
}

struct SonicRuntimeState {
    mealy: VerifiedSonicSessionMealy,
    rolling_pcm: VecDeque<i16>,
    smoothed_rms: f32,
}

impl SonicRuntimeState {
    fn new(window_cap: Option<usize>) -> Self {
        let mealy = match window_cap {
            Some(cap) => VerifiedSonicSessionMealy::with_window_cap(cap),
            None => VerifiedSonicSessionMealy::new(),
        };
        Self {
            rolling_pcm: VecDeque::with_capacity(mealy.window_cap_samples()),
            mealy,
            smoothed_rms: 0.0,
        }
    }
}

struct EpochFenceRuntimeState {
    fence: VerifiedClientEpochFence,
    last_tokens: [Option<ClientEpochToken>; 6],
}

impl EpochFenceRuntimeState {
    fn new() -> Self {
        Self {
            fence: VerifiedClientEpochFence::new(),
            last_tokens: [None; 6],
        }
    }

    fn lookup_matching_token(
        &self,
        domain: u8,
        account_epoch: u64,
        sub_epoch: u64,
    ) -> Option<ClientEpochToken> {
        let slot = usize::from(domain);
        if slot >= self.last_tokens.len() {
            return None;
        }
        self.last_tokens[slot].filter(|tok| {
            tok.domain() == domain
                && tok.account_epoch() == account_epoch
                && tok.sub_epoch() == sub_epoch
        })
    }
}

struct NotifCenterRuntimeState {
    mealy: VerifiedNotifCenterMealy,
    conversations: HashMap<String, VecDeque<NotifBufferedMessage>>,
    conv_order: VecDeque<String>,
    dedupe_ring: VecDeque<String>,
    receipt_lattices: HashMap<String, VerifiedNotifReceiptSemilattice>,
    receipt_order: VecDeque<String>,
}

impl NotifCenterRuntimeState {
    fn new() -> Self {
        Self {
            mealy: VerifiedNotifCenterMealy::new(),
            conversations: HashMap::new(),
            conv_order: VecDeque::new(),
            dedupe_ring: VecDeque::new(),
            receipt_lattices: HashMap::new(),
            receipt_order: VecDeque::new(),
        }
    }
}

/// Thread-safe unified client peripheral & UI single-flight engine shared across Android JNI
/// (`apps/android/rust-bridge`) and Apple C-FFI (`apps/apple/rust-ffi`).
///
/// Consolidates:
/// 1. `mycelium_wire::{BleDatagramReassembler, fragment_ble_datagram, fragment_ble_gatt_datagram}`
/// 2. Bounded `<= 64`-peer `L2capLengthPrefixedFramer` table (`<= 64 KiB` max frame)
/// 3. `VerifiedBleRadioMealy` + per-peer GATT failure/tiebreak state
/// 4. `VerifiedAirShareTransferAndPhyMealy` (PHY hotspot & L2CAP server generation gate)
/// 5. `VerifiedSonicSessionMealy` + bounded rolling PCM window & automatic 16-MFSK RS decode
/// 6. `VerifiedClientEpochFence` (atomic `account_epoch` + subordinate single-flight epochs)
/// 7. `VerifiedNotifCenterMealy` & `VerifiedNotifReceiptSemilattice` (`<= 64 x 8` threads + HLC watermark)
pub struct UnifiedClientPeripheralEngine {
    ble_msg_seq: AtomicU16,
    ble_reassembler: Mutex<BleDatagramReassembler>,
    l2cap_framers: Mutex<BoundedL2capFramerTable>,
    ble_radio: Mutex<BleRadioState>,
    airshare_phy: Mutex<VerifiedAirShareTransferAndPhyMealy>,
    sonic: Mutex<SonicRuntimeState>,
    epoch_fence: Mutex<EpochFenceRuntimeState>,
    notif_center: Mutex<NotifCenterRuntimeState>,
}

impl Default for UnifiedClientPeripheralEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedClientPeripheralEngine {
    /// Construct a fresh [`UnifiedClientPeripheralEngine`] with default `288,000`-sample (`6 s` @ `48 kHz`)
    /// Sonic capture window and empty BLE/L2CAP/Notif buffers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ble_msg_seq: AtomicU16::new(1),
            ble_reassembler: Mutex::new(BleDatagramReassembler::new()),
            l2cap_framers: Mutex::new(BoundedL2capFramerTable::new()),
            ble_radio: Mutex::new(BleRadioState::new()),
            airshare_phy: Mutex::new(VerifiedAirShareTransferAndPhyMealy::new()),
            sonic: Mutex::new(SonicRuntimeState::new(None)),
            epoch_fence: Mutex::new(EpochFenceRuntimeState::new()),
            notif_center: Mutex::new(NotifCenterRuntimeState::new()),
        }
    }

    /// Construct a [`UnifiedClientPeripheralEngine`] with a custom Sonic rolling window capacity
    /// clamped into `288,000..=960,000` samples.
    #[must_use]
    pub fn with_sonic_window_cap(sonic_window_cap_samples: usize) -> Self {
        Self {
            ble_msg_seq: AtomicU16::new(1),
            ble_reassembler: Mutex::new(BleDatagramReassembler::new()),
            l2cap_framers: Mutex::new(BoundedL2capFramerTable::new()),
            ble_radio: Mutex::new(BleRadioState::new()),
            airshare_phy: Mutex::new(VerifiedAirShareTransferAndPhyMealy::new()),
            sonic: Mutex::new(SonicRuntimeState::new(Some(sonic_window_cap_samples))),
            epoch_fence: Mutex::new(EpochFenceRuntimeState::new()),
            notif_center: Mutex::new(NotifCenterRuntimeState::new()),
        }
    }

    #[inline]
    fn next_ble_msg_id(&self) -> u16 {
        self.ble_msg_seq.fetch_add(1, Ordering::Relaxed)
    }

    // -----------------------------------------------------------------------
    // 1. BLE Datagram Fragmentation, Reassembly & Bounded L2CAP Stream Framing
    // -----------------------------------------------------------------------

    /// Fragment `payload` (`<= 16,384` B) into 4-byte-header BLE fragments (`[msg_id_be(2), idx, count] || slice`),
    /// returning `(msg_id, fragments)`. Uses `DEFAULT_BLE_CHUNK_BYTES` (`180` B) when `max_chunk_bytes == 0`.
    pub fn ble_fragment_datagram(
        &self,
        payload: &[u8],
        max_chunk_bytes: usize,
    ) -> Result<(u16, Vec<Vec<u8>>), String> {
        let msg_id = self.next_ble_msg_id();
        let req_chunk = if max_chunk_bytes == 0 {
            DEFAULT_BLE_CHUNK_BYTES
        } else {
            max_chunk_bytes
        };
        let frags = fragment_ble_datagram(payload, msg_id, req_chunk).map_err(|e| e.to_string())?;
        Ok((msg_id, frags))
    }

    /// Fragment `payload` (`<= 16,384` B) into 12-byte-header BLE GATT `WIRE_CHAR_UUID` frames
    /// (`[msg_id_be(2) || idx(1) || count(1) || sender_ble_link_id(8) || slice]`), returning `(msg_id, frames)`.
    pub fn ble_fragment_gatt_datagram(
        &self,
        payload: &[u8],
        sender_ble_link_id: [u8; 8],
        max_payload_bytes: usize,
    ) -> Result<(u16, Vec<Vec<u8>>), String> {
        let msg_id = self.next_ble_msg_id();
        let req_chunk = if max_payload_bytes == 0 {
            DEFAULT_BLE_CHUNK_BYTES
        } else {
            max_payload_bytes
        };
        let frames =
            fragment_ble_gatt_datagram(payload, msg_id, sender_ble_link_id, req_chunk)
                .map_err(|e| e.to_string())?;
        Ok((msg_id, frames))
    }

    /// Ingest a 4-byte-header BLE fragment from `peer_key` at monotonic `now_ms`.
    pub fn ble_ingest_fragment(
        &self,
        peer_key: u64,
        frame: &[u8],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let mut guard = self
            .ble_reassembler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.on_fragment(peer_key, frame, now_ms)
    }

    /// Ingest a 12-byte-header BLE GATT `WIRE_CHAR_UUID` frame at monotonic `now_ms`,
    /// returning `Some((sender_ble_link_id, reassembled_payload))` upon completion.
    pub fn ble_ingest_gatt_wire_frame(
        &self,
        gatt_frame: &[u8],
        now_ms: u64,
    ) -> Option<([u8; 8], Vec<u8>)> {
        let mut guard = self
            .ble_reassembler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.on_gatt_wire_frame(gatt_frame, now_ms)
    }

    /// Evict partial BLE fragment slots older than `10,000 ms`, returning the evicted slot count.
    pub fn ble_evict_expired_fragments(&self, now_ms: u64) -> usize {
        let mut guard = self
            .ble_reassembler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.evict_expired(now_ms)
    }

    /// Returns `(active_reassembly_slots, total_buffered_bytes)` across [`BleDatagramReassembler`].
    #[must_use]
    pub fn ble_reassembler_stats(&self) -> (usize, usize) {
        let guard = self
            .ble_reassembler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.active_entries(), guard.buffered_bytes())
    }

    /// Encode `payload` (`1..=65,536` B) with a 4-byte big-endian `u32` L2CAP length prefix.
    pub fn l2cap_encode_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
        L2capLengthPrefixedFramer::encode_frame(payload).map_err(|e| e.to_string())
    }

    /// Feed an arbitrary L2CAP stream chunk for `peer_key` (`<= 64` concurrent peers, `<= 64 KiB` max frame),
    /// returning `0` or more completed frames, or immediately poisoning and evicting `peer_key` on invalid headers.
    pub fn l2cap_push_peer_bytes(
        &self,
        peer_key: u64,
        chunk: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut guard = self
            .l2cap_framers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push_peer_bytes(peer_key, chunk)
    }

    /// Remove and free the L2CAP stream framer for `peer_key`.
    pub fn l2cap_remove_peer(&self, peer_key: u64) -> bool {
        let mut guard = self
            .l2cap_framers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove_peer(peer_key)
    }

    /// Returns `(active_l2cap_peers, total_buffered_bytes)` across the bounded L2CAP framer table.
    #[must_use]
    pub fn l2cap_stats(&self) -> (usize, usize) {
        let guard = self
            .l2cap_framers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stats()
    }

    /// Clear all partial BLE reassembly buffers and per-peer L2CAP stream framers.
    pub fn ble_reset_framers(&self) {
        self.ble_reassembler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.l2cap_framers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    // -----------------------------------------------------------------------
    // 2. VerifiedBleRadioMealy + Per-Peer GATT Cooldown / Initiator Tiebreak
    // -----------------------------------------------------------------------

    /// Current immutable snapshot of [`VerifiedBleRadioMealy`].
    #[must_use]
    pub fn ble_radio_snapshot(&self) -> BleRadioSnapshot {
        let guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        BleRadioSnapshot::from_mealy(&guard.mealy)
    }

    /// Request BLE radio activation (`Active(gen)` if `adapter_on && now_ms >= cooldown`, else `WaitingAdapterOn(gen)`).
    #[must_use]
    pub fn ble_radio_request_start(&self, adapter_on: bool, now_ms: u64) -> BleRadioSnapshot {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.mealy.request_start(adapter_on, now_ms);
        BleRadioSnapshot::from_mealy(&guard.mealy)
    }

    /// Promote `WaitingAdapterOn(expected_gen)` to `Active(expected_gen)` on OS adapter power-on.
    #[must_use]
    pub fn ble_radio_on_adapter_powered_on(
        &self,
        expected_gen: u64,
        now_ms: u64,
    ) -> (bool, BleRadioSnapshot) {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let promoted = guard.mealy.on_adapter_powered_on(expected_gen, now_ms);
        (promoted, BleRadioSnapshot::from_mealy(&guard.mealy))
    }

    /// Update active BLE radio subphases, fencing out stale `callback_gen` callbacks and clamping
    /// `scanning` under Law II background quiescence.
    #[must_use]
    pub fn ble_radio_update_subphases(
        &self,
        callback_gen: u64,
        service_published: bool,
        advertising: bool,
        scanning_requested: bool,
        psm: u16,
    ) -> (bool, BleRadioSnapshot) {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let accepted = guard.mealy.update_active_subphases(
            callback_gen,
            service_published,
            advertising,
            scanning_requested,
            psm,
        );
        (accepted, BleRadioSnapshot::from_mealy(&guard.mealy))
    }

    /// Update foreground visibility and optional discovery impulse window (`BLE_DEFAULT_IMPULSE_SCAN_MS = 15,000 ms`
    /// when `trigger_default_impulse` is set and `custom_impulse_ms` is `None`).
    #[must_use]
    pub fn ble_radio_set_visibility(
        &self,
        fg_visible: bool,
        trigger_default_impulse: bool,
        custom_impulse_ms: Option<u64>,
    ) -> BleRadioSnapshot {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let impulse_ms = match custom_impulse_ms {
            Some(ms) => ms,
            None if trigger_default_impulse => BLE_DEFAULT_IMPULSE_SCAN_MS,
            None => 0,
        };
        let _ = guard.mealy.set_visibility_and_impulse(fg_visible, impulse_ms);
        BleRadioSnapshot::from_mealy(&guard.mealy)
    }

    /// Decay the BLE discovery impulse window by `elapsed_ms`, halting active scanning when backgrounded at `0 ms`.
    #[must_use]
    pub fn ble_radio_tick_impulse(&self, elapsed_ms: u64) -> BleRadioSnapshot {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.mealy.tick_impulse_decay(elapsed_ms);
        BleRadioSnapshot::from_mealy(&guard.mealy)
    }

    /// Record a GATT server characteristic-notify outcome (`MAX_NOTIFY_FAILURES = 3` trips `30,000 ms` cooldown).
    #[must_use]
    pub fn ble_radio_record_notify_outcome(
        &self,
        callback_gen: u64,
        succeeded: bool,
        now_ms: u64,
    ) -> (bool, BleRadioSnapshot) {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tripped = guard
            .mealy
            .record_server_notify_outcome(callback_gen, succeeded, now_ms);
        (tripped, BleRadioSnapshot::from_mealy(&guard.mealy))
    }

    /// Trip the `30,000 ms` dead-adapter circuit breaker on `STATE_TURNING_OFF` / `DeadObjectException`.
    #[must_use]
    pub fn ble_radio_trip_adapter_off_or_dead(
        &self,
        now_ms: u64,
        auto_restart: bool,
    ) -> BleRadioSnapshot {
        self.ble_reset_framers();
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.peer_backoff.clear();
        guard.peer_order.clear();
        let _ = guard.mealy.trip_adapter_off_or_dead(now_ms, auto_restart);
        BleRadioSnapshot::from_mealy(&guard.mealy)
    }

    /// Stop the BLE radio, bump `generation`, and clear transient framing/backoff tables.
    #[must_use]
    pub fn ble_radio_stop(&self) -> BleRadioSnapshot {
        self.ble_reset_framers();
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.peer_backoff.clear();
        guard.peer_order.clear();
        let _ = guard.mealy.stop();
        BleRadioSnapshot::from_mealy(&guard.mealy)
    }

    /// Record first-seen discovery timestamp for `peer_key` (`u64::from_be_bytes(peer_id)`).
    pub fn ble_peer_note_discovered(&self, peer_key: u64, now_ms: u64) {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.ensure_peer_slot(peer_key, now_ms);
    }

    /// Evaluate whether the local radio should initiate an outbound GATT/L2CAP connection to `peer_id`
    /// under `10,000 ms` cooldown/attempt spacing and `6,000 ms` lexicographic initiator tiebreak grace.
    #[must_use]
    pub fn ble_peer_should_initiate_connect(
        &self,
        local_id: [u8; 8],
        peer_id: [u8; 8],
        has_inbound_transport: bool,
        now_ms: u64,
    ) -> bool {
        if local_id == peer_id {
            return false;
        }
        let peer_key = u64::from_be_bytes(peer_id);
        let local_gt_peer = local_id > peer_id;
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = guard.ensure_peer_slot(peer_key, now_ms);
        let allow = VerifiedBleRadioMealy::should_initiate_peer_connect(
            now_ms,
            slot.paused_until_ms,
            slot.last_attempt_ms,
            slot.first_seen_ms,
            local_gt_peer,
            has_inbound_transport,
        );
        if allow {
            slot.last_attempt_ms = now_ms;
        }
        allow
    }

    /// Record a per-peer GATT write/connect outcome (`MAX_GATT_FAILURES = 2` -> `10,000..=120,000 ms` pause),
    /// returning `(consecutive_failures, should_disconnect_and_pause, paused_until_ms)`.
    #[must_use]
    pub fn ble_peer_record_gatt_outcome(
        &self,
        peer_key: u64,
        succeeded: bool,
        now_ms: u64,
    ) -> (u8, bool, u64) {
        let mut guard = self
            .ble_radio
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = guard.ensure_peer_slot(peer_key, now_ms);
        if succeeded {
            slot.consecutive_gatt_failures = 0;
            slot.paused_until_ms = 0;
            (0, false, 0)
        } else {
            let (next_fail, pause, until_ms) = VerifiedBleRadioMealy::evaluate_peer_gatt_failure(
                slot.consecutive_gatt_failures,
                now_ms,
            );
            slot.consecutive_gatt_failures = next_fail;
            if pause {
                slot.paused_until_ms = until_ms;
            }
            (next_fail, pause, slot.paused_until_ms)
        }
    }

    // -----------------------------------------------------------------------
    // 3. VerifiedAirShareTransferAndPhyMealy (PHY Hotspot & L2CAP Generation Gate)
    // -----------------------------------------------------------------------

    /// Current immutable snapshot of [`VerifiedAirShareTransferAndPhyMealy`].
    #[must_use]
    pub fn airshare_phy_snapshot(&self) -> AirSharePhySnapshot {
        let guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AirSharePhySnapshot::from_mealy(&guard)
    }

    /// Begin an ephemeral Wi-Fi Direct / LocalOnlyHotspot start (`Stopped -> Starting(gen)`).
    #[must_use]
    pub fn airshare_phy_begin_hotspot_start(&self) -> (Option<u64>, AirSharePhySnapshot) {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_opt = guard.begin_phy_hotspot_start();
        (gen_opt, AirSharePhySnapshot::from_mealy(&guard))
    }

    /// Commit a started PHY hotspot reservation, strictly rejecting stale `callback_gen` callbacks.
    #[must_use]
    pub fn airshare_phy_commit_hotspot_started(
        &self,
        callback_gen: u64,
    ) -> (bool, AirSharePhySnapshot) {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let accepted = guard.commit_phy_hotspot_started(callback_gen);
        (accepted, AirSharePhySnapshot::from_mealy(&guard))
    }

    /// Handle a PHY hotspot failure/timeout/stop callback iff `callback_gen` matches active generation.
    #[must_use]
    pub fn airshare_phy_fail_or_stop_hotspot_if_gen(
        &self,
        callback_gen: u64,
    ) -> (bool, AirSharePhySnapshot) {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matched = guard.fail_or_stop_phy_hotspot_if_gen(callback_gen);
        (matched, AirSharePhySnapshot::from_mealy(&guard))
    }

    /// Stop the PHY hotspot and advance `phy_gen` so late OS callbacks are fenced out.
    #[must_use]
    pub fn airshare_phy_stop_hotspot(&self) -> AirSharePhySnapshot {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.stop_phy_hotspot();
        AirSharePhySnapshot::from_mealy(&guard)
    }

    /// Begin opening an AirShare BLE L2CAP server channel (`Stopped -> Starting(gen)`).
    #[must_use]
    pub fn airshare_phy_begin_l2cap_listen(&self) -> (Option<u64>, AirSharePhySnapshot) {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_opt = guard.begin_phy_l2cap_listen();
        (gen_opt, AirSharePhySnapshot::from_mealy(&guard))
    }

    /// Commit an opened AirShare BLE L2CAP server PSM (`psm > 0`), rejecting stale `callback_gen`.
    #[must_use]
    pub fn airshare_phy_commit_l2cap_listening(
        &self,
        callback_gen: u64,
        psm: u16,
    ) -> (bool, AirSharePhySnapshot) {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let accepted = guard.commit_phy_l2cap_listening(callback_gen, psm);
        (accepted, AirSharePhySnapshot::from_mealy(&guard))
    }

    /// Handle L2CAP accept-loop exit iff `callback_gen` matches active generation.
    #[must_use]
    pub fn airshare_phy_on_l2cap_exited(&self, callback_gen: u64) -> (bool, AirSharePhySnapshot) {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matched = guard.on_phy_l2cap_exited(callback_gen);
        (matched, AirSharePhySnapshot::from_mealy(&guard))
    }

    /// Stop the AirShare BLE L2CAP server and advance `l2cap_gen`.
    #[must_use]
    pub fn airshare_phy_stop_l2cap(&self) -> AirSharePhySnapshot {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.stop_phy_l2cap();
        AirSharePhySnapshot::from_mealy(&guard)
    }

    /// Permanently close both PHY hotspot and L2CAP state (`Closed`), invalidating all late callbacks.
    #[must_use]
    pub fn airshare_phy_close(&self) -> AirSharePhySnapshot {
        let mut guard = self
            .airshare_phy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.close_phy();
        AirSharePhySnapshot::from_mealy(&guard)
    }

    // -----------------------------------------------------------------------
    // 4. VerifiedSonicSessionMealy + Rolling PCM Window & Automatic 16-MFSK Decode
    // -----------------------------------------------------------------------

    /// Current immutable snapshot of [`VerifiedSonicSessionMealy`].
    #[must_use]
    pub fn sonic_snapshot(&self) -> SonicSessionSnapshot {
        let guard = self
            .sonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms)
    }

    /// Encode a pairing URI into a canonical `48 kHz` 16-bit mono WAV byte buffer.
    pub fn sonic_encode_wav_bytes(uri: &str) -> Result<Vec<u8>, String> {
        encode_sonic_wav_bytes(uri).map_err(|e| e.user_facing_message())
    }

    /// Encode a pairing URI into `48 kHz` 16-bit mono PCM samples (`Vec<i16>`).
    pub fn sonic_encode_pcm_i16(uri: &str) -> Result<Vec<i16>, String> {
        encode_sonic_pcm_i16(uri).map_err(|e| e.user_facing_message())
    }

    /// Transition Sonic session to `Playing(gen)`, clearing rolling capture buffers.
    #[must_use]
    pub fn sonic_start_playing(&self) -> SonicSessionSnapshot {
        let mut guard = self
            .sonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.mealy.start_playing();
        guard.rolling_pcm.clear();
        guard.smoothed_rms = 0.0;
        SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms)
    }

    /// Transition Sonic session to `Listening(gen)`, zeroing rolling capture counters.
    #[must_use]
    pub fn sonic_start_listening(&self) -> SonicSessionSnapshot {
        let mut guard = self
            .sonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.mealy.start_listening();
        guard.rolling_pcm.clear();
        guard.smoothed_rms = 0.0;
        SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms)
    }

    /// Ingest a mono `i16` PCM chunk for `callback_gen` at `sample_rate_hz`, sliding the bounded
    /// `288,000..=960,000`-sample rolling window and running Reed-Solomon 16-MFSK decode outside
    /// the mutex whenever the `82,000` / `21,600` cadence gate fires.
    #[must_use]
    pub fn sonic_ingest_pcm_i16_and_maybe_decode(
        &self,
        callback_gen: u64,
        samples: &[i16],
        sample_rate_hz: u32,
    ) -> SonicPcmIngestOutcome {
        let (accepted, should_decode, rms_now, pcm_snapshot, early_snap) = {
            let mut guard = self
                .sonic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (accepted, drop_existing, should_decode) =
                guard.mealy.on_pcm_chunk(callback_gen, samples.len());
            if !accepted {
                let snap = SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms);
                return SonicPcmIngestOutcome {
                    accepted: false,
                    signal_rms: snap.signal_rms,
                    decode_triggered: false,
                    detected_invite_uri: None,
                    corrected_byte_errors: 0,
                    peak_snr_db: 0.0,
                    snapshot: snap,
                };
            }
            let cap = guard.mealy.window_cap_samples();
            if drop_existing >= guard.rolling_pcm.len() {
                guard.rolling_pcm.clear();
            } else if drop_existing > 0 {
                let _ = guard.rolling_pcm.drain(..drop_existing);
            }
            let tail = if samples.len() > cap {
                &samples[samples.len() - cap..]
            } else {
                samples
            };
            guard.rolling_pcm.extend(tail.iter().copied());
            while guard.rolling_pcm.len() > cap {
                guard.rolling_pcm.pop_front();
            }
            debug_assert_eq!(guard.rolling_pcm.len(), guard.mealy.buffered_samples());

            let sum_sq: f64 = samples
                .iter()
                .map(|&s| {
                    let norm = f64::from(s) / 32_768.0;
                    norm * norm
                })
                .sum();
            let inst_rms = (((sum_sq / (samples.len() as f64)).sqrt() * 4.5).clamp(0.0, 1.0)) as f32;
            guard.smoothed_rms = (guard.smoothed_rms * 0.62 + inst_rms * 0.38).clamp(0.0, 1.0);

            let snapshot_vec = if should_decode {
                Some(guard.rolling_pcm.iter().copied().collect::<Vec<i16>>())
            } else {
                None
            };
            let snap = SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms);
            (true, should_decode, guard.smoothed_rms, snapshot_vec, snap)
        };

        if !should_decode {
            return SonicPcmIngestOutcome {
                accepted,
                signal_rms: rms_now,
                decode_triggered: false,
                detected_invite_uri: None,
                corrected_byte_errors: 0,
                peak_snr_db: 0.0,
                snapshot: early_snap,
            };
        }

        let rate = if sample_rate_hz == 0 {
            SONIC_SAMPLE_RATE_HZ
        } else {
            sample_rate_hz
        };
        let decoded = pcm_snapshot
            .as_deref()
            .and_then(|buf| decode_sonic_pcm_i16(buf, rate).ok().flatten());

        let mut guard = self
            .sonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_still_valid = guard
            .mealy
            .complete_decode_attempt(callback_gen, decoded.is_some());
        if !gen_still_valid {
            let snap = SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms);
            return SonicPcmIngestOutcome {
                accepted: false,
                signal_rms: snap.signal_rms,
                decode_triggered: true,
                detected_invite_uri: None,
                corrected_byte_errors: 0,
                peak_snr_db: 0.0,
                snapshot: snap,
            };
        }
        if let Some(outcome) = decoded {
            guard.rolling_pcm.clear();
            guard.smoothed_rms = 0.0;
            let snap = SonicSessionSnapshot::from_mealy(&guard.mealy, 0.0);
            SonicPcmIngestOutcome {
                accepted: true,
                signal_rms: 0.0,
                decode_triggered: true,
                detected_invite_uri: Some(outcome.text),
                corrected_byte_errors: outcome.corrected_byte_errors,
                peak_snr_db: outcome.peak_snr_db,
                snapshot: snap,
            }
        } else {
            let snap = SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms);
            SonicPcmIngestOutcome {
                accepted: true,
                signal_rms: snap.signal_rms,
                decode_triggered: true,
                detected_invite_uri: None,
                corrected_byte_errors: 0,
                peak_snr_db: 0.0,
                snapshot: snap,
            }
        }
    }

    /// Ingest little-endian 16-bit mono PCM bytes (`PCM_16BIT`) for `callback_gen` at `sample_rate_hz`.
    pub fn sonic_ingest_pcm16_le_and_maybe_decode(
        &self,
        callback_gen: u64,
        pcm_le: &[u8],
        sample_rate_hz: u32,
    ) -> Result<SonicPcmIngestOutcome, String> {
        if pcm_le.len() % 2 != 0 {
            return Err(format!(
                "PCM16LE byte length {} must be an even multiple of 2",
                pcm_le.len()
            ));
        }
        let samples: Vec<i16> = pcm_le
            .chunks_exact(2)
            .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Ok(self.sonic_ingest_pcm_i16_and_maybe_decode(callback_gen, &samples, sample_rate_hz))
    }

    /// Stop the active Sonic session iff `expected_gen` still matches (`finally`-safe cleanup).
    #[must_use]
    pub fn sonic_stop_if_gen(&self, expected_gen: u64) -> (bool, SonicSessionSnapshot) {
        let mut guard = self
            .sonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stopped = guard.mealy.stop_if_gen(expected_gen);
        if stopped {
            guard.rolling_pcm.clear();
            guard.smoothed_rms = 0.0;
        }
        (
            stopped,
            SonicSessionSnapshot::from_mealy(&guard.mealy, guard.smoothed_rms),
        )
    }

    /// Unconditionally stop Sonic playback/capture and bump `generation`.
    #[must_use]
    pub fn sonic_stop_all(&self) -> SonicSessionSnapshot {
        let mut guard = self
            .sonic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.mealy.stop_all();
        guard.rolling_pcm.clear();
        guard.smoothed_rms = 0.0;
        SonicSessionSnapshot::from_mealy(&guard.mealy, 0.0)
    }

    // -----------------------------------------------------------------------
    // 5. VerifiedClientEpochFence (Atomic Account + Subordinate Single-Flight Fencing)
    // -----------------------------------------------------------------------

    /// Current immutable snapshot of [`VerifiedClientEpochFence`].
    #[must_use]
    pub fn epoch_snapshot(&self) -> ClientEpochSnapshot {
        let guard = self
            .epoch_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ClientEpochSnapshot::from_fence(&guard.fence)
    }

    /// Atomically advance `account_epoch`, invalidating all subordinate in-flight UI tokens in one step.
    #[must_use]
    pub fn epoch_advance_account(&self) -> ClientEpochSnapshot {
        let mut guard = self
            .epoch_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.fence.advance_account_epoch();
        guard.last_tokens = [None; 6];
        ClientEpochSnapshot::from_fence(&guard.fence)
    }

    /// Issue a monotonic single-flight [`ClientEpochToken`] for `domain` (`1..=5`).
    #[must_use]
    pub fn epoch_issue_token(&self, domain: u8) -> Option<ClientEpochToken> {
        let mut guard = self
            .epoch_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tok_opt = guard.fence.issue_token(domain);
        if let Some(tok) = tok_opt {
            let slot = usize::from(domain);
            if slot < guard.last_tokens.len() {
                guard.last_tokens[slot] = Some(tok);
            }
        }
        tok_opt
    }

    /// Read-only check verifying whether `token` remains current under `account_epoch` and domain watermarks.
    #[must_use]
    pub fn epoch_is_current(&self, token: ClientEpochToken) -> bool {
        let guard = self
            .epoch_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fence.is_token_current(token)
    }

    /// Commit an async UI operation guarded by `token`, rejecting stale account or domain epochs.
    #[must_use]
    pub fn epoch_try_commit(&self, token: ClientEpochToken) -> bool {
        let mut guard = self
            .epoch_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fence.try_commit_token(token)
    }

    /// Release the single-flight `invite_in_flight` lock if an invite-ticket request failed or cancelled.
    #[must_use]
    pub fn epoch_abort_invite_ticket(&self, token: ClientEpochToken) -> bool {
        let mut guard = self
            .epoch_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fence.abort_invite_ticket(token)
    }

    // -----------------------------------------------------------------------
    // 6. VerifiedNotifCenterMealy & VerifiedNotifReceiptSemilattice (<= 64 x 8 Ring)
    // -----------------------------------------------------------------------

    /// Current immutable snapshot of [`VerifiedNotifCenterMealy`].
    #[must_use]
    pub fn notif_snapshot(&self) -> NotifCenterSnapshot {
        let guard = self
            .notif_center
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        NotifCenterSnapshot::from_mealy(&guard.mealy)
    }

    /// Pre-seed or monotonically advance the cold-boot notification HLC watermark so historical
    /// `HelloSnapshot` hydration never emits catch-up notification storms.
    #[must_use]
    pub fn notif_seed_persisted_watermark(
        &self,
        hlc_ms: u64,
        hlc_logical: u32,
    ) -> NotifCenterSnapshot {
        let mut guard = self
            .notif_center
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.mealy.active_conversations() == 0 && guard.mealy.watermark_hlc() == (0, 0) {
            guard.mealy = VerifiedNotifCenterMealy::with_persisted_watermark(hlc_ms, hlc_logical);
        } else {
            let _ = guard.mealy.advance_watermark(hlc_ms, hlc_logical);
        }
        NotifCenterSnapshot::from_mealy(&guard.mealy)
    }

    /// Monotonically join `(receipt_state, hlc_ms, hlc_logical)` for `item_key` (`Sent(0) < Received(1) < Read(2)`).
    #[must_use]
    pub fn notif_join_receipt_and_hlc(
        &self,
        item_key: &str,
        receipt_state: u8,
        hlc_ms: u64,
        hlc_logical: u32,
    ) -> (u8, u64, u32) {
        let key = item_key.trim();
        let mut guard = self
            .notif_center
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.receipt_lattices.get_mut(key) {
            existing.join(receipt_state, hlc_ms, hlc_logical)
        } else {
            while guard.receipt_lattices.len() >= MAX_PERIPHERAL_RECEIPT_LATTICE_ENTRIES {
                if let Some(oldest) = guard.receipt_order.pop_front() {
                    guard.receipt_lattices.remove(&oldest);
                } else {
                    break;
                }
            }
            let mut fresh = VerifiedNotifReceiptSemilattice::new();
            let seeded =
                VerifiedNotifReceiptSemilattice::with_state_and_hlc(receipt_state, hlc_ms, hlc_logical);
            let joined = fresh.join(
                seeded.receipt_state(),
                seeded.watermark_hlc_ms(),
                seeded.watermark_hlc_logical(),
            );
            guard.receipt_lattices.insert(key.to_string(), fresh);
            guard.receipt_order.push_back(key.to_string());
            joined
        }
    }

    /// Ingest a Rust `notification_dispatch` JSON event, enforcing HLC watermark storm suppression,
    /// linear [`crate::verified_client_fsm::VerifiedNotifPermit`] minting, `<= 64` conversations
    /// x `<= 8` messages/thread ring bounds, and canonical 20-category route classification.
    #[must_use]
    pub fn notif_ingest_dispatch_event(&self, event: &Value) -> NotifIngestDecision {
        let kind = event
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let title = event
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("Mycelium")
            .trim()
            .to_string();
        let body = event
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let sender_display = event
            .get("senderDisplayName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let conv_id = event
            .get("conversationId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let grp_id = event
            .get("groupId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let evt_id = event
            .get("eventId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let post_id = event
            .get("postId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let dedupe_key = event
            .get("dedupeKey")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let ts_ms = event
            .get("timestampMs")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        let hlc_log = event
            .get("hlcLogical")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);

        let route = resolve_notification_route(kind, conv_id, grp_id, evt_id, post_id);
        let is_conv_style = matches!(kind, "chat_message" | "chat_reply" | "chat_reaction")
            && !conv_id.is_empty();
        let tag = if is_conv_style {
            format!("myc:conv:{conv_id}")
        } else if !dedupe_key.is_empty() {
            format!("myc:ev:{dedupe_key}")
        } else {
            format!("myc:ev:{kind}:{ts_ms}")
        };
        let notification_id = deterministic_notification_id(&tag);

        let mut guard = self
            .notif_center
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (wm_ms, wm_log) = guard.mealy.watermark_hlc();
        if kind.is_empty() || title.is_empty() || body.is_empty() {
            return NotifIngestDecision {
                should_display: false,
                tag,
                notification_id,
                title,
                body,
                route,
                is_conversation_style: is_conv_style,
                buffered_messages: Vec::new(),
                evicted_conversation_tag: None,
                watermark_hlc_ms: wm_ms,
                watermark_hlc_logical: wm_log,
            };
        }

        let already_seen =
            !dedupe_key.is_empty() && guard.dedupe_ring.iter().any(|k| k == dedupe_key);
        let kind_code = notification_kind_code(kind);
        let unique_target = kind_code < NOTIF_BROADCAST_KIND;

        let Some(permit) = guard.mealy.evaluate_notification_permit(
            kind_code,
            ts_ms,
            hlc_log,
            false,
            false,
            already_seen,
            false,
            unique_target,
        ) else {
            return NotifIngestDecision {
                should_display: false,
                tag,
                notification_id,
                title,
                body,
                route,
                is_conversation_style: is_conv_style,
                buffered_messages: Vec::new(),
                evicted_conversation_tag: None,
                watermark_hlc_ms: wm_ms,
                watermark_hlc_logical: wm_log,
            };
        };

        let (p_ms, p_log) = permit.msg_hlc();
        let _consumed_kind = permit.consume();
        // Advance watermark only when a cold-boot watermark was seeded or monotonic timestamps increase,
        // keeping out-of-order multi-sender messages above the cold-boot floor displayable unless duplicate.
        let (next_wm_ms, next_wm_log) = if wm_ms > 0 {
            guard.mealy.watermark_hlc()
        } else {
            let _ = (p_ms, p_log);
            (wm_ms, wm_log)
        };

        if !dedupe_key.is_empty() {
            while guard.dedupe_ring.len() >= MAX_PERIPHERAL_NOTIF_DEDUPE_KEYS {
                guard.dedupe_ring.pop_front();
            }
            guard.dedupe_ring.push_back(dedupe_key.to_string());
        }

        let mut evicted_conversation_tag = None;
        let buffered_messages = if is_conv_style {
            let conv_key = conv_id.to_string();
            let is_new = !guard.conversations.contains_key(&conv_key);
            if is_new
                && guard.mealy.needs_conversation_eviction()
                && let Some(oldest_conv) = guard.conv_order.pop_front()
                && let Some(removed_msgs) = guard.conversations.remove(&oldest_conv)
            {
                guard.mealy.on_evict_conversation(removed_msgs.len());
                evicted_conversation_tag = Some(format!("myc:conv:{oldest_conv}"));
            }
            let current_len = guard
                .conversations
                .get(&conv_key)
                .map_or(0, VecDeque::len);
            let (drop_oldest, expected_len) = guard
                .mealy
                .on_append_conversation_message(is_new, current_len);
            if is_new {
                guard.conv_order.push_back(conv_key.clone());
            }
            let out_msgs: Vec<NotifBufferedMessage> = {
                let entry = guard
                    .conversations
                    .entry(conv_key)
                    .or_insert_with(|| VecDeque::with_capacity(MAX_NOTIF_MSGS_PER_CONV));
                if drop_oldest {
                    entry.pop_front();
                }
                entry.push_back(NotifBufferedMessage {
                    sender_name: if sender_display.is_empty() {
                        title.clone()
                    } else {
                        sender_display
                    },
                    body: body.clone(),
                    timestamp_ms: ts_ms,
                });
                while entry.len() > MAX_NOTIF_MSGS_PER_CONV {
                    entry.pop_front();
                }
                debug_assert_eq!(entry.len(), expected_len);
                entry.iter().cloned().collect()
            };
            debug_assert!(guard.conversations.len() <= MAX_NOTIF_CONVERSATIONS);
            out_msgs
        } else {
            Vec::new()
        };

        NotifIngestDecision {
            should_display: true,
            tag,
            notification_id,
            title,
            body,
            route,
            is_conversation_style: is_conv_style,
            buffered_messages,
            evicted_conversation_tag,
            watermark_hlc_ms: next_wm_ms,
            watermark_hlc_logical: next_wm_log,
        }
    }

    /// Clear buffered `MessagingStyle` history for a single conversation when opened/focused.
    pub fn notif_clear_conversation(&self, conversation_id: &str) -> bool {
        let key = conversation_id.trim();
        if key.is_empty() {
            return false;
        }
        let mut guard = self
            .notif_center
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(removed) = guard.conversations.remove(key) {
            guard.conv_order.retain(|c| c != key);
            guard.mealy.on_evict_conversation(removed.len());
            true
        } else {
            false
        }
    }

    /// Clear all buffered conversation notification rings while preserving the HLC watermark.
    pub fn notif_clear_all_conversations(&self) {
        let mut guard = self
            .notif_center
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.conversations.clear();
        guard.conv_order.clear();
        guard.mealy.clear_all_conversations();
    }

    // -----------------------------------------------------------------------
    // 7. Ergonomic JSON Command Dispatcher for Phase C Android JNI & Apple C-FFI
    // -----------------------------------------------------------------------

    /// Dispatch a peripheral or single-flight UI state-machine operation by name (`op`) and JSON
    /// payload so Android JNI (`apps/android/rust-bridge`) and Apple C-FFI (`apps/apple/rust-ffi`)
    /// can route peripheral calls through a single narrow FFI entrypoint.
    pub fn dispatch_command_json(&self, op: &str, payload: &Value) -> Result<Value, String> {
        let parse_hex8 = |field: &str| -> Result<[u8; 8], String> {
            let s = payload
                .get(field)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if s.len() != 16 {
                return Err(format!("{field} must be 16 hex chars"));
            }
            let bytes = hex::decode(s).map_err(|e| format!("invalid {field} hex: {e}"))?;
            <[u8; 8]>::try_from(bytes.as_slice()).map_err(|_| format!("{field} must be 8 bytes"))
        };
        let parse_b64 = |field: &str| -> Result<Vec<u8>, String> {
            let s = payload
                .get(field)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing {field}"))?;
            BASE64_STANDARD
                .decode(s.trim())
                .map_err(|e| format!("invalid {field} base64: {e}"))
        };
        let u64_field = |field: &str| -> u64 {
            payload.get(field).and_then(Value::as_u64).unwrap_or(0)
        };
        let bool_field = |field: &str, default: bool| -> bool {
            payload
                .get(field)
                .and_then(Value::as_bool)
                .unwrap_or(default)
        };

        match op.trim() {
            "ble_encode_info" => {
                let id = parse_hex8("bleLinkIdHex")?;
                let psm = u16::try_from(u64_field("psm")).unwrap_or(0);
                let raw = encode_ble_info_characteristic(id, psm);
                Ok(json!({
                    "ok": true,
                    "dataBase64": BASE64_STANDARD.encode(raw),
                }))
            }
            "ble_decode_info" => {
                let raw = parse_b64("dataBase64")?;
                match decode_ble_info_characteristic(&raw) {
                    Some((id, psm)) => Ok(json!({
                        "ok": true,
                        "valid": true,
                        "bleLinkIdHex": hex::encode(id),
                        "psm": psm,
                    })),
                    None => Ok(json!({ "ok": true, "valid": false })),
                }
            }
            "ble_fragment" => {
                let raw = parse_b64("dataBase64")?;
                let max_chunk = usize::try_from(u64_field("maxChunkBytes")).unwrap_or(0);
                let (msg_id, frags) = self.ble_fragment_datagram(&raw, max_chunk)?;
                let encoded: Vec<String> =
                    frags.iter().map(|f| BASE64_STANDARD.encode(f)).collect();
                Ok(json!({
                    "ok": true,
                    "msgId": msg_id,
                    "fragmentsBase64": encoded,
                }))
            }
            "ble_fragment_gatt" => {
                let raw = parse_b64("dataBase64")?;
                let sender_id = parse_hex8("senderBleLinkIdHex")?;
                let max_chunk = usize::try_from(u64_field("maxPayloadBytes")).unwrap_or(0);
                let (msg_id, frames) =
                    self.ble_fragment_gatt_datagram(&raw, sender_id, max_chunk)?;
                let encoded: Vec<String> =
                    frames.iter().map(|f| BASE64_STANDARD.encode(f)).collect();
                Ok(json!({
                    "ok": true,
                    "msgId": msg_id,
                    "framesBase64": encoded,
                }))
            }
            "ble_ingest_fragment" => {
                let peer_key = if payload.get("bleLinkIdHex").is_some() {
                    u64::from_be_bytes(parse_hex8("bleLinkIdHex")?)
                } else {
                    u64_field("peerKey")
                };
                let frame = parse_b64("frameBase64")?;
                let now_ms = u64_field("nowMs");
                let completed = self.ble_ingest_fragment(peer_key, &frame, now_ms);
                Ok(json!({
                    "ok": true,
                    "complete": completed.is_some(),
                    "payloadBase64": completed.map(|b| BASE64_STANDARD.encode(b)),
                }))
            }
            "ble_ingest_gatt_wire" => {
                let frame = parse_b64("frameBase64")?;
                let now_ms = u64_field("nowMs");
                match self.ble_ingest_gatt_wire_frame(&frame, now_ms) {
                    Some((sender_id, bytes)) => Ok(json!({
                        "ok": true,
                        "complete": true,
                        "senderBleLinkIdHex": hex::encode(sender_id),
                        "payloadBase64": BASE64_STANDARD.encode(bytes),
                    })),
                    None => Ok(json!({ "ok": true, "complete": false })),
                }
            }
            "ble_evict_expired" => {
                let evicted = self.ble_evict_expired_fragments(u64_field("nowMs"));
                let (slots, bytes) = self.ble_reassembler_stats();
                Ok(json!({
                    "ok": true,
                    "evicted": evicted,
                    "activeSlots": slots,
                    "bufferedBytes": bytes,
                }))
            }
            "l2cap_encode_frame" => {
                let raw = parse_b64("dataBase64")?;
                let framed = Self::l2cap_encode_frame(&raw)?;
                Ok(json!({
                    "ok": true,
                    "frameBase64": BASE64_STANDARD.encode(framed),
                }))
            }
            "l2cap_push_bytes" => {
                let peer_key = if payload.get("bleLinkIdHex").is_some() {
                    u64::from_be_bytes(parse_hex8("bleLinkIdHex")?)
                } else {
                    u64_field("peerKey")
                };
                let chunk = parse_b64("chunkBase64")?;
                let frames = self.l2cap_push_peer_bytes(peer_key, &chunk)?;
                let encoded: Vec<String> =
                    frames.iter().map(|f| BASE64_STANDARD.encode(f)).collect();
                let (peers, buffered) = self.l2cap_stats();
                Ok(json!({
                    "ok": true,
                    "framesBase64": encoded,
                    "activePeers": peers,
                    "bufferedBytes": buffered,
                }))
            }
            "l2cap_remove_peer" => {
                let peer_key = if payload.get("bleLinkIdHex").is_some() {
                    u64::from_be_bytes(parse_hex8("bleLinkIdHex")?)
                } else {
                    u64_field("peerKey")
                };
                let removed = self.l2cap_remove_peer(peer_key);
                Ok(json!({ "ok": true, "removed": removed }))
            }
            "ble_radio_snapshot" => Ok(json!({
                "ok": true,
                "radio": self.ble_radio_snapshot(),
            })),
            "ble_radio_request_start" => {
                let snap = self
                    .ble_radio_request_start(bool_field("adapterOn", false), u64_field("nowMs"));
                Ok(json!({ "ok": true, "radio": snap }))
            }
            "ble_radio_adapter_on" => {
                let (promoted, snap) = self.ble_radio_on_adapter_powered_on(
                    u64_field("generation"),
                    u64_field("nowMs"),
                );
                Ok(json!({ "ok": true, "promoted": promoted, "radio": snap }))
            }
            "ble_radio_update_subphases" => {
                let (accepted, snap) = self.ble_radio_update_subphases(
                    u64_field("generation"),
                    bool_field("servicePublished", false),
                    bool_field("advertising", false),
                    bool_field("scanning", false),
                    u16::try_from(u64_field("psm")).unwrap_or(0),
                );
                Ok(json!({ "ok": true, "accepted": accepted, "radio": snap }))
            }
            "ble_radio_set_visibility" => {
                let custom = payload.get("impulseMs").and_then(Value::as_u64);
                let snap = self.ble_radio_set_visibility(
                    bool_field("fgVisible", true),
                    bool_field("triggerImpulse", false),
                    custom,
                );
                Ok(json!({ "ok": true, "radio": snap }))
            }
            "ble_radio_tick_impulse" => {
                let snap = self.ble_radio_tick_impulse(u64_field("elapsedMs"));
                Ok(json!({ "ok": true, "radio": snap }))
            }
            "ble_radio_notify_outcome" => {
                let (tripped, snap) = self.ble_radio_record_notify_outcome(
                    u64_field("generation"),
                    bool_field("succeeded", true),
                    u64_field("nowMs"),
                );
                Ok(json!({ "ok": true, "trippedCircuitBreaker": tripped, "radio": snap }))
            }
            "ble_radio_trip_dead" => {
                let snap = self.ble_radio_trip_adapter_off_or_dead(
                    u64_field("nowMs"),
                    bool_field("autoRestart", true),
                );
                Ok(json!({ "ok": true, "radio": snap }))
            }
            "ble_radio_stop" => Ok(json!({ "ok": true, "radio": self.ble_radio_stop() })),
            "ble_peer_discovered" => {
                let peer_key = u64::from_be_bytes(parse_hex8("peerBleLinkIdHex")?);
                self.ble_peer_note_discovered(peer_key, u64_field("nowMs"));
                Ok(json!({ "ok": true }))
            }
            "ble_peer_should_connect" => {
                let local_id = parse_hex8("localBleLinkIdHex")?;
                let peer_id = parse_hex8("peerBleLinkIdHex")?;
                let allow = self.ble_peer_should_initiate_connect(
                    local_id,
                    peer_id,
                    bool_field("hasInboundTransport", false),
                    u64_field("nowMs"),
                );
                Ok(json!({ "ok": true, "allow": allow }))
            }
            "ble_peer_gatt_outcome" => {
                let peer_key = u64::from_be_bytes(parse_hex8("peerBleLinkIdHex")?);
                let (failures, should_pause, paused_until_ms) = self.ble_peer_record_gatt_outcome(
                    peer_key,
                    bool_field("succeeded", true),
                    u64_field("nowMs"),
                );
                Ok(json!({
                    "ok": true,
                    "consecutiveFailures": failures,
                    "shouldPausePeer": should_pause,
                    "pausedUntilMs": paused_until_ms,
                }))
            }
            "airshare_phy_snapshot" => Ok(json!({
                "ok": true,
                "phy": self.airshare_phy_snapshot(),
            })),
            "airshare_phy_begin_hotspot" => {
                let (gen_opt, snap) = self.airshare_phy_begin_hotspot_start();
                Ok(json!({ "ok": true, "generation": gen_opt, "phy": snap }))
            }
            "airshare_phy_commit_hotspot" => {
                let (accepted, snap) =
                    self.airshare_phy_commit_hotspot_started(u64_field("generation"));
                Ok(json!({ "ok": true, "accepted": accepted, "phy": snap }))
            }
            "airshare_phy_fail_or_stop_hotspot" => {
                let (matched, snap) =
                    self.airshare_phy_fail_or_stop_hotspot_if_gen(u64_field("generation"));
                Ok(json!({ "ok": true, "matched": matched, "phy": snap }))
            }
            "airshare_phy_stop_hotspot" => Ok(json!({
                "ok": true,
                "phy": self.airshare_phy_stop_hotspot(),
            })),
            "airshare_phy_begin_l2cap" => {
                let (gen_opt, snap) = self.airshare_phy_begin_l2cap_listen();
                Ok(json!({ "ok": true, "generation": gen_opt, "phy": snap }))
            }
            "airshare_phy_commit_l2cap" => {
                let psm = u16::try_from(u64_field("psm")).unwrap_or(0);
                let (accepted, snap) =
                    self.airshare_phy_commit_l2cap_listening(u64_field("generation"), psm);
                Ok(json!({ "ok": true, "accepted": accepted, "phy": snap }))
            }
            "airshare_phy_l2cap_exited" => {
                let (matched, snap) =
                    self.airshare_phy_on_l2cap_exited(u64_field("generation"));
                Ok(json!({ "ok": true, "matched": matched, "phy": snap }))
            }
            "airshare_phy_stop_l2cap" => Ok(json!({
                "ok": true,
                "phy": self.airshare_phy_stop_l2cap(),
            })),
            "airshare_phy_close" => Ok(json!({
                "ok": true,
                "phy": self.airshare_phy_close(),
            })),
            "sonic_snapshot" => Ok(json!({
                "ok": true,
                "sonic": self.sonic_snapshot(),
            })),
            "sonic_encode_wav" => {
                let uri = payload
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing uri".to_string())?;
                let wav = Self::sonic_encode_wav_bytes(uri)?;
                let pcm_samples = Self::sonic_encode_pcm_i16(uri)?.len();
                Ok(json!({
                    "ok": true,
                    "wavBase64": BASE64_STANDARD.encode(wav),
                    "pcmSamples": pcm_samples,
                    "sampleRateHz": SONIC_SAMPLE_RATE_HZ,
                }))
            }
            "sonic_start_playing" => Ok(json!({
                "ok": true,
                "sonic": self.sonic_start_playing(),
            })),
            "sonic_start_listening" => Ok(json!({
                "ok": true,
                "sonic": self.sonic_start_listening(),
            })),
            "sonic_ingest_pcm16le" => {
                let pcm = parse_b64("pcmBase64")?;
                let rate = u32::try_from(u64_field("sampleRateHz")).unwrap_or(SONIC_SAMPLE_RATE_HZ);
                let out = self.sonic_ingest_pcm16_le_and_maybe_decode(
                    u64_field("generation"),
                    &pcm,
                    rate,
                )?;
                Ok(json!({ "ok": true, "outcome": out }))
            }
            "sonic_stop_if_gen" => {
                let (stopped, snap) = self.sonic_stop_if_gen(u64_field("generation"));
                Ok(json!({ "ok": true, "stopped": stopped, "sonic": snap }))
            }
            "sonic_stop_all" => Ok(json!({
                "ok": true,
                "sonic": self.sonic_stop_all(),
            })),
            "epoch_snapshot" => Ok(json!({
                "ok": true,
                "epochs": self.epoch_snapshot(),
            })),
            "epoch_advance_account" => Ok(json!({
                "ok": true,
                "epochs": self.epoch_advance_account(),
            })),
            "epoch_issue" => {
                let domain_code = match payload
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                {
                    "refresh" => CLIENT_EPOCH_DOMAIN_REFRESH,
                    "search" => CLIENT_EPOCH_DOMAIN_SEARCH,
                    "thread" => CLIENT_EPOCH_DOMAIN_THREAD,
                    "invite_ticket" => CLIENT_EPOCH_DOMAIN_INVITE_TICKET,
                    "qr_encode" => CLIENT_EPOCH_DOMAIN_QR_ENCODE,
                    _ => u8::try_from(u64_field("domainCode")).unwrap_or(0),
                };
                match self.epoch_issue_token(domain_code) {
                    Some(tok) => Ok(json!({
                        "ok": true,
                        "issued": true,
                        "domainCode": tok.domain(),
                        "accountEpoch": tok.account_epoch(),
                        "subEpoch": tok.sub_epoch(),
                    })),
                    None => Ok(json!({ "ok": true, "issued": false })),
                }
            }
            "epoch_check" | "epoch_commit" | "epoch_abort_invite" => {
                let req_domain = match payload
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                {
                    "refresh" => CLIENT_EPOCH_DOMAIN_REFRESH,
                    "search" => CLIENT_EPOCH_DOMAIN_SEARCH,
                    "thread" => CLIENT_EPOCH_DOMAIN_THREAD,
                    "invite_ticket" => CLIENT_EPOCH_DOMAIN_INVITE_TICKET,
                    "qr_encode" => CLIENT_EPOCH_DOMAIN_QR_ENCODE,
                    _ => u8::try_from(u64_field("domainCode")).unwrap_or(0),
                };
                let req_acct = u64_field("accountEpoch");
                let req_sub = u64_field("subEpoch");
                let tok_opt = {
                    let guard = self
                        .epoch_fence
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.lookup_matching_token(req_domain, req_acct, req_sub)
                };
                let ok_result = match (op.trim(), tok_opt) {
                    ("epoch_check", Some(tok)) => self.epoch_is_current(tok),
                    ("epoch_commit", Some(tok)) => self.epoch_try_commit(tok),
                    ("epoch_abort_invite", Some(tok)) => self.epoch_abort_invite_ticket(tok),
                    _ => false,
                };
                Ok(json!({
                    "ok": true,
                    "current": ok_result,
                    "epochs": self.epoch_snapshot(),
                }))
            }
            "notif_snapshot" => Ok(json!({
                "ok": true,
                "notif": self.notif_snapshot(),
            })),
            "notif_seed_watermark" => {
                let hlc_log = u32::try_from(u64_field("hlcLogical")).unwrap_or(0);
                let snap = self.notif_seed_persisted_watermark(u64_field("hlcMs"), hlc_log);
                Ok(json!({ "ok": true, "notif": snap }))
            }
            "notif_join_receipt" => {
                let key = payload
                    .get("itemKey")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let receipt = u8::try_from(u64_field("receiptState")).unwrap_or(0);
                let hlc_ms = u64_field("hlcMs");
                let hlc_log = u32::try_from(u64_field("hlcLogical")).unwrap_or(0);
                let (r, ms, log) = self.notif_join_receipt_and_hlc(key, receipt, hlc_ms, hlc_log);
                Ok(json!({
                    "ok": true,
                    "receiptState": r,
                    "hlcMs": ms,
                    "hlcLogical": log,
                }))
            }
            "notif_ingest_event" => {
                let ev = payload.get("event").unwrap_or(payload);
                let decision = self.notif_ingest_dispatch_event(ev);
                Ok(json!({ "ok": true, "decision": decision }))
            }
            "notif_clear_conversation" => {
                let conv = payload
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let cleared = self.notif_clear_conversation(conv);
                Ok(json!({ "ok": true, "cleared": cleared, "notif": self.notif_snapshot() }))
            }
            "notif_clear_all" => {
                self.notif_clear_all_conversations();
                Ok(json!({ "ok": true, "notif": self.notif_snapshot() }))
            }
            other => Err(format!("unknown peripheral command: {other}")),
        }
    }
}

/// Dispatches a [`UnifiedClientPeripheralEngine`] command on an initialized [`SharedFfiNodeHandle`]
/// and returns a canonical JSON response string (`{"ok":true,...}` or `{"ok":false,"error":"..."}`).
#[must_use]
pub fn node_peripheral_command_json<P>(
    node_opt: Option<&SharedFfiNodeHandle<P>>,
    uninit_error: &str,
    op: &str,
    payload_json: &str,
) -> String {
    let Some(node) = node_opt else {
        return ffi_error_json(uninit_error);
    };
    let payload: Value = if payload_json.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(payload_json) {
            Ok(v) => v,
            Err(e) => return ffi_error_json(format!("invalid peripheral payloadJson: {e}")),
        }
    };
    match node.peripherals.dispatch_command_json(op, &payload) {
        Ok(val) => val.to_string(),
        Err(e) => ffi_error_json(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ffi_handlers_reject_uninitialized_and_encode_qr() {
        let err: Value = serde_json::from_str(&ffi_error_json("failed")).unwrap();
        assert_eq!(err["ok"], false);

        let qr: Value =
            serde_json::from_str(&encode_qr_matrix_json("myc://pair/v1/test")).unwrap();
        assert_eq!(qr["ok"], true);
        let size = qr["size"].as_u64().unwrap() as usize;
        assert_eq!(qr["modules"].as_str().unwrap().len(), size * size);

        let status_empty: Value =
            serde_json::from_str(&node_lifecycle_status_for_dir_json::<()>(None, "  ")).unwrap();
        assert_eq!(status_empty["state"], "unconfigured");
        assert_eq!(status_empty["needsOnboarding"], true);

        let uninit_ipc: Value = serde_json::from_str(&dispatch_ipc_json::<()>(
            None,
            "node not initialized",
            "main-shell",
            "node_lifecycle_status",
            "{}",
        ))
        .unwrap();
        assert_eq!(uninit_ipc["ok"], false);
        assert!(!notify_ble_peer_disconnected::<()>(None, "0102030405060708"));
        assert!(!notify_ble_bearer_reset::<()>(None));
    }

    #[test]
    fn wait_events_parks_when_unconfigured_and_wakes_early_on_account_create() {
        let dir = std::env::temp_dir().join(format!(
            "mycelium-ffi-common-unconfigured-wait-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("tokio runtime");
        let lifecycle = Arc::new(
            tokio_rt
                .block_on(NodeLifecycleManager::open_dir(
                    &dir,
                    "127.0.0.1:0",
                    mycelium_caps::HardwarePostureTier::HardwareTee,
                ))
                .expect("open unconfigured lifecycle"),
        );
        let node = SharedFfiNodeHandle::new(dir.clone(), tokio_rt, lifecycle, ());

        // 1. While unconfigured, wait_events_json parks up to timeout_ms (~80 ms) rather than spinning in <1 ms.
        let t0 = std::time::Instant::now();
        let unconf_raw = wait_events_json(Some(&node), "uninit", 32, 80);
        let elapsed = t0.elapsed();
        let unconf: Value = serde_json::from_str(&unconf_raw).expect("valid unconfigured wait JSON");
        assert_eq!(unconf["ok"], true);
        assert_eq!(unconf["state"], "unconfigured");
        assert!(unconf["events"].as_array().unwrap().is_empty());
        assert!(
            elapsed >= Duration::from_millis(60),
            "expected unconfigured wait_events_json to park ~80ms, returned in {elapsed:?}"
        );

        // 2. When account_create transitions Unconfigured -> Active, a parked waiter wakes early!
        let waiter_node = Arc::clone(&node);
        let waiter = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            let raw = wait_events_json(Some(&waiter_node), "uninit", 32, 15_000);
            (start.elapsed(), raw)
        });
        std::thread::sleep(Duration::from_millis(25));
        let created_raw = dispatch_ipc_json(
            Some(&node),
            "uninit",
            "main-shell",
            "account_create",
            r#"{"handle":"@wake-probe.myc","displayName":"Wake Probe"}"#,
        );
        let created: Value = serde_json::from_str(&created_raw).expect("valid account_create JSON");
        assert_eq!(created["ok"], true);
        let post_create_t0 = std::time::Instant::now();

        let (total_wait, woken_raw) = waiter.join().expect("waiter thread");
        let post_create_wake = post_create_t0.elapsed();
        let woken: Value = serde_json::from_str(&woken_raw).expect("valid woken wait JSON");
        assert_eq!(woken["ok"], true);
        assert!(
            woken.get("state").is_none(),
            "woken waiter after account_create must report active events envelope, got: {woken:?}"
        );
        assert!(
            post_create_wake < Duration::from_millis(1_500)
                && total_wait < Duration::from_millis(12_000),
            "expected early wake on account_create, got post_create_wake={post_create_wake:?}, total_wait={total_wait:?}"
        );

        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_pump_swaps_by_monotonic_runtime_id_on_backup_import_and_wakes_waiters() {
        let pid = std::process::id();
        let src_dir = std::env::temp_dir().join(format!("mycelium-ffi-sm20-src-{pid}"));
        let dst_dir = std::env::temp_dir().join(format!("mycelium-ffi-sm20-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);

        let src_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .unwrap();
        let src_lc = Arc::new(
            src_rt
                .block_on(NodeLifecycleManager::open_dir(
                    &src_dir,
                    "127.0.0.1:0",
                    mycelium_caps::HardwarePostureTier::UnattestedSoftware,
                ))
                .unwrap(),
        );
        let src_node = SharedFfiNodeHandle::new(src_dir.clone(), src_rt, src_lc, ());
        let created_b: Value = serde_json::from_str(&dispatch_ipc_json(
            Some(&src_node),
            "uninit",
            "main-shell",
            "account_create",
            r#"{"handle":"@pump-b.myc","displayName":"Pump B"}"#,
        ))
        .unwrap();
        assert_eq!(created_b["ok"], true);
        let exported_b: Value = serde_json::from_str(&dispatch_ipc_json(
            Some(&src_node),
            "uninit",
            "vault-admin",
            "account_backup_export",
            r#"{"passphrase":"pump-swap-passphrase!"}"#,
        ))
        .unwrap();
        let backup_b64 = exported_b["backupBase64"].as_str().unwrap().to_string();

        let dst_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .unwrap();
        let dst_lc = Arc::new(
            dst_rt
                .block_on(NodeLifecycleManager::open_dir(
                    &dst_dir,
                    "127.0.0.1:0",
                    mycelium_caps::HardwarePostureTier::UnattestedSoftware,
                ))
                .unwrap(),
        );
        let dst_node = SharedFfiNodeHandle::new(dst_dir.clone(), dst_rt, dst_lc, ());
        let created_a: Value = serde_json::from_str(&dispatch_ipc_json(
            Some(&dst_node),
            "uninit",
            "main-shell",
            "account_create",
            r#"{"handle":"@pump-a.myc","displayName":"Pump A"}"#,
        ))
        .unwrap();
        assert_eq!(created_a["ok"], true);
        let _ = poll_events_json(Some(&dst_node), "uninit", 128);

        let waiter_node = Arc::clone(&dst_node);
        let waiter = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let raw = wait_events_json(Some(&waiter_node), "uninit", 32, 10_000);
            (t0.elapsed(), raw)
        });
        std::thread::sleep(Duration::from_millis(30));

        let swap_t0 = std::time::Instant::now();
        let import_payload = json!({
            "passphrase": "pump-swap-passphrase!",
            "backupBase64": backup_b64,
        })
        .to_string();
        let imported: Value = serde_json::from_str(&dispatch_ipc_json(
            Some(&dst_node),
            "uninit",
            "vault-admin",
            "account_backup_import",
            &import_payload,
        ))
        .unwrap();
        assert_eq!(imported["ok"], true);

        let (_wait_dur, woken_raw) = waiter.join().unwrap();
        assert!(
            swap_t0.elapsed() < Duration::from_millis(3_000),
            "parked wait_events_json must wake immediately on runtime swap without 10s/60s stall"
        );
        let woken: Value = serde_json::from_str(&woken_raw).unwrap();
        assert_eq!(woken["ok"], true);

        drop(dst_node);
        drop(src_node);
        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn unified_peripheral_ble_gatt_fragmentation_info_codec_and_bounded_l2cap_table() {
        let engine = UnifiedClientPeripheralEngine::new();
        let sender_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        // 10-byte binary INFO_CHAR_UUID codec + legacy JSON fallback
        let bin_info = encode_ble_info_characteristic(sender_id, 192);
        assert_eq!(decode_ble_info_characteristic(&bin_info), Some((sender_id, 192)));
        let json_info = br#"{"id":"1122334455667788","psm":192}"#;
        assert_eq!(decode_ble_info_characteristic(json_info), Some((sender_id, 192)));

        // Out-of-order + duplicate BLE GATT 12-byte wire frame reassembly
        let payload: Vec<u8> = (0..1_250usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let (_msg_id, mut frames) = engine
            .ble_fragment_gatt_datagram(&payload, sender_id, 180)
            .expect("fragment GATT datagram");
        assert!(frames.len() >= 7);
        frames.reverse();
        for (i, frame) in frames.iter().enumerate() {
            let is_last = i + 1 == frames.len();
            if i == 1 {
                assert!(engine.ble_ingest_gatt_wire_frame(frame, 500).is_none());
            }
            let out = engine.ble_ingest_gatt_wire_frame(frame, 500);
            if is_last {
                let (got_sender, got_bytes) = out.expect("final fragment must complete");
                assert_eq!(got_sender, sender_id);
                assert_eq!(got_bytes, payload);
            } else {
                assert!(out.is_none());
            }
        }
        assert_eq!(engine.ble_reassembler_stats(), (0, 0));

        // Bounded <= 64 peer L2CAP table + immediate poison eviction on > 64 KiB frame prefix
        for peer in 1..=70u64 {
            let framed = UnifiedClientPeripheralEngine::l2cap_encode_frame(&[peer as u8; 12])
                .expect("encode L2CAP frame");
            // Push partial 6 bytes so peer stays active in table
            let partial = engine
                .l2cap_push_peer_bytes(peer, &framed[..6])
                .expect("partial push");
            assert!(partial.is_empty());
        }
        let (active_peers, _) = engine.l2cap_stats();
        assert_eq!(active_peers, MAX_PERIPHERAL_L2CAP_PEERS);

        // Oversized 16 MiB header prefix poisons & evicts immediately with 0 leaked allocation!
        let malicious_16mib_hdr = (16_777_216u32).to_be_bytes();
        assert!(engine.l2cap_push_peer_bytes(999, &malicious_16mib_hdr).is_err());
        assert!(!engine.l2cap_remove_peer(999), "poisoned peer must already be evicted");

        // Oversized inject_ble_packet_json rejected at FFI gate
        let oversized = vec![0u8; MAX_L2CAP_FRAME_LEN + 1];
        let err_json: Value = serde_json::from_str(&inject_ble_packet_json::<()>(
            None,
            "uninit",
            "1122334455667788",
            &oversized,
        ))
        .unwrap();
        assert_eq!(err_json["ok"], false);
    }

    #[test]
    fn unified_peripheral_ble_quiescence_airshare_phy_fencing_and_sonic_decode() {
        let engine = UnifiedClientPeripheralEngine::with_sonic_window_cap(320_000);

        // 1. BLE Law II background scan quiescence + circuit breaker
        let s1 = engine.ble_radio_request_start(true, 1_000);
        assert_eq!(s1.generation, 1);
        let (ok_sub, s2) = engine.ble_radio_update_subphases(1, true, true, true, 128);
        assert!(ok_sub && s2.scanning);
        // Background with impulse -> allowed until impulse decays to 0
        let s_bg_imp = engine.ble_radio_set_visibility(false, true, None);
        assert!(s_bg_imp.active_scan_allowed);
        let s_bg_quiescent = engine.ble_radio_tick_impulse(BLE_DEFAULT_IMPULSE_SCAN_MS);
        assert!(!s_bg_quiescent.active_scan_allowed && !s_bg_quiescent.scanning);

        // 2. AirShare PHY hotspot & L2CAP stale-generation rejection
        let (g1_opt, _) = engine.airshare_phy_begin_hotspot_start();
        let g1 = g1_opt.expect("hotspot gen 1");
        let _ = engine.airshare_phy_stop_hotspot();
        let (g2_opt, _) = engine.airshare_phy_begin_hotspot_start();
        let g2 = g2_opt.expect("hotspot gen 2");
        assert!(g2 > g1);
        assert!(!engine.airshare_phy_commit_hotspot_started(g1).0, "stale gen 1 must reject");
        assert!(engine.airshare_phy_commit_hotspot_started(g2).0, "active gen 2 must commit");

        // 3. Sonic rolling capture cadence + authentic 16-MFSK RS invite detection -> atomic Idle
        let ticket = crate::transport::LivePairTicket {
            udp_addr: "127.0.0.1:51820".to_string(),
            peer_id: vec![0x55; 32],
            handle: "@sonic-mealy.myc".to_string(),
            display_name: String::new(),
            ek_blake3_pin: vec![0xA3; 32],
            invite_psk: vec![0xC9; 32],
            candidates: Vec::new(),
            bridges: Vec::new(),
        };
        let uri = ticket.encode_uri().expect("encode pair URI");
        let tx_pcm = UnifiedClientPeripheralEngine::sonic_encode_pcm_i16(&uri).expect("encode sonic");
        let listen_snap = engine.sonic_start_listening();
        assert_eq!(listen_snap.window_cap_samples, 320_000);
        // Stale generation callback ignored
        let stale_out = engine.sonic_ingest_pcm_i16_and_maybe_decode(
            listen_snap.generation + 9,
            &tx_pcm[..4096],
            SONIC_SAMPLE_RATE_HZ,
        );
        assert!(!stale_out.accepted);

        let mut stream = vec![0i16; 6_000];
        stream.extend_from_slice(&tx_pcm);
        stream.extend(std::iter::repeat_n(0i16, 24_000));
        let mut detected = None;
        for chunk in stream.chunks(12_000) {
            let res = engine.sonic_ingest_pcm_i16_and_maybe_decode(
                listen_snap.generation,
                chunk,
                SONIC_SAMPLE_RATE_HZ,
            );
            if let Some(found) = res.detected_invite_uri {
                detected = Some(found);
                assert_eq!(res.snapshot.mode, crate::verified_client_fsm::SONIC_SESSION_IDLE);
                assert_eq!(res.snapshot.buffered_samples, 0);
                break;
            }
        }
        assert_eq!(detected.as_deref(), Some(uri.as_str()));
    }

    #[test]
    fn unified_peripheral_epoch_fencing_and_notif_ring_watermark_storm_suppression() {
        let engine = UnifiedClientPeripheralEngine::new();

        // Single-flight epoch fence + JSON RPC stateful commit/abort + atomic account advance
        let issued: Value = engine
            .dispatch_command_json("epoch_issue", &json!({ "domain": "invite_ticket" }))
            .unwrap();
        assert_eq!(issued["issued"], true);
        let dup_invite: Value = engine
            .dispatch_command_json("epoch_issue", &json!({ "domain": "invite_ticket" }))
            .unwrap();
        assert_eq!(dup_invite["issued"], false, "single-flight invite lock must block duplicate");
        let aborted: Value = engine
            .dispatch_command_json(
                "epoch_abort_invite",
                &json!({
                    "domain": "invite_ticket",
                    "accountEpoch": issued["accountEpoch"],
                    "subEpoch": issued["subEpoch"],
                }),
            )
            .unwrap();
        assert_eq!(aborted["current"], true);

        let refresh_tok = engine
            .epoch_issue_token(CLIENT_EPOCH_DOMAIN_REFRESH)
            .expect("refresh token");
        assert!(engine.epoch_is_current(refresh_tok));
        let _ = engine.epoch_advance_account();
        assert!(!engine.epoch_is_current(refresh_tok));
        assert!(!engine.epoch_try_commit(refresh_tok));

        // Notification center: cold-boot HLC watermark suppresses HelloSnapshot catch-up storms
        // and enforces <= 64 conversations x <= 8 messages/thread!
        let _ = engine.notif_seed_persisted_watermark(5_000, 3);
        let stale_ev = json!({
            "kind": "chat_message",
            "title": "Alice",
            "body": "historical message",
            "conversationId": "dm:alice",
            "dedupeKey": "hist-1",
            "timestampMs": 5_000,
            "hlcLogical": 3,
        });
        assert!(!engine.notif_ingest_dispatch_event(&stale_ev).should_display);

        // Broadcast post strictly suppressed (0 permits)
        let bcast_ev = json!({
            "kind": "broadcast_post",
            "title": "Alice",
            "body": "public wall note",
            "postId": "p1",
            "dedupeKey": "bcast-1",
            "timestampMs": 6_000,
        });
        assert!(!engine.notif_ingest_dispatch_event(&bcast_ev).should_display);

        // 10 messages in one conversation -> capped at 8 buffered messages
        for m in 1..=10u64 {
            let ev = json!({
                "kind": "chat_message",
                "title": "Alice",
                "senderDisplayName": "Alice",
                "body": format!("msg-{m}"),
                "conversationId": "dm:conv-0",
                "dedupeKey": format!("m0-{m}"),
                "timestampMs": 6_000 + m,
            });
            let d = engine.notif_ingest_dispatch_event(&ev);
            assert!(d.should_display);
            assert!(d.buffered_messages.len() <= MAX_NOTIF_MSGS_PER_CONV);
            if m == 10 {
                assert_eq!(d.buffered_messages.len(), MAX_NOTIF_MSGS_PER_CONV);
                assert_eq!(d.buffered_messages[0].body, "msg-3");
            }
        }

        // 65 distinct conversations -> evicts oldest conversation ("dm:conv-0") at 64!
        let mut saw_eviction = None;
        for c in 1..=64u64 {
            let ev = json!({
                "kind": "chat_message",
                "title": "Peer",
                "body": "hello",
                "conversationId": format!("dm:conv-{c}"),
                "dedupeKey": format!("mc-{c}"),
                "timestampMs": 7_000 + c,
            });
            let d = engine.notif_ingest_dispatch_event(&ev);
            assert!(d.should_display);
            if d.evicted_conversation_tag.is_some() {
                saw_eviction = d.evicted_conversation_tag;
            }
        }
        assert_eq!(saw_eviction.as_deref(), Some("myc:conv:dm:conv-0"));
        assert_eq!(engine.notif_snapshot().active_conversations, MAX_NOTIF_CONVERSATIONS);
    }
}
