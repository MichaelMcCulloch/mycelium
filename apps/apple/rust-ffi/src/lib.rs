// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
#![deny(unsafe_op_in_unsafe_fn)]
//! Panic-safe C-FFI bridge for Mycelium Apple Universal Native Client (iOS, iPadOS, macOS).
//!
//! Every exported `extern "C"` entrypoint wraps all execution inside
//! `std::panic::catch_unwind` so a Rust panic can never unwind across the C/Swift
//! ABI boundary. Returned `char *` JSON strings are heap-allocated via `CString::into_raw`
//! and reclaimed by Swift via `mycelium_apple_string_free`.

pub mod apple_polymorphic;

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use mycelium_ui::ffi_bridge_common::{
    SharedFfiNodeHandle, dispatch_ipc_json as common_dispatch_ipc_json,
    drain_ble_packets_json as common_drain_ble_packets_json,
    enable_ble_bearer_json as common_enable_ble_bearer_json,
    encode_qr_matrix_json as common_encode_qr_matrix_json, ffi_error_json,
    inject_ble_packet_json as common_inject_ble_packet_json,
    node_lifecycle_status_for_dir_json as common_node_lifecycle_status_for_dir_json,
    node_peripheral_command_json as common_node_peripheral_command_json,
    notify_ble_bearer_reset as common_notify_ble_bearer_reset,
    notify_ble_peer_disconnected as common_notify_ble_peer_disconnected,
    poll_events_json as common_poll_events_json,
    wait_ble_packets_json as common_wait_ble_packets_json,
    wait_events_json as common_wait_events_json,
};
use mycelium_ui::qr_decode::decode_qr_luminance;
use mycelium_ui::sonic_pair::{
    SONIC_SAMPLE_RATE_HZ, decode_sonic_pcm_i16, encode_sonic_pcm_le_bytes,
};
use mycelium_ui::verified_client_fsm::BLE_DEFAULT_IMPULSE_SCAN_MS;
use mycelium_ui::{NodeLifecycleManager, WindowLabel};
use serde_json::{Value, json};

pub use crate::apple_polymorphic::{
    MAX_BLE_PACKET_BYTES, MAX_QR_LUMINANCE_BUFFER_BYTES, MAX_SONIC_CAPTURE_SAMPLES,
};
use crate::apple_polymorphic::{
    APPLE_MIN_IOS_MAJOR, APPLE_MIN_MACOS_MAJOR, ARGON2_MIN_MEMORY_FLOOR_KIB, ApplePlatformFamily,
    AppleSecurityProfile, AppleSecurityTier, VerifiedAppleBridgeMachine,
    is_eligible_apple_mesh_interface,
};

const APPLE_UNINIT_ERR: &str =
    "Mycelium node is not initialized; call mycelium_apple_init_node first";

const _: () = {
    assert!(crate::apple_polymorphic::APPLE_MOBILE_ARGON2_MEMORY_KIB >= ARGON2_MIN_MEMORY_FLOOR_KIB);
    assert!(crate::apple_polymorphic::APPLE_MACOS_ARGON2_MEMORY_KIB >= ARGON2_MIN_MEMORY_FLOOR_KIB);
};

/// Process-wide handle owning the multi-threaded Tokio runtime, [`NodeLifecycleManager`],
/// negotiated Apple polymorphic hardware security profile, and bounded runtime event queue.
pub type AppleNodeHandle = SharedFfiNodeHandle<AppleSecurityProfile>;

static NODE_HANDLE: LazyLock<RwLock<Option<Arc<AppleNodeHandle>>>> =
    LazyLock::new(|| RwLock::new(None));
static INIT_NODE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static APPLE_BRIDGE_MACHINE: LazyLock<Mutex<VerifiedAppleBridgeMachine>> =
    LazyLock::new(|| Mutex::new(VerifiedAppleBridgeMachine::new()));

fn current_node_handle() -> Option<Arc<AppleNodeHandle>> {
    NODE_HANDLE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

fn with_bridge_machine<R>(f: impl FnOnce(&mut VerifiedAppleBridgeMachine) -> R) -> R {
    let mut guard = APPLE_BRIDGE_MACHINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&mut guard)
}

fn bridge_machine_snapshot_value(m: &VerifiedAppleBridgeMachine) -> Value {
    json!({
        "nodeGen": m.node_gen(),
        "nwPathGen": m.nw_path_gen(),
        "pumpGen": m.pump_gen(),
        "nwPathFp": m.nw_path_fp(),
        "fgVisible": m.fg_visible(),
        "impulseMs": m.impulse_ms(),
        "l2ScanActive": m.l2_scan_active(),
    })
}

fn error_json(msg: impl Into<String>) -> String {
    ffi_error_json(msg)
}

fn rust_string_to_c(text: String) -> *mut c_char {
    match CString::new(text) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new(
            "{\"ok\":false,\"error\":\"Something went wrong. Please try again.\"}",
        )
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut()),
    }
}

/// Safely decode a nullable UTF-8 C string pointer without assuming non-null.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated C string for the duration of this call.
unsafe fn cstr_to_rust<'a>(ptr: *const c_char, field: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("null C string passed for `{field}`"));
    }
    // SAFETY: Caller guarantees non-null `ptr` points to a valid NUL-terminated C string.
    let c_str = unsafe { CStr::from_ptr(ptr) };
    c_str
        .to_str()
        .map_err(|e| format!("invalid UTF-8 in C string `{field}`: {e}"))
}

fn run_c_ffi_json<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> Result<String, String>,
{
    let json_out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside Mycelium Apple C-FFI bridge"),
    };
    rust_string_to_c(json_out)
}

/// Pure-Rust handler backing `mycelium_apple_classify_security`.
#[must_use]
pub fn classify_apple_security_json(
    platform_code: u32,
    os_major: u32,
    is_simulator: bool,
    has_secure_enclave: bool,
    has_app_attest: bool,
) -> String {
    let platform = VerifiedAppleBridgeMachine::platform_from_code(platform_code);
    let profile = VerifiedAppleBridgeMachine::classify_security(
        platform,
        os_major,
        is_simulator,
        has_secure_enclave,
        has_app_attest,
    );
    serde_json::to_string(&profile)
        .unwrap_or_else(|e| error_json(format!("serialization failure: {e}")))
}

fn apple_tier_to_posture(tier: AppleSecurityTier) -> mycelium_ui::HardwarePostureTier {
    match tier {
        AppleSecurityTier::SecureEnclaveAppAttest | AppleSecurityTier::SecureEnclaveLocal => {
            mycelium_ui::HardwarePostureTier::DedicatedHsm
        }
        AppleSecurityTier::SimulatorMissingSelf | AppleSecurityTier::UnsupportedOs => {
            mycelium_ui::HardwarePostureTier::UnattestedSoftware
        }
    }
}

fn unsupported_os_init_error_json(
    platform: ApplePlatformFamily,
    os_major: u32,
    min_major: u32,
    profile: AppleSecurityProfile,
) -> String {
    let min_req = match platform {
        ApplePlatformFamily::MacOs => format!("macOS {APPLE_MIN_MACOS_MAJOR}+"),
        ApplePlatformFamily::Ios => format!("iOS {APPLE_MIN_IOS_MAJOR}+"),
        ApplePlatformFamily::IpadOs => format!("iPadOS {APPLE_MIN_IOS_MAJOR}+"),
    };
    json!({
        "ok": false,
        "error": format!(
            "Operating system version {} is below minimum supported {} requirement (min major {})",
            os_major, min_req, min_major
        ),
        "securityProfile": profile,
    })
    .to_string()
}

fn init_apple_response_json(node: &AppleNodeHandle) -> String {
    node.ensure_event_pump_attached();
    let status = node
        .tokio_rt
        .block_on(node.lifecycle.dispatch_ipc(
            WindowLabel::MainShell,
            "node_lifecycle_status",
            json!({}),
        ))
        .unwrap_or_else(|_| {
            json!({
                "ok": true,
                "state": "unconfigured",
                "needsOnboarding": true,
                "relayAddrs": [],
                "homeRelayAddr": "",
            })
        });
    let active_rt = node.active_runtime();
    let state = status["state"].as_str().unwrap_or("unconfigured");
    let needs_onboarding = status["needsOnboarding"]
        .as_bool()
        .unwrap_or(state != "active");
    let live_handle = status["handle"].as_str().unwrap_or("");
    let udp_listen_addr = active_rt
        .as_ref()
        .map(|rt| rt.udp_advertised_addr().to_string())
        .unwrap_or_default();
    let bridge_snap = with_bridge_machine(|m| bridge_machine_snapshot_value(m));
    json!({
        "ok": true,
        "state": state,
        "needsOnboarding": needs_onboarding,
        "handle": live_handle,
        "udpListenAddr": udp_listen_addr,
        "relayAddrs": status["relayAddrs"],
        "homeRelayAddr": status["homeRelayAddr"].as_str().unwrap_or(""),
        "rootId": status["rootId"].as_str().unwrap_or(""),
        "securityProfile": node.security_profile,
        "bridgeMachine": bridge_snap,
    })
    .to_string()
}

/// Pure-Rust handler backing `mycelium_apple_init_node`.
///
/// Admits OS floor & hardware posture via [`VerifiedAppleBridgeMachine::admit_posture`], consumes
/// the linear [`crate::apple_polymorphic::ApplePosturePermit`], and opens `data_dir` via
/// [`NodeLifecycleManager::open_dir`] (writing zero identity or social vault files when
/// `local_identity.mycenc` is absent).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn init_apple_node_json(
    data_dir: &str,
    _handle: &str,
    platform_code: u32,
    os_major: u32,
    is_simulator: bool,
    has_secure_enclave: bool,
    has_app_attest: bool,
    udp_bind_addr: &str,
) -> String {
    let platform = VerifiedAppleBridgeMachine::platform_from_code(platform_code);
    let min_major = VerifiedAppleBridgeMachine::min_os_major(platform);
    let preflight = VerifiedAppleBridgeMachine::classify_security(
        platform,
        os_major,
        is_simulator,
        has_secure_enclave,
        has_app_attest,
    );
    if preflight.tier == AppleSecurityTier::UnsupportedOs {
        let (denied_profile, denied_permit) = with_bridge_machine(|m| {
            m.admit_posture(
                platform,
                os_major,
                is_simulator,
                has_secure_enclave,
                has_app_attest,
            )
        });
        debug_assert!(denied_permit.is_none());
        return unsupported_os_init_error_json(platform, os_major, min_major, denied_profile);
    }

    let trimmed_dir = data_dir.trim();
    if trimmed_dir.is_empty() {
        return error_json("dataDir must not be empty");
    }
    let vault_dir = PathBuf::from(trimmed_dir);

    if let Some(existing) = current_node_handle()
        && existing.data_dir == vault_dir
    {
        return init_apple_response_json(&existing);
    }

    let _init_guard = INIT_NODE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(existing) = current_node_handle()
        && existing.data_dir == vault_dir
    {
        return init_apple_response_json(&existing);
    }

    let (profile, posture_permit_opt) = with_bridge_machine(|m| {
        m.admit_posture(
            platform,
            os_major,
            is_simulator,
            has_secure_enclave,
            has_app_attest,
        )
    });
    let Some(posture_permit) = posture_permit_opt else {
        return unsupported_os_init_error_json(platform, os_major, min_major, profile);
    };
    let (admitted_tier, _hw_attested, _ceiling_q32, _node_gen) = posture_permit.consume();

    let bind_addr = if udp_bind_addr.trim().is_empty() {
        "0.0.0.0:0"
    } else {
        udp_bind_addr.trim()
    };

    let tokio_rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .thread_name("mycelium-apple-tokio")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return error_json(format!("failed to start Tokio runtime: {e}")),
    };

    let lifecycle = match tokio_rt.block_on(NodeLifecycleManager::open_dir(
        &vault_dir,
        bind_addr,
        apple_tier_to_posture(admitted_tier),
    )) {
        Ok(mgr) => Arc::new(mgr),
        Err(e) => return error_json(e.user_facing_message()),
    };

    let node = SharedFfiNodeHandle::new(vault_dir.clone(), tokio_rt, lifecycle, profile);

    let active = {
        let mut guard = NODE_HANDLE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref()
            && existing.data_dir == vault_dir
        {
            Arc::clone(existing)
        } else {
            *guard = Some(Arc::clone(&node));
            Arc::clone(&node)
        }
    };

    init_apple_response_json(&active)
}

/// Read-only or in-process lifecycle status probe for `data_dir` shared across FFI bridges.
#[must_use]
pub fn node_lifecycle_status_for_dir_json(data_dir: &str) -> String {
    let handle = current_node_handle();
    common_node_lifecycle_status_for_dir_json(handle.as_deref(), data_dir)
}

/// Computes a deterministic 64-bit FNV-1a fingerprint over sorted non-VPN Apple network endpoints
/// and optional `NWPathMonitor` interface list / signature, stripping `utun*`/`ipsec*`/`ppp*`/`lo*`
/// interfaces and loopback addresses fail-closed.
fn sanitize_and_fingerprint_nw_endpoints(payload: &mut Value) -> Option<(u64, bool)> {
    let obj = payload.as_object_mut()?;
    let force_handover = obj
        .get("forceHandover")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_ip_fields = obj.contains_key("ips")
        || obj.contains_key("localIps")
        || obj.contains_key("interfaces")
        || obj.contains_key("pathSignature");
    if !force_handover && !has_ip_fields {
        return None;
    }

    let mut eligible_ifaces: Vec<String> = Vec::new();
    if let Some(ifaces) = obj.get("interfaces").and_then(Value::as_array) {
        for item in ifaces {
            if let Some(raw) = item.as_str() {
                let name = raw.split(':').next().unwrap_or(raw).trim();
                if is_eligible_apple_mesh_interface(name) {
                    eligible_ifaces.push(raw.trim().to_string());
                }
            }
        }
        eligible_ifaces.sort();
        eligible_ifaces.dedup();
        obj.insert(
            "interfaces".to_string(),
            Value::Array(eligible_ifaces.iter().cloned().map(Value::String).collect()),
        );
    }

    let clean_ip_list = |arr_opt: Option<&Vec<Value>>| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(arr) = arr_opt {
            for val in arr {
                if let Some(raw_ip) = val.as_str() {
                    let trimmed = raw_ip.trim();
                    if let Some((ip_part, scope)) = trimmed.split_once('%') {
                        if !is_eligible_apple_mesh_interface(scope) {
                            continue;
                        }
                        let ip_clean = ip_part.trim();
                        if !ip_clean.is_empty()
                            && !ip_clean.starts_with("127.")
                            && ip_clean != "::1"
                        {
                            out.push(ip_clean.to_string());
                        }
                    } else if !trimmed.is_empty()
                        && !trimmed.starts_with("127.")
                        && trimmed != "::1"
                    {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    };

    let mut canonical_ips = clean_ip_list(obj.get("ips").and_then(Value::as_array));
    let local_ips = clean_ip_list(obj.get("localIps").and_then(Value::as_array));
    for ip in &local_ips {
        if !canonical_ips.contains(ip) {
            canonical_ips.push(ip.clone());
        }
    }
    canonical_ips.sort();
    canonical_ips.dedup();

    if obj.contains_key("ips") {
        obj.insert(
            "ips".to_string(),
            Value::Array(canonical_ips.iter().cloned().map(Value::String).collect()),
        );
    }
    if obj.contains_key("localIps") {
        obj.insert(
            "localIps".to_string(),
            Value::Array(canonical_ips.iter().cloned().map(Value::String).collect()),
        );
    }

    let path_sig = obj
        .get("pathSignature")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    let mut fnv: u64 = 0xCBF2_9CE4_8422_2325;
    let mut feed_bytes = |bytes: &[u8]| {
        for &b in bytes {
            fnv ^= u64::from(b);
            fnv = fnv.wrapping_mul(0x0000_0100_0000_01B3);
        }
        fnv ^= 0xFF;
        fnv = fnv.wrapping_mul(0x0000_0100_0000_01B3);
    };
    for iface in &eligible_ifaces {
        feed_bytes(iface.as_bytes());
    }
    for ip in &canonical_ips {
        feed_bytes(ip.as_bytes());
    }
    if !path_sig.is_empty() {
        feed_bytes(path_sig.as_bytes());
    }
    if fnv == 0 {
        fnv = 1;
    }

    Some((fnv, force_handover))
}

/// Pure-Rust handler backing `mycelium_apple_dispatch_ipc`.
///
/// Enforces [`VerifiedAppleBridgeMachine`] Law II & Law III on `"mesh_update_endpoints"`
/// (absorbing duplicate `NWPathMonitor` fingerprints with `0` [`crate::apple_polymorphic::AppleNwGenPermit`]s
/// and zero redundant socket rebinds), tracks `"ui_focus_state"` foreground visibility, and advances
/// `pump_gen` across account transitions.
#[must_use]
pub fn dispatch_apple_ipc_json(window_label: &str, command: &str, payload_json: &str) -> String {
    let handle = current_node_handle();
    if handle.is_none() {
        return error_json(APPLE_UNINIT_ERR);
    }

    let trimmed_cmd = command.trim();
    let mut effective_payload_str: Option<String> = None;

    if trimmed_cmd == "ui_focus_state" {
        if let Ok(val) = serde_json::from_str::<Value>(payload_json)
            && let Some(fg) = val.get("appInForeground").and_then(Value::as_bool)
        {
            with_bridge_machine(|m| {
                let imp = m.impulse_ms();
                let scan = m.l2_scan_active();
                let _ = m.step_l2_visibility(fg, imp, scan);
            });
        }
    } else if trimmed_cmd == "mesh_update_endpoints"
        && !payload_json.trim().is_empty()
        && let Ok(mut val) = serde_json::from_str::<Value>(payload_json)
        && let Some((fp_new, force_handover)) = sanitize_and_fingerprint_nw_endpoints(&mut val)
    {
        if force_handover {
            let permit_or_gen = with_bridge_machine(|m| match m.step_nw_path(fp_new) {
                Some(permit) => Ok(permit.consume()),
                None => Err(m.nw_path_gen()),
            });
            match permit_or_gen {
                Ok((_nw_gen, _fp)) => {
                    effective_payload_str = Some(val.to_string());
                }
                Err(cur_gen) => {
                    return json!({
                        "ok": true,
                        "quiescentAbsorbed": true,
                        "nwPathGen": cur_gen,
                    })
                    .to_string();
                }
            }
        } else if !val.as_object().is_some_and(|o| o.contains_key("relayAddrs")) {
            with_bridge_machine(|m| {
                let _ = m.seed_nw_path(fp_new);
            });
            effective_payload_str = Some(val.to_string());
        }
    }

    let out = common_dispatch_ipc_json(
        handle.as_deref(),
        APPLE_UNINIT_ERR,
        window_label,
        trimmed_cmd,
        effective_payload_str.as_deref().unwrap_or(payload_json),
    );

    if matches!(
        trimmed_cmd,
        "account_create" | "account_recover" | "account_backup_import"
    ) && serde_json::from_str::<Value>(&out)
        .ok()
        .is_some_and(|v| v.get("ok").and_then(Value::as_bool) == Some(true))
    {
        with_bridge_machine(|m| {
            let _ = m.advance_pump_gen();
        });
    }

    out
}

/// Pure-Rust handler backing `mycelium_peripheral_command_json`, routing directly through
/// [`mycelium_ui::ffi_bridge_common::node_peripheral_command_json`] while synchronizing L2
/// foreground/background quiescence with [`VerifiedAppleBridgeMachine`].
#[must_use]
pub fn apple_peripheral_command_json(op: &str, payload_json: &str) -> String {
    let trimmed_op = op.trim();
    if matches!(
        trimmed_op,
        "ble_radio_set_visibility"
            | "ble_radio_tick_impulse"
            | "ble_radio_update_subphases"
            | "ble_radio_stop"
            | "ble_radio_trip_dead"
    ) {
        let parsed = serde_json::from_str::<Value>(if payload_json.trim().is_empty() {
            "{}"
        } else {
            payload_json
        })
        .unwrap_or_else(|_| json!({}));
        with_bridge_machine(|m| match trimmed_op {
            "ble_radio_set_visibility" => {
                let fg = parsed
                    .get("fgVisible")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let trigger = parsed
                    .get("triggerImpulse")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let impulse = parsed.get("impulseMs").and_then(Value::as_u64).unwrap_or(
                    if trigger {
                        BLE_DEFAULT_IMPULSE_SCAN_MS
                    } else {
                        0
                    },
                );
                let cur_scan = m.l2_scan_active();
                let _ = m.step_l2_visibility(fg, impulse, cur_scan || fg || impulse > 0);
            }
            "ble_radio_tick_impulse" => {
                let elapsed = parsed
                    .get("elapsedMs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let _ = m.decay_l2_impulse(elapsed);
            }
            "ble_radio_update_subphases" => {
                let scan_req = parsed
                    .get("scanning")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let fg = m.fg_visible();
                let imp = m.impulse_ms();
                let _ = m.step_l2_visibility(fg, imp, scan_req);
            }
            "ble_radio_stop" | "ble_radio_trip_dead" => {
                let fg = m.fg_visible();
                let imp = m.impulse_ms();
                let _ = m.step_l2_visibility(fg, imp, false);
            }
            _ => {}
        });
    }

    let handle = current_node_handle();
    common_node_peripheral_command_json(handle.as_deref(), APPLE_UNINIT_ERR, trimmed_op, payload_json)
}

/// Pure-Rust handler backing `mycelium_apple_poll_events`.
#[must_use]
pub fn poll_apple_events_json(max_events: usize) -> String {
    let handle = current_node_handle();
    common_poll_events_json(handle.as_deref(), APPLE_UNINIT_ERR, max_events)
}

/// Blocking `Condvar`-backed handler backing `mycelium_apple_wait_events`.
#[must_use]
pub fn wait_events_json(max_events: usize, timeout_ms: u64) -> String {
    let handle = current_node_handle();
    common_wait_events_json(handle.as_deref(), APPLE_UNINIT_ERR, max_events, timeout_ms)
}

/// Pure-Rust handler backing `mycelium_apple_encode_qr_matrix`.
#[must_use]
pub fn encode_apple_qr_matrix_json(text: &str) -> String {
    common_encode_qr_matrix_json(text)
}

/// Pure-Rust handler backing `mycelium_apple_decode_qr_luminance`.
///
/// Accepts plane-0 Y luminance bytes from `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange`
/// subject to [`VerifiedAppleBridgeMachine::check_qr_luminance_bounds`] (`<= 64 MiB`).
#[must_use]
pub fn decode_apple_qr_luminance_json(
    luminance: &[u8],
    width: usize,
    height: usize,
    row_stride: usize,
) -> String {
    let bounds_ok = with_bridge_machine(|m| {
        m.check_qr_luminance_bounds(luminance.len(), width, height, row_stride)
    });
    if !bounds_ok {
        return error_json("invalid camera frame dimensions, stride, or 64 MiB buffer bound");
    }

    match decode_qr_luminance(luminance, width, height, row_stride) {
        Some(text) => json!({
            "ok": true,
            "decoded": true,
            "text": text,
        })
        .to_string(),
        None => json!({
            "ok": true,
            "decoded": false,
        })
        .to_string(),
    }
}

/// Pure-Rust handler backing `mycelium_apple_encode_sonic_pcm` (`48,000 Hz` `PCM_16BIT` mono LE).
#[must_use]
pub fn encode_apple_sonic_pcm_json(text: &str) -> String {
    match encode_sonic_pcm_le_bytes(text) {
        Ok(pcm_le_bytes) => json!({
            "ok": true,
            "sampleRateHz": SONIC_SAMPLE_RATE_HZ,
            "channels": 1u32,
            "sampleCount": pcm_le_bytes.len() / 2,
            "pcm16LeBase64": BASE64_STANDARD.encode(&pcm_le_bytes),
        })
        .to_string(),
        Err(e) => error_json(e.user_facing_message()),
    }
}

/// Pure-Rust handler backing `mycelium_apple_decode_sonic_pcm`.
#[must_use]
pub fn decode_apple_sonic_pcm_json(samples: &[i16], sample_rate_hz: u32) -> String {
    if samples.is_empty() || sample_rate_hz == 0 {
        return json!({
            "ok": true,
            "decoded": false,
        })
        .to_string();
    }
    let bounds_ok =
        with_bridge_machine(|m| m.check_sonic_sample_bounds(samples.len(), sample_rate_hz));
    if !bounds_ok {
        return error_json("sonic capture buffer exceeds 960,000-sample bound");
    }
    match decode_sonic_pcm_i16(samples, sample_rate_hz) {
        Ok(Some(outcome)) => json!({
            "ok": true,
            "decoded": true,
            "text": outcome.text,
            "correctedByteErrors": outcome.corrected_byte_errors,
            "peakSnrDb": outcome.peak_snr_db,
        })
        .to_string(),
        Ok(None) => json!({
            "ok": true,
            "decoded": false,
        })
        .to_string(),
        Err(e) => error_json(e.user_facing_message()),
    }
}

/// Pure-Rust handler backing `mycelium_apple_enable_ble_bearer`.
#[must_use]
pub fn enable_apple_ble_bearer_json() -> String {
    let handle = current_node_handle();
    common_enable_ble_bearer_json(handle.as_deref(), APPLE_UNINIT_ERR)
}

/// Pure-Rust handler backing `mycelium_apple_inject_ble_packet`.
#[must_use]
pub fn inject_apple_ble_packet_json(ble_hex: &str, pkt: &[u8]) -> String {
    let bounds_ok = with_bridge_machine(|m| m.check_ble_packet_bounds(pkt.len()));
    if !bounds_ok {
        return error_json("BLE packet exceeds 64 KiB frame cap");
    }
    let handle = current_node_handle();
    common_inject_ble_packet_json(handle.as_deref(), APPLE_UNINIT_ERR, ble_hex, pkt)
}

/// Pure-Rust handler backing `mycelium_apple_drain_ble_packets`.
#[must_use]
pub fn drain_apple_ble_packets_json(max_packets: usize) -> String {
    let handle = current_node_handle();
    common_drain_ble_packets_json(handle.as_deref(), APPLE_UNINIT_ERR, max_packets)
}

/// Blocking `Condvar`-backed BLE outbound packet wait handler shared across FFI bridges.
#[must_use]
pub fn wait_apple_ble_packets_json(max_packets: usize, timeout_ms: u64) -> String {
    let handle = current_node_handle();
    common_wait_ble_packets_json(handle.as_deref(), APPLE_UNINIT_ERR, max_packets, timeout_ms)
}

/// Pure-Rust handler backing `mycelium_apple_notify_ble_peer_disconnected`.
#[must_use]
pub fn notify_apple_ble_peer_disconnected(ble_hex: &str) -> bool {
    let handle = current_node_handle();
    common_notify_ble_peer_disconnected(handle.as_deref(), ble_hex)
}

/// Pure-Rust handler backing `mycelium_apple_notify_ble_bearer_reset`.
#[must_use]
pub fn notify_apple_ble_bearer_reset() -> bool {
    let handle = current_node_handle();
    common_notify_ble_bearer_reset(handle.as_deref())
}

// ===========================================================================
// Panic-Safe Exported C-ABI Functions (`apps/apple/include/mycelium_apple_ffi.h`)
// ===========================================================================

/// Initialize the Mycelium sovereign node singleton for iOS, iPadOS, or macOS.
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
///
/// # Safety
/// `data_dir`, `handle`, and `udp_bind_addr` must either be null (rejected cleanly as a JSON error)
/// or point to valid NUL-terminated UTF-8 C strings for the duration of this call.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_init_node(
    data_dir: *const c_char,
    handle: *const c_char,
    platform_family: u32,
    os_major: u32,
    is_simulator: bool,
    has_secure_enclave: bool,
    has_app_attest: bool,
    udp_bind_addr: *const c_char,
) -> *mut c_char {
    run_c_ffi_json(|| {
        // SAFETY: Validated against null inside `cstr_to_rust` and upheld by C caller contract.
        let dir_str = unsafe { cstr_to_rust(data_dir, "dataDir") }?;
        let handle_str = if handle.is_null() {
            ""
        } else {
            unsafe { cstr_to_rust(handle, "handle") }?
        };
        let bind_str = if udp_bind_addr.is_null() {
            ""
        } else {
            unsafe { cstr_to_rust(udp_bind_addr, "udpBindAddr") }?
        };
        Ok(init_apple_node_json(
            dir_str,
            handle_str,
            platform_family,
            os_major,
            is_simulator,
            has_secure_enclave,
            has_app_attest,
            bind_str,
        ))
    })
}

/// Dispatch a capability-isolated IPC command (`"main-shell"` or `"vault-admin"`).
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
///
/// # Safety
/// `window_label`, `command`, and `payload_json` must be null or point to valid NUL-terminated
/// UTF-8 C strings for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_dispatch_ipc(
    window_label: *const c_char,
    command: *const c_char,
    payload_json: *const c_char,
) -> *mut c_char {
    run_c_ffi_json(|| {
        // SAFETY: Validated against null inside `cstr_to_rust`.
        let win = unsafe { cstr_to_rust(window_label, "windowLabel") }?;
        let cmd = unsafe { cstr_to_rust(command, "command") }?;
        let payload = if payload_json.is_null() {
            "{}"
        } else {
            unsafe { cstr_to_rust(payload_json, "payloadJson") }?
        };
        Ok(dispatch_apple_ipc_json(win, cmd, payload))
    })
}

/// Dispatch a verified `UnifiedClientPeripheralEngine` state-machine command (`ble_*`, `l2cap_*`,
/// `airshare_phy_*`, `sonic_*`, `epoch_*`, `notif_*`).
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
///
/// # Safety
/// `op_ptr` and `payload_json_ptr` must either be null or point to valid NUL-terminated UTF-8 C
/// strings for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_peripheral_command_json(
    op_ptr: *const c_char,
    payload_json_ptr: *const c_char,
) -> *mut c_char {
    run_c_ffi_json(|| {
        // SAFETY: Validated against null inside `cstr_to_rust`.
        let op = unsafe { cstr_to_rust(op_ptr, "op") }?;
        let payload = if payload_json_ptr.is_null() {
            "{}"
        } else {
            unsafe { cstr_to_rust(payload_json_ptr, "payloadJson") }?
        };
        Ok(apple_peripheral_command_json(op, payload))
    })
}

/// Drain up to `max_events` queued runtime events (`1..=128`) as JSON
/// (`{"ok":true,"events":[...]}`).
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn mycelium_apple_poll_events(max_events: usize) -> *mut c_char {
    run_c_ffi_json(|| Ok(poll_apple_events_json(max_events)))
}

/// Block on a `Condvar` up to `timeout_ms` (capped at `60,000 ms`) until at least one
/// runtime event is queued, then drain up to `max_events` events (`1..=128`) as JSON
/// (`{"ok":true,"events":[...]}`).
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn mycelium_apple_wait_events(max_events: usize, timeout_ms: u64) -> *mut c_char {
    run_c_ffi_json(|| Ok(wait_events_json(max_events, timeout_ms)))
}

/// Encode a pairing or recovery URI into a pure-Rust ISO/IEC 18004 QR matrix bitstring.
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
///
/// # Safety
/// `text` must be null or point to a valid NUL-terminated UTF-8 C string for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_encode_qr_matrix(text: *const c_char) -> *mut c_char {
    run_c_ffi_json(|| {
        // SAFETY: Validated against null inside `cstr_to_rust`.
        let text_str = unsafe { cstr_to_rust(text, "text") }?;
        Ok(encode_apple_qr_matrix_json(text_str))
    })
}

/// Decode an ISO/IEC 18004 QR code from an `AVCaptureSession`
/// `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange` plane-0 Y luminance buffer.
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
///
/// # Safety
/// If `luminance_bytes` is non-null and `buffer_len > 0`, `luminance_bytes` must point to at least
/// `buffer_len` readable bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_decode_qr_luminance(
    luminance_bytes: *const u8,
    buffer_len: usize,
    width: usize,
    height: usize,
    row_stride: usize,
) -> *mut c_char {
    run_c_ffi_json(|| {
        if luminance_bytes.is_null() {
            return Err("null luminance_bytes pointer".into());
        }
        let bounds_ok = with_bridge_machine(|m| {
            m.check_qr_luminance_bounds(buffer_len, width, height, row_stride)
        });
        if !bounds_ok {
            return Err(format!(
                "invalid luminance buffer_len {} or frame geometry ({}x{}, stride {}, max {})",
                buffer_len, width, height, row_stride, MAX_QR_LUMINANCE_BUFFER_BYTES
            ));
        }
        // SAFETY: `luminance_bytes` is non-null and `buffer_len` is bounded <= 64 MiB; caller guarantees readability.
        let slice = unsafe { std::slice::from_raw_parts(luminance_bytes, buffer_len) };
        Ok(decode_apple_qr_luminance_json(
            slice, width, height, row_stride,
        ))
    })
}

/// Classify the Apple device's polymorphic hardware security tier and EigenTrust ceiling.
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn mycelium_apple_classify_security(
    platform_family: u32,
    os_major: u32,
    is_simulator: bool,
    has_secure_enclave: bool,
    has_app_attest: bool,
) -> *mut c_char {
    run_c_ffi_json(|| {
        Ok(classify_apple_security_json(
            platform_family,
            os_major,
            is_simulator,
            has_secure_enclave,
            has_app_attest,
        ))
    })
}

/// Encode a pairing URI into `48,000 Hz` `PCM_16BIT` mono little-endian audio (Base64-wrapped JSON)
/// for `SonicPairAudioEngine.swift` (`AVAudioEngine`).
///
/// # Safety
/// `text` must be null or point to a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_encode_sonic_pcm(text: *const c_char) -> *mut c_char {
    run_c_ffi_json(|| {
        // SAFETY: Validated against null inside `cstr_to_rust`.
        let text_str = unsafe { cstr_to_rust(text, "text") }?;
        Ok(encode_apple_sonic_pcm_json(text_str))
    })
}

/// Attempt to demodulate a `myc://pair/v1/...` pairing URI from captured `AVAudioEngine`
/// mono 16-bit signed PCM samples.
///
/// # Safety
/// If `pcm_samples` is non-null and `sample_count > 0`, `pcm_samples` must point to at least
/// `sample_count` readable `i16` elements for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_decode_sonic_pcm(
    pcm_samples: *const i16,
    sample_count: usize,
    sample_rate_hz: u32,
) -> *mut c_char {
    run_c_ffi_json(|| {
        if pcm_samples.is_null() {
            return Err("null pcm_samples pointer".into());
        }
        let bounds_ok =
            with_bridge_machine(|m| m.check_sonic_sample_bounds(sample_count, sample_rate_hz));
        if !bounds_ok {
            return Err(format!(
                "invalid sample_count {} or sample_rate_hz {} (max {})",
                sample_count, sample_rate_hz, MAX_SONIC_CAPTURE_SAMPLES
            ));
        }
        // SAFETY: `pcm_samples` is non-null and `sample_count` is bounded <= 960,000; caller guarantees readability.
        let slice = unsafe { std::slice::from_raw_parts(pcm_samples, sample_count) };
        Ok(decode_apple_sonic_pcm_json(slice, sample_rate_hz))
    })
}

/// Check whether a BSD interface name (e.g. `"en0"` vs `"utun4"`) is eligible for LAN/direct mesh discovery.
///
/// # Safety
/// `iface_name` must be null (returns `false`) or point to a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_is_eligible_interface(iface_name: *const c_char) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if iface_name.is_null() {
            return false;
        }
        // SAFETY: Non-null `iface_name` points to a valid NUL-terminated C string per caller contract.
        match unsafe { CStr::from_ptr(iface_name) }.to_str() {
            Ok(name) => is_eligible_apple_mesh_interface(name),
            Err(_) => false,
        }
    }))
    .unwrap_or_default()
}

/// Enable the local CoreBluetooth BLE mesh bearer on the active node and return
/// `{"ok":true,"bleLinkIdHex":"...","virtualAddr":"...","uri":"..."}`.
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn mycelium_apple_enable_ble_bearer() -> *mut c_char {
    run_c_ffi_json(|| Ok(enable_apple_ble_bearer_json()))
}

/// Inject an inbound BLE L2CAP/GATT mesh datagram (or register discovery when `packet_len == 0`).
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
///
/// # Safety
/// `ble_link_id_hex` must be null or point to a valid NUL-terminated UTF-8 C string.
/// If `packet_len > 0`, `packet_bytes` must be non-null and point to `packet_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_inject_ble_packet(
    ble_link_id_hex: *const c_char,
    packet_bytes: *const u8,
    packet_len: usize,
) -> *mut c_char {
    run_c_ffi_json(|| {
        // SAFETY: Validated against null inside `cstr_to_rust`.
        let ble_hex = unsafe { cstr_to_rust(ble_link_id_hex, "bleLinkIdHex") }?;
        let bounds_ok = with_bridge_machine(|m| m.check_ble_packet_bounds(packet_len));
        if !bounds_ok {
            return Err(format!(
                "BLE packet_len {} exceeds maximum {}",
                packet_len, MAX_BLE_PACKET_BYTES
            ));
        }
        let slice: &[u8] = if packet_len == 0 {
            &[]
        } else if packet_bytes.is_null() {
            return Err("null packet_bytes with non-zero packet_len".into());
        } else {
            // SAFETY: `packet_bytes` is non-null and `packet_len <= MAX_BLE_PACKET_BYTES`; caller guarantees readability.
            unsafe { std::slice::from_raw_parts(packet_bytes, packet_len) }
        };
        Ok(inject_apple_ble_packet_json(ble_hex, slice))
    })
}

/// Drain up to `max_packets` (`1..=64`) outbound BLE mesh datagrams as JSON
/// (`{"ok":true,"packets":[{"bleLinkIdHex":"...","dataBase64":"..."}]}`).
///
/// Returns a heap-allocated UTF-8 JSON C string that MUST be freed with
/// [`mycelium_apple_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn mycelium_apple_drain_ble_packets(max_packets: usize) -> *mut c_char {
    run_c_ffi_json(|| Ok(drain_apple_ble_packets_json(max_packets)))
}

/// Notify the mesh engine that a CoreBluetooth BLE peer link disconnected.
///
/// # Safety
/// `ble_link_id_hex` must be null (returns `false`) or point to a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_notify_ble_peer_disconnected(
    ble_link_id_hex: *const c_char,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if ble_link_id_hex.is_null() {
            return false;
        }
        // SAFETY: Non-null `ble_link_id_hex` points to a valid NUL-terminated C string per caller contract.
        match unsafe { CStr::from_ptr(ble_link_id_hex) }.to_str() {
            Ok(hex_str) => notify_apple_ble_peer_disconnected(hex_str),
            Err(_) => false,
        }
    }))
    .unwrap_or(false)
}

/// Notify the mesh engine that CoreBluetooth powered off or reset all BLE links.
#[unsafe(no_mangle)]
pub extern "C" fn mycelium_apple_notify_ble_bearer_reset() -> bool {
    catch_unwind(AssertUnwindSafe(notify_apple_ble_bearer_reset)).unwrap_or(false)
}

/// Free a heap-allocated `char *` JSON string returned by any `mycelium_apple_*`
/// or `mycelium_peripheral_command_json` function.
///
/// Null pointers are ignored safely.
///
/// # Safety
/// `ptr` must either be null or a pointer previously returned by a `mycelium_apple_*`
/// or `mycelium_peripheral_command_json` function and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mycelium_apple_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: `ptr` was allocated by `CString::into_raw` in this library and has not been freed.
            unsafe {
                drop(CString::from_raw(ptr));
            }
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_NODE_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Helper to consume a C-FFI `char *` response and immediately free it via `mycelium_apple_string_free`.
    unsafe fn take_c_json(ptr: *mut c_char) -> Value {
        assert!(!ptr.is_null(), "C-FFI returned unexpected null pointer");
        // SAFETY: `ptr` was just allocated by a `mycelium_apple_*` or `mycelium_peripheral_command_json` function.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8 JSON")
            .to_owned();
        unsafe {
            mycelium_apple_string_free(ptr);
        }
        serde_json::from_str(&text).expect("valid JSON document")
    }

    #[test]
    fn apple_security_constants_match_mycelium_trust_and_keystore() {
        assert_eq!(
            apple_polymorphic::MISSING_SELF_CEILING_Q32,
            mycelium_trust::TAU_MISSING_SELF_Q32 as u64
        );
        assert_eq!(
            apple_polymorphic::TAU_TRUSTED_Q32,
            mycelium_trust::TAU_TRUSTED_Q32 as u64
        );
        assert_eq!(
            apple_polymorphic::APPLE_MOBILE_ARGON2_MEMORY_KIB,
            mycelium_keystore::ARGON2_MOBILE_M_COST_KIB
        );
        assert_eq!(
            apple_polymorphic::APPLE_MACOS_ARGON2_MEMORY_KIB,
            mycelium_keystore::ARGON2_DESKTOP_M_COST_KIB
        );

        let ios_hw =
            unsafe { take_c_json(mycelium_apple_classify_security(0, 18, false, true, true)) };
        assert_eq!(ios_hw["tier"], "SecureEnclaveAppAttest");
        assert_eq!(ios_hw["hardwareAttested"], true);
        assert_eq!(
            ios_hw["eigentrustCeilingQ32"].as_u64(),
            Some(apple_polymorphic::Q32_ONE)
        );

        let mac_se =
            unsafe { take_c_json(mycelium_apple_classify_security(2, 14, false, true, false)) };
        assert_eq!(mac_se["tier"], "SecureEnclaveLocal");
        assert_eq!(mac_se["hardwareAttested"], true);

        let sim =
            unsafe { take_c_json(mycelium_apple_classify_security(0, 18, true, false, false)) };
        assert_eq!(sim["tier"], "SimulatorMissingSelf");
        assert_eq!(sim["hardwareAttested"], false);
        assert!(sim["eigentrustCeilingQ32"].as_u64().unwrap() < apple_polymorphic::TAU_TRUSTED_Q32);
    }

    #[test]
    fn c_ffi_null_pointer_and_invalid_buffer_safety() {
        unsafe {
            mycelium_apple_string_free(std::ptr::null_mut());
        }

        let null_qr = unsafe { take_c_json(mycelium_apple_encode_qr_matrix(std::ptr::null())) };
        assert_eq!(null_qr["ok"], false);

        let null_periph = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                std::ptr::null(),
                std::ptr::null(),
            ))
        };
        assert_eq!(null_periph["ok"], false);

        let null_lum = unsafe {
            take_c_json(mycelium_apple_decode_qr_luminance(
                std::ptr::null(),
                0,
                640,
                480,
                640,
            ))
        };
        assert_eq!(null_lum["ok"], false);

        let short_buf = [128u8; 32];
        let bad_stride = unsafe {
            take_c_json(mycelium_apple_decode_qr_luminance(
                short_buf.as_ptr(),
                short_buf.len(),
                640,
                480,
                640,
            ))
        };
        assert_eq!(bad_stride["ok"], false);

        let en0 = CString::new("en0").unwrap();
        let utun2 = CString::new("utun2").unwrap();
        assert!(unsafe { mycelium_apple_is_eligible_interface(en0.as_ptr()) });
        assert!(!unsafe { mycelium_apple_is_eligible_interface(utun2.as_ptr()) });
        assert!(!unsafe { mycelium_apple_is_eligible_interface(std::ptr::null()) });
    }

    #[test]
    fn c_ffi_qr_matrix_encode_and_biplanar_y_luminance_decode_roundtrip() {
        let uri = "myc://pair/v1/apple-secure-enclave-friend-ticket";
        let c_uri = CString::new(uri).unwrap();
        let encoded = unsafe { take_c_json(mycelium_apple_encode_qr_matrix(c_uri.as_ptr())) };
        assert_eq!(encoded["ok"], true);
        let size = encoded["size"].as_u64().unwrap() as usize;
        let quiet = encoded["quietZone"].as_u64().unwrap() as usize;
        let modules = encoded["modules"].as_str().unwrap().as_bytes();
        assert_eq!(modules.len(), size * size);

        let width = 480usize;
        let height = 480usize;
        let row_stride = 512usize;
        let scale = 8usize;
        let total_mods = size + 2 * quiet;
        let qr_px = total_mods * scale;
        let ox = (width - qr_px) / 2;
        let oy = (height - qr_px) / 2;

        let mut y_plane = vec![240u8; height * row_stride];
        for py in 0..height {
            for pad_x in width..row_stride {
                y_plane[py * row_stride + pad_x] = ((py * 29 + pad_x * 17) & 0xFF) as u8;
            }
            for px in 0..width {
                if px >= ox && px < ox + qr_px && py >= oy && py < oy + qr_px {
                    let mx = (px - ox) / scale;
                    let my = (py - oy) / scale;
                    if mx >= quiet && mx < quiet + size && my >= quiet && my < quiet + size {
                        let is_dark = modules[(my - quiet) * size + (mx - quiet)] == b'1';
                        if is_dark {
                            y_plane[py * row_stride + px] = 18;
                        }
                    }
                }
            }
        }

        let decoded = unsafe {
            take_c_json(mycelium_apple_decode_qr_luminance(
                y_plane.as_ptr(),
                y_plane.len(),
                width,
                height,
                row_stride,
            ))
        };
        assert_eq!(decoded["ok"], true);
        assert_eq!(decoded["decoded"], true);
        assert_eq!(decoded["text"].as_str(), Some(uri));
    }

    #[test]
    fn c_ffi_sonic_pair_48khz_pcm16_encode_and_decode_roundtrip() {
        let uri = "myc://pair/v1/apple-avaudioengine-sonic";
        let c_uri = CString::new(uri).unwrap();
        let encoded = unsafe { take_c_json(mycelium_apple_encode_sonic_pcm(c_uri.as_ptr())) };
        assert_eq!(encoded["ok"], true);
        assert_eq!(encoded["sampleRateHz"], 48_000);
        let b64 = encoded["pcm16LeBase64"].as_str().unwrap();
        let raw_bytes = BASE64_STANDARD.decode(b64).expect("valid base64 PCM");
        let samples: Vec<i16> = raw_bytes
            .chunks_exact(2)
            .map(|ch| i16::from_le_bytes([ch[0], ch[1]]))
            .collect();

        let decoded = unsafe {
            take_c_json(mycelium_apple_decode_sonic_pcm(
                samples.as_ptr(),
                samples.len(),
                48_000,
            ))
        };
        assert_eq!(decoded["ok"], true);
        assert_eq!(decoded["decoded"], true);
        assert_eq!(decoded["text"].as_str(), Some(uri));
    }

    fn reset_apple_node_handle_for_test() {
        *NODE_HANDLE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *APPLE_BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = VerifiedAppleBridgeMachine::new();
    }

    #[test]
    fn apple_node_init_os_floor_clean_slate_and_capability_isolation() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_apple_node_handle_for_test();

        let bad_ios = init_apple_node_json(
            "/tmp/unused-apple",
            "",
            0,
            15,
            false,
            true,
            true,
            "127.0.0.1:0",
        );
        let bad_ios_json: Value = serde_json::from_str(&bad_ios).unwrap();
        assert_eq!(bad_ios_json["ok"], false);
        assert_eq!(bad_ios_json["securityProfile"]["tier"], "UnsupportedOs");

        let bad_mac = init_apple_node_json(
            "/tmp/unused-apple",
            "",
            2,
            12,
            false,
            true,
            false,
            "127.0.0.1:0",
        );
        let bad_mac_json: Value = serde_json::from_str(&bad_mac).unwrap();
        assert_eq!(bad_mac_json["ok"], false);
        assert_eq!(bad_mac_json["securityProfile"]["tier"], "UnsupportedOs");

        let dir = std::env::temp_dir().join(format!(
            "mycelium-apple-ffi-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let c_dir = CString::new(dir.to_str().unwrap()).unwrap();
        let c_empty = CString::new("").unwrap();
        let c_bind = CString::new("127.0.0.1:0").unwrap();

        let init_val = unsafe {
            take_c_json(mycelium_apple_init_node(
                c_dir.as_ptr(),
                c_empty.as_ptr(),
                0,
                18,
                false,
                true,
                true,
                c_bind.as_ptr(),
            ))
        };
        assert_eq!(init_val["ok"], true);
        assert_eq!(init_val["state"], "unconfigured");
        assert_eq!(init_val["needsOnboarding"], true);
        assert_eq!(
            init_val["securityProfile"]["tier"],
            "SecureEnclaveAppAttest"
        );
        assert_eq!(init_val["bridgeMachine"]["nodeGen"], 1);
        assert!(
            !dir.join("local_identity.mycenc").exists(),
            "Unconfigured init must create zero identity files on disk"
        );

        let ble_unconf = unsafe { take_c_json(mycelium_apple_enable_ble_bearer()) };
        assert_eq!(ble_unconf["ok"], true);
        assert_eq!(ble_unconf["state"], "unconfigured");
        let drain_unconf = unsafe { take_c_json(mycelium_apple_drain_ble_packets(16)) };
        assert_eq!(drain_unconf["ok"], true);
        assert!(drain_unconf["packets"].as_array().unwrap().is_empty());
        let sample_ble_id = CString::new("0102030405060708").unwrap();
        assert!(!unsafe { mycelium_apple_notify_ble_peer_disconnected(sample_ble_id.as_ptr()) });
        assert!(!mycelium_apple_notify_ble_bearer_reset());

        let poll_unconf = unsafe { take_c_json(mycelium_apple_poll_events(16)) };
        assert_eq!(poll_unconf["ok"], true);
        assert_eq!(poll_unconf["state"], "unconfigured");
        assert!(poll_unconf["events"].as_array().unwrap().is_empty());

        let wait_zero_t0 = std::time::Instant::now();
        let wait_zero = unsafe { take_c_json(mycelium_apple_wait_events(16, 0)) };
        assert_eq!(wait_zero["ok"], true);
        assert_eq!(wait_zero["state"], "unconfigured");
        assert!(wait_zero_t0.elapsed() < std::time::Duration::from_millis(50));

        let wait_t0 = std::time::Instant::now();
        let wait_unconf = unsafe { take_c_json(mycelium_apple_wait_events(16, 80)) };
        let wait_elapsed = wait_t0.elapsed();
        assert_eq!(wait_unconf["ok"], true);
        assert_eq!(wait_unconf["state"], "unconfigured");
        assert!(
            wait_elapsed >= std::time::Duration::from_millis(60)
                && wait_elapsed < std::time::Duration::from_millis(1_000),
            "expected unconfigured wait_events(80ms) to park cleanly instead of spinning, elapsed={wait_elapsed:?}"
        );

        let win_vault = CString::new("vault-admin").unwrap();
        let cmd_recover = CString::new("account_recover").unwrap();
        let bad_recover_payload = CString::new(
            r#"{"recoveryCode":"INVALID-CODE","deviceLabel":"iPhone","probeTimeoutMs":300}"#,
        )
        .unwrap();
        let bad_recover = unsafe {
            take_c_json(mycelium_apple_dispatch_ipc(
                win_vault.as_ptr(),
                cmd_recover.as_ptr(),
                bad_recover_payload.as_ptr(),
            ))
        };
        assert_eq!(bad_recover["ok"], false);
        assert_eq!(bad_recover["state"], "unconfigured");
        assert!(!dir.join("local_identity.mycenc").exists());

        let win_main = CString::new("main-shell").unwrap();
        let cmd_create = CString::new("account_create").unwrap();
        let create_payload =
            CString::new(r#"{"handle":"@iphone-clear.myc","displayName":"iPhone Clear"}"#).unwrap();
        let created = unsafe {
            take_c_json(mycelium_apple_dispatch_ipc(
                win_main.as_ptr(),
                cmd_create.as_ptr(),
                create_payload.as_ptr(),
            ))
        };
        assert_eq!(created["ok"], true);
        assert_eq!(created["state"], "active");
        assert_eq!(created["handle"], "@iphone-clear.myc");

        let cmd_init_state = CString::new("initial_state").unwrap();
        let empty_obj = CString::new("{}").unwrap();
        let state = unsafe {
            take_c_json(mycelium_apple_dispatch_ipc(
                win_main.as_ptr(),
                cmd_init_state.as_ptr(),
                empty_obj.as_ptr(),
            ))
        };
        assert_eq!(state["localHandle"], "@iphone-clear.myc");
        assert!(state["peers"].as_object().unwrap().is_empty());
        assert!(state["posts"].as_array().unwrap().is_empty());
        assert!(state["chatMessages"].as_array().unwrap().is_empty());
        assert!(state["gatherings"].as_array().unwrap().is_empty());

        let cmd_vault = CString::new("vault_status").unwrap();
        let denied = unsafe {
            take_c_json(mycelium_apple_dispatch_ipc(
                win_main.as_ptr(),
                cmd_vault.as_ptr(),
                empty_obj.as_ptr(),
            ))
        };
        assert_eq!(denied["ok"], false);

        let allowed = unsafe {
            take_c_json(mycelium_apple_dispatch_ipc(
                win_vault.as_ptr(),
                cmd_vault.as_ptr(),
                empty_obj.as_ptr(),
            ))
        };
        assert!(allowed.get("error").is_none());

        let ble_enabled = unsafe { take_c_json(mycelium_apple_enable_ble_bearer()) };
        assert_eq!(ble_enabled["ok"], true);
        let ble_hex = ble_enabled["bleLinkIdHex"].as_str().expect("bleLinkIdHex");
        assert_eq!(ble_hex.len(), 16);
        assert!(
            ble_enabled["virtualAddr"]
                .as_str()
                .unwrap_or("")
                .starts_with("[fd4d:5943:424c:4500:")
        );
        assert!(
            ble_enabled["uri"]
                .as_str()
                .unwrap_or("")
                .starts_with("myc://pair/v1/")
        );

        let bad_ble_hex = CString::new("not-hex").unwrap();
        let inj_bad = unsafe {
            take_c_json(mycelium_apple_inject_ble_packet(
                bad_ble_hex.as_ptr(),
                std::ptr::null(),
                0,
            ))
        };
        assert_eq!(inj_bad["ok"], false);

        let inj_ok = unsafe {
            take_c_json(mycelium_apple_inject_ble_packet(
                sample_ble_id.as_ptr(),
                std::ptr::null(),
                0,
            ))
        };
        assert_eq!(inj_ok["ok"], true);

        let drained_ble = unsafe { take_c_json(mycelium_apple_drain_ble_packets(16)) };
        assert_eq!(drained_ble["ok"], true);
        assert!(drained_ble["packets"].is_array());

        assert!(!unsafe { mycelium_apple_notify_ble_peer_disconnected(std::ptr::null()) });
        assert!(!unsafe { mycelium_apple_notify_ble_peer_disconnected(bad_ble_hex.as_ptr()) });
        assert!(unsafe { mycelium_apple_notify_ble_peer_disconnected(sample_ble_id.as_ptr()) });
        assert!(mycelium_apple_notify_ble_bearer_reset());

        reset_apple_node_handle_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn c_ffi_nw_path_quiescent_absorption_and_unified_peripheral_command_closure() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_apple_node_handle_for_test();

        let dir = std::env::temp_dir().join(format!(
            "mycelium-apple-ffi-peripheral-closure-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // Uninitialized peripheral command rejects cleanly before initNode
        let op_snap = CString::new("ble_radio_snapshot").unwrap();
        let uninit_periph = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                op_snap.as_ptr(),
                std::ptr::null(),
            ))
        };
        assert_eq!(uninit_periph["ok"], false);

        let init: Value = serde_json::from_str(&init_apple_node_json(
            dir.to_str().unwrap(),
            "",
            0,
            18,
            false,
            true,
            true,
            "127.0.0.1:0",
        ))
        .unwrap();
        assert_eq!(init["ok"], true);

        let created: Value = serde_json::from_str(&dispatch_apple_ipc_json(
            "main-shell",
            "account_create",
            r#"{"handle":"@apple-mealy.myc","displayName":"Apple Mealy"}"#,
        ))
        .unwrap();
        assert_eq!(created["ok"], true);

        // 1. Seed boot NWPath snapshot (filtering utun0 VPN scope!), then verify duplicate forceHandover
        //    mints 0 AppleNwGenPermits (quiescentAbsorbed == true) while distinct path advances nwPathGen!
        let seed_resp: Value = serde_json::from_str(&dispatch_apple_ipc_json(
            "main-shell",
            "mesh_update_endpoints",
            r#"{"ips":["192.168.1.42","fe80::1%utun0"],"interfaces":["en0:wifi","utun0:other"],"pathSignature":"satisfied|en0:wifi|192.168.1.42"}"#,
        ))
        .unwrap();
        assert_eq!(seed_resp["ok"], true);

        let dup_handover: Value = serde_json::from_str(&dispatch_apple_ipc_json(
            "main-shell",
            "mesh_update_endpoints",
            r#"{"ips":["192.168.1.42","fe80::1%utun0"],"interfaces":["en0:wifi","utun0:other"],"pathSignature":"satisfied|en0:wifi|192.168.1.42","forceHandover":true}"#,
        ))
        .unwrap();
        assert_eq!(dup_handover["ok"], true);
        assert_eq!(dup_handover["quiescentAbsorbed"], true);
        assert_eq!(dup_handover["nwPathGen"], 0);

        let real_handover: Value = serde_json::from_str(&dispatch_apple_ipc_json(
            "main-shell",
            "mesh_update_endpoints",
            r#"{"ips":["100.64.12.9"],"interfaces":["pdp_ip0:cell"],"pathSignature":"satisfied|pdp_ip0:cell|100.64.12.9","forceHandover":true}"#,
        ))
        .unwrap();
        assert_eq!(real_handover["ok"], true);
        assert!(real_handover.get("quiescentAbsorbed").is_none());
        assert_eq!(with_bridge_machine(|m| m.nw_path_gen()), 1);

        // 2. BLE GATT fragmentation + out-of-order reassembly + background L2 quiescence via C-FFI
        let raw_ble: Vec<u8> = (0..1_024usize).map(|i| (i & 0xFF) as u8).collect();
        let frag_op = CString::new("ble_fragment_gatt").unwrap();
        let frag_payload = CString::new(
            json!({
                "dataBase64": BASE64_STANDARD.encode(&raw_ble),
                "senderBleLinkIdHex": "1122334455667788",
                "maxPayloadBytes": 180,
            })
            .to_string(),
        )
        .unwrap();
        let frag_resp = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                frag_op.as_ptr(),
                frag_payload.as_ptr(),
            ))
        };
        assert_eq!(frag_resp["ok"], true);
        let frames = frag_resp["framesBase64"].as_array().unwrap();
        assert!(frames.len() >= 6);

        let ingest_op = CString::new("ble_ingest_gatt_wire").unwrap();
        let mut recovered = None;
        for f in frames.iter().rev() {
            let ing_payload = CString::new(
                json!({
                    "frameBase64": f.as_str().unwrap(),
                    "nowMs": 1_000,
                })
                .to_string(),
            )
            .unwrap();
            let ing_resp = unsafe {
                take_c_json(mycelium_peripheral_command_json(
                    ingest_op.as_ptr(),
                    ing_payload.as_ptr(),
                ))
            };
            assert_eq!(ing_resp["ok"], true);
            if ing_resp["complete"] == true {
                assert_eq!(ing_resp["senderBleLinkIdHex"], "1122334455667788");
                recovered = Some(
                    BASE64_STANDARD
                        .decode(ing_resp["payloadBase64"].as_str().unwrap())
                        .unwrap(),
                );
            }
        }
        assert_eq!(recovered.as_deref(), Some(raw_ble.as_slice()));

        // 3. L2CAP 4-byte framing + 64 KiB poison-on-oversize via C-FFI
        let l2_enc_op = CString::new("l2cap_encode_frame").unwrap();
        let l2_enc_arg = CString::new(
            json!({ "dataBase64": BASE64_STANDARD.encode(b"airshare-offer-v1") }).to_string(),
        )
        .unwrap();
        let l2_framed = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                l2_enc_op.as_ptr(),
                l2_enc_arg.as_ptr(),
            ))
        };
        assert_eq!(l2_framed["ok"], true);

        let l2_push_op = CString::new("l2cap_push_bytes").unwrap();
        let l2_push_arg = CString::new(
            json!({
                "peerKey": 42,
                "chunkBase64": l2_framed["frameBase64"],
            })
            .to_string(),
        )
        .unwrap();
        let l2_pushed = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                l2_push_op.as_ptr(),
                l2_push_arg.as_ptr(),
            ))
        };
        assert_eq!(l2_pushed["ok"], true);
        assert_eq!(l2_pushed["framesBase64"].as_array().unwrap().len(), 1);

        // Oversized 16 MiB prefix immediately poisons & rejects!
        let oversize_hdr = BASE64_STANDARD.encode((16_777_216u32).to_be_bytes());
        let l2_bad_arg = CString::new(
            json!({
                "peerKey": 42,
                "chunkBase64": oversize_hdr,
            })
            .to_string(),
        )
        .unwrap();
        let l2_bad = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                l2_push_op.as_ptr(),
                l2_bad_arg.as_ptr(),
            ))
        };
        assert_eq!(l2_bad["ok"], false);

        // 4. Background L2 scan quiescence synchronized across bridge machine & UnifiedClientPeripheralEngine
        let vis_op = CString::new("ble_radio_set_visibility").unwrap();
        let vis_bg =
            CString::new(r#"{"fgVisible":false,"triggerImpulse":false}"#).unwrap();
        let vis_resp = unsafe {
            take_c_json(mycelium_peripheral_command_json(
                vis_op.as_ptr(),
                vis_bg.as_ptr(),
            ))
        };
        assert_eq!(vis_resp["ok"], true);
        assert_eq!(vis_resp["radio"]["activeScanAllowed"], false);
        assert!(!with_bridge_machine(|m| m.l2_scan_active()));

        reset_apple_node_handle_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn c_ffi_poll_events_drains_emitted_runtime_events() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_apple_node_handle_for_test();
        let dir = std::env::temp_dir().join(format!(
            "mycelium-apple-ffi-poll-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let init_raw = init_apple_node_json(
            dir.to_str().expect("utf8 path"),
            "",
            0,
            18,
            false,
            true,
            true,
            "127.0.0.1:0",
        );
        let init: Value = serde_json::from_str(&init_raw).expect("valid init JSON");
        assert_eq!(init["ok"], true);
        assert_eq!(init["state"], "unconfigured");

        let created: Value = serde_json::from_str(&dispatch_apple_ipc_json(
            "main-shell",
            "account_create",
            r#"{"handle":"@iphone-poll.myc","displayName":"iPhone Poll"}"#,
        ))
        .expect("account_create JSON");
        assert_eq!(created["ok"], true);

        let _ = unsafe { take_c_json(mycelium_apple_poll_events(128)) };

        let upd_raw = dispatch_apple_ipc_json(
            "main-shell",
            "profile_update",
            r#"{"displayName":"Apple Event Test"}"#,
        );
        let upd: Value = serde_json::from_str(&upd_raw).expect("profile_update JSON");
        assert!(upd.get("error").is_none());

        let mut received = Vec::new();
        for _ in 0..50 {
            let polled = unsafe { take_c_json(mycelium_apple_poll_events(32)) };
            assert_eq!(polled["ok"], true);
            if let Some(arr) = polled["events"].as_array() {
                received.extend(arr.iter().cloned());
            }
            if received.iter().any(|ev| ev["type"] == "profile_updated")
                && received.iter().any(|ev| ev["type"] == "feed_updated")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            received.iter().any(|ev| {
                ev["type"] == "profile_updated" && ev["data"]["displayName"] == "Apple Event Test"
            }),
            "expected profile_updated event in drained queue, got: {received:?}"
        );

        let mut drained = false;
        for _ in 0..20 {
            let empty = unsafe { take_c_json(mycelium_apple_poll_events(32)) };
            assert_eq!(empty["ok"], true);
            if empty["events"].as_array().unwrap().is_empty() {
                drained = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(drained, "expected event queue to drain to empty");

        reset_apple_node_handle_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffi_error_json_sanitizes_internal_jargon_and_preserves_clear_copy() {
        for raw in [
            "serde failed to deserialize payloadJson",
            "tokio channel closed on SomaticGate",
            "XChaCha20-Bao shard verification error",
            "failed on peer a1b2c3d4e5f60718293a4b5c6d7e8f90",
        ] {
            let parsed: Value = serde_json::from_str(&error_json(raw)).expect("valid JSON");
            assert_eq!(parsed["ok"], false);
            assert_eq!(parsed["error"], "Something went wrong. Please try again.");
        }

        let clear = "Event title is required";
        let parsed: Value = serde_json::from_str(&error_json(clear)).expect("valid JSON");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"], clear);
    }
}
