// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(unexpected_cfgs)]
//! Panic-safe Android JNI bridge for Mycelium (`com.mycelium.app.nativebridge.MyceliumNativeBridge`).
//!
//! Wraps every JNI entrypoint in `std::panic::catch_unwind` so a Rust panic
//! can never unwind across the FFI boundary and abort the Android JVM.

pub mod polymorphic;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex as StdMutex, RwLock};

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{
    JNI_FALSE, JNI_TRUE, jboolean, jbyteArray, jint, jintArray, jlong, jobjectArray, jsize,
    jstring,
};
use mycelium_ui::ffi_bridge_common::{
    SharedFfiNodeHandle, UnifiedClientPeripheralEngine,
    dispatch_ipc_json as common_dispatch_ipc_json,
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
use mycelium_ui::sonic_pair::{decode_sonic_pcm_le_bytes, encode_sonic_pcm_le_bytes};
use mycelium_ui::{NodeLifecycleManager, WindowLabel};
use serde_json::{Value, json};

use crate::polymorphic::{
    ANDROID_MIN_SUPPORTED_API, AndroidSecurityProfile, AndroidSecurityTier,
    VerifiedAndroidBridgeMachine, classify_android_security,
};

const ANDROID_UNINIT_ERR: &str = "Mycelium node is not initialized; call nativeInitNode first";

/// Process-wide handle owning the multi-threaded Tokio runtime, [`NodeLifecycleManager`],
/// negotiated Android polymorphic security profile, [`UnifiedClientPeripheralEngine`],
/// and bounded runtime event queue.
pub type AndroidNodeHandle = SharedFfiNodeHandle<AndroidSecurityProfile>;

static NODE_HANDLE: LazyLock<RwLock<Option<Arc<AndroidNodeHandle>>>> =
    LazyLock::new(|| RwLock::new(None));

static INIT_LOCK: StdMutex<()> = StdMutex::new(());

/// Process-wide Verus-verified Android bridge Mealy machine enforcing Laws I–III across JNI calls.
static BRIDGE_MACHINE: LazyLock<StdMutex<VerifiedAndroidBridgeMachine>> =
    LazyLock::new(|| StdMutex::new(VerifiedAndroidBridgeMachine::new_baseline()));

/// Clean pure-Rust peripheral engine fallback used when `NODE_HANDLE` is `None` (pre-init / isolated tests).
static FALLBACK_PERIPHERAL_ENGINE: LazyLock<UnifiedClientPeripheralEngine> =
    LazyLock::new(UnifiedClientPeripheralEngine::new);

fn current_node_handle() -> Option<Arc<AndroidNodeHandle>> {
    NODE_HANDLE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

fn with_active_peripherals<R>(f: impl FnOnce(&UnifiedClientPeripheralEngine) -> R) -> R {
    if let Some(node) = current_node_handle() {
        f(&node.peripherals)
    } else {
        f(&FALLBACK_PERIPHERAL_ENGINE)
    }
}

fn error_json(msg: impl Into<String>) -> String {
    ffi_error_json(msg)
}

fn fnv1a64_nonzero(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

fn jstring_to_rust(env: &mut JNIEnv<'_>, s: &JString<'_>, field: &str) -> Result<String, String> {
    if s.is_null() {
        return Err(format!("null JNI string passed for `{field}`"));
    }
    env.get_string(s)
        .map(|js| js.into())
        .map_err(|e| format!("failed to decode UTF-8/MUTF-8 JNI string `{field}`: {e}"))
}

fn to_jstring(env: &JNIEnv<'_>, text: &str) -> jstring {
    env.new_string(text)
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn vec_of_byte_vecs_to_jobject_array<'local>(
    env: &mut JNIEnv<'local>,
    items: &[Vec<u8>],
) -> Result<jobjectArray, String> {
    let byte_arr_cls = env
        .find_class("[B")
        .map_err(|e| format!("failed to resolve JNI [B class: {e}"))?;
    let len =
        jsize::try_from(items.len()).map_err(|_| "byte[][] length exceeds jsize".to_string())?;
    let outer = env
        .new_object_array(len, byte_arr_cls, JObject::null())
        .map_err(|e| format!("failed to allocate JNI byte[][]: {e}"))?;
    for (idx, slice) in items.iter().enumerate() {
        let inner = env
            .byte_array_from_slice(slice)
            .map_err(|e| format!("failed to allocate JNI byte[]: {e}"))?;
        let idx_i32 = jsize::try_from(idx).unwrap_or(0);
        env.set_object_array_element(&outer, idx_i32, &inner)
            .map_err(|e| format!("failed to populate JNI byte[][] element: {e}"))?;
        let _ = env.delete_local_ref(inner);
    }
    Ok(outer.into_raw())
}

fn run_jni_panic_safe<F>(env: &JNIEnv<'_>, f: F) -> jstring
where
    F: FnOnce() -> String,
{
    let json_out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(s) => s,
        Err(_) => error_json("panic caught inside Mycelium native JNI bridge"),
    };
    to_jstring(env, &json_out)
}

fn android_tier_to_posture(tier: AndroidSecurityTier) -> mycelium_ui::HardwarePostureTier {
    match tier {
        AndroidSecurityTier::StrongBoxHardware => mycelium_ui::HardwarePostureTier::DedicatedHsm,
        AndroidSecurityTier::TeeHardware => mycelium_ui::HardwarePostureTier::HardwareTee,
        AndroidSecurityTier::SoftwareMissingSelf | AndroidSecurityTier::UnsupportedApi => {
            mycelium_ui::HardwarePostureTier::UnattestedSoftware
        }
    }
}

/// Snapshot the verified [`VerifiedAndroidBridgeMachine`] state as canonical JSON.
#[must_use]
pub fn android_bridge_machine_snapshot_json() -> String {
    let guard = BRIDGE_MACHINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let profile = guard.security_profile();
    json!({
        "ok": true,
        "sdkInt": guard.sdk_int(),
        "nodeGen": guard.node_gen(),
        "netGen": guard.net_gen(),
        "pumpGen": guard.pump_gen(),
        "eventRingLen": guard.event_ring_len(),
        "bleDrainBatch": guard.ble_drain_batch(),
        "lastPushBytes": guard.last_push_bytes(),
        "fgVisible": guard.fg_visible(),
        "impulseMs": guard.impulse_ms(),
        "bleActiveScanDuty": guard.ble_active_scan_duty(),
        "supportsSecurityLevelApi": profile.supports_security_level_api(),
        "securityProfile": profile,
    })
    .to_string()
}

fn issue_and_verify_net_gen_fence() -> Option<(u64, u64)> {
    let mut guard = BRIDGE_MACHINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let permit = guard.issue_net_gen_permit()?;
    let ngen = permit.node_gen();
    let net_gen = permit.net_gen();
    if guard.verify_and_consume_net_gen_permit(permit) {
        Some((ngen, net_gen))
    } else {
        None
    }
}

fn sync_bridge_l2_radio_posture_from_peripheral() {
    let radio_snap = with_active_peripherals(UnifiedClientPeripheralEngine::ble_radio_snapshot);
    let req_duty = if radio_snap.scanning {
        if radio_snap.fg_visible { 50u8 } else { 25u8 }
    } else {
        0u8
    };
    let mut guard = BRIDGE_MACHINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = guard.set_l2_radio_posture(
        radio_snap.fg_visible,
        radio_snap.impulse_remaining_ms,
        req_duty,
    );
}

fn init_response_json(node: &AndroidNodeHandle) -> String {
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
    let (node_gen, net_gen, pump_gen) = {
        let guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.node_gen(), guard.net_gen(), guard.pump_gen())
    };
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
        "supportsSecurityLevelApi": node.security_profile.supports_security_level_api(),
        "nodeGen": node_gen,
        "netGen": net_gen,
        "pumpGen": pump_gen,
    })
    .to_string()
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeInitNode`.
///
/// Enforces fail-closed device admission through [`VerifiedAndroidBridgeMachine::try_admit`] and
/// [`VerifiedAndroidBridgeMachine::reconfigure_node`], consuming a linear `AndroidPosturePermit`
/// before opening `data_dir` via [`NodeLifecycleManager::open_dir`].
pub fn init_node_json(
    data_dir: &str,
    _handle: &str,
    api_level: u32,
    has_strongbox: bool,
    is_tee_hardware_backed: bool,
    udp_bind_addr: &str,
) -> String {
    let Some((admitted_machine, initial_posture_permit)) =
        VerifiedAndroidBridgeMachine::try_admit(api_level, has_strongbox, is_tee_hardware_backed)
    else {
        let rejected_profile =
            classify_android_security(api_level, has_strongbox, is_tee_hardware_backed);
        let safe_err = mycelium_ui::sanitize_user_facing_error(
            &format!(
                "Android API level {} is below minimum supported API {} (KeyGenParameterSpec hardware attestation required)",
                api_level, ANDROID_MIN_SUPPORTED_API
            ),
            "Something went wrong. Please try again.",
        );
        return json!({
            "ok": false,
            "error": safe_err,
            "securityProfile": rejected_profile,
            "supportsSecurityLevelApi": rejected_profile.supports_security_level_api(),
        })
        .to_string();
    };
    let profile = admitted_machine.security_profile();
    let _ = initial_posture_permit.consume();

    let trimmed_dir = data_dir.trim();
    if trimmed_dir.is_empty() {
        return error_json("dataDir must not be empty");
    }
    let vault_dir = PathBuf::from(trimmed_dir);

    if let Some(existing) = current_node_handle()
        && existing.data_dir == vault_dir
    {
        return init_response_json(&existing);
    }

    let _init_guard = INIT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(existing) = current_node_handle()
        && existing.data_dir == vault_dir
    {
        return init_response_json(&existing);
    }

    let posture = {
        let mut machine_guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(posture_permit) =
            machine_guard.reconfigure_node(api_level, has_strongbox, is_tee_hardware_backed)
        else {
            return error_json("Android bridge generation counter exhausted");
        };
        let (tier, _attested, _ceiling_q32, _node_gen) = posture_permit.consume();
        android_tier_to_posture(tier)
    };

    if let Ok(env_bin) = std::env::var("MYCELIUM_FFMPEG_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                mycelium_ui::set_bundled_ffmpeg_path(p);
            }
        }
    } else if let Some(candidate) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.to_path_buf()))
        .into_iter()
        .chain(std::iter::once(vault_dir.clone()))
        .flat_map(|dir| [dir.join("libffmpeg.so"), dir.join("ffmpeg")])
        .find(|p| p.is_file())
    {
        mycelium_ui::set_bundled_ffmpeg_path(candidate);
    }

    let bind_addr = if udp_bind_addr.trim().is_empty() {
        "0.0.0.0:0"
    } else {
        udp_bind_addr.trim()
    };

    let tokio_rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .thread_name("mycelium-android-tokio")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return error_json(format!("failed to start Tokio runtime: {e}")),
    };

    let lifecycle = match tokio_rt.block_on(NodeLifecycleManager::open_dir(
        &vault_dir,
        bind_addr,
        posture,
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

    init_response_json(&active)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeNodeLifecycleStatus`.
pub fn node_lifecycle_status_for_dir_json(data_dir: &str) -> String {
    let handle = current_node_handle();
    common_node_lifecycle_status_for_dir_json(handle.as_deref(), data_dir)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeDispatchIpc`.
pub fn dispatch_ipc_json(window_label: &str, command: &str, payload_json: &str) -> String {
    let cmd_trimmed = command.trim();
    if cmd_trimmed == "mesh_update_endpoints" {
        let _ = issue_and_verify_net_gen_fence();
    }
    let handle = current_node_handle();
    let out = common_dispatch_ipc_json(
        handle.as_deref(),
        ANDROID_UNINIT_ERR,
        window_label,
        command,
        payload_json,
    );
    if matches!(
        cmd_trimmed,
        "account_create" | "account_recover" | "account_backup_import"
    ) {
        let mut guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.advance_pump_gen();
    }
    out
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativePeripheralCommandJson`.
///
/// Routes directly into `handle.peripherals` when the node is initialized, or into the clean
/// process-wide [`UnifiedClientPeripheralEngine`] fallback when called pre-init or in isolated tests.
pub fn peripheral_command_json(op: &str, payload_json: &str) -> String {
    let op_trimmed = op.trim();
    if op_trimmed == "android_bridge_snapshot" {
        return android_bridge_machine_snapshot_json();
    }
    let out = if let Some(node) = current_node_handle() {
        common_node_peripheral_command_json(Some(node.as_ref()), ANDROID_UNINIT_ERR, op, payload_json)
    } else {
        let payload: Value = if payload_json.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str(payload_json) {
                Ok(v) => v,
                Err(e) => return error_json(format!("invalid peripheral payloadJson: {e}")),
            }
        };
        match FALLBACK_PERIPHERAL_ENGINE.dispatch_command_json(op_trimmed, &payload) {
            Ok(val) => val.to_string(),
            Err(e) => error_json(e),
        }
    };
    if matches!(
        op_trimmed,
        "ble_radio_request_start"
            | "ble_radio_adapter_on"
            | "ble_radio_update_subphases"
            | "ble_radio_set_visibility"
            | "ble_radio_tick_impulse"
            | "ble_radio_trip_dead"
            | "ble_radio_stop"
    ) {
        sync_bridge_l2_radio_posture_from_peripheral();
    }
    out
}

/// Zero-JSON byte-array BLE 4-byte-header datagram fragmenter (`<= 16,384` B -> `1..=64` fragments).
///
/// When `msg_id >= 0`, stamps the caller's explicit 16-bit big-endian `msg_id` into bytes `[0..2]`;
/// when `msg_id < 0`, preserves the monotonic atomic `msg_id` minted by [`UnifiedClientPeripheralEngine`].
pub fn ble_fragment_datagram_bytes(
    payload: &[u8],
    msg_id: i32,
    max_chunk_bytes: i32,
) -> Result<Vec<Vec<u8>>, String> {
    let chunk = usize::try_from(max_chunk_bytes.max(0)).unwrap_or(0);
    let (_auto_id, mut frags) =
        with_active_peripherals(|engine| engine.ble_fragment_datagram(payload, chunk))?;
    if msg_id >= 0 {
        let [hi, lo] = ((msg_id & 0xFFFF) as u16).to_be_bytes();
        for frag in &mut frags {
            if frag.len() >= 2 {
                frag[0] = hi;
                frag[1] = lo;
            }
        }
    }
    Ok(frags)
}

/// Zero-JSON byte-array BLE GATT 12-byte-header `WIRE_CHAR_UUID` datagram fragmenter
/// (`[msg_id_be(2) || idx(1) || count(1) || sender_id(8) || slice]`).
pub fn ble_fragment_gatt_datagram_bytes(
    payload: &[u8],
    msg_id: i32,
    sender_ble_link_id: &[u8],
    max_payload_bytes: i32,
) -> Result<Vec<Vec<u8>>, String> {
    let sender_id = <[u8; 8]>::try_from(sender_ble_link_id)
        .map_err(|_| "senderBleLinkId must be 8 bytes".to_string())?;
    let chunk = usize::try_from(max_payload_bytes.max(0)).unwrap_or(0);
    let (_auto_id, mut frames) = with_active_peripherals(|engine| {
        engine.ble_fragment_gatt_datagram(payload, sender_id, chunk)
    })?;
    if msg_id >= 0 {
        let [hi, lo] = ((msg_id & 0xFFFF) as u16).to_be_bytes();
        for frame in &mut frames {
            if frame.len() >= 2 {
                frame[0] = hi;
                frame[1] = lo;
            }
        }
    }
    Ok(frames)
}

/// Zero-JSON byte-array BLE 4-byte-header fragment reassembler (`<= 64` slots, `10,000 ms` TTL).
#[must_use]
pub fn ble_ingest_fragment_bytes(peer_key: u64, fragment: &[u8], now_ms: u64) -> Option<Vec<u8>> {
    with_active_peripherals(|engine| engine.ble_ingest_fragment(peer_key, fragment, now_ms))
}

/// Zero-JSON byte-array BLE GATT 12-byte-header `WIRE_CHAR_UUID` frame reassembler.
///
/// Returns `Some([sender_ble_link_id(8) || reassembled_payload])` upon datagram completion.
#[must_use]
pub fn ble_ingest_gatt_wire_frame_bytes(gatt_frame: &[u8], now_ms: u64) -> Option<Vec<u8>> {
    let (sender_id, payload) =
        with_active_peripherals(|engine| engine.ble_ingest_gatt_wire_frame(gatt_frame, now_ms))?;
    let mut combined = Vec::with_capacity(8 + payload.len());
    combined.extend_from_slice(&sender_id);
    combined.extend_from_slice(&payload);
    Some(combined)
}

/// Zero-JSON 4-byte big-endian L2CAP length-prefixed frame encoder (`1..=65,536` B = `64 KiB` hard cap).
pub fn l2cap_encode_frame_bytes(payload: &[u8]) -> Result<Vec<u8>, String> {
    UnifiedClientPeripheralEngine::l2cap_encode_frame(payload)
}

/// Zero-JSON bounded per-peer L2CAP stream chunk ingest (`<= 64` peers, `<= 64 KiB` max frame).
///
/// Immediately poisons and evicts `peer_key` (`Err(...)`) on `0` or `> 65,536` B length headers
/// with zero unbounded buffer allocation.
pub fn l2cap_push_peer_bytes(peer_key: u64, chunk: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    with_active_peripherals(|engine| engine.l2cap_push_peer_bytes(peer_key, chunk))
}

/// Remove and free the per-peer L2CAP stream framer for `peer_key`.
pub fn l2cap_remove_peer(peer_key: u64) -> bool {
    with_active_peripherals(|engine| engine.l2cap_remove_peer(peer_key))
}

/// Zero-Base64 PCM16LE Sonic capture chunk ingest into [`UnifiedClientPeripheralEngine`].
#[must_use]
pub fn sonic_ingest_pcm16_le_json(
    generation: u64,
    pcm16_le: &[u8],
    sample_rate_hz: u32,
) -> String {
    match with_active_peripherals(|engine| {
        engine.sonic_ingest_pcm16_le_and_maybe_decode(generation, pcm16_le, sample_rate_hz)
    }) {
        Ok(outcome) => json!({
            "ok": true,
            "outcome": outcome,
        })
        .to_string(),
        Err(e) => error_json(e),
    }
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeEncodeQrMatrix`.
pub fn encode_qr_matrix_json(text: &str) -> String {
    common_encode_qr_matrix_json(text)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeClassifySecurityTier`.
pub fn classify_security_tier_json(
    api_level: u32,
    has_strongbox: bool,
    is_tee_hardware_backed: bool,
) -> String {
    let profile = classify_android_security(api_level, has_strongbox, is_tee_hardware_backed);
    serde_json::to_string(&profile)
        .unwrap_or_else(|e| error_json(format!("serialization failure: {e}")))
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeHandleUnifiedPushWake`.
///
/// Enforces Law I (`87..=4096` B RFC 8291 `aes128gcm` bounds) and Law II (duplicate wake tag
/// absorption emitting `0` wake permits) through [`VerifiedAndroidBridgeMachine::try_authorize_push_wake`].
pub fn handle_unified_push_wake_json(payload: &[u8]) -> String {
    let len = payload.len();
    let wake_tag = fnv1a64_nonzero(payload);
    let auth_res = {
        let mut guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.try_authorize_push_wake(len, wake_tag)
    };
    match auth_res {
        Ok(permit) => {
            let (payload_bytes, header_bytes, inner_bytes, tag) = permit.consume();
            json!({
                "ok": true,
                "wakeAccepted": true,
                "duplicateAbsorbed": false,
                "payloadBytes": payload_bytes,
                "headerBytes": header_bytes,
                "wakeTag": tag,
                "detail": format!(
                    "RFC 8291 aes128gcm wake envelope accepted ({header_bytes}-byte header, {inner_bytes}-byte ciphertext)"
                ),
            })
            .to_string()
        }
        Err("duplicate_wake_tag") => json!({
            "ok": true,
            "wakeAccepted": false,
            "duplicateAbsorbed": true,
            "payloadBytes": len,
            "headerBytes": polymorphic::RFC8291_MIN_HEADER_BYTES,
            "detail": "Duplicate UnifiedPush RFC 8291 wake envelope absorbed quiescently",
        })
        .to_string(),
        Err("too_short") => json!({
            "ok": false,
            "wakeAccepted": false,
            "payloadBytes": len,
            "headerBytes": 0usize,
            "detail": format!(
                "UnifiedPush RFC 8291 payload too short: {len} bytes (minimum {}-byte aes128gcm header + ciphertext)",
                polymorphic::RFC8291_MIN_HEADER_BYTES
            ),
        })
        .to_string(),
        Err("missing_ciphertext") => json!({
            "ok": false,
            "wakeAccepted": false,
            "payloadBytes": len,
            "headerBytes": 0usize,
            "detail": "UnifiedPush RFC 8291 payload missing encrypted inner payload after 86-byte header",
        })
        .to_string(),
        Err(_) => json!({
            "ok": false,
            "wakeAccepted": false,
            "payloadBytes": len,
            "headerBytes": 0usize,
            "detail": format!(
                "UnifiedPush RFC 8291 payload exceeds max envelope size: {len} > {}",
                polymorphic::UNIFIED_PUSH_MAX_ENVELOPE_BYTES
            ),
        })
        .to_string(),
    }
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeDecodeQrLuminance`.
pub fn decode_qr_luminance_json(
    y_plane: &[u8],
    width: usize,
    height: usize,
    row_stride: usize,
) -> String {
    match decode_qr_luminance(y_plane, width, height, row_stride) {
        Some(text) => json!({
            "ok": true,
            "found": true,
            "text": text,
        })
        .to_string(),
        None => json!({
            "ok": true,
            "found": false,
        })
        .to_string(),
    }
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeGetSonicPairPcm`.
pub fn get_sonic_pair_pcm_bytes(override_text: &str) -> Result<Vec<u8>, String> {
    if let Some(node) = current_node_handle()
        && let Some(rt) = node.active_runtime()
    {
        return rt
            .get_sonic_pair_pcm_bytes(override_text)
            .map_err(|e| e.to_string());
    }
    let trimmed = override_text.trim();
    if trimmed.is_empty() {
        return Err("Mycelium node is not active; create or recover an account first".to_string());
    }
    encode_sonic_pcm_le_bytes(trimmed).map_err(|e| e.to_string())
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeDecodeSonicPairPcm`.
pub fn decode_sonic_pair_pcm_json(pcm16_le: &[u8], sample_rate_hz: u32) -> String {
    match decode_sonic_pcm_le_bytes(pcm16_le, sample_rate_hz) {
        Ok(Some(outcome)) => json!({
            "ok": true,
            "found": true,
            "text": outcome.text,
            "correctedByteErrors": outcome.corrected_byte_errors,
            "snrDb": outcome.peak_snr_db,
        })
        .to_string(),
        Ok(None) => json!({
            "ok": true,
            "found": false,
        })
        .to_string(),
        Err(e) => error_json(e.to_string()),
    }
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeGetUdpSocketFds`.
///
/// Fences `fwmark` UDP socket binding through a linear `AndroidNetGenPermit` and returns
/// `[primary_v4_fd, primary_v6_fd, lan_v4_fd]` using `-1` for any absent FD.
pub fn get_udp_socket_fds_array() -> [i32; 3] {
    let Some(node) = current_node_handle() else {
        return [-1, -1, -1];
    };
    let Some(rt) = node.active_runtime() else {
        return [-1, -1, -1];
    };
    if issue_and_verify_net_gen_fence().is_none() {
        return [-1, -1, -1];
    }
    let (primary_v4_fd, primary_v6_fd, lan_v4_fd) = rt.live_mesh().udp_socket_fds_all_bindable();
    [
        primary_v4_fd.unwrap_or(-1),
        primary_v6_fd.unwrap_or(-1),
        lan_v4_fd.unwrap_or(-1),
    ]
}

/// JSON diagnostic helper exposing all 3 bindable UDP socket FDs and the verified `(nodeGen, netGen)` fence.
pub fn get_udp_socket_fds_json() -> String {
    let Some(node) = current_node_handle() else {
        return error_json("Mycelium node is not initialized; call nativeInitNode first");
    };
    let Some(rt) = node.active_runtime() else {
        return json!({
            "ok": true,
            "state": "unconfigured",
            "primaryFd": -1,
            "primaryV4Fd": -1,
            "primaryV6Fd": -1,
            "lanV4Fd": -1,
        })
        .to_string();
    };
    let Some((node_gen, net_gen)) = issue_and_verify_net_gen_fence() else {
        return error_json("Android network generation permit exhausted");
    };
    let (primary_v4_fd, primary_v6_fd, lan_v4_fd) = rt.live_mesh().udp_socket_fds_all_bindable();
    let v4 = primary_v4_fd.unwrap_or(-1);
    let v6 = primary_v6_fd.unwrap_or(-1);
    let lan = lan_v4_fd.unwrap_or(-1);
    json!({
        "ok": true,
        "primaryFd": v4,
        "primaryV4Fd": v4,
        "primaryV6Fd": v6,
        "lanV4Fd": lan,
        "nodeGen": node_gen,
        "netGen": net_gen,
    })
    .to_string()
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeEnableBleBearer`.
pub fn enable_ble_bearer_json() -> String {
    let handle = current_node_handle();
    common_enable_ble_bearer_json(handle.as_deref(), ANDROID_UNINIT_ERR)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeInjectBlePacket`.
pub fn inject_ble_packet_json(ble_hex: &str, pkt: &[u8]) -> String {
    let handle = current_node_handle();
    common_inject_ble_packet_json(handle.as_deref(), ANDROID_UNINIT_ERR, ble_hex, pkt)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeDrainBlePackets`.
pub fn drain_ble_packets_json(max_packets: i32) -> String {
    let requested = usize::try_from(max_packets.max(1)).unwrap_or(1);
    let cap = {
        let mut guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clamp_ble_drain_batch(requested)
    };
    let handle = current_node_handle();
    common_drain_ble_packets_json(handle.as_deref(), ANDROID_UNINIT_ERR, cap)
}

/// Blocking `Condvar`-backed handler backing `MyceliumNativeBridge.nativeWaitBlePackets`.
pub fn wait_ble_packets_json(max_packets: usize, timeout_ms: u64) -> String {
    let cap = {
        let mut guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clamp_ble_drain_batch(max_packets)
    };
    let handle = current_node_handle();
    common_wait_ble_packets_json(handle.as_deref(), ANDROID_UNINIT_ERR, cap, timeout_ms)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeNotifyBlePeerDisconnected`.
pub fn notify_ble_peer_disconnected(ble_hex: &str) -> bool {
    let handle = current_node_handle();
    common_notify_ble_peer_disconnected(handle.as_deref(), ble_hex)
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativeNotifyBleBearerReset`.
pub fn notify_ble_bearer_reset() -> bool {
    FALLBACK_PERIPHERAL_ENGINE.ble_reset_framers();
    let handle = current_node_handle();
    common_notify_ble_bearer_reset(handle.as_deref())
}

/// Pure-Rust handler backing `MyceliumNativeBridge.nativePollEvents`.
pub fn poll_events_json(max_events: usize) -> String {
    let handle = current_node_handle();
    let queued = handle
        .as_ref()
        .and_then(|n| n.event_queue.lock().ok().map(|q| q.len()))
        .unwrap_or(0);
    let cap = {
        let mut guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clamp_and_record_event_ring(max_events, queued)
    };
    common_poll_events_json(handle.as_deref(), ANDROID_UNINIT_ERR, cap)
}

/// Blocking `Condvar`-backed handler backing `MyceliumNativeBridge.nativeWaitEvents`.
pub fn wait_events_json(max_events: usize, timeout_ms: u64) -> String {
    let handle = current_node_handle();
    let queued = handle
        .as_ref()
        .and_then(|n| n.event_queue.lock().ok().map(|q| q.len()))
        .unwrap_or(0);
    let cap = {
        let mut guard = BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clamp_and_record_event_ring(max_events, queued)
    };
    common_wait_events_json(handle.as_deref(), ANDROID_UNINIT_ERR, cap, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeInitNode<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
    handle: JString<'local>,
    api_level: jint,
    has_strong_box: jboolean,
    is_tee_hardware_backed: jboolean,
    udp_bind_addr: JString<'local>,
) -> jstring {
    let json_out = match catch_unwind(AssertUnwindSafe(|| {
        let dir = jstring_to_rust(&mut env, &data_dir, "dataDir")?;
        let handle_str = jstring_to_rust(&mut env, &handle, "handle")?;
        let bind_str = jstring_to_rust(&mut env, &udp_bind_addr, "udpBindAddr")?;
        let api_u32 = u32::try_from(api_level).unwrap_or(0);
        Ok::<String, String>(init_node_json(
            &dir,
            &handle_str,
            api_u32,
            has_strong_box == JNI_TRUE,
            is_tee_hardware_backed == JNI_TRUE,
            &bind_str,
        ))
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside nativeInitNode"),
    };
    to_jstring(&env, &json_out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeNodeLifecycleStatus<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
) -> jstring {
    let json_out = match catch_unwind(AssertUnwindSafe(|| {
        let dir = if data_dir.is_null() {
            String::new()
        } else {
            jstring_to_rust(&mut env, &data_dir, "dataDir")?
        };
        Ok::<String, String>(node_lifecycle_status_for_dir_json(&dir))
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside nativeNodeLifecycleStatus"),
    };
    to_jstring(&env, &json_out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeDispatchIpc<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    window_label: JString<'local>,
    command: JString<'local>,
    payload_json: JString<'local>,
) -> jstring {
    let json_out = match catch_unwind(AssertUnwindSafe(|| {
        let window_str = jstring_to_rust(&mut env, &window_label, "windowLabel")?;
        let cmd_str = jstring_to_rust(&mut env, &command, "command")?;
        let payload_str = jstring_to_rust(&mut env, &payload_json, "payloadJson")?;
        Ok::<String, String>(dispatch_ipc_json(&window_str, &cmd_str, &payload_str))
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside nativeDispatchIpc"),
    };
    to_jstring(&env, &json_out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativePeripheralCommandJson<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    op: JString<'local>,
    payload_json: JString<'local>,
) -> jstring {
    let json_out = match catch_unwind(AssertUnwindSafe(|| {
        let op_str = jstring_to_rust(&mut env, &op, "op")?;
        let payload_str = if payload_json.is_null() {
            "{}".to_string()
        } else {
            jstring_to_rust(&mut env, &payload_json, "payloadJson")?
        };
        Ok::<String, String>(peripheral_command_json(&op_str, &payload_str))
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside nativePeripheralCommandJson"),
    };
    to_jstring(&env, &json_out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeBleFragmentDatagram<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload: JByteArray<'local>,
    msg_id: jint,
    max_chunk_bytes: jint,
) -> jobjectArray {
    match catch_unwind(AssertUnwindSafe(|| {
        let raw = if payload.is_null() {
            Vec::new()
        } else {
            env.convert_byte_array(&payload)
                .map_err(|e| format!("failed to read BLE payload byte[]: {e}"))?
        };
        let frags = ble_fragment_datagram_bytes(&raw, msg_id, max_chunk_bytes)?;
        vec_of_byte_vecs_to_jobject_array(&mut env, &frags)
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeBleFragmentGattDatagram<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload: JByteArray<'local>,
    msg_id: jint,
    sender_ble_link_id: JByteArray<'local>,
    max_payload_bytes: jint,
) -> jobjectArray {
    match catch_unwind(AssertUnwindSafe(|| {
        if sender_ble_link_id.is_null() {
            return Err("null senderBleLinkId".to_string());
        }
        let sender = env
            .convert_byte_array(&sender_ble_link_id)
            .map_err(|e| format!("failed to read senderBleLinkId byte[]: {e}"))?;
        let raw = if payload.is_null() {
            Vec::new()
        } else {
            env.convert_byte_array(&payload)
                .map_err(|e| format!("failed to read BLE GATT payload byte[]: {e}"))?
        };
        let frames = ble_fragment_gatt_datagram_bytes(&raw, msg_id, &sender, max_payload_bytes)?;
        vec_of_byte_vecs_to_jobject_array(&mut env, &frames)
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeBleIngestFragment<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    peer_key: jlong,
    fragment: JByteArray<'local>,
    now_ms: jlong,
) -> jbyteArray {
    match catch_unwind(AssertUnwindSafe(|| {
        if fragment.is_null() {
            return Ok::<jbyteArray, String>(std::ptr::null_mut());
        }
        let raw = env
            .convert_byte_array(&fragment)
            .map_err(|e| format!("failed to read BLE fragment byte[]: {e}"))?;
        let now_u64 = u64::try_from(now_ms.max(0)).unwrap_or(0);
        match ble_ingest_fragment_bytes(peer_key as u64, &raw, now_u64) {
            Some(done) => env
                .byte_array_from_slice(&done)
                .map(JByteArray::into_raw)
                .map_err(|e| format!("failed to allocate reassembled byte[]: {e}")),
            None => Ok(std::ptr::null_mut()),
        }
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeBleIngestGattWireFrame<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    gatt_frame: JByteArray<'local>,
    now_ms: jlong,
) -> jbyteArray {
    match catch_unwind(AssertUnwindSafe(|| {
        if gatt_frame.is_null() {
            return Ok::<jbyteArray, String>(std::ptr::null_mut());
        }
        let raw = env
            .convert_byte_array(&gatt_frame)
            .map_err(|e| format!("failed to read BLE GATT wire frame byte[]: {e}"))?;
        let now_u64 = u64::try_from(now_ms.max(0)).unwrap_or(0);
        match ble_ingest_gatt_wire_frame_bytes(&raw, now_u64) {
            Some(done) => env
                .byte_array_from_slice(&done)
                .map(JByteArray::into_raw)
                .map_err(|e| format!("failed to allocate GATT reassembled byte[]: {e}")),
            None => Ok(std::ptr::null_mut()),
        }
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeL2capEncodeFrame<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload: JByteArray<'local>,
) -> jbyteArray {
    match catch_unwind(AssertUnwindSafe(|| {
        if payload.is_null() {
            return Err("null L2CAP payload".to_string());
        }
        let raw = env
            .convert_byte_array(&payload)
            .map_err(|e| format!("failed to read L2CAP payload byte[]: {e}"))?;
        let framed = l2cap_encode_frame_bytes(&raw)?;
        env.byte_array_from_slice(&framed)
            .map(JByteArray::into_raw)
            .map_err(|e| format!("failed to allocate L2CAP framed byte[]: {e}"))
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeL2capPushPeerBytes<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    peer_key: jlong,
    chunk: JByteArray<'local>,
) -> jobjectArray {
    match catch_unwind(AssertUnwindSafe(|| {
        if chunk.is_null() {
            return Err("null L2CAP chunk".to_string());
        }
        let raw = env
            .convert_byte_array(&chunk)
            .map_err(|e| format!("failed to read L2CAP chunk byte[]: {e}"))?;
        let frames = l2cap_push_peer_bytes(peer_key as u64, &raw)?;
        vec_of_byte_vecs_to_jobject_array(&mut env, &frames)
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeL2capRemovePeer<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    peer_key: jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = l2cap_remove_peer(peer_key as u64);
    }));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeSonicIngestPcm16Le<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    generation: jlong,
    pcm16_le: JByteArray<'local>,
    sample_rate_hz: jint,
) -> jstring {
    run_jni_panic_safe(&env, || {
        if pcm16_le.is_null() || sample_rate_hz <= 0 {
            return error_json("invalid PCM16LE input");
        }
        let gen_u64 = u64::try_from(generation.max(0)).unwrap_or(0);
        let sr_u32 = u32::try_from(sample_rate_hz).unwrap_or(48_000);
        match env.convert_byte_array(&pcm16_le) {
            Ok(bytes) => sonic_ingest_pcm16_le_json(gen_u64, &bytes, sr_u32),
            Err(e) => error_json(format!("failed to read JNI PCM16LE byte array: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeEncodeQrMatrix<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jstring {
    let json_out = match catch_unwind(AssertUnwindSafe(|| {
        let text_str = jstring_to_rust(&mut env, &text, "text")?;
        Ok::<String, String>(encode_qr_matrix_json(&text_str))
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside nativeEncodeQrMatrix"),
    };
    to_jstring(&env, &json_out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeClassifySecurityTier<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    api_level: jint,
    has_strong_box: jboolean,
    is_tee_hardware_backed: jboolean,
) -> jstring {
    run_jni_panic_safe(&env, || {
        let api_u32 = u32::try_from(api_level).unwrap_or(0);
        classify_security_tier_json(
            api_u32,
            has_strong_box == JNI_TRUE,
            is_tee_hardware_backed == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeHandleUnifiedPushWake<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload: JByteArray<'local>,
) -> jstring {
    run_jni_panic_safe(&env, || {
        if payload.is_null() {
            return handle_unified_push_wake_json(&[]);
        }
        match env.convert_byte_array(&payload) {
            Ok(bytes) => handle_unified_push_wake_json(&bytes),
            Err(e) => json!({
                "ok": false,
                "wakeAccepted": false,
                "payloadBytes": 0usize,
                "headerBytes": 0usize,
                "detail": format!("failed to read JNI byte array: {e}"),
            })
            .to_string(),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeDecodeQrLuminance<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    y_plane: JByteArray<'local>,
    width: jint,
    height: jint,
    row_stride: jint,
) -> jstring {
    run_jni_panic_safe(&env, || {
        if y_plane.is_null() || width <= 0 || height <= 0 || row_stride < width {
            return json!({
                "ok": true,
                "found": false,
            })
            .to_string();
        }
        let Ok(w) = usize::try_from(width) else {
            return error_json("invalid width");
        };
        let Ok(h) = usize::try_from(height) else {
            return error_json("invalid height");
        };
        let Ok(stride) = usize::try_from(row_stride) else {
            return error_json("invalid rowStride");
        };
        match env.convert_byte_array(&y_plane) {
            Ok(bytes) => decode_qr_luminance_json(&bytes, w, h, stride),
            Err(e) => error_json(format!("failed to read Camera2 Y-plane byte array: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeGetSonicPairPcm<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    override_text: JString<'local>,
) -> jbyteArray {
    match catch_unwind(AssertUnwindSafe(|| {
        let override_str = if override_text.is_null() {
            String::new()
        } else {
            jstring_to_rust(&mut env, &override_text, "overrideText")?
        };
        let pcm = get_sonic_pair_pcm_bytes(&override_str)?;
        env.byte_array_from_slice(&pcm)
            .map(JByteArray::into_raw)
            .map_err(|e| format!("failed to allocate JNI PCM byte array: {e}"))
    })) {
        Ok(Ok(arr)) => arr,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeDecodeSonicPairPcm<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    pcm16_le: JByteArray<'local>,
    sample_rate_hz: jint,
) -> jstring {
    run_jni_panic_safe(&env, || {
        if pcm16_le.is_null() || sample_rate_hz <= 0 {
            return json!({
                "ok": true,
                "found": false,
            })
            .to_string();
        }
        let Ok(sr_u32) = u32::try_from(sample_rate_hz) else {
            return error_json("invalid sampleRateHz");
        };
        match env.convert_byte_array(&pcm16_le) {
            Ok(bytes) => decode_sonic_pair_pcm_json(&bytes, sr_u32),
            Err(e) => error_json(format!("failed to read JNI PCM16LE byte array: {e}")),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeGetUdpSocketFds<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jintArray {
    let fds: [jint; 3] =
        catch_unwind(AssertUnwindSafe(get_udp_socket_fds_array)).unwrap_or([-1, -1, -1]);
    match env.new_int_array(3) {
        Ok(arr) => {
            if env.set_int_array_region(&arr, 0, &fds).is_ok() {
                arr.into_raw()
            } else {
                std::ptr::null_mut()
            }
        }
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeEnableBleBearer<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    run_jni_panic_safe(&env, enable_ble_bearer_json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeInjectBlePacket<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    j_ble_link_hex: JString<'local>,
    j_packet: JByteArray<'local>,
) -> jstring {
    let json_out = match catch_unwind(AssertUnwindSafe(|| {
        let ble_hex = jstring_to_rust(&mut env, &j_ble_link_hex, "bleLinkIdHex")?;
        let pkt = if j_packet.is_null() {
            Vec::new()
        } else {
            env.convert_byte_array(&j_packet)
                .map_err(|e| format!("failed to read JNI BLE packet byte array: {e}"))?
        };
        Ok::<String, String>(inject_ble_packet_json(&ble_hex, &pkt))
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => error_json(e),
        Err(_) => error_json("panic caught inside nativeInjectBlePacket"),
    };
    to_jstring(&env, &json_out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeDrainBlePackets<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    max_packets: jint,
) -> jstring {
    run_jni_panic_safe(&env, || drain_ble_packets_json(max_packets))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeWaitBlePackets<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    max_packets: jint,
    timeout_ms: jlong,
) -> jstring {
    run_jni_panic_safe(&env, || {
        let cap = usize::try_from(max_packets.max(1)).unwrap_or(16);
        let wait_ms = u64::try_from(timeout_ms.max(0)).unwrap_or(0);
        wait_ble_packets_json(cap, wait_ms)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeNotifyBlePeerDisconnected<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    j_ble_link_hex: JString<'local>,
) -> jboolean {
    let ok = match catch_unwind(AssertUnwindSafe(|| {
        let ble_hex = jstring_to_rust(&mut env, &j_ble_link_hex, "bleLinkIdHex")?;
        Ok::<bool, String>(notify_ble_peer_disconnected(&ble_hex))
    })) {
        Ok(Ok(v)) => v,
        Ok(Err(_)) | Err(_) => false,
    };
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeNotifyBleBearerReset<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    let ok = catch_unwind(AssertUnwindSafe(notify_ble_bearer_reset)).unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativePollEvents<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    max_events: jint,
) -> jstring {
    run_jni_panic_safe(&env, || {
        let cap = usize::try_from(max_events.max(1)).unwrap_or(32);
        poll_events_json(cap)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_mycelium_app_nativebridge_MyceliumNativeBridge_nativeWaitEvents<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    max_events: jint,
    timeout_ms: jlong,
) -> jstring {
    run_jni_panic_safe(&env, || {
        let cap = usize::try_from(max_events.max(1)).unwrap_or(32);
        let wait_ms = u64::try_from(timeout_ms.max(0)).unwrap_or(0);
        wait_events_json(cap, wait_ms)
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::Value;

    use super::*;

    static TEST_NODE_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn reset_node_handle_for_test() {
        *NODE_HANDLE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *BRIDGE_MACHINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            VerifiedAndroidBridgeMachine::new_baseline();
        FALLBACK_PERIPHERAL_ENGINE.ble_reset_framers();
        FALLBACK_PERIPHERAL_ENGINE.notif_clear_all_conversations();
        let _ = FALLBACK_PERIPHERAL_ENGINE.ble_radio_stop();
        let _ = FALLBACK_PERIPHERAL_ENGINE.sonic_stop_all();
    }

    #[test]
    fn qr_matrix_encoding_returns_valid_bitstring() {
        let raw = encode_qr_matrix_json("myc://pair/v1/android-test");
        let parsed: Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(parsed["ok"], true);
        let size = parsed["size"].as_u64().expect("size integer") as usize;
        let version = parsed["version"].as_u64().expect("version integer");
        assert!((1..=20).contains(&version));
        assert_eq!(parsed["quietZone"].as_u64(), Some(4));
        let modules = parsed["modules"].as_str().expect("modules string");
        assert_eq!(modules.len(), size * size);
        assert!(modules.bytes().all(|b| b == b'0' || b == b'1'));
    }

    #[test]
    fn qr_matrix_oversized_payload_returns_structured_error_without_panic() {
        let oversized = "A".repeat(2000);
        let raw = encode_qr_matrix_json(&oversized);
        let parsed: Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(parsed["ok"], false);
        assert!(parsed["error"].as_str().is_some());
    }

    #[test]
    fn security_tier_json_matches_trust_constants() {
        assert_eq!(
            polymorphic::MISSING_SELF_CEILING_Q32,
            mycelium_trust::TAU_MISSING_SELF_Q32 as u64
        );
        assert_eq!(
            polymorphic::TAU_TRUSTED_Q32,
            mycelium_trust::TAU_TRUSTED_Q32 as u64
        );

        let sb: AndroidSecurityProfile =
            serde_json::from_str(&classify_security_tier_json(34, true, true))
                .expect("deserialize profile");
        assert_eq!(sb.tier, AndroidSecurityTier::StrongBoxHardware);
        assert!(sb.hardware_attested);
        assert!(sb.requires_strong_biometric_params);
        assert!(sb.requires_not_exported_receiver);
        assert!(sb.requires_flag_secure_on_vault);

        let emu: AndroidSecurityProfile =
            serde_json::from_str(&classify_security_tier_json(34, false, false))
                .expect("deserialize emulator profile");
        assert_eq!(emu.tier, AndroidSecurityTier::SoftwareMissingSelf);
        assert!(!emu.hardware_attested);
        assert!(emu.eigentrust_ceiling_q32 < polymorphic::TAU_TRUSTED_Q32);
    }

    #[test]
    fn unified_push_wake_json_enforces_bounds_and_absorbs_duplicate_wakes() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_node_handle_for_test();

        let bad_raw = handle_unified_push_wake_json(&[0x11u8; 42]);
        let bad: Value = serde_json::from_str(&bad_raw).expect("valid JSON");
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["wakeAccepted"], false);
        assert_eq!(bad["payloadBytes"], 42);
        assert_eq!(bad["headerBytes"], 0);

        let good_raw = handle_unified_push_wake_json(&[0x22u8; 128]);
        let good: Value = serde_json::from_str(&good_raw).expect("valid JSON");
        assert_eq!(good["ok"], true);
        assert_eq!(good["wakeAccepted"], true);
        assert_eq!(good["duplicateAbsorbed"], false);
        assert_eq!(good["payloadBytes"], 128);
        assert_eq!(good["headerBytes"], 86);

        // Law II: identical duplicate RFC 8291 wake retry is absorbed quiescently (0 wake permits).
        let dup_raw = handle_unified_push_wake_json(&[0x22u8; 128]);
        let dup: Value = serde_json::from_str(&dup_raw).expect("valid JSON");
        assert_eq!(dup["ok"], true);
        assert_eq!(dup["wakeAccepted"], false);
        assert_eq!(dup["duplicateAbsorbed"], true);
    }

    #[test]
    fn peripheral_engine_fallback_ble_gatt_l2cap_notif_and_bridge_posture_sync() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_node_handle_for_test();

        // 1. 16,384 B BLE 4-byte & 12-byte GATT fragmentation + out-of-order reassembly (SM-04 parity).
        let sender = [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10];
        let full_payload: Vec<u8> = (0..16_384usize)
            .map(|idx| ((idx * 31 + 7) & 0xFF) as u8)
            .collect();

        let frags_180 =
            ble_fragment_gatt_datagram_bytes(&full_payload, 42, &sender, 180).expect("180B GATT");
        assert_eq!(frags_180.len(), 64);
        assert!(frags_180.iter().all(|f| f.len() <= 12 + 480));
        let mut reassembled_180 = None;
        for f in frags_180.into_iter().rev() {
            if let Some(combined) = ble_ingest_gatt_wire_frame_bytes(&f, 1_000) {
                assert_eq!(&combined[..8], &sender);
                reassembled_180 = Some(combined[8..].to_vec());
            }
        }
        assert_eq!(reassembled_180.as_deref(), Some(full_payload.as_slice()));

        let frags_480 =
            ble_fragment_gatt_datagram_bytes(&full_payload, 99, &sender, 480).expect("480B GATT");
        assert_eq!(frags_480.len(), 35);
        let mut reassembled_480 = None;
        for f in frags_480 {
            if let Some(combined) = ble_ingest_gatt_wire_frame_bytes(&f, 2_000) {
                reassembled_480 = Some(combined[8..].to_vec());
            }
        }
        assert_eq!(reassembled_480.as_deref(), Some(full_payload.as_slice()));

        // Direct 4-byte-header bleFragmentDatagram / bleIngestFragment fallback
        let raw_frags = ble_fragment_datagram_bytes(&full_payload, 7, 256).expect("4-byte frags");
        assert_eq!(raw_frags.len(), 64);
        let mut raw_done = None;
        for rf in raw_frags {
            if let Some(done) = ble_ingest_fragment_bytes(0x1234, &rf, 3_000) {
                raw_done = Some(done);
            }
        }
        assert_eq!(raw_done.as_deref(), Some(full_payload.as_slice()));

        // 2. L2CAP 4-byte BE length-prefixed framing (`<= 64 KiB` hard cap + poison eviction).
        let l2_framed = l2cap_encode_frame_bytes(&full_payload).expect("encode 16 KiB L2CAP");
        assert_eq!(l2_framed.len(), 4 + 16_384);
        assert!(l2cap_push_peer_bytes(77, &l2_framed[..500]).unwrap().is_empty());
        let completed_frames = l2cap_push_peer_bytes(77, &l2_framed[500..]).unwrap();
        assert_eq!(completed_frames, vec![full_payload]);
        assert!(l2cap_remove_peer(77));

        // > 64 KiB frame rejected on encode and poisons peer immediately on push
        assert!(l2cap_encode_frame_bytes(&vec![0u8; 65_537]).is_err());
        assert!(l2cap_push_peer_bytes(88, &(65_537u32).to_be_bytes()).is_err());

        // 3. BLE radio visibility syncs VerifiedAndroidBridgeMachine Law II background scan duty to 0.
        let _ = peripheral_command_json(
            "ble_radio_set_visibility",
            r#"{"fgVisible":true,"triggerImpulse":false}"#,
        );
        let started_raw =
            peripheral_command_json("ble_radio_request_start", r#"{"adapterOn":true,"nowMs":100}"#);
        let started: Value = serde_json::from_str(&started_raw).unwrap();
        let radio_gen = started["radio"]["generation"].as_u64().unwrap();
        let _ = peripheral_command_json(
            "ble_radio_update_subphases",
            &json!({
                "generation": radio_gen,
                "servicePublished": true,
                "advertising": true,
                "scanning": true,
                "psm": 128,
            })
            .to_string(),
        );
        let fg_snap: Value =
            serde_json::from_str(&peripheral_command_json("android_bridge_snapshot", "{}")).unwrap();
        assert_eq!(fg_snap["fgVisible"], true);
        assert!(fg_snap["bleActiveScanDuty"].as_u64().unwrap() > 0);

        let _ = peripheral_command_json(
            "ble_radio_set_visibility",
            r#"{"fgVisible":false,"triggerImpulse":false}"#,
        );
        let bg_snap: Value =
            serde_json::from_str(&peripheral_command_json("android_bridge_snapshot", "{}")).unwrap();
        assert_eq!(bg_snap["fgVisible"], false);
        assert_eq!(bg_snap["impulseMs"], 0);
        assert_eq!(bg_snap["bleActiveScanDuty"], 0);
    }

    #[test]
    fn node_init_and_capability_isolated_ipc_end_to_end() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_node_handle_for_test();

        // Unsupported API < 24 must fail closed before initializing the singleton.
        let rejected_raw = init_node_json("/tmp/unused", "@bad.myc", 23, true, true, "127.0.0.1:0");
        let rejected: Value = serde_json::from_str(&rejected_raw).expect("valid JSON");
        assert_eq!(rejected["ok"], false);
        assert_eq!(rejected["securityProfile"]["tier"], "UnsupportedApi");

        // Open an empty temp directory -> enters Unconfigured with ZERO vault files on disk!
        let dir = std::env::temp_dir().join(format!(
            "mycelium-android-bridge-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let dir_str = dir.to_str().expect("utf8 path");

        let probe_before: Value =
            serde_json::from_str(&node_lifecycle_status_for_dir_json(dir_str)).expect("probe JSON");
        assert_eq!(probe_before["state"], "unconfigured");
        assert_eq!(probe_before["needsOnboarding"], true);

        let init_raw = init_node_json(dir_str, "", 34, true, true, "127.0.0.1:0");
        let init: Value = serde_json::from_str(&init_raw).expect("valid JSON");
        assert_eq!(init["ok"], true);
        assert_eq!(init["state"], "unconfigured");
        assert_eq!(init["needsOnboarding"], true);
        assert_eq!(init["securityProfile"]["tier"], "StrongBoxHardware");
        assert_eq!(init["nodeGen"], 2);
        assert!(
            !dir.join("local_identity.mycenc").exists(),
            "Unconfigured init must create zero identity files on disk"
        );

        // Unconfigured BLE / UDP / event helpers return safe no-op values without blocking or panicking
        assert_eq!(get_udp_socket_fds_array(), [-1, -1, -1]);
        let fds_unconf: Value = serde_json::from_str(&get_udp_socket_fds_json()).unwrap();
        assert_eq!(fds_unconf["ok"], true);
        assert_eq!(fds_unconf["state"], "unconfigured");
        assert_eq!(fds_unconf["primaryFd"], -1);
        assert_eq!(fds_unconf["primaryV4Fd"], -1);
        assert_eq!(fds_unconf["primaryV6Fd"], -1);
        assert_eq!(fds_unconf["lanV4Fd"], -1);

        let ble_unconf: Value = serde_json::from_str(&enable_ble_bearer_json()).unwrap();
        assert_eq!(ble_unconf["ok"], true);
        assert_eq!(ble_unconf["state"], "unconfigured");

        let drain_unconf: Value = serde_json::from_str(&drain_ble_packets_json(16)).unwrap();
        assert_eq!(drain_unconf["ok"], true);
        assert!(drain_unconf["packets"].as_array().unwrap().is_empty());
        assert!(!notify_ble_peer_disconnected("0102030405060708"));
        assert!(!notify_ble_bearer_reset());

        let wait_t0 = std::time::Instant::now();
        let wait_unconf: Value = serde_json::from_str(&wait_events_json(16, 0)).unwrap();
        assert_eq!(wait_unconf["ok"], true);
        assert_eq!(wait_unconf["state"], "unconfigured");
        assert!(wait_unconf["events"].as_array().unwrap().is_empty());
        assert!(
            wait_t0.elapsed() < std::time::Duration::from_millis(250),
            "wait_events_json(timeout_ms=0) must not block while Unconfigured"
        );
        let park_t0 = std::time::Instant::now();
        let park_unconf: Value = serde_json::from_str(&wait_events_json(16, 60)).unwrap();
        assert_eq!(park_unconf["ok"], true);
        assert_eq!(park_unconf["state"], "unconfigured");
        assert!(
            park_t0.elapsed() >= std::time::Duration::from_millis(45)
                && park_t0.elapsed() < std::time::Duration::from_millis(500),
            "wait_events_json(timeout_ms=60) must park on Notify without busy-spinning while Unconfigured"
        );

        // Failed account_recover (invalid key) MUST leave ZERO vault files on disk!
        let bad_recover_raw = dispatch_ipc_json(
            "vault-admin",
            "account_recover",
            r#"{"recoveryCode":"NOT-A-VALID-KEY","deviceLabel":"Pixel Test","probeTimeoutMs":300}"#,
        );
        let bad_recover: Value = serde_json::from_str(&bad_recover_raw).expect("recover JSON");
        assert_eq!(bad_recover["ok"], false);
        assert_eq!(bad_recover["state"], "unconfigured");
        assert!(
            !dir.join("local_identity.mycenc").exists()
                && !dir.join("local_social_state.mycenc").exists(),
            "failed account_recover must leave zero vault files on disk"
        );

        // Transition Unconfigured -> Active via account_create
        let create_raw = dispatch_ipc_json(
            "main-shell",
            "account_create",
            r#"{"handle":"@android-test.myc","displayName":"Android Test","bio":"Clear"}"#,
        );
        let create: Value = serde_json::from_str(&create_raw).expect("account_create JSON");
        assert_eq!(create["ok"], true);
        assert_eq!(create["state"], "active");
        assert_eq!(create["handle"], "@android-test.myc");
        assert!(dir.join("local_identity.mycenc").exists());

        // Lifecycle status now reports active
        let status_after: Value = serde_json::from_str(&dispatch_ipc_json(
            "main-shell",
            "node_lifecycle_status",
            "{}",
        ))
        .expect("status JSON");
        assert_eq!(status_after["ok"], true);
        assert_eq!(status_after["state"], "active");
        assert_eq!(status_after["needsOnboarding"], false);

        // Re-calling init_node_json on same dir reports active with valid udpListenAddr
        let reinit: Value =
            serde_json::from_str(&init_node_json(dir_str, "", 34, true, true, "127.0.0.1:0"))
                .expect("reinit JSON");
        assert_eq!(reinit["ok"], true);
        assert_eq!(reinit["state"], "active");
        assert_eq!(reinit["needsOnboarding"], false);
        assert_eq!(reinit["handle"], "@android-test.myc");
        let udp_addr: std::net::SocketAddr = reinit["udpListenAddr"]
            .as_str()
            .unwrap_or("")
            .parse()
            .expect("valid udpListenAddr SocketAddr");
        assert!(!udp_addr.ip().is_unspecified());

        // main-shell can read initial_state and starts 100% clean-slate (0 demo peers/posts)
        let state_raw = dispatch_ipc_json("main-shell", "initial_state", "{}");
        let state: Value = serde_json::from_str(&state_raw).expect("valid JSON");
        assert_eq!(state["localHandle"], "@android-test.myc");
        assert!(state["peers"].as_object().unwrap().is_empty());
        assert!(state["posts"].as_array().unwrap().is_empty());
        assert!(state["chatMessages"].as_array().unwrap().is_empty());
        assert!(state["gatherings"].as_array().unwrap().is_empty());

        // main-shell MUST be denied vault_status
        let denied_raw = dispatch_ipc_json("main-shell", "vault_status", "{}");
        let denied: Value = serde_json::from_str(&denied_raw).expect("valid JSON");
        assert_eq!(denied["ok"], false);

        // vault-admin MUST be allowed vault_status
        let vault_raw = dispatch_ipc_json("vault-admin", "vault_status", "{}");
        let vault: Value = serde_json::from_str(&vault_raw).expect("valid JSON");
        assert!(vault.get("error").is_none());

        // Unknown window label fails closed
        let unknown_win_raw = dispatch_ipc_json("evil-iframe", "initial_state", "{}");
        let unknown_win: Value = serde_json::from_str(&unknown_win_raw).expect("valid JSON");
        assert_eq!(unknown_win["ok"], false);

        // Precompiled 48 kHz Sonic chime round-trips through BOTH decode_sonic_pair_pcm_json
        // AND UnifiedClientPeripheralEngine sonic_ingest_pcm16_le_json!
        let qr_info_raw = dispatch_ipc_json("main-shell", "pair_ticket_mint", "{}");
        let qr_info: Value = serde_json::from_str(&qr_info_raw).expect("pair_ticket_mint JSON");
        let expected_uri = qr_info["uri"].as_str().expect("pair uri");
        let pcm = get_sonic_pair_pcm_bytes("").expect("precompiled sonic pcm");
        assert!(pcm.len() > 20_000);
        let decoded_sonic_raw = decode_sonic_pair_pcm_json(&pcm, 48_000);
        let decoded_sonic: Value =
            serde_json::from_str(&decoded_sonic_raw).expect("decoded sonic JSON");
        assert_eq!(decoded_sonic["ok"], true);
        assert_eq!(decoded_sonic["found"], true);
        assert_eq!(decoded_sonic["text"].as_str(), Some(expected_uri));

        let listen_started: Value =
            serde_json::from_str(&peripheral_command_json("sonic_start_listening", "{}")).unwrap();
        let sonic_gen = listen_started["sonic"]["generation"].as_u64().unwrap();
        let ingest_out: Value =
            serde_json::from_str(&sonic_ingest_pcm16_le_json(sonic_gen, &pcm, 48_000)).unwrap();
        assert_eq!(ingest_out["ok"], true);
        assert_eq!(
            ingest_out["outcome"]["detectedInviteUri"].as_str(),
            Some(expected_uri)
        );

        // Camera2 Y-plane QR luminance decoder round-trips the exact same pairing URI!
        let qr_mat = mycelium_ui::qr_svg::encode_qr_matrix_with_ec(
            expected_uri.as_bytes(),
            mycelium_ui::qr_svg::EcLevel::M,
        )
        .expect("encode qr matrix");
        let module_px = 6usize;
        let vb = qr_mat.viewbox_size();
        let img_dim = vb * module_px + 48;
        let stride = img_dim + 16;
        let mut y_plane = vec![240u8; img_dim * stride];
        let off = 24usize;
        for row in 0..qr_mat.size {
            for col in 0..qr_mat.size {
                if qr_mat.get(row, col) {
                    let py0 = off + (row + qr_mat.quiet_zone) * module_px;
                    let px0 = off + (col + qr_mat.quiet_zone) * module_px;
                    for dy in 0..module_px {
                        for dx in 0..module_px {
                            y_plane[(py0 + dy) * stride + (px0 + dx)] = 18;
                        }
                    }
                }
            }
        }
        let decoded_qr_raw = decode_qr_luminance_json(&y_plane, img_dim, img_dim, stride);
        let decoded_qr: Value = serde_json::from_str(&decoded_qr_raw).expect("decoded qr JSON");
        assert_eq!(decoded_qr["ok"], true);
        assert_eq!(decoded_qr["found"], true);
        assert_eq!(decoded_qr["text"].as_str(), Some(expected_uri));

        // UDP socket FDs + AndroidNetGenPermit fence + BLE virtual radio bearer JNI helpers
        let fd_arr = get_udp_socket_fds_array();
        assert_eq!(fd_arr.len(), 3);
        let fds: Value =
            serde_json::from_str(&get_udp_socket_fds_json()).expect("udp socket fds JSON");
        assert_eq!(fds["ok"], true);
        assert!(fds["primaryFd"].is_i64());
        assert!(fds["netGen"].as_u64().unwrap() >= 3);

        let ble_enabled: Value =
            serde_json::from_str(&enable_ble_bearer_json()).expect("enable ble bearer JSON");
        assert_eq!(ble_enabled["ok"], true);
        let ble_hex = ble_enabled["bleLinkIdHex"].as_str().expect("bleLinkIdHex");
        assert_eq!(ble_hex.len(), 16);
        assert!(
            ble_enabled["virtualAddr"]
                .as_str()
                .unwrap_or("")
                .starts_with("[fd4d:5943:424c:4500:")
        );
        let refreshed_uri = ble_enabled["uri"].as_str().expect("refreshed uri");
        assert!(refreshed_uri.starts_with("myc://pair/v1/"));

        let inj_bad: Value =
            serde_json::from_str(&inject_ble_packet_json("not-hex", &[])).expect("bad hex JSON");
        assert_eq!(inj_bad["ok"], false);

        let inj_ok: Value =
            serde_json::from_str(&inject_ble_packet_json("0102030405060708", &[]))
                .expect("inject empty discovery JSON");
        assert_eq!(inj_ok["ok"], true);

        let drained: Value =
            serde_json::from_str(&drain_ble_packets_json(16)).expect("drain ble packets JSON");
        assert_eq!(drained["ok"], true);
        assert!(drained["packets"].is_array());

        assert!(!notify_ble_peer_disconnected("not-hex"));
        assert!(!notify_ble_peer_disconnected("01020304"));
        assert!(notify_ble_peer_disconnected("0102030405060708"));
        assert!(notify_ble_bearer_reset());

        reset_node_handle_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_events_json_drains_emitted_runtime_events() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_node_handle_for_test();
        let dir = std::env::temp_dir().join(format!(
            "mycelium-android-bridge-poll-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let init_raw = init_node_json(
            dir.to_str().expect("utf8 path"),
            "",
            34,
            true,
            true,
            "127.0.0.1:0",
        );
        let init: Value = serde_json::from_str(&init_raw).expect("valid init JSON");
        assert_eq!(init["ok"], true);
        assert_eq!(init["state"], "unconfigured");

        let created: Value = serde_json::from_str(&dispatch_ipc_json(
            "main-shell",
            "account_create",
            r#"{"handle":"@android-poll.myc","displayName":"Android Poll"}"#,
        ))
        .expect("account_create JSON");
        assert_eq!(created["ok"], true);

        let _ = poll_events_json(128);

        let upd_raw = dispatch_ipc_json(
            "main-shell",
            "profile_update",
            r#"{"displayName":"Android Event Test"}"#,
        );
        let upd: Value = serde_json::from_str(&upd_raw).expect("profile_update JSON");
        assert!(upd.get("error").is_none());

        let mut received = Vec::new();
        for _ in 0..50 {
            let polled_raw = poll_events_json(32);
            let polled: Value = serde_json::from_str(&polled_raw).expect("poll_events JSON");
            assert_eq!(polled["ok"], true);
            if let Some(arr) = polled["events"].as_array() {
                received.extend(arr.iter().cloned());
            }
            let has_profile = received.iter().any(|ev| ev["type"] == "profile_updated");
            let has_feed = received.iter().any(|ev| {
                ev["type"] == "feed_updated" && ev["data"]["source"] == "profile_update"
            });
            if has_profile && has_feed {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            received.iter().any(|ev| {
                ev["type"] == "profile_updated"
                    && ev["data"]["displayName"] == "Android Event Test"
            }),
            "expected profile_updated event in drained queue, got: {received:?}"
        );
        assert!(
            received.iter().any(|ev| {
                ev["type"] == "feed_updated" && ev["data"]["source"] == "profile_update"
            }),
            "expected feed_updated event from profile_update in drained queue, got: {received:?}"
        );

        let mut drained_empty = false;
        for _ in 0..5 {
            let empty_raw = poll_events_json(32);
            let empty: Value = serde_json::from_str(&empty_raw).expect("second poll_events JSON");
            assert_eq!(empty["ok"], true);
            let arr = empty["events"].as_array().unwrap();
            assert!(
                !arr.iter().any(|ev| ev["type"] == "profile_updated"),
                "already-drained profile_updated event must not repeat: {arr:?}"
            );
            if arr.is_empty() {
                drained_empty = true;
                break;
            }
        }
        assert!(drained_empty, "poll_events_json did not drain to empty queue");

        reset_node_handle_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wait_events_json_wakes_immediately_on_event_and_times_out_cleanly_when_idle() {
        let _guard = TEST_NODE_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_node_handle_for_test();
        let dir = std::env::temp_dir().join(format!(
            "mycelium-android-bridge-wait-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let init_raw = init_node_json(
            dir.to_str().expect("utf8 path"),
            "",
            34,
            true,
            true,
            "127.0.0.1:0",
        );
        let init: Value = serde_json::from_str(&init_raw).expect("valid init JSON");
        assert_eq!(init["ok"], true);
        assert_eq!(init["state"], "unconfigured");

        let unconf_t0 = std::time::Instant::now();
        let unconf_raw = wait_events_json(32, 80);
        let unconf_elapsed = unconf_t0.elapsed();
        let unconf: Value =
            serde_json::from_str(&unconf_raw).expect("unconfigured wait_events JSON");
        assert_eq!(unconf["ok"], true);
        assert_eq!(unconf["state"], "unconfigured");
        assert!(unconf["events"].as_array().unwrap().is_empty());
        assert!(
            unconf_elapsed >= std::time::Duration::from_millis(60),
            "expected unconfigured wait_events_json to park ~80ms, returned in {unconf_elapsed:?}"
        );

        let early_wake_handle = std::thread::spawn(|| {
            let t0 = std::time::Instant::now();
            let raw = wait_events_json(32, 15_000);
            (t0.elapsed(), raw)
        });
        std::thread::sleep(std::time::Duration::from_millis(25));

        let created: Value = serde_json::from_str(&dispatch_ipc_json(
            "main-shell",
            "account_create",
            r#"{"handle":"@android-wait.myc","displayName":"Android Wait"}"#,
        ))
        .expect("account_create JSON");
        assert_eq!(created["ok"], true);
        let post_create_t0 = std::time::Instant::now();

        let (early_wake_elapsed, early_wake_raw) =
            early_wake_handle.join().expect("unconfigured waiter thread");
        let post_create_wake = post_create_t0.elapsed();
        let early_wake: Value =
            serde_json::from_str(&early_wake_raw).expect("early wake wait_events JSON");
        assert_eq!(early_wake["ok"], true);
        assert!(
            early_wake.get("state").is_none(),
            "expected active response after account_create wake, got: {early_wake:?}"
        );
        assert!(
            post_create_wake < std::time::Duration::from_millis(1_500)
                && early_wake_elapsed < std::time::Duration::from_millis(12_000),
            "expected unconfigured wait_events_json to wake early on account_create, got post_create_wake={post_create_wake:?}, total_wait={early_wake_elapsed:?}"
        );

        let _ = poll_events_json(128);

        let idle_start = std::time::Instant::now();
        let idle_raw = wait_events_json(32, 35);
        let idle_elapsed = idle_start.elapsed();
        let idle: Value = serde_json::from_str(&idle_raw).expect("idle wait_events JSON");
        assert_eq!(idle["ok"], true);
        assert!(idle["events"].as_array().unwrap().is_empty());
        assert!(
            idle_elapsed >= std::time::Duration::from_millis(25)
                && idle_elapsed < std::time::Duration::from_millis(250),
            "unexpected idle wait duration: {idle_elapsed:?}"
        );

        let handle = std::thread::spawn(|| {
            let t0 = std::time::Instant::now();
            let raw = wait_events_json(32, 5_000);
            (t0.elapsed(), raw)
        });
        std::thread::sleep(std::time::Duration::from_millis(15));
        let emit_t0 = std::time::Instant::now();
        {
            let node = current_node_handle().expect("initialized node");
            if let Ok(mut q) = node.event_queue.lock() {
                q.push_back(json!({ "type": "condvar_wake_probe" }));
            }
            node.event_cv.notify_all();
        }
        let (total_wait, woken_raw) = handle.join().expect("waiter thread");
        let wake_latency = emit_t0.elapsed();
        let woken: Value = serde_json::from_str(&woken_raw).expect("woken wait_events JSON");
        assert_eq!(woken["ok"], true);
        let events = woken["events"].as_array().unwrap();
        assert!(
            events.iter().any(|ev| ev["type"] == "condvar_wake_probe"),
            "expected condvar_wake_probe event from wait_events_json, got: {events:?}"
        );
        assert!(
            wake_latency < std::time::Duration::from_millis(50)
                && total_wait < std::time::Duration::from_millis(250),
            "wait_events_json took too long to wake: wake_latency={wake_latency:?}, total_wait={total_wait:?}"
        );

        let ipc_handle = std::thread::spawn(|| wait_events_json(32, 5_000));
        std::thread::sleep(std::time::Duration::from_millis(15));
        let ipc_t0 = std::time::Instant::now();
        let upd_raw = dispatch_ipc_json(
            "main-shell",
            "profile_update",
            r#"{"displayName":"Condvar Wake Test"}"#,
        );
        let upd: Value = serde_json::from_str(&upd_raw).expect("profile_update JSON");
        assert!(upd.get("error").is_none());
        let ipc_woken_raw = ipc_handle.join().expect("ipc waiter thread");
        let ipc_elapsed = ipc_t0.elapsed();
        let ipc_woken: Value = serde_json::from_str(&ipc_woken_raw).expect("ipc wait_events JSON");
        assert_eq!(ipc_woken["ok"], true);
        assert!(
            ipc_woken["events"].as_array().unwrap().iter().any(|ev| {
                ev["type"] == "profile_updated" && ev["data"]["displayName"] == "Condvar Wake Test"
            }),
            "expected profile_updated event from wait_events_json, got: {ipc_woken:?}"
        );
        assert!(
            ipc_elapsed < std::time::Duration::from_millis(1_500),
            "end-to-end wait_events_json took too long: {ipc_elapsed:?}"
        );

        reset_node_handle_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn base64_standard_matches_rfc4648_vectors() {
        let encode = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"f"), "Zg==");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(b"foob"), "Zm9vYg==");
        assert_eq!(encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn error_json_sanitizes_internal_jargon_and_preserves_consumer_copy() {
        let jni_panic: Value = serde_json::from_str(&error_json(
            "panic caught inside Mycelium native JNI bridge",
        ))
        .expect("valid JSON");
        assert_eq!(jni_panic["ok"], false);
        assert_eq!(
            jni_panic["error"],
            "Something went wrong. Please try again."
        );

        let tokio_err: Value =
            serde_json::from_str(&error_json("failed to start Tokio runtime: channel closed"))
                .expect("valid JSON");
        assert_eq!(tokio_err["ok"], false);
        assert_eq!(
            tokio_err["error"],
            "Something went wrong. Please try again."
        );

        let clean: Value =
            serde_json::from_str(&error_json("Event title is required")).expect("valid JSON");
        assert_eq!(clean["ok"], false);
        assert_eq!(clean["error"], "Event title is required");
    }
}
