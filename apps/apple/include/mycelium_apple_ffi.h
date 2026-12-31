/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef MYCELIUM_APPLE_FFI_H
#define MYCELIUM_APPLE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Apple platform family codes passed to `mycelium_apple_init_node`
 * and `mycelium_apple_classify_security`:
 *   0 = iOS     (minimum iOS 16)
 *   1 = iPadOS  (minimum iPadOS 16)
 *   2 = macOS   (minimum macOS 13)
 */
#define MYCELIUM_APPLE_PLATFORM_IOS    0u
#define MYCELIUM_APPLE_PLATFORM_IPADOS 1u
#define MYCELIUM_APPLE_PLATFORM_MACOS  2u

/**
 * Initialize the singleton Mycelium sovereign node runtime.
 *
 * Every returned `char *` is a heap-allocated UTF-8 JSON document that MUST be
 * released via `mycelium_apple_string_free`.
 */
char *mycelium_apple_init_node(
    const char *data_dir,
    const char *handle,
    uint32_t platform_family,
    uint32_t os_major,
    bool is_simulator,
    bool has_secure_enclave,
    bool has_app_attest,
    const char *udp_bind_addr
);

/**
 * Dispatch a capability-isolated JSON IPC command (`"main-shell"` or `"vault-admin"`).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_dispatch_ipc(
    const char *window_label,
    const char *command,
    const char *payload_json
);

/**
 * Drain up to `max_events` queued runtime events (`1..=128`) as JSON
 * (`{"ok":true,"events":[...]}`).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_poll_events(size_t max_events);

/**
 * Block on a Condvar up to `timeout_ms` (capped at 60,000 ms) until at least one
 * runtime event is queued, then drain up to `max_events` events (`1..=128`) as JSON
 * (`{"ok":true,"events":[...]}`).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_wait_events(size_t max_events, uint64_t timeout_ms);

/**
 * Encode a pairing URI or invite string into an ISO/IEC 18004 QR matrix bitstring.
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_encode_qr_matrix(const char *text);

/**
 * Decode an ISO/IEC 18004 QR code from an `AVCaptureSession`
 * `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange` plane-0 Y luminance buffer.
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_decode_qr_luminance(
    const uint8_t *luminance_bytes,
    size_t buffer_len,
    size_t width,
    size_t height,
    size_t row_stride
);

/**
 * Classify the Apple device's polymorphic hardware security tier
 * (`SecureEnclaveAppAttest`, `SecureEnclaveLocal`, `SimulatorMissingSelf`, or `UnsupportedOs`).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_classify_security(
    uint32_t platform_family,
    uint32_t os_major,
    bool is_simulator,
    bool has_secure_enclave,
    bool has_app_attest
);

/**
 * Encode a pairing URI into `48,000 Hz` `PCM_16BIT` mono little-endian audio (Base64 JSON)
 * for `AVAudioEngine` acoustic nearby pairing.
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_encode_sonic_pcm(const char *text);

/**
 * Attempt to decode a pairing URI from captured `AVAudioEngine` mono 16-bit PCM samples.
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_decode_sonic_pcm(
    const int16_t *pcm_samples,
    size_t sample_count,
    uint32_t sample_rate_hz
);

/**
 * Return `true` iff `iface_name` (e.g. `"en0"`) is a routable non-VPN physical/Wi-Fi/cellular
 * BSD interface (skipping `utun*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, and `lo*`).
 */
bool mycelium_apple_is_eligible_interface(const char *iface_name);

/**
 * Enable the local CoreBluetooth BLE proximity mesh bearer on the active node and return
 * `{"ok":true,"bleLinkIdHex":"...","virtualAddr":"...","uri":"..."}`.
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_enable_ble_bearer(void);

/**
 * Inject an inbound BLE mesh datagram (or register discovery when `packet_len == 0`).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_inject_ble_packet(
    const char *ble_link_id_hex,
    const uint8_t *packet_bytes,
    size_t packet_len
);

/**
 * Drain up to `max_packets` (`1..=64`) outbound BLE mesh datagrams as JSON
 * (`{"ok":true,"packets":[{"bleLinkIdHex":"...","dataBase64":"..."}]}`).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_apple_drain_ble_packets(size_t max_packets);

/**
 * Notify the mesh engine that a CoreBluetooth BLE peer link disconnected.
 */
bool mycelium_apple_notify_ble_peer_disconnected(const char *ble_link_id_hex);

/**
 * Notify the mesh engine that CoreBluetooth powered off or reset all BLE links.
 */
bool mycelium_apple_notify_ble_bearer_reset(void);

/**
 * Dispatch a verified `UnifiedClientPeripheralEngine` Sans-I/O state-machine command
 * (BLE GATT/L2CAP framing & radio Mealy, AirShare PHY generation fencing, Sonic rolling
 * PCM window & 16-MFSK RS decode, single-flight UI epochs, and notification center ring).
 *
 * Caller MUST free the returned UTF-8 JSON string via `mycelium_apple_string_free`.
 */
char *mycelium_peripheral_command_json(
    const char *op_ptr,
    const char *payload_json_ptr
);

/**
 * Reclaim a `char *` JSON string previously returned by any `mycelium_apple_*`
 * or `mycelium_peripheral_command_json` function. Passing `NULL` is a safe no-op.
 */
void mycelium_apple_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* MYCELIUM_APPLE_FFI_H */
