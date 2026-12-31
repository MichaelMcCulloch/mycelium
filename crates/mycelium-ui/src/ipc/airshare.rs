// SPDX-License-Identifier: AGPL-3.0-or-later
//! Ephemeral Zero-Relationship AirShare IPC & Live Stealth Wire Coordinator (`Suite 0x03` KEM + `MYCBAO11`).
//!
//! Strictly acyclic: `ipc::airshare -> runtime -> (domain, fabric::transfer, transport)`.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use mycelium_data::relational::Cid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot};
use zeroize::Zeroizing;

use crate::domain::notifications::evaluate_airshare_offer_notification;
use crate::error::UiError;
use crate::fabric::transfer::{
    AirShareAcceptEnvelope, AirShareBearerHint, AirShareOfferEnvelope, AirSharePendingOffer,
    AirShareReceiveAdvertisement, AirShareSessionManager, AirShareWindowTtlSecs,
    BaoChunkRangeRequest, BaoChunkSlice, BaoOfferDescriptor, BaoOfferItem, BaoTransferProgress,
    DEFAULT_AIRSHARE_WINDOW_TTL_SECS, TransferId, decode_airshare_qr_uri, encode_airshare_qr_uri,
    verify_fetched_kem_ek,
};
use crate::fabric::types::CasCid;
use crate::transport::{
    AirShareInboundEvent, AirShareInboundKind, LiveMeshEngine, ble_virtual_socket_addr,
    derive_airshare_rendezvous_tag, derive_airshare_sender_return_tag,
};
use crate::mycblob::parse_bao_root_hex;
use crate::runtime::*;
use crate::verified_client_fsm::{
    AIRSHARE_BEACON_INTERVAL_MS, AIRSHARE_CTRL_RETRY_INTERVAL_MS, AIRSHARE_CTRL_TIMEOUT_MS,
    AIRSHARE_TAIL_TICK_INTERVAL_MS, AIRSHARE_WATCHDOG_INTERVAL_MS,
    VerifiedAirShareTransferAndPhyMealy,
};

const MAX_COMPLETED_AIRSHARE_ITEMS: usize = 64;
const AIRSHARE_LAN_BEACON_INTERVAL: Duration = Duration::from_millis(AIRSHARE_BEACON_INTERVAL_MS);
const AIRSHARE_CTRL_RETRY_INTERVAL: Duration =
    Duration::from_millis(AIRSHARE_CTRL_RETRY_INTERVAL_MS);
const AIRSHARE_CTRL_TIMEOUT: Duration = Duration::from_millis(AIRSHARE_CTRL_TIMEOUT_MS);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AirShareSenderReturnWire {
    #[serde(default, with = "serde_bytes")]
    sender_blind_tag: Vec<u8>,
    #[serde(default)]
    direct_addrs: Vec<String>,
    #[serde(default)]
    relay_specs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum AirShareWireFrame {
    FetchKemKey {
        #[serde(with = "serde_bytes")]
        req_id: Vec<u8>,
        return_route: AirShareSenderReturnWire,
    },
    KemKeyResponse {
        #[serde(with = "serde_bytes")]
        req_id: Vec<u8>,
        #[serde(with = "serde_bytes")]
        ephemeral_kem_ek: Vec<u8>,
    },
    OfferEnvelope {
        envelope: AirShareOfferEnvelope,
        return_route: AirShareSenderReturnWire,
    },
    OfferReceivedAck {
        transfer_id: TransferId,
        #[serde(default)]
        peer_rx_direct: bool,
    },
    AcceptEnvelope {
        envelope: AirShareAcceptEnvelope,
        #[serde(default)]
        peer_rx_direct: bool,
    },
    OfferDeclined {
        transfer_id: TransferId,
    },
    BaoChunk {
        slice: BaoChunkSlice,
    },
    ChunkRangeFeedback {
        transfer_id: TransferId,
        ranges: Vec<BaoChunkRangeRequest>,
        #[serde(default)]
        peer_rx_direct: bool,
    },
    TransferDoneAck {
        transfer_id: TransferId,
        #[serde(default)]
        peer_rx_direct: bool,
    },
}

fn encode_wire_frame(frame: &AirShareWireFrame) -> Result<Vec<u8>, UiError> {
    let mut buf = Vec::with_capacity(512);
    ciborium::into_writer(frame, &mut buf)
        .map_err(|_| UiError::LiveMesh("Unable to encode AirShare transfer frame".into()))?;
    Ok(buf)
}

fn decode_wire_frame(bytes: &[u8]) -> Option<AirShareWireFrame> {
    ciborium::from_reader(bytes).ok()
}

fn decode_base64_flex(raw: &str) -> Result<Vec<u8>, UiError> {
    let trimmed = raw.trim();
    BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| UiError::InvalidIpcRequest(format!("invalid base64 payload: {e}")))
}

fn parse_transfer_id_hex(raw: &str) -> Result<TransferId, UiError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| UiError::InvalidIpcRequest("invalid `transferId` hex".into()))?;
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|_| UiError::InvalidIpcRequest("`transferId` must be 16 bytes (32 hex chars)".into()))?;
    Ok(TransferId(arr))
}

pub(crate) fn parse_bearer_hint(val: &Value) -> Result<AirShareBearerHint, UiError> {
    let obj = val
        .as_object()
        .ok_or_else(|| UiError::InvalidIpcRequest("Connection hint must be an object".into()))?;
    let kind = obj
        .get("kind")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match kind.as_str() {
        "lan_udp" | "lanudp" => {
            let addr = obj
                .get("addr")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest("Local network connection is missing `addr`".into())
                })?
                .to_string();
            Ok(AirShareBearerHint::LanUdp { addr })
        }
        "wifi_aware_nan" | "wifiawarenan" | "nan" => {
            let sid_hex = obj
                .get("serviceIdHex")
                .or_else(|| obj.get("service_id_hex"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "Nearby Wi-Fi connection is missing `serviceIdHex`".into(),
                    )
                })?;
            let bytes = hex::decode(sid_hex.trim())
                .map_err(|_| UiError::InvalidIpcRequest("Invalid `serviceIdHex`".into()))?;
            let service_id: [u8; 6] = bytes.try_into().map_err(|_| {
                UiError::InvalidIpcRequest("`serviceIdHex` must be 6 bytes (12 hex chars)".into())
            })?;
            Ok(AirShareBearerHint::WifiAwareNan { service_id })
        }
        "multipeer_awdl" | "multipeerawdl" | "awdl" => {
            let peer_token = obj
                .get("peerToken")
                .or_else(|| obj.get("peer_token"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "Nearby direct connection is missing `peerToken`".into(),
                    )
                })?
                .to_string();
            Ok(AirShareBearerHint::MultipeerAwdl { peer_token })
        }
        "ephemeral_hotspot" | "ephemeralhotspot" | "hotspot" => {
            let ssid = obj
                .get("ssid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest("Temporary Wi-Fi connection is missing `ssid`".into())
                })?
                .to_string();
            let passphrase = obj
                .get("passphrase")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "Temporary Wi-Fi connection is missing `passphrase`".into(),
                    )
                })?
                .to_string();
            let gateway_addr = obj
                .get("gatewayAddr")
                .or_else(|| obj.get("gateway_addr"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest(
                        "Temporary Wi-Fi connection is missing `gatewayAddr`".into(),
                    )
                })?
                .to_string();
            Ok(AirShareBearerHint::EphemeralHotspot {
                ssid,
                passphrase,
                gateway_addr,
            })
        }
        "ble_l2cap" | "blel2cap" | "ble" => {
            let psm = obj.get("psm").and_then(Value::as_u64).unwrap_or(0) as u16;
            let ble_id = obj
                .get("bleId")
                .or_else(|| obj.get("ble_id"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Ok(AirShareBearerHint::BleL2cap { psm, ble_id })
        }
        "relay_bridge" | "relaybridge" | "relay" => {
            let spec = obj
                .get("spec")
                .or_else(|| obj.get("addr"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest("Relay connection is missing `spec`".into())
                })?
                .to_string();
            Ok(AirShareBearerHint::RelayBridge { spec })
        }
        other => Err(UiError::InvalidIpcRequest(format!(
            "Unsupported AirShare connection type `{other}`"
        ))),
    }
}

pub(crate) fn bearer_hint_to_json(hint: &AirShareBearerHint) -> Value {
    match hint {
        AirShareBearerHint::LanUdp { addr } => json!({
            "kind": "lan_udp",
            "addr": addr,
        }),
        AirShareBearerHint::WifiAwareNan { service_id } => json!({
            "kind": "wifi_aware_nan",
            "serviceIdHex": hex::encode(service_id),
        }),
        AirShareBearerHint::MultipeerAwdl { peer_token } => json!({
            "kind": "multipeer_awdl",
            "peerToken": peer_token,
        }),
        AirShareBearerHint::EphemeralHotspot {
            ssid,
            passphrase,
            gateway_addr,
        } => json!({
            "kind": "ephemeral_hotspot",
            "ssid": ssid,
            "passphrase": passphrase,
            "gatewayAddr": gateway_addr,
        }),
        AirShareBearerHint::BleL2cap { psm, ble_id } => json!({
            "kind": "ble_l2cap",
            "psm": psm,
            "bleId": ble_id,
        }),
        AirShareBearerHint::RelayBridge { spec } => json!({
            "kind": "relay_bridge",
            "spec": spec,
            "addr": spec,
        }),
    }
}

fn parse_bearer_hints_array(val: Option<&Value>) -> Result<Vec<AirShareBearerHint>, UiError> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    arr.iter().map(parse_bearer_hint).collect()
}

fn offer_item_to_json(item: &BaoOfferItem) -> Value {
    json!({
        "cid": hex::encode(item.cid),
        "baoRoot": hex::encode(item.bao_root),
        "mime": item.mime,
        "byteLen": item.byte_len,
        "titleHint": item.title_hint,
    })
}

fn pending_offer_to_json(offer: &AirSharePendingOffer) -> Value {
    json!({
        "transferId": offer.transfer_id.to_hex(),
        "itemCount": offer.item_count,
        "mimeTypes": offer.mime_types,
        "totalBytes": offer.total_bytes,
        "sasCode": offer.sas_code.as_str(),
        "items": offer.items.iter().map(offer_item_to_json).collect::<Vec<_>>(),
        "preferredBearers": offer.preferred_bearers.iter().map(bearer_hint_to_json).collect::<Vec<_>>(),
        "expiresAtUnixS": offer.expires_unix_s,
    })
}

fn receive_window_to_json(adv: &AirShareReceiveAdvertisement, now_s: u64) -> Value {
    let qr_uri = encode_airshare_qr_uri(adv);
    let qr_svg = crate::qr_svg::render_qr_svg_with_ec(qr_uri.as_bytes(), crate::EcLevel::M, 4).ok();
    let (rem_s, expired) =
        VerifiedAirShareTransferAndPhyMealy::inspect_window_expiry(now_s, adv.expires_unix_s);
    json!({
        "active": !expired && rem_s > 0,
        "sessionId": hex::encode(adv.session_id),
        "sasCode": adv.sas_code.as_str(),
        "qrUri": qr_uri,
        "qrSvg": qr_svg,
        "expiresAtUnixS": adv.expires_unix_s,
        "remainingSecs": rem_s,
        "remainingWindowSecs": rem_s,
        "bearerHints": adv.bearer_hints.iter().map(bearer_hint_to_json).collect::<Vec<_>>(),
    })
}

fn transfer_entry_to_json(entry: &AirShareTransferEntry) -> Value {
    json!({
        "transferId": entry.progress.transfer_id.to_hex(),
        "direction": entry.direction.as_str(),
        "phase": entry.phase.as_str(),
        "sasCode": entry.sas_code,
        "receivedChunks": entry.progress.received_chunks,
        "totalChunks": entry.progress.total_chunks,
        "receivedBytes": entry.progress.received_bytes,
        "totalBytes": entry.progress.total_bytes,
        "completed": entry.progress.completed,
        "failed": matches!(entry.phase, AirShareTransferPhase::Failed),
    })
}

fn nearby_receiver_to_json(entry: &NearbyAirShareReceiver) -> Value {
    json!({
        "sessionId": hex::encode(entry.session_id),
        "sasCode": entry.sas_code,
        "qrUri": entry.qr_uri,
        "expiresAtUnixS": entry.expires_unix_s,
    })
}

fn completed_item_to_json(item: &CompletedAirShareItem) -> Value {
    let text_preview = if item.mime.to_ascii_lowercase().starts_with("text/") {
        std::str::from_utf8(item.data.as_slice())
            .ok()
            .map(|s| s.chars().take(2_000).collect::<String>())
    } else {
        None
    };
    json!({
        "transferId": item.transfer_id.to_hex(),
        "cid": hex::encode(item.cid),
        "titleHint": item.title_hint,
        "mime": item.mime,
        "byteLen": item.byte_len,
        "sasCode": item.sas_code,
        "textPreview": text_preview,
    })
}

pub(crate) struct AirSharePruneCleanup {
    pub tags_to_unregister: Vec<[u8; 32]>,
    pub sessions_to_unregister: Vec<[u8; 16]>,
}

pub(crate) fn prune_and_build_airshare_status_json(
    airshare: &mut AirShareRuntimeState,
    now_s: u64,
) -> (Value, AirSharePruneCleanup) {
    let mut tags_to_unregister = Vec::new();
    let mut candidate_sessions = Vec::new();
    airshare.manager.prune_expired(now_s);
    if airshare
        .receive_window
        .active_adv()
        .is_some_and(|w| {
            VerifiedAirShareTransferAndPhyMealy::inspect_window_expiry(now_s, w.expires_unix_s).1
        })
        && let Some(prev_sid) = airshare.receive_window.close()
    {
        tags_to_unregister.push(derive_airshare_rendezvous_tag(&prev_sid));
        candidate_sessions.push(prev_sid);
    }
    airshare
        .nearby_receivers
        .retain(|_, n| now_s < n.expires_unix_s);
    let expired_tids: Vec<TransferId> = airshare
        .transfers
        .iter()
        .filter_map(|(&tid, entry)| {
            (!entry.phase.is_terminal() && now_s >= entry.expires_unix_s).then_some(tid)
        })
        .collect();
    for tid in expired_tids {
        airshare.manager.cancel_outbound_offer(tid);
        airshare.manager.decline_offer(tid);
        let _ = airshare.transfer_engine.clear_transfer_buffers(tid);
        if let Some(route) = airshare.mark_transfer_terminal(tid, AirShareTransferPhase::Cancelled) {
            if route.local_blind_tag != [0u8; 32] {
                tags_to_unregister.push(route.local_blind_tag);
            }
            if !candidate_sessions.contains(&route.session_id) {
                candidate_sessions.push(route.session_id);
            }
        }
    }
    for entry in airshare.transfers.values_mut() {
        if entry
            .route
            .as_ref()
            .is_some_and(|r| now_s >= r.expires_unix_s)
            && let Some(route) = entry.route.take()
        {
            if route.local_blind_tag != [0u8; 32] {
                tags_to_unregister.push(route.local_blind_tag);
            }
            if !candidate_sessions.contains(&route.session_id) {
                candidate_sessions.push(route.session_id);
            }
        }
    }
    let sessions_to_unregister: Vec<[u8; 16]> = candidate_sessions
        .into_iter()
        .filter(|sid| !session_still_referenced_locked(airshare, sid))
        .collect();

    let own_sid = airshare.receive_window.active_adv().map(|w| w.session_id);
    let receive_window = airshare
        .receive_window
        .active_adv()
        .map(|adv| receive_window_to_json(adv, now_s));
    let active = receive_window.is_some();

    let pending_offers: Vec<Value> = airshare
        .transfers
        .values()
        .filter_map(|entry| match &entry.phase {
            AirShareTransferPhase::PendingOffer { offer }
                if entry.direction == TransferDirection::Inbound =>
            {
                Some(pending_offer_to_json(offer))
            }
            _ => None,
        })
        .collect();

    let mut active_transfers: Vec<Value> = airshare
        .transfers
        .values()
        .filter(|entry| {
            matches!(
                entry.phase,
                AirShareTransferPhase::Streaming { .. }
                    | AirShareTransferPhase::Completed
                    | AirShareTransferPhase::Failed
            )
        })
        .map(transfer_entry_to_json)
        .collect();
    active_transfers.sort_by(|a, b| a["transferId"].as_str().cmp(&b["transferId"].as_str()));

    let mut nearby_receivers: Vec<Value> = airshare
        .nearby_receivers
        .values()
        .filter(|n| Some(n.session_id) != own_sid)
        .map(nearby_receiver_to_json)
        .collect();
    nearby_receivers.sort_by(|a, b| a["sessionId"].as_str().cmp(&b["sessionId"].as_str()));

    let completed_items: Vec<Value> = airshare
        .completed_items
        .iter()
        .map(completed_item_to_json)
        .collect();

    (
        json!({
            "active": active,
            "receiveWindow": receive_window,
            "pendingOffers": pending_offers,
            "activeTransfers": active_transfers,
            "nearbyReceivers": nearby_receivers,
            "completedItems": completed_items,
        }),
        AirSharePruneCleanup {
            tags_to_unregister,
            sessions_to_unregister,
        },
    )
}

fn is_usable_socket_addr(sa: &SocketAddr) -> bool {
    !sa.ip().is_unspecified() && sa.port() != 0 && sa.port() != 9
}

fn extract_targets_from_bearers(hints: &[AirShareBearerHint]) -> (Vec<SocketAddr>, Vec<String>) {
    let mut direct_addrs = Vec::new();
    let mut relay_specs = Vec::new();
    for hint in hints {
        match hint {
            AirShareBearerHint::LanUdp { addr } => {
                if let Ok(sa) = addr.parse::<SocketAddr>()
                    && is_usable_socket_addr(&sa)
                    && !direct_addrs.contains(&sa)
                {
                    direct_addrs.push(sa);
                }
            }
            AirShareBearerHint::EphemeralHotspot { gateway_addr, .. } => {
                if let Ok(sa) = gateway_addr.parse::<SocketAddr>()
                    && is_usable_socket_addr(&sa)
                    && !direct_addrs.contains(&sa)
                {
                    direct_addrs.push(sa);
                }
            }
            AirShareBearerHint::BleL2cap { ble_id, .. } if *ble_id != 0 => {
                let sa = ble_virtual_socket_addr(ble_id.to_be_bytes());
                if !direct_addrs.contains(&sa) {
                    direct_addrs.push(sa);
                }
            }
            AirShareBearerHint::RelayBridge { spec } => {
                let clean = spec.trim().to_string();
                if !clean.is_empty() && !relay_specs.contains(&clean) {
                    relay_specs.push(clean);
                }
            }
            _ => {}
        }
    }
    (direct_addrs, relay_specs)
}

async fn collect_filtered_bridge_specs(lm: &LiveMeshEngine) -> Vec<String> {
    lm.ensure_relay_registered_for_pairing().await;
    lm.airshare_bridge_spec_hints()
        .await
        .into_iter()
        .take(2)
        .collect()
}

async fn collect_sender_return_wire(
    lm: &LiveMeshEngine,
    sender_blind_tag: [u8; 32],
    extra_relay_specs: &[String],
) -> AirShareSenderReturnWire {
    let direct_addrs: Vec<String> = lm
        .advertised_udp_candidates()
        .await
        .into_iter()
        .filter(|s| s.parse::<SocketAddr>().is_ok_and(|sa| is_usable_socket_addr(&sa)))
        .take(4)
        .collect();
    let mut relay_specs = collect_filtered_bridge_specs(lm).await;
    for s in extra_relay_specs {
        if !relay_specs.contains(s) && relay_specs.len() < 3 {
            relay_specs.push(s.clone());
        }
    }
    AirShareSenderReturnWire {
        sender_blind_tag: sender_blind_tag.to_vec(),
        direct_addrs,
        relay_specs,
    }
}

async fn resolve_return_wire_to_peer_route(
    lm: &LiveMeshEngine,
    session_id: [u8; 16],
    src_addr: SocketAddr,
    relayed_via: Option<(SocketAddr, [u8; 32])>,
    ret: &AirShareSenderReturnWire,
    expires_unix_s: u64,
) -> AirSharePeerWireRoute {
    let mut direct_addrs = Vec::new();
    if relayed_via.is_none() && is_usable_socket_addr(&src_addr) {
        direct_addrs.push(src_addr);
    }
    for raw in &ret.direct_addrs {
        if let Ok(sa) = raw.parse::<SocketAddr>()
            && is_usable_socket_addr(&sa)
            && !direct_addrs.contains(&sa)
        {
            direct_addrs.push(sa);
        }
    }
    let sender_tag_opt: Option<[u8; 32]> = ret.sender_blind_tag.as_slice().try_into().ok();
    let mut relay_routes: Vec<(SocketAddr, [u8; 32])> = Vec::new();
    if let Some((via_addr, reply_tag)) = relayed_via {
        if let Some(stag) = sender_tag_opt
            && stag != [0u8; 32]
        {
            relay_routes.push((via_addr, stag));
        }
        if !relay_routes.contains(&(via_addr, reply_tag)) {
            relay_routes.push((via_addr, reply_tag));
        }
    }
    if !ret.relay_specs.is_empty()
        && let Some(stag) = sender_tag_opt
        && stag != [0u8; 32]
    {
        for r_addr in lm.register_airshare_relay_specs(&ret.relay_specs).await {
            if !relay_routes.contains(&(r_addr, stag)) && relay_routes.len() < 3 {
                relay_routes.push((r_addr, stag));
            }
        }
    }
    AirSharePeerWireRoute {
        session_id,
        local_blind_tag: [0u8; 32],
        direct_addrs,
        relay_routes,
        direct_verified: false,
        direct_tx_sent: false,
        direct_only_tx_sent: false,
        expires_unix_s,
    }
}

fn prepare_route_for_tx(route: &mut AirSharePeerWireRoute, control_dual_relay: bool) {
    let uses_relay = if route.direct_verified && !control_dual_relay {
        false
    } else {
        !route.relay_routes.is_empty()
    };
    if !route.direct_addrs.is_empty() {
        route.direct_tx_sent = true;
        if !uses_relay {
            route.direct_only_tx_sent = true;
        }
    }
}

fn observe_authenticated_rx_on_route(
    route: &mut AirSharePeerWireRoute,
    src_addr: SocketAddr,
    relayed_via: Option<(SocketAddr, [u8; 32])>,
    peer_confirmed_our_direct_rx: bool,
) {
    let rx_unrelayed_usable = relayed_via.is_none() && is_usable_socket_addr(&src_addr);
    if rx_unrelayed_usable {
        if !route.direct_addrs.contains(&src_addr) {
            route.direct_addrs.insert(0, src_addr);
        }
        if VerifiedAirShareTransferAndPhyMealy::authorize_direct_path_verified(
            route.direct_tx_sent,
            true,
            peer_confirmed_our_direct_rx,
            route.direct_only_tx_sent,
        ) {
            route.direct_verified = true;
        }
    } else if let Some(via) = relayed_via
        && !route.relay_routes.contains(&via)
    {
        route.relay_routes.push(via);
    }
}

async fn send_frame_on_route(
    lm: &LiveMeshEngine,
    route: &AirSharePeerWireRoute,
    frame: &AirShareWireFrame,
    control_dual_relay: bool,
) {
    let Ok(payload) = encode_wire_frame(frame) else {
        return;
    };
    let relays: &[(SocketAddr, [u8; 32])] = if route.direct_verified && !control_dual_relay {
        &[]
    } else if control_dual_relay {
        &route.relay_routes
    } else {
        &route.relay_routes[..route.relay_routes.len().min(1)]
    };
    let _ = lm
        .send_airshare_session_message(route.session_id, &payload, &route.direct_addrs, relays)
        .await;
}

fn session_still_referenced_locked(air: &AirShareRuntimeState, session_id: &[u8; 16]) -> bool {
    air.receive_window
        .active_adv()
        .is_some_and(|w| &w.session_id == session_id)
        || air.transfers.values().any(|t| {
            !t.phase.is_terminal()
                && (&t.session_id == session_id
                    || t.route.as_ref().is_some_and(|r| &r.session_id == session_id))
        })
}

fn spawn_sender_chunk_streamer(
    lm: Arc<LiveMeshEngine>,
    airshare: Arc<AsyncMutex<AirShareRuntimeState>>,
    transfer_id: TransferId,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let engine = {
            let air = airshare.lock().await;
            Arc::clone(&air.transfer_engine)
        };
        let slices = engine.outbound_slices_for_transfer(transfer_id);
        for (idx, slice) in slices.iter().enumerate() {
            let route_opt = {
                let mut air = airshare.lock().await;
                let Some(entry) = air.transfers.get_mut(&transfer_id) else {
                    return;
                };
                if entry.direction != TransferDirection::Outbound
                    || !matches!(entry.phase, AirShareTransferPhase::Streaming { .. })
                {
                    return;
                }
                if let Some(ref mut r) = entry.route {
                    prepare_route_for_tx(r, false);
                    Some(r.clone())
                } else {
                    None
                }
            };
            let Some(route) = route_opt else {
                return;
            };
            send_frame_on_route(
                &lm,
                &route,
                &AirShareWireFrame::BaoChunk {
                    slice: slice.clone(),
                },
                false,
            )
            .await;
            let pace = if route.direct_verified {
                Duration::from_millis(1)
            } else if idx < 10 {
                Duration::from_millis(24)
            } else {
                Duration::from_millis(78)
            };
            tokio::time::sleep(pace).await;
        }

        // Remain available for selective `ChunkRangeFeedback` or tail loss recovery until `TransferDoneAck`,
        // strictly bounded by `VerifiedAirShareTransferAndPhyMealy` (`Φ_tail <= 26` ticks at `450 ms`, `Φ' < Φ`).
        let mut tail_fsm = VerifiedAirShareTransferAndPhyMealy::new();
        let _ = tail_fsm.arm_sender_tail_loop(0);
        while let (Some(permit), should_retx_tail) = tail_fsm.step_sender_tail() {
            tokio::time::sleep(Duration::from_millis(AIRSHARE_TAIL_TICK_INTERVAL_MS)).await;
            let route_opt = {
                let mut air = airshare.lock().await;
                let Some(entry) = air.transfers.get_mut(&transfer_id) else {
                    let _ = tail_fsm.mark_cancelled();
                    return;
                };
                if entry.direction != TransferDirection::Outbound
                    || !matches!(entry.phase, AirShareTransferPhase::Streaming { .. })
                {
                    let _ = tail_fsm.mark_completed();
                    return;
                }
                if should_retx_tail {
                    if let Some(ref mut r) = entry.route {
                        prepare_route_for_tx(r, false);
                        Some(r.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let _ = permit.consume();
            if should_retx_tail
                && let (Some(route), Some(last_slice)) = (route_opt, slices.last())
            {
                send_frame_on_route(
                    &lm,
                    &route,
                    &AirShareWireFrame::BaoChunk {
                        slice: last_slice.clone(),
                    },
                    false,
                )
                .await;
            }
        }
    })
}

fn spawn_receiver_transfer_watchdog(
    lm: Arc<LiveMeshEngine>,
    airshare: Arc<AsyncMutex<AirShareRuntimeState>>,
    transfer_id: TransferId,
    accept_env: AirShareAcceptEnvelope,
    offer_rx_direct: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut wd_fsm = VerifiedAirShareTransferAndPhyMealy::new();
        let _ = wd_fsm.arm_receiver_watchdog(0);
        while let Some(permit) = wd_fsm.step_receiver_watchdog() {
            tokio::time::sleep(Duration::from_millis(AIRSHARE_WATCHDOG_INTERVAL_MS)).await;
            let action = {
                let mut air = airshare.lock().await;
                let engine = Arc::clone(&air.transfer_engine);
                let Some(entry) = air.transfers.get_mut(&transfer_id) else {
                    let _ = wd_fsm.mark_cancelled();
                    return;
                };
                if entry.direction != TransferDirection::Inbound {
                    let _ = wd_fsm.mark_cancelled();
                    return;
                }
                let AirShareTransferPhase::Streaming {
                    ref accepted_items, ..
                } = entry.phase
                else {
                    let _ = wd_fsm.mark_completed();
                    return;
                };
                let Some(ref mut r) = entry.route else {
                    let _ = wd_fsm.mark_cancelled();
                    return;
                };
                if entry.progress.received_chunks == 0 {
                    prepare_route_for_tx(r, true);
                    let route = r.clone();
                    Some((
                        route,
                        AirShareWireFrame::AcceptEnvelope {
                            envelope: accept_env.clone(),
                            peer_rx_direct: offer_rx_direct,
                        },
                    ))
                } else {
                    let mut ranges = Vec::new();
                    for it in accepted_items {
                        let mut req = engine.build_range_request(transfer_id, it.cid);
                        if !req.missing_chunks.is_empty() {
                            req.missing_chunks.truncate(6);
                            ranges.push(req);
                            if ranges.len() >= 4 {
                                break;
                            }
                        }
                    }
                    if ranges.is_empty() {
                        None
                    } else {
                        prepare_route_for_tx(r, true);
                        let route = r.clone();
                        Some((
                            route,
                            AirShareWireFrame::ChunkRangeFeedback {
                                transfer_id,
                                ranges,
                                peer_rx_direct: offer_rx_direct,
                            },
                        ))
                    }
                }
            };
            let _ = permit.consume();
            if let Some((route, frame)) = action {
                send_frame_on_route(&lm, &route, &frame, true).await;
            }
        }
    })
}

async fn process_airshare_inbound_event(
    lm: &Arc<LiveMeshEngine>,
    airshare: &Arc<AsyncMutex<AirShareRuntimeState>>,
    social: &Arc<AsyncMutex<SocialState>>,
    events_tx: &broadcast::Sender<String>,
    ev: AirShareInboundEvent,
) {
    let (now_s, now_ms) = {
        let guard = social.lock().await;
        (spacetime_now_s(&guard), spacetime_now_ms(&guard))
    };
    match ev.kind {
        AirShareInboundKind::LanBeacon => {
            let Ok(raw_uri) = std::str::from_utf8(&ev.payload) else {
                return;
            };
            let Ok(mut adv) = decode_airshare_qr_uri(raw_uri) else {
                return;
            };
            if now_s >= adv.expires_unix_s {
                return;
            }
            if ev.relayed_via.is_none() && is_usable_socket_addr(&ev.src_addr) {
                let src_str = ev.src_addr.to_string();
                let already_has = adv.bearer_hints.iter().any(|h| {
                    matches!(h, AirShareBearerHint::LanUdp { addr } if addr == &src_str)
                });
                if !already_has {
                    adv.bearer_hints
                        .insert(0, AirShareBearerHint::LanUdp { addr: src_str });
                }
            }
            let effective_uri = encode_airshare_qr_uri(&adv);
            let changed = {
                let mut air = airshare.lock().await;
                if air
                    .receive_window
                    .active_adv()
                    .is_some_and(|w| w.session_id == adv.session_id)
                {
                    return;
                }
                let entry = NearbyAirShareReceiver {
                    session_id: adv.session_id,
                    sas_code: adv.sas_code.as_str().to_string(),
                    qr_uri: effective_uri.clone(),
                    expires_unix_s: adv.expires_unix_s,
                };
                let is_new = air
                    .nearby_receivers
                    .get(&adv.session_id)
                    .is_none_or(|prev| prev.qr_uri != entry.qr_uri);
                air.nearby_receivers.insert(adv.session_id, entry);
                is_new
            };
            if changed {
                emit_wrapped(
                    events_tx,
                    "airshare_updated",
                    json!({
                        "nearbyReceiver": {
                            "sessionId": hex::encode(adv.session_id),
                            "sasCode": adv.sas_code.as_str(),
                            "qrUri": effective_uri,
                            "expiresAtUnixS": adv.expires_unix_s,
                        }
                    }),
                );
            }
        }
        AirShareInboundKind::SessionFrame { session_id } => {
            let Some(frame) = decode_wire_frame(&ev.payload) else {
                return;
            };
            match frame {
                AirShareWireFrame::FetchKemKey {
                    req_id,
                    return_route,
                } => {
                    let kem_opt = {
                        let air = airshare.lock().await;
                        air.manager.active_window_kem_ek(&session_id, now_s)
                    };
                    let Some(ephemeral_kem_ek) = kem_opt else {
                        return;
                    };
                    let reply_route = resolve_return_wire_to_peer_route(
                        lm,
                        session_id,
                        ev.src_addr,
                        ev.relayed_via,
                        &return_route,
                        now_s.saturating_add(DEFAULT_AIRSHARE_WINDOW_TTL_SECS),
                    )
                    .await;
                    send_frame_on_route(
                        lm,
                        &reply_route,
                        &AirShareWireFrame::KemKeyResponse {
                            req_id,
                            ephemeral_kem_ek,
                        },
                        true,
                    )
                    .await;
                }
                AirShareWireFrame::KemKeyResponse {
                    req_id,
                    ephemeral_kem_ek,
                } => {
                    let Ok(req_arr) = <[u8; 12]>::try_from(req_id.as_slice()) else {
                        return;
                    };
                    let waiter_opt = {
                        let mut air = airshare.lock().await;
                        air.kem_waiters.remove(&(session_id, req_arr))
                    };
                    if let Some(tx) = waiter_opt {
                        let _ = tx.send(ephemeral_kem_ek);
                    }
                }
                AirShareWireFrame::OfferEnvelope {
                    envelope,
                    return_route,
                } => {
                    if envelope.session_id != session_id {
                        return;
                    }
                    let rx_direct =
                        ev.relayed_via.is_none() && is_usable_socket_addr(&ev.src_addr);
                    let exp_s = now_s.saturating_add(DEFAULT_AIRSHARE_WINDOW_TTL_SECS);
                    let mut reply_route = resolve_return_wire_to_peer_route(
                        lm,
                        session_id,
                        ev.src_addr,
                        ev.relayed_via,
                        &return_route,
                        exp_s,
                    )
                    .await;
                    prepare_route_for_tx(&mut reply_route, true);
                    let outcome = {
                        let mut air = airshare.lock().await;
                        if let Some(existing) = air.transfers.get_mut(&envelope.transfer_id) {
                            if existing.direction == TransferDirection::Inbound
                                && existing.session_id == session_id
                                && !existing.phase.is_terminal()
                            {
                                existing.route = Some(reply_route.clone());
                                Ok(None)
                            } else {
                                Err(())
                            }
                        } else {
                            let matches_active =
                                air.receive_window.active_adv().is_some_and(|w| {
                                    w.session_id == envelope.session_id && now_s < w.expires_unix_s
                                });
                            if !matches_active {
                                Err(())
                            } else {
                                match air.manager.receive_offer(&envelope, now_s) {
                                    Ok(pending) => {
                                        let entry = AirShareTransferEntry {
                                            session_id,
                                            direction: TransferDirection::Inbound,
                                            phase: AirShareTransferPhase::PendingOffer {
                                                offer: Box::new(pending.clone()),
                                            },
                                            sas_code: pending.sas_code.as_str().to_string(),
                                            progress: BaoTransferProgress {
                                                transfer_id: pending.transfer_id,
                                                received_chunks: 0,
                                                total_chunks: 0,
                                                received_bytes: 0,
                                                total_bytes: pending.total_bytes,
                                                completed: false,
                                            },
                                            route: Some(reply_route.clone()),
                                            expires_unix_s: pending.expires_unix_s,
                                        };
                                        air.transfers.insert(pending.transfer_id, entry);
                                        Ok(Some(pending))
                                    }
                                    Err(_) => Err(()),
                                }
                            }
                        }
                    };
                    match outcome {
                        Ok(Some(pending)) => {
                            send_frame_on_route(
                                lm,
                                &reply_route,
                                &AirShareWireFrame::OfferReceivedAck {
                                    transfer_id: pending.transfer_id,
                                    peer_rx_direct: rx_direct,
                                },
                                true,
                            )
                            .await;
                            let notif_opt = {
                                let mut guard = social.lock().await;
                                let g = &mut *guard;
                                evaluate_airshare_offer_notification(
                                    &mut g.notif_zset,
                                    &mut g.notified_dedupe_ring,
                                    &pending.transfer_id.to_hex(),
                                    pending.sas_code.as_str(),
                                    pending.item_count,
                                    now_ms,
                                )
                            };
                            if let Some(notif) = notif_opt {
                                emit_wrapped(events_tx, "notification_dispatch", notif);
                            }
                            let offer_dto = pending_offer_to_json(&pending);
                            emit_wrapped(events_tx, "airshare_updated", json!({ "offer": offer_dto }));
                        }
                        Ok(None) => {
                            send_frame_on_route(
                                lm,
                                &reply_route,
                                &AirShareWireFrame::OfferReceivedAck {
                                    transfer_id: envelope.transfer_id,
                                    peer_rx_direct: rx_direct,
                                },
                                true,
                            )
                            .await;
                        }
                        Err(()) => {}
                    }
                }
                AirShareWireFrame::OfferReceivedAck {
                    transfer_id,
                    peer_rx_direct,
                } => {
                    let waiter_opt = {
                        let mut air = airshare.lock().await;
                        let Some(entry) = air.transfers.get_mut(&transfer_id) else {
                            return;
                        };
                        if entry.direction != TransferDirection::Outbound
                            || entry.session_id != session_id
                        {
                            return;
                        }
                        if let Some(ref mut route) = entry.route {
                            observe_authenticated_rx_on_route(
                                route,
                                ev.src_addr,
                                ev.relayed_via,
                                peer_rx_direct,
                            );
                        }
                        match entry.phase {
                            AirShareTransferPhase::Streaming {
                                ref mut offer_ack_waiter,
                                ..
                            } => offer_ack_waiter.take(),
                            _ => None,
                        }
                    };
                    if let Some(tx) = waiter_opt {
                        let _ = tx.send(());
                    }
                }
                AirShareWireFrame::AcceptEnvelope {
                    envelope,
                    peer_rx_direct,
                } => {
                    if envelope.session_id != session_id {
                        return;
                    }
                    let transfer_id = envelope.transfer_id;
                    let mut air = airshare.lock().await;
                    let is_valid_outbound = air.transfers.get(&transfer_id).is_some_and(|e| {
                        e.direction == TransferDirection::Outbound
                            && e.session_id == session_id
                            && !e.phase.is_terminal()
                    });
                    if !is_valid_outbound {
                        return;
                    }
                    if let Some(entry) = air.transfers.get_mut(&transfer_id)
                        && let Some(ref mut route) = entry.route
                    {
                        observe_authenticated_rx_on_route(
                            route,
                            ev.src_addr,
                            ev.relayed_via,
                            peer_rx_direct,
                        );
                    }
                    let should_spawn = match air.manager.open_accept_envelope(&envelope) {
                        Ok(accepted) => {
                            if let Some(ref hint) = accepted.upgraded_bearer {
                                let (upg_direct, _) =
                                    extract_targets_from_bearers(std::slice::from_ref(hint));
                                if let Some(entry) = air.transfers.get_mut(&transfer_id)
                                    && let Some(ref mut route) = entry.route
                                {
                                    for sa in upg_direct.into_iter().rev() {
                                        route.direct_addrs.retain(|a| *a != sa);
                                        route.direct_addrs.insert(0, sa);
                                    }
                                }
                            }
                            true
                        }
                        Err(_) => air.transfers.get(&transfer_id).is_some_and(|t| {
                            t.direction == TransferDirection::Outbound
                                && matches!(
                                    t.phase,
                                    AirShareTransferPhase::Streaming {
                                        ref task,
                                        ..
                                    } if !task.as_ref().is_some_and(|h| !h.is_finished())
                                )
                        }),
                    };
                    if should_spawn
                        && let Some(entry) = air.transfers.get_mut(&transfer_id)
                        && let AirShareTransferPhase::Streaming { ref mut task, .. } = entry.phase
                    {
                        if let Some(prev) = task.take() {
                            prev.abort();
                        }
                        *task = Some(spawn_sender_chunk_streamer(
                            Arc::clone(lm),
                            Arc::clone(airshare),
                            transfer_id,
                        ));
                    }
                }
                AirShareWireFrame::OfferDeclined { transfer_id } => {
                    let auth_result = {
                        let mut air = airshare.lock().await;
                        let allowed = air.transfers.get(&transfer_id).is_some_and(|entry| {
                            VerifiedAirShareTransferAndPhyMealy::authorize_outbound_wire_teardown(
                                entry.direction == TransferDirection::Outbound,
                                entry.phase.is_terminal(),
                                entry.session_id == session_id,
                            )
                        });
                        if !allowed {
                            None
                        } else {
                            let _ = air.manager.cancel_outbound_offer(transfer_id);
                            let _ = air.transfer_engine.clear_transfer_buffers(transfer_id);
                            let route = air.mark_transfer_terminal(
                                transfer_id,
                                AirShareTransferPhase::Declined,
                            );
                            let unreg = !session_still_referenced_locked(&air, &session_id);
                            Some((route, unreg))
                        }
                    };
                    let Some((removed_route, unregister_session)) = auth_result else {
                        return;
                    };
                    if let Some(route) = removed_route
                        && route.local_blind_tag != [0u8; 32]
                    {
                        lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                            .await;
                    }
                    if unregister_session {
                        lm.unregister_airshare_wire_session(&session_id);
                    }
                    emit_wrapped(
                        events_tx,
                        "airshare_updated",
                        json!({
                            "transferId": transfer_id.to_hex(),
                            "declined": true,
                        }),
                    );
                }
                AirShareWireFrame::BaoChunk { slice } => {
                    let transfer_id = slice.transfer_id;
                    let chunk_rx_direct =
                        ev.relayed_via.is_none() && is_usable_socket_addr(&ev.src_addr);
                    enum ChunkOutcome {
                        Ignore,
                        AlreadyDone(Option<AirSharePeerWireRoute>),
                        Progress(BaoTransferProgress),
                        Completed(BaoTransferProgress, Option<AirSharePeerWireRoute>),
                        Failed(Option<AirSharePeerWireRoute>, bool),
                    }
                    let outcome = {
                        let mut air = airshare.lock().await;
                        let engine = Arc::clone(&air.transfer_engine);
                        let valid_session_inbound =
                            air.transfers.get(&transfer_id).is_some_and(|t| {
                                t.direction == TransferDirection::Inbound
                                    && t.session_id == session_id
                            });
                        if !valid_session_inbound {
                            ChunkOutcome::Ignore
                        } else {
                            if let Some(entry) = air.transfers.get_mut(&transfer_id)
                                && let Some(ref mut route) = entry.route
                            {
                                observe_authenticated_rx_on_route(
                                    route,
                                    ev.src_addr,
                                    ev.relayed_via,
                                    false,
                                );
                            }
                            let is_done = air.transfers.get(&transfer_id).is_some_and(|t| {
                                matches!(t.phase, AirShareTransferPhase::Completed)
                            });
                            let is_streaming = air.transfers.get(&transfer_id).is_some_and(|t| {
                                matches!(t.phase, AirShareTransferPhase::Streaming { .. })
                            });
                            if is_done {
                                let route_opt = air
                                    .transfers
                                    .get_mut(&transfer_id)
                                    .and_then(|t| t.route.as_mut())
                                    .map(|r| {
                                        prepare_route_for_tx(r, true);
                                        r.clone()
                                    });
                                ChunkOutcome::AlreadyDone(route_opt)
                            } else if !is_streaming
                                || engine.ingest_verified_chunk(&slice).is_err()
                            {
                                ChunkOutcome::Ignore
                            } else {
                                let items = air
                                    .transfers
                                    .get(&transfer_id)
                                    .and_then(|t| match &t.phase {
                                        AirShareTransferPhase::Streaming {
                                            accepted_items, ..
                                        } => Some(accepted_items.clone()),
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                let missing_sum: u32 = items
                                    .iter()
                                    .map(|it| {
                                        engine
                                            .missing_chunk_indices(transfer_id, it.cid)
                                            .len() as u32
                                    })
                                    .sum();
                                if missing_sum == 0 && !items.is_empty() {
                                    let sas_code = air
                                        .transfers
                                        .get(&transfer_id)
                                        .map(|t| t.sas_code.clone())
                                        .unwrap_or_default();
                                    let mut finalized_all = Vec::with_capacity(items.len());
                                    let mut ok_all = true;
                                    for it in &items {
                                        match engine.finalize_verified_item(transfer_id, it.cid) {
                                            Ok(plain) => finalized_all.push((it.clone(), plain)),
                                            Err(_) => {
                                                ok_all = false;
                                                break;
                                            }
                                        }
                                    }
                                    if ok_all {
                                        for (it, plain) in finalized_all {
                                            let byte_len = plain.len() as u64;
                                            if air.completed_items.len()
                                                >= MAX_COMPLETED_AIRSHARE_ITEMS
                                            {
                                                air.completed_items.pop_front();
                                            }
                                            air.completed_items.push_back(CompletedAirShareItem {
                                                transfer_id,
                                                cid: it.cid,
                                                title_hint: it.title_hint,
                                                mime: it.mime,
                                                byte_len,
                                                sas_code: sas_code.clone(),
                                                data: Zeroizing::new(plain),
                                            });
                                        }
                                        let _ = engine.clear_transfer_buffers(transfer_id);
                                        let (prog, route_opt) = if let Some(entry) =
                                            air.transfers.get_mut(&transfer_id)
                                        {
                                            entry.progress.received_chunks =
                                                entry.progress.total_chunks;
                                            entry.progress.received_bytes =
                                                entry.progress.total_bytes;
                                            entry.progress.completed = true;
                                            let r = entry.route.as_mut().map(|rt| {
                                                prepare_route_for_tx(rt, true);
                                                rt.clone()
                                            });
                                            (entry.progress, r)
                                        } else {
                                            (
                                                BaoTransferProgress {
                                                    transfer_id,
                                                    received_chunks: 1,
                                                    total_chunks: 1,
                                                    received_bytes: 0,
                                                    total_bytes: 0,
                                                    completed: true,
                                                },
                                                None,
                                            )
                                        };
                                        let _ = air.mark_transfer_terminal(
                                            transfer_id,
                                            AirShareTransferPhase::Completed,
                                        );
                                        ChunkOutcome::Completed(prog, route_opt)
                                    } else {
                                        let _ = engine.clear_transfer_buffers(transfer_id);
                                        let removed_route = air.mark_transfer_terminal(
                                            transfer_id,
                                            AirShareTransferPhase::Failed,
                                        );
                                        let unreg =
                                            !session_still_referenced_locked(&air, &session_id);
                                        ChunkOutcome::Failed(removed_route, unreg)
                                    }
                                } else if let Some(entry) = air.transfers.get_mut(&transfer_id) {
                                    let total_c = entry.progress.total_chunks;
                                    let recv_c = total_c.saturating_sub(missing_sum);
                                    let recv_b = if total_c == 0 {
                                        0
                                    } else {
                                        ((u128::from(entry.progress.total_bytes)
                                            * u128::from(recv_c))
                                            / u128::from(total_c))
                                            as u64
                                    };
                                    entry.progress.received_chunks = recv_c;
                                    entry.progress.received_bytes = recv_b;
                                    ChunkOutcome::Progress(entry.progress)
                                } else {
                                    ChunkOutcome::Ignore
                                }
                            }
                        }
                    };

                    match outcome {
                        ChunkOutcome::Ignore => {}
                        ChunkOutcome::AlreadyDone(Some(route)) => {
                            send_frame_on_route(
                                lm,
                                &route,
                                &AirShareWireFrame::TransferDoneAck {
                                    transfer_id,
                                    peer_rx_direct: chunk_rx_direct,
                                },
                                true,
                            )
                            .await;
                        }
                        ChunkOutcome::AlreadyDone(None) => {}
                        ChunkOutcome::Progress(prog) => {
                            emit_wrapped(
                                events_tx,
                                "airshare_updated",
                                json!({
                                    "transferId": transfer_id.to_hex(),
                                    "receivedChunks": prog.received_chunks,
                                    "totalChunks": prog.total_chunks,
                                    "receivedBytes": prog.received_bytes,
                                    "totalBytes": prog.total_bytes,
                                    "completed": false,
                                }),
                            );
                        }
                        ChunkOutcome::Completed(prog, route_opt) => {
                            if let Some(route) = route_opt {
                                send_frame_on_route(
                                    lm,
                                    &route,
                                    &AirShareWireFrame::TransferDoneAck {
                                        transfer_id,
                                        peer_rx_direct: chunk_rx_direct,
                                    },
                                    true,
                                )
                                .await;
                            }
                            emit_wrapped(
                                events_tx,
                                "airshare_updated",
                                json!({
                                    "transferId": transfer_id.to_hex(),
                                    "receivedChunks": prog.received_chunks,
                                    "totalChunks": prog.total_chunks,
                                    "receivedBytes": prog.received_bytes,
                                    "totalBytes": prog.total_bytes,
                                    "completed": true,
                                }),
                            );
                        }
                        ChunkOutcome::Failed(removed_route, unreg_sess) => {
                            if let Some(route) = removed_route
                                && route.local_blind_tag != [0u8; 32]
                            {
                                lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                                    .await;
                            }
                            if unreg_sess {
                                lm.unregister_airshare_wire_session(&session_id);
                            }
                            emit_wrapped(
                                events_tx,
                                "airshare_updated",
                                json!({
                                    "transferId": transfer_id.to_hex(),
                                    "failed": true,
                                    "completed": false,
                                }),
                            );
                        }
                    }
                }
                AirShareWireFrame::ChunkRangeFeedback {
                    transfer_id,
                    ranges,
                    peer_rx_direct,
                } => {
                    let (route_opt, slices_to_send) = {
                        let mut air = airshare.lock().await;
                        let engine = Arc::clone(&air.transfer_engine);
                        let active_outbound = air.transfers.get(&transfer_id).is_some_and(|t| {
                            t.direction == TransferDirection::Outbound
                                && t.session_id == session_id
                                && matches!(t.phase, AirShareTransferPhase::Streaming { .. })
                        });
                        if !active_outbound {
                            (None, Vec::new())
                        } else {
                            let route_c = if let Some(entry) = air.transfers.get_mut(&transfer_id)
                                && let Some(ref mut route) = entry.route
                            {
                                observe_authenticated_rx_on_route(
                                    route,
                                    ev.src_addr,
                                    ev.relayed_via,
                                    peer_rx_direct,
                                );
                                prepare_route_for_tx(route, false);
                                Some(route.clone())
                            } else {
                                None
                            };
                            let mut out = Vec::new();
                            for req in ranges.iter().take(4) {
                                for &idx in req.missing_chunks.iter().take(6) {
                                    if let Some(s) =
                                        engine.outbound_slice(transfer_id, req.cid, idx)
                                    {
                                        out.push(s);
                                        if out.len() >= 8 {
                                            break;
                                        }
                                    }
                                }
                                if out.len() >= 8 {
                                    break;
                                }
                            }
                            (route_c, out)
                        }
                    };
                    if let Some(route) = route_opt
                        && !slices_to_send.is_empty()
                    {
                        let lm_send = Arc::clone(lm);
                        tokio::spawn(async move {
                            for slice in slices_to_send {
                                send_frame_on_route(
                                    &lm_send,
                                    &route,
                                    &AirShareWireFrame::BaoChunk { slice },
                                    false,
                                )
                                .await;
                                let pace = if route.direct_verified {
                                    Duration::from_millis(1)
                                } else {
                                    Duration::from_millis(35)
                                };
                                tokio::time::sleep(pace).await;
                            }
                        });
                    }
                }
                AirShareWireFrame::TransferDoneAck {
                    transfer_id,
                    peer_rx_direct: _,
                } => {
                    let auth_result = {
                        let mut air = airshare.lock().await;
                        let allowed = air.transfers.get(&transfer_id).is_some_and(|entry| {
                            VerifiedAirShareTransferAndPhyMealy::authorize_outbound_wire_teardown(
                                entry.direction == TransferDirection::Outbound,
                                entry.phase.is_terminal(),
                                entry.session_id == session_id,
                            )
                        });
                        if !allowed {
                            None
                        } else {
                            let _ = air.transfer_engine.clear_transfer_buffers(transfer_id);
                            let prog = air.transfers.get_mut(&transfer_id).map(|entry| {
                                entry.progress.received_chunks = entry.progress.total_chunks;
                                entry.progress.received_bytes = entry.progress.total_bytes;
                                entry.progress.completed = true;
                                entry.progress
                            });
                            let route = air.mark_transfer_terminal(
                                transfer_id,
                                AirShareTransferPhase::Completed,
                            );
                            let unreg = !session_still_referenced_locked(&air, &session_id);
                            Some((prog, route, unreg))
                        }
                    };
                    let Some((prog_opt, removed_route, unregister_session)) = auth_result else {
                        return;
                    };
                    if let Some(route) = removed_route
                        && route.local_blind_tag != [0u8; 32]
                    {
                        lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                            .await;
                    }
                    if unregister_session {
                        lm.unregister_airshare_wire_session(&session_id);
                    }
                    if let Some(prog) = prog_opt {
                        emit_wrapped(
                            events_tx,
                            "airshare_updated",
                            json!({
                                "transferId": transfer_id.to_hex(),
                                "receivedChunks": prog.received_chunks,
                                "totalChunks": prog.total_chunks,
                                "receivedBytes": prog.received_bytes,
                                "totalBytes": prog.total_bytes,
                                "completed": true,
                            }),
                        );
                    }
                }
            }
        }
    }
}

impl SovereignUiRuntime {
    async fn ensure_airshare_wire_listener(&self) {
        let Some(lm) = self.backend.live_mesh_opt() else {
            return;
        };
        let rx_opt = {
            let mut air = self.airshare.lock().await;
            if air
                .rx_listener_task
                .as_ref()
                .is_some_and(|h| !h.is_finished())
            {
                return;
            }
            Some(
                air.pre_wire_rx
                    .take()
                    .unwrap_or_else(|| lm.subscribe_airshare_wire()),
            )
        };
        let Some(mut rx) = rx_opt else {
            return;
        };
        while let Ok(ev) = rx.try_recv() {
            process_airshare_inbound_event(lm, &self.airshare, &self.social, &self.events_tx, ev)
                .await;
        }
        let lm_c = Arc::clone(lm);
        let air_c = Arc::clone(&self.airshare);
        let soc_c = Arc::clone(&self.social);
        let tx_c = self.events_tx.clone();
        let handle = tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                process_airshare_inbound_event(&lm_c, &air_c, &soc_c, &tx_c, ev).await;
            }
        });
        let mut air = self.airshare.lock().await;
        if let Some(old) = air.rx_listener_task.replace(handle) {
            old.abort();
        }
    }

    pub(super) async fn cmd_airshare_receive_start(&self, payload: Value) -> Result<Value, UiError> {
        self.ensure_airshare_wire_listener().await;
        let ttl_secs = payload
            .get("ttlSecs")
            .and_then(Value::as_u64)
            .filter(|&v| v > 0 && v <= 3_600)
            .unwrap_or(DEFAULT_AIRSHARE_WINDOW_TTL_SECS);
        let mut bearer_hints = parse_bearer_hints_array(payload.get("bearerHints"))?;
        let lm_opt = self.backend.live_mesh_opt();
        if let Some(lm) = lm_opt {
            for addr in lm.advertised_udp_candidates().await.into_iter().take(3) {
                if addr
                    .parse::<SocketAddr>()
                    .is_ok_and(|sa| is_usable_socket_addr(&sa))
                    && !bearer_hints
                        .iter()
                        .any(|h| matches!(h, AirShareBearerHint::LanUdp { addr: a } if a == &addr))
                {
                    bearer_hints.push(AirShareBearerHint::LanUdp { addr });
                }
            }
            for spec in collect_filtered_bridge_specs(lm).await {
                if !bearer_hints.iter().any(
                    |h| matches!(h, AirShareBearerHint::RelayBridge { spec: s } if s == &spec),
                ) {
                    bearer_hints.push(AirShareBearerHint::RelayBridge { spec });
                }
            }
        }
        let now_s = {
            let guard = self.social.lock().await;
            spacetime_now_s(&guard)
        };

        let (prev_sid_opt, unreg_prev_sess, adv) = {
            let mut air = self.airshare.lock().await;
            let prev_sid = air.receive_window.close();
            let unaccepted_tids: Vec<TransferId> = air
                .transfers
                .iter()
                .filter_map(|(&tid, e)| {
                    (e.direction == TransferDirection::Inbound
                        && matches!(e.phase, AirShareTransferPhase::PendingOffer { .. }))
                    .then_some(tid)
                })
                .collect();
            for tid in unaccepted_tids {
                air.manager.decline_offer(tid);
                let _ = air.mark_transfer_terminal(tid, AirShareTransferPhase::Cancelled);
            }
            let has_active_outbound = air.transfers.values().any(|t| {
                t.direction == TransferDirection::Outbound && !t.phase.is_terminal()
            });
            if !has_active_outbound {
                air.manager = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(ttl_secs));
            }
            let mut adv = air
                .manager
                .open_receive_window_with_bearers(now_s, bearer_hints);
            adv.expires_unix_s = now_s.saturating_add(ttl_secs);
            air.receive_window = ReceiverWindowState::Open {
                adv: adv.clone(),
                beacon_task: None,
            };
            let unreg_prev = prev_sid
                .as_ref()
                .is_some_and(|sid| !session_still_referenced_locked(&air, sid));
            (prev_sid, unreg_prev, adv)
        };
        let qr_uri = encode_airshare_qr_uri(&adv);

        if let Some(lm) = lm_opt {
            if let Some(prev_sid) = prev_sid_opt {
                lm.unregister_extra_rendezvous_tag(&derive_airshare_rendezvous_tag(&prev_sid))
                    .await;
                if unreg_prev_sess {
                    lm.unregister_airshare_wire_session(&prev_sid);
                }
            }
            let session_id = adv.session_id;
            let expires_unix_s = adv.expires_unix_s;
            let blind_tag = derive_airshare_rendezvous_tag(&session_id);
            lm.register_airshare_wire_session(session_id);
            let (_, adv_relay_specs) = extract_targets_from_bearers(&adv.bearer_hints);
            let extra_relays = lm.register_airshare_relay_specs(&adv_relay_specs).await;
            lm.register_airshare_rendezvous_on_relays(blind_tag, &extra_relays)
                .await;
            let _ = lm.broadcast_airshare_lan_beacon(qr_uri.as_bytes()).await;

            let lm_c = Arc::clone(lm);
            let air_c = Arc::clone(&self.airshare);
            let soc_c = Arc::clone(&self.social);
            let ev_tx_c = self.events_tx.clone();
            let beacon_bytes = qr_uri.clone().into_bytes();
            let beacon_handle = tokio::spawn(async move {
                let mut beacon_fsm = VerifiedAirShareTransferAndPhyMealy::new();
                if !beacon_fsm.open_receive_window(now_s, expires_unix_s) {
                    return;
                }
                if !extra_relays.is_empty() {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    lm_c.register_airshare_rendezvous_on_relays(blind_tag, &extra_relays)
                        .await;
                }
                loop {
                    tokio::time::sleep(AIRSHARE_LAN_BEACON_INTERVAL).await;
                    let cur_now_s = {
                        let g = soc_c.lock().await;
                        spacetime_now_s(&g)
                    };
                    let (permit_opt, step_outcome) = beacon_fsm.step_lan_beacon(cur_now_s);
                    let (still_open, auto_closed) = {
                        let mut air = air_c.lock().await;
                        if step_outcome.should_auto_close || permit_opt.is_none() {
                            let mut closed_now = false;
                            if air
                                .receive_window
                                .active_adv()
                                .is_some_and(|w| w.session_id == session_id)
                            {
                                air.receive_window = ReceiverWindowState::Closed;
                                closed_now = true;
                            }
                            air.manager.prune_expired(cur_now_s);
                            (false, closed_now)
                        } else {
                            (
                                air.receive_window
                                    .active_adv()
                                    .is_some_and(|w| w.session_id == session_id),
                                false,
                            )
                        }
                    };
                    if !still_open {
                        let _ = beacon_fsm.mark_cancelled();
                        lm_c.unregister_extra_rendezvous_tag(&blind_tag).await;
                        let unreg_sess = {
                            let air = air_c.lock().await;
                            !session_still_referenced_locked(&air, &session_id)
                        };
                        if unreg_sess {
                            lm_c.unregister_airshare_wire_session(&session_id);
                        }
                        if auto_closed {
                            emit_wrapped(
                                &ev_tx_c,
                                "airshare_updated",
                                json!({ "active": false, "remainingSecs": 0 }),
                            );
                        }
                        break;
                    }
                    let Some(permit) = permit_opt else {
                        break;
                    };
                    let _ = (permit.tx_kind(), permit.remaining_budget(), permit.consume());
                    let _ = lm_c.broadcast_airshare_lan_beacon(&beacon_bytes).await;
                    if step_outcome.refresh_relay_rendezvous {
                        lm_c.register_airshare_rendezvous_on_relays(blind_tag, &extra_relays)
                            .await;
                    }
                }
            });
            let mut air = self.airshare.lock().await;
            if let ReceiverWindowState::Open {
                ref adv,
                ref mut beacon_task,
            } = air.receive_window
                && adv.session_id == session_id
            {
                if let Some(prev) = beacon_task.replace(beacon_handle) {
                    prev.abort();
                }
            } else {
                beacon_handle.abort();
            }
        }

        let qr_svg =
            crate::qr_svg::render_qr_svg_with_ec(qr_uri.as_bytes(), crate::EcLevel::M, 4).ok();
        let (rem_s, expired) =
            VerifiedAirShareTransferAndPhyMealy::inspect_window_expiry(now_s, adv.expires_unix_s);
        let resp = json!({
            "ok": true,
            "active": !expired && rem_s > 0,
            "sessionId": hex::encode(adv.session_id),
            "sasCode": adv.sas_code.as_str(),
            "qrUri": qr_uri,
            "qrSvg": qr_svg,
            "expiresAtUnixS": adv.expires_unix_s,
            "remainingSecs": rem_s,
            "remainingWindowSecs": rem_s,
            "bearerHints": adv.bearer_hints.iter().map(bearer_hint_to_json).collect::<Vec<_>>(),
        });
        emit_wrapped(&self.events_tx, "airshare_updated", resp.clone());
        Ok(resp)
    }

    pub(super) async fn cmd_airshare_receive_stop(&self, _payload: Value) -> Result<Value, UiError> {
        let (prev_sid_opt, unreg_sess) = {
            let mut air = self.airshare.lock().await;
            let prev_sid = air.receive_window.close();
            let unaccepted_tids: Vec<TransferId> = air
                .transfers
                .iter()
                .filter_map(|(&tid, e)| {
                    (e.direction == TransferDirection::Inbound
                        && matches!(e.phase, AirShareTransferPhase::PendingOffer { .. }))
                    .then_some(tid)
                })
                .collect();
            for tid in unaccepted_tids {
                air.manager.decline_offer(tid);
                let _ = air.mark_transfer_terminal(tid, AirShareTransferPhase::Cancelled);
            }
            let unreg = prev_sid
                .as_ref()
                .is_some_and(|sid| !session_still_referenced_locked(&air, sid));
            (prev_sid, unreg)
        };
        if let (Some(lm), Some(sid)) = (self.backend.live_mesh_opt(), prev_sid_opt) {
            lm.unregister_extra_rendezvous_tag(&derive_airshare_rendezvous_tag(&sid))
                .await;
            if unreg_sess {
                lm.unregister_airshare_wire_session(&sid);
            }
        }
        let resp = json!({
            "ok": true,
            "active": false,
        });
        emit_wrapped(&self.events_tx, "airshare_updated", resp.clone());
        Ok(resp)
    }

    pub(super) async fn cmd_airshare_offer_create(&self, payload: Value) -> Result<Value, UiError> {
        self.ensure_airshare_wire_listener().await;
        let qr_uri = payload
            .get("receiverQrUri")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `receiverQrUri`".into()))?;
        let mut receiver_adv = decode_airshare_qr_uri(qr_uri)?;
        let bearer_hints = parse_bearer_hints_array(payload.get("bearerHints"))?;
        let raw_items = payload
            .get("items")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing non-empty `items`".into()))?;
        let now_s = {
            let guard = self.social.lock().await;
            spacetime_now_s(&guard)
        };

        let transfer_id = TransferId::generate()?;
        let transfer_engine = {
            let air = self.airshare.lock().await;
            Arc::clone(&air.transfer_engine)
        };

        let mut offer_items: Vec<BaoOfferItem> = Vec::with_capacity(raw_items.len());
        let mut total_chunks = 0u32;
        let mut total_bytes = 0u64;
        for raw_item in raw_items {
            let title_hint = raw_item
                .get("titleHint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let explicit_mime = raw_item
                .get("mime")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let explicit_cid = raw_item
                .get("cid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(parse_bao_root_hex)
                .transpose()?;
            let (mime, bytes, cid) = if let Some(b64) = raw_item
                .get("dataBase64")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let data = decode_base64_flex(b64)?;
                let mime = explicit_mime.unwrap_or_else(|| "application/octet-stream".to_string());
                let cid = explicit_cid.unwrap_or_else(|| Cid::from_mime_and_bytes(&mime, &data).0);
                (mime, data, cid)
            } else if let Some(cid) = explicit_cid {
                let (cas_mime, cas_bytes, _bao) = self
                    .backend
                    .get_cas_blob(CasCid::from_raw_bytes(cid))?
                    .ok_or_else(|| UiError::BlobNotFound(hex::encode(cid)))?;
                let mime = explicit_mime.unwrap_or_else(|| cas_mime.as_str().to_string());
                (mime, cas_bytes.to_vec(), cid)
            } else {
                let _ = transfer_engine.clear_transfer_buffers(transfer_id);
                return Err(UiError::InvalidIpcRequest(
                    "Each AirShare item must include `dataBase64` or an existing `cid`".into(),
                ));
            };

            let k_media = random_bytes::<32>()?;
            let (item, slices) = transfer_engine.slice_blob_to_chunks_with_meta(
                transfer_id,
                cid,
                &bytes,
                k_media,
                mime,
                title_hint,
            )?;
            total_chunks = total_chunks.saturating_add(slices.len() as u32);
            total_bytes = total_bytes.saturating_add(item.byte_len);
            offer_items.push(item);
        }

        let lm_opt = self.backend.live_mesh_opt();
        let mut live_route_opt: Option<(AirSharePeerWireRoute, AirShareSenderReturnWire)> = None;
        if let Some(lm) = lm_opt {
            let (target_direct, target_relay_specs) =
                extract_targets_from_bearers(&receiver_adv.bearer_hints);
            let mut all_relay_specs = target_relay_specs.clone();
            for own_spec in collect_filtered_bridge_specs(lm).await {
                if !all_relay_specs.contains(&own_spec) {
                    all_relay_specs.push(own_spec);
                }
            }
            let resolved_relays = lm.register_airshare_relay_specs(&all_relay_specs).await;
            let receiver_blind_tag = derive_airshare_rendezvous_tag(&receiver_adv.session_id);
            let relay_routes: Vec<(SocketAddr, [u8; 32])> = resolved_relays
                .iter()
                .copied()
                .map(|r| (r, receiver_blind_tag))
                .collect();

            if !target_direct.is_empty() || !relay_routes.is_empty() {
                let sender_nonce = random_bytes::<16>()?;
                let sender_blind_tag = derive_airshare_sender_return_tag(&sender_nonce);
                lm.register_airshare_wire_session(receiver_adv.session_id);
                lm.register_airshare_rendezvous_on_relays(sender_blind_tag, &resolved_relays)
                    .await;
                let return_wire =
                    collect_sender_return_wire(lm, sender_blind_tag, &all_relay_specs).await;
                let route = AirSharePeerWireRoute {
                    session_id: receiver_adv.session_id,
                    local_blind_tag: sender_blind_tag,
                    direct_addrs: target_direct,
                    relay_routes,
                    direct_verified: false,
                    direct_tx_sent: false,
                    direct_only_tx_sent: false,
                    expires_unix_s: receiver_adv.expires_unix_s,
                };
                live_route_opt = Some((route, return_wire));
            }
        }

        if receiver_adv.ephemeral_kem_ek.is_empty() {
            let (Some(lm), Some((route, return_wire))) = (&mut lm_opt.clone(), &mut live_route_opt)
            else {
                let _ = transfer_engine.clear_transfer_buffers(transfer_id);
                return Err(UiError::InvalidIpcRequest(
                    "AirShare receiver is unreachable".into(),
                ));
            };
            let req_id = random_bytes::<12>()?;
            let (kem_tx, mut kem_rx) = oneshot::channel::<Vec<u8>>();
            {
                let mut air = self.airshare.lock().await;
                air.kem_waiters
                    .insert((receiver_adv.session_id, req_id), kem_tx);
            }
            let fetch_frame = AirShareWireFrame::FetchKemKey {
                req_id: req_id.to_vec(),
                return_route: return_wire.clone(),
            };
            let mut kem_ctrl_fsm = VerifiedAirShareTransferAndPhyMealy::new();
            let _ = kem_ctrl_fsm.arm_ctrl_retry_loop(receiver_adv.expires_unix_s);
            let deadline = Instant::now() + AIRSHARE_CTRL_TIMEOUT;
            let fetched_res: Result<Vec<u8>, UiError> = loop {
                let Some(permit) = kem_ctrl_fsm.step_ctrl_retry() else {
                    break Err(UiError::LiveMesh(
                        "Timed out connecting to AirShare receiver".into(),
                    ));
                };
                let _ = permit.consume();
                prepare_route_for_tx(route, true);
                send_frame_on_route(lm, route, &fetch_frame, true).await;
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    let _ = kem_ctrl_fsm.mark_cancelled();
                    break Err(UiError::LiveMesh(
                        "Timed out connecting to AirShare receiver".into(),
                    ));
                }
                let wait = rem.min(AIRSHARE_CTRL_RETRY_INTERVAL);
                match tokio::time::timeout(wait, &mut kem_rx).await {
                    Ok(Ok(ek)) => {
                        let _ = kem_ctrl_fsm.mark_completed();
                        break Ok(ek);
                    }
                    Ok(Err(_)) => {
                        let _ = kem_ctrl_fsm.mark_cancelled();
                        break Err(UiError::LiveMesh(
                            "AirShare connection was cancelled".into(),
                        ));
                    }
                    Err(_) => continue,
                }
            };
            let fetched_ek = match fetched_res {
                Ok(ek) if verify_fetched_kem_ek(&receiver_adv.ek_pin, &ek) => ek,
                Ok(_) => {
                    let unreg_sess = {
                        let mut air = self.airshare.lock().await;
                        air.kem_waiters.remove(&(receiver_adv.session_id, req_id));
                        !session_still_referenced_locked(&air, &receiver_adv.session_id)
                    };
                    let _ = transfer_engine.clear_transfer_buffers(transfer_id);
                    lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                        .await;
                    if unreg_sess {
                        lm.unregister_airshare_wire_session(&receiver_adv.session_id);
                    }
                    return Err(UiError::InvalidIpcRequest(
                        "AirShare receiver verification failed — scan the code again".into(),
                    ));
                }
                Err(err) => {
                    let unreg_sess = {
                        let mut air = self.airshare.lock().await;
                        air.kem_waiters.remove(&(receiver_adv.session_id, req_id));
                        !session_still_referenced_locked(&air, &receiver_adv.session_id)
                    };
                    let _ = transfer_engine.clear_transfer_buffers(transfer_id);
                    lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                        .await;
                    if unreg_sess {
                        lm.unregister_airshare_wire_session(&receiver_adv.session_id);
                    }
                    return Err(err);
                }
            };
            receiver_adv.ephemeral_kem_ek = fetched_ek;
        }

        let offer_create_res = {
            let mut air = self.airshare.lock().await;
            let items_json: Vec<Value> = offer_items.iter().map(offer_item_to_json).collect();
            match air.manager.create_offer_with_id(
                transfer_id,
                &receiver_adv,
                offer_items.clone(),
                bearer_hints,
                now_s,
            ) {
                Ok(envelope) => {
                    air.transfers.insert(
                        envelope.transfer_id,
                        AirShareTransferEntry {
                            session_id: receiver_adv.session_id,
                            direction: TransferDirection::Outbound,
                            phase: AirShareTransferPhase::Streaming {
                                accepted_items: offer_items,
                                task: None,
                                offer_ack_waiter: None,
                            },
                            sas_code: receiver_adv.sas_code.as_str().to_string(),
                            progress: BaoTransferProgress {
                                transfer_id: envelope.transfer_id,
                                received_chunks: 0,
                                total_chunks,
                                received_bytes: 0,
                                total_bytes,
                                completed: false,
                            },
                            route: live_route_opt.as_ref().map(|(r, _)| r.clone()),
                            expires_unix_s: receiver_adv.expires_unix_s,
                        },
                    );
                    Ok((envelope, items_json))
                }
                Err(err) => {
                    let _ = air.transfer_engine.clear_transfer_buffers(transfer_id);
                    let unreg_sess =
                        !session_still_referenced_locked(&air, &receiver_adv.session_id);
                    Err((err, unreg_sess))
                }
            }
        };
        let (envelope, items_json) = match offer_create_res {
            Ok(pair) => pair,
            Err((err, unreg_sess)) => {
                if let (Some(lm), Some((route, _))) = (&lm_opt, &live_route_opt) {
                    lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                        .await;
                    if unreg_sess {
                        lm.unregister_airshare_wire_session(&receiver_adv.session_id);
                    }
                }
                return Err(err);
            }
        };

        if let (Some(lm), Some((route, return_wire))) = (&lm_opt, &live_route_opt) {
            let (ack_tx, mut ack_rx) = oneshot::channel::<()>();
            {
                let mut air = self.airshare.lock().await;
                if let Some(entry) = air.transfers.get_mut(&envelope.transfer_id)
                    && let AirShareTransferPhase::Streaming {
                        ref mut offer_ack_waiter,
                        ..
                    } = entry.phase
                {
                    *offer_ack_waiter = Some(ack_tx);
                }
            }
            let offer_frame = AirShareWireFrame::OfferEnvelope {
                envelope: envelope.clone(),
                return_route: return_wire.clone(),
            };
            let mut offer_ctrl_fsm = VerifiedAirShareTransferAndPhyMealy::new();
            let _ = offer_ctrl_fsm.arm_ctrl_retry_loop(receiver_adv.expires_unix_s);
            let deadline = Instant::now() + AIRSHARE_CTRL_TIMEOUT;
            while let Some(permit) = offer_ctrl_fsm.step_ctrl_retry() {
                let _ = permit.consume();
                let latest_route = {
                    let mut air = self.airshare.lock().await;
                    if let Some(entry) = air.transfers.get_mut(&envelope.transfer_id)
                        && let Some(ref mut r) = entry.route
                    {
                        prepare_route_for_tx(r, true);
                        r.clone()
                    } else {
                        let mut fallback = route.clone();
                        prepare_route_for_tx(&mut fallback, true);
                        fallback
                    }
                };
                send_frame_on_route(lm, &latest_route, &offer_frame, true).await;
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    let _ = offer_ctrl_fsm.mark_cancelled();
                    break;
                }
                let wait = rem.min(AIRSHARE_CTRL_RETRY_INTERVAL);
                match tokio::time::timeout(wait, &mut ack_rx).await {
                    Ok(_) => {
                        let _ = offer_ctrl_fsm.mark_completed();
                        break;
                    }
                    Err(_) => continue,
                }
            }
            let _ = (
                offer_ctrl_fsm.expires_unix_s(),
                offer_ctrl_fsm.beacon_budget(),
                offer_ctrl_fsm.tail_budget(),
                offer_ctrl_fsm.watchdog_budget(),
            );
            if offer_ctrl_fsm.ctrl_budget() == 0
                || offer_ctrl_fsm.phase() != crate::verified_client_fsm::AIRSHARE_FSM_COMPLETED
            {
                let mut air = self.airshare.lock().await;
                if let Some(entry) = air.transfers.get_mut(&envelope.transfer_id)
                    && let AirShareTransferPhase::Streaming {
                        ref mut offer_ack_waiter,
                        ..
                    } = entry.phase
                {
                    let _ = offer_ack_waiter.take();
                }
            }
        }

        let mut env_cbor = Vec::with_capacity(512);
        ciborium::into_writer(&envelope, &mut env_cbor)
            .map_err(|e| UiError::InvalidIpcRequest(format!("encode AirShare offer envelope: {e}")))?;
        let envelope_base64 = BASE64_STANDARD.encode(&env_cbor);
        let resp = json!({
            "ok": true,
            "transferId": envelope.transfer_id.to_hex(),
            "sessionId": hex::encode(envelope.session_id),
            "sasCode": receiver_adv.sas_code.as_str(),
            "itemCount": items_json.len(),
            "totalBytes": total_bytes,
            "chunkCount": total_chunks,
            "items": items_json,
            "envelopeBase64": envelope_base64,
        });
        emit_wrapped(&self.events_tx, "airshare_updated", resp.clone());
        Ok(resp)
    }

    pub(super) async fn cmd_airshare_offer_receive(&self, payload: Value) -> Result<Value, UiError> {
        let env_b64 = payload
            .get("envelopeBase64")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `envelopeBase64`".into()))?;
        let raw = decode_base64_flex(env_b64)?;
        let envelope: AirShareOfferEnvelope = ciborium::from_reader(raw.as_slice())
            .map_err(|e| UiError::InvalidIpcRequest(format!("invalid AirShare offer envelope: {e}")))?;
        let (now_s, now_ms) = {
            let guard = self.social.lock().await;
            (spacetime_now_s(&guard), spacetime_now_ms(&guard))
        };

        // Strictly zero `SelfPeerEdge` or standing contact creation!
        let (pending, newly_inserted) = {
            let mut air = self.airshare.lock().await;
            let matches_active = air
                .receive_window
                .active_adv()
                .is_some_and(|w| w.session_id == envelope.session_id && now_s < w.expires_unix_s);
            if !matches_active {
                return Err(UiError::InvalidIpcRequest(
                    "AirShare receive window is closed or expired".into(),
                ));
            }
            if let Some(existing) = air
                .transfers
                .get(&envelope.transfer_id)
                .and_then(|e| match &e.phase {
                    AirShareTransferPhase::PendingOffer { offer }
                        if e.direction == TransferDirection::Inbound =>
                    {
                        Some((**offer).clone())
                    }
                    _ => None,
                })
            {
                (existing, false)
            } else {
                let pending = air.manager.receive_offer(&envelope, now_s)?;
                air.transfers.insert(
                    pending.transfer_id,
                    AirShareTransferEntry {
                        session_id: envelope.session_id,
                        direction: TransferDirection::Inbound,
                        phase: AirShareTransferPhase::PendingOffer {
                            offer: Box::new(pending.clone()),
                        },
                        sas_code: pending.sas_code.as_str().to_string(),
                        progress: BaoTransferProgress {
                            transfer_id: pending.transfer_id,
                            received_chunks: 0,
                            total_chunks: 0,
                            received_bytes: 0,
                            total_bytes: pending.total_bytes,
                            completed: false,
                        },
                        route: None,
                        expires_unix_s: pending.expires_unix_s,
                    },
                );
                (pending, true)
            }
        };

        if newly_inserted {
            let notif_opt = {
                let mut guard = self.social.lock().await;
                let g = &mut *guard;
                evaluate_airshare_offer_notification(
                    &mut g.notif_zset,
                    &mut g.notified_dedupe_ring,
                    &pending.transfer_id.to_hex(),
                    pending.sas_code.as_str(),
                    pending.item_count,
                    now_ms,
                )
            };
            if let Some(notif) = notif_opt {
                emit_wrapped(&self.events_tx, "notification_dispatch", notif);
            }
        }

        let offer_dto = pending_offer_to_json(&pending);
        emit_wrapped(&self.events_tx, "airshare_updated", json!({ "offer": offer_dto }));
        Ok(json!({
            "ok": true,
            "offer": offer_dto,
        }))
    }

    pub(super) async fn cmd_airshare_offer_accept(&self, payload: Value) -> Result<Value, UiError> {
        self.ensure_airshare_wire_listener().await;
        let tid_raw = payload
            .get("transferId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `transferId`".into()))?;
        let transfer_id = parse_transfer_id_hex(tid_raw)?;
        let upgraded_bearer = payload
            .get("upgradedBearer")
            .filter(|v| !v.is_null())
            .map(parse_bearer_hint)
            .transpose()?;

        let (accept_env, progress, route_opt, offer_rx_direct) = {
            let mut air = self.airshare.lock().await;
            let engine = Arc::clone(&air.transfer_engine);
            let pending = air
                .transfers
                .get(&transfer_id)
                .and_then(|e| match &e.phase {
                    AirShareTransferPhase::PendingOffer { offer }
                        if e.direction == TransferDirection::Inbound =>
                    {
                        Some((**offer).clone())
                    }
                    _ => None,
                })
                .ok_or_else(|| {
                    UiError::InvalidIpcRequest("AirShare offer not found or already handled".into())
                })?;
            let accept_env = air.manager.accept_offer(transfer_id, upgraded_bearer)?;
            let total_bytes = pending.total_bytes;
            engine.begin_inbound_transfer(BaoOfferDescriptor {
                transfer_id,
                items: pending.items.clone(),
            })?;
            let total_chunks: u32 = pending
                .items
                .iter()
                .map(|it| {
                    engine
                        .missing_chunk_indices(transfer_id, it.cid)
                        .len() as u32
                })
                .sum();
            let progress = BaoTransferProgress {
                transfer_id,
                received_chunks: 0,
                total_chunks,
                received_bytes: 0,
                total_bytes,
                completed: false,
            };
            let entry = air.transfers.get_mut(&transfer_id).expect("checked entry");
            entry.progress = progress;
            entry.phase = AirShareTransferPhase::Streaming {
                accepted_items: pending.items,
                task: None,
                offer_ack_waiter: None,
            };
            let offer_rx_direct = entry
                .route
                .as_ref()
                .is_some_and(|r| !r.direct_addrs.is_empty());
            let route = entry.route.as_mut().map(|r| {
                prepare_route_for_tx(r, true);
                r.clone()
            });
            (accept_env, progress, route, offer_rx_direct)
        };

        if let (Some(lm), Some(route)) = (self.backend.live_mesh_opt(), route_opt) {
            send_frame_on_route(
                lm,
                &route,
                &AirShareWireFrame::AcceptEnvelope {
                    envelope: accept_env.clone(),
                    peer_rx_direct: offer_rx_direct,
                },
                true,
            )
            .await;
            let watchdog = spawn_receiver_transfer_watchdog(
                Arc::clone(lm),
                Arc::clone(&self.airshare),
                transfer_id,
                accept_env.clone(),
                offer_rx_direct,
            );
            let mut air = self.airshare.lock().await;
            if let Some(entry) = air.transfers.get_mut(&transfer_id)
                && let AirShareTransferPhase::Streaming { ref mut task, .. } = entry.phase
            {
                if let Some(prev) = task.replace(watchdog) {
                    prev.abort();
                }
            } else {
                watchdog.abort();
            }
        }

        let mut env_cbor = Vec::with_capacity(256);
        ciborium::into_writer(&accept_env, &mut env_cbor)
            .map_err(|e| UiError::InvalidIpcRequest(format!("encode AirShare accept envelope: {e}")))?;
        let accept_envelope_base64 = BASE64_STANDARD.encode(&env_cbor);
        let resp = json!({
            "ok": true,
            "transferId": transfer_id.to_hex(),
            "accepted": true,
            "acceptEnvelopeBase64": accept_envelope_base64,
            "progress": {
                "transferId": progress.transfer_id.to_hex(),
                "receivedChunks": progress.received_chunks,
                "totalChunks": progress.total_chunks,
                "receivedBytes": progress.received_bytes,
                "totalBytes": progress.total_bytes,
                "completed": progress.completed,
            },
        });
        emit_wrapped(&self.events_tx, "airshare_updated", resp.clone());
        Ok(resp)
    }

    pub(super) async fn cmd_airshare_offer_decline(&self, payload: Value) -> Result<Value, UiError> {
        let tid_raw = payload
            .get("transferId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `transferId`".into()))?;
        let transfer_id = parse_transfer_id_hex(tid_raw)?;
        let (declined, route_opt, unreg_sess) = {
            let mut air = self.airshare.lock().await;
            let had_active_entry = air
                .transfers
                .get(&transfer_id)
                .is_some_and(|e| !e.phase.is_terminal());
            let removed_mgr = air.manager.decline_offer(transfer_id);
            let _ = air.transfer_engine.clear_transfer_buffers(transfer_id);
            let mut route =
                air.mark_transfer_terminal(transfer_id, AirShareTransferPhase::Declined);
            if let Some(ref mut r) = route {
                prepare_route_for_tx(r, true);
            }
            let unreg = route
                .as_ref()
                .is_some_and(|r| !session_still_referenced_locked(&air, &r.session_id));
            (had_active_entry || removed_mgr, route, unreg)
        };
        if let (Some(lm), Some(route)) = (self.backend.live_mesh_opt(), route_opt) {
            send_frame_on_route(
                lm,
                &route,
                &AirShareWireFrame::OfferDeclined { transfer_id },
                true,
            )
            .await;
            if route.local_blind_tag != [0u8; 32] {
                lm.unregister_extra_rendezvous_tag(&route.local_blind_tag)
                    .await;
            }
            if unreg_sess {
                lm.unregister_airshare_wire_session(&route.session_id);
            }
        }
        let resp = json!({
            "ok": true,
            "transferId": transfer_id.to_hex(),
            "declined": declined,
        });
        emit_wrapped(&self.events_tx, "airshare_updated", resp.clone());
        Ok(resp)
    }

    pub(super) async fn cmd_airshare_status(&self, _payload: Value) -> Result<Value, UiError> {
        self.ensure_airshare_wire_listener().await;
        let now_s = {
            let guard = self.social.lock().await;
            spacetime_now_s(&guard)
        };
        let (mut status, cleanup) = {
            let mut air = self.airshare.lock().await;
            prune_and_build_airshare_status_json(&mut air, now_s)
        };
        if let Some(lm) = self.backend.live_mesh_opt() {
            for tag in cleanup.tags_to_unregister {
                lm.unregister_extra_rendezvous_tag(&tag).await;
            }
            for sid in cleanup.sessions_to_unregister {
                lm.unregister_airshare_wire_session(&sid);
            }
        }
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(true));
        }
        Ok(status)
    }

    pub(super) async fn cmd_airshare_item_export(&self, payload: Value) -> Result<Value, UiError> {
        let tid_raw = payload
            .get("transferId")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `transferId`".into()))?;
        let transfer_id = parse_transfer_id_hex(tid_raw)?;
        let cid_raw = payload
            .get("cid")
            .and_then(Value::as_str)
            .ok_or_else(|| UiError::InvalidIpcRequest("missing `cid`".into()))?;
        let cid = parse_bao_root_hex(cid_raw.trim())?;

        let air = self.airshare.lock().await;
        let item = air
            .completed_items
            .iter()
            .find(|it| it.transfer_id == transfer_id && it.cid == cid)
            .ok_or_else(|| UiError::BlobNotFound(hex::encode(cid)))?;
        let data_base64 = BASE64_STANDARD.encode(item.data.as_slice());
        let text_utf8 = if item.mime.to_ascii_lowercase().starts_with("text/") {
            std::str::from_utf8(item.data.as_slice()).ok()
        } else {
            None
        };
        Ok(json!({
            "ok": true,
            "transferId": item.transfer_id.to_hex(),
            "cid": hex::encode(item.cid),
            "titleHint": item.title_hint,
            "mime": item.mime,
            "byteLen": item.byte_len,
            "dataBase64": data_base64,
            "textUtf8": text_utf8,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap_isolation::WindowLabel;
    use crate::fabric::transfer::MAX_COMPACT_AIRSHARE_QR_URI_BYTES;
    use crate::{EcLevel, encode_qr_matrix_with_ec};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn airshare_zero_identity_offer_accept_decline_export_and_zero_contacts() {
        let sender = SovereignUiRuntime::new_temp("air-sender").await.unwrap();
        let receiver = SovereignUiRuntime::new_temp("air-receiver").await.unwrap();
        let receiver_handle = receiver.local_handle().await;
        let receiver_root_hex = hex::encode(receiver.local_root_id().await);

        // VaultAdmin is strictly denied AirShare IPCs (including airshare_item_export)
        for denied_cmd in ["airshare_receive_start", "airshare_item_export"] {
            assert!(
                receiver
                    .dispatch_ipc(WindowLabel::VaultAdmin, denied_cmd, json!({}))
                    .await
                    .is_err()
            );
        }

        // 1. Receiver opens ephemeral window -> compact scannable QR + ZERO `@handle` or `RootId` leaked!
        let started = receiver
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_receive_start",
                json!({
                    "ttlSecs": 300,
                    "bearerHints": [{ "kind": "lan_udp", "addr": "192.168.1.42:4242" }]
                }),
            )
            .await
            .unwrap();
        assert_eq!(started["ok"], json!(true));
        assert_eq!(started["active"], json!(true));
        let qr_uri = started["qrUri"].as_str().unwrap().to_string();
        let sas_code = started["sasCode"].as_str().unwrap().to_string();
        assert!(qr_uri.starts_with("myc://airshare/v1/"));
        assert!(qr_uri.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
        assert!(encode_qr_matrix_with_ec(qr_uri.as_bytes(), EcLevel::M).is_ok());
        assert!(!qr_uri.contains(&receiver_handle));
        assert!(!qr_uri.contains(&receiver_root_hex));
        assert!(!sas_code.contains(&receiver_handle));

        // 2. Sender fetches KEM key over live UDP, pins against ek_pin, slices payload, and transmits offer
        let payload_bytes = b"Hello AirShare verified Bao drop!";
        let offered = sender
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_offer_create",
                json!({
                    "receiverQrUri": qr_uri,
                    "items": [{
                        "titleHint": "greeting.txt",
                        "mime": "text/plain",
                        "dataBase64": BASE64_STANDARD.encode(payload_bytes),
                    }],
                    "bearerHints": [{ "kind": "lan_udp", "addr": "192.168.1.99:4242" }]
                }),
            )
            .await
            .unwrap();
        assert_eq!(offered["ok"], json!(true));
        assert_eq!(offered["sasCode"], json!(sas_code));
        assert_eq!(offered["totalBytes"], json!(payload_bytes.len()));
        let transfer_id = offered["transferId"].as_str().unwrap().to_string();
        let item_cid = offered["items"][0]["cid"].as_str().unwrap().to_string();
        let env_b64 = offered["envelopeBase64"].as_str().unwrap().to_string();

        // 3. Receiver decapsulates offer (idempotent with live UDP arrival) -> ZERO contacts / SelfPeerEdge!
        let recvd = receiver
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_offer_receive",
                json!({ "envelopeBase64": env_b64 }),
            )
            .await
            .unwrap();
        assert_eq!(recvd["ok"], json!(true));
        assert_eq!(recvd["offer"]["transferId"], json!(transfer_id));
        assert_eq!(recvd["offer"]["sasCode"], json!(sas_code));

        let init_rx = receiver
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        assert!(init_rx["connectedPeers"].as_array().unwrap().is_empty());
        assert_eq!(init_rx["airshare"]["active"], json!(true));
        assert_eq!(init_rx["airshare"]["pendingOffers"].as_array().unwrap().len(), 1);

        // 4. Receiver accepts with sealed EphemeralHotspot bearer upgrade and chunks stream live to completion!
        let accepted = receiver
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_offer_accept",
                json!({
                    "transferId": transfer_id,
                    "upgradedBearer": {
                        "kind": "ephemeral_hotspot",
                        "ssid": "MYC-TEMP-4821",
                        "passphrase": "ephemeral-secret-pass",
                        "gatewayAddr": "192.168.49.1:4242"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(accepted["ok"], json!(true));
        assert_eq!(accepted["accepted"], json!(true));
        assert!(accepted["acceptEnvelopeBase64"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(accepted["progress"]["totalBytes"], json!(payload_bytes.len()));

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let status = receiver
                .dispatch_ipc(WindowLabel::MainShell, "airshare_status", json!({}))
                .await
                .unwrap();
            assert_eq!(status["pendingOffers"].as_array().unwrap().len(), 0);
            assert_eq!(status["activeTransfers"].as_array().unwrap().len(), 1);
            if status["activeTransfers"][0]["completed"] == json!(true) {
                assert_eq!(status["completedItems"].as_array().unwrap().len(), 1);
                assert_eq!(
                    status["completedItems"][0]["textPreview"],
                    json!(std::str::from_utf8(payload_bytes).unwrap())
                );
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for live AirShare completion");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let exported = receiver
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_item_export",
                json!({ "transferId": transfer_id, "cid": item_cid }),
            )
            .await
            .unwrap();
        assert_eq!(exported["ok"], json!(true));
        assert_eq!(
            decode_base64_flex(exported["dataBase64"].as_str().unwrap()).unwrap(),
            payload_bytes
        );
        assert_eq!(
            exported["textUtf8"],
            json!(std::str::from_utf8(payload_bytes).unwrap())
        );

        // 5. Second offer can be declined cleanly and notifies sender over live UDP
        let offered2 = sender
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_offer_create",
                json!({
                    "receiverQrUri": qr_uri,
                    "items": [{
                        "titleHint": "unwanted.txt",
                        "mime": "text/plain",
                        "dataBase64": BASE64_STANDARD.encode(b"nope"),
                    }]
                }),
            )
            .await
            .unwrap();
        let tid2 = offered2["transferId"].as_str().unwrap().to_string();
        receiver
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_offer_receive",
                json!({ "envelopeBase64": offered2["envelopeBase64"] }),
            )
            .await
            .unwrap();
        let declined = receiver
            .dispatch_ipc(
                WindowLabel::MainShell,
                "airshare_offer_decline",
                json!({ "transferId": tid2 }),
            )
            .await
            .unwrap();
        assert_eq!(declined["declined"], json!(true));

        // 6. Stopping receive window closes it immediately and rejects subsequent offers
        let stopped = receiver
            .dispatch_ipc(WindowLabel::MainShell, "airshare_receive_stop", json!({}))
            .await
            .unwrap();
        assert_eq!(stopped["active"], json!(false));
        assert!(
            receiver
                .dispatch_ipc(
                    WindowLabel::MainShell,
                    "airshare_offer_receive",
                    json!({ "envelopeBase64": env_b64 })
                )
                .await
                .is_err()
        );
    }

    #[test]
    fn sm17_one_way_diode_safety_and_terminal_transfer_retention_cap() {
        let lan_peer: SocketAddr = "192.168.1.44:4242".parse().unwrap();
        let relay_addr: SocketAddr = "198.51.100.10:9000".parse().unwrap();
        let mut route = AirSharePeerWireRoute {
            session_id: [0x11u8; 16],
            local_blind_tag: [0x22u8; 32],
            direct_addrs: vec![lan_peer],
            relay_routes: vec![(relay_addr, [0x33u8; 32])],
            direct_verified: false,
            direct_tx_sent: false,
            direct_only_tx_sent: false,
            expires_unix_s: 99_999,
        };

        // Case 1: Inbound un-relayed packet arrives BEFORE we ever transmitted directly -> NOT verified!
        observe_authenticated_rx_on_route(&mut route, lan_peer, None, true);
        assert!(!route.direct_verified);

        // Case 2: Dual-path transmit (`direct_tx_sent = true`, `direct_only_tx_sent = false`),
        // peer replies directly over a one-way VLAN diode (`peer_confirmed_our_direct_rx = false`) -> NOT verified!
        prepare_route_for_tx(&mut route, true);
        assert!(route.direct_tx_sent && !route.direct_only_tx_sent);
        observe_authenticated_rx_on_route(&mut route, lan_peer, None, false);
        assert!(
            !route.direct_verified,
            "One-way diode: inbound direct without peer confirmation of our direct TX must preserve relay fallback"
        );

        // Case 3: Peer explicitly confirms receiving our direct TX (`peer_confirmed_our_direct_rx = true`) -> verified!
        observe_authenticated_rx_on_route(&mut route, lan_peer, None, true);
        assert!(route.direct_verified);

        // Terminal transfer retention cap (`MAX_RETAINED_TERMINAL_AIRSHARE_TRANSFERS = 64`)
        let mut state = AirShareRuntimeState::new(None);
        let active_tid = TransferId([0xffu8; 16]);
        let dummy_progress = |tid: TransferId| BaoTransferProgress {
            transfer_id: tid,
            completed: false,
            received_chunks: 0,
            total_chunks: 1,
            received_bytes: 0,
            total_bytes: 512,
        };
        state.transfers.insert(
            active_tid,
            AirShareTransferEntry {
                direction: TransferDirection::Inbound,
                session_id: [0x11u8; 16],
                sas_code: "123456".into(),
                progress: dummy_progress(active_tid),
                phase: AirShareTransferPhase::Streaming {
                    accepted_items: Vec::new(),
                    task: None,
                    offer_ack_waiter: None,
                },
                route: None,
                expires_unix_s: 99_999,
            },
        );
        for i in 0u8..90u8 {
            let mut tid_b = [0u8; 16];
            tid_b[0] = i;
            let tid = TransferId(tid_b);
            state.transfers.insert(
                tid,
                AirShareTransferEntry {
                    direction: TransferDirection::Outbound,
                    session_id: [0x11u8; 16],
                    sas_code: "654321".into(),
                    progress: dummy_progress(tid),
                    phase: AirShareTransferPhase::Streaming {
                        accepted_items: Vec::new(),
                        task: None,
                        offer_ack_waiter: None,
                    },
                    route: None,
                    expires_unix_s: 99_999,
                },
            );
            let _ = state.mark_transfer_terminal(tid, AirShareTransferPhase::Completed);
        }
        assert!(
            state.transfers.contains_key(&active_tid),
            "Active streaming transfer must never be evicted"
        );
        let terminal_count = state
            .transfers
            .values()
            .filter(|t| t.phase.is_terminal())
            .count();
        assert_eq!(terminal_count, MAX_RETAINED_TERMINAL_AIRSHARE_TRANSFERS);
    }
}
