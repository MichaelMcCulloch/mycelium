// SPDX-License-Identifier: AGPL-3.0-or-later
//! Ephemeral Zero-Relationship AirShare Stealth Wire Framing (`WIRE_AIRSHARE = 0x08`).
//!
//! Pure transport layer (`endpoints -> arq_io -> airshare_wire -> mod`) with zero coupling to
//! `fabric`, `domain`, `runtime`, or `ipc`. Every datagram encrypts its fragment header, slice,
//! and random padding under `XChaCha20-Poly1305` with a fresh 24-byte CSPRNG nonce before outer
//! AmneziaWG whitening (`seal_whitened_wire_frame`), fitting `MAX_RELAY_INNER_SLICE` (`1,120 B`).
use std::collections::VecDeque; use std::net::SocketAddr;
use std::sync::Mutex as StdMutex; use std::time::{Duration, Instant};
use mycelium_crypto::symmetric::{xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt};
use tokio::sync::mpsc; use zeroize::Zeroizing;
use super::arq_io::{MAX_RELAY_INNER_SLICE, RelayedHopCtx, WIRE_AIRSHARE, seal_whitened_wire_frame};
use super::endpoints::{FifoMap, FifoSet, fill_random_bytes}; use crate::error::UiError;

/// Maximum payload slice carried per `WIRE_AIRSHARE` fragment (`880 B`).
pub const MAX_AIRSHARE_FRAG_PAYLOAD: usize = 880;
/// Maximum fragments per AirShare wire message (`32 * 880 B = 28,160 B`).
pub const MAX_AIRSHARE_FRAGS: u8 = 32;
/// Maximum reassembled payload length of a single AirShare wire message (`28,160 B`).
pub const MAX_AIRSHARE_MESSAGE_BYTES: usize = (MAX_AIRSHARE_FRAGS as usize) * MAX_AIRSHARE_FRAG_PAYLOAD;
/// Maximum active ephemeral AirShare `session_id` keys tracked concurrently for trial decryption.
pub const MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS: usize = 16;
/// Maximum concurrent in-flight multi-fragment AirShare reassembly collectors.
pub const MAX_AIRSHARE_REASSEMBLY_SLOTS: usize = 64;
/// Maximum recently completed `(session_id, msg_id)` keys retained to deduplicate dual-path arrivals.
pub const MAX_AIRSHARE_SEEN_MESSAGES: usize = 256;
/// Hard capacity bound on concurrent AirShare inbound event subscribers (`16`).
pub const MAX_AIRSHARE_WIRE_SUBSCRIBERS: usize = 16;
const MAX_AIRSHARE_LAN_BEACON_BODY_BYTES: usize = 640;
const AIRSHARE_FRAG_HDR_LEN: usize = 16;
const AIRSHARE_NONCE_LEN: usize = 24;
const AIRSHARE_AEAD_TAG_LEN: usize = 16;
const AIRSHARE_MAX_RANDOM_PAD: usize = 15;
const AIRSHARE_REASSEMBLY_TTL: Duration = Duration::from_secs(15);
const AIRSHARE_LAN_BEACON_AAD: &[u8] = b"mycelium-airshare-lan-aad-v1";
const LAN_PSEUDO_SESSION_ID: [u8; 16] = [0u8; 16];

/// Derive the 32-byte `XChaCha20-Poly1305` wire-cloaking key for an ephemeral AirShare `session_id`.
#[must_use] pub fn derive_airshare_session_cloak_key(session_id: &[u8; 16]) -> [u8; 32] {
    blake3::derive_key("mycelium-airshare-session-cloak-v1", session_id)
}
/// Derive the 32-byte `XChaCha20-Poly1305` wire-cloaking key for local LAN AirShare discovery beacons.
#[must_use] pub fn derive_airshare_lan_beacon_cloak_key() -> [u8; 32] {
    blake3::derive_key("mycelium-airshare-lan-beacon-cloak-v1", b"mycelium-airshare-lan-v1")
}
/// Derive the 32-byte metadata-blinded Home Relay rendezvous routing tag for an AirShare receive window.
#[must_use] pub fn derive_airshare_rendezvous_tag(session_id: &[u8; 16]) -> [u8; 32] {
    blake3::derive_key("mycelium-airshare-rendezvous-v1", session_id)
}
/// Derive a temporary 32-byte metadata-blinded Home Relay return tag for an outbound AirShare sender flow.
#[must_use] pub fn derive_airshare_sender_return_tag(sender_nonce: &[u8; 16]) -> [u8; 32] {
    blake3::derive_key("mycelium-airshare-sender-ret-v1", sender_nonce)
}

fn seal_airshare_fragment(
    key: &[u8; 32], aad: &[u8], msg_id: &[u8; 12], frag_idx: u8, frag_total: u8, slice: &[u8],
) -> Result<Vec<u8>, UiError> {
    let mut rnd = [0u8; AIRSHARE_NONCE_LEN + 1 + AIRSHARE_MAX_RANDOM_PAD];
    fill_random_bytes(&mut rnd)?;
    let mut nonce = [0u8; AIRSHARE_NONCE_LEN];
    nonce.copy_from_slice(&rnd[..AIRSHARE_NONCE_LEN]);
    let pad_len = usize::from(rnd[AIRSHARE_NONCE_LEN]) & AIRSHARE_MAX_RANDOM_PAD;
    let mut plain = Zeroizing::new(Vec::with_capacity(AIRSHARE_FRAG_HDR_LEN + slice.len() + pad_len));
    plain.extend_from_slice(msg_id);
    plain.push(frag_idx);
    plain.push(frag_total);
    plain.extend_from_slice(&(slice.len() as u16).to_be_bytes());
    plain.extend_from_slice(slice);
    plain.extend_from_slice(&rnd[AIRSHARE_NONCE_LEN + 1..AIRSHARE_NONCE_LEN + 1 + pad_len]);
    let ct = xchacha20_poly1305_encrypt(key, &nonce, aad, &plain)?;
    let mut inner = Vec::with_capacity(AIRSHARE_NONCE_LEN + ct.len());
    inner.extend_from_slice(&nonce);
    inner.extend_from_slice(&ct);
    let wire = seal_whitened_wire_frame(WIRE_AIRSHARE, &inner)?;
    debug_assert!(wire.len() <= MAX_RELAY_INNER_SLICE);
    Ok(wire)
}

fn open_airshare_fragment_body(key: &[u8; 32], aad: &[u8], body: &[u8]) -> Option<([u8; 12], u8, u8, Vec<u8>)> {
    if body.len() < AIRSHARE_NONCE_LEN + AIRSHARE_FRAG_HDR_LEN + AIRSHARE_AEAD_TAG_LEN { return None; }
    let nonce: [u8; AIRSHARE_NONCE_LEN] = body[..AIRSHARE_NONCE_LEN].try_into().ok()?;
    let plain = xchacha20_poly1305_decrypt_zeroizing(key, &nonce, aad, &body[AIRSHARE_NONCE_LEN..]).ok()?;
    if plain.len() < AIRSHARE_FRAG_HDR_LEN { return None; }
    let msg_id: [u8; 12] = plain[..12].try_into().ok()?;
    let (frag_idx, frag_total) = (plain[12], plain[13]);
    let payload_len = usize::from(u16::from_be_bytes([plain[14], plain[15]]));
    if frag_total == 0 || frag_total > MAX_AIRSHARE_FRAGS || frag_idx >= frag_total
        || payload_len == 0 || payload_len > MAX_AIRSHARE_FRAG_PAYLOAD
        || AIRSHARE_FRAG_HDR_LEN + payload_len > plain.len()
        || plain.len() - (AIRSHARE_FRAG_HDR_LEN + payload_len) > AIRSHARE_MAX_RANDOM_PAD
    {
        return None;
    }
    Some((msg_id, frag_idx, frag_total, plain[AIRSHARE_FRAG_HDR_LEN..AIRSHARE_FRAG_HDR_LEN + payload_len].to_vec()))
}

/// Segment and encrypt an AirShare session payload (`1..=28,160 B`) into AEAD-cloaked `WIRE_AIRSHARE` datagrams.
pub fn encode_airshare_session_datagrams(session_id: &[u8; 16], payload: &[u8]) -> Result<Vec<Vec<u8>>, UiError> {
    if payload.is_empty() || payload.len() > MAX_AIRSHARE_MESSAGE_BYTES {
        return Err(UiError::LiveMesh(format!("AirShare wire payload length {} outside 1..={MAX_AIRSHARE_MESSAGE_BYTES}", payload.len())));
    }
    let mut msg_id = [0u8; 12];
    fill_random_bytes(&mut msg_id)?;
    let key = Zeroizing::new(derive_airshare_session_cloak_key(session_id));
    let slices: Vec<&[u8]> = payload.chunks(MAX_AIRSHARE_FRAG_PAYLOAD).collect();
    let frag_total = u8::try_from(slices.len()).map_err(|_| UiError::LiveMesh("AirShare fragment count overflow".into()))?;
    slices.into_iter().enumerate()
        .map(|(idx, slice)| seal_airshare_fragment(&key, session_id, &msg_id, idx as u8, frag_total, slice))
        .collect()
}

/// Encrypt a single-datagram local LAN AirShare discovery beacon (`1..=480 B`) into a `WIRE_AIRSHARE` datagram.
pub fn encode_airshare_lan_beacon_datagram(beacon_payload: &[u8]) -> Result<Vec<u8>, UiError> {
    if beacon_payload.is_empty() || beacon_payload.len() > 480 {
        return Err(UiError::LiveMesh(format!("AirShare LAN beacon length {} outside 1..=480", beacon_payload.len())));
    }
    let mut msg_id = [0u8; 12];
    fill_random_bytes(&mut msg_id)?;
    let key = Zeroizing::new(derive_airshare_lan_beacon_cloak_key());
    seal_airshare_fragment(&key, AIRSHARE_LAN_BEACON_AAD, &msg_id, 0, 1, beacon_payload)
}

/// Classification of an authenticated inbound `WIRE_AIRSHARE` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AirShareInboundKind {
    SessionFrame { session_id: [u8; 16] },
    LanBeacon,
}

/// Reassembled, AEAD-verified inbound AirShare wire event emitted by `LiveMeshEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirShareInboundEvent {
    pub kind: AirShareInboundKind,
    pub msg_id: [u8; 12],
    pub src_addr: SocketAddr,
    pub relayed_via: Option<(SocketAddr, [u8; 32])>,
    pub payload: Vec<u8>,
}

struct FragCollector { frag_total: u8, received: u8, parts: Vec<Option<Vec<u8>>>, updated_at: Instant }
impl FragCollector {
    fn new(frag_total: u8, now: Instant) -> Self {
        Self { frag_total, received: 0, parts: vec![None; usize::from(frag_total)], updated_at: now }
    }
    fn insert(&mut self, frag_idx: u8, frag_total: u8, slice: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        if frag_total != self.frag_total || usize::from(frag_idx) >= self.parts.len() { return None; }
        let slot = &mut self.parts[usize::from(frag_idx)];
        if slot.is_none() { *slot = Some(slice); self.received = self.received.saturating_add(1); self.updated_at = now; }
        (self.received == self.frag_total).then(|| {
            let mut out = Vec::with_capacity(self.parts.iter().flatten().map(Vec::len).sum());
            for part in self.parts.iter().flatten() { out.extend_from_slice(part); }
            out
        })
    }
}

struct AirShareWireState {
    active_sessions: VecDeque<[u8; 16]>,
    reassembly: FifoMap<([u8; 16], [u8; 12]), FragCollector>,
    seen_completed: FifoSet<([u8; 16], [u8; 12])>,
    subscribers: Vec<mpsc::UnboundedSender<AirShareInboundEvent>>,
}
impl Default for AirShareWireState {
    fn default() -> Self {
        Self {
            active_sessions: VecDeque::with_capacity(MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS),
            reassembly: FifoMap::new(MAX_AIRSHARE_REASSEMBLY_SLOTS),
            seen_completed: FifoSet::new(MAX_AIRSHARE_SEEN_MESSAGES),
            subscribers: Vec::new(),
        }
    }
}

/// Thread-safe `WIRE_AIRSHARE` trial-decryption, multi-fragment reassembly, and subscriber mux.
#[derive(Default)]
pub struct AirShareWireMux { inner: StdMutex<AirShareWireState> }
impl AirShareWireMux {
    #[must_use] pub fn new() -> Self { Self::default() }
    /// Register an active ephemeral AirShare `session_id` for inbound trial decryption.
    pub fn register_session(&self, session_id: [u8; 16]) {
        if session_id == LAN_PSEUDO_SESSION_ID { return; }
        if let Ok(mut st) = self.inner.lock() {
            st.active_sessions.retain(|s| *s != session_id);
            while st.active_sessions.len() >= MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS {
                if let Some(evicted) = st.active_sessions.pop_front() {
                    st.reassembly.retain(|(sid, _), _| *sid != evicted);
                }
            }
            st.active_sessions.push_back(session_id);
        }
    }
    /// Unregister an ephemeral AirShare `session_id` and purge its partial reassembly buffers.
    pub fn unregister_session(&self, session_id: &[u8; 16]) {
        if let Ok(mut st) = self.inner.lock() {
            st.active_sessions.retain(|s| s != session_id);
            st.reassembly.retain(|(sid, _), _| sid != session_id);
        }
    }
    /// Subscribe to reassembled, AEAD-authenticated [`AirShareInboundEvent`]s (`<= 16` subscribers).
    #[must_use] pub fn subscribe(&self) -> mpsc::UnboundedReceiver<AirShareInboundEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut st) = self.inner.lock() {
            st.subscribers.retain(|s| !s.is_closed());
            while st.subscribers.len() >= MAX_AIRSHARE_WIRE_SUBSCRIBERS {
                st.subscribers.remove(0);
            }
            st.subscribers.push(tx);
        }
        rx
    }
    /// Attempt to authenticate, reassemble, and dispatch an unwrapped `WIRE_AIRSHARE` body.
    pub(crate) fn ingest_whitened_body(&self, body: &[u8], src_addr: SocketAddr, relayed_ctx: Option<RelayedHopCtx>) -> bool {
        let sessions_snapshot: Vec<[u8; 16]> = match self.inner.lock() {
            Ok(st) => st.active_sessions.iter().rev().copied().collect(),
            Err(_) => return false,
        };
        type DecodedAirShareFragment = (AirShareInboundKind, [u8; 16], [u8; 12], u8, u8, Vec<u8>);
        let mut matched: Option<DecodedAirShareFragment> = None;
        for sid in sessions_snapshot {
            let key = Zeroizing::new(derive_airshare_session_cloak_key(&sid));
            if let Some((msg_id, fi, ft, slice)) = open_airshare_fragment_body(&key, &sid, body) {
                matched = Some((AirShareInboundKind::SessionFrame { session_id: sid }, sid, msg_id, fi, ft, slice));
                break;
            }
        }
        if matched.is_none() && relayed_ctx.is_none() && body.len() <= MAX_AIRSHARE_LAN_BEACON_BODY_BYTES {
            let lan_key = Zeroizing::new(derive_airshare_lan_beacon_cloak_key());
            if let Some((msg_id, 0, 1, slice)) = open_airshare_fragment_body(&lan_key, AIRSHARE_LAN_BEACON_AAD, body) {
                matched = Some((AirShareInboundKind::LanBeacon, LAN_PSEUDO_SESSION_ID, msg_id, 0, 1, slice));
            }
        }
        let Some((kind, sid_key, msg_id, frag_idx, frag_total, slice)) = matched else { return false; };
        let Ok(mut st) = self.inner.lock() else { return false; };
        if let AirShareInboundKind::SessionFrame { session_id } = kind
            && !st.active_sessions.contains(&session_id)
        {
            return false;
        }
        let now = Instant::now();
        st.reassembly.retain(|_, col| now.saturating_duration_since(col.updated_at) < AIRSHARE_REASSEMBLY_TTL);
        let dedupe_key = (sid_key, msg_id);
        if st.seen_completed.contains(&dedupe_key) { return true; }
        let assembled = if frag_total == 1 && frag_idx == 0 {
            Some(slice)
        } else {
            let res = st
                .reassembly
                .get_or_insert_with(dedupe_key, || FragCollector::new(frag_total, now))
                .insert(frag_idx, frag_total, slice, now);
            if res.is_some() { st.reassembly.remove(&dedupe_key); }
            res
        };
        if let Some(payload) = assembled {
            st.seen_completed.insert(dedupe_key);
            let ev = AirShareInboundEvent {
                kind, msg_id, src_addr, relayed_via: relayed_ctx.map(|r| (r.via_addr, r.reply_blinded_tag)), payload,
            };
            st.subscribers.retain(|tx| tx.send(ev.clone()).is_ok());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use super::super::arq_io::{
        WIRE_RELAY_AUTH_ENVELOPE, WIRE_SOCIAL_RELAY, open_relay_auth_envelope,
        open_whitened_wire_frame, peek_whitened_wire_tag, seal_relay_auth_envelope,
        wrap_in_social_relay_packets,
    };
    use super::super::endpoints::derive_relay_access_key;
    use mycelium_wire::MAX_OUTER_UDP_PAYLOAD;

    fn sample_src_addr() -> SocketAddr {
        "192.168.10.42:42819".parse().expect("valid lan addr")
    }

    fn relay_src_addr() -> SocketAddr {
        "198.51.100.7:42819".parse().expect("valid relay addr")
    }

    fn shannon_entropy(counts: &[u64; 256], total: u64) -> f64 {
        if total == 0 {
            return 0.0;
        }
        let n = total as f64;
        counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = (c as f64) / n;
                -p * p.log2()
            })
            .sum()
    }

    #[test]
    fn kdf_domains_are_distinct_and_deterministic() {
        let sid_a = [0x11u8; 16];
        let sid_b = [0x22u8; 16];
        let k_cloak_a = derive_airshare_session_cloak_key(&sid_a);
        let k_cloak_a2 = derive_airshare_session_cloak_key(&sid_a);
        let k_cloak_b = derive_airshare_session_cloak_key(&sid_b);
        let k_lan = derive_airshare_lan_beacon_cloak_key();
        let tag_rv_a = derive_airshare_rendezvous_tag(&sid_a);
        let tag_ret_a = derive_airshare_sender_return_tag(&sid_a);

        assert_eq!(k_cloak_a, k_cloak_a2);
        assert_ne!(k_cloak_a, k_cloak_b);
        assert_ne!(k_cloak_a, k_lan);
        assert_ne!(k_cloak_a, tag_rv_a);
        assert_ne!(k_cloak_a, tag_ret_a);
        assert_ne!(tag_rv_a, tag_ret_a);
        assert_ne!(k_lan, [0u8; 32]);
    }

    #[test]
    fn single_and_multi_fragment_session_reassembly_out_of_order_and_relay_mtu_fit() {
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();
        let session_id = [0x5Au8; 16];
        mux.register_session(session_id);

        // 1. Single-fragment small control frame roundtrip.
        let small = b"FetchKemKey-control-payload";
        let small_dgrams =
            encode_airshare_session_datagrams(&session_id, small).expect("encode single frag");
        assert_eq!(small_dgrams.len(), 1);
        assert_eq!(peek_whitened_wire_tag(&small_dgrams[0]), Some(WIRE_AIRSHARE));
        let (tag0, body0) = open_whitened_wire_frame(&small_dgrams[0]).expect("open whitened");
        assert_eq!(tag0, WIRE_AIRSHARE);
        assert!(mux.ingest_whitened_body(&body0, sample_src_addr(), None));

        let ev0 = rx.try_recv().expect("single fragment delivered immediately");
        assert_eq!(ev0.kind, AirShareInboundKind::SessionFrame { session_id });
        assert_eq!(ev0.src_addr, sample_src_addr());
        assert_eq!(ev0.relayed_via, None);
        assert_eq!(ev0.payload, small);

        // Duplicate delivery of the exact same datagram (e.g. dual-path Direct + Relay arrival)
        // is acknowledged as authenticated (`true`) without emitting a duplicate event!
        assert!(mux.ingest_whitened_body(&body0, relay_src_addr(), None));
        assert!(rx.try_recv().is_err(), "duplicate msg_id must be deduplicated");

        // 2. Multi-fragment 17.5 KiB BaoChunkSlice-sized message (20 fragments), delivered out of order
        //    AND wrapped inside SocialRelayPacket + WIRE_RELAY_AUTH_ENVELOPE to prove strict MTU fit!
        let large_payload: Vec<u8> = (0..17_500usize)
            .map(|i| ((i.wrapping_mul(97).wrapping_add(31)) & 0xFF) as u8)
            .collect();
        let dgrams = encode_airshare_session_datagrams(&session_id, &large_payload)
            .expect("encode 17.5 KiB payload");
        assert_eq!(dgrams.len(), 20);

        let relay_key = derive_relay_access_key("AirShareMtuTestKey99");
        let blind_tag = derive_airshare_rendezvous_tag(&session_id);
        let ret_tok = [0x77u8; 16];
        let now_s = 1_765_000_000u64;

        for pkt in &dgrams {
            assert!(
                pkt.len() <= MAX_RELAY_INNER_SLICE,
                "AirShare fragment {} B exceeded MAX_RELAY_INNER_SLICE ({MAX_RELAY_INNER_SLICE} B)",
                pkt.len()
            );
            assert!(
                pkt.len() <= 1_280,
                "AirShare fragment {} B exceeded IPv6 1280 B minimum UDP MTU",
                pkt.len()
            );
            let relay_pkts = wrap_in_social_relay_packets(blind_tag, ret_tok, 3, pkt);
            assert_eq!(
                relay_pkts.len(),
                1,
                "every AirShare fragment must fit in 1 unfragmented SocialRelayPacket"
            );
            let authed = seal_relay_auth_envelope(&relay_key, now_s, &relay_pkts[0])
                .expect("fit inside WIRE_RELAY_AUTH_ENVELOPE");
            assert!(authed.len() <= MAX_OUTER_UDP_PAYLOAD);
            let (ot, ob) = open_whitened_wire_frame(&authed).expect("open auth outer");
            assert_eq!(ot, WIRE_RELAY_AUTH_ENVELOPE);
            let (_, _, inner_rel) =
                open_relay_auth_envelope(&relay_key, now_s, &ob).expect("open sip022");
            assert_eq!(peek_whitened_wire_tag(&inner_rel), Some(WIRE_SOCIAL_RELAY));
        }

        // Permute fragment arrival order (odds descending, then evens ascending, with duplicates).
        let rctx = RelayedHopCtx {
            via_addr: relay_src_addr(),
            reply_blinded_tag: [0xC3u8; 32],
            local_ephem_return_token: [0xD4u8; 16],
        };
        let mut order: Vec<usize> = (0..dgrams.len()).filter(|i| i % 2 == 1).rev().collect();
        order.push(3); // duplicate odd fragment mid-flight
        order.extend((0..dgrams.len()).filter(|i| i % 2 == 0));

        for (step, idx) in order.iter().copied().enumerate() {
            let (t, body) = open_whitened_wire_frame(&dgrams[idx]).expect("open frag");
            assert_eq!(t, WIRE_AIRSHARE);
            assert!(mux.ingest_whitened_body(&body, relay_src_addr(), Some(rctx)));
            if step + 1 < order.len() {
                assert!(
                    rx.try_recv().is_err(),
                    "must not emit event before all 20 unique fragments arrive (step={step})"
                );
            }
        }

        let ev_large = rx.try_recv().expect("reassembled 20-fragment payload emitted");
        assert_eq!(ev_large.kind, AirShareInboundKind::SessionFrame { session_id });
        assert_eq!(ev_large.src_addr, relay_src_addr());
        assert_eq!(ev_large.relayed_via, Some((relay_src_addr(), [0xC3u8; 32])));
        assert_eq!(ev_large.payload, large_payload);
    }

    #[test]
    fn lan_beacon_authenticates_locally_and_rejects_relayed_or_multi_fragment_spoofs() {
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();

        let beacon = b"myc://airshare/v1/compact-ticket-canary-payload";
        let dgram = encode_airshare_lan_beacon_datagram(beacon).expect("encode lan beacon");
        let (tag, body) = open_whitened_wire_frame(&dgram).expect("open whitened lan beacon");
        assert_eq!(tag, WIRE_AIRSHARE);

        // Relayed context MUST NEVER be accepted as a local LAN discovery beacon!
        let rctx = RelayedHopCtx {
            via_addr: relay_src_addr(),
            reply_blinded_tag: [0x99u8; 32],
            local_ephem_return_token: [0x88u8; 16],
        };
        assert!(
            !mux.ingest_whitened_body(&body, relay_src_addr(), Some(rctx)),
            "LAN discovery beacon arriving via WAN relay must be rejected"
        );
        assert!(rx.try_recv().is_err());

        // Direct local UDP arrival succeeds even with 0 registered session_ids!
        assert!(mux.ingest_whitened_body(&body, sample_src_addr(), None));
        let ev = rx.try_recv().expect("LAN beacon delivered");
        assert_eq!(ev.kind, AirShareInboundKind::LanBeacon);
        assert_eq!(ev.src_addr, sample_src_addr());
        assert_eq!(ev.relayed_via, None);
        assert_eq!(ev.payload, beacon);

        // Multi-fragment frame encrypted under LAN beacon key MUST be rejected.
        let lan_key = derive_airshare_lan_beacon_cloak_key();
        let spoof_multi =
            seal_airshare_fragment(&lan_key, AIRSHARE_LAN_BEACON_AAD, &[0x44; 12], 0, 2, b"part0")
                .expect("seal multi under lan key");
        let (_, spoof_body) = open_whitened_wire_frame(&spoof_multi).expect("open spoof");
        assert!(!mux.ingest_whitened_body(&spoof_body, sample_src_addr(), None));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn bounds_validation_tamper_rejection_and_cross_session_isolation() {
        let sid_1 = [0xA1u8; 16];
        let sid_2 = [0xB2u8; 16];

        // Empty and oversized payload bounds checks.
        assert!(encode_airshare_session_datagrams(&sid_1, &[]).is_err());
        assert!(
            encode_airshare_session_datagrams(&sid_1, &vec![0x33u8; MAX_AIRSHARE_MESSAGE_BYTES])
                .is_ok()
        );
        assert!(
            encode_airshare_session_datagrams(
                &sid_1,
                &vec![0x33u8; MAX_AIRSHARE_MESSAGE_BYTES + 1]
            )
            .is_err()
        );
        assert!(encode_airshare_lan_beacon_datagram(&[]).is_err());
        assert!(encode_airshare_lan_beacon_datagram(&[0x55u8; 480]).is_ok());
        assert!(encode_airshare_lan_beacon_datagram(&[0x55u8; 481]).is_err());

        // Cross-session isolation & unregister hygiene.
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();
        mux.register_session(sid_2);

        let dgrams_1 =
            encode_airshare_session_datagrams(&sid_1, b"secret-offer-for-sid-1").expect("encode");
        let (_, body_1) = open_whitened_wire_frame(&dgrams_1[0]).expect("open");
        assert!(
            !mux.ingest_whitened_body(&body_1, sample_src_addr(), None),
            "unregistered sid_1 must not decrypt under sid_2"
        );
        assert!(rx.try_recv().is_err());

        // Register sid_1, tamper every section (nonce, ciphertext, MAC tag), verify strict rejection.
        mux.register_session(sid_1);
        for flip_pos in [0usize, 11, 23, 24, body_1.len() / 2, body_1.len() - 1] {
            let mut tampered = body_1.clone();
            tampered[flip_pos] ^= 0x01;
            assert!(
                !mux.ingest_whitened_body(&tampered, sample_src_addr(), None),
                "1-bit flip at offset {flip_pos} must fail AEAD authentication"
            );
        }
        assert!(!mux.ingest_whitened_body(&body_1[..20], sample_src_addr(), None));
        assert!(rx.try_recv().is_err());

        // Untampered body_1 succeeds once sid_1 is registered; after unregister_session, fails again!
        assert!(mux.ingest_whitened_body(&body_1, sample_src_addr(), None));
        assert_eq!(rx.try_recv().expect("received").payload, b"secret-offer-for-sid-1");

        mux.unregister_session(&sid_1);
        let dgrams_after =
            encode_airshare_session_datagrams(&sid_1, b"after-window-closed").expect("encode");
        let (_, body_after) = open_whitened_wire_frame(&dgrams_after[0]).expect("open");
        assert!(!mux.ingest_whitened_body(&body_after, sample_src_addr(), None));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn malformed_inner_fragment_headers_are_rejected_after_aead_open() {
        let sid = [0xE7u8; 16];
        let key = derive_airshare_session_cloak_key(&sid);
        let make_raw_body = |frag_idx: u8, frag_total: u8, claimed_len: u16, actual_slice: &[u8], pad: usize| -> Vec<u8> {
            let nonce = [0x3Cu8; 24];
            let mut plain = Vec::new();
            plain.extend_from_slice(&[0x91u8; 12]);
            plain.push(frag_idx);
            plain.push(frag_total);
            plain.extend_from_slice(&claimed_len.to_be_bytes());
            plain.extend_from_slice(actual_slice);
            plain.extend(std::iter::repeat_n(0u8, pad));
            let ct = xchacha20_poly1305_encrypt(&key, &nonce, &sid, &plain).expect("encrypt raw");
            let mut body = nonce.to_vec();
            body.extend_from_slice(&ct);
            body
        };

        // frag_total == 0
        assert!(open_airshare_fragment_body(&key, &sid, &make_raw_body(0, 0, 4, b"abcd", 0)).is_none());
        // frag_total > MAX_AIRSHARE_FRAGS (33)
        assert!(open_airshare_fragment_body(&key, &sid, &make_raw_body(0, 33, 4, b"abcd", 0)).is_none());
        // frag_idx >= frag_total
        assert!(open_airshare_fragment_body(&key, &sid, &make_raw_body(2, 2, 4, b"abcd", 0)).is_none());
        // claimed_len == 0
        assert!(open_airshare_fragment_body(&key, &sid, &make_raw_body(0, 1, 0, b"", 4)).is_none());
        // claimed_len > actual_slice
        assert!(open_airshare_fragment_body(&key, &sid, &make_raw_body(0, 1, 10, b"abcd", 0)).is_none());
        // excessive trailing padding (> 15 B)
        assert!(open_airshare_fragment_body(&key, &sid, &make_raw_body(0, 1, 4, b"abcd", 20)).is_none());
        // valid header succeeds
        let (_, idx, tot, data) =
            open_airshare_fragment_body(&key, &sid, &make_raw_body(0, 1, 4, b"abcd", 7))
                .expect("valid raw body");
        assert_eq!((idx, tot, data.as_slice()), (0, 1, b"abcd".as_slice()));
    }

    #[test]
    fn wire_datagrams_exhibit_uniform_shannon_entropy_length_jitter_and_zero_plaintext_leak() {
        let sid = [0x42u8; 16];
        // Deliberately low-entropy repeating plaintext with identifiable markers to prove
        // XChaCha20-Poly1305 + AmneziaWG whitening completely obliterates structure at every offset.
        let canary = b"@secret-alice.myc|MYCBAO11|session_id|AirShareOfferEnvelope|";
        let repeated: Vec<u8> = canary.iter().copied().cycle().take(600).collect();

        let mut global_counts = [0u64; 256];
        let mut total_bytes = 0u64;
        let mut offset_counts = [[0u64; 256]; 32];
        let mut distinct_wire_lens = HashSet::new();
        let mut distinct_prefixes = HashSet::new();

        for i in 0..320usize {
            let pkt = if i % 4 == 0 {
                encode_airshare_lan_beacon_datagram(&repeated[..240]).expect("encode beacon")
            } else {
                let mut v = encode_airshare_session_datagrams(&sid, &repeated).expect("encode sess");
                v.pop().expect("1 dgram")
            };
            distinct_wire_lens.insert(pkt.len());
            distinct_prefixes.insert(pkt[..16].to_vec());

            for needle in [
                b"@secret-alice".as_slice(),
                b"MYCBAO11".as_slice(),
                b"session_id".as_slice(),
                b"AirShare".as_slice(),
                &sid,
            ] {
                assert!(
                    !pkt.windows(needle.len()).any(|w| w == needle),
                    "wire datagram leaked plaintext/session marker"
                );
            }

            total_bytes += pkt.len() as u64;
            for (idx, &b) in pkt.iter().enumerate() {
                global_counts[usize::from(b)] += 1;
                if idx < 32 {
                    offset_counts[idx][usize::from(b)] += 1;
                }
            }
        }

        assert!(
            distinct_wire_lens.len() >= 8,
            "expected randomized padding length diversity, got {} distinct lengths",
            distinct_wire_lens.len()
        );
        assert_eq!(
            distinct_prefixes.len(),
            320,
            "every single packet must have a unique 16-byte prefix (zero static routing hint)"
        );

        let h_global = shannon_entropy(&global_counts, total_bytes);
        assert!(
            h_global >= 7.98,
            "global WIRE_AIRSHARE Shannon entropy too low: {h_global:.5} bits/B"
        );
        for (off, counts) in offset_counts.iter().enumerate() {
            let h_off = shannon_entropy(counts, 320);
            assert!(
                h_off >= 7.10,
                "offset {off} Shannon entropy too low across 320 packets: {h_off:.4} bits/B"
            );
        }
    }

    #[test]
    fn mux_enforces_bounded_session_reassembly_and_dedupe_capacities() {
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();

        // 1. Register MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS + 4 sessions -> oldest 4 evicted cleanly.
        for idx in 1..=(MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS + 4) {
            let mut sid = [0u8; 16];
            sid[0] = idx as u8;
            mux.register_session(sid);
        }
        // Pseudo-LAN zero session_id is ignored by register_session.
        mux.register_session([0u8; 16]);

        let mut evicted_sid = [0u8; 16];
        evicted_sid[0] = 1;
        let mut retained_sid = [0u8; 16];
        retained_sid[0] = (MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS + 4) as u8;

        let (_, ev_body) = open_whitened_wire_frame(
            &encode_airshare_session_datagrams(&evicted_sid, b"old").unwrap()[0],
        )
        .unwrap();
        let (_, ok_body) = open_whitened_wire_frame(
            &encode_airshare_session_datagrams(&retained_sid, b"live").unwrap()[0],
        )
        .unwrap();
        assert!(!mux.ingest_whitened_body(&ev_body, sample_src_addr(), None));
        assert!(mux.ingest_whitened_body(&ok_body, sample_src_addr(), None));
        assert_eq!(rx.try_recv().unwrap().payload, b"live");

        // 2. Flood MAX_AIRSHARE_REASSEMBLY_SLOTS + 8 partial 2-fragment messages -> bounded at 64,
        //    and a fresh 2-fragment message still reassembles cleanly!
        for _ in 0..(MAX_AIRSHARE_REASSEMBLY_SLOTS + 8) {
            let frags =
                encode_airshare_session_datagrams(&retained_sid, &vec![0xAAu8; 1_200]).unwrap();
            assert_eq!(frags.len(), 2);
            let (_, b0) = open_whitened_wire_frame(&frags[0]).unwrap();
            assert!(mux.ingest_whitened_body(&b0, sample_src_addr(), None));
        }
        assert!(mux.inner.lock().unwrap().reassembly.len() <= MAX_AIRSHARE_REASSEMBLY_SLOTS);

        let complete_frags =
            encode_airshare_session_datagrams(&retained_sid, &vec![0xBBu8; 1_300]).unwrap();
        for f in &complete_frags {
            let (_, b) = open_whitened_wire_frame(f).unwrap();
            assert!(mux.ingest_whitened_body(&b, sample_src_addr(), None));
        }
        assert_eq!(rx.try_recv().unwrap().payload, vec![0xBBu8; 1_300]);
    }

    #[test]
    fn exact_32_fragment_ceiling_roundtrip_and_inconsistent_frag_total_poisoning_defense() {
        let mux = AirShareWireMux::new();
        let mut rx1 = mux.subscribe();
        let mut rx2 = mux.subscribe();
        let sid = [0x7Eu8; 16];
        mux.register_session(sid);

        // 1. Exact maximum 32-fragment (`28,160 B`) payload reassembles across multiple subscribers!
        let max_payload: Vec<u8> = (0..MAX_AIRSHARE_MESSAGE_BYTES)
            .map(|i| ((i * 53 + 11) ^ (i >> 7)) as u8)
            .collect();
        let frags = encode_airshare_session_datagrams(&sid, &max_payload)
            .expect("encode exact 32-fragment ceiling");
        assert_eq!(frags.len(), usize::from(MAX_AIRSHARE_FRAGS));

        for f in frags.iter().rev() {
            let (tag, body) = open_whitened_wire_frame(f).expect("open max frag");
            assert_eq!(tag, WIRE_AIRSHARE);
            assert!(mux.ingest_whitened_body(&body, sample_src_addr(), None));
        }

        let got1 = rx1.try_recv().expect("subscriber 1 receives 28,160 B");
        let got2 = rx2.try_recv().expect("subscriber 2 receives 28,160 B");
        assert_eq!(got1.payload, max_payload);
        assert_eq!(got2.payload, max_payload);

        // Drop subscriber 2 and verify closed channels are pruned automatically on next delivery.
        drop(rx2);
        let one_frag = encode_airshare_session_datagrams(&sid, b"post-drop-fanout").unwrap();
        let (_, b_one) = open_whitened_wire_frame(&one_frag[0]).unwrap();
        assert!(mux.ingest_whitened_body(&b_one, sample_src_addr(), None));
        assert_eq!(rx1.try_recv().unwrap().payload, b"post-drop-fanout");
        assert_eq!(mux.inner.lock().unwrap().subscribers.len(), 1);

        // 2. Mismatched `frag_total` sharing the same `msg_id` MUST NOT corrupt an active collector!
        let key = derive_airshare_session_cloak_key(&sid);
        let shared_msg_id = [0xC9u8; 12];
        let f0 = seal_airshare_fragment(&key, &sid, &shared_msg_id, 0, 3, b"alpha-").unwrap();
        let f_bad_total =
            seal_airshare_fragment(&key, &sid, &shared_msg_id, 1, 2, b"FORGED").unwrap();
        let f1_legit = seal_airshare_fragment(&key, &sid, &shared_msg_id, 1, 3, b"bravo-").unwrap();
        let f2_legit =
            seal_airshare_fragment(&key, &sid, &shared_msg_id, 2, 3, b"charlie").unwrap();

        for (step, raw) in [&f0, &f_bad_total, &f1_legit, &f2_legit].iter().enumerate() {
            let (_, body) = open_whitened_wire_frame(raw).unwrap();
            assert!(mux.ingest_whitened_body(&body, sample_src_addr(), None));
            if step < 3 {
                assert!(rx1.try_recv().is_err());
            }
        }
        assert_eq!(rx1.try_recv().unwrap().payload, b"alpha-bravo-charlie");
    }

    #[test]
    fn seen_completed_fifo_rollover_and_stale_reassembly_ttl_eviction() {
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();
        let sid = [0x39u8; 16];
        mux.register_session(sid);

        // 1. Insert a partial 2-fragment message, backdate its `updated_at` past 15s TTL,
        //    and verify next ingestion deterministically sweeps the stale collector!
        let partial = encode_airshare_session_datagrams(&sid, &vec![0x12u8; 1_500]).unwrap();
        assert_eq!(partial.len(), 2);
        let (_, p0_body) = open_whitened_wire_frame(&partial[0]).unwrap();
        assert!(mux.ingest_whitened_body(&p0_body, sample_src_addr(), None));
        assert_eq!(mux.inner.lock().unwrap().reassembly.len(), 1);
        {
            let mut st = mux.inner.lock().unwrap();
            for col in st.reassembly.values_mut() {
                col.updated_at = Instant::now() - (AIRSHARE_REASSEMBLY_TTL + Duration::from_secs(2));
            }
        }

        // 2. Deliver MAX_AIRSHARE_SEEN_MESSAGES + 10 distinct single-fragment messages ->
        //    stale partial collector is purged on message #1, and `seen_completed` stays bounded at 256!
        let mut first_pkt_body = Vec::new();
        for idx in 0..(MAX_AIRSHARE_SEEN_MESSAGES + 10) {
            let msg = format!("bounded-dedupe-seq-{idx:04}");
            let dgrams = encode_airshare_session_datagrams(&sid, msg.as_bytes()).unwrap();
            let (_, body) = open_whitened_wire_frame(&dgrams[0]).unwrap();
            if idx == 0 {
                first_pkt_body = body.clone();
            }
            assert!(mux.ingest_whitened_body(&body, sample_src_addr(), None));
            let ev = rx.try_recv().expect("fresh message delivered");
            assert_eq!(ev.payload, msg.as_bytes());
        }

        {
            let st = mux.inner.lock().unwrap();
            assert!(
                st.reassembly.is_empty(),
                "stale partial reassembly collector must be swept"
            );
            assert_eq!(st.seen_completed.len(), MAX_AIRSHARE_SEEN_MESSAGES);
        }

        // Entry #0 rolled out of the 256-entry FIFO window after 266 messages.
        assert!(mux.ingest_whitened_body(&first_pkt_body, sample_src_addr(), None));
        assert_eq!(
            rx.try_recv().expect("rolled-over entry accepted").payload,
            b"bounded-dedupe-seq-0000"
        );
    }

    #[test]
    fn ble_virtual_socket_and_ipv6_endpoints_preserve_source_attribution() {
        use super::super::endpoints::ble_virtual_socket_addr;

        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();
        let sid = [0x6Bu8; 16];
        mux.register_session(sid);

        let ble_src = ble_virtual_socket_addr([0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04]);
        let payload: Vec<u8> = (0..2_600usize).map(|i| (i & 0xFF) as u8).collect();
        let dgrams = encode_airshare_session_datagrams(&sid, &payload).expect("encode ble frags");
        assert_eq!(dgrams.len(), 3);

        for pkt in &dgrams {
            let (tag, body) = open_whitened_wire_frame(pkt).expect("open ble whitened");
            assert_eq!(tag, WIRE_AIRSHARE);
            assert!(mux.ingest_whitened_body(&body, ble_src, None));
        }

        let ev = rx.try_recv().expect("ble reassembled event");
        assert_eq!(ev.src_addr, ble_src);
        assert_eq!(ev.relayed_via, None);
        assert_eq!(ev.payload, payload);
    }

    #[test]
    fn re_registering_session_promotes_recency_without_dropping_inflight_fragments() {
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();
        let sid_target = [0xD1u8; 16];
        mux.register_session(sid_target);

        let payload: Vec<u8> = (0..2_200usize).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
        let frags = encode_airshare_session_datagrams(&sid_target, &payload).expect("encode 3 frags");
        assert_eq!(frags.len(), 3);

        // Ingest fragment 0 first.
        let (_, b0) = open_whitened_wire_frame(&frags[0]).unwrap();
        assert!(mux.ingest_whitened_body(&b0, sample_src_addr(), None));
        assert!(rx.try_recv().is_err());

        // Re-register `sid_target` before flooding 15 other sessions: `sid_target` must be
        // promoted to most-recent and MUST NOT be evicted or lose fragment 0!
        mux.register_session(sid_target);
        for idx in 1..MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS {
            let mut other = [0x80u8; 16];
            other[1] = idx as u8;
            mux.register_session(other);
        }

        for f in &frags[1..] {
            let (_, body) = open_whitened_wire_frame(f).unwrap();
            assert!(mux.ingest_whitened_body(&body, sample_src_addr(), None));
        }
        let assembled = rx.try_recv().expect("inflight collector preserved across promotion");
        assert_eq!(assembled.kind, AirShareInboundKind::SessionFrame { session_id: sid_target });
        assert_eq!(assembled.payload, payload);
    }

    #[test]
    fn unregister_and_cap_eviction_reject_and_purge_orphan_fragments() {
        let mux = AirShareWireMux::new();
        let mut rx = mux.subscribe();
        let sid_unreg = [0xE1u8; 16];
        let payload: Vec<u8> = (0..2_200usize).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
        let frags = encode_airshare_session_datagrams(&sid_unreg, &payload).expect("encode 3 frags");

        // 1. Unregistered session fragments must be rejected (`false`) without inserting into `reassembly`.
        let (_, b0) = open_whitened_wire_frame(&frags[0]).unwrap();
        assert!(!mux.ingest_whitened_body(&b0, sample_src_addr(), None));
        assert!(mux.inner.lock().unwrap().reassembly.is_empty());

        // 2. Register, buffer fragment 0, then unregister: fragment 1 must NOT resurrect collector.
        mux.register_session(sid_unreg);
        assert!(mux.ingest_whitened_body(&b0, sample_src_addr(), None));
        assert_eq!(mux.inner.lock().unwrap().reassembly.len(), 1);
        mux.unregister_session(&sid_unreg);
        assert!(mux.inner.lock().unwrap().reassembly.is_empty());
        let (_, b1) = open_whitened_wire_frame(&frags[1]).unwrap();
        assert!(!mux.ingest_whitened_body(&b1, sample_src_addr(), None));
        assert!(mux.inner.lock().unwrap().reassembly.is_empty());
        assert!(rx.try_recv().is_err());

        // 3. Session-cap eviction must also purge buffered fragments of the evicted session.
        let sid_oldest = [0xE2u8; 16];
        let frags_oldest =
            encode_airshare_session_datagrams(&sid_oldest, &payload).expect("encode oldest frags");
        let (_, b_oldest0) = open_whitened_wire_frame(&frags_oldest[0]).unwrap();
        mux.register_session(sid_oldest);
        assert!(mux.ingest_whitened_body(&b_oldest0, sample_src_addr(), None));
        assert_eq!(mux.inner.lock().unwrap().reassembly.len(), 1);
        for idx in 0..MAX_ACTIVE_AIRSHARE_WIRE_SESSIONS {
            let mut s = [0xF0u8; 16];
            s[1] = idx as u8;
            mux.register_session(s);
        }
        assert!(
            !mux.inner.lock().unwrap().reassembly.keys().any(|(sid, _)| *sid == sid_oldest),
            "evicted session's partial fragments must be purged immediately"
        );

        // 4. Subscriber list stays strictly bounded at `MAX_AIRSHARE_WIRE_SUBSCRIBERS` (`16`).
        let mut rxs = Vec::new();
        for _ in 0..(MAX_AIRSHARE_WIRE_SUBSCRIBERS + 6) {
            rxs.push(mux.subscribe());
        }
        assert_eq!(
            mux.inner.lock().unwrap().subscribers.len(),
            MAX_AIRSHARE_WIRE_SUBSCRIBERS
        );
    }
}
