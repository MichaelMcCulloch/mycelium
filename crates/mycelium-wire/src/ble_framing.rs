// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified Verus-Verified BLE Datagram Fragmenter/Reassembler & L2CAP Length-Prefixed Stream Framer.
//!
//! Replaces the duplicated Kotlin (`BleProximityMeshManager.kt`, `AirSharePhyManager.kt`)
//! and Swift (`AppleEndpointMonitor.swift`, `AppleProximityAirShareManager.swift`) shadow FSMs
//! with single-AST verified Rust state machines:
//! - 4-byte Mycelium BLE fragment wire header: `[msg_id_be_hi, msg_id_be_lo, frag_idx, frag_count]`
//!   (plus 12-byte GATT wire frame adapter `[msg_id_be(2) || frag_idx(1) || frag_count(1) || sender_id(8)]`).
//! - Bounded `<= 64` `(peer_key: u64, msg_id: u16)` reassembly slots, `10,000 ms` TTL eviction,
//!   duplicate fragment idempotence, out-of-order completion, and `<= 64 * 16,384 B` (`1 MiB`) memory cap.
//! - 4-byte big-endian L2CAP length-prefixed stream framer (`MAX_L2CAP_FRAME_LEN = 65,536` B = `64 KiB`),
//!   rejecting oversized or zero-length prefixes immediately upon the 4th header byte with zero unbounded allocation.

use std::collections::{HashMap, VecDeque};

use crate::error::WireError;
use crate::verified_wire::{
    L2CAP_HEADER_OK, L2CAP_HEADER_TOO_LARGE_POISONED, L2CAP_HEADER_ZERO_LEN_POISONED,
    VerifiedBleFramerSpec, VerifiedBleReassemblerMachine, VerifiedL2capFramerMachine,
};
pub use crate::verified_wire::{
    BLE_FRAGMENT_HEADER_BYTES, BLE_GATT_WIRE_HEADER_BYTES, BLE_MAX_CHUNK_BYTES,
    BLE_MIN_CHUNK_BYTES, BLE_REASSEMBLY_TTL_MS, L2CAP_LENGTH_PREFIX_BYTES, MAX_BLE_DATAGRAM_BYTES,
    MAX_BLE_FRAGMENTS, MAX_BLE_REASSEMBLY_ENTRIES, MAX_BLE_REASSEMBLY_TOTAL_BYTES,
    MAX_L2CAP_FRAME_LEN,
};

/// Default BLE GATT payload chunk request matching Android & Apple (`180` B).
pub const DEFAULT_BLE_CHUNK_BYTES: usize = 180;

/// Maximum BLE GATT payload chunk when prepending the 12-byte GATT header under a 512 B ATT MTU (`480` B).
pub const MAX_BLE_GATT_PAYLOAD_CHUNK_BYTES: usize = 480;

/// Fragment a BLE datagram (`<= 16,384` B) into `1..=64` wire fragments carrying the canonical
/// 4-byte Mycelium BLE fragment header `[msg_id_hi, msg_id_lo, frag_idx, frag_count] || slice`.
///
/// - `max_chunk_bytes` is clamped into `20..=512` B (and auto-scaled to `ceil(payload.len() / 64) <= 256` B
///   when a smaller request would exceed `MAX_BLE_FRAGMENTS = 64`, matching Android & Apple 1:1).
/// - Empty payloads (`&[]`) emit a single 4-byte header-only fragment `[msg_id_hi, msg_id_lo, 0, 1]`.
/// - Payloads larger than `MAX_BLE_DATAGRAM_BYTES` (`16,384` B) fail closed with [`WireError::FrameTooLarge`].
pub fn fragment_ble_datagram(
    payload: &[u8],
    msg_id: u16,
    max_chunk_bytes: usize,
) -> Result<Vec<Vec<u8>>, WireError> {
    let _spec = VerifiedBleFramerSpec::default();
    let (chunk_bytes, total_frags) =
        VerifiedBleFramerSpec::compute_plan(payload.len(), max_chunk_bytes).ok_or(
            WireError::FrameTooLarge {
                len: payload.len(),
                max: MAX_BLE_DATAGRAM_BYTES,
            },
        )?;
    let [msg_hi, msg_lo] = msg_id.to_be_bytes();
    if payload.is_empty() {
        return Ok(vec![vec![msg_hi, msg_lo, 0u8, 1u8]]);
    }
    let total_usize = usize::from(total_frags);
    let mut out = Vec::with_capacity(total_usize);
    for frag_idx in 0..total_frags {
        let (start, end) =
            VerifiedBleFramerSpec::fragment_slice_bounds(payload.len(), chunk_bytes, frag_idx);
        let slice = &payload[start..end];
        let mut frame = Vec::with_capacity(BLE_FRAGMENT_HEADER_BYTES + slice.len());
        frame.push(msg_hi);
        frame.push(msg_lo);
        frame.push(frag_idx);
        frame.push(total_frags);
        frame.extend_from_slice(slice);
        out.push(frame);
    }
    Ok(out)
}

/// Fragment a BLE datagram (`<= 16,384` B) into 12-byte-header GATT `WIRE_CHAR_UUID` frames
/// (`[msg_id_be(2) || frag_idx(1) || frag_count(1) || sender_ble_link_id(8) || slice]`),
/// matching `BleProximityMeshManager.kt` and `AppleEndpointMonitor.swift` byte-for-byte.
pub fn fragment_ble_gatt_datagram(
    payload: &[u8],
    msg_id: u16,
    sender_ble_link_id: [u8; 8],
    max_payload_bytes: usize,
) -> Result<Vec<Vec<u8>>, WireError> {
    let clamped_gatt_chunk = max_payload_bytes.clamp(BLE_MIN_CHUNK_BYTES, MAX_BLE_GATT_PAYLOAD_CHUNK_BYTES);
    let base_frags = fragment_ble_datagram(payload, msg_id, clamped_gatt_chunk)?;
    let mut gatt_frames = Vec::with_capacity(base_frags.len());
    for frag in base_frags {
        let mut wire = Vec::with_capacity(BLE_GATT_WIRE_HEADER_BYTES + frag.len() - BLE_FRAGMENT_HEADER_BYTES);
        wire.extend_from_slice(&frag[..BLE_FRAGMENT_HEADER_BYTES]);
        wire.extend_from_slice(&sender_ble_link_id);
        wire.extend_from_slice(&frag[BLE_FRAGMENT_HEADER_BYTES..]);
        gatt_frames.push(wire);
    }
    Ok(gatt_frames)
}

#[derive(Debug)]
struct BleAssemblySlot {
    total_frags: u8,
    created_at_ms: u64,
    fragments: Vec<Option<Vec<u8>>>,
    received_count: u8,
    total_bytes: usize,
}

/// Verified bounded BLE multi-fragment datagram reassembler (`<= 64` concurrent `(peer_key, msg_id)`
/// slots, `10,000 ms` TTL expiry, duplicate idempotence, out-of-order completion, `<= 1 MiB` total memory).
#[derive(Debug)]
pub struct BleDatagramReassembler {
    machine: VerifiedBleReassemblerMachine,
    pending: HashMap<(u64, u16), BleAssemblySlot>,
    order: VecDeque<(u64, u16)>,
}

impl Default for BleDatagramReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl BleDatagramReassembler {
    /// Construct an empty [`BleDatagramReassembler`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            machine: VerifiedBleReassemblerMachine::new(),
            pending: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Number of active partial `(peer_key, msg_id)` reassembly slots (`<= 64`).
    #[must_use]
    pub const fn active_entries(&self) -> usize {
        self.machine.active_entries()
    }

    /// Cumulative payload bytes currently buffered across all partial slots (`<= 64 * 16,384` B).
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.machine.buffered_bytes()
    }

    /// Drop all partial reassembly buffers immediately.
    pub fn clear(&mut self) {
        self.pending.clear();
        self.order.clear();
        self.machine.clear();
    }

    /// Evict all partial reassembly slots older than `BLE_REASSEMBLY_TTL_MS` (`10,000` ms).
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let mut expired_keys = Vec::new();
        for (&key, slot) in &self.pending {
            if VerifiedBleReassemblerMachine::is_entry_expired(slot.created_at_ms, now_ms) {
                expired_keys.push(key);
            }
        }
        let evicted_count = expired_keys.len();
        if evicted_count > 0 {
            for key in &expired_keys {
                if let Some(removed) = self.pending.remove(key) {
                    self.machine.remove_slot(removed.total_bytes);
                }
            }
            let pending_ref = &self.pending;
            self.order.retain(|k| pending_ref.contains_key(k));
        }
        debug_assert_eq!(self.pending.len(), self.machine.active_entries());
        evicted_count
    }

    /// Ingest a 4-byte-header BLE fragment `[msg_id_hi, msg_id_lo, frag_idx, frag_count] || slice`
    /// from `peer_key` at monotonic timestamp `now_ms`.
    ///
    /// Returns `Some(reassembled_payload)` iff all `1..=frag_count` fragments have arrived within
    /// `10,000` ms and total reassembled length is `<= 16,384` B.
    pub fn on_fragment(&mut self, peer_key: u64, frame: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        if frame.len() < BLE_FRAGMENT_HEADER_BYTES {
            return None;
        }
        let msg_id = u16::from_be_bytes([frame[0], frame[1]]);
        let frag_idx = frame[2];
        let total_frags = frame[3];
        let slice = &frame[BLE_FRAGMENT_HEADER_BYTES..];

        if !VerifiedBleFramerSpec::validate_fragment_header(frag_idx, total_frags, slice.len()) {
            return None;
        }

        let key = (peer_key, msg_id);
        if total_frags == 1 {
            if let Some(stale) = self.pending.remove(&key) {
                self.machine.remove_slot(stale.total_bytes);
                self.order.retain(|k| *k != key);
            }
            return Some(slice.to_vec());
        }

        let _ = self.evict_expired(now_ms);

        // If an older partial entry under `(peer_key, msg_id)` advertised a different `total_frags`,
        // discard the stale buffer before starting fresh (matching Android & Apple reassemblers).
        if self
            .pending
            .get(&key)
            .is_some_and(|existing| existing.total_frags != total_frags)
            && let Some(mismatch) = self.pending.remove(&key)
        {
            self.machine.remove_slot(mismatch.total_bytes);
            self.order.retain(|k| *k != key);
        }

        if !self.pending.contains_key(&key) {
            while self.machine.needs_eviction_before_insert() {
                if let Some(oldest_key) = self.order.pop_front() {
                    if let Some(evicted) = self.pending.remove(&oldest_key) {
                        self.machine.remove_slot(evicted.total_bytes);
                    }
                } else if let Some(&any_key) = self.pending.keys().next() {
                    if let Some(evicted) = self.pending.remove(&any_key) {
                        self.machine.remove_slot(evicted.total_bytes);
                    }
                } else {
                    break;
                }
            }
            if !self.machine.insert_empty_slot() {
                return None;
            }
            self.pending.insert(
                key,
                BleAssemblySlot {
                    total_frags,
                    created_at_ms: now_ms,
                    fragments: vec![None; usize::from(total_frags)],
                    received_count: 0,
                    total_bytes: 0,
                },
            );
            self.order.push_back(key);
        }

        let idx = usize::from(frag_idx);
        let current_slot_bytes = self.pending.get(&key)?.total_bytes;
        let is_duplicate = self.pending.get(&key)?.fragments.get(idx)?.is_some();

        if is_duplicate {
            let delta = self.machine.on_duplicate_fragment();
            debug_assert_eq!(delta, 0);
        } else {
            let Some(new_slot_bytes) = self
                .machine
                .try_add_fragment_bytes(current_slot_bytes, slice.len())
            else {
                // Cumulative fragment payload exceeded MAX_BLE_DATAGRAM_BYTES (16,384 B): purge slot.
                if let Some(overflowed) = self.pending.remove(&key) {
                    self.machine.remove_slot(overflowed.total_bytes);
                }
                self.order.retain(|k| *k != key);
                return None;
            };
            let slot = self.pending.get_mut(&key)?;
            slot.fragments[idx] = Some(slice.to_vec());
            slot.received_count = slot.received_count.saturating_add(1);
            slot.total_bytes = new_slot_bytes;
        }

        let ready = self
            .pending
            .get(&key)
            .is_some_and(|slot| slot.received_count == slot.total_frags);
        if !ready {
            debug_assert!(self.active_entries() <= MAX_BLE_REASSEMBLY_ENTRIES);
            debug_assert!(self.buffered_bytes() <= MAX_BLE_REASSEMBLY_TOTAL_BYTES);
            return None;
        }

        let completed = self.pending.remove(&key)?;
        self.order.retain(|k| *k != key);
        self.machine.remove_slot(completed.total_bytes);

        let mut out = Vec::with_capacity(completed.total_bytes);
        for piece_opt in completed.fragments {
            let piece = piece_opt?;
            out.extend_from_slice(&piece);
        }
        debug_assert_eq!(self.pending.len(), self.machine.active_entries());
        Some(out)
    }

    /// Ingest a 12-byte-header BLE GATT `WIRE_CHAR_UUID` frame
    /// (`[msg_id_be(2) || frag_idx(1) || frag_count(1) || sender_ble_link_id(8) || slice]`),
    /// returning `Some((sender_ble_link_id, reassembled_payload))` upon completion.
    pub fn on_gatt_wire_frame(
        &mut self,
        gatt_frame: &[u8],
        now_ms: u64,
    ) -> Option<([u8; 8], Vec<u8>)> {
        if gatt_frame.len() < BLE_GATT_WIRE_HEADER_BYTES {
            return None;
        }
        let mut sender_id = [0u8; 8];
        sender_id.copy_from_slice(&gatt_frame[4..12]);
        let peer_key = u64::from_be_bytes(sender_id);
        let payload_len = gatt_frame.len() - BLE_GATT_WIRE_HEADER_BYTES;
        let mut stripped = Vec::with_capacity(BLE_FRAGMENT_HEADER_BYTES + payload_len);
        stripped.extend_from_slice(&gatt_frame[..BLE_FRAGMENT_HEADER_BYTES]);
        stripped.extend_from_slice(&gatt_frame[BLE_GATT_WIRE_HEADER_BYTES..]);
        let reassembled = self.on_fragment(peer_key, &stripped, now_ms)?;
        Some((sender_id, reassembled))
    }
}

/// Verified 4-byte big-endian length-prefixed L2CAP stream framer (`MAX_L2CAP_FRAME_LEN = 65,536` B).
///
/// Matches the 4-byte big-endian length framing in `AppleProximityAirShareManager.swift` and
/// `AirSharePhyManager.kt`, while enforcing a hard `64 KiB` frame cap that poisons and rejects
/// oversized headers on the 4th header byte before allocating any payload buffer.
#[derive(Debug)]
pub struct L2capLengthPrefixedFramer {
    machine: VerifiedL2capFramerMachine,
    hdr_buf: [u8; L2CAP_LENGTH_PREFIX_BYTES],
    payload_buf: Vec<u8>,
}

impl Default for L2capLengthPrefixedFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl L2capLengthPrefixedFramer {
    /// Construct a fresh unpoisoned [`L2capLengthPrefixedFramer`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            machine: VerifiedL2capFramerMachine::new(),
            hdr_buf: [0u8; L2CAP_LENGTH_PREFIX_BYTES],
            payload_buf: Vec::new(),
        }
    }

    /// Returns `true` iff an invalid (`0` or `> 65,536` B) length prefix poisoned this stream.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.machine.is_poisoned()
    }

    /// Total bytes currently buffered inside this framer (`<= 4 + 65,536` B, `0` when poisoned).
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.machine.total_buffered()
    }

    /// Reset this stream framer back to a clean unpoisoned header-reading state, freeing buffers.
    pub fn reset(&mut self) {
        self.hdr_buf = [0u8; L2CAP_LENGTH_PREFIX_BYTES];
        self.payload_buf = Vec::new();
        self.machine.reset();
    }

    /// Encode `payload` (`1..=65,536` B) with a 4-byte big-endian `u32` length prefix.
    pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, WireError> {
        if payload.is_empty() {
            return Err(WireError::EnvelopeTooShort { len: 0, min: 1 });
        }
        if payload.len() > MAX_L2CAP_FRAME_LEN {
            return Err(WireError::FrameTooLarge {
                len: payload.len(),
                max: MAX_L2CAP_FRAME_LEN,
            });
        }
        let len_be = (payload.len() as u32).to_be_bytes();
        let mut framed = Vec::with_capacity(L2CAP_LENGTH_PREFIX_BYTES + payload.len());
        framed.extend_from_slice(&len_be);
        framed.extend_from_slice(payload);
        Ok(framed)
    }

    /// Feed an arbitrary stream chunk into the framer, returning `0` or more completed frames.
    ///
    /// Processes `chunk` incrementally so internal memory NEVER exceeds `4 + 65,536` B even when
    /// `chunk` is multi-megabyte, and immediately poisons & fails closed with
    /// [`WireError::FrameTooLarge`] (`0` payload bytes allocated!) if a header prefix exceeds `65,536` B.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
        if self.machine.is_poisoned() {
            return Err(WireError::StreamFramerPoisoned);
        }
        let mut decoded = Vec::new();
        let mut cursor = 0usize;

        while cursor < chunk.len() {
            if !self.machine.is_reading_payload() {
                let have = self.machine.buffered_header();
                let rem_hdr = L2CAP_LENGTH_PREFIX_BYTES - have;
                let avail = chunk.len() - cursor;
                let take = rem_hdr.min(avail);
                self.hdr_buf[have..have + take].copy_from_slice(&chunk[cursor..cursor + take]);
                cursor += take;

                let hdr_ready = self
                    .machine
                    .advance_header(take)
                    .ok_or(WireError::StreamFramerPoisoned)?;
                if hdr_ready {
                    let raw_len = u32::from_be_bytes(self.hdr_buf) as usize;
                    match self.machine.commit_parsed_header(raw_len) {
                        L2CAP_HEADER_OK => {
                            let expected = self.machine.expected_payload();
                            debug_assert!(expected <= MAX_L2CAP_FRAME_LEN);
                            self.payload_buf = Vec::with_capacity(expected);
                        }
                        L2CAP_HEADER_TOO_LARGE_POISONED => {
                            self.hdr_buf = [0u8; L2CAP_LENGTH_PREFIX_BYTES];
                            self.payload_buf = Vec::new();
                            return Err(WireError::FrameTooLarge {
                                len: raw_len,
                                max: MAX_L2CAP_FRAME_LEN,
                            });
                        }
                        L2CAP_HEADER_ZERO_LEN_POISONED => {
                            self.hdr_buf = [0u8; L2CAP_LENGTH_PREFIX_BYTES];
                            self.payload_buf = Vec::new();
                            return Err(WireError::EnvelopeTooShort { len: 0, min: 1 });
                        }
                        _ => {
                            self.hdr_buf = [0u8; L2CAP_LENGTH_PREFIX_BYTES];
                            self.payload_buf = Vec::new();
                            return Err(WireError::StreamFramerPoisoned);
                        }
                    }
                }
            } else {
                let expected = self.machine.expected_payload();
                let buffered = self.machine.buffered_payload();
                let need = expected - buffered;
                let avail = chunk.len() - cursor;
                let take = need.min(avail);
                self.payload_buf
                    .extend_from_slice(&chunk[cursor..cursor + take]);
                cursor += take;

                let completed = self
                    .machine
                    .advance_payload(take)
                    .ok_or(WireError::StreamFramerPoisoned)?;
                if completed {
                    self.hdr_buf = [0u8; L2CAP_LENGTH_PREFIX_BYTES];
                    decoded.push(core::mem::take(&mut self.payload_buf));
                }
            }
        }

        debug_assert!(self.buffered_bytes() <= L2CAP_LENGTH_PREFIX_BYTES + MAX_L2CAP_FRAME_LEN);
        Ok(decoded)
    }

    /// Alias for [`Self::push_bytes`].
    pub fn ingest_bytes(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
        self.push_bytes(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_fragmenter_header_layout_chunk_clamping_and_16kib_auto_scaling_match_android_apple() {
        // 1. Empty datagram produces 1 header-only 4-byte fragment [hi, lo, 0, 1].
        let empty_frags = fragment_ble_datagram(&[], 0x1234, DEFAULT_BLE_CHUNK_BYTES).unwrap();
        assert_eq!(empty_frags, vec![vec![0x12, 0x34, 0, 1]]);

        // 2. Oversized > 16,384 B fails closed with FrameTooLarge.
        let too_big = vec![0xAAu8; MAX_BLE_DATAGRAM_BYTES + 1];
        assert!(matches!(
            fragment_ble_datagram(&too_big, 1, 256),
            Err(WireError::FrameTooLarge {
                len: 16_385,
                max: MAX_BLE_DATAGRAM_BYTES
            })
        ));

        // 3. Sub-minimum chunk request (< 20) clamps to 20 B payload per fragment.
        let p50: Vec<u8> = (0..50u8).collect();
        let frags_min = fragment_ble_datagram(&p50, 0x002A, 4).unwrap();
        assert_eq!(frags_min.len(), 3); // 20 + 20 + 10
        assert_eq!(&frags_min[0][..4], &[0x00, 0x2A, 0, 3]);
        assert_eq!(frags_min[0].len(), 4 + 20);
        assert_eq!(&frags_min[1][..4], &[0x00, 0x2A, 1, 3]);
        assert_eq!(frags_min[1].len(), 4 + 20);
        assert_eq!(&frags_min[2][..4], &[0x00, 0x2A, 2, 3]);
        assert_eq!(frags_min[2].len(), 4 + 10);

        // 4. Super-maximum chunk request (> 512) clamps to 512 B payload per fragment.
        let p1200 = vec![0x5Bu8; 1_200];
        let frags_max = fragment_ble_datagram(&p1200, 0xBEEF, 9_999).unwrap();
        assert_eq!(frags_max.len(), 3); // 512 + 512 + 176
        assert_eq!(frags_max[0].len(), 4 + 512);
        assert_eq!(frags_max[1].len(), 4 + 512);
        assert_eq!(frags_max[2].len(), 4 + 176);

        // 5. Exact 16,384 B payload at default 180 B auto-scales chunk to 256 B -> 64 fragments (matching ClosedStateMachineTest.kt:109!).
        let full_16k: Vec<u8> = (0..MAX_BLE_DATAGRAM_BYTES)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let frags_180 = fragment_ble_datagram(&full_16k, 42, DEFAULT_BLE_CHUNK_BYTES).unwrap();
        assert_eq!(frags_180.len(), MAX_BLE_FRAGMENTS);
        assert!(frags_180.iter().all(|f| f.len() == 4 + 256));

        // 6. Exact 16,384 B payload at 480 B GATT MTU produces 35 fragments (matching ClosedStateMachineTest.kt:120!).
        let sender = [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10];
        let gatt_frags = fragment_ble_gatt_datagram(&full_16k, 99, sender, 480).unwrap();
        assert_eq!(gatt_frags.len(), 35);
        assert!(gatt_frags.iter().all(|f| f.len() <= 12 + 480));
        let mut reassembler = BleDatagramReassembler::new();
        let mut got = None;
        for gf in gatt_frags.into_iter().rev() {
            if let Some((sid, data)) = reassembler.on_gatt_wire_frame(&gf, 1_000) {
                assert_eq!(sid, sender);
                got = Some(data);
            }
        }
        assert_eq!(got.as_deref(), Some(full_16k.as_slice()));
    }

    #[test]
    fn ble_reassembler_out_of_order_duplicate_idempotence_ttl_eviction_and_64_slot_memory_cap() {
        let mut reassembler = BleDatagramReassembler::new();
        let peer_a = 0x0123_4567_89AB_CDEFu64;
        let peer_b = 0xFEDC_BA98_7654_3210u64;

        // 1. Out-of-order + duplicate fragment idempotence.
        let payload: Vec<u8> = (0..1_100usize).map(|i| (i % 251) as u8).collect();
        let frags = fragment_ble_datagram(&payload, 7, DEFAULT_BLE_CHUNK_BYTES).unwrap();
        assert_eq!(frags.len(), 7);

        // Feed fragments in reverse order 6..=1, duplicating each fragment twice.
        for idx in (1..frags.len()).rev() {
            assert!(reassembler.on_fragment(peer_a, &frags[idx], 5_000).is_none());
            let bytes_before_dup = reassembler.buffered_bytes();
            let entries_before_dup = reassembler.active_entries();
            assert!(reassembler.on_fragment(peer_a, &frags[idx], 5_050).is_none());
            assert_eq!(reassembler.buffered_bytes(), bytes_before_dup);
            assert_eq!(reassembler.active_entries(), entries_before_dup);
        }
        assert_eq!(reassembler.active_entries(), 1);
        // Final missing fragment 0 completes reassembly and frees the slot!
        let done = reassembler
            .on_fragment(peer_a, &frags[0], 5_100)
            .expect("fragment 0 completes out-of-order datagram");
        assert_eq!(done, payload);
        assert_eq!(reassembler.active_entries(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);

        // 2. 10,000 ms TTL eviction: partial fragments older than >10,000 ms expire cleanly.
        let f_ttl = fragment_ble_datagram(&vec![0x77u8; 500], 88, 100).unwrap();
        assert!(reassembler.on_fragment(peer_a, &f_ttl[0], 10_000).is_none());
        assert_eq!(reassembler.active_entries(), 1);
        // At exact boundary +10,000 ms (20,000 ms), entry is still alive (`now - created == 10_000 <= 10_000`).
        assert!(reassembler.on_fragment(peer_a, &f_ttl[1], 20_000).is_none());
        assert_eq!(reassembler.active_entries(), 1);
        // At 20,001 ms (`now - created == 10_001 > 10,000`), entry expires before new fragment from peer_b is processed!
        assert!(reassembler.on_fragment(peer_b, &f_ttl[0], 20_001).is_none());
        assert_eq!(reassembler.active_entries(), 1); // peer_a expired, only peer_b remains
        reassembler.clear();
        assert_eq!(reassembler.active_entries(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);

        // 3. Bounded <= 64 concurrent slots & <= 64 * 16,384 B memory under partial-datagram flood!
        for msg_id in 0..100u16 {
            // Craft fragment 0 of a 2-fragment message carrying 8,192 B each.
            let mut f0 = Vec::with_capacity(4 + 8_192);
            f0.extend_from_slice(&msg_id.to_be_bytes());
            f0.push(0); // frag_idx = 0
            f0.push(2); // total_frags = 2
            f0.resize(4 + 8_192, (msg_id & 0xFF) as u8);
            assert!(reassembler.on_fragment(peer_a, &f0, 30_000).is_none());
            assert!(reassembler.active_entries() <= MAX_BLE_REASSEMBLY_ENTRIES);
            assert!(reassembler.buffered_bytes() <= MAX_BLE_REASSEMBLY_TOTAL_BYTES);
        }
        assert_eq!(reassembler.active_entries(), MAX_BLE_REASSEMBLY_ENTRIES);
        assert_eq!(reassembler.buffered_bytes(), MAX_BLE_REASSEMBLY_ENTRIES * 8_192);

        // Earliest 36 messages (0..36) were deterministically evicted; message 99 is still live and completes!
        let mut f1_for_0 = vec![0, 0, 1, 2];
        f1_for_0.resize(4 + 8_192, 0u8);
        assert!(reassembler.on_fragment(peer_a, &f1_for_0, 30_001).is_none());

        let mut f1_for_99 = Vec::with_capacity(4 + 8_192);
        f1_for_99.extend_from_slice(&99u16.to_be_bytes());
        f1_for_99.push(1);
        f1_for_99.push(2);
        f1_for_99.resize(4 + 8_192, 99u8);
        let completed_99 = reassembler
            .on_fragment(peer_a, &f1_for_99, 30_002)
            .expect("retained slot 99 completes");
        assert_eq!(completed_99.len(), 16_384);

        // 4. Malformed headers & cumulative > 16,384 B overflow attack drop cleanly without panic.
        assert!(reassembler.on_fragment(peer_a, &[0, 1, 0], 31_000).is_none()); // < 4 B
        assert!(reassembler.on_fragment(peer_a, &[0, 1, 0, 0, 0xAA], 31_000).is_none()); // total == 0
        assert!(reassembler.on_fragment(peer_a, &[0, 1, 0, 65, 0xAA], 31_000).is_none()); // total > 64
        assert!(reassembler.on_fragment(peer_a, &[0, 1, 2, 2, 0xAA], 31_000).is_none()); // idx >= total
        let mut big0 = vec![0x05, 0x05, 0, 2];
        big0.resize(4 + 10_000, 0x11);
        let mut big1 = vec![0x05, 0x05, 1, 2];
        big1.resize(4 + 10_000, 0x22);
        assert!(reassembler.on_fragment(peer_b, &big0, 32_000).is_none());
        // Second 10,000 B slice pushes slot over 16,384 B -> slot purged immediately!
        assert!(reassembler.on_fragment(peer_b, &big1, 32_001).is_none());
    }

    #[test]
    fn l2cap_length_prefixed_framer_4byte_be_segmented_coalesced_and_immediate_64kib_poison() {
        // 1. Encode validation: 0-byte and >65,536-byte frames rejected; 4-byte BE header verified.
        assert!(matches!(
            L2capLengthPrefixedFramer::encode_frame(&[]),
            Err(WireError::EnvelopeTooShort { len: 0, min: 1 })
        ));
        assert!(matches!(
            L2capLengthPrefixedFramer::encode_frame(&vec![0u8; MAX_L2CAP_FRAME_LEN + 1]),
            Err(WireError::FrameTooLarge {
                len: 65_537,
                max: MAX_L2CAP_FRAME_LEN
            })
        ));

        let m1 = b"first-l2cap-control-json".to_vec();
        let m2: Vec<u8> = (0..MAX_L2CAP_FRAME_LEN).map(|i| (i & 0xFF) as u8).collect();
        let m3 = vec![0x42u8; 1];

        let w1 = L2capLengthPrefixedFramer::encode_frame(&m1).unwrap();
        assert_eq!(&w1[..4], &(m1.len() as u32).to_be_bytes());
        let w2 = L2capLengthPrefixedFramer::encode_frame(&m2).unwrap();
        assert_eq!(&w2[..4], &[0x00, 0x01, 0x00, 0x00]); // 65,536 in big-endian
        let w3 = L2capLengthPrefixedFramer::encode_frame(&m3).unwrap();

        let mut stream = Vec::with_capacity(w1.len() + w2.len() + w3.len());
        stream.extend_from_slice(&w1);
        stream.extend_from_slice(&w2);
        stream.extend_from_slice(&w3);

        // 2. Byte-by-byte trickle across 4-byte BE header boundaries + irregular chunks.
        let mut framer = L2capLengthPrefixedFramer::new();
        let mut recovered = Vec::new();
        for &byte in &stream[..45] {
            recovered.extend(framer.push_bytes(&[byte]).unwrap());
            assert!(framer.buffered_bytes() <= L2CAP_LENGTH_PREFIX_BYTES + MAX_L2CAP_FRAME_LEN);
        }
        for chunk in stream[45..].chunks(4_093) {
            recovered.extend(framer.push_bytes(chunk).unwrap());
            assert!(framer.buffered_bytes() <= L2CAP_LENGTH_PREFIX_BYTES + MAX_L2CAP_FRAME_LEN);
        }
        assert_eq!(recovered, vec![m1.clone(), m2, m3.clone()]);
        assert_eq!(framer.buffered_bytes(), 0);
        assert!(!framer.is_poisoned());

        // 3. Coalesced multi-frame push in a single read slice.
        let mut both = w1.clone();
        both.extend_from_slice(&w3);
        assert_eq!(framer.ingest_bytes(&both).unwrap(), vec![m1, m3]);

        // 4. Oversized 4-byte big-endian prefix (e.g. 16 MiB = 0x0100_0000 or 65,537 = 0x0001_0001)
        //    is rejected IMMEDIATELY upon the 4th header byte with FrameTooLarge, poisoning the stream
        //    with ZERO buffered memory!
        assert!(framer.push_bytes(&[0x00, 0x01, 0x00]).unwrap().is_empty());
        assert_eq!(framer.buffered_bytes(), 3);
        assert!(matches!(
            framer.push_bytes(&[0x01, 0xAA, 0xBB, 0xCC]),
            Err(WireError::FrameTooLarge {
                len: 65_537,
                max: MAX_L2CAP_FRAME_LEN
            })
        ));
        assert!(framer.is_poisoned());
        assert_eq!(framer.buffered_bytes(), 0);

        // Subsequent pushes while poisoned fail closed immediately with StreamFramerPoisoned.
        assert!(matches!(
            framer.push_bytes(&w1),
            Err(WireError::StreamFramerPoisoned)
        ));
        assert_eq!(framer.buffered_bytes(), 0);

        // Explicit reset() restores clean framing.
        framer.reset();
        assert!(!framer.is_poisoned());
        assert_eq!(framer.push_bytes(&w1).unwrap().len(), 1);

        // 5. Zero-length prefix [0, 0, 0, 0] also poisons and fails closed immediately.
        assert!(matches!(
            framer.push_bytes(&[0, 0, 0, 0]),
            Err(WireError::EnvelopeTooShort { len: 0, min: 1 })
        ));
        assert!(framer.is_poisoned());
        assert_eq!(framer.buffered_bytes(), 0);
    }
}
