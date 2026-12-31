// SPDX-License-Identifier: AGPL-3.0-or-later
//! Woronin-Body ATP `SeptalPoreController`, Streaming `ruzstd` Bomb Guard, and
//! `MYCBAO11` Integrity Verifier backed by [`VerifiedSeptalNetstackMachine`].

use std::io::{Cursor, Read};

use bao_tree::io::outboard::{EmptyOutboard, PostOrderMemOutboard};
use bao_tree::io::sync::{WriteAt, decode_ranges, encode_ranges_validated};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use mycelium_crypto::PeerId;
use mycelium_trust::{DampCert, SignedBaoManifest, SignedDeliveryReceipt};

pub use crate::error::{NetstackError, SeptalState, TurgorRuptureReason};
use crate::slab512::NetstackSlabPool;
use crate::verified_netstack::{
    SEPTAL_PHASE_OPEN, SEPTAL_PHASE_REVERSIBLE_PLUG, TURGOR_BAO_FAILURE, TURGOR_CONTROL_CEILING,
    TURGOR_ZSTD_BOMB, UlaIpv6AntiSpoofWitness, VerifiedSeptalNetstackMachine,
    verify_inner_ipv6_ingress_anti_spoof,
};

pub use crate::verified_netstack::{
    ATP_DRAIN_PER_KIB_TICK, ATP_INITIAL, ATP_MAX, ATP_SYNTHESIS_PER_BYTE,
    CONTROL_FRAME_MAX_BYTES, MAX_PEER_HTTP2_STREAMS, MAX_PEER_RX_FRAMES, MAX_PEER_TCP_GAPS,
    OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB, REVERSIBLE_PLUG_COOLDOWN_MS, ZSTD_MAX_EXPANSION_RATIO,
    osmotic_turgor_atp_drain,
};

/// Streaming read chunk size (`4 KiB`) used by the `ruzstd` decompression bomb guard.
pub const ZSTD_GUARD_CHUNK_BYTES: usize = 4_096;

pub use mycelium_vault::{
    MYCBAO11_CHUNK_GROUP_BYTES, MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC,
    MYCBAO11_MAX_TOTAL_LEN,
};

/// Outcome of a single `100 ms` metabolic tick on [`SeptalPoreController`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TickOutcome {
    pub state: SeptalState,
    pub atp_balance: u32,
    pub reclaimed_frames: usize,
}

const fn rupture_code_from_reason(reason: TurgorRuptureReason) -> u8 {
    match reason {
        TurgorRuptureReason::ZstdBomb => TURGOR_ZSTD_BOMB,
        TurgorRuptureReason::ControlFrameCeilingExceeded => TURGOR_CONTROL_CEILING,
        TurgorRuptureReason::BaoIntegrityFailure => TURGOR_BAO_FAILURE,
    }
}

const fn reason_from_rupture_code(code: u8) -> TurgorRuptureReason {
    match code {
        TURGOR_ZSTD_BOMB => TurgorRuptureReason::ZstdBomb,
        TURGOR_CONTROL_CEILING => TurgorRuptureReason::ControlFrameCeilingExceeded,
        _ => TurgorRuptureReason::BaoIntegrityFailure,
    }
}

/// Per-peer Woronin-Body ATP metabolic controller and 512-frame slab admission gate,
/// backed directly by [`VerifiedSeptalNetstackMachine`].
#[derive(Clone, Debug)]
pub struct SeptalPoreController {
    peer_id: PeerId,
    machine: VerifiedSeptalNetstackMachine,
    slab_pool: Option<NetstackSlabPool>,
}

impl SeptalPoreController {
    /// Construct an open [`SeptalPoreController`] initialized to `ATP_INITIAL = 1,000,000`.
    #[must_use]
    pub fn new(peer_id: PeerId) -> Self {
        Self {
            peer_id,
            machine: VerifiedSeptalNetstackMachine::new(),
            slab_pool: None,
        }
    }

    /// Construct an open [`SeptalPoreController`] bound to a [`NetstackSlabPool`].
    #[must_use]
    pub fn with_slab_pool(peer_id: PeerId, slab_pool: NetstackSlabPool) -> Self {
        Self {
            peer_id,
            machine: VerifiedSeptalNetstackMachine::new(),
            slab_pool: Some(slab_pool),
        }
    }

    /// Peer identity guarded by this controller.
    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Read-only view of the underlying single-AST [`VerifiedSeptalNetstackMachine`].
    #[must_use]
    pub const fn machine(&self) -> &VerifiedSeptalNetstackMachine {
        &self.machine
    }

    /// Current [`SeptalState`].
    #[must_use]
    pub fn state(&self) -> SeptalState {
        match self.machine.phase_tag() {
            SEPTAL_PHASE_OPEN => SeptalState::Open,
            SEPTAL_PHASE_REVERSIBLE_PLUG => SeptalState::ReversiblePlug {
                reopen_at_ms: self.machine.reopen_at_ms(),
            },
            _ => SeptalState::PermanentPlug {
                reason: reason_from_rupture_code(self.machine.rupture_code()),
            },
        }
    }

    /// Returns `true` iff [`SeptalState::Open`].
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.machine.is_open()
    }

    /// Current Woronin ATP balance (`0..=4,000,000`; strictly `0` when occluded).
    #[must_use]
    pub fn atp_balance(&self) -> u32 {
        self.machine.atp_balance()
    }

    /// Number of RX slab frames currently tracked as held (`0..=64`; strictly `0` when occluded).
    #[must_use]
    pub fn held_frames(&self) -> usize {
        self.machine.peer_frames()
    }

    /// Free frames remaining in the 512-frame slab conservation view.
    #[must_use]
    pub fn free_frames(&self) -> usize {
        self.machine.free_frames()
    }

    /// Frames held by other peers in the 512-frame slab conservation view.
    #[must_use]
    pub fn other_peers_frames(&self) -> usize {
        self.machine.other_peers_frames()
    }

    /// Number of active TCP out-of-order sequence gaps (`0..=8`; strictly `0` when occluded).
    #[must_use]
    pub fn tcp_gaps(&self) -> usize {
        self.machine.tcp_gaps()
    }

    /// Number of active concurrent HTTP/2 streams (`0..=8`; strictly `0` when occluded).
    #[must_use]
    pub fn http2_streams(&self) -> usize {
        self.machine.h2_streams()
    }

    /// Returns `true` iff an active `100 ms` metabolic tick is needed (`Open && ooo_pinned_bytes > 0`).
    #[must_use]
    pub fn needs_metabolic_tick(&self) -> bool {
        self.machine.needs_metabolic_tick()
    }

    fn ensure_open(&self) -> Result<(), NetstackError> {
        if !self.is_open() {
            return Err(NetstackError::PeerOccluded {
                peer_id: self.peer_id,
                state: self.state(),
            });
        }
        Ok(())
    }

    fn sync_pool_view(&mut self) {
        if let Some(ref pool) = self.slab_pool {
            let pool_other = pool
                .in_use_frames()
                .saturating_sub(pool.peer_frame_count(&self.peer_id));
            let _ = self.machine.sync_other_peers_frames(pool_other);
        }
    }

    /// Pure allocation-free ATP credit returning `None` if occluded.
    pub fn try_credit_contiguous_delivery(&mut self, verified_bytes: usize) -> Option<u32> {
        self.machine.try_credit_contiguous_delivery(verified_bytes)
    }

    /// Credit `+4 ATP/byte` for contiguous, verified in-order payload delivery.
    pub fn credit_contiguous_delivery(&mut self, verified_bytes: usize) -> Result<u32, NetstackError> {
        self.ensure_open()?;
        Ok(self
            .try_credit_contiguous_delivery(verified_bytes)
            .expect("open pore checked above"))
    }

    /// Mint a Law-III [`UlaIpv6AntiSpoofWitness`] for `src_ipv6` against this controller's peer.
    #[must_use]
    pub fn mint_ula_anti_spoof_witness(
        &self,
        src_ipv6: &[u8; 16],
    ) -> Option<UlaIpv6AntiSpoofWitness> {
        UlaIpv6AntiSpoofWitness::try_verify(src_ipv6, &self.peer_id.0)
    }

    /// Law-III witness-gated inner IPv6 RX frame admission (`<= 64`/peer, `sum + free == 512`).
    pub fn admit_verified_ipv6_rx_frame(&mut self, src_ipv6: &[u8; 16]) -> Result<(), NetstackError> {
        self.ensure_open()?;
        let witness = self.mint_ula_anti_spoof_witness(src_ipv6).ok_or(
            NetstackError::MalformedIpv6Packet {
                len: src_ipv6.len(),
                mtu: crate::slab512::NETSTACK_MTU,
            },
        )?;
        self.sync_pool_view();
        let cur = self.held_frames();
        if cur >= MAX_PEER_RX_FRAMES {
            return Err(NetstackError::PeerSlabQuotaExceeded {
                peer_id: self.peer_id,
                held: cur,
                cap: MAX_PEER_RX_FRAMES,
            });
        }
        if !self.machine.admit_verified_packet(witness) {
            return Err(NetstackError::SlabPoolExhausted);
        }
        Ok(())
    }

    /// Admit one RX slab frame up to `MAX_PEER_RX_FRAMES = 64`.
    pub fn admit_rx_frame(&mut self) -> Result<(), NetstackError> {
        self.ensure_open()?;
        self.sync_pool_view();
        let cur = self.held_frames();
        if cur >= MAX_PEER_RX_FRAMES {
            return Err(NetstackError::PeerSlabQuotaExceeded {
                peer_id: self.peer_id,
                held: cur,
                cap: MAX_PEER_RX_FRAMES,
            });
        }
        if !self.machine.allocate_slab_frame() {
            return Err(NetstackError::SlabPoolExhausted);
        }
        Ok(())
    }

    /// Release one RX slab frame upon normal consumption.
    pub fn release_rx_frame(&mut self) {
        let _ = self.machine.release_slab_frame();
    }

    /// Pure allocation-free TCP gap admission (`<= 8`).
    pub fn try_admit_tcp_gap(&mut self) -> bool {
        self.machine.try_admit_tcp_gap()
    }

    /// Admit one TCP out-of-order sequence gap up to `MAX_PEER_TCP_GAPS = 8`.
    pub fn admit_tcp_gap(&mut self) -> Result<(), NetstackError> {
        self.ensure_open()?;
        if !self.try_admit_tcp_gap() {
            return Err(NetstackError::TcpGapCapExceeded {
                peer_id: self.peer_id,
                gaps: self.tcp_gaps(),
                cap: MAX_PEER_TCP_GAPS,
            });
        }
        Ok(())
    }

    /// Release one TCP sequence gap once filled.
    pub fn release_tcp_gap(&mut self) {
        let _ = self.machine.release_tcp_gap();
    }

    /// Set exact active TCP out-of-order sequence gaps (rejecting `> 8`).
    pub fn set_tcp_gaps(&mut self, gaps: usize) -> Result<(), NetstackError> {
        self.ensure_open()?;
        if !self.machine.try_set_tcp_gaps(gaps) {
            return Err(NetstackError::TcpGapCapExceeded {
                peer_id: self.peer_id,
                gaps,
                cap: MAX_PEER_TCP_GAPS,
            });
        }
        Ok(())
    }

    /// Pure allocation-free HTTP/2 stream admission (`<= 8`).
    pub fn try_admit_http2_stream(&mut self) -> bool {
        self.machine.try_admit_http2_stream()
    }

    /// Admit one concurrent HTTP/2 stream up to `MAX_PEER_HTTP2_STREAMS = 8`.
    pub fn admit_http2_stream(&mut self) -> Result<(), NetstackError> {
        self.ensure_open()?;
        if !self.try_admit_http2_stream() {
            return Err(NetstackError::Http2StreamCapExceeded {
                peer_id: self.peer_id,
                open_streams: self.http2_streams(),
                cap: MAX_PEER_HTTP2_STREAMS,
            });
        }
        Ok(())
    }

    /// Release one closed HTTP/2 stream.
    pub fn release_http2_stream(&mut self) {
        let _ = self.machine.release_http2_stream();
    }

    /// Occlude into [`SeptalState::ReversiblePlug`] with a `300 s` cooldown (absorbing into
    /// `PermanentPlug` if already ruptured) and reclaim all peer frames.
    pub fn trigger_reversible_plug(&mut self, now_ms: u64) -> usize {
        if self.state().is_permanent_plug() {
            return 0;
        }
        let tracked = self.machine.trigger_reversible_plug(now_ms);
        if let Some(ref pool) = self.slab_pool {
            let pool_reclaimed = pool.reclaim_all_for_peer(&self.peer_id);
            pool_reclaimed.max(tracked)
        } else {
            tracked
        }
    }

    /// Occlude immediately (`< 1 ms`) into [`SeptalState::PermanentPlug`] and reclaim all peer frames.
    pub fn trigger_permanent_plug(&mut self, reason: TurgorRuptureReason) -> usize {
        let tracked = self
            .machine
            .trigger_permanent_plug(rupture_code_from_reason(reason));
        if let Some(ref pool) = self.slab_pool {
            let pool_reclaimed = pool.reclaim_all_for_peer(&self.peer_id);
            pool_reclaimed.max(tracked)
        } else {
            tracked
        }
    }

    /// Attempt to reopen a [`SeptalState::ReversiblePlug`] once `now_ms >= reopen_at_ms`.
    pub fn try_reopen(&mut self, now_ms: u64) -> bool {
        self.machine.try_reopen(now_ms)
    }

    /// Execute one `100 ms` metabolic tick without external pool osmotic pressure.
    pub fn tick_100ms(
        &mut self,
        now_ms: u64,
        ooo_pinned_bytes: usize,
        contiguous_bytes: usize,
    ) -> TickOutcome {
        self.tick_with_osmotic_pressure(now_ms, ooo_pinned_bytes, contiguous_bytes, 0, 1)
    }

    /// Execute one `100 ms` metabolic tick incorporating quadratic global osmotic turgor,
    /// automatically reopening an expired [`SeptalState::ReversiblePlug`] once cooldown elapses.
    pub fn tick_with_osmotic_pressure(
        &mut self,
        now_ms: u64,
        ooo_pinned_bytes: usize,
        contiguous_bytes: usize,
        global_pinned_frames: usize,
        global_max_frames: usize,
    ) -> TickOutcome {
        let was_open = self.is_open();
        let step = self.machine.step_metabolic_tick(
            now_ms,
            ooo_pinned_bytes,
            contiguous_bytes,
            global_pinned_frames,
            global_max_frames,
        );
        let reclaimed_frames = if (was_open || step.reclaimed_frames > 0)
            && self.state().is_reversible_plug()
        {
            if let Some(ref pool) = self.slab_pool {
                pool.reclaim_all_for_peer(&self.peer_id)
                    .max(step.reclaimed_frames)
            } else {
                step.reclaimed_frames
            }
        } else {
            step.reclaimed_frames
        };
        TickOutcome {
            state: self.state(),
            atp_balance: step.atp_balance,
            reclaimed_frames,
        }
    }

    /// Execute one `100 ms` metabolic tick automatically sampling global slab occupancy.
    pub fn tick_100ms_with_pool_osmotic_pressure(
        &mut self,
        now_ms: u64,
        ooo_pinned_bytes: usize,
        contiguous_bytes: usize,
    ) -> TickOutcome {
        self.sync_pool_view();
        let (global_used, global_cap) = match self.slab_pool {
            Some(ref pool) => (pool.in_use_frames(), pool.capacity()),
            None => (0, 1),
        };
        self.tick_with_osmotic_pressure(
            now_ms,
            ooo_pinned_bytes,
            contiguous_bytes,
            global_used,
            global_cap,
        )
    }

    /// Pure turgor-rupture predicate used by production guards and Kani verification.
    pub fn check_turgor_rupture_bounds(
        &mut self,
        compressed_bytes: usize,
        decompressed_bytes: usize,
        bao_chunk_valid: bool,
    ) -> Option<TurgorRuptureReason> {
        let (code, _) = self.machine.check_and_apply_turgor_rupture(
            compressed_bytes,
            decompressed_bytes,
            bao_chunk_valid,
        );
        match code {
            TURGOR_ZSTD_BOMB => {
                if let Some(ref pool) = self.slab_pool {
                    let _ = pool.reclaim_all_for_peer(&self.peer_id);
                }
                Some(TurgorRuptureReason::ZstdBomb)
            }
            TURGOR_CONTROL_CEILING => {
                if let Some(ref pool) = self.slab_pool {
                    let _ = pool.reclaim_all_for_peer(&self.peer_id);
                }
                Some(TurgorRuptureReason::ControlFrameCeilingExceeded)
            }
            TURGOR_BAO_FAILURE => {
                if let Some(ref pool) = self.slab_pool {
                    let _ = pool.reclaim_all_for_peer(&self.peer_id);
                }
                Some(TurgorRuptureReason::BaoIntegrityFailure)
            }
            _ => None,
        }
    }

    /// Verify inner IPv6 `fd4d:7963::/32` source anti-spoofing while the septal pore is open.
    #[must_use]
    pub fn verify_inner_ipv6_ingress(&self, src_ipv6: &[u8; 16]) -> bool {
        verify_inner_ipv6_ingress_anti_spoof(src_ipv6, &self.peer_id.0, self.is_open())
    }
}

/// Pure-Rust incremental `ruzstd` control-frame decompression bomb guard.
pub fn decompress_control_zstd_guarded(
    controller: &mut SeptalPoreController,
    compressed: &[u8],
) -> Result<Vec<u8>, NetstackError> {
    controller.ensure_open()?;
    if compressed.is_empty() {
        return Err(NetstackError::ZstdDecodeError(
            "empty zstd control frame".to_string(),
        ));
    }
    let ratio_limit = compressed.len().saturating_mul(ZSTD_MAX_EXPANSION_RATIO);
    let max_allowed = ratio_limit.min(CONTROL_FRAME_MAX_BYTES);
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(Cursor::new(compressed))
        .map_err(|e| NetstackError::ZstdDecodeError(e.to_string()))?;
    let mut out = Vec::new();
    let mut chunk = [0u8; ZSTD_GUARD_CHUNK_BYTES];
    loop {
        let remaining = max_allowed.saturating_sub(out.len());
        let read_cap = remaining.saturating_add(1).min(chunk.len());
        let n = decoder
            .read(&mut chunk[..read_cap])
            .map_err(|e| NetstackError::ZstdDecodeError(e.to_string()))?;
        if n == 0 {
            break;
        }
        let next_total = out.len().saturating_add(n);
        if next_total > max_allowed {
            let reason = TurgorRuptureReason::ZstdBomb;
            controller.trigger_permanent_plug(reason);
            return Err(NetstackError::ZstdBombDetected {
                reason,
                compressed_bytes: compressed.len(),
                decompressed_bytes: next_total,
                max_allowed,
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Pure allocation-free `MYCBAO11` 16-byte header encoder.
#[must_use]
pub fn encode_mycbao11_header_raw(total_len: u64) -> Option<[u8; MYCBAO11_HEADER_LEN]> {
    if total_len > MYCBAO11_MAX_TOTAL_LEN {
        return None;
    }
    let mut hdr = [0u8; MYCBAO11_HEADER_LEN];
    hdr[0..8].copy_from_slice(&MYCBAO11_MAGIC);
    let le = total_len.to_le_bytes();
    hdr[8..15].copy_from_slice(&le[0..7]);
    hdr[15] = MYCBAO11_CHUNK_LOG;
    Some(hdr)
}

/// Pure allocation-free `MYCBAO11` 16-byte header decoder (`chunk_log == 4`).
#[must_use]
pub fn decode_mycbao11_header_raw(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < MYCBAO11_HEADER_LEN
        || bytes[0..8] != MYCBAO11_MAGIC
        || bytes[15] != MYCBAO11_CHUNK_LOG
    {
        return None;
    }
    let mut le = [0u8; 8];
    le[0..7].copy_from_slice(&bytes[8..15]);
    Some(u64::from_le_bytes(le))
}

/// Encode the 16-byte `MYCBAO11` wire header.
pub fn encode_mycbao11_header(total_len: u64) -> Result<[u8; MYCBAO11_HEADER_LEN], NetstackError> {
    encode_mycbao11_header_raw(total_len).ok_or_else(|| {
        NetstackError::InvalidMycBao11Header(format!(
            "total_len {total_len} exceeds 56-bit ceiling {MYCBAO11_MAX_TOTAL_LEN}"
        ))
    })
}

/// Decode and validate the 16-byte `MYCBAO11` wire header, returning `total_len` (`u56` LE).
pub fn decode_mycbao11_header(bytes: &[u8]) -> Result<u64, NetstackError> {
    if bytes.len() < MYCBAO11_HEADER_LEN {
        return Err(NetstackError::InvalidMycBao11Header(format!(
            "header too short: {} < {MYCBAO11_HEADER_LEN}",
            bytes.len()
        )));
    }
    if bytes[0..8] != MYCBAO11_MAGIC {
        return Err(NetstackError::InvalidMycBao11Header(
            "magic mismatch (expected MYCBAO11)".to_string(),
        ));
    }
    if bytes[15] != MYCBAO11_CHUNK_LOG {
        return Err(NetstackError::InvalidMycBao11Header(format!(
            "invalid chunk_log {} (expected {MYCBAO11_CHUNK_LOG})",
            bytes[15]
        )));
    }
    Ok(decode_mycbao11_header_raw(bytes).expect("validated above"))
}

fn byte_range_to_chunk_ranges(
    total_len: u64,
    range: Option<(u64, u64)>,
) -> Result<(u64, u64, u64, ChunkRanges), NetstackError> {
    match range {
        None => Ok((0, total_len, 0, ChunkRanges::all())),
        Some((start, end)) => {
            if start > end || end > total_len {
                return Err(NetstackError::BaoEncodeError(format!(
                    "invalid byte range ({start}..{end}) for total_len={total_len}"
                )));
            }
            if start == end {
                return Ok((start, end, start, ChunkRanges::empty()));
            }
            let start_chunk = ChunkNum(start / 1_024);
            let end_chunk = ChunkNum(end.div_ceil(1_024));
            let base_offset = (start / 16_384) * 16_384;
            Ok((
                start,
                end,
                base_offset,
                ChunkRanges::from(start_chunk..end_chunk),
            ))
        }
    }
}

/// Sender-side validated `MYCBAO11` encoder.
pub fn encode_mycbao11_validated(
    data: &[u8],
    range: Option<(u64, u64)>,
) -> Result<([u8; 32], Vec<u8>), NetstackError> {
    let block_size = BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG);
    let outboard = PostOrderMemOutboard::create(data, block_size);
    let root = *outboard.root.as_bytes();
    let wire = encode_mycbao11_validated_with_outboard(data, &outboard, range)?;
    Ok((root, wire))
}

/// Sender-side validated `MYCBAO11` encoder against a caller-supplied [`PostOrderMemOutboard`].
pub fn encode_mycbao11_validated_with_outboard(
    data: &[u8],
    outboard: &PostOrderMemOutboard,
    range: Option<(u64, u64)>,
) -> Result<Vec<u8>, NetstackError> {
    if outboard.tree.block_size() != BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG) {
        return Err(NetstackError::BaoEncodeError(
            "outboard block_size must use chunk_log=4 (16 KiB)".to_string(),
        ));
    }
    let total_len = data.len() as u64;
    if outboard.tree.size() != total_len {
        return Err(NetstackError::BaoEncodeError(format!(
            "outboard size {} != data len {total_len}",
            outboard.tree.size()
        )));
    }
    let (_, _, _, chunk_ranges) = byte_range_to_chunk_ranges(total_len, range)?;
    let header = encode_mycbao11_header(total_len)?;
    let mut wire = Vec::with_capacity(MYCBAO11_HEADER_LEN + data.len());
    wire.extend_from_slice(&header);
    encode_ranges_validated(data, outboard, &chunk_ranges, &mut wire)
        .map_err(|e| NetstackError::BaoEncodeError(e.to_string()))?;
    Ok(wire)
}

/// Cryptographic evidence bundle supplied by a receiver when a remote peer delivers corrupted Bao chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorruptedDeliveryEvidence {
    pub accused_peer_id: PeerId,
    pub accused_suite_id: u8,
    pub accused_sig_vk: Vec<u8>,
    pub owner_suite_id: u8,
    pub owner_sig_vk: Vec<u8>,
    pub signed_bao_manifest: SignedBaoManifest,
    pub signed_delivery_receipt: SignedDeliveryReceipt,
    pub delivered_chunk_bytes: Vec<u8>,
    pub encoded_bao_slice_proof: Vec<u8>,
}

impl CorruptedDeliveryEvidence {
    /// Build and verify a [`DampCert::CorruptedBaoDelivery`].
    #[must_use]
    pub fn into_verified_damp_cert(self) -> Option<DampCert> {
        let cert = DampCert::CorruptedBaoDelivery {
            accused_peer_id: self.accused_peer_id,
            accused_suite_id: self.accused_suite_id,
            accused_sig_vk: self.accused_sig_vk,
            owner_suite_id: self.owner_suite_id,
            owner_sig_vk: self.owner_sig_vk,
            signed_bao_manifest: self.signed_bao_manifest,
            signed_delivery_receipt: self.signed_delivery_receipt,
            delivered_chunk_bytes: self.delivered_chunk_bytes,
            encoded_bao_slice_proof: self.encoded_bao_slice_proof,
        };
        if cert.verify_damp_cert().is_ok() {
            Some(cert)
        } else {
            None
        }
    }
}

struct RangeWriteTarget {
    base_offset: u64,
    data: Vec<u8>,
}

impl WriteAt for RangeWriteTarget {
    fn write_at(&mut self, pos: u64, buf: &[u8]) -> std::io::Result<usize> {
        let rel = pos.checked_sub(self.base_offset).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "write offset precedes range base_offset",
            )
        })?;
        let rel_usize = usize::try_from(rel).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset overflow")
        })?;
        let end = rel_usize.saturating_add(buf.len());
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[rel_usize..end].copy_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Receiver-side `MYCBAO11` decoder and 16 KiB `bao-tree` verifier.
pub fn decode_mycbao11_verified(
    controller: &mut SeptalPoreController,
    expected_root: &[u8; 32],
    wire_bytes: &[u8],
    range: Option<(u64, u64)>,
    proof_bundle: Option<CorruptedDeliveryEvidence>,
) -> Result<Vec<u8>, NetstackError> {
    controller.ensure_open()?;
    let total_len = match decode_mycbao11_header(wire_bytes) {
        Ok(len) => len,
        Err(err) => {
            controller.trigger_permanent_plug(TurgorRuptureReason::BaoIntegrityFailure);
            return Err(err);
        }
    };
    let (start_byte, end_byte, base_offset, chunk_ranges) =
        byte_range_to_chunk_ranges(total_len, range)?;
    if start_byte == end_byte {
        return Ok(Vec::new());
    }
    let tree = BaoTree::new(total_len, BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG));
    let outboard = EmptyOutboard {
        tree,
        root: bao_tree::blake3::Hash::from(*expected_root),
    };
    let mut target = RangeWriteTarget {
        base_offset,
        data: Vec::new(),
    };
    let encoded_body = &wire_bytes[MYCBAO11_HEADER_LEN..];
    if let Err(err) = decode_ranges(
        Cursor::new(encoded_body),
        &chunk_ranges,
        &mut target,
        outboard,
    ) {
        controller.trigger_permanent_plug(TurgorRuptureReason::BaoIntegrityFailure);
        let damp_cert = proof_bundle
            .and_then(CorruptedDeliveryEvidence::into_verified_damp_cert)
            .map(Box::new);
        return Err(NetstackError::BaoIntegrityFailure {
            reason: err.to_string(),
            damp_cert,
        });
    }
    let rel_start = (start_byte - base_offset) as usize;
    let rel_end = (end_byte - base_offset) as usize;
    if target.data.len() < rel_end {
        controller.trigger_permanent_plug(TurgorRuptureReason::BaoIntegrityFailure);
        let damp_cert = proof_bundle
            .and_then(CorruptedDeliveryEvidence::into_verified_damp_cert)
            .map(Box::new);
        return Err(NetstackError::BaoIntegrityFailure {
            reason: format!(
                "decoded byte span {} smaller than expected range end {}",
                target.data.len(),
                rel_end
            ),
            damp_cert,
        });
    }
    let verified = target.data[rel_start..rel_end].to_vec();
    let _ = controller.credit_contiguous_delivery(verified.len());
    Ok(verified)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::slab512::NETSTACK_SLAB_CAPACITY;

    #[kani::proof]
    fn prove_osmotic_turgor_atp_drain_monotone_and_bounded() {
        assert_eq!(osmotic_turgor_atp_drain(0, 512, 512), 0);
        assert_eq!(osmotic_turgor_atp_drain(80, 0, NETSTACK_SLAB_CAPACITY), 1_280);
        assert_eq!(osmotic_turgor_atp_drain(80, 512, NETSTACK_SLAB_CAPACITY), 6_400);
        let samples = [0usize, 1, 64, 256, 511, NETSTACK_SLAB_CAPACITY];
        let i: usize = kani::any();
        let j: usize = kani::any();
        kani::assume(i <= j && j < samples.len());
        let d1 = osmotic_turgor_atp_drain(80, samples[i], NETSTACK_SLAB_CAPACITY);
        let d2 = osmotic_turgor_atp_drain(80, samples[j], NETSTACK_SLAB_CAPACITY);
        assert!(d1 <= d2 && d2 <= 80 * 80);
    }
}
