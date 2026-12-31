// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 4 (`mycelium-netstack`).

use mycelium_crypto::PeerId;
use mycelium_trust::DampCert;

/// Reason for instant `< 1 ms` `PermanentPlug` turgor-rupture occlusion.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TurgorRuptureReason {
    ZstdBomb,
    ControlFrameCeilingExceeded,
    BaoIntegrityFailure,
}

/// Woronin septal pore state for a peer session.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeptalState {
    Open,
    ReversiblePlug {
        reopen_at_ms: u64,
    },
    PermanentPlug {
        reason: TurgorRuptureReason,
    },
}

impl SeptalState {
    /// Return `true` iff the pore is [`SeptalState::Open`].
    #[must_use]
    pub const fn is_open(self) -> bool { matches!(self, Self::Open) }
    /// Return `true` iff the pore is [`SeptalState::ReversiblePlug`].
    #[must_use]
    pub const fn is_reversible_plug(self) -> bool {
        matches!(self, Self::ReversiblePlug { .. })
    }
    /// Return `true` iff the pore is [`SeptalState::PermanentPlug`].
    #[must_use]
    pub const fn is_permanent_plug(self) -> bool {
        matches!(self, Self::PermanentPlug { .. })
    }
}

/// Errors produced by the Woronin septal pore controller, 512-frame slab pool, and MYCBAO11 verifier.
#[derive(Debug, thiserror::Error)]
pub enum NetstackError {
    #[error("global 512-frame netstack slab pool exhausted")]
    SlabPoolExhausted,
    #[error("peer {peer_id:?} exceeded per-peer slab quota ({held}/{cap} frames)")]
    PeerSlabQuotaExceeded {
        peer_id: PeerId,
        held: usize,
        cap: usize,
    },
    #[error("peer {peer_id:?} septal pore occluded: {state:?}")]
    PeerOccluded {
        peer_id: PeerId,
        state: SeptalState,
    },
    #[error("peer {peer_id:?} exceeded HTTP/2 stream cap ({open_streams}/{cap})")]
    Http2StreamCapExceeded {
        peer_id: PeerId,
        open_streams: usize,
        cap: usize,
    },
    #[error("peer {peer_id:?} exceeded TCP sequence gap cap ({gaps}/{cap})")]
    TcpGapCapExceeded {
        peer_id: PeerId,
        gaps: usize,
        cap: usize,
    },
    #[error(
        "turgor rupture ({reason:?}): zstd decompression bomb (compressed={compressed_bytes} B, decompressed>={decompressed_bytes} B, limit={max_allowed} B)"
    )]
    ZstdBombDetected {
        reason: TurgorRuptureReason,
        compressed_bytes: usize,
        decompressed_bytes: usize,
        max_allowed: usize,
    },
    #[error("zstd control-frame decode error: {0}")] ZstdDecodeError(String),
    #[error("invalid MYCBAO11 header: {0}")] InvalidMycBao11Header(String),
    #[error("MYCBAO11 validated encode error: {0}")] BaoEncodeError(String),
    #[error("MYCBAO11 Bao integrity failure: {reason}")]
    BaoIntegrityFailure {
        reason: String,
        damp_cert: Option<Box<DampCert>>,
    },
    #[error("malformed packet (len={len}, mtu={mtu})")]
    MalformedIpv6Packet {
        len: usize,
        mtu: usize,
    },
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
}
