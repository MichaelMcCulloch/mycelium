// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error types for Layer 1 wire transport, framing, and somatic handshake gate.

use thiserror::Error;

/// Errors returned by `mycelium-wire` transport, framing, and handshake operations.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("cryptographic error: {0}")] Crypto(#[from] mycelium_crypto::CryptoError),
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
    #[error("bounded channel full; message shed")]
    ChannelFull,
    #[error("bounded channel closed")]
    ChannelClosed,
    #[error("frame size {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        len: usize,
        max: usize,
    },
    #[error("envelope too short: got {len} bytes, minimum {min} bytes")]
    EnvelopeTooShort {
        len: usize,
        min: usize,
    },
    #[error("invalid stealth envelope frame type: 0x{0:02x}")] InvalidFrameType(u8),
    #[error("invalid envelope padding length {pad_len} for {available} available bytes")]
    InvalidPadding {
        pad_len: usize,
        available: usize,
    },
    #[error("replay detected or counter outside 65,536-packet window: {0}")] ReplayDetected(u64),
    #[error("64-bit packet counter exhausted; session rotation required")]
    PacketCounterExhausted,
    #[error("AEAD authentication failed")]
    AeadAuthFailed,
    #[error("invalid QUIC Initial packet: {0}")] InvalidQuicHeader(&'static str),
    #[error("datagram is not a QUIC v1/v2 Initial packet")]
    NotQuicInitial,
    #[error("QUIC Initial decryption failed")]
    QuicDecryptFailed,
    #[error("invalid TLS 1.3 ClientHello: {0}")] InvalidTlsClientHello(&'static str),
    #[error("invalid QUIC Initial target size {size}: expected {min}..={max}")]
    InvalidTargetSize {
        size: usize,
        min: usize,
        max: usize,
    },
    #[error("invalid Shadow-TLS v3 record: {0}")] ShadowTlsRecordInvalid(&'static str),
    #[error("SIP022 authentication failed; connection drained")]
    Sip022AuthFailed,
    #[error("invalid somatic handshake header: {0}")] SomaticHeaderInvalid(&'static str),
    #[error("source prefix is quarantined under het-loci programmed cell death")]
    PrefixQuarantined,
    #[error("handshake timestamp outside allowed clock skew window")]
    ClockSkewOutOfRange,
    #[error("duplicate handshake replay within 600 s retention window for handshake 0x{handshake_id:016x}")]
    HandshakeReplay {
        handshake_id: u64,
        init_peer_id: [u8; 32],
    },
    #[error("chunk manifest tag verification failed")]
    InvalidChunkManifestTag,
    #[error("unknown or expired somatic handshake_id")]
    UnknownHandshakeId,
    #[error("chunk index {idx} out of range for total_chunks {total}")]
    ChunkIndexOutOfRange {
        idx: u8,
        total: u8,
    },
    #[error("duplicate handshake chunk index {0}")] DuplicateChunk(u8),
    #[error("256-slot somatic reassembly ring is full")]
    ReassemblyRingFull,
    #[error("unsupported cryptographic suite: 0x{0:02x}")] UnsupportedSuite(u8),
    #[error("ERR_SUITE_DEPRECATED: suite 0xFF is prohibited")]
    SuiteDeprecated,
    #[error("invalid handshake key material: {0}")] InvalidKeyMaterial(&'static str),
    #[error("het-loci post-fusion authentication failed; prefix quarantined for 1,800 s")]
    HetLociAuthFailed,
    #[error("length-prefixed L2CAP stream framer is poisoned after an invalid frame header")]
    StreamFramerPoisoned,
}
