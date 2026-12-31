// SPDX-License-Identifier: AGPL-3.0-or-later
//! Three-Checkpoint Syncytial Anastomosis Gate (Section 5.3).

use core::convert::TryFrom;
use mycelium_crypto::{
    DirtyX25519Keypair, SharedSecret, SuiteId, decode_elligator2_representative,
    derive_key, dirty_x25519_dh, keyed_mac, substrate_for_suite, xchacha20_poly1305_decrypt,
    xchacha20_poly1305_encrypt,
};
use rand::RngExt;
use rand::rngs::SysRng;
use rand_core::{Rng, TryRng, UnwrapErr};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{
    HandshakeReplayTracker, MAX_HANDSHAKE_CHUNK_BYTES, MAX_OUTER_UDP_PAYLOAD,
    STEALTH_ENVELOPE_OVERHEAD_WITH_EIH,
};
use crate::error::WireError;
use crate::verified_wire;

/// Somatic handshake gate error alias pointing directly to [`WireError`].
pub type GateError = WireError;

/// Exact fixed byte length of the somatic Chunk 0 header (`140` B).
pub const SOMATIC_CHUNK0_HEADER_LEN: usize = 140;

/// Exact fixed byte length of subsequent chunk `k >= 1` headers (`12` B).
pub const SOMATIC_SUBSEQUENT_HEADER_LEN: usize = 12;

/// Maximum PQ ciphertext/key slice per subsequent chunk (`1,180 - 12 = 1,168` B).
pub const SOMATIC_MAX_SLICE_BYTES: usize = MAX_HANDSHAKE_CHUNK_BYTES - SOMATIC_SUBSEQUENT_HEADER_LEN;

/// Fixed de-amplifying WireGuard-style AEAD cookie challenge packet length
/// (`24 B nonce + 41 B plaintext + 16 B Poly1305 tag = 81 B`).
pub const COOKIE_CHALLENGE_BYTES: usize = 81;

/// Number of pre-allocated slots in the bounded static reassembly ring.
pub const REASSEMBLY_RING_SLOTS: usize = 256;

/// Reassembly slot TTL in seconds (`5` s).
pub const REASSEMBLY_TTL_SECS: u64 = 5;

/// *het*-loci prefix quarantine duration in seconds (`1,800` s).
pub const QUARANTINE_TTL_SECS: u64 = verified_wire::QUARANTINE_TTL_SECS;

/// Maximum quarantined `/24` or `/48` prefixes retained simultaneously (`4,096`).
pub const MAX_SOMATIC_QUARANTINE_PREFIXES: usize = 4_096;

/// Maximum known peer static KEM keys retained simultaneously (`16,384`).
pub const MAX_SOMATIC_KNOWN_PEERS: usize = 16_384;

#[inline]
fn is_cgnat_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xC0) == 64
        }),
    }
}

/// Load threshold engaging Checkpoint-1 cookie & micro-puzzle verification (`>= 25%`).
pub const LOAD_ENGAGE_PCT: u8 = 25;

/// Load threshold disengaging Checkpoint-1 cookie & micro-puzzle verification (`<= 15%`).
pub const LOAD_DISENGAGE_PCT: u8 = 15;

/// `1.0` (`100%` challenge probability) in `Q0.16` fixed-point representation (`65,536`).
pub const CHALLENGE_PROB_Q16_ONE: u32 = 65_536;

/// Continuous `Q0.16` Fermi-Dirac / Cubic-Hermite S-curve challenge probability
#[must_use]
pub const fn fermi_dirac_challenge_prob_q16(active_slots: usize, total_slots: usize) -> u32 {
    if total_slots == 0 || active_slots >= total_slots { return CHALLENGE_PROB_Q16_ONE; }
    let active_scaled = (active_slots as u128) * 100;
    let floor_scaled = (total_slots as u128) * (LOAD_DISENGAGE_PCT as u128);
    if active_scaled <= floor_scaled { return 0; }
    let ceil_scaled = (total_slots as u128) * (LOAD_ENGAGE_PCT as u128);
    if active_scaled >= ceil_scaled { return CHALLENGE_PROB_Q16_ONE; }
    let numer = active_scaled - floor_scaled;
    let denom = ceil_scaled - floor_scaled;
    let q32_one: u128 = 1u128 << 32;
    let raw_x = ((numer << 32) + (denom >> 1)) / denom;
    let x_q32 = if raw_x > q32_one { q32_one } else { raw_x };
    let poly_q96 = x_q32 * x_q32 * (3 * q32_one - 2 * x_q32);
    let prob_q16 = (poly_q96 + (1u128 << 79)) >> 80;
    if prob_q16 > (CHALLENGE_PROB_Q16_ONE as u128) {
        CHALLENGE_PROB_Q16_ONE
    } else { prob_q16 as u32 }
}

/// Derive a deterministic 16-bit uniform ticket (`0..=65_535`) for `prefix`
#[must_use]
pub fn prefix_fermi_dirac_ticket_u16(ticket_key: &[u8; 32], prefix: IpPrefix) -> u16 {
    let mut input = [0u8; 35];
    input[..28].copy_from_slice(b"mycelium-v1-fd-ticket-sample");
    input[28..35].copy_from_slice(&prefix.as_mac_bytes());
    let digest = keyed_mac(ticket_key, &input);
    u16::from_be_bytes([digest[0], digest[1]])
}

/// Deterministic per-source-prefix BLAKE3 ticket sampling along the smooth
#[must_use]
pub fn should_challenge_prefix_fermi_dirac(
    ticket_key: &[u8; 32],
    prefix: IpPrefix,
    active_slots: usize,
    total_slots: usize,
) -> bool {
    let prob_q16 = fermi_dirac_challenge_prob_q16(active_slots, total_slots);
    if prob_q16 == 0 { return false; }
    if prob_q16 >= CHALLENGE_PROB_Q16_ONE { return true; }
    u32::from(prefix_fermi_dirac_ticket_u16(ticket_key, prefix)) < prob_q16
}

/// Maximum micro-puzzle leading-zero bit difficulty (`20`).
pub const MAX_C_LOAD_DIFFICULTY: u8 = 20;

/// Checkpoint-1 rotating MAC key period (`120` s).
pub const COOKIE_ROTATION_SECS: u64 = 120;

/// Maximum number of chunks supported per initiator flight (`64` covers Suite `0x01` = 38 chunks).
pub const MAX_HANDSHAKE_CHUNKS: usize = 64;

const MAX_REASSEMBLY_BODY_BYTES: usize = 49_152;
const SOMATIC_VERSION_HIGH_NIBBLE: u8 = 0x10;
const COOKIE_REPLY_PLAINTEXT_LEN: usize = 8 + 1 + 32; // handshake_id(8) + c_load(1) + somatic_cookie(32)
const CHUNK0_MAX_INNER_BYTES: usize =
    MAX_OUTER_UDP_PAYLOAD - STEALTH_ENVELOPE_OVERHEAD_WITH_EIH - SOMATIC_CHUNK0_HEADER_LEN;

/// Handshake authentication mode encoded inside Chunk 0 `ver_flags`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HandshakeMode {
    NoiseIkPq = 0x00,
    XxPqCohortInvite = 0x01,
}

impl TryFrom<u8> for HandshakeMode {
    type Error = WireError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x00 => Ok(Self::NoiseIkPq), 0x01 => Ok(Self::XxPqCohortInvite),
            _ => Err(WireError::SomaticHeaderInvalid("unknown handshake mode")),
        }
    }
}

/// Normalized `/24` IPv4 or `/48` IPv6 network prefix used for Checkpoint-1
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IpPrefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl IpPrefix {
    /// Extract the `/24` IPv4 or `/48` IPv6 prefix from an [`IpAddr`].
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let masked = verified_wire::somatic_normalize_ipv4_slash24(u32::from_be_bytes(v4.octets()));
                let b = masked.to_be_bytes();
                Self::V4([b[0], b[1], b[2]])
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let masked = verified_wire::somatic_normalize_ipv4_slash24(u32::from_be_bytes(v4.octets()));
                    let b = masked.to_be_bytes();
                    Self::V4([b[0], b[1], b[2]])
                } else {
                    let o = v6.octets();
                    let top64 = u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]);
                    let masked = verified_wire::somatic_normalize_ipv6_slash48(top64);
                    let b = masked.to_be_bytes();
                    Self::V6([b[0], b[1], b[2], b[3], b[4], b[5]])
                }
            }
        }
    }
    /// Canonical prefix bytes for MAC binding.
    #[must_use]
    pub fn as_mac_bytes(&self) -> [u8; 7] {
        let mut out = [0u8; 7];
        match self {
            Self::V4(p) => {
                out[0] = 4;
                out[1..4].copy_from_slice(p);
            }
            Self::V6(p) => {
                out[0] = 6;
                out[1..7].copy_from_slice(p);
            }
        }
        out
    }
    /// Helper constructing a sample IPv4 address inside this prefix.
    #[must_use]
    pub const fn representative_v4(o0: u8, o1: u8, o2: u8, host: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(o0, o1, o2, host))
    }
    /// Helper constructing a sample IPv6 address inside a `/48` prefix.
    #[must_use]
    pub const fn representative_v6(p: [u16; 3], host: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(p[0], p[1], p[2], 0, 0, 0, 0, host))
    }
}

/// Fixed 81-byte de-amplifying WireGuard-style encrypted cookie challenge emitted
/// when Checkpoint 1 rejects an unauthenticated Chunk 0 packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CookieChallenge64B {
    pub handshake_id: u64,
    pub c_load: u8,
    pub somatic_cookie: [u8; 32],
}

impl CookieChallenge64B {
    /// Derive the WireGuard Section 5.4.7 symmetric AEAD key for encrypting cookie replies
    /// to a responder identified by `resp_static_ek`.
    #[must_use]
    pub fn derive_cookie_reply_key(resp_static_ek: &[u8]) -> [u8; 32] {
        derive_key("mycelium-wg-cookie-reply-v1", resp_static_ek)
    }
    /// Seal this cookie challenge as an 81-byte uniform `XChaCha20-Poly1305` cookie reply
    /// (`24 B CSPRNG nonce || 41 B ciphertext || 16 B Poly1305 tag`).
    pub fn seal_cookie_reply(
        &self,
        resp_static_ek: &[u8],
        aad: &[u8],
    ) -> Result<[u8; COOKIE_CHALLENGE_BYTES], WireError> {
        let key = Zeroizing::new(Self::derive_cookie_reply_key(resp_static_ek));
        let mut nonce = [0u8; 24];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);
        let mut plain = [0u8; COOKIE_REPLY_PLAINTEXT_LEN];
        plain[0..8].copy_from_slice(&self.handshake_id.to_be_bytes());
        plain[8] = self.c_load.min(MAX_C_LOAD_DIFFICULTY);
        plain[9..41].copy_from_slice(&self.somatic_cookie);
        let ct_and_tag = xchacha20_poly1305_encrypt(&key, &nonce, aad, &plain)?;
        debug_assert_eq!(ct_and_tag.len(), COOKIE_CHALLENGE_BYTES - 24);
        let mut out = [0u8; COOKIE_CHALLENGE_BYTES];
        out[..24].copy_from_slice(&nonce);
        out[24..].copy_from_slice(&ct_and_tag);
        Ok(out)
    }
    /// Open and authenticate an 81-byte WireGuard-style encrypted cookie reply.
    pub fn open_cookie_reply(
        pkt: &[u8],
        resp_static_ek: &[u8],
        aad: &[u8],
    ) -> Result<Self, WireError> {
        if pkt.len() != COOKIE_CHALLENGE_BYTES {
            return Err(WireError::SomaticHeaderInvalid(
                "CookieChallenge64B must be exactly 81 bytes",
            ));
        }
        let key = Zeroizing::new(Self::derive_cookie_reply_key(resp_static_ek));
        let nonce: [u8; 24] = pkt[..24]
            .try_into()
            .map_err(|_| WireError::SomaticHeaderInvalid("invalid cookie reply nonce"))?;
        let plain = xchacha20_poly1305_decrypt(&key, &nonce, aad, &pkt[24..])
            .map_err(|_| WireError::AeadAuthFailed)?;
        if plain.len() != COOKIE_REPLY_PLAINTEXT_LEN {
            return Err(WireError::SomaticHeaderInvalid(
                "invalid CookieChallenge64B plaintext length",
            ));
        }
        let handshake_id = u64::from_be_bytes(plain[0..8].try_into().expect("8 B"));
        let c_load = plain[8];
        if c_load > MAX_C_LOAD_DIFFICULTY {
            return Err(WireError::SomaticHeaderInvalid("c_load exceeds 20"));
        }
        let mut somatic_cookie = [0u8; 32];
        somatic_cookie.copy_from_slice(&plain[9..41]);
        Ok(Self { handshake_id, c_load, somatic_cookie })
    }
    /// Solve the Checkpoint-1 micro-puzzle for `self.somatic_cookie` and `self.c_load`.
    #[must_use]
    pub fn solve_puzzle(&self) -> u64 { solve_cookie_puzzle(&self.somatic_cookie, self.c_load) }
}

/// Count leading zero bits in a 32-byte BLAKE3 digest.
#[must_use]
pub fn leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut total = 0u8;
    for &b in digest {
        if b == 0 {
            total = total.saturating_add(8);
        } else {
            total = total.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    total
}

/// Verify `leading_zero_bits(blake3(somatic_cookie || puzzle_nonce_be)) >= c_load`.
#[must_use]
pub fn verify_cookie_puzzle(somatic_cookie: &[u8; 32], puzzle_nonce: u64, c_load: u8) -> bool {
    let clamped = c_load.min(MAX_C_LOAD_DIFFICULTY);
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(somatic_cookie);
    buf[32..40].copy_from_slice(&puzzle_nonce.to_be_bytes());
    let digest = *blake3::hash(&buf).as_bytes();
    leading_zero_bits(&digest) >= clamped
}

/// Brute-force solver for the Checkpoint-1 `c_load <= 20` micro-puzzle.
#[must_use]
pub fn solve_cookie_puzzle(somatic_cookie: &[u8; 32], c_load: u8) -> u64 {
    let clamped = c_load.min(MAX_C_LOAD_DIFFICULTY);
    let mut nonce = 0u64;
    loop {
        if verify_cookie_puzzle(somatic_cookie, nonce, clamped) { return nonce; }
        nonce = nonce.wrapping_add(1);
    }
}

/// Exact 140-byte somatic Chunk 0 header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SomaticChunk0Header {
    pub ver_flags: [u8; 2],
    pub handshake_id: u64,
    pub timestamp: u64,
    pub total_chunks: u8,
    pub chunk_idx: u8,
    pub ct_t_elligator2: [u8; 32],
    pub somatic_cookie: [u8; 32],
    pub puzzle_nonce: u64,
    pub transcript_commit: [u8; 32],
    pub aead_tag0: [u8; 16],
}

impl SomaticChunk0Header {
    /// Parse the 140-byte Chunk 0 somatic header without heap allocation.
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < SOMATIC_CHUNK0_HEADER_LEN {
            return Err(WireError::EnvelopeTooShort { len: bytes.len(), min: SOMATIC_CHUNK0_HEADER_LEN });
        }
        let ver_flags = [bytes[0], bytes[1]];
        if (ver_flags[0] & 0xF0) != SOMATIC_VERSION_HIGH_NIBBLE {
            return Err(WireError::SomaticHeaderInvalid("invalid somatic version"));
        }
        let _mode = HandshakeMode::try_from(ver_flags[0] & 0x0F)?;
        match SuiteId::from_byte(ver_flags[1]) {
            Ok(_) => {}
            Err(mycelium_crypto::CryptoError::SuiteDeprecated) => {
                return Err(WireError::SuiteDeprecated);
            }
            Err(_) => return Err(WireError::UnsupportedSuite(ver_flags[1])),
        }
        let handshake_id = u64::from_be_bytes(bytes[2..10].try_into().expect("8 B"));
        let timestamp = u64::from_be_bytes(bytes[10..18].try_into().expect("8 B"));
        let total_chunks = bytes[18];
        let chunk_idx = bytes[19];
        if chunk_idx != 0 || total_chunks == 0 || usize::from(total_chunks) > MAX_HANDSHAKE_CHUNKS {
            return Err(WireError::SomaticHeaderInvalid(
                "invalid Chunk 0 index or total_chunks",
            ));
        }
        let mut ct_t_elligator2 = [0u8; 32];
        ct_t_elligator2.copy_from_slice(&bytes[20..52]);
        let mut somatic_cookie = [0u8; 32];
        somatic_cookie.copy_from_slice(&bytes[52..84]);
        let puzzle_nonce = u64::from_be_bytes(bytes[84..92].try_into().expect("8 B"));
        let mut transcript_commit = [0u8; 32];
        transcript_commit.copy_from_slice(&bytes[92..124]);
        let mut aead_tag0 = [0u8; 16];
        aead_tag0.copy_from_slice(&bytes[124..140]);
        Ok(Self { ver_flags, handshake_id, timestamp, total_chunks, chunk_idx, ct_t_elligator2, somatic_cookie,
            puzzle_nonce, transcript_commit, aead_tag0, }) }
    /// Encode this header into exact 140 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SOMATIC_CHUNK0_HEADER_LEN] {
        let mut out = [0u8; SOMATIC_CHUNK0_HEADER_LEN];
        out[0..2].copy_from_slice(&self.ver_flags);
        out[2..10].copy_from_slice(&self.handshake_id.to_be_bytes());
        out[10..18].copy_from_slice(&self.timestamp.to_be_bytes());
        out[18] = self.total_chunks;
        out[19] = self.chunk_idx;
        out[20..52].copy_from_slice(&self.ct_t_elligator2);
        out[52..84].copy_from_slice(&self.somatic_cookie);
        out[84..92].copy_from_slice(&self.puzzle_nonce.to_be_bytes());
        out[92..124].copy_from_slice(&self.transcript_commit);
        out[124..140].copy_from_slice(&self.aead_tag0);
        out
    }
    /// Negotiated [`SuiteId`].
    pub fn suite(&self) -> Result<SuiteId, WireError> {
        match SuiteId::from_byte(self.ver_flags[1]) {
            Ok(s) => Ok(s),
            Err(mycelium_crypto::CryptoError::SuiteDeprecated) => Err(WireError::SuiteDeprecated),
            Err(_) => Err(WireError::UnsupportedSuite(self.ver_flags[1])),
        }
    }
    /// Negotiated [`HandshakeMode`].
    pub fn mode(&self) -> Result<HandshakeMode, WireError> {
        HandshakeMode::try_from(self.ver_flags[0] & 0x0F)
    }
    /// Construct the AAD for Chunk 0 AEAD (covers invariant fields, excluding
    #[must_use]
    pub fn chunk0_aad(&self) -> [u8; 84] {
        let mut aad = [0u8; 84];
        aad[0..2].copy_from_slice(&self.ver_flags);
        aad[2..10].copy_from_slice(&self.handshake_id.to_be_bytes());
        aad[10..18].copy_from_slice(&self.timestamp.to_be_bytes());
        aad[18] = self.total_chunks;
        aad[19] = self.chunk_idx;
        aad[20..52].copy_from_slice(&self.ct_t_elligator2);
        aad[52..84].copy_from_slice(&self.transcript_commit);
        aad
    }
}

/// Exact 12-byte header for subsequent chunks `k in 1..N`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SomaticSubsequentHeader {
    pub handshake_id: u64,
    pub total_chunks: u8,
    pub chunk_idx: u8,
    pub slice_len: u16,
}

impl SomaticSubsequentHeader {
    /// Parse a 12-byte subsequent chunk header.
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < SOMATIC_SUBSEQUENT_HEADER_LEN {
            return Err(WireError::EnvelopeTooShort { len: bytes.len(), min: SOMATIC_SUBSEQUENT_HEADER_LEN });
        }
        let handshake_id = u64::from_be_bytes(bytes[0..8].try_into().expect("8 B"));
        let total_chunks = bytes[8];
        let chunk_idx = bytes[9];
        let slice_len = u16::from_be_bytes([bytes[10], bytes[11]]);
        if total_chunks == 0 || usize::from(total_chunks) > MAX_HANDSHAKE_CHUNKS {
            return Err(WireError::SomaticHeaderInvalid("invalid total_chunks"));
        }
        if chunk_idx == 0 || chunk_idx >= total_chunks {
            return Err(WireError::ChunkIndexOutOfRange { idx: chunk_idx, total: total_chunks });
        }
        if usize::from(slice_len) > SOMATIC_MAX_SLICE_BYTES {
            return Err(WireError::FrameTooLarge { len: usize::from(slice_len), max: SOMATIC_MAX_SLICE_BYTES });
        }
        if bytes.len() != SOMATIC_SUBSEQUENT_HEADER_LEN + usize::from(slice_len) {
            return Err(WireError::SomaticHeaderInvalid(
                "subsequent chunk length mismatch",
            ));
        }
        Ok(Self { handshake_id, total_chunks, chunk_idx, slice_len }) }
    /// Encode this 12-byte header.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SOMATIC_SUBSEQUENT_HEADER_LEN] {
        let mut out = [0u8; SOMATIC_SUBSEQUENT_HEADER_LEN];
        out[0..8].copy_from_slice(&self.handshake_id.to_be_bytes());
        out[8] = self.total_chunks;
        out[9] = self.chunk_idx;
        out[10..12].copy_from_slice(&self.slice_len.to_be_bytes());
        out
    }
}

/// Bidirectional transport session keys derived after Checkpoint 3 completion.
#[derive(Clone, PartialEq, Eq)]
pub struct TransportSessionKeys {
    pub k_tx: [u8; 32],
    pub k_rx: [u8; 32],
    pub k_hp_tx: [u8; 32],
    pub k_hp_rx: [u8; 32],
    pub session_id: u64,
}

impl core::fmt::Debug for TransportSessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransportSessionKeys").field("k_tx", &"[REDACTED]").field("k_rx", &"[REDACTED]")
            .field("k_hp_tx", &"[REDACTED]").field("k_hp_rx", &"[REDACTED]")
            .field("session_id", &self.session_id).finish()
    }
}

impl Drop for TransportSessionKeys {
    fn drop(&mut self) {
        self.k_tx.zeroize();
        self.k_rx.zeroize();
        self.k_hp_tx.zeroize();
        self.k_hp_rx.zeroize();
    }
}

/// Responder's mutual PQ handshake flight produced by Checkpoint 3.
///
/// Modeled as a closed sum type so `NoiseIkPq` always carries `ct_resp_static` and
/// `XxPqCohortInvite` always carries `encrypted_composite_sig`, making mixed or empty
/// mode payloads unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponderFlight {
    NoiseIkPq {
        handshake_id: u64,
        suite: SuiteId,
        ct_ephem: Vec<u8>,
        ct_resp_static: Vec<u8>,
        resp_confirm_tag: [u8; 32],
    },
    XxPqCohortInvite {
        handshake_id: u64,
        suite: SuiteId,
        ct_ephem: Vec<u8>,
        encrypted_composite_sig: Vec<u8>,
        resp_confirm_tag: [u8; 32],
    },
}

impl ResponderFlight {
    /// Construct a validated [`ResponderFlight`] from wire/CBOR components, rejecting
    /// missing or cross-mode payloads.
    pub fn from_wire_parts(
        handshake_id: u64,
        suite: SuiteId,
        mode: HandshakeMode,
        ct_ephem: Vec<u8>,
        ct_resp_static: Option<Vec<u8>>,
        encrypted_composite_sig: Option<Vec<u8>>,
        resp_confirm_tag: [u8; 32],
    ) -> Result<Self, WireError> {
        match (mode, ct_resp_static, encrypted_composite_sig) {
            (HandshakeMode::NoiseIkPq, Some(ct_resp_static), None) => Ok(Self::NoiseIkPq {
                handshake_id,
                suite,
                ct_ephem,
                ct_resp_static,
                resp_confirm_tag,
            }),
            (HandshakeMode::XxPqCohortInvite, None, Some(encrypted_composite_sig)) => {
                Ok(Self::XxPqCohortInvite {
                    handshake_id,
                    suite,
                    ct_ephem,
                    encrypted_composite_sig,
                    resp_confirm_tag,
                })
            }
            _ => Err(WireError::SomaticHeaderInvalid(
                "ResponderFlight mode does not match mode-specific payload fields",
            )),
        }
    }

    #[must_use]
    pub const fn handshake_id(&self) -> u64 {
        match self {
            Self::NoiseIkPq { handshake_id, .. }
            | Self::XxPqCohortInvite { handshake_id, .. } => *handshake_id,
        }
    }

    #[must_use]
    pub const fn suite(&self) -> SuiteId {
        match self {
            Self::NoiseIkPq { suite, .. } | Self::XxPqCohortInvite { suite, .. } => *suite,
        }
    }

    #[must_use]
    pub const fn mode(&self) -> HandshakeMode {
        match self {
            Self::NoiseIkPq { .. } => HandshakeMode::NoiseIkPq,
            Self::XxPqCohortInvite { .. } => HandshakeMode::XxPqCohortInvite,
        }
    }

    #[must_use]
    pub fn ct_ephem(&self) -> &[u8] {
        match self {
            Self::NoiseIkPq { ct_ephem, .. } | Self::XxPqCohortInvite { ct_ephem, .. } => ct_ephem,
        }
    }

    #[must_use]
    pub fn ct_resp_static(&self) -> Option<&[u8]> {
        match self {
            Self::NoiseIkPq { ct_resp_static, .. } => Some(ct_resp_static),
            Self::XxPqCohortInvite { .. } => None,
        }
    }

    #[must_use]
    pub fn encrypted_composite_sig(&self) -> Option<&[u8]> {
        match self {
            Self::XxPqCohortInvite {
                encrypted_composite_sig,
                ..
            } => Some(encrypted_composite_sig),
            Self::NoiseIkPq { .. } => None,
        }
    }

    #[must_use]
    pub const fn resp_confirm_tag(&self) -> &[u8; 32] {
        match self {
            Self::NoiseIkPq {
                resp_confirm_tag, ..
            }
            | Self::XxPqCohortInvite {
                resp_confirm_tag, ..
            } => resp_confirm_tag,
        }
    }
}

/// Outcome returned by [`SomaticGate::ingest_datagram`].
#[derive(Clone, Debug)]
pub enum GateIngestOutcome {
    CookieChallenge(CookieChallenge64B),
    AwaitingMoreChunks {
        handshake_id: u64,
        init_peer_id: [u8; 32],
        received: u8,
        total: u8,
    },
    Completed {
        flight: Box<ResponderFlight>,
        keys: Box<TransportSessionKeys>,
        init_peer_id: [u8; 32],
    },
}

struct ActiveSlot {
    handshake_id: u64,
    replay_nonce: [u8; 24],
    allow_prefix_quarantine: bool,
    mode: HandshakeMode,
    src_prefix: IpPrefix,
    created_at_secs: u64,
    timestamp_secs: u64,
    total_chunks: u8,
    received_mask: u64,
    ct_t_elligator2: [u8; 32],
    transcript_commit: [u8; 32],
    init_peer_id: [u8; 32],
    inner_auth_tag: [u8; 16],
    manifest_key: [u8; 32],
    manifest_tags: [[u8; 16]; MAX_HANDSHAKE_CHUNKS],
    slice0_len: usize,
    total_body_len: usize,
}

impl ActiveSlot {
    fn zeroize_secrets(&mut self) {
        self.replay_nonce.zeroize();
        self.ct_t_elligator2.zeroize();
        self.transcript_commit.zeroize();
        self.init_peer_id.zeroize();
        self.inner_auth_tag.zeroize();
        self.manifest_key.zeroize();
        for tag in &mut self.manifest_tags {
            tag.zeroize();
        }
    }

    fn received_count(&self) -> u8 {
        self.received_mask.count_ones() as u8
    }

    fn all_received(&self) -> bool {
        if self.total_chunks == 0 || usize::from(self.total_chunks) > MAX_HANDSHAKE_CHUNKS {
            return false;
        }
        let expected_mask = if self.total_chunks == 64 {
            u64::MAX
        } else {
            (1u64 << self.total_chunks) - 1
        };
        self.received_mask == expected_mask
    }
}

enum ReassemblySlotState {
    Vacant,
    Occupied(Box<ActiveSlot>),
}

struct ReassemblySlot {
    state: ReassemblySlotState,
    payload_buf: Vec<u8>,
}

impl ReassemblySlot {
    fn new_empty() -> Self {
        Self {
            state: ReassemblySlotState::Vacant,
            payload_buf: vec![0u8; MAX_REASSEMBLY_BODY_BYTES],
        }
    }

    const fn is_active(&self) -> bool {
        matches!(self.state, ReassemblySlotState::Occupied(_))
    }

    fn active_ref(&self) -> Option<&ActiveSlot> {
        match &self.state {
            ReassemblySlotState::Occupied(active) => Some(active),
            ReassemblySlotState::Vacant => None,
        }
    }

    fn zeroize_and_release(&mut self) {
        if let ReassemblySlotState::Occupied(mut active) =
            core::mem::replace(&mut self.state, ReassemblySlotState::Vacant)
        {
            let used = active.total_body_len.min(self.payload_buf.len());
            self.payload_buf[..used].zeroize();
            active.zeroize_secrets();
        }
    }
}

/// Initiator-side handshake state holding ephemeral KEM secrets for a 1-RTT
pub struct InitiatorHandshake {
    handshake_id: u64,
    suite: SuiteId,
    mode: HandshakeMode,
    init_static_ek: Vec<u8>,
    init_static_dk: Zeroizing<Vec<u8>>,
    resp_sig_vk: Option<Vec<u8>>,
    init_ephem_dk: Zeroizing<Vec<u8>>,
    init_ephem_ek: Vec<u8>,
    ct_to_resp_static: Vec<u8>,
    ss_static: SharedSecret,
    transcript_commit: [u8; 32],
    chunk0_hdr: SomaticChunk0Header,
    chunk0_ciphertext: Vec<u8>,
    subsequent_chunks: Vec<Vec<u8>>,
}

impl InitiatorHandshake {
    /// Prepare a complete multi-chunk initiator flight (`Chunk 0` + `Chunks 1..N`)
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        suite: SuiteId,
        mode: HandshakeMode,
        init_peer_id: [u8; 32],
        init_static_ek: Vec<u8>,
        init_static_dk: Zeroizing<Vec<u8>>,
        resp_static_ek: &[u8],
        resp_sig_vk: Option<Vec<u8>>,
        timestamp_secs: u64,
    ) -> Result<Self, WireError> {
        let substrate = substrate_for_suite(suite.as_byte())?;
        if resp_static_ek.len() < 32 {
            return Err(WireError::InvalidKeyMaterial(
                "responder static EK shorter than 32 B",
            ));
        }
        let mut rng = UnwrapErr(SysRng);
        let handshake_id: u64 = rng.random();
        let gate_kp = DirtyX25519Keypair::generate(&mut rng)?;
        let ct_t_elligator2 = gate_kp.wire_representative;
        let mut ephem_seed = Zeroizing::new([0u8; 64]);
        rng.try_fill_bytes(&mut *ephem_seed).map_err(|_| mycelium_crypto::CryptoError::RngFailure)?;
        let (init_ephem_ek, init_ephem_dk) = substrate.kem_keygen(&ephem_seed)?;
        let (ct_to_resp_static, ss_static) = substrate.kem_encaps(resp_static_ek)?;
        let transcript_commit = compute_transcript_commit(suite, mode, handshake_id, timestamp_secs,
            &ct_t_elligator2, resp_static_ek, &init_peer_id);
        let resp_ek_t_rep: [u8; 32] = resp_static_ek[resp_static_ek.len() - 32..] .try_into()
            .expect("32 B Elligator2 rep");
        let resp_ek_t_pt = decode_elligator2_representative(&resp_ek_t_rep);
        let dh_gate = dirty_x25519_dh(&gate_kp.clamped_secret, &resp_ek_t_pt)?;
        let k_pre = derive_k_pre(&dh_gate, &resp_ek_t_pt, &transcript_commit);
        let manifest_key = derive_manifest_key(&k_pre);
        let inner_auth_tag = compute_inner_auth_tag(&ss_static, &transcript_commit, &init_peer_id,
            &ct_to_resp_static, &init_ephem_ek);
        let mut full_body = Vec::with_capacity(ct_to_resp_static.len() + init_ephem_ek.len());
        full_body.extend_from_slice(&ct_to_resp_static);
        full_body.extend_from_slice(&init_ephem_ek);
        let total_body_len = full_body.len();
        let mut n_sub = total_body_len / SOMATIC_MAX_SLICE_BYTES;
        let mut slice0_len = total_body_len % SOMATIC_MAX_SLICE_BYTES;
        let fixed_meta_len = 4 + 32 + 16 + (n_sub + 1) * 16;
        if fixed_meta_len + slice0_len > CHUNK0_MAX_INNER_BYTES {
            n_sub += 1;
            slice0_len = 0;
        }
        let total_chunks = u8::try_from(n_sub + 1)
            .map_err(|_| WireError::SomaticHeaderInvalid("chunk count overflows u8"))?;
        if usize::from(total_chunks) > MAX_HANDSHAKE_CHUNKS {
            return Err(WireError::SomaticHeaderInvalid("chunk count exceeds 64"));
        }
        let slice0 = &full_body[..slice0_len];
        let mut manifest_tags: Vec<[u8; 16]> = Vec::with_capacity(usize::from(total_chunks));
        manifest_tags.push(compute_chunk0_slice_tag(&manifest_key, slice0));
        let mut subsequent_chunks = Vec::with_capacity(n_sub);
        let mut offset = slice0_len;
        for idx in 1..total_chunks {
            let remaining = total_body_len - offset;
            let len = remaining.min(SOMATIC_MAX_SLICE_BYTES);
            let slice = &full_body[offset..offset + len];
            offset += len;
            let sub_hdr = SomaticSubsequentHeader { handshake_id, total_chunks, chunk_idx: idx,
                slice_len: len as u16, };
            let mut chunk_pkt = Vec::with_capacity(SOMATIC_SUBSEQUENT_HEADER_LEN + len);
            chunk_pkt.extend_from_slice(&sub_hdr.to_bytes());
            chunk_pkt.extend_from_slice(slice);
            manifest_tags.push(compute_subsequent_chunk_tag(&manifest_key, &chunk_pkt));
            subsequent_chunks.push(chunk_pkt);
        }
        debug_assert_eq!(offset, total_body_len);
        let mut chunk0_plain = Vec::with_capacity(4 + 32 + 16 + manifest_tags.len() * 16 + slice0.len());
        chunk0_plain.extend_from_slice(&(total_body_len as u32).to_be_bytes());
        chunk0_plain.extend_from_slice(&init_peer_id);
        chunk0_plain.extend_from_slice(&inner_auth_tag);
        for tag in &manifest_tags {
            chunk0_plain.extend_from_slice(tag);
        }
        chunk0_plain.extend_from_slice(slice0);
        let mut chunk0_hdr = SomaticChunk0Header {
            ver_flags: [SOMATIC_VERSION_HIGH_NIBBLE | (mode as u8), suite.as_byte()],
            handshake_id,
            timestamp: timestamp_secs,
            total_chunks,
            chunk_idx: 0,
            ct_t_elligator2,
            somatic_cookie: [0u8; 32],
            puzzle_nonce: 0,
            transcript_commit,
            aead_tag0: [0u8; 16],
        };
        let nonce0 = derive_chunk0_nonce(handshake_id, &transcript_commit);
        let aad0 = chunk0_hdr.chunk0_aad();
        let ct_and_tag0 = xchacha20_poly1305_encrypt(&k_pre, &nonce0, &aad0, &chunk0_plain)?;
        let ct_len = ct_and_tag0.len() - 16;
        chunk0_hdr.aead_tag0.copy_from_slice(&ct_and_tag0[ct_len..]);
        let chunk0_ciphertext = ct_and_tag0[..ct_len].to_vec();
        Ok(Self { handshake_id, suite, mode, init_static_ek, init_static_dk,
            resp_sig_vk, init_ephem_dk, init_ephem_ek,
            ct_to_resp_static, ss_static, transcript_commit, chunk0_hdr, chunk0_ciphertext, subsequent_chunks,
            }) }
    /// Handshake ID for this flight.
    #[must_use]
    pub const fn handshake_id(&self) -> u64 { self.handshake_id }
    /// Total number of UDP chunks (`Chunk 0` + `Chunks 1..N`).
    #[must_use]
    pub fn total_chunks(&self) -> u8 { self.chunk0_hdr.total_chunks }
    /// Serialize Chunk 0 (`140 B` header + encrypted manifest & optional slice).
    #[must_use]
    pub fn build_chunk0_packet(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SOMATIC_CHUNK0_HEADER_LEN + self.chunk0_ciphertext.len());
        out.extend_from_slice(&self.chunk0_hdr.to_bytes());
        out.extend_from_slice(&self.chunk0_ciphertext);
        out
    }
    /// Borrow subsequent chunks `1..N`.
    #[must_use]
    pub fn subsequent_chunks(&self) -> &[Vec<u8>] { &self.subsequent_chunks }
    /// Solve a Checkpoint-1 [`CookieChallenge64B`] micro-puzzle and emit a
    #[must_use]
    pub fn retry_chunk0_with_challenge(&mut self, challenge: &CookieChallenge64B) -> Vec<u8> {
        self.chunk0_hdr.somatic_cookie = challenge.somatic_cookie;
        self.chunk0_hdr.puzzle_nonce = challenge.solve_puzzle();
        self.build_chunk0_packet()
    }
    /// Complete the initiator side using the responder's [`ResponderFlight`],
    /// consuming `self` so one-shot ephemeral KEM secrets can never be reused twice.
    pub fn finish(self, flight: &ResponderFlight) -> Result<TransportSessionKeys, WireError> {
        if flight.handshake_id() != self.handshake_id
            || flight.suite() != self.suite
            || flight.mode() != self.mode
        {
            return Err(WireError::SomaticHeaderInvalid(
                "responder flight metadata mismatch",
            ));
        }
        let substrate = substrate_for_suite(self.suite.as_byte())?;
        let ss_ephem =
            substrate.kem_decaps(&self.init_ephem_dk, &self.init_ephem_ek, flight.ct_ephem())?;
        let ss_resp_static = match (self.mode, flight) {
            (
                HandshakeMode::NoiseIkPq,
                ResponderFlight::NoiseIkPq {
                    ct_resp_static, ..
                },
            ) => {
                let ss = substrate.kem_decaps(
                    &self.init_static_dk,
                    &self.init_static_ek,
                    ct_resp_static,
                )?;
                Some(ss)
            }
            (
                HandshakeMode::XxPqCohortInvite,
                ResponderFlight::XxPqCohortInvite {
                    ct_ephem,
                    encrypted_composite_sig,
                    ..
                },
            ) => {
                let vk = self.resp_sig_vk.as_deref().ok_or(
                    WireError::InvalidKeyMaterial(
                        "XxPqCohortInvite requires responder composite verifying key",
                    ),
                )?;
                let k_sig = derive_cohort_sig_key(&self.ss_static, &ss_ephem, &self.transcript_commit);
                let nonce_sig = derive_cohort_sig_nonce(self.handshake_id, &self.transcript_commit);
                let sig_bytes = xchacha20_poly1305_decrypt(
                    &k_sig,
                    &nonce_sig,
                    &self.transcript_commit,
                    encrypted_composite_sig,
                )
                .map_err(|_| WireError::AeadAuthFailed)?;
                let sig_msg =
                    build_cohort_sig_msg(&self.transcript_commit, ct_ephem, &self.ct_to_resp_static);
                if !substrate.sig_verify(vk, &sig_msg, &sig_bytes, b"mycelium-v1-xxpq-cohort") {
                    return Err(WireError::HetLociAuthFailed);
                }
                None
            }
            _ => {
                return Err(WireError::SomaticHeaderInvalid(
                    "responder flight variant mismatch",
                ));
            }
        };
        let expected_tag = compute_resp_confirm_tag(
            &self.ss_static,
            &ss_ephem,
            ss_resp_static.as_ref(),
            &self.transcript_commit,
            flight.ct_ephem(),
            flight.ct_resp_static(),
        );
        let confirm_ok = bool::from(expected_tag.ct_eq(flight.resp_confirm_tag()));
        let permit = verified_wire::VerifiedSomaticGateMachine::mint_initiator_session_permit(
            self.handshake_id,
            confirm_ok,
        )
        .ok_or(WireError::AeadAuthFailed)?;
        let keys = finish_session_keys_with_permit(
            permit,
            true,
            &self.ss_static,
            &ss_ephem,
            ss_resp_static.as_ref(),
            &self.transcript_commit,
        );
        Ok(keys)
    }
}

/// Three-Checkpoint Syncytial Anastomosis Gate responder engine.
pub struct SomaticGate {
    suite: SuiteId,
    resp_static_ek: Vec<u8>,
    resp_static_dk: Zeroizing<Vec<u8>>,
    resp_ek_t_pt: [u8; 32],
    resp_dk_t: Zeroizing<[u8; 32]>,
    resp_sig_sk: Option<Zeroizing<Vec<u8>>>,
    known_peers: HashMap<[u8; 32], Vec<u8>>,
    known_peers_order: VecDeque<[u8; 32]>,
    k_rot_current: Zeroizing<[u8; 32]>,
    k_rot_prev: Option<Zeroizing<[u8; 32]>>,
    k_rot_epoch: u64,
    machine: verified_wire::VerifiedSomaticGateMachine,
    ring: Vec<ReassemblySlot>,
    ring_cursor: usize,
    replay_tracker: HandshakeReplayTracker,
    quarantine: HashMap<IpPrefix, u64>,
}

impl SomaticGate {
    /// Initialize a [`SomaticGate`] with a bounded 256-slot static reassembly ring.
    pub fn new(suite: SuiteId, resp_static_ek: Vec<u8>, resp_static_dk: Zeroizing<Vec<u8>>,
        resp_sig_sk: Option<Zeroizing<Vec<u8>>>, now_secs: u64) -> Result<Self, WireError> {
        if resp_static_ek.len() < 32 || resp_static_dk.len() < 32 {
            return Err(WireError::InvalidKeyMaterial(
                "responder hybrid KEM keys must be at least 32 B",
            ));
        }
        let resp_ek_t_rep: [u8; 32] = resp_static_ek[resp_static_ek.len() - 32..] .try_into()
            .expect("32 B Elligator2 rep");
        let resp_ek_t_pt = decode_elligator2_representative(&resp_ek_t_rep);
        let mut resp_dk_t = Zeroizing::new([0u8; 32]);
        resp_dk_t.copy_from_slice(&resp_static_dk[resp_static_dk.len() - 32..]);
        let mut rng = UnwrapErr(SysRng);
        let mut k_rot_current = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *k_rot_current);
        let mut ring = Vec::with_capacity(REASSEMBLY_RING_SLOTS);
        for _ in 0..REASSEMBLY_RING_SLOTS {
            ring.push(ReassemblySlot::new_empty());
        }
        Ok(Self {
            suite,
            resp_static_ek,
            resp_static_dk,
            resp_ek_t_pt,
            resp_dk_t,
            resp_sig_sk,
            known_peers: HashMap::new(),
            known_peers_order: VecDeque::new(),
            k_rot_current,
            k_rot_prev: None,
            k_rot_epoch: now_secs / COOKIE_ROTATION_SECS,
            machine: verified_wire::VerifiedSomaticGateMachine::new_somatic_25_15(),
            ring,
            ring_cursor: 0,
            replay_tracker: HandshakeReplayTracker::new(), quarantine: HashMap::new(),
        })
    }
    /// Reconfigure Schmitt-trigger load hysteresis to the `75% / 50%` high-load profile.
    #[must_use]
    pub fn with_high_load_hysteresis_75_50(mut self) -> Self {
        let cur_c_load = self.machine.c_load();
        let cur_force = self.machine.force_cookie_under_load();
        let mut m = verified_wire::VerifiedSomaticGateMachine::new_high_load_75_50();
        let _ = m.set_c_load(cur_c_load);
        m.set_force_cookie_under_load(cur_force);
        m.sync_after_ttl_sweep(self.active_reassembly_slots(), self.quarantine.len());
        self.machine = m;
        self
    }
    /// Reconfigure Schmitt-trigger load hysteresis to custom `(engage_pct, disengage_pct)` thresholds.
    pub fn set_load_hysteresis(&mut self, engage_pct: u8, disengage_pct: u8) -> Result<(), WireError> {
        let cur_c_load = self.machine.c_load();
        let cur_force = self.machine.force_cookie_under_load();
        let cur_load = self.machine.load_pct();
        let mut m = verified_wire::VerifiedSomaticGateMachine::new_with_hysteresis(
            engage_pct,
            disengage_pct,
        )
        .ok_or(WireError::SomaticHeaderInvalid(
            "invalid Schmitt-trigger hysteresis thresholds",
        ))?;
        let _ = m.set_c_load(cur_c_load);
        m.set_force_cookie_under_load(cur_force);
        let _ = m.update_load_pct(cur_load);
        m.sync_after_ttl_sweep(self.active_reassembly_slots(), self.quarantine.len());
        self.machine = m;
        Ok(())
    }
    /// Current encapsulated Checkpoint-1 micro-puzzle leading-zero bit difficulty (`0..=20`).
    #[must_use]
    pub const fn c_load(&self) -> u8 {
        self.machine.c_load()
    }
    /// Update Checkpoint-1 micro-puzzle leading-zero bit difficulty (clamped to `<= 20`).
    pub fn set_c_load(&mut self, c_load: u8) -> u8 {
        self.machine.set_c_load(c_load)
    }
    /// Deterministic test helper updating Checkpoint-1 micro-puzzle difficulty (clamped to `<= 20`).
    pub fn set_c_load_for_test(&mut self, c_load: u8) {
        let _ = self.machine.set_c_load(c_load);
    }
    /// Returns `true` when Checkpoint-1 cookie gating is explicitly forced on regardless of load.
    #[must_use]
    pub const fn force_cookie_under_load(&self) -> bool {
        self.machine.force_cookie_under_load()
    }
    /// Explicitly enable or disable forced Checkpoint-1 cookie gating.
    pub fn set_force_cookie_under_load(&mut self, enabled: bool) {
        self.machine.set_force_cookie_under_load(enabled);
    }
    /// Current clamped CPU load percentage (`0..=100`).
    #[must_use]
    pub const fn load_pct(&self) -> u8 {
        self.machine.load_pct()
    }
    /// Number of currently tracked quarantined `/24` or `/48` prefixes (`<= 4,096`).
    #[must_use]
    pub const fn quarantine_count(&self) -> usize {
        self.machine.quarantine_count()
    }
    /// Register a known peer's static hybrid KEM key for `Noise-IK-PQ` mode (bounded to `16,384` entries).
    pub fn register_known_peer(&mut self, peer_id: [u8; 32], static_ek: Vec<u8>) {
        if !self.known_peers.contains_key(&peer_id) {
            while self.known_peers.len() >= MAX_SOMATIC_KNOWN_PEERS {
                let Some(old_pid) = self.known_peers_order.pop_front() else {
                    if let Some(any_pid) = self.known_peers.keys().next().copied() {
                        self.known_peers.remove(&any_pid);
                    }
                    break;
                };
                if self.known_peers.remove(&old_pid).is_some() {
                    break;
                }
            }
            self.known_peers_order.push_back(peer_id);
        }
        self.known_peers.insert(peer_id, static_ek);
    }
    /// Update CPU load percentage with hysteresis (`>= 25%` engage, `<= 15%` disengage by default).
    pub fn update_load_pct(&mut self, load_pct: u8) {
        let _ = self.machine.update_load_pct(load_pct);
    }
    /// Returns `true` when Checkpoint-1 stateless cookie/puzzle gating is engaged.
    #[must_use]
    pub const fn is_cookie_gate_active(&self) -> bool {
        self.machine.is_cookie_gate_active()
    }
    /// Current effective `Q0.16` Checkpoint-1 challenge probability (`0..=65_536`),
    #[must_use]
    pub fn current_challenge_prob_q16(&self) -> u32 {
        if self.is_cookie_gate_active() { return CHALLENGE_PROB_Q16_ONE; }
        let cpu_prob = fermi_dirac_challenge_prob_q16(usize::from(self.machine.load_pct()), 100);
        let ring_prob = fermi_dirac_challenge_prob_q16(self.active_reassembly_slots(),
            REASSEMBLY_RING_SLOTS,
        );
        cpu_prob.max(ring_prob)
    }
    /// Determine whether `prefix` must present a valid Checkpoint-1 cookie under
    #[must_use]
    pub fn should_challenge_prefix(&self, prefix: IpPrefix) -> bool {
        if self.is_cookie_gate_active() { return true; }
        should_challenge_prefix_fermi_dirac(&self.k_rot_current, prefix, usize::from(self.machine.load_pct()),
            100,
        ) || should_challenge_prefix_fermi_dirac(&self.k_rot_current, prefix, self.active_reassembly_slots(),
            REASSEMBLY_RING_SLOTS,
        )
    }
    /// Check whether `src_ip`'s `/24` or `/48` prefix is currently quarantined.
    pub fn is_quarantined(&mut self, src_ip: IpAddr, now_secs: u64) -> bool {
        self.quarantine.retain(|_, &mut exp| now_secs < exp);
        self.machine
            .sync_after_ttl_sweep(self.active_reassembly_slots(), self.quarantine.len());
        let prefix = IpPrefix::from_ip(src_ip);
        self.quarantine.get(&prefix).is_some_and(|&exp| now_secs < exp)
    }
    /// Number of currently active slots in the 256-slot reassembly ring.
    #[must_use]
    pub fn active_reassembly_slots(&self) -> usize {
        self.ring.iter().filter(|s| s.is_active()).count()
    }
    fn rotate_cookie_key_if_needed(&mut self, now_secs: u64) {
        let epoch = now_secs / COOKIE_ROTATION_SECS;
        if epoch > self.k_rot_epoch {
            let mut next_cur = Zeroizing::new([0u8; 32]);
            let mut rng = UnwrapErr(SysRng);
            rng.fill_bytes(&mut *next_cur);
            let old_cur = core::mem::replace(&mut self.k_rot_current, next_cur);
            if epoch - self.k_rot_epoch == 1 {
                self.k_rot_prev = Some(old_cur);
            } else {
                // Multi-epoch jump (>= +2): old k_rot_current is outside the 1-epoch grace window.
                self.k_rot_prev = None;
            }
            self.k_rot_epoch = epoch;
        }
    }
    fn compute_stateless_cookie(
        key: &[u8; 32],
        prefix: IpPrefix,
        ct_t_elligator2: &[u8; 32],
        transcript_commit: &[u8; 32],
    ) -> [u8; 32] {
        let mut input = [0u8; 7 + 32 + 32];
        input[..7].copy_from_slice(&prefix.as_mac_bytes());
        input[7..39].copy_from_slice(ct_t_elligator2);
        input[39..71].copy_from_slice(transcript_commit);
        keyed_mac(key, &input)
    }
    fn verify_checkpoint1_cookie(&self, prefix: IpPrefix, hdr: &SomaticChunk0Header) -> bool {
        let expected_cur = Self::compute_stateless_cookie(
            &self.k_rot_current,
            prefix,
            &hdr.ct_t_elligator2,
            &hdr.transcript_commit,
        );
        let cur_ok = bool::from(hdr.somatic_cookie.ct_eq(&expected_cur));
        let prev_ok = self.k_rot_prev.as_ref().is_some_and(|prev_key| {
            let expected_prev = Self::compute_stateless_cookie(
                prev_key,
                prefix,
                &hdr.ct_t_elligator2,
                &hdr.transcript_commit,
            );
            bool::from(hdr.somatic_cookie.ct_eq(&expected_prev))
        });
        if !(cur_ok || prev_ok) {
            return false;
        }
        verify_cookie_puzzle(&hdr.somatic_cookie, hdr.puzzle_nonce, self.machine.c_load())
    }
    /// Ingest an inbound somatic handshake datagram (`Chunk 0` or `Chunk k >= 1`).
    pub fn ingest_datagram(&mut self, src_ip: IpAddr, datagram: &[u8],
        now_secs: u64) -> Result<GateIngestOutcome, WireError> {
        self.ingest_datagram_with_context(src_ip, datagram, now_secs, false)
    }
    /// Ingest an inbound somatic handshake datagram with `relayed` transport context so
    /// shared Home Relay and 5G CGNAT (`100.64.0.0/10`) prefixes are never blackholed by
    /// Checkpoint-3 `/24` or `/48` prefix quarantine.
    pub fn ingest_datagram_with_context(
        &mut self,
        src_ip: IpAddr,
        datagram: &[u8],
        now_secs: u64,
        relayed: bool,
    ) -> Result<GateIngestOutcome, WireError> {
        let can_quarantine = !relayed && !is_cgnat_ip(src_ip);
        if can_quarantine && self.is_quarantined(src_ip, now_secs) {
            let passivity = self.machine.on_unauthenticated_noise(datagram.len());
            debug_assert_eq!(passivity, (0, 0, 0));
            return Err(WireError::PrefixQuarantined);
        }
        if let Ok(sub_hdr) = SomaticSubsequentHeader::parse(datagram)
            && (self.find_slot_index(sub_hdr.handshake_id).is_some()
                || !(datagram.len() >= SOMATIC_CHUNK0_HEADER_LEN
                    && matches!(datagram[0], 0x10 | 0x11)
                    && SuiteId::from_byte(datagram[1]).is_ok()
                    && datagram[19] == 0))
        {
            return self.ingest_subsequent_chunk_with_context(src_ip, datagram, now_secs, relayed);
        }
        if datagram.len() >= SOMATIC_CHUNK0_HEADER_LEN && (datagram[0] & 0xF0) == SOMATIC_VERSION_HIGH_NIBBLE
            && datagram[19] == 0
        {
            self.ingest_chunk0_with_context(src_ip, datagram, now_secs, relayed)
        } else {
            self.ingest_subsequent_chunk_with_context(src_ip, datagram, now_secs, relayed)
        }
    }
    /// Explicitly ingest a Chunk 0 packet through Checkpoints 1 -> 2 (-> 3 if 1 chunk).
    pub fn ingest_chunk0(&mut self, src_ip: IpAddr, datagram: &[u8],
        now_secs: u64) -> Result<GateIngestOutcome, WireError> {
        self.ingest_chunk0_with_context(src_ip, datagram, now_secs, false)
    }
    /// Context-aware variant of [`Self::ingest_chunk0`].
    pub fn ingest_chunk0_with_context(
        &mut self,
        src_ip: IpAddr,
        datagram: &[u8],
        now_secs: u64,
        relayed: bool,
    ) -> Result<GateIngestOutcome, WireError> {
        let can_quarantine = !relayed && !is_cgnat_ip(src_ip);
        if can_quarantine && self.is_quarantined(src_ip, now_secs) {
            let (verdict, _) = verified_wire::somatic_gate_decide_admission(
                true, false, false, false, false, now_secs,
            );
            debug_assert_eq!(verdict, verified_wire::SOMATIC_VERDICT_DROPPED_QUARANTINED);
            let passivity = self.machine.on_unauthenticated_noise(datagram.len());
            debug_assert_eq!(passivity, (0, 0, 0));
            return Err(WireError::PrefixQuarantined);
        }
        self.expire_stale_slots(now_secs);
        self.rotate_cookie_key_if_needed(now_secs);
        let hdr = match SomaticChunk0Header::parse(datagram) {
            Ok(h) => h,
            Err(e) => {
                let passivity = self.machine.on_unauthenticated_noise(datagram.len());
                debug_assert_eq!(passivity, (0, 0, 0));
                return Err(e);
            }
        };
        if hdr.suite()? != self.suite {
            let passivity = self.machine.on_unauthenticated_noise(datagram.len());
            debug_assert_eq!(passivity, (0, 0, 0));
            return Err(WireError::UnsupportedSuite(hdr.ver_flags[1]));
        }
        let prefix = IpPrefix::from_ip(src_ip);
        let has_valid_cookie = self.verify_checkpoint1_cookie(prefix, &hdr);
        let cp1_ok = !self.should_challenge_prefix(prefix) || has_valid_cookie;
        if !cp1_ok {
            let (verdict, _) = verified_wire::somatic_gate_decide_admission(
                false, false, false, false, false, now_secs,
            );
            debug_assert_eq!(verdict, verified_wire::SOMATIC_VERDICT_REJECTED_CP1_COOKIE);
            let (pkts_out, bytes_out, delta_phi) =
                self.machine.on_cp1_cookie_challenge(datagram.len());
            debug_assert_eq!((pkts_out, bytes_out, delta_phi), (1, COOKIE_CHALLENGE_BYTES, 0));
            let somatic_cookie = Self::compute_stateless_cookie(&self.k_rot_current, prefix,
                &hdr.ct_t_elligator2, &hdr.transcript_commit);
            return Ok(GateIngestOutcome::CookieChallenge(CookieChallenge64B {
                handshake_id: hdr.handshake_id,
                c_load: self.machine.c_load().min(MAX_C_LOAD_DIFFICULTY),
                somatic_cookie,
            }));
        }
        let mut replay_nonce = [0u8; 24];
        replay_nonce.copy_from_slice(&hdr.ct_t_elligator2[..24]);
        if let Err(err) = self.replay_tracker.check_skew_and_replay(
            hdr.handshake_id, replay_nonce, hdr.timestamp, now_secs, has_valid_cookie,
        ) {
            let (verdict, _) = verified_wire::somatic_gate_decide_admission(
                false, true, false, false, false, now_secs,
            );
            debug_assert_eq!(verdict, verified_wire::SOMATIC_VERDICT_REJECTED_CP2_PREGATE);
            return Err(err);
        }
        let pt = decode_elligator2_representative(&hdr.ct_t_elligator2);
        let dh_gate = dirty_x25519_dh(&self.resp_dk_t, &pt)?;
        let k_pre = derive_k_pre(&dh_gate, &self.resp_ek_t_pt, &hdr.transcript_commit);
        let ct0 = &datagram[SOMATIC_CHUNK0_HEADER_LEN..];
        let mut ct_and_tag0 = Vec::with_capacity(ct0.len() + 16);
        ct_and_tag0.extend_from_slice(ct0);
        ct_and_tag0.extend_from_slice(&hdr.aead_tag0);
        let nonce0 = derive_chunk0_nonce(hdr.handshake_id, &hdr.transcript_commit);
        let aad0 = hdr.chunk0_aad();
        let chunk0_plain = xchacha20_poly1305_decrypt(&k_pre, &nonce0, &aad0, &ct_and_tag0)
            .map_err(|_| WireError::AeadAuthFailed)?;
        let total_n = usize::from(hdr.total_chunks);
        let min_inner = 4 + 32 + 16 + total_n * 16;
        if chunk0_plain.len() < min_inner {
            return Err(WireError::SomaticHeaderInvalid("truncated Chunk 0 manifest"));
        }
        let total_body_len = u32::from_be_bytes(chunk0_plain[0..4].try_into().expect("4 B")) as usize;
        if total_body_len == 0 || total_body_len > MAX_REASSEMBLY_BODY_BYTES {
            return Err(WireError::SomaticHeaderInvalid(
                "invalid Chunk 0 total_body_len",
            ));
        }
        let mut init_peer_id = [0u8; 32];
        init_peer_id.copy_from_slice(&chunk0_plain[4..36]);
        let mut inner_auth_tag = [0u8; 16];
        inner_auth_tag.copy_from_slice(&chunk0_plain[36..52]);
        let manifest_start = 52usize;
        let manifest_end = manifest_start + total_n * 16;
        let slice0 = &chunk0_plain[manifest_end..];
        if slice0.len() > total_body_len {
            return Err(WireError::SomaticHeaderInvalid(
                "Chunk 0 slice0 exceeds total_body_len",
            ));
        }
        let manifest_key = derive_manifest_key(&k_pre);
        let mut tag0_expected = [0u8; 16];
        tag0_expected.copy_from_slice(&chunk0_plain[manifest_start..manifest_start + 16]);
        let tag0_actual = compute_chunk0_slice_tag(&manifest_key, slice0);
        if !bool::from(tag0_actual.ct_eq(&tag0_expected)) {
            return Err(WireError::InvalidChunkManifestTag);
        }
        if let Some(existing_idx) = self.find_slot_index(hdr.handshake_id) {
            let existing_peer_id = self.ring[existing_idx]
                .active_ref()
                .map_or([0u8; 32], |s| s.init_peer_id);
            return Err(WireError::HandshakeReplay {
                handshake_id: hdr.handshake_id,
                init_peer_id: existing_peer_id,
            });
        }
        let (admit_verdict, _) = verified_wire::somatic_gate_decide_admission(
            false, true, true, false, false, now_secs,
        );
        if admit_verdict != verified_wire::SOMATIC_VERDICT_SLOT_AWAITING_CHUNKS {
            return Err(WireError::SomaticHeaderInvalid("rejected before slot allocation"));
        }
        if !self.machine.try_allocate_slot() {
            return Err(WireError::ReassemblyRingFull);
        }
        let Some(slot_idx) = self.allocate_slot(now_secs) else {
            self.machine.release_slot();
            return Err(WireError::ReassemblyRingFull);
        };
        let mode = match hdr.mode() {
            Ok(m) => m,
            Err(e) => {
                self.machine.release_slot();
                return Err(e);
            }
        };
        self.replay_tracker
            .record_authenticated(hdr.handshake_id, replay_nonce, now_secs, init_peer_id);
        let mut manifest_tags = [[0u8; 16]; MAX_HANDSHAKE_CHUNKS];
        for (i, chunk_tag) in chunk0_plain[manifest_start..manifest_end]
            .chunks_exact(16)
            .enumerate()
        {
            manifest_tags[i].copy_from_slice(chunk_tag);
        }
        let active = ActiveSlot {
            handshake_id: hdr.handshake_id,
            replay_nonce,
            allow_prefix_quarantine: can_quarantine,
            mode,
            src_prefix: prefix,
            created_at_secs: now_secs,
            timestamp_secs: hdr.timestamp,
            total_chunks: hdr.total_chunks,
            received_mask: 1u64, // Chunk 0 received
            ct_t_elligator2: hdr.ct_t_elligator2,
            transcript_commit: hdr.transcript_commit,
            init_peer_id,
            inner_auth_tag,
            manifest_key,
            manifest_tags,
            slice0_len: slice0.len(),
            total_body_len,
        };
        let all_received = active.all_received();
        let slot = &mut self.ring[slot_idx];
        slot.payload_buf[..slice0.len()].copy_from_slice(slice0);
        slot.state = ReassemblySlotState::Occupied(Box::new(active));
        if all_received {
            return self.execute_checkpoint3(slot_idx, now_secs);
        }
        Ok(GateIngestOutcome::AwaitingMoreChunks {
            handshake_id: hdr.handshake_id,
            init_peer_id,
            received: 1,
            total: hdr.total_chunks,
        })
    }
    /// Explicitly ingest a subsequent chunk `k in 1..N`.
    pub fn ingest_subsequent_chunk(&mut self, src_ip: IpAddr, datagram: &[u8],
        now_secs: u64) -> Result<GateIngestOutcome, WireError> {
        self.ingest_subsequent_chunk_with_context(src_ip, datagram, now_secs, false)
    }
    /// Context-aware variant of [`Self::ingest_subsequent_chunk`].
    pub fn ingest_subsequent_chunk_with_context(
        &mut self,
        src_ip: IpAddr,
        datagram: &[u8],
        now_secs: u64,
        relayed: bool,
    ) -> Result<GateIngestOutcome, WireError> {
        let can_quarantine = !relayed && !is_cgnat_ip(src_ip);
        if can_quarantine && self.is_quarantined(src_ip, now_secs) {
            let passivity = self.machine.on_unauthenticated_noise(datagram.len());
            debug_assert_eq!(passivity, (0, 0, 0));
            return Err(WireError::PrefixQuarantined);
        }
        self.expire_stale_slots(now_secs);
        let sub_hdr = SomaticSubsequentHeader::parse(datagram)?;
        let slot_idx = self.find_slot_index(sub_hdr.handshake_id).ok_or(WireError::UnknownHandshakeId)?;
        let (all_received, handshake_id, init_peer_id, received, total) = {
            let slot = &mut self.ring[slot_idx];
            let ReassemblySlotState::Occupied(active) = &mut slot.state else {
                return Err(WireError::UnknownHandshakeId);
            };
            active.allow_prefix_quarantine &= can_quarantine;
            if sub_hdr.total_chunks != active.total_chunks {
                return Err(WireError::SomaticHeaderInvalid(
                    "total_chunks mismatch against Chunk 0",
                ));
            }
            let idx_bit = 1u64 << sub_hdr.chunk_idx;
            if (active.received_mask & idx_bit) != 0 {
                return Err(WireError::DuplicateChunk(sub_hdr.chunk_idx));
            }
            let actual_tag = compute_subsequent_chunk_tag(&active.manifest_key, datagram);
            let expected_tag = &active.manifest_tags[usize::from(sub_hdr.chunk_idx)];
            if !bool::from(actual_tag.ct_eq(expected_tag)) {
                return Err(WireError::InvalidChunkManifestTag);
            }
            let dest_offset =
                active.slice0_len + usize::from(sub_hdr.chunk_idx - 1) * SOMATIC_MAX_SLICE_BYTES;
            let slice = &datagram[SOMATIC_SUBSEQUENT_HEADER_LEN..];
            if dest_offset + slice.len() > active.total_body_len {
                return Err(WireError::SomaticHeaderInvalid(
                    "chunk slice extends beyond declared total_body_len",
                ));
            }
            slot.payload_buf[dest_offset..dest_offset + slice.len()].copy_from_slice(slice);
            active.received_mask |= idx_bit;
            (
                active.all_received(),
                active.handshake_id,
                active.init_peer_id,
                active.received_count(),
                active.total_chunks,
            )
        };
        if all_received {
            return self.execute_checkpoint3(slot_idx, now_secs);
        }
        Ok(GateIngestOutcome::AwaitingMoreChunks {
            handshake_id,
            init_peer_id,
            received,
            total,
        })
    }
    fn execute_checkpoint3(&mut self, slot_idx: usize, now_secs: u64) -> Result<GateIngestOutcome, WireError> {
        let substrate = substrate_for_suite(self.suite.as_byte())?;
        let (ct_len, ek_len) = expected_ct_and_ek_len(self.suite);
        let (
            src_prefix,
            allow_prefix_quarantine,
            handshake_id,
            mode,
            timestamp_secs,
            ct_t_elligator2,
            transcript_commit,
            init_peer_id,
            inner_auth_tag,
            total_body_len,
        ) = {
            let active = self.ring[slot_idx]
                .active_ref()
                .ok_or(WireError::UnknownHandshakeId)?;
            (
                active.src_prefix,
                active.allow_prefix_quarantine,
                active.handshake_id,
                active.mode,
                active.timestamp_secs,
                active.ct_t_elligator2,
                active.transcript_commit,
                active.init_peer_id,
                active.inner_auth_tag,
                active.total_body_len,
            )
        };
        type RawCheckpoint3Material = (
            ResponderFlight,
            SharedSecret,
            SharedSecret,
            Option<SharedSecret>,
            [u8; 32],
        );
        let res: Result<RawCheckpoint3Material, WireError> = (|| {
            if total_body_len != ct_len + ek_len { return Err(WireError::HetLociAuthFailed); }
            let expected_commit = compute_transcript_commit(self.suite, mode, handshake_id, timestamp_secs,
                &ct_t_elligator2, &self.resp_static_ek, &init_peer_id);
            if !bool::from(transcript_commit.ct_eq(&expected_commit)) {
                return Err(WireError::HetLociAuthFailed);
            }
            let body = &self.ring[slot_idx].payload_buf[..total_body_len];
            let ct_to_resp_static = &body[..ct_len];
            let init_ephem_ek = &body[ct_len..ct_len + ek_len];
            let ss_static = substrate.kem_decaps(&self.resp_static_dk, &self.resp_static_ek, ct_to_resp_static)
                .map_err(|_| WireError::HetLociAuthFailed)?;
            let expected_inner = compute_inner_auth_tag(&ss_static, &transcript_commit, &init_peer_id,
                ct_to_resp_static, init_ephem_ek);
            if !bool::from(inner_auth_tag.ct_eq(&expected_inner)) {
                return Err(WireError::HetLociAuthFailed);
            }
            let (ct_ephem, ss_ephem) = substrate .kem_encaps(init_ephem_ek).map_err(|_| WireError::HetLociAuthFailed)?;
            match mode {
                HandshakeMode::NoiseIkPq => {
                    let init_static_ek = self.known_peers.get(&init_peer_id).ok_or(WireError::HetLociAuthFailed)?;
                    let (ct_resp_static, ss_rs) = substrate
                        .kem_encaps(init_static_ek)
                        .map_err(|_| WireError::HetLociAuthFailed)?;
                    let resp_confirm_tag = compute_resp_confirm_tag(
                        &ss_static,
                        &ss_ephem,
                        Some(&ss_rs),
                        &transcript_commit,
                        &ct_ephem,
                        Some(ct_resp_static.as_slice()),
                    );
                    Ok((
                        ResponderFlight::NoiseIkPq {
                            handshake_id,
                            suite: self.suite,
                            ct_ephem,
                            ct_resp_static,
                            resp_confirm_tag,
                        },
                        ss_static,
                        ss_ephem,
                        Some(ss_rs),
                        transcript_commit,
                    ))
                }
                HandshakeMode::XxPqCohortInvite => {
                    let sig_sk = self.resp_sig_sk.as_deref().ok_or(WireError::InvalidKeyMaterial(
                        "XxPqCohortInvite requires responder composite signing key",
                    ))?;
                    let sig_msg = build_cohort_sig_msg(&transcript_commit, &ct_ephem, ct_to_resp_static);
                    let sig_bytes = substrate.sig_sign(sig_sk, &sig_msg, b"mycelium-v1-xxpq-cohort")?;
                    let k_sig = derive_cohort_sig_key(&ss_static, &ss_ephem, &transcript_commit);
                    let nonce_sig = derive_cohort_sig_nonce(handshake_id, &transcript_commit);
                    let encrypted_composite_sig = xchacha20_poly1305_encrypt(
                        &k_sig,
                        &nonce_sig,
                        &transcript_commit,
                        &sig_bytes,
                    )?;
                    let resp_confirm_tag = compute_resp_confirm_tag(
                        &ss_static,
                        &ss_ephem,
                        None,
                        &transcript_commit,
                        &ct_ephem,
                        None,
                    );
                    Ok((
                        ResponderFlight::XxPqCohortInvite {
                            handshake_id,
                            suite: self.suite,
                            ct_ephem,
                            encrypted_composite_sig,
                            resp_confirm_tag,
                        },
                        ss_static,
                        ss_ephem,
                        None,
                        transcript_commit,
                    ))
                }
            }
        })();
        self.ring[slot_idx].zeroize_and_release();
        self.quarantine.retain(|_, &mut exp| now_secs < exp);
        self.machine.sync_after_ttl_sweep(
            self.active_reassembly_slots() + 1,
            self.quarantine.len(),
        );
        let already_quarantined = self.quarantine.contains_key(&src_prefix);
        let (permit_opt, quarantine_action) = self.machine.complete_checkpoint3(
            handshake_id,
            res.is_ok(),
            allow_prefix_quarantine,
            already_quarantined,
            now_secs,
        );
        match res {
            Ok((flight, ss_static, ss_ephem, ss_rs, tc)) => {
                let permit = permit_opt.ok_or(WireError::HetLociAuthFailed)?;
                let keys = finish_session_keys_with_permit(
                    permit,
                    false,
                    &ss_static,
                    &ss_ephem,
                    ss_rs.as_ref(),
                    &tc,
                );
                Ok(GateIngestOutcome::Completed {
                    flight: Box::new(flight), keys: Box::new(keys),
                    init_peer_id,
                })
            }
            Err(e) => {
                if let Some((evict_oldest, quarantine_expiry)) = quarantine_action {
                    self.insert_bounded_quarantine(
                        src_prefix,
                        quarantine_expiry,
                        now_secs,
                        evict_oldest,
                    );
                }
                Err(e)
            }
        }
    }
    fn insert_bounded_quarantine(
        &mut self,
        prefix: IpPrefix,
        expiry_secs: u64,
        now_secs: u64,
        evict_oldest_hint: bool,
    ) {
        if !self.quarantine.contains_key(&prefix)
            && (evict_oldest_hint || self.quarantine.len() >= MAX_SOMATIC_QUARANTINE_PREFIXES)
        {
            self.quarantine.retain(|_, &mut exp| now_secs < exp);
            while self.quarantine.len() >= MAX_SOMATIC_QUARANTINE_PREFIXES {
                let Some(oldest) = self
                    .quarantine
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                self.quarantine.remove(&oldest);
            }
        }
        self.quarantine.insert(prefix, expiry_secs);
        self.machine
            .sync_after_ttl_sweep(self.active_reassembly_slots(), self.quarantine.len());
    }
    fn expire_stale_slots(&mut self, now_secs: u64) {
        for slot in &mut self.ring {
            let expired = slot
                .active_ref()
                .filter(|a| now_secs.saturating_sub(a.created_at_secs) >= REASSEMBLY_TTL_SECS)
                .map(|a| (a.handshake_id, a.replay_nonce));
            if let Some((hid, nonce)) = expired {
                self.replay_tracker.remove(hid, &nonce);
                slot.zeroize_and_release();
            }
        }
        self.quarantine.retain(|_, &mut exp| now_secs < exp);
        self.machine
            .sync_after_ttl_sweep(self.active_reassembly_slots(), self.quarantine.len());
    }
    fn find_slot_index(&self, handshake_id: u64) -> Option<usize> {
        self.ring
            .iter()
            .position(|s| s.active_ref().is_some_and(|a| a.handshake_id == handshake_id))
    }
    fn allocate_slot(&mut self, _now_secs: u64) -> Option<usize> {
        for offset in 0..REASSEMBLY_RING_SLOTS {
            let idx = (self.ring_cursor + offset) % REASSEMBLY_RING_SLOTS;
            if !self.ring[idx].is_active() {
                self.ring_cursor = (idx + 1) % REASSEMBLY_RING_SLOTS;
                return Some(idx);
            }
        }
        None
    }
}

fn expected_ct_and_ek_len(suite: SuiteId) -> (usize, usize) {
    match suite {
        SuiteId::Frodo1344SlhSha2 => (21_728, 21_552), SuiteId::Hqc256SlhShake => (14_453, 7_269),
        SuiteId::MlKem1024MlDsa87 => (1_600, 1_600),
    }
}

fn compute_transcript_commit(
    suite: SuiteId,
    mode: HandshakeMode,
    handshake_id: u64,
    timestamp_secs: u64,
    ct_t_elligator2: &[u8; 32],
    resp_static_ek: &[u8],
    init_peer_id: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"mycelium-v1-somatic-transcript");
    h.update(&[suite.as_byte(), mode as u8]);
    h.update(&handshake_id.to_be_bytes());
    h.update(&timestamp_secs.to_be_bytes());
    h.update(ct_t_elligator2);
    h.update(resp_static_ek);
    h.update(init_peer_id);
    *h.finalize().as_bytes()
}

fn derive_key_3x32(ctx: &str, a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(a);
    ikm[32..64].copy_from_slice(b);
    ikm[64..96].copy_from_slice(c);
    derive_key(ctx, &*ikm)
}

fn derive_k_pre(dh: &[u8; 32], resp_ek_t_pt: &[u8; 32], transcript_commit: &[u8; 32]) -> [u8; 32] {
    derive_key_3x32("mycelium-v1-somatic-pregate", dh, resp_ek_t_pt, transcript_commit)
}

fn derive_manifest_key(k_pre: &[u8; 32]) -> [u8; 32] { derive_key("mycelium-v1-somatic-manifest", k_pre) }

fn derive_handshake_nonce(ctx: &str, handshake_id: u64, transcript_commit: &[u8; 32]) -> [u8; 24] {
    let mut hasher = blake3::Hasher::new_derive_key(ctx);
    hasher.update(&handshake_id.to_be_bytes());
    hasher.update(transcript_commit);
    let mut out = [0u8; 24];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn derive_chunk0_nonce(handshake_id: u64, transcript_commit: &[u8; 32]) -> [u8; 24] {
    derive_handshake_nonce("mycelium-v1-somatic-nonce0", handshake_id, transcript_commit)
}

fn keyed_mac_16(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let full = keyed_mac(key, data);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

fn compute_chunk0_slice_tag(manifest_key: &[u8; 32], slice0: &[u8]) -> [u8; 16] {
    keyed_mac_16(manifest_key, slice0)
}

fn compute_subsequent_chunk_tag(manifest_key: &[u8; 32], chunk_packet: &[u8]) -> [u8; 16] {
    keyed_mac_16(manifest_key, chunk_packet)
}

fn compute_inner_auth_tag(
    ss_static: &SharedSecret,
    transcript_commit: &[u8; 32],
    init_peer_id: &[u8; 32],
    ct_to_resp_static: &[u8],
    init_ephem_ek: &[u8],
) -> [u8; 16] {
    let mut k_in = Zeroizing::new([0u8; 64]);
    k_in[..32].copy_from_slice(&ss_static.0);
    k_in[32..64].copy_from_slice(transcript_commit);
    let k_confirm = derive_key("mycelium-v1-somatic-het-confirm", &*k_in);
    let mut mac_h = blake3::Hasher::new_keyed(&k_confirm);
    mac_h.update(init_peer_id);
    mac_h.update(ct_to_resp_static);
    mac_h.update(init_ephem_ek);
    let full = mac_h.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full.as_bytes()[..16]);
    tag
}

fn build_cohort_sig_msg(
    transcript_commit: &[u8; 32],
    ct_ephem: &[u8],
    ct_to_resp_static: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + ct_ephem.len() + ct_to_resp_static.len());
    out.extend_from_slice(transcript_commit);
    out.extend_from_slice(ct_ephem);
    out.extend_from_slice(ct_to_resp_static);
    out
}

fn derive_cohort_sig_key(
    ss_static: &SharedSecret,
    ss_ephem: &SharedSecret,
    transcript_commit: &[u8; 32],
) -> [u8; 32] {
    derive_key_3x32("mycelium-v1-somatic-cohort-sig", &ss_static.0, &ss_ephem.0, transcript_commit)
}

fn derive_cohort_sig_nonce(handshake_id: u64, transcript_commit: &[u8; 32]) -> [u8; 24] {
    derive_handshake_nonce("mycelium-v1-somatic-cohort-nonce", handshake_id, transcript_commit)
}

fn compute_resp_confirm_tag(
    ss_static: &SharedSecret,
    ss_ephem: &SharedSecret,
    ss_resp_static: Option<&SharedSecret>,
    transcript_commit: &[u8; 32],
    ct_ephem: &[u8],
    ct_resp_static: Option<&[u8]>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("mycelium-v1-somatic-resp-confirm");
    hasher.update(&ss_static.0);
    hasher.update(&ss_ephem.0);
    if let Some(ss_rs) = ss_resp_static { hasher.update(&ss_rs.0); }
    hasher.update(transcript_commit);
    let mut mac_key = [0u8; 32];
    hasher.finalize_xof().fill(&mut mac_key);
    let mut mac_h = blake3::Hasher::new_keyed(&mac_key);
    mac_h.update(ct_ephem);
    if let Some(ct_rs) = ct_resp_static { mac_h.update(ct_rs); }
    *mac_h.finalize().as_bytes()
}

fn finish_session_keys_with_permit(
    permit: verified_wire::TransportSessionPermit,
    is_initiator: bool,
    ss_static: &SharedSecret,
    ss_ephem: &SharedSecret,
    ss_resp_static: Option<&SharedSecret>,
    transcript_commit: &[u8; 32],
) -> TransportSessionKeys {
    let _verified_hid = (permit.handshake_id(), permit.consume());
    let (k_i2r, k_r2i, session_id) =
        derive_bidirectional_session_keys(ss_static, ss_ephem, ss_resp_static, transcript_commit);
    let (k_tx, k_rx) = if is_initiator { (k_i2r, k_r2i) } else { (k_r2i, k_i2r) };
    let k_hp_tx = derive_key("mycelium-l1-session-hp", &k_tx);
    let k_hp_rx = derive_key("mycelium-l1-session-hp", &k_rx);
    TransportSessionKeys { k_tx, k_rx, k_hp_tx, k_hp_rx, session_id }
}

fn derive_bidirectional_session_keys(
    ss_static: &SharedSecret,
    ss_ephem: &SharedSecret,
    ss_resp_static: Option<&SharedSecret>,
    transcript_commit: &[u8; 32],
) -> ([u8; 32], [u8; 32], u64) {
    let mut xof = blake3::Hasher::new_derive_key("mycelium-v1-somatic-session-keys");
    xof.update(&ss_static.0);
    xof.update(&ss_ephem.0);
    if let Some(ss_rs) = ss_resp_static { xof.update(&ss_rs.0); }
    xof.update(transcript_commit);
    let mut material = Zeroizing::new([0u8; 72]);
    xof.finalize_xof().fill(&mut *material);
    let mut k_i2r = [0u8; 32];
    let mut k_r2i = [0u8; 32];
    k_i2r.copy_from_slice(&material[0..32]);
    k_r2i.copy_from_slice(&material[32..64]);
    let session_id = u64::from_be_bytes(material[64..72].try_into().expect("8 B"));
    (k_i2r, k_r2i, session_id)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_fermi_dirac_bounded_and_monotone() {
        assert_eq!(fermi_dirac_challenge_prob_q16(0, 0), CHALLENGE_PROB_Q16_ONE);
        assert_eq!(fermi_dirac_challenge_prob_q16(20, 100), 32_768);
        let total: usize = kani::any();
        kani::assume(total > 0 && total <= 10_000);
        let a1: usize = kani::any();
        let a2: usize = kani::any();
        kani::assume(a1 <= a2 && a2 <= total);
        let p1 = fermi_dirac_challenge_prob_q16(a1, total);
        let p2 = fermi_dirac_challenge_prob_q16(a2, total);
        assert!(p1 <= p2 && p2 <= CHALLENGE_PROB_Q16_ONE);
        if a1 * 100 <= total * usize::from(LOAD_DISENGAGE_PCT) { assert_eq!(p1, 0); }
        if a2 * 100 >= total * usize::from(LOAD_ENGAGE_PCT) { assert_eq!(p2, CHALLENGE_PROB_Q16_ONE); }
    }
    #[kani::proof]
    fn prove_ip_prefix_masks_v4_24_and_v6_48() {
        let o: [u8; 4] = kani::any();
        let h2: u8 = kani::any();
        assert_eq!(IpPrefix::from_ip(IpPrefix::representative_v4(o[0], o[1], o[2], o[3])),
            IpPrefix::from_ip(IpPrefix::representative_v4(o[0], o[1], o[2], h2))
        );
        let p: [u16; 3] = kani::any();
        let x1: u16 = kani::any();
        let x2: u16 = kani::any();
        assert_eq!(IpPrefix::from_ip(IpPrefix::representative_v6(p, x1)),
            IpPrefix::from_ip(IpPrefix::representative_v6(p, x2))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run_handshake(suite: SuiteId, expected_chunks: u8, mode: HandshakeMode) {
        let sub = substrate_for_suite(suite.as_byte()).unwrap();
        let (init_ek, init_dk) = sub.kem_keygen(&[0x11u8; 64]).unwrap();
        let (resp_ek, resp_dk) = sub.kem_keygen(&[0x22u8; 64]).unwrap();
        let (resp_vk, resp_sk) = if mode == HandshakeMode::XxPqCohortInvite {
            let (vk, sk) = sub.sig_keygen(&[0x33u8; 64]).unwrap();
            (Some(vk), Some(sk))
        } else { (None, None) };
        let init_pid = [0x7Au8; 32];
        let now = 1_700_000_500u64;
        let ip = IpPrefix::representative_v4(198, 51, 100, 42);
        let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, resp_sk, now).unwrap();
        gate.register_known_peer(init_pid, init_ek.clone());
        let init = InitiatorHandshake::start(suite, mode, init_pid, init_ek, init_dk, &resp_ek, resp_vk, now).unwrap();
        assert_eq!(init.total_chunks(), expected_chunks);
        let mut out = gate.ingest_datagram(ip, &init.build_chunk0_packet(), now).unwrap();
        for s in init.subsequent_chunks() {
            out = gate.ingest_datagram(ip, s, now).unwrap();
        }
        let (flight, resp_keys, peer_id) = match out {
            GateIngestOutcome::Completed { flight, keys, init_peer_id } => (flight, keys, init_peer_id),
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(peer_id, init_pid);
        let init_keys = init.finish(&flight).unwrap();
        assert_eq!((init_keys.session_id, init_keys.k_tx, init_keys.k_rx), (resp_keys.session_id, resp_keys.k_rx, resp_keys.k_tx));
    }
    #[test]
    fn somatic_gate_suites_cp1_cp2_cp3_and_quarantine_e2e() {
        run_handshake(SuiteId::MlKem1024MlDsa87, 3, HandshakeMode::NoiseIkPq);
        run_handshake(SuiteId::Hqc256SlhShake, 19, HandshakeMode::NoiseIkPq);
        run_handshake(SuiteId::Frodo1344SlhSha2, 38, HandshakeMode::NoiseIkPq);
        run_handshake(SuiteId::MlKem1024MlDsa87, 3, HandshakeMode::XxPqCohortInvite);
        let suite = SuiteId::MlKem1024MlDsa87;
        let sub = substrate_for_suite(suite.as_byte()).unwrap();
        let (init_ek, init_dk) = sub.kem_keygen(&[0x44u8; 64]).unwrap();
        let (resp_ek, resp_dk) = sub.kem_keygen(&[0x55u8; 64]).unwrap();
        let now = 1_700_001_000u64;
        let ip = IpPrefix::representative_v4(203, 0, 113, 9);
        let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, now).unwrap();
        gate.register_known_peer([0x99u8; 32], init_ek.clone());
        gate.update_load_pct(25);
        assert!(gate.is_cookie_gate_active());
        gate.update_load_pct(16);
        assert!(gate.is_cookie_gate_active());
        gate.update_load_pct(15);
        assert!(!gate.is_cookie_gate_active());
        gate.set_force_cookie_under_load(true);
        gate.set_c_load(6);
        assert!(gate.force_cookie_under_load());
        assert_eq!(gate.c_load(), 6);
        let mut init = InitiatorHandshake::start(suite, HandshakeMode::NoiseIkPq, [0x99u8; 32], init_ek.clone(), init_dk.clone(), &resp_ek, None, now).unwrap();
        let ch = match gate.ingest_datagram(ip, &init.build_chunk0_packet(), now).unwrap() {
            GateIngestOutcome::CookieChallenge(c) => {
                let sealed = c.seal_cookie_reply(&resp_ek, b"").unwrap();
                CookieChallenge64B::open_cookie_reply(&sealed, &resp_ek, b"").unwrap()
            }
            other => panic!("expected CookieChallenge, got {other:?}"),
        };
        assert_eq!(gate.active_reassembly_slots(), 0);
        let c0_retry = init.retry_chunk0_with_challenge(&ch);
        assert!(matches!(gate.ingest_datagram(ip, &c0_retry, now).unwrap(), GateIngestOutcome::AwaitingMoreChunks { .. }));
        let mut poisoned = init.subsequent_chunks()[0].clone();
        poisoned[SOMATIC_SUBSEQUENT_HEADER_LEN + 5] ^= 0xFF;
        assert!(matches!(gate.ingest_datagram(ip, &poisoned, now), Err(WireError::InvalidChunkManifestTag)));
        let _ = gate.ingest_datagram(ip, &init.subsequent_chunks()[0], now).unwrap();
        let out = gate.ingest_datagram(ip, &init.subsequent_chunks()[1], now).unwrap();
        assert!(matches!(out, GateIngestOutcome::Completed { .. }));
        gate.set_force_cookie_under_load(false);
        let bad_ip = IpPrefix::representative_v4(198, 51, 100, 77);
        let bad = InitiatorHandshake::start(suite, HandshakeMode::NoiseIkPq, [0x88u8; 32], init_ek, init_dk, &resp_ek, None, now + 1).unwrap();
        let _ = gate.ingest_datagram(bad_ip, &bad.build_chunk0_packet(), now + 1).unwrap();
        let _ = gate.ingest_datagram(bad_ip, &bad.subsequent_chunks()[0], now + 1).unwrap();
        assert!(matches!(gate.ingest_datagram(bad_ip, &bad.subsequent_chunks()[1], now + 1), Err(WireError::HetLociAuthFailed)));
        assert_eq!(gate.quarantine_count(), 1);
        let sibling = IpPrefix::representative_v4(198, 51, 100, 200);
        assert!(gate.is_quarantined(sibling, now + 1_800));
        assert!(!gate.is_quarantined(sibling, now + 1_801));

        // Verify 75% / 50% high-load Schmitt-trigger hysteresis profile & custom setter.
        let mut high_gate = gate.with_high_load_hysteresis_75_50();
        high_gate.update_load_pct(74);
        assert!(!high_gate.is_cookie_gate_active());
        high_gate.update_load_pct(75);
        assert!(high_gate.is_cookie_gate_active());
        high_gate.update_load_pct(51);
        assert!(high_gate.is_cookie_gate_active());
        high_gate.update_load_pct(50);
        assert!(!high_gate.is_cookie_gate_active());
        high_gate.set_load_hysteresis(25, 15).unwrap();
        assert!(high_gate.set_load_hysteresis(50, 50).is_err());
        high_gate.set_c_load_for_test(8);
        assert_eq!(high_gate.c_load(), 8);
    }

    #[test]
    fn subsequent_chunk_with_0x1f_handshake_id_and_zero_byte19_never_misroutes_as_chunk0() {
        let suite = SuiteId::MlKem1024MlDsa87;
        let sub = substrate_for_suite(suite.as_byte()).unwrap();
        let (init_ek, _init_dk) = sub.kem_keygen(&[0x61u8; 64]).unwrap();
        let (resp_ek, resp_dk) = sub.kem_keygen(&[0x62u8; 64]).unwrap();
        let init_pid = [0x63u8; 32];
        let now = 1_700_002_000u64;
        let ip = IpPrefix::representative_v4(198, 51, 100, 99);
        let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, now).unwrap();
        gate.register_known_peer(init_pid, init_ek);

        // Deterministically craft a handshake whose handshake_id begins with 0x1F
        // ((datagram[0] & 0xF0) == 0x10 with non-Chunk0 low nibble 0x0F) and whose
        // subsequent chunk byte 19 is 0x00, exercising the exact 1/4096 collision prefix.
        let colliding_hid: u64 = 0x1F99_8877_6655_4433;
        let gate_kp = DirtyX25519Keypair::from_seed(&[0x64u8; 64]).unwrap();
        let ct_t_elligator2 = gate_kp.wire_representative;
        let (init_ephem_ek, init_ephem_dk) = sub.kem_keygen(&[0x65u8; 64]).unwrap();
        let (ct_to_resp_static, ss_static) = sub.kem_encaps(&resp_ek).unwrap();
        let transcript_commit = compute_transcript_commit(
            suite,
            HandshakeMode::NoiseIkPq,
            colliding_hid,
            now,
            &ct_t_elligator2,
            &resp_ek,
            &init_pid,
        );
        let resp_ek_t_rep: [u8; 32] = resp_ek[resp_ek.len() - 32..].try_into().unwrap();
        let resp_ek_t_pt = decode_elligator2_representative(&resp_ek_t_rep);
        let dh_gate = dirty_x25519_dh(&gate_kp.clamped_secret, &resp_ek_t_pt).unwrap();
        let k_pre = derive_k_pre(&dh_gate, &resp_ek_t_pt, &transcript_commit);
        let manifest_key = derive_manifest_key(&k_pre);
        let inner_auth_tag = compute_inner_auth_tag(
            &ss_static,
            &transcript_commit,
            &init_pid,
            &ct_to_resp_static,
            &init_ephem_ek,
        );

        let mut full_body = Vec::with_capacity(ct_to_resp_static.len() + init_ephem_ek.len());
        full_body.extend_from_slice(&ct_to_resp_static);
        full_body.extend_from_slice(&init_ephem_ek);
        let total_body_len = full_body.len();
        let n_sub = total_body_len / SOMATIC_MAX_SLICE_BYTES;
        let slice0_len = total_body_len % SOMATIC_MAX_SLICE_BYTES;
        let total_chunks = u8::try_from(n_sub + 1).unwrap();
        let slice0 = &full_body[..slice0_len];

        let mut manifest_tags = vec![compute_chunk0_slice_tag(&manifest_key, slice0)];
        let mut sub_packets = Vec::with_capacity(n_sub);
        let mut offset = slice0_len;
        for idx in 1..total_chunks {
            let len = (total_body_len - offset).min(SOMATIC_MAX_SLICE_BYTES);
            let sub_hdr = SomaticSubsequentHeader {
                handshake_id: colliding_hid,
                total_chunks,
                chunk_idx: idx,
                slice_len: len as u16,
            };
            let mut pkt = Vec::with_capacity(SOMATIC_SUBSEQUENT_HEADER_LEN + len);
            pkt.extend_from_slice(&sub_hdr.to_bytes());
            pkt.extend_from_slice(&full_body[offset..offset + len]);
            offset += len;
            manifest_tags.push(compute_subsequent_chunk_tag(&manifest_key, &pkt));
            sub_packets.push(pkt);
        }

        // Also verify an out-of-order subsequent chunk with byte[0]=0x1F and byte[19]=0x00
        // before Chunk 0 returns UnknownHandshakeId rather than SomaticHeaderInvalid("unknown handshake mode").
        let mut ooo_probe = sub_packets[0].clone();
        ooo_probe[19] = 0x00;
        if ooo_probe == sub_packets[0] {
            ooo_probe[20] ^= 0x01;
        }
        assert_eq!(ooo_probe[0] & 0xF0, SOMATIC_VERSION_HIGH_NIBBLE);
        assert!(matches!(
            gate.ingest_datagram(ip, &ooo_probe, now),
            Err(WireError::UnknownHandshakeId)
        ));

        let mut chunk0_plain = Vec::new();
        chunk0_plain.extend_from_slice(&(total_body_len as u32).to_be_bytes());
        chunk0_plain.extend_from_slice(&init_pid);
        chunk0_plain.extend_from_slice(&inner_auth_tag);
        for tag in &manifest_tags {
            chunk0_plain.extend_from_slice(tag);
        }
        chunk0_plain.extend_from_slice(slice0);
        let mut hdr0 = SomaticChunk0Header {
            ver_flags: [SOMATIC_VERSION_HIGH_NIBBLE, suite.as_byte()],
            handshake_id: colliding_hid,
            timestamp: now,
            total_chunks,
            chunk_idx: 0,
            ct_t_elligator2,
            somatic_cookie: [0u8; 32],
            puzzle_nonce: 0,
            transcript_commit,
            aead_tag0: [0u8; 16],
        };
        let nonce0 = derive_chunk0_nonce(colliding_hid, &transcript_commit);
        let aad0 = hdr0.chunk0_aad();
        let ct_tag0 = xchacha20_poly1305_encrypt(&k_pre, &nonce0, &aad0, &chunk0_plain).unwrap();
        let ct0_len = ct_tag0.len() - 16;
        hdr0.aead_tag0.copy_from_slice(&ct_tag0[ct0_len..]);
        let mut pkt0 = Vec::with_capacity(SOMATIC_CHUNK0_HEADER_LEN + ct0_len);
        pkt0.extend_from_slice(&hdr0.to_bytes());
        pkt0.extend_from_slice(&ct_tag0[..ct0_len]);

        let mut out = gate.ingest_datagram(ip, &pkt0, now).unwrap();
        // Force byte[19] == 0 probe on an active slot: hits InvalidChunkManifestTag (subsequent path), NEVER Chunk 0 mode error!
        assert!(matches!(
            gate.ingest_datagram(ip, &ooo_probe, now),
            Err(WireError::InvalidChunkManifestTag)
        ));
        for pkt in &sub_packets {
            out = gate.ingest_datagram(ip, pkt, now).unwrap();
        }
        assert!(matches!(out, GateIngestOutcome::Completed { .. }));
        let _ = init_ephem_dk;
    }

    #[test]
    fn stage4_retry_after_5s_slot_expiry_completes_while_completed_replay_rejected_and_relay_cgnat_never_quarantines() {
        let suite = SuiteId::MlKem1024MlDsa87;
        let sub = substrate_for_suite(suite.as_byte()).unwrap();
        let (init_ek, init_dk) = sub.kem_keygen(&[0x71u8; 64]).unwrap();
        let (resp_ek, resp_dk) = sub.kem_keygen(&[0x72u8; 64]).unwrap();
        let (bad_ek, bad_dk) = sub.kem_keygen(&[0x73u8; 64]).unwrap();
        let init_pid = [0x74u8; 32];
        let unknown_pid = [0x75u8; 32];
        let t0 = 1_700_010_000u64;
        let direct_ip = IpPrefix::representative_v4(198, 51, 100, 12);
        let relay_ip = IpPrefix::representative_v4(203, 0, 113, 50);
        let cgnat_ip = IpPrefix::representative_v4(100, 64, 42, 9);

        let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, t0).unwrap();
        gate.register_known_peer(init_pid, init_ek.clone());

        // 1. Relayed & 5G CGNAT Checkpoint-3 failures must NOT prefix-quarantine relay_ip or cgnat_ip.
        let bad_relayed = InitiatorHandshake::start(
            suite,
            HandshakeMode::NoiseIkPq,
            unknown_pid,
            bad_ek.clone(),
            bad_dk.clone(),
            &resp_ek,
            None,
            t0,
        )
        .unwrap();
        let _ = gate
            .ingest_datagram_with_context(relay_ip, &bad_relayed.build_chunk0_packet(), t0, true)
            .unwrap();
        let _ = gate
            .ingest_datagram_with_context(relay_ip, &bad_relayed.subsequent_chunks()[0], t0, true)
            .unwrap();
        assert!(matches!(
            gate.ingest_datagram_with_context(relay_ip, &bad_relayed.subsequent_chunks()[1], t0, true),
            Err(WireError::HetLociAuthFailed)
        ));
        assert!(!gate.is_quarantined(relay_ip, t0 + 1));

        let bad_cgnat = InitiatorHandshake::start(
            suite,
            HandshakeMode::NoiseIkPq,
            unknown_pid,
            bad_ek,
            bad_dk,
            &resp_ek,
            None,
            t0,
        )
        .unwrap();
        let _ = gate
            .ingest_datagram(cgnat_ip, &bad_cgnat.build_chunk0_packet(), t0)
            .unwrap();
        let _ = gate
            .ingest_datagram(cgnat_ip, &bad_cgnat.subsequent_chunks()[0], t0)
            .unwrap();
        assert!(matches!(
            gate.ingest_datagram(cgnat_ip, &bad_cgnat.subsequent_chunks()[1], t0),
            Err(WireError::HetLociAuthFailed)
        ));
        assert!(!gate.is_quarantined(cgnat_ip, t0 + 1));

        // 2. Incomplete handshake whose Chunks 1..N drop: after >5s slot expiry, Stage-4 retry
        //    (Chunk 0 + Chunks 1..N) reallocates a slot and completes cleanly!
        let init = InitiatorHandshake::start(
            suite,
            HandshakeMode::NoiseIkPq,
            init_pid,
            init_ek,
            init_dk,
            &resp_ek,
            None,
            t0,
        )
        .unwrap();
        let pkt0 = init.build_chunk0_packet();
        assert!(matches!(
            gate.ingest_datagram(direct_ip, &pkt0, t0).unwrap(),
            GateIngestOutcome::AwaitingMoreChunks { received: 1, .. }
        ));
        assert_eq!(gate.active_reassembly_slots(), 1);

        // Before 5s expiry, resending Chunk 0 returns HandshakeReplay while keeping the slot alive.
        assert!(matches!(
            gate.ingest_datagram(direct_ip, &pkt0, t0 + 2),
            Err(WireError::HandshakeReplay { handshake_id, init_peer_id })
                if handshake_id == init.handshake_id() && init_peer_id == init_pid
        ));

        // After >= 5s (REASSEMBLY_TTL_SECS), incomplete slot expires and releases replay_tracker entry,
        // so Stage-4 retry (Chunk 0 + Chunks 1..N) succeeds!
        let t_retry = t0 + REASSEMBLY_TTL_SECS + 1;
        let mut out = gate.ingest_datagram(direct_ip, &pkt0, t_retry).unwrap();
        assert!(matches!(out, GateIngestOutcome::AwaitingMoreChunks { received: 1, .. }));
        for sub_pkt in init.subsequent_chunks() {
            out = gate.ingest_datagram(direct_ip, sub_pkt, t_retry).unwrap();
        }
        let flight = match out {
            GateIngestOutcome::Completed { flight, init_peer_id, .. } => {
                assert_eq!(init_peer_id, init_pid);
                flight
            }
            other => panic!("expected Completed after >5s Stage-4 retry, got {other:?}"),
        };
        let init_hid = init.handshake_id();
        let _ = init.finish(&flight).expect("initiator finishes retried flight");

        // 3. Replaying the COMPLETED handshake's Chunk 0 within 600s MUST still return HandshakeReplay!
        assert!(matches!(
            gate.ingest_datagram(direct_ip, &pkt0, t_retry + 30),
            Err(WireError::HandshakeReplay { handshake_id, init_peer_id })
                if handshake_id == init_hid && init_peer_id == init_pid
        ));
    }
}
