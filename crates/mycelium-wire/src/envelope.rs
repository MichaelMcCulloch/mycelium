// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-fragmentation 1,420-byte encapsulation budget, 58 B / 74 B Stealth

use core::convert::TryFrom;
use mycelium_crypto::{
    chacha20_header_protect, derive_key, keyed_mac, xchacha20_poly1305_decrypt,
    xchacha20_poly1305_encrypt,
};
use rand::RngExt;
use rand::rngs::SysRng;
use rand_core::{CryptoRng, Rng, UnwrapErr};
use std::collections::{HashMap, VecDeque};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::WireError;
use crate::shadow_tcp::derive_sip022_session_subkey;
use crate::verified_wire;

/// Outer WAN IPv6 frame ceiling eliminating IPv4/IPv6 fragmentation (`1,420` B).
pub const OUTER_IPV6_FRAME_CEILING: usize = 1_420;

/// Maximum outer UDP payload under an IPv6 + UDP header (`1,420 - 40 - 8 = 1,372` B).
pub const MAX_OUTER_UDP_PAYLOAD: usize = verified_wire::MAX_OUTER_UDP_PAYLOAD;

/// Guaranteed RFC 8200 minimum IPv6 link MTU exposed to Layer 4 `smoltcp` (`1,280` B).
pub const INNER_IPV6_MTU: usize = verified_wire::INNER_IPV6_MTU;

/// Maximum handshake chunk payload inside a Stealth Envelope (`1,180` B).
pub const MAX_HANDSHAKE_CHUNK_BYTES: usize = 1_180;

/// Stealth Envelope fixed overhead without EIH tag (`24 + 16 + 1 + 1 + 16 = 58` B).
pub const STEALTH_ENVELOPE_OVERHEAD_NO_EIH: usize = verified_wire::STEALTH_OVERHEAD_NO_EIH;

/// Stealth Envelope fixed overhead with 16 B EIH tag (`58 + 16 = 74` B).
pub const STEALTH_ENVELOPE_OVERHEAD_WITH_EIH: usize = verified_wire::STEALTH_OVERHEAD_WITH_EIH;

const _: () = assert!(
    verified_wire::NONCE_BYTES
        + verified_wire::HDR_CIPHERTEXT_BYTES
        + verified_wire::FRAME_TYPE_BYTES
        + verified_wire::PAD_LEN_BYTES
        + verified_wire::BODY_TAG_BYTES
        == verified_wire::STEALTH_OVERHEAD_NO_EIH
);
const _: () = assert!(
    verified_wire::STEALTH_OVERHEAD_NO_EIH + verified_wire::EIH_TAG_BYTES
        == verified_wire::STEALTH_OVERHEAD_WITH_EIH
);

/// Coarse initial handshake clock skew tolerance without Checkpoint-1 cookie (`±300` s).
pub const HANDSHAKE_SKEW_SECS: u64 = 300;

/// Widened initial handshake clock skew tolerance with valid Checkpoint-1 cookie (`±3,600` s).
pub const HANDSHAKE_SKEW_WITH_COOKIE_SECS: u64 = 3_600;

/// Deterministic handshake replay map retention period (`600` s).
pub const HANDSHAKE_REPLAY_RETENTION_SECS: u64 = 600;

/// Maximum tracked entries in [`HandshakeReplayTracker`] (`16,384`).
pub const MAX_HANDSHAKE_REPLAY_ENTRIES: usize = 16_384;

/// Minimum randomized tunnel rekey interval (`110` s).
pub const REKEY_INTERVAL_MIN_SECS: u64 = 110;

/// Maximum randomized tunnel rekey interval (`145` s).
pub const REKEY_INTERVAL_MAX_SECS: u64 = 145;

/// Minimum randomized padded keepalive interval (`21` s).
pub const KEEPALIVE_INTERVAL_MIN_SECS: u64 = 21;

/// Maximum randomized padded keepalive interval (`29` s).
pub const KEEPALIVE_INTERVAL_MAX_SECS: u64 = 29;

/// Un-rekeyed tunnel session expiry ceiling (`180` s).
pub const SESSION_EXPIRY_SECS: u64 = 180;

/// Sliding replay window size in packets (`65,536`).
pub const REPLAY_WINDOW_BITS: u64 = verified_wire::REPLAY_WINDOW_BITS;

/// Minimum overhead for a stateless SIP022 PSK UDP datagram (`24 + 8 + 1 + 16 = 49` B).
pub const SIP022_PSK_UDP_MIN_OVERHEAD: usize = verified_wire::SIP022_PSK_UDP_MIN_OVERHEAD;

/// Domain-separation AAD bound to stateless SIP022 PSK UDP AEAD datagrams.
const SIP022_PSK_UDP_AAD: &[u8] = b"sip022-udp-v1";

/// Salt byte length for AmneziaWG-style pre-session datagram framing (`8` B).
pub const AMNEZIA_WIRE_SALT_BYTES: usize = verified_wire::AMNEZIA_WIRE_SALT_BYTES;

/// Minimum overhead for an AmneziaWG-style pre-session datagram (`8 + 1 = 9` B).
pub const AMNEZIA_WIRE_MIN_OVERHEAD: usize = verified_wire::AMNEZIA_WIRE_MIN_OVERHEAD;

/// Maximum AmneziaWG `S1..S4` random junk prefix length (`15` B).
pub const AMNEZIA_MAX_JUNK_PREFIX: u8 = verified_wire::AMNEZIA_MAX_JUNK_PREFIX;

/// Domain-separation prefix for the AmneziaWG-style BLAKE3 keyed XOF mask stream.
const AMNEZIA_WIRE_DOMAIN: &[u8] = b"amnezia-sip022-wire-v1";

/// Default open-world mesh obfuscation key (`SHA-256("mycelium-amnezia-open-mesh-v1")`)
/// used for pre-session discovery and pairing when no cluster PSK is configured.
pub const DEFAULT_AMNEZIA_OPEN_MESH_KEY: [u8; 32] = [
    0x17, 0x15, 0x88, 0xe0, 0xa7, 0xf6, 0xb6, 0x2a,
    0xa6, 0x79, 0xaa, 0xf8, 0x33, 0xe0, 0x4e, 0x8c,
    0x80, 0x88, 0xa4, 0x2f, 0xce, 0xd5, 0xb7, 0xe4,
    0x7f, 0xe8, 0x77, 0xb2, 0x19, 0x8e, 0x2a, 0xca,
];

/// Stealth Envelope inner frame type discriminators.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    HandshakeInitChunk = 0x01,
    HandshakeRespChunk = 0x02,
    InnerIpv6Packet = 0x03,
    PathProbe = 0x04,
    RekeyChunk = 0x05,
    PeerDerpCell = 0x06,
    SyncArqControl = 0x07,
    AppSyncChunk = 0x08,
}

impl TryFrom<u8> for FrameType {
    type Error = WireError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::HandshakeInitChunk), 0x02 => Ok(Self::HandshakeRespChunk),
            0x03 => Ok(Self::InnerIpv6Packet), 0x04 => Ok(Self::PathProbe),
            0x05 => Ok(Self::RekeyChunk), 0x06 => Ok(Self::PeerDerpCell),
            0x07 => Ok(Self::SyncArqControl), 0x08 => Ok(Self::AppSyncChunk),
            other => Err(WireError::InvalidFrameType(other)),
        }
    }
}

/// Compute the padding length (`0..=255`) needed to align `payload_len` to `quantum`-byte blocks.
#[must_use]
pub const fn quantum_align_pad_len(payload_len: usize, quantum: usize) -> u8 {
    if quantum <= 1 {
        0
    } else {
        let rem = payload_len % quantum;
        if rem == 0 {
            0
        } else {
            let diff = quantum - rem;
            if diff > 255 { 255 } else { diff as u8 }
        }
    }
}

const _: () = {
    assert!(quantum_align_pad_len(0, 128) == 0);
    assert!(quantum_align_pad_len(1, 128) == 127);
    assert!(quantum_align_pad_len(127, 128) == 1);
    assert!(quantum_align_pad_len(128, 128) == 0);
    assert!(quantum_align_pad_len(50, 0) == 0);
    assert!(quantum_align_pad_len(50, 1) == 0);
    assert!(quantum_align_pad_len(1, 512) == 255);
};

/// Compute the quantum-aligned wire body length (`out >= raw_len && out <= max_body`),
/// delegating directly to the Verus-verified [`verified_wire::compute_wire_quantum_padded_len_kernel`].
#[inline]
#[must_use]
pub fn compute_wire_quantum_padded_len(raw_len: usize, block: usize, max_body: usize) -> usize {
    verified_wire::compute_wire_quantum_padded_len_kernel(raw_len, block, max_body)
}

/// Derive the 8-byte `O(1)` stealth demux routing identifier prefix embedded into
/// `s_prefix_nonce[..8]` (`BLAKE3_keyed(k_hp, "mycelium-v1-o1-rid" || pkt_counter_be)[..8]`).
#[inline]
#[must_use]
pub fn derive_stealth_demux_rid(k_hp: &[u8; 32], pkt_counter: u64) -> [u8; 8] {
    let mut msg = [0u8; 26];
    msg[..18].copy_from_slice(b"mycelium-v1-o1-rid");
    msg[18..].copy_from_slice(&pkt_counter.to_be_bytes());
    let digest = blake3::keyed_hash(k_hp, &msg);
    let mut rid = [0u8; 8];
    rid.copy_from_slice(&digest.as_bytes()[..8]);
    rid
}

/// Optional Ephemeral Identity Hint (EIH) credentials for O(1) peer lookup on
#[derive(Copy, Clone)]
pub struct EihCredentials<'a> {
    pub i_psk_sub: &'a [u8; 32],
    pub u_psk: &'a [u8],
}

/// Decoded Stealth Envelope payload and authenticated header metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedStealthEnvelope {
    pub session_id: u64,
    pub pkt_counter: u64,
    pub frame_type: FrameType,
    pub pad_len: u8,
    pub inner_payload: Vec<u8>,
}

/// Derive the 32-byte ChaCha20 header-protection key `K_hp` from `peer_static_ek`.
#[must_use]
pub fn derive_hp_key(peer_static_ek: &[u8]) -> [u8; 32] { derive_key("mycelium-v1-l1-hp", peer_static_ek) }

/// Compute the 16-byte Ephemeral Identity Hint tag:
#[must_use]
pub fn compute_eih_tag(
    i_psk_sub: &[u8; 32],
    u_psk: &[u8],
    s_prefix_nonce: &[u8; 24],
) -> [u8; 16] {
    let u_hash = blake3::hash(u_psk);
    let mut input = [0u8; 40];
    input[..16].copy_from_slice(&u_hash.as_bytes()[..16]);
    input[16..40].copy_from_slice(s_prefix_nonce);
    let full_mac = keyed_mac(i_psk_sub, &input);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full_mac[..16]);
    tag
}

/// Verify an extracted 16-byte EIH tag in constant time.
#[must_use]
pub fn verify_eih_tag(
    i_psk_sub: &[u8; 32],
    u_psk: &[u8],
    s_prefix_nonce: &[u8; 24],
    tag: &[u8; 16],
) -> bool {
    let expected = compute_eih_tag(i_psk_sub, u_psk, s_prefix_nonce);
    bool::from(expected.ct_eq(tag))
}

/// Extract `(s_prefix_nonce, eih_tag)` from a 74+ B EIH-mode datagram for `O(1)`
#[must_use]
pub fn extract_eih_tag(datagram: &[u8]) -> Option<([u8; 24], [u8; 16])> {
    if datagram.len() < STEALTH_ENVELOPE_OVERHEAD_WITH_EIH { return None; }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&datagram[..24]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&datagram[40..56]);
    Some((nonce, tag))
}

/// Compute the maximum allowable `pad_len` (`0..=255`) for `inner_payload_len`
#[must_use]
pub fn max_clamped_pad_len(inner_payload_len: usize, with_eih: bool) -> Option<u8> {
    verified_wire::exec_max_clamped_pad_len(inner_payload_len, with_eih)
}

/// Encode a Stealth Envelope (`58 B` without EIH or `74 B` with EIH) using fresh
#[allow(clippy::too_many_arguments)]
pub fn encode_stealth_envelope(
    k_body: &[u8; 32],
    k_hp: &[u8; 32],
    session_id: u64,
    pkt_counter: u64,
    frame_type: FrameType,
    inner_payload: &[u8],
    requested_pad_len: u8,
    eih: Option<EihCredentials<'_>>,
) -> Result<Vec<u8>, WireError> {
    let mut rng = UnwrapErr(SysRng);
    encode_stealth_envelope_with_rng(k_body, k_hp, session_id, pkt_counter, frame_type, inner_payload,
        requested_pad_len, eih, &mut rng)
}

/// Deterministic / caller-RNG variant of [`encode_stealth_envelope`].
#[allow(clippy::too_many_arguments)]
pub fn encode_stealth_envelope_with_rng<R: CryptoRng + ?Sized>(
    k_body: &[u8; 32],
    k_hp: &[u8; 32],
    session_id: u64,
    pkt_counter: u64,
    frame_type: FrameType,
    inner_payload: &[u8],
    requested_pad_len: u8,
    eih: Option<EihCredentials<'_>>,
    rng: &mut R,
) -> Result<Vec<u8>, WireError> {
    if frame_type == FrameType::InnerIpv6Packet && inner_payload.len() > INNER_IPV6_MTU {
        return Err(WireError::FrameTooLarge { len: inner_payload.len(), max: INNER_IPV6_MTU });
    }
    if matches!(
        frame_type,
        FrameType::HandshakeInitChunk | FrameType::HandshakeRespChunk
    ) && inner_payload.len() > MAX_HANDSHAKE_CHUNK_BYTES + 120
    { return Err(WireError::FrameTooLarge { len: inner_payload.len(), max: MAX_HANDSHAKE_CHUNK_BYTES + 120 });
    }
    let with_eih = eih.is_some();
    let overhead = if with_eih { STEALTH_ENVELOPE_OVERHEAD_WITH_EIH } else { STEALTH_ENVELOPE_OVERHEAD_NO_EIH };
    let max_payload = MAX_OUTER_UDP_PAYLOAD - overhead;
    let (pad_len, expected_total_len) = verified_wire::exec_clamped_pad_and_outer_len(
        inner_payload.len(),
        requested_pad_len,
        with_eih,
    )
    .ok_or(WireError::FrameTooLarge { len: inner_payload.len(), max: max_payload })?;
    let mut s_prefix_nonce = [0u8; verified_wire::NONCE_BYTES];
    s_prefix_nonce[..8].copy_from_slice(&derive_stealth_demux_rid(k_hp, pkt_counter));
    rng.fill_bytes(&mut s_prefix_nonce[8..verified_wire::NONCE_BYTES]);
    let mut separate_hdr_plain = [0u8; verified_wire::HDR_CIPHERTEXT_BYTES];
    separate_hdr_plain[..8].copy_from_slice(&session_id.to_be_bytes());
    separate_hdr_plain[8..16].copy_from_slice(&pkt_counter.to_be_bytes());
    let mut enc_separate_hdr = separate_hdr_plain;
    let iv_12b: [u8; 12] = s_prefix_nonce[..12]
        .try_into().expect("12-byte slice from 24-byte nonce");
    chacha20_header_protect(k_hp, &iv_12b, &mut enc_separate_hdr);
    let mut body_plain = Vec::with_capacity(
        verified_wire::FRAME_TYPE_BYTES
            + verified_wire::PAD_LEN_BYTES
            + usize::from(pad_len)
            + inner_payload.len(),
    );
    body_plain.push(frame_type as u8);
    body_plain.push(pad_len);
    if pad_len > 0 {
        let start = body_plain.len();
        body_plain.resize(start + usize::from(pad_len), 0u8);
        rng.fill_bytes(&mut body_plain[start..]);
    }
    body_plain.extend_from_slice(inner_payload);
    let eih_tag_opt = eih.map(|creds| compute_eih_tag(creds.i_psk_sub, creds.u_psk, &s_prefix_nonce));
    let mut aad_buf = [0u8; 32];
    aad_buf[..16].copy_from_slice(&separate_hdr_plain);
    let aad = if let Some(tag) = eih_tag_opt {
        aad_buf[16..32].copy_from_slice(&tag);
        &aad_buf[..32]
    } else {
        &aad_buf[..16]
    };
    let body_cipher = xchacha20_poly1305_encrypt(k_body, &s_prefix_nonce, aad, &body_plain)?;
    let total_len = verified_wire::NONCE_BYTES
        + verified_wire::HDR_CIPHERTEXT_BYTES
        + if with_eih { verified_wire::EIH_TAG_BYTES } else { 0 }
        + body_cipher.len();
    debug_assert_eq!(total_len, expected_total_len);
    debug_assert!(total_len <= MAX_OUTER_UDP_PAYLOAD);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&s_prefix_nonce);
    out.extend_from_slice(&enc_separate_hdr);
    if let Some(tag) = eih_tag_opt {
        out.extend_from_slice(&tag);
    }
    out.extend_from_slice(&body_cipher);
    Ok(out)
}

/// Decode and authenticate a Stealth Envelope, enforcing strict **post-AEAD**
#[allow(clippy::too_many_arguments)]
pub fn decode_stealth_envelope(
    k_body: &[u8; 32],
    k_hp: &[u8; 32],
    expected_session_id: u64,
    eih: Option<EihCredentials<'_>>,
    replay_window: &mut ReplayWindow65536,
    datagram: &[u8],
) -> Result<DecodedStealthEnvelope, WireError> {
    if datagram.len() > MAX_OUTER_UDP_PAYLOAD {
        return Err(WireError::FrameTooLarge { len: datagram.len(), max: MAX_OUTER_UDP_PAYLOAD });
    }
    let min_len = if eih.is_some() {
        STEALTH_ENVELOPE_OVERHEAD_WITH_EIH
    } else { STEALTH_ENVELOPE_OVERHEAD_NO_EIH };
    if datagram.len() < min_len {
        return Err(WireError::EnvelopeTooShort { len: datagram.len(), min: min_len });
    }
    let s_prefix_nonce: [u8; 24] = datagram[..24]
        .try_into().map_err(|_| WireError::EnvelopeTooShort { len: datagram.len(), min: min_len })?;
    let iv_12b: [u8; 12] = datagram[..12]
        .try_into().map_err(|_| WireError::EnvelopeTooShort { len: datagram.len(), min: min_len })?;
    let mut separate_hdr_plain = [0u8; 16];
    separate_hdr_plain.copy_from_slice(&datagram[24..40]);
    chacha20_header_protect(k_hp, &iv_12b, &mut separate_hdr_plain);
    let session_id = u64::from_be_bytes(separate_hdr_plain[..8] .try_into().expect("8-byte session_id slice"),
    );
    let pkt_counter = u64::from_be_bytes(separate_hdr_plain[8..16] .try_into().expect("8-byte pkt_counter slice"),
    );
    if !bool::from(session_id .to_be_bytes().ct_eq(&expected_session_id.to_be_bytes())) {
        return Err(WireError::AeadAuthFailed);
    }
    let mut aad_buf = [0u8; 32];
    aad_buf[..16].copy_from_slice(&separate_hdr_plain);
    let (cipher_offset, aad_len) = if let Some(creds) = eih {
        let tag: [u8; 16] = datagram[40..56]
            .try_into().map_err(|_| WireError::EnvelopeTooShort { len: datagram.len(), min: min_len })?;
        if !verify_eih_tag(creds.i_psk_sub, creds.u_psk, &s_prefix_nonce, &tag) {
            return Err(WireError::AeadAuthFailed);
        }
        aad_buf[16..32].copy_from_slice(&tag);
        (56usize, 32usize)
    } else { (40usize, 16usize) };
    let replay_witness = replay_window
        .pre_check_before_aead(pkt_counter)
        .ok_or(WireError::ReplayDetected(pkt_counter))?;
    let body_plain = xchacha20_poly1305_decrypt(k_body, &s_prefix_nonce, &aad_buf[..aad_len],
        &datagram[cipher_offset..]).map_err(|_| WireError::AeadAuthFailed)?;
    if body_plain.len() < 2 {
        return Err(WireError::EnvelopeTooShort { len: body_plain.len(), min: 2 });
    }
    let frame_type = FrameType::try_from(body_plain[0])?;
    let pad_len = body_plain[1];
    let pad_usize = usize::from(pad_len);
    let available = body_plain.len() - 2;
    if pad_usize > available {
        return Err(WireError::InvalidPadding { pad_len: pad_usize, available });
    }
    let inner_payload = body_plain[2 + pad_usize..].to_vec();
    if frame_type == FrameType::InnerIpv6Packet && inner_payload.len() > INNER_IPV6_MTU {
        return Err(WireError::FrameTooLarge { len: inner_payload.len(), max: INNER_IPV6_MTU });
    }
    if !replay_window.commit_with_witness(replay_witness) {
        return Err(WireError::ReplayDetected(pkt_counter));
    }
    Ok(DecodedStealthEnvelope { session_id, pkt_counter, frame_type, pad_len, inner_payload }) }

/// Exact 65,536-packet sliding bitmap replay window (`[u64; 1024]`) backed by
/// [`verified_wire::VerifiedReplayWindowMachine`] and move-only [`verified_wire::ReplayPreCheckWitness`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayWindow65536 {
    machine: verified_wire::VerifiedReplayWindowMachine,
    bitmap: Option<[u64; verified_wire::REPLAY_WINDOW_WORDS as usize]>,
}

impl ReplayWindow65536 {
    /// Construct an empty 65,536-packet sliding replay window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            machine: verified_wire::VerifiedReplayWindowMachine::new(),
            bitmap: None,
        }
    }
    /// Highest authenticated packet counter committed so far (`0` if uninitialized).
    #[must_use]
    pub const fn highest_seen(&self) -> u64 {
        self.machine.highest_seen()
    }
    /// Returns `true` once at least one packet has been committed.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.machine.is_initialized()
    }
    #[inline]
    fn is_bit_set(&self, counter: u64) -> bool {
        match &self.bitmap {
            None => false,
            Some(bits) => {
                let word_idx = verified_wire::replay_window_word_idx(counter);
                let bit = verified_wire::replay_window_bit_pos(counter);
                (bits[word_idx] & (1u64 << bit)) != 0
            }
        }
    }
    /// Phase 1 (Pre-AEAD): Read-only freshness check minting a linear [`verified_wire::ReplayPreCheckWitness`].
    #[must_use]
    pub fn pre_check_before_aead(&self, counter: u64) -> Option<verified_wire::ReplayPreCheckWitness> {
        let bit_set = self.is_bit_set(counter);
        self.machine.pre_check(counter, bit_set)
    }
    /// Read-only pre-AEAD replay check: returns `true` iff `counter` is fresh.
    #[must_use]
    pub fn check_before_aead(&self, counter: u64) -> bool {
        self.pre_check_before_aead(counter).is_some()
    }
    /// Phase 2 (Post-AEAD): Consume linear [`verified_wire::ReplayPreCheckWitness`] and commit `counter` into the sliding ring.
    pub fn commit_with_witness(&mut self, witness: verified_wire::ReplayPreCheckWitness) -> bool {
        let counter = witness.counter();
        let was_init = self.machine.is_initialized();
        let prev_highest = self.machine.highest_seen();
        let bit_set_now = self.is_bit_set(counter);
        if !self.machine.commit_with_witness(witness, bit_set_now) {
            return false;
        }
        let Some(bitmap) = &mut self.bitmap else {
            debug_assert!(!was_init);
            let mut fresh = [0u64; verified_wire::REPLAY_WINDOW_WORDS as usize];
            let word_idx = verified_wire::replay_window_word_idx(counter);
            let bit = verified_wire::replay_window_bit_pos(counter);
            fresh[word_idx] = 1u64 << bit;
            self.bitmap = Some(fresh);
            return true;
        };
        if counter > prev_highest {
            let shift = counter - prev_highest;
            if shift >= REPLAY_WINDOW_BITS {
                bitmap.fill(0);
                let new_word = verified_wire::replay_window_word_idx(counter);
                let new_bit = verified_wire::replay_window_bit_pos(counter);
                bitmap[new_word] = 1u64 << new_bit;
            } else {
                let old_word = prev_highest / 64;
                let old_bit = verified_wire::replay_window_bit_pos(prev_highest);
                let new_word = counter / 64;
                let new_bit = verified_wire::replay_window_bit_pos(counter);
                if old_word == new_word {
                    let keep_low = if old_bit == 63 { u64::MAX } else { (1u64 << (old_bit + 1)) - 1 };
                    let keep_high = if new_bit == 63 { 0 } else { !((1u64 << (new_bit + 1)) - 1) };
                    let idx = (old_word % verified_wire::REPLAY_WINDOW_WORDS) as usize;
                    bitmap[idx] = (bitmap[idx] & (keep_low | keep_high)) | (1u64 << new_bit);
                } else {
                    let keep_low = if old_bit == 63 { u64::MAX } else { (1u64 << (old_bit + 1)) - 1 };
                    bitmap[(old_word % verified_wire::REPLAY_WINDOW_WORDS) as usize] &= keep_low;
                    let mut w = old_word + 1;
                    while w < new_word {
                        bitmap[(w % verified_wire::REPLAY_WINDOW_WORDS) as usize] = 0;
                        w += 1;
                    }
                    let keep_high = if new_bit == 63 { 0 } else { !((1u64 << (new_bit + 1)) - 1) };
                    let new_idx = (new_word % verified_wire::REPLAY_WINDOW_WORDS) as usize;
                    bitmap[new_idx] = (bitmap[new_idx] & keep_high) | (1u64 << new_bit);
                }
            }
            return true;
        }
        let word_idx = verified_wire::replay_window_word_idx(counter);
        let bit = verified_wire::replay_window_bit_pos(counter);
        bitmap[word_idx] |= 1u64 << bit;
        true
    }
    /// Post-AEAD replay window commit: returns `true` and records `counter` iff fresh.
    pub fn commit_after_aead(&mut self, counter: u64) -> bool {
        let Some(witness) = self.pre_check_before_aead(counter) else {
            return false;
        };
        self.commit_with_witness(witness)
    }
}

/// Deterministic 600-second bounded handshake replay tracker (`<= 16,384` entries).
#[derive(Clone, Debug, Default)]
pub struct HandshakeReplayTracker {
    seen: HashMap<(u64, [u8; 24]), (u64, [u8; 32])>,
    order: VecDeque<(u64, [u8; 24])>,
}

impl HandshakeReplayTracker {
    /// Construct an empty deterministic handshake replay tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }
    /// Number of active tracked `(handshake_id, s_prefix_nonce)` entries.
    #[must_use]
    pub fn len(&self) -> usize { self.seen.len() }
    /// Returns `true` if no handshake entries are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool { self.seen.is_empty() }
    /// Prune all entries older than [`HANDSHAKE_REPLAY_RETENTION_SECS`] (`600` s).
    pub fn prune_expired(&mut self, now_secs: u64) {
        let before = self.seen.len();
        self.seen.retain(|_, &mut (seen_at, _)| {
            now_secs.saturating_sub(seen_at) < HANDSHAKE_REPLAY_RETENTION_SECS
        });
        if self.seen.len() < before {
            let seen_ref = &self.seen;
            self.order.retain(|k| seen_ref.contains_key(k));
        }
    }
    /// Remove an incomplete/expired `(handshake_id, s_prefix_nonce)` entry so a
    /// legitimate retry after reassembly-slot expiry is not deadlocked for 600 s.
    pub fn remove(&mut self, handshake_id: u64, s_prefix_nonce: &[u8; 24]) -> bool {
        let key = (handshake_id, *s_prefix_nonce);
        let removed = self.seen.remove(&key).is_some();
        if removed {
            self.order.retain(|k| *k != key);
        }
        removed
    }
    /// Validate coarse clock skew (`±300` s without cookie, `±3,600` s with cookie) and reject
    /// already-recorded `(handshake_id, s_prefix_nonce)` tuples before Chunk 0 AEAD work.
    pub fn check_skew_and_replay(
        &mut self,
        handshake_id: u64,
        s_prefix_nonce: [u8; 24],
        pkt_timestamp_secs: u64,
        now_secs: u64,
        has_valid_cookie: bool,
    ) -> Result<(), WireError> {
        self.prune_expired(now_secs);
        let max_skew = if has_valid_cookie { HANDSHAKE_SKEW_WITH_COOKIE_SECS } else { HANDSHAKE_SKEW_SECS };
        if pkt_timestamp_secs.abs_diff(now_secs) > max_skew { return Err(WireError::ClockSkewOutOfRange); }
        let key = (handshake_id, s_prefix_nonce);
        if let Some(&(_, init_peer_id)) = self.seen.get(&key) {
            return Err(WireError::HandshakeReplay { handshake_id, init_peer_id });
        }
        Ok(())
    }
    /// Record an authenticated `(handshake_id, s_prefix_nonce) -> (now_secs, init_peer_id)` entry,
    /// pruning expired entries first and evicting the oldest entries if still at capacity.
    pub fn record_authenticated(
        &mut self,
        handshake_id: u64,
        s_prefix_nonce: [u8; 24],
        now_secs: u64,
        init_peer_id: [u8; 32],
    ) {
        let key = (handshake_id, s_prefix_nonce);
        if !self.seen.contains_key(&key) {
            if self.seen.len() >= MAX_HANDSHAKE_REPLAY_ENTRIES {
                self.prune_expired(now_secs);
            }
            while self.seen.len() >= MAX_HANDSHAKE_REPLAY_ENTRIES {
                let Some(old_key) = self.order.pop_front() else {
                    if let Some(victim) = self
                        .seen
                        .iter()
                        .min_by_key(|(_, (ts, _))| *ts)
                        .map(|(k, _)| *k)
                    {
                        self.seen.remove(&victim);
                    }
                    break;
                };
                if self.seen.remove(&old_key).is_some() {
                    break;
                }
            }
            self.order.push_back(key);
        }
        self.seen.insert(key, (now_secs, init_peer_id));
    }
    /// Validate coarse clock skew (`±300` s without cookie, `±3,600` s with cookie) and insert.
    pub fn check_and_insert(
        &mut self,
        handshake_id: u64,
        s_prefix_nonce: [u8; 24],
        pkt_timestamp_secs: u64,
        now_secs: u64,
        has_valid_cookie: bool,
        init_peer_id: [u8; 32],
    ) -> Result<(), WireError> {
        self.check_skew_and_replay(handshake_id, s_prefix_nonce, pkt_timestamp_secs, now_secs, has_valid_cookie)?;
        self.record_authenticated(handshake_id, s_prefix_nonce, now_secs, init_peer_id);
        Ok(())
    }
}

/// Randomized per-tunnel lifecycle timers matching Section 5.2:
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SessionLifecycleTimers {
    pub rekey_after_secs: u64,
    pub keepalive_interval_secs: u64,
    pub expiry_secs: u64,
}

impl SessionLifecycleTimers {
    /// Sample randomized rekey (`110..=145` s) and keepalive (`21..=29` s) timers
    #[must_use]
    pub fn new_randomized() -> Self {
        let mut rng = UnwrapErr(SysRng);
        Self::new_with_rng(&mut rng)
    }
    /// Sample randomized lifecycle timers using a caller-supplied RNG.
    pub fn new_with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self { rekey_after_secs: rng.random_range(REKEY_INTERVAL_MIN_SECS..=REKEY_INTERVAL_MAX_SECS),
            keepalive_interval_secs: rng.random_range(KEEPALIVE_INTERVAL_MIN_SECS..=KEEPALIVE_INTERVAL_MAX_SECS),
            expiry_secs: SESSION_EXPIRY_SECS, }
    }
    /// Returns `true` when `elapsed_since_last_tx_secs >= keepalive_interval_secs`.
    #[must_use]
    pub const fn needs_keepalive(&self, elapsed_since_last_tx_secs: u64) -> bool {
        elapsed_since_last_tx_secs >= self.keepalive_interval_secs
    }
    /// Returns `true` when `session_age_secs >= rekey_after_secs`.
    #[must_use]
    pub const fn needs_rekey(&self, session_age_secs: u64) -> bool {
        session_age_secs >= self.rekey_after_secs
    }
    /// Returns `true` when an un-rekeyed session has reached `180` s expiry.
    #[must_use]
    pub const fn is_expired(&self, session_age_secs: u64) -> bool { session_age_secs >= self.expiry_secs }
}

/// Seal a stateless Shadowsocks-2022 (`SIP022`) PSK UDP datagram using `XChaCha20-Poly1305`
/// with a fresh 24-byte CSPRNG salt/nonce, timestamp binding, and clamped random padding.
pub fn seal_sip022_psk_datagram(
    psk: &[u8; 32],
    now_unix_s: u64,
    requested_max_pad: u8,
    inner: &[u8],
) -> Result<Vec<u8>, WireError> {
    let max_inner = MAX_OUTER_UDP_PAYLOAD - SIP022_PSK_UDP_MIN_OVERHEAD;
    let clamped_max_pad = verified_wire::sip022_psk_udp_max_clamped_pad(inner.len(), requested_max_pad)
        .ok_or(WireError::FrameTooLarge { len: inner.len(), max: max_inner })?;
    let mut rng = UnwrapErr(SysRng);
    let pad_len = if clamped_max_pad == 0 { 0u8 } else { rng.random_range(0..=clamped_max_pad) };
    let mut salt = [0u8; 24];
    rng.fill_bytes(&mut salt);
    let mut salt32 = [0u8; 32];
    salt32[..24].copy_from_slice(&salt);
    let subkey = Zeroizing::new(derive_sip022_session_subkey(psk, &salt32));
    let mut plain = Vec::with_capacity(8 + 1 + usize::from(pad_len) + inner.len());
    plain.extend_from_slice(&now_unix_s.to_be_bytes());
    plain.push(pad_len);
    if pad_len > 0 {
        let start = plain.len();
        plain.resize(start + usize::from(pad_len), 0u8);
        rng.fill_bytes(&mut plain[start..]);
    }
    plain.extend_from_slice(inner);
    let ct = xchacha20_poly1305_encrypt(&subkey, &salt, SIP022_PSK_UDP_AAD, &plain)?;
    let mut out = Vec::with_capacity(salt.len() + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    debug_assert!(out.len() <= MAX_OUTER_UDP_PAYLOAD);
    Ok(out)
}

/// Open and authenticate a stateless `SIP022` PSK UDP datagram, enforcing `|ts - now| <= max_skew_s`.
pub fn open_sip022_psk_datagram(
    psk: &[u8; 32],
    now_unix_s: u64,
    max_skew_s: u64,
    pkt: &[u8],
) -> Result<(u64, Vec<u8>), WireError> {
    if pkt.len() > MAX_OUTER_UDP_PAYLOAD {
        return Err(WireError::FrameTooLarge { len: pkt.len(), max: MAX_OUTER_UDP_PAYLOAD });
    }
    if pkt.len() < SIP022_PSK_UDP_MIN_OVERHEAD {
        return Err(WireError::EnvelopeTooShort { len: pkt.len(), min: SIP022_PSK_UDP_MIN_OVERHEAD });
    }
    let salt: [u8; 24] = pkt[..24]
        .try_into()
        .map_err(|_| WireError::EnvelopeTooShort { len: pkt.len(), min: SIP022_PSK_UDP_MIN_OVERHEAD })?;
    let mut salt32 = [0u8; 32];
    salt32[..24].copy_from_slice(&salt);
    let subkey = Zeroizing::new(derive_sip022_session_subkey(psk, &salt32));
    let plain = xchacha20_poly1305_decrypt(&subkey, &salt, SIP022_PSK_UDP_AAD, &pkt[24..])
        .map_err(|_| WireError::AeadAuthFailed)?;
    if plain.len() < 9 {
        return Err(WireError::EnvelopeTooShort { len: plain.len(), min: 9 });
    }
    let ts = u64::from_be_bytes(plain[..8].try_into().expect("8-byte timestamp slice"));
    if ts.abs_diff(now_unix_s) > max_skew_s {
        return Err(WireError::ClockSkewOutOfRange);
    }
    let pad_len = usize::from(plain[8]);
    let available = plain.len() - 9;
    if pad_len > available {
        return Err(WireError::InvalidPadding { pad_len, available });
    }
    Ok((ts, plain[9 + pad_len..].to_vec()))
}

fn amnezia_xof_reader(net_key: &[u8; 32], salt: &[u8; AMNEZIA_WIRE_SALT_BYTES]) -> blake3::OutputReader {
    let mut hasher = blake3::Hasher::new_keyed(net_key);
    hasher.update(AMNEZIA_WIRE_DOMAIN);
    hasher.update(salt);
    hasher.finalize_xof()
}

fn xor_xof_stream(reader: &mut blake3::OutputReader, buf: &mut [u8]) {
    let mut chunk_mask = [0u8; 64];
    for chunk in buf.chunks_mut(64) {
        let len = chunk.len();
        reader.fill(&mut chunk_mask[..len]);
        for (b, m) in chunk.iter_mut().zip(chunk_mask[..len].iter()) {
            *b ^= *m;
        }
    }
}

/// Seal a pre-session / open-world datagram with an AmneziaWG-style `S1..S4` random junk
/// prefix (`0..=15` B) and `SIP022`-domain keyed BLAKE3 XOF obfuscation.
pub fn seal_amnezia_wire_frame(
    net_key: &[u8; 32],
    msg_tag: u8,
    max_junk_prefix: u8,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    let max_payload = MAX_OUTER_UDP_PAYLOAD - AMNEZIA_WIRE_MIN_OVERHEAD;
    let clamped_max_junk = verified_wire::amnezia_max_clamped_junk_len(payload.len(), max_junk_prefix)
        .ok_or(WireError::FrameTooLarge { len: payload.len(), max: max_payload })?;
    let mut rng = UnwrapErr(SysRng);
    let junk_len = if clamped_max_junk == 0 { 0u8 } else { rng.random_range(0..=clamped_max_junk) };
    let mut salt = [0u8; AMNEZIA_WIRE_SALT_BYTES];
    rng.fill_bytes(&mut salt);
    let mut reader = amnezia_xof_reader(net_key, &salt);
    let mut hdr_mask = [0u8; 1];
    reader.fill(&mut hdr_mask);
    let packed_hdr = verified_wire::amnezia_pack_header_byte(junk_len, msg_tag);
    let total_len = AMNEZIA_WIRE_MIN_OVERHEAD + usize::from(junk_len) + payload.len();
    debug_assert!(total_len <= MAX_OUTER_UDP_PAYLOAD);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&salt);
    out.push(packed_hdr ^ hdr_mask[0]);
    if junk_len > 0 {
        let start = out.len();
        out.resize(start + usize::from(junk_len), 0u8);
        rng.fill_bytes(&mut out[start..]);
    }
    let payload_start = out.len();
    out.extend_from_slice(payload);
    xor_xof_stream(&mut reader, &mut out[payload_start..]);
    Ok(out)
}

/// Peek the 4-bit AmneziaWG message tag in O(1) time with a single-byte XOF read and zero allocation.
#[must_use]
pub fn peek_amnezia_wire_tag(net_key: &[u8; 32], pkt: &[u8]) -> Option<u8> {
    if pkt.len() < AMNEZIA_WIRE_MIN_OVERHEAD {
        return None;
    }
    let salt: [u8; AMNEZIA_WIRE_SALT_BYTES] = pkt[..AMNEZIA_WIRE_SALT_BYTES].try_into().ok()?;
    let mut reader = amnezia_xof_reader(net_key, &salt);
    let mut hdr_mask = [0u8; 1];
    reader.fill(&mut hdr_mask);
    let (junk_len, msg_tag) = verified_wire::amnezia_unpack_header_byte(pkt[AMNEZIA_WIRE_SALT_BYTES] ^ hdr_mask[0]);
    if pkt.len() < AMNEZIA_WIRE_MIN_OVERHEAD + usize::from(junk_len) {
        return None;
    }
    Some(msg_tag)
}

/// Open an AmneziaWG-style obfuscated datagram, returning `(msg_tag, inner_payload)`.
pub fn open_amnezia_wire_frame(
    net_key: &[u8; 32],
    pkt: &[u8],
) -> Result<(u8, Vec<u8>), WireError> {
    if pkt.len() > MAX_OUTER_UDP_PAYLOAD {
        return Err(WireError::FrameTooLarge { len: pkt.len(), max: MAX_OUTER_UDP_PAYLOAD });
    }
    if pkt.len() < AMNEZIA_WIRE_MIN_OVERHEAD {
        return Err(WireError::EnvelopeTooShort { len: pkt.len(), min: AMNEZIA_WIRE_MIN_OVERHEAD });
    }
    let salt: [u8; AMNEZIA_WIRE_SALT_BYTES] = pkt[..AMNEZIA_WIRE_SALT_BYTES]
        .try_into()
        .map_err(|_| WireError::EnvelopeTooShort { len: pkt.len(), min: AMNEZIA_WIRE_MIN_OVERHEAD })?;
    let mut reader = amnezia_xof_reader(net_key, &salt);
    let mut hdr_mask = [0u8; 1];
    reader.fill(&mut hdr_mask);
    let (junk_len, msg_tag) = verified_wire::amnezia_unpack_header_byte(pkt[AMNEZIA_WIRE_SALT_BYTES] ^ hdr_mask[0]);
    let payload_offset = AMNEZIA_WIRE_MIN_OVERHEAD + usize::from(junk_len);
    if pkt.len() < payload_offset {
        return Err(WireError::EnvelopeTooShort { len: pkt.len(), min: payload_offset });
    }
    let mut payload = pkt[payload_offset..].to_vec();
    xor_xof_stream(&mut reader, &mut payload);
    Ok((msg_tag, payload))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn prove_handshake_replay_tracker_skew_bounds() {
        let mut tracker = HandshakeReplayTracker::new();
        let nonce: [u8; 24] = kani::any();
        let now: u64 = 1_700_000_000;
        let has_cookie: bool = kani::any();
        let delta: i64 = kani::any();
        kani::assume((-4_000..=4_000).contains(&delta));
        let ts = if delta >= 0 { now + delta as u64 } else { now - (-delta) as u64 };
        let max_skew = if has_cookie {
            HANDSHAKE_SKEW_WITH_COOKIE_SECS as i64
        } else { HANDSHAKE_SKEW_SECS as i64 };
        let peer_id = [0x42u8; 32];
        let res = tracker.check_and_insert(1, nonce, ts, now, has_cookie, peer_id);
        if delta.abs() > max_skew {
            assert!(matches!(res, Err(WireError::ClockSkewOutOfRange)));
        } else {
            assert!(res.is_ok());
            assert!(matches!(
                tracker.check_and_insert(1, nonce, ts, now + 599, has_cookie, peer_id),
                Err(WireError::HandshakeReplay { handshake_id: 1, init_peer_id }) if init_peer_id == peer_id
            ));
        }
    }
}
