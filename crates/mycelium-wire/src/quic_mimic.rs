// SPDX-License-Identifier: AGPL-3.0-or-later
//! Authentic RFC 9001 QUIC v1 & RFC 9369 QUIC v2 Initial synthesis, key-less

use aes::Aes128;
use aes::cipher::{Array as AesArray, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use hkdf::Hkdf;
use rand::RngExt;
use rand::rngs::SysRng;
use rand_core::{CryptoRng, Rng, UnwrapErr};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::WireError;
use crate::verified_wire;

/// Minimum UDP datagram size for QUIC Initial synthesis (RFC 9000 Section 14.1).
pub const QUIC_INITIAL_MIN_BYTES: usize = verified_wire::QUIC_INITIAL_MIN_BYTES;

/// Maximum UDP datagram size for QUIC Initial synthesis in Section 5.1.
pub const QUIC_INITIAL_MAX_BYTES: usize = verified_wire::QUIC_INITIAL_MAX_BYTES;

/// RFC 9001 Section 5.2 QUIC v1 Initial Salt.
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 3.3 QUIC v2 Initial Salt.
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// RFC 9000 QUIC v1 wire version.
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// RFC 9369 QUIC v2 wire version.
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// Fixed byte length of the authentic RFC 9001 Section 5.4.3 QUIC 1-RTT short header wrapper
/// (`1 B flags + 8 B dcid + 2 B protected pkt_num + 4 B keyed authenticator tag = 15 B`).
pub const QUIC_1RTT_SHORT_HDR_LEN: usize = 15;

pub(crate) const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Supported QUIC protocol versions for Section 5.1 Initial packet mimicry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum QuicMimicVersion {
    V1,
    V2,
}

impl QuicMimicVersion {
    /// Parse a 32-bit wire version field into [`QuicMimicVersion`].
    pub const fn from_u32(v: u32) -> Result<Self, WireError> {
        match v {
            QUIC_VERSION_1 => Ok(Self::V1), QUIC_VERSION_2 => Ok(Self::V2),
            _ => Err(WireError::NotQuicInitial),
        }
    }
    /// Return the 32-bit wire version number.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V1 => QUIC_VERSION_1,
            Self::V2 => QUIC_VERSION_2,
        }
    }
    /// Return the 20-byte public Initial salt for this QUIC version.
    #[must_use]
    pub const fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &QUIC_V1_INITIAL_SALT,
            Self::V2 => &QUIC_V2_INITIAL_SALT,
        }
    }
    /// Long header packet-type bits (bits 4..=5 of byte 0) for Initial packets.
    #[must_use]
    pub const fn initial_packet_type_bits(self) -> u8 {
        match self {
            Self::V1 => 0x00, // 0b00 << 4
            Self::V2 => 0x10, // 0b01 << 4 per RFC 9369 Section 3.2
        }
    }
    const fn key_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"tls13 quic key",
            Self::V2 => b"tls13 quicv2 key",
        }
    }
    const fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"tls13 quic iv",
            Self::V2 => b"tls13 quicv2 iv",
        }
    }
    const fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"tls13 quic hp",
            Self::V2 => b"tls13 quicv2 hp",
        }
    }
}

/// Client Initial protection keys derived from `DCID` and the public RFC salt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicInitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Result returned by the key-less L7 DPI dissector [`inspect_quic_initial_dpi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedQuicClientHello {
    pub version: QuicMimicVersion,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub client_hello_random: [u8; 32],
    pub sni_hostname: String,
    pub alpn_protocols: Vec<String>,
}

/// Jittered CPS (`I2`-`I3`) frames and uniform random junk train emitted after
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpsJunkTrain {
    pub cps_frames: Vec<(u64, Vec<u8>)>,
    pub junk_packets: Vec<Vec<u8>>,
}

/// TLS 1.3 `HKDF-Expand-Label` with an already `"tls13 "`-prefixed label and empty context.
pub fn tls13_hkdf_expand_label(hk: &Hkdf<Sha256>, full_label: &[u8], context: &[u8],
    out: &mut [u8]) -> Result<(), WireError> {
    let out_len = u16::try_from(out.len())
        .map_err(|_| WireError::InvalidQuicHeader("HKDF output length overflows u16"))?;
    let label_len = u8::try_from(full_label.len())
        .map_err(|_| WireError::InvalidQuicHeader("HKDF label length overflows u8"))?;
    let ctx_len = u8::try_from(context.len())
        .map_err(|_| WireError::InvalidQuicHeader("HKDF context length overflows u8"))?;
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(label_len);
    info.extend_from_slice(full_label);
    info.push(ctx_len);
    info.extend_from_slice(context);
    hk.expand(&info, out).map_err(|_| WireError::InvalidQuicHeader("HKDF-Expand failed"))
}

/// Derive public QUIC v1/v2 client Initial `(key, iv, hp)` from `dcid`.
pub fn derive_client_initial_keys(version: QuicMimicVersion,
    dcid: &[u8]) -> Result<QuicInitialKeys, WireError> {
    let (_, initial_hk) = Hkdf::<Sha256>::extract(Some(version.initial_salt()), dcid);
    let mut client_initial_secret = [0u8; 32];
    tls13_hkdf_expand_label(&initial_hk, b"tls13 client in", b"", &mut client_initial_secret)?;
    let client_hk = Hkdf::<Sha256>::from_prk(&client_initial_secret)
        .map_err(|_| WireError::InvalidQuicHeader("invalid client initial PRK"))?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    tls13_hkdf_expand_label(&client_hk, version.key_label(), b"", &mut key)?;
    tls13_hkdf_expand_label(&client_hk, version.iv_label(), b"", &mut iv)?;
    tls13_hkdf_expand_label(&client_hk, version.hp_label(), b"", &mut hp)?;
    Ok(QuicInitialKeys { key, iv, hp })
}

/// Compute the 32-byte Mycelium responder recognition token embedded in `ClientHello.random`.
#[must_use]
pub fn compute_cover_random_token(
    cover_psk: &[u8; 32],
    dcid: &[u8],
    epoch_window: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(cover_psk);
    hasher.update(dcid);
    hasher.update(&epoch_window.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Synthesize a cryptographically authentic 1,200..=1,350-byte QUIC v1 or v2
pub fn synthesize_quic_initial(
    version: QuicMimicVersion,
    cover_sni: &str,
    cover_psk: &[u8; 32],
    epoch_window: u64,
    target_size: usize,
) -> Result<Vec<u8>, WireError> {
    let mut rng = UnwrapErr(SysRng);
    synthesize_quic_initial_with_rng(version, cover_sni, cover_psk, epoch_window, target_size, &mut rng)
}

/// Deterministic / caller-RNG variant of [`synthesize_quic_initial`].
pub fn synthesize_quic_initial_with_rng<R: CryptoRng + ?Sized>(
    version: QuicMimicVersion,
    cover_sni: &str,
    cover_psk: &[u8; 32],
    epoch_window: u64,
    target_size: usize,
    rng: &mut R,
) -> Result<Vec<u8>, WireError> {
    if !(QUIC_INITIAL_MIN_BYTES..=QUIC_INITIAL_MAX_BYTES).contains(&target_size) {
        return Err(WireError::InvalidTargetSize { size: target_size, min: QUIC_INITIAL_MIN_BYTES,
            max: QUIC_INITIAL_MAX_BYTES, });
    }
    if cover_sni.is_empty() || cover_sni.len() > 255 {
        return Err(WireError::InvalidTlsClientHello(
            "SNI hostname must be 1..=255 bytes",
        ));
    }
    let dcid_len = rng.random_range(8usize..=16);
    let scid_len = rng.random_range(8usize..=16);
    let mut dcid = vec![0u8; dcid_len];
    let mut scid = vec![0u8; scid_len];
    rng.fill_bytes(&mut dcid);
    rng.fill_bytes(&mut scid);
    let client_random = compute_cover_random_token(cover_psk, &dcid, epoch_window);
    let client_hello = build_greased_tls13_client_hello(cover_sni, &client_random, &scid, rng)?;
    let mut crypto_frame = Vec::with_capacity(8 + client_hello.len());
    crypto_frame.push(0x06);
    encode_quic_varint(0, &mut crypto_frame);
    encode_quic_varint(client_hello.len() as u64, &mut crypto_frame);
    crypto_frame.extend_from_slice(&client_hello);
    let pn_len: usize = 2;
    let pn_bytes: [u8; 2] = [0x00, 0x01];
    let first_byte_unprotected: u8 = 0x80 | 0x40 | version.initial_packet_type_bits() | ((pn_len as u8) - 1);
    let prefix_len = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1;
    let length_field_size = 2usize;
    let total_header_len = prefix_len + length_field_size + pn_len;
    let gcm_tag_len = 16usize;
    let plaintext_len = verified_wire::quic_initial_plaintext_budget(
        target_size,
        total_header_len,
        gcm_tag_len,
    )
    .ok_or(WireError::InvalidTargetSize {
        size: target_size,
        min: QUIC_INITIAL_MIN_BYTES,
        max: QUIC_INITIAL_MAX_BYTES,
    })?;
    if crypto_frame.len() > plaintext_len {
        return Err(WireError::FrameTooLarge { len: crypto_frame.len(), max: plaintext_len });
    }
    let mut plaintext = Vec::with_capacity(plaintext_len);
    plaintext.extend_from_slice(&crypto_frame);
    plaintext.resize(plaintext_len, 0x00);
    let quic_length_val = (pn_len + plaintext_len + gcm_tag_len) as u64;
    let mut header = Vec::with_capacity(total_header_len);
    header.push(first_byte_unprotected);
    header.extend_from_slice(&version.as_u32().to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(&scid);
    header.push(0x00); // token length = 0
    encode_quic_varint_2b(quic_length_val, &mut header)?;
    let pn_offset = header.len();
    header.extend_from_slice(&pn_bytes);
    let keys = derive_client_initial_keys(version, &dcid)?;
    let nonce = make_quic_nonce(&keys.iv, &pn_bytes);
    let cipher = Aes128Gcm::new_from_slice(&keys.key)
        .map_err(|_| WireError::InvalidQuicHeader("AES-128-GCM key init"))?;
    let ciphertext = cipher.encrypt(&GcmNonce::from(nonce),
            Payload { msg: &plaintext, aad: &header },
        ).map_err(|_| WireError::AeadAuthFailed)?;
    let mut datagram = Vec::with_capacity(target_size);
    datagram.extend_from_slice(&header);
    datagram.extend_from_slice(&ciphertext);
    debug_assert_eq!(datagram.len(), target_size);
    let sample_offset = pn_offset + 4;
    let sample: [u8; 16] = datagram[sample_offset..sample_offset + 16]
        .try_into().map_err(|_| WireError::InvalidQuicHeader("insufficient sample bytes for HP"))?;
    let mask = aes128_ecb_mask(&keys.hp, &sample);
    datagram[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        datagram[pn_offset + i] ^= mask[1 + i];
    }
    Ok(datagram)
}

/// Key-less L7 DPI dissector mirroring inline routers (`hrneo` NFLOG inspection):
pub fn inspect_quic_initial_dpi(datagram: &[u8]) -> Result<ParsedQuicClientHello, WireError> {
    if datagram.len() < 40 {
        return Err(WireError::EnvelopeTooShort { len: datagram.len(), min: 40 });
    }
    if (datagram[0] & 0xC0) != 0xC0 { return Err(WireError::NotQuicInitial); }
    let version_u32 = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let version = QuicMimicVersion::from_u32(version_u32)?;
    let mut pos = 5usize;
    let dcid_len = *datagram.get(pos).ok_or(WireError::InvalidQuicHeader("truncated dcid_len"))? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > datagram.len() {
        return Err(WireError::InvalidQuicHeader("invalid dcid length"));
    }
    let dcid = datagram[pos..pos + dcid_len].to_vec();
    pos += dcid_len;
    let scid_len = *datagram.get(pos).ok_or(WireError::InvalidQuicHeader("truncated scid_len"))? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > datagram.len() {
        return Err(WireError::InvalidQuicHeader("invalid scid length"));
    }
    let scid = datagram[pos..pos + scid_len].to_vec();
    pos += scid_len;
    let (token_len, token_vlen) = decode_quic_varint(&datagram[pos..])?;
    pos += token_vlen;
    let token_len_usize = usize::try_from(token_len).map_err(|_| WireError::InvalidQuicHeader("token overflow"))?;
    if pos + token_len_usize > datagram.len() {
        return Err(WireError::InvalidQuicHeader("truncated token"));
    }
    pos += token_len_usize;
    let (quic_len, len_vlen) = decode_quic_varint(&datagram[pos..])?;
    pos += len_vlen;
    let quic_len_usize = usize::try_from(quic_len).map_err(|_| WireError::InvalidQuicHeader("length overflow"))?;
    let pn_offset = pos;
    if pn_offset.saturating_add(quic_len_usize) > datagram.len() {
        return Err(WireError::InvalidQuicHeader(
            "QUIC length exceeds datagram",
        ));
    }
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > datagram.len() {
        return Err(WireError::InvalidQuicHeader(
            "insufficient bytes for 16 B header-protection sample",
        ));
    }
    let keys = derive_client_initial_keys(version, &dcid)?;
    let sample: [u8; 16] = datagram[sample_offset..sample_offset + 16]
        .try_into().map_err(|_| WireError::InvalidQuicHeader("sample slice"))?;
    let mask = aes128_ecb_mask(&keys.hp, &sample);
    let first_byte_unprotected = datagram[0] ^ (mask[0] & 0x0f);
    if (first_byte_unprotected & 0x30) != version.initial_packet_type_bits() {
        return Err(WireError::NotQuicInitial);
    }
    let pn_len = ((first_byte_unprotected & 0x03) + 1) as usize;
    if quic_len_usize < pn_len + 16 {
        return Err(WireError::InvalidQuicHeader(
            "QUIC payload too short for PN + GCM tag",
        ));
    }
    let mut pn_bytes = [0u8; 4];
    for i in 0..pn_len {
        pn_bytes[i] = datagram[pn_offset + i] ^ mask[1 + i];
    }
    let mut aad = Vec::with_capacity(pn_offset + pn_len);
    aad.push(first_byte_unprotected);
    aad.extend_from_slice(&datagram[1..pn_offset]);
    aad.extend_from_slice(&pn_bytes[..pn_len]);
    let nonce = make_quic_nonce(&keys.iv, &pn_bytes[..pn_len]);
    let ciphertext = &datagram[pn_offset + pn_len..pn_offset + quic_len_usize];
    let cipher = Aes128Gcm::new_from_slice(&keys.key)
        .map_err(|_| WireError::InvalidQuicHeader("AES-128-GCM key init"))?;
    let plaintext = cipher.decrypt(&GcmNonce::from(nonce),
            Payload { msg: ciphertext, aad: &aad },
        ).map_err(|_| WireError::QuicDecryptFailed)?;
    let crypto_stream = extract_quic_crypto_stream(&plaintext)?;
    let (client_hello_random, sni_hostname, alpn_protocols) = parse_tls13_client_hello(&crypto_stream)?;
    Ok(ParsedQuicClientHello { version, dcid, scid, client_hello_random, sni_hostname, alpn_protocols }) }

/// Mycelium responder recognition check: runs [`inspect_quic_initial_dpi`] on
pub fn recognize_mycelium_quic_initial(
    datagram: &[u8],
    cover_psk: &[u8; 32],
    current_epoch_window: u64,
) -> Result<bool, WireError> {
    let parsed = inspect_quic_initial_dpi(datagram)?;
    let expected = compute_cover_random_token(cover_psk, &parsed.dcid, current_epoch_window);
    Ok(bool::from(parsed.client_hello_random.ct_eq(&expected)))
}

/// Synthesize jittered `I2`-`I3` CPS frames plus `2..=5` packets of `64..=256 B`
pub fn synthesize_cps_junk_train() -> Result<CpsJunkTrain, WireError> {
    let mut rng = UnwrapErr(SysRng);
    synthesize_cps_junk_train_with_rng(&mut rng)
}

/// Deterministic / caller-RNG variant of [`synthesize_cps_junk_train`].
pub fn synthesize_cps_junk_train_with_rng<R: CryptoRng + ?Sized>(
    rng: &mut R,
) -> Result<CpsJunkTrain, WireError> {
    let mut cps_frames = Vec::with_capacity(2);
    for _ in 0..2 {
        let len = rng.random_range(128usize..=512);
        let delay_us = rng.random_range(1_500u64..=12_000);
        let mut frame = vec![0u8; len];
        rng.fill_bytes(&mut frame);
        cps_frames.push((delay_us, frame));
    }
    let junk_count = rng.random_range(2usize..=5);
    let mut junk_packets = Vec::with_capacity(junk_count);
    for _ in 0..junk_count {
        let len = rng.random_range(64usize..=256);
        let mut pkt = vec![0u8; len];
        rng.fill_bytes(&mut pkt);
        junk_packets.push(pkt);
    }
    Ok(CpsJunkTrain { cps_frames, junk_packets }) }

fn derive_1rtt_hp_and_auth_keys(cover_psk: &[u8; 32], dcid: &[u8; 8]) -> ([u8; 16], [u8; 32]) {
    let mut h = blake3::Hasher::new_keyed(cover_psk);
    h.update(b"mycelium-quic-1rtt-short-hp-v1");
    h.update(dcid);
    let mut material = [0u8; 48];
    h.finalize_xof().fill(&mut material);
    let mut hp_key = [0u8; 16];
    hp_key.copy_from_slice(&material[..16]);
    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(&material[16..48]);
    (hp_key, auth_key)
}

fn compute_1rtt_short_tag(
    auth_key: &[u8; 32],
    unprotected_flags: u8,
    dcid: &[u8; 8],
    unprotected_pn: &[u8; 2],
    inner: &[u8],
) -> [u8; 4] {
    let mut h = blake3::Hasher::new_keyed(auth_key);
    h.update(&[unprotected_flags]);
    h.update(dcid);
    h.update(unprotected_pn);
    h.update(inner);
    let digest = h.finalize();
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&digest.as_bytes()[..4]);
    tag
}

/// Wrap `inner` (`>= 16` B) in an authentic RFC 9001 Section 5.4.3 AES-128-ECB protected
/// QUIC 1-RTT short header (`1 B flags + 8 B dcid + 2 B pkt_num + 4 B authenticator tag`).
/// Returns `None` if `inner.len() < 16` (insufficient header-protection sample bytes).
#[must_use]
pub fn wrap_quic_1rtt_short_header(cover_psk: &[u8; 32], inner: &[u8]) -> Option<Vec<u8>> {
    if inner.len() < 16 {
        return None;
    }
    let sample: [u8; 16] = inner[..16].try_into().ok()?;
    let mut rng = UnwrapErr(SysRng);
    let mut rand_bytes = [0u8; 11];
    rng.fill_bytes(&mut rand_bytes);
    let unprotected_flags = 0x40u8 | (rand_bytes[0] & 0x1f);
    let mut dcid = [0u8; 8];
    dcid.copy_from_slice(&rand_bytes[1..9]);
    let unprotected_pn = [rand_bytes[9], rand_bytes[10]];
    let (hp_key, auth_key) = derive_1rtt_hp_and_auth_keys(cover_psk, &dcid);
    let hp_mask = aes128_ecb_mask(&hp_key, &sample);
    let tag = compute_1rtt_short_tag(&auth_key, unprotected_flags, &dcid, &unprotected_pn, inner);
    let mut out = Vec::with_capacity(QUIC_1RTT_SHORT_HDR_LEN + inner.len());
    out.push(unprotected_flags ^ (hp_mask[0] & 0x1f));
    out.extend_from_slice(&dcid);
    out.push(unprotected_pn[0] ^ hp_mask[1]);
    out.push(unprotected_pn[1] ^ hp_mask[2]);
    out.extend_from_slice(&tag);
    out.extend_from_slice(inner);
    Some(out)
}

/// Tri-state outcome of [`unwrap_quic_1rtt_outcome`], cleanly distinguishing non-QUIC
/// raw passthrough datagrams from QUIC 1-RTT short-header mimic datagrams that failed
/// keyed header authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicUnwrapOutcome<'a> {
    /// Authenticated RFC 9001 Section 5.4.3 QUIC 1-RTT short-header wrapper carrying inner wire payload.
    QuicShort(Vec<u8>),
    /// Datagram does not match QUIC 1-RTT short-header framing (`len < 31` or `(pkt[0] & 0xC0) != 0x40`).
    RawPassthrough(&'a [u8]),
    /// Datagram matches QUIC 1-RTT short-header framing, but its 4-byte keyed authenticator failed.
    AuthFailed,
}

/// Unwrap and authenticate an RFC 9001 Section 5.4.3 QUIC 1-RTT short-header wrapper,
/// returning a closed [`QuicUnwrapOutcome`] without aliasing non-QUIC packets and failed authentication.
#[must_use]
pub fn unwrap_quic_1rtt_outcome<'a>(cover_psk: &[u8; 32], pkt: &'a [u8]) -> QuicUnwrapOutcome<'a> {
    if pkt.len() < QUIC_1RTT_SHORT_HDR_LEN + 16 || (pkt[0] & 0xC0) != 0x40 {
        return QuicUnwrapOutcome::RawPassthrough(pkt);
    }
    let Ok(dcid) = <[u8; 8]>::try_from(&pkt[1..9]) else {
        return QuicUnwrapOutcome::RawPassthrough(pkt);
    };
    let inner = &pkt[QUIC_1RTT_SHORT_HDR_LEN..];
    let Ok(sample) = <[u8; 16]>::try_from(&inner[..16]) else {
        return QuicUnwrapOutcome::RawPassthrough(pkt);
    };
    let (hp_key, auth_key) = derive_1rtt_hp_and_auth_keys(cover_psk, &dcid);
    let hp_mask = aes128_ecb_mask(&hp_key, &sample);
    let unprotected_flags = pkt[0] ^ (hp_mask[0] & 0x1f);
    let unprotected_pn = [pkt[9] ^ hp_mask[1], pkt[10] ^ hp_mask[2]];
    let expected_tag = compute_1rtt_short_tag(&auth_key, unprotected_flags, &dcid, &unprotected_pn, inner);
    if bool::from(expected_tag.ct_eq(&pkt[11..15])) {
        QuicUnwrapOutcome::QuicShort(inner.to_vec())
    } else {
        QuicUnwrapOutcome::AuthFailed
    }
}

fn aes128_ecb_mask(hp_key: &[u8; 16], sample: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(&AesArray::from(*hp_key));
    let mut block = AesArray::from(*sample);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

fn make_quic_nonce(iv: &[u8; 12], pn: &[u8]) -> [u8; 12] {
    let mut nonce = *iv;
    let start = 12 - pn.len();
    for (i, &b) in pn.iter().enumerate() {
        nonce[start + i] ^= b;
    }
    nonce
}

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let encoded = (val as u16) | 0x4000;
        out.extend_from_slice(&encoded.to_be_bytes());
    } else if val < 1_073_741_824 {
        let encoded = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&encoded.to_be_bytes());
    } else {
        let encoded = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&encoded.to_be_bytes());
    }
}

fn encode_quic_varint_2b(val: u64, out: &mut Vec<u8>) -> Result<(), WireError> {
    if val >= 16_384 {
        return Err(WireError::InvalidQuicHeader(
            "QUIC length exceeds 2-byte varint ceiling",
        ));
    }
    let encoded = (val as u16) | 0x4000;
    out.extend_from_slice(&encoded.to_be_bytes());
    Ok(())
}

fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), WireError> {
    let first = *buf.first().ok_or(WireError::InvalidQuicHeader("empty varint"))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len { return Err(WireError::InvalidQuicHeader("truncated varint")); }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

fn build_greased_tls13_client_hello<R: CryptoRng + ?Sized>(
    cover_sni: &str,
    client_random: &[u8; 32],
    scid: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, WireError> {
    let grease_cs = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
    let grease_ext1 = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
    let grease_ext2 = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
    let grease_ver = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
    let grease_grp = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
    let mut legacy_session_id = [0u8; 32];
    rng.fill_bytes(&mut legacy_session_id);
    let mut key_share_x25519 = [0u8; 32];
    rng.fill_bytes(&mut key_share_x25519);
    let mut body = Vec::with_capacity(320);
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(&legacy_session_id);
    body.extend_from_slice(&8u16.to_be_bytes());
    body.extend_from_slice(&grease_cs.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&0x1302u16.to_be_bytes()); // TLS_AES_256_GCM_SHA384
    body.extend_from_slice(&0x1303u16.to_be_bytes()); // TLS_CHACHA20_POLY1305_SHA256
    body.push(1);
    body.push(0x00);
    let mut exts = Vec::with_capacity(240);
    exts.extend_from_slice(&grease_ext1.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());
    let sni_bytes = cover_sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_len = 2 + sni_entry_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.push(4);
    exts.extend_from_slice(&grease_ver.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&8u16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&grease_grp.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&0x0017u16.to_be_bytes());
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&8u16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&0x0403u16.to_be_bytes()); // ecdsa_secp256r1_sha256
    exts.extend_from_slice(&0x0804u16.to_be_bytes()); // rsa_pss_rsae_sha256
    exts.extend_from_slice(&0x0807u16.to_be_bytes()); // ed25519
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    let ks_list_len = (2 + 2 + 1) + (2 + 2 + 32);
    exts.extend_from_slice(&((2 + ks_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(ks_list_len as u16).to_be_bytes());
    exts.extend_from_slice(&grease_grp.to_be_bytes());
    exts.extend_from_slice(&1u16.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&key_share_x25519);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(b"h3");
    let mut tp = Vec::with_capacity(32);
    encode_quic_varint(0x04, &mut tp);
    encode_quic_varint(4, &mut tp);
    encode_quic_varint(0x10_0000, &mut tp);
    encode_quic_varint(0x08, &mut tp);
    encode_quic_varint(2, &mut tp);
    encode_quic_varint(100, &mut tp);
    encode_quic_varint(0x0f, &mut tp);
    encode_quic_varint(scid.len() as u64, &mut tp);
    tp.extend_from_slice(scid);
    exts.extend_from_slice(&0x0039u16.to_be_bytes());
    exts.extend_from_slice(&(tp.len() as u16).to_be_bytes());
    exts.extend_from_slice(&tp);
    exts.extend_from_slice(&grease_ext2.to_be_bytes());
    exts.extend_from_slice(&1u16.to_be_bytes());
    exts.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let body_len = body.len() as u32;
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01);
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

fn extract_quic_crypto_stream(payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut pos = 0usize;
    let mut fragments: Vec<(usize, &[u8])> = Vec::new();
    let mut max_end = 0usize;
    while pos < payload.len() {
        let frame_type = payload[pos];
        pos += 1;
        match frame_type {
            0x00 | 0x01 => { }
            0x06 => {
                let (offset, o_len) = decode_quic_varint(&payload[pos..])?;
                pos += o_len;
                let (data_len, l_len) = decode_quic_varint(&payload[pos..])?;
                pos += l_len;
                let offset_u = usize::try_from(offset)
                    .map_err(|_| WireError::InvalidQuicHeader("CRYPTO offset overflow"))?;
                let len_u = usize::try_from(data_len)
                    .map_err(|_| WireError::InvalidQuicHeader("CRYPTO length overflow"))?;
                if pos.saturating_add(len_u) > payload.len() {
                    return Err(WireError::InvalidQuicHeader("truncated CRYPTO frame"));
                }
                let end = verified_wire::quic_crypto_stream_bounds_ok(offset_u, len_u)
                    .ok_or(WireError::InvalidQuicHeader("CRYPTO stream exceeds 4 KiB"))?;
                debug_assert!(end <= verified_wire::QUIC_CRYPTO_STREAM_MAX_BYTES);
                fragments.push((offset_u, &payload[pos..pos + len_u]));
                if end > max_end { max_end = end; }
                pos += len_u;
            }
            _ => {
                return Err(WireError::InvalidQuicHeader(
                    "unexpected frame type inside Initial packet",
                ));
            }
        }
    }
    if fragments.is_empty() || max_end == 0 {
        return Err(WireError::InvalidQuicHeader("missing CRYPTO frame"));
    }
    let mut out = vec![0u8; max_end];
    for (offset, slice) in fragments {
        out[offset..offset + slice.len()].copy_from_slice(slice);
    }
    Ok(out)
}

fn parse_tls13_client_hello(data: &[u8]) -> Result<([u8; 32], String, Vec<String>), WireError> {
    if data.len() < 4 { return Err(WireError::InvalidTlsClientHello("truncated handshake header")); }
    if data[0] != 0x01 { return Err(WireError::InvalidTlsClientHello("not ClientHello (0x01)")); }
    let msg_len = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
    if 4usize.saturating_add(msg_len) > data.len() {
        return Err(WireError::InvalidTlsClientHello("truncated ClientHello body"));
    }
    let body = &data[4..4 + msg_len];
    if body.len() < 34 { return Err(WireError::InvalidTlsClientHello("ClientHello too short")); }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    let mut pos = 34usize;
    let sid_len = *body.get(pos).ok_or(WireError::InvalidTlsClientHello("missing session_id len"))? as usize;
    pos += 1;
    if sid_len > 32 || pos + sid_len > body.len() {
        return Err(WireError::InvalidTlsClientHello("invalid session_id"));
    }
    pos += sid_len;
    if pos + 2 > body.len() { return Err(WireError::InvalidTlsClientHello("missing cipher_suites len")); }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len < 2 || cs_len % 2 != 0 || pos + cs_len > body.len() {
        return Err(WireError::InvalidTlsClientHello("invalid cipher_suites"));
    }
    pos += cs_len;
    let comp_len = *body.get(pos).ok_or(WireError::InvalidTlsClientHello("missing compression len"))? as usize;
    pos += 1;
    if comp_len == 0 || pos + comp_len > body.len() {
        return Err(WireError::InvalidTlsClientHello("invalid compression"));
    }
    pos += comp_len;
    if pos + 2 > body.len() { return Err(WireError::InvalidTlsClientHello("missing extensions len")); }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > body.len() { return Err(WireError::InvalidTlsClientHello("truncated extensions")); }
    let exts_end = pos + exts_len;
    let mut sni_hostname: Option<String> = None;
    let mut alpn_protocols = Vec::new();
    let mut has_tls13 = false;
    while pos < exts_end {
        if pos + 4 > exts_end {
            return Err(WireError::InvalidTlsClientHello("truncated extension header"));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return Err(WireError::InvalidTlsClientHello("truncated extension data"));
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            0x0000 => {
                if ext_data.len() < 2 {
                    return Err(WireError::InvalidTlsClientHello("short SNI extension"));
                }
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                if 2 + list_len > ext_data.len() {
                    return Err(WireError::InvalidTlsClientHello("truncated SNI list"));
                }
                let mut spos = 2usize;
                while spos < 2 + list_len {
                    if spos + 3 > 2 + list_len {
                        return Err(WireError::InvalidTlsClientHello("truncated SNI entry"));
                    }
                    let name_type = ext_data[spos];
                    let name_len = u16::from_be_bytes([ext_data[spos + 1], ext_data[spos + 2]]) as usize;
                    spos += 3;
                    if spos + name_len > 2 + list_len {
                        return Err(WireError::InvalidTlsClientHello("truncated SNI hostname"));
                    }
                    if name_type == 0x00 {
                        let host = core::str::from_utf8(&ext_data[spos..spos + name_len])
                            .map_err(|_| WireError::InvalidTlsClientHello("non-UTF8 SNI"))?;
                        sni_hostname = Some(host.to_string());
                    }
                    spos += name_len;
                }
            }
            0x0010 => {
                if ext_data.len() >= 2 {
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    if 2 + list_len <= ext_data.len() {
                        let mut apos = 2usize;
                        while apos < 2 + list_len {
                            let plen = ext_data[apos] as usize;
                            apos += 1;
                            if plen == 0 || apos + plen > 2 + list_len {
                                return Err(WireError::InvalidTlsClientHello("invalid ALPN"));
                            }
                            let proto = String::from_utf8_lossy(&ext_data[apos..apos + plen]).into_owned();
                            alpn_protocols.push(proto);
                            apos += plen;
                        }
                    }
                }
            }
            0x002b => {
                if let Some(&vlen) = ext_data.first() {
                    let vlen = vlen as usize;
                    if vlen < ext_data.len() && vlen % 2 == 0 {
                        for chunk in ext_data[1..1 + vlen].chunks_exact(2) {
                            if u16::from_be_bytes([chunk[0], chunk[1]]) == 0x0304 { has_tls13 = true; }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !has_tls13 {
        return Err(WireError::InvalidTlsClientHello(
            "supported_versions missing TLS 1.3 (0x0304)",
        ));
    }
    let sni = sni_hostname.ok_or(WireError::InvalidTlsClientHello("missing SNI extension"))?;
    Ok((random, sni, alpn_protocols))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc9001_kat_quic_v1_v2_dpi_and_cps_bounds() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = derive_client_initial_keys(QuicMimicVersion::V1, &dcid).unwrap();
        assert_eq!(keys.key, [0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d]);
        assert_eq!(keys.iv, [0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]);
        assert_eq!(keys.hp, [0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2]);
        let cover_psk = [0x42u8; 32];
        let epoch_window = 1_700_000_120u64 / 60;
        let cover_sni = "cdn.example-cover.net";
        for (ver, size) in [(QuicMimicVersion::V1, 1_200usize), (QuicMimicVersion::V2, 1_350)] {
            let d = synthesize_quic_initial(ver, cover_sni, &cover_psk, epoch_window, size).unwrap();
            assert_eq!(d.len(), size);
            let parsed = inspect_quic_initial_dpi(&d).unwrap();
            assert_eq!((parsed.version, parsed.sni_hostname.as_str()), (ver, cover_sni));
            assert!(recognize_mycelium_quic_initial(&d, &cover_psk, epoch_window).unwrap());
            assert!(!recognize_mycelium_quic_initial(&d, &[0x99; 32], epoch_window).unwrap());
        }
        let train = synthesize_cps_junk_train().unwrap();
        assert_eq!(train.cps_frames.len(), 2);
        assert!((2..=5).contains(&train.junk_packets.len()));
    }

    #[test]
    fn quic_1rtt_short_header_aes128_ecb_roundtrip_and_tamper() {
        let psk = [0x77u8; 32];
        assert!(wrap_quic_1rtt_short_header(&psk, &[0u8; 15]).is_none());
        let inner: Vec<u8> = (0u8..64).collect();
        let wrapped = wrap_quic_1rtt_short_header(&psk, &inner).expect("wrap >= 16 B");
        assert_eq!(wrapped.len(), QUIC_1RTT_SHORT_HDR_LEN + inner.len());
        assert_eq!(wrapped[0] & 0xC0, 0x40);
        assert_eq!(
            unwrap_quic_1rtt_outcome(&psk, &wrapped),
            QuicUnwrapOutcome::QuicShort(inner.clone())
        );
        // Wrong PSK or any flipped header/payload byte fails closed with AuthFailed.
        assert_eq!(
            unwrap_quic_1rtt_outcome(&[0x88u8; 32], &wrapped),
            QuicUnwrapOutcome::AuthFailed
        );
        for idx in [0usize, 1, 8, 9, 10, 11, 14, 15, wrapped.len() - 1] {
            let mut bad = wrapped.clone();
            bad[idx] ^= 0x01;
            assert_eq!(
                unwrap_quic_1rtt_outcome(&psk, &bad),
                QuicUnwrapOutcome::AuthFailed
            );
        }
        // Flipping top header bits away from 0x40 routes to RawPassthrough.
        let mut non_short = wrapped.clone();
        non_short[0] ^= 0xC0;
        assert_eq!(
            unwrap_quic_1rtt_outcome(&psk, &non_short),
            QuicUnwrapOutcome::RawPassthrough(non_short.as_slice())
        );
        // Raw non-wrapped bytes pass through unchanged.
        let raw = vec![0x99u8; 40];
        assert_eq!(
            unwrap_quic_1rtt_outcome(&psk, &raw),
            QuicUnwrapOutcome::RawPassthrough(raw.as_slice())
        );
        // Direct RFC 9001 HP mask consistency check.
        let dcid: [u8; 8] = wrapped[1..9].try_into().unwrap();
        let sample: [u8; 16] = inner[..16].try_into().unwrap();
        let (hp_key, _) = derive_1rtt_hp_and_auth_keys(&psk, &dcid);
        let mask = aes128_ecb_mask(&hp_key, &sample);
        assert_eq!((wrapped[0] ^ (mask[0] & 0x1f)) & 0xE0, 0x40);
    }
}
