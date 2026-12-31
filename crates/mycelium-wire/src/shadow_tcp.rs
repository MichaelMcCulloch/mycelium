// SPDX-License-Identifier: AGPL-3.0-or-later
//! TCP/443 `SIP022 + Shadow-TLS v3` fallback transport (Section 5.1).

use mycelium_crypto::{ keyed_mac, verify_keyed_mac, xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt };
use rand::RngExt;
use rand::rngs::SysRng;
use rand_core::{CryptoRng, Rng, UnwrapErr};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::WireError;
use crate::quic_mimic::GREASE_TABLE;
use crate::verified_wire;

/// TLS 1.3 ContentType: Handshake (`0x16`).
pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;

/// TLS 1.3 ContentType: ChangeCipherSpec (`0x14`).
pub const TLS_CONTENT_CCS: u8 = 0x14;

/// TLS 1.3 ContentType: ApplicationData (`0x17`).
pub const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

/// TLS legacy record protocol version (`0x03 0x03`).
pub const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x03];

/// Maximum TLS record payload length per RFC 8446 Section 5.1 (`16,384` B).
pub const TLS_MAX_RECORD_PAYLOAD: usize = verified_wire::TLS_MAX_RECORD_PAYLOAD;

/// Minimum SIP022 initial padding length (`1` B).
pub const SIP022_MIN_PADDING: usize = verified_wire::SIP022_MIN_PADDING;

/// Maximum SIP022 initial padding length (`900` B).
pub const SIP022_MAX_PADDING: usize = verified_wire::SIP022_MAX_PADDING;

/// Maximum randomized RFC 8446 Section 5.4 `TLSInnerPlaintext` zero-padding tail appended
/// to post-handshake SIP022 `ApplicationData` records (`511` B, spanning two full `0..=255`
/// low-byte cycles so bulk MTU-sized frames never cluster on a narrow record length).
pub const SIP022_DATA_MAX_PADDING: usize = 511;

/// SIP022 client header type byte.
pub const SIP022_HEADER_TYPE_CLIENT: u8 = 0x00;

/// SIP022 server header type byte.
pub const SIP022_HEADER_TYPE_SERVER: u8 = 0x01;

/// Allowed timestamp skew on SIP022 initial header (`±300` s per Section 5.2).
pub const SIP022_MAX_TIMESTAMP_SKEW_SECS: u64 = verified_wire::SIP022_MAX_TIMESTAMP_SKEW_SECS;

/// Maximum bytes drained on a failed SIP022 decoy read before closing (`16,384` B = 16 KiB).
pub const MAX_SIP022_DECOY_DRAIN_BYTES: usize = verified_wire::MAX_SIP022_DECOY_DRAIN_BYTES;

/// Maximum total wall-clock time spent draining a failed SIP022 decoy stream (`1,500` ms).
pub const SIP022_DECOY_DRAIN_TIMEOUT_MS: u64 = verified_wire::SIP022_DECOY_DRAIN_TIMEOUT_MS;

const SIP022_SESSION_SUBKEY_CTX: &str = "shadowsocks 2022 session subkey";
const SIP022_FIXED_HEADER_PLAIN_LEN: usize = 11; // type(1) + ts(8) + var_cipher_len(2)
const SIP022_FIXED_HEADER_CIPHER_LEN: usize = SIP022_FIXED_HEADER_PLAIN_LEN + 16; // 27 B

/// Shadow-TLS v3 handshake record carrier producing authentic TLS 1.3
#[derive(Clone, Debug)]
pub struct ShadowTlsHandshakeCarrier;

impl ShadowTlsHandshakeCarrier {
    /// Build a TLS 1.3 Handshake record (`0x16 0x03 0x03 || len_u16be || ...`)
    pub fn build_client_hello_record(
        cover_sni: &str,
        shadow_tls_psk: &[u8; 32],
    ) -> Result<Vec<u8>, WireError> {
        let mut rng = UnwrapErr(SysRng);
        Self::build_client_hello_record_with_rng(cover_sni, shadow_tls_psk, &mut rng)
    }
    /// Deterministic / caller-RNG variant of [`Self::build_client_hello_record`].
    pub fn build_client_hello_record_with_rng<R: CryptoRng + ?Sized>(
        cover_sni: &str,
        shadow_tls_psk: &[u8; 32],
        rng: &mut R,
    ) -> Result<Vec<u8>, WireError> {
        if cover_sni.is_empty() || cover_sni.len() > 255 {
            return Err(WireError::ShadowTlsRecordInvalid(
                "SNI hostname must be 1..=255 bytes",
            ));
        }
        let mut client_random = [0u8; 32];
        rng.fill_bytes(&mut client_random);
        let mut mac_in = Vec::with_capacity(32 + cover_sni.len());
        mac_in.extend_from_slice(&client_random);
        mac_in.extend_from_slice(cover_sni.as_bytes());
        let session_id = keyed_mac(shadow_tls_psk, &mac_in);
        let mut key_share = [0u8; 32];
        rng.fill_bytes(&mut key_share);
        let grease_cs = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
        let grease_ext1 = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
        let grease_ext2 = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
        let grease_ver = GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&client_random);
        body.push(32);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&8u16.to_be_bytes());
        body.extend_from_slice(&grease_cs.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&0x1302u16.to_be_bytes());
        body.extend_from_slice(&0x1303u16.to_be_bytes());
        body.push(1);
        body.push(0x00);
        let mut exts = Vec::with_capacity(144);
        exts.extend_from_slice(&grease_ext1.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        let sni_b = cover_sni.as_bytes();
        let entry_len = 1 + 2 + sni_b.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_b);
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.push(4);
        exts.extend_from_slice(&grease_ver.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&38u16.to_be_bytes());
        exts.extend_from_slice(&36u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&key_share);
        exts.extend_from_slice(&grease_ext2.to_be_bytes());
        exts.extend_from_slice(&1u16.to_be_bytes());
        exts.push(0x00);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let hs_len = body.len() as u32;
        let mut hs_msg = Vec::with_capacity(4 + body.len());
        hs_msg.push(0x01); // ClientHello
        hs_msg.push(((hs_len >> 16) & 0xff) as u8);
        hs_msg.push(((hs_len >> 8) & 0xff) as u8);
        hs_msg.push((hs_len & 0xff) as u8);
        hs_msg.extend_from_slice(&body);
        wrap_tls_record(TLS_CONTENT_HANDSHAKE, &hs_msg)
    }
    /// Build a Shadow-TLS v3 `ServerHello` + `ChangeCipherSpec` carrier record pair.
    pub fn build_server_hello_and_ccs(
        client_hello_record: &[u8],
        shadow_tls_psk: &[u8; 32],
    ) -> Result<Vec<u8>, WireError> {
        let (_, client_random, client_sid, _) = parse_shadow_tls_client_hello(client_hello_record)?;
        let mut server_random = [0u8; 32];
        let mut rng = UnwrapErr(SysRng);
        rng.fill_bytes(&mut server_random);
        let mut tag_in = Vec::with_capacity(64);
        tag_in.extend_from_slice(&client_random);
        tag_in.extend_from_slice(&client_sid);
        let mac = keyed_mac(shadow_tls_psk, &tag_in);
        server_random[16..32].copy_from_slice(&mac[..16]);
        let mut key_share = [0u8; 32];
        rng.fill_bytes(&mut key_share);
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&server_random);
        body.push(32);
        body.extend_from_slice(&client_sid);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0x00);
        let mut exts = Vec::with_capacity(48);
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&36u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&key_share);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let hs_len = body.len() as u32;
        let mut hs_msg = Vec::with_capacity(4 + body.len());
        hs_msg.push(0x02); // ServerHello
        hs_msg.push(((hs_len >> 16) & 0xff) as u8);
        hs_msg.push(((hs_len >> 8) & 0xff) as u8);
        hs_msg.push((hs_len & 0xff) as u8);
        hs_msg.extend_from_slice(&body);
        let mut out = wrap_tls_record(TLS_CONTENT_HANDSHAKE, &hs_msg)?;
        let ccs = wrap_tls_record(TLS_CONTENT_CCS, &[0x01])?;
        out.extend_from_slice(&ccs);
        Ok(out)
    }
    /// Verify a Shadow-TLS v3 `ClientHello` record's PSK-bound `session_id`.
    pub fn verify_client_hello_record(
        record: &[u8],
        shadow_tls_psk: &[u8; 32],
    ) -> Result<String, WireError> {
        let (sni, client_random, session_id, _) = parse_shadow_tls_client_hello(record)?;
        let mut mac_in = Vec::with_capacity(32 + sni.len());
        mac_in.extend_from_slice(&client_random);
        mac_in.extend_from_slice(sni.as_bytes());
        if !verify_keyed_mac(shadow_tls_psk, &mac_in, &session_id) {
            return Err(WireError::ShadowTlsRecordInvalid(
                "Shadow-TLS ClientHello MAC mismatch",
            ));
        }
        Ok(sni)
    }
}

/// Decoded peer SIP022 initial flight returned by [`read_sip022_peer_header_or_drain`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sip022PeerHeader {
    pub salt: [u8; 32],
    pub session_subkey: [u8; 32],
    pub header_type: u8,
    pub timestamp_secs: u64,
    pub initial_payload: Vec<u8>,
    pub padding_len: usize,
}

impl Sip022PeerHeader {
    /// Convert this verified peer initial header into a post-handshake [`Sip022ReadHalf`]
    /// starting at `chunk_counter = 2` together with the authenticated `initial_payload`.
    #[must_use]
    pub fn into_read_half(self) -> (Sip022ReadHalf, Vec<u8>) {
        (
            Sip022ReadHalf::from_subkey(self.session_subkey),
            self.initial_payload,
        )
    }
}

/// Post-handshake SIP022 stream reader owning `(subkey, VerifiedSip022SessionMachine)` so callers
/// cannot accidentally reuse or wrap AEAD nonces across `u64::MAX`.
pub struct Sip022ReadHalf {
    subkey: Zeroizing<[u8; 32]>,
    machine: verified_wire::VerifiedSip022SessionMachine,
}

impl core::fmt::Debug for Sip022ReadHalf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sip022ReadHalf")
            .field("subkey", &"[REDACTED]")
            .field("next_ctr", &self.machine.next_counter())
            .finish()
    }
}

impl Sip022ReadHalf {
    /// Construct a post-handshake SIP022 reader starting at `next_ctr = 2`.
    #[must_use]
    pub fn from_subkey(subkey: [u8; 32]) -> Self {
        Self {
            subkey: Zeroizing::new(subkey),
            machine: verified_wire::VerifiedSip022SessionMachine::new_post_handshake(),
        }
    }

    /// Construct a SIP022 reader at an explicit counter (`>= 2`) for boundary verification.
    pub fn with_starting_counter(subkey: [u8; 32], start_ctr: u64) -> Result<Self, WireError> {
        let machine =
            verified_wire::VerifiedSip022SessionMachine::with_starting_counter(start_ctr).ok_or(
                WireError::InvalidKeyMaterial("SIP022 data record counter must be >= 2"),
            )?;
        Ok(Self {
            subkey: Zeroizing::new(subkey),
            machine,
        })
    }

    /// Returns the next monotonic chunk counter, or `None` once `u64::MAX` has been consumed.
    #[must_use]
    pub const fn next_counter(&self) -> Option<u64> {
        self.machine.next_counter()
    }

    /// Read and authenticate the next post-handshake SIP022 record, advancing the counter
    /// monotonically and failing closed with [`WireError::PacketCounterExhausted`] past `u64::MAX`.
    pub async fn read_record<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Vec<u8>, WireError> {
        let ctr = self
            .machine
            .advance_counter()
            .ok_or(WireError::PacketCounterExhausted)?;
        read_sip022_data_record(reader, &self.subkey, ctr).await
    }
}

/// Post-handshake SIP022 stream writer owning `(subkey, VerifiedSip022SessionMachine)` so callers
/// cannot accidentally reuse or wrap AEAD nonces across `u64::MAX`.
pub struct Sip022WriteHalf {
    subkey: Zeroizing<[u8; 32]>,
    machine: verified_wire::VerifiedSip022SessionMachine,
}

impl core::fmt::Debug for Sip022WriteHalf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sip022WriteHalf")
            .field("subkey", &"[REDACTED]")
            .field("next_ctr", &self.machine.next_counter())
            .finish()
    }
}

impl Sip022WriteHalf {
    /// Construct a post-handshake SIP022 writer starting at `next_ctr = 2`.
    #[must_use]
    pub fn from_subkey(subkey: [u8; 32]) -> Self {
        Self {
            subkey: Zeroizing::new(subkey),
            machine: verified_wire::VerifiedSip022SessionMachine::new_post_handshake(),
        }
    }

    /// Construct a SIP022 writer at an explicit counter (`>= 2`) for boundary verification.
    pub fn with_starting_counter(subkey: [u8; 32], start_ctr: u64) -> Result<Self, WireError> {
        let machine =
            verified_wire::VerifiedSip022SessionMachine::with_starting_counter(start_ctr).ok_or(
                WireError::InvalidKeyMaterial("SIP022 data record counter must be >= 2"),
            )?;
        Ok(Self {
            subkey: Zeroizing::new(subkey),
            machine,
        })
    }

    /// Returns the next monotonic chunk counter, or `None` once `u64::MAX` has been consumed.
    #[must_use]
    pub const fn next_counter(&self) -> Option<u64> {
        self.machine.next_counter()
    }

    /// Encrypt and write the next post-handshake SIP022 record, advancing the counter
    /// monotonically and failing closed with [`WireError::PacketCounterExhausted`] past `u64::MAX`.
    pub async fn write_record<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plaintext: &[u8],
    ) -> Result<(), WireError> {
        let ctr = self
            .machine
            .advance_counter()
            .ok_or(WireError::PacketCounterExhausted)?;
        write_sip022_data_record(writer, &self.subkey, ctr, plaintext).await
    }
}

/// Bidirectional post-handshake SIP022 session pairing [`Sip022ReadHalf`] and [`Sip022WriteHalf`].
#[derive(Debug)]
pub struct Sip022Session {
    read_half: Sip022ReadHalf,
    write_half: Sip022WriteHalf,
}

impl Sip022Session {
    /// Construct a bidirectional post-handshake SIP022 session starting both directions at counter `2`.
    #[must_use]
    pub fn from_subkeys(tx_subkey: [u8; 32], rx_subkey: [u8; 32]) -> Self {
        Self {
            read_half: Sip022ReadHalf::from_subkey(rx_subkey),
            write_half: Sip022WriteHalf::from_subkey(tx_subkey),
        }
    }

    /// Split into owned `(Sip022ReadHalf, Sip022WriteHalf)` halves for concurrent RX/TX tasks.
    #[must_use]
    pub fn split(self) -> (Sip022ReadHalf, Sip022WriteHalf) {
        (self.read_half, self.write_half)
    }

    /// Mutably borrow the reader half.
    pub fn reader_mut(&mut self) -> &mut Sip022ReadHalf {
        &mut self.read_half
    }

    /// Mutably borrow the writer half.
    pub fn writer_mut(&mut self) -> &mut Sip022WriteHalf {
        &mut self.write_half
    }
}

/// Wrap raw payload bytes in a TLS 1.3 record (`content_type || 0x03 0x03 || len_u16be || payload`).
pub fn wrap_tls_record(content_type: u8, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if !verified_wire::tls_record_payload_fits(payload.len()) {
        return Err(WireError::FrameTooLarge { len: payload.len(), max: TLS_MAX_RECORD_PAYLOAD });
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&TLS_RECORD_VERSION);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Derive the 32-byte SIP022 session subkey from `psk` and the 32-byte `salt`.
#[must_use]
pub fn derive_sip022_session_subkey(psk: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(SIP022_SESSION_SUBKEY_CTX);
    hasher.update(psk);
    hasher.update(salt);
    let mut subkey = [0u8; 32];
    hasher.finalize_xof().fill(&mut subkey);
    subkey
}

fn sip022_nonce(counter: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Assemble `32 B` salt + AEAD-encrypted fixed header chunk + AEAD-encrypted
pub async fn write_sip022_initial_flight<W: AsyncWrite + Unpin>(
    writer: &mut W,
    psk: &[u8; 32],
    header_type: u8,
    timestamp_secs: u64,
    initial_payload: &[u8],
    padding_len: usize,
) -> Result<[u8; 32], WireError> {
    if !verified_wire::sip022_initial_flight_bounds_ok(padding_len, initial_payload.len())
        || !verified_wire::VerifiedSip022SessionMachine::validate_frame_with_padding(
            initial_payload.len(),
            padding_len,
        )
    {
        if !(SIP022_MIN_PADDING..=SIP022_MAX_PADDING).contains(&padding_len) {
            return Err(WireError::InvalidPadding { pad_len: padding_len, available: SIP022_MAX_PADDING });
        }
        return Err(WireError::FrameTooLarge {
            len: initial_payload.len(),
            max: verified_wire::SIP022_MAX_INITIAL_PAYLOAD,
        });
    }
    let mut rng = UnwrapErr(SysRng);
    let mut salt = [0u8; 32];
    rng.fill_bytes(&mut salt);
    let mut padding = vec![0u8; padding_len];
    for b in &mut padding {
        *b = rng.random_range(1u8..=u8::MAX);
    }
    let subkey = derive_sip022_session_subkey(psk, &salt);
    let mut var_plain = Vec::with_capacity(2 + initial_payload.len() + 2 + padding_len);
    var_plain.extend_from_slice(&(initial_payload.len() as u16).to_be_bytes());
    var_plain.extend_from_slice(initial_payload);
    var_plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
    var_plain.extend_from_slice(&padding);
    let enc_var_hdr = xchacha20_poly1305_encrypt(&subkey, &sip022_nonce(1), b"", &var_plain)?;
    let mut fixed_plain = [0u8; SIP022_FIXED_HEADER_PLAIN_LEN];
    fixed_plain[0] = header_type;
    fixed_plain[1..9].copy_from_slice(&timestamp_secs.to_be_bytes());
    fixed_plain[9..11].copy_from_slice(&(enc_var_hdr.len() as u16).to_be_bytes());
    let enc_fixed_hdr = xchacha20_poly1305_encrypt(&subkey, &sip022_nonce(0), &salt, &fixed_plain)?;
    debug_assert_eq!(enc_fixed_hdr.len(), SIP022_FIXED_HEADER_CIPHER_LEN);
    let inner_len = salt.len() + enc_fixed_hdr.len() + enc_var_hdr.len();
    if inner_len > TLS_MAX_RECORD_PAYLOAD {
        return Err(WireError::FrameTooLarge { len: inner_len, max: TLS_MAX_RECORD_PAYLOAD });
    }
    let mut contiguous = Vec::with_capacity(5 + inner_len);
    contiguous.push(TLS_CONTENT_APPLICATION_DATA);
    contiguous.extend_from_slice(&TLS_RECORD_VERSION);
    contiguous.extend_from_slice(&(inner_len as u16).to_be_bytes());
    contiguous.extend_from_slice(&salt);
    contiguous.extend_from_slice(&enc_fixed_hdr);
    contiguous.extend_from_slice(&enc_var_hdr);
    writer.write_all(&contiguous).await?;
    writer.flush().await?;
    Ok(subkey)
}

/// Write a SIP022 initial flight and immediately return an owned [`Sip022WriteHalf`]
/// starting at `chunk_counter = 2`.
pub async fn write_sip022_initial_flight_writer<W: AsyncWrite + Unpin>(
    writer: &mut W,
    psk: &[u8; 32],
    header_type: u8,
    timestamp_secs: u64,
    initial_payload: &[u8],
    padding_len: usize,
) -> Result<Sip022WriteHalf, WireError> {
    let subkey = write_sip022_initial_flight(
        writer,
        psk,
        header_type,
        timestamp_secs,
        initial_payload,
        padding_len,
    )
    .await?;
    Ok(Sip022WriteHalf::from_subkey(subkey))
}

/// Read the peer's SIP022 initial flight by assembling the 5-byte TLS record header
/// and exact `record_len` payload across arbitrarily segmented TCP reads, draining
/// decoy bytes on invalid headers or authentication failure.
pub async fn read_sip022_peer_header_or_drain<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    psk: &[u8; 32],
    expected_header_type: u8,
    now_secs: u64,
) -> Result<Sip022PeerHeader, WireError> {
    let mut scratch = [0u8; 4_096];
    let mut raw = Vec::with_capacity(512);
    while raw.len() < 5 {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Err(WireError::Sip022AuthFailed);
        }
        raw.extend_from_slice(&scratch[..n]);
    }
    let min_record_len = 32 + SIP022_FIXED_HEADER_CIPHER_LEN + 16;
    let record_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
    if raw[0] != TLS_CONTENT_APPLICATION_DATA
        || raw[1..3] != TLS_RECORD_VERSION
        || !(min_record_len..=TLS_MAX_RECORD_PAYLOAD).contains(&record_len)
    {
        let _ = writer.shutdown().await;
        let _ = drain_until_eof(reader).await;
        return Err(WireError::Sip022AuthFailed);
    }
    let expected_total = 5 + record_len;
    while raw.len() < expected_total {
        let rem = (expected_total - raw.len()).min(scratch.len());
        let n = reader.read(&mut scratch[..rem]).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Err(WireError::Sip022AuthFailed);
        }
        raw.extend_from_slice(&scratch[..n]);
    }
    match parse_and_verify_sip022_flight(&raw, psk, expected_header_type, now_secs) {
        Ok(parsed) => Ok(parsed),
        Err(_) => {
            let _ = writer.shutdown().await;
            let _ = drain_until_eof(reader).await;
            Err(WireError::Sip022AuthFailed)
        }
    }
}

async fn drain_until_eof<R: AsyncRead + Unpin>(reader: &mut R) -> usize {
    drain_until_eof_with_timeout(
        reader,
        std::time::Duration::from_millis(SIP022_DECOY_DRAIN_TIMEOUT_MS),
    )
    .await
}

async fn drain_until_eof_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
) -> usize {
    let mut sink = [0u8; 2_048];
    let mut drain_machine = verified_wire::VerifiedSip022SessionMachine::new_post_handshake();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if drain_machine.drain_potential() == 0 {
            break;
        }
        let read_cap = drain_machine.next_decoy_read_len(sink.len());
        if read_cap == 0 {
            break;
        }
        let (read_bytes, timed_out) = if tokio::time::Instant::now() >= deadline {
            (0, true)
        } else {
            match tokio::time::timeout_at(deadline, reader.read(&mut sink[..read_cap])).await {
                Ok(Ok(n)) => (n, false),
                Ok(Err(_)) => (0, false),
                Err(_) => (0, true),
            }
        };
        if !drain_machine.advance_decoy_drain(read_bytes, timed_out) {
            break;
        }
    }
    drain_machine.bytes_drained()
}

fn parse_and_verify_sip022_flight(
    raw: &[u8],
    psk: &[u8; 32],
    expected_header_type: u8,
    now_secs: u64,
) -> Result<Sip022PeerHeader, WireError> {
    let min_len = 5 + 32 + SIP022_FIXED_HEADER_CIPHER_LEN + 16;
    if raw.len() < min_len { return Err(WireError::Sip022AuthFailed); }
    if raw[0] != TLS_CONTENT_APPLICATION_DATA || raw[1..3] != TLS_RECORD_VERSION {
        return Err(WireError::Sip022AuthFailed);
    }
    let record_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
    if 5 + record_len != raw.len() || record_len < 32 + SIP022_FIXED_HEADER_CIPHER_LEN + 16 {
        return Err(WireError::Sip022AuthFailed);
    }
    let record_body = &raw[5..];
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&record_body[..32]);
    let session_subkey = derive_sip022_session_subkey(psk, &salt);
    let enc_fixed = &record_body[32..32 + SIP022_FIXED_HEADER_CIPHER_LEN];
    let fixed_plain = xchacha20_poly1305_decrypt(&session_subkey, &sip022_nonce(0), &salt, enc_fixed)
            .map_err(|_| WireError::Sip022AuthFailed)?;
    if fixed_plain.len() != SIP022_FIXED_HEADER_PLAIN_LEN { return Err(WireError::Sip022AuthFailed); }
    let header_type = fixed_plain[0];
    if !bool::from(header_type.ct_eq(&expected_header_type)) { return Err(WireError::Sip022AuthFailed); }
    let timestamp_secs = u64::from_be_bytes(fixed_plain[1..9] .try_into().map_err(|_| WireError::Sip022AuthFailed)?,
    );
    if !verified_wire::sip022_timestamp_skew_ok(timestamp_secs, now_secs) {
        return Err(WireError::Sip022AuthFailed);
    }
    let var_cipher_len = u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]) as usize;
    let enc_var = &record_body[32 + SIP022_FIXED_HEADER_CIPHER_LEN..];
    if enc_var.len() != var_cipher_len { return Err(WireError::Sip022AuthFailed); }
    let var_plain = xchacha20_poly1305_decrypt(&session_subkey, &sip022_nonce(1), b"", enc_var)
        .map_err(|_| WireError::Sip022AuthFailed)?;
    if var_plain.len() < 4 { return Err(WireError::Sip022AuthFailed); }
    let payload_len = u16::from_be_bytes([var_plain[0], var_plain[1]]) as usize;
    if 2 + payload_len + 2 > var_plain.len() { return Err(WireError::Sip022AuthFailed); }
    let initial_payload = var_plain[2..2 + payload_len].to_vec();
    let pad_len = u16::from_be_bytes([var_plain[2 + payload_len], var_plain[3 + payload_len]])
        as usize;
    if !verified_wire::sip022_initial_flight_bounds_ok(pad_len, payload_len) {
        return Err(WireError::Sip022AuthFailed);
    }
    if 2 + payload_len + 2 + pad_len != var_plain.len() { return Err(WireError::Sip022AuthFailed); }
    let padding = &var_plain[4 + payload_len..];
    if padding.contains(&0u8) { return Err(WireError::Sip022AuthFailed); }
    Ok(Sip022PeerHeader { salt, session_subkey, header_type, timestamp_secs, initial_payload,
        padding_len: pad_len, }) }

/// Write a post-header encrypted SIP022 data chunk wrapped inside a TLS 1.3
/// `ApplicationData` record using RFC 8446 Section 5.4 `TLSInnerPlaintext` framing
/// (`plaintext || 0x17 || [0x00; pad_len]`) with randomized zero-padding.
async fn write_sip022_data_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    session_subkey: &[u8; 32],
    chunk_counter: u64,
    plaintext: &[u8],
) -> Result<(), WireError> {
    let min_cipher_len = plaintext.len().saturating_add(1 + 16);
    if !verified_wire::tls_record_payload_fits(min_cipher_len) {
        return Err(WireError::FrameTooLarge { len: min_cipher_len, max: TLS_MAX_RECORD_PAYLOAD });
    }
    let max_pad = (TLS_MAX_RECORD_PAYLOAD - min_cipher_len).min(SIP022_DATA_MAX_PADDING);
    let pad_len = if max_pad == 0 {
        0
    } else {
        let mut rng = UnwrapErr(SysRng);
        rng.random_range(0..=max_pad)
    };
    write_sip022_data_record_with_padding(writer, session_subkey, chunk_counter, plaintext, pad_len).await
}

async fn write_sip022_data_record_with_padding<W: AsyncWrite + Unpin>(
    writer: &mut W,
    session_subkey: &[u8; 32],
    chunk_counter: u64,
    plaintext: &[u8],
    pad_len: usize,
) -> Result<(), WireError> {
    if chunk_counter < 2 {
        return Err(WireError::InvalidKeyMaterial(
            "SIP022 data record counter must be >= 2",
        ));
    }
    let Some(cipher_len) =
        verified_wire::VerifiedSip022SessionMachine::validate_data_record_cipher_len(
            plaintext.len(),
            pad_len,
        )
    else {
        let overflow_len = plaintext
            .len()
            .saturating_add(1)
            .saturating_add(pad_len)
            .saturating_add(16);
        return Err(WireError::FrameTooLarge {
            len: overflow_len,
            max: TLS_MAX_RECORD_PAYLOAD,
        });
    };
    let inner_len = cipher_len - 16;
    let mut inner = Vec::with_capacity(inner_len);
    inner.extend_from_slice(plaintext);
    inner.push(TLS_CONTENT_APPLICATION_DATA);
    inner.resize(inner_len, 0u8);
    let ct = xchacha20_poly1305_encrypt(session_subkey, &sip022_nonce(chunk_counter), b"", &inner)?;
    let rec = wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &ct)?;
    writer.write_all(&rec).await?;
    Ok(())
}

/// Read and decrypt a post-header SIP022 TLS 1.3 `ApplicationData` record, stripping
/// RFC 8446 Section 5.4 `TLSInnerPlaintext` trailing zero padding and content type (`0x17`).
async fn read_sip022_data_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    session_subkey: &[u8; 32],
    chunk_counter: u64,
) -> Result<Vec<u8>, WireError> {
    if chunk_counter < 2 {
        return Err(WireError::InvalidKeyMaterial(
            "SIP022 data record counter must be >= 2",
        ));
    }
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).await?;
    if hdr[0] != TLS_CONTENT_APPLICATION_DATA || hdr[1..3] != TLS_RECORD_VERSION {
        return Err(WireError::Sip022AuthFailed);
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(17..=TLS_MAX_RECORD_PAYLOAD).contains(&len) { return Err(WireError::Sip022AuthFailed); }
    let mut ct = vec![0u8; len];
    reader.read_exact(&mut ct).await?;
    let mut inner = xchacha20_poly1305_decrypt(session_subkey, &sip022_nonce(chunk_counter), b"", &ct)
        .map_err(|_| WireError::Sip022AuthFailed)?;
    let Some(type_pos) = inner.iter().rposition(|&b| b != 0) else {
        return Err(WireError::Sip022AuthFailed);
    };
    if inner[type_pos] != TLS_CONTENT_APPLICATION_DATA {
        return Err(WireError::Sip022AuthFailed);
    }
    inner.truncate(type_pos);
    Ok(inner)
}

fn parse_shadow_tls_client_hello(
    record: &[u8],
) -> Result<(String, [u8; 32], [u8; 32], usize), WireError> {
    if record.len() < 5 + 4 + 34 + 33 { return Err(WireError::ShadowTlsRecordInvalid("record too short")); }
    if record[0] != TLS_CONTENT_HANDSHAKE || record[1..3] != TLS_RECORD_VERSION {
        return Err(WireError::ShadowTlsRecordInvalid(
            "not TLS Handshake record",
        ));
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if 5 + rec_len > record.len() { return Err(WireError::ShadowTlsRecordInvalid("truncated TLS record")); }
    let hs = &record[5..5 + rec_len];
    if hs[0] != 0x01 { return Err(WireError::ShadowTlsRecordInvalid("not ClientHello")); }
    let hs_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
    if 4 + hs_len > hs.len() { return Err(WireError::ShadowTlsRecordInvalid("truncated ClientHello")); }
    let body = &hs[4..4 + hs_len];
    if body.len() < 35 {
        return Err(WireError::ShadowTlsRecordInvalid("truncated ClientHello body"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    let sid_len = body[34] as usize;
    if sid_len != 32 || 35 + 32 > body.len() {
        return Err(WireError::ShadowTlsRecordInvalid(
            "expected 32 B session_id",
        ));
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&body[35..67]);
    let mut pos = 67usize;
    if pos + 2 > body.len() { return Err(WireError::ShadowTlsRecordInvalid("missing cipher_suites")); }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= body.len() { return Err(WireError::ShadowTlsRecordInvalid("missing compression")); }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() { return Err(WireError::ShadowTlsRecordInvalid("missing extensions")); }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let exts_end = pos + exts_len;
    if exts_end > body.len() { return Err(WireError::ShadowTlsRecordInvalid("truncated extensions")); }
    let mut sni = None;
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end { return Err(WireError::ShadowTlsRecordInvalid("truncated ext data")); }
        if ext_type == 0x0000 && ext_len >= 5 {
            let ext_data = &body[pos..pos + ext_len];
            let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
            if 5 + name_len <= ext_data.len() {
                sni = Some(String::from_utf8_lossy(&ext_data[5..5 + name_len]).into_owned());
            }
        }
        pos += ext_len;
    }
    let sni_str = sni.ok_or(WireError::ShadowTlsRecordInvalid("missing SNI"))?;
    Ok((sni_str, random, session_id, 5 + rec_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::Pin;
    #[tokio::test]
    async fn sip022_shadow_tls_valid_session_and_invalid_auth_drain() {
        let psk = [0xA5u8; 32];
        let shadow_psk = [0x5Au8; 32];
        let now = 1_700_000_000u64;
        let ch = ShadowTlsHandshakeCarrier::build_client_hello_record("edge.example.com", &shadow_psk)
            .expect("client hello");
        assert_eq!(ch[0], TLS_CONTENT_HANDSHAKE);
        let parsed_sni = ShadowTlsHandshakeCarrier::verify_client_hello_record(&ch, &shadow_psk).expect("verify");
        assert_eq!(parsed_sni, "edge.example.com");
        let sh = ShadowTlsHandshakeCarrier::build_server_hello_and_ccs(&ch, &shadow_psk).expect("server hello");
        assert_eq!(sh[0], TLS_CONTENT_HANDSHAKE);
        let (mut client_stream, server_stream) = tokio::io::duplex(8_192);
        let payload = b"mycelium-sip022-initial-control-payload";
        let client_subkey = write_sip022_initial_flight(&mut client_stream, &psk, SIP022_HEADER_TYPE_CLIENT,
            now, payload, 128).await.expect("write initial flight");
        let (mut srv_r, mut srv_w) = tokio::io::split(server_stream);
        let peer_hdr = read_sip022_peer_header_or_drain(&mut srv_r, &mut srv_w, &psk, SIP022_HEADER_TYPE_CLIENT,
            now + 5).await.expect("valid peer header");
        assert_eq!(peer_hdr.session_subkey, client_subkey);
        assert_eq!(peer_hdr.initial_payload, payload);
        assert_eq!(peer_hdr.padding_len, 128);
        write_sip022_data_record(&mut client_stream, &client_subkey, 2, b"encrypted-stream-msg").await
            .expect("write data");
        let dec = read_sip022_data_record(&mut srv_r, &peer_hdr.session_subkey, 2).await.expect("read data");
        assert_eq!(dec, b"encrypted-stream-msg");
        let (bad_client, bad_server) = tokio::io::duplex(8_192);
        let (mut bad_cli_r, mut bad_cli_w) = tokio::io::split(bad_client);
        let (mut bad_srv_r, mut bad_srv_w) = tokio::io::split(bad_server);
        let wrong_psk = [0x11u8; 32];
        let cli_task = tokio::spawn(async move {
            write_sip022_initial_flight(&mut bad_cli_w, &wrong_psk, SIP022_HEADER_TYPE_CLIENT, now, b"probe",
                64).await.expect("probe write");
            bad_cli_w.write_all(b"trailing-probe-bytes").await.unwrap();
            drop(bad_cli_w);
            let mut resp = Vec::new();
            bad_cli_r.read_to_end(&mut resp).await.unwrap();
            assert!(resp.is_empty(), "server must SHUT_WR with zero oracle bytes");
        });
        let srv_res = read_sip022_peer_header_or_drain(&mut bad_srv_r, &mut bad_srv_w, &psk,
            SIP022_HEADER_TYPE_CLIENT, now).await;
        assert!(matches!(srv_res, Err(WireError::Sip022AuthFailed)));
        cli_task.await.unwrap();
    }

    #[test]
    fn parse_shadow_tls_client_hello_rejects_short_hs_len_without_panic() {
        let mut rec = [0u8; 80];
        rec[0] = TLS_CONTENT_HANDSHAKE;
        rec[1..3].copy_from_slice(&TLS_RECORD_VERSION);
        rec[3..5].copy_from_slice(&(75u16).to_be_bytes());
        rec[5] = 0x01; // ClientHello
        rec[6..9].copy_from_slice(&[0x00, 0x00, 0x04]); // hs_len = 4
        let res = parse_shadow_tls_client_hello(&rec);
        assert!(matches!(
            res,
            Err(WireError::ShadowTlsRecordInvalid("truncated ClientHello body"))
        ));
        assert_eq!(sip022_nonce(0x0102_0304_0506_0708), [
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
    }

    struct InfiniteReader {
        bytes_emitted: usize,
    }

    impl AsyncRead for InfiniteReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut core::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            let n = buf.remaining();
            let fill = vec![0xABu8; n];
            buf.put_slice(&fill);
            self.bytes_emitted = self.bytes_emitted.saturating_add(n);
            core::task::Poll::Ready(Ok(()))
        }
    }

    struct StalledReader;

    impl AsyncRead for StalledReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut core::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            core::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn decoy_drain_terminates_at_byte_cap_on_infinite_stream() {
        let mut reader = InfiniteReader { bytes_emitted: 0 };
        let drained = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            drain_until_eof(&mut reader),
        )
        .await
        .expect("infinite decoy drain must hit byte cap promptly without hanging");
        assert_eq!(drained, MAX_SIP022_DECOY_DRAIN_BYTES);
        assert_eq!(reader.bytes_emitted, MAX_SIP022_DECOY_DRAIN_BYTES);
    }

    #[tokio::test]
    async fn decoy_drain_terminates_on_timeout_for_stalled_and_trickle_streams() {
        let mut stalled = StalledReader;
        let drained_short = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            drain_until_eof_with_timeout(&mut stalled, std::time::Duration::from_millis(80)),
        )
        .await
        .expect("stalled stream must terminate on short decoy timeout");
        assert_eq!(drained_short, 0);

        let started = tokio::time::Instant::now();
        let drained_default = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            drain_until_eof(&mut stalled),
        )
        .await
        .expect("stalled stream must terminate on SIP022_DECOY_DRAIN_TIMEOUT_MS");
        assert_eq!(drained_default, 0);
        assert!(started.elapsed() >= std::time::Duration::from_millis(SIP022_DECOY_DRAIN_TIMEOUT_MS - 250));

        // Slowloris trickle attacker sending 1 byte every 25 ms must still be stopped by overall deadline.
        let (mut trickle_w, mut trickle_r) = tokio::io::duplex(256);
        let trickle_task = tokio::spawn(async move {
            for _ in 0..40 {
                if trickle_w.write_all(&[0xCC]).await.is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        });
        let drained_trickle = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            drain_until_eof_with_timeout(&mut trickle_r, std::time::Duration::from_millis(120)),
        )
        .await
        .expect("trickle stream must stop at overall deadline");
        assert!(drained_trickle > 0 && drained_trickle < MAX_SIP022_DECOY_DRAIN_BYTES);
        drop(trickle_r);
        let _ = trickle_task.await;
    }

    #[tokio::test]
    async fn sip022_data_record_tls_inner_plaintext_padding_roundtrip_and_jitter() {
        use std::collections::BTreeSet;

        let subkey = [0x7Eu8; 32];
        let cases: Vec<(&[u8], usize)> = vec![
            (b"", 0),
            (b"", 64),
            (b"trailing-zeros\x00\x00\x00", 37),
            (b"ends-with-content-type\x17\x00\x17", 19),
            (&[0x42u8; 1_041], SIP022_DATA_MAX_PADDING),
        ];
        for (idx, (pt, pad)) in cases.into_iter().enumerate() {
            let ctr = 2 + idx as u64;
            let mut wire = Vec::new();
            write_sip022_data_record_with_padding(&mut wire, &subkey, ctr, pt, pad)
                .await
                .expect("write padded record");
            assert_eq!(wire.len(), 5 + pt.len() + 1 + pad + 16);
            let mut cursor = std::io::Cursor::new(wire);
            let decoded = read_sip022_data_record(&mut cursor, &subkey, ctr)
                .await
                .expect("read padded record");
            assert_eq!(decoded, pt);
        }

        // Max plaintext boundary (TLS_MAX_RECORD_PAYLOAD - 17) fits with 0 pad; +1 fails.
        let max_pt = vec![0x55u8; TLS_MAX_RECORD_PAYLOAD - 17];
        let mut max_wire = Vec::new();
        write_sip022_data_record(&mut max_wire, &subkey, 20, &max_pt)
            .await
            .expect("max plaintext fits");
        assert_eq!(max_wire.len(), 5 + TLS_MAX_RECORD_PAYLOAD);
        let decoded_max = read_sip022_data_record(&mut std::io::Cursor::new(max_wire), &subkey, 20)
            .await
            .expect("decode max plaintext");
        assert_eq!(decoded_max, max_pt);
        let over_pt = vec![0x55u8; TLS_MAX_RECORD_PAYLOAD - 16];
        let mut sink = Vec::new();
        assert!(matches!(
            write_sip022_data_record(&mut sink, &subkey, 21, &over_pt).await,
            Err(WireError::FrameTooLarge { .. })
        ));

        // 128 bulk 1,041-byte frames spread across many distinct TLS record lengths (not 1057-1061 B cluster).
        let bulk = [0x91u8; 1_041];
        let mut lens = BTreeSet::new();
        for i in 0..128u64 {
            let ctr = 100 + i;
            let mut wire = Vec::new();
            write_sip022_data_record(&mut wire, &subkey, ctr, &bulk)
                .await
                .expect("write jittered bulk record");
            let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
            assert!((1_058..=1_058 + SIP022_DATA_MAX_PADDING).contains(&rec_len));
            lens.insert(rec_len);
            let dec = read_sip022_data_record(&mut std::io::Cursor::new(wire), &subkey, ctr)
                .await
                .expect("decode jittered bulk record");
            assert_eq!(dec, bulk);
        }
        assert!(lens.len() >= 32, "expected jittered TLS record lengths, got only {} distinct", lens.len());

        // Reject malformed TLSInnerPlaintext: empty inner (len=16), all-zero inner, wrong content type.
        let empty_ct = xchacha20_poly1305_encrypt(&subkey, &sip022_nonce(50), b"", b"").unwrap();
        let empty_rec = wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &empty_ct).unwrap();
        assert!(matches!(
            read_sip022_data_record(&mut std::io::Cursor::new(empty_rec), &subkey, 50).await,
            Err(WireError::Sip022AuthFailed)
        ));
        let zeros_ct = xchacha20_poly1305_encrypt(&subkey, &sip022_nonce(51), b"", &[0u8; 16]).unwrap();
        let zeros_rec = wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &zeros_ct).unwrap();
        assert!(matches!(
            read_sip022_data_record(&mut std::io::Cursor::new(zeros_rec), &subkey, 51).await,
            Err(WireError::Sip022AuthFailed)
        ));
        let bad_type_ct = xchacha20_poly1305_encrypt(&subkey, &sip022_nonce(52), b"", &[1, 2, TLS_CONTENT_HANDSHAKE, 0, 0]).unwrap();
        let bad_type_rec = wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &bad_type_ct).unwrap();
        assert!(matches!(
            read_sip022_data_record(&mut std::io::Cursor::new(bad_type_rec), &subkey, 52).await,
            Err(WireError::Sip022AuthFailed)
        ));
    }

    #[tokio::test]
    async fn sip022_initial_flight_handles_segmented_tcp_reads() {
        let psk = [0x3Cu8; 32];
        let now = 1_700_005_000u64;
        let payload = b"segmented-initial-flight-across-small-tcp-chunks";
        let mut flight_wire = Vec::new();
        let client_subkey = write_sip022_initial_flight(
            &mut flight_wire,
            &psk,
            SIP022_HEADER_TYPE_CLIENT,
            now,
            payload,
            96,
        )
        .await
        .expect("write initial flight into buffer");
        let mut data_wire = Vec::new();
        write_sip022_data_record(&mut data_wire, &client_subkey, 2, b"post-handshake-record")
            .await
            .expect("encode post-handshake data record");

        let (mut tx, rx) = tokio::io::duplex(64);
        let (done_hdr_tx, done_hdr_rx) = tokio::sync::oneshot::channel();
        let feeder = tokio::spawn(async move {
            // Trickle in 2-byte TCP segments (splitting the 5-byte TLS header across 3 reads).
            for chunk in flight_wire.chunks(2) {
                tx.write_all(chunk).await.expect("write 2-byte chunk");
                tx.flush().await.expect("flush chunk");
                tokio::task::yield_now().await;
            }
            done_hdr_rx.await.unwrap();
            for chunk in data_wire.chunks(7) {
                tx.write_all(chunk).await.expect("write data chunk");
                tx.flush().await.expect("flush data chunk");
            }
        });
        let (mut srv_r, mut srv_w) = tokio::io::split(rx);
        let hdr = read_sip022_peer_header_or_drain(
            &mut srv_r,
            &mut srv_w,
            &psk,
            SIP022_HEADER_TYPE_CLIENT,
            now + 1,
        )
        .await
        .expect("assemble segmented SIP022 initial flight");
        assert_eq!(hdr.session_subkey, client_subkey);
        assert_eq!(hdr.initial_payload, payload);
        done_hdr_tx.send(()).unwrap();
        let next_msg = read_sip022_data_record(&mut srv_r, &hdr.session_subkey, 2)
            .await
            .expect("read segmented post-header record");
        assert_eq!(next_msg, b"post-handshake-record");
        feeder.await.unwrap();
    }

    #[tokio::test]
    async fn sip022_session_halves_increment_monotonically_and_fail_closed_at_u64_max() {
        let tx_subkey = [0x61u8; 32];
        let mut writer = Sip022WriteHalf::with_starting_counter(tx_subkey, u64::MAX - 1).unwrap();
        let mut reader = Sip022ReadHalf::with_starting_counter(tx_subkey, u64::MAX - 1).unwrap();
        assert!(Sip022WriteHalf::with_starting_counter(tx_subkey, 1).is_err());
        assert!(Sip022ReadHalf::with_starting_counter(tx_subkey, 0).is_err());

        let mut buf = Vec::new();
        writer.write_record(&mut buf, b"penultimate").await.unwrap();
        assert_eq!(writer.next_counter(), Some(u64::MAX));
        writer.write_record(&mut buf, b"final-record").await.unwrap();
        assert_eq!(writer.next_counter(), None);
        assert!(matches!(
            writer.write_record(&mut buf, b"must-not-wrap-to-2").await,
            Err(WireError::PacketCounterExhausted)
        ));

        let mut cursor = std::io::Cursor::new(buf);
        assert_eq!(reader.read_record(&mut cursor).await.unwrap(), b"penultimate");
        assert_eq!(reader.next_counter(), Some(u64::MAX));
        assert_eq!(reader.read_record(&mut cursor).await.unwrap(), b"final-record");
        assert_eq!(reader.next_counter(), None);
        assert!(matches!(
            reader.read_record(&mut cursor).await,
            Err(WireError::PacketCounterExhausted)
        ));

        let sess = Sip022Session::from_subkeys([0x11u8; 32], [0x22u8; 32]);
        let (rh, wh) = sess.split();
        assert_eq!(rh.next_counter(), Some(2));
        assert_eq!(wh.next_counter(), Some(2));
    }
}
