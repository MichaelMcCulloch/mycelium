// SPDX-License-Identifier: AGPL-3.0-or-later
//! RFC 5389 STUN `XOR-MAPPED-ADDRESS` codec, Dual-`/24` (and `/48`) NAT

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::net::UdpSocket;

use crate::error::NatError;
use crate::verified_nat;

/// RFC 5389 fixed 32-bit STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = verified_nat::STUN_MAGIC_COOKIE;

/// RFC 5389 STUN magic cookie big-endian bytes.
pub const STUN_MAGIC_COOKIE_BYTES: [u8; 4] = STUN_MAGIC_COOKIE.to_be_bytes();

/// Fixed RFC 5389 STUN header length (`20` bytes).
pub const STUN_HEADER_LEN: usize = verified_nat::STUN_HEADER_LEN;

/// STUN Binding Request message type (`0x0001`).
pub const STUN_BINDING_REQUEST: u16 = 0x0001;

/// STUN Binding Success Response message type (`0x0101`).
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;

/// STUN Binding Error Response message type (`0x0111`).
pub const STUN_BINDING_ERROR_RESPONSE: u16 = 0x0111;

/// STUN `MAPPED-ADDRESS` attribute type (`0x0001`).
pub const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;

/// STUN `XOR-MAPPED-ADDRESS` attribute type (`0x0020`).
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// STUN `FINGERPRINT` attribute type (`0x8028`).
pub const STUN_ATTR_FINGERPRINT: u16 = 0x8028;

/// RFC 5389 `FINGERPRINT` XOR mask (`0x5354554E` = `"STUN"`).
pub const STUN_FINGERPRINT_XOR: u32 = 0x5354_554E;

/// Standard NAT-PMP / PCP gateway UDP port (`5351`).
pub const NAT_PMP_PCP_PORT: u16 = 5351;

/// NAT-PMP protocol version (`0`, RFC 6886).
pub const NAT_PMP_VERSION: u8 = 0;

/// NAT-PMP opcode `1`: Map UDP port (RFC 6886 Section 3.3).
pub const NAT_PMP_OPCODE_MAP_UDP: u8 = 1;

/// NAT-PMP response bit (`0x80`) ORed with opcode `1` (`0x81`).
pub const NAT_PMP_OPCODE_MAP_UDP_RESP: u8 = 0x81;

/// PCP protocol version (`2`, RFC 6887).
pub const PCP_VERSION: u8 = 2;

/// PCP opcode `1`: `MAP` (RFC 6887 Section 11).
pub const PCP_OPCODE_MAP: u8 = 1;

/// PCP `MAP` UDP protocol number (`17`).
pub const PCP_PROTO_UDP: u8 = 17;

/// Local NAT mapping behavior classified across two distinct `/24` (IPv4) or
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NatMappingBehavior {
    EndpointIndependentEasy,
    EndpointDependentHardSymmetric,
    Unknown,
}

/// A single STUN reflexive observation paired with the responder's public IP.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StunObservation {
    pub responder_ip: IpAddr,
    pub reflexive_addr: SocketAddr,
}

/// Decoded RFC 5389 STUN message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub xor_mapped_address: Option<SocketAddr>,
    pub fingerprint_verified: bool,
}

/// Fast constant-time demultiplexer check for RFC 5389 STUN packets on a shared
#[inline]
#[must_use]
pub fn is_stun_packet(buf: &[u8]) -> bool {
    if buf.len() < STUN_HEADER_LEN { return false; }
    let magic = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let attr_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    verified_nat::stun_packet_bounds_ok(buf.len(), buf[0], magic, attr_len)
}

/// Pure-Rust IEEE 802.3 CRC-32 used by RFC 5389 `FINGERPRINT`.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < data.len() {
        crc ^= u32::from(data[i]);
        let mut bit = 0u8;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

fn compute_stun_fingerprint(prefix: &[u8], msg_len_with_fp: u16) -> u32 {
    let mut msg = prefix.to_vec();
    msg[2..4].copy_from_slice(&msg_len_with_fp.to_be_bytes());
    crc32_ieee(&msg) ^ STUN_FINGERPRINT_XOR
}

/// Encode an RFC 5389 STUN Binding Request (`0x0001`).
#[must_use]
pub fn encode_binding_request(tx_id: [u8; 12], include_fingerprint: bool) -> Vec<u8> {
    let attr_len: u16 = if include_fingerprint { 8 } else { 0 };
    let mut buf = Vec::with_capacity(STUN_HEADER_LEN + usize::from(attr_len));
    buf.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    buf.extend_from_slice(&attr_len.to_be_bytes());
    buf.extend_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    buf.extend_from_slice(&tx_id);
    if include_fingerprint {
        let fp = compute_stun_fingerprint(&buf, attr_len);
        buf.extend_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&fp.to_be_bytes());
    }
    buf
}

/// Encode an RFC 5389 STUN Binding Success Response (`0x0101`) containing
#[must_use]
pub fn encode_binding_response(
    tx_id: [u8; 12],
    mapped_addr: SocketAddr,
    include_fingerprint: bool,
) -> Vec<u8> {
    let x_port = mapped_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let xor_attr_val_len: u16 = match mapped_addr { SocketAddr::V4(_) => 8, SocketAddr::V6(_) => 20 };
    let xor_attr_total_len = 4u16 + xor_attr_val_len;
    let fp_total_len: u16 = if include_fingerprint { 8 } else { 0 };
    let total_attr_len = xor_attr_total_len + fp_total_len;
    let mut stack = [0u8; 52];
    stack[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    stack[2..4].copy_from_slice(&total_attr_len.to_be_bytes());
    stack[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    stack[8..20].copy_from_slice(&tx_id);
    stack[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    stack[22..24].copy_from_slice(&xor_attr_val_len.to_be_bytes());
    stack[24] = 0x00;
    let mut pos = 25usize;
    match mapped_addr {
        SocketAddr::V4(v4) => {
            stack[pos] = 0x01;
            stack[pos + 1..pos + 3].copy_from_slice(&x_port.to_be_bytes());
            let ip_u32 = u32::from_be_bytes(v4.ip().octets());
            let x_ip = ip_u32 ^ STUN_MAGIC_COOKIE;
            stack[pos + 3..pos + 7].copy_from_slice(&x_ip.to_be_bytes());
            pos += 7;
        }
        SocketAddr::V6(v6) => {
            stack[pos] = 0x02;
            stack[pos + 1..pos + 3].copy_from_slice(&x_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
            mask[4..16].copy_from_slice(&tx_id);
            let octets = v6.ip().octets();
            let mut i = 0;
            while i < 16 {
                stack[pos + 3 + i] = octets[i] ^ mask[i];
                i += 1;
            }
            pos += 19;
        }
    }
    if include_fingerprint {
        let fp = compute_stun_fingerprint(&stack[..pos], total_attr_len);
        stack[pos..pos + 2].copy_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
        stack[pos + 2..pos + 4].copy_from_slice(&4u16.to_be_bytes());
        stack[pos + 4..pos + 8].copy_from_slice(&fp.to_be_bytes());
        pos += 8;
    }
    stack[..pos].to_vec()
}

/// Decode and validate an RFC 5389 STUN packet (verifying magic cookie,
pub fn decode_stun_packet(buf: &[u8]) -> Result<StunMessage, NatError> {
    if buf.len() < STUN_HEADER_LEN {
        return Err(NatError::StunMalformed("packet shorter than 20 B STUN header"));
    }
    if (buf[0] & 0b1100_0000) != 0 {
        return Err(NatError::StunMalformed("STUN top two bits must be 0b00"));
    }
    if u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != STUN_MAGIC_COOKIE {
        return Err(NatError::StunInvalidMagicCookie);
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let attr_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if (attr_len & 0b11) != 0 {
        return Err(NatError::StunMalformed("STUN message length not 4-byte aligned"));
    }
    if !verified_nat::stun_packet_bounds_ok(buf.len(), buf[0], STUN_MAGIC_COOKIE, attr_len) {
        return Err(NatError::StunMalformed(
            "STUN buffer length does not match declared message length",
        ));
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);
    let mut offset = STUN_HEADER_LEN;
    let mut xor_mapped: Option<SocketAddr> = None;
    let mut mapped_fallback: Option<SocketAddr> = None;
    let mut fingerprint_verified = false;
    while offset < buf.len() {
        if buf.len() - offset < 4 {
            return Err(NatError::StunMalformed("truncated STUN attribute header"));
        }
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let val_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        let val_start = offset + 4;
        let val_end = val_start.checked_add(val_len).ok_or(NatError::StunMalformed("STUN attribute length overflow"))?;
        if val_end > buf.len() { return Err(NatError::StunMalformed("truncated STUN attribute value")); }
        let padded_len = (val_len + 3) & !3;
        let next_offset = val_start.checked_add(padded_len)
            .ok_or(NatError::StunMalformed("STUN padded length overflow"))?;
        if next_offset > buf.len() {
            return Err(NatError::StunMalformed("truncated STUN attribute padding"));
        }
        let val = &buf[val_start..val_end];
        match attr_type {
            STUN_ATTR_XOR_MAPPED_ADDRESS => {
                xor_mapped = Some(decode_address_attr(val, Some(&tx_id))?);
            }
            STUN_ATTR_MAPPED_ADDRESS => {
                mapped_fallback = Some(decode_address_attr(val, None)?);
            }
            STUN_ATTR_FINGERPRINT => {
                if val.len() != 4 {
                    return Err(NatError::StunMalformed("STUN FINGERPRINT must be 4 bytes"));
                }
                let observed = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                let msg_len_up_to_fp = u16::try_from(next_offset - STUN_HEADER_LEN)
                    .map_err(|_| NatError::StunMalformed("STUN FINGERPRINT offset overflow"))?;
                let expected = compute_stun_fingerprint(&buf[..offset], msg_len_up_to_fp);
                if observed != expected { return Err(NatError::StunFingerprintMismatch); }
                fingerprint_verified = true;
            }
            _ => {}
        }
        offset = next_offset;
    }
    Ok(StunMessage { msg_type, tx_id,
        xor_mapped_address: xor_mapped.or(mapped_fallback), fingerprint_verified, }) }

fn decode_address_attr(val: &[u8], xor_tx_id: Option<&[u8; 12]>) -> Result<SocketAddr, NatError> {
    if val.len() < 4 { return Err(NatError::StunMalformed("STUN address attribute too short")); }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = match xor_tx_id { Some(_) => raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16), None => raw_port };
    match family {
        0x01 => {
            if val.len() != 8 {
                return Err(NatError::StunMalformed("IPv4 STUN address attribute must be 8 B"));
            }
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip_u32 = match xor_tx_id { Some(_) => raw_ip ^ STUN_MAGIC_COOKIE, None => raw_ip };
            Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip_u32), port)))
        }
        0x02 => {
            if val.len() != 20 {
                return Err(NatError::StunMalformed("IPv6 STUN address attribute must be 20 B"));
            }
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&val[4..20]);
            if let Some(tx_id) = xor_tx_id {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
                mask[4..16].copy_from_slice(tx_id);
                let mut i = 0;
                while i < 16 {
                    ip_bytes[i] ^= mask[i];
                    i += 1;
                }
            }
            Ok(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip_bytes),
                port,
                0,
                0,
            )))
        }
        _ => Err(NatError::StunMalformed("unknown STUN address family")),
    }
}

/// Returns `true` if `a` and `b` share the same IPv4 `/24` or IPv6 `/48` prefix.
#[must_use]
pub fn same_stun_classifier_subnet(a: IpAddr, b: IpAddr) -> bool {
    let normalize = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match (normalize(a), normalize(b)) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) => verified_nat::stun_same_v4_slash24(
            u32::from_be_bytes(a4.octets()),
            u32::from_be_bytes(b4.octets()),
        ),
        (IpAddr::V6(a6), IpAddr::V6(b6)) => {
            let ao = a6.octets();
            let bo = b6.octets();
            let a_top64 = u64::from_be_bytes([ao[0], ao[1], ao[2], ao[3], ao[4], ao[5], ao[6], ao[7]]);
            let b_top64 = u64::from_be_bytes([bo[0], bo[1], bo[2], bo[3], bo[4], bo[5], bo[6], bo[7]]);
            verified_nat::stun_same_v6_slash48(a_top64, b_top64)
        }
        _ => false,
    }
}

/// Classify local NAT mapping behavior from two STUN observations.
pub fn classify_nat_mapping(obs_a: &StunObservation,
    obs_b: &StunObservation) -> Result<NatMappingBehavior, NatError> {
    let same_family = matches!(
        (obs_a.responder_ip, obs_b.responder_ip),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    );
    let same_subnet = same_stun_classifier_subnet(obs_a.responder_ip, obs_b.responder_ip);
    let same_reflexive = obs_a.reflexive_addr == obs_b.reflexive_addr;
    match verified_nat::stun_classify_mapping(same_family, same_subnet, same_reflexive) {
        verified_nat::STUN_MAP_ENDPOINT_INDEPENDENT => Ok(NatMappingBehavior::EndpointIndependentEasy),
        verified_nat::STUN_MAP_ENDPOINT_DEPENDENT => Ok(NatMappingBehavior::EndpointDependentHardSymmetric),
        verified_nat::STUN_MAP_INSUFFICIENT_SUBNETS => Err(NatError::StunInsufficientDistinctSubnets),
        _ => Err(NatError::StunInsufficientDistinctSubnets),
    }
}

/// Scan a slice of STUN observations and classify NAT mapping behavior using
pub fn classify_nat_observations(observations: &[StunObservation]) -> Result<NatMappingBehavior, NatError> {
    let mut i = 0;
    while i < observations.len() {
        let mut j = i + 1;
        while j < observations.len() {
            if let Ok(behavior) = classify_nat_mapping(&observations[i], &observations[j]) {
                return Ok(behavior);
            }
            j += 1;
        }
        i += 1;
    }
    Err(NatError::StunInsufficientDistinctSubnets)
}

/// Protocol used to lease an opportunistic local LAN NAT pinhole.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LanPinholeProtocol {
    NatPmp,
    Pcp,
    UpnpIgd,
}

/// Closed sum type encoding protocol-specific LAN pinhole lease metadata
/// so non-PCP leases cannot carry a spurious `pcp_nonce` and PCP leases always carry their nonce.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LanPinholeBinding {
    NatPmp {
        external_ip: Option<IpAddr>,
    },
    Pcp {
        external_ip: IpAddr,
        nonce: [u8; 12],
    },
    UpnpIgd {
        external_ip: Option<IpAddr>,
    },
}

impl LanPinholeBinding {
    #[must_use]
    pub const fn protocol(&self) -> LanPinholeProtocol {
        match self {
            Self::NatPmp { .. } => LanPinholeProtocol::NatPmp,
            Self::Pcp { .. } => LanPinholeProtocol::Pcp,
            Self::UpnpIgd { .. } => LanPinholeProtocol::UpnpIgd,
        }
    }

    #[must_use]
    pub const fn external_ip(&self) -> Option<IpAddr> {
        match self {
            Self::NatPmp { external_ip } | Self::UpnpIgd { external_ip } => *external_ip,
            Self::Pcp { external_ip, .. } => Some(*external_ip),
        }
    }

    #[must_use]
    pub const fn pcp_nonce(&self) -> Option<[u8; 12]> {
        match self {
            Self::Pcp { nonce, .. } => Some(*nonce),
            Self::NatPmp { .. } | Self::UpnpIgd { .. } => None,
        }
    }
}

/// Active opportunistic LAN pinhole lease.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LanPinholeLease {
    pub binding: LanPinholeBinding,
    pub internal_port: u16,
    pub external_port: u16,
    pub lifetime_secs: u32,
}

impl LanPinholeLease {
    #[must_use]
    pub const fn protocol(&self) -> LanPinholeProtocol {
        self.binding.protocol()
    }

    #[must_use]
    pub const fn external_ip(&self) -> Option<IpAddr> {
        self.binding.external_ip()
    }

    #[must_use]
    pub const fn pcp_nonce(&self) -> Option<[u8; 12]> {
        self.binding.pcp_nonce()
    }
}

/// RFC 6886 NAT-PMP UDP port mapping request (`12` B).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NatPmpMappingRequest {
    pub internal_port: u16,
    pub requested_external_port: u16,
    pub lifetime_secs: u32,
}

impl NatPmpMappingRequest {
    /// Fixed RFC 6886 NAT-PMP UDP mapping request wire length (`12` B).
    pub const WIRE_LEN: usize = 12;
    /// Encode into 12-byte RFC 6886 wire format.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0] = NAT_PMP_VERSION;
        buf[1] = NAT_PMP_OPCODE_MAP_UDP;
        buf[4..6].copy_from_slice(&self.internal_port.to_be_bytes());
        buf[6..8].copy_from_slice(&self.requested_external_port.to_be_bytes());
        buf[8..12].copy_from_slice(&self.lifetime_secs.to_be_bytes());
        buf
    }
    /// Decode a 12-byte RFC 6886 NAT-PMP UDP mapping request.
    pub fn decode(buf: &[u8]) -> Result<Self, NatError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(NatError::PortMappingMalformed("NAT-PMP request must be 12 B"));
        }
        if buf[0] != NAT_PMP_VERSION || buf[1] != NAT_PMP_OPCODE_MAP_UDP {
            return Err(NatError::PortMappingMalformed(
                "unexpected NAT-PMP version or opcode",
            ));
        }
        Ok(Self { internal_port: u16::from_be_bytes([buf[4], buf[5]]),
            requested_external_port: u16::from_be_bytes([buf[6], buf[7]]),
            lifetime_secs: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), }) }
}

/// RFC 6886 NAT-PMP UDP port mapping response (`16` B).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NatPmpMappingResponse {
    pub result_code: u16,
    pub epoch_secs: u32,
    pub internal_port: u16,
    pub mapped_external_port: u16,
    pub lifetime_secs: u32,
}

impl NatPmpMappingResponse {
    /// Fixed RFC 6886 NAT-PMP UDP mapping response wire length (`16` B).
    pub const WIRE_LEN: usize = 16;
    /// Encode into 16-byte RFC 6886 wire format.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0] = NAT_PMP_VERSION;
        buf[1] = NAT_PMP_OPCODE_MAP_UDP_RESP;
        buf[2..4].copy_from_slice(&self.result_code.to_be_bytes());
        buf[4..8].copy_from_slice(&self.epoch_secs.to_be_bytes());
        buf[8..10].copy_from_slice(&self.internal_port.to_be_bytes());
        buf[10..12].copy_from_slice(&self.mapped_external_port.to_be_bytes());
        buf[12..16].copy_from_slice(&self.lifetime_secs.to_be_bytes());
        buf
    }
    /// Decode a 16-byte RFC 6886 NAT-PMP UDP mapping response.
    pub fn decode(buf: &[u8]) -> Result<Self, NatError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(NatError::PortMappingMalformed(
                "NAT-PMP response must be 16 B",
            ));
        }
        if buf[0] != NAT_PMP_VERSION || buf[1] != NAT_PMP_OPCODE_MAP_UDP_RESP {
            return Err(NatError::PortMappingMalformed(
                "unexpected NAT-PMP response version or opcode",
            ));
        }
        let result_code = u16::from_be_bytes([buf[2], buf[3]]);
        if result_code != 0 { return Err(NatError::PortMappingFailed(result_code as u8)); }
        Ok(Self { result_code, epoch_secs: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            internal_port: u16::from_be_bytes([buf[8], buf[9]]),
            mapped_external_port: u16::from_be_bytes([buf[10], buf[11]]),
            lifetime_secs: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]), }) }
    /// Convert this response into a [`LanPinholeLease`].
    #[must_use]
    pub fn into_lease(self, external_ip: Option<IpAddr>) -> LanPinholeLease {
        LanPinholeLease {
            binding: LanPinholeBinding::NatPmp { external_ip },
            internal_port: self.internal_port,
            external_port: self.mapped_external_port,
            lifetime_secs: self.lifetime_secs,
        }
    }
}

/// Convert an [`IpAddr`] into RFC 6887 16-byte IPv6 / IPv4-mapped IPv6 encoding.
#[must_use]
pub fn ip_to_pcp_16b(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V6(v6) => v6.octets(), IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
    }
}

/// Decode an RFC 6887 16-byte IPv6 / IPv4-mapped IPv6 encoding into [`IpAddr`].
#[must_use]
pub fn pcp_16b_to_ip(bytes: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(bytes);
    if let Some(v4) = v6.to_ipv4_mapped() {
        IpAddr::V4(v4)
    } else { IpAddr::V6(v6) }
}

/// RFC 6887 PCP `MAP` request (`60` B: 24 B common header + 36 B MAP payload).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PcpMapRequest {
    pub lifetime_secs: u32,
    pub client_ip: IpAddr,
    pub mapping_nonce: [u8; 12],
    pub protocol: u8,
    pub internal_port: u16,
    pub suggested_external_port: u16,
    pub suggested_external_ip: IpAddr,
}

impl PcpMapRequest {
    /// Fixed RFC 6887 PCP `MAP` packet length (`60` B).
    pub const WIRE_LEN: usize = 60;
    /// Encode into 60-byte RFC 6887 wire format.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0] = PCP_VERSION;
        buf[1] = PCP_OPCODE_MAP; // R=0 | opcode=1
        buf[4..8].copy_from_slice(&self.lifetime_secs.to_be_bytes());
        buf[8..24].copy_from_slice(&ip_to_pcp_16b(self.client_ip));
        buf[24..36].copy_from_slice(&self.mapping_nonce);
        buf[36] = self.protocol;
        buf[40..42].copy_from_slice(&self.internal_port.to_be_bytes());
        buf[42..44].copy_from_slice(&self.suggested_external_port.to_be_bytes());
        buf[44..60].copy_from_slice(&ip_to_pcp_16b(self.suggested_external_ip));
        buf
    }
    /// Decode a 60-byte RFC 6887 PCP `MAP` request.
    pub fn decode(buf: &[u8]) -> Result<Self, NatError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(NatError::PortMappingMalformed("PCP MAP request must be 60 B"));
        }
        if buf[0] != PCP_VERSION || buf[1] != PCP_OPCODE_MAP {
            return Err(NatError::PortMappingMalformed(
                "unexpected PCP version or MAP request opcode",
            ));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[24..36]);
        let mut c_ip = [0u8; 16];
        c_ip.copy_from_slice(&buf[8..24]);
        let mut s_ip = [0u8; 16];
        s_ip.copy_from_slice(&buf[44..60]);
        Ok(Self { lifetime_secs: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]), client_ip: pcp_16b_to_ip(c_ip),
            mapping_nonce: nonce, protocol: buf[36], internal_port: u16::from_be_bytes([buf[40], buf[41]]),
            suggested_external_port: u16::from_be_bytes([buf[42], buf[43]]),
            suggested_external_ip: pcp_16b_to_ip(s_ip), }) }
}

/// RFC 6887 PCP `MAP` response (`60` B).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PcpMapResponse {
    pub result_code: u8,
    pub lifetime_secs: u32,
    pub epoch_secs: u32,
    pub mapping_nonce: [u8; 12],
    pub protocol: u8,
    pub internal_port: u16,
    pub assigned_external_port: u16,
    pub assigned_external_ip: IpAddr,
}

impl PcpMapResponse {
    /// Fixed RFC 6887 PCP `MAP` response wire length (`60` B).
    pub const WIRE_LEN: usize = 60;
    /// Encode into 60-byte RFC 6887 wire format.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0] = PCP_VERSION;
        buf[1] = 0x80 | PCP_OPCODE_MAP; // R=1 | opcode=1
        buf[3] = self.result_code;
        buf[4..8].copy_from_slice(&self.lifetime_secs.to_be_bytes());
        buf[8..12].copy_from_slice(&self.epoch_secs.to_be_bytes());
        buf[24..36].copy_from_slice(&self.mapping_nonce);
        buf[36] = self.protocol;
        buf[40..42].copy_from_slice(&self.internal_port.to_be_bytes());
        buf[42..44].copy_from_slice(&self.assigned_external_port.to_be_bytes());
        buf[44..60].copy_from_slice(&ip_to_pcp_16b(self.assigned_external_ip));
        buf
    }
    /// Decode a 60-byte RFC 6887 PCP `MAP` response.
    pub fn decode(buf: &[u8]) -> Result<Self, NatError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(NatError::PortMappingMalformed(
                "PCP MAP response must be 60 B",
            ));
        }
        if buf[0] != PCP_VERSION || buf[1] != (0x80 | PCP_OPCODE_MAP) {
            return Err(NatError::PortMappingMalformed(
                "unexpected PCP response version or opcode",
            ));
        }
        let result_code = buf[3];
        if result_code != 0 { return Err(NatError::PortMappingFailed(result_code)); }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[24..36]);
        let mut ext_ip = [0u8; 16];
        ext_ip.copy_from_slice(&buf[44..60]);
        Ok(Self { result_code, lifetime_secs: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            epoch_secs: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), mapping_nonce: nonce,
            protocol: buf[36], internal_port: u16::from_be_bytes([buf[40], buf[41]]),
            assigned_external_port: u16::from_be_bytes([buf[42], buf[43]]),
            assigned_external_ip: pcp_16b_to_ip(ext_ip), }) }
    /// Convert this response into a [`LanPinholeLease`].
    #[must_use]
    pub fn into_lease(self) -> LanPinholeLease {
        LanPinholeLease {
            binding: LanPinholeBinding::Pcp {
                external_ip: self.assigned_external_ip,
                nonce: self.mapping_nonce,
            },
            internal_port: self.internal_port,
            external_port: self.assigned_external_port,
            lifetime_secs: self.lifetime_secs,
        }
    }
}

fn normalize_gateway_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Opportunistically attempt a PCP `MAP` lease over an existing (potentially shared) UDP socket,
/// falling back to NAT-PMP UDP while ignoring unrelated non-gateway packets until `timeout`.
pub async fn lease_opportunistic_pinhole_on_socket(
    sock: &UdpSocket,
    gateway: SocketAddr,
    client_ip: IpAddr,
    internal_port: u16,
    lifetime_secs: u32,
    nonce: [u8; 12],
    timeout: Duration,
) -> Result<LanPinholeLease, NatError> {
    let norm_gateway = normalize_gateway_socket_addr(gateway);
    let pcp_req = PcpMapRequest {
        lifetime_secs,
        client_ip,
        mapping_nonce: nonce,
        protocol: PCP_PROTO_UDP,
        internal_port,
        suggested_external_port: internal_port,
        suggested_external_ip: match gateway {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
    };
    let _ = sock.send_to(&pcp_req.encode(), gateway).await?;
    let mut rx_buf = [0u8; 128];
    let pcp_deadline = tokio::time::Instant::now() + timeout;
    loop {
        if tokio::time::Instant::now() >= pcp_deadline {
            break;
        }
        let Ok(recv_res) = tokio::time::timeout_at(pcp_deadline, sock.recv_from(&mut rx_buf)).await
        else {
            break;
        };
        let (n, src) = recv_res?;
        if normalize_gateway_socket_addr(src) != norm_gateway {
            // Unrelated traffic on a shared UDP socket: continue waiting until pcp_deadline.
            continue;
        }
        match PcpMapResponse::decode(&rx_buf[..n]) {
            Ok(resp) => {
                if resp.mapping_nonce != nonce {
                    // Concurrent or earlier PCP nonce from the same gateway: keep waiting.
                    continue;
                }
                if resp.internal_port == internal_port {
                    return Ok(resp.into_lease());
                }
                // Gateway replied to our nonce with mismatched internal_port: fall back to NAT-PMP.
                break;
            }
            Err(_) => {
                // Gateway rejected PCP or does not speak PCP v2: fall back to NAT-PMP immediately.
                break;
            }
        }
    }

    let natpmp_req = NatPmpMappingRequest {
        internal_port,
        requested_external_port: internal_port,
        lifetime_secs,
    };
    let _ = sock.send_to(&natpmp_req.encode(), gateway).await?;
    let natpmp_deadline = tokio::time::Instant::now() + timeout;
    loop {
        if tokio::time::Instant::now() >= natpmp_deadline {
            break;
        }
        let Ok(recv_res) =
            tokio::time::timeout_at(natpmp_deadline, sock.recv_from(&mut rx_buf)).await
        else {
            break;
        };
        let (n, src) = recv_res?;
        if normalize_gateway_socket_addr(src) != norm_gateway {
            continue;
        }
        let resp = NatPmpMappingResponse::decode(&rx_buf[..n])?;
        if resp.internal_port != internal_port {
            return Err(NatError::PortMappingMalformed(
                "NAT-PMP response internal_port mismatch",
            ));
        }
        return Ok(resp.into_lease(None));
    }
    Err(NatError::TimedOut)
}

/// Opportunistically attempt a PCP `MAP` lease, falling back to NAT-PMP UDP.
pub async fn lease_opportunistic_pinhole(
    gateway: SocketAddr,
    client_ip: IpAddr,
    internal_port: u16,
    lifetime_secs: u32,
    nonce: [u8; 12],
    timeout: Duration,
) -> Result<LanPinholeLease, NatError> {
    let bind_addr: SocketAddr = match gateway {
        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    lease_opportunistic_pinhole_on_socket(
        &sock,
        gateway,
        client_ip,
        internal_port,
        lifetime_secs,
        nonce,
        timeout,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_stun_classifier_subnet_normalizes_ipv4_mapped_v6() {
        let v4_a1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let v4_a2_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 42).to_ipv6_mapped());
        let v4_b_mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());
        assert!(same_stun_classifier_subnet(v4_a1, v4_a2_mapped));
        assert!(!same_stun_classifier_subnet(v4_a2_mapped, v4_b_mapped));
    }

    #[tokio::test]
    async fn lease_opportunistic_pinhole_rejects_mismatched_internal_port() {
        let gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw.local_addr().unwrap();
        let gw_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, src) = gw.recv_from(&mut buf).await.unwrap();
            let req = PcpMapRequest::decode(&buf[..n]).unwrap();
            // Mismatched internal_port on PCP response causes fallback to NAT-PMP.
            let bad_pcp = PcpMapResponse {
                result_code: 0,
                lifetime_secs: req.lifetime_secs,
                epoch_secs: 100,
                mapping_nonce: req.mapping_nonce,
                protocol: req.protocol,
                internal_port: req.internal_port.wrapping_add(1),
                assigned_external_port: 42819,
                assigned_external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            };
            gw.send_to(&bad_pcp.encode(), src).await.unwrap();

            // Mismatched internal_port on NAT-PMP response is rejected with PortMappingMalformed.
            let (n2, src2) = gw.recv_from(&mut buf).await.unwrap();
            let pmp_req = NatPmpMappingRequest::decode(&buf[..n2]).unwrap();
            let bad_pmp = NatPmpMappingResponse {
                result_code: 0,
                epoch_secs: 101,
                internal_port: pmp_req.internal_port.wrapping_add(1),
                mapped_external_port: 42819,
                lifetime_secs: pmp_req.lifetime_secs,
            };
            gw.send_to(&bad_pmp.encode(), src2).await.unwrap();
        });
        let res = lease_opportunistic_pinhole(
            gw_addr,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            42819,
            600,
            [0x55; 12],
            Duration::from_millis(400),
        )
        .await;
        assert!(matches!(res, Err(NatError::PortMappingMalformed(_))));
        gw_task.await.unwrap();
    }

    #[tokio::test]
    async fn lease_opportunistic_pinhole_on_shared_socket_ignores_unrelated_packets_until_deadline() {
        let gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw.local_addr().unwrap();
        let noise_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let shared_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let shared_addr = shared_sock.local_addr().unwrap();

        let gw_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, src) = gw.recv_from(&mut buf).await.unwrap();
            let req = PcpMapRequest::decode(&buf[..n]).unwrap();
            // Inject unrelated traffic from another peer + stale PCP nonce from gateway BEFORE valid response!
            noise_peer.send_to(b"unrelated-mesh-datagram", shared_addr).await.unwrap();
            let mut stale_nonce = req.mapping_nonce;
            stale_nonce[0] ^= 0xFF;
            let stale_resp = PcpMapResponse {
                result_code: 0,
                lifetime_secs: req.lifetime_secs,
                epoch_secs: 99,
                mapping_nonce: stale_nonce,
                protocol: req.protocol,
                internal_port: req.internal_port,
                assigned_external_port: 49999,
                assigned_external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
            };
            gw.send_to(&stale_resp.encode(), src).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let valid_resp = PcpMapResponse {
                result_code: 0,
                lifetime_secs: req.lifetime_secs,
                epoch_secs: 100,
                mapping_nonce: req.mapping_nonce,
                protocol: req.protocol,
                internal_port: req.internal_port,
                assigned_external_port: 51820,
                assigned_external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
            };
            gw.send_to(&valid_resp.encode(), src).await.unwrap();
        });

        let expected_nonce = [0xA7; 12];
        let lease = lease_opportunistic_pinhole_on_socket(
            &shared_sock,
            gw_addr,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)),
            51820,
            1_800,
            expected_nonce,
            Duration::from_millis(400),
        )
        .await
        .expect("must ignore unrelated shared-socket packets and acquire PCP lease");
        gw_task.await.unwrap();
        assert_eq!(lease.protocol(), LanPinholeProtocol::Pcp);
        assert_eq!(lease.external_port, 51820);
        assert_eq!(lease.pcp_nonce(), Some(expected_nonce));
    }
}
