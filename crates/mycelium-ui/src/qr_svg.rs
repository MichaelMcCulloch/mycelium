#![forbid(unsafe_code)]
//! Pure-Rust, zero-dependency ISO/IEC 18004 QR Code Byte-Mode (`0100`) Encoder and CSP-safe Accessible SVG Renderer (Versions 1..=20, Error Co...
use std::fmt::{self, Write as _};
use crate::verified_kernels::{
    QR_MAX_BYTE_CAPACITY_V20_L_KERNEL, QR_MAX_BYTE_CAPACITY_V20_M_KERNEL,
    qr_matrix_size_for_version, qr_payload_within_capacity,
};
/// Default ISO/IEC 18004 quiet zone width (4 modules on every side).
pub const QR_QUIET_ZONE_MODULES: usize = 4;
/// Maximum raw byte payload supported at Version 20, Error Correction Level L.
pub const QR_MAX_BYTE_CAPACITY_V20_L: usize = QR_MAX_BYTE_CAPACITY_V20_L_KERNEL;
/// Maximum raw byte payload supported at Version 20, Error Correction Level M.
pub const QR_MAX_BYTE_CAPACITY_V20_M: usize = QR_MAX_BYTE_CAPACITY_V20_M_KERNEL;
/// QR Error Correction Level supported by the Mycelium pairing encoder.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)] pub enum EcLevel {
    /// ~7% codeword recovery capacity (up to 858 raw bytes at Version 20).
    L,
    /// ~15% codeword recovery capacity (up to 666 raw bytes at Version 20).
    M, } impl EcLevel { const fn format_bits(self) -> u16 { match self { Self::L => 0b01, Self::M => 0b00, } }
}
/// Errors returned by QR matrix encoding or SVG rendering.
#[derive(Clone, Debug, PartialEq, Eq)] pub enum QrError {
    /// Payload exceeds the maximum byte-mode capacity of Version 20 for the chosen EC level.
    PayloadTooLarge { len: usize, max: usize },
    /// Requested SVG pixel dimensions must be strictly positive.
    InvalidPixelSize, } impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { len, max } => { write!(f, "QR payload length {len} exceeds maximum capacity {max} bytes") }
            Self::InvalidPixelSize => write!(f, "QR SVG pixel_size must be greater than zero"),
        }
    }
}
impl std::error::Error for QrError {}
/// Encoded ISO/IEC 18004 QR matrix (excluding quiet zone, which is stored as `quiet_zone`).
#[derive(Clone, Debug, PartialEq, Eq)] pub struct QrMatrix {
    pub version: u8, pub ec_level: EcLevel, pub mask_id: u8, pub size: usize, pub quiet_zone: usize,
    /// Row-major module grid of length `size * size` (`true` = dark, `false` = light).
    pub modules: Vec<bool>, } impl QrMatrix {
    /// Returns the module state at `(row, col)` (`false` if out of bounds).
    pub fn get(&self, row: usize, col: usize) -> bool { if row < self.size && col < self.size { self.modules[row * self.size + col] } else { false } }
    /// Total SVG viewBox width/height in modules including the 4-module quiet zone on each side.
    pub fn viewbox_size(&self) -> usize { self.size + 2 * self.quiet_zone }
}
#[derive(Copy, Clone)] struct BlockSpec { ec_per_block: usize, g1_blocks: usize, g1_data: usize, g2_blocks: usize, g2_data: usize, }
impl BlockSpec {
    const fn total_data_codewords(self) -> usize { self.g1_blocks * self.g1_data + self.g2_blocks * self.g2_data }
    const fn byte_capacity(self, version: u8) -> usize {
        let header_overhead_bytes = if version <= 9 { 2 } else { 3 };
        self.total_data_codewords().saturating_sub(header_overhead_bytes)
    }
}
/// ISO/IEC 18004 Table 9 — EC Level L (Versions 1..=20).
const EC_L_SPECS: [BlockSpec; 20] = [
    BlockSpec { ec_per_block: 7, g1_blocks: 1, g1_data: 19, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 10, g1_blocks: 1, g1_data: 34, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 15, g1_blocks: 1, g1_data: 55, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 20, g1_blocks: 1, g1_data: 80, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 26, g1_blocks: 1, g1_data: 108, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 20, g1_blocks: 2, g1_data: 78, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 97, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 30, g1_blocks: 2, g1_data: 116, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 2, g2_data: 69 },
    BlockSpec { ec_per_block: 20, g1_blocks: 4, g1_data: 81, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 92, g2_blocks: 2, g2_data: 93 },
    BlockSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 107, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 30, g1_blocks: 3, g1_data: 115, g2_blocks: 1, g2_data: 116 },
    BlockSpec { ec_per_block: 22, g1_blocks: 5, g1_data: 87, g2_blocks: 1, g2_data: 88 },
    BlockSpec { ec_per_block: 24, g1_blocks: 5, g1_data: 98, g2_blocks: 1, g2_data: 99 },
    BlockSpec { ec_per_block: 28, g1_blocks: 1, g1_data: 107, g2_blocks: 5, g2_data: 108 },
    BlockSpec { ec_per_block: 30, g1_blocks: 5, g1_data: 120, g2_blocks: 1, g2_data: 121 },
    BlockSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 113, g2_blocks: 4, g2_data: 114 },
    BlockSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 107, g2_blocks: 5, g2_data: 108 },
];
/// ISO/IEC 18004 Table 9 — EC Level M (Versions 1..=20).
const EC_M_SPECS: [BlockSpec; 20] = [
    BlockSpec { ec_per_block: 10, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 16, g1_blocks: 1, g1_data: 28, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 26, g1_blocks: 1, g1_data: 44, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 32, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 43, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 16, g1_blocks: 4, g1_data: 27, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 4, g1_data: 31, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 22, g1_blocks: 2, g1_data: 38, g2_blocks: 2, g2_data: 39 },
    BlockSpec { ec_per_block: 22, g1_blocks: 3, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    BlockSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 43, g2_blocks: 1, g2_data: 44 },
    BlockSpec { ec_per_block: 30, g1_blocks: 1, g1_data: 50, g2_blocks: 4, g2_data: 51 },
    BlockSpec { ec_per_block: 22, g1_blocks: 6, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    BlockSpec { ec_per_block: 22, g1_blocks: 8, g1_data: 37, g2_blocks: 1, g2_data: 38 },
    BlockSpec { ec_per_block: 24, g1_blocks: 4, g1_data: 40, g2_blocks: 5, g2_data: 41 },
    BlockSpec { ec_per_block: 24, g1_blocks: 5, g1_data: 41, g2_blocks: 5, g2_data: 42 },
    BlockSpec { ec_per_block: 28, g1_blocks: 7, g1_data: 45, g2_blocks: 3, g2_data: 46 },
    BlockSpec { ec_per_block: 28, g1_blocks: 10, g1_data: 46, g2_blocks: 1, g2_data: 47 },
    BlockSpec { ec_per_block: 26, g1_blocks: 9, g1_data: 43, g2_blocks: 4, g2_data: 44 },
    BlockSpec { ec_per_block: 26, g1_blocks: 3, g1_data: 44, g2_blocks: 11, g2_data: 45 },
    BlockSpec { ec_per_block: 26, g1_blocks: 3, g1_data: 41, g2_blocks: 13, g2_data: 42 },
];
/// ISO/IEC 18004 Table E.1 — Alignment Pattern Center Coordinates (Versions 1..=20).
const ALIGNMENT_COORDS: [&[usize]; 20] = [
    &[], &[6, 18], &[6, 22], &[6, 26], &[6, 30], &[6, 34], &[6, 22, 38], &[6, 24, 42], &[6, 26, 46], &[6, 28, 50], &[6, 30, 54], &[6, 32, 58], &[6, 34, 62],
    &[6, 26, 46, 66], &[6, 26, 48, 70], &[6, 26, 50, 74], &[6, 30, 54, 78], &[6, 30, 56, 82], &[6, 30, 58, 86], &[6, 34, 62, 90],
];
fn block_spec(version: u8, ec: EcLevel) -> BlockSpec {
    let idx = (version - 1) as usize;
    match ec { EcLevel::L => EC_L_SPECS[idx], EcLevel::M => EC_M_SPECS[idx], }
}
/// Returns the ISO/IEC 18004 byte-mode payload capacity for `version` (`1..=20`) at `ec`.
#[must_use] pub const fn version_byte_capacity(version: u8, ec: EcLevel) -> usize {
    if version < 1 || version > 20 { return 0; }
    let idx = (version - 1) as usize;
    match ec { EcLevel::L => EC_L_SPECS[idx].byte_capacity(version), EcLevel::M => EC_M_SPECS[idx].byte_capacity(version), }
}
/// Auto-select the smallest ISO/IEC 18004 QR version (`1..=20`) fitting `payload_len` bytes at `ec`.
pub fn select_version(payload_len: usize, ec: EcLevel) -> Result<u8, QrError> {
    if !qr_payload_within_capacity(payload_len, matches!(ec, EcLevel::M)) {
        let max = version_byte_capacity(20, ec);
        return Err(QrError::PayloadTooLarge { len: payload_len, max });
    }
    for v in 1u8..=20u8 { if payload_len <= version_byte_capacity(v, ec) { return Ok(v); } }
    let max = version_byte_capacity(20, ec);
    Err(QrError::PayloadTooLarge { len: payload_len, max, })
}
/// Computes 15-bit BCH format info (`0x537` generator, masked with `0x5412`).
pub fn compute_format_bits(ec: EcLevel, mask_id: u8) -> u16 {
    let data5 = (ec.format_bits() << 3) | ((mask_id as u16) & 0x07);
    let mut rem = data5 << 10;
    for bit in (10..15).rev() { if ((rem >> bit) & 1) != 0 { rem ^= 0x537 << (bit - 10); } }
    ((data5 << 10) | rem) ^ 0x5412
}
/// Computes 18-bit BCH version info (`0x1F25` generator, for `version >= 7`).
pub fn compute_version_bits(version: u8) -> u32 {
    let v = version as u32;
    let mut rem = v << 12;
    for bit in (12..18).rev() { if ((rem >> bit) & 1) != 0 { rem ^= 0x1F25 << (bit - 12); } }
    (v << 12) | rem
}
struct BitBuffer { bytes: Vec<u8>, bit_len: usize, }
impl BitBuffer {
    fn new() -> Self { Self { bytes: Vec::new(), bit_len: 0, } }
    fn push_bits(&mut self, value: usize, count: usize) {
        for i in (0..count).rev() {
            let bit = ((value >> i) & 1) != 0;
            if self.bit_len % 8 == 0 { self.bytes.push(0); }
            if bit { let idx = self.bit_len / 8; let shift = 7 - (self.bit_len % 8); self.bytes[idx] |= 1 << shift; }
            self.bit_len += 1;
        }
    }
}
fn encode_byte_mode_codewords(payload: &[u8], version: u8, spec: BlockSpec) -> Vec<u8> {
    let total_data_cw = spec.total_data_codewords();
    let total_data_bits = total_data_cw * 8;
    let count_bits = if version <= 9 { 8 } else { 16 };
    let mut buf = BitBuffer::new();
    buf.push_bits(0b0100, 4);
    buf.push_bits(payload.len(), count_bits);
    for &b in payload { buf.push_bits(b as usize, 8); }
    let rem = total_data_bits.saturating_sub(buf.bit_len);
    let term_len = rem.min(4);
    buf.push_bits(0, term_len);
    while buf.bit_len % 8 != 0 { buf.push_bits(0, 1); }
    let mut pad_idx = 0usize;
    while buf.bytes.len() < total_data_cw { buf.bytes.push(if pad_idx % 2 == 0 { 0xEC } else { 0x11 }); pad_idx += 1; }
    buf.bytes
}
fn interleave_data_and_ecc(data_cw: &[u8], spec: BlockSpec) -> Vec<u8> {
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let slice = &data_cw[offset..offset + spec.g1_data];
        ec_blocks.push(
            crate::reed_solomon::rs_encode_ecc(slice, spec.ec_per_block)
                .expect("ISO/IEC 18004 QR block within GF(2^8) RS bounds"),
        );
        data_blocks.push(slice);
        offset += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        let slice = &data_cw[offset..offset + spec.g2_data];
        ec_blocks.push(
            crate::reed_solomon::rs_encode_ecc(slice, spec.ec_per_block)
                .expect("ISO/IEC 18004 QR block within GF(2^8) RS bounds"),
        );
        data_blocks.push(slice);
        offset += spec.g2_data;
    }
    let max_data_len = if spec.g2_blocks > 0 { spec.g2_data } else { spec.g1_data };
    let mut out = Vec::with_capacity(data_cw.len() + total_blocks * spec.ec_per_block);
    for col in 0..max_data_len { for blk in &data_blocks { if col < blk.len() { out.push(blk[col]); } } }
    for col in 0..spec.ec_per_block { for ec in &ec_blocks { out.push(ec[col]); } }
    out
}
struct MatrixBuilder { size: usize, modules: Vec<bool>, is_function: Vec<bool>, }
impl MatrixBuilder {
    fn new(version: u8) -> Self {
        let size = qr_matrix_size_for_version(version);
        Self { size, modules: vec![false; size * size], is_function: vec![false; size * size], }
    }
    #[inline] fn set_func(&mut self, row: usize, col: usize, dark: bool) {
        let idx = row * self.size + col;
        self.modules[idx] = dark;
        self.is_function[idx] = true;
    }
    fn place_finder_and_separator(&mut self, top: usize, left: usize) {
        for r_off in -1isize..=7isize {
            for c_off in -1isize..=7isize {
                let rr = top as isize + r_off;
                let cc = left as isize + c_off;
                if rr < 0 || cc < 0 || rr >= self.size as isize || cc >= self.size as isize { continue; }
                let dark = (0..=6).contains(&r_off) && (0..=6).contains(&c_off) && (r_off == 0 || r_off == 6
                        || c_off == 0 || c_off == 6 || ((2..=4).contains(&r_off) && (2..=4).contains(&c_off)));
                self.set_func(rr as usize, cc as usize, dark);
            }
        }
    }
    fn place_alignment_pattern(&mut self, center_r: usize, center_c: usize) {
        for dr in -2isize..=2isize {
            for dc in -2isize..=2isize {
                let r = (center_r as isize + dr) as usize;
                let c = (center_c as isize + dc) as usize;
                let dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
                self.set_func(r, c, dark);
            }
        }
    }
    fn place_function_patterns(&mut self, version: u8) {
        let s = self.size;
        self.place_finder_and_separator(0, 0);
        self.place_finder_and_separator(0, s - 7);
        self.place_finder_and_separator(s - 7, 0);
        for i in 8..(s - 8) { let dark = i % 2 == 0; self.set_func(6, i, dark); self.set_func(i, 6, dark); }
        let coords = ALIGNMENT_COORDS[(version - 1) as usize];
        for &r in coords {
            for &c in coords {
                let overlaps_tl = r < 9 && c < 9;
                let overlaps_tr = r < 9 && c >= s - 8;
                let overlaps_bl = r >= s - 8 && c < 9;
                if !overlaps_tl && !overlaps_tr && !overlaps_bl { self.place_alignment_pattern(r, c); }
            }
        }
        self.set_func(s - 8, 8, true);
        for i in 0..=8 { if i != 6 { self.set_func(8, i, false); self.set_func(i, 8, false); } }
        for i in (s - 8)..s { self.set_func(8, i, false); }
        for i in (s - 7)..s { self.set_func(i, 8, false); }
        if version >= 7 {
            let ver_bits = compute_version_bits(version);
            for i in 0..18usize {
                let dark = ((ver_bits >> i) & 1) != 0;
                let a = s - 11 + (i % 3);
                let b = i / 3;
                self.set_func(a, b, dark);
                self.set_func(b, a, dark);
            }
        }
    }
    fn place_data_codewords(&mut self, codewords: &[u8]) {
        let s = self.size;
        let total_bits = codewords.len() * 8;
        let mut bit_idx = 0usize;
        let mut upward = true;
        let mut col = s as isize - 1;
        while col > 0 {
            if col == 6 { col -= 1; }
            for step in 0..s {
                let row = if upward { s - 1 - step } else { step };
                for dc in 0..=1isize {
                    let c = (col - dc) as usize;
                    let idx = row * s + c;
                    if !self.is_function[idx] {
                        let bit = if bit_idx < total_bits {
                            let byte = codewords[bit_idx / 8];
                            let shift = 7 - (bit_idx % 8);
                            ((byte >> shift) & 1) != 0
                        } else {
                            false
                        };
                        self.modules[idx] = bit;
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            col -= 2;
        }
    }
    fn write_format_bits(&self, modules: &mut [bool], ec: EcLevel, mask_id: u8) {
        let s = self.size;
        let fmt = compute_format_bits(ec, mask_id);
        let bit = |pos: u16| -> bool { ((fmt >> pos) & 1) != 0 };
        for i in 0..=5usize { modules[8 * s + i] = bit(14 - i as u16); }
        modules[8 * s + 7] = bit(8);
        modules[8 * s + 8] = bit(7);
        modules[7 * s + 8] = bit(6);
        for i in 0..=5usize { modules[(5 - i) * s + 8] = bit(5 - i as u16); }
        for i in 0..7usize { modules[(s - 1 - i) * s + 8] = bit(14 - i as u16); }
        for i in 0..8usize { modules[8 * s + (s - 8 + i)] = bit(7 - i as u16); }
    }
    fn apply_mask_and_format(&self, ec: EcLevel, mask_id: u8) -> Vec<bool> {
        let s = self.size;
        let mut out = self.modules.clone();
        for r in 0..s { for c in 0..s { let idx = r * s + c; if !self.is_function[idx] && mask_predicate(mask_id, r, c) { out[idx] = !out[idx]; } } }
        self.write_format_bits(&mut out, ec, mask_id);
        out
    }
}
#[inline] fn mask_predicate(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c) % 2 == 0, 1 => r % 2 == 0, 2 => c % 3 == 0, 3 => (r + c) % 3 == 0, 4 => ((r / 2) + (c / 3)) % 2 == 0,
        5 => ((r * c) % 2) + ((r * c) % 3) == 0, 6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0, 7 => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0, _ => false,
    }
}
/// Evaluates ISO/IEC 18004 Section 7.8.3.1 penalty rules N1..N4.
fn evaluate_penalty(modules: &[bool], size: usize) -> u32 {
    let mut penalty = 0u32;
    for r in 0..size {
        let mut run_color = modules[r * size];
        let mut run_len = 1u32;
        for c in 1..size {
            let cur = modules[r * size + c];
            if cur == run_color { run_len += 1; } else { if run_len >= 5 { penalty += 3 + (run_len - 5); } run_color = cur; run_len = 1; }
        }
        if run_len >= 5 { penalty += 3 + (run_len - 5); }
    }
    for c in 0..size {
        let mut run_color = modules[c];
        let mut run_len = 1u32;
        for r in 1..size {
            let cur = modules[r * size + c];
            if cur == run_color { run_len += 1; } else { if run_len >= 5 { penalty += 3 + (run_len - 5); } run_color = cur; run_len = 1; }
        }
        if run_len >= 5 { penalty += 3 + (run_len - 5); }
    }
    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v && modules[(r + 1) * size + c] == v && modules[(r + 1) * size + c + 1] == v
            { penalty += 3; }
        }
    }
    const PAT_A: [bool; 11] = [true, false, true, true, true, false, true, false, false, false, false];
    const PAT_B: [bool; 11] = [false, false, false, false, true, false, true, true, true, false, true];
    if size >= 11 {
        for r in 0..size {
            for c in 0..=(size - 11) {
                let mut match_a = true;
                let mut match_b = true;
                for k in 0..11 {
                    let v = modules[r * size + c + k];
                    if v != PAT_A[k] { match_a = false; }
                    if v != PAT_B[k] { match_b = false; }
                }
                if match_a || match_b { penalty += 40; }
            }
        }
        for c in 0..size {
            for r in 0..=(size - 11) {
                let mut match_a = true;
                let mut match_b = true;
                for k in 0..11 {
                    let v = modules[(r + k) * size + c];
                    if v != PAT_A[k] { match_a = false; }
                    if v != PAT_B[k] { match_b = false; }
                }
                if match_a || match_b { penalty += 40; }
            }
        }
    }
    let dark_count = modules.iter().filter(|&&m| m).count();
    let total = modules.len();
    let diff = (dark_count * 100).abs_diff(total * 50);
    let k = (diff / (5 * total)) as u32;
    penalty += k * 10;
    penalty
}
/// Encodes `payload` in ISO/IEC 18004 Byte Mode (`0100`) at Error Correction Level L
pub fn encode_qr_matrix(payload: &[u8]) -> Result<QrMatrix, QrError> { encode_qr_matrix_with_ec(payload, EcLevel::L) }
/// Encodes `payload` in ISO/IEC 18004 Byte Mode (`0100`) at the requested `EcLevel`
pub fn encode_qr_matrix_with_ec(payload: &[u8], ec_level: EcLevel) -> Result<QrMatrix, QrError> {
    let version = select_version(payload.len(), ec_level)?;
    let spec = block_spec(version, ec_level);
    let data_cw = encode_byte_mode_codewords(payload, version, spec);
    let all_cw = interleave_data_and_ecc(&data_cw, spec);
    let mut builder = MatrixBuilder::new(version);
    builder.place_function_patterns(version);
    builder.place_data_codewords(&all_cw);
    let mut best_mask = 0u8;
    let mut best_modules = builder.apply_mask_and_format(ec_level, 0);
    let mut best_penalty = evaluate_penalty(&best_modules, builder.size);
    for mask_id in 1u8..8u8 {
        let candidate = builder.apply_mask_and_format(ec_level, mask_id);
        let penalty = evaluate_penalty(&candidate, builder.size);
        if penalty < best_penalty { best_penalty = penalty; best_mask = mask_id; best_modules = candidate; }
    }
    Ok(QrMatrix { version, ec_level, mask_id: best_mask, size: builder.size, quiet_zone: QR_QUIET_ZONE_MODULES, modules: best_modules, })
}
/// Renders an ISO/IEC 18004 QR Code for `payload` (EC Level L, Versions 1..=20)
pub fn render_qr_svg(payload: &[u8], pixel_size: u32) -> Result<String, QrError> { render_qr_svg_with_ec(payload, EcLevel::L, pixel_size) }
/// Renders a QR SVG using the specified `EcLevel` and intrinsic `pixel_size`.
pub fn render_qr_svg_with_ec(payload: &[u8], ec_level: EcLevel, pixel_size: u32,) -> Result<String, QrError> {
    if pixel_size == 0 { return Err(QrError::InvalidPixelSize); }
    let matrix = encode_qr_matrix_with_ec(payload, ec_level)?;
    let w = matrix.viewbox_size();
    let q = matrix.quiet_zone;
    let mut path_d = String::with_capacity(matrix.size * 24);
    for r in 0..matrix.size {
        let mut c = 0usize;
        while c < matrix.size {
            if matrix.get(r, c) {
                let start_c = c;
                while c < matrix.size && matrix.get(r, c) { c += 1; }
                let run = c - start_c;
                let _ = write!(path_d, "M{} {}h{run}v1h-{run}z", start_c + q, r + q);
            } else { c += 1; }
        }
    }
    let mut svg = String::with_capacity(path_d.len() + 256);
    let _ = write!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {w}\" width=\"{pixel_size}\" height=\"{pixel_size}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"Mycelium QR Code\"><rect width=\"{w}\" height=\"{w}\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\"{path_d}\"/></svg>"
    );
    Ok(svg)
}
