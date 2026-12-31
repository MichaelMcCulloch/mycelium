#![forbid(unsafe_code)]
//! Pure-Rust systematic `GF(2^8)` Reed-Solomon Forward Error Correction matching ISO/IEC 18004 (`primitive polynomial = 0x11D`, `α = 2`, `FCR...
use std::fmt;
pub use crate::verified_kernels::{interleaved_byte_index, rs_max_correctable_errors};
use crate::verified_kernels::{GF256_MAX_CODEWORD_LEN, valid_rs_params_kernel};
/// Maximum codeword length (`data + ecc`) over `GF(2^8)` (`2^8 - 1 = 255`).
pub const RS_MAX_CODEWORD_LEN: usize = GF256_MAX_CODEWORD_LEN;
/// Errors returned by `GF(2^8)` Reed-Solomon encoding and decoding.
#[derive(Clone, Debug, PartialEq, Eq)] pub enum RsError {
    /// Parity symbol count `nsym` must satisfy `2 <= nsym < 255`.
    InvalidSymbolCount {
        /// Requested parity byte count.
        nsym: usize,
    },
    /// Total codeword length (`data.len() + nsym`) must satisfy `nsym <= total_len <= 255`.
    InvalidCodewordLength {
        /// Total codeword byte count.
        total_len: usize,
        /// Parity byte count.
        nsym: usize,
    },
    /// Received codeword contains more than `nsym / 2` byte errors and cannot be healed.
    TooManyErrors, } impl fmt::Display for RsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSymbolCount { nsym } => { write!(f, "Reed-Solomon nsym={nsym} out of valid range 2..{RS_MAX_CODEWORD_LEN}") }
            Self::InvalidCodewordLength { total_len, nsym } => {
                write!(f, "Reed-Solomon codeword length {total_len} invalid for nsym={nsym} (max {RS_MAX_CODEWORD_LEN})")
            }
            Self::TooManyErrors => { write!(f, "Reed-Solomon codeword exceeds error correction capacity") }
        }
    }
}
impl std::error::Error for RsError {}
const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 { exp[i] = x as u8; exp[i + 255] = x as u8; log[x as usize] = i as u8; x <<= 1; if x >= 256 { x ^= 0x11D; } i += 1; }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}
const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();
const GF_EXP: [u8; 512] = GF_TABLES.0;
const GF_LOG: [u8; 256] = GF_TABLES.1;
/// Multiplies `a` and `b` in `GF(2^8)` modulo `0x11D`.
#[inline] #[must_use] pub const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 { 0 } else { GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize] }
}
/// Divides `a` by `b` in `GF(2^8)` modulo `0x11D` (returns `0` if `a == 0` or `b == 0`).
#[inline] #[must_use] pub const fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 { 0 } else { GF_EXP[GF_LOG[a as usize] as usize + 255 - GF_LOG[b as usize] as usize] }
}
/// Raises `a` to the `p`-th power in `GF(2^8)` modulo `0x11D` (`a^0 == 1`).
#[inline] #[must_use] pub const fn gf_pow(a: u8, p: usize) -> u8 {
    if p == 0 { 1 } else if a == 0 { 0 } else { let exp = ((GF_LOG[a as usize] as usize) * (p % 255)) % 255; GF_EXP[exp] }
}
/// Returns the multiplicative inverse `a^-1` in `GF(2^8)` modulo `0x11D` (`0` maps to `0`).
#[inline] #[must_use] pub const fn gf_inv(a: u8) -> u8 { if a == 0 { 0 } else { GF_EXP[255 - GF_LOG[a as usize] as usize] } }
fn validate_encode_params(data_len: usize, nsym: usize) -> Result<usize, RsError> {
    if !(2..RS_MAX_CODEWORD_LEN).contains(&nsym) { return Err(RsError::InvalidSymbolCount { nsym }); }
    if data_len == 0 || !valid_rs_params_kernel(data_len, nsym) {
        let total_len = data_len.saturating_add(nsym);
        return Err(RsError::InvalidCodewordLength { total_len, nsym });
    }
    Ok(data_len + nsym)
}
/// Builds the monic generator polynomial `G(x) = ∏_{i=0}^{nsym-1} (x - α^i)`
fn rs_generator_poly_desc(nsym: usize) -> Vec<u8> {
    let mut poly = Vec::with_capacity(nsym + 1);
    poly.push(1u8);
    for &root in GF_EXP.iter().take(nsym) { let prev_len = poly.len(); poly.push(0u8); for j in (0..prev_len).rev() { poly[j + 1] ^= gf_mul(poly[j], root); } }
    poly
}
/// Computes `nsym` systematic Reed-Solomon parity bytes for `data` (`FCR = 0`)
pub fn rs_encode_ecc(data: &[u8], nsym: usize) -> Result<Vec<u8>, RsError> {
    let _ = validate_encode_params(data.len(), nsym)?;
    let gen_poly = rs_generator_poly_desc(nsym);
    let mut rem = vec![0u8; nsym];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1..nsym, 0);
        rem[nsym - 1] = 0;
        if factor != 0 { for (r, &g) in rem.iter_mut().zip(gen_poly[1..].iter()) { *r ^= gf_mul(g, factor); } }
    }
    Ok(rem)
}
/// Encodes `data` into a full systematic Reed-Solomon codeword `[data | ecc]`
pub fn rs_encode_codeword(data: &[u8], nsym: usize) -> Result<Vec<u8>, RsError> {
    let total_len = validate_encode_params(data.len(), nsym)?;
    let ecc = rs_encode_ecc(data, nsym)?;
    let mut codeword = Vec::with_capacity(total_len);
    codeword.extend_from_slice(data);
    codeword.extend_from_slice(&ecc);
    Ok(codeword)
}
/// Evaluates `C(α^i)` for `i in 0..nsym` (`codeword[0]` is highest degree `x^(n-1)`).
fn compute_syndromes(codeword: &[u8], nsym: usize) -> (Vec<u8>, bool) {
    let mut syndromes = Vec::with_capacity(nsym);
    let mut any_nonzero = false;
    for &root in GF_EXP.iter().take(nsym) {
        let mut acc = 0u8;
        for &b in codeword { acc = gf_mul(acc, root) ^ b; }
        if acc != 0 { any_nonzero = true; }
        syndromes.push(acc);
    }
    (syndromes, any_nonzero)
}
/// Evaluates polynomial `P(z) = p[0] + p[1] z + ... + p[d] z^d` (ascending powers).
#[inline] fn poly_eval_asc(poly: &[u8], z: u8) -> u8 { let mut acc = 0u8; for &coeff in poly.iter().rev() { acc = gf_mul(acc, z) ^ coeff; } acc }
/// Runs Berlekamp-Massey over `syndromes` (`len == nsym`), returning `(Λ(z), L)`
fn berlekamp_massey(syndromes: &[u8]) -> Result<(Vec<u8>, usize), RsError> {
    let nsym = syndromes.len();
    let max_errors = rs_max_correctable_errors(nsym);
    let mut c = vec![1u8];
    let mut b = vec![1u8];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut bb = 1u8;
    for r in 0..nsym {
        let mut d = syndromes[r];
        for j in 1..=l { if j < c.len() { d ^= gf_mul(c[j], syndromes[r - j]); } }
        if d == 0 { m += 1; } else {
            let t = c.clone();
            let coef = gf_div(d, bb);
            let needed = b.len() + m;
            if c.len() < needed { c.resize(needed, 0u8); }
            for (i, &bi) in b.iter().enumerate() { c[i + m] ^= gf_mul(coef, bi); }
            if 2 * l <= r { l = r + 1 - l; b = t; bb = d; m = 1; } else { m += 1; }
        }
    }
    while c.len() > 1 && c.last() == Some(&0) { c.pop(); }
    let deg = c.len() - 1;
    if l == 0 || l > max_errors || deg != l { return Err(RsError::TooManyErrors); }
    Ok((c, l))
}
/// Decodes and XOR-heals a systematic Reed-Solomon `codeword` in place,
pub fn rs_decode_in_place(codeword: &mut [u8], nsym: usize) -> Result<usize, RsError> {
    if !(2..RS_MAX_CODEWORD_LEN).contains(&nsym) { return Err(RsError::InvalidSymbolCount { nsym }); }
    let n = codeword.len();
    if n < nsym || n > RS_MAX_CODEWORD_LEN || (n > nsym && !valid_rs_params_kernel(n - nsym, nsym)) {
        return Err(RsError::InvalidCodewordLength { total_len: n, nsym });
    }
    let (syndromes, has_error) = compute_syndromes(codeword, nsym);
    if !has_error { return Ok(0); }
    let (lambda, l) = berlekamp_massey(&syndromes)?;
    let mut err_indices = Vec::with_capacity(l);
    let mut err_x = Vec::with_capacity(l);
    let mut err_x_inv = Vec::with_capacity(l);
    for idx in 0..n {
        let p = n - 1 - idx;
        let x = GF_EXP[p];
        let x_inv = GF_EXP[255 - p];
        if poly_eval_asc(&lambda, x_inv) == 0 { err_indices.push(idx); err_x.push(x); err_x_inv.push(x_inv); }
    }
    if err_indices.len() != l { return Err(RsError::TooManyErrors); }
    let mut omega = vec![0u8; nsym];
    for (i, &si) in syndromes.iter().enumerate() {
        if si == 0 { continue; }
        for (j, &lj) in lambda.iter().enumerate() { if i + j >= nsym { break; } omega[i + j] ^= gf_mul(si, lj); }
    }
    let mut magnitudes = Vec::with_capacity(l);
    for k in 0..l {
        let x_k = err_x[k];
        let x_inv = err_x_inv[k];
        let num = poly_eval_asc(&omega, x_inv);
        let x_inv_sq = gf_mul(x_inv, x_inv);
        let mut x_pow = 1u8;
        let mut denom = 0u8;
        let mut j = 1usize;
        while j < lambda.len() { denom ^= gf_mul(lambda[j], x_pow); x_pow = gf_mul(x_pow, x_inv_sq); j += 2; }
        if denom == 0 { return Err(RsError::TooManyErrors); }
        let err_mag = gf_mul(x_k, gf_div(num, denom));
        if err_mag == 0 { return Err(RsError::TooManyErrors); }
        magnitudes.push(err_mag);
    }
    let mut healed = codeword.to_vec();
    for (&idx, &mag) in err_indices.iter().zip(magnitudes.iter()) { healed[idx] ^= mag; }
    let (_, still_bad) = compute_syndromes(&healed, nsym);
    if still_bad { return Err(RsError::TooManyErrors); }
    codeword.copy_from_slice(&healed);
    Ok(l)
}
#[cfg(kani)] mod kani_proofs {
    use super::*;
    #[kani::proof] fn prove_gf256_inv_and_rs_capacity() {
        let a: u8 = kani::any();
        if a != 0 { assert_eq!(gf_mul(a, gf_inv(a)), 1); assert_eq!(gf_div(a, a), 1); } else { assert_eq!(gf_inv(0), 0); }
        let nsym: usize = kani::any();
        kani::assume(nsym >= 2 && nsym < RS_MAX_CODEWORD_LEN);
        assert!(rs_max_correctable_errors(nsym) <= nsym / 2);
    }
}
