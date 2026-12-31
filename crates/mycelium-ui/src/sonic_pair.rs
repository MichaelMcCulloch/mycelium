#![forbid(unsafe_code)]
//! `waver` / `ggwave`-inspired Acoustic 1-to-Many Pairing Modem (`sonic_pair`). Architecture: - **Sample Rate**: `48,000 Hz` mono 16-bit PCM (...
use std::f64::consts::PI;
use std::sync::OnceLock;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crate::error::UiError;
use crate::transport::PAIR_URI_PREFIX;
use crate::reed_solomon::{ interleaved_byte_index, rs_decode_in_place, rs_encode_codeword, rs_max_correctable_errors, };
pub use crate::verified_kernels::{
    PAIR_URI_MAX_ASCII_BYTES, SONIC_WIRE_MAX_PAYLOAD_BYTES, demodulate_sonic_tone_bin_kernel,
    sonic_tone_bin_kernel,
};
use crate::verified_kernels::{
    SONIC_BASE_BIN, SONIC_BIN_STEP, SONIC_NUM_SUBBANDS, SONIC_SUBBAND_STRIDE_BINS,
    SONIC_TONES_PER_BAND,
};
/// Native acoustic modem sample rate (`48,000 Hz`).
pub const SONIC_SAMPLE_RATE_HZ: u32 = 48_000;
/// Samples per 8-subband MFSK symbol (`2048` samples = `42.67 ms`, `Δf = 23.4375 Hz`).
pub const SONIC_SYMBOL_SAMPLES: usize = 2048;
const NUM_SUBBANDS: usize = SONIC_NUM_SUBBANDS;
const NIBBLES_PER_SUBBAND: usize = SONIC_TONES_PER_BAND;
const BASE_BIN: usize = SONIC_BASE_BIN;
const BIN_STEP: usize = SONIC_BIN_STEP;
const SUBBAND_STRIDE_BINS: usize = SONIC_SUBBAND_STRIDE_BINS;
const SYMBOL_TAPER_SAMPLES: usize = 192;
const SUBBAND_PHASE_OFFSETS: [f64; NUM_SUBBANDS] = [0.0, 1.7, 3.1, 0.8, 2.4, 4.2, 1.1, 5.0];
const CHIRP_SAMPLES: usize = 4096;
const CHIRP_GUARD_SAMPLES: usize = 512;
const DOWN_CHIRP_OFFSET: usize = CHIRP_SAMPLES + CHIRP_GUARD_SAMPLES;
const PREAMBLE_TOTAL_SAMPLES: usize = 2 * (CHIRP_SAMPLES + CHIRP_GUARD_SAMPLES);
const CHIRP_F0_HZ: f64 = 1_950.0;
const CHIRP_F1_HZ: f64 = 7_950.0;
const TX_CHIRP_PEAK_AMP: f64 = 15_500.0;
const TX_SUBBAND_TONE_AMP: f64 = 2_200.0;
const PACKET_MAGIC: [u8; 2] = *b"MW";
const MODE_RAW_UTF8: u8 = 0x00;
const MODE_PAIR_V1_B64: u8 = 0x01;
const PACKET_HEADER_BYTES: usize = 9;
const RS_NSYM: usize = 64;
const MIN_BLOCK_DATA_LEN: usize = 5;
const MAX_BLOCK_DATA_LEN: usize = (PACKET_HEADER_BYTES + SONIC_WIRE_MAX_PAYLOAD_BYTES).div_ceil(2);
const MAX_DATA_SYMBOLS: usize = (2 * (MAX_BLOCK_DATA_LEN + RS_NSYM)).div_ceil(4);
const MIN_DATA_SYMBOLS: usize = (2 * (MIN_BLOCK_DATA_LEN + RS_NSYM)).div_ceil(4);
const _: () = {
    assert!((PACKET_HEADER_BYTES + SONIC_WIRE_MAX_PAYLOAD_BYTES).div_ceil(2) + RS_NSYM <= 255);
    assert!(PAIR_URI_PREFIX.len() == 14);
    assert!(((PAIR_URI_MAX_ASCII_BYTES - PAIR_URI_PREFIX.len()) * 3) / 4 <= SONIC_WIRE_MAX_PAYLOAD_BYTES);
};
const FIR_TAPS: usize = 513;
const FIR_HALF: usize = FIR_TAPS / 2;
const FIR_FFT_LEN: usize = 4096;
const FIR_LOW_CUTOFF_HZ: f64 = 1_620.0;
const FIR_HIGH_CUTOFF_HZ: f64 = 8_800.0;
const CORR_FFT_LEN: usize = 16_384;
const PREAMBLE_CORR_THRESHOLD: f64 = 0.24;
const MAX_PREAMBLE_CANDIDATES: usize = 4;
/// Verified acoustic pairing decode result.
#[derive(Clone, Debug, PartialEq)] pub struct SonicDecodeOutcome {
    /// Exact recovered pairing URI or UTF-8 payload string (verified against 32-bit BLAKE3 tag).
    pub text: String,
    /// Total byte errors corrected across both interleaved Reed-Solomon blocks (`0..=64`).
    pub corrected_byte_errors: usize,
    /// Measured in-band MFSK active-tone-to-guard-floor SNR in decibels.
    pub peak_snr_db: f32,
}
/// Returns the `2048`-point FFT bin index for `(subband, nibble)` (`subband in 0..8`, `nibble in 0..16`).
#[inline] #[must_use] pub fn sonic_tone_bin(subband: usize, nibble: u8) -> usize { sonic_tone_bin_kernel(subband, nibble) }
/// Inverse MFSK FFT bin classifier returning `Some((subband, nibble))` iff `bin` is an active tone center.
#[inline] #[must_use] pub fn demodulate_sonic_tone_bin(bin: usize) -> Option<(usize, u8)> { demodulate_sonic_tone_bin_kernel(bin) }
fn fft_in_place(re: &mut [f64], im: &mut [f64], inverse: bool) {
    let n = re.len();
    debug_assert_eq!(n, im.len());
    debug_assert!(n.is_power_of_two());
    let mut j = 0usize;
    for i in 1..n { let mut bit = n >> 1; while (j & bit) != 0 { j ^= bit; bit >>= 1; } j ^= bit; if i < j { re.swap(i, j); im.swap(i, j); } }
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let ang = sign * 2.0 * PI / (len as f64);
        let wlen_re = ang.cos();
        let wlen_im = ang.sin();
        let mut start = 0usize;
        while start < n {
            let mut w_re = 1.0f64;
            let mut w_im = 0.0f64;
            for k in 0..half {
                let u_idx = start + k;
                let v_idx = u_idx + half;
                let u_re = re[u_idx];
                let u_im = im[u_idx];
                let vr = re[v_idx] * w_re - im[v_idx] * w_im;
                let vi = re[v_idx] * w_im + im[v_idx] * w_re;
                re[u_idx] = u_re + vr;
                im[u_idx] = u_im + vi;
                re[v_idx] = u_re - vr;
                im[v_idx] = u_im - vi;
                let next_w_re = w_re * wlen_re - w_im * wlen_im;
                let next_w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_w_re;
                w_im = next_w_im;
            }
            start += len;
        }
        len <<= 1;
    }
    if inverse { let inv_n = 1.0 / (n as f64); for v in re.iter_mut() { *v *= inv_n; } for v in im.iter_mut() { *v *= inv_n; } }
}
struct SonicDspTables {
    /// Unit-amplitude Hann-windowed Up-Chirp (`1,950 -> 7,950 Hz`, `4096` samples) for Tx.
    tx_up_chirp: Vec<f64>,
    /// Unit-amplitude Hann-windowed Down-Chirp (`7,950 -> 1,950 Hz`, `4096` samples) for Tx.
    tx_down_chirp: Vec<f64>,
    /// FFT (`16384`) of time-reversed unit-L2-norm Up-Chirp for fast cross-correlation.
    up_rev_fft_re: Vec<f64>, up_rev_fft_im: Vec<f64>,
    /// FFT (`16384`) of time-reversed unit-L2-norm Down-Chirp for fast cross-correlation.
    down_rev_fft_re: Vec<f64>, down_rev_fft_im: Vec<f64>,
    /// FFT (`4096`) of `513`-tap Blackman band-pass FIR (`1,620..8,800 Hz`).
    fir_fft_re: Vec<f64>, fir_fft_im: Vec<f64>,
    /// `2048`-sample Tx symbol envelope (`192`-sample raised-cosine tapers at both ends).
    tx_symbol_env: Vec<f64>,
    /// `2048`-sample Rx Hann window for orthogonal MFSK FFT demodulation.
    rx_hann_2048: Vec<f64>, } fn build_linear_chirp(f_start: f64, f_end: f64) -> Vec<f64> { let fs = SONIC_SAMPLE_RATE_HZ as f64;
    let n_f = CHIRP_SAMPLES as f64;
    let mut out = Vec::with_capacity(CHIRP_SAMPLES);
    for n in 0..CHIRP_SAMPLES {
        let t = n as f64;
        let hann = 0.5 * (1.0 - (2.0 * PI * t / (n_f - 1.0)).cos());
        let phase = 2.0 * PI * ((f_start / fs) * t + ((f_end - f_start) / (2.0 * n_f * fs)) * t * t);
        out.push(hann * phase.sin());
    }
    out
}
fn build_rev_norm_chirp_fft(chirp: &[f64]) -> (Vec<f64>, Vec<f64>) {
    let norm = chirp.iter().map(|&v| v * v).sum::<f64>().sqrt().max(1e-12);
    let mut re = vec![0.0f64; CORR_FFT_LEN];
    let mut im = vec![0.0f64; CORR_FFT_LEN];
    for i in 0..CHIRP_SAMPLES { re[i] = chirp[CHIRP_SAMPLES - 1 - i] / norm; }
    fft_in_place(&mut re, &mut im, false);
    (re, im)
}
fn build_bandpass_fir_fft() -> (Vec<f64>, Vec<f64>) {
    let fs = SONIC_SAMPLE_RATE_HZ as f64;
    let mut h = vec![0.0f64; FIR_TAPS];
    for (n, tap) in h.iter_mut().enumerate() {
        let k = (n as isize) - (FIR_HALF as isize);
        let ideal = if k == 0 { 2.0 * (FIR_HIGH_CUTOFF_HZ - FIR_LOW_CUTOFF_HZ) / fs } else {
            let kf = k as f64;
            ((2.0 * PI * FIR_HIGH_CUTOFF_HZ * kf / fs).sin() - (2.0 * PI * FIR_LOW_CUTOFF_HZ * kf / fs).sin()) / (PI * kf)
        };
        let blackman = 0.42
            - 0.50 * (2.0 * PI * (n as f64) / ((FIR_TAPS - 1) as f64)).cos()
            + 0.08 * (4.0 * PI * (n as f64) / ((FIR_TAPS - 1) as f64)).cos();
        *tap = ideal * blackman;
    }
    let mut re = vec![0.0f64; FIR_FFT_LEN];
    let mut im = vec![0.0f64; FIR_FFT_LEN];
    re[..FIR_TAPS].copy_from_slice(&h);
    fft_in_place(&mut re, &mut im, false);
    (re, im)
}
fn dsp_tables() -> &'static SonicDspTables {
    static TABLES: OnceLock<SonicDspTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let tx_up_chirp = build_linear_chirp(CHIRP_F0_HZ, CHIRP_F1_HZ);
        let tx_down_chirp = build_linear_chirp(CHIRP_F1_HZ, CHIRP_F0_HZ);
        let (up_rev_fft_re, up_rev_fft_im) = build_rev_norm_chirp_fft(&tx_up_chirp);
        let (down_rev_fft_re, down_rev_fft_im) = build_rev_norm_chirp_fft(&tx_down_chirp);
        let (fir_fft_re, fir_fft_im) = build_bandpass_fir_fft();
        let mut tx_symbol_env = vec![1.0f64; SONIC_SYMBOL_SAMPLES];
        for n in 0..SYMBOL_TAPER_SAMPLES {
            let w = 0.5 * (1.0 - (PI * ((n as f64) + 0.5) / (SYMBOL_TAPER_SAMPLES as f64)).cos());
            tx_symbol_env[n] = w;
            tx_symbol_env[SONIC_SYMBOL_SAMPLES - 1 - n] = w;
        }
        let rx_hann_2048 = (0..SONIC_SYMBOL_SAMPLES).map(|n| 0.5 * (1.0 - (2.0 * PI * (n as f64) / (SONIC_SYMBOL_SAMPLES as f64)).cos())).collect();
        SonicDspTables {
            tx_up_chirp, tx_down_chirp, up_rev_fft_re, up_rev_fft_im, down_rev_fft_re, down_rev_fft_im, fir_fft_re, fir_fft_im, tx_symbol_env, rx_hann_2048,
        }
    })
}
fn build_interleaved_fec_bytes(text: &str) -> Result<Vec<u8>, UiError> {
    if text.is_empty() || text.len() > PAIR_URI_MAX_ASCII_BYTES {
        return Err(UiError::LiveMesh(format!("sonic pairing payload length {} must be in 1..={PAIR_URI_MAX_ASCII_BYTES} bytes", text.len())));
    }
    let (mode, payload_bytes): (u8, Vec<u8>) = if let Some(suffix) = text.strip_prefix(PAIR_URI_PREFIX) {
        if !suffix.is_empty() {
            if let Ok(decoded) = URL_SAFE_NO_PAD.decode(suffix.as_bytes()) {
                let reencoded = format!("{PAIR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&decoded));
                if reencoded == text && !decoded.is_empty() && decoded.len() <= SONIC_WIRE_MAX_PAYLOAD_BYTES {
                    (MODE_PAIR_V1_B64, decoded)
                } else { (MODE_RAW_UTF8, text.as_bytes().to_vec()) }
            } else { (MODE_RAW_UTF8, text.as_bytes().to_vec()) }
        } else { (MODE_RAW_UTF8, text.as_bytes().to_vec()) }
    } else { (MODE_RAW_UTF8, text.as_bytes().to_vec()) };
    if payload_bytes.len() > SONIC_WIRE_MAX_PAYLOAD_BYTES {
        return Err(UiError::LiveMesh(format!(
            "sonic wire payload length {} exceeds RS codeword ceiling {SONIC_WIRE_MAX_PAYLOAD_BYTES} bytes",
            payload_bytes.len()
        )));
    }
    let payload_len = payload_bytes.len();
    let tag_full = blake3::hash(text.as_bytes());
    let tag4 = &tag_full.as_bytes()[..4];
    let mut wire = Vec::with_capacity(PACKET_HEADER_BYTES + payload_len + 1);
    wire.extend_from_slice(&PACKET_MAGIC);
    wire.push(mode);
    wire.extend_from_slice(&(payload_len as u16).to_be_bytes());
    wire.extend_from_slice(tag4);
    wire.extend_from_slice(&payload_bytes);
    if wire.len() % 2 != 0 { wire.push(0u8); }
    let k = wire.len() / 2;
    let mut blk0 = Vec::with_capacity(k);
    let mut blk1 = Vec::with_capacity(k);
    for pos in 0..k { blk0.push(wire[interleaved_byte_index(2, 0, pos)]); blk1.push(wire[interleaved_byte_index(2, 1, pos)]); }
    let cw0 = rs_encode_codeword(&blk0, RS_NSYM).map_err(|e| UiError::LiveMesh(format!("sonic RS encode block 0: {e}")))?;
    let cw1 = rs_encode_codeword(&blk1, RS_NSYM).map_err(|e| UiError::LiveMesh(format!("sonic RS encode block 1: {e}")))?;
    let mut interleaved = Vec::with_capacity(cw0.len() * 2 + 2);
    for (&b0, &b1) in cw0.iter().zip(cw1.iter()) { interleaved.push(b0); interleaved.push(b1); }
    while interleaved.len() % 4 != 0 { interleaved.push(0u8); }
    Ok(interleaved)
}
#[inline] fn clamp_to_i16(sample: f64) -> i16 { sample.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16 }
/// Encodes `text` (`myc://pair/v1/...` or UTF-8 string `<= 350 B`) into a mono `48,000 Hz`
pub fn encode_sonic_pcm_i16(text: &str) -> Result<Vec<i16>, UiError> {
    let tables = dsp_tables();
    let frame_bytes = build_interleaved_fec_bytes(text)?;
    let num_symbols = frame_bytes.len() / 4;
    let total_samples = PREAMBLE_TOTAL_SAMPLES + num_symbols * SONIC_SYMBOL_SAMPLES;
    let mut pcm = Vec::with_capacity(total_samples);
    for &s in &tables.tx_up_chirp { pcm.push(clamp_to_i16(s * TX_CHIRP_PEAK_AMP)); }
    pcm.resize(pcm.len() + CHIRP_GUARD_SAMPLES, 0i16);
    for &s in &tables.tx_down_chirp { pcm.push(clamp_to_i16(s * TX_CHIRP_PEAK_AMP)); }
    pcm.resize(pcm.len() + CHIRP_GUARD_SAMPLES, 0i16);
    let omega_unit = 2.0 * PI / (SONIC_SYMBOL_SAMPLES as f64);
    for sym_bytes in frame_bytes.chunks_exact(4) {
        let nibbles: [u8; NUM_SUBBANDS] = [
            (sym_bytes[0] >> 4) & 0x0F, sym_bytes[0] & 0x0F, (sym_bytes[1] >> 4) & 0x0F, sym_bytes[1] & 0x0F, (sym_bytes[2] >> 4) & 0x0F, sym_bytes[2] & 0x0F,
            (sym_bytes[3] >> 4) & 0x0F, sym_bytes[3] & 0x0F,
        ];
        let mut phasor_re = [0.0f64; NUM_SUBBANDS];
        let mut phasor_im = [0.0f64; NUM_SUBBANDS];
        let mut step_cos = [0.0f64; NUM_SUBBANDS];
        let mut step_sin = [0.0f64; NUM_SUBBANDS];
        for sb in 0..NUM_SUBBANDS {
            let omega = (sonic_tone_bin(sb, nibbles[sb]) as f64) * omega_unit;
            let phase0 = SUBBAND_PHASE_OFFSETS[sb];
            phasor_re[sb] = phase0.cos();
            phasor_im[sb] = phase0.sin();
            step_cos[sb] = omega.cos();
            step_sin[sb] = omega.sin();
        }
        for &env in &tables.tx_symbol_env {
            let mut sum = 0.0f64;
            for sb in 0..NUM_SUBBANDS {
                sum += phasor_im[sb];
                let next_re = phasor_re[sb] * step_cos[sb] - phasor_im[sb] * step_sin[sb];
                let next_im = phasor_re[sb] * step_sin[sb] + phasor_im[sb] * step_cos[sb];
                phasor_re[sb] = next_re;
                phasor_im[sb] = next_im;
            }
            pcm.push(clamp_to_i16(sum * TX_SUBBAND_TONE_AMP * env));
        }
    }
    Ok(pcm)
}
/// Encodes `text` as little-endian 16-bit mono PCM bytes at `48,000 Hz` (`AudioTrack` `PCM_16BIT`).
pub fn encode_sonic_pcm_le_bytes(text: &str) -> Result<Vec<u8>, UiError> {
    let samples = encode_sonic_pcm_i16(text)?;
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for s in samples { bytes.extend_from_slice(&s.to_le_bytes()); }
    Ok(bytes)
}
/// Encodes `text` as a complete 44-byte RIFF `WAVE` mono 16-bit `48,000 Hz` audio file.
pub fn encode_sonic_wav_bytes(text: &str) -> Result<Vec<u8>, UiError> {
    let pcm_le = encode_sonic_pcm_le_bytes(text)?;
    let data_len = u32::try_from(pcm_le.len()).map_err(|_| UiError::LiveMesh("WAV PCM payload exceeds 4 GiB".into()))?;
    let riff_chunk_size = 36u32.checked_add(data_len).ok_or_else(|| UiError::LiveMesh("WAV RIFF chunk size overflow".into()))?;
    let byte_rate = SONIC_SAMPLE_RATE_HZ * 2;
    let mut wav = Vec::with_capacity(44 + pcm_le.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_chunk_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&SONIC_SAMPLE_RATE_HZ.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&pcm_le);
    Ok(wav)
}
fn resample_to_48k_f64(samples: &[i16], sample_rate_hz: u32) -> Result<Vec<f64>, UiError> {
    if !(16_000..=384_000).contains(&sample_rate_hz) {
        return Err(UiError::LiveMesh(format!("unsupported audio sample_rate_hz={sample_rate_hz} (expected 16000..=384000)")));
    }
    if samples.is_empty() { return Ok(Vec::new()); }
    if sample_rate_hz == SONIC_SAMPLE_RATE_HZ { return Ok(samples.iter().map(|&s| f64::from(s)).collect()); }
    let out_len = ((samples.len() as u128 * u128::from(SONIC_SAMPLE_RATE_HZ)) / u128::from(sample_rate_hz)) as usize;
    let ratio = f64::from(sample_rate_hz) / f64::from(SONIC_SAMPLE_RATE_HZ);
    let mut out = Vec::with_capacity(out_len);
    let last_idx = samples.len() - 1;
    for i in 0..out_len {
        let src_pos = (i as f64) * ratio;
        let idx = (src_pos as usize).min(last_idx);
        let frac = src_pos - (idx as f64);
        let s0 = f64::from(samples[idx]);
        let s1 = if idx < last_idx { f64::from(samples[idx + 1]) } else { s0 };
        out.push(s0 + frac * (s1 - s0));
    }
    Ok(out)
}
/// Applies the zero-delay (`group_delay == 0`) `513`-tap Blackman band-pass FIR (`1,620..8,800 Hz`)
fn apply_bandpass_fir(x: &[f64], tables: &SonicDspTables) -> Vec<f64> {
    let n = x.len();
    let step = FIR_FFT_LEN - FIR_TAPS + 1;
    let mut y = vec![0.0f64; n];
    let mut re = vec![0.0f64; FIR_FFT_LEN];
    let mut im = vec![0.0f64; FIR_FFT_LEN];
    let mut out_start = 0usize;
    while out_start < n {
        let in_start = (out_start as isize) - (FIR_HALF as isize);
        for k in 0..FIR_FFT_LEN { let src = in_start + (k as isize); re[k] = if src >= 0 && (src as usize) < n { x[src as usize] } else { 0.0 }; im[k] = 0.0; }
        fft_in_place(&mut re, &mut im, false);
        for k in 0..FIR_FFT_LEN {
            let ar = re[k];
            let ai = im[k];
            let br = tables.fir_fft_re[k];
            let bi = tables.fir_fft_im[k];
            re[k] = ar * br - ai * bi;
            im[k] = ar * bi + ai * br;
        }
        fft_in_place(&mut re, &mut im, true);
        let copy_len = step.min(n - out_start);
        y[out_start..out_start + copy_len].copy_from_slice(&re[(FIR_TAPS - 1)..(FIR_TAPS - 1 + copy_len)]);
        out_start += copy_len;
    }
    y
}
/// Computes `corr[t] = Σ_{k=0}^{4095} x[t + k] * chirp_norm[k]` for `t in 0..=(x.len() - 4096)`
fn correlate_chirp_fft(x: &[f64], rev_fft_re: &[f64], rev_fft_im: &[f64]) -> Vec<f64> {
    if x.len() < CHIRP_SAMPLES { return Vec::new(); }
    let out_len = x.len() - CHIRP_SAMPLES + 1;
    let step = CORR_FFT_LEN - CHIRP_SAMPLES + 1;
    let mut corr = vec![0.0f64; out_len];
    let mut re = vec![0.0f64; CORR_FFT_LEN];
    let mut im = vec![0.0f64; CORR_FFT_LEN];
    let mut base = 0usize;
    while base < out_len {
        let chunk_len = CORR_FFT_LEN.min(x.len() - base);
        re[..chunk_len].copy_from_slice(&x[base..base + chunk_len]);
        re[chunk_len..].fill(0.0);
        im.fill(0.0);
        fft_in_place(&mut re, &mut im, false);
        for k in 0..CORR_FFT_LEN {
            let ar = re[k];
            let ai = im[k];
            let br = rev_fft_re[k];
            let bi = rev_fft_im[k];
            re[k] = ar * br - ai * bi;
            im[k] = ar * bi + ai * br;
        }
        fft_in_place(&mut re, &mut im, true);
        let valid = step.min(out_len - base);
        corr[base..base + valid].copy_from_slice(&re[(CHIRP_SAMPLES - 1)..(CHIRP_SAMPLES - 1 + valid)]);
        base += valid;
    }
    corr
}
/// Finds up to `MAX_PREAMBLE_CANDIDATES` non-overlapping Dual-Chirp matched-filter peaks
fn detect_preamble_candidates(x_bp: &[f64], tables: &SonicDspTables) -> Vec<(usize, f64)> {
    let min_frame_samples = PREAMBLE_TOTAL_SAMPLES + MIN_DATA_SYMBOLS * SONIC_SYMBOL_SAMPLES;
    if x_bp.len() < min_frame_samples { return Vec::new(); }
    let max_t = x_bp.len() - min_frame_samples;
    let mut prefix_sq = Vec::with_capacity(x_bp.len() + 1);
    prefix_sq.push(0.0f64);
    let mut acc = 0.0f64;
    for &v in x_bp { acc += v * v; prefix_sq.push(acc); }
    let corr_up = correlate_chirp_fft(x_bp, &tables.up_rev_fft_re, &tables.up_rev_fft_im);
    let corr_down = correlate_chirp_fft(x_bp, &tables.down_rev_fft_re, &tables.down_rev_fft_im);
    let mut scores = vec![0.0f64; max_t + 1];
    for (t, score_slot) in scores.iter_mut().enumerate() {
        let e_up = (prefix_sq[t + CHIRP_SAMPLES] - prefix_sq[t]).max(0.0).sqrt();
        let td = t + DOWN_CHIRP_OFFSET;
        let e_down = (prefix_sq[td + CHIRP_SAMPLES] - prefix_sq[td]).max(0.0).sqrt();
        let r_up = corr_up[t] / e_up.max(25.0);
        let r_down = corr_down[td] / e_down.max(25.0);
        if r_up > 0.10 && r_down > 0.10 { *score_slot = 0.5 * (r_up + r_down); }
    }
    let mut selected: Vec<(usize, f64)> = Vec::new();
    for _ in 0..MAX_PREAMBLE_CANDIDATES {
        let mut best_t = 0usize;
        let mut best_val = PREAMBLE_CORR_THRESHOLD;
        for (t, &val) in scores.iter().enumerate() {
            if val > best_val && selected.iter().all(|&(prev_t, _)| t.abs_diff(prev_t) >= CHIRP_SAMPLES)
            { best_val = val; best_t = t; }
        }
        if best_val <= PREAMBLE_CORR_THRESHOLD { break; }
        selected.push((best_t, best_val));
    }
    selected
}
struct DemodulatedSymbols { bytes: Vec<u8>, sym_tone_power: Vec<f64>, sym_guard_power: Vec<f64>, }
fn demodulate_mfsk_symbols(x_bp: &[f64], data_start: usize, tables: &SonicDspTables,) -> DemodulatedSymbols {
    let avail_syms = ((x_bp.len().saturating_sub(data_start)) / SONIC_SYMBOL_SAMPLES).min(MAX_DATA_SYMBOLS);
    let mut bytes = Vec::with_capacity(avail_syms * 4);
    let mut sym_tone_power = Vec::with_capacity(avail_syms);
    let mut sym_guard_power = Vec::with_capacity(avail_syms);
    let mut re = vec![0.0f64; SONIC_SYMBOL_SAMPLES];
    let mut im = vec![0.0f64; SONIC_SYMBOL_SAMPLES];
    for s in 0..avail_syms {
        let base = data_start + s * SONIC_SYMBOL_SAMPLES;
        for n in 0..SONIC_SYMBOL_SAMPLES { re[n] = x_bp[base + n] * tables.rx_hann_2048[n]; im[n] = 0.0; }
        fft_in_place(&mut re, &mut im, false);
        let mut nibbles = [0u8; NUM_SUBBANDS];
        let mut tone_pow_sum = 0.0f64;
        for (sb, nib_out) in nibbles.iter_mut().enumerate() {
            let mut best_nib = 0u8;
            let mut best_pow = -1.0f64;
            for nib in 0..(NIBBLES_PER_SUBBAND as u8) {
                let bin = sonic_tone_bin(sb, nib);
                let p = re[bin] * re[bin] + im[bin] * im[bin];
                if p > best_pow { best_pow = p; best_nib = nib; }
            }
            *nib_out = best_nib;
            tone_pow_sum += best_pow.max(0.0);
        }
        sym_tone_power.push(tone_pow_sum / (NUM_SUBBANDS as f64));
        let mut guard_pow_sum = 0.0f64;
        for sb in 0..(NUM_SUBBANDS - 1) {
            let g0 = BASE_BIN + sb * SUBBAND_STRIDE_BINS + NIBBLES_PER_SUBBAND * BIN_STEP;
            let g1 = g0 + 1;
            debug_assert!(demodulate_sonic_tone_bin_kernel(g0).is_none() && demodulate_sonic_tone_bin_kernel(g1).is_none());
            guard_pow_sum += re[g0] * re[g0] + im[g0] * im[g0];
            guard_pow_sum += re[g1] * re[g1] + im[g1] * im[g1];
        }
        sym_guard_power.push(guard_pow_sum / 14.0);
        bytes.push((nibbles[0] << 4) | nibbles[1]);
        bytes.push((nibbles[2] << 4) | nibbles[3]);
        bytes.push((nibbles[4] << 4) | nibbles[5]);
        bytes.push((nibbles[6] << 4) | nibbles[7]);
    }
    DemodulatedSymbols { bytes, sym_tone_power, sym_guard_power, }
}
fn try_decode_demodulated(demod: &DemodulatedSymbols) -> Option<SonicDecodeOutcome> {
    let avail_bytes = demod.bytes.len();
    if avail_bytes < MIN_DATA_SYMBOLS * 4 { return None; }
    let req_bytes_for_k = |k: usize| -> usize { (2 * (k + RS_NSYM) + 3) & !3 };
    let mut probe_ks: Vec<usize> = Vec::with_capacity(MAX_BLOCK_DATA_LEN - MIN_BLOCK_DATA_LEN + 1);
    if demod.bytes[0..2] == PACKET_MAGIC && (demod.bytes[2] == MODE_RAW_UTF8 || demod.bytes[2] == MODE_PAIR_V1_B64) {
        let hdr_len = u16::from_be_bytes([demod.bytes[3], demod.bytes[4]]) as usize;
        if (1..=SONIC_WIRE_MAX_PAYLOAD_BYTES).contains(&hdr_len) {
            let k_fast = (PACKET_HEADER_BYTES + hdr_len).div_ceil(2);
            if req_bytes_for_k(k_fast) <= avail_bytes { probe_ks.push(k_fast); }
        }
    }
    let mut last_active_sym = demod.sym_tone_power.len();
    for s in (MIN_DATA_SYMBOLS..demod.sym_tone_power.len()).rev() {
        let sig = demod.sym_tone_power[s];
        let noise = demod.sym_guard_power[s].max(1.0);
        if sig > noise * 3.0 { last_active_sym = s + 1; break; }
    }
    let k_est = ((last_active_sym * 4) / 2).saturating_sub(RS_NSYM).clamp(MIN_BLOCK_DATA_LEN, MAX_BLOCK_DATA_LEN);
    let mut remaining: Vec<usize> = (MIN_BLOCK_DATA_LEN..=MAX_BLOCK_DATA_LEN)
        .filter(|&k| req_bytes_for_k(k) <= avail_bytes && !probe_ks.contains(&k)).collect();
    remaining.sort_by_key(|&k| k.abs_diff(k_est));
    probe_ks.extend(remaining);
    for k in probe_ks {
        let n_blk = k + RS_NSYM;
        let mut cw0 = Vec::with_capacity(n_blk);
        let mut cw1 = Vec::with_capacity(n_blk);
        for i in 0..n_blk { cw0.push(demod.bytes[interleaved_byte_index(2, 0, i)]); cw1.push(demod.bytes[interleaved_byte_index(2, 1, i)]); }
        let Ok(err0) = rs_decode_in_place(&mut cw0, RS_NSYM) else { continue; };
        let Ok(err1) = rs_decode_in_place(&mut cw1, RS_NSYM) else { continue; };
        if err0 > rs_max_correctable_errors(RS_NSYM) || err1 > rs_max_correctable_errors(RS_NSYM) { continue; }
        let mut wire = Vec::with_capacity(2 * k);
        for i in 0..k { wire.push(cw0[i]); wire.push(cw1[i]); }
        if wire[0..2] != PACKET_MAGIC { continue; }
        let mode = wire[2];
        if mode != MODE_RAW_UTF8 && mode != MODE_PAIR_V1_B64 { continue; }
        let payload_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        if !(1..=SONIC_WIRE_MAX_PAYLOAD_BYTES).contains(&payload_len) { continue; }
        if (PACKET_HEADER_BYTES + payload_len).div_ceil(2) != k { continue; }
        let expected_tag = &wire[5..9];
        let payload = &wire[PACKET_HEADER_BYTES..PACKET_HEADER_BYTES + payload_len];
        let text = if mode == MODE_PAIR_V1_B64 {
            format!("{PAIR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(payload))
        } else {
            let Ok(s) = std::str::from_utf8(payload) else { continue; };
            s.to_owned()
        };
        if text.is_empty() || text.len() > PAIR_URI_MAX_ASCII_BYTES { continue; }
        let actual_hash = blake3::hash(text.as_bytes());
        if &actual_hash.as_bytes()[..4] != expected_tag { continue; }
        let active_syms = req_bytes_for_k(k) / 4;
        let mean_sig = demod.sym_tone_power[..active_syms].iter().sum::<f64>() / (active_syms as f64);
        let mean_noise = (demod.sym_guard_power[..active_syms].iter().sum::<f64>() / (active_syms as f64)).max(1e-9);
        let peak_snr_db = (10.0 * (mean_sig / mean_noise).log10()).clamp(0.0, 96.0) as f32;
        return Some(SonicDecodeOutcome { text, corrected_byte_errors: err0 + err1, peak_snr_db, });
    }
    None
}
/// Searches a rolling microphone PCM buffer (`i16`, mono, `sample_rate_hz`) for a Dual-Chirp
pub fn decode_sonic_pcm_i16(samples: &[i16], sample_rate_hz: u32,) -> Result<Option<SonicDecodeOutcome>, UiError> {
    let x_48k = resample_to_48k_f64(samples, sample_rate_hz)?;
    let min_frame_samples = PREAMBLE_TOTAL_SAMPLES + MIN_DATA_SYMBOLS * SONIC_SYMBOL_SAMPLES;
    if x_48k.len() < min_frame_samples { return Ok(None); }
    let tables = dsp_tables();
    let x_bp = apply_bandpass_fir(&x_48k, tables);
    let candidates = detect_preamble_candidates(&x_bp, tables);
    for (t_peak, _score) in candidates {
        let data_start = t_peak + PREAMBLE_TOTAL_SAMPLES;
        let demod = demodulate_mfsk_symbols(&x_bp, data_start, tables);
        if let Some(outcome) = try_decode_demodulated(&demod) { return Ok(Some(outcome)); }
    }
    Ok(None)
}
/// Decodes little-endian 16-bit mono PCM bytes (`PCM_16BIT`) at `sample_rate_hz`.
pub fn decode_sonic_pcm_le_bytes(pcm_le: &[u8], sample_rate_hz: u32,) -> Result<Option<SonicDecodeOutcome>, UiError> {
    if pcm_le.len() % 2 != 0 { return Err(UiError::LiveMesh(format!("PCM16LE byte buffer length {} must be a multiple of 2", pcm_le.len()))); }
    let mut samples = Vec::with_capacity(pcm_le.len() / 2);
    for pair in pcm_le.chunks_exact(2) { samples.push(i16::from_le_bytes([pair[0], pair[1]])); }
    decode_sonic_pcm_i16(&samples, sample_rate_hz)
}
#[cfg(test)] mod tests {
    use super::*;
    use crate::transport::LivePairTicket;
    fn sample_205_char_pair_uri() -> String {
        let ticket = LivePairTicket {
            udp_addr: "127.0.0.1:51820".to_string(), peer_id: vec![0x42; 32], handle: "@moss-lab.myc".to_string(), display_name: String::new(), ek_blake3_pin: vec![0xA7; 32],
            invite_psk: vec![0xD9; 32], candidates: Vec::new(), bridges: Vec::new(),
        };
        let uri = ticket.encode_uri().expect("encode LivePairTicket URI");
        assert_eq!(uri.len(), 205, "expected authentic 205-char myc://pair/v1/ URI");
        uri
    }
    #[test] fn clean_roundtrip_205_char_uri_with_arbitrary_silence_and_wav_framing() {
        let uri = sample_205_char_pair_uri();
        let tx = encode_sonic_pcm_i16(&uri).expect("encode sonic PCM");
        let mut mic_buf = vec![0i16; 7_319];
        mic_buf.extend_from_slice(&tx);
        mic_buf.extend(std::iter::repeat_n(0i16, 11_403));
        let outcome = decode_sonic_pcm_i16(&mic_buf, SONIC_SAMPLE_RATE_HZ).expect("decode must not error").expect("must detect and decode pairing URI");
        assert_eq!(outcome.text, uri);
        assert_eq!(outcome.corrected_byte_errors, 0);
        assert!(outcome.peak_snr_db > 35.0, "clean SNR={}", outcome.peak_snr_db);
        let wav = encode_sonic_wav_bytes(&uri).expect("encode WAV");
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");
        let outcome_le = decode_sonic_pcm_le_bytes(&wav[44..], SONIC_SAMPLE_RATE_HZ).expect("decode PCM LE").expect("must decode WAV payload");
        assert_eq!(outcome_le.text, uri);
        assert_eq!(outcome_le.corrected_byte_errors, 0);
    }
    #[test] fn roundtrip_400_and_440_char_pair_uris_and_reject_oversized_wire() {
        let raw_289: Vec<u8> = (0..289usize).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let uri_400 = format!("{PAIR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&raw_289));
        assert_eq!(uri_400.len(), 400);
        let tx = encode_sonic_pcm_i16(&uri_400).expect("encode 400-byte pair URI");
        let outcome = decode_sonic_pcm_i16(&tx, SONIC_SAMPLE_RATE_HZ)
            .expect("decode 400-byte pair URI")
            .expect("must recover 400-byte pair URI");
        assert_eq!(outcome.text, uri_400);
        assert_eq!(outcome.corrected_byte_errors, 0);

        let raw_319: Vec<u8> = (0..319usize).map(|i| ((i * 41 + 7) & 0xFF) as u8).collect();
        let uri_440 = format!("{PAIR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&raw_319));
        assert_eq!(uri_440.len(), PAIR_URI_MAX_ASCII_BYTES);
        let tx_440 = encode_sonic_pcm_i16(&uri_440).expect("encode 440-byte max pair URI");
        let outcome_440 = decode_sonic_pcm_i16(&tx_440, SONIC_SAMPLE_RATE_HZ)
            .expect("decode 440-byte pair URI")
            .expect("must recover 440-byte pair URI");
        assert_eq!(outcome_440.text, uri_440);
        assert_eq!(outcome_440.corrected_byte_errors, 0);

        let oversized_raw = "x".repeat(SONIC_WIRE_MAX_PAYLOAD_BYTES + 1);
        assert!(encode_sonic_pcm_i16(&oversized_raw).is_err());
        let oversized_uri = format!("{PAIR_URI_PREFIX}{}", "A".repeat(PAIR_URI_MAX_ASCII_BYTES));
        assert!(encode_sonic_pcm_i16(&oversized_uri).is_err());
    }
}
