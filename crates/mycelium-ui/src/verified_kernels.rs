// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(verus_keep_ghost), forbid(unsafe_code))]
#![cfg_attr(
    not(verus_keep_ghost),
    allow(
        clippy::manual_clamp,
        clippy::manual_abs_diff,
        clippy::if_same_then_else,
        clippy::too_many_arguments
    )
)]
#![allow(unexpected_cfgs)]
//! Single-AST Verus-Verified Core Production Execution Kernels (`verified_kernels`):
//! Symbiosis Aura, Tauri CSP/Capability Isolation, Sonic 16-MFSK, Reed-Solomon & QR,
//! APK 5-Lock Release & Migration, Media WebP Rate-Distortion Pareto, Attachment Admission,
//! Emoji Variant Bijection, and Langmuir-Gibbs Osmotic Cache Boundedness.
//!
//! Under `cfg(not(verus_keep_ghost))`, re-exports `verified_transport_kernels`,
//! `verified_fabric_kernels`, and `verified_social_kernels` so all existing
//! `crate::verified_kernels::*` call sites resolve seamlessly without cycles.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::verus as verus_ghost_block;

#[cfg(not(verus_keep_ghost))]
#[allow(unused_macros)]
macro_rules! verus_ghost_block {
    ($($tt:tt)*) => {};
}

macro_rules! dual_structs {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis struct $name:ident {
                $( $fvis:vis $fname:ident : $fty:ty ),* $(,)?
            }
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $(
                #[derive(Copy, Clone, PartialEq, Eq)]
                $vis struct $name {
                    $( $fvis $fname : $fty ),*
                }
            )*
        }
        $(
            #[cfg(not(verus_keep_ghost))]
            #[derive(Copy, Clone, PartialEq, Eq, Debug)]
            $(#[$meta])*
            $vis struct $name {
                $( $fvis $fname : $fty ),*
            }
        )*
    };
}

macro_rules! dual_consts {
    ($($(#[$meta:meta])* $vis:vis const $name:ident : $ty:ty = $val:expr ;)*) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! { $($(#[$meta])* $vis const $name : $ty = $val ;)* }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const $name : $ty = $val ;)*
    };
}

macro_rules! dual_verified_const {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis const fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $( $req:expr ),* $(,)? ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $($(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty ) requires $( $req, )* true, ensures $($ens)+ $body)*
        }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis const fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body)*
    };
}

macro_rules! dual_verified {
    (
        $(
            $(#[$meta:meta])*
            $vis:vis fn $name:ident ( $( $arg:ident : $arg_ty:ty ),* $(,)? ) -> ( $ret_name:ident : $ret_ty:ty )
                requires [ $( $req:expr ),* $(,)? ]
                ensures [ $($ens:tt)+ ]
            $body:block
        )*
    ) => {
        #[cfg(verus_keep_ghost)] verus_ghost_block! {
            $($(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> ( $ret_name : $ret_ty ) requires $( $req, )* true, ensures $($ens)+ $body)*
        }
        $(#[cfg(not(verus_keep_ghost))] $(#[$meta])* $vis fn $name ( $( $arg : $arg_ty ),* ) -> $ret_ty $body)*
    };
}

dual_structs! {
    pub struct OsmoticSlotObject {
        pub object_id: u64,
        pub has_recovery_counterpart: bool,
        pub trust_q16: u64,
        pub age_epochs: u64,
    }
    pub struct PreDecompressionWireDecision {
        pub frame_authorized: bool,
        pub myz9_decompressor_invoked: bool,
        pub decompressed_bytes_allocated: u64,
    }
}

dual_consts! {
    /// Required `2-of-3` offline `Suite 0x01` release council threshold.
    pub const MIN_SUITE01_RELEASE_SIGS_KERNEL: usize = 2;
    /// Minimum `Q0.32` EigenTrust score for an APK Checksum Witness (`0.1800`).
    pub const TAU_APK_WITNESS_Q32: u32 = 0x2E14_7AE1;
    /// Minimum `Q0.32` EigenTrust score for an APK Apex Seeder (`0.2500`).
    pub const TAU_APEX_SEEDER_Q32: u32 = 0x4000_0000;
    /// Minimum `Q16.16` MBML bilateral reciprocity ratio (`1.00x`) required for an Apex Seeder.
    pub const MBML_RECIPROCAL_ONE_Q16: u32 = 65_536;
    /// Maximum APK artifact size (`96 MiB`).
    pub const MAX_APK_SIZE_BYTES_KERNEL: u64 = 96 * 1024 * 1024;
    /// Q16.16 unit (`1.0` reciprocity ratio) required for Solid Crystalline Ring.
    pub const MBML_GOOD_Q16: u32 = 65_536;
    /// Q16.16 ceiling (`0.30 * 65536 = 19660.8 -> 19661`) below which peer is quarantined as defector.
    pub const MBML_DEFECTOR_Q16: u32 = 19_661;
    /// Hard cap on distinct candidate APK versions tracked concurrently (`4`).
    pub const MAX_APK_WITNESS_VERSIONS: usize = 4;
    /// Hard cap on stored witness attestations per candidate APK version (`64`).
    pub const MAX_APK_WITNESSES_PER_VERSION: usize = 64;
    /// Maximum Media WebP dimension (`2560 px`, strictly `< 3000` mobile screen Nyquist ceiling).
    pub const MAX_MEDIA_WEBP_DIM: u32 = 2560;
    /// Minimum Media WebP lossy quality (`56`) on the Lagrangian rate-distortion Pareto curve.
    const MIN_MEDIA_WEBP_QUALITY: u8 = 56;
    /// Maximum Media WebP lossy quality (`88`) on the Lagrangian rate-distortion Pareto curve.
    const MAX_MEDIA_WEBP_QUALITY: u8 = 88;
    /// Maximum inline media attachment payload size (`12 MiB`).
    pub const MAX_ATTACHMENT_SYNC_BYTES_KERNEL: usize = 12 * 1024 * 1024;
    /// Maximum raw on-device attachment input size (`64 MiB`).
    pub const MAX_RAW_UPLOAD_INPUT_BYTES: usize = 64 * 1024 * 1024;
    /// Attachment media kind codes (`0 = none`, `1 = image`, `2 = video`, `3 = file`).
    pub const MEDIA_KIND_NONE: u8 = 0;
    pub const MEDIA_KIND_IMAGE: u8 = 1;
    pub const MEDIA_KIND_VIDEO: u8 = 2;
    pub const MEDIA_KIND_FILE: u8 = 3;
    /// Maximum ASCII length of a `myc://pair/v1/...` URI (`440 B`).
    pub const PAIR_URI_MAX_ASCII_BYTES: usize = 440;
    /// Maximum raw wire payload bytes in an interleaved Sonic Reed-Solomon frame (`372 B`, `ceil((9+372)/2) + 64 == 255`).
    pub const SONIC_WIRE_MAX_PAYLOAD_BYTES: usize = 372;
    /// Maximum `GF(2^8)` Reed-Solomon codeword length (`2^8 - 1 = 255`).
    pub const GF256_MAX_CODEWORD_LEN: usize = 255;
    /// Sonic 16-MFSK physical parameters (`8` subbands, `16` tones/band, `base=80`, `step=2`, `stride=36`).
    pub const SONIC_NUM_SUBBANDS: usize = 8;
    pub const SONIC_TONES_PER_BAND: usize = 16;
    pub const SONIC_BASE_BIN: usize = 80;
    pub const SONIC_BIN_STEP: usize = 2;
    pub const SONIC_SUBBAND_STRIDE_BINS: usize = 36;
    /// Maximum raw byte payload supported at QR Version 20 (`L = 858`, `M = 666`).
    pub const QR_MAX_BYTE_CAPACITY_V20_L_KERNEL: usize = 858;
    pub const QR_MAX_BYTE_CAPACITY_V20_M_KERNEL: usize = 666;
    /// Maximum pre-decompression and uncompressed `MYZ9` wire frame ceiling (`2 MiB`) for control/sync frames.
    pub const MAX_PRE_DECOMP_WIRE_FRAME_BYTES: u64 = 2 * 1024 * 1024;
    pub const MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES: u64 = 2 * 1024 * 1024;
    /// Langmuir-Gibbs osmotic storage potential parameters.
    const GIBBS_COUNTERPART_ANCHOR_WELL: i64 = 1_000_000_000;
    const GIBBS_ALPHA_TRUST: i64 = 1_000;
    const GIBBS_LAMBDA_AGE: i64 = 10;
    pub const GIBBS_Q16_ONE: u64 = 65_536;
    pub const GIBBS_SPAM_MAX_TRUST_Q16: u64 = 5_242;
    pub const GIBBS_FRIEND_MIN_TRUST_Q16: u64 = 13_107;
    /// Emoji Sex preferences and `(Sex x SkinTone)` combination count (`3 * 6 = 18`).
    pub const EMOJI_SEX_NEITHER: u8 = 0;
    pub const EMOJI_SEX_FEMALE: u8 = 1;
    pub const EMOJI_SEX_MALE: u8 = 2;
    pub const EMOJI_SKIN_TONE_COUNT: u8 = 6;
    pub const EMOJI_VARIANT_COMBINATIONS: usize = 18;
}

dual_verified_const! {
    /// Production Elephant-before-Rider Perceptual Symbiosis Aura classifier (`const fn` kernel).
    #[inline] #[must_use]
    pub const fn classify_symbiosis_aura_kernel(
        attestation_tier: u8,
        standing_code: u8,
        mbml_ratio_q16: u32,
        capchain_valid: bool,
        hop_depth: u8,
        _untrusted_payload_hash: u64,
        _untrusted_viewmodel_hash: u64,
        _untrusted_claimed_tag: u8,
    ) -> (out: (u8, bool))
        requires []
        ensures [
            out.0 <= 3u8,
            (!capchain_valid || standing_code >= 2u8 || mbml_ratio_q16 < MBML_DEFECTOR_Q16)
                <==> (out.0 == 3u8 && !out.1),
            (capchain_valid && standing_code < 2u8 && mbml_ratio_q16 >= MBML_DEFECTOR_Q16 && attestation_tier >= 2u8)
                <==> (out.0 == 2u8 && !out.1),
            (capchain_valid && standing_code == 0u8 && mbml_ratio_q16 >= MBML_GOOD_Q16 && attestation_tier < 2u8)
                <==> (out.0 == 0u8 && out.1 == (hop_depth >= 2u8)),
            (capchain_valid && standing_code < 2u8 && mbml_ratio_q16 >= MBML_DEFECTOR_Q16 && attestation_tier < 2u8
                && !(standing_code == 0u8 && mbml_ratio_q16 >= MBML_GOOD_Q16))
                <==> (out.0 == 1u8 && out.1 == (hop_depth >= 2u8)),
        ]
    {
        if !capchain_valid || standing_code >= 2u8 || mbml_ratio_q16 < MBML_DEFECTOR_Q16 {
            (3u8, false)
        } else if attestation_tier >= 2u8 {
            (2u8, false)
        } else if standing_code == 0u8 && mbml_ratio_q16 >= MBML_GOOD_Q16 {
            (0u8, hop_depth >= 2u8)
        } else {
            (1u8, hop_depth >= 2u8)
        }
    }

    /// Valid systematic `GF(2^8)` Reed-Solomon parameter gate (`nsym >= 2`, `data_len >= 1`, `data_len + nsym <= 255`).
    #[inline] #[must_use]
    pub const fn valid_rs_params_kernel(data_len: usize, nsym: usize) -> (ok: bool)
        requires []
        ensures [
            ok == (nsym >= 2usize && nsym < GF256_MAX_CODEWORD_LEN && data_len >= 1usize && data_len <= GF256_MAX_CODEWORD_LEN - nsym),
            !ok || (data_len + nsym <= GF256_MAX_CODEWORD_LEN && (nsym / 2usize) * 2usize <= nsym),
        ]
    {
        nsym >= 2usize && nsym < GF256_MAX_CODEWORD_LEN && data_len >= 1usize && data_len <= GF256_MAX_CODEWORD_LEN - nsym
    }

    /// ISO/IEC 18004 QR matrix grid side length `4 * version + 17` for versions `1..=20` (`21..=97`).
    #[inline] #[must_use]
    pub const fn qr_matrix_size_for_version(version: u8) -> (size: usize)
        requires [1u8 <= version && version <= 20u8]
        ensures [size == 4usize * (version as usize) + 17usize, 21usize <= size && size <= 97usize]
    {
        4usize * (version as usize) + 17usize
    }

    /// ISO/IEC 18004 QR Version 20 byte-mode capacity gate (`<= 858` for EC-L, `<= 666` for EC-M).
    #[inline] #[must_use]
    pub const fn qr_payload_within_capacity(len: usize, is_ec_m: bool) -> (ok: bool)
        requires []
        ensures [
            ok == (if is_ec_m { len <= QR_MAX_BYTE_CAPACITY_V20_M_KERNEL } else { len <= QR_MAX_BYTE_CAPACITY_V20_L_KERNEL }),
        ]
    {
        if is_ec_m { len <= QR_MAX_BYTE_CAPACITY_V20_M_KERNEL } else { len <= QR_MAX_BYTE_CAPACITY_V20_L_KERNEL }
    }
}

dual_verified! {
    /// Production 8-subband 16-MFSK tone FFT bin synthesis kernel (`2048`-point FFT at `48 kHz`).
    #[inline] #[must_use]
    pub fn sonic_tone_bin_kernel(subband: usize, nibble: u8) -> (bin: usize)
        requires [subband < SONIC_NUM_SUBBANDS, nibble < SONIC_TONES_PER_BAND as u8]
        ensures [80 <= bin && bin < 368, bin < 1024, bin == SONIC_BASE_BIN + subband * SONIC_SUBBAND_STRIDE_BINS + (nibble as usize) * SONIC_BIN_STEP]
    {
        SONIC_BASE_BIN + subband * SONIC_SUBBAND_STRIDE_BINS + (nibble as usize) * SONIC_BIN_STEP
    }

    /// Production inverse MFSK FFT bin classifier.
    #[inline] #[must_use]
    #[allow(clippy::manual_range_contains)]
    pub fn demodulate_sonic_tone_bin_kernel(bin: usize) -> (out: Option<(usize, u8)>)
        requires []
        ensures [
            match out {
                Some((sb, nib)) => sb < 8 && nib < 16 && bin == 80 + sb * 36 + (nib as usize) * 2,
                None => !(80 <= bin && bin < 368 && (bin - 80) % 36 < 32 && ((bin - 80) % 36) % 2 == 0),
            },
        ]
    {
        if bin < 80 || bin >= 368 {
            None
        } else {
            let rel = bin - 80;
            let subband = rel / 36;
            let offset = rel % 36;
            if offset < 32 && (offset % 2) == 0 {
                let nibble = (offset / 2) as u8;
                Some((subband, nibble))
            } else {
                None
            }
        }
    }

    /// Maximum correctable byte errors `t = floor(nsym / 2)` for a `GF(2^8)` Reed-Solomon block.
    #[inline] #[must_use]
    pub fn rs_max_correctable_errors(nsym: usize) -> (max_err: usize)
        requires []
        ensures [max_err == nsym / 2, max_err <= nsym]
    {
        nsym / 2
    }

    /// Interleaved codeword byte offset for block `block_idx` (`0..depth`) at symbol index `pos`.
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    pub fn interleaved_byte_index(depth: usize, block_idx: usize, pos: usize) -> (idx: usize)
        requires [depth > 0, depth <= 16, block_idx < depth, pos < 1_024]
        ensures [idx == pos * depth + block_idx, idx < 16_384, idx / depth == pos, idx % depth == block_idx]
    {
        pos * depth + block_idx
    }

    /// Returns `true` iff two 32-byte identifiers differ.
    #[inline] #[must_use]
    pub fn u8_array32_disjoint(a: &[u8; 32], b: &[u8; 32]) -> (disjoint: bool)
        requires []
        ensures [
            disjoint == (
                a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != b[3] || a[4] != b[4] || a[5] != b[5] || a[6] != b[6] || a[7] != b[7]
                || a[8] != b[8] || a[9] != b[9] || a[10] != b[10] || a[11] != b[11] || a[12] != b[12] || a[13] != b[13] || a[14] != b[14] || a[15] != b[15]
                || a[16] != b[16] || a[17] != b[17] || a[18] != b[18] || a[19] != b[19] || a[20] != b[20] || a[21] != b[21] || a[22] != b[22] || a[23] != b[23]
                || a[24] != b[24] || a[25] != b[25] || a[26] != b[26] || a[27] != b[27] || a[28] != b[28] || a[29] != b[29] || a[30] != b[30] || a[31] != b[31]
            ),
        ]
    {
        a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != b[3] || a[4] != b[4] || a[5] != b[5] || a[6] != b[6] || a[7] != b[7]
            || a[8] != b[8] || a[9] != b[9] || a[10] != b[10] || a[11] != b[11] || a[12] != b[12] || a[13] != b[13] || a[14] != b[14] || a[15] != b[15]
            || a[16] != b[16] || a[17] != b[17] || a[18] != b[18] || a[19] != b[19] || a[20] != b[20] || a[21] != b[21] || a[22] != b[22] || a[23] != b[23]
            || a[24] != b[24] || a[25] != b[25] || a[26] != b[26] || a[27] != b[27] || a[28] != b[28] || a[29] != b[29] || a[30] != b[30] || a[31] != b[31]
    }

    /// Returns `true` iff two 8-byte `/24` IPv4 or `/48` IPv6 prefix buckets differ.
    #[inline] #[must_use]
    pub fn u8_array8_disjoint(a: &[u8; 8], b: &[u8; 8]) -> (disjoint: bool)
        requires []
        ensures [
            disjoint == (a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != b[3] || a[4] != b[4] || a[5] != b[5] || a[6] != b[6] || a[7] != b[7]),
        ]
    {
        a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != b[3] || a[4] != b[4] || a[5] != b[5] || a[6] != b[6] || a[7] != b[7]
    }

    /// Four-axis social & network lineage disjointness gate.
    #[inline] #[must_use]
    pub fn peers_are_4axis_disjoint_raw(
        a_root: &[u8; 32],
        a_self_mesh: &[u8; 32],
        a_voucher: &[u8; 32],
        a_ip_bucket: &[u8; 8],
        b_root: &[u8; 32],
        b_self_mesh: &[u8; 32],
        b_voucher: &[u8; 32],
        b_ip_bucket: &[u8; 8],
    ) -> (disjoint: bool)
        requires []
        ensures [
            !disjoint || (a_root != b_root),
            !disjoint || (a_self_mesh != b_self_mesh),
            !disjoint || (a_voucher != b_voucher),
            !disjoint || (a_ip_bucket != b_ip_bucket),
            !(a_voucher == b_voucher) || !disjoint,
            !(a_root == b_root) || !disjoint,
            !(a_self_mesh == b_self_mesh) || !disjoint,
            !(a_ip_bucket == b_ip_bucket) || !disjoint,
        ]
    {
        u8_array32_disjoint(a_root, b_root)
            && u8_array32_disjoint(a_self_mesh, b_self_mesh)
            && u8_array32_disjoint(a_voucher, b_voucher)
            && u8_array8_disjoint(a_ip_bucket, b_ip_bucket)
    }

    /// Production Five-Lock APK installation authorization kernel.
    #[inline] #[must_use]
    pub fn authorize_apk_install_scalar(
        installed_version: u64,
        candidate_version: u64,
        council_sigs: usize,
        cert_matches: bool,
        quorum_ok: bool,
        equivocated: bool,
        bao_and_sha256_verified: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == (candidate_version > installed_version && council_sigs >= 2 && cert_matches && quorum_ok && !equivocated && bao_and_sha256_verified),
        ]
    {
        candidate_version > installed_version
            && council_sigs >= MIN_SUITE01_RELEASE_SIGS_KERNEL
            && cert_matches
            && quorum_ok
            && !equivocated
            && bao_and_sha256_verified
    }

    /// Full Five-Lock + monotonic `versionCode` + size ceiling + pre-install snapshot + user consent APK update gate.
    #[inline] #[must_use]
    pub fn authorize_apk_update_release_kernel(
        installed_version: u64,
        highest_seen_version: u64,
        candidate_version: u64,
        council_sigs: usize,
        cert_matches: bool,
        quorum_ok: bool,
        equivocated: bool,
        bao_and_sha256_verified: bool,
        apk_size_bytes: u64,
        pre_install_snapshot_verified: bool,
        user_consented: bool,
    ) -> (allowed: bool)
        requires []
        ensures [
            allowed == (
                candidate_version > installed_version && candidate_version >= highest_seen_version
                && council_sigs >= MIN_SUITE01_RELEASE_SIGS_KERNEL && cert_matches && quorum_ok && !equivocated
                && bao_and_sha256_verified && apk_size_bytes > 0u64 && apk_size_bytes <= MAX_APK_SIZE_BYTES_KERNEL
                && pre_install_snapshot_verified && user_consented
            ),
            !(candidate_version <= installed_version || candidate_version < highest_seen_version) || !allowed,
        ]
    {
        authorize_apk_install_scalar(
            installed_version, candidate_version, council_sigs, cert_matches, quorum_ok, equivocated, bao_and_sha256_verified,
        ) && candidate_version >= highest_seen_version
            && apk_size_bytes > 0u64
            && apk_size_bytes <= MAX_APK_SIZE_BYTES_KERNEL
            && pre_install_snapshot_verified
            && user_consented
    }

    /// APK witness equivocation fraud detector.
    #[inline] #[must_use]
    pub fn is_apk_equivocation_pair_kernel(
        sig_a_valid: bool,
        sig_b_valid: bool,
        same_signer: bool,
        same_version: bool,
        sha256_differs: bool,
        bao_differs: bool,
    ) -> (equivocated: bool)
        requires []
        ensures [
            equivocated == (sig_a_valid && sig_b_valid && same_signer && same_version && (sha256_differs || bao_differs)),
        ]
    {
        sig_a_valid && sig_b_valid && same_signer && same_version && (sha256_differs || bao_differs)
    }

    /// Transactional APK vault migration / rollback decision kernel.
    #[inline] #[must_use]
    pub fn decide_transactional_apk_migration(
        authorized: bool,
        post_update_migration_ok: bool,
    ) -> (outcome: u8)
        requires []
        ensures [
            outcome <= 2u8,
            authorized || outcome == 0u8,
            !(authorized && post_update_migration_ok) || outcome == 1u8,
            !(authorized && !post_update_migration_ok) || outcome == 2u8,
        ]
    {
        if !authorized {
            0u8
        } else if post_update_migration_ok {
            1u8
        } else {
            2u8
        }
    }

    /// Overflow-free bounded cache eviction count ensuring `(current_len - evict) + min(incoming, max_cap) <= max_cap`.
    #[inline] #[must_use]
    pub fn bounded_cache_evict_count(
        current_len: usize,
        incoming: usize,
        max_cap: usize,
    ) -> (evict: usize)
        requires []
        ensures [
            evict <= current_len,
            !(incoming <= max_cap) || (current_len - evict) + incoming <= max_cap,
            !(incoming > max_cap) || (current_len - evict) == 0,
        ]
    {
        let kept_incoming = if incoming > max_cap { max_cap } else { incoming };
        let allowed_old = max_cap - kept_incoming;
        current_len.saturating_sub(allowed_old)
    }

    /// Pre-decompression wire DoS gate: rejects unauthenticated, empty, or oversized outer payloads.
    #[inline] #[must_use]
    pub fn authorize_pre_decompression_wire_frame(
        aead_authenticated: bool,
        wire_len: usize,
        max_wire_bytes: usize,
    ) -> (allowed: bool)
        requires []
        ensures [allowed == (aead_authenticated && wire_len > 0 && wire_len <= max_wire_bytes)]
    {
        aead_authenticated && wire_len > 0 && wire_len <= max_wire_bytes
    }

    /// Strict `<= 2 MiB` pre-decompression & uncompressed `MYZ9` decompression-bomb gate.
    #[inline] #[must_use]
    pub fn authorize_myz9_wire_frame_2mib(
        wire_frame_bytes: u64,
        aead_tag_valid: bool,
        is_myz9_compressed: bool,
        claimed_uncompressed_bytes: u64,
    ) -> (dec: PreDecompressionWireDecision)
        requires []
        ensures [
            aead_tag_valid || (!dec.frame_authorized && !dec.myz9_decompressor_invoked && dec.decompressed_bytes_allocated == 0u64),
            !(wire_frame_bytes == 0u64 || wire_frame_bytes > MAX_PRE_DECOMP_WIRE_FRAME_BYTES)
                || (!dec.frame_authorized && !dec.myz9_decompressor_invoked && dec.decompressed_bytes_allocated == 0u64),
            dec.decompressed_bytes_allocated <= MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES,
        ]
    {
        if wire_frame_bytes == 0u64 || wire_frame_bytes > MAX_PRE_DECOMP_WIRE_FRAME_BYTES || !aead_tag_valid {
            PreDecompressionWireDecision {
                frame_authorized: false,
                myz9_decompressor_invoked: false,
                decompressed_bytes_allocated: 0u64,
            }
        } else if !is_myz9_compressed {
            PreDecompressionWireDecision {
                frame_authorized: true,
                myz9_decompressor_invoked: false,
                decompressed_bytes_allocated: 0u64,
            }
        } else if claimed_uncompressed_bytes > MAX_MYZ9_UNCOMPRESSED_FRAME_BYTES {
            PreDecompressionWireDecision {
                frame_authorized: false,
                myz9_decompressor_invoked: false,
                decompressed_bytes_allocated: 0u64,
            }
        } else {
            PreDecompressionWireDecision {
                frame_authorized: true,
                myz9_decompressor_invoked: true,
                decompressed_bytes_allocated: claimed_uncompressed_bytes,
            }
        }
    }

    /// Langmuir-Gibbs Binding-Energy Potential for `MycblobStreamer` osmotic capacitance shedding.
    #[inline] #[must_use]
    pub fn gibbs_binding_energy_exec(obj: &OsmoticSlotObject) -> (energy: i64)
        requires [obj.trust_q16 <= GIBBS_Q16_ONE, obj.age_epochs <= 100_000_000u64]
        ensures [
            energy == (
                (if obj.has_recovery_counterpart { 1_000_000_000i64 } else { 0i64 })
                + 1_000i64 * (obj.trust_q16 as i64)
                - 10i64 * (obj.age_epochs as i64)
            ),
        ]
    {
        let v_anchor: i64 = if obj.has_recovery_counterpart { GIBBS_COUNTERPART_ANCHOR_WELL } else { 0i64 };
        let trust_term: i64 = GIBBS_ALPHA_TRUST * (obj.trust_q16 as i64);
        let age_term: i64 = GIBBS_LAMBDA_AGE * (obj.age_epochs as i64);
        v_anchor + trust_term - age_term
    }

    /// Single bit-step refinement for Verus-verified bounded integer square root (`r <= 65_535`).
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    fn isqrt_bit_step_u32(r: u64, bit: u64, n: u64) -> (next_r: u64)
        requires [r <= 65_535, bit >= 1, bit <= 32_768, r + bit <= 65_535, r * r <= n, n < (r + 2 * bit) * (r + 2 * bit)]
        ensures [next_r <= 65_535, next_r >= r, next_r <= r + bit, next_r * next_r <= n, n < (next_r + bit) * (next_r + bit)]
    {
        let cand: u64 = r + bit;
        if cand * cand <= n { cand } else { r }
    }

    /// Exact integer square root for any `n < 2^32 = 4_294_967_296`.
    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    fn isqrt_u64_lt_2p32(n: u64) -> (r: u64)
        requires [n < 4_294_967_296]
        ensures [r <= 65_535, r * r <= n, n < (r + 1) * (r + 1)]
    {
        let mut r: u64 = 0;
        r = isqrt_bit_step_u32(r, 32_768, n);
        r = isqrt_bit_step_u32(r, 16_384, n);
        r = isqrt_bit_step_u32(r, 8_192, n);
        r = isqrt_bit_step_u32(r, 4_096, n);
        r = isqrt_bit_step_u32(r, 2_048, n);
        r = isqrt_bit_step_u32(r, 1_024, n);
        r = isqrt_bit_step_u32(r, 512, n);
        r = isqrt_bit_step_u32(r, 256, n);
        r = isqrt_bit_step_u32(r, 128, n);
        r = isqrt_bit_step_u32(r, 64, n);
        r = isqrt_bit_step_u32(r, 32, n);
        r = isqrt_bit_step_u32(r, 16, n);
        r = isqrt_bit_step_u32(r, 8, n);
        r = isqrt_bit_step_u32(r, 4, n);
        r = isqrt_bit_step_u32(r, 2, n);
        r = isqrt_bit_step_u32(r, 1, n);
        r
    }

    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[cfg_attr(verus_keep_ghost, verifier::rlimit(25))]
    #[inline] #[must_use]
    fn pareto_clamp_dims(eff_w: u64, eff_h: u64, max_dim: u64) -> (dims: (u64, u64))
        requires [2 <= eff_w && eff_w <= 4_294_967_295, 2 <= eff_h && eff_h <= 4_294_967_295, max_dim == 2560]
        ensures [2 <= dims.0 && dims.0 <= max_dim, 2 <= dims.1 && dims.1 <= max_dim]
    {
        if eff_w <= max_dim && eff_h <= max_dim {
            (eff_w, eff_h)
        } else if eff_w >= eff_h {
            let ch = (eff_h * max_dim) / eff_w;
            (max_dim, if ch < 2 { 2 } else { ch })
        } else {
            let cw = (eff_w * max_dim) / eff_h;
            (if cw < 2 { 2 } else { cw }, max_dim)
        }
    }

    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    fn pareto_crit_bpp_and_max_pixels(target_bytes: u32, gradient_entropy_q16: u32) -> (out: (u64, u64))
        requires []
        ensures [96 <= out.0 && out.0 <= 240, out.1 >= 4]
    {
        let clamped_entropy: u64 = if gradient_entropy_q16 > 65_535 { 65_535 } else { gradient_entropy_q16 as u64 };
        let crit_bpp_q8: u64 = 96 + (clamped_entropy * 144) / 65_535;
        let eff_target_bytes: u64 = if target_bytes < 4_096 { 4_096 } else { target_bytes as u64 };
        let raw_max_pixels: u64 = (eff_target_bytes * 8 * 256) / crit_bpp_q8;
        let max_pixels: u64 = if raw_max_pixels < 4 { 4 } else { raw_max_pixels };
        (crit_bpp_q8, max_pixels)
    }

    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    fn pareto_scale_dims(clamped_w: u64, clamped_h: u64, max_pixels: u64) -> (scaled: (u64, u64))
        requires [2 <= clamped_w && clamped_w <= 2560, 2 <= clamped_h && clamped_h <= 2560, 4 <= max_pixels]
        ensures [scaled.0 <= 2560, scaled.1 <= 2560]
    {
        let curr_pixels: u64 = clamped_w * clamped_h;
        if curr_pixels <= max_pixels {
            (clamped_w, clamped_h)
        } else {
            let ratio_q32: u64 = (max_pixels * 4_294_967_296u64) / curr_pixels;
            let scale_q16: u64 = isqrt_u64_lt_2p32(ratio_q32);
            ((clamped_w * scale_q16) / 65_536, (clamped_h * scale_q16) / 65_536)
        }
    }

    #[cfg_attr(verus_keep_ghost, verifier::nonlinear)]
    #[inline] #[must_use]
    fn pareto_quality(eff_target_bytes: u64, crit_bpp_q8: u64, out_w: u32, out_h: u32) -> (quality: u8)
        requires [
            4_096 <= eff_target_bytes && eff_target_bytes <= 4_294_967_295,
            96 <= crit_bpp_q8 && crit_bpp_q8 <= 240,
            2 <= out_w && out_w <= 2560,
            2 <= out_h && out_h <= 2560,
        ]
        ensures [MIN_MEDIA_WEBP_QUALITY <= quality && quality <= MAX_MEDIA_WEBP_QUALITY]
    {
        let out_pixels: u64 = (out_w as u64) * (out_h as u64);
        let achieved_bpp_q8: u64 = (eff_target_bytes * 8 * 256) / out_pixels;
        let q_min: u64 = MIN_MEDIA_WEBP_QUALITY as u64;
        let q_max: u64 = MAX_MEDIA_WEBP_QUALITY as u64;
        let q_span: u64 = q_max - q_min;
        let q_raw: u64 = if achieved_bpp_q8 <= crit_bpp_q8 {
            q_min
        } else {
            q_min + ((achieved_bpp_q8 - crit_bpp_q8) * q_span) / (crit_bpp_q8 * 2)
        };
        if q_raw > q_max {
            MAX_MEDIA_WEBP_QUALITY
        } else if q_raw < q_min {
            MIN_MEDIA_WEBP_QUALITY
        } else {
            q_raw as u8
        }
    }

    /// Signal-processing Rate-Distortion WebP Pareto Planner.
    #[inline] #[must_use]
    pub fn compute_optimal_webp_pareto_plan(
        src_w: u32,
        src_h: u32,
        target_bytes: u32,
        gradient_entropy_q16: u32,
    ) -> (plan: (u32, u32, u8))
        requires []
        ensures [
            2 <= plan.0 && plan.0 <= MAX_MEDIA_WEBP_DIM && plan.0 < 3000,
            2 <= plan.1 && plan.1 <= MAX_MEDIA_WEBP_DIM && plan.1 < 3000,
            plan.0 % 2 == 0 && plan.1 % 2 == 0,
            56 <= plan.2 && plan.2 <= 88,
        ]
    {
        let eff_w: u64 = if src_w < 2 { 2 } else { src_w as u64 };
        let eff_h: u64 = if src_h < 2 { 2 } else { src_h as u64 };
        let max_dim: u64 = MAX_MEDIA_WEBP_DIM as u64;
        let (clamped_w, clamped_h) = pareto_clamp_dims(eff_w, eff_h, max_dim);
        let (crit_bpp_q8, max_pixels) = pareto_crit_bpp_and_max_pixels(target_bytes, gradient_entropy_q16);
        let (scaled_w, scaled_h) = pareto_scale_dims(clamped_w, clamped_h, max_pixels);
        let even_w: u64 = (scaled_w / 2) * 2;
        let even_h: u64 = (scaled_h / 2) * 2;
        let out_w: u32 = if even_w < 2 { 2 } else if even_w > max_dim { MAX_MEDIA_WEBP_DIM } else { even_w as u32 };
        let out_h: u32 = if even_h < 2 { 2 } else if even_h > max_dim { MAX_MEDIA_WEBP_DIM } else { even_h as u32 };
        let eff_target_bytes: u64 = if target_bytes < 4_096 { 4_096 } else { target_bytes as u64 };
        let quality = pareto_quality(eff_target_bytes, crit_bpp_q8, out_w, out_h);
        (out_w, out_h, quality)
    }

    /// Scalar attachment admission kernel (`0 = none`, `1 = image`, `2 = video`, `3 = file`).
    #[inline] #[must_use]
    pub fn admit_attachment_payload(
        body_len: usize,
        compressed_media_len: usize,
        has_quote_or_share: bool,
        is_pure_repost: bool,
        media_kind_code: u8,
        allow_any_file: bool,
    ) -> (admitted: bool)
        requires []
        ensures [
            admitted == (
                compressed_media_len <= MAX_ATTACHMENT_SYNC_BYTES_KERNEL
                && (if media_kind_code == 0u8 {
                    compressed_media_len == 0usize
                } else if media_kind_code == 1u8 || media_kind_code == 2u8 {
                    compressed_media_len > 0usize
                } else if media_kind_code == 3u8 {
                    allow_any_file && compressed_media_len > 0usize
                } else {
                    false
                })
                && (body_len > 0usize || compressed_media_len > 0usize || has_quote_or_share || is_pure_repost)
            ),
            !(compressed_media_len > MAX_ATTACHMENT_SYNC_BYTES_KERNEL) || !admitted,
            !(media_kind_code == 3u8 && !allow_any_file) || !admitted,
            !(media_kind_code > 3u8) || !admitted,
            !(body_len == 0usize && compressed_media_len == 0usize && !has_quote_or_share && !is_pure_repost) || !admitted,
        ]
    {
        let media_ok = if compressed_media_len > MAX_ATTACHMENT_SYNC_BYTES_KERNEL {
            false
        } else if media_kind_code == MEDIA_KIND_NONE {
            compressed_media_len == 0
        } else if media_kind_code == MEDIA_KIND_IMAGE || media_kind_code == MEDIA_KIND_VIDEO {
            compressed_media_len > 0
        } else if media_kind_code == MEDIA_KIND_FILE {
            allow_any_file && compressed_media_len > 0
        } else {
            false
        };
        let has_content = body_len > 0 || compressed_media_len > 0 || has_quote_or_share || is_pure_repost;
        media_ok && has_content
    }

    /// Maps `(sex_code, skin_tone_code)` into one of the `18` canonical Unicode emoji variant slots `0..18`.
    #[inline] #[must_use]
    pub fn compute_emoji_variant_slot(
        sex_code: u8,
        skin_tone_code: u8,
    ) -> (slot: usize)
        requires []
        ensures [
            slot < 18usize,
            !(sex_code <= 2u8 && skin_tone_code <= 5u8)
                || slot == (sex_code as usize) * 6usize + (skin_tone_code as usize),
        ]
    {
        let s: usize = if sex_code <= 2u8 { sex_code as usize } else { 0usize };
        let t: usize = if skin_tone_code <= 5u8 { skin_tone_code as usize } else { 0usize };
        s * 6usize + t
    }
}

#[cfg(verus_keep_ghost)]
verus_ghost_block! {
    pub open spec fn spec_sonic_tone_bin(subband: nat, nibble: nat) -> nat {
        80 + subband * 36 + nibble * 2
    }

    pub open spec fn spec_demodulate_sonic_bin(bin: nat) -> Option<(nat, nat)> {
        if bin < 80 || bin >= 368 {
            None
        } else {
            let rel = (bin - 80) as nat;
            let sb = rel / 36;
            let off = rel % 36;
            if off < 32 && (off % 2) == 0 {
                Some((sb, off / 2))
            } else {
                None
            }
        }
    }

    /// Theorem 1: Proves Sonic 16-MFSK orthogonality, roundtrip demodulation, and Nyquist bounds.
    pub proof fn theorem_production_sonic_mfsk_orthogonality_and_nyquist(
        sb1: nat, n1: nat, sb2: nat, n2: nat,
    )
        requires sb1 < 8, n1 < 16, sb2 < 8, n2 < 16,
        ensures
            80 <= spec_sonic_tone_bin(sb1, n1) && spec_sonic_tone_bin(sb1, n1) < 368,
            spec_sonic_tone_bin(sb1, n1) < 1024,
            spec_demodulate_sonic_bin(spec_sonic_tone_bin(sb1, n1)) == Some((sb1, n1)),
            (sb1 != sb2 || n1 != n2) ==> (
                spec_sonic_tone_bin(sb1, n1) >= spec_sonic_tone_bin(sb2, n2) + 2
                || spec_sonic_tone_bin(sb2, n2) >= spec_sonic_tone_bin(sb1, n1) + 2
            ),
            (sb1 < sb2) ==> (spec_sonic_tone_bin(sb2, 0) >= spec_sonic_tone_bin(sb1, 15) + 6),
    {
        let b1 = spec_sonic_tone_bin(sb1, n1);
        assert((b1 - 80) == sb1 * 36 + n1 * 2);
        assert(n1 * 2 <= 30);
        assert((sb1 * 36 + n1 * 2) / 36 == sb1);
        assert((sb1 * 36 + n1 * 2) % 36 == n1 * 2);
        assert(((n1 * 2) % 2) == 0);
        assert((n1 * 2) / 2 == n1);
    }

    pub open spec fn spec_4axis_disjoint(
        a_root: Seq<u8>, a_self_mesh: Seq<u8>, a_voucher: Seq<u8>, a_ip: Seq<u8>,
        b_root: Seq<u8>, b_self_mesh: Seq<u8>, b_voucher: Seq<u8>, b_ip: Seq<u8>,
    ) -> bool {
        a_root != b_root && a_self_mesh != b_self_mesh && a_voucher != b_voucher && a_ip != b_ip
    }

    pub open spec fn spec_authorize_apk_install(
        installed_version: u64,
        candidate_version: u64,
        council_sigs: usize,
        cert_matches: bool,
        quorum_ok: bool,
        equivocated: bool,
        bao_and_sha256_verified: bool,
    ) -> bool {
        candidate_version > installed_version && council_sigs >= 2 && cert_matches && quorum_ok && !equivocated && bao_and_sha256_verified
    }

    /// Theorem 2: Proves Five-Lock APK properties and single-voucher ("Putin sockpuppet") collapse.
    pub proof fn theorem_production_apk_5lock_and_putin_voucher_collapse(
        installed_version: u64,
        candidate_version: u64,
        council_sigs: usize,
        cert_matches: bool,
        quorum_ok: bool,
        equivocated: bool,
        bao_and_sha256_verified: bool,
        p0_root: Seq<u8>, p0_sm: Seq<u8>, shared_voucher: Seq<u8>, p0_ip: Seq<u8>,
        p1_root: Seq<u8>, p1_sm: Seq<u8>, p1_ip: Seq<u8>,
    )
        ensures
            spec_authorize_apk_install(
                installed_version, candidate_version, council_sigs, cert_matches, quorum_ok, equivocated, bao_and_sha256_verified,
            ) ==> (
                candidate_version > installed_version && council_sigs >= 2 && cert_matches && quorum_ok && !equivocated && bao_and_sha256_verified
            ),
            !spec_4axis_disjoint(p0_root, p0_sm, shared_voucher, p0_ip, p1_root, p1_sm, shared_voucher, p1_ip),
    {}

    pub open spec fn spec_bounded_cache_evict_count(
        current_len: usize,
        incoming: usize,
        max_cap: usize,
    ) -> usize {
        let kept = if incoming > max_cap { max_cap } else { incoming };
        let allowed_old = (max_cap - kept) as usize;
        if current_len > allowed_old { (current_len - allowed_old) as usize } else { 0 }
    }

    /// Theorem 5 (`N = 1,000,000` Per-Device Cache Capacity Boundedness):
    pub proof fn theorem_million_node_per_device_storage_bounded(
        n_global: nat,
        current_len: usize,
        incoming: usize,
        max_cap: usize,
    )
        requires n_global >= 1_000_000,
        ensures ({
            let evict = spec_bounded_cache_evict_count(current_len, incoming, max_cap);
            let kept_in = if incoming > max_cap { max_cap } else { incoming };
            let new_len = (current_len - evict) + kept_in;
            &&& evict <= current_len
            &&& new_len <= max_cap
        }),
    {}

    pub open spec fn spec_gibbs_binding_energy(
        has_recovery_counterpart: bool,
        trust_q16: u64,
        age_epochs: u64,
    ) -> int {
        (if has_recovery_counterpart { 1_000_000_000int } else { 0int })
            + 1_000int * (trust_q16 as int)
            - 10int * (age_epochs as int)
    }

    /// Theorem 8: Proves Langmuir-Gibbs osmotic eviction protects friend-anchored recovery objects from spam.
    pub proof fn theorem_gibbs_osmotic_eviction_protects_recovery_anchors_from_spam(
        spam_trust_q16: u64,
        spam_age_epochs: u64,
        anchor_trust_q16: u64,
        anchor_age_epochs: u64,
    )
        requires
            spam_trust_q16 <= GIBBS_SPAM_MAX_TRUST_Q16,
            spam_age_epochs <= 100_000_000u64,
            anchor_trust_q16 >= GIBBS_FRIEND_MIN_TRUST_Q16,
            anchor_trust_q16 <= GIBBS_Q16_ONE,
            anchor_age_epochs <= 50_000_000u64,
        ensures
            spec_gibbs_binding_energy(false, spam_trust_q16, spam_age_epochs) <= 5_242_000int,
            spec_gibbs_binding_energy(true, anchor_trust_q16, anchor_age_epochs) >= 513_107_000int,
            spec_gibbs_binding_energy(false, spam_trust_q16, spam_age_epochs)
                < spec_gibbs_binding_energy(true, anchor_trust_q16, anchor_age_epochs),
    {}

    pub open spec fn spec_crit_bpp_q8(gradient_entropy_q16: u32) -> nat {
        let clamped_entropy: nat = if gradient_entropy_q16 > 65_535 { 65_535 } else { gradient_entropy_q16 as nat };
        96 + (clamped_entropy * 144) / 65_535
    }

    pub open spec fn spec_clamp_webp_dim_pair(src_w: u32, src_h: u32) -> (nat, nat) {
        let eff_w: nat = if src_w < 2 { 2 } else { src_w as nat };
        let eff_h: nat = if src_h < 2 { 2 } else { src_h as nat };
        if eff_w <= 2560 && eff_h <= 2560 {
            (eff_w, eff_h)
        } else if eff_w >= eff_h {
            let ch = (eff_h * 2560) / eff_w;
            (2560, if ch < 2 { 2 } else { ch })
        } else {
            let cw = (eff_w * 2560) / eff_h;
            (if cw < 2 { 2 } else { cw }, 2560)
        }
    }

    pub open spec fn spec_even_clamped_dim(raw: nat) -> nat {
        let even = (raw / 2) * 2;
        if even < 2 { 2 } else if even > 2560 { 2560 } else { even }
    }

    pub open spec fn spec_webp_pareto_quality(
        out_w: nat, out_h: nat, target_bytes: u32, gradient_entropy_q16: u32,
    ) -> nat
        recommends out_w >= 2 && out_h >= 2,
    {
        let crit_bpp = spec_crit_bpp_q8(gradient_entropy_q16);
        let eff_target: nat = if target_bytes < 4_096 { 4_096 } else { target_bytes as nat };
        let out_pixels: nat = out_w * out_h;
        let achieved_bpp: nat = (eff_target * 8 * 256) / out_pixels;
        let q_raw: nat = if achieved_bpp <= crit_bpp {
            56
        } else {
            56 + (((achieved_bpp - crit_bpp) as nat) * 32) / (crit_bpp * 2)
        };
        if q_raw > 88 { 88 } else if q_raw < 56 { 56 } else { q_raw }
    }

    /// Theorem 11 (Signal-Processing Rate-Distortion WebP Pareto Bounds & Nyquist Ceiling):
    pub proof fn theorem_media_webp_pareto_bounds_and_nyquist_ceiling(
        src_w: u32, src_h: u32, target_bytes: u32, gradient_entropy_q16: u32, scaled_w: nat, scaled_h: nat,
    )
        ensures ({
            let crit_bpp = spec_crit_bpp_q8(gradient_entropy_q16);
            let clamped = spec_clamp_webp_dim_pair(src_w, src_h);
            let out_w = spec_even_clamped_dim(scaled_w);
            let out_h = spec_even_clamped_dim(scaled_h);
            let q = spec_webp_pareto_quality(out_w, out_h, target_bytes, gradient_entropy_q16);
            &&& 96 <= crit_bpp && crit_bpp <= 240
            &&& 2 <= clamped.0 && clamped.0 <= 2560 && clamped.0 < 3000
            &&& 2 <= clamped.1 && clamped.1 <= 2560 && clamped.1 < 3000
            &&& 2 <= out_w && out_w <= MAX_MEDIA_WEBP_DIM && out_w < 3000
            &&& 2 <= out_h && out_h <= MAX_MEDIA_WEBP_DIM && out_h < 3000
            &&& out_w % 2 == 0 && out_h % 2 == 0
            &&& 56nat <= q && q <= 88nat
        }),
    {
        let eff_w: nat = if src_w < 2 { 2 } else { src_w as nat };
        let eff_h: nat = if src_h < 2 { 2 } else { src_h as nat };
        if !(eff_w <= 2560 && eff_h <= 2560) {
            if eff_w >= eff_h {
                assert((eff_h * 2560) / eff_w <= 2560) by (nonlinear_arith) requires eff_w >= eff_h, eff_w >= 2,;
            } else {
                assert((eff_w * 2560) / eff_h <= 2560) by (nonlinear_arith) requires eff_h > eff_w, eff_h >= 2,;
            }
        }
    }

    pub open spec fn spec_admit_attachment_payload(
        body_len: usize,
        compressed_media_len: usize,
        has_quote_or_share: bool,
        is_pure_repost: bool,
        media_kind_code: u8,
        allow_any_file: bool,
    ) -> bool {
        let media_ok = if compressed_media_len > MAX_ATTACHMENT_SYNC_BYTES_KERNEL {
            false
        } else if media_kind_code == MEDIA_KIND_NONE {
            compressed_media_len == 0usize
        } else if media_kind_code == MEDIA_KIND_IMAGE || media_kind_code == MEDIA_KIND_VIDEO {
            compressed_media_len > 0usize
        } else if media_kind_code == MEDIA_KIND_FILE {
            allow_any_file && compressed_media_len > 0usize
        } else {
            false
        };
        let has_content = body_len > 0usize || compressed_media_len > 0usize || has_quote_or_share || is_pure_repost;
        media_ok && has_content
    }

    /// Theorem 26 (Attachment Admission Soundness):
    pub proof fn theorem_attachment_admission_soundness(
        body_len: usize,
        compressed_media_len: usize,
        has_quote_or_share: bool,
        is_pure_repost: bool,
        media_kind_code: u8,
        allow_any_file: bool,
    )
        ensures
            (compressed_media_len > MAX_ATTACHMENT_SYNC_BYTES_KERNEL)
                ==> !spec_admit_attachment_payload(body_len, compressed_media_len, has_quote_or_share, is_pure_repost, media_kind_code, allow_any_file),
            (media_kind_code == MEDIA_KIND_FILE && !allow_any_file)
                ==> !spec_admit_attachment_payload(body_len, compressed_media_len, has_quote_or_share, is_pure_repost, media_kind_code, allow_any_file),
            (media_kind_code > MEDIA_KIND_FILE)
                ==> !spec_admit_attachment_payload(body_len, compressed_media_len, has_quote_or_share, is_pure_repost, media_kind_code, allow_any_file),
            (body_len == 0usize && compressed_media_len == 0usize && !has_quote_or_share && !is_pure_repost)
                ==> !spec_admit_attachment_payload(body_len, compressed_media_len, has_quote_or_share, is_pure_repost, media_kind_code, allow_any_file),
            (1usize <= compressed_media_len && compressed_media_len <= MAX_ATTACHMENT_SYNC_BYTES_KERNEL
                && (media_kind_code == MEDIA_KIND_IMAGE || media_kind_code == MEDIA_KIND_VIDEO || (media_kind_code == MEDIA_KIND_FILE && allow_any_file)))
                ==> spec_admit_attachment_payload(0usize, compressed_media_len, false, false, media_kind_code, allow_any_file),
    {}

    pub open spec fn spec_classify_symbiosis_aura(
        attestation_tier: u8,
        standing_code: u8,
        mbml_ratio_q16: u32,
        capchain_valid: bool,
        hop_depth: u8,
    ) -> (u8, bool) {
        if !capchain_valid || standing_code >= 2u8 || mbml_ratio_q16 < MBML_DEFECTOR_Q16 {
            (3u8, false)
        } else if attestation_tier >= 2u8 {
            (2u8, false)
        } else if standing_code == 0u8 && mbml_ratio_q16 >= MBML_GOOD_Q16 {
            (0u8, hop_depth >= 2u8)
        } else {
            (1u8, hop_depth >= 2u8)
        }
    }

    /// Theorem 38 (SymbiosisAura Classification Non-Interference):
    pub proof fn theorem_aura_non_interference(
        attestation_tier: u8,
        standing_code: u8,
        mbml_ratio_q16: u32,
        capchain_valid: bool,
        hop_depth: u8,
    )
        ensures
            spec_classify_symbiosis_aura(attestation_tier, standing_code, mbml_ratio_q16, capchain_valid, hop_depth).0 <= 3u8,
            (!capchain_valid || standing_code >= 2u8 || mbml_ratio_q16 < MBML_DEFECTOR_Q16)
                ==> spec_classify_symbiosis_aura(attestation_tier, standing_code, mbml_ratio_q16, capchain_valid, hop_depth) == (3u8, false),
    {}

    pub open spec fn spec_authorize_apk_update_release(
        installed_version: u64,
        highest_seen_version: u64,
        candidate_version: u64,
        council_sigs: usize,
        cert_matches: bool,
        quorum_ok: bool,
        equivocated: bool,
        bao_and_sha256_verified: bool,
        apk_size_bytes: u64,
        pre_install_snapshot_verified: bool,
        user_consented: bool,
    ) -> bool {
        candidate_version > installed_version && candidate_version >= highest_seen_version
            && council_sigs >= MIN_SUITE01_RELEASE_SIGS_KERNEL && cert_matches && quorum_ok && !equivocated
            && bao_and_sha256_verified && apk_size_bytes > 0u64 && apk_size_bytes <= MAX_APK_SIZE_BYTES_KERNEL
            && pre_install_snapshot_verified && user_consented
    }

    /// Theorem 39 (Socialized APK 5-Lock Release Gate & Monotonic `versionCode`):
    pub proof fn theorem_apk_five_lock_monotonic_equivocation_and_rollback(
        installed_v: u64,
        highest_v: u64,
        cand_v: u64,
        council_sigs: usize,
        cert_ok: bool,
        quorum_ok: bool,
        equiv: bool,
        hash_ok: bool,
        apk_bytes: u64,
        snap_ok: bool,
        consent_ok: bool,
    )
        ensures
            (cand_v <= installed_v || cand_v < highest_v || council_sigs < 2usize || !cert_ok || !quorum_ok || equiv || !hash_ok || apk_bytes == 0u64 || apk_bytes > MAX_APK_SIZE_BYTES_KERNEL || !snap_ok || !consent_ok)
                ==> !spec_authorize_apk_update_release(installed_v, highest_v, cand_v, council_sigs, cert_ok, quorum_ok, equiv, hash_ok, apk_bytes, snap_ok, consent_ok),
    {}

    /// Theorem 40 (GF(2^8) Reed-Solomon Codeword Bounds, Sonic RS Bound & ISO/IEC 18004 QR Version 1..=20 Geometry/Capacity):
    pub proof fn theorem_rs_mds_and_qr_v1_v20_capacity_bounds(
        data_len: usize,
        nsym: usize,
        version: u8,
    )
        requires 1u8 <= version && version <= 20u8,
        ensures
            (nsym >= 2usize && nsym < GF256_MAX_CODEWORD_LEN && data_len >= 1usize && data_len <= GF256_MAX_CODEWORD_LEN - nsym)
                ==> (data_len + nsym <= 255usize && nsym / 2usize >= 1usize),
            21usize <= 4usize * (version as usize) + 17usize && 4usize * (version as usize) + 17usize <= 97usize,
            QR_MAX_BYTE_CAPACITY_V20_M_KERNEL < QR_MAX_BYTE_CAPACITY_V20_L_KERNEL,
            ((9nat + (SONIC_WIRE_MAX_PAYLOAD_BYTES as nat) + 1nat) / 2nat) + 64nat == 255nat,
            ((((PAIR_URI_MAX_ASCII_BYTES as int) - 14int) * 3int) / 4int) <= (SONIC_WIRE_MAX_PAYLOAD_BYTES as int),
    {}

    pub open spec fn spec_compute_emoji_variant_slot(sex_code: u8, skin_tone_code: u8) -> usize {
        let s: usize = if sex_code <= 2u8 { sex_code as usize } else { 0usize };
        let t: usize = if skin_tone_code <= 5u8 { skin_tone_code as usize } else { 0usize };
        (s * 6usize + t) as usize
    }

    /// Emoji Variant Slot Bijection Lemma: proves `compute_emoji_variant_slot` stays strictly `< 18`
    /// and maps every valid `(sex_code <= 2, skin_tone_code <= 5)` pair uniquely onto `0..18`.
    pub proof fn lemma_emoji_variant_slot_bounds_and_injective(
        sex1: u8, tone1: u8, sex2: u8, tone2: u8,
    )
        ensures
            spec_compute_emoji_variant_slot(sex1, tone1) < EMOJI_VARIANT_COMBINATIONS,
            spec_compute_emoji_variant_slot(sex2, tone2) < EMOJI_VARIANT_COMBINATIONS,
            (sex1 <= 2u8 && tone1 <= 5u8 && sex2 <= 2u8 && tone2 <= 5u8
                && spec_compute_emoji_variant_slot(sex1, tone1) == spec_compute_emoji_variant_slot(sex2, tone2))
                ==> (sex1 == sex2 && tone1 == tone2),
    {}
}

#[cfg(not(verus_keep_ghost))]
pub use crate::verified_transport_kernels::*;
#[cfg(not(verus_keep_ghost))]
pub use crate::verified_transport_fsm::*;
#[cfg(not(verus_keep_ghost))]
pub use crate::verified_fabric_kernels::*;
#[cfg(not(verus_keep_ghost))]
pub use crate::verified_fabric_fsm::*;
#[cfg(not(verus_keep_ghost))]
pub use crate::verified_social_kernels::*;
#[cfg(not(verus_keep_ghost))]
pub use crate::verified_client_fsm::*;

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn core_and_split_kernels_runtime_contracts() {
        assert!(!evaluate_unique_target_notification(NOTIF_KIND_BROADCAST_POST, false, false, false, false, true));
        assert!(evaluate_unique_target_notification(NOTIF_KIND_EVENT_RSVP, false, false, false, true, true));

        let now_s = 1_800_000_000u64;
        assert_eq!(validate_gathering_schedule(now_s + 3_600, false, 0, RSVP_DEADLINE_MODE_NONE, 0, now_s), GATHERING_SCHEDULE_OK);

        assert_eq!(decide_dm_custody_mutation(true, true, false, true, true), DM_CUSTODY_DROP_PURGED);

        assert_eq!(select_kirchhoff_boundary_and_interior_slots(true, 100, 50), (true, 1));
        assert_eq!(select_kirchhoff_boundary_and_interior_slots(true, 512, 512), (false, 2));
        assert_eq!(select_kirchhoff_boundary_and_interior_slots(false, 100, 50), (false, 2));

        assert_eq!(classify_symbiosis_aura_kernel(0, 0, MBML_GOOD_Q16, true, 1, 1, 2, 3), (0, false));
        for idx in 0..TAURI_TOTAL_PERM_COUNT {
            assert!(
                VerifiedIpcCapMachine::is_window_permission_authorized(false, idx)
                    ^ VerifiedIpcCapMachine::is_window_permission_authorized(true, idx)
            );
        }
        assert!(VerifiedIpcCapMachine::validate_tauri_csp_and_caps(true, true, false, false, true, 1, 1, false, false));
        assert!(authorize_apk_update_release_kernel(10, 11, 11, 2, true, true, false, true, 1024, true, true));
        assert!(valid_rs_params_kernel(191, 64));
        assert_eq!(qr_matrix_size_for_version(20), 97);
        assert!(qr_payload_within_capacity(QR_MAX_BYTE_CAPACITY_V20_M_KERNEL, true));

        let ok_myz9 = authorize_myz9_wire_frame_2mib(1024, true, true, 2 * 1024 * 1024);
        assert!(ok_myz9.frame_authorized && ok_myz9.myz9_decompressor_invoked);
        let spam = OsmoticSlotObject { object_id: 1, has_recovery_counterpart: false, trust_q16: GIBBS_SPAM_MAX_TRUST_Q16, age_epochs: 0 };
        let friend = OsmoticSlotObject { object_id: 2, has_recovery_counterpart: true, trust_q16: GIBBS_FRIEND_MIN_TRUST_Q16, age_epochs: 50_000_000 };
        assert!(gibbs_binding_energy_exec(&spam) < gibbs_binding_energy_exec(&friend));

        let (out_w, out_h, q) = compute_optimal_webp_pareto_plan(4000, 3000, 200_000, 32_768);
        assert!(out_w <= MAX_MEDIA_WEBP_DIM && out_h <= MAX_MEDIA_WEBP_DIM && (56..=88).contains(&q));
        assert!(admit_attachment_payload(10, 1024, false, false, MEDIA_KIND_IMAGE, false));
        assert_eq!(compute_emoji_variant_slot(EMOJI_SEX_FEMALE, 3), 9);
    }
}
