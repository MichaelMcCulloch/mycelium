// SPDX-License-Identifier: AGPL-3.0-or-later
//! Blind-Tribunal ECVRF Juror Drafting, `18 U.S.C. § 2252A` Blinded Absence Commitments,
//! and Key-Committing `18 U.S.C. § 2258A` Statutory ESP Franking Envelopes.
//!
//! - [`derive_blinded_absence_commitment`] / [`verify_blinded_absence_commitment`]:
//!   `256`-bit PRF hiding commitment to a withheld contraband `BaoRoot` for
//!   `IntentionalAbsenceStub` slots so civilian jurors and blind relays learn zero
//!   transferable content hashes or CAS lookup keys while preserving collision-resistant
//!   binding if indicted.
//! - [`FrankedEspReportEnvelope`] / [`seal_franked_esp_report`] / [`open_franked_esp_report`]:
//!   Key-committing ("Encryptment") recipient-franked statutory report sealed strictly
//!   to an external `18 U.S.C. § 2258A` ESP / NCMEC `Suite 0x03` (`ML-KEM-1024 + X25519`,
//!   `1,600 B`) encapsulation key. Zero civilian peers, jurors, or blind relays hold
//!   `esp_kem_dk`.

use rand::rngs::SysRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng, TryRng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use crate::ecvrf::{
    JurorDraftTicket, TRIBUNAL_ECVRF_ALPHA_LEN, TRIBUNAL_ECVRF_DRAFT_DOMAIN,
    TRIBUNAL_MAX_PANEL_ROUND, TRIBUNAL_MIN_SOCIAL_DISTANCE_HOPS, build_juror_draft_alpha,
    prove_juror_draft_ticket, verify_juror_draft_ticket, vrf_hash_to_rank_score_u64,
};
use crate::error::CryptoError;
use crate::substrate::{CryptoSubstrate, Suite03MlKem1024MlDsa87, SuiteId};
use crate::symmetric::{
    derive_key, keyed_mac, verify_keyed_mac, xchacha20_poly1305_decrypt_zeroizing,
    xchacha20_poly1305_encrypt,
};
pub use crate::verified_crypto::{
    FRANKED_ESP_INNER_HEADER_LEN, FRANKED_ESP_MIN_AEAD_LEN, SUITE03_KEM_WIRE_LEN,
};
use crate::verified_crypto::{XCHACHA_NONCE_LEN, validate_franked_esp_envelope_bounds_kernel};

/// Pinned production public-only `18 U.S.C. § 2258A` ESP `Suite 0x03` (`ML-KEM-1024 + X25519`)
/// encapsulation key (`1,600 B`). Minted once from OS CSPRNG with `dk` permanently discarded
/// outside Mycelium so zero nodes, relays, or developers hold decapsulation capability.
#[rustfmt::skip]
pub const PINNED_STATUTORY_ESP_KEM_EK: [u8; SUITE03_KEM_WIRE_LEN] = [
    0x7e, 0x01, 0x75, 0x29, 0x3b, 0x7a, 0x65, 0xf0, 0x71, 0x73, 0x11, 0x9b, 0xf2, 0x76, 0x4b, 0xb5,
    0x67, 0x25, 0x44, 0x83, 0x84, 0xe4, 0x49, 0x6f, 0xc2, 0xc6, 0x5a, 0xfc, 0x27, 0x70, 0xf3, 0xa0,
    0xa6, 0x78, 0x32, 0x81, 0xb5, 0xc8, 0x5e, 0xfa, 0xb1, 0x67, 0x1a, 0x35, 0x9c, 0xc8, 0xec, 0x24,
    0x74, 0xd1, 0x12, 0xe5, 0x40, 0x1a, 0x0f, 0xa9, 0x3b, 0xb3, 0x40, 0x03, 0xe3, 0x3c, 0x7c, 0xd1,
    0xe1, 0x4f, 0x2c, 0xa2, 0x70, 0xce, 0x46, 0x03, 0x2c, 0xa0, 0x91, 0x44, 0x34, 0xc5, 0x41, 0x83,
    0x60, 0xec, 0x74, 0x72, 0x16, 0x47, 0x53, 0x0b, 0x94, 0xc7, 0x2f, 0xea, 0x19, 0x38, 0xfa, 0x51,
    0x2f, 0x88, 0x98, 0xe0, 0x09, 0x4b, 0x9e, 0x16, 0xbf, 0xce, 0x53, 0x14, 0x73, 0x3c, 0x48, 0x8c,
    0x86, 0x43, 0x2b, 0xcb, 0x07, 0x74, 0x70, 0x57, 0x40, 0xb1, 0x72, 0xfd, 0xec, 0x53, 0x75, 0x3c,
    0x39, 0xd4, 0xca, 0xbc, 0xd2, 0xc1, 0x85, 0x31, 0x24, 0x46, 0x57, 0x0a, 0x0d, 0x3e, 0x56, 0x1d,
    0xa6, 0x12, 0x2d, 0xaa, 0xf4, 0xae, 0x34, 0xb2, 0x19, 0x6a, 0x5a, 0x47, 0xf8, 0xf9, 0x41, 0x7d,
    0x9a, 0x9b, 0xea, 0x9a, 0xac, 0xe4, 0x62, 0x26, 0x40, 0xe0, 0xc4, 0xd3, 0xd7, 0xab, 0x0c, 0x4a,
    0x97, 0x84, 0x28, 0xc6, 0xf0, 0x09, 0x88, 0x9f, 0xda, 0x55, 0xab, 0xa2, 0x48, 0x84, 0xd2, 0x66,
    0x66, 0xc2, 0x8c, 0x42, 0x05, 0x02, 0x58, 0xb1, 0xc1, 0xee, 0x62, 0xbf, 0xde, 0x25, 0x33, 0x92,
    0xfb, 0x75, 0xe3, 0x03, 0x37, 0x80, 0xfa, 0xb0, 0x35, 0x06, 0x18, 0xc7, 0x8b, 0xa3, 0xfd, 0x7c,
    0x0c, 0x07, 0x70, 0xc1, 0xf1, 0xc6, 0x2c, 0x7f, 0x32, 0x30, 0xdb, 0x59, 0xb8, 0x45, 0x1c, 0x0d,
    0xb1, 0x34, 0xbe, 0x5a, 0xa1, 0x08, 0x19, 0xf2, 0x95, 0xe2, 0xd8, 0x72, 0x93, 0x94, 0x0b, 0xc5,
    0xe2, 0x16, 0xc3, 0x93, 0x87, 0xdc, 0x79, 0x72, 0x85, 0x38, 0x72, 0x31, 0x6c, 0x62, 0x45, 0x67,
    0xb4, 0x75, 0xb6, 0x63, 0x8f, 0x91, 0xb8, 0x82, 0x24, 0xad, 0x24, 0x79, 0x1d, 0xa7, 0xc8, 0x83,
    0x4a, 0x94, 0x81, 0xcf, 0x99, 0x70, 0xd8, 0xd9, 0x2f, 0x35, 0x85, 0x5d, 0xb6, 0x01, 0x41, 0xef,
    0x72, 0x71, 0xba, 0xdb, 0x09, 0x19, 0xc1, 0x16, 0xc2, 0x91, 0xaf, 0xe8, 0x90, 0xa9, 0x41, 0x27,
    0x64, 0x76, 0x96, 0xc2, 0x6f, 0xcb, 0x78, 0x31, 0xb9, 0xc4, 0xa4, 0x9b, 0x58, 0xf0, 0xbc, 0x57,
    0x2c, 0x8a, 0xc5, 0x30, 0xf6, 0x0c, 0x2b, 0x43, 0x1f, 0x2d, 0x80, 0xa1, 0xfd, 0x37, 0x27, 0x5a,
    0x3c, 0xa7, 0x57, 0x3b, 0x0f, 0xbb, 0x31, 0x58, 0xac, 0x9b, 0x21, 0x59, 0xeb, 0x8e, 0xf9, 0x46,
    0x2a, 0x86, 0x6c, 0x54, 0x2e, 0xa2, 0x31, 0x03, 0xa4, 0x93, 0x48, 0x51, 0x59, 0xd0, 0x8c, 0x3d,
    0x85, 0x14, 0x1a, 0x32, 0xf2, 0x88, 0x8d, 0x9c, 0x71, 0x0b, 0x56, 0x7f, 0xbb, 0xa6, 0x0d, 0xc0,
    0xa6, 0xc2, 0xa2, 0x14, 0x73, 0xfd, 0x14, 0x53, 0x75, 0x97, 0x9f, 0x2d, 0x35, 0x71, 0x72, 0xca,
    0xa2, 0x25, 0x30, 0x7c, 0xc3, 0xfc, 0x0d, 0xa2, 0xf2, 0x2f, 0xa9, 0xc8, 0x90, 0x27, 0xa6, 0x82,
    0x81, 0x2c, 0x04, 0x31, 0x38, 0xb1, 0x5a, 0x0b, 0x24, 0xac, 0x94, 0x5f, 0x47, 0xe5, 0x2f, 0xc8,
    0x53, 0x7e, 0xde, 0xd5, 0x9e, 0xd9, 0x0b, 0x23, 0x1d, 0x54, 0xa4, 0xe6, 0x34, 0x69, 0xa8, 0x39,
    0x6f, 0x9b, 0x12, 0x60, 0x40, 0x60, 0xc8, 0x6e, 0xc7, 0x02, 0xa6, 0xa0, 0x7a, 0xbe, 0x31, 0x90,
    0x42, 0x1c, 0x6f, 0xc6, 0x75, 0x73, 0x96, 0x88, 0xad, 0xac, 0x15, 0xad, 0x29, 0xb4, 0x12, 0x5a,
    0xa8, 0x74, 0xba, 0x09, 0x6f, 0x1d, 0xcc, 0xaa, 0x8b, 0xa2, 0x79, 0x59, 0x61, 0x28, 0x37, 0x61,
    0x2c, 0x37, 0xf6, 0xae, 0x9a, 0x7c, 0x98, 0xad, 0xa7, 0x3a, 0xf2, 0x63, 0x10, 0xa5, 0x88, 0x7e,
    0xff, 0x9c, 0x89, 0xfc, 0xc1, 0x5b, 0x59, 0x45, 0xc3, 0xbb, 0xb7, 0xc3, 0x94, 0xb1, 0x7f, 0x2c,
    0x8c, 0x3f, 0xdb, 0x57, 0xc6, 0xf5, 0xd9, 0x18, 0x65, 0xe8, 0x73, 0x15, 0xf9, 0x96, 0xfd, 0x26,
    0x8a, 0x48, 0xb6, 0x8e, 0x5b, 0xd6, 0x07, 0x56, 0x77, 0x91, 0x2c, 0xdc, 0x3f, 0xa9, 0x52, 0x23,
    0xad, 0x6a, 0xbd, 0xa6, 0xa2, 0xc1, 0xdd, 0xf2, 0x34, 0xad, 0xfa, 0x17, 0x50, 0x06, 0x17, 0x66,
    0xa5, 0xa0, 0xe0, 0xf7, 0xcf, 0x65, 0xa3, 0xaa, 0x4f, 0xa5, 0xa2, 0xb6, 0x52, 0xae, 0x8e, 0x46,
    0xb4, 0x88, 0x3c, 0x82, 0x97, 0xfa, 0xc3, 0x08, 0x1b, 0x72, 0xbb, 0x65, 0x04, 0xc4, 0xb6, 0x22,
    0x8a, 0xf6, 0x96, 0x19, 0x65, 0x41, 0xa8, 0x4b, 0xc8, 0xb7, 0xd3, 0x92, 0xb7, 0x16, 0x86, 0x4e,
    0xd8, 0x67, 0xe6, 0x5a, 0x37, 0xa2, 0xac, 0x76, 0xfb, 0xc1, 0xbe, 0x2c, 0x24, 0xb6, 0x0b, 0x8b,
    0x3b, 0x2e, 0xa9, 0x8a, 0xef, 0xc5, 0x5c, 0x05, 0x77, 0xc8, 0xf2, 0x98, 0x9c, 0xbc, 0x82, 0x47,
    0xae, 0x67, 0x18, 0x08, 0xdc, 0x77, 0x78, 0xa3, 0x2a, 0x90, 0xa6, 0x92, 0xc4, 0xf2, 0xb3, 0xb5,
    0xb7, 0x71, 0x3c, 0x57, 0xcc, 0x58, 0x20, 0x55, 0xb5, 0xb9, 0x0a, 0x18, 0xaa, 0xcc, 0x14, 0xf4,
    0xcb, 0x38, 0xb4, 0x26, 0x44, 0x5b, 0x81, 0x50, 0x72, 0x8f, 0x24, 0x55, 0x7e, 0x1b, 0x20, 0x84,
    0x53, 0x57, 0xb7, 0xd6, 0x79, 0x36, 0xb1, 0x41, 0x5b, 0x34, 0xd2, 0xc2, 0xc1, 0x1c, 0xa7, 0xa2,
    0x98, 0x6b, 0xc3, 0xf2, 0x63, 0xf4, 0x55, 0x7e, 0x1d, 0xc4, 0x7e, 0xc7, 0xc2, 0x39, 0xb8, 0xd7,
    0x36, 0x60, 0x34, 0xc5, 0xde, 0x79, 0x18, 0x60, 0xf6, 0x88, 0xf5, 0xe0, 0x79, 0x07, 0xe7, 0x32,
    0x31, 0x0a, 0x2a, 0x85, 0xa2, 0x36, 0xfa, 0x8c, 0x22, 0x12, 0x99, 0xcd, 0x98, 0x96, 0xb1, 0xe5,
    0x0a, 0x80, 0xf6, 0xd1, 0x61, 0x19, 0xe1, 0xb5, 0xef, 0x6c, 0x02, 0xdc, 0x47, 0xbd, 0x76, 0x66,
    0x71, 0x6f, 0x1c, 0xa7, 0x26, 0x40, 0x53, 0x62, 0xa1, 0x02, 0xba, 0x78, 0xc9, 0xfa, 0xb6, 0x24,
    0x96, 0xe9, 0x8e, 0x30, 0x9b, 0x05, 0x1f, 0x10, 0xad, 0x11, 0x43, 0x63, 0x5a, 0x62, 0xa3, 0x17,
    0x52, 0xc3, 0x3c, 0x56, 0x77, 0x5a, 0xf7, 0x59, 0xff, 0x0b, 0x60, 0x84, 0x4b, 0x0f, 0x33, 0x2a,
    0x50, 0x14, 0xd9, 0x4e, 0xc0, 0x24, 0x7b, 0x7a, 0xb0, 0x08, 0xa2, 0x7c, 0x60, 0x26, 0x9b, 0x2b,
    0xe7, 0x01, 0xb7, 0x3b, 0xc5, 0x8c, 0x2f, 0x8c, 0x3d, 0xe0, 0xb0, 0x90, 0x29, 0xfc, 0xb5, 0x48,
    0x29, 0x33, 0xd6, 0xd4, 0xcd, 0x6f, 0xcb, 0xb2, 0x9b, 0x17, 0x30, 0xb2, 0xe8, 0x07, 0xf8, 0x81,
    0x8e, 0x28, 0x91, 0x6f, 0xda, 0xc0, 0x2e, 0x19, 0x77, 0x69, 0xf5, 0xcb, 0x08, 0x30, 0xcc, 0x85,
    0x05, 0x33, 0x74, 0x87, 0x80, 0x20, 0xa1, 0x50, 0x8e, 0x4b, 0xd0, 0x8f, 0xb0, 0xd3, 0xc9, 0xf3,
    0xd5, 0x54, 0x91, 0x24, 0x28, 0xb8, 0x29, 0xa5, 0x01, 0x5a, 0x6a, 0x5f, 0xa3, 0x58, 0x1c, 0xac,
    0x59, 0x4d, 0xa0, 0xa5, 0xe2, 0xa1, 0x73, 0xe5, 0xcb, 0x42, 0x2d, 0xf4, 0x29, 0x41, 0x6c, 0xa3,
    0x4e, 0xeb, 0x76, 0xef, 0xd1, 0x7d, 0x52, 0xf5, 0x1d, 0x5a, 0xe9, 0x2d, 0x6a, 0x10, 0x16, 0x0f,
    0x71, 0x45, 0xde, 0xd8, 0x8e, 0x4b, 0x2c, 0x38, 0x10, 0x82, 0x01, 0xd5, 0xc9, 0x60, 0x01, 0xf8,
    0xa6, 0x2c, 0x07, 0xc0, 0x53, 0x53, 0x78, 0xce, 0xf4, 0x3f, 0xb0, 0xbc, 0x9a, 0x39, 0xb7, 0x58,
    0x33, 0x79, 0x84, 0x83, 0x01, 0x07, 0x84, 0x21, 0x83, 0x08, 0xf5, 0x9c, 0x0e, 0x76, 0x26, 0x27,
    0xdc, 0x12, 0x3b, 0x56, 0x85, 0x6d, 0x68, 0x25, 0x4a, 0xe2, 0x2c, 0xcc, 0xc8, 0x92, 0x23, 0x78,
    0x93, 0x68, 0x04, 0x1c, 0xd1, 0x88, 0x7c, 0xad, 0xe2, 0xb1, 0x43, 0x28, 0x9a, 0x75, 0x41, 0xcf,
    0x0b, 0x50, 0x15, 0x1b, 0xf9, 0x1c, 0x90, 0x0c, 0x9e, 0xc8, 0x86, 0x5a, 0xb7, 0x4a, 0x28, 0x2a,
    0x52, 0x3c, 0x41, 0x06, 0x11, 0x9f, 0xe0, 0x35, 0x83, 0x73, 0x83, 0x31, 0x01, 0x7f, 0xa8, 0x79,
    0xb6, 0x50, 0x74, 0x4e, 0xf7, 0xc3, 0x5f, 0x86, 0x99, 0x6a, 0x5d, 0x22, 0xc0, 0xf2, 0x07, 0xbf,
    0x2c, 0x91, 0x71, 0x86, 0x71, 0x6e, 0x2d, 0xa7, 0xb2, 0xf3, 0x3b, 0x62, 0x35, 0x56, 0x39, 0x0e,
    0x46, 0x9a, 0x26, 0x58, 0xa0, 0xbf, 0x7b, 0x49, 0xdb, 0xb2, 0x86, 0x00, 0xc4, 0x27, 0x01, 0x70,
    0x60, 0xd6, 0x42, 0x72, 0x05, 0x13, 0xc8, 0x35, 0x5b, 0x11, 0x3c, 0xb7, 0x9d, 0x5c, 0x8b, 0x4d,
    0x0d, 0xf5, 0xad, 0xba, 0xa7, 0x66, 0xe1, 0x73, 0x19, 0x6c, 0x71, 0xac, 0x52, 0x51, 0x46, 0x04,
    0x52, 0x51, 0xea, 0x95, 0x04, 0x61, 0x98, 0x40, 0xde, 0xa5, 0x3b, 0x8e, 0x51, 0xc4, 0xe2, 0x32,
    0x80, 0x50, 0x31, 0xbd, 0x75, 0xdb, 0x9a, 0xbf, 0x23, 0x95, 0xf1, 0x5a, 0x4f, 0x7f, 0x64, 0x12,
    0x96, 0xb8, 0x5a, 0xf8, 0xba, 0x60, 0xdf, 0x32, 0x42, 0x4d, 0x68, 0xb8, 0xa8, 0x3a, 0x3b, 0xf0,
    0x83, 0x99, 0x06, 0xe3, 0x73, 0xd3, 0xb2, 0x89, 0x61, 0xb1, 0x8b, 0xd3, 0x7a, 0xc9, 0x3d, 0xb2,
    0x32, 0x8a, 0xbc, 0x03, 0x46, 0x5a, 0x1d, 0xb4, 0x67, 0x34, 0x31, 0xb4, 0xbc, 0x97, 0xf3, 0xb4,
    0xc9, 0xf9, 0x36, 0x4c, 0xa0, 0x47, 0x4a, 0x95, 0x4d, 0x03, 0x49, 0x5d, 0x72, 0x61, 0x9a, 0x71,
    0xcb, 0x12, 0x76, 0x40, 0x4d, 0x6d, 0xb0, 0xaf, 0xc2, 0x3a, 0x65, 0x81, 0x5a, 0x1f, 0xbe, 0x05,
    0x40, 0xca, 0x28, 0xc4, 0x11, 0xf7, 0x87, 0x00, 0xdc, 0x91, 0x64, 0x69, 0x75, 0x93, 0x65, 0xbc,
    0x25, 0x94, 0xbc, 0xdc, 0xb2, 0x17, 0xd6, 0xd0, 0x7c, 0xa5, 0x81, 0x84, 0xc0, 0x82, 0x98, 0x8a,
    0x12, 0x7e, 0x13, 0x56, 0xb5, 0x5a, 0x43, 0xb4, 0x0b, 0x20, 0x86, 0x94, 0xfc, 0xa6, 0xcc, 0x06,
    0x05, 0x88, 0xd5, 0xa0, 0x7f, 0x8b, 0x47, 0xf2, 0xb7, 0x83, 0x2d, 0xc8, 0xb6, 0x36, 0xa7, 0x6b,
    0x4a, 0xc2, 0xcc, 0xd0, 0x25, 0x13, 0xec, 0xb8, 0x4e, 0xa3, 0x72, 0x5f, 0x1e, 0xb3, 0x86, 0x6b,
    0x17, 0x36, 0xd9, 0x58, 0x6c, 0xf8, 0xa1, 0x79, 0xd6, 0x90, 0x32, 0x90, 0xc0, 0x99, 0xfb, 0x33,
    0x59, 0xef, 0x60, 0x69, 0x74, 0x94, 0xc3, 0xa2, 0x94, 0x7e, 0xf7, 0xf4, 0xc8, 0xe5, 0x3c, 0xba,
    0xf6, 0x58, 0xb1, 0xea, 0xe1, 0xbf, 0x89, 0x87, 0x73, 0x45, 0x00, 0x79, 0x4d, 0xfa, 0xbc, 0xc1,
    0x13, 0xbf, 0xc2, 0x7c, 0x25, 0x53, 0x79, 0x9f, 0xfa, 0xa3, 0x33, 0x70, 0x46, 0x17, 0xfa, 0x35,
    0x38, 0x6d, 0x61, 0x31, 0x08, 0x91, 0x69, 0x43, 0xf2, 0xac, 0xd6, 0x72, 0x9f, 0xd5, 0x85, 0x40,
    0x11, 0x9c, 0x10, 0x29, 0x94, 0xc2, 0xed, 0x16, 0xbb, 0x21, 0x83, 0x50, 0xe5, 0x28, 0x35, 0x16,
    0xe5, 0x68, 0xb8, 0x86, 0x95, 0xdc, 0x95, 0xbd, 0xb6, 0xb1, 0x6d, 0xf0, 0xf8, 0x4c, 0x03, 0xea,
    0xa7, 0x02, 0x17, 0x80, 0x98, 0xec, 0xa1, 0x28, 0x35, 0x19, 0xd3, 0x10, 0x85, 0x66, 0xf0, 0x18,
    0xcf, 0xd3, 0xa5, 0xa4, 0xc8, 0xcf, 0x88, 0xbb, 0x6f, 0x97, 0x34, 0x1d, 0x72, 0x88, 0xc1, 0x92,
    0xf4, 0x38, 0xcd, 0xa2, 0x80, 0xc9, 0x58, 0x7c, 0x10, 0x67, 0x3f, 0x3c, 0x4c, 0x56, 0x66, 0xb8,
    0x7a, 0x5b, 0x94, 0xb8, 0x9e, 0x14, 0x04, 0x95, 0x87, 0x38, 0x3b, 0x45, 0x8d, 0x62, 0xc6, 0x1c,
    0x6d, 0x65, 0xf6, 0x79, 0xb4, 0x74, 0xdb, 0xe5, 0x9e, 0x39, 0x3d, 0x2d, 0x30, 0x9e, 0xbf, 0x75,
    0x68, 0xa8, 0x74, 0xd2, 0x40, 0xed, 0xec, 0x5e, 0x3c, 0xfb, 0x16, 0x81, 0xf0, 0xb5, 0x78, 0xcc,
    0xbf, 0xf8, 0xa3, 0x8b, 0x69, 0xf0, 0x80, 0x50, 0xed, 0x08, 0x6f, 0x68, 0xda, 0x3c, 0xcc, 0xce,
    0x05, 0xa6, 0xfa, 0xdd, 0x84, 0xa1, 0x3a, 0x62, 0xf2, 0x49, 0x3c, 0x3e, 0xfd, 0xd6, 0xae, 0xd4,
];

/// BLAKE3 KDF context isolating per-case blinded absence commitment keys.
pub const BLINDED_ABSENCE_COMMITMENT_CONTEXT: &str =
    "mycelium-2252a-blinded-absence-commitment";

/// BLAKE3 KDF context deriving the per-report `18 U.S.C. § 2258A` blind salt from the ESP KEM shared secret.
pub const FRANKED_ESP_BLIND_SALT_CONTEXT: &str = "mycelium-2258a-esp-blind-salt";

/// BLAKE3 KDF context deriving the XChaCha20-Poly1305 content-encryption key from the ESP KEM shared secret.
pub const FRANKED_ESP_AEAD_KEY_CONTEXT: &str = "mycelium-2258a-esp-aead-key";

/// BLAKE3 KDF context deriving the key-committing Encryptment MAC key from the ESP KEM shared secret.
pub const FRANKED_ESP_MAC_KEY_CONTEXT: &str = "mycelium-2258a-esp-franking-mac-key";

/// Domain-separation prefix bound into [`FrankedEspReportEnvelope`] XChaCha20-Poly1305 AAD.
pub const FRANKED_ESP_AAD_DOMAIN: &[u8] = b"mycelium-2258a-esp-envelope-aad";

/// Domain-separation prefix bound into [`FrankedEspReportEnvelope::reporter_franking_tag`].
pub const FRANKED_ESP_TAG_DOMAIN: &[u8] = b"mycelium-2258a-esp-franking-tag";

/// Firewall routing track governing eligibility for `18 U.S.C. § 2258A` statutory ESP franking.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EspReportTrack {
    /// Track A: Statutory contraband (`18 U.S.C. § 2258A` CSAM / CSAE).
    StatutoryContraband = 0x01,
    /// Track B: Victim privacy & crisis (NCII, doxxing, self-harm).
    VictimPrivacyCrisis = 0x02,
    /// Track C: Content labeling & flood (untagged adult media, spam).
    ContentLabelingFlood = 0x03,
    /// Track D: Blind bridging tribunal (signed text transcripts only).
    BlindBridgingTribunal = 0x04,
}

impl EspReportTrack {
    /// Returns `true` if and only if this report belongs to [`Self::StatutoryContraband`].
    #[inline]
    #[must_use]
    pub const fn is_statutory_contraband(self) -> bool {
        matches!(self, Self::StatutoryContraband)
    }
}

/// Compute a hiding, collision-resistant 32-byte commitment to a withheld contraband
/// `bao_root` bound to `(entity_id, case_salt)` for `IntentionalAbsenceStub`.
///
/// Without `case_salt`, civilian tribunal jurors and blind relays gain zero transferable
/// content hash or CAS lookup capability (`18 U.S.C. § 2252A` firewall), while holding
/// `(bao_root, entity_id, case_salt)` allows deterministic constant-time verification.
#[must_use]
pub fn derive_blinded_absence_commitment(
    bao_root: &[u8; 32],
    entity_id: &[u8; 32],
    case_salt: &[u8; 32],
) -> [u8; 32] {
    let salt_key = Zeroizing::new(derive_key(BLINDED_ABSENCE_COMMITMENT_CONTEXT, case_salt));
    let mut transcript = Zeroizing::new([0u8; 96]);
    transcript[..32].copy_from_slice(bao_root);
    transcript[32..64].copy_from_slice(entity_id);
    transcript[64..96].copy_from_slice(case_salt);
    keyed_mac(&salt_key, &*transcript)
}

/// Verify a 32-byte [`derive_blinded_absence_commitment`] digest in constant time.
#[must_use]
pub fn verify_blinded_absence_commitment(
    bao_root: &[u8; 32],
    entity_id: &[u8; 32],
    case_salt: &[u8; 32],
    expected_commitment: &[u8; 32],
) -> bool {
    let actual = derive_blinded_absence_commitment(bao_root, entity_id, case_salt);
    bool::from(actual.ct_eq(expected_commitment))
}

/// Recipient-franked `18 U.S.C. § 2258A` statutory report envelope sealed strictly
/// to an external ESP / NCMEC `Suite 0x03` (`ML-KEM-1024 + Dirty Elligator2-X25519`)
/// public encapsulation key.
///
/// Zero plaintext identifiers (`entity_id`, `bao_root`, `author_root_id`) appear on the
/// outer envelope: `encrypted_payload` carries
/// `[nonce_24b || xchacha20_ciphertext(entity_id_32b || bao_root_32b || author_root_id_32b || metadata_cbor) || poly1305_tag_16b]`
/// (`>= 136 B`), `blinded_absence_commitment` binds `(bao_root, entity_id)` under a
/// KEM-derived blind salt opaque to third parties without `esp_kem_dk`, and
/// `reporter_franking_tag` provides a collision-resistant key-committing BLAKE3
/// Encryptment tag defeating Poly1305 key-collision ("invisible salamanders") attacks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrankedEspReportEnvelope {
    pub blinded_absence_commitment: [u8; 32],
    pub reporter_franking_tag: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub encrypted_payload: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
}

impl FrankedEspReportEnvelope {
    /// Encode this envelope as canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out).map_err(|e| {
            CryptoError::SerializationError(format!("FrankedEspReportEnvelope CBOR encode: {e}"))
        })?;
        Ok(out)
    }

    /// Decode a [`FrankedEspReportEnvelope`] from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CryptoError> {
        ciborium::from_reader(bytes).map_err(|e| {
            CryptoError::SerializationError(format!("FrankedEspReportEnvelope CBOR decode: {e}"))
        })
    }
}

/// Authenticated and decrypted `18 U.S.C. § 2258A` report opened by the ESP keyholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedFrankedEspReport {
    pub entity_id: [u8; 32],
    pub bao_root: [u8; 32],
    pub author_root_id: [u8; 32],
    pub reporter_franking_tag: [u8; 32],
    pub metadata_cbor: Zeroizing<Vec<u8>>,
}

fn os_chacha_rng() -> Result<ChaCha20Rng, CryptoError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    SysRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| CryptoError::RngFailure)?;
    Ok(ChaCha20Rng::from_seed(*seed))
}

fn build_franking_transcript(
    esp_kem_ek: &[u8],
    blinded_absence_commitment: &[u8; 32],
    entity_id: &[u8; 32],
    bao_root: &[u8; 32],
    author_root_id: &[u8; 32],
    metadata_cbor: &[u8],
) -> Zeroizing<Vec<u8>> {
    let cap = FRANKED_ESP_TAG_DOMAIN.len()
        + 1
        + 8
        + esp_kem_ek.len()
        + 32 * 4
        + 8
        + metadata_cbor.len();
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    buf.extend_from_slice(FRANKED_ESP_TAG_DOMAIN);
    buf.push(SuiteId::MlKem1024MlDsa87.as_byte());
    buf.extend_from_slice(&(esp_kem_ek.len() as u64).to_le_bytes());
    buf.extend_from_slice(esp_kem_ek);
    buf.extend_from_slice(blinded_absence_commitment);
    buf.extend_from_slice(entity_id);
    buf.extend_from_slice(bao_root);
    buf.extend_from_slice(author_root_id);
    buf.extend_from_slice(&(metadata_cbor.len() as u64).to_le_bytes());
    buf.extend_from_slice(metadata_cbor);
    buf
}

fn build_franked_esp_aad(
    esp_kem_ek: &[u8],
    kem_ciphertext: &[u8],
    blinded_absence_commitment: &[u8; 32],
    reporter_franking_tag: &[u8; 32],
) -> Vec<u8> {
    let cap = FRANKED_ESP_AAD_DOMAIN.len()
        + 1
        + 8
        + esp_kem_ek.len()
        + 8
        + kem_ciphertext.len()
        + 32 * 2;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(FRANKED_ESP_AAD_DOMAIN);
    aad.push(SuiteId::MlKem1024MlDsa87.as_byte());
    aad.extend_from_slice(&(esp_kem_ek.len() as u64).to_le_bytes());
    aad.extend_from_slice(esp_kem_ek);
    aad.extend_from_slice(&(kem_ciphertext.len() as u64).to_le_bytes());
    aad.extend_from_slice(kem_ciphertext);
    aad.extend_from_slice(blinded_absence_commitment);
    aad.extend_from_slice(reporter_franking_tag);
    aad
}

/// Seal a recipient-franked `18 U.S.C. § 2258A` statutory report strictly to `esp_kem_ek`
/// (`Suite 0x03`, `1,600 B`) using OS CSPRNG randomness.
pub fn seal_franked_esp_report(
    esp_kem_ek: &[u8],
    track: EspReportTrack,
    entity_id: &[u8; 32],
    bao_root: &[u8; 32],
    author_root_id: &[u8; 32],
    metadata_cbor: &[u8],
) -> Result<FrankedEspReportEnvelope, CryptoError> {
    let mut rng = os_chacha_rng()?;
    seal_franked_esp_report_with_rng(
        esp_kem_ek,
        track,
        entity_id,
        bao_root,
        author_root_id,
        metadata_cbor,
        &mut rng,
    )
}

/// Seal a recipient-franked `18 U.S.C. § 2258A` statutory report strictly to `esp_kem_ek`
/// (`Suite 0x03`, `1,600 B`) using caller-supplied cryptographic randomness `rng`.
pub fn seal_franked_esp_report_with_rng<R: CryptoRng + ?Sized>(
    esp_kem_ek: &[u8],
    track: EspReportTrack,
    entity_id: &[u8; 32],
    bao_root: &[u8; 32],
    author_root_id: &[u8; 32],
    metadata_cbor: &[u8],
    rng: &mut R,
) -> Result<FrankedEspReportEnvelope, CryptoError> {
    let track_ok = track.is_statutory_contraband();
    if !validate_franked_esp_envelope_bounds_kernel(
        SUITE03_KEM_WIRE_LEN,
        FRANKED_ESP_MIN_AEAD_LEN,
        track_ok,
    ) {
        return Err(CryptoError::FrankingError(
            "non-statutory report track prohibited from 18 U.S.C. § 2258A ESP franking",
        ));
    }
    if esp_kem_ek.len() != SUITE03_KEM_WIRE_LEN {
        return Err(CryptoError::InvalidPublicKeyLength {
            expected: SUITE03_KEM_WIRE_LEN,
            got: esp_kem_ek.len(),
        });
    }

    let mut encaps_seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *encaps_seed);
    let (kem_ciphertext, ss) =
        Suite03MlKem1024MlDsa87.kem_encaps_deterministic(esp_kem_ek, &encaps_seed)?;

    let blind_salt = Zeroizing::new(derive_key(FRANKED_ESP_BLIND_SALT_CONTEXT, &ss.0));
    let aead_key = Zeroizing::new(derive_key(FRANKED_ESP_AEAD_KEY_CONTEXT, &ss.0));
    let franking_mac_key = Zeroizing::new(derive_key(FRANKED_ESP_MAC_KEY_CONTEXT, &ss.0));

    let blinded_absence_commitment =
        derive_blinded_absence_commitment(bao_root, entity_id, &blind_salt);

    let franking_transcript = build_franking_transcript(
        esp_kem_ek,
        &blinded_absence_commitment,
        entity_id,
        bao_root,
        author_root_id,
        metadata_cbor,
    );
    let reporter_franking_tag = keyed_mac(&franking_mac_key, &franking_transcript);

    let mut inner_plaintext =
        Zeroizing::new(Vec::with_capacity(FRANKED_ESP_INNER_HEADER_LEN + metadata_cbor.len()));
    inner_plaintext.extend_from_slice(entity_id);
    inner_plaintext.extend_from_slice(bao_root);
    inner_plaintext.extend_from_slice(author_root_id);
    inner_plaintext.extend_from_slice(metadata_cbor);

    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = build_franked_esp_aad(
        esp_kem_ek,
        &kem_ciphertext,
        &blinded_absence_commitment,
        &reporter_franking_tag,
    );
    let ct_and_tag = xchacha20_poly1305_encrypt(&aead_key, &nonce, &aad, &inner_plaintext)?;

    let mut encrypted_payload = Vec::with_capacity(XCHACHA_NONCE_LEN + ct_and_tag.len());
    encrypted_payload.extend_from_slice(&nonce);
    encrypted_payload.extend_from_slice(&ct_and_tag);

    if !validate_franked_esp_envelope_bounds_kernel(
        kem_ciphertext.len(),
        encrypted_payload.len(),
        track_ok,
    ) {
        return Err(CryptoError::FrankingError(
            "sealed ESP franking envelope failed verified KEM/AEAD bounds check",
        ));
    }

    Ok(FrankedEspReportEnvelope {
        blinded_absence_commitment,
        reporter_franking_tag,
        encrypted_payload,
        kem_ciphertext,
    })
}

/// Decapsulate, authenticate, and verify both the blinded absence commitment and the
/// key-committing BLAKE3 Encryptment tag of a [`FrankedEspReportEnvelope`] in constant time
/// using the `18 U.S.C. § 2258A` ESP's `Suite 0x03` keypair.
pub fn open_franked_esp_report(
    envelope: &FrankedEspReportEnvelope,
    esp_kem_dk: &[u8],
    esp_kem_ek: &[u8],
) -> Result<OpenedFrankedEspReport, CryptoError> {
    if esp_kem_ek.len() != SUITE03_KEM_WIRE_LEN {
        return Err(CryptoError::InvalidPublicKeyLength {
            expected: SUITE03_KEM_WIRE_LEN,
            got: esp_kem_ek.len(),
        });
    }
    if !validate_franked_esp_envelope_bounds_kernel(
        envelope.kem_ciphertext.len(),
        envelope.encrypted_payload.len(),
        EspReportTrack::StatutoryContraband.is_statutory_contraband(),
    ) {
        if envelope.kem_ciphertext.len() != SUITE03_KEM_WIRE_LEN {
            return Err(CryptoError::InvalidCiphertextLength {
                expected: SUITE03_KEM_WIRE_LEN,
                got: envelope.kem_ciphertext.len(),
            });
        }
        return Err(CryptoError::AeadFailure);
    }

    let ss =
        Suite03MlKem1024MlDsa87.kem_decaps(esp_kem_dk, esp_kem_ek, &envelope.kem_ciphertext)?;
    let blind_salt = Zeroizing::new(derive_key(FRANKED_ESP_BLIND_SALT_CONTEXT, &ss.0));
    let aead_key = Zeroizing::new(derive_key(FRANKED_ESP_AEAD_KEY_CONTEXT, &ss.0));
    let franking_mac_key = Zeroizing::new(derive_key(FRANKED_ESP_MAC_KEY_CONTEXT, &ss.0));

    let (nonce_slice, ct_and_tag) = envelope.encrypted_payload.split_at(XCHACHA_NONCE_LEN);
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);

    let aad = build_franked_esp_aad(
        esp_kem_ek,
        &envelope.kem_ciphertext,
        &envelope.blinded_absence_commitment,
        &envelope.reporter_franking_tag,
    );
    let inner_plaintext =
        xchacha20_poly1305_decrypt_zeroizing(&aead_key, &nonce, &aad, ct_and_tag)?;
    if inner_plaintext.len() < FRANKED_ESP_INNER_HEADER_LEN {
        return Err(CryptoError::AeadFailure);
    }

    let mut entity_id = [0u8; 32];
    entity_id.copy_from_slice(&inner_plaintext[..32]);
    let mut bao_root = [0u8; 32];
    bao_root.copy_from_slice(&inner_plaintext[32..64]);
    let mut author_root_id = [0u8; 32];
    author_root_id.copy_from_slice(&inner_plaintext[64..96]);
    let metadata_cbor = Zeroizing::new(inner_plaintext[FRANKED_ESP_INNER_HEADER_LEN..].to_vec());

    let commitment_ok = verify_blinded_absence_commitment(
        &bao_root,
        &entity_id,
        &blind_salt,
        &envelope.blinded_absence_commitment,
    );
    let franking_transcript = build_franking_transcript(
        esp_kem_ek,
        &envelope.blinded_absence_commitment,
        &entity_id,
        &bao_root,
        &author_root_id,
        &metadata_cbor,
    );
    let tag_ok = verify_keyed_mac(
        &franking_mac_key,
        &franking_transcript,
        &envelope.reporter_franking_tag,
    );
    if !commitment_ok || !tag_ok {
        return Err(CryptoError::MacVerificationFailed);
    }

    Ok(OpenedFrankedEspReport {
        entity_id,
        bao_root,
        author_root_id,
        reporter_franking_tag: envelope.reporter_franking_tag,
        metadata_cbor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecvrf::{EcvrfKeypair, ecvrf_verify};

    #[test]
    fn juror_draft_ticket_roundtrip_cbor_and_domain_separation() {
        let kp = EcvrfKeypair::from_device_master_seed(&[0x31u8; 32]);
        let case_a = [0xA1u8; 32];
        let case_b = [0xB2u8; 32];

        let t_r0 = prove_juror_draft_ticket(&kp, &case_a, 0).unwrap();
        let t_r0_dup = prove_juror_draft_ticket(&kp, &case_a, 0).unwrap();
        let t_r1 = prove_juror_draft_ticket(&kp, &case_a, 1).unwrap();
        let t_r2 = prove_juror_draft_ticket(&kp, &case_a, 2).unwrap();
        let t_other_case = prove_juror_draft_ticket(&kp, &case_b, 0).unwrap();

        assert_eq!(t_r0, t_r0_dup);
        assert_ne!(t_r0.vrf_proof, t_r1.vrf_proof);
        assert_ne!(t_r1.vrf_proof, t_r2.vrf_proof);
        assert_ne!(t_r0.vrf_proof, t_other_case.vrf_proof);

        // Underlying ECVRF proof is domain-separated under TRIBUNAL_ECVRF_DRAFT_DOMAIN.
        let alpha0 = build_juror_draft_alpha(&case_a, 0);
        assert_eq!(&alpha0[..TRIBUNAL_ECVRF_DRAFT_DOMAIN.len()], TRIBUNAL_ECVRF_DRAFT_DOMAIN);
        let beta0 = ecvrf_verify(&t_r0.juror_vrf_pk, &alpha0, &t_r0.vrf_proof).unwrap();
        assert_eq!(vrf_hash_to_rank_score_u64(&beta0), t_r0.rank_score_u64);

        let tau_floor = 1u64 << 28;
        let verified_rank =
            verify_juror_draft_ticket(&t_r0, 4, tau_floor, tau_floor, t_r0.rank_score_u64).unwrap();
        assert_eq!(verified_rank, t_r0.rank_score_u64);
        assert_eq!(
            verify_juror_draft_ticket(&t_r2, 7, tau_floor + 500, tau_floor, u64::MAX).unwrap(),
            t_r2.rank_score_u64
        );

        let cbor = t_r0.to_cbor().unwrap();
        let decoded = JurorDraftTicket::from_cbor(&cbor).unwrap();
        assert_eq!(decoded, t_r0);
    }

    #[test]
    fn juror_draft_ticket_enforces_4hop_tau_floor_round_cap_and_cutoff() {
        let kp = EcvrfKeypair::from_device_master_seed(&[0x42u8; 32]);
        let case_id = [0xC3u8; 32];
        let tau_floor = 500_000u64;

        // Close social-graph neighbors (0 = self, 1 = friend, 2 = FoAF, 3 = 3-hop) rejected across ALL rounds.
        for round in 0u8..=4u8 {
            let ticket = prove_juror_draft_ticket(&kp, &case_id, round).unwrap();
            for close_hops in 0u8..4u8 {
                assert!(matches!(
                    verify_juror_draft_ticket(&ticket, close_hops, tau_floor * 2, tau_floor, u64::MAX),
                    Err(CryptoError::JurorDraftIneligible(_))
                ));
            }
        }

        // Valid d = 4 ticket rejected when juror_tau_q32 < min_tau_q32.
        let valid_t = prove_juror_draft_ticket(&kp, &case_id, 1).unwrap();
        assert!(matches!(
            verify_juror_draft_ticket(&valid_t, 4, tau_floor - 1, tau_floor, u64::MAX),
            Err(CryptoError::JurorDraftIneligible(_))
        ));

        // panel_round > 2 (beyond Wald SPRT J_2 = 23) rejected even with valid ECVRF proof & d >= 4.
        for bad_round in [3u8, 4, 10, 255] {
            let round_t = prove_juror_draft_ticket(&kp, &case_id, bad_round).unwrap();
            assert!(matches!(
                verify_juror_draft_ticket(&round_t, 5, tau_floor * 2, tau_floor, u64::MAX),
                Err(CryptoError::JurorDraftIneligible(_))
            ));
        }

        // Rank score exceeding cutoff rejected.
        if valid_t.rank_score_u64 > 0 {
            assert!(matches!(
                verify_juror_draft_ticket(
                    &valid_t,
                    4,
                    tau_floor,
                    tau_floor,
                    valid_t.rank_score_u64 - 1,
                ),
                Err(CryptoError::JurorDraftIneligible(_))
            ));
        }

        // Forged rank_score_u64 claim rejected with VrfVerificationFailed.
        let mut forged_rank = valid_t.clone();
        forged_rank.rank_score_u64 = valid_t.rank_score_u64.wrapping_sub(1);
        assert_eq!(
            verify_juror_draft_ticket(&forged_rank, 4, tau_floor, tau_floor, u64::MAX),
            Err(CryptoError::VrfVerificationFailed)
        );
    }

    #[test]
    fn blinded_absence_commitment_collision_resistance_and_verification() {
        let bao_a = [0x11u8; 32];
        let bao_b = [0x12u8; 32];
        let eid_a = [0x21u8; 32];
        let eid_b = [0x22u8; 32];
        let salt_a = [0x31u8; 32];
        let salt_b = [0x32u8; 32];

        let c_base = derive_blinded_absence_commitment(&bao_a, &eid_a, &salt_a);
        assert!(verify_blinded_absence_commitment(&bao_a, &eid_a, &salt_a, &c_base));
        assert_ne!(c_base, bao_a);
        assert_ne!(c_base, *blake3::hash(&bao_a).as_bytes());

        // Sensitivity to every single input (bao_root, entity_id, case_salt) and argument order.
        assert_ne!(derive_blinded_absence_commitment(&bao_b, &eid_a, &salt_a), c_base);
        assert_ne!(derive_blinded_absence_commitment(&bao_a, &eid_b, &salt_a), c_base);
        assert_ne!(derive_blinded_absence_commitment(&bao_a, &eid_a, &salt_b), c_base);
        assert_ne!(derive_blinded_absence_commitment(&eid_a, &bao_a, &salt_a), c_base);

        assert!(!verify_blinded_absence_commitment(&bao_b, &eid_a, &salt_a, &c_base));
        assert!(!verify_blinded_absence_commitment(&bao_a, &eid_b, &salt_a, &c_base));
        assert!(!verify_blinded_absence_commitment(&bao_a, &eid_a, &salt_b, &c_base));
    }

    #[test]
    fn franked_esp_report_seal_open_track_gate_and_tamper_rejection() {
        let pinned_sealed = seal_franked_esp_report(
            &PINNED_STATUTORY_ESP_KEM_EK,
            EspReportTrack::StatutoryContraband,
            &[0x11u8; 32],
            &[0x22u8; 32],
            &[0x33u8; 32],
            b"\xa1dtest\xf5",
        )
        .unwrap();
        assert_eq!(pinned_sealed.kem_ciphertext.len(), SUITE03_KEM_WIRE_LEN);
        let (esp_ek, esp_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x7Au8; 64]).unwrap();
        let (wrong_ek, wrong_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x7Bu8; 64]).unwrap();
        let entity_id = [0xAAu8; 32];
        let bao_root = [0xBBu8; 32];
        let author_root_id = [0xCCu8; 32];
        let metadata_cbor = b"\xa2dtrackaAdts\x1a676a0000";

        // Non-statutory tracks must fail closed immediately.
        for forbidden_track in [
            EspReportTrack::VictimPrivacyCrisis,
            EspReportTrack::ContentLabelingFlood,
            EspReportTrack::BlindBridgingTribunal,
        ] {
            assert!(matches!(
                seal_franked_esp_report(
                    &esp_ek,
                    forbidden_track,
                    &entity_id,
                    &bao_root,
                    &author_root_id,
                    metadata_cbor,
                ),
                Err(CryptoError::FrankingError(_))
            ));
        }

        let mut rng = ChaCha20Rng::from_seed([0x55u8; 32]);
        let env = seal_franked_esp_report_with_rng(
            &esp_ek,
            EspReportTrack::StatutoryContraband,
            &entity_id,
            &bao_root,
            &author_root_id,
            metadata_cbor,
            &mut rng,
        )
        .unwrap();
        assert_eq!(env.kem_ciphertext.len(), SUITE03_KEM_WIRE_LEN);
        assert_eq!(
            env.encrypted_payload.len(),
            FRANKED_ESP_MIN_AEAD_LEN + metadata_cbor.len()
        );
        // Zero plaintext identifiers appear in the serialized CBOR envelope.
        let env_cbor = env.to_cbor().unwrap();
        assert!(!env_cbor.windows(32).any(|w| w == entity_id || w == bao_root || w == author_root_id));
        assert_ne!(env.blinded_absence_commitment, bao_root);
        assert_ne!(env.blinded_absence_commitment, *blake3::hash(&bao_root).as_bytes());

        // CBOR roundtrip + ESP decapsulation roundtrip.
        let env_decoded = FrankedEspReportEnvelope::from_cbor(&env_cbor).unwrap();
        assert_eq!(env_decoded, env);

        let opened = open_franked_esp_report(&env_decoded, &esp_dk, &esp_ek).unwrap();
        assert_eq!(opened.entity_id, entity_id);
        assert_eq!(opened.bao_root, bao_root);
        assert_eq!(opened.author_root_id, author_root_id);
        assert_eq!(opened.reporter_franking_tag, env.reporter_franking_tag);
        assert_eq!(opened.metadata_cbor.as_slice(), metadata_cbor);

        // Empty metadata payload satisfies the exact 136 B (24 + 96 + 16) minimum bound.
        let empty_env = seal_franked_esp_report(
            &esp_ek,
            EspReportTrack::StatutoryContraband,
            &entity_id,
            &bao_root,
            &author_root_id,
            b"",
        )
        .unwrap();
        assert_eq!(empty_env.encrypted_payload.len(), FRANKED_ESP_MIN_AEAD_LEN);
        assert_eq!(
            open_franked_esp_report(&empty_env, &esp_dk, &esp_ek)
                .unwrap()
                .metadata_cbor
                .as_slice(),
            b""
        );

        // Wrong ESP decapsulation key or wrong ESP public key must fail closed.
        assert_eq!(
            open_franked_esp_report(&env, &wrong_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );
        assert_eq!(
            open_franked_esp_report(&env, &esp_dk, &wrong_ek),
            Err(CryptoError::AeadFailure)
        );

        // Tampering with ANY AAD-bound outer field, KEM ciphertext, or AEAD ciphertext fails closed.
        let mut bad_commit = env.clone();
        bad_commit.blinded_absence_commitment[0] ^= 1;
        assert_eq!(
            open_franked_esp_report(&bad_commit, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );

        let mut bad_tag = env.clone();
        bad_tag.reporter_franking_tag[7] ^= 1;
        assert_eq!(
            open_franked_esp_report(&bad_tag, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );

        let mut bad_kem = env.clone();
        bad_kem.kem_ciphertext[100] ^= 1;
        assert_eq!(
            open_franked_esp_report(&bad_kem, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );

        let mut bad_aead = env.clone();
        bad_aead.encrypted_payload[30] ^= 1;
        assert_eq!(
            open_franked_esp_report(&bad_aead, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );

        // Truncated KEM ciphertext (< 1600 B) and truncated AEAD payload (< 136 B) fail closed via verified kernel.
        let mut trunc_kem = env.clone();
        trunc_kem.kem_ciphertext.pop();
        assert_eq!(
            open_franked_esp_report(&trunc_kem, &esp_dk, &esp_ek),
            Err(CryptoError::InvalidCiphertextLength {
                expected: SUITE03_KEM_WIRE_LEN,
                got: SUITE03_KEM_WIRE_LEN - 1,
            })
        );

        let mut trunc_aead = empty_env;
        trunc_aead.encrypted_payload.pop();
        assert_eq!(
            open_franked_esp_report(&trunc_aead, &esp_dk, &esp_ek),
            Err(CryptoError::AeadFailure)
        );
    }
}
