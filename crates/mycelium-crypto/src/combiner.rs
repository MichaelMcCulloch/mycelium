// SPDX-License-Identifier: AGPL-3.0-or-later
//! IRTF CFRG UniversalCombiner (`draft-irtf-cfrg-hybrid-kems-11` UG framework).

use sha3::{Digest, Sha3_256};

/// UniversalCombiner suite label for Suite `0x01` (FrodoKEM-1344-SHAKE + X25519).
pub const SUITE01_KEM_LABEL: &[u8] = b"MYC1-UG-FRODO1344SHAKE-X25519";

/// UniversalCombiner suite label for Suite `0x02` (HQC-256 + X25519).
pub const SUITE02_KEM_LABEL: &[u8] = b"MYC1-UG-HQC256-X25519";

/// UniversalCombiner suite label for Suite `0x03` (ML-KEM-1024 + X25519).
pub const SUITE03_KEM_LABEL: &[u8] = b"MYC1-UG-MLKEM1024-X25519";

/// Combine post-quantum and classical Diffie-Hellman shared secrets, ciphertexts,
#[must_use]
pub fn universal_combine(
    ss_pq: &[u8],
    ss_t: &[u8; 32],
    ct_pq: &[u8],
    ct_t_decoded_pt: &[u8; 32],
    ek_pq: &[u8],
    ek_t_decoded_pt: &[u8; 32],
    suite_label: &[u8],
) -> [u8; 32] {
    assert!(
        crate::verified_crypto::check_combiner_domain_bounds(
            ss_t.len(),
            ct_t_decoded_pt.len(),
            ek_t_decoded_pt.len(),
            suite_label.len(),
        ),
        "UniversalCombiner domain invariants violated"
    );
    let mut hasher = Sha3_256::new();
    hasher.update(ss_pq);
    hasher.update(ss_t);
    hasher.update(ct_pq);
    hasher.update(ct_t_decoded_pt);
    hasher.update(ek_pq);
    hasher.update(ek_t_decoded_pt);
    hasher.update(suite_label);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
