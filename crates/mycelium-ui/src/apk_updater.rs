//! Five-Lock Socialized Universal APK Update Policy Validator (`Suite 0x01` Council + 4-Axis Witness Quorum) and Atomic Pre-Update Snapshot Migration Engine.
//!
//! `16 KiB` `MYCBAO11` Bao chunk slicing and Merkle verification are delegated to the unified
//! application-blind Bao transfer primitives (`crate::mycblob` / `crate::fabric::transfer`).
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use mycelium_crypto::symmetric::{xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt};
use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2, Suite03MlKem1024MlDsa87};
use rand_core::{TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use crate::error::UiError;
pub use mycelium_vault::{
    MYCBAO11_CHUNK_GROUP_BYTES, MYCBAO11_CHUNK_GROUP_BYTES as APK_BAO_CHUNK_GROUP_BYTES,
    MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC, MYCBAO11_MAX_TOTAL_LEN,
};
use crate::mycblob::{
    compute_mycb_root_and_outboard, extract_mycb_chunk_slice, verify_mycb_chunk_slice,
};
pub use crate::verified_client_fsm::{
    APK_FSM_MAX_VERSIONS, APK_FSM_MAX_WITNESSES_PER_VER, Apk5LockInstallPermit,
    VerifiedApk5LockMachine,
};
pub use crate::verified_kernels::{
    MIN_SUITE01_RELEASE_SIGS_KERNEL as MIN_SUITE01_RELEASE_SIGS, authorize_apk_install_scalar,
    peers_are_4axis_disjoint_raw, u8_array8_disjoint, u8_array32_disjoint,
};
use crate::verified_kernels::{
    MAX_APK_SIZE_BYTES_KERNEL, MBML_RECIPROCAL_ONE_Q16 as MBML_RECIPROCAL_ONE_Q16_KERNEL,
    TAU_APEX_SEEDER_Q32 as TAU_APEX_SEEDER_Q32_KERNEL,
    TAU_APK_WITNESS_Q32 as TAU_APK_WITNESS_Q32_KERNEL, decide_transactional_apk_migration,
    is_apk_equivocation_pair_kernel,
};
/// Minimum `Q0.32` EigenTrust score for an APK Checksum Witness (`0.1800`, strictly `> TAU_TRUSTED_Q32`).
pub const TAU_APK_WITNESS_Q32: u32 = TAU_APK_WITNESS_Q32_KERNEL;
/// Minimum `Q0.32` EigenTrust score for an APK Apex Seeder (`0.2500`).
pub const TAU_APEX_SEEDER_Q32: u32 = TAU_APEX_SEEDER_Q32_KERNEL;
/// Minimum `Q16.16` MBML bilateral reciprocity ratio (`1.00x`) required for an Apex Seeder.
pub const MBML_RECIPROCAL_ONE_Q16: u32 = MBML_RECIPROCAL_ONE_Q16_KERNEL;
/// Maximum APK artifact size (`96 MiB`).
pub const MAX_APK_SIZE_BYTES: u64 = MAX_APK_SIZE_BYTES_KERNEL;
/// Required number of non-overlapping checksum witnesses (`1 Apex Seeder + 3 Witnesses = 4 branches`).
pub const MIN_DISJOINT_WITNESSES: usize = 3;
/// Total independent branches required (`1 + MIN_DISJOINT_WITNESSES = 4`).
pub const REQUIRED_QUORUM_BRANCHES: usize = 1 + MIN_DISJOINT_WITNESSES;
/// Domain separation context for `Suite 0x01` APK release manifest signatures.
pub const APK_RELEASE_SIG_CTX: &[u8] = b"MYCELIUM-APK-RELEASE-MANIFEST-SUITE01-V1";
/// Domain separation context for `Suite 0x03` APK checksum witness attestations.
pub const APK_WITNESS_SIG_CTX: &[u8] = b"MYCELIUM-APK-CHECKSUM-WITNESS-SUITE03-V1";
/// Canonical Android application ID for Mycelium.
pub const APK_APPLICATION_ID: &str = "com.mycelium.app";
/// Current local profile schema version.
pub const CURRENT_APK_SCHEMA_VERSION: u32 = 1;
fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    core::hint::black_box(a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

/// Offline `Suite 0x01` (`SLH-DSA-SHA2-256f + Ed25519`) release council signature share.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Suite01CouncilSignature {
    /// Council member index in `0..3` (distinct indices required).
    pub key_index: u8,
    /// Composite `Suite 0x01` signature bytes.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Sovereign APK release manifest signed by `>= 2-of-3` offline `Suite 0x01` release council keys.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkReleaseManifest {
    /// Android `applicationId` (must equal `"com.mycelium.app"`).
    pub application_id: String,
    /// Monotonically increasing Android `versionCode`.
    pub version_code: u64,
    /// Minimum supported Android API level (`24`).
    pub min_sdk: u32,
    /// Target Android API level (`37`).
    pub target_sdk: u32,
    /// Exact APK byte length (`<= 96 MiB`).
    pub apk_size_bytes: u64,
    /// Full-file `SHA-256` digest of the APK.
    pub apk_sha256: [u8; 32],
    /// `16 KiB` (`chunk_log = 4`) BLAKE3 Bao Merkle root of the APK.
    pub apk_bao_root: [u8; 32],
    /// Pinned Android APK signing certificate `SHA-256` digest.
    pub signing_cert_sha256: [u8; 32],
    /// Minimum local profile schema version supported by this release (`1`).
    pub min_schema_version: u32,
    /// Human-readable release notes.
    pub release_notes: String,
    /// `2-of-3` offline `Suite 0x01` release council signatures.
    pub council_signatures: Vec<Suite01CouncilSignature>,
}

impl ApkReleaseManifest {
    /// Deterministic domain-separated byte encoding of all manifest fields excluding `council_signatures`.
    #[must_use]
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.release_notes.len());
        out.extend_from_slice(b"MYCELIUM-APK-RELEASE-MANIFEST-V1\0");
        push_len_prefixed_str(&mut out, &self.application_id);
        out.extend_from_slice(&self.version_code.to_le_bytes());
        out.extend_from_slice(&self.min_sdk.to_le_bytes());
        out.extend_from_slice(&self.target_sdk.to_le_bytes());
        out.extend_from_slice(&self.apk_size_bytes.to_le_bytes());
        out.extend_from_slice(&self.apk_sha256);
        out.extend_from_slice(&self.apk_bao_root);
        out.extend_from_slice(&self.signing_cert_sha256);
        out.extend_from_slice(&self.min_schema_version.to_le_bytes());
        push_len_prefixed_str(&mut out, &self.release_notes);
        out
    }

    /// Sign this manifest with offline `Suite 0x01` council key `key_index` (`0..3`).
    pub fn sign_with_council_key(&mut self, key_index: u8, suite01_sk: &[u8]) -> Result<(), UiError> {
        if key_index >= 3 {
            return Err(UiError::InvalidIpcRequest(format!(
                "council key_index {key_index} out of bounds (expected 0..3)"
            )));
        }
        let msg = self.canonical_signing_bytes();
        let signature = Suite01Frodo1344SlhSha2.sig_sign(suite01_sk, &msg, APK_RELEASE_SIG_CTX)?;
        self.council_signatures.retain(|existing| existing.key_index != key_index);
        self.council_signatures.push(Suite01CouncilSignature { key_index, signature });
        Ok(())
    }

    /// Verify `>= MIN_SUITE01_RELEASE_SIGS` (`2`) distinct valid `Suite 0x01` council signatures.
    pub fn verify_council_threshold(&self, council_vks: &[Vec<u8>; 3]) -> Result<usize, UiError> {
        let msg = self.canonical_signing_bytes();
        let mut seen = [false; 3];
        let mut valid_count = 0usize;
        for sig in &self.council_signatures {
            let idx = usize::from(sig.key_index);
            if idx >= 3 {
                return Err(UiError::InvalidIpcRequest(format!(
                    "council signature key_index {} out of bounds",
                    sig.key_index
                )));
            }
            if seen[idx] {
                return Err(UiError::InvalidIpcRequest(format!(
                    "duplicate council signature key_index {}",
                    sig.key_index
                )));
            }
            let vk = &council_vks[idx];
            if vk.is_empty() {
                return Err(UiError::InvalidIpcRequest(format!("council verifying key {idx} is unconfigured")));
            }
            if !Suite01Frodo1344SlhSha2.sig_verify(vk, &msg, &sig.signature, APK_RELEASE_SIG_CTX) {
                return Err(UiError::InvalidIpcRequest(format!(
                    "Suite 0x01 council signature verification failed for key_index {idx}"
                )));
            }
            seen[idx] = true;
            valid_count += 1;
        }
        if valid_count < MIN_SUITE01_RELEASE_SIGS {
            return Err(UiError::InvalidIpcRequest(format!(
                "insufficient Suite 0x01 release council signatures: {valid_count} < {MIN_SUITE01_RELEASE_SIGS}"
            )));
        }
        Ok(valid_count)
    }
}

fn push_len_prefixed_str(dst: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    dst.extend_from_slice(&len.to_le_bytes());
    dst.extend_from_slice(&bytes[..len as usize]);
}

/// Signed `Suite 0x03` peer checksum witness attestation for a candidate APK release.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkWitnessAttestation {
    /// Sovereign `PeerRootId` (`BLAKE3(witness_suite03_vk)`).
    pub witness_root_id: [u8; 32],
    /// Witness `Suite 0x03` (`ML-DSA-87 + Ed25519`) verifying key.
    #[serde(with = "serde_bytes")]
    pub witness_suite03_vk: Vec<u8>,
    /// Attested Android `versionCode`.
    pub version_code: u64,
    /// Attested APK `SHA-256`.
    pub apk_sha256: [u8; 32],
    /// Attested `16 KiB` BLAKE3 Bao Merkle root.
    pub apk_bao_root: [u8; 32],
    /// Attested Android signing certificate `SHA-256`.
    pub signing_cert_sha256: [u8; 32],
    /// Whether this peer also holds & serves full `MYCBAO11` APK slices.
    pub is_seeder: bool,
    /// Attestation creation timestamp (UNIX seconds).
    pub timestamp_unix_s: u64,
    /// Composite `Suite 0x03` signature over [`Self::signing_bytes`].
    #[serde(with = "serde_bytes")]
    pub suite03_signature: Vec<u8>,
}

impl ApkWitnessAttestation {
    /// Canonical domain-separated signing payload for `Suite 0x03` witness verification.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(145);
        out.extend_from_slice(b"MYCELIUM-APK-WITNESS-ATTEST-V1\0");
        out.extend_from_slice(&self.witness_root_id);
        out.extend_from_slice(&self.version_code.to_le_bytes());
        out.extend_from_slice(&self.apk_sha256);
        out.extend_from_slice(&self.apk_bao_root);
        out.extend_from_slice(&self.signing_cert_sha256);
        out.push(u8::from(self.is_seeder));
        out.extend_from_slice(&self.timestamp_unix_s.to_le_bytes());
        out
    }

    /// Construct and sign a new [`ApkWitnessAttestation`] using the witness's `Suite 0x03` keypair.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        witness_suite03_vk: Vec<u8>,
        witness_suite03_sk: &[u8],
        version_code: u64,
        apk_sha256: [u8; 32],
        apk_bao_root: [u8; 32],
        signing_cert_sha256: [u8; 32],
        is_seeder: bool,
        timestamp_unix_s: u64,
    ) -> Result<Self, UiError> {
        let witness_root_id = *blake3::hash(&witness_suite03_vk).as_bytes();
        let mut attestation = Self {
            witness_root_id,
            witness_suite03_vk,
            version_code,
            apk_sha256,
            apk_bao_root,
            signing_cert_sha256,
            is_seeder,
            timestamp_unix_s,
            suite03_signature: Vec::new(),
        };
        let msg = attestation.signing_bytes();
        attestation.suite03_signature =
            Suite03MlKem1024MlDsa87.sig_sign(witness_suite03_sk, &msg, APK_WITNESS_SIG_CTX)?;
        Ok(attestation)
    }

    /// Verify `BLAKE3(witness_suite03_vk) == witness_root_id` and the `Suite 0x03` signature.
    #[must_use]
    pub fn verify(&self) -> bool {
        if self.witness_suite03_vk.is_empty() || self.suite03_signature.is_empty() {
            return false;
        }
        if !ct_eq_32(blake3::hash(&self.witness_suite03_vk).as_bytes(), &self.witness_root_id) {
            return false;
        }
        let msg = self.signing_bytes();
        Suite03MlKem1024MlDsa87.sig_verify(
            &self.witness_suite03_vk,
            &msg,
            &self.suite03_signature,
            APK_WITNESS_SIG_CTX,
        )
    }
}

/// Cryptographic fraud proof showing a single peer signed two conflicting APK hashes for the same `version_code`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkEquivocationProof {
    /// First valid witness attestation.
    pub a: ApkWitnessAttestation,
    /// Second conflicting valid witness attestation from the same `witness_root_id` and `version_code`.
    pub b: ApkWitnessAttestation,
}

impl ApkEquivocationProof {
    /// Verify that `a` and `b` are both valid `Suite 0x03` attestations from the same peer and version.
    #[must_use]
    pub fn verify(&self) -> bool {
        let same_signer = self.a.witness_root_id == self.b.witness_root_id;
        let same_version = self.a.version_code == self.b.version_code;
        let sha256_differs = self.a.apk_sha256 != self.b.apk_sha256;
        let bao_differs = self.a.apk_bao_root != self.b.apk_bao_root;
        if !same_signer || !same_version || (!sha256_differs && !bao_differs) {
            return false;
        }
        is_apk_equivocation_pair_kernel(
            self.a.verify(),
            self.b.verify(),
            same_signer,
            same_version,
            sha256_differs,
            bao_differs,
        )
    }
}

/// Four-axis social & network lineage metadata used by Lock 3's non-overlapping quorum solver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerTrustLineage {
    /// Sovereign `PeerRootId` (`BLAKE3(suite03_vk)`).
    pub root_id: [u8; 32],
    /// `SELF_MESH` root owner (`root_id` unless co-signed into another user's `SELF_MESH`).
    pub self_mesh_owner_id: [u8; 32],
    /// First-hop voucher `PeerRootId` (`F.root_id` for both direct friend `F` and any 2-hop peer vouched by `F`).
    pub first_hop_voucher_id: [u8; 32],
    /// `/24` IPv4 or `/48` IPv6 prefix bucket (`[4, a, b, c, 0..]` or `[6, b0..b5, 0]`).
    pub ip_prefix_bucket: [u8; 8],
    /// Whether the peer holds StrongBox / Secure Enclave hardware attestation.
    pub hardware_attested: bool,
    /// Whether the peer has been permanently DAMP-slashed or revoked.
    pub damp_slashed: bool,
    /// Current `Q0.32` EigenTrust score.
    pub eigentrust_q32: u32,
    /// Current `Q16.16` MBML bilateral reciprocity ratio.
    pub mbml_ratio_q16: u32,
}

/// Derive a strict `/24` IPv4 or `/48` IPv6 network prefix bucket from a peer's `SocketAddr`.
#[must_use]
pub const fn ip_prefix_bucket_from_socket_addr(addr: SocketAddr) -> [u8; 8] {
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                let port = addr.port();
                [127, (port >> 8) as u8, (port & 0xFF) as u8, 0, 0, 0, 0, 0]
            } else {
                let o = v4.octets();
                [4, o[0], o[1], o[2], 0, 0, 0, 0]
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                let port = addr.port();
                [127, (port >> 8) as u8, (port & 0xFF) as u8, 0, 0, 0, 0, 1]
            } else {
                let o = v6.octets();
                [6, o[0], o[1], o[2], o[3], o[4], o[5], 0]
            }
        }
    }
}

/// Returns `true` iff `a` and `b` are strictly disjoint across all 4 axes.
#[must_use]
pub fn peers_are_4axis_disjoint(a: &PeerTrustLineage, b: &PeerTrustLineage) -> bool {
    peers_are_4axis_disjoint_raw(
        &a.root_id,
        &a.self_mesh_owner_id,
        &a.first_hop_voucher_id,
        &a.ip_prefix_bucket,
        &b.root_id,
        &b.self_mesh_owner_id,
        &b.first_hop_voucher_id,
        &b.ip_prefix_bucket,
    )
}

/// Returns `true` iff `p` satisfies Checksum Witness eligibility.
#[must_use]
pub const fn is_eligible_checksum_witness(p: &PeerTrustLineage) -> bool {
    VerifiedApk5LockMachine::is_eligible_checksum_witness(
        p.hardware_attested,
        p.damp_slashed,
        p.eigentrust_q32,
    )
}

/// Returns `true` iff `p` satisfies Apex Seeder eligibility.
#[must_use]
pub const fn is_eligible_apex_seeder(p: &PeerTrustLineage, is_seeder: bool) -> bool {
    VerifiedApk5LockMachine::is_eligible_apex_seeder(
        p.hardware_attested,
        p.damp_slashed,
        p.eigentrust_q32,
        p.mbml_ratio_q16,
        is_seeder,
    )
}

/// Pure scalar 4-branch quorum validator (zero heap allocations, Kani-verifiable).
#[must_use]
pub fn is_valid_4branch_tuple(
    p0: &PeerTrustLineage,
    p1: &PeerTrustLineage,
    p2: &PeerTrustLineage,
    p3: &PeerTrustLineage,
    p0_is_seeder: bool,
) -> bool {
    is_eligible_apex_seeder(p0, p0_is_seeder)
        && is_eligible_checksum_witness(p1)
        && is_eligible_checksum_witness(p2)
        && is_eligible_checksum_witness(p3)
        && peers_are_4axis_disjoint(p0, p1)
        && peers_are_4axis_disjoint(p0, p2)
        && peers_are_4axis_disjoint(p0, p3)
        && peers_are_4axis_disjoint(p1, p2)
        && peers_are_4axis_disjoint(p1, p3)
        && peers_are_4axis_disjoint(p2, p3)
}

/// Selected `1 Apex Seeder + 3 Non-Overlapping Checksum Witnesses` quorum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisjointQuorumSelection {
    /// Selected Apex Seeder serving `16 KiB` `MYCBAO11` slices.
    pub seeder: PeerTrustLineage,
    /// Three independent non-overlapping Checksum Witnesses (`len() == 3`).
    pub witnesses: [PeerTrustLineage; MIN_DISJOINT_WITNESSES],
    /// Verified independent branch count (`4` when satisfied).
    pub max_independent_branches_count: usize,
}

/// Detailed progress evaluation returned by [`evaluate_disjoint_quorum`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisjointQuorumEvaluation {
    /// Selected `1+3` quorum when all 4 independent branches are satisfied.
    pub selection: Option<DisjointQuorumSelection>,
    /// Maximum number of pairwise 4-axis-disjoint eligible branches (`0..=4`).
    pub max_independent_branches_count: usize,
    /// Whether at least one eligible Apex Seeder is among the candidate branches.
    pub has_apex_seeder: bool,
}

/// Evaluate Lock 3 across `candidates`, computing both the maximum independent branch
/// count and any complete `1 Apex Seeder + 3 Checksum Witnesses` tuple.
#[must_use]
pub fn evaluate_disjoint_quorum(candidates: &[(PeerTrustLineage, bool)]) -> DisjointQuorumEvaluation {
    let mut eligible: Vec<(PeerTrustLineage, bool)> = candidates
        .iter()
        .copied()
        .filter(|(p, _)| is_eligible_checksum_witness(p))
        .collect();
    eligible.sort_by(|(a, a_seed), (b, b_seed)| {
        is_eligible_apex_seeder(b, *b_seed)
            .cmp(&is_eligible_apex_seeder(a, *a_seed))
            .then_with(|| b.eigentrust_q32.cmp(&a.eigentrust_q32))
            .then_with(|| b.mbml_ratio_q16.cmp(&a.mbml_ratio_q16))
    });
    let mut deduped: Vec<(PeerTrustLineage, bool)> = Vec::with_capacity(eligible.len());
    for (p, is_seed) in eligible {
        if let Some(existing) = deduped.iter_mut().find(|(e, _)| e.root_id == p.root_id) {
            existing.1 |= is_seed;
        } else {
            deduped.push((p, is_seed));
        }
    }
    let mut by_voucher_counts: HashMap<[u8; 32], usize> = HashMap::new();
    let mut by_self_mesh_counts: HashMap<[u8; 32], usize> = HashMap::new();
    let mut by_ip_bucket_counts: HashMap<[u8; 8], usize> = HashMap::new();
    let mut bounded: Vec<(PeerTrustLineage, bool)> = Vec::new();
    for (p, is_seed) in deduped {
        let v_cnt = *by_voucher_counts.get(&p.first_hop_voucher_id).unwrap_or(&0);
        let sm_cnt = *by_self_mesh_counts.get(&p.self_mesh_owner_id).unwrap_or(&0);
        let ip_cnt = *by_ip_bucket_counts.get(&p.ip_prefix_bucket).unwrap_or(&0);
        if VerifiedApk5LockMachine::admit_quorum_candidate_axes(
            v_cnt,
            sm_cnt,
            ip_cnt,
            bounded.len(),
        ) {
            by_voucher_counts.insert(p.first_hop_voucher_id, v_cnt + 1);
            by_self_mesh_counts.insert(p.self_mesh_owner_id, sm_cnt + 1);
            by_ip_bucket_counts.insert(p.ip_prefix_bucket, ip_cnt + 1);
            bounded.push((p, is_seed));
            if bounded.len() >= APK_FSM_MAX_WITNESSES_PER_VER {
                break;
            }
        }
    }
    let has_apex_seeder = bounded.iter().any(|(p, is_seed)| is_eligible_apex_seeder(p, *is_seed));
    if bounded.is_empty() {
        return DisjointQuorumEvaluation {
            selection: None,
            max_independent_branches_count: 0,
            has_apex_seeder: false,
        };
    }
    let n = bounded.len();
    for i0 in 0..n {
        let (p0, p0_seed) = bounded[i0];
        if !is_eligible_apex_seeder(&p0, p0_seed) {
            continue;
        }
        for i1 in 0..n {
            if i1 == i0 {
                continue;
            }
            let p1 = bounded[i1].0;
            if !peers_are_4axis_disjoint(&p0, &p1) {
                continue;
            }
            for i2 in (i1 + 1)..n {
                if i2 == i0 {
                    continue;
                }
                let p2 = bounded[i2].0;
                if !peers_are_4axis_disjoint(&p0, &p2) || !peers_are_4axis_disjoint(&p1, &p2) {
                    continue;
                }
                for (i3, &(p3, _)) in bounded.iter().enumerate().skip(i2 + 1) {
                    if i3 == i0 {
                        continue;
                    }
                    if is_valid_4branch_tuple(&p0, &p1, &p2, &p3, p0_seed) {
                        return DisjointQuorumEvaluation {
                            selection: Some(DisjointQuorumSelection {
                                seeder: p0,
                                witnesses: [p1, p2, p3],
                                max_independent_branches_count: REQUIRED_QUORUM_BRANCHES,
                            }),
                            max_independent_branches_count: REQUIRED_QUORUM_BRANCHES,
                            has_apex_seeder: true,
                        };
                    }
                }
            }
        }
    }
    let mut best_count = 1usize;
    for i0 in 0..n {
        let p0 = bounded[i0].0;
        for i1 in (i0 + 1)..n {
            let p1 = bounded[i1].0;
            if !peers_are_4axis_disjoint(&p0, &p1) {
                continue;
            }
            if best_count < 2 {
                best_count = 2;
            }
            for &(p2, _) in bounded.iter().skip(i1 + 1) {
                if peers_are_4axis_disjoint(&p0, &p2) && peers_are_4axis_disjoint(&p1, &p2) {
                    best_count = 3;
                    break;
                }
            }
            if best_count == 3 {
                break;
            }
        }
        if best_count == 3 {
            break;
        }
    }
    DisjointQuorumEvaluation {
        selection: None,
        max_independent_branches_count: best_count,
        has_apex_seeder,
    }
}

/// Search `candidates` for `1` valid Apex Seeder + `3` valid Checksum Witnesses.
#[must_use]
pub fn select_disjoint_seeder_and_witnesses(
    candidates: &[(PeerTrustLineage, bool)],
) -> Option<DisjointQuorumSelection> {
    evaluate_disjoint_quorum(candidates).selection
}

/// Compute `(apk_sha256, apk_bao_root, outboard_bytes)` for `apk_bytes` by delegating
/// Bao Merkle tree computation to the unified `MYCBAO11` transfer engine primitive.
#[must_use]
pub fn compute_apk_hashes_and_outboard(apk_bytes: &[u8]) -> ([u8; 32], [u8; 32], Vec<u8>) {
    let mut sha = Sha256::new();
    sha.update(apk_bytes);
    let apk_sha256: [u8; 32] = sha.finalize().into();
    let (bao_root, outboard) = compute_mycb_root_and_outboard(apk_bytes);
    (apk_sha256, bao_root, outboard)
}

/// Extract a self-contained `16 KiB` `MYCBAO11` Bao-encoded APK chunk group slice + Merkle parent hashes,
/// bounded by [`MAX_APK_SIZE_BYTES`] (`96 MiB`).
pub fn extract_apk_bao_slice(apk_bytes: &[u8], chunk_group_idx: u64) -> Result<Vec<u8>, UiError> {
    extract_mycb_chunk_slice(apk_bytes, chunk_group_idx, MAX_APK_SIZE_BYTES)
}

/// Verify a `16 KiB` `MYCBAO11` Bao-encoded APK slice against `expected_bao_root` before emitting
/// any bytes, bounded by [`MAX_APK_SIZE_BYTES`] (`96 MiB`).
pub fn verify_apk_bao_slice(
    apk_size_bytes: u64,
    expected_bao_root: &[u8; 32],
    chunk_group_idx: u64,
    encoded_slice: &[u8],
) -> Result<Vec<u8>, UiError> {
    verify_mycb_chunk_slice(
        apk_size_bytes,
        expected_bao_root,
        chunk_group_idx,
        encoded_slice,
        MAX_APK_SIZE_BYTES,
    )
}

/// Write `bytes` atomically to `dest` via `tmp` + `sync_all()` + `rename()` + parent dir `sync_all()`.
pub fn write_bytes_atomic_sync(dest: &Path, bytes: &[u8]) -> Result<(), UiError> {
    mycelium_vault::write_atomic_with_dir_sync(dest, bytes)?;
    Ok(())
}

/// Metadata written atomically to `migrations/pending_upgrade.cbor` before launching Android `PackageInstaller`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpgradeRecord {
    pub from_version_code: u64,
    pub to_version_code: u64,
    pub from_schema_version: u32,
    pub to_schema_version: u32,
    pub rollback_snapshot_file: String,
    pub created_unix_s: u64,
}

/// Outcome of post-update transactional migration verification.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MigrationOutcome {
    /// Post-update decryption & integrity check succeeded and re-sealed into `local_social_state.mycenc`.
    Migrated,
    /// Post-update verification failed; `rollback_v{old}.mycenc` was atomically restored.
    RolledBack,
}

/// Report emitted by [`complete_or_rollback_post_update_migration`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationReport {
    pub outcome: MigrationOutcome,
    pub from_version_code: u64,
    pub to_version_code: u64,
    pub rolled_back: bool,
    pub preserved_posts: usize,
    pub handle: String,
}

const MYC6_VAULT_MAGIC: &[u8; 4] = b"MYC6";
const LOCAL_SOCIAL_STATE_AAD: &[u8] = b"mycelium-local-social-state-aad";
const LOCAL_SOCIAL_STATE_FILE: &str = "local_social_state.mycenc";

fn verify_and_reseal_myc6_vault(
    bytes: &[u8],
    vault_key_or_recovery_secret: &[u8; 32],
) -> Result<Vec<u8>, UiError> {
    if bytes.len() < 4 + 24 + 16 || &bytes[..4] != MYC6_VAULT_MAGIC {
        return Err(UiError::InvalidIpcRequest("invalid MYC6 social vault header".into()));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[4..28]);
    let ct = &bytes[28..];
    let candidates = Zeroizing::new([
        *vault_key_or_recovery_secret,
        blake3::derive_key("mycelium-local-social-state-key", vault_key_or_recovery_secret),
        blake3::derive_key("mycelium-self-recovery-epoch0-key", vault_key_or_recovery_secret),
        blake3::derive_key("mycelium-apk-migration-wrap", vault_key_or_recovery_secret),
    ]);
    for key in candidates.iter() {
        if let Ok(pt) = xchacha20_poly1305_decrypt_zeroizing(key, &nonce, LOCAL_SOCIAL_STATE_AAD, ct) {
            let mut next_nonce = [0u8; 24];
            UnwrapErr(rand::rngs::SysRng)
                .try_fill_bytes(&mut next_nonce)
                .map_err(|e| UiError::LiveMesh(format!("CSPRNG: {e}")))?;
            let next_ct = xchacha20_poly1305_encrypt(key, &next_nonce, LOCAL_SOCIAL_STATE_AAD, &pt)?;
            let mut out = Vec::with_capacity(28 + next_ct.len());
            out.extend_from_slice(MYC6_VAULT_MAGIC);
            out.extend_from_slice(&next_nonce);
            out.extend_from_slice(&next_ct);
            return Ok(out);
        }
    }
    Err(UiError::InvalidIpcRequest(
        "local_social_state.mycenc AEAD verification failed".into(),
    ))
}

/// Atomically snapshot `vault_dir/local_social_state.mycenc` to `vault_dir/migrations/rollback_v{from_version_code}.mycenc`.
pub fn create_pre_update_snapshot(
    vault_dir: &Path,
    from_version_code: u64,
    to_version_code: u64,
) -> Result<PathBuf, UiError> {
    let vault_path = vault_dir.join(LOCAL_SOCIAL_STATE_FILE);
    if !vault_path.exists() {
        return Err(UiError::InvalidIpcRequest(
            "cannot snapshot pre-update vault: local_social_state.mycenc does not exist".into(),
        ));
    }
    let vault_bytes = std::fs::read(&vault_path)?;
    if vault_bytes.len() < 4 + 24 + 16 || &vault_bytes[..4] != MYC6_VAULT_MAGIC {
        return Err(UiError::InvalidIpcRequest("invalid local_social_state.mycenc MYC6 header".into()));
    }
    let migrations_dir = vault_dir.join("migrations");
    std::fs::create_dir_all(&migrations_dir)?;
    let snapshot_filename = format!("rollback_v{from_version_code}.mycenc");
    let rollback_path = migrations_dir.join(&snapshot_filename);
    write_bytes_atomic_sync(&rollback_path, &vault_bytes)?;
    let pending = PendingUpgradeRecord {
        from_version_code,
        to_version_code,
        from_schema_version: CURRENT_APK_SCHEMA_VERSION,
        to_schema_version: CURRENT_APK_SCHEMA_VERSION,
        rollback_snapshot_file: snapshot_filename,
        created_unix_s: now_unix_secs(),
    };
    let mut pending_cbor = Vec::with_capacity(256);
    ciborium::into_writer(&pending, &mut pending_cbor)
        .map_err(|e| UiError::InvalidIpcRequest(format!("encode pending_upgrade.cbor: {e}")))?;
    write_bytes_atomic_sync(&migrations_dir.join("pending_upgrade.cbor"), &pending_cbor)?;
    Ok(rollback_path)
}

fn sanitize_bare_snapshot_filename(raw: &str) -> Result<&str, UiError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw == "."
        || raw == ".."
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(UiError::InvalidIpcRequest(
            "invalid rollback_snapshot_file basename".into(),
        ));
    }
    let mut comps = Path::new(raw).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(name)), None) if name == raw => Ok(raw),
        _ => Err(UiError::InvalidIpcRequest(
            "invalid rollback_snapshot_file path component".into(),
        )),
    }
}

fn cleanup_obsolete_rollback_snapshots(
    migrations_dir: &Path,
    active_version_code: u64,
    completed_snapshot_name: &str,
) {
    let _ = std::fs::remove_file(migrations_dir.join(completed_snapshot_name));
    let Ok(rd) = std::fs::read_dir(migrations_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if let Some(ver_str) = name_str
            .strip_prefix("rollback_v")
            .and_then(|s| s.strip_suffix(".mycenc"))
            && let Ok(ver) = ver_str.parse::<u64>()
            && ver <= active_version_code
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Complete post-update migration once `active_version_code >= pending.to_version_code`,
/// verifying and re-sealing `local_social_state.mycenc` under either a production
/// `fabric_vault_aead_key` or standalone `recovery_secret`, or rolling back atomically.
pub fn complete_or_rollback_post_update_migration(
    vault_dir: &Path,
    active_version_code: u64,
    vault_key_or_recovery_secret: &[u8; 32],
) -> Result<Option<MigrationReport>, UiError> {
    let migrations_dir = vault_dir.join("migrations");
    let pending_path = migrations_dir.join("pending_upgrade.cbor");
    if !pending_path.exists() {
        return Ok(None);
    }
    let pending_bytes = std::fs::read(&pending_path)?;
    let pending: PendingUpgradeRecord = ciborium::from_reader(pending_bytes.as_slice())
        .map_err(|e| UiError::InvalidIpcRequest(format!("decode pending_upgrade.cbor: {e}")))?;
    let safe_snapshot_file = sanitize_bare_snapshot_filename(&pending.rollback_snapshot_file)?;
    let authorized = active_version_code >= pending.to_version_code;
    if decide_transactional_apk_migration(authorized, true) == 0 {
        return Ok(None);
    }
    let vault_path = vault_dir.join(LOCAL_SOCIAL_STATE_FILE);
    let attempt_migrate = || -> Result<MigrationReport, UiError> {
        let raw = std::fs::read(&vault_path)?;
        let resealed = verify_and_reseal_myc6_vault(&raw, vault_key_or_recovery_secret)?;
        write_bytes_atomic_sync(&vault_path, &resealed)?;
        Ok(MigrationReport {
            outcome: MigrationOutcome::Migrated,
            from_version_code: pending.from_version_code,
            to_version_code: active_version_code,
            rolled_back: false,
            preserved_posts: 0,
            handle: String::new(),
        })
    };
    let res = attempt_migrate();
    match (decide_transactional_apk_migration(authorized, res.is_ok()), res) {
        (1, Ok(report)) => {
            let _ = std::fs::remove_file(&pending_path);
            cleanup_obsolete_rollback_snapshots(&migrations_dir, active_version_code, safe_snapshot_file);
            Ok(Some(report))
        }
        (_, _) => {
            let rollback_path = migrations_dir.join(safe_snapshot_file);
            let rollback_bytes = std::fs::read(&rollback_path)?;
            let _ = verify_and_reseal_myc6_vault(&rollback_bytes, vault_key_or_recovery_secret)?;
            write_bytes_atomic_sync(&vault_path, &rollback_bytes)?;
            let _ = std::fs::remove_file(&pending_path);
            Ok(Some(MigrationReport {
                outcome: MigrationOutcome::RolledBack,
                from_version_code: pending.from_version_code,
                to_version_code: active_version_code,
                rolled_back: true,
                preserved_posts: 0,
                handle: String::new(),
            }))
        }
    }
}

/// Active `16 KiB` `MYCBAO11` download state for a candidate release.
#[derive(Clone, Debug)]
pub struct ApkDownloadProgress {
    pub manifest: ApkReleaseManifest,
    pub total_chunks: u64,
    pub verified_chunks: BTreeMap<u64, Vec<u8>>,
    pub next_request_chunk: u64,
}

impl ApkDownloadProgress {
    /// Returns the lowest unverified chunk index in `0..self.total_chunks`, or `None` when complete.
    #[must_use]
    pub fn lowest_unverified_chunk(&self) -> Option<u64> {
        (0..self.total_chunks).find(|idx| !self.verified_chunks.contains_key(idx))
    }

    /// Recomputes `next_request_chunk` from the lowest unverified chunk index so out-of-order
    /// arrivals never skip missing earlier chunks.
    pub fn sync_next_request_chunk(&mut self) {
        self.next_request_chunk = self.lowest_unverified_chunk().unwrap_or(self.total_chunks);
    }
}

/// Verified APK staged on disk after passing all 5 Locks.
#[derive(Clone, Debug)]
pub struct StagedVerifiedApk {
    pub version_code: u64,
    pub apk_sha256: [u8; 32],
    pub apk_bao_root: [u8; 32],
    pub signing_cert_sha256: [u8; 32],
    pub apk_size_bytes: u64,
    pub staged_path: PathBuf,
    pub verified_branches: usize,
    pub council_sigs_verified: usize,
}

/// Complete Five-Lock APK updater state tracked inside `SovereignUiRuntime`.
#[derive(Debug)]
pub struct ApkUpdaterState {
    pub installed_apk_path: Option<PathBuf>,
    pub installed_apk_meta: Option<(PathBuf, u64, [u8; 32], [u8; 32])>,
    pub installed_version_code: u64,
    pub installed_signing_cert_sha256: [u8; 32],
    pub installed_schema_version: u32,
    pub council_suite01_vks: [Vec<u8>; 3],
    pub slashed_equivocators: HashSet<[u8; 32]>,
    pub equivocation_proofs: Vec<ApkEquivocationProof>,
    pub equivocated_versions: HashSet<u64>,
    pub peer_lineages: HashMap<[u8; 32], PeerTrustLineage>,
    pub candidate_manifests: HashMap<u64, ApkReleaseManifest>,
    pub witnesses_by_version: HashMap<u64, HashMap<[u8; 32], ApkWitnessAttestation>>,
    pub seeded_apks: HashMap<(u64, [u8; 32]), Vec<u8>>,
    pub in_progress_downloads: HashMap<(u64, [u8; 32]), ApkDownloadProgress>,
    pub staged_verified_apk: Option<StagedVerifiedApk>,
    pub last_migration_report: Option<MigrationReport>,
    pub last_rejected_reason: Option<String>,
    pub five_lock_fsm: VerifiedApk5LockMachine,
}

impl Default for ApkUpdaterState {
    fn default() -> Self {
        Self {
            installed_apk_path: None,
            installed_apk_meta: None,
            installed_version_code: 1,
            installed_signing_cert_sha256: [0u8; 32],
            installed_schema_version: CURRENT_APK_SCHEMA_VERSION,
            council_suite01_vks: [Vec::new(), Vec::new(), Vec::new()],
            slashed_equivocators: HashSet::new(),
            equivocation_proofs: Vec::new(),
            equivocated_versions: HashSet::new(),
            peer_lineages: HashMap::new(),
            candidate_manifests: HashMap::new(),
            witnesses_by_version: HashMap::new(),
            seeded_apks: HashMap::new(),
            in_progress_downloads: HashMap::new(),
            staged_verified_apk: None,
            last_migration_report: None,
            last_rejected_reason: None,
            five_lock_fsm: VerifiedApk5LockMachine::new(),
        }
    }
}

impl ApkUpdaterState {
    /// Returns all slashed equivocator roots recorded for `version_code`.
    #[must_use]
    pub fn slashed_equivocators_for(&self, version_code: u64) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for proof in &self.equivocation_proofs {
            if proof.a.version_code == version_code && !out.contains(&proof.a.witness_root_id) {
                out.push(proof.a.witness_root_id);
            }
        }
        out
    }

    /// Returns `true` iff `version_code` has observed council or witness equivocation.
    #[must_use]
    pub fn is_version_equivocated(&self, version_code: u64) -> bool {
        self.equivocated_versions.contains(&version_code)
            || !self.slashed_equivocators_for(version_code).is_empty()
    }

    /// Clears obsolete in-progress downloads and staged APKs with `version_code <= installed`.
    pub fn clear_obsolete_for_installed(&mut self, installed: u64) {
        self.five_lock_fsm.set_installed_version(installed);
        self.in_progress_downloads
            .retain(|&(ver, _), _| ver > installed);
        if self
            .staged_verified_apk
            .as_ref()
            .is_some_and(|s| s.version_code <= installed)
            && let Some(old_staged) = self.staged_verified_apk.take()
        {
            let _ = std::fs::remove_file(&old_staged.staged_path);
        }
    }

    fn sync_five_lock_fsm_counts(&mut self) {
        self.five_lock_fsm
            .set_installed_version(self.installed_version_code);
        let mut tracked_versions: BTreeMap<u64, usize> = BTreeMap::new();
        for &ver in self.candidate_manifests.keys() {
            tracked_versions.insert(ver, 0);
        }
        for (&ver, wmap) in &self.witnesses_by_version {
            let clamped = wmap.len().min(APK_FSM_MAX_WITNESSES_PER_VER);
            tracked_versions
                .entry(ver)
                .and_modify(|c| *c = clamped)
                .or_insert(clamped);
        }
        while tracked_versions.len() > APK_FSM_MAX_VERSIONS {
            if let Some((&lowest, _)) = tracked_versions.iter().next() {
                tracked_versions.remove(&lowest);
                self.candidate_manifests.remove(&lowest);
                self.witnesses_by_version.remove(&lowest);
            }
        }
        let ver_count = tracked_versions.len();
        let wit_sum: usize = tracked_versions.values().copied().sum();
        self.five_lock_fsm.sync_pruned_counts(ver_count, wit_sum);
    }

    /// Register a verified `Suite 0x01` release manifest under the `<= 4` candidate versions bound.
    pub fn register_verified_manifest(&mut self, manifest: ApkReleaseManifest) -> Result<usize, UiError> {
        if manifest.application_id != APK_APPLICATION_ID {
            return Err(UiError::InvalidIpcRequest(format!(
                "APK application_id mismatch: expected `{APK_APPLICATION_ID}`, got `{}`",
                manifest.application_id
            )));
        }
        if manifest.apk_size_bytes == 0 || manifest.apk_size_bytes > MAX_APK_SIZE_BYTES {
            return Err(UiError::InvalidIpcRequest(format!(
                "APK size {} out of bounds (1..={MAX_APK_SIZE_BYTES})",
                manifest.apk_size_bytes
            )));
        }
        let council_sigs = manifest.verify_council_threshold(&self.council_suite01_vks)?;
        self.sync_five_lock_fsm_counts();
        let ver = manifest.version_code;
        let already = self.candidate_manifests.contains_key(&ver)
            || self.witnesses_by_version.contains_key(&ver);
        let lowest_ver = self
            .candidate_manifests
            .keys()
            .chain(self.witnesses_by_version.keys())
            .min()
            .copied()
            .unwrap_or(0);
        let lowest_wit_cnt = self
            .witnesses_by_version
            .get(&lowest_ver)
            .map_or(0, |m| m.len().min(APK_FSM_MAX_WITNESSES_PER_VER));
        let (admitted, evict_lowest) = self.five_lock_fsm.plan_candidate_version_slot(
            ver,
            already,
            lowest_ver,
            lowest_wit_cnt,
        );
        if !admitted {
            return Err(UiError::InvalidIpcRequest(format!(
                "candidate APK version {ver} rejected by monotonic 4-version gate (installed={})",
                self.installed_version_code
            )));
        }
        if evict_lowest {
            self.candidate_manifests.remove(&lowest_ver);
            self.witnesses_by_version.remove(&lowest_ver);
        }
        if let Some(prev) = self.candidate_manifests.get(&ver)
            && (prev.apk_sha256 != manifest.apk_sha256 || prev.apk_bao_root != manifest.apk_bao_root)
        {
            self.equivocated_versions.insert(ver);
            return Err(UiError::InvalidIpcRequest(format!(
                "conflicting Suite 0x01 manifest hashes for version {ver}"
            )));
        }
        self.candidate_manifests.insert(ver, manifest);
        Ok(council_sigs)
    }

    /// Record a `Suite 0x03` witness attestation under the `<= 4` versions x `<= 64` witnesses cap.
    pub fn record_verified_witness_bounded(
        &mut self,
        attestation: ApkWitnessAttestation,
    ) -> Result<Option<ApkEquivocationProof>, UiError> {
        if !attestation.verify() {
            return Err(UiError::InvalidIpcRequest(
                "invalid Suite 0x03 APK witness signature".into(),
            ));
        }
        if self.slashed_equivocators.contains(&attestation.witness_root_id) {
            return Ok(None);
        }
        let ver = attestation.version_code;
        if let Some(existing) = self
            .witnesses_by_version
            .get(&ver)
            .and_then(|m| m.get(&attestation.witness_root_id))
            .cloned()
            && (existing.apk_sha256 != attestation.apk_sha256
                || existing.apk_bao_root != attestation.apk_bao_root)
        {
            let proof = ApkEquivocationProof {
                a: existing,
                b: attestation,
            };
            self.slashed_equivocators.insert(proof.a.witness_root_id);
            self.equivocation_proofs.push(proof.clone());
            self.last_rejected_reason =
                Some("Witness equivocation detected and slashed".into());
            return Ok(Some(proof));
        }
        self.sync_five_lock_fsm_counts();
        let already_ver = self.candidate_manifests.contains_key(&ver)
            || self.witnesses_by_version.contains_key(&ver);
        let lowest_ver = self
            .candidate_manifests
            .keys()
            .chain(self.witnesses_by_version.keys())
            .min()
            .copied()
            .unwrap_or(0);
        let lowest_wit_cnt = self
            .witnesses_by_version
            .get(&lowest_ver)
            .map_or(0, |m| m.len().min(APK_FSM_MAX_WITNESSES_PER_VER));
        let (ver_ok, evict_lowest) = self.five_lock_fsm.plan_candidate_version_slot(
            ver,
            already_ver,
            lowest_ver,
            lowest_wit_cnt,
        );
        if !ver_ok {
            return Ok(None);
        }
        if evict_lowest {
            self.candidate_manifests.remove(&lowest_ver);
            self.witnesses_by_version.remove(&lowest_ver);
        }
        let cur_len = self.witnesses_by_version.get(&ver).map_or(0, HashMap::len);
        let already_peer = self
            .witnesses_by_version
            .get(&ver)
            .is_some_and(|m| m.contains_key(&attestation.witness_root_id));
        if self
            .five_lock_fsm
            .record_witness_in_version(cur_len.min(APK_FSM_MAX_WITNESSES_PER_VER), already_peer)
        {
            self.witnesses_by_version
                .entry(ver)
                .or_default()
                .insert(attestation.witness_root_id, attestation);
        }
        let _ = (
            self.five_lock_fsm.installed_version(),
            self.five_lock_fsm.highest_seen_version(),
            self.five_lock_fsm.tracked_versions(),
            self.five_lock_fsm.total_tracked_witnesses(),
        );
        Ok(None)
    }

    /// Verify all 5 cryptographic and social quorum locks for `version_code` against `apk_bytes`
    /// and mint a move-only [`Apk5LockInstallPermit`].
    pub fn authorize_and_mint_install_permit(
        &mut self,
        version_code: u64,
        apk_bytes: &[u8],
    ) -> Result<Apk5LockInstallPermit, UiError> {
        self.sync_five_lock_fsm_counts();
        let manifest = self
            .candidate_manifests
            .get(&version_code)
            .ok_or_else(|| UiError::InvalidIpcRequest("candidate APK manifest not found".into()))?
            .clone();
        if manifest.application_id != APK_APPLICATION_ID {
            return Err(UiError::InvalidIpcRequest("invalid APK application_id".into()));
        }
        let council_sigs = manifest.verify_council_threshold(&self.council_suite01_vks)?;
        let cert_matches = ct_eq_32(
            &manifest.signing_cert_sha256,
            &self.installed_signing_cert_sha256,
        );
        let candidates: Vec<(PeerTrustLineage, bool)> = self
            .witnesses_by_version
            .get(&version_code)
            .into_iter()
            .flat_map(|m| m.iter())
            .filter_map(|(wroot, att)| {
                if self.slashed_equivocators.contains(wroot)
                    || !ct_eq_32(&att.apk_sha256, &manifest.apk_sha256)
                    || !ct_eq_32(&att.apk_bao_root, &manifest.apk_bao_root)
                    || !ct_eq_32(&att.signing_cert_sha256, &manifest.signing_cert_sha256)
                    || !att.verify()
                {
                    return None;
                }
                self.peer_lineages
                    .get(wroot)
                    .map(|lin| (*lin, att.is_seeder))
            })
            .collect();
        let quorum = evaluate_disjoint_quorum(&candidates);
        let (actual_sha, actual_bao, _) = compute_apk_hashes_and_outboard(apk_bytes);
        let bao_and_sha_ok = (apk_bytes.len() as u64) == manifest.apk_size_bytes
            && ct_eq_32(&actual_sha, &manifest.apk_sha256)
            && ct_eq_32(&actual_bao, &manifest.apk_bao_root);
        let equivocated = self.equivocated_versions.contains(&version_code);
        self.five_lock_fsm
            .mint_install_permit(
                version_code,
                council_sigs,
                cert_matches,
                quorum.max_independent_branches_count,
                quorum.selection.is_some() && quorum.has_apex_seeder,
                equivocated,
                bao_and_sha_ok,
                manifest.apk_size_bytes,
            )
            .ok_or_else(|| {
                UiError::InvalidIpcRequest(
                    "Five-Lock APK installation authorization rejected candidate".into(),
                )
            })
    }

    /// Consume a move-only [`Apk5LockInstallPermit`] to stage verified APK bytes atomically on disk.
    pub fn stage_verified_apk_with_permit(
        &mut self,
        permit: Apk5LockInstallPermit,
        staged_path: PathBuf,
        apk_bytes: &[u8],
    ) -> Result<StagedVerifiedApk, UiError> {
        let ver = permit.candidate_version();
        let _inst = permit.installed_version();
        let council_sigs = permit.council_sigs();
        let branches = permit.verified_branches();
        let consumed_ver = permit.consume();
        let manifest = self
            .candidate_manifests
            .get(&consumed_ver)
            .ok_or_else(|| UiError::InvalidIpcRequest("manifest missing for permitted APK".into()))?
            .clone();
        write_bytes_atomic_sync(&staged_path, apk_bytes)?;
        let staged = StagedVerifiedApk {
            version_code: ver,
            apk_sha256: manifest.apk_sha256,
            apk_bao_root: manifest.apk_bao_root,
            signing_cert_sha256: manifest.signing_cert_sha256,
            apk_size_bytes: manifest.apk_size_bytes,
            staged_path,
            verified_branches: branches,
            council_sigs_verified: council_sigs,
        };
        self.staged_verified_apk = Some(staged.clone());
        Ok(staged)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_apk_4axis_disjointness_collapses_single_voucher_subtree() {
        let p0 = PeerTrustLineage {
            root_id: kani::any(),
            self_mesh_owner_id: kani::any(),
            first_hop_voucher_id: kani::any(),
            ip_prefix_bucket: kani::any(),
            hardware_attested: kani::any(),
            damp_slashed: kani::any(),
            eigentrust_q32: kani::any(),
            mbml_ratio_q16: kani::any(),
        };
        let p1 = PeerTrustLineage {
            root_id: kani::any(),
            self_mesh_owner_id: kani::any(),
            first_hop_voucher_id: kani::any(),
            ip_prefix_bucket: kani::any(),
            hardware_attested: kani::any(),
            damp_slashed: kani::any(),
            eigentrust_q32: kani::any(),
            mbml_ratio_q16: kani::any(),
        };
        let p2 = PeerTrustLineage {
            root_id: kani::any(),
            self_mesh_owner_id: kani::any(),
            first_hop_voucher_id: kani::any(),
            ip_prefix_bucket: kani::any(),
            hardware_attested: kani::any(),
            damp_slashed: kani::any(),
            eigentrust_q32: kani::any(),
            mbml_ratio_q16: kani::any(),
        };
        let p3 = PeerTrustLineage {
            root_id: kani::any(),
            self_mesh_owner_id: kani::any(),
            first_hop_voucher_id: kani::any(),
            ip_prefix_bucket: kani::any(),
            hardware_attested: kani::any(),
            damp_slashed: kani::any(),
            eigentrust_q32: kani::any(),
            mbml_ratio_q16: kani::any(),
        };
        let p0_is_seeder: bool = kani::any();
        let valid = is_valid_4branch_tuple(&p0, &p1, &p2, &p3, p0_is_seeder);
        let peers = [&p0, &p1, &p2, &p3];
        let mut any_overlap = false;
        let mut i = 0;
        while i < 4 {
            if !peers[i].hardware_attested || peers[i].damp_slashed {
                any_overlap = true;
            }
            let mut j = i + 1;
            while j < 4 {
                if peers[i].root_id == peers[j].root_id
                    || peers[i].self_mesh_owner_id == peers[j].self_mesh_owner_id
                    || peers[i].first_hop_voucher_id == peers[j].first_hop_voucher_id
                    || peers[i].ip_prefix_bucket == peers[j].ip_prefix_bucket
                {
                    any_overlap = true;
                }
                j += 1;
            }
            i += 1;
        }
        if any_overlap || !p0_is_seeder {
            assert!(!valid);
        }
        if valid {
            assert!(p0.eigentrust_q32 >= TAU_APEX_SEEDER_Q32);
            assert!(p0.mbml_ratio_q16 >= MBML_RECIPROCAL_ONE_Q16);
            assert!(p1.eigentrust_q32 >= TAU_APK_WITNESS_Q32);
            assert!(p2.eigentrust_q32 >= TAU_APK_WITNESS_Q32);
            assert!(p3.eigentrust_q32 >= TAU_APK_WITNESS_Q32);
        }
        kani::cover!(valid);
        kani::cover!(!valid && any_overlap);
    }

    #[kani::proof]
    fn prove_apk_install_gate_enforces_monotonic_version_and_dual_code_root() {
        let installed_version: u64 = kani::any();
        let candidate_version: u64 = kani::any();
        let council_sigs: usize = kani::any();
        let cert_matches: bool = kani::any();
        let quorum_ok: bool = kani::any();
        let equivocated: bool = kani::any();
        let bao_verified: bool = kani::any();
        let allowed = authorize_apk_install_scalar(
            installed_version,
            candidate_version,
            council_sigs,
            cert_matches,
            quorum_ok,
            equivocated,
            bao_verified,
        );
        if candidate_version <= installed_version
            || council_sigs < MIN_SUITE01_RELEASE_SIGS
            || !cert_matches
            || !quorum_ok
            || equivocated
            || !bao_verified
        {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
        kani::cover!(allowed);
        kani::cover!(!allowed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::OnceLock;

    struct CouncilKeys {
        vks: [Vec<u8>; 3],
        sks: [Zeroizing<Vec<u8>>; 3],
    }

    fn council_keys() -> &'static CouncilKeys {
        static KEYS: OnceLock<CouncilKeys> = OnceLock::new();
        KEYS.get_or_init(|| {
            let (vk0, sk0) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x11u8; 64]).unwrap();
            let (vk1, sk1) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x22u8; 64]).unwrap();
            let (vk2, sk2) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x33u8; 64]).unwrap();
            CouncilKeys { vks: [vk0, vk1, vk2], sks: [sk0, sk1, sk2] }
        })
    }

    struct WitnessKey {
        root_id: [u8; 32],
        vk: Vec<u8>,
        sk: Zeroizing<Vec<u8>>,
    }

    fn witness_key(seed: u8) -> WitnessKey {
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[seed; 64]).unwrap();
        let root_id = *blake3::hash(&vk).as_bytes();
        WitnessKey { root_id, vk, sk }
    }

    fn sample_manifest() -> ApkReleaseManifest {
        ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.to_string(),
            version_code: 42,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: 65_536,
            apk_sha256: [0xA1u8; 32],
            apk_bao_root: [0xB2u8; 32],
            signing_cert_sha256: [0xC3u8; 32],
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: "Security & verification update".to_string(),
            council_signatures: Vec::new(),
        }
    }

    fn mk_peer(
        id_byte: u8,
        owner_byte: u8,
        voucher_byte: u8,
        ip_bucket_byte: u8,
        hw: bool,
        slashed: bool,
        et: u32,
        mbml: u32,
    ) -> PeerTrustLineage {
        PeerTrustLineage {
            root_id: [id_byte; 32],
            self_mesh_owner_id: [owner_byte; 32],
            first_hop_voucher_id: [voucher_byte; 32],
            ip_prefix_bucket: [4, 10, ip_bucket_byte, 1, 0, 0, 0, 0],
            hardware_attested: hw,
            damp_slashed: slashed,
            eigentrust_q32: et,
            mbml_ratio_q16: mbml,
        }
    }

    fn disjoint_peer(idx: u8, et: u32, mbml: u32) -> PeerTrustLineage {
        let base = idx.saturating_mul(4);
        mk_peer(base + 1, base + 2, base + 3, base + 4, true, false, et, mbml)
    }

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let mut nonce = [0u8; 8];
            UnwrapErr(rand::rngs::SysRng).try_fill_bytes(&mut nonce).unwrap();
            let dir = std::env::temp_dir().join(format!("myc-apk-test-{label}-{}", hex::encode(nonce)));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn seal_fabric_vault_with_domain(domain: Option<&str>, recovery_secret: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let key = match domain {
            Some(ctx) => Zeroizing::new(blake3::derive_key(ctx, recovery_secret)),
            None => Zeroizing::new(*recovery_secret),
        };
        let mut nonce = [0u8; 24];
        UnwrapErr(rand::rngs::SysRng).try_fill_bytes(&mut nonce).unwrap();
        let ct = xchacha20_poly1305_encrypt(&key, &nonce, LOCAL_SOCIAL_STATE_AAD, plaintext).unwrap();
        let mut out = Vec::with_capacity(28 + ct.len());
        out.extend_from_slice(MYC6_VAULT_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    fn decrypt_fabric_vault_with_domain(domain: Option<&str>, recovery_secret: &[u8; 32], bytes: &[u8]) -> Result<Vec<u8>, UiError> {
        if bytes.len() < 44 || &bytes[..4] != MYC6_VAULT_MAGIC {
            return Err(UiError::InvalidIpcRequest("bad MYC6 header".into()));
        }
        let key = match domain {
            Some(ctx) => Zeroizing::new(blake3::derive_key(ctx, recovery_secret)),
            None => Zeroizing::new(*recovery_secret),
        };
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[4..28]);
        let pt = xchacha20_poly1305_decrypt_zeroizing(&key, &nonce, LOCAL_SOCIAL_STATE_AAD, &bytes[28..])?;
        Ok(pt.to_vec())
    }

    #[test]
    fn suite01_council_manifest_threshold_2of3_3of3_and_tamper_matrix() {
        let keys = council_keys();
        let mut m = sample_manifest();

        // 0-of-3 and 1-of-3 fail threshold.
        assert!(m.verify_council_threshold(&keys.vks).is_err());
        assert!(m.sign_with_council_key(3, &keys.sks[0]).is_err());
        m.sign_with_council_key(0, &keys.sks[0]).unwrap();
        assert!(m.verify_council_threshold(&keys.vks).is_err());

        // Re-signing same key_index replaces rather than duplicates.
        m.sign_with_council_key(0, &keys.sks[0]).unwrap();
        assert_eq!(m.council_signatures.len(), 1);

        // Pair (0, 1), (0, 2), (1, 2) all pass 2-of-3, and (0, 1, 2) passes 3-of-3.
        let mut m01 = m.clone();
        m01.sign_with_council_key(1, &keys.sks[1]).unwrap();
        assert_eq!(m01.verify_council_threshold(&keys.vks).unwrap(), 2);

        let mut m02 = m.clone();
        m02.sign_with_council_key(2, &keys.sks[2]).unwrap();
        assert_eq!(m02.verify_council_threshold(&keys.vks).unwrap(), 2);

        let mut m12 = sample_manifest();
        m12.sign_with_council_key(1, &keys.sks[1]).unwrap();
        m12.sign_with_council_key(2, &keys.sks[2]).unwrap();
        assert_eq!(m12.verify_council_threshold(&keys.vks).unwrap(), 2);

        let mut m012 = m01.clone();
        m012.sign_with_council_key(2, &keys.sks[2]).unwrap();
        assert_eq!(m012.verify_council_threshold(&keys.vks).unwrap(), 3);

        // Duplicate council key_index rejected even if both signatures are valid!
        let mut dup = m01.clone();
        dup.council_signatures.push(dup.council_signatures[0].clone());
        assert!(dup.verify_council_threshold(&keys.vks).is_err());

        // Out-of-bounds key_index, empty verifying key, and cross-key signature rejected.
        let mut oob = m01.clone();
        oob.council_signatures[0].key_index = 3;
        assert!(oob.verify_council_threshold(&keys.vks).is_err());

        let mut empty_vks = keys.vks.clone();
        empty_vks[1].clear();
        assert!(m01.verify_council_threshold(&empty_vks).is_err());

        let mut swapped_vks = keys.vks.clone();
        swapped_vks.swap(0, 1);
        assert!(m01.verify_council_threshold(&swapped_vks).is_err());

        // Tampering ANY signed field of ApkReleaseManifest breaks verification.
        let mut t = m01.clone();
        t.application_id = "com.evil.app".into();
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.version_code += 1;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.min_sdk += 1;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.target_sdk -= 1;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.apk_size_bytes += 1;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.apk_sha256[0] ^= 0x01;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.apk_bao_root[15] ^= 0x80;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.signing_cert_sha256[31] ^= 0x01;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.min_schema_version += 1;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.release_notes.push('!');
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        let mut t = m01.clone();
        t.council_signatures[1].signature[0] ^= 0x01;
        assert!(t.verify_council_threshold(&keys.vks).is_err());

        // CBOR roundtrip preserves validity.
        let mut cbor = Vec::new();
        ciborium::into_writer(&m012, &mut cbor).unwrap();
        let dec: ApkReleaseManifest = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(dec, m012);
        assert_eq!(dec.verify_council_threshold(&keys.vks).unwrap(), 3);
    }

    #[test]
    fn witness_attestation_and_equivocation_proof_verification_matrix() {
        let w1 = witness_key(41);
        let w2 = witness_key(42);
        let sha_a = [0x11u8; 32];
        let sha_b = [0x22u8; 32];
        let bao_a = [0x33u8; 32];
        let bao_b = [0x44u8; 32];
        let cert = [0x55u8; 32];

        let att_a = ApkWitnessAttestation::sign_new(
            w1.vk.clone(),
            &w1.sk,
            100,
            sha_a,
            bao_a,
            cert,
            true,
            1_700_000_000,
        )
        .unwrap();
        assert!(att_a.verify());
        assert_eq!(att_a.witness_root_id, w1.root_id);

        // Tamper every field of ApkWitnessAttestation -> verify() must fail.
        let mut bad = att_a.clone();
        bad.witness_root_id[0] ^= 0x01;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.witness_suite03_vk.clear();
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.suite03_signature.clear();
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.version_code += 1;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.apk_sha256[0] ^= 0x01;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.apk_bao_root[0] ^= 0x01;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.signing_cert_sha256[0] ^= 0x01;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.is_seeder = false;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.timestamp_unix_s += 1;
        assert!(!bad.verify());

        let mut bad = att_a.clone();
        bad.suite03_signature[0] ^= 0x01;
        assert!(!bad.verify());

        // Equivocation #1: same witness, same version, different apk_sha256 -> VALID proof!
        let att_diff_sha = ApkWitnessAttestation::sign_new(
            w1.vk.clone(),
            &w1.sk,
            100,
            sha_b,
            bao_a,
            cert,
            false,
            1_700_000_010,
        )
        .unwrap();
        let proof_sha = ApkEquivocationProof { a: att_a.clone(), b: att_diff_sha };
        assert!(proof_sha.verify());

        // Equivocation #2: same witness, same version, same apk_sha256, different apk_bao_root -> VALID proof!
        let att_diff_bao = ApkWitnessAttestation::sign_new(
            w1.vk.clone(),
            &w1.sk,
            100,
            sha_a,
            bao_b,
            cert,
            true,
            1_700_000_020,
        )
        .unwrap();
        let proof_bao = ApkEquivocationProof { a: att_a.clone(), b: att_diff_bao };
        assert!(proof_bao.verify());

        // Non-equivocation: identical hashes (even with different timestamp / is_seeder) -> REJECTED!
        let att_same_hashes = ApkWitnessAttestation::sign_new(
            w1.vk.clone(),
            &w1.sk,
            100,
            sha_a,
            bao_a,
            cert,
            false,
            1_700_000_030,
        )
        .unwrap();
        assert!(!ApkEquivocationProof { a: att_a.clone(), b: att_same_hashes }.verify());

        // Different version_code -> REJECTED!
        let att_diff_ver = ApkWitnessAttestation::sign_new(
            w1.vk,
            &w1.sk,
            101,
            sha_b,
            bao_b,
            cert,
            true,
            1_700_000_040,
        )
        .unwrap();
        assert!(!ApkEquivocationProof { a: att_a.clone(), b: att_diff_ver }.verify());

        // Different witness_root_id -> REJECTED!
        let att_w2 = ApkWitnessAttestation::sign_new(
            w2.vk,
            &w2.sk,
            100,
            sha_b,
            bao_b,
            cert,
            true,
            1_700_000_050,
        )
        .unwrap();
        assert!(!ApkEquivocationProof { a: att_a, b: att_w2 }.verify());

        // Forged signature inside proof -> REJECTED!
        let mut forged_proof = proof_sha;
        forged_proof.b.suite03_signature[10] ^= 0x40;
        assert!(!forged_proof.verify());
    }

    #[test]
    fn four_axis_disjointness_ip_buckets_and_eligibility_thresholds() {
        // IPv4 /24 prefix bucketing and IPv6 /48 prefix bucketing.
        let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5)), 4000);
        let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 200)), 5000);
        let v4_c = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 11, 5)), 4000);
        assert_eq!(ip_prefix_bucket_from_socket_addr(v4_a), ip_prefix_bucket_from_socket_addr(v4_b));
        assert_ne!(ip_prefix_bucket_from_socket_addr(v4_a), ip_prefix_bucket_from_socket_addr(v4_c));

        let v6_a = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 1, 0, 0, 0, 1)), 4000);
        let v6_b = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0xffff, 0, 0, 0, 9)), 4001);
        let v6_c = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1235, 1, 0, 0, 0, 1)), 4000);
        assert_eq!(ip_prefix_bucket_from_socket_addr(v6_a), ip_prefix_bucket_from_socket_addr(v6_b));
        assert_ne!(ip_prefix_bucket_from_socket_addr(v6_a), ip_prefix_bucket_from_socket_addr(v6_c));

        // Loopback ports isolate local test peers across distinct buckets.
        let lo4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9001);
        let lo4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9002);
        let lo6_a = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9001);
        assert_ne!(ip_prefix_bucket_from_socket_addr(lo4_a), ip_prefix_bucket_from_socket_addr(lo4_b));
        assert_ne!(ip_prefix_bucket_from_socket_addr(lo4_a), ip_prefix_bucket_from_socket_addr(lo6_a));

        // Pairwise collision on each of the 4 axes independently fails `peers_are_4axis_disjoint`.
        let p_base = disjoint_peer(1, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16);
        let p_other = disjoint_peer(2, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16);
        assert!(peers_are_4axis_disjoint(&p_base, &p_other));

        let mut col_root = p_other;
        col_root.root_id = p_base.root_id;
        assert!(!peers_are_4axis_disjoint(&p_base, &col_root));

        let mut col_owner = p_other;
        col_owner.self_mesh_owner_id = p_base.self_mesh_owner_id;
        assert!(!peers_are_4axis_disjoint(&p_base, &col_owner));

        let mut col_voucher = p_other;
        col_voucher.first_hop_voucher_id = p_base.first_hop_voucher_id;
        assert!(!peers_are_4axis_disjoint(&p_base, &col_voucher));

        let mut col_ip = p_other;
        col_ip.ip_prefix_bucket = p_base.ip_prefix_bucket;
        assert!(!peers_are_4axis_disjoint(&p_base, &col_ip));

        // Eligibility boundaries for Checksum Witness & Apex Seeder.
        let witness_ok = mk_peer(1, 2, 3, 4, true, false, TAU_APK_WITNESS_Q32, 0);
        assert!(is_eligible_checksum_witness(&witness_ok));
        assert!(!is_eligible_apex_seeder(&witness_ok, true));

        let mut no_hw = witness_ok;
        no_hw.hardware_attested = false;
        assert!(!is_eligible_checksum_witness(&no_hw));

        let mut slashed = witness_ok;
        slashed.damp_slashed = true;
        assert!(!is_eligible_checksum_witness(&slashed));

        let mut low_et = witness_ok;
        low_et.eigentrust_q32 = TAU_APK_WITNESS_Q32 - 1;
        assert!(!is_eligible_checksum_witness(&low_et));

        let seeder_ok = mk_peer(10, 11, 12, 13, true, false, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16);
        assert!(is_eligible_apex_seeder(&seeder_ok, true));
        assert!(!is_eligible_apex_seeder(&seeder_ok, false));

        let mut low_seeder_et = seeder_ok;
        low_seeder_et.eigentrust_q32 = TAU_APEX_SEEDER_Q32 - 1;
        assert!(!is_eligible_apex_seeder(&low_seeder_et, true));

        let mut low_mbml = seeder_ok;
        low_mbml.mbml_ratio_q16 = MBML_RECIPROCAL_ONE_Q16 - 1;
        assert!(!is_eligible_apex_seeder(&low_mbml, true));
    }

    #[test]
    fn evaluate_disjoint_quorum_sybil_collapse_progress_and_selection_priority() {
        // Empty candidates -> 0 branches.
        let empty = evaluate_disjoint_quorum(&[]);
        assert_eq!(empty.selection, None);
        assert_eq!(empty.max_independent_branches_count, 0);
        assert!(!empty.has_apex_seeder);
        assert!(select_disjoint_seeder_and_witnesses(&[]).is_none());

        // 1, 2, 3 disjoint branches without 4th -> incremental branch counts 1, 2, 3.
        let p0 = disjoint_peer(0, TAU_APEX_SEEDER_Q32 + 100, MBML_RECIPROCAL_ONE_Q16 + 100);
        let p1 = disjoint_peer(1, TAU_APK_WITNESS_Q32 + 50, 0);
        let p2 = disjoint_peer(2, TAU_APK_WITNESS_Q32 + 60, 0);
        let p3 = disjoint_peer(3, TAU_APK_WITNESS_Q32 + 70, 0);

        let e1 = evaluate_disjoint_quorum(&[(p0, true)]);
        assert_eq!(e1.max_independent_branches_count, 1);
        assert!(e1.has_apex_seeder);
        assert!(e1.selection.is_none());

        let e2 = evaluate_disjoint_quorum(&[(p0, true), (p1, false)]);
        assert_eq!(e2.max_independent_branches_count, 2);
        assert!(e2.selection.is_none());

        let e3 = evaluate_disjoint_quorum(&[(p0, true), (p1, false), (p2, false)]);
        assert_eq!(e3.max_independent_branches_count, 3);
        assert!(e3.selection.is_none());

        // 4 genuinely disjoint witnesses WITHOUT an Apex Seeder -> selection is None & has_apex_seeder == false.
        let no_seeder = evaluate_disjoint_quorum(&[(p0, false), (p1, false), (p2, false), (p3, false)]);
        assert!(no_seeder.selection.is_none());
        assert!(!no_seeder.has_apex_seeder);

        // Sybil attack: 10 very high-trust peers all vouched by voucher [0xF0; 32] collapse to 1 branch,
        // while 4 genuinely disjoint lower-trust peers still form a valid `1+3` quorum!
        let mut sybil_and_honest = Vec::new();
        for s in 0..10u8 {
            let mut syb = disjoint_peer(20 + s, u32::MAX - u32::from(s), u32::MAX);
            syb.first_hop_voucher_id = [0xF0u8; 32];
            sybil_and_honest.push((syb, true));
        }
        sybil_and_honest.extend([(p0, true), (p1, false), (p2, false), (p3, false)]);

        let eval = evaluate_disjoint_quorum(&sybil_and_honest);
        let sel = eval.selection.expect("honest disjoint branches must still succeed");
        assert_eq!(eval.max_independent_branches_count, REQUIRED_QUORUM_BRANCHES);
        assert_eq!(sel.max_independent_branches_count, REQUIRED_QUORUM_BRANCHES);
        assert!(is_valid_4branch_tuple(&sel.seeder, &sel.witnesses[0], &sel.witnesses[1], &sel.witnesses[2], true));

        // Duplicate root_id entries merge `is_seeder` via OR without allowing self-pairing.
        let dup_merged = evaluate_disjoint_quorum(&[(p0, false), (p0, true), (p1, false), (p2, false), (p3, false)]);
        let sel_dup = dup_merged.selection.unwrap();
        assert_eq!(sel_dup.seeder.root_id, p0.root_id);
        assert!(select_disjoint_seeder_and_witnesses(&[(p0, true), (p1, false), (p2, false), (p3, false)]).is_some());

        // Higher-reputation Apex Seeder is prioritized when multiple seeders are eligible.
        let p_best = disjoint_peer(10, TAU_APEX_SEEDER_Q32 + 500_000, MBML_RECIPROCAL_ONE_Q16 + 50_000);
        let multi = select_disjoint_seeder_and_witnesses(&[(p0, true), (p1, false), (p2, false), (p3, false), (p_best, true)]).unwrap();
        assert_eq!(multi.seeder.root_id, p_best.root_id);
    }

    #[test]
    fn mycbao11_slice_extraction_verification_and_tamper_rejection() {
        // Test exact single-chunk (<16 KiB), boundary (16 KiB, 32 KiB), and multi-chunk (50 KiB) artifacts.
        for size in [1usize, 1_024, APK_BAO_CHUNK_GROUP_BYTES, APK_BAO_CHUNK_GROUP_BYTES * 2, 50_000] {
            let apk: Vec<u8> = (0..size).map(|i| ((i * 53 + 17) & 0xFF) as u8).collect();
            let (sha, bao_root, outboard) = compute_apk_hashes_and_outboard(&apk);
            assert_eq!(sha, <[u8; 32]>::from(Sha256::digest(&apk)));
            if size > APK_BAO_CHUNK_GROUP_BYTES {
                assert!(!outboard.is_empty());
            } else {
                assert!(outboard.is_empty());
            }

            let num_groups = (size as u64).div_ceil(APK_BAO_CHUNK_GROUP_BYTES as u64);
            let mut reassembled = Vec::with_capacity(size);
            for grp in 0..num_groups {
                let slice = extract_apk_bao_slice(&apk, grp).unwrap();
                assert_eq!(&slice[0..8], &MYCBAO11_MAGIC);
                assert_eq!(slice[15], MYCBAO11_CHUNK_LOG);
                let verified = verify_apk_bao_slice(size as u64, &bao_root, grp, &slice).unwrap();
                reassembled.extend_from_slice(&verified);
            }
            assert_eq!(reassembled, apk);

            // Out-of-range group index fails both extraction and verification.
            assert!(extract_apk_bao_slice(&apk, num_groups).is_err());
            let first_slice = extract_apk_bao_slice(&apk, 0).unwrap();
            assert!(verify_apk_bao_slice(size as u64, &bao_root, num_groups, &first_slice).is_err());
        }

        // Empty and > MAX_APK_SIZE_BYTES checks.
        assert!(extract_apk_bao_slice(&[], 0).is_err());
        assert!(verify_apk_bao_slice(0, &[0u8; 32], 0, &[0u8; 32]).is_err());
        assert!(verify_apk_bao_slice(MAX_APK_SIZE_BYTES + 1, &[0u8; 32], 0, &[0u8; 32]).is_err());
        assert!(extract_apk_bao_slice(b"apk", u64::MAX).is_err());

        // Header and Merkle tampering checks on a 40 KiB multi-group APK (non-repeating across 16 KiB groups).
        let apk: Vec<u8> = (0..40_000usize).map(|i| ((i ^ (i >> 8)) & 0xFF) as u8).collect();
        let (_, bao_root, _) = compute_apk_hashes_and_outboard(&apk);
        let slice0 = extract_apk_bao_slice(&apk, 0).unwrap();
        let slice1 = extract_apk_bao_slice(&apk, 1).unwrap();

        // Short header, bad magic, bad chunk_log, total_len mismatch.
        assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &slice0[..15]).is_err());

        let mut bad_magic = slice0.clone();
        bad_magic[7] = b'0';
        assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &bad_magic).is_err());

        let mut bad_log = slice0.clone();
        bad_log[15] = 3;
        assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &bad_log).is_err());

        let mut bad_len = slice0.clone();
        bad_len[8] ^= 0x01;
        assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &bad_len).is_err());

        // Wrong expected_bao_root and swapped slice index rejected.
        let mut wrong_root = bao_root;
        wrong_root[0] ^= 0x01;
        assert!(verify_apk_bao_slice(apk.len() as u64, &wrong_root, 0, &slice0).is_err());
        assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &slice1).is_err());

        // Single-bit flip in Bao payload / parent hashes rejected.
        for offset in [MYCBAO11_HEADER_LEN, MYCBAO11_HEADER_LEN + 32, slice0.len() - 1] {
            let mut tampered = slice0.clone();
            tampered[offset] ^= 0x01;
            assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &tampered).is_err());
        }
    }

    #[test]
    fn pre_update_snapshot_post_update_migration_and_rollback_matrix() {
        let secret = [0x6Au8; 32];
        let wrong_secret = [0x6Bu8; 32];
        let plaintext = b"{\"handle\":\"alice\",\"posts\":42}";

        // 1. No pending_upgrade.cbor -> Ok(None).
        let empty_dir = TempDirGuard::new("no-pending");
        assert_eq!(complete_or_rollback_post_update_migration(empty_dir.path(), 10, &secret).unwrap(), None);
        assert!(create_pre_update_snapshot(empty_dir.path(), 1, 2).is_err());

        // Invalid MYC6 header or short vault fails snapshot creation.
        let vault_path = empty_dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vault_path, b"BAD3short").unwrap();
        assert!(create_pre_update_snapshot(empty_dir.path(), 1, 2).is_err());

        // 2. Test all 3 accepted MYC6 vault key derivations migrate cleanly and re-seal with a fresh nonce.
        for (idx, domain) in [
            Some("mycelium-self-recovery-epoch0-key"),
            Some("mycelium-apk-migration-wrap"),
            None,
        ]
        .into_iter()
        .enumerate()
        {
            let dir = TempDirGuard::new(&format!("migrate-{idx}"));
            let vp = dir.path().join(LOCAL_SOCIAL_STATE_FILE);
            let original_vault = seal_fabric_vault_with_domain(domain, &secret, plaintext);
            write_bytes_atomic_sync(&vp, &original_vault).unwrap();

            let rollback_path = create_pre_update_snapshot(dir.path(), 10, 11).unwrap();
            assert!(rollback_path.exists());
            assert!(dir.path().join("migrations/pending_upgrade.cbor").exists());

            // Before update completes (`active_version_code < to_version_code`), migration waits (`Ok(None)`).
            assert_eq!(complete_or_rollback_post_update_migration(dir.path(), 10, &secret).unwrap(), None);
            assert!(dir.path().join("migrations/pending_upgrade.cbor").exists());

            // After update completes (`active_version_code >= to_version_code`), vault re-seals & pending clears.
            let report = complete_or_rollback_post_update_migration(dir.path(), 11, &secret).unwrap().unwrap();
            assert_eq!(report.outcome, MigrationOutcome::Migrated);
            assert!(!report.rolled_back);
            assert_eq!(report.from_version_code, 10);
            assert_eq!(report.to_version_code, 11);
            assert!(!dir.path().join("migrations/pending_upgrade.cbor").exists());

            let resealed = std::fs::read(&vp).unwrap();
            assert_ne!(resealed, original_vault);
            assert_eq!(decrypt_fabric_vault_with_domain(domain, &secret, &resealed).unwrap(), plaintext);
        }

        // 3. Corrupted live vault triggers atomic rollback to pre-update snapshot!
        let rb_dir = TempDirGuard::new("rollback");
        let rb_vp = rb_dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        let good_vault = seal_fabric_vault_with_domain(Some("mycelium-self-recovery-epoch0-key"), &secret, plaintext);
        write_bytes_atomic_sync(&rb_vp, &good_vault).unwrap();
        create_pre_update_snapshot(rb_dir.path(), 20, 21).unwrap();

        // Simulate post-update bug corrupting live vault file on disk.
        let mut corrupted = good_vault.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        write_bytes_atomic_sync(&rb_vp, &corrupted).unwrap();

        let rb_report = complete_or_rollback_post_update_migration(rb_dir.path(), 21, &secret).unwrap().unwrap();
        assert_eq!(rb_report.outcome, MigrationOutcome::RolledBack);
        assert!(rb_report.rolled_back);
        assert_eq!(rb_report.from_version_code, 20);
        assert_eq!(rb_report.to_version_code, 21);
        assert!(!rb_dir.path().join("migrations/pending_upgrade.cbor").exists());
        assert_eq!(std::fs::read(&rb_vp).unwrap(), good_vault);

        // 4. When BOTH live vault and rollback fail AEAD (wrong secret), returns Err and leaves live file untouched.
        let fail_dir = TempDirGuard::new("both-bad");
        let fail_vp = fail_dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&fail_vp, &good_vault).unwrap();
        create_pre_update_snapshot(fail_dir.path(), 30, 31).unwrap();
        assert!(complete_or_rollback_post_update_migration(fail_dir.path(), 31, &wrong_secret).is_err());
        assert_eq!(std::fs::read(&fail_vp).unwrap(), good_vault);
    }

    #[test]
    fn five_lock_authorize_apk_install_scalar_exhaustive_matrix() {
        let version_pairs = [(1u64, 0u64), (10, 10), (10, 11), (u64::MAX - 1, u64::MAX)];
        for (installed, candidate) in version_pairs {
            for council_sigs in [0usize, 1, 2, 3] {
                for cert_matches in [false, true] {
                    for quorum_ok in [false, true] {
                        for equivocated in [false, true] {
                            for bao_verified in [false, true] {
                                let expected = candidate > installed
                                    && council_sigs >= MIN_SUITE01_RELEASE_SIGS
                                    && cert_matches
                                    && quorum_ok
                                    && !equivocated
                                    && bao_verified;
                                let actual = authorize_apk_install_scalar(
                                    installed,
                                    candidate,
                                    council_sigs,
                                    cert_matches,
                                    quorum_ok,
                                    equivocated,
                                    bao_verified,
                                );
                                assert_eq!(
                                    actual, expected,
                                    "lock matrix mismatch for inst={installed} cand={candidate} sigs={council_sigs} cert={cert_matches} quorum={quorum_ok} eq={equivocated} bao={bao_verified}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn apk_updater_state_default_and_download_progress_structures() {
        let st = ApkUpdaterState::default();
        assert!(st.installed_apk_path.is_none());
        assert!(st.installed_apk_meta.is_none());
        assert_eq!(st.installed_version_code, 1);
        assert_eq!(st.installed_schema_version, CURRENT_APK_SCHEMA_VERSION);
        assert_eq!(st.installed_signing_cert_sha256, [0u8; 32]);
        assert!(st.council_suite01_vks.iter().all(Vec::is_empty));
        assert!(st.slashed_equivocators.is_empty());
        assert!(st.equivocation_proofs.is_empty());
        assert!(st.peer_lineages.is_empty());
        assert!(st.candidate_manifests.is_empty());
        assert!(st.witnesses_by_version.is_empty());
        assert!(st.seeded_apks.is_empty());
        assert!(st.in_progress_downloads.is_empty());
        assert!(st.staged_verified_apk.is_none());
        assert!(st.last_migration_report.is_none());
        assert!(st.last_rejected_reason.is_none());

        let m = sample_manifest();
        let prog = ApkDownloadProgress {
            manifest: m.clone(),
            total_chunks: 4,
            verified_chunks: BTreeMap::from([(0, vec![1u8; 16])]),
            next_request_chunk: 1,
        };
        assert_eq!(prog.total_chunks, 4);
        assert_eq!(prog.next_request_chunk, 1);

        let staged = StagedVerifiedApk {
            version_code: m.version_code,
            apk_sha256: m.apk_sha256,
            apk_bao_root: m.apk_bao_root,
            signing_cert_sha256: m.signing_cert_sha256,
            apk_size_bytes: m.apk_size_bytes,
            staged_path: PathBuf::from("/tmp/staged.apk"),
            verified_branches: REQUIRED_QUORUM_BRANCHES,
            council_sigs_verified: MIN_SUITE01_RELEASE_SIGS,
        };
        assert_eq!(staged.verified_branches, 4);
        assert_eq!(staged.council_sigs_verified, 2);
    }

    #[test]
    fn is_valid_4branch_tuple_rejects_every_pairwise_axis_collision() {
        let base = [
            disjoint_peer(1, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16),
            disjoint_peer(2, TAU_APK_WITNESS_Q32, 0),
            disjoint_peer(3, TAU_APK_WITNESS_Q32, 0),
            disjoint_peer(4, TAU_APK_WITNESS_Q32, 0),
        ];
        assert!(is_valid_4branch_tuple(&base[0], &base[1], &base[2], &base[3], true));
        assert!(!is_valid_4branch_tuple(&base[0], &base[1], &base[2], &base[3], false));

        // Every unordered pair (i, j) colliding on any of the 4 axes must fail!
        for i in 0..4usize {
            for j in (i + 1)..4usize {
                for axis in 0..4u8 {
                    let mut peers = base;
                    match axis {
                        0 => peers[j].root_id = peers[i].root_id,
                        1 => peers[j].self_mesh_owner_id = peers[i].self_mesh_owner_id,
                        2 => peers[j].first_hop_voucher_id = peers[i].first_hop_voucher_id,
                        _ => peers[j].ip_prefix_bucket = peers[i].ip_prefix_bucket,
                    }
                    assert!(
                        !is_valid_4branch_tuple(&peers[0], &peers[1], &peers[2], &peers[3], true),
                        "collision on pair ({i},{j}) axis {axis} was not rejected"
                    );
                }
            }
        }

        // Unattested or slashed witness at any slot fails.
        for slot in 0..4usize {
            let mut no_hw = base;
            no_hw[slot].hardware_attested = false;
            assert!(!is_valid_4branch_tuple(&no_hw[0], &no_hw[1], &no_hw[2], &no_hw[3], true));

            let mut slashed = base;
            slashed[slot].damp_slashed = true;
            assert!(!is_valid_4branch_tuple(&slashed[0], &slashed[1], &slashed[2], &slashed[3], true));
        }
    }

    #[test]
    fn evaluate_disjoint_quorum_voucher_cap_and_self_mesh_collapse() {
        // Flood with 30 high-reputation Sybils across 10 vouchers (3 each = 30 slots),
        // followed by 4 lower-reputation honest disjoint branches -> honest 4 still win!
        let mut cands = Vec::new();
        for v in 0..10u8 {
            for k in 0..5u8 {
                let id = 100 + v * 5 + k;
                let mut p = mk_peer(id, 200 + v, 50 + v, 10 + v, true, false, u32::MAX - u32::from(k), u32::MAX);
                // Force all 50 Sybils to share a single self_mesh_owner_id -> cannot form 2 disjoint branches among themselves!
                p.self_mesh_owner_id = [0x99u8; 32];
                cands.push((p, true));
            }
        }
        let h0 = disjoint_peer(1, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16);
        let h1 = disjoint_peer(2, TAU_APK_WITNESS_Q32, 0);
        let h2 = disjoint_peer(3, TAU_APK_WITNESS_Q32, 0);
        let h3 = disjoint_peer(4, TAU_APK_WITNESS_Q32, 0);
        cands.extend([(h0, true), (h1, false), (h2, false), (h3, false)]);

        let eval = evaluate_disjoint_quorum(&cands);
        let sel = eval.selection.expect("honest 4-axis disjoint peers must overcome Sybil flood");
        assert_eq!(eval.max_independent_branches_count, 4);
        assert!(sel.seeder.root_id == h0.root_id || sel.witnesses.iter().any(|w| w.root_id == h1.root_id));
        assert!(is_valid_4branch_tuple(&sel.seeder, &sel.witnesses[0], &sel.witnesses[1], &sel.witnesses[2], true));

        // 4 peers sharing the same self_mesh_owner_id collapse to 1 independent branch!
        let mut same_mesh = [h0, h1, h2, h3];
        for p in &mut same_mesh {
            p.self_mesh_owner_id = [0x7Eu8; 32];
        }
        let collapsed = evaluate_disjoint_quorum(&[(same_mesh[0], true), (same_mesh[1], false), (same_mesh[2], false), (same_mesh[3], false)]);
        assert!(collapsed.selection.is_none());
        assert_eq!(collapsed.max_independent_branches_count, 1);

        // Tie-break on mbml_ratio_q16 when eigentrust_q32 is identical among two seeders.
        let s_low_mbml = disjoint_peer(11, TAU_APEX_SEEDER_Q32 + 10, MBML_RECIPROCAL_ONE_Q16 + 10);
        let s_high_mbml = disjoint_peer(12, TAU_APEX_SEEDER_Q32 + 10, MBML_RECIPROCAL_ONE_Q16 + 500);
        let tie_sel = select_disjoint_seeder_and_witnesses(&[(s_low_mbml, true), (s_high_mbml, true), (h1, false), (h2, false), (h3, false)]).unwrap();
        assert_eq!(tie_sel.seeder.root_id, s_high_mbml.root_id);

        // Only ineligible (unattested / slashed / low-EigenTrust) candidates -> 0 branches.
        let mut bad_a = h0;
        bad_a.hardware_attested = false;
        let mut bad_b = h1;
        bad_b.damp_slashed = true;
        let mut bad_c = h2;
        bad_c.eigentrust_q32 = TAU_APK_WITNESS_Q32 - 1;
        let none_elig = evaluate_disjoint_quorum(&[(bad_a, true), (bad_b, false), (bad_c, false)]);
        assert_eq!(none_elig.max_independent_branches_count, 0);
        assert!(!none_elig.has_apex_seeder);
        assert!(none_elig.selection.is_none());
    }

    #[test]
    fn manifest_length_prefix_domain_separation_and_json_serde_formats() {
        let mut m1 = sample_manifest();
        m1.application_id = "com.mycelium.app".into();
        m1.release_notes = "37notes".into();

        let mut m2 = m1.clone();
        m2.application_id = "com.mycelium.app3".into();
        m2.release_notes = "7notes".into();
        assert_ne!(m1.canonical_signing_bytes(), m2.canonical_signing_bytes());

        // MigrationOutcome & MigrationReport camelCase JSON representation.
        let rep = MigrationReport {
            outcome: MigrationOutcome::RolledBack,
            from_version_code: 41,
            to_version_code: 42,
            rolled_back: true,
            preserved_posts: 17,
            handle: "alice.myc".into(),
        };
        let json = serde_json::to_string(&rep).unwrap();
        assert!(json.contains("\"outcome\":\"rolledBack\""));
        assert!(json.contains("\"rolledBack\":true"));
        assert!(json.contains("\"fromVersionCode\":41"));
        assert!(json.contains("\"toVersionCode\":42"));
        let rep_dec: MigrationReport = serde_json::from_str(&json).unwrap();
        assert_eq!(rep_dec, rep);
    }

    #[test]
    fn witness_and_equivocation_cbor_roundtrip_and_batch_validation() {
        let witnesses = [witness_key(51), witness_key(52), witness_key(53), witness_key(54)];
        let sha = [0xAAu8; 32];
        let bao = [0xBBu8; 32];
        let cert = [0xCCu8; 32];

        let atts: Vec<ApkWitnessAttestation> = witnesses
            .iter()
            .enumerate()
            .map(|(i, w)| {
                ApkWitnessAttestation::sign_new(
                    w.vk.clone(),
                    &w.sk,
                    77,
                    sha,
                    bao,
                    cert,
                    i == 0,
                    1_700_100_000 + i as u64,
                )
                .unwrap()
            })
            .collect();

        for att in &atts {
            let mut buf = Vec::new();
            ciborium::into_writer(att, &mut buf).unwrap();
            let dec: ApkWitnessAttestation = ciborium::from_reader(buf.as_slice()).unwrap();
            assert_eq!(&dec, att);
            assert!(dec.verify());
        }

        // Equivocation proof CBOR roundtrip.
        let rogue = ApkWitnessAttestation::sign_new(
            witnesses[1].vk.clone(),
            &witnesses[1].sk,
            77,
            [0xDDu8; 32],
            bao,
            cert,
            false,
            1_700_100_099,
        )
        .unwrap();
        let proof = ApkEquivocationProof { a: atts[1].clone(), b: rogue };
        let mut pbuf = Vec::new();
        ciborium::into_writer(&proof, &mut pbuf).unwrap();
        let pdec: ApkEquivocationProof = ciborium::from_reader(pbuf.as_slice()).unwrap();
        assert_eq!(pdec, proof);
        assert!(pdec.verify());
    }

    #[test]
    fn mycbao11_header_bounds_1024_edge_sizes_and_truncation_matrix() {
        // Header encoding boundary checks delegated to mycelium_vault (including 56-bit ceiling).
        assert_eq!(
            mycelium_vault::decode_mycb_header(&mycelium_vault::encode_mycb_header(1, MYCBAO11_CHUNK_LOG).unwrap()).unwrap(),
            (1, MYCBAO11_CHUNK_LOG)
        );
        assert_eq!(
            mycelium_vault::decode_mycb_header(&mycelium_vault::encode_mycb_header(MAX_APK_SIZE_BYTES, MYCBAO11_CHUNK_LOG).unwrap()).unwrap(),
            (MAX_APK_SIZE_BYTES, MYCBAO11_CHUNK_LOG)
        );
        assert!(mycelium_vault::encode_mycb_header(1u64 << 56, MYCBAO11_CHUNK_LOG).is_err());
        assert!(extract_apk_bao_slice(&[], 0).is_err());

        // Exact 1024-byte and 16 KiB boundary sizes (-1, 0, +1).
        for size in [1_023usize, 1_024, 1_025, 16_383, 16_384, 16_385, 32_767, 32_768, 32_769] {
            let apk: Vec<u8> = (0..size).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
            let (_, bao_root, _) = compute_apk_hashes_and_outboard(&apk);
            let groups = (size as u64).div_ceil(APK_BAO_CHUNK_GROUP_BYTES as u64);
            let mut out = Vec::with_capacity(size);
            for g in 0..groups {
                let slice = extract_apk_bao_slice(&apk, g).unwrap();
                // Truncating any non-trivial number of bytes from the encoded Bao slice must fail!
                for cut in [1usize, 8, 32] {
                    if slice.len() > MYCBAO11_HEADER_LEN + cut {
                        assert!(
                            verify_apk_bao_slice(size as u64, &bao_root, g, &slice[..slice.len() - cut]).is_err(),
                            "truncated slice (size={size}, g={g}, cut={cut}) was not rejected"
                        );
                    }
                }
                let dec = verify_apk_bao_slice(size as u64, &bao_root, g, &slice).unwrap();
                out.extend_from_slice(&dec);
            }
            assert_eq!(out, apk);
        }
    }

    #[test]
    fn migration_handles_missing_and_zero_byte_live_vault_and_corrupt_pending_cbor() {
        let secret = [0x4Cu8; 32];
        let plaintext = b"surviving-social-graph";

        // Missing live vault after update -> RolledBack restores from snapshot!
        let dir_missing = TempDirGuard::new("missing-live");
        let vp_missing = dir_missing.path().join(LOCAL_SOCIAL_STATE_FILE);
        let good = seal_fabric_vault_with_domain(Some("mycelium-apk-migration-wrap"), &secret, plaintext);
        write_bytes_atomic_sync(&vp_missing, &good).unwrap();
        create_pre_update_snapshot(dir_missing.path(), 5, 6).unwrap();
        std::fs::remove_file(&vp_missing).unwrap();
        assert!(!vp_missing.exists());

        let rep = complete_or_rollback_post_update_migration(dir_missing.path(), 6, &secret).unwrap().unwrap();
        assert_eq!(rep.outcome, MigrationOutcome::RolledBack);
        assert!(rep.rolled_back);
        assert_eq!(std::fs::read(&vp_missing).unwrap(), good);

        // Zero-byte live vault -> RolledBack restores from snapshot!
        let dir_zero = TempDirGuard::new("zero-live");
        let vp_zero = dir_zero.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vp_zero, &good).unwrap();
        create_pre_update_snapshot(dir_zero.path(), 7, 8).unwrap();
        write_bytes_atomic_sync(&vp_zero, &[]).unwrap();

        let rep_z = complete_or_rollback_post_update_migration(dir_zero.path(), 8, &secret).unwrap().unwrap();
        assert_eq!(rep_z.outcome, MigrationOutcome::RolledBack);
        assert_eq!(std::fs::read(&vp_zero).unwrap(), good);

        // Corrupt pending_upgrade.cbor -> returns Err without touching vault.
        let dir_bad_cbor = TempDirGuard::new("bad-pending-cbor");
        let vp_bad = dir_bad_cbor.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vp_bad, &good).unwrap();
        create_pre_update_snapshot(dir_bad_cbor.path(), 1, 2).unwrap();
        write_bytes_atomic_sync(&dir_bad_cbor.path().join("migrations/pending_upgrade.cbor"), b"\xff\xffbad-cbor").unwrap();
        assert!(complete_or_rollback_post_update_migration(dir_bad_cbor.path(), 2, &secret).is_err());
        assert_eq!(std::fs::read(&vp_bad).unwrap(), good);

        // write_bytes_atomic_sync overwrites cleanly and leaves no `.tmp` artifact.
        let target = dir_bad_cbor.path().join("nested/atomic.bin");
        write_bytes_atomic_sync(&target, b"v1").unwrap();
        write_bytes_atomic_sync(&target, b"v2-longer").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v2-longer");
        assert!(!dir_bad_cbor.path().join("nested/atomic.bin.tmp").exists());
    }

    #[test]
    fn end_to_end_five_lock_apk_upgrade_and_transactional_vault_migration() {
        let dir = TempDirGuard::new("e2e-5lock");
        let secret = [0x91u8; 32];
        let social_pt = b"{\"handle\":\"founder.myc\",\"posts\":128}";
        let vault_path = dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vault_path, &seal_fabric_vault_with_domain(None, &secret, social_pt)).unwrap();

        // Prepare candidate 40 KiB APK bytes and compute canonical SHA-256 + 16 KiB MYCBAO11 root.
        let apk_bytes: Vec<u8> = (0..40_960usize).map(|i| ((i * 29 + 5) & 0xFF) as u8).collect();
        let (apk_sha256, apk_bao_root, _) = compute_apk_hashes_and_outboard(&apk_bytes);
        let pinned_cert = [0x7Cu8; 32];

        // Lock 1: 2-of-3 Suite 0x01 offline council signatures.
        let keys = council_keys();
        let mut manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 2,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: apk_bytes.len() as u64,
            apk_sha256,
            apk_bao_root,
            signing_cert_sha256: pinned_cert,
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: "End-to-end 5-lock verified release".into(),
            council_signatures: Vec::new(),
        };
        manifest.sign_with_council_key(0, &keys.sks[0]).unwrap();
        manifest.sign_with_council_key(2, &keys.sks[2]).unwrap();
        let council_sigs = manifest.verify_council_threshold(&keys.vks).unwrap();
        assert_eq!(council_sigs, 2);

        // Lock 2 & 3: 4-axis disjoint 1 Apex Seeder + 3 Checksum Witnesses signing Suite 0x03 attestations.
        let w_keys = [witness_key(61), witness_key(62), witness_key(63), witness_key(64)];
        let mut candidates = Vec::new();
        for (idx, wk) in w_keys.iter().enumerate() {
            let is_seeder = idx == 0;
            let att = ApkWitnessAttestation::sign_new(
                wk.vk.clone(),
                &wk.sk,
                manifest.version_code,
                manifest.apk_sha256,
                manifest.apk_bao_root,
                manifest.signing_cert_sha256,
                is_seeder,
                1_700_200_000 + idx as u64,
            )
            .unwrap();
            assert!(att.verify());
            let mut lin = disjoint_peer((idx + 1) as u8, TAU_APEX_SEEDER_Q32 + 1000, MBML_RECIPROCAL_ONE_Q16 + 1000);
            lin.root_id = wk.root_id;
            candidates.push((lin, is_seeder));
        }
        let quorum = select_disjoint_seeder_and_witnesses(&candidates).expect("4-branch quorum satisfied");
        assert_eq!(quorum.max_independent_branches_count, REQUIRED_QUORUM_BRANCHES);

        // Lock 4: Stream and Bao-verify every 16 KiB MYCBAO11 chunk group, then confirm full SHA-256.
        let total_groups = manifest.apk_size_bytes.div_ceil(APK_BAO_CHUNK_GROUP_BYTES as u64);
        let mut downloaded = Vec::with_capacity(apk_bytes.len());
        for grp in 0..total_groups {
            let slice = extract_apk_bao_slice(&apk_bytes, grp).unwrap();
            let chunk = verify_apk_bao_slice(manifest.apk_size_bytes, &manifest.apk_bao_root, grp, &slice).unwrap();
            downloaded.extend_from_slice(&chunk);
        }
        assert_eq!(<[u8; 32]>::from(Sha256::digest(&downloaded)), manifest.apk_sha256);

        // Lock 5: Scalar gate authorizes install when all 5 locks hold.
        let cert_matches = manifest.signing_cert_sha256 == pinned_cert;
        let allowed = authorize_apk_install_scalar(1, manifest.version_code, council_sigs, cert_matches, true, false, true);
        assert!(allowed);

        let staged_path = dir.path().join("staged/mycelium-update.apk");
        write_bytes_atomic_sync(&staged_path, &downloaded).unwrap();
        assert_eq!(std::fs::read(&staged_path).unwrap(), apk_bytes);

        // Pre-update snapshot + post-update migration at version 2.
        create_pre_update_snapshot(dir.path(), 1, manifest.version_code).unwrap();
        let report = complete_or_rollback_post_update_migration(dir.path(), manifest.version_code, &secret).unwrap().unwrap();
        assert_eq!(report.outcome, MigrationOutcome::Migrated);
        assert!(!report.rolled_back);
        let migrated_raw = std::fs::read(&vault_path).unwrap();
        assert_eq!(decrypt_fabric_vault_with_domain(None, &secret, &migrated_raw).unwrap(), social_pt);
    }

    #[test]
    fn council_key_error_paths_utf8_release_notes_and_out_of_order_signing() {
        let keys = council_keys();
        let mut m = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: u64::MAX,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: MAX_APK_SIZE_BYTES,
            apk_sha256: [0x5Au8; 32],
            apk_bao_root: [0xA5u8; 32],
            signing_cert_sha256: [0x3Cu8; 32],
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: String::new(),
            council_signatures: Vec::new(),
        };
        // Signing with truncated secret key fails cleanly.
        assert!(m.sign_with_council_key(0, &[0u8; 8]).is_err());

        // Sign out-of-order (2, 0, 1) and overwrite index 2.
        m.sign_with_council_key(2, &keys.sks[2]).unwrap();
        m.sign_with_council_key(0, &keys.sks[0]).unwrap();
        m.sign_with_council_key(2, &keys.sks[2]).unwrap();
        assert_eq!(m.council_signatures.len(), 2);
        assert_eq!(m.verify_council_threshold(&keys.vks).unwrap(), 2);

        m.sign_with_council_key(1, &keys.sks[1]).unwrap();
        assert_eq!(m.verify_council_threshold(&keys.vks).unwrap(), 3);

        // Multi-byte UTF-8 notes also sign & verify deterministically.
        m.release_notes = "🍄 Release notes — (安全更新)".into();
        m.council_signatures.clear();
        m.sign_with_council_key(1, &keys.sks[1]).unwrap();
        m.sign_with_council_key(2, &keys.sks[2]).unwrap();
        assert_eq!(m.verify_council_threshold(&keys.vks).unwrap(), 2);
    }

    #[test]
    fn witness_invalid_sk_timestamp_extremes_and_cert_only_diff_equivocation_rejection() {
        let w = witness_key(71);
        assert!(ApkWitnessAttestation::sign_new(
            w.vk.clone(),
            &[0u8; 4],
            1,
            [0x11u8; 32],
            [0x22u8; 32],
            [0x33u8; 32],
            false,
            0,
        )
        .is_err());

        let att_t0 = ApkWitnessAttestation::sign_new(
            w.vk.clone(),
            &w.sk,
            55,
            [0x11u8; 32],
            [0x22u8; 32],
            [0x33u8; 32],
            false,
            0,
        )
        .unwrap();
        let att_tmax = ApkWitnessAttestation::sign_new(
            w.vk,
            &w.sk,
            55,
            [0x11u8; 32],
            [0x22u8; 32],
            [0x44u8; 32],
            true,
            u64::MAX,
        )
        .unwrap();
        assert!(att_t0.verify());
        assert!(att_tmax.verify());
        // Identical `(apk_sha256, apk_bao_root)` is NOT an APK hash equivocation even if cert differs.
        assert!(!ApkEquivocationProof { a: att_t0, b: att_tmax }.verify());
    }

    #[test]
    fn mycbao11_cross_artifact_slice_substitution_and_header_boundaries() {
        let len = 49_152usize; // Exact 3 * 16 KiB groups.
        let apk_a: Vec<u8> = (0..len).map(|i| ((i * 13 + 1) & 0xFF) as u8).collect();
        let mut apk_b = apk_a.clone();
        apk_b[0] ^= 0x01;
        apk_b[16_384] ^= 0x01;
        apk_b[32_768] ^= 0x01;

        let (_, root_a, _) = compute_apk_hashes_and_outboard(&apk_a);
        let (_, root_b, _) = compute_apk_hashes_and_outboard(&apk_b);
        assert_ne!(root_a, root_b);

        for grp in 0..3u64 {
            let slice_a = extract_apk_bao_slice(&apk_a, grp).unwrap();
            let slice_b = extract_apk_bao_slice(&apk_b, grp).unwrap();
            assert_eq!(verify_apk_bao_slice(len as u64, &root_a, grp, &slice_a).unwrap(), &apk_a[(grp as usize * 16_384)..((grp as usize + 1) * 16_384)]);
            assert_eq!(verify_apk_bao_slice(len as u64, &root_b, grp, &slice_b).unwrap(), &apk_b[(grp as usize * 16_384)..((grp as usize + 1) * 16_384)]);
            // Cross-mixing slice_b against root_a fails Merkle verification on every group!
            assert!(verify_apk_bao_slice(len as u64, &root_a, grp, &slice_b).is_err());
            assert!(verify_apk_bao_slice(len as u64, &root_b, grp, &slice_a).is_err());
        }

        // Header checks on exact 15-byte vs 16-byte buffers.
        assert!(verify_apk_bao_slice(123_456, &root_a, 0, &[0u8; 15]).is_err());
        let mut hdr = mycelium_vault::encode_mycb_header(123_456, MYCBAO11_CHUNK_LOG).unwrap();
        assert_eq!(mycelium_vault::decode_mycb_header(&hdr).unwrap(), (123_456, MYCBAO11_CHUNK_LOG));
        hdr[0] = b'X';
        assert!(mycelium_vault::decode_mycb_header(&hdr).is_err());
    }

    #[test]
    fn sequential_multi_version_vault_migrations_and_missing_rollback_snapshot_error() {
        let dir = TempDirGuard::new("multi-upgrade");
        let secret = [0x2Eu8; 32];
        let pt = b"multi-version-social-state";
        let vp = dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vp, &seal_fabric_vault_with_domain(None, &secret, pt)).unwrap();

        // Upgrade 1 -> 2.
        let rb1 = create_pre_update_snapshot(dir.path(), 1, 2).unwrap();
        assert!(rb1.exists());
        let rep1 = complete_or_rollback_post_update_migration(dir.path(), 2, &secret).unwrap().unwrap();
        assert_eq!(rep1.outcome, MigrationOutcome::Migrated);
        assert!(!rb1.exists(), "obsolete rollback snapshot rb1 must be removed once migration 1->2 succeeds");

        // Upgrade 2 -> 3.
        let rb2 = create_pre_update_snapshot(dir.path(), 2, 3).unwrap();
        assert!(rb2.exists());
        let rep2 = complete_or_rollback_post_update_migration(dir.path(), 3, &secret).unwrap().unwrap();
        assert_eq!(rep2.outcome, MigrationOutcome::Migrated);
        assert!(!rb2.exists(), "obsolete rollback snapshot rb2 must be removed once migration 2->3 succeeds");
        assert_eq!(decrypt_fabric_vault_with_domain(None, &secret, &std::fs::read(&vp).unwrap()).unwrap(), pt);

        // Upgrade 3 -> 4 where BOTH live vault and rollback snapshot are corrupted -> Err, no silent overwrite.
        let rb3 = create_pre_update_snapshot(dir.path(), 3, 4).unwrap();
        let before_corrupt = std::fs::read(&vp).unwrap();
        write_bytes_atomic_sync(&vp, b"MYC6corrupted-live-payload-xxxxxxxxxxxxxxxxxxxxxxxxxxxx").unwrap();
        write_bytes_atomic_sync(&rb3, b"MYC6corrupted-rollback-payload-xxxxxxxxxxxxxxxxxxxxxxxx").unwrap();
        assert!(complete_or_rollback_post_update_migration(dir.path(), 4, &secret).is_err());
        assert_ne!(std::fs::read(&vp).unwrap(), before_corrupt);

        // Deleting rollback snapshot before a failed migration also returns Err cleanly.
        std::fs::remove_file(&rb3).unwrap();
        assert!(complete_or_rollback_post_update_migration(dir.path(), 4, &secret).is_err());
    }

    #[test]
    fn quorum_64_candidate_bound_and_ipv6_edge_bucketing() {
        // Test IPv4/IPv6 extreme address bucketing.
        let z4 = ip_prefix_bucket_from_socket_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let b4 = ip_prefix_bucket_from_socket_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 65535));
        assert_eq!(z4, [4, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(b4, [4, 255, 255, 255, 0, 0, 0, 0]);

        let ll6 = ip_prefix_bucket_from_socket_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 443));
        assert_eq!(ll6, [6, 0xfe, 0x80, 0, 0, 0, 0, 0]);

        let doc_a = ip_prefix_bucket_from_socket_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 1)), 1));
        let doc_b = ip_prefix_bucket_from_socket_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0xffff, 0, 0, 0, 9)), 2));
        assert_eq!(doc_a, doc_b);

        // 3-per-voucher cap: 5 peers on voucher A + 3 distinct peers on vouchers B, C, D -> quorum forms!
        let mut cands = Vec::new();
        for i in 0..5u8 {
            let mut p = disjoint_peer(10 + i, TAU_APEX_SEEDER_Q32 + 500 - u32::from(i), MBML_RECIPROCAL_ONE_Q16 + 500);
            p.first_hop_voucher_id = [0xAAu8; 32];
            cands.push((p, true));
        }
        let b = disjoint_peer(20, TAU_APK_WITNESS_Q32, 0);
        let c = disjoint_peer(21, TAU_APK_WITNESS_Q32, 0);
        let d = disjoint_peer(22, TAU_APK_WITNESS_Q32, 0);
        cands.extend([(b, false), (c, false), (d, false)]);
        let sel = select_disjoint_seeder_and_witnesses(&cands).expect("3-per-voucher cap allows honest B/C/D");
        assert_eq!(sel.seeder.first_hop_voucher_id, [0xAAu8; 32]);

        // Test ApkUpdaterState filtering of equivocators before quorum evaluation.
        let mut st = ApkUpdaterState::default();
        let w_bad = witness_key(81);
        let w_good1 = witness_key(82);
        let w_good2 = witness_key(83);
        let w_good3 = witness_key(84);
        let w_good4 = witness_key(85);
        st.slashed_equivocators.insert(w_bad.root_id);

        for (idx, wk) in [&w_bad, &w_good1, &w_good2, &w_good3, &w_good4].into_iter().enumerate() {
            let mut p = disjoint_peer(30 + idx as u8, TAU_APEX_SEEDER_Q32 + 100, MBML_RECIPROCAL_ONE_Q16 + 100);
            p.root_id = wk.root_id;
            st.peer_lineages.insert(wk.root_id, p);
        }
        let filtered: Vec<(PeerTrustLineage, bool)> = st
            .peer_lineages
            .values()
            .filter(|p| !st.slashed_equivocators.contains(&p.root_id))
            .map(|&p| (p, p.root_id == w_good1.root_id))
            .collect();
        let q = select_disjoint_seeder_and_witnesses(&filtered).unwrap();
        assert_eq!(q.seeder.root_id, w_good1.root_id);
        assert!(q.witnesses.iter().all(|w| w.root_id != w_bad.root_id));
    }

    #[test]
    fn disjoint_quorum_max_branch_counting_with_seeder_overlap_and_two_witness_pairs() {
        // One eligible seeder + 2 witnesses sharing the seeder's IP bucket (so max 2 disjoint: seeder + 1 witness, or 2 witnesses).
        let seeder = disjoint_peer(1, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16);
        let mut w1 = disjoint_peer(2, TAU_APK_WITNESS_Q32, 0);
        w1.ip_prefix_bucket = seeder.ip_prefix_bucket;
        let mut w2 = disjoint_peer(3, TAU_APK_WITNESS_Q32, 0);
        w2.ip_prefix_bucket = seeder.ip_prefix_bucket;
        let w3 = disjoint_peer(4, TAU_APK_WITNESS_Q32, 0);

        // `seeder` & `w3` are disjoint (2 branches), `w1` collides with `seeder` on IP, `w2` collides with `seeder` on IP -> max_independent_branches_count == 2!
        let eval = evaluate_disjoint_quorum(&[(seeder, true), (w1, false), (w2, false), (w3, false)]);
        assert!(eval.selection.is_none());
        assert!(eval.has_apex_seeder);
        assert_eq!(eval.max_independent_branches_count, 2);

        // When w2 gets its own IP bucket, {seeder, w2, w3} = 3 disjoint branches!
        w2.ip_prefix_bucket = [4, 198, 51, 100, 0, 0, 0, 0];
        let eval3 = evaluate_disjoint_quorum(&[(seeder, true), (w1, false), (w2, false), (w3, false)]);
        assert!(eval3.selection.is_none());
        assert_eq!(eval3.max_independent_branches_count, 3);
    }

    #[test]
    fn apk_updater_state_download_progress_assembly_and_skip_version_migration() {
        let keys = council_keys();
        let apk_bytes: Vec<u8> = (0..33_000usize).map(|i| ((i * 41 + 9) & 0xFF) as u8).collect();
        let (apk_sha256, apk_bao_root, _) = compute_apk_hashes_and_outboard(&apk_bytes);
        let cert = [0x66u8; 32];

        let mut manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 10,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: apk_bytes.len() as u64,
            apk_sha256,
            apk_bao_root,
            signing_cert_sha256: cert,
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: "Staged download state verification".into(),
            council_signatures: Vec::new(),
        };
        manifest.sign_with_council_key(0, &keys.sks[0]).unwrap();
        manifest.sign_with_council_key(1, &keys.sks[1]).unwrap();
        let sigs = manifest.verify_council_threshold(&keys.vks).unwrap();

        let mut state = ApkUpdaterState {
            installed_version_code: 5,
            installed_signing_cert_sha256: cert,
            council_suite01_vks: keys.vks.clone(),
            ..ApkUpdaterState::default()
        };
        state.candidate_manifests.insert(manifest.version_code, manifest.clone());
        state.seeded_apks.insert((manifest.version_code, manifest.apk_bao_root), apk_bytes.clone());

        let total_chunks = manifest.apk_size_bytes.div_ceil(APK_BAO_CHUNK_GROUP_BYTES as u64);
        assert_eq!(total_chunks, 3);
        let mut dl = ApkDownloadProgress {
            manifest: manifest.clone(),
            total_chunks,
            verified_chunks: BTreeMap::new(),
            next_request_chunk: 0,
        };

        // Download chunks out of order (2, 0, 1) and verify Merkle integrity on each.
        for grp in [2u64, 0, 1] {
            let seeded = state.seeded_apks.get(&(manifest.version_code, manifest.apk_bao_root)).unwrap();
            let wire = extract_apk_bao_slice(seeded, grp).unwrap();
            let plain = verify_apk_bao_slice(manifest.apk_size_bytes, &manifest.apk_bao_root, grp, &wire).unwrap();
            dl.verified_chunks.insert(grp, plain);
            dl.next_request_chunk += 1;
        }
        assert_eq!(dl.verified_chunks.len() as u64, dl.total_chunks);
        let reassembled: Vec<u8> = dl.verified_chunks.values().flat_map(|c| c.iter().copied()).collect();
        assert_eq!(<[u8; 32]>::from(Sha256::digest(&reassembled)), manifest.apk_sha256);

        state.in_progress_downloads.insert((manifest.version_code, manifest.apk_bao_root), dl);
        assert!(authorize_apk_install_scalar(
            state.installed_version_code,
            manifest.version_code,
            sigs,
            manifest.signing_cert_sha256 == state.installed_signing_cert_sha256,
            true,
            false,
            true,
        ));

        // Skip-version post-update migration: pending v5 -> v10, active boots directly on v12 (>= 10).
        let dir = TempDirGuard::new("skip-version");
        let secret = [0x19u8; 32];
        let pt = b"skip-version-payload";
        let vp = dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vp, &seal_fabric_vault_with_domain(None, &secret, pt)).unwrap();
        create_pre_update_snapshot(dir.path(), 5, 10).unwrap();

        let pending_raw = std::fs::read(dir.path().join("migrations/pending_upgrade.cbor")).unwrap();
        let pending_rec: PendingUpgradeRecord = ciborium::from_reader(pending_raw.as_slice()).unwrap();
        assert_eq!(pending_rec.from_version_code, 5);
        assert_eq!(pending_rec.to_version_code, 10);
        assert_eq!(pending_rec.from_schema_version, CURRENT_APK_SCHEMA_VERSION);
        assert_eq!(pending_rec.to_schema_version, CURRENT_APK_SCHEMA_VERSION);
        assert_eq!(pending_rec.rollback_snapshot_file, "rollback_v5.mycenc");

        let report = complete_or_rollback_post_update_migration(dir.path(), 12, &secret).unwrap().unwrap();
        assert_eq!(report.outcome, MigrationOutcome::Migrated);
        assert_eq!(report.from_version_code, 5);
        assert_eq!(report.to_version_code, 12);
        assert!(!report.rolled_back);
        assert_eq!(decrypt_fabric_vault_with_domain(None, &secret, &std::fs::read(&vp).unwrap()).unwrap(), pt);
    }

    #[test]
    fn single_byte_apk_mycbao11_tampering_and_witness_map_tracking() {
        let tiny = [0xFEu8];
        let (sha, bao_root, outboard) = compute_apk_hashes_and_outboard(&tiny);
        assert_eq!(sha, <[u8; 32]>::from(Sha256::digest(tiny)));
        assert!(outboard.is_empty());

        let slice = extract_apk_bao_slice(&tiny, 0).unwrap();
        assert_eq!(verify_apk_bao_slice(1, &bao_root, 0, &slice).unwrap(), tiny);

        // Flipping the 1-byte leaf or any byte in header fails verification.
        let mut flipped_leaf = slice.clone();
        let last = flipped_leaf.len() - 1;
        flipped_leaf[last] ^= 0x01;
        assert!(verify_apk_bao_slice(1, &bao_root, 0, &flipped_leaf).is_err());

        // Populate witnesses_by_version in ApkUpdaterState and verify signature filtering.
        let mut st = ApkUpdaterState::default();
        let w1 = witness_key(91);
        let w2 = witness_key(92);
        let mut att1 = ApkWitnessAttestation::sign_new(w1.vk.clone(), &w1.sk, 3, sha, bao_root, [0x77u8; 32], true, 100).unwrap();
        let att2 = ApkWitnessAttestation::sign_new(w2.vk.clone(), &w2.sk, 3, sha, bao_root, [0x77u8; 32], false, 101).unwrap();
        att1.apk_sha256[0] ^= 0xFF; // tamper att1 after signing

        let vmap = st.witnesses_by_version.entry(3).or_default();
        vmap.insert(w1.root_id, att1);
        vmap.insert(w2.root_id, att2);
        let valid_witnesses: Vec<_> = st.witnesses_by_version[&3].values().filter(|a| a.verify()).collect();
        assert_eq!(valid_witnesses.len(), 1);
        assert_eq!(valid_witnesses[0].witness_root_id, w2.root_id);
    }

    #[test]
    fn array_disjoint_primitives_and_council_duplicate_index_matrix() {
        let a32 = [0x11u8; 32];
        let mut b32 = a32;
        assert!(!u8_array32_disjoint(&a32, &b32));
        b32[31] ^= 0x01;
        assert!(u8_array32_disjoint(&a32, &b32));

        let a8 = [4u8, 10, 0, 1, 0, 0, 0, 0];
        let mut b8 = a8;
        assert!(!u8_array8_disjoint(&a8, &b8));
        b8[3] = 2;
        assert!(u8_array8_disjoint(&a8, &b8));

        // Duplicate share on each council key_index 0, 1, 2 is rejected cleanly.
        let keys = council_keys();
        let mut m = sample_manifest();
        m.sign_with_council_key(0, &keys.sks[0]).unwrap();
        m.sign_with_council_key(1, &keys.sks[1]).unwrap();
        m.sign_with_council_key(2, &keys.sks[2]).unwrap();
        for idx in 0..3usize {
            let mut dup = m.clone();
            dup.council_signatures.push(dup.council_signatures[idx].clone());
            assert!(dup.verify_council_threshold(&keys.vks).is_err());
        }

        // Pre-update snapshot records non-zero UNIX timestamp and exact rollback filename.
        let dir = TempDirGuard::new("ts-check");
        let vp = dir.path().join(LOCAL_SOCIAL_STATE_FILE);
        write_bytes_atomic_sync(&vp, &seal_fabric_vault_with_domain(None, &[0x55u8; 32], b"ts")).unwrap();
        let rb = create_pre_update_snapshot(dir.path(), 42, 43).unwrap();
        assert_eq!(rb.file_name().and_then(|s| s.to_str()), Some("rollback_v42.mycenc"));
        let rec: PendingUpgradeRecord =
            ciborium::from_reader(std::fs::read(dir.path().join("migrations/pending_upgrade.cbor")).unwrap().as_slice()).unwrap();
        assert_eq!(rec.rollback_snapshot_file, "rollback_v42.mycenc");
        assert!(rec.created_unix_s > 0);

        // Path traversal in rollback_snapshot_file is rejected fail-closed, and successful migration cleans obsolete snapshots.
        for bad in ["", ".", "..", "../secret.mycenc", "sub/rollback.mycenc", "back\\slash.mycenc"] {
            assert!(sanitize_bare_snapshot_filename(bad).is_err(), "must reject `{bad}`");
        }
        let mut tampered_rec = rec.clone();
        tampered_rec.rollback_snapshot_file = "../escape.mycenc".into();
        let mut tampered_cbor = Vec::new();
        ciborium::into_writer(&tampered_rec, &mut tampered_cbor).unwrap();
        write_bytes_atomic_sync(&dir.path().join("migrations/pending_upgrade.cbor"), &tampered_cbor).unwrap();
        assert!(complete_or_rollback_post_update_migration(dir.path(), 43, &[0x55u8; 32]).is_err());

        // Restore valid pending_upgrade.cbor -> migration deletes rollback_v42.mycenc cleanly!
        let mut valid_cbor = Vec::new();
        ciborium::into_writer(&rec, &mut valid_cbor).unwrap();
        write_bytes_atomic_sync(&dir.path().join("migrations/pending_upgrade.cbor"), &valid_cbor).unwrap();
        let rep = complete_or_rollback_post_update_migration(dir.path(), 43, &[0x55u8; 32])
            .unwrap()
            .unwrap();
        assert_eq!(rep.outcome, MigrationOutcome::Migrated);
        assert!(!rb.exists(), "obsolete rollback snapshot must be deleted after successful migration");
    }

    #[test]
    fn verified_apk_5lock_machine_linear_permit_4x64_bounds_and_single_subnet_anti_starvation() {
        // 1. Anti-starvation regression test (Latent Bug #4):
        // Flood with 80 ultra-high-EigenTrust Sybils across 80 distinct vouchers ALL sharing one
        // /24 datacenter subnet (or one SELF_MESH owner), followed by 4 lower-trust honest disjoint peers.
        let mut subnet_flood = Vec::new();
        for i in 0..80u8 {
            let mut syb = PeerTrustLineage {
                root_id: [100 + (i % 150); 32],
                self_mesh_owner_id: [150 + (i % 100); 32],
                first_hop_voucher_id: [1 + i; 32],
                ip_prefix_bucket: [4, 203, 0, 113, 0, 0, 0, 0], // Single /24 datacenter subnet!
                hardware_attested: true,
                damp_slashed: false,
                eigentrust_q32: u32::MAX - u32::from(i),
                mbml_ratio_q16: u32::MAX,
            };
            syb.root_id[0] = i;
            syb.self_mesh_owner_id[0] = i;
            subnet_flood.push((syb, true));
        }
        let h0 = disjoint_peer(1, TAU_APEX_SEEDER_Q32, MBML_RECIPROCAL_ONE_Q16);
        let h1 = disjoint_peer(2, TAU_APK_WITNESS_Q32, 0);
        let h2 = disjoint_peer(3, TAU_APK_WITNESS_Q32, 0);
        let h3 = disjoint_peer(4, TAU_APK_WITNESS_Q32, 0);
        subnet_flood.extend([(h0, true), (h1, false), (h2, false), (h3, false)]);

        let eval = evaluate_disjoint_quorum(&subnet_flood);
        assert_eq!(eval.max_independent_branches_count, REQUIRED_QUORUM_BRANCHES);
        assert!(
            eval.selection.is_some(),
            "80 single-subnet Sybils across 80 vouchers must never starve 4 honest disjoint peers"
        );

        // 2. ApkUpdaterState bounded <= 4 versions x <= 64 witnesses & Apk5LockInstallPermit staging.
        let dir = TempDirGuard::new("5lock-permit");
        let keys = council_keys();
        let pinned_cert = [0x88u8; 32];
        let apk_bytes: Vec<u8> = (0..20_480usize).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        let (apk_sha256, apk_bao_root, _) = compute_apk_hashes_and_outboard(&apk_bytes);

        let mut st = ApkUpdaterState {
            installed_version_code: 5,
            installed_signing_cert_sha256: pinned_cert,
            council_suite01_vks: keys.vks.clone(),
            ..ApkUpdaterState::default()
        };

        // Register 5 candidate versions (6..=10) -> oldest version (6) is evicted, keeping <= 4!
        for ver in 6..=10u64 {
            let mut m = ApkReleaseManifest {
                application_id: APK_APPLICATION_ID.into(),
                version_code: ver,
                min_sdk: 24,
                target_sdk: 37,
                apk_size_bytes: apk_bytes.len() as u64,
                apk_sha256,
                apk_bao_root,
                signing_cert_sha256: pinned_cert,
                min_schema_version: CURRENT_APK_SCHEMA_VERSION,
                release_notes: format!("v{ver}"),
                council_signatures: Vec::new(),
            };
            m.sign_with_council_key(0, &keys.sks[0]).unwrap();
            m.sign_with_council_key(1, &keys.sks[1]).unwrap();
            assert_eq!(st.register_verified_manifest(m).unwrap(), 2);
            assert!(st.candidate_manifests.len() <= APK_FSM_MAX_VERSIONS);
        }
        assert!(!st.candidate_manifests.contains_key(&6));
        assert!(st.candidate_manifests.contains_key(&10));

        // Before 4 witnesses arrive, minting Apk5LockInstallPermit fails closed!
        assert!(st.authorize_and_mint_install_permit(10, &apk_bytes).is_err());

        let w_keys = [witness_key(101), witness_key(102), witness_key(103), witness_key(104)];
        for (idx, wk) in w_keys.iter().enumerate() {
            let is_seeder = idx == 0;
            let mut lin = disjoint_peer(
                (idx + 1) as u8,
                TAU_APEX_SEEDER_Q32 + 100,
                MBML_RECIPROCAL_ONE_Q16 + 100,
            );
            lin.root_id = wk.root_id;
            st.peer_lineages.insert(wk.root_id, lin);
            let att = ApkWitnessAttestation::sign_new(
                wk.vk.clone(),
                &wk.sk,
                10,
                apk_sha256,
                apk_bao_root,
                pinned_cert,
                is_seeder,
                1_750_000_000 + idx as u64,
            )
            .unwrap();
            assert!(st.record_verified_witness_bounded(att).unwrap().is_none());
        }

        // Tampered bytes fail Lock 5; exact verified bytes mint linear Apk5LockInstallPermit!
        let mut tampered = apk_bytes.clone();
        tampered[0] ^= 0x01;
        assert!(st.authorize_and_mint_install_permit(10, &tampered).is_err());

        let permit = st
            .authorize_and_mint_install_permit(10, &apk_bytes)
            .expect("all 5 locks hold for v10");
        let staged = st
            .stage_verified_apk_with_permit(
                permit,
                dir.path().join("staged-v10.apk"),
                &apk_bytes,
            )
            .expect("stage permitted APK");
        assert_eq!(staged.version_code, 10);
        assert_eq!(staged.verified_branches, 4);
        assert_eq!(std::fs::read(&staged.staged_path).unwrap(), apk_bytes);
    }

    #[test]
    fn apk_updater_state_slashes_equivocating_witness_and_blocks_cross_version_resurrection() {
        let keys = council_keys();
        let pinned_cert = [0x4Du8; 32];
        let apk_v8: Vec<u8> = (0..18_000usize).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
        let apk_v9: Vec<u8> = (0..18_000usize).map(|i| ((i * 23 + 13) & 0xFF) as u8).collect();
        let (sha_v8, bao_v8, _) = compute_apk_hashes_and_outboard(&apk_v8);
        let (sha_v9, bao_v9, _) = compute_apk_hashes_and_outboard(&apk_v9);

        let mut st = ApkUpdaterState {
            installed_version_code: 7,
            installed_signing_cert_sha256: pinned_cert,
            council_suite01_vks: keys.vks.clone(),
            ..ApkUpdaterState::default()
        };

        for (ver, sha, bao) in [(8u64, sha_v8, bao_v8), (9u64, sha_v9, bao_v9)] {
            let mut m = ApkReleaseManifest {
                application_id: APK_APPLICATION_ID.into(),
                version_code: ver,
                min_sdk: 24,
                target_sdk: 37,
                apk_size_bytes: 18_000,
                apk_sha256: sha,
                apk_bao_root: bao,
                signing_cert_sha256: pinned_cert,
                min_schema_version: CURRENT_APK_SCHEMA_VERSION,
                release_notes: format!("release v{ver}"),
                council_signatures: Vec::new(),
            };
            m.sign_with_council_key(0, &keys.sks[0]).unwrap();
            m.sign_with_council_key(2, &keys.sks[2]).unwrap();
            st.register_verified_manifest(m).unwrap();
        }

        // Five 4-axis-disjoint peers: w0 (Apex Seeder) is caught equivocating on v8!
        let wks = [
            witness_key(111),
            witness_key(112),
            witness_key(113),
            witness_key(114),
            witness_key(115),
        ];
        for (idx, wk) in wks.iter().enumerate() {
            let mut lin = disjoint_peer(
                (idx + 10) as u8,
                TAU_APEX_SEEDER_Q32 + 500,
                MBML_RECIPROCAL_ONE_Q16 + 500,
            );
            lin.root_id = wk.root_id;
            st.peer_lineages.insert(wk.root_id, lin);
        }

        let att_honest = ApkWitnessAttestation::sign_new(
            wks[0].vk.clone(),
            &wks[0].sk,
            8,
            sha_v8,
            bao_v8,
            pinned_cert,
            true,
            1_760_000_001,
        )
        .unwrap();
        assert!(st.record_verified_witness_bounded(att_honest.clone()).unwrap().is_none());
        // Idempotent duplicate of identical hashes does NOT trigger equivocation.
        assert!(st.record_verified_witness_bounded(att_honest).unwrap().is_none());
        assert!(!st.is_version_equivocated(8));

        // Conflicting Suite 0x03 attestation from wks[0] on v8 triggers cryptographic fraud proof & slash!
        let mut fake_sha = sha_v8;
        fake_sha[0] ^= 0xFF;
        let att_conflict = ApkWitnessAttestation::sign_new(
            wks[0].vk.clone(),
            &wks[0].sk,
            8,
            fake_sha,
            bao_v8,
            pinned_cert,
            true,
            1_760_000_002,
        )
        .unwrap();
        let proof = st
            .record_verified_witness_bounded(att_conflict)
            .unwrap()
            .expect("conflicting witness attestation must emit ApkEquivocationProof");
        assert!(proof.verify());
        assert!(st.slashed_equivocators.contains(&wks[0].root_id));
        assert_eq!(st.slashed_equivocators_for(8), vec![wks[0].root_id]);
        assert!(st.is_version_equivocated(8));

        // Even if 3 more honest witnesses (wks[1..4]) sign v8, wks[0] is excluded as slashed,
        // leaving only 3 branches (< 4 required), so v8 permit minting fails closed!
        for wk in &wks[1..4] {
            let att = ApkWitnessAttestation::sign_new(
                wk.vk.clone(),
                &wk.sk,
                8,
                sha_v8,
                bao_v8,
                pinned_cert,
                true,
                1_760_000_010,
            )
            .unwrap();
            assert!(st.record_verified_witness_bounded(att).unwrap().is_none());
        }
        assert!(st.authorize_and_mint_install_permit(8, &apk_v8).is_err());

        // Cross-version permanent exclusion: slashed wks[0] attempting to attest to v9 is dropped!
        let att_v9_slashed = ApkWitnessAttestation::sign_new(
            wks[0].vk.clone(),
            &wks[0].sk,
            9,
            sha_v9,
            bao_v9,
            pinned_cert,
            true,
            1_760_000_020,
        )
        .unwrap();
        assert!(st.record_verified_witness_bounded(att_v9_slashed).unwrap().is_none());
        assert!(
            !st.witnesses_by_version
                .get(&9)
                .is_some_and(|m| m.contains_key(&wks[0].root_id)),
            "slashed equivocator must never be admitted on future APK versions"
        );

        // Four unslashed disjoint peers (wks[1..5]) cleanly authorize v9!
        for (i, wk) in wks[1..5].iter().enumerate() {
            let att = ApkWitnessAttestation::sign_new(
                wk.vk.clone(),
                &wk.sk,
                9,
                sha_v9,
                bao_v9,
                pinned_cert,
                i == 0,
                1_760_000_030 + i as u64,
            )
            .unwrap();
            assert!(st.record_verified_witness_bounded(att).unwrap().is_none());
        }
        let permit_v9 = st
            .authorize_and_mint_install_permit(9, &apk_v9)
            .expect("4 unslashed disjoint branches authorize v9");
        assert_eq!(permit_v9.candidate_version(), 9);
        assert_eq!(permit_v9.verified_branches(), 4);
    }

    #[test]
    fn apk_manifest_gate_rejects_downgrade_wrong_appid_cert_mismatch_and_council_equivocation() {
        let dir = TempDirGuard::new("manifest-gates");
        let keys = council_keys();
        let pinned_cert = [0x71u8; 32];
        let wrong_cert = [0x72u8; 32];
        let apk_bytes = vec![0xA7u8; 8_192];
        let (apk_sha, apk_bao, _) = compute_apk_hashes_and_outboard(&apk_bytes);

        let mut st = ApkUpdaterState {
            installed_version_code: 20,
            installed_signing_cert_sha256: pinned_cert,
            council_suite01_vks: keys.vks.clone(),
            ..ApkUpdaterState::default()
        };

        let sign2 = |mut m: ApkReleaseManifest| {
            m.sign_with_council_key(0, &keys.sks[0]).unwrap();
            m.sign_with_council_key(1, &keys.sks[1]).unwrap();
            m
        };

        // 1. Wrong application_id rejected.
        let mut bad_app = sample_manifest();
        bad_app.application_id = "com.impostor.app".into();
        bad_app.version_code = 21;
        assert!(st.register_verified_manifest(sign2(bad_app)).is_err());

        // 2. Zero size and > MAX_APK_SIZE_BYTES rejected.
        let mut zero_sz = sample_manifest();
        zero_sz.version_code = 21;
        zero_sz.apk_size_bytes = 0;
        assert!(st.register_verified_manifest(sign2(zero_sz)).is_err());

        let mut huge_sz = sample_manifest();
        huge_sz.version_code = 21;
        huge_sz.apk_size_bytes = MAX_APK_SIZE_BYTES + 1;
        assert!(st.register_verified_manifest(sign2(huge_sz)).is_err());

        // 3. Downgrade (v19 < 20) and replay (v20 == 20) rejected by monotonic version gate.
        for non_monotonic_ver in [19u64, 20u64] {
            let mut m = sample_manifest();
            m.version_code = non_monotonic_ver;
            m.apk_size_bytes = apk_bytes.len() as u64;
            m.apk_sha256 = apk_sha;
            m.apk_bao_root = apk_bao;
            m.signing_cert_sha256 = pinned_cert;
            assert!(st.register_verified_manifest(sign2(m)).is_err());
        }

        // 4. Wrong signing_cert_sha256 can register as candidate manifest, but Lock 2 (`cert_matches`)
        // blocks `authorize_and_mint_install_permit` even with 4 valid witnesses!
        let mut wrong_cert_m = sample_manifest();
        wrong_cert_m.version_code = 21;
        wrong_cert_m.apk_size_bytes = apk_bytes.len() as u64;
        wrong_cert_m.apk_sha256 = apk_sha;
        wrong_cert_m.apk_bao_root = apk_bao;
        wrong_cert_m.signing_cert_sha256 = wrong_cert;
        st.register_verified_manifest(sign2(wrong_cert_m)).unwrap();

        let wks = [witness_key(121), witness_key(122), witness_key(123), witness_key(124)];
        for (i, wk) in wks.iter().enumerate() {
            let mut lin = disjoint_peer(
                (i + 40) as u8,
                TAU_APEX_SEEDER_Q32 + 100,
                MBML_RECIPROCAL_ONE_Q16 + 100,
            );
            lin.root_id = wk.root_id;
            st.peer_lineages.insert(wk.root_id, lin);
            let att = ApkWitnessAttestation::sign_new(
                wk.vk.clone(),
                &wk.sk,
                21,
                apk_sha,
                apk_bao,
                wrong_cert,
                i == 0,
                1_770_000_000 + i as u64,
            )
            .unwrap();
            st.record_verified_witness_bounded(att).unwrap();
        }
        assert!(
            st.authorize_and_mint_install_permit(21, &apk_bytes).is_err(),
            "Lock 2 pinned signing_cert_sha256 mismatch must reject permit"
        );

        // 5. Council hash equivocation on v22 marks `equivocated_versions` and blocks installation!
        let mut m22_a = sample_manifest();
        m22_a.version_code = 22;
        m22_a.apk_size_bytes = apk_bytes.len() as u64;
        m22_a.apk_sha256 = apk_sha;
        m22_a.apk_bao_root = apk_bao;
        m22_a.signing_cert_sha256 = pinned_cert;
        st.register_verified_manifest(sign2(m22_a.clone())).unwrap();

        let mut m22_b = m22_a.clone();
        m22_b.apk_sha256[31] ^= 0x01;
        assert!(st.register_verified_manifest(sign2(m22_b)).is_err());
        assert!(st.is_version_equivocated(22));
        for (i, wk) in wks.iter().enumerate() {
            let att = ApkWitnessAttestation::sign_new(
                wk.vk.clone(),
                &wk.sk,
                22,
                apk_sha,
                apk_bao,
                pinned_cert,
                i == 0,
                1_770_000_100 + i as u64,
            )
            .unwrap();
            st.record_verified_witness_bounded(att).unwrap();
        }
        assert!(
            st.authorize_and_mint_install_permit(22, &apk_bytes).is_err(),
            "council-equivocated version v22 must never mint an install permit"
        );

        // 6. Out-of-order ApkDownloadProgress hole tracking & clear_obsolete_for_installed cleanup.
        let mut dl = ApkDownloadProgress {
            manifest: m22_a.clone(),
            total_chunks: 4,
            verified_chunks: BTreeMap::new(),
            next_request_chunk: 0,
        };
        assert_eq!(dl.lowest_unverified_chunk(), Some(0));
        dl.verified_chunks.insert(2, vec![2u8]);
        dl.verified_chunks.insert(0, vec![0u8]);
        dl.sync_next_request_chunk();
        assert_eq!(dl.next_request_chunk, 1, "must request missing hole chunk 1 before chunk 3");
        dl.verified_chunks.insert(1, vec![1u8]);
        dl.sync_next_request_chunk();
        assert_eq!(dl.next_request_chunk, 3);
        dl.verified_chunks.insert(3, vec![3u8]);
        dl.sync_next_request_chunk();
        assert_eq!(dl.lowest_unverified_chunk(), None);
        assert_eq!(dl.next_request_chunk, 4);

        let obsolete_staged_file = dir.path().join("obsolete-v22.apk");
        write_bytes_atomic_sync(&obsolete_staged_file, &apk_bytes).unwrap();
        st.in_progress_downloads.insert((22, apk_bao), dl.clone());
        st.in_progress_downloads.insert((25, apk_bao), dl);
        st.staged_verified_apk = Some(StagedVerifiedApk {
            version_code: 22,
            apk_sha256: apk_sha,
            apk_bao_root: apk_bao,
            signing_cert_sha256: pinned_cert,
            apk_size_bytes: apk_bytes.len() as u64,
            staged_path: obsolete_staged_file.clone(),
            verified_branches: 4,
            council_sigs_verified: 2,
        });
        st.clear_obsolete_for_installed(23);
        assert!(!st.in_progress_downloads.contains_key(&(22, apk_bao)));
        assert!(st.in_progress_downloads.contains_key(&(25, apk_bao)));
        assert!(st.staged_verified_apk.is_none());
        assert!(!obsolete_staged_file.exists(), "obsolete staged APK file must be unlinked");
    }
}
