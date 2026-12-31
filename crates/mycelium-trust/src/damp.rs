// SPDX-License-Identifier: AGPL-3.0-or-later
//! Two-Signal Danger Model (`DampCert`), Immune Anergy, and Haidt Loyalty

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

use bao_tree::io::BaoContentItem;
use bao_tree::io::DecodeError;
use bao_tree::io::sync::{DecodeResponseIter, truncate_ranges};
use bao_tree::iter::BaoChunk;
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use mycelium_crypto::{
    PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, ecvrf_verify, substrate_for_suite,
};
use serde::{Deserialize, Serialize};

use crate::eigentrust::EigenTrustEngine;
use crate::error::TrustError;
use crate::verified_trust::{
    SLASH_EVIDENCE_DAMP_BAO, SLASH_EVIDENCE_DAMP_EQUIVOCATION, SLASH_EVIDENCE_DAMP_SYMBIOSOME,
    SLASH_EVIDENCE_TIER3_INDICTMENT, SlashIngestOutcome, VerifiedExcisionWitness,
    VerifiedSlashSemilattice,
};

/// Domain-separated application context for Bao manifest signatures.
pub const BAO_MANIFEST_SIG_CTX: &[u8] = b"mycelium-v1-bao-manifest";

/// Domain-separated application context for Bao chunk-group delivery receipts.
pub const BAO_RECEIPT_SIG_CTX: &[u8] = b"mycelium-v1-bao-receipt";

/// Domain-separated application context for bilateral Symbiosome contracts.
pub const SYMBIOSOME_CONTRACT_SIG_CTX: &[u8] = b"mycelium-v1-symbiosome-contract";

/// Domain prefix for RFC 9381 ECVRF Symbiosome custody audit challenges.
pub const SYMBIOSOME_AUDIT_VRF_PREFIX: &[u8; 12] = b"MYC-AUDIT-V1";

/// Fixed Bao chunk-group size (`BlockSize::from_chunk_log(4)` = 16,384 B).
pub const BAO_CHUNK_GROUP_SIZE: usize = 16_384;

/// Minimum number of consecutive unfulfilled ECVRF audit epochs required for `SymbiosomeDefault`.
pub const MIN_CONSECUTIVE_AUDIT_EPOCHS: usize = 5;

/// Outcome of processing an unverified *Signal 1* negative accusation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnergyOutcome {
    IgnoredNoProof {
        reporter: PeerId,
        accused: PeerId,
    },
}

/// Outcome of applying a cryptographically verified *Signal 2* [`DampCert`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DampOutcome {
    pub accused: PeerId,
    pub slashed_sponsors: Vec<(PeerId, u32)>,
}

/// Owner-signed Bao root and byte length commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBaoManifest {
    pub bao_root: [u8; 32],
    pub total_len: u64,
    #[serde(with = "serde_bytes")]
    pub owner_sig: Vec<u8>,
}

/// Peer-signed delivery receipt binding a peer to a specific 16 KiB chunk group payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDeliveryReceipt {
    pub bao_root: [u8; 32],
    pub chunk_group_index: u64,
    pub delivered_chunk_blake3: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub accused_sig: Vec<u8>,
}

mod serde_audit_proofs {
    use serde::de::{SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserializer, Serializer};
    pub fn serialize<S>(proofs: &[(u64, [u8; 80])], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(proofs.len()))?;
        for (epoch, pi) in proofs {
            seq.serialize_element(&(*epoch, serde_bytes::Bytes::new(pi)))?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<(u64, [u8; 80])>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AuditProofsVisitor;
        impl<'de> Visitor<'de> for AuditProofsVisitor {
            type Value = Vec<(u64, [u8; 80])>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a sequence of (epoch_h, 80-byte ECVRF proof) tuples")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some((epoch, bytes)) = seq.next_element::<(u64, serde_bytes::ByteBuf)>()? {
                    let arr: [u8; 80] = bytes.into_vec().try_into().map_err(|_| {
                        serde::de::Error::custom("ECVRF proof must be exactly 80 bytes")
                    })?;
                    out.push((epoch, arr));
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(AuditProofsVisitor)
    }
}

/// Self-verifying cryptographic *Signal 2* Danger-Model certificate proving
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DampCert {
    CorruptedBaoDelivery {
        accused_peer_id: PeerId,
        accused_suite_id: u8,
        #[serde(with = "serde_bytes")]
        accused_sig_vk: Vec<u8>,
        owner_suite_id: u8,
        #[serde(with = "serde_bytes")]
        owner_sig_vk: Vec<u8>,
        signed_bao_manifest: SignedBaoManifest,
        signed_delivery_receipt: SignedDeliveryReceipt,
        #[serde(with = "serde_bytes")]
        delivered_chunk_bytes: Vec<u8>,
        #[serde(with = "serde_bytes")]
        encoded_bao_slice_proof: Vec<u8>,
    },
    SigchainEquivocation {
        accused_peer_id: PeerId,
        signer_suite_id: u8,
        #[serde(with = "serde_bytes")]
        signer_vk: Vec<u8>,
        link_a: SigchainLink,
        link_b: SigchainLink,
    },
    SymbiosomeDefault {
        contract_id: [u8; 32],
        owner_peer_id: PeerId,
        owner_suite_id: u8,
        #[serde(with = "serde_bytes")]
        owner_sig_vk: Vec<u8>,
        owner_ecvrf_vk: [u8; 32],
        custodian_peer_id: PeerId,
        custodian_suite_id: u8,
        #[serde(with = "serde_bytes")]
        custodian_sig_vk: Vec<u8>,
        #[serde(with = "serde_bytes")]
        owner_contract_sig: Vec<u8>,
        #[serde(with = "serde_bytes")]
        custodian_contract_sig: Vec<u8>,
        start_epoch_h: u64,
        end_epoch_h: u64,
        #[serde(with = "serde_audit_proofs")]
        consecutive_audit_proofs: Vec<(u64, [u8; 80])>,
    },
}

/// Build the canonical 40-byte message signed by `owner_sig` in [`SignedBaoManifest`].
#[must_use]
pub fn bao_manifest_sign_bytes(bao_root: &[u8; 32], total_len: u64) -> [u8; 40] {
    let mut msg = [0u8; 40];
    msg[..32].copy_from_slice(bao_root);
    msg[32..].copy_from_slice(&total_len.to_le_bytes());
    msg
}

/// Build the canonical 72-byte message signed by `accused_sig` in [`SignedDeliveryReceipt`].
#[must_use]
pub fn bao_receipt_sign_bytes(
    bao_root: &[u8; 32],
    chunk_group_index: u64,
    delivered_chunk_blake3: &[u8; 32],
) -> [u8; 72] {
    let mut msg = [0u8; 72];
    msg[..32].copy_from_slice(bao_root);
    msg[32..40].copy_from_slice(&chunk_group_index.to_le_bytes());
    msg[40..].copy_from_slice(delivered_chunk_blake3);
    msg
}

/// Build the canonical 144-byte bilateral contract payload signed by both owner
#[must_use]
pub fn symbiosome_contract_sign_bytes(
    contract_id: &[u8; 32],
    owner_peer_id: &PeerId,
    owner_ecvrf_vk: &[u8; 32],
    custodian_peer_id: &PeerId,
    start_epoch_h: u64,
    end_epoch_h: u64,
) -> [u8; 144] {
    let mut msg = [0u8; 144];
    msg[..32].copy_from_slice(contract_id);
    msg[32..64].copy_from_slice(&owner_peer_id.0);
    msg[64..96].copy_from_slice(owner_ecvrf_vk);
    msg[96..128].copy_from_slice(&custodian_peer_id.0);
    msg[128..136].copy_from_slice(&start_epoch_h.to_le_bytes());
    msg[136..144].copy_from_slice(&end_epoch_h.to_le_bytes());
    msg
}

/// Build the canonical 52-byte RFC 9381 ECVRF input `"MYC-AUDIT-V1" || epoch_h_le || contract_id`.
#[must_use]
pub fn symbiosome_audit_vrf_input(epoch_h: u64, contract_id: &[u8; 32]) -> [u8; 52] {
    let mut alpha = [0u8; 52];
    alpha[..12].copy_from_slice(SYMBIOSOME_AUDIT_VRF_PREFIX);
    alpha[12..20].copy_from_slice(&epoch_h.to_le_bytes());
    alpha[20..].copy_from_slice(contract_id);
    alpha
}

impl DampCert {
    /// Return the slash join-semilattice evidence bit corresponding to this [`DampCert`] variant.
    #[must_use]
    pub const fn evidence_bit(&self) -> u8 {
        match self {
            Self::CorruptedBaoDelivery { .. } => SLASH_EVIDENCE_DAMP_BAO,
            Self::SigchainEquivocation { .. } => SLASH_EVIDENCE_DAMP_EQUIVOCATION,
            Self::SymbiosomeDefault { .. } => SLASH_EVIDENCE_DAMP_SYMBIOSOME,
        }
    }

    /// Compute the domain-separated canonical BLAKE3 digest of this [`DampCert`] for
    /// join-semilattice deduplication and quiescent zero-delta absorption.
    pub fn canonical_slash_digest(&self) -> Result<[u8; 32], TrustError> {
        let cbor = self.to_cbor()?;
        Ok(blake3::derive_key("mycelium-slash-damp-cert-v1", &cbor))
    }

    /// Encode this `DampCert` into canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, TrustError> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(self, &mut buf).map_err(|e| TrustError::Serialization(e.to_string()))?;
        Ok(buf)
    }
    /// Decode a `DampCert` from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, TrustError> {
        ciborium::de::from_reader(bytes).map_err(|e| TrustError::Serialization(e.to_string()))
    }
    /// Cryptographically verify this `DampCert` and return the guilty [`PeerId`] on success.
    pub fn verify_damp_cert(&self) -> Result<PeerId, TrustError> {
        match self {
            Self::CorruptedBaoDelivery {
                accused_peer_id,
                accused_suite_id,
                accused_sig_vk,
                owner_suite_id,
                owner_sig_vk,
                signed_bao_manifest,
                signed_delivery_receipt,
                delivered_chunk_bytes,
                encoded_bao_slice_proof,
            } => verify_corrupted_bao_delivery(*accused_peer_id, *accused_suite_id, accused_sig_vk,
                *owner_suite_id, owner_sig_vk, signed_bao_manifest, signed_delivery_receipt,
                delivered_chunk_bytes, encoded_bao_slice_proof),
            Self::SigchainEquivocation {
                accused_peer_id,
                signer_suite_id,
                signer_vk,
                link_a,
                link_b,
            } => verify_sigchain_equivocation(*accused_peer_id, *signer_suite_id, signer_vk, link_a, link_b),
            Self::SymbiosomeDefault { contract_id, owner_peer_id, owner_suite_id, owner_sig_vk, owner_ecvrf_vk,
                custodian_peer_id, custodian_suite_id, custodian_sig_vk, owner_contract_sig, custodian_contract_sig,
                start_epoch_h, end_epoch_h, consecutive_audit_proofs,
                } => verify_symbiosome_default(contract_id, *owner_peer_id, *owner_suite_id, owner_sig_vk,
                owner_ecvrf_vk, *custodian_peer_id, *custodian_suite_id, custodian_sig_vk, owner_contract_sig,
                custodian_contract_sig, *start_epoch_h, *end_epoch_h, consecutive_audit_proofs), }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_corrupted_bao_delivery(accused_peer_id: PeerId, accused_suite_id: u8, accused_sig_vk: &[u8],
    owner_suite_id: u8, owner_sig_vk: &[u8], manifest: &SignedBaoManifest, receipt: &SignedDeliveryReceipt,
    delivered_chunk_bytes: &[u8], encoded_bao_slice_proof: &[u8]) -> Result<PeerId, TrustError> {
    if PeerId::from_device_vk(accused_sig_vk) != accused_peer_id {
        return Err(TrustError::InvalidDampCert("accused_peer_id does not match accused_sig_vk".into(),
        ));
    }
    if delivered_chunk_bytes.len() > BAO_CHUNK_GROUP_SIZE {
        return Err(TrustError::InvalidDampCert(
            "delivered_chunk_bytes exceeds 16,384-byte chunk group limit".into(),
        ));
    }
    if receipt.bao_root != manifest.bao_root {
        return Err(TrustError::InvalidDampCert("receipt bao_root does not match manifest bao_root".into(),
        ));
    }
    let owner_sub = substrate_for_suite(owner_suite_id)?;
    let manifest_msg = bao_manifest_sign_bytes(&manifest.bao_root, manifest.total_len);
    if !owner_sub.sig_verify(owner_sig_vk, &manifest_msg, &manifest.owner_sig, BAO_MANIFEST_SIG_CTX) {
        return Err(TrustError::InvalidDampCert("owner manifest signature verification failed".into(),
        ));
    }
    let actual_chunk_blake3 = *blake3::hash(delivered_chunk_bytes).as_bytes();
    if actual_chunk_blake3 != receipt.delivered_chunk_blake3 {
        return Err(TrustError::InvalidDampCert(
            "delivered_chunk_bytes BLAKE3 digest does not match signed receipt".into(),
        ));
    }
    let accused_sub = substrate_for_suite(accused_suite_id)?;
    let receipt_msg = bao_receipt_sign_bytes(&receipt.bao_root, receipt.chunk_group_index,
        &receipt.delivered_chunk_blake3);
    if !accused_sub.sig_verify(accused_sig_vk, &receipt_msg, &receipt.accused_sig, BAO_RECEIPT_SIG_CTX) {
        return Err(TrustError::InvalidDampCert("accused delivery receipt signature verification failed".into(),
        ));
    }
    let group_bytes_u64 = BAO_CHUNK_GROUP_SIZE as u64;
    let expected_len: usize = if manifest.total_len == 0 {
        if receipt.chunk_group_index != 0 {
            return Err(TrustError::InvalidDampCert("chunk_group_index out of bounds for empty blob".into(),
            ));
        }
        0
    } else {
        let offset = receipt.chunk_group_index.checked_mul(group_bytes_u64)
            .ok_or_else(|| TrustError::InvalidDampCert("chunk_group_index overflow".into()))?;
        if offset >= manifest.total_len {
            return Err(TrustError::InvalidDampCert(
                "chunk_group_index out of bounds for manifest total_len".into(),
            ));
        }
        (manifest.total_len - offset).min(group_bytes_u64) as usize
    };
    let block_size = BlockSize::from_chunk_log(4);
    let tree = BaoTree::new(manifest.total_len, block_size);
    let start_chunk_num = receipt.chunk_group_index.checked_mul(16)
        .ok_or_else(|| TrustError::InvalidDampCert("chunk_group_index overflow".into()))?;
    let end_chunk_num = start_chunk_num.checked_add(16)
        .ok_or_else(|| TrustError::InvalidDampCert("chunk_group_index overflow".into()))?;
    let start_chunk = ChunkNum(start_chunk_num);
    let ranges = ChunkRanges::from(start_chunk..ChunkNum(end_chunk_num));
    let truncated = truncate_ranges(&ranges, manifest.total_len);
    let parent_count = tree.ranges_pre_order_chunks_iter_ref(truncated, 0)
        .filter(|item| matches!(item, BaoChunk::Parent { .. })).count();
    let parent_bytes_len = parent_count * 64;
    if encoded_bao_slice_proof.len() != parent_bytes_len
        && encoded_bao_slice_proof.len() != parent_bytes_len + expected_len
    {
        return Err(TrustError::InvalidDampCert(format!(
            "encoded_bao_slice_proof length {} does not match expected {} or {}",
            encoded_bao_slice_proof.len(),
            parent_bytes_len,
            parent_bytes_len + expected_len
        )));
    }
    let parent_prefix = &encoded_bao_slice_proof[..parent_bytes_len];
    let root_hash = bao_tree::blake3::Hash::from(manifest.bao_root);
    if delivered_chunk_bytes.len() != expected_len {
        if parent_count == 0 { return Ok(accused_peer_id); }
        let mut verified_parents = 0usize;
        for item in DecodeResponseIter::new(root_hash, tree, Cursor::new(parent_prefix), &ranges) {
            match item {
                Ok(BaoContentItem::Parent(_)) => verified_parents += 1,
                Ok(BaoContentItem::Leaf(_)) | Err(DecodeError::LeafNotFound(_))
                    if verified_parents == parent_count =>
                {
                    return Ok(accused_peer_id);
                }
                Ok(BaoContentItem::Leaf(_)) => {
                    return Err(TrustError::InvalidDampCert(
                        "unexpected leaf before parent chain completed".into(),
                    ));
                }
                Err(e) => {
                    return Err(TrustError::InvalidDampCert(format!(
                        "invalid Bao parent slice proof: {e}"
                    )));
                }
            }
        }
        return Err(TrustError::InvalidDampCert("Bao slice proof did not reach target leaf".into(),
        ));
    }
    let mut combined_slice = Vec::with_capacity(parent_bytes_len + delivered_chunk_bytes.len());
    combined_slice.extend_from_slice(parent_prefix);
    combined_slice.extend_from_slice(delivered_chunk_bytes);
    let mut verified_parents = 0usize;
    for item in DecodeResponseIter::new(root_hash, tree, Cursor::new(&combined_slice), &ranges) {
        match item {
            Ok(BaoContentItem::Parent(_)) => {
                verified_parents += 1;
            }
            Ok(BaoContentItem::Leaf(_)) => {
                return Err(TrustError::InvalidDampCert(
                    "delivered chunk passed BaoRoot verification (cannot frame honest peer)".into(),
                ));
            }
            Err(DecodeError::LeafHashMismatch(chunk)) if chunk == start_chunk => {
                if verified_parents == parent_count { return Ok(accused_peer_id); }
                return Err(TrustError::InvalidDampCert(
                    "incomplete parent proof chain before leaf mismatch".into(),
                ));
            }
            Err(e) => {
                return Err(TrustError::InvalidDampCert(format!(
                    "Bao verification failed before leaf check (invalid proof): {e}"
                )));
            }
        }
    }
    Err(TrustError::InvalidDampCert("Bao verification terminated without proving chunk corruption".into(),
    ))
}

fn verify_sigchain_equivocation(accused_peer_id: PeerId, signer_suite_id: u8, signer_vk: &[u8],
    link_a: &SigchainLink, link_b: &SigchainLink) -> Result<PeerId, TrustError> {
    if PeerId::from_device_vk(signer_vk) != accused_peer_id {
        return Err(TrustError::InvalidDampCert("accused_peer_id does not match signer_vk".into(),
        ));
    }
    if link_a.seq != link_b.seq {
        return Err(TrustError::InvalidDampCert("equivocation links must have identical seq".into(),
        ));
    }
    if link_a.suite_id != signer_suite_id || link_b.suite_id != signer_suite_id {
        return Err(TrustError::InvalidDampCert(
            "equivocation link suite_id does not match signer_suite_id".into(),
        ));
    }
    let payload_a = link_a.canonical_payload_cbor()?;
    let payload_b = link_b.canonical_payload_cbor()?;
    if payload_a == payload_b {
        return Err(TrustError::InvalidDampCert("equivocation links have identical canonical payloads".into(),
        ));
    }
    if link_a.link_hash()? == link_b.link_hash()? {
        return Err(TrustError::InvalidDampCert("equivocation links have identical link hashes".into(),
        ));
    }
    let sub = substrate_for_suite(signer_suite_id)?;
    if !sub.sig_verify(signer_vk, &payload_a, &link_a.root_sig, SIGCHAIN_LINK_APP_CTX) {
        return Err(TrustError::InvalidDampCert("link_a composite signature verification failed".into(),
        ));
    }
    if !sub.sig_verify(signer_vk, &payload_b, &link_b.root_sig, SIGCHAIN_LINK_APP_CTX) {
        return Err(TrustError::InvalidDampCert("link_b composite signature verification failed".into(),
        ));
    }
    Ok(accused_peer_id)
}

#[allow(clippy::too_many_arguments)]
fn verify_symbiosome_default(
    contract_id: &[u8; 32],
    owner_peer_id: PeerId,
    owner_suite_id: u8,
    owner_sig_vk: &[u8],
    owner_ecvrf_vk: &[u8; 32],
    custodian_peer_id: PeerId,
    custodian_suite_id: u8,
    custodian_sig_vk: &[u8],
    owner_contract_sig: &[u8],
    custodian_contract_sig: &[u8],
    start_epoch_h: u64,
    end_epoch_h: u64,
    consecutive_audit_proofs: &[(u64, [u8; 80])]) -> Result<PeerId, TrustError> {
    if PeerId::from_device_vk(owner_sig_vk) != owner_peer_id {
        return Err(TrustError::InvalidDampCert("owner_peer_id does not match owner_sig_vk".into(),
        ));
    }
    if PeerId::from_device_vk(custodian_sig_vk) != custodian_peer_id {
        return Err(TrustError::InvalidDampCert("custodian_peer_id does not match custodian_sig_vk".into(),
        ));
    }
    if owner_peer_id == custodian_peer_id {
        return Err(TrustError::InvalidDampCert("owner and custodian must be distinct peers".into(),
        ));
    }
    if start_epoch_h > end_epoch_h {
        return Err(TrustError::InvalidDampCert("contract start_epoch_h exceeds end_epoch_h".into(),
        ));
    }
    let contract_msg = symbiosome_contract_sign_bytes(contract_id, &owner_peer_id, owner_ecvrf_vk,
        &custodian_peer_id, start_epoch_h, end_epoch_h);
    let owner_sub = substrate_for_suite(owner_suite_id)?;
    if !owner_sub.sig_verify(owner_sig_vk, &contract_msg, owner_contract_sig, SYMBIOSOME_CONTRACT_SIG_CTX) {
        return Err(TrustError::InvalidDampCert("owner contract signature verification failed".into(),
        ));
    }
    let custodian_sub = substrate_for_suite(custodian_suite_id)?;
    if !custodian_sub.sig_verify(
        custodian_sig_vk,
        &contract_msg,
        custodian_contract_sig,
        SYMBIOSOME_CONTRACT_SIG_CTX,
    ) {
        return Err(TrustError::InvalidDampCert("custodian contract signature verification failed".into(),
        ));
    }
    if consecutive_audit_proofs.len() < MIN_CONSECUTIVE_AUDIT_EPOCHS {
        return Err(TrustError::InvalidDampCert(format!(
            "SymbiosomeDefault requires at least {} consecutive audit epochs, got {}",
            MIN_CONSECUTIVE_AUDIT_EPOCHS,
            consecutive_audit_proofs.len()
        )));
    }
    let mut expected_epoch: Option<u64> = None;
    for &(epoch_h, ref pi) in consecutive_audit_proofs {
        if epoch_h < start_epoch_h || epoch_h > end_epoch_h {
            return Err(TrustError::InvalidDampCert("audit epoch_h outside [start_epoch_h, end_epoch_h]".into(),
            ));
        }
        if let Some(prev_next) = expected_epoch {
            if epoch_h != prev_next {
                return Err(TrustError::InvalidDampCert("audit epochs are not strictly consecutive".into(),
                ));
            }
        }
        expected_epoch = Some(epoch_h .checked_add(1)
                .ok_or_else(|| TrustError::InvalidDampCert("audit epoch overflow".into()))?,
        );
        let alpha = symbiosome_audit_vrf_input(epoch_h, contract_id);
        let _beta = ecvrf_verify(owner_ecvrf_vk, &alpha, pi)?;
    }
    Ok(custodian_peer_id)
}

impl EigenTrustEngine {
    /// Process an unverified *Signal 1* negative accusation via [`VerifiedEigenTrustMachine`]
    /// (`0` trust state mutation and `0` permits).
    #[must_use]
    pub fn process_unverified_accusation(
        &mut self,
        reporter: PeerId,
        accused: PeerId,
        _reason: &str,
    ) -> AnergyOutcome {
        let permits = self.step_unverified_anergy();
        debug_assert_eq!(permits, 0);
        AnergyOutcome::IgnoredNoProof { reporter, accused }
    }

    /// Cryptographically verify `cert`, mint a [`VerifiedExcisionWitness`], and excise accused peer `v`
    /// (`Standing::Bad` permanent tombstone, `0` score, Haidt loyalty back-propagation on sponsors).
    pub fn apply_verified_damp_cert(&mut self, cert: &DampCert) -> Result<DampOutcome, TrustError> {
        let accused = cert.verify_damp_cert()?;
        let witness = VerifiedExcisionWitness::try_new(true, accused == self.local_peer())
            .ok_or_else(|| {
                TrustError::InvalidDampCert("cannot excise local node as accused peer".into())
            })?;
        let sponsors = self.apply_verified_damp_excision(witness, accused)?;
        Ok(DampOutcome {
            accused,
            slashed_sponsors: sponsors,
        })
    }
}

/// Associative, commutative, idempotent join-semilattice ledger over verified [`DampCert`]s and
/// finalized Tier-3 tribunal indictments backed by [`VerifiedSlashSemilattice`].
///
/// Enforces **Quiescent Zero-Delta Absorption**: re-ingesting an already-known `DampCert` or
/// Tier-3 indictment digest leaves state unchanged and emits `0` gossip permits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlashSemilatticeLedger {
    known_digests: BTreeSet<[u8; 32]>,
    per_peer: BTreeMap<PeerId, VerifiedSlashSemilattice>,
}

impl SlashSemilatticeLedger {
    /// Construct an empty [`SlashSemilatticeLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct verified `DampCert` / Tier-3 indictment digests absorbed.
    #[must_use]
    pub fn known_digest_count(&self) -> usize {
        self.known_digests.len()
    }

    /// Returns `true` iff `digest` has already been absorbed into the semilattice.
    #[must_use]
    pub fn contains_digest(&self, digest: &[u8; 32]) -> bool {
        self.known_digests.contains(digest)
    }

    /// Per-peer [`VerifiedSlashSemilattice`] projection (`SLASH_EVIDENCE_NONE` if unexcised).
    #[must_use]
    pub fn peer_lattice(&self, peer: &PeerId) -> VerifiedSlashSemilattice {
        self.per_peer.get(peer).copied().unwrap_or_default()
    }

    /// Returns `true` iff `peer` carries any verified slash evidence in this ledger.
    #[must_use]
    pub fn is_peer_excised(&self, peer: &PeerId) -> bool {
        self.peer_lattice(peer).is_excised()
    }

    /// Pure join (`union`) of two [`SlashSemilatticeLedger`] replicas (associative, commutative, idempotent).
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.union_with(other);
        out
    }

    /// In-place join (`union`) absorbing `other` into `self`.
    pub fn union_with(&mut self, other: &Self) {
        self.known_digests.extend(other.known_digests.iter().copied());
        for (&peer, &other_lat) in &other.per_peer {
            let entry = self.per_peer.entry(peer).or_default();
            let joined = entry.join(&other_lat);
            if joined.is_excised() {
                *entry = joined;
            } else {
                self.per_peer.remove(&peer);
            }
        }
    }

    /// Verify and absorb `cert` into the semilattice and `engine`, emitting `0` gossip permits
    /// on duplicate re-ingestion (**Quiescent Zero-Delta Absorption**).
    pub fn ingest_damp_cert(
        &mut self,
        engine: &mut EigenTrustEngine,
        cert: &DampCert,
    ) -> Result<(Option<DampOutcome>, SlashIngestOutcome), TrustError> {
        let digest = cert.canonical_slash_digest()?;
        let already_known = self.known_digests.contains(&digest);
        let accused = cert.verify_damp_cert()?;
        if accused == engine.local_peer() {
            return Err(TrustError::InvalidDampCert(
                "cannot excise local node as accused peer".into(),
            ));
        }
        let incoming = VerifiedSlashSemilattice::from_evidence_bit(cert.evidence_bit());
        let mut cur = self.peer_lattice(&accused);
        let step = cur.ingest_evidence(&incoming, already_known);
        if already_known {
            debug_assert_eq!(step.gossip_permits, 0);
            return Ok((None, step));
        }
        self.known_digests.insert(digest);
        self.per_peer.insert(accused, cur);
        let outcome = if step.newly_excised_peer || !engine.is_bad(&accused) {
            Some(engine.apply_verified_damp_cert(cert)?)
        } else {
            None
        };
        Ok((outcome, step))
    }

    pub(crate) fn ingest_tier3_indictment_digest_step(
        &mut self,
        digest: [u8; 32],
        accused: PeerId,
    ) -> SlashIngestOutcome {
        let already_known = self.known_digests.contains(&digest);
        let incoming = VerifiedSlashSemilattice::from_evidence_bit(SLASH_EVIDENCE_TIER3_INDICTMENT);
        let mut cur = self.peer_lattice(&accused);
        let step = cur.ingest_evidence(&incoming, already_known);
        if !already_known {
            self.known_digests.insert(digest);
            self.per_peer.insert(accused, cur);
        }
        step
    }
}
