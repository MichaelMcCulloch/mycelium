// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zone 3 — Always-on locked-state daemon store, Sealed Inbox spool, and Symbiosome Bao shard store.

use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use bao_tree::io::BaoContentItem;
use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::{DecodeResponseIter, encode_ranges_validated};
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use mycelium_crypto::{
    CryptoSubstrate, Suite03MlKem1024MlDsa87, derive_key, ecvrf_verify,
    xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt,
};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{VaultError, cbor_decode, cbor_encode};
use crate::verified_vault::{zone3_clamp_drain_batch, zone3_spool_can_admit};
pub use crate::verified_vault::{MAX_ZONE3_DRAIN_BATCH, MAX_ZONE3_SPOOL_FILES};
use crate::zone0_enclave::{INBOX_KEM_EK_LEN, INBOX_KEM_SUITE, PublicInboxKey, Zone0Enclave};

/// 8-byte canonical wire/storage magic for `MYCBAO11` verified streams (`"MYCBAO11"`).
pub const MYCBAO11_MAGIC: [u8; 8] = *b"MYCBAO11";

/// Canonical `bao-tree` chunk-group log (`4` => `16 KiB` chunk groups).
pub const MYCBAO11_CHUNK_LOG: u8 = 4;

/// Canonical chunk-group byte size for `chunk_log = 4` (`16,384` B).
pub const MYCBAO11_CHUNK_GROUP_BYTES: usize = 16_384;

/// Canonical 16-byte `MYCBAO11` header length (`"MYCBAO11" (8 B) || total_len_u56le (7 B) || chunk_log_u8 (1 B)`).
pub const MYCBAO11_HEADER_LEN: usize = 16;

/// Maximum representable 56-bit byte length in a `MYCBAO11` header (`(1 << 56) - 1`).
pub const MYCBAO11_MAX_TOTAL_LEN: u64 = (1u64 << 56) - 1;

/// 8-byte wire/storage header magic alias for `XChaCha20-Bao` transfers & symbiosome shards.
pub const MYCBAO_HEADER_MAGIC: [u8; 8] = MYCBAO11_MAGIC;

/// 16-byte `MYCBAO11` header length alias (`"MYCBAO11" (8 B) || total_len_u56le (7 B) || chunk_log_u8 (1 B)`).
pub const MYCBAO_HEADER_BYTES: usize = MYCBAO11_HEADER_LEN;

/// Symbiosome Bao chunk log alias (`4` => `16 KiB` chunk groups).
pub const SYMBIOSOME_CHUNK_LOG: u8 = MYCBAO11_CHUNK_LOG;

/// Chunk-group size in bytes alias for `chunk_log = 4`.
pub const SYMBIOSOME_GROUP_BYTES: usize = MYCBAO11_CHUNK_GROUP_BYTES;

/// Domain prefix for RFC 9381 ECVRF Symbiosome storage audits (`"MYC-AUDIT-V1"`).
pub const ECVRF_AUDIT_DOMAIN: &[u8] = b"MYC-AUDIT-V1";

const _: () = assert!(ECVRF_AUDIT_DOMAIN.len() == 12);

/// Domain-separated AAD for Zone-3 sealed node identity metadata (`node_identity.mycenc`).
pub const ZONE3_NODE_IDENTITY_AAD: &[u8] = b"MYC-ZONE3-NODE-IDENTITY-V1";

const SEALED_INBOX_AEAD_CTX: &str = "mycelium-v1-sealed-inbox-aead";
const SEALED_INBOX_AAD_PREFIX: &[u8] = b"MYC-INBOX-V1";
const ZONE3_IDENTITY_AAD: &[u8] = b"MYC-ZONE3-IDENTITY-V1";
const ZONE3_ROUTING_AAD: &[u8] = b"MYC-ZONE3-ROUTING-V1";
const MAX_U56: u64 = MYCBAO11_MAX_TOTAL_LEN;

fn random_24b_nonce() -> Result<[u8; 24], VaultError> {
    let mut nonce = [0u8; 24];
    SysRng.try_fill_bytes(&mut nonce).map_err(|_| VaultError::Crypto(mycelium_crypto::CryptoError::RngFailure))?;
    Ok(nonce)
}

/// Encode the 16-byte `MYCBAO11` header:
pub fn encode_mycb_header(total_len: u64, chunk_log: u8) -> Result<[u8; MYCBAO_HEADER_BYTES], VaultError> {
    if total_len > MAX_U56 {
        return Err(VaultError::InvalidBaoHeader("total_len exceeds 56-bit MYCBAO11 ceiling".into(),
        ));
    }
    let mut out = [0u8; MYCBAO_HEADER_BYTES];
    out[..8].copy_from_slice(&MYCBAO_HEADER_MAGIC);
    let len_le = total_len.to_le_bytes();
    out[8..15].copy_from_slice(&len_le[..7]);
    out[15] = chunk_log;
    Ok(out)
}

/// Decode and validate a 16-byte `MYCBAO11` header into `(total_len, chunk_log)`.
pub fn decode_mycb_header(bytes: &[u8; MYCBAO_HEADER_BYTES]) -> Result<(u64, u8), VaultError> {
    if bytes[..8] != MYCBAO_HEADER_MAGIC {
        return Err(VaultError::InvalidBaoHeader("invalid MYCBAO11 magic".into()));
    }
    let mut len_le = [0u8; 8];
    len_le[..7].copy_from_slice(&bytes[8..15]);
    let total_len = u64::from_le_bytes(len_le);
    let chunk_log = bytes[15];
    if chunk_log > BlockSize::MAX.chunk_log() {
        return Err(VaultError::InvalidBaoHeader("invalid chunk_log".into()));
    }
    Ok((total_len, chunk_log))
}

/// Sealed inbound envelope spooled in Zone 3 while Zones 0–2 are locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedInboxEnvelope {
    pub suite_id: u8,
    #[serde(with = "serde_bytes")]
    pub kem_ct: Vec<u8>,
    pub nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub ciphertext_and_tag: Vec<u8>,
}

/// Encapsulate and seal `payload` to a recipient's Suite `0x03` `ek_inbox` public key.
pub fn seal_envelope_to_inbox(ek_inbox: &[u8], payload: &[u8]) -> Result<SealedInboxEnvelope, VaultError> {
    if ek_inbox.len() != INBOX_KEM_EK_LEN {
        return Err(VaultError::InvalidArgument(format!(
            "expected {INBOX_KEM_EK_LEN}-byte Suite 0x03 ek_inbox, got {}",
            ek_inbox.len()
        )));
    }
    let sub = Suite03MlKem1024MlDsa87;
    let (kem_ct, shared_secret) = sub.kem_encaps(ek_inbox)?;
    let k_msg = Zeroizing::new(derive_key(SEALED_INBOX_AEAD_CTX, &shared_secret.0));
    let nonce = random_24b_nonce()?;
    let mut aad = Vec::with_capacity(SEALED_INBOX_AAD_PREFIX.len() + kem_ct.len());
    aad.extend_from_slice(SEALED_INBOX_AAD_PREFIX);
    aad.extend_from_slice(&kem_ct);
    let ciphertext_and_tag = xchacha20_poly1305_encrypt(&k_msg, &nonce, &aad, payload)?;
    Ok(SealedInboxEnvelope { suite_id: INBOX_KEM_SUITE.as_byte(), kem_ct, nonce, ciphertext_and_tag }) }

fn open_sealed_envelope_with_zone0(zone0: &Zone0Enclave,
    env: &SealedInboxEnvelope) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut aad = Vec::with_capacity(SEALED_INBOX_AAD_PREFIX.len() + env.kem_ct.len());
    aad.extend_from_slice(SEALED_INBOX_AAD_PREFIX);
    aad.extend_from_slice(&env.kem_ct);
    let try_decaps = |prefer_prev: bool| -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let ss = zone0.decapsulate_inbox(env.suite_id, &env.kem_ct, prefer_prev)?;
        let k_msg = Zeroizing::new(derive_key(SEALED_INBOX_AEAD_CTX, &ss.0));
        Ok(xchacha20_poly1305_decrypt_zeroizing(&k_msg, &env.nonce, &aad, &env.ciphertext_and_tag)?)
    };
    match try_decaps(false) {
        Ok(pt) => Ok(pt), Err(first_err) => try_decaps(true).or(Err(first_err)),
    }
}

/// Persistent Zone 3 Sealed Ingress Spool (`<daemon_dir>/inbox/`).
#[derive(Debug)]
pub struct SealedInbox {
    inbox_dir: PathBuf,
    next_seq: u64,
}

impl SealedInbox {
    /// Open or create the sealed inbox spool directory.
    pub fn open(inbox_dir: impl AsRef<Path>) -> Result<Self, VaultError> {
        let inbox_dir = inbox_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&inbox_dir)?;
        let mut max_seq = 0u64;
        for entry in std::fs::read_dir(&inbox_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(hex_seq) = name_str
                .strip_suffix(".env")
                .or_else(|| name_str.strip_suffix(".env.corrupt"))
            {
                if let Ok(seq) = u64::from_str_radix(hex_seq, 16) {
                    max_seq = max_seq.max(seq);
                }
            }
        }
        Ok(Self { inbox_dir, next_seq: max_seq.saturating_add(1) })
    }
    /// Spool an opaque [`SealedInboxEnvelope`] onto disk while Zones 0–2 are locked,
    /// strictly enforcing [`MAX_ZONE3_SPOOL_FILES`] (`4,096`).
    pub fn spool_inbound_while_locked(&mut self, envelope: &SealedInboxEnvelope) -> Result<u64, VaultError> {
        let current = self.spooled_count()?;
        if !zone3_spool_can_admit(current) {
            return Err(VaultError::InvalidArgument(format!(
                "Zone-3 sealed inbox spool at capacity ({current}/{MAX_ZONE3_SPOOL_FILES})"
            )));
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let path = self.inbox_dir.join(format!("{seq:016x}.env"));
        let bytes = cbor_encode(envelope)?;
        crate::chained_wal::write_atomic_with_dir_sync(&path, &bytes)?;
        Ok(seq)
    }
    /// Return the number of currently spooled sealed envelopes waiting for unlock.
    pub fn spooled_count(&self) -> Result<usize, VaultError> {
        let mut count = 0usize;
        for entry in std::fs::read_dir(&self.inbox_dir)? {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(|s| s.ends_with(".env"))
            {
                count += 1;
            }
        }
        Ok(count)
    }
    /// Batch-decrypt and drain up to [`MAX_ZONE3_DRAIN_BATCH`] (`128`) spooled envelopes
    /// per drain pass in FIFO sequence order using Zone 0's `dk_inbox`.
    pub fn drain_with_zone0(&mut self, zone0: &Zone0Enclave) -> Result<Vec<Vec<u8>>, VaultError> {
        if !zone0.is_unlocked() { return Err(VaultError::VaultLocked); }
        let mut files: Vec<(u64, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(&self.inbox_dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                if let Some(hex_seq) = name.strip_suffix(".env") {
                    if let Ok(seq) = u64::from_str_radix(hex_seq, 16) { files.push((seq, path)); }
                }
            }
        }
        files.sort_by_key(|(seq, _)| *seq);
        let batch_len = zone3_clamp_drain_batch(files.len());
        files.truncate(batch_len);
        let mut messages = Vec::with_capacity(files.len());
        let mut quarantined_any = false;
        let mut first_open_err: Option<VaultError> = None;
        for (_, path) in files {
            let env = match std::fs::read(&path)
                .map_err(VaultError::from)
                .and_then(|raw| cbor_decode::<SealedInboxEnvelope>(&raw))
            {
                Ok(env) => env,
                Err(_) => {
                    let quarantine_path = PathBuf::from(format!("{}.corrupt", path.display()));
                    if std::fs::rename(&path, &quarantine_path).is_ok() {
                        quarantined_any = true;
                    }
                    continue;
                }
            };
            match open_sealed_envelope_with_zone0(zone0, &env) {
                Ok(pt) => {
                    messages.push(pt.to_vec());
                    std::fs::remove_file(&path)?;
                }
                Err(e) => {
                    let quarantine_path = PathBuf::from(format!("{}.corrupt", path.display()));
                    if std::fs::rename(&path, &quarantine_path).is_ok() {
                        quarantined_any = true;
                    }
                    if first_open_err.is_none() {
                        first_open_err = Some(e);
                    }
                }
            }
        }
        if quarantined_any {
            let _ = crate::chained_wal::sync_parent_dir(&self.inbox_dir.join("quarantine_marker"));
        }
        if messages.is_empty()
            && let Some(err) = first_open_err
        {
            return Err(err);
        }
        Ok(messages)
    }
}

/// Verified 16 KiB Bao chunk-group response served by [`SymbiosomeShardStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBaoChunkResponse {
    pub shard_id: [u8; 32],
    pub bao_root: [u8; 32],
    pub total_len: u64,
    pub chunk_log: u8,
    pub group_index: u64,
    pub num_chunk_groups: u64,
    #[serde(with = "serde_bytes")]
    pub bao_encoded_slice: Vec<u8>,
}

/// Verified RFC 9381 ECVRF audit response returned by Zone 3 even while Zones 0–2 are locked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcvrfAuditResponse {
    pub contract_id: [u8; 32],
    pub epoch_h: u64,
    #[serde(with = "serde_bytes")]
    pub beta: Vec<u8>,
    pub chunk_group_index: u64,
    pub num_chunk_groups: u64,
    pub bao_root: [u8; 32],
    pub total_len: u64,
    pub chunk_log: u8,
    #[serde(with = "serde_bytes")]
    pub bao_encoded_slice: Vec<u8>,
}

/// Build the canonical 52-byte RFC 9381 ECVRF audit input
/// `alpha = "MYC-AUDIT-V1" || epoch_h_le || contract_id` matching `mycelium_trust::symbiosome_audit_vrf_input`.
#[must_use]
pub fn build_ecvrf_audit_alpha(epoch_h: u64, contract_id: &[u8; 32]) -> [u8; 52] {
    let mut alpha = [0u8; 52];
    alpha[..12].copy_from_slice(ECVRF_AUDIT_DOMAIN);
    alpha[12..20].copy_from_slice(&epoch_h.to_le_bytes());
    alpha[20..].copy_from_slice(contract_id);
    alpha
}

/// Verify a [`VerifiedBaoChunkResponse`] against its `bao_root` and extract the raw ciphertext chunk group.
pub fn verify_bao_chunk_response(resp: &VerifiedBaoChunkResponse) -> Result<Vec<u8>, VaultError> {
    let root_hash = bao_tree::blake3::Hash::from(resp.bao_root);
    let tree = BaoTree::new(resp.total_len, BlockSize::from_chunk_log(resp.chunk_log));
    let group_chunks = 1u64 << resp.chunk_log;
    let ranges = ChunkRanges::from(
        ChunkNum(resp.group_index * group_chunks)..ChunkNum((resp.group_index + 1) * group_chunks),
    );
    let mut out = Vec::new();
    for item in DecodeResponseIter::new(root_hash, tree, Cursor::new(&resp.bao_encoded_slice), &ranges)
    {
        match item.map_err(|e| VaultError::BaoDecode(e.to_string()))? {
            BaoContentItem::Parent(_) => {} BaoContentItem::Leaf(leaf) => out.extend_from_slice(&leaf.data),
        }
    }
    Ok(out)
}

/// Auditor-side verification of an [`EcvrfAuditResponse`] against the owner's `vrf_vk`,
pub fn verify_ecvrf_audit_response(
    vrf_vk: &[u8; 32],
    vrf_proof_pi: &[u8; 80],
    expected_bao_root: &[u8; 32],
    resp: &EcvrfAuditResponse,
) -> Result<Vec<u8>, VaultError> {
    if &resp.bao_root != expected_bao_root {
        return Err(VaultError::InvalidAuditChallenge("audit response bao_root mismatch".into(),
        ));
    }
    let alpha = build_ecvrf_audit_alpha(resp.epoch_h, &resp.contract_id);
    let beta = ecvrf_verify(vrf_vk, &alpha, vrf_proof_pi)?;
    if resp.beta.as_slice() != beta.as_slice() {
        return Err(VaultError::InvalidAuditChallenge("audit response beta mismatch".into(),
        ));
    }
    let expected_g = u64::from_le_bytes(beta[..8] .try_into()
            .map_err(|_| VaultError::InvalidAuditChallenge("beta prefix".into()))?,
    ) % resp.num_chunk_groups.max(1);
    if resp.chunk_group_index != expected_g {
        return Err(VaultError::InvalidAuditChallenge(format!(
            "chunk_group_index mismatch: expected {expected_g}, got {}",
            resp.chunk_group_index
        )));
    }
    verify_bao_chunk_response(&VerifiedBaoChunkResponse {
        shard_id: resp.contract_id,
        bao_root: resp.bao_root,
        total_len: resp.total_len,
        chunk_log: resp.chunk_log,
        group_index: resp.chunk_group_index,
        num_chunk_groups: resp.num_chunk_groups,
        bao_encoded_slice: resp.bao_encoded_slice.clone(), })
}

/// Zone 3 Symbiosome custody store (`<daemon_dir>/symbiosome/`).
#[derive(Debug)]
pub struct SymbiosomeShardStore { dir: PathBuf, }

impl SymbiosomeShardStore {
    /// Open or create the `symbiosome/` custody directory.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, VaultError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }
    fn shard_path(&self, shard_id: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.shard", hex::encode(shard_id)))
    }
    fn outboard_path(&self, shard_id: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.obao", hex::encode(shard_id)))
    }
    /// Custody a 1-hop friend's already-encrypted `XChaCha20-Bao` shard and write its
    pub fn store_shard(
        &self,
        shard_id: [u8; 32],
        ciphertext: &[u8],
        expected_bao_root: Option<[u8; 32]>,
    ) -> Result<[u8; 32], VaultError> {
        let ob = PostOrderMemOutboard::create(ciphertext, BlockSize::from_chunk_log(SYMBIOSOME_CHUNK_LOG),
        );
        let bao_root: [u8; 32] = *ob.root.as_bytes();
        if let Some(expected) = expected_bao_root {
            if expected != bao_root {
                return Err(VaultError::BaoDecode("custodied shard bao_root does not match expected root".into(),
                ));
            }
        }
        let header = encode_mycb_header(ciphertext.len() as u64, SYMBIOSOME_CHUNK_LOG)?;
        crate::chained_wal::write_atomic_with_dir_sync(&self.shard_path(&shard_id), ciphertext)?;
        let mut ob_bytes = Vec::with_capacity(MYCBAO_HEADER_BYTES + 32 + ob.data.len());
        ob_bytes.extend_from_slice(&header);
        ob_bytes.extend_from_slice(&bao_root);
        ob_bytes.extend_from_slice(&ob.data);
        crate::chained_wal::write_atomic_with_dir_sync(&self.outboard_path(&shard_id), &ob_bytes)?;
        Ok(bao_root)
    }
    fn load_shard_outboard(
        &self,
        shard_id: &[u8; 32],
    ) -> Result<(u64, u8, [u8; 32], Vec<u8>), VaultError> {
        let ob_path = self.outboard_path(shard_id);
        if !ob_path.exists() { return Err(VaultError::ShardNotFound(*shard_id)); }
        let mut bytes = Vec::new();
        File::open(ob_path)?.read_to_end(&mut bytes)?;
        if bytes.len() < MYCBAO_HEADER_BYTES + 32 {
            return Err(VaultError::InvalidBaoHeader("symbiosome .obao file truncated".into(),
            ));
        }
        let mut hdr = [0u8; MYCBAO_HEADER_BYTES];
        hdr.copy_from_slice(&bytes[..MYCBAO_HEADER_BYTES]);
        let (total_len, chunk_log) = decode_mycb_header(&hdr)?;
        let mut bao_root = [0u8; 32];
        bao_root.copy_from_slice(&bytes[MYCBAO_HEADER_BYTES..MYCBAO_HEADER_BYTES + 32]);
        let ob_data = bytes[MYCBAO_HEADER_BYTES + 32..].to_vec();
        Ok((total_len, chunk_log, bao_root, ob_data))
    }
    /// Read the raw `16 B MYCBAO11` header of a stored shard.
    pub fn read_mycb_header(
        &self,
        shard_id: &[u8; 32],
    ) -> Result<[u8; MYCBAO_HEADER_BYTES], VaultError> {
        let ob_path = self.outboard_path(shard_id);
        if !ob_path.exists() { return Err(VaultError::ShardNotFound(*shard_id)); }
        let mut hdr = [0u8; MYCBAO_HEADER_BYTES];
        File::open(ob_path)?.read_exact(&mut hdr)?;
        Ok(hdr)
    }
    /// Serve a validated 16 KiB Bao chunk group (`chunk_log = 4`) using
    pub fn serve_verified_chunk_group(
        &self,
        shard_id: &[u8; 32],
        group_index: u64,
    ) -> Result<VerifiedBaoChunkResponse, VaultError> {
        let (total_len, chunk_log, bao_root, ob_data) = self.load_shard_outboard(shard_id)?;
        let group_bytes = 1024u64 << chunk_log;
        let num_chunk_groups = total_len.div_ceil(group_bytes).max(1);
        if group_index >= num_chunk_groups {
            return Err(VaultError::InvalidArgument(format!(
                "chunk group index {group_index} >= {num_chunk_groups}"
            )));
        }
        let shard_path = self.shard_path(shard_id);
        if !shard_path.exists() { return Err(VaultError::ShardNotFound(*shard_id)); }
        let shard_file = File::open(shard_path)?;
        let tree = BaoTree::new(total_len, BlockSize::from_chunk_log(chunk_log));
        let root_hash = bao_tree::blake3::Hash::from(bao_root);
        let ob = PostOrderMemOutboard { root: root_hash, tree, data: ob_data };
        let group_chunks = 1u64 << chunk_log;
        let ranges = ChunkRanges::from(
            ChunkNum(group_index * group_chunks)..ChunkNum((group_index + 1) * group_chunks),
        );
        let mut encoded_slice = Vec::new();
        encode_ranges_validated(&shard_file, &ob, &ranges, &mut encoded_slice)
            .map_err(|e| VaultError::BaoEncode(e.to_string()))?;
        Ok(VerifiedBaoChunkResponse { shard_id: *shard_id, bao_root, total_len, chunk_log, group_index,
            num_chunk_groups, bao_encoded_slice: encoded_slice, }) }
    /// Answer an hourly RFC 9381 ECVRF storage audit challenge while Zones 0–2 are locked:
    pub fn answer_ecvrf_audit(
        &self,
        vrf_vk: &[u8; 32],
        epoch_h: u64,
        contract_id: &[u8; 32],
        vrf_proof_pi: &[u8; 80],
    ) -> Result<EcvrfAuditResponse, VaultError> {
        let alpha = build_ecvrf_audit_alpha(epoch_h, contract_id);
        let beta = ecvrf_verify(vrf_vk, &alpha, vrf_proof_pi)
            .map_err(|e| VaultError::InvalidAuditChallenge(e.to_string()))?;
        let (total_len, chunk_log, _, _) = self.load_shard_outboard(contract_id)?;
        let group_bytes = 1024u64 << chunk_log;
        let num_chunk_groups = total_len.div_ceil(group_bytes).max(1);
        let beta_prefix: [u8; 8] = beta[..8]
            .try_into().map_err(|_| VaultError::InvalidAuditChallenge("beta prefix slice".into()))?;
        let g = u64::from_le_bytes(beta_prefix) % num_chunk_groups;
        let verified = self.serve_verified_chunk_group(contract_id, g)?;
        Ok(EcvrfAuditResponse { contract_id: *contract_id, epoch_h, beta: beta.to_vec(), chunk_group_index: g,
            num_chunk_groups, bao_root: verified.bao_root, total_len: verified.total_len,
            chunk_log: verified.chunk_log, bao_encoded_slice: verified.bao_encoded_slice, }) }
}

/// Zone 3 — Always-on locked-state daemon store mounted via `K_net_daemon`.
#[derive(Debug)]
pub struct Zone3DaemonStore {
    daemon_dir: PathBuf,
    k_net_daemon: Zeroizing<[u8; 32]>,
    public_inbox: Option<PublicInboxKey>,
    sealed_inbox: SealedInbox,
    symbiosome: SymbiosomeShardStore,
}

/// AEAD-sealed daemon blob (`XChaCha20-Poly1305` with 24-byte random nonce) serialized as CBOR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedDaemonBlob {
    pub nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub ciphertext_and_tag: Vec<u8>,
}

impl SealedDaemonBlob {
    /// Seal `plaintext` under `key` and domain-separated `aad` with a fresh 24-byte CSPRNG nonce.
    pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Self, VaultError> {
        let nonce = random_24b_nonce()?;
        let ciphertext_and_tag = xchacha20_poly1305_encrypt(key, &nonce, aad, plaintext)?;
        Ok(Self { nonce, ciphertext_and_tag })
    }
    /// Authenticate and decrypt this blob under `key` and domain-separated `aad` into a zeroizing buffer.
    pub fn open(&self, key: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        Ok(xchacha20_poly1305_decrypt_zeroizing(
            key,
            &self.nonce,
            aad,
            &self.ciphertext_and_tag,
        )?)
    }
    /// Encode this sealed blob as CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, VaultError> { cbor_encode(self) }
    /// Decode a sealed blob from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> { cbor_decode(bytes) }
}

impl Zone3DaemonStore {
    /// Mount Zone 3 at `daemon_dir` using `k_net_daemon` (derived from `unseal_daemon_secret`).
    pub fn open(
        daemon_dir: impl AsRef<Path>,
        k_net_daemon: Zeroizing<[u8; 32]>,
    ) -> Result<Self, VaultError> {
        let daemon_dir = daemon_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&daemon_dir)?;
        let sealed_inbox = SealedInbox::open(daemon_dir.join("inbox"))?;
        let symbiosome = SymbiosomeShardStore::open(daemon_dir.join("symbiosome"))?;
        let pub_path = daemon_dir.join("public_inbox.cbor");
        let public_inbox = if pub_path.exists() {
            let bytes = std::fs::read(&pub_path)?;
            let key: PublicInboxKey = cbor_decode(&bytes)?;
            key.validate()?;
            Some(key)
        } else { None };
        Ok(Self { daemon_dir, k_net_daemon, public_inbox, sealed_inbox, symbiosome }) }
    /// Return the daemon directory path.
    #[must_use]
    pub fn daemon_dir(&self) -> &Path { &self.daemon_dir }
    /// Return the public `ek_inbox` metadata (if initialized).
    #[must_use]
    pub fn public_inbox_key(&self) -> Option<&PublicInboxKey> { self.public_inbox.as_ref() }
    /// Return the `1,600 B` Suite `0x03` `ek_inbox` bytes (if initialized).
    #[must_use]
    pub fn public_inbox_kem_ek(&self) -> Option<&[u8]> {
        self.public_inbox.as_ref().map(|p| p.ek_inbox.as_slice())
    }
    /// Persist a newly generated or rotated [`PublicInboxKey`] in Zone 3.
    pub fn set_public_inbox_key(&mut self, pub_key: PublicInboxKey) -> Result<(), VaultError> {
        pub_key.validate()?;
        let bytes = cbor_encode(&pub_key)?;
        crate::chained_wal::write_atomic_with_dir_sync(
            &self.daemon_dir.join("public_inbox.cbor"),
            &bytes,
        )?;
        self.public_inbox = Some(pub_key);
        Ok(())
    }
    fn save_sealed_blob(&self, filename: &str, aad: &[u8], plaintext: &[u8]) -> Result<(), VaultError> {
        let encoded = SealedDaemonBlob::seal(&self.k_net_daemon, aad, plaintext)?.to_cbor()?;
        let target = self.daemon_dir.join(filename);
        crate::chained_wal::write_atomic_with_dir_sync(&target, &encoded)?;
        Ok(())
    }
    fn load_sealed_blob(&self, filename: &str, aad: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let path = self.daemon_dir.join(filename);
        if !path.exists() { return Ok(None); }
        let raw = std::fs::read(path)?;
        let blob = SealedDaemonBlob::from_cbor(&raw)?;
        Ok(Some(blob.open(&self.k_net_daemon, aad)?))
    }
    /// Seal node identity metadata bytes under `K_net_daemon` with `ZONE3_NODE_IDENTITY_AAD`.
    pub fn seal_node_identity_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        SealedDaemonBlob::seal(&self.k_net_daemon, ZONE3_NODE_IDENTITY_AAD, plaintext)?.to_cbor()
    }
    /// Decode and decrypt node identity metadata bytes sealed with `seal_node_identity_bytes`.
    pub fn open_node_identity_bytes(&self, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        SealedDaemonBlob::from_cbor(raw)?.open(&self.k_net_daemon, ZONE3_NODE_IDENTITY_AAD)
    }
    /// Seal and persist the Layer-1/2 transport identity blob under `K_net_daemon`.
    pub fn save_transport_identity(&self, identity_blob: &[u8]) -> Result<(), VaultError> {
        self.save_sealed_blob("transport_identity.enc", ZONE3_IDENTITY_AAD, identity_blob)
    }
    /// Decrypt and load the Layer-1/2 transport identity blob using `K_net_daemon`.
    pub fn load_transport_identity(&self) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        self.load_sealed_blob("transport_identity.enc", ZONE3_IDENTITY_AAD)
    }
    /// Seal and persist the S/Kademlia routing table blob under `K_net_daemon`.
    pub fn save_routing_table(&self, routing_blob: &[u8]) -> Result<(), VaultError> {
        self.save_sealed_blob("routing_table.enc", ZONE3_ROUTING_AAD, routing_blob)
    }
    /// Decrypt and load the S/Kademlia routing table blob using `K_net_daemon`.
    pub fn load_routing_table(&self) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self .load_sealed_blob("routing_table.enc", ZONE3_ROUTING_AAD)?.map(|z| z.to_vec()))
    }
    /// Spool a sealed inbound message while Zones 0–2 are locked.
    pub fn spool_inbound_while_locked(&mut self, envelope: &SealedInboxEnvelope) -> Result<u64, VaultError> {
        self.sealed_inbox.spool_inbound_while_locked(envelope)
    }
    /// Return the number of spooled sealed inbox envelopes currently waiting on disk.
    pub fn spooled_inbox_count(&self) -> Result<usize, VaultError> { self.sealed_inbox.spooled_count() }
    /// Drain and batch-decrypt up to [`MAX_ZONE3_DRAIN_BATCH`] (`128`) spooled sealed inbox envelopes.
    pub fn drain_sealed_inbox(&mut self, zone0: &Zone0Enclave) -> Result<Vec<Vec<u8>>, VaultError> {
        self.sealed_inbox.drain_with_zone0(zone0)
    }
    /// Borrow the [`SymbiosomeShardStore`] (`symbiosome/`).
    #[must_use]
    pub fn symbiosome(&self) -> &SymbiosomeShardStore { &self.symbiosome }
    /// Answer an RFC 9381 ECVRF Symbiosome storage audit while Zones 0–2 are locked.
    pub fn answer_ecvrf_audit(
        &self,
        vrf_vk: &[u8; 32],
        epoch_h: u64,
        contract_id: &[u8; 32],
        vrf_proof_pi: &[u8; 80],
    ) -> Result<EcvrfAuditResponse, VaultError> {
        self.symbiosome.answer_ecvrf_audit(vrf_vk, epoch_h, contract_id, vrf_proof_pi)
    }
}

#[cfg(test)]
mod zone3_durability_tests {
    use super::*;
    use crate::zone0_enclave::generate_weekly_inbox_keypair_from_seed;

    #[test]
    fn drain_with_zone0_quarantines_corrupt_envelopes_and_drains_valid_siblings() {
        let dir = std::env::temp_dir().join(format!(
            "myc-z3-quarantine-{}-{}",
            std::process::id(),
            random_24b_nonce().unwrap()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (pub_inbox, dk_inbox) =
            generate_weekly_inbox_keypair_from_seed(1_760_000_000, &[0x33u8; 64]).unwrap();
        let mut master = [0x77u8; 32];
        let mut z0 = Zone0Enclave::new_locked(Some(pub_inbox.clone()));
        z0.unlock(&mut master, pub_inbox.clone(), dk_inbox, None).unwrap();
        let mut z3 = Zone3DaemonStore::open(&dir, Zeroizing::new([0x88u8; 32])).unwrap();
        z3.set_public_inbox_key(pub_inbox.clone()).unwrap();
        z3.save_transport_identity(b"transport-id").unwrap();
        z3.save_routing_table(b"routing-table").unwrap();
        z3.symbiosome()
            .store_shard([0x55; 32], b"encrypted-symbiosome-shard", None)
            .unwrap();

        let env1 = seal_envelope_to_inbox(&pub_inbox.ek_inbox, b"first-valid").unwrap();
        let env3 = seal_envelope_to_inbox(&pub_inbox.ek_inbox, b"third-valid").unwrap();
        let seq1 = z3.spool_inbound_while_locked(&env1).unwrap();
        // Inject a corrupt CBOR `.env` and a tampered ciphertext `.env` in the middle of the spool.
        let inbox_dir = dir.join("inbox");
        let corrupt_cbor_path = inbox_dir.join(format!("{:016x}.env", seq1 + 1));
        std::fs::write(&corrupt_cbor_path, b"not-valid-cbor").unwrap();
        let mut tampered = seal_envelope_to_inbox(&pub_inbox.ek_inbox, b"tampered").unwrap();
        tampered.ciphertext_and_tag[0] ^= 0xFF;
        let tampered_path = inbox_dir.join(format!("{:016x}.env", seq1 + 2));
        std::fs::write(&tampered_path, cbor_encode(&tampered).unwrap()).unwrap();

        // Reopen SealedInbox via Zone3 so next_seq accounts for injected files, then spool env3.
        let mut z3 = Zone3DaemonStore::open(&dir, Zeroizing::new([0x88u8; 32])).unwrap();
        let _seq3 = z3.spool_inbound_while_locked(&env3).unwrap();
        assert_eq!(z3.spooled_inbox_count().unwrap(), 4);

        let drained = z3.drain_sealed_inbox(&z0).unwrap();
        assert_eq!(
            drained,
            vec![b"first-valid".to_vec(), b"third-valid".to_vec()]
        );
        assert_eq!(z3.spooled_inbox_count().unwrap(), 0);
        assert!(PathBuf::from(format!("{}.corrupt", corrupt_cbor_path.display())).exists());
        assert!(PathBuf::from(format!("{}.corrupt", tampered_path.display())).exists());

        // Subsequent drain sees zero remaining `.env` files and does not fail.
        assert!(z3.drain_sealed_inbox(&z0).unwrap().is_empty());

        // Verify zero leftover `.tmp` files across daemon_dir, inbox/, and symbiosome/.
        for sub in [&dir, &inbox_dir, &dir.join("symbiosome")] {
            for entry in std::fs::read_dir(sub).unwrap() {
                let name = entry.unwrap().file_name();
                assert!(!name.to_string_lossy().ends_with(".tmp"));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sealed_inbox_enforces_128_drain_batch_and_4096_spool_cap() {
        let dir = std::env::temp_dir().join(format!(
            "myc-z3-batch-cap-{}-{}",
            std::process::id(),
            random_24b_nonce().unwrap()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (pub_inbox, dk_inbox) =
            generate_weekly_inbox_keypair_from_seed(1_760_000_000, &[0x44u8; 64]).unwrap();
        let mut master = [0x66u8; 32];
        let mut z0 = Zone0Enclave::new_locked(Some(pub_inbox.clone()));
        z0.unlock(&mut master, pub_inbox.clone(), dk_inbox, None).unwrap();
        let mut z3 = Zone3DaemonStore::open(&dir, Zeroizing::new([0x77u8; 32])).unwrap();

        let sample_env = seal_envelope_to_inbox(&pub_inbox.ek_inbox, b"batched-msg").unwrap();
        let total = MAX_ZONE3_DRAIN_BATCH + 12; // 140 envelopes
        for _ in 0..total {
            z3.spool_inbound_while_locked(&sample_env).unwrap();
        }
        assert_eq!(z3.spooled_inbox_count().unwrap(), total);

        // First pass drains exactly MAX_ZONE3_DRAIN_BATCH (128).
        let pass1 = z3.drain_sealed_inbox(&z0).unwrap();
        assert_eq!(pass1.len(), MAX_ZONE3_DRAIN_BATCH);
        assert_eq!(z3.spooled_inbox_count().unwrap(), 12);

        // Second pass drains the remaining 12.
        let pass2 = z3.drain_sealed_inbox(&z0).unwrap();
        assert_eq!(pass2.len(), 12);
        assert_eq!(z3.spooled_inbox_count().unwrap(), 0);

        // Verify spool capacity helper boundary at MAX_ZONE3_SPOOL_FILES (4,096).
        assert!(crate::verified_vault::zone3_spool_can_admit(MAX_ZONE3_SPOOL_FILES - 1));
        assert!(!crate::verified_vault::zone3_spool_can_admit(MAX_ZONE3_SPOOL_FILES));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
