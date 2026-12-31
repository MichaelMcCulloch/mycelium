// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zone 1 — Encrypted `redb` B-tree store (`vault.redb`), $O(1)$ epoch-key cache,

use std::collections::BTreeSet;
use std::path::Path;

use mycelium_crypto::{PeerId, UserRootId, derive_key, keyed_mac};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{VaultError, cbor_decode, cbor_encode};
use crate::page_store::EncryptedPageBackend;
use crate::verified_vault::Zone012AccessPermit;
use crate::zone0_enclave::PersistedInboxKeypair;

/// 32-byte resource / room / object identifier.
pub type ResourceId = [u8; 32];

/// KDF context string for the Zone 1 encrypted trigram FTS key.
pub const ZONE1_FTS_KDF_CONTEXT: &str = "mycelium-v1-vault-zone1-fts-trigram";

const SOCIAL_GRAPH_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("social_graph");

const CAP_CONTROL_LOG_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cap_control_log");

const EPOCH_KEY_CACHE_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("epoch_key_cache");

const FTS_POSTINGS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("fts_postings");

const FTS_DOC_TOKENS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("fts_doc_tokens");

const CAS_INLINE_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cas_inline");

const CAS_EXTERNAL_META_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cas_external_meta");

const ENCLAVE_INBOX_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("enclave_inbox");

const ENCLAVE_INBOX_KEY: &str = "weekly_inbox_kem_v1";

/// Social graph contact entry persisted inside encrypted `vault.redb`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactEntry {
    pub peer_id: PeerId,
    pub user_root_id: UserRootId,
    pub display_name: String,
    #[serde(with = "serde_bytes")]
    pub pinned_vk: Vec<u8>,
    pub suite_id: u8,
    pub friendship_edge_gen: u64,
    pub trust_score_q32: u32,
    pub metadata_cbor: Vec<u8>,
}

/// Inline CAS entry stored directly inside Zone-1 `redb` leaf pages when ciphertext `< 64 KiB`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineCasEntry {
    pub bao_root: [u8; 32],
    pub actual_ciphertext_len: u64,
    pub actual_plaintext_len: u64,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub outboard_bytes: Vec<u8>,
}

/// Metadata stored in Zone 1 for external dyadic-padded CAS files (`>= 64 KiB`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCasMeta {
    pub bao_root: [u8; 32],
    pub actual_ciphertext_len: u64,
    pub actual_plaintext_len: u64,
    pub padded_tier_len: u64,
    #[serde(with = "serde_bytes")]
    pub outboard_bytes: Vec<u8>,
}

/// Zone 1 encrypted `redb` B-tree store.
pub struct Zone1Db {
    db: Database,
    vault_epoch: u64,
    k_fts_trigram: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Zone1Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zone1Db").finish_non_exhaustive()
    }
}

fn composite_resource_key(resource_id: &ResourceId, index: u64) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..32].copy_from_slice(resource_id);
    k[32..40].copy_from_slice(&index.to_be_bytes());
    k
}

fn normalize_fts_text(input: &str) -> Vec<char> {
    let mut chars = Vec::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars().flat_map(char::to_lowercase) {
        if ch.is_whitespace() {
            if !prev_space && !chars.is_empty() {
                chars.push(' ');
                prev_space = true;
            }
        } else {
            chars.push(ch);
            prev_space = false;
        }
    }
    if chars.last() == Some(&' ') { chars.pop(); }
    chars
}

fn extract_keyed_trigrams(k_fts: &[u8; 32], text: &str) -> BTreeSet<[u8; 32]> {
    let chars = normalize_fts_text(text);
    let mut tokens = BTreeSet::new();
    if chars.len() < 3 { return tokens; }
    let mut utf8_buf = [0u8; 12];
    for win in chars.windows(3) {
        let mut len = 0usize;
        for &ch in win {
            let encoded = ch.encode_utf8(&mut utf8_buf[len..]);
            len += encoded.len();
        }
        tokens.insert(keyed_mac(k_fts, &utf8_buf[..len]));
    }
    tokens
}

impl Zone1Db {
    /// Open or create an encrypted `redb::Database` backed by [`EncryptedPageBackend`].
    pub fn open_or_create(
        path: impl AsRef<Path>,
        k_vault_master: &[u8; 32],
        vault_epoch: u64,
    ) -> Result<Self, VaultError> {
        if vault_epoch == 0 {
            return Err(VaultError::InvalidArgument(
                "Zone 1 vault_epoch must be >= 1".into(),
            ));
        }
        let backend = EncryptedPageBackend::open_or_create(path, k_vault_master, vault_epoch)?;
        let db = Database::builder().create_with_backend(backend)?;
        let k_fts_trigram = Zeroizing::new(derive_key(ZONE1_FTS_KDF_CONTEXT, k_vault_master));
        let instance = Self { db, vault_epoch, k_fts_trigram };
        instance.initialize_tables()?;
        Ok(instance)
    }

    /// Consume a linear [`Zone012AccessPermit`] and verify its epoch matches this mounted Zone-1 DB.
    pub(crate) fn verify_access_permit(&self, permit: Zone012AccessPermit) -> Result<(), VaultError> {
        let epoch = permit.vault_epoch();
        let consumed_epoch = permit.consume();
        if epoch != self.vault_epoch || consumed_epoch != self.vault_epoch {
            return Err(VaultError::PageEpochMismatch {
                expected: self.vault_epoch,
                actual: consumed_epoch,
            });
        }
        Ok(())
    }
    fn initialize_tables(&self) -> Result<(), VaultError> {
        let write_txn = self.db.begin_write()?;
        {
            let _ = write_txn.open_table(SOCIAL_GRAPH_TABLE)?;
            let _ = write_txn.open_table(CAP_CONTROL_LOG_TABLE)?;
            let _ = write_txn.open_table(EPOCH_KEY_CACHE_TABLE)?;
            let _ = write_txn.open_table(FTS_POSTINGS_TABLE)?;
            let _ = write_txn.open_table(FTS_DOC_TOKENS_TABLE)?;
            let _ = write_txn.open_table(CAS_INLINE_TABLE)?;
            let _ = write_txn.open_table(CAS_EXTERNAL_META_TABLE)?;
            let _ = write_txn.open_table(ENCLAVE_INBOX_TABLE)?;
        }
        write_txn.commit()?;
        Ok(())
    }
    /// Insert or update a [`ContactEntry`] keyed by its [`PeerId`].
    pub fn put_contact(&self, entry: &ContactEntry) -> Result<(), VaultError> {
        let encoded = cbor_encode(entry)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(SOCIAL_GRAPH_TABLE)?;
            table.insert(entry.peer_id.0.as_slice(), encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }
    /// Look up a [`ContactEntry`] by [`PeerId`].
    pub fn get_contact(&self, peer_id: &PeerId) -> Result<Option<ContactEntry>, VaultError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SOCIAL_GRAPH_TABLE)?;
        match table.get(peer_id.0.as_slice())? {
            Some(guard) => Ok(Some(cbor_decode(guard.value())?)), None => Ok(None),
        }
    }
    /// Look up all contacts sharing a [`UserRootId`].
    pub fn get_contacts_by_root(&self, user_root_id: &UserRootId) -> Result<Vec<ContactEntry>, VaultError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SOCIAL_GRAPH_TABLE)?;
        let mut out = Vec::new();
        for item in table.iter()? {
            let (_, val) = item?;
            let entry: ContactEntry = cbor_decode(val.value())?;
            if &entry.user_root_id == user_root_id { out.push(entry); }
        }
        Ok(out)
    }
    /// Remove a contact by [`PeerId`], returning the removed entry if present.
    pub fn remove_contact(&self, peer_id: &PeerId) -> Result<Option<ContactEntry>, VaultError> {
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut table = write_txn.open_table(SOCIAL_GRAPH_TABLE)?;
            match table.remove(peer_id.0.as_slice())? {
                Some(guard) => Some(cbor_decode(guard.value())?),
                None => None,
            }
        };
        write_txn.commit()?;
        Ok(removed)
    }
    /// List all contacts in the encrypted social graph.
    pub fn list_contacts(&self) -> Result<Vec<ContactEntry>, VaultError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SOCIAL_GRAPH_TABLE)?;
        let mut out = Vec::new();
        for item in table.iter()? {
            let (_, val) = item?;
            out.push(cbor_decode(val.value())?);
        }
        Ok(out)
    }
    /// Append or overwrite a raw signed capability control record at `(resource_id, seq)`.
    pub fn append_cap_record(&self, resource_id: &ResourceId, seq: u64,
        signed_record_bytes: &[u8]) -> Result<(), VaultError> {
        let key = composite_resource_key(resource_id, seq);
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(CAP_CONTROL_LOG_TABLE)?;
            table.insert(key.as_slice(), signed_record_bytes)?;
        }
        write_txn.commit()?;
        Ok(())
    }
    /// Fetch a capability record at `(resource_id, seq)`.
    pub fn get_cap_record(&self, resource_id: &ResourceId, seq: u64) -> Result<Option<Vec<u8>>, VaultError> {
        let key = composite_resource_key(resource_id, seq);
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(CAP_CONTROL_LOG_TABLE)?;
        let res = table.get(key.as_slice())?.map(|guard| guard.value().to_vec());
        Ok(res)
    }
    /// List all capability records for `resource_id` in ascending `seq` order.
    pub fn list_cap_records(&self, resource_id: &ResourceId) -> Result<Vec<(u64, Vec<u8>)>, VaultError> {
        let start = composite_resource_key(resource_id, 0);
        let end = composite_resource_key(resource_id, u64::MAX);
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(CAP_CONTROL_LOG_TABLE)?;
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..=end.as_slice())? {
            let (k, v) = item?;
            let k_bytes = k.value();
            let seq = u64::from_be_bytes(k_bytes[32..40] .try_into()
                    .map_err(|_| VaultError::CorruptedMetadata("cap log key len".into()))?,
            );
            out.push((seq, v.value().to_vec()));
        }
        Ok(out)
    }
    /// Store an unwrapped 32-byte content key `K_content[e]` for `(resource_id, epoch)`.
    pub fn put_epoch_key(
        &self,
        resource_id: &ResourceId,
        epoch: u64,
        k_content: &[u8; 32],
    ) -> Result<(), VaultError> {
        let key = composite_resource_key(resource_id, epoch);
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(EPOCH_KEY_CACHE_TABLE)?;
            table.insert(key.as_slice(), k_content.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }
    /// Retrieve an unwrapped 32-byte content key `K_content[e]` in $O(1)$ B-tree lookup.
    pub fn get_epoch_key(&self, resource_id: &ResourceId,
        epoch: u64) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let key = composite_resource_key(resource_id, epoch);
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(EPOCH_KEY_CACHE_TABLE)?;
        match table.get(key.as_slice())? {
            Some(guard) => {
                let bytes = guard.value();
                if bytes.len() != 32 {
                    return Err(VaultError::CorruptedMetadata("cached epoch key length != 32".into(),
                    ));
                }
                let mut arr = Zeroizing::new([0u8; 32]);
                arr.copy_from_slice(bytes);
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }
    /// Purge all cached epoch keys for `resource_id` (e.g., on `CapRevoke`), returning the
    pub fn purge_resource_keys(&self, resource_id: &ResourceId) -> Result<usize, VaultError> {
        let start = composite_resource_key(resource_id, 0);
        let end = composite_resource_key(resource_id, u64::MAX);
        let write_txn = self.db.begin_write()?;
        let removed_count = {
            let mut table = write_txn.open_table(EPOCH_KEY_CACHE_TABLE)?;
            let mut keys_to_delete = Vec::new();
            for item in table.range(start.as_slice()..=end.as_slice())? {
                let (k, _) = item?;
                keys_to_delete.push(k.value().to_vec());
            }
            let count = keys_to_delete.len();
            for k in keys_to_delete {
                let _ = table.remove(k.as_slice())?;
            }
            count
        };
        write_txn.commit()?;
        Ok(removed_count)
    }
    /// Index or re-index `plaintext` under `doc_id` using keyed BLAKE3 Unicode trigrams.
    pub fn index_document(&self, doc_id: &[u8; 32], plaintext: &str) -> Result<(), VaultError> {
        let new_tokens = extract_keyed_trigrams(&self.k_fts_trigram, plaintext);
        let write_txn = self.db.begin_write()?;
        {
            let mut postings = write_txn.open_table(FTS_POSTINGS_TABLE)?;
            let mut doc_tokens = write_txn.open_table(FTS_DOC_TOKENS_TABLE)?;
            let old_tokens: BTreeSet<[u8; 32]> = match doc_tokens.get(doc_id.as_slice())? {
                Some(guard) => {
                    let vec_tokens: Vec<[u8; 32]> = cbor_decode(guard.value())?;
                    vec_tokens.into_iter().collect()
                }
                None => BTreeSet::new(),
            };
            for token in old_tokens.difference(&new_tokens) {
                let updated: Option<Vec<[u8; 32]>> = match postings.get(token.as_slice())? {
                    Some(guard) => {
                        let mut list: Vec<[u8; 32]> = cbor_decode(guard.value())?;
                        list.retain(|id| id != doc_id);
                        Some(list)
                    }
                    None => None,
                };
                if let Some(list) = updated {
                    if list.is_empty() {
                        let _ = postings.remove(token.as_slice())?;
                    } else {
                        let enc = cbor_encode(&list)?;
                        postings.insert(token.as_slice(), enc.as_slice())?;
                    }
                }
            }
            for token in new_tokens.difference(&old_tokens) {
                let mut list: Vec<[u8; 32]> = match postings.get(token.as_slice())? {
                    Some(guard) => cbor_decode(guard.value())?, None => Vec::new(),
                };
                if let Err(pos) = list.binary_search(doc_id) {
                    list.insert(pos, *doc_id);
                    let enc = cbor_encode(&list)?;
                    postings.insert(token.as_slice(), enc.as_slice())?;
                }
            }
            let new_vec: Vec<[u8; 32]> = new_tokens.into_iter().collect();
            if new_vec.is_empty() {
                let _ = doc_tokens.remove(doc_id.as_slice())?;
            } else {
                let enc_tokens = cbor_encode(&new_vec)?;
                doc_tokens.insert(doc_id.as_slice(), enc_tokens.as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }
    /// Search for documents matching all keyed trigrams in `query` via posting-list intersection.
    pub fn search_trigrams(&self, query: &str) -> Result<Vec<[u8; 32]>, VaultError> {
        let query_tokens = extract_keyed_trigrams(&self.k_fts_trigram, query);
        if query_tokens.is_empty() { return Ok(Vec::new()); }
        let read_txn = self.db.begin_read()?;
        let postings = read_txn.open_table(FTS_POSTINGS_TABLE)?;
        let mut lists: Vec<Vec<[u8; 32]>> = Vec::with_capacity(query_tokens.len());
        for token in &query_tokens {
            let Some(guard) = postings.get(token.as_slice())? else {
                return Ok(Vec::new());
            };
            let list: Vec<[u8; 32]> = cbor_decode(guard.value())?;
            if list.is_empty() { return Ok(Vec::new()); }
            lists.push(list);
        }
        Ok(intersect_posting_lists_min_entropy(lists))
    }
    pub(crate) fn put_inline_cas(&self, entry: &InlineCasEntry) -> Result<(), VaultError> {
        let enc = cbor_encode(entry)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(CAS_INLINE_TABLE)?;
            table.insert(entry.bao_root.as_slice(), enc.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }
    pub(crate) fn get_inline_cas(
        &self,
        bao_root: &[u8; 32],
    ) -> Result<Option<InlineCasEntry>, VaultError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(CAS_INLINE_TABLE)?;
        match table.get(bao_root.as_slice())? {
            Some(guard) => Ok(Some(cbor_decode(guard.value())?)), None => Ok(None),
        }
    }
    pub(crate) fn put_external_cas_meta(&self, meta: &ExternalCasMeta) -> Result<(), VaultError> {
        let enc = cbor_encode(meta)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(CAS_EXTERNAL_META_TABLE)?;
            table.insert(meta.bao_root.as_slice(), enc.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }
    pub(crate) fn get_external_cas_meta(
        &self,
        bao_root: &[u8; 32],
    ) -> Result<Option<ExternalCasMeta>, VaultError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(CAS_EXTERNAL_META_TABLE)?;
        match table.get(bao_root.as_slice())? {
            Some(guard) => Ok(Some(cbor_decode(guard.value())?)), None => Ok(None),
        }
    }
    pub(crate) fn remove_inline_cas(&self, bao_root: &[u8; 32]) -> Result<bool, VaultError> {
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut table = write_txn.open_table(CAS_INLINE_TABLE)?;
            table.remove(bao_root.as_slice())?.is_some()
        };
        write_txn.commit()?;
        Ok(removed)
    }
    pub(crate) fn remove_external_cas_meta(&self, bao_root: &[u8; 32]) -> Result<bool, VaultError> {
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut table = write_txn.open_table(CAS_EXTERNAL_META_TABLE)?;
            table.remove(bao_root.as_slice())?.is_some()
        };
        write_txn.commit()?;
        Ok(removed)
    }
    pub(crate) fn put_persisted_inbox_keypair(&self, kp: &PersistedInboxKeypair) -> Result<(), VaultError> {
        let mut enc = cbor_encode(kp)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(ENCLAVE_INBOX_TABLE)?;
            table.insert(ENCLAVE_INBOX_KEY, enc.as_slice())?;
        }
        enc.zeroize();
        write_txn.commit()?;
        Ok(())
    }
    pub(crate) fn get_persisted_inbox_keypair(&self) -> Result<Option<PersistedInboxKeypair>, VaultError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(ENCLAVE_INBOX_TABLE)?;
        match table.get(ENCLAVE_INBOX_KEY)? {
            Some(guard) => Ok(Some(cbor_decode(guard.value())?)), None => Ok(None),
        }
    }
}

fn intersect_posting_lists_min_entropy(mut lists: Vec<Vec<[u8; 32]>>) -> Vec<[u8; 32]> {
    if lists.is_empty() { return Vec::new(); }
    lists.sort_by_key(Vec::len);
    let mut intersection = lists.remove(0);
    for other in &lists {
        intersection.retain(|doc_id| other.binary_search(doc_id).is_ok());
        if intersection.is_empty() { break; }
    }
    intersection
}
