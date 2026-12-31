// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zone 1 16 KiB AEAD `EncryptedPageBackend` implementing `redb::StorageBackend`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use mycelium_crypto::{ derive_key, xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt };
use rand::rngs::SysRng;
use rand_core::TryRng;
use redb::{BackendError, StorageBackend};
use zeroize::Zeroizing;

use crate::error::VaultError;

/// Physical encrypted page size aligned to 16 KiB OS pages.
pub use crate::verified_vault::VAULT_PAGE_BYTES;

/// Plaintext header size at the start of every 16 KiB vault page.
pub use crate::verified_vault::PAGE_HEADER_BYTES;

/// Poly1305 AEAD tag size at the end of every 16 KiB vault page.
pub use crate::verified_vault::PAGE_TAG_BYTES;

/// Logical plaintext payload bytes per 16 KiB physical encrypted page (`16,304 B`).
pub use crate::verified_vault::PAGE_PAYLOAD_BYTES;

/// Magic header prefix for encrypted vault pages.
pub const PAGE_MAGIC: [u8; 8] = *b"MYCVLT01";

const META_PAYLOAD_MAGIC: [u8; 8] = *b"MYCMETA1";

/// Reserved `page_id` assigned to physical page `0` (metadata super-page).
pub const META_PAGE_ID: u64 = u64::MAX;

/// KDF context string for Zone 1 page encryption key `k_pages`.
pub const ZONE1_PAGES_KDF_CONTEXT: &str = "mycelium-v1-vault-zone1-pages";

/// Authenticated page role bound into Poly1305 AAD to defeat cross-table splicing.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageRole {
    Meta = 0x01,
    Internal = 0x02,
    Leaf = 0x03,
    KeyCache = 0x04,
    FtsIndex = 0x05,
}

/// Lightweight, allocation-free error returned by [`PageRole::from_byte`] and
#[derive(Copy, Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PageHeaderError {
    #[error("bad encrypted page magic")]
    BadMagic,
    #[error("invalid page_role 0x{0:02x}")] InvalidRole(u8),
}

impl From<PageHeaderError> for VaultError {
    fn from(err: PageHeaderError) -> Self { Self::InvalidPageHeader(err.to_string()) }
}

impl PageRole {
    /// Parse a byte into a [`PageRole`].
    pub const fn from_byte(b: u8) -> Result<Self, PageHeaderError> {
        if !crate::verified_vault::validate_page_role_byte(b) {
            return Err(PageHeaderError::InvalidRole(b));
        }
        match b {
            crate::verified_vault::PAGE_ROLE_META => Ok(Self::Meta),
            crate::verified_vault::PAGE_ROLE_INTERNAL => Ok(Self::Internal),
            crate::verified_vault::PAGE_ROLE_LEAF => Ok(Self::Leaf),
            crate::verified_vault::PAGE_ROLE_KEY_CACHE => Ok(Self::KeyCache),
            crate::verified_vault::PAGE_ROLE_FTS_INDEX => Ok(Self::FtsIndex),
            _ => Err(PageHeaderError::InvalidRole(b)),
        }
    }
    /// Return the canonical byte value of this role.
    #[must_use]
    pub const fn as_byte(self) -> u8 { self as u8 }
}

/// 64-byte plaintext header prefixed to every 16,384-byte Zone-1 physical page.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPageHeader {
    pub magic: [u8; 8],
    pub vault_epoch: u64,
    pub page_id: u64,
    pub tx_generation: u64,
    pub nonce_salt: u64,
    pub btree_depth: u8,
    pub page_role: u8,
    pub reserved: [u8; 22],
}

impl EncryptedPageHeader {
    /// Construct a new [`EncryptedPageHeader`] with zeroed `reserved` bytes.
    #[must_use]
    pub const fn new(vault_epoch: u64, page_id: u64, tx_generation: u64, nonce_salt: u64, btree_depth: u8,
        page_role: PageRole) -> Self {
        Self {
            magic: PAGE_MAGIC,
            vault_epoch,
            page_id,
            tx_generation,
            nonce_salt,
            btree_depth,
            page_role: page_role.as_byte(),
            reserved: [0u8; 22],
        }
    }
    /// Serialize this header deterministically into 64 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PAGE_HEADER_BYTES] {
        let mut out = [0u8; PAGE_HEADER_BYTES];
        out[0..8].copy_from_slice(&self.magic);
        out[8..16].copy_from_slice(&self.vault_epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.page_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.tx_generation.to_le_bytes());
        out[32..40].copy_from_slice(&self.nonce_salt.to_le_bytes());
        out[40] = self.btree_depth;
        out[41] = self.page_role;
        out[42..64].copy_from_slice(&self.reserved);
        out
    }
    /// Parse and validate a 64-byte little-endian header.
    pub fn from_bytes(bytes: &[u8; PAGE_HEADER_BYTES]) -> Result<Self, PageHeaderError> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != PAGE_MAGIC { return Err(PageHeaderError::BadMagic); }
        let vault_epoch = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let page_id = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let tx_generation = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let nonce_salt = u64::from_le_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        let btree_depth = bytes[40];
        let role = PageRole::from_byte(bytes[41])?;
        let mut reserved = [0u8; 22];
        reserved.copy_from_slice(&bytes[42..64]);
        Ok(Self { magic, vault_epoch, page_id, tx_generation, nonce_salt, btree_depth,
            page_role: role.as_byte(), reserved, }) }
    /// Construct the unique 192-bit (24-byte) XChaCha20-Poly1305 nonce:
    #[must_use]
    pub fn nonce(&self) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[0..8].copy_from_slice(&self.page_id.to_le_bytes());
        nonce[8..16].copy_from_slice(&self.tx_generation.to_le_bytes());
        nonce[16..24].copy_from_slice(&self.nonce_salt.to_le_bytes());
        nonce
    }
    /// Construct the 48-byte Poly1305 Additional Authenticated Data:
    #[must_use]
    pub fn aad(&self) -> [u8; 48] {
        let mut aad = [0u8; 48];
        aad[0..8].copy_from_slice(&self.magic);
        aad[8..16].copy_from_slice(&self.vault_epoch.to_le_bytes());
        aad[16..24].copy_from_slice(&self.page_id.to_le_bytes());
        aad[24] = self.btree_depth;
        aad[25] = self.page_role;
        aad[26..48].copy_from_slice(&self.reserved);
        aad
    }
}

/// Derive Zone 1's 32-byte page encryption key `k_pages` from `k_vault_master`.
#[must_use]
pub fn derive_zone1_pages_key(k_vault_master: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive_key(ZONE1_PAGES_KDF_CONTEXT, k_vault_master))
}

/// Encrypt and authenticate a 16,304-byte plaintext payload into a 16,384-byte physical page.
pub fn seal_page(
    k_pages: &[u8; 32],
    header: &EncryptedPageHeader,
    plaintext_payload: &[u8; PAGE_PAYLOAD_BYTES],
) -> Result<[u8; VAULT_PAGE_BYTES], VaultError> {
    let nonce = header.nonce();
    let aad = header.aad();
    if !crate::verified_vault::verify_page_layout_and_aad_len(
        PAGE_HEADER_BYTES,
        plaintext_payload.len(),
        PAGE_TAG_BYTES,
        aad.len(),
    ) {
        return Err(VaultError::InvalidPageHeader("unexpected vault page layout".into()));
    }
    let ct_and_tag = xchacha20_poly1305_encrypt(k_pages, &nonce, &aad, plaintext_payload)?;
    if ct_and_tag.len() != PAGE_PAYLOAD_BYTES + PAGE_TAG_BYTES {
        return Err(VaultError::InvalidPageHeader("unexpected AEAD ciphertext length".into(),
        ));
    }
    let mut page = [0u8; VAULT_PAGE_BYTES];
    page[0..PAGE_HEADER_BYTES].copy_from_slice(&header.to_bytes());
    page[PAGE_HEADER_BYTES..VAULT_PAGE_BYTES].copy_from_slice(&ct_and_tag);
    Ok(page)
}

/// Parse, verify AAD bindings, and decrypt a 16,384-byte physical page.
pub fn open_page(
    k_pages: &[u8; 32],
    physical_page: &[u8; VAULT_PAGE_BYTES],
    expected_vault_epoch: u64,
    expected_page_id: u64,
    expected_role: Option<PageRole>,
    expected_depth: Option<u8>,
) -> Result<(EncryptedPageHeader, Zeroizing<[u8; PAGE_PAYLOAD_BYTES]>), VaultError> {
    let mut hdr_bytes = [0u8; PAGE_HEADER_BYTES];
    hdr_bytes.copy_from_slice(&physical_page[0..PAGE_HEADER_BYTES]);
    let header = EncryptedPageHeader::from_bytes(&hdr_bytes)?;
    match crate::verified_vault::verify_page_header_aad(
        header.vault_epoch,
        header.page_id,
        header.btree_depth,
        header.page_role,
        expected_vault_epoch,
        expected_page_id,
        expected_depth.is_some(),
        expected_depth.unwrap_or(0),
        expected_role.is_some(),
        expected_role.map_or(0, PageRole::as_byte),
    ) {
        crate::verified_vault::PAGE_AAD_OK => {}
        crate::verified_vault::PAGE_AAD_INVALID_ROLE => {
            return Err(PageHeaderError::InvalidRole(header.page_role).into());
        }
        crate::verified_vault::PAGE_AAD_EPOCH_MISMATCH => {
            return Err(VaultError::PageEpochMismatch {
                expected: expected_vault_epoch,
                actual: header.vault_epoch,
            });
        }
        _ => {
            return Err(VaultError::PageAuthenticationFailed {
                page_id: expected_page_id,
            });
        }
    }
    let nonce = header.nonce();
    let aad = header.aad();
    let pt = xchacha20_poly1305_decrypt_zeroizing(k_pages, &nonce, &aad,
        &physical_page[PAGE_HEADER_BYTES..VAULT_PAGE_BYTES])
    .map_err(|_| VaultError::PageAuthenticationFailed { page_id: expected_page_id })?;
    if pt.len() != PAGE_PAYLOAD_BYTES {
        return Err(VaultError::PageAuthenticationFailed { page_id: expected_page_id });
    }
    let mut payload = Zeroizing::new([0u8; PAGE_PAYLOAD_BYTES]);
    payload.copy_from_slice(&pt);
    Ok((header, payload))
}

fn fresh_nonce_salt() -> Result<u64, VaultError> {
    let mut buf = [0u8; 8];
    SysRng.try_fill_bytes(&mut buf).map_err(|_| VaultError::Crypto(mycelium_crypto::CryptoError::RngFailure))?;
    Ok(u64::from_le_bytes(buf))
}

#[inline]
const fn role_for_data_page(logical_page_id: u64) -> PageRole {
    if logical_page_id == 0 {
        PageRole::Meta
    } else { PageRole::Leaf }
}

fn encode_meta_payload(logical_len: u64, tx_generation_hwm: u64) -> [u8; PAGE_PAYLOAD_BYTES] {
    let mut payload = [0u8; PAGE_PAYLOAD_BYTES];
    payload[0..8].copy_from_slice(&META_PAYLOAD_MAGIC);
    payload[8..16].copy_from_slice(&logical_len.to_le_bytes());
    payload[16..24].copy_from_slice(&tx_generation_hwm.to_le_bytes());
    payload
}

fn decode_meta_payload(payload: &[u8; PAGE_PAYLOAD_BYTES]) -> Result<(u64, u64), VaultError> {
    if payload[0..8] != META_PAYLOAD_MAGIC {
        return Err(VaultError::CorruptedMetadata("invalid encrypted vault metadata magic".into(),
        ));
    }
    let logical_len = u64::from_le_bytes(payload[8..16] .try_into()
            .map_err(|_| VaultError::CorruptedMetadata("logical_len slice".into()))?,
    );
    let tx_generation_hwm = u64::from_le_bytes(payload[16..24] .try_into()
            .map_err(|_| VaultError::CorruptedMetadata("tx_generation_hwm slice".into()))?,
    );
    Ok((logical_len, tx_generation_hwm))
}

fn vault_err_to_backend_err(err: VaultError) -> BackendError {
    match err {
        VaultError::Io(io_err) => BackendError::Io(io_err), other => BackendError::Other(Box::new(other)),
    }
}

#[derive(Debug)]
struct BackendState { file: File, logical_len: u64, meta_dirty: bool }

/// 16 KiB AEAD encrypted page storage backend implementing [`redb::StorageBackend`].
pub struct EncryptedPageBackend {
    k_pages: Zeroizing<[u8; 32]>,
    vault_epoch: u64,
    tx_generation: AtomicU64,
    state: Mutex<BackendState>,
}

impl std::fmt::Debug for EncryptedPageBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedPageBackend").field("vault_epoch", &self.vault_epoch)
            .field("tx_generation", &self.tx_generation.load(Ordering::Relaxed)).finish_non_exhaustive()
    }
}

impl EncryptedPageBackend {
    /// Open an existing encrypted `vault.redb` or create a new one at `path`.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        k_vault_master: &[u8; 32],
        vault_epoch: u64,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; }
        }
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        let k_pages = derive_zone1_pages_key(k_vault_master);
        let file_len = file.metadata()?.len();
        let (logical_len, tx_hwm) = if file_len == 0 {
            let tx_gen = 1u64;
            let salt = fresh_nonce_salt()?;
            let header = EncryptedPageHeader::new(vault_epoch, META_PAGE_ID, tx_gen, salt, 0, PageRole::Meta);
            let meta_payload = encode_meta_payload(0, tx_gen);
            let physical = seal_page(&k_pages, &header, &meta_payload)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&physical)?;
            file.sync_data()?;
            (0u64, tx_gen)
        } else {
            if file_len < VAULT_PAGE_BYTES as u64 || file_len % (VAULT_PAGE_BYTES as u64) != 0 {
                return Err(VaultError::CorruptedMetadata(format!(
                    "vault file size {file_len} is not a positive multiple of {VAULT_PAGE_BYTES}"
                )));
            }
            let mut raw_meta = [0u8; VAULT_PAGE_BYTES];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut raw_meta)?;
            let (hdr, payload) = open_page(&k_pages, &raw_meta, vault_epoch, META_PAGE_ID, Some(PageRole::Meta),
                Some(0),
            )?;
            let (logical_len, tx_hwm) = decode_meta_payload(&payload)?;
            let needed_data_pages = logical_len.div_ceil(PAGE_PAYLOAD_BYTES as u64);
            let expected_min_file_len = (1 + needed_data_pages) * (VAULT_PAGE_BYTES as u64);
            if file_len < expected_min_file_len {
                return Err(VaultError::CorruptedMetadata(format!(
                    "vault file truncated: file_len={file_len} < expected={expected_min_file_len}"
                )));
            }
            (logical_len, tx_hwm.max(hdr.tx_generation))
        };
        Ok(Self {
            k_pages,
            vault_epoch,
            tx_generation: AtomicU64::new(tx_hwm),
            state: Mutex::new(BackendState { file, logical_len, meta_dirty: false }),
        })
    }
    /// Return the configured vault epoch.
    #[must_use]
    pub const fn vault_epoch(&self) -> u64 { self.vault_epoch }
    /// Return the current monotonic `tx_generation` counter.
    #[must_use]
    pub fn current_tx_generation(&self) -> u64 { self.tx_generation.load(Ordering::Acquire) }
    /// Authenticate every physical 16 KiB page in `vault.redb` on disk.
    pub fn verify_all_pages(&self) -> Result<u64, VaultError> {
        let mut state = self.state.lock().map_err(|_| VaultError::CorruptedMetadata("backend mutex poisoned".into()))?;
        let file_len = state.file.metadata()?.len();
        if file_len < VAULT_PAGE_BYTES as u64 || file_len % (VAULT_PAGE_BYTES as u64) != 0 {
            return Err(VaultError::CorruptedMetadata("file size is not a multiple of VAULT_PAGE_BYTES".into(),
            ));
        }
        let total_physical_pages = file_len / (VAULT_PAGE_BYTES as u64);
        let mut buf = [0u8; VAULT_PAGE_BYTES];
        state.file.seek(SeekFrom::Start(0))?;
        state.file.read_exact(&mut buf)?;
        let _ = open_page(&self.k_pages, &buf, self.vault_epoch, META_PAGE_ID, Some(PageRole::Meta),
            Some(0),
        )?;
        for phys_idx in 1..total_physical_pages {
            let logical_page_id = phys_idx - 1;
            state.file.seek(SeekFrom::Start(phys_idx * VAULT_PAGE_BYTES as u64))?;
            state.file.read_exact(&mut buf)?;
            let _ = open_page(&self.k_pages, &buf, self.vault_epoch, logical_page_id,
                Some(role_for_data_page(logical_page_id)), Some(0))?;
        }
        Ok(total_physical_pages)
    }
    fn next_tx_generation(&self) -> u64 {
        let prev = self.tx_generation.fetch_add(1, Ordering::AcqRel);
        crate::verified_vault::next_tx_gen_for_cow(prev).unwrap_or(u64::MAX)
    }
    fn read_data_page_locked(&self, state: &mut BackendState,
        logical_page_id: u64) -> Result<Zeroizing<[u8; PAGE_PAYLOAD_BYTES]>, VaultError> {
        let phys_offset = (logical_page_id + 1).checked_mul(VAULT_PAGE_BYTES as u64)
            .ok_or_else(|| VaultError::InvalidArgument("page offset overflow".into()))?;
        let mut buf = [0u8; VAULT_PAGE_BYTES];
        state.file.seek(SeekFrom::Start(phys_offset))?;
        state.file.read_exact(&mut buf)?;
        let (_, payload) = open_page(&self.k_pages, &buf, self.vault_epoch, logical_page_id,
            Some(role_for_data_page(logical_page_id)), Some(0))?;
        Ok(payload)
    }
    fn write_data_page_locked(
        &self,
        state: &mut BackendState,
        logical_page_id: u64,
        payload: &[u8; PAGE_PAYLOAD_BYTES],
    ) -> Result<(), VaultError> {
        let phys_offset = (logical_page_id + 1).checked_mul(VAULT_PAGE_BYTES as u64)
            .ok_or_else(|| VaultError::InvalidArgument("page offset overflow".into()))?;
        let tx_gen = self.next_tx_generation();
        let salt = fresh_nonce_salt()?;
        let header = EncryptedPageHeader::new(self.vault_epoch, logical_page_id, tx_gen, salt, 0,
            role_for_data_page(logical_page_id));
        let physical = seal_page(&self.k_pages, &header, payload)?;
        state.file.seek(SeekFrom::Start(phys_offset))?;
        state.file.write_all(&physical)?;
        state.meta_dirty = true;
        Ok(())
    }
    fn flush_meta_for_len_locked(
        &self,
        state: &mut BackendState,
        logical_len: u64,
    ) -> Result<(), VaultError> {
        let tx_gen = self.next_tx_generation();
        let salt = fresh_nonce_salt()?;
        let header = EncryptedPageHeader::new(self.vault_epoch, META_PAGE_ID, tx_gen, salt, 0, PageRole::Meta);
        let payload = encode_meta_payload(logical_len, tx_gen);
        let physical = seal_page(&self.k_pages, &header, &payload)?;
        state.file.seek(SeekFrom::Start(0))?;
        state.file.write_all(&physical)?;
        state.meta_dirty = false;
        Ok(())
    }
    fn flush_meta_locked(&self, state: &mut BackendState) -> Result<(), VaultError> {
        self.flush_meta_for_len_locked(state, state.logical_len)
    }
    fn set_len_locked(&self, state: &mut BackendState, new_len: u64) -> Result<(), VaultError> {
        let old_len = state.logical_len;
        let page_sz = PAGE_PAYLOAD_BYTES as u64;
        let old_pages = old_len.div_ceil(page_sz);
        let new_pages = new_len.div_ceil(page_sz);
        if new_len > old_len {
            let rem = (old_len % page_sz) as usize;
            if rem != 0 && old_pages > 0 {
                let last_page_id = old_pages - 1;
                let mut payload = self.read_data_page_locked(state, last_page_id)?;
                let page_end = if new_pages == old_pages {
                    let new_rem = (new_len % page_sz) as usize;
                    if new_rem == 0 { PAGE_PAYLOAD_BYTES } else { new_rem }
                } else { PAGE_PAYLOAD_BYTES };
                payload[rem..page_end].fill(0);
                self.write_data_page_locked(state, last_page_id, &payload)?;
            }
            let zero_payload = [0u8; PAGE_PAYLOAD_BYTES];
            for page_id in old_pages..new_pages {
                self.write_data_page_locked(state, page_id, &zero_payload)?;
            }
        } else if new_len < old_len {
            let rem = (new_len % page_sz) as usize;
            if rem != 0 && new_pages > 0 {
                let last_page_id = new_pages - 1;
                let mut payload = self.read_data_page_locked(state, last_page_id)?;
                payload[rem..PAGE_PAYLOAD_BYTES].fill(0);
                self.write_data_page_locked(state, last_page_id, &payload)?;
            }
            let target_file_len = (1 + new_pages) * (VAULT_PAGE_BYTES as u64);
            state.file.set_len(target_file_len)?;
        }
        self.flush_meta_for_len_locked(state, new_len)?;
        state.logical_len = new_len;
        Ok(())
    }
}

impl StorageBackend for EncryptedPageBackend {
    fn len(&self) -> Result<u64, BackendError> {
        let state = self.state.lock().map_err(|_| BackendError::Other("backend mutex poisoned".into()))?;
        Ok(state.logical_len)
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let mut state = self.state.lock().map_err(|_| BackendError::Other("backend mutex poisoned".into()))?;
        let end = offset.checked_add(out.len() as u64)
            .ok_or_else(|| BackendError::Io(io::Error::new(io::ErrorKind::InvalidInput, "offset overflow")))?;
        if end > state.logical_len {
            return Err(BackendError::Io(io::Error::new(io::ErrorKind::UnexpectedEof,
                "read past logical EOF")));
        }
        if out.is_empty() { return Ok(()); }
        let page_sz = PAGE_PAYLOAD_BYTES as u64;
        let mut cur_offset = offset;
        let mut out_pos = 0usize;
        while out_pos < out.len() {
            let logical_page_id = cur_offset / page_sz;
            let in_page = (cur_offset % page_sz) as usize;
            let take = (out.len() - out_pos).min(PAGE_PAYLOAD_BYTES - in_page);
            let payload = self.read_data_page_locked(&mut state, logical_page_id).map_err(vault_err_to_backend_err)?;
            out[out_pos..out_pos + take].copy_from_slice(&payload[in_page..in_page + take]);
            cur_offset += take as u64;
            out_pos += take;
        }
        Ok(())
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let mut state = self.state.lock().map_err(|_| BackendError::Other("backend mutex poisoned".into()))?;
        self.set_len_locked(&mut state, len).map_err(vault_err_to_backend_err)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        let mut state = self.state.lock().map_err(|_| BackendError::Other("backend mutex poisoned".into()))?;
        if state.meta_dirty { self.flush_meta_locked(&mut state).map_err(vault_err_to_backend_err)?; }
        state.file.sync_data()?;
        Ok(())
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let mut state = self.state.lock().map_err(|_| BackendError::Other("backend mutex poisoned".into()))?;
        let end = offset.checked_add(data.len() as u64)
            .ok_or_else(|| BackendError::Io(io::Error::new(io::ErrorKind::InvalidInput, "offset overflow")))?;
        if end > state.logical_len {
            self.set_len_locked(&mut state, end).map_err(vault_err_to_backend_err)?;
        }
        if data.is_empty() { return Ok(()); }
        let page_sz = PAGE_PAYLOAD_BYTES as u64;
        let mut cur_offset = offset;
        let mut in_pos = 0usize;
        while in_pos < data.len() {
            let logical_page_id = cur_offset / page_sz;
            let in_page = (cur_offset % page_sz) as usize;
            let put = (data.len() - in_pos).min(PAGE_PAYLOAD_BYTES - in_page);
            if in_page == 0 && put == PAGE_PAYLOAD_BYTES {
                let mut payload = Zeroizing::new([0u8; PAGE_PAYLOAD_BYTES]);
                payload.copy_from_slice(&data[in_pos..in_pos + PAGE_PAYLOAD_BYTES]);
                self.write_data_page_locked(&mut state, logical_page_id, &payload).map_err(vault_err_to_backend_err)?;
            } else {
                let mut payload = self.read_data_page_locked(&mut state, logical_page_id)
                    .map_err(vault_err_to_backend_err)?;
                payload[in_page..in_page + put].copy_from_slice(&data[in_pos..in_pos + put]);
                self.write_data_page_locked(&mut state, logical_page_id, &payload).map_err(vault_err_to_backend_err)?;
            }
            cur_offset += put as u64;
            in_pos += put;
        }
        Ok(())
    }
    fn close(&self) -> Result<(), BackendError> {
        let mut state = self.state.lock().map_err(|_| BackendError::Other("backend mutex poisoned".into()))?;
        if state.meta_dirty { self.flush_meta_locked(&mut state).map_err(vault_err_to_backend_err)?; }
        state.file.sync_data()?;
        Ok(())
    }
}

/// Inspect a raw `vault.redb` file on disk and authenticate every 16 KiB `MYCVLT01` page.
pub fn verify_raw_vault_file(
    path: impl AsRef<Path>,
    k_vault_master: &[u8; 32],
    expected_vault_epoch: u64,
) -> Result<u64, VaultError> {
    let backend = EncryptedPageBackend::open_or_create(path, k_vault_master, expected_vault_epoch)?;
    backend.verify_all_pages()
}
