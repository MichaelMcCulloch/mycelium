// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unified Application-Blind `MYCBAO11` `16 KiB` Verified Blob Transfer Engine
//! ([`BaoTransferEngine`]) and Ephemeral Zero-Relationship Proximity Transfer
//! Session Manager ([`AirShareSessionManager`]).
//!
//! All large binary transfers — media attachments, file transfers, AirShare drops,
//! and verified APK updates — share the same incremental `16 KiB` `MYCBAO11`
//! (`BlockSize::from_chunk_log(4)`) Bao Merkle slicing, verification, and exact
//! chunk-level resumption primitives with zero application-schema knowledge.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::encode_ranges_validated;
use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mycelium_crypto::symmetric::{xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt};
use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87, derive_key};
use mycelium_vault::{
    CAS_BAO_CHUNK_LOG, CAS_PLAINTEXT_CHUNK_BYTES, encrypt_cas_chunks, verify_and_decrypt_cas_slice,
};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::port::CasStorePort;
use super::types::{BlobPlaintext, MimeType};
use crate::error::UiError;
pub use crate::mycblob::{
    MYCBAO11_CHUNK_GROUP_BYTES, MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC,
    compute_mycb_root_and_outboard, extract_mycb_chunk_slice, verify_mycb_chunk_slice,
};
use crate::mycblob::{split_mycb_chunk_slice_with_outboard, verify_split_mycb_chunk_slice};
use crate::verified_fabric_fsm::{
    MAX_AIRSHARE_OUTBOUND_OFFERS, MAX_AIRSHARE_PENDING_OFFERS, MAX_AIRSHARE_RECEIVE_WINDOWS,
    MAX_BAO_INBOUND_SESSIONS, MAX_BAO_OUTBOUND_SESSIONS, MAX_PURGED_BAO_ROOTS,
};
use crate::verified_kernels::{GIBBS_Q16_ONE, OsmoticSlotObject, gibbs_binding_energy_exec};

/// Maximum single blob byte length accepted by [`BaoTransferEngine`] (`512 MiB`).
pub const MAX_BAO_TRANSFER_BLOB_BYTES: u64 = 512 * 1024 * 1024;
/// Default ephemeral AirShare receive window lifetime (`300 s` = 5 minutes).
pub const DEFAULT_AIRSHARE_WINDOW_TTL_SECS: u64 = 300;
/// Canonical QR / deep-link URI prefix for ephemeral AirShare receive advertisements.
pub const AIRSHARE_QR_URI_PREFIX: &str = "myc://airshare/v1/";
/// Maximum encoded ASCII byte length of a compact scannable AirShare QR URI (`<= 380 B`, fits QR Version 9..14 at `EcLevel::M`).
pub const MAX_COMPACT_AIRSHARE_QR_URI_BYTES: usize = 380;
/// Maximum encoded ASCII byte length accepted by the AirShare QR URI parser.
pub const MAX_AIRSHARE_QR_URI_BYTES: usize = 8_192;

const AIRSHARE_SAS_KDF_CTX: &str = "mycelium-airshare-sas-v1";
const AIRSHARE_OFFER_AEAD_CTX: &str = "mycelium-airshare-offer-aead-v1";
const AIRSHARE_ACCEPT_AEAD_CTX: &str = "mycelium-airshare-accept-aead-v1";
const AIRSHARE_OFFER_AAD_PREFIX: &[u8] = b"mycelium-airshare-offer-aad:";
const AIRSHARE_ACCEPT_AAD_PREFIX: &[u8] = b"mycelium-airshare-accept-aad:";
/// Baseline osmotic eager-push capacitance (`4 MiB`) for a single peer at full conductance and zero pressure.
const OSMOTIC_BASE_EAGER_CAPACITANCE_BYTES: u128 = 4 * 1024 * 1024;
const CAS_AEAD_TAG_BYTES: u64 = 16;

const BOTANICAL_WORDS: [&str; 64] = [
    "Alder", "Almond", "Amber", "Anise", "Ash", "Aspen", "Aster", "Banyan",
    "Basil", "Birch", "Bramble", "Briar", "Cedar", "Chervil", "Clover", "Cypress",
    "Dahlia", "Elder", "Elm", "Fennel", "Fern", "Fir", "Flax", "Ginkgo",
    "Hazel", "Heath", "Hemlock", "Holly", "Iris", "Ivy", "Juniper", "Kelp",
    "Larch", "Laurel", "Lichen", "Lilac", "Linden", "Lotus", "Lupine", "Maple",
    "Meadow", "Mint", "Moss", "Myrtle", "Nettle", "Oak", "Olive", "Orchid",
    "Pine", "Poplar", "Quince", "Reed", "Rowan", "Sage", "Sedge", "Sorrel",
    "Spruce", "Sumac", "Tansy", "Thistle", "Thyme", "Willow", "Yarrow", "Yew",
];

const CREATURE_WORDS: [&str; 64] = [
    "Badger", "Beaver", "Beetle", "Bittern", "Bobcat", "Bunting", "Caribou", "Cicada",
    "Condor", "Crane", "Cricket", "Curlew", "Darter", "Dipper", "Dormouse", "Egret",
    "Ermine", "Falcon", "Ferret", "Finch", "Firefly", "Fisher", "Fox", "Gannet",
    "Gecko", "Grebe", "Grouse", "Hare", "Harrier", "Heron", "Hoopoe", "Ibis",
    "Jay", "Kestrel", "Kinglet", "Lantern", "Lapwing", "Lark", "Linnet", "Lynx",
    "Marmot", "Marten", "Mayfly", "Merlin", "Moth", "Newt", "Osprey", "Otter",
    "Ouzel", "Owl", "Pika", "Pipit", "Plover", "Puffin", "Quail", "Raven",
    "Robin", "Salmon", "Shrike", "Siskin", "Starling", "Stoat", "Swift", "Wren",
];

fn fill_random<const N: usize>() -> Result<[u8; N], UiError> {
    let mut out = [0u8; N];
    SysRng
        .try_fill_bytes(&mut out)
        .map_err(|e| UiError::LiveMesh(format!("OS CSPRNG unavailable: {e}")))?;
    Ok(out)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

fn expected_ciphertext_bytes(plaintext_len: u64, k_media: &[u8; 32]) -> Result<u64, UiError> {
    if k_media == &[0u8; 32] {
        if plaintext_len == 0 || plaintext_len > MAX_BAO_TRANSFER_BLOB_BYTES {
            return Err(UiError::BaoVerificationFailed(format!(
                "raw Bao transfer byte_len {plaintext_len} out of bounds (1..={MAX_BAO_TRANSFER_BLOB_BYTES})"
            )));
        }
        return Ok(plaintext_len);
    }
    if plaintext_len > MAX_BAO_TRANSFER_BLOB_BYTES {
        return Err(UiError::BaoVerificationFailed(format!(
            "encrypted Bao transfer byte_len {plaintext_len} exceeds ceiling {MAX_BAO_TRANSFER_BLOB_BYTES}"
        )));
    }
    if plaintext_len == 0 {
        return Ok(CAS_AEAD_TAG_BYTES);
    }
    let chunk_groups = plaintext_len.div_ceil(CAS_PLAINTEXT_CHUNK_BYTES as u64);
    plaintext_len
        .checked_add(chunk_groups.saturating_mul(CAS_AEAD_TAG_BYTES))
        .ok_or_else(|| UiError::BaoVerificationFailed("ciphertext byte length overflow".into()))
}

// ---------------------------------------------------------------------------
// Strongly-Typed Transfer & AirShare Domain Types
// ---------------------------------------------------------------------------

/// Unique 128-bit identifier for a multi-item or single-item Bao transfer session.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransferId(#[serde(with = "serde_bytes_16")] pub [u8; 16]);

impl TransferId {
    /// Generate a fresh random [`TransferId`] from the OS CSPRNG.
    pub fn generate() -> Result<Self, UiError> {
        Ok(Self(fill_random::<16>()?))
    }

    /// Format this transfer identifier as lowercase 32-character hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Ephemeral AirShare receive window duration in seconds (default `300` = 5 min).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AirShareWindowTtlSecs(pub u64);

impl Default for AirShareWindowTtlSecs {
    fn default() -> Self {
        Self(DEFAULT_AIRSHARE_WINDOW_TTL_SECS)
    }
}

/// Deterministically derive the 32-byte cryptographic pin (`BLAKE3-derive_key`) for an ephemeral
/// AirShare `Suite 0x03` `ML-KEM-1024` public key (`1,568 B`).
#[must_use]
pub fn derive_airshare_ek_pin(ephemeral_kem_ek: &[u8]) -> [u8; 32] {
    blake3::derive_key(AIRSHARE_SAS_KDF_CTX, ephemeral_kem_ek)
}

/// Verify in constant time that a wire-fetched `Suite 0x03` `ML-KEM-1024` public key matches `ek_pin`.
#[must_use]
pub fn verify_fetched_kem_ek(ek_pin: &[u8; 32], candidate_ek: &[u8]) -> bool {
    !candidate_ek.is_empty()
        && !ct_eq_32(ek_pin, &[0u8; 32])
        && ct_eq_32(&derive_airshare_ek_pin(candidate_ek), ek_pin)
}

/// Human-verifiable Short Authentication String (SAS) deterministically derived from
/// an ephemeral `Suite 0x03` KEM public key (e.g. `"Cedar Lantern · 4821"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AirShareSasCode(pub String);

impl AirShareSasCode {
    /// Deterministically derive a botanical/creature word pair + 4-digit SAS from `ek_pin`.
    #[must_use]
    pub fn from_ek_pin(ek_pin: &[u8; 32]) -> Self {
        let w1 = BOTANICAL_WORDS[(ek_pin[0] as usize) & 63];
        let w2 = CREATURE_WORDS[(ek_pin[1] as usize) & 63];
        let digits = u16::from_le_bytes([ek_pin[2], ek_pin[3]]) % 10_000;
        Self(format!("{w1} {w2} · {digits:04}"))
    }

    /// Deterministically derive a botanical/creature word pair + 4-digit SAS from `ephemeral_kem_ek`.
    #[must_use]
    pub fn from_ephemeral_kem_ek(ephemeral_kem_ek: &[u8]) -> Self {
        Self::from_ek_pin(&derive_airshare_ek_pin(ephemeral_kem_ek))
    }

    /// Borrow the formatted SAS string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Physical proximity or blind-relay bearer hint negotiated for an ephemeral AirShare transfer.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AirShareBearerHint {
    /// Direct local-network UDP socket on the same LAN / Wi-Fi AP.
    LanUdp { addr: String },
    /// Android Wi-Fi Aware (NAN) data-path service identifier.
    WifiAwareNan { service_id: [u8; 6] },
    /// Apple Multipeer Connectivity / AWDL ephemeral peer token.
    MultipeerAwdl { peer_token: String },
    /// Ephemeral Local-Only Wi-Fi Hotspot credentials (sealed inside `Suite 0x03` AEAD on accept).
    EphemeralHotspot {
        ssid: String,
        passphrase: String,
        gateway_addr: String,
    },
    /// BLE L2CAP Connection-Oriented Channel fallback.
    BleL2cap { psm: u16, ble_id: u64 },
    /// Blind Home Relay rendezvous bridge spec (`host:port` or `host:port#RelayKey`) for isolated NATs.
    RelayBridge { spec: String },
}

impl AirShareBearerHint {
    /// Priority tier in the canonical AirShare bearer upgrade ladder (lower is faster/preferred):
    /// `LanUdp (0) -> WifiAwareNan/MultipeerAwdl (1) -> EphemeralHotspot (2) -> BleL2cap (3) -> RelayBridge (4)`.
    #[must_use]
    pub const fn ladder_priority(&self) -> u8 {
        match self {
            Self::LanUdp { .. } => 0,
            Self::WifiAwareNan { .. } | Self::MultipeerAwdl { .. } => 1,
            Self::EphemeralHotspot { .. } => 2,
            Self::BleL2cap { .. } => 3,
            Self::RelayBridge { .. } => 4,
        }
    }
}

/// Metadata describing one content-addressed encrypted blob offered inside a [`BaoOfferDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaoOfferItem {
    /// 32-byte content-addressed identifier (`compute_cas_cid(mime, plaintext)` or caller CID).
    pub cid: [u8; 32],
    /// 32-byte `MYCBAO11` (`16 KiB` chunk-group) BLAKE3 Bao Merkle root of the wire payload.
    pub bao_root: [u8; 32],
    /// Per-item 32-byte `XChaCha20-Poly1305` media key (`[0u8; 32]` denotes raw unencrypted blob).
    pub k_media: [u8; 32],
    /// Explicit MIME type (e.g. `"image/webp"`, `"application/vnd.android.package-archive"`).
    pub mime: String,
    /// Logical plaintext byte length.
    pub byte_len: u64,
    /// Optional human-friendly filename or title hint.
    pub title_hint: String,
}

/// Multi-item offer descriptor initiating an inbound [`BaoTransferEngine`] transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaoOfferDescriptor {
    pub transfer_id: TransferId,
    pub items: Vec<BaoOfferItem>,
}

/// Self-verifying `16 KiB` `MYCBAO11` Bao chunk slice with detached Merkle parent proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaoChunkSlice {
    pub transfer_id: TransferId,
    pub cid: [u8; 32],
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub total_bytes: u64,
    pub bao_root: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub outboard_proof: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ciphertext_chunk: Vec<u8>,
}

/// Exact resumption demand enumerating only the missing `16 KiB` chunk indices for `(transfer_id, cid)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaoChunkRangeRequest {
    pub transfer_id: TransferId,
    pub cid: [u8; 32],
    pub missing_chunks: Vec<u32>,
}

/// Incremental progress snapshot emitted after each verified chunk ingestion.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaoTransferProgress {
    pub transfer_id: TransferId,
    pub received_chunks: u32,
    pub total_chunks: u32,
    pub received_bytes: u64,
    pub total_bytes: u64,
    pub completed: bool,
}

// ---------------------------------------------------------------------------
// Unified Application-Blind BaoTransferEngine
// ---------------------------------------------------------------------------

const MAX_TRACKED_OUTBOUND_BAO_SESSIONS: usize = MAX_BAO_OUTBOUND_SESSIONS;

#[derive(Clone, Debug)]
enum InboundPhase {
    Receiving {
        verified_chunks: BTreeMap<u32, Vec<u8>>,
        received_bytes: u64,
    },
    Finalizing,
}

impl InboundPhase {
    fn zeroize_in_place(&mut self) {
        if let Self::Receiving {
            verified_chunks,
            received_bytes,
        } = self
        {
            for chunk in verified_chunks.values_mut() {
                chunk.zeroize();
                chunk.clear();
                chunk.shrink_to_fit();
            }
            verified_chunks.clear();
            *received_bytes = 0;
        }
    }
}

#[derive(Clone, Debug)]
struct InboundItemState {
    item: BaoOfferItem,
    expected_ct_bytes: u64,
    total_chunks: u32,
    phase: InboundPhase,
    seq: u64,
}

impl InboundItemState {
    fn zeroize_in_place(&mut self) {
        self.item.cid.zeroize();
        self.item.bao_root.zeroize();
        self.item.k_media.zeroize();
        self.item.mime.zeroize();
        self.item.title_hint.zeroize();
        self.phase.zeroize_in_place();
    }
}

#[derive(Clone, Debug)]
struct OutboundItemState {
    item: BaoOfferItem,
    slices: Vec<BaoChunkSlice>,
    seq: u64,
}

impl OutboundItemState {
    fn zeroize_in_place(&mut self) {
        self.item.cid.zeroize();
        self.item.bao_root.zeroize();
        self.item.k_media.zeroize();
        self.item.mime.zeroize();
        self.item.title_hint.zeroize();
        for slice in &mut self.slices {
            slice.cid.zeroize();
            slice.bao_root.zeroize();
            slice.outboard_proof.zeroize();
            slice.outboard_proof.clear();
            slice.outboard_proof.shrink_to_fit();
            slice.ciphertext_chunk.zeroize();
            slice.ciphertext_chunk.clear();
            slice.ciphertext_chunk.shrink_to_fit();
        }
        self.slices.clear();
    }
}

#[derive(Default)]
struct BaoTransferTables {
    next_seq: u64,
    inbound: HashMap<(TransferId, [u8; 32]), InboundItemState>,
    outbound: HashMap<(TransferId, [u8; 32]), OutboundItemState>,
    purged_bao_roots: BTreeSet<[u8; 32]>,
}

impl BaoTransferTables {
    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }
}

/// Unified application-blind `MYCBAO11` (`16 KiB`) Bao chunk slicing, incremental
/// Merkle verification, exact resumption, and optional [`CasStorePort`] persistence engine.
pub struct BaoTransferEngine {
    tables: StdMutex<BaoTransferTables>,
    cas_store: Option<Arc<dyn CasStorePort>>,
}

impl std::fmt::Debug for BaoTransferEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (active_items, active_outbound) = self
            .tables
            .lock()
            .map_or((0, 0), |g| (g.inbound.len(), g.outbound.len()));
        f.debug_struct("BaoTransferEngine")
            .field("active_items", &active_items)
            .field("active_outbound", &active_outbound)
            .field("has_cas_store", &self.cas_store.is_some())
            .finish()
    }
}

impl Default for BaoTransferEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BaoTransferEngine {
    /// Construct a new in-memory [`BaoTransferEngine`] with no attached CAS backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tables: StdMutex::new(BaoTransferTables::default()),
            cas_store: None,
        }
    }

    /// Construct a [`BaoTransferEngine`] that persists finalized items into `cas_store`.
    #[must_use]
    pub fn with_cas_store(cas_store: Arc<dyn CasStorePort>) -> Self {
        Self {
            tables: StdMutex::new(BaoTransferTables::default()),
            cas_store: Some(cas_store),
        }
    }

    fn lock_tables(&self) -> Result<std::sync::MutexGuard<'_, BaoTransferTables>, UiError> {
        self.tables
            .lock()
            .map_err(|_| UiError::BaoVerificationFailed("transfer engine lock poisoned".into()))
    }

    /// Slice `plaintext_or_ciphertext` into self-verifying `16 KiB` `MYCBAO11` [`BaoChunkSlice`]s.
    ///
    /// When `k_media != [0u8; 32]`, `plaintext_or_ciphertext` is encrypted into `16 KiB`
    /// `XChaCha20-Poly1305` chunk groups aligned 1:1 with `bao-tree` (`chunk_log = 4`) before
    /// computing `bao_root` and chunk proofs. When `k_media == [0u8; 32]`, raw bytes are sliced
    /// directly without encryption (e.g. signed public binaries).
    pub fn slice_blob_to_chunks(
        &self,
        transfer_id: TransferId,
        cid: [u8; 32],
        plaintext_or_ciphertext: &[u8],
        k_media: [u8; 32],
    ) -> Result<(BaoOfferItem, Vec<BaoChunkSlice>), UiError> {
        self.slice_blob_to_chunks_with_meta(
            transfer_id,
            cid,
            plaintext_or_ciphertext,
            k_media,
            "application/octet-stream",
            "",
        )
    }

    /// Metadata-enriched variant of [`Self::slice_blob_to_chunks`] preserving MIME type and title hint.
    pub fn slice_blob_to_chunks_with_meta(
        &self,
        transfer_id: TransferId,
        cid: [u8; 32],
        plaintext_or_ciphertext: &[u8],
        k_media: [u8; 32],
        mime: impl Into<String>,
        title_hint: impl Into<String>,
    ) -> Result<(BaoOfferItem, Vec<BaoChunkSlice>), UiError> {
        let byte_len = plaintext_or_ciphertext.len() as u64;
        let expected_ct = expected_ciphertext_bytes(byte_len, &k_media)?;
        let mut wire_payload: Vec<u8> = if k_media == [0u8; 32] {
            plaintext_or_ciphertext.to_vec()
        } else {
            encrypt_cas_chunks(&k_media, plaintext_or_ciphertext)?
        };
        if wire_payload.len() as u64 != expected_ct {
            wire_payload.zeroize();
            return Err(UiError::BaoVerificationFailed(format!(
                "encoded ciphertext len {} != expected {expected_ct}",
                wire_payload.len()
            )));
        }
        let block_size = BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG);
        let outboard = PostOrderMemOutboard::create(&wire_payload, block_size);
        let bao_root = *outboard.root.as_bytes();
        if self.lock_tables()?.purged_bao_roots.contains(&bao_root) {
            wire_payload.zeroize();
            return Err(UiError::BaoVerificationFailed(
                "indicted Bao root is permanently purged from transfer engine".into(),
            ));
        }
        let total_bytes = wire_payload.len() as u64;
        let total_chunks_u64 = total_bytes.div_ceil(MYCBAO11_CHUNK_GROUP_BYTES as u64);
        let total_chunks = u32::try_from(total_chunks_u64)
            .map_err(|_| UiError::BaoVerificationFailed("chunk count exceeds u32".into()))?;

        let mut slices = (0..total_chunks)
            .map(|chunk_index| {
                let (outboard_proof, ciphertext_chunk) = split_mycb_chunk_slice_with_outboard(
                    &wire_payload,
                    &outboard,
                    u64::from(chunk_index),
                    MAX_BAO_TRANSFER_BLOB_BYTES,
                )?;
                Ok(BaoChunkSlice {
                    transfer_id,
                    cid,
                    chunk_index,
                    total_chunks,
                    total_bytes,
                    bao_root,
                    outboard_proof,
                    ciphertext_chunk,
                })
            })
            .collect::<Result<Vec<BaoChunkSlice>, UiError>>()?;
        wire_payload.zeroize();

        let mut offer_item = BaoOfferItem {
            cid,
            bao_root,
            k_media,
            mime: mime.into(),
            byte_len,
            title_hint: title_hint.into(),
        };
        {
            let mut tables = self.lock_tables()?;
            if tables.purged_bao_roots.contains(&bao_root) {
                let mut tmp = OutboundItemState {
                    item: offer_item,
                    slices,
                    seq: 0,
                };
                tmp.zeroize_in_place();
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root is permanently purged from transfer engine".into(),
                ));
            }
            if !tables.outbound.contains_key(&(transfer_id, cid))
                && tables.outbound.len() >= MAX_TRACKED_OUTBOUND_BAO_SESSIONS
                && let Some(evict_key) = tables
                    .outbound
                    .iter()
                    .min_by_key(|&(&k, st)| (st.seq, k))
                    .map(|(&k, _)| k)
                && let Some(mut evicted) = tables.outbound.remove(&evict_key)
            {
                evicted.zeroize_in_place();
            }
            let seq = tables.alloc_seq();
            tables.outbound.insert(
                (transfer_id, cid),
                OutboundItemState {
                    item: offer_item.clone(),
                    slices: slices.clone(),
                    seq,
                },
            );
            debug_assert!(tables.outbound.len() <= MAX_TRACKED_OUTBOUND_BAO_SESSIONS);
        }
        let _ = (&mut offer_item, &mut slices);
        Ok((offer_item, slices))
    }

    /// Return all cached outbound `16 KiB` [`BaoChunkSlice`]s for `transfer_id` in deterministic `(cid, chunk_index)` order.
    #[must_use]
    pub fn outbound_slices_for_transfer(&self, transfer_id: TransferId) -> Vec<BaoChunkSlice> {
        let Ok(tables) = self.tables.lock() else {
            return Vec::new();
        };
        let mut cids: Vec<[u8; 32]> = tables
            .outbound
            .keys()
            .filter_map(|&(tid, cid)| (tid == transfer_id).then_some(cid))
            .collect();
        cids.sort_unstable();
        let mut out = Vec::new();
        for cid in cids {
            if let Some(st) = tables.outbound.get(&(transfer_id, cid)) {
                out.extend(st.slices.iter().cloned());
            }
        }
        out
    }

    /// Look up a single cached outbound `16 KiB` [`BaoChunkSlice`] for selective ARQ retransmission.
    #[must_use]
    pub fn outbound_slice(
        &self,
        transfer_id: TransferId,
        cid: [u8; 32],
        chunk_index: u32,
    ) -> Option<BaoChunkSlice> {
        let tables = self.tables.lock().ok()?;
        let st = tables.outbound.get(&(transfer_id, cid))?;
        st.slices
            .get(chunk_index as usize)
            .filter(|s| s.chunk_index == chunk_index)
            .cloned()
    }

    /// Zeroize and remove all buffered inbound/outbound chunks for `transfer_id` upon completion or decline
    /// without permanently indicting any `bao_root`.
    pub fn clear_transfer_buffers(&self, transfer_id: TransferId) -> usize {
        let Ok(mut tables) = self.tables.lock() else {
            return 0;
        };
        let mut cleared = 0usize;
        let in_keys: Vec<(TransferId, [u8; 32])> = tables
            .inbound
            .keys()
            .copied()
            .filter(|(tid, _)| *tid == transfer_id)
            .collect();
        for k in in_keys {
            if let Some(mut st) = tables.inbound.remove(&k) {
                st.zeroize_in_place();
                cleared = cleared.saturating_add(1);
            }
        }
        let out_keys: Vec<(TransferId, [u8; 32])> = tables
            .outbound
            .keys()
            .copied()
            .filter(|(tid, _)| *tid == transfer_id)
            .collect();
        for k in out_keys {
            if let Some(mut st) = tables.outbound.remove(&k) {
                st.zeroize_in_place();
                cleared = cleared.saturating_add(1);
            }
        }
        cleared
    }

    /// Register an inbound [`BaoOfferDescriptor`] so verified chunks can be streamed and resumed.
    pub fn begin_inbound_transfer(&self, offer: BaoOfferDescriptor) -> Result<(), UiError> {
        if offer.items.is_empty() {
            return Err(UiError::InvalidIpcRequest(
                "BaoOfferDescriptor must contain at least one item".into(),
            ));
        }
        if offer.items.len() > MAX_BAO_INBOUND_SESSIONS {
            return Err(UiError::InvalidIpcRequest(format!(
                "BaoOfferDescriptor item count {} exceeds inbound session ceiling {MAX_BAO_INBOUND_SESSIONS}",
                offer.items.len()
            )));
        }
        let mut tables = self.lock_tables()?;
        let mut prepared = Vec::with_capacity(offer.items.len());
        for item in offer.items {
            if tables.purged_bao_roots.contains(&item.bao_root) {
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root rejected by transfer engine".into(),
                ));
            }
            let expected_ct_bytes = expected_ciphertext_bytes(item.byte_len, &item.k_media)?;
            let total_chunks_u64 = expected_ct_bytes.div_ceil(MYCBAO11_CHUNK_GROUP_BYTES as u64);
            let total_chunks = u32::try_from(total_chunks_u64)
                .map_err(|_| UiError::BaoVerificationFailed("offer chunk count exceeds u32".into()))?;
            prepared.push((
                (offer.transfer_id, item.cid),
                InboundItemState {
                    item,
                    expected_ct_bytes,
                    total_chunks,
                    phase: InboundPhase::Receiving {
                        verified_chunks: BTreeMap::new(),
                        received_bytes: 0,
                    },
                    seq: 0,
                },
            ));
        }
        for (key, mut state) in prepared {
            if tables.inbound.contains_key(&key) {
                continue;
            }
            if tables.inbound.len() >= MAX_BAO_INBOUND_SESSIONS {
                let Some(evict_key) = tables
                    .inbound
                    .iter()
                    .filter(|(_, st)| !matches!(st.phase, InboundPhase::Finalizing))
                    .min_by_key(|&(&k, st)| (st.seq, k))
                    .map(|(&k, _)| k)
                else {
                    state.zeroize_in_place();
                    return Err(UiError::BaoVerificationFailed(
                        "inbound Bao transfer table full with finalizing sessions".into(),
                    ));
                };
                if let Some(mut evicted) = tables.inbound.remove(&evict_key) {
                    evicted.zeroize_in_place();
                }
            }
            state.seq = tables.alloc_seq();
            tables.inbound.insert(key, state);
            debug_assert!(tables.inbound.len() <= MAX_BAO_INBOUND_SESSIONS);
        }
        Ok(())
    }

    /// Incrementally verify a `16 KiB` [`BaoChunkSlice`] against the registered `bao_root`
    /// BEFORE accepting or persisting any bytes.
    ///
    /// Corrupted, truncated, mismatched, or out-of-bounds chunks are rejected immediately
    /// without mutating or poisoning any previously verified partial state.
    pub fn ingest_verified_chunk(
        &self,
        slice: &BaoChunkSlice,
    ) -> Result<BaoTransferProgress, UiError> {
        let (expected_root, expected_ct_bytes, expected_total_chunks) = {
            let tables = self.lock_tables()?;
            if tables.purged_bao_roots.contains(&slice.bao_root) {
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root rejected during chunk ingestion".into(),
                ));
            }
            let state = tables
                .inbound
                .get(&(slice.transfer_id, slice.cid))
                .ok_or_else(|| UiError::BlobNotFound(hex::encode(slice.cid)))?;
            if tables.purged_bao_roots.contains(&state.item.bao_root) {
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root rejected during chunk ingestion".into(),
                ));
            }
            if matches!(state.phase, InboundPhase::Finalizing) {
                return Err(UiError::BaoVerificationFailed(
                    "transfer item is already finalizing".into(),
                ));
            }
            (state.item.bao_root, state.expected_ct_bytes, state.total_chunks)
        };

        if !ct_eq_32(&slice.bao_root, &expected_root) {
            return Err(UiError::BaoVerificationFailed(
                "chunk bao_root does not match registered offer".into(),
            ));
        }
        if slice.total_bytes != expected_ct_bytes || slice.total_chunks != expected_total_chunks {
            return Err(UiError::BaoVerificationFailed(format!(
                "chunk framing mismatch: got ({} bytes, {} chunks), expected ({expected_ct_bytes} bytes, {expected_total_chunks} chunks)",
                slice.total_bytes, slice.total_chunks
            )));
        }
        if slice.chunk_index >= expected_total_chunks {
            return Err(UiError::BaoVerificationFailed(format!(
                "chunk_index {} out of range (total_chunks={expected_total_chunks})",
                slice.chunk_index
            )));
        }

        // Verify cryptographic Bao Merkle path BEFORE mutating state.
        let mut verified_chunk = verify_split_mycb_chunk_slice(
            expected_ct_bytes,
            &expected_root,
            u64::from(slice.chunk_index),
            &slice.outboard_proof,
            &slice.ciphertext_chunk,
            MAX_BAO_TRANSFER_BLOB_BYTES,
        )?;

        let mut tables = self.lock_tables()?;
        if tables.purged_bao_roots.contains(&slice.bao_root)
            || tables.purged_bao_roots.contains(&expected_root)
        {
            verified_chunk.zeroize();
            return Err(UiError::BaoVerificationFailed(
                "indicted Bao root purged during chunk ingestion".into(),
            ));
        }
        let state = tables
            .inbound
            .get_mut(&(slice.transfer_id, slice.cid))
            .ok_or_else(|| {
                verified_chunk.zeroize();
                UiError::BlobNotFound(hex::encode(slice.cid))
            })?;
        let InboundPhase::Receiving {
            verified_chunks,
            received_bytes,
        } = &mut state.phase
        else {
            verified_chunk.zeroize();
            return Err(UiError::BaoVerificationFailed(
                "transfer item is already finalizing".into(),
            ));
        };
        if let std::collections::btree_map::Entry::Vacant(slot) =
            verified_chunks.entry(slice.chunk_index)
        {
            *received_bytes = received_bytes.saturating_add(verified_chunk.len() as u64);
            slot.insert(verified_chunk);
        } else {
            verified_chunk.zeroize();
        }
        let received_chunks = verified_chunks.len() as u32;
        Ok(BaoTransferProgress {
            transfer_id: slice.transfer_id,
            received_chunks,
            total_chunks: state.total_chunks,
            received_bytes: *received_bytes,
            total_bytes: state.expected_ct_bytes,
            completed: received_chunks == state.total_chunks,
        })
    }

    /// Return the exact sorted list of missing `16 KiB` chunk indices for resumption.
    #[must_use]
    pub fn missing_chunk_indices(&self, transfer_id: TransferId, cid: [u8; 32]) -> Vec<u32> {
        let Ok(tables) = self.tables.lock() else {
            return Vec::new();
        };
        let Some(state) = tables.inbound.get(&(transfer_id, cid)) else {
            return Vec::new();
        };
        match &state.phase {
            InboundPhase::Receiving {
                verified_chunks, ..
            } => (0..state.total_chunks)
                .filter(|idx| !verified_chunks.contains_key(idx))
                .collect(),
            InboundPhase::Finalizing => Vec::new(),
        }
    }

    /// Construct a [`BaoChunkRangeRequest`] listing all currently missing chunks for `(transfer_id, cid)`.
    #[must_use]
    pub fn build_range_request(&self, transfer_id: TransferId, cid: [u8; 32]) -> BaoChunkRangeRequest {
        BaoChunkRangeRequest {
            transfer_id,
            cid,
            missing_chunks: self.missing_chunk_indices(transfer_id, cid),
        }
    }

    /// Finalize a completed inbound item: verify the complete Bao Merkle root, decrypt
    /// under `k_media` (when non-zero), optionally persist into the attached [`CasStorePort`],
    /// and return the verified payload bytes.
    pub fn finalize_verified_item(
        &self,
        transfer_id: TransferId,
        cid: [u8; 32],
    ) -> Result<Vec<u8>, UiError> {
        self.finalize_verified_item_with_cas(transfer_id, cid, self.cas_store.as_deref())
    }

    /// Finalize a completed inbound item, persisting into `cas_override` when supplied.
    pub fn finalize_verified_item_with_cas(
        &self,
        transfer_id: TransferId,
        cid: [u8; 32],
        cas_override: Option<&dyn CasStorePort>,
    ) -> Result<Vec<u8>, UiError> {
        let (item, expected_ct_bytes, total_chunks, mut verified_chunks) = {
            let mut tables = self.lock_tables()?;
            let purged = tables
                .inbound
                .get(&(transfer_id, cid))
                .is_some_and(|st| tables.purged_bao_roots.contains(&st.item.bao_root));
            if purged {
                if let Some(mut st) = tables.inbound.remove(&(transfer_id, cid)) {
                    st.zeroize_in_place();
                }
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root purged before finalization".into(),
                ));
            }
            let st = tables
                .inbound
                .get_mut(&(transfer_id, cid))
                .ok_or_else(|| UiError::BlobNotFound(hex::encode(cid)))?;
            match &st.phase {
                InboundPhase::Finalizing => {
                    return Err(UiError::BaoVerificationFailed(
                        "Bao transfer item finalization already in progress".into(),
                    ));
                }
                InboundPhase::Receiving {
                    verified_chunks, ..
                } => {
                    if verified_chunks.len() as u32 != st.total_chunks {
                        return Err(UiError::BaoVerificationFailed(format!(
                            "cannot finalize incomplete Bao transfer: {}/{} chunks verified",
                            verified_chunks.len(),
                            st.total_chunks
                        )));
                    }
                }
            }
            let InboundPhase::Receiving {
                verified_chunks, ..
            } = std::mem::replace(&mut st.phase, InboundPhase::Finalizing)
            else {
                unreachable!("checked Receiving above");
            };
            (st.item.clone(), st.expected_ct_bytes, st.total_chunks, verified_chunks)
        };

        let zeroize_chunks = |chunks: &mut BTreeMap<u32, Vec<u8>>| {
            for chunk in chunks.values_mut() {
                chunk.zeroize();
                chunk.clear();
                chunk.shrink_to_fit();
            }
            chunks.clear();
        };
        let cleanup_inbound_slot = || {
            if let Ok(mut tables) = self.tables.lock()
                && let Some(mut removed) = tables.inbound.remove(&(transfer_id, cid))
            {
                removed.zeroize_in_place();
            }
        };

        let assemble_res = (|| -> Result<Vec<u8>, UiError> {
            let mut full_ct = Vec::with_capacity(
                usize::try_from(expected_ct_bytes)
                    .map_err(|_| UiError::BaoVerificationFailed("payload size overflow".into()))?,
            );
            for idx in 0..total_chunks {
                let chunk = verified_chunks.get(&idx).ok_or_else(|| {
                    UiError::BaoVerificationFailed(format!("missing verified chunk {idx}"))
                })?;
                full_ct.extend_from_slice(chunk);
            }
            zeroize_chunks(&mut verified_chunks);
            if full_ct.len() as u64 != expected_ct_bytes {
                full_ct.zeroize();
                return Err(UiError::BaoVerificationFailed(format!(
                    "reassembled byte length {} != expected {expected_ct_bytes}",
                    full_ct.len()
                )));
            }

            let block_size = BlockSize::from_chunk_log(CAS_BAO_CHUNK_LOG);
            let outboard = PostOrderMemOutboard::create(&full_ct, block_size);
            if !ct_eq_32(outboard.root.as_bytes(), &item.bao_root) {
                full_ct.zeroize();
                return Err(UiError::BaoVerificationFailed(
                    "complete Bao root mismatch on finalization".into(),
                ));
            }

            if item.k_media == [0u8; 32] {
                Ok(full_ct)
            } else {
                let total_chunks_u64 = u64::from(total_chunks);
                let group_chunks = 1u64 << CAS_BAO_CHUNK_LOG;
                let full_range =
                    ChunkRanges::from(ChunkNum(0)..ChunkNum(total_chunks_u64 * group_chunks));
                let mut bao_encoded = Vec::with_capacity(full_ct.len() + outboard.data.len());
                let enc_res =
                    encode_ranges_validated(&full_ct, &outboard, &full_range, &mut bao_encoded);
                full_ct.zeroize();
                enc_res.map_err(|e| {
                    bao_encoded.zeroize();
                    UiError::BaoVerificationFailed(format!("Bao full encode failed: {e}"))
                })?;
                let plaintext_res = verify_and_decrypt_cas_slice(
                    &item.bao_root,
                    &item.k_media,
                    item.byte_len,
                    expected_ct_bytes,
                    0,
                    total_chunks_u64,
                    &bao_encoded,
                );
                bao_encoded.zeroize();
                let mut plaintext = plaintext_res?;
                if plaintext.len() as u64 != item.byte_len {
                    let actual_len = plaintext.len();
                    plaintext.zeroize();
                    return Err(UiError::BaoVerificationFailed(format!(
                        "decrypted plaintext len {actual_len} != offer byte_len {}",
                        item.byte_len
                    )));
                }
                Ok(plaintext)
            }
        })();

        let mut payload = match assemble_res {
            Ok(p) => p,
            Err(err) => {
                zeroize_chunks(&mut verified_chunks);
                cleanup_inbound_slot();
                return Err(err);
            }
        };

        {
            let mut tables = self.lock_tables()?;
            if tables.purged_bao_roots.contains(&item.bao_root)
                || !tables.inbound.contains_key(&(transfer_id, cid))
            {
                if let Some(mut removed) = tables.inbound.remove(&(transfer_id, cid)) {
                    removed.zeroize_in_place();
                }
                payload.zeroize();
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root purged during finalization".into(),
                ));
            }
        }

        let mut written_cas_cid = None;
        if let Some(cas) = cas_override {
            let mime = MimeType::try_from_str(if item.mime.trim().is_empty() {
                "application/octet-stream"
            } else {
                &item.mime
            }).inspect_err(|_| {
                payload.zeroize();
                cleanup_inbound_slot();
            })?;
            let (cas_cid, _) = cas
                .put_cas_blob(&mime, &BlobPlaintext::from_slice(&payload))
                .inspect_err(|_| {
                    payload.zeroize();
                    cleanup_inbound_slot();
                })?;
            written_cas_cid = Some(cas_cid);
        }

        {
            let mut tables = self.lock_tables()?;
            if let Some(mut removed) = tables.inbound.remove(&(transfer_id, cid)) {
                removed.zeroize_in_place();
            }
            if tables.purged_bao_roots.contains(&item.bao_root) {
                drop(tables);
                if let (Some(cas), Some(cas_cid)) = (cas_override, written_cas_cid) {
                    let _ = cas.delete_cas_blob(cas_cid);
                }
                payload.zeroize();
                return Err(UiError::BaoVerificationFailed(
                    "indicted Bao root purged during CAS persistence".into(),
                ));
            }
        }
        Ok(payload)
    }

    /// Aborts any active outbound or inbound transfer sessions matching `root`,
    /// zeroizes all buffered `16 KiB` chunk bytes and media keys, and permanently
    /// rejects future transfers carrying `root`.
    pub fn purge_bao_root(&self, root: &[u8; 32]) -> usize {
        self.abort_and_zeroize_bao_roots_shared(std::slice::from_ref(root))
    }

    /// Aborts any active outbound or inbound transfer sessions matching `roots`,
    /// zeroizes all buffered `16 KiB` chunk bytes and media keys, and permanently
    /// rejects future transfers carrying those `bao_root`s.
    pub fn abort_and_zeroize_bao_roots(&mut self, roots: &[[u8; 32]]) -> usize {
        self.abort_and_zeroize_bao_roots_shared(roots)
    }

    pub(crate) fn abort_and_zeroize_bao_roots_shared(&self, roots: &[[u8; 32]]) -> usize {
        let target_set: BTreeSet<[u8; 32]> =
            roots.iter().copied().filter(|r| *r != [0u8; 32]).collect();
        if target_set.is_empty() {
            return 0;
        }
        let Ok(mut tables) = self.tables.lock() else {
            return 0;
        };
        for &r in &target_set {
            if !tables.purged_bao_roots.contains(&r) {
                if tables.purged_bao_roots.len() >= MAX_PURGED_BAO_ROOTS {
                    let _ = tables.purged_bao_roots.pop_first();
                }
                tables.purged_bao_roots.insert(r);
            }
        }
        debug_assert!(tables.purged_bao_roots.len() <= MAX_PURGED_BAO_ROOTS);
        let mut aborted = 0usize;
        let in_keys: Vec<(TransferId, [u8; 32])> = tables
            .inbound
            .iter()
            .filter(|(_, st)| target_set.contains(&st.item.bao_root))
            .map(|(&k, _)| k)
            .collect();
        for k in in_keys {
            if let Some(mut st) = tables.inbound.remove(&k) {
                st.zeroize_in_place();
                aborted = aborted.saturating_add(1);
            }
        }
        let out_keys: Vec<(TransferId, [u8; 32])> = tables
            .outbound
            .iter()
            .filter(|(_, st)| target_set.contains(&st.item.bao_root))
            .map(|(&k, _)| k)
            .collect();
        for k in out_keys {
            if let Some(mut st) = tables.outbound.remove(&k) {
                st.zeroize_in_place();
                aborted = aborted.saturating_add(1);
            }
        }
        aborted
    }
}

/// Smooth osmotic eager-vs-lazy media push classifier backed by [`gibbs_binding_energy_exec`].
#[must_use]
pub fn should_eager_push_media(
    byte_len: u64,
    active_scope_population: usize,
    link_conductance_q16: u16,
    cache_pressure_q16: u16,
) -> bool {
    if link_conductance_q16 == 0 {
        return false;
    }
    let trust_q16 = u64::from(link_conductance_q16).min(GIBBS_Q16_ONE);
    // Maps cache_pressure_q16 in [0..=65535] into age_epochs in [0..=5_242_800] (<= 100_000_000).
    let age_epochs = u64::from(cache_pressure_q16).saturating_mul(80);
    let binding_energy = gibbs_binding_energy_exec(&OsmoticSlotObject {
        object_id: byte_len,
        has_recovery_counterpart: false,
        trust_q16,
        age_epochs,
    });
    if binding_energy <= 0 {
        return false;
    }
    let avail_potential_q16 = (binding_energy as u128) / 1_000;
    let pop = (active_scope_population as u128).max(1);
    let conductance = u128::from(link_conductance_q16);
    let q16_one = u128::from(GIBBS_Q16_ONE);
    // Smooth osmotic capacitance inequality without integer truncation cliffs:
    // byte_len * population / conductance <= BASE_CAPACITANCE * (avail_potential / Q16) / Q16
    let fanout_cost_scaled = u128::from(byte_len)
        .saturating_mul(pop)
        .saturating_mul(q16_one)
        .saturating_mul(q16_one);
    let capacitance_scaled = OSMOTIC_BASE_EAGER_CAPACITANCE_BYTES
        .saturating_mul(conductance)
        .saturating_mul(avail_potential_q16);
    fanout_cost_scaled <= capacitance_scaled
}

// ---------------------------------------------------------------------------
// Ephemeral Zero-Relationship AirShareSessionManager
// ---------------------------------------------------------------------------

/// Ephemeral receive advertisement broadcast over BLE/QR/mDNS.
///
/// Carries strictly an ephemeral `Suite 0x03` `ML-KEM-1024` public key, rotating
/// human-verifiable SAS code, expiry timestamp, and optional bearer hints —
/// ZERO `@handle`, ZERO `RootId`, ZERO standing identity metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirShareReceiveAdvertisement {
    #[serde(with = "serde_bytes_16")]
    pub session_id: [u8; 16],
    #[serde(default, with = "serde_bytes")]
    pub ephemeral_kem_ek: Vec<u8>,
    #[serde(default, with = "serde_bytes_32_opt_or_default")]
    pub ek_pin: [u8; 32],
    pub sas_code: AirShareSasCode,
    pub opened_unix_s: u64,
    pub expires_unix_s: u64,
    #[serde(default)]
    pub bearer_hints: Vec<AirShareBearerHint>,
}

/// `Suite 0x03` KEM-encapsulated offer envelope sent from sender to receiver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirShareOfferEnvelope {
    #[serde(with = "serde_bytes_16")]
    pub session_id: [u8; 16],
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes_24")]
    pub nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub sealed_offer_ciphertext: Vec<u8>,
}

/// Decapsulated inbound AirShare offer presented to the user for explicit Accept / Decline.
///
/// Receiving an offer creates ZERO contacts, ZERO `SelfPeerEdge`, and ZERO standing state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirSharePendingOffer {
    pub transfer_id: TransferId,
    pub item_count: usize,
    pub mime_types: Vec<String>,
    pub total_bytes: u64,
    pub sas_code: AirShareSasCode,
    pub items: Vec<BaoOfferItem>,
    pub preferred_bearers: Vec<AirShareBearerHint>,
    pub expires_unix_s: u64,
}

/// `Suite 0x03` AEAD-sealed acceptance envelope returned by the receiver.
///
/// Any upgraded bearer (including `EphemeralHotspot { ssid, passphrase, gateway_addr }`)
/// is strictly sealed inside `sealed_accept_ciphertext` — never exposed in plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirShareAcceptEnvelope {
    #[serde(with = "serde_bytes_16")]
    pub session_id: [u8; 16],
    pub transfer_id: TransferId,
    #[serde(with = "serde_bytes_24")]
    pub nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub sealed_accept_ciphertext: Vec<u8>,
}

/// Decrypted acceptance payload recovered by the sender from [`AirShareAcceptEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirShareAcceptedOffer {
    pub transfer_id: TransferId,
    pub accepted: bool,
    pub upgraded_bearer: Option<AirShareBearerHint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AirShareOfferInner {
    descriptor: BaoOfferDescriptor,
    preferred_bearers: Vec<AirShareBearerHint>,
    created_unix_s: u64,
}

struct ActiveReceiveWindow {
    ephemeral_kem_ek: Vec<u8>,
    ephemeral_kem_dk: Zeroizing<Vec<u8>>,
    sas_code: AirShareSasCode,
    expires_unix_s: u64,
    seq: u64,
}

struct StoredPendingOffer {
    session_id: [u8; 16],
    accept_key: Zeroizing<[u8; 32]>,
    created_unix_s: u64,
    created_instant: Instant,
    expires_unix_s: u64,
    seq: u64,
}

struct StoredOutboundOffer {
    session_id: [u8; 16],
    accept_key: Zeroizing<[u8; 32]>,
    created_unix_s: u64,
    created_instant: Instant,
    expires_unix_s: u64,
    seq: u64,
}

fn build_airshare_aad(prefix: &[u8], session_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + session_id.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(session_id);
    aad
}

/// Ephemeral zero-relationship AirShare session coordinator (`Suite 0x03` `ML-KEM-1024`).
///
/// Holds strictly RAM-only ephemeral keys and pending offers with bounded TTL (`5 min` default)
/// and hard collection bounds (`receive_windows <= 8`, `pending_offers <= 32`, `outbound_offers <= 32`).
/// Never persists to vaults and never creates a `SelfPeerEdge` or social contact.
pub struct AirShareSessionManager {
    ttl: AirShareWindowTtlSecs,
    last_clock_unix_s: u64,
    next_seq: u64,
    receive_windows: HashMap<[u8; 16], ActiveReceiveWindow>,
    pending_offers: HashMap<TransferId, StoredPendingOffer>,
    outbound_offers: HashMap<TransferId, StoredOutboundOffer>,
}

impl std::fmt::Debug for AirShareSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AirShareSessionManager")
            .field("ttl", &self.ttl)
            .field("active_windows", &self.receive_windows.len())
            .field("pending_offers", &self.pending_offers.len())
            .field("outbound_offers", &self.outbound_offers.len())
            .finish()
    }
}

impl Default for AirShareSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AirShareSessionManager {
    /// Construct a new [`AirShareSessionManager`] with the default 5-minute (`300 s`) TTL.
    #[must_use]
    pub fn new() -> Self {
        Self::with_ttl(AirShareWindowTtlSecs::default())
    }

    /// Construct a new [`AirShareSessionManager`] with an explicit window TTL.
    #[must_use]
    pub fn with_ttl(ttl: AirShareWindowTtlSecs) -> Self {
        Self {
            ttl,
            last_clock_unix_s: 0,
            next_seq: 0,
            receive_windows: HashMap::new(),
            pending_offers: HashMap::new(),
            outbound_offers: HashMap::new(),
        }
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn prune_expired_tables(&mut self, now_unix_s: u64) {
        self.receive_windows.retain(|_, w| now_unix_s < w.expires_unix_s);
        self.pending_offers.retain(|_, p| now_unix_s < p.expires_unix_s);
        self.outbound_offers.retain(|_, o| now_unix_s < o.expires_unix_s);
    }

    /// Drop all expired receive windows and pending/outbound ephemeral sessions at `now_unix_s`.
    pub fn prune_expired(&mut self, now_unix_s: u64) {
        self.last_clock_unix_s = now_unix_s;
        self.prune_expired_tables(now_unix_s);
    }

    /// Open a fresh ephemeral receive window with a one-time `Suite 0x03` `ML-KEM-1024`
    /// keypair and deterministic rotating [`AirShareSasCode`] (`5 min` TTL, ZERO `@handle`
    /// or `RootId` leaked).
    pub fn open_receive_window(&mut self, now_unix_s: u64) -> AirShareReceiveAdvertisement {
        self.open_receive_window_with_bearers(now_unix_s, Vec::new())
    }

    /// Open a fresh ephemeral receive window advertising initial proximity `bearer_hints`.
    pub fn open_receive_window_with_bearers(
        &mut self,
        now_unix_s: u64,
        bearer_hints: Vec<AirShareBearerHint>,
    ) -> AirShareReceiveAdvertisement {
        self.prune_expired(now_unix_s);
        let session_id = fill_random::<16>().expect("OS CSPRNG unavailable for AirShare session_id");
        let mut seed = Zeroizing::new(
            fill_random::<64>().expect("OS CSPRNG unavailable for AirShare ephemeral KEM keygen"),
        );
        let (ephemeral_kem_ek, ephemeral_kem_dk) = Suite03MlKem1024MlDsa87
            .kem_keygen(&seed)
            .expect("Suite 0x03 ephemeral ML-KEM-1024 keygen");
        seed.zeroize();
        let ek_pin = derive_airshare_ek_pin(&ephemeral_kem_ek);
        let sas_code = AirShareSasCode::from_ek_pin(&ek_pin);
        let expires_unix_s = now_unix_s.saturating_add(self.ttl.0);
        if !self.receive_windows.contains_key(&session_id)
            && self.receive_windows.len() >= MAX_AIRSHARE_RECEIVE_WINDOWS
            && let Some(evict_id) = self
                .receive_windows
                .iter()
                .min_by_key(|&(&id, w)| (w.seq, w.expires_unix_s, id))
                .map(|(&id, _)| id)
        {
            self.receive_windows.remove(&evict_id);
        }
        let seq = self.alloc_seq();
        self.receive_windows.insert(
            session_id,
            ActiveReceiveWindow {
                ephemeral_kem_ek: ephemeral_kem_ek.clone(),
                ephemeral_kem_dk,
                sas_code: sas_code.clone(),
                expires_unix_s,
                seq,
            },
        );
        debug_assert!(self.receive_windows.len() <= MAX_AIRSHARE_RECEIVE_WINDOWS);
        AirShareReceiveAdvertisement {
            session_id,
            ephemeral_kem_ek,
            ek_pin,
            sas_code,
            opened_unix_s: now_unix_s,
            expires_unix_s,
            bearer_hints,
        }
    }

    /// Return the 1,568-byte ephemeral `ML-KEM-1024` public key for `session_id` if the receive window is live.
    #[must_use]
    pub fn active_window_kem_ek(&self, session_id: &[u8; 16], now_unix_s: u64) -> Option<Vec<u8>> {
        self.receive_windows
            .get(session_id)
            .filter(|w| now_unix_s < w.expires_unix_s)
            .map(|w| w.ephemeral_kem_ek.clone())
    }

    /// Seal a [`BaoOfferDescriptor`] to `receiver_adv`'s ephemeral `Suite 0x03` `ML-KEM-1024`
    /// public key using a caller-generated `transfer_id` (matching pre-sliced [`BaoChunkSlice`]s),
    /// rejecting expired, unpinned, or SAS-mismatched advertisements.
    pub fn create_offer_with_id(
        &mut self,
        transfer_id: TransferId,
        receiver_adv: &AirShareReceiveAdvertisement,
        items: Vec<BaoOfferItem>,
        preferred_bearers: Vec<AirShareBearerHint>,
        now_unix_s: u64,
    ) -> Result<AirShareOfferEnvelope, UiError> {
        if now_unix_s >= receiver_adv.expires_unix_s {
            return Err(UiError::InvalidIpcRequest(
                "AirShare receive window has expired".into(),
            ));
        }
        self.prune_expired_tables(now_unix_s);
        if items.is_empty() {
            return Err(UiError::InvalidIpcRequest(
                "AirShare offer must include at least one item".into(),
            ));
        }
        if receiver_adv.ephemeral_kem_ek.is_empty() {
            return Err(UiError::InvalidIpcRequest(
                "AirShare advertisement requires fetched ephemeral KEM key".into(),
            ));
        }
        if receiver_adv.ek_pin != [0u8; 32]
            && !verify_fetched_kem_ek(&receiver_adv.ek_pin, &receiver_adv.ephemeral_kem_ek)
        {
            return Err(UiError::InvalidIpcRequest(
                "AirShare fetched KEM key failed ek_pin cryptographic binding".into(),
            ));
        }
        let expected_sas = AirShareSasCode::from_ephemeral_kem_ek(&receiver_adv.ephemeral_kem_ek);
        if receiver_adv.sas_code != expected_sas {
            return Err(UiError::InvalidIpcRequest(
                "AirShare advertisement SAS does not match ephemeral key".into(),
            ));
        }

        let (kem_ciphertext, ss) = Suite03MlKem1024MlDsa87.kem_encaps(&receiver_adv.ephemeral_kem_ek)?;
        let offer_key = Zeroizing::new(derive_key(AIRSHARE_OFFER_AEAD_CTX, &ss.0));
        let accept_key = Zeroizing::new(derive_key(AIRSHARE_ACCEPT_AEAD_CTX, &ss.0));

        let inner = AirShareOfferInner {
            descriptor: BaoOfferDescriptor { transfer_id, items },
            preferred_bearers,
            created_unix_s: now_unix_s,
        };
        let mut cbor = Zeroizing::new(Vec::with_capacity(256));
        ciborium::into_writer(&inner, &mut *cbor)
            .map_err(|e| UiError::InvalidIpcRequest(format!("encode AirShare offer CBOR: {e}")))?;

        let nonce = fill_random::<24>()?;
        let aad = build_airshare_aad(AIRSHARE_OFFER_AAD_PREFIX, &receiver_adv.session_id);
        let sealed_offer_ciphertext = xchacha20_poly1305_encrypt(&offer_key, &nonce, &aad, &cbor)?;

        self.last_clock_unix_s = now_unix_s;
        if !self.outbound_offers.contains_key(&transfer_id)
            && self.outbound_offers.len() >= MAX_AIRSHARE_OUTBOUND_OFFERS
            && let Some(evict_tid) = self
                .outbound_offers
                .iter()
                .min_by_key(|&(&tid, o)| (o.created_unix_s, o.seq, tid))
                .map(|(&tid, _)| tid)
        {
            self.outbound_offers.remove(&evict_tid);
        }
        let seq = self.alloc_seq();
        self.outbound_offers.insert(
            transfer_id,
            StoredOutboundOffer {
                session_id: receiver_adv.session_id,
                accept_key,
                created_unix_s: now_unix_s,
                created_instant: Instant::now(),
                expires_unix_s: receiver_adv.expires_unix_s,
                seq,
            },
        );
        debug_assert!(self.outbound_offers.len() <= MAX_AIRSHARE_OUTBOUND_OFFERS);

        Ok(AirShareOfferEnvelope {
            session_id: receiver_adv.session_id,
            transfer_id,
            kem_ciphertext,
            nonce,
            sealed_offer_ciphertext,
        })
    }

    /// Seal a [`BaoOfferDescriptor`] to `receiver_adv`'s ephemeral `Suite 0x03` `ML-KEM-1024`
    /// public key with a freshly generated [`TransferId`].
    pub fn create_offer(
        &mut self,
        receiver_adv: &AirShareReceiveAdvertisement,
        items: Vec<BaoOfferItem>,
        preferred_bearers: Vec<AirShareBearerHint>,
        now_unix_s: u64,
    ) -> Result<AirShareOfferEnvelope, UiError> {
        let transfer_id = TransferId::generate()?;
        self.create_offer_with_id(transfer_id, receiver_adv, items, preferred_bearers, now_unix_s)
    }

    /// Decapsulate an inbound [`AirShareOfferEnvelope`] using the active ephemeral window's
    /// decapsulation key, enforcing TTL expiry and creating ZERO standing social state.
    pub fn receive_offer(
        &mut self,
        envelope: &AirShareOfferEnvelope,
        now_unix_s: u64,
    ) -> Result<AirSharePendingOffer, UiError> {
        self.prune_expired_tables(now_unix_s);
        let window = self.receive_windows.get(&envelope.session_id).ok_or_else(|| {
            UiError::InvalidIpcRequest("AirShare receive window is closed or expired".into())
        })?;
        if now_unix_s >= window.expires_unix_s {
            return Err(UiError::InvalidIpcRequest(
                "AirShare receive window has expired".into(),
            ));
        }

        let ss = Suite03MlKem1024MlDsa87.kem_decaps(
            &window.ephemeral_kem_dk,
            &window.ephemeral_kem_ek,
            &envelope.kem_ciphertext,
        )?;
        let offer_key = Zeroizing::new(derive_key(AIRSHARE_OFFER_AEAD_CTX, &ss.0));
        let accept_key = Zeroizing::new(derive_key(AIRSHARE_ACCEPT_AEAD_CTX, &ss.0));
        let aad = build_airshare_aad(AIRSHARE_OFFER_AAD_PREFIX, &envelope.session_id);
        let plain = xchacha20_poly1305_decrypt_zeroizing(
            &offer_key,
            &envelope.nonce,
            &aad,
            &envelope.sealed_offer_ciphertext,
        )?;
        let inner: AirShareOfferInner = ciborium::from_reader(plain.as_slice())
            .map_err(|e| UiError::InvalidIpcRequest(format!("decode AirShare offer CBOR: {e}")))?;
        if inner.descriptor.transfer_id != envelope.transfer_id {
            return Err(UiError::InvalidIpcRequest(
                "AirShare offer transfer_id mismatch".into(),
            ));
        }
        if inner.descriptor.items.is_empty() {
            return Err(UiError::InvalidIpcRequest(
                "AirShare offer contains zero items".into(),
            ));
        }

        let sas_code = window.sas_code.clone();
        let expires_unix_s = window.expires_unix_s;
        let item_count = inner.descriptor.items.len();
        let mut mime_types = Vec::with_capacity(item_count);
        let mut total_bytes = 0u64;
        for item in &inner.descriptor.items {
            if !mime_types.contains(&item.mime) {
                mime_types.push(item.mime.clone());
            }
            total_bytes = total_bytes.saturating_add(item.byte_len);
        }

        self.last_clock_unix_s = now_unix_s;
        if !self.pending_offers.contains_key(&envelope.transfer_id)
            && self.pending_offers.len() >= MAX_AIRSHARE_PENDING_OFFERS
            && let Some(evict_tid) = self
                .pending_offers
                .iter()
                .min_by_key(|&(&tid, p)| (p.created_unix_s, p.seq, tid))
                .map(|(&tid, _)| tid)
        {
            self.pending_offers.remove(&evict_tid);
        }
        let seq = self.alloc_seq();
        self.pending_offers.insert(
            envelope.transfer_id,
            StoredPendingOffer {
                session_id: envelope.session_id,
                accept_key,
                created_unix_s: now_unix_s,
                created_instant: Instant::now(),
                expires_unix_s,
                seq,
            },
        );
        debug_assert!(self.pending_offers.len() <= MAX_AIRSHARE_PENDING_OFFERS);

        Ok(AirSharePendingOffer {
            transfer_id: envelope.transfer_id,
            item_count,
            mime_types,
            total_bytes,
            sas_code,
            items: inner.descriptor.items,
            preferred_bearers: inner.preferred_bearers,
            expires_unix_s,
        })
    }

    /// Explicitly accept a pending inbound AirShare offer, sealing any upgraded bearer
    /// (such as [`AirShareBearerHint::EphemeralHotspot`] credentials) inside `Suite 0x03` AEAD.
    pub fn accept_offer(
        &mut self,
        transfer_id: TransferId,
        upgraded_bearer: Option<AirShareBearerHint>,
    ) -> Result<AirShareAcceptEnvelope, UiError> {
        self.accept_offer_inner(transfer_id, upgraded_bearer, None)
    }

    /// Timestamp-explicit variant of [`Self::accept_offer`] enforcing offer & window expiry at `now_unix_s`.
    pub fn accept_offer_at(
        &mut self,
        transfer_id: TransferId,
        upgraded_bearer: Option<AirShareBearerHint>,
        now_unix_s: u64,
    ) -> Result<AirShareAcceptEnvelope, UiError> {
        self.prune_expired(now_unix_s);
        self.accept_offer_inner(transfer_id, upgraded_bearer, Some(now_unix_s))
    }

    fn accept_offer_inner(
        &mut self,
        transfer_id: TransferId,
        upgraded_bearer: Option<AirShareBearerHint>,
        now_opt: Option<u64>,
    ) -> Result<AirShareAcceptEnvelope, UiError> {
        let pending = self.pending_offers.get(&transfer_id).ok_or_else(|| {
            UiError::InvalidIpcRequest("AirShare offer not found or already handled".into())
        })?;
        let now_unix_s = now_opt.unwrap_or_else(|| {
            self.last_clock_unix_s
                .max(pending.created_unix_s.saturating_add(pending.created_instant.elapsed().as_secs()))
        });
        let session_id = pending.session_id;
        let window_live = self
            .receive_windows
            .get(&session_id)
            .is_some_and(|w| now_unix_s < w.expires_unix_s);
        if now_unix_s >= pending.expires_unix_s || !window_live {
            self.pending_offers.remove(&transfer_id);
            if !window_live {
                self.receive_windows.remove(&session_id);
            }
            return Err(UiError::InvalidIpcRequest(
                "AirShare offer or receive window has expired".into(),
            ));
        }
        let payload = AirShareAcceptedOffer {
            transfer_id,
            accepted: true,
            upgraded_bearer,
        };
        let mut cbor = Zeroizing::new(Vec::with_capacity(192));
        ciborium::into_writer(&payload, &mut *cbor)
            .map_err(|e| UiError::InvalidIpcRequest(format!("encode AirShare accept CBOR: {e}")))?;
        let nonce = fill_random::<24>()?;
        let session_id = pending.session_id;
        let aad = build_airshare_aad(AIRSHARE_ACCEPT_AAD_PREFIX, &session_id);
        let sealed_accept_ciphertext =
            xchacha20_poly1305_encrypt(&pending.accept_key, &nonce, &aad, &cbor)?;
        self.pending_offers.remove(&transfer_id);

        Ok(AirShareAcceptEnvelope {
            session_id,
            transfer_id,
            nonce,
            sealed_accept_ciphertext,
        })
    }

    /// Decrypt a receiver's [`AirShareAcceptEnvelope`] on the sender side using the stored
    /// `Suite 0x03` KEM-derived accept key, recovering any sealed `EphemeralHotspot` upgrade hint.
    ///
    /// Strictly peeks and authenticates `session_id`, TTL expiry, AEAD tag, and `transfer_id`
    /// BEFORE removing `outbound_offers[transfer_id]` so unauthenticated packets cannot destroy live offers.
    pub fn open_accept_envelope(
        &mut self,
        envelope: &AirShareAcceptEnvelope,
    ) -> Result<AirShareAcceptedOffer, UiError> {
        self.open_accept_envelope_inner(envelope, None)
    }

    /// Timestamp-explicit variant of [`Self::open_accept_envelope`] enforcing outbound offer expiry at `now_unix_s`.
    pub fn open_accept_envelope_at(
        &mut self,
        envelope: &AirShareAcceptEnvelope,
        now_unix_s: u64,
    ) -> Result<AirShareAcceptedOffer, UiError> {
        self.prune_expired(now_unix_s);
        self.open_accept_envelope_inner(envelope, Some(now_unix_s))
    }

    fn open_accept_envelope_inner(
        &mut self,
        envelope: &AirShareAcceptEnvelope,
        now_opt: Option<u64>,
    ) -> Result<AirShareAcceptedOffer, UiError> {
        let outbound = self.outbound_offers.get(&envelope.transfer_id).ok_or_else(|| {
            UiError::InvalidIpcRequest("unknown outbound AirShare transfer_id".into())
        })?;
        let now_unix_s = now_opt.unwrap_or_else(|| {
            self.last_clock_unix_s
                .max(outbound.created_unix_s.saturating_add(outbound.created_instant.elapsed().as_secs()))
        });
        if now_unix_s >= outbound.expires_unix_s {
            self.outbound_offers.remove(&envelope.transfer_id);
            return Err(UiError::InvalidIpcRequest(
                "AirShare outbound offer has expired".into(),
            ));
        }
        if outbound.session_id != envelope.session_id {
            return Err(UiError::InvalidIpcRequest(
                "AirShare accept session_id mismatch".into(),
            ));
        }
        let aad = build_airshare_aad(AIRSHARE_ACCEPT_AAD_PREFIX, &outbound.session_id);
        let plain = xchacha20_poly1305_decrypt_zeroizing(
            &outbound.accept_key,
            &envelope.nonce,
            &aad,
            &envelope.sealed_accept_ciphertext,
        )?;
        let accepted: AirShareAcceptedOffer = ciborium::from_reader(plain.as_slice())
            .map_err(|e| UiError::InvalidIpcRequest(format!("decode AirShare accept CBOR: {e}")))?;
        if accepted.transfer_id != envelope.transfer_id {
            return Err(UiError::InvalidIpcRequest(
                "AirShare accept transfer_id mismatch".into(),
            ));
        }
        self.outbound_offers.remove(&envelope.transfer_id);
        Ok(accepted)
    }

    /// Decline and immediately purge a pending inbound AirShare offer.
    pub fn decline_offer(&mut self, transfer_id: TransferId) -> bool {
        self.pending_offers.remove(&transfer_id).is_some()
    }

    /// Purge a stored outbound offer session upon remote decline or expiry.
    pub fn cancel_outbound_offer(&mut self, transfer_id: TransferId) -> bool {
        self.outbound_offers.remove(&transfer_id).is_some()
    }

    /// Select the fastest mutually supported proximity bearer along the canonical ladder:
    /// `LanUdp` -> `WifiAwareNan` / `MultipeerAwdl` -> `EphemeralHotspot` -> `BleL2cap` -> `RelayBridge`.
    #[must_use]
    pub fn select_best_bearer_ladder(
        local_caps: &[AirShareBearerHint],
        remote_caps: &[AirShareBearerHint],
    ) -> AirShareBearerHint {
        select_best_bearer_ladder(local_caps, remote_caps)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum CompactQrBearer {
    #[serde(rename = "u")]
    Lan(String),
    #[serde(rename = "n", with = "serde_bytes")]
    Nan(Vec<u8>),
    #[serde(rename = "a")]
    Awdl(String),
    #[serde(rename = "h")]
    Hotspot(String, String, String),
    #[serde(rename = "b")]
    Ble(u16, u64),
    #[serde(rename = "r")]
    Relay(String),
}

impl CompactQrBearer {
    fn from_hint(hint: &AirShareBearerHint) -> Self {
        match hint {
            AirShareBearerHint::LanUdp { addr } => Self::Lan(addr.clone()),
            AirShareBearerHint::WifiAwareNan { service_id } => Self::Nan(service_id.to_vec()),
            AirShareBearerHint::MultipeerAwdl { peer_token } => Self::Awdl(peer_token.clone()),
            AirShareBearerHint::EphemeralHotspot {
                ssid,
                passphrase,
                gateway_addr,
            } => Self::Hotspot(ssid.clone(), passphrase.clone(), gateway_addr.clone()),
            AirShareBearerHint::BleL2cap { psm, ble_id } => Self::Ble(*psm, *ble_id),
            AirShareBearerHint::RelayBridge { spec } => Self::Relay(spec.clone()),
        }
    }

    fn into_hint(self) -> Result<AirShareBearerHint, UiError> {
        match self {
            Self::Lan(addr) => Ok(AirShareBearerHint::LanUdp { addr }),
            Self::Nan(raw) => {
                let service_id: [u8; 6] = raw.try_into().map_err(|_| {
                    UiError::InvalidIpcRequest("invalid AirShare QR NAN service_id length".into())
                })?;
                Ok(AirShareBearerHint::WifiAwareNan { service_id })
            }
            Self::Awdl(peer_token) => Ok(AirShareBearerHint::MultipeerAwdl { peer_token }),
            Self::Hotspot(ssid, passphrase, gateway_addr) => {
                Ok(AirShareBearerHint::EphemeralHotspot {
                    ssid,
                    passphrase,
                    gateway_addr,
                })
            }
            Self::Ble(psm, ble_id) => Ok(AirShareBearerHint::BleL2cap { psm, ble_id }),
            Self::Relay(spec) => Ok(AirShareBearerHint::RelayBridge { spec }),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CompactAirShareQrTicket {
    #[serde(rename = "i", with = "serde_bytes_16")]
    session_id: [u8; 16],
    #[serde(rename = "p", with = "serde_bytes_32_opt_or_default")]
    ek_pin: [u8; 32],
    #[serde(rename = "o")]
    opened_unix_s: u64,
    #[serde(rename = "e")]
    expires_unix_s: u64,
    #[serde(rename = "b", default, skip_serializing_if = "Vec::is_empty")]
    bearers: Vec<CompactQrBearer>,
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    sas_override: Option<String>,
}

/// Encode an [`AirShareReceiveAdvertisement`] into a compact `myc://airshare/v1/<base64url>` QR URI (`<= 380 B`),
/// omitting the `1,568`-byte `ephemeral_kem_ek` and pinning it via `32`-byte `ek_pin`.
#[must_use]
pub fn encode_airshare_qr_uri(adv: &AirShareReceiveAdvertisement) -> String {
    let ek_pin = if adv.ek_pin != [0u8; 32] {
        adv.ek_pin
    } else if !adv.ephemeral_kem_ek.is_empty() {
        derive_airshare_ek_pin(&adv.ephemeral_kem_ek)
    } else {
        [0u8; 32]
    };
    let expected_sas = AirShareSasCode::from_ek_pin(&ek_pin);
    let key_mismatched = !adv.ephemeral_kem_ek.is_empty()
        && adv.ek_pin != [0u8; 32]
        && !verify_fetched_kem_ek(&adv.ek_pin, &adv.ephemeral_kem_ek);
    let sas_override = if key_mismatched || (!adv.sas_code.0.is_empty() && adv.sas_code != expected_sas) {
        Some(if adv.sas_code != expected_sas {
            adv.sas_code.0.clone()
        } else {
            "INVALID".to_string()
        })
    } else {
        None
    };

    let all_compact: Vec<CompactQrBearer> = adv
        .bearer_hints
        .iter()
        .map(CompactQrBearer::from_hint)
        .collect();

    // Ensure at least one RelayBridge (if present) survives even if a caller passes many LAN hints.
    let first_relay_idx = adv
        .bearer_hints
        .iter()
        .position(|h| matches!(h, AirShareBearerHint::RelayBridge { .. }));

    for keep in (0..=all_compact.len()).rev() {
        let mut selected: Vec<CompactQrBearer> = all_compact.iter().take(keep).cloned().collect();
        if let Some(r_idx) = first_relay_idx
            && r_idx >= keep
            && keep > 0
        {
            selected[keep - 1] = all_compact[r_idx].clone();
        }
        let ticket = CompactAirShareQrTicket {
            session_id: adv.session_id,
            ek_pin,
            opened_unix_s: adv.opened_unix_s,
            expires_unix_s: adv.expires_unix_s,
            bearers: selected,
            sas_override: sas_override.clone(),
        };
        let mut cbor = Vec::with_capacity(240);
        ciborium::into_writer(&ticket, &mut cbor).expect("CompactAirShareQrTicket CBOR encode");
        let uri = format!("{AIRSHARE_QR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&cbor));
        if uri.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES || keep == 0 {
            return uri;
        }
    }
    unreachable!("0..=len loop always returns at keep == 0")
}

/// Decode and validate a compact `myc://airshare/v1/<base64url>` QR URI, recomputing `sas_code`
/// from `ek_pin` and returning `ephemeral_kem_ek: Vec::new()` for first-RTT pinned wire fetch.
pub fn decode_airshare_qr_uri(uri: &str) -> Result<AirShareReceiveAdvertisement, UiError> {
    let trimmed = uri.trim();
    if trimmed.len() > MAX_AIRSHARE_QR_URI_BYTES {
        return Err(UiError::InvalidIpcRequest("AirShare QR URI exceeds size ceiling".into()));
    }
    let b64 = trimmed.strip_prefix(AIRSHARE_QR_URI_PREFIX).ok_or_else(|| {
        UiError::InvalidIpcRequest("AirShare QR URI must start with `myc://airshare/v1/`".into())
    })?;
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| UiError::InvalidIpcRequest(format!("invalid AirShare QR base64url: {e}")))?;
    let ticket: CompactAirShareQrTicket = ciborium::from_reader(raw.as_slice())
        .map_err(|e| UiError::InvalidIpcRequest(format!("invalid AirShare QR CBOR: {e}")))?;
    if ct_eq_32(&ticket.ek_pin, &[0u8; 32]) {
        return Err(UiError::InvalidIpcRequest(
            "AirShare QR ticket missing non-zero ek_pin".into(),
        ));
    }
    if ticket.expires_unix_s <= ticket.opened_unix_s {
        return Err(UiError::InvalidIpcRequest(
            "AirShare QR ticket has invalid expiry window".into(),
        ));
    }
    let sas_code = AirShareSasCode::from_ek_pin(&ticket.ek_pin);
    if let Some(ref ov) = ticket.sas_override
        && ov != sas_code.as_str()
    {
        return Err(UiError::InvalidIpcRequest(
            "AirShare QR SAS code failed cryptographic binding check".into(),
        ));
    }
    let bearer_hints = ticket
        .bearers
        .into_iter()
        .map(CompactQrBearer::into_hint)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AirShareReceiveAdvertisement {
        session_id: ticket.session_id,
        ephemeral_kem_ek: Vec::new(),
        ek_pin: ticket.ek_pin,
        sas_code,
        opened_unix_s: ticket.opened_unix_s,
        expires_unix_s: ticket.expires_unix_s,
        bearer_hints,
    })
}

/// Select the best mutually supported proximity bearer along the canonical ladder:
/// `LanUdp` -> `WifiAwareNan`/`MultipeerAwdl` -> `EphemeralHotspot` -> `BleL2cap` -> `RelayBridge`.
#[must_use]
pub fn select_best_bearer_ladder(
    local_caps: &[AirShareBearerHint],
    remote_caps: &[AirShareBearerHint],
) -> AirShareBearerHint {
    let has_lan = local_caps.iter().any(|c| matches!(c, AirShareBearerHint::LanUdp { .. }));
    if has_lan && let Some(r) = remote_caps.iter().find(|c| matches!(c, AirShareBearerHint::LanUdp { .. })) {
        return r.clone();
    }
    let has_nan = local_caps.iter().any(|c| matches!(c, AirShareBearerHint::WifiAwareNan { .. }));
    if has_nan && let Some(r) = remote_caps.iter().find(|c| matches!(c, AirShareBearerHint::WifiAwareNan { .. })) {
        return r.clone();
    }
    let has_awdl = local_caps.iter().any(|c| matches!(c, AirShareBearerHint::MultipeerAwdl { .. }));
    if has_awdl && let Some(r) = remote_caps.iter().find(|c| matches!(c, AirShareBearerHint::MultipeerAwdl { .. })) {
        return r.clone();
    }
    let has_hotspot = local_caps.iter().any(|c| matches!(c, AirShareBearerHint::EphemeralHotspot { .. }));
    if has_hotspot
        && let Some(r) = remote_caps.iter().find(|c| matches!(c, AirShareBearerHint::EphemeralHotspot { .. }))
    {
        return r.clone();
    }
    let has_ble = local_caps.iter().any(|c| matches!(c, AirShareBearerHint::BleL2cap { .. }));
    if has_ble && let Some(r) = remote_caps.iter().find(|c| matches!(c, AirShareBearerHint::BleL2cap { .. })) {
        return r.clone();
    }
    let has_relay = local_caps.iter().any(|c| matches!(c, AirShareBearerHint::RelayBridge { .. }));
    if has_relay
        && let Some(r) = remote_caps.iter().find(|c| matches!(c, AirShareBearerHint::RelayBridge { .. }))
    {
        return r.clone();
    }
    remote_caps
        .iter()
        .min_by_key(|c| c.ladder_priority())
        .or_else(|| local_caps.iter().min_by_key(|c| c.ladder_priority()))
        .cloned()
        .unwrap_or(AirShareBearerHint::BleL2cap { psm: 0, ble_id: 0 })
}

mod serde_fixed_bytes {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<const N: usize, S: Serializer>(arr: &[u8; N], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_bytes(arr)
    }

    pub fn deserialize<'de, const N: usize, const ALLOW_EMPTY_ZERO: bool, D: Deserializer<'de>>(
        de: D,
    ) -> Result<[u8; N], D::Error> {
        struct FixedVisitor<const N: usize, const ALLOW_EMPTY_ZERO: bool>;
        impl<'de, const N: usize, const ALLOW_EMPTY_ZERO: bool> de::Visitor<'de> for FixedVisitor<N, ALLOW_EMPTY_ZERO> {
            type Value = [u8; N];
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "a {N}-byte array")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; N], E> {
                if ALLOW_EMPTY_ZERO && v.is_empty() {
                    return Ok([0u8; N]);
                }
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; N], A::Error> {
                let mut out = [0u8; N];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }
        de.deserialize_bytes(FixedVisitor::<N, ALLOW_EMPTY_ZERO>)
    }
}

mod serde_bytes_16 {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(arr: &[u8; 16], ser: S) -> Result<S::Ok, S::Error> {
        super::serde_fixed_bytes::serialize(arr, ser)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 16], D::Error> {
        super::serde_fixed_bytes::deserialize::<16, false, _>(de)
    }
}

mod serde_bytes_24 {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(arr: &[u8; 24], ser: S) -> Result<S::Ok, S::Error> {
        super::serde_fixed_bytes::serialize(arr, ser)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 24], D::Error> {
        super::serde_fixed_bytes::deserialize::<24, false, _>(de)
    }
}

mod serde_bytes_32_opt_or_default {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(arr: &[u8; 32], ser: S) -> Result<S::Ok, S::Error> {
        super::serde_fixed_bytes::serialize(arr, ser)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 32], D::Error> {
        super::serde_fixed_bytes::deserialize::<32, true, _>(de)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mycblob::{MycblobStreamer, compute_cas_cid};

    #[test]
    fn bao_transfer_multi_chunk_slice_verify_resume_and_cas_persist() {
        let cas = Arc::new(MycblobStreamer::with_capacitance_budget(8 * 1024 * 1024));
        let sender = BaoTransferEngine::new();
        let receiver = BaoTransferEngine::with_cas_store(Arc::clone(&cas) as Arc<dyn CasStorePort>);

        // 50 KiB payload -> spans 4 x 16 KiB MYCBAO11 encrypted chunk groups.
        let plaintext: Vec<u8> = (0..50_000usize).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let mime = "image/webp";
        let cid = compute_cas_cid(mime, &plaintext);
        let k_media = [0x42u8; 32];
        let transfer_id = TransferId([0x11u8; 16]);

        let (item, slices) = sender
            .slice_blob_to_chunks_with_meta(transfer_id, cid, &plaintext, k_media, mime, "sunset.webp")
            .expect("slice multi-chunk blob");
        assert_eq!(slices.len(), 4);
        assert_eq!(item.byte_len, 50_000);
        assert_eq!(sender.outbound_slices_for_transfer(transfer_id), slices);
        assert_eq!(sender.outbound_slice(transfer_id, cid, 2), Some(slices[2].clone()));
        assert_eq!(sender.outbound_slice(transfer_id, cid, 99), None);

        receiver
            .begin_inbound_transfer(BaoOfferDescriptor {
                transfer_id,
                items: vec![item],
            })
            .expect("begin inbound");
        assert_eq!(receiver.missing_chunk_indices(transfer_id, cid), vec![0, 1, 2, 3]);

        // Deliver chunks 0 and 2 out of order, then check exact resumption demand.
        let p0 = receiver.ingest_verified_chunk(&slices[0]).expect("ingest chunk 0");
        assert!(!p0.completed);
        assert_eq!(p0.received_chunks, 1);
        let p2 = receiver.ingest_verified_chunk(&slices[2]).expect("ingest chunk 2");
        assert!(!p2.completed);
        assert_eq!(p2.received_chunks, 2);
        let req = receiver.build_range_request(transfer_id, cid);
        assert_eq!(req.missing_chunks, vec![1, 3]);

        // Deliver remaining missing chunks to complete transfer.
        let _ = receiver.ingest_verified_chunk(&slices[1]).expect("ingest chunk 1");
        let p3 = receiver.ingest_verified_chunk(&slices[3]).expect("ingest chunk 3");
        assert!(p3.completed);
        assert!(receiver.missing_chunk_indices(transfer_id, cid).is_empty());

        let recovered = receiver
            .finalize_verified_item(transfer_id, cid)
            .expect("finalize verified blob");
        assert_eq!(recovered, plaintext);

        // Verify persistence into attached CasStorePort and outbound buffer zeroization.
        let (stored_mime, stored_bytes, _) = cas.get_cas_blob(&cid).expect("cas get").expect("present");
        assert_eq!(stored_mime, mime);
        assert_eq!(stored_bytes.as_ref(), plaintext.as_slice());
        assert_eq!(sender.clear_transfer_buffers(transfer_id), 1);
        assert!(sender.outbound_slices_for_transfer(transfer_id).is_empty());
    }

    #[test]
    fn bao_transfer_rejects_tampered_chunk_without_poisoning_partial_state() {
        let sender = BaoTransferEngine::new();
        let receiver = BaoTransferEngine::new();
        let raw: Vec<u8> = (0..40_000usize).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
        let cid = *blake3::hash(&raw).as_bytes();
        let transfer_id = TransferId([0x22u8; 16]);

        // Raw unencrypted mode (k_media == 0, e.g. signed APK stream).
        let (item, slices) = sender
            .slice_blob_to_chunks(transfer_id, cid, &raw, [0u8; 32])
            .expect("slice raw blob");
        assert_eq!(slices.len(), 3);
        receiver
            .begin_inbound_transfer(BaoOfferDescriptor {
                transfer_id,
                items: vec![item],
            })
            .expect("begin inbound");

        // Accept chunk 0 cleanly.
        assert_eq!(receiver.ingest_verified_chunk(&slices[0]).unwrap().received_chunks, 1);

        // Tamper 1 bit in chunk 1's payload -> MUST be rejected immediately.
        let mut bad_payload = slices[1].clone();
        bad_payload.ciphertext_chunk[42] ^= 0x01;
        assert!(receiver.ingest_verified_chunk(&bad_payload).is_err());

        // Tamper 1 bit in chunk 1's outboard proof -> MUST be rejected immediately.
        let mut bad_proof = slices[1].clone();
        let last = bad_proof.outboard_proof.len() - 1;
        bad_proof.outboard_proof[last] ^= 0x80;
        assert!(receiver.ingest_verified_chunk(&bad_proof).is_err());

        // Partial transfer state MUST remain clean and resumable!
        assert_eq!(receiver.missing_chunk_indices(transfer_id, cid), vec![1, 2]);
        assert!(receiver.ingest_verified_chunk(&slices[1]).is_ok());
        assert!(receiver.ingest_verified_chunk(&slices[2]).unwrap().completed);
        assert_eq!(receiver.finalize_verified_item(transfer_id, cid).unwrap(), raw);
    }

    #[test]
    fn airshare_ephemeral_window_ttl_zero_handle_leak_qr_roundtrip_and_sealed_hotspot() {
        let mut receiver = AirShareSessionManager::new();
        let mut sender = AirShareSessionManager::new();
        let t0 = 1_760_000_000u64;

        let adv = receiver.open_receive_window_with_bearers(
            t0,
            vec![AirShareBearerHint::BleL2cap { psm: 192, ble_id: 0x1122_3344 }],
        );
        assert_eq!(adv.expires_unix_s, t0 + DEFAULT_AIRSHARE_WINDOW_TTL_SECS);
        assert!(adv.sas_code.as_str().contains(" · "));

        // Verify ZERO @handle or .myc identity metadata in serialized advertisement / QR URI,
        // and verify compact scannable QR URI (`<= 380 B`) encodes cleanly at `EcLevel::M`!
        let qr_uri = encode_airshare_qr_uri(&adv);
        assert!(qr_uri.starts_with(AIRSHARE_QR_URI_PREFIX));
        assert!(
            qr_uri.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES,
            "AirShare QR URI len {} exceeds {}",
            qr_uri.len(),
            MAX_COMPACT_AIRSHARE_QR_URI_BYTES
        );
        assert!(
            crate::qr_svg::encode_qr_matrix_with_ec(qr_uri.as_bytes(), crate::qr_svg::EcLevel::M)
                .is_ok(),
            "compact AirShare QR URI must encode at EcLevel::M"
        );
        let json_adv = serde_json::to_string(&adv).expect("serialize adv");
        assert!(!json_adv.contains('@'));
        assert!(!json_adv.contains(".myc"));
        assert!(!json_adv.contains("root_id"));

        // Compact QR URI roundtrip + ek_pin verification + SAS tampering rejection.
        let mut decoded = decode_airshare_qr_uri(&qr_uri).expect("decode qr");
        assert!(decoded.ephemeral_kem_ek.is_empty());
        assert_eq!(decoded.session_id, adv.session_id);
        assert_eq!(decoded.ek_pin, adv.ek_pin);
        assert_eq!(decoded.sas_code, adv.sas_code);
        assert_eq!(decoded.opened_unix_s, adv.opened_unix_s);
        assert_eq!(decoded.expires_unix_s, adv.expires_unix_s);
        assert_eq!(decoded.bearer_hints, adv.bearer_hints);
        let fetched_ek = receiver
            .active_window_kem_ek(&decoded.session_id, t0 + 1)
            .expect("active window kem ek");
        assert!(verify_fetched_kem_ek(&decoded.ek_pin, &fetched_ek));
        let mut wrong_ek = fetched_ek.clone();
        wrong_ek[0] ^= 0xFF;
        assert!(!verify_fetched_kem_ek(&decoded.ek_pin, &wrong_ek));
        assert!(!verify_fetched_kem_ek(&[0u8; 32], &fetched_ek));
        decoded.ephemeral_kem_ek = fetched_ek;

        let mut forged = adv.clone();
        forged.sas_code = AirShareSasCode("Forged Owl · 0000".into());
        let forged_uri = encode_airshare_qr_uri(&forged);
        assert!(decode_airshare_qr_uri(&forged_uri).is_err());

        // Offer item sealed with Suite 0x03 ML-KEM-1024.
        let item = BaoOfferItem {
            cid: [0xAB; 32],
            bao_root: [0xCD; 32],
            k_media: [0xEF; 32],
            mime: "image/webp".into(),
            byte_len: 128_000,
            title_hint: "field-notes.webp".into(),
        };

        // Expired window MUST be rejected on both sender and receiver.
        assert!(
            sender
                .create_offer(&decoded, vec![item.clone()], Vec::new(), t0 + 300)
                .is_err()
        );

        let offer_env = sender
            .create_offer(
                &decoded,
                vec![item.clone()],
                vec![AirShareBearerHint::BleL2cap { psm: 192, ble_id: 0x5566 }],
                t0 + 10,
            )
            .expect("create Suite 0x03 offer");
        assert!(receiver.receive_offer(&offer_env, t0 + 301).is_err());

        // Re-open fresh window and run full Offer -> Pending -> Accept(EphemeralHotspot) -> OpenAccept.
        let adv2 = receiver.open_receive_window(t0 + 400);
        let offer_env2 = sender
            .create_offer(&adv2, vec![item], Vec::new(), t0 + 410)
            .expect("create offer 2");
        let pending = receiver
            .receive_offer(&offer_env2, t0 + 415)
            .expect("receive offer");
        assert_eq!(pending.item_count, 1);
        assert_eq!(pending.total_bytes, 128_000);
        assert_eq!(pending.mime_types, vec!["image/webp".to_string()]);
        assert_eq!(pending.sas_code, adv2.sas_code);

        let hotspot = AirShareBearerHint::EphemeralHotspot {
            ssid: "MyceliumDrop-9A4F".into(),
            passphrase: "correct-ephemeral-secret".into(),
            gateway_addr: "192.168.49.1:42819".into(),
        };
        let accept_env = receiver
            .accept_offer(pending.transfer_id, Some(hotspot.clone()))
            .expect("accept offer");
        // Verify hotspot passphrase is NEVER exposed in plaintext inside the accept envelope.
        assert!(
            !accept_env
                .sealed_accept_ciphertext
                .windows(b"correct-ephemeral-secret".len())
                .any(|w| w == b"correct-ephemeral-secret")
        );

        let opened = sender
            .open_accept_envelope(&accept_env)
            .expect("sender opens Suite 0x03 accept envelope");
        assert!(opened.accepted);
        assert_eq!(opened.upgraded_bearer, Some(hotspot));

        // Decline path removes pending offer cleanly.
        let offer_env3 = sender
            .create_offer(
                &adv2,
                vec![BaoOfferItem {
                    cid: [0x11; 32],
                    bao_root: [0x22; 32],
                    k_media: [0x33; 32],
                    mime: "application/pdf".into(),
                    byte_len: 4_096,
                    title_hint: "doc.pdf".into(),
                }],
                Vec::new(),
                t0 + 420,
            )
            .expect("create offer 3");
        let pending3 = receiver.receive_offer(&offer_env3, t0 + 421).expect("receive 3");
        assert!(receiver.decline_offer(pending3.transfer_id));
        assert!(receiver.accept_offer(pending3.transfer_id, None).is_err());
    }

    #[test]
    fn airshare_bearer_ladder_follows_exact_priority_order() {
        let lan_l = AirShareBearerHint::LanUdp { addr: "192.168.1.10:42819".into() };
        let lan_r = AirShareBearerHint::LanUdp { addr: "192.168.1.20:42819".into() };
        let nan_l = AirShareBearerHint::WifiAwareNan { service_id: [1; 6] };
        let nan_r = AirShareBearerHint::WifiAwareNan { service_id: [2; 6] };
        let awdl_l = AirShareBearerHint::MultipeerAwdl { peer_token: "apple-a".into() };
        let awdl_r = AirShareBearerHint::MultipeerAwdl { peer_token: "apple-b".into() };
        let hs_l = AirShareBearerHint::EphemeralHotspot {
            ssid: "s1".into(),
            passphrase: "p1".into(),
            gateway_addr: "192.168.49.1:42819".into(),
        };
        let hs_r = AirShareBearerHint::EphemeralHotspot {
            ssid: "s2".into(),
            passphrase: "p2".into(),
            gateway_addr: "192.168.49.1:42819".into(),
        };
        let ble_l = AirShareBearerHint::BleL2cap { psm: 192, ble_id: 1 };
        let ble_r = AirShareBearerHint::BleL2cap { psm: 192, ble_id: 2 };

        // 1. LanUdp beats everything.
        assert_eq!(
            select_best_bearer_ladder(&[ble_l.clone(), nan_l.clone(), lan_l], &[ble_r.clone(), lan_r.clone()]),
            lan_r
        );
        // 2. WifiAwareNan / MultipeerAwdl beat EphemeralHotspot & BleL2cap.
        assert_eq!(
            select_best_bearer_ladder(&[ble_l.clone(), hs_l.clone(), nan_l.clone()], &[ble_r.clone(), hs_r.clone(), nan_r.clone()]),
            nan_r
        );
        assert_eq!(
            select_best_bearer_ladder(&[ble_l.clone(), awdl_l], &[ble_r.clone(), hs_r.clone(), awdl_r.clone()]),
            awdl_r
        );
        // 3. Cross-platform Android (NAN) <-> iOS (AWDL) falls back to shared EphemeralHotspot.
        assert_eq!(
            select_best_bearer_ladder(&[nan_l, hs_l, ble_l.clone()], &[awdl_r, hs_r.clone(), ble_r.clone()]),
            hs_r
        );
        // 4. BLE-only peer falls back to BleL2cap.
        assert_eq!(
            select_best_bearer_ladder(&[ble_l], &[lan_r, ble_r.clone()]),
            ble_r
        );
    }

    #[test]
    fn osmotic_eager_push_threshold_is_smooth_and_monotonic_without_step_cliffs() {
        // Small photo in 2-person DM over fast LAN/Wi-Fi with low pressure -> eager push.
        assert!(should_eager_push_media(120_000, 2, 60_000, 4_000));
        // Same photo in 100-person group -> lazy pull (fanout-weighted osmotic cost exceeds capacitance).
        assert!(!should_eager_push_media(200_000, 100, 60_000, 4_000));
        // Zero conductance or extreme cache pressure -> strictly lazy pull.
        assert!(!should_eager_push_media(1_024, 1, 0, 0));
        assert!(!should_eager_push_media(500_000, 2, 60_000, 65_000));
        // Slow BLE link pushes tiny preview eagerly, pulls large media lazily.
        assert!(!should_eager_push_media(500_000, 2, 4_000, 0));

        // Verify smooth monotonicity across population (no arbitrary jump at N=50).
        let mut switched_to_lazy = false;
        for pop in 1..=120usize {
            let eager = should_eager_push_media(100_000, pop, 50_000, 5_000);
            if switched_to_lazy {
                assert!(!eager, "non-monotonic eager push flip at population={pop}");
            } else if !eager {
                switched_to_lazy = true;
            }
        }
        assert!(switched_to_lazy);
    }

    #[test]
    fn airshare_open_accept_survives_unauthenticated_spoof_and_enforces_expiry() {
        let t0 = 1_770_000_000u64;
        let mut rx = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(120));
        let mut tx = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(120));
        let adv = rx.open_receive_window(t0);
        let item = BaoOfferItem {
            cid: [0x71; 32],
            bao_root: [0x72; 32],
            k_media: [0x73; 32],
            mime: "image/webp".into(),
            byte_len: 16_384,
            title_hint: "spoof-resilient.webp".into(),
        };
        let offer = tx.create_offer(&adv, vec![item.clone()], Vec::new(), t0 + 5).unwrap();
        let pending = rx.receive_offer(&offer, t0 + 6).unwrap();
        let valid_accept = rx.accept_offer_at(pending.transfer_id, None, t0 + 10).unwrap();

        // 1-packet spoof attempts (wrong session_id AND forged AEAD ciphertext) MUST NOT evict the outbound offer!
        let mut bad_sid = valid_accept.clone();
        bad_sid.session_id[0] ^= 0xFF;
        assert!(tx.open_accept_envelope_at(&bad_sid, t0 + 11).is_err());

        let mut bad_ct = valid_accept.clone();
        bad_ct.sealed_accept_ciphertext[0] ^= 0xAA;
        assert!(tx.open_accept_envelope_at(&bad_ct, t0 + 12).is_err());

        // Authentic accept envelope still succeeds afterwards, then replay fails.
        let opened = tx.open_accept_envelope_at(&valid_accept, t0 + 13).unwrap();
        assert!(opened.accepted);
        assert!(tx.open_accept_envelope_at(&valid_accept, t0 + 14).is_err());

        // Expired pending offer and expired outbound offer both fail closed.
        let offer_exp = tx.create_offer(&adv, vec![item], Vec::new(), t0 + 20).unwrap();
        let pending_exp = rx.receive_offer(&offer_exp, t0 + 21).unwrap();
        assert!(rx.accept_offer_at(pending_exp.transfer_id, None, adv.expires_unix_s).is_err());
        let expired_env = AirShareAcceptEnvelope {
            session_id: adv.session_id,
            transfer_id: offer_exp.transfer_id,
            nonce: [0u8; 24],
            sealed_accept_ciphertext: vec![0u8; 32],
        };
        assert!(tx.open_accept_envelope_at(&expired_env, adv.expires_unix_s).is_err());
    }

    #[test]
    fn bao_transfer_engine_enforces_inbound_64_outbound_128_session_caps_and_indicted_bao_root_zeroization() {
        let mut sender = BaoTransferEngine::new();
        let mut receiver = BaoTransferEngine::new();
        let k_media = [0x5Cu8; 32];

        // 1. Flood 140 outbound sliced blobs (> MAX_BAO_OUTBOUND_SESSIONS = 128) and verify
        //    the outbound table strictly caps at 128 slots by evicting the oldest FIFO sessions!
        let mut out_items = Vec::new();
        for idx in 0..140u16 {
            let mut tid_raw = [0u8; 16];
            tid_raw[..2].copy_from_slice(&idx.to_be_bytes());
            let tid = TransferId(tid_raw);
            let payload: Vec<u8> = (0..4_096usize)
                .map(|b| (((b + usize::from(idx)) * 17) & 0xFF) as u8)
                .collect();
            let cid = compute_cas_cid("application/octet-stream", &payload);
            let (item, slices) = sender
                .slice_blob_to_chunks(tid, cid, &payload, k_media)
                .expect("slice bounded outbound blob");
            out_items.push((tid, cid, item, slices));
        }
        {
            let tables = sender.tables.lock().unwrap();
            assert!(tables.outbound.len() <= MAX_BAO_OUTBOUND_SESSIONS);
            assert_eq!(tables.outbound.len(), MAX_BAO_OUTBOUND_SESSIONS);
        }
        // Oldest 12 sessions (0..12) were evicted cleanly; newest sessions (12..140) remain retrievable.
        assert!(sender.outbound_slices_for_transfer(out_items[0].0).is_empty());
        assert!(!sender.outbound_slices_for_transfer(out_items[139].0).is_empty());

        // 2. Flood 76 inbound transfer descriptors (> MAX_BAO_INBOUND_SESSIONS = 64) and verify
        //    the inbound table strictly caps at 64 slots!
        for (tid, _, item, _) in out_items.iter().skip(64).take(76) {
            receiver
                .begin_inbound_transfer(BaoOfferDescriptor {
                    transfer_id: *tid,
                    items: vec![item.clone()],
                })
                .expect("begin bounded inbound transfer");
        }
        {
            let tables = receiver.tables.lock().unwrap();
            assert!(tables.inbound.len() <= MAX_BAO_INBOUND_SESSIONS);
            assert_eq!(tables.inbound.len(), MAX_BAO_INBOUND_SESSIONS);
        }

        // 3. Mid-flight `abort_and_zeroize_bao_roots` on an active multi-chunk transfer:
        //    - Immediately aborts and zeroizes both sender outbound slices and receiver partial inbound chunks!
        //    - Permanently blocks subsequent `ingest_verified_chunk`, `begin_inbound_transfer`, and `slice_blob_to_chunks`
        //      carrying that indicted `bao_root`!
        let multi_payload: Vec<u8> = (0..40_000usize).map(|i| ((i * 41 + 3) & 0xFF) as u8).collect();
        let multi_cid = compute_cas_cid("image/webp", &multi_payload);
        let multi_tid = TransferId([0xEE; 16]);
        let (multi_item, multi_slices) = sender
            .slice_blob_to_chunks(multi_tid, multi_cid, &multi_payload, k_media)
            .expect("slice multi-chunk target");
        let indicted_root = multi_item.bao_root;
        assert_eq!(multi_slices.len(), 3);

        receiver
            .begin_inbound_transfer(BaoOfferDescriptor {
                transfer_id: multi_tid,
                items: vec![multi_item.clone()],
            })
            .expect("begin multi-chunk inbound");
        // Ingest chunk 0 so partial verified bytes reside in receiver RAM.
        let p0 = receiver.ingest_verified_chunk(&multi_slices[0]).expect("ingest chunk 0 before indictment");
        assert_eq!(p0.received_chunks, 1);

        // Zero BaoRoot `[0u8; 32]` is a no-op.
        assert_eq!(sender.abort_and_zeroize_bao_roots(&[[0u8; 32]]), 0);
        assert_eq!(receiver.abort_and_zeroize_bao_roots(&[[0u8; 32]]), 0);

        // Indict `indicted_root` on both engines!
        assert_eq!(sender.abort_and_zeroize_bao_roots(&[indicted_root]), 1);
        assert_eq!(receiver.abort_and_zeroize_bao_roots(&[indicted_root]), 1);
        assert!(sender.outbound_slices_for_transfer(multi_tid).is_empty());
        assert!(receiver.missing_chunk_indices(multi_tid, multi_cid).is_empty());

        // Subsequent chunk 1 ingestion, finalization, or new offer with `indicted_root` MUST fail closed!
        assert!(receiver.ingest_verified_chunk(&multi_slices[1]).is_err());
        assert!(receiver.finalize_verified_item(multi_tid, multi_cid).is_err());
        assert!(
            receiver
                .begin_inbound_transfer(BaoOfferDescriptor {
                    transfer_id: TransferId([0xEF; 16]),
                    items: vec![multi_item],
                })
                .is_err(),
            "begin_inbound_transfer must reject indicted BaoRoot"
        );
        assert!(
            sender
                .slice_blob_to_chunks(TransferId([0xF0; 16]), multi_cid, &multi_payload, k_media)
                .is_err(),
            "slice_blob_to_chunks must reject payload hashing to an indicted BaoRoot"
        );
    }

    #[test]
    fn airshare_session_manager_enforces_8_window_32_offer_bounds_and_qr_trimming_preserves_relay_bridge() {
        let mut rx = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(300));
        let mut tx = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(300));
        let t0 = 1_780_000_000u64;

        // 1. Opening 12 receive windows (> MAX_AIRSHARE_RECEIVE_WINDOWS = 8) strictly bounds `receive_windows <= 8`
        //    and evicts the oldest 4 windows in deterministic sequence order!
        let mut windows = Vec::new();
        for idx in 0..12u64 {
            let adv = rx.open_receive_window(t0 + idx);
            windows.push(adv);
            assert!(rx.receive_windows.len() <= MAX_AIRSHARE_RECEIVE_WINDOWS);
        }
        assert_eq!(rx.receive_windows.len(), MAX_AIRSHARE_RECEIVE_WINDOWS);
        for old_w in &windows[..4] {
            assert!(rx.active_window_kem_ek(&old_w.session_id, t0 + 15).is_none());
        }
        for live_w in &windows[4..] {
            assert!(rx.active_window_kem_ek(&live_w.session_id, t0 + 15).is_some());
        }

        // 2. Flooding 40 offers against the newest active window strictly bounds BOTH `tx.outbound_offers <= 32`
        //    (`MAX_AIRSHARE_OUTBOUND_OFFERS`) and `rx.pending_offers <= 32` (`MAX_AIRSHARE_PENDING_OFFERS`)!
        let active_adv = windows.last().unwrap().clone();
        let mut envelopes = Vec::new();
        for idx in 0..40u16 {
            let mut tid_raw = [0u8; 16];
            tid_raw[0] = 0x99;
            tid_raw[14..16].copy_from_slice(&idx.to_be_bytes());
            let item = BaoOfferItem {
                cid: [idx as u8; 32],
                bao_root: [(idx as u8).wrapping_add(1); 32],
                k_media: [0x44; 32],
                mime: "image/webp".into(),
                byte_len: 8_192 + u64::from(idx),
                title_hint: format!("photo-{idx}.webp"),
            };
            let env = tx
                .create_offer_with_id(TransferId(tid_raw), &active_adv, vec![item], Vec::new(), t0 + 20)
                .expect("create bounded AirShare offer");
            assert!(tx.outbound_offers.len() <= MAX_AIRSHARE_OUTBOUND_OFFERS);
            let _ = rx.receive_offer(&env, t0 + 21).expect("receive bounded AirShare offer");
            assert!(rx.pending_offers.len() <= MAX_AIRSHARE_PENDING_OFFERS);
            envelopes.push(env);
        }
        assert_eq!(tx.outbound_offers.len(), MAX_AIRSHARE_OUTBOUND_OFFERS);
        assert_eq!(rx.pending_offers.len(), MAX_AIRSHARE_PENDING_OFFERS);
        // Oldest 8 offers were evicted cleanly; newest offer can still be accepted & opened, or cancelled.
        assert!(rx.accept_offer_at(envelopes[0].transfer_id, None, t0 + 25).is_err());
        let newest_tid = envelopes.last().unwrap().transfer_id;
        assert!(tx.cancel_outbound_offer(envelopes[38].transfer_id));
        assert!(!tx.cancel_outbound_offer(envelopes[38].transfer_id));
        let acc_newest = rx.accept_offer_at(newest_tid, None, t0 + 25).expect("accept newest offer");
        let opened_newest = tx.open_accept_envelope_at(&acc_newest, t0 + 26).expect("open newest accept");
        assert!(opened_newest.accepted);

        // 3. Compact QR URI budget enforcement (`<= 380 B`): even when stuffed with 16 verbose LAN/AWDL hints
        //    followed by a trailing `RelayBridge`, `encode_airshare_qr_uri` trims hints to stay `<= 380 B`
        //    while guaranteeing the `RelayBridge` survives for cross-NAT fallback!
        let mut many_hints: Vec<AirShareBearerHint> = (0..16u8)
            .map(|i| AirShareBearerHint::LanUdp {
                addr: format!("[2001:db8:85a3:0000:0000:8a2e:0370:73{:02x}]:42819", i),
            })
            .collect();
        let relay_hint = AirShareBearerHint::RelayBridge {
            spec: "203.0.113.77:42819#RelayKeyAbc123".into(),
        };
        many_hints.push(relay_hint.clone());
        let crowded_adv = rx.open_receive_window_with_bearers(t0 + 30, many_hints);
        let qr = encode_airshare_qr_uri(&crowded_adv);
        assert!(
            qr.len() <= MAX_COMPACT_AIRSHARE_QR_URI_BYTES,
            "crowded AirShare QR URI len {} exceeded {} B ceiling",
            qr.len(),
            MAX_COMPACT_AIRSHARE_QR_URI_BYTES
        );
        let decoded_crowded = decode_airshare_qr_uri(&qr).expect("decode trimmed crowded QR");
        assert!(
            decoded_crowded.bearer_hints.contains(&relay_hint),
            "compact QR trimming must preserve at least one RelayBridge hint: {:?}",
            decoded_crowded.bearer_hints
        );
    }
}
