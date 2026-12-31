// SPDX-License-Identifier: AGPL-3.0-or-later
//! Application-agnostic Factorized-6NF Relational-Lattice, Leapfrog Galloping Join,
//! and Micro-DBSP Z-Set Engine (`mycelium-data::relational`).
//!
//! This module contains zero application-specific (social/messaging/event) schema logic.
//! Callers register numeric `AttrTag(u16)` attributes with Verus-verified lattice join laws,
//! ingest opaque CBOR payloads with typed foreign-key `RelEdgeRef` edges, and execute
//! $O(\log N + k)$ covering-index queries, Worst-Case Optimal Leapfrog galloping joins,
//! total Left-Outer-Joins, and incremental $\mathbb{Z}$-set accumulators.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::sync::Arc;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{DataError, cbor_decode, cbor_encode};
use crate::verified_frontier_data::{CAPSULE_JOIN_ACCEPT_REMOTE, CAPSULE_JOIN_KEEP_LOCAL};
pub use crate::verified_frontier_data::{
    AuthorizedTombstoneOwnerWitness, MAX_REL_ATTR_LAWS, MAX_REL_CID_REFCOUNTS,
    MAX_REL_DOMINATED_ENTITIES, MAX_REL_INDICTED_ENTITIES, MAX_REL_STORE_RECORDS,
    MAX_REL_TOMBSTONE_AUTHORS_PER_ENTITY, MAX_ZSET_ABS_WEIGHT, REL_LATTICE_ABSORBING_TOMBSTONE,
    REL_LATTICE_IMMUTABLE, REL_LATTICE_LWW_HLC, REL_LATTICE_MONOTONIC_MAX_U64,
    TOMBSTONE_AUTHORITY_AUTHORITATIVE, TOMBSTONE_AUTHORITY_UNVERIFIED,
    VerifiedRelStoreSemilattice, gallop_midpoint_index, zset_coalesce_weights,
    zset_crossed_positive_threshold,
};

/// 4-byte binary wire magic identifying a Factorized-6NF relational tuple envelope.
pub const REL_WIRE_MAGIC: &[u8; 4] = b"MYR5";
/// Wire flag indicating raw uncompressed CBOR payload following the 5-byte header.
pub const REL_WIRE_FLAG_RAW_CBOR: u8 = 0x00;
/// Wire flag indicating zstd-compressed CBOR payload following the 5-byte header.
pub const REL_WIRE_FLAG_COMPRESSED_CBOR: u8 = 0x01;
/// Hard upper bound (16 MiB) on decompressed wire payload size to prevent memory/zip bombs.
pub const MAX_REL_WIRE_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Minimum CBOR byte length before attempting compression.
const REL_WIRE_COMPRESS_MIN_BYTES: usize = 128;

/// Numeric 6NF attribute identifier (application-defined schema namespace).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AttrTag(pub u16);

/// Domain-separated BLAKE3 content-addressed blob identifier (`Cid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Cid(pub [u8; 32]);

impl Cid {
    /// Derives a deterministic, MIME-bound BLAKE3 `Cid` over `(mime, bytes)`.
    #[must_use]
    pub fn from_mime_and_bytes(mime: &str, bytes: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key("mycelium-cas-cid");
        hasher.update(&(mime.len() as u32).to_le_bytes());
        hasher.update(mime.as_bytes());
        hasher.update(bytes);
        Self(*hasher.finalize().as_bytes())
    }
}

/// Typed foreign-key edge classifier indexed in the reverse-FK `VAE` covering index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RelEdgeKind(pub u8);

pub const EDGE_AUTHOR: RelEdgeKind = RelEdgeKind(0);
pub const EDGE_PARENT: RelEdgeKind = RelEdgeKind(1);
pub const EDGE_ROOT: RelEdgeKind = RelEdgeKind(2);
pub const EDGE_QUOTE: RelEdgeKind = RelEdgeKind(3);
pub const EDGE_CHANNEL: RelEdgeKind = RelEdgeKind(4);
pub const EDGE_MENTION: RelEdgeKind = RelEdgeKind(5);
pub const EDGE_MEDIA_CID: RelEdgeKind = RelEdgeKind(6);
pub const EDGE_PEER: RelEdgeKind = RelEdgeKind(7);
pub const EDGE_EVENT: RelEdgeKind = RelEdgeKind(8);
pub const EDGE_GROUP: RelEdgeKind = RelEdgeKind(9);
pub const EDGE_LOCAL_WINDOW: RelEdgeKind = RelEdgeKind(10);
pub const EDGE_VOUCHER: RelEdgeKind = RelEdgeKind(11);
pub const EDGE_CUSTOM_BASE: RelEdgeKind = RelEdgeKind(32);

/// Directed typed foreign-key edge from a fact to a 32-byte target entity or `Cid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RelEdgeRef {
    pub kind: RelEdgeKind,
    pub target: [u8; 32],
}

/// Deterministically derives a 6NF subordinate facet `record_id` from `(attr, primary_key_bytes)`.
#[must_use]
pub fn derive_facet_record_id(attr: AttrTag, primary_key_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("mycelium-6nf-facet-record-id");
    hasher.update(&attr.0.to_le_bytes());
    hasher.update(primary_key_bytes);
    *hasher.finalize().as_bytes()
}

/// Deterministically derives the 6NF `record_id` for a content-addressed blob `Cid`.
#[must_use]
pub fn derive_cas_blob_record_id(cid: &Cid) -> [u8; 32] {
    blake3::derive_key("mycelium-6nf-cas-blob-record-id", &cid.0)
}

/// Encodes `updated` as CBOR while losslessly preserving any unknown CBOR map entries from
/// `prev_cbor` whose keys do not belong to `known_keys` and are not emitted by `updated`.
pub fn cbor_encode_preserving_unknown_map_fields<T: Serialize>(
    prev_cbor: Option<&[u8]>,
    known_keys: &[&str],
    updated: &T,
) -> Result<Vec<u8>, DataError> {
    let Some(prev_bytes) = prev_cbor.filter(|b| !b.is_empty()) else {
        return cbor_encode(updated);
    };
    let mut updated_val =
        ciborium::Value::serialized(updated).map_err(|e| DataError::CborEncode(e.to_string()))?;
    if let (
        Ok(ciborium::Value::Map(prev_entries)),
        ciborium::Value::Map(updated_entries),
    ) = (
        ciborium::from_reader::<ciborium::Value, _>(prev_bytes),
        &mut updated_val,
    ) {
        for (k, v) in prev_entries {
            let is_known_str = matches!(
                &k,
                ciborium::Value::Text(s) if known_keys.contains(&s.as_str())
            );
            let already_emitted = updated_entries.iter().any(|(uk, _)| uk == &k);
            if !is_known_str && !already_emitted {
                updated_entries.push((k, v));
            }
        }
    }
    let mut out = Vec::new();
    ciborium::into_writer(&updated_val, &mut out)
        .map_err(|e| DataError::CborEncode(e.to_string()))?;
    Ok(out)
}

/// Wire & storage tuple envelope for a single Factorized-6NF relational fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelWireFact {
    pub attr: AttrTag,
    pub primary_entity: [u8; 32],
    pub scalar_u64: u64,
    pub edges: Vec<RelEdgeRef>,
    #[serde(with = "serde_bytes")]
    pub value_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lattice_law: Option<u8>,
}

impl RelWireFact {
    /// Constructs a `RelWireFact` by CBOR-encoding a strongly typed value.
    pub fn new_cbor<T: Serialize>(
        attr: AttrTag,
        primary_entity: [u8; 32],
        scalar_u64: u64,
        edges: Vec<RelEdgeRef>,
        value: &T,
    ) -> Result<Self, DataError> {
        let value_bytes = cbor_encode(value)?;
        Ok(Self {
            attr,
            primary_entity,
            scalar_u64,
            edges,
            value_bytes,
            lattice_law: None,
        })
    }

    /// Constructs a `RelWireFact` by CBOR-encoding `value` while preserving any unknown
    /// CBOR map keys from `prev_cbor` not listed in `known_keys`.
    pub fn new_cbor_preserving<T: Serialize>(
        attr: AttrTag,
        primary_entity: [u8; 32],
        scalar_u64: u64,
        edges: Vec<RelEdgeRef>,
        prev_cbor: Option<&[u8]>,
        known_keys: &[&str],
        value: &T,
    ) -> Result<Self, DataError> {
        let value_bytes = cbor_encode_preserving_unknown_map_fields(prev_cbor, known_keys, value)?;
        Ok(Self {
            attr,
            primary_entity,
            scalar_u64,
            edges,
            value_bytes,
            lattice_law: None,
        })
    }

    /// Attaches an explicit forward-compatible lattice merge law (`REL_LATTICE_*`) to this wire fact.
    #[must_use]
    pub fn with_lattice_law(mut self, law: u8) -> Self {
        self.lattice_law = Some(law);
        self
    }

    /// Decodes `value_bytes` as a strongly typed CBOR payload.
    pub fn decode_value<T: DeserializeOwned>(&self) -> Result<T, DataError> {
        cbor_decode(&self.value_bytes)
    }

    /// Encodes this fact into the `MYR5` binary wire envelope (raw or zstd-compressed CBOR).
    pub fn encode_wire(&self) -> Result<Vec<u8>, DataError> {
        let mut raw_cbor = cbor_encode(self)?;
        if raw_cbor.len() > MAX_REL_WIRE_DECOMPRESSED_BYTES {
            let len = raw_cbor.len();
            raw_cbor.zeroize();
            return Err(DataError::Relational(format!(
                "encoded RelWireFact size {len} exceeds max {MAX_REL_WIRE_DECOMPRESSED_BYTES}"
            )));
        }

        let mut out = if raw_cbor.len() >= REL_WIRE_COMPRESS_MIN_BYTES {
            let mut compressed = compress_to_vec(raw_cbor.as_slice(), CompressionLevel::Fastest);
            if compressed.len() < raw_cbor.len() {
                let mut frame = Vec::with_capacity(5 + compressed.len());
                frame.extend_from_slice(REL_WIRE_MAGIC);
                frame.push(REL_WIRE_FLAG_COMPRESSED_CBOR);
                frame.extend_from_slice(&compressed);
                compressed.zeroize();
                frame
            } else {
                compressed.zeroize();
                let mut frame = Vec::with_capacity(5 + raw_cbor.len());
                frame.extend_from_slice(REL_WIRE_MAGIC);
                frame.push(REL_WIRE_FLAG_RAW_CBOR);
                frame.extend_from_slice(&raw_cbor);
                frame
            }
        } else {
            let mut frame = Vec::with_capacity(5 + raw_cbor.len());
            frame.extend_from_slice(REL_WIRE_MAGIC);
            frame.push(REL_WIRE_FLAG_RAW_CBOR);
            frame.extend_from_slice(&raw_cbor);
            frame
        };

        raw_cbor.zeroize();
        // Ensure capacity does not leak stale bytes in case of future shrinks.
        out.shrink_to_fit();
        Ok(out)
    }

    /// Decodes a `MYR5` binary wire envelope with strict 16 MiB anti-zip-bomb bounds.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, DataError> {
        if bytes.len() < 5 || &bytes[..4] != REL_WIRE_MAGIC {
            return Err(DataError::Relational(
                "invalid RelWireFact header: expected MYR5 magic and flag byte".into(),
            ));
        }
        let flag = bytes[4];
        let payload = &bytes[5..];
        match flag {
            REL_WIRE_FLAG_RAW_CBOR => {
                if payload.len() > MAX_REL_WIRE_DECOMPRESSED_BYTES {
                    return Err(DataError::Relational(format!(
                        "raw RelWireFact payload size {} exceeds max {MAX_REL_WIRE_DECOMPRESSED_BYTES}",
                        payload.len()
                    )));
                }
                cbor_decode(payload)
            }
            REL_WIRE_FLAG_COMPRESSED_CBOR => {
                let mut decoder = StreamingDecoder::new(Cursor::new(payload)).map_err(|e| {
                    DataError::Relational(format!("RelWireFact zstd init failed: {e}"))
                })?;
                let mut cbor = Vec::new();
                let mut scratch = [0u8; 4_096];
                loop {
                    let read_res = decoder.read(&mut scratch);
                    let n = match read_res {
                        Ok(n) => n,
                        Err(e) => {
                            scratch.zeroize();
                            cbor.zeroize();
                            return Err(DataError::Relational(format!(
                                "RelWireFact zstd read failed: {e}"
                            )));
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    if cbor.len().saturating_add(n) > MAX_REL_WIRE_DECOMPRESSED_BYTES {
                        scratch.zeroize();
                        cbor.zeroize();
                        return Err(DataError::Relational(format!(
                            "decompressed RelWireFact exceeds max {MAX_REL_WIRE_DECOMPRESSED_BYTES} bytes"
                        )));
                    }
                    cbor.extend_from_slice(&scratch[..n]);
                }
                scratch.zeroize();
                let decoded = cbor_decode(&cbor);
                cbor.zeroize();
                decoded
            }
            other => Err(DataError::Relational(format!(
                "unsupported RelWireFact compression flag 0x{other:02x}"
            ))),
        }
    }
}

/// Immutable in-memory projection of a stored relational fact (zero-copy `Arc<[u8]>` payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRelFact {
    pub scope_id: [u8; 32],
    pub record_id: [u8; 32],
    pub primary_entity: [u8; 32],
    pub attr: AttrTag,
    pub author_root: [u8; 32],
    pub hlc_ms: u64,
    pub hlc_logical: u32,
    pub scalar_u64: u64,
    pub is_tombstone: bool,
    pub tiebreak: u64,
    pub edges: Vec<RelEdgeRef>,
    pub value_bytes: Arc<[u8]>,
}

impl StoredRelFact {
    /// Decodes the stored CBOR `value_bytes` payload into a concrete Rust type `T`.
    pub fn decode_value<T: DeserializeOwned>(&self) -> Result<T, DataError> {
        cbor_decode(&self.value_bytes)
    }
}

impl Drop for StoredRelFact {
    fn drop(&mut self) {
        if let Some(bytes) = Arc::get_mut(&mut self.value_bytes) {
            bytes.zeroize();
        }
    }
}

/// Incremental Micro-DBSP $\mathbb{Z}$-set delta emitted on every live fact insertion (`+1`)
/// or retraction (`-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelZDelta {
    pub weight: i64,
    pub fact: StoredRelFact,
}

/// Outcome of applying or purging a record/entity in `SpacetimeRelStore`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelApplyOutcome {
    pub accepted: bool,
    pub entity_dominated: bool,
    pub deltas: Vec<RelZDelta>,
    pub orphaned_cids: Vec<Cid>,
}

/// Authority posture of an entity-anchor tombstone tracked in `SpacetimeRelStore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TombstoneAuthority {
    /// Tombstone arrived out-of-order before any live anchor existed and without pre-verified
    /// cross-author authority; it cannot drop other authors' subordinate facets until verified
    /// against the entity's anchor.
    Unverified,
    /// Tombstone has been verified against the entity's live anchor author, an authorized
    /// dual-authority owner, or a finalized tribunal indictment.
    Authoritative,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DominatedTombstoneEntry {
    hlc_ms: u64,
    hlc_logical: u32,
    tiebreak: u64,
    scope_id: [u8; 32],
    attr: AttrTag,
    authority: TombstoneAuthority,
}

type RecordKey = ([u8; 32], [u8; 32]);
type EavKey = ([u8; 32], AttrTag, [u8; 32], [u8; 32]);
type AveKey = (AttrTag, [u8; 32], [u8; 32], [u8; 32]);
type VaeKey = ([u8; 32], RelEdgeKind, AttrTag, [u8; 32], [u8; 32], [u8; 32]);
type TeaKey = ([u8; 32], u64, u32, [u8; 32], AttrTag);
type TombstoneAuthorMap = BTreeMap<[u8; 32], DominatedTombstoneEntry>;

/// Schema-agnostic Factorized-6NF Relational-Lattice store with 4 covering indexes (`EAV`, `AVE`,
/// `VAE`, `TEA`), Willow-style entity tombstone dominance, automatic `EDGE_MEDIA_CID` refcounting,
/// and finite Verus-verified capacity bounds ([`VerifiedRelStoreSemilattice`]).
#[derive(Debug)]
pub struct SpacetimeRelStore {
    attr_laws: BTreeMap<AttrTag, u8>,
    records: BTreeMap<RecordKey, StoredRelFact>,
    eav: BTreeSet<EavKey>,
    ave: BTreeSet<AveKey>,
    vae: BTreeSet<VaeKey>,
    tea: BTreeSet<TeaKey>,
    dominated_entities: BTreeMap<[u8; 32], TombstoneAuthorMap>,
    indicted_entities: BTreeSet<[u8; 32]>,
    cid_refcounts: BTreeMap<Cid, usize>,
    semilattice: VerifiedRelStoreSemilattice,
}

impl Default for SpacetimeRelStore {
    fn default() -> Self {
        Self {
            attr_laws: BTreeMap::new(),
            records: BTreeMap::new(),
            eav: BTreeSet::new(),
            ave: BTreeSet::new(),
            vae: BTreeSet::new(),
            tea: BTreeSet::new(),
            dominated_entities: BTreeMap::new(),
            indicted_entities: BTreeSet::new(),
            cid_refcounts: BTreeMap::new(),
            semilattice: VerifiedRelStoreSemilattice::new(),
        }
    }
}

impl Clone for SpacetimeRelStore {
    fn clone(&self) -> Self {
        let semilattice = VerifiedRelStoreSemilattice::from_verified_snapshot(
            self.records.len(),
            self.eav.len(),
            self.ave.len(),
            self.tea.len(),
            self.dominated_entities.len(),
            self.indicted_entities.len(),
            self.cid_refcounts.len(),
            self.semilattice.mutation_seq(),
        )
        .unwrap_or_else(VerifiedRelStoreSemilattice::new);
        Self {
            attr_laws: self.attr_laws.clone(),
            records: self.records.clone(),
            eav: self.eav.clone(),
            ave: self.ave.clone(),
            vae: self.vae.clone(),
            tea: self.tea.clone(),
            dominated_entities: self.dominated_entities.clone(),
            indicted_entities: self.indicted_entities.clone(),
            cid_refcounts: self.cid_refcounts.clone(),
            semilattice,
        }
    }
}

impl PartialEq for SpacetimeRelStore {
    fn eq(&self, other: &Self) -> bool {
        self.attr_laws == other.attr_laws
            && self.records == other.records
            && self.eav == other.eav
            && self.ave == other.ave
            && self.vae == other.vae
            && self.tea == other.tea
            && self.dominated_entities == other.dominated_entities
            && self.indicted_entities == other.indicted_entities
            && self.cid_refcounts == other.cid_refcounts
    }
}

impl Eq for SpacetimeRelStore {}

impl SpacetimeRelStore {
    /// Creates an empty relational store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Monotonically increasing counter incremented on every accepted local mutation.
    #[inline]
    #[must_use]
    pub const fn mutation_seq(&self) -> u64 {
        self.semilattice.mutation_seq()
    }

    /// Verifies Law I (`wf`) on the embedded [`VerifiedRelStoreSemilattice`] and cross-checks
    /// exact 4-index (`EAV`/`AVE`/`VAE`/`TEA`) and `cid_refcounts` cardinalities.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.semilattice.wf()
            && self.attr_laws.len() <= MAX_REL_ATTR_LAWS
            && self.records.len() == self.semilattice.record_count()
            && self.eav.len() == self.semilattice.live_count()
            && self.ave.len() == self.semilattice.live_count()
            && self.tea.len() == self.semilattice.live_count()
            && self.records.len() - self.eav.len() == self.semilattice.tombstone_count()
            && self.dominated_entities.len() == self.semilattice.dominated_entity_count()
            && self.indicted_entities.len() == self.semilattice.indicted_entity_count()
            && self.cid_refcounts.len() == self.semilattice.cid_refcount_entries()
    }

    /// Registers the lattice join law (`REL_LATTICE_*`) for an attribute tag.
    /// Unregistered attributes default to `REL_LATTICE_LWW_HLC`.
    pub fn register_attr(&mut self, attr: AttrTag, law: u8) {
        let normalized = VerifiedRelStoreSemilattice::resolve_effective_law(false, 0, true, law);
        if self.attr_laws.contains_key(&attr) || self.attr_laws.len() < MAX_REL_ATTR_LAWS {
            self.attr_laws.insert(attr, normalized);
        } else if let Some(&evict_tag) = self.attr_laws.keys().next_back() {
            self.attr_laws.remove(&evict_tag);
            self.attr_laws.insert(attr, normalized);
        }
    }

    /// Returns the registered lattice join law for `attr` (default `REL_LATTICE_LWW_HLC`).
    #[must_use]
    pub fn attr_law(&self, attr: AttrTag) -> u8 {
        self.effective_attr_law(attr, None)
    }

    /// Resolves the effective lattice join law for `(attr, wire_law)` via the Verus-verified
    /// [`VerifiedRelStoreSemilattice::resolve_effective_law`] kernel.
    #[must_use]
    pub fn effective_attr_law(&self, attr: AttrTag, wire_law: Option<u8>) -> u8 {
        let (has_registered, registered_law) = match self.attr_laws.get(&attr) {
            Some(&law) => (true, law),
            None => (false, REL_LATTICE_LWW_HLC),
        };
        let (has_wire_law, w_law) = match wire_law {
            Some(law) => (true, law),
            None => (false, REL_LATTICE_LWW_HLC),
        };
        VerifiedRelStoreSemilattice::resolve_effective_law(
            has_registered,
            registered_law,
            has_wire_law,
            w_law,
        )
    }

    /// Total records tracked (live facts + tombstones).
    #[must_use]
    pub fn len_records(&self) -> usize {
        self.records.len()
    }

    /// Total live (non-tombstone) facts currently indexed.
    #[must_use]
    pub fn len_live(&self) -> usize {
        self.eav.len()
    }

    /// Returns `true` if no records are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Fetches a stored record (live or tombstone) by `(scope_id, record_id)`.
    #[must_use]
    pub fn get_record(&self, scope_id: &[u8; 32], record_id: &[u8; 32]) -> Option<&StoredRelFact> {
        self.records.get(&(*scope_id, *record_id))
    }

    /// Returns all live facts for `primary_entity` across all attributes (`EAV` index).
    #[must_use]
    pub fn entity_facts(&self, primary_entity: &[u8; 32]) -> Vec<&StoredRelFact> {
        let lo = (*primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
        let hi = (*primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
        self.eav
            .range(lo..=hi)
            .filter_map(|&(_, _, scope, rec)| self.records.get(&(scope, rec)))
            .collect()
    }

    /// Returns all live facts for `(primary_entity, attr)` (`EAV` index).
    #[must_use]
    pub fn entity_attr_facts(&self, primary_entity: &[u8; 32], attr: AttrTag) -> Vec<&StoredRelFact> {
        let lo = (*primary_entity, attr, [0u8; 32], [0u8; 32]);
        let hi = (*primary_entity, attr, [0xFFu8; 32], [0xFFu8; 32]);
        self.eav
            .range(lo..=hi)
            .filter_map(|&(_, _, scope, rec)| self.records.get(&(scope, rec)))
            .collect()
    }

    /// Returns the first live fact for `(primary_entity, attr)` in $O(\log N)$ (`EAV` index).
    #[must_use]
    pub fn first_entity_attr_fact(
        &self,
        primary_entity: &[u8; 32],
        attr: AttrTag,
    ) -> Option<&StoredRelFact> {
        let lo = (*primary_entity, attr, [0u8; 32], [0u8; 32]);
        let hi = (*primary_entity, attr, [0xFFu8; 32], [0xFFu8; 32]);
        self.eav
            .range(lo..=hi)
            .next()
            .and_then(|&(_, _, scope, rec)| self.records.get(&(scope, rec)))
    }

    /// Returns all live facts carrying `attr` across all entities (`AVE` index).
    #[must_use]
    pub fn attr_facts(&self, attr: AttrTag) -> Vec<&StoredRelFact> {
        let lo = (attr, [0u8; 32], [0u8; 32], [0u8; 32]);
        let hi = (attr, [0xFFu8; 32], [0xFFu8; 32], [0xFFu8; 32]);
        self.ave
            .range(lo..=hi)
            .filter_map(|&(_, _, scope, rec)| self.records.get(&(scope, rec)))
            .collect()
    }

    /// Returns all live facts with a foreign-key edge `(edge_kind -> target_id)`, optionally
    /// filtered by `attr`, in $O(\log N + k)$ (`VAE` reverse-FK index).
    #[must_use]
    pub fn reverse_fk_facts(
        &self,
        target_id: &[u8; 32],
        edge_kind: RelEdgeKind,
        attr: Option<AttrTag>,
    ) -> Vec<&StoredRelFact> {
        let (attr_lo, attr_hi) = match attr {
            Some(a) => (a, a),
            None => (AttrTag(0), AttrTag(u16::MAX)),
        };
        let lo = (*target_id, edge_kind, attr_lo, [0u8; 32], [0u8; 32], [0u8; 32]);
        let hi = (*target_id, edge_kind, attr_hi, [0xFFu8; 32], [0xFFu8; 32], [0xFFu8; 32]);
        self.vae
            .range(lo..=hi)
            .filter_map(|&(_, _, _, _, scope, rec)| self.records.get(&(scope, rec)))
            .collect()
    }

    /// Counts live facts with a foreign-key edge `(edge_kind -> target_id)` without allocation.
    #[must_use]
    pub fn count_reverse_fk(
        &self,
        target_id: &[u8; 32],
        edge_kind: RelEdgeKind,
        attr: Option<AttrTag>,
    ) -> usize {
        let (attr_lo, attr_hi) = match attr {
            Some(a) => (a, a),
            None => (AttrTag(0), AttrTag(u16::MAX)),
        };
        let lo = (*target_id, edge_kind, attr_lo, [0u8; 32], [0u8; 32], [0u8; 32]);
        let hi = (*target_id, edge_kind, attr_hi, [0xFFu8; 32], [0xFFu8; 32], [0xFFu8; 32]);
        self.vae.range(lo..=hi).count()
    }

    /// Returns live facts for `scope_id` in ascending causal `(hlc_ms, hlc_logical, record_id)`
    /// order (`TEA` index), optionally bounded to `limit` items.
    #[must_use]
    pub fn scope_timeline_facts(
        &self,
        scope_id: &[u8; 32],
        limit: Option<usize>,
    ) -> Vec<&StoredRelFact> {
        let lo = (*scope_id, 0u64, 0u32, [0u8; 32], AttrTag(0));
        let hi = (*scope_id, u64::MAX, u32::MAX, [0xFFu8; 32], AttrTag(u16::MAX));
        let iter = self
            .tea
            .range(lo..=hi)
            .filter_map(|&(scope, _, _, rec, _)| self.records.get(&(scope, rec)));
        match limit {
            Some(n) => iter.take(n).collect(),
            None => iter.collect(),
        }
    }

    /// Returns live facts for `scope_id` in descending causal order (newest first), optionally
    /// bounded to `limit` items.
    #[must_use]
    pub fn scope_timeline_facts_desc(
        &self,
        scope_id: &[u8; 32],
        limit: Option<usize>,
    ) -> Vec<&StoredRelFact> {
        let lo = (*scope_id, 0u64, 0u32, [0u8; 32], AttrTag(0));
        let hi = (*scope_id, u64::MAX, u32::MAX, [0xFFu8; 32], AttrTag(u16::MAX));
        let iter = self
            .tea
            .range(lo..=hi)
            .rev()
            .filter_map(|&(scope, _, _, rec, _)| self.records.get(&(scope, rec)));
        match limit {
            Some(n) => iter.take(n).collect(),
            None => iter.collect(),
        }
    }

    /// Returns `true` if `primary_entity` has been permanently annihilated by a finalized
    /// tribunal indictment tombstone.
    #[must_use]
    pub fn is_entity_indicted(&self, primary_entity: &[u8; 32]) -> bool {
        self.indicted_entities.contains(primary_entity)
    }

    /// Returns `true` if `primary_entity` has at least one verified-authoritative anchor tombstone
    /// (or finalized tribunal indictment) and no live anchor.
    #[must_use]
    pub fn has_authoritative_entity_tombstone(&self, primary_entity: &[u8; 32]) -> bool {
        if self.indicted_entities.contains(primary_entity) {
            return true;
        }
        let Some(tomb_authors) = self.dominated_entities.get(primary_entity) else {
            return false;
        };
        if !tomb_authors
            .values()
            .any(|e| e.authority == TombstoneAuthority::Authoritative)
        {
            return false;
        }
        let lo = (*primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
        let hi = (*primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
        let has_live_anchor = self
            .eav
            .range(lo..=hi)
            .any(|&(_, _, _, rec)| rec == *primary_entity);
        !has_live_anchor
    }

    /// Returns `true` if `primary_entity` has no live anchor and has at least one recorded
    /// anchor tombstone in `dominated_entities` (or is permanently indicted).
    #[must_use]
    pub fn is_entity_dominated(&self, primary_entity: &[u8; 32]) -> bool {
        if self.indicted_entities.contains(primary_entity) {
            return true;
        }
        let Some(tomb_authors) = self.dominated_entities.get(primary_entity) else {
            return false;
        };
        if tomb_authors.is_empty() {
            return false;
        }
        let lo = (*primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
        let hi = (*primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
        let has_live_anchor = self
            .eav
            .range(lo..=hi)
            .any(|&(_, _, _, rec)| rec == *primary_entity);
        !has_live_anchor
    }

    /// Returns the current live reference count for `cid` across all `EDGE_MEDIA_CID` edges.
    #[must_use]
    pub fn cid_refcount(&self, cid: &Cid) -> usize {
        self.cid_refcounts.get(cid).copied().unwrap_or(0)
    }

    fn index_live_fact(&mut self, fact: &StoredRelFact) {
        self.eav.insert((fact.primary_entity, fact.attr, fact.scope_id, fact.record_id));
        self.ave.insert((fact.attr, fact.primary_entity, fact.scope_id, fact.record_id));
        for edge in &fact.edges {
            self.vae.insert((
                edge.target,
                edge.kind,
                fact.attr,
                fact.primary_entity,
                fact.scope_id,
                fact.record_id,
            ));
            if edge.kind == EDGE_MEDIA_CID {
                let cid = Cid(edge.target);
                *self.cid_refcounts.entry(cid).or_insert(0) += 1;
            }
        }
        self.tea.insert((fact.scope_id, fact.hlc_ms, fact.hlc_logical, fact.record_id, fact.attr));
    }

    fn deindex_live_fact(
        &mut self,
        fact: &StoredRelFact,
        candidate_orphans: &mut BTreeSet<Cid>,
    ) {
        self.eav.remove(&(fact.primary_entity, fact.attr, fact.scope_id, fact.record_id));
        self.ave.remove(&(fact.attr, fact.primary_entity, fact.scope_id, fact.record_id));
        for edge in &fact.edges {
            self.vae.remove(&(
                edge.target,
                edge.kind,
                fact.attr,
                fact.primary_entity,
                fact.scope_id,
                fact.record_id,
            ));
            if edge.kind == EDGE_MEDIA_CID {
                let cid = Cid(edge.target);
                if let Some(cnt) = self.cid_refcounts.get_mut(&cid) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.cid_refcounts.remove(&cid);
                        candidate_orphans.insert(cid);
                    }
                }
            }
        }
        self.tea.remove(&(fact.scope_id, fact.hlc_ms, fact.hlc_logical, fact.record_id, fact.attr));
    }

    fn commit_verified_semilattice(&mut self, accepted: bool, emitted_zset_deltas: usize) {
        let prev = core::mem::replace(&mut self.semilattice, VerifiedRelStoreSemilattice::new());
        let fallback_seq = if accepted {
            prev.mutation_seq().saturating_add(1)
        } else {
            prev.mutation_seq()
        };
        if let Some((next, verified_deltas)) = prev.commit_step(
            self.records.len(),
            self.eav.len(),
            self.ave.len(),
            self.tea.len(),
            self.dominated_entities.len(),
            self.indicted_entities.len(),
            self.cid_refcounts.len(),
            accepted,
            emitted_zset_deltas,
        ) {
            debug_assert!(next.wf());
            debug_assert_eq!(verified_deltas, emitted_zset_deltas);
            self.semilattice = next;
        } else {
            debug_assert!(false, "SpacetimeRelStore semilattice invariant violated");
            self.semilattice = VerifiedRelStoreSemilattice::from_verified_snapshot(
                self.records.len(),
                self.eav.len(),
                self.ave.len(),
                self.tea.len(),
                self.dominated_entities.len(),
                self.indicted_entities.len(),
                self.cid_refcounts.len(),
                fallback_seq,
            )
            .unwrap_or_else(VerifiedRelStoreSemilattice::new);
        }
    }

    /// Deterministically compacts one record when `self.records.len() >= MAX_REL_STORE_RECORDS`:
    /// 1. Oldest non-indicted tombstone/dominated record `(hlc_ms, hlc_logical, scope_id, record_id)`,
    /// 2. Oldest subordinate/ephemeral live facet (`record_id != primary_entity`),
    /// 3. Oldest live anchor record,
    /// 4. Oldest indicted tombstone record (preserving `indicted_entities` membership).
    fn compact_one_record_for_capacity(
        &mut self,
        protected_entity: Option<[u8; 32]>,
        deltas: &mut Vec<RelZDelta>,
        candidate_orphans: &mut BTreeSet<Cid>,
    ) -> bool {
        type RecordOrderKey = (u64, u32, [u8; 32], [u8; 32]);
        type RecordCompactionCandidate = (RecordOrderKey, RecordKey);
        let mut best_tier1: Option<RecordCompactionCandidate> = None;
        let mut best_tier2: Option<RecordCompactionCandidate> = None;
        let mut best_tier3: Option<RecordCompactionCandidate> = None;
        let mut best_tier4: Option<RecordCompactionCandidate> = None;

        for (&(scope, rec), fact) in &self.records {
            if protected_entity.is_some_and(|pe| fact.primary_entity == pe || rec == pe) {
                continue;
            }
            let ord_key = (fact.hlc_ms, fact.hlc_logical, scope, rec);
            if fact.is_tombstone {
                let is_ind = self.indicted_entities.contains(&fact.primary_entity)
                    || self.indicted_entities.contains(&rec);
                if !is_ind {
                    if best_tier1.is_none_or(|(b, _)| ord_key < b) {
                        best_tier1 = Some((ord_key, (scope, rec)));
                    }
                } else if best_tier4.is_none_or(|(b, _)| ord_key < b) {
                    best_tier4 = Some((ord_key, (scope, rec)));
                }
            } else if rec != fact.primary_entity {
                if best_tier2.is_none_or(|(b, _)| ord_key < b) {
                    best_tier2 = Some((ord_key, (scope, rec)));
                }
            } else if best_tier3.is_none_or(|(b, _)| ord_key < b) {
                best_tier3 = Some((ord_key, (scope, rec)));
            }
        }

        let Some((_, victim_key)) = best_tier1.or(best_tier2).or(best_tier3).or(best_tier4) else {
            return false;
        };
        let Some(victim) = self.records.remove(&victim_key) else {
            return false;
        };
        if victim.is_tombstone {
            if victim.record_id == victim.primary_entity
                && !self.indicted_entities.contains(&victim.primary_entity)
            {
                let still_has_anchor_tomb = self.records.values().any(|f| {
                    f.is_tombstone
                        && f.primary_entity == victim.primary_entity
                        && f.record_id == victim.primary_entity
                });
                if !still_has_anchor_tomb {
                    self.dominated_entities.remove(&victim.primary_entity);
                }
            }
        } else {
            self.deindex_live_fact(&victim, candidate_orphans);
            deltas.push(RelZDelta {
                weight: -1,
                fact: victim,
            });
        }
        true
    }

    fn ensure_record_slot_available(
        &mut self,
        target_key: &RecordKey,
        protected_entity: Option<[u8; 32]>,
        deltas: &mut Vec<RelZDelta>,
        candidate_orphans: &mut BTreeSet<Cid>,
    ) -> bool {
        if self.records.contains_key(target_key) {
            return true;
        }
        while self.records.len() >= MAX_REL_STORE_RECORDS {
            if !self.compact_one_record_for_capacity(protected_entity, deltas, candidate_orphans) {
                return false;
            }
        }
        true
    }

    fn compact_one_dominated_entity(&mut self, protected_entity: &[u8; 32]) -> bool {
        type DominatedOrderKey = (u64, u32, [u8; 32]);
        type DominatedCompactionCandidate = (DominatedOrderKey, [u8; 32]);
        let mut best_unverified: Option<DominatedCompactionCandidate> = None;
        let mut best_non_indicted: Option<DominatedCompactionCandidate> = None;
        let mut best_any: Option<DominatedCompactionCandidate> = None;

        for (&eid, authors) in &self.dominated_entities {
            if eid == *protected_entity {
                continue;
            }
            let (max_ms, max_log, any_auth) = authors.values().fold(
                (0u64, 0u32, false),
                |(acc_ms, acc_log, acc_auth), e| {
                    let (nms, nlog) = if (e.hlc_ms, e.hlc_logical) > (acc_ms, acc_log) {
                        (e.hlc_ms, e.hlc_logical)
                    } else {
                        (acc_ms, acc_log)
                    };
                    (
                        nms,
                        nlog,
                        acc_auth || e.authority == TombstoneAuthority::Authoritative,
                    )
                },
            );
            let ord_key = (max_ms, max_log, eid);
            let is_ind = self.indicted_entities.contains(&eid);
            if !is_ind && !any_auth {
                if best_unverified.is_none_or(|(b, _)| ord_key < b) {
                    best_unverified = Some((ord_key, eid));
                }
            } else if !is_ind {
                if best_non_indicted.is_none_or(|(b, _)| ord_key < b) {
                    best_non_indicted = Some((ord_key, eid));
                }
            } else if best_any.is_none_or(|(b, _)| ord_key < b) {
                best_any = Some((ord_key, eid));
            }
        }

        let Some((_, victim_eid)) = best_unverified.or(best_non_indicted).or(best_any) else {
            return false;
        };
        self.dominated_entities.remove(&victim_eid);
        if !self.indicted_entities.contains(&victim_eid) {
            self.records
                .retain(|&(_, rec), f| !(f.is_tombstone && (f.primary_entity == victim_eid || rec == victim_eid)));
        }
        true
    }

    fn upsert_dominated_tombstone_entry(
        &mut self,
        entity_id: [u8; 32],
        author_root: [u8; 32],
        incoming: DominatedTombstoneEntry,
    ) {
        if !self.dominated_entities.contains_key(&entity_id) {
            while self.dominated_entities.len() >= MAX_REL_DOMINATED_ENTITIES {
                if !self.compact_one_dominated_entity(&entity_id) {
                    return;
                }
            }
        }
        let authors = self.dominated_entities.entry(entity_id).or_default();
        if !authors.contains_key(&author_root)
            && authors.len() >= MAX_REL_TOMBSTONE_AUTHORS_PER_ENTITY
        {
            let evict_author = authors
                .iter()
                .min_by_key(|&(&auth, e)| {
                    let auth_rank = u8::from(e.authority == TombstoneAuthority::Authoritative);
                    (auth_rank, e.hlc_ms, e.hlc_logical, e.tiebreak, auth)
                })
                .map(|(&auth, _)| auth);
            if let Some(victim_auth) = evict_author {
                authors.remove(&victim_auth);
            }
        }
        let ts_entry = authors.entry(author_root).or_insert(incoming);
        if (incoming.hlc_ms, incoming.hlc_logical, incoming.tiebreak)
            > (ts_entry.hlc_ms, ts_entry.hlc_logical, ts_entry.tiebreak)
        {
            ts_entry.hlc_ms = incoming.hlc_ms;
            ts_entry.hlc_logical = incoming.hlc_logical;
            ts_entry.tiebreak = incoming.tiebreak;
            ts_entry.scope_id = incoming.scope_id;
            ts_entry.attr = incoming.attr;
        }
        if incoming.authority == TombstoneAuthority::Authoritative {
            ts_entry.authority = TombstoneAuthority::Authoritative;
        }
    }

    fn ensure_indicted_entity_slot_available(&mut self, primary_entity: &[u8; 32]) {
        if self.indicted_entities.contains(primary_entity) {
            return;
        }
        while self.indicted_entities.len() >= MAX_REL_INDICTED_ENTITIES {
            let victim = self
                .indicted_entities
                .iter()
                .min_by_key(|&&eid| {
                    let (ms, log) = self
                        .dominated_entities
                        .get(&eid)
                        .and_then(|m| {
                            m.values()
                                .map(|e| (e.hlc_ms, e.hlc_logical))
                                .max()
                        })
                        .unwrap_or((0, 0));
                    (ms, log, eid)
                })
                .copied();
            let Some(victim_eid) = victim else {
                break;
            };
            self.indicted_entities.remove(&victim_eid);
            self.dominated_entities.remove(&victim_eid);
            self.records.retain(|&(_, rec), f| {
                !(f.is_tombstone && (f.primary_entity == victim_eid || rec == victim_eid))
            });
        }
    }

    fn distinct_media_cids(edges: &[RelEdgeRef]) -> BTreeSet<Cid> {
        edges
            .iter()
            .filter_map(|e| (e.kind == EDGE_MEDIA_CID).then_some(Cid(e.target)))
            .collect()
    }

    fn ensure_cid_refcount_slots_available(
        &mut self,
        incoming_cids: &BTreeSet<Cid>,
        deltas: &mut Vec<RelZDelta>,
        candidate_orphans: &mut BTreeSet<Cid>,
    ) -> bool {
        if incoming_cids.len() > MAX_REL_CID_REFCOUNTS {
            return false;
        }
        loop {
            let missing_cids = incoming_cids
                .iter()
                .filter(|cid| !self.cid_refcounts.contains_key(cid))
                .count();
            if self.cid_refcounts.len().saturating_add(missing_cids) <= MAX_REL_CID_REFCOUNTS {
                return true;
            }
            let victim_key = self
                .records
                .iter()
                .filter(|(_, f)| {
                    !f.is_tombstone && f.edges.iter().any(|e| e.kind == EDGE_MEDIA_CID)
                })
                .min_by_key(|&(&(scope, rec), f)| {
                    let is_anchor = u8::from(rec == f.primary_entity);
                    (is_anchor, f.hlc_ms, f.hlc_logical, scope, rec)
                })
                .map(|(&k, _)| k);
            let Some(vkey) = victim_key else {
                return false;
            };
            if let Some(victim) = self.records.remove(&vkey) {
                self.deindex_live_fact(&victim, candidate_orphans);
                deltas.push(RelZDelta {
                    weight: -1,
                    fact: victim,
                });
            }
        }
    }

    /// Applies an incoming record (live fact or tombstone) under the attribute's Verus-verified
    /// lattice join law and author-aware Willow-style entity dominance semantics (author-only).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_record(
        &mut self,
        scope_id: [u8; 32],
        record_id: [u8; 32],
        author_root: [u8; 32],
        hlc_ms: u64,
        hlc_logical: u32,
        is_tombstone: bool,
        tiebreak: u64,
        wire_fact: Option<RelWireFact>,
    ) -> RelApplyOutcome {
        self.apply_record_with_authority(
            scope_id,
            record_id,
            author_root,
            hlc_ms,
            hlc_logical,
            is_tombstone,
            tiebreak,
            wire_fact,
            false,
            &[],
        )
    }

    /// Applies an incoming record with explicit tombstone-authority parameters:
    /// - `allow_cross_author_tombstone`: set `true` ONLY when the application admission layer
    ///   has verified a legitimate dual-authority tombstone (e.g. `WallNote` `wall_owner` or
    ///   `EventAnchor` `host_root`) against an existing live fact; ALWAYS `false` for `ChatMsg`.
    /// - `authorized_tombstone_owners`: additional dual-authority roots allowed to dominate an
    ///   incoming live anchor (empty for `ChatMsg`, `FeedPost`, and `Comment`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_record_with_authority(
        &mut self,
        scope_id: [u8; 32],
        record_id: [u8; 32],
        author_root: [u8; 32],
        hlc_ms: u64,
        hlc_logical: u32,
        is_tombstone: bool,
        tiebreak: u64,
        wire_fact: Option<RelWireFact>,
        allow_cross_author_tombstone: bool,
        authorized_tombstone_owners: &[[u8; 32]],
    ) -> RelApplyOutcome {
        let existing_meta = self.records.get(&(scope_id, record_id)).map(|f| {
            (
                f.primary_entity,
                f.author_root,
                f.is_tombstone,
                f.hlc_ms,
                f.hlc_logical,
                f.scalar_u64,
                f.tiebreak,
            )
        });

        let wire_law_hint = wire_fact.as_ref().and_then(|wf| wf.lattice_law);
        let (primary_entity, attr, scalar_u64, edges, value_bytes): (
            [u8; 32],
            AttrTag,
            u64,
            Vec<RelEdgeRef>,
            Arc<[u8]>,
        ) = if is_tombstone {
            let pe = wire_fact
                .as_ref()
                .map(|wf| wf.primary_entity)
                .or_else(|| existing_meta.map(|m| m.0))
                .unwrap_or(record_id);
            let a = wire_fact.as_ref().map(|wf| wf.attr).unwrap_or(AttrTag(0));
            (pe, a, 0u64, Vec::new(), Arc::from([]))
        } else if let Some(wf) = wire_fact {
            (
                wf.primary_entity,
                wf.attr,
                wf.scalar_u64,
                wf.edges,
                Arc::from(wf.value_bytes),
            )
        } else {
            return RelApplyOutcome::default();
        };

        let existing_is_anchor = existing_meta.is_some_and(|m| m.0 == record_id);
        let is_entity_anchor_tombstone =
            is_tombstone && (record_id == primary_entity || existing_is_anchor);
        let effective_primary_entity = if is_entity_anchor_tombstone {
            record_id
        } else {
            primary_entity
        };

        // Guard 0: Finalized tribunal indictment purge permanently blocks resurrection across
        // all scopes and authors (including out-of-order replays signed by the original author).
        if self.indicted_entities.contains(&effective_primary_entity)
            || self.indicted_entities.contains(&record_id)
        {
            return RelApplyOutcome {
                accepted: false,
                entity_dominated: true,
                deltas: Vec::new(),
                orphaned_cids: Vec::new(),
            };
        }

        // Guard 1: A tombstone targeting an existing live record MUST come from the live record's
        // author unless caller explicitly verified a dual-authority override (never for ChatMsg).
        let mut verified_against_live_anchor = allow_cross_author_tombstone;
        if is_tombstone {
            if let Some((_, loc_author, false, _, _, _, _)) = existing_meta {
                if author_root != loc_author && !allow_cross_author_tombstone {
                    return RelApplyOutcome::default();
                }
                if is_entity_anchor_tombstone {
                    verified_against_live_anchor = true;
                }
            }
            if is_entity_anchor_tombstone {
                let lo = (effective_primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
                let hi = (effective_primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
                let mut saw_matching_live_anchor = false;
                let blocked_by_live_anchor = self.eav.range(lo..=hi).any(|&(_, _, s, r)| {
                    if r != effective_primary_entity {
                        return false;
                    }
                    let Some(f) = self.records.get(&(s, r)) else {
                        return false;
                    };
                    if f.is_tombstone {
                        return false;
                    }
                    if f.author_root == author_root || allow_cross_author_tombstone {
                        saw_matching_live_anchor = true;
                        false
                    } else {
                        true
                    }
                });
                if blocked_by_live_anchor {
                    return RelApplyOutcome::default();
                }
                if saw_matching_live_anchor {
                    verified_against_live_anchor = true;
                }
            }
        }

        let incoming_tomb_witness = AuthorizedTombstoneOwnerWitness::try_issue(
            verified_against_live_anchor,
            allow_cross_author_tombstone,
            false,
        );
        let incoming_tomb_authority = match &incoming_tomb_witness {
            Some(w) if w.wf() && !w.is_by_indictment() => TombstoneAuthority::Authoritative,
            Some(_) => TombstoneAuthority::Authoritative,
            None => TombstoneAuthority::Unverified,
        };

        let is_live_anchor = !is_tombstone && record_id == effective_primary_entity;
        let actor_or_owner_has_pending_tombstone = self
            .dominated_entities
            .get(&effective_primary_entity)
            .is_some_and(|authors| {
                authors.contains_key(&author_root)
                    || authorized_tombstone_owners
                        .iter()
                        .any(|owner| authors.contains_key(owner))
            });

        // Law III: Construct linear `AuthorizedTombstoneOwnerWitness` iff the entity has verified
        // anchor author, dual-authority owner, or indictment domination authority.
        let domination_witness = if is_live_anchor {
            AuthorizedTombstoneOwnerWitness::try_issue(
                self.dominated_entities
                    .get(&effective_primary_entity)
                    .is_some_and(|a| a.contains_key(&author_root)),
                self.dominated_entities
                    .get(&effective_primary_entity)
                    .is_some_and(|a| {
                        authorized_tombstone_owners
                            .iter()
                            .any(|owner| a.contains_key(owner))
                    }),
                false,
            )
        } else {
            // SM-35: A subordinate facet (or subordinate tombstone) is dominated ONLY by a
            // verified-authoritative anchor tombstone, a finalized indictment, or a pending
            // anchor tombstone signed by the subordinate record's own author / authorized owners.
            AuthorizedTombstoneOwnerWitness::try_issue(
                self.has_authoritative_entity_tombstone(&effective_primary_entity),
                self.dominated_entities
                    .get(&effective_primary_entity)
                    .is_some_and(|a| {
                        authorized_tombstone_owners
                            .iter()
                            .any(|owner| a.contains_key(owner))
                    }),
                false,
            )
        };
        let has_authorized_tombstone =
            domination_witness.is_some() || actor_or_owner_has_pending_tombstone;

        if self.semilattice.authorize_entity_domination(
            domination_witness,
            actor_or_owner_has_pending_tombstone,
            is_entity_anchor_tombstone,
        ) {
            let mut deltas = Vec::new();
            let mut candidate_orphans = BTreeSet::new();
            if is_live_anchor {
                // The genuine live anchor just arrived and proved that a pending tombstone in
                // `dominated_entities` came from the legitimate author (or dual-authority owner)!
                // Promote matching pending tombstones to `Authoritative`, evict unverified strangers,
                // ensure `records` holds the authoritative tombstone, and retract any tentatively
                // indexed subordinate facets so all arrival orders converge bit-for-bit.
                let mut promoted_winner: Option<([u8; 32], DominatedTombstoneEntry)> = None;
                if let Some(authors) = self.dominated_entities.get_mut(&effective_primary_entity) {
                    authors.retain(|tomb_author, entry| {
                        let is_auth = *tomb_author == author_root
                            || authorized_tombstone_owners.contains(tomb_author)
                            || entry.authority == TombstoneAuthority::Authoritative;
                        if is_auth {
                            entry.authority = TombstoneAuthority::Authoritative;
                            let replace = promoted_winner.is_none_or(|(_, prev)| {
                                (entry.hlc_ms, entry.hlc_logical, entry.tiebreak)
                                    > (prev.hlc_ms, prev.hlc_logical, prev.tiebreak)
                            });
                            if replace {
                                promoted_winner = Some((*tomb_author, *entry));
                            }
                        }
                        is_auth
                    });
                }
                let lo = (effective_primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
                let hi = (effective_primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
                let subordinate_keys: Vec<([u8; 32], [u8; 32])> = self
                    .eav
                    .range(lo..=hi)
                    .map(|&(_, _, s, r)| (s, r))
                    .collect();
                for key in subordinate_keys {
                    if let Some(sub_fact) = self.records.remove(&key)
                        && !sub_fact.is_tombstone
                    {
                        self.deindex_live_fact(&sub_fact, &mut candidate_orphans);
                        deltas.push(RelZDelta {
                            weight: -1,
                            fact: sub_fact,
                        });
                    }
                }
                self.records.retain(|&(_, rec), f| {
                    !(f.primary_entity == effective_primary_entity
                        && rec != effective_primary_entity)
                });
                if let Some((win_author, win_entry)) = promoted_winner {
                    let key = (win_entry.scope_id, effective_primary_entity);
                    let needs_repair = self.records.get(&key).is_none_or(|f| {
                        !f.is_tombstone
                            || (f.author_root != author_root
                                && !authorized_tombstone_owners.contains(&f.author_root)
                                && f.author_root != win_author)
                    });
                    if needs_repair
                        && self.ensure_record_slot_available(
                            &key,
                            Some(effective_primary_entity),
                            &mut deltas,
                            &mut candidate_orphans,
                        )
                    {
                        self.records.insert(
                            key,
                            StoredRelFact {
                                scope_id: win_entry.scope_id,
                                record_id: effective_primary_entity,
                                primary_entity: effective_primary_entity,
                                attr: win_entry.attr,
                                author_root: win_author,
                                hlc_ms: win_entry.hlc_ms,
                                hlc_logical: win_entry.hlc_logical,
                                scalar_u64: 0,
                                is_tombstone: true,
                                tiebreak: win_entry.tiebreak,
                                edges: Vec::new(),
                                value_bytes: Arc::from([]),
                            },
                        );
                    }
                }
            }
            let orphaned_cids = candidate_orphans
                .into_iter()
                .filter(|cid| self.cid_refcount(cid) == 0)
                .collect();
            let accepted = !deltas.is_empty();
            self.commit_verified_semilattice(accepted, deltas.len());
            return RelApplyOutcome {
                accepted,
                entity_dominated: true,
                deltas,
                orphaned_cids,
            };
        }

        // If an out-of-order unauthorized tombstone occupies `(scope_id, record_id)`, the genuine
        // live fact supersedes and evicts it rather than letting an attacker pre-empt the entity.
        let supersedes_unauthorized_tombstone = !is_tombstone
            && existing_meta.is_some_and(|(_, loc_author, loc_tomb, _, _, _, _)| {
                loc_tomb
                    && loc_author != author_root
                    && !authorized_tombstone_owners.contains(&loc_author)
            });

        let law = self.effective_attr_law(attr, wire_law_hint);
        let (decision, accept_remote) = if supersedes_unauthorized_tombstone {
            (CAPSULE_JOIN_ACCEPT_REMOTE, true)
        } else {
            match existing_meta {
                Some((_, _, loc_tomb, loc_ms, loc_log, loc_scalar, loc_tb)) => {
                    self.semilattice.decide_fact_join(
                        law,
                        true,
                        loc_tomb,
                        loc_ms,
                        loc_log,
                        loc_scalar,
                        loc_tb,
                        is_tombstone,
                        hlc_ms,
                        hlc_logical,
                        scalar_u64,
                        tiebreak,
                    )
                }
                None => self.semilattice.decide_fact_join(
                    law,
                    false,
                    false,
                    0,
                    0,
                    0,
                    0,
                    is_tombstone,
                    hlc_ms,
                    hlc_logical,
                    scalar_u64,
                    tiebreak,
                ),
            }
        };

        if !accept_remote || decision == CAPSULE_JOIN_KEEP_LOCAL {
            if is_entity_anchor_tombstone {
                self.upsert_dominated_tombstone_entry(
                    effective_primary_entity,
                    author_root,
                    DominatedTombstoneEntry {
                        hlc_ms,
                        hlc_logical,
                        tiebreak,
                        scope_id,
                        attr,
                        authority: incoming_tomb_authority,
                    },
                );
            }
            self.commit_verified_semilattice(false, 0);
            return RelApplyOutcome {
                accepted: false,
                entity_dominated: has_authorized_tombstone || is_entity_anchor_tombstone,
                deltas: Vec::new(),
                orphaned_cids: Vec::new(),
            };
        }

        let incoming_cids = if is_tombstone {
            BTreeSet::new()
        } else {
            Self::distinct_media_cids(&edges)
        };
        if incoming_cids.len() > MAX_REL_CID_REFCOUNTS {
            self.commit_verified_semilattice(false, 0);
            return RelApplyOutcome::default();
        }

        let mut deltas = Vec::new();
        let mut candidate_orphans = BTreeSet::new();

        if let Some(prev) = self.records.remove(&(scope_id, record_id))
            && !prev.is_tombstone
        {
            self.deindex_live_fact(&prev, &mut candidate_orphans);
            deltas.push(RelZDelta { weight: -1, fact: prev });
        }

        let new_fact = StoredRelFact {
            scope_id,
            record_id,
            primary_entity: effective_primary_entity,
            attr,
            author_root,
            hlc_ms,
            hlc_logical,
            scalar_u64,
            is_tombstone,
            tiebreak,
            edges,
            value_bytes,
        };

        if is_tombstone {
            let _ = self.ensure_record_slot_available(
                &(scope_id, record_id),
                Some(effective_primary_entity),
                &mut deltas,
                &mut candidate_orphans,
            );
            self.records.insert((scope_id, record_id), new_fact);
            if is_entity_anchor_tombstone {
                self.upsert_dominated_tombstone_entry(
                    effective_primary_entity,
                    author_root,
                    DominatedTombstoneEntry {
                        hlc_ms,
                        hlc_logical,
                        tiebreak,
                        scope_id,
                        attr,
                        authority: incoming_tomb_authority,
                    },
                );

                let is_authoritative_entity_tomb = self
                    .dominated_entities
                    .get(&effective_primary_entity)
                    .is_some_and(|m| {
                        m.values()
                            .any(|e| e.authority == TombstoneAuthority::Authoritative)
                    });

                if is_authoritative_entity_tomb {
                    // Authoritative anchor tombstone: retract all live subordinate facets `(primary_entity, *, *, *)`.
                    let lo = (effective_primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
                    let hi = (effective_primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
                    let subordinate_keys: Vec<([u8; 32], [u8; 32])> = self
                        .eav
                        .range(lo..=hi)
                        .map(|&(_, _, s, r)| (s, r))
                        .collect();
                    for key in subordinate_keys {
                        if let Some(sub_fact) = self.records.remove(&key)
                            && !sub_fact.is_tombstone
                        {
                            self.deindex_live_fact(&sub_fact, &mut candidate_orphans);
                            deltas.push(RelZDelta { weight: -1, fact: sub_fact });
                        }
                    }
                    // Drop any earlier subordinate tombstones for this entity so all arrival orders
                    // converge to byte-identical `records` state.
                    self.records.retain(|&(_, rec), f| {
                        !(f.primary_entity == effective_primary_entity
                            && rec != effective_primary_entity)
                    });
                } else {
                    // Unverified out-of-order anchor tombstone: retract ONLY subordinate facets
                    // signed by the same `author_root`; preserve other authors' subordinate facets
                    // until the entity anchor confirms or refutes this tombstone's authority.
                    let lo = (effective_primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
                    let hi = (effective_primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
                    let own_subordinate_keys: Vec<([u8; 32], [u8; 32])> = self
                        .eav
                        .range(lo..=hi)
                        .filter_map(|&(_, _, s, r)| {
                            self.records
                                .get(&(s, r))
                                .is_some_and(|f| f.author_root == author_root)
                                .then_some((s, r))
                        })
                        .collect();
                    for key in own_subordinate_keys {
                        if let Some(sub_fact) = self.records.remove(&key)
                            && !sub_fact.is_tombstone
                        {
                            self.deindex_live_fact(&sub_fact, &mut candidate_orphans);
                            deltas.push(RelZDelta { weight: -1, fact: sub_fact });
                        }
                    }
                }
            }
        } else {
            if is_live_anchor {
                // Evict any unauthorized out-of-order tombstone entries for this entity.
                self.dominated_entities.remove(&effective_primary_entity);
            }
            let _ = self.ensure_cid_refcount_slots_available(
                &incoming_cids,
                &mut deltas,
                &mut candidate_orphans,
            );
            let _ = self.ensure_record_slot_available(
                &(scope_id, record_id),
                None,
                &mut deltas,
                &mut candidate_orphans,
            );
            self.index_live_fact(&new_fact);
            deltas.push(RelZDelta {
                weight: 1,
                fact: new_fact.clone(),
            });
            self.records.insert((scope_id, record_id), new_fact);
        }

        let orphaned_cids = candidate_orphans
            .into_iter()
            .filter(|cid| self.cid_refcount(cid) == 0)
            .collect();

        self.commit_verified_semilattice(true, deltas.len());
        RelApplyOutcome {
            accepted: true,
            entity_dominated: is_entity_anchor_tombstone || has_authorized_tombstone,
            deltas,
            orphaned_cids,
        }
    }

    /// Hard-purges a single record `(scope_id, record_id)` from all indexes and storage,
    /// emitting a `-1` $\mathbb{Z}$-delta and any newly orphaned `Cid`s.
    pub fn purge_record(&mut self, scope_id: &[u8; 32], record_id: &[u8; 32]) -> RelApplyOutcome {
        let Some(prev) = self.records.remove(&(*scope_id, *record_id)) else {
            return RelApplyOutcome::default();
        };
        let mut deltas = Vec::new();
        let mut candidate_orphans = BTreeSet::new();
        if !prev.is_tombstone {
            self.deindex_live_fact(&prev, &mut candidate_orphans);
            deltas.push(RelZDelta { weight: -1, fact: prev });
        }
        let orphaned_cids = candidate_orphans
            .into_iter()
            .filter(|cid| self.cid_refcount(cid) == 0)
            .collect();
        self.commit_verified_semilattice(true, deltas.len());
        RelApplyOutcome {
            accepted: true,
            entity_dominated: false,
            deltas,
            orphaned_cids,
        }
    }

    /// Hard-purges all live facets, tombstones, and dominance state for `primary_entity`,
    /// emitting `-1` $\mathbb{Z}$-deltas for every live fact removed and any newly orphaned `Cid`s.
    pub fn purge_entity(&mut self, primary_entity: &[u8; 32]) -> RelApplyOutcome {
        let mut deltas = Vec::new();
        let mut candidate_orphans = BTreeSet::new();
        let mut removed_any = self.dominated_entities.remove(primary_entity).is_some();

        let lo = (*primary_entity, AttrTag(0), [0u8; 32], [0u8; 32]);
        let hi = (*primary_entity, AttrTag(u16::MAX), [0xFFu8; 32], [0xFFu8; 32]);
        let live_keys: Vec<([u8; 32], [u8; 32])> = self
            .eav
            .range(lo..=hi)
            .map(|&(_, _, s, r)| (s, r))
            .collect();
        for key in live_keys {
            if let Some(fact) = self.records.remove(&key) {
                removed_any = true;
                if !fact.is_tombstone {
                    self.deindex_live_fact(&fact, &mut candidate_orphans);
                    deltas.push(RelZDelta { weight: -1, fact });
                }
            }
        }

        let before_len = self.records.len();
        self.records.retain(|_, f| f.primary_entity != *primary_entity);
        if self.records.len() != before_len {
            removed_any = true;
        }

        let orphaned_cids = candidate_orphans
            .into_iter()
            .filter(|cid| self.cid_refcount(cid) == 0)
            .collect();

        self.commit_verified_semilattice(removed_any, deltas.len());
        RelApplyOutcome {
            accepted: removed_any,
            entity_dominated: false,
            deltas,
            orphaned_cids,
        }
    }

    /// Quietly purges and permanently tombstones an indicted entity across all scopes,
    /// zeroizing all stored `value_bytes` buffers immediately and installing an absorbing
    /// anti-resurrection tombstone that blocks any future replay (even by the original author).
    pub fn silent_indictment_purge_entity(
        &mut self,
        fallback_scope_id: [u8; 32],
        primary_entity: [u8; 32],
        verdict_hlc_ms: u64,
        verdict_hlc_logical: u32,
    ) -> RelApplyOutcome {
        let indictment_witness = AuthorizedTombstoneOwnerWitness::try_issue(false, false, true);
        let dominated_by_indictment =
            self.semilattice
                .authorize_entity_domination(indictment_witness, false, false);
        debug_assert!(dominated_by_indictment);

        self.ensure_indicted_entity_slot_available(&primary_entity);
        let newly_indicted = self.indicted_entities.insert(primary_entity);
        let mut deltas = Vec::new();
        let mut candidate_orphans = BTreeSet::new();
        let mut affected_scopes = BTreeSet::new();

        let matching_keys: Vec<RecordKey> = self
            .records
            .iter()
            .filter_map(|(&key, fact)| {
                (fact.primary_entity == primary_entity || key.1 == primary_entity).then_some(key)
            })
            .collect();

        for key in matching_keys {
            affected_scopes.insert(key.0);
            if let Some(mut fact) = self.records.remove(&key) {
                if !fact.is_tombstone {
                    self.deindex_live_fact(&fact, &mut candidate_orphans);
                    if let Some(bytes) = Arc::get_mut(&mut fact.value_bytes) {
                        bytes.zeroize();
                    }
                    fact.value_bytes = Arc::from([]);
                    deltas.push(RelZDelta { weight: -1, fact });
                } else if let Some(bytes) = Arc::get_mut(&mut fact.value_bytes) {
                    bytes.zeroize();
                }
            }
        }

        if affected_scopes.is_empty() {
            affected_scopes.insert(fallback_scope_id);
        }

        for scope_id in affected_scopes {
            let key = (scope_id, primary_entity);
            if self.ensure_record_slot_available(
                &key,
                Some(primary_entity),
                &mut deltas,
                &mut candidate_orphans,
            ) {
                self.records.insert(
                    key,
                    StoredRelFact {
                        scope_id,
                        record_id: primary_entity,
                        primary_entity,
                        attr: AttrTag(0),
                        author_root: [0u8; 32],
                        hlc_ms: verdict_hlc_ms,
                        hlc_logical: verdict_hlc_logical,
                        scalar_u64: 0,
                        is_tombstone: true,
                        tiebreak: u64::MAX,
                        edges: Vec::new(),
                        value_bytes: Arc::from([]),
                    },
                );
            }
        }

        self.upsert_dominated_tombstone_entry(
            primary_entity,
            [0u8; 32],
            DominatedTombstoneEntry {
                hlc_ms: verdict_hlc_ms,
                hlc_logical: verdict_hlc_logical,
                tiebreak: u64::MAX,
                scope_id: fallback_scope_id,
                attr: AttrTag(0),
                authority: TombstoneAuthority::Authoritative,
            },
        );

        let orphaned_cids = candidate_orphans
            .into_iter()
            .filter(|cid| self.cid_refcount(cid) == 0)
            .collect();

        let accepted = newly_indicted || !deltas.is_empty();
        self.commit_verified_semilattice(accepted, deltas.len());
        RelApplyOutcome {
            accepted,
            entity_dominated: dominated_by_indictment,
            deltas,
            orphaned_cids,
        }
    }

    /// Quietly purges and permanently tombstones a batch of indicted entities across all scopes,
    /// coalescing all zeroized `-1` $\mathbb{Z}$-deltas and newly orphaned `Cid`s.
    pub fn silent_indictment_purge_entities(
        &mut self,
        fallback_scope_id: [u8; 32],
        entities: &[[u8; 32]],
        verdict_hlc_ms: u64,
        verdict_hlc_logical: u32,
    ) -> RelApplyOutcome {
        let (accepted, deltas, orphan_set) = entities.iter().fold(
            (false, Vec::new(), BTreeSet::new()),
            |(acc_ok, mut acc_deltas, mut acc_orphans), &eid| {
                let out = self.silent_indictment_purge_entity(
                    fallback_scope_id,
                    eid,
                    verdict_hlc_ms,
                    verdict_hlc_logical,
                );
                acc_deltas.extend(out.deltas);
                acc_orphans.extend(out.orphaned_cids);
                (acc_ok || out.accepted, acc_deltas, acc_orphans)
            },
        );
        RelApplyOutcome {
            accepted,
            entity_dominated: !entities.is_empty(),
            deltas,
            orphaned_cids: orphan_set
                .into_iter()
                .filter(|cid| self.cid_refcount(cid) == 0)
                .collect(),
        }
    }
}

/// Exponential galloping lower-bound search (`1, 2, 4, 8, ...`) followed by binary search using
/// Verus-verified `gallop_midpoint_index`.
///
/// Returns the smallest index `i` in `0..=slice.len()` such that `slice[i] >= target`
/// (or `slice.len()` if all elements are `< target`).
#[must_use]
pub fn gallop_lower_bound<T: Ord>(slice: &[T], target: &T) -> usize {
    let len = slice.len();
    if len == 0 || &slice[0] >= target {
        return 0;
    }
    if &slice[len - 1] < target {
        return len;
    }

    let mut lo: usize = 0;
    let mut step: usize = 1;
    let mut hi: usize = 1;
    while hi < len && &slice[hi] < target {
        lo = hi;
        step = step.saturating_mul(2);
        hi = lo.saturating_add(step).min(len);
    }

    let mut left = lo + 1;
    let mut right = hi;
    while left < right {
        let mid = gallop_midpoint_index(left, right);
        if &slice[mid] < target {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    left
}

/// Worst-Case Optimal Leapfrog two-finger galloping set intersection over two ascending sorted
/// slices in $O(\min(|A|, |B|) \log(\max(|A|, |B|) / \min(|A|, |B|)))$.
#[must_use]
pub fn gallop_intersect<T: Ord + Clone>(sorted_a: &[T], sorted_b: &[T]) -> Vec<T> {
    let mut out = Vec::new();
    let (mut a, mut b) = (sorted_a, sorted_b);
    while !a.is_empty() && !b.is_empty() {
        match a[0].cmp(&b[0]) {
            Ordering::Equal => {
                let matched = a[0].clone();
                let mut ia = 1;
                while ia < a.len() && a[ia] == matched {
                    ia += 1;
                }
                let mut ib = 1;
                while ib < b.len() && b[ib] == matched {
                    ib += 1;
                }
                out.push(matched);
                a = &a[ia..];
                b = &b[ib..];
            }
            Ordering::Less => {
                let idx = gallop_lower_bound(a, &b[0]);
                a = &a[idx..];
            }
            Ordering::Greater => {
                let idx = gallop_lower_bound(b, &a[0]);
                b = &b[idx..];
            }
        }
    }
    out
}

/// Multi-way Leapfrog galloping intersection: orders slices by ascending cardinality and
/// iteratively leapfrog-intersects them, short-circuiting immediately on empty intersections.
#[must_use]
pub fn gallop_multiway_intersect<T: Ord + Clone>(slices: &[&[T]]) -> Vec<T> {
    if slices.is_empty() || slices.iter().any(|s| s.is_empty()) {
        return Vec::new();
    }
    if slices.len() == 1 {
        let mut single = slices[0].to_vec();
        single.dedup();
        return single;
    }

    let mut ordered: Vec<&[T]> = slices.to_vec();
    ordered.sort_by_key(|s| s.len());

    let seed = gallop_intersect(ordered[0], ordered[1]);
    ordered[2..].iter().fold(seed, |acc, &next| {
        if acc.is_empty() {
            acc
        } else {
            gallop_intersect(&acc, next)
        }
    })
}

/// Stateless functional Left Outer Join combinator with total fallback projection.
#[must_use]
pub fn left_outer_join_with_fallback<K, L, R, FRef, FJoin, Out>(
    items: impl IntoIterator<Item = L>,
    extract_fk: impl Fn(&L) -> K,
    resolve_parent: FRef,
    project: FJoin,
) -> Vec<Out>
where
    FRef: Fn(&K) -> Option<R>,
    FJoin: Fn(L, Option<R>) -> Out,
{
    items
        .into_iter()
        .map(|item| {
            let fk = extract_fk(&item);
            let parent = resolve_parent(&fk);
            project(item, parent)
        })
        .collect()
}

/// Incremental Micro-DBSP $\mathbb{Z}$-set weight accumulator backed by Verus-verified
/// `zset_coalesce_weights` and `zset_crossed_positive_threshold`.
///
/// Automatically evicts `0`-weight entries so memory usage stays strictly proportional to the
/// active non-zero support.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZSetAccumulator<K: Ord + Clone> {
    weights: BTreeMap<K, i64>,
}

impl<K: Ord + Clone> ZSetAccumulator<K> {
    /// Creates an empty $\mathbb{Z}$-set accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self {
            weights: BTreeMap::new(),
        }
    }

    /// Applies an additive weight `delta` to `key`, returning `(new_weight, crossed_positive_threshold)`.
    ///
    /// `crossed_positive_threshold` is `true` strictly when the net weight transitioned from
    /// `<= 0` to `> 0` (single-fire trigger guarantee). Zero-weight keys are evicted immediately.
    pub fn apply_weight_delta(&mut self, key: K, delta: i64) -> (i64, bool) {
        let prev = self.weights.get(&key).copied().unwrap_or(0);
        let next = zset_coalesce_weights(prev, delta);
        let fired = zset_crossed_positive_threshold(prev, next);
        if next == 0 {
            self.weights.remove(&key);
        } else {
            self.weights.insert(key, next);
        }
        (next, fired)
    }

    /// Returns the current net weight for `key` (`0` if absent).
    #[must_use]
    pub fn weight(&self, key: &K) -> i64 {
        self.weights.get(key).copied().unwrap_or(0)
    }

    /// Returns `true` if `key` has strictly positive weight.
    #[must_use]
    pub fn is_present(&self, key: &K) -> bool {
        self.weight(key) > 0
    }

    /// Number of non-zero weight entries currently tracked in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    /// Returns `true` if the accumulator has zero non-zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    /// Returns all keys currently having strictly positive weight, in sorted order.
    #[must_use]
    pub fn positive_keys(&self) -> Vec<K> {
        self.weights
            .iter()
            .filter_map(|(k, &w)| if w > 0 { Some(k.clone()) } else { None })
            .collect()
    }

    /// Iterates over all non-zero `(key, weight)` entries in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &i64)> {
        self.weights.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(tag: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = tag;
        out[31] = tag.wrapping_mul(17);
        out
    }

    fn wire(attr: AttrTag, entity: [u8; 32], scalar: u64, edges: Vec<RelEdgeRef>, payload: &str) -> RelWireFact {
        RelWireFact::new_cbor(attr, entity, scalar, edges, &payload.to_string()).unwrap()
    }

    #[test]
    fn wire_envelope_roundtrip_raw_compressed_and_zip_bomb_guard() {
        // Small payload -> raw CBOR (flag 0x00)
        let small = wire(AttrTag(7), id(1), 42, vec![], "hi");
        let small_bytes = small.encode_wire().unwrap();
        assert_eq!(&small_bytes[..4], REL_WIRE_MAGIC);
        assert_eq!(small_bytes[4], REL_WIRE_FLAG_RAW_CBOR);
        let small_dec = RelWireFact::decode_wire(&small_bytes).unwrap();
        assert_eq!(small_dec, small);
        assert_eq!(small_dec.decode_value::<String>().unwrap(), "hi");

        // Repetitive large payload -> compressed CBOR (flag 0x01)
        let repeated = "mycelium-6nf-relational-lattice-".repeat(64);
        let big = wire(
            AttrTag(8),
            id(2),
            99,
            vec![RelEdgeRef { kind: EDGE_AUTHOR, target: id(3) }],
            &repeated,
        );
        let big_bytes = big.encode_wire().unwrap();
        assert_eq!(&big_bytes[..4], REL_WIRE_MAGIC);
        assert_eq!(big_bytes[4], REL_WIRE_FLAG_COMPRESSED_CBOR);
        assert!(big_bytes.len() < repeated.len());
        let big_dec = RelWireFact::decode_wire(&big_bytes).unwrap();
        assert_eq!(big_dec, big);
        assert_eq!(big_dec.decode_value::<String>().unwrap(), repeated);

        // Corrupt magic / wrong MYR4 magic / unknown flag rejected
        assert_eq!(REL_WIRE_MAGIC, b"MYR5");
        assert!(RelWireFact::decode_wire(b"NOPE\x00").is_err());
        let mut wrong_myr4 = small_bytes.clone();
        wrong_myr4[..4].copy_from_slice(b"MYR4");
        assert!(RelWireFact::decode_wire(&wrong_myr4).is_err());
        assert!(RelWireFact::decode_wire(b"MYR5\x7Fabc").is_err());

        // Zip bomb guard: >16 MiB decompressed payload compressed into tiny zstd frame
        let bomb_raw = vec![0x41u8; MAX_REL_WIRE_DECOMPRESSED_BYTES + 8_192];
        let bomb_zstd = compress_to_vec(bomb_raw.as_slice(), CompressionLevel::Fastest);
        let mut bomb_frame = Vec::with_capacity(5 + bomb_zstd.len());
        bomb_frame.extend_from_slice(REL_WIRE_MAGIC);
        bomb_frame.push(REL_WIRE_FLAG_COMPRESSED_CBOR);
        bomb_frame.extend_from_slice(&bomb_zstd);
        assert!(RelWireFact::decode_wire(&bomb_frame).is_err());
    }

    #[test]
    fn cid_and_6nf_key_derivation_are_deterministic_and_domain_separated() {
        let c1 = Cid::from_mime_and_bytes("image/webp", b"abc");
        let c2 = Cid::from_mime_and_bytes("image/webp", b"abc");
        let c3 = Cid::from_mime_and_bytes("image/png", b"abc");
        assert_eq!(c1, c2);
        assert_ne!(c1, c3);

        let f1 = derive_facet_record_id(AttrTag(1), &id(9));
        let f2 = derive_facet_record_id(AttrTag(2), &id(9));
        let b1 = derive_cas_blob_record_id(&c1);
        assert_ne!(f1, f2);
        assert_ne!(f1, b1);
    }

    #[test]
    fn six_permutation_convergence_across_all_four_lattice_laws() {
        type Op = (u64, u32, bool, u64, u64, &'static str);
        let perms: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];

        let laws = [
            (REL_LATTICE_IMMUTABLE, AttrTag(10), "earliest"),
            (REL_LATTICE_LWW_HLC, AttrTag(11), "latest"),
            (REL_LATTICE_MONOTONIC_MAX_U64, AttrTag(12), "max_scalar"),
            (REL_LATTICE_ABSORBING_TOMBSTONE, AttrTag(13), "tombstoned"),
        ];

        let scope = id(0xAA);
        let author = id(0xBB);

        for (law, attr, expected_winner) in laws {
            let entity = id(0x10 + law);
            let rec_id = derive_facet_record_id(attr, &entity);
            let ops: [Op; 3] = match law {
                REL_LATTICE_IMMUTABLE => [
                    (300, 0, false, 10, 1, "late"),
                    (100, 2, false, 20, 5, "earliest"),
                    (200, 1, false, 30, 9, "middle"),
                ],
                REL_LATTICE_LWW_HLC => [
                    (100, 0, false, 999, 1, "old"),
                    (300, 5, false, 1, 2, "latest"),
                    (300, 4, false, 500, 9, "almost_latest"),
                ],
                REL_LATTICE_MONOTONIC_MAX_U64 => [
                    (900, 0, false, 50, 1, "high_ts_low_scalar"),
                    (100, 0, false, 500, 2, "max_scalar"),
                    (500, 0, false, 500, 1, "same_scalar_higher_ts_wait"),
                ],
                _ => [
                    (100, 0, false, 1, 1, "live_old"),
                    (200, 0, true, 0, 2, "tombstoned"),
                    (999, 9, false, 999, 9, "live_future_loses_to_tombstone"),
                ],
            };
            // Fix test case for MonotonicMaxU64 so `max_scalar` has strictly highest scalar.
            let ops = if law == REL_LATTICE_MONOTONIC_MAX_U64 {
                [
                    (900, 0, false, 50, 1, "high_ts_low_scalar"),
                    (100, 0, false, 777, 2, "max_scalar"),
                    (500, 0, false, 500, 1, "mid_scalar"),
                ]
            } else {
                ops
            };

            let mut stores: Vec<SpacetimeRelStore> = Vec::new();
            for perm in perms {
                let mut store = SpacetimeRelStore::new();
                store.register_attr(attr, law);
                for &idx in &perm {
                    let (hlc_ms, hlc_log, is_tomb, scalar, tb, label) = ops[idx];
                    let wf = if is_tomb {
                        Some(RelWireFact {
                            attr,
                            primary_entity: entity,
                            scalar_u64: 0,
                            edges: Vec::new(),
                            value_bytes: Vec::new(),
                            lattice_law: None,
                        })
                    } else {
                        Some(wire(attr, entity, scalar, vec![], label))
                    };
                    let _ = store.apply_record(
                        scope,
                        rec_id,
                        author,
                        hlc_ms,
                        hlc_log,
                        is_tomb,
                        tb,
                        wf,
                    );
                }
                stores.push(store);
            }

            // All 6 arrival permutations MUST produce byte-identical store state (all maps/sets)!
            for s in &stores[1..] {
                assert_eq!(&stores[0], s, "divergence on law={law}");
            }

            let rec = stores[0].get_record(&scope, &rec_id).unwrap();
            if law == REL_LATTICE_ABSORBING_TOMBSTONE {
                assert!(rec.is_tombstone);
                assert_eq!(stores[0].len_live(), 0);
            } else {
                assert!(!rec.is_tombstone);
                assert_eq!(rec.decode_value::<String>().unwrap(), expected_winner);
                assert_eq!(stores[0].len_live(), 1);
            }
        }
    }

    #[test]
    fn willow_entity_tombstone_dominance_both_orders_and_cid_orphan_refcounting() {
        let scope = id(0x01);
        let author = id(0x02);
        let entity = id(0x10);
        let anchor_attr = AttrTag(1);
        let facet_attr = AttrTag(2);
        let facet_rec = derive_facet_record_id(facet_attr, &entity);
        let cid_shared = Cid::from_mime_and_bytes("image/webp", b"shared-blob");
        let cid_only = Cid::from_mime_and_bytes("image/webp", b"entity-only-blob");

        // Order A: anchor + subordinate facet arrive first, then anchor tombstone arrives.
        let mut store_a = SpacetimeRelStore::new();
        let other_entity = id(0x20);
        let other_rec = other_entity;
        let _ = store_a.apply_record(
            scope,
            other_rec,
            author,
            10,
            0,
            false,
            1,
            Some(wire(
                anchor_attr,
                other_entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_shared.0 }],
                "other",
            )),
        );
        let _ = store_a.apply_record(
            scope,
            entity,
            author,
            20,
            0,
            false,
            2,
            Some(wire(
                anchor_attr,
                entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_shared.0 }],
                "anchor",
            )),
        );
        let _ = store_a.apply_record(
            scope,
            facet_rec,
            author,
            25,
            0,
            false,
            3,
            Some(wire(
                facet_attr,
                entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_only.0 }],
                "facet",
            )),
        );
        assert_eq!(store_a.cid_refcount(&cid_shared), 2);
        assert_eq!(store_a.cid_refcount(&cid_only), 1);
        assert_eq!(store_a.entity_facts(&entity).len(), 2);

        let tomb_out = store_a.apply_record(scope, entity, author, 50, 0, true, 9, None);
        assert!(tomb_out.accepted);
        assert!(tomb_out.entity_dominated);
        assert!(store_a.is_entity_dominated(&entity));
        assert_eq!(store_a.entity_facts(&entity).len(), 0);
        // Both anchor and subordinate facet emitted `-1` deltas.
        assert_eq!(tomb_out.deltas.len(), 2);
        assert!(tomb_out.deltas.iter().all(|d| d.weight == -1));
        // `cid_only` dropped to 0 (orphaned), while `cid_shared` stays at 1 (held by `other_entity`).
        assert_eq!(tomb_out.orphaned_cids, vec![cid_only]);
        assert_eq!(store_a.cid_refcount(&cid_only), 0);
        assert_eq!(store_a.cid_refcount(&cid_shared), 1);

        // Order B: anchor tombstone arrives BEFORE both anchor live and subordinate facet!
        let mut store_b = SpacetimeRelStore::new();
        let _ = store_b.apply_record(
            scope,
            other_rec,
            author,
            10,
            0,
            false,
            1,
            Some(wire(
                anchor_attr,
                other_entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_shared.0 }],
                "other",
            )),
        );
        let tomb_first = store_b.apply_record(scope, entity, author, 50, 0, true, 9, None);
        assert!(tomb_first.accepted);
        assert!(tomb_first.entity_dominated);

        let late_facet = store_b.apply_record(
            scope,
            facet_rec,
            author,
            999,
            0,
            false,
            3,
            Some(wire(
                facet_attr,
                entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_only.0 }],
                "late_zombie_facet",
            )),
        );
        assert!(!late_facet.accepted);
        assert!(late_facet.entity_dominated);
        assert!(late_facet.deltas.is_empty());

        let late_anchor = store_b.apply_record(
            scope,
            entity,
            author,
            999,
            0,
            false,
            2,
            Some(wire(
                anchor_attr,
                entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_shared.0 }],
                "late_zombie_anchor",
            )),
        );
        assert!(!late_anchor.accepted);
        assert!(late_anchor.entity_dominated);

        assert_eq!(store_a, store_b);

        // Updating `other_entity` keeping `cid_shared` must NOT falsely orphan `cid_shared`!
        let keep_cid = store_a.apply_record(
            scope,
            other_rec,
            author,
            60,
            0,
            false,
            5,
            Some(wire(
                anchor_attr,
                other_entity,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: cid_shared.0 }],
                "other-v2",
            )),
        );
        assert!(keep_cid.accepted);
        assert!(keep_cid.orphaned_cids.is_empty());
        assert_eq!(store_a.cid_refcount(&cid_shared), 1);

        // Hard purge of `other_entity` drops `cid_shared` to 0.
        let purged = store_a.purge_entity(&other_entity);
        assert!(purged.accepted);
        assert_eq!(purged.orphaned_cids, vec![cid_shared]);
        assert_eq!(store_a.cid_refcount(&cid_shared), 0);
    }

    #[test]
    fn covering_indexes_eav_ave_vae_and_tea_queries() {
        let mut store = SpacetimeRelStore::new();
        let scope = id(0x55);
        let author_a = id(0xA1);
        let author_b = id(0xB2);
        let root_post = id(0x30);
        let reply_1 = id(0x31);
        let reply_2 = id(0x32);
        let attr_post = AttrTag(100);
        let attr_reply = AttrTag(101);

        let _ = store.apply_record(
            scope,
            root_post,
            author_a,
            1_000,
            0,
            false,
            1,
            Some(wire(
                attr_post,
                root_post,
                0,
                vec![RelEdgeRef { kind: EDGE_AUTHOR, target: author_a }],
                "root",
            )),
        );
        let _ = store.apply_record(
            scope,
            reply_1,
            author_b,
            2_000,
            0,
            false,
            2,
            Some(wire(
                attr_reply,
                reply_1,
                0,
                vec![
                    RelEdgeRef { kind: EDGE_AUTHOR, target: author_b },
                    RelEdgeRef { kind: EDGE_PARENT, target: root_post },
                    RelEdgeRef { kind: EDGE_ROOT, target: root_post },
                ],
                "first reply",
            )),
        );
        let _ = store.apply_record(
            scope,
            reply_2,
            author_a,
            3_000,
            1,
            false,
            3,
            Some(wire(
                attr_reply,
                reply_2,
                0,
                vec![
                    RelEdgeRef { kind: EDGE_AUTHOR, target: author_a },
                    RelEdgeRef { kind: EDGE_PARENT, target: reply_1 },
                    RelEdgeRef { kind: EDGE_ROOT, target: root_post },
                ],
                "nested reply",
            )),
        );

        // EAV
        assert_eq!(store.entity_attr_facts(&reply_1, attr_reply).len(), 1);
        assert_eq!(
            store
                .first_entity_attr_fact(&root_post, attr_post)
                .unwrap()
                .decode_value::<String>()
                .unwrap(),
            "root"
        );

        // AVE
        assert_eq!(store.attr_facts(attr_reply).len(), 2);
        assert_eq!(store.attr_facts(attr_post).len(), 1);

        // VAE reverse-FK
        assert_eq!(store.count_reverse_fk(&root_post, EDGE_ROOT, Some(attr_reply)), 2);
        assert_eq!(store.count_reverse_fk(&root_post, EDGE_PARENT, None), 1);
        let root_children = store.reverse_fk_facts(&root_post, EDGE_ROOT, None);
        assert_eq!(root_children.len(), 2);
        assert_eq!(store.reverse_fk_facts(&author_a, EDGE_AUTHOR, None).len(), 2);

        // TEA causal timeline
        let asc: Vec<u64> = store
            .scope_timeline_facts(&scope, None)
            .into_iter()
            .map(|f| f.hlc_ms)
            .collect();
        assert_eq!(asc, vec![1_000, 2_000, 3_000]);

        let desc_top2: Vec<u64> = store
            .scope_timeline_facts_desc(&scope, Some(2))
            .into_iter()
            .map(|f| f.hlc_ms)
            .collect();
        assert_eq!(desc_top2, vec![3_000, 2_000]);

        // Purge single record updates all 4 covering indexes cleanly.
        let p = store.purge_record(&scope, &reply_2);
        assert!(p.accepted);
        assert_eq!(p.deltas.len(), 1);
        assert_eq!(store.count_reverse_fk(&root_post, EDGE_ROOT, None), 1);
        assert_eq!(store.scope_timeline_facts(&scope, None).len(), 2);

        // Covering index edge tags: EDGE_GROUP, EDGE_LOCAL_WINDOW, EDGE_VOUCHER
        let group_id = id(0x60);
        let local_win = id(0x61);
        let voucher_id = id(0x62);
        let local_post = id(0x63);
        let attr_local = AttrTag(102);
        const {
            assert!(EDGE_GROUP.0 < EDGE_CUSTOM_BASE.0);
            assert!(EDGE_LOCAL_WINDOW.0 < EDGE_CUSTOM_BASE.0);
            assert!(EDGE_VOUCHER.0 < EDGE_CUSTOM_BASE.0);
        }
        let _ = store.apply_record(
            scope,
            local_post,
            author_a,
            4_000,
            0,
            false,
            4,
            Some(wire(
                attr_local,
                local_post,
                0,
                vec![
                    RelEdgeRef { kind: EDGE_GROUP, target: group_id },
                    RelEdgeRef { kind: EDGE_LOCAL_WINDOW, target: local_win },
                    RelEdgeRef { kind: EDGE_VOUCHER, target: voucher_id },
                ],
                "local-group-vouched",
            )),
        );
        assert_eq!(store.count_reverse_fk(&group_id, EDGE_GROUP, Some(attr_local)), 1);
        assert_eq!(store.count_reverse_fk(&local_win, EDGE_LOCAL_WINDOW, Some(attr_local)), 1);
        assert_eq!(store.count_reverse_fk(&voucher_id, EDGE_VOUCHER, Some(attr_local)), 1);
        assert_eq!(store.reverse_fk_facts(&group_id, EDGE_GROUP, None).len(), 1);
        assert_eq!(store.reverse_fk_facts(&local_win, EDGE_LOCAL_WINDOW, None).len(), 1);
        assert_eq!(store.reverse_fk_facts(&voucher_id, EDGE_VOUCHER, None).len(), 1);
    }

    #[test]
    fn leapfrog_galloping_join_left_outer_join_and_zset_accumulator() {
        // Gallop lower bound edge cases
        let big: Vec<u32> = (0..10_000).map(|i| i * 3).collect();
        assert_eq!(gallop_lower_bound(&big, &0), 0);
        assert_eq!(gallop_lower_bound(&big, &1), 1);
        assert_eq!(gallop_lower_bound(&big, &300), 100);
        assert_eq!(gallop_lower_bound(&big, &301), 101);
        assert_eq!(gallop_lower_bound(&big, &29_997), 9_999);
        assert_eq!(gallop_lower_bound(&big, &30_000), 10_000);
        assert_eq!(gallop_lower_bound::<u32>(&[], &5), 0);

        // Leapfrog 2-way & multi-way intersection (skewed sizes + duplicates)
        let small = vec![0u32, 300, 300, 999, 29_997, 50_000];
        let mid = vec![300u32, 999, 1_500, 29_997];
        assert_eq!(gallop_intersect(&small, &big), vec![0, 300, 999, 29_997]);
        assert_eq!(
            gallop_multiway_intersect(&[big.as_slice(), mid.as_slice(), small.as_slice()]),
            vec![300, 999, 29_997]
        );
        assert!(gallop_multiway_intersect::<u32>(&[small.as_slice(), &[]]).is_empty());

        // Stateless Left Outer Join with fallback
        let parents: BTreeMap<u32, &str> = [(1, "alpha"), (3, "gamma")].into_iter().collect();
        let joined = left_outer_join_with_fallback(
            vec![(10, 1u32), (20, 2u32), (30, 3u32)],
            |&(_, fk)| fk,
            |fk| parents.get(fk).copied(),
            |(child_id, _), parent| (child_id, parent.unwrap_or("missing")),
        );
        assert_eq!(joined, vec![(10, "alpha"), (20, "missing"), (30, "gamma")]);

        // Micro-DBSP Z-Set accumulator: single-fire positive threshold & abelian cancellation
        let mut zset: ZSetAccumulator<&str> = ZSetAccumulator::new();
        assert_eq!(zset.apply_weight_delta("k1", 1), (1, true));
        assert_eq!(zset.apply_weight_delta("k1", 1), (2, false)); // never double-fires!
        assert_eq!(zset.apply_weight_delta("k1", -1), (1, false));
        assert_eq!(zset.apply_weight_delta("k1", -1), (0, false));
        assert_eq!(zset.len(), 0); // 0-weight entry evicted!
        assert!(!zset.is_present(&"k1"));
        // Re-crossing 0 -> 1 fires again
        assert_eq!(zset.apply_weight_delta("k1", 1), (1, true));
        assert_eq!(zset.positive_keys(), vec!["k1"]);

        // Clamping within [-MAX_ZSET_ABS_WEIGHT, MAX_ZSET_ABS_WEIGHT]
        assert_eq!(
            zset.apply_weight_delta("clamped", i64::MAX),
            (MAX_ZSET_ABS_WEIGHT, true)
        );
        assert_eq!(
            zset.apply_weight_delta("clamped", -MAX_ZSET_ABS_WEIGHT),
            (0, false)
        );
        assert_eq!(zset.weight(&"clamped"), 0);
    }

    #[test]
    fn author_aware_tombstone_dominance_blocks_forged_and_preserves_dual_authority() {
        let scope = id(0x70);
        let alice = id(0xA1);
        let bob = id(0xB2);
        let eve = id(0xE5);
        let chat_eid = id(0xC1);
        let wall_eid = id(0xC2);
        let attr = AttrTag(1);

        // 1. In-order: Alice's live chat arrives, then Eve's forged tombstone is rejected.
        let mut s_inorder = SpacetimeRelStore::new();
        let o1 = s_inorder.apply_record(
            scope,
            chat_eid,
            alice,
            100,
            0,
            false,
            1,
            Some(wire(attr, chat_eid, 0, vec![], "alice-chat")),
        );
        assert!(o1.accepted);
        let forged = s_inorder.apply_record(scope, chat_eid, eve, 999, 0, true, 9, None);
        assert!(!forged.accepted);
        assert!(!s_inorder.is_entity_dominated(&chat_eid));
        assert_eq!(
            s_inorder
                .first_entity_attr_fact(&chat_eid, attr)
                .unwrap()
                .decode_value::<String>()
                .unwrap(),
            "alice-chat"
        );

        // 2. Out-of-order: Eve's forged tombstone arrives BEFORE Alice's live chat -> evicted!
        let mut s_out_of_order = SpacetimeRelStore::new();
        let pre = s_out_of_order.apply_record(scope, chat_eid, eve, 999, 0, true, 9, None);
        assert!(pre.accepted);
        assert!(s_out_of_order.is_entity_dominated(&chat_eid));

        let alice_live = s_out_of_order.apply_record(
            scope,
            chat_eid,
            alice,
            100,
            0,
            false,
            1,
            Some(wire(attr, chat_eid, 0, vec![], "alice-chat")),
        );
        assert!(alice_live.accepted);
        assert!(!s_out_of_order.is_entity_dominated(&chat_eid));
        assert_eq!(s_inorder, s_out_of_order);

        // 3. Dual-authority owner (WallNote wall_owner = bob) dominates in BOTH orders!
        let mut w_inorder = SpacetimeRelStore::new();
        assert!(
            w_inorder
                .apply_record_with_authority(
                    scope,
                    wall_eid,
                    alice,
                    100,
                    0,
                    false,
                    1,
                    Some(wire(attr, wall_eid, 0, vec![], "wall-note")),
                    false,
                    &[bob],
                )
                .accepted
        );
        assert!(
            w_inorder
                .apply_record_with_authority(
                    scope,
                    wall_eid,
                    bob,
                    200,
                    0,
                    true,
                    2,
                    None,
                    true,
                    &[],
                )
                .accepted
        );
        assert!(w_inorder.is_entity_dominated(&wall_eid));
        assert!(w_inorder.first_entity_attr_fact(&wall_eid, attr).is_none());

        let mut w_out_of_order = SpacetimeRelStore::new();
        assert!(
            w_out_of_order
                .apply_record_with_authority(
                    scope,
                    wall_eid,
                    bob,
                    200,
                    0,
                    true,
                    2,
                    None,
                    true,
                    &[],
                )
                .accepted
        );
        let late_wall = w_out_of_order.apply_record_with_authority(
            scope,
            wall_eid,
            alice,
            100,
            0,
            false,
            1,
            Some(wire(attr, wall_eid, 0, vec![], "wall-note")),
            false,
            &[bob],
        );
        assert!(!late_wall.accepted);
        assert!(late_wall.entity_dominated);
        assert_eq!(w_inorder, w_out_of_order);

        // 4. Eve's higher-HLC tombstone followed by Alice's legitimate tombstone -> Alice dominates late live!
        let mut s_both_tombs = SpacetimeRelStore::new();
        assert!(s_both_tombs.apply_record(scope, chat_eid, eve, 9_999, 0, true, 9, None).accepted);
        let _ = s_both_tombs.apply_record(scope, chat_eid, alice, 200, 0, true, 2, None);
        let late_live = s_both_tombs.apply_record(
            scope,
            chat_eid,
            alice,
            100,
            0,
            false,
            1,
            Some(wire(attr, chat_eid, 0, vec![], "alice-chat")),
        );
        assert!(!late_live.accepted);
        assert!(late_live.entity_dominated);
        assert!(s_both_tombs.is_entity_dominated(&chat_eid));
    }

    #[test]
    fn silent_indictment_purge_zeroizes_payloads_orphans_cids_and_blocks_author_resurrection() {
        let scope = id(0x88);
        let bad_actor = id(0xB4);
        let indicted_eid = id(0xD1);
        let facet_attr = AttrTag(44);
        let facet_rec = derive_facet_record_id(facet_attr, &indicted_eid);
        let contraband_cid = Cid::from_mime_and_bytes("image/webp", b"indicted-media");

        // Order A: live anchor + subordinate facet exist first, then silent indictment purge runs.
        let mut store_a = SpacetimeRelStore::new();
        assert!(
            store_a
                .apply_record(
                    scope,
                    indicted_eid,
                    bad_actor,
                    100,
                    0,
                    false,
                    1,
                    Some(wire(
                        AttrTag(1),
                        indicted_eid,
                        0,
                        vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: contraband_cid.0 }],
                        "harmful-payload-to-zeroize",
                    )),
                )
                .accepted
        );
        assert!(
            store_a
                .apply_record(
                    scope,
                    facet_rec,
                    bad_actor,
                    110,
                    0,
                    false,
                    2,
                    Some(wire(facet_attr, indicted_eid, 0, vec![], "subordinate-facet")),
                )
                .accepted
        );
        assert_eq!(store_a.cid_refcount(&contraband_cid), 1);

        let purge_out = store_a.silent_indictment_purge_entities(scope, &[indicted_eid], 500, 0);
        assert!(purge_out.accepted);
        assert!(purge_out.entity_dominated);
        assert!(store_a.is_entity_indicted(&indicted_eid));
        assert!(store_a.is_entity_dominated(&indicted_eid));
        assert_eq!(purge_out.orphaned_cids, vec![contraband_cid]);
        assert_eq!(store_a.cid_refcount(&contraband_cid), 0);
        assert_eq!(purge_out.deltas.len(), 2);
        // Every emitted retraction delta already had its backing value_bytes stripped & zeroized.
        assert!(purge_out.deltas.iter().all(|d| d.weight == -1 && d.fact.value_bytes.is_empty()));
        assert!(store_a.entity_facts(&indicted_eid).is_empty());

        // Even the original author replaying a signed live anchor or facet cannot resurrect it!
        let replay = store_a.apply_record(
            scope,
            indicted_eid,
            bad_actor,
            9_999,
            9,
            false,
            99,
            Some(wire(AttrTag(1), indicted_eid, 0, vec![], "resurrection-attempt")),
        );
        assert!(!replay.accepted);
        assert!(replay.entity_dominated);

        // Order B: indictment purge arrives BEFORE the bad actor's delayed gossiped capsules!
        let mut store_b = SpacetimeRelStore::new();
        let pre_purge = store_b.silent_indictment_purge_entities(scope, &[indicted_eid], 500, 0);
        assert!(pre_purge.accepted);
        assert!(pre_purge.entity_dominated);

        let delayed_live = store_b.apply_record(
            scope,
            indicted_eid,
            bad_actor,
            100,
            0,
            false,
            1,
            Some(wire(
                AttrTag(1),
                indicted_eid,
                0,
                vec![RelEdgeRef { kind: EDGE_MEDIA_CID, target: contraband_cid.0 }],
                "delayed-harmful-payload",
            )),
        );
        assert!(!delayed_live.accepted);
        assert!(delayed_live.entity_dominated);
        assert_eq!(store_b.cid_refcount(&contraband_cid), 0);
        assert_eq!(store_a, store_b);
    }

    #[test]
    fn forward_wire_lattice_law_unknown_cbor_preservation_and_mutation_seq_monotonicity() {
        let scope = id(70);
        let author = id(71);
        let rec_id = id(72);
        let unregistered_attr = AttrTag(9_999);

        let mut store = SpacetimeRelStore::new();
        assert_eq!(store.mutation_seq(), 0);

        // 1. Unregistered AttrTag carrying wire lattice_law = REL_LATTICE_MONOTONIC_MAX_U64:
        //    higher scalar_u64 (1000) MUST dominate a newer HLC with lower scalar_u64 (10)!
        let high_scalar_older_hlc = wire(unregistered_attr, rec_id, 1_000, vec![], "v-max-1000")
            .with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64);
        let encoded_wf = high_scalar_older_hlc.encode_wire().unwrap();
        let decoded_wf = RelWireFact::decode_wire(&encoded_wf).unwrap();
        assert_eq!(decoded_wf.lattice_law, Some(REL_LATTICE_MONOTONIC_MAX_U64));

        let out1 = store.apply_record(scope, rec_id, author, 100, 0, false, 1, Some(decoded_wf));
        assert!(out1.accepted);
        assert_eq!(store.mutation_seq(), 1);

        let low_scalar_newer_hlc = wire(unregistered_attr, rec_id, 10, vec![], "v-low-10")
            .with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64);
        let out_rejected =
            store.apply_record(scope, rec_id, author, 500, 0, false, 2, Some(low_scalar_newer_hlc));
        assert!(!out_rejected.accepted);
        assert_eq!(store.mutation_seq(), 1, "rejected record must not bump mutation_seq");
        assert_eq!(store.get_record(&scope, &rec_id).unwrap().scalar_u64, 1_000);

        let higher_scalar = wire(unregistered_attr, rec_id, 2_500, vec![], "v-max-2500")
            .with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64);
        let out2 = store.apply_record(scope, rec_id, author, 200, 0, false, 3, Some(higher_scalar));
        assert!(out2.accepted);
        assert_eq!(store.mutation_seq(), 2);
        assert_eq!(store.get_record(&scope, &rec_id).unwrap().scalar_u64, 2_500);

        // 2. silent_indictment_purge_entities increments mutation_seq on accepted purges
        //    and leaves mutation_seq unchanged on idempotent duplicate purges.
        let purge1 = store.silent_indictment_purge_entities(scope, &[rec_id], 600, 0);
        assert!(purge1.accepted);
        assert_eq!(store.mutation_seq(), 3);
        let purge_dup = store.silent_indictment_purge_entities(scope, &[rec_id], 601, 0);
        assert!(!purge_dup.accepted);
        assert_eq!(store.mutation_seq(), 3);

        // 3. Unknown future CBOR map fields survive V1 read-modify-write losslessly!
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct V1Profile {
            handle: String,
            bio: String,
        }
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct V2Profile {
            handle: String,
            bio: String,
            pronouns_v2: String,
            badge_tier_v2: u64,
        }

        let v2_orig = V2Profile {
            handle: "alice".into(),
            bio: "old bio".into(),
            pronouns_v2: "she/her".into(),
            badge_tier_v2: 7,
        };
        let v2_cbor = cbor_encode(&v2_orig).unwrap();
        let mut v1_view: V1Profile = cbor_decode(&v2_cbor).unwrap();
        v1_view.bio = "updated bio from v1 node".into();

        let preserved_fact = RelWireFact::new_cbor_preserving(
            AttrTag(55),
            id(88),
            1,
            vec![],
            Some(&v2_cbor),
            &["handle", "bio"],
            &v1_view,
        )
        .unwrap();
        let roundtripped_v2: V2Profile = preserved_fact.decode_value().unwrap();
        assert_eq!(
            roundtripped_v2,
            V2Profile {
                handle: "alice".into(),
                bio: "updated bio from v1 node".into(),
                pronouns_v2: "she/her".into(),
                badge_tier_v2: 7,
            }
        );
    }

    #[test]
    fn sm35_unauthorized_anchor_tombstone_never_drops_subordinate_facets_across_all_6_orders() {
        let scope = id(0x91);
        let alice = id(0xA1);
        let bob = id(0xB2);
        let eve = id(0xE5);
        let post_eid = id(0xC9);
        let anchor_attr = AttrTag(1);
        let reaction_attr = AttrTag(2);
        let edit_attr = AttrTag(3);
        let reaction_rec = derive_facet_record_id(reaction_attr, &post_eid);
        let edit_rec = derive_facet_record_id(edit_attr, &post_eid);

        // 1. All 6 arrival permutations of {Alice live anchor, Bob reaction facet, Eve forged tombstone}
        //    AND {Alice live anchor, Alice own edit facet, Eve forged tombstone} MUST converge to
        //    identical live stores containing BOTH the anchor and the subordinate facet!
        let orders = [
            [0usize, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];

        for (facet_author, facet_rec, facet_attr, label) in [
            (bob, reaction_rec, reaction_attr, "bob-reaction"),
            (alice, edit_rec, edit_attr, "alice-edit"),
        ] {
            let mut stores = Vec::with_capacity(6);
            for order in &orders {
                let mut s = SpacetimeRelStore::new();
                for &step in order {
                    match step {
                        0 => {
                            s.apply_record(
                                scope,
                                post_eid,
                                alice,
                                100,
                                0,
                                false,
                                1,
                                Some(wire(anchor_attr, post_eid, 0, vec![], "alice-post")),
                            );
                        }
                        1 => {
                            s.apply_record(
                                scope,
                                facet_rec,
                                facet_author,
                                110,
                                0,
                                false,
                                2,
                                Some(wire(facet_attr, post_eid, 0, vec![], label)),
                            );
                        }
                        _ => {
                            // Eve injects a forged anchor tombstone with a far-future HLC!
                            s.apply_record(scope, post_eid, eve, 999_999, 9, true, 99, None);
                        }
                    }
                }
                assert!(!s.is_entity_dominated(&post_eid));
                assert!(!s.has_authoritative_entity_tombstone(&post_eid));
                assert_eq!(
                    s.entity_facts(&post_eid).len(),
                    2,
                    "order {order:?} for {label} must retain both anchor and subordinate facet"
                );
                stores.push(s);
            }
            for s in &stores[1..] {
                assert_eq!(s, &stores[0]);
            }
        }

        // 2. Conversely, all 6 arrival permutations of {Alice live anchor, Bob reaction facet,
        //    Alice genuine anchor tombstone} MUST converge to identical dominated stores with 0 live facts!
        let mut auth_stores = Vec::with_capacity(6);
        for order in &orders {
            let mut s = SpacetimeRelStore::new();
            for &step in order {
                match step {
                    0 => {
                        s.apply_record(
                            scope,
                            post_eid,
                            alice,
                            100,
                            0,
                            false,
                            1,
                            Some(wire(anchor_attr, post_eid, 0, vec![], "alice-post")),
                        );
                    }
                    1 => {
                        s.apply_record(
                            scope,
                            reaction_rec,
                            bob,
                            110,
                            0,
                            false,
                            2,
                            Some(wire(reaction_attr, post_eid, 0, vec![], "bob-reaction")),
                        );
                    }
                    _ => {
                        s.apply_record(scope, post_eid, alice, 200, 0, true, 5, None);
                    }
                }
            }
            assert!(s.is_entity_dominated(&post_eid));
            assert!(s.has_authoritative_entity_tombstone(&post_eid));
            assert!(s.entity_facts(&post_eid).is_empty(), "order {order:?} must leave 0 live facts");
            auth_stores.push(s);
        }
        for s in &auth_stores[1..] {
            assert_eq!(s, &auth_stores[0]);
        }
    }
}
