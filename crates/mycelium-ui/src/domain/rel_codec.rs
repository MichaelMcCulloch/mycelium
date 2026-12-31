//! Shared pure relational wire-fact encoder (`RelWireFact`) for `domain::tribunal_schema`
//! and `domain::social_schema`.
//!
//! Kept as an acyclic leaf module (`-> crate::error` + `mycelium_data`) so both
//! `tribunal_schema` and `social_schema` share one canonical CBOR wire-fact
//! constructor without cyclic imports.

use mycelium_data::DataError;
use mycelium_data::relational::{AttrTag, RelEdgeRef, RelWireFact};
use serde::Serialize;

use crate::error::UiError;

#[inline]
pub fn map_rel_err(e: DataError) -> UiError {
    UiError::InvalidIpcRequest(format!("relational record error: {e}"))
}

#[inline]
pub fn dedup_rel_edges(mut edges: Vec<RelEdgeRef>) -> Vec<RelEdgeRef> {
    edges.sort();
    edges.dedup();
    edges
}

#[inline]
pub fn finalize_rel_fact<T: Serialize>(
    attr: AttrTag,
    primary_entity: [u8; 32],
    scalar_u64: u64,
    edges: Vec<RelEdgeRef>,
    value: &T,
) -> Result<RelWireFact, UiError> {
    RelWireFact::new_cbor(attr, primary_entity, scalar_u64, dedup_rel_edges(edges), value)
        .map_err(map_rel_err)
}

#[inline]
pub fn finalize_rel_fact_preserving<T: Serialize>(
    attr: AttrTag,
    primary_entity: [u8; 32],
    scalar_u64: u64,
    edges: Vec<RelEdgeRef>,
    prev_cbor: Option<&[u8]>,
    known_keys: &[&str],
    value: &T,
) -> Result<RelWireFact, UiError> {
    RelWireFact::new_cbor_preserving(
        attr,
        primary_entity,
        scalar_u64,
        dedup_rel_edges(edges),
        prev_cbor,
        known_keys,
        value,
    )
    .map_err(map_rel_err)
}
