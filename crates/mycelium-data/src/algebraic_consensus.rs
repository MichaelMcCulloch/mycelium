// SPDX-License-Identifier: AGPL-3.0-or-later
//! Homomorphic $\mathbb{F}_{2^{64}}$ field arithmetic & sketch cells (`mycelium-data::algebraic_consensus`).

use serde::{Deserialize, Serialize};

use crate::verified_frontier_data::verified_sketch_indices;

/// Fixed number of baseline cells in a rateless algebraic sketch.
pub const ALGEBRAIC_SKETCH_CELLS: usize = 64;
/// Irreducible primitive pentanomial reduction constant $P(z) = z^{64} + z^4 + z^3 + z + 1$.
pub const GF64_REDUCTION: u64 = 0x1B;
/// Fixed non-zero generator in $\mathbb{F}_{2^{64}}$ for degree-4 Horner evaluation.
pub const GF64_GEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// Single homomorphic cell inside a rateless algebraic sketch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SketchCell { pub count: i32, pub id_xor: [u8; 32], pub check_xor: u64 }

/// Single-step multiplication by $z$ modulo $P(z) = z^{64} + z^4 + z^3 + z + 1$ in $\mathbb{F}_{2^{64}}$.
#[inline] #[must_use]
pub const fn gf64_xtime(a: u64) -> u64 {
    (a << 1) ^ (GF64_REDUCTION & 0u64.wrapping_sub(a >> 63))
}

/// Constant-step carryless multiplication in $\mathbb{F}_{2^{64}}$ modulo $P(z) = z^{64} + z^4 + z^3 + z + 1$.
#[inline] #[must_use]
pub const fn gf64_mul(mut a: u64, mut b: u64) -> u64 {
    let (mut acc, mut i) = (0u64, 0u8);
    while i < 64 {
        acc ^= a & 0u64.wrapping_sub(b & 1);
        a = gf64_xtime(a);
        b >>= 1;
        i += 1;
    }
    acc
}

#[inline]
const fn le_u64(b: &[u8; 32], off: usize) -> u64 {
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}

/// Degree-4 Horner polynomial over $\mathbb{F}_{2^{64}}$ with Frobenius cubic $p^3 \oplus p \cdot g$ and `| 1`.
#[inline] #[must_use]
pub fn gf64_frobenius_tag(digest: &[u8; 32]) -> u64 {
    let acc = [16, 8, 0].into_iter().fold(GF64_GEN ^ le_u64(digest, 24), |acc, off| {
        gf64_mul(acc, GF64_GEN) ^ le_u64(digest, off)
    });
    let sq = gf64_mul(acc, acc);
    (gf64_mul(sq, acc) ^ gf64_mul(acc, GF64_GEN)) | 1
}

/// Deterministically maps any 32-byte digest to 3 guaranteed-distinct cell indices in `0..64`.
#[inline] #[must_use]
pub fn sketch_cell_indices(digest: &[u8; 32]) -> [usize; 3] {
    let (b0, b1, b2) = digest.iter().enumerate().fold((0u8, 0u8, 0u8), |(b0, b1, b2), (i, &v)| {
        (
            b0 ^ v,
            b1 ^ v.rotate_left((i % 7) as u32 + 1),
            b2 ^ v.wrapping_mul((i as u8).wrapping_mul(37).wrapping_add(13)),
        )
    });
    let (i0, i1, i2) = verified_sketch_indices(b0, b1, b2);
    [i0, i1, i2]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spacetime_capsule::{
        IncrementalRatelessStore, peel_rateless_difference, rateless_symbol_maps_digest,
    };
    use std::collections::BTreeSet;

    fn mk_digest(ns: u8, idx: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"mycelium-algebraic-consensus-test");
        h.update(&[ns]);
        h.update(&idx.to_le_bytes());
        *h.finalize().as_bytes()
    }

    fn as_set(v: &[[u8; 32]]) -> BTreeSet<[u8; 32]> {
        v.iter().copied().collect()
    }

    #[test]
    fn gf64_field_axioms_and_reduction_hold() {
        assert_eq!(gf64_xtime(0), 0);
        assert_eq!(gf64_xtime(1), 2);
        assert_eq!(gf64_xtime(1u64 << 63), GF64_REDUCTION);
        let samples = [
            0u64,
            1,
            2,
            3,
            GF64_REDUCTION,
            GF64_GEN,
            u64::MAX,
            0x8000_0000_0000_0001,
            0x1234_5678_9ABC_DEF0,
        ];
        for &a in &samples {
            assert_eq!(gf64_mul(a, 0), 0);
            assert_eq!(gf64_mul(0, a), 0);
            assert_eq!(gf64_mul(a, 1), a);
            assert_eq!(gf64_mul(1, a), a);
            assert_eq!(gf64_mul(a, 2), gf64_xtime(a));
            for &b in &samples {
                assert_eq!(gf64_mul(a, b), gf64_mul(b, a));
                for &c in &samples {
                    assert_eq!(gf64_mul(gf64_mul(a, b), c), gf64_mul(a, gf64_mul(b, c)));
                    assert_eq!(gf64_mul(a, b ^ c), gf64_mul(a, b) ^ gf64_mul(a, c));
                }
            }
        }
    }

    #[test]
    fn frobenius_tag_invariants_and_single_bit_sensitivity() {
        for base in [[0u8; 32], [0xFFu8; 32], mk_digest(1, 7)] {
            let t = gf64_frobenius_tag(&base);
            assert_eq!(t & 1, 1);
            assert_ne!(t, 0);
            for byte_idx in 0..32 {
                for bit in 0..8 {
                    let mut flipped = base;
                    flipped[byte_idx] ^= 1 << bit;
                    let tf = gf64_frobenius_tag(&flipped);
                    assert_eq!(tf & 1, 1);
                    assert_ne!(tf, t, "flip at byte {byte_idx} bit {bit} collided");
                }
            }
        }
    }

    #[test]
    fn sketch_cell_indices_are_distinct_and_in_bounds() {
        let mut special = vec![[0u8; 32], [0xFFu8; 32]];
        special.extend((0..512u64).map(|i| mk_digest(2, i)));
        let mut seen_buckets = [false; ALGEBRAIC_SKETCH_CELLS];
        for d in special {
            let [i0, i1, i2] = sketch_cell_indices(&d);
            assert!(i0 < ALGEBRAIC_SKETCH_CELLS);
            assert!(i1 < ALGEBRAIC_SKETCH_CELLS);
            assert!(i2 < ALGEBRAIC_SKETCH_CELLS);
            assert_ne!(i0, i1);
            assert_ne!(i1, i2);
            assert_ne!(i0, i2);
            assert_eq!(sketch_cell_indices(&d), [i0, i1, i2]);
            seen_buckets[i0] = true;
            seen_buckets[i1] = true;
            seen_buckets[i2] = true;
        }
        assert!(seen_buckets.into_iter().all(|b| b), "512+ digests must cover all 64 cells");

        // Single-item rateless store populates `origin_cell` and maps cell `idx` iff `rateless_symbol_maps_digest(idx, &d)`.
        let d = mk_digest(2, 42);
        let mut s = IncrementalRatelessStore::new();
        assert!(s.insert(d));
        let tag = gf64_frobenius_tag(&d);
        assert_eq!(s.origin_cell(), SketchCell { count: 1, id_xor: d, check_xor: tag });
        assert!(rateless_symbol_maps_digest(0, &d));
        for (idx, cell) in s.prefix_cells().iter().enumerate() {
            if rateless_symbol_maps_digest(idx as u32, &d) {
                assert_eq!(*cell, SketchCell { count: 1, id_xor: d, check_xor: tag });
            } else {
                assert_eq!(*cell, SketchCell::default());
            }
        }
    }

    #[test]
    fn rateless_zero_delta_quiescent_empty_and_populated() {
        let empty_a = IncrementalRatelessStore::new();
        let empty_b = IncrementalRatelessStore::new();
        assert!(empty_a.is_empty());
        assert!(empty_a.matches_remote_origin(&empty_b.origin_cell()));
        let res_empty = peel_rateless_difference(empty_a.prefix_cells(), empty_b.prefix_cells());
        assert!(res_empty.origin_equal);
        assert!(res_empty.complete);
        assert!(res_empty.local_only.is_empty());
        assert!(res_empty.remote_only.is_empty());
        assert_eq!(res_empty.unpeeled_cells, 0);

        let shared: Vec<_> = (0..64u64).map(|i| mk_digest(3, i)).collect();
        let store_a = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let store_b = IncrementalRatelessStore::from_digests(shared.into_iter().rev());
        assert_eq!(store_a.len(), 64);
        assert_eq!(store_a.origin_cell(), store_b.origin_cell());
        assert!(store_a.matches_remote_origin(&store_b.origin_cell()));
        let res = peel_rateless_difference(&store_a.encode_symbols(0, 64), &store_b.encode_symbols(0, 64));
        assert!(res.origin_equal);
        assert!(res.complete);
        assert!(res.local_only.is_empty());
        assert!(res.remote_only.is_empty());
        assert_eq!(res.unpeeled_cells, 0);
    }

    #[test]
    fn rateless_one_delta_and_sixteen_delta_peel_symmetrically() {
        let base: Vec<_> = (0..100u64).map(|i| mk_digest(4, i)).collect();
        let mut a = IncrementalRatelessStore::from_digests(base.iter().copied());
        let b = IncrementalRatelessStore::from_digests(base.iter().copied());
        let extra = mk_digest(5, 1);
        assert!(a.insert(extra));
        assert!(!a.matches_remote_origin(&b.origin_cell()));

        let res_ab = peel_rateless_difference(a.prefix_cells(), b.prefix_cells());
        assert!(!res_ab.origin_equal);
        assert!(res_ab.complete);
        assert_eq!(res_ab.local_only, vec![extra]);
        assert!(res_ab.remote_only.is_empty());

        let res_ba = peel_rateless_difference(b.prefix_cells(), a.prefix_cells());
        assert!(res_ba.complete);
        assert!(res_ba.local_only.is_empty());
        assert_eq!(res_ba.remote_only, vec![extra]);

        // 16-delta: 8 local-only + 8 remote-only over 100 shared items.
        let mut a16 = IncrementalRatelessStore::from_digests(base.iter().copied());
        let mut b16 = IncrementalRatelessStore::from_digests(base.iter().copied());
        let loc16: BTreeSet<_> = (0..8u64).map(|i| { let d = mk_digest(6, i); a16.insert(d); d }).collect();
        let rem16: BTreeSet<_> = (0..8u64).map(|i| { let d = mk_digest(7, i); b16.insert(d); d }).collect();
        let peel16 = peel_rateless_difference(&a16.encode_symbols(0, 64), &b16.encode_symbols(0, 64));
        assert!(peel16.complete);
        assert_eq!(peel16.unpeeled_cells, 0);
        assert_eq!(as_set(&peel16.local_only), loc16);
        assert_eq!(as_set(&peel16.remote_only), rem16);
    }

    #[test]
    fn rateless_ninety_delta_asymmetric_and_cumulative_prefix_extension() {
        let shared: Vec<_> = (0..60u64).map(|i| mk_digest(8, i)).collect();
        let mut a = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let mut b = IncrementalRatelessStore::from_digests(shared.iter().copied());
        let loc: BTreeSet<_> = (0..45u64).map(|i| { let d = mk_digest(9, i); a.insert(d); d }).collect();
        let rem: BTreeSet<_> = (0..45u64).map(|i| { let d = mk_digest(10, i); b.insert(d); d }).collect();

        // 64 prefix symbols are insufficient for a 90-item symmetric difference.
        let partial = peel_rateless_difference(&a.encode_symbols(0, 64), &b.encode_symbols(0, 64));
        assert!(!partial.complete);
        assert!(partial.unpeeled_cells > 0);

        // Cumulative prefix extension: append symbols [64..192], [192..384], [384..512] without restarting.
        let mut sym_a = a.encode_symbols(0, 64);
        let mut sym_b = b.encode_symbols(0, 64);
        for (start, count) in [(64u32, 128usize), (192, 192), (384, 128)] {
            sym_a.extend(a.encode_symbols(start, count));
            sym_b.extend(b.encode_symbols(start, count));
        }
        assert_eq!(sym_a.len(), 512);
        let full = peel_rateless_difference(&sym_a, &sym_b);
        assert!(full.complete);
        assert_eq!(full.unpeeled_cells, 0);
        assert_eq!(as_set(&full.local_only), loc);
        assert_eq!(as_set(&full.remote_only), rem);

        // Asymmetric A \ B (20 items) vs B \ A (3 items) over 50 shared items.
        let shared2: Vec<_> = (0..50u64).map(|i| mk_digest(11, i)).collect();
        let mut asym_a = IncrementalRatelessStore::from_digests(shared2.iter().copied());
        let mut asym_b = IncrementalRatelessStore::from_digests(shared2.iter().copied());
        let only_a: BTreeSet<_> = (0..20u64).map(|i| { let d = mk_digest(12, i); asym_a.insert(d); d }).collect();
        let only_b: BTreeSet<_> = (0..3u64).map(|i| { let d = mk_digest(13, i); asym_b.insert(d); d }).collect();
        let fwd = peel_rateless_difference(&asym_a.encode_symbols(0, 128), &asym_b.encode_symbols(0, 128));
        let rev = peel_rateless_difference(&asym_b.encode_symbols(0, 128), &asym_a.encode_symbols(0, 128));
        assert!(fwd.complete && rev.complete);
        assert_eq!(as_set(&fwd.local_only), only_a);
        assert_eq!(as_set(&fwd.remote_only), only_b);
        assert_eq!(as_set(&rev.local_only), only_b);
        assert_eq!(as_set(&rev.remote_only), only_a);
    }

    #[test]
    fn rateless_insert_remove_replace_xor_cancellation_and_idempotence() {
        let mut store = IncrementalRatelessStore::new();
        let items: Vec<_> = (0..50u64).map(|i| mk_digest(14, i)).collect();
        for &d in &items {
            assert!(store.insert(d));
            assert!(!store.insert(d), "duplicate insert must be idempotent");
        }
        assert_eq!(store.len(), 50);
        let snap_cells = *store.prefix_cells();
        let snap_origin = store.origin_cell();

        // Duplicate insert and absent remove leave sketch completely unchanged.
        assert!(!store.insert(items[0]));
        assert!(!store.remove(&mk_digest(15, 999)));
        assert_eq!(store.prefix_cells(), &snap_cells);
        assert_eq!(store.origin_cell(), snap_origin);

        // Replace equivalence: replace(Some(old), new) == remove(old); insert(new).
        let new_item = mk_digest(16, 1);
        let mut expected = store.clone();
        assert!(expected.remove(&items[10]));
        assert!(expected.insert(new_item));
        store.replace(Some(items[10]), new_item);
        assert_eq!(store.prefix_cells(), expected.prefix_cells());
        assert_eq!(store.origin_cell(), expected.origin_cell());
        assert!(store.contains(&new_item));
        assert!(!store.contains(&items[10]));

        // replace(None, extra) == insert(extra).
        let extra = mk_digest(16, 2);
        store.replace(None, extra);
        assert!(expected.insert(extra));
        assert_eq!(store.prefix_cells(), expected.prefix_cells());

        // Removing everything cancels every cell back to zero.
        let all_cur: Vec<_> = store.digests().iter().copied().collect();
        for d in all_cur {
            assert!(store.remove(&d));
        }
        assert!(store.is_empty());
        assert_eq!(store.origin_cell(), SketchCell::default());
        assert_eq!(store.prefix_cells(), &[SketchCell::default(); ALGEBRAIC_SKETCH_CELLS]);
    }

    #[test]
    fn rateless_unpeelable_overload_signals_incomplete_without_panic() {
        let mut a = IncrementalRatelessStore::new();
        let mut b = IncrementalRatelessStore::new();
        let loc: BTreeSet<_> = (0..60u64).map(|i| { let d = mk_digest(17, i); a.insert(d); d }).collect();
        let rem: BTreeSet<_> = (0..60u64).map(|i| { let d = mk_digest(18, i); b.insert(d); d }).collect();
        let res = peel_rateless_difference(a.prefix_cells(), b.prefix_cells());
        assert!(!res.origin_equal);
        assert!(!res.complete);
        assert!(res.unpeeled_cells > 0);
        assert!(as_set(&res.local_only).is_subset(&loc));
        assert!(as_set(&res.remote_only).is_subset(&rem));
    }
}
