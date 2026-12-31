// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 3 Stub Device-AS Valley-Free BGP, `fd4d:7963::/32` ULA, and Flap Damping.

pub mod error;
pub mod fib;
pub mod flap;
pub mod policy;
pub mod verified_bgp;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use error::BgpError;
pub use fib::{
    BgpRibAnnounceOutcome, FibRoute, FibTable, LOCAL_PREF_DIRECT_WAN_UDP,
    LOCAL_PREF_EPHEMERAL_DIRECT, LOCAL_PREF_LAN, LOCAL_PREF_PEER_DERP, LOCAL_PREF_SELF_MESH,
    LocalPrefTier, LoopFreeAsVectorWitness, MAX_FIB_DAMPERS, MAX_FIB_ROUTES,
    MAX_ULA_DIRECTORY_ENTRIES, MED_QUANTUM_MS, MOBILE_BATTERY_MED_PENALTY,
    MYCELIUM_ULA_PREFIX_BYTES, MYCELIUM_ULA_PREFIX_U32, RouteSortKey, TransitRelayCandidate,
    UlaDirectory, VerifiedBgpRibMachine, VerifiedBgpRouteRank, bgp_route_strictly_better,
    clamped_relay_weight_q32, compute_clamped_relay_weights, compute_med, compute_tie_hash,
    extract_ula_peer_suffix, is_mycelium_ula, peer_id_to_ula_ipv6, quantize_med_q16,
    route_eligibility_scalar, select_transit_relay_weighted, tie_hash_32_lt,
    verify_source_ula_anti_spoof,
};
pub use flap::{
    DEFAULT_HANDOFF_CERT_MAX_SKEW_MS, FLAP_DECAY_TICK_MS, FLAP_DECAY_TICK_SECS, FlapDamper,
    FlapEventKind, K_FAST_5S_Q32, K_SLOW_5S_Q32, MAX_FLAPS_BEFORE_SUPPRESSION,
    MOBILITY_COALESCE_WINDOW_MS, MOBILITY_HANDOFF_APP_CTX, MobilityHandoffCert,
    PENALTY_ATTR_FAST, PENALTY_ATTR_SLOW, PENALTY_CEILING, PENALTY_HANDOFF_FAST,
    PENALTY_HANDOFF_SLOW, PENALTY_UNFLAGGED_COALESCE_FAST, PENALTY_UNFLAGGED_COALESCE_SLOW,
    PENALTY_WITHDRAWAL_FAST, PENALTY_WITHDRAWAL_SLOW, Q16_SCALE, REUSE_FLOOR,
    SUPPRESS_FAST_CUTOFF, SUPPRESS_SLOW_CUTOFF, decay_5s_step,
};
pub use verified_bgp::VerifiedFlapDamper;
pub use policy::{
    AdjacencyTier, EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS, LEASE_ECN_FULL_PCT, LEASE_ECN_START_PCT,
    LEASE_Q16_ONE, LEASE_Q16_SQUARED, LEASE_UTIL_CLAMP_Q16, MAX_AS_HOPS, NeighborSession,
    PEER_DERP_LEASE_APP_CTX, PeerDerpLease, RoutePolicyMetadata, bgp_hop_vector_loop_free_kernel,
    export_policy_allowed_scalar, is_hop_vector_exportable_loop_free,
    lease_ecn_backpressure_prob_q16, lease_hyperbolic_impedance_q16, should_export_route,
    validate_rib_in,
};

#[cfg(kani)]
mod kani_proofs {
    use core::cmp::Ordering;
    use mycelium_crypto::{PeerId, UserRootId};
    use mycelium_trust::REVERSE_DOMINANCE_CAP_Q32;
    use super::*;
    #[kani::proof]
    fn prove_ula_ipv6_prefix_and_96bit_bijection() {
        let p1 = PeerId(kani::any());
        let p2 = PeerId(kani::any());
        let ip1 = peer_id_to_ula_ipv6(&p1);
        let ip2 = peer_id_to_ula_ipv6(&p2);
        let oct1 = ip1.octets();
        assert_eq!(oct1[0], 0xfd);
        assert_eq!(oct1[1], 0x4d);
        assert_eq!(oct1[2], 0x79);
        assert_eq!(oct1[3], 0x63);
        assert!(is_mycelium_ula(&ip1));
        let suffix1 = extract_ula_peer_suffix(&ip1).expect("mycelium ULA");
        assert_eq!(&suffix1[..], &p1.0[20..32]);
        let same_lower_96 = p1.0[20..32] == p2.0[20..32];
        assert_eq!(ip1 == ip2, same_lower_96);
        assert!(verify_source_ula_anti_spoof(&p1, &ip1).is_ok());
        if !same_lower_96 { assert!(verify_source_ula_anti_spoof(&p1, &ip2).is_err()); }
        kani::cover!(!same_lower_96);
    }
    #[kani::proof]
    fn prove_valley_free_blocks_unauthorized_friend_transit() {
        let local_root = UserRootId(kani::any());
        let as_path_len: usize = kani::any();
        let has_valid_lease: bool = kani::any();
        let friend_transit_no_lease = export_policy_allowed_scalar(
            Some(local_root),
            AdjacencyTier::TrustedPeer,
            AdjacencyTier::TrustedPeer,
            AdjacencyTier::TrustedPeer,
            as_path_len,
            false,
            false,
            false,
            false,
        );
        assert!(!friend_transit_no_lease);
        if (1..=MAX_AS_HOPS).contains(&as_path_len) {
            let friend_transit_with_lease = export_policy_allowed_scalar(
                Some(local_root),
                AdjacencyTier::TrustedPeer,
                AdjacencyTier::TrustedPeer,
                AdjacencyTier::TrustedPeer,
                as_path_len,
                false,
                false,
                false,
                has_valid_lease,
            );
            assert_eq!(friend_transit_with_lease, has_valid_lease);
            let self_mesh_allowed = export_policy_allowed_scalar(
                Some(local_root),
                AdjacencyTier::SelfMesh(local_root),
                AdjacencyTier::SelfMesh(local_root),
                AdjacencyTier::SelfMesh(local_root),
                as_path_len,
                false,
                false,
                false,
                false,
            );
            assert!(self_mesh_allowed);
        }
        let ephemeral_export = export_policy_allowed_scalar(
            Some(local_root),
            AdjacencyTier::EphemeralDirect,
            AdjacencyTier::EphemeralDirect,
            AdjacencyTier::SelfMesh(local_root),
            1,
            false,
            false,
            false,
            true,
        );
        assert!(!ephemeral_export);
        kani::cover!(has_valid_lease && as_path_len == 2);
    }
    #[kani::proof]
    fn prove_flap_damper_decay_monotone_and_hysteresis() {
        let p_fast: u32 = kani::any();
        let p_slow: u32 = kani::any();
        kani::assume(p_fast <= PENALTY_CEILING);
        kani::assume(p_slow <= PENALTY_CEILING);
        let d_fast = decay_5s_step(p_fast, K_FAST_5S_Q32);
        let d_slow = decay_5s_step(p_slow, K_SLOW_5S_Q32);
        assert!(d_fast <= p_fast);
        assert!(d_slow <= p_slow);
        let mut damper = FlapDamper::from_parts_sanitized(p_fast, p_slow, true, None, None);
        if p_fast == 0 && p_slow == 0 {
            assert!(!damper.is_suppressed());
        }
        let was_suppressed = damper.is_suppressed();
        damper.decay_ticks(1);
        assert!(damper.p_fast() <= p_fast);
        assert!(damper.p_slow() <= p_slow);
        if damper.p_fast() < REUSE_FLOOR && damper.p_slow() < REUSE_FLOOR {
            assert!(!damper.is_suppressed());
        } else if was_suppressed {
            assert!(damper.is_suppressed());
        }
        let mut mobile = FlapDamper::new();
        mobile.record_event(10_000, FlapEventKind::VerifiedMobilityHandoff);
        mobile.record_event(11_200, FlapEventKind::VerifiedMobilityHandoff);
        mobile.record_event(12_500, FlapEventKind::VerifiedMobilityHandoff);
        assert_eq!(mobile.p_fast(), PENALTY_HANDOFF_FAST);
        assert_eq!(mobile.p_slow(), PENALTY_HANDOFF_SLOW);
        assert!(!mobile.is_suppressed());
        kani::cover!(p_fast >= REUSE_FLOOR && p_fast <= PENALTY_CEILING);
        kani::cover!(p_slow < REUSE_FLOOR && !damper.is_suppressed());
    }
    #[kani::proof]
    fn prove_fib_comparator_strict_total_order_and_hop_limit() {
        let a = RouteSortKey { local_pref: kani::any(), as_path_len: kani::any(),
            med: kani::any(), flap_penalty: kani::any(), tie_hash: kani::any(), };
        let b = RouteSortKey { local_pref: kani::any(), as_path_len: kani::any(),
            med: kani::any(), flap_penalty: kani::any(), tie_hash: kani::any(), };
        let c = RouteSortKey { local_pref: kani::any(), as_path_len: kani::any(),
            med: kani::any(), flap_penalty: kani::any(), tie_hash: kani::any(), };
        assert_eq!(a.compare(&a), Ordering::Equal);
        assert_eq!(a.compare(&b), b.compare(&a).reverse());
        if a.compare(&b) == Ordering::Equal { assert_eq!(a, b); }
        if a.compare(&b) == Ordering::Less && b.compare(&c) == Ordering::Less {
            assert_eq!(a.compare(&c), Ordering::Less);
        }
        let is_damped: bool = kani::any();
        let hops: usize = kani::any();
        let has_loop: bool = kani::any();
        let eph_expired: bool = kani::any();
        let eligible = route_eligibility_scalar(is_damped, hops, has_loop, eph_expired);
        assert_eq!(eligible, !is_damped && (1..=MAX_AS_HOPS).contains(&hops) && !has_loop && !eph_expired);
        let candidate = TransitRelayCandidate {
            peer_id: PeerId([1u8; 32]), eigentrust_q32: kani::any(),
            is_bad: kani::any(), med: kani::any(),
        };
        let w = clamped_relay_weight_q32(&candidate);
        assert!(w <= REVERSE_DOMINANCE_CAP_Q32);
        kani::cover!(a.compare(&b) == Ordering::Less && b.compare(&c) == Ordering::Less);
        kani::cover!(eligible && w == REVERSE_DOMINANCE_CAP_Q32);
    }
    #[kani::proof]
    fn prove_flap_pulser_suppression_and_ula_anti_spoof() {
        let mut damper = FlapDamper::new();
        for pulse in 0..5u64 {
            damper.record_event(pulse * 905_000, FlapEventKind::Withdrawal);
        }
        assert!(
            damper.p_fast() < SUPPRESS_FAST_CUTOFF
                && damper.p_slow() > SUPPRESS_SLOW_CUTOFF
                && damper.is_suppressed()
        );
        damper.decay_ticks(3_000);
        assert!(!damper.is_suppressed());
        let b1: [u8; 32] = kani::any();
        let b2: [u8; 32] = kani::any();
        let p1 = PeerId(b1);
        let p2 = PeerId(b2);
        let ula1 = peer_id_to_ula_ipv6(&p1);
        assert!(is_mycelium_ula(&ula1));
        assert!(verify_source_ula_anti_spoof(&p1, &ula1).is_ok());
        if b1[20..32] != b2[20..32] {
            assert!(verify_source_ula_anti_spoof(&p1, &peer_id_to_ula_ipv6(&p2)).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use mycelium_crypto::{PeerId, SuiteId, UserRootId, substrate_for_suite};
    use mycelium_trust::TAU_TRUSTED_Q32;
    use super::*;
    fn peer(tag: u8) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        bytes[31] = tag.wrapping_mul(3).wrapping_add(1);
        PeerId(bytes)
    }
    fn make_route(dst: PeerId, tier: AdjacencyTier, pref: u32, med: u32) -> FibRoute {
        FibRoute {
            destination: dst,
            next_hop: dst,
            as_path: vec![dst],
            inbound_tier: tier,
            origin_tier: tier,
            local_pref: pref,
            med,
            tie_hash: [0u8; 32],
            last_activity_unix_s: 1_000,
        }
    }
    #[test]
    fn fib_flap_handoff_and_valley_free_policy_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (vk_a, sk_a) = sub.sig_keygen(&[0x11u8; 64]).unwrap();
        let friend_a = PeerId::from_device_vk(&vk_a);
        let (self_node, friend_b, friend_c, sibling_phone) = (peer(0x01), peer(0x20), peer(0x30), peer(0x02));
        let my_root = UserRootId([0xEE; 32]);

        let mut fib = FibTable::new(self_node);
        let route_b = make_route(friend_b, AdjacencyTier::TrustedPeer, LOCAL_PREF_DIRECT_WAN_UDP, 15);
        fib.upsert_route(route_b, 1_500).unwrap();
        assert_eq!(fib.best_route(&friend_b, 1_500).map(|r| r.next_hop), Some(friend_b));

        let neighbor_b = NeighborSession {
            peer_id: friend_b,
            tier: AdjacencyTier::TrustedPeer,
            trust_score_q32: TAU_TRUSTED_Q32,
            last_activity_unix_s: 1_500,
        };
        let neighbor_c = NeighborSession {
            peer_id: friend_c,
            tier: AdjacencyTier::TrustedPeer,
            trust_score_q32: TAU_TRUSTED_Q32,
            last_activity_unix_s: 1_500,
        };
        let neighbor_phone = NeighborSession {
            peer_id: sibling_phone,
            tier: AdjacencyTier::SelfMesh(my_root),
            trust_score_q32: u32::MAX,
            last_activity_unix_s: 1_500,
        };

        let meta_from_a = RoutePolicyMetadata {
            destination: friend_a,
            next_hop: friend_a,
            as_path: vec![friend_a],
            inbound_tier: AdjacencyTier::TrustedPeer,
            origin_tier: AdjacencyTier::TrustedPeer,
            is_damped: false,
            last_activity_unix_s: 1_500,
        };
        assert!(!should_export_route(self_node, Some(my_root), &meta_from_a, &neighbor_c, None, TAU_TRUSTED_Q32, 1_500));
        let lease = PeerDerpLease::sign_new(SuiteId::MlKem1024MlDsa87.as_byte(), friend_a, friend_b, self_node, 10_000, 2_000, vk_a.clone(), &sk_a).unwrap();
        assert!(should_export_route(self_node, Some(my_root), &meta_from_a, &neighbor_b, Some(&lease), TAU_TRUSTED_Q32, 1_500));
        assert!(should_export_route(self_node, Some(my_root), &meta_from_a, &neighbor_phone, None, TAU_TRUSTED_Q32, 1_500));

        let ula_a = peer_id_to_ula_ipv6(&friend_a);
        let ula_b = peer_id_to_ula_ipv6(&friend_b);
        assert!(verify_source_ula_anti_spoof(&friend_a, &ula_a).is_ok());
        assert!(verify_source_ula_anti_spoof(&friend_a, &ula_b).is_err());

        let mut damper = FlapDamper::new();
        for (idx, ts) in [10_000u64, 11_200, 12_500].into_iter().enumerate() {
            let cert = MobilityHandoffCert::sign_new(SuiteId::MlKem1024MlDsa87.as_byte(), friend_a, idx as u64 + 1, ts, [idx as u8; 32], vk_a.clone(), &sk_a).unwrap();
            damper.record_mobility_update(friend_a, ts, Some(&cert)).unwrap();
        }
        assert!(!damper.is_suppressed() && damper.p_fast() == PENALTY_HANDOFF_FAST);

        assert!(lease.is_live_metadata(friend_a, friend_b, self_node, TAU_TRUSTED_Q32, 1_500));
        assert_eq!(lease_hyperbolic_impedance_q16(5_000, 10_000), 131_072);
        assert_eq!(lease_ecn_backpressure_prob_q16(7_250, 10_000), 32_768);
        assert_eq!(compute_med(25, 2, true), 25 + 40 + MOBILE_BATTERY_MED_PENALTY);
        let cand = TransitRelayCandidate {
            peer_id: friend_a,
            eigentrust_q32: u32::MAX,
            is_bad: false,
            med: 10,
        };
        assert_eq!(clamped_relay_weight_q32(&cand), mycelium_trust::REVERSE_DOMINANCE_CAP_Q32);
        assert!(validate_rib_in(self_node, Some(my_root), &meta_from_a, 1_500).is_ok());
        let route_lan = make_route(friend_b, AdjacencyTier::TrustedPeer, LOCAL_PREF_LAN, 25);
        assert_eq!(route_lan.compare_rfc4271(fib.best_route(&friend_b, 1_500).unwrap()), core::cmp::Ordering::Less);
        damper.decay_ticks(3_000);
        assert!(!damper.is_suppressed());
    }
}
