// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Seam & Scaling-Bound Suite for `mycelium-bgp` (Layer 3).
//!
//! Covers:
//! - Path-vector loop detection (`LoopDetected`), `MAX_AS_HOPS` enforcement, `EphemeralDirect`
//!   single-hop & 120s idle expiry, and `SelfMesh` root-binding validation in `validate_rib_in` / `FibTable`.
//! - 5-step RFC 4271 deterministic comparator, `LocalPrefTier` & `AdjacencyTier` Valley-Free
//!   export policy, `compute_med` with mobile battery penalty, and `PeerDerpLease` MBML quota/ECN/impedance.
//! - Dual-timescale `Q16.16` `FlapDamper` exponential decay, pulser suppression, `REUSE_FLOOR`
//!   hysteresis, and `MobilityHandoffCert` 15s coalescing vs unflagged penalty.
//! - `FibTable` & `UlaDirectory` (`fd4d:7963::/32`) 96-bit anti-spoof & 2,000-peer scaling bounds,
//!   plus Boehm Reverse Dominance clamped relay selection.

use core::cmp::Ordering;
use std::net::Ipv6Addr;

use mycelium_bgp::{
    AdjacencyTier, BgpError, DEFAULT_HANDOFF_CERT_MAX_SKEW_MS, EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS,
    FLAP_DECAY_TICK_MS, FibRoute, FibTable, FlapDamper, FlapEventKind, K_FAST_5S_Q32,
    K_SLOW_5S_Q32, LOCAL_PREF_DIRECT_WAN_UDP, LOCAL_PREF_EPHEMERAL_DIRECT, LOCAL_PREF_LAN,
    LOCAL_PREF_PEER_DERP, LOCAL_PREF_SELF_MESH, LocalPrefTier, MAX_AS_HOPS,
    MOBILE_BATTERY_MED_PENALTY, MOBILITY_COALESCE_WINDOW_MS, MYCELIUM_ULA_PREFIX_BYTES,
    MobilityHandoffCert, NeighborSession, PENALTY_CEILING, PENALTY_HANDOFF_FAST,
    PENALTY_HANDOFF_SLOW, PENALTY_UNFLAGGED_COALESCE_FAST, PENALTY_UNFLAGGED_COALESCE_SLOW,
    PeerDerpLease, REUSE_FLOOR, RoutePolicyMetadata, RouteSortKey, SUPPRESS_FAST_CUTOFF,
    SUPPRESS_SLOW_CUTOFF, TransitRelayCandidate, UlaDirectory, bgp_hop_vector_loop_free_kernel,
    clamped_relay_weight_q32, compute_clamped_relay_weights, compute_med, compute_tie_hash,
    decay_5s_step, export_policy_allowed_scalar, extract_ula_peer_suffix,
    is_hop_vector_exportable_loop_free, is_mycelium_ula, peer_id_to_ula_ipv6,
    route_eligibility_scalar, select_transit_relay_weighted, should_export_route, validate_rib_in,
    verify_source_ula_anti_spoof,
};
use mycelium_crypto::{PeerId, SuiteId, UserRootId, substrate_for_suite};
use mycelium_trust::{REVERSE_DOMINANCE_CAP_Q32, TAU_TRUSTED_Q32};

fn peer(id: u32) -> PeerId {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&id.to_be_bytes());
    b[20..24].copy_from_slice(&id.to_le_bytes());
    b[24..28].copy_from_slice(&(id.wrapping_mul(0x9E37_79B9)).to_be_bytes());
    b[28..32].copy_from_slice(&(id ^ 0xA5A5_5A5A).to_le_bytes());
    PeerId(b)
}

#[allow(clippy::too_many_arguments)]
fn make_route(
    dst: PeerId,
    next_hop: PeerId,
    as_path: Vec<PeerId>,
    tier: AdjacencyTier,
    pref: u32,
    med: u32,
    now_s: u64,
) -> FibRoute {
    FibRoute {
        destination: dst,
        next_hop,
        as_path,
        inbound_tier: tier,
        origin_tier: tier,
        local_pref: pref,
        med,
        tie_hash: [0u8; 32],
        last_activity_unix_s: now_s,
    }
}

#[test]
fn path_vector_loop_detection_hop_limits_and_rib_in_validation() {
    let local = peer(1);
    let p2 = peer(2);
    let p3 = peer(3);
    let p4 = peer(4);
    let my_root = UserRootId([0xAA; 32]);
    let foreign_root = UserRootId([0xBB; 32]);
    let now_s = 10_000u64;

    // 1. Loop detection across valid-length AS_PATH (<= MAX_AS_HOPS = 8),
    //    and HopLimitExceeded when > MAX_AS_HOPS
    assert_eq!(MAX_AS_HOPS, 8);
    for path in [
        vec![local],
        vec![local, p2],
        vec![p2, local],
        vec![peer(20), peer(21), peer(22), local, peer(24)],
    ] {
        let meta = RoutePolicyMetadata {
            destination: p4,
            next_hop: p2,
            as_path: path.clone(),
            inbound_tier: AdjacencyTier::TrustedPeer,
            origin_tier: AdjacencyTier::TrustedPeer,
            is_damped: false,
            last_activity_unix_s: now_s,
        };
        assert_eq!(
            validate_rib_in(local, Some(my_root), &meta, now_s),
            Err(BgpError::LoopDetected(local))
        );
        let mut fib = FibTable::new(local);
        let route = make_route(
            p4,
            p2,
            path,
            AdjacencyTier::TrustedPeer,
            LOCAL_PREF_DIRECT_WAN_UDP,
            10,
            now_s,
        );
        assert_eq!(fib.upsert_route(route, now_s), Err(BgpError::LoopDetected(local)));
    }

    // 2. Empty AS_PATH and > MAX_AS_HOPS rejected
    let empty_meta = RoutePolicyMetadata {
        destination: p4,
        next_hop: p2,
        as_path: vec![],
        inbound_tier: AdjacencyTier::TrustedPeer,
        origin_tier: AdjacencyTier::TrustedPeer,
        is_damped: false,
        last_activity_unix_s: now_s,
    };
    assert_eq!(
        validate_rib_in(local, Some(my_root), &empty_meta, now_s),
        Err(BgpError::HopLimitExceeded {
            hops: 0,
            max: MAX_AS_HOPS
        })
    );
    let over_hops: Vec<PeerId> = (10..=(10 + MAX_AS_HOPS as u32)).map(peer).collect();
    let too_long = RoutePolicyMetadata {
        as_path: over_hops,
        ..empty_meta.clone()
    };
    assert_eq!(
        validate_rib_in(local, Some(my_root), &too_long, now_s),
        Err(BgpError::HopLimitExceeded {
            hops: MAX_AS_HOPS + 1,
            max: MAX_AS_HOPS
        })
    );

    // 3. Damped route rejected
    let damped_meta = RoutePolicyMetadata {
        as_path: vec![p2],
        is_damped: true,
        ..empty_meta.clone()
    };
    assert_eq!(
        validate_rib_in(local, Some(my_root), &damped_meta, now_s),
        Err(BgpError::RouteDamped(p2))
    );

    // 4. SelfMesh requires matching local UserRootId
    let bad_self_mesh = RoutePolicyMetadata {
        as_path: vec![p2],
        inbound_tier: AdjacencyTier::SelfMesh(foreign_root),
        origin_tier: AdjacencyTier::SelfMesh(foreign_root),
        ..empty_meta.clone()
    };
    assert_eq!(
        validate_rib_in(local, Some(my_root), &bad_self_mesh, now_s),
        Err(BgpError::UnauthorizedTransit {
            inbound: p2,
            outbound: local
        })
    );

    // 5. EphemeralDirect must be 1-hop [next_hop] and idle < 120s
    let eph_2hop = RoutePolicyMetadata {
        as_path: vec![p2, p3],
        inbound_tier: AdjacencyTier::EphemeralDirect,
        origin_tier: AdjacencyTier::EphemeralDirect,
        ..empty_meta.clone()
    };
    assert_eq!(
        validate_rib_in(local, Some(my_root), &eph_2hop, now_s),
        Err(BgpError::HopLimitExceeded { hops: 2, max: 1 })
    );
    let eph_expired = RoutePolicyMetadata {
        as_path: vec![p2],
        inbound_tier: AdjacencyTier::EphemeralDirect,
        origin_tier: AdjacencyTier::EphemeralDirect,
        last_activity_unix_s: now_s - EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS,
        ..empty_meta
    };
    assert_eq!(
        validate_rib_in(local, Some(my_root), &eph_expired, now_s),
        Err(BgpError::EphemeralRouteExpired {
            peer: p2,
            idle_secs: EPHEMERAL_DIRECT_IDLE_TIMEOUT_SECS
        })
    );
    assert!(!route_eligibility_scalar(false, 0, false, false));
    assert!(!route_eligibility_scalar(false, MAX_AS_HOPS + 1, false, false));
    assert!(!route_eligibility_scalar(true, 1, false, false));
    assert!(!route_eligibility_scalar(false, 1, true, false));
    assert!(!route_eligibility_scalar(false, 1, false, true));
    assert!(route_eligibility_scalar(false, 2, false, false));
    assert!(route_eligibility_scalar(false, 8, false, false));

    // Pre-prepend hop-vector loop-free kernel & export helper (1..=7 exportable, 8 or dup rejected)
    assert!(!bgp_hop_vector_loop_free_kernel(0, false, false));
    for len in 1u8..8u8 {
        assert!(bgp_hop_vector_loop_free_kernel(len, false, false));
        assert!(!bgp_hop_vector_loop_free_kernel(len, true, false));
        assert!(!bgp_hop_vector_loop_free_kernel(len, false, true));
    }
    assert!(!bgp_hop_vector_loop_free_kernel(8, false, false));
    let hop7: Vec<PeerId> = (50..57u32).map(peer).collect();
    let hop8: Vec<PeerId> = (50..58u32).map(peer).collect();
    assert!(is_hop_vector_exportable_loop_free(local, &hop7));
    assert!(!is_hop_vector_exportable_loop_free(local, &hop8));
    assert!(!is_hop_vector_exportable_loop_free(local, &[peer(50), peer(51), peer(50)]));
}

#[test]
fn med_adjacency_tier_preference_and_valley_free_export_matrix() {
    // 1. LocalPrefTier strict hierarchy: Lan > DirectWanUdp > EphemeralDirect > SelfMesh > PeerDerp
    assert!(LocalPrefTier::Lan > LocalPrefTier::DirectWanUdp);
    assert!(LocalPrefTier::DirectWanUdp > LocalPrefTier::EphemeralDirect);
    assert!(LocalPrefTier::EphemeralDirect > LocalPrefTier::SelfMesh);
    assert!(LocalPrefTier::SelfMesh > LocalPrefTier::PeerDerp);
    assert_eq!(LocalPrefTier::Lan.as_u32(), LOCAL_PREF_LAN);
    assert_eq!(LocalPrefTier::DirectWanUdp.as_u32(), LOCAL_PREF_DIRECT_WAN_UDP);
    assert_eq!(LocalPrefTier::EphemeralDirect.as_u32(), LOCAL_PREF_EPHEMERAL_DIRECT);
    assert_eq!(LocalPrefTier::SelfMesh.as_u32(), LOCAL_PREF_SELF_MESH);
    assert_eq!(LocalPrefTier::PeerDerp.as_u32(), LOCAL_PREF_PEER_DERP);

    // 2. MED calculation with hops and mobile battery penalty
    assert_eq!(compute_med(30, 0, false), 30);
    assert_eq!(compute_med(30, 2, false), 70);
    assert_eq!(compute_med(30, 2, true), 70 + MOBILE_BATTERY_MED_PENALTY);

    // 3. 5-Step RFC 4271 RouteSortKey strict total order verification
    let k1 = RouteSortKey {
        local_pref: LOCAL_PREF_DIRECT_WAN_UDP,
        as_path_len: 2,
        med: 20,
        flap_penalty: 0,
        tie_hash: [0x10; 32],
    };
    let k2 = RouteSortKey {
        local_pref: LOCAL_PREF_PEER_DERP,
        as_path_len: 1,
        med: 1,
        flap_penalty: 0,
        tie_hash: [0x00; 32],
    };
    // Higher LOCAL_PREF wins regardless of shorter AS_PATH or lower MED
    assert_eq!(k1.compare(&k2), Ordering::Less);

    // Equal LOCAL_PREF: shorter AS_PATH wins
    let k3 = RouteSortKey {
        as_path_len: 1,
        med: 500,
        ..k1
    };
    assert_eq!(k3.compare(&k1), Ordering::Less);

    // Equal LOCAL_PREF & AS_PATH: lower MED wins
    let k4 = RouteSortKey { med: 10, ..k1 };
    assert_eq!(k4.compare(&k1), Ordering::Less);

    // Equal LOCAL_PREF, AS_PATH, MED: lower flap_penalty wins
    let k5 = RouteSortKey {
        flap_penalty: 1_000,
        ..k1
    };
    assert_eq!(k1.compare(&k5), Ordering::Less);

    // Equal first 4 fields: lower tie_hash wins
    let k6 = RouteSortKey {
        tie_hash: [0x01; 32],
        ..k1
    };
    assert_eq!(k6.compare(&k1), Ordering::Less);

    // 4. Valley-Free AdjacencyTier export matrix + PeerDerpLease metering/expiry/trust gate
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (vk_a, sk_a) = sub.sig_keygen(&[0x11; 64]).unwrap();
    let friend_a = PeerId::from_device_vk(&vk_a);
    let self_node = peer(100);
    let friend_b = peer(101);
    let phone_self = peer(102);
    let eph_peer = peer(103);
    let my_root = UserRootId([0xDD; 32]);
    let now_s = 50_000u64;

    let session_b = NeighborSession {
        peer_id: friend_b,
        tier: AdjacencyTier::TrustedPeer,
        trust_score_q32: TAU_TRUSTED_Q32,
        last_activity_unix_s: now_s,
    };
    let session_phone = NeighborSession {
        peer_id: phone_self,
        tier: AdjacencyTier::SelfMesh(my_root),
        trust_score_q32: u32::MAX,
        last_activity_unix_s: now_s,
    };
    let session_eph = NeighborSession {
        peer_id: eph_peer,
        tier: AdjacencyTier::EphemeralDirect,
        trust_score_q32: 0,
        last_activity_unix_s: now_s,
    };

    let route_from_a = RoutePolicyMetadata {
        destination: friend_a,
        next_hop: friend_a,
        as_path: vec![friend_a],
        inbound_tier: AdjacencyTier::TrustedPeer,
        origin_tier: AdjacencyTier::TrustedPeer,
        is_damped: false,
        last_activity_unix_s: now_s,
    };

    // Valley-free: TrustedPeer -> TrustedPeer blocked without lease
    assert!(!should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_b,
        None,
        TAU_TRUSTED_Q32,
        now_s
    ));
    // TrustedPeer -> SelfMesh (own device) allowed
    assert!(should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_phone,
        None,
        TAU_TRUSTED_Q32,
        now_s
    ));
    // TrustedPeer -> EphemeralDirect NEVER allowed even with lease
    let mut lease = PeerDerpLease::sign_new(
        SuiteId::MlKem1024MlDsa87.as_byte(),
        friend_a,
        friend_b,
        self_node,
        10_000,
        now_s + 500,
        vk_a,
        &sk_a,
    )
    .unwrap();
    assert!(!should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_eph,
        Some(&lease),
        TAU_TRUSTED_Q32,
        now_s
    ));
    // Valid lease unlocks TrustedPeer -> TrustedPeer transit
    assert!(should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_b,
        Some(&lease),
        TAU_TRUSTED_Q32,
        now_s
    ));
    // Insufficient sponsor trust blocks transit
    assert!(!should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_b,
        Some(&lease),
        TAU_TRUSTED_Q32 - 1,
        now_s
    ));
    // Split horizon: never export back to next_hop (friend_a)
    let session_a = NeighborSession {
        peer_id: friend_a,
        tier: AdjacencyTier::TrustedPeer,
        trust_score_q32: TAU_TRUSTED_Q32,
        last_activity_unix_s: now_s,
    };
    assert!(!should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_a,
        Some(&lease),
        TAU_TRUSTED_Q32,
        now_s
    ));
    // Exhausted MBML byte quota revokes lease export
    assert_eq!(lease.remaining_bytes(), 10_000);
    lease.consume_bytes(7_250).unwrap();
    assert_eq!(lease.ecn_backpressure_prob_q16(), 32_768);
    assert!(lease.hyperbolic_impedance_q16() > 65_536);
    lease.consume_bytes(2_750).unwrap();
    assert_eq!(lease.remaining_bytes(), 0);
    assert!(!should_export_route(
        self_node,
        Some(my_root),
        &route_from_a,
        &session_b,
        Some(&lease),
        TAU_TRUSTED_Q32,
        now_s
    ));
    assert_eq!(
        lease.consume_bytes(1),
        Err(BgpError::PeerDerpLeaseQuotaExhausted)
    );
    // EphemeralDirect inbound route never exported even to SelfMesh
    assert!(!export_policy_allowed_scalar(
        Some(my_root),
        AdjacencyTier::EphemeralDirect,
        AdjacencyTier::EphemeralDirect,
        AdjacencyTier::SelfMesh(my_root),
        1,
        false,
        false,
        false,
        true
    ));
}

#[test]
fn route_flap_exponential_dampening_pulser_suppression_and_halflife_decay() {
    // Sanitized constructor forbids (p_fast=0, p_slow=0, suppressed=true) (SM-11)
    let sanitized_zero = FlapDamper::from_parts_sanitized(0, 0, true, None, None);
    assert!(!sanitized_zero.is_suppressed());
    assert!(sanitized_zero.is_quiescent());

    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (vk, sk) = sub.sig_keygen(&[0x55; 64]).unwrap();
    let roaming_peer = PeerId::from_device_vk(&vk);

    // 1. Verified mobility handoffs coalesce within 3s window without suppressing
    let mut mobile_damper = FlapDamper::new();
    for step in 0..6u64 {
        let ts = 100_000 + step * 500;
        let cert = MobilityHandoffCert::sign_new(
            SuiteId::MlKem1024MlDsa87.as_byte(),
            roaming_peer,
            step + 1,
            ts,
            [step as u8; 32],
            vk.clone(),
            &sk,
        )
        .unwrap();
        mobile_damper
            .record_mobility_update(roaming_peer, ts, Some(&cert))
            .unwrap();
    }
    assert!(!mobile_damper.is_suppressed());
    assert_eq!(mobile_damper.p_fast(), PENALTY_HANDOFF_FAST);
    assert_eq!(mobile_damper.p_slow(), PENALTY_HANDOFF_SLOW);

    // 2. Expired/skewed MobilityHandoffCert falls back to UnflaggedMobilityUpdate penalty
    let stale_cert = MobilityHandoffCert::sign_new(
        SuiteId::MlKem1024MlDsa87.as_byte(),
        roaming_peer,
        99,
        100_000,
        [0xAA; 32],
        vk,
        &sk,
    )
    .unwrap();
    let mut unflagged_damper = FlapDamper::new();
    let err = unflagged_damper
        .record_mobility_update(
            roaming_peer,
            100_000 + DEFAULT_HANDOFF_CERT_MAX_SKEW_MS + 1,
            Some(&stale_cert),
        )
        .unwrap_err();
    assert!(matches!(err, BgpError::InvalidMobilityHandoffCert(_)));
    assert_eq!(unflagged_damper.p_fast(), PENALTY_UNFLAGGED_COALESCE_FAST);
    assert_eq!(unflagged_damper.p_slow(), PENALTY_UNFLAGGED_COALESCE_SLOW);
    // Subsequent unflagged update past the 15s coalesce window accrues fresh penalty
    unflagged_damper
        .record_mobility_update(
            roaming_peer,
            100_000 + DEFAULT_HANDOFF_CERT_MAX_SKEW_MS + MOBILITY_COALESCE_WINDOW_MS + 100,
            None,
        )
        .unwrap();
    assert!(unflagged_damper.p_fast() > PENALTY_UNFLAGGED_COALESCE_FAST);

    // 3. Fast storm suppression + PENALTY_CEILING saturation
    let mut storm = FlapDamper::new();
    for i in 0..40u64 {
        storm.record_event(i * 100, FlapEventKind::Withdrawal);
        assert!(storm.p_fast() <= PENALTY_CEILING);
        assert!(storm.p_slow() <= PENALTY_CEILING);
    }
    assert!(storm.is_suppressed());
    assert!(storm.p_fast() >= SUPPRESS_FAST_CUTOFF);

    // 4. Slow-register pulser attack (withdrawals spaced 905s apart evade fast half-life
    //    but accumulate in slow register until SUPPRESS_SLOW_CUTOFF triggers)
    let mut pulser = FlapDamper::new();
    for pulse in 0..5u64 {
        pulser.record_event(pulse * 905_000, FlapEventKind::Withdrawal);
    }
    assert!(pulser.p_fast() < SUPPRESS_FAST_CUTOFF);
    assert!(pulser.p_slow() >= SUPPRESS_SLOW_CUTOFF);
    assert!(pulser.is_suppressed());

    // 5. Monotonic exponential 5s half-life decay & REUSE_FLOOR hysteresis
    let mut prev_fast = pulser.p_fast();
    let mut prev_slow = pulser.p_slow();
    let mut ticks = 0u64;
    while pulser.is_suppressed() {
        pulser.decay_ticks(1);
        ticks += 1;
        assert!(pulser.p_fast() <= prev_fast);
        assert!(pulser.p_slow() <= prev_slow);
        prev_fast = pulser.p_fast();
        prev_slow = pulser.p_slow();
        if pulser.p_fast() >= REUSE_FLOOR || pulser.p_slow() >= REUSE_FLOOR {
            assert!(pulser.is_suppressed());
        }
        assert!(ticks < 5_000, "pulser penalty failed to decay below REUSE_FLOOR");
    }
    assert!(!pulser.is_suppressed());
    assert!(pulser.p_fast() < REUSE_FLOOR && pulser.p_slow() < REUSE_FLOOR);
    assert_eq!(decay_5s_step(0, K_FAST_5S_Q32), 0);
    assert!(decay_5s_step(100_000, K_SLOW_5S_Q32) < 100_000);
    let _ = FLAP_DECAY_TICK_MS;
}

#[test]
fn fib_boundedness_ula_anti_spoof_and_2000_peer_scaling() {
    let local = peer(0);
    let mut fib = FibTable::new(local);
    let mut ula_dir = UlaDirectory::new();
    let now_s = 1_760_000_000u64;

    // 1. Verify ULA fd4d:7963::/32 derivation & anti-spoof across 2,000 synthetic peers
    for i in 1..=2_000u32 {
        let dst = peer(i);
        let nh = peer(((i - 1) % 32) + 1);
        let ula = peer_id_to_ula_ipv6(&dst);
        assert!(is_mycelium_ula(&ula));
        assert_eq!(&ula.octets()[0..4], &MYCELIUM_ULA_PREFIX_BYTES);
        let suffix = extract_ula_peer_suffix(&ula).unwrap();
        assert_eq!(&suffix[..], &dst.0[20..32]);
        verify_source_ula_anti_spoof(&dst, &ula).unwrap();
        ula_dir.register(dst);

        // Install primary DirectWanUdp route and backup PeerDerp route
        let primary = make_route(
            dst,
            nh,
            vec![nh, dst],
            AdjacencyTier::TrustedPeer,
            LOCAL_PREF_DIRECT_WAN_UDP,
            compute_med(25 + (i % 40), 2, i % 5 == 0),
            now_s,
        );
        fib.upsert_route(primary, now_s).unwrap();

        if i <= 200 {
            let backup_nh = peer(33);
            let backup = make_route(
                dst,
                backup_nh,
                vec![backup_nh, dst],
                AdjacencyTier::TrustedPeer,
                LOCAL_PREF_PEER_DERP,
                10,
                now_s,
            );
            fib.upsert_route(backup, now_s).unwrap();
        }
    }

    // Verify O(log N) reverse lookup & best-route resolution across all 2,000 peers
    for i in 1..=2_000u32 {
        let dst = peer(i);
        let ula = peer_id_to_ula_ipv6(&dst);
        assert_eq!(fib.lookup_peer_by_ula(&ula), Some(dst));
        assert_eq!(ula_dir.lookup_by_ipv6(&ula), Some(dst));
        let best = fib.best_route(&dst, now_s).unwrap();
        assert_eq!(best.local_pref, LOCAL_PREF_DIRECT_WAN_UDP);
        assert_eq!(best.tie_hash, compute_tie_hash(&local, &best.next_hop));
    }

    // Anti-spoof catches foreign prefix and wrong-peer ULA
    let foreign_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    assert!(!is_mycelium_ula(&foreign_v6));
    assert_eq!(extract_ula_peer_suffix(&foreign_v6), None);
    assert_eq!(
        verify_source_ula_anti_spoof(&peer(1), &foreign_v6),
        Err(BgpError::InvalidUlaAddress(foreign_v6))
    );
    let spoof_ula = peer_id_to_ula_ipv6(&peer(2));
    assert!(matches!(
        verify_source_ula_anti_spoof(&peer(1), &spoof_ula),
        Err(BgpError::SourceAddressSpoofed { .. })
    ));

    // Dampening primary path for peer(1) causes automatic failover to PeerDerp backup
    // without needing manual sync_damper_state (SM-11)!
    let p1 = peer(1);
    let nh1 = peer(1);
    let mut last_snap = FlapDamper::new();
    for k in 0..8u64 {
        last_snap = fib.record_flap_event(p1, nh1, k * 1_000, FlapEventKind::Withdrawal);
    }
    assert!(last_snap.is_suppressed());
    let failover = fib.best_route(&p1, now_s).unwrap();
    assert_eq!(failover.local_pref, LOCAL_PREF_PEER_DERP);
    assert_eq!(failover.next_hop, peer(33));

    // Advancing flap dampers past slow 7,200s half-life decays suppression and restores DirectWanUdp primary
    fib.advance_flap_dampers(30_000_000);
    let restored = fib.best_route(&p1, now_s).unwrap();
    assert_eq!(restored.local_pref, LOCAL_PREF_DIRECT_WAN_UDP);

    // EphemeralDirect idle expiration & purge MUST prune dampers and ula_dir (SM-11)!
    let eph_dst = peer(2_500);
    let eph_ula = peer_id_to_ula_ipv6(&eph_dst);
    let eph_route = make_route(
        eph_dst,
        eph_dst,
        vec![eph_dst],
        AdjacencyTier::EphemeralDirect,
        LOCAL_PREF_EPHEMERAL_DIRECT,
        5,
        now_s,
    );
    fib.upsert_route(eph_route, now_s).unwrap();
    let _ = fib.record_flap_event(
        eph_dst,
        eph_dst,
        now_s * 1_000,
        FlapEventKind::UnflaggedMobilityUpdate,
    );
    assert_eq!(fib.lookup_peer_by_ula(&eph_ula), Some(eph_dst));
    assert!(fib.damper(eph_dst, eph_dst).is_some());
    assert!(fib.best_route(&eph_dst, now_s + 119).is_some());
    assert!(fib.best_route(&eph_dst, now_s + 120).is_none());
    assert_eq!(fib.purge_expired_ephemeral(now_s + 120), 1);
    assert_eq!(
        fib.lookup_peer_by_ula(&eph_ula),
        None,
        "expired ephemeral peer must be pruned from UlaDirectory"
    );
    assert!(
        fib.damper(eph_dst, eph_dst).is_none(),
        "unsuppressed damper for expired ephemeral peer must be pruned"
    );

    // Explicit route removal also prunes UlaDirectory and unsuppressed dampers
    let transient_dst = peer(2_501);
    let transient_ula = peer_id_to_ula_ipv6(&transient_dst);
    let transient_route = make_route(
        transient_dst,
        transient_dst,
        vec![transient_dst],
        AdjacencyTier::TrustedPeer,
        LOCAL_PREF_DIRECT_WAN_UDP,
        8,
        now_s,
    );
    fib.upsert_route(transient_route, now_s).unwrap();
    let _ = fib.record_flap_event(
        transient_dst,
        transient_dst,
        now_s * 1_000,
        FlapEventKind::AttributeChange,
    );
    assert_eq!(fib.lookup_peer_by_ula(&transient_ula), Some(transient_dst));
    assert!(fib.remove_route(transient_dst, transient_dst).is_some());
    assert_eq!(fib.lookup_peer_by_ula(&transient_ula), None);
    assert!(fib.damper(transient_dst, transient_dst).is_none());

    // Boehm Reverse Dominance Cap relay selection across 64 candidates
    let mut relay_cands: Vec<TransitRelayCandidate> = (1..=64u32)
        .map(|i| TransitRelayCandidate {
            peer_id: peer(3_000 + i),
            eigentrust_q32: if i == 1 { u32::MAX } else { TAU_TRUSTED_Q32 + i * 1_000_000 },
            is_bad: i == 2,
            med: 10 + i,
        })
        .collect();
    assert_eq!(clamped_relay_weight_q32(&relay_cands[0]), REVERSE_DOMINANCE_CAP_Q32);
    assert_eq!(clamped_relay_weight_q32(&relay_cands[1]), 0);
    let weights = compute_clamped_relay_weights(&relay_cands);
    assert_eq!(weights.len(), 63);
    assert!(weights.iter().all(|&(_, w)| w <= REVERSE_DOMINANCE_CAP_Q32));
    for seed in 0..100u64 {
        let picked = select_transit_relay_weighted(&relay_cands, seed * 7919).unwrap();
        assert!(!picked.is_bad);
    }
    relay_cands.iter_mut().for_each(|c| c.is_bad = true);
    assert!(select_transit_relay_weighted(&relay_cands, 42).is_none());
}

#[test]
fn verified_bgp_rib_machine_hard_caps_zero_export_churn_and_12_flap_cutoff() {
    use mycelium_bgp::{
        MAX_FIB_DAMPERS, MAX_FIB_ROUTES, MAX_FLAPS_BEFORE_SUPPRESSION, MAX_ULA_DIRECTORY_ENTRIES,
        bgp_route_strictly_better, quantize_med_q16,
    };

    assert_eq!(MAX_FIB_ROUTES, 4_096);
    assert_eq!(MAX_FIB_DAMPERS, 12_288);
    assert_eq!(MAX_ULA_DIRECTORY_ENTRIES, 4_096);
    assert_eq!(MAX_FLAPS_BEFORE_SUPPRESSION, 12);

    let local = peer(10);
    let mut fib = FibTable::new(local);
    let now_s = 1_800_000_000u64;

    // 1. Law III: non-adjacent AS cycle [A, B, A] rejected by LoopFreeAsVectorWitness
    let p_a = peer(20);
    let p_b = peer(21);
    let cyclic_route = make_route(
        p_b,
        p_a,
        vec![p_a, p_b, p_a],
        AdjacencyTier::TrustedPeer,
        LOCAL_PREF_DIRECT_WAN_UDP,
        16,
        now_s,
    );
    assert_eq!(
        fib.announce_route(cyclic_route, now_s),
        Err(BgpError::LoopDetected(p_a))
    );

    // 2. Law II + Law IV: first route emits 1 export permit; duplicate, sub-16ms MED jitter,
    //    and inferior backup emit 0 export permits; strictly better route emits 1 export permit.
    let dst = peer(100);
    let nh1 = peer(101);
    let nh2 = peer(102);
    let r1 = make_route(
        dst,
        nh1,
        vec![nh1, dst],
        AdjacencyTier::TrustedPeer,
        LOCAL_PREF_DIRECT_WAN_UDP,
        20,
        now_s,
    );
    let out1 = fib.announce_route(r1.clone(), now_s).unwrap();
    assert_eq!(out1.export_permits, 1);

    // Exact duplicate announcement -> 0 export permits
    let out_dup = fib.announce_route(r1.clone(), now_s).unwrap();
    assert_eq!(out_dup.export_permits, 0);

    // Sub-16ms MED jitter within [16..31] (quantize_med_q16(18) == quantize_med_q16(20) == 16) -> 0 export permits
    assert_eq!(quantize_med_q16(18), 16);
    assert_eq!(quantize_med_q16(31), 16);
    let mut r1_jitter = r1.clone();
    r1_jitter.med = 18;
    let out_jitter = fib.announce_route(r1_jitter, now_s).unwrap();
    assert_eq!(out_jitter.export_permits, 0);

    // Inferior PeerDerp backup -> installed as backup, 0 export permits
    let r_backup = make_route(
        dst,
        nh2,
        vec![nh2, dst],
        AdjacencyTier::TrustedPeer,
        LOCAL_PREF_PEER_DERP,
        5,
        now_s,
    );
    let out_backup = fib.announce_route(r_backup, now_s).unwrap();
    assert!(out_backup.installed);
    assert_eq!(out_backup.export_permits, 0);

    // Strictly better LAN route -> 1 export permit
    let r_lan = make_route(
        dst,
        nh2,
        vec![nh2, dst],
        AdjacencyTier::TrustedPeer,
        LOCAL_PREF_LAN,
        16,
        now_s,
    );
    assert!(bgp_route_strictly_better(
        &r_lan.verified_rank_with_penalty(0),
        &r1.verified_rank_with_penalty(0)
    ));
    let out_lan = fib.announce_route(r_lan, now_s).unwrap();
    assert_eq!(out_lan.export_permits, 1);

    // 3. Law II FlapDamper: <= 12 non-coalesced route flaps suppress across Withdrawal (3 burst / 4 sustained),
    //    UnflaggedMobilityUpdate (4 non-coalesced), and AttributeChange (7 non-coalesced).
    {
        let mut d_burst = FlapDamper::new();
        for flap_idx in 0..3u64 {
            d_burst.record_event(1_000 + flap_idx * 100, FlapEventKind::Withdrawal);
        }
        assert!(
            d_burst.is_suppressed(),
            "Withdrawal burst must suppress in 3 <= 12 flaps"
        );
    }
    for (kind, sustained_flaps) in [
        (FlapEventKind::Withdrawal, 4u64),
        (FlapEventKind::UnflaggedMobilityUpdate, 4u64),
        (FlapEventKind::AttributeChange, 7u64),
    ] {
        let mut d_sustained = FlapDamper::new();
        for flap_idx in 0..sustained_flaps {
            d_sustained.record_event(1_000 + flap_idx * (MOBILITY_COALESCE_WINDOW_MS + 100), kind);
        }
        assert!(
            d_sustained.is_suppressed(),
            "{kind:?} sustained non-coalesced flapping must suppress in {sustained_flaps} <= 12 flaps"
        );
    }

    // 4. Law I Hard Caps: flood 4,500 routes & ULA entries + 13,000 suppressed attacker dampers
    let mut cap_fib = FibTable::new(local);
    let local_ula = cap_fib.local_ula_ipv6();
    for i in 1..=4_500u32 {
        let p = peer(10_000 + i);
        let r = make_route(
            p,
            p,
            vec![p],
            AdjacencyTier::TrustedPeer,
            LOCAL_PREF_DIRECT_WAN_UDP,
            16,
            now_s + u64::from(i),
        );
        cap_fib.upsert_route(r, now_s + u64::from(i)).unwrap();
        assert!(cap_fib.route_count() <= MAX_FIB_ROUTES);
        assert!(cap_fib.ula_entry_count() <= MAX_ULA_DIRECTORY_ENTRIES);
    }
    assert_eq!(cap_fib.route_count(), MAX_FIB_ROUTES);
    assert_eq!(cap_fib.ula_entry_count(), MAX_ULA_DIRECTORY_ENTRIES);
    assert_eq!(
        cap_fib.lookup_peer_by_ula(&local_ula),
        Some(local),
        "pinned local ULA must never be evicted"
    );

    // Flood 13,000 suppressed non-pinned dampers -> capped strictly at MAX_FIB_DAMPERS = 12,288
    for i in 1..=13_000u32 {
        let attacker = peer(50_000 + i);
        for k in 0..4u64 {
            let _ = cap_fib.record_flap_event(
                attacker,
                attacker,
                1_000_000 + k * 10,
                FlapEventKind::Withdrawal,
            );
        }
        assert!(cap_fib.damper_count() <= MAX_FIB_DAMPERS);
    }
    assert_eq!(cap_fib.damper_count(), MAX_FIB_DAMPERS);
    assert_eq!(cap_fib.rib_machine().damper_count(), MAX_FIB_DAMPERS);
}
