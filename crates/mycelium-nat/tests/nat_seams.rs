// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Seam & Scaling-Bound Suite for `mycelium-nat` (Layer 2).
//!
//! Covers:
//! - RFC 5389 STUN framing, `XOR-MAPPED-ADDRESS` (IPv4 & IPv6), `FINGERPRINT` CRC-32,
//!   `MAPPED-ADDRESS` fallback, and malformed/truncated/bad-magic rejection.
//! - Dual-`/24` & `/48` NAT mapping observation classification across all NAT types.
//! - Adaptive NAT binding horizon convergence, drop-locking, network-fingerprint isolation,
//!   and baseband lease coalescing.
//! - 5G RRC energy-crossover planner, sovereign peer witness quorum election, unsolicited
//!   probe verification, and `SansIoPathValidator` monotonicity / adversarial frame rejection.
//! - Birthday-paradox port scheduling bounds, `BirthdayPacer` 40 pkt/s ceiling, and
//!   `RendezvousCommit` cryptographic/freshness gates.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mycelium_crypto::{CryptoSubstrate, PeerId, Suite03MlKem1024MlDsa87, SuiteId};
use mycelium_nat::rrc_witness::{
    AdaptiveNatHorizonTable, DIRECT_SESSION_IDLE_PARK_SECS, DIRECT_UPGRADE_CROSSOVER_BYTES,
    NAT_HORIZON_INITIAL_SECS, NAT_HORIZON_MAX_SECS, NAT_HORIZON_MIN_SECS,
    TransportRouteDecision, WitnessCandidate, coalesce_due_witness_leases,
    coalesce_opportunistic_on_radio_wake, compute_dcutr_synchronized_delay_ms,
    decide_rrc_crossover_route, elect_sovereign_blind_witnesses, should_park_idle_direct_session,
    subnet_diversity_bucket,
};
use mycelium_nat::{
    ActivePathState, BIRTHDAY_MAX_PORT, BIRTHDAY_MIN_PORT, BirthdayPacer, BirthdayProbePayload,
    BirthdayProber, BirthdayProfile, DEFAULT_PATH_PROBE_INTERVAL_MS, DEFAULT_SLOT_VALIDATION_TTL_MS,
    ENTERPRISE_K_SOCKETS,
    ENTERPRISE_M_PROBES, HOME_K_SOCKETS, HOME_M_PROBES, MAX_ACCEPTABLE_PROBE_RTT_MS,
    MAX_PATH_PROBES, MAX_PROBES_PER_WINDOW, MAX_STUN_AGE_SECS, MIN_PROBE_SPACING_MS, NatError,
    NatMappingBehavior, NatPmpMappingRequest, NatPmpMappingResponse, PCP_PROTO_UDP, PathKind,
    PathProbeAction, PathProbeMessage, PathValidationOutcome, PcpMapRequest,
    PcpMapResponse, RATE_WINDOW_MS, RendezvousCommit, RendezvousCommitPair,
    STUN_ATTR_FINGERPRINT, STUN_ATTR_MAPPED_ADDRESS, STUN_ATTR_XOR_MAPPED_ADDRESS,
    STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE, STUN_HEADER_LEN, STUN_MAGIC_COOKIE,
    STUN_MAGIC_COOKIE_BYTES, SansIoPathValidator, SlotPathKey, StunObservation,
    classify_nat_mapping, classify_nat_observations, crc32_ieee, decode_path_probe_packet,
    decode_stun_packet, encode_binding_request, encode_binding_response, encode_path_probe_packet,
    is_stun_packet, same_stun_classifier_subnet, sample_uniform_target_ports, validate_commit_pair,
};
use mycelium_wire::{FrameType, ReplayWindow65536, TransportSessionKeys, encode_stealth_envelope};
use rand::SeedableRng;
use rand::rngs::StdRng;
use tokio::net::UdpSocket;

fn session_keys(seed: u8) -> (TransportSessionKeys, TransportSessionKeys) {
    let (k_a, k_b) = ([seed; 32], [seed.wrapping_add(1); 32]);
    let (hp_a, hp_b) = ([seed.wrapping_add(2); 32], [seed.wrapping_add(3); 32]);
    let sid = 0xDEAD_BEEF_CAFE_BABE ^ u64::from(seed);
    (
        TransportSessionKeys {
            session_id: sid,
            k_tx: k_a,
            k_rx: k_b,
            k_hp_tx: hp_a,
            k_hp_rx: hp_b,
        },
        TransportSessionKeys {
            session_id: sid,
            k_tx: k_b,
            k_rx: k_a,
            k_hp_tx: hp_b,
            k_hp_rx: hp_a,
        },
    )
}

fn peer(tag: u8) -> PeerId {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[31] = tag.wrapping_mul(17).wrapping_add(5);
    PeerId(b)
}

fn v4_sa(o0: u8, o1: u8, o2: u8, o3: u8, port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(o0, o1, o2, o3), port))
}

fn v6_sa(seg0: u16, seg1: u16, seg2: u16, seg7: u16, port: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(seg0, seg1, seg2, 0, 0, 0, 0, seg7),
        port,
        0,
        0,
    ))
}

#[test]
fn stun_xor_mapped_address_roundtrip_and_fingerprint_tamper() {
    let tx_id = [0x13, 0x37, 0x42, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0x10, 0x20, 0x30, 0x40];
    let req = encode_binding_request(tx_id, true);
    assert!(is_stun_packet(&req));
    let dec_req = decode_stun_packet(&req).expect("valid STUN request");
    assert_eq!(dec_req.msg_type, STUN_BINDING_REQUEST);
    assert_eq!(dec_req.tx_id, tx_id);
    assert_eq!(dec_req.xor_mapped_address, None);
    assert!(dec_req.fingerprint_verified);

    let req_nofp = encode_binding_request(tx_id, false);
    assert_eq!(req_nofp.len(), STUN_HEADER_LEN);
    let dec_req_nofp = decode_stun_packet(&req_nofp).expect("valid no-fp request");
    assert!(!dec_req_nofp.fingerprint_verified);

    // IPv4 XOR-MAPPED-ADDRESS with and without FINGERPRINT
    let mapped_v4 = v4_sa(198, 51, 100, 77, 51820);
    let mut resp_v4 = encode_binding_response(tx_id, mapped_v4, true);
    assert!(is_stun_packet(&resp_v4));
    let dec_v4 = decode_stun_packet(&resp_v4).expect("valid IPv4 STUN response");
    assert_eq!(dec_v4.msg_type, STUN_BINDING_RESPONSE);
    assert_eq!(dec_v4.tx_id, tx_id);
    assert_eq!(dec_v4.xor_mapped_address, Some(mapped_v4));
    assert!(dec_v4.fingerprint_verified);

    // Flipping a single bit in XOR-MAPPED-ADDRESS must trip FINGERPRINT CRC-32 mismatch
    resp_v4[29] ^= 0x01;
    assert!(matches!(
        decode_stun_packet(&resp_v4),
        Err(NatError::StunFingerprintMismatch)
    ));

    // IPv6 XOR-MAPPED-ADDRESS roundtrip (XORed with magic cookie || tx_id)
    let mapped_v6 = v6_sa(0x2001, 0x0db8, 0x85a3, 0x7334, 4433);
    let resp_v6 = encode_binding_response(tx_id, mapped_v6, true);
    assert!(is_stun_packet(&resp_v6));
    let dec_v6 = decode_stun_packet(&resp_v6).expect("valid IPv6 STUN response");
    assert_eq!(dec_v6.xor_mapped_address, Some(mapped_v6));
    assert!(dec_v6.fingerprint_verified);

    // Verify RFC 5389 MAPPED-ADDRESS fallback when XOR-MAPPED-ADDRESS is absent
    let mut fallback = vec![0u8; STUN_HEADER_LEN + 12];
    fallback[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    fallback[2..4].copy_from_slice(&12u16.to_be_bytes());
    fallback[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    fallback[8..20].copy_from_slice(&tx_id);
    fallback[20..22].copy_from_slice(&STUN_ATTR_MAPPED_ADDRESS.to_be_bytes());
    fallback[22..24].copy_from_slice(&8u16.to_be_bytes());
    fallback[24] = 0;
    fallback[25] = 0x01;
    fallback[26..28].copy_from_slice(&45678u16.to_be_bytes());
    fallback[28..32].copy_from_slice(&[203, 0, 113, 9]);
    let dec_fb = decode_stun_packet(&fallback).expect("valid MAPPED-ADDRESS fallback");
    assert_eq!(dec_fb.xor_mapped_address, Some(v4_sa(203, 0, 113, 9, 45678)));
    assert!(!dec_fb.fingerprint_verified);

    // Standard IEEE 802.3 CRC-32 test vector: "123456789" -> 0xCBF43926
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
}

#[test]
fn stun_malformed_truncation_bad_magic_and_attribute_length_rejection() {
    // 1. Shorter than 20B header
    assert!(!is_stun_packet(&[0u8; 19]));
    assert!(matches!(
        decode_stun_packet(&[0u8; 19]),
        Err(NatError::StunMalformed(_))
    ));

    // 2. Top two bits must be 0b00 (e.g. RTP/QUIC packet demux separation)
    let mut bad_top = encode_binding_request([1u8; 12], false);
    bad_top[0] |= 0x40;
    assert!(!is_stun_packet(&bad_top));
    assert!(matches!(
        decode_stun_packet(&bad_top),
        Err(NatError::StunMalformed(_))
    ));

    // 3. Bad magic cookie
    let mut bad_magic = encode_binding_request([2u8; 12], false);
    bad_magic[7] ^= 0xFF;
    assert!(!is_stun_packet(&bad_magic));
    assert!(matches!(
        decode_stun_packet(&bad_magic),
        Err(NatError::StunInvalidMagicCookie)
    ));

    // 4. Unaligned message length (not multiple of 4)
    let mut unaligned = [0u8; STUN_HEADER_LEN + 3];
    unaligned[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    unaligned[2..4].copy_from_slice(&3u16.to_be_bytes());
    unaligned[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    assert!(!is_stun_packet(&unaligned));
    assert!(matches!(
        decode_stun_packet(&unaligned),
        Err(NatError::StunMalformed(_))
    ));

    // 5. Length mismatch between header and buffer (truncated / trailing garbage)
    let mut resp = encode_binding_response([3u8; 12], v4_sa(192, 0, 2, 1, 1000), false);
    resp.pop();
    assert!(!is_stun_packet(&resp));
    assert!(matches!(
        decode_stun_packet(&resp),
        Err(NatError::StunMalformed(_))
    ));

    // 6. Attribute length exceeding remaining buffer
    let mut attr_overrun = [0u8; STUN_HEADER_LEN + 8];
    attr_overrun[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    attr_overrun[2..4].copy_from_slice(&8u16.to_be_bytes());
    attr_overrun[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    attr_overrun[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    attr_overrun[22..24].copy_from_slice(&12u16.to_be_bytes()); // exceeds 4B remaining
    assert!(matches!(
        decode_stun_packet(&attr_overrun),
        Err(NatError::StunMalformed(_))
    ));

    // 7. Attribute padding truncated (val_len = 5 -> padded_len = 8, but only 4B declared)
    let mut pad_trunc = [0u8; STUN_HEADER_LEN + 8];
    pad_trunc[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    pad_trunc[2..4].copy_from_slice(&8u16.to_be_bytes());
    pad_trunc[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    pad_trunc[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pad_trunc[22..24].copy_from_slice(&5u16.to_be_bytes());
    assert!(matches!(
        decode_stun_packet(&pad_trunc),
        Err(NatError::StunMalformed(_))
    ));

    // 8. Wrong IPv4 attribute length (e.g. 12 instead of 8) and unknown address family (0x09)
    let mut bad_fam = [0u8; STUN_HEADER_LEN + 12];
    bad_fam[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    bad_fam[2..4].copy_from_slice(&12u16.to_be_bytes());
    bad_fam[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    bad_fam[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    bad_fam[22..24].copy_from_slice(&8u16.to_be_bytes());
    bad_fam[25] = 0x09; // invalid family
    assert!(matches!(
        decode_stun_packet(&bad_fam),
        Err(NatError::StunMalformed(_))
    ));

    // 9. FINGERPRINT attribute with wrong length (8 instead of 4)
    let mut bad_fp_len = [0u8; STUN_HEADER_LEN + 12];
    bad_fp_len[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    bad_fp_len[2..4].copy_from_slice(&12u16.to_be_bytes());
    bad_fp_len[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    bad_fp_len[20..22].copy_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
    bad_fp_len[22..24].copy_from_slice(&8u16.to_be_bytes());
    assert!(matches!(
        decode_stun_packet(&bad_fp_len),
        Err(NatError::StunMalformed(_))
    ));
}

#[test]
fn classify_nat_observations_across_all_types_and_subnet_gates() {
    let r_v4_a1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let r_v4_a2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)); // same /24
    let r_v4_b1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)); // distinct /24

    let r_v6_a1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0010, 0x0001, 0, 0, 0, 1));
    let r_v6_a2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0010, 0xffff, 0, 0, 0, 2)); // same /48
    let r_v6_b1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0020, 0x0001, 0, 0, 0, 1)); // distinct /48

    assert!(same_stun_classifier_subnet(r_v4_a1, r_v4_a2));
    assert!(!same_stun_classifier_subnet(r_v4_a1, r_v4_b1));
    assert!(same_stun_classifier_subnet(r_v6_a1, r_v6_a2));
    assert!(!same_stun_classifier_subnet(r_v6_a1, r_v6_b1));
    assert!(!same_stun_classifier_subnet(r_v4_a1, r_v6_a1));

    let refl_same = v4_sa(192, 0, 2, 50, 41000);
    let refl_diff = v4_sa(192, 0, 2, 50, 41001);

    // Same /24 must be rejected even if reflexive ports match or differ
    let obs_same_subnet = [
        StunObservation { responder_ip: r_v4_a1, reflexive_addr: refl_same },
        StunObservation { responder_ip: r_v4_a2, reflexive_addr: refl_same },
    ];
    assert!(matches!(
        classify_nat_observations(&obs_same_subnet),
        Err(NatError::StunInsufficientDistinctSubnets)
    ));

    // Same /48 IPv6 must also be rejected
    let obs_v6_same = [
        StunObservation { responder_ip: r_v6_a1, reflexive_addr: v6_sa(0x2001, 0xdb8, 1, 1, 9000) },
        StunObservation { responder_ip: r_v6_a2, reflexive_addr: v6_sa(0x2001, 0xdb8, 1, 1, 9000) },
    ];
    assert!(matches!(
        classify_nat_observations(&obs_v6_same),
        Err(NatError::StunInsufficientDistinctSubnets)
    ));

    // Mixed IPv4 + IPv6 responder families cannot classify single NAT mapping
    let obs_mixed = [
        StunObservation { responder_ip: r_v4_a1, reflexive_addr: refl_same },
        StunObservation { responder_ip: r_v6_b1, reflexive_addr: refl_same },
    ];
    assert!(matches!(
        classify_nat_observations(&obs_mixed),
        Err(NatError::StunInsufficientDistinctSubnets)
    ));

    // Distinct /24 with identical reflexive addr -> EndpointIndependentEasy
    let obs_easy = [
        StunObservation { responder_ip: r_v4_a1, reflexive_addr: refl_same },
        StunObservation { responder_ip: r_v4_a2, reflexive_addr: refl_same },
        StunObservation { responder_ip: r_v4_b1, reflexive_addr: refl_same },
    ];
    assert_eq!(
        classify_nat_observations(&obs_easy).unwrap(),
        NatMappingBehavior::EndpointIndependentEasy
    );

    // Distinct /24 with different reflexive ports -> EndpointDependentHardSymmetric
    let obs_hard = [
        StunObservation { responder_ip: r_v4_a1, reflexive_addr: refl_same },
        StunObservation { responder_ip: r_v4_b1, reflexive_addr: refl_diff },
    ];
    assert_eq!(
        classify_nat_observations(&obs_hard).unwrap(),
        NatMappingBehavior::EndpointDependentHardSymmetric
    );

    // Distinct /48 IPv6 classification (Easy & Hard)
    let v6_r1 = v6_sa(0x2001, 0x0db8, 0x99, 1, 51820);
    let v6_r2 = v6_sa(0x2001, 0x0db8, 0x99, 1, 51821);
    assert_eq!(
        classify_nat_mapping(
            &StunObservation { responder_ip: r_v6_a1, reflexive_addr: v6_r1 },
            &StunObservation { responder_ip: r_v6_b1, reflexive_addr: v6_r1 },
        )
        .unwrap(),
        NatMappingBehavior::EndpointIndependentEasy
    );
    assert_eq!(
        classify_nat_mapping(
            &StunObservation { responder_ip: r_v6_a1, reflexive_addr: v6_r1 },
            &StunObservation { responder_ip: r_v6_b1, reflexive_addr: v6_r2 },
        )
        .unwrap(),
        NatMappingBehavior::EndpointDependentHardSymmetric
    );
    assert_ne!(NatMappingBehavior::Unknown, NatMappingBehavior::EndpointIndependentEasy);
}

#[test]
fn adaptive_nat_horizon_convergence_drop_lock_and_fingerprint_reset() {
    assert_eq!(NAT_HORIZON_MIN_SECS, 45);
    assert_eq!(NAT_HORIZON_INITIAL_SECS, 60);
    assert_eq!(NAT_HORIZON_MAX_SECS, 600);

    let mut table = AdaptiveNatHorizonTable::new();
    let wifi_fp = 0x1111_2222_3333_4444u64;
    let lte_fp = 0xAAAA_BBBB_CCCC_DDDDu64;

    // Unseen fingerprint starts at 60s
    assert_eq!(table.horizon_for(wifi_fp), 60);
    assert!(table.record_for(wifi_fp).is_none());

    // Two clean renewals step up by 3/2: 60 -> 90 -> 135 -> 202 -> 303 -> 454 -> 600
    let expected = [90u64, 135, 202, 303, 454, 600];
    let mut current = 60u64;
    for &next in &expected {
        assert_eq!(table.observe_clean_renewal(wifi_fp), current);
        assert_eq!(table.observe_clean_renewal(wifi_fp), next);
        current = next;
    }
    // Ceiling clamped at 600s
    for _ in 0..5 {
        assert_eq!(table.observe_clean_renewal(wifi_fp), NAT_HORIZON_MAX_SECS);
    }

    // Switching to cellular network fingerprint resets/isolates to fresh 60s horizon
    assert_eq!(table.horizon_for(lte_fp), NAT_HORIZON_INITIAL_SECS);
    table.observe_clean_renewal(lte_fp);
    table.observe_clean_renewal(lte_fp);
    assert_eq!(table.horizon_for(lte_fp), 90);
    // Wi-Fi fingerprint remains unaffected at 600s
    assert_eq!(table.horizon_for(wifi_fp), 600);

    // Binding drop on LTE steps down to 3/4 (90 * 3 / 4 = 67) and locks ceiling
    assert_eq!(table.observe_binding_drop(lte_fp), 67);
    assert!(table.record_for(lte_fp).unwrap().is_locked());
    for _ in 0..8 {
        assert_eq!(table.observe_clean_renewal(lte_fp), 67);
    }
    // Second binding drop clamps at NAT_HORIZON_MIN_SECS (45s)
    assert_eq!(table.observe_binding_drop(lte_fp), 50);
    assert_eq!(table.observe_binding_drop(lte_fp), 45);
    assert_eq!(table.observe_binding_drop(lte_fp), 45);

    // Baseband lease coalescing around 70% slack boundary
    let w1 = [0x01; 32];
    let w2 = [0x02; 32];
    let w3 = [0x03; 32];
    let leases = [(w1, 10_000), (w2, 10_030), (w3, 10_031)];
    assert!(coalesce_due_witness_leases(10_099, 100, &leases).is_empty());
    assert_eq!(coalesce_due_witness_leases(10_100, 100, &leases), vec![w1, w2]);
    assert_eq!(
        coalesce_opportunistic_on_radio_wake(10_070, 100, &leases),
        vec![w1]
    );
}

#[test]
fn rrc_crossover_witness_quorum_and_path_manager_monotonicity() {
    // 1. 5G RRC energy crossover planner
    assert_eq!(
        decide_rrc_crossover_route(DIRECT_UPGRADE_CROSSOVER_BYTES - 1, false, true, false),
        TransportRouteDecision::WitnessSimplex05Rtt
    );
    assert_eq!(
        decide_rrc_crossover_route(DIRECT_UPGRADE_CROSSOVER_BYTES, false, true, false),
        TransportRouteDecision::WitnessPlusDcutrUpgrade
    );
    assert_eq!(
        decide_rrc_crossover_route(65_536, false, true, true),
        TransportRouteDecision::WitnessSimplex05Rtt
    );
    assert_eq!(
        decide_rrc_crossover_route(65_536, true, true, true),
        TransportRouteDecision::UseWarmDirect
    );
    assert_eq!(
        decide_rrc_crossover_route(65_536, false, false, false),
        TransportRouteDecision::ColdDirectDial
    );
    assert!(!should_park_idle_direct_session(DIRECT_SESSION_IDLE_PARK_SECS - 1, 0));
    assert!(should_park_idle_direct_session(DIRECT_SESSION_IDLE_PARK_SECS, 0));
    assert!(!should_park_idle_direct_session(DIRECT_SESSION_IDLE_PARK_SECS + 100, 1));
    assert_eq!(compute_dcutr_synchronized_delay_ms(300), 150);
    assert_eq!(compute_dcutr_synchronized_delay_ms(20_000), 2_500);

    // 2. Sovereign witness quorum election: rejects unverified, enforces /24 & /48 diversity,
    //    and retires bootstrap when >= target_k sovereign peers exist.
    let candidates = vec![
        // High-conductance bootstrap & unverified decoys
        WitnessCandidate {
            peer_id: [0x01; 32],
            addr: v4_sa(192, 0, 2, 1, 4433),
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: true,
            conductance_q16: u32::MAX,
            rtt_ms: 1,
        },
        WitnessCandidate {
            peer_id: [0x02; 32],
            addr: v4_sa(198, 51, 100, 1, 4433),
            unsolicited_inbound_verified: false,
            is_bootstrap_fallback: false,
            conductance_q16: u32::MAX,
            rtt_ms: 2,
        },
        // Two peers in same /24 + two more in distinct /24 and /48
        WitnessCandidate {
            peer_id: [0x10; 32],
            addr: v4_sa(203, 0, 113, 10, 4433),
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 65_000,
            rtt_ms: 10,
        },
        WitnessCandidate {
            peer_id: [0x11; 32],
            addr: v4_sa(203, 0, 113, 11, 4433), // same /24 as 0x10
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 64_000,
            rtt_ms: 8,
        },
        WitnessCandidate {
            peer_id: [0x20; 32],
            addr: v6_sa(0x2001, 0x0db8, 0x0001, 1, 4433),
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 50_000,
            rtt_ms: 25,
        },
        WitnessCandidate {
            peer_id: [0x30; 32],
            addr: v6_sa(0x2001, 0x0db8, 0x0002, 1, 4433),
            unsolicited_inbound_verified: true,
            is_bootstrap_fallback: false,
            conductance_q16: 45_000,
            rtt_ms: 30,
        },
    ];

    let elected_3 = elect_sovereign_blind_witnesses(&candidates, 3);
    assert_eq!(elected_3.len(), 3);
    let elected_ids: Vec<[u8; 32]> = elected_3.iter().map(|c| c.peer_id).collect();
    assert_eq!(elected_ids, vec![[0x10; 32], [0x20; 32], [0x30; 32]]);
    let buckets: HashSet<u64> = elected_3.iter().map(|c| subnet_diversity_bucket(&c.addr)).collect();
    assert_eq!(buckets.len(), 3);
    assert!(elected_3.iter().all(|c| !c.is_bootstrap_fallback && c.unsolicited_inbound_verified));

    // 3. ActivePathState monotonicity & PathProbe packet authentication
    let addr = v4_sa(198, 51, 100, 9, 51820);
    let mut state = ActivePathState::pinned_peer_derp(180);
    // Unauthenticated probe must never upgrade
    assert!(!state.apply_probe_outcome(PathKind::LanDirect, Some(addr), false, 2, 2_000));
    assert_eq!(state.active_kind(), PathKind::PeerDerpRelay);
    // Direct probe without remote_addr must never upgrade into an invalid Direct(None) state
    assert!(!state.apply_probe_outcome(PathKind::LanDirect, None, true, 2, 2_000));
    assert_eq!(state.active_kind(), PathKind::PeerDerpRelay);
    // Over-RTT probe must never upgrade
    assert!(!state.apply_probe_outcome(
        PathKind::LanDirect,
        Some(addr),
        true,
        MAX_ACCEPTABLE_PROBE_RTT_MS + 1,
        MAX_ACCEPTABLE_PROBE_RTT_MS
    ));
    // Valid upgrade from relay to BirthdayPunched
    assert!(state.apply_probe_outcome(PathKind::BirthdayPunched, Some(addr), true, 30, 2_000));
    assert_eq!(state.active_kind(), PathKind::BirthdayPunched);
    assert!(state.is_direct_healthy());
    // Healthy direct path refuses downgrade to PeerDerpRelay
    assert!(!state.apply_probe_outcome(PathKind::PeerDerpRelay, None, true, 5, 2_000));
    // Healthy direct path upgrades monotonically to higher-ranked LanDirect
    assert!(state.apply_probe_outcome(PathKind::LanDirect, Some(addr), true, 4, 2_000));
    assert_eq!(state.active_kind(), PathKind::LanDirect);

    // PathProbe replay and wrong-frame-type rejection
    let (keys_a, keys_b) = session_keys(0x2A);
    let msg = PathProbeMessage {
        probe_id: 99,
        sender_peer_id: peer(1),
        candidate_kind: PathKind::LanDirect,
        is_response: false,
        challenge_16b: [0x5A; 16],
    };
    let pkt = encode_path_probe_packet(&keys_a, 1, &msg).unwrap();
    let mut win = ReplayWindow65536::new();
    let (ctr, dec) = decode_path_probe_packet(&keys_b, &mut win, &pkt).unwrap();
    assert_eq!((ctr, dec), (1, msg));
    // Replay of counter 1 fails
    assert!(decode_path_probe_packet(&keys_b, &mut win, &pkt).is_err());
    // Wrong frame type (InnerIpv6Packet instead of PathProbe) is rejected
    let non_probe = encode_stealth_envelope(
        &keys_a.k_tx,
        &keys_a.k_hp_tx,
        keys_a.session_id,
        2,
        FrameType::InnerIpv6Packet,
        b"bad",
        16,
        None,
    )
    .unwrap();
    assert!(matches!(
        decode_path_probe_packet(&keys_b, &mut win, &non_probe),
        Err(NatError::PathProbeFailed(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn birthday_pacer_bounds_rendezvous_commit_and_unsolicited_probe_guard() {
    assert_eq!(BirthdayProfile::EnterpriseSafe.k_sockets(), ENTERPRISE_K_SOCKETS);
    assert_eq!(BirthdayProfile::EnterpriseSafe.m_probes(), ENTERPRISE_M_PROBES);
    assert_eq!(BirthdayProfile::HomeAggressive.k_sockets(), HOME_K_SOCKETS);
    assert_eq!(BirthdayProfile::HomeAggressive.m_probes(), HOME_M_PROBES);
    assert_eq!(BirthdayProfile::EnterpriseSafe.min_spacing_ms(), MIN_PROBE_SPACING_MS);

    // 1. Uniform target port sampling bounds [1024, 65535]
    let mut rng = StdRng::seed_from_u64(0x9E37_79B9_7F4A_7C15);
    let ports = sample_uniform_target_ports(256, &mut rng);
    assert_eq!(ports.len(), 256);
    assert!(ports.iter().all(|&p| (BIRTHDAY_MIN_PORT..=BIRTHDAY_MAX_PORT).contains(&p)));

    // 2. BirthdayPacer strictly enforces >= 25 ms spacing and <= 40 probes per 1000 ms window
    let mut pacer = BirthdayPacer::new();
    let mut admitted_ts = Vec::new();
    let mut t_ms = 0u64;
    while admitted_ts.len() < 85 {
        if pacer.try_emit_at_ms(t_ms) {
            admitted_ts.push(t_ms);
            // Attempting immediate emit 1ms later must always fail
            assert!(!pacer.try_emit_at_ms(t_ms + MIN_PROBE_SPACING_MS - 1));
        }
        t_ms += 5;
    }
    for pair in admitted_ts.windows(2) {
        assert!(pair[1] - pair[0] >= MIN_PROBE_SPACING_MS);
    }
    for (idx, &ts) in admitted_ts.iter().enumerate() {
        let in_win = admitted_ts[..=idx]
            .iter()
            .filter(|&&prev| ts.saturating_sub(prev) < RATE_WINDOW_MS)
            .count() as u64;
        assert!(in_win <= MAX_PROBES_PER_WINDOW);
    }

    // 3. RendezvousCommit cryptographic validation + freshness (< 30s) + unsolicited probe check
    let sub = Suite03MlKem1024MlDsa87;
    let (vk_a, sk_a) = sub.sig_keygen(&[0x31; 64]).unwrap();
    let (vk_b, sk_b) = sub.sig_keygen(&[0x32; 64]).unwrap();
    let (vk_rogue, _) = sub.sig_keygen(&[0x33; 64]).unwrap();
    let peer_a = PeerId::from_device_vk(&vk_a);
    let peer_b = PeerId::from_device_vk(&vk_b);
    let peer_rogue = PeerId::from_device_vk(&vk_rogue);
    let now_s = 1_760_000_000u64;

    let mut commit_a = RendezvousCommit::sign_new(
        SuiteId::MlKem1024MlDsa87.as_byte(),
        peer_a,
        peer_b,
        peer_a,
        v4_sa(127, 0, 0, 1, 41_001),
        now_s - 5,
        NatMappingBehavior::EndpointDependentHardSymmetric,
        [0xAA; 16],
        vk_a.clone(),
        &sk_a,
    )
    .unwrap();
    let mut commit_b = RendezvousCommit::sign_new(
        SuiteId::MlKem1024MlDsa87.as_byte(),
        peer_a,
        peer_b,
        peer_b,
        v4_sa(127, 0, 0, 1, 41_002),
        now_s - 2,
        NatMappingBehavior::EndpointIndependentEasy,
        [0xBB; 16],
        vk_b.clone(),
        &sk_b,
    )
    .unwrap();

    commit_a
        .counter_sign(SuiteId::MlKem1024MlDsa87.as_byte(), vk_b.clone(), &sk_b)
        .unwrap();
    commit_b
        .counter_sign(SuiteId::MlKem1024MlDsa87.as_byte(), vk_a.clone(), &sk_a)
        .unwrap();

    let pair = RendezvousCommitPair {
        local: commit_a.clone(),
        remote: commit_b.clone(),
    };
    validate_commit_pair(&pair, peer_a, peer_b, None, now_s).unwrap();
    // Stale >= 30s must be rejected
    assert!(matches!(
        validate_commit_pair(&pair, peer_a, peer_b, None, now_s - 5 + MAX_STUN_AGE_SECS),
        Err(NatError::RendezvousCommitStale { .. })
    ));
    // Future STUN timestamp rejected
    assert!(matches!(
        validate_commit_pair(&pair, peer_a, peer_b, None, now_s - 10),
        Err(NatError::InvalidRendezvousCommit(_))
    ));
    // Wrong counterparty rejected
    assert!(matches!(
        validate_commit_pair(&pair, peer_a, peer_rogue, None, now_s),
        Err(NatError::RendezvousCommitPeerMismatch)
    ));

    // Unsolicited PathProbe with mismatched sender_peer_id is rejected before path promotion
    let (keys_a, keys_b) = session_keys(0x6C);
    let src_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42_819));
    let spoofed_probe = PathProbeMessage {
        probe_id: 777,
        sender_peer_id: peer_rogue,
        candidate_kind: PathKind::BirthdayPunched,
        is_response: false,
        challenge_16b: [0x99; 16],
    };
    let spoofed_pkt = encode_path_probe_packet(&keys_a, 1, &spoofed_probe).unwrap();
    let mut replay_win = ReplayWindow65536::new();
    let (_ctr, decoded_spoof) = decode_path_probe_packet(&keys_b, &mut replay_win, &spoofed_pkt).unwrap();
    assert_ne!(decoded_spoof.sender_peer_id, peer_a, "spoofed sender_peer_id must be detected");
    // Replay of the same PathProbe packet must fail immediately
    assert!(decode_path_probe_packet(&keys_b, &mut replay_win, &spoofed_pkt).is_err());
    // Unauthenticated/spoofed probe cannot promote ActivePathState or SansIoPathValidator
    let mut state_b = ActivePathState::pinned_peer_derp(150);
    assert!(!state_b.apply_probe_outcome(
        decoded_spoof.candidate_kind,
        Some(src_addr),
        decoded_spoof.sender_peer_id == peer_a,
        15,
        MAX_ACCEPTABLE_PROBE_RTT_MS,
    ));
    assert_eq!(state_b.active_kind(), PathKind::PeerDerpRelay);
    let val_b = SansIoPathValidator::pinned_relay(1, 150);
    assert_eq!(val_b.active_state().active_kind(), PathKind::PeerDerpRelay);
    assert_eq!(val_b.winning_path(), None);
    // Non-PathProbe frame type wrapped in valid stealth envelope is rejected by decode_path_probe_packet
    let wrong_frame = encode_stealth_envelope(
        &keys_a.k_tx,
        &keys_a.k_hp_tx,
        keys_a.session_id,
        2,
        FrameType::AppSyncChunk,
        &spoofed_probe.to_cbor().unwrap(),
        16,
        None,
    )
    .unwrap();
    assert!(matches!(
        decode_path_probe_packet(&keys_b, &mut replay_win, &wrong_frame),
        Err(NatError::PathProbeFailed(_))
    ));

    // BirthdayProber::run_gated_round completes against loopback responder
    let responder_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let responder_addr = responder_sock.local_addr().unwrap();
    let mut commit_b_live = RendezvousCommit::sign_new(
        SuiteId::MlKem1024MlDsa87.as_byte(),
        peer_a,
        peer_b,
        peer_b,
        responder_addr,
        now_s - 1,
        NatMappingBehavior::EndpointIndependentEasy,
        [0xCC; 16],
        vk_b,
        &sk_b,
    )
    .unwrap();
    commit_b_live
        .counter_sign(SuiteId::MlKem1024MlDsa87.as_byte(), vk_a, &sk_a)
        .unwrap();
    let live_pair = RendezvousCommitPair {
        local: commit_a,
        remote: commit_b_live,
    };
    let rsock = Arc::clone(&responder_sock);
    let rtask = tokio::spawn(async move {
        let (mut buf, mut win) = ([0u8; 1_500], ReplayWindow65536::new());
        let (len, src) = rsock.recv_from(&mut buf).await.unwrap();
        let dec = mycelium_wire::decode_stealth_envelope(
            &keys_b.k_rx,
            &keys_b.k_hp_rx,
            keys_b.session_id,
            None,
            &mut win,
            &buf[..len],
        )
        .unwrap();
        let probe = BirthdayProbePayload::from_cbor(&dec.inner_payload).unwrap();
        let ack = BirthdayProbePayload {
            sender_peer_id: peer_b,
            commit_nonce_16b: [0xCC; 16],
            probe_seq: probe.probe_seq,
            is_ack: true,
        };
        let reply = encode_stealth_envelope(
            &keys_b.k_tx,
            &keys_b.k_hp_tx,
            keys_b.session_id,
            1,
            FrameType::PathProbe,
            &ack.to_cbor().unwrap(),
            16,
            None,
        )
        .unwrap();
        rsock.send_to(&reply, src).await.unwrap();
    });
    let mut prober = BirthdayProber::new();
    let hit = prober
        .run_gated_round(
            BirthdayProfile::EnterpriseSafe,
            &live_pair,
            peer_a,
            peer_b,
            None,
            &keys_a,
            now_s,
            Some(&[responder_addr.port()]),
            Duration::from_millis(800),
        )
        .await
        .unwrap()
        .expect("birthday punch hit");
    rtask.await.unwrap();
    assert_eq!(hit.remote_addr, responder_addr);
    assert!(hit.probes_sent >= 1);
    assert!(prober.next_pkt_counter().unwrap() > 1);
    assert_eq!(prober.remaining_probe_budget(), 0);

    // Counter exhaustion fails closed without wrapping back to 1 (SM-37)
    assert!(BirthdayProber::with_starting_counter(0).is_err());
    let mut exhausted_prober = BirthdayProber::with_starting_counter(u64::MAX).unwrap();
    let _ = exhausted_prober
        .run_gated_round(
            BirthdayProfile::EnterpriseSafe,
            &live_pair,
            peer_a,
            peer_b,
            None,
            &keys_a,
            now_s,
            Some(&[responder_addr.port()]),
            Duration::from_millis(40),
        )
        .await
        .unwrap();
    assert_eq!(exhausted_prober.next_pkt_counter(), None);
    assert!(matches!(
        exhausted_prober
            .run_gated_round(
                BirthdayProfile::EnterpriseSafe,
                &live_pair,
                peer_a,
                peer_b,
                None,
                &keys_a,
                now_s,
                Some(&[responder_addr.port()]),
                Duration::from_millis(40),
            )
            .await,
        Err(NatError::PathProbeFailed(_))
    ));

    // 4. NAT-PMP & PCP malformed / non-zero gateway error code rejection
    let natpmp_req = NatPmpMappingRequest {
        internal_port: 51820,
        requested_external_port: 51820,
        lifetime_secs: 3_600,
    };
    assert_eq!(
        NatPmpMappingRequest::decode(&natpmp_req.encode()).unwrap(),
        natpmp_req
    );
    let mut natpmp_err = NatPmpMappingResponse {
        result_code: 3,
        epoch_secs: 100,
        internal_port: 51820,
        mapped_external_port: 0,
        lifetime_secs: 0,
    }
    .encode();
    assert!(matches!(
        NatPmpMappingResponse::decode(&natpmp_err),
        Err(NatError::PortMappingFailed(3))
    ));
    natpmp_err[0] = 9;
    assert!(matches!(
        NatPmpMappingResponse::decode(&natpmp_err),
        Err(NatError::PortMappingMalformed(_))
    ));

    let pcp_req = PcpMapRequest {
        lifetime_secs: 3_600,
        client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        mapping_nonce: [0x44; 12],
        protocol: PCP_PROTO_UDP,
        internal_port: 51820,
        suggested_external_port: 51820,
        suggested_external_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    assert_eq!(PcpMapRequest::decode(&pcp_req.encode()).unwrap(), pcp_req);
    let pcp_err = PcpMapResponse {
        result_code: 7,
        lifetime_secs: 0,
        epoch_secs: 100,
        mapping_nonce: [0x44; 12],
        protocol: PCP_PROTO_UDP,
        internal_port: 51820,
        assigned_external_port: 0,
        assigned_external_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
    .encode();
    assert!(matches!(
        PcpMapResponse::decode(&pcp_err),
        Err(NatError::PortMappingFailed(7))
    ));
    let _ = STUN_MAGIC_COOKIE;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn birthday_pacer_wait_slot_clamps_to_deadline_and_never_overshoots() {
    let mut pacer = BirthdayPacer::new();
    let epoch = Instant::now();

    // 1. Already-expired deadline returns false immediately without emitting.
    let expired_t0 = Instant::now();
    assert!(!pacer.wait_slot(epoch, expired_t0).await);
    assert_eq!(pacer.probes_in_window(), 0);
    assert!(expired_t0.elapsed() < Duration::from_millis(10));

    // 2. First probe before deadline is admitted immediately.
    let first_deadline = Instant::now() + Duration::from_millis(200);
    assert!(pacer.wait_slot(epoch, first_deadline).await);
    assert_eq!(pacer.probes_in_window(), 1);

    // 3. Second probe requires >= 25 ms spacing, but deadline is only 8 ms away:
    //    wait_slot must clamp sleep to remaining budget and return false without
    //    sleeping the full MIN_PROBE_SPACING_MS (25 ms).
    let clamp_t0 = Instant::now();
    let tight_deadline = clamp_t0 + Duration::from_millis(8);
    assert!(!pacer.wait_slot(epoch, tight_deadline).await);
    let clamp_elapsed = clamp_t0.elapsed();
    assert_eq!(pacer.probes_in_window(), 1);
    assert!(
        clamp_elapsed < Duration::from_millis(MIN_PROBE_SPACING_MS),
        "wait_slot overshot tight 8 ms deadline into full spacing window: {clamp_elapsed:?}"
    );

    // 4. With sufficient budget past MIN_PROBE_SPACING_MS, wait_slot admits cleanly.
    let generous_deadline = Instant::now() + Duration::from_millis(120);
    assert!(pacer.wait_slot(epoch, generous_deadline).await);
    assert_eq!(pacer.probes_in_window(), 2);
}

#[test]
fn sans_io_path_validator_fanout_promotion_pto_invalidation_and_probe_bounds() {
    let remote = v4_sa(203, 0, 113, 42, 51820);
    let slots = [0u8, 1, 2]; // 0 = pinned Wi-Fi, 1 = pinned Cellular, 2 = un-fwmarked kernel
    let pto_ms = 500u64;

    let mut validator = SansIoPathValidator::pinned_relay(1, 180);
    assert_eq!(validator.binding_gen(), 1);
    assert_eq!(validator.active_state().active_kind(), PathKind::PeerDerpRelay);
    assert_eq!(validator.winning_path(), None);

    // 1. Packet #1: unvalidated peer fans out across all available slots (deduplicated, in order).
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_000, pto_ms),
        vec![0, 1, 2]
    );
    assert_eq!(
        validator.select_send_slots(&[0, 1, 2, 1, 0], remote, 1_000, pto_ms),
        vec![0, 1, 2]
    );
    for &slot in &slots {
        validator.record_tx_attempt(slot, remote, 1_000);
    }
    assert_eq!(
        validator
            .telemetry(SlotPathKey::new(2, remote))
            .expect("slot 2 telemetry")
            .tx_attempts,
        1
    );

    // Over-RTT authenticated RX is rejected and does NOT promote a winning slot.
    let rejected = validator.record_authenticated_rx_outcome(
        0,
        remote,
        PathKind::ReflexiveIpv4Easy,
        MAX_ACCEPTABLE_PROBE_RTT_MS + 1,
        1_020,
    );
    assert!(matches!(rejected, PathValidationOutcome::Rejected { .. }));
    assert_eq!(validator.winning_path(), None);
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_025, pto_ms),
        vec![0, 1, 2]
    );

    // 2. Promotion to winning slot on authenticated RX (slot 2 wins while slot 0 blackholes).
    let state = validator.record_authenticated_rx(2, remote, 35, 1_035);
    assert_eq!(state.active_kind(), PathKind::ReflexiveIpv4Easy);
    assert!(state.is_direct_healthy());
    assert_eq!(state.remote_addr(), Some(remote));
    assert_eq!(state.active_rtt_ms(), 35);
    assert_eq!(validator.winning_path(), Some(SlotPathKey::new(2, remote)));

    // Validated & fresh -> send exclusively on winning slot 2.
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_200, pto_ms),
        vec![2]
    );
    // Exact PTO boundary (1_035 + 500 == 1_535) remains fresh.
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_535, pto_ms),
        vec![2]
    );
    // If winning slot disappears from available_slots, fall back immediately to fanout.
    assert_eq!(
        validator.select_send_slots(&[0, 1], remote, 1_200, pto_ms),
        vec![0, 1]
    );

    // 3. Re-fanout on PTO silence (1_536 - 1_035 == 501 > 500).
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_536, pto_ms),
        vec![0, 1, 2]
    );
    // Alternate slot 1 responds to re-fanout; slot 2 is still silent past PTO so slot 1 takes over.
    let _ = validator.record_authenticated_rx(1, remote, 48, 1_570);
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_590, pto_ms),
        vec![1]
    );

    // 4. Immediate invalidation on binding_gen change (Android NetworkEndpointMonitor rebind).
    assert!(!validator.invalidate_on_network_change(1));
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_592, pto_ms),
        vec![1]
    );
    assert!(validator.invalidate_on_network_change(2));
    assert_eq!(validator.binding_gen(), 2);
    assert_eq!(validator.winning_path(), None);
    assert!(!validator.active_state().is_direct_healthy());
    assert_eq!(validator.active_state(), ActivePathState::RelayPinned { rtt_ms: 180 });
    assert_eq!(validator.probes_emitted(), 0);
    // Immediately returns to full fanout — never permanently latched to stale slot 1.
    assert_eq!(
        validator.select_send_slots(&slots, remote, 1_595, pto_ms),
        vec![0, 1, 2]
    );

    // 5a. Bounded probe cap: emits at most MAX_PATH_PROBES probes per validation round.
    assert_eq!(DEFAULT_PATH_PROBE_INTERVAL_MS, 100);
    validator = validator.with_probe_interval_ms(50);
    let mut emitted: Vec<PathProbeAction> = Vec::new();
    // Sub-interval call after first probe must return None.
    let first_probe = validator
        .next_probe_action(2_000, 100_000)
        .expect("first probe emitted");
    assert_eq!(first_probe.probe_seq, 1);
    assert_eq!(first_probe.binding_gen, 2);
    assert_eq!(validator.next_probe_action(2_025, 100_000), None);
    emitted.push(first_probe);

    for step in 1..40u64 {
        let now_ms = 2_000 + step * 50;
        if let Some(action) = validator.next_probe_action(now_ms, 100_000) {
            emitted.push(action);
        }
    }
    assert_eq!(emitted.len(), usize::from(MAX_PATH_PROBES));
    assert_eq!(validator.probes_emitted(), MAX_PATH_PROBES);
    assert_eq!(validator.next_probe_action(90_000, 100_000), None);

    // 5b. Hard deadline stop: never emits at or past hard_deadline_ms.
    assert!(validator.invalidate_on_network_change(3));
    validator = validator.with_probe_interval_ms(100);
    let hard_deadline_ms = 3_220u64;
    let mut deadline_probes = Vec::new();
    for now_ms in [3_000u64, 3_100, 3_200, 3_220, 3_300, 3_500] {
        if let Some(action) = validator.next_probe_action(now_ms, hard_deadline_ms) {
            assert!(action.scheduled_at_ms < hard_deadline_ms);
            deadline_probes.push(action);
        }
    }
    assert_eq!(deadline_probes.len(), 3);
    assert_eq!(validator.probes_emitted(), 3);
}

#[test]
fn sans_io_path_validator_slot_ttl_and_send_failure_failover() {
    assert_eq!(DEFAULT_SLOT_VALIDATION_TTL_MS, 60_000);
    let remote = v4_sa(203, 0, 113, 88, 51820);
    let other_remote = v4_sa(203, 0, 113, 89, 51820);
    let slots = [0u8, 1, 2];

    let mut validator = SansIoPathValidator::pinned_relay(1, 180);
    let _ = validator.record_authenticated_rx(2, remote, 25, 1_000);
    // Remains pinned across 18s lease renewals and 20s idle up to exact 60s TTL boundary.
    assert_eq!(
        validator.select_send_slots(&slots, remote, 19_000, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![2]
    );
    assert_eq!(
        validator.select_send_slots(&slots, remote, 21_000, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![2]
    );
    assert_eq!(
        validator.select_send_slots(&slots, remote, 61_000, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![2]
    );
    assert_eq!(
        validator.select_send_slots(&slots, remote, 61_001, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![0, 1, 2]
    );

    // Send failure on an unvalidated non-winning slot does not disturb the winner.
    assert!(!validator.record_send_failure(0, remote));
    assert_eq!(validator.winning_path(), Some(SlotPathKey::new(2, remote)));

    // Consume a probe to confirm failure resets probe budget.
    assert!(validator.next_probe_action(2_000, 100_000).is_some());
    assert_eq!(validator.probes_emitted(), 1);

    // Send failure on the winning slot clears it immediately and transitions cleanly to RelayPinned
    // when no alternate slot is validated.
    assert!(validator.record_send_failure(2, remote));
    assert_eq!(validator.winning_path(), None);
    assert!(!validator.active_state().is_direct_healthy());
    assert_eq!(validator.active_state(), ActivePathState::RelayPinned { rtt_ms: 180 });
    assert_eq!(validator.probes_emitted(), 0);
    assert_eq!(
        validator.select_send_slots(&slots, remote, 2_100, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![0, 1, 2]
    );

    // With multiple validated slots, record_send_failure on the winner automatically promotes
    // the lowest-RTT surviving validated slot (SM-12)!
    let _ = validator.record_authenticated_rx(2, remote, 20, 3_000);
    let _ = validator.record_authenticated_rx(1, remote, 40, 3_010);
    let _ = validator.record_authenticated_rx(0, other_remote, 55, 3_020);
    assert_eq!(validator.winning_path(), Some(SlotPathKey::new(2, remote)));
    assert_eq!(
        validator.select_send_slots(&slots, remote, 3_100, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![2]
    );
    assert!(validator.record_send_failure(2, remote));
    assert_eq!(validator.winning_path(), Some(SlotPathKey::new(1, remote)));
    assert!(validator.active_state().is_direct_healthy());
    assert_eq!(validator.active_state().remote_addr(), Some(remote));
    assert_eq!(validator.active_state().active_rtt_ms(), 40);
    assert_eq!(
        validator.select_send_slots(&slots, remote, 3_100, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![1]
    );
    // invalidate_remote(remote) clears all slots for `remote` and promotes surviving `other_remote`!
    assert!(validator.invalidate_remote(remote));
    assert_eq!(validator.winning_path(), Some(SlotPathKey::new(0, other_remote)));
    assert_eq!(validator.active_state().remote_addr(), Some(other_remote));
    assert_eq!(
        validator.select_send_slots(&slots, remote, 3_100, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![0, 1, 2]
    );
    assert_eq!(
        validator.select_send_slots(&slots, other_remote, 3_100, DEFAULT_SLOT_VALIDATION_TTL_MS),
        vec![0]
    );
    // Invalidating the last surviving remote transitions cleanly back to RelayPinned.
    assert!(validator.invalidate_remote(other_remote));
    assert_eq!(validator.winning_path(), None);
    assert_eq!(validator.active_state(), ActivePathState::RelayPinned { rtt_ms: 180 });
}

#[test]
fn sans_io_path_validator_64_slot_cap_witness_gate_and_adaptive_horizon_64_lru() {
    use mycelium_nat::MAX_VALIDATOR_SLOTS;
    use mycelium_nat::rrc_witness::MAX_TRACKED_NETWORK_HORIZONS;

    assert_eq!(MAX_VALIDATOR_SLOTS, 64);
    assert_eq!(MAX_TRACKED_NETWORK_HORIZONS, 64);

    // 1. Law III: Relay endpoint cannot mint VerifiedDirectPongWitness or promote to Validated.
    let mut validator = SansIoPathValidator::pinned_relay(1, 150);
    let relay_ep = v4_sa(198, 51, 100, 250, 4433);
    let relay_outcome = validator.record_authenticated_rx_outcome(
        0,
        relay_ep,
        PathKind::PeerDerpRelay,
        12,
        1_000,
    );
    assert!(matches!(relay_outcome, PathValidationOutcome::Rejected { .. }));
    assert_eq!(validator.winning_path(), None);
    assert_eq!(validator.slots_len(), 0);

    // 2. MAX_VALIDATOR_SLOTS = 64: oldest unvalidated evicted first, winning path protected.
    let winner_addr = v4_sa(203, 0, 113, 1, 51820);
    let _ = validator.record_authenticated_rx(0, winner_addr, 15, 1_000);
    assert_eq!(validator.winning_path(), Some(SlotPathKey::new(0, winner_addr)));

    let oldest_unval_addr = v4_sa(203, 0, 113, 2, 51820);
    validator.record_tx_attempt(1, oldest_unval_addr, 1_010);

    for i in 2..64u16 {
        let addr = v4_sa(203, 0, 114, (i & 0xFF) as u8, 50_000 + i);
        validator.record_tx_attempt((i % 4) as u8, addr, 2_000 + u64::from(i));
    }
    assert_eq!(validator.slots_len(), MAX_VALIDATOR_SLOTS);

    // Inserting 65th candidate evicts oldest_unval_addr while keeping winner_addr intact.
    let cand_65 = v4_sa(198, 51, 100, 99, 51820);
    validator.register_candidate(3, cand_65, PathKind::ReflexiveIpv4Easy);
    assert_eq!(validator.slots_len(), MAX_VALIDATOR_SLOTS);
    assert!(validator.telemetry(SlotPathKey::new(1, oldest_unval_addr)).is_none());
    assert!(validator.telemetry(SlotPathKey::new(0, winner_addr)).is_some());
    assert!(validator.telemetry(SlotPathKey::new(3, cand_65)).is_some());

    // When all 64 slots are validated, inserting a 65th evicts the highest-RTT non-winning slot.
    let mut all_val = SansIoPathValidator::pinned_relay(1, 150);
    for i in 0..64u16 {
        let addr = v4_sa(198, 18, (i >> 8) as u8, (i & 0xFF) as u8, 40_000 + i);
        let rtt = if i == 0 { 10 } else { 20 + u64::from(i) * 10 }; // i == 63 has highest RTT = 650 ms
        let _ = all_val.record_authenticated_rx(0, addr, rtt, 5_000 + u64::from(i));
    }
    assert_eq!(all_val.slots_len(), MAX_VALIDATOR_SLOTS);
    let highest_rtt_key = SlotPathKey::new(0, v4_sa(198, 18, 0, 63, 40_063));
    assert!(all_val.telemetry(highest_rtt_key).is_some());
    let fresh_65 = v4_sa(198, 19, 1, 1, 51820);
    let _ = all_val.record_authenticated_rx(1, fresh_65, 18, 6_000);
    assert_eq!(all_val.slots_len(), MAX_VALIDATOR_SLOTS);
    assert!(all_val.telemetry(highest_rtt_key).is_none());
    assert!(all_val.telemetry(SlotPathKey::new(1, fresh_65)).is_some());

    // 3. AdaptiveNatHorizonTable MAX_TRACKED_NETWORK_HORIZONS = 64 LRU eviction & Locked -> Exploring reset.
    let mut table = AdaptiveNatHorizonTable::new();
    assert!(table.is_empty());
    for fp in 1..=64u64 {
        table.observe_clean_renewal(fp);
    }
    assert_eq!(table.len(), MAX_TRACKED_NETWORK_HORIZONS);
    // Touch fp = 1 so fp = 2 becomes the least-recently-updated fingerprint.
    table.observe_clean_renewal(1);
    assert_eq!(table.horizon_for(1), 90);
    // Insert 65th fingerprint -> fp = 2 is evicted, fp = 1 and fp = 65 remain.
    table.observe_binding_drop(65);
    assert_eq!(table.len(), MAX_TRACKED_NETWORK_HORIZONS);
    assert!(table.record_for(2).is_none());
    assert!(table.record_for(1).is_some());
    assert!(table.record_for(65).unwrap().is_locked());
    assert_eq!(table.reset_horizon_to_exploring(65), NAT_HORIZON_INITIAL_SECS);
    assert!(!table.record_for(65).unwrap().is_locked());

    // CBOR roundtrip preserves bounded table invariants.
    let mut cbor_bytes = Vec::new();
    ciborium::ser::into_writer(&table, &mut cbor_bytes).unwrap();
    let restored: AdaptiveNatHorizonTable = ciborium::de::from_reader(cbor_bytes.as_slice()).unwrap();
    assert_eq!(restored.len(), MAX_TRACKED_NETWORK_HORIZONS);
    assert_eq!(restored, table);
}
