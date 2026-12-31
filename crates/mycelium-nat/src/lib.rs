// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 2 (`mycelium-nat`): STUN, NAT-PMP/PCP, Birthday probing, and SansIoPathValidator.

pub mod birthday;
pub mod error;
pub mod path_manager;
pub mod rrc_witness;
pub mod stun;
pub mod verified_nat;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use birthday::{
    BIRTHDAY_MAX_PORT, BIRTHDAY_MIN_PORT, BirthdayPacer, BirthdayProbePayload, BirthdayProber,
    BirthdayProfile, BirthdayPunchSuccess, ENTERPRISE_K_SOCKETS, ENTERPRISE_M_PROBES,
    HOME_K_SOCKETS, HOME_M_PROBES, MAX_PROBES_PER_WINDOW, MAX_STUN_AGE_SECS, MIN_PROBE_SPACING_MS,
    RATE_WINDOW_MS, RENDEZVOUS_COMMIT_APP_CTX, RENDEZVOUS_COUNTER_SIG_APP_CTX, RendezvousCommit,
    RendezvousCommitPair, sample_uniform_target_ports, validate_commit_pair,
};
pub use error::NatError;
pub use path_manager::{
    ActivePathState, DEFAULT_PATH_PROBE_INTERVAL_MS, DEFAULT_SLOT_VALIDATION_TTL_MS,
    DIRECT_UPGRADE_INTERVAL_SECS, DirectPathKind, MAX_ACCEPTABLE_PROBE_RTT_MS, MAX_PATH_PROBES,
    MAX_VALIDATOR_SLOTS, PathKind, PathProbeAction, PathProbeMessage, PathValidationOutcome,
    SansIoPathValidator, SlotPathKey, SlotPathTelemetry, SlotState, decode_path_probe_packet,
    encode_path_probe_packet, infer_direct_path_kind, sample_poisson_upgrade_delay,
};
pub use rrc_witness::*;
pub use stun::{
    LanPinholeBinding, LanPinholeLease, LanPinholeProtocol, NAT_PMP_OPCODE_MAP_UDP,
    NAT_PMP_OPCODE_MAP_UDP_RESP, NAT_PMP_PCP_PORT, NAT_PMP_VERSION, NatMappingBehavior,
    NatPmpMappingRequest, NatPmpMappingResponse, PCP_OPCODE_MAP, PCP_PROTO_UDP, PCP_VERSION,
    PcpMapRequest, PcpMapResponse, STUN_ATTR_FINGERPRINT, STUN_ATTR_MAPPED_ADDRESS,
    STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_BINDING_ERROR_RESPONSE, STUN_BINDING_REQUEST,
    STUN_BINDING_RESPONSE, STUN_FINGERPRINT_XOR, STUN_HEADER_LEN, STUN_MAGIC_COOKIE,
    STUN_MAGIC_COOKIE_BYTES, StunMessage, StunObservation, classify_nat_mapping,
    classify_nat_observations, crc32_ieee, decode_stun_packet, encode_binding_request,
    encode_binding_response, ip_to_pcp_16b, is_stun_packet, lease_opportunistic_pinhole,
    lease_opportunistic_pinhole_on_socket, pcp_16b_to_ip, same_stun_classifier_subnet,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    #[kani::proof]
    #[kani::unwind(14)] fn prove_stun_codec_ipv4_roundtrip() {
        let tx_id: [u8; 12] = kani::any();
        let port: u16 = kani::any();
        let octets: [u8; 4] = kani::any();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port));
        let encoded = encode_binding_response(tx_id, addr, false);
        assert!(is_stun_packet(&encoded));
        let dec_res = decode_stun_packet(&encoded);
        assert!(dec_res.is_ok());
        if let Ok(decoded) = &dec_res {
            assert_eq!(decoded.msg_type, STUN_BINDING_RESPONSE);
            assert_eq!(decoded.tx_id, tx_id);
            assert_eq!(decoded.xor_mapped_address, Some(addr));
            assert!(!decoded.fingerprint_verified);
        }
        core::mem::forget(dec_res);
    }
    #[kani::proof]
    #[kani::unwind(18)] fn prove_stun_codec_ipv6_roundtrip() {
        let tx_id: [u8; 12] = kani::any();
        let port: u16 = kani::any();
        let octets: [u8; 16] = kani::any();
        let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0));
        let encoded = encode_binding_response(tx_id, addr, false);
        assert!(is_stun_packet(&encoded));
        let dec_res = decode_stun_packet(&encoded);
        assert!(dec_res.is_ok());
        if let Ok(decoded) = &dec_res {
            assert_eq!(decoded.msg_type, STUN_BINDING_RESPONSE);
            assert_eq!(decoded.tx_id, tx_id);
            assert_eq!(decoded.xor_mapped_address, Some(addr));
            assert!(!decoded.fingerprint_verified);
        }
        core::mem::forget(dec_res);
    }
    #[kani::proof]
    #[kani::unwind(22)] fn prove_stun_fingerprint_ipv4_roundtrip() {
        let tx_tail: u8 = kani::any();
        let mut tx_id = [0x42u8; 12];
        tx_id[11] = tx_tail;
        let port: u16 = kani::any();
        let host_octet: u8 = kani::any();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, host_octet),
            port,
        ));
        let mut encoded = encode_binding_response(tx_id, addr, true);
        assert!(is_stun_packet(&encoded));
        let dec_res = decode_stun_packet(&encoded);
        assert!(dec_res.is_ok());
        if let Ok(decoded) = &dec_res {
            assert_eq!(decoded.xor_mapped_address, Some(addr));
            assert!(decoded.fingerprint_verified);
        }
        core::mem::forget(dec_res);
        encoded[28] ^= 0x01;
        let bad_res = decode_stun_packet(&encoded);
        assert!(matches!(bad_res, Err(NatError::StunFingerprintMismatch)));
        core::mem::forget(bad_res);
    }
    #[kani::proof]
    #[kani::unwind(2)] fn prove_stun_arbitrary_decode_panic_freedom() {
        let mut hdr = [0u8; 20];
        hdr[0] = kani::any();
        hdr[1] = kani::any();
        hdr[2] = kani::any();
        hdr[3] = kani::any();
        hdr[4] = kani::any();
        hdr[5] = kani::any();
        let truncated: bool = kani::any();
        let hdr_slice = if truncated { &hdr[..19] } else { &hdr[..20] };
        let _ = is_stun_packet(hdr_slice);
        let hdr_res = decode_stun_packet(hdr_slice);
        kani::cover!(hdr_res.is_ok());
        kani::cover!(hdr_res.is_err());
        core::mem::forget(hdr_res);
    }
    #[kani::proof]
    #[kani::unwind(2)] fn prove_stun_malformed_attr_panic_freedom() {
        let mut pkt32 = [0u8; 32];
        pkt32[0] = kani::any();
        pkt32[1] = kani::any();
        pkt32[2] = 0;
        pkt32[3] = 12;
        pkt32[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
        pkt32[20] = 0x00;
        pkt32[21] = 0x20;
        pkt32[22] = 0x00;
        pkt32[23] = 0x08;
        pkt32[24] = kani::any();
        pkt32[25] = kani::any();
        pkt32[26] = kani::any();
        pkt32[27] = kani::any();
        let res32 = decode_stun_packet(&pkt32);
        kani::cover!(res32.is_ok());
        kani::cover!(res32.is_err());
        core::mem::forget(res32);
    }
    #[kani::proof]
    fn prove_dual_24_and_48_nat_classifier_subnet_gate() {
        let a4: [u8; 4] = kani::any();
        let b4: [u8; 4] = kani::any();
        let rp_a: u16 = kani::any();
        let rp_b: u16 = kani::any();
        let rip: [u8; 4] = kani::any();
        let obs_a = StunObservation { responder_ip: IpAddr::V4(Ipv4Addr::from(a4)),
            reflexive_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(rip), rp_a)), };
        let obs_b = StunObservation { responder_ip: IpAddr::V4(Ipv4Addr::from(b4)),
            reflexive_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(rip), rp_b)), };
        let res4 = classify_nat_mapping(&obs_a, &obs_b);
        if a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2] {
            assert!(matches!(res4, Err(NatError::StunInsufficientDistinctSubnets)));
        } else if rp_a == rp_b {
            assert!(matches!(res4, Ok(NatMappingBehavior::EndpointIndependentEasy)
            ));
        } else {
            assert!(matches!(res4, Ok(NatMappingBehavior::EndpointDependentHardSymmetric)
            ));
        }
        kani::cover!(matches!(res4, Ok(NatMappingBehavior::EndpointIndependentEasy)));
        kani::cover!(matches!(res4, Ok(NatMappingBehavior::EndpointDependentHardSymmetric)
        ));
        kani::cover!(matches!(res4, Err(NatError::StunInsufficientDistinctSubnets)));
        core::mem::forget(res4);
        let a6: [u8; 16] = kani::any();
        let b6: [u8; 16] = kani::any();
        let obs6_a = StunObservation { responder_ip: IpAddr::V6(Ipv6Addr::from(a6)),
            reflexive_addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, rp_a, 0, 0)), };
        let obs6_b = StunObservation { responder_ip: IpAddr::V6(Ipv6Addr::from(b6)),
            reflexive_addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, rp_b, 0, 0)), };
        let res6 = classify_nat_mapping(&obs6_a, &obs6_b);
        if a6[..6] == b6[..6] { assert!(matches!(res6, Err(NatError::StunInsufficientDistinctSubnets))); }
        core::mem::forget(res6);
    }
    #[kani::proof]
    fn prove_natpmp_and_pcp_wire_roundtrip_and_panic_freedom() {
        let req = NatPmpMappingRequest { internal_port: kani::any(), requested_external_port: kani::any(),
            lifetime_secs: kani::any(), };
        let req_wire = req.encode();
        let req_dec = NatPmpMappingRequest::decode(&req_wire);
        assert!(matches!(&req_dec, Ok(v) if *v == req));
        core::mem::forget(req_dec);
        let pcp_req = PcpMapRequest {
            lifetime_secs: kani::any(),
            client_ip: IpAddr::V4(Ipv4Addr::from(kani::any::<[u8; 4]>())), mapping_nonce: kani::any(),
            protocol: PCP_PROTO_UDP,
            internal_port: kani::any(), suggested_external_port: kani::any(),
            suggested_external_ip: IpAddr::V4(Ipv4Addr::from(kani::any::<[u8; 4]>())),
        };
        let pcp_wire = pcp_req.encode();
        let pcp_dec = PcpMapRequest::decode(&pcp_wire);
        assert!(matches!(&pcp_dec, Ok(v) if *v == pcp_req));
        core::mem::forget(pcp_dec);
        let len: usize = kani::any();
        kani::assume(len <= 60);
        let raw: [u8; 60] = kani::any();
        let slice = &raw[..len];
        let natpmp_res = NatPmpMappingResponse::decode(slice);
        core::mem::forget(natpmp_res);
        let pcp_res = PcpMapResponse::decode(slice);
        kani::cover!(pcp_res.is_ok());
        kani::cover!(pcp_res.is_err());
        core::mem::forget(pcp_res);
    }
    #[kani::proof]
    fn prove_birthday_pacer_40pps_bound_and_stun_age_gate() {
        let mut pacer = BirthdayPacer::new();
        let mut now_ms: u64 = 0;
        let mut saw_full_window = false;
        let mut i = 0;
        while i < 42 {
            let dt: u64 = kani::any();
            kani::assume(dt <= 100);
            now_ms += dt;
            let expected_floor = pacer.next_allowed_ms();
            let allowed = pacer.try_emit_at_ms(now_ms);
            assert!(pacer.probes_in_window() <= MAX_PROBES_PER_WINDOW);
            if now_ms < expected_floor { assert!(!allowed); }
            if pacer.probes_in_window() == MAX_PROBES_PER_WINDOW { saw_full_window = true; }
            i += 1;
        }
        kani::cover!(saw_full_window);
        kani::cover!(pacer.probes_in_window() > 0 && pacer.probes_in_window() < 40);
        let stun_ts: u64 = kani::any();
        let eval_ts: u64 = kani::any();
        let is_fresh = stun_ts <= eval_ts && (eval_ts - stun_ts) < MAX_STUN_AGE_SECS;
        kani::cover!(is_fresh);
        kani::cover!(!is_fresh);
    }
    #[kani::proof]
    fn prove_path_upgrade_monotonicity() {
        let init_direct: bool = kani::any();
        let peer_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 51820));
        let mut state = if init_direct {
            ActivePathState::direct(DirectPathKind::ReflexiveIpv4Easy, peer_addr, 20)
        } else {
            ActivePathState::pinned_peer_derp(150)
        };
        let cand_disc: u8 = kani::any();
        let cand = match cand_disc % 6 {
            0 => PathKind::LanDirect,
            1 => PathKind::UpnpPcpPinhole,
            2 => PathKind::ReflexiveIpv6,
            3 => PathKind::ReflexiveIpv4Easy,
            4 => PathKind::BirthdayPunched,
            _ => PathKind::PeerDerpRelay,
        };
        let has_addr: bool = kani::any();
        let cand_addr = has_addr.then_some(peer_addr);
        let auth: bool = kani::any();
        let rtt_ms: u64 = kani::any();
        let max_rtt: u64 = kani::any();
        let prev_active = state.active_kind();
        let prev_healthy = state.is_direct_healthy();
        let changed = state.apply_probe_outcome(cand, cand_addr, auth, rtt_ms, max_rtt);
        if prev_active.is_direct() && prev_healthy {
            assert!(state.active_kind().is_direct());
            assert!(state.active_kind().rank() >= prev_active.rank());
        }
        if prev_active == PathKind::PeerDerpRelay && state.active_kind().is_direct() {
            assert!(changed);
            assert!(auth);
            assert!(has_addr);
            assert!(cand.is_direct());
            assert!(max_rtt <= MAX_ACCEPTABLE_PROBE_RTT_MS);
            assert!(rtt_ms <= max_rtt);
        }
        kani::cover!(prev_active == PathKind::PeerDerpRelay && state.active_kind().is_direct());
        kani::cover!(prev_active.is_direct() && prev_healthy && !changed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use mycelium_crypto::{CryptoSubstrate, PeerId, Suite03MlKem1024MlDsa87, SuiteId};
    use mycelium_wire::{
        FrameType, ReplayWindow65536, TransportSessionKeys, decode_stealth_envelope,
        encode_stealth_envelope,
    };
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::UdpSocket;
    fn test_session_keys(seed: u8) -> (TransportSessionKeys, TransportSessionKeys) {
        let (k_a, k_b) = ([seed; 32], [seed.wrapping_add(1); 32]);
        let (hp_a, hp_b) = ([seed.wrapping_add(2); 32], [seed.wrapping_add(3); 32]);
        let sid = 0x1122_3344_5566_7788;
        (
            TransportSessionKeys { session_id: sid, k_tx: k_a, k_rx: k_b, k_hp_tx: hp_a, k_hp_rx: hp_b },
            TransportSessionKeys { session_id: sid, k_tx: k_b, k_rx: k_a, k_hp_tx: hp_b, k_hp_rx: hp_a },
        )
    }
    #[tokio::test]
    async fn stun_pcp_and_path_manager_loopback_hole_punch_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw.local_addr().unwrap();
        let gw_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, src) = gw.recv_from(&mut buf).await.unwrap();
            let req = PcpMapRequest::decode(&buf[..n]).unwrap();
            let resp = PcpMapResponse { result_code: 0, lifetime_secs: req.lifetime_secs, epoch_secs: 1234,
                mapping_nonce: req.mapping_nonce, protocol: req.protocol, internal_port: req.internal_port,
                assigned_external_port: 51820, assigned_external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), };
            gw.send_to(&resp.encode(), src).await.unwrap();
        });
        let lease = lease_opportunistic_pinhole(gw_addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 51820, 3_600, [0xAB; 12], Duration::from_millis(500)).await.unwrap();
        gw_task.await.unwrap();
        assert_eq!((lease.protocol(), lease.external_port), (LanPinholeProtocol::Pcp, 51820));

        let tx_id = [0x42u8; 12];
        let req = encode_binding_request(tx_id, true);
        assert!(is_stun_packet(&req));
        let dec_req = decode_stun_packet(&req).unwrap();
        assert_eq!((dec_req.msg_type, dec_req.tx_id, dec_req.fingerprint_verified), (STUN_BINDING_REQUEST, tx_id, true));

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b_addr = sock_b.local_addr().unwrap();
        let (peer_a, peer_b) = (PeerId([0xA1; 32]), PeerId([0xB2; 32]));
        let (keys_a, keys_b) = test_session_keys(0x44);
        let resp_sock = Arc::clone(&sock_b);
        let resp_b = tokio::spawn(async move {
            let (mut buf, mut win_b) = ([0u8; 1_500], ReplayWindow65536::new());
            let (n, src) = resp_sock.recv_from(&mut buf).await.unwrap();
            let (_ctr, req) = decode_path_probe_packet(&keys_b, &mut win_b, &buf[..n]).unwrap();
            assert_eq!(req.sender_peer_id, peer_a);
            assert!(!req.is_response);
            let reply = PathProbeMessage {
                probe_id: req.probe_id,
                sender_peer_id: peer_b,
                candidate_kind: req.candidate_kind,
                is_response: true,
                challenge_16b: req.challenge_16b,
            };
            let pkt = encode_path_probe_packet(&keys_b, 1, &reply).unwrap();
            resp_sock.send_to(&pkt, src).await.unwrap();
        });
        let t0 = Instant::now();
        let mut validator_a = SansIoPathValidator::pinned_relay(1, 150);
        validator_a.register_candidate(0, b_addr, PathKind::ReflexiveIpv4Easy);
        let action = validator_a.next_probe_action(10, 5_000).expect("emit probe action");
        assert_eq!(action.path, SlotPathKey::new(0, b_addr));
        let challenge = [0x42u8; 16];
        let probe = PathProbeMessage {
            probe_id: u64::from(action.probe_seq),
            sender_peer_id: peer_a,
            candidate_kind: PathKind::ReflexiveIpv4Easy,
            is_response: false,
            challenge_16b: challenge,
        };
        let pkt = encode_path_probe_packet(&keys_a, 1, &probe).unwrap();
        sock_a.send_to(&pkt, b_addr).await.unwrap();
        let (mut buf, mut win_a) = ([0u8; 1_500], ReplayWindow65536::new());
        let (n, src) = tokio::time::timeout(Duration::from_millis(450), sock_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_ctr, reply) = decode_path_probe_packet(&keys_a, &mut win_a, &buf[..n]).unwrap();
        assert_eq!(reply.sender_peer_id, peer_b);
        assert!(reply.is_response);
        assert_eq!(reply.probe_id, probe.probe_id);
        assert_eq!(reply.challenge_16b, challenge);
        let rtt_ms = t0.elapsed().as_millis() as u64;
        let outcome = validator_a.record_authenticated_rx_outcome(
            0,
            src,
            PathKind::ReflexiveIpv4Easy,
            rtt_ms,
            10 + rtt_ms,
        );
        assert!(matches!(outcome, PathValidationOutcome::Validated { promoted: true, .. }));
        assert_eq!(validator_a.active_state().active_kind(), PathKind::ReflexiveIpv4Easy);
        resp_b.await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(500));
    }
    #[tokio::test]
    async fn rendezvous_commit_birthday_and_direct_upgrade_e2e() {
        let sub = Suite03MlKem1024MlDsa87;
        let (vk_a, sk_a) = sub.sig_keygen(&[0x11; 64]).unwrap();
        let (vk_b, sk_b) = sub.sig_keygen(&[0x22; 64]).unwrap();
        let (peer_a, peer_b) = (PeerId::from_device_vk(&vk_a), PeerId::from_device_vk(&vk_b));
        let now_s = 1_700_000_100u64;
        let target_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let target_addr = target_sock.local_addr().unwrap();
        let mut t_a = RendezvousCommit::sign_new(SuiteId::MlKem1024MlDsa87.as_byte(), peer_a, peer_b, peer_a, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40_001)), now_s - 5, NatMappingBehavior::EndpointDependentHardSymmetric, [0xAA; 16], vk_a.clone(), &sk_a).unwrap();
        let mut t_b = RendezvousCommit::sign_new(SuiteId::MlKem1024MlDsa87.as_byte(), peer_a, peer_b, peer_b, target_addr, now_s - 3, NatMappingBehavior::EndpointIndependentEasy, [0xBB; 16], vk_b.clone(), &sk_b).unwrap();
        let (keys_a, keys_b) = test_session_keys(0x77);
        let mut prober = BirthdayProber::new();
        assert!(matches!(
            prober.run_gated_round(BirthdayProfile::EnterpriseSafe, &RendezvousCommitPair { local: t_a.clone(), remote: t_b.clone() }, peer_a, peer_b, None, &keys_a, now_s, Some(&[target_addr.port()]), Duration::from_millis(200)).await.unwrap_err(),
            NatError::RendezvousCommitSignatureInvalid
        ));
        t_a.counter_sign(SuiteId::MlKem1024MlDsa87.as_byte(), vk_b.clone(), &sk_b).unwrap();
        t_b.counter_sign(SuiteId::MlKem1024MlDsa87.as_byte(), vk_a.clone(), &sk_a).unwrap();
        let pair = RendezvousCommitPair { local: RendezvousCommit::from_cbor(&t_a.to_cbor().unwrap()).unwrap(), remote: t_b };
        let rsock = Arc::clone(&target_sock);
        let rtask = tokio::spawn(async move {
            let (mut buf, mut win) = ([0u8; 1_500], ReplayWindow65536::new());
            let (len, src) = rsock.recv_from(&mut buf).await.unwrap();
            let dec = decode_stealth_envelope(&keys_b.k_rx, &keys_b.k_hp_rx, keys_b.session_id, None, &mut win, &buf[..len]).unwrap();
            let probe = BirthdayProbePayload::from_cbor(&dec.inner_payload).unwrap();
            let ack = BirthdayProbePayload { sender_peer_id: peer_b, commit_nonce_16b: [0xBB; 16], probe_seq: probe.probe_seq, is_ack: true };
            let reply = encode_stealth_envelope(&keys_b.k_tx, &keys_b.k_hp_tx, keys_b.session_id, 1, FrameType::PathProbe, &ack.to_cbor().unwrap(), 16, None).unwrap();
            rsock.send_to(&reply, src).await.unwrap();
        });
        let success = prober.run_gated_round(BirthdayProfile::EnterpriseSafe, &pair, peer_a, peer_b, None, &keys_a, now_s, Some(&[target_addr.port()]), Duration::from_millis(800)).await.unwrap().unwrap();
        assert!(prober.next_pkt_counter().unwrap() > 1);
        rtask.await.unwrap();
        assert_eq!(success.remote_addr, target_addr);

        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b_addr = sock_b.local_addr().unwrap();
        let (up_keys_a, up_keys_b) = test_session_keys(0x55);
        let resp_sock = Arc::clone(&sock_b);
        let rb = tokio::spawn(async move {
            let (mut buf, mut win) = ([0u8; 1_500], ReplayWindow65536::new());
            let (n, src) = resp_sock.recv_from(&mut buf).await.unwrap();
            let (_ctr, req) = decode_path_probe_packet(&up_keys_b, &mut win, &buf[..n]).unwrap();
            assert_eq!(req.sender_peer_id, peer_a);
            let reply = PathProbeMessage {
                probe_id: req.probe_id,
                sender_peer_id: peer_b,
                candidate_kind: req.candidate_kind,
                is_response: true,
                challenge_16b: req.challenge_16b,
            };
            let pkt = encode_path_probe_packet(&up_keys_b, 1, &reply).unwrap();
            resp_sock.send_to(&pkt, src).await.unwrap();
        });
        let mut validator = SansIoPathValidator::new(1, ActivePathState::pinned_peer_derp(150), 2_000);
        validator.register_candidate(1, b_addr, PathKind::ReflexiveIpv4Easy);
        let probe_act = validator.next_probe_action(100, 10_000).expect("upgrade probe");
        let up_msg = PathProbeMessage {
            probe_id: u64::from(probe_act.probe_seq),
            sender_peer_id: peer_a,
            candidate_kind: PathKind::ReflexiveIpv4Easy,
            is_response: false,
            challenge_16b: [0x55; 16],
        };
        sock_a.send_to(&encode_path_probe_packet(&up_keys_a, 1, &up_msg).unwrap(), b_addr).await.unwrap();
        let (mut buf, mut win_a) = ([0u8; 1_500], ReplayWindow65536::new());
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_ctr, reply) = decode_path_probe_packet(&up_keys_a, &mut win_a, &buf[..n]).unwrap();
        assert!(reply.is_response && reply.sender_peer_id == peer_b && reply.challenge_16b == [0x55; 16]);
        let outcome = validator.record_authenticated_rx_outcome(1, src, PathKind::ReflexiveIpv4Easy, 15, 115);
        assert!(matches!(outcome, PathValidationOutcome::Validated { promoted: true, .. }));
        assert_eq!(validator.active_state().active_kind(), PathKind::ReflexiveIpv4Easy);
        assert!(validator.active_state().is_direct_healthy());
        let jitter = sample_poisson_upgrade_delay(DIRECT_UPGRADE_INTERVAL_SECS);
        assert!(jitter >= Duration::from_millis(7_500) && jitter <= Duration::from_secs(DIRECT_UPGRADE_INTERVAL_SECS * 4));
        rb.await.unwrap();
    }
}
