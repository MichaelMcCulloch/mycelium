// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Wire Framing, SomaticGate Handshake & Carrier Seam Verification (`mycelium-wire`).

use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87, SuiteId, xchacha20_poly1305_encrypt};
use mycelium_wire::shadow_tcp::{MAX_SIP022_DECOY_DRAIN_BYTES, SIP022_DECOY_DRAIN_TIMEOUT_MS};
use mycelium_wire::somatic_gate::fermi_dirac_challenge_prob_q16;
use mycelium_wire::{
    AMNEZIA_MAX_JUNK_PREFIX, AMNEZIA_WIRE_MIN_OVERHEAD, COOKIE_CHALLENGE_BYTES,
    COOKIE_ROTATION_SECS, CookieChallenge64B, DEFAULT_AMNEZIA_OPEN_MESH_KEY, EihCredentials,
    FrameType, GateIngestOutcome, HANDSHAKE_REPLAY_RETENTION_SECS, HANDSHAKE_SKEW_SECS,
    HANDSHAKE_SKEW_WITH_COOKIE_SECS, HandshakeMode, INNER_IPV6_MTU, InitiatorHandshake, IpPrefix,
    MAX_OUTER_UDP_PAYLOAD, QUARANTINE_TTL_SECS, QUIC_INITIAL_MAX_BYTES, QUIC_INITIAL_MIN_BYTES,
    QuicMimicVersion, REASSEMBLY_TTL_SECS, REPLAY_WINDOW_BITS, ReplayWindow65536,
    SIP022_HEADER_TYPE_CLIENT, SIP022_HEADER_TYPE_SERVER, SIP022_PSK_UDP_MIN_OVERHEAD,
    SOMATIC_CHUNK0_HEADER_LEN, SOMATIC_SUBSEQUENT_HEADER_LEN, STEALTH_ENVELOPE_OVERHEAD_NO_EIH,
    STEALTH_ENVELOPE_OVERHEAD_WITH_EIH, ShadowTlsHandshakeCarrier, Sip022ReadHalf,
    Sip022WriteHalf, SomaticChunk0Header, SomaticGate, SomaticSubsequentHeader,
    TLS_CONTENT_APPLICATION_DATA, TLS_CONTENT_HANDSHAKE, TLS_MAX_RECORD_PAYLOAD, WireError,
    decode_stealth_envelope, derive_client_initial_keys, derive_hp_key, encode_stealth_envelope,
    extract_eih_tag, inspect_quic_initial_dpi, open_amnezia_wire_frame, open_sip022_psk_datagram,
    peek_amnezia_wire_tag, quantum_align_pad_len, read_sip022_peer_header_or_drain,
    recognize_mycelium_quic_initial, seal_amnezia_wire_frame, seal_sip022_psk_datagram,
    solve_cookie_puzzle, synthesize_quic_initial, verify_cookie_puzzle, verify_eih_tag,
    wrap_tls_record, write_sip022_initial_flight, write_sip022_initial_flight_writer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn seed64(tag: u8) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (idx, b) in out.iter_mut().enumerate() {
        *b = tag.wrapping_mul(29).wrapping_add(idx as u8);
    }
    out
}

#[test]
fn somatic_gate_noise_ik_pq_full_handshake_and_out_of_order_chunks() {
    let suite = SuiteId::MlKem1024MlDsa87;
    let (init_ek, init_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x01)).unwrap();
    let (resp_ek, resp_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x02)).unwrap();
    let init_peer_id = [0x44u8; 32];
    let now = 1_750_000_000u64;
    let src_ip = IpPrefix::representative_v4(198, 51, 100, 10);

    let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, now).unwrap();
    gate.register_known_peer(init_peer_id, init_ek.clone());

    let init = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_peer_id,
        init_ek,
        init_dk,
        &resp_ek,
        None,
        now,
    )
    .unwrap();
    assert_eq!(init.total_chunks(), 3);
    assert_eq!(init.subsequent_chunks().len(), 2);

    // Deliver Chunk 0 -> awaiting more chunks
    let c0 = init.build_chunk0_packet();
    assert!(matches!(
        gate.ingest_datagram(src_ip, &c0, now).unwrap(),
        GateIngestOutcome::AwaitingMoreChunks {
            init_peer_id: pid,
            received: 1,
            total: 3,
            ..
        } if pid == init_peer_id
    ));
    assert_eq!(gate.active_reassembly_slots(), 1);

    // Replay of Chunk 0 while in-flight must fail closed and report init_peer_id.
    assert!(matches!(
        gate.ingest_datagram(src_ip, &c0, now),
        Err(WireError::HandshakeReplay { init_peer_id: pid, .. }) if pid == init_peer_id
    ));

    // Deliver Chunk 2 BEFORE Chunk 1 (out-of-order reassembly)
    let sub_chunks = init.subsequent_chunks();
    assert!(matches!(
        gate.ingest_datagram(src_ip, &sub_chunks[1], now).unwrap(),
        GateIngestOutcome::AwaitingMoreChunks {
            init_peer_id: pid,
            received: 2,
            total: 3,
            ..
        } if pid == init_peer_id
    ));
    // Duplicate Chunk 2 must fail closed.
    assert!(matches!(
        gate.ingest_datagram(src_ip, &sub_chunks[1], now),
        Err(WireError::DuplicateChunk(2))
    ));

    // Deliver Chunk 1 -> completes handshake and frees reassembly slot
    let (flight, resp_keys, peer_id) = match gate.ingest_datagram(src_ip, &sub_chunks[0], now).unwrap() {
        GateIngestOutcome::Completed { flight, keys, init_peer_id } => (flight, keys, init_peer_id),
        other => panic!("expected Completed, got {other:?}"),
    };
    assert_eq!(peer_id, init_peer_id);
    assert_eq!(gate.active_reassembly_slots(), 0);

    // Chunk 0 replay AFTER completion within clock-skew & retention window must still be rejected with init_peer_id.
    assert!(matches!(
        gate.ingest_datagram(src_ip, &c0, now + HANDSHAKE_SKEW_SECS),
        Err(WireError::HandshakeReplay { init_peer_id: pid, .. }) if pid == init_peer_id
    ));
    // Beyond HANDSHAKE_SKEW_SECS (300s) without a cookie fails ClockSkewOutOfRange.
    assert!(matches!(
        gate.ingest_datagram(src_ip, &c0, now + HANDSHAKE_REPLAY_RETENTION_SECS - 1),
        Err(WireError::ClockSkewOutOfRange)
    ));

    let init_keys = init.finish(&flight).unwrap();
    assert_eq!(init_keys.session_id, resp_keys.session_id);
    assert_eq!(init_keys.k_tx, resp_keys.k_rx);
    assert_eq!(init_keys.k_rx, resp_keys.k_tx);
    assert_eq!(init_keys.k_hp_tx, resp_keys.k_hp_rx);
    assert_eq!(init_keys.k_hp_rx, resp_keys.k_hp_tx);
    assert_ne!(init_keys.k_hp_tx, init_keys.k_hp_rx);
    assert_ne!(init_keys.k_hp_tx, derive_hp_key(&resp_ek));
}

#[test]
fn somatic_gate_cookie_challenge_forged_expired_and_skew_bounds() {
    let suite = SuiteId::MlKem1024MlDsa87;
    let (init_ek, init_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x11)).unwrap();
    let (resp_ek, resp_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x12)).unwrap();
    let init_pid = [0x91u8; 32];
    let now = 1_750_010_000u64;
    let ip_a = IpPrefix::representative_v4(203, 0, 113, 5);
    let ip_other_prefix = IpPrefix::representative_v4(203, 0, 114, 5);

    let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, now).unwrap();
    gate.register_known_peer(init_pid, init_ek.clone());

    // Hysteresis and Fermi-Dirac smooth S-curve invariants
    assert_eq!(fermi_dirac_challenge_prob_q16(15, 100), 0);
    assert_eq!(fermi_dirac_challenge_prob_q16(25, 100), 65_536);
    gate.update_load_pct(25);
    assert!(gate.is_cookie_gate_active());
    gate.update_load_pct(16);
    assert!(gate.is_cookie_gate_active());
    gate.update_load_pct(15);
    assert!(!gate.is_cookie_gate_active());

    gate.set_force_cookie_under_load(true);
    gate.set_c_load(6);

    let mut init = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &resp_ek,
        None,
        now,
    )
    .unwrap();
    let c0_plain = init.build_chunk0_packet();

    let challenge = match gate.ingest_datagram(ip_a, &c0_plain, now).unwrap() {
        GateIngestOutcome::CookieChallenge(c) => c,
        other => panic!("expected CookieChallenge, got {other:?}"),
    };
    assert_eq!(gate.active_reassembly_slots(), 0);

    // CookieChallenge64B WireGuard-style AEAD serialization tamper & length checks
    let raw_ch = challenge.seal_cookie_reply(&resp_ek, b"").unwrap();
    let raw_ch2 = challenge.seal_cookie_reply(&resp_ek, b"").unwrap();
    assert_eq!(raw_ch.len(), COOKIE_CHALLENGE_BYTES);
    assert_eq!(COOKIE_CHALLENGE_BYTES, 81);
    assert_ne!(raw_ch, raw_ch2, "fresh CSPRNG nonce must randomize ciphertext");
    assert_eq!(CookieChallenge64B::open_cookie_reply(&raw_ch, &resp_ek, b"").unwrap(), challenge);
    assert!(CookieChallenge64B::open_cookie_reply(&raw_ch[..COOKIE_CHALLENGE_BYTES - 1], &resp_ek, b"").is_err());
    for idx in [0usize, 24, 30, COOKIE_CHALLENGE_BYTES - 1] {
        let mut tampered = raw_ch;
        tampered[idx] ^= 0x01;
        assert!(CookieChallenge64B::open_cookie_reply(&tampered, &resp_ek, b"").is_err());
    }
    let sealed_wg = challenge.seal_cookie_reply(&resp_ek, b"wg-aad").unwrap();
    assert_eq!(CookieChallenge64B::open_cookie_reply(&sealed_wg, &resp_ek, b"wg-aad").unwrap(), challenge);
    assert!(CookieChallenge64B::open_cookie_reply(&sealed_wg, &resp_ek, b"wrong-aad").is_err());
    assert!(CookieChallenge64B::open_cookie_reply(&sealed_wg, b"wrong-ek", b"wg-aad").is_err());
    let key = CookieChallenge64B::derive_cookie_reply_key(&resp_ek);
    let mut bad_plain = [0u8; 41];
    bad_plain[8] = 21;
    let nonce = [0x33u8; 24];
    let bad_ct = xchacha20_poly1305_encrypt(&key, &nonce, b"wg-aad", &bad_plain).unwrap();
    let mut bad_pkt = [0u8; COOKIE_CHALLENGE_BYTES];
    bad_pkt[..24].copy_from_slice(&nonce);
    bad_pkt[24..].copy_from_slice(&bad_ct);
    assert!(CookieChallenge64B::open_cookie_reply(&bad_pkt, &resp_ek, b"wg-aad").is_err());

    // Forged cookie on Chunk 0 must be challenged again (never allocates a slot).
    let mut forged_c0 = c0_plain.clone();
    forged_c0[52] ^= 0xAA;
    assert!(matches!(
        gate.ingest_datagram(ip_a, &forged_c0, now).unwrap(),
        GateIngestOutcome::CookieChallenge(_)
    ));

    // Solve puzzle, then verify wrong puzzle_nonce is rejected back to CookieChallenge.
    let c0_solved = init.retry_chunk0_with_challenge(&challenge);
    let mut bad_puzzle_c0 = c0_solved.clone();
    bad_puzzle_c0[84] ^= 0xFF;
    bad_puzzle_c0[85] ^= 0xFF;
    if !verify_cookie_puzzle(
        &challenge.somatic_cookie,
        u64::from_be_bytes(bad_puzzle_c0[84..92].try_into().unwrap()),
        gate.c_load(),
    ) {
        assert!(matches!(
            gate.ingest_datagram(ip_a, &bad_puzzle_c0, now).unwrap(),
            GateIngestOutcome::CookieChallenge(_)
        ));
    }
    let solved_nonce = solve_cookie_puzzle(&challenge.somatic_cookie, gate.c_load());
    assert!(verify_cookie_puzzle(&challenge.somatic_cookie, solved_nonce, gate.c_load()));

    // Cookie bound to ip_a must NOT pass from a different /24 prefix.
    assert!(matches!(
        gate.ingest_datagram(ip_other_prefix, &c0_solved, now).unwrap(),
        GateIngestOutcome::CookieChallenge(_)
    ));

    // Step cookie rotation through epoch+1 and epoch+2 so both k_rot_current and k_rot_prev rotate.
    let epoch1_time = now + COOKIE_ROTATION_SECS;
    let dummy = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &resp_ek,
        None,
        epoch1_time,
    )
    .unwrap();
    let _ = gate.ingest_datagram(ip_other_prefix, &dummy.build_chunk0_packet(), epoch1_time).unwrap();

    let expired_time = now + 2 * COOKIE_ROTATION_SECS + 10;
    let _ = gate.ingest_datagram(ip_other_prefix, &dummy.build_chunk0_packet(), expired_time).unwrap();
    assert!(matches!(
        gate.ingest_datagram(ip_a, &c0_solved, expired_time).unwrap(),
        GateIngestOutcome::CookieChallenge(_)
    ));

    // Fresh challenge at expired_time completes cleanly (and note widened skew tolerance).
    let mut init_skewed = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek,
        init_dk,
        &resp_ek,
        None,
        expired_time + HANDSHAKE_SKEW_SECS + 500,
    )
    .unwrap();
    let ch2 = match gate.ingest_datagram(ip_a, &init_skewed.build_chunk0_packet(), expired_time).unwrap() {
        GateIngestOutcome::CookieChallenge(c) => c,
        other => panic!("expected CookieChallenge, got {other:?}"),
    };
    let c0_skewed = init_skewed.retry_chunk0_with_challenge(&ch2);
    assert!(matches!(
        gate.ingest_datagram(ip_a, &c0_skewed, expired_time).unwrap(),
        GateIngestOutcome::AwaitingMoreChunks { .. }
    ));

    // Beyond HANDSHAKE_SKEW_WITH_COOKIE_SECS (3600s) even with valid cookie fails ClockSkewOutOfRange.
    let mut init_too_far = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        vec![0u8; 1600],
        zeroize::Zeroizing::new(vec![0u8; 3200]),
        &resp_ek,
        None,
        expired_time + HANDSHAKE_SKEW_WITH_COOKIE_SECS + 5,
    )
    .unwrap();
    let ch3 = match gate.ingest_datagram(ip_other_prefix, &init_too_far.build_chunk0_packet(), expired_time).unwrap() {
        GateIngestOutcome::CookieChallenge(c) => c,
        other => panic!("expected CookieChallenge, got {other:?}"),
    };
    let c0_too_far = init_too_far.retry_chunk0_with_challenge(&ch3);
    assert!(matches!(
        gate.ingest_datagram(ip_other_prefix, &c0_too_far, expired_time),
        Err(WireError::ClockSkewOutOfRange)
    ));
}

#[test]
fn somatic_gate_flight_tampering_mitm_pin_and_slot_ttl_fail_closed() {
    let suite = SuiteId::MlKem1024MlDsa87;
    let (init_ek, init_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x21)).unwrap();
    let (resp_ek, resp_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x22)).unwrap();
    let (mitm_ek, _) = Suite03MlKem1024MlDsa87.kem_keygen(&seed64(0x23)).unwrap();
    let (resp_vk, resp_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x24)).unwrap();
    let (wrong_vk, _) = Suite03MlKem1024MlDsa87.sig_keygen(&seed64(0x25)).unwrap();
    let init_pid = [0x55u8; 32];
    let now = 1_750_020_000u64;

    // 1) NoiseIkPq flight tampering checks
    let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk.clone(), None, now).unwrap();
    gate.register_known_peer(init_pid, init_ek.clone());
    let ip1 = IpPrefix::representative_v4(192, 0, 2, 10);
    let run_ik_flight = |gate: &mut SomaticGate, ts: u64| {
        let init = InitiatorHandshake::start(
            suite,
            HandshakeMode::NoiseIkPq,
            init_pid,
            init_ek.clone(),
            init_dk.clone(),
            &resp_ek,
            None,
            ts,
        )
        .unwrap();
        gate.ingest_datagram(ip1, &init.build_chunk0_packet(), ts).unwrap();
        gate.ingest_datagram(ip1, &init.subsequent_chunks()[0], ts).unwrap();
        let flight = match gate.ingest_datagram(ip1, &init.subsequent_chunks()[1], ts).unwrap() {
            GateIngestOutcome::Completed { flight, .. } => *flight,
            _ => panic!("expected Completed"),
        };
        (init, flight)
    };

    let (init1, mut bad_ct_ephem) = run_ik_flight(&mut gate, now);
    if let mycelium_wire::ResponderFlight::NoiseIkPq { ct_ephem, .. } = &mut bad_ct_ephem {
        ct_ephem[0] ^= 0x01;
    }
    assert!(matches!(init1.finish(&bad_ct_ephem), Err(WireError::AeadAuthFailed)));

    let (init2, mut bad_ct_rs) = run_ik_flight(&mut gate, now);
    if let mycelium_wire::ResponderFlight::NoiseIkPq { ct_resp_static, .. } = &mut bad_ct_rs {
        ct_resp_static[10] ^= 0x01;
    }
    assert!(matches!(init2.finish(&bad_ct_rs), Err(WireError::AeadAuthFailed)));

    let (init3, mut bad_confirm) = run_ik_flight(&mut gate, now);
    if let mycelium_wire::ResponderFlight::NoiseIkPq { resp_confirm_tag, .. } = &mut bad_confirm {
        resp_confirm_tag[0] ^= 0x01;
    }
    assert!(matches!(init3.finish(&bad_confirm), Err(WireError::AeadAuthFailed)));

    let (init4, mut bad_hid) = run_ik_flight(&mut gate, now);
    if let mycelium_wire::ResponderFlight::NoiseIkPq { handshake_id, .. } = &mut bad_hid {
        *handshake_id ^= 1;
    }
    assert!(matches!(init4.finish(&bad_hid), Err(WireError::SomaticHeaderInvalid(_))));

    // 2) XxPqCohortInvite encrypted_composite_sig tamper & wrong resp_sig_vk MITM rejection
    let mut gate_xx = SomaticGate::new(suite, resp_ek.clone(), resp_dk.clone(), Some(resp_sk), now).unwrap();
    let init_xx = InitiatorHandshake::start(
        suite,
        HandshakeMode::XxPqCohortInvite,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &resp_ek,
        Some(resp_vk),
        now,
    )
    .unwrap();
    gate_xx.ingest_datagram(ip1, &init_xx.build_chunk0_packet(), now).unwrap();
    gate_xx.ingest_datagram(ip1, &init_xx.subsequent_chunks()[0], now).unwrap();
    let mut bad_enc_sig = match gate_xx.ingest_datagram(ip1, &init_xx.subsequent_chunks()[1], now).unwrap() {
        GateIngestOutcome::Completed { flight, .. } => *flight,
        _ => panic!("expected Completed"),
    };
    if let mycelium_wire::ResponderFlight::XxPqCohortInvite {
        encrypted_composite_sig,
        ..
    } = &mut bad_enc_sig
    {
        encrypted_composite_sig[5] ^= 0x80;
    }
    assert!(matches!(init_xx.finish(&bad_enc_sig), Err(WireError::AeadAuthFailed)));

    // Wrong resp_sig_vk on initiator must fail with HetLociAuthFailed
    let init_wrong_vk = InitiatorHandshake::start(
        suite,
        HandshakeMode::XxPqCohortInvite,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &resp_ek,
        Some(wrong_vk),
        now + 1,
    )
    .unwrap();
    gate_xx.ingest_datagram(ip1, &init_wrong_vk.build_chunk0_packet(), now + 1).unwrap();
    gate_xx.ingest_datagram(ip1, &init_wrong_vk.subsequent_chunks()[0], now + 1).unwrap();
    let flight_xx2 = match gate_xx.ingest_datagram(ip1, &init_wrong_vk.subsequent_chunks()[1], now + 1).unwrap() {
        GateIngestOutcome::Completed { flight, .. } => *flight,
        _ => panic!("expected Completed"),
    };
    assert!(matches!(init_wrong_vk.finish(&flight_xx2), Err(WireError::HetLociAuthFailed)));

    // 3) Wrong static KEM pin MITM rejection (Chunk 0 AEAD fails at Pre-Gate!)
    let init_mitm = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &mitm_ek,
        None,
        now + 2,
    )
    .unwrap();
    assert!(matches!(
        gate.ingest_datagram(ip1, &init_mitm.build_chunk0_packet(), now + 2),
        Err(WireError::AeadAuthFailed)
    ));

    // 4) Stale reassembly slot expiration after REASSEMBLY_TTL_SECS (5s)
    let init_ttl = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &resp_ek,
        None,
        now + 3,
    )
    .unwrap();
    gate.ingest_datagram(ip1, &init_ttl.build_chunk0_packet(), now + 3).unwrap();
    assert_eq!(gate.active_reassembly_slots(), 1);
    assert!(matches!(
        gate.ingest_datagram(ip1, &init_ttl.subsequent_chunks()[0], now + 3 + REASSEMBLY_TTL_SECS),
        Err(WireError::UnknownHandshakeId)
    ));
    assert_eq!(gate.active_reassembly_slots(), 0);

    // 5) Unregistered peer triggers HetLociAuthFailed and quarantines /24 prefix for 1800s
    let ip_bad = IpPrefix::representative_v4(198, 51, 100, 99);
    let unknown = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        [0xEEu8; 32],
        init_ek,
        init_dk,
        &resp_ek,
        None,
        now + 10,
    )
    .unwrap();
    gate.ingest_datagram(ip_bad, &unknown.build_chunk0_packet(), now + 10).unwrap();
    gate.ingest_datagram(ip_bad, &unknown.subsequent_chunks()[0], now + 10).unwrap();
    assert!(matches!(
        gate.ingest_datagram(ip_bad, &unknown.subsequent_chunks()[1], now + 10),
        Err(WireError::HetLociAuthFailed)
    ));
    assert!(gate.is_quarantined(IpPrefix::representative_v4(198, 51, 100, 200), now + 10 + QUARANTINE_TTL_SECS - 1));
    assert!(matches!(
        gate.ingest_datagram(IpPrefix::representative_v4(198, 51, 100, 200), &unknown.build_chunk0_packet(), now + 100),
        Err(WireError::PrefixQuarantined)
    ));
    assert!(!gate.is_quarantined(IpPrefix::representative_v4(198, 51, 100, 200), now + 10 + QUARANTINE_TTL_SECS));

    // Malformed SomaticChunk0Header / SomaticSubsequentHeader boundaries
    assert!(SomaticChunk0Header::parse(&[0u8; SOMATIC_CHUNK0_HEADER_LEN - 1]).is_err());
    assert!(SomaticSubsequentHeader::parse(&[0u8; SOMATIC_SUBSEQUENT_HEADER_LEN - 1]).is_err());
}

#[test]
fn stealth_envelope_all_frame_types_header_protection_and_tamper_isolation() {
    let k_body = [0x33u8; 32];
    let k_hp = derive_hp_key(b"responder-static-ek-bytes");
    let session_id = 0x0102_0304_0506_0708u64;
    let creds = EihCredentials { i_psk_sub: &[0x77u8; 32], u_psk: b"mycelium-upsk" };

    let all_frames = [
        FrameType::HandshakeInitChunk,
        FrameType::HandshakeRespChunk,
        FrameType::InnerIpv6Packet,
        FrameType::PathProbe,
        FrameType::RekeyChunk,
        FrameType::PeerDerpCell,
        FrameType::SyncArqControl,
        FrameType::AppSyncChunk,
    ];

    let mut rx_win_no_eih = ReplayWindow65536::new();
    let mut rx_win_eih = ReplayWindow65536::new();

    for (idx, frame_type) in all_frames.into_iter().enumerate() {
        let ctr = (idx as u64) + 1;
        let payload = format!("frame-{idx}-payload");

        let pkt_no_eih = encode_stealth_envelope(
            &k_body,
            &k_hp,
            session_id,
            ctr,
            frame_type,
            payload.as_bytes(),
            16,
            None,
        )
        .unwrap();
        let dec = decode_stealth_envelope(&k_body, &k_hp, session_id, None, &mut rx_win_no_eih, &pkt_no_eih)
            .unwrap();
        assert_eq!(dec.frame_type, frame_type);
        assert_eq!(dec.pkt_counter, ctr);
        assert_eq!(dec.session_id, session_id);
        assert_eq!(dec.pad_len, 16);
        assert_eq!(dec.inner_payload, payload.as_bytes());

        let pkt_eih = encode_stealth_envelope(
            &k_body,
            &k_hp,
            session_id,
            ctr,
            frame_type,
            payload.as_bytes(),
            24,
            Some(creds),
        )
        .unwrap();
        let (nonce, tag) = extract_eih_tag(&pkt_eih).unwrap();
        assert!(verify_eih_tag(creds.i_psk_sub, creds.u_psk, &nonce, &tag));
        let dec_eih =
            decode_stealth_envelope(&k_body, &k_hp, session_id, Some(creds), &mut rx_win_eih, &pkt_eih)
                .unwrap();
        assert_eq!(dec_eih.frame_type, frame_type);
        assert_eq!(dec_eih.inner_payload, payload.as_bytes());
    }

    // Inner IPv6 MTU clamping check (1280 B fits inside 1372 B outer payload)
    let mtu_pkt = encode_stealth_envelope(
        &k_body,
        &k_hp,
        session_id,
        99,
        FrameType::InnerIpv6Packet,
        &[0x60u8; INNER_IPV6_MTU],
        255,
        Some(creds),
    )
    .unwrap();
    assert_eq!(mtu_pkt.len(), MAX_OUTER_UDP_PAYLOAD);

    // Tampering any byte of nonce, protected header, EIH tag, ciphertext, or tag fails closed
    // AND must leave ReplayWindow65536 completely unmutated!
    let target = encode_stealth_envelope(
        &k_body,
        &k_hp,
        session_id,
        500,
        FrameType::PathProbe,
        b"probe-data",
        8,
        Some(creds),
    )
    .unwrap();
    let win_before = rx_win_eih.clone();
    for offset in [0usize, 11, 23, 24, 31, 32, 39, 40, 55, 56, target.len() - 16, target.len() - 1] {
        let mut bad = target.clone();
        bad[offset] ^= 0x01;
        let res = decode_stealth_envelope(&k_body, &k_hp, session_id, Some(creds), &mut rx_win_eih, &bad);
        assert!(res.is_err(), "tamper at offset {offset} must fail");
        assert_eq!(rx_win_eih, win_before, "replay window must not mutate on failed decode");
    }

    // Truncated and oversized envelopes fail closed
    assert!(matches!(
        decode_stealth_envelope(&k_body, &k_hp, session_id, None, &mut rx_win_no_eih, &[0u8; STEALTH_ENVELOPE_OVERHEAD_NO_EIH - 1]),
        Err(WireError::EnvelopeTooShort { .. })
    ));
    assert!(matches!(
        decode_stealth_envelope(&k_body, &k_hp, session_id, Some(creds), &mut rx_win_eih, &[0u8; STEALTH_ENVELOPE_OVERHEAD_WITH_EIH - 1]),
        Err(WireError::EnvelopeTooShort { .. })
    ));
    assert!(matches!(
        decode_stealth_envelope(&k_body, &k_hp, session_id, None, &mut rx_win_no_eih, &[0u8; MAX_OUTER_UDP_PAYLOAD + 1]),
        Err(WireError::FrameTooLarge { .. })
    ));
    assert!(matches!(FrameType::try_from(0x00), Err(WireError::InvalidFrameType(0x00))));
    assert!(matches!(FrameType::try_from(0x09), Err(WireError::InvalidFrameType(0x09))));
    assert_eq!(FrameType::try_from(0x07).unwrap(), FrameType::SyncArqControl);
    assert_eq!(FrameType::try_from(0x08).unwrap(), FrameType::AppSyncChunk);
    assert_eq!(quantum_align_pad_len(129, 128), 127);
    assert_eq!(quantum_align_pad_len(128, 128), 0);
}

#[test]
fn sip022_psk_udp_aead_and_amnezia_wire_framing_roundtrip() {
    let psk = [0xA1u8; 32];
    let now = 1_750_000_000u64;
    let payload = vec![0x5Au8; 300];
    let sealed = seal_sip022_psk_datagram(&psk, now, 64, &payload).unwrap();
    assert!(sealed.len() >= SIP022_PSK_UDP_MIN_OVERHEAD + payload.len());
    assert!(sealed.len() <= MAX_OUTER_UDP_PAYLOAD);
    let (ts, opened) = open_sip022_psk_datagram(&psk, now + 5, 30, &sealed).unwrap();
    assert_eq!(ts, now);
    assert_eq!(opened, payload);
    assert!(matches!(
        open_sip022_psk_datagram(&psk, now + 31, 30, &sealed),
        Err(WireError::ClockSkewOutOfRange)
    ));
    assert!(matches!(
        open_sip022_psk_datagram(&[0xB2u8; 32], now, 30, &sealed),
        Err(WireError::AeadAuthFailed)
    ));
    let mut bad_udp = sealed.clone();
    bad_udp[30] ^= 0x01;
    assert!(matches!(
        open_sip022_psk_datagram(&psk, now, 30, &bad_udp),
        Err(WireError::AeadAuthFailed)
    ));
    let max_inner = MAX_OUTER_UDP_PAYLOAD - SIP022_PSK_UDP_MIN_OVERHEAD;
    let edge = seal_sip022_psk_datagram(&psk, now, 255, &vec![0x11u8; max_inner]).unwrap();
    assert_eq!(edge.len(), MAX_OUTER_UDP_PAYLOAD);
    assert!(matches!(
        seal_sip022_psk_datagram(&psk, now, 0, &vec![0x11u8; max_inner + 1]),
        Err(WireError::FrameTooLarge { .. })
    ));

    // AmneziaWG pre-session framing (multi-chunk XOF > 64 B + empty + max budget)
    for (tag, len) in [(0x01u8, 0usize), (0x07u8, 128usize), (0x0Fu8, MAX_OUTER_UDP_PAYLOAD - AMNEZIA_WIRE_MIN_OVERHEAD)] {
        let data: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
        let frame = seal_amnezia_wire_frame(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, tag, AMNEZIA_MAX_JUNK_PREFIX, &data).unwrap();
        assert!(frame.len() <= MAX_OUTER_UDP_PAYLOAD);
        assert_eq!(peek_amnezia_wire_tag(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, &frame), Some(tag));
        let (out_tag, out_data) = open_amnezia_wire_frame(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, &frame).unwrap();
        assert_eq!(out_tag, tag);
        assert_eq!(out_data, data);
    }
    assert!(peek_amnezia_wire_tag(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, &[0u8; 8]).is_none());
    assert!(matches!(
        seal_amnezia_wire_frame(&DEFAULT_AMNEZIA_OPEN_MESH_KEY, 0x02, 15, &vec![0u8; MAX_OUTER_UDP_PAYLOAD - AMNEZIA_WIRE_MIN_OVERHEAD + 1]),
        Err(WireError::FrameTooLarge { .. })
    ));
}

#[test]
fn replay_window_65536_word_boundaries_sliding_edges_and_huge_jumps() {
    let mut win = ReplayWindow65536::new();
    assert!(!win.is_initialized());
    assert!(win.check_before_aead(0));
    assert!(win.commit_after_aead(0));
    assert!(win.is_initialized());
    assert!(!win.check_before_aead(0));
    assert!(!win.commit_after_aead(0));

    // Advance highest_seen to 65_535; sequence 0 is still within 65_536-packet window?
    // Wait: we already committed 0, so let's test fresh window with 1..=65_535 vs 65_536.
    let mut w_edge = ReplayWindow65536::new();
    assert!(w_edge.commit_after_aead(65_535));
    assert!(w_edge.check_before_aead(0));
    assert!(w_edge.commit_after_aead(0));
    assert!(!w_edge.check_before_aead(0));

    // Advancing to 65_536 evicts 0 (diff == 65_536 == REPLAY_WINDOW_BITS) while 1 remains in window.
    assert!(w_edge.commit_after_aead(65_536));
    assert!(!w_edge.check_before_aead(0));
    assert!(!w_edge.commit_after_aead(0));
    assert!(w_edge.check_before_aead(1));
    assert!(w_edge.commit_after_aead(1));
    assert!(!w_edge.check_before_aead(1));

    // Word boundary duplicate rejection across 0, 63, 64, 65, 127, 128, 4095, 4096, 65535
    let mut w_words = ReplayWindow65536::new();
    let boundaries = [0u64, 63, 64, 65, 127, 128, 4_095, 4_096, 65_535];
    assert!(w_words.commit_after_aead(65_535));
    for &seq in &boundaries {
        if seq == 65_535 {
            assert!(!w_words.check_before_aead(seq));
            continue;
        }
        assert!(w_words.check_before_aead(seq), "boundary {seq} should be fresh");
        assert!(w_words.commit_after_aead(seq));
        assert!(!w_words.check_before_aead(seq), "boundary {seq} duplicate must be rejected");
        assert!(!w_words.commit_after_aead(seq));
    }

    // Huge forward jump wipes entire old window and rejects all stale packets.
    let jump1 = 200_000u64;
    assert!(w_words.commit_after_aead(jump1));
    assert_eq!(w_words.highest_seen(), jump1);
    for stale in [0u64, 65_535, jump1 - REPLAY_WINDOW_BITS] {
        assert!(!w_words.check_before_aead(stale));
        assert!(!w_words.commit_after_aead(stale));
    }
    assert!(w_words.check_before_aead(jump1 - REPLAY_WINDOW_BITS + 1));

    let near_max = u64::MAX - 8;
    assert!(w_words.commit_after_aead(near_max));
    assert!(!w_words.check_before_aead(jump1));

    // End-to-end envelope replay rejection
    let k_body = [0x12u8; 32];
    let k_hp = [0x34u8; 32];
    let mut e2e_win = ReplayWindow65536::new();
    let env = encode_stealth_envelope(&k_body, &k_hp, 7, 42, FrameType::InnerIpv6Packet, b"hi", 0, None).unwrap();
    assert!(decode_stealth_envelope(&k_body, &k_hp, 7, None, &mut e2e_win, &env).is_ok());
    assert!(matches!(
        decode_stealth_envelope(&k_body, &k_hp, 7, None, &mut e2e_win, &env),
        Err(WireError::ReplayDetected(42))
    ));
}

#[test]
fn quic_mimic_rfc9001_v1_v2_framing_and_tamper_truncation_rejection() {
    let cover_psk = [0x6Au8; 32];
    let epoch_win = 1_750_000_000u64 / 60;
    let sni = "media.cdn-edge.invalid";

    // Target size bounds
    assert!(matches!(
        synthesize_quic_initial(QuicMimicVersion::V1, sni, &cover_psk, epoch_win, QUIC_INITIAL_MIN_BYTES - 1),
        Err(WireError::InvalidTargetSize { .. })
    ));
    assert!(matches!(
        synthesize_quic_initial(QuicMimicVersion::V1, sni, &cover_psk, epoch_win, QUIC_INITIAL_MAX_BYTES + 1),
        Err(WireError::InvalidTargetSize { .. })
    ));

    for (ver, size) in [(QuicMimicVersion::V1, QUIC_INITIAL_MIN_BYTES), (QuicMimicVersion::V2, QUIC_INITIAL_MAX_BYTES)] {
        let pkt = synthesize_quic_initial(ver, sni, &cover_psk, epoch_win, size).unwrap();
        assert_eq!(pkt.len(), size);
        let parsed = inspect_quic_initial_dpi(&pkt).unwrap();
        assert_eq!(parsed.version, ver);
        assert_eq!(parsed.sni_hostname, sni);
        assert_eq!(parsed.alpn_protocols, vec!["h3".to_string()]);
        assert!(recognize_mycelium_quic_initial(&pkt, &cover_psk, epoch_win).unwrap());
        assert!(!recognize_mycelium_quic_initial(&pkt, &cover_psk, epoch_win + 1).unwrap());
        assert!(!recognize_mycelium_quic_initial(&pkt, &[0xFFu8; 32], epoch_win).unwrap());

        let _ = derive_client_initial_keys(ver, &parsed.dcid).unwrap();

        // Tamper payload / GCM tag / header -> must fail decryption or header validation
        let mut bad_tag = pkt.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert!(matches!(inspect_quic_initial_dpi(&bad_tag), Err(WireError::QuicDecryptFailed)));

        let mut bad_ver = pkt.clone();
        bad_ver[1] ^= 0xFF;
        assert!(matches!(inspect_quic_initial_dpi(&bad_ver), Err(WireError::NotQuicInitial)));

        let mut bad_long = pkt.clone();
        bad_long[0] &= 0x3F; // clear long header bit
        assert!(matches!(inspect_quic_initial_dpi(&bad_long), Err(WireError::NotQuicInitial)));

        // Truncated QUIC packets fail closed
        assert!(matches!(inspect_quic_initial_dpi(&pkt[..39]), Err(WireError::EnvelopeTooShort { .. })));
        assert!(matches!(inspect_quic_initial_dpi(&pkt[..80]), Err(WireError::InvalidQuicHeader(_))));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_tcp_tls13_carrier_and_sip022_tamper_truncation_fail_closed() {
    let shadow_psk = [0x4Cu8; 32];
    let sip_psk = [0x9Du8; 32];
    let now = 1_750_000_000u64;

    // Shadow-TLS v3 Handshake carrier checks
    let ch = ShadowTlsHandshakeCarrier::build_client_hello_record("static.example.org", &shadow_psk).unwrap();
    assert_eq!(ch[0], TLS_CONTENT_HANDSHAKE);
    assert_eq!(
        ShadowTlsHandshakeCarrier::verify_client_hello_record(&ch, &shadow_psk).unwrap(),
        "static.example.org"
    );
    assert!(matches!(
        ShadowTlsHandshakeCarrier::verify_client_hello_record(&ch, &[0x00u8; 32]),
        Err(WireError::ShadowTlsRecordInvalid(_))
    ));
    let mut bad_ch = ch.clone();
    bad_ch[45] ^= 0x01; // flip ClientHello random -> MAC mismatch
    assert!(matches!(
        ShadowTlsHandshakeCarrier::verify_client_hello_record(&bad_ch, &shadow_psk),
        Err(WireError::ShadowTlsRecordInvalid(_))
    ));
    assert!(matches!(
        ShadowTlsHandshakeCarrier::verify_client_hello_record(&ch[..20], &shadow_psk),
        Err(WireError::ShadowTlsRecordInvalid(_))
    ));

    // TLS 1.3 ApplicationData record wrapper ceiling
    let max_rec = wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &[0xABu8; TLS_MAX_RECORD_PAYLOAD]).unwrap();
    assert_eq!(max_rec.len(), 5 + TLS_MAX_RECORD_PAYLOAD);
    assert!(matches!(
        wrap_tls_record(TLS_CONTENT_APPLICATION_DATA, &[0xABu8; TLS_MAX_RECORD_PAYLOAD + 1]),
        Err(WireError::FrameTooLarge { .. })
    ));

    // Full SIP022 initial flight + counter-owned data records roundtrip over duplex
    let (mut cli, srv) = tokio::io::duplex(8_192);
    let mut cli_sip_w =
        write_sip022_initial_flight_writer(&mut cli, &sip_psk, SIP022_HEADER_TYPE_CLIENT, now, b"init", 64)
            .await
            .unwrap();
    let (mut srv_r, mut srv_w) = tokio::io::split(srv);
    let peer_hdr = read_sip022_peer_header_or_drain(&mut srv_r, &mut srv_w, &sip_psk, SIP022_HEADER_TYPE_CLIENT, now)
        .await
        .unwrap();
    let subkey = peer_hdr.session_subkey;
    let (mut srv_sip_r, init_payload) = peer_hdr.into_read_half();
    assert_eq!(init_payload, b"init");

    // Chunk counter < 2 rejected at Sip022WriteHalf / Sip022ReadHalf construction boundary
    assert!(matches!(
        Sip022WriteHalf::with_starting_counter(subkey, 1),
        Err(WireError::InvalidKeyMaterial(_))
    ));
    assert!(matches!(
        Sip022ReadHalf::with_starting_counter(subkey, 1),
        Err(WireError::InvalidKeyMaterial(_))
    ));

    cli_sip_w.write_record(&mut cli, b"msg-2").await.unwrap();
    assert_eq!(srv_sip_r.read_record(&mut srv_r).await.unwrap(), b"msg-2");

    // Out-of-sync chunk counter / wrong record type rejected
    cli_sip_w.write_record(&mut cli, b"msg-3").await.unwrap();
    let mut desynced_r = Sip022ReadHalf::with_starting_counter(subkey, 4).unwrap();
    assert!(matches!(
        desynced_r.read_record(&mut srv_r).await,
        Err(WireError::Sip022AuthFailed)
    ));

    // Wrong header_type (server instead of client) triggers silent drain + Sip022AuthFailed
    let (bad_cli, bad_srv) = tokio::io::duplex(4_096);
    let (mut bc_r, mut bc_w) = tokio::io::split(bad_cli);
    let (mut bs_r, mut bs_w) = tokio::io::split(bad_srv);
    let t = tokio::spawn(async move {
        write_sip022_initial_flight(&mut bc_w, &sip_psk, SIP022_HEADER_TYPE_SERVER, now, b"x", 32)
            .await
            .unwrap();
        bc_w.shutdown().await.unwrap();
        let mut resp = Vec::new();
        bc_r.read_to_end(&mut resp).await.unwrap();
        assert!(resp.is_empty());
    });
    assert!(matches!(
        read_sip022_peer_header_or_drain(&mut bs_r, &mut bs_w, &sip_psk, SIP022_HEADER_TYPE_CLIENT, now).await,
        Err(WireError::Sip022AuthFailed)
    ));
    t.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_tcp_decoy_drain_bounds_infinite_and_stalled_streams() {
    struct InfiniteGarbageReader {
        total_emitted: usize,
    }

    impl tokio::io::AsyncRead for InfiniteGarbageReader {
        fn poll_read(
            mut self: core::pin::Pin<&mut Self>,
            _cx: &mut core::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            let n = buf.remaining();
            buf.put_slice(&vec![0xEEu8; n]);
            self.total_emitted = self.total_emitted.saturating_add(n);
            core::task::Poll::Ready(Ok(()))
        }
    }

    struct OneChunkThenStallReader {
        sent_initial: bool,
    }

    impl tokio::io::AsyncRead for OneChunkThenStallReader {
        fn poll_read(
            mut self: core::pin::Pin<&mut Self>,
            _cx: &mut core::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<std::io::Result<()>> {
            if !self.sent_initial {
                self.sent_initial = true;
                buf.put_slice(b"GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n");
                core::task::Poll::Ready(Ok(()))
            } else {
                core::task::Poll::Pending
            }
        }
    }

    let sip_psk = [0x9Du8; 32];
    let now = 1_750_000_000u64;

    // 1. Infinite stream must hit MAX_SIP022_DECOY_DRAIN_BYTES promptly without hanging.
    let mut flood_reader = InfiniteGarbageReader { total_emitted: 0 };
    let mut sink_writer = tokio::io::sink();
    let flood_res = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        read_sip022_peer_header_or_drain(
            &mut flood_reader,
            &mut sink_writer,
            &sip_psk,
            SIP022_HEADER_TYPE_CLIENT,
            now,
        ),
    )
    .await
    .expect("infinite flood stream must terminate at MAX_SIP022_DECOY_DRAIN_BYTES");
    assert!(matches!(flood_res, Err(WireError::Sip022AuthFailed)));
    // Initial read consumes up to 4,096 B, followed by strictly bounded 16,384 B decoy drain.
    assert_eq!(flood_reader.total_emitted, 4_096 + MAX_SIP022_DECOY_DRAIN_BYTES);

    // 2. Stalled stream (invalid probe followed by no EOF) must terminate at SIP022_DECOY_DRAIN_TIMEOUT_MS.
    let mut stalled_reader = OneChunkThenStallReader { sent_initial: false };
    let (mut client_half, mut server_write_half) = tokio::io::duplex(64);
    let started = tokio::time::Instant::now();
    let stall_res = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_sip022_peer_header_or_drain(
            &mut stalled_reader,
            &mut server_write_half,
            &sip_psk,
            SIP022_HEADER_TYPE_CLIENT,
            now,
        ),
    )
    .await
    .expect("stalled probe stream must terminate on decoy drain timeout");
    assert!(matches!(stall_res, Err(WireError::Sip022AuthFailed)));
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(SIP022_DECOY_DRAIN_TIMEOUT_MS - 250),
        "expected decoy drain to honor SIP022_DECOY_DRAIN_TIMEOUT_MS"
    );
    let mut oracle = Vec::new();
    client_half.read_to_end(&mut oracle).await.unwrap();
    assert!(oracle.is_empty(), "server must SHUT_WR with zero oracle bytes");
}

#[test]
fn quantum_padded_len_and_stealth_demux_rid_invariants() {
    use mycelium_wire::{compute_wire_quantum_padded_len, derive_stealth_demux_rid};

    assert_eq!(compute_wire_quantum_padded_len(0, 128, 1_314), 0);
    assert_eq!(compute_wire_quantum_padded_len(1, 128, 1_314), 128);
    assert_eq!(compute_wire_quantum_padded_len(128, 128, 1_314), 128);
    assert_eq!(compute_wire_quantum_padded_len(129, 128, 1_314), 256);
    assert_eq!(compute_wire_quantum_padded_len(1_300, 128, 1_314), 1_314);
    assert_eq!(compute_wire_quantum_padded_len(1_314, 128, 1_314), 1_314);
    assert_eq!(compute_wire_quantum_padded_len(77, 1, 1_314), 77);
    assert_eq!(compute_wire_quantum_padded_len(77, 0, 1_314), 77);

    let k_body = [0x44u8; 32];
    let k_hp = [0x55u8; 32];
    let pkt1 = encode_stealth_envelope(&k_body, &k_hp, 7, 101, FrameType::PathProbe, b"ping", 16, None).unwrap();
    let pkt2 = encode_stealth_envelope(&k_body, &k_hp, 7, 101, FrameType::PathProbe, b"ping", 16, None).unwrap();
    let expected_rid = derive_stealth_demux_rid(&k_hp, 101);
    assert_eq!(&pkt1[..8], &expected_rid);
    assert_eq!(&pkt2[..8], &expected_rid);
    assert_ne!(&pkt1[8..24], &pkt2[8..24]);
    assert_ne!(derive_stealth_demux_rid(&k_hp, 101), derive_stealth_demux_rid(&k_hp, 102));

    let mut win = ReplayWindow65536::new();
    assert!(!win.is_initialized());
    assert_eq!(win.highest_seen(), 0);
    let dec = decode_stealth_envelope(&k_body, &k_hp, 7, None, &mut win, &pkt1).unwrap();
    assert!(win.is_initialized());
    assert_eq!(dec.pkt_counter, 101);
    assert_eq!(dec.inner_payload, b"ping");
}

#[test]
fn quic_1rtt_outcome_distinguishes_short_raw_and_auth_failed_and_cookie_epoch_jump_drops_stale_prev() {
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87, SuiteId};
    use mycelium_wire::{
        COOKIE_ROTATION_SECS, QuicUnwrapOutcome, ResponderFlight, StaticFramePool,
        unwrap_quic_1rtt_outcome, wrap_quic_1rtt_short_header,
    };
    use std::sync::Arc;

    // 1) QuicUnwrapOutcome tri-state discrimination (SM-36)
    let psk = [0x91u8; 32];
    let inner = [0xA5u8; 32];
    let wrapped = wrap_quic_1rtt_short_header(&psk, &inner).expect("wrap >= 16 B inner");
    assert_eq!(
        unwrap_quic_1rtt_outcome(&psk, &wrapped),
        QuicUnwrapOutcome::QuicShort(inner.to_vec())
    );
    let raw_non_quic = [0x80u8; 40]; // long header bit set -> not 0b01xx_xxxx
    assert_eq!(
        unwrap_quic_1rtt_outcome(&psk, &raw_non_quic),
        QuicUnwrapOutcome::RawPassthrough(&raw_non_quic)
    );
    let mut tampered = wrapped.clone();
    tampered[11] ^= 0x01;
    assert_eq!(
        unwrap_quic_1rtt_outcome(&psk, &tampered),
        QuicUnwrapOutcome::AuthFailed
    );

    // 2) ResponderFlight::from_wire_parts rejects contradictory cross-mode payloads
    assert!(
        ResponderFlight::from_wire_parts(
            1,
            SuiteId::MlKem1024MlDsa87,
            HandshakeMode::NoiseIkPq,
            vec![1, 2],
            Some(vec![3]),
            Some(vec![4]),
            [0u8; 32],
        )
        .is_err()
    );

    // 3) SomaticGate epoch jump >= +2 MUST NOT retain multi-hour-stale k_rot_current in k_rot_prev (SM-36)
    let suite = SuiteId::MlKem1024MlDsa87;
    let sub = Suite03MlKem1024MlDsa87;
    let (resp_ek, resp_dk) = sub.kem_keygen(&[0x31u8; 64]).unwrap();
    let (init_ek, init_dk) = sub.kem_keygen(&[0x32u8; 64]).unwrap();
    let init_pid = [0x7Au8; 32];
    let t0 = 1_760_000_000u64 - (1_760_000_000u64 % COOKIE_ROTATION_SECS);
    let ip = IpPrefix::representative_v4(198, 51, 100, 7);

    let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, t0).unwrap();
    gate.set_force_cookie_under_load(true);
    gate.register_known_peer(init_pid, init_ek.clone());

    let mut init_stale = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek.clone(),
        init_dk.clone(),
        &resp_ek,
        None,
        t0,
    )
    .unwrap();
    let challenge_t0 = match gate
        .ingest_chunk0(ip, &init_stale.build_chunk0_packet(), t0)
        .unwrap()
    {
        GateIngestOutcome::CookieChallenge(c) => c,
        other => panic!("expected CookieChallenge at t0, got {other:?}"),
    };
    let retried_from_t0 = init_stale.retry_chunk0_with_challenge(&challenge_t0);

    // Jump +2 cookie epochs: cookie minted at t0 MUST be rejected (re-challenged), not accepted via k_rot_prev!
    let t_plus_2 = t0 + 2 * COOKIE_ROTATION_SECS + 5;
    assert!(matches!(
        gate.ingest_chunk0(ip, &retried_from_t0, t_plus_2).unwrap(),
        GateIngestOutcome::CookieChallenge(_)
    ));

    // Jump +1 cookie epoch: cookie minted at t_plus_2 MUST still be accepted during the 1-epoch grace window!
    let mut init_grace = InitiatorHandshake::start(
        suite,
        HandshakeMode::NoiseIkPq,
        init_pid,
        init_ek,
        init_dk,
        &resp_ek,
        None,
        t_plus_2,
    )
    .unwrap();
    let challenge_p2 = match gate
        .ingest_chunk0(ip, &init_grace.build_chunk0_packet(), t_plus_2)
        .unwrap()
    {
        GateIngestOutcome::CookieChallenge(c) => c,
        other => panic!("expected CookieChallenge at t_plus_2, got {other:?}"),
    };
    let retried_p2 = init_grace.retry_chunk0_with_challenge(&challenge_p2);
    let t_plus_3 = t0 + 3 * COOKIE_ROTATION_SECS + 1;
    assert!(matches!(
        gate.ingest_chunk0(ip, &retried_p2, t_plus_3).unwrap(),
        GateIngestOutcome::AwaitingMoreChunks { .. }
    ));

    // 4) StaticFramePool zero-leak under multi-threaded acquire/drop contention (SM-36)
    let pool = Arc::new(StaticFramePool::new(8));
    std::thread::scope(|s| {
        for _ in 0..8 {
            let p = Arc::clone(&pool);
            s.spawn(move || {
                for _ in 0..500 {
                    if let Some(mut f) = p.try_acquire() {
                        f.write_from_slice(b"frame").unwrap();
                    }
                }
            });
        }
    });
    assert_eq!(pool.available(), 8);
    assert_eq!(pool.in_use(), 0);
}
