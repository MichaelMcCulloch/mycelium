// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 1 (`mycelium-wire`): Polymorphic Censor-Resistant Wire Transport,

pub mod ble_framing;
pub mod envelope;
pub mod error;
pub mod quic_mimic;
pub mod shadow_tcp;
pub mod slab_channel;
pub mod somatic_gate;
pub mod verified_wire;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use ble_framing::{
    BLE_FRAGMENT_HEADER_BYTES, BLE_GATT_WIRE_HEADER_BYTES, BLE_MAX_CHUNK_BYTES,
    BLE_MIN_CHUNK_BYTES, BLE_REASSEMBLY_TTL_MS, BleDatagramReassembler, DEFAULT_BLE_CHUNK_BYTES,
    L2CAP_LENGTH_PREFIX_BYTES, L2capLengthPrefixedFramer, MAX_BLE_DATAGRAM_BYTES,
    MAX_BLE_FRAGMENTS, MAX_BLE_GATT_PAYLOAD_CHUNK_BYTES, MAX_BLE_REASSEMBLY_ENTRIES,
    MAX_BLE_REASSEMBLY_TOTAL_BYTES, MAX_L2CAP_FRAME_LEN, fragment_ble_datagram,
    fragment_ble_gatt_datagram,
};

pub use envelope::{
    AMNEZIA_MAX_JUNK_PREFIX, AMNEZIA_WIRE_MIN_OVERHEAD, AMNEZIA_WIRE_SALT_BYTES,
    DEFAULT_AMNEZIA_OPEN_MESH_KEY, DecodedStealthEnvelope, EihCredentials, FrameType,
    HANDSHAKE_REPLAY_RETENTION_SECS, HANDSHAKE_SKEW_SECS, HANDSHAKE_SKEW_WITH_COOKIE_SECS,
    HandshakeReplayTracker, INNER_IPV6_MTU, KEEPALIVE_INTERVAL_MAX_SECS,
    KEEPALIVE_INTERVAL_MIN_SECS, MAX_HANDSHAKE_CHUNK_BYTES, MAX_OUTER_UDP_PAYLOAD,
    OUTER_IPV6_FRAME_CEILING, REKEY_INTERVAL_MAX_SECS, REKEY_INTERVAL_MIN_SECS, REPLAY_WINDOW_BITS,
    ReplayWindow65536, SESSION_EXPIRY_SECS, SIP022_PSK_UDP_MIN_OVERHEAD,
    STEALTH_ENVELOPE_OVERHEAD_NO_EIH, STEALTH_ENVELOPE_OVERHEAD_WITH_EIH, SessionLifecycleTimers,
    compute_eih_tag, compute_wire_quantum_padded_len, decode_stealth_envelope, derive_hp_key,
    derive_stealth_demux_rid, encode_stealth_envelope, encode_stealth_envelope_with_rng,
    extract_eih_tag, max_clamped_pad_len, open_amnezia_wire_frame, open_sip022_psk_datagram,
    peek_amnezia_wire_tag, quantum_align_pad_len, seal_amnezia_wire_frame,
    seal_sip022_psk_datagram, verify_eih_tag,
};
pub use error::WireError;
pub use quic_mimic::{
    CpsJunkTrain, ParsedQuicClientHello, QUIC_1RTT_SHORT_HDR_LEN, QUIC_INITIAL_MAX_BYTES,
    QUIC_INITIAL_MIN_BYTES, QUIC_V1_INITIAL_SALT, QUIC_V2_INITIAL_SALT, QUIC_VERSION_1,
    QUIC_VERSION_2, QuicInitialKeys, QuicMimicVersion, QuicUnwrapOutcome,
    compute_cover_random_token, derive_client_initial_keys, inspect_quic_initial_dpi,
    recognize_mycelium_quic_initial, synthesize_cps_junk_train, synthesize_cps_junk_train_with_rng,
    synthesize_quic_initial, synthesize_quic_initial_with_rng, tls13_hkdf_expand_label,
    unwrap_quic_1rtt_outcome, wrap_quic_1rtt_short_header,
};
pub use shadow_tcp::{
    SIP022_HEADER_TYPE_CLIENT, SIP022_HEADER_TYPE_SERVER, SIP022_MAX_PADDING,
    SIP022_MAX_TIMESTAMP_SKEW_SECS, SIP022_MIN_PADDING, ShadowTlsHandshakeCarrier,
    Sip022PeerHeader, Sip022ReadHalf, Sip022Session, Sip022WriteHalf,
    TLS_CONTENT_APPLICATION_DATA, TLS_CONTENT_CCS, TLS_CONTENT_HANDSHAKE, TLS_MAX_RECORD_PAYLOAD,
    TLS_RECORD_VERSION, derive_sip022_session_subkey, read_sip022_peer_header_or_drain,
    wrap_tls_record, write_sip022_initial_flight, write_sip022_initial_flight_writer,
};
pub use slab_channel::{
    BoundedChannelReceiver, BoundedChannelSender, BoundedControlChannel, BoundedDataChannel,
    CONTROL_CHANNEL_CAPACITY, DATA_CHANNEL_CAPACITY, DEFAULT_FRAME_POOL_CAPACITY,
    FRAME_SLAB_BYTES, PooledFrame, StaticFramePool,
};
pub use somatic_gate::{
    COOKIE_CHALLENGE_BYTES, COOKIE_ROTATION_SECS, CookieChallenge64B, GateError,
    GateIngestOutcome, HandshakeMode, InitiatorHandshake, IpPrefix, LOAD_DISENGAGE_PCT,
    LOAD_ENGAGE_PCT, MAX_C_LOAD_DIFFICULTY, MAX_HANDSHAKE_CHUNKS, QUARANTINE_TTL_SECS,
    REASSEMBLY_RING_SLOTS, REASSEMBLY_TTL_SECS, ResponderFlight, SOMATIC_CHUNK0_HEADER_LEN,
    SOMATIC_MAX_SLICE_BYTES, SOMATIC_SUBSEQUENT_HEADER_LEN, SomaticChunk0Header, SomaticGate,
    SomaticSubsequentHeader, TransportSessionKeys, leading_zero_bits, solve_cookie_puzzle,
    verify_cookie_puzzle,
};
pub use verified_wire::{
    ReplayPreCheckWitness, TransportSessionPermit, VerifiedBleFramerSpec,
    VerifiedBleReassemblerMachine, VerifiedL2capFramerMachine, VerifiedReplayWindowMachine,
    VerifiedSip022SessionMachine, VerifiedSomaticGateMachine,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87, SuiteId};
    use std::net::{IpAddr, Ipv4Addr};
    #[kani::proof]
    fn prove_replay_window_no_mutation_on_aead_fail_and_duplicate_reject() {
        let mut win = ReplayWindow65536::new();
        let c1: u64 = kani::any();
        let c2: u64 = kani::any();
        kani::assume(c1 <= u64::MAX - 65_536);
        assert!(win.check_before_aead(c1));
        assert!(win.commit_after_aead(c1));
        assert!(!win.check_before_aead(c1));
        assert!(!win.commit_after_aead(c1));
        if c2 > c1 && c2 - c1 < REPLAY_WINDOW_BITS {
            assert!(win.check_before_aead(c2));
            assert!(win.commit_after_aead(c2));
            assert!(!win.check_before_aead(c1));
            assert!(!win.check_before_aead(c2));
            assert!(!win.commit_after_aead(c2));
        }
        let snapshot = win.clone();
        let k_body: [u8; 32] = kani::any();
        let k_hp: [u8; 32] = kani::any();
        let sid: u64 = kani::any();
        let bad_pkt: [u8; 64] = kani::any();
        let res = decode_stealth_envelope(&k_body, &k_hp, sid, None, &mut win, &bad_pkt);
        if res.is_err() { assert_eq!(win, snapshot); }
    }
    #[kani::proof]
    fn prove_stealth_envelope_padding_clamp_never_exceeds_1372() {
        let payload_len: usize = kani::any();
        let requested_pad: u8 = kani::any();
        let with_eih: bool = kani::any();
        kani::assume(payload_len <= INNER_IPV6_MTU);
        let overhead = if with_eih {
            STEALTH_ENVELOPE_OVERHEAD_WITH_EIH
        } else { STEALTH_ENVELOPE_OVERHEAD_NO_EIH };
        let max_pad = max_clamped_pad_len(payload_len, with_eih).expect("1280 B fits with or without EIH");
        let actual_pad = requested_pad.min(max_pad);
        let outer_len = overhead + usize::from(actual_pad) + payload_len;
        assert!(outer_len <= MAX_OUTER_UDP_PAYLOAD);
        if payload_len == INNER_IPV6_MTU {
            if with_eih {
                assert!(actual_pad <= 18);
            } else {
                assert!(actual_pad <= 34);
            }
        }
    }
    #[kani::proof]
    fn prove_arbitrary_ingress_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= FRAME_SLAB_BYTES);
        let mut buf = [0u8; FRAME_SLAB_BYTES];
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b19: u8 = kani::any();
        if len > 0 { buf[0] = b0; }
        if len > 1 { buf[1] = b1; }
        if len > 19 { buf[19] = b19; }
        let slice = &buf[..len];
        let mut win = ReplayWindow65536::new();
        let k_body = [0x11u8; 32];
        let k_hp = [0x22u8; 32];
        let _ = decode_stealth_envelope(&k_body, &k_hp, 1, None, &mut win, slice);
        let _ = SomaticChunk0Header::parse(slice);
        let _ = SomaticSubsequentHeader::parse(slice);
        let (ek, dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x33u8; 64]).unwrap();
        let mut gate = SomaticGate::new(SuiteId::MlKem1024MlDsa87, ek, dk, None, 1_000).unwrap();
        let _ = gate.ingest_datagram(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), slice, 1_000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87, SuiteId};
    use std::net::{IpAddr, Ipv4Addr};
    #[test]
    fn somatic_handshake_plus_stealth_envelope_eih_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let suite = SuiteId::MlKem1024MlDsa87;
        let (init_ek, init_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x01u8; 64]).unwrap();
        let (resp_ek, resp_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x02u8; 64]).unwrap();
        let init_peer_id = [0x55u8; 32];
        let now = 1_700_010_000u64;
        let src_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
        let mut gate = SomaticGate::new(suite, resp_ek.clone(), resp_dk, None, now).unwrap();
        gate.register_known_peer(init_peer_id, init_ek.clone());
        let init = InitiatorHandshake::start(suite, HandshakeMode::NoiseIkPq, init_peer_id, init_ek, init_dk, &resp_ek, None, now).unwrap();
        let mut out = gate.ingest_datagram(src_ip, &init.build_chunk0_packet(), now).unwrap();
        for sub in init.subsequent_chunks() {
            out = gate.ingest_datagram(src_ip, sub, now).unwrap();
        }
        let (flight, resp_keys) = match out {
            GateIngestOutcome::Completed { flight, keys, .. } => (flight, keys),
            _ => panic!("expected Completed"),
        };
        let init_keys = init.finish(&flight).unwrap();
        let ipv6_pkt = vec![0x60u8; INNER_IPV6_MTU];
        let creds = EihCredentials { i_psk_sub: &[0x33u8; 32], u_psk: b"upsk" };
        let wire_pkt = encode_stealth_envelope(&init_keys.k_tx, &init_keys.k_hp_tx, init_keys.session_id, 1, FrameType::InnerIpv6Packet, &ipv6_pkt, 255, Some(creds)).unwrap();
        assert_eq!(wire_pkt.len(), MAX_OUTER_UDP_PAYLOAD);
        let (nonce_ext, tag_ext) = extract_eih_tag(&wire_pkt).unwrap();
        assert!(verify_eih_tag(creds.i_psk_sub, creds.u_psk, &nonce_ext, &tag_ext));
        let mut resp_win = ReplayWindow65536::new();
        let dec = decode_stealth_envelope(&resp_keys.k_rx, &resp_keys.k_hp_rx, resp_keys.session_id, Some(creds), &mut resp_win, &wire_pkt).unwrap();
        assert_eq!(dec.inner_payload, ipv6_pkt);
        assert_eq!(dec.pad_len, 18);
    }
}
