// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Seam & Scaling-Bound Suite for `mycelium-netstack` (Layer 4).
//!
//! Covers:
//! - `Slab512` (`NetstackSlabPool` & `Slab512Ledger`) 512-frame global capacity, per-peer 64-frame
//!   quota, global exhaustion, double-free / over-release protection, and zero-leak RAII reclamation.
//! - Woronin-body `SeptalPoreController` ATP synthesis (`+4 ATP/byte`), drain, and quadratic
//!   osmotic turgor pressure scaling under global pool congestion.
//! - Reversible plugging (`300 s` cooldown barrier) vs irreversible `< 1 ms` `PermanentPlug`
//!   turgor rupture on `ZstdBomb`, `ControlFrameCeilingExceeded`, and `BaoIntegrityFailure`
//!   (emitting verified `DampCert`).
//! - ULA `fd4d:7963::/32` inner IPv6 anti-spoofing and `MYCBAO11` header/range verification.

use bao_tree::io::outboard::PostOrderMemOutboard;
use bao_tree::io::sync::encode_ranges_validated;
use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
use mycelium_crypto::{PeerId, SuiteId, substrate_for_suite};
use mycelium_netstack::{
    ATP_DRAIN_PER_KIB_TICK, ATP_INITIAL, ATP_MAX, ATP_SYNTHESIS_PER_BYTE, CONTROL_FRAME_MAX_BYTES,
    CorruptedDeliveryEvidence, MAX_PEER_HTTP2_STREAMS, MAX_PEER_RX_FRAMES, MAX_PEER_SLAB_FRAMES,
    MAX_PEER_TCP_GAPS, MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC,
    MYCBAO11_MAX_TOTAL_LEN, NETSTACK_MTU, NETSTACK_SLAB_CAPACITY, NetstackError, NetstackSlabPool,
    OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB, REVERSIBLE_PLUG_COOLDOWN_MS, SeptalPoreController,
    SeptalState, Slab512Ledger, TurgorRuptureReason, ZSTD_MAX_EXPANSION_RATIO,
    decode_mycbao11_header, decode_mycbao11_header_raw, decode_mycbao11_verified,
    decompress_control_zstd_guarded, encode_mycbao11_header, encode_mycbao11_header_raw,
    encode_mycbao11_validated, osmotic_turgor_atp_drain, verify_inner_ipv6_ingress_anti_spoof,
};
use mycelium_trust::{
    BAO_MANIFEST_SIG_CTX, BAO_RECEIPT_SIG_CTX, SignedBaoManifest, SignedDeliveryReceipt,
};

fn peer(tag: u16) -> PeerId {
    let mut b = [0u8; 32];
    b[0..2].copy_from_slice(&tag.to_be_bytes());
    for (i, slot) in b.iter_mut().enumerate().skip(20) {
        *slot = (tag as u8).wrapping_add((i as u8).wrapping_mul(11));
    }
    PeerId(b)
}

fn valid_ula_for(p: &PeerId) -> [u8; 16] {
    let mut ip = [0u8; 16];
    ip[0..4].copy_from_slice(&[0xfd, 0x4d, 0x79, 0x63]);
    ip[4..16].copy_from_slice(&p.0[20..32]);
    ip
}

#[test]
fn slab512_zero_leak_exhaustion_quota_and_double_free_protection() {
    let pool = NetstackSlabPool::new();
    assert_eq!(pool.capacity(), NETSTACK_SLAB_CAPACITY);
    assert_eq!(pool.available_frames(), NETSTACK_SLAB_CAPACITY);
    assert_eq!(pool.in_use_frames(), 0);
    assert_eq!(pool.frame_pool_drops(), 0);

    // 1. Saturate all 512 frames across 8 peers (8 * 64 = 512)
    let peers: Vec<PeerId> = (1..=8u16).map(peer).collect();
    for (p_idx, &p) in peers.iter().enumerate() {
        for f_idx in 0..MAX_PEER_SLAB_FRAMES {
            let mut frame = pool.try_acquire_for_peer(p).unwrap();
            assert_eq!(frame.owner(), Some(p));
            assert!(frame.slot_idx() < NETSTACK_SLAB_CAPACITY);
            assert!(frame.is_empty());
            frame
                .copy_from_slice(&[(p_idx as u8) ^ (f_idx as u8); 32])
                .unwrap();
            assert_eq!(frame.len(), 32);
            pool.pin_frame_for_peer(p, frame);
        }
        assert_eq!(pool.peer_frame_count(&p), MAX_PEER_SLAB_FRAMES);
        // 65th frame for same peer must fail with PeerSlabQuotaExceeded & increment drops
        let drops_before = pool.frame_pool_drops();
        assert!(matches!(
            pool.try_acquire_for_peer(p),
            Err(NetstackError::PeerSlabQuotaExceeded {
                held: MAX_PEER_SLAB_FRAMES,
                cap: MAX_PEER_SLAB_FRAMES,
                ..
            })
        ));
        assert_eq!(pool.frame_pool_drops(), drops_before + 1);
    }

    assert_eq!(pool.available_frames(), 0);
    assert_eq!(pool.in_use_frames(), NETSTACK_SLAB_CAPACITY);
    assert_eq!(pool.total_peer_held_frames(), NETSTACK_SLAB_CAPACITY);

    // 9th peer and unattributed TX both hit global SlabPoolExhausted
    let peer9 = peer(9);
    let drops_before = pool.frame_pool_drops();
    assert!(matches!(
        pool.try_acquire_for_peer(peer9),
        Err(NetstackError::SlabPoolExhausted)
    ));
    assert!(matches!(
        pool.try_acquire_tx(),
        Err(NetstackError::SlabPoolExhausted)
    ));
    assert_eq!(pool.frame_pool_drops(), drops_before + 2);
    // Failed allocation must leave peer9 held count at 0
    assert_eq!(pool.peer_frame_count(&peer9), 0);

    // 2. Pop and drop 10 frames from peer 0 -> returns exactly 10 frames to pool
    for _ in 0..10 {
        let f = pool.pop_pinned_frame_for_peer(&peers[0]).unwrap();
        drop(f);
    }
    assert_eq!(pool.peer_frame_count(&peers[0]), MAX_PEER_SLAB_FRAMES - 10);
    assert_eq!(pool.available_frames(), 10);

    // Oversized MTU write (> 1,280 B) is rejected cleanly without leaking frame
    let mut tx_frame = pool.try_acquire_tx().unwrap();
    assert_eq!(tx_frame.owner(), None);
    assert!(matches!(
        tx_frame.copy_from_slice(&[0xAA; NETSTACK_MTU + 1]),
        Err(NetstackError::MalformedIpv6Packet {
            len: 1281,
            mtu: NETSTACK_MTU
        })
    ));
    assert!(matches!(
        tx_frame.set_len(NETSTACK_MTU + 1),
        Err(NetstackError::MalformedIpv6Packet { .. })
    ));
    drop(tx_frame);
    assert_eq!(pool.available_frames(), 10);

    // Reclaim remaining frames across all 8 peers -> 100% zero-leak conservation
    let mut total_reclaimed = 0usize;
    for &p in &peers {
        total_reclaimed += pool.reclaim_all_for_peer(&p);
        // Second reclaim (double-reclaim) is idempotent & returns 0
        assert_eq!(pool.reclaim_all_for_peer(&p), 0);
        assert_eq!(pool.peer_frame_count(&p), 0);
    }
    assert_eq!(total_reclaimed, NETSTACK_SLAB_CAPACITY - 10);
    assert_eq!(pool.available_frames(), NETSTACK_SLAB_CAPACITY);
    assert_eq!(pool.in_use_frames(), 0);
    assert_eq!(pool.total_peer_held_frames(), 0);

    // 3. Slab512Ledger double-free / over-release protection & occlusion invariants
    let mut ledger = Slab512Ledger::<4>::new();
    // Releasing unallocated slot (underflow / double-free) returns false and preserves 512
    assert!(!ledger.release_for_peer(0));
    assert!(!ledger.release_for_peer(99));
    assert!(!ledger.allocate_for_peer(99));
    assert_eq!(ledger.free_frames, NETSTACK_SLAB_CAPACITY);

    assert!(ledger.allocate_for_peer(0));
    assert!(ledger.allocate_for_peer(0));
    assert!(ledger.release_for_peer(0));
    assert!(ledger.release_for_peer(0));
    // Third release (double-free!) must be rejected
    assert!(!ledger.release_for_peer(0));
    assert_eq!(ledger.free_frames, NETSTACK_SLAB_CAPACITY);
    assert_eq!(ledger.sum_allocated(), 0);

    // Occlude peer 1 holding 17 frames -> 100% reclaimed & future allocations denied
    for _ in 0..17 {
        assert!(ledger.allocate_for_peer(1));
    }
    assert_eq!(ledger.occlude_and_reclaim(1), 17);
    assert_eq!(ledger.peer_frames[1], 0);
    assert_eq!(ledger.free_frames, NETSTACK_SLAB_CAPACITY);
    assert!(!ledger.allocate_for_peer(1));
}

#[test]
fn septum_woronin_atp_accounting_caps_and_osmotic_pressure() {
    let pool = NetstackSlabPool::new();
    let p_target = peer(10);
    let p_noise = peer(11);
    let mut ctrl = SeptalPoreController::with_slab_pool(p_target, pool.clone());

    assert_eq!(ctrl.peer_id(), p_target);
    assert_eq!(ctrl.atp_balance(), ATP_INITIAL);
    assert!(ctrl.is_open());

    // 1. ATP synthesis (+4 ATP/byte) and ATP_MAX saturation
    assert_eq!(ATP_SYNTHESIS_PER_BYTE, 4);
    let after_1k = ctrl.credit_contiguous_delivery(1_000).unwrap();
    assert_eq!(after_1k, ATP_INITIAL + 4_000);
    let saturated = ctrl.credit_contiguous_delivery(2_000_000).unwrap();
    assert_eq!(saturated, ATP_MAX);

    // 2. Admission caps: RX frames (64), TCP gaps (8), HTTP/2 streams (8)
    for _ in 0..MAX_PEER_RX_FRAMES {
        ctrl.admit_rx_frame().unwrap();
    }
    assert_eq!(ctrl.held_frames(), MAX_PEER_RX_FRAMES);
    assert!(matches!(
        ctrl.admit_rx_frame(),
        Err(NetstackError::PeerSlabQuotaExceeded { .. })
    ));
    ctrl.release_rx_frame();
    assert_eq!(ctrl.held_frames(), MAX_PEER_RX_FRAMES - 1);
    ctrl.admit_rx_frame().unwrap();

    for _ in 0..MAX_PEER_TCP_GAPS {
        ctrl.admit_tcp_gap().unwrap();
    }
    assert!(matches!(
        ctrl.admit_tcp_gap(),
        Err(NetstackError::TcpGapCapExceeded { .. })
    ));
    assert!(matches!(
        ctrl.set_tcp_gaps(MAX_PEER_TCP_GAPS + 1),
        Err(NetstackError::TcpGapCapExceeded { .. })
    ));
    ctrl.release_tcp_gap();
    ctrl.set_tcp_gaps(MAX_PEER_TCP_GAPS).unwrap();

    for _ in 0..MAX_PEER_HTTP2_STREAMS {
        ctrl.admit_http2_stream().unwrap();
    }
    assert!(matches!(
        ctrl.admit_http2_stream(),
        Err(NetstackError::Http2StreamCapExceeded { .. })
    ));
    ctrl.release_http2_stream();
    ctrl.admit_http2_stream().unwrap();

    // 3. Quadratic osmotic turgor pressure scaling
    assert_eq!(
        osmotic_turgor_atp_drain(80, 0, NETSTACK_SLAB_CAPACITY),
        80 * u64::from(ATP_DRAIN_PER_KIB_TICK)
    );
    assert_eq!(
        osmotic_turgor_atp_drain(80, NETSTACK_SLAB_CAPACITY, NETSTACK_SLAB_CAPACITY),
        80 * u64::from(ATP_DRAIN_PER_KIB_TICK + OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB)
    );

    // Compare ATP drain at 0% pool usage vs 100% pool usage
    let mut ctrl_empty = SeptalPoreController::with_slab_pool(peer(20), pool.clone());
    let tick_empty = ctrl_empty.tick_100ms_with_pool_osmotic_pressure(1_000, 80 * 1_024, 0);
    let drain_empty = ATP_INITIAL - tick_empty.atp_balance;

    // Pin 64 frames for p_noise (12.5% global occupancy) -> higher quadratic osmotic drain
    for _ in 0..MAX_PEER_SLAB_FRAMES {
        let f = pool.try_acquire_for_peer(p_noise).unwrap();
        pool.pin_frame_for_peer(p_noise, f);
    }
    let mut ctrl_busy = SeptalPoreController::with_slab_pool(peer(21), pool.clone());
    let tick_busy = ctrl_busy.tick_100ms_with_pool_osmotic_pressure(1_000, 80 * 1_024, 0);
    let drain_busy = ATP_INITIAL - tick_busy.atp_balance;
    assert!(drain_busy > drain_empty);
    assert_eq!(pool.reclaim_all_for_peer(&p_noise), MAX_PEER_SLAB_FRAMES);
}

#[test]
fn reversible_vs_permanent_septal_plugging_and_zstd_bao_violations() {
    let pool = NetstackSlabPool::new();
    let p_rev = peer(30);
    let mut ctrl_rev = SeptalPoreController::with_slab_pool(p_rev, pool.clone());

    // Pin 16 frames in pool so we verify automatic reclamation on plug
    for _ in 0..16 {
        let f = pool.try_acquire_for_peer(p_rev).unwrap();
        pool.pin_frame_for_peer(p_rev, f);
        ctrl_rev.admit_rx_frame().unwrap();
    }
    assert_eq!(pool.peer_frame_count(&p_rev), 16);

    // 1. ReversiblePlug via ATP exhaustion reclaims all 16 frames & enforces 300s cooldown
    let mut now_ms = 50_000u64;
    let mut plugged_tick = None;
    for step in 0..800u64 {
        let out = ctrl_rev.tick_100ms(now_ms + step * 100, 80 * 1_024, 0);
        if out.state.is_reversible_plug() {
            plugged_tick = Some((now_ms + step * 100, out));
            break;
        }
    }
    let (plug_ts, out) = plugged_tick.expect("ATP exhaustion triggers ReversiblePlug");
    assert_eq!(out.atp_balance, 0);
    assert_eq!(out.reclaimed_frames, 16);
    assert_eq!(pool.peer_frame_count(&p_rev), 0);
    assert_eq!(pool.available_frames(), NETSTACK_SLAB_CAPACITY);
    assert_eq!(ctrl_rev.held_frames(), 0);
    assert_eq!(ctrl_rev.tcp_gaps(), 0);
    assert_eq!(ctrl_rev.http2_streams(), 0);

    // Operations rejected while occluded
    assert!(matches!(
        ctrl_rev.credit_contiguous_delivery(100),
        Err(NetstackError::PeerOccluded { .. })
    ));
    assert!(ctrl_rev.try_credit_contiguous_delivery(100).is_none());
    assert!(matches!(
        ctrl_rev.admit_rx_frame(),
        Err(NetstackError::PeerOccluded { .. })
    ));
    assert!(!ctrl_rev.try_admit_tcp_gap());
    assert!(!ctrl_rev.try_admit_http2_stream());

    // Cannot reopen 1ms early; reopens cleanly at exact reopen_at_ms with ATP_INITIAL
    now_ms = plug_ts + REVERSIBLE_PLUG_COOLDOWN_MS;
    assert!(!ctrl_rev.try_reopen(now_ms - 1));
    assert!(ctrl_rev.try_reopen(now_ms));
    assert!(ctrl_rev.is_open());
    assert_eq!(ctrl_rev.atp_balance(), ATP_INITIAL);

    // Periodic tick_with_osmotic_pressure also automatically reopens an expired ReversiblePlug (SM-36)
    ctrl_rev.trigger_reversible_plug(now_ms);
    assert!(ctrl_rev.state().is_reversible_plug());
    let still_plugged = ctrl_rev.tick_100ms(now_ms + REVERSIBLE_PLUG_COOLDOWN_MS - 1, 0, 0);
    assert!(still_plugged.state.is_reversible_plug());
    let auto_reopened = ctrl_rev.tick_100ms(now_ms + REVERSIBLE_PLUG_COOLDOWN_MS, 0, 100);
    assert_eq!(auto_reopened.state, SeptalState::Open);
    assert!(auto_reopened.atp_balance > ATP_INITIAL);

    // 2. PermanentPlug via check_turgor_rupture_bounds (ControlFrameCeilingExceeded & BaoIntegrityFailure)
    let mut ctrl_ceil = SeptalPoreController::new(peer(31));
    assert_eq!(
        ctrl_ceil.check_turgor_rupture_bounds(CONTROL_FRAME_MAX_BYTES, CONTROL_FRAME_MAX_BYTES + 1, true),
        Some(TurgorRuptureReason::ControlFrameCeilingExceeded)
    );
    assert_eq!(
        ctrl_ceil.state(),
        SeptalState::PermanentPlug {
            reason: TurgorRuptureReason::ControlFrameCeilingExceeded
        }
    );
    assert!(!ctrl_ceil.try_reopen(u64::MAX));

    // 3. Streaming ruzstd decompression bomb triggers PermanentPlug { ZstdBomb }
    let mut ctrl_zstd = SeptalPoreController::with_slab_pool(peer(32), pool.clone());
    let f = pool.try_acquire_for_peer(peer(32)).unwrap();
    pool.pin_frame_for_peer(peer(32), f);
    let safe_plain = b"valid-control-frame-payload";
    let safe_zstd =
        ruzstd::encoding::compress_to_vec(&safe_plain[..], ruzstd::encoding::CompressionLevel::Fastest);
    assert_eq!(
        decompress_control_zstd_guarded(&mut ctrl_zstd, &safe_zstd).unwrap(),
        safe_plain
    );
    // Bomb: 80 KiB zeros compresses tiny -> violates >16:1 ratio AND >64 KiB ceiling
    let bomb_zstd = ruzstd::encoding::compress_to_vec(
        &vec![0u8; 80 * 1_024][..],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    assert!(bomb_zstd.len() * ZSTD_MAX_EXPANSION_RATIO < 80 * 1_024);
    assert!(matches!(
        decompress_control_zstd_guarded(&mut ctrl_zstd, &bomb_zstd),
        Err(NetstackError::ZstdBombDetected {
            reason: TurgorRuptureReason::ZstdBomb,
            ..
        })
    ));
    assert!(ctrl_zstd.state().is_permanent_plug());
    assert!(!ctrl_zstd.try_reopen(u64::MAX));
    assert_eq!(pool.peer_frame_count(&peer(32)), 0);

    // 4. MYCBAO11 corrupted range triggers PermanentPlug { BaoIntegrityFailure } + verified DampCert
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (owner_vk, owner_sk) = sub.sig_keygen(&[0x12; 64]).unwrap();
    let (accused_vk, accused_sk) = sub.sig_keygen(&[0x34; 64]).unwrap();
    let accused_peer = PeerId::from_device_vk(&accused_vk);
    let blob: Vec<u8> = (0..40_960u32).map(|i| (i % 253) as u8).collect();
    let (bao_root, mut wire_slice) = encode_mycbao11_validated(&blob, Some((16_384, 32_768))).unwrap();
    let tail = wire_slice.len() - 5;
    wire_slice[tail] ^= 0xFF;

    let mut bad_chunk = blob[16_384..32_768].to_vec();
    bad_chunk[128] ^= 0xFF;
    let bad_hash = *blake3::hash(&bad_chunk).as_bytes();
    let outboard = PostOrderMemOutboard::create(&blob, BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG));
    let mut slice_proof = Vec::new();
    encode_ranges_validated(
        &blob,
        &outboard,
        &ChunkRanges::from(ChunkNum(16)..ChunkNum(32)),
        &mut slice_proof,
    )
    .unwrap();
    let evidence = CorruptedDeliveryEvidence {
        accused_peer_id: accused_peer,
        accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        accused_sig_vk: accused_vk,
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        owner_sig_vk: owner_vk,
        signed_bao_manifest: SignedBaoManifest {
            bao_root,
            total_len: blob.len() as u64,
            owner_sig: sub
                .sig_sign(
                    &owner_sk,
                    &mycelium_trust::bao_manifest_sign_bytes(&bao_root, blob.len() as u64),
                    BAO_MANIFEST_SIG_CTX,
                )
                .unwrap(),
        },
        signed_delivery_receipt: SignedDeliveryReceipt {
            bao_root,
            chunk_group_index: 1,
            delivered_chunk_blake3: bad_hash,
            accused_sig: sub
                .sig_sign(
                    &accused_sk,
                    &mycelium_trust::bao_receipt_sign_bytes(&bao_root, 1, &bad_hash),
                    BAO_RECEIPT_SIG_CTX,
                )
                .unwrap(),
        },
        delivered_chunk_bytes: bad_chunk,
        encoded_bao_slice_proof: slice_proof,
    };

    let mut ctrl_bao = SeptalPoreController::new(accused_peer);
    let err = decode_mycbao11_verified(
        &mut ctrl_bao,
        &bao_root,
        &wire_slice,
        Some((16_384, 32_768)),
        Some(evidence),
    )
    .unwrap_err();
    assert_eq!(
        ctrl_bao.state(),
        SeptalState::PermanentPlug {
            reason: TurgorRuptureReason::BaoIntegrityFailure
        }
    );
    assert!(!ctrl_bao.try_reopen(u64::MAX));
    match err {
        NetstackError::BaoIntegrityFailure {
            damp_cert: Some(cert),
            ..
        } => {
            assert_eq!(cert.verify_damp_cert().unwrap(), accused_peer);
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
}

#[test]
fn ula_ipv6_header_validation_and_mycbao11_framing_bounds() {
    let p_a = peer(100);
    let p_b = peer(101);
    let ula_a = valid_ula_for(&p_a);
    let ula_b = valid_ula_for(&p_b);

    // 1. Direct anti-spoof admission gate
    assert!(verify_inner_ipv6_ingress_anti_spoof(&ula_a, &p_a.0, true));
    assert!(!verify_inner_ipv6_ingress_anti_spoof(&ula_a, &p_a.0, false));
    assert!(!verify_inner_ipv6_ingress_anti_spoof(&ula_b, &p_a.0, true));
    assert!(!verify_inner_ipv6_ingress_anti_spoof(&ula_a[..15], &p_a.0, true));
    assert!(!verify_inner_ipv6_ingress_anti_spoof(&ula_a, &p_a.0[..31], true));

    // Single-bit spoof in prefix or 96-bit peer suffix rejected
    for bit_idx in 0..16usize {
        let mut spoofed = ula_a;
        spoofed[bit_idx] ^= 0x01;
        assert!(!verify_inner_ipv6_ingress_anti_spoof(&spoofed, &p_a.0, true));
    }

    // Controller wrapper enforces both ULA anti-spoof and open-pore gate
    let mut ctrl = SeptalPoreController::new(p_a);
    assert!(ctrl.verify_inner_ipv6_ingress(&ula_a));
    assert!(!ctrl.verify_inner_ipv6_ingress(&ula_b));
    ctrl.trigger_reversible_plug(1_000);
    assert!(!ctrl.verify_inner_ipv6_ingress(&ula_a));
    assert!(ctrl.try_reopen(1_000 + REVERSIBLE_PLUG_COOLDOWN_MS));
    assert!(ctrl.verify_inner_ipv6_ingress(&ula_a));

    // 2. MYCBAO11 16-byte header u56 boundaries & malformed framing rejection
    let hdr_max = encode_mycbao11_header(MYCBAO11_MAX_TOTAL_LEN).unwrap();
    assert_eq!(&hdr_max[0..8], &MYCBAO11_MAGIC);
    assert_eq!(hdr_max[15], MYCBAO11_CHUNK_LOG);
    assert_eq!(decode_mycbao11_header(&hdr_max).unwrap(), MYCBAO11_MAX_TOTAL_LEN);
    assert_eq!(decode_mycbao11_header_raw(&hdr_max), Some(MYCBAO11_MAX_TOTAL_LEN));

    assert!(encode_mycbao11_header_raw(MYCBAO11_MAX_TOTAL_LEN + 1).is_none());
    assert!(matches!(
        encode_mycbao11_header(MYCBAO11_MAX_TOTAL_LEN + 1),
        Err(NetstackError::InvalidMycBao11Header(_))
    ));

    // Truncated header, bad magic, bad chunk_log rejected
    assert!(matches!(
        decode_mycbao11_header(&hdr_max[..MYCBAO11_HEADER_LEN - 1]),
        Err(NetstackError::InvalidMycBao11Header(_))
    ));
    let mut bad_magic = hdr_max;
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_mycbao11_header(&bad_magic),
        Err(NetstackError::InvalidMycBao11Header(_))
    ));
    let mut bad_log = hdr_max;
    bad_log[15] = 5;
    assert!(matches!(
        decode_mycbao11_header(&bad_log),
        Err(NetstackError::InvalidMycBao11Header(_))
    ));

    // Bad MYCBAO11 header passed to decode_mycbao11_verified permanently plugs pore
    let mut ctrl_hdr = SeptalPoreController::new(p_b);
    assert!(matches!(
        decode_mycbao11_verified(&mut ctrl_hdr, &[0u8; 32], &bad_magic, None, None),
        Err(NetstackError::InvalidMycBao11Header(_))
    ));
    assert_eq!(
        ctrl_hdr.state(),
        SeptalState::PermanentPlug {
            reason: TurgorRuptureReason::BaoIntegrityFailure
        }
    );

    // Invalid byte range in encoder rejected cleanly
    assert!(matches!(
        encode_mycbao11_validated(b"hello", Some((4, 2))),
        Err(NetstackError::BaoEncodeError(_))
    ));
    assert!(matches!(
        encode_mycbao11_validated(b"hello", Some((0, 6))),
        Err(NetstackError::BaoEncodeError(_))
    ));
}

#[test]
fn verified_septal_netstack_machine_witness_conservation_idle_halt_and_severity_absorption() {
    let p_a = peer(200);
    let p_b = peer(201);
    let ula_a = valid_ula_for(&p_a);
    let ula_b = valid_ula_for(&p_b);

    let pool = NetstackSlabPool::new();
    let mut ctrl = SeptalPoreController::with_slab_pool(p_a, pool.clone());
    assert!(!ctrl.needs_metabolic_tick());
    assert_eq!(
        ctrl.held_frames() + ctrl.other_peers_frames() + ctrl.free_frames(),
        NETSTACK_SLAB_CAPACITY
    );

    // Spoofed inner IPv6 address cannot mint UlaIpv6AntiSpoofWitness and is rejected at admission
    assert!(ctrl.mint_ula_anti_spoof_witness(&ula_b).is_none());
    assert!(matches!(
        ctrl.admit_verified_ipv6_rx_frame(&ula_b),
        Err(NetstackError::MalformedIpv6Packet { .. })
    ));
    assert_eq!(ctrl.held_frames(), 0);

    // Authentic ULA mints UlaIpv6AntiSpoofWitness and admits frame while conserving 512 total frames
    let f_other = pool.try_acquire_for_peer(p_b).unwrap();
    pool.pin_frame_for_peer(p_b, f_other);
    ctrl.admit_verified_ipv6_rx_frame(&ula_a).unwrap();
    assert_eq!(ctrl.held_frames(), 1);
    assert_eq!(ctrl.other_peers_frames(), 1);
    assert_eq!(ctrl.free_frames(), NETSTACK_SLAB_CAPACITY - 2);
    assert_eq!(
        ctrl.machine().peer_frames()
            + ctrl.machine().other_peers_frames()
            + ctrl.machine().free_frames(),
        NETSTACK_SLAB_CAPACITY
    );

    // Pinning 1 KiB OOO activates metabolic drain (>= 16 ATP/KiB/tick); clearing OOO halts ticks (0 idle ticks)
    let t1 = ctrl.tick_100ms_with_pool_osmotic_pressure(10_000, 1_024, 0);
    assert!(t1.atp_balance <= ATP_INITIAL - ATP_DRAIN_PER_KIB_TICK);
    assert!(ctrl.needs_metabolic_tick());
    let t2 = ctrl.tick_100ms_with_pool_osmotic_pressure(10_100, 0, 0);
    assert_eq!(t2.atp_balance, t1.atp_balance);
    assert!(!ctrl.needs_metabolic_tick());

    // ReversiblePlug halts ticks & reclaims held frame; PermanentPlug absorbs ReversiblePlug permanently
    assert_eq!(ctrl.trigger_reversible_plug(20_000), 1);
    assert!(!ctrl.needs_metabolic_tick());
    assert_eq!(ctrl.held_frames(), 0);
    assert_eq!(
        ctrl.held_frames() + ctrl.other_peers_frames() + ctrl.free_frames(),
        NETSTACK_SLAB_CAPACITY
    );
    ctrl.trigger_permanent_plug(TurgorRuptureReason::ZstdBomb);
    assert_eq!(ctrl.trigger_reversible_plug(30_000), 0);
    assert_eq!(
        ctrl.state(),
        SeptalState::PermanentPlug {
            reason: TurgorRuptureReason::ZstdBomb
        }
    );
    assert!(!ctrl.try_reopen(u64::MAX));
    assert_eq!(pool.reclaim_all_for_peer(&p_b), 1);
}
