#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 4 (`mycelium-netstack`): Woronin-Body Septal Pore, 512-Frame Slab Pool,
//! and `MYCBAO11` Integrity Verification.

pub mod error;
pub mod septum;
pub mod slab512;
pub mod verified_netstack;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use error::NetstackError;
pub use septum::{
    ATP_DRAIN_PER_KIB_TICK, ATP_INITIAL, ATP_MAX, ATP_SYNTHESIS_PER_BYTE,
    CONTROL_FRAME_MAX_BYTES, CorruptedDeliveryEvidence, MAX_PEER_HTTP2_STREAMS, MAX_PEER_RX_FRAMES,
    MAX_PEER_TCP_GAPS, MYCBAO11_CHUNK_GROUP_BYTES, MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN,
    MYCBAO11_MAGIC, MYCBAO11_MAX_TOTAL_LEN, OSMOTIC_TURGOR_MAX_EXTRA_DRAIN_PER_KIB,
    REVERSIBLE_PLUG_COOLDOWN_MS, SeptalPoreController, SeptalState, TickOutcome,
    TurgorRuptureReason, ZSTD_GUARD_CHUNK_BYTES, ZSTD_MAX_EXPANSION_RATIO,
    decode_mycbao11_header, decode_mycbao11_header_raw, decode_mycbao11_verified,
    decompress_control_zstd_guarded, encode_mycbao11_header, encode_mycbao11_header_raw,
    encode_mycbao11_validated, encode_mycbao11_validated_with_outboard, osmotic_turgor_atp_drain,
};
pub use slab512::{
    MAX_PEER_SLAB_FRAMES, NETSTACK_MTU, NETSTACK_SLAB_CAPACITY, NetstackSlabPool,
    PooledNetstackFrame, Slab512Ledger,
};
pub use verified_netstack::{
    SEPTAL_PHASE_OPEN, SEPTAL_PHASE_PERMANENT_PLUG, SEPTAL_PHASE_REVERSIBLE_PLUG,
    SeptalTickStepOutcome, UlaIpv6AntiSpoofWitness, VerifiedSeptalNetstackMachine,
    verify_inner_ipv6_ingress_anti_spoof,
};

#[cfg(kani)]
mod kani_proofs {
    use mycelium_crypto::PeerId;
    use super::*;
    #[kani::proof]
    fn prove_mycbao11_header_u56_roundtrip_and_chunk_log_4() {
        let total_len: u64 = kani::any();
        let hdr_opt = encode_mycbao11_header_raw(total_len);
        if total_len <= MYCBAO11_MAX_TOTAL_LEN {
            let hdr = hdr_opt.expect("u56 length fits in MYCBAO11 header");
            assert_eq!(&hdr[0..8], &MYCBAO11_MAGIC);
            assert_eq!(hdr[15], MYCBAO11_CHUNK_LOG);
            let decoded = decode_mycbao11_header_raw(&hdr).expect("valid MYCBAO11 header decodes");
            assert_eq!(decoded, total_len);
        } else {
            assert!(hdr_opt.is_none());
        }
        let raw: [u8; MYCBAO11_HEADER_LEN] = kani::any();
        let parsed = decode_mycbao11_header_raw(&raw);
        let valid_magic = raw[0..8] == MYCBAO11_MAGIC;
        let valid_log = raw[15] == MYCBAO11_CHUNK_LOG;
        assert_eq!(parsed.is_some(), valid_magic && valid_log);
        kani::cover!(total_len > 0 && total_len <= MYCBAO11_MAX_TOTAL_LEN);
        kani::cover!(parsed.is_some());
    }
    #[kani::proof]
    fn prove_woronin_atp_synthesis_drain_and_occlusion() {
        let peer_id = PeerId(kani::any());
        let mut ctrl = SeptalPoreController::new(peer_id);
        assert_eq!(ctrl.atp_balance(), ATP_INITIAL);
        assert!(ctrl.is_open());
        let verified_bytes: usize = kani::any();
        kani::assume(verified_bytes <= 2_000_000);
        let new_bal = ctrl.try_credit_contiguous_delivery(verified_bytes).expect("open pore credits ATP");
        assert!(new_bal >= ATP_INITIAL);
        assert!(new_bal <= ATP_MAX);
        let now_ms: u64 = kani::any();
        kani::assume(now_ms <= u64::MAX - REVERSIBLE_PLUG_COOLDOWN_MS);
        let pinned_bytes: usize = kani::any();
        kani::assume(pinned_bytes > 0 && pinned_bytes <= 512 * NETSTACK_MTU);
        let bal_before = ctrl.atp_balance();
        let outcome = ctrl.tick_100ms(now_ms, pinned_bytes, 0);
        assert!(outcome.atp_balance < bal_before);
        let mut low_ctrl = SeptalPoreController::new(peer_id);
        let big_pin = 65_536 * 1_024; // 64 MiB logical pinned -> 1,048,576 ATP drain
        let depleted = low_ctrl.tick_100ms(now_ms, big_pin, 0);
        assert_eq!(depleted.atp_balance, 0);
        assert_eq!(
            depleted.state,
            SeptalState::ReversiblePlug { reopen_at_ms: now_ms + REVERSIBLE_PLUG_COOLDOWN_MS }
        );
        assert!(!low_ctrl.try_reopen(now_ms + REVERSIBLE_PLUG_COOLDOWN_MS - 1));
        assert!(low_ctrl.try_reopen(now_ms + REVERSIBLE_PLUG_COOLDOWN_MS));
        assert!(low_ctrl.is_open());
        assert_eq!(low_ctrl.atp_balance(), ATP_INITIAL);
        for _ in 0..MAX_PEER_TCP_GAPS {
            assert!(ctrl.try_admit_tcp_gap());
        }
        assert!(!ctrl.try_admit_tcp_gap());
        for _ in 0..MAX_PEER_HTTP2_STREAMS {
            assert!(ctrl.try_admit_http2_stream());
        }
        assert!(!ctrl.try_admit_http2_stream());
        kani::cover!(depleted.atp_balance == 0);
        kani::cover!(outcome.atp_balance > 0 && new_bal == ATP_MAX);
    }
    #[kani::proof]
    fn prove_turgor_rupture_zstd_ratio_and_64k_ceiling() {
        let peer_id = PeerId(kani::any());
        let mut ctrl = SeptalPoreController::new(peer_id);
        let compressed_bytes: usize = kani::any();
        let decompressed_bytes: usize = kani::any();
        let bao_chunk_valid: bool = kani::any();
        kani::assume(compressed_bytes <= CONTROL_FRAME_MAX_BYTES);
        kani::assume(decompressed_bytes <= 1_048_576);
        let reason = ctrl.check_turgor_rupture_bounds(compressed_bytes, decompressed_bytes, bao_chunk_valid);
        let should_rupture = decompressed_bytes > compressed_bytes * ZSTD_MAX_EXPANSION_RATIO
            || decompressed_bytes > CONTROL_FRAME_MAX_BYTES || !bao_chunk_valid;
        assert_eq!(reason.is_some(), should_rupture);
        if should_rupture {
            assert!(ctrl.state().is_permanent_plug());
            assert_eq!(ctrl.atp_balance(), 0);
            assert_eq!(ctrl.held_frames(), 0);
            assert!(!ctrl.try_reopen(u64::MAX));
        } else {
            assert!(ctrl.is_open());
            assert_eq!(ctrl.atp_balance(), ATP_INITIAL);
        }
        kani::cover!(should_rupture);
        kani::cover!(!should_rupture);
    }
    #[kani::proof]
    fn prove_slab512_per_peer_64_cap_and_zero_leak_reclaim() {
        let mut ledger = Slab512Ledger::<4> {
            free_frames: kani::any(), peer_frames: kani::any(),
            peer_occluded: kani::any(), drops: kani::any(),
        };
        kani::assume(ledger.drops <= u64::MAX - 4);
        kani::assume(ledger.peer_frames[0] <= MAX_PEER_SLAB_FRAMES);
        kani::assume(ledger.peer_frames[1] <= MAX_PEER_SLAB_FRAMES);
        kani::assume(ledger.peer_frames[2] <= MAX_PEER_SLAB_FRAMES);
        kani::assume(ledger.peer_frames[3] <= MAX_PEER_SLAB_FRAMES);
        kani::assume(ledger.sum_allocated() <= NETSTACK_SLAB_CAPACITY);
        kani::assume(ledger.free_frames == NETSTACK_SLAB_CAPACITY - ledger.sum_allocated());
        let p: usize = kani::any();
        kani::assume(p < 4);
        let before_p = ledger.peer_frames[p];
        let before_free = ledger.free_frames;
        let alloc_ok = ledger.allocate_for_peer(p);
        assert_eq!(alloc_ok, !ledger.peer_occluded[p] && before_free > 0 && before_p < MAX_PEER_SLAB_FRAMES);
        assert!(ledger.peer_frames[p] <= MAX_PEER_SLAB_FRAMES);
        assert_eq!(ledger.sum_allocated() + ledger.free_frames, NETSTACK_SLAB_CAPACITY);
        let mid_p = ledger.peer_frames[p];
        let released_ok = ledger.release_for_peer(p);
        assert_eq!(released_ok, mid_p > 0);
        assert_eq!(ledger.sum_allocated() + ledger.free_frames, NETSTACK_SLAB_CAPACITY);
        let pre_occ_p = ledger.peer_frames[p];
        let pre_occ_free = ledger.free_frames;
        let reclaimed = ledger.occlude_and_reclaim(p);
        assert_eq!(reclaimed, pre_occ_p);
        assert_eq!(ledger.peer_frames[p], 0);
        assert_eq!(ledger.free_frames, pre_occ_free + pre_occ_p);
        assert_eq!(ledger.sum_allocated() + ledger.free_frames, NETSTACK_SLAB_CAPACITY);
        assert!(!ledger.allocate_for_peer(p));
        kani::cover!(reclaimed == MAX_PEER_SLAB_FRAMES - 1);
        kani::cover!(!alloc_ok);
    }
}

#[cfg(test)]
mod tests {
    use bao_tree::io::outboard::PostOrderMemOutboard;
    use bao_tree::io::sync::encode_ranges_validated;
    use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
    use mycelium_crypto::{PeerId, SuiteId, substrate_for_suite};
    use mycelium_trust::{
        BAO_MANIFEST_SIG_CTX, BAO_RECEIPT_SIG_CTX, SignedBaoManifest,
        SignedDeliveryReceipt,
    };
    use super::*;
    fn test_peer(tag: u8) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        bytes[20..32].copy_from_slice(&[tag; 12]);
        bytes[31] = tag.wrapping_mul(7).wrapping_add(3);
        PeerId(bytes)
    }
    #[test]
    fn zstd_bomb_and_mycbao11_permanent_plug_damp_cert_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        assert_eq!((NETSTACK_MTU, NETSTACK_SLAB_CAPACITY, MAX_PEER_SLAB_FRAMES), (1_280, 512, 64));
        let pool = NetstackSlabPool::new();
        let mut ctrl = SeptalPoreController::with_slab_pool(test_peer(0xBB), pool.clone());
        let valid_plain: Vec<u8> = (0..1_024u32).map(|i| (i % 251) as u8).collect();
        let valid_zstd = ruzstd::encoding::compress_to_vec(&valid_plain[..], ruzstd::encoding::CompressionLevel::Fastest);
        assert_eq!(decompress_control_zstd_guarded(&mut ctrl, &valid_zstd).unwrap(), valid_plain);
        let bomb_zstd = ruzstd::encoding::compress_to_vec(&vec![0u8; 80 * 1_024][..], ruzstd::encoding::CompressionLevel::Fastest);
        assert!(matches!(decompress_control_zstd_guarded(&mut ctrl, &bomb_zstd).unwrap_err(),
            NetstackError::ZstdBombDetected { reason: TurgorRuptureReason::ZstdBomb, .. }
        ));
        assert!(ctrl.state().is_permanent_plug() && !ctrl.try_reopen(u64::MAX));
        let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
        let (owner_vk, owner_sk) = sub.sig_keygen(&[0x11u8; 64]).unwrap();
        let (accused_vk, accused_sk) = sub.sig_keygen(&[0x22u8; 64]).unwrap();
        let accused_peer = PeerId::from_device_vk(&accused_vk);
        let data: Vec<u8> = (0..40_960u32).map(|i| (i % 251) as u8).collect();
        let (bao_root, wire_full) = encode_mycbao11_validated(&data, None).unwrap();
        let mut bao_ctrl = SeptalPoreController::new(accused_peer);
        assert_eq!(decode_mycbao11_verified(&mut bao_ctrl, &bao_root, &wire_full, None, None).unwrap(), data);
        let (_, mut wire_range) = encode_mycbao11_validated(&data, Some((16_384, 32_768))).unwrap();
        let idx = wire_range.len() - 10;
        wire_range[idx] ^= 0xFF;
        let mut bad_chunk = data[16_384..32_768].to_vec();
        bad_chunk[42] ^= 0xFF;
        let bad_hash = *blake3::hash(&bad_chunk).as_bytes();
        let outboard = PostOrderMemOutboard::create(&data, BlockSize::from_chunk_log(MYCBAO11_CHUNK_LOG));
        let mut slice_proof = Vec::new();
        encode_ranges_validated(&data, &outboard, &ChunkRanges::from(ChunkNum(16)..ChunkNum(32)), &mut slice_proof).unwrap();
        let evidence = CorruptedDeliveryEvidence {
            accused_peer_id: accused_peer, accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
            accused_sig_vk: accused_vk, owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(), owner_sig_vk: owner_vk,
            signed_bao_manifest: SignedBaoManifest { bao_root, total_len: data.len() as u64, owner_sig: sub.sig_sign(&owner_sk, &mycelium_trust::bao_manifest_sign_bytes(&bao_root, data.len() as u64), BAO_MANIFEST_SIG_CTX).unwrap() },
            signed_delivery_receipt: SignedDeliveryReceipt { bao_root, chunk_group_index: 1, delivered_chunk_blake3: bad_hash, accused_sig: sub.sig_sign(&accused_sk, &mycelium_trust::bao_receipt_sign_bytes(&bao_root, 1, &bad_hash), BAO_RECEIPT_SIG_CTX).unwrap() },
            delivered_chunk_bytes: bad_chunk, encoded_bao_slice_proof: slice_proof,
        };
        let err = decode_mycbao11_verified(&mut bao_ctrl, &bao_root, &wire_range, Some((16_384, 32_768)), Some(evidence)).unwrap_err();
        assert!(matches!(bao_ctrl.state(), SeptalState::PermanentPlug { reason: TurgorRuptureReason::BaoIntegrityFailure }));
        if let NetstackError::BaoIntegrityFailure { damp_cert: Some(cert), .. } = err {
            assert_eq!(cert.verify_damp_cert().unwrap(), accused_peer);
        } else { panic!("expected BaoIntegrityFailure with DampCert"); }
    }
    #[test]
    fn slab512_pool_quota_and_reclaim() {
        let pool = NetstackSlabPool::new();
        assert_eq!(pool.available_frames(), NETSTACK_SLAB_CAPACITY);
        let peer = test_peer(0x55);
        for i in 0..MAX_PEER_SLAB_FRAMES {
            let mut frame = pool.try_acquire_for_peer(peer).unwrap();
            frame.copy_from_slice(&[i as u8; 16]).unwrap();
            pool.pin_frame_for_peer(peer, frame);
        }
        assert!(matches!(pool.try_acquire_for_peer(peer).unwrap_err(), NetstackError::PeerSlabQuotaExceeded { .. }));
        assert_eq!(pool.peer_frame_count(&peer), MAX_PEER_SLAB_FRAMES);
        assert_eq!(pool.reclaim_all_for_peer(&peer), MAX_PEER_SLAB_FRAMES);
        assert_eq!(pool.available_frames(), NETSTACK_SLAB_CAPACITY);

        let mut ledger = Slab512Ledger::<2>::new();
        assert!(ledger.allocate_for_peer(0));
        assert!(ledger.release_for_peer(0));
        assert!(ledger.allocate_for_peer(0));
        assert_eq!(ledger.occlude_and_reclaim(0), 1);
        assert!(!ledger.allocate_for_peer(0));

        let mut ctrl = SeptalPoreController::with_slab_pool(peer, pool);
        let mut src_ip = [0u8; 16];
        src_ip[0..4].copy_from_slice(&[0xfd, 0x4d, 0x79, 0x63]);
        src_ip[4..16].copy_from_slice(&peer.0[20..32]);
        assert!(ctrl.verify_inner_ipv6_ingress(&src_ip));
        assert!(ctrl.try_admit_tcp_gap());
        assert!(ctrl.try_admit_http2_stream());
        assert!(ctrl.admit_rx_frame().is_ok());
        assert!(ctrl.check_turgor_rupture_bounds(100, 100, true).is_none());
        let tick = ctrl.tick_100ms_with_pool_osmotic_pressure(1_000, 80 * 1_024, 0);
        assert!(tick.atp_balance < ATP_INITIAL);
        for _ in 0..782 {
            if !ctrl.is_open() { break; }
            ctrl.tick_100ms(2_000, 80 * 1_024, 0);
        }
        assert!(ctrl.state().is_reversible_plug());
        assert!(!ctrl.verify_inner_ipv6_ingress(&src_ip));
        assert!(ctrl.try_reopen(2_000 + REVERSIBLE_PLUG_COOLDOWN_MS));
        assert!(ctrl.is_open());
    }
}
