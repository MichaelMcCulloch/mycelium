// SPDX-License-Identifier: AGPL-3.0-or-later
//! P+T+T-DD Seam & Scaling-Bound Suite for `mycelium-dht` (Layer 2).
//!
//! Covers:
//! - S/Kademlia static (`c1`) / dynamic (`c2`) crypto-puzzle `NodeId` validation and Sybil rejection.
//! - Hourly Neighbor-Chained SybilControl heartbeat mining, binding checks, and tampering rejection.
//! - 256-bit XOR metric total order, `k`-bucket admission/eviction under 2,000-peer churn,
//!   and `/24` & `/48` eclipse prefix caps (`1` per bucket, `8` global).
//! - `BandwidthLimiter` (`16 KiB/s`) token-bucket rate limiting under flood attack.
//! - `BoundedTicketStore` Langmuir eviction, expiry pruning, and `mobile_wake` RFC 8291 /
//!   Suite `0x03` sealing + iOS blind APNS wake TTL expiry & deduplication.
//! - 24-hour RFC 9381 Quorum-VRF beacon verification and fallback root election.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mycelium_crypto::{
    CryptoSubstrate, EcvrfKeypair, Suite01TicketSlh128f, Suite03MlKem1024MlDsa87, SuiteId,
};
use mycelium_dht::{
    AdmitOutcome, BandwidthLimiter, BoundedTicketStore, D_DISJOINT_WALKS, DhtError,
    DisjointLookupCoordinator, DualFriendApnsWakeBridge, EncryptedPeerTicket,
    IOS_BLIND_WAKE_NONCE_LEN, IosWakeDeduplicator, K_BUCKET, LookupResponse, MAX_DHT_BANDWIDTH_BPS,
    MAX_PREFIX_GLOBAL, MAX_PREFIX_PER_BUCKET, MAX_TICKET_BYTES, MIN_ROOT_UPTIME_SECS, NUM_BUCKETS,
    NodeId, PeerContact, QUORUM_EPOCH_SECS, QUORUM_TOP_PEERS, QuorumVrfSubmission,
    RFC8291_AES128GCM_HEADER_LEN, Rfc8291Subscription, RootCandidate, RoutingTable,
    SUITE03_SEALED_WAKE_LEN, SYBIL_WORK_LEADING_ZEROS, SignedSiblingList, SkademliaIdentityProof,
    SkademliaPuzzleParams, SubnetPrefix, Suite03SealedWake, TicketEndpointPayload, UnifiedPushWake,
    WakeArrivalOutcome, WakeInnerPayload, canonical_neighbor_merkle_root, compute_sybil_work_hash,
    elect_quorum_root, epoch_from_unix_secs, leading_zeros_256, mine_sybil_work_heartbeat,
    quorum_epoch_24h, verify_and_compute_quorum_beacon, verify_sybil_work_heartbeat,
};

fn make_node_id(seed: u64) -> NodeId {
    let mut h = blake3::Hasher::new();
    h.update(b"dht-ptt-seam-node:");
    h.update(&seed.to_le_bytes());
    NodeId(*h.finalize().as_bytes())
}

fn v4(o0: u8, o1: u8, o2: u8, o3: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(o0, o1, o2, o3)), port)
}

fn v6(p0: u16, p1: u16, p2: u16, host: u16, port: u16) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(p0, p1, p2, 0, 0, 0, 0, host)),
        port,
    )
}

#[test]
fn skademlia_crypto_puzzle_and_sybil_heartbeat_rejection() {
    // 1. Mine and verify production S/Kademlia identity proof (c1=20, c2=16)
    let pk = b"mycelium-ptt-skademlia-pubkey-01".to_vec();
    let proof = SkademliaIdentityProof::mine(pk.clone(), SkademliaPuzzleParams::PRODUCTION);
    proof.verify(SkademliaPuzzleParams::PRODUCTION).unwrap();

    let c1_hash = SkademliaIdentityProof::static_puzzle_hash(&proof.node_id);
    let c2_hash = SkademliaIdentityProof::dynamic_puzzle_hash(&proof.node_id, proof.dynamic_nonce);
    assert!(leading_zeros_256(&c1_hash) >= SkademliaPuzzleParams::PRODUCTION.c1_bits as u16);
    assert!(leading_zeros_256(&c2_hash) >= SkademliaPuzzleParams::PRODUCTION.c2_bits as u16);

    // Empty public key rejected
    let mut bad_empty = proof.clone();
    bad_empty.public_key.clear();
    assert!(matches!(
        bad_empty.verify(SkademliaPuzzleParams::PRODUCTION),
        Err(DhtError::StaticPuzzleFailed { .. })
    ));

    // Sybil forged NodeId (bit-flipped) rejected even if puzzle difficulty were 0
    let mut bad_id = proof.clone();
    bad_id.node_id.0[31] ^= 0x01;
    assert!(matches!(
        bad_id.verify(SkademliaPuzzleParams::new(0, 0)),
        Err(DhtError::StaticPuzzleFailed { .. })
    ));

    // Forged static_salt rejected
    let mut bad_salt = proof.clone();
    bad_salt.static_salt = bad_salt.static_salt.wrapping_add(1);
    assert!(matches!(
        bad_salt.verify(SkademliaPuzzleParams::new(0, 0)),
        Err(DhtError::StaticPuzzleFailed { .. })
    ));

    // Forged dynamic_nonce fails production difficulty
    let mut bad_dyn = proof.clone();
    bad_dyn.dynamic_nonce = bad_dyn.dynamic_nonce.wrapping_add(1);
    // Find a nonce that definitely fails c2=16
    while leading_zeros_256(&SkademliaIdentityProof::dynamic_puzzle_hash(
        &bad_dyn.node_id,
        bad_dyn.dynamic_nonce,
    )) >= 16
    {
        bad_dyn.dynamic_nonce = bad_dyn.dynamic_nonce.wrapping_add(1);
    }
    assert!(matches!(
        bad_dyn.verify(SkademliaPuzzleParams::PRODUCTION),
        Err(DhtError::StaticPuzzleFailed { .. })
    ));

    // 2. Hourly Neighbor-Chained SybilControl heartbeat mining & adversarial tampering
    let epoch_h = epoch_from_unix_secs(1_760_000_000);
    let c_a = *blake3::hash(b"neighbor-a").as_bytes();
    let c_b = *blake3::hash(b"neighbor-b").as_bytes();
    let c_c = *blake3::hash(b"neighbor-c").as_bytes();
    assert!(matches!(
        canonical_neighbor_merkle_root(&[]),
        Err(DhtError::NeighborMerkleEmpty)
    ));

    let mut hb = mine_sybil_work_heartbeat(
        proof.node_id,
        epoch_h,
        &[c_a, c_b, c_c],
        SYBIL_WORK_LEADING_ZEROS,
    )
    .unwrap();
    // Order-invariant & duplicate-invariant neighbor challenge root
    verify_sybil_work_heartbeat(&hb, epoch_h, &[c_c, c_a, c_b, c_a], SYBIL_WORK_LEADING_ZEROS)
        .unwrap();
    let exported_chal = hb.derive_neighbor_challenge();
    assert_ne!(exported_chal, [0u8; 32]);

    // Wrong epoch rejected
    assert!(matches!(
        verify_sybil_work_heartbeat(&hb, epoch_h + 1, &[c_a, c_b, c_c], SYBIL_WORK_LEADING_ZEROS),
        Err(DhtError::SybilBindingMismatch(_))
    ));
    // Missing neighbor challenge rejected
    assert!(matches!(
        verify_sybil_work_heartbeat(&hb, epoch_h, &[c_a, c_b], SYBIL_WORK_LEADING_ZEROS),
        Err(DhtError::SybilBindingMismatch(_))
    ));
    // Tampered nonce / digest mismatch rejected
    hb.nonce = hb.nonce.wrapping_add(1);
    assert!(matches!(
        verify_sybil_work_heartbeat(&hb, epoch_h, &[c_a, c_b, c_c], SYBIL_WORK_LEADING_ZEROS),
        Err(DhtError::SybilBindingMismatch(_))
    ));
    // Recomputed hash with insufficient leading zeros fails SybilWorkFailed
    hb.work_hash = compute_sybil_work_hash(&hb.node_id, hb.epoch_h, &hb.neighbor_merkle_root, hb.nonce);
    while leading_zeros_256(&hb.work_hash) >= u16::from(SYBIL_WORK_LEADING_ZEROS) {
        hb.nonce = hb.nonce.wrapping_add(1);
        hb.work_hash = compute_sybil_work_hash(&hb.node_id, hb.epoch_h, &hb.neighbor_merkle_root, hb.nonce);
    }
    assert!(matches!(
        verify_sybil_work_heartbeat(&hb, epoch_h, &[c_a, c_b, c_c], SYBIL_WORK_LEADING_ZEROS),
        Err(DhtError::SybilWorkFailed { .. })
    ));

    // 3. SignedSiblingList boundary (>8 rejected, Suite 0x02 rejected, Suite 0x03 verified)
    let (vk3, sk3) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x41; 64]).unwrap();
    let too_many: Vec<NodeId> = (1..=9).map(make_node_id).collect();
    assert!(matches!(
        SignedSiblingList::sign(
            proof.node_id,
            1_760_000_000,
            too_many,
            SuiteId::MlKem1024MlDsa87,
            vk3.clone(),
            &sk3,
        ),
        Err(DhtError::InvalidSiblingList(_))
    ));
    assert!(matches!(
        SignedSiblingList::sign(
            proof.node_id,
            1_760_000_000,
            vec![make_node_id(1)],
            SuiteId::Hqc256SlhShake,
            vk3.clone(),
            &sk3,
        ),
        Err(DhtError::InvalidSiblingList(_))
    ));
    let mut sl = SignedSiblingList::sign(
        proof.node_id,
        1_760_000_000,
        (1..=8).map(make_node_id).collect(),
        SuiteId::MlKem1024MlDsa87,
        vk3,
        &sk3,
    )
    .unwrap();
    sl.verify().unwrap();
    sl.siblings[0].0[0] ^= 0xFF;
    assert!(matches!(sl.verify(), Err(DhtError::InvalidSiblingList(_))));
}

#[test]
fn xor_distance_and_k_bucket_admission_eviction_under_2000_peer_churn() {
    let local = NodeId([0u8; 32]);
    assert_eq!(local.bucket_index(&local), None);
    assert_eq!(leading_zeros_256(&[0u8; 32]), 256);

    // Construct peers spanning buckets and verify bucket_index & xor_strictly_closer
    for bit_pos in 0..NUM_BUCKETS {
        let mut id = [0u8; 32];
        id[bit_pos / 8] |= 0x80 >> (bit_pos % 8);
        let peer = NodeId(id);
        let expected_bucket = 255 - bit_pos;
        assert_eq!(local.bucket_index(&peer), Some(expected_bucket));
    }

    let mut rt = RoutingTable::new(local);
    // Reject self-admission
    assert_eq!(
        rt.admit_peer(PeerContact::new(local, v4(198, 51, 100, 1, 4000), 1_000)),
        AdmitOutcome::LocalSelf
    );

    // Verify per-bucket (1) and global (8) subnet eclipse caps
    let shared_v4_prefix = SubnetPrefix::V4([198, 51, 100]);
    for b in 0..10u8 {
        // Place each peer in a distinct bucket (255 - b) by flipping distinct leading bits
        let mut id = [0u8; 32];
        id[0] = 0x80 >> b.min(7);
        if b >= 8 {
            id[1] = 0x80 >> (b - 8);
        }
        let contact = PeerContact::new(NodeId(id), v4(198, 51, 100, b + 1, 4000), 1_000);
        let outcome = rt.admit_peer(contact);
        if (b as usize) < MAX_PREFIX_GLOBAL {
            assert_eq!(outcome, AdmitOutcome::Admitted);
        } else {
            assert_eq!(outcome, AdmitOutcome::RejectedPrefixCap);
        }
    }
    assert_eq!(rt.global_prefix_count(&shared_v4_prefix), MAX_PREFIX_GLOBAL);
    // Second peer in same bucket from same /24 is rejected by per-bucket prefix cap
    let mut same_bucket_id = [0u8; 32];
    same_bucket_id[0] = 0x80;
    same_bucket_id[31] = 0x01;
    assert_eq!(
        rt.admit_peer(PeerContact::new(
            NodeId(same_bucket_id),
            v4(198, 51, 100, 99, 4000),
            1_001
        )),
        AdmitOutcome::RejectedPrefixCap
    );
    assert_eq!(rt.bucket_prefix_count(255, &shared_v4_prefix), MAX_PREFIX_PER_BUCKET);

    // Now run 2,000-peer churn simulation on a fresh RoutingTable
    let mut churn_rt = RoutingTable::new(local);
    let mut live_ids: Vec<NodeId> = Vec::new();
    let mut admitted_count = 0usize;
    let mut evicted_count = 0usize;
    let mut rejected_full_count = 0usize;

    for i in 0..2_000u64 {
        let nid = make_node_id(i + 1);
        // Generate diverse /24 and /48 addresses
        let ip = if i % 4 == 0 {
            v6(
                0x2001,
                0x0db8,
                ((i / 4) % 65_000 + 1) as u16,
                ((i % 200) + 1) as u16,
                5000,
            )
        } else {
            let a = 11 + ((i >> 16) as u8 % 180);
            let b = ((i >> 8) & 0xFF) as u8;
            let c = (i & 0xFF) as u8;
            v4(a, b, c, ((i % 250) + 1) as u8, 5000 + (i % 100) as u16)
        };
        let contact = PeerContact::new(nid, ip, 10_000 + i);
        match churn_rt.admit_peer(contact) {
            AdmitOutcome::Admitted => {
                admitted_count += 1;
                live_ids.push(nid);
            }
            AdmitOutcome::RejectedBucketFullPreferIncumbent => {
                rejected_full_count += 1;
            }
            AdmitOutcome::RefreshedIncumbent | AdmitOutcome::RejectedPrefixCap => {}
            AdmitOutcome::LocalSelf => panic!("unexpected self collision"),
        }

        // Periodic churn: mark older peers dead and evict them, then verify invariants
        if i % 50 == 49 && live_ids.len() > 20 {
            let victim = live_ids.remove(0);
            // Evict before mark_peer_dead must fail
            assert!(!churn_rt.evict_dead_peer(&victim));
            assert!(churn_rt.mark_peer_dead(&victim));
            assert!(churn_rt.evict_dead_peer(&victim));
            evicted_count += 1;
            assert!(churn_rt.check_invariants());
        }
    }

    assert!(churn_rt.check_invariants());
    assert!(admitted_count > 100);
    assert!(evicted_count >= 30);
    assert_eq!(churn_rt.total_peers(), admitted_count - evicted_count);
    for b in 0..NUM_BUCKETS {
        assert!(churn_rt.bucket_len(b) <= K_BUCKET);
    }
    let _ = rejected_full_count;

    // Verify closest_peers returns exact XOR-sorted ordering
    let lookup_target = make_node_id(999_999);
    let closest = churn_rt.closest_peers(&lookup_target, 16);
    assert_eq!(closest.len(), 16.min(churn_rt.total_peers()));
    for w in closest.windows(2) {
        assert!(w[1].node_id != w[0].node_id);
        assert!(w[0].node_id.xor_strictly_closer(&w[1].node_id, &lookup_target));
    }
}

#[test]
fn dht_bandwidth_limiter_token_bucket_under_flood_attack() {
    // Requesting rate above MAX_DHT_BANDWIDTH_BPS is clamped to 16 KiB/s
    let mut lim = BandwidthLimiter::with_rate(MAX_DHT_BANDWIDTH_BPS * 10, 1_000);
    assert_eq!(lim.capacity_bytes(), MAX_DHT_BANDWIDTH_BPS);
    assert_eq!(lim.available_bytes(), MAX_DHT_BANDWIDTH_BPS);

    // Exhaust full bucket in 1 KiB chunks (16 packets succeed)
    for _ in 0..16 {
        lim.try_consume(1_024, 1_000).unwrap();
    }
    assert_eq!(lim.available_bytes(), 0);

    // Flood attack: 500 rapid requests at same millisecond or backward timestamp fail
    for dt in 0..500u64 {
        let res = lim.try_consume(1_024, 1_000);
        assert!(matches!(
            res,
            Err(DhtError::BandwidthExceeded {
                requested: 1_024,
                available: 0
            })
        ));
        // Backward timestamp must never refill
        assert!(lim.try_consume(1, 999u64.saturating_sub(dt)).is_err());
    }

    // After 250 ms at 16,384 B/s -> exactly 4,096 B refilled
    assert!(lim.try_consume(4_097, 1_250).is_err());
    lim.try_consume(4_096, 1_250).unwrap();
    assert_eq!(lim.available_bytes(), 0);

    // After 5 seconds idle, tokens saturate cleanly at capacity (never exceed 16 KiB)
    lim.try_consume(0, 6_250).unwrap();
    assert_eq!(lim.available_bytes(), MAX_DHT_BANDWIDTH_BPS);
}

#[test]
fn ticket_store_eviction_expiry_and_mobile_wake_lifecycle() {
    let (vk3, sk3) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x11; 64]).unwrap();
    let (vk1, sk1) = Suite01TicketSlh128f.sig_keygen(&[0x22; 64]).unwrap();
    let fkey = [0x99u8; 32];
    let now_s = 1_760_000_000u64;

    // 1. EncryptedPeerTicket sealing, Suite 0x02 rejection, expiry, and inner timestamp tampering
    let payload_short = TicketEndpointPayload {
        endpoints: vec![v4(203, 0, 113, 10, 4433)],
        reflexive_v4: Some(v4(203, 0, 113, 10, 4433)),
        reflexive_v6: None,
        issued_at_secs: now_s,
        expires_at_secs: now_s + 100,
    };
    let payload_long = TicketEndpointPayload {
        endpoints: vec![v4(203, 0, 113, 20, 4433)],
        reflexive_v4: Some(v4(203, 0, 113, 20, 4433)),
        reflexive_v6: None,
        issued_at_secs: now_s,
        expires_at_secs: now_s + 3_600,
    };
    let t_short = EncryptedPeerTicket::seal(
        make_node_id(1),
        SuiteId::MlKem1024MlDsa87,
        vk3.clone(),
        &sk3,
        &fkey,
        [0x01; 24],
        &payload_short,
    )
    .unwrap();
    let t_long = EncryptedPeerTicket::seal(
        make_node_id(2),
        SuiteId::MlKem1024MlDsa87,
        vk3.clone(),
        &sk3,
        &fkey,
        [0x02; 24],
        &payload_long,
    )
    .unwrap();
    let t_slh = EncryptedPeerTicket::seal(
        make_node_id(3),
        SuiteId::Frodo1344SlhSha2,
        vk1,
        &sk1,
        &fkey,
        [0x03; 24],
        &payload_long,
    )
    .unwrap();
    assert!(t_slh.to_bytes().unwrap().len() <= MAX_TICKET_BYTES);

    // Suite 0x02 prohibited
    assert!(matches!(
        EncryptedPeerTicket::seal(
            make_node_id(4),
            SuiteId::Hqc256SlhShake,
            vk3.clone(),
            &sk3,
            &fkey,
            [0x04; 24],
            &payload_long,
        ),
        Err(DhtError::TicketUnauthenticated(_))
    ));
    // Inverted expiry rejected
    let inverted = TicketEndpointPayload {
        endpoints: vec![],
        reflexive_v4: None,
        reflexive_v6: None,
        issued_at_secs: now_s + 50,
        expires_at_secs: now_s,
    };
    assert!(matches!(
        EncryptedPeerTicket::seal(
            make_node_id(5),
            SuiteId::MlKem1024MlDsa87,
            vk3,
            &sk3,
            &fkey,
            [0x05; 24],
            &inverted,
        ),
        Err(DhtError::TicketUnauthenticated(_))
    ));

    // Decrypting after expiry fails with TicketExpired
    assert!(matches!(
        t_short.decrypt_endpoints(&fkey, now_s + 101),
        Err(DhtError::TicketExpired { .. })
    ));
    assert_eq!(t_short.decrypt_endpoints(&fkey, now_s + 100).unwrap(), payload_short);

    // 2. BoundedTicketStore Langmuir eviction (lowest remaining TTL evicted first) & bandwidth gate
    let len_short = t_short.to_bytes().unwrap().len();
    let len_long = t_long.to_bytes().unwrap().len();
    let len_slh = t_slh.to_bytes().unwrap().len();
    let mut store = BoundedTicketStore::with_limits(
        len_short + len_long + len_slh + 100,
        MAX_TICKET_BYTES,
        MAX_DHT_BANDWIDTH_BPS,
        1_000,
    );
    store.put_ticket(&t_short, now_s).unwrap();
    store.put_ticket(&t_long, now_s).unwrap();
    assert_eq!(store.len(), 2);
    assert!(store.check_invariants());

    // Inserting t_slh forces eviction; t_short has lower binding energy (100s vs 3600s) -> evicted first
    let mut small_store = BoundedTicketStore::with_limits(
        len_short + len_long + 20,
        MAX_TICKET_BYTES,
        MAX_DHT_BANDWIDTH_BPS,
        1_000,
    );
    small_store.put_ticket(&t_short, now_s).unwrap();
    small_store.put_ticket(&t_long, now_s).unwrap();
    let t_long_2 = EncryptedPeerTicket::seal(
        make_node_id(6),
        SuiteId::MlKem1024MlDsa87,
        t_long.signer_vk.clone(),
        &sk3,
        &fkey,
        [0x06; 24],
        &payload_long,
    )
    .unwrap();
    small_store.put_ticket(&t_long_2, now_s).unwrap();
    assert!(small_store.check_invariants());
    // t_short was evicted; t_long and t_long_2 remain
    assert!(small_store.serve_ticket_bytes(&t_short.target_node_id, now_s, 1_000).unwrap().is_none());
    assert!(small_store.serve_ticket_bytes(&t_long.target_node_id, now_s, 1_000).unwrap().is_some());

    // Advancing past t_short expiry and pruning reclaims bytes
    let pruned = store.prune_expired(now_s + 150);
    assert_eq!(pruned, 1);
    assert_eq!(store.len(), 1);
    assert!(store.check_invariants());

    // Ticket exceeding small_store's max_total_bytes returns StoreCapacityExceeded
    assert!(matches!(
        small_store.put_ticket(&t_slh, now_s),
        Err(DhtError::StoreCapacityExceeded)
    ));
    // Serving large ticket exceeding 16 KiB/s bucket returns BandwidthExceeded
    store.put_ticket(&t_slh, now_s).unwrap();
    assert!(matches!(
        store.serve_ticket_bytes(&t_slh.target_node_id, now_s, 1_000),
        Err(DhtError::BandwidthExceeded { .. })
    ));

    // 3. Mobile wake: RFC 8291 + Suite 0x03 UnifiedPushWake & iOS Dual-Friend APNS TTL dedup
    let (rx_ek, rx_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x55; 64]).unwrap();
    let sub = Rfc8291Subscription::generate().unwrap();
    let wake = WakeInnerPayload {
        caller_node_id: make_node_id(77),
        wake_nonce: [0xA5; 16],
        timestamp_secs: now_s,
        caller_reflexive_endpoint: v4(198, 51, 100, 42, 51820),
    };
    let sealed_inner = Suite03SealedWake::seal(&rx_ek, &wake).unwrap();
    assert_eq!(sealed_inner.len(), SUITE03_SEALED_WAKE_LEN);
    let webpush_body = UnifiedPushWake::seal_and_encrypt(
        &rx_ek,
        sub.ua_public_65b(),
        sub.auth_secret(),
        &wake,
    )
    .unwrap();
    assert!(webpush_body.len() > RFC8291_AES128GCM_HEADER_LEN);
    assert_eq!(
        UnifiedPushWake::decrypt_and_unseal(&sub, &rx_dk, &rx_ek, &webpush_body).unwrap(),
        wake
    );
    // Tampering outer RFC 8291 ciphertext must fail authentication
    let mut tampered_body = webpush_body.clone();
    let last_idx = tampered_body.len() - 1;
    tampered_body[last_idx] ^= 0x01;
    assert!(matches!(
        UnifiedPushWake::decrypt_and_unseal(&sub, &rx_dk, &rx_ek, &tampered_body),
        Err(DhtError::WebPushCryptoError(_))
    ));

    // DualFriendApnsWakeBridge rejects identical relays & IosWakeDeduplicator enforces TTL expiry
    assert!(matches!(
        DualFriendApnsWakeBridge::new(make_node_id(1), make_node_id(1)),
        Err(DhtError::InvalidWakeBridge(_))
    ));
    let bridge = DualFriendApnsWakeBridge::new(make_node_id(1), make_node_id(2)).unwrap();
    let [d1, d2] = bridge.mint_blind_wake().unwrap();
    assert_eq!(d1.wake_nonce, d2.wake_nonce);
    let mut dedup = IosWakeDeduplicator::new(2, 60);
    assert_eq!(
        dedup.ingest_wake_nonce(&d1.wake_nonce, now_s),
        WakeArrivalOutcome::WakeTriggered
    );
    assert_eq!(
        dedup.ingest_wake_nonce(&d2.wake_nonce, now_s + 5),
        WakeArrivalOutcome::DuplicateSuppressed
    );
    // After TTL=60s expires (now_s + 61), same nonce triggers fresh wake
    assert_eq!(
        dedup.ingest_wake_nonce(&d1.wake_nonce, now_s + 61),
        WakeArrivalOutcome::WakeTriggered
    );
    // Capacity bound=2 evicts cleanly without exceeding max_entries
    for n in 1..=5u8 {
        let nonce = [n; IOS_BLIND_WAKE_NONCE_LEN];
        assert_eq!(
            dedup.ingest_wake_nonce(&nonce, now_s + 62 + u64::from(n)),
            WakeArrivalOutcome::WakeTriggered
        );
        assert!(dedup.len() <= 2);
    }
}

#[test]
fn quorum_vrf_beacon_verification_and_disjoint_lookup_eclipse_resistance() {
    let now_s = 1_760_000_000u64;
    let epoch = quorum_epoch_24h(now_s);
    assert_eq!(epoch, now_s / QUORUM_EPOCH_SECS);

    let mut subs: Vec<QuorumVrfSubmission> = (1..=QUORUM_TOP_PEERS as u8)
        .map(|i| {
            let kp = EcvrfKeypair::from_device_master_seed(&[i; 32]);
            QuorumVrfSubmission::prove(make_node_id(u64::from(i)), &kp, epoch).unwrap()
        })
        .collect();

    // Insufficient peers (< 8) rejected
    assert!(matches!(
        verify_and_compute_quorum_beacon(epoch, &subs[..7]),
        Err(DhtError::QuorumVrfInsufficientPeers { got: 7, required: 8 })
    ));

    let beacon_fwd = verify_and_compute_quorum_beacon(epoch, &subs).unwrap();
    // Order independence across submissions
    let mut rev_subs = subs.clone();
    rev_subs.reverse();
    assert_eq!(verify_and_compute_quorum_beacon(epoch, &rev_subs).unwrap(), beacon_fwd);

    // Duplicate peer_node_id rejected
    let mut dup_node = subs.clone();
    dup_node[7].peer_node_id = dup_node[0].peer_node_id;
    assert!(matches!(
        verify_and_compute_quorum_beacon(epoch, &dup_node),
        Err(DhtError::QuorumVrfInvalidProof("duplicate peer_node_id"))
    ));

    // Duplicate vrf_pk rejected
    let mut dup_pk = subs.clone();
    dup_pk[7].vrf_pk = dup_pk[0].vrf_pk;
    assert!(matches!(
        verify_and_compute_quorum_beacon(epoch, &dup_pk),
        Err(DhtError::QuorumVrfInvalidProof("duplicate vrf_pk"))
    ));

    // Wrong epoch rejected
    assert!(matches!(
        verify_and_compute_quorum_beacon(epoch + 1, &subs),
        Err(DhtError::QuorumVrfInvalidProof("epoch mismatch"))
    ));

    // Tampered ECVRF proof rejected
    subs[0].proof_pi[0] ^= 0xFF;
    assert!(verify_and_compute_quorum_beacon(epoch, &subs).is_err());

    // Root election gates: must be attested AND uptime >= 72h
    let c_unattested = RootCandidate {
        node_id: NodeId(beacon_fwd),
        is_attested: false,
        uptime_secs: MIN_ROOT_UPTIME_SECS + 10_000,
    };
    let c_short_uptime = RootCandidate {
        node_id: NodeId(beacon_fwd),
        is_attested: true,
        uptime_secs: MIN_ROOT_UPTIME_SECS - 1,
    };
    assert!(matches!(
        elect_quorum_root(&beacon_fwd, &[c_unattested, c_short_uptime]),
        Err(DhtError::QuorumVrfNoEligibleRoot)
    ));
    let c_eligible_far = RootCandidate {
        node_id: NodeId([beacon_fwd[0] ^ 0xFF; 32]),
        is_attested: true,
        uptime_secs: MIN_ROOT_UPTIME_SECS,
    };
    let mut near_id = beacon_fwd;
    near_id[31] ^= 0x01;
    let c_eligible_near = RootCandidate {
        node_id: NodeId(near_id),
        is_attested: true,
        uptime_secs: MIN_ROOT_UPTIME_SECS,
    };
    assert_eq!(
        elect_quorum_root(
            &beacon_fwd,
            &[c_unattested, c_short_uptime, c_eligible_far, c_eligible_near]
        )
        .unwrap(),
        c_eligible_near
    );

    // DisjointLookupCoordinator: 3 strictly node- and prefix-disjoint walks bypass eclipse poison
    let (h_m, r_m) = DisjointLookupCoordinator::recommended_lookup_budget(1_000_000);
    assert_eq!((h_m, r_m), (20, 60));
    let target = make_node_id(888);
    let sybil_seed = PeerContact::new(make_node_id(901), v4(198, 18, 1, 1, 7000), now_s);
    let sybil_same_prefix = PeerContact::new(make_node_id(902), v4(198, 18, 1, 2, 7000), now_s);
    let target_contact = PeerContact::new(target, v4(203, 0, 113, 99, 7000), now_s);
    let seeds = vec![
        sybil_seed.clone(),
        PeerContact::new(make_node_id(10), v4(192, 0, 2, 10, 7000), now_s),
        PeerContact::new(make_node_id(11), v4(198, 51, 100, 11, 7000), now_s),
        PeerContact::new(make_node_id(12), v4(203, 0, 114, 12, 7000), now_s),
    ];
    let mut coord = DisjointLookupCoordinator::new(target, seeds);
    assert!(matches!(
        coord.try_enqueue_for_walk(D_DISJOINT_WALKS, sybil_same_prefix.clone()),
        Err(DhtError::WalkInvalidBranch(3))
    ));
    let res = coord.run_iterative_lookup(8, |hop, _| {
        if hop.node_id == sybil_seed.node_id {
            LookupResponse {
                closer_peers: vec![sybil_same_prefix.clone()],
                ticket_bytes: None,
                responsive: true,
            }
        } else if hop.node_id == target {
            LookupResponse {
                closer_peers: vec![],
                ticket_bytes: Some(b"valid-ticket".to_vec()),
                responsive: true,
            }
        } else {
            LookupResponse {
                closer_peers: vec![target_contact.clone()],
                ticket_bytes: None,
                responsive: true,
            }
        }
    });
    assert_eq!(res.found_ticket_bytes.as_deref(), Some(b"valid-ticket".as_slice()));
    for (a, walk_a) in res.walk_paths.iter().enumerate() {
        let pa: HashSet<SubnetPrefix> = walk_a.iter().map(|p| p.prefix).collect();
        for walk_b in res.walk_paths.iter().skip(a + 1) {
            let pb: HashSet<SubnetPrefix> = walk_b.iter().map(|p| p.prefix).collect();
            assert!(pa.is_disjoint(&pb));
        }
    }
}

#[test]
fn disjoint_walk_caps_lyapunov_descent_pow_admission_and_ticket_semilattice_absorption() {
    use mycelium_dht::{
        MAX_WALK_FRONTIER, MAX_WALK_PATH_LEN, MAX_WALK_RPC_BUDGET, MAX_WALK_VISITED_NODES,
        MAX_WALK_VISITED_PREFIXES,
    };

    assert_eq!(MAX_WALK_VISITED_NODES, 512);
    assert_eq!(MAX_WALK_VISITED_PREFIXES, 512);
    assert_eq!(MAX_WALK_FRONTIER, 64);
    assert_eq!(MAX_WALK_PATH_LEN, 30);
    assert_eq!(MAX_WALK_RPC_BUDGET, 90);

    // 1. Walk frontier 64-entry cap retains strictly closer XOR contacts & visited_nodes caps at 512.
    let target = NodeId([0u8; 32]);
    let mut coord = DisjointLookupCoordinator::new(target, Vec::new());
    assert_eq!(coord.remaining_rpc_budget(), MAX_WALK_RPC_BUDGET);

    // Enqueue 64 contacts into walk 0 with medium XOR distance (byte 0 = 0x40..0x7F).
    for i in 0..64u8 {
        let mut id = [0u8; 32];
        id[0] = 0x40 + i;
        let peer = PeerContact::new(NodeId(id), v4(11, 0, i, 1, 7000), 1_000);
        assert!(coord.try_enqueue_for_walk(0, peer).unwrap());
    }
    assert_eq!(coord.walk_frontier(0).len(), MAX_WALK_FRONTIER);
    let visited_after_64 = coord.visited_nodes().len();
    assert_eq!(visited_after_64, 64);

    // A farther 65th candidate (byte 0 = 0xFE > 0x7F) is rejected without polluting visited_nodes.
    let mut far_id = [0u8; 32];
    far_id[0] = 0xFE;
    let far_peer = PeerContact::new(NodeId(far_id), v4(11, 1, 1, 1, 7000), 1_000);
    assert!(!coord.try_enqueue_for_walk(0, far_peer).unwrap());
    assert_eq!(coord.visited_nodes().len(), visited_after_64);
    assert_eq!(coord.walk_frontier(0).len(), MAX_WALK_FRONTIER);

    // A strictly closer 65th candidate (byte 0 = 0x01 < 0x7F) evicts the farthest entry (0x7F).
    let mut close_id = [0u8; 32];
    close_id[0] = 0x01;
    let close_peer = PeerContact::new(NodeId(close_id), v4(11, 1, 2, 1, 7000), 1_000);
    assert!(coord.try_enqueue_for_walk(0, close_peer).unwrap());
    assert_eq!(coord.walk_frontier(0).len(), MAX_WALK_FRONTIER);
    assert!(coord.walk_frontier(0).iter().any(|p| p.node_id == NodeId(close_id)));
    let mut evicted_farthest = [0u8; 32];
    evicted_farthest[0] = 0x7F;
    assert!(!coord.walk_frontier(0).iter().any(|p| p.node_id == NodeId(evicted_farthest)));

    // Law IV closer-hop gate rejects non-closer response candidates.
    let mut hop_id = [0u8; 32];
    hop_id[0] = 0x10;
    let mut non_closer_id = [0u8; 32];
    non_closer_id[0] = 0x20;
    assert!(
        !coord
            .try_enqueue_closer_hop_for_walk(
                1,
                &NodeId(hop_id),
                PeerContact::new(NodeId(non_closer_id), v4(12, 1, 1, 1, 7000), 1_000),
            )
            .unwrap()
    );

    // Fill visited_nodes up to 512 and verify 513th distinct node/prefix is rejected.
    let mut cap_coord = DisjointLookupCoordinator::new(target, Vec::new());
    for idx in 0..560u16 {
        let mut id = [0u8; 32];
        // Decreasing distance so full frontiers keep accepting closer peers up to visited_nodes == 512.
        let dist = 1_000u16 - idx;
        id[0..2].copy_from_slice(&dist.to_be_bytes());
        let p = PeerContact::new(
            NodeId(id),
            v4(20 + (idx >> 8) as u8, (idx & 0xFF) as u8, 1, 1, 7000),
            1_000,
        );
        let _ = cap_coord.try_enqueue_for_walk((idx as usize) % D_DISJOINT_WALKS, p);
    }
    assert_eq!(cap_coord.visited_nodes().len(), MAX_WALK_VISITED_NODES);
    assert_eq!(cap_coord.visited_prefixes().len(), MAX_WALK_VISITED_PREFIXES);

    let mut rpcs_emitted = 0usize;
    let cap_res = cap_coord.run_iterative_lookup(200, |_hop, _| {
        rpcs_emitted += 1;
        LookupResponse {
            closer_peers: Vec::new(),
            ticket_bytes: None,
            responsive: true,
        }
    });
    assert!(rpcs_emitted <= usize::from(MAX_WALK_RPC_BUDGET));
    assert!(cap_res.walk_paths.iter().all(|p| p.len() <= MAX_WALK_PATH_LEN));

    // 2. RoutingTable VerifiedPoWNodeIdWitness gate via admit_peer_with_proof.
    let mut rt = RoutingTable::new(NodeId([0xAA; 32]));
    let fast_params = SkademliaPuzzleParams::new(6, 6);
    let valid_proof = SkademliaIdentityProof::mine(b"pow-peer-key-1".to_vec(), fast_params);
    let valid_contact = PeerContact::new(valid_proof.node_id, v4(198, 51, 100, 7, 51820), 2_000);
    assert_eq!(
        rt.admit_peer_with_proof(valid_contact, &valid_proof, fast_params)
            .unwrap(),
        AdmitOutcome::Admitted
    );
    assert!(rt.check_invariants());
    let mismatched_contact = PeerContact::new(make_node_id(777), v4(203, 0, 113, 7, 51820), 2_000);
    assert!(matches!(
        rt.admit_peer_with_proof(mismatched_contact, &valid_proof, fast_params),
        Err(DhtError::StaticPuzzleFailed { .. })
    ));

    // 3. BoundedTicketStore (same_root, hlc) join-semilattice with zero-delta absorption.
    let (vk_owner, sk_owner) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x61; 64]).unwrap();
    let (vk_other, sk_other) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x62; 64]).unwrap();
    let fkey = [0x42u8; 32];
    let now_s = 1_760_000_500u64;
    let target_peer = make_node_id(505);

    let t_v2 = EncryptedPeerTicket::seal(
        target_peer,
        SuiteId::MlKem1024MlDsa87,
        vk_owner.clone(),
        &sk_owner,
        &fkey,
        [0x12; 24],
        &TicketEndpointPayload {
            endpoints: vec![v4(203, 0, 113, 10, 4433)],
            reflexive_v4: Some(v4(203, 0, 113, 10, 4433)),
            reflexive_v6: None,
            issued_at_secs: now_s,
            expires_at_secs: now_s + 600,
        },
    )
    .unwrap();

    // Stale ticket (issued_at_secs = now_s - 20 < now_s) with MORE endpoints (larger byte size)
    let t_stale_larger = EncryptedPeerTicket::seal(
        target_peer,
        SuiteId::MlKem1024MlDsa87,
        vk_owner.clone(),
        &sk_owner,
        &fkey,
        [0x11; 24],
        &TicketEndpointPayload {
            endpoints: vec![
                v4(203, 0, 113, 11, 4433),
                v4(203, 0, 113, 12, 4433),
                v4(203, 0, 113, 13, 4433),
                v4(203, 0, 113, 14, 4433),
            ],
            reflexive_v4: Some(v4(203, 0, 113, 11, 4433)),
            reflexive_v6: None,
            issued_at_secs: now_s - 20,
            expires_at_secs: now_s + 1_200,
        },
    )
    .unwrap();

    let mut store = BoundedTicketStore::new(1_000);
    store.put_ticket(&t_v2, now_s).unwrap();
    let bytes_after_v2 = store.total_bytes();
    assert_eq!(store.len(), 1);

    // Duplicate replay of t_v2 -> absorbed with exact zero byte-delta.
    store.put_ticket(&t_v2, now_s).unwrap();
    assert_eq!(store.total_bytes(), bytes_after_v2);
    assert_eq!(store.len(), 1);

    // Stale larger lease from same root -> absorbed with exact zero byte-delta; t_v2 remains stored.
    store.put_ticket(&t_stale_larger, now_s).unwrap();
    assert_eq!(store.total_bytes(), bytes_after_v2);
    let served = store.serve_ticket_bytes(&target_peer, now_s, 1_000).unwrap().unwrap();
    assert_eq!(served, t_v2.to_bytes().unwrap());

    // Cross-root overwrite attempt against live lease -> rejected with zero byte-delta.
    let t_hijack = EncryptedPeerTicket::seal(
        target_peer,
        SuiteId::MlKem1024MlDsa87,
        vk_other,
        &sk_other,
        &fkey,
        [0x19; 24],
        &TicketEndpointPayload {
            endpoints: vec![v4(198, 51, 100, 99, 4433)],
            reflexive_v4: None,
            reflexive_v6: None,
            issued_at_secs: now_s + 10,
            expires_at_secs: now_s + 3_600,
        },
    )
    .unwrap();
    assert!(matches!(
        store.put_ticket(&t_hijack, now_s + 10),
        Err(DhtError::TicketUnauthenticated(_))
    ));
    assert_eq!(store.total_bytes(), bytes_after_v2);

    // Strictly newer HLC lease from same root -> advances semilattice cleanly.
    let t_v3 = EncryptedPeerTicket::seal(
        target_peer,
        SuiteId::MlKem1024MlDsa87,
        vk_owner,
        &sk_owner,
        &fkey,
        [0x13; 24],
        &TicketEndpointPayload {
            endpoints: vec![v4(203, 0, 113, 99, 4433), v4(203, 0, 113, 100, 4433)],
            reflexive_v4: Some(v4(203, 0, 113, 99, 4433)),
            reflexive_v6: None,
            issued_at_secs: now_s + 5,
            expires_at_secs: now_s + 1_800,
        },
    )
    .unwrap();
    store.put_ticket(&t_v3, now_s + 5).unwrap();
    assert!(store.check_invariants());
    assert_eq!(store.len(), 1);
    let served_v3 = store
        .serve_ticket_bytes(&target_peer, now_s + 5, 5_000)
        .unwrap()
        .unwrap();
    assert_eq!(served_v3, t_v3.to_bytes().unwrap());
}
