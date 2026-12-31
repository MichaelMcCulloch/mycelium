#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]
//! Layer 2 (`mycelium-dht`): Hardened 256-Bit S/Kademlia Overlay, Neighbor-Chained

pub mod error;
pub mod mobile_wake;
pub mod quorum_vrf;
pub mod skademlia;
pub mod ticket_store;
pub mod verified_dht;

/// Crate semantic version from Cargo package metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use error::DhtError;
pub use mobile_wake::{
    ApnsWakeDispatch, DualFriendApnsWakeBridge, IOS_BLIND_WAKE_NONCE_LEN, IosWakeDeduplicator,
    RFC8291_AES128GCM_HEADER_LEN, RFC8291_AUTH_SECRET_LEN, RFC8291_DEFAULT_RS,
    RFC8291_P256_UNCOMPRESSED_LEN, RFC8291_SALT_LEN, Rfc8291Subscription, SUITE03_KEM_CT_LEN,
    SUITE03_SEALED_WAKE_LEN, Suite03SealedWake, UnifiedPushWake, WAKE_INNER_ENVELOPE_LEN,
    WAKE_INNER_PLAINTEXT_LEN, WakeArrivalOutcome, WakeInnerPayload, rfc8291_decrypt,
    rfc8291_encrypt, rfc8291_encrypt_with_ephemeral,
};
pub use quorum_vrf::{
    MIN_ROOT_UPTIME_SECS, QUORUM_EPOCH_SECS, QUORUM_TOP_PEERS, QuorumVrfSubmission, RootCandidate,
    elect_quorum_root, quorum_epoch_24h, quorum_epoch_alpha, verify_and_compute_quorum_beacon,
};
pub use skademlia::{
    ALPHA, AdmitOutcome, C1_STATIC_BITS, C2_DYNAMIC_BITS, D_DISJOINT_WALKS,
    DisjointLookupCoordinator, DisjointLookupResult, EPOCH_HOUR_SECS, K_BUCKET, KBucket,
    LookupResponse, MAX_PREFIX_GLOBAL, MAX_PREFIX_PER_BUCKET, MAX_ROUTING_TABLE_PEERS,
    MAX_WALK_FRONTIER, MAX_WALK_PATH_LEN, MAX_WALK_RPC_BUDGET, MAX_WALK_VISITED_NODES,
    MAX_WALK_VISITED_PREFIXES, NODE_ID_LEN, NUM_BUCKETS, NodeId, PeerContact, RoutingTable,
    S_SIBLINGS, SIBLING_LIST_APP_CTX, SYBIL_WORK_LEADING_ZEROS, SignedSiblingList,
    SkademliaIdentityProof, SkademliaPuzzleParams, SubnetPrefix, SybilWorkHeartbeat, XorDistance,
    canonical_neighbor_merkle_root, compute_sybil_work_hash, epoch_from_unix_secs,
    leading_zeros_256, mine_sybil_work_heartbeat, verify_sybil_work_heartbeat,
};
pub use ticket_store::{
    BandwidthLimiter, BoundedTicketStore, EncryptedPeerTicket, MAX_DHT_BANDWIDTH_BPS,
    MAX_TICKET_BYTES, MAX_TICKET_STORE_BYTES, TICKET_SIG_APP_CTX, TicketEndpointPayload,
};

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    #[kani::proof]
    fn prove_subnet_prefix_extraction_bit_exactness() {
        let v4_octets: [u8; 4] = kani::any();
        let ip_v4 = IpAddr::V4(Ipv4Addr::from(v4_octets));
        let p_v4 = SubnetPrefix::from_ip(ip_v4);
        assert_eq!(p_v4, SubnetPrefix::V4([v4_octets[0], v4_octets[1], v4_octets[2]]));
        let mapped = Ipv4Addr::from(v4_octets).to_ipv6_mapped();
        let p_mapped = SubnetPrefix::from_ip(IpAddr::V6(mapped));
        assert_eq!(p_mapped, p_v4);
        let other_v4: [u8; 4] = kani::any();
        let p_other_v4 = SubnetPrefix::from_ip(IpAddr::V4(Ipv4Addr::from(other_v4)));
        if [v4_octets[0], v4_octets[1], v4_octets[2]] != [other_v4[0], other_v4[1], other_v4[2]] {
            assert_ne!(p_v4.as_u64_key(), p_other_v4.as_u64_key());
        } else {
            assert_eq!(p_v4.as_u64_key(), p_other_v4.as_u64_key());
        }
        let v6_octets: [u8; 16] = kani::any();
        let ip6 = Ipv6Addr::from(v6_octets);
        kani::assume(ip6.to_ipv4_mapped().is_none());
        let p_v6 = SubnetPrefix::from_ip(IpAddr::V6(ip6));
        assert_eq!(p_v6, SubnetPrefix::V6([ v6_octets[0], v6_octets[1], v6_octets[2], v6_octets[3],
            v6_octets[4], v6_octets[5], ]));
        assert_ne!(p_v4.as_u64_key(), p_v6.as_u64_key());
        kani::cover!(v4_octets[0] == 192 && v4_octets[3] != other_v4[3]);
    }
    #[kani::proof]
    fn prove_ticket_store_and_bandwidth_hard_bounds() {
        let req_store_cap: usize = kani::any();
        let req_ticket_cap: usize = kani::any();
        let req_bps: usize = kani::any();
        let t0: u64 = kani::any();
        let store = BoundedTicketStore::with_limits(req_store_cap, req_ticket_cap, req_bps, t0);
        assert!(store.max_total_bytes() <= MAX_TICKET_STORE_BYTES);
        assert!(store.total_bytes() == 0);
        assert!(store.bandwidth_limiter().capacity_bytes() <= MAX_DHT_BANDWIDTH_BPS);
        assert!(store.check_invariants());
        let mut limiter = BandwidthLimiter::with_rate(req_bps, t0);
        assert!(limiter.capacity_bytes() <= MAX_DHT_BANDWIDTH_BPS);
        let b1: usize = kani::any();
        let b2: usize = kani::any();
        let t1: u64 = kani::any();
        kani::assume(t1 >= t0 && t1 - t0 <= 10_000);
        let r1 = limiter.try_consume(b1, t0);
        if r1.is_ok() {
            assert!(b1 <= MAX_DHT_BANDWIDTH_BPS);
            assert!(limiter.available_bytes() <= limiter.capacity_bytes());
        }
        let r2 = limiter.try_consume(b2, t1);
        if r2.is_ok() {
            assert!(b2 <= MAX_DHT_BANDWIDTH_BPS);
            assert!(limiter.available_bytes() <= limiter.capacity_bytes());
        }
        let mut oversized = [0u8; MAX_TICKET_BYTES + 1];
        oversized[0] = 0xA0;
        assert!(matches!(EncryptedPeerTicket::from_bytes(&oversized),
            Err(DhtError::TicketTooLarge { .. })
        ));
        kani::cover!(r1.is_ok() && r2.is_err());
    }
    #[kani::proof]
    fn prove_xor_distance_strict_total_order_and_metric() {
        let a_bytes: [u8; 32] = kani::any();
        let b_bytes: [u8; 32] = kani::any();
        let c_bytes: [u8; 32] = kani::any();
        let beacon_bytes: [u8; 32] = kani::any();
        let a = NodeId(a_bytes);
        let b = NodeId(b_bytes);
        let c = NodeId(c_bytes);
        let beacon = NodeId(beacon_bytes);
        assert_eq!(a.xor_distance(&a), XorDistance([0u8; 32]));
        assert_eq!(a.bucket_index(&a), None);
        assert_eq!(a.xor_distance(&b), b.xor_distance(&a));
        let da = a.xor_distance(&beacon);
        let db = b.xor_distance(&beacon);
        let dc = c.xor_distance(&beacon);
        if a != b {
            assert_ne!(da, db);
            let idx = a.bucket_index(&b);
            assert!(idx.is_some());
            assert!(idx.unwrap() < NUM_BUCKETS);
        }
        if da <= db && db <= da {
            assert_eq!(da, db);
            assert_eq!(a, b);
        }
        if da < db && db < dc { assert!(da < dc); }
        kani::cover!(a != b && da < db);
    }
    #[kani::proof]
    fn prove_leading_zeros_256_exactness() {
        let bytes: [u8; 32] = kani::any();
        let lz = leading_zeros_256(&bytes);
        assert!(lz <= 256);
        let mut expected: u16 = 0;
        let mut idx = 0usize;
        let mut found_one = false;
        while idx < 32 {
            let byte = bytes[idx];
            let mut bit = 7i32;
            while bit >= 0 {
                if ((byte >> (bit as u32)) & 1) == 1 {
                    found_one = true;
                    break;
                }
                expected += 1;
                bit -= 1;
            }
            if found_one { break; }
            idx += 1;
        }
        assert_eq!(lz, expected);
        if bytes == [0u8; 32] { assert_eq!(lz, 256); }
        if (bytes[0] & 0x80) != 0 { assert_eq!(lz, 0); }
        kani::cover!(lz == 18);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mycelium_crypto::{CryptoSubstrate, EcvrfKeypair, Suite01TicketSlh128f, Suite03MlKem1024MlDsa87, SuiteId};
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    fn make_node_id(tag: u8) -> NodeId {
        NodeId(*blake3::hash(&[b"node-tag:", &[tag][..]].concat()).as_bytes())
    }
    fn v4(o0: u8, o1: u8, o2: u8, host: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(o0, o1, o2, host)), port)
    }
    fn v6(p0: u16, p1: u16, p2: u16, host: u16, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(p0, p1, p2, 0, 0, 0, 0, host)), port)
    }
    #[test]
    fn skademlia_puzzles_sybilcontrol_routing_and_disjoint_lookup_e2e() {
        assert!(!CRATE_VERSION.is_empty());
        let prod_proof = SkademliaIdentityProof::mine(b"mycelium-v1-prod-pk-ed25519-mldsa87".to_vec(), SkademliaPuzzleParams::PRODUCTION);
        prod_proof.verify(SkademliaPuzzleParams::PRODUCTION).unwrap();
        let epoch_h = epoch_from_unix_secs(1_760_000_000);
        let chal = vec![*blake3::hash(b"n1").as_bytes(), *blake3::hash(b"n2").as_bytes()];
        let hb = mine_sybil_work_heartbeat(make_node_id(42), epoch_h, &chal, SYBIL_WORK_LEADING_ZEROS).unwrap();
        let mut rev = chal.clone();
        rev.reverse();
        verify_sybil_work_heartbeat(&hb, epoch_h, &rev, SYBIL_WORK_LEADING_ZEROS).unwrap();
        assert!(matches!(verify_sybil_work_heartbeat(&hb, epoch_h + 1, &chal, SYBIL_WORK_LEADING_ZEROS), Err(DhtError::SybilBindingMismatch(_))));
        let mut rt = RoutingTable::new(NodeId([0u8; 32]));
        let bucket255 = |seq: u16| { let mut id = [0u8; 32]; id[0] = 0x80; id[30..32].copy_from_slice(&seq.to_be_bytes()); NodeId(id) };
        for i in 0..K_BUCKET {
            assert_eq!(rt.admit_peer(PeerContact::new(bucket255(i as u16), v4(198, 51, i as u8, 10, 4000), 1_000)), AdmitOutcome::Admitted);
        }
        assert_ne!(rt.admit_peer(PeerContact::new(bucket255(999), v4(203, 0, 1, 55, 4000), 2_000)), AdmitOutcome::Admitted);
        assert!(rt.check_invariants());
        let target = make_node_id(250);
        let mut all_nodes: Vec<PeerContact> = (1..=30u8).map(|i| PeerContact::new(if i == 30 { target } else { make_node_id(i) }, v4(192, 0, i, 10, 7000 + u16::from(i)), 1_000)).collect();
        let mut sorted = all_nodes.clone();
        sorted.sort_by_key(|p| p.node_id.xor_distance(&target));
        let closest_3: Vec<PeerContact> = sorted.into_iter().take(3).collect();
        let table: HashMap<NodeId, Vec<PeerContact>> = all_nodes.iter().map(|n| (n.node_id, closest_3.clone())).collect();
        let poison = PeerContact::new(make_node_id(201), v4(198, 18, 1, 1, 8001), 1_000);
        let poison2 = PeerContact::new(make_node_id(202), v4(192, 0, 2, 99, 8002), 1_000);
        let mut seeds = vec![poison.clone()];
        seeds.extend(all_nodes.drain(..8));
        let res = DisjointLookupCoordinator::new(target, seeds).run_iterative_lookup(10, |hop, _| {
            if hop.node_id == poison.node_id { return LookupResponse { closer_peers: vec![poison2.clone()], ticket_bytes: None, responsive: true }; }
            if hop.node_id == target { return LookupResponse { closer_peers: vec![], ticket_bytes: Some(b"ok-ticket".to_vec()), responsive: true }; }
            LookupResponse { closer_peers: table.get(&hop.node_id).cloned().unwrap_or_default(), ticket_bytes: None, responsive: true }
        });
        assert_eq!(res.found_ticket_bytes, Some(b"ok-ticket".to_vec()));
        for w_a in 0..D_DISJOINT_WALKS {
            let p_a: HashSet<SubnetPrefix> = res.walk_paths[w_a].iter().map(|p| p.prefix).collect();
            for walk_b in res.walk_paths.iter().skip(w_a + 1) {
                let p_b: HashSet<SubnetPrefix> = walk_b.iter().map(|p| p.prefix).collect();
                assert!(p_a.is_disjoint(&p_b));
            }
        }
    }
    #[test]
    fn dht_tickets_quorum_vrf_siblings_and_mobile_wake_e2e() {
        let now = 1_760_000_000u64;
        let fkey = [0x77u8; 32];
        let payload = TicketEndpointPayload { endpoints: vec![v4(203, 0, 113, 5, 4433), v6(0x2001, 0x0db8, 0x1111, 5, 4433)],
            reflexive_v4: Some(v4(203, 0, 113, 5, 4433)), reflexive_v6: None,
            issued_at_secs: now, expires_at_secs: now + 3_600, };
        let (vk3, sk3) = Suite03MlKem1024MlDsa87.sig_keygen(&[0x13u8; 64]).unwrap();
        let (vk1, sk1) = Suite01TicketSlh128f.sig_keygen(&[0x11u8; 64]).unwrap();
        let t3 = EncryptedPeerTicket::seal(make_node_id(10), SuiteId::MlKem1024MlDsa87, vk3.clone(), &sk3, &fkey, [0x11; 24], &payload).unwrap();
        let t1 = EncryptedPeerTicket::seal(make_node_id(11), SuiteId::Frodo1344SlhSha2, vk1, &sk1, &fkey, [0x22; 24], &payload).unwrap();
        assert_eq!(t3.decrypt_endpoints(&fkey, now).unwrap(), payload);
        assert!(t1.to_bytes().unwrap().len() <= MAX_TICKET_BYTES);
        let mut store = BoundedTicketStore::with_limits(MAX_TICKET_BYTES, MAX_TICKET_BYTES, MAX_DHT_BANDWIDTH_BPS, 1_000);
        store.put_ticket(&t3, now).unwrap();
        store.put_ticket(&t1, now).unwrap();
        assert!(store.total_bytes() <= MAX_TICKET_BYTES && store.check_invariants());
        assert!(matches!(store.serve_ticket_bytes(&t1.target_node_id, now, 1_000), Err(DhtError::BandwidthExceeded { .. })));
        SignedSiblingList::sign(make_node_id(1), now, (2..10).map(make_node_id).collect(), SuiteId::MlKem1024MlDsa87, vk3, &sk3).unwrap().verify().unwrap();
        let epoch_24h = quorum_epoch_24h(now);
        let subs: Vec<_> = (1..=8u8).map(|i| QuorumVrfSubmission::prove(make_node_id(i), &EcvrfKeypair::from_device_master_seed(&[i; 32]), epoch_24h).unwrap()).collect();
        let beacon = verify_and_compute_quorum_beacon(epoch_24h, &subs).unwrap();
        let bad_c = RootCandidate { node_id: NodeId(beacon), is_attested: false, uptime_secs: 100 * 3_600 };
        let good_c = RootCandidate { node_id: NodeId([beacon[0] ^ 0xFF; 32]), is_attested: true, uptime_secs: 72 * 3_600 };
        assert_eq!(elect_quorum_root(&beacon, &[bad_c, good_c]).unwrap(), good_c);
        let (rx_ek, rx_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x55u8; 64]).unwrap();
        let sub = Rfc8291Subscription::generate().unwrap();
        let wake = WakeInnerPayload { caller_node_id: make_node_id(77), wake_nonce: [0xA5; 16], timestamp_secs: now, caller_reflexive_endpoint: v4(198, 51, 100, 42, 51820) };
        let body = UnifiedPushWake::seal_and_encrypt(&rx_ek, sub.ua_public_65b(), sub.auth_secret(), &wake).unwrap();
        assert_eq!(UnifiedPushWake::decrypt_and_unseal(&sub, &rx_dk, &rx_ek, &body).unwrap(), wake);
        let bridge = DualFriendApnsWakeBridge::new(make_node_id(101), make_node_id(102)).unwrap();
        let [da, db] = bridge.mint_blind_wake().unwrap();
        let mut dedup = IosWakeDeduplicator::default();
        assert_eq!(dedup.ingest_wake_nonce(&da.wake_nonce, now), WakeArrivalOutcome::WakeTriggered);
        assert_eq!(dedup.ingest_wake_nonce(&db.wake_nonce, now + 2), WakeArrivalOutcome::DuplicateSuppressed);
    }
}
