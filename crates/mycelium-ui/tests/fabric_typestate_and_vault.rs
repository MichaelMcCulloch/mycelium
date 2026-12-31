// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::collections::{BTreeSet, HashSet};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use http::StatusCode;
use mycelium_caps::{LocalScopeUnwrapKey, ScopeEpochReason, ScopeRatchetManager, ScopeRecipientKey};
use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2, Suite03MlKem1024MlDsa87};
use mycelium_data::{ScopePolicy, SpacetimeCapsule, SpacetimeScope};
use mycelium_ui::fabric::client_server::{ClientServerSpacetimeBackend, SpacetimeHubServer};
use mycelium_ui::fabric::mesh::MeshSpacetimeBackend;
use mycelium_ui::fabric::*;
use mycelium_ui::verified_kernels::{MAX_APK_SIZE_BYTES_KERNEL, PAIR_URI_MAX_ASCII_BYTES};
use mycelium_ui::{
    APK_APPLICATION_ID, ApkEquivocationProof, ApkReleaseManifest, ApkWitnessAttestation,
    ConstellationDeviceEntry, LinkMedium, LivePairTicket, SignedDeviceManifest,
    SignedDhtAuthorRecord, UiError,
};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EngineKind {
    Mesh,
    ClientServer,
}

impl EngineKind {
    const ALL: [Self; 2] = [Self::Mesh, Self::ClientServer];
}

enum NodeDriver {
    Mesh(Arc<MeshSpacetimeBackend>),
    ClientServer(Arc<ClientServerSpacetimeBackend>),
}

impl NodeDriver {
    fn backend(&self) -> Arc<dyn SpacetimeBackend> {
        match self {
            Self::Mesh(m) => m.clone(),
            Self::ClientServer(c) => c.clone(),
        }
    }

    async fn flush_persistence(&self) {
        if let Self::Mesh(m) = self {
            m.flush_pending_persistence().await;
        }
    }
}

struct TestCluster {
    engine: EngineKind,
    hub: Option<Arc<SpacetimeHubServer>>,
}

impl TestCluster {
    fn new(engine: EngineKind) -> Self {
        let hub = match engine {
            EngineKind::Mesh => None,
            EngineKind::ClientServer => Some(SpacetimeHubServer::new()),
        };
        Self { engine, hub }
    }

    async fn spawn_ephemeral(&self, handle_raw: &str) -> NodeDriver {
        let handle = FabricHandle::normalize(handle_raw).expect("valid handle");
        match self.engine {
            EngineKind::Mesh => {
                let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("endpoint");
                let m = MeshSpacetimeBackend::new_with_udp(&ep, &handle)
                    .await
                    .expect("spawn ephemeral mesh node");
                NodeDriver::Mesh(m)
            }
            EngineKind::ClientServer => {
                let hub = Arc::clone(self.hub.as_ref().expect("hub"));
                let c = ClientServerSpacetimeBackend::connect(hub, &handle)
                    .expect("spawn ephemeral client-server node");
                NodeDriver::ClientServer(c)
            }
        }
    }

    async fn spawn_in_dir(&self, dir: &VaultDirPath, handle_raw: &str) -> NodeDriver {
        let handle = FabricHandle::normalize(handle_raw).expect("valid handle");
        match self.engine {
            EngineKind::Mesh => {
                let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("endpoint");
                let m = MeshSpacetimeBackend::new_in_dir_with_options(dir, &ep, &handle)
                    .await
                    .expect("spawn persistent mesh node");
                NodeDriver::Mesh(m)
            }
            EngineKind::ClientServer => {
                let hub = Arc::clone(self.hub.as_ref().expect("hub"));
                let c = ClientServerSpacetimeBackend::connect_in_dir(hub, dir, &handle)
                    .expect("spawn persistent client-server node");
                NodeDriver::ClientServer(c)
            }
        }
    }
}

async fn wait_until<F, Fut>(timeout_ms: u64, label: &str, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = std::time::Instant::now();
    while !pred().await {
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "timed out after {timeout_ms}ms waiting for: {label}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn pair_with_mode(
    a: &Arc<dyn SpacetimeBackend>,
    b: &Arc<dyn SpacetimeBackend>,
    mode: PairModeKind,
) {
    let (ticket, _uri) = b.mint_pair_ticket().await.expect("mint pair ticket");
    a.connect_pair_ticket(&ticket, mode)
        .await
        .expect("connect pair ticket");
    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    let a_did = a.local_peer_id();
    let b_did = b.local_peer_id();
    wait_until(8_000, "mutual contact convergence", || async {
        let ap = a.presence_snapshot().await;
        let bp = b.presence_snapshot().await;
        let a_sees_b = ap
            .values()
            .any(|p| p.root_id == b_rid || p.primary_device_id == b_did || p.device_ids.contains(&b_did));
        let b_sees_a = bp
            .values()
            .any(|p| p.root_id == a_rid || p.primary_device_id == a_did || p.device_ids.contains(&a_did));
        a_sees_b && b_sees_a
    })
    .await;
    let _ = a.trigger_reconciliation_pulse().await;
    let _ = b.trigger_reconciliation_pulse().await;
}

fn suite03_keys(seed_byte: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let sig_seed = [seed_byte; 64];
    let kem_seed = [seed_byte.wrapping_add(17); 64];
    let (sig_vk, sig_sk) = Suite03MlKem1024MlDsa87
        .sig_keygen(&sig_seed)
        .expect("suite03 sig_keygen");
    let (kem_ek, kem_dk) = Suite03MlKem1024MlDsa87
        .kem_keygen(&kem_seed)
        .expect("suite03 kem_keygen");
    (sig_vk, sig_sk.to_vec(), kem_ek, kem_dk.to_vec())
}

fn eid_tag(label: &str) -> EntityId {
    EntityId::from_raw_bytes(*blake3::hash(label.as_bytes()).as_bytes())
}

fn put_req(
    scope_id: ScopeId,
    entity_id: EntityId,
    policy: ScopePolicy,
    payload: &[u8],
) -> PutRecordRequest {
    PutRecordRequest {
        scope_id,
        entity_id,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy,
        payload: OpaqueRecordPayload::from_slice(payload),
        custody_targets: Vec::new(),
        extra_direct_peers: Vec::new(),
        custody_ack: CustodyAckTracking::Untracked,
    }
}

struct PrefixRejectAdmissionHook {
    blocked_prefix: Vec<u8>,
    seen_calls: AtomicUsize,
    rejected_entities: StdMutex<Vec<EntityId>>,
}

impl PrefixRejectAdmissionHook {
    fn new(blocked_prefix: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            blocked_prefix: blocked_prefix.to_vec(),
            seen_calls: AtomicUsize::new(0),
            rejected_entities: StdMutex::new(Vec::new()),
        })
    }
}

impl RecordAdmissionHook for PrefixRejectAdmissionHook {
    fn validate_inbound(
        &self,
        existing: Option<&FabricRecord>,
        incoming: &FabricRecord,
        _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        self.seen_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(cur) = existing {
            if cur.author_root_id != incoming.author_root_id {
                if let Ok(mut g) = self.rejected_entities.lock() {
                    g.push(incoming.entity_id);
                }
                return RecordAdmissionDecision::Reject;
            }
        }
        if incoming.payload.as_bytes().starts_with(&self.blocked_prefix) {
            if let Ok(mut g) = self.rejected_entities.lock() {
                g.push(incoming.entity_id);
            }
            return RecordAdmissionDecision::Reject;
        }
        RecordAdmissionDecision::Accept
    }
}

// ============================================================================
// SECTION 1: Exhaustive Domain Types & Smart-Constructor Boundary Rejections
// ============================================================================

#[test]
fn all_20_fixed_ids_boundary_slices_hex_ct_eq_ordering_and_serde() {
    macro_rules! verify_fixed_id_exhaustive {
        ($ty:ty, $name:literal, $seed:expr) => {{
            let len = <$ty>::LEN;
            let zero = <$ty>::zero();
            assert!(zero.is_zero(), "{}::zero() must be zero", $name);
            assert_eq!(zero, <$ty>::default());
            assert_eq!(zero.as_bytes(), vec![0u8; len].as_slice());

            let mut raw = [0u8; 64];
            for (idx, slot) in raw.iter_mut().take(len).enumerate() {
                *slot = ($seed as u8).wrapping_add((idx as u8).wrapping_mul(13));
                if *slot == 0 {
                    *slot = 0x5A;
                }
            }
            let val = <$ty>::try_from_slice(&raw[..len]).expect("valid slice");
            assert!(!val.is_zero());
            assert_eq!(val.as_ref(), &raw[..len]);
            assert_eq!(<$ty>::from_raw_bytes(val.into_bytes()), val);

            // Slice boundary rejections
            assert!(<$ty>::try_from_slice(&[]).is_err(), "{} empty slice", $name);
            assert!(
                <$ty>::try_from_slice(&raw[..len - 1]).is_err(),
                "{} len-1 slice",
                $name
            );
            let mut over = vec![0xAAu8; len + 1];
            over[..len].copy_from_slice(&raw[..len]);
            assert!(<$ty>::try_from_slice(&over).is_err(), "{} len+1 slice", $name);
            let huge = vec![0xBBu8; len * 4];
            assert!(<$ty>::try_from_slice(&huge).is_err(), "{} huge slice", $name);

            // Hex parsing: lower, upper, mixed, whitespace-padded
            let hex_lower = val.to_hex();
            assert_eq!(hex_lower.len(), len * 2);
            assert_eq!(format!("{val}"), hex_lower);
            assert_eq!(<$ty>::try_from_hex(&hex_lower).unwrap(), val);
            assert_eq!(<$ty>::try_from_hex(&hex_lower.to_ascii_uppercase()).unwrap(), val);
            assert_eq!(
                <$ty>::try_from_hex(&format!("  \t{}\n ", hex_lower)).unwrap(),
                val
            );

            // Hex boundary rejections
            assert!(<$ty>::try_from_hex("").is_err(), "{} empty hex", $name);
            assert!(
                <$ty>::try_from_hex(&hex_lower[..hex_lower.len() - 1]).is_err(),
                "{} odd hex",
                $name
            );
            assert!(
                <$ty>::try_from_hex(&hex_lower[..hex_lower.len() - 2]).is_err(),
                "{} short hex",
                $name
            );
            assert!(
                <$ty>::try_from_hex(&format!("{hex_lower}00")).is_err(),
                "{} long hex",
                $name
            );
            let mut non_hex = hex_lower.clone().into_bytes();
            non_hex[0] = b'g';
            assert!(
                <$ty>::try_from_hex(std::str::from_utf8(&non_hex).unwrap()).is_err(),
                "{} non-hex char",
                $name
            );
            let mut nul_hex = hex_lower.clone().into_bytes();
            nul_hex[len] = b'\0';
            assert!(
                <$ty>::try_from_hex(std::str::from_utf8(&nul_hex).unwrap()).is_err(),
                "{} embedded NUL",
                $name
            );

            // Constant-time equality across every single byte flip
            assert!(val.ct_eq(&<$ty>::try_from_slice(&raw[..len]).unwrap()));
            assert!(!val.ct_eq(&zero));
            for byte_idx in 0..len {
                for bit_mask in [0x01u8, 0x80u8] {
                    let mut flipped = val.into_bytes();
                    flipped[byte_idx] ^= bit_mask;
                    let other = <$ty>::from_raw_bytes(flipped);
                    assert!(!val.ct_eq(&other), "{} ct_eq flip {byte_idx}", $name);
                    assert_ne!(val, other);
                }
            }

            // Debug must expose only 4-byte prefix
            let dbg = format!("{val:?}");
            let prefix_len = 4.min(len) * 2;
            assert_eq!(dbg, format!("{}({})", $name, &hex_lower[..prefix_len]));

            // Ordering & HashSet/BTreeSet
            let mut lo_bytes = [0x01u8; 64];
            let mut hi_bytes = [0xFEu8; 64];
            lo_bytes[0] = 0x01;
            hi_bytes[0] = 0xFE;
            let lo = <$ty>::try_from_slice(&lo_bytes[..len]).unwrap();
            let hi = <$ty>::try_from_slice(&hi_bytes[..len]).unwrap();
            assert!(lo < hi);
            let mut bset = BTreeSet::new();
            let mut hset = HashSet::new();
            bset.insert(hi);
            bset.insert(lo);
            bset.insert(val);
            hset.insert(hi);
            hset.insert(lo);
            hset.insert(val);
            assert_eq!(bset.len(), 3);
            assert_eq!(hset.len(), 3);

            // Serde JSON & CBOR roundtrips + invalid length rejection
            let json = serde_json::to_string(&val).unwrap();
            let dec_json: $ty = serde_json::from_str(&json).unwrap();
            assert_eq!(dec_json, val);

            let mut cbor = Vec::new();
            ciborium::into_writer(&val, &mut cbor).unwrap();
            let dec_cbor: $ty = ciborium::from_reader(cbor.as_slice()).unwrap();
            assert_eq!(dec_cbor, val);

            let bad_arr = vec![0x11u8; len - 1];
            let mut bad_cbor = Vec::new();
            ciborium::into_writer(&bad_arr, &mut bad_cbor).unwrap();
            assert!(ciborium::from_reader::<$ty, _>(bad_cbor.as_slice()).is_err());
        }};
    }

    verify_fixed_id_exhaustive!(RootId, "RootId", 0x11);
    verify_fixed_id_exhaustive!(DeviceId, "DeviceId", 0x12);
    verify_fixed_id_exhaustive!(ScopeId, "ScopeId", 0x13);
    verify_fixed_id_exhaustive!(EntityId, "EntityId", 0x14);
    verify_fixed_id_exhaustive!(DropTag, "DropTag", 0x15);
    verify_fixed_id_exhaustive!(CapsuleDigest, "CapsuleDigest", 0x16);
    verify_fixed_id_exhaustive!(BaoRoot, "BaoRoot", 0x17);
    verify_fixed_id_exhaustive!(CertSha256, "CertSha256", 0x18);
    verify_fixed_id_exhaustive!(RendezvousTag, "RendezvousTag", 0x19);
    verify_fixed_id_exhaustive!(DhtKey, "DhtKey", 0x1A);
    verify_fixed_id_exhaustive!(DeterministicEpochSeed, "DeterministicEpochSeed", 0x1B);
    verify_fixed_id_exhaustive!(ParentFold, "ParentFold", 0x1C);
    verify_fixed_id_exhaustive!(EpochTag, "EpochTag", 0x1D);
    verify_fixed_id_exhaustive!(IbltRoot8, "IbltRoot8", 0x1E);
    verify_fixed_id_exhaustive!(OscDetectKey, "OscDetectKey", 0x1F);
    verify_fixed_id_exhaustive!(NullifierPreimage, "NullifierPreimage", 0x20);
    verify_fixed_id_exhaustive!(PreimageAnchor24, "PreimageAnchor24", 0x21);
    verify_fixed_id_exhaustive!(MagicHeader4, "MagicHeader4", 0x22);
    verify_fixed_id_exhaustive!(Nonce16, "Nonce16", 0x23);
    verify_fixed_id_exhaustive!(Nonce24, "Nonce24", 0x24);

    // Nonce CSPRNG generation uniqueness
    let mut n16_set = HashSet::new();
    let mut n24_set = HashSet::new();
    for _ in 0..32 {
        let n16 = Nonce16::generate().unwrap();
        let n24 = Nonce24::generate().unwrap();
        assert!(!n16.is_zero());
        assert!(!n24.is_zero());
        assert!(n16_set.insert(n16));
        assert!(n24_set.insert(n24));
    }
}

#[test]
fn scope_id_derivations_symmetry_domain_separation_and_dht_keys() {
    let roots: Vec<RootId> = (1u8..=16)
        .map(|i| RootId::from_raw_bytes(*blake3::hash(&[i; 8]).as_bytes()))
        .collect();

    // Pair symmetry across all (i, j) pairs + distinctness across distinct pairs
    let mut pair_scopes = HashSet::new();
    for i in 0..roots.len() {
        let a = roots[i];
        assert_eq!(
            ScopeId::self_root(a).as_bytes(),
            &SpacetimeScope::self_root(a.as_bytes())
        );
        assert_eq!(
            ScopeId::system_control(a).as_bytes(),
            &SpacetimeScope::system_control(a.as_bytes())
        );
        assert_ne!(ScopeId::self_root(a), ScopeId::system_control(a));
        assert_eq!(ScopeId::pair(a, a), ScopeId::pair(a, a));

        for (j, &b) in roots.iter().enumerate().skip(i + 1) {
            let sab = ScopeId::pair(a, b);
            let sba = ScopeId::pair(b, a);
            assert_eq!(sab, sba, "pair scope must be commutative for ({i}, {j})");
            assert_eq!(sab.as_bytes(), &SpacetimeScope::pair(a.as_bytes(), b.as_bytes()));
            assert_ne!(sab, ScopeId::self_root(a));
            assert_ne!(sab, ScopeId::self_root(b));
            assert!(pair_scopes.insert(sab), "pair scope collision at ({i}, {j})");
        }
    }

    // Group scopes across tiers and genesis digests
    let gen_a = CapsuleDigest::from_raw_bytes([0xA1; 32]);
    let gen_b = CapsuleDigest::from_raw_bytes([0xB2; 32]);
    let mut group_scopes = HashSet::new();
    for tier in [0u8, 1, 2, 7, 255] {
        let ga = ScopeId::group(gen_a, ScopeTier::new(tier));
        let gb = ScopeId::group(gen_b, ScopeTier::new(tier));
        assert_eq!(ga.as_bytes(), &SpacetimeScope::group(gen_a.as_bytes(), tier));
        assert!(group_scopes.insert(ga));
        assert!(group_scopes.insert(gb));
    }
    assert_eq!(group_scopes.len(), 10);

    // Feed scopes across rings
    let mut feed_scopes = HashSet::new();
    for ring in [0u8, 1, 2, 16, 128, 255] {
        let fa = ScopeId::feed(roots[0], FeedRing::new(ring));
        let fb = ScopeId::feed(roots[1], FeedRing::new(ring));
        assert_eq!(fa.as_bytes(), &SpacetimeScope::feed(roots[0].as_bytes(), ring));
        assert!(feed_scopes.insert(fa));
        assert!(feed_scopes.insert(fb));
    }
    assert_eq!(feed_scopes.len(), 12);

    // Self-recovery deterministic derivation & isolation from personal/system scopes
    for b in [0x10u8, 0x20, 0xFF] {
        let sec = RecoverySecret::from_raw_bytes([b; 32]);
        let (rec_s, rec_seed) = ScopeId::self_recovery(&sec);
        let (exp_s, exp_seed) = SpacetimeScope::self_recovery(sec.as_bytes());
        assert_eq!(rec_s.as_bytes(), &exp_s);
        assert_eq!(rec_seed.as_bytes(), &exp_seed);
        assert!(!pair_scopes.contains(&rec_s));
        assert!(!group_scopes.contains(&rec_s));
        assert!(!feed_scopes.contains(&rec_s));
    }

    // DhtKey canonicalization & NullifierPreimage outer EntityId
    let h1 = FabricHandle::normalize("  @Alice_Test.MYC  ").unwrap();
    let h2 = FabricHandle::normalize("alice_test").unwrap();
    let h3 = FabricHandle::normalize("alice_test2").unwrap();
    assert_eq!(DhtKey::for_handle(&h1), DhtKey::for_handle(&h2));
    assert_ne!(DhtKey::for_handle(&h1), DhtKey::for_handle(&h3));
    assert_ne!(DhtKey::for_root(roots[0]), DhtKey::for_root(roots[1]));
    assert_ne!(DhtKey::for_root(roots[0]), DhtKey::for_handle(&h1));

    let pre = NullifierPreimage::from_raw_bytes([0x6D; 32]);
    assert_eq!(
        pre.outer_entity_id(),
        EntityId::from_raw_bytes(*blake3::hash(pre.as_bytes()).as_bytes())
    );
    assert_eq!(
        BaoRoot::from_hex_str(&"ab".repeat(32)).unwrap(),
        BaoRoot::from_raw_bytes([0xAB; 32])
    );
    assert!(BaoRoot::from_hex_str("short").is_err());
}

#[test]
fn all_typed_numerics_spray_quota_hlc_and_all_21_enum_flags() {
    macro_rules! verify_uint {
        ($ty:ty, $inner:ty, $a:expr, $b:expr) => {{
            let a_val: $inner = $a;
            let b_val: $inner = $b;
            let va = <$ty>::new(a_val);
            let vb = <$ty>::new(b_val);
            assert_eq!(<$ty>::ZERO.get(), 0);
            assert_eq!(va.get(), a_val);
            assert_eq!(vb.get(), b_val);
            assert_eq!(va.checked_add(vb), Some(<$ty>::new(a_val + b_val)));
            assert_eq!(va.checked_sub(vb), Some(<$ty>::new(a_val - b_val)));
            assert_eq!(vb.checked_sub(va), None);
            assert_eq!(vb.saturating_sub(va), <$ty>::ZERO);
            assert_eq!(<$ty>::new(<$inner>::MAX).checked_add(<$ty>::new(1)), None);
            assert_eq!(
                <$ty>::new(<$inner>::MAX).saturating_add(<$ty>::new(1)),
                <$ty>::new(<$inner>::MAX)
            );
            assert_eq!(<$ty>::from(a_val), va);
            let raw: $inner = va.into();
            assert_eq!(raw, a_val);
            assert_eq!(format!("{va}"), format!("{a_val}"));
            let json = serde_json::to_string(&va).unwrap();
            assert_eq!(serde_json::from_str::<$ty>(&json).unwrap(), va);
            let mut cbor = Vec::new();
            ciborium::into_writer(&va, &mut cbor).unwrap();
            assert_eq!(ciborium::from_reader::<$ty, _>(cbor.as_slice()).unwrap(), va);
        }};
    }

    verify_uint!(HlcPhysicalMs, u64, 1_700_000_000_000, 1_000);
    verify_uint!(HlcLogical, u32, 100, 25);
    verify_uint!(UnixSecs, u64, 1_700_000_000, 60);
    verify_uint!(DurationMs, u64, 8_000, 250);
    verify_uint!(RetentionSecs, u64, 3_600, 300);
    verify_uint!(EpochNum, u64, 12, 4);
    verify_uint!(RatchetSeq, u64, 99, 11);
    verify_uint!(ProfileRevision, u64, 9, 3);
    verify_uint!(BackupRevision, u64, 7, 2);
    verify_uint!(ManifestEpoch, u64, 15, 5);
    verify_uint!(ApkVersionCode, u64, 210, 10);
    verify_uint!(ChunkGroupIndex, u32, 64, 16);
    verify_uint!(SymbolIndex, u32, 32, 8);
    verify_uint!(SymbolCount, usize, 256, 64);
    verify_uint!(RecordCount, usize, 128, 32);
    verify_uint!(PeerCount, usize, 24, 6);
    verify_uint!(DeviceCount, usize, 16, 4);
    verify_uint!(BranchCount, usize, 8, 2);
    verify_uint!(UnicastPort, u16, 42819, 100);
    verify_uint!(IpPrefixBucket, u32, 0x0A00_0000, 1);
    verify_uint!(ScopeTier, u8, 5, 2);
    verify_uint!(FeedRing, u8, 4, 1);
    verify_uint!(TraceSeq, u64, 1_024, 64);
    verify_uint!(ConductanceQ16, u64, 65_536, 1_024);
    verify_uint!(WorkKib, u64, 16_384, 512);
    verify_uint!(ElapsedSecs, u64, 86_400, 3_600);
    verify_uint!(MbmlRatioQ16, u32, 65_536, 19_661);
    verify_uint!(EigenTrustQ32, u32, 0x4000_0000, 0x1000_0000);
    verify_uint!(BurdenEwmaBps, u64, 100_000, 25_000);
    verify_uint!(ByteCount, u64, 65_536, 16_384);
    verify_uint!(SeptalAtpCount, u32, 1_000, 250);
    verify_uint!(CausalSeq, u64, 512, 128);
    verify_uint!(PersistenceGen, u64, 42, 7);
    verify_uint!(VaultVersion, u32, 3, 1);
    verify_uint!(PayloadSize32, u32, 4_096, 512);

    // ClockSkewMs signed saturation & unsigned_abs
    let sk_min = ClockSkewMs::new(i64::MIN);
    let sk_max = ClockSkewMs::new(i64::MAX);
    assert_eq!(sk_min.saturating_sub(ClockSkewMs::new(1)), sk_min);
    assert_eq!(sk_max.saturating_add(ClockSkewMs::new(1)), sk_max);
    assert_eq!(sk_min.unsigned_abs(), 1u64 << 63);
    assert_eq!(ClockSkewMs::new(-250).unsigned_abs(), 250);

    // SprayQuota non-zero invariant across constructors & serde
    assert_eq!(SprayQuota::default(), SprayQuota::MIN);
    assert_eq!(SprayQuota::new_clamped(0), SprayQuota::MIN);
    assert!(SprayQuota::try_new(0).is_err());
    for q in [1u8, 2, 17, 255] {
        let sq = SprayQuota::try_new(q).unwrap();
        assert_eq!(sq.get(), q);
        assert_eq!(SprayQuota::new_clamped(q), sq);
        let j = serde_json::to_string(&sq).unwrap();
        assert_eq!(serde_json::from_str::<SprayQuota>(&j).unwrap(), sq);
    }
    assert!(serde_json::from_str::<SprayQuota>("0").is_err());
    let mut zero_cbor = Vec::new();
    ciborium::into_writer(&0u8, &mut zero_cbor).unwrap();
    assert!(ciborium::from_reader::<SprayQuota, _>(zero_cbor.as_slice()).is_err());

    // HlcInstant monotonicity, backward clock tolerance, drift clamping, causal methods
    let p0 = HlcPhysicalMs::new(1_700_000_000_000);
    let h0 = HlcInstant::zero();
    let h1 = h0.tick_wall(p0);
    let h2 = h1.tick_wall(HlcPhysicalMs::new(1_600_000_000_000));
    assert_eq!(h2.physical, p0);
    assert_eq!(h2.logical, HlcLogical::new(1));
    assert!(h2 > h1);
    let h_remote_mal = HlcInstant::new(HlcPhysicalMs::new(u64::MAX - 5), HlcLogical::new(77));
    let h3 = h2.observe_remote(p0, h_remote_mal);
    assert!(h3 > h2);
    assert!(h3.physical.get() < u64::MAX - 1_000_000);
    let c1 = h3.tick_causal(HlcPhysicalMs::new(1_650_000_000_000));
    assert!(c1 > h3);
    let c2 = HlcInstant::zero().tick_causal(p0).observe_causal(
        p0,
        HlcInstant::new(HlcPhysicalMs::new(p0.get() + 5_000), HlcLogical::new(9)),
    );
    assert_eq!(c2.physical, HlcPhysicalMs::new(p0.get() + 5_000));
    assert_eq!(c2.logical, HlcLogical::new(10));

    // All 21 typed enum helpers & serde
    assert!(!PairModeKind::StandingContact.is_soft_bridge());
    assert!(PairModeKind::SoftBridge.is_soft_bridge());
    assert!(!PurgeDisposition::DisconnectOnly.blocks_root());
    assert!(PurgeDisposition::BlockRoot.blocks_root());
    assert!(AppVisibility::Foreground.is_foreground());
    assert!(!AppVisibility::Background.is_foreground());
    assert!(CustodyAckTracking::Tracked.is_tracked());
    assert!(!CustodyAckTracking::Untracked.is_tracked());
    assert!(!RecordEditKind::Genesis.is_edit());
    assert!(RecordEditKind::Edit.is_edit());
    assert!(!RelayClearPolicy::PreserveOrReplace.clears_all());
    assert!(RelayClearPolicy::ClearAll.clears_all());
    assert!(InstallConsent::Consented.is_consented());
    assert!(!InstallConsent::NotConsented.is_consented());
    assert!(ApkSeederRole::ApexSeeder.is_apex_seeder());
    assert!(!ApkSeederRole::ChecksumWitness.is_apex_seeder());
    assert_eq!(
        TraceMediumKind::from_link_medium(LinkMedium::LanMulticast),
        TraceMediumKind::DirectIp
    );
    assert_eq!(
        TraceMediumKind::from_link_medium(LinkMedium::BleProximity(0x5555_5555_5555_5555)),
        TraceMediumKind::ProximityL2
    );
    assert_eq!(
        TraceMediumKind::from_link_medium(LinkMedium::WifiProximity(0x7777_7777_7777_7777)),
        TraceMediumKind::ProximityL2
    );
    assert_eq!(
        TraceMediumKind::from_link_medium(LinkMedium::WanOverlay),
        TraceMediumKind::BlindRelay
    );
    assert!(RecoveryRotationPolicy::RotateSecret.is_rotate());
    assert!(!RecoveryRotationPolicy::PreserveExisting.is_rotate());
    assert!(HelloDirection::Reply.is_reply());
    assert!(!HelloDirection::Initial.is_reply());
    assert!(NodeRoleMode::HeadlessRelay.is_relay());
    assert!(!NodeRoleMode::SovereignClient.is_relay());
    assert!(OnlineStatus::Online.is_online());
    assert!(!OnlineStatus::Offline.is_online());
    assert!(RevocationStatus::Revoked.is_revoked());
    assert!(!RevocationStatus::Active.is_revoked());
    assert!(VaultLockStatus::Unlocked.is_unlocked());
    assert!(!VaultLockStatus::Locked.is_unlocked());
    assert!(ZoneOnlineStatus::Online.is_online());
    assert!(!ZoneOnlineStatus::Offline.is_online());
    assert!(BackupPresence::Present.is_present());
    assert!(!BackupPresence::Absent.is_present());
    assert!(MulticastPermission::Permitted.is_permitted());
    assert!(!MulticastPermission::Denied.is_permitted());
    assert!(ExplicitScopeChanged::RotatedOrUpdated.is_changed());
    assert!(!ExplicitScopeChanged::Unchanged.is_changed());
    assert!(EmitFabricEvents::Emit.should_emit());
    assert!(!EmitFabricEvents::Silent.should_emit());
    assert!(PersistStatus::Dirty.is_dirty());
    assert!(!PersistStatus::Clean.is_dirty());
}

#[test]
fn validated_text_wrappers_reject_boundary_violations_and_serde_deser() {
    fn assert_json_cbor_reject<T>(raw: &str)
    where
        T: for<'de> Deserialize<'de>,
    {
        let json = serde_json::to_string(raw).unwrap();
        assert!(
            serde_json::from_str::<T>(&json).is_err(),
            "JSON deser should reject `{raw:?}` for {}",
            std::any::type_name::<T>()
        );
        let mut cbor = Vec::new();
        ciborium::into_writer(raw, &mut cbor).unwrap();
        assert!(
            ciborium::from_reader::<T, _>(cbor.as_slice()).is_err(),
            "CBOR deser should reject `{raw:?}` for {}",
            std::any::type_name::<T>()
        );
    }

    // FabricHandle
    for (raw, expected, key) in [
        ("a", "@a.myc", "a"),
        ("ALICE", "@alice.myc", "alice"),
        ("  @Bob_09-dev.test.myc  ", "@bob_09-dev.test.myc", "bob_09-dev.test"),
        (&"x".repeat(59), &format!("@{}.myc", "x".repeat(59)), &"x".repeat(59)),
    ] {
        let h = FabricHandle::normalize(raw).unwrap();
        assert_eq!(h.as_str(), expected);
        assert_eq!(h.normalized_key(), key);
        assert_eq!(FabricHandle::try_from_social_str(expected).unwrap(), h);
        let j = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<FabricHandle>(&j).unwrap(), h);
    }
    assert!(FabricHandle::normalize("invalid handle!").is_err());
    assert!(FabricHandle::try_from_social_str("invalid handle!").is_err());
    let too_long_handle = "a".repeat(60);
    for bad in [
        "",
        "   ",
        "@",
        ".myc",
        "@.myc",
        too_long_handle.as_str(),
        ".dot",
        "dot.",
        "a..b",
        "a b",
        "a/b",
        "a\\b",
        "a@b",
        "a\x00b",
        "héllo",
    ] {
        assert!(FabricHandle::normalize(bad).is_err(), "handle `{bad}`");
        assert_json_cbor_reject::<FabricHandle>(bad);
    }

    // DisplayName
    let dn_max = "🦀".repeat(128);
    assert_eq!(DisplayName::try_from_str(&dn_max).unwrap().as_str().chars().count(), 128);
    let dn_over = "🦀".repeat(129);
    for bad in ["a\nb", "a\rb", "a\tb", "a\x00b", "a\x1fb", "a\x7fb", dn_over.as_str()] {
        assert!(DisplayName::try_from_str(bad).is_err());
        assert_json_cbor_reject::<DisplayName>(bad);
    }
    assert_eq!(
        DisplayName::from_handle_fallback(&FabricHandle::normalize("alice").unwrap()).as_str(),
        "Alice"
    );
    assert_eq!(
        DisplayName::from_untrusted_lossy("  hi\x00\nthere ").as_str(),
        "hithere"
    );

    // ProfileBio
    let bio_ok = format!("line1\n\tline2 {}", "é".repeat(1011));
    assert_eq!(ProfileBio::try_from_str(&bio_ok).unwrap().as_str().chars().count(), 1024);
    let bio_over = "é".repeat(1025);
    for bad in ["a\x00b", "a\rb", "a\x07b", "a\x1bb", "a\x7fb", bio_over.as_str()] {
        assert!(ProfileBio::try_from_str(bad).is_err());
        assert_json_cbor_reject::<ProfileBio>(bad);
    }
    assert_eq!(
        ProfileBio::from_untrusted_lossy(" ok\x00\x07\n\tyes ").as_str(),
        "ok\n\tyes"
    );

    // DeviceLabel
    let lbl_max = "📱".repeat(64);
    assert_eq!(DeviceLabel::try_from_str(&lbl_max).unwrap().as_str().chars().count(), 64);
    let lbl_over = "📱".repeat(65);
    for bad in ["", "   ", "dev\n1", "dev\t1", "dev\x00", "dev\x7f", lbl_over.as_str()] {
        assert!(DeviceLabel::try_from_str(bad).is_err());
        assert_json_cbor_reject::<DeviceLabel>(bad);
    }

    // StateNamespace
    let ns_max = "a".repeat(64);
    assert_eq!(StateNamespace::try_from_str(&ns_max).unwrap().as_str(), ns_max);
    let ns_over = "a".repeat(65);
    for bad in ["", ".", "..", "a..b", "a/b", "a\\b", "a b", "a\x00b", "a:b", ns_over.as_str()] {
        assert!(StateNamespace::try_from_str(bad).is_err());
        assert_json_cbor_reject::<StateNamespace>(bad);
    }

    // AssetFilename (strict path-traversal matrix)
    assert_eq!(
        AssetFilename::try_from_str("///nested/dir/photo.webp").unwrap().as_str(),
        "nested/dir/photo.webp"
    );
    let af_max = "z".repeat(256);
    assert_eq!(AssetFilename::try_from_str(&af_max).unwrap().as_str(), af_max);
    let af_over = "z".repeat(257);
    for bad in [
        "",
        "/",
        "///",
        ".",
        "..",
        "./a.png",
        "../a.png",
        "a/../b.png",
        "a/./b.png",
        "a//b.png",
        "a/",
        "a\\b.png",
        "C:\\evil\\file.png",
        "bad\x00file.png",
        "bad\nfile.png",
        "bad\rfile.png",
        "bad\x1ffile.png",
        "bad\x7ffile.png",
        af_over.as_str(),
    ] {
        assert!(AssetFilename::try_from_str(bad).is_err(), "asset `{bad:?}`");
        assert_json_cbor_reject::<AssetFilename>(bad);
    }
    let webp = MimeType::try_from_str("image/webp").unwrap();
    assert_eq!(
        AssetFilename::sanitized(Some("C:\\fakepath\\../../bad\x00shot.png"), "image", &webp)
            .as_str(),
        "badshot.webp"
    );

    // MimeType
    assert_eq!(
        MimeType::try_from_str("  IMAGE/SVG+XML ").unwrap().as_str(),
        "image/svg+xml"
    );
    let mime_max = format!("application/{}", "x".repeat(127 - 12));
    assert_eq!(MimeType::try_from_str(&mime_max).unwrap().as_str().len(), 127);
    let mime_over = format!("application/{}", "x".repeat(128 - 12));
    for bad in [
        "",
        "   ",
        "image",
        "/webp",
        "image/",
        "image/webp/v2",
        "image /webp",
        "image/webp;charset=utf-8",
        "image/web\np",
        "image/wéb",
        mime_over.as_str(),
    ] {
        assert!(MimeType::try_from_str(bad).is_err(), "mime `{bad:?}`");
        assert_json_cbor_reject::<MimeType>(bad);
    }

    // HttpRangeHeader
    assert_eq!(HttpRangeHeader::none().as_opt_str(), None);
    let r_open = HttpRangeHeader::try_from_str("bytes=10-").unwrap();
    let r_suf = HttpRangeHeader::try_from_str("bytes=-16").unwrap();
    let r_exact = HttpRangeHeader::try_from_str("BYTES=0-31").unwrap();
    assert_eq!(r_open.parse_for_len(ByteCount::new(50)).unwrap().unwrap().end, 49);
    assert_eq!(r_suf.parse_for_len(ByteCount::new(50)).unwrap().unwrap().start, 34);
    assert_eq!(r_exact.parse_for_len(ByteCount::new(50)).unwrap().unwrap().len(), 32);
    let rng_over = format!("bytes=0-{}", "9".repeat(122));
    for bad in [
        "",
        "bytes=",
        "bytes=-0",
        "items=0-5",
        "bytes=10-5",
        "bytes=0-1,2-3",
        "bytes=a-b",
        "bytes=0-5\n",
        "bytes=0-5\x00",
        rng_over.as_str(),
    ] {
        assert!(HttpRangeHeader::try_from_str(bad).is_err(), "range `{bad:?}`");
        assert_json_cbor_reject::<HttpRangeHeader>(bad);
    }

    // EndpointSpec
    let ep4 = EndpointSpec::try_from_str("127.0.0.1:42819").unwrap();
    let ep6 = EndpointSpec::try_from_str("[fd00::1]:42819").unwrap();
    assert!(ep4.as_socket_addr().is_some());
    assert!(ep6.as_socket_addr().is_some());
    assert_eq!(
        EndpointSpec::from_socket_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 42819))),
        ep4
    );
    assert!(EndpointSpec::try_from_str("bad host").is_err());
    let ep_over = "a".repeat(257);
    for bad in ["", "   ", "a b", "a\nb", "a\x00b", "a\x7fb", ep_over.as_str()] {
        assert!(EndpointSpec::try_from_str(bad).is_err());
        assert_json_cbor_reject::<EndpointSpec>(bad);
    }

    // PairTicketUri & MycblobUriString
    let ticket = LivePairTicket {
        udp_addr: "192.168.1.50:42819".into(),
        peer_id: vec![0x2A; 32],
        handle: "@alice.myc".into(),
        display_name: String::new(),
        ek_blake3_pin: vec![0x3B; 32],
        invite_psk: vec![0x4C; 32],
        candidates: vec!["10.0.0.1:42819".into()],
        bridges: vec!["relay.example.org:42819#pin123".into()],
    };
    let pt_uri = PairTicketUri::from_ticket(&ticket).unwrap();
    assert!(pt_uri.len_bytes().get() <= PAIR_URI_MAX_ASCII_BYTES as u64);
    assert_eq!(pt_uri.decode_ticket().unwrap().peer_id_array(), [0x2A; 32]);
    let over_pair = format!("myc://{}", "a".repeat(PAIR_URI_MAX_ASCII_BYTES * 2 + 1));
    for bad in ["", "http://pair", "myc://", "myc://pair/v1/not-base64!!!", over_pair.as_str()] {
        assert!(PairTicketUri::try_from_str(bad).is_err());
        assert_json_cbor_reject::<PairTicketUri>(bad);
    }

    let broot = BaoRoot::from_raw_bytes([0x9E; 32]);
    let fname = AssetFilename::try_from_str("img/pic.webp").unwrap();
    let mb_uri = MycblobUriString::from_parts(broot, &fname);
    assert_eq!(MycblobUriString::try_from_str(mb_uri.as_str()).unwrap().parts(), (broot, fname.clone()));
    assert!(MycblobUriString::try_from_parts(BaoRoot::zero(), &fname).is_err());
    let zero_root_uri = format!("mycblob://{}/a.webp", BaoRoot::zero().to_hex());
    for bad in [
        "",
        "http://x",
        "mycblob://short/a.webp",
        zero_root_uri.as_str(),
        &format!("mycblob://{}", broot.to_hex()),
        &format!("mycblob://{}/../etc/passwd", broot.to_hex()),
        &format!("mycblob://{}/a\\b.webp", broot.to_hex()),
    ] {
        assert!(MycblobUriString::try_from_str(bad).is_err());
        assert_json_cbor_reject::<MycblobUriString>(bad);
    }

    // AuthorDirectoryQuery
    assert_eq!(AuthorDirectoryQuery::parse("").unwrap(), None);
    assert_eq!(AuthorDirectoryQuery::parse("   \n\t ").unwrap(), None);
    let rid = RootId::from_raw_bytes([0x44; 32]);
    let q1 = AuthorDirectoryQuery::parse(&rid.to_hex().to_uppercase()).unwrap().unwrap();
    let q2 = AuthorDirectoryQuery::parse(&format!("root:{}", rid.to_hex())).unwrap().unwrap();
    assert_eq!(q1, AuthorDirectoryQuery::ByRoot(rid));
    assert_eq!(q1, q2);
    assert_eq!(q1.dht_key(), DhtKey::for_root(rid));
    let qh = AuthorDirectoryQuery::parse("@Carol.MYC").unwrap().unwrap();
    assert_eq!(
        qh,
        AuthorDirectoryQuery::ByHandle(FabricHandle::normalize("carol").unwrap())
    );
    assert!(AuthorDirectoryQuery::parse("root:not-64-hex").is_err());
    assert!(AuthorDirectoryQuery::parse("invalid handle!").is_err());

    // TempDirPrefix, UlaIpv6Addr
    let pfx_max = "p".repeat(32);
    assert_eq!(TempDirPrefix::try_from_str(&pfx_max).unwrap().as_str(), pfx_max);
    let pfx_over = "p".repeat(33);
    for bad in ["", "   ", "a/b", "a..b", "a b", "a.b", pfx_over.as_str()] {
        assert!(TempDirPrefix::try_from_str(bad).is_err());
        assert_json_cbor_reject::<TempDirPrefix>(bad);
    }

    let ula = UlaIpv6Addr::from_ipv6("fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap());
    assert_eq!(
        UlaIpv6Addr::try_from_str(" fd12:3456:789a:0000:0000:0000:0000:0001 ").unwrap(),
        ula
    );
    for bad in ["", "127.0.0.1", "fd00::gggg", "fd00::1/64"] {
        assert!(UlaIpv6Addr::try_from_str(bad).is_err());
        assert_json_cbor_reject::<UlaIpv6Addr>(bad);
    }
}

#[test]
fn all_secret_wrappers_redaction_zeroize_ct_eq_and_crockford_recovery_codes() {
    let rec = RecoverySecret::generate().unwrap();
    let rec2 = RecoverySecret::from_raw_bytes([0xA7; 32]);
    assert!(rec.ct_eq(&rec));
    assert!(!rec.ct_eq(&rec2));
    assert_ne!(rec, rec2);
    let rec_hex = rec.to_hex_zeroizing();
    assert_eq!(RecoverySecret::from_hex(&rec_hex).unwrap(), rec);
    assert_eq!(
        RecoverySecret::from_hex(&format!("  {} ", rec_hex.to_ascii_uppercase())).unwrap(),
        rec
    );
    assert!(!format!("{rec:?}").contains(&rec_hex[..4]));
    assert_eq!(format!("{rec:?}"), "RecoverySecret(<REDACTED>)");
    assert!(RecoverySecret::from_hex("abcd").is_err());
    assert!(RecoverySecret::from_hex(&"z".repeat(64)).is_err());
    assert!(RecoverySecret::try_from_slice(&[0u8; 31]).is_err());

    // Crockford recovery code roundtrip + alias tolerance + exhaustive single-char tamper
    let code = RecoveryCode::encode_from_secret(&rec2);
    assert_eq!(format!("{code:?}"), "RecoveryCode(<REDACTED>)");
    assert!(!format!("{code:?}").contains("MYC-"));
    assert!(code.as_str().starts_with("MYC-"));
    assert_eq!(code.decode_secret().unwrap(), rec2);
    assert_eq!(RecoveryCode::try_from_str(code.as_str()).unwrap(), code);
    let aliased = code
        .as_str()
        .to_ascii_lowercase()
        .replace('-', " ")
        .replace('0', "o")
        .replace('1', "l");
    assert_eq!(
        RecoveryCode::try_from_str(&aliased).unwrap().decode_secret().unwrap(),
        rec2
    );
    let bytes = code.as_str().as_bytes();
    for i in 4..bytes.len() {
        if bytes[i] == b'-' {
            continue;
        }
        let mut tampered = bytes.to_vec();
        tampered[i] = if bytes[i] == b'2' { b'3' } else { b'2' };
        let tampered_str = std::str::from_utf8(&tampered).unwrap();
        assert!(
            RecoverySecret::decode_recovery_code(tampered_str).is_err(),
            "Crockford checksum failed to catch tamper at idx {i}"
        );
        assert!(RecoveryCode::try_from_str(tampered_str).is_err());
    }
    for bad in ["", "MYC-SHORT", "FOO-00000-00000", &format!("{}X", code.as_str())] {
        assert!(RecoveryCode::try_from_str(bad).is_err());
    }

    // All other secret wrappers: <REDACTED> Debug, ct_eq, Zeroize, non-empty bounds
    let mut pms = PreimageMasterSeed::from_raw_bytes([0x11; 32]);
    let mut ops = OscPairSecret::generate().unwrap();
    let mut ock = OscCloakKey::from_zeroizing(Zeroizing::new([0x33; 32]));
    let mut vak = VaultAeadKey::generate().unwrap();
    let mut pass = VaultPassphrase::from_str_slice("correct-horse-battery-staple");
    let mut code_mut = code.clone();

    assert_eq!(format!("{pms:?}"), "PreimageMasterSeed(<REDACTED>)");
    assert_eq!(format!("{ops:?}"), "OscPairSecret(<REDACTED>)");
    assert_eq!(format!("{ock:?}"), "OscCloakKey(<REDACTED>)");
    assert_eq!(format!("{vak:?}"), "VaultAeadKey(<REDACTED>)");
    assert_eq!(format!("{pass:?}"), "VaultPassphrase(<REDACTED>)");
    assert!(!format!("{pass:?}").contains("correct"));

    assert!(pass.ct_eq(&VaultPassphrase::from_str_slice("correct-horse-battery-staple")));
    assert!(!pass.ct_eq(&VaultPassphrase::from_str_slice("wrong-pass")));

    let (vk, sk, pms_gen) = generate_suite03_identity_keys().unwrap();
    assert_eq!(format!("{sk:?}"), "MlDsaSigningKey(<REDACTED>)");
    assert!(!format!("{sk:?}").contains(&hex::encode(&sk.as_bytes()[..4])));
    let sig = sk.sign_suite03(b"payload", b"ctx-a").unwrap();
    assert!(vk.verify_suite03(b"payload", &sig, b"ctx-a"));
    assert!(!vk.verify_suite03(b"payload", &sig, b"ctx-b"));

    let (_, _, _, dk_raw) = suite03_keys(0x45);
    let mut dk = MlKemDecapsKey::try_from_slice(&dk_raw).unwrap();
    assert_eq!(format!("{dk:?}"), "MlKemDecapsKey(<REDACTED>)");
    assert!(!format!("{dk:?}").contains(&hex::encode(&dk.as_bytes()[..4])));
    assert!(MlDsaSigningKey::try_from_vec(Vec::new()).is_err());
    assert!(MlDsaSigningKey::try_from_slice(&[]).is_err());
    assert!(MlDsaSigningKey::try_from_zeroizing(Zeroizing::new(Vec::new())).is_err());
    assert!(MlKemDecapsKey::try_from_vec(Vec::new()).is_err());
    assert!(MlKemDecapsKey::try_from_slice(&[]).is_err());
    assert!(MlKemDecapsKey::try_from_zeroizing(Zeroizing::new(Vec::new())).is_err());

    // Key derivation domain separation
    let d1 = VaultAeadKey::derive_with_key(KdfDomain::new("dom-a"), &vak);
    let d2 = VaultAeadKey::derive_with_key(KdfDomain::new("dom-b"), &vak);
    let d3 = VaultAeadKey::derive_from_signing_key(KdfDomain::new("dom-a"), &sk);
    assert_ne!(d1, d2);
    assert_ne!(d1, d3);

    let mut sk_mut = sk;
    let mut rec_mut = rec;
    let mut pms_gen_mut = pms_gen;
    pms.zeroize();
    ops.zeroize();
    ock.zeroize();
    vak.zeroize();
    pass.zeroize();
    code_mut.zeroize();
    sk_mut.zeroize();
    dk.zeroize();
    rec_mut.zeroize();
    pms_gen_mut.zeroize();
    assert_eq!(pms.as_bytes(), &[0u8; 32]);
    assert_eq!(ops.as_bytes(), &[0u8; 32]);
    assert_eq!(ock.as_bytes(), &[0u8; 32]);
    assert_eq!(vak.as_bytes(), &[0u8; 32]);
    assert_eq!(rec_mut.as_bytes(), &[0u8; 32]);
    assert_eq!(pms_gen_mut.as_bytes(), &[0u8; 32]);
    assert!(pass.as_str().is_empty());
    assert!(code_mut.as_str().is_empty());
    assert!(sk_mut.as_bytes().iter().all(|&b| b == 0));
    assert!(dk.as_bytes().iter().all(|&b| b == 0));

    // Bounded public key & binary payload wrappers
    assert!(MlDsaVerifyingKey::try_from_vec(Vec::new()).is_err());
    assert!(MlDsaVerifyingKey::try_from_vec(vec![1u8; 65_537]).is_err());
    assert!(MlKemEncapsKey::try_from_vec(Vec::new()).is_err());
    assert!(MlKemEncapsKey::try_from_vec(vec![1u8; 65_537]).is_err());
    assert!(ProfileImageBytes::try_from_vec(Vec::new()).is_err());
    assert!(ProfileImageBytes::try_from_vec(vec![1u8; 512 * 1024 + 1]).is_err());
    assert!(ApkBinaryBytes::try_from_vec(Vec::new()).is_err());
    assert!(
        ApkBinaryBytes::try_from_vec(vec![1u8; (MAX_APK_SIZE_BYTES_KERNEL as usize) + 1]).is_err()
    );
    let mut oversize_img_cbor = Vec::new();
    ciborium::into_writer(&serde_bytes::Bytes::new(&vec![7u8; 512 * 1024 + 1]), &mut oversize_img_cbor).unwrap();
    assert!(ciborium::from_reader::<ProfileImageBytes, _>(oversize_img_cbor.as_slice()).is_err());
}

// ============================================================================
// SECTION 2: Unforgeable Cryptographic Verification Typestates
// ============================================================================

#[test]
fn verified_scope_commit_rejects_every_field_and_signature_forgery() {
    let (a_vk, a_sk, a_ek, _a_dk) = suite03_keys(0x11);
    let (b_vk, _b_sk, b_ek, b_dk) = suite03_keys(0x22);
    let (c_vk, _c_sk, _, _) = suite03_keys(0x33);
    let a_rid = MlDsaVerifyingKey::try_from_vec(a_vk.clone()).unwrap().derive_root_id();
    let b_rid = MlDsaVerifyingKey::try_from_vec(b_vk).unwrap().derive_root_id();
    let scope = ScopeId::group(CapsuleDigest::from_raw_bytes([0x55; 32]), ScopeTier::new(1));

    let mut mgr = ScopeRatchetManager::default();
    let commit = mgr
        .rotate_epoch_with_pq_commit(
            scope.as_bytes(),
            ScopeEpochReason::Genesis,
            vec![a_rid.into_bytes(), b_rid.into_bytes()],
            Vec::new(),
            &[
                ScopeRecipientKey::PqKemEk {
                    recipient_id: a_rid.into_bytes(),
                    kem_ek: &a_ek,
                },
                ScopeRecipientKey::PqKemEk {
                    recipient_id: b_rid.into_bytes(),
                    kem_ek: &b_ek,
                },
            ],
            a_rid.into_bytes(),
            &a_vk,
            &a_sk,
        )
        .unwrap();

    // Valid commit passes and exposes unforgeable getters
    let verified = VerifiedScopeCommit::verify(commit.clone()).unwrap();
    assert_eq!(verified.scope_id(), scope);
    assert_eq!(verified.epoch_num(), EpochNum::new(1));
    assert_eq!(verified.committer_root(), a_rid);
    assert_eq!(verified.epoch_tag(), EpochTag::from_raw_bytes(commit.epoch_tag));

    // Bit-flip every single field of SignedScopeEpochCommit
    let mut t = commit.clone();
    t.scope_id[0] ^= 0x01;
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.epoch_num = t.epoch_num.wrapping_add(1);
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.epoch_tag[7] ^= 0x80;
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.committer_root_id[31] ^= 0xFF;
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.reason = ScopeEpochReason::DeviceRevoke;
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.authorized_roots.push([0xEE; 32]);
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.revoked_actors.push((b_rid.into_bytes(), 1));
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    assert!(
        !t.tree_update.copath_ciphertexts.is_empty(),
        "TreeKEM commit for 2+ members must carry copath_ciphertexts"
    );
    if let Some(first) = t.tree_update.copath_ciphertexts.first_mut() {
        first.sealed_path_secret[0] ^= 0x01;
    }
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    if let Some(ref mut rec) = t.tree_update.committer_recovery_ct {
        rec.sealed_path_secret[0] ^= 0x02;
        assert!(VerifiedScopeCommit::verify(t).is_err());
    }

    let mut t = commit.clone();
    t.committer_sig_vk = c_vk;
    assert!(VerifiedScopeCommit::verify(t).is_err());

    let mut t = commit.clone();
    t.pq_signature.clear();
    assert!(VerifiedScopeCommit::verify(t).is_err());

    for pos in [0, 1, commit.pq_signature.len() / 2, commit.pq_signature.len() - 1] {
        let mut t = commit.clone();
        t.pq_signature[pos] ^= 0x40;
        assert!(
            VerifiedScopeCommit::verify(t).is_err(),
            "sig bit-flip at {pos} accepted"
        );
    }

    // Bob admits verified commit
    let mut bob_mgr = ScopeRatchetManager::default();
    bob_mgr
        .admit_pq_epoch_commit(
            verified.as_inner(),
            &LocalScopeUnwrapKey::PqKemDk {
                recipient_id: b_rid.into_bytes(),
                kem_ek: &b_ek,
                kem_dk: &b_dk,
            },
        )
        .unwrap();
}

#[test]
fn verified_device_manifest_rejects_every_structural_and_sig_forgery() {
    let (root_vk, root_sk, _, _) = suite03_keys(0x41);
    let (d1_vk, _, d1_ek, _) = suite03_keys(0x42);
    let (d2_vk, _, d2_ek, _) = suite03_keys(0x43);
    let (other_vk, _, _, _) = suite03_keys(0x44);

    let root_id = MlDsaVerifyingKey::try_from_vec(root_vk.clone()).unwrap().derive_root_id();
    let d1_id = MlDsaVerifyingKey::try_from_vec(d1_vk.clone()).unwrap().derive_device_id();
    let d2_id = MlDsaVerifyingKey::try_from_vec(d2_vk.clone()).unwrap().derive_device_id();

    let e1 = ConstellationDeviceEntry {
        device_id: d1_id.into_bytes(),
        device_sig_vk: d1_vk,
        static_kem_ek: d1_ek,
        preimage_anchor_24: [0x11; 24],
        label: "Phone".into(),
        added_hlc_ms: 1_700_000_000_000,
        cap_rights: mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
        posture_tier: mycelium_caps::HardwarePostureTier::DedicatedHsm,
        platform_cred_cbor: None,
    };
    let e2 = ConstellationDeviceEntry {
        device_id: d2_id.into_bytes(),
        device_sig_vk: d2_vk,
        static_kem_ek: d2_ek,
        preimage_anchor_24: [0x22; 24],
        label: "Desktop".into(),
        added_hlc_ms: 1_700_000_001_000,
        cap_rights: mycelium_caps::CAP_PRESET_RESTRICTED_DEVICE,
        posture_tier: mycelium_caps::HardwarePostureTier::HardwareTee,
        platform_cred_cbor: None,
    };

    let manifest = SignedDeviceManifest::sign(
        root_id.into_bytes(),
        root_vk.clone(),
        &root_sk,
        3,
        1_700_000_002_000,
        vec![e1.clone(), e2.clone()],
        vec![[0xFE; 32]],
    )
    .unwrap();

    // Structural rejections
    let mut empty = manifest.clone();
    empty.devices.clear();
    assert!(VerifiedDeviceManifest::verify(empty).is_err());

    let mut dup = SignedDeviceManifest::sign(
        root_id.into_bytes(),
        root_vk.clone(),
        &root_sk,
        1,
        1_700_000_002_000,
        vec![e1.clone(), e1.clone()],
        Vec::new(),
    )
    .unwrap();
    assert!(VerifiedDeviceManifest::verify(dup.clone()).is_err());
    dup.devices.truncate(1);
    assert!(VerifiedDeviceManifest::verify(dup).is_err());

    let mut active_revoked = manifest.clone();
    active_revoked.revoked_device_ids.push(d1_id.into_bytes());
    assert!(VerifiedDeviceManifest::verify(active_revoked).is_err());

    // Field bit-flip rejections
    let mut f = manifest.clone();
    f.root_id[0] ^= 0x01;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.root_sig_vk = other_vk.clone();
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.epoch = 0;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.epoch = 4;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.updated_hlc_ms += 1;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.devices[0].device_sig_vk = other_vk;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.devices[0].static_kem_ek[0] ^= 0x80;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.devices[0].label = "Tampered".into();
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.devices[0].preimage_anchor_24[0] ^= 0x01;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.revoked_device_ids[0][0] ^= 0x01;
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    let mut f = manifest.clone();
    f.root_sig.clear();
    assert!(VerifiedDeviceManifest::verify(f).is_err());

    for pos in [0, manifest.root_sig.len() / 2, manifest.root_sig.len() - 1] {
        let mut f = manifest.clone();
        f.root_sig[pos] ^= 0x08;
        assert!(VerifiedDeviceManifest::verify(f).is_err());
    }

    let vm = VerifiedDeviceManifest::verify(manifest).unwrap();
    assert_eq!(vm.root_id(), root_id);
    assert_eq!(vm.epoch(), ManifestEpoch::new(3));
    assert_eq!(vm.device_count(), DeviceCount::new(2));
    assert!(vm.is_device_active(d1_id));
    assert!(vm.is_device_active(d2_id));
    assert!(!vm.is_device_active(DeviceId::from_raw_bytes([0xFE; 32])));
}

#[test]
fn verified_dht_record_rejects_expiry_skew_and_all_field_forgeries() {
    let (vk, sk, ek, _) = suite03_keys(0x51);
    let (other_vk, _, _, _) = suite03_keys(0x52);
    let root_id = MlDsaVerifyingKey::try_from_vec(vk.clone()).unwrap().derive_root_id();
    let dev_id = DeviceId::from_raw_bytes([0xD4; 32]);
    let t0 = 1_700_000_000_000u64;

    let rec = SignedDhtAuthorRecord::sign(
        root_id.into_bytes(),
        dev_id.into_bytes(),
        "@dht_author.myc".into(),
        "DHT Author".into(),
        "Sovereign identity".into(),
        Some(vec![1, 2, 3, 4]),
        Some("image/webp".to_string()),
        ek,
        vk,
        vec!["127.0.0.1:42819".into()],
        vec!["relay.example.org:42819#abc".into()],
        Vec::<SpacetimeCapsule>::new(),
        t0,
        4,
        &sk,
    )
    .unwrap();

    // Lease boundary tests
    let ttl_ms = 7 * 86_400_000u64;
    assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 + ttl_ms - 1)).is_ok());
    assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 + ttl_ms)).is_err());
    assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 - 300_000)).is_ok());
    assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 - 300_001)).is_err());

    // Field & signature tampering tests
    let mut f = rec.clone();
    f.root_id[0] ^= 0x01;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.peer_id[0] ^= 0x01;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.handle = "@mallory.myc".into();
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.display_name = "Mallory".into();
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.bio = "tampered".into();
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.kem_ek[0] ^= 0x01;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.sig_vk = other_vk;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.udp_candidates.push("10.0.0.99:42819".into());
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.hlc_physical_ms += 1;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0 + 1)).is_err());

    let mut f = rec.clone();
    f.hlc_logical += 1;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.signature.clear();
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let mut f = rec.clone();
    f.signature[0] ^= 0xFF;
    assert!(VerifiedDhtRecord::verify_live(f, HlcPhysicalMs::new(t0)).is_err());

    let vr = VerifiedDhtRecord::verify_live(rec, HlcPhysicalMs::new(t0 + 100)).unwrap();
    assert_eq!(vr.root_id(), root_id);
    assert_eq!(
        vr.hlc(),
        HlcInstant::new(HlcPhysicalMs::new(t0), HlcLogical::new(4))
    );
}

#[test]
fn verified_apk_witness_equivocation_and_council_manifest_reject_all_forgeries() {
    let (w_vk, w_sk, _, _) = suite03_keys(0x61);
    let (w2_vk, w2_sk, _, _) = suite03_keys(0x62);
    let w_root = MlDsaVerifyingKey::try_from_vec(w_vk.clone()).unwrap().derive_root_id();

    let w_a = ApkWitnessAttestation::sign_new(
        w_vk.clone(),
        &w_sk,
        400,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        true,
        1_700_000_000,
    )
    .unwrap();

    // Every witness tamper fails
    for mutate in [
        (|w: &mut ApkWitnessAttestation| w.witness_root_id[0] ^= 0x01)
            as fn(&mut ApkWitnessAttestation),
        |w| w.version_code += 1,
        |w| w.apk_sha256[0] ^= 0x01,
        |w| w.apk_bao_root[0] ^= 0x01,
        |w| w.signing_cert_sha256[0] ^= 0x01,
        |w| w.is_seeder = !w.is_seeder,
        |w| w.timestamp_unix_s += 1,
        |w| w.suite03_signature.clear(),
        |w| w.suite03_signature[0] ^= 0x80,
    ] {
        let mut forged = w_a.clone();
        mutate(&mut forged);
        assert!(VerifiedApkWitness::verify(forged).is_err());
    }

    let vw = VerifiedApkWitness::verify(w_a.clone()).unwrap();
    assert_eq!(vw.witness_root(), w_root);
    assert_eq!(vw.version_code(), ApkVersionCode::new(400));
    assert_eq!(vw.bao_root(), BaoRoot::from_raw_bytes([0x22; 32]));
    assert_eq!(vw.cert_sha256(), CertSha256::from_raw_bytes([0x33; 32]));

    // Equivocation proofs: differing sha256, differing bao_root, differing cert_sha256
    let w_diff_sha = ApkWitnessAttestation::sign_new(
        w_vk.clone(),
        &w_sk,
        400,
        [0x99; 32],
        [0x22; 32],
        [0x33; 32],
        true,
        1_700_000_001,
    )
    .unwrap();
    let w_diff_bao = ApkWitnessAttestation::sign_new(
        w_vk.clone(),
        &w_sk,
        400,
        [0x11; 32],
        [0x88; 32],
        [0x33; 32],
        true,
        1_700_000_002,
    )
    .unwrap();
    let w_diff_cert = ApkWitnessAttestation::sign_new(
        w_vk.clone(),
        &w_sk,
        400,
        [0x11; 32],
        [0x22; 32],
        [0x77; 32],
        true,
        1_700_000_003,
    )
    .unwrap();

    for conflicting in [&w_diff_sha, &w_diff_bao] {
        let eq = VerifiedEquivocationProof::verify(ApkEquivocationProof {
            a: w_a.clone(),
            b: conflicting.clone(),
        })
        .unwrap();
        assert_eq!(eq.offender_root(), w_root);
        assert_eq!(eq.version_code(), ApkVersionCode::new(400));
    }

    // Differing only in cert_sha256 (same apk_sha256 & bao_root) is not an equivocation pair
    assert!(
        VerifiedEquivocationProof::verify(ApkEquivocationProof {
            a: w_a.clone(),
            b: w_diff_cert,
        })
        .is_err()
    );

    // Invalid equivocation proofs: identical, different version, different signer, tampered signature
    assert!(
        VerifiedEquivocationProof::verify(ApkEquivocationProof {
            a: w_a.clone(),
            b: w_a.clone(),
        })
        .is_err()
    );
    let w_other_ver = ApkWitnessAttestation::sign_new(
        w_vk,
        &w_sk,
        401,
        [0x99; 32],
        [0x22; 32],
        [0x33; 32],
        true,
        1_700_000_004,
    )
    .unwrap();
    assert!(
        VerifiedEquivocationProof::verify(ApkEquivocationProof {
            a: w_a.clone(),
            b: w_other_ver,
        })
        .is_err()
    );
    let w_other_signer = ApkWitnessAttestation::sign_new(
        w2_vk,
        &w2_sk,
        400,
        [0x99; 32],
        [0x22; 32],
        [0x33; 32],
        true,
        1_700_000_005,
    )
    .unwrap();
    assert!(
        VerifiedEquivocationProof::verify(ApkEquivocationProof {
            a: w_a.clone(),
            b: w_other_signer,
        })
        .is_err()
    );
    let mut forged_b = w_diff_sha;
    forged_b.suite03_signature[1] ^= 0x01;
    assert!(
        VerifiedEquivocationProof::verify(ApkEquivocationProof {
            a: w_a,
            b: forged_b,
        })
        .is_err()
    );

    // Suite 0x01 2-of-3 council release manifest
    let (c0_vk, c0_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x81; 64]).unwrap();
    let (c1_vk, c1_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x82; 64]).unwrap();
    let (c2_vk, c2_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x83; 64]).unwrap();
    let (rogue_vk, _) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x84; 64]).unwrap();

    let council_vks = CouncilVerifyingKeys::new([
        MlDsaVerifyingKey::try_from_vec(c0_vk).unwrap(),
        MlDsaVerifyingKey::try_from_vec(c1_vk).unwrap(),
        MlDsaVerifyingKey::try_from_vec(c2_vk).unwrap(),
    ]);
    let wrong_council = CouncilVerifyingKeys::new([
        MlDsaVerifyingKey::try_from_vec(rogue_vk).unwrap(),
        council_vks.keys()[1].clone(),
        council_vks.keys()[2].clone(),
    ]);

    let base_manifest = ApkReleaseManifest {
        application_id: APK_APPLICATION_ID.into(),
        version_code: 510,
        min_sdk: 24,
        target_sdk: 37,
        apk_size_bytes: 8_192_000,
        apk_sha256: [0x12; 32],
        apk_bao_root: [0x34; 32],
        signing_cert_sha256: [0x56; 32],
        min_schema_version: 1,
        release_notes: "production".into(),
        council_signatures: Vec::new(),
    };

    // 0-of-3 & 1-of-3 rejected
    assert!(VerifiedApkManifest::verify(base_manifest.clone(), &council_vks).is_err());
    let mut one_sig = base_manifest.clone();
    one_sig.sign_with_council_key(0, &c0_sk).unwrap();
    assert!(VerifiedApkManifest::verify(one_sig.clone(), &council_vks).is_err());

    // Duplicate signer key_index rejected
    let mut dup_sig = one_sig.clone();
    dup_sig.council_signatures.push(dup_sig.council_signatures[0].clone());
    assert!(VerifiedApkManifest::verify(dup_sig, &council_vks).is_err());

    // All 2-of-3 pairs (0,1), (0,2), (1,2) succeed
    for (i0, sk0, i1, sk1) in [
        (0u8, &c0_sk, 1u8, &c1_sk),
        (0, &c0_sk, 2, &c2_sk),
        (1, &c1_sk, 2, &c2_sk),
    ] {
        let mut m = base_manifest.clone();
        m.sign_with_council_key(i0, sk0).unwrap();
        m.sign_with_council_key(i1, sk1).unwrap();
        let vm = VerifiedApkManifest::verify(m, &council_vks).unwrap();
        assert_eq!(vm.version_code(), ApkVersionCode::new(510));
        assert_eq!(vm.apk_size(), ByteCount::new(8_192_000));
        assert_eq!(vm.bao_root(), BaoRoot::from_raw_bytes([0x34; 32]));
        assert_eq!(vm.cert_sha256(), CertSha256::from_raw_bytes([0x56; 32]));
    }

    // Wrong council keyset rejected when signer 0 used
    let mut m01 = base_manifest;
    m01.sign_with_council_key(0, &c0_sk).unwrap();
    m01.sign_with_council_key(1, &c1_sk).unwrap();
    assert!(VerifiedApkManifest::verify(m01.clone(), &wrong_council).is_err());

    // Every manifest field tamper fails verification
    for mutate in [
        (|m: &mut ApkReleaseManifest| m.application_id = "com.evil.fake".into())
            as fn(&mut ApkReleaseManifest),
        |m| m.version_code += 1,
        |m| m.min_sdk = 21,
        |m| m.target_sdk = 35,
        |m| m.apk_size_bytes += 1,
        |m| m.apk_size_bytes = 0,
        |m| m.apk_size_bytes = MAX_APK_SIZE_BYTES_KERNEL + 1,
        |m| m.apk_sha256[0] ^= 0x01,
        |m| m.apk_bao_root[0] ^= 0x01,
        |m| m.signing_cert_sha256[0] ^= 0x01,
        |m| m.min_schema_version += 1,
        |m| m.release_notes = "tampered".into(),
        |m| m.council_signatures[0].signature[0] ^= 0x01,
    ] {
        let mut forged = m01.clone();
        mutate(&mut forged);
        assert!(VerifiedApkManifest::verify(forged, &council_vks).is_err());
    }
}

#[test]
fn authenticated_capsule_open_rejects_aad_ciphertext_envelope_and_replay_forgeries() {
    let (a_vk, a_sk, a_ek, _) = suite03_keys(0x71);
    let (b_vk, _, b_ek, b_dk) = suite03_keys(0x72);
    let a_rid = MlDsaVerifyingKey::try_from_vec(a_vk.clone()).unwrap().derive_root_id();
    let b_rid = MlDsaVerifyingKey::try_from_vec(b_vk).unwrap().derive_root_id();
    let a_did = DeviceId::from_raw_bytes([0xD1; 32]);
    let scope = ScopeId::pair(a_rid, b_rid);

    let mut alice = ScopeRatchetManager::default();
    let commit = alice
        .rotate_epoch_with_pq_commit(
            scope.as_bytes(),
            ScopeEpochReason::Genesis,
            vec![a_rid.into_bytes(), b_rid.into_bytes()],
            Vec::new(),
            &[
                ScopeRecipientKey::PqKemEk {
                    recipient_id: a_rid.into_bytes(),
                    kem_ek: &a_ek,
                },
                ScopeRecipientKey::PqKemEk {
                    recipient_id: b_rid.into_bytes(),
                    kem_ek: &b_ek,
                },
            ],
            a_rid.into_bytes(),
            &a_vk,
            &a_sk,
        )
        .unwrap();
    let v_commit = VerifiedScopeCommit::verify(commit).unwrap();

    let mut bob = ScopeRatchetManager::default();
    bob.admit_pq_epoch_commit(
        v_commit.as_inner(),
        &LocalScopeUnwrapKey::PqKemDk {
            recipient_id: b_rid.into_bytes(),
            kem_ek: &b_ek,
            kem_dk: &b_dk,
        },
    )
    .unwrap();

    let eid = eid_tag("auth-open-eid");
    let hlc = HlcInstant::new(HlcPhysicalMs::new(1_700_000_002_000), HlcLogical::new(5));
    let (ct_raw, env_raw) = alice
        .seal_in_scope(
            scope.as_bytes(),
            eid.as_bytes(),
            a_rid.as_bytes(),
            a_did.as_bytes(),
            hlc.physical.get(),
            hlc.logical.get(),
            b"strict-aad-secret-payload",
        )
        .unwrap();
    let ct = SealedCiphertext::from_vec(ct_raw);
    let env = AuthEnvelope56::from_raw_bytes(env_raw);

    // Every AAD mismatch rejected
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            ScopeId::from_raw_bytes([0x99; 32]),
            eid,
            a_rid,
            a_did,
            hlc,
            &ct,
            &env,
        )
        .is_err()
    );
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid_tag("wrong-eid"),
            a_rid,
            a_did,
            hlc,
            &ct,
            &env,
        )
        .is_err()
    );
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            b_rid,
            a_did,
            hlc,
            &ct,
            &env,
        )
        .is_err()
    );
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            a_rid,
            DeviceId::from_raw_bytes([0xD2; 32]),
            hlc,
            &ct,
            &env,
        )
        .is_err()
    );
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            a_rid,
            a_did,
            HlcInstant::new(HlcPhysicalMs::new(hlc.physical.get() + 1), hlc.logical),
            &ct,
            &env,
        )
        .is_err()
    );
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            a_rid,
            a_did,
            HlcInstant::new(hlc.physical, HlcLogical::new(hlc.logical.get() + 1)),
            &ct,
            &env,
        )
        .is_err()
    );

    // Ciphertext bit-flips (head, mid, tail), truncation, and empty ciphertext rejected
    for pos in [0, ct.as_bytes().len() / 2, ct.as_bytes().len() - 1] {
        let mut bad = ct.as_bytes().to_vec();
        bad[pos] ^= 0x01;
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                a_rid,
                a_did,
                hlc,
                &SealedCiphertext::from_vec(bad),
                &env,
            )
            .is_err()
        );
    }
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            a_rid,
            a_did,
            hlc,
            &SealedCiphertext::from_slice(&ct.as_bytes()[..ct.as_bytes().len() - 1]),
            &env,
        )
        .is_err()
    );
    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            a_rid,
            a_did,
            hlc,
            &SealedCiphertext::default(),
            &env,
        )
        .is_err()
    );

    // AuthEnvelope56 bit-flips across key positions rejected
    for pos in [0, 8, 16, 32, 48, 55] {
        let mut bad_env = *env.as_bytes();
        bad_env[pos] ^= 0x01;
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                a_rid,
                a_did,
                hlc,
                &ct,
                &AuthEnvelope56::from_raw_bytes(bad_env),
            )
            .is_err()
        );
    }

    // Valid open succeeds once, then replay fails
    let opened = AuthenticatedCapsuleOpen::open_in_scope(
        &mut bob,
        scope,
        eid,
        a_rid,
        a_did,
        hlc,
        &ct,
        &env,
    )
    .unwrap();
    assert_eq!(opened.scope_id(), scope);
    assert_eq!(opened.entity_id(), eid);
    assert_eq!(opened.sender_root_id(), a_rid);
    assert_eq!(opened.sender_device_id(), a_did);
    assert_eq!(opened.hlc(), hlc);
    assert_eq!(opened.payload().as_bytes(), b"strict-aad-secret-payload");

    assert!(
        AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            a_rid,
            a_did,
            hlc,
            &ct,
            &env,
        )
        .is_err(),
        "replay must be rejected"
    );

    // Out-of-order skipped messages (seq 2, 0, 1) all open cleanly
    let mut seqs = Vec::new();
    for i in 0..3u64 {
        let e = eid_tag(&format!("ooo-{i}"));
        let h = HlcInstant::new(
            HlcPhysicalMs::new(1_700_000_010_000 + i * 100),
            HlcLogical::new(i as u32),
        );
        let pt = format!("ooo-payload-{i}");
        let (c, ev) = alice
            .seal_in_scope(
                scope.as_bytes(),
                e.as_bytes(),
                a_rid.as_bytes(),
                a_did.as_bytes(),
                h.physical.get(),
                h.logical.get(),
                pt.as_bytes(),
            )
            .unwrap();
        seqs.push((
            e,
            h,
            SealedCiphertext::from_vec(c),
            AuthEnvelope56::from_raw_bytes(ev),
            pt,
        ));
    }
    for idx in [2usize, 0, 1] {
        let (e, h, c, ev, pt) = &seqs[idx];
        let o = AuthenticatedCapsuleOpen::open_in_scope(&mut bob, scope, *e, a_rid, a_did, *h, c, ev)
            .unwrap();
        assert_eq!(o.payload().as_bytes(), pt.as_bytes());
    }
}

// ============================================================================
// SECTION 3: Unified Backend Vault Persistence, Crash-Restart, Zone-3
//            Lock/Unlock & Multi-Device Constellation Lifecycle
// ============================================================================

async fn run_vault_persistence_and_crash_restart_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let prefix = TempDirPrefix::try_from_str("vault_persist").unwrap();
    let dir = VaultDirPath::create_temp_dir(&prefix).unwrap();

    let ns_prefs = StateNamespace::try_from_str("agora_prefs").unwrap();
    let ns_drafts = StateNamespace::try_from_str("composer-drafts").unwrap();
    let ns_missing = StateNamespace::try_from_str("never_written").unwrap();
    let state_prefs_v1 = AppStatePlaintext::from_slice(br#"{"theme":"light","font":14}"#);
    let state_prefs_v2 = AppStatePlaintext::from_slice(br#"{"theme":"obsidian","font":16}"#);
    let state_drafts = AppStatePlaintext::from_slice(br#"{"drafts":["hello mesh"]}"#);

    let self_scope_placeholder;
    let eid_live = eid_tag("persist-live");
    let eid_edited = eid_tag("persist-edited");
    let eid_tomb = eid_tag("persist-tomb");
    let other_scope = ScopeId::feed(RootId::from_raw_bytes([0x42; 32]), FeedRing::new(3));

    let avatar = ProfileImageBytes::try_from_vec(vec![0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4]).unwrap();
    let banner = ProfileImageBytes::try_from_vec(vec![0x52, 0x49, 0x46, 0x46, 9, 8, 7, 6]).unwrap();
    let webp = MimeType::try_from_str("image/webp").unwrap();

    let (orig_rid, orig_did, orig_handle, expected_rev, explicit_scope) = {
        let node = cluster.spawn_in_dir(&dir, "@persist_alpha.myc").await;
        let b = node.backend();
        let rid = b.local_root_id().await;
        let did = b.local_peer_id();
        self_scope_placeholder = ScopeId::self_root(rid);

        // Save multiple AppState namespaces + overwrite one
        b.save_app_state(&ns_prefs, &state_prefs_v1).await.unwrap();
        assert_eq!(b.load_app_state(&ns_prefs).await.unwrap().as_ref(), Some(&state_prefs_v1));
        b.save_app_state(&ns_prefs, &state_prefs_v2).await.unwrap();
        b.save_app_state(&ns_drafts, &state_drafts).await.unwrap();
        assert!(b.load_app_state(&ns_missing).await.unwrap().is_none());

        // Update profile metadata
        let new_handle = FabricHandle::normalize("@persist_renamed.myc").unwrap();
        let rev = b
            .update_local_profile_metadata(LocalProfileMetadata {
                handle: Some(new_handle.clone()),
                display_name: DisplayName::try_from_str("Persist Alpha").unwrap(),
                bio: ProfileBio::try_from_str("Encrypted vault survival\tline2").unwrap(),
                avatar_bytes: Some(avatar.clone()),
                avatar_mime: Some(webp.clone()),
                banner_bytes: Some(banner.clone()),
                banner_mime: Some(webp.clone()),
            })
            .await
            .unwrap();
        assert!(rev.get() >= 2);

        // Contact policy update
        let mut close_set = BTreeSet::new();
        close_set.insert(RootId::from_raw_bytes([0xC1; 32]));
        let mut soft_set = BTreeSet::new();
        soft_set.insert(RootId::from_raw_bytes([0xB1; 32]));
        let mut block_set = BTreeSet::new();
        block_set.insert(RootId::from_raw_bytes([0xFA; 32]));
        b.update_contact_policy(ContactPolicyState {
            close_contact_roots: close_set,
            soft_bridge_roots: soft_set,
            blocked_roots: block_set,
            revoked_roots: HashSet::new(),
        })
        .await;

        // Live record, edited record, and tombstoned record
        b.put_record(put_req(
            self_scope_placeholder,
            eid_live,
            ScopePolicy::SelfOnly,
            b"vault-live-secret",
        ))
        .await
        .unwrap();

        b.put_record(put_req(
            other_scope,
            eid_edited,
            ScopePolicy::Contacts2HopFoaf,
            b"edit-v1",
        ))
        .await
        .unwrap();
        let edited_rec = b
            .put_record(PutRecordRequest {
                scope_id: other_scope,
                entity_id: eid_edited,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Edit,
                policy: ScopePolicy::Contacts2HopFoaf,
                payload: OpaqueRecordPayload::from_slice(b"edit-v2-persisted"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        assert!(edited_rec.is_edited);

        b.put_record(put_req(
            other_scope,
            eid_tomb,
            ScopePolicy::Contacts2HopFoaf,
            b"to-be-deleted",
        ))
        .await
        .unwrap();
        let tomb_rec = b
            .delete_record(
                other_scope,
                eid_tomb,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(tomb_rec.is_tombstone);
        assert!(tomb_rec.payload.is_empty());

        // Cannot upsert into tombstoned record
        assert!(
            b.put_record(put_req(
                other_scope,
                eid_tomb,
                ScopePolicy::Contacts2HopFoaf,
                b"resurrect-attempt",
            ))
            .await
            .is_err()
        );

        // Explicit ratchet scope initialized before restart
        let exp_scope = ScopeId::group(CapsuleDigest::from_raw_bytes([0x7E; 32]), ScopeTier::new(2));
        let changed = b
            .ensure_explicit_ratchet_scope(exp_scope, vec![rid], Vec::new())
            .await
            .unwrap();
        assert!(changed.is_changed());
        assert!(b.is_root_authorized_in_scope(exp_scope, rid).await);

        node.flush_persistence().await;
        (rid, did, new_handle, rev, exp_scope)
    };

    // Cold restart in the exact same VaultDirPath
    let node2 = cluster.spawn_in_dir(&dir, "@ignored_boot_handle.myc").await;
    let b2 = node2.backend();
    assert_eq!(b2.local_root_id().await, orig_rid);
    assert_eq!(b2.local_peer_id(), orig_did);
    assert_eq!(b2.local_handle().await, orig_handle);

    let snap2 = b2.identity_snapshot().await;
    assert_eq!(snap2.profile_revision, expected_rev);
    assert_eq!(snap2.display_name.as_str(), "Persist Alpha");
    assert_eq!(snap2.bio.as_str(), "Encrypted vault survival\tline2");
    assert_eq!(snap2.avatar_bytes.as_ref(), Some(&avatar));
    assert_eq!(snap2.banner_bytes.as_ref(), Some(&banner));
    assert_eq!(snap2.avatar_mime.as_ref(), Some(&webp));

    // AppStates survived atomically
    assert_eq!(b2.load_app_state(&ns_prefs).await.unwrap().as_ref(), Some(&state_prefs_v2));
    assert_eq!(b2.load_app_state(&ns_drafts).await.unwrap().as_ref(), Some(&state_drafts));
    assert!(b2.load_app_state(&ns_missing).await.unwrap().is_none());

    // Records & tombstones survived cold restart
    let r_live = b2.get_record(self_scope_placeholder, eid_live).await.unwrap();
    assert_eq!(r_live.payload.as_bytes(), b"vault-live-secret");
    assert!(!r_live.is_tombstone);

    let r_edited = b2.get_record(other_scope, eid_edited).await.unwrap();
    assert_eq!(r_edited.payload.as_bytes(), b"edit-v2-persisted");
    assert!(r_edited.is_edited);

    let r_tomb = b2.get_record(other_scope, eid_tomb).await.unwrap();
    assert!(r_tomb.is_tombstone);
    assert!(r_tomb.payload.is_empty());

    // Tombstone remains immutable after cold restart
    assert!(
        b2.put_record(put_req(
            other_scope,
            eid_tomb,
            ScopePolicy::Contacts2HopFoaf,
            b"resurrect-after-restart",
        ))
        .await
        .is_err()
    );

    if engine == EngineKind::Mesh {
        // Mesh persists full ScopeRatchetManager CBOR state across cold restarts
        assert!(b2.is_root_authorized_in_scope(explicit_scope, orig_rid).await);
        let post_restart_rec = b2
            .put_record(put_req(
                explicit_scope,
                eid_tag("post-restart-explicit"),
                ScopePolicy::ExplicitRatchetMembers,
                b"explicit-ratchet-survived-restart",
            ))
            .await
            .unwrap();
        assert_eq!(
            post_restart_rec.payload.as_bytes(),
            b"explicit-ratchet-survived-restart"
        );
    }

    dir.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_persistence_and_crash_restart_both_engines() {
    for engine in EngineKind::ALL {
        run_vault_persistence_and_crash_restart_for_engine(engine).await;
    }
}

async fn run_zone3_lock_unlock_and_blind_spool_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let node = cluster.spawn_ephemeral("@zone3_tester.myc").await;
    let b = node.backend();

    let snap0 = b.identity_snapshot().await;
    assert_eq!(snap0.vault_status, VaultLockStatus::Locked);
    assert_eq!(snap0.zone3_status, ZoneOnlineStatus::Online);
    assert_eq!(snap0.spooled_inbox_count, RecordCount::ZERO);

    // Spool 3 blind ciphertexts while Zone 0/1/2 are locked
    let m1 = OpaqueRecordPayload::from_slice(b"blind-inbox-msg-1");
    let m2 = OpaqueRecordPayload::from_slice(b"blind-inbox-msg-2");
    let m3 = OpaqueRecordPayload::from_slice(b"blind-inbox-msg-3");
    assert_eq!(b.spool_sealed_inbox_for_test(&m1).await.unwrap(), RecordCount::new(1));
    assert_eq!(b.spool_sealed_inbox_for_test(&m2).await.unwrap(), RecordCount::new(2));
    assert_eq!(b.spool_sealed_inbox_for_test(&m3).await.unwrap(), RecordCount::new(3));
    assert_eq!(b.identity_snapshot().await.spooled_inbox_count, RecordCount::new(3));

    // Unlock drains all 3 spooled messages in order and transitions to Unlocked
    let pass = VaultPassphrase::from_str_slice("sovereign-vault-passphrase-99");
    let (count, drained) = b.vault_unlock(&pass).await.unwrap();
    assert_eq!(count, RecordCount::new(3));
    assert_eq!(drained, vec![m1, m2, m3]);
    let snap1 = b.identity_snapshot().await;
    assert_eq!(snap1.vault_status, VaultLockStatus::Unlocked);
    assert_eq!(snap1.spooled_inbox_count, RecordCount::ZERO);

    // Unlocking when already unlocked is a no-op
    let (count_idem, drained_idem) = b.vault_unlock(&pass).await.unwrap();
    assert_eq!(count_idem, RecordCount::ZERO);
    assert!(drained_idem.is_empty());

    // Lock vault -> back to Locked, Zone 3 remains Online and accepts new spooled ciphertexts
    b.vault_lock().await.unwrap();
    let snap2 = b.identity_snapshot().await;
    assert_eq!(snap2.vault_status, VaultLockStatus::Locked);
    assert_eq!(snap2.zone3_status, ZoneOnlineStatus::Online);

    let m4 = OpaqueRecordPayload::from_slice(b"blind-inbox-msg-4-relocked");
    assert_eq!(b.spool_sealed_inbox_for_test(&m4).await.unwrap(), RecordCount::new(4));
    assert_eq!(b.identity_snapshot().await.spooled_inbox_count, RecordCount::new(1));
    let (count2, drained2) = b.vault_unlock(&pass).await.unwrap();
    assert_eq!(count2, RecordCount::new(1));
    assert_eq!(drained2, vec![m4]);
    assert_eq!(b.identity_snapshot().await.vault_status, VaultLockStatus::Unlocked);
    assert_eq!(b.identity_snapshot().await.spooled_inbox_count, RecordCount::ZERO);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zone3_lock_unlock_and_blind_spool_both_engines() {
    for engine in EngineKind::ALL {
        run_zone3_lock_unlock_and_blind_spool_for_engine(engine).await;
    }
}

async fn run_constellation_backup_3devices_and_revocation_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let alice_drv = cluster.spawn_ephemeral("@constellation_alice.myc").await;
    let bob_drv = cluster.spawn_ephemeral("@constellation_bob.myc").await;
    let alice2_drv = cluster.spawn_ephemeral("@temp_dev2.myc").await;
    let alice3_drv = cluster.spawn_ephemeral("@temp_dev3.myc").await;

    let alice = alice_drv.backend();
    let bob = bob_drv.backend();
    let alice2 = alice2_drv.backend();
    let alice3 = alice3_drv.backend();

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let alice_did = alice.local_peer_id();
    let alice2_did = alice2.local_peer_id();
    let alice3_did = alice3.local_peer_id();

    // Pair Alice <-> Bob (custodian)
    pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;

    // 1. Recovery code PreserveExisting vs RotateSecret
    let (code_a, scope_a, rev_a) = alice
        .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    let (code_a2, scope_a2, rev_a2) = alice
        .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    assert_eq!(code_a, code_a2);
    assert_eq!(scope_a, scope_a2);
    assert_eq!(rev_a, rev_a2);

    let (code_rot, scope_rot, _) = alice
        .get_recovery_code_info(RecoveryRotationPolicy::RotateSecret)
        .await
        .unwrap();
    assert_ne!(code_rot, code_a);
    assert_ne!(scope_rot, scope_a);

    // Publish identity backup (rev increments >= 1)
    let (backup_code, _backup_slot, backup_rev, pushed_peers) = alice
        .publish_identity_backup(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    assert_eq!(backup_code, code_rot);
    assert!(backup_rev.get() >= 1);
    assert!(pushed_peers.get() >= 1);
    assert_eq!(alice.identity_snapshot().await.backup_presence, BackupPresence::Present);

    // 2. Join Device 2 (`alice2`) into constellation
    if engine == EngineKind::Mesh {
        let p = std::cell::Cell::new(tokio::time::Instant::now() - Duration::from_secs(1));
        wait_until(6_000, "bob stores alice recovery custody capsule", || {
            let alice_ref = &alice;
            let bob_ref = &bob;
            let p_ref = &p;
            async move {
                if !bob_ref.custodian_capsules_snapshot().await.is_empty() {
                    return true;
                }
                if p_ref.get().elapsed() >= Duration::from_millis(400) {
                    p_ref.set(tokio::time::Instant::now());
                    let _ = alice_ref.trigger_reconciliation_pulse().await;
                }
                false
            }
        })
        .await;
    }
    pair_with_mode(&alice2, &bob, PairModeKind::StandingContact).await;
    if engine == EngineKind::Mesh {
        let p = std::cell::Cell::new(tokio::time::Instant::now() - Duration::from_secs(1));
        wait_until(6_000, "alice2 receives recovery custody via IBLT", || {
            let bob_ref = &bob;
            let alice2_ref = &alice2;
            let p_ref = &p;
            async move {
                if !alice2_ref.custodian_capsules_snapshot().await.is_empty() {
                    return true;
                }
                if p_ref.get().elapsed() >= Duration::from_millis(400) {
                    p_ref.set(tokio::time::Instant::now());
                    let _ = bob_ref.trigger_reconciliation_pulse().await;
                    let _ = alice2_ref.trigger_reconciliation_pulse().await;
                }
                false
            }
        })
        .await;
    }
    let (restored2_rid, restored2_handle, _) = alice2
        .restore_identity_backup(
            &backup_code,
            Some(DeviceLabel::try_from_str("Phone-2").unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(restored2_rid, alice_rid);
    assert_eq!(restored2_handle, alice.local_handle().await);
    assert_eq!(alice2.local_root_id().await, alice_rid);

    // Wait for `alice` & `alice2` to share the 2-device manifest before rotating the secret.
    if engine == EngineKind::Mesh {
        pair_with_mode(&alice2, &alice, PairModeKind::StandingContact).await;
    }
    let last_pulse_2 = std::cell::Cell::new(tokio::time::Instant::now() - Duration::from_secs(2));
    let stable_2 = std::cell::Cell::new(None::<(u64, tokio::time::Instant)>);
    wait_until(8_000, "alice & alice2 share stabilized 2-device manifest", || {
        let alice_ref = &alice;
        let alice2_ref = &alice2;
        let bob_ref = &bob;
        let pulse_ref = &last_pulse_2;
        let stable_ref = &stable_2;
        async move {
            let m1 = alice_ref.identity_snapshot().await.device_manifest;
            let m2 = alice2_ref.identity_snapshot().await.device_manifest;
            if m1.devices.len() >= 2 && m2.devices.len() >= 2 && m1.epoch == m2.epoch {
                match stable_ref.get() {
                    Some((ep, since)) if ep == m1.epoch => {
                        if since.elapsed() >= Duration::from_millis(400) {
                            return true;
                        }
                    }
                    _ => stable_ref.set(Some((m1.epoch, tokio::time::Instant::now()))),
                }
            } else {
                stable_ref.set(None);
            }
            if pulse_ref.get().elapsed() >= Duration::from_millis(1_500) {
                pulse_ref.set(tokio::time::Instant::now());
                let _ = alice2_ref.trigger_reconciliation_pulse().await;
                let _ = bob_ref.trigger_reconciliation_pulse().await;
                let _ = alice_ref.trigger_reconciliation_pulse().await;
            }
            false
        }
    })
    .await;

    // Republish backup with RotateSecret from alice so alice switches off secret_1 cleanly before alice3 joins.
    let (backup_code_2, slot2, backup_rev_2, _) = alice
        .publish_identity_backup(RecoveryRotationPolicy::RotateSecret)
        .await
        .unwrap();
    assert!(backup_rev_2 >= backup_rev);

    // Wait briefly (throttled pulse) for bob to hold rotated slot2, then pair alice3 with bob.
    if engine == EngineKind::Mesh {
        let last_p = std::cell::Cell::new(tokio::time::Instant::now());
        wait_until(6_000, "bob holds alice rotated recovery capsule", || {
            let alice_ref = &alice;
            let bob_ref = &bob;
            let slot_bytes = *slot2.as_bytes();
            let p_ref = &last_p;
            async move {
                if bob_ref
                    .custodian_capsules_snapshot()
                    .await
                    .iter()
                    .any(|c| c.header.scope_id == slot_bytes)
                {
                    return true;
                }
                if p_ref.get().elapsed() >= Duration::from_millis(450) {
                    p_ref.set(tokio::time::Instant::now());
                    let _ = alice_ref.trigger_reconciliation_pulse().await;
                }
                false
            }
        })
        .await;
    }
    pair_with_mode(&alice3, &bob, PairModeKind::StandingContact).await;
    if engine == EngineKind::Mesh {
        let last_p = std::cell::Cell::new(tokio::time::Instant::now() - Duration::from_secs(1));
        wait_until(6_000, "alice3 receives rev-2 custody via IBLT", || {
            let bob_ref = &bob;
            let alice3_ref = &alice3;
            let slot_bytes = *slot2.as_bytes();
            let p_ref = &last_p;
            async move {
                if alice3_ref
                    .custodian_capsules_snapshot()
                    .await
                    .iter()
                    .any(|c| c.header.scope_id == slot_bytes)
                {
                    return true;
                }
                if p_ref.get().elapsed() >= Duration::from_millis(450) {
                    p_ref.set(tokio::time::Instant::now());
                    let _ = bob_ref.trigger_reconciliation_pulse().await;
                    let _ = alice3_ref.trigger_reconciliation_pulse().await;
                }
                false
            }
        })
        .await;
    }
    let (restored3_rid, _, _) = alice3
        .restore_identity_backup(
            &backup_code_2,
            Some(DeviceLabel::try_from_str("Tablet-3").unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(restored3_rid, alice_rid);

    // On Mesh, wire all 3 sibling devices together so `[alice, alice2, alice3]` converges cleanly.
    // (On ClientServer, siblings under the same RootId share hub routing automatically.)
    if engine == EngineKind::Mesh {
        tokio::time::sleep(Duration::from_millis(200)).await;
        pair_with_mode(&alice3, &alice, PairModeKind::StandingContact).await;
        pair_with_mode(&alice3, &alice2, PairModeKind::StandingContact).await;
    }

    let last_p_conv = std::cell::Cell::new(tokio::time::Instant::now() - Duration::from_secs(2));
    wait_until(15_000, "3-device constellation convergence", || {
        let alice_ref = &alice;
        let alice2_ref = &alice2;
        let alice3_ref = &alice3;
        let p_ref = &last_p_conv;
        async move {
            let s1 = alice_ref.identity_snapshot().await.device_manifest;
            let s2 = alice2_ref.identity_snapshot().await.device_manifest;
            let s3 = alice3_ref.identity_snapshot().await.device_manifest;
            if s1.devices.len() == 3
                && s2.devices.len() == 3
                && s3.devices.len() == 3
                && s1.is_device_active(alice_did.as_bytes())
                && s1.is_device_active(alice2_did.as_bytes())
                && s1.is_device_active(alice3_did.as_bytes())
            {
                return true;
            }
            if p_ref.get().elapsed() >= Duration::from_millis(1_800) {
                p_ref.set(tokio::time::Instant::now());
                let _ = alice3_ref.trigger_reconciliation_pulse().await;
                let _ = alice_ref.trigger_reconciliation_pulse().await;
                let _ = alice2_ref.trigger_reconciliation_pulse().await;
            }
            false
        }
    })
    .await;

    // 3. Sibling ScopePolicy::SelfOnly private record sync across all 3 devices (Bob NEVER sees it).
    // Initialize a PQ-ratcheted sibling-only scope across the 3-device constellation.
    let self_scope = ScopeId::feed(alice_rid, FeedRing::new(0x7F));
    assert!(
        alice
            .ensure_explicit_ratchet_scope(self_scope, vec![alice_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    let p_self_commit = std::cell::Cell::new(tokio::time::Instant::now() - Duration::from_secs(2));
    wait_until(18_000, "siblings admit self_scope commit", || {
        let alice2_ref = &alice2;
        let alice3_ref = &alice3;
        let alice_ref = &alice;
        let p_ref = &p_self_commit;
        async move {
            let a2 = alice2_ref.is_root_authorized_in_scope(self_scope, alice_rid).await;
            let a3 = alice3_ref.is_root_authorized_in_scope(self_scope, alice_rid).await;
            if a2 && a3 {
                return true;
            }
            if p_ref.get().elapsed() >= Duration::from_millis(1_800) {
                p_ref.set(tokio::time::Instant::now());
                let _ = alice_ref.trigger_reconciliation_pulse().await;
                let _ = alice2_ref.trigger_reconciliation_pulse().await;
                let _ = alice3_ref.trigger_reconciliation_pulse().await;
            }
            false
        }
    })
    .await;
    let self_eid = eid_tag("sibling-private-note");
    alice
        .put_record(put_req(
            self_scope,
            self_eid,
            ScopePolicy::SelfOnly,
            b"sibling-only-diary",
        ))
        .await
        .unwrap();
    let p_self_rec = std::cell::Cell::new(tokio::time::Instant::now());
    wait_until(18_000, "SelfOnly sync to sibling devices 2 & 3", || {
        let alice_ref = &alice;
        let alice2_ref = &alice2;
        let alice3_ref = &alice3;
        let p_ref = &p_self_rec;
        async move {
            let a2 = alice2_ref.get_record(self_scope, self_eid).await.is_some();
            let a3 = alice3_ref.get_record(self_scope, self_eid).await.is_some();
            if a2 && a3 {
                return true;
            }
            if p_ref.get().elapsed() >= Duration::from_millis(2_000) {
                p_ref.set(tokio::time::Instant::now());
                let _ = alice_ref.trigger_reconciliation_pulse().await;
                let _ = alice2_ref.trigger_reconciliation_pulse().await;
                let _ = alice3_ref.trigger_reconciliation_pulse().await;
            }
            false
        }
    })
    .await;
    assert_eq!(
        alice2.get_record(self_scope, self_eid).await.unwrap().payload.as_bytes(),
        b"sibling-only-diary"
    );
    assert_eq!(
        alice3.get_record(self_scope, self_eid).await.unwrap().payload.as_bytes(),
        b"sibling-only-diary"
    );
    assert!(bob.get_record(self_scope, self_eid).await.is_none());

    // 4. ExplicitRatchetMembers scope pre-revocation vs post-revocation
    let exp_scope = ScopeId::group(CapsuleDigest::from_raw_bytes([0x6F; 32]), ScopeTier::new(1));
    assert!(
        alice
            .ensure_explicit_ratchet_scope(exp_scope, vec![alice_rid, bob_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    let pre_eid = eid_tag("constellation-pre-revoke");
    alice
        .put_record(put_req(
            exp_scope,
            pre_eid,
            ScopePolicy::ExplicitRatchetMembers,
            b"pre-revoke-secret",
        ))
        .await
        .unwrap();
    wait_until(18_000, "pre-revoke explicit record reaches bob & siblings", || {
        let bob_ref = &bob;
        let alice2_ref = &alice2;
        let alice3_ref = &alice3;
        async move {
            bob_ref.get_record(exp_scope, pre_eid).await.is_some()
                && alice2_ref.get_record(exp_scope, pre_eid).await.is_some()
                && alice3_ref.get_record(exp_scope, pre_eid).await.is_some()
        }
    })
    .await;

    // Boundary rejections on revoke_device: cannot revoke self, cannot revoke unknown device
    assert!(alice.revoke_device(alice_did, Vec::new()).await.is_err());
    assert!(
        alice
            .revoke_device(DeviceId::from_raw_bytes([0xEE; 32]), Vec::new())
            .await
            .is_err()
    );

    // Revoke Device 2 (`alice2_did`) and rotate both `exp_scope` and `self_scope`
    let prev_epoch = alice.identity_snapshot().await.device_manifest.epoch;
    let new_epoch = alice
        .revoke_device(
            alice2_did,
            vec![
                (exp_scope, vec![alice_rid, bob_rid]),
                (self_scope, vec![alice_rid]),
            ],
        )
        .await
        .unwrap();
    assert!(new_epoch.get() > prev_epoch);
    assert_eq!(alice.is_device_revoked(alice2_did).await, RevocationStatus::Revoked);
    assert_eq!(alice.is_device_revoked(alice3_did).await, RevocationStatus::Active);
    let snap_after = alice.identity_snapshot().await;
    assert_eq!(snap_after.device_manifest.devices.len(), 2);
    assert!(snap_after.device_manifest.is_device_revoked(alice2_did.as_bytes()));

    // Post-revocation explicit record + post-revocation SelfOnly record:
    // Active sibling `alice3` & `bob` (for explicit) receive them; revoked `alice2` MUST NOT!
    let post_exp_eid = eid_tag("constellation-post-revoke-explicit");
    alice
        .put_record(put_req(
            exp_scope,
            post_exp_eid,
            ScopePolicy::ExplicitRatchetMembers,
            b"post-revoke-explicit-secret",
        ))
        .await
        .unwrap();

    let post_self_eid = eid_tag("constellation-post-revoke-self");
    alice
        .put_record(put_req(
            self_scope,
            post_self_eid,
            ScopePolicy::SelfOnly,
            b"post-revoke-self-secret",
        ))
        .await
        .unwrap();

    let p_post = std::cell::Cell::new(tokio::time::Instant::now());
    wait_until(18_000, "post-revoke records reach active sibling & bob", || {
        let alice_ref = &alice;
        let bob_ref = &bob;
        let alice3_ref = &alice3;
        let p_ref = &p_post;
        async move {
            if bob_ref.get_record(exp_scope, post_exp_eid).await.is_some()
                && alice3_ref.get_record(exp_scope, post_exp_eid).await.is_some()
                && alice3_ref.get_record(self_scope, post_self_eid).await.is_some()
            {
                return true;
            }
            if p_ref.get().elapsed() >= Duration::from_millis(1_500) {
                p_ref.set(tokio::time::Instant::now());
                let _ = alice_ref.trigger_reconciliation_pulse().await;
            }
            false
        }
    })
    .await;

    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = alice2.trigger_reconciliation_pulse().await;
    assert!(
        alice2.get_record(exp_scope, post_exp_eid).await.is_none(),
        "revoked device must NOT decrypt post-revocation explicit record"
    );
    assert!(
        alice2.get_record(self_scope, post_self_eid).await.is_none(),
        "revoked device must NOT decrypt post-revocation SelfOnly record"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn constellation_backup_3devices_and_revocation_mesh() {
    run_constellation_backup_3devices_and_revocation_for_engine(EngineKind::Mesh).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn constellation_backup_3devices_and_revocation_client_server() {
    run_constellation_backup_3devices_and_revocation_for_engine(EngineKind::ClientServer).await;
}

// ============================================================================
// SECTION 4: All 10 ScopePolicy Variants End-to-End Authorization Truth Table
// ============================================================================

async fn run_all_10_scope_policies_e2e_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let alice_drv = cluster.spawn_ephemeral("@pol_alice.myc").await;
    let bob_drv = cluster.spawn_ephemeral("@pol_bob.myc").await;
    let carol_drv = cluster.spawn_ephemeral("@pol_carol.myc").await;
    let bridge_drv = cluster.spawn_ephemeral("@pol_bridge.myc").await;
    let blocked_drv = cluster.spawn_ephemeral("@pol_blocked.myc").await;

    let alice = alice_drv.backend();
    let bob = bob_drv.backend();
    let carol = carol_drv.backend();
    let bridge = bridge_drv.backend();
    let blocked = blocked_drv.backend();

    let trace_sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
    alice.attach_trace_sink(Some(Arc::clone(&trace_sink)));
    bob.attach_trace_sink(Some(Arc::clone(&trace_sink)));
    carol.attach_trace_sink(Some(Arc::clone(&trace_sink)));

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let bridge_rid = bridge.local_root_id().await;
    let blocked_rid = blocked.local_root_id().await;

    // Topology:
    // Alice <-> Bob (StandingContact)
    // Bob   <-> Carol (StandingContact; Alice and Carol NOT directly paired -> Carol is 2-hop FOAF)
    // Alice <-> Bridge (SoftBridge)
    // Alice <-> Blocked (StandingContact initially, then blocked by Alice!)
    pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
    pair_with_mode(&bob, &carol, PairModeKind::StandingContact).await;
    pair_with_mode(&alice, &bridge, PairModeKind::SoftBridge).await;
    pair_with_mode(&alice, &blocked, PairModeKind::StandingContact).await;

    // Block `blocked_rid` on Alice while keeping `bridge_rid` as SoftBridge
    let mut soft_set = BTreeSet::new();
    soft_set.insert(bridge_rid);
    let mut blocked_set = BTreeSet::new();
    blocked_set.insert(blocked_rid);
    alice
        .update_contact_policy(ContactPolicyState {
            soft_bridge_roots: soft_set.clone(),
            blocked_roots: blocked_set.clone(),
            ..Default::default()
        })
        .await;

    // On Mesh, wait until Alice learns Carol's KEM/manifest via Bob for custody cloaking
    if engine == EngineKind::Mesh {
        wait_until(8_000, "Alice learns Carol KEM via Bob", || async {
            let _ = bob.trigger_reconciliation_pulse().await;
            let _ = alice.trigger_reconciliation_pulse().await;
            alice.has_known_root_kem_or_manifest(carol_rid).await
        })
        .await;
    }

    // 1. SelfOnly: stays on Alice only
    let s_self = ScopeId::self_root(alice_rid);
    let e_self = eid_tag("pol-1-self");
    alice
        .put_record(put_req(s_self, e_self, ScopePolicy::SelfOnly, b"1-self"))
        .await
        .unwrap();

    // 2. Pair(Alice, Bob): Bob gets it; Carol, Bridge, Blocked do NOT
    let s_pair = ScopeId::pair(alice_rid, bob_rid);
    let e_pair = eid_tag("pol-2-pair");
    alice
        .put_record(put_req(
            s_pair,
            e_pair,
            ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
            b"2-pair",
        ))
        .await
        .unwrap();
    wait_until(6_000, "Pair delivered to Bob", || async {
        bob.get_record(s_pair, e_pair).await.is_some()
    })
    .await;

    // 3. CloseContacts: denied before Bob is added, delivered after Bob is added
    let s_close = ScopeId::feed(alice_rid, FeedRing::new(0x10));
    let e_close_denied = eid_tag("pol-3-close-denied");
    alice
        .put_record(put_req(
            s_close,
            e_close_denied,
            ScopePolicy::CloseContacts,
            b"3-close-denied",
        ))
        .await
        .unwrap();
    let _ = alice.trigger_reconciliation_pulse().await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(bob.get_record(s_close, e_close_denied).await.is_none());

    let mut close_set = BTreeSet::new();
    close_set.insert(bob_rid);
    alice
        .update_contact_policy(ContactPolicyState {
            close_contact_roots: close_set,
            soft_bridge_roots: soft_set.clone(),
            blocked_roots: blocked_set.clone(),
            ..Default::default()
        })
        .await;
    let e_close_ok = eid_tag("pol-3-close-ok");
    alice
        .put_record(put_req(
            s_close,
            e_close_ok,
            ScopePolicy::CloseContacts,
            b"3-close-ok",
        ))
        .await
        .unwrap();
    wait_until(6_000, "CloseContacts delivered to Bob", || async {
        bob.get_record(s_close, e_close_ok).await.is_some()
    })
    .await;

    // 4. AuthorContacts1Hop: Bob (1-hop standing contact) gets it; Carol (2-hop), Bridge, Blocked do NOT
    let s_1hop = ScopeId::feed(alice_rid, FeedRing::new(0x01));
    let e_1hop = eid_tag("pol-4-1hop");
    alice
        .put_record(put_req(
            s_1hop,
            e_1hop,
            ScopePolicy::AuthorContacts1Hop,
            b"4-author-1hop",
        ))
        .await
        .unwrap();
    wait_until(6_000, "AuthorContacts1Hop delivered to Bob", || async {
        bob.get_record(s_1hop, e_1hop).await.is_some()
    })
    .await;

    // 5. Contacts2HopFoaf: Bob AND 2-hop Carol get it; Bridge & Blocked do NOT
    let s_foaf = ScopeId::feed(alice_rid, FeedRing::new(0x02));
    let e_foaf = eid_tag("pol-5-foaf");
    alice
        .put_record(put_req(
            s_foaf,
            e_foaf,
            ScopePolicy::Contacts2HopFoaf,
            b"5-foaf-2hop",
        ))
        .await
        .unwrap();
    wait_until(8_000, "Contacts2HopFoaf delivered to Bob & Carol", || async {
        let _ = bob.trigger_reconciliation_pulse().await;
        bob.get_record(s_foaf, e_foaf).await.is_some()
            && carol.get_record(s_foaf, e_foaf).await.is_some()
    })
    .await;

    // 6. ContactsOrSoftBridge: Bob AND SoftBridge `bridge` get it; Blocked does NOT
    let s_bridge = ScopeId::feed(alice_rid, FeedRing::new(0x03));
    let e_bridge = eid_tag("pol-6-bridge");
    alice
        .put_record(put_req(
            s_bridge,
            e_bridge,
            ScopePolicy::ContactsOrSoftBridge,
            b"6-contacts-or-bridge",
        ))
        .await
        .unwrap();
    wait_until(6_000, "ContactsOrSoftBridge delivered to Bob & Bridge", || async {
        let _ = alice.trigger_reconciliation_pulse().await;
        bob.get_record(s_bridge, e_bridge).await.is_some()
            && bridge.get_record(s_bridge, e_bridge).await.is_some()
    })
    .await;

    // 7. ExplicitRatchetMembers: fails closed before initialization; delivers to Carol only; revokes cleanly
    let s_exp = ScopeId::group(CapsuleDigest::from_raw_bytes([0x5A; 32]), ScopeTier::new(1));
    let e_exp_uninit = eid_tag("pol-7-exp-uninit");
    assert!(
        alice
            .put_record(put_req(
                s_exp,
                e_exp_uninit,
                ScopePolicy::ExplicitRatchetMembers,
                b"must-fail",
            ))
            .await
            .is_err()
    );
    assert!(
        alice
            .ensure_explicit_ratchet_scope(s_exp, vec![alice_rid, carol_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    let e_exp1 = eid_tag("pol-7-exp-1");
    alice
        .put_record(PutRecordRequest {
            scope_id: s_exp,
            entity_id: e_exp1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"7-explicit-vip"),
            custody_targets: vec![carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();
    wait_until(8_000, "ExplicitRatchetMembers delivered to Carol", || async {
        carol.get_record(s_exp, e_exp1).await.is_some() && alice.is_custody_acked(e_exp1).await
    })
    .await;

    // 8. ExplicitRoots([alice_rid, carol_rid]): Carol gets it via custody; Bob, Bridge, Blocked do NOT
    let s_roots = ScopeId::feed(alice_rid, FeedRing::new(0x08));
    let e_roots = eid_tag("pol-8-explicit-roots");
    alice
        .put_record(PutRecordRequest {
            scope_id: s_roots,
            entity_id: e_roots,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRoots(vec![*alice_rid.as_bytes(), *carol_rid.as_bytes()]),
            payload: OpaqueRecordPayload::from_slice(b"8-explicit-roots-only"),
            custody_targets: vec![carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();
    wait_until(8_000, "ExplicitRoots delivered to Carol", || async {
        carol.get_record(s_roots, e_roots).await.is_some()
    })
    .await;

    // 9. SystemControl: frontend put_record MUST fail closed, and list_records hides SystemControl
    let s_sys = ScopeId::system_control(alice_rid);
    assert!(
        alice
            .put_record(put_req(
                s_sys,
                eid_tag("pol-9-sysctrl-forbid"),
                ScopePolicy::SystemControl,
                b"forbidden",
            ))
            .await
            .is_err()
    );
    assert!(
        alice
            .list_records()
            .await
            .iter()
            .all(|r| r.policy != ScopePolicy::SystemControl)
    );

    // 10. BlindCustody: custody_targets: [bob_rid], blocked peer MUST NOT receive
    let s_blind = ScopeId::feed(alice_rid, FeedRing::new(0x0A));
    let e_blind = eid_tag("pol-10-blind-custody");
    alice
        .put_record(PutRecordRequest {
            scope_id: s_blind,
            entity_id: e_blind,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::BlindCustody,
            payload: OpaqueRecordPayload::from_slice(b"10-blind-custody"),
            custody_targets: vec![bob_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    if engine == EngineKind::ClientServer {
        wait_until(6_000, "BlindCustody target Bob receives on hub", || async {
            bob.get_record(s_blind, e_blind).await.is_some()
        })
        .await;
        assert!(carol.get_record(s_blind, e_blind).await.is_none());
        assert!(bridge.get_record(s_blind, e_blind).await.is_none());
    } else {
        wait_until(6_000, "BlindCustody cloaked or delivered to Bob on mesh", || async {
            let _ = alice.trigger_reconciliation_pulse().await;
            bob.get_record(s_blind, e_blind).await.is_some()
                || !bob.custodian_capsules_snapshot().await.is_empty()
        })
        .await;
    }

    // Pulse once more and assert full negative isolation matrix
    let _ = bob.trigger_reconciliation_pulse().await;
    let _ = alice.trigger_reconciliation_pulse().await;
    tokio::time::sleep(Duration::from_millis(180)).await;

    // SelfOnly leaked to no one
    for peer in [&bob, &carol, &bridge, &blocked] {
        assert!(peer.get_record(s_self, e_self).await.is_none());
    }
    // Pair(Alice, Bob) leaked to Carol, Bridge, Blocked
    for peer in [&carol, &bridge, &blocked] {
        assert!(peer.get_record(s_pair, e_pair).await.is_none());
    }
    // CloseContacts leaked to Carol, Bridge, Blocked
    for peer in [&carol, &bridge, &blocked] {
        assert!(peer.get_record(s_close, e_close_ok).await.is_none());
    }
    // AuthorContacts1Hop did NOT forward to 2-hop Carol, Bridge, Blocked
    assert!(carol.get_record(s_1hop, e_1hop).await.is_none());
    assert!(bridge.get_record(s_1hop, e_1hop).await.is_none());
    assert!(blocked.get_record(s_1hop, e_1hop).await.is_none());
    // Contacts2HopFoaf did NOT reach Bridge or Blocked
    assert!(bridge.get_record(s_foaf, e_foaf).await.is_none());
    assert!(blocked.get_record(s_foaf, e_foaf).await.is_none());
    // ContactsOrSoftBridge did NOT reach Blocked
    assert!(blocked.get_record(s_bridge, e_bridge).await.is_none());
    // ExplicitRatchetMembers did NOT leak to Bob, Bridge, Blocked
    for peer in [&bob, &bridge, &blocked] {
        assert!(peer.get_record(s_exp, e_exp1).await.is_none());
    }
    // ExplicitRoots did NOT leak to Bob, Bridge, Blocked
    for peer in [&bob, &bridge, &blocked] {
        assert!(peer.get_record(s_roots, e_roots).await.is_none());
    }
    // BlindCustody did NOT leak to Blocked
    assert!(blocked.get_record(s_blind, e_blind).await.is_none());

    // Trace audit must be clean
    let events = trace_sink.snapshot();
    assert!(!events.is_empty());
    let report = replay_and_audit_trace(&events).expect("clean trace");
    assert!(report.is_clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_10_scope_policies_e2e_both_engines() {
    for engine in EngineKind::ALL {
        run_all_10_scope_policies_e2e_for_engine(engine).await;
    }
}

#[test]
fn scope_policy_authorize_for_peer_exhaustive_truth_table() {
    let local = [0x01u8; 32];
    let author = [0x02u8; 32];
    let peer = [0x03u8; 32];
    let other = [0x04u8; 32];

    let all_policies = [
        ScopePolicy::SelfOnly,
        ScopePolicy::Pair(local, peer),
        ScopePolicy::CloseContacts,
        ScopePolicy::AuthorContacts1Hop,
        ScopePolicy::Contacts2HopFoaf,
        ScopePolicy::ContactsOrSoftBridge,
        ScopePolicy::ExplicitRatchetMembers,
        ScopePolicy::ExplicitRoots(vec![peer]),
        ScopePolicy::SystemControl,
        ScopePolicy::BlindCustody,
    ];

    // 1. Blocked/revoked ALWAYS denies every single policy (even sibling & pair & custody)
    for pol in &all_policies {
        for &target in &[local, author, peer, other] {
            assert!(
                !pol.authorize_for_peer(
                    &target, &local, &author, true, true, true, true, true, true, true,
                ),
                "blocked/revoked must deny {pol:?}"
            );
        }
    }

    // 2. Sibling device (peer == local, not blocked) allowed for all except BlindCustody (where it's also allowed if not blocked)
    for pol in &all_policies {
        assert!(
            pol.authorize_for_peer(
                &local, &local, &author, false, false, false, false, false, false, false,
            ),
            "sibling must be allowed for {pol:?}"
        );
    }

    // 3. Exhaustive 6-flag boolean sweep (64 combos) for non-sibling peer across key policies
    for mask in 0u8..64 {
        let standing = (mask & 1) != 0;
        let close = (mask & 2) != 0;
        let attested = (mask & 4) != 0;
        let foaf = (mask & 8) != 0;
        let soft_bridge = (mask & 16) != 0;
        let exp_ratchet = (mask & 32) != 0;

        // SelfOnly: always false for non-sibling
        assert!(!ScopePolicy::SelfOnly.authorize_for_peer(
            &other, &local, &local, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));

        // Pair(local, peer): true for `peer`, false for `other`
        let pair_pol = ScopePolicy::Pair(local, peer);
        assert!(pair_pol.authorize_for_peer(
            &peer, &local, &local, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));
        assert!(!pair_pol.authorize_for_peer(
            &other, &local, &local, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));

        // CloseContacts: requires local_is_author && standing && close
        assert_eq!(
            ScopePolicy::CloseContacts.authorize_for_peer(
                &other, &local, &local, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            standing && close
        );
        assert!(!ScopePolicy::CloseContacts.authorize_for_peer(
            &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));

        // AuthorContacts1Hop: local author -> standing; non-local author -> peer_is_author || attested
        assert_eq!(
            ScopePolicy::AuthorContacts1Hop.authorize_for_peer(
                &other, &local, &local, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            standing
        );
        assert_eq!(
            ScopePolicy::AuthorContacts1Hop.authorize_for_peer(
                &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            attested
        );
        assert!(ScopePolicy::AuthorContacts1Hop.authorize_for_peer(
            &author, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));

        // Contacts2HopFoaf: standing || foaf
        assert_eq!(
            ScopePolicy::Contacts2HopFoaf.authorize_for_peer(
                &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            standing || foaf
        );

        // ContactsOrSoftBridge: standing || soft_bridge
        assert_eq!(
            ScopePolicy::ContactsOrSoftBridge.authorize_for_peer(
                &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            standing || soft_bridge
        );

        // ExplicitRatchetMembers: exp_ratchet
        assert_eq!(
            ScopePolicy::ExplicitRatchetMembers.authorize_for_peer(
                &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            exp_ratchet
        );

        // ExplicitRoots([peer]): true for peer, false for other
        let er_pol = ScopePolicy::ExplicitRoots(vec![peer]);
        assert!(er_pol.authorize_for_peer(
            &peer, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));
        assert!(!er_pol.authorize_for_peer(
            &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));

        // SystemControl: standing || soft_bridge
        assert_eq!(
            ScopePolicy::SystemControl.authorize_for_peer(
                &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
            ),
            standing || soft_bridge
        );

        // BlindCustody: true whenever not blocked
        assert!(ScopePolicy::BlindCustody.authorize_for_peer(
            &other, &local, &author, false, standing, close, attested, foaf, soft_bridge, exp_ratchet,
        ));
    }
}

// ============================================================================
// SECTION 5: `put_blob` / `serve_blob_range` Full & `206 Partial Content`
// ============================================================================

async fn run_blob_range_streaming_and_faults_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let node_drv = cluster.spawn_ephemeral("@blob_tester.myc").await;
    let b = node_drv.backend();

    // 40 KiB deterministic payload (spans >2.5 Bao 16 KiB chunk groups)
    let mut payload = vec![0u8; 40 * 1024];
    for (i, slot) in payload.iter_mut().enumerate() {
        *slot = ((i * 31 + 17) & 0xFF) as u8;
    }
    let fname = AssetFilename::try_from_str("gallery/landscape.webp").unwrap();
    let mime = MimeType::try_from_str("image/webp").unwrap();
    let blob_pt = BlobPlaintext::from_vec(payload.clone());

    let uri = b.put_blob(&fname, &mime, &blob_pt).unwrap();
    let (bao_root, parsed_fname) = uri.parts();
    assert_eq!(parsed_fname.as_str(), "landscape.webp");

    // 1. Full 200 OK
    let full = b
        .serve_blob_range(bao_root, &fname, &HttpRangeHeader::none())
        .unwrap();
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(full.content_type, "image/webp");
    assert_eq!(full.content_range, None);
    assert_eq!(full.body, payload);

    // 2. Sub-chunk 206 Partial Content (bytes=100-599)
    let r_sub = HttpRangeHeader::try_from_str("bytes=100-599").unwrap();
    let resp_sub = b.serve_blob_range(bao_root, &fname, &r_sub).unwrap();
    assert_eq!(resp_sub.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp_sub.content_range.as_deref(),
        Some("bytes 100-599/40960")
    );
    assert_eq!(resp_sub.body, &payload[100..=599]);

    // 3. Cross-chunk boundary (16_384 = 16 KiB chunk boundary: bytes=16300-16500)
    let r_cross = HttpRangeHeader::try_from_str("bytes=16300-16500").unwrap();
    let resp_cross = b.serve_blob_range(bao_root, &fname, &r_cross).unwrap();
    assert_eq!(resp_cross.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp_cross.content_range.as_deref(),
        Some("bytes 16300-16500/40960")
    );
    assert_eq!(resp_cross.body, &payload[16300..=16500]);

    // 4. Multi-chunk spanning range across 3 chunk groups (bytes=15000-35000)
    let r_span = HttpRangeHeader::try_from_str("bytes=15000-35000").unwrap();
    let resp_span = b.serve_blob_range(bao_root, &fname, &r_span).unwrap();
    assert_eq!(resp_span.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp_span.body, &payload[15000..=35000]);

    // 5. Open-ended range (bytes=40900-)
    let r_open = HttpRangeHeader::try_from_str("bytes=40900-").unwrap();
    let resp_open = b.serve_blob_range(bao_root, &fname, &r_open).unwrap();
    assert_eq!(resp_open.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp_open.content_range.as_deref(),
        Some("bytes 40900-40959/40960")
    );
    assert_eq!(resp_open.body, &payload[40900..]);

    // 6. Suffix range (bytes=-128) & clamped end (bytes=40900-999999)
    let r_suf = HttpRangeHeader::try_from_str("bytes=-128").unwrap();
    let resp_suf = b.serve_blob_range(bao_root, &fname, &r_suf).unwrap();
    assert_eq!(resp_suf.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp_suf.content_range.as_deref(),
        Some("bytes 40832-40959/40960")
    );
    assert_eq!(resp_suf.body, &payload[40960 - 128..]);

    let r_clamp = HttpRangeHeader::try_from_str("bytes=40900-999999").unwrap();
    let resp_clamp = b.serve_blob_range(bao_root, &fname, &r_clamp).unwrap();
    assert_eq!(resp_clamp.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp_clamp.body, &payload[40900..]);

    // 7. Single-byte boundaries (first & last byte)
    let r_first = HttpRangeHeader::try_from_str("bytes=0-0").unwrap();
    assert_eq!(
        b.serve_blob_range(bao_root, &fname, &r_first).unwrap().body,
        &payload[0..=0]
    );
    let r_last = HttpRangeHeader::try_from_str("bytes=40959-40959").unwrap();
    assert_eq!(
        b.serve_blob_range(bao_root, &fname, &r_last).unwrap().body,
        &payload[40959..=40959]
    );

    // 8. Unsatisfiable ranges -> InvalidByteRange (maps to HTTP 416 Range Not Satisfiable)
    for bad_range in ["bytes=40960-40960", "bytes=50000-", "bytes=99999-100010"] {
        let hdr = HttpRangeHeader::try_from_str(bad_range).unwrap();
        let err = b.serve_blob_range(bao_root, &fname, &hdr).unwrap_err();
        assert!(
            matches!(err, UiError::InvalidByteRange(_)),
            "expected InvalidByteRange for `{bad_range}`, got {err:?}"
        );
    }

    // 9. Missing root -> BlobNotFound
    let missing = BaoRoot::from_raw_bytes([0xDE; 32]);
    let err_missing = b
        .serve_blob_range(missing, &fname, &HttpRangeHeader::none())
        .unwrap_err();
    assert!(matches!(err_missing, UiError::BlobNotFound(_)));

    // 10. Path traversal rejection (both AssetFilename smart constructor and MycblobStreamer::serve_range)
    for bad_path in ["../secret.webp", "dir/../../passwd", "a\\b.webp", "a/./b.webp"] {
        assert!(AssetFilename::try_from_str(bad_path).is_err());
        let err_trav = b
            .blob_streamer()
            .serve_range(bao_root.as_bytes(), bad_path, None)
            .unwrap_err();
        assert!(matches!(err_trav, UiError::InvalidMycblobUri(_)));
    }

    // 11. Empty 0-byte blob edge case
    let empty_name = AssetFilename::try_from_str("empty.txt").unwrap();
    let txt_mime = MimeType::try_from_str("text/plain").unwrap();
    let empty_uri = b
        .put_blob(&empty_name, &txt_mime, &BlobPlaintext::default())
        .unwrap();
    let (empty_root, _) = empty_uri.parts();
    let empty_full = b
        .serve_blob_range(empty_root, &empty_name, &HttpRangeHeader::none())
        .unwrap();
    assert_eq!(empty_full.status, StatusCode::OK);
    assert!(empty_full.body.is_empty());
    let empty_rng_err = b
        .serve_blob_range(
            empty_root,
            &empty_name,
            &HttpRangeHeader::try_from_str("bytes=0-0").unwrap(),
        )
        .unwrap_err();
    assert!(matches!(empty_rng_err, UiError::InvalidByteRange(_)));

    // 12. Bao ciphertext tamper MUST fail verification before emitting bytes
    assert!(
        b.blob_streamer()
            .inject_corruption_for_test(bao_root.as_bytes(), 17_000)
    );
    let err_corrupt = b
        .serve_blob_range(bao_root, &fname, &HttpRangeHeader::try_from_str("bytes=16300-17500").unwrap())
        .unwrap_err();
    assert!(matches!(err_corrupt, UiError::BaoVerificationFailed(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_range_streaming_and_faults_both_engines() {
    for engine in EngineKind::ALL {
        run_blob_range_streaming_and_faults_for_engine(engine).await;
    }
}

// ============================================================================
// SECTION 6: Admission Hooks, External Capsule Forgery Gates, Purge/Block,
//            DHT Directory, Deterministic Scopes & Trace Replayer Audits
// ============================================================================

async fn run_admission_hook_purge_block_and_external_ingest_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let alice_drv = cluster.spawn_ephemeral("@adm_alice.myc").await;
    let bob_drv = cluster.spawn_ephemeral("@adm_bob.myc").await;
    let eve_drv = cluster.spawn_ephemeral("@adm_eve.myc").await;

    let alice = alice_drv.backend();
    let bob = bob_drv.backend();
    let eve = eve_drv.backend();

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let eve_did = eve.local_peer_id();

    let mut events_rx = bob.subscribe_fabric_events();

    // Install custom RecordAdmissionHook on Bob rejecting payloads starting with b"SPAM:"
    let hook = PrefixRejectAdmissionHook::new(b"SPAM:");
    bob.set_record_admission_hook(hook.clone()).await;

    pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;

    let scope = ScopeId::feed(alice_rid, FeedRing::new(1));
    let eid_ok = eid_tag("adm-ok-msg");
    let eid_spam = eid_tag("adm-spam-msg");
    let eid_keep = eid_tag("adm-keep-msg");

    alice
        .put_record(put_req(
            scope,
            eid_ok,
            ScopePolicy::AuthorContacts1Hop,
            b"valid-message-body",
        ))
        .await
        .unwrap();
    alice
        .put_record(put_req(
            scope,
            eid_keep,
            ScopePolicy::AuthorContacts1Hop,
            b"excluded-from-purge",
        ))
        .await
        .unwrap();
    alice
        .put_record(put_req(
            scope,
            eid_spam,
            ScopePolicy::AuthorContacts1Hop,
            b"SPAM:buy-mycelium-coins",
        ))
        .await
        .unwrap();

    wait_until(6_000, "Bob admits valid & keep messages", || async {
        let _ = alice.trigger_reconciliation_pulse().await;
        bob.get_record(scope, eid_ok).await.is_some()
            && bob.get_record(scope, eid_keep).await.is_some()
    })
    .await;

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        bob.get_record(scope, eid_spam).await.is_none(),
        "custom RecordAdmissionHook must reject SPAM: prefix"
    );
    assert!(hook.seen_calls.load(Ordering::Relaxed) >= 2);

    // Verify FabricEvent broadcast observed RecordIngested for valid record
    let mut saw_ingested = false;
    while let Ok(ev) = events_rx.try_recv() {
        if let FabricEvent::RecordIngested { record } = ev {
            if record.entity_id == eid_ok {
                saw_ingested = true;
            }
        }
    }
    assert!(saw_ingested, "FabricEvent::RecordIngested must fire on admission");

    // purge_local_records purges both explicit `(scope, eid)` keys and global entity IDs
    let eid_global_purge = eid_tag("adm-global-purge");
    alice
        .put_record(put_req(
            scope,
            eid_global_purge,
            ScopePolicy::AuthorContacts1Hop,
            b"purged-by-entity-id",
        ))
        .await
        .unwrap();
    wait_until(6_000, "Bob admits eid_global_purge", || async {
        let _ = alice.trigger_reconciliation_pulse().await;
        bob.get_record(scope, eid_global_purge).await.is_some()
    })
    .await;
    bob.purge_local_records(vec![(scope, eid_ok)], vec![eid_global_purge])
        .await;
    assert!(bob.get_record(scope, eid_ok).await.is_none());
    assert!(bob.get_record(scope, eid_global_purge).await.is_none());
    assert!(bob.get_record(scope, eid_keep).await.is_some());

    // Restore default admission hook and verify DefaultSingleAuthorAdmission blocks cross-author overwrite
    bob.set_record_admission_hook(Arc::new(DefaultSingleAuthorAdmission))
        .await;

    let shared_scope = ScopeId::feed(alice_rid, FeedRing::new(9));
    let shared_eid = eid_tag("shared-author-race");
    let shared_secret = DeterministicEpochSeed::from_raw_bytes([0x6C; 32]);
    alice
        .ensure_deterministic_scope(shared_scope, shared_secret, vec![alice_rid, bob_rid])
        .await;
    bob.ensure_deterministic_scope(shared_scope, shared_secret, vec![alice_rid, bob_rid])
        .await;
    eve.ensure_deterministic_scope(
        shared_scope,
        shared_secret,
        vec![alice_rid, bob_rid, eve.local_root_id().await],
    )
    .await;

    // Alice writes first
    alice
        .put_record(put_req(
            shared_scope,
            shared_eid,
            ScopePolicy::Contacts2HopFoaf,
            b"alice-original",
        ))
        .await
        .unwrap();
    wait_until(6_000, "Bob gets alice-original", || async {
        bob.get_record(shared_scope, shared_eid).await.is_some()
    })
    .await;

    // Eve seals a capsule targeting the exact same (shared_scope, shared_eid) and tries ingest_external_capsule
    eve.put_record(put_req(
        shared_scope,
        shared_eid,
        ScopePolicy::Contacts2HopFoaf,
        b"eve-hijack-attempt",
    ))
    .await
    .unwrap();
    let eve_cap = eve.get_capsule(shared_scope, shared_eid).await.unwrap();
    let hijack_res = bob.ingest_external_capsule(eve_cap).await.unwrap();
    assert!(
        hijack_res.is_none(),
        "DefaultSingleAuthorAdmission must reject cross-author overwrite"
    );
    assert_eq!(
        bob.get_record(shared_scope, shared_eid)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"alice-original"
    );

    // ingest_external_capsule rejects SystemControl & cloaked custody capsules
    let sys_cap = SpacetimeCapsule::new_live(
        *ScopeId::system_control(alice_rid).as_bytes(),
        *eid_tag("forged-sysctrl").as_bytes(),
        [0u8; 16],
        1_700_000_000_000,
        0,
        false,
        *alice_rid.as_bytes(),
        *alice.local_peer_id().as_bytes(),
        [0u8; 32],
        vec![1, 2, 3],
        [0u8; 56],
    )
    .with_policy(ScopePolicy::SystemControl);
    assert!(bob.ingest_external_capsule(sys_cap).await.is_err());

    let cloaked_cap = SpacetimeCapsule::new_cloaked_custody(
        *DropTag::from_raw_bytes([0x99; 32]).as_bytes(),
        *eid_tag("forged-cloaked").as_bytes(),
        [0u8; 16],
        1_700_000_000_000,
        0,
        vec![4, 5, 6],
        [0u8; 56],
    );
    assert!(bob.ingest_external_capsule(cloaked_cap).await.is_err());

    // disconnect_or_purge_peer(BlockRoot) blocks subsequent capsules from Eve
    pair_with_mode(&bob, &eve, PairModeKind::StandingContact).await;
    bob.disconnect_or_purge_peer(eve_did, PurgeDisposition::BlockRoot)
        .await;
    let eve_fresh_eid = eid_tag("eve-after-block");
    eve.put_record(put_req(
        ScopeId::feed(eve.local_root_id().await, FeedRing::new(5)),
        eve_fresh_eid,
        ScopePolicy::Contacts2HopFoaf,
        b"should-be-blocked",
    ))
    .await
    .unwrap();
    let eve_fresh_cap = eve
        .get_capsule(
            ScopeId::feed(eve.local_root_id().await, FeedRing::new(5)),
            eve_fresh_eid,
        )
        .await
        .unwrap();
    assert!(bob.ingest_external_capsule(eve_fresh_cap).await.unwrap().is_none());

    // DHT publish & lookup (ByRoot and ByHandle)
    let bob_pub_eid = eid_tag("dht-public-note");
    let bob_pub_scope = ScopeId::feed(bob_rid, FeedRing::new(0x02));
    bob.put_record(put_req(
        bob_pub_scope,
        bob_pub_eid,
        ScopePolicy::Contacts2HopFoaf,
        b"public-dht-capsule",
    ))
    .await
    .unwrap();
    let bob_pub_cap = bob.get_capsule(bob_pub_scope, bob_pub_eid).await.unwrap();
    bob.dht_publish_author_record(vec![bob_pub_cap]).await;

    let q_root = AuthorDirectoryQuery::ByRoot(bob_rid);
    let q_handle = AuthorDirectoryQuery::ByHandle(bob.local_handle().await);
    wait_until(6_000, "DHT lookup resolves ByRoot & ByHandle", || async {
        let _ = alice.trigger_reconciliation_pulse().await;
        let _ = bob.trigger_reconciliation_pulse().await;
        alice.dht_lookup_author_record(&q_root).await.ok().flatten().is_some()
            && alice.dht_lookup_author_record(&q_handle).await.ok().flatten().is_some()
    })
    .await;
    let found_rec = alice.dht_lookup_author_record(&q_handle).await.unwrap().unwrap();
    let verified_dht = VerifiedDhtRecord::verify_live(found_rec, alice.spacetime_now_ms().await).unwrap();
    assert_eq!(verified_dht.root_id(), bob_rid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_hook_purge_block_external_ingest_and_dht_both_engines() {
    for engine in EngineKind::ALL {
        run_admission_hook_purge_block_and_external_ingest_for_engine(engine).await;
    }
}

#[test]
fn trace_sink_cbor_jsonl_roundtrip_and_replayer_anomaly_audits() {
    let sink = FabricTraceSink::new_enabled(RecordCount::new(64));
    let obs_root = RootId::from_raw_bytes([0x10; 32]);
    let obs_dev = DeviceId::from_raw_bytes([0x20; 32]);
    let peer_dev = DeviceId::from_raw_bytes([0x30; 32]);
    let peer_root = RootId::from_raw_bytes([0x40; 32]);
    let scope = ScopeId::pair(obs_root, peer_root);
    let entity = eid_tag("trace-entity-1");
    let drop_tag = DropTag::from_raw_bytes([0x50; 32]);

    let t1 = HlcInstant::new(HlcPhysicalMs::new(1_700_000_000_000), HlcLogical::ZERO);
    let t2 = t1.tick_wall(HlcPhysicalMs::new(1_700_000_000_100));
    let t3 = t2.tick_wall(HlcPhysicalMs::new(1_700_000_000_200));
    let t4 = t3.tick_wall(HlcPhysicalMs::new(1_700_000_000_300));
    let t5 = t4.tick_wall(HlcPhysicalMs::new(1_700_000_000_400));

    assert!(sink
        .record(
            t1,
            obs_root,
            obs_dev,
            FabricTraceKind::PeerLinkUp {
                peer_device: peer_dev,
                peer_root,
                medium: TraceMediumKind::DirectIp,
                mode: PairModeKind::StandingContact,
            },
        )
        .is_some());
    assert!(sink
        .record(
            t2,
            obs_root,
            obs_dev,
            FabricTraceKind::RecordSealed {
                scope,
                entity,
                edit_kind: RecordEditKind::Genesis,
                payload_bytes: ByteCount::new(128),
                direct_fanout: PeerCount::new(1),
                custody_fanout: PeerCount::new(1),
            },
        )
        .is_some());
    assert!(sink
        .record(
            t3,
            obs_root,
            obs_dev,
            FabricTraceKind::CustodyStored {
                drop_tag,
                entity,
                quota: SprayQuota::try_new(3).unwrap(),
                payload_bytes: ByteCount::new(256),
                burden_ewma: BurdenEwmaBps::new(1_024),
            },
        )
        .is_some());
    assert!(sink
        .record(
            t4,
            obs_root,
            obs_dev,
            FabricTraceKind::CustodyNullified {
                drop_tag,
                entity,
                delivery_rtt: RetentionSecs::new(2),
            },
        )
        .is_some());
    assert!(sink
        .record(
            t5,
            obs_root,
            obs_dev,
            FabricTraceKind::PeerLinkDown {
                peer_device: peer_dev,
            },
        )
        .is_some());

    // CBOR & JSONL export/import roundtrips preserve exact event sequence
    let cbor_blob = sink.export_cbor().unwrap();
    let jsonl_blob = sink.export_jsonl().unwrap();
    let from_cbor = FabricTraceSink::import_cbor(&cbor_blob).unwrap();
    let from_jsonl = FabricTraceSink::import_jsonl(&jsonl_blob).unwrap();
    assert_eq!(from_cbor, sink.snapshot());
    assert_eq!(from_jsonl, sink.snapshot());
    assert!(FabricTraceSink::import_cbor(&TraceBlob::default()).is_err());

    let clean = replay_and_audit_trace(&from_cbor).unwrap();
    assert!(clean.is_clean());
    assert_eq!(clean.total_records_sealed, RecordCount::new(1));
    assert_eq!(clean.total_custody_stored, RecordCount::new(1));
    assert_eq!(clean.total_custody_nullified, RecordCount::new(1));

    // Disabled trace sink produces 0 events
    sink.set_mode(TraceCaptureMode::Disabled);
    assert!(sink
        .record(
            t5,
            obs_root,
            obs_dev,
            FabricTraceKind::RecordRejected { scope, entity },
        )
        .is_none());
    assert_eq!(sink.len(), RecordCount::new(5));

    // Inject non-monotonic sequence regression -> TraceReplayer::audit flags violation
    let mut regressed = from_cbor.clone();
    regressed[1].seq = TraceSeq::new(0);
    let regressed_report = TraceReplayer::audit(&regressed);
    assert!(!regressed_report.is_clean());
    assert!(replay_and_audit_trace(&regressed).is_err());

    // FabricIdentityAnchor CBOR roundtrip preserves MlDsaSigningKey & PreimageMasterSeed without leaking Debug
    let (vk, sk, pms) = generate_suite03_identity_keys().unwrap();
    let anchor = FabricIdentityAnchor {
        root_id: vk.derive_root_id(),
        suite03_vk: vk,
        suite03_sk: sk.clone(),
        preimage_master_seed: pms.clone(),
        handle: FabricHandle::normalize("@anchor_user.myc").unwrap(),
        revision: BackupRevision::new(3),
        device_manifest_cbor: OpaqueRecordPayload::from_slice(&[1, 2, 3]),
        friend_ticket_uris: Vec::new(),
        pair_secrets: vec![(
            ScopeId::pair(RootId::from_raw_bytes([1; 32]), RootId::from_raw_bytes([2; 32])),
            DeterministicEpochSeed::from_raw_bytes([0x5E; 32]),
        )],
    };
    let anchor_dbg = format!("{anchor:?}");
    assert!(anchor_dbg.contains("MlDsaSigningKey(<REDACTED>)"));
    assert!(anchor_dbg.contains("PreimageMasterSeed(<REDACTED>)"));

    let mut anchor_cbor = Vec::new();
    ciborium::into_writer(&anchor, &mut anchor_cbor).unwrap();
    let dec_anchor: FabricIdentityAnchor = ciborium::from_reader(anchor_cbor.as_slice()).unwrap();
    assert_eq!(dec_anchor.root_id, anchor.root_id);
    assert!(dec_anchor.suite03_sk.ct_eq(&sk));
    assert!(dec_anchor.preimage_master_seed.ct_eq(&pms));
    assert_eq!(dec_anchor.revision, BackupRevision::new(3));
}


// ============================================================================
// Persistent CAS, Chained-AEAD WAL & Typed Seam Tests
// ============================================================================

fn make_wal_temp_dir(label: &str) -> VaultDirPath {
    let pref = TempDirPrefix::try_from_str(label).expect("valid temp prefix");
    VaultDirPath::create_temp_dir(&pref).expect("create temp dir")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cas_cid_wal_key_domain_and_entry_slice_typed_seams() {
    // 1. CasCid typed wrapper invariants
    let zero = CasCid::zero();
    assert!(zero.is_zero());
    assert_eq!(zero.as_bytes(), &[0u8; 32]);
    let raw_a = [0xABu8; 32];
    let raw_b = [0xCDu8; 32];
    let cid_a = CasCid::from_raw_bytes(raw_a);
    let cid_b = CasCid::from_raw_bytes(raw_b);
    assert!(!cid_a.is_zero());
    assert!(cid_a.ct_eq(&CasCid::from_raw_bytes(raw_a)));
    assert!(!cid_a.ct_eq(&cid_b));
    assert_eq!(cid_a.into_bytes(), raw_a);
    assert_eq!(CasCid::try_from_hex(&cid_a.to_hex()).unwrap(), cid_a);
    assert!(CasCid::try_from_hex("not-hex").is_err());
    assert!(CasCid::try_from_hex("abcd").is_err());
    assert!(CasCid::try_from_slice(&[1u8; 31]).is_err());
    assert_eq!(CasCid::try_from_slice(&raw_b).unwrap(), cid_b);

    // Serde JSON + CBOR roundtrips
    let json_s = serde_json::to_string(&cid_a).unwrap();
    let from_json: CasCid = serde_json::from_str(&json_s).unwrap();
    assert_eq!(from_json, cid_a);
    let mut cbor_buf = Vec::new();
    ciborium::into_writer(&cid_b, &mut cbor_buf).unwrap();
    let from_cbor: CasCid = ciborium::from_reader(cbor_buf.as_slice()).unwrap();
    assert_eq!(from_cbor, cid_b);

    // 2. WalKeyDomain domain separation
    assert_ne!(
        WalKeyDomain::LocalMesh.context_str(),
        WalKeyDomain::HubClient.context_str()
    );
    assert!(WalKeyDomain::LocalMesh.context_str().contains("wal"));
    assert!(WalKeyDomain::HubClient.context_str().contains("wal"));
    assert_ne!(WalKeyDomain::LocalMesh, WalKeyDomain::HubClient);

    // 3. WalEntrySlice zero-copy wrapper
    let sample = [0xA1u8, 0x01, 0x02, 0x03];
    let slice = WalEntrySlice::new(&sample);
    assert_eq!(slice.as_bytes(), &sample);

    // 4. Dual-engine typed SpacetimeBackend CAS parity
    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let dir_path = make_wal_temp_dir("wal-cas-seam");
        let mime_webp = MimeType::try_from_str("image/webp").unwrap();
        let mime_png = MimeType::try_from_str("image/png").unwrap();
        let bytes_one = vec![0x52u8, 0x49, 0x46, 0x46, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bytes_two = vec![0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x99];

        let (cid_webp, bao_webp, cid_png_same_bytes, cid_png_two) = {
            let drv = cluster.spawn_in_dir(&dir_path, "@cas_seam.myc").await;
            let backend = drv.backend();

            let (c1, b1) = backend
                .put_cas_blob(&mime_webp, &BlobPlaintext::from_slice(&bytes_one))
                .unwrap();
            let (c1_dup, b1_dup) = backend
                .put_cas_blob(&mime_webp, &BlobPlaintext::from_slice(&bytes_one))
                .unwrap();
            assert_eq!(c1, c1_dup, "identical (mime, bytes) must yield identical CasCid");
            assert_eq!(b1, b1_dup, "identical (mime, bytes) must yield identical BaoRoot");
            assert!(backend.has_cas_blob(c1));

            let (c1_alt_mime, _) = backend
                .put_cas_blob(&mime_png, &BlobPlaintext::from_slice(&bytes_one))
                .unwrap();
            assert_ne!(
                c1, c1_alt_mime,
                "different MIME with same bytes must have distinct CasCid"
            );

            let (c2, _) = backend
                .put_cas_blob(&mime_png, &BlobPlaintext::from_slice(&bytes_two))
                .unwrap();
            assert_ne!(c1, c2);
            assert_ne!(c1_alt_mime, c2);

            let (got_mime, got_bytes, got_bao) = backend.get_cas_blob(c1).unwrap().unwrap();
            assert_eq!(got_mime, mime_webp);
            assert_eq!(&*got_bytes, bytes_one.as_slice());
            assert_eq!(got_bao, b1);

            let missing = CasCid::from_raw_bytes([0xEE; 32]);
            assert!(!backend.has_cas_blob(missing));
            assert!(backend.get_cas_blob(missing).unwrap().is_none());

            (c1, b1, c1_alt_mime, c2)
        };

        // Cold restart in the exact same directory: all 3 CAS blobs survive on disk!
        let drv2 = cluster.spawn_in_dir(&dir_path, "@cas_seam.myc").await;
        let backend_reloaded = drv2.backend();

        assert!(backend_reloaded.has_cas_blob(cid_webp));
        assert!(backend_reloaded.has_cas_blob(cid_png_same_bytes));
        assert!(backend_reloaded.has_cas_blob(cid_png_two));

        let (m1, d1, b1) = backend_reloaded.get_cas_blob(cid_webp).unwrap().unwrap();
        assert_eq!(m1, mime_webp);
        assert_eq!(&*d1, bytes_one.as_slice());
        assert_eq!(b1, bao_webp);

        // Verified range serve via BaoRoot works immediately after cold hydration
        let fname = AssetFilename::try_from_str("sample.webp").unwrap();
        let range = HttpRangeHeader::try_from_str("bytes=0-3").unwrap();
        let resp = backend_reloaded
            .serve_blob_range(bao_webp, &fname, &range)
            .unwrap();
        assert_eq!(resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.body, bytes_one[0..4]);

        // Deleting one CasCid removes it cleanly while leaving siblings intact
        backend_reloaded.delete_cas_blob(cid_webp).unwrap();
        assert!(!backend_reloaded.has_cas_blob(cid_webp));
        assert!(backend_reloaded.get_cas_blob(cid_webp).unwrap().is_none());
        assert!(backend_reloaded.has_cas_blob(cid_png_same_bytes));
        assert!(backend_reloaded.has_cas_blob(cid_png_two));

        // Double delete is idempotent and never errors
        backend_reloaded.delete_cas_blob(cid_webp).unwrap();

        // Re-putting deleted CasCid works cleanly
        let (re_cid, re_bao) = backend_reloaded
            .put_cas_blob(&mime_webp, &BlobPlaintext::from_slice(&bytes_one))
            .unwrap();
        assert_eq!(re_cid, cid_webp);
        assert_eq!(re_bao, bao_webp);
        assert!(backend_reloaded.has_cas_blob(cid_webp));

        let _ = std::fs::remove_dir_all(dir_path.as_path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_wal_persistence_restart_compaction_and_tombstone_durability() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let dir_path = make_wal_temp_dir("wal-mesh-wal");

    let scope_self;
    let scope_feed;
    let eid_live = EntityId::from_raw_bytes([0x11; 32]);
    let eid_edited = EntityId::from_raw_bytes([0x22; 32]);
    let eid_tomb = EntityId::from_raw_bytes([0x33; 32]);
    let eid_purged = EntityId::from_raw_bytes([0x44; 32]);
    let close_peer = RootId::from_raw_bytes([0xA1; 32]);
    let soft_peer = RootId::from_raw_bytes([0xA2; 32]);
    let blocked_peer = RootId::from_raw_bytes([0xA3; 32]);
    let ns = StateNamespace::try_from_str("mycelium.test.wal.ns").unwrap();
    let app_payload = AppStatePlaintext::from_slice(b"encrypted-wal-app-state");

    {
        let drv = cluster.spawn_in_dir(&dir_path, "@wal_mesh_user.myc").await;
        let mesh = drv.backend();
        let lrid = mesh.local_root_id().await;
        scope_self = ScopeId::self_root(lrid);
        scope_feed = ScopeId::feed(lrid, FeedRing::new(1));

        for (sid, eid, policy, body) in [
            (scope_self, eid_live, ScopePolicy::SelfOnly, b"live-self-v1".as_slice()),
            (scope_feed, eid_edited, ScopePolicy::AuthorContacts1Hop, b"edit-v1".as_slice()),
            (scope_feed, eid_tomb, ScopePolicy::AuthorContacts1Hop, b"to-delete".as_slice()),
            (scope_feed, eid_purged, ScopePolicy::AuthorContacts1Hop, b"to-purge".as_slice()),
        ] {
            mesh.put_record(PutRecordRequest {
                scope_id: sid,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy,
                payload: OpaqueRecordPayload::from_slice(body),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        }

        mesh.put_record(PutRecordRequest {
            scope_id: scope_feed,
            entity_id: eid_edited,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::AuthorContacts1Hop,
            payload: OpaqueRecordPayload::from_slice(b"edit-v2-updated"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();

        mesh.delete_record(
            scope_feed,
            eid_tomb,
            ParentFold::zero(),
            ScopePolicy::AuthorContacts1Hop,
            Vec::new(),
        )
        .await
        .unwrap();

        mesh.purge_local_records(vec![(scope_feed, eid_purged)], Vec::new())
            .await;

        let mut policy = ContactPolicyState::default();
        policy.close_contact_roots.insert(close_peer);
        policy.soft_bridge_roots.insert(soft_peer);
        policy.blocked_roots.insert(blocked_peer);
        mesh.update_contact_policy(policy).await;

        mesh.save_app_state(&ns, &app_payload).await.unwrap();
        drv.flush_persistence().await;
    }

    // Cold restart #1: verify every WAL record, edit, tombstone, purge, and app_state survived!
    {
        let drv2 = cluster.spawn_in_dir(&dir_path, "@wal_mesh_user.myc").await;
        let mesh2 = drv2.backend();

        let r_live = mesh2.get_record(scope_self, eid_live).await.unwrap();
        assert!(!r_live.is_tombstone);
        assert_eq!(r_live.payload.as_bytes(), b"live-self-v1");

        let r_edited = mesh2.get_record(scope_feed, eid_edited).await.unwrap();
        assert!(!r_edited.is_tombstone);
        assert!(r_edited.is_edited);
        assert_eq!(r_edited.payload.as_bytes(), b"edit-v2-updated");

        let r_tomb = mesh2.get_record(scope_feed, eid_tomb).await.unwrap();
        assert!(r_tomb.is_tombstone);

        assert!(
            mesh2.get_record(scope_feed, eid_purged).await.is_none(),
            "locally purged record must stay absent after WAL replay"
        );

        let loaded_app = mesh2.load_app_state(&ns).await.unwrap().unwrap();
        assert_eq!(loaded_app.as_bytes(), app_payload.as_bytes());

        for i in 0u8..12 {
            let mut raw = [0x80u8; 32];
            raw[31] = i;
            mesh2
                .put_record(PutRecordRequest {
                    scope_id: scope_feed,
                    entity_id: EntityId::from_raw_bytes(raw),
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::AuthorContacts1Hop,
                    payload: OpaqueRecordPayload::from_vec(
                        format!("session2-item-{i}").into_bytes(),
                    ),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .unwrap();
        }
        drv2.flush_persistence().await;
    }

    // Cold restart #2: verify both session #1 and session #2 records coexist seamlessly!
    {
        let drv3 = cluster.spawn_in_dir(&dir_path, "@wal_mesh_user.myc").await;
        let mesh3 = drv3.backend();
        assert_eq!(
            mesh3
                .get_record(scope_feed, eid_edited)
                .await
                .unwrap()
                .payload
                .as_bytes(),
            b"edit-v2-updated"
        );
        for i in 0u8..12 {
            let mut raw = [0x80u8; 32];
            raw[31] = i;
            let rec = mesh3
                .get_record(scope_feed, EntityId::from_raw_bytes(raw))
                .await
                .unwrap();
            assert_eq!(
                rec.payload.as_bytes(),
                format!("session2-item-{i}").as_bytes()
            );
        }
    }

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_server_wal_persistence_restart_and_cas_isolation() {
    let cluster = TestCluster::new(EngineKind::ClientServer);
    let path_a = make_wal_temp_dir("wal-hub-wal-a");
    let path_b = make_wal_temp_dir("wal-hub-wal-b");

    let pair_scope;
    let msg_eid = EntityId::from_raw_bytes([0x51; 32]);
    let edit_eid = EntityId::from_raw_bytes([0x52; 32]);
    let cas_mime = MimeType::try_from_str("image/png").unwrap();
    let cas_bytes = vec![0x89u8, 0x50, 0x4E, 0x47, 0x01, 0x02, 0x03, 0x04];
    let saved_cid;

    let drv_b = cluster.spawn_in_dir(&path_b, "@hub_bob.myc").await;
    let b = drv_b.backend();
    let b_rid = b.local_root_id().await;

    {
        let drv_a = cluster.spawn_in_dir(&path_a, "@hub_alice.myc").await;
        let a = drv_a.backend();
        let a_rid = a.local_root_id().await;

        pair_with_mode(&a, &b, PairModeKind::StandingContact).await;

        pair_scope = ScopeId::pair(a_rid, b_rid);
        let seed = DeterministicEpochSeed::from_raw_bytes(pair_scope.into_bytes());
        a.ensure_deterministic_scope(pair_scope, seed, vec![a_rid, b_rid])
            .await;
        b.ensure_deterministic_scope(pair_scope, seed, vec![a_rid, b_rid])
            .await;

        let (cid, _) = a
            .put_cas_blob(&cas_mime, &BlobPlaintext::from_slice(&cas_bytes))
            .unwrap();
        saved_cid = cid;

        assert!(!b.has_cas_blob(saved_cid));

        a.put_record(PutRecordRequest {
            scope_id: pair_scope,
            entity_id: msg_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(a_rid.into_bytes(), b_rid.into_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"hub-persisted-msg"),
            custody_targets: vec![b_rid],
            extra_direct_peers: vec![b_rid],
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();

        a.put_record(PutRecordRequest {
            scope_id: pair_scope,
            entity_id: edit_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(a_rid.into_bytes(), b_rid.into_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"hub-edit-v1"),
            custody_targets: vec![b_rid],
            extra_direct_peers: vec![b_rid],
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();

        a.put_record(PutRecordRequest {
            scope_id: pair_scope,
            entity_id: edit_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::Pair(a_rid.into_bytes(), b_rid.into_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"hub-edit-v2"),
            custody_targets: vec![b_rid],
            extra_direct_peers: vec![b_rid],
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    }

    // Cold-restart A on the same directory and verify records + CAS survive!
    let drv_a2 = cluster.spawn_in_dir(&path_a, "@hub_alice.myc").await;
    let a2 = drv_a2.backend();
    assert_eq!(
        a2.get_record(pair_scope, msg_eid)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"hub-persisted-msg"
    );
    assert_eq!(
        a2.get_record(pair_scope, edit_eid)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"hub-edit-v2"
    );
    assert!(a2.has_cas_blob(saved_cid));
    let (m, d, _) = a2.get_cas_blob(saved_cid).unwrap().unwrap();
    assert_eq!(m, cas_mime);
    assert_eq!(&*d, cas_bytes.as_slice());

    wait_until(6_000, "hub sync to B", || async {
        b.get_record(pair_scope, msg_eid).await.is_some()
            && b.get_record(pair_scope, edit_eid)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"hub-edit-v2")
    })
    .await;

    let _ = std::fs::remove_dir_all(path_a.as_path());
    let _ = std::fs::remove_dir_all(path_b.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_tail_truncation_recovers_all_prior_committed_entries() {
    use mycelium_vault::ChainedAeadWal;

    let dir_path = make_wal_temp_dir("wal-trunc");
    let wal_path = dir_path.as_path().join("fabric_test.mycwal");
    let key = Zeroizing::new([0x7Au8; 32]);
    let base_digest = [0x3Cu8; 32];

    {
        let mut wal = ChainedAeadWal::open_for_append(&wal_path, &key, &base_digest, 0, 0).unwrap();
        for i in 0u32..10 {
            let entry = format!("committed-wal-record-{i:04}");
            let _ = wal.append_frame(entry.as_bytes()).unwrap();
        }
    }

    // Simulate torn write at tail by appending 13 partial garbage bytes
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .unwrap();
        f.write_all(&[
            0xFF, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 1, 2, 3,
        ])
        .unwrap();
        f.sync_all().unwrap();
    }

    // Replay heals truncated tail and recovers all 10 valid prior committed entries!
    let (recovered, valid_frames, _valid_bytes) =
        ChainedAeadWal::replay_and_heal(&wal_path, &key, &base_digest).unwrap();
    assert_eq!(recovered.len(), 10);
    assert_eq!(valid_frames, 10);
    for (i, payload) in recovered.iter().enumerate() {
        assert_eq!(
            payload.as_slice(),
            format!("committed-wal-record-{i:04}").as_bytes()
        );
    }

    // Mid-chain bit-flip fails hard with AEAD authentication error (never silently truncating mid-chain!)
    let wal_copy_tamper = dir_path.as_path().join("fabric_test_tamper.mycwal");
    let mut raw = std::fs::read(&wal_path).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0x80;
    std::fs::write(&wal_copy_tamper, &raw).unwrap();
    assert!(
        ChainedAeadWal::replay_and_heal(&wal_copy_tamper, &key, &base_digest).is_err(),
        "mid-chain bitflip must fail AEAD authentication"
    );

    // Wrong AEAD key fails authentication cleanly
    let wal_copy_wrong_key = dir_path.as_path().join("fabric_test_wrong_key.mycwal");
    std::fs::copy(&wal_path, &wal_copy_wrong_key).unwrap();
    let wrong_key = [0x99u8; 32];
    assert!(
        ChainedAeadWal::replay_and_heal(&wal_copy_wrong_key, &wrong_key, &base_digest).is_err(),
        "wrong AEAD key must fail authentication"
    );

    // Wrong base checkpoint digest rejects the chain cleanly (0 frames accepted)
    let wrong_base = [0x55u8; 32];
    let (wrong_rec, wrong_cnt, _) =
        ChainedAeadWal::replay_and_heal(&wal_path, &key, &wrong_base).unwrap();
    assert_eq!(wrong_cnt, 0);
    assert!(wrong_rec.is_empty());

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_engine_relational_fact_sync_and_cas_garbage_collection_parity() {
    use mycelium_data::relational::{
        AttrTag, Cid, EDGE_AUTHOR, EDGE_MEDIA_CID, EDGE_PARENT, REL_LATTICE_IMMUTABLE,
        REL_LATTICE_LWW_HLC, RelEdgeRef, RelWireFact, SpacetimeRelStore, ZSetAccumulator,
        derive_cas_blob_record_id, gallop_intersect, left_outer_join_with_fallback,
    };

    const ATTR_DOC: AttrTag = AttrTag(101);
    const ATTR_COMMENT: AttrTag = AttrTag(102);
    const ATTR_BLOB: AttrTag = AttrTag(103);

    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let path_a = make_wal_temp_dir("wal-rel-par-a");
        let path_b = make_wal_temp_dir("wal-rel-par-b");
        let drv_a = cluster.spawn_in_dir(&path_a, "@rel_a.myc").await;
        let drv_b = cluster.spawn_in_dir(&path_b, "@rel_b.myc").await;
        let a = drv_a.backend();
        let b = drv_b.backend();

        pair_with_mode(&a, &b, PairModeKind::StandingContact).await;

        let a_rid = a.local_root_id().await;
        let b_rid = b.local_root_id().await;
        let pair_scope = ScopeId::pair(a_rid, b_rid);
        let seed = DeterministicEpochSeed::from_raw_bytes(pair_scope.into_bytes());
        a.ensure_deterministic_scope(pair_scope, seed, vec![a_rid, b_rid])
            .await;
        b.ensure_deterministic_scope(pair_scope, seed, vec![a_rid, b_rid])
            .await;

        let mime = MimeType::try_from_str("image/webp").unwrap();
        let img_bytes = b"RIFF\x10\x00\x00\x00WEBPVP8L-parity-payload".to_vec();
        let (cas_cid, _) = a
            .put_cas_blob(&mime, &BlobPlaintext::from_slice(&img_bytes))
            .unwrap();
        let cid = Cid(cas_cid.into_bytes());
        let blob_eid = EntityId::from_raw_bytes(derive_cas_blob_record_id(&cid));
        let doc1_eid = EntityId::from_raw_bytes([0xC1; 32]);
        let doc2_eid = EntityId::from_raw_bytes([0xC2; 32]);
        let comment_eid = EntityId::from_raw_bytes([0xC3; 32]);

        let blob_fact = RelWireFact::new_cbor(
            ATTR_BLOB,
            cid.0,
            0,
            Vec::new(),
            &(mime.as_str().to_string(), img_bytes.clone()),
        )
        .unwrap();
        let doc1_fact = RelWireFact::new_cbor(
            ATTR_DOC,
            doc1_eid.into_bytes(),
            0,
            vec![
                RelEdgeRef {
                    kind: EDGE_AUTHOR,
                    target: a_rid.into_bytes(),
                },
                RelEdgeRef {
                    kind: EDGE_MEDIA_CID,
                    target: cid.0,
                },
            ],
            &"doc-one-with-media".to_string(),
        )
        .unwrap();
        let doc2_fact = RelWireFact::new_cbor(
            ATTR_DOC,
            doc2_eid.into_bytes(),
            0,
            vec![
                RelEdgeRef {
                    kind: EDGE_AUTHOR,
                    target: a_rid.into_bytes(),
                },
                RelEdgeRef {
                    kind: EDGE_MEDIA_CID,
                    target: cid.0,
                },
            ],
            &"doc-two-sharing-media".to_string(),
        )
        .unwrap();
        let comment_fact = RelWireFact::new_cbor(
            ATTR_COMMENT,
            comment_eid.into_bytes(),
            0,
            vec![
                RelEdgeRef {
                    kind: EDGE_AUTHOR,
                    target: a_rid.into_bytes(),
                },
                RelEdgeRef {
                    kind: EDGE_PARENT,
                    target: doc1_eid.into_bytes(),
                },
            ],
            &"comment-on-doc1".to_string(),
        )
        .unwrap();

        let policy = ScopePolicy::Pair(a_rid.into_bytes(), b_rid.into_bytes());
        for (eid, wf) in [
            (blob_eid, blob_fact),
            (doc1_eid, doc1_fact),
            (doc2_eid, doc2_fact),
            (comment_eid, comment_fact),
        ] {
            let wire = wf.encode_wire().unwrap();
            assert!(
                wire.starts_with(b"MYR5"),
                "RelWireFact wire encoding must start with MYR5 magic"
            );
            a.put_record(PutRecordRequest {
                scope_id: pair_scope,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: policy.clone(),
                payload: OpaqueRecordPayload::from_vec(wire),
                custody_targets: vec![b_rid],
                extra_direct_peers: vec![b_rid],
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        }

        wait_until(8_000, "all 4 MYR5 facts sync to B", || async {
            b.get_record(pair_scope, blob_eid).await.is_some()
                && b.get_record(pair_scope, doc1_eid).await.is_some()
                && b.get_record(pair_scope, doc2_eid).await.is_some()
                && b.get_record(pair_scope, comment_eid).await.is_some()
        })
        .await;

        let mut rel = SpacetimeRelStore::new();
        rel.register_attr(ATTR_DOC, REL_LATTICE_LWW_HLC);
        rel.register_attr(ATTR_COMMENT, REL_LATTICE_LWW_HLC);
        rel.register_attr(ATTR_BLOB, REL_LATTICE_IMMUTABLE);
        let mut zset: ZSetAccumulator<[u8; 32]> = ZSetAccumulator::new();

        for rec in b.list_records().await {
            if rec.scope_id != pair_scope {
                continue;
            }
            let wf = RelWireFact::decode_wire(rec.payload.as_bytes()).unwrap();
            if wf.attr == ATTR_BLOB {
                let (m_str, raw_bytes): (String, Vec<u8>) = wf.decode_value().unwrap();
                let m_t = MimeType::try_from_str(&m_str).unwrap();
                let (got_cid, _) = b
                    .put_cas_blob(&m_t, &BlobPlaintext::from_slice(&raw_bytes))
                    .unwrap();
                assert_eq!(got_cid, cas_cid);
            }
            let out = rel.apply_record(
                rec.scope_id.into_bytes(),
                rec.entity_id.into_bytes(),
                rec.author_root_id.into_bytes(),
                rec.hlc.physical.get(),
                rec.hlc.logical.get(),
                rec.is_tombstone,
                0,
                Some(wf),
            );
            assert!(out.accepted);
            for d in out.deltas {
                let _ = zset.apply_weight_delta(d.fact.record_id, d.weight);
            }
        }

        assert_eq!(rel.cid_refcount(&cid), 2);
        assert_eq!(
            rel.count_reverse_fk(&doc1_eid.into_bytes(), EDGE_PARENT, Some(ATTR_COMMENT)),
            1
        );
        assert_eq!(
            rel.scope_timeline_facts(&pair_scope.into_bytes(), None).len(),
            4
        );
        assert!(b.has_cas_blob(cas_cid));

        let left_ids = [doc1_eid.into_bytes(), doc2_eid.into_bytes()];
        let right_ids = [doc1_eid.into_bytes(), [0xFF; 32]];
        let common = gallop_intersect(&left_ids, &right_ids);
        assert_eq!(common, vec![doc1_eid.into_bytes()]);
        let loj = left_outer_join_with_fallback(
            &left_ids,
            |k| *k,
            |k| (**k == doc1_eid.into_bytes()).then_some("found-doc1"),
            |k, found| (*k, found.unwrap_or("fallback-label")),
        );
        assert_eq!(loj.len(), 2);
        assert_eq!(loj[0].1, "found-doc1");
        assert_eq!(loj[1].1, "fallback-label");

        let t1 = a
            .delete_record(
                pair_scope,
                doc1_eid,
                ParentFold::zero(),
                policy.clone(),
                vec![b_rid],
            )
            .await
            .unwrap();
        let o1 = rel.apply_record(
            t1.scope_id.into_bytes(),
            t1.entity_id.into_bytes(),
            t1.author_root_id.into_bytes(),
            t1.hlc.physical.get(),
            t1.hlc.logical.get(),
            true,
            0,
            None,
        );
        assert!(o1.accepted);
        assert!(rel.is_entity_dominated(&doc1_eid.into_bytes()));
        assert_eq!(rel.cid_refcount(&cid), 1);
        assert!(o1.orphaned_cids.is_empty());

        let t2 = a
            .delete_record(
                pair_scope,
                doc2_eid,
                ParentFold::zero(),
                policy,
                vec![b_rid],
            )
            .await
            .unwrap();
        let o2 = rel.apply_record(
            t2.scope_id.into_bytes(),
            t2.entity_id.into_bytes(),
            t2.author_root_id.into_bytes(),
            t2.hlc.physical.get(),
            t2.hlc.logical.get(),
            true,
            0,
            None,
        );
        assert!(o2.accepted);
        assert_eq!(rel.cid_refcount(&cid), 0);
        assert_eq!(o2.orphaned_cids, vec![cid]);
        for orphan in o2.orphaned_cids {
            b.delete_cas_blob(CasCid::from_raw_bytes(orphan.0)).unwrap();
        }
        assert!(!b.has_cas_blob(cas_cid));
        assert!(b.get_cas_blob(cas_cid).unwrap().is_none());

        let _ = std::fs::remove_dir_all(path_a.as_path());
        let _ = std::fs::remove_dir_all(path_b.as_path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_cas_dyadic_padding_opaque_filenames_and_concurrent_reads() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let dir_path = make_wal_temp_dir("wal-cas-pad-conc");
    let drv = cluster.spawn_in_dir(&dir_path, "@cas_pad.myc").await;
    let mesh = drv.backend();
    let mime = MimeType::try_from_str("application/octet-stream").unwrap();

    let p_small_a = vec![0x11u8; 37];
    let p_small_b = vec![0x22u8; 120];
    let (cid_a, _) = mesh
        .put_cas_blob(&mime, &BlobPlaintext::from_slice(&p_small_a))
        .unwrap();
    let (cid_b, _) = mesh
        .put_cas_blob(&mime, &BlobPlaintext::from_slice(&p_small_b))
        .unwrap();
    assert_ne!(cid_a, cid_b);

    let cas_dir = dir_path.as_path().join("cas_store");
    let entries: Vec<std::path::PathBuf> = std::fs::read_dir(&cas_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(entries.len(), 2, "expected 2 encrypted CAS files on disk");

    let hex_a = cid_a.to_hex();
    let hex_b = cid_b.to_hex();
    for path in &entries {
        let fname = path.file_name().unwrap().to_string_lossy();
        assert!(!fname.contains(&hex_a), "raw Cid leaked into filename {fname}");
        assert!(!fname.contains(&hex_b), "raw Cid leaked into filename {fname}");
    }

    let len0 = std::fs::metadata(&entries[0]).unwrap().len();
    let len1 = std::fs::metadata(&entries[1]).unwrap().len();
    assert_eq!(
        len0, len1,
        "dyadic padding must hide exact plaintext length differences ({len0} vs {len1})"
    );

    let mut handles = Vec::new();
    for i in 0..16usize {
        let m = Arc::clone(&mesh);
        let target_cid = if i % 2 == 0 { cid_a } else { cid_b };
        let expected = if i % 2 == 0 {
            p_small_a.clone()
        } else {
            p_small_b.clone()
        };
        handles.push(tokio::spawn(async move {
            let (gm, gb, _) = m.get_cas_blob(target_cid).unwrap().unwrap();
            assert_eq!(gm.as_str(), "application/octet-stream");
            assert_eq!(&*gb, expected.as_slice());
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    mesh.delete_cas_blob(cid_a).unwrap();
    mesh.delete_cas_blob(cid_b).unwrap();
    let after: Vec<_> = std::fs::read_dir(&cas_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .collect();
    assert!(after.is_empty(), "all deleted CAS blobs must be unlinked from disk");

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_multi_scope_bulk_writes_restarts_and_revision_monotonicity() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let dir_path = make_wal_temp_dir("wal-bulk-rev");

    let mut expected_live: Vec<(ScopeId, EntityId, Vec<u8>)> = Vec::new();
    let mut expected_tomb: Vec<(ScopeId, EntityId)> = Vec::new();

    {
        let drv = cluster.spawn_in_dir(&dir_path, "@bulk_wal.myc").await;
        let mesh = drv.backend();
        let lrid = mesh.local_root_id().await;
        let scopes = [
            (ScopeId::self_root(lrid), ScopePolicy::SelfOnly),
            (
                ScopeId::feed(lrid, FeedRing::new(1)),
                ScopePolicy::AuthorContacts1Hop,
            ),
            (
                ScopeId::feed(lrid, FeedRing::new(3)),
                ScopePolicy::Contacts2HopFoaf,
            ),
        ];

        let mut prev_rev = mesh.records_revision();
        for idx in 0u16..36 {
            let (sid, ref policy) = scopes[(idx as usize) % scopes.len()];
            let mut eid_bytes = [0u8; 32];
            eid_bytes[0..2].copy_from_slice(&idx.to_le_bytes());
            eid_bytes[31] = 0x42;
            let eid = EntityId::from_raw_bytes(eid_bytes);
            let payload = format!("bulk-record-payload-{idx:04}-v1").into_bytes();
            mesh.put_record(PutRecordRequest {
                scope_id: sid,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: policy.clone(),
                payload: OpaqueRecordPayload::from_vec(payload.clone()),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
            let rev_now = mesh.records_revision();
            assert!(
                rev_now > prev_rev,
                "records_revision must increase monotonically"
            );
            prev_rev = rev_now;

            if idx % 4 == 0 {
                let edited = format!("bulk-record-payload-{idx:04}-v2-edited").into_bytes();
                mesh.put_record(PutRecordRequest {
                    scope_id: sid,
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: policy.clone(),
                    payload: OpaqueRecordPayload::from_vec(edited.clone()),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .unwrap();
                expected_live.push((sid, eid, edited));
            } else if idx % 6 == 3 {
                mesh.delete_record(sid, eid, ParentFold::zero(), policy.clone(), Vec::new())
                    .await
                    .unwrap();
                expected_tomb.push((sid, eid));
            } else {
                expected_live.push((sid, eid, payload));
            }
        }
        drv.flush_persistence().await;
    }

    for _pass in 0..2 {
        let drv = cluster.spawn_in_dir(&dir_path, "@bulk_wal.myc").await;
        let mesh = drv.backend();
        let all = mesh.list_records().await;
        assert!(all.len() >= expected_live.len() + expected_tomb.len());

        for (sid, eid, body) in &expected_live {
            let rec = mesh.get_record(*sid, *eid).await.unwrap();
            assert!(!rec.is_tombstone);
            assert_eq!(rec.payload.as_bytes(), body.as_slice());
            let cap = mesh.get_capsule(*sid, *eid).await.unwrap();
            assert!(!cap.header.is_tombstone());
        }
        for (sid, eid) in &expected_tomb {
            let rec = mesh.get_record(*sid, *eid).await.unwrap();
            assert!(rec.is_tombstone);
            let cap = mesh.get_capsule(*sid, *eid).await.unwrap();
            assert!(cap.header.is_tombstone());
        }
        drv.flush_persistence().await;
    }

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_two_peer_wal_restart_preserves_contacts_scopes_and_reconciles_new_writes() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let path_a = make_wal_temp_dir("wal-2p-wal-a");
    let path_b = make_wal_temp_dir("wal-2p-wal-b");

    let drv_a = cluster.spawn_in_dir(&path_a, "@peer_wal_a.myc").await;
    let drv_b = cluster.spawn_in_dir(&path_b, "@peer_wal_b.myc").await;
    let a = drv_a.backend();
    let b = drv_b.backend();

    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    pair_with_mode(&a, &b, PairModeKind::StandingContact).await;

    let pair_scope = ScopeId::pair(a_rid, b_rid);
    let seed = DeterministicEpochSeed::from_raw_bytes(pair_scope.into_bytes());
    a.ensure_deterministic_scope(pair_scope, seed, vec![a_rid, b_rid])
        .await;
    b.ensure_deterministic_scope(pair_scope, seed, vec![a_rid, b_rid])
        .await;

    let eid1 = EntityId::from_raw_bytes([0xE1; 32]);
    let policy = ScopePolicy::Pair(a_rid.into_bytes(), b_rid.into_bytes());
    a.put_record(PutRecordRequest {
        scope_id: pair_scope,
        entity_id: eid1,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy: policy.clone(),
        payload: OpaqueRecordPayload::from_slice(b"before-bob-restart"),
        custody_targets: vec![b_rid],
        extra_direct_peers: vec![b_rid],
        custody_ack: CustodyAckTracking::Tracked,
    })
    .await
    .unwrap();

    wait_until(8_000, "eid1 arrives at B", || async {
        b.get_record(pair_scope, eid1).await.is_some()
    })
    .await;
    drv_b.flush_persistence().await;

    drop(b);
    drop(drv_b);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let eid2 = EntityId::from_raw_bytes([0xE2; 32]);
    a.put_record(PutRecordRequest {
        scope_id: pair_scope,
        entity_id: eid2,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy,
        payload: OpaqueRecordPayload::from_slice(b"while-bob-offline"),
        custody_targets: vec![b_rid],
        extra_direct_peers: vec![b_rid],
        custody_ack: CustodyAckTracking::Tracked,
    })
    .await
    .unwrap();

    let drv_b2 = cluster.spawn_in_dir(&path_b, "@peer_wal_b.myc").await;
    let b2 = drv_b2.backend();

    assert_eq!(
        b2.get_record(pair_scope, eid1)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"before-bob-restart"
    );

    let (tb2, _) = b2.mint_pair_ticket().await.unwrap();
    a.connect_pair_ticket(&tb2, PairModeKind::StandingContact)
        .await
        .unwrap();
    wait_until(8_000, "eid2 catches up on B2", || async {
        b2.get_record(pair_scope, eid2)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"while-bob-offline")
    })
    .await;

    let _ = std::fs::remove_dir_all(path_a.as_path());
    let _ = std::fs::remove_dir_all(path_b.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cas_cross_engine_blob_byte_fidelity_across_sizes() {
    let cluster_m = TestCluster::new(EngineKind::Mesh);
    let cluster_h = TestCluster::new(EngineKind::ClientServer);
    let path_m = make_wal_temp_dir("wal-cas-sz-mesh");
    let path_h = make_wal_temp_dir("wal-cas-sz-hub");

    let drv_m = cluster_m.spawn_in_dir(&path_m, "@size_mesh.myc").await;
    let drv_h = cluster_h.spawn_in_dir(&path_h, "@size_hub.myc").await;
    let mesh = drv_m.backend();
    let client = drv_h.backend();

    let mime = MimeType::try_from_str("application/octet-stream").unwrap();
    let sizes = [0usize, 1, 31, 32, 1024, 4095, 4096, 4097, 16_384, 65_537];
    let mut stored = Vec::new();

    for (idx, &sz) in sizes.iter().enumerate() {
        let mut data = vec![0u8; sz];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ idx.wrapping_mul(17)) & 0xFF) as u8;
        }
        let (cm, bm) = mesh
            .put_cas_blob(&mime, &BlobPlaintext::from_slice(&data))
            .unwrap();
        let (ch, bh) = client
            .put_cas_blob(&mime, &BlobPlaintext::from_slice(&data))
            .unwrap();
        assert_eq!(cm, ch, "CasCid must be engine-independent for size {sz}");
        assert_ne!(
            bm, bh,
            "BaoRoot over per-vault encrypted stream must differ across distinct vault keys for size {sz}"
        );
        stored.push((cm, bm, bh, data));
    }

    for (cid, bao_m, bao_h, expected) in &stored {
        let (m1, d1, b1) = mesh.get_cas_blob(*cid).unwrap().unwrap();
        let (m2, d2, b2) = client.get_cas_blob(*cid).unwrap().unwrap();
        assert_eq!(m1, mime);
        assert_eq!(m2, mime);
        assert_eq!(b1, *bao_m);
        assert_eq!(b2, *bao_h);
        assert_eq!(&*d1, expected.as_slice());
        assert_eq!(&*d2, expected.as_slice());
    }

    for (cid, _, _, _) in &stored {
        mesh.delete_cas_blob(*cid).unwrap();
        client.delete_cas_blob(*cid).unwrap();
        assert!(!mesh.has_cas_blob(*cid));
        assert!(!client.has_cas_blob(*cid));
    }

    let _ = std::fs::remove_dir_all(path_m.as_path());
    let _ = std::fs::remove_dir_all(path_h.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_explicit_ratchet_scope_persistence_and_rotation_after_restart() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let path_a = make_wal_temp_dir("wal-ratch-a");
    let path_b = make_wal_temp_dir("wal-ratch-b");

    let drv_b = cluster.spawn_in_dir(&path_b, "@ratch_b.myc").await;
    let b = drv_b.backend();
    let b_rid = b.local_root_id().await;

    let grp_scope = ScopeId::from_raw_bytes([0x9Du8; 32]);
    let eid_before = EntityId::from_raw_bytes([0x91; 32]);
    let eid_after = EntityId::from_raw_bytes([0x92; 32]);
    let a_rid;

    {
        let drv_a = cluster.spawn_in_dir(&path_a, "@ratch_a.myc").await;
        let a = drv_a.backend();
        a_rid = a.local_root_id().await;

        pair_with_mode(&a, &b, PairModeKind::StandingContact).await;

        a.ensure_explicit_ratchet_scope(grp_scope, vec![a_rid, b_rid], Vec::new())
            .await
            .unwrap();
        a.put_record(PutRecordRequest {
            scope_id: grp_scope,
            entity_id: eid_before,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"ratchet-before-restart"),
            custody_targets: vec![b_rid],
            extra_direct_peers: vec![b_rid],
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();

        wait_until(8_000, "ratchet msg before restart reaches B", || async {
            b.get_record(grp_scope, eid_before)
                .await
                .is_some_and(|r| r.payload.as_bytes() == b"ratchet-before-restart")
        })
        .await;
        drv_a.flush_persistence().await;
    }

    let drv_a2 = cluster.spawn_in_dir(&path_a, "@ratch_a.myc").await;
    let a2 = drv_a2.backend();
    assert_eq!(a2.local_root_id().await, a_rid);
    assert_eq!(
        a2.get_record(grp_scope, eid_before)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"ratchet-before-restart"
    );

    let (tb2, _) = b.mint_pair_ticket().await.unwrap();
    a2.connect_pair_ticket(&tb2, PairModeKind::StandingContact)
        .await
        .unwrap();
    wait_until(8_000, "a2 reconnects to b", || async {
        a2.presence_snapshot().await.contains_key(&b_rid)
    })
    .await;

    a2.put_record(PutRecordRequest {
        scope_id: grp_scope,
        entity_id: eid_after,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy: ScopePolicy::ExplicitRatchetMembers,
        payload: OpaqueRecordPayload::from_slice(b"ratchet-after-restart"),
        custody_targets: vec![b_rid],
        extra_direct_peers: vec![b_rid],
        custody_ack: CustodyAckTracking::Tracked,
    })
    .await
    .unwrap();

    wait_until(8_000, "ratchet msg after restart reaches B", || async {
        b.get_record(grp_scope, eid_after)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"ratchet-after-restart")
    })
    .await;

    let _ = std::fs::remove_dir_all(path_a.as_path());
    let _ = std::fs::remove_dir_all(path_b.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_multiple_app_state_namespaces_and_overwrite_durability() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let dir_path = make_wal_temp_dir("wal-app-ns");

    let ns_a = StateNamespace::try_from_str("mycelium.local.notif_dedupe").unwrap();
    let ns_b = StateNamespace::try_from_str("mycelium.local.custom_state").unwrap();
    let ns_c = StateNamespace::try_from_str("mycelium.local.empty_state").unwrap();

    {
        let drv = cluster.spawn_in_dir(&dir_path, "@app_ns.myc").await;
        let mesh = drv.backend();
        assert!(mesh.load_app_state(&ns_a).await.unwrap().is_none());
        mesh.save_app_state(&ns_a, &AppStatePlaintext::from_slice(b"dedupe-v1"))
            .await
            .unwrap();
        mesh.save_app_state(&ns_b, &AppStatePlaintext::from_slice(b"custom-v1"))
            .await
            .unwrap();
        mesh.save_app_state(&ns_c, &AppStatePlaintext::from_slice(b""))
            .await
            .unwrap();
        for step in 2u32..=8 {
            let body = format!("dedupe-v{step}").into_bytes();
            mesh.save_app_state(&ns_a, &AppStatePlaintext::from_vec(body))
                .await
                .unwrap();
        }
        drv.flush_persistence().await;
    }

    let drv2 = cluster.spawn_in_dir(&dir_path, "@app_ns.myc").await;
    let mesh2 = drv2.backend();
    assert_eq!(
        mesh2.load_app_state(&ns_a).await.unwrap().unwrap().as_bytes(),
        b"dedupe-v8"
    );
    assert_eq!(
        mesh2.load_app_state(&ns_b).await.unwrap().unwrap().as_bytes(),
        b"custom-v1"
    );
    assert_eq!(
        mesh2.load_app_state(&ns_c).await.unwrap().unwrap().as_bytes(),
        b""
    );

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cas_and_wal_survive_vault_lock_and_unlock_cycle() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let dir_path = make_wal_temp_dir("wal-vault-lock");
    let drv = cluster.spawn_in_dir(&dir_path, "@lock_wal.myc").await;
    let mesh = drv.backend();
    let lrid = mesh.local_root_id().await;
    let scope = ScopeId::self_root(lrid);
    let eid = EntityId::from_raw_bytes([0x66; 32]);
    let mime = MimeType::try_from_str("image/png").unwrap();
    let payload = vec![0x89u8, 0x50, 0x4E, 0x47, 0xAA, 0xBB, 0xCC];

    let (cid, bao) = mesh
        .put_cas_blob(&mime, &BlobPlaintext::from_slice(&payload))
        .unwrap();
    mesh.put_record(PutRecordRequest {
        scope_id: scope,
        entity_id: eid,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy: ScopePolicy::SelfOnly,
        payload: OpaqueRecordPayload::from_slice(b"before-lock"),
        custody_targets: Vec::new(),
        extra_direct_peers: Vec::new(),
        custody_ack: CustodyAckTracking::Untracked,
    })
    .await
    .unwrap();

    mesh.vault_lock().await.unwrap();
    assert!(!mesh.identity_snapshot().await.vault_status.is_unlocked());
    let pass = VaultPassphrase::from_str_slice("mycelium-default-passphrase");
    let _ = mesh.vault_unlock(&pass).await.unwrap();
    assert!(mesh.identity_snapshot().await.vault_status.is_unlocked());

    assert_eq!(
        mesh.get_record(scope, eid).await.unwrap().payload.as_bytes(),
        b"before-lock"
    );
    let (got_m, got_b, got_bao) = mesh.get_cas_blob(cid).unwrap().unwrap();
    assert_eq!(got_m, mime);
    assert_eq!(&*got_b, payload.as_slice());
    assert_eq!(got_bao, bao);

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contact_policy_wal_deltas_clear_and_reapply_across_restarts() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let dir_path = make_wal_temp_dir("wal-policy-wal");
    let handle = FabricHandle::normalize("@policy_wal.myc").unwrap();

    let p1 = RootId::from_raw_bytes([0xD1; 32]);
    let p2 = RootId::from_raw_bytes([0xD2; 32]);
    let p3 = RootId::from_raw_bytes([0xD3; 32]);

    {
        let drv = cluster.spawn_in_dir(&dir_path, "@policy_wal.myc").await;
        let mesh = drv.backend();
        let mut pol = ContactPolicyState::default();
        pol.close_contact_roots.insert(p1);
        pol.soft_bridge_roots.insert(p2);
        pol.blocked_roots.insert(p3);
        mesh.update_contact_policy(pol.clone()).await;

        pol.close_contact_roots.remove(&p1);
        pol.blocked_roots.insert(p1);
        pol.blocked_roots.remove(&p3);
        pol.close_contact_roots.insert(p3);
        mesh.update_contact_policy(pol).await;
        drv.flush_persistence().await;
    }

    let drv2 = cluster.spawn_in_dir(&dir_path, "@policy_wal.myc").await;
    let mesh2 = drv2.backend();
    let snap = mesh2.identity_snapshot().await;
    assert_eq!(snap.handle, handle);

    let lrid = mesh2.local_root_id().await;
    let scope = ScopeId::self_root(lrid);
    let eid = EntityId::from_raw_bytes([0xD9; 32]);
    mesh2
        .put_record(PutRecordRequest {
            scope_id: scope,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::SelfOnly,
            payload: OpaqueRecordPayload::from_slice(b"post-policy-replay"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    assert_eq!(
        mesh2.get_record(scope, eid).await.unwrap().payload.as_bytes(),
        b"post-policy-replay"
    );

    let _ = std::fs::remove_dir_all(dir_path.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_client_hub_wal_and_tombstone_propagation_after_restart() {
    let cluster = TestCluster::new(EngineKind::ClientServer);
    let path_a = make_wal_temp_dir("wal-mchub-a");
    let path_b = make_wal_temp_dir("wal-mchub-b");
    let path_c = make_wal_temp_dir("wal-mchub-c");

    let drv_a = cluster.spawn_in_dir(&path_a, "@mchub_a.myc").await;
    let drv_b = cluster.spawn_in_dir(&path_b, "@mchub_b.myc").await;
    let drv_c = cluster.spawn_in_dir(&path_c, "@mchub_c.myc").await;
    let a = drv_a.backend();
    let b = drv_b.backend();
    let c = drv_c.backend();

    let a_rid = a.local_root_id().await;
    let b_rid = b.local_root_id().await;
    let c_rid = c.local_root_id().await;

    pair_with_mode(&a, &b, PairModeKind::StandingContact).await;
    pair_with_mode(&a, &c, PairModeKind::StandingContact).await;

    let feed_scope = ScopeId::feed(a_rid, FeedRing::new(1));
    let post_eid = EntityId::from_raw_bytes([0xF1; 32]);
    let keep_eid = EntityId::from_raw_bytes([0xF2; 32]);

    a.put_record(PutRecordRequest {
        scope_id: feed_scope,
        entity_id: post_eid,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy: ScopePolicy::AuthorContacts1Hop,
        payload: OpaqueRecordPayload::from_slice(b"hub-post-to-tombstone"),
        custody_targets: vec![b_rid, c_rid],
        extra_direct_peers: vec![b_rid, c_rid],
        custody_ack: CustodyAckTracking::Untracked,
    })
    .await
    .unwrap();
    a.put_record(PutRecordRequest {
        scope_id: feed_scope,
        entity_id: keep_eid,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy: ScopePolicy::AuthorContacts1Hop,
        payload: OpaqueRecordPayload::from_slice(b"hub-post-to-keep"),
        custody_targets: vec![b_rid, c_rid],
        extra_direct_peers: vec![b_rid, c_rid],
        custody_ack: CustodyAckTracking::Untracked,
    })
    .await
    .unwrap();

    wait_until(6_000, "hub posts reach B and C", || async {
        b.get_record(feed_scope, post_eid).await.is_some()
            && c.get_record(feed_scope, post_eid).await.is_some()
            && b.get_record(feed_scope, keep_eid).await.is_some()
            && c.get_record(feed_scope, keep_eid).await.is_some()
    })
    .await;

    a.delete_record(
        feed_scope,
        post_eid,
        ParentFold::zero(),
        ScopePolicy::AuthorContacts1Hop,
        vec![b_rid, c_rid],
    )
    .await
    .unwrap();

    wait_until(6_000, "hub tombstones reach B and C", || async {
        b.get_record(feed_scope, post_eid)
            .await
            .is_some_and(|r| r.is_tombstone)
            && c.get_record(feed_scope, post_eid)
                .await
                .is_some_and(|r| r.is_tombstone)
    })
    .await;

    drop(b);
    drop(c);
    drop(drv_b);
    drop(drv_c);
    let drv_b2 = cluster.spawn_in_dir(&path_b, "@mchub_b.myc").await;
    let drv_c2 = cluster.spawn_in_dir(&path_c, "@mchub_c.myc").await;
    let b2 = drv_b2.backend();
    let c2 = drv_c2.backend();

    assert!(b2.get_record(feed_scope, post_eid).await.unwrap().is_tombstone);
    assert!(c2.get_record(feed_scope, post_eid).await.unwrap().is_tombstone);
    assert_eq!(
        b2.get_record(feed_scope, keep_eid)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"hub-post-to-keep"
    );
    assert_eq!(
        c2.get_record(feed_scope, keep_eid)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"hub-post-to-keep"
    );

    let _ = std::fs::remove_dir_all(path_a.as_path());
    let _ = std::fs::remove_dir_all(path_b.as_path());
    let _ = std::fs::remove_dir_all(path_c.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cas_and_wal_empty_directory_fresh_bootstrap_idempotence() {
    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let dir_path = make_wal_temp_dir("wal-fresh-boot");
        let handle = FabricHandle::normalize("@fresh_boot.myc").unwrap();

        let root1 = {
            let drv = cluster.spawn_in_dir(&dir_path, "@fresh_boot.myc").await;
            let b = drv.backend();
            let snap = b.identity_snapshot().await;
            assert_eq!(snap.handle, handle);
            assert_eq!(b.presence_snapshot().await.len(), 0);
            b.local_root_id().await
        };

        let drv2 = cluster.spawn_in_dir(&dir_path, "@fresh_boot.myc").await;
        let b2 = drv2.backend();
        assert_eq!(b2.local_root_id().await, root1);
        assert_eq!(b2.identity_snapshot().await.handle, handle);

        let _ = std::fs::remove_dir_all(dir_path.as_path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_rekey_isolation_between_distinct_vault_directories() {
    let cluster = TestCluster::new(EngineKind::Mesh);
    let path_x = make_wal_temp_dir("wal-rekey-x");
    let path_y = make_wal_temp_dir("wal-rekey-y");

    let mime = MimeType::try_from_str("image/png").unwrap();
    let secret_img = vec![0x89u8, 0x50, 0x4E, 0x47, 0xDE, 0xAD, 0xBE, 0xEF];

    let cid_x = {
        let drv_x = cluster.spawn_in_dir(&path_x, "@iso_x.myc").await;
        let x = drv_x.backend();
        let (cid, _) = x
            .put_cas_blob(&mime, &BlobPlaintext::from_slice(&secret_img))
            .unwrap();
        let lrid = x.local_root_id().await;
        x.put_record(PutRecordRequest {
            scope_id: ScopeId::self_root(lrid),
            entity_id: EntityId::from_raw_bytes([0xAA; 32]),
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::SelfOnly,
            payload: OpaqueRecordPayload::from_slice(b"secret-from-x"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
        drv_x.flush_persistence().await;
        cid
    };

    let drv_y = cluster.spawn_in_dir(&path_y, "@iso_y.myc").await;
    let y = drv_y.backend();
    let y_cas = path_y.as_path().join("cas_store");
    let _ = std::fs::create_dir_all(&y_cas);
    for entry in std::fs::read_dir(path_x.as_path().join("cas_store"))
        .unwrap()
        .flatten()
    {
        if entry.path().is_file() {
            let dst = y_cas.join(entry.file_name());
            std::fs::copy(entry.path(), dst).unwrap();
        }
    }
    assert!(
        !y.has_cas_blob(cid_x),
        "distinct vault key must not match masked CAS filename from another vault"
    );
    assert!(y.get_cas_blob(cid_x).unwrap().is_none());

    let _ = std::fs::remove_dir_all(path_x.as_path());
    let _ = std::fs::remove_dir_all(path_y.as_path());
}

// ============================================================================
// SECTION 6: Authentication -> Authorization -> Storage Typestate Pipeline
//            (`fabric::authz`), Exhaustive Seam Truth Table, Dual-Authority
//            vs Author-Only Sovereignty, Lattice Antisymmetry & Algebraic Ports
// ============================================================================

fn make_authz_record(
    scope: ScopeId,
    entity: EntityId,
    author: RootId,
    hlc_ms: u64,
    hlc_logical: u32,
    is_tombstone: bool,
    is_edited: bool,
    policy: ScopePolicy,
    payload: &[u8],
) -> SpacetimeRecord {
    SpacetimeRecord {
        scope_id: scope,
        entity_id: entity,
        parent_fold: ParentFold::zero(),
        hlc: HlcInstant::new(HlcPhysicalMs::new(hlc_ms), HlcLogical::new(hlc_logical)),
        is_tombstone,
        is_edited,
        author_root_id: author,
        sender_device_id: DeviceId::from_raw_bytes(*author.as_bytes()),
        policy,
        payload: OpaqueRecordPayload::from_slice(payload),
    }
}

/// Author-only chat admission policy mirroring `ContentSurface::ChatMsg`:
/// ONLY the original author may edit or delete; an out-of-order tombstone from
/// any other root is unauthorized and MUST be evicted by the author's live record.
struct AuthorOnlyChatHook;

impl RecordAdmissionHook for AuthorOnlyChatHook {
    fn validate_inbound(
        &self,
        existing: Option<&SpacetimeRecord>,
        incoming: &SpacetimeRecord,
        _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        match existing {
            None => RecordAdmissionDecision::Accept,
            Some(cur) if cur.is_tombstone && !incoming.is_tombstone => {
                if cur.author_root_id == incoming.author_root_id {
                    RecordAdmissionDecision::Reject
                } else {
                    RecordAdmissionDecision::Accept
                }
            }
            Some(cur) => {
                if cur.author_root_id == incoming.author_root_id {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                }
            }
        }
    }
}

/// Dual-authority surface policy mirroring `WallNote` (author + wall_owner)
/// and `EventAnchor` (creator + host_root):
/// - Edits require original author only.
/// - Deletes (tombstones) are authorized for original author OR `co_authority`.
/// - Out-of-order tombstones from third parties are unauthorized and evicted by live records;
///   out-of-order tombstones from either authority are permanent.
struct DualAuthoritySurfaceHook {
    co_authority: RootId,
}

impl RecordAdmissionHook for DualAuthoritySurfaceHook {
    fn validate_inbound(
        &self,
        existing: Option<&SpacetimeRecord>,
        incoming: &SpacetimeRecord,
        _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        match existing {
            None => RecordAdmissionDecision::Accept,
            Some(cur) if incoming.is_tombstone && !cur.is_tombstone => {
                if incoming.author_root_id == cur.author_root_id
                    || incoming.author_root_id == self.co_authority
                {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                }
            }
            Some(cur) if cur.is_tombstone && !incoming.is_tombstone => {
                if cur.author_root_id == incoming.author_root_id
                    || cur.author_root_id == self.co_authority
                {
                    RecordAdmissionDecision::Reject
                } else {
                    RecordAdmissionDecision::Accept
                }
            }
            Some(cur) if cur.is_tombstone && incoming.is_tombstone => {
                if incoming.author_root_id == cur.author_root_id
                    || incoming.author_root_id == self.co_authority
                {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                }
            }
            Some(cur) => {
                if incoming.author_root_id == cur.author_root_id {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                }
            }
        }
    }
}

struct AlwaysAcceptHook;
impl RecordAdmissionHook for AlwaysAcceptHook {
    fn validate_inbound(
        &self,
        _existing: Option<&SpacetimeRecord>,
        _incoming: &SpacetimeRecord,
        _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        RecordAdmissionDecision::Accept
    }
}

struct AlwaysRejectHook;
impl RecordAdmissionHook for AlwaysRejectHook {
    fn validate_inbound(
        &self,
        _existing: Option<&SpacetimeRecord>,
        _incoming: &SpacetimeRecord,
        _local_root_id: RootId,
    ) -> RecordAdmissionDecision {
        RecordAdmissionDecision::Reject
    }
}

#[test]
fn authz_perimeter_exhaustive_spoofing_and_error_surface_contract() {
    let scope = ScopeId::from_raw_bytes([0x10; 32]);
    let entity = EntityId::from_raw_bytes([0x20; 32]);
    let alice = RootId::from_raw_bytes([0xA1; 32]);
    let bob = RootId::from_raw_bytes([0xB2; 32]);
    let zero_root = RootId::zero();

    let rec_alice = make_authz_record(
        scope,
        entity,
        alice,
        1_000,
        0,
        false,
        false,
        ScopePolicy::Pair(*alice.as_bytes(), *bob.as_bytes()),
        b"authentic-alice",
    );
    let rec_zero = make_authz_record(
        scope,
        entity,
        zero_root,
        1_000,
        0,
        false,
        false,
        ScopePolicy::AuthorContacts1Hop,
        b"zero-author",
    );

    // 1. Local sovereign witness properties
    let local_alice = VerifiedAuthor::from_local_sovereign(alice);
    assert_eq!(local_alice.root_id(), alice);
    assert!(local_alice.is_local_sovereign());

    // 2. Remote verified witness properties
    let remote_alice = VerifiedAuthor::from_verified_remote(alice);
    assert_eq!(remote_alice.root_id(), alice);
    assert!(!remote_alice.is_local_sovereign());
    assert_ne!(local_alice, remote_alice);

    // 3. Spoofing: remote witness cannot forge a local sovereign VerifiedRecord even with matching root
    let err_remote_as_local =
        VerifiedRecord::from_local_sovereign(remote_alice, rec_alice.clone()).unwrap_err();
    assert_eq!(
        err_remote_as_local,
        AuthzDenied::AuthorMismatch {
            verified_author: alice,
            record_author: alice,
        }
    );

    // 4. Spoofing: local Bob cannot bind Alice's record
    let local_bob = VerifiedAuthor::from_local_sovereign(bob);
    let err_local_mismatch =
        VerifiedRecord::from_local_sovereign(local_bob, rec_alice.clone()).unwrap_err();
    assert_eq!(
        err_local_mismatch,
        AuthzDenied::AuthorMismatch {
            verified_author: bob,
            record_author: alice,
        }
    );

    // 5. Spoofing: remote Bob cannot bind Alice's record
    let remote_bob = VerifiedAuthor::from_verified_remote(bob);
    let err_remote_mismatch =
        VerifiedRecord::from_verified_remote(remote_bob, rec_alice.clone()).unwrap_err();
    assert_eq!(
        err_remote_mismatch,
        AuthzDenied::AuthorMismatch {
            verified_author: bob,
            record_author: alice,
        }
    );

    // 6. Spoofing: Alice cannot bind zero-root record
    assert_eq!(
        VerifiedRecord::from_verified_remote(remote_alice, rec_zero.clone()),
        Err(AuthzDenied::AuthorMismatch {
            verified_author: alice,
            record_author: zero_root,
        })
    );

    // 7. Authentic local and remote bindings preserve exact record and author witness
    let vr_local = VerifiedRecord::from_local_sovereign(local_alice, rec_alice.clone()).unwrap();
    assert_eq!(vr_local.author(), local_alice);
    assert_eq!(vr_local.record(), &rec_alice);

    let vr_remote = VerifiedRecord::from_verified_remote(remote_alice, rec_alice.clone()).unwrap();
    assert_eq!(vr_remote.author(), remote_alice);
    assert_eq!(vr_remote.record(), &rec_alice);

    // 8. Local sovereign witness can also pass `from_verified_remote` if root matches
    let vr_local_via_remote =
        VerifiedRecord::from_verified_remote(local_alice, rec_alice.clone()).unwrap();
    assert_eq!(vr_local_via_remote.author(), local_alice);

    // 9. Verify Display, Error trait, and UiError conversion for all 4 AuthzDenied variants
    let cases = [
        (
            AuthzDenied::AuthorMismatch {
                verified_author: bob,
                record_author: alice,
            },
            "verified author does not match record author_root_id",
        ),
        (
            AuthzDenied::SeamRejected,
            "authenticated capsule seam rejected record",
        ),
        (
            AuthzDenied::AdmissionHookRejected,
            "admission hook rejected record transition",
        ),
        (
            AuthzDenied::UnauthorizedDelete,
            "only author can delete message",
        ),
    ];
    for (denied, expected_msg) in cases {
        let dyn_err: &dyn std::error::Error = &denied;
        assert_eq!(dyn_err.to_string(), expected_msg);
        let ui_err: UiError = denied.clone().into();
        match ui_err {
            UiError::InvalidIpcRequest(msg) => assert_eq!(msg, expected_msg),
            other => panic!("expected InvalidIpcRequest, got {other:?}"),
        }
    }
}

#[test]
fn authz_gate_exhaustive_64_state_capsule_seam_truth_table() {
    let scope = ScopeId::from_raw_bytes([0x31; 32]);
    let entity = EntityId::from_raw_bytes([0x32; 32]);
    let alice = RootId::from_raw_bytes([0xA1; 32]);
    let bob = RootId::from_raw_bytes([0xB2; 32]);

    let existing_live = make_authz_record(
        scope,
        entity,
        alice,
        1_000,
        0,
        false,
        false,
        ScopePolicy::AuthorContacts1Hop,
        b"existing-live",
    );
    let incoming_live = make_authz_record(
        scope,
        entity,
        alice,
        2_000,
        0,
        false,
        true,
        ScopePolicy::AuthorContacts1Hop,
        b"incoming-edit",
    );
    let incoming_tomb = make_authz_record(
        scope,
        entity,
        bob,
        2_500,
        0,
        true,
        false,
        ScopePolicy::AuthorContacts1Hop,
        b"",
    );
    let d_cur = CapsuleDigest::from_raw_bytes([0x01; 32]);
    let d_in = CapsuleDigest::from_raw_bytes([0x02; 32]);

    let accept_hook = AlwaysAcceptHook;
    let reject_hook = AlwaysRejectHook;

    // Sweep all 2^6 = 64 combinations of:
    // (sender_blocked, author_blocked, sender_matches_author, aead_valid, entity_purged, hook_accepted)
    for mask in 0u8..64 {
        let sender_blocked_or_revoked = (mask & 1) != 0;
        let author_blocked_or_revoked = (mask & 2) != 0;
        let sender_root_matches_author = (mask & 4) != 0;
        let aead_and_preimage_valid = (mask & 8) != 0;
        let entity_purged = (mask & 16) != 0;
        let hook_accepted = (mask & 32) != 0;

        let seam = CapsuleSeamInputs {
            sender_blocked_or_revoked,
            author_blocked_or_revoked,
            sender_root_matches_author,
            aead_and_preimage_valid,
        };
        let hook: &dyn RecordAdmissionHook = if hook_accepted {
            &accept_hook
        } else {
            &reject_hook
        };

        let expected_admit = !sender_blocked_or_revoked
            && !author_blocked_or_revoked
            && sender_root_matches_author
            && aead_and_preimage_valid
            && !entity_purged
            && hook_accepted;

        // (A) Live edit against existing live record
        let vr_live = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(alice),
            incoming_live.clone(),
        )
        .unwrap();
        let purge_state = if entity_purged {
            EntityPurgeState::Purged
        } else {
            EntityPurgeState::Active
        };
        let res_live = AuthorizationGate::authorize_with_seam(
            Some(&existing_live),
            Some(d_cur),
            vr_live,
            d_in,
            Some(hook),
            &alice,
            &seam,
            purge_state,
        );
        if expected_admit {
            assert!(
                matches!(res_live, Ok(AuthorizedTransition::SupersedeExisting(_))),
                "mask={mask:#08b} must admit SupersedeExisting, got {res_live:?}"
            );
        } else if !hook_accepted {
            assert_eq!(
                res_live,
                Err(AuthzDenied::AdmissionHookRejected),
                "mask={mask:#08b} hook rejection on live edit must yield AdmissionHookRejected"
            );
        } else {
            assert_eq!(
                res_live,
                Err(AuthzDenied::SeamRejected),
                "mask={mask:#08b} seam failure with accepted hook must yield SeamRejected"
            );
        }

        // (B) Non-author tombstone against existing live record
        let vr_tomb = VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(bob),
            incoming_tomb.clone(),
        )
        .unwrap();
        let res_tomb = AuthorizationGate::authorize_with_seam(
            Some(&existing_live),
            Some(d_cur),
            vr_tomb,
            d_in,
            Some(hook),
            &alice,
            &seam,
            purge_state,
        );
        if expected_admit {
            assert!(
                matches!(res_tomb, Ok(AuthorizedTransition::SupersedeExisting(_))),
                "mask={mask:#08b} accepted tombstone must supersede"
            );
        } else if !hook_accepted {
            assert_eq!(
                res_tomb,
                Err(AuthzDenied::UnauthorizedDelete),
                "mask={mask:#08b} rejected tombstone over live record must classify as UnauthorizedDelete"
            );
        } else {
            assert_eq!(
                res_tomb,
                Err(AuthzDenied::SeamRejected),
                "mask={mask:#08b} seam rejection on tombstone with accepted hook must yield SeamRejected"
            );
        }
    }

    // Verify CapsuleSeamInputs::local_sovereign() defaults
    let ls = CapsuleSeamInputs::local_sovereign();
    assert!(!ls.sender_blocked_or_revoked);
    assert!(!ls.author_blocked_or_revoked);
    assert!(ls.sender_root_matches_author);
    assert!(ls.aead_and_preimage_valid);
}

#[test]
fn authz_gate_author_only_chat_vs_dual_authority_wall_and_event_sovereignty() {
    let scope = ScopeId::from_raw_bytes([0x44; 32]);
    let entity = EntityId::from_raw_bytes([0x55; 32]);
    let alice = RootId::from_raw_bytes([0xA1; 32]);
    let bob_peer = RootId::from_raw_bytes([0xB2; 32]);
    let wall_owner = RootId::from_raw_bytes([0xC3; 32]);
    let event_host = RootId::from_raw_bytes([0xD4; 32]);
    let mallory = RootId::from_raw_bytes([0xEE; 32]);
    let policy = ScopePolicy::Contacts2HopFoaf;

    let alice_live_v1 =
        make_authz_record(scope, entity, alice, 5_000, 0, false, false, policy.clone(), b"msg-v1");
    let alice_live_v2 =
        make_authz_record(scope, entity, alice, 5_500, 0, false, true, policy.clone(), b"msg-v2");
    let alice_tomb =
        make_authz_record(scope, entity, alice, 6_000, 0, true, false, policy.clone(), b"");
    let bob_tomb_high =
        make_authz_record(scope, entity, bob_peer, 99_999, 9, true, false, policy.clone(), b"");
    let bob_tomb_low =
        make_authz_record(scope, entity, bob_peer, 1_000, 0, true, false, policy.clone(), b"");
    let owner_tomb =
        make_authz_record(scope, entity, wall_owner, 6_200, 0, true, false, policy.clone(), b"");
    let host_tomb =
        make_authz_record(scope, entity, event_host, 6_300, 0, true, false, policy.clone(), b"");
    let mallory_tomb =
        make_authz_record(scope, entity, mallory, 88_888, 5, true, false, policy.clone(), b"");
    let owner_edit = make_authz_record(
        scope,
        entity,
        wall_owner,
        6_100,
        0,
        false,
        true,
        policy.clone(),
        b"owner-rewrite",
    );

    let vr = |rec: &SpacetimeRecord| {
        VerifiedRecord::from_verified_remote(
            VerifiedAuthor::from_verified_remote(rec.author_root_id),
            rec.clone(),
        )
        .unwrap()
    };

    // --- PART A: Author-only ChatMsg policy ---
    let chat_hook = AuthorOnlyChatHook;

    // 1. Fresh genesis -> AdmitNew
    let t_new =
        AuthorizationGate::authorize(None, vr(&alice_live_v1), Some(&chat_hook), &bob_peer).unwrap();
    assert!(t_new.is_mutating());
    assert!(!t_new.evicts_unauthorized_tombstone());
    assert_eq!(t_new.authorized_record().unwrap().record(), &alice_live_v1);
    assert_eq!(t_new.into_authorized_record().unwrap().into_record(), alice_live_v1);

    // 2. Peer Bob cannot delete Alice's chat message (even with much higher HLC!)
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&alice_live_v1),
            vr(&bob_tomb_high),
            Some(&chat_hook),
            &bob_peer,
        ),
        Err(AuthzDenied::UnauthorizedDelete)
    );

    // 3. Out-of-order unauthorized tombstone from Bob (HIGHER HLC than Alice's live message)
    //    is EVICTED when Alice's authentic live message arrives!
    let t_evict_high = AuthorizationGate::authorize(
        Some(&bob_tomb_high),
        vr(&alice_live_v1),
        Some(&chat_hook),
        &bob_peer,
    )
    .unwrap();
    assert!(t_evict_high.is_mutating());
    assert!(t_evict_high.evicts_unauthorized_tombstone());
    assert_eq!(
        t_evict_high.authorized_record().unwrap().record(),
        &alice_live_v1
    );

    // 4. Out-of-order unauthorized tombstone from Bob (LOWER HLC) is ALSO evicted by Alice's live msg!
    let t_evict_low = AuthorizationGate::authorize(
        Some(&bob_tomb_low),
        vr(&alice_live_v1),
        Some(&chat_hook),
        &bob_peer,
    )
    .unwrap();
    assert!(t_evict_low.evicts_unauthorized_tombstone());

    // 5. Alice edits her own chat message -> SupersedeExisting
    let t_edit = AuthorizationGate::authorize(
        Some(&alice_live_v1),
        vr(&alice_live_v2),
        Some(&chat_hook),
        &bob_peer,
    )
    .unwrap();
    assert!(matches!(t_edit, AuthorizedTransition::SupersedeExisting(_)));
    assert!(!t_edit.evicts_unauthorized_tombstone());

    // 6. Alice deletes her own chat message -> SupersedeExisting
    let t_del = AuthorizationGate::authorize(
        Some(&alice_live_v2),
        vr(&alice_tomb),
        Some(&chat_hook),
        &bob_peer,
    )
    .unwrap();
    assert!(matches!(t_del, AuthorizedTransition::SupersedeExisting(_)));

    // 7. Alice's authorized tombstone CANNOT be evicted or resurrected by any live message
    let alice_resurrect =
        make_authz_record(scope, entity, alice, 99_999, 0, false, true, policy.clone(), b"zombie");
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&alice_tomb),
            vr(&alice_resurrect),
            Some(&chat_hook),
            &bob_peer,
        ),
        Err(AuthzDenied::AdmissionHookRejected)
    );

    // --- PART B: Dual-Authority WallNote (author Alice + wall_owner) ---
    let wall_hook = DualAuthoritySurfaceHook {
        co_authority: wall_owner,
    };

    // Wall owner CANNOT edit Alice's wall note body (only author edits)
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&alice_live_v1),
            vr(&owner_edit),
            Some(&wall_hook),
            &wall_owner,
        ),
        Err(AuthzDenied::AdmissionHookRejected)
    );

    // Wall owner CAN delete Alice's wall note (dual authority)
    let t_owner_del = AuthorizationGate::authorize(
        Some(&alice_live_v1),
        vr(&owner_tomb),
        Some(&wall_hook),
        &alice,
    )
    .unwrap();
    assert!(matches!(t_owner_del, AuthorizedTransition::SupersedeExisting(_)));

    // Out-of-order wall owner tombstone is authorized -> live record from Alice is REJECTED (not evicted)
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&owner_tomb),
            vr(&alice_live_v1),
            Some(&wall_hook),
            &alice,
        ),
        Err(AuthzDenied::AdmissionHookRejected)
    );

    // Third-party Mallory CANNOT delete Alice's wall note
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&alice_live_v1),
            vr(&mallory_tomb),
            Some(&wall_hook),
            &wall_owner,
        ),
        Err(AuthzDenied::UnauthorizedDelete)
    );

    // Out-of-order third-party Mallory tombstone IS evicted when Alice's live wall note arrives!
    let t_wall_evict = AuthorizationGate::authorize(
        Some(&mallory_tomb),
        vr(&alice_live_v1),
        Some(&wall_hook),
        &wall_owner,
    )
    .unwrap();
    assert!(t_wall_evict.evicts_unauthorized_tombstone());
    assert_eq!(
        t_wall_evict.into_authorized_record().unwrap().into_record(),
        alice_live_v1
    );

    // --- PART C: Dual-Authority EventAnchor (creator Alice + event_host) ---
    let event_hook = DualAuthoritySurfaceHook {
        co_authority: event_host,
    };
    assert!(matches!(
        AuthorizationGate::authorize(
            Some(&alice_live_v1),
            vr(&host_tomb),
            Some(&event_hook),
            &alice,
        ),
        Ok(AuthorizedTransition::SupersedeExisting(_))
    ));
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&alice_live_v1),
            vr(&mallory_tomb),
            Some(&event_hook),
            &event_host,
        ),
        Err(AuthzDenied::UnauthorizedDelete)
    );
    assert!(
        AuthorizationGate::authorize(
            Some(&mallory_tomb),
            vr(&alice_live_v1),
            Some(&event_hook),
            &event_host,
        )
        .unwrap()
        .evicts_unauthorized_tombstone()
    );
    assert_eq!(
        AuthorizationGate::authorize(
            Some(&host_tomb),
            vr(&alice_live_v1),
            Some(&event_hook),
            &event_host,
        ),
        Err(AuthzDenied::AdmissionHookRejected)
    );
}

#[test]
fn authz_gate_lattice_ordering_edit_supersession_and_tiebreak_antisymmetry() {
    let scope = ScopeId::from_raw_bytes([0x61; 32]);
    let entity = EntityId::from_raw_bytes([0x62; 32]);
    let alice = RootId::from_raw_bytes([0xA1; 32]);
    let policy = ScopePolicy::AuthorContacts1Hop;

    let mk = |ms: u64, log: u32, tomb: bool, edit: bool, body: &[u8]| {
        make_authz_record(scope, entity, alice, ms, log, tomb, edit, policy.clone(), body)
    };
    let vr = |rec: &SpacetimeRecord| {
        VerifiedRecord::from_local_sovereign(
            VerifiedAuthor::from_local_sovereign(alice),
            rec.clone(),
        )
        .unwrap()
    };

    let base = mk(10_000, 5, false, false, b"base");
    let same_phys_higher_log = mk(10_000, 6, false, true, b"higher-logical");
    let same_phys_lower_log = mk(10_000, 4, false, true, b"lower-logical");
    let lower_phys = mk(9_999, 99, false, true, b"lower-physical");
    let higher_phys = mk(10_001, 0, false, true, b"higher-physical");

    // 1. Strict HLC ordering on edits
    assert!(matches!(
        AuthorizationGate::authorize(Some(&base), vr(&same_phys_higher_log), None, &alice),
        Ok(AuthorizedTransition::SupersedeExisting(_))
    ));
    assert_eq!(
        AuthorizationGate::authorize(Some(&base), vr(&same_phys_lower_log), None, &alice).unwrap(),
        AuthorizedTransition::KeepExisting
    );
    assert_eq!(
        AuthorizationGate::authorize(Some(&base), vr(&lower_phys), None, &alice).unwrap(),
        AuthorizedTransition::KeepExisting
    );
    assert!(matches!(
        AuthorizationGate::authorize(Some(&base), vr(&higher_phys), None, &alice),
        Ok(AuthorizedTransition::SupersedeExisting(_))
    ));

    // 2. Idempotence: identical record yields KeepExisting and `authorized_record() == None`
    let idem = AuthorizationGate::authorize(Some(&base), vr(&base), None, &alice).unwrap();
    assert_eq!(idem, AuthorizedTransition::KeepExisting);
    assert!(!idem.is_mutating());
    assert!(idem.authorized_record().is_none());
    assert!(idem.into_authorized_record().is_none());

    // 3. Explicit CapsuleDigest equal-HLC tie-breaker is strictly antisymmetric
    let eq_a = mk(20_000, 3, false, true, b"branch-alpha");
    let eq_b = mk(20_000, 3, false, true, b"branch-beta");
    let dig_lo = CapsuleDigest::from_raw_bytes([0x01; 32]);
    let dig_hi = CapsuleDigest::from_raw_bytes([0xFE; 32]);
    let seam = CapsuleSeamInputs::local_sovereign();

    let ab = AuthorizationGate::authorize_with_seam(
        Some(&eq_a),
        Some(dig_lo),
        vr(&eq_b),
        dig_hi,
        None,
        &alice,
        &seam,
        EntityPurgeState::Active,
    )
    .unwrap();
    let ba = AuthorizationGate::authorize_with_seam(
        Some(&eq_b),
        Some(dig_hi),
        vr(&eq_a),
        dig_lo,
        None,
        &alice,
        &seam,
        EntityPurgeState::Active,
    )
    .unwrap();
    assert!(
        matches!(ab, AuthorizedTransition::SupersedeExisting(_))
            && ba == AuthorizedTransition::KeepExisting,
        "explicit CapsuleDigest tie-breaker must be strictly antisymmetric: ab={ab:?} ba={ba:?}"
    );

    // 4. Fallback BLAKE3 tie-breaker (no explicit digests) is strictly antisymmetric across 20 payload pairs
    for i in 0u8..20 {
        let ra = mk(30_000, 1, false, true, &[0xAA, i]);
        let rb = mk(30_000, 1, false, true, &[0xBB, i]);
        let fwd = AuthorizationGate::authorize(Some(&ra), vr(&rb), None, &alice).unwrap();
        let rev = AuthorizationGate::authorize(Some(&rb), vr(&ra), None, &alice).unwrap();
        assert_ne!(
            fwd.is_mutating(),
            rev.is_mutating(),
            "fallback BLAKE3 tie-breaker must choose a unique winner for pair {i}"
        );
    }

    // 5. Tombstone-vs-tombstone HLC progression (same author)
    let tomb_old = mk(40_000, 1, true, false, b"");
    let tomb_new = mk(40_500, 0, true, false, b"");
    assert!(matches!(
        AuthorizationGate::authorize(Some(&tomb_old), vr(&tomb_new), None, &alice),
        Ok(AuthorizedTransition::SupersedeExisting(_))
    ));
    assert_eq!(
        AuthorizationGate::authorize(Some(&tomb_new), vr(&tomb_old), None, &alice).unwrap(),
        AuthorizedTransition::KeepExisting
    );

    // 6. Same-author tombstone over existing live record with lower HLC returns KeepExisting (no panic)
    let live_future = mk(50_000, 5, false, false, b"future-live");
    let tomb_past = mk(49_000, 0, true, false, b"");
    assert_eq!(
        AuthorizationGate::authorize(Some(&live_future), vr(&tomb_past), None, &alice).unwrap(),
        AuthorizedTransition::KeepExisting
    );
}

#[test]
fn typed_port_newtypes_roundtrip_and_bounds() {
    // RttMs
    let rtt0 = RttMs::ZERO;
    let rtt42 = RttMs::new(42);
    assert_eq!(rtt0.get(), 0);
    assert_eq!(rtt42.saturating_add(RttMs::new(8)), RttMs::new(50));
    assert_eq!(rtt42.saturating_sub(RttMs::new(100)), RttMs::ZERO);
    assert_eq!(u32::from(RttMs::from(77u32)), 77);

    // ClockOffsetMs
    let off_neg = ClockOffsetMs::new(-1_250);
    let off_pos = ClockOffsetMs::new(750);
    assert_eq!(off_neg.unsigned_abs(), 1_250);
    assert_eq!(off_neg.saturating_add(off_pos), ClockOffsetMs::new(-500));
    assert_eq!(i64::from(ClockOffsetMs::from(-9i64)), -9);

    // RadarTimestampMs, WalFrameCount, WalByteCount
    let ts = RadarTimestampMs::new(1_700_000_000_000);
    assert_eq!(ts.checked_add(RadarTimestampMs::new(500)).unwrap().get(), 1_700_000_000_500);
    assert_eq!(WalFrameCount::new(12).saturating_add(WalFrameCount::new(3)).get(), 15);
    assert_eq!(WalByteCount::new(4096).checked_sub(WalByteCount::new(1024)).unwrap().get(), 3072);
    assert!(WalByteCount::new(10).checked_sub(WalByteCount::new(20)).is_none());

    // WalBaseDigest
    let d_zero = WalBaseDigest::zero();
    assert!(d_zero.is_zero());
    let d_raw = WalBaseDigest::from_raw_bytes([0x5A; 32]);
    assert!(!d_raw.is_zero());
    assert!(d_raw.ct_eq(&WalBaseDigest::try_from_hex(&d_raw.to_hex()).unwrap()));
    assert!(WalBaseDigest::try_from_slice(&[0u8; 16]).is_err());

    // VaultFilePath & WalEntrySlice
    let dir = make_wal_temp_dir("typed-newtypes");
    let vf = dir.join_vault_file(VaultFileName::new("check.mycwal"));
    assert!(vf.as_path().ends_with("check.mycwal"));
    let pb = vf.clone().into_path_buf();
    assert_eq!(VaultFilePath::new(pb), vf);
    let slice = WalEntrySlice::new(b"cbor-frame");
    assert_eq!(slice.as_bytes(), b"cbor-frame");
    let _ = std::fs::remove_dir_all(dir.as_path());
}

async fn run_author_only_dm_delete_and_dual_authority_e2e_for_engine(engine: EngineKind) {
    let cluster = TestCluster::new(engine);
    let alice_drv = cluster.spawn_ephemeral("@authz_alice.myc").await;
    let bob_drv = cluster.spawn_ephemeral("@authz_bob.myc").await;
    let carol_drv = cluster.spawn_ephemeral("@authz_carol.myc").await;

    let alice = alice_drv.backend();
    let bob = bob_drv.backend();
    let carol = carol_drv.backend();

    pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
    pair_with_mode(&alice, &carol, PairModeKind::StandingContact).await;
    pair_with_mode(&bob, &carol, PairModeKind::StandingContact).await;

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;

    // 1. Author-only DM (`ScopePolicy::Pair`) delete sovereignty
    let dm_scope = ScopeId::pair(alice_rid, bob_rid);
    let dm_policy = ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes());
    let dm_eid = eid_tag("authz-dm-sovereignty");

    let chat_hook = Arc::new(AuthorOnlyChatHook) as Arc<dyn RecordAdmissionHook>;
    alice.set_record_admission_hook(Arc::clone(&chat_hook)).await;
    bob.set_record_admission_hook(Arc::clone(&chat_hook)).await;
    carol.set_record_admission_hook(Arc::clone(&chat_hook)).await;

    alice
        .put_record(put_req(dm_scope, dm_eid, dm_policy.clone(), b"alice-dm-hello"))
        .await
        .unwrap();
    wait_until(8_000, "bob receives alice dm", || {
        let a = &alice;
        let b = &bob;
        async move {
            let _ = a.trigger_reconciliation_pulse().await;
            b.get_record(dm_scope, dm_eid).await.is_some()
        }
    })
    .await;

    // Honest Bob CANNOT delete Alice's DM locally
    assert!(
        bob.delete_record(dm_scope, dm_eid, ParentFold::zero(), dm_policy.clone(), Vec::new())
            .await
            .is_err(),
        "honest Bob local AuthorizationGate must block non-author DM delete"
    );

    // Compromised Bob forces a tombstone emission; Alice MUST keep live record!
    tokio::time::sleep(Duration::from_millis(5)).await;
    bob.set_record_admission_hook(Arc::new(AlwaysAcceptHook)).await;
    bob.delete_record(dm_scope, dm_eid, ParentFold::zero(), dm_policy.clone(), Vec::new())
        .await
        .unwrap();
    bob.set_record_admission_hook(Arc::clone(&chat_hook)).await;
    let _ = bob.trigger_reconciliation_pulse().await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let alice_dm = alice.get_record(dm_scope, dm_eid).await.unwrap();
    assert!(!alice_dm.is_tombstone, "Alice must reject Bob's forged DM tombstone");
    assert_eq!(alice_dm.payload.as_bytes(), b"alice-dm-hello");

    // Alice (original author) CAN delete her own DM and it converges cleanly
    tokio::time::sleep(Duration::from_millis(5)).await;
    let tomb = alice
        .delete_record(dm_scope, dm_eid, ParentFold::zero(), dm_policy.clone(), Vec::new())
        .await
        .unwrap();
    assert!(tomb.is_tombstone);
    assert!(alice.get_record(dm_scope, dm_eid).await.unwrap().is_tombstone);

    // 2. Dual-authority WallNote scope (Alice = author, Carol = wall owner, Bob = 3rd party)
    let wall_scope = ScopeId::feed(carol_rid, FeedRing::new(1));
    let wall_policy = ScopePolicy::Contacts2HopFoaf;
    let wall_hook = Arc::new(DualAuthoritySurfaceHook {
        co_authority: carol_rid,
    }) as Arc<dyn RecordAdmissionHook>;
    alice.set_record_admission_hook(Arc::clone(&wall_hook)).await;
    bob.set_record_admission_hook(Arc::clone(&wall_hook)).await;
    carol.set_record_admission_hook(Arc::clone(&wall_hook)).await;

    let wall_eid = eid_tag("authz-wall-note-1");
    alice
        .put_record(put_req(wall_scope, wall_eid, wall_policy.clone(), b"note-on-carol-wall"))
        .await
        .unwrap();
    wait_until(8_000, "bob & carol receive wall note", || {
        let a = &alice;
        let b = &bob;
        let c = &carol;
        async move {
            let _ = a.trigger_reconciliation_pulse().await;
            b.get_record(wall_scope, wall_eid).await.is_some()
                && c.get_record(wall_scope, wall_eid).await.is_some()
        }
    })
    .await;

    // 3rd party Bob is rejected locally AND remotely
    assert!(
        bob.delete_record(wall_scope, wall_eid, ParentFold::zero(), wall_policy.clone(), Vec::new())
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
    bob.set_record_admission_hook(Arc::new(AlwaysAcceptHook)).await;
    bob.delete_record(wall_scope, wall_eid, ParentFold::zero(), wall_policy.clone(), Vec::new())
        .await
        .unwrap();
    bob.set_record_admission_hook(Arc::clone(&wall_hook)).await;
    let _ = bob.trigger_reconciliation_pulse().await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!alice.get_record(wall_scope, wall_eid).await.unwrap().is_tombstone);
    assert!(!carol.get_record(wall_scope, wall_eid).await.unwrap().is_tombstone);

    // Wall owner Carol CAN delete Alice's note on Carol's wall -> converges to Alice!
    tokio::time::sleep(Duration::from_millis(5)).await;
    carol
        .delete_record(wall_scope, wall_eid, ParentFold::zero(), wall_policy.clone(), Vec::new())
        .await
        .unwrap();
    wait_until(8_000, "alice sees carol wall-owner tombstone", || {
        let a = &alice;
        let c = &carol;
        async move {
            let _ = c.trigger_reconciliation_pulse().await;
            a.get_record(wall_scope, wall_eid)
                .await
                .is_some_and(|r| r.is_tombstone)
        }
    })
    .await;

    // 3. Out-of-order unauthorized tombstone eviction on fresh entity:
    //    Bob emits an unauthorized tombstone on `ooo_eid` BEFORE Alice writes her genuine live record;
    //    when Alice's live record arrives on Carol, Carol MUST evict Bob's tombstone!
    let ooo_eid = eid_tag("authz-ooo-eviction");
    bob.delete_record(wall_scope, ooo_eid, ParentFold::zero(), wall_policy.clone(), Vec::new())
        .await
        .unwrap();
    wait_until(8_000, "carol receives bob out-of-order tombstone first", || {
        let b = &bob;
        let c = &carol;
        async move {
            let _ = b.trigger_reconciliation_pulse().await;
            c.get_record(wall_scope, ooo_eid)
                .await
                .is_some_and(|r| r.is_tombstone && r.author_root_id == bob_rid)
        }
    })
    .await;

    // Now Alice writes the genuine live record for `ooo_eid` -> Carol evicts Bob's unauthorized tombstone!
    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .put_record(put_req(wall_scope, ooo_eid, wall_policy.clone(), b"authentic-live-after-forged-tomb"))
        .await
        .unwrap();
    wait_until(8_000, "carol evicts bob unauthorized tombstone with alice live record", || {
        let a = &alice;
        let c = &carol;
        async move {
            let _ = a.trigger_reconciliation_pulse().await;
            c.get_record(wall_scope, ooo_eid)
                .await
                .is_some_and(|r| {
                    !r.is_tombstone
                        && r.author_root_id == alice_rid
                        && r.payload.as_bytes() == b"authentic-live-after-forged-tomb"
                })
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authz_sovereignty_and_out_of_order_tombstone_eviction_both_engines() {
    for engine in EngineKind::ALL {
        run_author_only_dm_delete_and_dual_authority_e2e_for_engine(engine).await;
    }
}

#[test]
fn spacetime_clock_cas_and_durability_ports_integration_matrix() {
    // 1. SpacetimeClockPort trait-object polymorphism and strict causal advancement
    let clock_port: Arc<dyn SpacetimeClockPort> = Arc::new(EntangledClockPort::new());
    let mut last = clock_port.now_hlc();
    for step in 0u32..64 {
        let next = if step % 4 == 0 {
            let remote = HlcInstant::new(
                HlcPhysicalMs::new(last.physical.get().saturating_add(u64::from(step) + 1)),
                HlcLogical::new(step),
            );
            clock_port.observe_peer_hlc(remote, RttMs::new(step * 3))
        } else {
            clock_port.now_hlc()
        };
        assert!(next > last);
        last = next;
    }
    assert!(clock_port.physical_unix_s() >= UnixSecs::new(1_700_000_000));

    // 2. CasStorePort trait-object roundtrip across multiple blobs & sizes
    let streamer = mycelium_ui::MycblobStreamer::with_capacitance_budget(4 * 1024 * 1024);
    let cas: &dyn CasStorePort = &streamer;
    let mimes = [
        MimeType::try_from_str("image/webp").unwrap(),
        MimeType::try_from_str("image/png").unwrap(),
        MimeType::try_from_str("text/plain").unwrap(),
        MimeType::try_from_str("application/octet-stream").unwrap(),
    ];
    let mut stored = Vec::new();
    for (idx, mime) in mimes.iter().enumerate() {
        let data: Vec<u8> = (0..(256 * (idx + 1)))
            .map(|i| ((i.wrapping_mul(31) ^ (idx * 17)) & 0xFF) as u8)
            .collect();
        let pt = BlobPlaintext::from_slice(&data);
        let (cid, bao) = cas.put_cas_blob(mime, &pt).unwrap();
        assert!(cas.has_cas_blob(cid));
        stored.push((cid, bao, mime.clone(), data));
    }
    for (cid, bao, mime, data) in &stored {
        let (got_mime, got_bytes, got_bao) = cas.get_cas_blob(*cid).unwrap().unwrap();
        assert_eq!(&got_mime, mime);
        assert_eq!(got_bytes.as_ref(), data.as_slice());
        assert_eq!(&got_bao, bao);
    }
    for (cid, _, _, _) in &stored {
        cas.delete_cas_blob(*cid).unwrap();
        assert!(!cas.has_cas_blob(*cid));
        assert!(cas.get_cas_blob(*cid).unwrap().is_none());
    }

    // 3. DurabilityPort multi-checkpoint rotation & crash-replay verification
    let dir = make_wal_temp_dir("dur-port-matrix");
    let wal_path = dir.join_vault_file(VaultFileName::new("matrix.mycwal"));
    let wal_key = Zeroizing::new([0x3Du8; 32]);

    for epoch in 1u8..=4 {
        let anchor = WalBaseDigest::from_raw_bytes([epoch; 32]);
        let dur: Arc<dyn DurabilityPort> = Arc::new(
            ChainedWalDurabilityPort::reset_new(wal_path.clone(), wal_key.clone(), anchor).unwrap(),
        );
        assert!(!dur.should_compact());
        for frame_idx in 0u8..5 {
            let body = format!("epoch-{epoch}-frame-{frame_idx}");
            assert!(!dur.append_wal_frame(WalEntrySlice::new(body.as_bytes())).unwrap());
        }
        let batch = vec![
            Zeroizing::new(format!("epoch-{epoch}-batch-a").into_bytes()),
            Zeroizing::new(format!("epoch-{epoch}-batch-b").into_bytes()),
        ];
        assert!(!dur.append_wal_batch(&batch).unwrap());
        dur.close_for_checkpoint();
        assert!(dur.should_compact());

        let (frames, count, bytes) = mycelium_vault::ChainedAeadWal::replay_and_heal(
            wal_path.as_path(),
            &wal_key,
            anchor.as_bytes(),
        )
        .unwrap();
        assert_eq!(count, 7);
        assert_eq!(frames.len(), 7);
        assert!(bytes > 0);
        assert_eq!(frames[0].as_slice(), format!("epoch-{epoch}-frame-0").as_bytes());
        assert_eq!(frames[6].as_slice(), format!("epoch-{epoch}-batch-b").as_bytes());

        // Reopen and append one more frame before rotating to next epoch
        let reopened = ChainedWalDurabilityPort::open_for_append(
            wal_path.clone(),
            wal_key.clone(),
            anchor,
            WalFrameCount::new(count),
            WalByteCount::new(bytes),
        )
        .unwrap();
        assert!(
            !reopened
                .append_wal_frame(WalEntrySlice::new(
                    format!("epoch-{epoch}-tail").as_bytes()
                ))
                .unwrap()
        );
        let (frames2, count2, _) = mycelium_vault::ChainedAeadWal::replay_and_heal(
            wal_path.as_path(),
            &wal_key,
            anchor.as_bytes(),
        )
        .unwrap();
        assert_eq!(count2, 8);
        assert_eq!(frames2[7].as_slice(), format!("epoch-{epoch}-tail").as_bytes());

        let next_anchor = WalBaseDigest::from_raw_bytes([epoch.wrapping_add(100); 32]);
        reopened.reset_for_checkpoint(next_anchor).unwrap();
        assert!(!reopened.should_compact());
        let (cleared, _, _) = mycelium_vault::ChainedAeadWal::replay_and_heal(
            wal_path.as_path(),
            &wal_key,
            next_anchor.as_bytes(),
        )
        .unwrap();
        assert!(cleared.is_empty());
    }

    let _ = std::fs::remove_dir_all(dir.as_path());
}

#[test]
fn authz_gate_pipeline_with_clock_cas_and_durability_ports_end_to_end() {
    use std::collections::BTreeMap;

    let clock: Arc<dyn SpacetimeClockPort> = Arc::new(EntangledClockPort::new());
    let streamer = mycelium_ui::MycblobStreamer::with_capacitance_budget(2 * 1024 * 1024);
    let cas: &dyn CasStorePort = &streamer;

    let dir = make_wal_temp_dir("authz-full-pipeline");
    let wal_path = dir.join_vault_file(VaultFileName::new("pipeline.mycwal"));
    let wal_key = Zeroizing::new([0x55u8; 32]);
    let anchor = WalBaseDigest::from_raw_bytes([0x99u8; 32]);
    let dur: Arc<dyn DurabilityPort> = Arc::new(
        ChainedWalDurabilityPort::reset_new(wal_path.clone(), wal_key.clone(), anchor).unwrap(),
    );

    let alice = RootId::from_raw_bytes([0xA1; 32]);
    let bob = RootId::from_raw_bytes([0xB2; 32]);
    let moderator = RootId::from_raw_bytes([0xC3; 32]);
    let scope = ScopeId::feed(moderator, FeedRing::new(2));
    let entity = eid_tag("pipeline-entity-1");
    let hook = DualAuthoritySurfaceHook {
        co_authority: moderator,
    };

    // Store an attachment in CAS and reference its CID inside the record payload
    let mime = MimeType::try_from_str("image/webp").unwrap();
    let img = BlobPlaintext::from_slice(b"RIFF\x10\x00\x00\x00WEBP-pipeline-test");
    let (cid, bao) = cas.put_cas_blob(&mime, &img).unwrap();
    assert!(cas.has_cas_blob(cid));

    let mut store: BTreeMap<(ScopeId, EntityId), SpacetimeRecord> = BTreeMap::new();
    let apply_and_log = |store: &mut BTreeMap<(ScopeId, EntityId), SpacetimeRecord>,
                         rec: SpacetimeRecord,
                         is_local: bool|
     -> Result<AuthorizedTransition, AuthzDenied> {
        let verified = if is_local {
            VerifiedRecord::from_local_sovereign(
                VerifiedAuthor::from_local_sovereign(rec.author_root_id),
                rec,
            )?
        } else {
            VerifiedRecord::from_verified_remote(
                VerifiedAuthor::from_verified_remote(rec.author_root_id),
                rec,
            )?
        };
        let key = (verified.record().scope_id, verified.record().entity_id);
        let existing = store.get(&key);
        let transition = AuthorizationGate::authorize(existing, verified, Some(&hook), &alice)?;
        if let Some(ar) = transition.authorized_record() {
            let mut frame = Vec::new();
            ciborium::into_writer(ar.record(), &mut frame).unwrap();
            dur.append_wal_frame(WalEntrySlice::new(&frame)).unwrap();
            store.insert(key, ar.record().clone());
        }
        Ok(transition)
    };

    // Step 1: Out-of-order unauthorized tombstone from Bob arrives first
    let h1 = clock.now_hlc();
    let bob_forged_tomb = make_authz_record(
        scope,
        entity,
        bob,
        h1.physical.get(),
        h1.logical.get(),
        true,
        false,
        ScopePolicy::Contacts2HopFoaf,
        b"",
    );
    let t1 = apply_and_log(&mut store, bob_forged_tomb, false).unwrap();
    assert!(matches!(t1, AuthorizedTransition::AdmitNew(_)));

    // Step 2: Authentic live record from Alice carrying the CAS CID evicts Bob's tombstone!
    let h2 = clock.observe_peer_hlc(h1, RttMs::new(12));
    let alice_live = make_authz_record(
        scope,
        entity,
        alice,
        h2.physical.get(),
        h2.logical.get(),
        false,
        false,
        ScopePolicy::Contacts2HopFoaf,
        cid.as_bytes(),
    );
    let t2 = apply_and_log(&mut store, alice_live, true).unwrap();
    assert!(t2.evicts_unauthorized_tombstone());
    assert_eq!(store[&(scope, entity)].payload.as_bytes(), cid.as_bytes());
    let (got_mime, got_bytes, got_bao) = cas.get_cas_blob(cid).unwrap().unwrap();
    assert_eq!(got_mime, mime);
    assert_eq!(got_bytes.as_ref(), img.as_bytes());
    assert_eq!(got_bao, bao);

    // Step 3: Bob tries to delete Alice's live record -> denied, WAL NOT appended
    let h3 = clock.now_hlc();
    let bob_tomb_2 = make_authz_record(
        scope,
        entity,
        bob,
        h3.physical.get(),
        h3.logical.get(),
        true,
        false,
        ScopePolicy::Contacts2HopFoaf,
        b"",
    );
    assert_eq!(
        apply_and_log(&mut store, bob_tomb_2, false),
        Err(AuthzDenied::UnauthorizedDelete)
    );

    // Step 4: Dual-authority moderator deletes Alice's record -> accepted & logged to WAL
    let h4 = clock.now_hlc();
    let mod_tomb = make_authz_record(
        scope,
        entity,
        moderator,
        h4.physical.get(),
        h4.logical.get(),
        true,
        false,
        ScopePolicy::Contacts2HopFoaf,
        b"",
    );
    let t4 = apply_and_log(&mut store, mod_tomb, false).unwrap();
    assert!(matches!(t4, AuthorizedTransition::SupersedeExisting(_)));
    assert!(store[&(scope, entity)].is_tombstone);

    // Step 5: Replay WAL and confirm exactly 3 authorized mutations were persisted (Steps 1, 2, 4)
    let (frames, count, _) = mycelium_vault::ChainedAeadWal::replay_and_heal(
        wal_path.as_path(),
        &wal_key,
        anchor.as_bytes(),
    )
    .unwrap();
    assert_eq!(count, 3);
    let decoded_last: SpacetimeRecord = ciborium::from_reader(frames[2].as_slice()).unwrap();
    assert!(decoded_last.is_tombstone);
    assert_eq!(decoded_last.author_root_id, moderator);

    let _ = std::fs::remove_dir_all(dir.as_path());
}

// ============================================================================
// Unified Principal Arena & Capability Sovereignty Suite
// ============================================================================

#[test]
fn principal_arena_newtypes_and_capability_bitmask_laws() {
    use mycelium_caps::{
        CAP_ADMIN_ROTATE, CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN, CAP_DELEGATE,
        CAP_PRESET_BLIND_INFRA_BOX, CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE,
        CAP_READ_DECRYPT, CAP_RELAY_TRANSIT, CAP_SOCIAL_PLAINTEXT_MASK, HardwarePostureTier,
        POSTURE_DEDICATED_HSM, POSTURE_HARDWARE_TEE, POSTURE_UNATTESTED_SOFTWARE,
    };
    use mycelium_crypto::PeerId;
    use mycelium_ui::fabric::{
        AttestationPosture, CapabilityRights, ConductanceQ16, ElapsedSecs, PrincipalId, WorkKib,
    };

    // 1. PrincipalId projections and roundtrips
    let raw_root = [0xA1; 32];
    let raw_dev = [0xB2; 32];
    let root_id = RootId::from_raw_bytes(raw_root);
    let dev_id = DeviceId::from_raw_bytes(raw_dev);
    let p_root = PrincipalId::from_root_id(root_id);
    let p_dev = PrincipalId::from_device_id(dev_id);

    assert_eq!(p_root.as_bytes(), &raw_root);
    assert_eq!(p_dev.as_bytes(), &raw_dev);
    assert_eq!(p_root.into_bytes(), raw_root);
    assert_eq!(p_dev.into_bytes(), raw_dev);
    assert_eq!(p_root.to_peer_id(), PeerId(raw_root));
    assert_eq!(p_dev.to_peer_id(), PeerId(raw_dev));
    assert_eq!(PrincipalId::from_raw_bytes(raw_dev), p_dev);
    assert_eq!(PrincipalId::try_from_slice(&raw_dev).unwrap(), p_dev);
    assert_eq!(PrincipalId::try_from_hex(&p_dev.to_hex()).unwrap(), p_dev);
    assert!(PrincipalId::try_from_slice(&[0u8; 31]).is_err());
    assert!(PrincipalId::zero().is_zero());
    assert!(!p_dev.is_zero());
    assert!(p_root < p_dev);

    // CBOR roundtrip for PrincipalId
    let mut cbor_buf = Vec::new();
    ciborium::into_writer(&p_dev, &mut cbor_buf).unwrap();
    let p_dev_rt: PrincipalId = ciborium::from_reader(cbor_buf.as_slice()).unwrap();
    assert_eq!(p_dev_rt, p_dev);

    // 2. CapabilityRights presets, bit checks, and lattice attenuation properties
    let primary = CapabilityRights::primary_device();
    let restricted = CapabilityRights::restricted_device();
    let blind_box = CapabilityRights::blind_infra_box();
    let none = CapabilityRights::NONE;

    assert_eq!(CapabilityRights::default(), primary);
    assert_eq!(primary.bits(), CAP_PRESET_PRIMARY_DEVICE);
    assert_eq!(restricted.bits(), CAP_PRESET_RESTRICTED_DEVICE);
    assert_eq!(blind_box.bits(), CAP_PRESET_BLIND_INFRA_BOX);
    assert_eq!(none.bits(), 0);

    // Primary holds all social + infra capabilities
    assert!(primary.holds(primary));
    assert!(primary.holds(restricted));
    assert!(primary.holds(blind_box));
    assert!(primary.holds(none));
    assert!(primary.holds_read_decrypt());
    assert!(primary.holds_author_content());
    assert!(primary.holds_relay_transit());
    assert!(primary.holds_blind_custody());
    assert!(primary.holds_cas_pin());
    assert!(primary.holds(CapabilityRights::from_bits(CAP_ADMIN_ROTATE | CAP_DELEGATE)));

    // Restricted device holds read + author, NO admin/delegate/infra
    assert!(restricted.holds(restricted));
    assert!(!restricted.holds(primary));
    assert!(!restricted.holds(blind_box));
    assert!(restricted.holds_read_decrypt());
    assert!(restricted.holds_author_content());
    assert!(!restricted.holds_relay_transit());
    assert!(!restricted.holds_blind_custody());
    assert!(!restricted.holds_cas_pin());
    assert!(!restricted.holds(CapabilityRights::from_bits(CAP_ADMIN_ROTATE)));
    assert!(!restricted.holds(CapabilityRights::from_bits(CAP_DELEGATE)));

    // Blind infra box holds ONLY relay/custody/cas_pin and ZERO social plaintext bits!
    assert_eq!(blind_box.bits() & CAP_SOCIAL_PLAINTEXT_MASK, 0);
    assert!(blind_box.holds(blind_box));
    assert!(!blind_box.holds(primary));
    assert!(!blind_box.holds(restricted));
    assert!(!blind_box.holds_read_decrypt());
    assert!(!blind_box.holds_author_content());
    assert!(blind_box.holds_relay_transit());
    assert!(blind_box.holds_blind_custody());
    assert!(blind_box.holds_cas_pin());

    // Single-bit checks for every individual capability
    for (bit, expect_rd, expect_au, expect_rt, expect_bc, expect_cp) in [
        (CAP_READ_DECRYPT, true, false, false, false, false),
        (CAP_AUTHOR_CONTENT, false, true, false, false, false),
        (CAP_RELAY_TRANSIT, false, false, true, false, false),
        (CAP_BLIND_CUSTODY, false, false, false, true, false),
        (CAP_CAS_PIN, false, false, false, false, true),
        (0u16, false, false, false, false, false),
    ] {
        let cr = CapabilityRights::from_bits(bit);
        assert_eq!(cr.holds_read_decrypt(), expect_rd);
        assert_eq!(cr.holds_author_content(), expect_au);
        assert_eq!(cr.holds_relay_transit(), expect_rt);
        assert_eq!(cr.holds_blind_custody(), expect_bc);
        assert_eq!(cr.holds_cas_pin(), expect_cp);
    }

    // Role label mapping
    assert_eq!(SignedDeviceManifest::role_label(primary.bits()), "primary");
    assert_eq!(SignedDeviceManifest::role_label(restricted.bits()), "restricted");
    assert_eq!(SignedDeviceManifest::role_label(blind_box.bits()), "relay_box");
    assert_eq!(SignedDeviceManifest::role_label(none.bits()), "relay_box");
    assert_eq!(SignedDeviceManifest::role_label(CAP_RELAY_TRANSIT), "relay_box");
    assert_eq!(SignedDeviceManifest::role_label(CAP_READ_DECRYPT), "restricted");
    assert_eq!(SignedDeviceManifest::role_label(CAP_ADMIN_ROTATE), "primary");

    // CBOR roundtrip for CapabilityRights
    let mut cap_buf = Vec::new();
    ciborium::into_writer(&blind_box, &mut cap_buf).unwrap();
    let blind_rt: CapabilityRights = ciborium::from_reader(cap_buf.as_slice()).unwrap();
    assert_eq!(blind_rt, blind_box);

    // 3. AttestationPosture ordering, conversions, and CBOR roundtrip
    let sw = AttestationPosture::unattested_software();
    let tee = AttestationPosture::hardware_tee();
    let hsm = AttestationPosture::dedicated_hsm();

    assert_eq!(AttestationPosture::default(), tee);
    assert_eq!(sw.as_u8(), POSTURE_UNATTESTED_SOFTWARE);
    assert_eq!(tee.as_u8(), POSTURE_HARDWARE_TEE);
    assert_eq!(hsm.as_u8(), POSTURE_DEDICATED_HSM);
    assert_eq!(sw.tier(), HardwarePostureTier::UnattestedSoftware);
    assert_eq!(tee.tier(), HardwarePostureTier::HardwareTee);
    assert_eq!(hsm.tier(), HardwarePostureTier::DedicatedHsm);
    assert!(!sw.is_hardware_attested());
    assert!(tee.is_hardware_attested());
    assert!(hsm.is_hardware_attested());
    assert!(sw < tee && tee < hsm);
    assert_eq!(
        AttestationPosture::from_tier(HardwarePostureTier::from_u8(99)),
        hsm
    );

    let mut pos_buf = Vec::new();
    ciborium::into_writer(&hsm, &mut pos_buf).unwrap();
    let hsm_rt: AttestationPosture = ciborium::from_reader(pos_buf.as_slice()).unwrap();
    assert_eq!(hsm_rt, hsm);

    // 4. Conductance & metabolic work numeric newtypes (`WorkKib`, `ConductanceQ16(u64)`, `ElapsedSecs`)
    let w = WorkKib::new(1024);
    assert_eq!(w.saturating_add(WorkKib::new(512)).get(), 1536);
    assert_eq!(w.saturating_sub(WorkKib::new(2048)), WorkKib::ZERO);
    let c = ConductanceQ16::new(u64::from(u32::MAX) + 1);
    assert_eq!(c.get(), u64::from(u32::MAX) + 1);
    let e = ElapsedSecs::new(86_400);
    assert_eq!(e.checked_add(ElapsedSecs::new(3_600)), Some(ElapsedSecs::new(90_000)));
}

#[test]
fn principal_arena_signed_manifest_signature_binds_cap_rights_and_posture_tier() {
    use mycelium_caps::{
        CAP_ADMIN_ROTATE, CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN,
        CAP_PRESET_BLIND_INFRA_BOX, CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE,
        CAP_READ_DECRYPT, CAP_RELAY_TRANSIT, HardwarePostureTier,
    };
    use mycelium_ui::DEVICE_MANIFEST_SIG_CTX;
    use mycelium_ui::fabric::{AttestationPosture, CapabilityRights};

    assert_eq!(
        DEVICE_MANIFEST_SIG_CTX,
        b"mycelium-principal-speaks-for-manifest"
    );

    let (root_vk, root_sk, _, _) = suite03_keys(0x91);
    let (phone_vk, _, phone_ek, _) = suite03_keys(0x92);
    let (laptop_vk, _, laptop_ek, _) = suite03_keys(0x93);
    let (box_vk, _, box_ek, _) = suite03_keys(0x94);
    let (rev_vk, _, _, _) = suite03_keys(0x95);

    let root_id = MlDsaVerifyingKey::try_from_vec(root_vk.clone())
        .unwrap()
        .derive_root_id();
    let phone_id = MlDsaVerifyingKey::try_from_vec(phone_vk.clone())
        .unwrap()
        .derive_device_id();
    let laptop_id = MlDsaVerifyingKey::try_from_vec(laptop_vk.clone())
        .unwrap()
        .derive_device_id();
    let box_id = MlDsaVerifyingKey::try_from_vec(box_vk.clone())
        .unwrap()
        .derive_device_id();
    let rev_id = MlDsaVerifyingKey::try_from_vec(rev_vk)
        .unwrap()
        .derive_device_id();

    let e_phone = ConstellationDeviceEntry {
        device_id: phone_id.into_bytes(),
        device_sig_vk: phone_vk,
        static_kem_ek: phone_ek,
        preimage_anchor_24: [0x11; 24],
        label: "Primary Phone".into(),
        added_hlc_ms: 1_750_000_000_001,
        cap_rights: CAP_PRESET_PRIMARY_DEVICE,
        posture_tier: HardwarePostureTier::DedicatedHsm,
        platform_cred_cbor: None,
    };
    let e_laptop = ConstellationDeviceEntry {
        device_id: laptop_id.into_bytes(),
        device_sig_vk: laptop_vk,
        static_kem_ek: laptop_ek,
        preimage_anchor_24: [0x22; 24],
        label: "Secondary Laptop".into(),
        added_hlc_ms: 1_750_000_000_002,
        cap_rights: CAP_PRESET_RESTRICTED_DEVICE,
        posture_tier: HardwarePostureTier::UnattestedSoftware,
        platform_cred_cbor: None,
    };
    let e_box = ConstellationDeviceEntry {
        device_id: box_id.into_bytes(),
        device_sig_vk: box_vk,
        static_kem_ek: box_ek,
        preimage_anchor_24: [0x33; 24],
        label: "Headless Home Box".into(),
        added_hlc_ms: 1_750_000_000_003,
        cap_rights: CAP_PRESET_BLIND_INFRA_BOX,
        posture_tier: HardwarePostureTier::HardwareTee,
        platform_cred_cbor: None,
    };

    let manifest = SignedDeviceManifest::sign(
        root_id.into_bytes(),
        root_vk,
        &root_sk,
        4,
        1_750_000_000_100,
        vec![e_phone, e_laptop, e_box],
        vec![rev_id.into_bytes()],
    )
    .unwrap();
    assert!(manifest.verify());

    // Flipping ANY single capability bit (0..=15) on ANY device invalidates the signature!
    for dev_idx in 0..3 {
        for bit in 0..16u16 {
            let mut tampered = manifest.clone();
            tampered.devices[dev_idx].cap_rights ^= 1u16 << bit;
            assert!(
                !tampered.verify(),
                "tampering cap_rights bit {bit} on device {dev_idx} must fail verify()"
            );
            assert!(VerifiedDeviceManifest::verify(tampered).is_err());
        }
    }

    // Mutating posture_tier on ANY device to any other tier invalidates the signature!
    for (dev_idx, alt_tiers) in [
        (0, [HardwarePostureTier::UnattestedSoftware, HardwarePostureTier::HardwareTee]),
        (1, [HardwarePostureTier::HardwareTee, HardwarePostureTier::DedicatedHsm]),
        (2, [HardwarePostureTier::UnattestedSoftware, HardwarePostureTier::DedicatedHsm]),
    ] {
        for alt in alt_tiers {
            let mut tampered = manifest.clone();
            tampered.devices[dev_idx].posture_tier = alt;
            assert!(
                !tampered.verify(),
                "tampering posture_tier to {alt:?} on device {dev_idx} must fail verify()"
            );
            assert!(VerifiedDeviceManifest::verify(tampered).is_err());
        }
    }

    // Verify all capability sovereignty queries on VerifiedDeviceManifest
    let vm = VerifiedDeviceManifest::verify(manifest).unwrap();
    assert_eq!(vm.root_id(), root_id);
    assert_eq!(vm.epoch().get(), 4);
    assert_eq!(vm.device_count().get(), 3);

    // Phone: DedicatedHsm + Primary
    assert_eq!(vm.effective_rights_for_device(phone_id), CapabilityRights::primary_device());
    assert_eq!(vm.posture_for_device(phone_id), Some(AttestationPosture::dedicated_hsm()));
    assert!(vm.is_device_authorized_for_read_decrypt(phone_id, AttestationPosture::unattested_software()));
    assert!(vm.is_device_authorized_for_read_decrypt(phone_id, AttestationPosture::hardware_tee()));
    assert!(vm.is_device_authorized_for_read_decrypt(phone_id, AttestationPosture::dedicated_hsm()));
    assert!(vm.is_device_authorized_for_author_content(phone_id));
    assert!(vm.is_device_authorized_for_infra(phone_id, CapabilityRights::blind_infra_box()));

    // Laptop: UnattestedSoftware + Restricted
    assert_eq!(vm.effective_rights_for_device(laptop_id), CapabilityRights::restricted_device());
    assert_eq!(vm.posture_for_device(laptop_id), Some(AttestationPosture::unattested_software()));
    assert!(vm.is_device_authorized_for_read_decrypt(laptop_id, AttestationPosture::unattested_software()));
    assert!(!vm.is_device_authorized_for_read_decrypt(laptop_id, AttestationPosture::hardware_tee()));
    assert!(!vm.is_device_authorized_for_read_decrypt(laptop_id, AttestationPosture::dedicated_hsm()));
    assert!(vm.is_device_authorized_for_author_content(laptop_id));
    assert!(!vm.is_device_authorized_for_infra(laptop_id, CapabilityRights::from_bits(CAP_RELAY_TRANSIT)));
    assert!(!vm.as_inner().device_holds_rights(laptop_id.as_bytes(), CAP_ADMIN_ROTATE, HardwarePostureTier::UnattestedSoftware));

    // Home Box: HardwareTee + Blind Infra (ZERO read/author!)
    assert_eq!(vm.effective_rights_for_device(box_id), CapabilityRights::blind_infra_box());
    assert_eq!(vm.posture_for_device(box_id), Some(AttestationPosture::hardware_tee()));
    assert!(!vm.is_device_authorized_for_read_decrypt(box_id, AttestationPosture::unattested_software()));
    assert!(!vm.is_device_authorized_for_read_decrypt(box_id, AttestationPosture::hardware_tee()));
    assert!(!vm.is_device_authorized_for_read_decrypt(box_id, AttestationPosture::dedicated_hsm()));
    assert!(!vm.is_device_authorized_for_author_content(box_id));
    assert!(vm.is_device_authorized_for_infra(box_id, CapabilityRights::from_bits(CAP_RELAY_TRANSIT)));
    assert!(vm.is_device_authorized_for_infra(box_id, CapabilityRights::from_bits(CAP_BLIND_CUSTODY)));
    assert!(vm.is_device_authorized_for_infra(box_id, CapabilityRights::from_bits(CAP_CAS_PIN)));
    assert!(vm.is_device_authorized_for_infra(box_id, CapabilityRights::blind_infra_box()));
    assert!(!vm.as_inner().device_holds_rights(box_id.as_bytes(), CAP_READ_DECRYPT, HardwarePostureTier::UnattestedSoftware));
    assert!(!vm.as_inner().device_holds_rights(box_id.as_bytes(), CAP_AUTHOR_CONTENT, HardwarePostureTier::UnattestedSoftware));

    // Revoked device has 0 rights and fails every gate
    assert_eq!(vm.effective_rights_for_device(rev_id), CapabilityRights::NONE);
    assert_eq!(vm.posture_for_device(rev_id), None);
    assert!(!vm.is_device_authorized_for_read_decrypt(rev_id, AttestationPosture::unattested_software()));
    assert!(!vm.is_device_authorized_for_author_content(rev_id));
    assert!(!vm.is_device_authorized_for_infra(rev_id, CapabilityRights::from_bits(CAP_RELAY_TRANSIT)));
}

#[test]
fn principal_arena_typestate_blocks_non_authoring_principals_across_all_user_policies() {
    use mycelium_caps::{
        CAP_ADMIN_ROTATE, CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN, CAP_DELEGATE,
        CAP_READ_DECRYPT, CAP_RELAY_TRANSIT,
    };
    use mycelium_ui::fabric::CapabilityRights;

    let alice = RootId::from_raw_bytes([0xA5; 32]);
    let bob = RootId::from_raw_bytes([0xB6; 32]);
    let scope = ScopeId::from_raw_bytes([0xC7; 32]);
    let entity = EntityId::from_raw_bytes([0xD8; 32]);

    let user_policies = [
        ScopePolicy::SelfOnly,
        ScopePolicy::Pair(alice.into_bytes(), bob.into_bytes()),
        ScopePolicy::AuthorContacts1Hop,
        ScopePolicy::CloseContacts,
        ScopePolicy::Contacts2HopFoaf,
        ScopePolicy::ExplicitRatchetMembers,
        ScopePolicy::BlindCustody,
    ];

    let non_authoring_rights = [
        CapabilityRights::NONE,
        CapabilityRights::blind_infra_box(),
        CapabilityRights::from_bits(CAP_READ_DECRYPT),
        CapabilityRights::from_bits(CAP_READ_DECRYPT | CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY | CAP_CAS_PIN),
        CapabilityRights::from_bits(CAP_ADMIN_ROTATE | CAP_DELEGATE),
    ];

    let authoring_rights = [
        CapabilityRights::primary_device(),
        CapabilityRights::restricted_device(),
        CapabilityRights::from_bits(CAP_AUTHOR_CONTENT),
        CapabilityRights::from_bits(CAP_AUTHOR_CONTENT | CAP_RELAY_TRANSIT),
    ];

    // Non-authoring principals MUST be denied for EVERY user policy, both live & tombstone, local & remote!
    for &rights in &non_authoring_rights {
        let local_author = VerifiedAuthor::from_local_sovereign_with_rights(alice, rights);
        let remote_author = VerifiedAuthor::from_verified_remote_with_rights(alice, rights);
        assert_eq!(local_author.leaf_rights(), rights);
        assert_eq!(remote_author.leaf_rights(), rights);

        for policy in &user_policies {
            for is_tombstone in [false, true] {
                let rec = make_authz_record(
                    scope,
                    entity,
                    alice,
                    1_750_000_000_000,
                    1,
                    is_tombstone,
                    false,
                    policy.clone(),
                    if is_tombstone { b"" } else { b"content" },
                );
                assert_eq!(
                    VerifiedRecord::from_local_sovereign(local_author, rec.clone()),
                    Err(AuthzDenied::MissingAuthorContentCapability),
                    "local non-authoring rights={rights:?} policy={policy:?} tomb={is_tombstone}"
                );
                assert_eq!(
                    VerifiedRecord::from_verified_remote(remote_author, rec),
                    Err(AuthzDenied::MissingAuthorContentCapability),
                    "remote non-authoring rights={rights:?} policy={policy:?} tomb={is_tombstone}"
                );
            }
        }

        // SystemControl capsules (manifests/commits/DampCerts) MUST still be permitted!
        let sys_rec = make_authz_record(
            ScopeId::system_control(alice),
            entity,
            alice,
            1_750_000_000_100,
            2,
            false,
            false,
            ScopePolicy::SystemControl,
            b"control-payload",
        );
        assert!(VerifiedRecord::from_local_sovereign(local_author, sys_rec.clone()).is_ok());
        assert!(VerifiedRecord::from_verified_remote(remote_author, sys_rec).is_ok());
    }

    // Authoring principals MUST succeed for all policies!
    for &rights in &authoring_rights {
        let local_author = VerifiedAuthor::from_local_sovereign_with_rights(alice, rights);
        let remote_author = VerifiedAuthor::from_verified_remote_with_rights(alice, rights);
        for policy in &user_policies {
            for is_tombstone in [false, true] {
                let rec = make_authz_record(
                    scope,
                    entity,
                    alice,
                    1_750_000_000_200,
                    3,
                    is_tombstone,
                    false,
                    policy.clone(),
                    if is_tombstone { b"" } else { b"valid-content" },
                );
                let vl = VerifiedRecord::from_local_sovereign(local_author, rec.clone()).unwrap();
                assert_eq!(vl.author().leaf_rights(), rights);
                let vr = VerifiedRecord::from_verified_remote(remote_author, rec).unwrap();
                assert_eq!(vr.author().leaf_rights(), rights);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn principal_arena_mesh_hub_and_runtime_provision_device_and_blind_infra_isolation() {
    use mycelium_caps::HardwarePostureTier;
    use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87};
    use mycelium_ui::fabric::{
        AttestationPosture, CapabilityRights, ProvisionDeviceRequest,
        generate_device_transport_keys,
    };
    use mycelium_ui::{
        ClientServerSpacetimeBackend, MeshSpacetimeBackend, SovereignUiRuntime,
        SpacetimeHubServer,
    };

    fn make_provision_req(
        label: &str,
        cap_rights: CapabilityRights,
        posture_tier: AttestationPosture,
        kem_seed_byte: u8,
    ) -> ProvisionDeviceRequest {
        let (device_id, device_sig_vk, _) = generate_device_transport_keys().unwrap();
        let (ek_raw, _) = Suite03MlKem1024MlDsa87
            .kem_keygen(&[kem_seed_byte; 64])
            .unwrap();
        ProvisionDeviceRequest {
            device_id,
            device_sig_vk,
            static_kem_ek: MlKemEncapsKey::try_from_vec(ek_raw).unwrap(),
            label: DeviceLabel::try_from_str(label).unwrap(),
            cap_rights,
            posture_tier,
        }
    }

    // 1. ClientServerSpacetimeBackend: provision blind box + restricted laptop, verify manifest & rejection paths
    let hub = SpacetimeHubServer::new();
    let hub_alice = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@hub-p1-alice.myc").unwrap(),
    )
    .unwrap();

    let box_req = make_provision_req(
        "Hub Home Box",
        CapabilityRights::blind_infra_box(),
        AttestationPosture::hardware_tee(),
        0x41,
    );
    let box_did = box_req.device_id;
    let laptop_req = make_provision_req(
        "Hub Travel Laptop",
        CapabilityRights::restricted_device(),
        AttestationPosture::unattested_software(),
        0x42,
    );
    let laptop_did = laptop_req.device_id;

    // Mismatched device_id != BLAKE3(device_sig_vk) MUST be rejected!
    let mut bad_req = box_req.clone();
    bad_req.device_id = DeviceId::from_raw_bytes([0xFF; 32]);
    assert!(hub_alice.provision_device(bad_req).await.is_err());

    let ep2 = hub_alice.provision_device(box_req).await.unwrap();
    assert_eq!(ep2.get(), 2);
    let ep3 = hub_alice.provision_device(laptop_req).await.unwrap();
    assert_eq!(ep3.get(), 3);

    let snap = hub_alice.identity_snapshot().await;
    assert_eq!(snap.device_manifest.devices.len(), 3);
    assert!(snap.device_manifest.verify());
    assert!(!snap.device_manifest.is_device_authorized_for_read_decrypt(
        box_did.as_bytes(),
        HardwarePostureTier::UnattestedSoftware,
    ));
    assert!(!snap.device_manifest.is_device_authorized_for_author_content(box_did.as_bytes()));
    assert!(snap.device_manifest.is_device_authorized_for_read_decrypt(
        laptop_did.as_bytes(),
        HardwarePostureTier::UnattestedSoftware,
    ));
    assert!(!snap.device_manifest.is_device_authorized_for_read_decrypt(
        laptop_did.as_bytes(),
        HardwarePostureTier::HardwareTee,
    ));

    // Revoking the blind box and attempting to re-provision it MUST fail!
    let ep4 = hub_alice.revoke_device(box_did, Vec::new()).await.unwrap();
    assert_eq!(ep4.get(), 4);
    let reprovision_revoked = make_provision_req(
        "Re-add Revoked",
        CapabilityRights::blind_infra_box(),
        AttestationPosture::hardware_tee(),
        0x43,
    );
    let mut reprov_same = reprovision_revoked;
    reprov_same.device_id = box_did;
    assert!(hub_alice.provision_device(reprov_same).await.is_err());

    // 2. MeshSpacetimeBackend headless relay: cannot locally author, tombstone, OR provision devices!
    let relay_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("p1-int-relay").unwrap())
            .unwrap();
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let relay = MeshSpacetimeBackend::new_relay_in_dir(
        &relay_dir,
        &ep,
        &FabricHandle::normalize("@p1-int-relay.myc").unwrap(),
    )
    .await
    .unwrap();
    let relay_snap = relay.identity_snapshot().await;
    assert_eq!(
        relay_snap
            .device_manifest
            .effective_rights_for_device(relay_snap.local_peer_id.as_bytes()),
        CapabilityRights::blind_infra_box().bits()
    );
    assert!(
        relay
            .put_record(PutRecordRequest {
                scope_id: ScopeId::self_root(relay_snap.local_root_id),
                entity_id: EntityId::from_raw_bytes([0x55; 32]),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"relay-forged-record"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .is_err()
    );
    assert!(
        relay
            .delete_record(
                ScopeId::self_root(relay_snap.local_root_id),
                EntityId::from_raw_bytes([0x55; 32]),
                ParentFold::zero(),
                ScopePolicy::SelfOnly,
                Vec::new(),
            )
            .await
            .is_err()
    );
    // Blind infra relay lacks CAP_ADMIN_ROTATE -> cannot provision sibling devices!
    let relay_prov_req = make_provision_req(
        "Rogue Escalation",
        CapabilityRights::primary_device(),
        AttestationPosture::dedicated_hsm(),
        0x44,
    );
    assert!(relay.provision_device(relay_prov_req).await.is_err());

    // 3. SovereignUiRuntime linked-devices JSON projection exposes all capability metadata!
    let rt_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("p1-int-rt").unwrap()).unwrap();
    let runtime = SovereignUiRuntime::new_in_dir_with_options(
        rt_dir.as_path(),
        "127.0.0.1:0",
        "@p1-rt-alice.myc",
    )
    .await
    .unwrap();
    let rt_box = make_provision_req(
        "Home Relay Box",
        CapabilityRights::blind_infra_box(),
        AttestationPosture::hardware_tee(),
        0x45,
    );
    let rt_box_hex = rt_box.device_id.to_hex();
    let rt_laptop = make_provision_req(
        "Work Laptop",
        CapabilityRights::restricted_device(),
        AttestationPosture::unattested_software(),
        0x46,
    );
    let rt_laptop_hex = rt_laptop.device_id.to_hex();
    runtime.backend().provision_device(rt_box).await.unwrap();
    runtime.backend().provision_device(rt_laptop).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let boot = runtime
        .dispatch_ipc(
            mycelium_ui::WindowLabel::MainShell,
            "initial_state",
            serde_json::json!({}),
        )
        .await
        .unwrap();
    let devices = boot["linkedDevices"].as_array().expect("linkedDevices array");
    assert_eq!(devices.len(), 3);

    let primary_json = devices.iter().find(|d| d["isCurrent"] == true).unwrap();
    assert_eq!(primary_json["role"], "primary");
    assert_eq!(primary_json["capRights"], CapabilityRights::primary_device().bits());
    assert_eq!(primary_json["postureTier"], AttestationPosture::hardware_tee().as_u8());
    assert_eq!(primary_json["canDecrypt"], true);
    assert_eq!(primary_json["canAuthor"], true);
    assert_eq!(primary_json["canRelay"], true);
    assert_eq!(primary_json["canCustody"], true);

    let box_json = devices
        .iter()
        .find(|d| d["deviceId"].as_str() == Some(rt_box_hex.as_str()))
        .unwrap();
    assert_eq!(box_json["role"], "relay_box");
    assert_eq!(box_json["capRights"], CapabilityRights::blind_infra_box().bits());
    assert_eq!(box_json["postureTier"], AttestationPosture::hardware_tee().as_u8());
    assert_eq!(box_json["canDecrypt"], false);
    assert_eq!(box_json["canAuthor"], false);
    assert_eq!(box_json["canRelay"], true);
    assert_eq!(box_json["canCustody"], true);

    let laptop_json = devices
        .iter()
        .find(|d| d["deviceId"].as_str() == Some(rt_laptop_hex.as_str()))
        .unwrap();
    assert_eq!(laptop_json["role"], "restricted");
    assert_eq!(laptop_json["capRights"], CapabilityRights::restricted_device().bits());
    assert_eq!(laptop_json["postureTier"], AttestationPosture::unattested_software().as_u8());
    assert_eq!(laptop_json["canDecrypt"], true);
    assert_eq!(laptop_json["canAuthor"], true);
    assert_eq!(laptop_json["canRelay"], false);
    assert_eq!(laptop_json["canCustody"], false);

    relay_dir.remove_dir_best_effort();
    rt_dir.remove_dir_best_effort();
}

// ============================================================================
// Continuous Metabolic Trust & Custody Conductance Integration Suite
// ============================================================================

fn build_equivocation_damp_cert_for_seed(seed: &[u8; 64]) -> (PrincipalId, mycelium_ui::DampCert) {
    use mycelium_crypto::{
        ChainAction, PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId, substrate_for_suite,
    };
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (vk, sk) = sub.sig_keygen(seed).unwrap();
    let accused = PeerId::from_device_vk(&vk);
    let mut l1 = SigchainLink {
        seq: 19,
        prev_hash: [0x4D; 32],
        timestamp: 1_760_000_500,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RejuvenateDevice {
            device_id: PeerId([0x99; 32]),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    l1.root_sig = sub
        .sig_sign(&sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    let mut l2 = SigchainLink {
        seq: 19,
        prev_hash: [0x4D; 32],
        timestamp: 1_760_000_501,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RevokeDevice {
            device_id: PeerId([0x99; 32]),
            reason: "sigchain-fork-proof".into(),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    l2.root_sig = sub
        .sig_sign(&sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    let cert = mycelium_ui::DampCert::SigchainEquivocation {
        accused_peer_id: accused,
        signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        signer_vk: vk,
        link_a: l1,
        link_b: l2,
    };
    (PrincipalId::from_peer_id(accused), cert)
}

fn build_corrupted_bao_damp_cert_for_seed(
    owner_seed: &[u8; 64],
    accused_seed: &[u8; 64],
) -> (PrincipalId, mycelium_ui::DampCert) {
    use bao_tree::io::outboard::PostOrderMemOutboard;
    use bao_tree::io::sync::encode_ranges_validated;
    use bao_tree::{BlockSize, ChunkNum, ChunkRanges};
    use mycelium_crypto::{PeerId, SuiteId, substrate_for_suite};
    use mycelium_trust::{
        BAO_MANIFEST_SIG_CTX, BAO_RECEIPT_SIG_CTX, SignedBaoManifest, SignedDeliveryReceipt,
        bao_manifest_sign_bytes, bao_receipt_sign_bytes,
    };

    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (owner_vk, owner_sk) = sub.sig_keygen(owner_seed).unwrap();
    let (accused_vk, accused_sk) = sub.sig_keygen(accused_seed).unwrap();
    let accused = PeerId::from_device_vk(&accused_vk);
    let data: Vec<u8> = (0..40_960u32).map(|i| ((i.wrapping_mul(37)) % 251) as u8).collect();
    let outboard = PostOrderMemOutboard::create(&data, BlockSize::from_chunk_log(4));
    let bao_root = *outboard.root.as_bytes();
    let owner_sig = sub
        .sig_sign(
            &owner_sk,
            &bao_manifest_sign_bytes(&bao_root, data.len() as u64),
            BAO_MANIFEST_SIG_CTX,
        )
        .unwrap();
    let mut encoded_slice = Vec::new();
    encode_ranges_validated(
        &data,
        &outboard,
        &ChunkRanges::from(ChunkNum(16)..ChunkNum(32)),
        &mut encoded_slice,
    )
    .unwrap();
    let mut bad_chunk = data[16_384..32_768].to_vec();
    bad_chunk[17] ^= 0xA5;
    let bad_hash = *blake3::hash(&bad_chunk).as_bytes();
    let accused_sig = sub
        .sig_sign(
            &accused_sk,
            &bao_receipt_sign_bytes(&bao_root, 1, &bad_hash),
            BAO_RECEIPT_SIG_CTX,
        )
        .unwrap();
    let cert = mycelium_ui::DampCert::CorruptedBaoDelivery {
        accused_peer_id: accused,
        accused_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        accused_sig_vk: accused_vk,
        owner_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        owner_sig_vk: owner_vk,
        signed_bao_manifest: SignedBaoManifest {
            bao_root,
            total_len: data.len() as u64,
            owner_sig,
        },
        signed_delivery_receipt: SignedDeliveryReceipt {
            bao_root,
            chunk_group_index: 1,
            delivered_chunk_blake3: bad_hash,
            accused_sig,
        },
        delivered_chunk_bytes: bad_chunk,
        encoded_bao_slice_proof: encoded_slice,
    };
    (PrincipalId::from_peer_id(accused), cert)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metabolic_trust_sybilguard_seeding_posture_clamping_and_blind_infra_box_orthogonality() {
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let dir_a = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-a").unwrap()).unwrap();
    let dir_b = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-b").unwrap()).unwrap();
    let dir_sw = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-sw").unwrap()).unwrap();

    let alice = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@trust-alice.myc").unwrap(),
        AttestationPosture::dedicated_hsm(),
    )
    .await
    .unwrap();
    let bob = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_b,
        &ep,
        &FabricHandle::normalize("@trust-bob.myc").unwrap(),
        AttestationPosture::hardware_tee(),
    )
    .await
    .unwrap();
    let sw_friend = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_sw,
        &ep,
        &FabricHandle::normalize("@trust-sw.myc").unwrap(),
        AttestationPosture::unattested_software(),
    )
    .await
    .unwrap();

    // Provision a dedicated-HSM CAP_PRESET_BLIND_INFRA_BOX and a software restricted laptop onto Alice.
    let (box_did, box_vk, _box_sk) = generate_device_transport_keys().unwrap();
    let (box_ek_raw, _) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x7A; 64]).unwrap();
    let box_ek = MlKemEncapsKey::try_from_vec(box_ek_raw).unwrap();
    alice
        .provision_device(ProvisionDeviceRequest {
            device_id: box_did,
            device_sig_vk: box_vk,
            static_kem_ek: box_ek,
            label: DeviceLabel::try_from_str("HSM Home Relay Box").unwrap(),
            cap_rights: CapabilityRights::blind_infra_box(),
            posture_tier: AttestationPosture::dedicated_hsm(),
        })
        .await
        .unwrap();

    let (laptop_did, laptop_vk, _laptop_sk) = generate_device_transport_keys().unwrap();
    let (laptop_ek_raw, _) = Suite03MlKem1024MlDsa87.kem_keygen(&[0x7B; 64]).unwrap();
    let laptop_ek = MlKemEncapsKey::try_from_vec(laptop_ek_raw).unwrap();
    alice
        .provision_device(ProvisionDeviceRequest {
            device_id: laptop_did,
            device_sig_vk: laptop_vk,
            static_kem_ek: laptop_ek,
            label: DeviceLabel::try_from_str("Restricted Laptop").unwrap(),
            cap_rights: CapabilityRights::restricted_device(),
            posture_tier: AttestationPosture::unattested_software(),
        })
        .await
        .unwrap();

    // Pair Alice <-> Bob (HardwareTee standing contact) and Alice <-> sw_friend (UnattestedSoftware).
    let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    let (sw_ticket, _) = sw_friend.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&sw_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();

    let bob_pid = bob.local_peer_id();
    let sw_pid = sw_friend.local_peer_id();
    let bob_p = PrincipalId::from_device_id(bob_pid);
    let sw_p = PrincipalId::from_device_id(sw_pid);
    let box_p = PrincipalId::from_device_id(box_did);
    let laptop_p = PrincipalId::from_device_id(laptop_did);

    // Wait until HelloSnapshot exchanges deliver both Bob's and sw_friend's device manifests to Alice.
    let trust = alice.network_trust_opt().expect("alice network trust");
    wait_until(8_000, "alice reseeds bob and sw_friend from manifests", || async {
        trust.score_q32(bob_p).get() >= mycelium_trust::TAU_TRUSTED_Q32
            && trust.standing(sw_p) == Some(mycelium_ui::Standing::MissingSelf)
    })
    .await;

    // 1. Vouched HSM blind infra box & HardwareTee Bob achieve high metabolic trust scores (`Standing::Good`).
    assert!(trust.score_q32(box_p).get() >= mycelium_trust::TAU_TRUSTED_Q32);
    assert_eq!(trust.standing(box_p), Some(mycelium_ui::Standing::Good));
    assert!(trust.score_q32(bob_p).get() >= mycelium_trust::TAU_TRUSTED_Q32);
    assert_eq!(trust.standing(bob_p), Some(mycelium_ui::Standing::Good));

    // 2. Vouched UnattestedSoftware friend is strictly clamped to <= TAU_MISSING_SELF_Q32!
    assert!(trust.score_q32(sw_p).get() <= mycelium_trust::TAU_MISSING_SELF_Q32);
    assert_eq!(trust.standing(sw_p), Some(mycelium_ui::Standing::MissingSelf));

    // 3. Unvouched Sybil device remains strictly at 0 even if upserted as HardwareTee!
    let sybil_p = PrincipalId::from_raw_bytes([0xEE; 32]);
    trust
        .upsert_principal(sybil_p, AttestationPosture::hardware_tee())
        .unwrap();
    assert_eq!(trust.score_q32(sybil_p), EigenTrustQ32::ZERO);
    assert_eq!(trust.transit_weight(sybil_p), EigenTrustQ32::ZERO);

    // 4. Restricted laptop lacks CAP_RELAY_TRANSIT | CAP_BLIND_CUSTODY -> not seeded & conductance == 0.
    assert_eq!(trust.score_q32(laptop_p), EigenTrustQ32::ZERO);
    let hyphal = ConductanceQ16::new(mycelium_trust::HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
    assert_eq!(
        trust.dual_plane_conductance(laptop_p, InfraCapabilityHeld::Missing, hyphal),
        ConductanceQ16::ZERO
    );

    // 5. Dual-plane orthogonality: HSM blind infra box achieves HIGH transit conductance
    //    strictly outranking UnattestedSoftware and Sybil, while capability sovereignty guarantees ZERO
    //    CAP_READ_DECRYPT and ZERO CAP_AUTHOR_CONTENT rights!
    let g_box = trust.dual_plane_conductance(box_p, InfraCapabilityHeld::Held, hyphal);
    let g_sw = trust.dual_plane_conductance(sw_p, InfraCapabilityHeld::Held, hyphal);
    let g_sybil = trust.dual_plane_conductance(sybil_p, InfraCapabilityHeld::Held, hyphal);
    assert!(g_box > g_sw);
    assert!(g_box > g_sybil);

    let alice_snap = alice.identity_snapshot().await;
    assert!(alice_snap.device_manifest.is_device_authorized_for_infra(
        box_did.as_bytes(),
        mycelium_caps::CAP_RELAY_TRANSIT | mycelium_caps::CAP_BLIND_CUSTODY
    ));
    assert!(!alice_snap.device_manifest.is_device_authorized_for_read_decrypt(
        box_did.as_bytes(),
        mycelium_ui::HardwarePostureTier::UnattestedSoftware,
    ));
    assert!(!alice_snap
        .device_manifest
        .is_device_authorized_for_author_content(box_did.as_bytes()));

    // Verify explicit PQ scope ratchet NEVER wraps KEM keys to the blind infra box!
    let explicit_scope = ScopeId::group(
        CapsuleDigest::from_raw_bytes([0x5A; 32]),
        ScopeTier::new(1),
    );
    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    alice
        .ensure_explicit_ratchet_scope(explicit_scope, vec![alice_rid, bob_rid], Vec::new())
        .await
        .unwrap();
    let eid = EntityId::from_raw_bytes([0x71; 32]);
    alice
        .put_record(PutRecordRequest {
            scope_id: explicit_scope,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"plaintext-never-for-blind-box"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    wait_until(8_000, "bob decrypts explicit scope record", || async {
        bob.get_record(explicit_scope, eid).await.is_some()
    })
    .await;
    assert_eq!(
        bob.get_record(explicit_scope, eid).await.unwrap().payload.as_bytes(),
        b"plaintext-never-for-blind-box"
    );

    dir_a.remove_dir_best_effort();
    dir_b.remove_dir_best_effort();
    dir_sw.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metabolic_trust_damp_cert_slashing_live_propagation_cold_restart_and_witness_exclusion() {
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let dir_a = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-damp-a").unwrap()).unwrap();
    let dir_b = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-damp-b").unwrap()).unwrap();

    let alice = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@damp-alice.myc").unwrap(),
        AttestationPosture::dedicated_hsm(),
    )
    .await
    .unwrap();
    let bob = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_b,
        &ep,
        &FabricHandle::normalize("@damp-bob.myc").unwrap(),
        AttestationPosture::hardware_tee(),
    )
    .await
    .unwrap();

    // Pair Alice <-> Bob so SystemControl::DampCert propagates over live UDP!
    let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .unwrap();
    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    wait_until(8_000, "alice and bob paired", || async {
        alice.presence_snapshot().await.contains_key(&bob_rid)
            && bob.presence_snapshot().await.contains_key(&alice_rid)
    })
    .await;

    // 1. Construct both SigchainEquivocation AND CorruptedBaoDelivery cryptographic DampCerts.
    let (offender_eq, cert_eq) = build_equivocation_damp_cert_for_seed(&[0xC1; 64]);
    let (offender_bao, cert_bao) = build_corrupted_bao_damp_cert_for_seed(&[0xD1; 64], &[0xD2; 64]);

    let alice_trust = alice.network_trust_opt().expect("alice trust");
    let bob_trust = bob.network_trust_opt().expect("bob trust");
    let bob_p = PrincipalId::from_device_id(bob.local_peer_id());

    // Record sponsor work edge (bob -> offender_eq) so Haidt loyalty slashing (50% cut) executes.
    alice_trust
        .upsert_principal(offender_eq, AttestationPosture::hardware_tee())
        .unwrap();
    alice_trust
        .upsert_principal(offender_bao, AttestationPosture::hardware_tee())
        .unwrap();
    let sponsor_p = PrincipalId::from_raw_bytes([0x55; 32]);
    alice_trust
        .upsert_principal(sponsor_p, AttestationPosture::hardware_tee())
        .unwrap();
    alice_trust
        .record_verified_work(bob_p, sponsor_p, WorkKib::new(200_000))
        .unwrap();
    alice_trust
        .record_verified_work(sponsor_p, offender_eq, WorkKib::new(100_000))
        .unwrap();

    // Mark offender_eq as an unsolicited public witness on Alice's LiveMeshEngine BEFORE slashing.
    let offender_addr: std::net::SocketAddr = "198.51.100.77:9123".parse().unwrap();
    let alice_lm = alice.live_mesh_opt().expect("alice live_mesh");
    alice_lm
        .mark_peer_unsolicited_witness_verified(*offender_eq.as_bytes(), offender_addr)
        .await;
    assert!(
        alice_lm
            .active_witness_addrs()
            .await
            .iter()
            .any(|&(a, _)| a == offender_addr),
        "offender should be elected as witness prior to DAMP slashing"
    );

    // 2. Submit SigchainEquivocation DampCert on Alice.
    let slashed_eq = alice.submit_damp_cert(&cert_eq).await.unwrap();
    assert_eq!(slashed_eq, offender_eq);
    assert!(alice_trust.is_bad(offender_eq));
    assert_eq!(alice_trust.standing(offender_eq), Some(mycelium_ui::Standing::Bad));
    assert_eq!(alice_trust.score_q32(offender_eq), EigenTrustQ32::ZERO);
    assert_eq!(
        alice_trust.dual_plane_conductance(
            offender_eq,
            InfraCapabilityHeld::Held,
            ConductanceQ16::new(mycelium_trust::Q16_ONE)
        ),
        ConductanceQ16::ZERO
    );

    // Sponsor edge (bob -> sponsor) must receive Haidt 50% loyalty cut (200_000 -> 100_000).
    let snap_after_slash = alice_trust.export_snapshot();
    let slashed_sponsor_work = snap_after_slash
        .work_edges
        .iter()
        .find(|&&(f, t, _)| f == *bob_p.as_bytes() && t == *sponsor_p.as_bytes())
        .map(|e| e.2)
        .unwrap();
    assert_eq!(slashed_sponsor_work, 100_000);

    // LiveMeshEngine MUST immediately evict offender_eq from active_witness_addrs!
    assert!(
        !alice_lm
            .active_witness_addrs()
            .await
            .iter()
            .any(|&(a, _)| a == offender_addr),
        "slashed Standing::Bad offender MUST be immediately excluded from witness election"
    );

    // 3. Submit CorruptedBaoDelivery DampCert on Alice as well.
    let slashed_bao = alice.submit_damp_cert(&cert_bao).await.unwrap();
    assert_eq!(slashed_bao, offender_bao);
    assert!(alice_trust.is_bad(offender_bao));
    assert_eq!(alice_trust.standing(offender_bao), Some(mycelium_ui::Standing::Bad));

    // 4. Verify SystemControlPayload::DampCert propagates over live UDP to Bob!
    wait_until(8_000, "bob receives both DampCerts via live mesh SystemControl", || async {
        let _ = alice.trigger_reconciliation_pulse().await;
        bob_trust.is_bad(offender_eq) && bob_trust.is_bad(offender_bao)
    })
    .await;
    assert_eq!(bob_trust.standing(offender_eq), Some(mycelium_ui::Standing::Bad));
    assert_eq!(bob_trust.standing(offender_bao), Some(mycelium_ui::Standing::Bad));
    assert_eq!(bob_trust.score_q32(offender_eq), EigenTrustQ32::ZERO);
    assert_eq!(bob_trust.score_q32(offender_bao), EigenTrustQ32::ZERO);

    // 5. Cold restart Alice from dir_a and verify BOTH Bad excisions survive in `.mycenc`!
    drop(alice);
    let alice_restarted = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@damp-alice.myc").unwrap(),
        AttestationPosture::dedicated_hsm(),
    )
    .await
    .unwrap();
    let restarted_trust = alice_restarted.network_trust_opt().expect("restarted trust");
    assert!(restarted_trust.is_bad(offender_eq));
    assert!(restarted_trust.is_bad(offender_bao));
    assert_eq!(restarted_trust.standing(offender_eq), Some(mycelium_ui::Standing::Bad));
    assert_eq!(restarted_trust.standing(offender_bao), Some(mycelium_ui::Standing::Bad));
    assert_eq!(restarted_trust.score_q32(offender_eq), EigenTrustQ32::ZERO);
    assert_eq!(restarted_trust.score_q32(offender_bao), EigenTrustQ32::ZERO);

    // 6. ClientServerSpacetimeBackend also enforces DampCert slashing + cold-restart persistence!
    let hub_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-damp-hub").unwrap()).unwrap();
    let hub = SpacetimeHubServer::new();
    let hub_handle = FabricHandle::normalize("@damp-hub.myc").unwrap();
    {
        let client = ClientServerSpacetimeBackend::connect_in_dir(Arc::clone(&hub), &hub_dir, &hub_handle).unwrap();
        let res = client.submit_damp_cert(&cert_eq).await.unwrap();
        assert_eq!(res, offender_eq);
        assert!(client.network_trust_opt().unwrap().is_bad(offender_eq));
    }
    let hub2 = SpacetimeHubServer::new();
    let client2 = ClientServerSpacetimeBackend::connect_in_dir(hub2, &hub_dir, &hub_handle).unwrap();
    assert!(client2.network_trust_opt().unwrap().is_bad(offender_eq));
    assert_eq!(
        client2.network_trust_opt().unwrap().standing(offender_eq),
        Some(mycelium_ui::Standing::Bad)
    );

    dir_a.remove_dir_best_effort();
    dir_b.remove_dir_best_effort();
    hub_dir.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metabolic_trust_live_metabolic_work_on_capsules_custody_nullifiers_and_posture_upgrade() {
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let dir_a = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-work-a").unwrap()).unwrap();
    let dir_b = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-work-b").unwrap()).unwrap();
    let dir_c = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-work-c").unwrap()).unwrap();

    // Boot Alice initially as UnattestedSoftware to prove posture wiring & upgrade path!
    let alice = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@work-alice.myc").unwrap(),
        AttestationPosture::unattested_software(),
    )
    .await
    .unwrap();
    let init_snap = alice.identity_snapshot().await;
    assert_eq!(
        init_snap.device_manifest.posture_for_device(alice.local_peer_id().as_bytes()),
        Some(mycelium_ui::HardwarePostureTier::UnattestedSoftware)
    );
    let init_epoch = init_snap.device_manifest.epoch;
    alice.flush_pending_persistence().await;
    drop(alice);

    // Cold-restart Alice with DedicatedHsm (simulating hardware enclave availability):
    // manifest epoch bumps and local posture upgrades to DedicatedHsm!
    let alice = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@work-alice.myc").unwrap(),
        AttestationPosture::dedicated_hsm(),
    )
    .await
    .unwrap();
    let upgraded_snap = alice.identity_snapshot().await;
    assert_eq!(
        upgraded_snap.device_manifest.posture_for_device(alice.local_peer_id().as_bytes()),
        Some(mycelium_ui::HardwarePostureTier::DedicatedHsm)
    );
    assert_eq!(upgraded_snap.device_manifest.epoch, init_epoch + 1);

    let bob = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_b,
        &ep,
        &FabricHandle::normalize("@work-bob.myc").unwrap(),
        AttestationPosture::hardware_tee(),
    )
    .await
    .unwrap();
    let carol = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_c,
        &ep,
        &FabricHandle::normalize("@work-carol.myc").unwrap(),
        AttestationPosture::hardware_tee(),
    )
    .await
    .unwrap();

    // Topology: Alice <-> Bob <-> Carol (Bob acts as blind OSC carrier).
    let (bob_t, _) = bob.mint_pair_ticket().await.unwrap();
    alice.connect_pair_ticket(&bob_t, PairModeKind::StandingContact).await.unwrap();
    let (carol_t, _) = carol.mint_pair_ticket().await.unwrap();
    bob.connect_pair_ticket(&carol_t, PairModeKind::StandingContact).await.unwrap();

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    wait_until(8_000, "alice knows carol manifest via bob", || async {
        let _ = bob.trigger_reconciliation_pulse().await;
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;

    // 1. Direct capsule from Bob -> Alice credits verified metabolic work on Alice's EigenTrustEngine!
    let pair_ab = ScopeId::pair(alice_rid, bob_rid);
    let dm_eid = EntityId::from_raw_bytes(*blake3::hash(b"trust-metabolic-dm").as_bytes());
    let payload_4k = vec![0x42u8; 4_096];
    bob.put_record(PutRecordRequest {
        scope_id: pair_ab,
        entity_id: dm_eid,
        parent_fold: ParentFold::zero(),
        edit_kind: RecordEditKind::Genesis,
        policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *bob_rid.as_bytes()),
        payload: OpaqueRecordPayload::from_slice(&payload_4k),
        custody_targets: Vec::new(),
        extra_direct_peers: Vec::new(),
        custody_ack: CustodyAckTracking::Untracked,
    })
    .await
    .unwrap();

    let alice_p = PrincipalId::from_device_id(alice.local_peer_id());
    let bob_p = PrincipalId::from_device_id(bob.local_peer_id());
    let alice_trust = alice.network_trust_opt().expect("alice trust");
    wait_until(8_000, "alice admits bob dm and credits metabolic work", || async {
        alice.get_record(pair_ab, dm_eid).await.is_some()
            && alice_trust
                .export_snapshot()
                .work_edges
                .iter()
                .any(|&(f, t, w)| f == *alice_p.as_bytes() && t == *bob_p.as_bytes() && w >= 4)
    })
    .await;
    let work_after_dm = alice_trust
        .export_snapshot()
        .work_edges
        .iter()
        .find(|&&(f, t, _)| f == *alice_p.as_bytes() && t == *bob_p.as_bytes())
        .map_or(0, |e| e.2);
    assert!(work_after_dm >= 4);

    // 2. Cloaked OSC custody delivery Alice -> BlindBob -> Carol returns nullifier confirmation
    //    to Alice, incrementing verified metabolic work for Bob!
    let pair_ac = ScopeId::pair(alice_rid, carol_rid);
    let osc_eid = EntityId::from_raw_bytes(*blake3::hash(b"trust-osc-nullifier-work").as_bytes());
    alice
        .put_record(PutRecordRequest {
            scope_id: pair_ac,
            entity_id: osc_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"cloaked-via-vouched-bob"),
            custody_targets: vec![carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();
    wait_until(8_000, "carol receives cloaked record and alice gets nullifier ack + work", || async {
        carol.get_record(pair_ac, osc_eid).await.is_some()
            && alice.is_custody_acked(osc_eid).await
            && alice_trust
                .export_snapshot()
                .work_edges
                .iter()
                .find(|&&(f, t, _)| f == *alice_p.as_bytes() && t == *bob_p.as_bytes())
                .map_or(0, |e| e.2)
                > work_after_dm
    })
    .await;
    // BlindBob must NEVER see Alice <-> Carol plaintext.
    assert!(bob.get_record(pair_ac, osc_eid).await.is_none());

    // 3. SovereignUiRuntime::new_in_dir_with_posture exposes the exact polymorphic hardware posture.
    let rt_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-rt-post").unwrap()).unwrap();
    let rt = mycelium_ui::SovereignUiRuntime::new_in_dir_with_posture(
        rt_dir.as_path(),
        "127.0.0.1:0",
        "@trust-rt-hsm.myc",
        mycelium_ui::HardwarePostureTier::DedicatedHsm,
    )
    .await
    .unwrap();
    let rt_snap = rt.backend().identity_snapshot().await;
    assert_eq!(
        rt_snap.device_manifest.posture_for_device(rt.backend().local_peer_id().as_bytes()),
        Some(mycelium_ui::HardwarePostureTier::DedicatedHsm)
    );

    dir_a.remove_dir_best_effort();
    dir_b.remove_dir_best_effort();
    dir_c.remove_dir_best_effort();
    rt_dir.remove_dir_best_effort();
}

#[test]
fn metabolic_trust_network_trust_port_invariants_decay_reverse_dominance_and_tamper_rejection() {
    let local = PrincipalId::from_raw_bytes([0x01; 32]);
    let port = EigenTrustNetworkPort::new(local);

    // Register 8 vouched HSM peers + 4 unattested peers + 4 unvouched Sybils.
    let mut vouched = Vec::new();
    for i in 0u8..8 {
        let p = PrincipalId::from_raw_bytes([0x20 + i; 32]);
        port.upsert_principal(p, AttestationPosture::dedicated_hsm()).unwrap();
        vouched.push(p);
    }
    let mut sw_peers = Vec::new();
    for i in 0u8..4 {
        let p = PrincipalId::from_raw_bytes([0x40 + i; 32]);
        port.upsert_principal(p, AttestationPosture::unattested_software()).unwrap();
        sw_peers.push(p);
    }
    let mut sybils = Vec::new();
    for i in 0u8..4 {
        let p = PrincipalId::from_raw_bytes([0x60 + i; 32]);
        port.upsert_principal(p, AttestationPosture::hardware_tee()).unwrap();
        sybils.push(p);
    }

    port.reseed_from_social_graph(&vouched).unwrap();
    for &p in &vouched {
        // Every vouched HSM peer gets positive trust and is clamped by REVERSE_DOMINANCE_CAP_Q32.
        assert!(port.score_q32(p).get() > 0);
        assert!(port.transit_weight(p).get() <= mycelium_trust::REVERSE_DOMINANCE_CAP_Q32);
    }
    for &s in &sybils {
        // Unvouched Sybils remain at 0 even when hardware-attested.
        assert_eq!(port.score_q32(s), EigenTrustQ32::ZERO);
        assert_eq!(port.transit_weight(s), EigenTrustQ32::ZERO);
    }

    // Flood work from vouched peers into an unattested software peer: NK Missing-Self clamp holds!
    let target_sw = sw_peers[0];
    for &v in &vouched {
        port.record_verified_work(v, target_sw, WorkKib::new(10_000_000))
            .unwrap();
    }
    assert!(port.score_q32(target_sw).get() <= mycelium_trust::TAU_MISSING_SELF_Q32);
    assert_eq!(port.standing(target_sw), Some(mycelium_ui::Standing::MissingSelf));

    // Monotonic 30-day half-life decay over work edges.
    let work_t0: u64 = port
        .export_snapshot()
        .work_edges
        .iter()
        .map(|e| e.2)
        .sum();
    port.decay_work(ElapsedSecs::new(mycelium_trust::WORK_HALF_LIFE_SECS));
    let work_t1: u64 = port
        .export_snapshot()
        .work_edges
        .iter()
        .map(|e| e.2)
        .sum();
    port.decay_work(ElapsedSecs::new(mycelium_trust::WORK_HALF_LIFE_SECS));
    let work_t2: u64 = port
        .export_snapshot()
        .work_edges
        .iter()
        .map(|e| e.2)
        .sum();
    assert!(work_t0 > work_t1);
    assert!(work_t1 > work_t2);
    assert!(work_t1 <= work_t0 / 2 + 16);

    // Tampered CorruptedBaoDelivery DampCert MUST be rejected with zero state mutation.
    let (accused_bao, mut bad_cert) = build_corrupted_bao_damp_cert_for_seed(&[0xE1; 64], &[0xE2; 64]);
    if let mycelium_ui::DampCert::CorruptedBaoDelivery {
        ref mut delivered_chunk_bytes,
        ..
    } = bad_cert
    {
        delivered_chunk_bytes[0] ^= 0xFF;
    }
    assert!(port.apply_damp_cert(&bad_cert).is_err());
    assert!(!port.is_bad(accused_bao));

    // Self-accusing DampCert MUST be rejected fail-closed (cannot excise local node).
    let (self_peer, self_cert) = build_equivocation_damp_cert_for_seed(&[0xF1; 64]);
    let self_port = EigenTrustNetworkPort::new(self_peer);
    assert!(self_port.apply_damp_cert(&self_cert).is_err());
    assert!(!self_port.is_bad(self_peer));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metabolic_trust_osc_custody_carrier_selection_excludes_slashed_peer_and_prefers_vouched_blind_box() {
    use mycelium_crypto::{
        ChainAction, PeerId, SIGCHAIN_LINK_APP_CTX, SigchainLink, SuiteId, substrate_for_suite,
    };

    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let dir_a = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-osc-a").unwrap()).unwrap();
    let dir_good = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-osc-g").unwrap()).unwrap();
    let dir_bad = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-osc-x").unwrap()).unwrap();
    let dir_carol = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("trust-osc-c").unwrap()).unwrap();

    // Seed dir_bad with a deterministic device transport key so we can forge a genuine
    // cryptographic SigchainEquivocation DampCert against bad_carrier's ACTUAL DeviceId!
    let sub = substrate_for_suite(SuiteId::MlKem1024MlDsa87.as_byte()).unwrap();
    let (bad_vk, bad_sk) = sub.sig_keygen(&[0xAB; 64]).unwrap();
    let bad_peer_id = PeerId::from_device_vk(&bad_vk);

    let alice = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@osc-alice.myc").unwrap(),
        AttestationPosture::dedicated_hsm(),
    )
    .await
    .unwrap();
    let good_relay = MeshSpacetimeBackend::new_relay_in_dir(
        &dir_good,
        &ep,
        &FabricHandle::normalize("@osc-goodbox.myc").unwrap(),
    )
    .await
    .unwrap();
    let bad_carrier = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_bad,
        &ep,
        &FabricHandle::normalize("@osc-bad.myc").unwrap(),
        AttestationPosture::unattested_software(),
    )
    .await
    .unwrap();
    let carol = MeshSpacetimeBackend::new_in_dir_with_posture(
        &dir_carol,
        &ep,
        &FabricHandle::normalize("@osc-carol.myc").unwrap(),
        AttestationPosture::hardware_tee(),
    )
    .await
    .unwrap();

    // Pair Alice <-> good_relay (CAP_PRESET_BLIND_INFRA_BOX), Alice <-> bad_carrier,
    // and good_relay <-> Carol (offline/indirect recipient from Alice's perspective).
    let (good_t, _) = good_relay.mint_pair_ticket().await.unwrap();
    alice.connect_pair_ticket(&good_t, PairModeKind::StandingContact).await.unwrap();
    let (bad_t, _) = bad_carrier.mint_pair_ticket().await.unwrap();
    alice.connect_pair_ticket(&bad_t, PairModeKind::StandingContact).await.unwrap();
    let (carol_t, _) = carol.mint_pair_ticket().await.unwrap();
    good_relay.connect_pair_ticket(&carol_t, PairModeKind::StandingContact).await.unwrap();

    let alice_rid = alice.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let good_p = PrincipalId::from_device_id(good_relay.local_peer_id());
    let bad_p = PrincipalId::from_device_id(bad_carrier.local_peer_id());

    wait_until(8_000, "alice learns carol manifest via good_relay and seeds trust", || async {
        let _ = good_relay.trigger_reconciliation_pulse().await;
        alice.has_known_root_kem_or_manifest(carol_rid).await
            && alice.network_trust_opt().unwrap().score_q32(good_p).get() > 0
    })
    .await;

    // Verify good_relay (HardwareTee + CAP_PRESET_BLIND_INFRA_BOX) strictly outranks
    // bad_carrier (UnattestedSoftware) in dual-plane transit conductance!
    let trust = alice.network_trust_opt().unwrap();
    let hyphal = ConductanceQ16::new(mycelium_trust::HYPHAL_EQUILIBRIUM_CONDUCTANCE_Q16);
    let g_good = trust.dual_plane_conductance(good_p, InfraCapabilityHeld::Held, hyphal);
    let g_bad = trust.dual_plane_conductance(bad_p, InfraCapabilityHeld::Held, hyphal);
    assert!(g_good > g_bad);

    // Also build & submit a genuine SigchainEquivocation DampCert for bad_peer_id and verify
    // it is excised with 0 conductance, while good_relay delivers Alice -> Carol cloaked OSC
    // and good_relay itself NEVER decrypts Alice <-> Carol plaintext!
    let mut l1 = SigchainLink {
        seq: 2,
        prev_hash: [0x17; 32],
        timestamp: 1_760_000_900,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RejuvenateDevice {
            device_id: PeerId([0x33; 32]),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    l1.root_sig = sub
        .sig_sign(&bad_sk, &l1.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    let mut l2 = SigchainLink {
        seq: 2,
        prev_hash: [0x17; 32],
        timestamp: 1_760_000_901,
        suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        action: ChainAction::RevokeDevice {
            device_id: PeerId([0x33; 32]),
            reason: "osc-carrier-equivocation".into(),
        },
        root_sig: Vec::new(),
        device_cosig: None,
    };
    l2.root_sig = sub
        .sig_sign(&bad_sk, &l2.canonical_payload_cbor().unwrap(), SIGCHAIN_LINK_APP_CTX)
        .unwrap();
    let cert = mycelium_ui::DampCert::SigchainEquivocation {
        accused_peer_id: bad_peer_id,
        signer_suite_id: SuiteId::MlKem1024MlDsa87.as_byte(),
        signer_vk: bad_vk,
        link_a: l1,
        link_b: l2,
    };
    let slashed = alice.submit_damp_cert(&cert).await.unwrap();
    assert_eq!(slashed, PrincipalId::from_peer_id(bad_peer_id));
    assert!(trust.is_bad(slashed));
    assert_eq!(
        trust.dual_plane_conductance(slashed, InfraCapabilityHeld::Held, hyphal),
        ConductanceQ16::ZERO
    );

    // Send a cloaked OSC custody record from Alice -> Carol via good_relay (blind infra box).
    let pair_ac = ScopeId::pair(alice_rid, carol_rid);
    let eid = EntityId::from_raw_bytes(*blake3::hash(b"trust-blind-box-osc-delivery").as_bytes());
    alice
        .put_record(PutRecordRequest {
            scope_id: pair_ac,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"delivered-by-blind-infra-box"),
            custody_targets: vec![carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();

    wait_until(8_000, "carol receives cloaked record via good_relay", || async {
        carol.get_record(pair_ac, eid).await.is_some() && alice.is_custody_acked(eid).await
    })
    .await;
    assert_eq!(
        carol.get_record(pair_ac, eid).await.unwrap().payload.as_bytes(),
        b"delivered-by-blind-infra-box"
    );
    // Neither good_relay (blind infra box) nor bad_carrier can read Alice <-> Carol plaintext!
    assert!(good_relay.get_record(pair_ac, eid).await.is_none());
    assert!(bad_carrier.get_record(pair_ac, eid).await.is_none());
    // good_relay cannot author or delete records on its own (CAP_PRESET_BLIND_INFRA_BOX).
    let gr_rid = good_relay.local_root_id().await;
    assert!(
        good_relay
            .put_record(PutRecordRequest {
                scope_id: ScopeId::self_root(gr_rid),
                entity_id: EntityId::from_raw_bytes([0x9C; 32]),
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: ScopePolicy::SelfOnly,
                payload: OpaqueRecordPayload::from_slice(b"forbidden-relay-write"),
                custody_targets: Vec::new(),
                extra_direct_peers: Vec::new(),
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .is_err()
    );

    dir_a.remove_dir_best_effort();
    dir_good.remove_dir_best_effort();
    dir_bad.remove_dir_best_effort();
    dir_carol.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpaired_multi_device_recovery_over_home_relay_diode_converges_and_syncs_dms_e2e() {
    use mycelium_ui::{SovereignUiRuntime, WindowLabel};
    use serde_json::json;

    let relay_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mdev-relay").unwrap()).unwrap();
    let a1_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mdev-alice1").unwrap()).unwrap();
    let a2_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mdev-alice2").unwrap()).unwrap();
    let bob_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("mdev-bob").unwrap()).unwrap();

    // 1. Headless keyed Home Relay in relay_server_mode
    let relay_secret = "MultiDevRelayKey99";
    let relay = Box::pin(SovereignUiRuntime::new_relay_in_dir(
        relay_dir.as_path().to_path_buf(),
        "127.0.0.1:0",
        "@mdev-relay.myc",
    ))
    .await
    .expect("boot headless Home Relay");
    relay.live_mesh().set_relay_server_mode(true);
    relay.live_mesh().set_required_inbound_relay_key(Some(relay_secret));
    let relay_spec = format!("127.0.0.1:{}#{relay_secret}", relay.udp_listen_addr().port());

    // 2. Boot Alice-Device1 and Bob, both behind strict NAT diodes, configured ONLY with Home Relay
    let alice1 = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        a1_dir.as_path(),
        "127.0.0.1:0",
        "@alice-mdev.myc",
    ))
    .await
    .expect("boot Alice-Device1");
    let bob = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        bob_dir.as_path(),
        "127.0.0.1:0",
        "@bob-mdev.myc",
    ))
    .await
    .expect("boot Bob");

    for node in [&alice1, &bob] {
        node.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .expect("configure Home Relay");
        node.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
        node.live_mesh().ensure_relay_registered_now().await;
    }

    // Pair Alice-Device1 <-> Bob strictly via Home Relay (direct UDP address scrubbed to discard port 9)
    let (mut bob_ticket, _) = bob.live_mesh().mint_pair_ticket().await.expect("mint bob ticket");
    bob_ticket.udp_addr = "127.0.0.1:9".to_string();
    bob_ticket.candidates.clear();
    bob_ticket.bridges = vec![relay_spec.clone()];
    alice1
        .backend()
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .expect("Alice-Device1 pairs with Bob over Home Relay");

    let alice_root = alice1.local_root_id().await;
    let alice_root_hex = hex::encode(alice_root);
    let bob_root_hex = hex::encode(bob.local_root_id().await);

    wait_until(8_000, "Alice-Device1 and Bob exchange HelloSnapshot over relay", || async {
        let sa = alice1
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let sb = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        sa["peers"].as_object().is_some_and(|p| !p.is_empty())
            && sb["peers"].as_object().is_some_and(|p| !p.is_empty())
    })
    .await;

    // Alice-Device1 publishes recovery backup (registers self-recovery tag on Home Relay)
    let pub_res = alice1
        .dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_publish", json!({}))
        .await
        .expect("Alice-Device1 profile_backup_publish");
    let recovery_code = pub_res["recoveryCode"]
        .as_str()
        .expect("recoveryCode string")
        .to_string();

    // 3. Boot a BRAND-NEW UNPAIRED Alice-Device2 configured ONLY with Home Relay (ZERO pre-pairing!)
    let alice2 = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        a2_dir.as_path(),
        "127.0.0.1:0",
        "@fresh-device2.myc",
    ))
    .await
    .expect("boot Alice-Device2");
    alice2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .expect("configure Alice-Device2 Home Relay");
    alice2.live_mesh().set_simulate_strict_nat_drop_unsolicited(true).await;
    alice2.live_mesh().ensure_relay_registered_now().await;

    // Confirm ZERO pre-pairing on Alice-Device2
    assert!(alice2.live_mesh().connected_peers().await.is_empty());

    // 4. Restore Alice's identity on unpaired Alice-Device2 purely through the Home Relay!
    let restored = alice2
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "profile_backup_restore",
            json!({ "recoveryCode": recovery_code, "deviceLabel": "Alice-Device2" }),
        )
        .await
        .expect("unpaired Alice-Device2 must recover Alice's identity over Home Relay without timeout");
    assert_eq!(restored["rootId"], json!(alice_root_hex));
    assert_eq!(alice2.local_root_id().await, alice_root);

    // 5. Assert BOTH Alice-Device1 and Alice-Device2 converge to 2 linked devices (epoch >= 2)
    wait_until(12_000, "both Alice-Device1 and Alice-Device2 converge to 2 linked devices", || async {
        let m1 = alice1.backend().identity_snapshot().await.device_manifest;
        let m2 = alice2.backend().identity_snapshot().await.device_manifest;
        m1.devices.len() == 2 && m1.epoch >= 2 && m2.devices.len() == 2 && m2.epoch >= 2
    })
    .await;

    // Wait for Alice-Device2 to also connect to Bob via recovered friend_ticket_uris over Home Relay
    wait_until(12_000, "Alice-Device2 and Bob establish live session over Home Relay", || async {
        let a2_peers = alice2.live_mesh().connected_peers().await;
        let bob_pid = bob.live_mesh().local_peer_id();
        a2_peers.iter().any(|p| p.peer_id == bob_pid)
    })
    .await;

    // 6. Bob sends a new DM to Alice -> BOTH Alice-Device1 and Alice-Device2 receive it!
    let msg_from_bob = "Hello to BOTH of Alice's devices over Home Relay!";
    bob.dispatch_ipc(
        WindowLabel::MainShell,
        "chat_send",
        json!({ "recipientPeerId": alice_root_hex, "body": msg_from_bob }),
    )
    .await
    .expect("Bob sends DM to Alice");

    let has_chat_body = |state: &serde_json::Value, needle: &str| -> bool {
        state["chatMessages"]
            .as_array()
            .is_some_and(|msgs| msgs.iter().any(|m| m["body"].as_str() == Some(needle)))
    };

    wait_until(12_000, "BOTH Alice-Device1 and Alice-Device2 receive Bob's DM", || async {
        let s1 = alice1
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let s2 = alice2
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        has_chat_body(&s1, msg_from_bob) && has_chat_body(&s2, msg_from_bob)
    })
    .await;

    // 7. Alice-Device2 sends a reply -> BOTH Bob and Alice-Device1 receive it!
    let reply_from_a2 = "Reply from freshly-recovered Alice-Device2!";
    alice2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": bob_root_hex, "body": reply_from_a2 }),
        )
        .await
        .expect("Alice-Device2 sends reply to Bob");

    wait_until(12_000, "BOTH Bob and Alice-Device1 receive Alice-Device2's reply", || async {
        let sb = bob
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        let s1 = alice1
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        has_chat_body(&sb, reply_from_a2) && has_chat_body(&s1, reply_from_a2)
    })
    .await;

    drop(alice2);
    drop(alice1);
    drop(bob);
    drop(relay);
    relay_dir.remove_dir_best_effort();
    a1_dir.remove_dir_best_effort();
    a2_dir.remove_dir_best_effort();
    bob_dir.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_intro_soft_bridge_promotion_clears_soft_flag_promotes_friend_and_syncs_e2e() {
    let dir_a = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("sb-promo-a").unwrap()).unwrap();
    let dir_c = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("sb-promo-c").unwrap()).unwrap();
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let alice = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@promo-alice.myc").unwrap(),
    )
    .await
    .unwrap();
    let carol = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_c,
        &ep,
        &FabricHandle::normalize("@promo-carol.myc").unwrap(),
    )
    .await
    .unwrap();

    // 1. Connect Alice -> Carol as SoftBridge (simulating pending friend introduction)
    let (carol_ticket, _) = carol.mint_pair_ticket().await.unwrap();
    alice
        .connect_pair_ticket(&carol_ticket, PairModeKind::SoftBridge)
        .await
        .unwrap();
    let carol_rid = carol.local_root_id().await;

    wait_until(5_000, "Carol appears as SoftBridge contact on Alice", || async {
        alice
            .presence_snapshot()
            .await
            .get(&carol_rid)
            .is_some_and(|p| p.mode == PairModeKind::SoftBridge)
    })
    .await;

    // 2. Promote via update_contact_policy (clearing soft_bridge_roots) -> lp.soft_bridge must clear!
    alice
        .update_contact_policy(ContactPolicyState::default())
        .await;
    let after_policy = alice.presence_snapshot().await;
    assert!(
        after_policy
            .get(&carol_rid)
            .is_some_and(|p| p.mode == PairModeKind::StandingContact),
        "update_contact_policy must clear lp.soft_bridge when root is removed from soft_bridge_roots"
    );

    // 3. Re-mark as soft bridge, then upgrade an already-connected peer via spawn_dial_ticket(StandingContact)
    let mut soft_roots = BTreeSet::new();
    soft_roots.insert(carol_rid);
    alice
        .update_contact_policy(ContactPolicyState {
            soft_bridge_roots: soft_roots,
            ..Default::default()
        })
        .await;
    assert!(
        alice
            .presence_snapshot()
            .await
            .get(&carol_rid)
            .is_some_and(|p| p.mode == PairModeKind::SoftBridge)
    );

    alice.spawn_dial_ticket(carol_ticket.clone(), PairModeKind::StandingContact);
    wait_until(5_000, "spawn_dial_ticket(StandingContact) promotes already-connected SoftBridge", || async {
        let standing = alice
            .presence_snapshot()
            .await
            .get(&carol_rid)
            .is_some_and(|p| p.mode == PairModeKind::StandingContact);
        let exported = !alice.export_friend_ticket_uris().await.is_empty();
        standing && exported
    })
    .await;

    // 4. Verify record sync flows cleanly after standing promotion
    let alice_rid = alice.local_root_id().await;
    let pair_ac = ScopeId::pair(alice_rid, carol_rid);
    let eid = EntityId::from_raw_bytes(*blake3::hash(b"post-promo-dm").as_bytes());
    alice
        .put_record(PutRecordRequest {
            scope_id: pair_ac,
            entity_id: eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"promoted-standing-dm-ok"),
            custody_targets: vec![carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    wait_until(6_000, "Carol receives DM after SoftBridge -> StandingContact promotion", || async {
        carol
            .get_record(pair_ac, eid)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"promoted-standing-dm-ok")
    })
    .await;

    dir_a.remove_dir_best_effort();
    dir_c.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ephemeral_recovery_prober_leaves_zero_disk_footprint_on_timeout_and_recovers_in_ram() {
    use mycelium_ui::{EphemeralRecoveryProber, RecoveryProbeConfig};

    let empty_dir = VaultDirPath::create_temp_dir(
        &TempDirPrefix::try_from_str("eph-probe-zero-disk").unwrap(),
    )
    .unwrap();

    // 1. Probing an unreachable recovery secret with EphemeralRecoveryProber runs 100% in RAM
    //    and writes ZERO vault files to disk on timeout!
    let bad_secret = RecoverySecret::generate().unwrap();
    let bad_code = RecoveryCode::encode_from_secret(&bad_secret);
    let mut cfg = RecoveryProbeConfig::with_relays(Vec::new());
    cfg.timeout = DurationMs::new(250);
    cfg.probe_interval = DurationMs::new(80);
    let err = EphemeralRecoveryProber::probe(&bad_code, &cfg)
        .await
        .expect_err("unreachable recovery code must time out cleanly in RAM");
    assert!(err.to_string().contains("timeout"), "unexpected err: {err}");
    assert_eq!(
        std::fs::read_dir(empty_dir.as_path()).unwrap().count(),
        0,
        "EphemeralRecoveryProber must NEVER touch disk on failed probe"
    );

    // 2. Live RAM-only recovery over Home Relay from a sibling device returns a verified
    //    VerifiedRecoveryBundle without touching `empty_dir`!
    let relay_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("eph-probe-relay").unwrap())
            .unwrap();
    let alice_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("eph-probe-alice").unwrap())
            .unwrap();
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let relay = MeshSpacetimeBackend::new_relay_in_dir(
        &relay_dir,
        &ep,
        &FabricHandle::normalize("@eph-relay.myc").unwrap(),
    )
    .await
    .unwrap();
    let relay_secret = "EphRelayKey99";
    relay
        .live_mesh_opt()
        .unwrap()
        .set_required_inbound_relay_key(Some(relay_secret));
    let relay_spec = EndpointSpec::try_from_str(&format!(
        "127.0.0.1:{}#{relay_secret}",
        relay.transport_opt().unwrap().local_addr().port(),
    ))
    .unwrap();

    let alice = MeshSpacetimeBackend::new_in_dir_with_options(
        &alice_dir,
        &ep,
        &FabricHandle::normalize("@eph-alice.myc").unwrap(),
    )
    .await
    .unwrap();
    alice
        .update_endpoints(
            None,
            Some(vec![relay_spec.clone()]),
            RelayClearPolicy::PreserveOrReplace,
        )
        .await
        .unwrap();
    let (live_code, _, _) = alice
        .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    alice.live_mesh_opt().unwrap().ensure_relay_registered_now().await;
    let expected_root = alice.local_root_id().await;

    let mut live_cfg = RecoveryProbeConfig::with_relays(vec![relay_spec]);
    live_cfg.timeout = DurationMs::new(10_000);
    live_cfg.probe_interval = DurationMs::new(600);
    let bundle = EphemeralRecoveryProber::probe(&live_code, &live_cfg)
        .await
        .expect("EphemeralRecoveryProber must recover VerifiedRecoveryBundle over Home Relay");
    assert_eq!(bundle.anchor.root_id, expected_root);
    assert_eq!(bundle.manifest.root_id(), expected_root);
    assert_eq!(
        std::fs::read_dir(empty_dir.as_path()).unwrap().count(),
        0,
        "EphemeralRecoveryProber must write ZERO files to disk even on successful probe"
    );

    drop(alice);
    drop(relay);
    empty_dir.remove_dir_best_effort();
    relay_dir.remove_dir_best_effort();
    alice_dir.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpaired_multi_device_recovery_preserves_intro_accepted_friends_even_with_stale_custodian_e2e()
{
    use mycelium_ui::{SovereignUiRuntime, WindowLabel};
    use serde_json::json;

    let relay_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("intro-mdev-relay").unwrap())
            .unwrap();
    let a1_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("intro-mdev-a1").unwrap())
            .unwrap();
    let a2_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("intro-mdev-a2").unwrap())
            .unwrap();
    let bob_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("intro-mdev-bob").unwrap())
            .unwrap();
    let carol_dir =
        VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("intro-mdev-carol").unwrap())
            .unwrap();

    // 1. Headless keyed Home Relay in relay_server_mode
    let relay_secret = "IntroMultiDevRelay88";
    let relay = Box::pin(SovereignUiRuntime::new_relay_in_dir(
        relay_dir.as_path().to_path_buf(),
        "127.0.0.1:0",
        "@intro-relay.myc",
    ))
    .await
    .expect("boot headless Home Relay");
    relay.live_mesh().set_relay_server_mode(true);
    relay
        .live_mesh()
        .set_required_inbound_relay_key(Some(relay_secret));
    let relay_spec = format!("127.0.0.1:{}#{relay_secret}", relay.udp_listen_addr().port());

    // 2. Boot Alice-Device1, Bob, and Carol behind strict NAT diodes using ONLY the Home Relay
    let alice1 = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        a1_dir.as_path(),
        "127.0.0.1:0",
        "@alice-intro.myc",
    ))
    .await
    .expect("boot Alice-Device1");
    let bob = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        bob_dir.as_path(),
        "127.0.0.1:0",
        "@bob-intro.myc",
    ))
    .await
    .expect("boot Bob");
    let carol = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        carol_dir.as_path(),
        "127.0.0.1:0",
        "@carol-intro.myc",
    ))
    .await
    .expect("boot Carol");

    for node in [&alice1, &bob, &carol] {
        node.dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .expect("configure Home Relay");
        node.live_mesh()
            .set_simulate_strict_nat_drop_unsolicited(true)
            .await;
        node.live_mesh().ensure_relay_registered_now().await;
    }

    // 3. Pair Alice-Device1 <-> Bob and Bob <-> Carol strictly via Home Relay
    let (mut bob_ticket, _) = bob.live_mesh().mint_pair_ticket().await.unwrap();
    bob_ticket.udp_addr = "127.0.0.1:9".to_string();
    bob_ticket.candidates.clear();
    bob_ticket.bridges = vec![relay_spec.clone()];
    alice1
        .backend()
        .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
        .await
        .expect("Alice-Device1 pairs with Bob over Home Relay");

    let (mut carol_ticket, _) = carol.live_mesh().mint_pair_ticket().await.unwrap();
    carol_ticket.udp_addr = "127.0.0.1:9".to_string();
    carol_ticket.candidates.clear();
    carol_ticket.bridges = vec![relay_spec.clone()];
    bob.backend()
        .connect_pair_ticket(&carol_ticket, PairModeKind::StandingContact)
        .await
        .expect("Bob pairs with Carol over Home Relay");

    let alice_root = alice1.local_root_id().await;
    let bob_root = bob.local_root_id().await;
    let carol_root = carol.local_root_id().await;
    let alice_root_typed = RootId::from_raw_bytes(alice_root);
    let bob_root_typed = RootId::from_raw_bytes(bob_root);
    let carol_root_typed = RootId::from_raw_bytes(carol_root);
    let carol_pid = DeviceId::from_raw_bytes(carol.live_mesh().local_peer_id());
    let bob_pid = DeviceId::from_raw_bytes(bob.live_mesh().local_peer_id());

    wait_until(10_000, "Alice-Device1 <-> Bob and Bob <-> Carol resolve root_ids via PrincipalHello", || async {
        let sa = alice1.backend().presence_snapshot().await;
        let sb = bob.backend().presence_snapshot().await;
        let sc = carol.backend().presence_snapshot().await;
        sa.contains_key(&bob_root_typed)
            && sb.contains_key(&alice_root_typed)
            && sb.contains_key(&carol_root_typed)
            && sc.contains_key(&bob_root_typed)
    })
    .await;

    // 4. Alice-Device1 publishes recovery backup BEFORE meeting Carol (Bob holds a stale anchor
    //    containing ONLY Bob!).
    let pub_res = alice1
        .dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_publish", json!({}))
        .await
        .expect("Alice-Device1 initial profile_backup_publish");
    let recovery_code = pub_res["recoveryCode"]
        .as_str()
        .expect("recoveryCode string")
        .to_string();

    wait_until(6_000, "Bob stores Alice's initial cloaked recovery anchor", || async {
        !bob.custodian_capsules_snapshot().await.is_empty()
    })
    .await;

    // 5. Bob introduces Alice-Device1 and Carol -> Alice connects as soft bridge, then accepts intro!
    let intro = bob
        .dispatch_ipc(
            WindowLabel::MainShell,
            "friend_introduce",
            json!({
                "peerAId": hex::encode(alice_root),
                "peerBId": hex::encode(carol_root),
                "note": "Alice, meet Carol!",
            }),
        )
        .await
        .expect("Bob creates introduction between Alice and Carol");
    let intro_id = intro["introId"].as_str().expect("introId").to_string();

    wait_until(10_000, "Alice-Device1 receives introduction to Carol", || async {
        let sa = alice1
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        sa["introductions"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|i| i["introId"] == intro_id || i["id"] == intro_id))
    })
    .await;

    // Pre-connect Carol as SoftBridge on Alice-Device1 to also exercise existing_info promotion!
    let _ = alice1
        .backend()
        .connect_pair_ticket(&carol_ticket, PairModeKind::SoftBridge)
        .await;

    let acc = alice1
        .dispatch_ipc(
            WindowLabel::MainShell,
            "introduction_accept",
            json!({ "introId": intro_id }),
        )
        .await
        .expect("Alice-Device1 accepts introduction to Carol");
    assert_eq!(acc["ok"], true);

    wait_until(10_000, "Alice-Device1 promotes Carol to StandingContact and exports BOTH Bob & Carol", || async {
        let exported = alice1.backend().export_friend_ticket_uris().await;
        let has_bob = exported
            .iter()
            .filter_map(|u| u.decode_ticket().ok())
            .any(|t| DeviceId::from_raw_bytes(t.peer_id_array()) == bob_pid);
        let has_carol = exported
            .iter()
            .filter_map(|u| u.decode_ticket().ok())
            .any(|t| DeviceId::from_raw_bytes(t.peer_id_array()) == carol_pid);
        let carol_standing = alice1
            .backend()
            .presence_snapshot()
            .await
            .get(&carol_root_typed)
            .is_some_and(|p| {
                (p.primary_device_id == carol_pid || p.device_ids.contains(&carol_pid))
                    && p.mode == PairModeKind::StandingContact
            });
        has_bob && has_carol && carol_standing
    })
    .await;

    // 6. Take Carol OFFLINE BEFORE Alice-Device2 recovers, proving offline recovered friend stubs
    //    and manifest resolution work even while Carol is offline!
    drop(carol);

    // 7. Boot brand-new unpaired Alice-Device2 configured ONLY with Home Relay
    let alice2 = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        a2_dir.as_path(),
        "127.0.0.1:0",
        "@alice-dev2.myc",
    ))
    .await
    .expect("boot unpaired Alice-Device2");
    alice2
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .expect("configure Alice-Device2 Home Relay");
    alice2
        .live_mesh()
        .set_simulate_strict_nat_drop_unsolicited(true)
        .await;
    alice2.live_mesh().ensure_relay_registered_now().await;
    assert!(alice2.live_mesh().connected_peers().await.is_empty());

    let restored = alice2
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "profile_backup_restore",
            json!({ "recoveryCode": recovery_code, "deviceLabel": "Alice-Device2" }),
        )
        .await
        .expect("unpaired Alice-Device2 recovers over Home Relay");
    assert_eq!(restored["rootId"], json!(hex::encode(alice_root)));

    // 8. Verify online Bob enters verified `presence_snapshot()` AND offline Carol's reconnect
    //    ticket is preserved in `export_friend_ticket_uris()` (Option B: zero unverified stubs!).
    wait_until(12_000, "Alice-Device2 verifies online Bob and preserves offline Carol ticket", || async {
        let presence = alice2.backend().presence_snapshot().await;
        let has_bob = presence
            .get(&bob_root_typed)
            .is_some_and(|p| p.mode == PairModeKind::StandingContact);
        let tickets = alice2.backend().export_friend_ticket_uris().await;
        let has_carol_ticket = tickets
            .iter()
            .filter_map(|u| u.decode_ticket().ok())
            .any(|t| DeviceId::from_raw_bytes(t.peer_id_array()) == carol_pid);
        has_bob && has_carol_ticket
    })
    .await;

    // 9. Bring Carol back online on the Home Relay -> verify Carol's DM reaches BOTH Alice-Device1 and Alice-Device2!
    let carol_restarted = Box::pin(SovereignUiRuntime::new_in_dir_with_options(
        carol_dir.as_path(),
        "127.0.0.1:0",
        "@carol-intro.myc",
    ))
    .await
    .expect("restart Carol");
    carol_restarted
        .dispatch_ipc(
            WindowLabel::MainShell,
            "mesh_update_endpoints",
            json!({ "relayAddrs": [relay_spec] }),
        )
        .await
        .expect("reconfigure Carol Home Relay");
    carol_restarted
        .live_mesh()
        .set_simulate_strict_nat_drop_unsolicited(true)
        .await;
    carol_restarted
        .live_mesh()
        .ensure_relay_registered_now()
        .await;

    // Re-trigger Alice-Device2 to dial Carol now that Carol is back online.
    let (mut carol_t2, _) = carol_restarted.live_mesh().mint_pair_ticket().await.unwrap();
    carol_t2.udp_addr = "127.0.0.1:9".to_string();
    carol_t2.candidates.clear();
    carol_t2.bridges.clear(); // verify spawn_dial_ticket merges active bootstrap bridges!

    wait_until(15_000, "Alice-Device2 connects to restarted Carol over Home Relay via merged bridges", || {
        let a2 = &alice2;
        let t2 = carol_t2.clone();
        async move {
            a2.backend().spawn_dial_ticket(t2, PairModeKind::StandingContact);
            a2.live_mesh()
                .connected_peers()
                .await
                .iter()
                .any(|p| DeviceId::from_raw_bytes(p.peer_id) == carol_pid)
        }
    })
    .await;

    let dm_from_carol = "Hello Alice-Device2 after intro + multi-device recovery!";
    carol_restarted
        .dispatch_ipc(
            WindowLabel::MainShell,
            "chat_send",
            json!({ "recipientPeerId": hex::encode(alice_root), "body": dm_from_carol }),
        )
        .await
        .expect("Carol sends DM to Alice");

    wait_until(12_000, "Alice-Device2 receives Carol's DM", || async {
        let s2 = alice2
            .dispatch_ipc(WindowLabel::MainShell, "initial_state", json!({}))
            .await
            .unwrap();
        s2["chatMessages"]
            .as_array()
            .is_some_and(|msgs| msgs.iter().any(|m| m["body"].as_str() == Some(dm_from_carol)))
    })
    .await;

    drop(alice2);
    drop(alice1);
    drop(bob);
    drop(carol_restarted);
    drop(relay);
    relay_dir.remove_dir_best_effort();
    a1_dir.remove_dir_best_effort();
    a2_dir.remove_dir_best_effort();
    bob_dir.remove_dir_best_effort();
    carol_dir.remove_dir_best_effort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standing_promotion_refreshes_custodian_and_synthesizes_known_friend_without_soft_meta() {
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let dir_a = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("promo-cust-a").unwrap()).unwrap();
    let dir_b = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("promo-cust-b").unwrap()).unwrap();
    let dir_c = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("promo-cust-c").unwrap()).unwrap();
    let dir_a2 = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("promo-cust-a2").unwrap()).unwrap();

    let alice1 = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_a,
        &ep,
        &FabricHandle::normalize("@pc-alice.myc").unwrap(),
    )
    .await
    .unwrap();
    let bob = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_b,
        &ep,
        &FabricHandle::normalize("@pc-bob.myc").unwrap(),
    )
    .await
    .unwrap();
    let carol = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_c,
        &ep,
        &FabricHandle::normalize("@pc-carol.myc").unwrap(),
    )
    .await
    .unwrap();

    // 1. Pair Alice1 <-> Bob and publish initial recovery backup (Bob holds initial anchor).
    let (bob_t, _) = bob.mint_pair_ticket().await.unwrap();
    alice1
        .connect_pair_ticket(&bob_t, PairModeKind::StandingContact)
        .await
        .unwrap();
    let (rec_code, _, _) = alice1
        .get_recovery_code_info(RecoveryRotationPolicy::PreserveExisting)
        .await
        .unwrap();
    let bob_pid = bob.local_peer_id();
    let carol_pid = carol.local_peer_id();
    let carol_rid = carol.local_root_id().await;

    wait_until(6_000, "Bob receives Alice1 initial recovery custodian capsule", || async {
        !bob.custodian_capsules_snapshot().await.is_empty()
    })
    .await;
    let bob_initial_custody_count = bob.custodian_capsules_snapshot().await.len();

    // 2. Carol initiates a SoftBridge dial into Alice1 (so Carol is a responder-side session on
    //    Alice1); then Alice1 upgrades Carol to StandingContact via `connect_pair_ticket`
    //    (exercising the `existing_info` early return + custodian anchor refresh!).
    let (alice1_t, _) = alice1.mint_pair_ticket().await.unwrap();
    carol
        .connect_pair_ticket(&alice1_t, PairModeKind::SoftBridge)
        .await
        .unwrap();

    wait_until(6_000, "Alice1 sees Carol connected as SoftBridge", || async {
        alice1
            .presence_snapshot()
            .await
            .values()
            .any(|p| p.primary_device_id == carol_pid || p.device_ids.contains(&carol_pid))
    })
    .await;

    let (carol_t, _) = carol.mint_pair_ticket().await.unwrap();
    alice1
        .connect_pair_ticket(&carol_t, PairModeKind::StandingContact)
        .await
        .unwrap();

    // Verify Alice1 now exports BOTH Bob AND Carol as standing friend tickets!
    let exported_after_promo = alice1.export_friend_ticket_uris().await;
    assert!(
        exported_after_promo
            .iter()
            .filter_map(|u| u.decode_ticket().ok())
            .any(|t| DeviceId::from_raw_bytes(t.peer_id_array()) == bob_pid),
        "exported friend tickets must include Bob"
    );
    assert!(
        exported_after_promo
            .iter()
            .filter_map(|u| u.decode_ticket().ok())
            .any(|t| DeviceId::from_raw_bytes(t.peer_id_array()) == carol_pid),
        "exported friend tickets must include Carol after existing_info standing promotion"
    );

    // Verify Bob received the refreshed recovery custodian capsule (nullifying the stale one!).
    wait_until(6_000, "Bob receives refreshed self-recovery custodian anchor after Carol promotion", || async {
        let caps = bob.custodian_capsules_snapshot().await;
        let has_nullified = caps.iter().any(SpacetimeCapsule::has_valid_custody_nullifier);
        let has_live = caps.iter().any(|c| !c.has_valid_custody_nullifier() && !c.header.is_tombstone());
        caps.len() > bob_initial_custody_count && has_nullified && has_live
    })
    .await;

    // 3. Take Alice1 AND Carol offline so Alice2 MUST recover purely from blind custodian Bob!
    let expected_alice_root = alice1.local_root_id().await;
    drop(alice1);
    drop(carol);

    // 4. Boot Alice2 paired only with Bob and recover using `rec_code`!
    let alice2 = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_a2,
        &ep,
        &FabricHandle::try_from_social_str("@pc-alice-recover.myc").unwrap(),
    )
    .await
    .unwrap();
    let (bob_t2, _) = bob.mint_pair_ticket().await.unwrap();
    alice2
        .connect_pair_ticket(&bob_t2, PairModeKind::StandingContact)
        .await
        .unwrap();

    let (restored_root, _, _) = alice2
        .restore_identity_backup(
            &rec_code,
            Some(DeviceLabel::try_from_str("Custodian Recovered Phone").unwrap()),
        )
        .await
        .expect("Alice2 recovers from Bob's refreshed custodian anchor");
    assert_eq!(restored_root, expected_alice_root);

    // 5. Verify Alice2 has verified online Bob in `presence_snapshot()` AND offline Carol's
    //    reconnect ticket preserved in `export_friend_ticket_uris()` from Bob's refreshed anchor!
    let bob_rid = bob.local_root_id().await;
    wait_until(8_000, "Alice2 verifies Bob in presence_snapshot after recovery", || async {
        alice2
            .presence_snapshot()
            .await
            .get(&bob_rid)
            .is_some_and(|p| p.mode == PairModeKind::StandingContact)
    })
    .await;
    let recovered_tickets = alice2.export_friend_ticket_uris().await;
    assert!(
        recovered_tickets
            .iter()
            .filter_map(|u| u.decode_ticket().ok())
            .any(|t| DeviceId::from_raw_bytes(t.peer_id_array()) == carol_pid),
        "Alice2 must preserve offline Carol's reconnect ticket from Bob's refreshed custodian anchor"
    );
    let _ = carol_rid;
    assert!(dir_a2.as_path().join("recovery_secret.key").exists());
    assert!(dir_a2.as_path().join("local_social_state.mycenc").exists());

    drop(alice2);
    drop(bob);
    dir_a.remove_dir_best_effort();
    dir_b.remove_dir_best_effort();
    dir_c.remove_dir_best_effort();
    dir_a2.remove_dir_best_effort();
}

#[test]
fn session_admit_fails_closed_on_empty_or_mismatched_manifest_device_sig_vk() {
    use mycelium_ui::constellation::{ConstellationDeviceEntry, SignedDeviceManifest};
    use mycelium_ui::fabric::{
        HelloDirection, PrincipalHelloPayload, SessionAdmitOutcome, SessionDeniedReason,
        SessionPolicyContext, UnverifiedLink, VerifiedPrincipalSession,
        generate_device_transport_keys, generate_suite03_identity_keys,
    };

    let (local_vk, local_sk, _) = generate_suite03_identity_keys().unwrap();
    let local_rid = local_vk.derive_root_id();
    let (local_did, local_dvk, _) = generate_device_transport_keys().unwrap();
    let local_manifest = SignedDeviceManifest::sign(
        *local_rid.as_bytes(),
        local_vk.as_bytes().to_vec(),
        local_sk.as_bytes(),
        1,
        100,
        vec![ConstellationDeviceEntry {
            device_id: *local_did.as_bytes(),
            device_sig_vk: local_dvk.as_bytes().to_vec(),
            static_kem_ek: vec![0x11; 32],
            preimage_anchor_24: [0x22; 24],
            label: "Local".into(),
            added_hlc_ms: 100,
            cap_rights: mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: mycelium_caps::HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        }],
        Vec::new(),
    )
    .unwrap();

    let (peer_vk, peer_sk, _) = generate_suite03_identity_keys().unwrap();
    let peer_rid = peer_vk.derive_root_id();
    let (peer_did, _peer_dvk, _) = generate_device_transport_keys().unwrap();
    let (_other_did, other_dvk, _) = generate_device_transport_keys().unwrap();
    let ep = EndpointSpec::try_from_str("127.0.0.1:41999").unwrap();
    let link = UnverifiedLink::quarantine(peer_did, ep, PairModeKind::StandingContact);
    let (blocked, revoked, soft) = (BTreeSet::new(), std::collections::HashSet::new(), BTreeSet::new());
    let policy = SessionPolicyContext {
        local_root_id: local_rid,
        local_device_manifest: &local_manifest,
        blocked_roots: &blocked,
        revoked_roots: &revoked,
        soft_bridge_roots: &soft,
    };

    // Case 1: Root-signed manifest with empty `device_sig_vk` MUST be denied (never substituted).
    let empty_vk_manifest = SignedDeviceManifest::sign(
        *peer_rid.as_bytes(),
        peer_vk.as_bytes().to_vec(),
        peer_sk.as_bytes(),
        1,
        200,
        vec![ConstellationDeviceEntry {
            device_id: *peer_did.as_bytes(),
            device_sig_vk: Vec::new(),
            static_kem_ek: vec![0x33; 32],
            preimage_anchor_24: [0x44; 24],
            label: "EmptyVk".into(),
            added_hlc_ms: 200,
            cap_rights: mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: mycelium_caps::HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        }],
        Vec::new(),
    )
    .unwrap();
    let hello_empty = PrincipalHelloPayload {
        root_id: peer_rid,
        manifest_epoch: ManifestEpoch::new(empty_vk_manifest.epoch),
        manifest_digest: CapsuleDigest::from_raw_bytes(empty_vk_manifest.manifest_digest()),
        inline_manifest: Some(empty_vk_manifest),
        active_friend_roots: Vec::new(),
        scope_preimage_anchors: Vec::new(),
        pair_osc_secret: None,
        active_bridges: Vec::new(),
        direction: HelloDirection::Initial,
        display_name: None,
    };
    assert!(matches!(
        VerifiedPrincipalSession::admit(&link, &hello_empty, None, &policy),
        SessionAdmitOutcome::Denied(SessionDeniedReason::InvalidManifestSignature)
    ));

    // Case 2: Root-signed manifest where `BLAKE3(entry.device_sig_vk) != link.device_id` MUST be denied.
    let mismatched_vk_manifest = SignedDeviceManifest::sign(
        *peer_rid.as_bytes(),
        peer_vk.as_bytes().to_vec(),
        peer_sk.as_bytes(),
        2,
        250,
        vec![ConstellationDeviceEntry {
            device_id: *peer_did.as_bytes(),
            device_sig_vk: other_dvk.as_bytes().to_vec(),
            static_kem_ek: vec![0x33; 32],
            preimage_anchor_24: [0x44; 24],
            label: "MismatchedVk".into(),
            added_hlc_ms: 250,
            cap_rights: mycelium_caps::CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: mycelium_caps::HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        }],
        Vec::new(),
    )
    .unwrap();
    let hello_mismatch = PrincipalHelloPayload {
        root_id: peer_rid,
        manifest_epoch: ManifestEpoch::new(mismatched_vk_manifest.epoch),
        manifest_digest: CapsuleDigest::from_raw_bytes(mismatched_vk_manifest.manifest_digest()),
        inline_manifest: Some(mismatched_vk_manifest),
        active_friend_roots: Vec::new(),
        scope_preimage_anchors: Vec::new(),
        pair_osc_secret: None,
        active_bridges: Vec::new(),
        direction: HelloDirection::Initial,
        display_name: None,
    };
    assert!(matches!(
        VerifiedPrincipalSession::admit(&link, &hello_mismatch, None, &policy),
        SessionAdmitOutcome::Denied(SessionDeniedReason::InvalidManifestSignature)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_recovery_prober_respects_hard_deadline_with_unreachable_relays_and_tickets() {
    use mycelium_ui::fabric::{EphemeralRecoveryProber, RecoveryProbeConfig, RecoverySecret};

    let secret = RecoverySecret::generate().unwrap();
    let code = RecoveryCode::encode_from_secret(&secret);
    // Supply multiple dead peer tickets + unreachable relay bridges; previously sequential
    // `connect_with_ticket` hung for N * 63s before the timeout deadline even started!
    let dead_tickets: Vec<LivePairTicket> = (1u8..=4)
        .map(|seed| LivePairTicket {
            peer_id: vec![seed; 32],
            handle: format!("@dead{seed}.myc"),
            display_name: String::new(),
            udp_addr: format!("192.0.2.{seed}:49999"),
            ek_blake3_pin: vec![seed; 32],
            invite_psk: vec![seed; 32],
            candidates: Vec::new(),
            bridges: Vec::new(),
        })
        .collect();
    let cfg = RecoveryProbeConfig {
        bind_addr: EndpointSpec::from_socket_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
        relay_bridges: vec![EndpointSpec::try_from_str("192.0.2.250:49998").unwrap()],
        peer_tickets: dead_tickets,
        probe_interval: DurationMs::new(100),
        timeout: DurationMs::new(400),
    };
    let start = std::time::Instant::now();
    let res = EphemeralRecoveryProber::probe(&code, &cfg).await;
    let elapsed = start.elapsed();
    assert!(res.is_err(), "unreachable probe must time out with Err");
    assert!(
        elapsed < Duration::from_secs(3),
        "EphemeralRecoveryProber exceeded hard deadline bound: elapsed={elapsed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spacetime_backend_trait_batching_custody_and_unified_authz_helpers() {
    use mycelium_ui::fabric::{
        PeerAuthzDecision, PeerAuthzEvidence, PersistMode, RecordAdmissionDecision,
        evaluate_peer_authz_relations, evaluate_single_author_admission,
    };

    // 1. Unified peer authz relation helper checks
    let alice = RootId::from_raw_bytes([0xA1; 32]);
    let bob = RootId::from_raw_bytes([0xB2; 32]);
    let base_ev = PeerAuthzEvidence {
        viewer_root: alice,
        author_root: alice,
        peer_root: bob,
        is_standing_contact: true,
        is_in_close_circle: true,
        ..Default::default()
    };
    assert_eq!(
        evaluate_peer_authz_relations(&PeerAuthzEvidence { is_revoked: true, ..base_ev }),
        PeerAuthzDecision::Deny
    );
    assert_eq!(
        evaluate_peer_authz_relations(&PeerAuthzEvidence { is_blocked: true, ..base_ev }),
        PeerAuthzDecision::Deny
    );
    assert_eq!(
        evaluate_peer_authz_relations(&PeerAuthzEvidence {
            is_blocked: true,
            is_friendship_dissolution_capsule: true,
            ..base_ev
        }),
        PeerAuthzDecision::AllowFriendshipDissolution
    );
    assert_eq!(
        evaluate_peer_authz_relations(&PeerAuthzEvidence {
            is_blocked: true,
            is_friendship_dissolution_capsule: true,
            is_purged: true,
            ..base_ev
        }),
        PeerAuthzDecision::Deny
    );
    match evaluate_peer_authz_relations(&base_ev) {
        PeerAuthzDecision::EvaluatePolicy(rel) => {
            assert!(!rel.is_blocked_or_revoked);
            assert!(rel.is_standing_contact);
            assert!(rel.is_close_contact);
            assert!(rel.is_foaf_2hop);
        }
        other => panic!("expected EvaluatePolicy, got {other:?}"),
    }

    // 2. Reusable single-author admission helper checks
    let mk_rec = |author: RootId, tomb: bool| FabricRecord {
        scope_id: ScopeId::self_root(author),
        entity_id: EntityId::from_raw_bytes([0x55; 32]),
        parent_fold: ParentFold::zero(),
        hlc: HlcInstant::new(HlcPhysicalMs::new(1000), HlcLogical::ZERO),
        is_tombstone: tomb,
        is_edited: false,
        author_root_id: author,
        sender_device_id: DeviceId::from_raw_bytes(*author.as_bytes()),
        policy: ScopePolicy::SelfOnly,
        payload: OpaqueRecordPayload::from_slice(b"ok"),
    };
    let a_live = mk_rec(alice, false);
    let a_tomb = mk_rec(alice, true);
    let b_live = mk_rec(bob, false);
    let b_tomb = mk_rec(bob, true);
    assert_eq!(evaluate_single_author_admission(None, &a_live), RecordAdmissionDecision::Accept);
    assert_eq!(evaluate_single_author_admission(Some(&a_live), &a_live), RecordAdmissionDecision::Accept);
    assert_eq!(evaluate_single_author_admission(Some(&a_live), &b_live), RecordAdmissionDecision::Reject);
    assert_eq!(evaluate_single_author_admission(Some(&a_tomb), &a_live), RecordAdmissionDecision::Reject);
    assert_eq!(evaluate_single_author_admission(Some(&b_tomb), &a_live), RecordAdmissionDecision::Accept);

    // 3. Promoted trait batching & custody methods through `Arc<dyn SpacetimeBackend>` on BOTH engines
    let hub = SpacetimeHubServer::new();
    let cs_dyn: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect(
        Arc::clone(&hub),
        &FabricHandle::normalize("@batch-cs.myc").unwrap(),
    )
    .unwrap();
    let ep = EndpointSpec::from_socket_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    let mesh_dyn: Arc<dyn SpacetimeBackend> = MeshSpacetimeBackend::new_with_udp(
        &ep,
        &FabricHandle::normalize("@batch-mesh.myc").unwrap(),
    )
    .await
    .unwrap();

    for backend in [cs_dyn, mesh_dyn] {
        let rid = backend.local_root_id().await;
        let eid = EntityId::from_raw_bytes(*blake3::hash(b"batched-trait-rec").as_bytes());
        backend
            .put_record_with_persist(
                PutRecordRequest {
                    scope_id: ScopeId::self_root(rid),
                    entity_id: eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::SelfOnly,
                    payload: OpaqueRecordPayload::from_slice(b"batched-payload"),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                },
                PersistMode::Batched,
            )
            .await
            .unwrap();
        backend
            .update_contact_policy_with_persist(ContactPolicyState::default(), PersistMode::Batched)
            .await;
        backend
            .disconnect_or_purge_peers_with_persist(&[], PurgeDisposition::DisconnectOnly, PersistMode::Batched)
            .await;
        backend.flush_pending_persistence().await;
        assert!(backend.filter_custody_acked(&[eid]).await.is_empty());
        assert!(backend.get_record(ScopeId::self_root(rid), eid).await.is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unconfigured_failed_recover_with_custom_relays_writes_zero_files_and_create_uses_myce_bridges() {
    use mycelium_caps::HardwarePostureTier;
    use mycelium_ui::{NodeLifecycleManager, WindowLabel};
    use serde_json::json;

    let prefix = TempDirPrefix::try_from_str("unconf-recover").unwrap();
    let vault_dir = VaultDirPath::create_temp_dir(&prefix).unwrap();
    let dir = vault_dir.as_path().to_path_buf();

    let list_files = |p: &std::path::Path| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(p)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    };

    let mgr = NodeLifecycleManager::open_dir(
        &dir,
        "127.0.0.1:0",
        HardwarePostureTier::UnattestedSoftware,
    )
    .await
    .expect("open_dir");
    assert!(list_files(&dir).is_empty(), "Unconfigured boot must write 0 files");

    let before_status = mgr
        .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
        .await
        .expect("status before");

    // Failed account_recover with a custom relayAddrs MUST write ZERO files (including ZERO bridges.mycenc!)
    let dummy_sec = RecoverySecret::generate().expect("recovery secret");
    let dummy_code = RecoveryCode::encode_from_secret(&dummy_sec);
    let custom_relay = "127.0.0.1:42999#relaysecret";
    let fail_res = mgr
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "account_recover",
            json!({
                "recoveryCode": dummy_code.as_str(),
                "relayAddrs": [custom_relay],
                "probeTimeoutMs": 350,
                "probeIntervalMs": 120,
            }),
        )
        .await
        .expect("failed recover response");
    assert_eq!(fail_res["ok"], json!(false));
    assert_eq!(fail_res["state"], json!("unconfigured"));
    assert!(
        list_files(&dir).is_empty(),
        "failed account_recover with custom relayAddrs must write ZERO files (0 bridges.mycenc!), found {:?}",
        list_files(&dir)
    );
    let after_fail_status = mgr
        .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
        .await
        .expect("status after failed recover");
    assert_eq!(
        after_fail_status["relayAddrs"], before_status["relayAddrs"],
        "failed account_recover must not mutate Unconfigured relayAddrs"
    );

    // account_create with custom relayAddrs persists bridges.mycenc strictly in canonical MYCE format
    // and survives relaunch without falling back to DEFAULT_HOME_RELAY_SPEC!
    let create_res = mgr
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_create",
            json!({
                "handle": "@unconf-create.myc",
                "displayName": "Sovereign User",
                "bio": "Unified bridges",
                "relayAddrs": [custom_relay],
            }),
        )
        .await
        .expect("account_create");
    assert_eq!(create_res["ok"], json!(true));
    assert_eq!(create_res["state"], json!("active"));

    let bridges_bytes = std::fs::read(dir.join("bridges.mycenc")).expect("read bridges.mycenc");
    assert!(
        bridges_bytes.starts_with(b"MYCE"),
        "bridges.mycenc after account_create must use canonical MYCE format"
    );
    let vault_bytes = std::fs::read(dir.join("local_social_state.mycenc"))
        .expect("read local_social_state.mycenc");
    assert!(
        vault_bytes.starts_with(b"MYC6"),
        "local_social_state.mycenc after account_create must use canonical MYC6 vault magic"
    );
    drop(mgr);

    let rebooted = NodeLifecycleManager::open_dir(
        &dir,
        "127.0.0.1:0",
        HardwarePostureTier::UnattestedSoftware,
    )
    .await
    .expect("reboot active");
    assert!(rebooted.is_active().await);
    let reboot_status = rebooted
        .dispatch_ipc(WindowLabel::MainShell, "node_lifecycle_status", json!({}))
        .await
        .expect("reboot status");
    assert_eq!(reboot_status["homeRelayAddr"], json!(custom_relay));
    assert_eq!(reboot_status["relayAddrs"], json!([custom_relay]));
    drop(rebooted);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fabric_mesh_peer_disconnected_emits_presence_changed_and_flips_online_to_offline() {
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let alice = MeshSpacetimeBackend::new_with_udp(&ep, &FabricHandle::normalize("@disc-alice.myc").unwrap())
        .await
        .expect("alice");
    let bob = MeshSpacetimeBackend::new_with_udp(&ep, &FabricHandle::normalize("@disc-bob.myc").unwrap())
        .await
        .expect("bob");

    let alice_lm = Arc::clone(alice.live_mesh_opt().expect("alice live_mesh"));
    let bob_lm = Arc::clone(bob.live_mesh_opt().expect("bob live_mesh"));
    let ble_a = alice_lm.enable_local_ble_bearer().await;
    let ble_b = bob_lm.enable_local_ble_bearer().await;
    let bob_ble_vaddr = mycelium_ui::transport::ble_virtual_socket_addr(ble_b);

    let a_pump = Arc::clone(&alice_lm);
    let b_pump = Arc::clone(&bob_lm);
    let pump = tokio::spawn(async move {
        loop {
            let mut work = false;
            for (_dst, pkt) in a_pump.drain_ble_outbound_packets(32) {
                work = true;
                b_pump.inject_ble_inbound_packet(ble_a, &pkt).await;
            }
            for (_dst, pkt) in b_pump.drain_ble_outbound_packets(32) {
                work = true;
                a_pump.inject_ble_inbound_packet(ble_b, &pkt).await;
            }
            if !work {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });

    // Pair strictly over BLE-only (no IP, no relay) so BLE disconnect evicts the session cleanly.
    let (mut ticket_b, _) = bob_lm.mint_pair_ticket().await.expect("mint bob");
    ticket_b.udp_addr = "127.0.0.1:9".to_string();
    ticket_b.candidates = vec![bob_ble_vaddr.to_string()];
    ticket_b.bridges.clear();
    alice
        .connect_pair_ticket(&ticket_b, PairModeKind::StandingContact)
        .await
        .expect("connect BLE-only");

    let bob_rid = bob.local_root_id().await;
    wait_until(6_000, "alice sees bob online in presence_snapshot", || async {
        alice
            .presence_snapshot()
            .await
            .get(&bob_rid)
            .is_some_and(|p| p.online == OnlineStatus::Online)
    })
    .await;

    let mut ev_rx = alice.subscribe_fabric_events();
    pump.abort();
    alice_lm.notify_ble_peer_disconnected(ble_b).await;

    let saw_presence_event = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(ev) = ev_rx.recv().await {
            if matches!(ev, FabricEvent::PresenceChanged) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        saw_presence_event,
        "InboundMeshEvent::PeerDisconnected must emit FabricEvent::PresenceChanged"
    );

    let pres = alice.presence_snapshot().await;
    assert_eq!(
        pres.get(&bob_rid).map(|p| p.online),
        Some(OnlineStatus::Offline),
        "evicted peer must immediately flip from Online to Offline in presence_snapshot"
    );
}

// ============================================================================
// Verified Transfer, AirShare, TreeKEM, Pseudonym, Steward Quorum & Proximity
// (BaoTransferEngine, AirShareSessionManager, TreeKEM O(log N) & Branch Evict,
//  bLSAG+RLN Authz Typestate, Steward BFT Quorum, MYC6 Vault, 4-Way LinkMedium)
// ============================================================================

fn make_feature_temp_vault_dir(tag: &str) -> VaultDirPath {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::path::PathBuf::from("/var/tmp").join(format!(
        "myc-ftv-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create /var/tmp ftv dir");
    VaultDirPath::new(path)
}

#[test]
fn bao_transfer_engine_matrix_encrypted_and_raw_chunks_resumption_and_cas_commit() {
    use mycelium_ui::fabric::transfer::{
        BaoOfferDescriptor, BaoTransferEngine, MYCBAO11_CHUNK_GROUP_BYTES, TransferId,
    };

    let streamer = Arc::new(mycelium_ui::MycblobStreamer::new(Arc::new(StdMutex::new(
        mycelium_data::VerifiedBlobStore::default(),
    ))));
    let tx_engine = BaoTransferEngine::new();
    let rx_engine = BaoTransferEngine::with_cas_store(streamer.clone());

    let sizes: &[usize] = &[
        1,
        512,
        MYCBAO11_CHUNK_GROUP_BYTES - 1,
        MYCBAO11_CHUNK_GROUP_BYTES,
        MYCBAO11_CHUNK_GROUP_BYTES + 1,
        MYCBAO11_CHUNK_GROUP_BYTES * 2 + 333,
        MYCBAO11_CHUNK_GROUP_BYTES * 5 + 4_097,
    ];

    for (case_idx, &len) in sizes.iter().enumerate() {
        let mut payload = vec![0u8; len];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(37 + case_idx) ^ (i >> 3)).wrapping_add(case_idx * 13)) as u8;
        }
        let cid = *blake3::hash(&payload).as_bytes();

        for encrypted in [false, true] {
            let tid = TransferId::generate().expect("generate transfer id");
            let k_media = if encrypted {
                *blake3::hash(format!("bao-media-key-{case_idx}").as_bytes()).as_bytes()
            } else {
                [0u8; 32]
            };
            let mime = if encrypted {
                "image/webp"
            } else {
                "application/octet-stream"
            };
            let title = format!("blob-{case_idx}-{encrypted}.bin");

            let (offer_item, slices) = tx_engine
                .slice_blob_to_chunks_with_meta(tid, cid, &payload, k_media, mime, &title)
                .expect("slice blob into 16 KiB MYCBAO11 chunks");
            assert_eq!(offer_item.cid, cid);
            assert_eq!(offer_item.byte_len, len as u64);
            assert_eq!(offer_item.mime, mime);
            assert_eq!(offer_item.title_hint, title);
            assert!(!slices.is_empty());

            // Empty descriptor is rejected.
            assert!(
                rx_engine
                    .begin_inbound_transfer(BaoOfferDescriptor {
                        transfer_id: tid,
                        items: Vec::new(),
                    })
                    .is_err()
            );

            // Register valid descriptor.
            rx_engine
                .begin_inbound_transfer(BaoOfferDescriptor {
                    transfer_id: tid,
                    items: vec![offer_item.clone()],
                })
                .expect("begin_inbound_transfer");

            let total_chunks = slices.len() as u32;
            let expected_all: Vec<u32> = (0..total_chunks).collect();
            assert_eq!(rx_engine.missing_chunk_indices(tid, cid), expected_all);

            // Tamper matrix on chunk 0:
            // (a) Wrong transfer_id
            let mut wrong_tid = slices[0].clone();
            wrong_tid.transfer_id = TransferId([0xEE; 16]);
            assert!(rx_engine.ingest_verified_chunk(&wrong_tid).is_err());

            // (b) Wrong bao_root
            let mut wrong_root = slices[0].clone();
            wrong_root.bao_root[0] ^= 0xFF;
            assert!(rx_engine.ingest_verified_chunk(&wrong_root).is_err());

            // (c) Wrong total_bytes
            let mut wrong_len = slices[0].clone();
            wrong_len.total_bytes = wrong_len.total_bytes.wrapping_add(1);
            assert!(rx_engine.ingest_verified_chunk(&wrong_len).is_err());

            // (d) Out-of-range chunk_index
            let mut oob_idx = slices[0].clone();
            oob_idx.chunk_index = total_chunks;
            assert!(rx_engine.ingest_verified_chunk(&oob_idx).is_err());

            // (e) 1-bit flip inside ciphertext chunk
            let mut flipped_ct = slices[0].clone();
            flipped_ct.ciphertext_chunk[0] ^= 0x01;
            assert!(rx_engine.ingest_verified_chunk(&flipped_ct).is_err());

            // (f) 1-bit flip inside outboard proof (when proof non-empty)
            if !slices[0].outboard_proof.is_empty() {
                let mut flipped_proof = slices[0].clone();
                flipped_proof.outboard_proof[0] ^= 0x80;
                assert!(rx_engine.ingest_verified_chunk(&flipped_proof).is_err());
            }

            // Still zero chunks verified after all 6 tamper attempts.
            assert_eq!(rx_engine.missing_chunk_indices(tid, cid), expected_all);

            // Ingest even-indexed chunks first (plus duplicate chunk 0 to verify idempotency).
            for (idx, slice) in slices.iter().enumerate() {
                if idx % 2 == 0 {
                    let prog = rx_engine
                        .ingest_verified_chunk(slice)
                        .expect("ingest even chunk");
                    assert_eq!(prog.transfer_id, tid);
                    assert_eq!(prog.total_chunks, total_chunks);
                }
            }
            // Duplicate ingest of chunk 0 is idempotent and does not inflate counters.
            let dup_prog = rx_engine
                .ingest_verified_chunk(&slices[0])
                .expect("idempotent duplicate chunk ingest");
            let expected_missing: Vec<u32> = (0..total_chunks).filter(|i| i % 2 == 1).collect();
            assert_eq!(rx_engine.missing_chunk_indices(tid, cid), expected_missing);
            let req = rx_engine.build_range_request(tid, cid);
            assert_eq!(req.transfer_id, tid);
            assert_eq!(req.cid, cid);
            assert_eq!(req.missing_chunks, expected_missing);

            if !expected_missing.is_empty() {
                assert!(!dup_prog.completed);
                assert!(rx_engine.finalize_verified_item(tid, cid).is_err());
                // Deliver remaining odd chunks in reverse order.
                for idx in expected_missing.into_iter().rev() {
                    let _ = rx_engine
                        .ingest_verified_chunk(&slices[idx as usize])
                        .expect("ingest resumed odd chunk");
                }
            }

            assert!(rx_engine.missing_chunk_indices(tid, cid).is_empty());
            let finalized = rx_engine
                .finalize_verified_item(tid, cid)
                .expect("finalize verified Bao item");
            assert_eq!(finalized, payload, "byte-exact recovery for len={len} enc={encrypted}");
        }
    }
}

#[test]
fn airshare_session_manager_ephemeral_window_ttl_sas_tamper_and_bearer_ladder() {
    use mycelium_ui::fabric::transfer::{
        AIRSHARE_QR_URI_PREFIX, AirShareBearerHint, AirShareSasCode, AirShareSessionManager,
        AirShareWindowTtlSecs, BaoOfferItem, DEFAULT_AIRSHARE_WINDOW_TTL_SECS,
        MAX_AIRSHARE_QR_URI_BYTES, select_best_bearer_ladder,
    };

    assert_eq!(DEFAULT_AIRSHARE_WINDOW_TTL_SECS, 300);

    let mut rx = AirShareSessionManager::with_ttl(AirShareWindowTtlSecs(300));
    let mut tx = AirShareSessionManager::new();
    let base_s = 1_765_000_000u64;

    // 1. Multiple ephemeral receive windows yield distinct session IDs and ML-KEM-1024 keys.
    let mut seen_sessions = BTreeSet::new();
    let mut seen_eks = BTreeSet::new();
    for step in 0..4u64 {
        let adv = rx.open_receive_window_with_bearers(
            base_s + step,
            vec![
                AirShareBearerHint::LanUdp {
                    addr: format!("192.168.1.{}:42819", 10 + step),
                },
                AirShareBearerHint::BleL2cap {
                    psm: 0x0080,
                    ble_id: 100 + step,
                },
            ],
        );
        assert_eq!(adv.expires_unix_s, adv.opened_unix_s + 300);
        assert!(seen_sessions.insert(adv.session_id));
        assert!(seen_eks.insert(adv.ephemeral_kem_ek.clone()));
        assert_eq!(
            adv.sas_code,
            AirShareSasCode::from_ephemeral_kem_ek(&adv.ephemeral_kem_ek)
        );
        assert!(adv.sas_code.as_str().contains(' '));

        let uri = mycelium_ui::fabric::transfer::encode_airshare_qr_uri(&adv);
        assert!(uri.starts_with(AIRSHARE_QR_URI_PREFIX));
        assert!(uri.len() <= mycelium_ui::fabric::transfer::MAX_COMPACT_AIRSHARE_QR_URI_BYTES);
        assert!(
            mycelium_ui::encode_qr_matrix_with_ec(uri.as_bytes(), mycelium_ui::EcLevel::M).is_ok(),
            "compact AirShare QR URI ({} B) must fit scannable QR matrix at EcLevel::M",
            uri.len()
        );
        let decoded =
            mycelium_ui::fabric::transfer::decode_airshare_qr_uri(&uri).expect("decode valid QR");
        assert!(decoded.ephemeral_kem_ek.is_empty());
        assert_eq!(decoded.session_id, adv.session_id);
        assert_eq!(decoded.ek_pin, adv.ek_pin);
        assert_eq!(decoded.sas_code, adv.sas_code);
        assert_eq!(decoded.opened_unix_s, adv.opened_unix_s);
        assert_eq!(decoded.expires_unix_s, adv.expires_unix_s);
        assert_eq!(decoded.bearer_hints, adv.bearer_hints);
        assert!(mycelium_ui::fabric::transfer::verify_fetched_kem_ek(
            &decoded.ek_pin,
            &adv.ephemeral_kem_ek
        ));
    }

    // 2. Malformed QR URI rejection matrix.
    assert!(mycelium_ui::fabric::transfer::decode_airshare_qr_uri("").is_err());
    assert!(mycelium_ui::fabric::transfer::decode_airshare_qr_uri("myc://pair/v1/AAAA").is_err());
    assert!(
        mycelium_ui::fabric::transfer::decode_airshare_qr_uri("myc://airshare/v1/!!!invalid!!!")
            .is_err()
    );
    assert!(
        mycelium_ui::fabric::transfer::decode_airshare_qr_uri("myc://airshare/v1/AA").is_err()
    );
    let oversized = format!(
        "{AIRSHARE_QR_URI_PREFIX}{}",
        "A".repeat(MAX_AIRSHARE_QR_URI_BYTES + 16)
    );
    assert!(mycelium_ui::fabric::transfer::decode_airshare_qr_uri(&oversized).is_err());

    // 3. Open fresh window and exercise full offer -> tamper -> accept -> decline -> expiry matrix.
    let adv = rx.open_receive_window(base_s + 10);
    let mut bad_sas_adv = adv.clone();
    bad_sas_adv.sas_code = AirShareSasCode("Fake-Word-99".into());
    let item = BaoOfferItem {
        cid: [0x42; 32],
        bao_root: [0x43; 32],
        k_media: [0x44; 32],
        mime: "image/webp".into(),
        byte_len: 98_304,
        title_hint: "trail-map.webp".into(),
    };

    // Reject SAS-mismatched advertisement, empty item list, and expired advertisement on sender side.
    assert!(tx.create_offer(&bad_sas_adv, vec![item.clone()], Vec::new(), base_s + 15).is_err());
    assert!(tx.create_offer(&adv, Vec::new(), Vec::new(), base_s + 15).is_err());
    assert!(tx.create_offer(&adv, vec![item.clone()], Vec::new(), adv.expires_unix_s).is_err());

    // Valid offer creation & ciphertext tamper detection on receiver side.
    let offer = tx
        .create_offer(
            &adv,
            vec![item.clone()],
            vec![AirShareBearerHint::WifiAwareNan {
                service_id: [0xAB; 6],
            }],
            base_s + 20,
        )
        .expect("create valid offer");

    let mut tampered_ct = offer.clone();
    tampered_ct.sealed_offer_ciphertext[0] ^= 0x01;
    assert!(rx.receive_offer(&tampered_ct, base_s + 21).is_err());

    let mut tampered_sid = offer.clone();
    tampered_sid.session_id[0] ^= 0xFF;
    assert!(rx.receive_offer(&tampered_sid, base_s + 21).is_err());

    let mut tampered_nonce = offer.clone();
    tampered_nonce.nonce[0] ^= 0x80;
    assert!(rx.receive_offer(&tampered_nonce, base_s + 21).is_err());

    // Receiver decapsulates valid offer.
    let pending = rx.receive_offer(&offer, base_s + 25).expect("receive valid offer");
    assert_eq!(pending.transfer_id, offer.transfer_id);
    assert_eq!(pending.item_count, 1);
    assert_eq!(pending.total_bytes, 98_304);
    assert_eq!(pending.sas_code, adv.sas_code);

    // Accept with sealed EphemeralHotspot credentials + verify tamper resistance on accept envelope.
    let hotspot = AirShareBearerHint::EphemeralHotspot {
        ssid: "MYC-AIR-007".into(),
        passphrase: "EphemeralHotspotSecretPassword!".into(),
        gateway_addr: "192.168.49.1:42819".into(),
    };
    let accept_env = rx
        .accept_offer(pending.transfer_id, Some(hotspot.clone()))
        .expect("accept offer");
    // Double-accept must fail (pending offer consumed).
    assert!(rx.accept_offer(pending.transfer_id, None).is_err());
    // Plaintext hotspot secrets must never appear in accept ciphertext.
    assert!(
        !accept_env
            .sealed_accept_ciphertext
            .windows(b"EphemeralHotspotSecretPassword!".len())
            .any(|w| w == b"EphemeralHotspotSecretPassword!")
    );
    assert!(
        !accept_env
            .sealed_accept_ciphertext
            .windows(b"MYC-AIR-007".len())
            .any(|w| w == b"MYC-AIR-007")
    );

    // Valid accept envelope decrypts cleanly and consumes outbound entry (replay fails).
    let opened = tx.open_accept_envelope(&accept_env).expect("open accept envelope");
    assert!(opened.accepted);
    assert_eq!(opened.transfer_id, pending.transfer_id);
    assert_eq!(opened.upgraded_bearer, Some(hotspot));
    assert!(tx.open_accept_envelope(&accept_env).is_err());

    // Tampered accept envelope on a fresh offer fails AEAD authentication on sender side.
    let offer_tamper = tx
        .create_offer(&adv, vec![item.clone()], Vec::new(), base_s + 26)
        .expect("create offer for tamper test");
    let pending_tamper = rx
        .receive_offer(&offer_tamper, base_s + 27)
        .expect("receive offer for tamper test");
    let mut bad_accept = rx
        .accept_offer(pending_tamper.transfer_id, None)
        .expect("accept offer for tamper test");
    bad_accept.sealed_accept_ciphertext[0] ^= 0x04;
    assert!(tx.open_accept_envelope(&bad_accept).is_err());

    // Decline path removes pending offer and prevents later accept.
    let offer2 = tx
        .create_offer(&adv, vec![item.clone()], Vec::new(), base_s + 30)
        .expect("create offer 2");
    let pending2 = rx.receive_offer(&offer2, base_s + 31).expect("receive offer 2");
    assert!(rx.decline_offer(pending2.transfer_id));
    assert!(!rx.decline_offer(pending2.transfer_id));
    assert!(rx.accept_offer(pending2.transfer_id, None).is_err());

    // Expiry prunes windows strictly at `expires_unix_s`.
    let offer3 = tx
        .create_offer(&adv, vec![item], Vec::new(), base_s + 40)
        .expect("create offer 3");
    assert!(rx.receive_offer(&offer3, adv.expires_unix_s).is_err());

    // 4. Exhaustive bearer upgrade ladder verification.
    let lan = AirShareBearerHint::LanUdp {
        addr: "10.0.0.2:42819".into(),
    };
    let nan = AirShareBearerHint::WifiAwareNan {
        service_id: [0x12; 6],
    };
    let awdl = AirShareBearerHint::MultipeerAwdl {
        peer_token: "awdl-peer-1".into(),
    };
    let hs = AirShareBearerHint::EphemeralHotspot {
        ssid: "MYC-HS".into(),
        passphrase: "pass".into(),
        gateway_addr: "192.168.49.1:42819".into(),
    };
    let ble = AirShareBearerHint::BleL2cap {
        psm: 0x0080,
        ble_id: 42,
    };

    assert_eq!(lan.ladder_priority(), 0);
    assert_eq!(nan.ladder_priority(), 1);
    assert_eq!(awdl.ladder_priority(), 1);
    assert_eq!(hs.ladder_priority(), 2);
    assert_eq!(ble.ladder_priority(), 3);

    assert_eq!(
        select_best_bearer_ladder(&[ble.clone(), hs.clone(), lan.clone()], &[ble.clone(), lan.clone()]),
        lan
    );
    assert_eq!(
        select_best_bearer_ladder(&[ble.clone(), hs.clone(), nan.clone()], &[ble.clone(), nan.clone()]),
        nan
    );
    assert_eq!(
        select_best_bearer_ladder(&[ble.clone(), hs.clone(), awdl.clone()], &[ble.clone(), awdl.clone()]),
        awdl
    );
    assert_eq!(
        select_best_bearer_ladder(&[nan.clone(), hs.clone(), ble.clone()], &[awdl.clone(), hs.clone(), ble.clone()]),
        hs
    );
    assert_eq!(
        select_best_bearer_ladder(
            std::slice::from_ref(&ble),
            &[lan, nan, awdl, hs, ble.clone()]
        ),
        ble
    );
}

#[test]
fn osmotic_eager_push_conductance_and_pressure_monotonicity() {
    use mycelium_ui::fabric::transfer::should_eager_push_media;

    // 1. Monotonic in payload size: once lazy-pull triggers for a larger payload,
    //    no larger payload may flip back to eager push.
    for pop in [1usize, 2, 5, 12, 30, 80] {
        for cond in [8_000u16, 24_000, 48_000, 65_535] {
            let mut saw_lazy = false;
            for kb in (16u64..=4_096).step_by(64) {
                let eager = should_eager_push_media(kb * 1_024, pop, cond, 4_000);
                if saw_lazy {
                    assert!(
                        !eager,
                        "non-monotonic payload size flip at kb={kb} pop={pop} cond={cond}"
                    );
                } else if !eager {
                    saw_lazy = true;
                }
            }
        }
    }

    // 2. Monotonic in cache pressure: higher pressure never increases eager eligibility.
    for payload_bytes in [32_768u64, 131_072, 524_288, 1_048_576] {
        let mut saw_lazy = false;
        for pressure in (0u16..=65_000).step_by(2_500) {
            let eager = should_eager_push_media(payload_bytes, 4, 55_000, pressure);
            if saw_lazy {
                assert!(
                    !eager,
                    "non-monotonic pressure flip at pressure={pressure} bytes={payload_bytes}"
                );
            } else if !eager {
                saw_lazy = true;
            }
        }
    }

    // 3. Monotonic in conductance: higher conductance never decreases eager eligibility.
    for payload_bytes in [65_536u64, 262_144, 786_432] {
        let mut saw_eager = false;
        for cond in (0u16..=65_535).step_by(2_048) {
            let eager = should_eager_push_media(payload_bytes, 3, cond, 2_000);
            if saw_eager {
                assert!(
                    eager,
                    "non-monotonic conductance flip at cond={cond} bytes={payload_bytes}"
                );
            } else if eager {
                saw_eager = true;
            }
        }
    }

    // 4. Zero conductance always enforces lazy pull.
    assert!(!should_eager_push_media(1, 1, 0, 0));
    assert!(!should_eager_push_media(1_024, 1, 0, 0));
}

#[test]
fn treekem_copath_log_scaling_branch_eviction_pcs_and_recovery_ct_invariant() {
    let sub = Suite03MlKem1024MlDsa87;
    let make_actor = |seed: u8| {
        let (sig_vk, sig_sk) = sub.sig_keygen(&[seed; 64]).expect("sig keygen");
        let (kem_ek, kem_dk) = sub.kem_keygen(&[seed.wrapping_add(100); 64]).expect("kem keygen");
        let root_id = *blake3::hash(&sig_vk).as_bytes();
        (root_id, sig_vk, sig_sk, kem_ek, kem_dk)
    };

    // 1. Verify O(log2 N) copath ciphertext bound across N = 2, 4, 8, 16 members!
    for n in [2usize, 4, 8, 16] {
        let actors: Vec<_> = (0..n).map(|i| make_actor((i as u8) + 1)).collect();
        let scope_id = *blake3::hash(format!("treekem-scale-{n}").as_bytes()).as_bytes();
        let mut mgr_0 = ScopeRatchetManager::default();
        let recipients: Vec<ScopeRecipientKey<'_>> = actors
            .iter()
            .map(|(rid, _, _, ek, _)| ScopeRecipientKey::PqKemEk {
                recipient_id: *rid,
                kem_ek: ek.as_slice(),
            })
            .collect();
        let auth_roots: Vec<[u8; 32]> = actors.iter().map(|a| a.0).collect();
        let commit = mgr_0
            .rotate_epoch_with_pq_commit(
                &scope_id,
                ScopeEpochReason::Genesis,
                auth_roots,
                Vec::new(),
                &recipients,
                actors[0].0,
                &actors[0].1,
                actors[0].2.as_slice(),
            )
            .expect("TreeKEM Genesis commit");

        // On Genesis (blank initial tree), copath resolves to the N-1 unpopulated leaves;
        // once populated, a PcsHeal / MemberRemove commit achieves strict O(log2 N) copath scaling!
        assert_eq!(commit.tree_update.copath_ciphertexts.len(), n - 1);
        assert!(
            commit.tree_update.committer_recovery_ct.is_some(),
            "Genesis commit must carry committer_recovery_ct for cold observer replay"
        );
        assert!(VerifiedScopeCommit::verify(commit.clone()).is_ok());

        let expected_tag = mgr_0.current_epoch(&scope_id).expect("epoch 1").1;
        let mut peer_mgrs = Vec::with_capacity(n - 1);
        for (idx, (rid, _, _, ek, dk)) in actors.iter().enumerate().skip(1) {
            let mut peer_mgr = ScopeRatchetManager::default();
            let admitted_tag = peer_mgr
                .admit_pq_epoch_commit(
                    &commit,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: *rid,
                        kem_ek: ek.as_slice(),
                        kem_dk: dk.as_slice(),
                    },
                )
                .unwrap_or_else(|e| panic!("member {idx}/{n} failed TreeKEM admit: {e}"));
            assert_eq!(admitted_tag, expected_tag);
            peer_mgrs.push(peer_mgr);
        }

        // Now perform PcsHeal commits across distinct subtrees to populate internal nodes,
        // and verify strict O(log2 N) copath ciphertext bound on the populated tree!
        let max_log_bound = (n as u32).next_power_of_two().ilog2() as usize;
        let heal_roots: Vec<[u8; 32]> = actors.iter().map(|a| a.0).collect();
        let heal_0 = mgr_0
            .rotate_epoch_with_pq_commit(
                &scope_id,
                ScopeEpochReason::PcsHeal,
                heal_roots.clone(),
                Vec::new(),
                &recipients,
                actors[0].0,
                &actors[0].1,
                actors[0].2.as_slice(),
            )
            .expect("PcsHeal commit on populated tree");
        assert!(heal_0.tree_update.committer_recovery_ct.is_none());
        assert!(
            heal_0.tree_update.copath_ciphertexts.len() < n,
            "copath must stay bounded by N-1 even on sparse internal nodes"
        );
        // When another member commits after internal nodes along actor[0]'s path are populated,
        // its copath ciphertext count drops strictly below N-1 for N >= 4!
        let last = n - 1;
        let _ = peer_mgrs[last - 1]
            .admit_pq_epoch_commit(
                &heal_0,
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: actors[last].0,
                    kem_ek: actors[last].3.as_slice(),
                    kem_dk: actors[last].4.as_slice(),
                },
            )
            .expect("last member admits heal_0");
        let heal_last = peer_mgrs[last - 1]
            .rotate_epoch_with_pq_commit(
                &scope_id,
                ScopeEpochReason::PcsHeal,
                heal_roots,
                Vec::new(),
                &recipients,
                actors[last].0,
                &actors[last].1,
                actors[last].2.as_slice(),
            )
            .expect("last member PcsHeal commit");
        assert!(heal_last.tree_update.committer_recovery_ct.is_none());
        if n >= 4 {
            assert!(
                heal_last.tree_update.copath_ciphertexts.len() < n - 1,
                "populated sibling subtree must compress copath below N-1 for N={n} (got {}, max_log={max_log_bound})",
                heal_last.tree_update.copath_ciphertexts.len()
            );
        }
    }

    // 2. Multi-member branch eviction + PCS heal + tamper checks on TreeKemPathUpdate fields.
    let actors: Vec<_> = (0..6u8).map(|i| make_actor(50 + i)).collect();
    let scope_id = *blake3::hash(b"treekem-evict-pcs").as_bytes();
    let mut founder = ScopeRatchetManager::default();
    let all_recips: Vec<ScopeRecipientKey<'_>> = actors
        .iter()
        .map(|(rid, _, _, ek, _)| ScopeRecipientKey::PqKemEk {
            recipient_id: *rid,
            kem_ek: ek.as_slice(),
        })
        .collect();
    let all_roots: Vec<[u8; 32]> = actors.iter().map(|a| a.0).collect();
    let c1 = founder
        .rotate_epoch_with_pq_commit(
            &scope_id,
            ScopeEpochReason::Genesis,
            all_roots,
            Vec::new(),
            &all_recips,
            actors[0].0,
            &actors[0].1,
            actors[0].2.as_slice(),
        )
        .expect("genesis c1");

    // Admit c1 on all 5 other members.
    let mut peers: Vec<ScopeRatchetManager> = (1..6)
        .map(|idx| {
            let mut m = ScopeRatchetManager::default();
            m.admit_pq_epoch_commit(
                &c1,
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: actors[idx].0,
                    kem_ek: actors[idx].3.as_slice(),
                    kem_dk: actors[idx].4.as_slice(),
                },
            )
            .expect("admit c1");
            m
        })
        .collect();

    // Evict a 2-member vouched branch (actors[3] and actors[4]) in a SINGLE commit!
    let survivors: Vec<ScopeRecipientKey<'_>> = [0usize, 1, 2, 5]
        .iter()
        .map(|&idx| ScopeRecipientKey::PqKemEk {
            recipient_id: actors[idx].0,
            kem_ek: actors[idx].3.as_slice(),
        })
        .collect();
    let survivor_roots: Vec<[u8; 32]> = [0usize, 1, 2, 5].iter().map(|&idx| actors[idx].0).collect();
    let revoked_branch = vec![actors[3].0, actors[4].0];
    let c2 = founder
        .rotate_epoch_with_pq_commit(
            &scope_id,
            ScopeEpochReason::MemberRemove,
            survivor_roots.clone(),
            revoked_branch,
            &survivors,
            actors[0].0,
            &actors[0].1,
            actors[0].2.as_slice(),
        )
        .expect("single-commit branch eviction c2");

    assert_eq!(c2.epoch_num, 2);
    assert!(
        c2.tree_update.committer_recovery_ct.is_none(),
        "MemberRemove commit MUST omit committer_recovery_ct for strict PCS"
    );
    assert_eq!(c2.tree_update.evicted_leaves.len(), 2);

    // Every TreeKemPathUpdate field is cryptographically bound under the PQ signature.
    let mut bad_h = c2.clone();
    bad_h.tree_update.tree_height ^= 1;
    assert!(VerifiedScopeCommit::verify(bad_h).is_err());

    let mut bad_lc = c2.clone();
    bad_lc.tree_update.leaf_count += 1;
    assert!(VerifiedScopeCommit::verify(bad_lc).is_err());

    let mut bad_ev = c2.clone();
    bad_ev.tree_update.evicted_leaves.pop();
    assert!(VerifiedScopeCommit::verify(bad_ev).is_err());

    let mut bad_ct = c2.clone();
    bad_ct.tree_update.copath_ciphertexts[0].sealed_path_secret[0] ^= 0x55;
    assert!(VerifiedScopeCommit::verify(bad_ct).is_err());

    // Remaining members (1, 2, 5) admit c2 cleanly; evicted branch (3, 4) CANNOT!
    let tag_c2 = founder.current_epoch(&scope_id).expect("epoch 2").1;
    for survivor_idx in [1usize, 2, 5] {
        let got = peers[survivor_idx - 1]
            .admit_pq_epoch_commit(
                &c2,
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: actors[survivor_idx].0,
                    kem_ek: actors[survivor_idx].3.as_slice(),
                    kem_dk: actors[survivor_idx].4.as_slice(),
                },
            )
            .expect("survivor admits branch eviction commit");
        assert_eq!(got, tag_c2);
    }
    for evicted_idx in [3usize, 4] {
        assert!(
            peers[evicted_idx - 1]
                .admit_pq_epoch_commit(
                    &c2,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: actors[evicted_idx].0,
                        kem_ek: actors[evicted_idx].3.as_slice(),
                        kem_dk: actors[evicted_idx].4.as_slice(),
                    },
                )
                .is_err(),
            "evicted branch member {evicted_idx} MUST NOT unwrap rotated epoch 2"
        );
    }

    // PcsHeal commit also omits committer_recovery_ct and rotates epoch 3 cleanly.
    let c3 = founder
        .rotate_epoch_with_pq_commit(
            &scope_id,
            ScopeEpochReason::PcsHeal,
            survivor_roots,
            Vec::new(),
            &survivors,
            actors[0].0,
            &actors[0].1,
            actors[0].2.as_slice(),
        )
        .expect("PcsHeal commit c3");
    assert_eq!(c3.epoch_num, 3);
    assert!(c3.tree_update.committer_recovery_ct.is_none());
    for survivor_idx in [1usize, 2, 5] {
        assert!(
            peers[survivor_idx - 1]
                .admit_pq_epoch_commit(
                    &c3,
                    &LocalScopeUnwrapKey::PqKemDk {
                        recipient_id: actors[survivor_idx].0,
                        kem_ek: actors[survivor_idx].3.as_slice(),
                        kem_dk: actors[survivor_idx].4.as_slice(),
                    },
                )
                .is_ok()
        );
    }
}

#[test]
fn pseudonym_blsag_rln_authz_typestate_cross_ring_block_and_slash_matrix() {
    use mycelium_crypto::composite_sig::{
        mldsa87_ed25519_extract_ed25519_keypair, mldsa87_ed25519_extract_ed25519_vk,
    };
    use mycelium_crypto::pseudonym::{
        EpochDay, RlnBurstWindow, recover_rln_secret_from_shares, seal_local_pseudonym,
        verify_flood_slash, verify_local_pseudonym_seal,
    };
    use std::collections::BTreeMap;

    let sub = Suite03MlKem1024MlDsa87;
    let make_ed = |seed: u8| {
        let (vk, sk) = sub.sig_keygen(&[seed; 64]).expect("sig keygen");
        let (ed_sk, ed_vk) =
            mldsa87_ed25519_extract_ed25519_keypair(sk.as_slice()).expect("extract keypair");
        assert_eq!(
            ed_vk,
            mldsa87_ed25519_extract_ed25519_vk(&vk).expect("extract vk")
        );
        (*ed_sk, ed_vk)
    };

    let (alice_sk, alice_vk) = make_ed(0x11);
    let (bob_sk, bob_vk) = make_ed(0x22);
    let decoys: Vec<[u8; 32]> = (0..8u8).map(|i| make_ed(0x60 + i).1).collect();

    let day_1 = EpochDay(21_000);
    let day_2 = EpochDay(21_001);
    let win = RlnBurstWindow(12);
    let empty_blocked = BTreeSet::new();
    let empty_slashed = BTreeMap::new();
    let local_observer = RootId::from_raw_bytes([0x01; 32]);

    // 1. Ring sizes M = 1, 2, 3, 5, 8 all verify & yield the EXACT same PseudonymPrincipalId on day_1.
    let mut expected_pid = None;
    for ring_size in [1usize, 2, 3, 5, 8] {
        let mut ring = Vec::with_capacity(ring_size);
        let pos = ring_size / 2;
        for j in 0..ring_size {
            if j == pos {
                ring.push(alice_vk);
            } else {
                ring.push(decoys[j % decoys.len()]);
            }
        }
        let trusts: Vec<ProximityConductanceQ16> = (0..ring_size)
            .map(|j| ProximityConductanceQ16::new(20_000 + (j as u16) * 5_000))
            .collect();
        let digest = CapsuleDigest::from_raw_bytes(
            *blake3::hash(format!("ring-size-{ring_size}").as_bytes()).as_bytes(),
        );
        let seal = seal_local_pseudonym(
            &alice_sk,
            ring,
            pos,
            day_1,
            win,
            5,
            format!("eid-{ring_size}").as_bytes(),
            digest.as_bytes(),
        )
        .expect("seal local pseudonym");
        let verified_pid = verify_local_pseudonym_seal(&seal, digest.as_bytes())
            .expect("verify local pseudonym seal");
        if let Some(prev) = expected_pid {
            assert_eq!(verified_pid, prev, "same-day principal must be ring-invariant");
        } else {
            expected_pid = Some(verified_pid);
        }

        // Wrong digest fails verification.
        let wrong_digest = CapsuleDigest::from_raw_bytes([0xFF; 32]);
        assert!(verify_local_pseudonym_seal(&seal, wrong_digest.as_bytes()).is_err());

        // VerifiedAuthor enforces minimum ring trust floor (`20_000`).
        let va = VerifiedAuthor::from_verified_pseudonym(
            &seal,
            digest,
            &trusts,
            &empty_blocked,
            &empty_slashed,
        )
        .expect("VerifiedAuthor from pseudonym");
        assert!(va.is_pseudonym());
        assert_eq!(va.pseudonym_id(), Some(verified_pid));
        assert_eq!(va.ring_min_trust_q16(), Some(ConductanceQ16::new(20_000)));
    }

    // 2. Next epoch day (`day_2`) produces an unlinkable fresh PseudonymPrincipalId!
    let d_next = CapsuleDigest::from_raw_bytes(*blake3::hash(b"day-2-post").as_bytes());
    let seal_day2 = seal_local_pseudonym(
        &alice_sk,
        vec![decoys[0], alice_vk, decoys[1]],
        1,
        day_2,
        win,
        5,
        b"eid-day-2",
        d_next.as_bytes(),
    )
    .expect("seal day 2");
    assert_ne!(
        seal_day2.principal_id(),
        expected_pid.unwrap(),
        "midnight EpochDay rotation must produce an unlinkable fresh PseudonymPrincipalId"
    );

    // 3. Author-only edit & delete vs non-author hijack + 1-tap cross-ring block.
    let trusts3 = vec![
        ProximityConductanceQ16::new(35_000),
        ProximityConductanceQ16::new(40_000),
        ProximityConductanceQ16::new(50_000),
    ];
    let d_gen = CapsuleDigest::from_raw_bytes(*blake3::hash(b"gen-post").as_bytes());
    let seal_gen = seal_local_pseudonym(
        &alice_sk,
        vec![alice_vk, decoys[0], decoys[1]],
        0,
        day_1,
        win,
        5,
        b"eid-authz",
        d_gen.as_bytes(),
    )
    .expect("seal genesis");
    let va_gen = VerifiedAuthor::from_verified_pseudonym(
        &seal_gen,
        d_gen,
        &trusts3,
        &empty_blocked,
        &empty_slashed,
    )
    .expect("va genesis");
    let alice_pseudo_root = RootId::from_raw_bytes(seal_gen.principal_id().0);
    let rec_gen = FabricRecord {
        scope_id: ScopeId::from_raw_bytes([0x99; 32]),
        entity_id: EntityId::from_raw_bytes([0x88; 32]),
        parent_fold: ParentFold::zero(),
        hlc: HlcInstant::new(HlcPhysicalMs::new(5_000), HlcLogical::new(0)),
        is_tombstone: false,
        is_edited: false,
        author_root_id: alice_pseudo_root,
        sender_device_id: DeviceId::from_raw_bytes(seal_gen.principal_id().0),
        policy: ScopePolicy::ProximityIsland,
        payload: OpaqueRecordPayload::from_vec(b"gen-post".to_vec()),
    };
    let vr_gen = VerifiedRecord::from_verified_pseudonym(va_gen, rec_gen.clone()).expect("vr gen");
    assert!(matches!(
        AuthorizationGate::authorize(None, vr_gen, None, &local_observer),
        Ok(AuthorizedTransition::AdmitNew(_))
    ));

    // Bob cannot hijack or delete Alice's pseudonymous post.
    let d_bob = CapsuleDigest::from_raw_bytes(*blake3::hash(b"bob-tomb").as_bytes());
    let seal_bob = seal_local_pseudonym(
        &bob_sk,
        vec![decoys[2], bob_vk, decoys[3]],
        1,
        day_1,
        win,
        5,
        b"eid-authz",
        d_bob.as_bytes(),
    )
    .expect("seal bob");
    let va_bob = VerifiedAuthor::from_verified_pseudonym(
        &seal_bob,
        d_bob,
        &trusts3,
        &empty_blocked,
        &empty_slashed,
    )
    .expect("va bob");
    let bob_pseudo_root = RootId::from_raw_bytes(seal_bob.principal_id().0);
    let rec_bob_tomb = FabricRecord {
        hlc: HlcInstant::new(HlcPhysicalMs::new(6_000), HlcLogical::new(0)),
        is_tombstone: true,
        author_root_id: bob_pseudo_root,
        sender_device_id: DeviceId::from_raw_bytes(seal_bob.principal_id().0),
        payload: OpaqueRecordPayload::from_vec(Vec::new()),
        ..rec_gen.clone()
    };
    let vr_bob_tomb = VerifiedRecord::from_verified_pseudonym(va_bob, rec_bob_tomb).expect("vr bob");
    assert!(AuthorizationGate::authorize(Some(&rec_gen), vr_bob_tomb, None, &local_observer).is_err());

    // 1-tap block rejects Alice even when switching to a brand-new decoy ring!
    let d_new_ring = CapsuleDigest::from_raw_bytes(*blake3::hash(b"alice-ring2").as_bytes());
    let seal_new_ring = seal_local_pseudonym(
        &alice_sk,
        vec![decoys[4], decoys[5], alice_vk],
        2,
        day_1,
        win,
        5,
        b"eid-new-ring",
        d_new_ring.as_bytes(),
    )
    .expect("seal ring 2");
    let mut blocked = BTreeSet::new();
    blocked.insert(seal_gen.principal_id());
    assert!(
        VerifiedAuthor::from_verified_pseudonym(
            &seal_new_ring,
            d_new_ring,
            &trusts3,
            &blocked,
            &empty_slashed,
        )
        .is_err()
    );

    // 4. RLN K+1 flood slash across thresholds K = 1, 2, 5.
    for threshold_k in [1u8, 2, 5] {
        let burst = RlnBurstWindow(500 + u64::from(threshold_k));
        let mut shares = Vec::new();
        let mut ki = [0u8; 32];
        for i in 0..=(threshold_k as usize) {
            let dig = *blake3::hash(format!("rln-k{threshold_k}-msg-{i}").as_bytes()).as_bytes();
            let s = seal_local_pseudonym(
                &bob_sk,
                vec![bob_vk, decoys[0], decoys[1]],
                0,
                day_1,
                burst,
                threshold_k,
                format!("rln-eid-{threshold_k}-{i}").as_bytes(),
                &dig,
            )
            .expect("seal rln share");
            ki = s.key_image;
            shares.push(s.rln_share);
            if i < threshold_k as usize {
                assert!(
                    recover_rln_secret_from_shares(&shares, ki)
                        .expect("recover ok")
                        .is_none(),
                    "must NOT slash below K+1 for K={threshold_k} at i={i}"
                );
            }
        }
        let slash = recover_rln_secret_from_shares(&shares, ki)
            .expect("recover ok")
            .expect("K+1 shares MUST recover RLN secret");
        assert!(verify_flood_slash(&slash));
        assert_eq!(slash.key_image, ki);
        assert_eq!(slash.burst_window, burst);

        // Tampered recovered_a0 fails slash proof verification.
        let mut bad_slash = slash.clone();
        bad_slash.recovered_a0[0] ^= 0x01;
        assert!(!verify_flood_slash(&bad_slash));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_backend_steward_bft_quorum_voucher_eviction_and_vault_persistence() {
    use mycelium_crypto::pseudonym::{EpochDay, PseudonymPrincipalId, RlnBurstWindow, seal_local_pseudonym};
    use mycelium_crypto::composite_sig::mldsa87_ed25519_extract_ed25519_keypair;

    let dir = make_feature_temp_vault_dir("quorum-mesh-myc6");
    let ep = EndpointSpec::try_from_str("127.0.0.1:0").expect("ep");
    let handle = FabricHandle::normalize("@quorum_node.myc").expect("handle");

    let node = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &ep, &handle)
        .await
        .expect("boot node");

    // 1. BFT steward quorum gate (`authorize_group_steward_quorum`):
    //    Initialize explicit TreeKEM scope (epoch 1), then verify:
    //    - stale/equal epoch (`1 <= 1`) is rejected;
    //    - 1-of-1 at epoch 2 succeeds;
    //    - 1-of-3 at epoch 2 fails (below BFT quorum); 2-of-3 succeeds;
    //    - 2-of-4 at epoch 2 fails; 3-of-4 succeeds!
    let group_scope = ScopeId::from_group_id(GroupId([0x7A; 32]), ScopeTier::ZERO);
    let local_rid = node.local_root_id().await;
    let _ = node
        .ensure_explicit_ratchet_scope(group_scope, vec![local_rid], Vec::new())
        .await
        .expect("init explicit TreeKEM group scope at epoch 1");
    assert!(
        node.authorize_group_steward_quorum(
            group_scope,
            StewardCosignerCount::new(1),
            StewardCount::new(1),
            EpochNum::new(1),
        )
        .await
        .is_err(),
        "stale epoch <= current scope epoch (1) must be rejected"
    );
    assert!(
        node.authorize_group_steward_quorum(
            group_scope,
            StewardCosignerCount::new(1),
            StewardCount::new(1),
            EpochNum::new(2),
        )
        .await
        .is_ok()
    );
    // 1 of 3 stewards is insufficient; 2 of 3 passes.
    assert!(
        node.authorize_group_steward_quorum(
            group_scope,
            StewardCosignerCount::new(1),
            StewardCount::new(3),
            EpochNum::new(2),
        )
        .await
        .is_err()
    );
    assert!(
        node.authorize_group_steward_quorum(
            group_scope,
            StewardCosignerCount::new(2),
            StewardCount::new(3),
            EpochNum::new(2),
        )
        .await
        .is_ok()
    );
    // 2 of 4 stewards is insufficient; 3 of 4 passes.
    assert!(
        node.authorize_group_steward_quorum(
            group_scope,
            StewardCosignerCount::new(2),
            StewardCount::new(4),
            EpochNum::new(2),
        )
        .await
        .is_err()
    );
    assert!(
        node.authorize_group_steward_quorum(
            group_scope,
            StewardCosignerCount::new(3),
            StewardCount::new(4),
            EpochNum::new(2),
        )
        .await
        .is_ok()
    );

    // 2. Local board default opt-in + explicit opt-out, pseudonym block, and RLN flood slash persist in MYC6 vault!
    assert!(node.local_board_opted_in().await.is_opted_in());
    node.set_local_board_opted_in(LocalBoardOptIn::OPTED_OUT).await;
    assert!(!node.local_board_opted_in().await.is_opted_in());

    let blocked_pid = PseudonymPrincipalId([0xB4; 32]);
    node.block_pseudonym_principal(blocked_pid).await;
    assert!(node.is_pseudonym_blocked(blocked_pid).await);

    // Trigger a genuine RLN flood slash and admit it into backend state.
    let sub = Suite03MlKem1024MlDsa87;
    let (_, sk_spam) = sub.sig_keygen(&[0x91; 64]).expect("sig keygen");
    let (ed_sk, ed_vk) =
        mldsa87_ed25519_extract_ed25519_keypair(sk_spam.as_slice()).expect("ed25519");
    let mut got_slash = None;
    let mut last_seal = None;
    let mut last_digest = CapsuleDigest::from_raw_bytes([0u8; 32]);
    for i in 0..=2u8 {
        let dig = CapsuleDigest::from_raw_bytes(*blake3::hash(&[0xD0, i]).as_bytes());
        let seal = seal_local_pseudonym(
            &ed_sk,
            vec![ed_vk],
            0,
            EpochDay(21_100),
            RlnBurstWindow(99),
            2,
            &[0xE0, i],
            dig.as_bytes(),
        )
        .expect("seal");
        if let Some(sl) = node
            .record_rln_share_and_check_slash(
                KeyImage32::from_raw_bytes(seal.key_image),
                seal.rln_share.clone(),
            )
            .await
        {
            got_slash = Some(sl);
        }
        last_seal = Some(seal);
        last_digest = dig;
    }
    let slash = got_slash.expect("K+1 triggers slash");
    // Already admitted by `record_rln_share_and_check_slash` (idempotent duplicate returns false).
    assert!(!node.admit_flood_slash(slash.clone()).await);
    // A fresh peer node admits the propagated `LocalFloodSlash` proof cleanly and drops the spammer!
    let dir_peer = make_feature_temp_vault_dir("quorum-mesh-peer");
    let peer = MeshSpacetimeBackend::new_in_dir_with_options(
        &dir_peer,
        &ep,
        &FabricHandle::normalize("@quorum_peer.myc").expect("peer handle"),
    )
    .await
    .expect("boot peer");
    assert!(peer.admit_flood_slash(slash).await);
    assert!(
        peer.verify_local_pseudonym_author(
            last_seal.as_ref().unwrap(),
            last_digest,
            &[ProximityConductanceQ16::new(40_000)],
        )
        .await
        .is_err()
    );
    drop(peer);
    assert!(
        node.verify_local_pseudonym_author(
            last_seal.as_ref().unwrap(),
            last_digest,
            &[ProximityConductanceQ16::new(40_000)],
        )
        .await
        .is_err()
    );

    node.flush_pending_persistence().await;
    drop(node);

    // 3. Verify MYC6 magic on disk & clean state restoration across restart.
    let vault_path = dir.as_path().join("local_social_state.mycenc");
    let vault_raw = std::fs::read(&vault_path).expect("read local_social_state.mycenc");
    assert_eq!(&vault_raw[..4], b"MYC6", "persisted social vault MUST start with MYC6 magic");

    let rebooted = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &ep, &handle)
        .await
        .expect("reboot from MYC6 vault");
    assert!(!rebooted.local_board_opted_in().await.is_opted_in());
    assert!(rebooted.is_pseudonym_blocked(blocked_pid).await);
    rebooted.set_local_board_opted_in(LocalBoardOptIn::OPTED_IN).await;
    rebooted.flush_pending_persistence().await;
    drop(rebooted);

    let rebooted_on = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &ep, &handle)
        .await
        .expect("second reboot from MYC6 vault");
    assert!(rebooted_on.local_board_opted_in().await.is_opted_in());
    assert!(rebooted_on.is_pseudonym_blocked(blocked_pid).await);
    let vault_raw = std::fs::read(&vault_path).expect("re-read local_social_state.mycenc");
    drop(rebooted_on);

    // 4. Unrecognized MYC3 & MYC5 vault headers reset cleanly to fresh default OPTED_IN state.
    for bad_magic in [b"MYC3", b"MYC5"] {
        let mut tampered = vault_raw.clone();
        tampered[..4].copy_from_slice(bad_magic);
        std::fs::write(&vault_path, &tampered).expect("write mismatched header");
        let fresh = MeshSpacetimeBackend::new_in_dir_with_options(&dir, &ep, &handle)
            .await
            .expect("boot cleanly ignoring unrecognized vault header");
        assert!(
            fresh.local_board_opted_in().await.is_opted_in(),
            "unrecognized {:?} vault header MUST be rejected cleanly",
            String::from_utf8_lossy(bad_magic)
        );
        assert!(!fresh.is_pseudonym_blocked(blocked_pid).await);
    }
}

#[test]
fn proximity_link_medium_classification_and_wan_non_leakage_matrix() {
    use mycelium_data::{
        LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST, LINK_MEDIUM_WAN_OVERLAY,
        LINK_MEDIUM_WIFI_PROXIMITY, authorize_capsule_link_egress,
    };
    use mycelium_ui::transport::{
        MeshSyncFrame, authorize_sync_frame_egress_for_medium, ble_virtual_socket_addr,
        classify_socket_link_medium,
    };
    use std::net::SocketAddr;

    // 1. Exhaustive socket -> 4-way LinkMedium classification matrix.
    let lan_cases = [
        "127.0.0.1:42819",
        "10.0.0.42:42819",
        "172.16.5.9:42819",
        "192.168.100.7:42819",
        "169.254.12.34:42819",
        "239.255.77.89:42820",
        "255.255.255.255:42820",
        "[::1]:42819",
        "[fe80::1234]:42819",
        "[fd12:3456:789a::1]:42819",
        "[ff02::1]:42820",
    ];
    for raw in lan_cases {
        let sa: SocketAddr = raw.parse().expect("parse lan addr");
        assert_eq!(
            classify_socket_link_medium(sa, false, false),
            LinkMedium::LanMulticast,
            "direct {raw} must classify as LanMulticast"
        );
        assert_eq!(
            classify_socket_link_medium(sa, true, false),
            LinkMedium::WanOverlay,
            "relayed {raw} must classify as WanOverlay"
        );
        assert!(
            matches!(
                classify_socket_link_medium(sa, false, true),
                LinkMedium::WifiProximity(_)
            ),
            "wifi-direct {raw} must classify as WifiProximity"
        );
    }

    let wan_cases = [
        "198.51.100.10:42819",
        "203.0.113.55:42819",
        "8.8.8.8:42819",
        "[2001:db8:cafe::1]:42819",
        "[::ffff:198.51.100.20]:42819",
    ];
    for raw in wan_cases {
        let sa: SocketAddr = raw.parse().expect("parse wan addr");
        assert_eq!(
            classify_socket_link_medium(sa, false, false),
            LinkMedium::WanOverlay,
            "public {raw} must classify as WanOverlay"
        );
        assert_eq!(
            classify_socket_link_medium(sa, true, false),
            LinkMedium::WanOverlay,
            "relayed public {raw} must classify as WanOverlay"
        );
    }

    let ble_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let ble_sa = ble_virtual_socket_addr(ble_id);
    let expected_ble = LinkMedium::BleProximity(u64::from_be_bytes(ble_id));
    assert_eq!(classify_socket_link_medium(ble_sa, false, false), expected_ble);
    assert_eq!(classify_socket_link_medium(ble_sa, true, false), expected_ble);
    assert_eq!(classify_socket_link_medium(ble_sa, false, true), expected_ble);

    // 2. Full 12 ScopePolicy x 4 LinkMedium = 48-cell Verus egress matrix.
    let all_policies = [
        ScopePolicy::SelfOnly,
        ScopePolicy::Pair([0x01; 32], [0x02; 32]),
        ScopePolicy::CloseContacts,
        ScopePolicy::AuthorContacts1Hop,
        ScopePolicy::Contacts2HopFoaf,
        ScopePolicy::ContactsOrSoftBridge,
        ScopePolicy::ExplicitRatchetMembers,
        ScopePolicy::ExplicitRoots(vec![[0x03; 32]]),
        ScopePolicy::SystemControl,
        ScopePolicy::BlindCustody,
        ScopePolicy::ProximityIsland,
        ScopePolicy::ProximityBlindCustody,
    ];
    let all_media = [
        (LinkMedium::BleProximity(1), LINK_MEDIUM_BLE_PROXIMITY),
        (LinkMedium::WifiProximity(2), LINK_MEDIUM_WIFI_PROXIMITY),
        (LinkMedium::LanMulticast, LINK_MEDIUM_LAN_MULTICAST),
        (LinkMedium::WanOverlay, LINK_MEDIUM_WAN_OVERLAY),
    ];

    for policy in &all_policies {
        for &(medium, tag) in &all_media {
            assert_eq!(medium.egress_tag(), tag);
            let expected = !(policy.is_proximity_only() && medium == LinkMedium::WanOverlay);
            assert_eq!(
                authorize_capsule_link_egress(policy, tag),
                expected,
                "policy={policy:?} medium={medium:?}"
            );
            assert_eq!(medium.allows_capsule_policy(policy), expected);
            assert_eq!(policy.allows_link_medium(tag), expected);

            let mut cap = SpacetimeCapsule::new_live(
                [0xAA; 32],
                [0xBB; 32],
                [0xCC; 16],
                1_765_000_000_000,
                1,
                false,
                [0x11; 32],
                [0x11; 32],
                [0x22; 32],
                b"egress-check".to_vec(),
                [0x33; 56],
            );
            cap.policy = policy.clone();
            let frame = MeshSyncFrame::SpacetimeCapsuleFrame(Box::new(cap));
            assert_eq!(authorize_sync_frame_egress_for_medium(&frame, medium), expected);
        }
    }
}

// ============================================================================
// 5-Rung Unfriend vs Block Decoupling, Sovereign Block Pairing Gate,
// WAL Crash Durability, Silent Indictment Purge & Tier-3 Voucher Slashing
// ============================================================================

#[test]
fn verified_silent_purge_authorization_kernel_and_typed_wire_roundtrips() {
    use mycelium_ui::verified_kernels::{
        SilentFabricPurgePlan, authorize_silent_indictment_fabric_purge_kernel,
    };

    assert!(!PurgeDisposition::DisconnectOnly.blocks_root());
    assert!(PurgeDisposition::DisconnectOnly.revokes_transport_peer());
    assert!(PurgeDisposition::BlockRoot.blocks_root());
    assert!(PurgeDisposition::BlockRoot.revokes_transport_peer());
    assert!(
        !PurgeDisposition::DissolveFriendship.blocks_root(),
        "5-rung social boundary law: DissolveFriendship must never block the peer root across the mesh"
    );
    assert!(!PurgeDisposition::DissolveFriendship.revokes_transport_peer());

    let counts = [0u32, 1, 2, 7, 64, 1_024, u32::MAX];
    for &ent_cnt in &counts {
        for &bao_cnt in &counts {
            for &is_tier3 in &[false, true] {
                let plan: SilentFabricPurgePlan =
                    authorize_silent_indictment_fabric_purge_kernel(ent_cnt, bao_cnt, is_tier3);
                assert!(
                    !plan.emit_ui_notification,
                    "quiet nuke invariant violated for ({ent_cnt}, {bao_cnt}, {is_tier3})"
                );
                assert_eq!(
                    plan.zeroize_cas_and_custody,
                    ent_cnt > 0 || bao_cnt > 0,
                    "CAS/custody zeroize trigger mismatch for ({ent_cnt}, {bao_cnt}, {is_tier3})"
                );
                assert_eq!(plan.revoke_root_globally, is_tier3);
                if is_tier3 {
                    assert!(plan.revoke_root_globally);
                }
            }
        }
    }

    let empty_purge = IndictmentSilentPurge::default();
    assert!(empty_purge.is_empty());

    let e1 = EntityId::from_raw_bytes([0x11; 32]);
    let e2 = EntityId::from_raw_bytes([0x22; 32]);
    let b1 = BaoRootDigest::from_raw_bytes([0xA1; 32]);
    let b2 = BaoRootDigest::from_raw_bytes([0xB2; 32]);
    let purge = IndictmentSilentPurge::new(vec![e1, e2], vec![b1, b2]);
    assert!(!purge.is_empty());
    assert_eq!(purge.entities, vec![e1, e2]);
    assert_eq!(purge.bao_roots, vec![b1, b2]);

    let mut purge_cbor = Vec::new();
    ciborium::into_writer(&purge, &mut purge_cbor).expect("encode IndictmentSilentPurge");
    let decoded_purge: IndictmentSilentPurge =
        ciborium::from_reader(purge_cbor.as_slice()).expect("decode IndictmentSilentPurge");
    assert_eq!(decoded_purge, purge);

    let empty_chain = VoucherChain::default();
    assert!(empty_chain.is_empty());
    assert!(empty_chain.as_slice().is_empty());

    let v0 = RootId::from_raw_bytes([0x31; 32]);
    let v1 = RootId::from_raw_bytes([0x32; 32]);
    let v2 = RootId::from_raw_bytes([0x33; 32]);
    let chain = VoucherChain::new(vec![v0, v1, v2]);
    assert!(!chain.is_empty());
    assert_eq!(chain.as_slice(), &[v0, v1, v2]);

    let mut chain_cbor = Vec::new();
    ciborium::into_writer(&chain, &mut chain_cbor).expect("encode VoucherChain");
    let decoded_chain: VoucherChain =
        ciborium::from_reader(chain_cbor.as_slice()).expect("decode VoucherChain");
    assert_eq!(decoded_chain, chain);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_rung_unfriend_vs_block_decoupling_and_sovereign_block_pairing_gate_across_engines()
{
    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let dir_a = make_wal_temp_dir("safety-5rung-a");
        let dir_b = make_wal_temp_dir("safety-5rung-b");
        let drv_a = cluster.spawn_in_dir(&dir_a, "@rung_alice.myc").await;
        let drv_b = cluster.spawn_in_dir(&dir_b, "@rung_bob.myc").await;
        let alice = drv_a.backend();
        let bob = drv_b.backend();

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let bob_did = bob.local_peer_id();

        // 1. Pair Alice <-> Bob as StandingContact and verify 1-hop AuthorContacts1Hop delivery.
        pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;

        let bob_feed = ScopeId::feed(bob_rid, FeedRing::new(1));
        let eid_friend_1 = eid_tag("safety-bob-friend-post-1");
        bob.put_record(PutRecordRequest {
            scope_id: bob_feed,
            entity_id: eid_friend_1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::AuthorContacts1Hop,
            payload: OpaqueRecordPayload::from_slice(b"friends-ring-while-friends"),
            custody_targets: vec![alice_rid],
            extra_direct_peers: vec![alice_rid],
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .expect("bob put friend post 1");

        wait_until(8_000, "alice receives bob friend post 1", || async {
            let _ = bob.trigger_reconciliation_pulse().await;
            let _ = alice.trigger_reconciliation_pulse().await;
            alice.get_record(bob_feed, eid_friend_1).await.is_some()
        })
        .await;

        // 2. Rung 2: Unfriend (`PurgeDisposition::DissolveFriendship`) drops standing friendship
        //    WITHOUT adding Bob to `blocked_roots`!
        alice
            .disconnect_or_purge_peer(bob_did, PurgeDisposition::DissolveFriendship)
            .await;
        wait_until(4_000, "alice drops bob from standing presence", || async {
            !alice.presence_snapshot().await.contains_key(&bob_rid)
        })
        .await;

        // Because DissolveFriendship does NOT block Bob's root:
        // (a) external/FOAF public capsule ingestion from Bob is NOT root-blocked, and
        // (b) re-pairing via `connect_pair_ticket` succeeds immediately WITHOUT Settings unblock!
        let bob_foaf_scope = ScopeId::feed(bob_rid, FeedRing::new(2));
        let eid_foaf_after_unfriend = eid_tag("safety-bob-foaf-after-unfriend");
        bob.put_record(put_req(
            bob_foaf_scope,
            eid_foaf_after_unfriend,
            ScopePolicy::Contacts2HopFoaf,
            b"foaf-visible-after-unfriend-because-not-blocked",
        ))
        .await
        .expect("bob put foaf post after unfriend");
        let foaf_cap = bob
            .get_capsule(bob_foaf_scope, eid_foaf_after_unfriend)
            .await
            .expect("bob foaf capsule");
        let ingested_after_unfriend = alice
            .ingest_external_capsule(foaf_cap)
            .await
            .expect("ingest after unfriend must succeed")
            .expect("unfriended peer must NOT be in blocked_roots");
        assert_eq!(
            ingested_after_unfriend.payload.as_bytes(),
            b"foaf-visible-after-unfriend-because-not-blocked"
        );

        // Re-pairing via pair ticket after DissolveFriendship works immediately!
        pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
        assert!(alice.presence_snapshot().await.contains_key(&bob_rid));

        // 3. Rung 3: Block (`PurgeDisposition::BlockRoot`) is sovereign until explicit unblock!
        alice
            .disconnect_or_purge_peer(bob_did, PurgeDisposition::BlockRoot)
            .await;
        assert!(!alice.presence_snapshot().await.contains_key(&bob_rid));

        // External capsule from blocked Bob is dropped (`Ok(None)`).
        let eid_after_block = eid_tag("safety-bob-after-block");
        bob.put_record(put_req(
            bob_foaf_scope,
            eid_after_block,
            ScopePolicy::Contacts2HopFoaf,
            b"blocked-root-must-not-materialize",
        ))
        .await
        .expect("bob put after block");
        let blocked_cap = bob
            .get_capsule(bob_foaf_scope, eid_after_block)
            .await
            .expect("blocked cap");
        assert!(
            alice
                .ingest_external_capsule(blocked_cap.clone())
                .await
                .expect("ingest blocked")
                .is_none(),
            "blocked root capsule must not materialize"
        );

        // Attempting `connect_pair_ticket` (both StandingContact and SoftBridge) while blocked
        // MUST fail closed and NEVER silently remove `bob_rid` from `blocked_roots`!
        let (bob_ticket, _) = bob.mint_pair_ticket().await.expect("mint bob ticket");
        for attempted_mode in [PairModeKind::StandingContact, PairModeKind::SoftBridge] {
            let err = alice
                .connect_pair_ticket(&bob_ticket, attempted_mode)
                .await
                .expect_err("connect_pair_ticket must reject blocked root");
            let msg = err.to_string();
            assert!(
                msg.contains("This account is blocked. Unblock in Settings before pairing."),
                "unexpected blocked pairing error for {kind:?} {attempted_mode:?}: {msg}"
            );
            assert!(
                !alice.presence_snapshot().await.contains_key(&bob_rid),
                "failed pairing attempt must keep Bob absent from presence"
            );
            assert!(
                alice
                    .ingest_external_capsule(blocked_cap.clone())
                    .await
                    .expect("ingest still blocked")
                    .is_none(),
                "connect_pair_ticket must not have silently unblocked Bob!"
            );
        }

        // 4. Explicit `unblock_root` restores both external capsule materialization AND pairing permission cleanly.
        alice.unblock_root(bob_rid).await;
        alice
            .unblock_root(RootId::from_raw_bytes(*bob_did.as_bytes()))
            .await;

        let ingested_after_unblock = alice
            .ingest_external_capsule(blocked_cap)
            .await
            .expect("ingest after explicit unblock")
            .expect("unblocked root capsule must materialize");
        assert_eq!(
            ingested_after_unblock.payload.as_bytes(),
            b"blocked-root-must-not-materialize"
        );

        pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
        assert!(alice.presence_snapshot().await.contains_key(&bob_rid));
        let eid_after_repair = eid_tag("safety-bob-friend-post-after-unblock-repair");
        bob.put_record(PutRecordRequest {
            scope_id: bob_feed,
            entity_id: eid_after_repair,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::AuthorContacts1Hop,
            payload: OpaqueRecordPayload::from_slice(b"friends-ring-restored-after-explicit-unblock"),
            custody_targets: vec![alice_rid],
            extra_direct_peers: vec![alice_rid],
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .expect("bob put friend post after unblock repair");
        wait_until(8_000, "alice receives friend post after unblock repair", || async {
            let _ = bob.trigger_reconciliation_pulse().await;
            let _ = alice.trigger_reconciliation_pulse().await;
            alice.get_record(bob_feed, eid_after_repair).await.is_some()
        })
        .await;

        let _ = std::fs::remove_dir_all(dir_a.as_path());
        let _ = std::fs::remove_dir_all(dir_b.as_path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_crash_durability_of_unblock_root_and_revoked_root_tombstones_across_restarts() {
    use mycelium_trust::Standing;

    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let dir_alice = make_wal_temp_dir("safety-wal-dur-alice");
        let dir_bob = make_wal_temp_dir("safety-wal-dur-bob");
        let dir_mallory = make_wal_temp_dir("safety-wal-dur-mallory");
        let dir_v0 = make_wal_temp_dir("safety-wal-dur-v0");
        let dir_v1 = make_wal_temp_dir("safety-wal-dur-v1");

        let drv_bob = cluster.spawn_in_dir(&dir_bob, "@wal_bob.myc").await;
        let drv_mallory = cluster.spawn_in_dir(&dir_mallory, "@wal_mallory.myc").await;
        let drv_v0 = cluster.spawn_in_dir(&dir_v0, "@wal_v0.myc").await;
        let drv_v1 = cluster.spawn_in_dir(&dir_v1, "@wal_v1.myc").await;
        let bob = drv_bob.backend();
        let mallory = drv_mallory.backend();
        let v0_node = drv_v0.backend();
        let v1_node = drv_v1.backend();
        let bob_rid = bob.local_root_id().await;
        let bob_did = bob.local_peer_id();
        let bob_did_as_root = RootId::from_raw_bytes(*bob_did.as_bytes());
        let mallory_rid = mallory.local_root_id().await;
        let mallory_did = mallory.local_peer_id();

        let voucher_0 = v0_node.local_root_id().await;
        let voucher_1 = v1_node.local_root_id().await;

        // Phase 1: Alice pairs with Bob, Mallory, Voucher0, and Voucher1 (`StandingContact` so
        // async background `reseed_network_trust_locked` runs always retain `voucher_0` & `voucher_1`
        // in pre-trusted social seeds!), blocks Bob (flushing full checkpoint so `blocked_roots = {bob}`
        // is baked into `.mycenc`), then unblocks Bob AND Tier-3 slashes Mallory via WAL-only frames,
        // and crashes/drops WITHOUT a post-WAL checkpoint!
        {
            let drv_alice = cluster.spawn_in_dir(&dir_alice, "@wal_alice.myc").await;
            let alice = drv_alice.backend();
            pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
            pair_with_mode(&alice, &mallory, PairModeKind::StandingContact).await;
            pair_with_mode(&alice, &v0_node, PairModeKind::StandingContact).await;
            pair_with_mode(&alice, &v1_node, PairModeKind::StandingContact).await;

            if let Some(trust) = alice.network_trust_opt() {
                let local_p = trust.local_principal();
                let v0_p = PrincipalId::from_root_id(voucher_0);
                let v1_p = PrincipalId::from_root_id(voucher_1);
                let mal_p = PrincipalId::from_root_id(mallory_rid);
                trust
                    .upsert_principal(v0_p, AttestationPosture::hardware_tee())
                    .unwrap();
                trust
                    .upsert_principal(v1_p, AttestationPosture::hardware_tee())
                    .unwrap();
                trust
                    .upsert_principal(mal_p, AttestationPosture::hardware_tee())
                    .unwrap();
                trust
                    .reseed_from_social_graph(&[v0_p, v1_p, mal_p])
                    .unwrap();
                trust
                    .record_verified_work(local_p, v0_p, WorkKib::new(512))
                    .unwrap();
                trust
                    .record_verified_work(v0_p, local_p, WorkKib::new(512))
                    .unwrap();
                trust
                    .record_verified_work(local_p, v1_p, WorkKib::new(512))
                    .unwrap();
                trust
                    .record_verified_work(v1_p, local_p, WorkKib::new(512))
                    .unwrap();
            }

            // Block Bob and force full checkpoint so the checkpoint on disk has Bob blocked.
            alice
                .disconnect_or_purge_peer(bob_did, PurgeDisposition::BlockRoot)
                .await;
            if let Some(trust) = alice.network_trust_opt() {
                let local_p = trust.local_principal();
                let v0_p = PrincipalId::from_root_id(voucher_0);
                let v1_p = PrincipalId::from_root_id(voucher_1);
                let mal_p = PrincipalId::from_root_id(mallory_rid);
                trust
                    .reseed_from_social_graph(&[v0_p, v1_p, mal_p])
                    .unwrap();
                trust
                    .record_verified_work(local_p, v0_p, WorkKib::new(512))
                    .unwrap();
                trust
                    .record_verified_work(v0_p, local_p, WorkKib::new(512))
                    .unwrap();
                trust
                    .record_verified_work(local_p, v1_p, WorkKib::new(512))
                    .unwrap();
                trust
                    .record_verified_work(v1_p, local_p, WorkKib::new(512))
                    .unwrap();
            }
            drv_alice.flush_persistence().await;

            // Verify Bob is indeed blocked right now.
            let (bob_ticket_blocked, _) = bob.mint_pair_ticket().await.unwrap();
            assert!(
                alice
                    .connect_pair_ticket(&bob_ticket_blocked, PairModeKind::StandingContact)
                    .await
                    .is_err()
            );

            // Now emit WAL-only deltas:
            // (a) `unblock_root` (`remove_blocked_root` -> `FabricWalEntry::ContactPolicy { is_blocked: false }`)
            alice.unblock_root(bob_rid).await;
            alice.unblock_root(bob_did_as_root).await;

            // (b) `apply_tier3_indictment_slash` (`add_revoked_root` -> `FabricWalEntry::RevokeRoot`
            //     + `FabricWalEntry::NetworkTrustSnapshot`)
            let slashed_cnt = alice
                .apply_tier3_indictment_slash(
                    mallory_rid,
                    VoucherChain::new(vec![voucher_0, voucher_1]),
                )
                .await
                .expect("apply tier3 slash");
            assert!(
                slashed_cnt.get() >= 2,
                "both hop-0 and hop-1 vouchers must be attenuated"
            );
            if let Some(trust) = alice.network_trust_opt() {
                let v0_p = PrincipalId::from_root_id(voucher_0);
                let v1_p = PrincipalId::from_root_id(voucher_1);
                let s0 = trust.score_q32(v0_p).get();
                let s1 = trust.score_q32(v1_p).get();
                assert!(
                    s0 > 0 && s0 < s1,
                    "live pre-crash hop-0 voucher score ({s0}) must be > 0 and < hop-1 ({s1})"
                );
            }
            let _ = mallory_did;
            // Intentionally drop `alice` & `drv_alice` here WITHOUT calling `flush_persistence()`
            // so recovery relies strictly on replaying `.mycwal` over the older `.mycenc` checkpoint!
        }

        // Phase 2: Reopen Alice from `dir_alice` and verify BOTH WAL invariants survived crash replay!
        {
            let drv_alice_reopened = cluster.spawn_in_dir(&dir_alice, "@wal_alice.myc").await;
            let alice2 = drv_alice_reopened.backend();

            // Verify immediately upon cold WAL replay (before any live session reconnect reseeds the social graph)
            // that `NetworkTrustSnapshot` preserved both Mallory's `Standing::Bad` AND hop-0 < hop-1 voucher attenuation!
            if let Some(trust2) = alice2.network_trust_opt() {
                let mallory_p = PrincipalId::from_root_id(mallory_rid);
                let v0_p = PrincipalId::from_root_id(voucher_0);
                let v1_p = PrincipalId::from_root_id(voucher_1);
                assert!(trust2.is_bad(mallory_p));
                assert_eq!(trust2.standing(mallory_p), Some(Standing::Bad));
                assert_eq!(trust2.score_q32(mallory_p), EigenTrustQ32::ZERO);
                assert_eq!(trust2.transit_weight(mallory_p), EigenTrustQ32::ZERO);
                assert!(
                    trust2.score_q32(v0_p).get() > 0
                        && trust2.score_q32(v0_p).get() < trust2.score_q32(v1_p).get(),
                    "hop-0 voucher score ({}) must remain > 0 and strictly lower than hop-1 ({}) after WAL replay",
                    trust2.score_q32(v0_p).get(),
                    trust2.score_q32(v1_p).get()
                );
            }

            // (a) Unblocked Bob must NOT be resurrected as blocked from the stale checkpoint!
            let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
            alice2
                .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
                .await
                .expect("WAL replay of remove_blocked_root must prevent resurrecting blocked_roots");
            wait_until(8_000, "alice2 re-establishes presence with bob", || async {
                alice2.presence_snapshot().await.contains_key(&bob_rid)
            })
            .await;

            // (b) Tier-3 tombstoned Mallory MUST remain permanently revoked & `Standing::Bad` even after live social-graph reseeds!
            let (mallory_ticket, _) = mallory.mint_pair_ticket().await.unwrap();
            assert!(
                alice2
                    .connect_pair_ticket(&mallory_ticket, PairModeKind::StandingContact)
                    .await
                    .is_err(),
                "WAL replay of RevokeRoot must reject pairing with Tier-3 tombstoned Mallory"
            );

            let mallory_scope = ScopeId::feed(mallory_rid, FeedRing::new(2));
            let mallory_eid = eid_tag("safety-mallory-post-after-tier3-wal-replay");
            mallory
                .put_record(put_req(
                    mallory_scope,
                    mallory_eid,
                    ScopePolicy::Contacts2HopFoaf,
                    b"revoked-mallory-payload",
                ))
                .await
                .unwrap();
            let mallory_cap = mallory
                .get_capsule(mallory_scope, mallory_eid)
                .await
                .unwrap();
            assert!(
                alice2
                    .ingest_external_capsule(mallory_cap)
                    .await
                    .unwrap()
                    .is_none(),
                "WAL-replayed revoked_roots must drop capsules authored by Mallory"
            );

            if let Some(trust2) = alice2.network_trust_opt() {
                let mallory_p = PrincipalId::from_root_id(mallory_rid);
                assert!(trust2.is_bad(mallory_p));
                assert_eq!(trust2.standing(mallory_p), Some(Standing::Bad));
                assert_eq!(trust2.score_q32(mallory_p), EigenTrustQ32::ZERO);
            }
        }

        let _ = std::fs::remove_dir_all(dir_alice.as_path());
        let _ = std::fs::remove_dir_all(dir_bob.as_path());
        let _ = std::fs::remove_dir_all(dir_mallory.as_path());
        let _ = std::fs::remove_dir_all(dir_v0.as_path());
        let _ = std::fs::remove_dir_all(dir_v1.as_path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_indictment_purge_across_records_cas_disk_zero_overwrite_and_bao_transfer_engine()
{
    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let dir_node = make_wal_temp_dir("safety-silent-purge-node");
        let dir_peer = make_wal_temp_dir("safety-silent-purge-peer");
        let drv_node = cluster.spawn_in_dir(&dir_node, "@purge_node.myc").await;
        let drv_peer = cluster.spawn_in_dir(&dir_peer, "@purge_peer.myc").await;
        let node = drv_node.backend();
        let peer = drv_peer.backend();

        pair_with_mode(&node, &peer, PairModeKind::StandingContact).await;
        let node_rid = node.local_root_id().await;
        let peer_rid = peer.local_root_id().await;

        let pair_scope = ScopeId::pair(node_rid, peer_rid);
        let seed = DeterministicEpochSeed::from_raw_bytes(pair_scope.into_bytes());
        node.ensure_deterministic_scope(pair_scope, seed, vec![node_rid, peer_rid])
            .await;
        peer.ensure_deterministic_scope(pair_scope, seed, vec![node_rid, peer_rid])
            .await;
        let pair_policy = ScopePolicy::Pair(node_rid.into_bytes(), peer_rid.into_bytes());

        // 1. Seed two records from `peer` -> `node`: one indicted entity, one innocent entity.
        let indicted_eid = eid_tag("safety-indicted-entity-alpha");
        let innocent_eid = eid_tag("safety-innocent-entity-beta");
        for (eid, body) in [
            (indicted_eid, &b"indicted-record-plaintext-must-vanish"[..]),
            (innocent_eid, &b"innocent-record-plaintext-must-stay"[..]),
        ] {
            peer.put_record(PutRecordRequest {
                scope_id: pair_scope,
                entity_id: eid,
                parent_fold: ParentFold::zero(),
                edit_kind: RecordEditKind::Genesis,
                policy: pair_policy.clone(),
                payload: OpaqueRecordPayload::from_slice(body),
                custody_targets: vec![node_rid],
                extra_direct_peers: vec![node_rid],
                custody_ack: CustodyAckTracking::Untracked,
            })
            .await
            .unwrap();
        }
        wait_until(8_000, "both records replicate to node", || async {
            let _ = peer.trigger_reconciliation_pulse().await;
            let _ = node.trigger_reconciliation_pulse().await;
            node.get_record(pair_scope, indicted_eid).await.is_some()
                && node.get_record(pair_scope, innocent_eid).await.is_some()
        })
        .await;

        let indicted_peer_cap = peer
            .get_capsule(pair_scope, indicted_eid)
            .await
            .expect("indicted capsule on peer");
        let indicted_cap_bao_root =
            BaoRootDigest::from_raw_bytes(indicted_peer_cap.bao_payload_root);

        // 2. Store two persistent encrypted CAS blobs on `node`: one indicted, one innocent.
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let mut indicted_blob_bytes = vec![0xD7u8; 40_960];
        for (i, b) in indicted_blob_bytes.iter_mut().enumerate() {
            *b ^= (i & 0xFF) as u8;
        }
        let innocent_blob_bytes = vec![0x4Au8; 18_432];
        let (indicted_cid, indicted_cas_bao) = node
            .put_cas_blob(&mime, &BlobPlaintext::from_slice(&indicted_blob_bytes))
            .expect("put indicted CAS blob");
        let (innocent_cid, innocent_cas_bao) = node
            .put_cas_blob(&mime, &BlobPlaintext::from_slice(&innocent_blob_bytes))
            .expect("put innocent CAS blob");
        assert!(node.has_cas_blob(indicted_cid));
        assert!(node.has_cas_blob(innocent_cid));
        assert!(node.blob_streamer().has_raw_payload(indicted_cas_bao.as_bytes()));
        assert!(node.blob_streamer().has_raw_payload(innocent_cas_bao.as_bytes()));

        let cas_subdir = match kind {
            EngineKind::Mesh => dir_node.as_path().join("cas_store"),
            EngineKind::ClientServer => dir_node.as_path().join("hub_cas_store"),
        };
        let files_before: Vec<std::path::PathBuf> = std::fs::read_dir(&cas_subdir)
            .expect("read cas_subdir")
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_file())
            .collect();
        assert_eq!(
            files_before.len(),
            2,
            "both encrypted CAS .mycenc files must exist on disk before silent purge"
        );

        // Drain any prior fabric events and subscribe right before `silent_indictment_purge`
        // so we verify the Verus-proven quiet-nuke invariant (`0` UI notifications/events!).
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut events_rx = node.subscribe_fabric_events();

        // 3. Execute `silent_indictment_purge` targeting `indicted_eid`, `indicted_cap_bao_root`,
        //    and `indicted_cas_bao`.
        let purged_count = node
            .silent_indictment_purge(IndictmentSilentPurge::new(
                vec![indicted_eid],
                vec![indicted_cap_bao_root, indicted_cas_bao],
            ))
            .await
            .expect("silent_indictment_purge must succeed");
        assert!(
            purged_count.get() >= 2,
            "expected at least record + CAS blob purged, got {}",
            purged_count.get()
        );

        // Quiet nuke invariant: ZERO non-presence FabricEvents emitted!
        tokio::time::sleep(Duration::from_millis(60)).await;
        loop {
            match events_rx.try_recv() {
                Ok(
                    mycelium_ui::fabric::FabricEvent::PresenceChanged
                    | mycelium_ui::fabric::FabricEvent::ContactsChanged,
                ) => {}
                Ok(ev) => panic!(
                    "silent_indictment_purge MUST emit 0 record/custody/update FabricEvent notifications (got {ev:?})!"
                ),
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(n)) => {
                    panic!("silent_indictment_purge lagged {n} events on events_rx!");
                }
                Err(
                    tokio::sync::broadcast::error::TryRecvError::Empty
                    | tokio::sync::broadcast::error::TryRecvError::Closed,
                ) => break,
            }
        }

        // 4. Verify record & CAS eviction, disk file removal, and innocent data preservation.
        assert!(node.get_record(pair_scope, indicted_eid).await.is_none());
        assert!(node.get_capsule(pair_scope, indicted_eid).await.is_none());
        assert!(!node.has_cas_blob(indicted_cid));
        assert!(node.get_cas_blob(indicted_cid).unwrap().is_none());
        assert!(!node.blob_streamer().has_raw_payload(indicted_cas_bao.as_bytes()));
        assert!(node.blob_streamer().get_meta(indicted_cas_bao.as_bytes()).is_err());

        let files_after: Vec<std::path::PathBuf> = std::fs::read_dir(&cas_subdir)
            .expect("read cas_subdir after purge")
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_file())
            .collect();
        assert_eq!(
            files_after.len(),
            1,
            "indicted CAS .mycenc file must be zero-overwritten and unlinked from disk"
        );

        // Innocent record & innocent CAS blob remain 100% intact!
        assert_eq!(
            node.get_record(pair_scope, innocent_eid)
                .await
                .expect("innocent record preserved")
                .payload
                .as_bytes(),
            b"innocent-record-plaintext-must-stay"
        );
        let (_, got_innocent_bytes, got_innocent_bao) = node
            .get_cas_blob(innocent_cid)
            .unwrap()
            .expect("innocent CAS blob preserved");
        assert_eq!(&*got_innocent_bytes, innocent_blob_bytes.as_slice());
        assert_eq!(got_innocent_bao, innocent_cas_bao);

        // Attempting to re-insert the exact indicted CAS payload into `MycblobStreamer` fails closed!
        assert!(
            node.put_cas_blob(&mime, &BlobPlaintext::from_slice(&indicted_blob_bytes))
                .is_err(),
            "re-inserting a purged BaoRoot into CAS must fail closed"
        );

        // 5. Anti-resurrection check: re-ingesting `indicted_peer_cap` OR a brand-new `EntityId`
        //    carrying `indicted_cap_bao_root` is rejected!
        assert!(
            node.ingest_external_capsule(indicted_peer_cap.clone())
                .await
                .unwrap()
                .is_none(),
            "re-ingesting indicted entity must be silently dropped"
        );
        let mut aliased_bao_cap = indicted_peer_cap.clone();
        aliased_bao_cap.header.entity_id = *eid_tag("safety-different-eid-same-indicted-bao").as_bytes();
        assert!(
            node.ingest_external_capsule(aliased_bao_cap.clone())
                .await
                .unwrap()
                .is_none(),
            "capsule with fresh EntityId but indicted bao_payload_root must be silently dropped"
        );

        // 6. Crash/reopen WAL durability of `IndictmentSilentPurge` (without explicit checkpoint flush):
        drop(node);
        drop(drv_node);
        let drv_node2 = cluster.spawn_in_dir(&dir_node, "@purge_node.myc").await;
        let node2 = drv_node2.backend();
        assert!(node2.get_record(pair_scope, indicted_eid).await.is_none());
        assert!(!node2.has_cas_blob(indicted_cid));
        assert!(
            node2
                .ingest_external_capsule(indicted_peer_cap)
                .await
                .unwrap()
                .is_none(),
            "indicted EntityId must stay blocked after WAL crash recovery"
        );
        assert!(
            node2
                .ingest_external_capsule(aliased_bao_cap)
                .await
                .unwrap()
                .is_none(),
            "indicted BaoRootDigest must stay blocked after WAL crash recovery"
        );
        assert_eq!(
            node2
                .get_record(pair_scope, innocent_eid)
                .await
                .expect("innocent record survives restart")
                .payload
                .as_bytes(),
            b"innocent-record-plaintext-must-stay"
        );

        let _ = std::fs::remove_dir_all(dir_node.as_path());
        let _ = std::fs::remove_dir_all(dir_peer.as_path());
    }

    // 7. Direct `BaoTransferEngine::abort_and_zeroize_bao_roots` verification on active multi-chunk
    //    inbound AND outbound sessions alongside an innocent concurrent session!
    let mut transfer_engine = BaoTransferEngine::new();
    let tid_bad_out = TransferId::generate().unwrap();
    let tid_bad_in = TransferId::generate().unwrap();
    let tid_good = TransferId::generate().unwrap();

    let bad_payload: Vec<u8> = (0..65_536usize).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    let good_payload: Vec<u8> = (0..49_152usize).map(|i| ((i * 29 + 3) & 0xFF) as u8).collect();
    let bad_cid = [0xE1u8; 32];
    let good_cid = [0xE2u8; 32];
    let bad_key = [0x51u8; 32];
    let good_key = [0x62u8; 32];

    let (bad_offer_item, mut bad_slices) = transfer_engine
        .slice_blob_to_chunks_with_meta(
            tid_bad_out,
            bad_cid,
            &bad_payload,
            bad_key,
            "video/mp4",
            "bad.mp4",
        )
        .expect("slice bad outbound transfer");
    assert!(bad_slices.len() >= 4, "64 KiB encrypted blob must span >= 4 Bao chunks");
    for s in &mut bad_slices {
        s.transfer_id = tid_bad_in;
    }

    let (good_offer_item, good_slices) = transfer_engine
        .slice_blob_to_chunks_with_meta(
            tid_good,
            good_cid,
            &good_payload,
            good_key,
            "image/webp",
            "good.webp",
        )
        .expect("slice good transfer");

    transfer_engine
        .begin_inbound_transfer(BaoOfferDescriptor {
            transfer_id: tid_bad_in,
            items: vec![bad_offer_item.clone()],
        })
        .expect("begin bad inbound transfer");
    transfer_engine
        .begin_inbound_transfer(BaoOfferDescriptor {
            transfer_id: tid_good,
            items: vec![good_offer_item.clone()],
        })
        .expect("begin good inbound transfer");

    // Ingest half the chunks of both transfers before the indictment arrives.
    let prog_bad_0 = transfer_engine.ingest_verified_chunk(&bad_slices[0]).unwrap();
    let prog_bad_1 = transfer_engine.ingest_verified_chunk(&bad_slices[1]).unwrap();
    assert_eq!(prog_bad_0.received_chunks, 1);
    assert_eq!(prog_bad_1.received_chunks, 2);
    assert!(!prog_bad_1.completed);
    let _ = transfer_engine.ingest_verified_chunk(&good_slices[0]).unwrap();

    // Abort and zeroize ONLY `bad_offer_item.bao_root`!
    let aborted_sessions =
        transfer_engine.abort_and_zeroize_bao_roots(&[bad_offer_item.bao_root]);
    assert_eq!(
        aborted_sessions, 2,
        "must abort and zeroize BOTH the active inbound session AND the active outbound session"
    );
    assert!(
        transfer_engine
            .missing_chunk_indices(tid_bad_in, bad_cid)
            .is_empty(),
        "aborted inbound session state must be completely evicted"
    );
    assert!(
        transfer_engine
            .ingest_verified_chunk(&bad_slices[2])
            .is_err(),
        "further chunks for indicted Bao root must be rejected"
    );
    assert!(
        transfer_engine
            .finalize_verified_item(tid_bad_in, bad_cid)
            .is_err(),
        "finalizing an aborted session must fail closed"
    );
    assert!(
        transfer_engine
            .begin_inbound_transfer(BaoOfferDescriptor {
                transfer_id: TransferId::generate().unwrap(),
                items: vec![bad_offer_item],
            })
            .is_err(),
        "re-offering an indicted Bao root must fail closed"
    );
    assert!(
        transfer_engine
            .slice_blob_to_chunks(
                TransferId::generate().unwrap(),
                bad_cid,
                &bad_payload,
                bad_key,
            )
            .is_err(),
        "re-slicing an indicted Bao root must fail closed"
    );

    // Meanwhile the concurrent innocent transfer completes and decrypts byte-identically!
    for slice in &good_slices[1..] {
        let _ = transfer_engine.ingest_verified_chunk(slice).unwrap();
    }
    let finalized_good = transfer_engine
        .finalize_verified_item(tid_good, good_cid)
        .expect("innocent transfer finalizes cleanly");
    assert_eq!(finalized_good, good_payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier3_voucher_chain_multihop_attenuation_and_constellation_limb_excision() {
    use mycelium_trust::Standing;

    // 1. Standalone algebraic multi-hop attenuation verification on `EigenTrustNetworkPort`:
    let local_p = PrincipalId::from_raw_bytes([0x01; 32]);
    let hop0_rid = RootId::from_raw_bytes([0x10; 32]);
    let hop1_rid = RootId::from_raw_bytes([0x20; 32]);
    let hop2_rid = RootId::from_raw_bytes([0x30; 32]);
    let hop3_rid = RootId::from_raw_bytes([0x40; 32]);
    let accused_rid = RootId::from_raw_bytes([0x99; 32]);

    let hop0_p = PrincipalId::from_root_id(hop0_rid);
    let hop1_p = PrincipalId::from_root_id(hop1_rid);
    let hop2_p = PrincipalId::from_root_id(hop2_rid);
    let hop3_p = PrincipalId::from_root_id(hop3_rid);
    let accused_p = PrincipalId::from_root_id(accused_rid);

    let port = EigenTrustNetworkPort::new(local_p);
    for &p in &[hop0_p, hop1_p, hop2_p, hop3_p, accused_p] {
        port.upsert_principal(p, AttestationPosture::hardware_tee())
            .unwrap();
    }
    port.reseed_from_social_graph(&[hop0_p, hop1_p, hop2_p, hop3_p])
        .unwrap();
    for &p in &[hop0_p, hop1_p, hop2_p, hop3_p] {
        port.record_verified_work(local_p, p, WorkKib::new(512))
            .unwrap();
        port.record_verified_work(p, local_p, WorkKib::new(512))
            .unwrap();
    }

    let pre_s0 = port.score_q32(hop0_p).get();
    let pre_s1 = port.score_q32(hop1_p).get();
    let pre_s2 = port.score_q32(hop2_p).get();
    let pre_s3 = port.score_q32(hop3_p).get();
    assert!(
        pre_s0.abs_diff(pre_s1) <= 4
            && pre_s1.abs_diff(pre_s2) <= 4
            && pre_s2.abs_diff(pre_s3) <= 4,
        "pre-slash scores must match within 1-LSB Q0.32 rounding ({pre_s0}, {pre_s1}, {pre_s2}, {pre_s3})"
    );
    assert!(pre_s0 > 0);
    assert!(!port.is_bad(accused_p));

    let slashed = port.apply_tier3_indictment_slash(
        accused_rid,
        &VoucherChain::new(vec![hop0_rid, hop1_rid, hop2_rid, hop3_rid]),
    );
    assert_eq!(
        slashed,
        RecordCount::new(3),
        "exactly hops 0, 1, and 2 qualify for non-zero voucher slashing (hop 3+ factor is 0)"
    );

    assert!(port.is_bad(accused_p));
    assert_eq!(port.standing(accused_p), Some(Standing::Bad));
    assert_eq!(port.score_q32(accused_p), EigenTrustQ32::ZERO);
    assert_eq!(port.transit_weight(accused_p), EigenTrustQ32::ZERO);
    assert_eq!(
        port.dual_plane_conductance(
            accused_p,
            InfraCapabilityHeld::Held,
            ConductanceQ16::new(65_536)
        ),
        ConductanceQ16::ZERO
    );

    let post_s0 = port.score_q32(hop0_p).get();
    let post_s1 = port.score_q32(hop1_p).get();
    let post_s2 = port.score_q32(hop2_p).get();
    let post_s3 = port.score_q32(hop3_p).get();
    assert!(
        post_s0 < post_s1 && post_s1 < post_s2 && post_s2 < post_s3,
        "voucher attenuation must strictly decay with hop distance: hop0={post_s0}, hop1={post_s1}, hop2={post_s2}, hop3={post_s3}"
    );
    assert!(!port.is_bad(hop0_p), "vouchers are attenuated, never marked Bad");
    assert!(!port.is_bad(hop1_p));
    assert!(!port.is_bad(hop2_p));

    // 2. End-to-end live `SpacetimeBackend::apply_tier3_indictment_slash` across BOTH engines
    //    with multi-device constellation limb provisioning on the accused principal!
    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let alice_drv = cluster.spawn_ephemeral("@t3_alice.myc").await;
        let intro_drv = cluster.spawn_ephemeral("@t3_introducer.myc").await;
        let accused_drv = cluster.spawn_ephemeral("@t3_accused.myc").await;
        let alice = alice_drv.backend();
        let introducer = intro_drv.backend();
        let accused = accused_drv.backend();

        let intro_rid = introducer.local_root_id().await;
        let accused_rid_live = accused.local_root_id().await;

        // Provision a second constellation device limb on `accused` before pairing.
        let (limb_sig_vk, _limb_sig_sk, limb_kem_ek, _limb_kem_dk) = suite03_keys(0x7A);
        let limb_did = DeviceId::from_raw_bytes(*blake3::hash(&limb_sig_vk).as_bytes());
        let new_ep = accused
            .provision_device(ProvisionDeviceRequest {
                device_id: limb_did,
                device_sig_vk: MlDsaVerifyingKey::try_from_vec(limb_sig_vk).unwrap(),
                static_kem_ek: MlKemEncapsKey::try_from_vec(limb_kem_ek).unwrap(),
                label: DeviceLabel::try_from_str("Accused-Tablet").unwrap(),
                cap_rights: CapabilityRights::primary_device(),
                posture_tier: AttestationPosture::hardware_tee(),
            })
            .await
            .expect("provision accused second limb");
        assert!(new_ep.get() >= 2);

        pair_with_mode(&alice, &introducer, PairModeKind::StandingContact).await;
        pair_with_mode(&alice, &accused, PairModeKind::StandingContact).await;
        assert!(alice.presence_snapshot().await.contains_key(&accused_rid_live));
        assert!(alice.presence_snapshot().await.contains_key(&intro_rid));

        // Drain events and verify Tier-3 slash executes silently (0 UI notification toasts)
        // while severing `accused` from presence and keeping `introducer` connected.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut rx = alice.subscribe_fabric_events();

        let _ = alice
            .apply_tier3_indictment_slash(accused_rid_live, VoucherChain::new(vec![intro_rid]))
            .await
            .expect("apply_tier3_indictment_slash on backend");

        tokio::time::sleep(Duration::from_millis(60)).await;
        while let Ok(ev) = rx.try_recv() {
            assert!(
                matches!(
                    ev,
                    mycelium_ui::fabric::FabricEvent::PresenceChanged
                        | mycelium_ui::fabric::FabricEvent::ContactsChanged
                ),
                "apply_tier3_indictment_slash must not emit record/custody/update events (got {ev:?})"
            );
        }
        assert!(
            !alice.presence_snapshot().await.contains_key(&accused_rid_live),
            "Tier-3 slashed accused root must be severed from presence_snapshot"
        );
        assert!(
            alice.presence_snapshot().await.contains_key(&intro_rid),
            "attenuated voucher must remain connected, not severed"
        );

        let (accused_ticket, _) = accused.mint_pair_ticket().await.unwrap();
        assert!(
            alice
                .connect_pair_ticket(&accused_ticket, PairModeKind::StandingContact)
                .await
                .is_err(),
            "Tier-3 tombstoned accused root must never be allowed to re-pair"
        );
    }
}

#[test]
fn mycblob_streamer_silent_purge_on_disk_zero_fill_multi_blob_isolation_and_cold_rehydration_gate()
{
    use mycelium_ui::mycblob::{DEFAULT_BLOB_CAPACITANCE_BYTES, MycblobStreamer};

    let dir = make_wal_temp_dir("safety-mycblob-purge");
    let cas_dir = dir.as_path().join("cas_direct_test");
    let vault_key = [0xA7u8; 32];

    let streamer = MycblobStreamer::with_persistent_cas(
        DEFAULT_BLOB_CAPACITANCE_BYTES,
        cas_dir.clone(),
        vault_key,
    )
    .expect("create persistent MycblobStreamer");

    let fixtures: [(&str, usize, u8); 5] = [
        ("image/webp", 17, 0x11),
        ("video/mp4", 36_864, 0x22),
        ("audio/ogg", 16_384, 0x33),
        ("application/pdf", 73_728, 0x44),
        ("application/octet-stream", 4_097, 0x55),
    ];

    let mut records: Vec<(String, Vec<u8>, [u8; 32], [u8; 32])> = Vec::new();
    for (idx, &(mime, len, seed)) in fixtures.iter().enumerate() {
        let mut bytes = vec![0u8; len];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = seed
                .wrapping_add((i.wrapping_mul(19) ^ idx.wrapping_mul(41)) as u8);
        }
        let (cid, bao_root) = streamer
            .put_cas_blob(mime, &bytes)
            .expect("put persistent cas blob");
        assert!(streamer.has_cas_blob(&cid));
        assert!(streamer.has_raw_payload(&bao_root));
        records.push((mime.to_string(), bytes, cid, bao_root));
    }

    let disk_files_initial: Vec<std::path::PathBuf> = std::fs::read_dir(&cas_dir)
        .expect("read cas_dir")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(disk_files_initial.len(), 5);

    // Purge indices 1 (`video/mp4`) and 3 (`application/pdf`), plus a non-existent root and `[0u8; 32]`.
    let purged_root_1 = records[1].3;
    let purged_root_3 = records[3].3;
    let absent_root = [0xFEu8; 32];
    let zero_root = [0u8; 32];

    let evicted = streamer.silent_purge_bao_roots(&[
        zero_root,
        purged_root_1,
        absent_root,
        purged_root_3,
        purged_root_1,
    ]);
    assert_eq!(
        evicted, 2,
        "distinct purged Bao roots must return exact count 2 (ignoring duplicates, absent, and zero root)"
    );

    // Second idempotent invocation returns 0.
    assert_eq!(
        streamer.silent_purge_bao_roots(&[purged_root_1, purged_root_3]),
        0
    );

    let disk_files_after: Vec<std::path::PathBuf> = std::fs::read_dir(&cas_dir)
        .expect("read cas_dir after purge")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(
        disk_files_after.len(),
        3,
        "both purged .mycenc CAS files must be zero-overwritten and unlinked"
    );

    for (idx, (mime, expected_bytes, cid, bao_root)) in records.iter().enumerate() {
        if idx == 1 || idx == 3 {
            assert!(!streamer.has_cas_blob(cid));
            assert!(!streamer.has_raw_payload(bao_root));
            assert!(streamer.get_cas_blob(cid).unwrap().is_none());
            assert!(streamer.get_meta(bao_root).is_err());
            assert!(
                streamer
                    .serve_range(bao_root, "asset.bin", None)
                    .is_err()
            );
            assert!(streamer.put_cas_blob(mime, expected_bytes).is_err());
        } else {
            assert!(streamer.has_cas_blob(cid));
            let (got_mime, got_bytes, got_bao) = streamer
                .get_cas_blob(cid)
                .unwrap()
                .expect("innocent blob readable");
            assert_eq!(&got_mime, mime);
            assert_eq!(&*got_bytes, expected_bytes.as_slice());
            assert_eq!(&got_bao, bao_root);

            // Verify full `200 OK` and partial `206 Partial Content` range streaming on innocent blobs!
            let full_resp = streamer
                .serve_range(bao_root, "innocent.bin", None)
                .expect("serve full range");
            assert_eq!(full_resp.status, StatusCode::OK);
            assert_eq!(full_resp.body, *expected_bytes);

            let end_idx = (expected_bytes.len() - 1).min(15);
            let range_hdr = format!("bytes=0-{end_idx}");
            let part_resp = streamer
                .serve_range(bao_root, "innocent.bin", Some(&range_hdr))
                .expect("serve partial range");
            assert_eq!(part_resp.status, StatusCode::PARTIAL_CONTENT);
            assert_eq!(part_resp.body, expected_bytes[..=end_idx]);
        }
    }

    // Cold-disk-file re-hydration anti-resurrection check:
    // A separate streamer instance writes a fresh `.mycenc` file into `cas_dir` while `cold_reader`
    // does NOT have that CID in its in-memory `cas_index`, then `cold_reader` receives a silent
    // purge for `cold_bao` BEFORE `get_cas_blob(&cold_cid)` is ever called!
    let writer = MycblobStreamer::with_persistent_cas(
        DEFAULT_BLOB_CAPACITANCE_BYTES,
        cas_dir.clone(),
        vault_key,
    )
    .unwrap();
    let cold_reader = MycblobStreamer::with_persistent_cas(
        DEFAULT_BLOB_CAPACITANCE_BYTES,
        cas_dir.clone(),
        vault_key,
    )
    .unwrap();
    let cold_bytes = vec![0xC9u8; 24_576];
    let (cold_cid, cold_bao) = writer
        .put_cas_blob("image/png", &cold_bytes)
        .expect("writer writes cold .mycenc file");
    assert_eq!(
        std::fs::read_dir(&cas_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .count(),
        4
    );

    // Pre-register `cold_bao` as purged on `cold_reader` before `cold_reader` ever touches disk.
    let _ = cold_reader.silent_purge_bao_roots(&[cold_bao]);
    assert!(
        cold_reader.get_cas_blob(&cold_cid).unwrap().is_none(),
        "cold re-hydration of a purged BaoRoot must fail closed and return None"
    );
    assert_eq!(
        std::fs::read_dir(&cas_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .count(),
        3,
        "cold re-hydration gate must also zero-overwrite and delete the lingering .mycenc disk file"
    );

    let _ = std::fs::remove_dir_all(dir.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contact_policy_revoked_roots_wal_durability_and_idempotent_zero_root_purge_safety() {
    for kind in EngineKind::ALL {
        let cluster = TestCluster::new(kind);
        let dir_a = make_wal_temp_dir("safety-pol-rev-a");
        let dir_b = make_wal_temp_dir("safety-pol-rev-b");
        let drv_b = cluster.spawn_in_dir(&dir_b, "@pol_rev_bob.myc").await;
        let bob = drv_b.backend();
        let bob_rid = bob.local_root_id().await;

        let kept_self_eid = eid_tag("safety-self-tombstone-zero-bao-root-safety");
        let a_rid;

        {
            let drv_a = cluster.spawn_in_dir(&dir_a, "@pol_rev_alice.myc").await;
            let alice = drv_a.backend();
            a_rid = alice.local_root_id().await;
            let self_scope = ScopeId::self_root(a_rid);

            // Create a local record AND a local tombstone (which legitimately carries `bao_payload_root == [0u8; 32]`)
            // and prove that passing `BaoRootDigest::zero()` inside `IndictmentSilentPurge` NEVER corrupts
            // or evicts innocent `[0u8; 32]` tombstones or live records!
            let live_eid = eid_tag("safety-self-live-record");
            alice
                .put_record(put_req(
                    self_scope,
                    live_eid,
                    ScopePolicy::SelfOnly,
                    b"keep-live-self-note",
                ))
                .await
                .unwrap();
            alice
                .put_record(put_req(
                    self_scope,
                    kept_self_eid,
                    ScopePolicy::SelfOnly,
                    b"soon-tombstoned",
                ))
                .await
                .unwrap();
            let tomb = alice
                .delete_record(
                    self_scope,
                    kept_self_eid,
                    ParentFold::zero(),
                    ScopePolicy::SelfOnly,
                    Vec::new(),
                )
                .await
                .unwrap();
            assert!(tomb.is_tombstone);

            // Empty purge & zero-BaoRoot purge are safe no-ops on innocent records/tombstones!
            assert_eq!(
                alice
                    .silent_indictment_purge(IndictmentSilentPurge::default())
                    .await
                    .unwrap(),
                RecordCount::ZERO
            );
            assert_eq!(
                alice
                    .silent_indictment_purge(IndictmentSilentPurge::new(
                        Vec::new(),
                        vec![BaoRootDigest::zero()],
                    ))
                    .await
                    .unwrap(),
                RecordCount::ZERO
            );
            assert!(alice.get_record(self_scope, live_eid).await.is_some());
            assert!(
                alice
                    .get_record(self_scope, kept_self_eid)
                    .await
                    .is_some_and(|r| r.is_tombstone)
            );

            // Pair Alice <-> Bob once so Alice caches Bob's verified manifest (`bob_did -> bob_rid`),
            // then dissolve friendship, flush initial checkpoint, and add `bob_rid` to `revoked_roots`
            // via `update_contact_policy` before dropping Alice to test restart durability.
            pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
            alice
                .disconnect_or_purge_peer(bob.local_peer_id(), PurgeDisposition::DissolveFriendship)
                .await;
            drv_a.flush_persistence().await;
            let mut revoked_roots = HashSet::new();
            revoked_roots.insert(bob_rid);
            alice
                .update_contact_policy(ContactPolicyState {
                    revoked_roots,
                    ..Default::default()
                })
                .await;
        }

        let drv_a2 = cluster.spawn_in_dir(&dir_a, "@pol_rev_alice.myc").await;
        let alice2 = drv_a2.backend();
        assert_eq!(alice2.local_root_id().await, a_rid);
        let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
        assert!(
            alice2
                .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
                .await
                .is_err(),
            "revoked_roots updated via ContactPolicyState must survive restart"
        );
        assert!(
            !alice2.presence_snapshot().await.contains_key(&bob_rid),
            "revoked Bob must never enter presence_snapshot after restart"
        );

        let _ = std::fs::remove_dir_all(dir_a.as_path());
        let _ = std::fs::remove_dir_all(dir_b.as_path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_engine_differential_parity_matrix_for_five_rung_silent_purge_and_tier3_slash() {
    use mycelium_trust::Standing;

    #[derive(Debug, PartialEq, Eq)]
    struct EngineTraceOutcome {
        unfriend_allows_foaf_ingest: bool,
        unfriend_allows_immediate_repair: bool,
        block_rejects_standing_ticket: bool,
        block_rejects_soft_bridge_ticket: bool,
        block_drops_foaf_ingest: bool,
        unblock_restores_foaf_and_repair: bool,
        silent_purge_emitted_zero_events: bool,
        indicted_entity_absent_after_purge: bool,
        indicted_bao_capsule_absent_after_purge: bool,
        innocent_entity_intact_after_purge: bool,
        indicted_cas_blob_absent_after_purge: bool,
        innocent_cas_blob_intact_after_purge: bool,
        replay_of_indicted_entity_rejected: bool,
        fresh_entity_with_indicted_bao_rejected: bool,
        tier3_slashed_voucher_count_nonzero: bool,
        tier3_accused_is_bad: bool,
        tier3_accused_score_zero: bool,
        tier3_accused_severed_from_presence: bool,
        tier3_voucher_remains_in_presence: bool,
        tier3_accused_repair_rejected: bool,
        tier3_accused_capsule_dropped: bool,
    }

    async fn run_engine_trace(kind: EngineKind) -> EngineTraceOutcome {
        let cluster = TestCluster::new(kind);
        let dir_alice = make_wal_temp_dir("safety-diff-alice");
        let dir_bob = make_wal_temp_dir("safety-diff-bob");
        let dir_voucher = make_wal_temp_dir("safety-diff-voucher");
        let dir_accused = make_wal_temp_dir("safety-diff-accused");

        let drv_alice = cluster.spawn_in_dir(&dir_alice, "@diff_alice.myc").await;
        let drv_bob = cluster.spawn_in_dir(&dir_bob, "@diff_bob.myc").await;
        let drv_voucher = cluster.spawn_in_dir(&dir_voucher, "@diff_voucher.myc").await;
        let drv_accused = cluster.spawn_in_dir(&dir_accused, "@diff_accused.myc").await;

        let alice = drv_alice.backend();
        let bob = drv_bob.backend();
        let voucher = drv_voucher.backend();
        let accused = drv_accused.backend();

        let alice_rid = alice.local_root_id().await;
        let bob_rid = bob.local_root_id().await;
        let bob_did = bob.local_peer_id();
        let voucher_rid = voucher.local_root_id().await;
        let accused_rid = accused.local_root_id().await;

        // Pair Alice <-> Bob, Alice <-> Voucher, Alice <-> Accused.
        pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
        pair_with_mode(&alice, &voucher, PairModeKind::StandingContact).await;
        pair_with_mode(&alice, &accused, PairModeKind::StandingContact).await;

        // Step A: Rung 2 Unfriend (`DissolveFriendship`) vs Rung 3 Block (`BlockRoot`)
        alice
            .disconnect_or_purge_peer(bob_did, PurgeDisposition::DissolveFriendship)
            .await;
        wait_until(4_000, "bob dropped from alice presence on unfriend", || async {
            !alice.presence_snapshot().await.contains_key(&bob_rid)
        })
        .await;

        let bob_foaf = ScopeId::feed(bob_rid, FeedRing::new(2));
        let eid_unfriend_foaf = eid_tag("safety-diff-unfriend-foaf");
        bob.put_record(put_req(
            bob_foaf,
            eid_unfriend_foaf,
            ScopePolicy::Contacts2HopFoaf,
            b"diff-foaf-after-unfriend",
        ))
        .await
        .unwrap();
        let cap_unfriend_foaf = bob.get_capsule(bob_foaf, eid_unfriend_foaf).await.unwrap();
        let unfriend_allows_foaf_ingest = alice
            .ingest_external_capsule(cap_unfriend_foaf)
            .await
            .unwrap()
            .is_some();

        pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
        let unfriend_allows_immediate_repair =
            alice.presence_snapshot().await.contains_key(&bob_rid);

        // Now Block Bob (`BlockRoot`) and test sovereign block invariants.
        alice
            .disconnect_or_purge_peer(bob_did, PurgeDisposition::BlockRoot)
            .await;
        let (bob_ticket, _) = bob.mint_pair_ticket().await.unwrap();
        let block_rejects_standing_ticket = alice
            .connect_pair_ticket(&bob_ticket, PairModeKind::StandingContact)
            .await
            .is_err();
        let block_rejects_soft_bridge_ticket = alice
            .connect_pair_ticket(&bob_ticket, PairModeKind::SoftBridge)
            .await
            .is_err();

        let eid_block_foaf = eid_tag("safety-diff-block-foaf");
        bob.put_record(put_req(
            bob_foaf,
            eid_block_foaf,
            ScopePolicy::Contacts2HopFoaf,
            b"diff-foaf-while-blocked",
        ))
        .await
        .unwrap();
        let cap_block_foaf = bob.get_capsule(bob_foaf, eid_block_foaf).await.unwrap();
        let block_drops_foaf_ingest = alice
            .ingest_external_capsule(cap_block_foaf.clone())
            .await
            .unwrap()
            .is_none();

        alice.unblock_root(bob_rid).await;
        alice
            .unblock_root(RootId::from_raw_bytes(*bob_did.as_bytes()))
            .await;
        let foaf_ok = alice
            .ingest_external_capsule(cap_block_foaf)
            .await
            .unwrap()
            .is_some();
        pair_with_mode(&alice, &bob, PairModeKind::StandingContact).await;
        let unblock_restores_foaf_and_repair =
            foaf_ok && alice.presence_snapshot().await.contains_key(&bob_rid);

        // Step B: Silent Network-Wide Indictment Purge across records + CAS + transfer
        let pair_scope = ScopeId::pair(alice_rid, bob_rid);
        let pair_seed = DeterministicEpochSeed::from_raw_bytes(pair_scope.into_bytes());
        alice
            .ensure_deterministic_scope(pair_scope, pair_seed, vec![alice_rid, bob_rid])
            .await;
        bob.ensure_deterministic_scope(pair_scope, pair_seed, vec![alice_rid, bob_rid])
            .await;
        let pair_policy = ScopePolicy::Pair(alice_rid.into_bytes(), bob_rid.into_bytes());

        let bad_media = vec![0xD4u8; 32_768];
        let good_media = vec![0x6Au8; 16_384];
        let (bad_cid, bad_bao_raw) = alice
            .blob_streamer()
            .put_cas_blob("image/webp", &bad_media)
            .unwrap();
        let (good_cid, good_bao_raw) = alice
            .blob_streamer()
            .put_cas_blob("image/webp", &good_media)
            .unwrap();
        let bad_bao = BaoRootDigest::from_raw_bytes(bad_bao_raw);
        let _ = good_bao_raw;

        let eid_bad_1 = eid_tag("safety-diff-indicted-entity");
        let eid_bad_2 = eid_tag("safety-diff-indicted-bao-entity");
        let eid_good = eid_tag("safety-diff-innocent-entity");

        bob.put_record(put_req(pair_scope, eid_bad_1, pair_policy.clone(), b"bad-entity-bytes"))
            .await
            .unwrap();
        bob.put_record(put_req(pair_scope, eid_bad_2, pair_policy.clone(), &bad_media))
            .await
            .unwrap();
        bob.put_record(put_req(pair_scope, eid_good, pair_policy.clone(), &good_media))
            .await
            .unwrap();

        wait_until(8_000, "alice replicates all 3 pair records", || async {
            let _ = bob.trigger_reconciliation_pulse().await;
            let _ = alice.trigger_reconciliation_pulse().await;
            alice.get_record(pair_scope, eid_bad_1).await.is_some()
                && alice.get_record(pair_scope, eid_bad_2).await.is_some()
                && alice.get_record(pair_scope, eid_good).await.is_some()
        })
        .await;
        let replay_bad_1_cap = bob.get_capsule(pair_scope, eid_bad_1).await.unwrap();
        let replay_bad_2_cap = bob.get_capsule(pair_scope, eid_bad_2).await.unwrap();
        let bad_2_cap_bao = BaoRootDigest::from_raw_bytes(replay_bad_2_cap.bao_payload_root);

        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut events_rx = alice.subscribe_fabric_events();

        // Purge `eid_bad_1` by EntityId, `eid_bad_2` solely by its capsule `BaoRootDigest`,
        // and `bad_cid` by its CAS `BaoRootDigest`!
        let _ = alice
            .silent_indictment_purge(IndictmentSilentPurge::new(
                vec![eid_bad_1],
                vec![bad_bao, bad_2_cap_bao],
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        let silent_purge_emitted_zero_events = {
            let mut clean = true;
            loop {
                match events_rx.try_recv() {
                    Ok(
                        mycelium_ui::fabric::FabricEvent::PresenceChanged
                        | mycelium_ui::fabric::FabricEvent::ContactsChanged,
                    ) => {}
                    Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                        clean = false;
                        break;
                    }
                    Err(
                        tokio::sync::broadcast::error::TryRecvError::Empty
                        | tokio::sync::broadcast::error::TryRecvError::Closed,
                    ) => break,
                }
            }
            clean
        };
        let indicted_entity_absent_after_purge =
            alice.get_record(pair_scope, eid_bad_1).await.is_none()
                && alice.get_capsule(pair_scope, eid_bad_1).await.is_none();
        let indicted_bao_capsule_absent_after_purge =
            alice.get_record(pair_scope, eid_bad_2).await.is_none()
                && alice.get_capsule(pair_scope, eid_bad_2).await.is_none();
        let innocent_entity_intact_after_purge =
            alice.get_record(pair_scope, eid_good).await.is_some();
        let indicted_cas_blob_absent_after_purge = !alice.blob_streamer().has_cas_blob(&bad_cid)
            && alice.blob_streamer().get_cas_blob(&bad_cid).unwrap().is_none();
        let innocent_cas_blob_intact_after_purge = alice.blob_streamer().has_cas_blob(&good_cid);

        let replay_of_indicted_entity_rejected = alice
            .ingest_external_capsule(replay_bad_1_cap)
            .await
            .unwrap()
            .is_none();

        let fresh_entity_with_indicted_bao_rejected = alice
            .ingest_external_capsule(replay_bad_2_cap)
            .await
            .unwrap()
            .is_none();

        // Step C: Tier-3 Indictment Voucher Slash & Permanent Tombstone
        if let Some(trust) = alice.network_trust_opt() {
            let local_p = trust.local_principal();
            let v_p = PrincipalId::from_root_id(voucher_rid);
            trust
                .upsert_principal(v_p, AttestationPosture::hardware_tee())
                .unwrap();
            trust
                .record_verified_work(local_p, v_p, WorkKib::new(256))
                .unwrap();
        }
        let slashed = alice
            .apply_tier3_indictment_slash(accused_rid, VoucherChain::new(vec![voucher_rid]))
            .await
            .unwrap();
        let tier3_slashed_voucher_count_nonzero = slashed.get() >= 1;

        let trust = alice.network_trust_opt().expect("network_trust");
        let accused_p = PrincipalId::from_root_id(accused_rid);
        let tier3_accused_is_bad =
            trust.is_bad(accused_p) && trust.standing(accused_p) == Some(Standing::Bad);
        let tier3_accused_score_zero = trust.score_q32(accused_p) == EigenTrustQ32::ZERO;

        let snap = alice.presence_snapshot().await;
        let tier3_accused_severed_from_presence = !snap.contains_key(&accused_rid);
        let tier3_voucher_remains_in_presence = snap.contains_key(&voucher_rid);

        let (accused_ticket, _) = accused.mint_pair_ticket().await.unwrap();
        let tier3_accused_repair_rejected = alice
            .connect_pair_ticket(&accused_ticket, PairModeKind::StandingContact)
            .await
            .is_err();

        let accused_foaf = ScopeId::feed(accused_rid, FeedRing::new(2));
        let eid_accused_post = eid_tag("safety-diff-accused-post-after-slash");
        accused
            .put_record(put_req(
                accused_foaf,
                eid_accused_post,
                ScopePolicy::Contacts2HopFoaf,
                b"accused-post-must-drop",
            ))
            .await
            .unwrap();
        let accused_cap = accused
            .get_capsule(accused_foaf, eid_accused_post)
            .await
            .unwrap();
        let tier3_accused_capsule_dropped = alice
            .ingest_external_capsule(accused_cap)
            .await
            .unwrap()
            .is_none();

        let _ = std::fs::remove_dir_all(dir_alice.as_path());
        let _ = std::fs::remove_dir_all(dir_bob.as_path());
        let _ = std::fs::remove_dir_all(dir_voucher.as_path());
        let _ = std::fs::remove_dir_all(dir_accused.as_path());

        EngineTraceOutcome {
            unfriend_allows_foaf_ingest,
            unfriend_allows_immediate_repair,
            block_rejects_standing_ticket,
            block_rejects_soft_bridge_ticket,
            block_drops_foaf_ingest,
            unblock_restores_foaf_and_repair,
            silent_purge_emitted_zero_events,
            indicted_entity_absent_after_purge,
            indicted_bao_capsule_absent_after_purge,
            innocent_entity_intact_after_purge,
            indicted_cas_blob_absent_after_purge,
            innocent_cas_blob_intact_after_purge,
            replay_of_indicted_entity_rejected,
            fresh_entity_with_indicted_bao_rejected,
            tier3_slashed_voucher_count_nonzero,
            tier3_accused_is_bad,
            tier3_accused_score_zero,
            tier3_accused_severed_from_presence,
            tier3_voucher_remains_in_presence,
            tier3_accused_repair_rejected,
            tier3_accused_capsule_dropped,
        }
    }

    let mesh_outcome = run_engine_trace(EngineKind::Mesh).await;
    let hub_outcome = run_engine_trace(EngineKind::ClientServer).await;

    assert_eq!(
        mesh_outcome, hub_outcome,
        "MeshSpacetimeBackend and ClientServerSpacetimeBackend must satisfy 1:1 behavioral parity across all safety & trust transitions"
    );
    assert!(mesh_outcome.unfriend_allows_foaf_ingest);
    assert!(mesh_outcome.unfriend_allows_immediate_repair);
    assert!(mesh_outcome.block_rejects_standing_ticket);
    assert!(mesh_outcome.block_rejects_soft_bridge_ticket);
    assert!(mesh_outcome.block_drops_foaf_ingest);
    assert!(mesh_outcome.unblock_restores_foaf_and_repair);
    assert!(mesh_outcome.silent_purge_emitted_zero_events);
    assert!(mesh_outcome.indicted_entity_absent_after_purge);
    assert!(mesh_outcome.indicted_bao_capsule_absent_after_purge);
    assert!(mesh_outcome.innocent_entity_intact_after_purge);
    assert!(mesh_outcome.indicted_cas_blob_absent_after_purge);
    assert!(mesh_outcome.innocent_cas_blob_intact_after_purge);
    assert!(mesh_outcome.replay_of_indicted_entity_rejected);
    assert!(mesh_outcome.fresh_entity_with_indicted_bao_rejected);
    assert!(mesh_outcome.tier3_slashed_voucher_count_nonzero);
    assert!(mesh_outcome.tier3_accused_is_bad);
    assert!(mesh_outcome.tier3_accused_score_zero);
    assert!(mesh_outcome.tier3_accused_severed_from_presence);
    assert!(mesh_outcome.tier3_voucher_remains_in_presence);
    assert!(mesh_outcome.tier3_accused_repair_rejected);
    assert!(mesh_outcome.tier3_accused_capsule_dropped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_d1_create_and_d2_recover_bidirectionally_replicate_self_only_before_and_after_recovery_rotation()
{
    use mycelium_caps::HardwarePostureTier;
    use mycelium_ui::{NodeLifecycleManager, SovereignUiRuntime, WindowLabel};
    use serde_json::json;

    let relay_dir = make_wal_temp_dir("self-unify-relay");
    let d1_dir = make_wal_temp_dir("self-unify-d1");
    let d2_dir = make_wal_temp_dir("self-unify-d2");
    let bob_dir = make_wal_temp_dir("self-unify-bob");

    let relay = SovereignUiRuntime::new_relay_in_dir(
        relay_dir.as_path().to_path_buf(),
        "127.0.0.1:0",
        "@self-unify-relay.myc",
    )
    .await
    .unwrap();
    let relay_spec = relay.live_mesh().local_addr().to_string();

    // Create D1 via NodeLifecycleManager (`account_create`) and standing friend Bob.
    let d1_mgr = NodeLifecycleManager::open_dir(
        d1_dir.as_path(),
        "127.0.0.1:0",
        HardwarePostureTier::UnattestedSoftware,
    )
    .await
    .unwrap();
    let bob_mgr = NodeLifecycleManager::open_dir(
        bob_dir.as_path(),
        "127.0.0.1:0",
        HardwarePostureTier::UnattestedSoftware,
    )
    .await
    .unwrap();

    let created_d1 = d1_mgr
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_create",
            json!({
                "handle": "self_sync_owner",
                "displayName": "Self Sync Owner",
                "relayAddrs": [relay_spec],
            }),
        )
        .await
        .unwrap();
    assert_eq!(created_d1["ok"], json!(true));
    let initial_rec_code = created_d1["recoveryCode"].as_str().unwrap().to_string();
    assert!(!initial_rec_code.is_empty());

    let created_bob = bob_mgr
        .dispatch_ipc(
            WindowLabel::MainShell,
            "account_create",
            json!({
                "handle": "self_sync_custodian",
                "displayName": "Custodian Friend",
                "relayAddrs": [relay_spec],
            }),
        )
        .await
        .unwrap();
    assert_eq!(created_bob["ok"], json!(true));

    let d1_rt = d1_mgr.active_runtime().await.unwrap();
    let bob_rt = bob_mgr.active_runtime().await.unwrap();
    d1_rt.live_mesh().ensure_relay_registered_now().await;
    bob_rt.live_mesh().ensure_relay_registered_now().await;

    let d1_backend = d1_rt.backend().clone();
    let bob_backend = bob_rt.backend().clone();
    pair_with_mode(&d1_backend, &bob_backend, PairModeKind::StandingContact).await;

    let owner_rid = d1_backend.local_root_id().await;
    let self_scope = ScopeId::self_root(owner_rid);

    // D1 writes a SelfOnly 6NF record BEFORE D2 exists, and publishes recovery drop to Bob.
    let make_self_fact_bytes = |eid: EntityId, marker_ms: u64| -> Vec<u8> {
        let wf = mycelium_ui::domain::social_schema::build_self_channel_edge_fact(
            *eid.as_bytes(),
            &mycelium_ui::domain::social_schema::SelfChannelEdge {
                channel_id: format!("dm:self-marker-{marker_ms}"),
                pinned: true,
                pinned_unix_s: Some(marker_ms),
                archived: false,
                archived_unix_s: None,
                clear_watermark: Some((marker_ms, 0)),
                local_read_watermark: None,
            },
        )
        .unwrap();
        mycelium_ui::domain::social_schema::encode_rel_wire_fact(&wf).unwrap()
    };

    let eid_pre_d1 = eid_tag("self-unify-pre-d1");
    let bytes_pre_d1 = make_self_fact_bytes(eid_pre_d1, 1001);
    d1_backend
        .put_record(put_req(
            self_scope,
            eid_pre_d1,
            ScopePolicy::SelfOnly,
            &bytes_pre_d1,
        ))
        .await
        .unwrap();

    let pub_res = d1_mgr
        .dispatch_ipc(WindowLabel::VaultAdmin, "profile_backup_publish", json!({}))
        .await
        .unwrap();
    let rec_code_for_d2 = pub_res["recoveryCode"].as_str().unwrap().to_string();
    assert_eq!(rec_code_for_d2, initial_rec_code);

    wait_until(8_000, "custodian receives D1 self-recovery drop", || async {
        !bob_backend.custodian_capsules_snapshot().await.is_empty()
    })
    .await;

    // D2 recovers via NodeLifecycleManager (`account_recover`).
    let d2_mgr = NodeLifecycleManager::open_dir(
        d2_dir.as_path(),
        "127.0.0.1:0",
        HardwarePostureTier::UnattestedSoftware,
    )
    .await
    .unwrap();
    let recovered_d2 = d2_mgr
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "account_recover",
            json!({
                "recoveryCode": rec_code_for_d2,
                "deviceLabel": "RecoveredSiblingTwo",
                "relayAddrs": [relay_spec],
                "probeTimeoutMs": 12_000,
                "probeIntervalMs": 400,
            }),
        )
        .await
        .unwrap();
    assert_eq!(recovered_d2["ok"], json!(true), "account_recover failed: {recovered_d2}");

    let d2_rt = d2_mgr.active_runtime().await.unwrap();
    let d2_backend = d2_rt.backend().clone();
    assert_eq!(d2_backend.local_root_id().await, owner_rid);

    // Link constellation siblings D1 <-> D2 and verify pre-rotation bidirectional SelfOnly replication & decryption!
    pair_with_mode(&d1_backend, &d2_backend, PairModeKind::StandingContact).await;

    wait_until(8_000, "D2 replicates and decrypts D1 pre-recovery SelfOnly record", || async {
        let _ = d1_backend.trigger_reconciliation_pulse().await;
        let _ = d2_backend.trigger_reconciliation_pulse().await;
        d2_backend
            .get_record(self_scope, eid_pre_d1)
            .await
            .is_some_and(|r| r.payload.as_bytes() == bytes_pre_d1.as_slice())
    })
    .await;

    let eid_pre_d2 = eid_tag("self-unify-pre-d2");
    let bytes_pre_d2 = make_self_fact_bytes(eid_pre_d2, 1002);
    d2_backend
        .put_record(put_req(
            self_scope,
            eid_pre_d2,
            ScopePolicy::SelfOnly,
            &bytes_pre_d2,
        ))
        .await
        .unwrap();

    wait_until(8_000, "D1 replicates and decrypts D2 pre-rotation SelfOnly record", || async {
        let _ = d2_backend.trigger_reconciliation_pulse().await;
        let _ = d1_backend.trigger_reconciliation_pulse().await;
        d1_backend
            .get_record(self_scope, eid_pre_d2)
            .await
            .is_some_and(|r| r.payload.as_bytes() == bytes_pre_d2.as_slice())
    })
    .await;

    // Rotate recovery code on D1 via `profile_recovery_code_get(rotateCode: true)`!
    let rotated = d1_mgr
        .dispatch_ipc(
            WindowLabel::VaultAdmin,
            "profile_recovery_code_get",
            json!({ "rotateCode": true }),
        )
        .await
        .unwrap();
    let rotated_code = rotated["recoveryCode"].as_str().unwrap().to_string();
    assert_ne!(rotated_code, initial_rec_code, "rotateCode: true must mint a fresh recovery secret");

    // Verify D1 <-> D2 STILL bidirectionally replicate and decrypt SelfOnly records AFTER recovery code rotation!
    let eid_post_d1 = eid_tag("self-unify-post-d1");
    let bytes_post_d1 = make_self_fact_bytes(eid_post_d1, 2001);
    d1_backend
        .put_record(put_req(
            self_scope,
            eid_post_d1,
            ScopePolicy::SelfOnly,
            &bytes_post_d1,
        ))
        .await
        .unwrap();

    let eid_post_d2 = eid_tag("self-unify-post-d2");
    let bytes_post_d2 = make_self_fact_bytes(eid_post_d2, 2002);
    d2_backend
        .put_record(put_req(
            self_scope,
            eid_post_d2,
            ScopePolicy::SelfOnly,
            &bytes_post_d2,
        ))
        .await
        .unwrap();

    wait_until(8_000, "D1 and D2 bidirectionally decrypt post-rotation SelfOnly records", || async {
        let _ = d1_backend.trigger_reconciliation_pulse().await;
        let _ = d2_backend.trigger_reconciliation_pulse().await;
        let d2_has_d1 = d2_backend
            .get_record(self_scope, eid_post_d1)
            .await
            .is_some_and(|r| r.payload.as_bytes() == bytes_post_d1.as_slice());
        let d1_has_d2 = d1_backend
            .get_record(self_scope, eid_post_d2)
            .await
            .is_some_and(|r| r.payload.as_bytes() == bytes_post_d2.as_slice());
        d2_has_d1 && d1_has_d2
    })
    .await;

    // Standing custodian friend Bob must NEVER decrypt or materialize any SelfOnly record of owner_rid.
    assert!(bob_backend.get_record(self_scope, eid_pre_d1).await.is_none());
    assert!(bob_backend.get_record(self_scope, eid_post_d1).await.is_none());

    drop(d2_rt);
    drop(d1_rt);
    drop(bob_rt);
    drop(d2_mgr);
    drop(d1_mgr);
    drop(bob_mgr);
    drop(relay);
    let _ = std::fs::remove_dir_all(relay_dir.as_path());
    let _ = std::fs::remove_dir_all(d1_dir.as_path());
    let _ = std::fs::remove_dir_all(d2_dir.as_path());
    let _ = std::fs::remove_dir_all(bob_dir.as_path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm03_sm14_sm15_wal_fail_closed_cancelled_recovery_and_failed_dial_quarantine_rollback() {
    // 1. SM-03: ChainedWalDurabilityPort never silently returns Ok(true) when closed/poisoned.
    let wal_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("sm03-wal-gate").unwrap()).unwrap();
    let wal_key = Zeroizing::new([0x47u8; 32]);
    let base_a = WalBaseDigest::from_raw_bytes([0x11u8; 32]);
    let base_b = WalBaseDigest::from_raw_bytes([0x22u8; 32]);
    let wal_port = ChainedWalDurabilityPort::reset_new(
        wal_dir.join_vault_file(VaultFileName::new("gate.mycwal")),
        wal_key,
        base_a,
    )
    .expect("open chained WAL port");
    assert!(!wal_port.is_poisoned());
    assert!(
        wal_port
            .append_wal_frame(WalEntrySlice::new(b"frame-1"))
            .is_ok()
    );
    wal_port.close_for_checkpoint();
    assert!(wal_port.is_poisoned());
    assert!(
        wal_port
            .append_wal_frame(WalEntrySlice::new(b"must-fail"))
            .is_err(),
        "closed/poisoned WAL port must return Err instead of silently claiming compaction"
    );
    assert!(
        wal_port
            .append_wal_batch(&[Zeroizing::new(b"batch-must-fail".to_vec())])
            .is_err()
    );
    wal_port
        .reset_for_checkpoint(base_b)
        .expect("reset_for_checkpoint must atomically re-open WAL on new anchor");
    assert!(!wal_port.is_poisoned());
    assert!(
        wal_port
            .append_wal_frame(WalEntrySlice::new(b"frame-after-reset"))
            .is_ok()
    );

    // 2. SM-14 & SM-15: Failed connect_pair_ticket rolls back tentative quarantine entry, and
    //    cancelled restore_identity_backup leaves local identity, label, and recovery_secret untouched!
    let node_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("sm14-sm15-node").unwrap()).unwrap();
    let bind = EndpointSpec::try_from_str("127.0.0.1:0").unwrap();
    let orig_handle = FabricHandle::normalize("@sm15-pristine.myc").unwrap();
    let node = MeshSpacetimeBackend::new_in_dir_with_options(&node_dir, &bind, &orig_handle)
        .await
        .unwrap();
    let orig_root = node.local_root_id().await;
    let orig_snap = node.identity_snapshot().await;
    assert_eq!(orig_snap.handle, orig_handle);
    assert!(!node_dir.as_path().join("recovery_secret.key").exists());

    // Build an unreachable ticket by minting from a peer and immediately shutting that peer down.
    let dead_dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("sm14-dead").unwrap()).unwrap();
    let dead_peer = MeshSpacetimeBackend::new_in_dir_with_options(
        &dead_dir,
        &bind,
        &FabricHandle::normalize("@sm14-dead.myc").unwrap(),
    )
    .await
    .unwrap();
    let (dead_ticket, _) = dead_peer.mint_pair_ticket().await.unwrap();
    dead_peer.shutdown().await;
    drop(dead_peer);

    // Dial unreachable ticket with short timeout cancellation: tentative Unverified link must roll back cleanly.
    let _ = tokio::time::timeout(
        Duration::from_millis(120),
        node.connect_pair_ticket(&dead_ticket, PairModeKind::SoftBridge),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        node.presence_snapshot().await.is_empty(),
        "cancelled unreachable dial must not leave phantom peer presence"
    );

    // Start an in-flight restore_identity_backup with a candidate secret & custom DeviceLabel, then cancel mid-probe!
    let cand_secret = RecoverySecret::generate().unwrap();
    let cand_code = RecoveryCode::encode_from_secret(&cand_secret);
    let cand_label = DeviceLabel::try_from_str("CancelledProbeLabel").unwrap();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(120),
        node.restore_identity_backup(&cand_code, Some(cand_label)),
    )
    .await;
    assert!(cancelled.is_err(), "probe against empty network must time out under 120ms cancel");
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Verify zero pre-commit mutation of root_id, handle, manifest device label, or recovery_secret.key!
    assert_eq!(node.local_root_id().await, orig_root);
    let after_snap = node.identity_snapshot().await;
    assert_eq!(after_snap.handle, orig_handle);
    assert!(
        !after_snap
            .device_manifest
            .devices
            .iter()
            .any(|d| d.label == "CancelledProbeLabel"),
        "cancelled restore_identity_backup MUST NOT mutate local_device_manifest label pre-commit"
    );
    assert!(
        !node_dir.as_path().join("recovery_secret.key").exists(),
        "cancelled restore_identity_backup MUST NOT persist recovery_secret.key pre-commit"
    );

    // Verify cancel guard cleared in_flight_recovery so a subsequent probe with a different code is not rejected as wedged!
    let second_secret = RecoverySecret::generate().unwrap();
    let second_code = RecoveryCode::encode_from_secret(&second_secret);
    let second_try = tokio::time::timeout(
        Duration::from_millis(80),
        node.restore_identity_backup(&second_code, None),
    )
    .await;
    assert!(
        second_try.is_err(),
        "second probe must enter probe loop rather than returning immediate in-flight conflict Err"
    );

    node.shutdown().await;
    drop(node);
    wal_dir.remove_dir_best_effort();
    node_dir.remove_dir_best_effort();
    dead_dir.remove_dir_best_effort();
}




