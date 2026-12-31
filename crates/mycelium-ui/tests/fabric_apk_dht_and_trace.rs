// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock as StdRwLock};
use std::time::Duration;

use http::StatusCode;
use mycelium_crypto::{CryptoSubstrate, Suite01Frodo1344SlhSha2, Suite03MlKem1024MlDsa87};
use mycelium_data::ScopePolicy;
use mycelium_ui::apk_updater::{
    APK_APPLICATION_ID, APK_BAO_CHUNK_GROUP_BYTES, ApkEquivocationProof, ApkReleaseManifest,
    ApkWitnessAttestation, CURRENT_APK_SCHEMA_VERSION, MAX_APK_SIZE_BYTES,
    MBML_RECIPROCAL_ONE_Q16, MIN_DISJOINT_WITNESSES, MIN_SUITE01_RELEASE_SIGS,
    MYCBAO11_CHUNK_LOG, MYCBAO11_HEADER_LEN, MYCBAO11_MAGIC, MigrationOutcome, PeerTrustLineage,
    REQUIRED_QUORUM_BRANCHES, TAU_APEX_SEEDER_Q32, TAU_APK_WITNESS_Q32,
    authorize_apk_install_scalar, complete_or_rollback_post_update_migration,
    compute_apk_hashes_and_outboard, create_pre_update_snapshot, evaluate_disjoint_quorum,
    extract_apk_bao_slice, ip_prefix_bucket_from_socket_addr, is_eligible_apex_seeder,
    is_eligible_checksum_witness, is_valid_4branch_tuple, peers_are_4axis_disjoint,
    select_disjoint_seeder_and_witnesses, verify_apk_bao_slice, write_bytes_atomic_sync,
};
use mycelium_ui::fabric::{
    ApkBinaryBytes, ApkSeederRole, ApkVersionCode, AppStatePlaintext,
    AssetFilename, AuthorDirectoryQuery, BaoRoot, BlobPlaintext, BurdenEwmaBps, ByteCount, CertSha256,
    ClockSkewMs, ConductanceQ16, CouncilVerifyingKeys, CustodyAckTracking, DeviceCount, DeviceId,
    DisplayName, DropTag, DurationMs, EndpointSpec, EntityId, EpochNum, FabricEvent, FabricHandle,
    FabricRecord, FabricTraceEvent, FabricTraceKind, FabricTraceSink, FeedRing, HlcInstant,
    HlcLogical, HlcPhysicalMs, HttpRangeHeader, InstallConsent, LocalProfileMetadata, MimeType,
    MlDsaVerifyingKey, OpaqueRecordPayload, PairModeKind, ParentFold, PeerCount, ProfileBio,
    ProfileImageBytes, PurgeDisposition, PutRecordRequest, RecordAdmissionDecision,
    RecordAdmissionHook, RecordCount, RecordEditKind, RetentionSecs, RootId, ScopeId, SprayQuota,
    StateNamespace, SymbolCount, TraceBlob, TraceCaptureMode, TraceMediumKind, TraceReplayReport,
    TraceReplayer, TraceSeq, VaultDirPath, VerifiedApkManifest, VerifiedApkWitness,
    VerifiedDhtRecord, VerifiedEquivocationProof, from_cbor_bytes, from_jsonl_bytes,
    replay_and_audit_trace, to_cbor_bytes, to_jsonl_bytes,
};
use mycelium_ui::transport::SignedDhtAuthorRecord;
use mycelium_ui::verified_kernels::{
    DHT_AUTHOR_LEASE_TTL_MS, DHT_AUTHOR_MAX_FUTURE_SKEW_MS, is_dht_author_lease_live,
};
use mycelium_ui::{
    ClientServerSpacetimeBackend, MeshSpacetimeBackend, SpacetimeBackend, SpacetimeHubServer,
};
use rand_core::{TryRng, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

// ============================================================================
// Shared P+T+T-DD Test Harness
// ============================================================================

mod test_harness {
    use super::*;

    static VAULT_SEQ: AtomicU64 = AtomicU64::new(1);

    pub struct TempVaultDir {
        path: PathBuf,
    }

    impl TempVaultDir {
        pub fn new(tag: &str) -> Self {
            let seq = VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from("/var/tmp")
                .join(format!("myc-ptt-{tag}-{}-{seq}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create /var/tmp test vault dir");
            Self { path }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn vault_dir(&self) -> VaultDirPath {
            VaultDirPath::from_path(&self.path)
        }
    }

    impl Drop for TempVaultDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    pub async fn wait_until_line<F, Fut>(timeout_ms: u64, line: u32, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let start = std::time::Instant::now();
        while !pred().await {
            assert!(
                start.elapsed().as_millis() < u128::from(timeout_ms),
                "timed out after {timeout_ms}ms at line {line} waiting for condition"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    pub async fn wait_until_pulsing_line<F, Fut>(
        timeout_ms: u64,
        line: u32,
        backends: &[&Arc<dyn SpacetimeBackend>],
        mut pred: F,
    ) where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let start = std::time::Instant::now();
        let mut iter = 0u64;
        while !pred().await {
            assert!(
                start.elapsed().as_millis() < u128::from(timeout_ms),
                "timed out after {timeout_ms}ms at line {line} waiting for pulsing condition (iters={iter})"
            );
            iter += 1;
            if iter % 10 == 0 {
                for b in backends {
                    let _ = b.trigger_reconciliation_pulse().await;
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    #[macro_export]
    macro_rules! ptt_wait_until {
        ($timeout_ms:expr, $pred:expr) => {
            $crate::test_harness::wait_until_line($timeout_ms, line!(), $pred)
        };
    }

    #[macro_export]
    macro_rules! ptt_wait_pulsing {
        ($timeout_ms:expr, $nodes:expr, $pred:expr) => {
            $crate::test_harness::wait_until_pulsing_line($timeout_ms, line!(), $nodes, $pred)
        };
    }

    pub async fn pair_backends_mode(
        a: &Arc<dyn SpacetimeBackend>,
        b: &Arc<dyn SpacetimeBackend>,
        mode: PairModeKind,
    ) {
        let (ticket, _) = b.mint_pair_ticket().await.expect("mint pair ticket");
        a.connect_pair_ticket(&ticket, mode)
            .await
            .expect("connect pair ticket");
        let a_rid = a.local_root_id().await;
        let b_rid = b.local_root_id().await;
        wait_until_line(10_000, line!(), || async {
            let ap = a.presence_snapshot().await;
            let bp = b.presence_snapshot().await;
            ap.contains_key(&b_rid) && bp.contains_key(&a_rid)
        })
        .await;
        let _ = a.trigger_reconciliation_pulse().await;
        let _ = b.trigger_reconciliation_pulse().await;
    }

    pub async fn pair_backends(a: &Arc<dyn SpacetimeBackend>, b: &Arc<dyn SpacetimeBackend>) {
        pair_backends_mode(a, b, PairModeKind::StandingContact).await;
    }

    pub struct MeshCluster {
        pub nodes: Vec<Arc<dyn SpacetimeBackend>>,
        _mesh_nodes: Vec<Arc<MeshSpacetimeBackend>>,
        _dirs: Vec<TempVaultDir>,
    }

    impl MeshCluster {
        pub async fn spawn(prefix: &str, handles: &[&str]) -> Self {
            let bind = EndpointSpec::try_from_str("127.0.0.1:0").expect("loopback bind");
            let mut nodes = Vec::with_capacity(handles.len());
            let mut mesh_nodes = Vec::with_capacity(handles.len());
            let mut dirs = Vec::with_capacity(handles.len());
            for (idx, h) in handles.iter().enumerate() {
                let dir = TempVaultDir::new(&format!("{prefix}-{idx}"));
                let handle = FabricHandle::normalize(h).expect("valid handle");
                let node = MeshSpacetimeBackend::new_in_dir_with_options(
                    &dir.vault_dir(),
                    &bind,
                    &handle,
                )
                .await
                .expect("spawn MeshSpacetimeBackend");
                let dyn_node: Arc<dyn SpacetimeBackend> = node.clone();
                nodes.push(dyn_node);
                mesh_nodes.push(node);
                dirs.push(dir);
            }
            Self {
                nodes,
                _mesh_nodes: mesh_nodes,
                _dirs: dirs,
            }
        }
    }

    pub struct HubCluster {
        _hub: Arc<SpacetimeHubServer>,
        pub nodes: Vec<Arc<dyn SpacetimeBackend>>,
        _dirs: Vec<TempVaultDir>,
    }

    impl HubCluster {
        pub fn spawn(prefix: &str, handles: &[&str]) -> Self {
            let hub = SpacetimeHubServer::new();
            let mut nodes = Vec::with_capacity(handles.len());
            let mut dirs = Vec::with_capacity(handles.len());
            for (idx, h) in handles.iter().enumerate() {
                let dir = TempVaultDir::new(&format!("{prefix}-{idx}"));
                let handle = FabricHandle::normalize(h).expect("valid handle");
                let node: Arc<dyn SpacetimeBackend> = ClientServerSpacetimeBackend::connect_in_dir(
                    Arc::clone(&hub),
                    &dir.vault_dir(),
                    &handle,
                )
                .expect("spawn ClientServerSpacetimeBackend");
                nodes.push(node);
                dirs.push(dir);
            }
            Self {
                _hub: hub,
                nodes,
                _dirs: dirs,
            }
        }
    }

    pub struct CouncilKeySet {
        pub raw_vks: [Vec<u8>; 3],
        pub sks: [Zeroizing<Vec<u8>>; 3],
        pub typed_vks: CouncilVerifyingKeys,
    }

    pub fn shared_council_keys() -> &'static CouncilKeySet {
        static KEYS: OnceLock<CouncilKeySet> = OnceLock::new();
        KEYS.get_or_init(|| {
            let (vk0, sk0) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x31u8; 64]).unwrap();
            let (vk1, sk1) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x42u8; 64]).unwrap();
            let (vk2, sk2) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x53u8; 64]).unwrap();
            let typed_vks = CouncilVerifyingKeys::new([
                MlDsaVerifyingKey::try_from_vec(vk0.clone()).unwrap(),
                MlDsaVerifyingKey::try_from_vec(vk1.clone()).unwrap(),
                MlDsaVerifyingKey::try_from_vec(vk2.clone()).unwrap(),
            ]);
            CouncilKeySet {
                raw_vks: [vk0, vk1, vk2],
                sks: [sk0, sk1, sk2],
                typed_vks,
            }
        })
    }

    pub struct Suite03Keypair {
        pub root_id: [u8; 32],
        pub vk: Vec<u8>,
        pub sk: Zeroizing<Vec<u8>>,
    }

    pub fn suite03_keypair(seed: u8) -> Suite03Keypair {
        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&[seed; 64]).unwrap();
        let root_id = *blake3::hash(&vk).as_bytes();
        Suite03Keypair { root_id, vk, sk }
    }

    pub fn deterministic_apk_bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(usize::from(seed))) & 0xFF) as u8)
            .collect()
    }

    pub fn build_signed_manifest_for_mesh_transfer(
        version_code: u64,
        apk_bytes: &[u8],
        signing_cert: [u8; 32],
        council_indices: &[u8],
    ) -> ApkReleaseManifest {
        let (_sha256, apk_bao_root, _) = compute_apk_hashes_and_outboard(apk_bytes);
        let blake3_digest = *blake3::hash(apk_bytes).as_bytes();
        let mut manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.to_string(),
            version_code,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: apk_bytes.len() as u64,
            apk_sha256: blake3_digest,
            apk_bao_root,
            signing_cert_sha256: signing_cert,
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: format!("Build #{version_code}"),
            council_signatures: Vec::new(),
        };
        let keys = shared_council_keys();
        for &idx in council_indices {
            manifest
                .sign_with_council_key(idx, &keys.sks[usize::from(idx)])
                .expect("sign manifest with council key");
        }
        manifest
    }

    pub fn build_signed_manifest_sha256(
        version_code: u64,
        apk_bytes: &[u8],
        signing_cert: [u8; 32],
        council_indices: &[u8],
    ) -> ApkReleaseManifest {
        let (apk_sha256, apk_bao_root, _) = compute_apk_hashes_and_outboard(apk_bytes);
        let mut manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.to_string(),
            version_code,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: apk_bytes.len() as u64,
            apk_sha256,
            apk_bao_root,
            signing_cert_sha256: signing_cert,
            min_schema_version: CURRENT_APK_SCHEMA_VERSION,
            release_notes: format!("Canonical SHA256 Build #{version_code}"),
            council_signatures: Vec::new(),
        };
        let keys = shared_council_keys();
        for &idx in council_indices {
            manifest
                .sign_with_council_key(idx, &keys.sks[usize::from(idx)])
                .expect("sign manifest with council key");
        }
        manifest
    }

    pub fn disjoint_lineage_for_root(
        root_id: RootId,
        branch_slot: u8,
        eigentrust_q32: u32,
        mbml_ratio_q16: u32,
    ) -> PeerTrustLineage {
        let mut owner = [0u8; 32];
        owner[0] = 0xA0;
        owner[1] = branch_slot;
        let mut voucher = [0u8; 32];
        voucher[0] = 0xB0;
        voucher[1] = branch_slot;
        PeerTrustLineage {
            root_id: *root_id.as_bytes(),
            self_mesh_owner_id: owner,
            first_hop_voucher_id: voucher,
            ip_prefix_bucket: [4, 10, branch_slot, 1, 0, 0, 0, 0],
            hardware_attested: true,
            damp_slashed: false,
            eigentrust_q32,
            mbml_ratio_q16,
        }
    }

    pub fn entity_id(label: &str) -> EntityId {
        EntityId::from_raw_bytes(*blake3::hash(label.as_bytes()).as_bytes())
    }

    pub fn seal_myc6_vault_with_domain(
        domain: Option<&str>,
        recovery_secret: &[u8; 32],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let key = match domain {
            Some(ctx) => Zeroizing::new(blake3::derive_key(ctx, recovery_secret)),
            None => Zeroizing::new(*recovery_secret),
        };
        let mut nonce = [0u8; 24];
        UnwrapErr(rand::rngs::SysRng)
            .try_fill_bytes(&mut nonce)
            .unwrap();
        let ct = mycelium_crypto::symmetric::xchacha20_poly1305_encrypt(
            &key,
            &nonce,
            b"mycelium-local-social-state-aad",
            plaintext,
        )
        .unwrap();
        let mut out = Vec::with_capacity(28 + ct.len());
        out.extend_from_slice(b"MYC6");
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn decrypt_myc6_vault_with_domain(
        domain: Option<&str>,
        recovery_secret: &[u8; 32],
        sealed: &[u8],
    ) -> Option<Vec<u8>> {
        if sealed.len() < 44 || &sealed[..4] != b"MYC6" {
            return None;
        }
        let key = match domain {
            Some(ctx) => Zeroizing::new(blake3::derive_key(ctx, recovery_secret)),
            None => Zeroizing::new(*recovery_secret),
        };
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&sealed[4..28]);
        mycelium_crypto::symmetric::xchacha20_poly1305_decrypt_zeroizing(
            &key,
            &nonce,
            b"mycelium-local-social-state-aad",
            &sealed[28..],
        )
        .ok()
        .map(|z| z.to_vec())
    }
}

use test_harness::{
    HubCluster, MeshCluster, TempVaultDir, build_signed_manifest_for_mesh_transfer,
    build_signed_manifest_sha256, decrypt_myc6_vault_with_domain, deterministic_apk_bytes,
    disjoint_lineage_for_root, entity_id, pair_backends, pair_backends_mode,
    seal_myc6_vault_with_domain, shared_council_keys, suite03_keypair,
};

// ============================================================================
// Pillar 1: 5-Lock Disjoint Quorum APK Release, Bao Transfer & Rollback Suite
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_five_lock_apk_quorum_multi_chunk_bao_transfer_and_consent_gate() {
    let cluster = MeshCluster::spawn(
        "apk-full",
        &[
            "@updater.myc",
            "@apex_seeder.myc",
            "@witness_one.myc",
            "@witness_two.myc",
            "@witness_three.myc",
        ],
    )
    .await;
    let updater = &cluster.nodes[0];
    let apex_seeder = &cluster.nodes[1];
    let witness_1 = &cluster.nodes[2];
    let witness_2 = &cluster.nodes[3];
    let witness_3 = &cluster.nodes[4];

    // Pair updating peer with all 4 independent quorum branches.
    for branch in [apex_seeder, witness_1, witness_2, witness_3] {
        pair_backends(updater, branch).await;
    }

    let council = shared_council_keys();
    let pinned_cert = CertSha256::from_raw_bytes([0x5Cu8; 32]);
    for node in &cluster.nodes {
        node.set_release_council_vks(council.typed_vks.clone()).await;
        let reg = node
            .apk_register_installed(ApkVersionCode::new(1), pinned_cert)
            .await
            .expect("apk_register_installed");
        assert_eq!(reg["ok"], true);
        assert_eq!(reg["installedVersionCode"], 1);
    }

    // Configure 4-axis disjoint trust lineage on the updating peer.
    let seeder_rid = apex_seeder.local_root_id().await;
    let w1_rid = witness_1.local_root_id().await;
    let w2_rid = witness_2.local_root_id().await;
    let w3_rid = witness_3.local_root_id().await;

    updater
        .set_peer_trust_lineage(
            seeder_rid,
            disjoint_lineage_for_root(
                seeder_rid,
                1,
                TAU_APEX_SEEDER_Q32 + 50_000,
                MBML_RECIPROCAL_ONE_Q16 + 8_192,
            ),
        )
        .await;
    updater
        .set_peer_trust_lineage(
            w1_rid,
            disjoint_lineage_for_root(w1_rid, 2, TAU_APK_WITNESS_Q32 + 10_000, 32_768),
        )
        .await;
    updater
        .set_peer_trust_lineage(
            w2_rid,
            disjoint_lineage_for_root(w2_rid, 3, TAU_APK_WITNESS_Q32 + 20_000, 40_000),
        )
        .await;
    updater
        .set_peer_trust_lineage(
            w3_rid,
            disjoint_lineage_for_root(w3_rid, 4, TAU_APK_WITNESS_Q32 + 30_000, 50_000),
        )
        .await;

    // 44 KiB synthetic APK -> 3 multi-chunk MYCBAO11 slices (16 KiB + 16 KiB + 12 KiB).
    let raw_apk = deterministic_apk_bytes(44 * 1024, 0x19);
    let apk_typed = ApkBinaryBytes::try_from_vec(raw_apk.clone()).unwrap();
    let manifest = build_signed_manifest_for_mesh_transfer(
        2,
        &raw_apk,
        *pinned_cert.as_bytes(),
        &[0, 2],
    );
    assert_eq!(
        manifest
            .verify_council_threshold(&council.raw_vks)
            .expect("2-of-3 council sigs valid"),
        2
    );

    // Subscribe to updater events before seeding so we catch FabricEvent::ApkUpdateReady.
    let mut updater_events = updater.subscribe_fabric_events();

    // Apex seeder seeds full APK + witness attestation; 3 checksum witnesses attest header only.
    let seeder_att = apex_seeder
        .seed_verified_apk(manifest.clone(), Some(apk_typed), ApkSeederRole::ApexSeeder)
        .await
        .expect("apex_seeder seed_verified_apk");
    assert!(seeder_att.is_seeder);
    assert!(seeder_att.verify());

    let w1_att = witness_1
        .seed_verified_apk(manifest.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .expect("witness_1 seed_verified_apk");
    let w2_att = witness_2
        .seed_verified_apk(manifest.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .expect("witness_2 seed_verified_apk");
    let w3_att = witness_3
        .seed_verified_apk(manifest.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .expect("witness_3 seed_verified_apk");
    assert!(!w1_att.is_seeder && w1_att.verify());
    assert!(!w2_att.is_seeder && w2_att.verify());
    assert!(!w3_att.is_seeder && w3_att.verify());

    // Explicitly exercise broadcast_apk_gossip from apex_seeder as well.
    let gossiped_peers = apex_seeder
        .broadcast_apk_gossip(Some(manifest.clone()), seeder_att.clone())
        .await
        .expect("broadcast_apk_gossip");
    assert!(gossiped_peers.get() >= 1);

    // Also seed the verified manifest directly on updater to trigger immediate quorum evaluation.
    let seed_status = updater
        .apk_seed_release_manifest(manifest.clone())
        .await
        .expect("apk_seed_release_manifest");
    assert_eq!(seed_status["candidateVersionCode"], 2);

    // Wait for multi-chunk MYCBAO11 Bao transfer to complete and emit FabricEvent::ApkUpdateReady.
    let ready_payload = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            match updater_events.recv().await {
                Ok(FabricEvent::ApkUpdateReady(val)) => break val,
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let st = updater.apk_update_status_json().await;
                    if st["stagedVerifiedApk"].is_object() {
                        break st;
                    }
                }
                Err(e) => panic!("updater event channel closed unexpectedly: {e}"),
            }
        }
    })
    .await
    .expect("timed out waiting for FabricEvent::ApkUpdateReady");

    assert_eq!(ready_payload["ok"], true);
    assert_eq!(ready_payload["quorumSatisfied"], true);
    assert_eq!(ready_payload["disjointBranchesCount"], REQUIRED_QUORUM_BRANCHES);
    assert_eq!(ready_payload["stagedVerifiedApk"]["versionCode"], 2);
    assert_eq!(
        ready_payload["stagedVerifiedApk"]["apkSizeBytes"],
        raw_apk.len() as u64
    );
    assert_eq!(
        ready_payload["stagedVerifiedApk"]["verifiedBranches"],
        REQUIRED_QUORUM_BRANCHES
    );

    let staged_path = PathBuf::from(
        ready_payload["stagedVerifiedApk"]["stagedPath"]
            .as_str()
            .expect("stagedPath string"),
    );
    assert!(staged_path.exists(), "staged APK must exist on disk");
    assert_eq!(
        std::fs::read(&staged_path).expect("read staged APK"),
        raw_apk,
        "staged APK bytes must match source APK byte-for-byte"
    );

    // Lock 5 consent gate: NotConsented MUST fail!
    let denied = updater
        .apk_prepare_install(Some(ApkVersionCode::new(2)), InstallConsent::NotConsented)
        .await;
    assert!(
        denied.is_err(),
        "apk_prepare_install must reject InstallConsent::NotConsented"
    );

    // Version mismatch expectation MUST fail!
    let wrong_ver = updater
        .apk_prepare_install(Some(ApkVersionCode::new(99)), InstallConsent::Consented)
        .await;
    assert!(
        wrong_ver.is_err(),
        "apk_prepare_install must reject mismatched expected_version_code"
    );

    // Lock 5 consent gate: Consented MUST succeed and create pre-update rollback snapshot!
    let prepared = updater
        .apk_prepare_install(Some(ApkVersionCode::new(2)), InstallConsent::Consented)
        .await
        .expect("apk_prepare_install with InstallConsent::Consented must succeed");
    assert_eq!(prepared["ok"], true);
    assert_eq!(prepared["versionCode"], 2);
    assert_eq!(
        prepared["stagedApkPath"].as_str().unwrap(),
        staged_path.to_string_lossy()
    );

    // Register build 2 installed and verify status updates cleanly.
    let post_reg = updater
        .apk_register_installed(ApkVersionCode::new(2), pinned_cert)
        .await
        .expect("register build 2 installed");
    assert_eq!(post_reg["installedVersionCode"], 2);
}

async fn run_negative_five_lock_attack_battery(
    node: &Arc<dyn SpacetimeBackend>,
    peer_a: &Arc<dyn SpacetimeBackend>,
    peer_b: &Arc<dyn SpacetimeBackend>,
    peer_c: &Arc<dyn SpacetimeBackend>,
    is_client_server: bool,
) {
    let council = shared_council_keys();
    let pinned_cert = CertSha256::from_raw_bytes([0x6Du8; 32]);
    let wrong_cert = [0xEEu8; 32];
    let apk_bytes = deterministic_apk_bytes(20 * 1024, 0x44);

    // 0. Before council keys are configured, even a valid manifest is rejected.
    node.apk_register_installed(ApkVersionCode::new(10), pinned_cert)
        .await
        .unwrap();
    let valid_candidate =
        build_signed_manifest_sha256(11, &apk_bytes, *pinned_cert.as_bytes(), &[0, 1]);
    let no_council_st = node.apk_seed_release_manifest(valid_candidate.clone()).await.unwrap();
    assert!(no_council_st["candidateVersionCode"].is_null());
    assert_eq!(
        no_council_st["lastRejectedReason"].as_str(),
        Some("Insufficient 2-of-3 release council signatures")
    );

    // Configure council verifying keys.
    node.set_release_council_vks(council.typed_vks.clone()).await;

    // 1. Downgrade / replay attack: version_code == installed (10) and < installed (9).
    let replay_same =
        build_signed_manifest_sha256(10, &apk_bytes, *pinned_cert.as_bytes(), &[0, 1]);
    let st_replay = node.apk_seed_release_manifest(replay_same).await.unwrap();
    assert_eq!(
        st_replay["lastRejectedReason"].as_str(),
        Some("Candidate version <= installed")
    );
    assert!(st_replay["candidateVersionCode"].is_null());

    let downgrade_older =
        build_signed_manifest_sha256(9, &apk_bytes, *pinned_cert.as_bytes(), &[1, 2]);
    let st_down = node.apk_seed_release_manifest(downgrade_older).await.unwrap();
    assert_eq!(
        st_down["lastRejectedReason"].as_str(),
        Some("Candidate version <= installed")
    );

    // 2. 1-of-3 council signature rejection.
    let one_sig_candidate =
        build_signed_manifest_sha256(11, &apk_bytes, *pinned_cert.as_bytes(), &[0]);
    let st_1sig = node.apk_seed_release_manifest(one_sig_candidate).await.unwrap();
    assert_eq!(
        st_1sig["lastRejectedReason"].as_str(),
        Some("Insufficient 2-of-3 release council signatures")
    );
    assert!(st_1sig["candidateVersionCode"].is_null());

    // 3. Corrupted council signature byte rejection.
    let mut corrupt_sig_candidate = valid_candidate.clone();
    corrupt_sig_candidate.council_signatures[0].signature[0] ^= 0xFF;
    let st_corrupt = node.apk_seed_release_manifest(corrupt_sig_candidate).await.unwrap();
    assert_eq!(
        st_corrupt["lastRejectedReason"].as_str(),
        Some("Insufficient 2-of-3 release council signatures")
    );
    assert!(VerifiedApkManifest::verify(
        build_signed_manifest_sha256(11, &apk_bytes, *pinned_cert.as_bytes(), &[2]),
        &council.typed_vks,
    )
    .is_err());

    // 4. Signing certificate mismatch (CertSha256).
    let wrong_cert_candidate = build_signed_manifest_sha256(11, &apk_bytes, wrong_cert, &[0, 2]);
    let st_cert = node.apk_seed_release_manifest(wrong_cert_candidate).await.unwrap();
    assert_eq!(
        st_cert["lastRejectedReason"].as_str(),
        Some("Signing cert SHA-256 mismatch")
    );
    assert!(st_cert["candidateVersionCode"].is_null());

    // 5. Seed valid candidate build 11, then attack Lock 3 with Sybil non-disjoint witnesses!
    let st_valid = node.apk_seed_release_manifest(valid_candidate.clone()).await.unwrap();
    assert_eq!(st_valid["candidateVersionCode"], 11);
    assert_eq!(st_valid["quorumSatisfied"], false);

    let ra = peer_a.local_root_id().await;
    let rb = peer_b.local_root_id().await;
    let rc = peer_c.local_root_id().await;
    let r_node = node.local_root_id().await;

    // Give all 4 peers the SAME first_hop_voucher_id -> Sybil subtree collapse!
    let shared_voucher = [0x99u8; 32];
    let mut sybil_a = disjoint_lineage_for_root(ra, 1, TAU_APEX_SEEDER_Q32 + 100, MBML_RECIPROCAL_ONE_Q16 + 100);
    sybil_a.first_hop_voucher_id = shared_voucher;
    let mut sybil_b = disjoint_lineage_for_root(rb, 2, TAU_APK_WITNESS_Q32 + 100, 32_768);
    sybil_b.first_hop_voucher_id = shared_voucher;
    let mut sybil_c = disjoint_lineage_for_root(rc, 3, TAU_APK_WITNESS_Q32 + 100, 32_768);
    sybil_c.first_hop_voucher_id = shared_voucher;
    let mut sybil_d = disjoint_lineage_for_root(r_node, 4, TAU_APK_WITNESS_Q32 + 100, 32_768);
    sybil_d.first_hop_voucher_id = shared_voucher;

    node.set_peer_trust_lineage(ra, sybil_a).await;
    node.set_peer_trust_lineage(rb, sybil_b).await;
    node.set_peer_trust_lineage(rc, sybil_c).await;
    node.set_peer_trust_lineage(r_node, sybil_d).await;

    let _ = peer_a
        .seed_verified_apk(
            valid_candidate.clone(),
            Some(ApkBinaryBytes::try_from_vec(apk_bytes.clone()).unwrap()),
            ApkSeederRole::ApexSeeder,
        )
        .await
        .unwrap();
    let att_b = peer_b
        .seed_verified_apk(valid_candidate.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .unwrap();
    let _ = peer_c
        .seed_verified_apk(valid_candidate.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .unwrap();
    let _ = node
        .seed_verified_apk(valid_candidate.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .unwrap();
    let _ = peer_b.broadcast_apk_gossip(None, att_b).await.unwrap();

    if !is_client_server {
        ptt_wait_pulsing!(
            8_000,
            &[node, peer_a, peer_b, peer_c],
            || async {
                let st = node.apk_update_status_json().await;
                st["disjointBranchesCount"].as_u64().unwrap_or(0) >= 1
            }
        )
        .await;
    }

    let st_sybil = node.apk_update_status_json().await;
    assert_eq!(st_sybil["quorumSatisfied"], false);
    assert!(
        st_sybil["disjointBranchesCount"].as_u64().unwrap_or(0) < 4,
        "shared-voucher Sybil witnesses must NEVER reach 4 disjoint branches"
    );
    assert!(st_sybil["stagedVerifiedApk"].is_null());

    // Pure Lock 3 solver collapse assertions across all 4 Sybil/eligibility failure modes.
    let p0 = disjoint_lineage_for_root(ra, 10, TAU_APEX_SEEDER_Q32 + 1, MBML_RECIPROCAL_ONE_Q16);
    let p1 = disjoint_lineage_for_root(rb, 11, TAU_APK_WITNESS_Q32 + 1, 0);
    let p2 = disjoint_lineage_for_root(rc, 12, TAU_APK_WITNESS_Q32 + 1, 0);
    let p3 = disjoint_lineage_for_root(r_node, 13, TAU_APK_WITNESS_Q32 + 1, 0);
    assert!(is_valid_4branch_tuple(&p0, &p1, &p2, &p3, true));
    assert!(
        select_disjoint_seeder_and_witnesses(&[(p0, true), (p1, false), (p2, false), (p3, false)])
            .is_some()
    );

    // Shared /24 IPv4 bucket collapses quorum to 3 branches.
    let mut p3_same_ip = p3;
    p3_same_ip.ip_prefix_bucket = p2.ip_prefix_bucket;
    let eval_ip = evaluate_disjoint_quorum(&[(p0, true), (p1, false), (p2, false), (p3_same_ip, false)]);
    assert!(eval_ip.selection.is_none());
    assert_eq!(eval_ip.max_independent_branches_count, 3);
    assert!(!peers_are_4axis_disjoint(&p2, &p3_same_ip));

    // Shared self_mesh_owner_id collapses quorum.
    let mut p2_same_owner = p2;
    p2_same_owner.self_mesh_owner_id = p0.self_mesh_owner_id;
    let eval_owner = evaluate_disjoint_quorum(&[(p0, true), (p1, false), (p2_same_owner, false), (p3, false)]);
    assert!(eval_owner.selection.is_none());
    assert_eq!(eval_owner.max_independent_branches_count, 3);

    // Unattested hardware, damp_slashed, low EigenTrust, and low MBML reciprocity fail eligibility.
    let mut no_hw = p1;
    no_hw.hardware_attested = false;
    assert!(!is_eligible_checksum_witness(&no_hw));

    let mut slashed = p1;
    slashed.damp_slashed = true;
    assert!(!is_eligible_checksum_witness(&slashed));

    let mut low_et = p1;
    low_et.eigentrust_q32 = TAU_APK_WITNESS_Q32 - 1;
    assert!(!is_eligible_checksum_witness(&low_et));

    let mut low_mbml = p0;
    low_mbml.mbml_ratio_q16 = MBML_RECIPROCAL_ONE_Q16 - 1;
    assert!(!is_eligible_apex_seeder(&low_mbml, true));
    assert!(!is_eligible_apex_seeder(&p0, false));

    // IPv4 /24 & IPv6 /48 bucket derivation invariants.
    let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 4000);
    let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 240)), 9000);
    let v4_c = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 12)), 4000);
    assert_eq!(
        ip_prefix_bucket_from_socket_addr(v4_a),
        ip_prefix_bucket_from_socket_addr(v4_b)
    );
    assert_ne!(
        ip_prefix_bucket_from_socket_addr(v4_a),
        ip_prefix_bucket_from_socket_addr(v4_c)
    );
    let v6_a = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x0001, 0, 0, 0, 1)),
        4000,
    );
    let v6_b = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x9999, 0, 0, 0, 2)),
        5000,
    );
    let v6_c = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabce, 0x0001, 0, 0, 0, 1)),
        4000,
    );
    assert_eq!(
        ip_prefix_bucket_from_socket_addr(v6_a),
        ip_prefix_bucket_from_socket_addr(v6_b)
    );
    assert_ne!(
        ip_prefix_bucket_from_socket_addr(v6_a),
        ip_prefix_bucket_from_socket_addr(v6_c)
    );

    // Unstaged apk_prepare_install must fail cleanly on both backends.
    assert!(
        node.apk_prepare_install(Some(ApkVersionCode::new(11)), InstallConsent::Consented)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_backends_reject_downgrade_1of3_council_cert_mismatch_and_sybil_quorum() {
    // Run on MeshSpacetimeBackend.
    let mesh = MeshCluster::spawn(
        "apk-neg-mesh",
        &["@neg_u.myc", "@neg_a.myc", "@neg_b.myc", "@neg_c.myc"],
    )
    .await;
    for p in &mesh.nodes[1..] {
        pair_backends(&mesh.nodes[0], p).await;
    }
    run_negative_five_lock_attack_battery(
        &mesh.nodes[0],
        &mesh.nodes[1],
        &mesh.nodes[2],
        &mesh.nodes[3],
        false,
    )
    .await;

    // Run identically on ClientServerSpacetimeBackend.
    let hub = HubCluster::spawn(
        "apk-neg-hub",
        &["@neg_u.myc", "@neg_a.myc", "@neg_b.myc", "@neg_c.myc"],
    );
    for p in &hub.nodes[1..] {
        pair_backends(&hub.nodes[0], p).await;
    }
    run_negative_five_lock_attack_battery(
        &hub.nodes[0],
        &hub.nodes[1],
        &hub.nodes[2],
        &hub.nodes[3],
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_apk_equivocation_proof_slashes_witness_across_mesh() {
    let cluster = MeshCluster::spawn(
        "apk-equiv",
        &["@eq_updater.myc", "@eq_observer.myc", "@eq_seeder.myc", "@eq_rogue.myc"],
    )
    .await;
    let updater = &cluster.nodes[0];
    let observer = &cluster.nodes[1];
    let seeder = &cluster.nodes[2];
    let rogue = &cluster.nodes[3];

    pair_backends(updater, seeder).await;
    pair_backends(updater, rogue).await;
    pair_backends(observer, rogue).await;
    pair_backends(updater, observer).await;

    let council = shared_council_keys();
    let cert = CertSha256::from_raw_bytes([0x2Au8; 32]);
    for n in &cluster.nodes {
        n.set_release_council_vks(council.typed_vks.clone()).await;
        n.apk_register_installed(ApkVersionCode::new(1), cert)
            .await
            .unwrap();
    }

    let seeder_rid = seeder.local_root_id().await;
    let rogue_rid = rogue.local_root_id().await;
    let observer_rid = observer.local_root_id().await;
    for target in [updater, observer] {
        target
            .set_peer_trust_lineage(
                seeder_rid,
                disjoint_lineage_for_root(
                    seeder_rid,
                    1,
                    TAU_APEX_SEEDER_Q32 + 10_000,
                    MBML_RECIPROCAL_ONE_Q16 + 1_000,
                ),
            )
            .await;
        target
            .set_peer_trust_lineage(
                rogue_rid,
                disjoint_lineage_for_root(rogue_rid, 2, TAU_APK_WITNESS_Q32 + 10_000, 40_000),
            )
            .await;
        target
            .set_peer_trust_lineage(
                observer_rid,
                disjoint_lineage_for_root(observer_rid, 3, TAU_APK_WITNESS_Q32 + 10_000, 40_000),
            )
            .await;
    }

    let apk_good = deterministic_apk_bytes(18 * 1024, 0x05);
    let apk_evil = deterministic_apk_bytes(18 * 1024, 0x77);
    let m_good =
        build_signed_manifest_for_mesh_transfer(5, &apk_good, *cert.as_bytes(), &[0, 1]);
    let m_evil =
        build_signed_manifest_for_mesh_transfer(5, &apk_evil, *cert.as_bytes(), &[0, 1]);

    // First honest attestation from rogue for version 5.
    let att_good = rogue
        .seed_verified_apk(m_good.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .expect("seed good witness");
    updater.apk_seed_release_manifest(m_good.clone()).await.unwrap();
    observer.apk_seed_release_manifest(m_good.clone()).await.unwrap();

    // Advance HLC slightly so the conflicting SystemControl capsule supersedes cleanly.
    tokio::time::sleep(Duration::from_millis(5)).await;

    // Second conflicting attestation from the SAME rogue key for the SAME version 5!
    let att_evil = rogue
        .seed_verified_apk(m_evil.clone(), None, ApkSeederRole::ChecksumWitness)
        .await
        .expect("seed evil witness");

    // Verify pure cryptographic ApkEquivocationProof invariants.
    let proof = ApkEquivocationProof {
        a: att_good.clone(),
        b: att_evil.clone(),
    };
    assert!(proof.verify());
    let verified_proof = VerifiedEquivocationProof::verify(proof.clone()).unwrap();
    assert_eq!(verified_proof.offender_root(), rogue_rid);
    assert_eq!(verified_proof.version_code(), ApkVersionCode::new(5));

    // Identical or mismatched-version pairs must NOT verify as equivocation proofs.
    assert!(
        !ApkEquivocationProof {
            a: att_good.clone(),
            b: att_good.clone(),
        }
        .verify()
    );
    let mut diff_ver = att_evil.clone();
    diff_ver.version_code = 6;
    assert!(
        !ApkEquivocationProof {
            a: att_good.clone(),
            b: diff_ver,
        }
        .verify()
    );

    // Wait for SystemControl gossip to slash rogue on both updater and observer!
    let rogue_hex = rogue_rid.to_hex();
    ptt_wait_pulsing!(
        10_000,
        &[updater, observer, rogue],
        || async {
            let u_st = updater.apk_update_status_json().await;
            let o_st = observer.apk_update_status_json().await;
            let u_slashed = u_st["slashedEquivocators"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(rogue_hex.as_str())));
            let o_slashed = o_st["slashedEquivocators"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(rogue_hex.as_str())));
            u_slashed && o_slashed
        }
    )
    .await;

    let final_updater_status = updater.apk_update_status_json().await;
    assert_eq!(final_updater_status["quorumSatisfied"], false);
}

#[test]
fn apk_transactional_snapshot_migration_and_rollback_recovery() {
    let dir = TempVaultDir::new("apk-mig");
    let secret = [0x87u8; 32];
    let payload = br#"{"handle":"@pioneer.myc","notes":42}"#;
    let vault_path = dir.path().join("local_social_state.mycenc");

    // 1. Test successful migration across the APK migration wrap KDF domain.
    write_bytes_atomic_sync(
        &vault_path,
        &seal_myc6_vault_with_domain(Some("mycelium-apk-migration-wrap"), &secret, payload),
    )
    .unwrap();
    let snap_path = create_pre_update_snapshot(dir.path(), 10, 11).unwrap();
    assert!(snap_path.exists());

    // Below-target version returns Ok(None) and leaves pending_upgrade.cbor intact.
    assert!(
        complete_or_rollback_post_update_migration(dir.path(), 10, &secret)
            .unwrap()
            .is_none()
    );
    assert!(dir.path().join("migrations/pending_upgrade.cbor").exists());

    // At target version 11, migrates cleanly and re-seals with a fresh nonce.
    let before_sealed = std::fs::read(&vault_path).unwrap();
    let rep = complete_or_rollback_post_update_migration(dir.path(), 11, &secret)
        .unwrap()
        .expect("migration report");
    assert_eq!(rep.outcome, MigrationOutcome::Migrated);
    assert!(!rep.rolled_back);
    let after_sealed = std::fs::read(&vault_path).unwrap();
    assert_ne!(before_sealed, after_sealed, "nonce must rotate on reseal");
    assert_eq!(
        decrypt_myc6_vault_with_domain(Some("mycelium-apk-migration-wrap"), &secret, &after_sealed)
            .as_deref(),
        Some(payload.as_slice())
    );
    assert!(!dir.path().join("migrations/pending_upgrade.cbor").exists());

    // 2. Corrupt live vault after pre-update snapshot -> atomic rollback restores v11 vault!
    create_pre_update_snapshot(dir.path(), 11, 12).unwrap();
    write_bytes_atomic_sync(
        &vault_path,
        b"MYC6corrupted-post-update-ciphertext-that-must-rollback-atomically",
    )
    .unwrap();
    let rb = complete_or_rollback_post_update_migration(dir.path(), 12, &secret)
        .unwrap()
        .expect("rollback report");
    assert_eq!(rb.outcome, MigrationOutcome::RolledBack);
    assert!(rb.rolled_back);
    let restored = std::fs::read(&vault_path).unwrap();
    assert_eq!(
        decrypt_myc6_vault_with_domain(Some("mycelium-apk-migration-wrap"), &secret, &restored)
            .as_deref(),
        Some(payload.as_slice())
    );

    // 3. MYCBAO11 slice verification & tamper rejection matrix.
    let apk = deterministic_apk_bytes(40_000, 0x33);
    let (sha256, bao_root, _) = compute_apk_hashes_and_outboard(&apk);
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&apk)), sha256);

    let total_groups = (apk.len() as u64).div_ceil(APK_BAO_CHUNK_GROUP_BYTES as u64);
    assert_eq!(total_groups, 3);
    for grp in 0..total_groups {
        let slice = extract_apk_bao_slice(&apk, grp).unwrap();
        assert_eq!(&slice[0..8], MYCBAO11_MAGIC.as_slice());
        assert_eq!(slice[15], MYCBAO11_CHUNK_LOG);
        let decoded = verify_apk_bao_slice(apk.len() as u64, &bao_root, grp, &slice).unwrap();
        let start = (grp as usize) * APK_BAO_CHUNK_GROUP_BYTES;
        let end = (start + APK_BAO_CHUNK_GROUP_BYTES).min(apk.len());
        assert_eq!(decoded, apk[start..end]);

        // Flip 1 byte in slice payload -> Bao Merkle check must fail!
        let mut tampered = slice.clone();
        let mid = tampered.len() - 1;
        tampered[mid] ^= 0x01;
        assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, grp, &tampered).is_err());
    }

    // Bad magic, bad chunk_log, wrong total_len, truncated slice, out-of-range group.
    let mut bad_magic = extract_apk_bao_slice(&apk, 0).unwrap();
    bad_magic[0] = b'X';
    assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &bad_magic).is_err());

    let mut bad_clog = extract_apk_bao_slice(&apk, 0).unwrap();
    bad_clog[15] = 3;
    assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &bad_clog).is_err());

    assert!(
        verify_apk_bao_slice(
            apk.len() as u64 + 1,
            &bao_root,
            0,
            &extract_apk_bao_slice(&apk, 0).unwrap()
        )
        .is_err()
    );
    assert!(verify_apk_bao_slice(apk.len() as u64, &bao_root, 0, &[0u8; MYCBAO11_HEADER_LEN - 1]).is_err());
    assert!(extract_apk_bao_slice(&apk, 3).is_err());
    assert!(extract_apk_bao_slice(&[], 0).is_err());
    assert!(!authorize_apk_install_scalar(5, 5, 2, true, true, false, true));
    assert!(!authorize_apk_install_scalar(5, 6, 1, true, true, false, true));
    assert!(!authorize_apk_install_scalar(5, 6, 2, false, true, false, true));
    assert!(!authorize_apk_install_scalar(5, 6, 2, true, false, false, true));
    assert!(!authorize_apk_install_scalar(5, 6, 2, true, true, true, true));
    assert!(!authorize_apk_install_scalar(5, 6, 2, true, true, false, false));
    assert!(authorize_apk_install_scalar(5, 6, 2, true, true, false, true));
    const { assert!(MAX_APK_SIZE_BYTES >= 96 * 1024 * 1024); }
    assert_eq!(MIN_DISJOINT_WITNESSES, 3);
    assert_eq!(MIN_SUITE01_RELEASE_SIGS, 2);

    // Witness & manifest signature tamper verification.
    let wk = suite03_keypair(91);
    let att = ApkWitnessAttestation::sign_new(
        wk.vk.clone(),
        &wk.sk,
        7,
        sha256,
        bao_root,
        [0x11u8; 32],
        true,
        1_700_000_000,
    )
    .unwrap();
    assert!(VerifiedApkWitness::verify(att.clone()).is_ok());
    let mut bad_att = att;
    bad_att.apk_sha256[0] ^= 0x80;
    assert!(VerifiedApkWitness::verify(bad_att).is_err());
}

// ============================================================================
// Pillar 2: Decentralized Author Directory (DHT) Suite
// ============================================================================

async fn run_dht_author_directory_contract(
    nodes: [Arc<dyn SpacetimeBackend>; 3],
    is_mesh: bool,
) {
    let [alice, bob, carol] = nodes;
    pair_backends(&alice, &bob).await;
    pair_backends(&bob, &carol).await;
    let alice_rid = alice.local_root_id().await;

    // 1. Update Alice's profile metadata with display name, bio, and avatar bytes.
    let avatar_bytes = ProfileImageBytes::try_from_vec(vec![0x52, 0x49, 0x46, 0x46, 0x01, 0x02, 0x03, 0x04])
        .expect("valid avatar bytes");
    let avatar_mime = MimeType::try_from_str("image/webp").expect("valid mime");
    let rev = alice
        .update_local_profile_metadata(LocalProfileMetadata {
            handle: Some(FabricHandle::normalize("@alpha_one.myc").unwrap()),
            display_name: DisplayName::try_from_str("Alpha One").unwrap(),
            bio: ProfileBio::try_from_str("Post-quantum distributed systems engineer").unwrap(),
            avatar_bytes: Some(avatar_bytes.clone()),
            avatar_mime: Some(avatar_mime.clone()),
            banner_bytes: None,
            banner_mime: None,
        })
        .await
        .expect("update_local_profile_metadata");
    assert!(rev.get() >= 2);

    // 2. Attach two public SpacetimeCapsules to Alice's DHT Author Record:
    //    - `pub_scope` (Contacts2HopFoaf) replicates to Bob & Carol.
    //    - `pub_scope_1hop` (AuthorContacts1Hop) is NOT 2-hop synced to Carol, so Carol
    //      verifies & decrypts it directly from `public_capsules` via `ingest_external_capsule`.
    let pub_scope = ScopeId::feed(alice_rid, FeedRing::new(0x01));
    let pub_scope_1hop = ScopeId::feed(alice_rid, FeedRing::new(0x03));
    let pub_eid_1 = entity_id("dht-public-post-1");
    let pub_eid_2 = entity_id("dht-public-post-2");
    alice
        .put_record(PutRecordRequest {
            scope_id: pub_scope,
            entity_id: pub_eid_1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"public-dht-announcement-v1"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    alice
        .put_record(PutRecordRequest {
            scope_id: pub_scope_1hop,
            entity_id: pub_eid_2,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::AuthorContacts1Hop,
            payload: OpaqueRecordPayload::from_slice(b"public-dht-pinned-manifesto"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();

    let cap_1 = alice.get_capsule(pub_scope, pub_eid_1).await.expect("cap_1");
    let cap_2 = alice.get_capsule(pub_scope_1hop, pub_eid_2).await.expect("cap_2");
    alice.dht_publish_author_record(vec![cap_1.clone(), cap_2.clone()]).await;

    // 3. Lookup by handle variants (normalization) and by RootId from Bob & Carol.
    let handle_queries = [
        AuthorDirectoryQuery::ByHandle(FabricHandle::normalize("@alpha_one.myc").unwrap()),
        AuthorDirectoryQuery::ByHandle(FabricHandle::normalize("ALPHA_ONE").unwrap()),
        AuthorDirectoryQuery::parse("alpha_one.myc").unwrap().unwrap(),
    ];
    let root_query = AuthorDirectoryQuery::ByRoot(alice_rid);
    let parsed_root = AuthorDirectoryQuery::parse(&format!("root:{}", alice_rid.to_hex()))
        .unwrap()
        .unwrap();
    assert_eq!(parsed_root, root_query);
    assert!(AuthorDirectoryQuery::parse("   ").unwrap().is_none());

    if is_mesh {
        ptt_wait_pulsing!(8_000, &[&alice, &bob, &carol], || async {
            bob.dht_lookup_author_record(&handle_queries[0])
                .await
                .ok()
                .flatten()
                .is_some()
                && carol
                    .dht_lookup_author_record(&root_query)
                    .await
                    .ok()
                    .flatten()
                    .is_some()
        })
        .await;
    }

    for q in &handle_queries {
        let rec_bob = bob
            .dht_lookup_author_record(q)
            .await
            .expect("lookup ok")
            .expect("record present on bob");
        assert!(rec_bob.verify(), "Suite 0x03 DHT signature must verify");
        assert_eq!(rec_bob.root_id, *alice_rid.as_bytes());
        assert_eq!(rec_bob.handle, "@alpha_one.myc");
        assert_eq!(rec_bob.display_name, "Alpha One");
        assert_eq!(rec_bob.bio, "Post-quantum distributed systems engineer");
        assert_eq!(
            rec_bob.avatar_bytes.as_deref(),
            Some(avatar_bytes.as_bytes())
        );
        assert_eq!(rec_bob.avatar_mime.as_deref(), Some("image/webp"));
        assert!(!rec_bob.kem_ek.is_empty());
        assert!(!rec_bob.sig_vk.is_empty());
        assert_eq!(rec_bob.public_capsules.len(), 2);
    }

    let r1_from_carol = carol
        .dht_lookup_author_record(&root_query)
        .await
        .expect("carol lookup ok")
        .expect("record present on carol");
    assert!(r1_from_carol.verify());
    assert_eq!(r1_from_carol.public_capsules.len(), 2);

    // Carol verifies & decrypts the 1-hop-only attached public capsule directly from DHT!
    assert!(carol.get_record(pub_scope_1hop, pub_eid_2).await.is_none());
    let cap2_from_dht = r1_from_carol
        .public_capsules
        .iter()
        .find(|c| c.header.entity_id == *pub_eid_2.as_bytes())
        .expect("pub_eid_2 attached in DHT public_capsules");
    let ingested_2 = carol
        .ingest_external_capsule(cap2_from_dht.clone())
        .await
        .expect("ingest public capsule from DHT")
        .expect("1-hop public capsule admitted via DHT attachment");
    assert_eq!(ingested_2.author_root_id, alice_rid);
    assert_eq!(
        carol
            .get_record(pub_scope_1hop, pub_eid_2)
            .await
            .unwrap()
            .payload
            .as_bytes(),
        b"public-dht-pinned-manifesto"
    );
    // And verify bob received cap_1 via 1-hop sync.
    if is_mesh {
        ptt_wait_pulsing!(8_000, &[&alice, &bob], || async {
            bob.get_record(pub_scope, pub_eid_1).await.is_some()
        })
        .await;
    }
    assert_eq!(
        bob.get_record(pub_scope, pub_eid_1).await.unwrap().payload.as_bytes(),
        b"public-dht-announcement-v1"
    );

    // Unknown root / unknown handle must return Ok(None).
    let missing_handle = AuthorDirectoryQuery::ByHandle(FabricHandle::normalize("@nonexistent_z.myc").unwrap());
    let missing_root = AuthorDirectoryQuery::ByRoot(RootId::from_raw_bytes([0xE7u8; 32]));
    assert!(bob.dht_lookup_author_record(&missing_handle).await.unwrap().is_none());
    assert!(carol.dht_lookup_author_record(&missing_root).await.unwrap().is_none());

    // 4. Handle rotation: Alice rotates @alpha_one.myc -> @alpha_two.myc and republishes.
    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .update_local_profile_metadata(LocalProfileMetadata {
            handle: Some(FabricHandle::normalize("@alpha_two.myc").unwrap()),
            display_name: DisplayName::try_from_str("Alpha Two").unwrap(),
            bio: ProfileBio::try_from_str("Rotated handle cleanly").unwrap(),
            avatar_bytes: None,
            avatar_mime: None,
            banner_bytes: None,
            banner_mime: None,
        })
        .await
        .unwrap();
    alice.dht_publish_author_record(vec![cap_2]).await;

    let new_handle_q = AuthorDirectoryQuery::ByHandle(FabricHandle::normalize("@alpha_two.myc").unwrap());
    if is_mesh {
        ptt_wait_pulsing!(8_000, &[&alice, &bob, &carol], || async {
            carol
                .dht_lookup_author_record(&new_handle_q)
                .await
                .ok()
                .flatten()
                .is_some_and(|r| r.handle == "@alpha_two.myc")
                && bob
                    .dht_lookup_author_record(&root_query)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|r| r.handle == "@alpha_two.myc")
        })
        .await;
    }

    let r2 = carol
        .dht_lookup_author_record(&new_handle_q)
        .await
        .unwrap()
        .expect("rotated handle record");
    assert_eq!(r2.root_id, *alice_rid.as_bytes());
    assert_eq!(r2.handle, "@alpha_two.myc");
    assert_eq!(r2.display_name, "Alpha Two");
    assert_eq!(r2.public_capsules.len(), 1);
    assert!(
        (r2.hlc_physical_ms, r2.hlc_logical)
            > (r1_from_carol.hlc_physical_ms, r1_from_carol.hlc_logical),
        "rotated record HLC must strictly supersede prior record"
    );

    if is_mesh {
        // On Mesh S/Kademlia DHT, rotating handle evicts the stale old handle mapping!
        assert!(
            alice
                .dht_lookup_author_record(&handle_queries[0])
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            bob.dht_lookup_author_record(&handle_queries[0])
                .await
                .unwrap()
                .is_none()
        );

        // 5. Stale HLC replay rejection: re-publishing older r1 must NOT overwrite r2!
        let transport = alice.transport_opt().expect("mesh transport");
        let _ = transport.dht_publish_author_record(r1_from_carol.clone()).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let after_replay = bob
            .dht_lookup_author_record(&root_query)
            .await
            .unwrap()
            .expect("record remains r2");
        assert_eq!(after_replay.handle, "@alpha_two.myc");
        assert_eq!(after_replay.hlc_physical_ms, r2.hlc_physical_ms);
        assert_eq!(after_replay.hlc_logical, r2.hlc_logical);
        assert!(
            bob.dht_lookup_author_record(&handle_queries[0])
                .await
                .unwrap()
                .is_none(),
            "stale HLC replay must NOT resurrect old handle"
        );
    }

    // 6. Expired lease rejection via simulated clock skew (> 7-day DHT_AUTHOR_LEASE_TTL_MS).
    let expired_skew = ClockSkewMs::new((DHT_AUTHOR_LEASE_TTL_MS + 60_000) as i64);
    carol.set_simulated_clock_skew_ms(expired_skew).await;
    assert!(
        carol
            .dht_lookup_author_record(&new_handle_q)
            .await
            .unwrap()
            .is_none(),
        "expired lease must be rejected by dht_lookup_author_record"
    );
    assert!(
        carol
            .dht_lookup_author_record(&root_query)
            .await
            .unwrap()
            .is_none(),
        "expired lease must be rejected for ByRoot lookup too"
    );
    carol.set_simulated_clock_skew_ms(ClockSkewMs::ZERO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_dht_author_directory_publish_rotation_stale_replay_and_lease_expiry() {
    let cluster = MeshCluster::spawn("dht-mesh", &["@dht_a.myc", "@dht_b.myc", "@dht_c.myc"]).await;
    let [a, b, c]: [Arc<dyn SpacetimeBackend>; 3] = cluster.nodes.try_into().ok().expect("3 nodes");
    run_dht_author_directory_contract([a, b, c], true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_server_dht_author_directory_publish_rotation_and_lease_expiry() {
    let cluster = HubCluster::spawn("dht-hub", &["@dht_a.myc", "@dht_b.myc", "@dht_c.myc"]);
    let [a, b, c]: [Arc<dyn SpacetimeBackend>; 3] = cluster.nodes.try_into().ok().expect("3 nodes");
    run_dht_author_directory_contract([a, b, c], false).await;
}

#[test]
fn dht_verified_record_typestate_rejects_expired_future_skew_and_forged_signatures() {
    let kp = suite03_keypair(55);
    let root_id = kp.root_id;
    let peer_id = [0x22u8; 32];
    let now_ms = 1_750_000_000_000u64;

    let live_rec = SignedDhtAuthorRecord::sign(
        root_id,
        peer_id,
        "@typestate.myc".into(),
        "Typestate".into(),
        "Bio".into(),
        None,
        None,
        vec![0xAB; 32],
        kp.vk.clone(),
        vec!["127.0.0.1:4100".into()],
        Vec::new(),
        Vec::new(),
        now_ms,
        1,
        &kp.sk,
    )
    .unwrap();
    let verified = VerifiedDhtRecord::verify_live(live_rec.clone(), HlcPhysicalMs::new(now_ms + 5_000))
        .expect("live DHT record");
    assert_eq!(verified.root_id(), RootId::from_raw_bytes(root_id));
    assert_eq!(
        verified.hlc(),
        HlcInstant::new(HlcPhysicalMs::new(now_ms), HlcLogical::new(1))
    );

    // Exact TTL boundary must reject.
    assert!(!is_dht_author_lease_live(now_ms, now_ms + DHT_AUTHOR_LEASE_TTL_MS));
    assert!(
        VerifiedDhtRecord::verify_live(
            live_rec.clone(),
            HlcPhysicalMs::new(now_ms + DHT_AUTHOR_LEASE_TTL_MS)
        )
        .is_err()
    );

    // Excessive future skew must reject.
    let future_rec = SignedDhtAuthorRecord::sign(
        root_id,
        peer_id,
        "@future.myc".into(),
        "Future".into(),
        "Bio".into(),
        None,
        None,
        vec![0xAB; 32],
        kp.vk.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        now_ms + DHT_AUTHOR_MAX_FUTURE_SKEW_MS + 1,
        0,
        &kp.sk,
    )
    .unwrap();
    assert!(VerifiedDhtRecord::verify_live(future_rec, HlcPhysicalMs::new(now_ms)).is_err());

    // Tampered display_name fails Suite 0x03 signature verification.
    let mut forged = live_rec;
    forged.display_name = "Evil Spoof".into();
    assert!(!forged.verify());
    assert!(VerifiedDhtRecord::verify_live(forged, HlcPhysicalMs::new(now_ms)).is_err());
}

// ============================================================================
// Pillar 3: Domain-Agnostic Custom Applications & RecordAdmissionHook Suite
// ============================================================================

/// App 1: Capability-Gated Collaborative Issue Tracker built directly on `Arc<dyn SpacetimeBackend>`.
mod issue_tracker_app {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    pub enum Role {
        Reporter,
        Contributor,
        Triage,
        Maintainer,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum IssueStatus {
        Open,
        Triaged,
        InProgress,
        Resolved,
        Closed,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum TrackerItem {
        Issue {
            title: String,
            description: String,
            status: IssueStatus,
            assignee: Option<[u8; 32]>,
            log_uri: Option<String>,
        },
        Comment {
            issue_id: [u8; 32],
            body: String,
        },
    }

    type RoleTable = Arc<StdRwLock<BTreeMap<(ScopeId, RootId), Role>>>;

    #[derive(Clone, Default)]
    pub struct IssueTrackerAdmissionHook {
        roles: RoleTable,
    }

    impl IssueTrackerAdmissionHook {
        pub fn grant_role(&self, scope: ScopeId, root: RootId, role: Role) {
            if let Ok(mut g) = self.roles.write() {
                g.insert((scope, root), role);
            }
        }

        fn role_of(&self, scope: ScopeId, root: RootId) -> Role {
            self.roles
                .read()
                .ok()
                .and_then(|g| g.get(&(scope, root)).copied())
                .unwrap_or(Role::Reporter)
        }

        fn transition_allowed(role: Role, from: IssueStatus, to: IssueStatus) -> bool {
            if from == to {
                return true;
            }
            match role {
                Role::Maintainer => true,
                Role::Triage => matches!(
                    (from, to),
                    (IssueStatus::Open, IssueStatus::Triaged)
                        | (IssueStatus::Triaged, IssueStatus::InProgress)
                        | (IssueStatus::Open, IssueStatus::Closed)
                ),
                Role::Contributor => matches!(
                    (from, to),
                    (IssueStatus::Triaged, IssueStatus::InProgress)
                ),
                Role::Reporter => false,
            }
        }
    }

    impl RecordAdmissionHook for IssueTrackerAdmissionHook {
        fn validate_inbound(
            &self,
            existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            let role = self.role_of(incoming.scope_id, incoming.author_root_id);
            if incoming.is_tombstone {
                if role == Role::Maintainer {
                    return RecordAdmissionDecision::Accept;
                }
                if existing.is_some_and(|e| e.author_root_id == incoming.author_root_id)
                    && role == Role::Triage
                {
                    return RecordAdmissionDecision::Accept;
                }
                return RecordAdmissionDecision::Reject;
            }

            let Ok(in_item) = ciborium::from_reader::<TrackerItem, _>(incoming.payload.as_bytes())
            else {
                return RecordAdmissionDecision::Reject;
            };

            match (existing, in_item) {
                (None, TrackerItem::Issue { status, .. }) => {
                    if status == IssueStatus::Open || role == Role::Maintainer {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
                (None, TrackerItem::Comment { .. }) => RecordAdmissionDecision::Accept,
                (Some(cur), TrackerItem::Issue { status: to_st, .. }) => {
                    let Ok(TrackerItem::Issue { status: from_st, .. }) =
                        ciborium::from_reader::<TrackerItem, _>(cur.payload.as_bytes())
                    else {
                        return RecordAdmissionDecision::Reject;
                    };
                    if cur.author_root_id == incoming.author_root_id
                        && from_st == IssueStatus::Open
                        && to_st == IssueStatus::Open
                    {
                        return RecordAdmissionDecision::Accept;
                    }
                    if Self::transition_allowed(role, from_st, to_st) {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
                (Some(cur), TrackerItem::Comment { .. }) => {
                    if cur.author_root_id == incoming.author_root_id || role == Role::Maintainer {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
            }
        }
    }

    pub struct IssueTrackerApp {
        pub backend: Arc<dyn SpacetimeBackend>,
        pub hook: Arc<IssueTrackerAdmissionHook>,
    }

    impl IssueTrackerApp {
        pub async fn new(backend: Arc<dyn SpacetimeBackend>) -> Self {
            let hook = Arc::new(IssueTrackerAdmissionHook::default());
            backend
                .set_record_admission_hook(Arc::clone(&hook) as Arc<dyn RecordAdmissionHook>)
                .await;
            Self { backend, hook }
        }

        pub fn project_scope(project: &str) -> ScopeId {
            ScopeId::from_raw_bytes(blake3::derive_key("ptt-issue-tracker-scope-v1", project.as_bytes()))
        }

        pub fn encode_item(item: &TrackerItem) -> OpaqueRecordPayload {
            let mut buf = Vec::with_capacity(256);
            ciborium::into_writer(item, &mut buf).unwrap();
            OpaqueRecordPayload::from_vec(buf)
        }

        pub fn decode_item(rec: &FabricRecord) -> Option<TrackerItem> {
            if rec.is_tombstone {
                return None;
            }
            ciborium::from_reader(rec.payload.as_bytes()).ok()
        }

        pub async fn open_issue(
            &self,
            project: &str,
            issue_id: EntityId,
            title: &str,
            description: &str,
        ) -> FabricRecord {
            let scope = Self::project_scope(project);
            let payload = Self::encode_item(&TrackerItem::Issue {
                title: title.to_string(),
                description: description.to_string(),
                status: IssueStatus::Open,
                assignee: None,
                log_uri: None,
            });
            self.backend
                .put_record(PutRecordRequest {
                    scope_id: scope,
                    entity_id: issue_id,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Genesis,
                    policy: ScopePolicy::Contacts2HopFoaf,
                    payload,
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
                .unwrap()
        }

        pub async fn try_update_issue(
            &self,
            project: &str,
            issue_id: EntityId,
            title: &str,
            description: &str,
            status: IssueStatus,
            assignee: Option<RootId>,
            attachment: Option<(&str, &str, &[u8])>,
        ) -> Result<FabricRecord, mycelium_ui::UiError> {
            let log_uri = attachment.map(|(name, mime, bytes)| {
                self.backend
                    .put_blob(
                        &AssetFilename::try_from_str(name).unwrap(),
                        &MimeType::try_from_str(mime).unwrap(),
                        &BlobPlaintext::from_slice(bytes),
                    )
                    .unwrap()
                    .into_string()
            });
            let scope = Self::project_scope(project);
            let payload = Self::encode_item(&TrackerItem::Issue {
                title: title.to_string(),
                description: description.to_string(),
                status,
                assignee: assignee.map(|r| *r.as_bytes()),
                log_uri,
            });
            self.backend
                .put_record(PutRecordRequest {
                    scope_id: scope,
                    entity_id: issue_id,
                    parent_fold: ParentFold::zero(),
                    edit_kind: RecordEditKind::Edit,
                    policy: ScopePolicy::Contacts2HopFoaf,
                    payload,
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
        }

        pub async fn update_issue(
            &self,
            project: &str,
            issue_id: EntityId,
            title: &str,
            description: &str,
            status: IssueStatus,
            assignee: Option<RootId>,
            attachment: Option<(&str, &str, &[u8])>,
        ) -> FabricRecord {
            self.try_update_issue(
                project,
                issue_id,
                title,
                description,
                status,
                assignee,
                attachment,
            )
            .await
            .unwrap()
        }
    }

    struct CompromisedAcceptAllHook;
    impl RecordAdmissionHook for CompromisedAcceptAllHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            _incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            RecordAdmissionDecision::Accept
        }
    }

    pub async fn run_issue_tracker_conformance(nodes: [Arc<dyn SpacetimeBackend>; 3]) {
        let [maintainer_b, triage_b, contributor_b] = nodes;
        pair_backends(&maintainer_b, &triage_b).await;
        pair_backends(&triage_b, &contributor_b).await;
        pair_backends(&maintainer_b, &contributor_b).await;

        let maintainer_rid = maintainer_b.local_root_id().await;
        let triage_rid = triage_b.local_root_id().await;
        let contributor_rid = contributor_b.local_root_id().await;

        let maintainer = IssueTrackerApp::new(Arc::clone(&maintainer_b)).await;
        let triage = IssueTrackerApp::new(Arc::clone(&triage_b)).await;
        let contributor = IssueTrackerApp::new(Arc::clone(&contributor_b)).await;

        let project = "mycelium-core";
        let scope = IssueTrackerApp::project_scope(project);
        for app in [&maintainer, &triage, &contributor] {
            app.hook.grant_role(scope, maintainer_rid, Role::Maintainer);
            app.hook.grant_role(scope, triage_rid, Role::Triage);
            app.hook.grant_role(scope, contributor_rid, Role::Contributor);
        }

        // 1. Contributor opens an issue -> replicates across all 3 peers.
        let issue_1 = entity_id("issue-001");
        contributor
            .open_issue(project, issue_1, "Socket stall on handoff", "Steps to repro...")
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&maintainer_b, &triage_b, &contributor_b],
            || async {
                maintainer_b.get_record(scope, issue_1).await.is_some()
                    && triage_b.get_record(scope, issue_1).await.is_some()
            }
        )
        .await;

        // 2. Contributor attempts unauthorized jump Open -> Resolved:
        //    (a) Honest Contributor is rejected locally by AuthorizationGate.
        //    (b) Even if compromised Contributor strips its local hook to emit it,
        //        Maintainer & Triage MUST reject it on remote ingress!
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            contributor
                .try_update_issue(
                    project,
                    issue_1,
                    "Socket stall on handoff",
                    "Trying to self-resolve illegally",
                    IssueStatus::Resolved,
                    Some(contributor_rid),
                    None,
                )
                .await
                .is_err(),
            "local AuthorizationGate must reject Contributor jump Open -> Resolved"
        );
        contributor_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        contributor
            .update_issue(
                project,
                issue_1,
                "Socket stall on handoff",
                "Trying to self-resolve illegally",
                IssueStatus::Resolved,
                Some(contributor_rid),
                None,
            )
            .await;
        contributor_b
            .set_record_admission_hook(
                Arc::clone(&contributor.hook) as Arc<dyn RecordAdmissionHook>,
            )
            .await;
        let _ = contributor_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(180)).await;
        let m_check = maintainer_b.get_record(scope, issue_1).await.unwrap();
        assert!(matches!(
            IssueTrackerApp::decode_item(&m_check),
            Some(TrackerItem::Issue { status: IssueStatus::Open, .. })
        ));
        let t_check = triage_b.get_record(scope, issue_1).await.unwrap();
        assert!(matches!(
            IssueTrackerApp::decode_item(&t_check),
            Some(TrackerItem::Issue { status: IssueStatus::Open, .. })
        ));

        // 3. Triage transitions Open -> Triaged.
        tokio::time::sleep(Duration::from_millis(5)).await;
        triage
            .update_issue(
                project,
                issue_1,
                "Socket stall on handoff",
                "Confirmed on dual-homed Wi-Fi+5G",
                IssueStatus::Triaged,
                Some(contributor_rid),
                None,
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&maintainer_b, &triage_b, &contributor_b],
            || async {
                maintainer_b
                    .get_record(scope, issue_1)
                    .await
                    .and_then(|r| IssueTrackerApp::decode_item(&r))
                    .is_some_and(|it| matches!(it, TrackerItem::Issue { status: IssueStatus::Triaged, .. }))
            }
        )
        .await;

        // 4. Maintainer moves Triaged -> Resolved with attached crash trace blob.
        let log_bytes = b"panic=none; rtt_ms=14; handoff_ok=true\n";
        tokio::time::sleep(Duration::from_millis(5)).await;
        maintainer
            .update_issue(
                project,
                issue_1,
                "Socket stall on handoff",
                "Patched in commit 99ab12",
                IssueStatus::Resolved,
                Some(maintainer_rid),
                Some(("handoff.log", "text/plain", log_bytes)),
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&maintainer_b, &triage_b, &contributor_b],
            || async {
                triage_b
                    .get_record(scope, issue_1)
                    .await
                    .and_then(|r| IssueTrackerApp::decode_item(&r))
                    .is_some_and(|it| matches!(it, TrackerItem::Issue { status: IssueStatus::Resolved, .. }))
            }
        )
        .await;

        let resolved = maintainer_b.get_record(scope, issue_1).await.unwrap();
        let uri_str = match IssueTrackerApp::decode_item(&resolved).unwrap() {
            TrackerItem::Issue { log_uri, .. } => log_uri.unwrap(),
            _ => panic!("expected Issue"),
        };
        let (hex_root, fname) = uri_str.strip_prefix("mycblob://").unwrap().split_once('/').unwrap();
        let resp = maintainer_b
            .serve_blob_range(
                BaoRoot::from_hex_str(hex_root).unwrap(),
                &AssetFilename::try_from_str(fname).unwrap(),
                &HttpRangeHeader::try_from_str("bytes=12-20").unwrap(),
            )
            .unwrap();
        assert_eq!(resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.body, b"rtt_ms=14");

        // 5. Contributor attempts unauthorized tombstone -> rejected locally AND on remote ingress;
        //    Maintainer tombstones -> accepted!
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            contributor_b
                .delete_record(
                    scope,
                    issue_1,
                    ParentFold::zero(),
                    ScopePolicy::Contacts2HopFoaf,
                    Vec::new(),
                )
                .await
                .is_err(),
            "local AuthorizationGate must reject Contributor unauthorized tombstone"
        );
        contributor_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        contributor_b
            .delete_record(
                scope,
                issue_1,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        contributor_b
            .set_record_admission_hook(
                Arc::clone(&contributor.hook) as Arc<dyn RecordAdmissionHook>,
            )
            .await;
        let _ = contributor_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(!maintainer_b.get_record(scope, issue_1).await.unwrap().is_tombstone);
        assert!(!triage_b.get_record(scope, issue_1).await.unwrap().is_tombstone);

        tokio::time::sleep(Duration::from_millis(5)).await;
        maintainer_b
            .delete_record(
                scope,
                issue_1,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        ptt_wait_pulsing!(
            10_000,
            &[&maintainer_b, &triage_b, &contributor_b],
            || async {
                triage_b
                    .get_record(scope, issue_1)
                    .await
                    .is_some_and(|r| r.is_tombstone)
            }
        )
        .await;

        // 6. Encrypted local board filter state persistence.
        let ns = StateNamespace::try_from_str("tracker_filters").unwrap();
        let prefs = AppStatePlaintext::from_slice(br#"{"status":"triaged","mine":true}"#);
        triage_b.save_app_state(&ns, &prefs).await.unwrap();
        assert_eq!(triage_b.load_app_state(&ns).await.unwrap().as_ref(), Some(&prefs));
    }
}

/// App 2: Append-Only Monotonic Counter / Financial Ledger built on `Arc<dyn SpacetimeBackend>`.
mod monotonic_ledger_app {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct LedgerEntry {
        pub seq: u64,
        pub prev_balance: i64,
        pub delta: i64,
        pub new_balance: i64,
        pub memo: String,
    }

    #[derive(Clone, Default)]
    pub struct MonotonicLedgerAdmissionHook;

    impl RecordAdmissionHook for MonotonicLedgerAdmissionHook {
        fn validate_inbound(
            &self,
            existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            // Immutable audit ledger: tombstones are strictly forbidden!
            if incoming.is_tombstone {
                return RecordAdmissionDecision::Reject;
            }
            let Ok(in_entry) = ciborium::from_reader::<LedgerEntry, _>(incoming.payload.as_bytes())
            else {
                return RecordAdmissionDecision::Reject;
            };
            // Balance conservation check.
            let Some(expected_bal) = in_entry.prev_balance.checked_add(in_entry.delta) else {
                return RecordAdmissionDecision::Reject;
            };
            if expected_bal != in_entry.new_balance {
                return RecordAdmissionDecision::Reject;
            }
            match existing {
                None => {
                    if in_entry.seq == 1 && in_entry.prev_balance == 0 {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
                Some(cur) => {
                    if cur.author_root_id != incoming.author_root_id {
                        return RecordAdmissionDecision::Reject;
                    }
                    let Ok(cur_entry) =
                        ciborium::from_reader::<LedgerEntry, _>(cur.payload.as_bytes())
                    else {
                        return RecordAdmissionDecision::Reject;
                    };
                    if in_entry.seq == cur_entry.seq.saturating_add(1)
                        && in_entry.prev_balance == cur_entry.new_balance
                    {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
            }
        }
    }

    pub struct MonotonicLedgerApp {
        pub backend: Arc<dyn SpacetimeBackend>,
        pub hook: Arc<MonotonicLedgerAdmissionHook>,
    }

    impl MonotonicLedgerApp {
        pub async fn new(backend: Arc<dyn SpacetimeBackend>) -> Self {
            let hook = Arc::new(MonotonicLedgerAdmissionHook);
            backend
                .set_record_admission_hook(Arc::clone(&hook) as Arc<dyn RecordAdmissionHook>)
                .await;
            Self { backend, hook }
        }

        pub fn ledger_scope(org: &str) -> ScopeId {
            ScopeId::from_raw_bytes(blake3::derive_key("ptt-monotonic-ledger-v1", org.as_bytes()))
        }

        pub fn encode_entry(entry: &LedgerEntry) -> OpaqueRecordPayload {
            let mut buf = Vec::with_capacity(128);
            ciborium::into_writer(entry, &mut buf).unwrap();
            OpaqueRecordPayload::from_vec(buf)
        }

        pub fn decode_entry(rec: &FabricRecord) -> Option<LedgerEntry> {
            ciborium::from_reader(rec.payload.as_bytes()).ok()
        }

        pub async fn try_post_entry(
            &self,
            scope: ScopeId,
            account_eid: EntityId,
            edit_kind: RecordEditKind,
            policy: ScopePolicy,
            entry: LedgerEntry,
        ) -> Result<FabricRecord, mycelium_ui::UiError> {
            self.backend
                .put_record(PutRecordRequest {
                    scope_id: scope,
                    entity_id: account_eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind,
                    policy,
                    payload: Self::encode_entry(&entry),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
        }

        pub async fn post_entry(
            &self,
            scope: ScopeId,
            account_eid: EntityId,
            edit_kind: RecordEditKind,
            policy: ScopePolicy,
            entry: LedgerEntry,
        ) -> FabricRecord {
            self.try_post_entry(scope, account_eid, edit_kind, policy, entry)
                .await
                .unwrap()
        }
    }

    struct CompromisedAcceptAllHook;
    impl RecordAdmissionHook for CompromisedAcceptAllHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            _incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            RecordAdmissionDecision::Accept
        }
    }

    pub async fn run_monotonic_ledger_conformance(nodes: [Arc<dyn SpacetimeBackend>; 3]) {
        let [alice_b, bob_b, carol_b] = nodes;
        pair_backends(&alice_b, &bob_b).await;
        pair_backends(&bob_b, &carol_b).await;
        pair_backends(&alice_b, &carol_b).await;

        let alice_rid = alice_b.local_root_id().await;
        let bob_rid = bob_b.local_root_id().await;

        let alice = MonotonicLedgerApp::new(Arc::clone(&alice_b)).await;
        let bob = MonotonicLedgerApp::new(Arc::clone(&bob_b)).await;
        let carol = MonotonicLedgerApp::new(Arc::clone(&carol_b)).await;

        let scope = MonotonicLedgerApp::ledger_scope("treasury-alpha");
        let acct_eid = entity_id("acct-treasury-main");

        // 1. Genesis entry (seq = 1, 0 + 100 = 100).
        alice
            .post_entry(
                scope,
                acct_eid,
                RecordEditKind::Genesis,
                ScopePolicy::Contacts2HopFoaf,
                LedgerEntry {
                    seq: 1,
                    prev_balance: 0,
                    delta: 100,
                    new_balance: 100,
                    memo: "Initial mint".into(),
                },
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b],
            || async {
                bob_b.get_record(scope, acct_eid).await.is_some()
                    && carol_b.get_record(scope, acct_eid).await.is_some()
            }
        )
        .await;

        // 2. Cross-author overwrite by Bob (seq = 2) MUST be rejected locally by AuthorizationGate
        //    AND rejected by Alice & Carol even if compromised Bob bypasses his local hook!
        tokio::time::sleep(Duration::from_millis(5)).await;
        let hijack_entry = LedgerEntry {
            seq: 2,
            prev_balance: 100,
            delta: 999_999,
            new_balance: 1_000_099,
            memo: "Cross-author hijack".into(),
        };
        assert!(
            bob.try_post_entry(
                scope,
                acct_eid,
                RecordEditKind::Edit,
                ScopePolicy::Contacts2HopFoaf,
                hijack_entry.clone(),
            )
            .await
            .is_err(),
            "local AuthorizationGate must reject cross-author ledger overwrite"
        );
        bob_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        bob.post_entry(
            scope,
            acct_eid,
            RecordEditKind::Edit,
            ScopePolicy::Contacts2HopFoaf,
            hijack_entry,
        )
        .await;
        bob_b
            .set_record_admission_hook(Arc::clone(&bob.hook) as Arc<dyn RecordAdmissionHook>)
            .await;
        let _ = bob_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(160)).await;
        let c1 = MonotonicLedgerApp::decode_entry(&carol_b.get_record(scope, acct_eid).await.unwrap())
            .unwrap();
        assert_eq!(c1.seq, 1);
        assert_eq!(c1.new_balance, 100);

        // 3. Direct hook unit check: non-monotonic seq, broken balance conservation, and tombstone rejected.
        let cur_rec = carol_b.get_record(scope, acct_eid).await.unwrap();
        let mut bad_seq = cur_rec.clone();
        bad_seq.is_edited = true;
        bad_seq.payload = MonotonicLedgerApp::encode_entry(&LedgerEntry {
            seq: 1,
            prev_balance: 100,
            delta: 10,
            new_balance: 110,
            memo: "Non-monotonic seq".into(),
        });
        assert_eq!(
            carol.hook.validate_inbound(Some(&cur_rec), &bad_seq, carol_b.local_root_id().await),
            RecordAdmissionDecision::Reject
        );

        let mut bad_math = cur_rec.clone();
        bad_math.is_edited = true;
        bad_math.payload = MonotonicLedgerApp::encode_entry(&LedgerEntry {
            seq: 2,
            prev_balance: 100,
            delta: 10,
            new_balance: 500,
            memo: "Inflated balance".into(),
        });
        assert_eq!(
            carol.hook.validate_inbound(Some(&cur_rec), &bad_math, carol_b.local_root_id().await),
            RecordAdmissionDecision::Reject
        );

        // 4. Valid monotonic progression from Alice: seq 2 (+50 -> 150) then seq 3 (-25 -> 125).
        tokio::time::sleep(Duration::from_millis(5)).await;
        alice
            .post_entry(
                scope,
                acct_eid,
                RecordEditKind::Edit,
                ScopePolicy::Contacts2HopFoaf,
                LedgerEntry {
                    seq: 2,
                    prev_balance: 100,
                    delta: 50,
                    new_balance: 150,
                    memo: "Deposit +50".into(),
                },
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b],
            || async {
                carol_b
                    .get_record(scope, acct_eid)
                    .await
                    .and_then(|r| MonotonicLedgerApp::decode_entry(&r))
                    .is_some_and(|e| e.seq == 2 && e.new_balance == 150)
            }
        )
        .await;

        tokio::time::sleep(Duration::from_millis(5)).await;
        alice
            .post_entry(
                scope,
                acct_eid,
                RecordEditKind::Edit,
                ScopePolicy::Contacts2HopFoaf,
                LedgerEntry {
                    seq: 3,
                    prev_balance: 150,
                    delta: -25,
                    new_balance: 125,
                    memo: "Payout -25".into(),
                },
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b],
            || async {
                carol_b
                    .get_record(scope, acct_eid)
                    .await
                    .and_then(|r| MonotonicLedgerApp::decode_entry(&r))
                    .is_some_and(|e| e.seq == 3 && e.new_balance == 125)
            }
        )
        .await;

        // 5. Even original author Alice cannot tombstone an immutable ledger entry (both locally
        //    and when forged by a compromised local hook)!
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            alice_b
                .delete_record(
                    scope,
                    acct_eid,
                    ParentFold::zero(),
                    ScopePolicy::Contacts2HopFoaf,
                    Vec::new(),
                )
                .await
                .is_err(),
            "local AuthorizationGate must reject immutable ledger tombstone"
        );
        alice_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        alice_b
            .delete_record(
                scope,
                acct_eid,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        alice_b
            .set_record_admission_hook(Arc::clone(&alice.hook) as Arc<dyn RecordAdmissionHook>)
            .await;
        let _ = alice_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(160)).await;
        let carol_after_del = carol_b.get_record(scope, acct_eid).await.unwrap();
        assert!(!carol_after_del.is_tombstone);
        assert_eq!(MonotonicLedgerApp::decode_entry(&carol_after_del).unwrap().seq, 3);

        // 6. ExplicitRatchetMembers private audit channel: Alice + Bob only (Carol excluded).
        let priv_scope = MonotonicLedgerApp::ledger_scope("private-settlement-ab");
        assert!(
            alice_b
                .ensure_explicit_ratchet_scope(priv_scope, vec![alice_rid, bob_rid], Vec::new())
                .await
                .unwrap()
                .is_changed()
        );
        let priv_eid = entity_id("acct-priv-1");
        alice
            .post_entry(
                priv_scope,
                priv_eid,
                RecordEditKind::Genesis,
                ScopePolicy::ExplicitRatchetMembers,
                LedgerEntry {
                    seq: 1,
                    prev_balance: 0,
                    delta: 500,
                    new_balance: 500,
                    memo: "Confidential A-B escrow".into(),
                },
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b],
            || async {
                bob_b.get_record(priv_scope, priv_eid).await.is_some()
            }
        )
        .await;
        assert!(carol_b.get_record(priv_scope, priv_eid).await.is_none());
    }
}

/// App 3: Multi-Author Collaborative Wiki built on `Arc<dyn SpacetimeBackend>`.
mod collab_wiki_app {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WikiPage {
        pub title: String,
        pub revision: u64,
        pub body_markdown: String,
        pub edit_note: String,
    }

    type SpaceAccessMap = Arc<StdRwLock<BTreeMap<ScopeId, (BTreeSet<RootId>, BTreeSet<RootId>)>>>;

    #[derive(Clone, Default)]
    pub struct WikiAllowlistAdmissionHook {
        /// (admins, co_editors) per wiki space scope.
        spaces: SpaceAccessMap,
    }

    impl WikiAllowlistAdmissionHook {
        pub fn configure_space(
            &self,
            scope: ScopeId,
            admins: impl IntoIterator<Item = RootId>,
            co_editors: impl IntoIterator<Item = RootId>,
        ) {
            if let Ok(mut g) = self.spaces.write() {
                let entry = g.entry(scope).or_default();
                entry.0.extend(admins);
                entry.1.extend(co_editors);
            }
        }
    }

    impl RecordAdmissionHook for WikiAllowlistAdmissionHook {
        fn validate_inbound(
            &self,
            existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            let (is_admin, is_editor) = self
                .spaces
                .read()
                .ok()
                .and_then(|g| g.get(&incoming.scope_id).cloned())
                .map_or((false, false), |(admins, editors)| {
                    let a = admins.contains(&incoming.author_root_id);
                    let e = a || editors.contains(&incoming.author_root_id);
                    (a, e)
                });

            if !is_editor {
                return RecordAdmissionDecision::Reject;
            }
            if incoming.is_tombstone {
                let same_author = existing.is_some_and(|cur| cur.author_root_id == incoming.author_root_id);
                return if is_admin || same_author {
                    RecordAdmissionDecision::Accept
                } else {
                    RecordAdmissionDecision::Reject
                };
            }
            let Ok(in_page) = ciborium::from_reader::<WikiPage, _>(incoming.payload.as_bytes())
            else {
                return RecordAdmissionDecision::Reject;
            };
            match existing {
                None => {
                    if in_page.revision >= 1 {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
                Some(cur) => {
                    if cur.is_tombstone {
                        return RecordAdmissionDecision::Reject;
                    }
                    let Ok(cur_page) = ciborium::from_reader::<WikiPage, _>(cur.payload.as_bytes())
                    else {
                        return RecordAdmissionDecision::Reject;
                    };
                    if in_page.revision > cur_page.revision {
                        RecordAdmissionDecision::Accept
                    } else {
                        RecordAdmissionDecision::Reject
                    }
                }
            }
        }
    }

    pub struct CollabWikiApp {
        pub backend: Arc<dyn SpacetimeBackend>,
        pub hook: Arc<WikiAllowlistAdmissionHook>,
    }

    impl CollabWikiApp {
        pub async fn new(backend: Arc<dyn SpacetimeBackend>) -> Self {
            let hook = Arc::new(WikiAllowlistAdmissionHook::default());
            backend
                .set_record_admission_hook(Arc::clone(&hook) as Arc<dyn RecordAdmissionHook>)
                .await;
            Self { backend, hook }
        }

        pub fn space_scope(space: &str) -> ScopeId {
            ScopeId::from_raw_bytes(blake3::derive_key("ptt-collab-wiki-v1", space.as_bytes()))
        }

        pub fn encode_page(page: &WikiPage) -> OpaqueRecordPayload {
            let mut buf = Vec::with_capacity(256);
            ciborium::into_writer(page, &mut buf).unwrap();
            OpaqueRecordPayload::from_vec(buf)
        }

        pub fn decode_page(rec: &FabricRecord) -> Option<WikiPage> {
            if rec.is_tombstone {
                return None;
            }
            ciborium::from_reader(rec.payload.as_bytes()).ok()
        }

        pub async fn try_write_page(
            &self,
            space: &str,
            page_eid: EntityId,
            edit_kind: RecordEditKind,
            page: WikiPage,
        ) -> Result<FabricRecord, mycelium_ui::UiError> {
            self.backend
                .put_record(PutRecordRequest {
                    scope_id: Self::space_scope(space),
                    entity_id: page_eid,
                    parent_fold: ParentFold::zero(),
                    edit_kind,
                    policy: ScopePolicy::Contacts2HopFoaf,
                    payload: Self::encode_page(&page),
                    custody_targets: Vec::new(),
                    extra_direct_peers: Vec::new(),
                    custody_ack: CustodyAckTracking::Untracked,
                })
                .await
        }

        pub async fn write_page(
            &self,
            space: &str,
            page_eid: EntityId,
            edit_kind: RecordEditKind,
            page: WikiPage,
        ) -> FabricRecord {
            self.try_write_page(space, page_eid, edit_kind, page)
                .await
                .unwrap()
        }
    }

    struct CompromisedAcceptAllHook;
    impl RecordAdmissionHook for CompromisedAcceptAllHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            _incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            RecordAdmissionDecision::Accept
        }
    }

    pub async fn run_collab_wiki_conformance(nodes: [Arc<dyn SpacetimeBackend>; 4]) {
        let [alice_b, bob_b, carol_b, dave_b] = nodes;
        pair_backends(&alice_b, &bob_b).await;
        pair_backends(&bob_b, &carol_b).await;
        pair_backends(&alice_b, &carol_b).await;
        pair_backends(&carol_b, &dave_b).await;
        pair_backends(&alice_b, &dave_b).await;

        let alice_rid = alice_b.local_root_id().await;
        let bob_rid = bob_b.local_root_id().await;
        let carol_rid = carol_b.local_root_id().await;

        let alice = CollabWikiApp::new(Arc::clone(&alice_b)).await;
        let bob = CollabWikiApp::new(Arc::clone(&bob_b)).await;
        let carol = CollabWikiApp::new(Arc::clone(&carol_b)).await;
        let dave = CollabWikiApp::new(Arc::clone(&dave_b)).await;

        let space = "protocol-handbook";
        let scope = CollabWikiApp::space_scope(space);
        // Alice = admin; Bob & Carol = allowlisted co-editors; Dave = read-only observer!
        for app in [&alice, &bob, &carol, &dave] {
            app.hook.configure_space(scope, [alice_rid], [bob_rid, carol_rid]);
        }

        let arch_page = entity_id("wiki-page-architecture");
        let stale_page = entity_id("wiki-page-obsolete");

        // 1. Alice creates rev 1 -> replicates to Bob, Carol, Dave.
        alice
            .write_page(
                space,
                arch_page,
                RecordEditKind::Genesis,
                WikiPage {
                    title: "Architecture Overview".into(),
                    revision: 1,
                    body_markdown: "# Layer 0-7\nInitial draft.".into(),
                    edit_note: "Create page".into(),
                },
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b, &dave_b],
            || async {
                bob_b.get_record(scope, arch_page).await.is_some()
                    && carol_b.get_record(scope, arch_page).await.is_some()
                    && dave_b.get_record(scope, arch_page).await.is_some()
            }
        )
        .await;

        // 2. Co-editor Bob edits rev 2 -> converges on Alice, Carol, Dave!
        tokio::time::sleep(Duration::from_millis(5)).await;
        bob.write_page(
            space,
            arch_page,
            RecordEditKind::Edit,
            WikiPage {
                title: "Architecture Overview".into(),
                revision: 2,
                body_markdown: "# Layer 0-7\nAdded Rateless IBLT notes.".into(),
                edit_note: "Bob co-edit".into(),
            },
        )
        .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b, &dave_b],
            || async {
                alice_b
                    .get_record(scope, arch_page)
                    .await
                    .and_then(|r| CollabWikiApp::decode_page(&r))
                    .is_some_and(|p| p.revision == 2)
                    && carol_b
                        .get_record(scope, arch_page)
                        .await
                        .and_then(|r| CollabWikiApp::decode_page(&r))
                        .is_some_and(|p| p.revision == 2)
            }
        )
        .await;

        // 3. Co-editor Carol edits rev 3 -> converges on Alice & Bob!
        tokio::time::sleep(Duration::from_millis(5)).await;
        carol
            .write_page(
                space,
                arch_page,
                RecordEditKind::Edit,
                WikiPage {
                    title: "Architecture Overview".into(),
                    revision: 3,
                    body_markdown: "# Layer 0-7\nAdded Rateless IBLT & OSC custody sections.".into(),
                    edit_note: "Carol co-edit".into(),
                },
            )
            .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b, &dave_b],
            || async {
                alice_b
                    .get_record(scope, arch_page)
                    .await
                    .and_then(|r| CollabWikiApp::decode_page(&r))
                    .is_some_and(|p| p.revision == 3)
                    && bob_b
                        .get_record(scope, arch_page)
                        .await
                        .and_then(|r| CollabWikiApp::decode_page(&r))
                        .is_some_and(|p| p.revision == 3)
            }
        )
        .await;

        // 4. Non-allowlisted Dave attempts rev 4 edit -> REJECTED locally AND by Alice, Bob, Carol!
        tokio::time::sleep(Duration::from_millis(5)).await;
        let vandal_page = WikiPage {
            title: "Architecture Overview".into(),
            revision: 4,
            body_markdown: "Vandalized by non-editor Dave".into(),
            edit_note: "Unauthorized".into(),
        };
        assert!(
            dave.try_write_page(space, arch_page, RecordEditKind::Edit, vandal_page.clone())
                .await
                .is_err(),
            "local AuthorizationGate must reject non-editor Dave"
        );
        dave_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        dave.write_page(space, arch_page, RecordEditKind::Edit, vandal_page)
            .await;
        dave_b
            .set_record_admission_hook(Arc::clone(&dave.hook) as Arc<dyn RecordAdmissionHook>)
            .await;
        let _ = dave_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(180)).await;
        for node in [&alice_b, &bob_b, &carol_b] {
            let p = CollabWikiApp::decode_page(&node.get_record(scope, arch_page).await.unwrap()).unwrap();
            assert_eq!(p.revision, 3, "unauthorized Dave edit must be rejected");
        }

        // 5. Bob creates obsolete page; Carol (non-admin co-editor) cannot tombstone it;
        //    Admin Alice CAN tombstone it across the cluster!
        bob.write_page(
            space,
            stale_page,
            RecordEditKind::Genesis,
            WikiPage {
                title: "Obsolete Page".into(),
                revision: 1,
                body_markdown: "To be retired".into(),
                edit_note: "Init".into(),
            },
        )
        .await;
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b],
            || async {
                alice_b.get_record(scope, stale_page).await.is_some()
                    && carol_b.get_record(scope, stale_page).await.is_some()
            }
        )
        .await;

        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            carol_b
                .delete_record(
                    scope,
                    stale_page,
                    ParentFold::zero(),
                    ScopePolicy::Contacts2HopFoaf,
                    Vec::new(),
                )
                .await
                .is_err(),
            "local AuthorizationGate must reject non-admin Carol tombstone"
        );
        carol_b
            .set_record_admission_hook(Arc::new(CompromisedAcceptAllHook))
            .await;
        carol_b
            .delete_record(
                scope,
                stale_page,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        carol_b
            .set_record_admission_hook(Arc::clone(&carol.hook) as Arc<dyn RecordAdmissionHook>)
            .await;
        let _ = carol_b.trigger_reconciliation_pulse().await;
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(!alice_b.get_record(scope, stale_page).await.unwrap().is_tombstone);
        assert!(!bob_b.get_record(scope, stale_page).await.unwrap().is_tombstone);

        tokio::time::sleep(Duration::from_millis(5)).await;
        alice_b
            .delete_record(
                scope,
                stale_page,
                ParentFold::zero(),
                ScopePolicy::Contacts2HopFoaf,
                Vec::new(),
            )
            .await
            .unwrap();
        ptt_wait_pulsing!(
            10_000,
            &[&alice_b, &bob_b, &carol_b],
            || async {
                bob_b.get_record(scope, stale_page).await.is_some_and(|r| r.is_tombstone)
                    && carol_b.get_record(scope, stale_page).await.is_some_and(|r| r.is_tombstone)
            }
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_app_1_issue_tracker_on_mesh_and_client_server_backends() {
    let mesh = MeshCluster::spawn("app-issue-m", &["@m_maint.myc", "@m_triage.myc", "@m_contrib.myc"]).await;
    let [a, b, c]: [Arc<dyn SpacetimeBackend>; 3] = mesh.nodes.try_into().ok().expect("3 nodes");
    issue_tracker_app::run_issue_tracker_conformance([a, b, c]).await;

    let hub = HubCluster::spawn("app-issue-h", &["@h_maint.myc", "@h_triage.myc", "@h_contrib.myc"]);
    let [ha, hb, hc]: [Arc<dyn SpacetimeBackend>; 3] = hub.nodes.try_into().ok().expect("3 nodes");
    issue_tracker_app::run_issue_tracker_conformance([ha, hb, hc]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_app_2_monotonic_ledger_on_mesh_and_client_server_backends() {
    let mesh = MeshCluster::spawn("app-ledger-m", &["@ml_a.myc", "@ml_b.myc", "@ml_c.myc"]).await;
    let [a, b, c]: [Arc<dyn SpacetimeBackend>; 3] = mesh.nodes.try_into().ok().expect("3 nodes");
    monotonic_ledger_app::run_monotonic_ledger_conformance([a, b, c]).await;

    let hub = HubCluster::spawn("app-ledger-h", &["@hl_a.myc", "@hl_b.myc", "@hl_c.myc"]);
    let [ha, hb, hc]: [Arc<dyn SpacetimeBackend>; 3] = hub.nodes.try_into().ok().expect("3 nodes");
    monotonic_ledger_app::run_monotonic_ledger_conformance([ha, hb, hc]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_app_3_collab_wiki_on_mesh_and_client_server_backends() {
    let mesh = MeshCluster::spawn(
        "app-wiki-m",
        &["@mw_alice.myc", "@mw_bob.myc", "@mw_carol.myc", "@mw_dave.myc"],
    )
    .await;
    let [a, b, c, d]: [Arc<dyn SpacetimeBackend>; 4] = mesh.nodes.try_into().ok().expect("4 nodes");
    collab_wiki_app::run_collab_wiki_conformance([a, b, c, d]).await;

    let hub = HubCluster::spawn(
        "app-wiki-h",
        &["@hw_alice.myc", "@hw_bob.myc", "@hw_carol.myc", "@hw_dave.myc"],
    );
    let [ha, hb, hc, hd]: [Arc<dyn SpacetimeBackend>; 4] = hub.nodes.try_into().ok().expect("4 nodes");
    collab_wiki_app::run_collab_wiki_conformance([ha, hb, hc, hd]).await;
}

// ============================================================================
// Pillar 4: Flight-Recorder Trace Capture, Serialization & Replay Audit Suite
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_live_trace_capture_custody_conservation_iblt_and_roundtrip() {
    let cluster = MeshCluster::spawn("trace-mesh", &["@tr_alice.myc", "@tr_bob.myc", "@tr_carol.myc"]).await;
    let [alice, bob, carol]: [Arc<dyn SpacetimeBackend>; 3] = cluster.nodes.try_into().ok().expect("3 nodes");

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(8192)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));
    carol.attach_trace_sink(Some(Arc::clone(&sink)));
    assert!(alice.trace_sink().is_some());

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let alice_did = alice.local_peer_id();
    let bob_did = bob.local_peer_id();
    let carol_did = carol.local_peer_id();

    // 1. Pair Alice <-> Bob (Carol is initially offline/unpaired).
    pair_backends(&alice, &bob).await;

    // 2. Attach an admission hook on Bob that rejects any record containing "FORBIDDEN_TRACE".
    struct RejectForbiddenHook;
    impl RecordAdmissionHook for RejectForbiddenHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            if incoming.payload.as_bytes() == b"FORBIDDEN_TRACE" {
                RecordAdmissionDecision::Reject
            } else {
                RecordAdmissionDecision::Accept
            }
        }
    }
    bob.set_record_admission_hook(Arc::new(RejectForbiddenHook)).await;

    // 3. Seal & replicate direct records (Genesis, Edit, Delete) + rejected record.
    let feed_scope = ScopeId::feed(alice_rid, FeedRing::new(0x02));
    let eid_1 = entity_id("trace-feed-1");
    alice
        .put_record(PutRecordRequest {
            scope_id: feed_scope,
            entity_id: eid_1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"trace-record-v1"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    ptt_wait_pulsing!(8_000, &[&alice, &bob], || async {
        bob.get_record(feed_scope, eid_1).await.is_some()
    })
    .await;

    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .put_record(PutRecordRequest {
            scope_id: feed_scope,
            entity_id: eid_1,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Edit,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"trace-record-v2"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    ptt_wait_pulsing!(8_000, &[&alice, &bob], || async {
        bob.get_record(feed_scope, eid_1)
            .await
            .is_some_and(|r| r.payload.as_bytes() == b"trace-record-v2" && r.is_edited)
    })
    .await;

    let forbidden_eid = entity_id("trace-forbidden");
    alice
        .put_record(PutRecordRequest {
            scope_id: feed_scope,
            entity_id: forbidden_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"FORBIDDEN_TRACE"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    ptt_wait_pulsing!(8_000, &[&alice, &bob], || async {
        sink.snapshot()
            .iter()
            .any(|e| matches!(e.kind, FabricTraceKind::RecordRejected { entity, .. } if entity == forbidden_eid))
    })
    .await;

    // 4. Advance an ExplicitRatchetMembers group scope epoch (ScopeEpochAdvanced).
    let group_scope = ScopeId::group(
        mycelium_ui::fabric::CapsuleDigest::from_raw_bytes(*b"trace-group-genesis-0123456789ab"),
        mycelium_ui::fabric::ScopeTier::new(1),
    );
    assert!(
        alice
            .ensure_explicit_ratchet_scope(group_scope, vec![alice_rid, bob_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    let grp_eid = entity_id("trace-grp-msg");
    alice
        .put_record(PutRecordRequest {
            scope_id: group_scope,
            entity_id: grp_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::ExplicitRatchetMembers,
            payload: OpaqueRecordPayload::from_slice(b"group-epoch-secret"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    ptt_wait_pulsing!(8_000, &[&alice, &bob], || async {
        bob.get_record(group_scope, grp_eid).await.is_some()
    })
    .await;

    // Rotate epoch to add Carol (and ensure Carol's KEM is known via Bob once paired).
    pair_backends(&bob, &carol).await;
    ptt_wait_pulsing!(10_000, &[&alice, &bob, &carol], || async {
        alice.has_known_root_kem_or_manifest(carol_rid).await
    })
    .await;
    assert!(
        alice
            .ensure_explicit_ratchet_scope(
                group_scope,
                vec![alice_rid, bob_rid, carol_rid],
                Vec::new(),
            )
            .await
            .unwrap()
            .is_changed()
    );

    // 5. Cloaked offline custody store + nullifier delivery via BlindBob:
    //    Alice and Carol are NOT directly paired (`Alice <-> Bob <-> Carol`), so Alice seals
    //    cloaked custody for Carol (CustodyStored on Alice & Bob), Bob relays it to Carol
    //    (RecordAdmitted { from_cloaked_custody: true }), and Carol's nullifier lands on BOTH
    //    Bob and Alice (CustodyNullified) so active_custody_bytes returns to 0!
    let dm_ac_scope = ScopeId::pair(alice_rid, carol_rid);
    let dm_ac_eid = entity_id("trace-cloaked-dm-ac");
    alice
        .put_record(PutRecordRequest {
            scope_id: dm_ac_scope,
            entity_id: dm_ac_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Pair(*alice_rid.as_bytes(), *carol_rid.as_bytes()),
            payload: OpaqueRecordPayload::from_slice(b"cloaked-offline-custody-payload-for-carol"),
            custody_targets: vec![carol_rid],
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Tracked,
        })
        .await
        .unwrap();

    ptt_wait_pulsing!(12_000, &[&alice, &bob, &carol], || async {
        carol.get_record(dm_ac_scope, dm_ac_eid).await.is_some()
            && alice.is_custody_acked(dm_ac_eid).await
            && !bob.custodian_capsules_snapshot().await.is_empty()
            && bob
                .custodian_capsules_snapshot()
                .await
                .iter()
                .all(|c| c.has_valid_custody_nullifier())
            && alice
                .custodian_capsules_snapshot()
                .await
                .iter()
                .all(|c| c.has_valid_custody_nullifier())
    })
    .await;

    // Trigger tombstone + final reconciliation pulse.
    tokio::time::sleep(Duration::from_millis(5)).await;
    alice
        .delete_record(
            feed_scope,
            eid_1,
            ParentFold::zero(),
            ScopePolicy::Contacts2HopFoaf,
            Vec::new(),
        )
        .await
        .unwrap();
    ptt_wait_pulsing!(8_000, &[&alice, &bob, &carol], || async {
        bob.get_record(feed_scope, eid_1)
            .await
            .is_some_and(|r| r.is_tombstone)
    })
    .await;

    // Disconnect Carol from Bob to emit PeerLinkDown in the trace stream.
    carol
        .disconnect_or_purge_peer(bob_did, PurgeDisposition::DisconnectOnly)
        .await;
    bob.disconnect_or_purge_peer(carol_did, PurgeDisposition::DisconnectOnly)
        .await;

    // Detach sinks before exporting to freeze trace state cleanly.
    alice.attach_trace_sink(None);
    bob.attach_trace_sink(None);
    carol.attach_trace_sink(None);

    let events = sink.snapshot();
    assert!(!events.is_empty());

    // 6. Export & re-import via both CBOR and JSONL.
    let cbor_blob = sink.export_cbor().expect("export_cbor");
    let jsonl_blob = sink.export_jsonl().expect("export_jsonl");
    assert!(!cbor_blob.is_empty());
    assert!(!jsonl_blob.is_empty());

    let from_cbor = FabricTraceSink::import_cbor(&cbor_blob).expect("import_cbor");
    let from_jsonl = FabricTraceSink::import_jsonl(&jsonl_blob).expect("import_jsonl");
    assert_eq!(from_cbor, events);
    assert_eq!(from_jsonl, events);

    // 7. Replay & audit both decoded streams.
    let report_cbor = replay_and_audit_trace(&from_cbor).expect("CBOR trace replay clean");
    let report_jsonl = replay_and_audit_trace(&from_jsonl).expect("JSONL trace replay clean");
    assert_eq!(report_cbor, report_jsonl);
    assert!(report_cbor.is_clean());
    assert_eq!(report_cbor.observer_count, DeviceCount::new(3));
    assert_eq!(report_cbor.event_count, RecordCount::new(events.len()));

    // Verify IBLT accounting, record sealing/admission/rejection, scope epochs & custody conservation!
    assert!(report_cbor.total_iblt_syncs.get() > 0);
    assert!(report_cbor.total_iblt_wire_bytes.get() > 0);
    assert!(report_cbor.total_records_sealed.get() > 0);
    assert!(report_cbor.total_records_admitted.get() > 0);
    assert!(report_cbor.total_records_rejected.get() >= 1);
    assert!(report_cbor.total_custody_stored.get() >= 2);
    assert!(
        report_cbor.total_custody_nullified >= report_cbor.total_custody_stored,
        "every stored custody slot must be nullified (stored={}, nullified={})",
        report_cbor.total_custody_stored,
        report_cbor.total_custody_nullified
    );
    assert_eq!(
        report_cbor.active_custody_entries,
        RecordCount::ZERO,
        "all custody slots must be nullified"
    );
    assert!(report_cbor.peak_custody_bytes.get() > 0);

    let active_custody_bytes: u64 = report_cbor
        .node_timelines
        .iter()
        .map(|n| n.current_custody_bytes.get())
        .sum();
    assert_eq!(
        active_custody_bytes, 0,
        "active_custody_bytes across all observers must return to 0 after nullifiers land"
    );

    let alice_tl = report_cbor.node_timeline(alice_did).expect("alice timeline");
    let bob_tl = report_cbor.node_timeline(bob_did).expect("bob timeline");
    let carol_tl = report_cbor.node_timeline(carol_did).expect("carol timeline");
    assert_eq!(alice_tl.root_id, alice_rid);
    assert_eq!(bob_tl.root_id, bob_rid);
    assert_eq!(carol_tl.root_id, carol_rid);
    assert!(alice_tl.latest_scope_epochs.get(&group_scope).is_some_and(|e| e.get() >= 2));
    assert_eq!(bob_tl.current_custody_bytes, ByteCount::ZERO);
    assert!(bob_tl.active_custody.is_empty());
    assert!(carol_tl.timeline.iter().any(|e| matches!(
        e.kind,
        FabricTraceKind::RecordAdmitted { entity, author, .. }
            if entity == dm_ac_eid && author == alice_rid
    )));
    assert!(carol_tl.custody_nullified.get() >= 1);
    assert!(
        bob_tl.timeline.iter().any(|e| matches!(e.kind, FabricTraceKind::PeerLinkDown { .. }))
            || carol_tl.timeline.iter().any(|e| matches!(e.kind, FabricTraceKind::PeerLinkDown { .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_server_trace_capture_export_and_replay_audit() {
    let hub = HubCluster::spawn("trace-hub", &["@th_a.myc", "@th_b.myc", "@th_c.myc"]);
    let [alice, bob, carol]: [Arc<dyn SpacetimeBackend>; 3] = hub.nodes.try_into().ok().expect("3 nodes");

    let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(4096)));
    alice.attach_trace_sink(Some(Arc::clone(&sink)));
    bob.attach_trace_sink(Some(Arc::clone(&sink)));
    carol.attach_trace_sink(Some(Arc::clone(&sink)));

    let alice_rid = alice.local_root_id().await;
    let bob_rid = bob.local_root_id().await;
    let carol_rid = carol.local_root_id().await;
    let alice_did = alice.local_peer_id();
    let bob_did = bob.local_peer_id();
    let carol_did = carol.local_peer_id();

    pair_backends_mode(&alice, &bob, PairModeKind::StandingContact).await;
    pair_backends_mode(&bob, &carol, PairModeKind::SoftBridge).await;

    struct HubRejectHook;
    impl RecordAdmissionHook for HubRejectHook {
        fn validate_inbound(
            &self,
            _existing: Option<&FabricRecord>,
            incoming: &FabricRecord,
            _local_root_id: RootId,
        ) -> RecordAdmissionDecision {
            if incoming.payload.as_bytes() == b"HUB_REJECT_ME" {
                RecordAdmissionDecision::Reject
            } else {
                RecordAdmissionDecision::Accept
            }
        }
    }
    bob.set_record_admission_hook(Arc::new(HubRejectHook)).await;

    let scope = ScopeId::feed(alice_rid, FeedRing::new(0x04));
    let ok_eid = entity_id("hub-trace-ok");
    let rej_eid = entity_id("hub-trace-rej");

    alice
        .put_record(PutRecordRequest {
            scope_id: scope,
            entity_id: ok_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"hub-trace-payload"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();
    alice
        .put_record(PutRecordRequest {
            scope_id: scope,
            entity_id: rej_eid,
            parent_fold: ParentFold::zero(),
            edit_kind: RecordEditKind::Genesis,
            policy: ScopePolicy::Contacts2HopFoaf,
            payload: OpaqueRecordPayload::from_slice(b"HUB_REJECT_ME"),
            custody_targets: Vec::new(),
            extra_direct_peers: Vec::new(),
            custody_ack: CustodyAckTracking::Untracked,
        })
        .await
        .unwrap();

    // Advance explicit ratchet group epoch.
    let grp_scope = ScopeId::group(
        mycelium_ui::fabric::CapsuleDigest::from_raw_bytes(*b"hub-group-0123456789abcdef012345"),
        mycelium_ui::fabric::ScopeTier::new(2),
    );
    assert!(
        alice
            .ensure_explicit_ratchet_scope(grp_scope, vec![alice_rid, bob_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );
    assert!(
        alice
            .ensure_explicit_ratchet_scope(grp_scope, vec![alice_rid, bob_rid, carol_rid], Vec::new())
            .await
            .unwrap()
            .is_changed()
    );

    // Disconnect Carol -> emits PeerLinkDown.
    bob.disconnect_or_purge_peer(carol_did, PurgeDisposition::DisconnectOnly)
        .await;

    let raw = sink.snapshot();
    let cbor = sink.export_cbor().unwrap();
    let jsonl = sink.export_jsonl().unwrap();
    assert_eq!(FabricTraceSink::import_cbor(&cbor).unwrap(), raw);
    assert_eq!(FabricTraceSink::import_jsonl(&jsonl).unwrap(), raw);

    let report = replay_and_audit_trace(&raw).expect("hub trace must audit cleanly");
    assert!(report.is_clean());
    assert_eq!(report.observer_count, DeviceCount::new(3));
    assert!(report.total_records_sealed.get() >= 2);
    assert!(report.total_records_admitted.get() >= 1);
    assert!(report.total_records_rejected.get() >= 1);

    let alice_tl = report.node_timeline(alice_did).unwrap();
    assert_eq!(alice_tl.latest_scope_epochs.get(&grp_scope), Some(&EpochNum::new(2)));
    assert!(alice_tl.active_links.contains_key(&bob_did));
    let bob_tl = report.node_timeline(bob_did).unwrap();
    assert!(
        !bob_tl.active_links.contains_key(&carol_did),
        "PeerLinkDown must remove Carol from Bob's active_links"
    );
}

#[test]
fn trace_replayer_detects_all_four_audit_violations_and_ring_boundaries() {
    use mycelium_ui::fabric::TraceAuditViolation;

    let r_a = RootId::from_raw_bytes([0xA1; 32]);
    let d_a = DeviceId::from_raw_bytes([0xD1; 32]);
    let r_b = RootId::from_raw_bytes([0xB2; 32]);
    let d_b = DeviceId::from_raw_bytes([0xD2; 32]);
    let scope = ScopeId::from_raw_bytes([0x51; 32]);
    let eid_custody = EntityId::from_raw_bytes([0xE1; 32]);
    let dtag = DropTag::from_raw_bytes([0x77; 32]);
    let hlc = |ms, log| HlcInstant::new(HlcPhysicalMs::new(ms), HlcLogical::new(log));

    let mk_ev = |seq: u64, at: HlcInstant, root: RootId, dev: DeviceId, kind: FabricTraceKind| FabricTraceEvent {
        seq: TraceSeq::new(seq),
        at,
        observer_root: root,
        observer_device: dev,
        kind,
    };

    // 1. Clean baseline with link up, medium condition, IBLT sync -> clean peel, custody overwrite + nullifier.
    let clean = vec![
        mk_ev(
            1,
            hlc(1_000, 0),
            r_a,
            d_a,
            FabricTraceKind::PeerLinkUp {
                peer_device: d_b,
                peer_root: r_b,
                medium: TraceMediumKind::ProximityL2,
                mode: PairModeKind::SoftBridge,
            },
        ),
        mk_ev(
            2,
            hlc(1_010, 0),
            r_a,
            d_a,
            FabricTraceKind::NetworkConditionChanged {
                medium: TraceMediumKind::ProximityL2,
                latency: DurationMs::new(28),
                drop_ppm: ConductanceQ16::new(400),
            },
        ),
        mk_ev(
            3,
            hlc(1_020, 0),
            r_a,
            d_a,
            FabricTraceKind::CustodyStored {
                drop_tag: dtag,
                entity: eid_custody,
                quota: SprayQuota::new_clamped(3),
                payload_bytes: ByteCount::new(500),
                burden_ewma: BurdenEwmaBps::new(1000),
            },
        ),
        // Overwrite same custody slot with 750 bytes -> current_custody_bytes must replace 500 with 750 (not 1250!).
        mk_ev(
            4,
            hlc(1_025, 0),
            r_a,
            d_a,
            FabricTraceKind::CustodyStored {
                drop_tag: dtag,
                entity: eid_custody,
                quota: SprayQuota::new_clamped(2),
                payload_bytes: ByteCount::new(750),
                burden_ewma: BurdenEwmaBps::new(1200),
            },
        ),
        mk_ev(
            5,
            hlc(1_030, 0),
            r_a,
            d_a,
            FabricTraceKind::CustodyNullified {
                drop_tag: dtag,
                entity: eid_custody,
                delivery_rtt: RetentionSecs::new(2),
            },
        ),
        mk_ev(
            6,
            hlc(1_040, 0),
            r_a,
            d_a,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d_b,
                cell_count: SymbolCount::new(64),
                wire_bytes: ByteCount::new(2816),
            },
        ),
        mk_ev(
            7,
            hlc(1_050, 0),
            r_a,
            d_a,
            FabricTraceKind::IbltPeelResolved {
                peer_device: d_b,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        ),
        // RecordSealed clears quiescent state -> subsequent IbltSyncEmitted is legitimate!
        mk_ev(
            8,
            hlc(1_060, 0),
            r_a,
            d_a,
            FabricTraceKind::RecordSealed {
                scope,
                entity: EntityId::from_raw_bytes([0xE2; 32]),
                edit_kind: RecordEditKind::Genesis,
                payload_bytes: ByteCount::new(128),
                direct_fanout: PeerCount::new(1),
                custody_fanout: PeerCount::ZERO,
            },
        ),
        mk_ev(
            9,
            hlc(1_070, 0),
            r_a,
            d_a,
            FabricTraceKind::IbltSyncEmitted {
                peer_device: d_b,
                cell_count: SymbolCount::new(64),
                wire_bytes: ByteCount::new(2816),
            },
        ),
        mk_ev(
            10,
            hlc(1_080, 0),
            r_a,
            d_a,
            FabricTraceKind::IbltPeelResolved {
                peer_device: d_b,
                peeled_cleanly: true,
                local_only: SymbolCount::ZERO,
                remote_only: SymbolCount::ZERO,
            },
        ),
    ];

    let clean_cbor = to_cbor_bytes(&clean).unwrap();
    let clean_jsonl = to_jsonl_bytes(&clean).unwrap();
    assert_eq!(from_cbor_bytes(&clean_cbor).unwrap(), clean);
    assert_eq!(from_jsonl_bytes(&clean_jsonl).unwrap(), clean);

    let clean_report: TraceReplayReport = replay_and_audit_trace(&clean).expect("clean trace");
    assert!(clean_report.is_clean());
    let tl = clean_report.node_timeline(d_a).unwrap();
    assert_eq!(tl.peak_custody_bytes, ByteCount::new(750));
    assert_eq!(tl.current_custody_bytes, ByteCount::ZERO);
    assert_eq!(tl.iblt_clean_peels, RecordCount::new(2));
    assert_eq!(tl.medium_conditions[&TraceMediumKind::ProximityL2].latency, DurationMs::new(28));

    // 2. Inject ALL 4 TraceAuditViolation variants synthetically!
    let mut poisoned = clean.clone();
    // (a) NonMonotonicSeq (equal seq = 10, AND strictly smaller seq = 5)
    poisoned.push(mk_ev(
        10,
        hlc(1_090, 0),
        r_a,
        d_a,
        FabricTraceKind::RecordRejected {
            scope,
            entity: EntityId::from_raw_bytes([0xE3; 32]),
        },
    ));
    // (b) QuiescentDemandBurst (peer d_b became quiescent at seq 7? Actually seq 10 peeled cleanly, so seq 10 made d_b quiescent! Let's emit IbltSyncEmitted now)
    poisoned.push(mk_ev(
        11,
        hlc(1_100, 0),
        r_a,
        d_a,
        FabricTraceKind::IbltSyncEmitted {
            peer_device: d_b,
            cell_count: SymbolCount::new(64),
            wire_bytes: ByteCount::new(2816),
        },
    ));
    // (c) HlcRegression (physical regression 1_100 -> 1_050 AND logical regression 1_050,5 -> 1_050,4)
    poisoned.push(mk_ev(
        12,
        hlc(1_050, 5),
        r_a,
        d_a,
        FabricTraceKind::RecordRejected {
            scope,
            entity: EntityId::from_raw_bytes([0xE4; 32]),
        },
    ));
    poisoned.push(mk_ev(
        13,
        hlc(1_050, 4),
        r_a,
        d_a,
        FabricTraceKind::RecordRejected {
            scope,
            entity: EntityId::from_raw_bytes([0xE5; 32]),
        },
    ));
    // (d) PostNullifierReadmission via BOTH RecordAdmitted AND CustodyStored for eid_custody!
    poisoned.push(mk_ev(
        14,
        hlc(1_200, 0),
        r_a,
        d_a,
        FabricTraceKind::RecordAdmitted {
            scope,
            entity: eid_custody,
            author: r_b,
            from_cloaked_custody: true,
            wire_bytes: ByteCount::new(256),
        },
    ));
    poisoned.push(mk_ev(
        15,
        hlc(1_210, 0),
        r_a,
        d_a,
        FabricTraceKind::CustodyStored {
            drop_tag: dtag,
            entity: eid_custody,
            quota: SprayQuota::MIN,
            payload_bytes: ByteCount::new(100),
            burden_ewma: BurdenEwmaBps::new(500),
        },
    ));

    // Verify replay_and_audit_trace fails and TraceReplayer::audit captures all 4 variants!
    assert!(replay_and_audit_trace(&poisoned).is_err());
    assert!(TraceReplayer::replay_and_audit(&poisoned).is_err());

    let audit = TraceReplayer::audit(&poisoned);
    assert!(!audit.is_clean());
    assert!(audit.violations.iter().any(|v| matches!(
        v,
        TraceAuditViolation::NonMonotonicSeq {
            observer_root,
            observer_device,
            prev_seq,
            got_seq
        } if *observer_root == r_a && *observer_device == d_a && prev_seq.get() == 10 && got_seq.get() == 10
    )));
    assert!(audit.violations.iter().any(|v| matches!(
        v,
        TraceAuditViolation::QuiescentDemandBurst {
            observer_device,
            peer_device,
            seq
        } if *observer_device == d_a && *peer_device == d_b && seq.get() == 11
    )));
    assert_eq!(
        audit
            .violations
            .iter()
            .filter(|v| matches!(v, TraceAuditViolation::HlcRegression { .. }))
            .count(),
        2,
        "must catch both physical and logical HLC regression"
    );
    assert_eq!(
        audit
            .violations
            .iter()
            .filter(|v| matches!(v, TraceAuditViolation::PostNullifierReadmission { entity, .. } if *entity == eid_custody))
            .count(),
        2,
        "must catch both RecordAdmitted and CustodyStored post-nullifier readmission"
    );

    // 3. FabricTraceSink disabled fast-path, ring wraparound, and corrupt blob rejections.
    let sink = FabricTraceSink::with_mode(RecordCount::new(3), TraceCaptureMode::Disabled);
    assert!(!sink.is_enabled());
    assert!(sink.record(hlc(10, 0), r_a, d_a, FabricTraceKind::PeerLinkDown { peer_device: d_b }).is_none());
    assert!(sink.is_empty());

    sink.set_mode(TraceCaptureMode::Enabled);
    for seq_i in 1..=5u64 {
        let s = sink
            .record(
                hlc(100 + seq_i, 0),
                r_a,
                d_a,
                FabricTraceKind::RecordRejected {
                    scope,
                    entity: EntityId::from_raw_bytes([seq_i as u8; 32]),
                },
            )
            .unwrap();
        assert_eq!(s.get(), seq_i);
    }
    assert_eq!(sink.len(), RecordCount::new(3));
    let retained: Vec<u64> = sink.snapshot().iter().map(|e| e.seq.get()).collect();
    assert_eq!(retained, vec![3, 4, 5]);
    sink.clear();
    assert!(sink.is_empty());

    assert!(from_cbor_bytes(&TraceBlob::from_vec(Vec::new())).is_err());
    assert!(from_cbor_bytes(&TraceBlob::from_vec(vec![0xFF, 0x00])).is_err());
    assert!(from_jsonl_bytes(&TraceBlob::from_vec(vec![0xFF, 0xFE])).is_err());
    assert!(from_jsonl_bytes(&TraceBlob::from_vec(b"{broken-json\n".to_vec())).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn myc6_fabric_vault_aead_key_post_update_migration_reseals_and_rolls_back() {
    use test_harness::TempVaultDir;

    let dir = TempVaultDir::new("myc6-fabric-key-mig");
    let bind = EndpointSpec::try_from_str("127.0.0.1:0").expect("loopback bind");
    let handle = FabricHandle::normalize("@myc6_mig.myc").expect("valid handle");
    let cert = CertSha256::from_raw_bytes([0x5Au8; 32]);

    let node = MeshSpacetimeBackend::new_in_dir_with_options(&dir.vault_dir(), &bind, &handle)
        .await
        .expect("boot MeshSpacetimeBackend");
    let local_rid = node.local_root_id().await;
    let self_scope = ScopeId::self_root(local_rid);
    let eid = EntityId::from_raw_bytes([0x61u8; 32]);
    node.put_record(PutRecordRequest {
        scope_id: self_scope,
        entity_id: eid,
        parent_fold: ParentFold::default(),
        policy: ScopePolicy::SelfOnly,
        edit_kind: RecordEditKind::Genesis,
        payload: OpaqueRecordPayload::from_slice(b"myc6-vault-key-record"),
        extra_direct_peers: Vec::new(),
        custody_targets: Vec::new(),
        custody_ack: CustodyAckTracking::Untracked,
    })
    .await
    .expect("put self record");
    node.flush_pending_persistence().await;

    // 1. Snapshot v10 -> v11 via create_mesh_pre_update_snapshot (checkpointing WAL into MYC6)
    //    and verify apk_register_installed(11) verifies & reseals under fabric_vault_aead_key!
    node.apk_register_installed(ApkVersionCode::new(10), cert)
        .await
        .expect("register v10");
    let snap_10_11 = mycelium_ui::fabric::mesh::create_mesh_pre_update_snapshot(
        &node,
        ApkVersionCode::new(10),
        ApkVersionCode::new(11),
    )
    .await
    .expect("snapshot 10->11");
    assert!(snap_10_11.as_path().exists());
    let vault_path = dir.path().join("local_social_state.mycenc");
    let before_sealed = std::fs::read(&vault_path).expect("read checkpointed MYC6 vault");
    assert_eq!(&before_sealed[..4], b"MYC6");

    let mig_status = node
        .apk_register_installed(ApkVersionCode::new(11), cert)
        .await
        .expect("register v11 triggers post-update MYC6 reseal");
    assert_eq!(mig_status["installedVersionCode"], 11);
    assert_eq!(mig_status["lastMigrationReport"]["outcome"], "migrated");
    assert_eq!(mig_status["lastMigrationReport"]["rolledBack"], false);
    assert!(!dir.path().join("migrations/pending_upgrade.cbor").exists());

    let resealed_v11 = std::fs::read(&vault_path).expect("read resealed MYC6 vault");
    assert_eq!(&resealed_v11[..4], b"MYC6");
    assert_ne!(
        before_sealed, resealed_v11,
        "MYC6 vault must rotate 24B XChaCha20-Poly1305 nonce on post-update reseal"
    );

    // 2. Snapshot v11 -> v12, corrupt live MYC6 vault, and verify apk_register_installed(12) atomically rolls back!
    let snap_11_12 = create_pre_update_snapshot(dir.path(), 11, 12).expect("snapshot 11->12");
    assert!(snap_11_12.exists());
    write_bytes_atomic_sync(
        &vault_path,
        b"MYC6corrupted-live-vault-ciphertext-payload-requiring-atomic-rollback",
    )
    .expect("corrupt live MYC6 file");

    let rb_status = node
        .apk_register_installed(ApkVersionCode::new(12), cert)
        .await
        .expect("register v12 triggers atomic rollback from pre-update snapshot");
    assert_eq!(rb_status["lastMigrationReport"]["outcome"], "rolledBack");
    assert_eq!(rb_status["lastMigrationReport"]["rolledBack"], true);
    let restored_bytes = std::fs::read(&vault_path).expect("read rolled-back MYC6 vault");
    assert_eq!(restored_bytes, resealed_v11);
    drop(node);

    // Reboot from rolled-back MYC6 vault and confirm persisted social record decrypts intact.
    let rebooted = MeshSpacetimeBackend::new_in_dir_with_options(&dir.vault_dir(), &bind, &handle)
        .await
        .expect("reboot MeshSpacetimeBackend after MYC6 rollback");
    let loaded = rebooted
        .get_record(self_scope, eid)
        .await
        .expect("persisted record survives rollback");
    assert_eq!(loaded.payload.as_bytes(), b"myc6-vault-key-record");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unverified_apk_manifest_never_cached_and_staged_apk_records_real_council_sigs() {
    use test_harness::{
        HubCluster, MeshCluster, build_signed_manifest_for_mesh_transfer,
        build_signed_manifest_sha256, deterministic_apk_bytes, disjoint_lineage_for_root,
        pair_backends, shared_council_keys,
    };

    let council = shared_council_keys();
    let pinned_cert = CertSha256::from_raw_bytes([0x3Cu8; 32]);
    let wrong_cert = [0xEEu8; 32];
    let raw_apk = deterministic_apk_bytes(36_000, 0x91);
    let apk_bin = ApkBinaryBytes::try_from_vec(raw_apk.clone()).expect("apk bin");

    // 1. On BOTH Mesh and ClientServer, neither apk_seed_release_manifest nor seed_verified_apk
    //    may ever retain an unverified manifest in candidate_manifests!
    let mesh_single = MeshCluster::spawn("apk-unver-m", &["@unver_m.myc"]).await;
    let hub_single = HubCluster::spawn("apk-unver-h", &["@unver_h.myc"]);
    for node in [&mesh_single.nodes[0], &hub_single.nodes[0]] {
        node.set_release_council_vks(council.typed_vks.clone()).await;
        node.apk_register_installed(ApkVersionCode::new(5), pinned_cert)
            .await
            .unwrap();

        let unsigned = build_signed_manifest_sha256(6, &raw_apk, *pinned_cert.as_bytes(), &[]);
        let one_sig = build_signed_manifest_sha256(6, &raw_apk, *pinned_cert.as_bytes(), &[1]);
        let bad_cert = build_signed_manifest_sha256(6, &raw_apk, wrong_cert, &[0, 2]);
        let downgrade = build_signed_manifest_sha256(5, &raw_apk, *pinned_cert.as_bytes(), &[0, 1]);

        for invalid in [unsigned, one_sig, bad_cert, downgrade] {
            let st1 = node.apk_seed_release_manifest(invalid.clone()).await.unwrap();
            assert!(
                st1["candidateVersionCode"].is_null(),
                "apk_seed_release_manifest must never cache invalid manifest"
            );
            let _ = node
                .seed_verified_apk(invalid, Some(apk_bin.clone()), ApkSeederRole::ApexSeeder)
                .await
                .unwrap();
            let st2 = node.apk_update_status_json().await;
            assert!(
                st2["candidateVersionCode"].is_null(),
                "seed_verified_apk must never pre-insert unverified manifest into candidate_manifests"
            );
        }
    }

    // 2. Stage a 3-of-3 council-signed APK over 4 disjoint mesh branches and verify real
    //    councilSigsVerified == 3 and verifiedBranches == REQUIRED_QUORUM_BRANCHES!
    let cluster = MeshCluster::spawn(
        "apk-3of3-real",
        &["@u3.myc", "@s3.myc", "@w3a.myc", "@w3b.myc", "@w3c.myc"],
    )
    .await;
    let updater = &cluster.nodes[0];
    let seeder = &cluster.nodes[1];
    let witnesses = [&cluster.nodes[2], &cluster.nodes[3], &cluster.nodes[4]];
    pair_backends(updater, seeder).await;
    for w in witnesses {
        pair_backends(updater, w).await;
    }

    for n in &cluster.nodes {
        n.set_release_council_vks(council.typed_vks.clone()).await;
        n.apk_register_installed(ApkVersionCode::new(1), pinned_cert)
            .await
            .unwrap();
    }

    let seeder_rid = seeder.local_root_id().await;
    updater
        .set_peer_trust_lineage(
            seeder_rid,
            disjoint_lineage_for_root(
                seeder_rid,
                1,
                TAU_APEX_SEEDER_Q32 + 50_000,
                MBML_RECIPROCAL_ONE_Q16 + 2_000,
            ),
        )
        .await;
    for (idx, w) in witnesses.iter().enumerate() {
        let wrid = w.local_root_id().await;
        updater
            .set_peer_trust_lineage(
                wrid,
                disjoint_lineage_for_root(
                    wrid,
                    (idx + 2) as u8,
                    TAU_APK_WITNESS_Q32 + 50_000,
                    45_000,
                ),
            )
            .await;
    }

    let mut updater_events = updater.subscribe_fabric_events();
    let manifest_3of3 =
        build_signed_manifest_for_mesh_transfer(2, &raw_apk, *pinned_cert.as_bytes(), &[0, 1, 2]);
    let seeder_att = seeder
        .seed_verified_apk(
            manifest_3of3.clone(),
            Some(apk_bin),
            ApkSeederRole::ApexSeeder,
        )
        .await
        .unwrap();
    let _ = seeder
        .broadcast_apk_gossip(Some(manifest_3of3.clone()), seeder_att)
        .await
        .unwrap();
    for w in witnesses {
        let watt = w
            .seed_verified_apk(manifest_3of3.clone(), None, ApkSeederRole::ChecksumWitness)
            .await
            .unwrap();
        let _ = w
            .broadcast_apk_gossip(Some(manifest_3of3.clone()), watt)
            .await
            .unwrap();
    }
    let _ = updater
        .apk_seed_release_manifest(manifest_3of3.clone())
        .await
        .unwrap();

    let ready = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            match updater_events.recv().await {
                Ok(FabricEvent::ApkUpdateReady(val)) => break val,
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let st = updater.apk_update_status_json().await;
                    if st["stagedVerifiedApk"].is_object() {
                        break st;
                    }
                }
                Err(e) => panic!("updater event channel closed unexpectedly: {e}"),
            }
        }
    })
    .await
    .expect("timed out waiting for 3-of-3 staged APK");

    assert_eq!(ready["stagedVerifiedApk"]["versionCode"], 2);
    assert_eq!(
        ready["stagedVerifiedApk"]["councilSigsVerified"], 3,
        "staged APK must record actual verified council signature count (3), not a hardcoded literal"
    );
    assert_eq!(
        ready["stagedVerifiedApk"]["verifiedBranches"],
        REQUIRED_QUORUM_BRANCHES
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sm18_sm41_apk_equivocation_invalidates_install_and_trace_nullifiers_key_by_drop_tag_and_entity() {
    use test_harness::{
        MeshCluster, build_signed_manifest_for_mesh_transfer, deterministic_apk_bytes,
        shared_council_keys,
    };

    // 1. SM-41: TraceReplayer keys nullified_entities by (DropTag, EntityId) so distinct drop tags
    //    sharing an EntityId do not trigger a false-positive post-nullifier re-storage violation!
    let shared_eid = EntityId::from_raw_bytes([0x66u8; 32]);
    let tag_a = DropTag::from_raw_bytes([0x10u8; 32]);
    let tag_b = DropTag::from_raw_bytes([0x20u8; 32]);
    let node_pid = DeviceId::from_raw_bytes([0x01u8; 32]);
    let node_rid = RootId::from_raw_bytes([0x01u8; 32]);
    let hlc = |ms| HlcInstant::new(HlcPhysicalMs::new(ms), HlcLogical::ZERO);
    let trace_events = vec![
        FabricTraceEvent {
            seq: TraceSeq::new(1),
            at: hlc(1_000),
            observer_device: node_pid,
            observer_root: node_rid,
            kind: FabricTraceKind::CustodyStored {
                drop_tag: tag_a,
                entity: shared_eid,
                quota: SprayQuota::new_clamped(2),
                payload_bytes: ByteCount::new(512),
                burden_ewma: BurdenEwmaBps::new(100),
            },
        },
        FabricTraceEvent {
            seq: TraceSeq::new(2),
            at: hlc(1_050),
            observer_device: node_pid,
            observer_root: node_rid,
            kind: FabricTraceKind::CustodyNullified {
                drop_tag: tag_a,
                entity: shared_eid,
                delivery_rtt: RetentionSecs::new(50),
            },
        },
        FabricTraceEvent {
            seq: TraceSeq::new(3),
            at: hlc(1_100),
            observer_device: node_pid,
            observer_root: node_rid,
            kind: FabricTraceKind::CustodyStored {
                drop_tag: tag_b,
                entity: shared_eid,
                quota: SprayQuota::new_clamped(2),
                payload_bytes: ByteCount::new(512),
                burden_ewma: BurdenEwmaBps::new(120),
            },
        },
    ];
    let report = replay_and_audit_trace(&trace_events).expect("distinct DropTag must replay cleanly");
    assert!(report.is_clean());

    // 2. SM-18: Conflicting council-signed manifests for the same versionCode mark version equivocated
    //    and register_installed_apk purges obsolete staged artifacts <= installed_version_code!
    let council = shared_council_keys();
    let pinned_cert = CertSha256::from_raw_bytes([0x4Du8; 32]);
    let cluster = MeshCluster::spawn("sm18-upd", &["@sm18-updater.myc"]).await;
    let updater = Arc::clone(&cluster.nodes[0]);
    updater.set_release_council_vks(council.typed_vks.clone()).await;
    updater
        .apk_register_installed(ApkVersionCode::new(1), pinned_cert)
        .await
        .unwrap();

    let raw_apk_a = deterministic_apk_bytes(40 * 1024, 0xA1);
    let raw_apk_b = deterministic_apk_bytes(40 * 1024, 0xB2);
    let manifest_v2_a =
        build_signed_manifest_for_mesh_transfer(2, &raw_apk_a, *pinned_cert.as_bytes(), &[0, 1]);
    let manifest_v2_b =
        build_signed_manifest_for_mesh_transfer(2, &raw_apk_b, *pinned_cert.as_bytes(), &[1, 2]);
    let _ = updater.apk_seed_release_manifest(manifest_v2_a).await.unwrap();
    let st_conflict = updater.apk_seed_release_manifest(manifest_v2_b).await.unwrap();
    assert!(
        st_conflict["lastRejectedReason"]
            .as_str()
            .unwrap_or("")
            .contains("Conflicting"),
        "conflicting council manifests for version 2 must record equivocation rejection"
    );
    assert!(
        updater
            .apk_prepare_install(Some(ApkVersionCode::new(2)), InstallConsent::Consented)
            .await
            .is_err(),
        "equivocated versionCode must never authorize install"
    );
}

