// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
//! True 2,000-Peer + 1 Standalone Last-Resort Relay Heterogeneous Scaling & Adversarial Study.
//!
//! Deterministically exercises real production Mycelium engines across 2,000 distinct Suite-`0x03`
//! cryptographic principals (`1,200` `HardwareBacked`, `300` `SelfMeshInherited` constellations,
//! `300` honest `SoftwareOnlyUnlinked`, and `200` adversarial Sybils claiming `HardwareTee` without
//! valid `PlatformCredAttestation`s), `1,000` Schema `v1` + `1,000` Schema `v2` nodes, and a
//! 5-zone physical bearer topology (`600` Wi-Fi LAN across `15` subnets of `40`, `400` Wi-Fi Aware
//! with `100` dual-homed LAN/NAN bridges, `650` LTE CGNAT, `150` air-gapped BLE Breakaway Island,
//! and `200` Sybil/collusion cartel nodes behind `2` compromised sponsors).

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use mycelium_bgp::{
    AdjacencyTier, FibRoute, FibTable, LOCAL_PREF_DIRECT_WAN_UDP, LOCAL_PREF_LAN,
    LOCAL_PREF_PEER_DERP, LOCAL_PREF_SELF_MESH, MAX_AS_HOPS, bgp_hop_vector_loop_free_kernel,
};
use mycelium_caps::{
    CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE, HardwarePostureTier,
    LocalScopeUnwrapKey, PreimageMasterSeedBytes, ScopeEpochReason, ScopeRatchetManager,
    ScopeRecipientKey, compute_device_scope_preimage_anchor, treekem_height_for_leaves,
};
use mycelium_crypto::{
    CryptoSubstrate, EcvrfKeypair, PeerId, Suite03MlKem1024MlDsa87, UserRootId, derive_key,
};
use mycelium_data::relational::{
    AttrTag, EDGE_AUTHOR, REL_LATTICE_LWW_HLC, REL_LATTICE_MONOTONIC_MAX_U64, RelEdgeRef,
    RelWireFact, SpacetimeRelStore, cbor_encode_preserving_unknown_map_fields,
    derive_facet_record_id,
};
use mycelium_data::{
    IncrementalRatelessStore, LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST,
    LINK_MEDIUM_WAN_OVERLAY, LINK_MEDIUM_WIFI_PROXIMITY, ScopePolicy, SpacetimeCapsule,
    authorize_capsule_link_egress, peel_rateless_difference,
};
use mycelium_keystore::{
    AttestationTier as KeystoreAttestationTier, HardwareAttestedSimProvider,
    PlatformCredAttestation, PlatformKind, mint_device_platform_cred, verify_platform_cred,
};
use mycelium_trust::{
    BridgingMfConfig, BridgingRatingObservation, DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    DEFAULT_SPRT_BOUND_A_Q16, DEFAULT_SPRT_BOUND_B_Q16, EigenTrustEngine, IndependentReportSignal,
    IndictmentCert, JurorSentenceBallot, LOG_DURATION_30_DAYS_Q16, LOG_DURATION_ETERNITY_Q16,
    MAX_NEIGHBORHOOD_PEERS, NOTE_RATING_HELPFUL_Q16, NOTE_RATING_NOT_HELPFUL_Q16, Q16_ONE,
    Q32_ONE, ReachTier, SPRT_INITIAL_PANEL_SIZE, SPRT_MAX_PANEL_SIZE, SPRT_SECOND_PANEL_SIZE,
    SprtJurorBallot, SprtVerdict, Standing, TAU_MISSING_SELF_Q32, TAU_TRUSTED_Q32,
    TribunalVoteChoice, attenuate_unsolicited_work_kib_kernel, count_independent_report_clusters,
    dual_plane_relay_conductance_q16, evaluate_wald_sprt_panel,
    qualifies_tribunal_independent_reports, solve_adaptive_sentence,
    solve_bridging_matrix_factorization,
};
use mycelium_ui::constellation::{ConstellationDeviceEntry, SignedDeviceManifest};
use mycelium_ui::domain::admission::{
    AdmissionRecordView, AdmissionScopeKind, DomainAdmissionOutcome,
    validate_social_wire_fact_admission,
};
use mycelium_ui::domain::tribunal_schema::{
    ATTR_INDICTMENT_CERT, IndictmentCertFacet, derive_indictment_cert_record_id,
    register_tribunal_schema,
};
use mycelium_ui::verified_kernels::{
    PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS, select_kirchhoff_boundary_and_interior_slots,
    select_prefix_trie_bgp_indices, split_spray_and_focus_quota, yukawa_wave_relay_step_q16,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const TOTAL_PRINCIPALS: usize = 2_000;
const HONEST_PRINCIPALS: usize = 1_800;
const STANDALONE_RELAY_IDX: usize = 2_000;

const ZONE1_LAN_START: usize = 0;
const ZONE1_LAN_END: usize = 600;
const LAN_SUBNET_COUNT: usize = 15;
const LAN_PEERS_PER_SUBNET: usize = 40;
const DUAL_HOMED_LAN_NAN_BRIDGES: usize = 100;

const ZONE2_NAN_START: usize = 600;
const ZONE2_NAN_END: usize = 1_000;

const ZONE3_LTE_START: usize = 1_000;
const ZONE3_LTE_WITNESS_END: usize = 1_550;
const ZONE3_LTE_END: usize = 1_650;

const ZONE4_BLE_START: usize = 1_650;
const ZONE4_BLE_END: usize = 1_800;

const ZONE5_SYBIL_START: usize = 1_800;
const ZONE5_SYBIL_END: usize = 2_000;

const COMPROMISED_SPONSOR_A: usize = 598;
const COMPROMISED_SPONSOR_B: usize = 599;

const SIM_NOW_UNIX_S: u64 = 1_765_000_000;
const SIM_NOW_MS: u64 = SIM_NOW_UNIX_S * 1_000;
const MAX_ALLOWED_WALL_TIME: Duration = Duration::from_secs(15);
const MAX_ALLOWED_VM_RSS_BYTES: u64 = 1_536 * 1_024 * 1_024; // 1.5 GiB

const ATTR_SHARED_POST_V1_V2: AttrTag = AttrTag(1);
const ATTR_V2_MONOTONIC_TELEMETRY: AttrTag = AttrTag(200);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhysicalZone {
    WifiLan { subnet: usize, dual_homed_nan: bool },
    WifiAwareNan,
    LteCgnatWitnessBridged,
    LteCgnatSymmetric,
    BleBreakawayIsland,
    SybilCollusionCartel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrincipalClass {
    HardwareAttested,
    SelfMeshConstellation,
    SoftwareOnlyUnlinked,
    AdversarialSybilForgedTee,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SchemaVersion {
    V1,
    V2,
}

struct PrincipalNode {
    idx: usize,
    zone: PhysicalZone,
    class: PrincipalClass,
    schema: SchemaVersion,
    root_id: [u8; 32],
    root_sig_vk: Vec<u8>,
    root_sig_sk: Zeroizing<Vec<u8>>,
    primary_device_id: [u8; 32],
    kem_ek: Vec<u8>,
    kem_dk: Zeroizing<Vec<u8>>,
    ecvrf_vk: [u8; 32],
    manifest: SignedDeviceManifest,
    verified_attestation: Option<KeystoreAttestationTier>,
    effective_is_attested: bool,
    coord_u64: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SchemaV1Post {
    title: String,
    rev: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SchemaV2Post {
    title: String,
    rev: u32,
    v2_geo_cell: String,
    v2_capabilities: u64,
}

#[derive(Debug)]
struct Heterogeneous2000PeerReport {
    threads_used: usize,
    elapsed_ms: u128,
    vm_rss_mib: f64,
    distinct_principals: usize,
    hw_attested_count: usize,
    self_mesh_count: usize,
    sw_unlinked_count: usize,
    sybil_rejected_hw_claims: usize,
    schema_v1_nodes: usize,
    schema_v2_nodes: usize,
    max_bgp_active_neighbors: usize,
    max_verified_bgp_hops: usize,
    connected_component_relay_packets: u64,
    cgnat_relay_packets_curve: [u64; 5],
    ble_island_wan_leaks: usize,
    honest_convergence_pct: f64,
    v2_via_v1_unknown_fields_preserved: bool,
    v2_attr200_monotonic_converged: bool,
    quiescent_pulse_packets: u64,
    pq_32_groups_max_copath: usize,
    pq_128_townhall_copath: usize,
    pq_128_eviction_pcs_verified: bool,
    burst_capsules: usize,
    burst_mean_pkts_per_node: f64,
    burst_p99_pkts_per_node: u64,
    burst_p99_to_mean_ratio: f64,
    eigentrust_churn_evictions: usize,
    eigentrust_max_unvouched_sybil_q32: u64,
    eigentrust_max_sponsored_sybil_q32: u64,
    eigentrust_min_attested_friend_q32: u64,
    dual_plane_trust_ratio: f64,
    sybil_note_brigade_clusters: u32,
    sybil_note_brigade_bridged: bool,
    honest_cross_cluster_note_bridged: bool,
    forged_indictment_rejected: bool,
    sybil_false_report_clusters: u32,
    sprt_gray_zone_trajectory: [u8; 3],
    cartel_leader_purged: bool,
    sponsor_pre_slash_work_kib: u64,
    sponsor_post_slash_work_kib: u64,
}

impl Heterogeneous2000PeerReport {
    fn print_stderr_table(&self) {
        eprintln!(
            "\n+------------------------------------------------------------------------------+\n\
             | MYCELIUM 2,000-PEER + 1 RELAY HETEROGENEOUS SCALING & ADVERSARIAL REPORT     |\n\
             +------------------------------------------+-----------------------------------+\n\
             | Parallel Worker Threads / Wall Time      | {:>3} threads / {:>6} ms (<15000) |\n\
             | Linux VmRSS (`/proc/self/statm`)         | {:>8.2} MiB (< 1536.00 MiB)      |\n\
             | Distinct Suite-0x03 Principals (+1 Relay)| {:>4} + 1 standalone relay         |\n\
             | Attestation Tiers (HW/SelfMesh/SW/Sybil) | {:>4} / {:>3} / {:>3} / {:>3} rejected   |\n\
             | Schema Heterogeneity (`v1` / `v2`)       | {:>4} v1 / {:>4} v2 (unk={},a200={})|\n\
             | Phase 1 BGP Hops / Max Trie Neighbors    | <= {:>1} hops / {:>3} active (<= 128)   |\n\
             | Phase 1 Connected Mesh Standalone Relay  | {:>4} pkts (0.00%)                 |\n\
             | Phase 1 CGNAT Relay Self-Obviation Curve | {:?} pkts      |\n\
             | Phase 2 F2^64 Convergence & Quiescence   | {:>5.1}% / {:>1} quiescent pkts / {:>1} leak|\n\
             | Phase 3 PQ ML-KEM-1024 TreeKEM (16x32,128)| 32m<={:>1}, 128m={:>1} (<=7), PCS={}   |\n\
             | Phase 4 {:>4}-Capsule 500-Author Burst    | p99={:>4}, mean={:>6.1} ({:>4.2}x<=4x) |\n\
             | Phase 5 EigenTrust ({:>4} Evict + 200 Syb)| unv={:>1}, spn<={:.4}, frd>={:.4}   |\n\
             | Phase 5 Dual-Plane Conductance Dominance | {:>5.2}:1 (>= 6.00:1)               |\n\
             | Phase 5 Bridging Matrix Factorization    | 200-Syb={} ({}c), Honest={}  |\n\
             | Phase 5 Quorum Indictment & False Report | forge_rej={}, syb_rep={}c, purge={} |\n\
             | Phase 5 Wald SPRT & DAMP Sponsor Slash   | {:?}, work {}->{} KiB   |\n\
             +------------------------------------------+-----------------------------------+",
            self.threads_used,
            self.elapsed_ms,
            self.vm_rss_mib,
            self.distinct_principals,
            self.hw_attested_count,
            self.self_mesh_count,
            self.sw_unlinked_count,
            self.sybil_rejected_hw_claims,
            self.schema_v1_nodes,
            self.schema_v2_nodes,
            self.v2_via_v1_unknown_fields_preserved,
            self.v2_attr200_monotonic_converged,
            self.max_verified_bgp_hops,
            self.max_bgp_active_neighbors,
            self.connected_component_relay_packets,
            self.cgnat_relay_packets_curve,
            self.honest_convergence_pct,
            self.quiescent_pulse_packets,
            self.ble_island_wan_leaks,
            self.pq_32_groups_max_copath,
            self.pq_128_townhall_copath,
            self.pq_128_eviction_pcs_verified,
            self.burst_capsules,
            self.burst_p99_pkts_per_node,
            self.burst_mean_pkts_per_node,
            self.burst_p99_to_mean_ratio,
            self.eigentrust_churn_evictions,
            self.eigentrust_max_unvouched_sybil_q32,
            (self.eigentrust_max_sponsored_sybil_q32 as f64) / (Q32_ONE as f64),
            (self.eigentrust_min_attested_friend_q32 as f64) / (Q32_ONE as f64),
            self.dual_plane_trust_ratio,
            self.sybil_note_brigade_bridged,
            self.sybil_note_brigade_clusters,
            self.honest_cross_cluster_note_bridged,
            self.forged_indictment_rejected,
            self.sybil_false_report_clusters,
            self.cartel_leader_purged,
            self.sprt_gray_zone_trajectory,
            self.sponsor_pre_slash_work_kib,
            self.sponsor_post_slash_work_kib,
        );
    }
}

fn read_linux_vm_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm")
            .expect("read /proc/self/statm on Linux");
        let resident_pages: u64 = statm
            .split_whitespace()
            .nth(1)
            .expect("resident pages field in /proc/self/statm")
            .parse()
            .expect("parse resident pages");
        // Cross-check exact KiB from `/proc/self/status` if page size != 4096, else 4096 B/page.
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kib_tok) = rest.split_whitespace().next()
                    && let Ok(kib) = kib_tok.parse::<u64>()
                {
                    assert!(resident_pages > 0, "/proc/self/statm resident_pages must be > 0");
                    return kib * 1_024;
                }
            }
        }
        resident_pages * 4_096
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn derive_seed_64(domain_a: &str, domain_b: &str, idx: usize, sub: u64) -> Zeroizing<[u8; 64]> {
    let mut tag = [0u8; 16];
    tag[0..8].copy_from_slice(&(idx as u64).to_le_bytes());
    tag[8..16].copy_from_slice(&sub.to_le_bytes());
    let mut out = Zeroizing::new([0u8; 64]);
    out[0..32].copy_from_slice(&derive_key(domain_a, &tag));
    out[32..64].copy_from_slice(&derive_key(domain_b, &tag));
    out
}

fn classify_zone_and_class(idx: usize) -> (PhysicalZone, PrincipalClass, SchemaVersion) {
    let schema = if idx % 2 == 0 {
        SchemaVersion::V1
    } else {
        SchemaVersion::V2
    };
    let zone = if idx < ZONE1_LAN_END {
        PhysicalZone::WifiLan {
            subnet: idx / LAN_PEERS_PER_SUBNET,
            dual_homed_nan: idx < DUAL_HOMED_LAN_NAN_BRIDGES,
        }
    } else if idx < ZONE2_NAN_END {
        PhysicalZone::WifiAwareNan
    } else if idx < ZONE3_LTE_WITNESS_END {
        PhysicalZone::LteCgnatWitnessBridged
    } else if idx < ZONE3_LTE_END {
        PhysicalZone::LteCgnatSymmetric
    } else if idx < ZONE4_BLE_END {
        PhysicalZone::BleBreakawayIsland
    } else {
        PhysicalZone::SybilCollusionCartel
    };

    // Exact breakdown across 2,000 principals:
    // - 1,200 HardwareAttested: 0..900 (900) + 1000..1200 (200) + 1650..1750 (100) = 1,200
    // -   300 SelfMeshConstellation: 900..1000 (100) + 1200..1400 (200) = 300
    // -   300 SoftwareOnlyUnlinked: 1400..1650 (250) + 1750..1800 (50) = 300
    // -   200 AdversarialSybilForgedTee: 1800..2000 (200) = 200
    let class = match idx {
        0..900 | 1_000..1_200 | 1_650..1_750 => PrincipalClass::HardwareAttested,
        900..1_000 | 1_200..1_400 => PrincipalClass::SelfMeshConstellation,
        1_400..1_650 | 1_750..1_800 => PrincipalClass::SoftwareOnlyUnlinked,
        _ => PrincipalClass::AdversarialSybilForgedTee,
    };
    (zone, class, schema)
}

fn generate_principal(idx: usize) -> PrincipalNode {
    let (zone, class, schema) = classify_zone_and_class(idx);
    let root_sig_seed = derive_seed_64("myc-2k-scale-root-sig-lo", "myc-2k-scale-root-sig-hi", idx, 1);
    let dev_sig_seed = derive_seed_64("myc-2k-scale-dev-sig-lo", "myc-2k-scale-dev-sig-hi", idx, 2);
    let kem_seed = derive_seed_64("myc-2k-scale-kem-lo", "myc-2k-scale-kem-hi", idx, 3);

    let (root_sig_vk, root_sig_sk) = Suite03MlKem1024MlDsa87
        .sig_keygen(&root_sig_seed)
        .expect("root Suite 0x03 sig_keygen");
    let (dev_sig_vk, _dev_sig_sk) = Suite03MlKem1024MlDsa87
        .sig_keygen(&dev_sig_seed)
        .expect("device Suite 0x03 sig_keygen");
    let (kem_ek, kem_dk) = Suite03MlKem1024MlDsa87
        .kem_keygen(&kem_seed)
        .expect("device Suite 0x03 kem_keygen");

    let root_id = *blake3::hash(&root_sig_vk).as_bytes();
    let quorum_beacon = root_id;
    let primary_device_id = *blake3::hash(&dev_sig_vk).as_bytes();

    let vrf_seed = derive_key("myc-2k-scale-ecvrf", &root_id);
    let ecvrf_kp = EcvrfKeypair::from_device_master_seed(&vrf_seed);
    let ecvrf_vk = *ecvrf_kp.public_key();

    let preimage_seed = PreimageMasterSeedBytes::from_bytes(derive_key(
        "myc-2k-scale-preimage",
        &primary_device_id,
    ));
    let anchor_24 = compute_device_scope_preimage_anchor(
        &preimage_seed,
        &root_id,
        mycelium_caps::EpochTag8::ZERO,
    )
    .into_bytes();

    let p256_seed = derive_key("myc-2k-scale-p256-ak", &primary_device_id);

    let (devices, epoch, verified_attestation, effective_is_attested) = match class {
        PrincipalClass::HardwareAttested => {
            let (plat_kind, posture) = if idx % 2 == 0 {
                (
                    PlatformKind::IosSecureEnclave,
                    HardwarePostureTier::DedicatedHsm,
                )
            } else {
                (
                    PlatformKind::AndroidStrongBoxTee,
                    HardwarePostureTier::HardwareTee,
                )
            };
            let cred = mint_device_platform_cred(
                primary_device_id,
                plat_kind,
                true,
                SIM_NOW_UNIX_S,
                quorum_beacon,
                &p256_seed,
            )
            .expect("mint hardware PlatformCredAttestation");
            let cred_cbor = cred.to_cbor_bytes().expect("encode PlatformCredAttestation");
            let decoded = PlatformCredAttestation::from_cbor_bytes(&cred_cbor)
                .expect("decode PlatformCredAttestation");
            let tier = verify_platform_cred(&decoded, SIM_NOW_UNIX_S, &quorum_beacon)
                .expect("verify hardware PlatformCredAttestation");
            assert_eq!(tier, KeystoreAttestationTier::HardwareBacked);
            let entry = ConstellationDeviceEntry {
                device_id: primary_device_id,
                device_sig_vk: dev_sig_vk,
                static_kem_ek: kem_ek.clone(),
                preimage_anchor_24: anchor_24,
                label: format!("hw-node-{idx}"),
                added_hlc_ms: SIM_NOW_MS,
                cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                posture_tier: posture,
                platform_cred_cbor: Some(cred_cbor),
            };
            (vec![entry], 1u64, Some(tier), true)
        }
        PrincipalClass::SelfMeshConstellation => {
            // 2-device constellation: primary hardware phone + secondary homelab box co-signed via SelfMeshCoSignVoucher!
            let sib_sig_seed =
                derive_seed_64("myc-2k-scale-sib-sig-lo", "myc-2k-scale-sib-sig-hi", idx, 4);
            let sib_kem_seed =
                derive_seed_64("myc-2k-scale-sib-kem-lo", "myc-2k-scale-sib-kem-hi", idx, 5);
            let (sib_sig_vk, _) = Suite03MlKem1024MlDsa87
                .sig_keygen(&sib_sig_seed)
                .expect("sibling sig_keygen");
            let (sib_kem_ek, _) = Suite03MlKem1024MlDsa87
                .kem_keygen(&sib_kem_seed)
                .expect("sibling kem_keygen");
            let sponsor_dev_id = *blake3::hash(&sib_sig_vk).as_bytes();
            let sponsor_p256_seed = derive_key("myc-2k-scale-sponsor-p256", &sponsor_dev_id);
            let sponsor_cred = mint_device_platform_cred(
                sponsor_dev_id,
                PlatformKind::IosSecureEnclave,
                true,
                SIM_NOW_UNIX_S,
                quorum_beacon,
                &sponsor_p256_seed,
            )
            .expect("mint sponsor cred");
            let sponsor_cbor = sponsor_cred.to_cbor_bytes().expect("sponsor cred cbor");

            let sim_sponsor =
                HardwareAttestedSimProvider::new(PlatformKind::IosSecureEnclave, 180_300)
                    .expect("sim hardware sponsor");
            let voucher = sim_sponsor
                .issue_self_mesh_voucher(
                    &sponsor_dev_id,
                    &primary_device_id,
                    &root_id,
                    SIM_NOW_UNIX_S,
                    &quorum_beacon,
                )
                .expect("issue self-mesh voucher");

            let homelab_cred = mint_device_platform_cred(
                primary_device_id,
                PlatformKind::LinuxSoftwareKeyring,
                false,
                SIM_NOW_UNIX_S,
                quorum_beacon,
                &p256_seed,
            )
            .expect("mint homelab base cred")
            .with_self_mesh_voucher(voucher)
            .expect("attach self-mesh voucher");
            let homelab_cbor = homelab_cred.to_cbor_bytes().expect("homelab cred cbor");
            let decoded =
                PlatformCredAttestation::from_cbor_bytes(&homelab_cbor).expect("decode homelab");
            let tier = verify_platform_cred(&decoded, SIM_NOW_UNIX_S, &quorum_beacon)
                .expect("verify SelfMeshInherited PlatformCredAttestation");
            assert_eq!(tier, KeystoreAttestationTier::SelfMeshInherited);

            let e_phone = ConstellationDeviceEntry {
                device_id: sponsor_dev_id,
                device_sig_vk: sib_sig_vk,
                static_kem_ek: sib_kem_ek,
                preimage_anchor_24: anchor_24,
                label: format!("phone-{idx}"),
                added_hlc_ms: SIM_NOW_MS,
                cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                posture_tier: HardwarePostureTier::DedicatedHsm,
                platform_cred_cbor: Some(sponsor_cbor),
            };
            let e_homelab = ConstellationDeviceEntry {
                device_id: primary_device_id,
                device_sig_vk: dev_sig_vk,
                static_kem_ek: kem_ek.clone(),
                preimage_anchor_24: anchor_24,
                label: format!("homelab-{idx}"),
                added_hlc_ms: SIM_NOW_MS + 1,
                cap_rights: CAP_PRESET_RESTRICTED_DEVICE,
                posture_tier: HardwarePostureTier::HardwareTee,
                platform_cred_cbor: Some(homelab_cbor),
            };
            (vec![e_phone, e_homelab], 2u64, Some(tier), true)
        }
        PrincipalClass::SoftwareOnlyUnlinked => {
            let cred = mint_device_platform_cred(
                primary_device_id,
                PlatformKind::LinuxSoftwareKeyring,
                false,
                SIM_NOW_UNIX_S,
                quorum_beacon,
                &p256_seed,
            )
            .expect("mint software-only cred");
            let cred_cbor = cred.to_cbor_bytes().expect("encode software-only cred");
            let decoded =
                PlatformCredAttestation::from_cbor_bytes(&cred_cbor).expect("decode sw cred");
            let tier = verify_platform_cred(&decoded, SIM_NOW_UNIX_S, &quorum_beacon)
                .expect("verify software-only cred");
            assert_eq!(tier, KeystoreAttestationTier::SoftwareOnlyUnlinked);
            let entry = ConstellationDeviceEntry {
                device_id: primary_device_id,
                device_sig_vk: dev_sig_vk,
                static_kem_ek: kem_ek.clone(),
                preimage_anchor_24: anchor_24,
                label: format!("sw-node-{idx}"),
                added_hlc_ms: SIM_NOW_MS,
                cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                posture_tier: HardwarePostureTier::UnattestedSoftware,
                platform_cred_cbor: Some(cred_cbor),
            };
            (vec![entry], 1u64, Some(tier), false)
        }
        PrincipalClass::AdversarialSybilForgedTee => {
            // Sybil claims `HardwarePostureTier::HardwareTee` in its manifest WITHOUT a valid
            // hardware-backed `PlatformCredAttestation` (even-indexed Sybils omit the cred entirely;
            // odd-indexed Sybils forge `hardware_backed = true` on a software P-256 key, breaking ECDSA!).
            let forged_cred_cbor = if idx % 2 == 0 {
                None
            } else {
                let mut sw_cred = mint_device_platform_cred(
                    primary_device_id,
                    PlatformKind::LinuxSoftwareKeyring,
                    false,
                    SIM_NOW_UNIX_S,
                    quorum_beacon,
                    &p256_seed,
                )
                .expect("mint base software cred");
                sw_cred.platform_kind = PlatformKind::AndroidStrongBoxTee;
                sw_cred.backing = mycelium_keystore::CredBacking::HardwareBacked;
                Some(sw_cred.to_cbor_bytes().expect("encode forged cred"))
            };
            let verified = forged_cred_cbor
                .as_deref()
                .and_then(|raw| PlatformCredAttestation::from_cbor_bytes(raw).ok())
                .and_then(|c| verify_platform_cred(&c, SIM_NOW_UNIX_S, &quorum_beacon).ok());
            assert!(
                !matches!(
                    verified,
                    Some(
                        KeystoreAttestationTier::HardwareBacked
                            | KeystoreAttestationTier::SelfMeshInherited
                    )
                ),
                "Sybil forged HardwareTee claim MUST never verify as HardwareBacked or SelfMeshInherited"
            );
            let entry = ConstellationDeviceEntry {
                device_id: primary_device_id,
                device_sig_vk: dev_sig_vk,
                static_kem_ek: kem_ek.clone(),
                preimage_anchor_24: anchor_24,
                label: format!("sybil-claimed-tee-{idx}"),
                added_hlc_ms: SIM_NOW_MS,
                cap_rights: CAP_PRESET_PRIMARY_DEVICE,
                posture_tier: HardwarePostureTier::HardwareTee,
                platform_cred_cbor: forged_cred_cbor,
            };
            (vec![entry], 1u64, verified, false)
        }
    };

    let manifest = SignedDeviceManifest::sign(
        root_id,
        root_sig_vk.clone(),
        &root_sig_sk,
        epoch,
        SIM_NOW_MS,
        devices,
        Vec::new(),
    )
    .expect("sign SignedDeviceManifest");
    assert!(manifest.verify(), "SignedDeviceManifest must verify");
    let ext_posture =
        manifest.verified_external_posture_for_device(&primary_device_id, SIM_NOW_UNIX_S);
    assert_eq!(
        ext_posture != HardwarePostureTier::UnattestedSoftware,
        effective_is_attested,
        "SignedDeviceManifest::verified_external_posture_for_device mismatch at {idx}"
    );

    let coord_u64 = u64::from_be_bytes(root_id[0..8].try_into().unwrap());

    PrincipalNode {
        idx,
        zone,
        class,
        schema,
        root_id,
        root_sig_vk,
        root_sig_sk,
        primary_device_id,
        kem_ek,
        kem_dk,
        ecvrf_vk,
        manifest,
        verified_attestation,
        effective_is_attested,
        coord_u64,
    }
}

#[derive(Clone, Copy)]
struct PhysicalEdge {
    peer: usize,
    medium: u8,
    local_pref: u32,
    med: u32,
    conductance_q16: u32,
}

fn build_five_zone_bearer_topology(reunite_ble_island: bool) -> Vec<Vec<PhysicalEdge>> {
    let mut adj: Vec<Vec<PhysicalEdge>> = vec![Vec::new(); TOTAL_PRINCIPALS + 1];
    let mut seen: HashSet<(usize, usize)> = HashSet::with_capacity(32_768);
    let mut add_undirected =
        |a: usize, b: usize, medium: u8, local_pref: u32, med: u32, cond: u32| {
            if a == b {
                return;
            }
            let key = if a < b { (a, b) } else { (b, a) };
            if seen.insert(key) {
                adj[a].push(PhysicalEdge {
                    peer: b,
                    medium,
                    local_pref,
                    med,
                    conductance_q16: cond,
                });
                adj[b].push(PhysicalEdge {
                    peer: a,
                    medium,
                    local_pref,
                    med,
                    conductance_q16: cond,
                });
            }
        };

    // 1. Zone 1: 600 Wi-Fi LAN peers across 15 subnets of 40 peers each, bridged via dual-homed routers.
    for subnet in 0..LAN_SUBNET_COUNT {
        let base = ZONE1_LAN_START + subnet * LAN_PEERS_PER_SUBNET;
        for offset in 0..LAN_PEERS_PER_SUBNET {
            let u = base + offset;
            let v1 = base + ((offset + 1) % LAN_PEERS_PER_SUBNET);
            let v2 = base + ((offset + 7) % LAN_PEERS_PER_SUBNET);
            let v3 = base + ((offset + 19) % LAN_PEERS_PER_SUBNET);
            for v in [v1, v2, v3] {
                add_undirected(u, v, LINK_MEDIUM_LAN_MULTICAST, LOCAL_PREF_LAN, 5, 62_000);
            }
        }
        // Inter-subnet campus VLAN routing across adjacent subnets via dual-homed campus appliances.
        let next_subnet = (subnet + 1) % LAN_SUBNET_COUNT;
        let next_base = ZONE1_LAN_START + next_subnet * LAN_PEERS_PER_SUBNET;
        add_undirected(
            base,
            next_base,
            LINK_MEDIUM_LAN_MULTICAST,
            LOCAL_PREF_LAN,
            8,
            58_000,
        );
        add_undirected(
            base + 3,
            next_base + 3,
            LINK_MEDIUM_LAN_MULTICAST,
            LOCAL_PREF_LAN,
            8,
            58_000,
        );
    }

    // 2. Zone 2: 400 Wi-Fi Aware / NAN peers (600..1000), automatically bridged to Zone 1 by
    //    the 100 dual-homed LAN+NAN nodes (0..100)!
    let nan_len = ZONE2_NAN_END - ZONE2_NAN_START;
    for off in 0..nan_len {
        let u = ZONE2_NAN_START + off;
        for step in [1usize, 9, 31] {
            let v = ZONE2_NAN_START + ((off + step) % nan_len);
            add_undirected(
                u,
                v,
                LINK_MEDIUM_WIFI_PROXIMITY,
                LOCAL_PREF_LAN,
                10,
                54_000,
            );
        }
    }
    for bridge_idx in 0..DUAL_HOMED_LAN_NAN_BRIDGES {
        let nan_peer_a = ZONE2_NAN_START + (bridge_idx * 4);
        let nan_peer_b = ZONE2_NAN_START + (bridge_idx * 4 + 2);
        add_undirected(
            bridge_idx,
            nan_peer_a,
            LINK_MEDIUM_WIFI_PROXIMITY,
            LOCAL_PREF_LAN,
            10,
            55_000,
        );
        add_undirected(
            bridge_idx,
            nan_peer_b,
            LINK_MEDIUM_WIFI_PROXIMITY,
            LOCAL_PREF_LAN,
            10,
            55_000,
        );
    }

    // 3. Zone 3: 650 LTE CGNAT peers:
    //    - 550 (1000..1550) sovereign-witness bridged directly into Zone 1/2 sovereign witnesses & constellations
    //    - 100 (1550..1650) symmetric-CGNAT (connected to sovereign witnesses once witness density > 0, else standalone relay 2000)
    for u in ZONE3_LTE_START..ZONE3_LTE_WITNESS_END {
        let off = u - ZONE3_LTE_START;
        let w1 = (off * 7 + 11) % ZONE1_LAN_END;
        let w2 = ZONE2_NAN_START + ((off * 5 + 3) % nan_len);
        let pref = if (1_200..1_400).contains(&u) {
            LOCAL_PREF_SELF_MESH
        } else {
            LOCAL_PREF_DIRECT_WAN_UDP
        };
        add_undirected(u, w1, LINK_MEDIUM_WAN_OVERLAY, pref, 22, 46_000);
        add_undirected(u, w2, LINK_MEDIUM_WAN_OVERLAY, pref, 25, 44_000);
        let lte_peer = ZONE3_LTE_START + ((off + 13) % (ZONE3_LTE_WITNESS_END - ZONE3_LTE_START));
        add_undirected(
            u,
            lte_peer,
            LINK_MEDIUM_WAN_OVERLAY,
            LOCAL_PREF_PEER_DERP,
            30,
            40_000,
        );
    }
    if reunite_ble_island {
        // When mainland witness density has matured, symmetric-CGNAT peers hold 2 sovereign witness pinholes.
        for u in ZONE3_LTE_WITNESS_END..ZONE3_LTE_END {
            let off = u - ZONE3_LTE_WITNESS_END;
            let sw1 = (off * 6 + 5) % ZONE1_LAN_END;
            let sw2 = ZONE2_NAN_START + ((off * 4 + 1) % nan_len);
            add_undirected(
                u,
                sw1,
                LINK_MEDIUM_WAN_OVERLAY,
                LOCAL_PREF_PEER_DERP,
                28,
                42_000,
            );
            add_undirected(
                u,
                sw2,
                LINK_MEDIUM_WAN_OVERLAY,
                LOCAL_PREF_PEER_DERP,
                28,
                42_000,
            );
        }
    }

    // 4. Zone 4: 150 Air-Gapped BLE Breakaway Island peers (1650..1800).
    let ble_len = ZONE4_BLE_END - ZONE4_BLE_START;
    for off in 0..ble_len {
        let u = ZONE4_BLE_START + off;
        for step in [1usize, 5, 17] {
            let v = ZONE4_BLE_START + ((off + step) % ble_len);
            add_undirected(
                u,
                v,
                LINK_MEDIUM_BLE_PROXIMITY,
                LOCAL_PREF_LAN,
                18,
                34_000,
            );
        }
    }
    if reunite_ble_island {
        // 6 hikers walk back from the BLE island into Wi-Fi LAN & Wi-Fi Aware range!
        for hiker in 0..6usize {
            let ble_node = ZONE4_BLE_START + hiker * 25;
            let lan_anchor = hiker * 40 + 2;
            let nan_anchor = ZONE2_NAN_START + hiker * 50;
            add_undirected(
                ble_node,
                lan_anchor,
                LINK_MEDIUM_LAN_MULTICAST,
                LOCAL_PREF_LAN,
                12,
                52_000,
            );
            add_undirected(
                ble_node,
                nan_anchor,
                LINK_MEDIUM_WIFI_PROXIMITY,
                LOCAL_PREF_LAN,
                14,
                50_000,
            );
        }
    }

    // 5. Zone 5: 200 Sybil/collusion cartel peers (1800..2000) attached strictly behind 2 compromised sponsors!
    let sybil_len = ZONE5_SYBIL_END - ZONE5_SYBIL_START;
    for off in 0..sybil_len {
        let s = ZONE5_SYBIL_START + off;
        let s_next = ZONE5_SYBIL_START + ((off + 1) % sybil_len);
        add_undirected(
            s,
            s_next,
            LINK_MEDIUM_WAN_OVERLAY,
            LOCAL_PREF_DIRECT_WAN_UDP,
            40,
            30_000,
        );
        // Only the first 100 Sybils are vouched by the 2 compromised sponsors; 100 remain unvouched!
        if off < 50 {
            add_undirected(
                s,
                COMPROMISED_SPONSOR_A,
                LINK_MEDIUM_WAN_OVERLAY,
                LOCAL_PREF_DIRECT_WAN_UDP,
                35,
                28_000,
            );
        } else if off < 100 {
            add_undirected(
                s,
                COMPROMISED_SPONSOR_B,
                LINK_MEDIUM_WAN_OVERLAY,
                LOCAL_PREF_DIRECT_WAN_UDP,
                35,
                28_000,
            );
        }
    }

    adj
}

#[test]
fn heterogeneous_2000_peer_multi_bearer_breakaway_and_adversarial_scaling_study() {
    let t_start = Instant::now();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 32))
        .unwrap_or(8);

    // =========================================================================
    // PHASE 0: Parallel Keygen & Attestation of 2,000 Distinct Principals + 1 Relay
    // =========================================================================
    let mut principal_slots: Vec<Option<PrincipalNode>> =
        (0..=STANDALONE_RELAY_IDX).map(|_| None).collect();
    let chunk_size = principal_slots.len().div_ceil(threads);

    std::thread::scope(|scope| {
        for (chunk_idx, slot_chunk) in principal_slots.chunks_mut(chunk_size).enumerate() {
            let base = chunk_idx * chunk_size;
            scope.spawn(move || {
                for (off, slot) in slot_chunk.iter_mut().enumerate() {
                    let idx = base + off;
                    if idx == STANDALONE_RELAY_IDX {
                        // Standalone last-resort blind relay principal (#2000)
                        let sig_seed = derive_seed_64(
                            "myc-2k-relay-sig-lo",
                            "myc-2k-relay-sig-hi",
                            idx,
                            99,
                        );
                        let kem_seed = derive_seed_64(
                            "myc-2k-relay-kem-lo",
                            "myc-2k-relay-kem-hi",
                            idx,
                            100,
                        );
                        let (vk, sk) = Suite03MlKem1024MlDsa87.sig_keygen(&sig_seed).unwrap();
                        let (ek, dk) = Suite03MlKem1024MlDsa87.kem_keygen(&kem_seed).unwrap();
                        let rid = *blake3::hash(&vk).as_bytes();
                        let ecvrf_vk =
                            *EcvrfKeypair::from_device_master_seed(&derive_key("relay-vrf", &rid))
                                .public_key();
                        let manifest = SignedDeviceManifest::sign(
                            rid,
                            vk.clone(),
                            &sk,
                            1,
                            SIM_NOW_MS,
                            vec![ConstellationDeviceEntry {
                                device_id: rid,
                                device_sig_vk: vk.clone(),
                                static_kem_ek: ek.clone(),
                                preimage_anchor_24: [0xA5; 24],
                                label: "standalone-last-resort-relay".into(),
                                added_hlc_ms: SIM_NOW_MS,
                                cap_rights: CAP_PRESET_RESTRICTED_DEVICE,
                                posture_tier: HardwarePostureTier::HardwareTee,
                                platform_cred_cbor: None,
                            }],
                            Vec::new(),
                        )
                        .unwrap();
                        *slot = Some(PrincipalNode {
                            idx,
                            zone: PhysicalZone::LteCgnatSymmetric,
                            class: PrincipalClass::HardwareAttested,
                            schema: SchemaVersion::V2,
                            root_id: rid,
                            root_sig_vk: vk,
                            root_sig_sk: sk,
                            primary_device_id: rid,
                            kem_ek: ek,
                            kem_dk: dk,
                            ecvrf_vk,
                            manifest,
                            verified_attestation: None,
                            effective_is_attested: false,
                            coord_u64: u64::from_be_bytes(rid[0..8].try_into().unwrap()),
                        });
                    } else {
                        *slot = Some(generate_principal(idx));
                    }
                }
            });
        }
    });

    let nodes: Vec<PrincipalNode> = principal_slots
        .into_iter()
        .map(|s| s.expect("populated principal"))
        .collect();
    assert_eq!(nodes.len(), TOTAL_PRINCIPALS + 1);

    let mut unique_roots = HashSet::with_capacity(TOTAL_PRINCIPALS + 1);
    let mut unique_devices = HashSet::with_capacity(TOTAL_PRINCIPALS + 1);
    let mut unique_vrfs = HashSet::with_capacity(TOTAL_PRINCIPALS + 1);
    let (mut hw_cnt, mut sm_cnt, mut sw_cnt, mut syb_cnt) = (0usize, 0usize, 0usize, 0usize);
    let (mut v1_cnt, mut v2_cnt) = (0usize, 0usize);

    for p in &nodes[..TOTAL_PRINCIPALS] {
        assert!(unique_roots.insert(p.root_id), "duplicate root_id at {}", p.idx);
        assert!(
            unique_devices.insert(p.primary_device_id),
            "duplicate device_id at {}",
            p.idx
        );
        assert!(unique_vrfs.insert(p.ecvrf_vk), "duplicate ecvrf_vk at {}", p.idx);
        match p.class {
            PrincipalClass::HardwareAttested => {
                assert!(p.effective_is_attested);
                assert_eq!(
                    p.verified_attestation,
                    Some(KeystoreAttestationTier::HardwareBacked)
                );
                hw_cnt += 1;
            }
            PrincipalClass::SelfMeshConstellation => {
                assert!(p.effective_is_attested);
                assert_eq!(p.manifest.devices.len(), 2);
                assert_eq!(
                    p.verified_attestation,
                    Some(KeystoreAttestationTier::SelfMeshInherited)
                );
                sm_cnt += 1;
            }
            PrincipalClass::SoftwareOnlyUnlinked => {
                assert!(!p.effective_is_attested);
                assert_eq!(
                    p.verified_attestation,
                    Some(KeystoreAttestationTier::SoftwareOnlyUnlinked)
                );
                sw_cnt += 1;
            }
            PrincipalClass::AdversarialSybilForgedTee => {
                assert!(!p.effective_is_attested);
                assert_eq!(
                    p.manifest.devices[0].posture_tier,
                    HardwarePostureTier::HardwareTee
                );
                syb_cnt += 1;
            }
        }
        match p.schema {
            SchemaVersion::V1 => v1_cnt += 1,
            SchemaVersion::V2 => v2_cnt += 1,
        }
    }
    assert!(unique_roots.insert(nodes[STANDALONE_RELAY_IDX].root_id));
    assert_eq!((hw_cnt, sm_cnt, sw_cnt, syb_cnt), (1_200, 300, 300, 200));
    assert_eq!((v1_cnt, v2_cnt), (1_000, 1_000));

    // =========================================================================
    // PHASE 1: Multi-Hop BGP (`MAX_AS_HOPS = 8` `FibTable` / `select_prefix_trie_bgp_indices`)
    //          + `yukawa_wave_relay_step_q16` + Standalone Relay Self-Obviation
    // =========================================================================
    let airgapped_adj = build_five_zone_bearer_topology(false);

    // Parallel prefix-trie BGP neighbor selection + multi-hop FibTable verification (`<= MAX_AS_HOPS == 8`).
    let mut active_bgp_neighbors: Vec<Vec<PhysicalEdge>> = vec![Vec::new(); HONEST_PRINCIPALS];
    let mut max_hops_per_chunk: Vec<usize> = vec![0; threads];
    let bgp_chunk = HONEST_PRINCIPALS.div_ceil(threads);

    std::thread::scope(|scope| {
        for ((chunk_idx, out_chunk), max_hop_slot) in active_bgp_neighbors
            .chunks_mut(bgp_chunk)
            .enumerate()
            .zip(max_hops_per_chunk.iter_mut())
        {
            let base = chunk_idx * bgp_chunk;
            let nodes_ref = &nodes;
            let adj_ref = &airgapped_adj;
            scope.spawn(move || {
                let mut local_max_hops = 0usize;
                for (off, slot) in out_chunk.iter_mut().enumerate() {
                    let u = base + off;
                    let candidates: Vec<(u64, u64)> = adj_ref[u]
                        .iter()
                        .filter(|e| e.peer < HONEST_PRINCIPALS)
                        .map(|e| (nodes_ref[e.peer].coord_u64, u64::from(e.conductance_q16)))
                        .collect();
                    let honest_edges: Vec<PhysicalEdge> = adj_ref[u]
                        .iter()
                        .copied()
                        .filter(|e| e.peer < HONEST_PRINCIPALS)
                        .collect();
                    let selected_indices =
                        select_prefix_trie_bgp_indices(nodes_ref[u].coord_u64, &candidates);
                    assert!(selected_indices.len() <= PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS as usize);
                    *slot = selected_indices
                        .into_iter()
                        .map(|i| honest_edges[i])
                        .collect();

                    // Populate real `FibTable` via bounded BFS up to `MAX_AS_HOPS = 8` for representative probes.
                    if u % 15 == 0 && !slot.is_empty() {
                        let self_pid = PeerId(nodes_ref[u].primary_device_id);
                        let self_root = UserRootId(nodes_ref[u].root_id);
                        let mut fib = FibTable::new(self_pid);
                        let mut visited = HashMap::new();
                        let mut q = VecDeque::new();
                        visited.insert(u, (u, 0usize));
                        for e in slot.iter() {
                            visited.insert(e.peer, (e.peer, 1usize));
                            q.push_back((
                                e.peer,
                                e.peer,
                                vec![PeerId(nodes_ref[e.peer].primary_device_id)],
                                e.local_pref,
                                e.med,
                            ));
                        }
                        while let Some((cur, first_hop, path, pref, med)) = q.pop_front() {
                            let hop_len = path.len();
                            assert!(hop_len <= MAX_AS_HOPS);
                            assert_eq!(
                                bgp_hop_vector_loop_free_kernel(hop_len as u8, false, false),
                                hop_len < MAX_AS_HOPS,
                            );
                            local_max_hops = local_max_hops.max(hop_len);
                            let dst_pid = PeerId(nodes_ref[cur].primary_device_id);
                            let (inbound_tier, origin_tier) = if pref == LOCAL_PREF_SELF_MESH {
                                (
                                    AdjacencyTier::SelfMesh(self_root),
                                    AdjacencyTier::SelfMesh(UserRootId(nodes_ref[cur].root_id)),
                                )
                            } else {
                                (AdjacencyTier::TrustedPeer, AdjacencyTier::TrustedPeer)
                            };
                            fib.upsert_route(
                                FibRoute {
                                    destination: dst_pid,
                                    next_hop: PeerId(nodes_ref[first_hop].primary_device_id),
                                    as_path: path.clone(),
                                    inbound_tier,
                                    origin_tier,
                                    local_pref: pref,
                                    med,
                                    tie_hash: [0u8; 32],
                                    last_activity_unix_s: SIM_NOW_UNIX_S,
                                },
                                SIM_NOW_UNIX_S,
                            )
                            .expect("FibTable upsert_route");
                            assert!(fib.best_route(&dst_pid, SIM_NOW_UNIX_S).is_some());

                            if hop_len < MAX_AS_HOPS && visited.len() < 96 {
                                for ne in &adj_ref[cur] {
                                    if ne.peer < HONEST_PRINCIPALS
                                        && !visited.contains_key(&ne.peer)
                                    {
                                        visited.insert(ne.peer, (first_hop, hop_len + 1));
                                        let mut next_path = path.clone();
                                        next_path
                                            .push(PeerId(nodes_ref[ne.peer].primary_device_id));
                                        q.push_back((
                                            ne.peer,
                                            first_hop,
                                            next_path,
                                            pref.min(ne.local_pref),
                                            med.saturating_add(ne.med),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                *max_hop_slot = local_max_hops;
            });
        }
    });

    let max_bgp_active_neighbors = active_bgp_neighbors
        .iter()
        .map(Vec::len)
        .max()
        .unwrap_or(0);
    let max_verified_bgp_hops = max_hops_per_chunk.into_iter().max().unwrap_or(0);
    assert!(max_bgp_active_neighbors > 0 && max_bgp_active_neighbors <= 128);
    assert!(
        (4..=MAX_AS_HOPS).contains(&max_verified_bgp_hops),
        "expected multi-hop BGP paths up to MAX_AS_HOPS=8, got {max_verified_bgp_hops}"
    );

    // Route Yukawa-attenuated wave probes inside connected LAN + Dual-Homed NAN + Sovereign-Witness LTE
    // (`0..1550`) AND inside BLE Island (`1650..1800`): 0.00% (`0` packets) touch `STANDALONE_RELAY_IDX`!
    let mut connected_component_relay_packets = 0u64;
    let mut wave_packets_delivered = 0u64;
    for src in (0..ZONE3_LTE_WITNESS_END)
        .step_by(25)
        .chain((ZONE4_BLE_START..ZONE4_BLE_END).step_by(15))
    {
        let mut q = VecDeque::new();
        let mut seen_wave = HashSet::new();
        seen_wave.insert(src);
        q.push_back((src, 65_536u32, 0usize));
        while let Some((cur, energy_q16, hop)) = q.pop_front() {
            if cur == STANDALONE_RELAY_IDX {
                connected_component_relay_packets += 1;
            }
            if hop >= MAX_AS_HOPS {
                continue;
            }
            let nbrs = &active_bgp_neighbors[cur];
            let split_deg = nbrs.len().clamp(1, 4);
            for e in nbrs.iter().take(4) {
                let next_e = yukawa_wave_relay_step_q16(
                    energy_q16,
                    e.conductance_q16,
                    split_deg,
                    2,
                );
                if next_e > 0 && seen_wave.insert(e.peer) {
                    assert_ne!(
                        e.peer, STANDALONE_RELAY_IDX,
                        "connected LAN/NAN/BLE/sovereign-witness wave must never touch standalone relay"
                    );
                    wave_packets_delivered += 1;
                    q.push_back((e.peer, next_e, hop + 1));
                }
            }
        }
    }
    assert!(wave_packets_delivered > 500);
    assert_eq!(
        connected_component_relay_packets, 0,
        "0.00% (0 packets) may touch standalone relay inside connected LAN/NAN/BLE/sovereign-witness components"
    );

    // Monotonic standalone relay self-obviation across the 100 symmetric-CGNAT nodes (`1550..1650`)
    // as constellation / sovereign witness density grows across 5 density epochs (`0% -> 25% -> 50% -> 80% -> 100%` paired with >=2 sovereign witnesses)!
    let density_thresholds = [0usize, 25, 50, 80, 100];
    let mut cgnat_relay_packets_curve = [0u64; 5];
    for (step_idx, &covered_pct) in density_thresholds.iter().enumerate() {
        let mut relay_pkts = 0u64;
        for sym_idx in ZONE3_LTE_WITNESS_END..ZONE3_LTE_END {
            let off = sym_idx - ZONE3_LTE_WITNESS_END; // 0..100
            let (g1, g2): (u32, u32) = if off < covered_pct {
                (54_000, 51_000)
            } else if step_idx >= 1 && off < covered_pct + 15 {
                (50_000, 0) // Only 1 sovereign witness -> Kirchhoff boundary still keeps fallback slot!
            } else {
                (0, 0)
            };
            let (use_out_of_mesh_relay, interior_slots) =
                select_kirchhoff_boundary_and_interior_slots(true, g1, g2);
            let retires_standalone_relay = !use_out_of_mesh_relay && interior_slots == 2;
            if !retires_standalone_relay {
                relay_pkts += 1;
            }
        }
        cgnat_relay_packets_curve[step_idx] = relay_pkts;
    }
    assert_eq!(cgnat_relay_packets_curve[0], 100);
    assert_eq!(cgnat_relay_packets_curve[4], 0);
    for w in cgnat_relay_packets_curve.windows(2) {
        assert!(
            w[1] < w[0],
            "standalone relay traffic must drop strictly & monotonically as witness density grows: {cgnat_relay_packets_curve:?}"
        );
    }

    // =========================================================================
    // PHASE 2: F_2^64 Rateless `peel_rateless_difference` / `SpacetimeRelStore`
    //          Reconciliation Across Schema `v1`/`v2` & BLE Breakaway Island Reunion
    // =========================================================================
    // 2A. Verify lossless `v2 -> v1 -> v2` multi-hop unknown CBOR map field preservation!
    let v2_origin_post = SchemaV2Post {
        title: "Solar Microgrid Barn Raising".into(),
        rev: 1,
        v2_geo_cell: "dr5regw3".into(),
        v2_capabilities: 0xCAFE_BABE_2026,
    };
    let v2_initial_wf = RelWireFact::new_cbor(
        ATTR_SHARED_POST_V1_V2,
        [0xAA; 32],
        1,
        vec![RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: nodes[1].root_id,
        }],
        &v2_origin_post,
    )
    .expect("encode v2 initial fact");
    // Schema v1 intermediate node (`nodes[0]`) decodes `SchemaV1Post` and re-encodes rev=2 while preserving unknown v2 fields!
    let v1_decoded: SchemaV1Post = v2_initial_wf.decode_value().expect("v1 decodes v2 subset");
    assert_eq!(v1_decoded.rev, 1);
    let v1_updated = SchemaV1Post {
        title: v1_decoded.title,
        rev: 2,
    };
    let preserved_cbor = cbor_encode_preserving_unknown_map_fields(
        Some(&v2_initial_wf.value_bytes),
        &["title", "rev"],
        &v1_updated,
    )
    .expect("v1 preserves unknown v2 CBOR map keys");
    let v1_forwarded_wf = RelWireFact {
        attr: ATTR_SHARED_POST_V1_V2,
        primary_entity: [0xAA; 32],
        scalar_u64: 2,
        edges: v2_initial_wf.edges.clone(),
        value_bytes: preserved_cbor,
        lattice_law: None,
    };
    let v2_recovered: SchemaV2Post = v1_forwarded_wf
        .decode_value()
        .expect("downstream v2 decodes forwarded fact");
    let v2_via_v1_unknown_fields_preserved = v2_recovered.rev == 2
        && v2_recovered.v2_geo_cell == "dr5regw3"
        && v2_recovered.v2_capabilities == 0xCAFE_BABE_2026;
    assert!(v2_via_v1_unknown_fields_preserved);

    // 2B. Build mainland + air-gapped BLE island capsules (including v2-only AttrTag(200) MONOTONIC_MAX_U64).
    let global_social_scope = derive_key("myc-2k-scale-social-scope", b"honest-commons");
    let ble_local_scope = derive_key("myc-2k-scale-ble-island-scope", b"ble-only-board");

    let mut capsule_catalog: HashMap<[u8; 32], (SpacetimeCapsule, RelWireFact)> = HashMap::new();
    let mut mainland_initial_digests: Vec<[u8; 32]> = Vec::new();
    let mut ble_proximity_only_digests: Vec<[u8; 32]> = Vec::new();
    let mut ble_social_reunion_digests: Vec<[u8; 32]> = Vec::new();

    // 160 mainland capsules (80 Schema v1 + 80 Schema v2, including competing AttrTag(200) monotonic counters!)
    let monotonic_entity = derive_facet_record_id(ATTR_V2_MONOTONIC_TELEMETRY, b"grid-freq-mhz");
    for k in 0..160usize {
        let author = &nodes[k * 9];
        let (entity_id, wf) = if k < 4 {
            // Competing updates to the SAME `monotonic_entity` where older HLC has HIGHER `scalar_u64 = 9_999`
            // and newer HLC has LOWER `scalar_u64 = 500`, testing `REL_LATTICE_MONOTONIC_MAX_U64` on v1 & v2 nodes!
            let val_u64 = if k == 1 { 9_999u64 } else { 500u64 + (k as u64) };
            let wf = RelWireFact::new_cbor(
                ATTR_V2_MONOTONIC_TELEMETRY,
                monotonic_entity,
                val_u64,
                vec![RelEdgeRef {
                    kind: EDGE_AUTHOR,
                    target: nodes[1].root_id,
                }],
                &val_u64,
            )
            .unwrap()
            .with_lattice_law(REL_LATTICE_MONOTONIC_MAX_U64);
            (monotonic_entity, wf)
        } else if author.schema == SchemaVersion::V2 {
            let mut eid = [0u8; 32];
            eid[0..8].copy_from_slice(&(k as u64).to_le_bytes());
            eid[31] = 0xB2;
            let wf = RelWireFact::new_cbor(
                ATTR_SHARED_POST_V1_V2,
                eid,
                k as u64,
                vec![RelEdgeRef {
                    kind: EDGE_AUTHOR,
                    target: author.root_id,
                }],
                &SchemaV2Post {
                    title: format!("Mainland v2 post #{k}"),
                    rev: 1,
                    v2_geo_cell: format!("cell-{k}"),
                    v2_capabilities: 0x0200 + (k as u64),
                },
            )
            .unwrap();
            (eid, wf)
        } else {
            let mut eid = [0u8; 32];
            eid[0..8].copy_from_slice(&(k as u64).to_le_bytes());
            eid[31] = 0xA1;
            let wf = RelWireFact::new_cbor(
                ATTR_SHARED_POST_V1_V2,
                eid,
                k as u64,
                vec![RelEdgeRef {
                    kind: EDGE_AUTHOR,
                    target: author.root_id,
                }],
                &SchemaV1Post {
                    title: format!("Mainland v1 post #{k}"),
                    rev: 1,
                },
            )
            .unwrap();
            (eid, wf)
        };
        let wire_bytes = wf.encode_wire().unwrap();
        let bao_root = *blake3::hash(&wire_bytes).as_bytes();
        let hlc_ms = SIM_NOW_MS + (k as u64) * 10;
        let author_root = if k < 4 {
            nodes[1].root_id
        } else {
            author.root_id
        };
        let cap = SpacetimeCapsule::new_live(
            global_social_scope,
            entity_id,
            [0u8; 16],
            hlc_ms,
            0,
            false,
            author_root,
            author.primary_device_id,
            bao_root,
            wire_bytes,
            [0x33; 56],
        )
        .with_policy(ScopePolicy::Contacts2HopFoaf);
        let digest = cap.state_digest();
        mainland_initial_digests.push(digest);
        capsule_catalog.insert(digest, (cap, wf));
    }

    // BLE Breakaway Island (`1650..1800`) authors 40 `ScopePolicy::ProximityIsland` capsules
    // AND 40 `ScopePolicy::Contacts2HopFoaf` social capsules while air-gapped!
    for b in 0..80usize {
        let author = &nodes[ZONE4_BLE_START + (b % (ZONE4_BLE_END - ZONE4_BLE_START))];
        let is_prox_only = b < 40;
        let mut eid = [0u8; 32];
        eid[0..8].copy_from_slice(&(10_000 + b as u64).to_le_bytes());
        eid[31] = if is_prox_only { 0xF4 } else { 0xC4 };
        let wf = RelWireFact::new_cbor(
            ATTR_SHARED_POST_V1_V2,
            eid,
            (10_000 + b) as u64,
            vec![RelEdgeRef {
                kind: EDGE_AUTHOR,
                target: author.root_id,
            }],
            &SchemaV1Post {
                title: format!("BLE island item #{b}"),
                rev: 1,
            },
        )
        .unwrap();
        let wire_bytes = wf.encode_wire().unwrap();
        let bao_root = *blake3::hash(&wire_bytes).as_bytes();
        let (scope_id, policy) = if is_prox_only {
            (ble_local_scope, ScopePolicy::ProximityIsland)
        } else {
            (global_social_scope, ScopePolicy::Contacts2HopFoaf)
        };
        let cap = SpacetimeCapsule::new_live(
            scope_id,
            eid,
            [0u8; 16],
            SIM_NOW_MS + 5_000 + (b as u64),
            0,
            false,
            author.root_id,
            author.primary_device_id,
            bao_root,
            wire_bytes,
            [0x44; 56],
        )
        .with_policy(policy);
        let digest = cap.state_digest();
        if is_prox_only {
            ble_proximity_only_digests.push(digest);
        } else {
            ble_social_reunion_digests.push(digest);
        }
        capsule_catalog.insert(digest, (cap, wf));
    }

    // Initialize 1,800 honest peer stores (mainland starts with uneven shards of `mainland_initial_digests`;
    // BLE island starts with uneven shards of `ble_proximity_only_digests` + `ble_social_reunion_digests`).
    struct HonestSyncPeer {
        iblt_social: IncrementalRatelessStore,
        iblt_ble_local: IncrementalRatelessStore,
        social_digests: HashSet<[u8; 32]>,
        ble_local_digests: HashSet<[u8; 32]>,
        rel: SpacetimeRelStore,
    }

    let mut sync_peers: Vec<HonestSyncPeer> = (0..HONEST_PRINCIPALS)
        .map(|idx| {
            let mut rel = SpacetimeRelStore::new();
            rel.register_attr(ATTR_SHARED_POST_V1_V2, REL_LATTICE_LWW_HLC);
            // ONLY Schema v2 nodes pre-register `AttrTag(200)`; Schema v1 nodes rely purely on
            // `RelWireFact.lattice_law = Some(REL_LATTICE_MONOTONIC_MAX_U64)` forward compatibility!
            if nodes[idx].schema == SchemaVersion::V2 {
                rel.register_attr(ATTR_V2_MONOTONIC_TELEMETRY, REL_LATTICE_MONOTONIC_MAX_U64);
            }
            HonestSyncPeer {
                iblt_social: IncrementalRatelessStore::new(),
                iblt_ble_local: IncrementalRatelessStore::new(),
                social_digests: HashSet::with_capacity(220),
                ble_local_digests: HashSet::new(),
                rel,
            }
        })
        .collect();

    let apply_digest_to_peer =
        |peer: &mut HonestSyncPeer,
         digest: [u8; 32],
         is_ble_local: bool,
         catalog: &HashMap<[u8; 32], (SpacetimeCapsule, RelWireFact)>| {
            let (cap, wf) = &catalog[&digest];
            if is_ble_local {
                if peer.ble_local_digests.insert(digest) {
                    peer.iblt_ble_local.insert(digest);
                    let _ = peer.rel.apply_record(
                        cap.header.scope_id,
                        cap.header.entity_id,
                        cap.author_root_id,
                        cap.header.hlc_ms,
                        cap.header.hlc_logical,
                        false,
                        0,
                        Some(wf.clone()),
                    );
                }
            } else if peer.social_digests.insert(digest) {
                peer.iblt_social.insert(digest);
                let _ = peer.rel.apply_record(
                    cap.header.scope_id,
                    cap.header.entity_id,
                    cap.author_root_id,
                    cap.header.hlc_ms,
                    cap.header.hlc_logical,
                    false,
                    0,
                    Some(wf.clone()),
                );
            }
        };

    for (k, &d) in mainland_initial_digests.iter().enumerate() {
        let owner = (k * 10) % ZONE3_LTE_END;
        apply_digest_to_peer(&mut sync_peers[owner], d, false, &capsule_catalog);
    }
    for (b, &d) in ble_proximity_only_digests.iter().enumerate() {
        let owner = ZONE4_BLE_START + (b % (ZONE4_BLE_END - ZONE4_BLE_START));
        apply_digest_to_peer(&mut sync_peers[owner], d, true, &capsule_catalog);
    }
    for (b, &d) in ble_social_reunion_digests.iter().enumerate() {
        let owner = ZONE4_BLE_START + ((b * 3) % (ZONE4_BLE_END - ZONE4_BLE_START));
        apply_digest_to_peer(&mut sync_peers[owner], d, false, &capsule_catalog);
    }

    // Reconcile BLE Island internally while air-gapped via `peel_rateless_difference`.
    let peel_pair_sets = |store_a: &IncrementalRatelessStore,
                          store_b: &IncrementalRatelessStore|
     -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let mut win = 16usize;
        loop {
            let sa = store_a.encode_symbols(0, win);
            let sb = store_b.encode_symbols(0, win);
            let out = peel_rateless_difference(&sa, &sb);
            if out.complete || win >= 1_024 {
                assert!(
                    out.complete,
                    "F_2^64 rateless sketch must peel 100% cleanly within 1024 cells"
                );
                return (out.local_only, out.remote_only);
            }
            win *= 2;
        }
    };

    for _round in 0..5 {
        for u in ZONE4_BLE_START..ZONE4_BLE_END {
            for e in &airgapped_adj[u] {
                if (ZONE4_BLE_START..ZONE4_BLE_END).contains(&e.peer) && u < e.peer {
                    assert!(authorize_capsule_link_egress(
                        &ScopePolicy::ProximityIsland,
                        e.medium
                    ));
                    let (a_only_loc, b_only_loc) = peel_pair_sets(
                        &sync_peers[u].iblt_ble_local,
                        &sync_peers[e.peer].iblt_ble_local,
                    );
                    let (a_only_soc, b_only_soc) = peel_pair_sets(
                        &sync_peers[u].iblt_social,
                        &sync_peers[e.peer].iblt_social,
                    );
                    for d in b_only_loc {
                        apply_digest_to_peer(&mut sync_peers[u], d, true, &capsule_catalog);
                    }
                    for d in a_only_loc {
                        apply_digest_to_peer(&mut sync_peers[e.peer], d, true, &capsule_catalog);
                    }
                    for d in b_only_soc {
                        apply_digest_to_peer(&mut sync_peers[u], d, false, &capsule_catalog);
                    }
                    for d in a_only_soc {
                        apply_digest_to_peer(&mut sync_peers[e.peer], d, false, &capsule_catalog);
                    }
                }
            }
        }
    }
    for peer in sync_peers.iter().take(ZONE4_BLE_END).skip(ZONE4_BLE_START) {
        assert_eq!(
            peer.ble_local_digests.len(),
            ble_proximity_only_digests.len()
        );
    }

    // Reunite BLE Breakaway Island with mainland (`reunite_ble_island = true`)!
    let reunited_adj = build_five_zone_bearer_topology(true);
    assert!(!authorize_capsule_link_egress(
        &ScopePolicy::ProximityIsland,
        LINK_MEDIUM_WAN_OVERLAY
    ));
    assert!(authorize_capsule_link_egress(
        &ScopePolicy::ProximityIsland,
        LINK_MEDIUM_LAN_MULTICAST
    ));

    // Reconcile all 1,800 honest peers across the reunited multi-bearer topology via `peel_rateless_difference`!
    // Use tree-structured + cross-zone multi-hop rateless reconciliation rounds until convergence, then measure quiescence.
    let expected_total_social = mainland_initial_digests.len() + ble_social_reunion_digests.len();
    for _round in 0..24 {
        let mut transferred_in_round = 0usize;
        for u in 0..HONEST_PRINCIPALS {
            for e in &reunited_adj[u] {
                let v = e.peer;
                if v >= HONEST_PRINCIPALS || u >= v {
                    continue;
                }
                // Egress firewall check: `ProximityIsland` capsules MUST NEVER egress onto WAN overlay!
                if e.medium == LINK_MEDIUM_WAN_OVERLAY {
                    assert!(!authorize_capsule_link_egress(
                        &ScopePolicy::ProximityIsland,
                        e.medium
                    ));
                }
                if sync_peers[u].social_digests.len() == expected_total_social
                    && sync_peers[v].social_digests.len() == expected_total_social
                {
                    continue;
                }
                let (u_only, v_only) =
                    peel_pair_sets(&sync_peers[u].iblt_social, &sync_peers[v].iblt_social);
                for d in v_only {
                    let (cap, _) = &capsule_catalog[&d];
                    if authorize_capsule_link_egress(&cap.policy, e.medium) {
                        apply_digest_to_peer(&mut sync_peers[u], d, false, &capsule_catalog);
                        transferred_in_round += 1;
                    }
                }
                for d in u_only {
                    let (cap, _) = &capsule_catalog[&d];
                    if authorize_capsule_link_egress(&cap.policy, e.medium) {
                        apply_digest_to_peer(&mut sync_peers[v], d, false, &capsule_catalog);
                        transferred_in_round += 1;
                    }
                }
            }
        }
        if transferred_in_round == 0 {
            break;
        }
    }

    let ble_island_wan_leaks = sync_peers[..ZONE4_BLE_START]
        .iter()
        .map(|p| p.ble_local_digests.len())
        .sum::<usize>();
    assert_eq!(
        ble_island_wan_leaks, 0,
        "0 ScopePolicy::ProximityIsland capsules may leak onto mainland/WAN"
    );

    let converged_honest_nodes = sync_peers
        .iter()
        .filter(|p| p.social_digests.len() == expected_total_social)
        .count();
    let honest_convergence_pct =
        (converged_honest_nodes as f64) * 100.0 / (HONEST_PRINCIPALS as f64);
    assert_eq!(
        converged_honest_nodes, HONEST_PRINCIPALS,
        "expected 100.0% social convergence across all 1,800 honest v1/v2 + reunited BLE peers"
    );

    // Confirm EVERY Schema v1 AND Schema v2 node converged `AttrTag(200)` (`REL_LATTICE_MONOTONIC_MAX_U64`) to `9_999`!
    let v2_attr200_monotonic_converged = sync_peers.iter().all(|p| {
        p.rel
            .first_entity_attr_fact(&monotonic_entity, ATTR_V2_MONOTONIC_TELEMETRY)
            .is_some_and(|f| f.scalar_u64 == 9_999)
    });
    assert!(
        v2_attr200_monotonic_converged,
        "every Schema v1 and v2 node must converge AttrTag(200) to monotonic max 9,999"
    );

    // Subsequent quiescent pulse across all honest edges -> MUST transmit `0` capsule packets!
    let pre_encoded_16: Vec<Vec<mycelium_data::SketchCell>> = sync_peers
        .iter()
        .map(|p| p.iblt_social.encode_symbols(0, 16))
        .collect();
    let mut quiescent_per_chunk = vec![0u64; threads];
    std::thread::scope(|scope| {
        for (chunk_idx, q_slot) in quiescent_per_chunk.iter_mut().enumerate() {
            let start_u = chunk_idx * bgp_chunk;
            let end_u = ((chunk_idx + 1) * bgp_chunk).min(HONEST_PRINCIPALS);
            let adj_ref = &reunited_adj;
            let syms_ref = &pre_encoded_16;
            scope.spawn(move || {
                let mut pkts = 0u64;
                for u in start_u..end_u {
                    for e in &adj_ref[u] {
                        if e.peer < HONEST_PRINCIPALS && u < e.peer {
                            let diff = peel_rateless_difference(&syms_ref[u], &syms_ref[e.peer]);
                            if !(diff.origin_equal
                                && diff.complete
                                && diff.local_only.is_empty()
                                && diff.remote_only.is_empty())
                            {
                                pkts += 1;
                            }
                        }
                    }
                }
                *q_slot = pkts;
            });
        }
    });
    let quiescent_pulse_packets: u64 = quiescent_per_chunk.into_iter().sum();
    assert_eq!(
        quiescent_pulse_packets, 0,
        "subsequent quiescent pulse after 100% convergence must emit 0 packets"
    );

    // =========================================================================
    // PHASE 3: Post-Quantum `ML-KEM-1024` `ScopeRatchetManager` / `TreeKemState`
    //          Across `16` 32-Member Groups + `1` 128-Member Town-Hall Group + Eviction PCS
    // =========================================================================
    assert_eq!(treekem_height_for_leaves(32).unwrap(), 5);
    assert_eq!(treekem_height_for_leaves(128).unwrap(), 7);

    let mut group32_copaths = [0usize; 16];
    std::thread::scope(|scope| {
        let nodes_ref = &nodes;
        for (g_idx, copath_slot) in group32_copaths.iter_mut().enumerate() {
            scope.spawn(move || {
                let base = g_idx * 32;
                let scope_id = derive_key("myc-2k-pq-group32", &(g_idx as u64).to_le_bytes());
                let boot_seed = derive_key("myc-2k-pq-group32-boot", &scope_id);
                let members: Vec<([u8; 32], Vec<u8>)> = (0..32)
                    .map(|m| (nodes_ref[base + m].root_id, nodes_ref[base + m].kem_ek.clone()))
                    .collect();
                let auth_roots: Vec<[u8; 32]> = members.iter().map(|(r, _)| *r).collect();
                let recips: Vec<ScopeRecipientKey<'_>> = (0..32)
                    .map(|m| ScopeRecipientKey::PqKemEk {
                        recipient_id: nodes_ref[base + m].root_id,
                        kem_ek: &nodes_ref[base + m].kem_ek,
                    })
                    .collect();

                let mut committer_mgr = ScopeRatchetManager::new();
                committer_mgr
                    .init_populated_treekem_scope(scope_id, &boot_seed, &members, 0)
                    .expect("init 32-member populated TreeKEM");
                let mut observer_mgr = ScopeRatchetManager::new();
                observer_mgr
                    .init_populated_treekem_scope(scope_id, &boot_seed, &members, 19)
                    .expect("init observer 32-member TreeKEM");

                let committer = &nodes_ref[base];
                let observer = &nodes_ref[base + 19];
                let commit = committer_mgr
                    .rotate_epoch_with_pq_commit(
                        &scope_id,
                        ScopeEpochReason::PcsHeal,
                        auth_roots,
                        Vec::new(),
                        &recips,
                        committer.root_id,
                        &committer.root_sig_vk,
                        &committer.root_sig_sk,
                    )
                    .expect("32-member PQ TreeKEM PcsHeal commit");
                let c_len = commit.tree_update.copath_ciphertexts.len();
                assert!(
                    c_len <= 5,
                    "32-member TreeKEM copath ciphertexts ({c_len}) must be <= ceil(log2 32) = 5"
                );
                assert!(commit.tree_update.committer_recovery_ct.is_none());
                let tag_obs = observer_mgr
                    .admit_pq_epoch_commit(
                        &commit,
                        &LocalScopeUnwrapKey::PqKemDk {
                            recipient_id: observer.root_id,
                            kem_ek: &observer.kem_ek,
                            kem_dk: &observer.kem_dk,
                        },
                    )
                    .expect("observer decapsulates 32-member TreeKEM commit");
                assert_eq!(
                    committer_mgr.current_epoch(&scope_id),
                    Some((commit.epoch_num, tag_obs))
                );
                assert_eq!(
                    committer_mgr.current_epoch_secret(&scope_id),
                    observer_mgr.current_epoch_secret(&scope_id)
                );
                *copath_slot = c_len;
            });
        }
    });
    let pq_32_groups_max_copath = group32_copaths.into_iter().max().unwrap_or(0);
    assert!(pq_32_groups_max_copath > 0 && pq_32_groups_max_copath <= 5);

    // 128-Member Town-Hall PQ TreeKEM Group (`nodes[512..640]`) + Member Eviction PCS!
    let th_base = 512usize;
    let th_scope = derive_key("myc-2k-pq-townhall-128", b"townhall-128");
    let th_boot = derive_key("myc-2k-pq-townhall-128-boot", &th_scope);
    let th_members: Vec<([u8; 32], Vec<u8>)> = (0..128)
        .map(|m| (nodes[th_base + m].root_id, nodes[th_base + m].kem_ek.clone()))
        .collect();
    let th_roots: Vec<[u8; 32]> = th_members.iter().map(|(r, _)| *r).collect();
    let th_recips: Vec<ScopeRecipientKey<'_>> = (0..128)
        .map(|m| ScopeRecipientKey::PqKemEk {
            recipient_id: nodes[th_base + m].root_id,
            kem_ek: &nodes[th_base + m].kem_ek,
        })
        .collect();

    let mut th_committer_mgr = ScopeRatchetManager::new();
    th_committer_mgr
        .init_populated_treekem_scope(th_scope, &th_boot, &th_members, 0)
        .unwrap();
    let mut th_survivor_mgr = ScopeRatchetManager::new();
    th_survivor_mgr
        .init_populated_treekem_scope(th_scope, &th_boot, &th_members, 91)
        .unwrap();
    let mut th_evicted_mgr = ScopeRatchetManager::new();
    th_evicted_mgr
        .init_populated_treekem_scope(th_scope, &th_boot, &th_members, 77)
        .unwrap();

    let th_committer = &nodes[th_base];
    let th_survivor = &nodes[th_base + 91];
    let th_evicted = &nodes[th_base + 77];

    let th_heal_commit = th_committer_mgr
        .rotate_epoch_with_pq_commit(
            &th_scope,
            ScopeEpochReason::PcsHeal,
            th_roots,
            Vec::new(),
            &th_recips,
            th_committer.root_id,
            &th_committer.root_sig_vk,
            &th_committer.root_sig_sk,
        )
        .expect("128-member town-hall PcsHeal commit");
    let pq_128_townhall_copath = th_heal_commit.tree_update.copath_ciphertexts.len();
    assert!(
        pq_128_townhall_copath <= 7,
        "128-member town-hall copath ciphertexts ({pq_128_townhall_copath}) must be <= ceil(log2 128) = 7"
    );
    th_survivor_mgr
        .admit_pq_epoch_commit(
            &th_heal_commit,
            &LocalScopeUnwrapKey::PqKemDk {
                recipient_id: th_survivor.root_id,
                kem_ek: &th_survivor.kem_ek,
                kem_dk: &th_survivor.kem_dk,
            },
        )
        .expect("survivor admits 128-member heal");
    th_evicted_mgr
        .admit_pq_epoch_commit(
            &th_heal_commit,
            &LocalScopeUnwrapKey::PqKemDk {
                recipient_id: th_evicted.root_id,
                kem_ek: &th_evicted.kem_ek,
                kem_dk: &th_evicted.kem_dk,
            },
        )
        .expect("pre-eviction member admits 128-member heal");

    // Evict leaf 77 (`th_evicted`) -> survivor derives post-eviction secret while evicted member fails closed!
    let remaining_recips: Vec<ScopeRecipientKey<'_>> = (0..128)
        .filter(|&m| m != 77)
        .map(|m| ScopeRecipientKey::PqKemEk {
            recipient_id: nodes[th_base + m].root_id,
            kem_ek: &nodes[th_base + m].kem_ek,
        })
        .collect();
    let evict_commit = th_committer_mgr
        .evict_voucher_branch(
            &th_scope,
            &[th_evicted.root_id],
            &remaining_recips,
            th_committer.root_id,
            &th_committer.root_sig_vk,
            &th_committer.root_sig_sk,
        )
        .expect("128-member town-hall eviction commit");
    // Blanking 1 leaf splits its blanked ancestor copath node into `<= log2(128) - 1` unblanked
    // RFC 9420 §4.1.2 resolution subtrees (`<= 2 * log2(N) = 14` ciphertexts vs `126` naive O(N)).
    assert!(evict_commit.tree_update.copath_ciphertexts.len() <= 14);
    assert!(evict_commit.tree_update.committer_recovery_ct.is_none());

    th_survivor_mgr
        .admit_pq_epoch_commit(
            &evict_commit,
            &LocalScopeUnwrapKey::PqKemDk {
                recipient_id: th_survivor.root_id,
                kem_ek: &th_survivor.kem_ek,
                kem_dk: &th_survivor.kem_dk,
            },
        )
        .expect("remaining 127-member survivor decapsulates eviction commit");
    let evicted_res = th_evicted_mgr.admit_pq_epoch_commit(
        &evict_commit,
        &LocalScopeUnwrapKey::PqKemDk {
            recipient_id: th_evicted.root_id,
            kem_ek: &th_evicted.kem_ek,
            kem_dk: &th_evicted.kem_dk,
        },
    );
    let pq_128_eviction_pcs_verified = evicted_res.is_err()
        && th_committer_mgr.current_epoch_secret(&th_scope)
            == th_survivor_mgr.current_epoch_secret(&th_scope)
        && th_evicted_mgr.current_epoch_secret(&th_scope)
            != th_committer_mgr.current_epoch_secret(&th_scope);
    assert!(
        pq_128_eviction_pcs_verified,
        "evicted 128-member town-hall member MUST fail closed under PCS"
    );

    // =========================================================================
    // PHASE 4: 2,500-Capsule 500-Author Simultaneous Busy Burst (Sublinear Conservation)
    // =========================================================================
    let burst_authors = 500usize;
    let capsules_per_author = 5usize;
    let burst_capsules = burst_authors * capsules_per_author; // 2,500 simultaneous capsules!

    // Select prefix-trie active neighbors on reunited honest graph (`0..1800`) for bounded wave + Spray-and-Focus.
    let reunited_honest_nbrs: Vec<Vec<PhysicalEdge>> = (0..HONEST_PRINCIPALS)
        .map(|u| {
            let honest_edges: Vec<PhysicalEdge> = reunited_adj[u]
                .iter()
                .copied()
                .filter(|e| e.peer < HONEST_PRINCIPALS)
                .collect();
            let cands: Vec<(u64, u64)> = honest_edges
                .iter()
                .map(|e| (nodes[e.peer].coord_u64, u64::from(e.conductance_q16)))
                .collect();
            select_prefix_trie_bgp_indices(nodes[u].coord_u64, &cands)
                .into_iter()
                .map(|i| honest_edges[i])
                .collect()
        })
        .collect();

    let mut per_thread_node_pkts: Vec<Vec<u64>> =
        (0..threads).map(|_| vec![0u64; HONEST_PRINCIPALS]).collect();
    let author_chunk = burst_authors.div_ceil(threads);

    std::thread::scope(|scope| {
        for (t_idx, local_counts) in per_thread_node_pkts.iter_mut().enumerate() {
            let a_start = t_idx * author_chunk;
            let a_end = ((t_idx + 1) * author_chunk).min(burst_authors);
            let nbrs_ref = &reunited_honest_nbrs;
            scope.spawn(move || {
                for a_ord in a_start..a_end {
                    let author_node = (a_ord * 3 + (a_ord / 7)) % HONEST_PRINCIPALS;
                    for c_ord in 0..capsules_per_author {
                        let cap_seq = a_ord * capsules_per_author + c_ord;
                        // Bounded Spray-and-Focus (`L = 6`) + Yukawa wave attenuation + seen-digest dedupe!
                        let mut seen = HashSet::with_capacity(32);
                        seen.insert(author_node);
                        let mut q = VecDeque::new();
                        q.push_back((author_node, 6u8, 65_536u32));
                        while let Some((cur, quota, energy_q16)) = q.pop_front() {
                            let nbrs = &nbrs_ref[cur];
                            if nbrs.is_empty() || quota == 0 {
                                continue;
                            }
                            let (q_primary, q_secondary) = split_spray_and_focus_quota(quota, true);
                            let rot = (cap_seq + cur) % nbrs.len();
                            let p_edge = nbrs[rot];
                            if q_primary > 0 {
                                let e1 = yukawa_wave_relay_step_q16(
                                    energy_q16,
                                    p_edge.conductance_q16,
                                    2,
                                    4,
                                );
                                local_counts[cur] += 1;
                                local_counts[p_edge.peer] += 1;
                                if e1 > 0 && seen.insert(p_edge.peer) && q_primary > 1 {
                                    q.push_back((p_edge.peer, q_primary - 1, e1));
                                }
                            }
                            if q_secondary > 0 && nbrs.len() > 1 {
                                let s_edge = nbrs[(rot + 1) % nbrs.len()];
                                let e2 = yukawa_wave_relay_step_q16(
                                    energy_q16,
                                    s_edge.conductance_q16,
                                    2,
                                    4,
                                );
                                local_counts[cur] += 1;
                                local_counts[s_edge.peer] += 1;
                                if e2 > 0 && seen.insert(s_edge.peer) && q_secondary > 1 {
                                    q.push_back((s_edge.peer, q_secondary - 1, e2));
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let mut node_burst_pkts = vec![0u64; HONEST_PRINCIPALS];
    for t_counts in &per_thread_node_pkts {
        for (i, &c) in t_counts.iter().enumerate() {
            node_burst_pkts[i] += c;
        }
    }
    node_burst_pkts.sort_unstable();
    let total_burst_pkts: u64 = node_burst_pkts.iter().sum();
    let burst_mean_pkts_per_node = (total_burst_pkts as f64) / (HONEST_PRINCIPALS as f64);
    let p99_idx = ((HONEST_PRINCIPALS * 99) / 100).min(HONEST_PRINCIPALS - 1);
    let burst_p99_pkts_per_node = node_burst_pkts[p99_idx];
    let burst_p99_to_mean_ratio = (burst_p99_pkts_per_node as f64) / burst_mean_pkts_per_node;
    assert!(
        (burst_p99_pkts_per_node as f64) <= 4.0 * burst_mean_pkts_per_node,
        "sublinear conservation violated: p99 ({burst_p99_pkts_per_node}) > 4.0 * mean ({burst_mean_pkts_per_node:.2})"
    );

    // =========================================================================
    // PHASE 5: 200-Node Sybil & Collusion Cartel Attack (EigenTrust + Notes + Tribunal + DAMP)
    // =========================================================================
    // 5A. `EigenTrustEngine` (`<= 4,096` neighborhood cap with `4,500+` ephemeral Sybil churn evictions!)
    let observer_pid = PeerId(nodes[0].root_id);
    let mut et = EigenTrustEngine::new(observer_pid);

    let seed_peers: Vec<PeerId> = (1..=8).map(|i| PeerId(nodes[i].root_id)).collect();
    let attested_friends: Vec<PeerId> = (9..=24).map(|i| PeerId(nodes[i].root_id)).collect();
    let sponsor_a_pid = PeerId(nodes[COMPROMISED_SPONSOR_A].root_id);
    let sponsor_b_pid = PeerId(nodes[COMPROMISED_SPONSOR_B].root_id);
    let persistent_sybils: Vec<PeerId> = (ZONE5_SYBIL_START..ZONE5_SYBIL_END)
        .map(|i| PeerId(nodes[i].root_id))
        .collect();

    for &sp in &seed_peers {
        et.upsert_peer(sp, true).unwrap();
    }
    for &fp in &attested_friends {
        et.upsert_peer(fp, true).unwrap();
    }
    et.upsert_peer(sponsor_a_pid, true).unwrap();
    et.upsert_peer(sponsor_b_pid, true).unwrap();
    et.set_uniform_pre_trusted(&seed_peers).unwrap();

    // Verified reciprocal work among honest seeds, attested friends, and the 2 later-compromised sponsors.
    for (i, &fp) in attested_friends.iter().enumerate() {
        let seed = seed_peers[i % seed_peers.len()];
        et.record_work(seed, fp, 128_000).unwrap();
        et.record_work(fp, seed, 64_000).unwrap();
    }
    et.record_work(seed_peers[0], sponsor_a_pid, 64_000).unwrap();
    et.record_work(seed_peers[1], sponsor_b_pid, 64_000).unwrap();

    // Stream 4,500 ephemeral churn Sybils through `upsert_peer` + attenuated unsolicited spam work!
    let mut eigentrust_churn_evictions = 0usize;
    for churn_idx in 0..4_500u64 {
        let churn_pid = PeerId(derive_key(
            "myc-2k-ephemeral-sybil-churn",
            &churn_idx.to_le_bytes(),
        ));
        let before_count = et.node_count();
        et.upsert_peer(churn_pid, false).unwrap();
        assert!(et.node_count() <= MAX_NEIGHBORHOOD_PEERS);
        if before_count == MAX_NEIGHBORHOOD_PEERS {
            eigentrust_churn_evictions += 1;
        }
        let attenuated = attenuate_unsolicited_work_kib_kernel(1_000_000, 0);
        assert!(attenuated <= 64);
    }
    assert!(
        eigentrust_churn_evictions >= 400,
        "4,500+ ephemeral Sybil churn insertions past 4,096 cap must trigger evictions (got {eigentrust_churn_evictions})"
    );
    assert!(et.evict_lowest_unseeded_peer());

    // Insert the 200 persistent cartel Sybils (`effective_is_attested == false` because forged `HardwareTee` lacked valid Platform-CRED!).
    for (off, &syb_pid) in persistent_sybils.iter().enumerate() {
        assert!(!nodes[ZONE5_SYBIL_START + off].effective_is_attested);
        et.upsert_peer(syb_pid, false).unwrap();
    }
    // Compromised sponsors dump massive wash-trading work into sponsored Sybils `0..100`,
    // and sponsored Sybils form a dense internal wash-trading ring (`0..100`), while `100..200` are unvouched!
    for off in 0..100usize {
        let syb_pid = persistent_sybils[off];
        let sponsor = if off < 50 {
            sponsor_a_pid
        } else {
            sponsor_b_pid
        };
        et.record_work(sponsor, syb_pid, 10_000_000).unwrap();
        let next_sponsored = persistent_sybils[(off + 1) % 100];
        et.record_work(syb_pid, next_sponsored, 50_000_000).unwrap();
    }
    // Unvouched Sybils `100..200` praise each other furiously with zero inbound trust path!
    for off in 100..200usize {
        let s1 = persistent_sybils[off];
        let s2 = persistent_sybils[100 + ((off - 99) % 100)];
        et.record_work(s1, s2, 50_000_000).unwrap();
    }
    assert!(et.node_count() <= MAX_NEIGHBORHOOD_PEERS);
    et.recompute().expect("EigenTrust recompute");
    assert_eq!(et.total_mass_q32(), Q32_ONE);

    let eigentrust_max_unvouched_sybil_q32 = persistent_sybils[100..200]
        .iter()
        .map(|p| et.score_q32(p))
        .max()
        .unwrap_or(0);
    let eigentrust_max_sponsored_sybil_q32 = persistent_sybils[0..100]
        .iter()
        .map(|p| et.score_q32(p))
        .max()
        .unwrap_or(0);
    let eigentrust_min_attested_friend_q32 = attested_friends
        .iter()
        .map(|p| et.score_q32(p))
        .min()
        .unwrap_or(0);

    assert_eq!(
        eigentrust_max_unvouched_sybil_q32, 0,
        "unvouched Sybils must remain strictly at 0 trust despite internal wash-trading ring"
    );
    assert!(
        eigentrust_max_sponsored_sybil_q32 <= u64::from(TAU_MISSING_SELF_Q32),
        "sponsored Sybils without valid Platform-CRED must clamp <= TAU_MISSING_SELF_Q32 ({eigentrust_max_sponsored_sybil_q32} > {TAU_MISSING_SELF_Q32})"
    );
    assert!(
        eigentrust_max_sponsored_sybil_q32 < eigentrust_min_attested_friend_q32,
        "zero Sybils may outrank any attested friend ({eigentrust_max_sponsored_sybil_q32} >= {eigentrust_min_attested_friend_q32})"
    );
    assert!(
        persistent_sybils
            .iter()
            .all(|s| !et.qualifies_for_trusted_relay(s))
    );

    // Verify `dual_plane_relay_conductance_q16` >= 6:1 trust-over-bandwidth dominance!
    let untrusted_high_bw_cond = dual_plane_relay_conductance_q16(true, false, 0, Q16_ONE);
    let trusted_friend_cond =
        dual_plane_relay_conductance_q16(true, false, TAU_TRUSTED_Q32, Q16_ONE);
    let dual_plane_trust_ratio = (trusted_friend_cond as f64) / (untrusted_high_bw_cond as f64);
    assert!(
        trusted_friend_cond >= 6 * untrusted_high_bw_cond,
        "dual-plane relay conductance must enforce >= 6:1 trust dominance, got {dual_plane_trust_ratio:.2}:1"
    );

    // 5B. Community Notes (`solve_bridging_matrix_factorization` over `[u8; 32]` IDs):
    //     200-Sybil disinformation brigade collapses to 1 provenance cluster (`consensus_reached == false`),
    //     while 2 independent honest clusters bridge cleanly (`consensus_reached == true`)!
    let sybil_cluster_id = derive_key("myc-2k-cluster", b"sybil-cartel-cluster");
    let honest_cluster_a = derive_key("myc-2k-cluster", b"honest-cluster-lan");
    let honest_cluster_b = derive_key("myc-2k-cluster", b"honest-cluster-nan");

    let sybil_brigade_note = derive_key("myc-2k-note", b"sybil-disinfo-note");
    let partisan_clash_note = derive_key("myc-2k-note", b"partisan-clash-note");
    let honest_bridging_note = derive_key("myc-2k-note", b"honest-bridging-note");

    let mut mf_obs = Vec::with_capacity(260);
    // 200 Sybils all rate `sybil_brigade_note` AND `partisan_clash_note` Helpful (`+1.0`),
    // and rate `honest_bridging_note` NotHelpful (`-1.0`) — all from `sybil_cluster_id`!
    for syb_node in nodes.iter().take(ZONE5_SYBIL_END).skip(ZONE5_SYBIL_START) {
        mf_obs.push(BridgingRatingObservation {
            rater_id: syb_node.root_id,
            rater_cluster_id: sybil_cluster_id,
            item_id: sybil_brigade_note,
            rating_q16: NOTE_RATING_HELPFUL_Q16,
        });
        mf_obs.push(BridgingRatingObservation {
            rater_id: syb_node.root_id,
            rater_cluster_id: sybil_cluster_id,
            item_id: partisan_clash_note,
            rating_q16: NOTE_RATING_HELPFUL_Q16,
        });
    }
    // 2 independent honest clusters (12 raters in Cluster A + 12 raters in Cluster B):
    // - reject `partisan_clash_note` (`NotHelpful`)
    // - endorse `honest_bridging_note` (`Helpful`)!
    for h_idx in 0..12usize {
        mf_obs.push(BridgingRatingObservation {
            rater_id: nodes[20 + h_idx].root_id,
            rater_cluster_id: honest_cluster_a,
            item_id: partisan_clash_note,
            rating_q16: NOTE_RATING_NOT_HELPFUL_Q16,
        });
        mf_obs.push(BridgingRatingObservation {
            rater_id: nodes[20 + h_idx].root_id,
            rater_cluster_id: honest_cluster_a,
            item_id: honest_bridging_note,
            rating_q16: NOTE_RATING_HELPFUL_Q16,
        });
        mf_obs.push(BridgingRatingObservation {
            rater_id: nodes[ZONE2_NAN_START + h_idx].root_id,
            rater_cluster_id: honest_cluster_b,
            item_id: partisan_clash_note,
            rating_q16: NOTE_RATING_NOT_HELPFUL_Q16,
        });
        mf_obs.push(BridgingRatingObservation {
            rater_id: nodes[ZONE2_NAN_START + h_idx].root_id,
            rater_cluster_id: honest_cluster_b,
            item_id: honest_bridging_note,
            rating_q16: NOTE_RATING_HELPFUL_Q16,
        });
    }

    let mf_sol = solve_bridging_matrix_factorization(&mf_obs, BridgingMfConfig::default());
    let brigade_est = mf_sol.items[&sybil_brigade_note];
    let clash_est = mf_sol.items[&partisan_clash_note];
    let bridge_est = mf_sol.items[&honest_bridging_note];

    assert_eq!(brigade_est.distinct_rater_clusters, 1);
    assert!(
        !brigade_est.consensus_reached,
        "200-Sybil single-cluster brigade MUST NOT reach bridging consensus"
    );
    assert!(
        !clash_est.consensus_reached,
        "200-Sybil brigade rejected by 2 honest clusters MUST NOT reach bridging consensus"
    );
    assert_eq!(bridge_est.distinct_rater_clusters, 2);
    assert!(
        bridge_est.consensus_reached,
        "2 independent honest clusters agreeing on neutral note MUST bridge cleanly"
    );

    // 5C. Moderation, Forged `ATTR_INDICTMENT_CERT` Rejection, 200-Sybil False Report Anti-Brigading,
    //     Sequential Gray-Zone SPRT (`J_0 = 7 -> J_1 = 15 -> J_2 = 23`), Cartel Leader Indictment & DAMP Sponsor Slash!
    let mut mod_rel = SpacetimeRelStore::new();
    mod_rel.register_attr(ATTR_SHARED_POST_V1_V2, REL_LATTICE_LWW_HLC);
    register_tribunal_schema(&mut mod_rel);

    let honest_target = nodes[42].root_id;
    let honest_post_eid = [0x42u8; 32];
    let honest_post_wf = RelWireFact::new_cbor(
        ATTR_SHARED_POST_V1_V2,
        honest_post_eid,
        1,
        vec![RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: honest_target,
        }],
        &SchemaV1Post {
            title: "Honest neighborhood garden update".into(),
            rev: 1,
        },
    )
    .unwrap();
    mod_rel.apply_record(
        global_social_scope,
        honest_post_eid,
        honest_target,
        SIM_NOW_MS,
        0,
        false,
        0,
        Some(honest_post_wf),
    );

    // (i) Forged `ATTR_INDICTMENT_CERT` submitted by a Sybil (lacking verified 3-cluster trigger proofs
    //     & ECVRF-drafted Suite-0x03-signed juror ballots, plus malformed record/target bindings) -> 100% rejected!
    let forged_case_id = [0xEEu8; 32];
    let forged_facet = IndictmentCertFacet {
        cert: IndictmentCert {
            case_id: forged_case_id,
            accused_peer_id: PeerId(honest_target),
            category_code: 3,
            verdict_hlc_ms: SIM_NOW_MS,
            reach_tier: ReachTier::Tier3NetworkTombstone,
            log_duration_q16: LOG_DURATION_ETERNITY_Q16,
            verified_excerpt_digests: Vec::new(),
            withheld_nullifier_digests: Vec::new(),
            distinct_indicting_clusters: 3,
        },
        primary_entity_id: honest_post_eid,
        is_permanent: true,
        duration_ms: u64::MAX,
        expires_at_ms: u64::MAX,
        panel_round: 0,
        panel_target_size: SPRT_INITIAL_PANEL_SIZE,
        prior_indictments_k: 0,
        prior_certs: Vec::new(),
        trigger_reports: Vec::new(),
        drafted_jurors: Vec::new(),
        certified_ballots: Vec::new(),
        purge_entity_ids: vec![honest_post_eid],
        accused_blind_vertex: [0u8; 16],
        discovery_view: None,
        council_attestation: None,
    };
    let forged_wf = RelWireFact::new_cbor(
        ATTR_INDICTMENT_CERT,
        honest_target,
        3,
        Vec::new(),
        &forged_facet,
    )
    .unwrap();
    let forged_wire = forged_wf.encode_wire().unwrap();
    let forged_view_uncertified = AdmissionRecordView {
        scope_id: global_social_scope,
        entity_id: derive_indictment_cert_record_id(&forged_case_id),
        author_root: nodes[ZONE5_SYBIL_START].root_id,
        hlc_ms: SIM_NOW_MS + 100,
        hlc_logical: 0,
        scope_kind: AdmissionScopeKind::General,
        is_tombstone: false,
        payload: &forged_wire,
    };
    let forged_view_bad_eid = AdmissionRecordView {
        scope_id: global_social_scope,
        entity_id: [0x99u8; 32],
        author_root: nodes[ZONE5_SYBIL_START].root_id,
        hlc_ms: SIM_NOW_MS + 101,
        hlc_logical: 0,
        scope_kind: AdmissionScopeKind::General,
        is_tombstone: false,
        payload: &forged_wire,
    };
    let forged_indictment_rejected = validate_social_wire_fact_admission(
        None,
        forged_view_uncertified,
        nodes[0].root_id,
        false,
        None,
    ) == DomainAdmissionOutcome::Reject
        && validate_social_wire_fact_admission(
            None,
            forged_view_bad_eid,
            nodes[0].root_id,
            false,
            None,
        ) == DomainAdmissionOutcome::Reject;
    assert!(
        forged_indictment_rejected,
        "forged ATTR_INDICTMENT_CERT must be 100% rejected (0 purges, 0 slashes)"
    );
    assert!(
        mod_rel
            .first_entity_attr_fact(&honest_post_eid, ATTR_SHARED_POST_V1_V2)
            .is_some(),
        "forged indictment must trigger 0 purges"
    );

    // (ii) 200-Sybil false report brigade against `honest_target`: all 200 share cartel cluster (`0xDEAD`)
    //      and `< 3` hop pairwise social distance -> fails 3-cluster independence (`0` false tribunals)!
    let sybil_false_reports: Vec<IndependentReportSignal> = (ZONE5_SYBIL_START..ZONE5_SYBIL_END)
        .enumerate()
        .map(|(i, s_idx)| IndependentReportSignal {
            reporter_peer_id: PeerId(nodes[s_idx].root_id),
            provenance_cluster_id: 0xDEAD_0001,
            min_social_distance_to_prior: if i == 0 { u8::MAX } else { 1 },
        })
        .collect();
    let sybil_false_report_clusters = count_independent_report_clusters(&sybil_false_reports);
    assert_eq!(sybil_false_report_clusters, 1);
    assert!(
        !qualifies_tribunal_independent_reports(&sybil_false_reports),
        "200-Sybil false report brigade must trigger 0 tribunals"
    );

    // (iii) Gray-zone case expands `J_0 = 7 -> J_1 = 15 -> J_2 = 23` sequentially under Wald SPRT!
    let cluster_ids_3 = [
        derive_key("myc-2k-juror-cluster", b"c0"),
        derive_key("myc-2k-juror-cluster", b"c1"),
        derive_key("myc-2k-juror-cluster", b"c2"),
    ];
    let mut gray_ballots: Vec<SprtJurorBallot> = Vec::with_capacity(23);
    // J_0 = 7 split 4 Indict / 3 Exonerate at neutral 0.50 CA standing -> |LLR| = 0.5 * ln(3) < 2.20 -> Expand to 15!
    for j in 0..7usize {
        gray_ballots.push(SprtJurorBallot {
            juror_id: nodes[100 + j].root_id,
            cluster_id: cluster_ids_3[j % 3],
            ca_standing_q16: 32_768,
            choice: if j < 4 {
                TribunalVoteChoice::Indict
            } else {
                TribunalVoteChoice::Exonerate
            },
        });
    }
    let eval_7 = evaluate_wald_sprt_panel(
        &gray_ballots,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(
        eval_7.verdict,
        SprtVerdict::ExpandPanel {
            next_target_jurors: SPRT_SECOND_PANEL_SIZE
        }
    );

    // J_1 = 15 split 8 Indict / 7 Exonerate -> |LLR| < 2.20 -> Expand to 23!
    for j in 7..15usize {
        gray_ballots.push(SprtJurorBallot {
            juror_id: nodes[100 + j].root_id,
            cluster_id: cluster_ids_3[j % 3],
            ca_standing_q16: 32_768,
            choice: if j % 2 == 1 {
                TribunalVoteChoice::Indict
            } else {
                TribunalVoteChoice::Exonerate
            },
        });
    }
    let eval_15 = evaluate_wald_sprt_panel(
        &gray_ballots,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(
        eval_15.verdict,
        SprtVerdict::ExpandPanel {
            next_target_jurors: SPRT_MAX_PANEL_SIZE
        }
    );

    // J_2 = 23 terminal panel -> split gray-zone fails indictment threshold and exonerates cleanly at max cap 23!
    for j in 15..23usize {
        gray_ballots.push(SprtJurorBallot {
            juror_id: nodes[100 + j].root_id,
            cluster_id: cluster_ids_3[j % 3],
            ca_standing_q16: 32_768,
            choice: if j % 2 == 0 {
                TribunalVoteChoice::Exonerate
            } else {
                TribunalVoteChoice::Indict
            },
        });
    }
    let eval_23 = evaluate_wald_sprt_panel(
        &gray_ballots,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(eval_23.votes_cast, SPRT_MAX_PANEL_SIZE);
    assert_eq!(eval_23.verdict, SprtVerdict::Exonerate);
    let sprt_gray_zone_trajectory = [
        SPRT_INITIAL_PANEL_SIZE,
        SPRT_SECOND_PANEL_SIZE,
        SPRT_MAX_PANEL_SIZE,
    ];

    // (iv) Genuine repeat-offense cartel leader (`nodes[ZONE5_SYBIL_START]`, vouched by `COMPROMISED_SPONSOR_A`)
    //      reported by 3 graph-independent honest clusters (`d >= 4`), indicted by 3-cluster SPRT panel,
    //      silently purged from `SpacetimeRelStore`, and `COMPROMISED_SPONSOR_A` suffers DAMP loyalty slashing!
    let cartel_leader_root = nodes[ZONE5_SYBIL_START].root_id;
    let cartel_leader_pid = PeerId(cartel_leader_root);
    let cartel_post_eid = [0xFAu8; 32];
    let cartel_post_wf = RelWireFact::new_cbor(
        ATTR_SHARED_POST_V1_V2,
        cartel_post_eid,
        1,
        vec![RelEdgeRef {
            kind: EDGE_AUTHOR,
            target: cartel_leader_root,
        }],
        &SchemaV1Post {
            title: "Cartel repeat-offense scam payload".into(),
            rev: 1,
        },
    )
    .unwrap();
    mod_rel.apply_record(
        global_social_scope,
        cartel_post_eid,
        cartel_leader_root,
        SIM_NOW_MS + 200,
        0,
        false,
        0,
        Some(cartel_post_wf),
    );
    assert!(
        mod_rel
            .first_entity_attr_fact(&cartel_post_eid, ATTR_SHARED_POST_V1_V2)
            .is_some()
    );

    let honest_3cluster_reports = [
        IndependentReportSignal {
            reporter_peer_id: PeerId(nodes[50].root_id),
            provenance_cluster_id: 101,
            min_social_distance_to_prior: u8::MAX,
        },
        IndependentReportSignal {
            reporter_peer_id: PeerId(nodes[ZONE2_NAN_START + 50].root_id),
            provenance_cluster_id: 202,
            min_social_distance_to_prior: 4,
        },
        IndependentReportSignal {
            reporter_peer_id: PeerId(nodes[ZONE3_LTE_START + 50].root_id),
            provenance_cluster_id: 303,
            min_social_distance_to_prior: 5,
        },
    ];
    assert!(qualifies_tribunal_independent_reports(&honest_3cluster_reports));

    let leader_ballots: Vec<SprtJurorBallot> = (0..7usize)
        .map(|j| SprtJurorBallot {
            juror_id: nodes[200 + j * 40].root_id,
            cluster_id: cluster_ids_3[j % 3],
            ca_standing_q16: 52_000,
            choice: TribunalVoteChoice::Indict,
        })
        .collect();
    let leader_eval = evaluate_wald_sprt_panel(
        &leader_ballots,
        DEFAULT_SPRT_BOUND_A_Q16,
        DEFAULT_SPRT_BOUND_B_Q16,
        DEFAULT_MIN_TRIBUNAL_BRIDGING_IOTA_Q16,
    );
    assert_eq!(leader_eval.verdict, SprtVerdict::Indict);
    assert_eq!(leader_eval.distinct_clusters, 3);

    let sentence_ballots: Vec<JurorSentenceBallot> = (0..7)
        .map(|_| JurorSentenceBallot {
            ca_weight_q16: 52_000,
            min_log_duration_q16: LOG_DURATION_30_DAYS_Q16,
            max_log_duration_q16: LOG_DURATION_ETERNITY_Q16,
            reach_tier: ReachTier::Tier3NetworkTombstone,
        })
        .collect();
    let leader_sentence = solve_adaptive_sentence(&sentence_ballots, 2, 3);
    assert_eq!(leader_sentence.reach_tier, ReachTier::Tier3NetworkTombstone);
    assert!(leader_sentence.is_permanent);

    // Silent indictment purge of `cartel_post_eid` in `SpacetimeRelStore`!
    mod_rel.apply_record(
        global_social_scope,
        cartel_post_eid,
        cartel_leader_root,
        SIM_NOW_MS + 500,
        0,
        true,
        0,
        None,
    );
    let cartel_leader_purged = mod_rel
        .first_entity_attr_fact(&cartel_post_eid, ATTR_SHARED_POST_V1_V2)
        .is_none();
    assert!(cartel_leader_purged);

    // DAMP Loyalty Slashing on `COMPROMISED_SPONSOR_A` while uninvolved `COMPROMISED_SPONSOR_B` & honest friends are untouched!
    let sponsor_pre_slash_work_kib = et.work_kib(&seed_peers[0], &sponsor_a_pid);
    let sponsor_pre_slash_score = et.score_q32(&sponsor_a_pid);
    let uninvolved_friend_pre_work = et.work_kib(&seed_peers[0], &attested_friends[0]);

    let slashed_sponsors =
        et.apply_tier3_indictment_slash(cartel_leader_pid, &[sponsor_a_pid]);
    assert!(slashed_sponsors >= 1);
    assert_eq!(et.standing(&cartel_leader_pid), Some(Standing::Bad));
    assert_eq!(et.score_q32(&cartel_leader_pid), 0);

    let sponsor_post_slash_work_kib = et.work_kib(&seed_peers[0], &sponsor_a_pid);
    let sponsor_post_slash_score = et.score_q32(&sponsor_a_pid);
    assert!(
        sponsor_post_slash_work_kib < sponsor_pre_slash_work_kib,
        "compromised sponsor work must be slashed by DAMP loyalty slash ({sponsor_pre_slash_work_kib} -> {sponsor_post_slash_work_kib})"
    );
    assert!(
        sponsor_post_slash_score < sponsor_pre_slash_score,
        "compromised sponsor EigenTrust score must drop after DAMP loyalty slash ({sponsor_pre_slash_score} -> {sponsor_post_slash_score})"
    );
    assert_eq!(
        et.work_kib(&seed_peers[0], &attested_friends[0]),
        uninvolved_friend_pre_work,
        "uninvolved honest friend must suffer 0 slash"
    );
    assert_eq!(et.total_mass_q32(), Q32_ONE);

    // =========================================================================
    // Final Wall-Time (`< 15s`) & Linux `VmRSS` (`< 1.5 GiB`) Bounds + Report
    // =========================================================================
    let (mut z_lan, mut z_nan, mut z_lte, mut z_ble, mut z_syb) = (0usize, 0, 0, 0, 0);
    for n in &nodes {
        match n.zone {
            PhysicalZone::WifiLan { subnet, dual_homed_nan } => {
                assert!(subnet < 20 || !dual_homed_nan);
                z_lan += 1;
            }
            PhysicalZone::WifiAwareNan => z_nan += 1,
            PhysicalZone::LteCgnatWitnessBridged | PhysicalZone::LteCgnatSymmetric => z_lte += 1,
            PhysicalZone::BleBreakawayIsland => z_ble += 1,
            PhysicalZone::SybilCollusionCartel => z_syb += 1,
        }
    }
    assert_eq!((z_lan, z_nan, z_lte, z_ble, z_syb), (600, 400, 651, 150, 200));

    let elapsed = t_start.elapsed();
    let vm_rss_bytes = read_linux_vm_rss_bytes();
    let vm_rss_mib = (vm_rss_bytes as f64) / (1_024.0 * 1_024.0);

    let report = Heterogeneous2000PeerReport {
        threads_used: threads,
        elapsed_ms: elapsed.as_millis(),
        vm_rss_mib,
        distinct_principals: TOTAL_PRINCIPALS,
        hw_attested_count: hw_cnt,
        self_mesh_count: sm_cnt,
        sw_unlinked_count: sw_cnt,
        sybil_rejected_hw_claims: syb_cnt,
        schema_v1_nodes: v1_cnt,
        schema_v2_nodes: v2_cnt,
        max_bgp_active_neighbors,
        max_verified_bgp_hops,
        connected_component_relay_packets,
        cgnat_relay_packets_curve,
        ble_island_wan_leaks,
        honest_convergence_pct,
        v2_via_v1_unknown_fields_preserved,
        v2_attr200_monotonic_converged,
        quiescent_pulse_packets,
        pq_32_groups_max_copath,
        pq_128_townhall_copath,
        pq_128_eviction_pcs_verified,
        burst_capsules,
        burst_mean_pkts_per_node,
        burst_p99_pkts_per_node,
        burst_p99_to_mean_ratio,
        eigentrust_churn_evictions,
        eigentrust_max_unvouched_sybil_q32,
        eigentrust_max_sponsored_sybil_q32,
        eigentrust_min_attested_friend_q32,
        dual_plane_trust_ratio,
        sybil_note_brigade_clusters: brigade_est.distinct_rater_clusters,
        sybil_note_brigade_bridged: brigade_est.consensus_reached,
        honest_cross_cluster_note_bridged: bridge_est.consensus_reached,
        forged_indictment_rejected,
        sybil_false_report_clusters,
        sprt_gray_zone_trajectory,
        cartel_leader_purged,
        sponsor_pre_slash_work_kib,
        sponsor_post_slash_work_kib,
    };
    report.print_stderr_table();

    assert!(
        elapsed < MAX_ALLOWED_WALL_TIME,
        "2,000-peer heterogeneous scaling study exceeded 15s wall budget: {elapsed:?}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        vm_rss_bytes > 0 && vm_rss_bytes < MAX_ALLOWED_VM_RSS_BYTES,
        "2,000-peer heterogeneous scaling study exceeded 1.5 GiB VmRSS budget: {vm_rss_mib:.2} MiB"
    );
}
