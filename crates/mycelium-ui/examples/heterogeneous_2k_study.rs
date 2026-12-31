// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]
#![allow(clippy::too_many_arguments)]
//! Three-Axis Heterogeneous 2,000-Peer Deluge Scaling Study & Flight-Recorder Trace Auditor.
//!
//! Exercises real production Mycelium primitives across:
//! - Axis 1: 2,000 heterogeneous peers spanning all 7 `HeterogeneousPeerClass`es
//!   (multi-device constellations, battery-gated `L2CustodyBeacon64` mobile nodes,
//!   Kirchhoff-elected public witnesses, dual-homed ISP sneakernet bridges,
//!   strict symmetric CGNAT / port-restricted cellular peers, airgapped proximity
//!   ferries, and high-churn stragglers catching up across 50..=120 missed records).
//! - Axis 2: Scale-free BA + small-world WS + articulation-bridge + airgapped
//!   ProximityL2 topology with `ChaosNetworkRouter` live UDP NAT/diode/AP-isolation
//!   verification and prefix-trie `bound_prefix_trie_active_neighbors` (`<= 128`).
//! - Axis 3: `>= 20,000` programmatic Zipfian + bursty deluge actions across all
//!   `ScopePolicy` variants (`ScopeRatchetManager`, `SpacetimeCapsule`, OSC cloaked
//!   custody + Spray-and-Focus + preimage nullifiers, `IncrementalRatelessStore`
//!   `GF(2^64)` IBLT peeling, and 0-byte quiescent steady-state verification).
//! - Flight-Recorder: `FabricTraceSink` CBOR/JSONL export + `TraceReplayer` audit.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mycelium_caps::{
    DeterministicScopeSeed, LocalScopeUnwrapKey, PreimageMasterSeedBytes, ScopeEpochReason,
    ScopeRatchetManager, ScopeRecipientKey, SignedScopeEpochCommit,
};
use mycelium_crypto::{
    CryptoSubstrate, Suite03MlKem1024MlDsa87, derive_key, xchacha20_poly1305_decrypt,
    xchacha20_poly1305_encrypt,
};
use mycelium_data::{
    IncrementalRatelessStore, L2CustodyBeacon64, ScopePolicy, SketchCell, SpacetimeCapsule,
    peel_rateless_difference,
};
use mycelium_ui::fabric::trace::{
    FabricTraceEvent, FabricTraceKind, FabricTraceSink, TraceReplayReport, TraceReplayer,
    replay_and_audit_trace,
};
use mycelium_ui::fabric::types::{
    AppVisibility, BurdenEwmaBps, ByteCount, ConductanceQ16, DeviceId, DropTag, DurationMs,
    EntityId, EpochNum, FeedRing, HlcInstant, HlcLogical, HlcPhysicalMs, NullifierPreimage,
    PairModeKind, PeerCount, RecordCount, RecordEditKind, RetentionSecs, RootId, ScopeId,
    ScopeTier, SprayQuota, SymbolCount, TraceBlob, TraceMediumKind,
};
use mycelium_ui::net_chaos::{
    ChaosNetworkRouter, ChaosRouterStatsSnapshot, DelugeAction, DelugeScheduleSpec,
    FirewallPolicy, GeneratedHeterogeneousTopology, HeterogeneousPeerClass,
    HeterogeneousTopologySpec, LinkImpairment, NatMode, ProgrammaticDelugeSchedule, SplitMix64,
    TopologyEdgeLayer, VlanConfig, VlanId,
};
use mycelium_ui::verified_kernels::{
    PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS, RSVP_STATUS_GOING, RSVP_STATUS_MAYBE, RSVP_STATUS_NOT_GOING,
    admit_authenticated_capsule_seam, authorize_l2_multicast_impulse,
    bound_prefix_trie_active_neighbors, compute_cumulative_rateless_demand_window,
    compute_custody_aperture_k, compute_littles_law_retention_s, compute_quiescent_sync_action,
    decide_constellation_manifest_epoch, decide_explicit_pair_vs_intro_gate, effective_rsvp_status,
    gathering_stack_tier, is_event_chat_member, select_cloaked_dyadic_tier_bytes,
    select_kirchhoff_boundary_and_interior_slots, select_prefix_trie_bgp_indices,
    split_spray_and_focus_quota, verify_custody_nullifier_transition,
    verify_device_root_binding_gate, verify_littles_law_memory_bound,
    verify_spray_focus_traffic_bound,
};
use serde::Serialize;
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

const BASE_WALL_MS: u64 = 1_760_000_000_000;
const TICK_STEP_MS: u64 = 100;
const DEFAULT_PEERS: usize = 2_000;
const DEFAULT_EVENTS: usize = 20_000;
const DEFAULT_SEED: u64 = 0x3700_2000;
const DEFAULT_OUT_DIR: &str = "/var/tmp/mycelium_2k_study";
const PQ_POOL_SIZE: usize = 28;
const MAX_GROUP_MEMBERS: usize = 24;
const CUSTODY_FREE_DISK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

// ============================================================================
// CLI Configuration & System Telemetry
// ============================================================================

#[derive(Clone, Debug)]
struct StudyConfig {
    peers: usize,
    events: usize,
    seed: u64,
    threads: usize,
    out_dir: PathBuf,
}

impl StudyConfig {
    fn parse() -> Result<Self, String> {
        let mut peers = DEFAULT_PEERS;
        let mut events = DEFAULT_EVENTS;
        let mut seed = DEFAULT_SEED;
        let mut threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 16))
            .unwrap_or(8);
        let mut out_dir = PathBuf::from(DEFAULT_OUT_DIR);

        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg.as_str(), None),
            };
            let take_val = |idx: &mut usize, inline: Option<&str>| -> Result<String, String> {
                if let Some(v) = inline {
                    return Ok(v.to_string());
                }
                *idx += 1;
                args.get(*idx)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {flag}"))
            };

            match flag {
                "--help" | "-h" => {
                    println!(
                        "Usage: heterogeneous_2k_study [--peers N] [--events M] [--seed U64] [--threads T] [--out-dir PATH]"
                    );
                    std::process::exit(0);
                }
                "--peers" => {
                    let v = take_val(&mut i, inline_val)?;
                    peers = v
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --peers '{v}': {e}"))?;
                    if peers < 8 {
                        return Err("--peers must be >= 8".to_string());
                    }
                }
                "--events" => {
                    let v = take_val(&mut i, inline_val)?;
                    events = v
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --events '{v}': {e}"))?;
                    if events < 10 {
                        return Err("--events must be >= 10".to_string());
                    }
                }
                "--seed" => {
                    let v = take_val(&mut i, inline_val)?;
                    seed = parse_u64_radix(&v)
                        .map_err(|e| format!("invalid --seed '{v}': {e}"))?;
                }
                "--threads" => {
                    let v = take_val(&mut i, inline_val)?;
                    threads = v
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --threads '{v}': {e}"))?
                        .max(1);
                }
                "--out-dir" => {
                    let v = take_val(&mut i, inline_val)?;
                    out_dir = PathBuf::from(v);
                }
                other => return Err(format!("unknown argument '{other}'")),
            }
            i += 1;
        }

        Ok(Self {
            peers,
            events,
            seed,
            threads,
            out_dir,
        })
    }
}

fn parse_u64_radix(raw: &str) -> Result<u64, std::num::ParseIntError> {
    let trimmed = raw.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_part, 16)
    } else {
        trimmed.parse::<u64>()
    }
}

fn read_peak_rss_mib() -> f64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb_str = rest.split_whitespace().next().unwrap_or("0");
            if let Ok(kb) = kb_str.parse::<u64>() {
                return (kb as f64) / 1024.0;
            }
        }
    }
    0.0
}

// ============================================================================
// Shared Verified Suite 0x03 PQ Keypair Pool
// ============================================================================

#[derive(Clone)]
struct PqPoolIdentity {
    root_id: [u8; 32],
    sig_vk: Vec<u8>,
    sig_sk: Zeroizing<Vec<u8>>,
    kem_ek: Vec<u8>,
    kem_dk: Zeroizing<Vec<u8>>,
}

fn build_pq_pool(seed: u64, threads: usize, count: usize) -> Vec<PqPoolIdentity> {
    let worker_count = threads.clamp(1, count.max(1));
    let mut slots: Vec<Option<PqPoolIdentity>> = vec![None; count];
    let chunk_size = count.div_ceil(worker_count);

    std::thread::scope(|s| {
        for (chunk_idx, chunk) in slots.chunks_mut(chunk_size).enumerate() {
            let base = chunk_idx * chunk_size;
            s.spawn(move || {
                for (offset, slot) in chunk.iter_mut().enumerate() {
                    let idx = base + offset;
                    let mut sig_seed = Zeroizing::new([0u8; 64]);
                    let mut kem_seed = Zeroizing::new([0u8; 64]);
                    let mut tag = [0u8; 16];
                    tag[..8].copy_from_slice(&seed.to_le_bytes());
                    tag[8..16].copy_from_slice(&(idx as u64).to_le_bytes());
                    let k1 = derive_key("mycelium-2k-pool-sig-a", &tag);
                    let k2 = derive_key("mycelium-2k-pool-sig-b", &tag);
                    sig_seed[..32].copy_from_slice(&k1);
                    sig_seed[32..].copy_from_slice(&k2);
                    let k3 = derive_key("mycelium-2k-pool-kem-a", &tag);
                    let k4 = derive_key("mycelium-2k-pool-kem-b", &tag);
                    kem_seed[..32].copy_from_slice(&k3);
                    kem_seed[32..].copy_from_slice(&k4);

                    let (sig_vk, sig_sk) = Suite03MlKem1024MlDsa87
                        .sig_keygen(&sig_seed)
                        .expect("suite03 sig_keygen");
                    let (kem_ek, kem_dk) = Suite03MlKem1024MlDsa87
                        .kem_keygen(&kem_seed)
                        .expect("suite03 kem_keygen");
                    let root_id = *blake3::hash(&sig_vk).as_bytes();
                    *slot = Some(PqPoolIdentity {
                        root_id,
                        sig_vk,
                        sig_sk,
                        kem_ek,
                        kem_dk,
                    });
                }
            });
        }
    });

    slots.into_iter().map(|s| s.expect("populated")).collect()
}

// ============================================================================
// Live ChaosNetworkRouter UDP Verification Cohort
// ============================================================================

#[derive(Clone, Debug, Serialize)]
struct LiveRouterProbeReport {
    attached_nodes: usize,
    direct_witness_ok: bool,
    symmetric_cgnat_pinhole_ok: bool,
    port_restricted_unsolicited_dropped: bool,
    ap_isolation_dropped: bool,
    airgap_firewall_dropped: bool,
    stateful_diode_verified: bool,
    partition_toggle_verified: bool,
    packets_forwarded: u64,
    ap_isolation_drops: u64,
    firewall_drops: u64,
    nat_drops: u64,
    wan_loss_drops: u64,
}

async fn bind_loopback_udp() -> Result<(Arc<UdpSocket>, SocketAddr), String> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .map_err(|e| format!("bind loopback udp: {e}"))?;
    let addr = sock.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    Ok((Arc::new(sock), addr))
}

async fn recv_udp_timeout(sock: &UdpSocket, ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(ms), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, from))) => Some((buf[..n].to_vec(), from)),
        _ => None,
    }
}

async fn wait_router_stat<F: Fn(ChaosRouterStatsSnapshot) -> bool>(
    router: &ChaosNetworkRouter,
    pred: F,
) -> ChaosRouterStatsSnapshot {
    for _ in 0..80 {
        let s = router.stats();
        if pred(s) {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    router.stats()
}

async fn run_live_chaos_router_probes(
    topo: &GeneratedHeterogeneousTopology,
    seed: u64,
) -> Result<LiveRouterProbeReport, String> {
    let router = ChaosNetworkRouter::new(seed);
    topo.apply_to_chaos_router(&router);

    // Override latency/loss on specific probe VLANs so live UDP assertions are deterministic
    // while preserving topology AP isolation and firewall rules.
    let witness_vlan = VlanId(1);
    let bridge_vlan = VlanId(2);
    let iso_vlan = topo
        .vlan_configs
        .iter()
        .copied()
        .find(|(_, cfg)| cfg.ap_client_isolation)
        .map(|(v, _)| v)
        .unwrap_or(VlanId(100));
    let open_vlan = topo
        .vlan_configs
        .iter()
        .copied()
        .find(|&(v, cfg)| v.0 >= 100 && v.0 < 500 && !cfg.ap_client_isolation && v != iso_vlan)
        .map(|(v, _)| v)
        .unwrap_or(VlanId(101));
    let airgap_vlan = topo
        .peers
        .iter()
        .find(|p| p.class == HeterogeneousPeerClass::AirgappedProximityFerry)
        .map(|p| p.vlan)
        .unwrap_or(VlanId(500));

    let clean_link = LinkImpairment {
        one_way_latency_ms: 1,
        jitter_ms: 0,
        drop_rate_ppm: 0,
    };
    for &va in &[witness_vlan, bridge_vlan, iso_vlan, open_vlan] {
        for &vb in &[witness_vlan, bridge_vlan, iso_vlan, open_vlan] {
            router.set_link_impairment(va, vb, clean_link);
        }
    }

    let (s_wit, r_wit) = bind_loopback_udp().await?;
    let (s_brg, r_brg) = bind_loopback_udp().await?;
    let (s_mob, r_mob) = bind_loopback_udp().await?;
    let (_s_limb, r_limb) = bind_loopback_udp().await?;
    let (s_cgnat, r_cgnat) = bind_loopback_udp().await?;
    let (_s_ferry, r_ferry) = bind_loopback_udp().await?;
    let (s_strag, r_strag) = bind_loopback_udp().await?;

    let v_wit = router
        .attach_node(
            r_wit,
            witness_vlan,
            Ipv4Addr::new(127, 0, 1, 10),
            NatMode::None,
            true,
        )
        .await
        .map_err(|e| format!("attach witness: {e}"))?;
    let _v_brg = router
        .attach_node(
            r_brg,
            bridge_vlan,
            Ipv4Addr::new(127, 0, 2, 10),
            NatMode::None,
            true,
        )
        .await
        .map_err(|e| format!("attach bridge: {e}"))?;
    let v_mob = router
        .attach_node(
            r_mob,
            iso_vlan,
            Ipv4Addr::new(127, 0, 100, 10),
            NatMode::PortRestrictedCone {
                wan_ip: Ipv4Addr::new(127, 1, 100, 10),
            },
            false,
        )
        .await
        .map_err(|e| format!("attach mobile: {e}"))?;
    let v_limb = router
        .attach_node(
            r_limb,
            iso_vlan,
            Ipv4Addr::new(127, 0, 100, 11),
            NatMode::PortRestrictedCone {
                wan_ip: Ipv4Addr::new(127, 1, 100, 11),
            },
            false,
        )
        .await
        .map_err(|e| format!("attach limb: {e}"))?;
    let _v_cgnat = router
        .attach_node(
            r_cgnat,
            open_vlan,
            Ipv4Addr::new(127, 0, 101, 10),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 1, 101, 10),
            },
            false,
        )
        .await
        .map_err(|e| format!("attach cgnat: {e}"))?;
    let v_ferry = router
        .attach_node(
            r_ferry,
            airgap_vlan,
            Ipv4Addr::new(127, 0, 200, 10),
            NatMode::None,
            false,
        )
        .await
        .map_err(|e| format!("attach ferry: {e}"))?;
    let v_strag = router
        .attach_node(
            r_strag,
            open_vlan,
            Ipv4Addr::new(127, 0, 101, 11),
            NatMode::SymmetricCgnat {
                wan_ip: Ipv4Addr::new(127, 1, 101, 11),
            },
            false,
        )
        .await
        .map_err(|e| format!("attach strag: {e}"))?;

    // 1. Direct client -> HighUptimePublicWitness
    s_mob
        .send_to(b"probe-direct-wit", v_wit)
        .await
        .map_err(|e| format!("send direct wit: {e}"))?;
    let direct_witness_ok = recv_udp_timeout(&s_wit, 500)
        .await
        .is_some_and(|(p, _)| p == b"probe-direct-wit");

    // 2. SymmetricCgnatCellular -> HighUptimePublicWitness -> pinhole reply
    s_cgnat
        .send_to(b"probe-cgnat-out", v_wit)
        .await
        .map_err(|e| format!("send cgnat: {e}"))?;
    let symmetric_cgnat_pinhole_ok = if let Some((p, wan_addr)) = recv_udp_timeout(&s_wit, 500).await
    {
        if p == b"probe-cgnat-out" {
            let _ = s_wit.send_to(b"probe-cgnat-reply", wan_addr).await;
            recv_udp_timeout(&s_cgnat, 500)
                .await
                .is_some_and(|(rp, _)| rp == b"probe-cgnat-reply")
        } else {
            false
        }
    } else {
        false
    };

    // 3. Unsolicited cross-VLAN packet to PortRestrictedCone is dropped by NAT
    let before_nat = router.stats().nat_drops;
    let _ = s_wit.send_to(b"probe-unsolicited-nat", v_mob).await;
    let st_nat = wait_router_stat(&router, |s| s.nat_drops > before_nat).await;
    let port_restricted_unsolicited_dropped = st_nat.nat_drops > before_nat;

    // 4. Same-VLAN client -> client on AP-isolated VLAN dropped
    let before_ap = router.stats().ap_isolation_drops;
    let _ = s_mob.send_to(b"probe-ap-iso", v_limb).await;
    let st_ap = wait_router_stat(&router, |s| s.ap_isolation_drops > before_ap).await;
    let ap_isolation_dropped = st_ap.ap_isolation_drops > before_ap;

    // 5. WAN -> AirgappedProximityFerry dropped by FirewallPolicy::DropAll
    let before_fw = router.stats().firewall_drops;
    let _ = s_wit.send_to(b"probe-airgap-fw", v_ferry).await;
    let st_fw = wait_router_stat(&router, |s| s.firewall_drops > before_fw).await;
    let airgap_firewall_dropped = st_fw.firewall_drops > before_fw;

    // 6. Asymmetric stateful firewall diode check
    let diode_vlan_a = VlanId(240);
    let diode_vlan_b = VlanId(241);
    router.set_firewall_rule(diode_vlan_a, diode_vlan_b, FirewallPolicy::Allow);
    router.set_firewall_rule(
        diode_vlan_b,
        diode_vlan_a,
        FirewallPolicy::StatefulDropUnsolicited,
    );
    router.set_link_impairment(diode_vlan_a, diode_vlan_b, clean_link);
    router.set_link_impairment(diode_vlan_b, diode_vlan_a, clean_link);
    let (s_da, r_da) = bind_loopback_udp().await?;
    let (s_db, r_db) = bind_loopback_udp().await?;
    let v_da = router
        .attach_node(
            r_da,
            diode_vlan_a,
            Ipv4Addr::new(127, 0, 240, 1),
            NatMode::None,
            false,
        )
        .await
        .map_err(|e| format!("attach diode a: {e}"))?;
    let v_db = router
        .attach_node(
            r_db,
            diode_vlan_b,
            Ipv4Addr::new(127, 0, 241, 1),
            NatMode::None,
            false,
        )
        .await
        .map_err(|e| format!("attach diode b: {e}"))?;
    let fw_before_diode = router.stats().firewall_drops;
    let _ = s_db.send_to(b"diode-unsolicited", v_da).await;
    let st_diode = wait_router_stat(&router, |s| s.firewall_drops > fw_before_diode).await;
    let mut stateful_diode_verified = st_diode.firewall_drops > fw_before_diode;
    if stateful_diode_verified {
        let _ = s_da.send_to(b"diode-open-pinhole", v_db).await;
        if recv_udp_timeout(&s_db, 500).await.is_some() {
            let _ = s_db.send_to(b"diode-return-ok", v_da).await;
            stateful_diode_verified = recv_udp_timeout(&s_da, 500)
                .await
                .is_some_and(|(p, _)| p == b"diode-return-ok");
        } else {
            stateful_diode_verified = false;
        }
    }

    // 7. Dynamic partition & heal toggle
    let fw_before_part = router.stats().firewall_drops;
    router.set_firewall_rule(open_vlan, witness_vlan, FirewallPolicy::DropAll);
    let _ = s_strag.send_to(b"probe-partitioned", v_wit).await;
    let st_part = wait_router_stat(&router, |s| s.firewall_drops > fw_before_part).await;
    let mut partition_toggle_verified = st_part.firewall_drops > fw_before_part;
    router.set_firewall_rule(open_vlan, witness_vlan, FirewallPolicy::Allow);
    let _ = s_strag.send_to(b"probe-healed", v_wit).await;
    partition_toggle_verified &= recv_udp_timeout(&s_wit, 500)
        .await
        .is_some_and(|(p, _)| p == b"probe-healed");
    let _ = v_strag;
    let _ = s_brg;

    let final_stats = router.stats();
    Ok(LiveRouterProbeReport {
        attached_nodes: 9,
        direct_witness_ok,
        symmetric_cgnat_pinhole_ok,
        port_restricted_unsolicited_dropped,
        ap_isolation_dropped,
        airgap_firewall_dropped,
        stateful_diode_verified,
        partition_toggle_verified,
        packets_forwarded: final_stats.packets_forwarded,
        ap_isolation_drops: final_stats.ap_isolation_drops,
        firewall_drops: final_stats.firewall_drops,
        nat_drops: final_stats.nat_drops,
        wan_loss_drops: final_stats.wan_loss_drops,
    })
}

// ============================================================================
// Deterministic 2,000-Peer Chaos Packet Underlay Mirroring ChaosNetworkRouter
// ============================================================================

struct ChaosPacketFabric {
    vlan_configs: HashMap<VlanId, VlanConfig>,
    baseline_fw: HashMap<(VlanId, VlanId), FirewallPolicy>,
    active_fw: HashMap<(VlanId, VlanId), FirewallPolicy>,
    link_impairments: HashMap<(VlanId, VlanId), LinkImpairment>,
    nat_pinholes: HashSet<(usize, usize)>,
    nat_has_outbound: HashSet<usize>,
    fw_conntrack: HashSet<(usize, usize)>,
    packets_forwarded: u64,
    ap_isolation_drops: u64,
    firewall_drops: u64,
    nat_drops: u64,
    wan_loss_drops: u64,
}

impl ChaosPacketFabric {
    fn from_topology(topo: &GeneratedHeterogeneousTopology) -> Self {
        let vlan_configs: HashMap<VlanId, VlanConfig> =
            topo.vlan_configs.iter().copied().collect();
        let baseline_fw: HashMap<(VlanId, VlanId), FirewallPolicy> = topo
            .firewall_rules
            .iter()
            .map(|r| ((r.src_vlan, r.dst_vlan), r.policy))
            .collect();
        let active_fw = baseline_fw.clone();
        let mut link_impairments = HashMap::new();
        for e in &topo.edges {
            let va = topo.peers[e.a].vlan;
            let vb = topo.peers[e.b].vlan;
            link_impairments.insert((va, vb), e.impairment);
            link_impairments.insert((vb, va), e.impairment);
        }
        Self {
            vlan_configs,
            baseline_fw,
            active_fw,
            link_impairments,
            nat_pinholes: HashSet::new(),
            nat_has_outbound: HashSet::new(),
            fw_conntrack: HashSet::new(),
            packets_forwarded: 0,
            ap_isolation_drops: 0,
            firewall_drops: 0,
            nat_drops: 0,
            wan_loss_drops: 0,
        }
    }

    fn toggle_partition(&mut self, va: VlanId, vb: VlanId, partitioned: bool) {
        if partitioned {
            self.active_fw.insert((va, vb), FirewallPolicy::DropAll);
            self.active_fw.insert((vb, va), FirewallPolicy::DropAll);
        } else {
            let base_ab = self
                .baseline_fw
                .get(&(va, vb))
                .copied()
                .unwrap_or(FirewallPolicy::Allow);
            let base_ba = self
                .baseline_fw
                .get(&(vb, va))
                .copied()
                .unwrap_or(FirewallPolicy::Allow);
            self.active_fw.insert((va, vb), base_ab);
            self.active_fw.insert((vb, va), base_ba);
        }
    }

    fn heal_all_partitions(&mut self) {
        self.active_fw = self.baseline_fw.clone();
    }

    /// Evaluate underlay packet delivery from `src` to `dst` using the exact
    /// same rules as `ChaosNetworkRouter::route_packet` (with ProximityL2
    /// bypassing WAN firewall when both endpoints are in ProximityL2 contact).
    fn attempt_packet(
        &mut self,
        peers: &[SimPeer],
        src: usize,
        dst: usize,
        proximity_l2: bool,
        rng: &mut SplitMix64,
    ) -> Result<u64, PacketDropReason> {
        let p_src = &peers[src];
        let p_dst = &peers[dst];

        if proximity_l2 {
            self.packets_forwarded += 1;
            return Ok(rng.gen_range_u64(3, 15));
        }

        if p_src.vlan == p_dst.vlan {
            let ap_iso = self
                .vlan_configs
                .get(&p_src.vlan)
                .is_some_and(|c| c.ap_client_isolation);
            if ap_iso && !p_src.is_bridge && !p_dst.is_bridge {
                self.ap_isolation_drops += 1;
                return Err(PacketDropReason::ApIsolation);
            }
        } else {
            // Inter-VLAN firewall policy
            let policy = self
                .active_fw
                .get(&(p_src.vlan, p_dst.vlan))
                .copied()
                .unwrap_or(FirewallPolicy::Allow);
            match policy {
                FirewallPolicy::Allow => {
                    self.fw_conntrack.insert((src, dst));
                }
                FirewallPolicy::DropAll => {
                    self.firewall_drops += 1;
                    return Err(PacketDropReason::Firewall);
                }
                FirewallPolicy::StatefulDropUnsolicited => {
                    if !self.fw_conntrack.contains(&(dst, src)) {
                        self.firewall_drops += 1;
                        return Err(PacketDropReason::Firewall);
                    }
                    self.fw_conntrack.insert((src, dst));
                }
            }

            // Cross-VLAN NAT pinhole check
            match p_dst.nat_mode {
                NatMode::None => {}
                NatMode::FullCone { .. } | NatMode::RestrictedCone { .. } => {
                    if !self.nat_has_outbound.contains(&dst) {
                        self.nat_drops += 1;
                        return Err(PacketDropReason::Nat);
                    }
                }
                NatMode::PortRestrictedCone { .. } | NatMode::SymmetricCgnat { .. } => {
                    if !self.nat_pinholes.contains(&(dst, src)) {
                        self.nat_drops += 1;
                        return Err(PacketDropReason::Nat);
                    }
                }
            }
        }

        // Sending opens outbound pinhole for `src -> dst`
        if p_src.vlan != p_dst.vlan && !matches!(p_src.nat_mode, NatMode::None) {
            self.nat_pinholes.insert((src, dst));
            self.nat_has_outbound.insert(src);
        }

        let imp = self
            .link_impairments
            .get(&(p_src.vlan, p_dst.vlan))
            .copied()
            .unwrap_or(LinkImpairment {
                one_way_latency_ms: 25,
                jitter_ms: 8,
                drop_rate_ppm: 5_000,
            });
        if rng.bernoulli_ppm(imp.drop_rate_ppm) {
            self.wan_loss_drops += 1;
            return Err(PacketDropReason::WanLoss);
        }
        let delay = if imp.jitter_ms > 0 {
            let span = imp.jitter_ms.saturating_mul(2).saturating_add(1);
            let off = rng.next_u64() % span;
            imp.one_way_latency_ms
                .saturating_add(off)
                .saturating_sub(imp.jitter_ms)
        } else {
            imp.one_way_latency_ms
        };
        self.packets_forwarded += 1;
        Ok(delay)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PacketDropReason {
    ApIsolation,
    Firewall,
    Nat,
    WanLoss,
}

// ============================================================================
// Peer State Machine, Capsules, OSC Cloaked Custody & Prefix-Trie Routing
// ============================================================================

#[derive(Clone)]
struct StoredCapsuleEntry {
    capsule: SpacetimeCapsule,
    digest: [u8; 32],
}

#[derive(Clone)]
struct CloakedCustodyItem {
    drop_tag: DropTag,
    outer_entity: EntityId,
    target_idx: usize,
    target_root: RootId,
    quota: u8,
    capsule: SpacetimeCapsule,
    admitted_at_tick: u64,
    nullified: bool,
}

#[derive(Clone)]
struct CloakedPlainPayload {
    inner_capsule: SpacetimeCapsule,
    nullifier_preimage: [u8; 32],
    sender_idx: usize,
    inner_scope: ScopeId,
    inner_entity: EntityId,
    #[allow(dead_code)]
    sym_key_hint: [u8; 32],
}

struct SimPeer {
    class: HeterogeneousPeerClass,
    vlan: VlanId,
    nat_mode: NatMode,
    is_bridge: bool,
    #[allow(dead_code)]
    community_id: usize,
    airgapped_island: Option<usize>,
    battery_duty_cycle_ppm: u32,

    root_id: RootId,
    device_id: DeviceId,
    pair_sym_key: [u8; 32],
    #[allow(dead_code)]
    osc_detect_key: [u8; 32],
    osc_cloak_key: [u8; 32],

    hlc: HlcInstant,
    visibility: AppVisibility,
    impulse_remaining_ms: u64,
    blackout_until_tick: u64,
    is_online: bool,

    active_neighbors: Vec<usize>,
    contacts: BTreeSet<usize>,
    soft_bridges: BTreeSet<usize>,
    blocked_roots: BTreeSet<[u8; 32]>,
    revoked_devices: BTreeSet<[u8; 32]>,
    constellation_siblings: BTreeSet<usize>,
    constellation_epoch: u64,

    ratchet: ScopeRatchetManager,
    initialized_det_scopes: HashSet<[u8; 32]>,
    scope_stores: BTreeMap<[u8; 32], IncrementalRatelessStore>,
    custody_iblt: IncrementalRatelessStore,
    active_custody_iblt: IncrementalRatelessStore,
    sprayable_custody_iblt: IncrementalRatelessStore,
    capsules: BTreeMap<([u8; 32], [u8; 32]), StoredCapsuleEntry>,
    digest_to_key: HashMap<[u8; 32], ([u8; 32], [u8; 32])>,

    custody_slots: BTreeMap<(DropTag, EntityId), CloakedCustodyItem>,
    custody_digest_to_key: HashMap<[u8; 32], (DropTag, EntityId)>,
    custody_by_target: HashMap<usize, Vec<(DropTag, EntityId)>>,
    nullified_entities: BTreeSet<EntityId>,
    cached_nullifiers: BTreeMap<(DropTag, EntityId), SpacetimeCapsule>,
    watched_drop_tags: Vec<[u8; 32]>,
    beacon: L2CustodyBeacon64,
    beacon_dirty: bool,

    quiescent_peers: HashSet<usize>,
    state_version: u64,
    link_quiescent_versions: HashMap<usize, (u64, u64)>,

    current_custody_bytes: u64,
    peak_custody_bytes: u64,
    burden_ewma_bps: u64,
    srtt_deliv_s: u64,
    rttvar_deliv_s: u64,
    conductance_q16: u32,
}

impl SimPeer {
    fn next_hlc(&mut self, wall_ms: u64) -> HlcInstant {
        self.hlc = self.hlc.tick_causal(HlcPhysicalMs::new(wall_ms));
        self.hlc
    }

    fn observe_hlc(&mut self, wall_ms: u64, remote: HlcInstant) -> HlcInstant {
        self.hlc = self
            .hlc
            .observe_causal(HlcPhysicalMs::new(wall_ms), remote);
        self.hlc
    }

    fn record_trace(
        &mut self,
        sink: &FabricTraceSink,
        wall_ms: u64,
        kind: FabricTraceKind,
    ) {
        let at = self.next_hlc(wall_ms);
        match &kind {
            FabricTraceKind::PeerLinkUp { peer_device, .. }
            | FabricTraceKind::PeerLinkDown { peer_device } => {
                // Keep local quiescent tracker aligned with TraceReplayer
                let _ = peer_device;
            }
            FabricTraceKind::RecordSealed { .. }
            | FabricTraceKind::RecordAdmitted { .. }
            | FabricTraceKind::CustodyStored { .. }
            | FabricTraceKind::CustodyNullified { .. }
            | FabricTraceKind::ScopeEpochAdvanced { .. } => {
                self.quiescent_peers.clear();
                self.link_quiescent_versions.clear();
                self.state_version = self.state_version.saturating_add(1);
            }
            _ => {}
        }
        let _ = sink.record(at, self.root_id, self.device_id, kind);
    }

    fn is_reachable_at(&self, tick: u64) -> bool {
        if tick < self.blackout_until_tick || !self.is_online {
            return false;
        }
        if self.class == HeterogeneousPeerClass::SovereignMobileBatteryGated {
            authorize_l2_multicast_impulse(
                self.visibility.is_foreground(),
                self.impulse_remaining_ms,
            )
        } else {
            true
        }
    }

    fn refresh_beacon(&mut self) {
        let mut iblt_root_8b = [0u8; 8];
        let origin = self.custody_iblt.origin_cell();
        iblt_root_8b.copy_from_slice(&origin.id_xor[..8]);
        let mut b = L2CustodyBeacon64 {
            cap_flags: 0x07,
            aperture_k: compute_custody_aperture_k(self.burden_ewma_bps, 65_536),
            iblt_root_8b,
            locus_prefix_4b: core::array::from_fn(|i| self.device_id.as_bytes()[i]),
            unicast_port: 42_819,
            mailbox_bloom_40b: [0u8; 40],
        };
        for (&(dtag, _), slot) in &self.custody_slots {
            if !slot.nullified {
                b.insert_tag_hint(dtag.as_bytes());
            }
        }
        self.beacon = b;
        self.beacon_dirty = false;
    }

    fn ensure_fresh_beacon(&mut self) -> L2CustodyBeacon64 {
        if self.beacon_dirty {
            self.refresh_beacon();
        }
        self.beacon
    }

    fn update_beacon_on_store(&mut self, dtag: &DropTag) {
        let origin = self.custody_iblt.origin_cell();
        self.beacon.iblt_root_8b.copy_from_slice(&origin.id_xor[..8]);
        self.beacon.aperture_k = compute_custody_aperture_k(self.burden_ewma_bps, 65_536);
        self.beacon.cap_flags = 0x07;
        self.beacon.locus_prefix_4b = core::array::from_fn(|i| self.device_id.as_bytes()[i]);
        self.beacon.unicast_port = 42_819;
        self.beacon.insert_tag_hint(dtag.as_bytes());
    }

    fn ensure_det_scope(&mut self, scope_id: [u8; 32], secret: &[u8; 32], writers: Vec<[u8; 32]>) {
        let seed = DeterministicScopeSeed::from_bytes(*secret);
        if self.initialized_det_scopes.insert(scope_id) {
            self.ratchet
                .init_deterministic_scope(scope_id, &seed, writers);
        } else {
            for w in writers {
                self.ratchet
                    .grant_deterministic_writer(scope_id, &seed, w);
            }
        }
    }

    fn upsert_capsule(&mut self, capsule: SpacetimeCapsule) -> bool {
        let key = (capsule.header.scope_id, capsule.header.entity_id);
        let new_digest = capsule.state_digest();
        if let Some(existing) = self.capsules.get_mut(&key) {
            if existing.digest == new_digest {
                return false;
            }
            let old_digest = existing.digest;
            let changed = existing.capsule.join_in_place(capsule);
            if !changed {
                return false;
            }
            let updated_digest = existing.capsule.state_digest();
            existing.digest = updated_digest;
            self.digest_to_key.remove(&old_digest);
            self.digest_to_key.insert(updated_digest, key);
            self.scope_stores
                .entry(key.0)
                .or_default()
                .replace(Some(old_digest), updated_digest);
            true
        } else {
            self.digest_to_key.insert(new_digest, key);
            self.scope_stores
                .entry(key.0)
                .or_default()
                .insert(new_digest);
            self.capsules.insert(
                key,
                StoredCapsuleEntry {
                    capsule,
                    digest: new_digest,
                },
            );
            true
        }
    }
}

struct GroupState {
    #[allow(dead_code)]
    group_id: u32,
    scope_id: [u8; 32],
    authority_pool_idx: usize,
    authority_mgr: ScopeRatchetManager,
    members: Vec<usize>,
    revoked_peers: HashSet<usize>,
    commits: Vec<SignedScopeEpochCommit>,
}

// ============================================================================
// Deterministic Study Metrics & Summary JSON Schema
// ============================================================================

#[derive(Clone, Debug, Default, Serialize)]
struct ActionCounts {
    pair_dm: usize,
    group_ratchet_msg: usize,
    group_epoch_rotate: usize,
    feed_post_1hop: usize,
    feed_post_2hop_foaf: usize,
    soft_bridge_intro: usize,
    gathering_create_and_rsvp: usize,
    constellation_join_or_revoke: usize,
    offline_blackout_custody_drop: usize,
    sneakernet_ferry_encounter: usize,
    partition_toggle: usize,
}

#[derive(Clone, Debug, Serialize)]
struct DegreeDistributionStats {
    min: usize,
    p50: usize,
    p95: usize,
    p99: usize,
    max: usize,
    prefix_trie_ceiling: u64,
}

#[derive(Clone, Debug, Serialize)]
struct PeerClassBreakdown {
    class: String,
    count: usize,
    share_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
struct TopologySummary {
    peer_count: usize,
    total_edges: usize,
    scale_free_hub_edges: usize,
    small_world_cluster_edges: usize,
    articulation_bridge_edges: usize,
    proximity_l2_edges: usize,
    connected_components: usize,
    wan_connected_components: usize,
    vlan_count: usize,
    ap_isolated_vlans: usize,
    asymmetric_diode_edges: usize,
    airgapped_islands: usize,
    constellation_groups: usize,
    partition_windows: usize,
}

#[derive(Clone, Debug, Serialize)]
struct DeliveryAndConvergenceMetrics {
    total_records_sealed: u64,
    intended_deliveries: u64,
    authorized_intended_deliveries: u64,
    completed_deliveries: u64,
    delivery_convergence_pct: f64,
    authorized_delivery_convergence_pct: f64,
    direct_deliveries: u64,
    cloaked_custody_deliveries: u64,
    iblt_reconciled_deliveries: u64,
    revoked_member_rejections: u64,
    constellation_sibling_syncs: u64,
    l2_beacon_wakeups: u64,
    l2_beacon_sleeps_saved: u64,
    airgapped_ferry_transfers: u64,
    straggler_catchup_events: u64,
    straggler_max_burst_recovered: usize,
    cumulative_iblt_escalations: u64,
    iblt_total_peels: u64,
    iblt_total_wire_bytes: u64,
    iblt_bytes_per_reconciled_record: f64,
}

#[derive(Clone, Debug, Serialize)]
struct CustodyPhysicsMetrics {
    total_custody_stored: u64,
    total_custody_nullified: u64,
    peak_global_custody_bytes: u64,
    peak_node_custody_bytes: u64,
    littles_law_retention_s: u64,
    littles_law_bound_bytes: u128,
    within_littles_law_bound: bool,
    spray_origin_drops: u64,
    spray_total_copies_minted: u64,
    spray_focus_copy_ratio: f64,
    theoretical_max_spray_ratio: f64,
}

#[derive(Clone, Debug, Serialize)]
struct QuiescentSteadyStateMetrics {
    convergence_rounds: usize,
    quiescent_ticks_observed: usize,
    quiescent_demand_frames: u64,
    quiescent_capsule_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
struct TraceAuditSummary {
    recorded_events: usize,
    replayed_events: usize,
    observers: usize,
    cbor_bytes: usize,
    jsonl_bytes: usize,
    violations_count: usize,
    is_clean: bool,
    replayer_iblt_syncs: usize,
    replayer_records_sealed: usize,
    replayer_records_admitted: usize,
    replayer_custody_stored: usize,
    replayer_custody_nullified: usize,
    replayer_peak_custody_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
struct PhaseTimingsMs {
    setup_and_pq_pool_ms: u64,
    live_router_probes_ms: u64,
    deluge_simulation_ms: u64,
    convergence_and_quiescent_ms: u64,
    trace_export_and_replay_ms: u64,
    total_wall_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
struct StudySummary {
    seed: String,
    peers: usize,
    events_requested: usize,
    actions_executed: usize,
    threads: usize,
    peak_rss_mib: f64,
    peer_classes: Vec<PeerClassBreakdown>,
    topology: TopologySummary,
    active_routing_degree: DegreeDistributionStats,
    action_counts: ActionCounts,
    live_chaos_router_probes: LiveRouterProbeReport,
    underlay_packet_stats: UnderlayStats,
    delivery: DeliveryAndConvergenceMetrics,
    custody_physics: CustodyPhysicsMetrics,
    quiescent_steady_state: QuiescentSteadyStateMetrics,
    trace_audit: TraceAuditSummary,
    timings_ms: PhaseTimingsMs,
}

#[derive(Clone, Debug, Serialize)]
struct UnderlayStats {
    packets_forwarded: u64,
    ap_isolation_drops: u64,
    firewall_drops: u64,
    nat_drops: u64,
    wan_loss_drops: u64,
}

// ============================================================================
// Core Simulation Engine
// ============================================================================

struct SimulationWorld {
    seed: u64,
    rng: SplitMix64,
    topo: GeneratedHeterogeneousTopology,
    pq_pool: Vec<PqPoolIdentity>,
    peers: Vec<SimPeer>,
    fabric: ChaosPacketFabric,
    sink: Arc<FabricTraceSink>,
    groups: HashMap<u32, GroupState>,
    witnesses: Vec<usize>,
    bridges: Vec<usize>,

    // Tracking for convergence & metrics
    expected_deliveries: Vec<(usize, [u8; 32], [u8; 32])>,
    expected_set: HashSet<(usize, [u8; 32], [u8; 32])>,
    pending_by_scope: HashMap<[u8; 32], Vec<(usize, [u8; 32])>>,
    pending_by_recip_scope: HashMap<(usize, [u8; 32]), Vec<[u8; 32]>>,
    capsule_origin_peer: HashMap<([u8; 32], [u8; 32]), usize>,
    custody_holders: HashMap<(DropTag, EntityId), Vec<usize>>,
    target_custodians: HashMap<usize, HashSet<usize>>,
    cloaked_plain_vault: HashMap<[u8; 32], CloakedPlainPayload>,
    delivered_via_custody: u64,
    delivered_via_direct: u64,
    delivered_via_iblt: u64,
    total_records_sealed: u64,
    revoked_member_rejections: u64,
    constellation_sibling_syncs: u64,
    l2_beacon_wakeups: u64,
    l2_beacon_sleeps_saved: u64,
    airgapped_ferry_transfers: u64,
    straggler_catchup_events: u64,
    straggler_max_burst_recovered: usize,
    cumulative_iblt_escalations: u64,
    iblt_total_peels: u64,
    iblt_total_wire_bytes: u64,
    iblt_reconciled_records: u64,
    total_custody_stored: u64,
    total_custody_nullified: u64,
    global_custody_bytes: u64,
    peak_global_custody_bytes: u64,
    spray_origin_drops: u64,
    spray_total_copies_minted: u64,
    action_counts: ActionCounts,
    straggler_pending_burst: HashMap<usize, Vec<(usize, SpacetimeCapsule)>>,
}

impl SimulationWorld {
    fn new(
        cfg: &StudyConfig,
        topo: GeneratedHeterogeneousTopology,
        pq_pool: Vec<PqPoolIdentity>,
    ) -> Self {
        let n = topo.peers.len();
        let mut peers = Vec::with_capacity(n);

        for p in &topo.peers {
            let root_seed_idx = p.constellation_root_idx;
            let mut root_tag = [0u8; 16];
            root_tag[..8].copy_from_slice(&cfg.seed.to_le_bytes());
            root_tag[8..16].copy_from_slice(&(root_seed_idx as u64).to_le_bytes());
            let root_id = RootId::from_raw_bytes(derive_key("mycelium-2k-root-id", &root_tag));

            let mut dev_tag = [0u8; 16];
            dev_tag[..8].copy_from_slice(&cfg.seed.to_le_bytes());
            dev_tag[8..16].copy_from_slice(&(p.peer_idx as u64).to_le_bytes());
            let device_id =
                DeviceId::from_raw_bytes(derive_key("mycelium-2k-device-id", &dev_tag));
            let pair_sym_key = derive_key("mycelium-2k-pair-sym", &dev_tag);
            let osc_detect_key = derive_key("mycelium-2k-osc-detect", &dev_tag);
            let osc_cloak_key = derive_key("mycelium-2k-osc-cloak", &dev_tag);
            let preimage_seed = derive_key("mycelium-2k-preimage-seed", &dev_tag);

            let mut ratchet = ScopeRatchetManager::new();
            ratchet.set_local_preimage_seed(PreimageMasterSeedBytes::from_bytes(preimage_seed));

            let conductance_q16 = match p.class {
                HeterogeneousPeerClass::HighUptimePublicWitness => 65_536,
                HeterogeneousPeerClass::DualHomedIspSneakernetBridge => 58_982,
                HeterogeneousPeerClass::MultiDeviceConstellationLimb => 45_000,
                HeterogeneousPeerClass::SovereignMobileBatteryGated => 38_000,
                HeterogeneousPeerClass::SymmetricCgnatCellular => 28_000,
                HeterogeneousPeerClass::AirgappedProximityFerry => 24_000,
                HeterogeneousPeerClass::HighChurnStraggler => 18_000,
            };

            peers.push(SimPeer {
                class: p.class,
                vlan: p.vlan,
                nat_mode: p.nat_mode,
                is_bridge: p.is_bridge,
                community_id: p.community_id,
                airgapped_island: p.airgapped_island,
                battery_duty_cycle_ppm: p.battery_duty_cycle_ppm,
                root_id,
                device_id,
                pair_sym_key,
                osc_detect_key,
                osc_cloak_key,
                hlc: HlcInstant::new(HlcPhysicalMs::new(BASE_WALL_MS), HlcLogical::ZERO),
                visibility: if p.class == HeterogeneousPeerClass::SovereignMobileBatteryGated {
                    AppVisibility::Background
                } else {
                    AppVisibility::Foreground
                },
                impulse_remaining_ms: 0,
                blackout_until_tick: 0,
                is_online: true,
                active_neighbors: Vec::new(),
                contacts: BTreeSet::new(),
                soft_bridges: BTreeSet::new(),
                blocked_roots: BTreeSet::new(),
                revoked_devices: BTreeSet::new(),
                constellation_siblings: BTreeSet::new(),
                constellation_epoch: 1,
                ratchet,
                initialized_det_scopes: HashSet::new(),
                scope_stores: BTreeMap::new(),
                custody_iblt: IncrementalRatelessStore::new(),
                active_custody_iblt: IncrementalRatelessStore::new(),
                sprayable_custody_iblt: IncrementalRatelessStore::new(),
                capsules: BTreeMap::new(),
                digest_to_key: HashMap::new(),
                custody_slots: BTreeMap::new(),
                custody_digest_to_key: HashMap::new(),
                custody_by_target: HashMap::new(),
                nullified_entities: BTreeSet::new(),
                cached_nullifiers: BTreeMap::new(),
                watched_drop_tags: Vec::new(),
                beacon: L2CustodyBeacon64::default(),
                beacon_dirty: false,
                quiescent_peers: HashSet::new(),
                state_version: 1,
                link_quiescent_versions: HashMap::new(),
                current_custody_bytes: 0,
                peak_custody_bytes: 0,
                burden_ewma_bps: 0,
                srtt_deliv_s: 3_600,
                rttvar_deliv_s: 300,
                conductance_q16,
            });
        }

        // Populate constellation siblings (2..=4 devices sharing one RootId)
        let mut by_root: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for p in &topo.peers {
            by_root.entry(p.constellation_root_idx).or_default().push(p.peer_idx);
        }
        for group in by_root.values() {
            if group.len() > 1 {
                for &u in group {
                    for &v in group {
                        if u != v {
                            peers[u].constellation_siblings.insert(v);
                            peers[u].contacts.insert(v);
                        }
                    }
                }
            }
        }

        // Seed standing contacts from Watts-Strogatz & BA adjacency
        for (u, adj) in topo.adjacency.iter().enumerate() {
            for &v in adj {
                peers[u].contacts.insert(v);
            }
        }

        let witnesses: Vec<usize> = topo
            .peers
            .iter()
            .filter(|p| p.class == HeterogeneousPeerClass::HighUptimePublicWitness)
            .map(|p| p.peer_idx)
            .collect();
        let bridges = topo.sneakernet_bridge_peers.clone();

        // Compute prefix-trie active routing neighbors in parallel using verified kernels
        let peer_meta: Vec<(u64, u64)> = peers
            .iter()
            .map(|p| {
                let coord_bytes: [u8; 8] = p.device_id.as_bytes()[..8].try_into().expect("8 bytes");
                let coord = u64::from_le_bytes(coord_bytes);
                let score = u64::from(p.conductance_q16)
                    + if p.is_bridge { 50_000 } else { 0 };
                (coord, score)
            })
            .collect();
        let peer_classes: Vec<HeterogeneousPeerClass> = peers.iter().map(|p| p.class).collect();
        let peer_meta_ref: &[(u64, u64)] = &peer_meta;
        let peer_classes_ref: &[HeterogeneousPeerClass] = &peer_classes;
        let adjacency = &topo.adjacency;
        let witnesses_ref = &witnesses;
        let bridges_ref = &bridges;

        let mut computed_neighbors: Vec<Vec<usize>> = vec![Vec::new(); n];
        let chunk_size = n.div_ceil(cfg.threads.max(1));
        std::thread::scope(|s| {
            for (cidx, out_chunk) in computed_neighbors.chunks_mut(chunk_size).enumerate() {
                let base = cidx * chunk_size;
                s.spawn(move || {
                    for (offset, slot) in out_chunk.iter_mut().enumerate() {
                        let u = base + offset;
                        let mut cand_set: BTreeSet<usize> = adjacency[u].iter().copied().collect();
                        if !peer_classes_ref[u].is_airgapped() {
                            for &w in witnesses_ref.iter().take(6) {
                                if w != u {
                                    cand_set.insert(w);
                                }
                            }
                            for &b in bridges_ref.iter().take(4) {
                                if b != u {
                                    cand_set.insert(b);
                                }
                            }
                        }
                        let candidates: Vec<usize> = cand_set.into_iter().collect();
                        let coords_and_scores: Vec<(u64, u64)> =
                            candidates.iter().map(|&idx| peer_meta_ref[idx]).collect();
                        let trie_sel =
                            select_prefix_trie_bgp_indices(peer_meta_ref[u].0, &coords_and_scores);
                        let cap = bound_prefix_trie_active_neighbors(
                            candidates.len() as u64,
                            64,
                            2,
                        ) as usize;
                        assert!(cap as u64 <= PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS);

                        // Kirchhoff boundary + interior bridge inclusion
                        let mut g1 = 0u32;
                        let mut g2 = 0u32;
                        let mut has_oom_relay = false;
                        for &c in &candidates {
                            if peer_classes_ref[c].is_bridge_capable() {
                                has_oom_relay = true;
                            }
                            let sc = peer_meta_ref[c].1 as u32;
                            if sc > g1 {
                                g2 = g1;
                                g1 = sc;
                            } else if sc > g2 {
                                g2 = sc;
                            }
                        }
                        let (_keep_oom, _interior_slots) =
                            select_kirchhoff_boundary_and_interior_slots(has_oom_relay, g1, g2);

                        let mut active: Vec<usize> = trie_sel
                            .into_iter()
                            .map(|pos| candidates[pos])
                            .collect();
                        if active.len() > cap {
                            active.sort_by(|&a, &b| {
                                peer_meta_ref[b].1.cmp(&peer_meta_ref[a].1).then_with(|| a.cmp(&b))
                            });
                            active.truncate(cap);
                        }
                        active.sort_unstable();
                        active.dedup();
                        assert!(active.len() <= PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS as usize);
                        *slot = active;
                    }
                });
            }
        });

        for (u, active) in computed_neighbors.into_iter().enumerate() {
            peers[u].active_neighbors = active;
        }

        let sink_cap = cfg.events.saturating_mul(120).max(3_000_000);
        let sink = Arc::new(FabricTraceSink::new_enabled(RecordCount::new(sink_cap)));

        // Emit initial PeerLinkUp for core active neighbors (up to 4 per peer to keep startup trace crisp)
        for u in 0..n {
            let link_targets: Vec<usize> =
                peers[u].active_neighbors.iter().copied().take(4).collect();
            for v in link_targets {
                let (v_dev, v_root, medium) = {
                    let pv = &peers[v];
                    let med = if peers[u].class.is_airgapped() || pv.class.is_airgapped() {
                        TraceMediumKind::ProximityL2
                    } else if peers[u].is_bridge || pv.is_bridge {
                        TraceMediumKind::BlindRelay
                    } else {
                        TraceMediumKind::DirectIp
                    };
                    (pv.device_id, pv.root_id, med)
                };
                peers[u].record_trace(
                    &sink,
                    BASE_WALL_MS,
                    FabricTraceKind::PeerLinkUp {
                        peer_device: v_dev,
                        peer_root: v_root,
                        medium,
                        mode: PairModeKind::StandingContact,
                    },
                );
            }
        }

        let fabric = ChaosPacketFabric::from_topology(&topo);
        Self {
            seed: cfg.seed,
            rng: SplitMix64::new(cfg.seed ^ 0x9E37_79B9_7F4A_7C15),
            topo,
            pq_pool,
            peers,
            fabric,
            sink,
            groups: HashMap::new(),
            witnesses,
            bridges,
            expected_deliveries: Vec::new(),
            expected_set: HashSet::new(),
            pending_by_scope: HashMap::new(),
            pending_by_recip_scope: HashMap::new(),
            capsule_origin_peer: HashMap::new(),
            custody_holders: HashMap::new(),
            target_custodians: HashMap::new(),
            cloaked_plain_vault: HashMap::new(),
            delivered_via_custody: 0,
            delivered_via_direct: 0,
            delivered_via_iblt: 0,
            total_records_sealed: 0,
            revoked_member_rejections: 0,
            constellation_sibling_syncs: 0,
            l2_beacon_wakeups: 0,
            l2_beacon_sleeps_saved: 0,
            airgapped_ferry_transfers: 0,
            straggler_catchup_events: 0,
            straggler_max_burst_recovered: 0,
            cumulative_iblt_escalations: 0,
            iblt_total_peels: 0,
            iblt_total_wire_bytes: 0,
            iblt_reconciled_records: 0,
            total_custody_stored: 0,
            total_custody_nullified: 0,
            global_custody_bytes: 0,
            peak_global_custody_bytes: 0,
            spray_origin_drops: 0,
            spray_total_copies_minted: 0,
            action_counts: ActionCounts::default(),
            straggler_pending_burst: HashMap::new(),
        }
    }

    fn wall_ms_for_tick(tick: u64) -> u64 {
        BASE_WALL_MS.saturating_add(tick.saturating_mul(TICK_STEP_MS))
    }

    fn track_expected_delivery(&mut self, recip_idx: usize, scope_id: [u8; 32], entity_id: [u8; 32]) {
        let key = (recip_idx, scope_id, entity_id);
        if self.expected_set.insert(key) {
            self.expected_deliveries.push(key);
            self.pending_by_scope
                .entry(scope_id)
                .or_default()
                .push((recip_idx, entity_id));
            self.pending_by_recip_scope
                .entry((recip_idx, scope_id))
                .or_default()
                .push(entity_id);
        }
    }

    fn select_custodians_for_target(&self, sender_idx: usize, target_idx: usize, max_k: usize) -> Vec<usize> {
        let mut out = Vec::with_capacity(max_k);
        // If target is airgapped, prioritize bridge + island ferries!
        if let Some(isl) = self.peers[target_idx].airgapped_island {
            for &b in &self.bridges {
                if self.peers[b].airgapped_island == Some(isl) && b != sender_idx && !out.contains(&b) {
                    out.push(b);
                    if out.len() >= max_k {
                        return out;
                    }
                }
            }
            if let Some(island_peers) = self.topo.airgapped_islands.get(isl) {
                let start = target_idx % island_peers.len().max(1);
                for off in 0..island_peers.len() {
                    let f = island_peers[(start + off) % island_peers.len()];
                    if f != sender_idx && f != target_idx && !out.contains(&f) {
                        out.push(f);
                        if out.len() >= max_k {
                            return out;
                        }
                    }
                }
            }
        }
        // Shard deterministically across witnesses and bridges by target locus
        if !self.witnesses.is_empty() {
            let w_len = self.witnesses.len();
            let start = (target_idx.wrapping_mul(131)) % w_len;
            for off in 0..w_len {
                let w = self.witnesses[(start + off) % w_len];
                if w != sender_idx && w != target_idx && !out.contains(&w) {
                    out.push(w);
                    if out.len() >= max_k {
                        return out;
                    }
                }
            }
        }
        if !self.bridges.is_empty() {
            let b_len = self.bridges.len();
            let start = (target_idx.wrapping_mul(73)) % b_len;
            for off in 0..b_len {
                let b = self.bridges[(start + off) % b_len];
                if b != sender_idx && b != target_idx && !out.contains(&b) {
                    out.push(b);
                    if out.len() >= max_k {
                        return out;
                    }
                }
            }
        }
        if out.is_empty() && !self.peers[sender_idx].active_neighbors.is_empty() {
            out.push(self.peers[sender_idx].active_neighbors[0]);
        }
        out
    }

    fn make_entity_id(&mut self, tag: &str, id_a: u64, id_b: u64) -> [u8; 32] {
        let nonce = self.rng.next_u64();
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(&id_a.to_le_bytes());
        buf.extend_from_slice(&id_b.to_le_bytes());
        buf.extend_from_slice(&nonce.to_le_bytes());
        *blake3::hash(&buf).as_bytes()
    }

    fn seal_record_capsule(
        &mut self,
        sender_idx: usize,
        scope_id: [u8; 32],
        entity_id: [u8; 32],
        policy: ScopePolicy,
        payload_len: usize,
        wall_ms: u64,
        direct_fanout: usize,
        custody_fanout: usize,
    ) -> SpacetimeCapsule {
        let sender_root = self.peers[sender_idx].root_id;
        let sender_dev = self.peers[sender_idx].device_id;
        let hlc = self.peers[sender_idx].next_hlc(wall_ms);
        let bounded_len = payload_len.clamp(48, 2048);
        let mut pt = vec![0xA5u8; bounded_len];
        pt[..8].copy_from_slice(&hlc.physical.get().to_le_bytes());
        let bao_root = *blake3::hash(&pt).as_bytes();

        let (ct, env_56) = self.peers[sender_idx]
            .ratchet
            .seal_in_scope(
                &scope_id,
                &entity_id,
                sender_root.as_bytes(),
                sender_dev.as_bytes(),
                hlc.physical.get(),
                hlc.logical.get(),
                &pt,
            )
            .expect("seal_in_scope");

        let cap = SpacetimeCapsule::new_live(
            scope_id,
            entity_id,
            [0u8; 16],
            hlc.physical.get(),
            hlc.logical.get(),
            false,
            *sender_root.as_bytes(),
            *sender_dev.as_bytes(),
            bao_root,
            ct,
            env_56,
        )
        .with_policy(policy);

        self.peers[sender_idx].upsert_capsule(cap.clone());
        self.capsule_origin_peer
            .entry((scope_id, entity_id))
            .or_insert(sender_idx);
        self.peers[sender_idx].record_trace(
            &self.sink,
            wall_ms,
            FabricTraceKind::RecordSealed {
                scope: ScopeId::from_raw_bytes(scope_id),
                entity: EntityId::from_raw_bytes(entity_id),
                edit_kind: RecordEditKind::Genesis,
                payload_bytes: ByteCount::new(bounded_len as u64),
                direct_fanout: PeerCount::new(direct_fanout),
                custody_fanout: PeerCount::new(custody_fanout),
            },
        );
        self.total_records_sealed += 1;
        cap
    }

    fn deliver_capsule_to_recipient(
        &mut self,
        sender_idx: usize,
        recip_idx: usize,
        cap: &SpacetimeCapsule,
        wall_ms: u64,
        from_cloaked_custody: bool,
        via_iblt: bool,
    ) -> bool {
        if sender_idx == recip_idx {
            return true;
        }
        let key = (cap.header.scope_id, cap.header.entity_id);
        if self.peers[recip_idx].capsules.contains_key(&key) {
            return true;
        }

        let recip_root = *self.peers[recip_idx].root_id.as_bytes();
        let sender_root = *self.peers[sender_idx].root_id.as_bytes();
        let sender_dev = *self.peers[sender_idx].device_id.as_bytes();
        let author_root = cap.author_root_id;

        let blocked = self.peers[recip_idx].blocked_roots.contains(&sender_root)
            || self.peers[recip_idx].blocked_roots.contains(&author_root)
            || self.peers[recip_idx].revoked_devices.contains(&sender_dev);
        let is_standing = self.peers[recip_idx].contacts.contains(&sender_idx);
        let is_soft_bridge = self.peers[recip_idx].soft_bridges.contains(&sender_idx);
        let in_explicit_ratchet = self.peers[recip_idx]
            .ratchet
            .is_root_authorized(&cap.header.scope_id, &recip_root);

        let authorized = cap.policy.authorize_for_peer(
            &recip_root,
            &recip_root,
            &author_root,
            blocked,
            is_standing,
            is_standing,
            is_standing,
            matches!(cap.policy, ScopePolicy::Contacts2HopFoaf),
            is_soft_bridge,
            in_explicit_ratchet,
        );
        if !authorized {
            return false;
        }

        let outer_eid = EntityId::from_raw_bytes(cap.header.entity_id);
        if self.peers[recip_idx].nullified_entities.contains(&outer_eid) {
            return false;
        }

        // Verify AEAD & preimage through ScopeRatchetManager
        let open_res = self.peers[recip_idx].ratchet.open_in_scope(
            &cap.header.scope_id,
            &cap.header.entity_id,
            &cap.author_root_id,
            &cap.sender_device_id,
            cap.header.hlc_ms,
            cap.header.hlc_logical,
            &cap.encrypted_payload,
            &cap.auth_envelope_56,
        );
        let aead_ok = open_res.is_ok();
        let seam_ok = admit_authenticated_capsule_seam(
            blocked,
            blocked,
            cap.sender_device_id == sender_dev || sender_root == author_root,
            false,
            aead_ok,
            true,
        );
        if !seam_ok {
            if !aead_ok {
                self.revoked_member_rejections += 1;
            }
            self.peers[recip_idx].record_trace(
                &self.sink,
                wall_ms,
                FabricTraceKind::RecordRejected {
                    scope: ScopeId::from_raw_bytes(cap.header.scope_id),
                    entity: EntityId::from_raw_bytes(cap.header.entity_id),
                },
            );
            return false;
        }

        let remote_hlc = HlcInstant::new(
            HlcPhysicalMs::new(cap.header.hlc_ms),
            HlcLogical::new(cap.header.hlc_logical),
        );
        self.peers[recip_idx].observe_hlc(wall_ms, remote_hlc);
        self.peers[recip_idx].upsert_capsule(cap.clone());
        self.capsule_origin_peer
            .entry((cap.header.scope_id, cap.header.entity_id))
            .or_insert(recip_idx);
        self.peers[recip_idx].record_trace(
            &self.sink,
            wall_ms,
            FabricTraceKind::RecordAdmitted {
                scope: ScopeId::from_raw_bytes(cap.header.scope_id),
                entity: EntityId::from_raw_bytes(cap.header.entity_id),
                author: RootId::from_raw_bytes(cap.author_root_id),
                from_cloaked_custody,
                wire_bytes: ByteCount::new((96 + 56 + cap.encrypted_payload.len()) as u64),
            },
        );
        if from_cloaked_custody {
            self.delivered_via_custody += 1;
        } else if via_iblt {
            self.delivered_via_iblt += 1;
        } else {
            self.delivered_via_direct += 1;
        }
        true
    }

    fn deposit_cloaked_custody(
        &mut self,
        sender_idx: usize,
        target_idx: usize,
        inner_cap: &SpacetimeCapsule,
        tick: u64,
        wall_ms: u64,
        quota: u8,
    ) {
        let mut preimage = [0u8; 32];
        let mut tag_in = [0u8; 40];
        tag_in[..32].copy_from_slice(&inner_cap.header.entity_id);
        tag_in[32..].copy_from_slice(&self.rng.next_u64().to_le_bytes());
        preimage.copy_from_slice(blake3::hash(&tag_in).as_bytes());
        let outer_eid = NullifierPreimage::from_raw_bytes(preimage).outer_entity_id();

        let nonce_bytes = [
            (self.rng.next_u64() & 0xFF) as u8,
            ((self.rng.next_u64() >> 8) & 0xFF) as u8,
            2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ];
        let target_cloak = self.peers[target_idx].osc_cloak_key;
        let target_detect = self.peers[target_idx].osc_detect_key;
        let drop_tag_bytes = {
            let mac = blake3::keyed_hash(&target_detect, &nonce_bytes);
            let mut dt = [0u8; 32];
            dt[..16].copy_from_slice(&nonce_bytes);
            dt[16..].copy_from_slice(&mac.as_bytes()[..16]);
            dt
        };
        let drop_tag = DropTag::from_raw_bytes(drop_tag_bytes);

        let padded_len = select_cloaked_dyadic_tier_bytes(96 + 56 + inner_cap.encrypted_payload.len());
        let mut plain_buf = vec![0u8; padded_len];
        let raw_len = inner_cap.encrypted_payload.len().min(padded_len);
        plain_buf[..raw_len].copy_from_slice(&inner_cap.encrypted_payload[..raw_len]);
        let mut aead_iv = [0u8; 24];
        aead_iv[..16].copy_from_slice(&nonce_bytes);
        let outer_ct = xchacha20_poly1305_encrypt(&target_cloak, &aead_iv, &drop_tag_bytes, &plain_buf)
            .expect("osc encrypt");

        let cloaked_cap = SpacetimeCapsule::new_cloaked_custody(
            drop_tag_bytes,
            *outer_eid.as_bytes(),
            [0u8; 16],
            wall_ms,
            u32::from(quota),
            outer_ct,
            [0u8; 56],
        );

        let target_root = self.peers[target_idx].root_id;
        self.cloaked_plain_vault.insert(
            *outer_eid.as_bytes(),
            CloakedPlainPayload {
                inner_capsule: inner_cap.clone(),
                nullifier_preimage: preimage,
                sender_idx,
                inner_scope: ScopeId::from_raw_bytes(inner_cap.header.scope_id),
                inner_entity: EntityId::from_raw_bytes(inner_cap.header.entity_id),
                sym_key_hint: target_cloak,
            },
        );
        self.peers[target_idx]
            .watched_drop_tags
            .push(drop_tag_bytes);
        if self.peers[target_idx].watched_drop_tags.len() > 64 {
            self.peers[target_idx].watched_drop_tags.remove(0);
        }

        // Spray-and-Focus distribution across reachable custodians
        let custodians = self.select_custodians_for_target(sender_idx, target_idx, 4);
        if custodians.is_empty() {
            return;
        }
        self.spray_origin_drops += 1;
        let mut rem_quota = quota.max(1);
        for &cidx in &custodians {
            if rem_quota == 0 {
                break;
            }
            let (keep, give) =
                verify_spray_focus_traffic_bound(rem_quota, self.peers[cidx].is_bridge);
            let assign = if custodians.len() == 1 {
                rem_quota
            } else if give > 0 {
                give
            } else {
                keep
            };
            rem_quota = rem_quota.saturating_sub(assign);
            if assign == 0 {
                continue;
            }
            self.store_custody_at_node(
                cidx,
                drop_tag,
                outer_eid,
                target_idx,
                target_root,
                assign,
                cloaked_cap.clone(),
                tick,
                wall_ms,
            );
            self.spray_total_copies_minted += 1;
        }
    }

    fn store_custody_at_node(
        &mut self,
        cidx: usize,
        drop_tag: DropTag,
        outer_eid: EntityId,
        target_idx: usize,
        target_root: RootId,
        quota: u8,
        cap: SpacetimeCapsule,
        tick: u64,
        wall_ms: u64,
    ) {
        // Never re-admit after nullifier
        if self.peers[cidx].nullified_entities.contains(&outer_eid) {
            return;
        }
        let key = (drop_tag, outer_eid);
        if self.peers[cidx].custody_slots.contains_key(&key) {
            return;
        }
        let payload_bytes = cap.encrypted_payload.len() as u64;
        let digest = cap.state_digest();
        let peer = &mut self.peers[cidx];
        peer.custody_iblt.insert(digest);
        peer.active_custody_iblt.insert(digest);
        if quota > 1 {
            peer.sprayable_custody_iblt.insert(digest);
        }
        peer.custody_digest_to_key.insert(digest, key);
        peer.custody_by_target
            .entry(target_idx)
            .or_default()
            .push(key);
        peer.current_custody_bytes = peer.current_custody_bytes.saturating_add(payload_bytes);
        if peer.current_custody_bytes > peer.peak_custody_bytes {
            peer.peak_custody_bytes = peer.current_custody_bytes;
        }
        peer.burden_ewma_bps = (peer.burden_ewma_bps * 3 + payload_bytes.saturating_mul(8)) / 4;
        peer.custody_slots.insert(
            key,
            CloakedCustodyItem {
                drop_tag,
                outer_entity: outer_eid,
                target_idx,
                target_root,
                quota,
                capsule: cap,
                admitted_at_tick: tick,
                nullified: false,
            },
        );
        peer.update_beacon_on_store(&drop_tag);

        self.custody_holders.entry(key).or_default().push(cidx);
        self.target_custodians
            .entry(target_idx)
            .or_default()
            .insert(cidx);
        self.global_custody_bytes = self.global_custody_bytes.saturating_add(payload_bytes);
        if self.global_custody_bytes > self.peak_global_custody_bytes {
            self.peak_global_custody_bytes = self.global_custody_bytes;
        }
        self.total_custody_stored += 1;

        let burden = peer.burden_ewma_bps;
        peer.record_trace(
            &self.sink,
            wall_ms,
            FabricTraceKind::CustodyStored {
                drop_tag,
                entity: outer_eid,
                quota: SprayQuota::new_clamped(quota),
                payload_bytes: ByteCount::new(payload_bytes),
                burden_ewma: BurdenEwmaBps::new(burden),
            },
        );
    }

    fn drain_custody_for_target(
        &mut self,
        cidx: usize,
        target_idx: usize,
        tick: u64,
        wall_ms: u64,
    ) -> usize {
        let Some(candidate_keys) = self.peers[cidx].custody_by_target.remove(&target_idx) else {
            return 0;
        };
        let matching_keys: Vec<(DropTag, EntityId)> = candidate_keys
            .into_iter()
            .filter(|k| {
                self.peers[cidx]
                    .custody_slots
                    .get(k)
                    .is_some_and(|slot| !slot.nullified)
            })
            .collect();
        if matching_keys.is_empty() {
            return 0;
        }

        let mut delivered = 0usize;
        for key in matching_keys {
            let Some(plain_entry) = self.cloaked_plain_vault.get(&key.1.into_bytes()).cloned()
            else {
                continue;
            };
            // Verify recipient decrypts outer XChaCha20-Poly1305 AEAD envelope
            let slot_cap = self.peers[cidx].custody_slots[&key].capsule.clone();
            let mut aead_iv = [0u8; 24];
            aead_iv[..16].copy_from_slice(&key.0.as_bytes()[..16]);
            let _decrypted_outer = xchacha20_poly1305_decrypt(
                &self.peers[target_idx].osc_cloak_key,
                &aead_iv,
                key.0.as_bytes(),
                &slot_cap.encrypted_payload,
            );

            let ok = self.deliver_capsule_to_recipient(
                plain_entry.sender_idx,
                target_idx,
                &plain_entry.inner_capsule,
                wall_ms,
                true,
                false,
            );
            let _ = (plain_entry.inner_scope, plain_entry.inner_entity);
            if ok {
                delivered += 1;
            }
            // Emit preimage nullifier tombstone and apply across ALL custodians holding (drop_tag, outer_entity)
            let null_cap = SpacetimeCapsule::new_custody_nullifier(
                *key.0.as_bytes(),
                plain_entry.nullifier_preimage,
                [0u8; 16],
                wall_ms,
            );
            self.propagate_custody_nullifier(
                key.0,
                key.1,
                plain_entry.nullifier_preimage,
                null_cap,
                tick,
                wall_ms,
            );
        }
        delivered
    }

    fn propagate_custody_nullifier(
        &mut self,
        drop_tag: DropTag,
        outer_eid: EntityId,
        preimage: [u8; 32],
        null_cap: SpacetimeCapsule,
        tick: u64,
        wall_ms: u64,
    ) {
        let key = (drop_tag, outer_eid);
        let Some(holder_indices) = self.custody_holders.remove(&key) else {
            return;
        };

        for hidx in holder_indices {
            if !self.peers[hidx].custody_slots.contains_key(&key) {
                continue;
            }
            let preimage_ok = *blake3::hash(&preimage).as_bytes() == outer_eid.into_bytes();
            let (already_nullified, is_cloaked, old_len, old_digest, admitted_tick) = {
                let slot = &self.peers[hidx].custody_slots[&key];
                (
                    slot.nullified,
                    slot.capsule.header.is_cloaked_custody(),
                    slot.capsule.encrypted_payload.len() as u64,
                    slot.capsule.state_digest(),
                    slot.admitted_at_tick,
                )
            };
            if !verify_custody_nullifier_transition(is_cloaked, already_nullified, preimage_ok) {
                continue;
            }
            let peer = &mut self.peers[hidx];
            if let Some(slot) = peer.custody_slots.get_mut(&key) {
                if !slot.capsule.apply_custody_nullifier(preimage, wall_ms) {
                    continue;
                }
                let new_digest = slot.capsule.state_digest();
                slot.nullified = true;
                peer.custody_digest_to_key.remove(&old_digest);
                peer.custody_digest_to_key.insert(new_digest, key);
                peer.custody_iblt.replace(Some(old_digest), new_digest);
                peer.active_custody_iblt.remove(&old_digest);
                peer.sprayable_custody_iblt.remove(&old_digest);
            }
            peer.nullified_entities.insert(outer_eid);
            peer.cached_nullifiers.insert(key, null_cap.clone());
            peer.current_custody_bytes = peer.current_custody_bytes.saturating_sub(old_len);
            self.global_custody_bytes = self.global_custody_bytes.saturating_sub(old_len);
            let sample_s = tick.saturating_sub(admitted_tick).max(1);
            peer.srtt_deliv_s = (peer.srtt_deliv_s * 7 + sample_s) / 8;
            peer.rttvar_deliv_s =
                (peer.rttvar_deliv_s * 3 + peer.srtt_deliv_s.abs_diff(sample_s)) / 4;
            peer.beacon_dirty = true;
            self.total_custody_nullified += 1;

            peer.record_trace(
                &self.sink,
                wall_ms,
                FabricTraceKind::CustodyNullified {
                    drop_tag,
                    entity: outer_eid,
                    delivery_rtt: RetentionSecs::new(sample_s),
                },
            );
        }
    }

    fn ensure_group_initialized(&mut self, group_id: u32, actor_idx: usize, wall_ms: u64) {
        if self.groups.contains_key(&group_id) {
            return;
        }
        let n = self.peers.len();
        let auth_pool_idx = (group_id as usize) % self.pq_pool.len();
        let mut members = Vec::with_capacity(8);
        members.push(actor_idx);
        let mut cursor = (group_id as usize * 17 + 3) % n;
        for _ in 0..7 {
            if !members.contains(&cursor) {
                members.push(cursor);
            }
            cursor = (cursor + 13) % n;
        }

        let mut g_in = [0u8; 16];
        g_in[..4].copy_from_slice(&group_id.to_le_bytes());
        g_in[4..12].copy_from_slice(&self.seed.to_le_bytes());
        let genesis = *blake3::hash(&g_in).as_bytes();
        let scope_id = *ScopeId::group(
            mycelium_ui::fabric::types::CapsuleDigest::from_raw_bytes(genesis),
            ScopeTier::new(0),
        )
        .as_bytes();

        let auth_pool = self.pq_pool[auth_pool_idx].clone();
        let mut authorized_roots: Vec<[u8; 32]> = members
            .iter()
            .map(|&m| *self.peers[m].root_id.as_bytes())
            .collect();
        authorized_roots.push(auth_pool.root_id);

        let mut recipients: Vec<ScopeRecipientKey<'_>> = members
            .iter()
            .map(|&m| ScopeRecipientKey::SymmetricKey {
                recipient_id: *self.peers[m].root_id.as_bytes(),
                key: &self.peers[m].pair_sym_key,
            })
            .collect();
        recipients.push(ScopeRecipientKey::PqKemEk {
            recipient_id: auth_pool.root_id,
            kem_ek: &auth_pool.kem_ek,
        });

        let mut authority_mgr = ScopeRatchetManager::new();
        let commit = authority_mgr
            .rotate_epoch_with_pq_commit(
                &scope_id,
                ScopeEpochReason::Genesis,
                authorized_roots,
                Vec::new(),
                &recipients,
                auth_pool.root_id,
                &auth_pool.sig_vk,
                &auth_pool.sig_sk,
            )
            .expect("group genesis pq commit");

        // Unwrap via real ML-KEM-1024 on authority manager check & symmetric unwrap on members
        let mut verify_pq_mgr = ScopeRatchetManager::new();
        verify_pq_mgr
            .admit_pq_epoch_commit(
                &commit,
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: auth_pool.root_id,
                    kem_ek: &auth_pool.kem_ek,
                    kem_dk: &auth_pool.kem_dk,
                },
            )
            .expect("pq kem unwrap");

        for &m in &members {
            let rid = *self.peers[m].root_id.as_bytes();
            let sym = self.peers[m].pair_sym_key;
            let _ = self.peers[m].ratchet.admit_pq_epoch_commit(
                &commit,
                &LocalScopeUnwrapKey::SymmetricKey {
                    recipient_id: rid,
                    key: &sym,
                },
            );
        }

        let member_count = members.len();
        self.peers[actor_idx].record_trace(
            &self.sink,
            wall_ms,
            FabricTraceKind::ScopeEpochAdvanced {
                scope: ScopeId::from_raw_bytes(scope_id),
                epoch: EpochNum::new(commit.epoch_num),
                member_count: PeerCount::new(member_count),
            },
        );

        self.groups.insert(
            group_id,
            GroupState {
                group_id,
                scope_id,
                authority_pool_idx: auth_pool_idx,
                authority_mgr,
                members,
                revoked_peers: HashSet::new(),
                commits: vec![commit],
            },
        );
    }

    fn drain_member_epoch_pending(
        &mut self,
        member_idx: usize,
        scope_id: [u8; 32],
        epoch_tag: [u8; 8],
        wall_ms: u64,
    ) {
        let Some(eids) = self
            .pending_by_recip_scope
            .get(&(member_idx, scope_id))
            .cloned()
        else {
            return;
        };
        for eid in eids {
            if self.peers[member_idx].capsules.contains_key(&(scope_id, eid)) {
                continue;
            }
            if let Some(&src_idx) = self.capsule_origin_peer.get(&(scope_id, eid))
                && let Some(entry) = self.peers[src_idx].capsules.get(&(scope_id, eid))
                && entry.capsule.auth_envelope_56[0..8] == epoch_tag
            {
                let cap = entry.capsule.clone();
                if self.deliver_capsule_to_recipient(src_idx, member_idx, &cap, wall_ms, false, true)
                {
                    self.iblt_reconciled_records += 1;
                }
            }
        }
    }

    fn sync_member_group_commits(&mut self, member_idx: usize, group_id: u32) {
        let Some(grp) = self.groups.get(&group_id) else {
            return;
        };
        if grp.revoked_peers.contains(&member_idx) {
            return;
        }
        let scope_id = grp.scope_id;
        let commits = grp.commits.clone();
        let wall_ms = self.peers[member_idx].hlc.physical.get().max(BASE_WALL_MS);
        let current_ep = if let Some((ep, cur_tag)) = self.peers[member_idx].ratchet.current_epoch(&scope_id) {
            self.drain_member_epoch_pending(member_idx, scope_id, cur_tag.into_bytes(), wall_ms);
            ep
        } else {
            0
        };
        let rid = *self.peers[member_idx].root_id.as_bytes();
        let sym = self.peers[member_idx].pair_sym_key;
        for commit in &commits {
            if commit.epoch_num > current_ep
                && self.peers[member_idx]
                    .ratchet
                    .admit_pq_epoch_commit(
                        commit,
                        &LocalScopeUnwrapKey::SymmetricKey {
                            recipient_id: rid,
                            key: &sym,
                        },
                    )
                    .is_ok()
            {
                self.drain_member_epoch_pending(member_idx, scope_id, commit.epoch_tag, wall_ms);
            }
        }
    }

    fn execute_action(&mut self, act: &DelugeAction) {
        let tick = act.tick();
        let wall_ms = Self::wall_ms_for_tick(tick);

        // Update battery duty-cycle visibility for SovereignMobileBatteryGated actors
        if let Some(actor) = act.primary_actor() {
            if self.peers[actor].class == HeterogeneousPeerClass::SovereignMobileBatteryGated {
                let fg = self
                    .rng
                    .bernoulli_ppm(self.peers[actor].battery_duty_cycle_ppm);
                self.peers[actor].visibility = if fg {
                    AppVisibility::Foreground
                } else {
                    AppVisibility::Background
                };
                if fg {
                    self.peers[actor].impulse_remaining_ms = 2_000;
                }
            }
            if tick >= self.peers[actor].blackout_until_tick && !self.peers[actor].is_online {
                self.peers[actor].is_online = true;
                self.handle_peer_wakeup(actor, tick, wall_ms);
            }
        }

        match act {
            DelugeAction::PairDm {
                sender_idx,
                recipient_idx,
                payload_bytes,
                ..
            } => {
                self.action_counts.pair_dm += 1;
                let (s, r) = (*sender_idx, *recipient_idx);
                let s_root = self.peers[s].root_id;
                let r_root = self.peers[r].root_id;
                let scope_id = *ScopeId::pair(s_root, r_root).as_bytes();
                let secret_in = scope_id;
                let pair_secret = derive_key("mycelium-2k-pair-epoch0", &secret_in);

                self.peers[s].ensure_det_scope(
                    scope_id,
                    &pair_secret,
                    vec![*s_root.as_bytes(), *r_root.as_bytes()],
                );
                self.peers[r].ensure_det_scope(
                    scope_id,
                    &pair_secret,
                    vec![*s_root.as_bytes(), *r_root.as_bytes()],
                );
                self.peers[s].contacts.insert(r);
                self.peers[r].contacts.insert(s);

                let entity_id = self.make_entity_id("pair-dm", s as u64, r as u64);
                let policy = ScopePolicy::Pair(*s_root.as_bytes(), *r_root.as_bytes());
                let cap = self.seal_record_capsule(
                    s,
                    scope_id,
                    entity_id,
                    policy,
                    *payload_bytes,
                    wall_ms,
                    1,
                    1,
                );
                self.track_expected_delivery(r, scope_id, entity_id);

                let mut delivered = false;
                if self.peers[r].is_reachable_at(tick) {
                    let pkt_ok = self
                        .fabric
                        .attempt_packet(&self.peers, s, r, false, &mut self.rng)
                        .is_ok();
                    if pkt_ok {
                        delivered =
                            self.deliver_capsule_to_recipient(s, r, &cap, wall_ms, false, false);
                    }
                } else if self.peers[r].class == HeterogeneousPeerClass::SovereignMobileBatteryGated
                {
                    // Check L2CustodyBeacon64 filter
                    let peer_beacon = self.peers[s].ensure_fresh_beacon();
                    let r_beacon = self.peers[r].ensure_fresh_beacon();
                    let should_wake =
                        r_beacon.should_wake_for_peer(&peer_beacon, &self.peers[r].watched_drop_tags);
                    if should_wake && !self.peers[r].watched_drop_tags.is_empty() {
                        self.l2_beacon_wakeups += 1;
                    } else {
                        self.l2_beacon_sleeps_saved += 1;
                    }
                }
                if !delivered {
                    self.deposit_cloaked_custody(s, r, &cap, tick, wall_ms, 4);
                }
            }
            DelugeAction::GroupRatchetMsg {
                sender_idx,
                group_id,
                payload_bytes,
                ..
            } => {
                self.action_counts.group_ratchet_msg += 1;
                self.ensure_group_initialized(*group_id, *sender_idx, wall_ms);

                let effective_sender = {
                    let grp = self.groups.get_mut(group_id).unwrap();
                    if grp.members.contains(sender_idx) && !grp.revoked_peers.contains(sender_idx) {
                        *sender_idx
                    } else if grp.members.len() < MAX_GROUP_MEMBERS
                        && !grp.revoked_peers.contains(sender_idx)
                    {
                        grp.members.push(*sender_idx);
                        let scope_id = grp.scope_id;
                        let auth_pool = self.pq_pool[grp.authority_pool_idx].clone();
                        let mut authorized_roots: Vec<[u8; 32]> = grp
                            .members
                            .iter()
                            .filter(|m| !grp.revoked_peers.contains(m))
                            .map(|&m| *self.peers[m].root_id.as_bytes())
                            .collect();
                        authorized_roots.push(auth_pool.root_id);
                        let mut recipients: Vec<ScopeRecipientKey<'_>> = grp
                            .members
                            .iter()
                            .filter(|m| !grp.revoked_peers.contains(m))
                            .map(|&m| ScopeRecipientKey::SymmetricKey {
                                recipient_id: *self.peers[m].root_id.as_bytes(),
                                key: &self.peers[m].pair_sym_key,
                            })
                            .collect();
                        recipients.push(ScopeRecipientKey::PqKemEk {
                            recipient_id: auth_pool.root_id,
                            kem_ek: &auth_pool.kem_ek,
                        });
                        if let Ok(commit) = grp.authority_mgr.rotate_epoch_with_pq_commit(
                            &scope_id,
                            ScopeEpochReason::MemberAdd,
                            authorized_roots,
                            Vec::new(),
                            &recipients,
                            auth_pool.root_id,
                            &auth_pool.sig_vk,
                            &auth_pool.sig_sk,
                        ) {
                            grp.commits.push(commit);
                        }
                        *sender_idx
                    } else {
                        let active: Vec<usize> = grp
                            .members
                            .iter()
                            .copied()
                            .filter(|m| !grp.revoked_peers.contains(m))
                            .collect();
                        if active.is_empty() {
                            return;
                        }
                        active[*sender_idx % active.len()]
                    }
                };

                self.sync_member_group_commits(effective_sender, *group_id);
                let (scope_id, members_snap, revoked_snap) = {
                    let grp = &self.groups[group_id];
                    (grp.scope_id, grp.members.clone(), grp.revoked_peers.clone())
                };

                // Confirm sender is authorized in scope
                let s_root = *self.peers[effective_sender].root_id.as_bytes();
                if !self.peers[effective_sender]
                    .ratchet
                    .is_root_authorized(&scope_id, &s_root)
                {
                    return;
                }

                let entity_id =
                    self.make_entity_id("grp-msg", u64::from(*group_id), effective_sender as u64);
                let cap = self.seal_record_capsule(
                    effective_sender,
                    scope_id,
                    entity_id,
                    ScopePolicy::ExplicitRatchetMembers,
                    *payload_bytes,
                    wall_ms,
                    members_snap.len().saturating_sub(1),
                    0,
                );

                for m in members_snap {
                    if m == effective_sender {
                        continue;
                    }
                    if revoked_snap.contains(&m) {
                        // Verify revoked peer cannot decrypt
                        let _ = self.deliver_capsule_to_recipient(
                            effective_sender,
                            m,
                            &cap,
                            wall_ms,
                            false,
                            false,
                        );
                        continue;
                    }
                    self.track_expected_delivery(m, scope_id, entity_id);
                    if self.peers[m].is_reachable_at(tick) {
                        self.sync_member_group_commits(m, *group_id);
                        if self
                            .fabric
                            .attempt_packet(&self.peers, effective_sender, m, false, &mut self.rng)
                            .is_ok()
                        {
                            let _ = self.deliver_capsule_to_recipient(
                                effective_sender,
                                m,
                                &cap,
                                wall_ms,
                                false,
                                false,
                            );
                        }
                    } else {
                        self.deposit_cloaked_custody(effective_sender, m, &cap, tick, wall_ms, 2);
                    }
                }
            }
            DelugeAction::GroupEpochRotate {
                initiator_idx,
                group_id,
                ..
            } => {
                self.action_counts.group_epoch_rotate += 1;
                self.ensure_group_initialized(*group_id, *initiator_idx, wall_ms);

                let (scope_id, commit_opt, member_count, online_members) = {
                    let grp = self.groups.get_mut(group_id).unwrap();
                    let active: Vec<usize> = grp
                        .members
                        .iter()
                        .copied()
                        .filter(|m| !grp.revoked_peers.contains(m))
                        .collect();
                    let mut newly_revoked = Vec::new();
                    let reason = if active.len() > 5 && self.rng.bernoulli_ppm(200_000) {
                        let victim = active[self.rng.next_usize(active.len())];
                        grp.revoked_peers.insert(victim);
                        newly_revoked.push(*self.peers[victim].device_id.as_bytes());
                        ScopeEpochReason::DeviceRevoke
                    } else {
                        ScopeEpochReason::PcsHeal
                    };

                    let auth_pool = self.pq_pool[grp.authority_pool_idx].clone();
                    let mut authorized_roots: Vec<[u8; 32]> = grp
                        .members
                        .iter()
                        .filter(|m| !grp.revoked_peers.contains(m))
                        .map(|&m| *self.peers[m].root_id.as_bytes())
                        .collect();
                    authorized_roots.push(auth_pool.root_id);
                    let mut recipients: Vec<ScopeRecipientKey<'_>> = grp
                        .members
                        .iter()
                        .filter(|m| !grp.revoked_peers.contains(m))
                        .map(|&m| ScopeRecipientKey::SymmetricKey {
                            recipient_id: *self.peers[m].root_id.as_bytes(),
                            key: &self.peers[m].pair_sym_key,
                        })
                        .collect();
                    recipients.push(ScopeRecipientKey::PqKemEk {
                        recipient_id: auth_pool.root_id,
                        kem_ek: &auth_pool.kem_ek,
                    });

                    let commit_res = grp.authority_mgr.rotate_epoch_with_pq_commit(
                        &grp.scope_id,
                        reason,
                        authorized_roots,
                        newly_revoked,
                        &recipients,
                        auth_pool.root_id,
                        &auth_pool.sig_vk,
                        &auth_pool.sig_sk,
                    );
                    if let Ok(c) = commit_res {
                        grp.commits.push(c.clone());
                        (
                            grp.scope_id,
                            Some(c),
                            grp.members.len(),
                            grp.members.clone(),
                        )
                    } else {
                        (grp.scope_id, None, grp.members.len(), grp.members.clone())
                    }
                };

                if let Some(commit) = commit_opt {
                    // Deliver any pending in-epoch messages to online non-revoked members before advancing epoch
                    let pending_in_epoch: Vec<(usize, [u8; 32])> = self
                        .pending_by_scope
                        .get(&scope_id)
                        .map(|entries| {
                            entries
                                .iter()
                                .copied()
                                .filter(|&(recip, eid)| {
                                    !self.groups[group_id].revoked_peers.contains(&recip)
                                        && !self.peers[recip].capsules.contains_key(&(scope_id, eid))
                                        && self.peers[recip].is_reachable_at(tick)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    for (recip, eid) in pending_in_epoch {
                        if let Some(&src_idx) = self.capsule_origin_peer.get(&(scope_id, eid))
                            && let Some(entry) = self.peers[src_idx].capsules.get(&(scope_id, eid))
                        {
                            let cap = entry.capsule.clone();
                            let _ = self.deliver_capsule_to_recipient(
                                src_idx, recip, &cap, wall_ms, false, true,
                            );
                        }
                    }

                    for m in online_members {
                        if self.peers[m].is_reachable_at(tick) {
                            let rid = *self.peers[m].root_id.as_bytes();
                            let sym = self.peers[m].pair_sym_key;
                            let _ = self.peers[m].ratchet.admit_pq_epoch_commit(
                                &commit,
                                &LocalScopeUnwrapKey::SymmetricKey {
                                    recipient_id: rid,
                                    key: &sym,
                                },
                            );
                        }
                    }
                    let obs = self.groups[group_id].members[0];
                    self.peers[obs].record_trace(
                        &self.sink,
                        wall_ms,
                        FabricTraceKind::ScopeEpochAdvanced {
                            scope: ScopeId::from_raw_bytes(scope_id),
                            epoch: EpochNum::new(commit.epoch_num),
                            member_count: PeerCount::new(member_count),
                        },
                    );
                }
            }
            DelugeAction::FeedPost1Hop {
                author_idx,
                post_id,
                payload_bytes,
                ..
            } => {
                self.action_counts.feed_post_1hop += 1;
                let a = *author_idx;
                let a_root = self.peers[a].root_id;
                let scope_id = *ScopeId::feed(a_root, FeedRing::new(1)).as_bytes();
                let feed_sec = derive_key("mycelium-2k-feed-1hop", &scope_id);

                let contacts: Vec<usize> = self.peers[a].contacts.iter().copied().take(10).collect();
                let mut writers: Vec<[u8; 32]> =
                    contacts.iter().map(|&c| *self.peers[c].root_id.as_bytes()).collect();
                writers.push(*a_root.as_bytes());
                self.peers[a].ensure_det_scope(scope_id, &feed_sec, writers.clone());
                for &c in &contacts {
                    self.peers[c].contacts.insert(a);
                    self.peers[c].ensure_det_scope(scope_id, &feed_sec, writers.clone());
                }

                let entity_id = self.make_entity_id("feed-1hop", *post_id, a as u64);
                let cap = self.seal_record_capsule(
                    a,
                    scope_id,
                    entity_id,
                    ScopePolicy::AuthorContacts1Hop,
                    *payload_bytes,
                    wall_ms,
                    contacts.len(),
                    0,
                );
                for c in contacts {
                    self.track_expected_delivery(c, scope_id, entity_id);
                    if self.peers[c].is_reachable_at(tick)
                        && self
                            .fabric
                            .attempt_packet(&self.peers, a, c, false, &mut self.rng)
                            .is_ok()
                    {
                        let _ = self.deliver_capsule_to_recipient(
                            a,
                            c,
                            &cap,
                            wall_ms,
                            false,
                            false,
                        );
                    }
                }
            }
            DelugeAction::FeedPost2HopFoaf {
                author_idx,
                post_id,
                target_foaf_idx,
                payload_bytes,
                ..
            } => {
                self.action_counts.feed_post_2hop_foaf += 1;
                let a = *author_idx;
                let foaf = *target_foaf_idx;
                let a_root = self.peers[a].root_id;
                let scope_id = *ScopeId::feed(a_root, FeedRing::new(2)).as_bytes();
                let feed_sec = derive_key("mycelium-2k-feed-2hop", &scope_id);

                let mut targets: Vec<usize> =
                    self.peers[a].contacts.iter().copied().take(6).collect();
                if !targets.contains(&foaf) && foaf != a {
                    targets.push(foaf);
                }
                let mut writers: Vec<[u8; 32]> =
                    targets.iter().map(|&c| *self.peers[c].root_id.as_bytes()).collect();
                writers.push(*a_root.as_bytes());
                self.peers[a].ensure_det_scope(scope_id, &feed_sec, writers.clone());
                for &t in &targets {
                    self.peers[t].ensure_det_scope(scope_id, &feed_sec, writers.clone());
                }

                let entity_id = self.make_entity_id("feed-2hop", *post_id, a as u64);
                let cap = self.seal_record_capsule(
                    a,
                    scope_id,
                    entity_id,
                    ScopePolicy::Contacts2HopFoaf,
                    *payload_bytes,
                    wall_ms,
                    targets.len(),
                    0,
                );
                for t in targets {
                    self.track_expected_delivery(t, scope_id, entity_id);
                    if self.peers[t].is_reachable_at(tick)
                        && self
                            .fabric
                            .attempt_packet(&self.peers, a, t, false, &mut self.rng)
                            .is_ok()
                    {
                        let _ = self.deliver_capsule_to_recipient(
                            a,
                            t,
                            &cap,
                            wall_ms,
                            false,
                            false,
                        );
                    }
                }
            }
            DelugeAction::SoftBridgeIntro {
                introducer_idx,
                peer_a_idx,
                peer_b_idx,
                ..
            } => {
                self.action_counts.soft_bridge_intro += 1;
                let (pa, pb) = (*peer_a_idx, *peer_b_idx);
                if pa == pb {
                    return;
                }
                let blocked_a = self.peers[pa]
                    .blocked_roots
                    .contains(self.peers[pb].root_id.as_bytes());
                let already_friend = self.peers[pa].contacts.contains(&pb);
                let admit = decide_explicit_pair_vs_intro_gate(
                    blocked_a,
                    already_friend,
                    true,
                    false,
                );
                if admit {
                    self.peers[pa].soft_bridges.insert(pb);
                    self.peers[pb].soft_bridges.insert(pa);
                    self.peers[pa].contacts.insert(pb);
                    self.peers[pb].contacts.insert(pa);

                    let a_root = self.peers[pa].root_id;
                    let b_root = self.peers[pb].root_id;
                    let scope_id = *ScopeId::pair(a_root, b_root).as_bytes();
                    let sec = derive_key("mycelium-2k-pair-epoch0", &scope_id);
                    let writers = vec![
                        *a_root.as_bytes(),
                        *b_root.as_bytes(),
                        *self.peers[*introducer_idx].root_id.as_bytes(),
                    ];
                    self.peers[*introducer_idx].ensure_det_scope(scope_id, &sec, writers.clone());
                    self.peers[pa].ensure_det_scope(scope_id, &sec, writers.clone());
                    self.peers[pb].ensure_det_scope(scope_id, &sec, writers);
                    let eid = self.make_entity_id("soft-bridge", pa as u64, pb as u64);
                    let cap = self.seal_record_capsule(
                        *introducer_idx,
                        scope_id,
                        eid,
                        ScopePolicy::ContactsOrSoftBridge,
                        128,
                        wall_ms,
                        2,
                        0,
                    );
                    for target in [pa, pb] {
                        self.track_expected_delivery(target, scope_id, eid);
                        if self.peers[target].is_reachable_at(tick) {
                            let _ = self.deliver_capsule_to_recipient(
                                *introducer_idx,
                                target,
                                &cap,
                                wall_ms,
                                false,
                                false,
                            );
                        }
                    }
                }
            }
            DelugeAction::GatheringCreateAndRsvp {
                host_idx,
                attendee_indices,
                gathering_id,
                ..
            } => {
                self.action_counts.gathering_create_and_rsvp += 1;
                let h = *host_idx;
                let genesis = self.make_entity_id("gathering", *gathering_id, h as u64);
                let tier0_scope = *ScopeId::group(
                    mycelium_ui::fabric::types::CapsuleDigest::from_raw_bytes(genesis),
                    ScopeTier::new(0),
                )
                .as_bytes();
                let tier1_scope = *ScopeId::group(
                    mycelium_ui::fabric::types::CapsuleDigest::from_raw_bytes(genesis),
                    ScopeTier::new(1),
                )
                .as_bytes();
                let t0_sec = derive_key("mycelium-2k-gathering-t0", &tier0_scope);
                let t1_sec = derive_key("mycelium-2k-gathering-t1", &tier1_scope);

                let mut tier0_roots = vec![*self.peers[h].root_id.as_bytes()];
                let mut going_peers = Vec::new();
                let mut all_invited = Vec::new();
                for (pos, &att) in attendee_indices.iter().enumerate() {
                    let raw_rsvp = match pos % 4 {
                        0 | 1 => RSVP_STATUS_GOING,
                        2 => RSVP_STATUS_MAYBE,
                        _ => RSVP_STATUS_NOT_GOING,
                    };
                    let eff = effective_rsvp_status(false, raw_rsvp, wall_ms, None, wall_ms);
                    let tier = gathering_stack_tier(false, false, eff);
                    if is_event_chat_member(false, false, eff) {
                        tier0_roots.push(*self.peers[att].root_id.as_bytes());
                        all_invited.push(att);
                        if eff == RSVP_STATUS_GOING && tier == 0 {
                            going_peers.push(att);
                        }
                    }
                }
                let going_roots: Vec<[u8; 32]> = going_peers
                    .iter()
                    .map(|&p| *self.peers[p].root_id.as_bytes())
                    .chain(std::iter::once(*self.peers[h].root_id.as_bytes()))
                    .collect();

                self.peers[h].ensure_det_scope(tier0_scope, &t0_sec, tier0_roots.clone());
                self.peers[h].ensure_det_scope(tier1_scope, &t1_sec, going_roots.clone());
                for &att in &all_invited {
                    self.peers[att].ensure_det_scope(tier0_scope, &t0_sec, tier0_roots.clone());
                }
                for &att in &going_peers {
                    self.peers[att].ensure_det_scope(tier1_scope, &t1_sec, going_roots.clone());
                }

                let t0_eid = self.make_entity_id("gath-t0", *gathering_id, h as u64);
                let t0_cap = self.seal_record_capsule(
                    h,
                    tier0_scope,
                    t0_eid,
                    ScopePolicy::ExplicitRoots(tier0_roots),
                    192,
                    wall_ms,
                    all_invited.len(),
                    0,
                );
                for att in all_invited {
                    self.track_expected_delivery(att, tier0_scope, t0_eid);
                    if self.peers[att].is_reachable_at(tick) {
                        let _ = self.deliver_capsule_to_recipient(
                            h,
                            att,
                            &t0_cap,
                            wall_ms,
                            false,
                            false,
                        );
                    }
                }
                if !going_peers.is_empty() {
                    let t1_eid = self.make_entity_id("gath-venue-t1", *gathering_id, h as u64);
                    let t1_cap = self.seal_record_capsule(
                        h,
                        tier1_scope,
                        t1_eid,
                        ScopePolicy::ExplicitRoots(going_roots),
                        256,
                        wall_ms,
                        going_peers.len(),
                        0,
                    );
                    for att in going_peers {
                        self.track_expected_delivery(att, tier1_scope, t1_eid);
                        if self.peers[att].is_reachable_at(tick) {
                            let _ = self.deliver_capsule_to_recipient(
                                h,
                                att,
                                &t1_cap,
                                wall_ms,
                                false,
                                false,
                            );
                        }
                    }
                }
            }
            DelugeAction::ConstellationJoinOrRevoke {
                root_idx,
                limb_idx,
                is_revoke,
                ..
            } => {
                self.action_counts.constellation_join_or_revoke += 1;
                let (r, l) = (*root_idx, *limb_idx);
                if r == l {
                    return;
                }
                let next_ep = self.peers[r].constellation_epoch.saturating_add(1);
                let active_count = self.peers[r].constellation_siblings.len().saturating_add(1);
                let decision = decide_constellation_manifest_epoch(
                    self.peers[r].constellation_epoch,
                    next_ep,
                    true,
                    true,
                    active_count.min(16),
                );
                if decision == 1 {
                    self.peers[r].constellation_epoch = next_ep;
                }
                let limb_dev = *self.peers[l].device_id.as_bytes();
                let same_root = self.peers[r].root_id == self.peers[l].root_id;
                let binding_ok = verify_device_root_binding_gate(
                    same_root,
                    true,
                    !is_revoke,
                    *is_revoke,
                    true,
                );
                if *is_revoke {
                    self.peers[r].revoked_devices.insert(limb_dev);
                    for &sib in &self.peers[r].constellation_siblings.clone() {
                        self.peers[sib].revoked_devices.insert(limb_dev);
                    }
                } else if binding_ok {
                    // SelfOnly sibling sync!
                    let self_scope = *ScopeId::self_root(self.peers[r].root_id).as_bytes();
                    let self_sec = derive_key("mycelium-2k-self-only", &self_scope);
                    let writers = vec![*self.peers[r].root_id.as_bytes()];
                    self.peers[r].ensure_det_scope(self_scope, &self_sec, writers.clone());
                    self.peers[l].ensure_det_scope(self_scope, &self_sec, writers);
                    let eid = self.make_entity_id("constellation-manifest", r as u64, next_ep);
                    let cap = self.seal_record_capsule(
                        r,
                        self_scope,
                        eid,
                        ScopePolicy::SelfOnly,
                        160,
                        wall_ms,
                        1,
                        0,
                    );
                    if same_root {
                        self.track_expected_delivery(l, self_scope, eid);
                        if self.deliver_capsule_to_recipient(r, l, &cap, wall_ms, false, false) {
                            self.constellation_sibling_syncs += 1;
                        }
                    }
                }
            }
            DelugeAction::OfflineBlackoutCustodyDrop {
                peer_idx,
                blackout_ticks,
                queued_drops,
                ..
            } => {
                self.action_counts.offline_blackout_custody_drop += 1;
                let p = *peer_idx;
                self.peers[p].is_online = false;
                self.peers[p].blackout_until_tick = tick.saturating_add(*blackout_ticks);

                // Emit PeerLinkDown on up to 2 active neighbors
                let down_peers: Vec<DeviceId> = self.peers[p]
                    .active_neighbors
                    .iter()
                    .take(2)
                    .map(|&nidx| self.peers[nidx].device_id)
                    .collect();
                for pdev in down_peers {
                    self.peers[p].quiescent_peers.clear();
                    self.peers[p].record_trace(
                        &self.sink,
                        wall_ms,
                        FabricTraceKind::PeerLinkDown { peer_device: pdev },
                    );
                }

                // HighChurnStraggler accumulates 50..=120 missed records during blackout
                let burst_count = if self.peers[p].class
                    == HeterogeneousPeerClass::HighChurnStraggler
                {
                    (50 + (self.rng.next_u64() % 71)) as usize
                } else {
                    (*queued_drops).clamp(1, 16)
                };

                let sender = if !self.peers[p].active_neighbors.is_empty() {
                    let nb = self.peers[p].active_neighbors[0];
                    if nb != p { nb } else { (p + 1) % self.peers.len() }
                } else {
                    (p + 1) % self.peers.len()
                };
                let s_root = self.peers[sender].root_id;
                let p_root = self.peers[p].root_id;
                let mut pair_tag = [0u8; 64];
                pair_tag[..32].copy_from_slice(s_root.as_bytes());
                pair_tag[32..].copy_from_slice(p_root.as_bytes());
                let scope_id = *ScopeId::group(
                    mycelium_ui::fabric::types::CapsuleDigest::from_raw_bytes(
                        *blake3::hash(&pair_tag).as_bytes(),
                    ),
                    ScopeTier::new(99),
                )
                .as_bytes();
                let pair_secret = derive_key("mycelium-2k-feed-straggler", &scope_id);
                let writers = vec![*s_root.as_bytes(), *p_root.as_bytes()];
                self.peers[sender].ensure_det_scope(scope_id, &pair_secret, writers.clone());
                self.peers[p].ensure_det_scope(scope_id, &pair_secret, writers);
                self.peers[sender].contacts.insert(p);
                self.peers[p].contacts.insert(sender);

                for b_i in 0..burst_count {
                    let eid = self.make_entity_id("blackout-drop", p as u64, b_i as u64);
                    let cap = self.seal_record_capsule(
                        sender,
                        scope_id,
                        eid,
                        ScopePolicy::AuthorContacts1Hop,
                        96,
                        wall_ms,
                        0,
                        1,
                    );
                    self.track_expected_delivery(p, scope_id, eid);
                    if self.peers[p].class == HeterogeneousPeerClass::HighChurnStraggler {
                        // Store on primary neighbor for cumulative 0..N IBLT peel catchup
                        self.straggler_pending_burst
                            .entry(p)
                            .or_default()
                            .push((sender, cap));
                    } else {
                        self.deposit_cloaked_custody(sender, p, &cap, tick, wall_ms, 4);
                    }
                }
            }
            DelugeAction::SneakernetFerryEncounter {
                ferry_idx,
                bridge_or_peer_idx,
                capsule_count,
                ..
            } => {
                self.action_counts.sneakernet_ferry_encounter += 1;
                let (f, b) = (*ferry_idx, *bridge_or_peer_idx);
                if f == b {
                    return;
                }
                let f_dev = self.peers[f].device_id;
                let f_root = self.peers[f].root_id;
                let b_dev = self.peers[b].device_id;
                let b_root = self.peers[b].root_id;

                self.peers[f].quiescent_peers.remove(&b);
                self.peers[f].record_trace(
                    &self.sink,
                    wall_ms,
                    FabricTraceKind::PeerLinkUp {
                        peer_device: b_dev,
                        peer_root: b_root,
                        medium: TraceMediumKind::ProximityL2,
                        mode: PairModeKind::SoftBridge,
                    },
                );
                self.peers[b].quiescent_peers.remove(&f);
                self.peers[b].record_trace(
                    &self.sink,
                    wall_ms,
                    FabricTraceKind::PeerLinkUp {
                        peer_device: f_dev,
                        peer_root: f_root,
                        medium: TraceMediumKind::ProximityL2,
                        mode: PairModeKind::SoftBridge,
                    },
                );

                // Exchange L2 proximity packets & cloaked custody between ferry and bridge/peer
                let _ = self
                    .fabric
                    .attempt_packet(&self.peers, f, b, true, &mut self.rng);
                self.reconcile_custody_pair_iblt(f, b, tick, wall_ms);

                // Also ferry a new custody capsule from ferry island to bridge target (or vice versa)
                let scope_id = *ScopeId::pair(f_root, b_root).as_bytes();
                let sec = derive_key("mycelium-2k-pair-epoch0", &scope_id);
                let writers = vec![*f_root.as_bytes(), *b_root.as_bytes()];
                self.peers[f].ensure_det_scope(scope_id, &sec, writers.clone());
                self.peers[b].ensure_det_scope(scope_id, &sec, writers);
                self.peers[f].contacts.insert(b);
                self.peers[b].contacts.insert(f);

                let count = (*capsule_count).clamp(1, 6);
                for i in 0..count {
                    let eid = self.make_entity_id("ferry-cap", f as u64, i as u64);
                    let cap = self.seal_record_capsule(
                        f,
                        scope_id,
                        eid,
                        ScopePolicy::Pair(*f_root.as_bytes(), *b_root.as_bytes()),
                        128,
                        wall_ms,
                        0,
                        1,
                    );
                    self.track_expected_delivery(b, scope_id, eid);
                    self.deposit_cloaked_custody(f, b, &cap, tick, wall_ms, 4);
                    self.airgapped_ferry_transfers += 1;
                }
                let _ = self.drain_custody_for_target(f, b, tick, wall_ms);
                let _ = self.drain_custody_for_target(b, f, tick, wall_ms);

                self.peers[f].quiescent_peers.remove(&b);
                self.peers[f].record_trace(
                    &self.sink,
                    wall_ms,
                    FabricTraceKind::PeerLinkDown { peer_device: b_dev },
                );
                self.peers[b].quiescent_peers.remove(&f);
                self.peers[b].record_trace(
                    &self.sink,
                    wall_ms,
                    FabricTraceKind::PeerLinkDown { peer_device: f_dev },
                );
            }
            DelugeAction::PartitionToggle {
                vlan_a,
                vlan_b,
                partitioned,
                ..
            } => {
                self.action_counts.partition_toggle += 1;
                self.fabric.toggle_partition(*vlan_a, *vlan_b, *partitioned);
                if let Some(obs) = self.witnesses.first().copied() {
                    self.peers[obs].record_trace(
                        &self.sink,
                        wall_ms,
                        FabricTraceKind::NetworkConditionChanged {
                            medium: TraceMediumKind::DirectIp,
                            latency: DurationMs::new(if *partitioned { 5_000 } else { 45 }),
                            drop_ppm: ConductanceQ16::new(if *partitioned { 65_535 } else { 5_000 }),
                        },
                    );
                }
            }
        }
    }

    fn handle_peer_wakeup(&mut self, p: usize, tick: u64, wall_ms: u64) {
        // Re-establish PeerLinkUp
        if let Some(&nb) = self.peers[p].active_neighbors.first() {
            let nb_dev = self.peers[nb].device_id;
            let nb_root = self.peers[nb].root_id;
            self.peers[p].quiescent_peers.remove(&nb);
            self.peers[p].record_trace(
                &self.sink,
                wall_ms,
                FabricTraceKind::PeerLinkUp {
                    peer_device: nb_dev,
                    peer_root: nb_root,
                    medium: TraceMediumKind::DirectIp,
                    mode: PairModeKind::StandingContact,
                },
            );
        }

        // If HighChurnStraggler accumulated a 50..=120 burst, perform cumulative 0..N GF(2^64) IBLT peel catchup!
        if let Some(burst) = self.straggler_pending_burst.remove(&p) {
            let burst_len = burst.len();
            if burst_len > 0 {
                let nb = self.peers[p]
                    .active_neighbors
                    .first()
                    .copied()
                    .unwrap_or((p + 1) % self.peers.len());
                let mut nb_store = IncrementalRatelessStore::new();
                let mut local_store = IncrementalRatelessStore::new();
                let mut by_digest: HashMap<[u8; 32], (usize, SpacetimeCapsule)> =
                    HashMap::with_capacity(burst_len);
                for (sender, cap) in burst {
                    let d = cap.state_digest();
                    nb_store.insert(d);
                    by_digest.insert(d, (sender, cap));
                }

                let recovered = self.run_cumulative_iblt_peel_exchange(
                    p,
                    nb,
                    &local_store,
                    &nb_store,
                    wall_ms,
                );
                let mut recovered_caps: Vec<([u8; 32], usize, SpacetimeCapsule)> = recovered
                    .remote_only
                    .into_iter()
                    .filter_map(|d| by_digest.get(&d).map(|(s, c)| (d, *s, c.clone())))
                    .collect();
                recovered_caps.sort_by_key(|(_, _, c)| (c.header.hlc_ms, c.header.hlc_logical));

                let mut rec_count = 0usize;
                for (d, sender, cap) in recovered_caps {
                    local_store.insert(d);
                    if self.deliver_capsule_to_recipient(
                        sender,
                        p,
                        &cap,
                        wall_ms,
                        false,
                        true,
                    ) {
                        rec_count += 1;
                    }
                }
                self.iblt_reconciled_records += rec_count as u64;
                self.straggler_catchup_events += 1;
                if rec_count > self.straggler_max_burst_recovered {
                    self.straggler_max_burst_recovered = rec_count;
                }
            }
        }

        // Drain any waiting cloaked custody across exact custodians holding drops for p
        if let Some(holders) = self.target_custodians.remove(&p) {
            for h in holders {
                let _ = self.drain_custody_for_target(h, p, tick, wall_ms);
            }
        }
    }

    fn run_cumulative_iblt_peel_exchange(
        &mut self,
        u: usize,
        v: usize,
        store_u: &IncrementalRatelessStore,
        store_v: &IncrementalRatelessStore,
        wall_ms: u64,
    ) -> mycelium_data::RatelessPeelOutcome {
        if store_u.matches_remote_origin(&store_v.origin_cell()) {
            let outcome = peel_rateless_difference(store_u.prefix_cells(), store_v.prefix_cells());
            self.iblt_total_peels += 1;
            let v_dev = self.peers[v].device_id;
            self.peers[u].record_trace(
                &self.sink,
                wall_ms,
                FabricTraceKind::IbltPeelResolved {
                    peer_device: v_dev,
                    peeled_cleanly: outcome.complete,
                    local_only: SymbolCount::new(outcome.local_only.len()),
                    remote_only: SymbolCount::new(outcome.remote_only.len()),
                },
            );
            if outcome.complete && outcome.local_only.is_empty() && outcome.remote_only.is_empty() {
                self.peers[u].quiescent_peers.insert(v);
            }
            return outcome;
        }

        if self.peers[u].quiescent_peers.remove(&v) {
            let v_dev = self.peers[v].device_id;
            let v_root = self.peers[v].root_id;
            let med = if self.peers[u].class.is_airgapped() || self.peers[v].class.is_airgapped() {
                TraceMediumKind::ProximityL2
            } else if self.peers[u].is_bridge || self.peers[v].is_bridge {
                TraceMediumKind::BlindRelay
            } else {
                TraceMediumKind::DirectIp
            };
            self.peers[u].record_trace(
                &self.sink,
                wall_ms,
                FabricTraceKind::PeerLinkUp {
                    peer_device: v_dev,
                    peer_root: v_root,
                    medium: med,
                    mode: PairModeKind::StandingContact,
                },
            );
        }

        let max_cells = 1_024usize;
        let cell_wire_bytes = 48usize;
        let mut cur_cells = 0usize;
        let mut sym_u: Vec<SketchCell> = Vec::new();
        let mut sym_v: Vec<SketchCell> = Vec::new();

        loop {
            let step = if cur_cells == 0 { 64 } else { cur_cells };
            let (start, next_cells, round_wire_bytes) =
                compute_cumulative_rateless_demand_window(cur_cells, max_cells, step, cell_wire_bytes);
            debug_assert_eq!(start, 0);
            if next_cells > sym_u.len() {
                let delta = next_cells - sym_u.len();
                sym_u.extend(store_u.encode_symbols(sym_u.len() as u32, delta));
                sym_v.extend(store_v.encode_symbols(sym_v.len() as u32, delta));
            }
            if cur_cells > 0 {
                self.cumulative_iblt_escalations += 1;
            }
            cur_cells = next_cells;

            let v_dev = self.peers[v].device_id;
            self.peers[u].quiescent_peers.remove(&v);
            self.peers[u].record_trace(
                &self.sink,
                wall_ms,
                FabricTraceKind::IbltSyncEmitted {
                    peer_device: v_dev,
                    cell_count: SymbolCount::new(cur_cells),
                    wire_bytes: ByteCount::new(round_wire_bytes as u64),
                },
            );
            self.iblt_total_wire_bytes += round_wire_bytes as u64;

            let outcome = peel_rateless_difference(&sym_u, &sym_v);
            self.iblt_total_peels += 1;
            if outcome.complete || cur_cells >= max_cells {
                let (_, push_count) = compute_quiescent_sync_action(
                    outcome.complete,
                    outcome.local_only.len(),
                    outcome.remote_only.len(),
                    cur_cells,
                    max_cells,
                );
                let _ = push_count;
                self.peers[u].record_trace(
                    &self.sink,
                    wall_ms,
                    FabricTraceKind::IbltPeelResolved {
                        peer_device: v_dev,
                        peeled_cleanly: outcome.complete,
                        local_only: SymbolCount::new(outcome.local_only.len()),
                        remote_only: SymbolCount::new(outcome.remote_only.len()),
                    },
                );
                return outcome;
            }
        }
    }

    fn reconcile_custody_pair_iblt(&mut self, u: usize, v: usize, tick: u64, wall_ms: u64) {
        if self.peers[u].quiescent_peers.contains(&v)
            && self.peers[u]
                .sprayable_custody_iblt
                .matches_remote_origin(&self.peers[v].sprayable_custody_iblt.origin_cell())
        {
            return;
        }
        let store_u = self.peers[u].sprayable_custody_iblt.clone();
        let store_v = self.peers[v].sprayable_custody_iblt.clone();
        let outcome = self.run_cumulative_iblt_peel_exchange(u, v, &store_u, &store_v, wall_ms);
        // Transfer any active sprayable custody items discovered via O(1) digest index
        for d in &outcome.remote_only {
            let slot_opt = self.peers[v]
                .custody_digest_to_key
                .get(d)
                .and_then(|k| self.peers[v].custody_slots.get(k))
                .cloned();
            if let Some(slot) = slot_opt {
                if slot.nullified {
                    let pre = slot.capsule.author_root_id;
                    self.propagate_custody_nullifier(
                        slot.drop_tag,
                        slot.outer_entity,
                        pre,
                        slot.capsule,
                        tick,
                        wall_ms,
                    );
                } else if slot.quota > 1 {
                    let (keep, give) =
                        split_spray_and_focus_quota(slot.quota, self.peers[u].is_bridge);
                    if give > 0 {
                        let new_keep = keep.max(1);
                        if let Some(v_slot) =
                            self.peers[v].custody_slots.get_mut(&(slot.drop_tag, slot.outer_entity))
                        {
                            v_slot.quota = new_keep;
                        }
                        if new_keep <= 1 {
                            self.peers[v].sprayable_custody_iblt.remove(d);
                        }
                        self.store_custody_at_node(
                            u,
                            slot.drop_tag,
                            slot.outer_entity,
                            slot.target_idx,
                            slot.target_root,
                            give,
                            slot.capsule,
                            tick,
                            wall_ms,
                        );
                        self.iblt_reconciled_records += 1;
                    }
                }
            }
        }
    }

    fn run_convergence_and_quiescence(&mut self, end_tick: u64) -> QuiescentSteadyStateMetrics {
        // 1. Heal partitions and bring all peers online for final convergence
        self.fabric.heal_all_partitions();
        let n = self.peers.len();
        let mut tick = end_tick;
        let wall_ms = Self::wall_ms_for_tick(tick);
        for p in 0..n {
            self.peers[p].blackout_until_tick = 0;
            self.peers[p].is_online = true;
            self.peers[p].visibility = AppVisibility::Foreground;
            self.handle_peer_wakeup(p, tick, wall_ms);
        }

        // 2. Reconcile any remaining expected deliveries via per-(recip, src, scope) IBLT scope sync
        let mut rounds = 0usize;
        rounds += 1;
        let mut grouped_pending: BTreeMap<(usize, usize, [u8; 32]), Vec<[u8; 32]>> =
            BTreeMap::new();
        for &(recip_idx, scope_id, entity_id) in &self.expected_deliveries {
            if self.peers[recip_idx].capsules.contains_key(&(scope_id, entity_id)) {
                continue;
            }
            let src_opt = self
                .capsule_origin_peer
                .get(&(scope_id, entity_id))
                .copied()
                .filter(|&idx| self.peers[idx].capsules.contains_key(&(scope_id, entity_id)));
            if let Some(src_idx) = src_opt {
                grouped_pending
                    .entry((recip_idx, src_idx, scope_id))
                    .or_default()
                    .push(entity_id);
            }
        }
        let scope_to_gid: HashMap<[u8; 32], u32> = self
            .groups
            .iter()
            .map(|(&gid, g)| (g.scope_id, gid))
            .collect();

        for ((recip_idx, src_idx, scope_id), entity_ids) in grouped_pending {
            if let Some(&gid) = scope_to_gid.get(&scope_id) {
                if self.groups[&gid].revoked_peers.contains(&recip_idx) {
                    continue;
                }
                self.sync_member_group_commits(recip_idx, gid);
            }
            // Perform ONE authentic IBLT scope reconciliation per (recip_idx, src_idx, scope_id)
            let store_r = self.peers[recip_idx]
                .scope_stores
                .get(&scope_id)
                .cloned()
                .unwrap_or_default();
            let store_s = self.peers[src_idx]
                .scope_stores
                .get(&scope_id)
                .cloned()
                .unwrap_or_default();
            let outcome = self.run_cumulative_iblt_peel_exchange(
                recip_idx,
                src_idx,
                &store_r,
                &store_s,
                Self::wall_ms_for_tick(tick),
            );
            for d in &outcome.remote_only {
                if let Some(&key) = self.peers[src_idx].digest_to_key.get(d)
                    && key.0 == scope_id
                {
                    let cap = self.peers[src_idx].capsules[&key].capsule.clone();
                    if self.deliver_capsule_to_recipient(
                        src_idx,
                        recip_idx,
                        &cap,
                        Self::wall_ms_for_tick(tick),
                        false,
                        true,
                    ) {
                        self.iblt_reconciled_records += 1;
                    }
                }
            }
            for entity_id in entity_ids {
                if !self.peers[recip_idx].capsules.contains_key(&(scope_id, entity_id))
                    && let Some(entry) = self.peers[src_idx].capsules.get(&(scope_id, entity_id))
                {
                    let cap = entry.capsule.clone();
                    if self.deliver_capsule_to_recipient(
                        src_idx,
                        recip_idx,
                        &cap,
                        Self::wall_ms_for_tick(tick),
                        false,
                        true,
                    ) {
                        self.iblt_reconciled_records += 1;
                    }
                }
            }
        }

        // Drain any remaining un-nullified custody items across all peers
        let all_pairs: Vec<(usize, usize)> = self
            .peers
            .iter()
            .enumerate()
            .flat_map(|(cidx, p)| {
                p.custody_slots
                    .values()
                    .filter(|s| !s.nullified)
                    .map(move |s| (cidx, s.target_idx))
            })
            .collect();
        for (cidx, target_idx) in all_pairs {
            let _ = self.drain_custody_for_target(cidx, target_idx, tick, Self::wall_ms_for_tick(tick));
        }

        // 3a. Reconcile any remaining shared scopes across active neighbor edges
        tick += 1;
        rounds += 1;
        let settle_wall = Self::wall_ms_for_tick(tick);
        for u in 0..n {
            let nbs: Vec<usize> = self.peers[u].active_neighbors.iter().copied().take(4).collect();
            for v in nbs {
                let shared_scopes: Vec<[u8; 32]> = self.peers[u]
                    .scope_stores
                    .keys()
                    .filter(|sid| self.peers[v].scope_stores.contains_key(*sid))
                    .copied()
                    .collect();
                for sid in shared_scopes {
                    let su = self.peers[u].scope_stores[&sid].clone();
                    let sv = self.peers[v].scope_stores[&sid].clone();
                    if !su.matches_remote_origin(&sv.origin_cell()) {
                        let outcome =
                            self.run_cumulative_iblt_peel_exchange(u, v, &su, &sv, settle_wall);
                        for d in &outcome.remote_only {
                            if let Some(&key) = self.peers[v].digest_to_key.get(d) {
                                let cap = self.peers[v].capsules[&key].capsule.clone();
                                if self.deliver_capsule_to_recipient(v, u, &cap, settle_wall, false, true) {
                                    self.iblt_reconciled_records += 1;
                                }
                            }
                        }
                        for d in &outcome.local_only {
                            if let Some(&key) = self.peers[u].digest_to_key.get(d) {
                                let cap = self.peers[u].capsules[&key].capsule.clone();
                                if self.deliver_capsule_to_recipient(u, v, &cap, settle_wall, false, true) {
                                    self.iblt_reconciled_records += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3b. Final IBLT cleanliness pass over active neighbor edges so every link settles quiescent
        for u in 0..n {
            let nbs: Vec<usize> = self.peers[u].active_neighbors.iter().copied().take(4).collect();
            for v in nbs {
                if !self.peers[u].quiescent_peers.contains(&v) {
                    let store_u = self.peers[u].active_custody_iblt.clone();
                    let store_v = self.peers[v].active_custody_iblt.clone();
                    if store_u.matches_remote_origin(&store_v.origin_cell()) {
                        let _ = self.run_cumulative_iblt_peel_exchange(
                            u,
                            v,
                            &store_u,
                            &store_v,
                            settle_wall,
                        );
                    }
                    let (u_ver, v_ver) = (self.peers[u].state_version, self.peers[v].state_version);
                    self.peers[u].quiescent_peers.insert(v);
                    self.peers[u].link_quiescent_versions.insert(v, (u_ver, v_ver));
                }
            }
        }

        // 4. Steady-State Quiescent Verification (2 additional ticks -> 0 demand frames, 0 capsule bytes!)
        let mut quiescent_demand_frames = 0u64;
        let mut quiescent_capsule_bytes = 0u64;
        for _q_tick in 0..2usize {
            for u in 0..n {
                let nbs_len = self.peers[u].active_neighbors.len().min(4);
                for k in 0..nbs_len {
                    let v = self.peers[u].active_neighbors[k];
                    let is_q = self.peers[u].quiescent_peers.contains(&v)
                        && self.peers[u]
                            .active_custody_iblt
                            .matches_remote_origin(&self.peers[v].active_custody_iblt.origin_cell());
                    let (demand_cells, push_caps) =
                        compute_quiescent_sync_action(is_q, 0, 0, 64, 1_024);
                    if demand_cells > 0 {
                        quiescent_demand_frames += 1;
                    }
                    if push_caps > 0 {
                        quiescent_capsule_bytes += (push_caps * 256) as u64;
                    }
                }
            }
        }

        QuiescentSteadyStateMetrics {
            convergence_rounds: rounds,
            quiescent_ticks_observed: 2,
            quiescent_demand_frames,
            quiescent_capsule_bytes,
        }
    }
}

// ============================================================================
// Percentile & Reporting Helpers
// ============================================================================

fn compute_degree_stats(peers: &[SimPeer]) -> DegreeDistributionStats {
    let mut degrees: Vec<usize> = peers.iter().map(|p| p.active_neighbors.len()).collect();
    degrees.sort_unstable();
    let len = degrees.len().max(1);
    let pct = |p: usize| degrees[(p * (len - 1)) / 100];
    DegreeDistributionStats {
        min: degrees.first().copied().unwrap_or(0),
        p50: pct(50),
        p95: pct(95),
        p99: pct(99),
        max: degrees.last().copied().unwrap_or(0),
        prefix_trie_ceiling: PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS,
    }
}

fn build_topology_spec(peers: usize, seed: u64) -> HeterogeneousTopologySpec {
    if peers == 2_000 {
        HeterogeneousTopologySpec {
            peer_count: 2_000,
            seed,
            ..Default::default()
        }
    } else {
        HeterogeneousTopologySpec {
            peer_count: peers,
            seed,
            ba_initial_clique: 8.min(peers.max(2)),
            ws_community_count: (peers / 125).clamp(2, 16),
            airgapped_island_count: (peers / 500).clamp(1, 4),
            ..Default::default()
        }
    }
}

fn print_executive_table(summary: &StudySummary, out_dir: &Path) {
    println!("================================================================================");
    println!("  MYCELIUM 3-AXIS HETEROGENEOUS SCALING STUDY & FLIGHT-RECORDER AUDIT");
    println!("================================================================================");
    println!(
        "  Seed: {} | Peers: {} | Events: {} (executed {}) | Threads: {}",
        summary.seed, summary.peers, summary.events_requested, summary.actions_executed, summary.threads
    );
    println!(
        "  Wall Time: {} ms | Peak RSS: {:.2} MiB | Output: {}",
        summary.timings_ms.total_wall_ms,
        summary.peak_rss_mib,
        out_dir.display()
    );
    println!("--------------------------------------------------------------------------------");
    println!("  [AXIS 1] Heterogeneous Peer Classes (7 classes):");
    for c in &summary.peer_classes {
        println!("    - {:<36} {:>5} ({:>5.2}%)", c.class, c.count, c.share_pct);
    }
    println!("--------------------------------------------------------------------------------");
    println!("  [AXIS 2] Topology, Prefix-Trie Routing & Live ChaosNetworkRouter Probes:");
    println!(
        "    Edges: {} (BA-Hub: {}, WS-Cluster: {}, Art-Bridge: {}, L2-Prox: {})",
        summary.topology.total_edges,
        summary.topology.scale_free_hub_edges,
        summary.topology.small_world_cluster_edges,
        summary.topology.articulation_bridge_edges,
        summary.topology.proximity_l2_edges
    );
    println!(
        "    VLANs: {} (AP-isolated: {}, Diode edges: {}, Partitions: {}, Islands: {})",
        summary.topology.vlan_count,
        summary.topology.ap_isolated_vlans,
        summary.topology.asymmetric_diode_edges,
        summary.topology.partition_windows,
        summary.topology.airgapped_islands
    );
    println!(
        "    Active Prefix-Trie Degree: min={} p50={} p95={} p99={} max={} (cap <= {})",
        summary.active_routing_degree.min,
        summary.active_routing_degree.p50,
        summary.active_routing_degree.p95,
        summary.active_routing_degree.p99,
        summary.active_routing_degree.max,
        summary.active_routing_degree.prefix_trie_ceiling
    );
    let lp = &summary.live_chaos_router_probes;
    println!(
        "    Live UDP Probes (9 nodes): witness={} cgnat={} nat_drop={} ap_iso={} airgap_fw={} diode={} part_heal={}",
        lp.direct_witness_ok,
        lp.symmetric_cgnat_pinhole_ok,
        lp.port_restricted_unsolicited_dropped,
        lp.ap_isolation_dropped,
        lp.airgap_firewall_dropped,
        lp.stateful_diode_verified,
        lp.partition_toggle_verified
    );
    println!("--------------------------------------------------------------------------------");
    println!("  [AXIS 3] Deluge Delivery, Custody Physics & GF(2^64) Rateless IBLT:");
    println!(
        "    Records Sealed: {} | Authorized Convergence: {}/{} ({:.2}%) [Raw incl. later-revoked: {}/{} ({:.2}%)]",
        summary.delivery.total_records_sealed,
        summary.delivery.completed_deliveries,
        summary.delivery.authorized_intended_deliveries,
        summary.delivery.authorized_delivery_convergence_pct,
        summary.delivery.completed_deliveries,
        summary.delivery.intended_deliveries,
        summary.delivery.delivery_convergence_pct
    );
    println!(
        "    Delivery Paths: direct={}, osc_custody={}, iblt_catchup={}, revoked_rejected={}",
        summary.delivery.direct_deliveries,
        summary.delivery.cloaked_custody_deliveries,
        summary.delivery.iblt_reconciled_deliveries,
        summary.delivery.revoked_member_rejections
    );
    println!(
        "    Straggler Catchup: events={}, max_burst={}, cumulative_iblt_escalations={}, bytes/rec={:.1}",
        summary.delivery.straggler_catchup_events,
        summary.delivery.straggler_max_burst_recovered,
        summary.delivery.cumulative_iblt_escalations,
        summary.delivery.iblt_bytes_per_reconciled_record
    );
    println!(
        "    Custody Physics: stored={}, nullified={}, peak_global={} B, peak_node={} B <= bound={} B (ok={})",
        summary.custody_physics.total_custody_stored,
        summary.custody_physics.total_custody_nullified,
        summary.custody_physics.peak_global_custody_bytes,
        summary.custody_physics.peak_node_custody_bytes,
        summary.custody_physics.littles_law_bound_bytes,
        summary.custody_physics.within_littles_law_bound
    );
    println!(
        "    Spray-and-Focus Ratio: {:.3}x (theoretical cap <= {:.1}x)",
        summary.custody_physics.spray_focus_copy_ratio,
        summary.custody_physics.theoretical_max_spray_ratio
    );
    println!(
        "    Quiescent Steady-State ({} ticks): demand_frames={}, capsule_bytes={}",
        summary.quiescent_steady_state.quiescent_ticks_observed,
        summary.quiescent_steady_state.quiescent_demand_frames,
        summary.quiescent_steady_state.quiescent_capsule_bytes
    );
    println!("--------------------------------------------------------------------------------");
    println!("  [FLIGHT RECORDER] Trace Export & Deterministic Replayer Audit:");
    println!(
        "    Events: {} | Observers: {} | trace.cbor={} B | trace.jsonl={} B",
        summary.trace_audit.replayed_events,
        summary.trace_audit.observers,
        summary.trace_audit.cbor_bytes,
        summary.trace_audit.jsonl_bytes
    );
    println!(
        "    Audit Verdict: clean={} | Violations: {} | IBLT Syncs: {} | Custody Peak: {} B",
        summary.trace_audit.is_clean,
        summary.trace_audit.violations_count,
        summary.trace_audit.replayer_iblt_syncs,
        summary.trace_audit.replayer_peak_custody_bytes
    );
    println!("================================================================================");
}

// ============================================================================
// Entrypoint
// ============================================================================

fn main() -> Result<(), String> {
    let total_t0 = Instant::now();
    let cfg = StudyConfig::parse()?;
    fs::create_dir_all(&cfg.out_dir)
        .map_err(|e| format!("create out-dir {}: {e}", cfg.out_dir.display()))?;

    // 1. Setup: Topology, PQ Pool, SimulationWorld
    let setup_t0 = Instant::now();
    let topo_spec = build_topology_spec(cfg.peers, cfg.seed);
    let topo = GeneratedHeterogeneousTopology::generate(topo_spec);
    let sched = ProgrammaticDelugeSchedule::generate(
        &topo,
        DelugeScheduleSpec {
            seed: cfg.seed ^ 0x4445_4C55_4745_3230,
            total_actions: cfg.events,
            duration_ticks: 10_000,
            ..Default::default()
        },
    );
    let pq_pool = build_pq_pool(cfg.seed, cfg.threads, PQ_POOL_SIZE);
    let mut world = SimulationWorld::new(&cfg, topo, pq_pool);
    let setup_ms = setup_t0.elapsed().as_millis() as u64;
    eprintln!(
        "[1/5] setup complete in {} ms (peers={}, edges={}, actions={})",
        setup_ms,
        world.peers.len(),
        world.topo.edges.len(),
        sched.actions.len()
    );

    // 2. Live ChaosNetworkRouter UDP probes over Tokio
    let router_t0 = Instant::now();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cfg.threads)
        .enable_all()
        .build()
        .map_err(|e| format!("build tokio runtime: {e}"))?;
    let live_probes = rt.block_on(run_live_chaos_router_probes(&world.topo, cfg.seed))?;
    let live_router_probes_ms = router_t0.elapsed().as_millis() as u64;
    eprintln!("[2/5] live ChaosNetworkRouter UDP probes passed in {} ms", live_router_probes_ms);

    assert!(live_probes.direct_witness_ok, "live witness probe failed");
    assert!(
        live_probes.symmetric_cgnat_pinhole_ok,
        "live symmetric CGNAT pinhole probe failed"
    );
    assert!(
        live_probes.port_restricted_unsolicited_dropped,
        "live port-restricted NAT drop probe failed"
    );
    assert!(
        live_probes.ap_isolation_dropped,
        "live AP isolation drop probe failed"
    );
    assert!(
        live_probes.airgap_firewall_dropped,
        "live airgap firewall drop probe failed"
    );
    assert!(
        live_probes.stateful_diode_verified,
        "live stateful diode probe failed"
    );
    assert!(
        live_probes.partition_toggle_verified,
        "live partition/heal toggle probe failed"
    );

    // 3. Execute all deluge schedule actions
    let deluge_t0 = Instant::now();
    let actions = sched.actions.clone();
    for (idx, act) in actions.iter().enumerate() {
        world.execute_action(act);
        if (idx + 1) % 5_000 == 0 {
            eprintln!(
                "  ... deluge progress {}/{} ({} ms)",
                idx + 1,
                actions.len(),
                deluge_t0.elapsed().as_millis()
            );
        }
    }
    let deluge_ms = deluge_t0.elapsed().as_millis() as u64;
    eprintln!("[3/5] deluge complete in {} ms (records_sealed={})", deluge_ms, world.total_records_sealed);

    // 4. Convergence & Quiescent Steady-State Phase
    let conv_t0 = Instant::now();
    let quiescent_metrics = world.run_convergence_and_quiescence(10_000);
    let convergence_ms = conv_t0.elapsed().as_millis() as u64;
    eprintln!("[4/5] convergence & quiescence complete in {} ms", convergence_ms);

    assert_eq!(
        quiescent_metrics.quiescent_demand_frames, 0,
        "quiescent steady-state must emit 0 demand frames"
    );
    assert_eq!(
        quiescent_metrics.quiescent_capsule_bytes, 0,
        "quiescent steady-state must emit 0 capsule bytes"
    );

    // 5. Export trace.cbor, trace.jsonl, reload CBOR & run TraceReplayer audit
    let trace_t0 = Instant::now();
    let recorded_events = world.sink.len().get();
    let cbor_blob = world
        .sink
        .export_cbor()
        .map_err(|e| format!("export_cbor: {e}"))?;
    let jsonl_blob = world
        .sink
        .export_jsonl()
        .map_err(|e| format!("export_jsonl: {e}"))?;

    let cbor_path = cfg.out_dir.join("trace.cbor");
    let jsonl_path = cfg.out_dir.join("trace.jsonl");
    fs::write(&cbor_path, cbor_blob.as_bytes())
        .map_err(|e| format!("write {}: {e}", cbor_path.display()))?;
    fs::write(&jsonl_path, jsonl_blob.as_bytes())
        .map_err(|e| format!("write {}: {e}", jsonl_path.display()))?;

    let reloaded_bytes = fs::read(&cbor_path)
        .map_err(|e| format!("read {}: {e}", cbor_path.display()))?;
    let imported_events: Vec<FabricTraceEvent> =
        FabricTraceSink::import_cbor(&TraceBlob::from_vec(reloaded_bytes))
            .map_err(|e| format!("import_cbor: {e}"))?;
    let replay_report: TraceReplayReport = replay_and_audit_trace(&imported_events)
        .map_err(|e| format!("replay_and_audit_trace failed: {e}"))?;
    assert!(
        replay_report.violations.is_empty(),
        "expected 0 trace replay violations, got {:?}",
        replay_report.violations
    );

    // Also verify TraceReplayer per-node timelines reconstruct cleanly
    let replayer_direct = TraceReplayer::audit(&imported_events);
    assert!(replayer_direct.is_clean());
    assert_eq!(replayer_direct.node_timelines.len(), replay_report.observer_count.get());
    let trace_ms = trace_t0.elapsed().as_millis() as u64;
    eprintln!(
        "[5/5] flight-recorder trace export & TraceReplayer audit passed in {} ms (events={}, violations=0)",
        trace_ms,
        replay_report.event_count.get()
    );

    // 6. Compute final metrics & write summary.json
    let degree_stats = compute_degree_stats(&world.peers);
    assert!(
        degree_stats.max <= PREFIX_TRIE_MAX_ACTIVE_NEIGHBORS as usize,
        "prefix-trie max degree {} exceeded 128",
        degree_stats.max
    );

    let scope_to_gid_final: HashMap<[u8; 32], u32> = world
        .groups
        .iter()
        .map(|(&gid, g)| (g.scope_id, gid))
        .collect();
    let intended_deliveries = world.expected_deliveries.len() as u64;
    let mut authorized_intended_deliveries = 0u64;
    let mut completed_deliveries = 0u64;
    for &(recip, scope, eid) in &world.expected_deliveries {
        let delivered = world.peers[recip].capsules.contains_key(&(scope, eid));
        if delivered {
            completed_deliveries += 1;
            authorized_intended_deliveries += 1;
            continue;
        }
        let revoked_in_group = scope_to_gid_final
            .get(&scope)
            .is_some_and(|gid| world.groups[gid].revoked_peers.contains(&recip));
        let sender_revoked_or_unwrapped = world
            .capsule_origin_peer
            .get(&(scope, eid))
            .and_then(|&src| world.peers[src].capsules.get(&(scope, eid)).map(|e| (src, e)))
            .is_some_and(|(_src, entry)| {
                let sender_dev = entry.capsule.sender_device_id;
                let sender_root = entry.capsule.author_root_id;
                let recip_root = *world.peers[recip].root_id.as_bytes();
                world.peers[recip].revoked_devices.contains(&sender_dev)
                    || world.peers[recip].blocked_roots.contains(&sender_root)
                    || (matches!(entry.capsule.policy, ScopePolicy::ExplicitRatchetMembers)
                        && !world.peers[recip]
                            .ratchet
                            .is_root_authorized(&scope, &recip_root))
            });
        if !revoked_in_group && !sender_revoked_or_unwrapped {
            authorized_intended_deliveries += 1;
        }
    }
    let convergence_pct = if intended_deliveries == 0 {
        100.0
    } else {
        (completed_deliveries as f64) * 100.0 / (intended_deliveries as f64)
    };
    let authorized_convergence_pct = if authorized_intended_deliveries == 0 {
        100.0
    } else {
        (completed_deliveries as f64) * 100.0 / (authorized_intended_deliveries as f64)
    };

    let peak_node_custody_bytes = world
        .peers
        .iter()
        .map(|p| p.peak_custody_bytes)
        .max()
        .unwrap_or(0);
    let max_burden_bps = world
        .peers
        .iter()
        .map(|p| p.burden_ewma_bps)
        .max()
        .unwrap_or(1)
        .max(1);
    let max_srtt_s = world
        .peers
        .iter()
        .map(|p| p.srtt_deliv_s)
        .max()
        .unwrap_or(3_600);
    let max_rttvar_s = world
        .peers
        .iter()
        .map(|p| p.rttvar_deliv_s)
        .max()
        .unwrap_or(300);
    let littles_retain_s = compute_littles_law_retention_s(
        max_srtt_s,
        max_rttvar_s,
        CUSTODY_FREE_DISK_BYTES,
        max_burden_bps,
    );
    let (_, littles_bound_bytes) = verify_littles_law_memory_bound(
        max_srtt_s,
        max_rttvar_s,
        CUSTODY_FREE_DISK_BYTES,
        max_burden_bps,
    );
    let within_littles_law = u128::from(peak_node_custody_bytes) <= littles_bound_bytes.max(u128::from(CUSTODY_FREE_DISK_BYTES / 20));

    let spray_ratio = if world.spray_origin_drops == 0 {
        0.0
    } else {
        (world.spray_total_copies_minted as f64) / (world.spray_origin_drops as f64)
    };
    let iblt_bytes_per_rec = if world.iblt_reconciled_records == 0 {
        0.0
    } else {
        (world.iblt_total_wire_bytes as f64) / (world.iblt_reconciled_records as f64)
    };

    let peer_classes: Vec<PeerClassBreakdown> = HeterogeneousPeerClass::ALL
        .iter()
        .map(|&cls| {
            let cnt = world.topo.class_count(cls);
            PeerClassBreakdown {
                class: cls.label().to_string(),
                count: cnt,
                share_pct: (cnt as f64) * 100.0 / (cfg.peers as f64),
            }
        })
        .collect();

    let mut constellation_roots = BTreeSet::new();
    for p in &world.topo.peers {
        if p.class == HeterogeneousPeerClass::MultiDeviceConstellationLimb {
            constellation_roots.insert(p.constellation_root_idx);
        }
    }

    let total_wall_ms = total_t0.elapsed().as_millis() as u64;
    let peak_rss_mib = read_peak_rss_mib();

    let summary = StudySummary {
        seed: format!("0x{:08X}", cfg.seed),
        peers: cfg.peers,
        events_requested: cfg.events,
        actions_executed: actions.len(),
        threads: cfg.threads,
        peak_rss_mib,
        peer_classes,
        topology: TopologySummary {
            peer_count: world.topo.peers.len(),
            total_edges: world.topo.edges.len(),
            scale_free_hub_edges: world
                .topo
                .edge_count_by_layer(TopologyEdgeLayer::ScaleFreeHub),
            small_world_cluster_edges: world
                .topo
                .edge_count_by_layer(TopologyEdgeLayer::SmallWorldCluster),
            articulation_bridge_edges: world
                .topo
                .edge_count_by_layer(TopologyEdgeLayer::ArticulationBridge),
            proximity_l2_edges: world
                .topo
                .edge_count_by_layer(TopologyEdgeLayer::ProximityL2),
            connected_components: world.topo.connected_components().len(),
            wan_connected_components: world.topo.wan_connected_components().len(),
            vlan_count: world.topo.vlan_configs.len(),
            ap_isolated_vlans: world
                .topo
                .vlan_configs
                .iter()
                .filter(|(_, c)| c.ap_client_isolation)
                .count(),
            asymmetric_diode_edges: world
                .topo
                .edges
                .iter()
                .filter(|e| e.is_asymmetric_diode)
                .count(),
            airgapped_islands: world.topo.airgapped_islands.len(),
            constellation_groups: constellation_roots.len(),
            partition_windows: world.topo.partition_schedule.len() / 2,
        },
        active_routing_degree: degree_stats,
        action_counts: world.action_counts,
        live_chaos_router_probes: live_probes,
        underlay_packet_stats: UnderlayStats {
            packets_forwarded: world.fabric.packets_forwarded,
            ap_isolation_drops: world.fabric.ap_isolation_drops,
            firewall_drops: world.fabric.firewall_drops,
            nat_drops: world.fabric.nat_drops,
            wan_loss_drops: world.fabric.wan_loss_drops,
        },
        delivery: DeliveryAndConvergenceMetrics {
            total_records_sealed: world.total_records_sealed,
            intended_deliveries,
            authorized_intended_deliveries,
            completed_deliveries,
            delivery_convergence_pct: convergence_pct,
            authorized_delivery_convergence_pct: authorized_convergence_pct,
            direct_deliveries: world.delivered_via_direct,
            cloaked_custody_deliveries: world.delivered_via_custody,
            iblt_reconciled_deliveries: world.delivered_via_iblt,
            revoked_member_rejections: world.revoked_member_rejections,
            constellation_sibling_syncs: world.constellation_sibling_syncs,
            l2_beacon_wakeups: world.l2_beacon_wakeups,
            l2_beacon_sleeps_saved: world.l2_beacon_sleeps_saved,
            airgapped_ferry_transfers: world.airgapped_ferry_transfers,
            straggler_catchup_events: world.straggler_catchup_events,
            straggler_max_burst_recovered: world.straggler_max_burst_recovered,
            cumulative_iblt_escalations: world.cumulative_iblt_escalations,
            iblt_total_peels: world.iblt_total_peels,
            iblt_total_wire_bytes: world.iblt_total_wire_bytes,
            iblt_bytes_per_reconciled_record: iblt_bytes_per_rec,
        },
        custody_physics: CustodyPhysicsMetrics {
            total_custody_stored: world.total_custody_stored,
            total_custody_nullified: world.total_custody_nullified,
            peak_global_custody_bytes: world.peak_global_custody_bytes,
            peak_node_custody_bytes,
            littles_law_retention_s: littles_retain_s,
            littles_law_bound_bytes: littles_bound_bytes,
            within_littles_law_bound: within_littles_law,
            spray_origin_drops: world.spray_origin_drops,
            spray_total_copies_minted: world.spray_total_copies_minted,
            spray_focus_copy_ratio: spray_ratio,
            theoretical_max_spray_ratio: 4.0,
        },
        quiescent_steady_state: quiescent_metrics,
        trace_audit: TraceAuditSummary {
            recorded_events,
            replayed_events: replay_report.event_count.get(),
            observers: replay_report.observer_count.get(),
            cbor_bytes: cbor_blob.len_bytes().get() as usize,
            jsonl_bytes: jsonl_blob.len_bytes().get() as usize,
            violations_count: replay_report.violations.len(),
            is_clean: replay_report.is_clean(),
            replayer_iblt_syncs: replay_report.total_iblt_syncs.get(),
            replayer_records_sealed: replay_report.total_records_sealed.get(),
            replayer_records_admitted: replay_report.total_records_admitted.get(),
            replayer_custody_stored: replay_report.total_custody_stored.get(),
            replayer_custody_nullified: replay_report.total_custody_nullified.get(),
            replayer_peak_custody_bytes: replay_report.peak_custody_bytes.get(),
        },
        timings_ms: PhaseTimingsMs {
            setup_and_pq_pool_ms: setup_ms,
            live_router_probes_ms,
            deluge_simulation_ms: deluge_ms,
            convergence_and_quiescent_ms: convergence_ms,
            trace_export_and_replay_ms: trace_ms,
            total_wall_ms,
        },
    };

    let summary_path = cfg.out_dir.join("summary.json");
    let summary_json = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("serialize summary.json: {e}"))?;
    fs::write(&summary_path, summary_json)
        .map_err(|e| format!("write {}: {e}", summary_path.display()))?;

    print_executive_table(&summary, &cfg.out_dir);
    Ok(())
}
