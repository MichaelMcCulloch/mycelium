#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Programmable Adversarial Network Topology, NAT/VLAN/WAN Chaos Router,
//! and 2,000-Peer Heterogeneous Topology & Deluge Workload Generators (`net_chaos`).
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use crate::error::UiError;
use crate::transport::VirtualLanBus;
/// Virtual L2/L3 broadcast & routing domain identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)] pub struct VlanId(pub u16);
/// Per-VLAN L2 switching configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct VlanConfig {
    /// When `true`, drops direct packet delivery between two non-bridge client nodes on the same VLAN.
    pub ap_client_isolation: bool,
}
/// Inter-VLAN L3/L4 firewall policy for directional traffic `(src_vlan -> dst_vlan)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum FirewallPolicy {
    /// Routed L3 traffic permitted.
    Allow,
    /// Air-gapped partition: all packets dropped.
    DropAll,
    /// Stateful firewall: unsolicited `src_vlan -> dst_vlan` packets are dropped until
    StatefulDropUnsolicited,
}
/// Realistic L4 NAT port-rewriting & inbound filtering behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum NatMode {
    /// Direct routed VLAN / public bridge IP (no NAT translation across VLANs).
    None,
    /// Endpoint-Independent Mapping, Endpoint-Independent Filtering (rewrites source IP:port).
    FullCone { wan_ip: Ipv4Addr },
    /// Endpoint-Independent Mapping, Address-Dependent Filtering.
    RestrictedCone { wan_ip: Ipv4Addr },
    /// Endpoint-Independent Mapping, Address-and-Port-Dependent Filtering (Home / Carrier 5G NAT).
    PortRestrictedCone { wan_ip: Ipv4Addr },
    /// Address-and-Port-Dependent Mapping + Filtering: allocates a distinct WAN port per destination
    SymmetricCgnat { wan_ip: Ipv4Addr },
}
/// Configurable WAN link impairment parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct LinkImpairment {
    /// Base one-way propagation delay in milliseconds (e.g. `110 ms` -> `220 ms` RTT).
    pub one_way_latency_ms: u64,
    /// Uniform `±jitter_ms` around `one_way_latency_ms` (induces natural packet reordering).
    pub jitter_ms: u64,
    /// Packet drop probability in parts-per-million (`0..=1_000_000`; `150_000` = `15%` loss).
    pub drop_rate_ppm: u32,
}
/// Atomic telemetry snapshot of packets forwarded and dropped by [`ChaosNetworkRouter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ChaosRouterStatsSnapshot {
    /// Total UDP datagrams delivered to destination sockets.
    pub packets_forwarded: u64,
    /// UDP datagrams delivered directly between two non-bridge client nodes.
    pub direct_client_to_client_forwarded: u64,
    /// Datagrams dropped by Wi-Fi AP Client Isolation.
    pub ap_isolation_drops: u64,
    /// Datagrams dropped by inter-VLAN firewall policies.
    pub firewall_drops: u64,
    /// Unsolicited datagrams dropped by stateful NAT inbound filtering.
    pub nat_drops: u64,
    /// Datagrams dropped by simulated WAN packet loss.
    pub wan_loss_drops: u64,
}

/// Layer-4 protocol identifier for captured wire packets (`17` = UDP, `6` = TCP).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum CapturedL4Proto {
    Udp,
    Tcp,
}

/// Single raw wire packet captured across the virtual network fabric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedWirePacket {
    /// Monotonic microseconds since sniffer epoch (or UNIX epoch us).
    pub timestamp_us: u64,
    /// Layer-4 transport (`Udp` or `Tcp`).
    pub proto: CapturedL4Proto,
    /// Effective wire source endpoint (`SocketAddr`).
    pub src: SocketAddr,
    /// Effective wire destination endpoint (`SocketAddr`).
    pub dst: SocketAddr,
    /// Exact outer wire payload bytes observed on the link.
    pub payload: Vec<u8>,
}

fn current_unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
}

fn ones_complement_checksum(initial: u32, data: &[u8]) -> u16 {
    let mut sum = initial;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([rem, 0])));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}

fn map_ip_to_v4_octets(ip: IpAddr) -> [u8; 4] {
    match ip {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped.octets()
            } else {
                let o = v6.octets();
                [10, 254, o[14] ^ o[6], o[15] ^ o[7]]
            }
        }
    }
}

/// Write captured packets to an IEEE `.pcap` file (`LINKTYPE_RAW = 101`) with valid
/// synthesized IPv4/IPv6 and UDP/TCP headers so standard dissectors can inspect them.
pub fn write_pcap_raw_ip(path: &Path, packets: &[CapturedWirePacket]) -> std::io::Result<()> {
    let file = std::fs::File::create(path)?;
    let mut w = std::io::BufWriter::new(file);

    // 24-byte libpcap global header (little-endian, microsecond resolution, LINKTYPE_RAW = 101).
    w.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?;
    w.write_all(&4u16.to_le_bytes())?;
    w.write_all(&0i32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&65535u32.to_le_bytes())?;
    w.write_all(&101u32.to_le_bytes())?;

    let mut tcp_seq_by_flow: HashMap<(SocketAddr, SocketAddr), u32> = HashMap::new();
    let mut frame = Vec::with_capacity(2048);

    for (pkt_idx, pkt) in packets.iter().enumerate() {
        frame.clear();
        let l4_proto: u8 = match pkt.proto {
            CapturedL4Proto::Udp => 17,
            CapturedL4Proto::Tcp => 6,
        };
        let l4_hdr_len: usize = match pkt.proto {
            CapturedL4Proto::Udp => 8,
            CapturedL4Proto::Tcp => 20,
        };

        let use_v6 = match (pkt.src.ip(), pkt.dst.ip()) {
            (IpAddr::V6(s6), IpAddr::V6(d6)) => {
                s6.to_ipv4_mapped().is_none() && d6.to_ipv4_mapped().is_none()
            }
            _ => false,
        };
        let ip_hdr_len: usize = if use_v6 { 40 } else { 20 };
        let max_payload = 65535usize.saturating_sub(ip_hdr_len + l4_hdr_len);
        let payload = if pkt.payload.len() > max_payload {
            &pkt.payload[..max_payload]
        } else {
            &pkt.payload[..]
        };

        let l4_len = l4_hdr_len + payload.len();
        let total_ip_len = ip_hdr_len + l4_len;

        let pseudo_sum: u32 = if use_v6 {
            let (IpAddr::V6(s6), IpAddr::V6(d6)) = (pkt.src.ip(), pkt.dst.ip()) else {
                unreachable!()
            };
            let s_oct = s6.octets();
            let d_oct = d6.octets();
            frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            frame.extend_from_slice(&(l4_len as u16).to_be_bytes());
            frame.push(l4_proto);
            frame.push(64);
            frame.extend_from_slice(&s_oct);
            frame.extend_from_slice(&d_oct);

            let mut psum = 0u32;
            for c in s_oct.chunks_exact(2).chain(d_oct.chunks_exact(2)) {
                psum = psum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
            }
            psum = psum.wrapping_add(l4_len as u32);
            psum = psum.wrapping_add(u32::from(l4_proto));
            psum
        } else {
            let s4 = map_ip_to_v4_octets(pkt.src.ip());
            let d4 = map_ip_to_v4_octets(pkt.dst.ip());
            let mut ip4 = [0u8; 20];
            ip4[0] = 0x45;
            ip4[1] = 0x00;
            ip4[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
            ip4[4..6].copy_from_slice(&((pkt_idx & 0xFFFF) as u16).to_be_bytes());
            ip4[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            ip4[8] = 64;
            ip4[9] = l4_proto;
            ip4[12..16].copy_from_slice(&s4);
            ip4[16..20].copy_from_slice(&d4);
            let ip_cksum = ones_complement_checksum(0, &ip4);
            ip4[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            frame.extend_from_slice(&ip4);

            let mut psum = 0u32;
            psum = psum.wrapping_add(u32::from(u16::from_be_bytes([s4[0], s4[1]])));
            psum = psum.wrapping_add(u32::from(u16::from_be_bytes([s4[2], s4[3]])));
            psum = psum.wrapping_add(u32::from(u16::from_be_bytes([d4[0], d4[1]])));
            psum = psum.wrapping_add(u32::from(u16::from_be_bytes([d4[2], d4[3]])));
            psum = psum.wrapping_add(u32::from(l4_proto));
            psum = psum.wrapping_add(l4_len as u32);
            psum
        };

        let l4_start = frame.len();
        match pkt.proto {
            CapturedL4Proto::Udp => {
                frame.extend_from_slice(&pkt.src.port().to_be_bytes());
                frame.extend_from_slice(&pkt.dst.port().to_be_bytes());
                frame.extend_from_slice(&(l4_len as u16).to_be_bytes());
                frame.extend_from_slice(&[0u8; 2]);
                frame.extend_from_slice(payload);
                let cksum = ones_complement_checksum(pseudo_sum, &frame[l4_start..]);
                let final_cksum = if cksum == 0 { 0xFFFF } else { cksum };
                frame[l4_start + 6..l4_start + 8].copy_from_slice(&final_cksum.to_be_bytes());
            }
            CapturedL4Proto::Tcp => {
                let seq_entry = tcp_seq_by_flow.entry((pkt.src, pkt.dst)).or_insert(1);
                let seq = *seq_entry;
                *seq_entry = seq_entry.wrapping_add(payload.len().max(1) as u32);
                frame.extend_from_slice(&pkt.src.port().to_be_bytes());
                frame.extend_from_slice(&pkt.dst.port().to_be_bytes());
                frame.extend_from_slice(&seq.to_be_bytes());
                frame.extend_from_slice(&1u32.to_be_bytes());
                frame.push(0x50); // Data offset: 5 * 4 = 20 bytes
                frame.push(0x18); // PSH | ACK
                frame.extend_from_slice(&65535u16.to_be_bytes());
                frame.extend_from_slice(&[0u8; 2]);
                frame.extend_from_slice(&[0u8; 2]);
                frame.extend_from_slice(payload);
                let cksum = ones_complement_checksum(pseudo_sum, &frame[l4_start..]);
                frame[l4_start + 16..l4_start + 18].copy_from_slice(&cksum.to_be_bytes());
            }
        }

        let ts_sec = (pkt.timestamp_us / 1_000_000) as u32;
        let ts_usec = (pkt.timestamp_us % 1_000_000) as u32;
        let cap_len = frame.len() as u32;
        let orig_len = (ip_hdr_len + l4_hdr_len + pkt.payload.len()) as u32;
        w.write_all(&ts_sec.to_le_bytes())?;
        w.write_all(&ts_usec.to_le_bytes())?;
        w.write_all(&cap_len.to_le_bytes())?;
        w.write_all(&orig_len.to_le_bytes())?;
        w.write_all(&frame)?;
    }

    w.flush()
}

/// Deterministic `SplitMix64` PRNG for reproducible chaos routing, topologies, and deluge workloads.
#[derive(Clone, Debug)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    /// Create a new `SplitMix64` PRNG from `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Advance and return the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Return a uniform index in `0..upper` (returns `0` if `upper == 0`).
    pub fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }

    /// Return a uniform `f64` in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Sample a Bernoulli event with probability `ppm / 1_000_000`.
    pub fn bernoulli_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        (self.next_u64() % 1_000_000) < u64::from(ppm)
    }

    /// Return a uniform `u64` in `lo..=hi_inclusive`.
    pub fn gen_range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if hi_inclusive <= lo {
            return lo;
        }
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() % span)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] struct NodeId(usize);
struct AttachedNode {
    real_addr: SocketAddr, vlan: VlanId, vnic_addr: SocketAddr, vnic_sock: Arc<UdpSocket>, nat_mode: NatMode, is_bridge: bool, cone_binding: Option<SocketAddr>,
    sym_bindings: HashMap<SocketAddr, SocketAddr>, } struct NatBindingEntry { owner: NodeId, wan_sock: Arc<UdpSocket>, mode: NatMode,
    allowed_ips: HashSet<IpAddr>, allowed_endpoints: HashSet<SocketAddr>,
}
#[derive(Clone, Copy)] enum ProxyTargetKind { Vnic(NodeId, SocketAddr), NatWan(SocketAddr), }
struct RouterInner {
    rng: SplitMix64, vlans: HashMap<VlanId, VlanConfig>, vlan_buses: HashMap<VlanId, Arc<VirtualLanBus>>,
    firewall_rules: HashMap<(VlanId, VlanId), FirewallPolicy>,
    /// Active directional flows `(src_vaddr, dst_vaddr)` opening reverse stateful firewall pinholes.
    firewall_conntrack: HashSet<(SocketAddr, SocketAddr)>, default_impairment: LinkImpairment, vlan_pair_impairment: HashMap<(VlanId, VlanId), LinkImpairment>,
    nodes: Vec<AttachedNode>, real_to_node: HashMap<SocketAddr, NodeId>, vnic_to_node: HashMap<SocketAddr, NodeId>,
    nat_table: HashMap<SocketAddr, NatBindingEntry>, tasks: Vec<JoinHandle<()>>, stats: ChaosRouterStatsSnapshot,
    sniffer_enabled: bool, captured_packets: Vec<CapturedWirePacket>,
}
/// Real-UDP L3/L4 Adversarial Network Topology, NAT, Stateful Firewall, and WAN Chaos Router.
pub struct ChaosNetworkRouter { inner: Arc<StdMutex<RouterInner>>, }
impl Drop for ChaosNetworkRouter { fn drop(&mut self) { if let Ok(mut guard) = self.inner.lock() { for h in guard.tasks.drain(..) { h.abort(); } } } }
impl ChaosNetworkRouter {
    /// Construct a new deterministic [`ChaosNetworkRouter`] seeded with `prng_seed`.
    #[must_use] pub fn new(prng_seed: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(StdMutex::new(RouterInner {
                rng: SplitMix64(prng_seed), vlans: HashMap::new(), vlan_buses: HashMap::new(), firewall_rules: HashMap::new(),
                firewall_conntrack: HashSet::new(), default_impairment: LinkImpairment::default(), vlan_pair_impairment: HashMap::new(), nodes: Vec::new(),
                real_to_node: HashMap::new(), vnic_to_node: HashMap::new(), nat_table: HashMap::new(), tasks: Vec::new(),
                stats: ChaosRouterStatsSnapshot::default(),
                sniffer_enabled: false, captured_packets: Vec::new(),
            })),
        })
    }
    /// Configure L2 properties (such as `ap_client_isolation`) for `vlan`.
    pub fn configure_vlan(&self, vlan: VlanId, cfg: VlanConfig) {
        if let Ok(mut g) = self.inner.lock() { g.vlans.insert(vlan, cfg); g.vlan_buses.entry(vlan).or_insert_with(VirtualLanBus::new); }
    }
    /// Return the `VirtualLanBus` L2 broadcast domain for `vlan` (containing virtual NIC addresses
    #[must_use] pub fn vlan_lan_bus(&self, vlan: VlanId) -> Arc<VirtualLanBus> {
        let mut g = self.inner.lock().expect("chaos router lock");
        Arc::clone(g.vlan_buses.entry(vlan).or_default())
    }
    /// Configure a directional inter-VLAN firewall rule `(src_vlan -> dst_vlan)`.
    pub fn set_firewall_rule(&self, src_vlan: VlanId, dst_vlan: VlanId, policy: FirewallPolicy) {
        if let Ok(mut g) = self.inner.lock() { g.firewall_rules.insert((src_vlan, dst_vlan), policy); }
    }
    /// Configure global default WAN link impairment (applied across distinct VLANs unless overridden).
    pub fn set_default_cross_vlan_impairment(&self, imp: LinkImpairment) { if let Ok(mut g) = self.inner.lock() { g.default_impairment = imp; } }
    /// Configure directional link impairment between `src_vlan` and `dst_vlan`.
    pub fn set_link_impairment(&self, src_vlan: VlanId, dst_vlan: VlanId, imp: LinkImpairment) {
        if let Ok(mut g) = self.inner.lock() { g.vlan_pair_impairment.insert((src_vlan, dst_vlan), imp); }
    }
    /// Snapshot current forwarding and drop telemetry counters.
    #[must_use] pub fn stats(&self) -> ChaosRouterStatsSnapshot { self.inner.lock().map(|g| g.stats).unwrap_or_default() }
    /// Enable or disable in-memory wire packet capture across the virtual fabric.
    pub fn set_sniffer_enabled(&self, enabled: bool) {
        if let Ok(mut g) = self.inner.lock() { g.sniffer_enabled = enabled; }
    }
    /// Clear all captured wire packets from the sniffer buffer.
    pub fn clear_captured_packets(&self) {
        if let Ok(mut g) = self.inner.lock() { g.captured_packets.clear(); }
    }
    /// Return a cloned snapshot of all captured wire packets.
    #[must_use] pub fn captured_packets(&self) -> Vec<CapturedWirePacket> {
        self.inner.lock().map(|g| g.captured_packets.clone()).unwrap_or_default()
    }
    /// Record a raw TCP byte chunk captured by a user-space Shadow-TCP proxy when sniffer is enabled.
    pub fn record_captured_tcp_chunk(&self, src: SocketAddr, dst: SocketAddr, payload: Vec<u8>) {
        if payload.is_empty() { return; }
        if let Ok(mut g) = self.inner.lock() {
            if g.sniffer_enabled {
                g.captured_packets.push(CapturedWirePacket {
                    timestamp_us: current_unix_us(),
                    proto: CapturedL4Proto::Tcp,
                    src,
                    dst,
                    payload,
                });
            }
        }
    }
    /// Attach a real `LiveMeshEngine` / `SovereignUiRuntime` node (`real_node_addr`) onto `vlan`
    pub async fn attach_node(
        self: &Arc<Self>, real_node_addr: SocketAddr, vlan: VlanId, virtual_ip: Ipv4Addr, nat_mode: NatMode, is_bridge: bool,
    ) -> Result<SocketAddr, UiError> {
        let desired_vnic = SocketAddr::new(IpAddr::V4(virtual_ip), real_node_addr.port());
        let vnic_raw = match UdpSocket::bind(desired_vnic).await { Ok(s) => s, Err(_) => UdpSocket::bind(SocketAddr::new(IpAddr::V4(virtual_ip), 0)).await?, };
        let vnic_addr = vnic_raw.local_addr()?;
        let vnic_sock = Arc::new(vnic_raw);
        let default_port_sa = SocketAddr::new(IpAddr::V4(virtual_ip), 42_819);
        let extra_42819_sock = if vnic_addr.port() != 42_819 { UdpSocket::bind(default_port_sa).await.ok().map(Arc::new) } else { None };
        let node_id = {
            let mut g = self.inner.lock().expect("chaos router lock");
            let id = NodeId(g.nodes.len());
            g.vlans.entry(vlan).or_default();
            let bus = g.vlan_buses.entry(vlan).or_default();
            bus.register_member(vnic_addr);
            g.nodes.push(AttachedNode {
                real_addr: real_node_addr, vlan, vnic_addr, vnic_sock: Arc::clone(&vnic_sock), nat_mode, is_bridge, cone_binding: None,
                sym_bindings: HashMap::new(),
            });
            g.real_to_node.insert(real_node_addr, id);
            g.vnic_to_node.insert(vnic_addr, id);
            if extra_42819_sock.is_some() { g.vnic_to_node.insert(default_port_sa, id); }
            id
        };
        self.spawn_proxy_listener(vnic_sock, ProxyTargetKind::Vnic(node_id, vnic_addr));
        if let Some(s42819) = extra_42819_sock { self.spawn_proxy_listener(s42819, ProxyTargetKind::Vnic(node_id, default_port_sa)); }
        Ok(vnic_addr)
    }
    /// Roam an already-attached node (`real_node_addr`) mid-session to a brand-new `new_vlan`,
    pub async fn roam_node(
        self: &Arc<Self>, real_node_addr: SocketAddr, new_vlan: VlanId, new_virtual_ip: Ipv4Addr, new_nat_mode: NatMode,
    ) -> Result<SocketAddr, UiError> {
        let desired_vnic = SocketAddr::new(IpAddr::V4(new_virtual_ip), real_node_addr.port());
        let vnic_raw = match UdpSocket::bind(desired_vnic).await {
            Ok(s) => s, Err(_) => UdpSocket::bind(SocketAddr::new(IpAddr::V4(new_virtual_ip), 0)).await?,
        };
        let new_vnic_addr = vnic_raw.local_addr()?;
        let new_vnic_sock = Arc::new(vnic_raw);
        let default_port_sa = SocketAddr::new(IpAddr::V4(new_virtual_ip), 42_819);
        let extra_42819_sock = if new_vnic_addr.port() != 42_819 { UdpSocket::bind(default_port_sa).await.ok().map(Arc::new) } else { None };
        let node_id = {
            let mut g = self.inner.lock().expect("chaos router lock");
            let id = *g.real_to_node.get(&real_node_addr).ok_or_else(|| UiError::LiveMesh("roam_node: unknown real_node_addr".into()))?;
            let old_vlan = g.nodes[id.0].vlan;
            let old_vnic = g.nodes[id.0].vnic_addr;
            if let Some(old_bus) = g.vlan_buses.get(&old_vlan) { old_bus.remove_member(old_vnic); }
            g.vnic_to_node.remove(&old_vnic);
            g.vnic_to_node.remove(&SocketAddr::new(old_vnic.ip(), 42_819));
            g.nat_table.retain(|_, entry| entry.owner != id);
            g.vlans.entry(new_vlan).or_default();
            let new_bus = g.vlan_buses.entry(new_vlan).or_default();
            new_bus.register_member(new_vnic_addr);
            let node = &mut g.nodes[id.0];
            node.vlan = new_vlan;
            node.vnic_addr = new_vnic_addr;
            node.vnic_sock = Arc::clone(&new_vnic_sock);
            node.nat_mode = new_nat_mode;
            node.cone_binding = None;
            node.sym_bindings.clear();
            g.vnic_to_node.insert(new_vnic_addr, id);
            if extra_42819_sock.is_some() { g.vnic_to_node.insert(default_port_sa, id); }
            id
        };
        self.spawn_proxy_listener(new_vnic_sock, ProxyTargetKind::Vnic(node_id, new_vnic_addr));
        if let Some(s42819) = extra_42819_sock { self.spawn_proxy_listener(s42819, ProxyTargetKind::Vnic(node_id, default_port_sa)); }
        Ok(new_vnic_addr)
    }
    fn spawn_proxy_listener(self: &Arc<Self>, sock: Arc<UdpSocket>, target: ProxyTargetKind,) {
        let router = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, raw_from)) = sock.recv_from(&mut buf).await else { break; };
                if n == 0 { continue; }
                let pkt = buf[..n].to_vec();
                router.route_packet(raw_from, target, pkt).await;
            }
        });
        if let Ok(mut g) = self.inner.lock() { g.tasks.push(handle); }
    }
    async fn ensure_outbound_nat_socket(self: &Arc<Self>, src_node: NodeId, dst_vaddr: SocketAddr,) -> Option<(Arc<UdpSocket>, SocketAddr)> {
        let (nat_mode, internal_port, existing_wan) = {
            let mut g = self.inner.lock().ok()?;
            let node = &g.nodes[src_node.0];
            let mode = node.nat_mode;
            let iport = node.vnic_addr.port();
            let existing = match mode {
                NatMode::None => return Some((Arc::clone(&node.vnic_sock), node.vnic_addr)), NatMode::FullCone { .. }
                | NatMode::RestrictedCone { .. }
                | NatMode::PortRestrictedCone { .. } => node.cone_binding, NatMode::SymmetricCgnat { .. } => node.sym_bindings.get(&dst_vaddr).copied(),
            };
            if let Some(wan_sa) = existing {
                if let Some(entry) = g.nat_table.get_mut(&wan_sa) {
                    entry.allowed_ips.insert(dst_vaddr.ip());
                    entry.allowed_endpoints.insert(dst_vaddr);
                    return Some((Arc::clone(&entry.wan_sock), wan_sa));
                }
            }
            (mode, iport, existing)
        };
        let _ = existing_wan;
        let wan_ip = match nat_mode {
            NatMode::None => unreachable!(), NatMode::FullCone { wan_ip }
            | NatMode::RestrictedCone { wan_ip }
            | NatMode::PortRestrictedCone { wan_ip }
            | NatMode::SymmetricCgnat { wan_ip } => wan_ip,
        };
        let mut bound_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(wan_ip), 0)).await.ok()?;
        if bound_sock.local_addr().ok()?.port() == internal_port {
            if let Ok(second) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(wan_ip), 0)).await { bound_sock = second; }
        }
        let wan_sa = bound_sock.local_addr().ok()?;
        let wan_sock = Arc::new(bound_sock);
        {
            let mut g = self.inner.lock().ok()?;
            let mut allowed_ips = HashSet::new();
            allowed_ips.insert(dst_vaddr.ip());
            let mut allowed_endpoints = HashSet::new();
            allowed_endpoints.insert(dst_vaddr);
            g.nat_table.insert(wan_sa, NatBindingEntry { owner: src_node, wan_sock: Arc::clone(&wan_sock), mode: nat_mode, allowed_ips, allowed_endpoints, },);
            let node = &mut g.nodes[src_node.0];
            match nat_mode {
                NatMode::None => {}
                NatMode::FullCone { .. }
                | NatMode::RestrictedCone { .. }
                | NatMode::PortRestrictedCone { .. } => { node.cone_binding = Some(wan_sa); }
                NatMode::SymmetricCgnat { .. } => { node.sym_bindings.insert(dst_vaddr, wan_sa); }
            }
        }
        self.spawn_proxy_listener(Arc::clone(&wan_sock), ProxyTargetKind::NatWan(wan_sa));
        Some((wan_sock, wan_sa))
    }
    async fn route_packet(self: &Arc<Self>, raw_from: SocketAddr, target: ProxyTargetKind, pkt: Vec<u8>,) {
        let (src_node_opt, dst_node_id, dst_vaddr_for_src_nat, dst_vlan) = {
            let g = match self.inner.lock() { Ok(g) => g, Err(_) => return, };
            let src_opt = g.real_to_node.get(&raw_from).copied();
            match target {
                ProxyTargetKind::Vnic(dst_id, bound_sa) => {
                    if g.vnic_to_node.get(&bound_sa) != Some(&dst_id) { return; }
                    let dst_node = &g.nodes[dst_id.0];
                    (src_opt, dst_id, dst_node.vnic_addr, dst_node.vlan)
                }
                ProxyTargetKind::NatWan(wan_sa) => {
                    let Some(nat_entry) = g.nat_table.get(&wan_sa) else { return; };
                    let dst_id = nat_entry.owner;
                    let dst_vlan = g.nodes[dst_id.0].vlan;
                    (src_opt, dst_id, wan_sa, dst_vlan)
                }
            }
        };
        let (tx_sock_opt, effective_src_addr, src_vlan_opt, src_is_bridge) = if let Some(src_id) = src_node_opt {
                let (s_vlan, s_vnic, s_sock, s_bridge) = {
                    let Ok(g) = self.inner.lock() else { return; };
                    let sn = &g.nodes[src_id.0];
                    (sn.vlan, sn.vnic_addr, Arc::clone(&sn.vnic_sock), sn.is_bridge)
                };
                if s_vlan == dst_vlan && matches!(target, ProxyTargetKind::Vnic(_, _)) { (Some(s_sock), s_vnic, Some(s_vlan), s_bridge) } else {
                    let Some((nat_sock, nat_addr)) = self.ensure_outbound_nat_socket(src_id, dst_vaddr_for_src_nat).await else { return; };
                    (Some(nat_sock), nat_addr, Some(s_vlan), s_bridge)
                }
            } else {
                (None, raw_from, None, false)
            };
        let delivery_plan: Option<(Option<Arc<UdpSocket>>, SocketAddr, u64)> = {
            let Ok(mut g) = self.inner.lock() else { return; };
            let dst_real = g.nodes[dst_node_id.0].real_addr;
            let dst_is_bridge = g.nodes[dst_node_id.0].is_bridge;
            let dst_nat_mode = g.nodes[dst_node_id.0].nat_mode;
            if matches!(target, ProxyTargetKind::Vnic(_, _)) && !matches!(dst_nat_mode, NatMode::None) && src_vlan_opt != Some(dst_vlan)
            { g.stats.nat_drops += 1; return; }
            if let Some(s_vlan) = src_vlan_opt {
                if s_vlan == dst_vlan {
                    let ap_iso = g.vlans.get(&s_vlan).is_some_and(|cfg| cfg.ap_client_isolation);
                    if ap_iso && !src_is_bridge && !dst_is_bridge { g.stats.ap_isolation_drops += 1; return; }
                }
            }
            if let ProxyTargetKind::NatWan(wan_sa) = target {
                let Some(entry) = g.nat_table.get(&wan_sa) else { return; };
                let permitted = match entry.mode {
                    NatMode::None | NatMode::FullCone { .. } => true, NatMode::RestrictedCone { .. } => { entry.allowed_ips.contains(&effective_src_addr.ip()) }
                    NatMode::PortRestrictedCone { .. } | NatMode::SymmetricCgnat { .. } => { entry.allowed_endpoints.contains(&effective_src_addr) }
                };
                if !permitted { g.stats.nat_drops += 1; return; }
            }
            if let Some(s_vlan) = src_vlan_opt {
                if s_vlan != dst_vlan {
                    let policy = g.firewall_rules.get(&(s_vlan, dst_vlan)).copied().unwrap_or(FirewallPolicy::Allow);
                    match policy {
                        FirewallPolicy::Allow => { g.firewall_conntrack.insert((effective_src_addr, dst_vaddr_for_src_nat)); }
                        FirewallPolicy::DropAll => { g.stats.firewall_drops += 1; return; }
                        FirewallPolicy::StatefulDropUnsolicited => {
                            if !g.firewall_conntrack.contains(&(dst_vaddr_for_src_nat, effective_src_addr))
                            { g.stats.firewall_drops += 1; return; }
                            g.firewall_conntrack.insert((effective_src_addr, dst_vaddr_for_src_nat));
                        }
                    }
                }
            }
            let imp = if let Some(s_vlan) = src_vlan_opt {
                if s_vlan == dst_vlan {
                    g.vlan_pair_impairment.get(&(s_vlan, dst_vlan)).copied().unwrap_or_default()
                } else { g.vlan_pair_impairment.get(&(s_vlan, dst_vlan)).copied().unwrap_or(g.default_impairment) }
            } else { LinkImpairment::default() };
            if imp.drop_rate_ppm > 0 { let roll = (g.rng.next_u64() % 1_000_000) as u32; if roll < imp.drop_rate_ppm { g.stats.wan_loss_drops += 1; return; } }
            let delay_ms = if imp.jitter_ms > 0 {
                let span = imp.jitter_ms.saturating_mul(2).saturating_add(1);
                let offset = g.rng.next_u64() % span;
                imp.one_way_latency_ms.saturating_add(offset).saturating_sub(imp.jitter_ms)
            } else { imp.one_way_latency_ms };
            g.stats.packets_forwarded += 1;
            if src_node_opt.is_some() && !src_is_bridge && !dst_is_bridge { g.stats.direct_client_to_client_forwarded += 1; }
            if g.sniffer_enabled {
                g.captured_packets.push(CapturedWirePacket {
                    timestamp_us: current_unix_us(),
                    proto: CapturedL4Proto::Udp,
                    src: effective_src_addr,
                    dst: dst_vaddr_for_src_nat,
                    payload: pkt.clone(),
                });
            }
            Some((tx_sock_opt, dst_real, delay_ms))
        };
        if let Some((tx_sock_opt, dst_real, delay_ms)) = delivery_plan {
            let send_sock = match tx_sock_opt {
                Some(s) => s, None => { let Ok(ephem) = UdpSocket::bind(SocketAddr::new(raw_from.ip(), 0)).await else { return; }; Arc::new(ephem) }
            };
            if delay_ms == 0 { let _ = send_sock.send_to(&pkt, dst_real).await; } else {
                tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(delay_ms)).await; let _ = send_sock.send_to(&pkt, dst_real).await; });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2,000-Peer Heterogeneous Topology & Deluge Workload Generators
// ---------------------------------------------------------------------------

/// Heterogeneous peer behavioral and network posture classification for
/// large-scale adversarial scaling studies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HeterogeneousPeerClass {
    /// Battery-constrained mobile device behind strict home/Wi-Fi NAT with duty cycling.
    SovereignMobileBatteryGated,
    /// Secondary limb device bound to a root constellation identity.
    MultiDeviceConstellationLimb,
    /// Always-on public witness / relay node with zero NAT obstruction.
    HighUptimePublicWitness,
    /// Dual-homed ISP bridge linking WAN communities with airgapped proximity islands.
    DualHomedIspSneakernetBridge,
    /// Cellular handset behind `SymmetricCgnat` carrier-grade NAT.
    SymmetricCgnatCellular,
    /// Airgapped courier/ferry node communicating strictly via `ProximityL2` encounters.
    AirgappedProximityFerry,
    /// High-churn node experiencing frequent offline blackouts and packet loss.
    HighChurnStraggler,
}

impl HeterogeneousPeerClass {
    /// All seven heterogeneous peer classes in canonical order.
    pub const ALL: [HeterogeneousPeerClass; 7] = [
        HeterogeneousPeerClass::SovereignMobileBatteryGated,
        HeterogeneousPeerClass::MultiDeviceConstellationLimb,
        HeterogeneousPeerClass::HighUptimePublicWitness,
        HeterogeneousPeerClass::DualHomedIspSneakernetBridge,
        HeterogeneousPeerClass::SymmetricCgnatCellular,
        HeterogeneousPeerClass::AirgappedProximityFerry,
        HeterogeneousPeerClass::HighChurnStraggler,
    ];

    /// Return `true` when this peer acts as an infrastructural bridge or public witness.
    #[must_use]
    pub fn is_bridge_capable(self) -> bool {
        matches!(
            self,
            Self::HighUptimePublicWitness | Self::DualHomedIspSneakernetBridge
        )
    }

    /// Return `true` when this peer resides inside an airgapped `ProximityL2` island.
    #[must_use]
    pub fn is_airgapped(self) -> bool {
        matches!(self, Self::AirgappedProximityFerry)
    }

    /// Canonical stable label for metrics and trace reports.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::SovereignMobileBatteryGated => "sovereign_mobile_battery_gated",
            Self::MultiDeviceConstellationLimb => "multi_device_constellation_limb",
            Self::HighUptimePublicWitness => "high_uptime_public_witness",
            Self::DualHomedIspSneakernetBridge => "dual_homed_isp_sneakernet_bridge",
            Self::SymmetricCgnatCellular => "symmetric_cgnat_cellular",
            Self::AirgappedProximityFerry => "airgapped_proximity_ferry",
            Self::HighChurnStraggler => "high_churn_straggler",
        }
    }
}

/// Structural layer that contributed an edge in [`GeneratedHeterogeneousTopology`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TopologyEdgeLayer {
    /// Barabási–Albert preferential-attachment scale-free hub connection.
    ScaleFreeHub,
    /// Watts–Strogatz small-world intra-community cluster link.
    SmallWorldCluster,
    /// Sparse cut-vertex articulation bridge spanning semi-isolated communities.
    ArticulationBridge,
    /// Airgapped L2 proximity / sneakernet ferry encounter link.
    ProximityL2,
}

/// Per-peer metadata in a generated heterogeneous scaling topology.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeterogeneousPeerNode {
    /// Zero-based peer index (`0..peer_count`).
    pub peer_idx: usize,
    /// Assigned heterogeneous posture class.
    pub class: HeterogeneousPeerClass,
    /// Assigned virtual L2/L3 VLAN domain.
    pub vlan: VlanId,
    /// Deterministic unique virtual IPv4 address.
    pub virtual_ip: Ipv4Addr,
    /// Assigned NAT behavior.
    pub nat_mode: NatMode,
    /// Whether this peer acts as an AP-isolation-exempt bridge/witness.
    pub is_bridge: bool,
    /// Community cluster index (`0..ws_community_count`, or `usize::MAX` for airgapped ferries).
    pub community_id: usize,
    /// Root peer index for `MultiDeviceConstellationLimb` (or `peer_idx` for standalone peers).
    pub constellation_root_idx: usize,
    /// Airgapped island index for airgapped peers and bridged sneakernet gateways.
    pub airgapped_island: Option<usize>,
    /// Active duty cycle in parts-per-million (`0..=1_000_000`).
    pub battery_duty_cycle_ppm: u32,
    /// Baseline online availability in parts-per-million (`0..=1_000_000`).
    pub online_probability_ppm: u32,
}

/// Undirected overlay/underlay edge with heterogeneous link impairment and diode flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeterogeneousEdge {
    /// Lower peer index (`a < b`).
    pub a: usize,
    /// Higher peer index (`a < b`).
    pub b: usize,
    /// Topological layer that created this edge.
    pub layer: TopologyEdgeLayer,
    /// Per-link latency, jitter, and packet-drop profile.
    pub impairment: LinkImpairment,
    /// `true` when traffic between `a`'s VLAN and `b`'s VLAN traverses an asymmetric diode.
    pub is_asymmetric_diode: bool,
}

/// Directional inter-VLAN firewall rule emitted by [`GeneratedHeterogeneousTopology`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VlanFirewallRuleSpec {
    /// Source VLAN.
    pub src_vlan: VlanId,
    /// Destination VLAN.
    pub dst_vlan: VlanId,
    /// Directional firewall policy.
    pub policy: FirewallPolicy,
}

/// Scheduled partition/heal transition event across two VLANs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionHealEvent {
    /// Simulation tick when transition takes effect.
    pub tick: u64,
    /// First VLAN.
    pub vlan_a: VlanId,
    /// Second VLAN.
    pub vlan_b: VlanId,
    /// `true` to sever (`FirewallPolicy::DropAll`), `false` to heal back to baseline.
    pub partitioned: bool,
}

/// Configuration specification for [`GeneratedHeterogeneousTopology`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeterogeneousTopologySpec {
    /// Total number of peers in the topology (default `2_000`).
    pub peer_count: usize,
    /// Deterministic `SplitMix64` PRNG seed.
    pub seed: u64,
    /// Initial fully connected clique size for Barabási–Albert hub seeding.
    pub ba_initial_clique: usize,
    /// Preferential-attachment edges added per incoming WAN peer.
    pub ba_edges_per_new_peer: usize,
    /// Number of Watts–Strogatz small-world communities.
    pub ws_community_count: usize,
    /// Half-ring neighbor count `k` inside each community.
    pub ws_half_ring_k: usize,
    /// Watts–Strogatz intra-community rewiring probability in ppm.
    pub ws_rewire_ppm: u32,
    /// Number of articulation bridge links per adjacent community boundary.
    pub articulation_bridges_per_boundary: usize,
    /// Number of airgapped `ProximityL2` sneakernet islands.
    pub airgapped_island_count: usize,
    /// Maximum constellation limbs assigned to a single root identity.
    pub max_constellation_limbs_per_root: usize,
    /// Number of dynamic partition/heal windows over `duration_ticks`.
    pub partition_window_count: usize,
    /// Total simulation horizon in ticks for the partition/heal schedule.
    pub duration_ticks: u64,
}

impl Default for HeterogeneousTopologySpec {
    fn default() -> Self {
        Self {
            peer_count: 2_000,
            seed: 0x4D59_4332_3030_305F,
            ba_initial_clique: 8,
            ba_edges_per_new_peer: 3,
            ws_community_count: 16,
            ws_half_ring_k: 3,
            ws_rewire_ppm: 120_000,
            articulation_bridges_per_boundary: 2,
            airgapped_island_count: 4,
            max_constellation_limbs_per_root: 3,
            partition_window_count: 4,
            duration_ticks: 10_000,
        }
    }
}

impl HeterogeneousTopologySpec {
    /// Generate the deterministic [`GeneratedHeterogeneousTopology`] from this spec.
    #[must_use]
    pub fn build(&self) -> GeneratedHeterogeneousTopology {
        GeneratedHeterogeneousTopology::generate(self.clone())
    }
}

/// Complete deterministic heterogeneous graph, NAT/firewall posture, and
/// partition schedule for scaling studies.
#[derive(Clone, Debug)]
pub struct GeneratedHeterogeneousTopology {
    /// Specification used to generate this topology.
    pub spec: HeterogeneousTopologySpec,
    /// Generated peers (`len == spec.peer_count`).
    pub peers: Vec<HeterogeneousPeerNode>,
    /// Deduplicated undirected edges across all 4 topological layers.
    pub edges: Vec<HeterogeneousEdge>,
    /// Sorted, deduplicated adjacency list indexed by `peer_idx`.
    pub adjacency: Vec<Vec<usize>>,
    /// Configured L2 VLAN properties (including AP client isolation flags).
    pub vlan_configs: Vec<(VlanId, VlanConfig)>,
    /// Inter-VLAN firewall rules (airgap isolation + asymmetric stateful diodes).
    pub firewall_rules: Vec<VlanFirewallRuleSpec>,
    /// Peer indices belonging to each airgapped `ProximityL2` island.
    pub airgapped_islands: Vec<Vec<usize>>,
    /// Peer indices of `DualHomedIspSneakernetBridge` gateways.
    pub sneakernet_bridge_peers: Vec<usize>,
    /// Peer indices of `AirgappedProximityFerry` couriers.
    pub ferry_peers: Vec<usize>,
    /// Chronologically ordered dynamic partition and heal schedule.
    pub partition_schedule: Vec<PartitionHealEvent>,
}

fn assign_peer_class(idx: usize, total: usize) -> HeterogeneousPeerClass {
    if total >= 7 && idx < 7 {
        return match idx {
            0 => HeterogeneousPeerClass::HighUptimePublicWitness,
            1 => HeterogeneousPeerClass::DualHomedIspSneakernetBridge,
            2 => HeterogeneousPeerClass::SovereignMobileBatteryGated,
            3 => HeterogeneousPeerClass::MultiDeviceConstellationLimb,
            4 => HeterogeneousPeerClass::SymmetricCgnatCellular,
            5 => HeterogeneousPeerClass::AirgappedProximityFerry,
            _ => HeterogeneousPeerClass::HighChurnStraggler,
        };
    }
    match idx % 100 {
        0..=4 => HeterogeneousPeerClass::HighUptimePublicWitness,
        5..=7 => HeterogeneousPeerClass::DualHomedIspSneakernetBridge,
        8..=22 => HeterogeneousPeerClass::MultiDeviceConstellationLimb,
        23..=47 => HeterogeneousPeerClass::SymmetricCgnatCellular,
        48..=53 => HeterogeneousPeerClass::AirgappedProximityFerry,
        54..=65 => HeterogeneousPeerClass::HighChurnStraggler,
        _ => HeterogeneousPeerClass::SovereignMobileBatteryGated,
    }
}

fn unique_virtual_ip(peer_idx: usize) -> Ipv4Addr {
    let second = 10u8.saturating_add((peer_idx / 65_025) as u8);
    let third = ((peer_idx / 255) % 255) as u8;
    let fourth = ((peer_idx % 255) + 1) as u8;
    Ipv4Addr::new(second, third, fourth, 10)
}

fn edge_impairment_for_pair(a: &HeterogeneousPeerNode, b: &HeterogeneousPeerNode, layer: TopologyEdgeLayer, rng: &mut SplitMix64) -> LinkImpairment {
    if layer == TopologyEdgeLayer::ProximityL2 {
        return LinkImpairment { one_way_latency_ms: rng.gen_range_u64(3, 15), jitter_ms: rng.gen_range_u64(1, 5), drop_rate_ppm: rng.gen_range_u64(0, 5_000) as u32 };
    }
    if a.is_bridge && b.is_bridge {
        return LinkImpairment { one_way_latency_ms: rng.gen_range_u64(12, 45), jitter_ms: rng.gen_range_u64(2, 10), drop_rate_ppm: rng.gen_range_u64(0, 2_000) as u32 };
    }
    let high_loss = matches!(a.class, HeterogeneousPeerClass::SymmetricCgnatCellular | HeterogeneousPeerClass::HighChurnStraggler)
        || matches!(b.class, HeterogeneousPeerClass::SymmetricCgnatCellular | HeterogeneousPeerClass::HighChurnStraggler);
    if high_loss {
        LinkImpairment { one_way_latency_ms: rng.gen_range_u64(55, 180), jitter_ms: rng.gen_range_u64(15, 60), drop_rate_ppm: rng.gen_range_u64(10_000, 50_000) as u32 }
    } else {
        LinkImpairment { one_way_latency_ms: rng.gen_range_u64(20, 85), jitter_ms: rng.gen_range_u64(5, 25), drop_rate_ppm: rng.gen_range_u64(2_000, 15_000) as u32 }
    }
}

impl GeneratedHeterogeneousTopology {
    /// Generate the default 2,000-peer heterogeneous scaling topology.
    #[must_use]
    pub fn default_2000() -> Self {
        Self::generate(HeterogeneousTopologySpec::default())
    }

    /// Deterministically construct a heterogeneous topology from `spec`.
    #[must_use]
    pub fn generate(spec: HeterogeneousTopologySpec) -> Self {
        let n = spec.peer_count;
        if n == 0 {
            return Self {
                spec, peers: Vec::new(), edges: Vec::new(), adjacency: Vec::new(), vlan_configs: Vec::new(),
                firewall_rules: Vec::new(), airgapped_islands: Vec::new(), sneakernet_bridge_peers: Vec::new(),
                ferry_peers: Vec::new(), partition_schedule: Vec::new(),
            };
        }

        let mut rng = SplitMix64::new(spec.seed);
        let classes: Vec<HeterogeneousPeerClass> = (0..n).map(|i| assign_peer_class(i, n)).collect();

        let (mut wan_peers, mut ferry_peers, mut sneakernet_bridge_peers, mut hub_seed_peers, mut root_candidates) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());

        for (i, &cls) in classes.iter().enumerate() {
            if cls.is_airgapped() { ferry_peers.push(i); } else { wan_peers.push(i); }
            if cls == HeterogeneousPeerClass::DualHomedIspSneakernetBridge { sneakernet_bridge_peers.push(i); }
            if cls.is_bridge_capable() { hub_seed_peers.push(i); }
            if matches!(cls, HeterogeneousPeerClass::SovereignMobileBatteryGated | HeterogeneousPeerClass::HighUptimePublicWitness | HeterogeneousPeerClass::SymmetricCgnatCellular) {
                root_candidates.push(i);
            }
        }
        if root_candidates.is_empty() { root_candidates.extend(wan_peers.iter().copied()); }

        let num_communities = spec.ws_community_count.clamp(1, wan_peers.len().max(1));
        let num_islands = if ferry_peers.is_empty() { 0 } else { spec.airgapped_island_count.clamp(1, ferry_peers.len()) };

        let mut peer_community = vec![usize::MAX; n];
        for (pos, &pidx) in wan_peers.iter().enumerate() {
            peer_community[pidx] = (pos * num_communities) / wan_peers.len().max(1);
        }

        let mut airgapped_islands: Vec<Vec<usize>> = vec![Vec::new(); num_islands];
        let mut peer_island = vec![None; n];
        for (pos, &pidx) in ferry_peers.iter().enumerate() {
            let isl = pos % num_islands;
            airgapped_islands[isl].push(pidx);
            peer_island[pidx] = Some(isl);
        }
        for (pos, &bidx) in sneakernet_bridge_peers.iter().enumerate() {
            if num_islands > 0 { peer_island[bidx] = Some(pos % num_islands); }
        }

        let mut root_limb_counts: BTreeMap<usize, usize> = BTreeMap::new();
        let mut root_cursor = 0usize;
        let max_limbs = spec.max_constellation_limbs_per_root.max(1);

        let mut peers = Vec::with_capacity(n);
        for (idx, &cls) in classes.iter().enumerate() {
            let community_id = peer_community[idx];
            let vlan = match cls {
                HeterogeneousPeerClass::HighUptimePublicWitness => VlanId(1),
                HeterogeneousPeerClass::DualHomedIspSneakernetBridge => VlanId(2),
                HeterogeneousPeerClass::AirgappedProximityFerry => VlanId(500 + peer_island[idx].unwrap_or(0) as u16),
                _ => VlanId(100 + (community_id.min(390) as u16)),
            };
            let virtual_ip = unique_virtual_ip(idx);
            let wan_ip = Ipv4Addr::new(198, 51, ((vlan.0 >> 8) & 0xFF) as u8, (vlan.0 & 0xFF).max(1) as u8);
            let nat_mode = match cls {
                HeterogeneousPeerClass::HighUptimePublicWitness | HeterogeneousPeerClass::DualHomedIspSneakernetBridge | HeterogeneousPeerClass::AirgappedProximityFerry => NatMode::None,
                HeterogeneousPeerClass::SymmetricCgnatCellular | HeterogeneousPeerClass::HighChurnStraggler => NatMode::SymmetricCgnat { wan_ip },
                HeterogeneousPeerClass::SovereignMobileBatteryGated | HeterogeneousPeerClass::MultiDeviceConstellationLimb => NatMode::PortRestrictedCone { wan_ip },
            };
            let constellation_root_idx = if cls == HeterogeneousPeerClass::MultiDeviceConstellationLimb && !root_candidates.is_empty() {
                let mut chosen = root_candidates[root_cursor % root_candidates.len()];
                for _ in 0..root_candidates.len() {
                    let cand = root_candidates[root_cursor % root_candidates.len()];
                    root_cursor = root_cursor.wrapping_add(1);
                    if root_limb_counts.get(&cand).copied().unwrap_or(0) < max_limbs {
                        chosen = cand;
                        break;
                    }
                }
                *root_limb_counts.entry(chosen).or_insert(0) += 1;
                chosen
            } else {
                idx
            };

            let (battery_duty_cycle_ppm, online_probability_ppm) = match cls {
                HeterogeneousPeerClass::HighUptimePublicWitness => (1_000_000, 998_000),
                HeterogeneousPeerClass::DualHomedIspSneakernetBridge => (1_000_000, 990_000),
                HeterogeneousPeerClass::SovereignMobileBatteryGated => (280_000, 760_000),
                HeterogeneousPeerClass::MultiDeviceConstellationLimb => (550_000, 840_000),
                HeterogeneousPeerClass::SymmetricCgnatCellular => (420_000, 720_000),
                HeterogeneousPeerClass::AirgappedProximityFerry => (350_000, 320_000),
                HeterogeneousPeerClass::HighChurnStraggler => (200_000, 410_000),
            };

            peers.push(HeterogeneousPeerNode {
                peer_idx: idx, class: cls, vlan, virtual_ip, nat_mode, is_bridge: cls.is_bridge_capable(),
                community_id, constellation_root_idx, airgapped_island: peer_island[idx],
                battery_duty_cycle_ppm, online_probability_ppm,
            });
        }

        let vlan_set: BTreeSet<VlanId> = peers.iter().map(|p| p.vlan).collect();
        let vlan_configs: Vec<(VlanId, VlanConfig)> = vlan_set
            .iter()
            .map(|&v| (v, VlanConfig { ap_client_isolation: v.0 >= 100 && v.0 < 500 && ((v.0 - 100) % 3 == 0) }))
            .collect();

        let mut firewall_map: BTreeMap<(VlanId, VlanId), FirewallPolicy> = BTreeMap::new();
        let all_vlans: Vec<VlanId> = vlan_set.iter().copied().collect();
        for &va in &all_vlans {
            for &vb in &all_vlans {
                if va == vb { continue; }
                let policy = if va.0 >= 500 || vb.0 >= 500 {
                    FirewallPolicy::DropAll
                } else if va.0 >= 100 && vb.0 >= 100 && ((usize::from(va.0 - 100) + usize::from(vb.0 - 100)) % 3 == 0) && va < vb {
                    FirewallPolicy::StatefulDropUnsolicited
                } else {
                    FirewallPolicy::Allow
                };
                firewall_map.insert((va, vb), policy);
            }
        }
        let firewall_rules: Vec<VlanFirewallRuleSpec> = firewall_map
            .iter()
            .map(|(&(src_vlan, dst_vlan), &policy)| VlanFirewallRuleSpec { src_vlan, dst_vlan, policy })
            .collect();

        let mut seen_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut edges: Vec<HeterogeneousEdge> = Vec::new();
        let mut try_add_edge = |u: usize, v: usize, layer: TopologyEdgeLayer, rng: &mut SplitMix64| -> bool {
            if u == v || u >= n || v >= n { return false; }
            let (a, b) = if u < v { (u, v) } else { (v, u) };
            if !seen_edges.insert((a, b)) { return false; }
            let (va, vb) = (peers[a].vlan, peers[b].vlan);
            let is_asymmetric_diode = firewall_map.get(&(va, vb)) == Some(&FirewallPolicy::StatefulDropUnsolicited)
                || firewall_map.get(&(vb, va)) == Some(&FirewallPolicy::StatefulDropUnsolicited);
            let impairment = edge_impairment_for_pair(&peers[a], &peers[b], layer, rng);
            edges.push(HeterogeneousEdge { a, b, layer, impairment, is_asymmetric_diode });
            true
        };

        // 1. Scale-free Barabási–Albert preferential attachment over WAN peers (bridges/witnesses seeded first).
        let mut ba_order: Vec<usize> = Vec::with_capacity(wan_peers.len());
        let mut in_seed: BTreeSet<usize> = BTreeSet::new();
        for &p in hub_seed_peers.iter().chain(wan_peers.iter()) {
            if !classes[p].is_airgapped() && in_seed.insert(p) { ba_order.push(p); }
        }
        if ba_order.len() >= 2 {
            let m0 = spec.ba_initial_clique.min(ba_order.len()).max(2);
            let mut degree_bag: Vec<usize> = Vec::with_capacity(ba_order.len() * 8);
            for i in 0..m0 {
                for j in (i + 1)..m0 {
                    if try_add_edge(ba_order[i], ba_order[j], TopologyEdgeLayer::ScaleFreeHub, &mut rng) {
                        degree_bag.push(ba_order[i]);
                        degree_bag.push(ba_order[j]);
                    }
                }
            }
            let m_attach = spec.ba_edges_per_new_peer.clamp(1, m0);
            for &u in ba_order.iter().skip(m0) {
                let mut added = 0usize;
                for _ in 0..(m_attach * 12) {
                    if added >= m_attach || degree_bag.is_empty() { break; }
                    let target = degree_bag[rng.next_usize(degree_bag.len())];
                    if try_add_edge(u, target, TopologyEdgeLayer::ScaleFreeHub, &mut rng) {
                        degree_bag.push(u);
                        degree_bag.push(target);
                        added += 1;
                    }
                }
                if added == 0 {
                    for &fb in ba_order.iter().take(m0) {
                        if try_add_edge(u, fb, TopologyEdgeLayer::ScaleFreeHub, &mut rng) {
                            degree_bag.push(u);
                            degree_bag.push(fb);
                            break;
                        }
                    }
                }
            }
        }

        // 2. Watts–Strogatz small-world local community clusters.
        let mut communities: Vec<Vec<usize>> = vec![Vec::new(); num_communities];
        for &p in &wan_peers {
            if peers[p].community_id < num_communities { communities[peers[p].community_id].push(p); }
        }
        for comm in &communities {
            let sz = comm.len();
            if sz < 2 { continue; }
            let k_half = spec.ws_half_ring_k.clamp(1, (sz - 1).max(1));
            for (pos, &u) in comm.iter().enumerate() {
                for step in 1..=k_half {
                    let mut target = comm[(pos + step) % sz];
                    if sz > 3 && rng.bernoulli_ppm(spec.ws_rewire_ppm) {
                        let cand = comm[rng.next_usize(sz)];
                        if cand != u { target = cand; }
                    }
                    try_add_edge(u, target, TopologyEdgeLayer::SmallWorldCluster, &mut rng);
                }
            }
        }

        // 3. Sparse cut-vertex articulation bridges connecting adjacent semi-isolated communities.
        if num_communities >= 2 {
            let bridge_count = spec.articulation_bridges_per_boundary.max(1);
            for c in 0..num_communities {
                let next_c = (c + 1) % num_communities;
                if communities[c].is_empty() || communities[next_c].is_empty() { continue; }
                for b in 0..bridge_count {
                    let u = communities[c][(b * 7) % communities[c].len()];
                    let v = communities[next_c][(b * 11 + 1) % communities[next_c].len()];
                    if !try_add_edge(u, v, TopologyEdgeLayer::ArticulationBridge, &mut rng) {
                        'bridge_search: for &uu in &communities[c] {
                            for &vv in &communities[next_c] {
                                if try_add_edge(uu, vv, TopologyEdgeLayer::ArticulationBridge, &mut rng) { break 'bridge_search; }
                            }
                        }
                    }
                }
            }
        }

        // 4. Airgapped ProximityL2 sneakernet islands + bridge links via DualHomedIspSneakernetBridge.
        for (isl_idx, island) in airgapped_islands.iter().enumerate() {
            let m = island.len();
            if m >= 2 {
                for i in 0..m {
                    try_add_edge(island[i], island[(i + 1) % m], TopologyEdgeLayer::ProximityL2, &mut rng);
                    if m >= 4 { try_add_edge(island[i], island[(i + 2) % m], TopologyEdgeLayer::ProximityL2, &mut rng); }
                }
            }
            if !island.is_empty() {
                if !sneakernet_bridge_peers.is_empty() {
                    let b_peer = sneakernet_bridge_peers[isl_idx % sneakernet_bridge_peers.len()];
                    for &ferry in island.iter().take(2) {
                        try_add_edge(ferry, b_peer, TopologyEdgeLayer::ProximityL2, &mut rng);
                    }
                } else if let Some(&wan_anchor) = wan_peers.first() {
                    try_add_edge(island[0], wan_anchor, TopologyEdgeLayer::ProximityL2, &mut rng);
                }
            }
        }

        let mut adjacency = vec![Vec::new(); n];
        for e in &edges {
            adjacency[e.a].push(e.b);
            adjacency[e.b].push(e.a);
        }
        for adj in &mut adjacency {
            adj.sort_unstable();
            adj.dedup();
        }

        let mut partition_schedule = Vec::new();
        let community_vlans: Vec<VlanId> = all_vlans.iter().copied().filter(|v| v.0 >= 100 && v.0 < 500).collect();
        if community_vlans.len() >= 2 && spec.partition_window_count > 0 && spec.duration_ticks >= 20 {
            let stride = (spec.duration_ticks / (spec.partition_window_count as u64 + 1)).max(4);
            for w in 0..spec.partition_window_count {
                let (va, vb) = (community_vlans[w % community_vlans.len()], community_vlans[(w + 1) % community_vlans.len()]);
                let start_tick = (w as u64 + 1) * stride / 2;
                let heal_tick = (start_tick + stride / 3).min(spec.duration_ticks.saturating_sub(1)).max(start_tick + 1);
                partition_schedule.push(PartitionHealEvent { tick: start_tick, vlan_a: va, vlan_b: vb, partitioned: true });
                partition_schedule.push(PartitionHealEvent { tick: heal_tick, vlan_a: va, vlan_b: vb, partitioned: false });
            }
            partition_schedule.sort_by_key(|ev| ev.tick);
        }

        Self {
            spec, peers, edges, adjacency, vlan_configs, firewall_rules,
            airgapped_islands, sneakernet_bridge_peers, ferry_peers, partition_schedule,
        }
    }

    /// Degree of peer `peer_idx`.
    #[must_use]
    pub fn degree(&self, peer_idx: usize) -> usize {
        self.adjacency.get(peer_idx).map_or(0, Vec::len)
    }

    /// Maximum degree across all peers.
    #[must_use]
    pub fn max_degree(&self) -> usize {
        self.adjacency.iter().map(Vec::len).max().unwrap_or(0)
    }

    /// Minimum degree across all peers (`0` if empty).
    #[must_use]
    pub fn min_degree(&self) -> usize {
        self.adjacency.iter().map(Vec::len).min().unwrap_or(0)
    }

    /// Mean degree across all peers.
    #[must_use]
    pub fn mean_degree(&self) -> f64 {
        if self.peers.is_empty() {
            return 0.0;
        }
        let sum: usize = self.adjacency.iter().map(Vec::len).sum();
        (sum as f64) / (self.peers.len() as f64)
    }

    /// Compute all connected components via BFS over `adjacency`.
    #[must_use]
    pub fn connected_components(&self) -> Vec<Vec<usize>> {
        bfs_components(&self.adjacency)
    }

    /// Compute connected components excluding `ProximityL2` edges (isolating airgapped islands).
    #[must_use]
    pub fn wan_connected_components(&self) -> Vec<Vec<usize>> {
        let mut wan_adj = vec![Vec::new(); self.peers.len()];
        for e in &self.edges {
            if e.layer != TopologyEdgeLayer::ProximityL2 {
                wan_adj[e.a].push(e.b);
                wan_adj[e.b].push(e.a);
            }
        }
        bfs_components(&wan_adj)
    }

    /// Count peers matching `class`.
    #[must_use]
    pub fn class_count(&self, class: HeterogeneousPeerClass) -> usize {
        self.peers.iter().filter(|p| p.class == class).count()
    }

    /// Count edges belonging to `layer`.
    #[must_use]
    pub fn edge_count_by_layer(&self, layer: TopologyEdgeLayer) -> usize {
        self.edges.iter().filter(|e| e.layer == layer).count()
    }

    /// Apply this topology's VLAN configs, firewall rules, and link impairments
    /// onto a live [`ChaosNetworkRouter`].
    pub fn apply_to_chaos_router(&self, router: &ChaosNetworkRouter) {
        for &(vlan, cfg) in &self.vlan_configs {
            router.configure_vlan(vlan, cfg);
        }
        for rule in &self.firewall_rules {
            router.set_firewall_rule(rule.src_vlan, rule.dst_vlan, rule.policy);
        }
        for edge in &self.edges {
            let va = self.peers[edge.a].vlan;
            let vb = self.peers[edge.b].vlan;
            router.set_link_impairment(va, vb, edge.impairment);
            router.set_link_impairment(vb, va, edge.impairment);
        }
    }
}

/// Heterogeneous workload action emitted by [`ProgrammaticDelugeSchedule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelugeAction {
    /// Encrypted 1:1 pair direct message.
    PairDm { tick: u64, sender_idx: usize, recipient_idx: usize, payload_bytes: usize },
    /// MLS/ratchet group message inside `group_id`.
    GroupRatchetMsg { tick: u64, sender_idx: usize, group_id: u32, payload_bytes: usize },
    /// Group key epoch rotation initiated by `initiator_idx`.
    GroupEpochRotate { tick: u64, initiator_idx: usize, group_id: u32, new_epoch: u32 },
    /// 1-hop social feed post broadcast.
    FeedPost1Hop { tick: u64, author_idx: usize, post_id: u64, payload_bytes: usize },
    /// 2-hop friend-of-a-friend feed propagation event.
    FeedPost2HopFoaf {
        tick: u64, author_idx: usize, post_id: u64, target_foaf_idx: usize, payload_bytes: usize,
    },
    /// Soft-bridge transitive introduction between `peer_a_idx` and `peer_b_idx`.
    SoftBridgeIntro { tick: u64, introducer_idx: usize, peer_a_idx: usize, peer_b_idx: usize },
    /// Gathering creation and concurrent attendee RSVPs.
    GatheringCreateAndRsvp {
        tick: u64, host_idx: usize, attendee_indices: Vec<usize>, gathering_id: u64,
    },
    /// Multi-device constellation limb join or revocation event.
    ConstellationJoinOrRevoke { tick: u64, root_idx: usize, limb_idx: usize, is_revoke: bool },
    /// Temporary offline blackout forcing custody drops / queued relay storage.
    OfflineBlackoutCustodyDrop {
        tick: u64, peer_idx: usize, blackout_ticks: u64, queued_drops: usize,
    },
    /// Airgapped sneakernet ferry encounter with a dual-homed bridge or island peer.
    SneakernetFerryEncounter {
        tick: u64, ferry_idx: usize, bridge_or_peer_idx: usize, island_id: usize, capsule_count: usize,
    },
    /// Dynamic inter-VLAN partition or heal toggle.
    PartitionToggle { tick: u64, vlan_a: VlanId, vlan_b: VlanId, partitioned: bool },
}

impl DelugeAction {
    /// Simulation tick of this action.
    #[must_use]
    pub fn tick(&self) -> u64 {
        match self {
            Self::PairDm { tick, .. }
            | Self::GroupRatchetMsg { tick, .. }
            | Self::GroupEpochRotate { tick, .. }
            | Self::FeedPost1Hop { tick, .. }
            | Self::FeedPost2HopFoaf { tick, .. }
            | Self::SoftBridgeIntro { tick, .. }
            | Self::GatheringCreateAndRsvp { tick, .. }
            | Self::ConstellationJoinOrRevoke { tick, .. }
            | Self::OfflineBlackoutCustodyDrop { tick, .. }
            | Self::SneakernetFerryEncounter { tick, .. }
            | Self::PartitionToggle { tick, .. } => *tick,
        }
    }

    /// Primary acting peer index, or `None` for VLAN-level `PartitionToggle`.
    #[must_use]
    pub fn primary_actor(&self) -> Option<usize> {
        match self {
            Self::PairDm { sender_idx, .. }
            | Self::GroupRatchetMsg { sender_idx, .. } => Some(*sender_idx),
            Self::GroupEpochRotate { initiator_idx, .. } => Some(*initiator_idx),
            Self::FeedPost1Hop { author_idx, .. }
            | Self::FeedPost2HopFoaf { author_idx, .. } => Some(*author_idx),
            Self::SoftBridgeIntro { introducer_idx, .. } => Some(*introducer_idx),
            Self::GatheringCreateAndRsvp { host_idx, .. } => Some(*host_idx),
            Self::ConstellationJoinOrRevoke { root_idx, .. } => Some(*root_idx),
            Self::OfflineBlackoutCustodyDrop { peer_idx, .. } => Some(*peer_idx),
            Self::SneakernetFerryEncounter { ferry_idx, .. } => Some(*ferry_idx),
            Self::PartitionToggle { .. } => None,
        }
    }

    /// Canonical action variant label.
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::PairDm { .. } => "PairDm",
            Self::GroupRatchetMsg { .. } => "GroupRatchetMsg",
            Self::GroupEpochRotate { .. } => "GroupEpochRotate",
            Self::FeedPost1Hop { .. } => "FeedPost1Hop",
            Self::FeedPost2HopFoaf { .. } => "FeedPost2HopFoaf",
            Self::SoftBridgeIntro { .. } => "SoftBridgeIntro",
            Self::GatheringCreateAndRsvp { .. } => "GatheringCreateAndRsvp",
            Self::ConstellationJoinOrRevoke { .. } => "ConstellationJoinOrRevoke",
            Self::OfflineBlackoutCustodyDrop { .. } => "OfflineBlackoutCustodyDrop",
            Self::SneakernetFerryEncounter { .. } => "SneakernetFerryEncounter",
            Self::PartitionToggle { .. } => "PartitionToggle",
        }
    }
}

/// Configuration for [`ProgrammaticDelugeSchedule`].
#[derive(Clone, Debug, PartialEq)]
pub struct DelugeScheduleSpec {
    /// Deterministic `SplitMix64` PRNG seed.
    pub seed: u64,
    /// Number of workload actions to generate (in addition to topology partition toggles).
    pub total_actions: usize,
    /// Simulation horizon in ticks.
    pub duration_ticks: u64,
    /// Zipfian exponent `s` controlling sender activity skew (default `1.08`).
    pub zipf_exponent: f64,
    /// Probability in ppm that an event triggers a localized temporal burst.
    pub burst_probability_ppm: u32,
    /// Number of active ratchet groups.
    pub group_count: u32,
}

impl Default for DelugeScheduleSpec {
    fn default() -> Self {
        Self {
            seed: 0x4445_4C55_4745_3230,
            total_actions: 20_000,
            duration_ticks: 10_000,
            zipf_exponent: 1.08,
            burst_probability_ppm: 180_000,
            group_count: 128,
        }
    }
}

/// Deterministic Zipfian + bursty multi-scope workload schedule across a
/// [`GeneratedHeterogeneousTopology`].
#[derive(Clone, Debug)]
pub struct ProgrammaticDelugeSchedule {
    /// Schedule configuration.
    pub spec: DelugeScheduleSpec,
    /// Chronologically sorted workload and partition actions.
    pub actions: Vec<DelugeAction>,
    /// Normalized Zipfian cumulative distribution function over `0..peer_count`.
    pub zipf_weights_cdf: Vec<f64>,
    /// Deterministic permutation mapping Zipf rank `r` -> `peer_idx`.
    pub zipf_rank_to_peer: Vec<usize>,
}

impl ProgrammaticDelugeSchedule {
    /// Generate a deterministic workload schedule over `topology` from `spec`.
    #[must_use]
    pub fn generate(
        topology: &GeneratedHeterogeneousTopology,
        spec: DelugeScheduleSpec,
    ) -> Self {
        let n = topology.peers.len();
        if n == 0 {
            return Self {
                spec,
                actions: Vec::new(),
                zipf_weights_cdf: Vec::new(),
                zipf_rank_to_peer: Vec::new(),
            };
        }

        let mut rng = SplitMix64::new(spec.seed);

        // Deterministic permutation of peer indices for Zipf rank mapping.
        let mut zipf_rank_to_peer: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let j = rng.next_usize(i + 1);
            zipf_rank_to_peer.swap(i, j);
        }

        let s = if spec.zipf_exponent > 0.0 { spec.zipf_exponent } else { 1.0 };
        let raw_weights: Vec<f64> = (1..=n).map(|rank| 1.0 / (rank as f64).powf(s)).collect();
        let total_w: f64 = raw_weights.iter().sum();
        let mut acc = 0.0f64;
        let mut zipf_weights_cdf: Vec<f64> = raw_weights
            .into_iter()
            .map(|w| { acc += w / total_w; acc })
            .collect();
        if let Some(last) = zipf_weights_cdf.last_mut() { *last = 1.0; }

        let limb_pairs: Vec<(usize, usize)> = topology
            .peers
            .iter()
            .filter(|p| p.class == HeterogeneousPeerClass::MultiDeviceConstellationLimb)
            .map(|p| (p.constellation_root_idx, p.peer_idx))
            .collect();

        let horizon = spec.duration_ticks.max(1);
        let groups = spec.group_count.max(1);
        let mut actions = Vec::with_capacity(spec.total_actions + topology.partition_schedule.len());
        for pev in &topology.partition_schedule {
            actions.push(DelugeAction::PartitionToggle {
                tick: pev.tick.min(horizon.saturating_sub(1)),
                vlan_a: pev.vlan_a,
                vlan_b: pev.vlan_b,
                partitioned: pev.partitioned,
            });
        }

        let mut next_post_id = 1u64;
        let mut next_gathering_id = 1u64;
        let mut group_epochs = vec![1u32; groups as usize];
        let mut generated = 0usize;

        while generated < spec.total_actions {
            let base_tick = rng.next_u64() % horizon;
            let burst_len = if rng.bernoulli_ppm(spec.burst_probability_ppm) {
                (rng.gen_range_u64(2, 4) as usize).min(spec.total_actions - generated)
            } else {
                1
            };
            let hot_actor = sample_zipf_index(&zipf_weights_cdf, &zipf_rank_to_peer, &mut rng);
            let hot_group = (rng.next_u64() % u64::from(groups)) as u32;

            for b_offset in 0..burst_len {
                let tick = (base_tick + (b_offset as u64)).min(horizon.saturating_sub(1));
                let kind_slot = if generated < 10 {
                    generated
                } else {
                    match rng.next_u64() % 100 {
                        0..=31 => 0, 32..=53 => 1, 54..=57 => 2, 58..=71 => 3, 72..=79 => 4,
                        80..=83 => 5, 84..=87 => 6, 88..=90 => 7, 91..=94 => 8, _ => 9,
                    }
                };
                let actor = if b_offset == 0 {
                    hot_actor
                } else {
                    sample_zipf_index(&zipf_weights_cdf, &zipf_rank_to_peer, &mut rng)
                };
                let act = match kind_slot {
                    0 => DelugeAction::PairDm {
                        tick, sender_idx: actor,
                        recipient_idx: pick_distinct_peer(actor, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng),
                        payload_bytes: rng.gen_range_u64(48, 2_048) as usize,
                    },
                    1 => DelugeAction::GroupRatchetMsg {
                        tick, sender_idx: actor,
                        group_id: if b_offset > 0 { hot_group } else { (rng.next_u64() % u64::from(groups)) as u32 },
                        payload_bytes: rng.gen_range_u64(64, 1_536) as usize,
                    },
                    2 => {
                        let gid = (rng.next_u64() % u64::from(groups)) as usize;
                        group_epochs[gid] = group_epochs[gid].saturating_add(1);
                        DelugeAction::GroupEpochRotate { tick, initiator_idx: actor, group_id: gid as u32, new_epoch: group_epochs[gid] }
                    }
                    3 => {
                        let pid = next_post_id;
                        next_post_id = next_post_id.saturating_add(1);
                        DelugeAction::FeedPost1Hop { tick, author_idx: actor, post_id: pid, payload_bytes: rng.gen_range_u64(120, 4_096) as usize }
                    }
                    4 => {
                        let pid = next_post_id;
                        next_post_id = next_post_id.saturating_add(1);
                        let foaf = pick_distinct_peer(actor, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng);
                        DelugeAction::FeedPost2HopFoaf { tick, author_idx: actor, post_id: pid, target_foaf_idx: foaf, payload_bytes: rng.gen_range_u64(120, 4_096) as usize }
                    }
                    5 => {
                        let pa = pick_distinct_peer(actor, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng);
                        let pb = if n >= 3 {
                            let mut cand = pick_distinct_peer(pa, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng);
                            if cand == actor { cand = (0..n).find(|&x| x != actor && x != pa).unwrap_or(pa); }
                            cand
                        } else { pa };
                        DelugeAction::SoftBridgeIntro { tick, introducer_idx: actor, peer_a_idx: pa, peer_b_idx: pb }
                    }
                    6 => {
                        let gid = next_gathering_id;
                        next_gathering_id = next_gathering_id.saturating_add(1);
                        let k_att = (rng.gen_range_u64(2, 8) as usize).min(n.saturating_sub(1));
                        let mut attendees = Vec::with_capacity(k_att);
                        for _ in 0..k_att {
                            let att = pick_distinct_peer(actor, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng);
                            if !attendees.contains(&att) && att != actor { attendees.push(att); }
                        }
                        DelugeAction::GatheringCreateAndRsvp { tick, host_idx: actor, attendee_indices: attendees, gathering_id: gid }
                    }
                    7 => {
                        let (root_idx, limb_idx) = if !limb_pairs.is_empty() {
                            limb_pairs[rng.next_usize(limb_pairs.len())]
                        } else {
                            (actor, pick_distinct_peer(actor, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng))
                        };
                        DelugeAction::ConstellationJoinOrRevoke { tick, root_idx, limb_idx, is_revoke: rng.bernoulli_ppm(250_000) }
                    }
                    8 => DelugeAction::OfflineBlackoutCustodyDrop {
                        tick, peer_idx: actor, blackout_ticks: rng.gen_range_u64(25, 400), queued_drops: rng.gen_range_u64(1, 24) as usize,
                    },
                    _ => {
                        let ferry_idx = if !topology.ferry_peers.is_empty() {
                            topology.ferry_peers[rng.next_usize(topology.ferry_peers.len())]
                        } else { actor };
                        let island_id = topology.peers[ferry_idx].airgapped_island.unwrap_or(0);
                        let bridge_or_peer_idx = if !topology.sneakernet_bridge_peers.is_empty() {
                            topology.sneakernet_bridge_peers[rng.next_usize(topology.sneakernet_bridge_peers.len())]
                        } else {
                            pick_distinct_peer(ferry_idx, n, &zipf_weights_cdf, &zipf_rank_to_peer, &mut rng)
                        };
                        DelugeAction::SneakernetFerryEncounter {
                            tick, ferry_idx, bridge_or_peer_idx, island_id, capsule_count: rng.gen_range_u64(1, 32) as usize,
                        }
                    }
                };
                actions.push(act);
                generated += 1;
            }
        }

        actions.sort_by_key(DelugeAction::tick);
        Self {
            spec,
            actions,
            zipf_weights_cdf,
            zipf_rank_to_peer,
        }
    }

    /// Sample a peer index according to the configured Zipfian distribution.
    pub fn sample_zipf_peer(&self, rng: &mut SplitMix64) -> usize {
        if self.zipf_weights_cdf.is_empty() {
            return 0;
        }
        sample_zipf_index(&self.zipf_weights_cdf, &self.zipf_rank_to_peer, rng)
    }

    /// Return the subslice of actions whose `tick` lies in `start_tick..=end_tick_inclusive`.
    #[must_use]
    pub fn actions_in_tick_range(
        &self,
        start_tick: u64,
        end_tick_inclusive: u64,
    ) -> &[DelugeAction] {
        if end_tick_inclusive < start_tick || self.actions.is_empty() {
            return &[];
        }
        let lo = self.actions.partition_point(|a| a.tick() < start_tick);
        let hi = self
            .actions
            .partition_point(|a| a.tick() <= end_tick_inclusive);
        &self.actions[lo..hi]
    }

    /// Count generated actions grouped by canonical variant name.
    #[must_use]
    pub fn action_counts_by_kind(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for a in &self.actions {
            *counts.entry(a.kind_name()).or_insert(0) += 1;
        }
        counts
    }
}

fn bfs_components(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut visited = vec![false; n];
    let mut comps = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    for start in 0..n {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        queue.push_back(start);
        let mut comp = Vec::new();
        while let Some(u) = queue.pop_front() {
            comp.push(u);
            for &v in &adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    queue.push_back(v);
                }
            }
        }
        comps.push(comp);
    }
    comps
}

fn sample_zipf_index(cdf: &[f64], rank_to_peer: &[usize], rng: &mut SplitMix64) -> usize {
    let u = rng.next_f64();
    let rank = cdf.partition_point(|&c| c < u).min(rank_to_peer.len() - 1);
    rank_to_peer[rank]
}

fn pick_distinct_peer(
    avoid: usize,
    n: usize,
    cdf: &[f64],
    rank_to_peer: &[usize],
    rng: &mut SplitMix64,
) -> usize {
    if n <= 1 {
        return avoid;
    }
    for _ in 0..8 {
        let cand = sample_zipf_index(cdf, rank_to_peer, rng);
        if cand != avoid {
            return cand;
        }
    }
    (avoid + 1) % n
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    async fn bind_loopback() -> (Arc<UdpSocket>, SocketAddr) {
        let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind loopback udp");
        let addr = sock.local_addr().expect("local addr");
        (Arc::new(sock), addr)
    }

    async fn recv_timeout(sock: &UdpSocket, ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = [0u8; 2048];
        match tokio::time::timeout(Duration::from_millis(ms), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => Some((buf[..n].to_vec(), from)),
            _ => None,
        }
    }

    async fn wait_for_stat<F: Fn(ChaosRouterStatsSnapshot) -> bool>(
        router: &ChaosNetworkRouter,
        pred: F,
    ) -> ChaosRouterStatsSnapshot {
        for _ in 0..100 {
            let snap = router.stats();
            if pred(snap) {
                return snap;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        router.stats()
    }

    // -----------------------------------------------------------------------
    // 1. Live UDP ChaosNetworkRouter: All 5 NatMode Variants
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nat_mode_none_forwards_across_vlans_with_direct_vnic_identity() {
        let router = ChaosNetworkRouter::new(101);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;

        let vnic_a = router
            .attach_node(real_a, VlanId(10), Ipv4Addr::new(127, 0, 10, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, VlanId(20), Ipv4Addr::new(127, 0, 20, 1), NatMode::None, false)
            .await
            .expect("attach b");

        sock_a.send_to(b"direct-none-ping", vnic_b).await.expect("send a->b");
        let (pkt, from_b) = recv_timeout(&sock_b, 1_000).await.expect("recv at b");
        assert_eq!(pkt, b"direct-none-ping");
        assert_eq!(from_b, vnic_a);

        sock_b.send_to(b"direct-none-pong", vnic_a).await.expect("send b->a");
        let (pkt2, from_a) = recv_timeout(&sock_a, 1_000).await.expect("recv at a");
        assert_eq!(pkt2, b"direct-none-pong");
        assert_eq!(from_a, vnic_b);

        let stats = router.stats();
        assert_eq!(stats.packets_forwarded, 2);
        assert_eq!(stats.direct_client_to_client_forwarded, 2);
        assert_eq!(stats.nat_drops, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nat_mode_full_cone_allows_unsolicited_inbound_from_any_foreign_endpoint() {
        let router = ChaosNetworkRouter::new(202);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let _vnic_a = router
            .attach_node(
                real_a,
                VlanId(11),
                Ipv4Addr::new(127, 0, 11, 1),
                NatMode::FullCone { wan_ip: Ipv4Addr::new(127, 1, 11, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, VlanId(21), Ipv4Addr::new(127, 0, 21, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let _vnic_c = router
            .attach_node(real_c, VlanId(31), Ipv4Addr::new(127, 0, 31, 1), NatMode::None, false)
            .await
            .expect("attach c");

        // A sends outbound to B, creating its FullCone WAN pinhole `wan_a`.
        sock_a.send_to(b"open-full-cone", vnic_b).await.expect("send a->b");
        let (pkt, wan_a) = recv_timeout(&sock_b, 1_000).await.expect("b recv");
        assert_eq!(pkt, b"open-full-cone");
        assert_eq!(wan_a.ip(), IpAddr::V4(Ipv4Addr::new(127, 1, 11, 1)));

        // Foreign node C (never contacted by A!) sends unsolicited inbound to `wan_a` -> PERMITTED!
        sock_c.send_to(b"unsolicited-c-to-a", wan_a).await.expect("send c->wan_a");
        let (pkt_c, from_at_a) = recv_timeout(&sock_a, 1_000).await.expect("a recv from c");
        assert_eq!(pkt_c, b"unsolicited-c-to-a");
        assert_eq!(from_at_a.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 31, 1)));
        assert_eq!(router.stats().nat_drops, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nat_mode_restricted_cone_allows_same_ip_other_port_and_drops_foreign_ip() {
        let router = ChaosNetworkRouter::new(303);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b1, real_b1) = bind_loopback().await;
        let (sock_b2, real_b2) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let _vnic_a = router
            .attach_node(
                real_a,
                VlanId(12),
                Ipv4Addr::new(127, 0, 12, 1),
                NatMode::RestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 12, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vnic_b1 = router
            .attach_node(real_b1, VlanId(22), Ipv4Addr::new(127, 0, 22, 1), NatMode::None, false)
            .await
            .expect("attach b1");
        // Same IP as B1 (127.0.22.1), different port!
        let _vnic_b2 = router
            .attach_node(real_b2, VlanId(22), Ipv4Addr::new(127, 0, 22, 1), NatMode::None, false)
            .await
            .expect("attach b2");
        // Distinct IP C (127.0.32.1).
        let _vnic_c = router
            .attach_node(real_c, VlanId(32), Ipv4Addr::new(127, 0, 32, 1), NatMode::None, false)
            .await
            .expect("attach c");

        // A contacts B1.
        sock_a.send_to(b"open-rc", vnic_b1).await.expect("send a->b1");
        let (_, wan_a) = recv_timeout(&sock_b1, 1_000).await.expect("b1 recv");

        // C (foreign IP) is dropped by RestrictedCone.
        sock_c.send_to(b"drop-foreign-ip", wan_a).await.expect("send c->wan_a");
        let stats = wait_for_stat(&router, |s| s.nat_drops >= 1).await;
        assert_eq!(stats.nat_drops, 1);
        assert!(recv_timeout(&sock_a, 80).await.is_none());

        // B2 (same IP as B1, different port) IS permitted by RestrictedCone!
        sock_b2.send_to(b"allow-same-ip-diff-port", wan_a).await.expect("send b2->wan_a");
        let (pkt, _) = recv_timeout(&sock_a, 1_000).await.expect("a recv from b2");
        assert_eq!(pkt, b"allow-same-ip-diff-port");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nat_mode_port_restricted_cone_filters_by_exact_ip_and_port() {
        let router = ChaosNetworkRouter::new(404);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b1, real_b1) = bind_loopback().await;
        let (sock_b2, real_b2) = bind_loopback().await;

        let _vnic_a = router
            .attach_node(
                real_a,
                VlanId(13),
                Ipv4Addr::new(127, 0, 13, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 13, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vnic_b1 = router
            .attach_node(real_b1, VlanId(23), Ipv4Addr::new(127, 0, 23, 1), NatMode::None, false)
            .await
            .expect("attach b1");
        let vnic_b2 = router
            .attach_node(real_b2, VlanId(23), Ipv4Addr::new(127, 0, 23, 1), NatMode::None, false)
            .await
            .expect("attach b2");
        assert_eq!(vnic_b1.ip(), vnic_b2.ip());
        assert_ne!(vnic_b1.port(), vnic_b2.port());

        // A sends to B1.
        sock_a.send_to(b"open-prc", vnic_b1).await.expect("send a->b1");
        let (_, wan_a) = recv_timeout(&sock_b1, 1_000).await.expect("b1 recv");

        // B2 (same IP, different port) MUST be dropped by PortRestrictedCone.
        sock_b2.send_to(b"drop-diff-port", wan_a).await.expect("send b2->wan_a");
        let stats = wait_for_stat(&router, |s| s.nat_drops >= 1).await;
        assert_eq!(stats.nat_drops, 1);
        assert!(recv_timeout(&sock_a, 80).await.is_none());

        // B1 (exact IP:port) succeeds.
        sock_b1.send_to(b"allow-exact-b1", wan_a).await.expect("send b1->wan_a");
        let (pkt, from) = recv_timeout(&sock_a, 1_000).await.expect("a recv from b1");
        assert_eq!(pkt, b"allow-exact-b1");
        assert_eq!(from, vnic_b1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nat_mode_symmetric_cgnat_allocates_distinct_wan_ports_and_isolates_destinations() {
        let router = ChaosNetworkRouter::new(505);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let _vnic_a = router
            .attach_node(
                real_a,
                VlanId(14),
                Ipv4Addr::new(127, 0, 14, 1),
                NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 14, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, VlanId(24), Ipv4Addr::new(127, 0, 24, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let vnic_c = router
            .attach_node(real_c, VlanId(34), Ipv4Addr::new(127, 0, 34, 1), NatMode::None, false)
            .await
            .expect("attach c");

        sock_a.send_to(b"sym-to-b", vnic_b).await.expect("a->b");
        let (_, wan_ab) = recv_timeout(&sock_b, 1_000).await.expect("b recv");

        sock_a.send_to(b"sym-to-c", vnic_c).await.expect("a->c");
        let (_, wan_ac) = recv_timeout(&sock_c, 1_000).await.expect("c recv");

        // Symmetric CGNAT must allocate two distinct WAN ports for B vs C.
        assert_ne!(wan_ab, wan_ac);
        assert_ne!(wan_ab.port(), wan_ac.port());

        // B sending to C's mapping (`wan_ac`) MUST be dropped!
        sock_b.send_to(b"cross-hijack", wan_ac).await.expect("b->wan_ac");
        let stats = wait_for_stat(&router, |s| s.nat_drops >= 1).await;
        assert_eq!(stats.nat_drops, 1);
        assert!(recv_timeout(&sock_a, 80).await.is_none());

        // B sending to its own mapping (`wan_ab`) succeeds, and C sending to `wan_ac` succeeds.
        sock_b.send_to(b"valid-b-reply", wan_ab).await.expect("b->wan_ab");
        let (pb, _) = recv_timeout(&sock_a, 1_000).await.expect("a recv b");
        assert_eq!(pb, b"valid-b-reply");

        sock_c.send_to(b"valid-c-reply", wan_ac).await.expect("c->wan_ac");
        let (pc, _) = recv_timeout(&sock_a, 1_000).await.expect("a recv c");
        assert_eq!(pc, b"valid-c-reply");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsolicited_cross_vlan_packet_to_internal_vnic_under_nat_is_dropped() {
        let router = ChaosNetworkRouter::new(606);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;

        let vnic_a = router
            .attach_node(
                real_a,
                VlanId(15),
                Ipv4Addr::new(127, 0, 15, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 15, 1) },
                false,
            )
            .await
            .expect("attach a");
        let _vnic_b = router
            .attach_node(real_b, VlanId(25), Ipv4Addr::new(127, 0, 25, 1), NatMode::None, false)
            .await
            .expect("attach b");

        // B attempts to directly address A's private vNIC across VLANs behind NAT -> dropped!
        sock_b.send_to(b"bypass-nat", vnic_a).await.expect("b->vnic_a");
        let stats = wait_for_stat(&router, |s| s.nat_drops >= 1).await;
        assert_eq!(stats.nat_drops, 1);
        assert!(recv_timeout(&sock_a, 80).await.is_none());
    }

    // -----------------------------------------------------------------------
    // 2. AP Client Isolation, Firewall Diodes, Roaming & Impairments
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ap_client_isolation_drops_peer_to_peer_but_permits_bridge_forwarding() {
        let router = ChaosNetworkRouter::new(707);
        let vlan = VlanId(40);
        router.configure_vlan(vlan, VlanConfig { ap_client_isolation: true });

        let (sock_c1, real_c1) = bind_loopback().await;
        let (sock_c2, real_c2) = bind_loopback().await;
        let (sock_br, real_br) = bind_loopback().await;

        let vnic_c1 = router
            .attach_node(real_c1, vlan, Ipv4Addr::new(127, 0, 40, 1), NatMode::None, false)
            .await
            .expect("attach c1");
        let vnic_c2 = router
            .attach_node(real_c2, vlan, Ipv4Addr::new(127, 0, 40, 2), NatMode::None, false)
            .await
            .expect("attach c2");
        let vnic_br = router
            .attach_node(real_br, vlan, Ipv4Addr::new(127, 0, 40, 3), NatMode::None, true)
            .await
            .expect("attach bridge");

        // Direct client-to-client on isolated AP VLAN is dropped!
        sock_c1.send_to(b"c1-to-c2-blocked", vnic_c2).await.expect("send c1->c2");
        let stats = wait_for_stat(&router, |s| s.ap_isolation_drops >= 1).await;
        assert_eq!(stats.ap_isolation_drops, 1);
        assert_eq!(stats.direct_client_to_client_forwarded, 0);
        assert!(recv_timeout(&sock_c2, 80).await.is_none());

        // Client -> bridge and bridge -> client succeed even with AP isolation enabled!
        sock_c1.send_to(b"c1-to-bridge", vnic_br).await.expect("send c1->br");
        let (p1, _) = recv_timeout(&sock_br, 1_000).await.expect("bridge recv");
        assert_eq!(p1, b"c1-to-bridge");

        sock_br.send_to(b"bridge-to-c2", vnic_c2).await.expect("send br->c2");
        let (p2, _) = recv_timeout(&sock_c2, 1_000).await.expect("c2 recv");
        assert_eq!(p2, b"bridge-to-c2");

        // Bridge forwarding does NOT count as direct_client_to_client_forwarded.
        let final_stats = router.stats();
        assert_eq!(final_stats.packets_forwarded, 2);
        assert_eq!(final_stats.direct_client_to_client_forwarded, 0);
        let _ = vnic_c1;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn firewall_drop_all_and_stateful_diode_pinhole_behavior() {
        let router = ChaosNetworkRouter::new(808);
        let v_a = VlanId(51);
        let v_b = VlanId(52);
        let v_c = VlanId(53);

        router.set_firewall_rule(v_a, v_b, FirewallPolicy::Allow);
        router.set_firewall_rule(v_b, v_a, FirewallPolicy::StatefulDropUnsolicited);
        router.set_firewall_rule(v_a, v_c, FirewallPolicy::DropAll);
        router.set_firewall_rule(v_c, v_a, FirewallPolicy::DropAll);

        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let vnic_a = router
            .attach_node(real_a, v_a, Ipv4Addr::new(127, 0, 51, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, v_b, Ipv4Addr::new(127, 0, 52, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let vnic_c = router
            .attach_node(real_c, v_c, Ipv4Addr::new(127, 0, 53, 1), NatMode::None, false)
            .await
            .expect("attach c");

        // DropAll blocks A <-> C.
        sock_a.send_to(b"airgapped", vnic_c).await.expect("a->c");
        let s1 = wait_for_stat(&router, |s| s.firewall_drops >= 1).await;
        assert_eq!(s1.firewall_drops, 1);
        assert!(recv_timeout(&sock_c, 80).await.is_none());

        // StatefulDropUnsolicited blocks unsolicited B -> A.
        sock_b.send_to(b"unsolicited-b-to-a", vnic_a).await.expect("b->a");
        let s2 = wait_for_stat(&router, |s| s.firewall_drops >= 2).await;
        assert_eq!(s2.firewall_drops, 2);
        assert!(recv_timeout(&sock_a, 80).await.is_none());

        // A -> B is Allow, which opens stateful pinhole for reverse B -> A!
        sock_a.send_to(b"a-opens-diode", vnic_b).await.expect("a->b");
        let (pb, _) = recv_timeout(&sock_b, 1_000).await.expect("b recv from a");
        assert_eq!(pb, b"a-opens-diode");

        sock_b.send_to(b"b-replies-through-pinhole", vnic_a).await.expect("b->a reply");
        let (pa, _) = recv_timeout(&sock_a, 1_000).await.expect("a recv reply from b");
        assert_eq!(pa, b"b-replies-through-pinhole");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn roam_node_updates_vlan_bus_and_redirects_traffic_cleanly() {
        let router = ChaosNetworkRouter::new(909);
        let v1 = VlanId(61);
        let v2 = VlanId(62);
        let v_peer = VlanId(63);

        let (sock_roam, real_roam) = bind_loopback().await;
        let (sock_peer, real_peer) = bind_loopback().await;

        let old_vnic = router
            .attach_node(
                real_roam,
                v1,
                Ipv4Addr::new(127, 0, 61, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 61, 1) },
                false,
            )
            .await
            .expect("attach roam");
        let peer_vnic = router
            .attach_node(real_peer, v_peer, Ipv4Addr::new(127, 0, 63, 1), NatMode::None, false)
            .await
            .expect("attach peer");

        assert!(router.vlan_lan_bus(v1).members_snapshot().contains(&old_vnic));

        // Send once before roaming.
        sock_roam.send_to(b"pre-roam", peer_vnic).await.expect("pre-roam");
        let (_, old_wan) = recv_timeout(&sock_peer, 1_000).await.expect("peer recv pre-roam");

        // Roam node to VLAN v2 with new IP and FullCone NAT.
        let new_vnic = router
            .roam_node(
                real_roam,
                v2,
                Ipv4Addr::new(127, 0, 62, 1),
                NatMode::FullCone { wan_ip: Ipv4Addr::new(127, 1, 62, 1) },
            )
            .await
            .expect("roam node");

        assert_ne!(old_vnic.ip(), new_vnic.ip());
        assert!(!router.vlan_lan_bus(v1).members_snapshot().contains(&old_vnic));
        assert!(router.vlan_lan_bus(v2).members_snapshot().contains(&new_vnic));

        // Old WAN socket was evicted from nat_table, so sending to old_wan won't reach sock_roam.
        sock_peer.send_to(b"stale-old-wan", old_wan).await.expect("send old_wan");
        assert!(recv_timeout(&sock_roam, 80).await.is_none());

        // Sending from roamed node creates new FullCone mapping on 127.1.62.1 and delivers reply.
        sock_roam.send_to(b"post-roam", peer_vnic).await.expect("post-roam");
        let (pkt, new_wan) = recv_timeout(&sock_peer, 1_000).await.expect("peer recv post-roam");
        assert_eq!(pkt, b"post-roam");
        assert_eq!(new_wan.ip(), IpAddr::V4(Ipv4Addr::new(127, 1, 62, 1)));

        sock_peer.send_to(b"reply-post-roam", new_wan).await.expect("reply post-roam");
        let (reply, _) = recv_timeout(&sock_roam, 1_000).await.expect("roam recv reply");
        assert_eq!(reply, b"reply-post-roam");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn link_impairment_drops_and_delays_packets_as_configured() {
        let router = ChaosNetworkRouter::new(1_010);
        let v_a = VlanId(71);
        let v_b = VlanId(72);

        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;

        let _vnic_a = router
            .attach_node(real_a, v_a, Ipv4Addr::new(127, 0, 71, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, v_b, Ipv4Addr::new(127, 0, 72, 1), NatMode::None, false)
            .await
            .expect("attach b");

        // 100% loss drops all packets.
        router.set_link_impairment(
            v_a,
            v_b,
            LinkImpairment { one_way_latency_ms: 0, jitter_ms: 0, drop_rate_ppm: 1_000_000 },
        );
        for _ in 0..5 {
            sock_a.send_to(b"drop-me", vnic_b).await.expect("send drop");
        }
        let stats = wait_for_stat(&router, |s| s.wan_loss_drops >= 5).await;
        assert_eq!(stats.wan_loss_drops, 5);
        assert_eq!(stats.packets_forwarded, 0);
        assert!(recv_timeout(&sock_b, 80).await.is_none());

        // Zero loss with 40ms +/- 10ms delay delivers within expected latency window.
        router.set_link_impairment(
            v_a,
            v_b,
            LinkImpairment { one_way_latency_ms: 40, jitter_ms: 10, drop_rate_ppm: 0 },
        );
        let t0 = Instant::now();
        sock_a.send_to(b"delayed-hello", vnic_b).await.expect("send delayed");
        let (pkt, _) = recv_timeout(&sock_b, 1_500).await.expect("delayed recv");
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(pkt, b"delayed-hello");
        assert!(elapsed_ms >= 25, "expected >=25ms delay, got {elapsed_ms}ms");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn link_impairment_default_cross_vlan_partial_loss_reduces_delivery() {
        let router = ChaosNetworkRouter::new(42_4242);
        router.set_default_cross_vlan_impairment(LinkImpairment {
            one_way_latency_ms: 0,
            jitter_ms: 0,
            drop_rate_ppm: 500_000,
        });
        let (sock_a, real_a) = bind_loopback().await;
        let (_sock_b, real_b) = bind_loopback().await;
        let _vnic_a = router
            .attach_node(real_a, VlanId(81), Ipv4Addr::new(127, 0, 81, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, VlanId(82), Ipv4Addr::new(127, 0, 82, 1), NatMode::None, false)
            .await
            .expect("attach b");

        for i in 0u8..60 {
            sock_a.send_to(&[i; 8], vnic_b).await.expect("send");
        }
        let stats = wait_for_stat(&router, |s| s.packets_forwarded + s.wan_loss_drops >= 60).await;
        assert_eq!(stats.packets_forwarded + stats.wan_loss_drops, 60);
        assert!(stats.wan_loss_drops > 10 && stats.wan_loss_drops < 50);
        assert!(stats.packets_forwarded > 10 && stats.packets_forwarded < 50);
    }

    // -----------------------------------------------------------------------
    // 3. SplitMix64 Deterministic PRNG Tests
    // -----------------------------------------------------------------------

    #[test]
    fn splitmix64_determinism_and_range_invariants() {
        let mut r1 = SplitMix64::new(0x1234_5678_9ABC_DEF0);
        let mut r2 = SplitMix64::new(0x1234_5678_9ABC_DEF0);
        let mut r3 = SplitMix64::new(0x1234_5678_9ABC_DEF1);

        let mut seq1 = Vec::new();
        let mut seq2 = Vec::new();
        let mut seq3 = Vec::new();
        for _ in 0..64 {
            seq1.push(r1.next_u64());
            seq2.push(r2.next_u64());
            seq3.push(r3.next_u64());
        }
        assert_eq!(seq1, seq2);
        assert_ne!(seq1, seq3);

        for _ in 0..500 {
            assert_eq!(r1.next_usize(0), 0);
            assert_eq!(r1.next_usize(1), 0);
            assert!(r1.next_usize(17) < 17);
            let f = r1.next_f64();
            assert!((0.0..1.0).contains(&f));
            let g = r1.gen_range_u64(10, 25);
            assert!((10..=25).contains(&g));
            assert_eq!(r1.gen_range_u64(50, 10), 50);
            assert!(!r1.bernoulli_ppm(0));
            assert!(r1.bernoulli_ppm(1_000_000));
            assert!(r1.bernoulli_ppm(2_000_000));
        }
    }

    // -----------------------------------------------------------------------
    // 4. 2,000-Peer Heterogeneous Topology Generator Tests
    // -----------------------------------------------------------------------

    #[test]
    fn heterogeneous_topology_handles_zero_and_small_peer_counts_cleanly() {
        let empty = HeterogeneousTopologySpec {
            peer_count: 0,
            ..Default::default()
        }
        .build();
        assert!(empty.peers.is_empty());
        assert!(empty.edges.is_empty());
        assert_eq!(empty.min_degree(), 0);
        assert_eq!(empty.max_degree(), 0);
        assert_eq!(empty.mean_degree(), 0.0);
        assert!(empty.connected_components().is_empty());

        let small = HeterogeneousTopologySpec {
            peer_count: 7,
            ws_community_count: 2,
            airgapped_island_count: 1,
            ..Default::default()
        }
        .build();
        assert_eq!(small.peers.len(), 7);
        for cls in HeterogeneousPeerClass::ALL {
            assert_eq!(small.class_count(cls), 1, "missing class {cls:?}");
        }
        assert_eq!(small.connected_components().len(), 1);
    }

    #[test]
    fn default_2000_peer_topology_is_strictly_deterministic_and_seed_sensitive() {
        let t1 = GeneratedHeterogeneousTopology::default_2000();
        let t2 = GeneratedHeterogeneousTopology::default_2000();
        let mut alt_spec = HeterogeneousTopologySpec::default();
        alt_spec.seed ^= 0x01;
        let t3 = alt_spec.build();

        assert_eq!(t1.peers, t2.peers);
        assert_eq!(t1.edges, t2.edges);
        assert_eq!(t1.adjacency, t2.adjacency);
        assert_eq!(t1.vlan_configs, t2.vlan_configs);
        assert_eq!(t1.firewall_rules, t2.firewall_rules);
        assert_eq!(t1.partition_schedule, t2.partition_schedule);

        // Changing seed produces distinct edge wiring while keeping peer count 2,000.
        assert_eq!(t3.peers.len(), 2_000);
        assert_ne!(t1.edges, t3.edges);
    }

    #[test]
    fn default_2000_peer_topology_class_distribution_and_unique_ips_hold() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        assert_eq!(topo.peers.len(), 2_000);

        let mut total = 0usize;
        for cls in HeterogeneousPeerClass::ALL {
            let cnt = topo.class_count(cls);
            assert!(cnt >= 50, "expected >=50 peers for {cls:?}, got {cnt}");
            total += cnt;
            assert!(!cls.label().is_empty());
        }
        assert_eq!(total, 2_000);

        let unique_ips: HashSet<Ipv4Addr> = topo.peers.iter().map(|p| p.virtual_ip).collect();
        assert_eq!(unique_ips.len(), 2_000);

        for (i, p) in topo.peers.iter().enumerate() {
            assert_eq!(p.peer_idx, i);
            assert!(p.battery_duty_cycle_ppm > 0 && p.battery_duty_cycle_ppm <= 1_000_000);
            assert!(p.online_probability_ppm > 0 && p.online_probability_ppm <= 1_000_000);
        }
    }

    #[test]
    fn default_2000_peer_topology_connectivity_and_scale_free_hub_degree_distribution() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let comps = topo.connected_components();
        assert_eq!(comps.len(), 1, "full topology must form 1 connected component");
        assert_eq!(comps[0].len(), 2_000);

        assert!(topo.min_degree() >= 1);
        assert!(
            topo.max_degree() >= 30,
            "BA preferential attachment must create high-degree hubs (got {})",
            topo.max_degree()
        );
        let mean_deg = topo.mean_degree();
        assert!(mean_deg > 5.0 && mean_deg < 25.0, "unexpected mean degree {mean_deg}");

        // Verify witness/bridge hubs have strictly higher mean degree than cellular/mobile leaf peers.
        let hub_deg_sum: usize = topo
            .peers
            .iter()
            .filter(|p| p.is_bridge)
            .map(|p| topo.degree(p.peer_idx))
            .sum();
        let hub_cnt = topo.peers.iter().filter(|p| p.is_bridge).count();
        let leaf_deg_sum: usize = topo
            .peers
            .iter()
            .filter(|p| p.class == HeterogeneousPeerClass::SymmetricCgnatCellular)
            .map(|p| topo.degree(p.peer_idx))
            .sum();
        let leaf_cnt = topo.class_count(HeterogeneousPeerClass::SymmetricCgnatCellular);
        assert!((hub_deg_sum as f64 / hub_cnt as f64) > (leaf_deg_sum as f64 / leaf_cnt as f64));
    }

    #[test]
    fn default_2000_peer_topology_contains_all_four_layers_and_clean_adjacency() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        assert!(topo.edge_count_by_layer(TopologyEdgeLayer::ScaleFreeHub) >= 4_000);
        assert!(topo.edge_count_by_layer(TopologyEdgeLayer::SmallWorldCluster) >= 3_000);
        assert!(topo.edge_count_by_layer(TopologyEdgeLayer::ArticulationBridge) >= 16);
        assert!(topo.edge_count_by_layer(TopologyEdgeLayer::ProximityL2) >= 100);

        // Verify undirected edge invariants and exact consistency with adjacency list.
        let mut edge_set = HashSet::new();
        for e in &topo.edges {
            assert!(e.a < e.b && e.b < 2_000);
            assert!(edge_set.insert((e.a, e.b)));
            assert!(topo.adjacency[e.a].binary_search(&e.b).is_ok());
            assert!(topo.adjacency[e.b].binary_search(&e.a).is_ok());
        }
        for adj in &topo.adjacency {
            for w in adj.windows(2) {
                assert!(w[0] < w[1], "adjacency must be strictly sorted & deduplicated");
            }
        }
    }

    #[test]
    fn default_2000_peer_topology_nat_diodes_airgap_and_constellation_invariants() {
        let topo = GeneratedHeterogeneousTopology::default_2000();

        for p in &topo.peers {
            match p.class {
                HeterogeneousPeerClass::HighUptimePublicWitness
                | HeterogeneousPeerClass::DualHomedIspSneakernetBridge => {
                    assert!(p.is_bridge);
                    assert_eq!(p.nat_mode, NatMode::None);
                }
                HeterogeneousPeerClass::AirgappedProximityFerry => {
                    assert!(!p.is_bridge);
                    assert_eq!(p.nat_mode, NatMode::None);
                    assert!(p.vlan.0 >= 500);
                    assert!(p.airgapped_island.is_some());
                }
                HeterogeneousPeerClass::SymmetricCgnatCellular
                | HeterogeneousPeerClass::HighChurnStraggler => {
                    assert!(matches!(p.nat_mode, NatMode::SymmetricCgnat { .. }));
                }
                HeterogeneousPeerClass::SovereignMobileBatteryGated
                | HeterogeneousPeerClass::MultiDeviceConstellationLimb => {
                    assert!(matches!(p.nat_mode, NatMode::PortRestrictedCone { .. }));
                }
            }
        }

        // Airgapped islands must be completely disconnected from WAN when ProximityL2 edges are removed.
        let wan_comps = topo.wan_connected_components();
        assert!(wan_comps.len() > 1);
        let singleton_airgapped = wan_comps.iter().filter(|c| c.len() == 1).count();
        assert_eq!(singleton_airgapped, topo.ferry_peers.len());
        assert_eq!(topo.airgapped_islands.len(), 4);
        for isl in &topo.airgapped_islands {
            assert!(!isl.is_empty());
        }

        // Asymmetric diodes and airgap DropAll rules must exist.
        assert!(topo
            .firewall_rules
            .iter()
            .any(|r| r.policy == FirewallPolicy::StatefulDropUnsolicited));
        assert!(topo
            .firewall_rules
            .iter()
            .any(|r| r.policy == FirewallPolicy::DropAll));
        assert!(topo.edges.iter().any(|e| e.is_asymmetric_diode));

        // AP isolation enabled on 1/3 of community VLANs.
        assert!(topo.vlan_configs.iter().any(|(_, cfg)| cfg.ap_client_isolation));
        assert!(topo.vlan_configs.iter().any(|(_, cfg)| !cfg.ap_client_isolation));

        // Constellation limbs map to valid non-limb roots within max_constellation_limbs_per_root.
        let mut limbs_per_root: BTreeMap<usize, usize> = BTreeMap::new();
        for p in &topo.peers {
            if p.class == HeterogeneousPeerClass::MultiDeviceConstellationLimb {
                assert_ne!(p.constellation_root_idx, p.peer_idx);
                assert_ne!(
                    topo.peers[p.constellation_root_idx].class,
                    HeterogeneousPeerClass::MultiDeviceConstellationLimb
                );
                *limbs_per_root.entry(p.constellation_root_idx).or_insert(0) += 1;
            } else {
                assert_eq!(p.constellation_root_idx, p.peer_idx);
            }
        }
        for cnt in limbs_per_root.values() {
            assert!(*cnt <= topo.spec.max_constellation_limbs_per_root);
        }
    }

    #[test]
    fn default_2000_peer_topology_partition_schedule_and_router_application() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        assert_eq!(
            topo.partition_schedule.len(),
            topo.spec.partition_window_count * 2
        );
        let partitions = topo.partition_schedule.iter().filter(|e| e.partitioned).count();
        let heals = topo.partition_schedule.iter().filter(|e| !e.partitioned).count();
        assert_eq!(partitions, heals);
        for w in topo.partition_schedule.windows(2) {
            assert!(w[0].tick <= w[1].tick);
        }

        // Apply smaller topology onto a live ChaosNetworkRouter cleanly.
        let small = HeterogeneousTopologySpec {
            peer_count: 60,
            ws_community_count: 4,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();
        let router = ChaosNetworkRouter::new(12_345);
        small.apply_to_chaos_router(&router);
        for &(vlan, _) in &small.vlan_configs {
            let _bus = router.vlan_lan_bus(vlan);
        }
    }

    #[test]
    fn topology_link_impairments_reflect_peer_class_and_layer_profiles() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let prox_edges: Vec<&HeterogeneousEdge> = topo
            .edges
            .iter()
            .filter(|e| e.layer == TopologyEdgeLayer::ProximityL2)
            .collect();
        let cellular_edges: Vec<&HeterogeneousEdge> = topo
            .edges
            .iter()
            .filter(|e| {
                e.layer != TopologyEdgeLayer::ProximityL2
                    && (topo.peers[e.a].class == HeterogeneousPeerClass::SymmetricCgnatCellular
                        || topo.peers[e.b].class == HeterogeneousPeerClass::SymmetricCgnatCellular)
            })
            .collect();
        assert!(!prox_edges.is_empty());
        assert!(!cellular_edges.is_empty());

        let mean_prox_lat = prox_edges
            .iter()
            .map(|e| e.impairment.one_way_latency_ms as f64)
            .sum::<f64>()
            / prox_edges.len() as f64;
        let mean_cell_lat = cellular_edges
            .iter()
            .map(|e| e.impairment.one_way_latency_ms as f64)
            .sum::<f64>()
            / cellular_edges.len() as f64;
        assert!(mean_prox_lat < 20.0);
        assert!(mean_cell_lat > 50.0);
    }

    // -----------------------------------------------------------------------
    // 5. ProgrammaticDelugeSchedule Tests (Zipfian + Bursty + All 11 Variants)
    // -----------------------------------------------------------------------

    #[test]
    fn deluge_schedule_empty_topology_and_determinism() {
        let empty = HeterogeneousTopologySpec {
            peer_count: 0,
            ..Default::default()
        }
        .build();
        let empty_sched = ProgrammaticDelugeSchedule::generate(&empty, DelugeScheduleSpec::default());
        assert!(empty_sched.actions.is_empty());
        assert_eq!(empty_sched.sample_zipf_peer(&mut SplitMix64::new(1)), 0);
        assert!(empty_sched.actions_in_tick_range(0, 100).is_empty());

        let small = HeterogeneousTopologySpec {
            peer_count: 100,
            ws_community_count: 4,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();
        let spec = DelugeScheduleSpec {
            total_actions: 500,
            ..Default::default()
        };
        let s1 = ProgrammaticDelugeSchedule::generate(&small, spec.clone());
        let s2 = ProgrammaticDelugeSchedule::generate(&small, spec.clone());
        let s3 = ProgrammaticDelugeSchedule::generate(
            &small,
            DelugeScheduleSpec {
                seed: spec.seed ^ 0xFF,
                ..spec
            },
        );
        assert_eq!(s1.actions, s2.actions);
        assert_eq!(s1.zipf_rank_to_peer, s2.zipf_rank_to_peer);
        assert_ne!(s1.actions, s3.actions);
    }

    #[test]
    fn deluge_schedule_2000_peer_emits_all_eleven_variants_sorted_and_bounded() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let sched = ProgrammaticDelugeSchedule::generate(&topo, DelugeScheduleSpec::default());

        assert_eq!(
            sched.actions.len(),
            sched.spec.total_actions + topo.partition_schedule.len()
        );
        for w in sched.actions.windows(2) {
            assert!(w[0].tick() <= w[1].tick(), "actions must be tick-sorted");
        }

        let counts = sched.action_counts_by_kind();
        let expected_kinds = [
            "PairDm",
            "GroupRatchetMsg",
            "GroupEpochRotate",
            "FeedPost1Hop",
            "FeedPost2HopFoaf",
            "SoftBridgeIntro",
            "GatheringCreateAndRsvp",
            "ConstellationJoinOrRevoke",
            "OfflineBlackoutCustodyDrop",
            "SneakernetFerryEncounter",
            "PartitionToggle",
        ];
        for kind in expected_kinds {
            assert!(
                counts.get(kind).copied().unwrap_or(0) > 0,
                "missing DelugeAction variant {kind}"
            );
        }

        // Verify all peer indices, distinctness constraints, and tick horizon bounds.
        for act in &sched.actions {
            assert!(act.tick() < sched.spec.duration_ticks);
            match act {
                DelugeAction::PairDm {
                    sender_idx,
                    recipient_idx,
                    payload_bytes,
                    ..
                } => {
                    assert!(*sender_idx < 2_000 && *recipient_idx < 2_000);
                    assert_ne!(sender_idx, recipient_idx);
                    assert!(*payload_bytes >= 48);
                }
                DelugeAction::GroupRatchetMsg {
                    sender_idx, group_id, ..
                } => {
                    assert!(*sender_idx < 2_000);
                    assert!(*group_id < sched.spec.group_count);
                }
                DelugeAction::GroupEpochRotate {
                    initiator_idx,
                    group_id,
                    new_epoch,
                    ..
                } => {
                    assert!(*initiator_idx < 2_000);
                    assert!(*group_id < sched.spec.group_count);
                    assert!(*new_epoch >= 2);
                }
                DelugeAction::FeedPost1Hop { author_idx, post_id, .. } => {
                    assert!(*author_idx < 2_000 && *post_id >= 1);
                }
                DelugeAction::FeedPost2HopFoaf {
                    author_idx,
                    target_foaf_idx,
                    ..
                } => {
                    assert!(*author_idx < 2_000 && *target_foaf_idx < 2_000);
                    assert_ne!(author_idx, target_foaf_idx);
                }
                DelugeAction::SoftBridgeIntro {
                    introducer_idx,
                    peer_a_idx,
                    peer_b_idx,
                    ..
                } => {
                    assert!(*introducer_idx < 2_000 && *peer_a_idx < 2_000 && *peer_b_idx < 2_000);
                    assert_ne!(introducer_idx, peer_a_idx);
                    assert_ne!(peer_a_idx, peer_b_idx);
                    assert_ne!(introducer_idx, peer_b_idx);
                }
                DelugeAction::GatheringCreateAndRsvp {
                    host_idx,
                    attendee_indices,
                    gathering_id,
                    ..
                } => {
                    assert!(*host_idx < 2_000 && *gathering_id >= 1);
                    for &att in attendee_indices {
                        assert!(att < 2_000 && att != *host_idx);
                    }
                }
                DelugeAction::ConstellationJoinOrRevoke {
                    root_idx, limb_idx, ..
                } => {
                    assert!(*root_idx < 2_000 && *limb_idx < 2_000);
                    assert_eq!(
                        topo.peers[*limb_idx].class,
                        HeterogeneousPeerClass::MultiDeviceConstellationLimb
                    );
                    assert_eq!(topo.peers[*limb_idx].constellation_root_idx, *root_idx);
                }
                DelugeAction::OfflineBlackoutCustodyDrop {
                    peer_idx,
                    blackout_ticks,
                    queued_drops,
                    ..
                } => {
                    assert!(*peer_idx < 2_000 && *blackout_ticks >= 25 && *queued_drops >= 1);
                }
                DelugeAction::SneakernetFerryEncounter {
                    ferry_idx,
                    bridge_or_peer_idx,
                    island_id,
                    capsule_count,
                    ..
                } => {
                    assert!(*ferry_idx < 2_000 && *bridge_or_peer_idx < 2_000);
                    assert_eq!(
                        topo.peers[*ferry_idx].class,
                        HeterogeneousPeerClass::AirgappedProximityFerry
                    );
                    assert_eq!(topo.peers[*ferry_idx].airgapped_island, Some(*island_id));
                    assert_eq!(
                        topo.peers[*bridge_or_peer_idx].class,
                        HeterogeneousPeerClass::DualHomedIspSneakernetBridge
                    );
                    assert!(*capsule_count >= 1);
                }
                DelugeAction::PartitionToggle { vlan_a, vlan_b, .. } => {
                    assert_ne!(vlan_a, vlan_b);
                    assert!(act.primary_actor().is_none());
                }
            }
        }
    }

    #[test]
    fn deluge_schedule_2000_peer_exhibits_zipfian_heavy_tail_skew() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let sched = ProgrammaticDelugeSchedule::generate(&topo, DelugeScheduleSpec::default());

        let mut actor_counts = vec![0usize; 2_000];
        let mut total_actor_actions = 0usize;
        for act in &sched.actions {
            if let Some(actor) = act.primary_actor() {
                actor_counts[actor] += 1;
                total_actor_actions += 1;
            }
        }
        actor_counts.sort_unstable_by(|a, b| b.cmp(a));
        // Top 10% (200 peers) must account for > 40% of total activity under s = 1.08 Zipf!
        let top_200_sum: usize = actor_counts.iter().take(200).sum();
        let ratio = (top_200_sum as f64) / (total_actor_actions as f64);
        assert!(
            ratio > 0.40,
            "expected Zipfian top-10% skew > 0.40, got {ratio:.3}"
        );
    }

    #[test]
    fn deluge_schedule_actions_in_tick_range_and_partition_toggles_exact() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let sched = ProgrammaticDelugeSchedule::generate(&topo, DelugeScheduleSpec::default());

        assert!(sched.actions_in_tick_range(500, 499).is_empty());
        let slice = sched.actions_in_tick_range(1_000, 2_500);
        assert!(!slice.is_empty());
        for act in slice {
            assert!((1_000..=2_500).contains(&act.tick()));
        }
        let expected_slice_count = sched
            .actions
            .iter()
            .filter(|a| (1_000..=2_500).contains(&a.tick()))
            .count();
        assert_eq!(slice.len(), expected_slice_count);

        let toggles: Vec<PartitionHealEvent> = sched
            .actions
            .iter()
            .filter_map(|a| match a {
                DelugeAction::PartitionToggle {
                    tick,
                    vlan_a,
                    vlan_b,
                    partitioned,
                } => Some(PartitionHealEvent {
                    tick: *tick,
                    vlan_a: *vlan_a,
                    vlan_b: *vlan_b,
                    partitioned: *partitioned,
                }),
                _ => None,
            })
            .collect();
        assert_eq!(toggles.len(), topo.partition_schedule.len());
    }

    // -----------------------------------------------------------------------
    // 6. Adversarial Multi-Node NAT + Bridge + Firewall Matrix Tests
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn double_port_restricted_cone_peers_traverse_via_public_bridge_only() {
        let router = ChaosNetworkRouter::new(11_111);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_w, real_w) = bind_loopback().await;

        let vnic_a = router
            .attach_node(
                real_a,
                VlanId(110),
                Ipv4Addr::new(127, 0, 110, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 110, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(
                real_b,
                VlanId(111),
                Ipv4Addr::new(127, 0, 111, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 111, 1) },
                false,
            )
            .await
            .expect("attach b");
        let vnic_w = router
            .attach_node(real_w, VlanId(1), Ipv4Addr::new(127, 0, 1, 10), NatMode::None, true)
            .await
            .expect("attach witness");

        // Direct cross-VLAN punch to private vNICs fails for both A->B and B->A.
        sock_a.send_to(b"direct-a-b", vnic_b).await.expect("a->vnic_b");
        sock_b.send_to(b"direct-b-a", vnic_a).await.expect("b->vnic_a");
        let s_drop = wait_for_stat(&router, |s| s.nat_drops >= 2).await;
        assert_eq!(s_drop.nat_drops, 2);

        // Both A and B register with public witness W.
        sock_a.send_to(b"reg-a", vnic_w).await.expect("a->w");
        let (pa, wan_a) = recv_timeout(&sock_w, 1_000).await.expect("w recv a");
        assert_eq!(pa, b"reg-a");

        sock_b.send_to(b"reg-b", vnic_w).await.expect("b->w");
        let (pb, wan_b) = recv_timeout(&sock_w, 1_000).await.expect("w recv b");
        assert_eq!(pb, b"reg-b");

        // Witness W forwards A's envelope to B and B's envelope to A through their open pinholes.
        sock_w.send_to(b"relay-to-b", wan_b).await.expect("w->b");
        let (rb, from_b) = recv_timeout(&sock_b, 1_000).await.expect("b recv relay");
        assert_eq!(rb, b"relay-to-b");
        assert_eq!(from_b, vnic_w);

        sock_w.send_to(b"relay-to-a", wan_a).await.expect("w->a");
        let (ra, from_a) = recv_timeout(&sock_a, 1_000).await.expect("a recv relay");
        assert_eq!(ra, b"relay-to-a");
        assert_eq!(from_a, vnic_w);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ap_isolation_disabled_allows_direct_client_to_client_forwarding() {
        let router = ChaosNetworkRouter::new(12_222);
        let vlan = VlanId(115);
        router.configure_vlan(vlan, VlanConfig { ap_client_isolation: false });

        let (sock_c1, real_c1) = bind_loopback().await;
        let (sock_c2, real_c2) = bind_loopback().await;

        let vnic_c1 = router
            .attach_node(real_c1, vlan, Ipv4Addr::new(127, 0, 115, 1), NatMode::None, false)
            .await
            .expect("attach c1");
        let vnic_c2 = router
            .attach_node(real_c2, vlan, Ipv4Addr::new(127, 0, 115, 2), NatMode::None, false)
            .await
            .expect("attach c2");

        for round in 0u8..5 {
            sock_c1.send_to(&[round; 16], vnic_c2).await.expect("c1->c2");
            let (pkt, from) = recv_timeout(&sock_c2, 1_000).await.expect("c2 recv");
            assert_eq!(pkt, vec![round; 16]);
            assert_eq!(from, vnic_c1);
        }

        let stats = router.stats();
        assert_eq!(stats.packets_forwarded, 5);
        assert_eq!(stats.direct_client_to_client_forwarded, 5);
        assert_eq!(stats.ap_isolation_drops, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_vlan_ignores_default_cross_vlan_impairment_until_explicit_pair_set() {
        let router = ChaosNetworkRouter::new(13_333);
        let vlan_same = VlanId(118);
        let vlan_other = VlanId(119);

        // 100% cross-VLAN drop must NOT affect same-VLAN packets!
        router.set_default_cross_vlan_impairment(LinkImpairment {
            one_way_latency_ms: 0,
            jitter_ms: 0,
            drop_rate_ppm: 1_000_000,
        });

        let (sock_1, real_1) = bind_loopback().await;
        let (sock_2, real_2) = bind_loopback().await;
        let (sock_3, real_3) = bind_loopback().await;

        let _v1 = router
            .attach_node(real_1, vlan_same, Ipv4Addr::new(127, 0, 118, 1), NatMode::None, false)
            .await
            .expect("attach 1");
        let v2 = router
            .attach_node(real_2, vlan_same, Ipv4Addr::new(127, 0, 118, 2), NatMode::None, false)
            .await
            .expect("attach 2");
        let v3 = router
            .attach_node(real_3, vlan_other, Ipv4Addr::new(127, 0, 119, 1), NatMode::None, false)
            .await
            .expect("attach 3");

        // Same-VLAN succeeds cleanly.
        sock_1.send_to(b"intra-vlan-ok", v2).await.expect("1->2");
        let (p2, _) = recv_timeout(&sock_2, 1_000).await.expect("2 recv");
        assert_eq!(p2, b"intra-vlan-ok");

        // Cross-VLAN drops immediately.
        sock_1.send_to(b"cross-vlan-drop", v3).await.expect("1->3");
        let s1 = wait_for_stat(&router, |s| s.wan_loss_drops >= 1).await;
        assert_eq!(s1.wan_loss_drops, 1);
        assert!(recv_timeout(&sock_3, 80).await.is_none());

        // Explicitly impairing (vlan_same, vlan_same) drops intra-VLAN too.
        router.set_link_impairment(
            vlan_same,
            vlan_same,
            LinkImpairment { one_way_latency_ms: 0, jitter_ms: 0, drop_rate_ppm: 1_000_000 },
        );
        sock_1.send_to(b"intra-vlan-now-dropped", v2).await.expect("1->2 drop");
        let s2 = wait_for_stat(&router, |s| s.wan_loss_drops >= 2).await;
        assert_eq!(s2.wan_loss_drops, 2);
        assert!(recv_timeout(&sock_2, 80).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn roam_node_unknown_address_returns_error_and_repeated_roams_preserve_bus() {
        let router = ChaosNetworkRouter::new(14_444);
        let unknown = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 59_999);
        assert!(
            router
                .roam_node(unknown, VlanId(200), Ipv4Addr::new(127, 0, 200, 1), NatMode::None)
                .await
                .is_err()
        );

        let (sock, real) = bind_loopback().await;
        let v1 = router
            .attach_node(real, VlanId(201), Ipv4Addr::new(127, 0, 201, 1), NatMode::None, false)
            .await
            .expect("attach");
        assert!(router.vlan_lan_bus(VlanId(201)).members_snapshot().contains(&v1));

        let v2 = router
            .roam_node(real, VlanId(202), Ipv4Addr::new(127, 0, 202, 1), NatMode::None)
            .await
            .expect("roam 1");
        assert!(!router.vlan_lan_bus(VlanId(201)).members_snapshot().contains(&v1));
        assert!(router.vlan_lan_bus(VlanId(202)).members_snapshot().contains(&v2));

        let v3 = router
            .roam_node(
                real,
                VlanId(203),
                Ipv4Addr::new(127, 0, 203, 1),
                NatMode::RestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 203, 1) },
            )
            .await
            .expect("roam 2");
        assert!(!router.vlan_lan_bus(VlanId(202)).members_snapshot().contains(&v2));
        assert!(router.vlan_lan_bus(VlanId(203)).members_snapshot().contains(&v3));
        drop(sock);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restricted_cone_maintains_endpoint_independent_wan_port_across_destinations() {
        let router = ChaosNetworkRouter::new(15_555);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let _va = router
            .attach_node(
                real_a,
                VlanId(210),
                Ipv4Addr::new(127, 0, 210, 1),
                NatMode::RestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 210, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vb = router
            .attach_node(real_b, VlanId(211), Ipv4Addr::new(127, 0, 211, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let vc = router
            .attach_node(real_c, VlanId(212), Ipv4Addr::new(127, 0, 212, 1), NatMode::None, false)
            .await
            .expect("attach c");

        sock_a.send_to(b"eim-b", vb).await.expect("a->b");
        let (_, wan_seen_by_b) = recv_timeout(&sock_b, 1_000).await.expect("b recv");

        sock_a.send_to(b"eim-c", vc).await.expect("a->c");
        let (_, wan_seen_by_c) = recv_timeout(&sock_c, 1_000).await.expect("c recv");

        // Endpoint-Independent Mapping: RestrictedCone reuses the exact same WAN socket!
        assert_eq!(wan_seen_by_b, wan_seen_by_c);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn port_restricted_cone_maintains_endpoint_independent_wan_port_across_destinations() {
        let router = ChaosNetworkRouter::new(16_666);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let _va = router
            .attach_node(
                real_a,
                VlanId(220),
                Ipv4Addr::new(127, 0, 220, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 220, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vb = router
            .attach_node(real_b, VlanId(221), Ipv4Addr::new(127, 0, 221, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let vc = router
            .attach_node(real_c, VlanId(222), Ipv4Addr::new(127, 0, 222, 1), NatMode::None, false)
            .await
            .expect("attach c");

        sock_a.send_to(b"prc-eim-b", vb).await.expect("a->b");
        let (_, wan_b) = recv_timeout(&sock_b, 1_000).await.expect("b recv");

        sock_a.send_to(b"prc-eim-c", vc).await.expect("a->c");
        let (_, wan_c) = recv_timeout(&sock_c, 1_000).await.expect("c recv");

        assert_eq!(wan_b, wan_c);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_cone_maintains_endpoint_independent_wan_port_across_destinations() {
        let router = ChaosNetworkRouter::new(17_777);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let _va = router
            .attach_node(
                real_a,
                VlanId(230),
                Ipv4Addr::new(127, 0, 230, 1),
                NatMode::FullCone { wan_ip: Ipv4Addr::new(127, 1, 230, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vb = router
            .attach_node(real_b, VlanId(231), Ipv4Addr::new(127, 0, 231, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let vc = router
            .attach_node(real_c, VlanId(232), Ipv4Addr::new(127, 0, 232, 1), NatMode::None, false)
            .await
            .expect("attach c");

        sock_a.send_to(b"fc-eim-b", vb).await.expect("a->b");
        let (_, wan_b) = recv_timeout(&sock_b, 1_000).await.expect("b recv");

        sock_a.send_to(b"fc-eim-c", vc).await.expect("a->c");
        let (_, wan_c) = recv_timeout(&sock_c, 1_000).await.expect("c recv");

        assert_eq!(wan_b, wan_c);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn combined_symmetric_cgnat_ap_isolation_and_stateful_diode_traversal() {
        let router = ChaosNetworkRouter::new(18_888);
        let v_cell = VlanId(240);
        let v_relay = VlanId(241);
        router.configure_vlan(v_cell, VlanConfig { ap_client_isolation: true });
        router.set_firewall_rule(v_cell, v_relay, FirewallPolicy::Allow);
        router.set_firewall_rule(v_relay, v_cell, FirewallPolicy::StatefulDropUnsolicited);

        let (sock_cell1, real_cell1) = bind_loopback().await;
        let (_sock_cell2, real_cell2) = bind_loopback().await;
        let (sock_relay, real_relay) = bind_loopback().await;

        let _v_c1 = router
            .attach_node(
                real_cell1,
                v_cell,
                Ipv4Addr::new(127, 0, 240, 1),
                NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 240, 1) },
                false,
            )
            .await
            .expect("attach cell1");
        let v_c2 = router
            .attach_node(
                real_cell2,
                v_cell,
                Ipv4Addr::new(127, 0, 240, 2),
                NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 240, 2) },
                false,
            )
            .await
            .expect("attach cell2");
        let v_rel = router
            .attach_node(real_relay, v_relay, Ipv4Addr::new(127, 0, 241, 1), NatMode::None, true)
            .await
            .expect("attach relay");

        // Intra-VLAN direct packet blocked by AP client isolation.
        sock_cell1.send_to(b"ap-blocked", v_c2).await.expect("c1->c2");
        let s1 = wait_for_stat(&router, |s| s.ap_isolation_drops >= 1).await;
        assert_eq!(s1.ap_isolation_drops, 1);

        // Outbound cell1 -> relay punches both SymmetricCgnat AND StatefulDropUnsolicited diode.
        sock_cell1.send_to(b"cell1-up", v_rel).await.expect("c1->rel");
        let (p_up, wan_c1) = recv_timeout(&sock_relay, 1_000).await.expect("relay recv");
        assert_eq!(p_up, b"cell1-up");

        for seq in 0u8..4 {
            sock_relay.send_to(&[seq; 12], wan_c1).await.expect("rel->c1");
            let (p_down, _) = recv_timeout(&sock_cell1, 1_000).await.expect("c1 recv");
            assert_eq!(p_down, vec![seq; 12]);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_length_udp_datagram_is_ignored_without_crashing_proxy() {
        let router = ChaosNetworkRouter::new(19_999);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let _va = router
            .attach_node(real_a, VlanId(250), Ipv4Addr::new(127, 0, 250, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vb = router
            .attach_node(real_b, VlanId(250), Ipv4Addr::new(127, 0, 250, 2), NatMode::None, false)
            .await
            .expect("attach b");

        sock_a.send_to(&[], vb).await.expect("empty dgram");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(router.stats().packets_forwarded, 0);

        sock_a.send_to(b"after-empty", vb).await.expect("non-empty dgram");
        let (pkt, _) = recv_timeout(&sock_b, 1_000).await.expect("b recv");
        assert_eq!(pkt, b"after-empty");
        assert_eq!(router.stats().packets_forwarded, 1);
    }

    // -----------------------------------------------------------------------
    // 7. Parametric Heterogeneous Topology Sweeps (N = 1..2000)
    // -----------------------------------------------------------------------

    #[test]
    fn parametric_topology_sweep_preserves_graph_invariants_across_scales() {
        for &n in &[1usize, 2, 3, 7, 16, 50, 128, 300, 750] {
            let topo = HeterogeneousTopologySpec {
                peer_count: n,
                ws_community_count: 8,
                airgapped_island_count: 3,
                ..Default::default()
            }
            .build();
            assert_eq!(topo.peers.len(), n);
            assert_eq!(topo.adjacency.len(), n);

            let ips: HashSet<Ipv4Addr> = topo.peers.iter().map(|p| p.virtual_ip).collect();
            assert_eq!(ips.len(), n);

            for e in &topo.edges {
                assert!(e.a < e.b && e.b < n);
                assert!(topo.adjacency[e.a].contains(&e.b));
                assert!(topo.adjacency[e.b].contains(&e.a));
            }
            for (idx, adj) in topo.adjacency.iter().enumerate() {
                assert!(!adj.contains(&idx), "self-loop found at {idx} for N={n}");
            }
            if n >= 2 {
                assert_eq!(
                    topo.connected_components().len(),
                    1,
                    "expected single connected component for N={n}"
                );
                assert!(topo.min_degree() >= 1);
            }
            for p in &topo.peers {
                assert!(p.constellation_root_idx < n);
            }
        }
    }

    #[test]
    fn scale_free_ba_hub_concentration_grows_with_ba_edges_per_new_peer() {
        let sparse = HeterogeneousTopologySpec {
            peer_count: 600,
            ba_edges_per_new_peer: 1,
            ws_half_ring_k: 1,
            ..Default::default()
        }
        .build();
        let dense = HeterogeneousTopologySpec {
            peer_count: 600,
            ba_edges_per_new_peer: 5,
            ws_half_ring_k: 1,
            ..Default::default()
        }
        .build();

        assert!(dense.mean_degree() > sparse.mean_degree());
        assert!(
            dense.edge_count_by_layer(TopologyEdgeLayer::ScaleFreeHub)
                > sparse.edge_count_by_layer(TopologyEdgeLayer::ScaleFreeHub)
        );

        // Verify power-law concentration: top 5% (30 peers) hold far more degree than bottom 50% (300 peers).
        let mut degrees: Vec<usize> = (0..600).map(|i| dense.degree(i)).collect();
        degrees.sort_unstable();
        let bottom_half_avg = degrees.iter().take(300).sum::<usize>() as f64 / 300.0;
        let top_5pct_avg = degrees.iter().rev().take(30).sum::<usize>() as f64 / 30.0;
        assert!(
            top_5pct_avg > bottom_half_avg * 3.0,
            "expected heavy-tailed degree gap: top5%={top_5pct_avg:.2} vs bottom50%={bottom_half_avg:.2}"
        );
    }

    #[test]
    fn watts_strogatz_clustering_stays_intra_community_and_respects_rewiring() {
        let no_rewire = HeterogeneousTopologySpec {
            peer_count: 400,
            ws_community_count: 8,
            ws_half_ring_k: 3,
            ws_rewire_ppm: 0,
            ..Default::default()
        }
        .build();
        let high_rewire = HeterogeneousTopologySpec {
            peer_count: 400,
            ws_community_count: 8,
            ws_half_ring_k: 3,
            ws_rewire_ppm: 900_000,
            ..Default::default()
        }
        .build();

        // Both keep every SmallWorldCluster edge strictly within the same community.
        for topo in [&no_rewire, &high_rewire] {
            for e in &topo.edges {
                if e.layer == TopologyEdgeLayer::SmallWorldCluster {
                    assert_eq!(topo.peers[e.a].community_id, topo.peers[e.b].community_id);
                }
            }
        }
        assert_ne!(no_rewire.edges, high_rewire.edges);
    }

    #[test]
    fn articulation_bridges_scale_across_communities_and_bridge_count() {
        let t_one = HeterogeneousTopologySpec {
            peer_count: 500,
            ws_community_count: 10,
            articulation_bridges_per_boundary: 1,
            ba_edges_per_new_peer: 1,
            ..Default::default()
        }
        .build();
        let t_four = HeterogeneousTopologySpec {
            peer_count: 500,
            ws_community_count: 10,
            articulation_bridges_per_boundary: 4,
            ba_edges_per_new_peer: 1,
            ..Default::default()
        }
        .build();

        let b1 = t_one.edge_count_by_layer(TopologyEdgeLayer::ArticulationBridge);
        let b4 = t_four.edge_count_by_layer(TopologyEdgeLayer::ArticulationBridge);
        assert!(b1 >= 10);
        assert!(b4 > b1);

        for e in &t_four.edges {
            if e.layer == TopologyEdgeLayer::ArticulationBridge {
                assert_ne!(t_four.peers[e.a].community_id, t_four.peers[e.b].community_id);
            }
        }
    }

    #[test]
    fn multi_island_sneakernet_topology_isolates_all_airgap_vlans_strictly() {
        for &island_count in &[1usize, 2, 4, 8] {
            let topo = HeterogeneousTopologySpec {
                peer_count: 400,
                airgapped_island_count: island_count,
                ..Default::default()
            }
            .build();
            assert_eq!(topo.airgapped_islands.len(), island_count);

            let island_vlans: HashSet<VlanId> = topo
                .ferry_peers
                .iter()
                .map(|&idx| topo.peers[idx].vlan)
                .collect();
            assert_eq!(island_vlans.len(), island_count);
            for v in &island_vlans {
                assert!(v.0 >= 500);
            }

            // Every firewall rule touching an airgap VLAN across distinct VLANs MUST be DropAll.
            for rule in &topo.firewall_rules {
                if rule.src_vlan.0 >= 500 || rule.dst_vlan.0 >= 500 {
                    assert_eq!(rule.policy, FirewallPolicy::DropAll);
                }
            }

            // Each island must have at least one ProximityL2 bridge edge to a DualHomedIspSneakernetBridge.
            for (isl_idx, members) in topo.airgapped_islands.iter().enumerate() {
                let has_bridge_link = topo.edges.iter().any(|e| {
                    e.layer == TopologyEdgeLayer::ProximityL2
                        && ((members.contains(&e.a)
                            && topo.peers[e.b].class
                                == HeterogeneousPeerClass::DualHomedIspSneakernetBridge)
                            || (members.contains(&e.b)
                                && topo.peers[e.a].class
                                    == HeterogeneousPeerClass::DualHomedIspSneakernetBridge))
                });
                assert!(
                    has_bridge_link,
                    "island {isl_idx} (islands={island_count}) lacks sneakernet bridge link"
                );
            }
        }
    }

    #[test]
    fn asymmetric_firewall_diode_rules_are_strictly_unidirectional() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let mut rule_lookup: BTreeMap<(VlanId, VlanId), FirewallPolicy> = BTreeMap::new();
        for r in &topo.firewall_rules {
            rule_lookup.insert((r.src_vlan, r.dst_vlan), r.policy);
        }

        let mut diode_pairs = 0usize;
        for (&(va, vb), &pol) in &rule_lookup {
            if pol == FirewallPolicy::StatefulDropUnsolicited {
                diode_pairs += 1;
                assert!(va < vb);
                assert_eq!(rule_lookup.get(&(vb, va)), Some(&FirewallPolicy::Allow));
            }
        }
        assert!(diode_pairs > 0);

        for e in &topo.edges {
            let va = topo.peers[e.a].vlan;
            let vb = topo.peers[e.b].vlan;
            let expected_diode = rule_lookup.get(&(va, vb))
                == Some(&FirewallPolicy::StatefulDropUnsolicited)
                || rule_lookup.get(&(vb, va)) == Some(&FirewallPolicy::StatefulDropUnsolicited);
            assert_eq!(e.is_asymmetric_diode, expected_diode);
        }
    }

    #[test]
    fn partition_schedule_edge_cases_for_zero_windows_and_short_horizons() {
        let no_part = HeterogeneousTopologySpec {
            peer_count: 100,
            partition_window_count: 0,
            ..Default::default()
        }
        .build();
        assert!(no_part.partition_schedule.is_empty());

        let short_horizon = HeterogeneousTopologySpec {
            peer_count: 100,
            partition_window_count: 4,
            duration_ticks: 10,
            ..Default::default()
        }
        .build();
        assert!(short_horizon.partition_schedule.is_empty());

        let single_comm = HeterogeneousTopologySpec {
            peer_count: 100,
            ws_community_count: 1,
            partition_window_count: 4,
            ..Default::default()
        }
        .build();
        assert!(single_comm.partition_schedule.is_empty());

        let many_windows = HeterogeneousTopologySpec {
            peer_count: 200,
            ws_community_count: 8,
            partition_window_count: 12,
            duration_ticks: 24_000,
            ..Default::default()
        }
        .build();
        assert_eq!(many_windows.partition_schedule.len(), 24);
        for ev in &many_windows.partition_schedule {
            assert!(ev.tick < 24_000);
            assert_ne!(ev.vlan_a, ev.vlan_b);
        }
    }

    // -----------------------------------------------------------------------
    // 8. Parametric Deluge Workload Sweeps (Zipfian, Bursts & Edge Cases)
    // -----------------------------------------------------------------------

    #[test]
    fn deluge_zipfian_cdf_invariants_and_exponent_concentration_monotonicity() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 400,
            ws_community_count: 8,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();

        let flat = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 6_000,
                zipf_exponent: 0.25,
                burst_probability_ppm: 0,
                ..Default::default()
            },
        );
        let skewed = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 6_000,
                zipf_exponent: 1.55,
                burst_probability_ppm: 0,
                ..Default::default()
            },
        );

        for sched in [&flat, &skewed] {
            assert_eq!(sched.zipf_weights_cdf.len(), 400);
            assert_eq!(sched.zipf_rank_to_peer.len(), 400);
            let perm_set: HashSet<usize> = sched.zipf_rank_to_peer.iter().copied().collect();
            assert_eq!(perm_set.len(), 400);
            for w in sched.zipf_weights_cdf.windows(2) {
                assert!(w[0] < w[1]);
            }
            assert!((sched.zipf_weights_cdf[399] - 1.0).abs() < 1e-12);
        }

        let top_20_share = |sched: &ProgrammaticDelugeSchedule| -> f64 {
            let mut counts = vec![0usize; 400];
            let mut tot = 0usize;
            for a in &sched.actions {
                if let Some(p) = a.primary_actor() {
                    counts[p] += 1;
                    tot += 1;
                }
            }
            counts.sort_unstable_by(|a, b| b.cmp(a));
            (counts.iter().take(20).sum::<usize>() as f64) / (tot as f64)
        };

        assert!(top_20_share(&skewed) > top_20_share(&flat) + 0.20);
    }

    #[test]
    fn deluge_burst_probability_controls_temporal_clustering() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 200,
            ws_community_count: 4,
            airgapped_island_count: 2,
            partition_window_count: 0,
            ..Default::default()
        }
        .build();

        let unbursted = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 4_000,
                duration_ticks: 100_000,
                burst_probability_ppm: 0,
                ..Default::default()
            },
        );
        let bursted = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 4_000,
                duration_ticks: 100_000,
                burst_probability_ppm: 900_000,
                ..Default::default()
            },
        );

        let count_adj_small_gaps = |sched: &ProgrammaticDelugeSchedule| -> usize {
            sched
                .actions
                .windows(2)
                .filter(|w| w[1].tick().saturating_sub(w[0].tick()) <= 1)
                .count()
        };
        assert!(count_adj_small_gaps(&bursted) > count_adj_small_gaps(&unbursted) + 500);
    }

    #[test]
    fn deluge_schedule_handles_tiny_topologies_n1_n2_n3_without_panics_or_oob() {
        for &n in &[1usize, 2, 3, 7, 25] {
            let topo = HeterogeneousTopologySpec {
                peer_count: n,
                ws_community_count: 2,
                airgapped_island_count: 1,
                ..Default::default()
            }
            .build();
            let sched = ProgrammaticDelugeSchedule::generate(
                &topo,
                DelugeScheduleSpec {
                    total_actions: 200,
                    duration_ticks: 500,
                    ..Default::default()
                },
            );
            assert_eq!(
                sched.actions.len(),
                200 + topo.partition_schedule.len()
            );
            for act in &sched.actions {
                assert!(act.tick() < 500);
                if let Some(actor) = act.primary_actor() {
                    assert!(actor < n);
                }
                match act {
                    DelugeAction::PairDm { sender_idx, recipient_idx, .. } => {
                        assert!(*sender_idx < n && *recipient_idx < n);
                        if n >= 2 {
                            assert_ne!(sender_idx, recipient_idx);
                        }
                    }
                    DelugeAction::SoftBridgeIntro {
                        introducer_idx,
                        peer_a_idx,
                        peer_b_idx,
                        ..
                    } => {
                        assert!(*introducer_idx < n && *peer_a_idx < n && *peer_b_idx < n);
                        if n >= 3 {
                            assert_ne!(introducer_idx, peer_a_idx);
                            assert_ne!(peer_a_idx, peer_b_idx);
                            assert_ne!(introducer_idx, peer_b_idx);
                        }
                    }
                    DelugeAction::GatheringCreateAndRsvp {
                        host_idx,
                        attendee_indices,
                        ..
                    } => {
                        assert!(*host_idx < n);
                        for &att in attendee_indices {
                            assert!(att < n && att != *host_idx);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn deluge_actions_in_tick_range_partitions_entire_horizon_exactly() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 150,
            ws_community_count: 4,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();
        let sched = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 2_500,
                duration_ticks: 5_000,
                ..Default::default()
            },
        );

        let mut covered = 0usize;
        for bucket in 0..10u64 {
            let start = bucket * 500;
            let end = start + 499;
            let slice = sched.actions_in_tick_range(start, end);
            for act in slice {
                assert!(act.tick() >= start && act.tick() <= end);
            }
            covered += slice.len();
        }
        assert_eq!(covered, sched.actions.len());
    }

    #[test]
    fn deluge_action_accessors_and_sample_zipf_peer_work_for_every_variant() {
        let samples = [
            DelugeAction::PairDm { tick: 1, sender_idx: 2, recipient_idx: 3, payload_bytes: 64 },
            DelugeAction::GroupRatchetMsg { tick: 2, sender_idx: 4, group_id: 1, payload_bytes: 96 },
            DelugeAction::GroupEpochRotate { tick: 3, initiator_idx: 5, group_id: 1, new_epoch: 2 },
            DelugeAction::FeedPost1Hop { tick: 4, author_idx: 6, post_id: 10, payload_bytes: 128 },
            DelugeAction::FeedPost2HopFoaf {
                tick: 5, author_idx: 7, post_id: 11, target_foaf_idx: 8, payload_bytes: 128,
            },
            DelugeAction::SoftBridgeIntro {
                tick: 6, introducer_idx: 9, peer_a_idx: 10, peer_b_idx: 11,
            },
            DelugeAction::GatheringCreateAndRsvp {
                tick: 7, host_idx: 12, attendee_indices: vec![13, 14], gathering_id: 99,
            },
            DelugeAction::ConstellationJoinOrRevoke {
                tick: 8, root_idx: 15, limb_idx: 16, is_revoke: true,
            },
            DelugeAction::OfflineBlackoutCustodyDrop {
                tick: 9, peer_idx: 17, blackout_ticks: 30, queued_drops: 4,
            },
            DelugeAction::SneakernetFerryEncounter {
                tick: 10, ferry_idx: 18, bridge_or_peer_idx: 19, island_id: 1, capsule_count: 3,
            },
            DelugeAction::PartitionToggle {
                tick: 11, vlan_a: VlanId(100), vlan_b: VlanId(101), partitioned: true,
            },
        ];

        let mut kinds = HashSet::new();
        for (idx, act) in samples.iter().enumerate() {
            assert_eq!(act.tick(), (idx + 1) as u64);
            assert!(kinds.insert(act.kind_name()));
            if idx == 10 {
                assert_eq!(act.primary_actor(), None);
            } else {
                assert!(act.primary_actor().is_some());
            }
        }
        assert_eq!(kinds.len(), 11);

        let topo = HeterogeneousTopologySpec {
            peer_count: 50,
            ws_community_count: 2,
            airgapped_island_count: 1,
            ..Default::default()
        }
        .build();
        let sched = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec { total_actions: 100, ..Default::default() },
        );
        let mut rng = SplitMix64::new(777);
        for _ in 0..200 {
            assert!(sched.sample_zipf_peer(&mut rng) < 50);
        }
    }

    // -----------------------------------------------------------------------
    // 9. Extended Live UDP Mesh Stress & Topology-to-ChaosRouter Integration
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn heterogeneous_topology_can_instantiate_and_route_live_udp_slice() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 24,
            ws_community_count: 3,
            airgapped_island_count: 1,
            ..Default::default()
        }
        .build();
        let router = ChaosNetworkRouter::new(98_765);
        topo.apply_to_chaos_router(&router);

        // Bind 4 representative live peers from the topology (Witness, Mobile, Cellular, Ferry)
        // using distinct loopback virtual IPs in 127.0.251.x / 127.1.251.x.
        let (sock_wit, real_wit) = bind_loopback().await;
        let (sock_mob, real_mob) = bind_loopback().await;
        let (sock_cel, real_cel) = bind_loopback().await;
        let (sock_fer, real_fer) = bind_loopback().await;

        let wit_vlan = topo
            .peers
            .iter()
            .find(|p| p.class == HeterogeneousPeerClass::HighUptimePublicWitness)
            .unwrap()
            .vlan;
        let mob_vlan = topo
            .peers
            .iter()
            .find(|p| p.class == HeterogeneousPeerClass::SovereignMobileBatteryGated)
            .unwrap()
            .vlan;
        let cel_vlan = topo
            .peers
            .iter()
            .find(|p| p.class == HeterogeneousPeerClass::SymmetricCgnatCellular)
            .unwrap()
            .vlan;
        let fer_vlan = topo
            .peers
            .iter()
            .find(|p| p.class == HeterogeneousPeerClass::AirgappedProximityFerry)
            .unwrap()
            .vlan;

        let v_wit = router
            .attach_node(real_wit, wit_vlan, Ipv4Addr::new(127, 0, 251, 1), NatMode::None, true)
            .await
            .expect("attach wit");
        let _v_mob = router
            .attach_node(
                real_mob,
                mob_vlan,
                Ipv4Addr::new(127, 0, 251, 2),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 251, 2) },
                false,
            )
            .await
            .expect("attach mob");
        let _v_cel = router
            .attach_node(
                real_cel,
                cel_vlan,
                Ipv4Addr::new(127, 0, 251, 3),
                NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 251, 3) },
                false,
            )
            .await
            .expect("attach cel");
        let _v_fer = router
            .attach_node(real_fer, fer_vlan, Ipv4Addr::new(127, 0, 251, 4), NatMode::None, false)
            .await
            .expect("attach fer");

        // Airgapped ferry cannot reach WAN witness over L3 UDP due to DropAll firewall rule.
        sock_fer.send_to(b"ferry-l3-blocked", v_wit).await.expect("fer->wit");
        let s_fw = wait_for_stat(&router, |s| s.firewall_drops >= 1).await;
        assert_eq!(s_fw.firewall_drops, 1);

        // Mobile & Cellular peers behind NAT reach witness and receive replies (subject to link loss <= 5%).
        let mut mob_ok = false;
        for attempt in 0..8 {
            let msg = format!("mob-probe-{attempt}");
            sock_mob.send_to(msg.as_bytes(), v_wit).await.expect("mob->wit");
            if let Some((pkt, wan_mob)) = recv_timeout(&sock_wit, 400).await {
                assert_eq!(pkt, msg.as_bytes());
                sock_wit.send_to(b"wit-ack-mob", wan_mob).await.expect("wit->mob");
                if let Some((ack, _)) = recv_timeout(&sock_mob, 400).await {
                    assert_eq!(ack, b"wit-ack-mob");
                    mob_ok = true;
                    break;
                }
            }
        }
        assert!(mob_ok, "mobile NAT peer must reach witness within retry budget");

        let mut cel_ok = false;
        for attempt in 0..8 {
            let msg = format!("cel-probe-{attempt}");
            sock_cel.send_to(msg.as_bytes(), v_wit).await.expect("cel->wit");
            if let Some((pkt, wan_cel)) = recv_timeout(&sock_wit, 400).await {
                assert_eq!(pkt, msg.as_bytes());
                sock_wit.send_to(b"wit-ack-cel", wan_cel).await.expect("wit->cel");
                if let Some((ack, _)) = recv_timeout(&sock_cel, 400).await {
                    assert_eq!(ack, b"wit-ack-cel");
                    cel_ok = true;
                    break;
                }
            }
        }
        assert!(cel_ok, "cellular SymmetricCgnat peer must reach witness within retry budget");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dynamic_partition_and_heal_toggles_halt_and_restore_udp_delivery() {
        let router = ChaosNetworkRouter::new(21_212);
        let v_a = VlanId(252);
        let v_b = VlanId(253);

        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let vnic_a = router
            .attach_node(real_a, v_a, Ipv4Addr::new(127, 0, 252, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, v_b, Ipv4Addr::new(127, 0, 253, 1), NatMode::None, false)
            .await
            .expect("attach b");

        // Baseline: Allow.
        sock_a.send_to(b"before-part", vnic_b).await.expect("a->b");
        assert_eq!(recv_timeout(&sock_b, 1_000).await.unwrap().0, b"before-part");

        // Partition: DropAll.
        router.set_firewall_rule(v_a, v_b, FirewallPolicy::DropAll);
        router.set_firewall_rule(v_b, v_a, FirewallPolicy::DropAll);
        sock_a.send_to(b"during-part", vnic_b).await.expect("a->b drop");
        let s = wait_for_stat(&router, |s| s.firewall_drops >= 1).await;
        assert_eq!(s.firewall_drops, 1);
        assert!(recv_timeout(&sock_b, 80).await.is_none());

        // Heal: Allow.
        router.set_firewall_rule(v_a, v_b, FirewallPolicy::Allow);
        router.set_firewall_rule(v_b, v_a, FirewallPolicy::Allow);
        sock_b.send_to(b"after-heal", vnic_a).await.expect("b->a");
        assert_eq!(recv_timeout(&sock_a, 1_000).await.unwrap().0, b"after-heal");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn link_impairment_jitter_reorders_or_delays_burst_without_packet_loss() {
        let router = ChaosNetworkRouter::new(31_313);
        let v_a = VlanId(254);
        let v_b = VlanId(255);
        router.set_link_impairment(
            v_a,
            v_b,
            LinkImpairment { one_way_latency_ms: 20, jitter_ms: 15, drop_rate_ppm: 0 },
        );

        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let _va = router
            .attach_node(real_a, v_a, Ipv4Addr::new(127, 0, 254, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vb = router
            .attach_node(real_b, v_b, Ipv4Addr::new(127, 0, 255, 1), NatMode::None, false)
            .await
            .expect("attach b");

        for i in 0u8..12 {
            sock_a.send_to(&[i; 4], vb).await.expect("send burst");
        }
        let mut received = HashSet::new();
        for _ in 0..12 {
            let (pkt, _) = recv_timeout(&sock_b, 1_500).await.expect("recv jittered");
            received.insert(pkt[0]);
        }
        assert_eq!(received.len(), 12);
        assert_eq!(router.stats().wan_loss_drops, 0);
        assert_eq!(router.stats().packets_forwarded, 12);
    }

    // -----------------------------------------------------------------------
    // 10. Deep Protocol, NAT Reuse, Firewall Flow Isolation & Graph Diameter
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn symmetric_cgnat_reuses_same_wan_port_for_repeated_sends_to_same_destination() {
        let router = ChaosNetworkRouter::new(41_414);
        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;

        let _va = router
            .attach_node(
                real_a,
                VlanId(150),
                Ipv4Addr::new(127, 0, 150, 1),
                NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 150, 1) },
                false,
            )
            .await
            .expect("attach a");
        let vb = router
            .attach_node(real_b, VlanId(151), Ipv4Addr::new(127, 0, 151, 1), NatMode::None, false)
            .await
            .expect("attach b");

        let mut observed_wan_ports = HashSet::new();
        for seq in 0u8..8 {
            sock_a.send_to(&[seq; 10], vb).await.expect("a->b");
            let (pkt, from) = recv_timeout(&sock_b, 1_000).await.expect("b recv");
            assert_eq!(pkt, vec![seq; 10]);
            observed_wan_ports.insert(from);
        }
        assert_eq!(
            observed_wan_ports.len(),
            1,
            "SymmetricCgnat must reuse existing destination binding"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stateful_diode_pinhole_is_flow_scoped_and_does_not_leak_to_third_peer() {
        let router = ChaosNetworkRouter::new(42_424);
        let v_in = VlanId(152);
        let v_out = VlanId(153);
        router.set_firewall_rule(v_in, v_out, FirewallPolicy::Allow);
        router.set_firewall_rule(v_out, v_in, FirewallPolicy::StatefulDropUnsolicited);

        let (sock_a, real_a) = bind_loopback().await;
        let (sock_b, real_b) = bind_loopback().await;
        let (sock_c, real_c) = bind_loopback().await;

        let vnic_a = router
            .attach_node(real_a, v_in, Ipv4Addr::new(127, 0, 152, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vnic_b = router
            .attach_node(real_b, v_out, Ipv4Addr::new(127, 0, 153, 1), NatMode::None, false)
            .await
            .expect("attach b");
        let _vnic_c = router
            .attach_node(real_c, v_out, Ipv4Addr::new(127, 0, 153, 2), NatMode::None, false)
            .await
            .expect("attach c");

        // A opens stateful pinhole strictly to B.
        sock_a.send_to(b"open-for-b", vnic_b).await.expect("a->b");
        let (pb, _) = recv_timeout(&sock_b, 1_000).await.expect("b recv");
        assert_eq!(pb, b"open-for-b");

        // C (same VLAN as B, different IP) has NO pinhole to A -> MUST be dropped!
        sock_c.send_to(b"c-piggyback-fail", vnic_a).await.expect("c->a");
        let s1 = wait_for_stat(&router, |s| s.firewall_drops >= 1).await;
        assert_eq!(s1.firewall_drops, 1);
        assert!(recv_timeout(&sock_a, 80).await.is_none());

        // B's reply through the opened flow pinhole succeeds.
        sock_b.send_to(b"b-valid-reply", vnic_a).await.expect("b->a");
        let (pa, _) = recv_timeout(&sock_a, 1_000).await.expect("a recv");
        assert_eq!(pa, b"b-valid-reply");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vlan_lan_bus_tracks_disjoint_vlan_memberships_and_router_drop_aborts_tasks() {
        let router = ChaosNetworkRouter::new(43_434);
        let v1 = VlanId(160);
        let v2 = VlanId(161);

        let (s1, r1) = bind_loopback().await;
        let (s2, r2) = bind_loopback().await;
        let (s3, r3) = bind_loopback().await;
        let (s4, r4) = bind_loopback().await;

        let vn1 = router
            .attach_node(r1, v1, Ipv4Addr::new(127, 0, 160, 1), NatMode::None, false)
            .await
            .expect("attach 1");
        let vn2 = router
            .attach_node(r2, v1, Ipv4Addr::new(127, 0, 160, 2), NatMode::None, false)
            .await
            .expect("attach 2");
        let vn3 = router
            .attach_node(r3, v2, Ipv4Addr::new(127, 0, 161, 1), NatMode::None, false)
            .await
            .expect("attach 3");
        let vn4 = router
            .attach_node(r4, v2, Ipv4Addr::new(127, 0, 161, 2), NatMode::None, false)
            .await
            .expect("attach 4");

        let bus1: HashSet<SocketAddr> = router.vlan_lan_bus(v1).members_snapshot().into_iter().collect();
        let bus2: HashSet<SocketAddr> = router.vlan_lan_bus(v2).members_snapshot().into_iter().collect();
        assert_eq!(bus1.len(), 2);
        assert_eq!(bus2.len(), 2);
        assert!(bus1.contains(&vn1) && bus1.contains(&vn2));
        assert!(bus2.contains(&vn3) && bus2.contains(&vn4));
        assert!(bus1.is_disjoint(&bus2));

        // Dropping router cleanly aborts background proxy tasks without panicking.
        drop(router);
        drop((s1, s2, s3, s4));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bidirectional_20_packet_echo_across_all_nat_modes() {
        let modes = [
            NatMode::None,
            NatMode::FullCone { wan_ip: Ipv4Addr::new(127, 1, 170, 1) },
            NatMode::RestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 170, 2) },
            NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 170, 3) },
            NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 170, 4) },
        ];

        for (idx, &mode) in modes.iter().enumerate() {
            let router = ChaosNetworkRouter::new(44_000 + idx as u64);
            let (sock_cli, real_cli) = bind_loopback().await;
            let (sock_srv, real_srv) = bind_loopback().await;

            let _vc = router
                .attach_node(
                    real_cli,
                    VlanId(170 + idx as u16),
                    Ipv4Addr::new(127, 0, 170, (idx + 1) as u8),
                    mode,
                    false,
                )
                .await
                .expect("attach cli");
            let vs = router
                .attach_node(
                    real_srv,
                    VlanId(180 + idx as u16),
                    Ipv4Addr::new(127, 0, 180, (idx + 1) as u8),
                    NatMode::None,
                    true,
                )
                .await
                .expect("attach srv");

            for seq in 0u8..10 {
                let mut payload = vec![idx as u8, seq];
                payload.extend_from_slice(b"-echo-test");
                sock_cli.send_to(&payload, vs).await.expect("cli->srv");
                let (got_srv, from_cli) = recv_timeout(&sock_srv, 1_000).await.expect("srv recv");
                assert_eq!(got_srv, payload);
                sock_srv.send_to(&got_srv, from_cli).await.expect("srv->cli");
                let (got_cli, _) = recv_timeout(&sock_cli, 1_000).await.expect("cli recv");
                assert_eq!(got_cli, payload);
            }
            assert_eq!(router.stats().packets_forwarded, 20);
            assert_eq!(router.stats().nat_drops, 0);
        }
    }

    #[test]
    fn heterogeneous_peer_class_methods_cover_all_seven_variants() {
        assert_eq!(HeterogeneousPeerClass::ALL.len(), 7);
        let mut labels = HashSet::new();
        for &cls in &HeterogeneousPeerClass::ALL {
            assert!(labels.insert(cls.label()));
            let bridge = cls.is_bridge_capable();
            let air = cls.is_airgapped();
            assert!(!(bridge && air));
            match cls {
                HeterogeneousPeerClass::HighUptimePublicWitness
                | HeterogeneousPeerClass::DualHomedIspSneakernetBridge => assert!(bridge),
                HeterogeneousPeerClass::AirgappedProximityFerry => assert!(air),
                _ => {
                    assert!(!bridge);
                    assert!(!air);
                }
            }
        }
        assert_eq!(labels.len(), 7);
    }

    #[test]
    fn default_2000_peer_topology_small_world_diameter_and_impairment_bounds_hold() {
        let topo = GeneratedHeterogeneousTopology::default_2000();

        // Check every single edge's impairment parameters lie within physically valid bounds.
        for e in &topo.edges {
            assert!(e.impairment.one_way_latency_ms <= 180);
            assert!(e.impairment.jitter_ms <= 60);
            assert!(e.impairment.drop_rate_ppm <= 50_000);
        }

        // BFS shortest-path check from 3 distinct starting peers (witness, cellular leaf, airgapped ferry)
        // confirming small-world diameter across the entire 2,000-peer heterogeneous graph!
        let witness = topo
            .peers
            .iter()
            .find(|p| p.class == HeterogeneousPeerClass::HighUptimePublicWitness)
            .unwrap()
            .peer_idx;
        let cellular = topo
            .peers
            .iter()
            .find(|p| p.class == HeterogeneousPeerClass::SymmetricCgnatCellular)
            .unwrap()
            .peer_idx;
        let ferry = topo.ferry_peers[0];

        for start in [witness, cellular, ferry] {
            let mut dist = vec![usize::MAX; 2_000];
            let mut q = std::collections::VecDeque::new();
            dist[start] = 0;
            q.push_back(start);
            while let Some(u) = q.pop_front() {
                for &v in &topo.adjacency[u] {
                    if dist[v] == usize::MAX {
                        dist[v] = dist[u] + 1;
                        q.push_back(v);
                    }
                }
            }
            let max_dist = dist.iter().copied().max().unwrap();
            assert!(
                max_dist <= 16,
                "expected small-world eccentricity <= 16 from peer {start}, got {max_dist}"
            );
        }
    }

    #[test]
    fn topology_spec_handles_extreme_ba_clique_and_constellation_limb_limits() {
        let tiny_clique = HeterogeneousTopologySpec {
            peer_count: 80,
            ba_initial_clique: 1,
            ba_edges_per_new_peer: 2,
            max_constellation_limbs_per_root: 1,
            ..Default::default()
        }
        .build();
        assert_eq!(tiny_clique.connected_components().len(), 1);

        let large_clique = HeterogeneousTopologySpec {
            peer_count: 80,
            ba_initial_clique: 500,
            ba_edges_per_new_peer: 4,
            max_constellation_limbs_per_root: 5,
            ..Default::default()
        }
        .build();
        assert_eq!(large_clique.connected_components().len(), 1);
        assert!(large_clique.mean_degree() > tiny_clique.mean_degree());
    }

    #[test]
    fn deluge_schedule_preserves_monotonic_epochs_unique_post_ids_and_unique_gatherings() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let sched = ProgrammaticDelugeSchedule::generate(&topo, DelugeScheduleSpec::default());

        let mut last_epoch_by_group: BTreeMap<u32, u32> = BTreeMap::new();
        let mut seen_post_ids = HashSet::new();
        let mut seen_gathering_ids = HashSet::new();

        for act in &sched.actions {
            match act {
                DelugeAction::GroupEpochRotate {
                    group_id,
                    new_epoch,
                    ..
                } => {
                    if let Some(&prev) = last_epoch_by_group.get(group_id) {
                        assert!(*new_epoch > prev || *new_epoch >= 2);
                    }
                    let entry = last_epoch_by_group.entry(*group_id).or_insert(1);
                    *entry = (*entry).max(*new_epoch);
                }
                DelugeAction::FeedPost1Hop { post_id, .. }
                | DelugeAction::FeedPost2HopFoaf { post_id, .. } => {
                    assert!(
                        seen_post_ids.insert(*post_id),
                        "duplicate post_id {post_id}"
                    );
                }
                DelugeAction::GatheringCreateAndRsvp {
                    host_idx,
                    attendee_indices,
                    gathering_id,
                    ..
                } => {
                    assert!(
                        seen_gathering_ids.insert(*gathering_id),
                        "duplicate gathering_id {gathering_id}"
                    );
                    let att_set: HashSet<usize> = attendee_indices.iter().copied().collect();
                    assert_eq!(att_set.len(), attendee_indices.len());
                    assert!(!att_set.contains(host_idx));
                }
                _ => {}
            }
        }
        assert!(!seen_post_ids.is_empty());
        assert!(!seen_gathering_ids.is_empty());
        assert!(!last_epoch_by_group.is_empty());
    }

    #[test]
    fn deluge_schedule_tick_range_queries_and_zero_exponent_fallback_behave_accurately() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 64,
            ws_community_count: 4,
            airgapped_island_count: 1,
            ..Default::default()
        }
        .build();
        let sched = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 800,
                duration_ticks: 1_000,
                zipf_exponent: -0.5,
                group_count: 0,
                ..Default::default()
            },
        );

        assert_eq!(
            sched.actions_in_tick_range(0, u64::MAX).len(),
            sched.actions.len()
        );
        assert!(sched.actions_in_tick_range(1_000, 5_000).is_empty());

        for t in 0..50u64 {
            let exact = sched.actions_in_tick_range(t, t);
            let manual = sched.actions.iter().filter(|a| a.tick() == t).count();
            assert_eq!(exact.len(), manual);
        }

        // Non-positive zipf_exponent falls back to s = 1.0, producing valid CDF ending at 1.0.
        assert!((sched.zipf_weights_cdf.last().copied().unwrap() - 1.0).abs() < 1e-12);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn apply_to_chaos_router_enforces_topology_firewall_and_ap_isolation_live() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 40,
            ws_community_count: 4,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();
        let router = ChaosNetworkRouter::new(55_555);
        topo.apply_to_chaos_router(&router);

        // Find a community VLAN with AP isolation enabled.
        let (iso_vlan, _) = topo
            .vlan_configs
            .iter()
            .copied()
            .find(|(_, cfg)| cfg.ap_client_isolation)
            .expect("topology must have an AP-isolated community VLAN");

        let (s1, r1) = bind_loopback().await;
        let (s2, r2) = bind_loopback().await;
        let _v1 = router
            .attach_node(r1, iso_vlan, Ipv4Addr::new(127, 0, 244, 1), NatMode::None, false)
            .await
            .expect("attach 1");
        let v2 = router
            .attach_node(r2, iso_vlan, Ipv4Addr::new(127, 0, 244, 2), NatMode::None, false)
            .await
            .expect("attach 2");

        s1.send_to(b"blocked-by-topo-ap-iso", v2).await.expect("send");
        let s = wait_for_stat(&router, |st| st.ap_isolation_drops >= 1).await;
        assert_eq!(s.ap_isolation_drops, 1);
        assert!(recv_timeout(&s2, 80).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn external_unattached_udp_socket_can_reach_public_node_and_is_filtered_by_nat() {
        let router = ChaosNetworkRouter::new(66_666);
        let (sock_pub, real_pub) = bind_loopback().await;
        let (sock_nat, real_nat) = bind_loopback().await;
        let (sock_ext, _) = bind_loopback().await;

        let v_pub = router
            .attach_node(real_pub, VlanId(190), Ipv4Addr::new(127, 0, 190, 1), NatMode::None, true)
            .await
            .expect("attach pub");
        let _v_nat = router
            .attach_node(
                real_nat,
                VlanId(191),
                Ipv4Addr::new(127, 0, 191, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 191, 1) },
                false,
            )
            .await
            .expect("attach nat");

        // Unattached external socket can send to public v_pub.
        sock_ext.send_to(b"ext-to-pub", v_pub).await.expect("ext->pub");
        let (pkt, _) = recv_timeout(&sock_pub, 1_000).await.expect("pub recv ext");
        assert_eq!(pkt, b"ext-to-pub");

        // NAT node punches outbound to v_pub -> gets wan_nat.
        sock_nat.send_to(b"nat-out", v_pub).await.expect("nat->pub");
        let (_, wan_nat) = recv_timeout(&sock_pub, 1_000).await.expect("pub recv nat");

        // Unattached external socket sending to wan_nat is dropped by PortRestrictedCone.
        sock_ext.send_to(b"ext-to-nat-drop", wan_nat).await.expect("ext->wan_nat");
        let stats = wait_for_stat(&router, |s| s.nat_drops >= 1).await;
        assert_eq!(stats.nat_drops, 1);
        assert!(recv_timeout(&sock_nat, 80).await.is_none());
    }

    #[test]
    fn topology_firewall_rules_are_complete_across_distinct_vlans() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 120,
            ws_community_count: 6,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();

        let v_count = topo.vlan_configs.len();
        // Every ordered pair (va, vb) with va != vb has an explicit FirewallPolicy rule.
        assert_eq!(topo.firewall_rules.len(), v_count * v_count.saturating_sub(1));

        let mut seen_pairs = HashSet::new();
        for r in &topo.firewall_rules {
            assert_ne!(r.src_vlan, r.dst_vlan);
            assert!(seen_pairs.insert((r.src_vlan, r.dst_vlan)));
        }
    }

    #[test]
    fn deluge_schedule_2000_peer_constellation_and_blackout_statistics_reasonable() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let sched = ProgrammaticDelugeSchedule::generate(&topo, DelugeScheduleSpec::default());
        let counts = sched.action_counts_by_kind();

        let pair_dm = counts.get("PairDm").copied().unwrap_or(0);
        let group_msg = counts.get("GroupRatchetMsg").copied().unwrap_or(0);
        let feed_1hop = counts.get("FeedPost1Hop").copied().unwrap_or(0);
        let blackout = counts.get("OfflineBlackoutCustodyDrop").copied().unwrap_or(0);
        let ferry = counts.get("SneakernetFerryEncounter").copied().unwrap_or(0);

        assert!(pair_dm > 5_000, "expected ~32% PairDm, got {pair_dm}");
        assert!(group_msg > 3_500, "expected ~22% GroupRatchetMsg, got {group_msg}");
        assert!(feed_1hop > 2_000, "expected ~14% FeedPost1Hop, got {feed_1hop}");
        assert!(blackout > 500, "expected ~4% OfflineBlackoutCustodyDrop, got {blackout}");
        assert!(ferry > 600, "expected ~5% SneakernetFerryEncounter, got {ferry}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_node_assigns_distinct_vnic_ports_when_port_42819_is_already_taken() {
        let router = ChaosNetworkRouter::new(77_777);
        let shared_ip = Ipv4Addr::new(127, 0, 245, 1);

        let (s1, r1) = bind_loopback().await;
        let (s2, r2) = bind_loopback().await;
        let (s3, r3) = bind_loopback().await;

        let v1 = router
            .attach_node(r1, VlanId(245), shared_ip, NatMode::None, false)
            .await
            .expect("attach 1");
        let v2 = router
            .attach_node(r2, VlanId(245), shared_ip, NatMode::None, false)
            .await
            .expect("attach 2");
        let v3 = router
            .attach_node(r3, VlanId(245), shared_ip, NatMode::None, false)
            .await
            .expect("attach 3");

        assert_ne!(v1, v2);
        assert_ne!(v2, v3);
        assert_ne!(v1, v3);

        s1.send_to(b"m12", v2).await.expect("1->2");
        s2.send_to(b"m23", v3).await.expect("2->3");
        s3.send_to(b"m31", v1).await.expect("3->1");

        assert_eq!(recv_timeout(&s2, 1_000).await.unwrap().0, b"m12");
        assert_eq!(recv_timeout(&s3, 1_000).await.unwrap().0, b"m23");
        assert_eq!(recv_timeout(&s1, 1_000).await.unwrap().0, b"m31");
    }

    // -----------------------------------------------------------------------
    // 11. Telemetry Conservation Laws, 4-NAT-Class Hub Relay & Balance Checks
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chaos_router_stats_conservation_across_mixed_allow_drop_nat_and_ap_isolation() {
        let router = ChaosNetworkRouter::new(88_888);
        let v_iso = VlanId(246);
        let v_pub = VlanId(247);
        let v_blk = VlanId(248);
        router.configure_vlan(v_iso, VlanConfig { ap_client_isolation: true });
        router.set_firewall_rule(v_iso, v_blk, FirewallPolicy::DropAll);
        router.set_firewall_rule(v_blk, v_iso, FirewallPolicy::DropAll);

        let (s_c1, r_c1) = bind_loopback().await;
        let (s_c2, r_c2) = bind_loopback().await;
        let (s_pub, r_pub) = bind_loopback().await;
        let (s_blk, r_blk) = bind_loopback().await;

        let vc1 = router
            .attach_node(
                r_c1,
                v_iso,
                Ipv4Addr::new(127, 0, 246, 1),
                NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 246, 1) },
                false,
            )
            .await
            .expect("attach c1");
        let vc2 = router
            .attach_node(r_c2, v_iso, Ipv4Addr::new(127, 0, 246, 2), NatMode::None, false)
            .await
            .expect("attach c2");
        let vpub = router
            .attach_node(r_pub, v_pub, Ipv4Addr::new(127, 0, 247, 1), NatMode::None, true)
            .await
            .expect("attach pub");
        let vblk = router
            .attach_node(r_blk, v_blk, Ipv4Addr::new(127, 0, 248, 1), NatMode::None, false)
            .await
            .expect("attach blk");

        // 2 AP isolation drops
        s_c1.send_to(b"ap1", vc2).await.unwrap();
        s_c1.send_to(b"ap2", vc2).await.unwrap();
        // 2 firewall drops
        s_c1.send_to(b"fw1", vblk).await.unwrap();
        s_c1.send_to(b"fw2", vblk).await.unwrap();
        // 2 NAT drops (unsolicited cross-VLAN to vc1 behind PortRestrictedCone)
        s_pub.send_to(b"nat1", vc1).await.unwrap();
        s_pub.send_to(b"nat2", vc1).await.unwrap();
        // 3 forwarded packets
        s_c1.send_to(b"ok1", vpub).await.unwrap();
        s_c1.send_to(b"ok2", vpub).await.unwrap();
        s_c2.send_to(b"ok3", vpub).await.unwrap();

        let stats = wait_for_stat(&router, |s| {
            s.packets_forwarded
                + s.ap_isolation_drops
                + s.firewall_drops
                + s.nat_drops
                + s.wan_loss_drops
                >= 9
        })
        .await;
        assert_eq!(stats.ap_isolation_drops, 2);
        assert_eq!(stats.firewall_drops, 2);
        assert_eq!(stats.nat_drops, 2);
        assert_eq!(stats.packets_forwarded, 3);
        assert_eq!(stats.wan_loss_drops, 0);
        drop((s_blk, s_pub, s_c2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn four_heterogeneous_nat_clients_exchange_messages_through_single_witness() {
        let router = ChaosNetworkRouter::new(99_999);
        let (s_wit, r_wit) = bind_loopback().await;
        let v_wit = router
            .attach_node(r_wit, VlanId(1), Ipv4Addr::new(127, 0, 1, 50), NatMode::None, true)
            .await
            .expect("attach witness");

        let nat_modes = [
            NatMode::FullCone { wan_ip: Ipv4Addr::new(127, 1, 249, 1) },
            NatMode::RestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 249, 2) },
            NatMode::PortRestrictedCone { wan_ip: Ipv4Addr::new(127, 1, 249, 3) },
            NatMode::SymmetricCgnat { wan_ip: Ipv4Addr::new(127, 1, 249, 4) },
        ];
        let mut clients = Vec::new();
        for (i, &mode) in nat_modes.iter().enumerate() {
            let (sock, real) = bind_loopback().await;
            let _vnic = router
                .attach_node(
                    real,
                    VlanId(192 + i as u16),
                    Ipv4Addr::new(127, 0, 249, (i + 1) as u8),
                    mode,
                    false,
                )
                .await
                .expect("attach client");
            clients.push((sock, i));
        }

        let mut wan_addrs = Vec::new();
        for (sock, idx) in &clients {
            let hello = format!("hello-from-{idx}");
            sock.send_to(hello.as_bytes(), v_wit).await.expect("send hello");
            let (pkt, from) = recv_timeout(&s_wit, 1_000).await.expect("wit recv");
            assert_eq!(pkt, hello.as_bytes());
            wan_addrs.push(from);
        }
        assert_eq!(wan_addrs.iter().collect::<HashSet<_>>().len(), 4);

        for (i, (sock, _)) in clients.iter().enumerate() {
            let reply = format!("ack-for-{i}");
            s_wit.send_to(reply.as_bytes(), wan_addrs[i]).await.expect("wit reply");
            let (pkt, from) = recv_timeout(sock, 1_000).await.expect("client recv ack");
            assert_eq!(pkt, reply.as_bytes());
            assert_eq!(from, v_wit);
        }
        assert_eq!(router.stats().packets_forwarded, 8);
        assert_eq!(router.stats().nat_drops, 0);
    }

    #[test]
    fn default_2000_peer_topology_community_and_airgap_island_sizes_are_balanced() {
        let topo = GeneratedHeterogeneousTopology::default_2000();

        let mut comm_sizes = vec![0usize; topo.spec.ws_community_count];
        for p in &topo.peers {
            if !p.class.is_airgapped() {
                assert!(p.community_id < topo.spec.ws_community_count);
                comm_sizes[p.community_id] += 1;
            } else {
                assert_eq!(p.community_id, usize::MAX);
            }
        }
        let min_c = comm_sizes.iter().copied().min().unwrap();
        let max_c = comm_sizes.iter().copied().max().unwrap();
        assert!(
            max_c - min_c <= 2,
            "WAN communities should be evenly balanced: min={min_c} max={max_c}"
        );

        let min_isl = topo.airgapped_islands.iter().map(Vec::len).min().unwrap();
        let max_isl = topo.airgapped_islands.iter().map(Vec::len).max().unwrap();
        assert!(
            max_isl - min_isl <= 1,
            "airgapped islands should be evenly balanced: min={min_isl} max={max_isl}"
        );
    }

    #[test]
    fn deluge_schedule_2000_peer_group_and_payload_distributions_match_spec() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let sched = ProgrammaticDelugeSchedule::generate(&topo, DelugeScheduleSpec::default());

        let mut seen_groups = HashSet::new();
        for act in &sched.actions {
            match act {
                DelugeAction::GroupRatchetMsg { group_id, payload_bytes, .. } => {
                    seen_groups.insert(*group_id);
                    assert!((64..=1_536).contains(payload_bytes));
                }
                DelugeAction::FeedPost1Hop { payload_bytes, .. }
                | DelugeAction::FeedPost2HopFoaf { payload_bytes, .. } => {
                    assert!((120..=4_096).contains(payload_bytes));
                }
                DelugeAction::PairDm { payload_bytes, .. } => {
                    assert!((48..=2_048).contains(payload_bytes));
                }
                _ => {}
            }
        }
        // Almost all 128 groups should see traffic across 20,000 events.
        assert!(
            seen_groups.len() >= 120,
            "expected >= 120 active groups out of 128, got {}",
            seen_groups.len()
        );
    }

    #[test]
    fn topology_apply_to_chaos_router_populates_bidirectional_impairments_for_all_edges() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 32,
            ws_community_count: 4,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();
        let router = ChaosNetworkRouter::new(101_010);
        topo.apply_to_chaos_router(&router);

        // Verify all VLAN buses exist and start empty before any attach_node.
        for &(vlan, _) in &topo.vlan_configs {
            assert!(router.vlan_lan_bus(vlan).members_snapshot().is_empty());
        }
        assert_eq!(router.stats(), ChaosRouterStatsSnapshot::default());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn link_impairment_zero_drop_rate_never_drops_across_50_packet_burst() {
        let router = ChaosNetworkRouter::new(202_020);
        let v_a = VlanId(238);
        let v_b = VlanId(239);
        router.set_link_impairment(
            v_a,
            v_b,
            LinkImpairment { one_way_latency_ms: 2, jitter_ms: 2, drop_rate_ppm: 0 },
        );

        let (sa, ra) = bind_loopback().await;
        let (sb, rb) = bind_loopback().await;
        let _va = router
            .attach_node(ra, v_a, Ipv4Addr::new(127, 0, 238, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vb = router
            .attach_node(rb, v_b, Ipv4Addr::new(127, 0, 239, 1), NatMode::None, false)
            .await
            .expect("attach b");

        for i in 0u8..50 {
            sa.send_to(&[i; 6], vb).await.expect("send");
        }
        let mut seen = HashSet::new();
        for _ in 0..50 {
            let (pkt, _) = recv_timeout(&sb, 1_500).await.expect("recv");
            seen.insert(pkt[0]);
        }
        assert_eq!(seen.len(), 50);
        assert_eq!(router.stats().wan_loss_drops, 0);
        assert_eq!(router.stats().packets_forwarded, 50);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multiple_nodes_roaming_into_same_ap_isolated_vlan_cannot_talk_directly() {
        let router = ChaosNetworkRouter::new(303_030);
        let v_open = VlanId(234);
        let v_iso = VlanId(235);
        router.configure_vlan(v_iso, VlanConfig { ap_client_isolation: true });

        let (sa, ra) = bind_loopback().await;
        let (sb, rb) = bind_loopback().await;

        let _va_open = router
            .attach_node(ra, v_open, Ipv4Addr::new(127, 0, 234, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vb_open = router
            .attach_node(rb, v_open, Ipv4Addr::new(127, 0, 234, 2), NatMode::None, false)
            .await
            .expect("attach b");

        sa.send_to(b"open-vlan-ok", vb_open).await.expect("a->b open");
        assert_eq!(recv_timeout(&sb, 1_000).await.unwrap().0, b"open-vlan-ok");

        // Both roam onto AP-isolated VLAN v_iso.
        let _va_iso = router
            .roam_node(ra, v_iso, Ipv4Addr::new(127, 0, 235, 1), NatMode::None)
            .await
            .expect("roam a");
        let vb_iso = router
            .roam_node(rb, v_iso, Ipv4Addr::new(127, 0, 235, 2), NatMode::None)
            .await
            .expect("roam b");

        sa.send_to(b"iso-vlan-drop", vb_iso).await.expect("a->b iso");
        let stats = wait_for_stat(&router, |s| s.ap_isolation_drops >= 1).await;
        assert_eq!(stats.ap_isolation_drops, 1);
        assert!(recv_timeout(&sb, 80).await.is_none());
    }

    #[test]
    fn default_2000_peer_topology_matches_default_spec_build_exactly() {
        let a = GeneratedHeterogeneousTopology::default_2000();
        let b = HeterogeneousTopologySpec::default().build();
        assert_eq!(a.peers, b.peers);
        assert_eq!(a.edges, b.edges);
        assert_eq!(a.adjacency, b.adjacency);
        assert_eq!(a.airgapped_islands, b.airgapped_islands);
        assert_eq!(a.sneakernet_bridge_peers, b.sneakernet_bridge_peers);
        assert_eq!(a.ferry_peers, b.ferry_peers);
        assert_eq!(a.partition_schedule, b.partition_schedule);
    }

    #[test]
    fn heterogeneous_topology_all_edge_layers_have_distinct_endpoints_and_valid_vlans() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let valid_vlans: HashSet<VlanId> = topo.vlan_configs.iter().map(|&(v, _)| v).collect();

        for p in &topo.peers {
            assert!(valid_vlans.contains(&p.vlan));
        }

        for e in &topo.edges {
            assert_ne!(e.a, e.b);
            match e.layer {
                TopologyEdgeLayer::ProximityL2 => {
                    assert!(
                        topo.peers[e.a].class.is_airgapped()
                            || topo.peers[e.b].class.is_airgapped()
                    );
                }
                TopologyEdgeLayer::SmallWorldCluster => {
                    assert!(!topo.peers[e.a].class.is_airgapped());
                    assert!(!topo.peers[e.b].class.is_airgapped());
                    assert_eq!(topo.peers[e.a].community_id, topo.peers[e.b].community_id);
                }
                TopologyEdgeLayer::ArticulationBridge => {
                    assert_ne!(topo.peers[e.a].community_id, topo.peers[e.b].community_id);
                }
                TopologyEdgeLayer::ScaleFreeHub => {
                    assert!(!topo.peers[e.a].class.is_airgapped());
                    assert!(!topo.peers[e.b].class.is_airgapped());
                }
            }
        }
    }

    #[test]
    fn deluge_schedule_preserves_zipf_sampling_consistency_with_cdf_buckets() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 100,
            ws_community_count: 4,
            airgapped_island_count: 1,
            ..Default::default()
        }
        .build();
        let sched = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 200,
                zipf_exponent: 1.2,
                ..Default::default()
            },
        );
        let mut rng = SplitMix64::new(42);
        let mut hits = vec![0usize; 100];
        for _ in 0..5_000 {
            let idx = sched.sample_zipf_peer(&mut rng);
            hits[idx] += 1;
        }
        let rank0_peer = sched.zipf_rank_to_peer[0];
        let rank99_peer = sched.zipf_rank_to_peer[99];
        assert!(
            hits[rank0_peer] > hits[rank99_peer] * 10,
            "top Zipf rank peer ({}) must dominate bottom rank peer ({})",
            hits[rank0_peer],
            hits[rank99_peer]
        );
    }

    #[test]
    fn heterogeneous_topology_virtual_ip_uniqueness_beyond_65k_scale_formula() {
        let mut seen = HashSet::new();
        for idx in [0usize, 1, 254, 255, 256, 510, 1_999, 65_024, 65_025, 130_050] {
            let ip = unique_virtual_ip(idx);
            assert!(seen.insert(ip), "collision at idx {idx}: {ip}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn explicit_vlan_pair_impairment_overrides_default_cross_vlan_impairment() {
        let router = ChaosNetworkRouter::new(404_040);
        let v_a = VlanId(236);
        let v_b = VlanId(237);

        // Global default drops 100%, but explicit (v_a -> v_b) override permits 100%.
        router.set_default_cross_vlan_impairment(LinkImpairment {
            one_way_latency_ms: 0,
            jitter_ms: 0,
            drop_rate_ppm: 1_000_000,
        });
        router.set_link_impairment(
            v_a,
            v_b,
            LinkImpairment { one_way_latency_ms: 0, jitter_ms: 0, drop_rate_ppm: 0 },
        );

        let (sa, ra) = bind_loopback().await;
        let (sb, rb) = bind_loopback().await;
        let va = router
            .attach_node(ra, v_a, Ipv4Addr::new(127, 0, 236, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vb = router
            .attach_node(rb, v_b, Ipv4Addr::new(127, 0, 237, 1), NatMode::None, false)
            .await
            .expect("attach b");

        // Forward direction (v_a -> v_b) uses explicit override -> succeeds!
        sa.send_to(b"override-ok", vb).await.expect("a->b");
        let (pkt, _) = recv_timeout(&sb, 1_000).await.expect("b recv");
        assert_eq!(pkt, b"override-ok");

        // Reverse direction (v_b -> v_a) has no override, so uses global 100% loss -> drops!
        sb.send_to(b"reverse-default-drop", va).await.expect("b->a");
        let stats = wait_for_stat(&router, |s| s.wan_loss_drops >= 1).await;
        assert_eq!(stats.wan_loss_drops, 1);
        assert!(recv_timeout(&sa, 80).await.is_none());
    }

    #[test]
    fn sneakernet_bridge_and_witness_nodes_occupy_dedicated_vlans_and_bridge_islands() {
        let topo = GeneratedHeterogeneousTopology::default_2000();

        assert_eq!(
            topo.class_count(HeterogeneousPeerClass::DualHomedIspSneakernetBridge),
            topo.sneakernet_bridge_peers.len()
        );
        assert_eq!(
            topo.class_count(HeterogeneousPeerClass::AirgappedProximityFerry),
            topo.ferry_peers.len()
        );

        for &bidx in &topo.sneakernet_bridge_peers {
            let p = &topo.peers[bidx];
            assert_eq!(p.vlan, VlanId(2));
            assert!(p.is_bridge);
            assert!(p.airgapped_island.is_some());
        }
        for p in &topo.peers {
            if p.class == HeterogeneousPeerClass::HighUptimePublicWitness {
                assert_eq!(p.vlan, VlanId(1));
                assert!(p.is_bridge);
                assert_eq!(p.airgapped_island, None);
            }
        }
    }

    #[test]
    fn deluge_schedule_custom_group_count_and_horizon_clamping_hold() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 80,
            ws_community_count: 4,
            airgapped_island_count: 2,
            duration_ticks: 250,
            ..Default::default()
        }
        .build();
        let sched = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                seed: 9_999,
                total_actions: 1_200,
                duration_ticks: 250,
                zipf_exponent: 1.1,
                burst_probability_ppm: 250_000,
                group_count: 17,
            },
        );
        for act in &sched.actions {
            assert!(act.tick() < 250);
            match act {
                DelugeAction::GroupRatchetMsg { group_id, .. }
                | DelugeAction::GroupEpochRotate { group_id, .. } => {
                    assert!(*group_id < 17);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn vlan_id_ordering_and_link_impairment_default_equality_work() {
        assert!(VlanId(1) < VlanId(2));
        assert!(VlanId(100) < VlanId(500));
        let d = LinkImpairment::default();
        assert_eq!(d.one_way_latency_ms, 0);
        assert_eq!(d.jitter_ms, 0);
        assert_eq!(d.drop_rate_ppm, 0);
        assert_eq!(VlanConfig::default(), VlanConfig { ap_client_isolation: false });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn firewall_stateful_diode_allows_repeated_bidirectional_turns_once_opened() {
        let router = ChaosNetworkRouter::new(505_050);
        let v_a = VlanId(231);
        let v_b = VlanId(232);
        router.set_firewall_rule(v_a, v_b, FirewallPolicy::Allow);
        router.set_firewall_rule(v_b, v_a, FirewallPolicy::StatefulDropUnsolicited);

        let (sa, ra) = bind_loopback().await;
        let (sb, rb) = bind_loopback().await;
        let va = router
            .attach_node(ra, v_a, Ipv4Addr::new(127, 0, 231, 1), NatMode::None, false)
            .await
            .expect("attach a");
        let vb = router
            .attach_node(rb, v_b, Ipv4Addr::new(127, 0, 232, 1), NatMode::None, false)
            .await
            .expect("attach b");

        sa.send_to(b"init-pinhole", vb).await.expect("a->b");
        assert_eq!(recv_timeout(&sb, 1_000).await.unwrap().0, b"init-pinhole");

        for turn in 0u8..6 {
            let msg_b = format!("b-turn-{turn}");
            sb.send_to(msg_b.as_bytes(), va).await.expect("b->a");
            assert_eq!(recv_timeout(&sa, 1_000).await.unwrap().0, msg_b.as_bytes());

            let msg_a = format!("a-turn-{turn}");
            sa.send_to(msg_a.as_bytes(), vb).await.expect("a->b");
            assert_eq!(recv_timeout(&sb, 1_000).await.unwrap().0, msg_a.as_bytes());
        }
        assert_eq!(router.stats().firewall_drops, 0);
        assert_eq!(router.stats().packets_forwarded, 13);
    }

    #[test]
    fn heterogeneous_topology_all_peers_have_valid_duties_and_airgap_consistency() {
        let topo = GeneratedHeterogeneousTopology::default_2000();
        let mut island_counts = vec![0usize; topo.airgapped_islands.len()];

        for p in &topo.peers {
            assert!(p.battery_duty_cycle_ppm >= 200_000);
            assert!(p.online_probability_ppm >= 320_000);
            if p.class == HeterogeneousPeerClass::AirgappedProximityFerry {
                let isl = p.airgapped_island.expect("ferry must belong to an island");
                assert!(isl < topo.airgapped_islands.len());
                island_counts[isl] += 1;
                assert!(topo.airgapped_islands[isl].contains(&p.peer_idx));
            }
        }
        assert_eq!(island_counts.iter().sum::<usize>(), topo.ferry_peers.len());
    }

    #[test]
    fn deluge_schedule_action_counts_sum_matches_actions_vec_len() {
        let topo = HeterogeneousTopologySpec {
            peer_count: 120,
            ws_community_count: 4,
            airgapped_island_count: 2,
            ..Default::default()
        }
        .build();
        let sched = ProgrammaticDelugeSchedule::generate(
            &topo,
            DelugeScheduleSpec {
                total_actions: 1_500,
                ..Default::default()
            },
        );
        let counts = sched.action_counts_by_kind();
        let total: usize = counts.values().sum();
        assert_eq!(total, sched.actions.len());
        assert_eq!(counts.len(), 11);
    }

    #[test]
    fn pcap_raw_ip_writer_emits_valid_ipv4_ipv6_udp_tcp_frames() {
        use std::net::Ipv6Addr;
        let p = std::env::temp_dir().join(format!("myc-sniffer-unit-{}.pcap", std::process::id()));
        let pkts = vec![
            CapturedWirePacket {
                timestamp_us: 1_760_000_000_123_456,
                proto: CapturedL4Proto::Udp,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 10, 1, 2)), 42819),
                dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 10, 1, 3)), 42820),
                payload: vec![0xAA, 0xBB, 0xCC, 0xDD],
            },
            CapturedWirePacket {
                timestamp_us: 1_760_000_001_000_001,
                proto: CapturedL4Proto::Tcp,
                src: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51000),
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 52000),
                payload: vec![0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5],
            },
        ];
        write_pcap_raw_ip(&p, &pkts).expect("write pcap");
        let bytes = std::fs::read(&p).expect("read pcap");
        let _ = std::fs::remove_file(&p);
        assert_eq!(&bytes[0..4], &0xa1b2_c3d4u32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 101);
        // Packet 1 IPv4 + UDP
        assert_eq!(bytes[24 + 16], 0x45);
        assert_eq!(bytes[24 + 16 + 9], 17);
        // Packet 2 IPv6 + TCP (packet 1 len = 16 + 20 + 8 + 4 = 48 bytes)
        let off2 = 24 + 48;
        assert_eq!(bytes[off2 + 16] >> 4, 6);
        assert_eq!(bytes[off2 + 16 + 6], 6);
    }
}
