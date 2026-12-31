// SPDX-License-Identifier: AGPL-3.0-or-later
//! Social-blind transport endpoint table (`endpoints.mycenc`), pairing tickets,
//! S/Kademlia DHT author directory records, bridge normalization, bounded FIFO
//! caches, and pure address helpers.
//!
//! Leaf module in the strictly acyclic transport DAG:
//! `endpoints -> arq_io -> handshake -> relay_bgp -> mod`.
use crate::apk_updater::write_bytes_atomic_sync; use crate::constellation::decompress_myz9_zeroizing;
pub use crate::constellation::{MAX_SYNC_FRAME_DECOMPRESSED_BYTES, compress_myz9_zeroizing}; use crate::error::UiError;
use crate::verified_kernels::{
    MAX_ATTACHMENT_SYNC_BYTES_KERNEL, PAIR_URI_MAX_ASCII_BYTES, VAULT_VERSION_CURRENT, bounded_cache_evict_count,
    classify_vault_boot_disposition, compute_bootstrap_relay_shortfall, }; use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mycelium_crypto::symmetric::{xchacha20_poly1305_decrypt_zeroizing, xchacha20_poly1305_encrypt};
use mycelium_crypto::{CryptoSubstrate, Suite03MlKem1024MlDsa87}; use mycelium_trust::hyphal_conductance_q16;
use mycelium_wire::TransportSessionKeys; use rand_core::{TryRng, UnwrapErr}; use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque}; use std::hash::Hash; use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf}; use std::sync::atomic::{AtomicI64, Ordering}; use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH}; use zeroize::Zeroizing;
/// Optional compile-time default Home Relay bridge spec (`option_env!("MYCELIUM_DEFAULT_RELAY")`).
pub const DEFAULT_HOME_RELAY_SPEC: &str = match option_env!("MYCELIUM_DEFAULT_RELAY") { Some(v) => v, None => "", };
/// Optional compile-time out-of-band installer URL (`option_env!("MYCELIUM_INSTALLER_URL")`).
pub const DEFAULT_APP_INSTALLER_URL: &str = match option_env!("MYCELIUM_INSTALLER_URL") { Some(v) => v, None => "", };
/// URI prefix for compact Mycelium live pairing tickets.
pub const PAIR_URI_PREFIX: &str = "myc://pair/v1/";
/// Hard maximum encoded length of a compact pairing URI (`<= 440 B`).
pub const MAX_PAIR_URI_BYTES: usize = PAIR_URI_MAX_ASCII_BYTES;
/// Default Mycelium primary UDP mesh port (`42,819`) tried opportunistically on `"0.0.0.0:0"`.
pub const DEFAULT_MYCELIUM_UDP_PORT: u16 = 42_819;
/// Default Mycelium LAN / Hotspot discovery UDP port (`42,820`).
pub const DEFAULT_DISCOVERY_UDP_PORT: u16 = 42_820;
/// Link-local IPv4 multicast group for offline Hotspot / LAN Mycelium discovery (`239.255.77.89`).
pub const DISCOVERY_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 89);
/// Link-local IPv6 multicast group for offline Hotspot / LAN Mycelium discovery (`ff02::4d59:4345`).
pub const DISCOVERY_MULTICAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x4d59, 0x4345);
/// Upper 64 bits of the BLE Virtual Radio ULA prefix (`fd4d:5943:424c:4500::/64`, `"MYCBLE\0\0"`).
pub const BLE_VIRTUAL_PREFIX_HI64: u64 = 0xfd4d_5943_424c_4500;
/// Maximum media blob size (`12 MiB`) replicated inline inside `SpacetimeCapsule` payloads.
pub const MAX_INLINE_MEDIA_SYNC_BYTES: usize = MAX_ATTACHMENT_SYNC_BYTES_KERNEL;
/// Maximum reassembled `MeshSyncFrame` compressed wire payload (`16 MiB`).
pub const MAX_SYNC_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Signature application context for [`SignedDhtAuthorRecord`].
pub const DHT_AUTHOR_SIG_CTX: &[u8] = b"mycelium-dht-author-v1";
/// Maximum number of [`SignedDhtAuthorRecord`] entries held in the local DHT store.
pub const MAX_DHT_AUTHOR_RECORDS: usize = 512;
/// Number of redundant BGP next-hop entries kept per blinded tag.
pub const BGP_REDUNDANCY_PER_BUCKET: usize = 2;
/// Maximum pending reliable wire frames buffered per peer across session restarts.
pub const MAX_PENDING_FRAMES_PER_PEER: usize = 256;
/// Maximum retained Home Relay bridge specs in persistence & dial lists.
pub const MAX_BRIDGE_SPECS: usize = 8;
/// Hard capacity bound on persisted/in-memory peer entries in [`PeerEndpointTable`] (`1,024`).
pub const MAX_PEER_ENDPOINTS: usize = 1_024;
/// Hard capacity bound on tracked external local interface IPs (`32`).
pub const MAX_EXTERNAL_LOCAL_IPS: usize = 32;
/// Hard capacity bound on resolved IP addresses retained per bridge hostname (`8`).
pub const MAX_RESOLVED_IPS_PER_HOST: usize = 8;
/// Hard capacity bound on members attached to an in-process [`VirtualLanBus`] (`256`).
pub const MAX_VIRTUAL_LAN_BUS_MEMBERS: usize = 256;
/// Default lease lifetime (`24 h`) for persisted `LinkLease::EphemeralBridge` entries.
pub const DEFAULT_EPHEMERAL_BRIDGE_LEASE_SECS: u64 = 86_400; pub(crate) const LIVE_MESH_PERSIST_MAGIC: &[u8; 4] = b"MYCE";
pub(crate) const ENDPOINTS_PERSIST_AAD: &[u8] = b"mycelium-v1-peer-endpoints-aad";
pub(crate) const RELAY_BRIDGES_PERSIST_AAD: &[u8] = b"mycelium-v1-relay-bridges-aad";
pub(crate) const MAX_LIVE_MESH_PERSIST_BYTES: usize = 16 * 1024 * 1024; pub(crate) mod serde_fixed_bytes {
    use serde::{Deserializer, Serializer, de};
    pub fn serialize<const N: usize, S: Serializer>(arr: &[u8; N], ser: S) -> Result<S::Ok, S::Error> { ser.serialize_bytes(arr) }
    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(de: D) -> Result<[u8; N], D::Error> {
        struct FixedBytesVisitor<const N: usize>; impl<'de, const N: usize> de::Visitor<'de> for FixedBytesVisitor<N> {
            type Value = [u8; N]; fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "a byte string of length {N}") } fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; N], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self)) }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; N], A::Error> { let mut out = [0u8; N];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?; } Ok(out) } }
        de.deserialize_bytes(FixedBytesVisitor::<N>) } }
/// Resolve the effective configured default Home Relay spec from runtime
/// `MYCELIUM_DEFAULT_RELAY` or compile-time [`DEFAULT_HOME_RELAY_SPEC`], if any.
#[must_use] pub fn effective_default_home_relay_spec() -> Option<String> {
    if let Ok(raw) = std::env::var("MYCELIUM_DEFAULT_RELAY") { return normalize_bridge_spec(&raw); }
    if DEFAULT_HOME_RELAY_SPEC.trim().is_empty() { None } else { normalize_bridge_spec(DEFAULT_HOME_RELAY_SPEC) } }
/// Resolve the effective out-of-band app installer URL from runtime
/// `MYCELIUM_INSTALLER_URL` or compile-time [`DEFAULT_APP_INSTALLER_URL`]
/// (returns `""` when unconfigured).
#[must_use] pub fn effective_app_installer_url() -> String {
    let raw = std::env::var("MYCELIUM_INSTALLER_URL").unwrap_or_else(|_| DEFAULT_APP_INSTALLER_URL.to_string());
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") { trimmed.to_string() } else { String::new() } }
pub(crate) fn raw_unix_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }
pub(crate) fn spacetime_ms_from_offset(offset_ms: i64) -> u64 { ((raw_unix_ms() as i128) + (offset_ms as i128)).max(0) as u64 }
pub(crate) fn spacetime_ms_from_atomic(offset: &AtomicI64) -> u64 { spacetime_ms_from_offset(offset.load(Ordering::Relaxed)) }
pub(crate) fn spacetime_s_from_atomic(offset: &AtomicI64) -> u64 { spacetime_ms_from_atomic(offset) / 1000 }
pub(crate) fn fill_random_bytes(dst: &mut [u8]) -> Result<(), UiError> { let mut rng = UnwrapErr(rand::rngs::SysRng);
    rng.try_fill_bytes(dst).map_err(|e| UiError::LiveMesh(format!("CSPRNG failure: {e}"))) }
/// Bounded FIFO set backed by [`bounded_cache_evict_count`] eliminating paired
/// `(HashSet, VecDeque)` boilerplate.
#[derive(Clone, Debug)] pub struct FifoSet<K> { set: HashSet<K>, order: VecDeque<K>, cap: usize, }
impl<K: Copy + Eq + Hash> FifoSet<K> { #[must_use] pub fn new(cap: usize) -> Self {
        Self { set: HashSet::new(), order: VecDeque::new(), cap: cap.max(1) } } #[must_use]
    pub fn contains(&self, key: &K) -> bool { self.set.contains(key) } pub fn insert(&mut self, key: K) -> bool {
        if self.set.contains(&key) { return false; } let evict = bounded_cache_evict_count(self.set.len(), 1, self.cap);
        for _ in 0..evict { while self.set.len() >= self.cap { let Some(old) = self.order.pop_front() else { break; };
                if self.set.remove(&old) { break; } } } self.set.insert(key); self.order.push_back(key); true }
    pub fn remove(&mut self, key: &K) -> bool { let removed = self.set.remove(key); if removed { self.order.retain(|k| k != key); }
        removed } pub fn retain<F: FnMut(&K) -> bool>(&mut self, mut f: F) { self.set.retain(|k| f(k)); let set_ref = &self.set;
        self.order.retain(|k| set_ref.contains(k)); } pub fn clear(&mut self) { self.set.clear(); self.order.clear(); } #[must_use]
    pub fn len(&self) -> usize { self.set.len() } #[must_use] pub fn is_empty(&self) -> bool { self.set.is_empty() }
    #[must_use] pub fn as_hash_set(&self) -> &HashSet<K> { &self.set }
    pub fn iter(&self) -> std::collections::hash_set::Iter<'_, K> { self.set.iter() } }
impl<'a, K: Copy + Eq + Hash> IntoIterator for &'a FifoSet<K> {
    type Item = &'a K;
    type IntoIter = std::collections::hash_set::Iter<'a, K>;
    fn into_iter(self) -> Self::IntoIter { self.set.iter() }
}
/// Bounded FIFO map backed by [`bounded_cache_evict_count`] eliminating paired
/// `(HashMap, VecDeque)` boilerplate.
#[derive(Clone, Debug)] pub struct FifoMap<K, V> { map: HashMap<K, V>, order: VecDeque<K>, cap: usize, }
impl<K: Copy + Eq + Hash, V> FifoMap<K, V> { #[must_use] pub fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), order: VecDeque::new(), cap: cap.max(1) } } #[must_use] pub fn capacity_limit(&self) -> usize {
        self.cap }
    pub fn set_capacity_limit(&mut self, new_cap: usize) {
        self.cap = new_cap.max(1);
        while self.map.len() > self.cap {
            let Some(old_k) = self.order.pop_front() else { break; };
            self.map.remove(&old_k);
        }
    }
    #[must_use] pub fn as_hash_map(&self) -> &HashMap<K, V> { &self.map }
    #[must_use] pub fn contains_key(&self, key: &K) -> bool { self.map.contains_key(key) } #[must_use]
    pub fn get(&self, key: &K) -> Option<&V> { self.map.get(key) } pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key) }
    /// Insert `(key, val)`, returning `(previous_value_for_key, evicted_entries)`.
    pub fn insert_evicting(&mut self, key: K, val: V) -> (Option<V>, Vec<(K, V)>) { let mut evicted = Vec::new();
        if !self.map.contains_key(&key) { let evict = bounded_cache_evict_count(self.map.len(), 1, self.cap); for _ in 0..evict {
                while self.map.len() >= self.cap { let Some(old_k) = self.order.pop_front() else { break; };
                    if let Some(old_v) = self.map.remove(&old_k) { evicted.push((old_k, old_v)); break; } } }
            self.order.push_back(key); } let prev = self.map.insert(key, val); (prev, evicted) }
    pub fn insert(&mut self, key: K, val: V) -> Option<V> { self.insert_evicting(key, val).0 }
    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V { if !self.map.contains_key(&key) {
            let evict = bounded_cache_evict_count(self.map.len(), 1, self.cap); for _ in 0..evict {
                while self.map.len() >= self.cap { let Some(old_k) = self.order.pop_front() else { break; };
                    if self.map.remove(&old_k).is_some() { break; } } } self.map.insert(key, make()); self.order.push_back(key); }
        self.map.get_mut(&key).expect("inserted fifo map entry") } pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = self.map.remove(key); if removed.is_some() { self.order.retain(|k| k != key); } removed }
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, f: F) { self.map.retain(f); let map_ref = &self.map;
        self.order.retain(|k| map_ref.contains_key(k)); } pub fn clear(&mut self) { self.map.clear(); self.order.clear(); }
    #[must_use] pub fn len(&self) -> usize { self.map.len() } #[must_use] pub fn is_empty(&self) -> bool { self.map.is_empty() }
    pub fn iter(&self) -> std::collections::hash_map::Iter<'_, K, V> { self.map.iter() }
    pub fn iter_mut(&mut self) -> std::collections::hash_map::IterMut<'_, K, V> { self.map.iter_mut() }
    pub fn keys(&self) -> impl Iterator<Item = &K> { self.map.keys() } pub fn values(&self) -> impl Iterator<Item = &V> {
        self.map.values() } pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> { self.map.values_mut() } }
impl<'a, K: Copy + Eq + Hash, V> IntoIterator for &'a FifoMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::collections::hash_map::Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter { self.map.iter() }
}
/// Deterministically derive the 64-byte Suite `0x03` static ML-KEM-1024 keygen seed.
#[must_use] pub fn derive_static_kem_seed_from_sig_sk(local_suite03_sk: &[u8]) -> Zeroizing<[u8; 64]> {
    let lo = blake3::derive_key("mycelium-v1-live-mesh-static-kem-seed-lo", local_suite03_sk);
    let hi = blake3::derive_key("mycelium-v1-live-mesh-static-kem-seed-hi", local_suite03_sk);
    let mut seed = Zeroizing::new([0u8; 64]); seed[..32].copy_from_slice(&lo); seed[32..].copy_from_slice(&hi); seed }
/// Deterministically derive the 32-byte standing 1-to-Many `invite_psk` from `local_suite03_sk`.
#[must_use] pub fn derive_standing_invite_psk_from_sig_sk(local_suite03_sk: &[u8]) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-standing-pair-invite-psk", local_suite03_sk) }
/// Deterministically derive the 32-byte device-local persistence AEAD key from `local_suite03_sk`
/// (strictly decoupled from rotatable `standing_invite_psk`).
#[must_use] pub fn derive_mesh_persist_key_from_sig_sk(local_suite03_sk: &[u8]) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-live-mesh-device-persist-aead", local_suite03_sk) }
/// Deterministically derive the 32-byte master secret for Ed25519 rendezvous slot PoP keys.
#[must_use] pub fn derive_rendezvous_master_secret_from_sig_sk(local_suite03_sk: &[u8]) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-rendezvous-pop-master", local_suite03_sk) }
/// Sanitize and truncate a wire display name on a UTF-8 char boundary to at most `max_bytes`.
#[must_use] pub(crate) fn sanitize_wire_display_name(raw: &str, max_bytes: usize) -> String { let mut out = String::new();
    for ch in raw.trim().chars() { if ch.is_control() { continue; } let next_len = out.len() + ch.len_utf8();
        if next_len > max_bytes { break; } out.push(ch); } out.trim_end().to_string() }
/// Derive the `XChaCha20-Poly1305` wire-cloaking key for pre-handshake `PairControlMsg` frames.
#[must_use] pub fn derive_pair_wire_cloak_key(invite_psk: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-pair-wire-cloak", invite_psk) }
/// Derive the one-way metadata-blinded 32-byte target routing tag for `SocialRelayPacket`.
#[must_use] pub fn derive_blinded_relay_target_tag(target_peer_id: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-blind-relay-target", target_peer_id) }
/// Derive a one-way reverse-path routing tag from an ephemeral per-flow `ephem_return_token`.
#[must_use] pub fn derive_blinded_return_tag(ephem_return_token: &[u8; 16]) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-blind-relay-return", ephem_return_token) }
pub(crate) fn derive_friend_reconnect_key(local_peer_id: &[u8; 32], remote_peer_id: &[u8; 32], keys: &TransportSessionKeys) -> [u8; 32] {
    let shared_dir_key = if local_peer_id < remote_peer_id { &keys.k_tx } else { &keys.k_rx };
    blake3::derive_key("mycelium-v1-friend-presence-reconnect-v1", shared_dir_key) }
/// Derive the 32-byte keyed-BLAKE3 relay access key from an operator-supplied `#<secret>`.
#[must_use] pub fn derive_relay_access_key(secret: &str) -> [u8; 32] {
    blake3::derive_key("mycelium-v1-relay-access-key-v1", secret.trim().as_bytes()) }
/// Derive an 8-byte BLE GATT virtual link ID from a 32-byte `PeerId`.
#[must_use] pub fn ble_link_id_from_peer_id(peer_id: &[u8; 32]) -> [u8; 8] {
    let derived = blake3::derive_key("mycelium-v1-ble-link-id", peer_id); let mut out = [0u8; 8];
    out.copy_from_slice(&derived[..8]); if out == [0u8; 8] { out[7] = 1; } out }
/// Construct the virtual `fd4d:5943:424c:4500::/64` IPv6 `SocketAddr` for a BLE peer link ID.
#[must_use] pub fn ble_virtual_socket_addr(ble_link_id: [u8; 8]) -> SocketAddr {
    let addr128 = ((BLE_VIRTUAL_PREFIX_HI64 as u128) << 64) | (u64::from_be_bytes(ble_link_id) as u128);
    SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::from(addr128), DEFAULT_MYCELIUM_UDP_PORT, 0, 0)) }
/// Extract the 8-byte BLE link ID if `addr` is in `fd4d:5943:424c:4500::/64`.
#[must_use] pub fn extract_ble_link_id(addr: &SocketAddr) -> Option<[u8; 8]> { match addr {
        SocketAddr::V6(v6) if (u128::from(*v6.ip()) >> 64) as u64 == BLE_VIRTUAL_PREFIX_HI64 => {
            Some(((u128::from(*v6.ip()) & 0xFFFF_FFFF_FFFF_FFFF) as u64).to_be_bytes()) } _ => None, } }
pub(crate) fn unmap_socket_addr(addr: SocketAddr) -> SocketAddr { match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() { Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6), }, v4 => v4, } }
/// Classify a `SocketAddr` for cross-zone relay SSRF prevention:
/// returns `(invalid_special, is_private_lan, is_public_wan)`.
#[must_use] pub fn classify_socket_addr_for_relay(addr: &SocketAddr) -> (bool, bool, bool) { let norm = unmap_socket_addr(*addr);
    if norm.port() == 0 { return (true, false, false); } match norm.ip() { IpAddr::V4(v4) => { let o = v4.octets();
            let invalid_special = v4.is_unspecified() || o[0] == 0 || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local();
            let is_private_lan = v4.is_loopback() || v4.is_private() || (o[0] == 100 && (64..=127).contains(&o[1]));
            let is_public_wan = !invalid_special && !v4.is_loopback() && !is_private_lan;
            (invalid_special, is_private_lan, is_public_wan) } IpAddr::V6(v6) => { let segs = v6.segments();
            let invalid_special = v6.is_unspecified() || v6.is_multicast() || (segs[0] & 0xffc0) == 0xfe80;
            let is_private_lan = v6.is_loopback() || (segs[0] & 0xfe00) == 0xfc00;
            let is_public_wan = !invalid_special && !v6.is_loopback() && !is_private_lan;
            (invalid_special, is_private_lan, is_public_wan) } } }
/// Returns `true` iff `addr` is a non-zero-port IPv4 (`169.254.0.0/16`) or IPv6 (`fe80::/10`)
/// link-local unicast socket address (allowed for direct P2P links when `!relay_mode`).
#[must_use]
pub fn is_link_local_unicast_socket_addr(addr: &SocketAddr) -> bool {
    let norm = unmap_socket_addr(*addr);
    if norm.port() == 0 {
        return false;
    }
    match norm.ip() {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => !v6.is_multicast() && (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}
/// Returns `true` iff `addr` is an IPv6 link-local unicast (`fe80::/10`) socket address with
/// `scope_id == 0` (which cannot be `sendto()`-routed on POSIX sockets without `EINVAL`).
#[must_use]
pub(crate) fn is_unscoped_ipv6_link_local(addr: &SocketAddr) -> bool {
    matches!(
        unmap_socket_addr(*addr),
        SocketAddr::V6(v6)
            if !v6.ip().is_multicast()
                && (v6.ip().segments()[0] & 0xffc0) == 0xfe80
                && v6.scope_id() == 0
    )
}
pub(crate) fn is_self_relay_endpoint(addr: &SocketAddr, local_bound: SocketAddr) -> bool { let norm = unmap_socket_addr(*addr);
    let bound = unmap_socket_addr(local_bound);
    norm == bound || (bound.ip().is_unspecified() && norm.ip().is_loopback() && norm.port() == bound.port()) }
pub(crate) fn is_dummy_or_unusable_direct_addr(sa: &SocketAddr) -> bool {
    sa.port() == 0 || sa.port() == 9 || sa.ip().is_unspecified() }
pub(crate) fn compute_reachability_pong_proof(responder_peer_id: &[u8; 32], nonce: &[u8; 16]) -> [u8; 16] {
    let mut h = blake3::Hasher::new_derive_key("mycelium-reachability-pong-peer-proof"); h.update(responder_peer_id);
    h.update(nonce); let d = h.finalize(); let mut out = [0u8; 16]; out.copy_from_slice(&d.as_bytes()[..16]); out }
pub(crate) fn is_own_local_socket_endpoint(addr: &SocketAddr, local_port: u16, external_local_ips: &[IpAddr], bound_ip: IpAddr) -> bool {
    let norm = unmap_socket_addr(*addr); if local_port == 0 || norm.port() != local_port { return false; } let norm_ip = norm.ip();
    let norm_bound_ip = match bound_ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(bound_ip, IpAddr::V4), v4 => v4, };
    (!norm_bound_ip.is_loopback() && norm_ip.is_loopback()) || norm_ip == norm_bound_ip || external_local_ips.contains(&norm_ip) }
pub(crate) fn is_own_local_socket_endpoint_in_pool(addr: &SocketAddr, local_addrs: &[SocketAddr], external_local_ips: &[IpAddr]) -> bool {
    local_addrs.iter().any(|bound| is_own_local_socket_endpoint(addr, bound.port(), external_local_ips, bound.ip())) }
fn normalize_host_port_part(s: &str) -> Option<String> { if s.is_empty() { return None; }
    if let Ok(sa) = s.parse::<SocketAddr>() { if sa.port() == 0 { return None; } let formatted = sa.to_string();
        return (formatted.len() <= 96).then_some(formatted); }
    if let Ok(v6) = s.parse::<Ipv6Addr>() { let formatted = format!("[{v6}]:{DEFAULT_MYCELIUM_UDP_PORT}");
        return (formatted.len() <= 96).then_some(formatted); }
    if s.starts_with('[') { let normalized = if let Some((inner, port_str)) = s.strip_prefix('[').and_then(|r| r.split_once("]:")) {
            let v6: Ipv6Addr = inner.parse().ok()?; let port: u16 = port_str.parse().ok()?; if port == 0 { return None; }
            format!("[{v6}]:{port}") } else { let inner = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))?;
            let v6: Ipv6Addr = inner.parse().ok()?; format!("[{v6}]:{DEFAULT_MYCELIUM_UDP_PORT}") };
        return (normalized.len() <= 96).then_some(normalized); }
    let with_port = if !s.contains(':') { format!("{s}:{DEFAULT_MYCELIUM_UDP_PORT}") } else { s.to_string() };
    let (host, port_str) = with_port.rsplit_once(':')?; if host.is_empty() || host.contains(':') || host.contains('[')
        || host.contains(']') || host.contains('/') || host.chars().any(char::is_whitespace) { return None; }
    let port: u16 = port_str.parse().ok()?; if port == 0 { return None; } let normalized = format!("{host}:{port}");
    (normalized.len() <= 96).then_some(normalized) }
/// Parse a user- or ticket-supplied Home Relay bridge specification (`host[:port][#secret]`).
#[must_use] pub fn parse_bridge_spec_parts(raw: &str) -> Option<(String, Option<String>)> { let mut s = raw.trim();
    if let Some(rest) = s .strip_prefix("udp://") .or_else(|| s.strip_prefix("UDP://")) .or_else(|| s.strip_prefix("myc://"))
        .or_else(|| s.strip_prefix("MYC://")) { s = rest.trim(); } s = s.trim_end_matches('/'); if s.is_empty() { return None; }
    let (host_part, secret_opt) = match s.split_once('#') { Some((h, sec_raw)) => { let sec = sec_raw.trim();
            if !(4..=64).contains(&sec.len()) || !sec.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return None; } (h.trim().trim_end_matches('/'), Some(sec.to_string())) } None => (s, None), };
    let host_port = normalize_host_port_part(host_part)?;
    let total_len = host_port.len() + secret_opt.as_ref().map_or(0, |sec| 1 + sec.len()); if total_len > 128 { return None; }
    Some((host_port, secret_opt)) }
/// Normalize a user- or ticket-supplied Home Relay bridge specification (`host`, `host:port`, `host:port#secret`).
#[must_use] pub fn normalize_bridge_spec(raw: &str) -> Option<String> { let (host_port, secret_opt) = parse_bridge_spec_parts(raw)?;
    Some(match secret_opt { Some(sec) => format!("{host_port}#{sec}"), None => host_port, }) }
pub(crate) fn compact_bridge_spec_for_ticket(spec: &str) -> Option<String> {
    let (host_port, secret_opt) = parse_bridge_spec_parts(spec)?; let default_suffix = format!(":{DEFAULT_MYCELIUM_UDP_PORT}");
    let compact_host = host_port.strip_suffix(&default_suffix).unwrap_or(&host_port); Some(match secret_opt {
        Some(sec) => format!("{compact_host}#{sec}"), None => compact_host.to_string(), }) }
pub(crate) fn rank_and_retain_bridge_specs(
    specs: Vec<String>, neighbor_flux: &HashMap<SocketAddr, (u64, u64)>, active_relays: &HashSet<SocketAddr>, ) -> Vec<String> {
    let mut clean: Vec<String> = Vec::new(); for raw in specs { if let Some(norm) = normalize_bridge_spec(&raw)
            && !clean.contains(&norm) { clean.push(norm); } }
    if clean.len() <= MAX_BRIDGE_SPECS { return clean; } let mut scored: Vec<(u32, bool, bool, usize, String)> = clean .into_iter()
        .enumerate() .map(|(idx, spec)| {
            let (conductance_q16, is_active, has_secret) = if let Some((host_port, opt_secret)) = parse_bridge_spec_parts(&spec) {
                let parsed_sa = host_port.parse::<SocketAddr>().ok().map(unmap_socket_addr); let cond = parsed_sa
                    .and_then(|sa| neighbor_flux.get(&sa).copied())
                    .map_or(0, |(fin, fout)| (hyphal_conductance_q16(fin, fout) as u32).max(1));
                let active = parsed_sa.is_some_and(|sa| active_relays.contains(&sa)); (cond, active, opt_secret.is_some()) } else {
                (0, false, false) }; (conductance_q16, is_active, has_secret, idx, spec) }) .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)).then_with(|| b.2.cmp(&a.2)).then_with(|| a.3.cmp(&b.3)));
    scored.into_iter().take(MAX_BRIDGE_SPECS).map(|(_, _, _, _, s)| s).collect() }
pub(crate) fn normalize_bridge_spec_list(specs: Vec<String>) -> Vec<String> {
    rank_and_retain_bridge_specs(specs, &HashMap::new(), &HashSet::new()) }
/// Parsed literal bridge specs `(literal_addrs, literal_keys, remaining_hostname_specs)`.
pub type ParsedLiteralBridgeSpecs = (Vec<SocketAddr>, Vec<(SocketAddr, [u8; 32])>, Vec<String>);
/// Synchronously parse literal `IpAddr:Port[#key]` bridge specs in `< 10 µs`,
/// returning `(literal_addrs, literal_keys, remaining_hostname_specs)`.
#[must_use] pub fn parse_literal_bridge_specs_with_keys(specs: &[String]) -> ParsedLiteralBridgeSpecs { let mut addrs = Vec::new();
    let mut keys = Vec::new(); let mut remaining = Vec::new(); for spec in specs {
        let Some((host_port, opt_secret)) = parse_bridge_spec_parts(spec) else { continue; };
        let key_opt = opt_secret.as_deref().map(derive_relay_access_key); if let Ok(sa) = host_port.parse::<SocketAddr>() {
            let norm = unmap_socket_addr(sa); if !addrs.contains(&norm) { addrs.push(norm); }
            if let Some(k) = key_opt { keys.push((norm, k)); } } else { remaining.push(spec.clone()); } } (addrs, keys, remaining) }
pub(crate) async fn resolve_bridge_specs_per_spec_within(
    specs: &[String],
    timeout: Duration,
) -> (Vec<(String, Vec<SocketAddr>)>, HashMap<SocketAddr, [u8; 32]>) {
    let mut per_spec: Vec<(Vec<SocketAddr>, Option<[u8; 32]>)> = vec![(Vec::new(), None); specs.len()];
    let mut join_set: tokio::task::JoinSet<(usize, Vec<SocketAddr>, Option<[u8; 32]>)> = tokio::task::JoinSet::new();
    for (idx, spec) in specs.iter().enumerate() {
        let Some((host_port, opt_secret)) = parse_bridge_spec_parts(spec) else { continue; };
        let key_opt = opt_secret.as_deref().map(derive_relay_access_key);
        if let Ok(sa) = host_port.parse::<SocketAddr>() {
            per_spec[idx] = (vec![unmap_socket_addr(sa)], key_opt);
        } else if !timeout.is_zero() {
            join_set.spawn(async move {
                let addrs = match tokio::net::lookup_host(&host_port).await {
                    Ok(iter) => iter.map(unmap_socket_addr).collect(),
                    Err(_) => Vec::new(),
                };
                (idx, addrs, key_opt)
            });
        }
    }
    if !join_set.is_empty() {
        let deadline = tokio::time::Instant::now() + timeout;
        while !join_set.is_empty() {
            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                Ok(Some(Ok((idx, addrs, key_opt)))) => { per_spec[idx] = (addrs, key_opt); }
                Ok(Some(Err(_))) => {}
                Ok(None) => break,
                Err(_) => {
                    join_set.abort_all();
                    break;
                }
            }
        }
    }
    let mut by_spec = Vec::with_capacity(specs.len());
    let mut keys = HashMap::new();
    for (idx, (addrs, key_opt)) in per_spec.into_iter().enumerate() {
        let mut dedup_addrs = Vec::with_capacity(addrs.len().min(MAX_RESOLVED_IPS_PER_HOST));
        for norm in addrs {
            if !dedup_addrs.contains(&norm) && dedup_addrs.len() < MAX_RESOLVED_IPS_PER_HOST {
                dedup_addrs.push(norm);
                if let Some(k) = key_opt {
                    keys.insert(norm, k);
                }
            }
        }
        by_spec.push((specs[idx].clone(), dedup_addrs));
    }
    (by_spec, keys)
}
pub(crate) async fn resolve_bridge_specs_with_keys_within(
    specs: &[String],
    timeout: Duration,
) -> (Vec<SocketAddr>, HashMap<SocketAddr, [u8; 32]>) {
    let (by_spec, keys) = resolve_bridge_specs_per_spec_within(specs, timeout).await;
    let mut resolved = Vec::new();
    for (_, addrs) in by_spec {
        for norm in addrs {
            if !resolved.contains(&norm) {
                resolved.push(norm);
            }
        }
    }
    (resolved, keys)
}
pub(crate) async fn resolve_bridge_specs_with_keys(specs: &[String]) -> (Vec<SocketAddr>, HashMap<SocketAddr, [u8; 32]>) {
    resolve_bridge_specs_with_keys_within(specs, Duration::from_millis(1_500)).await }
pub(crate) fn xor_dist_hi64(a: &[u8; 32], b: &[u8; 32]) -> u64 { let mut hi = [0u8; 8]; for i in 0..8 { hi[i] = a[i] ^ b[i]; }
    u64::from_be_bytes(hi) }
/// Deterministic 64-bit BGP XOR-lattice coordinate for `peer_id`.
#[must_use] pub fn peer_lattice_coord_u64(peer_id: &[u8; 32]) -> u64 {
    let derived = blake3::derive_key("mycelium-v1-bgp-lattice-coord", peer_id);
    u64::from_be_bytes([derived[0], derived[1], derived[2], derived[3], derived[4], derived[5], derived[6], derived[7]]) }
/// Log-distance XOR-lattice shell index (`0..=64`) between `local_pid` and `remote_pid`.
#[must_use] pub fn xor_log_bucket(local_pid: &[u8; 32], remote_pid: &[u8; 32]) -> u8 {
    (peer_lattice_coord_u64(local_pid) ^ peer_lattice_coord_u64(remote_pid)).leading_zeros() as u8 }
/// Derive a deterministic 64-bit XOR-lattice coordinate for an entity ID.
#[must_use] pub fn entity_coord_u64(entity_id: &[u8; 32]) -> u64 { let hash = blake3::hash(entity_id); let b = hash.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) } fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets(); o[0] == 100 && (o[1] & 0xC0) == 64 } fn is_usable_non_loopback_ip(ip: &IpAddr) -> bool { match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_broadcast() && !v4.is_multicast() && v4.octets()[0] != 0,
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() { return false; }
            if (u128::from(*v6) >> 64) as u64 == BLE_VIRTUAL_PREFIX_HI64 { return false; }
            let first = v6.octets()[0];
            (first & 0xE0) == 0x20 || (first & 0xFE) == 0xFC
        } } }
fn ip_candidate_priority_rank(ip: &IpAddr) -> u8 { match ip { IpAddr::V4(v4) => { let o = v4.octets(); if v4.is_link_local() { 7
            } else if is_cgnat_v4(*v4) { 6 } else if o[0] == 192 && o[1] == 168 { 1 } else if o[0] == 10 { 2
            } else if o[0] == 172 && (16..=31).contains(&o[1]) { if o[2] == 0 && o[3] == 1 { 4 } else { 3 } } else { 2 } }
        IpAddr::V6(v6) => { if (u128::from(*v6) >> 64) as u64 == BLE_VIRTUAL_PREFIX_HI64 { return 7; } let first = v6.octets()[0];
            if (first & 0xE0) == 0x20 || (first & 0xFE) == 0xFC { 5 } else { 8 } } } }
#[cfg(any(not(target_os = "android"), test))]
fn parse_proc_fib_trie_v4(contents: &str) -> Vec<IpAddr> { let mut found = Vec::new();
    let mut candidate_ip: Option<Ipv4Addr> = None; for raw_line in contents.lines() { let trimmed = raw_line.trim();
        if let Some(ip_str) = trimmed.strip_prefix("|-- ") { candidate_ip = ip_str.trim().parse::<Ipv4Addr>().ok();
        } else if trimmed.starts_with("+-- ") { candidate_ip = None; } else if trimmed.starts_with("/32 host LOCAL")
            && let Some(v4) = candidate_ip.take() { let ip = IpAddr::V4(v4);
            if is_usable_non_loopback_ip(&ip) && !found.contains(&ip) { found.push(ip); } } } found }
#[cfg(any(not(target_os = "android"), test))]
fn parse_proc_if_inet6(contents: &str) -> Vec<IpAddr> { let mut found = Vec::new(); for raw_line in contents.lines() {
        let Some(hex32) = raw_line.split_whitespace().next() else { continue; }; if hex32.len() != 32 { continue; }
        let Ok(raw_bytes) = hex::decode(hex32) else { continue; };
        let Ok(octets) = <[u8; 16]>::try_from(raw_bytes.as_slice()) else { continue; }; let ip = IpAddr::V6(Ipv6Addr::from(octets));
        if is_usable_non_loopback_ip(&ip) && !found.contains(&ip) { found.push(ip); } } found }
/// Discover active local interface IPs in `#![forbid(unsafe_code)]` Rust.
#[must_use] pub fn discover_local_interface_ips() -> Vec<IpAddr> { let mut discovered: Vec<IpAddr> = Vec::new(); let probe_targets =
        ["192.168.1.1:80", "192.168.3.1:80", "192.168.43.1:80", "10.0.0.1:80", "172.16.0.1:80", "11.0.99.1:80", "1.1.1.1:80"];
    for target in probe_targets { if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr() { let ip = local.ip();
            if is_usable_non_loopback_ip(&ip) && !discovered.contains(&ip) { discovered.push(ip); } } }
    let probe_targets_v6 = ["[2606:4700:4700::1111]:80", "[2001:4860:4860::8888]:80", "[fc00::1]:80"];
    for target in probe_targets_v6 {
        if let Ok(sock) = std::net::UdpSocket::bind("[::]:0")
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
        {
            let ip = match local.ip() {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                v4 => v4,
            };
            if is_usable_non_loopback_ip(&ip) && !discovered.contains(&ip) {
                discovered.push(ip);
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    { if let Ok(fib_trie) = std::fs::read_to_string("/proc/net/fib_trie") { for ip in parse_proc_fib_trie_v4(&fib_trie) {
                if !discovered.contains(&ip) { discovered.push(ip); } } }
        if let Ok(if_inet6) = std::fs::read_to_string("/proc/net/if_inet6") { for ip in parse_proc_if_inet6(&if_inet6) {
                if !discovered.contains(&ip) { discovered.push(ip); } } } } discovered.sort_by_key(ip_candidate_priority_rank);
    discovered.truncate(MAX_EXTERNAL_LOCAL_IPS);
    discovered }
/// Resolve the primary advertised UDP socket address for QR/Sonic pairing tickets.
#[must_use] pub fn resolve_advertised_addr(local_addr: SocketAddr) -> SocketAddr { if !local_addr.ip().is_unspecified() {
        return local_addr; } let detected_ip = discover_local_interface_ips() .into_iter()
        .find(|ip| matches!((local_addr, ip), (SocketAddr::V4(_), IpAddr::V4(_)) | (SocketAddr::V6(_), _)))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)); SocketAddr::new(detected_ip, local_addr.port()) }
pub(crate) fn compute_network_fingerprint(local_addr: SocketAddr, external_ips: &[IpAddr]) -> u64 {
    let mut eps: Vec<String> = external_ips.iter().filter(|ip| !ip.is_unspecified()).map(ToString::to_string).collect();
    if eps.is_empty() { if !local_addr.ip().is_unspecified() { eps.push(local_addr.ip().to_string()); } else {
            for ip in discover_local_interface_ips() { eps.push(ip.to_string()); } } } eps.sort(); eps.dedup();
    let mut hasher = blake3::Hasher::new_derive_key("mycelium-net-fingerprint"); for ep in &eps { hasher.update(ep.as_bytes());
        hasher.update(&[0u8]); } let digest = hasher.finalize(); let b = digest.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) }
pub(crate) fn seal_live_mesh_persist(standing_invite_psk: &[u8; 32], aad: &[u8], raw: &[u8]) -> Option<Vec<u8>> {
    let compressed = compress_myz9_zeroizing(raw, MAX_LIVE_MESH_PERSIST_BYTES).ok()?;
    let key = Zeroizing::new(blake3::derive_key("mycelium-v1-live-mesh-persistence-aead", standing_invite_psk));
    let mut nonce = [0u8; 24]; UnwrapErr(rand::rngs::SysRng).try_fill_bytes(&mut nonce).ok()?;
    let ct = xchacha20_poly1305_encrypt(&key, &nonce, aad, &compressed).ok()?; let mut out = Vec::with_capacity(4 + 24 + ct.len());
    out.extend_from_slice(LIVE_MESH_PERSIST_MAGIC); out.extend_from_slice(&nonce); out.extend_from_slice(&ct); Some(out) }
type PersistPayloadJob = (Zeroizing<[u8; 32]>, Vec<u8>, Zeroizing<Vec<u8>>); struct PathPersistPending { scheduled_seq: u64,
    completed_seq: u64, latest: Option<PersistPayloadJob>, } struct PathPersistSlot { pending: StdMutex<PathPersistPending>,
    write_mu: StdMutex<()>, } fn path_persist_registry() -> &'static StdMutex<HashMap<PathBuf, Arc<PathPersistSlot>>> {
    static REG: OnceLock<StdMutex<HashMap<PathBuf, Arc<PathPersistSlot>>>> = OnceLock::new();
    REG.get_or_init(|| StdMutex::new(HashMap::new())) } fn get_or_create_persist_slot(path: &Path) -> Arc<PathPersistSlot> {
    let mut reg = path_persist_registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !reg.contains_key(path) && reg.len() >= 64 {
        reg.retain(|_, slot| {
            !(Arc::strong_count(slot) == 1
                && slot.write_mu.try_lock().is_ok()
                && {
                    let st = slot.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.latest.is_none() && st.completed_seq >= st.scheduled_seq
                })
        });
    }
    Arc::clone(reg.entry(path.to_path_buf()).or_insert_with(|| { Arc::new(PathPersistSlot {
            pending: StdMutex::new(PathPersistPending { scheduled_seq: 0, completed_seq: 0, latest: None }),
            write_mu: StdMutex::new(()), }) })) } fn drain_persist_slot(path: &Path, slot: &PathPersistSlot) {
    let _writer = slot.write_mu.lock().unwrap_or_else(std::sync::PoisonError::into_inner); loop { let next_job = {
            let mut st = slot.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.completed_seq >= st.scheduled_seq { st.latest = None; None
            } else if let Some((key, aad, raw)) = st.latest.take() { Some((st.scheduled_seq, key, aad, raw)) } else {
                st.completed_seq = st.scheduled_seq; None } }; let Some((target_seq, key, aad, raw)) = next_job else { break };
        if let Some(sealed) = seal_live_mesh_persist(&key, &aad, &raw) { let _ = write_bytes_atomic_sync(path, &sealed); }
        let mut st = slot.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.completed_seq = st.completed_seq.max(target_seq); } }
/// Flush any queued asynchronous `MYCE` write for `path` to disk.
pub(crate) fn flush_live_mesh_persist_path(path: &Path) {
    let slot_opt = path_persist_registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(path).cloned();
    if let Some(slot) = slot_opt { drain_persist_slot(path, &slot); } }
/// Flush and evict `path` from the in-flight persistence registry on engine teardown
/// only when no concurrent caller or background worker holds a handle to the slot.
pub(crate) fn flush_and_release_live_mesh_persist_path(path: &Path) {
    flush_live_mesh_persist_path(path);
    let mut reg = path_persist_registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let can_evict = reg.get(path).is_some_and(|slot| {
        Arc::strong_count(slot) == 1
            && slot.write_mu.try_lock().is_ok()
            && {
                let st = slot.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                st.latest.is_none() && st.completed_seq >= st.scheduled_seq
            }
    });
    if can_evict {
        reg.remove(path);
    }
}
/// Atomically encrypt and persist `raw` in `MYCE` format at `path`, coalescing bursts onto
/// `spawn_blocking` after initial creation so async UDP workers never stall on `fsync`.
pub(crate) fn save_live_mesh_persist(path: &Path, standing_invite_psk: &[u8; 32], aad: &[u8], raw: &[u8]) {
    let slot = get_or_create_persist_slot(path); {
        let mut st = slot.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.scheduled_seq = st.scheduled_seq.saturating_add(1);
        st.latest = Some((Zeroizing::new(*standing_invite_psk), aad.to_vec(), Zeroizing::new(raw.to_vec()))); }
    if path.exists() && let Ok(rt) = tokio::runtime::Handle::try_current() { let path_owned = path.to_path_buf();
        rt.spawn_blocking(move || drain_persist_slot(&path_owned, &slot)); } else { drain_persist_slot(path, &slot); } }
/// Open an `MYCE`-encrypted persistence file, rejecting any unencrypted plaintext blob.
pub(crate) fn open_live_mesh_persist(standing_invite_psk: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !bytes.starts_with(LIVE_MESH_PERSIST_MAGIC) || bytes.len() < 4 + 24 + 16 { return None; } let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[4..28]);
    let key = Zeroizing::new(blake3::derive_key("mycelium-v1-live-mesh-persistence-aead", standing_invite_psk));
    let pt_comp = xchacha20_poly1305_decrypt_zeroizing(&key, &nonce, aad, &bytes[28..]).ok()?;
    decompress_myz9_zeroizing(&pt_comp, MAX_LIVE_MESH_PERSIST_BYTES).ok() }
/// Atomically quarantine an undecryptable or corrupt persistence file to
/// `<path>.corrupt.<unix_s>` and sync its parent directory.
pub(crate) fn quarantine_corrupt_persist_file(path: &Path, now_unix_s: u64) -> Option<PathBuf> {
    let file_name = path.file_name()?.to_string_lossy(); let ts = if now_unix_s > 0 { now_unix_s } else { raw_unix_ms() / 1000 };
    let corrupt_path = path.with_file_name(format!("{file_name}.corrupt.{ts}")); if std::fs::rename(path, &corrupt_path).is_ok() {
        if let Some(parent) = path.parent() && let Ok(dir_file) = std::fs::File::open(parent) { let _ = dir_file.sync_all(); }
        Some(corrupt_path) } else { None } }
pub(crate) fn persist_bridge_specs_sync(path: &Option<PathBuf>, standing_invite_psk: &[u8; 32], specs: &[String]) {
    if let Some(path) = path && let Ok(json_bytes) = serde_json::to_vec(specs) { let json_z = Zeroizing::new(json_bytes);
        save_live_mesh_persist(path, standing_invite_psk, RELAY_BRIDGES_PERSIST_AAD, &json_z); } }
/// Lease lifecycle for a persisted peer transport endpoint in `endpoints.mycenc`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)] pub enum LinkLease {
    /// Permanent standing peer (admitted contact / sibling device).
    Standing,
    /// Temporary introduction / soft-bridge endpoint that expires at `expires_unix_s`.
    EphemeralBridge { expires_unix_s: u64 }, } impl LinkLease {
    /// Returns `true` iff this lease is [`LinkLease::Standing`].
    #[must_use] pub const fn is_standing(self) -> bool { matches!(self, Self::Standing) }
    /// Returns `true` iff this lease is [`LinkLease::EphemeralBridge`].
    #[must_use] pub const fn is_ephemeral_bridge(self) -> bool { matches!(self, Self::EphemeralBridge { .. }) }
    /// Returns `true` iff this lease has expired at `now_unix_s`.
    #[must_use] pub const fn is_expired(self, now_unix_s: u64) -> bool { match self { Self::Standing => false,
            Self::EphemeralBridge { expires_unix_s } => now_unix_s >= expires_unix_s, } } }
/// Social-blind persisted transport endpoint entry stored in encrypted `endpoints.mycenc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct PeerEndpointEntry { pub peer_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")] pub root_id: Option<[u8; 32]>, pub handle: String, #[serde(default)]
    pub display_name: String, #[serde(with = "serde_bytes")] pub sig_vk: Vec<u8>, #[serde(with = "serde_bytes")]
    pub static_kem_ek: Vec<u8>, pub reconnect_key: [u8; 32], #[serde(default)] pub peer_bridges: Vec<String>, #[serde(default)]
    pub last_direct_addr: Option<String>, pub lease: LinkLease, #[serde(default)] pub added_unix_s: u64, }
/// Encrypted transport endpoint directory (`endpoints.mycenc`) unifying standing
/// and ephemeral-bridge peer keys, addresses, and relay bridges with a single
/// canonical [`PeerEndpointTable::select_dial_bridges`] merge site.
#[derive(Clone, Debug, Default)] pub struct PeerEndpointTable { entries: HashMap<[u8; 32], PeerEndpointEntry>,
    persist_path: Option<PathBuf>, } impl PeerEndpointTable { #[must_use] pub fn new() -> Self { Self::default() }
    pub fn set_persist_path(&mut self, path: PathBuf) { self.persist_path = Some(path); } #[must_use]
    pub fn persist_path(&self) -> Option<&Path> { self.persist_path.as_deref() }
    /// Load encrypted `endpoints.mycenc` entries, pruning expired `EphemeralBridge` leases.
    /// Returns `(live_entries, pruned_any)`.
    #[must_use] pub fn load_from_path(path: &Path, persist_key: &[u8; 32], now_unix_s: u64) -> (Vec<PeerEndpointEntry>, bool) {
        Self::load_from_path_with_fallback(path, persist_key, persist_key, now_unix_s) }
    /// Load encrypted `endpoints.mycenc` entries under `persist_key`, falling back transparently
    /// to `legacy_fallback_key` (e.g. pre-rotation `standing_invite_psk`) if needed, decoding
    /// entries resiliently per item, and quarantining corrupt files via
    /// [`classify_vault_boot_disposition`].
    /// Returns `(live_entries, needs_resave)`.
    #[must_use] pub fn load_from_path_with_fallback(
        path: &Path, persist_key: &[u8; 32], legacy_fallback_key: &[u8; 32], now_unix_s: u64, ) -> (Vec<PeerEndpointEntry>, bool) {
        flush_live_mesh_persist_path(path); let file_exists = path.exists(); if !file_exists {
            let _ = classify_vault_boot_disposition(false, false, false, VAULT_VERSION_CURRENT); return (Vec::new(), false); }
        let Ok(bytes) = std::fs::read(path) else { return (Vec::new(), false); }; let file_non_empty = !bytes.is_empty();
        if !file_non_empty {
            let (_, must_quarantine, _) = classify_vault_boot_disposition(true, false, false, VAULT_VERSION_CURRENT);
            if must_quarantine { let _ = quarantine_corrupt_persist_file(path, now_unix_s); } return (Vec::new(), false); }
        let decrypted_opt = match open_live_mesh_persist(persist_key, ENDPOINTS_PERSIST_AAD, &bytes) {
            Some(pt) => Some((pt, false)), None if legacy_fallback_key != persist_key => {
                open_live_mesh_persist(legacy_fallback_key, ENDPOINTS_PERSIST_AAD, &bytes).map(|pt| (pt, true)) } None => None, };
        let Some((raw, used_fallback)) = decrypted_opt else {
            let (_, must_quarantine, _) = classify_vault_boot_disposition(true, true, false, VAULT_VERSION_CURRENT);
            if must_quarantine { let _ = quarantine_corrupt_persist_file(path, now_unix_s); } return (Vec::new(), false); };
        let Ok(raw_items) = ciborium::from_reader::<Vec<ciborium::Value>, _>(raw.as_slice()) else {
            let (_, must_quarantine, _) = classify_vault_boot_disposition(true, true, false, VAULT_VERSION_CURRENT);
            if must_quarantine { let _ = quarantine_corrupt_persist_file(path, now_unix_s); } return (Vec::new(), false); };
        let _ = classify_vault_boot_disposition(true, true, true, VAULT_VERSION_CURRENT); let total = raw_items.len();
        let mut skipped_malformed = false; let mut decoded = Vec::with_capacity(total); for item in raw_items {
            match item.deserialized::<PeerEndpointEntry>() { Ok(entry) => decoded.push(entry), Err(_) => skipped_malformed = true, }
        } let mut live: Vec<PeerEndpointEntry> = decoded.into_iter().filter(|e| !e.lease.is_expired(now_unix_s)).collect();
        let mut capped_overflow = false;
        if live.len() > MAX_PEER_ENDPOINTS {
            live.sort_by(|a, b| {
                b.lease
                    .is_standing()
                    .cmp(&a.lease.is_standing())
                    .then_with(|| b.root_id.is_some().cmp(&a.root_id.is_some()))
                    .then_with(|| b.added_unix_s.cmp(&a.added_unix_s))
            });
            live.truncate(MAX_PEER_ENDPOINTS);
            capped_overflow = true;
        }
        let pruned_any = live.len() < total || capped_overflow; (live, pruned_any || skipped_malformed || used_fallback) }
    /// Persist all entries atomically to `endpoints.mycenc` in `MYCE` encrypted format.
    pub fn persist_sync(&self, standing_invite_psk: &[u8; 32]) { if let Some(ref path) = self.persist_path {
            let list: Vec<PeerEndpointEntry> = self.entries.values().cloned().collect(); let mut cbor = Zeroizing::new(Vec::new());
            if ciborium::into_writer(&list, &mut *cbor).is_ok() {
                save_live_mesh_persist(path, standing_invite_psk, ENDPOINTS_PERSIST_AAD, &cbor); } } }
    /// Remove and return all expired `EphemeralBridge` entries, persisting if any were removed.
    pub fn prune_expired(&mut self, now_unix_s: u64, standing_invite_psk: &[u8; 32]) -> Vec<PeerEndpointEntry> {
        let expired_ids: Vec<[u8; 32]> =
            self.entries.iter().filter_map(|(&pid, e)| e.lease.is_expired(now_unix_s).then_some(pid)).collect();
        let mut removed = Vec::with_capacity(expired_ids.len()); for pid in expired_ids {
            if let Some(e) = self.entries.remove(&pid) { removed.push(e); } }
        if !removed.is_empty() { self.persist_sync(standing_invite_psk); } removed }
    fn enforce_capacity_for_insert(&mut self, incoming_peer_id: &[u8; 32], incoming_lease: LinkLease) -> bool {
        if self.entries.contains_key(incoming_peer_id) || self.entries.len() < MAX_PEER_ENDPOINTS {
            return true;
        }
        if let Some(ephem_victim) = self
            .entries
            .iter()
            .filter_map(|(&pid, e)| match e.lease {
                LinkLease::EphemeralBridge { expires_unix_s } => Some((expires_unix_s, e.added_unix_s, pid)),
                LinkLease::Standing => None,
            })
            .min()
            .map(|(_, _, pid)| pid)
        {
            self.entries.remove(&ephem_victim);
            return true;
        }
        if incoming_lease.is_ephemeral_bridge() {
            return false;
        }
        if let Some(standing_victim) = self
            .entries
            .iter()
            .map(|(&pid, e)| (e.root_id.is_some(), e.added_unix_s, pid))
            .min()
            .map(|(_, _, pid)| pid)
        {
            self.entries.remove(&standing_victim);
            return true;
        }
        false
    }
    pub fn insert_in_memory(&mut self, mut entry: PeerEndpointEntry) {
        let eff_lease = match self.entries.get(&entry.peer_id) {
            Some(prev) if prev.lease.is_standing() => LinkLease::Standing,
            _ => entry.lease,
        };
        if !self.enforce_capacity_for_insert(&entry.peer_id, eff_lease) {
            return;
        }
        entry.lease = eff_lease;
        entry.peer_bridges = normalize_bridge_spec_list(entry.peer_bridges);
        self.entries.insert(entry.peer_id, entry);
    }
    /// Upsert an endpoint entry without downgrading an existing `Standing` lease
    /// or wiping a previously verified `root_id`, protecting `Standing` entries over
    /// `EphemeralBridge` at `MAX_PEER_ENDPOINTS` (`1,024`), and persist atomically to `endpoints.mycenc`.
    pub fn upsert(&mut self, mut entry: PeerEndpointEntry, standing_invite_psk: &[u8; 32]) {
        if let Some(prev) = self.entries.get(&entry.peer_id) { if prev.lease.is_standing() { entry.lease = LinkLease::Standing; }
            if entry.root_id.is_none() { entry.root_id = prev.root_id; }
            if entry.added_unix_s == 0 { entry.added_unix_s = prev.added_unix_s; }
            if entry.display_name.is_empty() && !prev.display_name.is_empty() { entry.display_name = prev.display_name.clone(); }
            if entry.peer_bridges.is_empty() && !prev.peer_bridges.is_empty() { entry.peer_bridges = prev.peer_bridges.clone(); }
            if entry.last_direct_addr.is_none() { entry.last_direct_addr = prev.last_direct_addr.clone(); } }
        if !self.enforce_capacity_for_insert(&entry.peer_id, entry.lease) {
            return;
        }
        entry.peer_bridges = normalize_bridge_spec_list(entry.peer_bridges); self.entries.insert(entry.peer_id, entry);
        self.persist_sync(standing_invite_psk); }
    /// Record and persist the verified social `root_id` for `peer_id` if present.
    pub fn set_root_id(&mut self, peer_id: &[u8; 32], root_id: [u8; 32], persist_key: &[u8; 32]) -> bool {
        let Some(entry) = self.entries.get_mut(peer_id) else { return false; }; if entry.root_id == Some(root_id) { return false; }
        entry.root_id = Some(root_id); self.persist_sync(persist_key); true }
    /// Promote an existing endpoint entry to `LinkLease::Standing`, merging any updated
    /// `reconnect_key` and `peer_bridges`, and persist to `endpoints.mycenc`.
    /// Returns the resulting `reconnect_key` if the peer existed in the table.
    pub fn promote_to_standing(
        &mut self, peer_id: &[u8; 32], new_reconnect_key: Option<[u8; 32]>, new_bridges: &[String], standing_invite_psk: &[u8; 32],
    ) -> Option<[u8; 32]> { let entry = self.entries.get_mut(peer_id)?; let was_standing = entry.lease.is_standing();
        entry.lease = LinkLease::Standing; let mut changed = !was_standing; if let Some(rk) = new_reconnect_key
            && entry.reconnect_key != rk { entry.reconnect_key = rk; changed = true; }
        if !new_bridges.is_empty() { let merged = Self::select_dial_bridges(&entry.peer_bridges, new_bridges, &[], &[]);
            if merged != entry.peer_bridges { entry.peer_bridges = merged; changed = true; } } let rk = entry.reconnect_key;
        if changed { self.persist_sync(standing_invite_psk); } Some(rk) }
    pub fn remove(&mut self, peer_id: &[u8; 32], standing_invite_psk: &[u8; 32]) -> Option<PeerEndpointEntry> {
        let removed = self.entries.remove(peer_id); if removed.is_some() { self.persist_sync(standing_invite_psk); } removed }
    pub fn remove_ephemeral(&mut self, peer_id: &[u8; 32], standing_invite_psk: &[u8; 32]) -> Option<PeerEndpointEntry> {
        let is_eph = self.entries.get(peer_id).is_some_and(|e| e.lease.is_ephemeral_bridge()); if !is_eph { return None; }
        let removed = self.entries.remove(peer_id); if removed.is_some() { self.persist_sync(standing_invite_psk); } removed }
    #[must_use] pub fn get(&self, peer_id: &[u8; 32]) -> Option<&PeerEndpointEntry> { self.entries.get(peer_id) }
    pub fn get_mut(&mut self, peer_id: &[u8; 32]) -> Option<&mut PeerEndpointEntry> { self.entries.get_mut(peer_id) } #[must_use]
    pub fn is_standing(&self, peer_id: &[u8; 32]) -> bool { self.entries.get(peer_id).is_some_and(|e| e.lease.is_standing()) }
    pub fn standing_entries(&self) -> impl Iterator<Item = &PeerEndpointEntry> {
        self.entries.values().filter(|e| e.lease.is_standing()) }
    pub fn all_entries(&self) -> impl Iterator<Item = &PeerEndpointEntry> { self.entries.values() } #[must_use]
    pub fn len(&self) -> usize { self.entries.len() } #[must_use] pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    /// Single canonical sovereign-first bridge-merge helper across Mycelium transport dial/export/wake paths.
    ///
    /// Priority order (de-inverted for self-obviating central relays):
    /// 1. `extra_witness_specs` (sovereign in-mesh elected witnesses)
    /// 2. `peer_bridges` (peer-advertised bridges)
    /// 3. `bootstrap_specs` and `bootstrap_addrs` — appended LAST and omitted completely once
    ///    `>= 2` sovereign witnesses are available (`compute_bootstrap_relay_shortfall(sovereign, 2) == 0`).
    ///
    /// Deduplicates normalized specs (upgrading bare `host:port` to `host:port#secret` if an
    /// authenticated secret is supplied for the same endpoint) and caps at [`MAX_BRIDGE_SPECS`].
    #[must_use] pub fn select_dial_bridges(
        bootstrap_specs: &[String], peer_bridges: &[String], bootstrap_addrs: &[SocketAddr], extra_witness_specs: &[String],
    ) -> Vec<String> { let mut bootstrap_hosts: HashSet<String> = HashSet::new();
        let mut auth_secret_by_host: HashMap<String, String> = HashMap::new(); for s in bootstrap_specs {
            if let Some((hp, sec_opt)) = parse_bridge_spec_parts(s) { bootstrap_hosts.insert(hp.clone());
                if let Some(sec) = sec_opt { auth_secret_by_host.entry(hp).or_insert(sec); } } } for addr in bootstrap_addrs {
            bootstrap_hosts.insert(unmap_socket_addr(*addr).to_string()); }
        for s in extra_witness_specs.iter().chain(peer_bridges.iter()) { if let Some((hp, Some(sec))) = parse_bridge_spec_parts(s) {
                auth_secret_by_host.entry(hp).or_insert(sec); } } let mut out: Vec<String> = Vec::new();
        let mut covered_hosts: HashSet<String> = HashSet::new(); let mut sovereign_count: usize = 0;
        let mut push_spec = |raw: &str, count_if_non_bootstrap: bool| -> bool {
            let Some((host_port, secret_opt)) = parse_bridge_spec_parts(raw) else { return false; };
            let effective_secret = secret_opt.or_else(|| auth_secret_by_host.get(&host_port).cloned());
            let norm = match &effective_secret { Some(sec) => format!("{host_port}#{sec}"), None => host_port.clone(), };
            if out.contains(&norm) { return false; }
            if effective_secret.is_none() && covered_hosts.contains(&host_port) { return false; }
            let newly_covered = covered_hosts.insert(host_port.clone());
            let counted_sovereign = count_if_non_bootstrap && newly_covered && !bootstrap_hosts.contains(&host_port);
            out.push(norm); counted_sovereign }; for s in extra_witness_specs { if push_spec(s, true) {
                sovereign_count = sovereign_count.saturating_add(1); } } for s in peer_bridges { let _ = push_spec(s, false); }
        if compute_bootstrap_relay_shortfall(sovereign_count, 2) > 0 { for s in bootstrap_specs { let _ = push_spec(s, false); }
            for addr in bootstrap_addrs { let s = unmap_socket_addr(*addr).to_string(); let _ = push_spec(&s, false); } }
        if out.len() > MAX_BRIDGE_SPECS { out.truncate(MAX_BRIDGE_SPECS); } out } } pub(crate) fn build_endpoint_reconnect_ticket(
    entry: &PeerEndpointEntry, extra_candidates: Vec<String>, override_udp_addr: Option<String>, ) -> LivePairTicket {
    let udp_addr = override_udp_addr.unwrap_or_else(|| { entry .last_direct_addr .clone()
            .filter(|s| s.parse::<SocketAddr>().is_ok_and(|sa| !is_dummy_or_unusable_direct_addr(&sa)))
            .unwrap_or_else(|| "127.0.0.1:9".to_string()) }); let ek_pin = *blake3::hash(&entry.static_kem_ek).as_bytes();
    LivePairTicket { udp_addr, peer_id: entry.peer_id.to_vec(), handle: entry.handle.clone(),
        display_name: entry.display_name.clone(), ek_blake3_pin: ek_pin.to_vec(), invite_psk: entry.reconnect_key.to_vec(),
        candidates: extra_candidates, bridges: entry.peer_bridges.clone(), } } pub(crate) struct LocalIdentitySnapshot {
    pub peer_id: [u8; 32], pub handle: String, pub display_name: String, pub static_kem_ek: Vec<u8>,
    pub static_kem_dk: Zeroizing<Vec<u8>>, pub sig_vk: Vec<u8>, pub standing_invite_psk: [u8; 32], }
/// In-process virtual L2 broadcast domain allowing multi-node tests on a single host.
#[derive(Debug, Default)] pub struct VirtualLanBus { members: StdMutex<Vec<SocketAddr>>, } impl VirtualLanBus {
    /// Create a new empty virtual L2 broadcast domain.
    #[must_use] pub fn new() -> Arc<Self> { Arc::new(Self { members: StdMutex::new(Vec::new()) }) }
    /// Register a member `SocketAddr` on this L2 broadcast domain (`<= 256` members).
    pub fn register_member(&self, addr: SocketAddr) { if let Ok(mut guard) = self.members.lock() && !guard.contains(&addr) {
            if guard.len() >= MAX_VIRTUAL_LAN_BUS_MEMBERS { guard.remove(0); }
            guard.push(addr); } }
    /// Remove a member `SocketAddr` when a node leaves an offline Hotspot / VLAN.
    pub fn remove_member(&self, addr: SocketAddr) { if let Ok(mut guard) = self.members.lock() { guard.retain(|&a| a != addr); } }
    /// Snapshot all current member `SocketAddr`s on this L2 broadcast domain.
    #[must_use] pub fn members_snapshot(&self) -> Vec<SocketAddr> { self.members.lock().map(|g| g.clone()).unwrap_or_default() } }
/// Compact CBOR pairing ticket encoded as `myc://pair/v1/<base64url_no_pad>` (`<= 440 B`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct LivePairTicket {
    /// Primary responder UDP socket address (`ip:port`).
    #[serde(rename = "a")] pub udp_addr: String,
    /// Responder 32-byte `PeerId`.
    #[serde(rename = "p", with = "serde_bytes")] pub peer_id: Vec<u8>,
    /// Responder human-readable handle.
    #[serde(rename = "h")] pub handle: String,
    /// Optional responder display name hint (`<= 48 B` on wire).
    #[serde(default, rename = "d", alias = "display_name", skip_serializing_if = "String::is_empty")] pub display_name: String,
    /// `BLAKE3(static_kem_ek)` cryptographic pin (`32 B`).
    #[serde(rename = "e", with = "serde_bytes")] pub ek_blake3_pin: Vec<u8>,
    /// Standing `32 B` pre-shared invite secret authenticating key exchange.
    #[serde(rename = "k", with = "serde_bytes")] pub invite_psk: Vec<u8>,
    /// Up to 3 extra `SocketAddr` candidates (multi-VLAN / Hotspot / IPv6 / Peer-STUN / BLE).
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "c")] pub candidates: Vec<String>,
    /// Up to 2 Home Relay / witness bridge specs (`host:port` or `ip:port`) for viral propagation.
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "b")] pub bridges: Vec<String>, } impl LivePairTicket {
    pub(crate) fn encode_uri_trimmed(&self) -> Result<(Self, String), UiError> {
        if self.peer_id.len() != 32 || self.ek_blake3_pin.len() != 32 || self.invite_psk.len() != 32 {
            return Err(UiError::LiveMesh("LivePairTicket cryptographic fields must each be 32 bytes".into())); }
        let clean_bridges: Vec<String> = self.bridges.iter().filter_map(|b| compact_bridge_spec_for_ticket(b)).take(2).collect();
        let clean_display_name = sanitize_wire_display_name(&self.display_name, 48); let max_bridges = clean_bridges.len().min(2);
        let max_cands = self.candidates.len().min(3);
        let try_encode = |keep_b: usize, keep_c: usize, keep_dn: bool| -> Result<Option<(Self, String)>, UiError> {
            let candidate_ticket = Self { udp_addr: self.udp_addr.clone(), peer_id: self.peer_id.clone(),
                handle: self.handle.clone(), display_name: if keep_dn { clean_display_name.clone() } else { String::new() },
                ek_blake3_pin: self.ek_blake3_pin.clone(), invite_psk: self.invite_psk.clone(),
                candidates: self.candidates[..keep_c].to_vec(), bridges: clean_bridges[..keep_b].to_vec(), };
            let mut cbor = Vec::with_capacity(280); ciborium::into_writer(&candidate_ticket, &mut cbor)
                .map_err(|e| UiError::LiveMesh(format!("encode LivePairTicket CBOR: {e}")))?;
            let uri = format!("{PAIR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&cbor)); if uri.len() <= MAX_PAIR_URI_BYTES {
                return Ok(Some((candidate_ticket, uri))); }
            if let Some(stripped) = self.handle.strip_suffix(".myc") && !stripped.trim().is_empty() {
                let wire_ticket = Self { handle: stripped.to_string(), ..candidate_ticket.clone() }; cbor.clear();
                ciborium::into_writer(&wire_ticket, &mut cbor)
                    .map_err(|e| UiError::LiveMesh(format!("encode LivePairTicket CBOR: {e}")))?;
                let compact_uri = format!("{PAIR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&cbor));
                if compact_uri.len() <= MAX_PAIR_URI_BYTES { return Ok(Some((candidate_ticket, compact_uri))); } } Ok(None) };
        let dn_modes: &[bool] = if clean_display_name.is_empty() { &[false] } else { &[true, false] };
        for keep_b in (1..=max_bridges).rev() { for &keep_dn in dn_modes { for keep_c in (0..=max_cands).rev() {
                    if let Some(hit) = try_encode(keep_b, keep_c, keep_dn)? { return Ok(hit); } } } } for &keep_dn in dn_modes {
            for keep_c in (0..=max_cands).rev() { if let Some(hit) = try_encode(0, keep_c, keep_dn)? { return Ok(hit); } } }
        Err(UiError::LiveMesh(format!("pairing URI exceeds {MAX_PAIR_URI_BYTES} byte ceiling even with 0 extra candidates"))) }
    /// Encode as `myc://pair/v1/<base64url_no_pad>`, enforcing `<= 440 B`.
    pub fn encode_uri(&self) -> Result<String, UiError> { self.encode_uri_trimmed().map(|(_, uri)| uri) }
    /// Decode and validate `myc://pair/v1/<base64url_no_pad>`.
    pub fn decode_uri(uri: &str) -> Result<Self, UiError> { let trimmed = uri.trim(); if trimmed.len() > MAX_PAIR_URI_BYTES * 2 {
            return Err(UiError::InvalidIpcRequest("pairing URI too long".into())); } let b64 = trimmed
            .strip_prefix(PAIR_URI_PREFIX)
            .ok_or_else(|| UiError::InvalidIpcRequest("pairing URI must start with `myc://pair/v1/`".into()))?;
        let raw = URL_SAFE_NO_PAD.decode(b64).map_err(|e| UiError::InvalidIpcRequest(format!("invalid pairing URI base64url: {e}")))?;
        let mut ticket: Self =
            ciborium::from_reader(raw.as_slice()).map_err(|e| UiError::InvalidIpcRequest(format!("invalid pairing ticket CBOR: {e}")))?;
        ticket.handle = ticket.handle.trim().to_string();
        ticket.display_name = sanitize_wire_display_name(&ticket.display_name, 48);
        if ticket.peer_id.len() != 32 || ticket.ek_blake3_pin.len() != 32 || ticket.invite_psk.len() != 32 || ticket.handle.is_empty() {
            return Err(UiError::InvalidIpcRequest("malformed LivePairTicket fields".into())); }
        if !ticket.handle.to_ascii_lowercase().ends_with(".myc") { ticket.handle.push_str(".myc"); } let _: SocketAddr = ticket
            .udp_addr .parse()
            .map_err(|e| UiError::InvalidIpcRequest(format!("invalid ticket udp_addr `{}`: {e}", ticket.udp_addr)))?;
        ticket.candidates.retain(|c| c.parse::<SocketAddr>().is_ok()); if ticket.candidates.len() > 3 {
            ticket.candidates.truncate(3); }
        ticket.bridges = ticket.bridges.into_iter().filter_map(|b| normalize_bridge_spec(&b)).take(2).collect(); Ok(ticket) }
    #[must_use] pub fn peer_id_array(&self) -> [u8; 32] { let mut out = [0u8; 32]; out.copy_from_slice(&self.peer_id[..32]); out }
    #[must_use] pub fn ek_pin_array(&self) -> [u8; 32] { let mut out = [0u8; 32]; out.copy_from_slice(&self.ek_blake3_pin[..32]);
        out } #[must_use] pub fn invite_psk_array(&self) -> [u8; 32] { let mut out = [0u8; 32];
        out.copy_from_slice(&self.invite_psk[..32]); out }
    /// Return all unique candidate `SocketAddr`s (`udp_addr` and `candidates`), preserving explicit
    /// non-zero ports and substituting `:42819` only when a candidate specifies port `0`.
    #[must_use] pub fn all_candidate_socket_addrs(&self) -> Vec<SocketAddr> { let mut out = Vec::new();
        let normalize = |raw: &str| -> Option<SocketAddr> { let sa = raw.parse::<SocketAddr>().ok()?;
            let eff = if sa.port() == 0 && !sa.ip().is_unspecified() { SocketAddr::new(sa.ip(), DEFAULT_MYCELIUM_UDP_PORT) } else { sa };
            (!is_dummy_or_unusable_direct_addr(&eff)).then_some(eff) }; if let Some(primary) = normalize(&self.udp_addr) {
            out.push(primary); } for c in &self.candidates { if let Some(sa) = normalize(c) && !out.contains(&sa) { out.push(sa); }
        } out } } pub(crate) fn normalize_dht_handle_key(raw: &str) -> String {
    let lower = raw.trim().trim_start_matches('@').trim().to_ascii_lowercase();
    lower.strip_suffix(".myc").unwrap_or(&lower).trim().to_string() }
/// Derive the deterministic S/Kademlia DHT key for a social handle.
#[must_use] pub fn dht_key_for_handle(handle: &str) -> [u8; 32] { let mut hasher = blake3::Hasher::new();
    hasher.update(b"mycelium-dht-handle-v1:"); hasher.update(normalize_dht_handle_key(handle).as_bytes());
    *hasher.finalize().as_bytes() }
/// Derive the deterministic S/Kademlia DHT key for an author's 32-byte `root_id`.
#[must_use] pub fn dht_key_for_root(root_id: &[u8; 32]) -> [u8; 32] { let mut hasher = blake3::Hasher::new();
    hasher.update(b"mycelium-dht-root-v1:"); hasher.update(root_id); *hasher.finalize().as_bytes() }
/// S/Kademlia DHT peer contact record exchanged on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct WireDhtContact { pub node_id: [u8; 32],
    pub peer_id: [u8; 32], #[serde(with = "serde_bytes")] pub kem_ek: Vec<u8>, pub udp_addr: String, pub bridges: Vec<String>, }
/// Suite `0x03` ML-DSA-87 signed S/Kademlia DHT author directory record.
#[derive(Clone, Debug, Serialize, Deserialize)] pub struct SignedDhtAuthorRecord { pub root_id: [u8; 32], pub peer_id: [u8; 32],
    pub handle: String, pub display_name: String, pub bio: String, #[serde(default, with = "serde_bytes")]
    pub avatar_bytes: Option<Vec<u8>>, #[serde(default)] pub avatar_mime: Option<String>, #[serde(with = "serde_bytes")]
    pub kem_ek: Vec<u8>, #[serde(with = "serde_bytes")] pub sig_vk: Vec<u8>, pub udp_candidates: Vec<String>,
    pub active_bridges: Vec<String>, pub public_capsules: Vec<mycelium_data::SpacetimeCapsule>, pub hlc_physical_ms: u64,
    pub hlc_logical: u32, #[serde(with = "serde_bytes")] pub signature: Vec<u8>, } impl SignedDhtAuthorRecord {
    fn signable_cbor(&self) -> Result<Vec<u8>, UiError> { let mut buf = Vec::with_capacity(512); ciborium::into_writer( &(
                &self.root_id, &self.peer_id, &self.handle, &self.display_name, &self.bio, &self.avatar_bytes, &self.avatar_mime,
                &self.kem_ek, &self.sig_vk, &self.udp_candidates, &self.active_bridges, &self.public_capsules, self.hlc_physical_ms,
                self.hlc_logical, ), &mut buf, )
        .map_err(|e| UiError::LiveMesh(format!("encode SignedDhtAuthorRecord body: {e}")))?; Ok(buf) }
    #[allow(clippy::too_many_arguments)] pub fn sign(
        root_id: [u8; 32], peer_id: [u8; 32], handle: String, display_name: String, bio: String, avatar_bytes: Option<Vec<u8>>,
        avatar_mime: Option<String>, kem_ek: Vec<u8>, sig_vk: Vec<u8>, udp_candidates: Vec<String>, active_bridges: Vec<String>,
        public_capsules: Vec<mycelium_data::SpacetimeCapsule>, hlc_physical_ms: u64, hlc_logical: u32, sig_sk: &[u8],
    ) -> Result<Self, UiError> { let filtered_caps = public_capsules.into_iter().filter(|c| c.author_root_id == root_id).collect();
        let mut rec = Self { root_id, peer_id, handle, display_name, bio, avatar_bytes, avatar_mime, kem_ek, sig_vk, udp_candidates,
            active_bridges, public_capsules: filtered_caps, hlc_physical_ms, hlc_logical, signature: Vec::new(), };
        let msg = rec.signable_cbor()?; rec.signature = Suite03MlKem1024MlDsa87.sig_sign(sig_sk, &msg, DHT_AUTHOR_SIG_CTX)?; Ok(rec)
    } #[must_use] pub fn verify(&self) -> bool {
        if normalize_dht_handle_key(&self.handle).is_empty() || self.sig_vk.is_empty() || self.signature.is_empty() { return false;
        }
        if *blake3::hash(&self.sig_vk).as_bytes() != self.root_id || !self.public_capsules.iter().all(|c| c.author_root_id == self.root_id)
        { return false; } let Ok(msg) = self.signable_cbor() else { return false; }; const MAX_DHT_VERIFIED_SIG_CACHE: usize = 256;
        static VERIFIED_SIG_CACHE: std::sync::OnceLock<StdMutex<FifoSet<[u8; 32]>>> = std::sync::OnceLock::new();
        let mut hasher = blake3::Hasher::new_derive_key("mycelium-dht-sig-verify-cache-v1");
        hasher.update(&(msg.len() as u64).to_le_bytes()); hasher.update(&msg);
        hasher.update(&(self.sig_vk.len() as u64).to_le_bytes()); hasher.update(&self.sig_vk);
        hasher.update(&(self.signature.len() as u64).to_le_bytes()); hasher.update(&self.signature);
        let digest = *hasher.finalize().as_bytes();
        let cache = VERIFIED_SIG_CACHE.get_or_init(|| StdMutex::new(FifoSet::new(MAX_DHT_VERIFIED_SIG_CACHE)));
        if let Ok(g) = cache.lock() && g.contains(&digest) { return true; }
        let ok = Suite03MlKem1024MlDsa87.sig_verify(&self.sig_vk, &msg, &self.signature, DHT_AUTHOR_SIG_CTX);
        if ok && let Ok(mut g) = cache.lock() { g.insert(digest); } ok } }
/// Summary of an active connected peer session.
#[derive(Clone, Debug)] pub struct ConnectedPeerInfo { pub peer_id: [u8; 32], pub handle: String, pub display_name: String,
    pub sig_vk: Vec<u8>, pub udp_addr: String, pub root_id: Option<[u8; 32]>, }
/// EigenTrust & `CAP_RELAY_TRANSIT` projection synced from
/// `MeshSpacetimeBackend` into `LiveMeshEngine` for witness election, BGP
/// spine/next-hop preference, and blind relay wave forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct PeerTrustEntry { pub transit_weight_q32: u32, pub holds_relay_cap: bool,
    pub is_bad: bool, } impl Default for PeerTrustEntry { #[inline] fn default() -> Self {
        Self { transit_weight_q32: 0, holds_relay_cap: true, is_bad: false } } }

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_RELAY_SPEC: &str = "relay.example.com:42819#eI7_tDT2vXH6OwFgaToPRw";

    fn sample_entry(tag: u8, handle: &str, lease: LinkLease) -> PeerEndpointEntry {
        PeerEndpointEntry {
            peer_id: [tag; 32],
            root_id: None,
            handle: handle.into(),
            display_name: String::new(),
            sig_vk: vec![tag; 48],
            static_kem_ek: vec![tag.wrapping_add(1); 64],
            reconnect_key: [tag.wrapping_add(2); 32],
            peer_bridges: vec!["198.51.100.10:42819".into()],
            last_direct_addr: Some("198.51.100.20:42819".into()),
            lease,
            added_unix_s: 1_700_000_000,
        }
    }

    #[test]
    fn endpoints_mycenc_persists_standing_and_ephemeral_prunes_expired_and_promotes_across_restart() {
        let dir = std::env::temp_dir().join(format!("myc_ep_test_{}_{}", std::process::id(), raw_unix_ms()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("endpoints.mycenc");
        let psk = [0x5Au8; 32];
        let now_s = 1_700_000_500u64;

        let standing = sample_entry(0x11, "@standing.myc", LinkLease::Standing);
        let eph_live = sample_entry(0x22, "@ephemeral-live.myc", LinkLease::EphemeralBridge { expires_unix_s: now_s + 3_600 });
        let eph_expired = sample_entry(0x33, "@ephemeral-expired.myc", LinkLease::EphemeralBridge { expires_unix_s: now_s - 10 });

        let mut tbl = PeerEndpointTable::new();
        tbl.set_persist_path(path.clone());
        tbl.upsert(standing.clone(), &psk);
        tbl.upsert(eph_live.clone(), &psk);
        tbl.upsert(eph_expired.clone(), &psk);
        assert!(tbl.set_root_id(&standing.peer_id, [0xA5; 32], &psk));

        // Verify encrypted on disk (MYCE magic + zero plaintext leak).
        let raw_disk = std::fs::read(&path).expect("endpoints.mycenc written");
        assert!(raw_disk.starts_with(LIVE_MESH_PERSIST_MAGIC));
        let lossy = String::from_utf8_lossy(&raw_disk);
        assert!(!lossy.contains("@standing.myc"));
        assert!(!lossy.contains("@ephemeral-live.myc"));
        assert!(!lossy.contains("198.51.100.10"));
        assert!(open_live_mesh_persist(&psk, ENDPOINTS_PERSIST_AAD, b"plaintext-not-myce").is_none());

        // Reload after restart: standing + live ephemeral survive; expired ephemeral is pruned!
        let (loaded, pruned_any) = PeerEndpointTable::load_from_path(&path, &psk, now_s);
        assert!(pruned_any);
        assert_eq!(loaded.len(), 2);
        let mut reloaded = PeerEndpointTable::new();
        reloaded.set_persist_path(path.clone());
        for e in loaded {
            reloaded.insert_in_memory(e);
        }
        assert!(reloaded.is_standing(&standing.peer_id));
        assert_eq!(reloaded.get(&standing.peer_id).unwrap().root_id, Some([0xA5; 32]));
        assert!(!reloaded.is_standing(&eph_live.peer_id));
        assert!(reloaded.get(&eph_live.peer_id).is_some());
        assert!(reloaded.get(&eph_expired.peer_id).is_none());

        // Upsert with EphemeralBridge and root_id: None must preserve Standing lease AND root_id!
        let mut attempt_downgrade = standing.clone();
        attempt_downgrade.lease = LinkLease::EphemeralBridge { expires_unix_s: now_s + 100 };
        reloaded.upsert(attempt_downgrade, &psk);
        assert!(reloaded.is_standing(&standing.peer_id));
        assert_eq!(reloaded.get(&standing.peer_id).unwrap().root_id, Some([0xA5; 32]));

        // Promote live ephemeral -> Standing with updated reconnect_key + bridges, persist, and reload!
        let new_rk = [0xEEu8; 32];
        let promoted_rk = reloaded.promote_to_standing(&eph_live.peer_id, Some(new_rk), &["203.0.113.5:42819#NewSec9".into()], &psk);
        assert_eq!(promoted_rk, Some(new_rk));
        assert!(reloaded.is_standing(&eph_live.peer_id));
        assert_eq!(reloaded.promote_to_standing(&[0x99u8; 32], None, &[], &psk), None);

        let (after_promo, pruned_after) = PeerEndpointTable::load_from_path(&path, &psk, now_s + 1_000_000);
        assert!(!pruned_after);
        assert_eq!(after_promo.len(), 2);
        let promoted = after_promo.iter().find(|e| e.peer_id == eph_live.peer_id).expect("promoted persists");
        assert_eq!(promoted.lease, LinkLease::Standing);
        assert_eq!(promoted.reconnect_key, new_rk);
        assert_eq!(promoted.peer_bridges.first().map(String::as_str), Some("203.0.113.5:42819#NewSec9"));
        assert!(promoted.peer_bridges.contains(&"198.51.100.10:42819".to_string()));

        // Periodic sweep prunes newly expired ephemeral entries.
        let eph_short = sample_entry(0x44, "@short.myc", LinkLease::EphemeralBridge { expires_unix_s: now_s + 5 });
        reloaded.upsert(eph_short.clone(), &psk);
        let swept = reloaded.prune_expired(now_s + 5, &psk);
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].peer_id, eph_short.peer_id);
        assert!(reloaded.get(&eph_short.peer_id).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn select_dial_bridges_prioritizes_sovereign_witnesses_and_shortfall_gates_bootstrap() {
        let bootstrap_specs = vec!["198.51.100.77:42819#ActiveSec99".to_string(), "relay.example.com:42819#HomeKey1".to_string()];
        let peer_bridges = vec![
            "198.51.100.77:42819".to_string(), // upgraded with #ActiveSec99 when selected
            "198.51.100.1:42819".to_string(),
            "198.51.100.2:42819#PeerSec2".to_string(),
            "not a valid bridge / /".to_string(),
        ];
        let bootstrap_addrs: Vec<SocketAddr> = vec!["198.51.100.77:42819".parse().unwrap(), "198.51.100.3:42819".parse().unwrap()];

        // Case 1: Only 1 sovereign witness (< 2) -> sovereign witness first, peer_bridges second,
        // bootstrap_specs + bootstrap_addrs appended last via shortfall gate!
        let one_witness = vec!["198.51.100.4:42819".to_string()];
        let merged_shortfall = PeerEndpointTable::select_dial_bridges(&bootstrap_specs, &peer_bridges, &bootstrap_addrs, &one_witness);
        assert_eq!(merged_shortfall[0], "198.51.100.4:42819");
        assert_eq!(merged_shortfall[1], "198.51.100.77:42819#ActiveSec99");
        assert_eq!(merged_shortfall[2], "198.51.100.1:42819");
        assert_eq!(merged_shortfall[3], "198.51.100.2:42819#PeerSec2");
        assert_eq!(merged_shortfall[4], "relay.example.com:42819#HomeKey1");
        assert_eq!(merged_shortfall[5], "198.51.100.3:42819");
        assert!(!merged_shortfall.contains(&"198.51.100.77:42819".to_string()));

        // Case 2: >= 2 sovereign witnesses -> bootstrap_specs & bootstrap_addrs omitted completely!
        let many_witnesses = vec![
            "198.51.100.4:42819".to_string(),
            "198.51.100.5:42819".to_string(),
            "198.51.100.6:42819".to_string(),
            "198.51.100.7:42819".to_string(),
            "198.51.100.8:42819".to_string(),
            "198.51.100.9:42819".to_string(),
        ];
        let merged_sovereign = PeerEndpointTable::select_dial_bridges(&bootstrap_specs, &peer_bridges, &bootstrap_addrs, &many_witnesses);
        assert_eq!(merged_sovereign.len(), MAX_BRIDGE_SPECS);
        assert_eq!(merged_sovereign[0], "198.51.100.4:42819");
        assert_eq!(merged_sovereign[1], "198.51.100.5:42819");
        assert!(!merged_sovereign.contains(&"relay.example.com:42819#HomeKey1".to_string()));
        assert!(!merged_sovereign.contains(&"198.51.100.3:42819".to_string()));
    }

    #[test]
    fn pair_ticket_encode_trimmed_preserves_home_relay_and_peer_anchor_under_440b() {
        let ticket = LivePairTicket {
            udp_addr: "192.168.100.244:42819".into(),
            peer_id: vec![0x42; 32],
            handle: "@very-long-mycelium-user-handle-test.myc".into(),
            display_name: String::new(),
            ek_blake3_pin: vec![0x24; 32],
            invite_psk: vec![0x99; 32],
            candidates: vec![
                "10.10.20.30:42819".into(),
                "[2001:db8:abcd:ef01::42]:42819".into(),
                "[fd4d:5943:424c:4500::1234:5678:9abc:def0]:42819".into(),
            ],
            bridges: vec![TEST_RELAY_SPEC.into(), "198.51.100.77:42819".into()],
        };
        let (trimmed, uri) = ticket.encode_uri_trimmed().expect("trimmed encode must succeed");
        assert!(uri.len() <= MAX_PAIR_URI_BYTES, "URI len {} > {}", uri.len(), MAX_PAIR_URI_BYTES);
        assert_eq!(trimmed.bridges.len(), 2, "must retain both Home Relay and top peer anchor");
        let decoded = LivePairTicket::decode_uri(&uri).expect("decode trimmed ticket");
        assert_eq!(decoded.bridges.len(), 2);
        assert_eq!(decoded.bridges[0], TEST_RELAY_SPEC);
        assert_eq!(decoded.bridges[1], "198.51.100.77:42819");
        assert_eq!(decoded.handle, "@very-long-mycelium-user-handle-test.myc");
    }

    #[test]
    fn parse_literal_bridge_specs_separates_ips_keys_and_hostnames_synchronously() {
        let specs = vec![
            "198.51.100.10:42819#SecretAlpha1".to_string(),
            TEST_RELAY_SPEC.to_string(),
            "[2001:db8::42]:42819".to_string(),
            "not valid / spec".to_string(),
        ];
        let (addrs, keys, remaining) = parse_literal_bridge_specs_with_keys(&specs);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], "198.51.100.10:42819".parse::<SocketAddr>().unwrap());
        assert_eq!(addrs[1], "[2001:db8::42]:42819".parse::<SocketAddr>().unwrap());
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, addrs[0]);
        assert_eq!(keys[0].1, derive_relay_access_key("SecretAlpha1"));
        assert_eq!(remaining, vec![TEST_RELAY_SPEC.to_string()]);
    }

    #[test]
    fn persist_key_is_decoupled_from_standing_psk_and_migrates_legacy_vault() {
        let sk = [0x3Cu8; 64];
        let persist_key = derive_mesh_persist_key_from_sig_sk(&sk);
        let legacy_psk = derive_standing_invite_psk_from_sig_sk(&sk);
        assert_ne!(persist_key, legacy_psk);

        let dir = std::env::temp_dir().join(format!("myc_ep_mig_{}_{}", std::process::id(), raw_unix_ms()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("endpoints.mycenc");
        let mut legacy_tbl = PeerEndpointTable::new();
        legacy_tbl.set_persist_path(path.clone());
        let mut ep = sample_entry(0x55, "@legacy.myc", LinkLease::Standing);
        ep.display_name = "Legacy Friend".into();
        legacy_tbl.upsert(ep, &legacy_psk);

        let (loaded, needs_resave) = PeerEndpointTable::load_from_path_with_fallback(&path, &persist_key, &legacy_psk, 1_700_000_500);
        assert!(needs_resave);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].display_name, "Legacy Friend");

        let mut migrated = PeerEndpointTable::new();
        migrated.set_persist_path(path.clone());
        for e in loaded {
            migrated.insert_in_memory(e);
        }
        migrated.persist_sync(&persist_key);
        let (reloaded, resave_again) = PeerEndpointTable::load_from_path_with_fallback(&path, &persist_key, &legacy_psk, 1_700_000_500);
        assert!(!resave_again);
        assert_eq!(reloaded.len(), 1);
        assert!(PeerEndpointTable::load_from_path(&path, &legacy_psk, 1_700_000_500).0.is_empty());
        assert!(dir.join("endpoints.mycenc.corrupt.1700000500").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_file_quarantined_and_resilient_per_entry_cbor_decode_preserves_valid_entries() {
        let dir = std::env::temp_dir().join(format!("myc_ep_resilient_{}_{}", std::process::id(), raw_unix_ms()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("endpoints.mycenc");
        let psk = [0x77u8; 32];
        let now_s = 1_700_001_000u64;

        // 1. Corrupt / truncated ciphertext is quarantined to `.corrupt.<ts>`.
        std::fs::write(&path, b"corrupt-truncated-garbage").expect("write garbage");
        let (empty, resave_corrupt) = PeerEndpointTable::load_from_path(&path, &psk, now_s);
        assert!(empty.is_empty());
        assert!(!resave_corrupt);
        assert!(!path.exists());
        assert!(dir.join(format!("endpoints.mycenc.corrupt.{now_s}")).exists());

        // 2. Mixed CBOR array with 1 valid entry + 1 malformed map preserves the valid entry!
        let valid_ep = sample_entry(0x61, "@valid.myc", LinkLease::Standing);
        let valid_val = ciborium::Value::serialized(&valid_ep).expect("serialize valid entry");
        let bad_val = ciborium::Value::Integer(42.into());
        let mixed = vec![valid_val, bad_val];
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&mixed, &mut raw_cbor).expect("encode mixed cbor");
        save_live_mesh_persist(&path, &psk, ENDPOINTS_PERSIST_AAD, &raw_cbor);

        let (recovered, needs_resave) = PeerEndpointTable::load_from_path(&path, &psk, now_s);
        assert!(needs_resave);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].handle, "@valid.myc");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_default_home_relay_and_installer_url_carry_zero_hardcoded_domains() {
        if std::env::var("MYCELIUM_DEFAULT_RELAY").is_err() {
            assert!(effective_default_home_relay_spec().is_none());
        }
        if std::env::var("MYCELIUM_INSTALLER_URL").is_err() {
            assert!(effective_app_installer_url().is_empty());
        }
        assert!(DEFAULT_HOME_RELAY_SPEC.is_empty() || normalize_bridge_spec(DEFAULT_HOME_RELAY_SPEC).is_some());
    }

    #[test]
    fn fifo_set_and_fifo_map_evict_oldest_and_respect_removals() {
        let mut set = FifoSet::new(2);
        assert!(set.insert(1u32));
        assert!(set.insert(2u32));
        assert!(!set.insert(1u32));
        assert!(set.insert(3u32));
        assert!(!set.contains(&1));
        assert!(set.contains(&2));
        assert!(set.contains(&3));

        let mut map = FifoMap::new(2);
        map.insert(10u32, 100u64);
        map.insert(20u32, 200u64);
        assert_eq!(map.remove(&10), Some(100));
        let (_, evicted_none) = map.insert_evicting(30, 300);
        assert!(evicted_none.is_empty());
        let (_, evicted_20) = map.insert_evicting(40, 400);
        assert_eq!(evicted_20, vec![(20, 200)]);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn pair_ticket_display_name_truncates_utf8_cleanly_under_440b() {
        let long_utf8 = "✨".repeat(20) + " Alice";
        let ticket = LivePairTicket {
            udp_addr: "198.51.100.12:42819".into(),
            peer_id: vec![0x11; 32],
            handle: "@alice.myc".into(),
            display_name: long_utf8,
            ek_blake3_pin: vec![0x22; 32],
            invite_psk: vec![0x33; 32],
            candidates: Vec::new(),
            bridges: vec![TEST_RELAY_SPEC.into()],
        };
        let (trimmed, uri) = ticket.encode_uri_trimmed().expect("encode utf8 display_name ticket");
        assert!(uri.len() <= MAX_PAIR_URI_BYTES);
        assert!(trimmed.display_name.len() <= 48);
        assert!(!trimmed.display_name.is_empty());
        let decoded = LivePairTicket::decode_uri(&uri).expect("decode ticket");
        assert_eq!(decoded.display_name, trimmed.display_name);
    }

    #[test]
    fn sanitize_wire_display_name_strips_controls_and_preserves_utf8_boundaries() {
        assert_eq!(sanitize_wire_display_name("  \x00\x07Alice\x1F\nBob  ", 48), "AliceBob");
        let cjk = "日本語テストユーザー名前表示確認データ長すぎる文字列";
        let truncated = sanitize_wire_display_name(cjk, 48);
        assert!(truncated.len() <= 48);
        assert!(truncated.is_char_boundary(truncated.len()));
        assert!(!truncated.is_empty());

        let legacy = LivePairTicket {
            udp_addr: "198.51.100.55:42819".into(),
            peer_id: vec![0xA1; 32],
            handle: "@legacy-ticket.myc".into(),
            display_name: String::new(),
            ek_blake3_pin: vec![0xB2; 32],
            invite_psk: vec![0xC3; 32],
            candidates: Vec::new(),
            bridges: Vec::new(),
        };
        let uri = legacy.encode_uri().expect("encode legacy ticket");
        let decoded = LivePairTicket::decode_uri(&uri).expect("decode legacy ticket");
        assert!(decoded.display_name.is_empty());

        let mut tbl = PeerEndpointTable::new();
        let mut e1 = sample_entry(0x88, "@keepname.myc", LinkLease::Standing);
        e1.display_name = "Preserved Name".into();
        let key = [0x44; 32];
        tbl.upsert(e1, &key);
        let e2 = sample_entry(0x88, "@keepname.myc", LinkLease::Standing);
        tbl.upsert(e2, &key);
        assert_eq!(tbl.get(&[0x88; 32]).unwrap().display_name, "Preserved Name");

        let recon = build_endpoint_reconnect_ticket(tbl.get(&[0x88; 32]).unwrap(), Vec::new(), None);
        assert_eq!(recon.display_name, "Preserved Name");
    }

    #[test]
    fn parse_literal_bridge_specs_deduplicates_and_unmaps_ipv4_mapped_v6() {
        let specs = vec![
            "198.51.100.10:42819#KeyOne11".to_string(),
            "198.51.100.10:42819#KeyOne11".to_string(),
            "[::ffff:198.51.100.11]:42819#KeyTwo22".to_string(),
            "relay-a.example.invalid:42819#KeyThree3".to_string(),
            "relay-b.example.invalid:42819".to_string(),
        ];
        let (addrs, keys, rem) = parse_literal_bridge_specs_with_keys(&specs);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], "198.51.100.10:42819".parse::<SocketAddr>().unwrap());
        assert_eq!(addrs[1], "198.51.100.11:42819".parse::<SocketAddr>().unwrap());
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[2].0, addrs[1]);
        assert_eq!(rem.len(), 2);
        assert_eq!(rem[0], "relay-a.example.invalid:42819#KeyThree3");
        assert_eq!(rem[1], "relay-b.example.invalid:42819");
    }

    #[test]
    fn path_persist_slot_never_evicts_while_concurrent_handle_exists() {
        let path = std::env::temp_dir().join(format!(
            "mycelium-sm37-persist-slot-{}.mycenc",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let key = [0x99u8; 32];
        save_live_mesh_persist(&path, &key, ENDPOINTS_PERSIST_AAD, b"v1");

        // Hold an external `Arc<PathPersistSlot>` simulating an in-flight writer handle.
        let held_slot = get_or_create_persist_slot(&path);
        flush_and_release_live_mesh_persist_path(&path);
        let lookup_while_held = get_or_create_persist_slot(&path);
        assert!(
            Arc::ptr_eq(&held_slot, &lookup_while_held),
            "eviction must NOT mint a second PathPersistSlot / write_mu while strong_count > 1"
        );
        drop(lookup_while_held);
        drop(held_slot);

        // Once all external handles drop and work is drained, release evicts cleanly.
        flush_and_release_live_mesh_persist_path(&path);
        assert!(
            !path_persist_registry().lock().unwrap().contains_key(&path),
            "idle drained PathPersistSlot must evict cleanly when strong_count == 1"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fifo_set_and_fifo_map_enforce_exact_capacity_fifo_eviction_shrink_and_order_sync() {
        // 1. FifoSet capacity bounding, duplicate idempotence, removal, and retain order sync.
        let mut fset = FifoSet::new(4);
        for k in 0..4u32 {
            assert!(fset.insert(k));
        }
        assert_eq!(fset.len(), 4);
        // Duplicate insert of `1` must return `false` and NOT evict `0`!
        assert!(!fset.insert(1));
        assert!(fset.contains(&0) && fset.contains(&3));

        // Inserting `4` and `5` evicts `0` then `1` in strict FIFO insertion order.
        assert!(fset.insert(4));
        assert!(!fset.contains(&0));
        assert!(fset.insert(5));
        assert!(!fset.contains(&1));
        assert_eq!(fset.len(), 4);

        // Removing `2` frees a slot so inserting `6` does NOT evict `3`!
        assert!(fset.remove(&2));
        assert!(!fset.remove(&2));
        assert!(fset.insert(6));
        assert!(fset.contains(&3) && fset.contains(&4) && fset.contains(&5) && fset.contains(&6));

        fset.retain(|&x| x % 2 == 0);
        assert_eq!(fset.len(), 2);
        assert!(fset.contains(&4) && fset.contains(&6));

        // 2. FifoMap `insert_evicting`, `get_or_insert_with`, `set_capacity_limit` dynamic shrink, and `retain`.
        let mut fmap: FifoMap<u32, u32> = FifoMap::new(4);
        for k in 10..14u32 {
            let (prev, evicted) = fmap.insert_evicting(k, k * 10);
            assert!(prev.is_none() && evicted.is_empty());
        }
        assert_eq!(fmap.len(), 4);

        // Updating an existing key (`11`) replaces value in-place with 0 evictions!
        let (prev11, ev11) = fmap.insert_evicting(11, 999);
        assert_eq!(prev11, Some(110));
        assert!(ev11.is_empty());
        assert_eq!(fmap.len(), 4);

        // Inserting brand-new key `14` evicts oldest key `10`.
        let (prev14, ev14) = fmap.insert_evicting(14, 140);
        assert!(prev14.is_none());
        assert_eq!(ev14, vec![(10, 100)]);
        assert!(!fmap.contains_key(&10));

        // Dynamic shrink `4 -> 2` via `set_capacity_limit` evicts oldest (`11`, `12`) and keeps `13`, `14`.
        fmap.set_capacity_limit(2);
        assert_eq!(fmap.capacity_limit(), 2);
        assert_eq!(fmap.len(), 2);
        assert_eq!(fmap.get(&13), Some(&130));
        assert_eq!(fmap.get(&14), Some(&140));

        // `get_or_insert_with` on existing vs new key respects capacity `2`.
        assert_eq!(*fmap.get_or_insert_with(13, || 0), 130);
        assert_eq!(*fmap.get_or_insert_with(15, || 150), 150);
        assert_eq!(fmap.len(), 2);
        assert!(!fmap.contains_key(&13));
        assert!(fmap.contains_key(&14) && fmap.contains_key(&15));
    }

    #[test]
    fn socket_addr_relay_ssrf_cgnat_ble_ula_and_link_local_classifiers_cover_all_address_families() {
        // 1. `classify_socket_addr_for_relay` -> `(invalid_special, is_private_lan, is_public_wan)`
        let cases: &[(&str, (bool, bool, bool))] = &[
            ("0.0.0.0:42819", (true, false, false)),
            ("203.0.113.10:0", (true, false, false)),
            ("224.0.0.1:42819", (true, false, false)),
            ("239.255.77.89:42820", (true, false, false)),
            ("255.255.255.255:42820", (true, false, false)),
            ("169.254.10.20:42819", (true, false, false)),
            ("127.0.0.1:42819", (false, true, false)),
            ("10.0.2.15:42819", (false, true, false)),
            ("172.16.5.4:42819", (false, true, false)),
            ("192.168.1.10:42819", (false, true, false)),
            ("100.64.0.1:42819", (false, true, false)),   // RFC 6598 CGNAT lower edge
            ("100.127.255.254:42819", (false, true, false)), // RFC 6598 CGNAT upper edge
            ("100.128.0.1:42819", (false, false, true)),  // Outside CGNAT -> public WAN!
            ("203.0.113.42:42819", (false, false, true)),
            ("[::ffff:192.168.1.9]:42819", (false, true, false)),
            ("[::ffff:203.0.113.9]:42819", (false, false, true)),
            ("[::]:42819", (true, false, false)),
            ("[::1]:42819", (false, true, false)),
            ("[fe80::1]:42819", (true, false, false)),
            ("[ff02::4d59:4345]:42820", (true, false, false)),
            ("[fd00::1234]:42819", (false, true, false)),
            ("[2001:db8::42]:42819", (false, false, true)),
        ];
        for &(addr_str, expected) in cases {
            let sa: SocketAddr = addr_str.parse().unwrap();
            assert_eq!(
                classify_socket_addr_for_relay(&sa),
                expected,
                "classify_socket_addr_for_relay mismatch for {addr_str}"
            );
        }

        // 2. Scoped vs unscoped IPv6 link-local (`fe80::/10`) & dummy/discard port guards:
        let unscoped_ll: SocketAddr = "[fe80::1234]:42819".parse().unwrap();
        let scoped_ll = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1234".parse().unwrap(),
            42_819,
            0,
            2, // non-zero scope_id!
        ));
        assert!(is_link_local_unicast_socket_addr(&unscoped_ll));
        assert!(is_link_local_unicast_socket_addr(&scoped_ll));
        assert!(is_link_local_unicast_socket_addr(&"169.254.1.2:42819".parse().unwrap()));
        assert!(!is_link_local_unicast_socket_addr(&"169.254.1.2:0".parse().unwrap()));

        assert!(is_unscoped_ipv6_link_local(&unscoped_ll));
        assert!(
            !is_unscoped_ipv6_link_local(&scoped_ll),
            "scoped fe80::%2 address has non-zero scope_id and is routable on POSIX sockets"
        );
        assert!(!is_unscoped_ipv6_link_local(&"[2001:db8::1]:42819".parse().unwrap()));

        assert!(is_dummy_or_unusable_direct_addr(&"0.0.0.0:42819".parse().unwrap()));
        assert!(is_dummy_or_unusable_direct_addr(&"198.51.100.1:0".parse().unwrap()));
        assert!(is_dummy_or_unusable_direct_addr(&"198.51.100.1:9".parse().unwrap()));
        assert!(!is_dummy_or_unusable_direct_addr(&"198.51.100.1:42819".parse().unwrap()));

        // 3. BLE virtual ULA roundtrip & `is_self_relay_endpoint` / `is_own_local_socket_endpoint_in_pool`.
        let pid = [0x37u8; 32];
        let ble_id = ble_link_id_from_peer_id(&pid);
        assert_ne!(ble_id, [0u8; 8]);
        let ble_sa = ble_virtual_socket_addr(ble_id);
        assert_eq!(extract_ble_link_id(&ble_sa), Some(ble_id));
        assert_eq!(extract_ble_link_id(&"[2001:db8::1]:42819".parse().unwrap()), None);

        let wildcard_bound: SocketAddr = "0.0.0.0:42819".parse().unwrap();
        assert!(is_self_relay_endpoint(&"127.0.0.1:42819".parse().unwrap(), wildcard_bound));
        assert!(!is_self_relay_endpoint(&"127.0.0.1:42820".parse().unwrap(), wildcard_bound));
        let ext_ips: Vec<IpAddr> = vec!["10.20.30.40".parse().unwrap()];
        assert!(is_own_local_socket_endpoint_in_pool(
            &"10.20.30.40:42819".parse().unwrap(),
            &[wildcard_bound],
            &ext_ips,
        ));
        assert!(!is_own_local_socket_endpoint_in_pool(
            &"10.20.30.41:42819".parse().unwrap(),
            &[wildcard_bound],
            &ext_ips,
        ));
    }

    #[test]
    fn peer_endpoint_table_1024_slot_cap_preserves_standing_over_ephemeral_and_proc_parsers_filter_special_ips() {
        let mut tbl = PeerEndpointTable::new();
        let psk = [0x77u8; 32];

        // 1. Insert 512 Standing contacts + 512 EphemeralBridge contacts (= MAX_PEER_ENDPOINTS = 1,024),
        //    then insert 64 MORE Standing contacts: the table MUST stay `<= 1,024` and evict ONLY
        //    EphemeralBridge contacts while preserving 100% of Standing contacts (`576` standing)!
        for i in 0..512u16 {
            let mut pid = [0u8; 32];
            pid[0] = 0x01;
            pid[30..32].copy_from_slice(&i.to_be_bytes());
            let mut entry = sample_entry(1, "@stand.myc", LinkLease::Standing);
            entry.peer_id = pid;
            entry.added_unix_s = 1_700_000_000 + u64::from(i);
            tbl.insert_in_memory(entry);
        }
        for i in 0..512u16 {
            let mut pid = [0u8; 32];
            pid[0] = 0x02;
            pid[30..32].copy_from_slice(&i.to_be_bytes());
            let mut entry = sample_entry(
                2,
                "@ephem.myc",
                LinkLease::EphemeralBridge {
                    expires_unix_s: 1_800_000_000 + u64::from(i),
                },
            );
            entry.peer_id = pid;
            entry.added_unix_s = 1_700_010_000 + u64::from(i);
            tbl.insert_in_memory(entry);
        }
        assert_eq!(tbl.all_entries().count(), MAX_PEER_ENDPOINTS);

        for i in 0..64u16 {
            let mut pid = [0u8; 32];
            pid[0] = 0x03;
            pid[30..32].copy_from_slice(&i.to_be_bytes());
            let mut entry = sample_entry(3, "@newstand.myc", LinkLease::Standing);
            entry.peer_id = pid;
            entry.added_unix_s = 1_700_020_000 + u64::from(i);
            tbl.upsert(entry, &psk);
        }
        assert_eq!(tbl.all_entries().count(), MAX_PEER_ENDPOINTS);
        assert_eq!(
            tbl.standing_entries().count(),
            512 + 64,
            "eviction at MAX_PEER_ENDPOINTS (1,024) must sacrifice EphemeralBridge slots before Standing contacts"
        );

        // 2. VirtualLanBus 256-member cap (`MAX_VIRTUAL_LAN_BUS_MEMBERS`) & removal:
        let bus = VirtualLanBus::new();
        for i in 0..270u16 {
            let sa = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xFF) as u8)),
                42_819,
            );
            bus.register_member(sa);
        }
        let snap = bus.members_snapshot();
        assert_eq!(snap.len(), MAX_VIRTUAL_LAN_BUS_MEMBERS);
        assert!(!snap.contains(&"10.0.0.0:42819".parse().unwrap()));
        let last_member: SocketAddr = "10.0.1.13:42819".parse().unwrap();
        assert!(snap.contains(&last_member));
        bus.remove_member(last_member);
        assert!(!bus.members_snapshot().contains(&last_member));

        // 3. Linux `/proc/net/fib_trie` & `/proc/net/if_inet6` parsers filter out loopback (`127.0.0.1`, `::1`),
        //    link-local (`fe80::`), and BLE virtual prefix (`fd4d:5943:424c:4500::`) while extracting usable LAN/WAN IPs!
        let sample_fib = "\
Main:
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
  +-- 192.168.1.0/24 2 0 2
     |-- 192.168.1.42
        /32 host LOCAL
     |-- 192.168.1.255
        /32 link BROADCAST
  +-- 10.8.0.0/24 2 0 2
     |-- 10.8.0.7
        /32 host LOCAL
";
        let v4_ips = parse_proc_fib_trie_v4(sample_fib);
        assert_eq!(
            v4_ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
                IpAddr::V4(Ipv4Addr::new(10, 8, 0, 7)),
            ]
        );

        let sample_inet6 = "\
00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000021122fffe334455 02 40 20 80     eth0
fd4d5943424c45000000000000000001 03 40 00 80     ble0
20010db8000000000000000000000042 02 40 00 80     eth0
fd123456789a00010000000000000099 02 40 00 80     wg0
";
        let v6_ips = parse_proc_if_inet6(sample_inet6);
        assert_eq!(
            v6_ips,
            vec![
                "2001:db8::42".parse::<IpAddr>().unwrap(),
                "fd12:3456:789a:1::99".parse::<IpAddr>().unwrap(),
            ]
        );

        // 4. Corrupt persistence quarantine (`quarantine_corrupt_persist_file`) renames corrupt `.mycenc`
        //    to `<name>.corrupt.<ts>` so data is never silently destroyed!
        let qpath = std::env::temp_dir().join(format!("myc_quarantine_{}.mycenc", std::process::id()));
        std::fs::write(&qpath, b"corrupt-ciphertext-bytes").unwrap();
        let moved = quarantine_corrupt_persist_file(&qpath, 1_777_000_123).expect("quarantine corrupt file");
        assert!(!qpath.exists());
        assert!(moved.exists());
        assert!(moved.file_name().unwrap().to_string_lossy().ends_with(".corrupt.1777000123"));
        let _ = std::fs::remove_file(&moved);
    }
}
