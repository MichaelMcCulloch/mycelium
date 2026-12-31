// SPDX-License-Identifier: AGPL-3.0-or-later
//! Macro-driven, zero-primitive-obsession type and cryptographic typestate system
//! for the unified `SpacetimeBackend` fabric.

use core::fmt;
use core::ops::Deref;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mycelium_caps::{
    CAP_AUTHOR_CONTENT, CAP_BLIND_CUSTODY, CAP_CAS_PIN, CAP_PRESET_BLIND_INFRA_BOX,
    CAP_PRESET_PRIMARY_DEVICE, CAP_PRESET_RESTRICTED_DEVICE, CAP_READ_DECRYPT, CAP_RELAY_TRANSIT,
    HardwarePostureTier, ScopeRatchetManager, SenderRatchetEnvelope56, SignedScopeEpochCommit,
};
use mycelium_crypto::pseudonym::{PseudonymPrincipalId, RLN_DEFAULT_BURST_THRESHOLD};
use mycelium_crypto::{CryptoSubstrate, PeerId, Suite03MlKem1024MlDsa87};
use mycelium_data::{
    LINK_MEDIUM_BLE_PROXIMITY, LINK_MEDIUM_LAN_MULTICAST, LINK_MEDIUM_WAN_OVERLAY, LINK_MEDIUM_WIFI_PROXIMITY,
    SpacetimeCapsuleHeader, SpacetimeScope,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::apk_updater::{ApkEquivocationProof, ApkReleaseManifest, ApkWitnessAttestation};
use crate::constellation::SignedDeviceManifest;
use crate::error::UiError;
use crate::transport::{LinkMedium, LivePairTicket, SignedDhtAuthorRecord};
use crate::media_webp::sanitize_attachment_filename;
use crate::mycblob::{ByteRange, parse_bao_root_hex, parse_http_byte_range, validate_asset_path};
use crate::verified_kernels::{
    MAX_APK_SIZE_BYTES_KERNEL, PAIR_URI_MAX_ASCII_BYTES, is_dht_author_lease_live,
};

const MAX_PQ_PUBLIC_KEY_BYTES: usize = 65_536;
const MAX_PROFILE_IMAGE_BYTES: usize = 512 * 1024;

// ============================================================================
// Declarative Type-System Macros
// ============================================================================

macro_rules! define_fixed_id {
    ($( $(#[$meta:meta])* $vis:vis struct $name:ident($len:literal); )*) => {$(
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        $vis struct $name([u8; $len]);

        impl $name {
            pub const LEN: usize = $len;
            #[inline] #[must_use] pub const fn zero() -> Self { Self([0u8; $len]) }
            #[inline] #[must_use] pub const fn from_raw_bytes(bytes: [u8; $len]) -> Self { Self(bytes) }
            #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; $len] { &self.0 }
            #[inline] #[must_use] pub const fn into_bytes(self) -> [u8; $len] { self.0 }
            #[inline] pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> {
                let arr: [u8; $len] = slice.try_into().map_err(|_| {
                    UiError::InvalidIpcRequest(format!("{} requires {} bytes, got {}", stringify!($name), $len, slice.len()))
                })?;
                Ok(Self(arr))
            }
            pub fn try_from_hex(hex_str: &str) -> Result<Self, UiError> {
                let trimmed = hex_str.trim();
                let expected = $len * 2;
                if trimmed.len() != expected {
                    return Err(UiError::InvalidIpcRequest(format!("{} requires {expected} hex chars, got {}", stringify!($name), trimmed.len())));
                }
                let decoded = hex::decode(trimmed).map_err(|e| UiError::InvalidIpcRequest(format!("invalid {} hex: {e}", stringify!($name))))?;
                Self::try_from_slice(&decoded)
            }
            #[must_use] pub fn to_hex(&self) -> String { hex::encode(self.0) }
            #[inline] #[must_use] pub fn is_zero(&self) -> bool { self.0.iter().all(|&b| b == 0) }
            #[inline] #[must_use] pub fn ct_eq(&self, other: &Self) -> bool { bool::from(self.0.ct_eq(&other.0)) }
        }
        impl Default for $name { #[inline] fn default() -> Self { Self::zero() } }
        impl From<[u8; $len]> for $name { #[inline] fn from(v: [u8; $len]) -> Self { Self(v) } }
        impl From<$name> for [u8; $len] { #[inline] fn from(v: $name) -> Self { v.0 } }
        impl AsRef<[u8]> for $name { #[inline] fn as_ref(&self) -> &[u8] { &self.0 } }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), hex::encode(&self.0[..4.min($len)]))
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&hex::encode(self.0)) }
        }
    )*};
}

macro_rules! define_typed_uint {
    ($( $(#[$meta:meta])* $vis:vis struct $name:ident($inner:ty); )*) => {$(
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug, Serialize, Deserialize)]
        #[serde(transparent)]
        $vis struct $name($inner);

        impl $name {
            pub const ZERO: Self = Self(0);
            #[inline] #[must_use] pub const fn new(value: $inner) -> Self { Self(value) }
            #[inline] #[must_use] pub const fn get(self) -> $inner { self.0 }
            #[inline] #[must_use] pub const fn saturating_add(self, rhs: Self) -> Self { Self(self.0.saturating_add(rhs.0)) }
            #[inline] #[must_use] pub const fn saturating_sub(self, rhs: Self) -> Self { Self(self.0.saturating_sub(rhs.0)) }
            #[inline] #[must_use] pub const fn checked_add(self, rhs: Self) -> Option<Self> {
                match self.0.checked_add(rhs.0) { Some(v) => Some(Self(v)), None => None }
            }
            #[inline] #[must_use] pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
                match self.0.checked_sub(rhs.0) { Some(v) => Some(Self(v)), None => None }
            }
        }
        impl From<$inner> for $name { #[inline] fn from(v: $inner) -> Self { Self(v) } }
        impl From<$name> for $inner { #[inline] fn from(v: $name) -> Self { v.0 } }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
        }
    )*};
}

macro_rules! define_typed_sint {
    ($( $(#[$meta:meta])* $vis:vis struct $name:ident($inner:ty); )*) => {$(
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug, Serialize, Deserialize)]
        #[serde(transparent)]
        $vis struct $name($inner);

        impl $name {
            pub const ZERO: Self = Self(0);
            #[inline] #[must_use] pub const fn new(value: $inner) -> Self { Self(value) }
            #[inline] #[must_use] pub const fn get(self) -> $inner { self.0 }
            #[inline] #[must_use] pub const fn saturating_add(self, rhs: Self) -> Self { Self(self.0.saturating_add(rhs.0)) }
            #[inline] #[must_use] pub const fn saturating_sub(self, rhs: Self) -> Self { Self(self.0.saturating_sub(rhs.0)) }
            #[inline] #[must_use] pub const fn unsigned_abs(self) -> u64 { self.0.unsigned_abs() as u64 }
        }
        impl From<$inner> for $name { #[inline] fn from(v: $inner) -> Self { Self(v) } }
        impl From<$name> for $inner { #[inline] fn from(v: $name) -> Self { v.0 } }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
        }
    )*};
}

macro_rules! define_validated_str {
    ($( $(#[$meta:meta])* $vis:vis struct $name:ident => $validator:path; )*) => {$(
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        $vis struct $name(String);

        impl $name {
            pub fn try_from_str(raw: &str) -> Result<Self, UiError> { $validator(raw).map(Self) }
            #[inline] #[must_use] pub fn as_str(&self) -> &str { &self.0 }
            #[inline] #[must_use] pub fn into_string(self) -> String { self.0 }
            #[inline] #[must_use] pub fn len_bytes(&self) -> ByteCount { ByteCount::new(self.0.len() as u64) }
        }
        impl AsRef<str> for $name { #[inline] fn as_ref(&self) -> &str { &self.0 } }
        impl fmt::Display for $name { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) } }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&self.0) }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(d)?;
                Self::try_from_str(&raw).map_err(serde::de::Error::custom)
            }
        }
    )*};
}

macro_rules! define_secret_bytes {
    (
        fixed { $( $(#[$fmeta:meta])* $fvis:vis struct $fname:ident($flen:literal); )* }
        variable { $( $(#[$vmeta:meta])* $vvis:vis struct $vname:ident; )* }
    ) => {
        $(
            $(#[$fmeta])*
            #[derive(Clone)]
            $fvis struct $fname(Zeroizing<[u8; $flen]>);

            impl $fname {
                pub const LEN: usize = $flen;
                #[inline] #[must_use] pub fn from_raw_bytes(bytes: [u8; $flen]) -> Self { Self(Zeroizing::new(bytes)) }
                #[inline] #[must_use] pub fn from_zeroizing(bytes: Zeroizing<[u8; $flen]>) -> Self { Self(bytes) }
                pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> {
                    let arr: [u8; $flen] = slice.try_into().map_err(|_| {
                        UiError::InvalidIpcRequest(format!("{} requires {} bytes, got {}", stringify!($fname), $flen, slice.len()))
                    })?;
                    Ok(Self(Zeroizing::new(arr)))
                }
                #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8; $flen] { &self.0 }
                #[inline] #[must_use] pub fn ct_eq(&self, other: &Self) -> bool { bool::from(self.0.ct_eq(&*other.0)) }
            }
            impl PartialEq for $fname { fn eq(&self, other: &Self) -> bool { self.ct_eq(other) } }
            impl Eq for $fname {}
            impl Zeroize for $fname { fn zeroize(&mut self) { self.0.zeroize(); } }
            impl fmt::Debug for $fname {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($fname), "(<REDACTED>)")) }
            }
        )*
        $(
            $(#[$vmeta])*
            #[derive(Clone)]
            $vvis struct $vname(Zeroizing<Vec<u8>>);

            impl $vname {
                pub fn try_from_vec(bytes: Vec<u8>) -> Result<Self, UiError> {
                    if bytes.is_empty() { return Err(UiError::InvalidIpcRequest(format!("{} cannot be empty", stringify!($vname)))); }
                    Ok(Self(Zeroizing::new(bytes)))
                }
                pub fn try_from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Result<Self, UiError> {
                    if bytes.is_empty() { return Err(UiError::InvalidIpcRequest(format!("{} cannot be empty", stringify!($vname)))); }
                    Ok(Self(bytes))
                }
                pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> {
                    if slice.is_empty() { return Err(UiError::InvalidIpcRequest(format!("{} cannot be empty", stringify!($vname)))); }
                    Ok(Self(Zeroizing::new(slice.to_vec())))
                }
                #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { &self.0 }
                #[inline] #[must_use] pub fn len_bytes(&self) -> ByteCount { ByteCount::new(self.0.len() as u64) }
                #[inline] #[must_use] pub fn ct_eq(&self, other: &Self) -> bool { bool::from(self.0.ct_eq(&*other.0)) }
            }
            impl PartialEq for $vname { fn eq(&self, other: &Self) -> bool { self.ct_eq(other) } }
            impl Eq for $vname {}
            impl Zeroize for $vname { fn zeroize(&mut self) { self.0.zeroize(); } }
            impl fmt::Debug for $vname {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($vname), "(<REDACTED>)")) }
            }
        )*
    };
}

// ============================================================================
// 1. Fixed-Width Domain Identifiers
// ============================================================================

define_fixed_id! {
    /// Unified 32-byte cryptographic principal identifier (`BLAKE3(suite_vk)`) spanning roots, devices, and relays.
    pub struct PrincipalId(32);
    /// Sovereign 32-byte user root identity (`BLAKE3(suite03_root_vk)`).
    pub struct RootId(32);
    /// 32-byte transport device limb identity (`BLAKE3(device_sig_vk)`).
    pub struct DeviceId(32);
    /// 32-byte Spacetime replication/encryption scope identifier.
    pub struct ScopeId(32);
    /// 32-byte entity/record identifier within a scope.
    pub struct EntityId(32);
    /// 32-byte oblivious custody drop tag.
    pub struct DropTag(32);
    /// 32-byte BLAKE3 capsule content digest.
    pub struct CapsuleDigest(32);
    /// 32-byte BLAKE3 Bao Merkle root (`chunk_log = 4`).
    pub struct BaoRoot(32);
    /// 32-byte Android APK signing certificate SHA-256 digest.
    pub struct CertSha256(32);
    /// 32-byte blinded rendezvous routing tag.
    pub struct RendezvousTag(32);
    /// 32-byte S/Kademlia DHT routing/storage key.
    pub struct DhtKey(32);
    /// 32-byte deterministic recovery epoch-0 secret seed.
    pub struct DeterministicEpochSeed(32);
    /// 16-byte parent thread fold identifier.
    pub struct ParentFold(16);
    /// 8-byte scope ratchet epoch tag.
    pub struct EpochTag(8);
    /// 8-byte IBLT/rateless reconciliation root summary.
    pub struct IbltRoot8(8);
    /// 32-byte OSC drop-tag detection key.
    pub struct OscDetectKey(32);
    /// 32-byte preimage nullifier revealed upon custody delivery.
    pub struct NullifierPreimage(32);
    /// 24-byte hash preimage anchor `P_0`.
    pub struct PreimageAnchor24(24);
    /// 16-byte cryptographic nonce/salt.
    pub struct Nonce16(16);
    /// 24-byte XChaCha20-Poly1305 AEAD nonce.
    pub struct Nonce24(24);
    /// 4-byte encrypted vault file magic header.
    pub struct MagicHeader4(4);
    /// 32-byte content-addressed media blob identifier (`BLAKE3("mycelium-cas-cid", mime || 0x00 || plaintext)`).
    pub struct CasCid(32);
    /// 32-byte BLAKE3 checkpoint digest anchoring a Chained-AEAD WAL.
    pub struct WalBaseDigest(32);
}

/// Cryptographic domain separator for Chained-AEAD WAL encryption keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalKeyDomain {
    /// Local P2P mesh backend WAL (`mycelium-local-social-wal-key`).
    LocalMesh,
    /// Client-server hub backend WAL (`mycelium-hub-client-wal-key`).
    HubClient,
}

impl WalKeyDomain {
    #[inline]
    #[must_use]
    pub const fn context_str(self) -> &'static str {
        match self {
            Self::LocalMesh => "mycelium-local-social-wal-key",
            Self::HubClient => "mycelium-hub-client-wal-key",
        }
    }
}

/// Typed borrowed slice of CBOR-encoded WAL entry bytes.
#[derive(Clone, Copy, Debug)]
pub struct WalEntrySlice<'a>(&'a [u8]);

impl<'a> WalEntrySlice<'a> {
    #[inline]
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    #[inline]
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

impl PrincipalId {
    #[inline]
    #[must_use]
    pub const fn from_root_id(root: RootId) -> Self {
        Self::from_raw_bytes(root.into_bytes())
    }
    #[inline]
    #[must_use]
    pub const fn from_device_id(device: DeviceId) -> Self {
        Self::from_raw_bytes(device.into_bytes())
    }
    #[inline]
    #[must_use]
    pub const fn from_peer_id(peer: PeerId) -> Self {
        Self::from_raw_bytes(peer.0)
    }
    #[inline]
    #[must_use]
    pub const fn to_peer_id(self) -> PeerId {
        PeerId(self.into_bytes())
    }
    #[inline]
    #[must_use]
    pub const fn from_pseudonym_id(pseudonym: PseudonymPrincipalId) -> Self {
        Self::from_raw_bytes(pseudonym.0)
    }
}

impl ScopeId {
    /// Deterministic ambient Local proximity board scope identifier.
    #[must_use]
    pub fn local_board() -> Self {
        Self::from_raw_bytes(blake3::derive_key("mycelium-local-board-scope-id", b"mycelium-local-proximity-board"))
    }
    /// Derive a group scope identifier from a typed [`GroupId`] and [`ScopeTier`].
    #[must_use]
    pub fn from_group_id(group_id: GroupId, tier: ScopeTier) -> Self {
        Self::group(CapsuleDigest::from_raw_bytes(group_id.0), tier)
    }
    #[must_use] pub fn self_root(root: RootId) -> Self { Self::from_raw_bytes(SpacetimeScope::self_root(root.as_bytes())) }
    #[must_use] pub fn pair(a: RootId, b: RootId) -> Self { Self::from_raw_bytes(SpacetimeScope::pair(a.as_bytes(), b.as_bytes())) }
    #[must_use] pub fn system_control(root: RootId) -> Self { Self::from_raw_bytes(SpacetimeScope::system_control(root.as_bytes())) }
    #[must_use] pub fn group(genesis: CapsuleDigest, tier: ScopeTier) -> Self { Self::from_raw_bytes(SpacetimeScope::group(genesis.as_bytes(), tier.get())) }
    #[must_use] pub fn feed(author: RootId, ring: FeedRing) -> Self { Self::from_raw_bytes(SpacetimeScope::feed(author.as_bytes(), ring.get())) }
    #[must_use] pub fn self_recovery(secret: &RecoverySecret) -> (Self, DeterministicEpochSeed) {
        let (s, e) = SpacetimeScope::self_recovery(secret.as_bytes());
        (Self::from_raw_bytes(s), DeterministicEpochSeed::from_raw_bytes(e))
    }
    #[inline] #[must_use] pub const fn to_deterministic_seed(self) -> mycelium_caps::DeterministicScopeSeed {
        mycelium_caps::DeterministicScopeSeed::from_bytes(self.into_bytes())
    }
}

impl DeterministicEpochSeed {
    #[inline] #[must_use] pub const fn to_caps_seed(self) -> mycelium_caps::DeterministicScopeSeed {
        mycelium_caps::DeterministicScopeSeed::from_bytes(self.into_bytes())
    }
}

impl EpochTag {
    #[inline] #[must_use] pub const fn to_caps_tag(self) -> mycelium_caps::EpochTag8 {
        mycelium_caps::EpochTag8::from_bytes(self.into_bytes())
    }
    #[inline] #[must_use] pub const fn from_caps_tag(tag: mycelium_caps::EpochTag8) -> Self {
        Self::from_raw_bytes(tag.into_bytes())
    }
}

impl PreimageAnchor24 {
    #[inline] #[must_use] pub const fn to_caps_anchor(self) -> mycelium_caps::PreimageAnchor24 {
        mycelium_caps::PreimageAnchor24::from_bytes(self.into_bytes())
    }
    #[inline] #[must_use] pub const fn from_caps_anchor(anchor: mycelium_caps::PreimageAnchor24) -> Self {
        Self::from_raw_bytes(anchor.into_bytes())
    }
}

impl BaoRoot {
    pub fn from_hex_str(raw: &str) -> Result<Self, UiError> { parse_bao_root_hex(raw).map(Self::from_raw_bytes) }
}

/// Canonical 32-byte `MYCBAO11` Bao Merkle root digest alias used by silent indictment purges.
pub type BaoRootDigest = BaoRoot;

/// Application-blind silent indictment purge directive.
///
/// Instructs the [`super::port::SpacetimeBackend`] to quietly purge, zeroize, and
/// block future admission of matching [`EntityId`] records/custody slots and
/// [`BaoRootDigest`] CAS/transfer payloads with `0` UI notifications or toasts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndictmentSilentPurge {
    pub entities: Vec<EntityId>,
    pub bao_roots: Vec<BaoRootDigest>,
}

impl IndictmentSilentPurge {
    /// Construct a new [`IndictmentSilentPurge`] from target entity IDs and Bao roots.
    #[inline]
    #[must_use]
    pub fn new(entities: Vec<EntityId>, bao_roots: Vec<BaoRootDigest>) -> Self {
        Self { entities, bao_roots }
    }

    /// Returns `true` iff both `entities` and `bao_roots` are empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty() && self.bao_roots.is_empty()
    }
}

/// Ordered social introduction / voucher lineage (`hop 0` direct introducer -> deeper ancestors)
/// attenuated during a Tier-3 network-wide indictment slash.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VoucherChain(pub Vec<RootId>);

impl VoucherChain {
    /// Construct a [`VoucherChain`] from an ordered vector of voucher [`RootId`]s.
    #[inline]
    #[must_use]
    pub fn new(vouchers: Vec<RootId>) -> Self {
        Self(vouchers)
    }

    /// Borrow the ordered slice of voucher [`RootId`]s.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[RootId] {
        &self.0
    }

    /// Returns `true` iff no vouchers are listed.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl DhtKey {
    #[must_use] pub fn for_root(root: RootId) -> Self {
        Self::from_raw_bytes(crate::transport::dht_key_for_root(root.as_bytes()))
    }
    #[must_use] pub fn for_handle(handle: &FabricHandle) -> Self {
        Self::from_raw_bytes(crate::transport::dht_key_for_handle(handle.normalized_key()))
    }
}

impl NullifierPreimage {
    /// Derive the outer custody [`EntityId`] (`BLAKE3(nullifier_preimage)`).
    #[must_use] pub fn outer_entity_id(&self) -> EntityId { EntityId::from_raw_bytes(*blake3::hash(self.as_bytes()).as_bytes()) }
}

// ============================================================================
// 2. Typed Numerics, HLC Causality, Fixed-Point Physics & Typed Flags
// ============================================================================

define_typed_uint! {
    pub struct HlcPhysicalMs(u64);
    pub struct HlcLogical(u32);
    pub struct UnixSecs(u64);
    pub struct DurationMs(u64);
    pub struct RetentionSecs(u64);
    pub struct EpochNum(u64);
    pub struct RatchetSeq(u64);
    pub struct ProfileRevision(u64);
    pub struct BackupRevision(u64);
    pub struct ManifestEpoch(u64);
    pub struct ApkVersionCode(u64);
    pub struct ChunkGroupIndex(u32);
    pub struct SymbolIndex(u32);
    pub struct SymbolCount(usize);
    pub struct RecordCount(usize);
    pub struct PeerCount(usize);
    pub struct DeviceCount(usize);
    pub struct BranchCount(usize);
    pub struct UnicastPort(u16);
    pub struct IpPrefixBucket(u32);
    pub struct ScopeTier(u8);
    pub struct FeedRing(u8);
    pub struct TraceSeq(u64);
    pub struct ConductanceQ16(u64);
    pub struct WorkKib(u64);
    pub struct ElapsedSecs(u64);
    pub struct MbmlRatioQ16(u32);
    pub struct EigenTrustQ32(u32);
    pub struct BurdenEwmaBps(u64);
    pub struct ByteCount(u64);
    pub struct SeptalAtpCount(u32);
    pub struct CausalSeq(u64);
    pub struct PersistenceGen(u64);
    pub struct VaultVersion(u32);
    pub struct PayloadSize32(u32);
    pub struct RttMs(u32);
    pub struct RadarTimestampMs(u64);
    pub struct WalFrameCount(u64);
    pub struct WalByteCount(u64);
    pub struct TableSlotCap(usize);
    pub struct CapsuleBudgetDelta(usize);
}

define_typed_sint! {
    pub struct ClockSkewMs(i64);
    pub struct ClockOffsetMs(i64);
}
impl DurationMs {
    #[inline] #[must_use] pub const fn as_duration(self) -> std::time::Duration { std::time::Duration::from_millis(self.0) }
}

/// Completion disposition of an algebraic $F_2^{64}$ rateless IBLT peeling round.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum PeelCompletion {
    Clean,
    Incomplete,
}

impl PeelCompletion {
    #[inline] #[must_use] pub const fn from_complete(complete: bool) -> Self {
        if complete { Self::Clean } else { Self::Incomplete }
    }
    #[inline] #[must_use] pub const fn is_clean(self) -> bool { matches!(self, Self::Clean) }
}

/// Peer affinity classification for conserved Spray-and-Focus custody hop splitting.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum SprayHopAffinity {
    CloserOrTrusted,
    Unrelated,
}

impl SprayHopAffinity {
    #[inline] #[must_use] pub const fn from_closer_or_trusted(flag: bool) -> Self {
        if flag { Self::CloserOrTrusted } else { Self::Unrelated }
    }
    #[inline] #[must_use] pub const fn is_closer_or_trusted(self) -> bool {
        matches!(self, Self::CloserOrTrusted)
    }
}

/// Zeroization policy when evicting or silently purging a stored capsule slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum CapsuleZeroizeMode {
    ZeroizeSecrets,
    RetainMetadataOnly,
}

impl CapsuleZeroizeMode {
    #[inline] #[must_use] pub const fn should_zeroize(self) -> bool {
        matches!(self, Self::ZeroizeSecrets)
    }
}

/// Attenuated `SpeaksFor` capability bitmask (`mycelium_caps::CAP_*`) held by a leaf principal.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilityRights(u16);

impl CapabilityRights {
    pub const NONE: Self = Self(0);
    #[inline] #[must_use] pub const fn from_bits(bits: u16) -> Self { Self(bits) }
    #[inline] #[must_use] pub const fn primary_device() -> Self { Self(CAP_PRESET_PRIMARY_DEVICE) }
    #[inline] #[must_use] pub const fn restricted_device() -> Self { Self(CAP_PRESET_RESTRICTED_DEVICE) }
    #[inline] #[must_use] pub const fn blind_infra_box() -> Self { Self(CAP_PRESET_BLIND_INFRA_BOX) }
    #[inline] #[must_use] pub const fn bits(self) -> u16 { self.0 }
    #[inline] #[must_use] pub const fn holds(self, required: Self) -> bool { (self.0 & required.0) == required.0 }
    #[inline] #[must_use] pub const fn holds_read_decrypt(self) -> bool { (self.0 & CAP_READ_DECRYPT) == CAP_READ_DECRYPT }
    #[inline] #[must_use] pub const fn holds_author_content(self) -> bool { (self.0 & CAP_AUTHOR_CONTENT) == CAP_AUTHOR_CONTENT }
    #[inline] #[must_use] pub const fn holds_relay_transit(self) -> bool { (self.0 & CAP_RELAY_TRANSIT) == CAP_RELAY_TRANSIT }
    #[inline] #[must_use] pub const fn holds_blind_custody(self) -> bool { (self.0 & CAP_BLIND_CUSTODY) == CAP_BLIND_CUSTODY }
    #[inline] #[must_use] pub const fn holds_cas_pin(self) -> bool { (self.0 & CAP_CAS_PIN) == CAP_CAS_PIN }
}
impl Default for CapabilityRights { #[inline] fn default() -> Self { Self::primary_device() } }

/// Leaf principal hardware attestation posture tier (`mycelium_caps::HardwarePostureTier`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttestationPosture(HardwarePostureTier);

impl AttestationPosture {
    #[inline] #[must_use] pub const fn from_tier(tier: HardwarePostureTier) -> Self { Self(tier) }
    #[inline] #[must_use] pub const fn unattested_software() -> Self { Self(HardwarePostureTier::UnattestedSoftware) }
    #[inline] #[must_use] pub const fn hardware_tee() -> Self { Self(HardwarePostureTier::HardwareTee) }
    #[inline] #[must_use] pub const fn dedicated_hsm() -> Self { Self(HardwarePostureTier::DedicatedHsm) }
    #[inline] #[must_use] pub const fn tier(self) -> HardwarePostureTier { self.0 }
    #[inline] #[must_use] pub const fn as_u8(self) -> u8 { self.0.as_u8() }
    #[inline] #[must_use] pub const fn is_hardware_attested(self) -> bool { self.0.is_hardware_attested() }
}
impl Default for AttestationPosture { #[inline] fn default() -> Self { Self::hardware_tee() } }

/// Strictly non-zero custody spray quota (`>= 1`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
#[serde(transparent)]
pub struct SprayQuota(u8);

impl SprayQuota {
    pub const MIN: Self = Self(1);
    #[inline] #[must_use] pub const fn new_clamped(val: u8) -> Self { Self(if val == 0 { 1 } else { val }) }
    pub fn try_new(val: u8) -> Result<Self, UiError> {
        if val == 0 { return Err(UiError::InvalidIpcRequest("SprayQuota must be at least 1".into())); }
        Ok(Self(val))
    }
    #[inline] #[must_use] pub const fn get(self) -> u8 { self.0 }
}
impl Default for SprayQuota { #[inline] fn default() -> Self { Self::MIN } }
impl<'de> Deserialize<'de> for SprayQuota {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_new(u8::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Entangled Hybrid Logical Clock instant `(physical, logical)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug, Serialize, Deserialize)]
pub struct HlcInstant {
    pub physical: HlcPhysicalMs,
    pub logical: HlcLogical,
}

impl HlcInstant {
    #[inline] #[must_use] pub const fn new(physical: HlcPhysicalMs, logical: HlcLogical) -> Self { Self { physical, logical } }
    #[inline] #[must_use] pub const fn zero() -> Self { Self { physical: HlcPhysicalMs::ZERO, logical: HlcLogical::ZERO } }
    #[must_use] pub fn tick_wall(self, proper_now: HlcPhysicalMs) -> Self {
        let (p, l) = SpacetimeCapsuleHeader::tick_hlc(self.physical.get(), self.logical.get(), proper_now.get());
        Self::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
    }
    #[must_use] pub fn observe_remote(self, proper_now: HlcPhysicalMs, remote: Self) -> Self {
        let (p, l) = SpacetimeCapsuleHeader::observe_remote_hlc(
            self.physical.get(), self.logical.get(), remote.physical.get(), remote.logical.get(), proper_now.get(),
        );
        Self::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
    }
    #[must_use] pub fn tick_causal(self, proper_now: HlcPhysicalMs) -> Self {
        let (p, l) = SpacetimeCapsuleHeader::causal_tick_and_observe(
            self.physical.get(), self.logical.get(), proper_now.get(), 0, 0, false,
        );
        Self::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
    }
    #[must_use] pub fn observe_causal(self, proper_now: HlcPhysicalMs, remote: Self) -> Self {
        let (p, l) = SpacetimeCapsuleHeader::causal_tick_and_observe(
            self.physical.get(), self.logical.get(), proper_now.get(), remote.physical.get(), remote.logical.get(), true,
        );
        Self::new(HlcPhysicalMs::new(p), HlcLogical::new(l))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PairModeKind { StandingContact, SoftBridge }
impl PairModeKind { #[inline] #[must_use] pub const fn is_soft_bridge(self) -> bool { matches!(self, Self::SoftBridge) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PurgeDisposition { DisconnectOnly, BlockRoot, DissolveFriendship }
impl PurgeDisposition {
    #[inline] #[must_use] pub const fn blocks_root(self) -> bool { matches!(self, Self::BlockRoot) }
    #[inline] #[must_use] pub const fn revokes_transport_peer(self) -> bool { matches!(self, Self::DisconnectOnly | Self::BlockRoot) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AppVisibility { Foreground, Background }
impl AppVisibility { #[inline] #[must_use] pub const fn is_foreground(self) -> bool { matches!(self, Self::Foreground) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CustodyAckTracking { Tracked, Untracked }
impl CustodyAckTracking { #[inline] #[must_use] pub const fn is_tracked(self) -> bool { matches!(self, Self::Tracked) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RecordEditKind { Genesis, Edit }
impl RecordEditKind { #[inline] #[must_use] pub const fn is_edit(self) -> bool { matches!(self, Self::Edit) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RelayClearPolicy { PreserveOrReplace, ClearAll }
impl RelayClearPolicy { #[inline] #[must_use] pub const fn clears_all(self) -> bool { matches!(self, Self::ClearAll) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum InstallConsent { Consented, NotConsented }
impl InstallConsent { #[inline] #[must_use] pub const fn is_consented(self) -> bool { matches!(self, Self::Consented) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ApkSeederRole { ApexSeeder, ChecksumWitness }
impl ApkSeederRole { #[inline] #[must_use] pub const fn is_apex_seeder(self) -> bool { matches!(self, Self::ApexSeeder) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TraceMediumKind { DirectIp, ProximityL2, BlindRelay }
impl TraceMediumKind {
    #[inline] #[must_use] pub const fn from_link_medium(medium: LinkMedium) -> Self {
        match medium {
            LinkMedium::LanMulticast => Self::DirectIp,
            LinkMedium::BleProximity(_) | LinkMedium::WifiProximity(_) => Self::ProximityL2,
            LinkMedium::WanOverlay => Self::BlindRelay,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RecoveryRotationPolicy { PreserveExisting, RotateSecret }
impl RecoveryRotationPolicy { #[inline] #[must_use] pub const fn is_rotate(self) -> bool { matches!(self, Self::RotateSecret) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HelloDirection { Initial, Reply }
impl HelloDirection { #[inline] #[must_use] pub const fn is_reply(self) -> bool { matches!(self, Self::Reply) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NodeRoleMode { SovereignClient, HeadlessRelay }
impl NodeRoleMode { #[inline] #[must_use] pub const fn is_relay(self) -> bool { matches!(self, Self::HeadlessRelay) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OnlineStatus { Online, Offline }
impl OnlineStatus { #[inline] #[must_use] pub const fn is_online(self) -> bool { matches!(self, Self::Online) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RevocationStatus { Active, Revoked }
impl RevocationStatus { #[inline] #[must_use] pub const fn is_revoked(self) -> bool { matches!(self, Self::Revoked) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VaultLockStatus { Unlocked, Locked }
impl VaultLockStatus { #[inline] #[must_use] pub const fn is_unlocked(self) -> bool { matches!(self, Self::Unlocked) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ZoneOnlineStatus { Online, Offline }
impl ZoneOnlineStatus { #[inline] #[must_use] pub const fn is_online(self) -> bool { matches!(self, Self::Online) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BackupPresence { Present, Absent }
impl BackupPresence { #[inline] #[must_use] pub const fn is_present(self) -> bool { matches!(self, Self::Present) } }

/// Handover mode for physical network transitions (e.g. Wi-Fi <-> 5G CGNAT).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NetworkHandoverMode { NormalSync, ForceHandoverRebind }
impl NetworkHandoverMode {
    #[inline] #[must_use] pub const fn forces_rebind(self) -> bool { matches!(self, Self::ForceHandoverRebind) }
}
/// Semantic alias for [`NetworkHandoverMode`].
pub type HandoverDisposition = NetworkHandoverMode;

/// Policy governing whether inbound peers dialing the shareable `standing_invite_psk`
/// are quarantined as `SoftBridge` / `EphemeralBridge` until explicitly accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum InboundInviteQuarantine {
    #[default]
    AcceptAsStanding,
    QuarantineUntilAccepted,
}
impl InboundInviteQuarantine {
    #[inline] #[must_use] pub const fn is_quarantined(self) -> bool { matches!(self, Self::QuarantineUntilAccepted) }
}

/// Typed wrapper over local interface IP candidates passed across `SpacetimeBackend` seams.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIpList(Vec<IpAddr>);
impl LocalIpList {
    #[inline] #[must_use] pub const fn empty() -> Self { Self(Vec::new()) }
    #[inline] #[must_use] pub fn from_vec(ips: Vec<IpAddr>) -> Self { Self(ips) }
    #[inline] #[must_use] pub fn into_vec(self) -> Vec<IpAddr> { self.0 }
    #[inline] #[must_use] pub fn as_slice(&self) -> &[IpAddr] { &self.0 }
    #[inline] #[must_use] pub fn is_empty(&self) -> bool { self.0.is_empty() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MulticastPermission { Permitted, Denied }
impl MulticastPermission { #[inline] #[must_use] pub const fn is_permitted(self) -> bool { matches!(self, Self::Permitted) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExplicitScopeChanged { Unchanged, RotatedOrUpdated }
impl ExplicitScopeChanged { #[inline] #[must_use] pub const fn is_changed(self) -> bool { matches!(self, Self::RotatedOrUpdated) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EmitFabricEvents { Emit, Silent }
impl EmitFabricEvents { #[inline] #[must_use] pub const fn should_emit(self) -> bool { matches!(self, Self::Emit) } }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PersistStatus { #[default] Clean, Dirty }
impl PersistStatus { #[inline] #[must_use] pub const fn is_dirty(self) -> bool { matches!(self, Self::Dirty) } }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PersistMode { Immediate, Batched }
impl PersistMode { #[inline] #[must_use] pub const fn is_immediate(self) -> bool { matches!(self, Self::Immediate) } }

/// Typed echo-reply disposition for pairwise OSC secret convergence (`PrincipalHello` / KEM `0x02`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OscEchoDisposition { #[default] NoEcho, EchoReply }
impl OscEchoDisposition {
    #[inline] #[must_use] pub const fn needs_echo_reply(self) -> bool { matches!(self, Self::EchoReply) }
}

/// Typed persistence and echo-reply outcome returned by pairwise OSC secret convergence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OscHelloSyncOutcome {
    persist: PersistStatus,
    echo: OscEchoDisposition,
}
impl OscHelloSyncOutcome {
    pub const CLEAN_NO_ECHO: Self = Self { persist: PersistStatus::Clean, echo: OscEchoDisposition::NoEcho };
    #[inline] #[must_use] pub const fn new(persist: PersistStatus, echo: OscEchoDisposition) -> Self { Self { persist, echo } }
    #[inline] #[must_use] pub const fn persist_status(self) -> PersistStatus { self.persist }
    #[inline] #[must_use] pub const fn needs_echo_reply(self) -> bool { self.echo.needs_echo_reply() }
}

/// Typed infrastructure capability indicator (`CAP_RELAY_TRANSIT` / `CAP_BLIND_CUSTODY`)
/// passed into dual-plane conductance evaluation with zero raw `bool` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum InfraCapabilityHeld { Held, Missing }
impl InfraCapabilityHeld {
    #[inline] #[must_use] pub const fn is_held(self) -> bool { matches!(self, Self::Held) }
}

// ============================================================================
// 2b. Proximity, Pseudonym, RLN, Emergent Gossip & Governance Newtypes
// ============================================================================

/// Opt-in flag controlling whether ambient `Local` proximity board capsules
/// materialize plaintext records locally (defaults to [`Self::OPTED_IN`] / `true`;
/// users may opt out, in which case `LocalBoardOptIn(false)` zeroizes the ambient key,
/// purges materialized proximity records, and continues bounded blind custody relay).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LocalBoardOptIn(pub bool);

impl Default for LocalBoardOptIn {
    #[inline]
    fn default() -> Self {
        Self::OPTED_IN
    }
}

impl LocalBoardOptIn {
    pub const OPTED_OUT: Self = Self(false);
    pub const OPTED_IN: Self = Self(true);
    #[inline] #[must_use] pub const fn new(opted_in: bool) -> Self { Self(opted_in) }
    #[inline] #[must_use] pub const fn is_opted_in(self) -> bool { self.0 }
}

/// Strongly-typed moderation standing for a local/pseudonymous author (`Allowed` vs `SlashedOrBlocked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActorModerationState {
    Allowed,
    SlashedOrBlocked,
}

impl ActorModerationState {
    #[inline]
    #[must_use]
    pub const fn from_slashed_or_blocked(is_slashed_or_blocked: bool) -> Self {
        if is_slashed_or_blocked {
            Self::SlashedOrBlocked
        } else {
            Self::Allowed
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_slashed_or_blocked(self) -> bool {
        matches!(self, Self::SlashedOrBlocked)
    }
}

/// Strongly-typed 32-byte group identifier (`BLAKE3` genesis commitment).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GroupId(pub [u8; 32]);

impl GroupId {
    pub const LEN: usize = 32;
    #[inline] #[must_use] pub const fn zero() -> Self { Self([0u8; 32]) }
    #[inline] #[must_use] pub const fn from_raw_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }
    #[inline] #[must_use] pub const fn into_bytes(self) -> [u8; 32] { self.0 }
    #[must_use] pub fn to_hex(&self) -> String { hex::encode(self.0) }
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> {
        let arr: [u8; 32] = slice
            .try_into()
            .map_err(|_| UiError::InvalidIpcRequest(format!("GroupId requires 32 bytes, got {}", slice.len())))?;
        Ok(Self(arr))
    }
    pub fn try_from_hex(hex_str: &str) -> Result<Self, UiError> {
        let trimmed = hex_str.trim();
        if trimmed.len() != 64 {
            return Err(UiError::InvalidIpcRequest(format!("GroupId requires 64 hex chars, got {}", trimmed.len())));
        }
        let decoded = hex::decode(trimmed).map_err(|e| UiError::InvalidIpcRequest(format!("invalid GroupId hex: {e}")))?;
        Self::try_from_slice(&decoded)
    }
}
impl From<[u8; 32]> for GroupId { #[inline] fn from(v: [u8; 32]) -> Self { Self(v) } }
impl From<GroupId> for [u8; 32] { #[inline] fn from(v: GroupId) -> Self { v.0 } }
impl fmt::Debug for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "GroupId({})", hex::encode(&self.0[..4])) }
}
impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&hex::encode(self.0)) }
}

/// Strongly-typed 32-byte compressed Edwards25519 epoch-scoped bLSAG key image `I_e`.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyImage32(pub [u8; 32]);

impl KeyImage32 {
    pub const LEN: usize = 32;
    #[inline] #[must_use] pub const fn zero() -> Self { Self([0u8; 32]) }
    #[inline] #[must_use] pub const fn from_raw_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }
    #[inline] #[must_use] pub const fn into_bytes(self) -> [u8; 32] { self.0 }
    #[must_use] pub fn to_hex(&self) -> String { hex::encode(self.0) }
    #[must_use] pub fn pseudonym_principal_id(&self) -> PseudonymPrincipalId { PseudonymPrincipalId::from_key_image(&self.0) }
}
impl From<[u8; 32]> for KeyImage32 { #[inline] fn from(v: [u8; 32]) -> Self { Self(v) } }
impl From<KeyImage32> for [u8; 32] { #[inline] fn from(v: KeyImage32) -> Self { v.0 } }
impl fmt::Debug for KeyImage32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "KeyImage32({})", hex::encode(&self.0[..4])) }
}
impl fmt::Display for KeyImage32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&hex::encode(self.0)) }
}

/// Typed delivery-acknowledgment record pairing an acknowledged [`EntityId`]
/// with its causal acknowledgment timestamp [`HlcPhysicalMs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AckedCustodyRecord {
    pub entity_id: EntityId,
    pub acked_ms: HlcPhysicalMs,
}

impl AckedCustodyRecord {
    #[inline]
    #[must_use]
    pub const fn new(entity_id: EntityId, acked_ms: HlcPhysicalMs) -> Self {
        Self { entity_id, acked_ms }
    }
}

/// Strongly-typed link-layer egress medium tag (`mycelium_data::LINK_MEDIUM_*`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkMediumTag(pub u8);

impl LinkMediumTag {
    pub const BLE_PROXIMITY: Self = Self(LINK_MEDIUM_BLE_PROXIMITY);
    pub const WIFI_PROXIMITY: Self = Self(LINK_MEDIUM_WIFI_PROXIMITY);
    pub const LAN_MULTICAST: Self = Self(LINK_MEDIUM_LAN_MULTICAST);
    pub const WAN_OVERLAY: Self = Self(LINK_MEDIUM_WAN_OVERLAY);
    #[inline] #[must_use] pub const fn new(tag: u8) -> Self { Self(tag) }
    #[inline] #[must_use] pub const fn get(self) -> u8 { self.0 }
    #[inline] #[must_use] pub const fn is_proximity(self) -> bool {
        self.0 == LINK_MEDIUM_BLE_PROXIMITY || self.0 == LINK_MEDIUM_WIFI_PROXIMITY || self.0 == LINK_MEDIUM_LAN_MULTICAST
    }
    #[inline] #[must_use] pub const fn from_link_medium(medium: LinkMedium) -> Self {
        Self(medium.egress_tag())
    }
    #[must_use]
    pub fn from_socket_addr(addr: &SocketAddr, is_relayed: bool) -> Self {
        Self::from_link_medium(LinkMedium::classify(addr, is_relayed))
    }
    #[must_use]
    pub fn from_endpoint_spec(spec: &EndpointSpec) -> Self {
        spec.as_str()
            .parse::<SocketAddr>()
            .map_or(Self::WAN_OVERLAY, |addr| Self::from_socket_addr(&addr, false))
    }
}
impl Default for LinkMediumTag { #[inline] fn default() -> Self { Self::WAN_OVERLAY } }

/// Strongly-typed count of observed nearby physical neighbors for proximity density damping.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LocalDensityCount(pub u16);

impl LocalDensityCount {
    pub const ZERO: Self = Self(0);
    #[inline] #[must_use] pub const fn new(count: u16) -> Self { Self(count) }
    #[inline] #[must_use] pub const fn get(self) -> u16 { self.0 }
}

/// Strongly-typed count of fresh independent corroborations boosting proximity conductance.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CorroborationCount(pub u16);

impl CorroborationCount {
    pub const ZERO: Self = Self(0);
    #[inline] #[must_use] pub const fn new(count: u16) -> Self { Self(count) }
    #[inline] #[must_use] pub const fn get(self) -> u16 { self.0 }
}

/// Strongly-typed scope population count for continuous $O(\log N)$ emergent gossip fanout.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ScopePopulation(pub usize);

impl ScopePopulation {
    pub const ZERO: Self = Self(0);
    #[inline] #[must_use] pub const fn new(population: usize) -> Self { Self(population) }
    #[inline] #[must_use] pub const fn get(self) -> usize { self.0 }
}

/// Strongly-typed `Q0.16` proximity propagation conductance (`0..=65_535`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProximityConductanceQ16(pub u16);

impl ProximityConductanceQ16 {
    pub const ZERO: Self = Self(0);
    pub const FULL: Self = Self(u16::MAX);
    #[inline] #[must_use] pub const fn new(q16: u16) -> Self { Self(q16) }
    #[inline] #[must_use] pub const fn get(self) -> u16 { self.0 }
    #[inline] #[must_use] pub const fn is_extinguished(self) -> bool { self.0 == 0 }
}

/// Strongly-typed total steward count in a multi-steward BFT TreeKEM group.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StewardCount(pub usize);

impl StewardCount {
    pub const ZERO: Self = Self(0);
    #[inline] #[must_use] pub const fn new(count: usize) -> Self { Self(count) }
    #[inline] #[must_use] pub const fn get(self) -> usize { self.0 }
}

/// Strongly-typed count of verified steward cosigners authorizing an epoch rotation.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StewardCosignerCount(pub usize);

impl StewardCosignerCount {
    pub const ZERO: Self = Self(0);
    #[inline] #[must_use] pub const fn new(count: usize) -> Self { Self(count) }
    #[inline] #[must_use] pub const fn get(self) -> usize { self.0 }
}

/// Strongly-typed RLN burst threshold $K$ (maximum distinct posts per burst window before slash).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RlnThresholdK(pub u8);

impl RlnThresholdK {
    pub const DEFAULT: Self = Self(RLN_DEFAULT_BURST_THRESHOLD);
    #[inline] #[must_use] pub const fn new(k: u8) -> Self { Self(k) }
    #[inline] #[must_use] pub const fn get(self) -> u8 { self.0 }
}
impl Default for RlnThresholdK { #[inline] fn default() -> Self { Self::DEFAULT } }

// ============================================================================
// 3. Validated Non-String Text & Endpoint Types ("Parse, Don't Validate!")
// ============================================================================

fn normalize_handle_key_checked(raw: &str) -> Result<String, UiError> {
    crate::identity_text::validate_social_handle(raw)
}

fn validate_display_name(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) { return Err(UiError::InvalidIpcRequest("display name cannot contain controls".into())); }
    if trimmed.chars().count() > 128 { return Err(UiError::InvalidIpcRequest("display name exceeds 128 characters".into())); }
    Ok(trimmed.to_string())
}

fn validate_profile_bio(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.chars().any(|c| c == '\0' || (c.is_control() && c != '\n' && c != '\t')) {
        return Err(UiError::InvalidIpcRequest("profile bio contains forbidden controls".into()));
    }
    if trimmed.chars().count() > 1024 { return Err(UiError::InvalidIpcRequest("profile bio exceeds 1024 characters".into())); }
    Ok(trimmed.to_string())
}

fn validate_device_label(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.chars().count() > 64 {
        return Err(UiError::InvalidIpcRequest("device label must be 1..=64 non-control characters".into()));
    }
    Ok(trimmed.to_string())
}

fn validate_state_namespace(raw: &str) -> Result<String, UiError> {
    if raw.is_empty() || raw.len() > 64 || raw == "." || raw == ".." || raw.contains("..")
        || !raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(UiError::InvalidIpcRequest("state namespace must be 1..=64 safe `[a-zA-Z0-9_.-]` chars".into()));
    }
    Ok(raw.to_string())
}

fn is_mime_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-')
}

fn validate_mime_type(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 127 || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(UiError::InvalidIpcRequest("MIME type must be 1..=127 non-whitespace ASCII chars".into()));
    }
    let Some((ty, sub)) = trimmed.split_once('/') else {
        return Err(UiError::InvalidIpcRequest("MIME type must have `type/subtype` structure".into()));
    };
    if ty.is_empty() || sub.is_empty() || sub.contains('/') || !ty.bytes().all(is_mime_token_byte) || !sub.bytes().all(is_mime_token_byte) {
        return Err(UiError::InvalidIpcRequest("invalid MIME `type/subtype` token".into()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_endpoint_spec(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(|c| c == '\0' || c.is_whitespace() || c.is_control()) {
        return Err(UiError::InvalidIpcRequest("endpoint spec must be 1..=256 non-whitespace chars".into()));
    }
    Ok(trimmed.to_string())
}

fn validate_pair_ticket_uri(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > PAIR_URI_MAX_ASCII_BYTES * 2 || !trimmed.starts_with("myc://") {
        return Err(UiError::InvalidIpcRequest("pairing ticket URI must start with `myc://` and fit bounds".into()));
    }
    let _ = LivePairTicket::decode_uri(trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_mycblob_uri_str(raw: &str) -> Result<String, UiError> {
    let rest = raw.trim().strip_prefix("mycblob://").ok_or_else(|| UiError::InvalidMycblobUri("missing `mycblob://`".into()))?;
    let (root_hex, asset_raw) = rest.split_once('/').ok_or_else(|| UiError::InvalidMycblobUri("missing `<64hex>/<filename>`".into()))?;
    let root = BaoRoot::from_hex_str(root_hex)?;
    if root.is_zero() { return Err(UiError::InvalidMycblobUri("Bao root must not be zero".into())); }
    let asset = AssetFilename::try_from_str(asset_raw)?;
    Ok(format!("mycblob://{}/{}", root.to_hex(), asset.as_str()))
}

fn validate_temp_dir_prefix(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(UiError::InvalidIpcRequest(
            "TempDirPrefix must be 1..=32 safe `[a-zA-Z0-9_-]` chars".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_ula_ipv6_addr(raw: &str) -> Result<String, UiError> {
    let trimmed = raw.trim();
    let parsed: Ipv6Addr = trimmed
        .parse()
        .map_err(|_| UiError::InvalidIpcRequest(format!("invalid IPv6 address `{trimmed}`")))?;
    Ok(parsed.to_string())
}

fn validate_display_name_hint(raw: &str) -> Result<String, UiError> {
    let trimmed = crate::identity_text::sanitize_display_name(raw, 512, 128);
    if trimmed.is_empty() {
        return Err(UiError::InvalidIpcRequest("display name hint cannot be empty".into()));
    }
    Ok(trimmed)
}

define_validated_str! {
    pub struct FabricHandle => normalize_handle_key_checked;
    #[derive(Default)]
    pub struct DisplayName => validate_display_name;
    pub struct DisplayNameHint => validate_display_name_hint;
    #[derive(Default)]
    pub struct ProfileBio => validate_profile_bio;
    pub struct DeviceLabel => validate_device_label;
    pub struct StateNamespace => validate_state_namespace;
    pub struct AssetFilename => validate_asset_path;
    pub struct MimeType => validate_mime_type;
    pub struct EndpointSpec => validate_endpoint_spec;
    pub struct PairTicketUri => validate_pair_ticket_uri;
    pub struct MycblobUriString => validate_mycblob_uri_str;
    pub struct TempDirPrefix => validate_temp_dir_prefix;
    pub struct UlaIpv6Addr => validate_ula_ipv6_addr;
}

impl FabricHandle {
    pub fn normalize(raw: &str) -> Result<Self, UiError> {
        let parsed = Self::try_from_str(raw)?;
        Ok(Self(format!("@{}.myc", parsed.normalized_key())))
    }
    pub fn try_from_social_str(raw: &str) -> Result<Self, UiError> { Self::try_from_str(raw) }
    #[must_use] pub fn normalized_key(&self) -> &str {
        let without_at = self.0.as_str().strip_prefix('@').unwrap_or(&self.0);
        without_at.strip_suffix(".myc").unwrap_or(without_at)
    }
}
impl Default for FabricHandle { fn default() -> Self { Self("@local-node.myc".to_string()) } }
impl Default for DeviceLabel { fn default() -> Self { Self("Mycelium Device".to_string()) } }
impl Default for EndpointSpec { fn default() -> Self { Self("0.0.0.0:0".to_string()) } }
impl DisplayName {
    #[must_use] pub fn from_handle_fallback(handle: &FabricHandle) -> Self {
        let base = handle.normalized_key();
        let mut chars = base.chars();
        let formatted = match chars.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
            None => "Mycelium User".to_string(),
        };
        Self::from_untrusted_lossy(&formatted)
    }
    #[must_use] pub fn from_untrusted_lossy(raw: &str) -> Self {
        Self(crate::identity_text::sanitize_display_name(raw, 512, 128))
    }
}
impl DisplayNameHint {
    #[must_use] pub fn from_untrusted_opt(raw: &str) -> Option<Self> {
        Self::try_from_str(raw).ok()
    }
    #[must_use] pub fn from_display_name(dn: &DisplayName) -> Option<Self> {
        Self::try_from_str(dn.as_str()).ok()
    }
    #[must_use] pub fn into_display_name(self) -> DisplayName {
        DisplayName::from_untrusted_lossy(self.as_str())
    }
}
impl ProfileBio {
    #[must_use] pub fn from_untrusted_lossy(raw: &str) -> Self {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter(|&c| c != '\0' && (!c.is_control() || c == '\n' || c == '\t'))
            .take(1024)
            .collect();
        Self(cleaned)
    }
}
impl UlaIpv6Addr {
    #[must_use] pub fn from_ipv6(ip: Ipv6Addr) -> Self { Self(ip.to_string()) }
    #[must_use] pub fn to_ipv6(&self) -> Ipv6Addr { self.0.parse().unwrap_or(Ipv6Addr::UNSPECIFIED) }
}
impl AssetFilename {
    #[must_use] pub fn sanitized(raw: Option<&str>, kind: &str, mime: &MimeType) -> Self {
        Self(sanitize_attachment_filename(raw, kind, mime.as_str()))
    }
}
impl EndpointSpec {
    #[must_use] pub fn from_socket_addr(addr: SocketAddr) -> Self { Self(addr.to_string()) }
    #[must_use] pub fn as_socket_addr(&self) -> Option<SocketAddr> { self.0.parse().ok() }
}
impl PairTicketUri {
    pub fn from_ticket(ticket: &LivePairTicket) -> Result<Self, UiError> { ticket.encode_uri().map(Self) }
    pub fn decode_ticket(&self) -> Result<LivePairTicket, UiError> { LivePairTicket::decode_uri(&self.0) }
}
impl MycblobUriString {
    pub fn try_from_parts(bao_root: BaoRoot, filename: &AssetFilename) -> Result<Self, UiError> {
        if bao_root.is_zero() { return Err(UiError::InvalidMycblobUri("Bao root must not be zero".into())); }
        Ok(Self(format!("mycblob://{}/{}", bao_root.to_hex(), filename.as_str())))
    }
    #[must_use] pub fn from_parts(bao_root: BaoRoot, filename: &AssetFilename) -> Self {
        Self::try_from_parts(bao_root, filename).expect("MycblobUriString requires non-zero BaoRoot")
    }
    #[must_use] pub fn parts(&self) -> (BaoRoot, AssetFilename) {
        let rest = self.0.strip_prefix("mycblob://").expect("validated MycblobUriString prefix");
        let (hex_part, file_part) = rest.split_once('/').expect("validated MycblobUriString separator");
        (
            BaoRoot::from_hex_str(hex_part).expect("validated MycblobUriString BaoRoot"),
            AssetFilename::try_from_str(file_part).expect("validated MycblobUriString AssetFilename"),
        )
    }
}

/// Optional validated HTTP `Range` header specification evaluated against object length.
#[derive(Clone, PartialEq, Eq, Hash, Default, Debug)]
pub struct HttpRangeHeader(Option<String>);

impl HttpRangeHeader {
    #[inline] #[must_use] pub const fn none() -> Self { Self(None) }
    pub fn try_from_opt(raw: Option<&str>) -> Result<Self, UiError> {
        match raw { None => Ok(Self(None)), Some(s) => Self::try_from_str(s) }
    }
    pub fn try_from_str(raw: &str) -> Result<Self, UiError> {
        if raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(UiError::InvalidByteRange("HTTP Range header contains control characters".into()));
        }
        let trimmed = raw.trim();
        if trimmed.len() < 7 || trimmed.len() > 128 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
            return Err(UiError::InvalidByteRange(format!("invalid HTTP Range header `{trimmed}`")));
        }
        let _ = parse_http_byte_range(Some(trimmed), u64::MAX)?;
        Ok(Self(Some(trimmed.to_string())))
    }
    #[inline] #[must_use] pub fn as_opt_str(&self) -> Option<&str> { self.0.as_deref() }
    pub fn parse_for_len(&self, total_len: ByteCount) -> Result<Option<ByteRange>, UiError> {
        parse_http_byte_range(self.0.as_deref(), total_len.get())
    }
}
impl Serialize for HttpRangeHeader {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}
impl<'de> Deserialize<'de> for HttpRangeHeader {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_from_opt(Option::<String>::deserialize(d)?.as_deref()).map_err(serde::de::Error::custom)
    }
}

/// Typed S/Kademlia DHT author directory lookup query.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum AuthorDirectoryQuery {
    ByRoot(RootId),
    ByHandle(FabricHandle),
}

impl AuthorDirectoryQuery {
    pub fn parse(raw: &str) -> Result<Option<Self>, UiError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() { return Ok(None); }
        if let Some(hex_part) = trimmed.strip_prefix("root:") {
            return RootId::try_from_hex(hex_part).map(|r| Some(Self::ByRoot(r)));
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return RootId::try_from_hex(trimmed).map(|r| Some(Self::ByRoot(r)));
        }
        FabricHandle::normalize(trimmed).map(|h| Some(Self::ByHandle(h)))
    }
    #[must_use] pub fn dht_key(&self) -> DhtKey {
        match self { Self::ByRoot(r) => DhtKey::for_root(*r), Self::ByHandle(h) => DhtKey::for_handle(h) }
    }
}

/// Typed vault directory path wrapper.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct VaultDirPath(PathBuf);

impl VaultDirPath {
    #[inline] #[must_use] pub fn new(path: PathBuf) -> Self { Self(path) }
    #[inline] #[must_use] pub fn from_path(path: &Path) -> Self { Self(path.to_path_buf()) }
    #[inline] #[must_use] pub fn as_path(&self) -> &Path { &self.0 }
    #[inline] #[must_use] pub fn into_path_buf(self) -> PathBuf { self.0 }
    #[must_use] pub fn join_file(&self, name: VaultFileName) -> PathBuf { self.0.join(name.as_str()) }
    #[must_use] pub fn join_vault_file(&self, name: VaultFileName) -> VaultFilePath { VaultFilePath::new(self.0.join(name.as_str())) }
    #[must_use] pub fn join_apk_stage(&self, ver: ApkVersionCode) -> PathBuf {
        self.0.join(format!("staged-v{}.apk", ver.get()))
    }
    pub fn ensure_dir_exists(&self) -> Result<(), UiError> {
        std::fs::create_dir_all(&self.0)?;
        Ok(())
    }
    pub fn remove_dir_best_effort(&self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
    pub fn create_temp_dir(prefix: &TempDirPrefix) -> Result<Self, UiError> {
        static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mycelium-fabric-{}-{}-{seq}",
            prefix.as_str(),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

/// Compile-time static file name within a [`VaultDirPath`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct VaultFileName(&'static str);
impl VaultFileName {
    #[inline] #[must_use] pub const fn new(name: &'static str) -> Self { Self(name) }
    #[inline] #[must_use] pub const fn as_str(self) -> &'static str { self.0 }
}

/// Typed full file path inside a vault directory (e.g. `.mycwal` or `.mycenc`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct VaultFilePath(PathBuf);
impl VaultFilePath {
    #[inline] #[must_use] pub fn new(path: PathBuf) -> Self { Self(path) }
    #[inline] #[must_use] pub fn as_path(&self) -> &Path { &self.0 }
    #[inline] #[must_use] pub fn into_path_buf(self) -> PathBuf { self.0 }
}

/// Compile-time static domain separation AAD for AEAD-sealed vault blobs.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BlobAad(&'static [u8]);
impl BlobAad {
    #[inline] #[must_use] pub const fn new(aad: &'static [u8]) -> Self { Self(aad) }
    #[inline] #[must_use] pub const fn as_bytes(self) -> &'static [u8] { self.0 }
}

/// Compile-time static KDF context string.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct KdfDomain(&'static str);
impl KdfDomain {
    #[inline] #[must_use] pub const fn new(domain: &'static str) -> Self { Self(domain) }
    #[inline] #[must_use] pub const fn as_str(self) -> &'static str { self.0 }
}

/// Zeroized, redacted passphrase wrapper for unlocking Zone 0/1/2 vaults.
#[derive(Clone)]
pub struct VaultPassphrase(Zeroizing<String>);
impl VaultPassphrase {
    #[inline] #[must_use] pub fn from_str_slice(raw: &str) -> Self { Self(Zeroizing::new(raw.to_string())) }
    #[inline] #[must_use] pub fn from_zeroizing(raw: Zeroizing<String>) -> Self { Self(raw) }
    #[inline] #[must_use] pub fn as_str(&self) -> &str { &self.0 }
    #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { self.0.as_bytes() }
    #[inline] #[must_use] pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}
impl PartialEq for VaultPassphrase { fn eq(&self, other: &Self) -> bool { self.ct_eq(other) } }
impl Eq for VaultPassphrase {}
impl Zeroize for VaultPassphrase { fn zeroize(&mut self) { self.0.zeroize(); } }
impl fmt::Debug for VaultPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultPassphrase(<REDACTED>)")
    }
}

/// Minimum Unicode scalar length for portable encrypted account backup passphrases.
pub const MIN_BACKUP_PASSPHRASE_CHARS: usize = 8;

/// Validated (`>= 8` chars), zeroized-on-drop, redacted passphrase for `MYCBAK01` portable backups.
#[derive(Clone)]
pub struct BackupPassphrase(Zeroizing<String>);
impl BackupPassphrase {
    pub fn try_from_str(raw: &str) -> Result<Self, UiError> {
        if raw.chars().count() < MIN_BACKUP_PASSPHRASE_CHARS {
            return Err(UiError::InvalidIpcRequest(format!(
                "backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_CHARS} characters"
            )));
        }
        Ok(Self(Zeroizing::new(raw.to_string())))
    }
    #[inline] #[must_use] pub fn as_str(&self) -> &str { &self.0 }
    #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { self.0.as_bytes() }
    #[inline] #[must_use] pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}
impl PartialEq for BackupPassphrase { fn eq(&self, other: &Self) -> bool { self.ct_eq(other) } }
impl Eq for BackupPassphrase {}
impl Zeroize for BackupPassphrase { fn zeroize(&mut self) { self.0.zeroize(); } }
impl fmt::Debug for BackupPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupPassphrase(<REDACTED>)")
    }
}

/// Validated, zeroized Crockford Base32 recovery code (`MYC-...`).
#[derive(Clone)]
pub struct RecoveryCode(Zeroizing<String>);
impl RecoveryCode {
    #[must_use] pub fn encode_from_secret(secret: &RecoverySecret) -> Self {
        Self(secret.encode_recovery_code())
    }
    pub fn try_from_str(raw: &str) -> Result<Self, UiError> {
        let secret = RecoverySecret::decode_recovery_code(raw)?;
        Ok(Self::encode_from_secret(&secret))
    }
    pub fn decode_secret(&self) -> Result<RecoverySecret, UiError> {
        RecoverySecret::decode_recovery_code(&self.0)
    }
    #[inline] #[must_use] pub fn as_str(&self) -> &str { &self.0 }
    #[inline] #[must_use] pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}
impl PartialEq for RecoveryCode { fn eq(&self, other: &Self) -> bool { self.ct_eq(other) } }
impl Eq for RecoveryCode {}
impl Zeroize for RecoveryCode { fn zeroize(&mut self) { self.0.zeroize(); } }
impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode(<REDACTED>)")
    }
}

/// Serde adapter for persisting [`MlDsaSigningKey`] inside encrypted [`super::port::FabricIdentityAnchor`].
pub(crate) mod serde_mldsa_sk {
    use super::MlDsaSigningKey;
    use serde::{Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(sk: &MlDsaSigningKey, s: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(sk.as_bytes()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<MlDsaSigningKey, D::Error> {
        let bytes = <serde_bytes::ByteBuf as serde::Deserialize>::deserialize(d)?.into_vec();
        MlDsaSigningKey::try_from_vec(bytes).map_err(serde::de::Error::custom)
    }
}

/// Serde adapter for persisting [`PreimageMasterSeed`] inside encrypted [`super::port::FabricIdentityAnchor`].
pub(crate) mod serde_preimage_seed {
    use super::PreimageMasterSeed;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(seed: &PreimageMasterSeed, s: S) -> Result<S::Ok, S::Error> {
        seed.as_bytes().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PreimageMasterSeed, D::Error> {
        let arr = <[u8; 32]>::deserialize(d)?;
        Ok(PreimageMasterSeed::from_raw_bytes(arr))
    }
}

/// Serde adapter for persisting an optional rotated [`InvitePsk32`] inside encrypted vault state.
pub(crate) mod serde_opt_invite_psk32 {
    use super::InvitePsk32;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(psk: &Option<InvitePsk32>, s: S) -> Result<S::Ok, S::Error> {
        psk.as_ref().map(|p| *p.as_bytes()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<InvitePsk32>, D::Error> {
        let opt = <Option<[u8; 32]>>::deserialize(d)?;
        Ok(opt.map(InvitePsk32::from_raw_bytes))
    }
}

// ============================================================================
// 4. Cryptographic Material & Unforgeable Verification Typestates
// ============================================================================

define_secret_bytes! {
    fixed {
        pub struct RecoverySecret(32);
        pub struct PreimageMasterSeed(32);
        pub struct OscPairSecret(32);
        pub struct OscCloakKey(32);
        pub struct VaultAeadKey(32);
        pub struct LocalIslandAeadKey(32);
        pub struct InvitePsk32(32);
    }
    variable {
        pub struct MlDsaSigningKey;
        pub struct MlKemDecapsKey;
    }
}

/// Deterministically derives the ambient Local proximity island AEAD key for `scope_id`.
///
/// Opted-out nodes (`LocalBoardOptIn(false)`) MUST NEVER call this or retain the key.
#[must_use]
pub fn derive_local_island_aead_key(scope_id: ScopeId) -> LocalIslandAeadKey {
    LocalIslandAeadKey::from_raw_bytes(blake3::derive_key(
        "mycelium-local-island-ambient-aead-key",
        scope_id.as_bytes(),
    ))
}

/// Coherent ambient Local proximity board participation state pairing `LocalBoardOptIn`
/// with its derived `LocalIslandAeadKey` so `(OptedOut, Some(_))` and `(OptedIn, None)`
/// are structurally unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalBoardParticipation {
    OptedOut,
    OptedIn(LocalIslandAeadKey),
}

impl LocalBoardParticipation {
    #[must_use]
    pub(crate) fn from_opt_in(opted_in: LocalBoardOptIn) -> Self {
        if opted_in.is_opted_in() {
            Self::OptedIn(derive_local_island_aead_key(ScopeId::local_board()))
        } else {
            Self::OptedOut
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn is_opted_in(&self) -> bool {
        matches!(self, Self::OptedIn(_))
    }

    #[inline]
    #[must_use]
    pub(crate) const fn as_opt_in(&self) -> LocalBoardOptIn {
        if self.is_opted_in() { LocalBoardOptIn::OPTED_IN } else { LocalBoardOptIn::OPTED_OUT }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn island_aead_key(&self) -> Option<&LocalIslandAeadKey> {
        match self {
            Self::OptedIn(k) => Some(k),
            Self::OptedOut => None,
        }
    }

    pub(crate) fn set_opted_in(&mut self, opted_in: LocalBoardOptIn) {
        if opted_in.is_opted_in() {
            if !self.is_opted_in() {
                *self = Self::OptedIn(derive_local_island_aead_key(ScopeId::local_board()));
            }
        } else if let Self::OptedIn(mut old_key) = std::mem::replace(self, Self::OptedOut) {
            old_key.zeroize();
        }
    }
}

impl PreimageMasterSeed {
    #[inline]
    #[must_use]
    pub fn to_caps_seed(&self) -> mycelium_caps::PreimageMasterSeedBytes {
        mycelium_caps::PreimageMasterSeedBytes::from_bytes(*self.as_bytes())
    }
}

impl RecoverySecret {
    pub fn generate() -> Result<Self, UiError> {
        let mut buf = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *buf)?;
        Ok(Self::from_zeroizing(buf))
    }
    #[must_use] pub fn to_hex_zeroizing(&self) -> Zeroizing<String> { Zeroizing::new(hex::encode(self.as_bytes())) }
    pub fn from_hex(raw: &str) -> Result<Self, UiError> {
        let trimmed = raw.trim();
        if trimmed.len() != 64 { return Err(UiError::InvalidIpcRequest("recovery secret hex must be 64 chars".into())); }
        let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|e| UiError::InvalidIpcRequest(format!("invalid recovery hex: {e}")))?);
        Self::try_from_slice(&decoded)
    }
    #[must_use] pub fn encode_recovery_code(&self) -> Zeroizing<String> {
        crate::constellation::encode_recovery_code_zeroizing(self.as_bytes())
    }
    pub fn decode_recovery_code(code: &str) -> Result<Self, UiError> {
        crate::constellation::decode_recovery_code(code).map(Self::from_zeroizing)
    }
}

impl VaultAeadKey {
    pub fn generate() -> Result<Self, UiError> {
        let mut buf = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *buf)?;
        Ok(Self::from_zeroizing(buf))
    }
    #[must_use] pub fn derive_with_key(domain: KdfDomain, key_material: &Self) -> Self {
        Self::from_raw_bytes(mycelium_crypto::derive_key(domain.as_str(), key_material.as_bytes()))
    }
    #[must_use] pub fn derive_from_signing_key(domain: KdfDomain, sk: &MlDsaSigningKey) -> Self {
        Self::from_raw_bytes(mycelium_crypto::derive_key(domain.as_str(), sk.as_bytes()))
    }
}

impl Nonce16 {
    pub fn generate() -> Result<Self, UiError> {
        let mut buf = [0u8; 16];
        fill_csprng(&mut buf)?;
        Ok(Self(buf))
    }
}

impl Nonce24 {
    pub fn generate() -> Result<Self, UiError> {
        let mut buf = [0u8; 24];
        fill_csprng(&mut buf)?;
        Ok(Self(buf))
    }
}

impl OscPairSecret {
    pub fn generate() -> Result<Self, UiError> {
        let mut buf = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *buf)?;
        Ok(Self::from_zeroizing(buf))
    }
}

impl InvitePsk32 {
    pub fn generate() -> Result<Self, UiError> {
        let mut buf = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *buf)?;
        Ok(Self::from_zeroizing(buf))
    }
}

fn fill_csprng(buf: &mut [u8]) -> Result<(), UiError> {
    use rand_core::{TryRng, UnwrapErr};
    UnwrapErr(rand::rngs::SysRng)
        .try_fill_bytes(buf)
        .map_err(|e| UiError::LiveMesh(format!("CSPRNG: {e}")))
}

/// Generate a fresh Suite 0x03 ML-DSA-87 signing keypair and derived preimage master seed.
pub fn generate_suite03_identity_keys() -> Result<(MlDsaVerifyingKey, MlDsaSigningKey, PreimageMasterSeed), UiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    fill_csprng(&mut *seed)?;
    let (vk_raw, sk_raw) = Suite03MlKem1024MlDsa87.sig_keygen(&seed)?;
    let vk = MlDsaVerifyingKey::try_from_vec(vk_raw)?;
    let sk = MlDsaSigningKey::try_from_zeroizing(sk_raw)?;
    let pms = PreimageMasterSeed::from_raw_bytes(mycelium_crypto::derive_key("mycelium-preimage-master", seed.as_slice()));
    Ok((vk, sk, pms))
}

/// Generate a fresh Suite 0x03 ML-DSA-87 device transport signing keypair.
pub fn generate_device_transport_keys() -> Result<(DeviceId, MlDsaVerifyingKey, MlDsaSigningKey), UiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    fill_csprng(&mut *seed)?;
    let (vk_raw, sk_raw) = Suite03MlKem1024MlDsa87.sig_keygen(&seed)?;
    let vk = MlDsaVerifyingKey::try_from_vec(vk_raw)?;
    let sk = MlDsaSigningKey::try_from_zeroizing(sk_raw)?;
    let did = vk.derive_device_id();
    Ok((did, vk, sk))
}

/// Derive a 64-byte inbox seed from a 32-byte root identity.
#[must_use] pub fn derive_inbox_seed_64(root: RootId) -> Zeroizing<[u8; 64]> {
    let mut out = Zeroizing::new([0u8; 64]);
    let label = root.as_bytes();
    out[..32].copy_from_slice(blake3::hash(label).as_bytes());
    let mut ext = [0u8; 36];
    ext[..32].copy_from_slice(label);
    ext[32..36].copy_from_slice(b"-ext");
    out[32..64].copy_from_slice(blake3::hash(&ext).as_bytes());
    out
}

impl MlDsaSigningKey {
    pub fn sign_suite03(&self, msg: &[u8], app_ctx: &[u8]) -> Result<Vec<u8>, UiError> {
        Ok(Suite03MlKem1024MlDsa87.sig_sign(self.as_bytes(), msg, app_ctx)?)
    }
}

/// Exact 56-byte authenticated sender ratchet wire envelope.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AuthEnvelope56([u8; 56]);

impl AuthEnvelope56 {
    pub const LEN: usize = 56;
    #[inline] #[must_use] pub const fn from_raw_bytes(bytes: [u8; 56]) -> Self { Self(bytes) }
    #[must_use] pub fn from_sender_ratchet(env: &SenderRatchetEnvelope56) -> Self { Self(env.to_bytes()) }
    #[must_use] pub fn to_sender_ratchet(&self) -> SenderRatchetEnvelope56 { SenderRatchetEnvelope56::from_bytes(&self.0) }
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> {
        let arr: [u8; 56] = slice.try_into().map_err(|_| UiError::InvalidIpcRequest(format!("AuthEnvelope56 requires 56 bytes, got {}", slice.len())))?;
        Ok(Self(arr))
    }
    #[inline] #[must_use] pub const fn as_bytes(&self) -> &[u8; 56] { &self.0 }
}
impl Serialize for AuthEnvelope56 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serde_bytes::Bytes::new(&self.0).serialize(s) }
}
impl<'de> Deserialize<'de> for AuthEnvelope56 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_from_slice(&serde_bytes::ByteBuf::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Validated non-empty bounded PQ signature verifying key.
#[repr(transparent)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
#[serde(transparent)]
pub struct MlDsaVerifyingKey(Vec<u8>);

impl MlDsaVerifyingKey {
    pub fn try_from_vec(bytes: Vec<u8>) -> Result<Self, UiError> {
        if bytes.is_empty() || bytes.len() > MAX_PQ_PUBLIC_KEY_BYTES {
            return Err(UiError::InvalidIpcRequest(format!("MlDsaVerifyingKey length {} out of bounds", bytes.len())));
        }
        Ok(Self(bytes))
    }
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> { Self::try_from_vec(slice.to_vec()) }
    #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { &self.0 }
    #[must_use] pub fn derive_root_id(&self) -> RootId { RootId::from_raw_bytes(*blake3::hash(&self.0).as_bytes()) }
    #[must_use] pub fn derive_device_id(&self) -> DeviceId { DeviceId::from_raw_bytes(*blake3::hash(&self.0).as_bytes()) }
    #[must_use] pub fn verify_suite03(&self, msg: &[u8], sig: &[u8], app_ctx: &[u8]) -> bool {
        Suite03MlKem1024MlDsa87.sig_verify(&self.0, msg, sig, app_ctx)
    }
}
impl<'de> Deserialize<'de> for MlDsaVerifyingKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_from_vec(serde_bytes::ByteBuf::deserialize(d)?.into_vec()).map_err(serde::de::Error::custom)
    }
}

/// Validated non-empty bounded PQ KEM encapsulation key.
#[repr(transparent)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
#[serde(transparent)]
pub struct MlKemEncapsKey(Vec<u8>);

impl MlKemEncapsKey {
    pub fn try_from_vec(bytes: Vec<u8>) -> Result<Self, UiError> {
        if bytes.is_empty() || bytes.len() > MAX_PQ_PUBLIC_KEY_BYTES {
            return Err(UiError::InvalidIpcRequest(format!("MlKemEncapsKey length {} out of bounds", bytes.len())));
        }
        Ok(Self(bytes))
    }
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, UiError> { Self::try_from_vec(slice.to_vec()) }
    #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { &self.0 }
    #[must_use] pub fn blake3_pin(&self) -> CapsuleDigest { CapsuleDigest::from_raw_bytes(*blake3::hash(&self.0).as_bytes()) }
}
impl<'de> Deserialize<'de> for MlKemEncapsKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_from_vec(serde_bytes::ByteBuf::deserialize(d)?.into_vec()).map_err(serde::de::Error::custom)
    }
}

/// 2-of-3 offline `Suite 0x01` APK release council verifying keys.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CouncilVerifyingKeys([MlDsaVerifyingKey; 3]);
impl CouncilVerifyingKeys {
    #[must_use] pub const fn new(keys: [MlDsaVerifyingKey; 3]) -> Self { Self(keys) }
    #[inline] #[must_use] pub const fn keys(&self) -> &[MlDsaVerifyingKey; 3] { &self.0 }
    #[must_use] pub fn to_raw_array(&self) -> [Vec<u8>; 3] {
        [self.0[0].as_bytes().to_vec(), self.0[1].as_bytes().to_vec(), self.0[2].as_bytes().to_vec()]
    }
}

macro_rules! define_payload_wrapper {
    ($( $(#[$meta:meta])* $vis:vis struct $name:ident; )*) => {$(
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug, Serialize, Deserialize)]
        #[serde(transparent)]
        $vis struct $name(#[serde(with = "serde_bytes")] Vec<u8>);

        impl $name {
            #[inline] #[must_use] pub fn from_vec(bytes: Vec<u8>) -> Self { Self(bytes) }
            #[inline] #[must_use] pub fn from_slice(slice: &[u8]) -> Self { Self(slice.to_vec()) }
            #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { &self.0 }
            #[inline] #[must_use] pub fn into_vec(self) -> Vec<u8> { self.0 }
            #[inline] #[must_use] pub fn len_bytes(&self) -> ByteCount { ByteCount::new(self.0.len() as u64) }
            #[inline] #[must_use] pub fn is_empty(&self) -> bool { self.0.is_empty() }
        }
    )*};
}

/// Zero-copy `Arc<[u8]>`-backed opaque decrypted record payload (`O(1)` clone).
#[repr(transparent)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct OpaqueRecordPayload(Arc<[u8]>);

/// Semantic alias for sealed `MYCBAK01` portable encrypted account backup bytes.
pub type SealedPortableBackupBytes = OpaqueRecordPayload;

impl Default for OpaqueRecordPayload {
    #[inline]
    fn default() -> Self {
        Self(Arc::from([] as [u8; 0]))
    }
}

impl OpaqueRecordPayload {
    #[inline]
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::from(bytes))
    }
    #[inline]
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self(Arc::from(bytes))
    }
    #[inline]
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        Self(Arc::from(slice))
    }
    #[inline]
    #[must_use]
    pub fn from_arc(bytes: Arc<[u8]>) -> Self {
        Self(bytes)
    }
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    #[inline]
    #[must_use]
    pub fn as_arc(&self) -> &Arc<[u8]> {
        &self.0
    }
    #[inline]
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0.to_vec()
    }
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
    #[inline]
    #[must_use]
    pub fn len_bytes(&self) -> ByteCount {
        ByteCount::new(self.0.len() as u64)
    }
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for OpaqueRecordPayload {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for OpaqueRecordPayload {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<Vec<u8>> for OpaqueRecordPayload {
    #[inline]
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for OpaqueRecordPayload {
    #[inline]
    fn from(slice: &[u8]) -> Self {
        Self::from_slice(slice)
    }
}

impl From<Arc<[u8]>> for OpaqueRecordPayload {
    #[inline]
    fn from(bytes: Arc<[u8]>) -> Self {
        Self::from_arc(bytes)
    }
}

impl Serialize for OpaqueRecordPayload {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for OpaqueRecordPayload {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        serde_bytes::ByteBuf::deserialize(d).map(|b| Self::from_vec(b.into_vec()))
    }
}

define_payload_wrapper! {
    pub struct SealedCiphertext;
    pub struct BlobPlaintext;
    pub struct AppStatePlaintext;
    pub struct TraceBlob;
}

/// Validated profile avatar or banner image bytes (`1..=512 KiB`).
#[repr(transparent)]
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
#[serde(transparent)]
pub struct ProfileImageBytes(#[serde(with = "serde_bytes")] Vec<u8>);

impl ProfileImageBytes {
    pub fn try_from_vec(bytes: Vec<u8>) -> Result<Self, UiError> {
        if bytes.is_empty() || bytes.len() > MAX_PROFILE_IMAGE_BYTES {
            return Err(UiError::InvalidIpcRequest(format!("ProfileImageBytes length {} out of bounds", bytes.len())));
        }
        Ok(Self(bytes))
    }
    #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { &self.0 }
    #[inline] #[must_use] pub fn into_vec(self) -> Vec<u8> { self.0 }
    #[inline] #[must_use] pub fn len_bytes(&self) -> ByteCount { ByteCount::new(self.0.len() as u64) }
}
impl<'de> Deserialize<'de> for ProfileImageBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_from_vec(serde_bytes::ByteBuf::deserialize(d)?.into_vec()).map_err(serde::de::Error::custom)
    }
}

/// Validated Android APK binary payload (`1..=96 MiB`).
#[repr(transparent)]
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
#[serde(transparent)]
pub struct ApkBinaryBytes(#[serde(with = "serde_bytes")] Vec<u8>);

impl ApkBinaryBytes {
    pub fn try_from_vec(bytes: Vec<u8>) -> Result<Self, UiError> {
        let len = bytes.len() as u64;
        if len == 0 || len > MAX_APK_SIZE_BYTES_KERNEL {
            return Err(UiError::InvalidIpcRequest(format!("ApkBinaryBytes length {len} out of bounds")));
        }
        Ok(Self(bytes))
    }
    #[inline] #[must_use] pub fn as_bytes(&self) -> &[u8] { &self.0 }
    #[inline] #[must_use] pub fn into_vec(self) -> Vec<u8> { self.0 }
    #[inline] #[must_use] pub fn len_bytes(&self) -> ByteCount { ByteCount::new(self.0.len() as u64) }
}
impl<'de> Deserialize<'de> for ApkBinaryBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::try_from_vec(serde_bytes::ByteBuf::deserialize(d)?.into_vec()).map_err(serde::de::Error::custom)
    }
}

// ----------------------------------------------------------------------------
// Unforgeable Verification Typestates (Private Inner Fields)
// ----------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedScopeCommit(SignedScopeEpochCommit);
impl VerifiedScopeCommit {
    pub fn verify(commit: SignedScopeEpochCommit) -> Result<Self, UiError> {
        if !commit.verify_pq_signature() {
            return Err(UiError::InvalidIpcRequest("SignedScopeEpochCommit failed PQ signature verification".into()));
        }
        Ok(Self(commit))
    }
    #[inline] #[must_use] pub fn scope_id(&self) -> ScopeId { ScopeId::from_raw_bytes(self.0.scope_id) }
    #[inline] #[must_use] pub fn epoch_num(&self) -> EpochNum { EpochNum::new(self.0.epoch_num) }
    #[inline] #[must_use] pub fn epoch_tag(&self) -> EpochTag { EpochTag::from_raw_bytes(self.0.epoch_tag) }
    #[inline] #[must_use] pub fn committer_root(&self) -> RootId { RootId::from_raw_bytes(self.0.committer_root_id) }
    #[inline] #[must_use] pub fn as_inner(&self) -> &SignedScopeEpochCommit { &self.0 }
    #[inline] #[must_use] pub fn into_inner(self) -> SignedScopeEpochCommit { self.0 }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedDeviceManifest(SignedDeviceManifest);
impl VerifiedDeviceManifest {
    pub fn verify(manifest: SignedDeviceManifest) -> Result<Self, UiError> {
        if manifest.devices.is_empty() || !manifest.verify() {
            return Err(UiError::InvalidIpcRequest("SignedDeviceManifest failed verification".into()));
        }
        Ok(Self(manifest))
    }
    #[inline] #[must_use] pub fn root_id(&self) -> RootId { RootId::from_raw_bytes(self.0.root_id) }
    #[inline] #[must_use] pub fn epoch(&self) -> ManifestEpoch { ManifestEpoch::new(self.0.epoch) }
    #[inline] #[must_use] pub fn manifest_digest(&self) -> CapsuleDigest { CapsuleDigest::from_raw_bytes(self.0.manifest_digest()) }
    #[inline] #[must_use] pub fn device_count(&self) -> DeviceCount { DeviceCount::new(self.0.devices.len()) }
    #[inline] #[must_use] pub fn is_device_active(&self, device_id: DeviceId) -> bool { self.0.is_device_active(device_id.as_bytes()) }
    #[inline] #[must_use] pub fn effective_rights_for_device(&self, device_id: DeviceId) -> CapabilityRights {
        CapabilityRights::from_bits(self.0.effective_rights_for_device(device_id.as_bytes()))
    }
    #[inline] #[must_use] pub fn posture_for_device(&self, device_id: DeviceId) -> Option<AttestationPosture> {
        self.0.posture_for_device(device_id.as_bytes()).map(AttestationPosture::from_tier)
    }
    #[inline] #[must_use] pub fn is_device_authorized_for_read_decrypt(&self, device_id: DeviceId, posture_floor: AttestationPosture) -> bool {
        self.0.is_device_authorized_for_read_decrypt(device_id.as_bytes(), posture_floor.tier())
    }
    #[inline] #[must_use] pub fn is_device_authorized_for_author_content(&self, device_id: DeviceId) -> bool {
        self.0.is_device_authorized_for_author_content(device_id.as_bytes())
    }
    #[inline] #[must_use] pub fn is_device_authorized_for_infra(&self, device_id: DeviceId, required_infra_rights: CapabilityRights) -> bool {
        self.0.is_device_authorized_for_infra(device_id.as_bytes(), required_infra_rights.bits())
    }
    #[inline] #[must_use] pub fn as_inner(&self) -> &SignedDeviceManifest { &self.0 }
    #[inline] #[must_use] pub fn into_inner(self) -> SignedDeviceManifest { self.0 }
}

#[derive(Clone, Debug)]
pub struct VerifiedDhtRecord(SignedDhtAuthorRecord);
impl VerifiedDhtRecord {
    pub fn verify_live(rec: SignedDhtAuthorRecord, now: HlcPhysicalMs) -> Result<Self, UiError> {
        if !rec.verify() {
            return Err(UiError::LiveMesh("SignedDhtAuthorRecord failed Suite 0x03 signature verification".into()));
        }
        if !is_dht_author_lease_live(rec.hlc_physical_ms, now.get()) {
            return Err(UiError::LiveMesh("SignedDhtAuthorRecord lease is expired or outside future skew".into()));
        }
        Ok(Self(rec))
    }
    #[inline] #[must_use] pub fn root_id(&self) -> RootId { RootId::from_raw_bytes(self.0.root_id) }
    #[inline] #[must_use] pub fn hlc(&self) -> HlcInstant {
        HlcInstant::new(HlcPhysicalMs::new(self.0.hlc_physical_ms), HlcLogical::new(self.0.hlc_logical))
    }
    #[inline] #[must_use] pub fn as_inner(&self) -> &SignedDhtAuthorRecord { &self.0 }
    #[inline] #[must_use] pub fn into_inner(self) -> SignedDhtAuthorRecord { self.0 }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedApkWitness(ApkWitnessAttestation);
impl VerifiedApkWitness {
    pub fn verify(att: ApkWitnessAttestation) -> Result<Self, UiError> {
        if !att.verify() { return Err(UiError::InvalidIpcRequest("ApkWitnessAttestation failed verification".into())); }
        Ok(Self(att))
    }
    #[inline] #[must_use] pub fn witness_root(&self) -> RootId { RootId::from_raw_bytes(self.0.witness_root_id) }
    #[inline] #[must_use] pub fn version_code(&self) -> ApkVersionCode { ApkVersionCode::new(self.0.version_code) }
    #[inline] #[must_use] pub fn bao_root(&self) -> BaoRoot { BaoRoot::from_raw_bytes(self.0.apk_bao_root) }
    #[inline] #[must_use] pub fn cert_sha256(&self) -> CertSha256 { CertSha256::from_raw_bytes(self.0.signing_cert_sha256) }
    #[inline] #[must_use] pub fn as_inner(&self) -> &ApkWitnessAttestation { &self.0 }
    #[inline] #[must_use] pub fn into_inner(self) -> ApkWitnessAttestation { self.0 }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedEquivocationProof(ApkEquivocationProof);
impl VerifiedEquivocationProof {
    pub fn verify(proof: ApkEquivocationProof) -> Result<Self, UiError> {
        if !proof.verify() { return Err(UiError::InvalidIpcRequest("ApkEquivocationProof failed verification".into())); }
        Ok(Self(proof))
    }
    #[inline] #[must_use] pub fn offender_root(&self) -> RootId { RootId::from_raw_bytes(self.0.a.witness_root_id) }
    #[inline] #[must_use] pub fn version_code(&self) -> ApkVersionCode { ApkVersionCode::new(self.0.a.version_code) }
    #[inline] #[must_use] pub fn as_inner(&self) -> &ApkEquivocationProof { &self.0 }
    #[inline] #[must_use] pub fn into_inner(self) -> ApkEquivocationProof { self.0 }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedApkManifest(ApkReleaseManifest);
impl VerifiedApkManifest {
    pub fn verify(manifest: ApkReleaseManifest, council_vks: &CouncilVerifyingKeys) -> Result<Self, UiError> {
        if manifest.apk_size_bytes == 0 || manifest.apk_size_bytes > MAX_APK_SIZE_BYTES_KERNEL {
            return Err(UiError::InvalidIpcRequest("ApkReleaseManifest apk_size_bytes out of bounds".into()));
        }
        let _ = manifest.verify_council_threshold(&council_vks.to_raw_array())?;
        Ok(Self(manifest))
    }
    #[inline] #[must_use] pub fn version_code(&self) -> ApkVersionCode { ApkVersionCode::new(self.0.version_code) }
    #[inline] #[must_use] pub fn bao_root(&self) -> BaoRoot { BaoRoot::from_raw_bytes(self.0.apk_bao_root) }
    #[inline] #[must_use] pub fn cert_sha256(&self) -> CertSha256 { CertSha256::from_raw_bytes(self.0.signing_cert_sha256) }
    #[inline] #[must_use] pub fn apk_size(&self) -> ByteCount { ByteCount::new(self.0.apk_size_bytes) }
    #[inline] #[must_use] pub fn as_inner(&self) -> &ApkReleaseManifest { &self.0 }
    #[inline] #[must_use] pub fn into_inner(self) -> ApkReleaseManifest { self.0 }
}

/// Unforgeable proof token produced ONLY after [`ScopeRatchetManager::open_in_scope`] authenticates
/// and decrypts a capsule payload.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AuthenticatedCapsuleOpen {
    scope_id: ScopeId,
    entity_id: EntityId,
    sender_root_id: RootId,
    sender_device_id: DeviceId,
    hlc: HlcInstant,
    payload: OpaqueRecordPayload,
}

impl AuthenticatedCapsuleOpen {
    #[allow(clippy::too_many_arguments)]
    pub fn open_in_scope(
        ratchet: &mut ScopeRatchetManager,
        scope_id: ScopeId,
        entity_id: EntityId,
        sender_root_id: RootId,
        sender_device_id: DeviceId,
        hlc: HlcInstant,
        ciphertext: &SealedCiphertext,
        envelope: &AuthEnvelope56,
    ) -> Result<Self, UiError> {
        let pt = ratchet.open_in_scope(
            scope_id.as_bytes(),
            entity_id.as_bytes(),
            sender_root_id.as_bytes(),
            sender_device_id.as_bytes(),
            hlc.physical.get(),
            hlc.logical.get(),
            ciphertext.as_bytes(),
            envelope.as_bytes(),
        )?;
        Ok(Self {
            scope_id,
            entity_id,
            sender_root_id,
            sender_device_id,
            hlc,
            payload: OpaqueRecordPayload::from_vec(pt),
        })
    }
    #[inline] #[must_use] pub const fn scope_id(&self) -> ScopeId { self.scope_id }
    #[inline] #[must_use] pub const fn entity_id(&self) -> EntityId { self.entity_id }
    #[inline] #[must_use] pub const fn sender_root_id(&self) -> RootId { self.sender_root_id }
    #[inline] #[must_use] pub const fn sender_device_id(&self) -> DeviceId { self.sender_device_id }
    #[inline] #[must_use] pub const fn hlc(&self) -> HlcInstant { self.hlc }
    #[inline] #[must_use] pub fn payload(&self) -> &OpaqueRecordPayload { &self.payload }
    #[inline] #[must_use] pub fn into_payload(self) -> OpaqueRecordPayload { self.payload }
}

// ============================================================================
// Unit Tests (>= 2:1 test:code ratio)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk_updater::APK_APPLICATION_ID;
    use crate::constellation::ConstellationDeviceEntry;
    use mycelium_caps::{LocalScopeUnwrapKey, ScopeEpochReason, ScopeRecipientKey};
    use mycelium_crypto::Suite01Frodo1344SlhSha2;
    use mycelium_data::SpacetimeCapsule;
    use std::collections::BTreeSet;

    fn test_suite03_keys(seed_byte: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let sig_seed = [seed_byte; 64];
        let kem_seed = [seed_byte.wrapping_add(1); 64];
        let (sig_vk, sig_sk) = Suite03MlKem1024MlDsa87.sig_keygen(&sig_seed).unwrap();
        let (kem_ek, kem_dk) = Suite03MlKem1024MlDsa87.kem_keygen(&kem_seed).unwrap();
        (sig_vk, sig_sk.to_vec(), kem_ek, kem_dk.to_vec())
    }

    #[test]
    fn fixed_id_macro_types_roundtrip_cbor_hex_and_ordering() {
        let r_a = RootId::from_raw_bytes([0x10; 32]);
        let r_b = RootId::from_raw_bytes([0x20; 32]);
        assert!(r_a < r_b);
        assert!(!r_a.is_zero());
        assert!(RootId::zero().is_zero());
        assert_eq!(RootId::default(), RootId::zero());
        assert!(r_a.ct_eq(&RootId::from_raw_bytes([0x10; 32])));
        assert!(!r_a.ct_eq(&r_b));
        assert_eq!(RootId::from([0x10; 32]), r_a);
        let raw_back: [u8; 32] = r_a.into();
        assert_eq!(raw_back, [0x10; 32]);
        assert_eq!(r_a.as_ref(), &[0x10; 32]);

        let hex_a = r_a.to_hex();
        assert_eq!(hex_a.len(), 64);
        assert_eq!(format!("{r_a}"), hex_a);
        assert_eq!(format!("{r_a:?}"), "RootId(10101010)");
        assert_eq!(RootId::try_from_hex(&format!("  {}  ", hex_a.to_uppercase())).unwrap(), r_a);
        assert!(RootId::try_from_hex("1010").is_err());
        assert!(RootId::try_from_hex(&"g".repeat(64)).is_err());
        assert!(RootId::try_from_slice(&[0u8; 31]).is_err());
        assert!(RootId::try_from_slice(&[0u8; 33]).is_err());

        let fold = ParentFold::from_raw_bytes([0xAB; 16]);
        assert_eq!(ParentFold::LEN, 16);
        assert_eq!(ParentFold::try_from_hex(&fold.to_hex()).unwrap(), fold);
        assert!(ParentFold::try_from_slice(&[0u8; 15]).is_err());
        assert!(ParentFold::try_from_hex("ab").is_err());

        let etag = EpochTag::from_raw_bytes([0xCD; 8]);
        assert_eq!(EpochTag::LEN, 8);
        assert_eq!(EpochTag::try_from_hex(&etag.to_hex()).unwrap(), etag);
        assert!(EpochTag::try_from_slice(&[0u8; 9]).is_err());

        let did = DeviceId::from_raw_bytes([0x01; 32]);
        let sid = ScopeId::from_raw_bytes([0x02; 32]);
        let eid = EntityId::from_raw_bytes([0x03; 32]);
        let dtag = DropTag::from_raw_bytes([0x04; 32]);
        let cdig = CapsuleDigest::from_raw_bytes([0x05; 32]);
        let broot = BaoRoot::from_hex_str(&"06".repeat(32)).unwrap();
        let cert = CertSha256::from_raw_bytes([0x07; 32]);
        let rtag = RendezvousTag::from_raw_bytes([0x08; 32]);
        let dkey = DhtKey::from_raw_bytes([0x09; 32]);
        let eseed = DeterministicEpochSeed::from_raw_bytes([0x0A; 32]);
        let iblt = IbltRoot8::from_raw_bytes([0x0B; 8]);
        let okey = OscDetectKey::from_raw_bytes([0x0C; 32]);
        let npre = NullifierPreimage::from_raw_bytes([0x0D; 32]);
        let anch = PreimageAnchor24::from_raw_bytes([0x0E; 24]);

        let mut cbor = Vec::new();
        ciborium::into_writer(&(did, sid, eid, dtag, cdig, broot, cert, rtag, dkey, eseed, iblt, okey, npre, anch), &mut cbor).unwrap();
        type IdTuple = (
            DeviceId, ScopeId, EntityId, DropTag, CapsuleDigest, BaoRoot, CertSha256,
            RendezvousTag, DhtKey, DeterministicEpochSeed, IbltRoot8, OscDetectKey,
            NullifierPreimage, PreimageAnchor24,
        );
        let dec: IdTuple = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(dec.0, did);
        assert_eq!(dec.5, broot);
        assert_eq!(dec.10, iblt);
        assert_eq!(dec.13, anch);
        assert_eq!(
            npre.outer_entity_id(),
            EntityId::from_raw_bytes(*blake3::hash(npre.as_bytes()).as_bytes())
        );
        assert!(BaoRoot::from_hex_str("not-64-hex").is_err());
    }

    #[test]
    fn scope_id_and_dht_key_helpers_are_domain_separated_and_canonical() {
        let a = RootId::from_raw_bytes([0x11; 32]);
        let b = RootId::from_raw_bytes([0x22; 32]);
        let c = RootId::from_raw_bytes([0x33; 32]);
        assert_eq!(ScopeId::pair(a, b), ScopeId::pair(b, a));
        assert_ne!(ScopeId::pair(a, b), ScopeId::pair(a, c));
        assert_eq!(ScopeId::pair(a, b).as_bytes(), &SpacetimeScope::pair(a.as_bytes(), b.as_bytes()));
        assert_eq!(ScopeId::self_root(a).as_bytes(), &SpacetimeScope::self_root(a.as_bytes()));
        assert_eq!(ScopeId::system_control(a).as_bytes(), &SpacetimeScope::system_control(a.as_bytes()));
        assert_ne!(ScopeId::self_root(a), ScopeId::system_control(a));

        let genesis = CapsuleDigest::from_raw_bytes([0x44; 32]);
        assert_eq!(
            ScopeId::group(genesis, ScopeTier::new(0)).as_bytes(),
            &SpacetimeScope::group(genesis.as_bytes(), 0)
        );
        assert_ne!(
            ScopeId::group(genesis, ScopeTier::new(0)),
            ScopeId::group(genesis, ScopeTier::new(1))
        );
        assert_eq!(
            ScopeId::feed(a, FeedRing::new(2)).as_bytes(),
            &SpacetimeScope::feed(a.as_bytes(), 2)
        );
        assert_ne!(
            ScopeId::feed(a, FeedRing::new(1)),
            ScopeId::feed(a, FeedRing::new(2))
        );

        let rec_sec = RecoverySecret::from_raw_bytes([0x55; 32]);
        let (rec_scope, rec_seed) = ScopeId::self_recovery(&rec_sec);
        let (raw_scope, raw_seed) = SpacetimeScope::self_recovery(rec_sec.as_bytes());
        assert_eq!(rec_scope.as_bytes(), &raw_scope);
        assert_eq!(rec_seed.as_bytes(), &raw_seed);
        assert_ne!(rec_scope, ScopeId::self_root(a));

        let h1 = FabricHandle::normalize(" @Alice.MYC ").unwrap();
        let h2 = FabricHandle::normalize("alice").unwrap();
        let h3 = FabricHandle::normalize("@bob.myc").unwrap();
        assert_eq!(DhtKey::for_handle(&h1), DhtKey::for_handle(&h2));
        assert_ne!(DhtKey::for_handle(&h1), DhtKey::for_handle(&h3));
        assert_ne!(DhtKey::for_root(a), DhtKey::for_handle(&h1));
    }

    #[test]
    fn typed_numerics_enforce_arithmetic_ordering_and_saturation() {
        let b1 = ByteCount::new(100);
        let b2 = ByteCount::new(25);
        assert_eq!(b1.saturating_add(b2), ByteCount::new(125));
        assert_eq!(b1.saturating_sub(b2), ByteCount::new(75));
        assert_eq!(b2.saturating_sub(b1), ByteCount::ZERO);
        assert_eq!(b1.checked_add(b2), Some(ByteCount::new(125)));
        assert_eq!(b2.checked_sub(b1), None);
        assert_eq!(ByteCount::new(u64::MAX).checked_add(ByteCount::new(1)), None);
        assert_eq!(ByteCount::new(u64::MAX).saturating_add(ByteCount::new(1)), ByteCount::new(u64::MAX));
        assert_eq!(format!("{b1}"), "100");
        assert_eq!(ByteCount::from(42u64).get(), 42);
        let raw_b: u64 = b2.into();
        assert_eq!(raw_b, 25);

        let skew_neg = ClockSkewMs::new(-500);
        let skew_pos = ClockSkewMs::new(200);
        assert!(skew_neg < skew_pos);
        assert_eq!(skew_neg.unsigned_abs(), 500);
        assert_eq!(skew_neg.saturating_add(skew_pos), ClockSkewMs::new(-300));
        assert_eq!(skew_neg.saturating_sub(skew_pos), ClockSkewMs::new(-700));
        assert_eq!(ClockSkewMs::new(i64::MIN).saturating_sub(ClockSkewMs::new(1)), ClockSkewMs::new(i64::MIN));
        assert_eq!(format!("{skew_neg}"), "-500");

        let mut set = BTreeSet::new();
        set.insert(EpochNum::new(3));
        set.insert(EpochNum::new(1));
        set.insert(EpochNum::new(2));
        let ordered: Vec<u64> = set.into_iter().map(EpochNum::get).collect();
        assert_eq!(ordered, vec![1, 2, 3]);

        // Exercise every typed numeric wrapper's construction & CBOR roundtrip
        let tuple_a = (
            HlcPhysicalMs::new(10),
            HlcLogical::new(2),
            UnixSecs::new(3),
            DurationMs::new(4),
            RetentionSecs::new(5),
            EpochNum::new(6),
            RatchetSeq::new(7),
            ProfileRevision::new(8),
            BackupRevision::new(9),
            ManifestEpoch::new(10),
        );
        let tuple_b = (
            ApkVersionCode::new(11),
            ChunkGroupIndex::new(12),
            SymbolIndex::new(13),
            SymbolCount::new(14),
            RecordCount::new(15),
            PeerCount::new(16),
            DeviceCount::new(17),
            BranchCount::new(18),
            UnicastPort::new(42819),
            IpPrefixBucket::new(0x7F00_0001),
        );
        let tuple_c = (
            ScopeTier::new(1),
            FeedRing::new(2),
            TraceSeq::new(99),
            ConductanceQ16::new(65_536),
            MbmlRatioQ16::new(65_536),
            EigenTrustQ32::new(0x4000_0000),
            BurdenEwmaBps::new(2048),
            ByteCount::new(4096),
            ClockSkewMs::new(-12),
        );
        let mut cbor = Vec::new();
        ciborium::into_writer(&(tuple_a, tuple_b, tuple_c), &mut cbor).unwrap();
        type NumTupleA = (
            HlcPhysicalMs, HlcLogical, UnixSecs, DurationMs, RetentionSecs, EpochNum,
            RatchetSeq, ProfileRevision, BackupRevision, ManifestEpoch,
        );
        type NumTupleB = (
            ApkVersionCode, ChunkGroupIndex, SymbolIndex, SymbolCount, RecordCount, PeerCount,
            DeviceCount, BranchCount, UnicastPort, IpPrefixBucket,
        );
        type NumTupleC = (
            ScopeTier, FeedRing, TraceSeq, ConductanceQ16, MbmlRatioQ16, EigenTrustQ32,
            BurdenEwmaBps, ByteCount, ClockSkewMs,
        );
        let decoded: (NumTupleA, NumTupleB, NumTupleC) =
            ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(decoded, (tuple_a, tuple_b, tuple_c));
    }

    #[test]
    fn hlc_instant_laws_enforce_monotonicity_and_bounded_future_drift() {
        let p0 = HlcPhysicalMs::new(1_700_000_000_000);
        let h0 = HlcInstant::zero();
        let h1 = h0.tick_wall(p0);
        assert_eq!(h1.physical, p0);
        assert_eq!(h1.logical, HlcLogical::ZERO);

        // Same wall time increments logical
        let h2 = h1.tick_wall(p0);
        assert_eq!(h2.physical, p0);
        assert_eq!(h2.logical, HlcLogical::new(1));
        assert!(h2 > h1);

        // Backward wall clock preserves monotonic HLC physical & increments logical
        let older_wall = HlcPhysicalMs::new(1_600_000_000_000);
        let h3 = h2.tick_wall(older_wall);
        assert_eq!(h3.physical, p0);
        assert_eq!(h3.logical, HlcLogical::new(2));
        assert!(h3 > h2);

        // Remote slightly ahead within drift window advances physical
        let remote_near = HlcInstant::new(HlcPhysicalMs::new(1_700_000_010_000), HlcLogical::new(5));
        let h4 = h3.observe_remote(p0, remote_near);
        assert_eq!(h4.physical, remote_near.physical);
        assert_eq!(h4.logical, HlcLogical::new(6));
        assert!(h4 > remote_near);

        // Malicious far-future remote timestamp is clamped by Verus drift bound
        let malicious_remote = HlcInstant::new(HlcPhysicalMs::new(u64::MAX - 10), HlcLogical::new(99));
        let h5 = h4.observe_remote(p0, malicious_remote);
        assert!(h5 > h4);
        assert!(h5.physical.get() < u64::MAX - 1_000_000);
    }

    #[test]
    fn spray_quota_and_typed_enum_flags_cover_all_variants() {
        assert_eq!(SprayQuota::default(), SprayQuota::MIN);
        assert_eq!(SprayQuota::new_clamped(0), SprayQuota::MIN);
        assert_eq!(SprayQuota::new_clamped(1).get(), 1);
        assert_eq!(SprayQuota::new_clamped(255).get(), 255);
        assert!(SprayQuota::try_new(0).is_err());
        assert_eq!(SprayQuota::try_new(8).unwrap().get(), 8);

        let mut ok_cbor = Vec::new();
        ciborium::into_writer(&SprayQuota::try_new(5).unwrap(), &mut ok_cbor).unwrap();
        let dec_q: SprayQuota = ciborium::from_reader(ok_cbor.as_slice()).unwrap();
        assert_eq!(dec_q.get(), 5);

        let mut zero_cbor = Vec::new();
        ciborium::into_writer(&0u8, &mut zero_cbor).unwrap();
        assert!(ciborium::from_reader::<SprayQuota, _>(zero_cbor.as_slice()).is_err());

        assert!(!PairModeKind::StandingContact.is_soft_bridge());
        assert!(PairModeKind::SoftBridge.is_soft_bridge());
        assert!(!PurgeDisposition::DisconnectOnly.blocks_root());
        assert!(PurgeDisposition::DisconnectOnly.revokes_transport_peer());
        assert!(PurgeDisposition::BlockRoot.blocks_root());
        assert!(PurgeDisposition::BlockRoot.revokes_transport_peer());
        assert!(!PurgeDisposition::DissolveFriendship.blocks_root());
        assert!(!PurgeDisposition::DissolveFriendship.revokes_transport_peer());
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
        assert_eq!(TraceMediumKind::from_link_medium(LinkMedium::LanMulticast), TraceMediumKind::DirectIp);
        assert_eq!(TraceMediumKind::from_link_medium(LinkMedium::BleProximity(0xAA)), TraceMediumKind::ProximityL2);
        assert_eq!(TraceMediumKind::from_link_medium(LinkMedium::WifiProximity(0xBB)), TraceMediumKind::ProximityL2);
        assert_eq!(TraceMediumKind::from_link_medium(LinkMedium::WanOverlay), TraceMediumKind::BlindRelay);
    }

    #[test]
    fn fabric_handle_normalization_and_validation_edges() {
        for (raw, expected, expected_key) in [
            ("alice", "@alice.myc", "alice"),
            ("@Alice.MYC", "@alice.myc", "alice"),
            ("  @Bob_99-dev.test.myc  ", "@bob_99-dev.test.myc", "bob_99-dev.test"),
            ("a", "@a.myc", "a"),
        ] {
            let h = FabricHandle::normalize(raw).unwrap();
            assert_eq!(h.as_str(), expected);
            assert_eq!(h.normalized_key(), expected_key);
            assert_eq!(h.len_bytes(), ByteCount::new(expected.len() as u64));
            assert_eq!(format!("{h}"), expected);
            assert_eq!(h.as_ref(), expected);

            let mut cbor = Vec::new();
            ciborium::into_writer(&h, &mut cbor).unwrap();
            let roundtrip: FabricHandle = ciborium::from_reader(cbor.as_slice()).unwrap();
            assert_eq!(roundtrip, h);
        }

        let max_valid_key = "a".repeat(59);
        assert_eq!(FabricHandle::normalize(&max_valid_key).unwrap().len_bytes(), ByteCount::new(64));

        for invalid in [
            "",
            "   ",
            "@",
            ".myc",
            "@.myc",
            &"a".repeat(60),
            ".leadingdot",
            "trailingdot.",
            "double..dot",
            "white space",
            "bad/slash",
            "bad\\backslash",
            "user@extra",
            "emoji🎉",
            "ctrl\x00char",
        ] {
            assert!(FabricHandle::normalize(invalid).is_err(), "should reject `{invalid}`");
            let mut bad_cbor = Vec::new();
            ciborium::into_writer(&invalid, &mut bad_cbor).unwrap();
            assert!(ciborium::from_reader::<FabricHandle, _>(bad_cbor.as_slice()).is_err());
        }
    }

    #[test]
    fn text_namespace_mime_asset_endpoint_and_range_validation_edges() {
        // DisplayName
        assert_eq!(DisplayName::try_from_str("  ").unwrap().as_str(), "");
        assert_eq!(DisplayName::try_from_str("  Alice W.  ").unwrap().as_str(), "Alice W.");
        assert_eq!(DisplayName::try_from_str(&"x".repeat(128)).unwrap().as_str().len(), 128);
        assert!(DisplayName::try_from_str(&"x".repeat(129)).is_err());
        assert!(DisplayName::try_from_str("a\nb").is_err());
        assert!(DisplayName::try_from_str("a\x7fb").is_err());

        // ProfileBio
        assert_eq!(ProfileBio::try_from_str("  hello\n\tworld  ").unwrap().as_str(), "hello\n\tworld");
        assert_eq!(ProfileBio::try_from_str(&"b".repeat(1024)).unwrap().as_str().len(), 1024);
        assert!(ProfileBio::try_from_str(&"b".repeat(1025)).is_err());
        assert!(ProfileBio::try_from_str("bad\x00bio").is_err());
        assert!(ProfileBio::try_from_str("bad\x07bell").is_err());

        // DeviceLabel
        assert_eq!(DeviceLabel::default().as_str(), "Mycelium Device");
        assert_eq!(DeviceLabel::try_from_str(" Pixel 9 Pro ").unwrap().as_str(), "Pixel 9 Pro");
        assert_eq!(DeviceLabel::try_from_str(&"d".repeat(64)).unwrap().as_str().len(), 64);
        assert!(DeviceLabel::try_from_str("").is_err());
        assert!(DeviceLabel::try_from_str("   ").is_err());
        assert!(DeviceLabel::try_from_str(&"d".repeat(65)).is_err());
        assert!(DeviceLabel::try_from_str("dev\n1").is_err());

        // StateNamespace
        assert_eq!(StateNamespace::try_from_str("ui_prefs.v2-main").unwrap().as_str(), "ui_prefs.v2-main");
        for bad_ns in ["", ".", "..", "a..b", "a/b", "a\\b", "a b", &"n".repeat(65)] {
            assert!(StateNamespace::try_from_str(bad_ns).is_err());
        }

        // MimeType
        assert_eq!(MimeType::try_from_str("  IMAGE/SVG+XML ").unwrap().as_str(), "image/svg+xml");
        assert_eq!(MimeType::try_from_str("application/vnd.android.package-archive").unwrap().as_str(), "application/vnd.android.package-archive");
        let too_long_mime = format!("a/{}", "b".repeat(126));
        for bad_mime in ["", "image", "/webp", "image/", "image/webp/extra", "image /webp", "image/webp;foo", "image/web\np", too_long_mime.as_str()] {
            assert!(MimeType::try_from_str(bad_mime).is_err(), "should reject mime `{bad_mime}`");
        }

        // AssetFilename
        assert_eq!(AssetFilename::try_from_str("/photos/2026/a.webp").unwrap().as_str(), "photos/2026/a.webp");
        for bad_asset in ["", "/", ".", "..", "a/../b", "a/./b", "a\\b", "a\x00b", &"x".repeat(257)] {
            assert!(AssetFilename::try_from_str(bad_asset).is_err(), "should reject asset `{bad_asset}`");
        }
        let webp_mime = MimeType::try_from_str("image/webp").unwrap();
        let cleaned = AssetFilename::sanitized(Some("C:\\fakepath\\../../evil\x00photo.png"), "image", &webp_mime);
        assert_eq!(cleaned.as_str(), "evilphoto.webp");

        // EndpointSpec
        let ep_v4 = EndpointSpec::try_from_str(" 192.168.1.50:42819 ").unwrap();
        assert_eq!(ep_v4.as_str(), "192.168.1.50:42819");
        assert!(ep_v4.as_socket_addr().is_some());
        let ep_host = EndpointSpec::try_from_str("relay.example.com:42819#secret123").unwrap();
        assert!(ep_host.as_socket_addr().is_none());
        for bad_ep in ["", "   ", "host :42819", "host\n:42819", "host\0:42819", &"h".repeat(257)] {
            assert!(EndpointSpec::try_from_str(bad_ep).is_err());
        }

        // HttpRangeHeader
        assert_eq!(HttpRangeHeader::none().as_opt_str(), None);
        assert_eq!(HttpRangeHeader::none().parse_for_len(ByteCount::new(50)).unwrap(), None);
        let r_open = HttpRangeHeader::try_from_str("bytes=10-").unwrap();
        let br_open = r_open.parse_for_len(ByteCount::new(50)).unwrap().unwrap();
        assert_eq!((br_open.start, br_open.end), (10, 49));
        let r_suffix = HttpRangeHeader::try_from_str("bytes=-12").unwrap();
        let br_suffix = r_suffix.parse_for_len(ByteCount::new(50)).unwrap().unwrap();
        assert_eq!((br_suffix.start, br_suffix.end), (38, 49));
        assert!(r_open.parse_for_len(ByteCount::new(10)).is_err());
        for bad_rng in ["", "bytes=", "items=0-5", "bytes=5-2", "bytes=0-1,2-3", "bytes=abc-def", "bytes=0-5\n"] {
            assert!(HttpRangeHeader::try_from_str(bad_rng).is_err());
        }
        let mut rng_cbor = Vec::new();
        ciborium::into_writer(&r_open, &mut rng_cbor).unwrap();
        let dec_rng: HttpRangeHeader = ciborium::from_reader(rng_cbor.as_slice()).unwrap();
        assert_eq!(dec_rng, r_open);
    }

    #[test]
    fn pair_ticket_uri_mycblob_uri_and_author_directory_query_edges() {
        let broot = BaoRoot::from_raw_bytes([0x5E; 32]);
        let asset = AssetFilename::try_from_str("media/clip.webp").unwrap();
        let m_uri = MycblobUriString::from_parts(broot, &asset);
        assert_eq!(m_uri.as_str(), format!("mycblob://{}/media/clip.webp", broot.to_hex()));
        let parsed_m = MycblobUriString::try_from_str(m_uri.as_str()).unwrap();
        assert_eq!(parsed_m.parts(), (broot, asset));
        for bad_m in [
            "",
            "https://example.com/a",
            "mycblob://short/a",
            &format!("mycblob://{}", broot.to_hex()),
            &format!("mycblob://{}/../escape", broot.to_hex()),
        ] {
            assert!(MycblobUriString::try_from_str(bad_m).is_err());
        }

        let ticket = LivePairTicket {
            udp_addr: "192.168.1.25:42819".into(),
            peer_id: vec![0x41; 32],
            handle: "@alice.myc".into(),
            display_name: String::new(),
            ek_blake3_pin: vec![0x42; 32],
            invite_psk: vec![0x43; 32],
            candidates: vec!["10.0.0.5:42819".into()],
            bridges: vec!["relay.example.org:42819#abcd1234".into()],
        };
        let p_uri = PairTicketUri::from_ticket(&ticket).unwrap();
        let decoded_ticket = p_uri.decode_ticket().unwrap();
        assert_eq!(decoded_ticket.peer_id_array(), [0x41; 32]);
        assert_eq!(decoded_ticket.ek_pin_array(), [0x42; 32]);
        assert_eq!(decoded_ticket.invite_psk_array(), [0x43; 32]);
        assert_eq!(PairTicketUri::try_from_str(p_uri.as_str()).unwrap(), p_uri);
        for bad_p in ["", "http://pair", "myc://", "myc://pair/v1/!!!", &"myc://".repeat(200)] {
            assert!(PairTicketUri::try_from_str(bad_p).is_err());
        }

        assert_eq!(AuthorDirectoryQuery::parse("").unwrap(), None);
        assert_eq!(AuthorDirectoryQuery::parse("   \t ").unwrap(), None);
        let root = RootId::from_raw_bytes([0xAB; 32]);
        let q_hex = AuthorDirectoryQuery::parse(&root.to_hex()).unwrap().unwrap();
        let q_pref = AuthorDirectoryQuery::parse(&format!("root:{}", root.to_hex())).unwrap().unwrap();
        assert_eq!(q_hex, AuthorDirectoryQuery::ByRoot(root));
        assert_eq!(q_pref, q_hex);
        assert_eq!(q_hex.dht_key(), DhtKey::for_root(root));

        let q_hdl = AuthorDirectoryQuery::parse("  @Carol.MYC ").unwrap().unwrap();
        let carol = FabricHandle::normalize("carol").unwrap();
        assert_eq!(q_hdl, AuthorDirectoryQuery::ByHandle(carol.clone()));
        assert_eq!(q_hdl.dht_key(), DhtKey::for_handle(&carol));
        assert!(AuthorDirectoryQuery::parse("root:short").is_err());
        assert!(AuthorDirectoryQuery::parse("bad handle!").is_err());
    }

    #[test]
    fn secret_wrappers_enforce_redaction_ct_eq_zeroize_and_crockford_recovery() {
        let sec_a = RecoverySecret::from_raw_bytes([0x9A; 32]);
        let sec_b = RecoverySecret::from_raw_bytes([0x9B; 32]);
        assert_eq!(RecoverySecret::LEN, 32);
        assert!(sec_a.ct_eq(&RecoverySecret::from_raw_bytes([0x9A; 32])));
        assert!(!sec_a.ct_eq(&sec_b));
        assert_ne!(sec_a, sec_b);
        assert_eq!(format!("{sec_a:?}"), "RecoverySecret(<REDACTED>)");
        assert!(!format!("{sec_a:?}").contains("9a"));

        let code = sec_a.encode_recovery_code();
        assert!(code.starts_with("MYC-"));
        assert_eq!(RecoverySecret::decode_recovery_code(&code).unwrap(), sec_a);

        // Crockford tolerance for lowercase, spaces, hyphens, O->0, I/L->1
        let spaced = code.to_ascii_lowercase().replace('-', " ");
        assert_eq!(RecoverySecret::decode_recovery_code(&spaced).unwrap(), sec_a);

        // Tampering any character fails checksum
        let mut chars: Vec<char> = code.chars().collect();
        let last = chars.last_mut().unwrap();
        *last = if *last == '0' { '1' } else { '0' };
        let bad_code: String = chars.into_iter().collect();
        assert!(RecoverySecret::decode_recovery_code(&bad_code).is_err());
        assert!(RecoverySecret::decode_recovery_code("MYC-TOOSHORT").is_err());
        assert!(RecoverySecret::decode_recovery_code("BAD-00000").is_err());

        let hex_z = sec_a.to_hex_zeroizing();
        assert_eq!(RecoverySecret::from_hex(&hex_z).unwrap(), sec_a);
        assert!(RecoverySecret::from_hex("1234").is_err());
        assert!(RecoverySecret::from_hex(&"z".repeat(64)).is_err());
        assert!(RecoverySecret::try_from_slice(&[0u8; 31]).is_err());

        let mut pms = PreimageMasterSeed::from_zeroizing(Zeroizing::new([0x12; 32]));
        let mut ops = OscPairSecret::from_raw_bytes([0x34; 32]);
        let mut ock = OscCloakKey::from_raw_bytes([0x56; 32]);
        let mut vak = VaultAeadKey::from_raw_bytes([0x78; 32]);
        for (dbg, expected) in [
            (format!("{pms:?}"), "PreimageMasterSeed(<REDACTED>)"),
            (format!("{ops:?}"), "OscPairSecret(<REDACTED>)"),
            (format!("{ock:?}"), "OscCloakKey(<REDACTED>)"),
            (format!("{vak:?}"), "VaultAeadKey(<REDACTED>)"),
        ] {
            assert_eq!(dbg, expected);
        }
        pms.zeroize();
        ops.zeroize();
        ock.zeroize();
        vak.zeroize();
        assert_eq!(pms.as_bytes(), &[0u8; 32]);
        assert_eq!(ops.as_bytes(), &[0u8; 32]);
        assert_eq!(ock.as_bytes(), &[0u8; 32]);
        assert_eq!(vak.as_bytes(), &[0u8; 32]);

        let mut sk = MlDsaSigningKey::try_from_zeroizing(Zeroizing::new(vec![0xAA; 24])).unwrap();
        let mut dk = MlKemDecapsKey::try_from_slice(&[0xBB; 32]).unwrap();
        assert_eq!(sk.len_bytes(), ByteCount::new(24));
        assert_eq!(dk.len_bytes(), ByteCount::new(32));
        assert_eq!(format!("{sk:?}"), "MlDsaSigningKey(<REDACTED>)");
        assert_eq!(format!("{dk:?}"), "MlKemDecapsKey(<REDACTED>)");
        assert!(MlDsaSigningKey::try_from_vec(Vec::new()).is_err());
        assert!(MlDsaSigningKey::try_from_zeroizing(Zeroizing::new(Vec::new())).is_err());
        assert!(MlDsaSigningKey::try_from_slice(&[]).is_err());
        assert!(MlKemDecapsKey::try_from_vec(Vec::new()).is_err());
        assert!(MlKemDecapsKey::try_from_zeroizing(Zeroizing::new(Vec::new())).is_err());
        assert!(MlKemDecapsKey::try_from_slice(&[]).is_err());
        sk.zeroize();
        dk.zeroize();
        assert!(sk.as_bytes().iter().all(|&b| b == 0));
        assert!(dk.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn public_keys_and_payload_wrappers_enforce_bounds_and_cbor_safety() {
        assert!(MlDsaVerifyingKey::try_from_vec(Vec::new()).is_err());
        assert!(MlDsaVerifyingKey::try_from_vec(vec![1u8; MAX_PQ_PUBLIC_KEY_BYTES + 1]).is_err());
        let (vk_raw, sk_raw, ek_raw, _dk_raw) = test_suite03_keys(0x21);
        let vk = MlDsaVerifyingKey::try_from_vec(vk_raw.clone()).unwrap();
        let sk = MlDsaSigningKey::try_from_vec(sk_raw).unwrap();
        let sig = sk.sign_suite03(b"hello-world", b"ctx-v1").unwrap();
        assert!(vk.verify_suite03(b"hello-world", &sig, b"ctx-v1"));
        assert!(!vk.verify_suite03(b"tampered", &sig, b"ctx-v1"));
        assert!(!vk.verify_suite03(b"hello-world", &sig, b"wrong-ctx"));
        assert_eq!(vk.derive_root_id(), RootId::from_raw_bytes(*blake3::hash(&vk_raw).as_bytes()));
        assert_eq!(vk.derive_device_id(), DeviceId::from_raw_bytes(*blake3::hash(&vk_raw).as_bytes()));

        // Deserializing empty verifying key fails
        let mut empty_cbor = Vec::new();
        ciborium::into_writer(&serde_bytes::Bytes::new(&[]), &mut empty_cbor).unwrap();
        assert!(ciborium::from_reader::<MlDsaVerifyingKey, _>(empty_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<MlKemEncapsKey, _>(empty_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<ProfileImageBytes, _>(empty_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<ApkBinaryBytes, _>(empty_cbor.as_slice()).is_err());

        let ek = MlKemEncapsKey::try_from_slice(&ek_raw).unwrap();
        assert_eq!(ek.blake3_pin(), CapsuleDigest::from_raw_bytes(*blake3::hash(&ek_raw).as_bytes()));
        assert!(MlKemEncapsKey::try_from_vec(vec![0u8; MAX_PQ_PUBLIC_KEY_BYTES + 1]).is_err());

        assert!(ProfileImageBytes::try_from_vec(vec![1u8; MAX_PROFILE_IMAGE_BYTES + 1]).is_err());
        let pimg = ProfileImageBytes::try_from_vec(vec![0xAB; 64]).unwrap();
        assert_eq!(pimg.len_bytes(), ByteCount::new(64));
        assert_eq!(pimg.into_vec(), vec![0xAB; 64]);

        assert!(ApkBinaryBytes::try_from_vec(Vec::new()).is_err());
        let apk = ApkBinaryBytes::try_from_vec(vec![0x50, 0x4B, 0x03, 0x04]).unwrap();
        assert_eq!(apk.as_bytes(), &[0x50, 0x4B, 0x03, 0x04]);

        let op = OpaqueRecordPayload::from_slice(b"abc");
        let sc = SealedCiphertext::from_vec(vec![1, 2, 3, 4]);
        let bp = BlobPlaintext::from_vec(vec![5, 6]);
        let ap = AppStatePlaintext::from_vec(vec![7, 8, 9]);
        let tb = TraceBlob::from_vec(vec![10, 11]);
        assert_eq!((op.len_bytes().get(), sc.len_bytes().get(), bp.len_bytes().get(), ap.len_bytes().get(), tb.len_bytes().get()), (3, 4, 2, 3, 2));
        assert!(!op.is_empty());
        assert_eq!(op.into_vec(), b"abc");

        let env = AuthEnvelope56::from_raw_bytes([0x5A; 56]);
        let sr = env.to_sender_ratchet();
        assert_eq!(AuthEnvelope56::from_sender_ratchet(&sr), env);
        assert!(AuthEnvelope56::try_from_slice(&[0u8; 55]).is_err());
        assert!(AuthEnvelope56::try_from_slice(&[0u8; 57]).is_err());
        let mut env_cbor = Vec::new();
        ciborium::into_writer(&env, &mut env_cbor).unwrap();
        assert_eq!(ciborium::from_reader::<AuthEnvelope56, _>(env_cbor.as_slice()).unwrap(), env);
    }

    #[test]
    fn verified_device_manifest_and_dht_record_reject_forgeries_and_expiry() {
        let (root_vk, root_sk, root_ek, _) = test_suite03_keys(0x31);
        let (dev_vk, _, dev_ek, _) = test_suite03_keys(0x32);
        let root_id = MlDsaVerifyingKey::try_from_vec(root_vk.clone()).unwrap().derive_root_id();
        let dev_id = MlDsaVerifyingKey::try_from_vec(dev_vk.clone()).unwrap().derive_device_id();

        let entry = ConstellationDeviceEntry {
            device_id: dev_id.into_bytes(),
            device_sig_vk: dev_vk.clone(),
            static_kem_ek: dev_ek,
            preimage_anchor_24: [0x01; 24],
            label: "Desktop".into(),
            added_hlc_ms: 1_700_000_000_000,
            cap_rights: CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        };
        let manifest = SignedDeviceManifest::sign(
            root_id.into_bytes(),
            root_vk.clone(),
            &root_sk,
            1,
            1_700_000_000_000,
            vec![entry],
            Vec::new(),
        )
        .unwrap();

        let mut bad_epoch = manifest.clone();
        bad_epoch.epoch = 9;
        assert!(VerifiedDeviceManifest::verify(bad_epoch).is_err());

        let mut bad_sig = manifest.clone();
        bad_sig.root_sig[0] ^= 0xFF;
        assert!(VerifiedDeviceManifest::verify(bad_sig).is_err());

        let v_man = VerifiedDeviceManifest::verify(manifest).unwrap();
        assert_eq!(v_man.root_id(), root_id);
        assert_eq!(v_man.epoch(), ManifestEpoch::new(1));
        assert_eq!(v_man.device_count(), DeviceCount::new(1));
        assert!(v_man.is_device_active(dev_id));
        assert!(!v_man.is_device_active(DeviceId::zero()));
        assert_eq!(v_man.into_inner().epoch, 1);

        let t0 = 1_700_000_010_000u64;
        let rec = SignedDhtAuthorRecord::sign(
            root_id.into_bytes(),
            dev_id.into_bytes(),
            "@alice.myc".into(),
            "Alice".into(),
            "bio".into(),
            None,
            None,
            root_ek,
            root_vk,
            vec!["127.0.0.1:42819".into()],
            Vec::new(),
            Vec::<SpacetimeCapsule>::new(),
            t0,
            3,
            &root_sk,
        )
        .unwrap();

        // Tampered record rejected
        let mut bad_rec = rec.clone();
        bad_rec.display_name = "Mallory".into();
        assert!(VerifiedDhtRecord::verify_live(bad_rec, HlcPhysicalMs::new(t0)).is_err());

        // Expired record rejected (> 7 days)
        assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 + 7 * 86_400_000)).is_err());

        // Future skew > 5 min rejected
        assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 - 400_000)).is_err());

        // Live record accepted
        let v_rec = VerifiedDhtRecord::verify_live(rec, HlcPhysicalMs::new(t0 + 1_000)).unwrap();
        assert_eq!(v_rec.root_id(), root_id);
        assert_eq!(v_rec.hlc(), HlcInstant::new(HlcPhysicalMs::new(t0), HlcLogical::new(3)));
        assert_eq!(v_rec.into_inner().handle, "@alice.myc");
    }

    #[test]
    fn verified_apk_witness_equivocation_and_council_manifest_reject_forgeries() {
        let (w_vk, w_sk, _, _) = test_suite03_keys(0x41);
        let w_root = MlDsaVerifyingKey::try_from_vec(w_vk.clone()).unwrap().derive_root_id();
        let w1 = ApkWitnessAttestation::sign_new(
            w_vk.clone(),
            &w_sk,
            100,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            true,
            1_700_000_000,
        )
        .unwrap();
        let mut bad_w = w1.clone();
        bad_w.apk_sha256[0] ^= 0x01;
        assert!(VerifiedApkWitness::verify(bad_w).is_err());
        let vw = VerifiedApkWitness::verify(w1.clone()).unwrap();
        assert_eq!(vw.witness_root(), w_root);
        assert_eq!(vw.version_code(), ApkVersionCode::new(100));
        assert_eq!(vw.bao_root(), BaoRoot::from_raw_bytes([0x22; 32]));
        assert_eq!(vw.cert_sha256(), CertSha256::from_raw_bytes([0x33; 32]));
        assert!(vw.into_inner().is_seeder);

        let w2 = ApkWitnessAttestation::sign_new(
            w_vk,
            &w_sk,
            100,
            [0x99; 32],
            [0x22; 32],
            [0x33; 32],
            true,
            1_700_000_001,
        )
        .unwrap();
        let veq = VerifiedEquivocationProof::verify(ApkEquivocationProof { a: w1.clone(), b: w2.clone() }).unwrap();
        assert_eq!(veq.offender_root(), w_root);
        assert_eq!(veq.version_code(), ApkVersionCode::new(100));
        assert_eq!(veq.into_inner().a, w1);

        // Identical hashes do NOT form an equivocation proof
        assert!(VerifiedEquivocationProof::verify(ApkEquivocationProof { a: w1.clone(), b: w1 }).is_err());

        // Suite 0x01 2-of-3 release manifest
        let (c0_vk, c0_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x71; 64]).unwrap();
        let (c1_vk, c1_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x72; 64]).unwrap();
        let (c2_vk, _c2_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x73; 64]).unwrap();
        let council_vks = CouncilVerifyingKeys::new([
            MlDsaVerifyingKey::try_from_vec(c0_vk).unwrap(),
            MlDsaVerifyingKey::try_from_vec(c1_vk).unwrap(),
            MlDsaVerifyingKey::try_from_vec(c2_vk).unwrap(),
        ]);
        let mut apk_manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 205,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: 4_096_000,
            apk_sha256: [0x11; 32],
            apk_bao_root: [0x22; 32],
            signing_cert_sha256: [0x33; 32],
            min_schema_version: 1,
            release_notes: "stable".into(),
            council_signatures: Vec::new(),
        };
        apk_manifest.sign_with_council_key(0, &c0_sk).unwrap();
        assert!(VerifiedApkManifest::verify(apk_manifest.clone(), &council_vks).is_err());
        apk_manifest.sign_with_council_key(1, &c1_sk).unwrap();

        let mut oversize = apk_manifest.clone();
        oversize.apk_size_bytes = MAX_APK_SIZE_BYTES_KERNEL + 1;
        assert!(VerifiedApkManifest::verify(oversize, &council_vks).is_err());

        let mut zero_size = apk_manifest.clone();
        zero_size.apk_size_bytes = 0;
        assert!(VerifiedApkManifest::verify(zero_size, &council_vks).is_err());

        let v_apk = VerifiedApkManifest::verify(apk_manifest, &council_vks).unwrap();
        assert_eq!(v_apk.version_code(), ApkVersionCode::new(205));
        assert_eq!(v_apk.bao_root(), BaoRoot::from_raw_bytes([0x22; 32]));
        assert_eq!(v_apk.cert_sha256(), CertSha256::from_raw_bytes([0x33; 32]));
        assert_eq!(v_apk.apk_size(), ByteCount::new(4_096_000));
        assert_eq!(v_apk.into_inner().version_code, 205);
    }

    #[test]
    fn verified_scope_commit_and_authenticated_capsule_open_enforce_ratchet_auth() {
        let (alice_vk, alice_sk, alice_ek, _alice_dk) = test_suite03_keys(0x51);
        let (bob_vk, bob_sk, bob_ek, bob_dk) = test_suite03_keys(0x52);
        let alice_rid = MlDsaVerifyingKey::try_from_vec(alice_vk.clone()).unwrap().derive_root_id();
        let bob_rid = MlDsaVerifyingKey::try_from_vec(bob_vk.clone()).unwrap().derive_root_id();
        let alice_did = DeviceId::from_raw_bytes([0xA1; 32]);
        let scope = ScopeId::pair(alice_rid, bob_rid);

        let mut alice_ratchet = ScopeRatchetManager::default();
        let commit = alice_ratchet
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::Genesis,
                vec![alice_rid.into_bytes(), bob_rid.into_bytes()],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice_rid.into_bytes(), kem_ek: &alice_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob_rid.into_bytes(), kem_ek: &bob_ek },
                ],
                alice_rid.into_bytes(),
                &alice_vk,
                &alice_sk,
            )
            .unwrap();

        let mut forged_commit = commit.clone();
        forged_commit.epoch_num = 77;
        assert!(VerifiedScopeCommit::verify(forged_commit).is_err());

        let verified_commit = VerifiedScopeCommit::verify(commit).unwrap();
        assert_eq!(verified_commit.scope_id(), scope);
        assert_eq!(verified_commit.epoch_num(), EpochNum::new(1));
        assert_eq!(verified_commit.committer_root(), alice_rid);

        let mut bob_ratchet = ScopeRatchetManager::default();
        bob_ratchet
            .admit_pq_epoch_commit(
                verified_commit.as_inner(),
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: bob_rid.into_bytes(),
                    kem_ek: &bob_ek,
                    kem_dk: &bob_dk,
                },
            )
            .unwrap();

        let eid = EntityId::from_raw_bytes([0xE1; 32]);
        let hlc = HlcInstant::new(HlcPhysicalMs::new(1_700_000_000_500), HlcLogical::new(1));
        let (ct_raw, env_raw) = alice_ratchet
            .seal_in_scope(
                scope.as_bytes(),
                eid.as_bytes(),
                alice_rid.as_bytes(),
                alice_did.as_bytes(),
                hlc.physical.get(),
                hlc.logical.get(),
                b"end-to-end-verified-msg",
            )
            .unwrap();
        let ct = SealedCiphertext::from_vec(ct_raw);
        let env = AuthEnvelope56::from_raw_bytes(env_raw);

        // Wrong entity_id AAD mismatch MUST fail authentication
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob_ratchet,
                scope,
                EntityId::from_raw_bytes([0xE2; 32]),
                alice_rid,
                alice_did,
                hlc,
                &ct,
                &env,
            )
            .is_err()
        );

        // Tampered ciphertext MUST fail AEAD verification
        let mut bad_ct = ct.as_bytes().to_vec();
        bad_ct[0] ^= 0xFF;
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob_ratchet,
                scope,
                eid,
                alice_rid,
                alice_did,
                hlc,
                &SealedCiphertext::from_vec(bad_ct),
                &env,
            )
            .is_err()
        );

        // Valid open produces unforgeable AuthenticatedCapsuleOpen token
        let opened = AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob_ratchet,
            scope,
            eid,
            alice_rid,
            alice_did,
            hlc,
            &ct,
            &env,
        )
        .unwrap();
        assert_eq!(opened.scope_id(), scope);
        assert_eq!(opened.entity_id(), eid);
        assert_eq!(opened.sender_root_id(), alice_rid);
        assert_eq!(opened.sender_device_id(), alice_did);
        assert_eq!(opened.hlc(), hlc);
        assert_eq!(opened.payload().as_bytes(), b"end-to-end-verified-msg");
        assert_eq!(opened.into_payload().as_bytes(), b"end-to-end-verified-msg");

        // Replay of exact same ratchet_seq MUST fail
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob_ratchet,
                scope,
                eid,
                alice_rid,
                alice_did,
                hlc,
                &ct,
                &env,
            )
            .is_err()
        );

        // Revocation epoch cuts off Bob cleanly
        let revoke_commit = alice_ratchet
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::MemberRemove,
                vec![alice_rid.into_bytes()],
                vec![bob_rid.into_bytes()],
                &[ScopeRecipientKey::PqKemEk {
                    recipient_id: alice_rid.into_bytes(),
                    kem_ek: &alice_ek,
                }],
                alice_rid.into_bytes(),
                &alice_vk,
                &alice_sk,
            )
            .unwrap();
        let v_rev = VerifiedScopeCommit::verify(revoke_commit).unwrap();
        assert_eq!(v_rev.epoch_num(), EpochNum::new(2));
        let _ = (bob_vk, bob_sk);
    }

    #[test]
    fn every_fixed_id_supports_json_cbor_ct_eq_zero_and_slice_validation() {
        macro_rules! check_id {
            ($ty:ty, $byte:expr) => {{
                let val = <$ty>::from_raw_bytes([$byte; <$ty>::LEN]);
                let zero = <$ty>::zero();
                assert!(zero.is_zero());
                assert!(!val.is_zero());
                assert!(val.ct_eq(&<$ty>::from_raw_bytes([$byte; <$ty>::LEN])));
                assert!(!val.ct_eq(&zero));
                assert_eq!(<$ty>::try_from_slice(val.as_bytes()).unwrap(), val);
                assert!(<$ty>::try_from_slice(&[0u8; <$ty>::LEN - 1]).is_err());
                assert_eq!(<$ty>::try_from_hex(&val.to_hex()).unwrap(), val);
                assert!(<$ty>::try_from_hex("00").is_err());
                assert!(<$ty>::try_from_hex(&"z".repeat(<$ty>::LEN * 2)).is_err());
                let json = serde_json::to_string(&val).unwrap();
                let from_json: $ty = serde_json::from_str(&json).unwrap();
                assert_eq!(from_json, val);
                let mut cbor = Vec::new();
                ciborium::into_writer(&val, &mut cbor).unwrap();
                let from_cbor: $ty = ciborium::from_reader(cbor.as_slice()).unwrap();
                assert_eq!(from_cbor, val);
                assert_eq!(format!("{val}"), val.to_hex());
                assert!(format!("{val:?}").starts_with(stringify!($ty)));
            }};
        }

        check_id!(RootId, 0x11);
        check_id!(DeviceId, 0x22);
        check_id!(ScopeId, 0x33);
        check_id!(EntityId, 0x44);
        check_id!(DropTag, 0x55);
        check_id!(CapsuleDigest, 0x66);
        check_id!(BaoRoot, 0x77);
        check_id!(CertSha256, 0x88);
        check_id!(RendezvousTag, 0x99);
        check_id!(DhtKey, 0xAA);
        check_id!(DeterministicEpochSeed, 0xBB);
        check_id!(ParentFold, 0xCC);
        check_id!(EpochTag, 0xDD);
        check_id!(IbltRoot8, 0xEE);
        check_id!(OscDetectKey, 0x12);
        check_id!(NullifierPreimage, 0x34);
        check_id!(PreimageAnchor24, 0x56);
    }

    #[test]
    fn every_typed_numeric_supports_checked_saturating_and_json_roundtrip() {
        macro_rules! check_uint {
            ($ty:ty, $inner:ty, $a:expr, $b:expr) => {{
                let va = <$ty>::new($a);
                let vb = <$ty>::new($b);
                assert_eq!(<$ty>::ZERO.get(), 0);
                assert_eq!(va.get(), $a);
                assert_eq!(vb.get(), $b);
                assert_eq!(va.checked_add(vb), Some(<$ty>::new($a + $b)));
                assert_eq!(va.checked_sub(vb), Some(<$ty>::new($a - $b)));
                assert_eq!(vb.checked_sub(va), None);
                assert_eq!(vb.saturating_sub(va), <$ty>::ZERO);
                assert_eq!(<$ty>::new(<$inner>::MAX).checked_add(<$ty>::new(1)), None);
                assert_eq!(
                    <$ty>::new(<$inner>::MAX).saturating_add(<$ty>::new(1)),
                    <$ty>::new(<$inner>::MAX)
                );
                let raw: $inner = va.into();
                assert_eq!(raw, $a);
                assert_eq!(<$ty>::from($a), va);
                let json = serde_json::to_string(&va).unwrap();
                let dec: $ty = serde_json::from_str(&json).unwrap();
                assert_eq!(dec, va);
            }};
        }

        check_uint!(HlcPhysicalMs, u64, 1_000, 250);
        check_uint!(HlcLogical, u32, 40, 15);
        check_uint!(UnixSecs, u64, 1_700_000_000, 60);
        check_uint!(DurationMs, u64, 500, 125);
        check_uint!(RetentionSecs, u64, 3600, 600);
        check_uint!(EpochNum, u64, 12, 3);
        check_uint!(RatchetSeq, u64, 99, 1);
        check_uint!(ProfileRevision, u64, 8, 2);
        check_uint!(BackupRevision, u64, 16, 4);
        check_uint!(ManifestEpoch, u64, 5, 1);
        check_uint!(ApkVersionCode, u64, 200, 10);
        check_uint!(ChunkGroupIndex, u32, 64, 16);
        check_uint!(SymbolIndex, u32, 32, 8);
        check_uint!(SymbolCount, usize, 128, 32);
        check_uint!(RecordCount, usize, 256, 64);
        check_uint!(PeerCount, usize, 24, 6);
        check_uint!(DeviceCount, usize, 16, 4);
        check_uint!(BranchCount, usize, 8, 2);
        check_uint!(UnicastPort, u16, 42819, 100);
        check_uint!(IpPrefixBucket, u32, 0x0A00_0000, 1);
        check_uint!(ScopeTier, u8, 3, 1);
        check_uint!(FeedRing, u8, 4, 2);
        check_uint!(TraceSeq, u64, 1024, 1);
        check_uint!(ConductanceQ16, u64, 65_536, 1_024);
        check_uint!(WorkKib, u64, 16_384, 512);
        check_uint!(ElapsedSecs, u64, 86_400, 3_600);
        check_uint!(MbmlRatioQ16, u32, 65_536, 19_661);
        check_uint!(EigenTrustQ32, u32, 0x4000_0000, 0x1000_0000);
        check_uint!(BurdenEwmaBps, u64, 100_000, 25_000);
        check_uint!(ByteCount, u64, 65_536, 16_384);
    }

    #[test]
    fn crockford_recovery_code_rejects_every_single_char_mutation() {
        let secret = RecoverySecret::from_raw_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10, 0xAA, 0x55, 0xCC, 0x33, 0x77, 0x88, 0x99, 0x11, 0x22, 0x44, 0x66, 0xEE,
            0xDD, 0xBB, 0x00, 0xFF,
        ]);
        let code = secret.encode_recovery_code();
        assert_eq!(code.len(), 3 + 11 * 6);

        // Verify Crockford alias normalization (O->0, I/L->1) works on valid tokens
        let aliased = code.replace('0', "o").replace('1', "l");
        assert_eq!(RecoverySecret::decode_recovery_code(&aliased).unwrap(), secret);

        // Mutating any single payload/checksum symbol (after "MYC-") MUST fail checksum verification
        let bytes = code.as_bytes();
        for i in 4..bytes.len() {
            if bytes[i] == b'-' {
                continue;
            }
            let mut mutated = bytes.to_vec();
            mutated[i] = if bytes[i] == b'2' { b'3' } else { b'2' };
            let mutated_str = String::from_utf8(mutated).unwrap();
            assert!(
                RecoverySecret::decode_recovery_code(&mutated_str).is_err(),
                "tamper at pos {i} was not caught"
            );
        }
    }

    #[test]
    fn validated_device_manifest_rejects_empty_revoked_and_mismatched_keys() {
        let (root_vk, root_sk, _, _) = test_suite03_keys(0x61);
        let (dev_vk, _, dev_ek, _) = test_suite03_keys(0x62);
        let (other_vk, _, _, _) = test_suite03_keys(0x63);
        let root_id = MlDsaVerifyingKey::try_from_vec(root_vk.clone()).unwrap().derive_root_id();
        let dev_id = MlDsaVerifyingKey::try_from_vec(dev_vk.clone()).unwrap().derive_device_id();

        let entry = ConstellationDeviceEntry {
            device_id: dev_id.into_bytes(),
            device_sig_vk: dev_vk.clone(),
            static_kem_ek: dev_ek.clone(),
            preimage_anchor_24: [0x01; 24],
            label: "Phone".into(),
            added_hlc_ms: 1_700_000_000_000,
            cap_rights: CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        };
        let valid = SignedDeviceManifest::sign(
            root_id.into_bytes(),
            root_vk.clone(),
            &root_sk,
            1,
            1_700_000_000_000,
            vec![entry.clone()],
            Vec::new(),
        )
        .unwrap();

        // Empty devices fails verification
        let mut empty_devs = valid.clone();
        empty_devs.devices.clear();
        assert!(VerifiedDeviceManifest::verify(empty_devs).is_err());

        // Mismatched device_sig_vk fails verification
        let mut bad_dev_vk = valid.clone();
        bad_dev_vk.devices[0].device_sig_vk = other_vk;
        assert!(VerifiedDeviceManifest::verify(bad_dev_vk).is_err());

        // Epoch 0 fails verification
        let mut epoch_zero = valid.clone();
        epoch_zero.epoch = 0;
        assert!(VerifiedDeviceManifest::verify(epoch_zero).is_err());

        // Revoked device listed inside active devices fails verification
        let mut self_revoked = valid.clone();
        self_revoked.revoked_device_ids.push(dev_id.into_bytes());
        assert!(VerifiedDeviceManifest::verify(self_revoked).is_err());

        // Unrevoked device passes
        let verified = VerifiedDeviceManifest::verify(valid).unwrap();
        assert_eq!(verified.as_inner().devices.len(), 1);
        assert!(verified.is_device_active(dev_id));
    }

    #[test]
    fn authenticated_capsule_open_handles_out_of_order_skipped_ratchet_messages() {
        let (alice_vk, alice_sk, alice_ek, _) = test_suite03_keys(0x71);
        let (bob_vk, _, bob_ek, bob_dk) = test_suite03_keys(0x72);
        let alice_rid = MlDsaVerifyingKey::try_from_vec(alice_vk.clone()).unwrap().derive_root_id();
        let bob_rid = MlDsaVerifyingKey::try_from_vec(bob_vk).unwrap().derive_root_id();
        let alice_did = DeviceId::from_raw_bytes([0xD1; 32]);
        let scope = ScopeId::pair(alice_rid, bob_rid);

        let mut alice = ScopeRatchetManager::default();
        let commit = alice
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::Genesis,
                vec![alice_rid.into_bytes(), bob_rid.into_bytes()],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice_rid.into_bytes(), kem_ek: &alice_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob_rid.into_bytes(), kem_ek: &bob_ek },
                ],
                alice_rid.into_bytes(),
                &alice_vk,
                &alice_sk,
            )
            .unwrap();
        let v_commit = VerifiedScopeCommit::verify(commit).unwrap();

        let mut bob = ScopeRatchetManager::default();
        bob.admit_pq_epoch_commit(
            v_commit.as_inner(),
            &LocalScopeUnwrapKey::PqKemDk {
                recipient_id: bob_rid.into_bytes(),
                kem_ek: &bob_ek,
                kem_dk: &bob_dk,
            },
        )
        .unwrap();

        let mut sealed_msgs = Vec::new();
        for seq in 0..3u64 {
            let eid = EntityId::from_raw_bytes([0x10 + seq as u8; 32]);
            let hlc = HlcInstant::new(HlcPhysicalMs::new(1_700_000_000_000 + seq * 100), HlcLogical::new(seq as u32));
            let body = format!("msg-{seq}");
            let (ct, env) = alice
                .seal_in_scope(
                    scope.as_bytes(),
                    eid.as_bytes(),
                    alice_rid.as_bytes(),
                    alice_did.as_bytes(),
                    hlc.physical.get(),
                    hlc.logical.get(),
                    body.as_bytes(),
                )
                .unwrap();
            sealed_msgs.push((eid, hlc, SealedCiphertext::from_vec(ct), AuthEnvelope56::from_raw_bytes(env), body));
        }

        // Deliver seq=2 first (skipping 0 and 1), then deliver seq=0 and seq=1 out of order
        for idx in [2usize, 0, 1] {
            let (eid, hlc, ct, env, expected) = &sealed_msgs[idx];
            let opened = AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                *eid,
                alice_rid,
                alice_did,
                *hlc,
                ct,
                env,
            )
            .unwrap();
            assert_eq!(opened.payload().as_bytes(), expected.as_bytes());
        }
    }

    #[test]
    fn json_serialization_roundtrips_for_validated_types_and_queries() {
        let handle = FabricHandle::normalize("Alice_Dev").unwrap();
        let display = DisplayName::try_from_str("Alice Dev").unwrap();
        let bio = ProfileBio::try_from_str("Sovereign mesh builder").unwrap();
        let label = DeviceLabel::try_from_str("ThinkPad").unwrap();
        let ns = StateNamespace::try_from_str("chat_state.v1").unwrap();
        let asset = AssetFilename::try_from_str("avatar.webp").unwrap();
        let mime = MimeType::try_from_str("image/webp").unwrap();
        let range = HttpRangeHeader::try_from_str("bytes=0-1023").unwrap();
        let endpoint = EndpointSpec::try_from_str("127.0.0.1:42819").unwrap();
        let query_h = AuthorDirectoryQuery::parse("@alice_dev.myc").unwrap().unwrap();
        let query_r = AuthorDirectoryQuery::ByRoot(RootId::from_raw_bytes([0x7E; 32]));

        let bundle = (
            handle.clone(),
            display.clone(),
            bio.clone(),
            label.clone(),
            ns.clone(),
            asset.clone(),
            mime.clone(),
            range.clone(),
            endpoint.clone(),
            query_h.clone(),
            query_r.clone(),
        );
        let json = serde_json::to_string(&bundle).unwrap();
        let decoded: (
            FabricHandle,
            DisplayName,
            ProfileBio,
            DeviceLabel,
            StateNamespace,
            AssetFilename,
            MimeType,
            HttpRangeHeader,
            EndpointSpec,
            AuthorDirectoryQuery,
            AuthorDirectoryQuery,
        ) = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, bundle);

        // Tampered JSON payload with traversal in AssetFilename or bad handle fails Deserialize
        assert!(serde_json::from_str::<AssetFilename>("\"../secret\"").is_err());
        assert!(serde_json::from_str::<FabricHandle>("\"bad handle\"").is_err());
        assert!(serde_json::from_str::<MimeType>("\"not-a-mime\"").is_err());
        assert!(serde_json::from_str::<StateNamespace>("\"../bad\"").is_err());
        assert!(serde_json::from_str::<EndpointSpec>("\"bad host\"").is_err());
        assert!(serde_json::from_str::<HttpRangeHeader>("\"items=0-5\"").is_err());
        assert!(serde_json::from_str::<PairTicketUri>("\"https://evil\"").is_err());
        assert!(serde_json::from_str::<MycblobUriString>("\"mycblob://bad/x\"").is_err());
    }

    #[test]
    fn hlc_multi_node_causal_chain_and_pair_ticket_trimming_behave_accurately() {
        // Multi-node causal HLC chain: A -> B -> C -> A
        let wall_a = HlcPhysicalMs::new(1_700_000_000_000);
        let wall_b = HlcPhysicalMs::new(1_700_000_000_500);
        let wall_c = HlcPhysicalMs::new(1_700_000_000_200); // behind B

        let mut ha = HlcInstant::zero().tick_wall(wall_a);
        let mut hb = HlcInstant::zero().tick_wall(wall_b);
        let mut hc = HlcInstant::zero().tick_wall(wall_c);

        hb = hb.observe_remote(wall_b, ha);
        assert!(hb > ha);
        hc = hc.observe_remote(wall_c, hb);
        assert!(hc > hb);
        ha = ha.observe_remote(wall_a, hc);
        assert!(ha > hc);

        // PairTicketUri enforces 440B URI cap even with excess candidates/bridges
        let ticket = LivePairTicket {
            udp_addr: "192.168.1.25:42819".into(),
            peer_id: vec![0x41; 32],
            handle: "@alice.myc".into(),
            display_name: String::new(),
            ek_blake3_pin: vec![0x42; 32],
            invite_psk: vec![0x43; 32],
            candidates: vec![
                "10.0.0.1:42819".into(),
                "10.0.0.2:42819".into(),
                "10.0.0.3:42819".into(),
                "10.0.0.4:42819".into(),
            ],
            bridges: vec![
                "relay1.example.org:42819#secret1111".into(),
                "relay2.example.org:42819#secret2222".into(),
                "relay3.example.org:42819#secret3333".into(),
            ],
        };
        let uri = PairTicketUri::from_ticket(&ticket).unwrap();
        assert!(uri.len_bytes().get() <= PAIR_URI_MAX_ASCII_BYTES as u64);
        let decoded = uri.decode_ticket().unwrap();
        assert!(decoded.candidates.len() <= 3);
        assert!(decoded.bridges.len() <= 2);

        // CouncilVerifyingKeys rejects duplicate key_index or bad council signature
        let (c0_vk, c0_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x81; 64]).unwrap();
        let (c1_vk, _c1_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x82; 64]).unwrap();
        let (c2_vk, _c2_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0x83; 64]).unwrap();
        let council_vks = CouncilVerifyingKeys::new([
            MlDsaVerifyingKey::try_from_vec(c0_vk).unwrap(),
            MlDsaVerifyingKey::try_from_vec(c1_vk).unwrap(),
            MlDsaVerifyingKey::try_from_vec(c2_vk).unwrap(),
        ]);
        assert_eq!(council_vks.keys().len(), 3);
        let mut manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 10,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: 1024,
            apk_sha256: [0x11; 32],
            apk_bao_root: [0x22; 32],
            signing_cert_sha256: [0x33; 32],
            min_schema_version: 1,
            release_notes: "notes".into(),
            council_signatures: Vec::new(),
        };
        manifest.sign_with_council_key(0, &c0_sk).unwrap();
        let dup_sig = manifest.council_signatures[0].clone();
        manifest.council_signatures.push(dup_sig);
        assert!(VerifiedApkManifest::verify(manifest, &council_vks).is_err());
    }

    #[test]
    fn authenticated_capsule_open_rejects_every_aad_field_mismatch() {
        let (alice_vk, alice_sk, alice_ek, _) = test_suite03_keys(0x91);
        let (bob_vk, _, bob_ek, bob_dk) = test_suite03_keys(0x92);
        let alice_rid = MlDsaVerifyingKey::try_from_vec(alice_vk.clone()).unwrap().derive_root_id();
        let bob_rid = MlDsaVerifyingKey::try_from_vec(bob_vk).unwrap().derive_root_id();
        let alice_did = DeviceId::from_raw_bytes([0xC1; 32]);
        let scope = ScopeId::pair(alice_rid, bob_rid);

        let mut alice = ScopeRatchetManager::default();
        let commit = alice
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::Genesis,
                vec![alice_rid.into_bytes(), bob_rid.into_bytes()],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice_rid.into_bytes(), kem_ek: &alice_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob_rid.into_bytes(), kem_ek: &bob_ek },
                ],
                alice_rid.into_bytes(),
                &alice_vk,
                &alice_sk,
            )
            .unwrap();
        let v_commit = VerifiedScopeCommit::verify(commit).unwrap();

        let mut bob = ScopeRatchetManager::default();
        bob.admit_pq_epoch_commit(
            v_commit.as_inner(),
            &LocalScopeUnwrapKey::PqKemDk {
                recipient_id: bob_rid.into_bytes(),
                kem_ek: &bob_ek,
                kem_dk: &bob_dk,
            },
        )
        .unwrap();

        let eid = EntityId::from_raw_bytes([0x33; 32]);
        let hlc = HlcInstant::new(HlcPhysicalMs::new(1_700_000_001_000), HlcLogical::new(7));
        let (ct_raw, env_raw) = alice
            .seal_in_scope(
                scope.as_bytes(),
                eid.as_bytes(),
                alice_rid.as_bytes(),
                alice_did.as_bytes(),
                hlc.physical.get(),
                hlc.logical.get(),
                b"aad-bound-secret",
            )
            .unwrap();
        let ct = SealedCiphertext::from_vec(ct_raw);
        let env = AuthEnvelope56::from_raw_bytes(env_raw);

        // 1. Wrong scope_id
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                ScopeId::from_raw_bytes([0xEE; 32]),
                eid,
                alice_rid,
                alice_did,
                hlc,
                &ct,
                &env,
            )
            .is_err()
        );
        // 2. Wrong sender_root_id
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                bob_rid,
                alice_did,
                hlc,
                &ct,
                &env,
            )
            .is_err()
        );
        // 3. Wrong sender_device_id
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                alice_rid,
                DeviceId::from_raw_bytes([0xC2; 32]),
                hlc,
                &ct,
                &env,
            )
            .is_err()
        );
        // 4. Wrong HlcPhysicalMs
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                alice_rid,
                alice_did,
                HlcInstant::new(HlcPhysicalMs::new(hlc.physical.get() + 1), hlc.logical),
                &ct,
                &env,
            )
            .is_err()
        );
        // 5. Wrong HlcLogical
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                alice_rid,
                alice_did,
                HlcInstant::new(hlc.physical, HlcLogical::new(hlc.logical.get() + 1)),
                &ct,
                &env,
            )
            .is_err()
        );
        // 6. Tampered envelope tag
        let mut bad_env = *env.as_bytes();
        bad_env[55] ^= 0x01;
        assert!(
            AuthenticatedCapsuleOpen::open_in_scope(
                &mut bob,
                scope,
                eid,
                alice_rid,
                alice_did,
                hlc,
                &ct,
                &AuthEnvelope56::from_raw_bytes(bad_env),
            )
            .is_err()
        );

        // Exact matching AAD succeeds
        let opened = AuthenticatedCapsuleOpen::open_in_scope(
            &mut bob,
            scope,
            eid,
            alice_rid,
            alice_did,
            hlc,
            &ct,
            &env,
        )
        .unwrap();
        assert_eq!(opened.payload().as_bytes(), b"aad-bound-secret");
    }

    #[test]
    fn verified_apk_witness_and_equivocation_reject_every_field_tamper() {
        let (w_vk, w_sk, _, _) = test_suite03_keys(0xA1);
        let (other_vk, other_sk, _, _) = test_suite03_keys(0xA2);

        let att = ApkWitnessAttestation::sign_new(
            w_vk.clone(),
            &w_sk,
            500,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            false,
            1_700_000_000,
        )
        .unwrap();

        let mut t1 = att.clone();
        t1.witness_root_id[0] ^= 0xFF;
        assert!(VerifiedApkWitness::verify(t1).is_err());

        let mut t2 = att.clone();
        t2.apk_bao_root[0] ^= 0xFF;
        assert!(VerifiedApkWitness::verify(t2).is_err());

        let mut t3 = att.clone();
        t3.signing_cert_sha256[0] ^= 0xFF;
        assert!(VerifiedApkWitness::verify(t3).is_err());

        let mut t4 = att.clone();
        t4.is_seeder = true;
        assert!(VerifiedApkWitness::verify(t4).is_err());

        let mut t5 = att.clone();
        t5.timestamp_unix_s += 1;
        assert!(VerifiedApkWitness::verify(t5).is_err());

        let mut t6 = att.clone();
        t6.suite03_signature.clear();
        assert!(VerifiedApkWitness::verify(t6).is_err());

        // Equivocation differing only in bao_root succeeds
        let att_bao_diff = ApkWitnessAttestation::sign_new(
            w_vk.clone(),
            &w_sk,
            500,
            [0x11; 32],
            [0x99; 32],
            [0x33; 32],
            false,
            1_700_000_002,
        )
        .unwrap();
        assert!(
            VerifiedEquivocationProof::verify(ApkEquivocationProof {
                a: att.clone(),
                b: att_bao_diff.clone(),
            })
            .is_ok()
        );

        // Equivocation across DIFFERENT version_codes fails
        let att_other_ver = ApkWitnessAttestation::sign_new(
            w_vk,
            &w_sk,
            501,
            [0x11; 32],
            [0x99; 32],
            [0x33; 32],
            false,
            1_700_000_003,
        )
        .unwrap();
        assert!(
            VerifiedEquivocationProof::verify(ApkEquivocationProof {
                a: att.clone(),
                b: att_other_ver,
            })
            .is_err()
        );

        // Equivocation across DIFFERENT signers fails
        let att_other_signer = ApkWitnessAttestation::sign_new(
            other_vk,
            &other_sk,
            500,
            [0x11; 32],
            [0x99; 32],
            [0x33; 32],
            false,
            1_700_000_004,
        )
        .unwrap();
        assert!(
            VerifiedEquivocationProof::verify(ApkEquivocationProof {
                a: att.clone(),
                b: att_other_signer,
            })
            .is_err()
        );

        // Tampered second witness fails equivocation verification
        let mut forged_b = att_bao_diff;
        forged_b.suite03_signature[0] ^= 0xFF;
        assert!(
            VerifiedEquivocationProof::verify(ApkEquivocationProof {
                a: att,
                b: forged_b,
            })
            .is_err()
        );
    }

    #[test]
    fn verified_dht_record_validates_embedded_capsule_authorship_and_lease_boundaries() {
        let (vk, sk, ek, _) = test_suite03_keys(0xB1);
        let root_id = MlDsaVerifyingKey::try_from_vec(vk.clone()).unwrap().derive_root_id();
        let dev_id = DeviceId::from_raw_bytes([0xD5; 32]);
        let t0 = 1_700_000_000_000u64;

        let rec = SignedDhtAuthorRecord::sign(
            root_id.into_bytes(),
            dev_id.into_bytes(),
            "@dht_user.myc".into(),
            "DHT User".into(),
            "testing lease".into(),
            None,
            None,
            ek,
            vk,
            vec!["127.0.0.1:42819".into()],
            Vec::new(),
            Vec::<SpacetimeCapsule>::new(),
            t0,
            0,
            &sk,
        )
        .unwrap();

        let ttl_ms = 7 * 86_400_000u64;
        assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 + ttl_ms - 1)).is_ok());
        assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 + ttl_ms)).is_err());
        assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 - 300_000)).is_ok());
        assert!(VerifiedDhtRecord::verify_live(rec.clone(), HlcPhysicalMs::new(t0 - 300_001)).is_err());

        let mut empty_handle_rec = rec.clone();
        empty_handle_rec.handle = "   ".into();
        assert!(VerifiedDhtRecord::verify_live(empty_handle_rec, HlcPhysicalMs::new(t0)).is_err());

        let mut wrong_root_rec = rec;
        wrong_root_rec.root_id[0] ^= 0xAA;
        assert!(VerifiedDhtRecord::verify_live(wrong_root_rec, HlcPhysicalMs::new(t0)).is_err());
    }

    #[test]
    fn http_range_header_evaluates_boundary_lengths_and_clamping() {
        let len_100 = ByteCount::new(100);
        let len_0 = ByteCount::ZERO;

        let r0 = HttpRangeHeader::try_from_str("bytes=0-0").unwrap();
        let b0 = r0.parse_for_len(len_100).unwrap().unwrap();
        assert_eq!((b0.start, b0.end, b0.len()), (0, 0, 1));
        assert!(r0.parse_for_len(len_0).is_err());

        let r_clamp = HttpRangeHeader::try_from_str("bytes=80-9999").unwrap();
        let b_clamp = r_clamp.parse_for_len(len_100).unwrap().unwrap();
        assert_eq!((b_clamp.start, b_clamp.end, b_clamp.len()), (80, 99, 20));

        let r_last = HttpRangeHeader::try_from_str("bytes=99-99").unwrap();
        let b_last = r_last.parse_for_len(len_100).unwrap().unwrap();
        assert_eq!((b_last.start, b_last.end), (99, 99));

        let r_past = HttpRangeHeader::try_from_str("bytes=100-110").unwrap();
        assert!(r_past.parse_for_len(len_100).is_err());

        let r_suffix_oversize = HttpRangeHeader::try_from_str("bytes=-500").unwrap();
        let b_suf = r_suffix_oversize.parse_for_len(len_100).unwrap().unwrap();
        assert_eq!((b_suf.start, b_suf.end, b_suf.len()), (0, 99, 100));

        let r_case = HttpRangeHeader::try_from_opt(Some("  BYTES=10-19  ")).unwrap();
        assert_eq!(r_case.as_opt_str(), Some("BYTES=10-19"));
        let b_case = r_case.parse_for_len(len_100).unwrap().unwrap();
        assert_eq!((b_case.start, b_case.end), (10, 19));

        assert!(HttpRangeHeader::try_from_opt(None).unwrap().as_opt_str().is_none());
        assert!(HttpRangeHeader::try_from_str("bytes=-0").is_err());
    }

    #[test]
    fn nullifier_preimage_matches_spacetime_capsule_and_sanitized_filenames_cover_all_kinds() {
        let pre = NullifierPreimage::from_raw_bytes([0x7A; 32]);
        let drop = DropTag::from_raw_bytes([0x8B; 32]);
        let fold = ParentFold::from_raw_bytes([0x9C; 16]);
        let null_cap = SpacetimeCapsule::new_custody_nullifier(
            *drop.as_bytes(),
            *pre.as_bytes(),
            *fold.as_bytes(),
            1_700_000_000_000,
        );
        assert_eq!(
            EntityId::from_raw_bytes(null_cap.header.entity_id),
            pre.outer_entity_id()
        );
        assert!(null_cap.has_valid_custody_nullifier());

        let img_mime = MimeType::try_from_str("image/webp").unwrap();
        let vid_mime = MimeType::try_from_str("video/mp4").unwrap();
        let file_mime = MimeType::try_from_str("application/pdf").unwrap();

        assert_eq!(
            AssetFilename::sanitized(None, "image", &img_mime).as_str(),
            "photo.webp"
        );
        assert_eq!(
            AssetFilename::sanitized(Some("."), "video", &vid_mime).as_str(),
            "video.mp4"
        );
        assert_eq!(
            AssetFilename::sanitized(Some(".."), "file", &file_mime).as_str(),
            "attachment.pdf"
        );
        assert_eq!(
            AssetFilename::sanitized(Some("dir/sub/my photo.jpg"), "image", &img_mime).as_str(),
            "my photo.webp"
        );
        let long_name = format!("{}.webp", "a".repeat(200));
        let cleaned_long = AssetFilename::sanitized(Some(&long_name), "image", &img_mime);
        assert!(cleaned_long.as_str().chars().count() <= 128);
        assert!(cleaned_long.as_str().ends_with(".webp"));
    }

    #[test]
    fn concurrent_sibling_scope_commits_merge_commutatively_under_verified_typestate() {
        let (alice_vk, alice_sk, alice_ek, alice_dk) = test_suite03_keys(0xC1);
        let (bob_vk, bob_sk, bob_ek, bob_dk) = test_suite03_keys(0xC2);
        let (carol_vk, _, carol_ek, _) = test_suite03_keys(0xC3);
        let alice_rid = MlDsaVerifyingKey::try_from_vec(alice_vk.clone()).unwrap().derive_root_id();
        let bob_rid = MlDsaVerifyingKey::try_from_vec(bob_vk.clone()).unwrap().derive_root_id();
        let carol_rid = MlDsaVerifyingKey::try_from_vec(carol_vk).unwrap().derive_root_id();
        let scope = ScopeId::group(CapsuleDigest::from_raw_bytes([0xDD; 32]), ScopeTier::new(0));

        let mut mgr_a = ScopeRatchetManager::default();
        let gen_commit = mgr_a
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::Genesis,
                vec![alice_rid.into_bytes(), bob_rid.into_bytes()],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice_rid.into_bytes(), kem_ek: &alice_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob_rid.into_bytes(), kem_ek: &bob_ek },
                ],
                alice_rid.into_bytes(),
                &alice_vk,
                &alice_sk,
            )
            .unwrap();
        let v_gen = VerifiedScopeCommit::verify(gen_commit).unwrap();

        let mut mgr_b = ScopeRatchetManager::default();
        mgr_b
            .admit_pq_epoch_commit(
                v_gen.as_inner(),
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: bob_rid.into_bytes(),
                    kem_ek: &bob_ek,
                    kem_dk: &bob_dk,
                },
            )
            .unwrap();

        let commit_a2 = mgr_a
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::PcsHeal,
                vec![alice_rid.into_bytes(), bob_rid.into_bytes()],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice_rid.into_bytes(), kem_ek: &alice_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob_rid.into_bytes(), kem_ek: &bob_ek },
                ],
                alice_rid.into_bytes(),
                &alice_vk,
                &alice_sk,
            )
            .unwrap();
        let commit_b2 = mgr_b
            .rotate_epoch_with_pq_commit(
                scope.as_bytes(),
                ScopeEpochReason::MemberAdd,
                vec![alice_rid.into_bytes(), bob_rid.into_bytes(), carol_rid.into_bytes()],
                Vec::new(),
                &[
                    ScopeRecipientKey::PqKemEk { recipient_id: alice_rid.into_bytes(), kem_ek: &alice_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: bob_rid.into_bytes(), kem_ek: &bob_ek },
                    ScopeRecipientKey::PqKemEk { recipient_id: carol_rid.into_bytes(), kem_ek: &carol_ek },
                ],
                bob_rid.into_bytes(),
                &bob_vk,
                &bob_sk,
            )
            .unwrap();

        let v_a2 = VerifiedScopeCommit::verify(commit_a2).unwrap();
        let v_b2 = VerifiedScopeCommit::verify(commit_b2).unwrap();
        assert_eq!(v_a2.committer_root(), alice_rid);
        assert_eq!(v_b2.committer_root(), bob_rid);

        let tag_a = mgr_a
            .admit_pq_epoch_commit(
                v_b2.as_inner(),
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: alice_rid.into_bytes(),
                    kem_ek: &alice_ek,
                    kem_dk: &alice_dk,
                },
            )
            .unwrap();
        let tag_b = mgr_b
            .admit_pq_epoch_commit(
                v_a2.as_inner(),
                &LocalScopeUnwrapKey::PqKemDk {
                    recipient_id: bob_rid.into_bytes(),
                    kem_ek: &bob_ek,
                    kem_dk: &bob_dk,
                },
            )
            .unwrap();
        assert_eq!(EpochTag::from_caps_tag(tag_a), EpochTag::from_caps_tag(tag_b));
        assert_ne!(EpochTag::from_caps_tag(tag_a), v_gen.epoch_tag());
        assert_eq!(EpochTag::from_caps_tag(tag_a).to_caps_tag(), tag_a);
        let pms = PreimageMasterSeed::from_raw_bytes([0x4Cu8; 32]);
        assert_eq!(pms.to_caps_seed().as_bytes(), pms.as_bytes());
        let anch = PreimageAnchor24::from_raw_bytes([0x7Du8; 24]);
        assert_eq!(PreimageAnchor24::from_caps_anchor(anch.to_caps_anchor()), anch);
        let sid_seed = ScopeId::from_raw_bytes([0x9Eu8; 32]);
        assert_eq!(sid_seed.to_deterministic_seed().as_bytes(), sid_seed.as_bytes());
        let det = DeterministicEpochSeed::from_raw_bytes([0x3Au8; 32]);
        assert_eq!(det.to_caps_seed().as_bytes(), det.as_bytes());
    }

    #[test]
    fn deterministic_recovery_scope_and_author_directory_query_case_folding() {
        let sec1 = RecoverySecret::from_raw_bytes([0x0F; 32]);
        let sec2 = RecoverySecret::from_raw_bytes([0x0E; 32]);
        let (s1a, k1a) = ScopeId::self_recovery(&sec1);
        let (s1b, k1b) = ScopeId::self_recovery(&sec1);
        let (s2, k2) = ScopeId::self_recovery(&sec2);
        assert_eq!((s1a, k1a), (s1b, k1b));
        assert_ne!(s1a, s2);
        assert_ne!(k1a, k2);

        let root = RootId::from_raw_bytes([0x5A; 32]);
        let upper_hex = root.to_hex().to_ascii_uppercase();
        assert_eq!(
            AuthorDirectoryQuery::parse(&upper_hex).unwrap().unwrap(),
            AuthorDirectoryQuery::ByRoot(root)
        );
        assert_eq!(
            AuthorDirectoryQuery::parse(&format!("root:{upper_hex}")).unwrap().unwrap(),
            AuthorDirectoryQuery::ByRoot(root)
        );
        assert_eq!(
            AuthorDirectoryQuery::parse("  MIXED_Case.Handle ").unwrap().unwrap(),
            AuthorDirectoryQuery::ByHandle(FabricHandle::normalize("mixed_case.handle").unwrap())
        );

        // Self-recovery scope is distinct from personal self-root and system-control scopes
        assert_ne!(s1a, ScopeId::self_root(root));
        assert_ne!(s1a, ScopeId::system_control(root));
        assert_ne!(ScopeId::self_root(root), ScopeId::system_control(root));
    }

    #[test]
    fn validated_text_types_handle_unicode_boundaries_and_cbor_rejections() {
        // 128 unicode chars (multi-byte UTF-8) fits DisplayName, 129 fails
        let ok_unicode = "🦀".repeat(128);
        let bad_unicode = "🦀".repeat(129);
        let dn = DisplayName::try_from_str(&ok_unicode).unwrap();
        assert_eq!(dn.as_str().chars().count(), 128);
        assert_eq!(dn.len_bytes(), ByteCount::new((128 * 4) as u64));
        assert!(DisplayName::try_from_str(&bad_unicode).is_err());

        // 1024 unicode chars fits ProfileBio, 1025 fails
        let ok_bio = "é".repeat(1024);
        let bad_bio = "é".repeat(1025);
        assert_eq!(ProfileBio::try_from_str(&ok_bio).unwrap().as_str().chars().count(), 1024);
        assert!(ProfileBio::try_from_str(&bad_bio).is_err());

        // 64 unicode chars fits DeviceLabel, 65 fails
        let ok_lbl = "📱".repeat(64);
        let bad_lbl = "📱".repeat(65);
        assert_eq!(DeviceLabel::try_from_str(&ok_lbl).unwrap().as_str().chars().count(), 64);
        assert!(DeviceLabel::try_from_str(&bad_lbl).is_err());

        // CBOR deserialization enforces validation on every validated string type
        let mut bad_cbor = Vec::new();
        ciborium::into_writer(&"bad\x00ctrl", &mut bad_cbor).unwrap();
        assert!(ciborium::from_reader::<DisplayName, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<ProfileBio, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<DeviceLabel, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<StateNamespace, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<AssetFilename, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<MimeType, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<EndpointSpec, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<PairTicketUri, _>(bad_cbor.as_slice()).is_err());
        assert!(ciborium::from_reader::<MycblobUriString, _>(bad_cbor.as_slice()).is_err());

        // Valid CBOR deserialization succeeds
        let mut ok_cbor = Vec::new();
        let ep = EndpointSpec::try_from_str("[2001:db8::1]:42819").unwrap();
        ciborium::into_writer(&ep, &mut ok_cbor).unwrap();
        let ep_dec: EndpointSpec = ciborium::from_reader(ok_cbor.as_slice()).unwrap();
        assert_eq!(ep_dec, ep);
        assert!(ep_dec.as_socket_addr().is_some());
    }

    #[test]
    fn verified_device_manifest_multi_device_constellation_and_revocation_audit() {
        let (root_vk, root_sk, _, _) = test_suite03_keys(0xD1);
        let (d1_vk, _, d1_ek, _) = test_suite03_keys(0xD2);
        let (d2_vk, _, d2_ek, _) = test_suite03_keys(0xD3);
        let (d3_vk, _, _, _) = test_suite03_keys(0xD4);
        let root_id = MlDsaVerifyingKey::try_from_vec(root_vk.clone()).unwrap().derive_root_id();
        let d1_id = MlDsaVerifyingKey::try_from_vec(d1_vk.clone()).unwrap().derive_device_id();
        let d2_id = MlDsaVerifyingKey::try_from_vec(d2_vk.clone()).unwrap().derive_device_id();
        let d3_id = MlDsaVerifyingKey::try_from_vec(d3_vk).unwrap().derive_device_id();

        let e1 = ConstellationDeviceEntry {
            device_id: d1_id.into_bytes(),
            device_sig_vk: d1_vk.clone(),
            static_kem_ek: d1_ek.clone(),
            preimage_anchor_24: [0x11; 24],
            label: "Phone".into(),
            added_hlc_ms: 1_700_000_000_000,
            cap_rights: CAP_PRESET_PRIMARY_DEVICE,
            posture_tier: HardwarePostureTier::DedicatedHsm,
            platform_cred_cbor: None,
        };
        let e2 = ConstellationDeviceEntry {
            device_id: d2_id.into_bytes(),
            device_sig_vk: d2_vk,
            static_kem_ek: d2_ek,
            preimage_anchor_24: [0x22; 24],
            label: "Laptop".into(),
            added_hlc_ms: 1_700_000_001_000,
            cap_rights: CAP_PRESET_RESTRICTED_DEVICE,
            posture_tier: HardwarePostureTier::HardwareTee,
            platform_cred_cbor: None,
        };

        // Duplicate device entries in same manifest MUST fail verification
        let dup_manifest = SignedDeviceManifest::sign(
            root_id.into_bytes(),
            root_vk.clone(),
            &root_sk,
            1,
            1_700_000_001_000,
            vec![e1.clone(), e1.clone()],
            Vec::new(),
        )
        .unwrap();
        assert!(VerifiedDeviceManifest::verify(dup_manifest).is_err());

        // Exceeding 16 devices MUST fail sign/verify
        let over_cap: Vec<ConstellationDeviceEntry> = (0..17)
            .map(|_| e1.clone())
            .collect();
        assert!(
            SignedDeviceManifest::sign(
                root_id.into_bytes(),
                root_vk.clone(),
                &root_sk,
                1,
                1_700_000_001_000,
                over_cap,
                Vec::new(),
            )
            .is_err()
        );

        // Valid 2-device constellation with 3rd revoked device passes
        let manifest = SignedDeviceManifest::sign(
            root_id.into_bytes(),
            root_vk,
            &root_sk,
            2,
            1_700_000_002_000,
            vec![e1, e2],
            vec![d3_id.into_bytes()],
        )
        .unwrap();
        let verified = VerifiedDeviceManifest::verify(manifest).unwrap();
        assert_eq!(verified.device_count(), DeviceCount::new(2));
        assert_eq!(verified.epoch(), ManifestEpoch::new(2));
        assert!(verified.is_device_active(d1_id));
        assert!(verified.is_device_active(d2_id));
        assert!(!verified.is_device_active(d3_id));
        assert!(verified.as_inner().is_device_revoked(d3_id.as_bytes()));
    }

    #[test]
    fn payload_wrappers_and_key_collections_support_hash_ord_and_json_roundtrip() {
        use std::collections::{BTreeMap, HashSet};

        let k1 = MlDsaVerifyingKey::try_from_slice(&[0x01; 32]).unwrap();
        let k2 = MlDsaVerifyingKey::try_from_slice(&[0x02; 32]).unwrap();
        assert!(k1 < k2);
        let mut vk_set = HashSet::new();
        vk_set.insert(k1.clone());
        vk_set.insert(k2.clone());
        assert_eq!(vk_set.len(), 2);

        let ek1 = MlKemEncapsKey::try_from_slice(&[0x03; 32]).unwrap();
        let ek2 = MlKemEncapsKey::try_from_slice(&[0x04; 32]).unwrap();
        assert!(ek1 < ek2);

        let mut payload_map = BTreeMap::new();
        payload_map.insert(OpaqueRecordPayload::from_slice(b"a"), 1u32);
        payload_map.insert(OpaqueRecordPayload::from_slice(b"b"), 2u32);
        assert_eq!(payload_map.len(), 2);
        assert!(OpaqueRecordPayload::default().is_empty());
        assert!(SealedCiphertext::default().is_empty());
        assert!(BlobPlaintext::default().is_empty());
        assert!(AppStatePlaintext::default().is_empty());
        assert!(TraceBlob::default().is_empty());

        let blob = BlobPlaintext::from_slice(b"hello-blob");
        let app = AppStatePlaintext::from_slice(b"{\"k\":1}");
        let trace = TraceBlob::from_slice(b"{\"seq\":1}\n");
        let mut cbor = Vec::new();
        ciborium::into_writer(&(blob.clone(), app.clone(), trace.clone()), &mut cbor).unwrap();
        let (d_blob, d_app, d_trace): (BlobPlaintext, AppStatePlaintext, TraceBlob) =
            ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(d_blob, blob);
        assert_eq!(d_app, app);
        assert_eq!(d_trace, trace);

        let json_env = serde_json::to_string(&AuthEnvelope56::from_raw_bytes([0xAA; 56])).unwrap();
        let dec_env: AuthEnvelope56 = serde_json::from_str(&json_env).unwrap();
        assert_eq!(dec_env, AuthEnvelope56::from_raw_bytes([0xAA; 56]));
        assert_eq!(AuthEnvelope56::LEN, 56);
    }

    #[test]
    fn signed_int_saturation_and_typed_enum_ordering_consistency() {
        let max_s = ClockSkewMs::new(i64::MAX);
        let min_s = ClockSkewMs::new(i64::MIN);
        assert_eq!(max_s.saturating_add(ClockSkewMs::new(10)), max_s);
        assert_eq!(min_s.saturating_sub(ClockSkewMs::new(10)), min_s);
        assert_eq!(min_s.unsigned_abs(), 1u64 << 63);
        let raw_i: i64 = ClockSkewMs::from(-77i64).into();
        assert_eq!(raw_i, -77);

        // Verify all typed flag enums implement Ord/Hash/Copy/Serialize/Deserialize consistently
        let modes = [PairModeKind::StandingContact, PairModeKind::SoftBridge];
        let purges = [PurgeDisposition::DisconnectOnly, PurgeDisposition::BlockRoot, PurgeDisposition::DissolveFriendship];
        let vis = [AppVisibility::Foreground, AppVisibility::Background];
        let acks = [CustodyAckTracking::Tracked, CustodyAckTracking::Untracked];
        let edits = [RecordEditKind::Genesis, RecordEditKind::Edit];
        let clears = [RelayClearPolicy::PreserveOrReplace, RelayClearPolicy::ClearAll];
        let consents = [InstallConsent::Consented, InstallConsent::NotConsented];
        let roles = [ApkSeederRole::ApexSeeder, ApkSeederRole::ChecksumWitness];
        let media = [
            TraceMediumKind::DirectIp,
            TraceMediumKind::ProximityL2,
            TraceMediumKind::BlindRelay,
        ];

        let mut cbor = Vec::new();
        ciborium::into_writer(&(modes, purges, vis, acks, edits, clears, consents, roles, media), &mut cbor).unwrap();
        type FlagTuple = (
            [PairModeKind; 2],
            [PurgeDisposition; 3],
            [AppVisibility; 2],
            [CustodyAckTracking; 2],
            [RecordEditKind; 2],
            [RelayClearPolicy; 2],
            [InstallConsent; 2],
            [ApkSeederRole; 2],
            [TraceMediumKind; 3],
        );
        let dec: FlagTuple = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(dec.0, modes);
        assert_eq!(dec.1, purges);
        assert_eq!(dec.2, vis);
        assert_eq!(dec.3, acks);
        assert_eq!(dec.4, edits);
        assert_eq!(dec.5, clears);
        assert_eq!(dec.6, consents);
        assert_eq!(dec.7, roles);
        assert_eq!(dec.8, media);
    }

    #[test]
    fn council_verifying_keys_and_zeroize_on_drop_preserve_security_guarantees() {
        let (c0_vk, c0_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0xE1; 64]).unwrap();
        let (c1_vk, _c1_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0xE2; 64]).unwrap();
        let (c2_vk, c2_sk) = Suite01Frodo1344SlhSha2.sig_keygen(&[0xE3; 64]).unwrap();
        let council = CouncilVerifyingKeys::new([
            MlDsaVerifyingKey::try_from_vec(c0_vk).unwrap(),
            MlDsaVerifyingKey::try_from_vec(c1_vk).unwrap(),
            MlDsaVerifyingKey::try_from_vec(c2_vk).unwrap(),
        ]);

        let mut cbor = Vec::new();
        ciborium::into_writer(&council, &mut cbor).unwrap();
        let dec_council: CouncilVerifyingKeys = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(dec_council, council);

        // Signing with keys 0 and 2 (skipping 1) still satisfies 2-of-3 threshold
        let mut manifest = ApkReleaseManifest {
            application_id: APK_APPLICATION_ID.into(),
            version_code: 300,
            min_sdk: 24,
            target_sdk: 37,
            apk_size_bytes: 2_048_000,
            apk_sha256: [0x44; 32],
            apk_bao_root: [0x55; 32],
            signing_cert_sha256: [0x66; 32],
            min_schema_version: 1,
            release_notes: "threshold 0+2".into(),
            council_signatures: Vec::new(),
        };
        manifest.sign_with_council_key(0, &c0_sk).unwrap();
        manifest.sign_with_council_key(2, &c2_sk).unwrap();
        let verified = VerifiedApkManifest::verify(manifest, &dec_council).unwrap();
        assert_eq!(verified.version_code(), ApkVersionCode::new(300));
        assert_eq!(verified.apk_size(), ByteCount::new(2_048_000));

        // Verify RecoverySecret::from_hex trims whitespace and rejects odd lengths or non-hex
        let sec = RecoverySecret::from_raw_bytes([0x3C; 32]);
        let hex_padded = format!("  {}  ", sec.to_hex_zeroizing().to_ascii_uppercase());
        assert_eq!(RecoverySecret::from_hex(&hex_padded).unwrap(), sec);
        assert!(RecoverySecret::from_hex(&"3c".repeat(31)).is_err());
        assert!(RecoverySecret::from_hex(&"3c".repeat(33)).is_err());
        assert!(RecoverySecret::from_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn boundary_wrappers_and_causal_hlc_methods_enforce_invariants() {
        let dir = VaultDirPath::create_temp_dir(&TempDirPrefix::try_from_str("types_unit").unwrap()).unwrap();
        assert!(dir.as_path().exists());
        let joined = dir.join_file(VaultFileName::new("test.mycenc"));
        assert!(joined.ends_with("test.mycenc"));
        let staged = dir.join_apk_stage(ApkVersionCode::new(42));
        assert!(staged.ends_with("staged-v42.apk"));
        let _ = VaultDirPath::from_path(dir.as_path()).into_path_buf();
        dir.remove_dir_best_effort();

        assert!(TempDirPrefix::try_from_str("").is_err());
        assert!(TempDirPrefix::try_from_str("../bad").is_err());

        let ula = UlaIpv6Addr::try_from_str("fd00::1").unwrap();
        assert_eq!(ula.to_ipv6(), "fd00::1".parse::<Ipv6Addr>().unwrap());
        assert!(UlaIpv6Addr::try_from_str("not-ipv6").is_err());

        let pass = VaultPassphrase::from_str_slice("correct-horse-battery-staple");
        assert_eq!(pass.as_str(), "correct-horse-battery-staple");
        assert_eq!(format!("{pass:?}"), "VaultPassphrase(<REDACTED>)");
        let mut pass_mut = pass.clone();
        pass_mut.zeroize();
        assert!(pass_mut.as_str().is_empty());

        let sec = RecoverySecret::generate().unwrap();
        let code = RecoveryCode::encode_from_secret(&sec);
        assert_eq!(format!("{code:?}"), "RecoveryCode(<REDACTED>)");
        assert_eq!(RecoveryCode::try_from_str(code.as_str()).unwrap().decode_secret().unwrap(), sec);

        assert_eq!(SeptalAtpCount::new(500).get(), 500);
        assert!(RecoveryRotationPolicy::RotateSecret.is_rotate());
        assert!(!RecoveryRotationPolicy::PreserveExisting.is_rotate());
        assert!(HelloDirection::Reply.is_reply());
        assert!(!HelloDirection::Initial.is_reply());
        assert!(NodeRoleMode::HeadlessRelay.is_relay());
        assert!(OnlineStatus::Online.is_online());
        assert!(RevocationStatus::Revoked.is_revoked());
        assert!(VaultLockStatus::Unlocked.is_unlocked());
        assert!(ZoneOnlineStatus::Online.is_online());
        assert!(BackupPresence::Present.is_present());
        assert!(MulticastPermission::Permitted.is_permitted());
        assert!(ExplicitScopeChanged::RotatedOrUpdated.is_changed());
        assert!(EmitFabricEvents::Emit.should_emit());
        assert!(PersistStatus::Dirty.is_dirty());

        let magic = MagicHeader4::from_raw_bytes(*b"MYC6");
        assert_eq!(magic.as_bytes(), b"MYC6");
        let h0 = HlcInstant::new(HlcPhysicalMs::new(1000), HlcLogical::new(2));
        let h1 = h0.tick_causal(HlcPhysicalMs::new(900));
        assert_eq!(h1, HlcInstant::new(HlcPhysicalMs::new(1000), HlcLogical::new(3)));
        let h2 = h1.observe_causal(
            HlcPhysicalMs::new(1000),
            HlcInstant::new(HlcPhysicalMs::new(2000), HlcLogical::new(7)),
        );
        assert_eq!(h2, HlcInstant::new(HlcPhysicalMs::new(2000), HlcLogical::new(8)));
    }

    #[test]
    fn principal_arena_newtypes_and_verified_manifest_capability_queries() {
        let rid = RootId::from_raw_bytes([0x12; 32]);
        let did = DeviceId::from_raw_bytes([0x34; 32]);
        let p_root = PrincipalId::from_root_id(rid);
        let p_dev = PrincipalId::from_device_id(did);
        assert_eq!(p_root.as_bytes(), rid.as_bytes());
        assert_eq!(p_dev.as_bytes(), did.as_bytes());
        assert_eq!(p_dev.to_peer_id(), PeerId([0x34; 32]));
        assert_eq!(PrincipalId::from_raw_bytes([0x56; 32]).into_bytes(), [0x56; 32]);

        let prim = CapabilityRights::primary_device();
        let rest = CapabilityRights::restricted_device();
        let box_cap = CapabilityRights::blind_infra_box();
        assert_eq!(CapabilityRights::default(), prim);
        assert!(prim.holds(rest));
        assert!(prim.holds(box_cap));
        assert!(prim.holds_read_decrypt() && prim.holds_author_content());
        assert!(prim.holds_relay_transit() && prim.holds_blind_custody() && prim.holds_cas_pin());
        assert!(rest.holds_read_decrypt() && rest.holds_author_content());
        assert!(!rest.holds_relay_transit() && !rest.holds_blind_custody() && !rest.holds_cas_pin());
        assert!(!box_cap.holds_read_decrypt() && !box_cap.holds_author_content());
        assert!(box_cap.holds_relay_transit() && box_cap.holds_blind_custody() && box_cap.holds_cas_pin());

        let sw = AttestationPosture::unattested_software();
        let tee = AttestationPosture::hardware_tee();
        let hsm = AttestationPosture::dedicated_hsm();
        assert_eq!(AttestationPosture::default(), tee);
        assert!(!sw.is_hardware_attested() && tee.is_hardware_attested() && hsm.is_hardware_attested());
        assert_eq!((sw.as_u8(), tee.as_u8(), hsm.as_u8()), (0, 1, 2));
        assert_eq!(hsm.tier(), HardwarePostureTier::DedicatedHsm);

        let (root_vk, root_sk, _, _) = test_suite03_keys(0xE1);
        let (p_vk, _, p_ek, _) = test_suite03_keys(0xE2);
        let (b_vk, _, b_ek, _) = test_suite03_keys(0xE3);
        let root_id = MlDsaVerifyingKey::try_from_vec(root_vk.clone()).unwrap().derive_root_id();
        let p_id = MlDsaVerifyingKey::try_from_vec(p_vk.clone()).unwrap().derive_device_id();
        let b_id = MlDsaVerifyingKey::try_from_vec(b_vk.clone()).unwrap().derive_device_id();

        let manifest = SignedDeviceManifest::sign(
            root_id.into_bytes(),
            root_vk,
            &root_sk,
            1,
            1_700_000_000_000,
            vec![
                ConstellationDeviceEntry {
                    device_id: p_id.into_bytes(),
                    device_sig_vk: p_vk,
                    static_kem_ek: p_ek,
                    preimage_anchor_24: [0x01; 24],
                    label: "Phone".into(),
                    added_hlc_ms: 1_700_000_000_000,
                    cap_rights: prim.bits(),
                    posture_tier: hsm.tier(),
                    platform_cred_cbor: None,
                },
                ConstellationDeviceEntry {
                    device_id: b_id.into_bytes(),
                    device_sig_vk: b_vk,
                    static_kem_ek: b_ek,
                    preimage_anchor_24: [0x02; 24],
                    label: "Home Box".into(),
                    added_hlc_ms: 1_700_000_000_001,
                    cap_rights: box_cap.bits(),
                    posture_tier: sw.tier(),
                    platform_cred_cbor: None,
                },
            ],
            Vec::new(),
        )
        .unwrap();
        let vm = VerifiedDeviceManifest::verify(manifest).unwrap();
        assert_eq!(vm.effective_rights_for_device(p_id), prim);
        assert_eq!(vm.posture_for_device(p_id), Some(hsm));
        assert!(vm.is_device_authorized_for_read_decrypt(p_id, hsm));
        assert!(vm.is_device_authorized_for_author_content(p_id));
        assert!(vm.is_device_authorized_for_infra(p_id, box_cap));

        assert_eq!(vm.effective_rights_for_device(b_id), box_cap);
        assert_eq!(vm.posture_for_device(b_id), Some(sw));
        assert!(!vm.is_device_authorized_for_read_decrypt(b_id, sw));
        assert!(!vm.is_device_authorized_for_author_content(b_id));
        assert!(vm.is_device_authorized_for_infra(b_id, box_cap));
    }

    #[test]
    fn wave1_v103_typed_wrappers_validate_and_redact_cleanly() {
        assert!(BackupPassphrase::try_from_str("short7!").is_err());
        let mut pw = BackupPassphrase::try_from_str("correct-horse-battery").expect("valid >= 8 chars");
        assert_eq!(format!("{pw:?}"), "BackupPassphrase(<REDACTED>)");
        assert_eq!(pw.as_str(), "correct-horse-battery");
        pw.zeroize();
        assert!(pw.as_str().is_empty());

        assert!(DisplayNameHint::from_untrusted_opt("   \n\t ").is_none());
        let hint = DisplayNameHint::from_untrusted_opt("  Alice\x07 Wonder  ").expect("valid hint");
        assert_eq!(hint.as_str(), "Alice Wonder");
        assert_eq!(hint.clone().into_display_name().as_str(), "Alice Wonder");

        let psk = InvitePsk32::generate().expect("random 32B psk");
        assert_eq!(psk.as_bytes().len(), 32);
        assert!(format!("{psk:?}").contains("REDACTED"));

        assert!(!NetworkHandoverMode::NormalSync.forces_rebind());
        assert!(NetworkHandoverMode::ForceHandoverRebind.forces_rebind());
        assert!(!InboundInviteQuarantine::AcceptAsStanding.is_quarantined());
        assert!(InboundInviteQuarantine::QuarantineUntilAccepted.is_quarantined());
        assert!(LocalIpList::empty().is_empty());

        let ip_list = LocalIpList::from_vec(vec![
            IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 42)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
        assert!(!ip_list.is_empty());
        assert_eq!(ip_list.as_slice().len(), 2);
        assert_eq!(ip_list.into_vec().len(), 2);

        let dn = DisplayName::from_untrusted_lossy("  Carol  ");
        assert_eq!(DisplayNameHint::from_display_name(&dn).unwrap().as_str(), "Carol");
        assert!(DisplayNameHint::from_display_name(&DisplayName::default()).is_none());
        let empty_hint = DisplayNameHint::try_from_str("");
        assert!(empty_hint.is_err());

        let pw_a = BackupPassphrase::try_from_str("eightchr").unwrap();
        let pw_b = BackupPassphrase::try_from_str("eightchr").unwrap();
        let pw_c = BackupPassphrase::try_from_str("different!").unwrap();
        assert_eq!(pw_a, pw_b);
        assert_ne!(pw_a, pw_c);
        assert!(pw_a.ct_eq(&pw_b));
        assert!(!pw_a.ct_eq(&pw_c));

        let psk_raw = [0x4Du8; 32];
        let psk_typed = InvitePsk32::from_raw_bytes(psk_raw);
        assert_eq!(psk_typed.as_bytes(), &psk_raw);
        assert_eq!(InvitePsk32::try_from_slice(&psk_raw).unwrap(), psk_typed);
        assert!(InvitePsk32::try_from_slice(&[0u8; 31]).is_err());
    }

    #[test]
    fn fabric_seam_newtypes_and_domain_enums_enforce_boundary_projections_without_bare_primitives() {
        // 1. `TableSlotCap` & `CapsuleBudgetDelta`
        let zero_cap = TableSlotCap::new(0);
        let std_cap = TableSlotCap::new(256);
        assert_eq!(zero_cap.get(), 0);
        assert_eq!(std_cap.get(), 256);
        assert!(zero_cap < std_cap);

        assert_eq!(CapsuleBudgetDelta::ZERO.get(), 0);
        let delta = CapsuleBudgetDelta::new(16_384);
        assert_eq!(delta.get(), 16_384);
        assert!(CapsuleBudgetDelta::ZERO < delta);

        // 2. `PeelCompletion`, `SprayHopAffinity`, `CapsuleZeroizeMode`
        assert!(PeelCompletion::Clean.is_clean());
        assert!(!PeelCompletion::Incomplete.is_clean());
        assert_eq!(PeelCompletion::from_complete(true), PeelCompletion::Clean);
        assert_eq!(PeelCompletion::from_complete(false), PeelCompletion::Incomplete);

        assert!(SprayHopAffinity::CloserOrTrusted.is_closer_or_trusted());
        assert!(!SprayHopAffinity::Unrelated.is_closer_or_trusted());
        assert_eq!(
            SprayHopAffinity::from_closer_or_trusted(true),
            SprayHopAffinity::CloserOrTrusted
        );
        assert_eq!(
            SprayHopAffinity::from_closer_or_trusted(false),
            SprayHopAffinity::Unrelated
        );

        assert!(CapsuleZeroizeMode::ZeroizeSecrets.should_zeroize());
        assert!(!CapsuleZeroizeMode::RetainMetadataOnly.should_zeroize());

        // 3. `OscHelloSyncOutcome`, `LocalBoardOptIn` / `LocalBoardParticipation`, `ActorModerationState`
        let clean_no_echo = OscHelloSyncOutcome::CLEAN_NO_ECHO;
        assert!(!clean_no_echo.persist_status().is_dirty());
        assert!(!clean_no_echo.needs_echo_reply());
        let dirty_echo = OscHelloSyncOutcome::new(PersistStatus::Dirty, OscEchoDisposition::EchoReply);
        assert!(dirty_echo.persist_status().is_dirty());
        assert!(dirty_echo.needs_echo_reply());

        let mut board = LocalBoardParticipation::from_opt_in(LocalBoardOptIn::OPTED_OUT);
        assert!(!board.is_opted_in());
        assert!(board.island_aead_key().is_none());
        board.set_opted_in(LocalBoardOptIn::OPTED_IN);
        assert!(board.is_opted_in());
        let k1 = board.island_aead_key().expect("derived local island key").as_bytes().to_owned();
        assert_ne!(k1, [0u8; 32]);
        board.set_opted_in(LocalBoardOptIn::OPTED_OUT);
        assert!(!board.is_opted_in());
        assert!(board.island_aead_key().is_none());

        assert!(!ActorModerationState::Allowed.is_slashed_or_blocked());
        assert!(ActorModerationState::SlashedOrBlocked.is_slashed_or_blocked());
        assert_eq!(
            ActorModerationState::from_slashed_or_blocked(false),
            ActorModerationState::Allowed
        );
        assert_eq!(
            ActorModerationState::from_slashed_or_blocked(true),
            ActorModerationState::SlashedOrBlocked
        );
    }
}
